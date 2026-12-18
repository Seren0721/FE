//! Non-destructive APK repacking, `zipalign` alignment, and pure-Rust APK Signature Scheme
//! v1 (JAR) + v2 (`APK Sig Block 42`) signing engine.
//!
//! Replaces `apktool b` + `zipalign` + `apksigner sign` with zero external JDK / Android SDK tools.
//! Safety guarantee: ALWAYS writes to a brand-new output path and refuses in-place overwrite.

use crate::keystore::SigningKey;
use crate::rsa_crypto::{RsaPrivateKey, base64_encode, extract_cert_spki_full_der};
use crate::{ApkArchive, ContainerError, ReadLimits};
use flate2::Compression;
use flate2::write::DeflateEncoder;
use serde::Serialize;
use sha2::{Digest, Sha256, Sha512};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::Path;

const LFH_SIG: u32 = 0x0403_4b50;
const CD_SIG: u32 = 0x0201_4b50;
const EOCD_SIG: u32 = 0x0605_4b50;
const METHOD_STORED: u16 = 0;
const METHOD_DEFLATE: u16 = 8;

const APK_SIG_BLOCK_MAGIC: &[u8; 16] = b"APK Sig Block 42";
const APK_SIG_SCHEME_V2_ID: u32 = 0x7109_871a;
const V2_CHUNK_SIZE: usize = 1024 * 1024;

#[derive(Debug, Clone, Serialize)]
pub struct RepackSummary {
    pub output_path: String,
    pub total_entries: usize,
    pub overlaid_entries: usize,
    pub added_entries: usize,
    pub stripped_signature_entries: usize,
    pub aligned_entries: usize,
    pub output_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SignSummary {
    pub output_path: String,
    pub output_bytes: u64,
    pub signed_entries: usize,
    pub schemes: Vec<String>,
    pub cert_sha256: String,
    pub cert_subject: String,
    pub content_digest_verified: Option<bool>,
    pub crypto_signature_verified: Option<bool>,
    pub key_source: String,
}

struct PreparedEntry {
    name: String,
    uncompressed: Vec<u8>,
    store_uncompressed: bool,
}

struct WrittenRecord {
    name: String,
    method: u16,
    crc32: u32,
    compressed_size: u32,
    uncompressed_size: u32,
    lfh_offset: u32,
}

/// Non-destructively merges a base APK with `overlay_files`, strips stale `META-INF` signatures
/// (if requested), applies `zipalign` (4096-byte for `.so`, 4-byte for other Stored entries),
/// and writes the rebuilt APK to a brand-new `output_apk`.
pub fn repack_apk(
    base_apk: &Path,
    overlay_files: &BTreeMap<String, Vec<u8>>,
    output_apk: &Path,
    strip_signatures: bool,
) -> Result<RepackSummary, ContainerError> {
    ensure_distinct_output(base_apk, output_apk)?;
    let archive = ApkArchive::open(base_apk)?;
    let limits = ReadLimits::default();

    let mut entries: Vec<PreparedEntry> = Vec::new();
    let mut seen_names = std::collections::HashSet::new();
    let mut stripped_sig = 0usize;
    let mut overlaid = 0usize;

    for e in archive.entries() {
        if e.is_dir() {
            continue;
        }
        if strip_signatures && is_v1_signature_entry(&e.name) {
            stripped_sig += 1;
            continue;
        }
        if !seen_names.insert(e.name.clone()) {
            continue;
        }
        if let Some(replacement) = overlay_files.get(&e.name) {
            overlaid += 1;
            let store = should_store_entry(&e.name, e.compression_method == METHOD_STORED);
            entries.push(PreparedEntry {
                name: e.name.clone(),
                uncompressed: replacement.clone(),
                store_uncompressed: store,
            });
        } else {
            let (raw, _) = archive.read_entry(e, limits)?;
            let store = should_store_entry(&e.name, e.compression_method == METHOD_STORED);
            entries.push(PreparedEntry {
                name: e.name.clone(),
                uncompressed: raw.into_owned(),
                store_uncompressed: store,
            });
        }
    }

    let mut added = 0usize;
    for (name, bytes) in overlay_files {
        if seen_names.insert(name.clone()) {
            added += 1;
            entries.push(PreparedEntry {
                name: name.clone(),
                uncompressed: bytes.clone(),
                store_uncompressed: should_store_entry(name, false),
            });
        }
    }

    let AlignedZipSections {
        sec1,
        cd,
        eocd,
        aligned_count: aligned_entries,
    } = build_aligned_zip_sections(&entries)?;
    let mut final_bytes = Vec::with_capacity(sec1.len() + cd.len() + eocd.len());
    final_bytes.extend_from_slice(&sec1);
    final_bytes.extend_from_slice(&cd);
    final_bytes.extend_from_slice(&eocd);

    write_atomic(output_apk, &final_bytes)?;

    Ok(RepackSummary {
        output_path: output_apk.display().to_string(),
        total_entries: entries.len(),
        overlaid_entries: overlaid,
        added_entries: added,
        stripped_signature_entries: stripped_sig,
        aligned_entries,
        output_bytes: final_bytes.len() as u64,
    })
}

/// Non-destructively applies `zipalign` + APK Signature Scheme v1 (JAR `MANIFEST.MF` / `CERT.SF` /
/// `CERT.RSA`) + APK Signature Scheme v2 (`APK Sig Block 42`, RSA-PKCS1-v1_5-SHA256) to `input_apk`,
/// writing the signed APK to `output_apk` and immediately self-verifying both content digest and
/// cryptographic signature!
pub fn sign_apk_v1_v2(
    input_apk: &Path,
    output_apk: &Path,
    key: &RsaPrivateKey,
    cert_der: &[u8],
    key_source: &str,
) -> Result<SignSummary, ContainerError> {
    sign_apk_v1_v2_with_key(
        input_apk,
        output_apk,
        &SigningKey::Rsa(key.clone()),
        cert_der,
        key_source,
    )
}

/// Non-destructively applies `zipalign` + APK Signature Scheme v1 (`CERT.RSA` or `CERT.EC`) +
/// APK Signature Scheme v2 (`0x0103` RSA-SHA256, `0x0201` ECDSA P-256 SHA256, or `0x0202` ECDSA
/// P-384 SHA512) using a unified [`SigningKey`] (from PEM, `.jks`, `.p12`/`.pfx`, or local debug key).
pub fn sign_apk_v1_v2_with_key(
    input_apk: &Path,
    output_apk: &Path,
    key: &SigningKey,
    cert_der: &[u8],
    key_source: &str,
) -> Result<SignSummary, ContainerError> {
    ensure_distinct_output(input_apk, output_apk)?;
    let archive = ApkArchive::open(input_apk)?;
    let limits = ReadLimits::default();

    let mut payload_entries: Vec<PreparedEntry> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for e in archive.entries() {
        if e.is_dir() || is_v1_signature_entry(&e.name) {
            continue;
        }
        if !seen.insert(e.name.clone()) {
            continue;
        }
        let (raw, _) = archive.read_entry(e, limits)?;
        payload_entries.push(PreparedEntry {
            name: e.name.clone(),
            uncompressed: raw.into_owned(),
            store_uncompressed: should_store_entry(&e.name, e.compression_method == METHOD_STORED),
        });
    }

    let signed_entries = payload_entries.len();

    // 1. Build v1 JAR signature files: META-INF/MANIFEST.MF, META-INF/CERT.SF, META-INF/CERT.{RSA|EC}
    let mut manifest_mf =
        String::from("Manifest-Version: 1.0\r\nCreated-By: FE APK Signer\r\n\r\n");
    let mut sf_sections = String::new();
    for entry in &payload_entries {
        let entry_digest_b64 = base64_encode(&Sha256::digest(&entry.uncompressed));
        let section = format!(
            "Name: {}\r\nSHA-256-Digest: {}\r\n\r\n",
            entry.name, entry_digest_b64
        );
        manifest_mf.push_str(&section);
        let section_digest_b64 = base64_encode(&Sha256::digest(section.as_bytes()));
        sf_sections.push_str(&format!(
            "Name: {}\r\nSHA-256-Digest: {}\r\n\r\n",
            entry.name, section_digest_b64
        ));
    }
    let manifest_digest_b64 = base64_encode(&Sha256::digest(manifest_mf.as_bytes()));
    let cert_sf = format!(
        "Signature-Version: 1.0\r\nCreated-By: FE APK Signer\r\nSHA-256-Digest-Manifest: {manifest_digest_b64}\r\nX-Android-APK-Signed: 2\r\n\r\n{sf_sections}"
    );
    let (cert_block_name, cert_block_der) =
        key.build_v1_cert_block_and_name(cert_der, cert_sf.as_bytes())?;

    // Append v1 signature files into ZIP entry list
    payload_entries.push(PreparedEntry {
        name: "META-INF/MANIFEST.MF".into(),
        uncompressed: manifest_mf.into_bytes(),
        store_uncompressed: false,
    });
    payload_entries.push(PreparedEntry {
        name: "META-INF/CERT.SF".into(),
        uncompressed: cert_sf.into_bytes(),
        store_uncompressed: false,
    });
    payload_entries.push(PreparedEntry {
        name: cert_block_name.into(),
        uncompressed: cert_block_der,
        store_uncompressed: false,
    });

    // 2. Build aligned ZIP Section 1 (entries), Section 3 (Central Directory), preliminary Section 4 (EOCD)
    let AlignedZipSections {
        sec1, cd, mut eocd, ..
    } = build_aligned_zip_sections(&payload_entries)?;

    // 3. Compute APK Signature Scheme v2 1 MiB chunked content digest (SHA-256 or SHA-512 for P-384)
    let content_digest: Vec<u8> = if key.uses_sha512_v2_digest() {
        compute_chunked_sha512(&sec1, &cd, &eocd).to_vec()
    } else {
        compute_chunked_sha256(&sec1, &cd, &eocd).to_vec()
    };

    // 4. Construct v2 signed_data & sign with RSA or ECDSA (P-256 / P-384)
    let alg_id = key.apk_v2_sig_alg_id();
    let digest_alg_id = key.apk_v2_digest_alg_id();
    let signed_data = build_v2_signed_data(digest_alg_id, &content_digest, cert_der);
    let sig_bytes = key.sign_v2_signed_data(&signed_data)?;
    let spki_der = extract_cert_spki_full_der(cert_der)
        .map(|s| s.to_vec())
        .unwrap_or_else(|| key.public_key_spki_der());
    let sig_block = build_apk_signing_block_v2(alg_id, &signed_data, &sig_bytes, &spki_der);

    // 5. Patch EOCD central directory offset = sec1.len() + sig_block.len()
    let new_cd_offset = (sec1.len() + sig_block.len()) as u32;
    eocd[16..20].copy_from_slice(&new_cd_offset.to_le_bytes());

    let mut final_bytes = Vec::with_capacity(sec1.len() + sig_block.len() + cd.len() + eocd.len());
    final_bytes.extend_from_slice(&sec1);
    final_bytes.extend_from_slice(&sig_block);
    final_bytes.extend_from_slice(&cd);
    final_bytes.extend_from_slice(&eocd);

    write_atomic(output_apk, &final_bytes)?;

    // 6. Immediately self-verify the written APK using FE's own full verifier!
    let verified_archive = ApkArchive::open(output_apk)?;
    let report = verified_archive.inspect_signatures();
    let (cert_sha256, cert_subject) = report
        .signers
        .first()
        .and_then(|s| s.certificates.first())
        .or_else(|| report.v1.certificates.first())
        .map(|c| (c.sha256.clone(), c.subject.clone()))
        .unwrap_or_default();

    Ok(SignSummary {
        output_path: output_apk.display().to_string(),
        output_bytes: final_bytes.len() as u64,
        signed_entries,
        schemes: report.schemes_present,
        cert_sha256,
        cert_subject,
        content_digest_verified: report.content_digest_verified,
        crypto_signature_verified: report.crypto_signature_verified,
        key_source: key_source.to_string(),
    })
}

fn ensure_distinct_output(input: &Path, output: &Path) -> Result<(), ContainerError> {
    if output.as_os_str().is_empty() {
        return Err(ContainerError::InvalidArchive(
            "output APK path must not be empty".into(),
        ));
    }
    let in_canon = fs::canonicalize(input).unwrap_or_else(|_| input.to_path_buf());
    let out_canon = fs::canonicalize(output).unwrap_or_else(|_| {
        if let (Some(parent), Some(name)) = (output.parent(), output.file_name()) {
            let p = if parent.as_os_str().is_empty() {
                Path::new(".")
            } else {
                parent
            };
            fs::canonicalize(p)
                .map(|cp| cp.join(name))
                .unwrap_or_else(|_| output.to_path_buf())
        } else {
            output.to_path_buf()
        }
    });
    if in_canon == out_canon {
        return Err(ContainerError::InvalidArchive(
            "non-destructive safeguard: --out must point to a new file, not overwrite the original APK"
                .into(),
        ));
    }
    Ok(())
}

fn write_atomic(dest: &Path, bytes: &[u8]) -> Result<(), ContainerError> {
    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    fs::write(dest, bytes)?;
    Ok(())
}

fn is_v1_signature_entry(name: &str) -> bool {
    if !name.starts_with("META-INF/") || name.matches('/').count() != 1 {
        return false;
    }
    let upper = name.to_ascii_uppercase();
    upper == "META-INF/MANIFEST.MF"
        || upper.ends_with(".SF")
        || upper.ends_with(".RSA")
        || upper.ends_with(".DSA")
        || upper.ends_with(".EC")
        || upper.starts_with("META-INF/SIG-")
}

fn should_store_entry(name: &str, was_stored: bool) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower == "resources.arsc" || lower.ends_with(".so") {
        return true;
    }
    if lower.ends_with(".png")
        || lower.ends_with(".jpg")
        || lower.ends_with(".jpeg")
        || lower.ends_with(".webp")
        || lower.ends_with(".ogg")
        || lower.ends_with(".mp3")
        || lower.ends_with(".mp4")
        || lower.ends_with(".zip")
    {
        return true;
    }
    was_stored
}

struct AlignedZipSections {
    sec1: Vec<u8>,
    cd: Vec<u8>,
    eocd: Vec<u8>,
    aligned_count: usize,
}

fn build_aligned_zip_sections(
    entries: &[PreparedEntry],
) -> Result<AlignedZipSections, ContainerError> {
    let mut sec1 = Vec::new();
    let mut records = Vec::with_capacity(entries.len());
    let mut aligned_count = 0usize;

    for entry in entries {
        let crc = crc32_ieee(&entry.uncompressed);
        let name_bytes = entry.name.as_bytes();
        let lfh_offset = sec1.len() as u32;

        let (method, payload): (u16, Vec<u8>) = if entry.store_uncompressed {
            (METHOD_STORED, entry.uncompressed.clone())
        } else {
            let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
            enc.write_all(&entry.uncompressed)?;
            let deflated = enc.finish()?;
            if deflated.len() < entry.uncompressed.len() {
                (METHOD_DEFLATE, deflated)
            } else {
                (METHOD_STORED, entry.uncompressed.clone())
            }
        };

        // Apply Android `zipalign` padding in LFH extra field for Stored entries:
        // 4096-byte page alignment for `.so` native libs (Android Q+ extractNativeLibs=false),
        // 4-byte alignment for `resources.arsc` and all other Stored entries.
        let extra_len = if method == METHOD_STORED {
            let align = if entry.name.to_ascii_lowercase().ends_with(".so") {
                4096usize
            } else {
                4usize
            };
            let data_pos = sec1.len() + 30 + name_bytes.len();
            let rem = data_pos % align;
            let pad = if rem == 0 { 0 } else { align - rem };
            aligned_count += 1;
            pad
        } else {
            0usize
        };

        // Local File Header (30 bytes)
        sec1.extend_from_slice(&LFH_SIG.to_le_bytes());
        sec1.extend_from_slice(&20u16.to_le_bytes()); // version needed
        sec1.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 filename flag
        sec1.extend_from_slice(&method.to_le_bytes());
        sec1.extend_from_slice(&0u16.to_le_bytes()); // mod time
        sec1.extend_from_slice(&0x0021u16.to_le_bytes()); // mod date (1980-01-01)
        sec1.extend_from_slice(&crc.to_le_bytes());
        sec1.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        sec1.extend_from_slice(&(entry.uncompressed.len() as u32).to_le_bytes());
        sec1.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        sec1.extend_from_slice(&(extra_len as u16).to_le_bytes());
        sec1.extend_from_slice(name_bytes);
        if extra_len > 0 {
            sec1.resize(sec1.len() + extra_len, 0);
        }
        sec1.extend_from_slice(&payload);

        records.push(WrittenRecord {
            name: entry.name.clone(),
            method,
            crc32: crc,
            compressed_size: payload.len() as u32,
            uncompressed_size: entry.uncompressed.len() as u32,
            lfh_offset,
        });
    }

    // Build Central Directory
    let mut cd = Vec::new();
    for rec in &records {
        let name_bytes = rec.name.as_bytes();
        cd.extend_from_slice(&CD_SIG.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes()); // version made by
        cd.extend_from_slice(&20u16.to_le_bytes()); // version needed
        cd.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 flag
        cd.extend_from_slice(&rec.method.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0x0021u16.to_le_bytes());
        cd.extend_from_slice(&rec.crc32.to_le_bytes());
        cd.extend_from_slice(&rec.compressed_size.to_le_bytes());
        cd.extend_from_slice(&rec.uncompressed_size.to_le_bytes());
        cd.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes()); // extra len
        cd.extend_from_slice(&0u16.to_le_bytes()); // comment len
        cd.extend_from_slice(&0u16.to_le_bytes()); // disk start
        cd.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        cd.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        cd.extend_from_slice(&rec.lfh_offset.to_le_bytes());
        cd.extend_from_slice(name_bytes);
    }

    // Build EOCD (22 bytes)
    let count = records.len().min(u16::MAX as usize) as u16;
    let mut eocd = Vec::with_capacity(22);
    eocd.extend_from_slice(&EOCD_SIG.to_le_bytes());
    eocd.extend_from_slice(&0u16.to_le_bytes());
    eocd.extend_from_slice(&0u16.to_le_bytes());
    eocd.extend_from_slice(&count.to_le_bytes());
    eocd.extend_from_slice(&count.to_le_bytes());
    eocd.extend_from_slice(&(cd.len() as u32).to_le_bytes());
    eocd.extend_from_slice(&(sec1.len() as u32).to_le_bytes());
    eocd.extend_from_slice(&0u16.to_le_bytes()); // comment len

    Ok(AlignedZipSections {
        sec1,
        cd,
        eocd,
        aligned_count,
    })
}

fn compute_chunked_sha256(sec1: &[u8], cd: &[u8], pre_eocd: &[u8]) -> [u8; 32] {
    let mut chunk_digests: Vec<[u8; 32]> = Vec::new();
    for section in [sec1, cd, pre_eocd] {
        if section.is_empty() {
            continue;
        }
        for chunk in section.chunks(V2_CHUNK_SIZE) {
            let mut h = Sha256::new();
            h.update([0xa5u8]);
            h.update((chunk.len() as u32).to_le_bytes());
            h.update(chunk);
            chunk_digests.push(h.finalize().into());
        }
    }
    let mut top = Sha256::new();
    top.update([0x5au8]);
    top.update((chunk_digests.len() as u32).to_le_bytes());
    for d in &chunk_digests {
        top.update(d);
    }
    top.finalize().into()
}

fn compute_chunked_sha512(sec1: &[u8], cd: &[u8], pre_eocd: &[u8]) -> [u8; 64] {
    let mut chunk_digests: Vec<[u8; 64]> = Vec::new();
    for section in [sec1, cd, pre_eocd] {
        if section.is_empty() {
            continue;
        }
        for chunk in section.chunks(V2_CHUNK_SIZE) {
            let mut h = Sha512::new();
            h.update([0xa5u8]);
            h.update((chunk.len() as u32).to_le_bytes());
            h.update(chunk);
            chunk_digests.push(h.finalize().into());
        }
    }
    let mut top = Sha512::new();
    top.update([0x5au8]);
    top.update((chunk_digests.len() as u32).to_le_bytes());
    for d in &chunk_digests {
        top.update(d);
    }
    top.finalize().into()
}

fn build_v2_signed_data(digest_alg_id: u32, digest_bytes: &[u8], cert_der: &[u8]) -> Vec<u8> {
    // digest entry: u32(alg_id) || lp(digest_bytes)
    let mut digest_entry = Vec::with_capacity(4 + 4 + digest_bytes.len());
    digest_entry.extend_from_slice(&digest_alg_id.to_le_bytes());
    push_lp(&mut digest_entry, digest_bytes);

    let mut digests = Vec::new();
    push_lp(&mut digests, &digest_entry);

    let mut certs = Vec::new();
    push_lp(&mut certs, cert_der);

    let mut out = Vec::new();
    push_lp(&mut out, &digests);
    push_lp(&mut out, &certs);
    push_lp(&mut out, &[]); // additional_attributes (empty)
    out
}

fn build_apk_signing_block_v2(
    sig_alg_id: u32,
    signed_data: &[u8],
    sig_bytes: &[u8],
    spki_der: &[u8],
) -> Vec<u8> {
    // signature_entry := u32(alg) || lp(sig)
    let mut sig_entry = Vec::with_capacity(4 + 4 + sig_bytes.len());
    sig_entry.extend_from_slice(&sig_alg_id.to_le_bytes());
    push_lp(&mut sig_entry, sig_bytes);

    let mut signatures = Vec::new();
    push_lp(&mut signatures, &sig_entry);

    // signer := lp(signed_data) || lp(signatures) || lp(public_key_spki)
    let mut signer = Vec::new();
    push_lp(&mut signer, signed_data);
    push_lp(&mut signer, &signatures);
    push_lp(&mut signer, spki_der);

    let mut signers = Vec::new();
    push_lp(&mut signers, &signer);

    let mut v2_value = Vec::new();
    push_lp(&mut v2_value, &signers);

    // Pair: u64(4 + v2_value.len()) || u32(V2_ID) || v2_value
    let mut pairs = Vec::with_capacity(12 + v2_value.len());
    pairs.extend_from_slice(&((4 + v2_value.len()) as u64).to_le_bytes());
    pairs.extend_from_slice(&APK_SIG_SCHEME_V2_ID.to_le_bytes());
    pairs.extend_from_slice(&v2_value);

    // APK Signing Block: u64(size_of_block_excluding_initial_8) || pairs || u64(same_size) || "APK Sig Block 42"
    let block_size = (pairs.len() + 24) as u64;
    let mut block = Vec::with_capacity(8 + block_size as usize);
    block.extend_from_slice(&block_size.to_le_bytes());
    block.extend_from_slice(&pairs);
    block.extend_from_slice(&block_size.to_le_bytes());
    block.extend_from_slice(APK_SIG_BLOCK_MAGIC);
    block
}

fn push_lp(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(data);
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_destructive_repack_and_v1_v2_sign_verify_cryptographically() {
        let dir = std::env::temp_dir().join(format!("fe-repack-test-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let orig_path = dir.join("orig.apk");
        let repacked_path = dir.join("repacked.apk");
        let signed_path = dir.join("signed.apk");

        fs::write(&orig_path, fe_fixtures::minimal_valid_apk()).expect("write orig apk");

        // Non-destructive guard must refuse overwriting input APK
        assert!(repack_apk(&orig_path, &BTreeMap::new(), &orig_path, true).is_err());

        // Overlay a modified asset file
        let mut overlay = BTreeMap::new();
        overlay.insert(
            "assets/fe_patch.txt".to_string(),
            b"repacked-by-fe".to_vec(),
        );
        let repacked = repack_apk(&orig_path, &overlay, &repacked_path, true).expect("repack apk");
        assert_eq!(repacked.added_entries, 1);
        assert!(repacked.aligned_entries >= 1);

        // Verify .so alignment is 4096-byte page aligned in repacked APK
        let repacked_arc = ApkArchive::open(&repacked_path).expect("open repacked");
        assert!(
            repacked_arc
                .entries()
                .iter()
                .any(|e| e.name == "assets/fe_patch.txt")
        );
        if let Some(so) = repacked_arc
            .entries()
            .iter()
            .find(|e| e.name == "lib/arm64-v8a/libdemo.so")
        {
            let raw = repacked_arc.raw_bytes();
            let off = so.local_header_offset as usize;
            let name_len = u16::from_le_bytes([raw[off + 26], raw[off + 27]]) as usize;
            let extra_len = u16::from_le_bytes([raw[off + 28], raw[off + 29]]) as usize;
            let data_off = off + 30 + name_len + extra_len;
            assert_eq!(data_off % 4096, 0, "expected 4096-byte page aligned .so");
        }

        // Sign with a fresh runtime-generated 512-bit test RSA key + self-signed X.509 cert
        let key = RsaPrivateKey::generate(512).expect("keygen");
        let cert = key
            .build_self_signed_x509_der("FE Repack Test")
            .expect("cert");
        let signed =
            sign_apk_v1_v2(&repacked_path, &signed_path, &key, &cert, "unit-test").expect("sign");

        assert!(signed.schemes.contains(&"v1".to_string()));
        assert!(signed.schemes.contains(&"v2".to_string()));
        assert_eq!(signed.content_digest_verified, Some(true));
        assert_eq!(signed.crypto_signature_verified, Some(true));
        assert!(signed.cert_subject.contains("FE Repack Test"));

        // Tamper 1 byte inside signed APK and confirm verification fails!
        let mut tampered = fs::read(&signed_path).unwrap();
        let mid = 40;
        tampered[mid] ^= 0xff;
        let tampered_arc = ApkArchive::from_bytes(tampered).expect("open tampered");
        let tampered_sig = tampered_arc.inspect_signatures();
        assert_eq!(tampered_sig.content_digest_verified, Some(false));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn signs_and_verifies_apk_with_ecdsa_p256_from_pkcs12_keystore() {
        use crate::ec_crypto::{EcCurve, EcPrivateKey};
        use crate::keystore::{build_test_pkcs12_pbes2_bytes, load_keystore_from_bytes};

        let dir = std::env::temp_dir().join(format!("fe-ec-sign-test-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let in_apk = dir.join("in.apk");
        let out_apk = dir.join("ec_signed.apk");
        fs::write(&in_apk, fe_fixtures::minimal_valid_apk()).expect("write base apk");

        let ec = EcPrivateKey::generate(EcCurve::P256).expect("gen P-256");
        let cert = ec
            .build_self_signed_x509_der("FE ECDSA Signer")
            .expect("EC cert");
        let p12_bytes =
            build_test_pkcs12_pbes2_bytes("ec_prod", "secret123", &ec.to_pkcs8_der(), &cert);
        let (loaded_key, loaded_cert, _) =
            load_keystore_from_bytes(&p12_bytes, "secret123", "secret123", Some("ec_prod"))
                .expect("load p12");

        let signed =
            sign_apk_v1_v2_with_key(&in_apk, &out_apk, &loaded_key, &loaded_cert, "test.p12")
                .expect("ECDSA sign APK");
        assert!(signed.schemes.contains(&"v1".to_string()));
        assert!(signed.schemes.contains(&"v2".to_string()));
        assert_eq!(signed.content_digest_verified, Some(true));
        assert_eq!(signed.crypto_signature_verified, Some(true));
        assert!(signed.cert_subject.contains("FE ECDSA Signer"));

        // Ensure META-INF/CERT.EC exists in signed APK
        let arc = ApkArchive::open(&out_apk).expect("reopen signed");
        assert!(arc.find_entry("META-INF/CERT.EC").is_some());

        let _ = fs::remove_dir_all(&dir);
    }
}
