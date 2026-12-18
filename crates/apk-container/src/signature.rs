//! APK Signature Scheme v1 (JAR), v2, v3, and v3.1 inspector & content-digest verifier.
//!
//! Replaces `apksigner verify --print-certs` without requiring JDK or Android build-tools.

use crate::ec_crypto::{
    extract_ec_pubkey_from_cert_der, extract_ec_pubkey_from_spki_der, verify_ecdsa_der,
};
use crate::rsa_crypto::{
    RsaHashAlg, extract_cert_spki_full_der, extract_rsa_pubkey_from_cert_der,
    extract_rsa_pubkey_from_spki_der, verify_rsa_pkcs1v15, verify_rsa_pss,
};
use crate::x509::{CertificateInfo, extract_pkcs7_certificates, hex_lower, parse_x509_der};
use crate::{ApkArchive, ContainerAnomaly, ReadLimits};
use serde::Serialize;
use sha2::{Digest, Sha256, Sha512};

const APK_SIG_BLOCK_MAGIC: &[u8; 16] = b"APK Sig Block 42";
const APK_SIG_SCHEME_V2_ID: u32 = 0x7109_871a;
const APK_SIG_SCHEME_V3_ID: u32 = 0xf053_68c0;
const APK_SIG_SCHEME_V31_ID: u32 = 0x1b93_ad61;
const CHUNK_SIZE: usize = 1024 * 1024; // 1 MiB per AOSP ApkSigningBlockUtils

#[derive(Debug, Clone, Serialize)]
pub struct SchemeSignerInfo {
    pub scheme: String,
    pub min_sdk: Option<u32>,
    pub max_sdk: Option<u32>,
    pub digest_algorithms: Vec<String>,
    pub content_digest_verified: Option<bool>,
    pub crypto_signature_verified: Option<bool>,
    pub certificates: Vec<CertificateInfo>,
}

#[derive(Debug, Clone, Serialize)]
pub struct V1SignatureSummary {
    pub present: bool,
    pub has_manifest_mf: bool,
    pub sf_files: Vec<String>,
    pub cert_blocks: Vec<String>,
    pub certificates: Vec<CertificateInfo>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SignatureReport {
    pub schemes_present: Vec<String>,
    pub v1: V1SignatureSummary,
    pub signers: Vec<SchemeSignerInfo>,
    pub apk_signing_block_offset: Option<u64>,
    pub apk_signing_block_size: Option<u64>,
    pub content_digest_verified: Option<bool>,
    pub crypto_signature_verified: Option<bool>,
    pub anomalies: Vec<ContainerAnomaly>,
}

impl ApkArchive {
    /// Inspects APK Signature Scheme v1 (JAR), v2, v3, and v3.1 blocks, extracts X.509 certificates,
    /// and verifies Android 1 MiB chunked SHA-256 content digests over ZIP sections.
    pub fn inspect_signatures(&self) -> SignatureReport {
        let mut anomalies = Vec::new();
        let mut schemes_present = Vec::new();
        let mut signers = Vec::new();

        // 1. Inspect v1 JAR signature files under META-INF/
        let v1 = self.inspect_v1(&mut anomalies);
        if v1.present {
            schemes_present.push("v1".into());
        }

        // 2. Inspect APK Signing Block (v2 / v3 / v3.1) immediately preceding Central Directory.
        let mut block_offset = None;
        let mut block_size = None;
        let mut any_digest_checked = false;
        let mut all_digests_ok = true;
        let mut any_crypto_checked = false;
        let mut all_crypto_ok = true;

        if let Some((start, total_size, pairs_slice)) = self.locate_signing_block(&mut anomalies) {
            block_offset = Some(start as u64);
            block_size = Some(total_size as u64);

            // Compute Android 1 MiB chunked SHA-256 (and lazily SHA-512 if needed) for v2/v3 verification.
            let computed_sha256 = self.compute_v2_chunked_sha256(start);
            let mut computed_sha512: Option<Option<[u8; 64]>> = None;

            let mut pos = 0usize;
            while pos + 12 <= pairs_slice.len() {
                let pair_len = read_u64(pairs_slice, pos).unwrap_or(0) as usize;
                if pair_len < 4 || pos + 8 + pair_len > pairs_slice.len() {
                    anomalies.push(ContainerAnomaly {
                        location: "apk:signing_block".into(),
                        offset: (start + 8 + pos) as u64,
                        kind: "malformed_signing_block_pair".into(),
                        message: format!("invalid signing block pair length {pair_len}"),
                        recovery: "stopped scanning remaining signing block pairs".into(),
                    });
                    break;
                }
                let id = read_u32(pairs_slice, pos + 8).unwrap_or(0);
                let val = &pairs_slice[pos + 12..pos + 8 + pair_len];

                let scheme_name = match id {
                    APK_SIG_SCHEME_V2_ID => Some("v2"),
                    APK_SIG_SCHEME_V3_ID => Some("v3"),
                    APK_SIG_SCHEME_V31_ID => Some("v3.1"),
                    _ => None,
                };
                if let Some(scheme) = scheme_name {
                    if !schemes_present.iter().any(|s| s == scheme) {
                        schemes_present.push(scheme.to_string());
                    }
                    let parsed = parse_scheme_signers(
                        scheme,
                        val,
                        computed_sha256.as_ref(),
                        || {
                            *computed_sha512
                                .get_or_insert_with(|| self.compute_v2_chunked_sha512(start))
                        },
                        &mut anomalies,
                    );
                    for s in parsed {
                        if let Some(ok) = s.content_digest_verified {
                            any_digest_checked = true;
                            if !ok {
                                all_digests_ok = false;
                            }
                        }
                        if let Some(ok) = s.crypto_signature_verified {
                            any_crypto_checked = true;
                            if !ok {
                                all_crypto_ok = false;
                            }
                        }
                        signers.push(s);
                    }
                }
                pos += 8 + pair_len;
            }
        }

        let content_digest_verified = if any_digest_checked {
            Some(all_digests_ok)
        } else {
            None
        };
        let crypto_signature_verified = if any_crypto_checked {
            Some(all_crypto_ok)
        } else {
            None
        };

        SignatureReport {
            schemes_present,
            v1,
            signers,
            apk_signing_block_offset: block_offset,
            apk_signing_block_size: block_size,
            content_digest_verified,
            crypto_signature_verified,
            anomalies,
        }
    }

    fn inspect_v1(&self, anomalies: &mut Vec<ContainerAnomaly>) -> V1SignatureSummary {
        let mut has_manifest_mf = false;
        let mut sf_files = Vec::new();
        let mut cert_blocks = Vec::new();
        let mut certificates = Vec::new();

        for entry in self.entries() {
            if !entry.name.starts_with("META-INF/") || entry.name.matches('/').count() != 1 {
                continue;
            }
            let upper = entry.name.to_ascii_uppercase();
            if upper == "META-INF/MANIFEST.MF" {
                has_manifest_mf = true;
            } else if upper.ends_with(".SF") {
                sf_files.push(entry.name.clone());
            } else if upper.ends_with(".RSA") || upper.ends_with(".DSA") || upper.ends_with(".EC") {
                cert_blocks.push(entry.name.clone());
                match self.read_entry(
                    entry,
                    ReadLimits {
                        max_uncompressed_bytes: 8 * 1024 * 1024,
                        max_compression_ratio: 1000,
                    },
                ) {
                    Ok((bytes, read_anoms)) => {
                        anomalies.extend(read_anoms);
                        let extracted = extract_pkcs7_certificates(&bytes);
                        if extracted.is_empty() {
                            if let Some(raw_cert) = parse_x509_der(&bytes) {
                                certificates.push(raw_cert);
                            }
                        } else {
                            certificates.extend(extracted);
                        }
                    }
                    Err(err) => anomalies.push(ContainerAnomaly {
                        location: format!("file:{}", entry.name),
                        offset: entry.local_header_offset,
                        kind: "v1_cert_block_unreadable".into(),
                        message: err.to_string(),
                        recovery: "skipped unreadable v1 certificate block".into(),
                    }),
                }
            }
        }

        let present = has_manifest_mf && !sf_files.is_empty() && !cert_blocks.is_empty();
        V1SignatureSummary {
            present,
            has_manifest_mf,
            sf_files,
            cert_blocks,
            certificates,
        }
    }

    fn locate_signing_block(
        &self,
        anomalies: &mut Vec<ContainerAnomaly>,
    ) -> Option<(usize, usize, &[u8])> {
        let data = self.raw_bytes();
        let cd_off = self.central_directory_offset() as usize;
        if cd_off < 32 || cd_off > data.len() {
            return None;
        }
        if &data[cd_off - 16..cd_off] != APK_SIG_BLOCK_MAGIC {
            return None;
        }
        let footer_size = read_u64(data, cd_off - 24)? as usize;
        if footer_size < 24 {
            return None;
        }
        let total_size = footer_size.checked_add(8)?;
        if total_size > cd_off {
            anomalies.push(ContainerAnomaly {
                location: "apk:signing_block".into(),
                offset: (cd_off - 24) as u64,
                kind: "signing_block_size_out_of_bounds".into(),
                message: format!(
                    "signing block footer size {footer_size} exceeds cd_offset {cd_off}"
                ),
                recovery: "ignored malformed signing block".into(),
            });
            return None;
        }
        let block_start = cd_off - total_size;
        let header_size = read_u64(data, block_start)? as usize;
        if header_size != footer_size {
            anomalies.push(ContainerAnomaly {
                location: "apk:signing_block".into(),
                offset: block_start as u64,
                kind: "signing_block_size_mismatch".into(),
                message: format!("header size ({header_size}) != footer size ({footer_size})"),
                recovery: "ignored inconsistent signing block".into(),
            });
            return None;
        }
        let pairs_slice = &data[block_start + 8..cd_off - 24];
        Some((block_start, total_size, pairs_slice))
    }

    /// Computes Android APK Signature Scheme v2/v3 1 MiB chunked SHA-256 content digest across:
    /// 1) ZIP entries [0..signing_block_start]
    /// 2) Central Directory [cd_offset..eocd_offset]
    /// 3) EOCD [eocd_offset..] with its central directory offset field patched to `signing_block_start`.
    fn compute_v2_chunked_sha256(&self, signing_block_start: usize) -> Option<[u8; 32]> {
        let data = self.raw_bytes();
        let cd_start = self.central_directory_offset() as usize;
        let eocd_start = self.eocd_offset() as usize;
        if signing_block_start > cd_start || cd_start > eocd_start || eocd_start + 22 > data.len() {
            return None;
        }

        let sec1 = &data[..signing_block_start];
        let sec2 = &data[cd_start..eocd_start];
        let mut sec3 = data[eocd_start..].to_vec();
        // Patch EOCD central-directory offset field (bytes 16..20) to signing_block_start
        sec3[16..20].copy_from_slice(&(signing_block_start as u32).to_le_bytes());

        let mut chunk_digests: Vec<[u8; 32]> = Vec::new();
        for section in [sec1, sec2, &sec3[..]] {
            if section.is_empty() {
                continue;
            }
            for chunk in section.chunks(CHUNK_SIZE) {
                let mut hasher = Sha256::new();
                hasher.update([0xa5u8]);
                hasher.update((chunk.len() as u32).to_le_bytes());
                hasher.update(chunk);
                chunk_digests.push(hasher.finalize().into());
            }
        }

        let mut top = Sha256::new();
        top.update([0x5au8]);
        top.update((chunk_digests.len() as u32).to_le_bytes());
        for d in &chunk_digests {
            top.update(d);
        }
        Some(top.finalize().into())
    }

    /// Computes Android APK Signature Scheme v2/v3 1 MiB chunked SHA-512 content digest
    /// (used by ECDSA-SHA512 `0x0202`, RSASSA-PSS-SHA512 `0x0102`, RSASSA-PKCS1-v1_5-SHA512 `0x0104`).
    fn compute_v2_chunked_sha512(&self, signing_block_start: usize) -> Option<[u8; 64]> {
        let data = self.raw_bytes();
        let cd_start = self.central_directory_offset() as usize;
        let eocd_start = self.eocd_offset() as usize;
        if signing_block_start > cd_start || cd_start > eocd_start || eocd_start + 22 > data.len() {
            return None;
        }
        let sec1 = &data[..signing_block_start];
        let sec2 = &data[cd_start..eocd_start];
        let mut sec3 = data[eocd_start..].to_vec();
        sec3[16..20].copy_from_slice(&(signing_block_start as u32).to_le_bytes());

        let mut chunk_digests: Vec<[u8; 64]> = Vec::new();
        for section in [sec1, sec2, &sec3[..]] {
            if section.is_empty() {
                continue;
            }
            for chunk in section.chunks(CHUNK_SIZE) {
                let mut hasher = Sha512::new();
                hasher.update([0xa5u8]);
                hasher.update((chunk.len() as u32).to_le_bytes());
                hasher.update(chunk);
                chunk_digests.push(hasher.finalize().into());
            }
        }
        let mut top = Sha512::new();
        top.update([0x5au8]);
        top.update((chunk_digests.len() as u32).to_le_bytes());
        for d in &chunk_digests {
            top.update(d);
        }
        Some(top.finalize().into())
    }
}

fn parse_scheme_signers<F>(
    scheme: &str,
    value: &[u8],
    computed_sha256: Option<&[u8; 32]>,
    mut get_sha512: F,
    anomalies: &mut Vec<ContainerAnomaly>,
) -> Vec<SchemeSignerInfo>
where
    F: FnMut() -> Option<[u8; 64]>,
{
    let mut out = Vec::new();
    let Some((signers_seq, _)) = read_lp(value) else {
        return out;
    };
    let mut cur = signers_seq;
    let is_v3 = scheme == "v3" || scheme == "v3.1";

    while let Some((signer_bytes, rest)) = read_lp(cur) {
        cur = rest;
        let Some((signed_data, after_signed_data)) = read_lp(signer_bytes) else {
            anomalies.push(ContainerAnomaly {
                location: format!("apk:sig_{scheme}"),
                offset: 0,
                kind: "truncated_signer_block".into(),
                message: format!("truncated {scheme} signer entry"),
                recovery: "skipped malformed signer entry".into(),
            });
            continue;
        };

        // In v3/v3.1, signer has u32 min_sdk + u32 max_sdk between signed_data and signatures.
        let sigs_cursor = if is_v3 && after_signed_data.len() >= 8 {
            &after_signed_data[8..]
        } else {
            after_signed_data
        };
        let (signatures_seq, pubkey_spki_opt) = match read_lp(sigs_cursor) {
            Some((sigs, after_sigs)) => {
                let pk = read_lp(after_sigs).map(|(p, _)| p);
                (Some(sigs), pk)
            }
            None => (None, None),
        };

        let Some((digests_seq, after_digests)) = read_lp(signed_data) else {
            continue;
        };
        let Some((certs_seq, after_certs)) = read_lp(after_digests) else {
            continue;
        };

        let (min_sdk, max_sdk) = if is_v3 && after_certs.len() >= 8 {
            (
                Some(u32::from_le_bytes([
                    after_certs[0],
                    after_certs[1],
                    after_certs[2],
                    after_certs[3],
                ])),
                Some(u32::from_le_bytes([
                    after_certs[4],
                    after_certs[5],
                    after_certs[6],
                    after_certs[7],
                ])),
            )
        } else {
            (None, None)
        };

        let mut digest_algorithms = Vec::new();
        let mut verified: Option<bool> = None;

        let mut dcur = digests_seq;
        while let Some((dentry, drest)) = read_lp(dcur) {
            dcur = drest;
            if dentry.len() < 4 {
                continue;
            }
            let sig_alg = u32::from_le_bytes([dentry[0], dentry[1], dentry[2], dentry[3]]);
            let alg_name = apk_sig_algorithm_name(sig_alg);
            digest_algorithms.push(alg_name.to_string());
            if let Some((digest_bytes, _)) = read_lp(&dentry[4..]) {
                if is_chunked_sha256_alg(sig_alg)
                    && let Some(expected) = computed_sha256
                {
                    let matches = digest_bytes == expected.as_slice();
                    if !matches {
                        anomalies.push(ContainerAnomaly {
                            location: format!("apk:sig_{scheme}"),
                            offset: 0,
                            kind: "content_digest_mismatch".into(),
                            message: format!(
                                "{scheme} {alg_name} content digest mismatch (declared={}, computed={})",
                                hex_lower(digest_bytes),
                                hex_lower(expected)
                            ),
                            recovery: "reported verification failure honestly".into(),
                        });
                    }
                    verified = Some(verified.unwrap_or(true) && matches);
                } else if is_chunked_sha512_alg(sig_alg)
                    && let Some(expected) = get_sha512()
                {
                    let matches = digest_bytes == expected.as_slice();
                    if !matches {
                        anomalies.push(ContainerAnomaly {
                            location: format!("apk:sig_{scheme}"),
                            offset: 0,
                            kind: "content_digest_mismatch".into(),
                            message: format!(
                                "{scheme} {alg_name} SHA-512 content digest mismatch (declared={}, computed={})",
                                hex_lower(digest_bytes),
                                hex_lower(&expected)
                            ),
                            recovery: "reported verification failure honestly".into(),
                        });
                    }
                    verified = Some(verified.unwrap_or(true) && matches);
                }
            }
        }

        let mut certificates = Vec::new();
        let mut leaf_cert_der: Option<&[u8]> = None;
        let mut ccur = certs_seq;
        while let Some((cert_der, crest)) = read_lp(ccur) {
            ccur = crest;
            if leaf_cert_der.is_none() {
                leaf_cert_der = Some(cert_der);
            }
            if let Some(info) = parse_x509_der(cert_der) {
                certificates.push(info);
            }
        }

        // Real cryptographic RSA + ECDSA (P-256 / P-384) verification over `signed_data`
        let crypto_verified = verify_signer_crypto_signatures(
            scheme,
            signed_data,
            signatures_seq,
            pubkey_spki_opt,
            leaf_cert_der,
            anomalies,
        );

        out.push(SchemeSignerInfo {
            scheme: scheme.to_string(),
            min_sdk,
            max_sdk,
            digest_algorithms,
            content_digest_verified: verified,
            crypto_signature_verified: crypto_verified,
            certificates,
        });
    }
    out
}

fn verify_signer_crypto_signatures(
    scheme: &str,
    signed_data: &[u8],
    signatures_seq: Option<&[u8]>,
    signer_spki: Option<&[u8]>,
    leaf_cert_der: Option<&[u8]>,
    anomalies: &mut Vec<ContainerAnomaly>,
) -> Option<bool> {
    let sigs_slice = signatures_seq?;
    if sigs_slice.is_empty() {
        return None;
    }

    // Verify leaf cert SPKI matches signer public_key if both are present and non-empty
    if let (Some(cert_der), Some(spki)) = (leaf_cert_der, signer_spki)
        && !spki.is_empty()
        && let Some(cert_spki) = extract_cert_spki_full_der(cert_der)
        && cert_spki != spki
    {
        anomalies.push(ContainerAnomaly {
            location: format!("apk:sig_{scheme}"),
            offset: 0,
            kind: "pubkey_cert_mismatch".into(),
            message: format!("{scheme} signer public key does not match leaf X.509 certificate"),
            recovery: "marked cryptographic verification failed".into(),
        });
        return Some(false);
    }

    let rsa_pub = leaf_cert_der
        .and_then(extract_rsa_pubkey_from_cert_der)
        .or_else(|| signer_spki.and_then(extract_rsa_pubkey_from_spki_der));
    let ec_pub = leaf_cert_der
        .and_then(extract_ec_pubkey_from_cert_der)
        .or_else(|| signer_spki.and_then(extract_ec_pubkey_from_spki_der));

    if rsa_pub.is_none() && ec_pub.is_none() {
        return None;
    }

    let mut any_checked = false;
    let mut all_ok = true;
    let mut cur = sigs_slice;
    while let Some((entry, rest)) = read_lp(cur) {
        cur = rest;
        if entry.len() < 4 {
            continue;
        }
        let sig_alg = u32::from_le_bytes([entry[0], entry[1], entry[2], entry[3]]);
        let Some((sig_bytes, _)) = read_lp(&entry[4..]) else {
            continue;
        };
        let ok = match sig_alg {
            0x0101 => rsa_pub
                .as_ref()
                .map(|(n, e)| verify_rsa_pss(n, e, sig_bytes, signed_data, RsaHashAlg::Sha256)),
            0x0102 => rsa_pub
                .as_ref()
                .map(|(n, e)| verify_rsa_pss(n, e, sig_bytes, signed_data, RsaHashAlg::Sha512)),
            0x0103 => rsa_pub.as_ref().map(|(n, e)| {
                verify_rsa_pkcs1v15(n, e, sig_bytes, signed_data, RsaHashAlg::Sha256)
            }),
            0x0104 => rsa_pub.as_ref().map(|(n, e)| {
                verify_rsa_pkcs1v15(n, e, sig_bytes, signed_data, RsaHashAlg::Sha512)
            }),
            0x0201 => ec_pub.as_ref().map(|(curve, pub_sec1)| {
                verify_ecdsa_der(*curve, pub_sec1, sig_bytes, signed_data, RsaHashAlg::Sha256)
            }),
            0x0202 => ec_pub.as_ref().map(|(curve, pub_sec1)| {
                verify_ecdsa_der(*curve, pub_sec1, sig_bytes, signed_data, RsaHashAlg::Sha512)
            }),
            _ => None,
        };
        if let Some(passed) = ok {
            any_checked = true;
            if !passed {
                all_ok = false;
                anomalies.push(ContainerAnomaly {
                    location: format!("apk:sig_{scheme}"),
                    offset: 0,
                    kind: "crypto_signature_invalid".into(),
                    message: format!(
                        "{scheme} {} cryptographic signature verification FAILED",
                        apk_sig_algorithm_name(sig_alg)
                    ),
                    recovery: "reported cryptographic verification failure honestly".into(),
                });
            }
        }
    }
    any_checked.then_some(all_ok)
}

fn read_lp(input: &[u8]) -> Option<(&[u8], &[u8])> {
    if input.len() < 4 {
        return None;
    }
    let len = u32::from_le_bytes([input[0], input[1], input[2], input[3]]) as usize;
    let end = 4usize.checked_add(len)?;
    if end > input.len() {
        return None;
    }
    Some((&input[4..end], &input[end..]))
}

fn is_chunked_sha256_alg(id: u32) -> bool {
    matches!(id, 0x0101 | 0x0103 | 0x0201 | 0x0301)
}

fn is_chunked_sha512_alg(id: u32) -> bool {
    matches!(id, 0x0102 | 0x0104 | 0x0202)
}

fn apk_sig_algorithm_name(id: u32) -> &'static str {
    match id {
        0x0101 => "RSASSA-PSS-SHA256",
        0x0102 => "RSASSA-PSS-SHA512",
        0x0103 => "RSASSA-PKCS1-v1_5-SHA256",
        0x0104 => "RSASSA-PKCS1-v1_5-SHA512",
        0x0201 => "ECDSA-SHA256",
        0x0202 => "ECDSA-SHA512",
        0x0301 => "DSA-SHA256",
        0x0421 => "VERITY-RSA-PKCS1-v1_5-SHA256",
        0x0423 => "VERITY-ECDSA-SHA256",
        0x0425 => "VERITY-DSA-SHA256",
        _ => "UNKNOWN",
    }
}

#[inline]
fn read_u32(data: &[u8], off: usize) -> Option<u32> {
    data.get(off..off + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

#[inline]
fn read_u64(data: &[u8], off: usize) -> Option<u64> {
    data.get(off..off + 8)
        .map(|b| u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_v2_and_v1_signatures_and_detects_tampering() {
        let valid = fe_fixtures::minimal_valid_apk();
        let archive = ApkArchive::from_bytes(valid.clone()).expect("open signed apk");
        let report = archive.inspect_signatures();

        assert!(report.schemes_present.contains(&"v2".to_string()));
        assert!(report.schemes_present.contains(&"v1".to_string()));
        assert_eq!(report.content_digest_verified, Some(true));
        assert_eq!(report.signers.len(), 1);
        assert_eq!(report.signers[0].certificates.len(), 1);
        assert!(
            report.signers[0].certificates[0]
                .subject
                .contains("CN=FE Demo Signer")
        );
        assert_eq!(report.v1.certificates.len(), 1);
        assert!(report.anomalies.is_empty());

        // Flip 1 byte in the ZIP payload area -> v2 chunked SHA-256 digest must detect tampering!
        let mut tampered = valid;
        tampered[40] ^= 0x01;
        let bad_archive = ApkArchive::from_bytes(tampered).expect("open tampered apk");
        let bad_report = bad_archive.inspect_signatures();
        assert_eq!(bad_report.content_digest_verified, Some(false));
        assert!(
            bad_report
                .anomalies
                .iter()
                .any(|a| a.kind == "content_digest_mismatch")
        );
    }
}
