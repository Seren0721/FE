//! Pure-Rust Android KeyStore loader for Java KeyStore (`.jks`) and PKCS#12 (`.p12` / `.pfx`),
//! plus unified `SigningKey` abstraction over RSA and NIST ECDSA (P-256 / P-384).
//!
//! Zero external crypto crates or JDK `keytool` dependency — supports:
//! - Unified `SigningKey` (RSA PKCS#1/PKCS#8 + ECDSA P-256/P-384 SEC1/PKCS#8)
//! - Java KeyStore v1/v2 (`.jks`, magic `0xfeedfeed`, SHA-1 store MAC + Sun `KeyProtector` SHA-1 XOR)
//! - PKCS#12 / PFX (`.p12` / `.pfx`, RFC 7292, definite & BER indefinite-length TLV):
//!   - PBES2 (`id-PBKDF2` with HMAC-SHA1/SHA256/SHA384/SHA512 + AES-128/192/256-CBC & 3DES-CBC)
//!   - PKCS#12 PBES1 (`pbeWithSHAAnd3-KeyTripleDES-CBC`, `pbeWithSHAAnd2-KeyTripleDES-CBC`,
//!     `pbeWithSHAAnd40BitRC2-CBC`, `pbeWithSHAAnd128BitRC2-CBC`)

use crate::ContainerError;
use crate::ec_crypto::{EcCurve, EcPrivateKey, build_pkcs7_ecdsa_signed_data_der};
use crate::rsa_crypto::{
    BigUint, RsaHashAlg, RsaPrivateKey, build_pkcs7_signed_data_der, decode_pem_first_block,
    der_wrap, extract_cert_spki_full_der, fill_os_random, load_or_create_signing_identity,
    read_der_tlv,
};
use crate::x509::sha1_digest;
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::fs;
use std::path::Path;

// ============================= Unified SigningKey =============================

/// Unified private signing key supporting both RSA and NIST ECDSA (P-256 / P-384).
#[derive(Debug, Clone)]
pub enum SigningKey {
    Rsa(RsaPrivateKey),
    Ec(EcPrivateKey),
}

impl SigningKey {
    /// Parses an unencrypted private key from DER (PKCS#8 `PrivateKeyInfo`, PKCS#1 RSA, or SEC1 EC).
    pub fn from_der(der: &[u8]) -> Result<Self, ContainerError> {
        // Inspect PKCS#8 PrivateKeyInfo AlgorithmIdentifier OID first when present
        if let Some(seq) = read_der_tlv(der)
            && seq.tag == 0x30
            && let Some(ver) = read_der_tlv(seq.content)
            && let Some(alg) = read_der_tlv(ver.rest)
            && alg.tag == 0x30
            && let Some(oid) = read_der_tlv(alg.content)
            && oid.tag == 0x06
        {
            // rsaEncryption: 1.2.840.113549.1.1.1
            if oid.content == [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01] {
                return Ok(SigningKey::Rsa(RsaPrivateKey::from_der(der)?));
            }
            // id-ecPublicKey: 1.2.840.10045.2.1
            if oid.content == [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01] {
                return Ok(SigningKey::Ec(EcPrivateKey::from_der(der)?));
            }
        }
        if let Ok(rsa) = RsaPrivateKey::from_der(der) {
            return Ok(SigningKey::Rsa(rsa));
        }
        if let Ok(ec) = EcPrivateKey::from_der(der) {
            return Ok(SigningKey::Ec(ec));
        }
        Err(ContainerError::InvalidArchive(
            "unsupported or malformed private key DER (expected RSA or EC P-256/P-384)".into(),
        ))
    }

    /// Parses an unencrypted RSA or EC private key from PEM.
    pub fn from_pem(pem: &str) -> Result<Self, ContainerError> {
        let der = decode_pem_first_block(pem)
            .ok_or_else(|| ContainerError::InvalidArchive("invalid PEM private key".into()))?;
        Self::from_der(&der)
    }

    pub fn public_key_spki_der(&self) -> Vec<u8> {
        match self {
            SigningKey::Rsa(k) => k.public_key_spki_der(),
            SigningKey::Ec(k) => k.public_key_spki_der(),
        }
    }

    pub fn apk_v2_sig_alg_id(&self) -> u32 {
        match self {
            SigningKey::Rsa(_) => 0x0103, // RSASSA-PKCS1-v1_5 with SHA2-256
            SigningKey::Ec(ec) => match ec.curve {
                EcCurve::P256 => 0x0201, // ECDSA with SHA2-256
                EcCurve::P384 => 0x0202, // ECDSA with SHA2-512
            },
        }
    }

    pub fn apk_v2_digest_alg_id(&self) -> u32 {
        match self {
            SigningKey::Rsa(_) => 0x0103,
            SigningKey::Ec(ec) => match ec.curve {
                EcCurve::P256 => 0x0201, // chunked SHA2-256
                EcCurve::P384 => 0x0202, // chunked SHA2-512
            },
        }
    }

    pub fn uses_sha512_v2_digest(&self) -> bool {
        matches!(self, SigningKey::Ec(ec) if ec.curve == EcCurve::P384)
    }

    pub fn sign_v2_signed_data(&self, signed_data: &[u8]) -> Result<Vec<u8>, ContainerError> {
        match self {
            SigningKey::Rsa(k) => k.sign_pkcs1v15(signed_data, RsaHashAlg::Sha256),
            SigningKey::Ec(k) => {
                let hash = match k.curve {
                    EcCurve::P256 => RsaHashAlg::Sha256,
                    EcCurve::P384 => RsaHashAlg::Sha512,
                };
                k.sign_der(signed_data, hash)
            }
        }
    }

    pub fn build_v1_cert_block_and_name(
        &self,
        cert_der: &[u8],
        sf_bytes: &[u8],
    ) -> Result<(&'static str, Vec<u8>), ContainerError> {
        match self {
            SigningKey::Rsa(k) => Ok((
                "META-INF/CERT.RSA",
                build_pkcs7_signed_data_der(cert_der, sf_bytes, k)?,
            )),
            SigningKey::Ec(k) => Ok((
                "META-INF/CERT.EC",
                build_pkcs7_ecdsa_signed_data_der(cert_der, sf_bytes, k)?,
            )),
        }
    }

    pub fn algorithm_label(&self) -> &'static str {
        match self {
            SigningKey::Rsa(_) => "RSA",
            SigningKey::Ec(ec) => match ec.curve {
                EcCurve::P256 => "EC-P256",
                EcCurve::P384 => "EC-P384",
            },
        }
    }
}

/// Loaded signing credentials returned by [`load_signing_identity_unified`].
#[derive(Debug, Clone)]
pub struct LoadedSigningIdentity {
    pub key: SigningKey,
    pub cert_der: Vec<u8>,
    pub source_label: String,
    pub alias: Option<String>,
}

/// Options for resolving a signing identity from KeyStore (`.jks`/`.p12`), PEM `--key`/`--cert`,
/// or the local auto-generated debug key.
#[derive(Debug, Clone, Default)]
pub struct SigningIdentityRequest<'a> {
    pub ks_path: Option<&'a Path>,
    pub ks_pass: Option<&'a str>,
    pub ks_alias: Option<&'a str>,
    pub key_pass: Option<&'a str>,
    pub key_path: Option<&'a Path>,
    pub cert_path: Option<&'a Path>,
}

/// Loads signing credentials from `.jks`/`.p12`/`.pfx`, PEM `--key`+`--cert`, or local debug key.
pub fn load_signing_identity_unified(
    req: &SigningIdentityRequest<'_>,
    cache_dir: &Path,
) -> Result<LoadedSigningIdentity, ContainerError> {
    if let Some(ks_path) = req.ks_path {
        let store_pass = req.ks_pass.unwrap_or("");
        let key_pass = req.key_pass.unwrap_or(store_pass);
        return load_keystore_identity(ks_path, store_pass, key_pass, req.ks_alias);
    }

    if let (Some(kp), Some(cp)) = (req.key_path, req.cert_path) {
        let key_text = fs::read_to_string(kp)?;
        let key = SigningKey::from_pem(&key_text)?;
        let cert_raw = fs::read(cp)?;
        let cert_der = if cert_raw.starts_with(b"-----BEGIN") {
            let text = std::str::from_utf8(&cert_raw)
                .map_err(|_| ContainerError::InvalidArchive("invalid UTF-8 cert PEM".into()))?;
            decode_pem_first_block(text)
                .ok_or_else(|| ContainerError::InvalidArchive("invalid X.509 PEM cert".into()))?
        } else {
            cert_raw
        };
        return Ok(LoadedSigningIdentity {
            key,
            cert_der,
            source_label: kp.display().to_string(),
            alias: None,
        });
    }

    if req.key_path.is_some() || req.cert_path.is_some() {
        return Err(ContainerError::InvalidArchive(
            "both --key and --cert must be supplied together (or use --ks, or omit all for local FE debug key)"
                .into(),
        ));
    }

    let (rsa, cert_der, source_label) = load_or_create_signing_identity(None, None, cache_dir)?;
    Ok(LoadedSigningIdentity {
        key: SigningKey::Rsa(rsa),
        cert_der,
        source_label,
        alias: Some("fe-debug".into()),
    })
}

/// Loads a private key + leaf X.509 certificate from a `.jks` or `.p12`/`.pfx` file.
pub fn load_keystore_identity(
    path: &Path,
    store_pass: &str,
    key_pass: &str,
    alias: Option<&str>,
) -> Result<LoadedSigningIdentity, ContainerError> {
    let raw = fs::read(path)?;
    let (key, cert_der, resolved_alias) =
        load_keystore_from_bytes(&raw, store_pass, key_pass, alias)?;
    Ok(LoadedSigningIdentity {
        key,
        cert_der,
        source_label: path.display().to_string(),
        alias: resolved_alias,
    })
}

/// Auto-detects JKS (`0xfeedfeed`) vs PKCS#12 (`0x30` ASN.1 SEQUENCE) from raw keystore bytes.
pub fn load_keystore_from_bytes(
    data: &[u8],
    store_pass: &str,
    key_pass: &str,
    alias: Option<&str>,
) -> Result<(SigningKey, Vec<u8>, Option<String>), ContainerError> {
    if data.len() >= 4 && data[0..4] == [0xfe, 0xed, 0xfe, 0xed] {
        return parse_jks(data, store_pass, key_pass, alias);
    }
    if data.first() == Some(&0x30) {
        return parse_pkcs12(data, store_pass, key_pass, alias);
    }
    Err(ContainerError::InvalidArchive(
        "unrecognized keystore format (expected Java .jks magic 0xfeedfeed or PKCS#12 .p12/.pfx ASN.1)"
            .into(),
    ))
}

// ============================= Java KeyStore (.jks) Parser =============================

const OID_SUN_KEY_PROTECTOR: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x2a, 0x02, 0x11, 0x01, 0x01];

fn password_to_utf16be(pass: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(pass.len() * 2);
    for u in pass.encode_utf16() {
        out.extend_from_slice(&u.to_be_bytes());
    }
    out
}

fn parse_jks(
    data: &[u8],
    store_pass: &str,
    key_pass: &str,
    want_alias: Option<&str>,
) -> Result<(SigningKey, Vec<u8>, Option<String>), ContainerError> {
    if data.len() < 32 {
        return Err(ContainerError::InvalidArchive(
            "JKS keystore too short".into(),
        ));
    }
    let magic = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    if magic != 0xfeed_feed {
        return Err(ContainerError::InvalidArchive(
            "invalid JKS magic header".into(),
        ));
    }
    let version = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
    if version != 1 && version != 2 {
        return Err(ContainerError::InvalidArchive(format!(
            "unsupported JKS version {version}"
        )));
    }

    // Verify trailing 20-byte JKS SHA-1 integrity MAC: SHA1(utf16be(storepass) || "Mighty Aphrodite" || body)
    let body_len = data.len() - 20;
    let body = &data[..body_len];
    let expected_mac = &data[body_len..];
    let mut mac_input = password_to_utf16be(store_pass);
    mac_input.extend_from_slice(b"Mighty Aphrodite");
    mac_input.extend_from_slice(body);
    let computed_mac = sha1_digest(&mac_input);
    if computed_mac.as_slice() != expected_mac {
        return Err(ContainerError::InvalidArchive(
            "JKS keystore integrity check failed (incorrect --ks-pass password or corrupted file)"
                .into(),
        ));
    }

    let mut cur = 8usize;
    let count = read_be_u32(body, &mut cur)?;
    let mut key_entries: Vec<(String, Vec<u8>, Vec<Vec<u8>>)> = Vec::new();

    for _ in 0..count {
        let tag = read_be_u32(body, &mut cur)?;
        let entry_alias = read_jks_utf(body, &mut cur)?;
        let _timestamp = read_be_u64(body, &mut cur)?;
        match tag {
            1 => {
                // PrivateKeyEntry
                let enc_len = read_be_u32(body, &mut cur)? as usize;
                let enc_bytes = read_slice(body, &mut cur, enc_len)?.to_vec();
                let cert_count = read_be_u32(body, &mut cur)?;
                let mut certs = Vec::with_capacity(cert_count as usize);
                for _ in 0..cert_count {
                    if version == 2 {
                        let _cert_type = read_jks_utf(body, &mut cur)?;
                    }
                    let clen = read_be_u32(body, &mut cur)? as usize;
                    let cbytes = read_slice(body, &mut cur, clen)?.to_vec();
                    certs.push(cbytes);
                }
                key_entries.push((entry_alias, enc_bytes, certs));
            }
            2 => {
                // TrustedCertificateEntry — skip
                if version == 2 {
                    let _cert_type = read_jks_utf(body, &mut cur)?;
                }
                let clen = read_be_u32(body, &mut cur)? as usize;
                let _ = read_slice(body, &mut cur, clen)?;
            }
            other => {
                return Err(ContainerError::InvalidArchive(format!(
                    "unknown JKS entry tag {other}"
                )));
            }
        }
    }

    if key_entries.is_empty() {
        return Err(ContainerError::InvalidArchive(
            "JKS keystore contains no PrivateKeyEntry".into(),
        ));
    }

    let selected = if let Some(target) = want_alias {
        key_entries
            .into_iter()
            .find(|(a, _, _)| a.eq_ignore_ascii_case(target))
            .ok_or_else(|| {
                ContainerError::InvalidArchive(format!(
                    "alias '{target}' not found in JKS keystore"
                ))
            })?
    } else {
        key_entries.into_iter().next().unwrap()
    };

    let (resolved_alias, enc_pki_der, certs) = selected;
    let cert_der = certs.into_iter().next().ok_or_else(|| {
        ContainerError::InvalidArchive(format!(
            "JKS private key entry '{resolved_alias}' has no X.509 certificate chain"
        ))
    })?;

    // Decrypt EncryptedPrivateKeyInfo using Sun KeyProtector (or PBES2/PBES1 if wrapped differently)
    let plain_pkcs8 = decrypt_jks_encrypted_private_key_info(&enc_pki_der, key_pass)?;
    let key = SigningKey::from_der(&plain_pkcs8)?;
    Ok((key, cert_der, Some(resolved_alias)))
}

fn decrypt_jks_encrypted_private_key_info(
    enc_pki_der: &[u8],
    key_pass: &str,
) -> Result<Vec<u8>, ContainerError> {
    let seq = read_der_tlv(enc_pki_der)
        .filter(|t| t.tag == 0x30)
        .ok_or_else(|| {
            ContainerError::InvalidArchive("invalid JKS EncryptedPrivateKeyInfo SEQUENCE".into())
        })?;
    let alg = read_der_tlv(seq.content)
        .filter(|t| t.tag == 0x30)
        .ok_or_else(|| {
            ContainerError::InvalidArchive("missing JKS EncryptedPrivateKeyInfo AlgId".into())
        })?;
    let oct = read_der_tlv(alg.rest)
        .filter(|t| t.tag == 0x04)
        .ok_or_else(|| {
            ContainerError::InvalidArchive("missing JKS EncryptedPrivateKeyInfo payload".into())
        })?;
    let oid = read_der_tlv(alg.content)
        .filter(|t| t.tag == 0x06)
        .ok_or_else(|| ContainerError::InvalidArchive("missing JKS protection OID".into()))?;

    if oid.content != OID_SUN_KEY_PROTECTOR {
        // Fallback: try standard PKCS#8 PBE decryption
        return decrypt_pkcs_pbe(alg.content, oct.content, key_pass);
    }

    let protected = oct.content;
    if protected.len() < 41 {
        return Err(ContainerError::InvalidArchive(
            "JKS KeyProtector payload too short".into(),
        ));
    }
    let salt = &protected[..20];
    let encr_key = &protected[20..protected.len() - 20];
    let check = &protected[protected.len() - 20..];

    let pw = password_to_utf16be(key_pass);
    let mut digest = salt.to_vec();
    let mut plain = Vec::with_capacity(encr_key.len());
    let mut offset = 0usize;
    while offset < encr_key.len() {
        let mut h_in = Vec::with_capacity(pw.len() + digest.len());
        h_in.extend_from_slice(&pw);
        h_in.extend_from_slice(&digest);
        digest = sha1_digest(&h_in).to_vec();
        let take = (encr_key.len() - offset).min(20);
        for i in 0..take {
            plain.push(encr_key[offset + i] ^ digest[i]);
        }
        offset += take;
    }

    let mut verify_in = Vec::with_capacity(pw.len() + plain.len());
    verify_in.extend_from_slice(&pw);
    verify_in.extend_from_slice(&plain);
    if sha1_digest(&verify_in).as_slice() != check {
        return Err(ContainerError::InvalidArchive(
            "JKS private key decryption failed (incorrect --key-pass password)".into(),
        ));
    }
    Ok(plain)
}

fn read_be_u32(buf: &[u8], cur: &mut usize) -> Result<u32, ContainerError> {
    let s = read_slice(buf, cur, 4)?;
    Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_be_u64(buf: &[u8], cur: &mut usize) -> Result<u64, ContainerError> {
    let s = read_slice(buf, cur, 8)?;
    Ok(u64::from_be_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn read_jks_utf(buf: &[u8], cur: &mut usize) -> Result<String, ContainerError> {
    let s = read_slice(buf, cur, 2)?;
    let len = u16::from_be_bytes([s[0], s[1]]) as usize;
    let raw = read_slice(buf, cur, len)?;
    Ok(String::from_utf8_lossy(raw).into_owned())
}

fn read_slice<'a>(buf: &'a [u8], cur: &mut usize, len: usize) -> Result<&'a [u8], ContainerError> {
    let end = cur
        .checked_add(len)
        .ok_or_else(|| ContainerError::InvalidArchive("JKS offset overflow".into()))?;
    if end > buf.len() {
        return Err(ContainerError::InvalidArchive(
            "truncated JKS keystore".into(),
        ));
    }
    let slice = &buf[*cur..end];
    *cur = end;
    Ok(slice)
}

// ============================= PKCS#12 (.p12 / .pfx) Parser =============================

// Standard PKCS#7 / PKCS#12 / PKCS#5 OIDs (DER value bytes without tag/len)
const OID_PKCS7_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];
const OID_PKCS7_ENCRYPTED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x06];
const OID_BAG_KEY: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x0a, 0x01, 0x01,
];
const OID_BAG_SHROUDED_KEY: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x0a, 0x01, 0x02,
];
const OID_BAG_CERT: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x0a, 0x01, 0x03,
];
const OID_BAG_SAFE_CONTENTS: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x0a, 0x01, 0x06,
];
const OID_ATTR_FRIENDLY_NAME: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x14];
const OID_ATTR_LOCAL_KEY_ID: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x15];
const OID_CERT_X509: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x16, 0x01];

const OID_PBES2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d];
const OID_PBKDF2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c];
const OID_HMAC_SHA1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x07];
const OID_HMAC_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09];
const OID_HMAC_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x0a];
const OID_HMAC_SHA512: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x0b];

const OID_AES128_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02];
const OID_AES192_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x16];
const OID_AES256_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a];
const OID_DES_EDE3_CBC: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x03, 0x07];

const OID_PBE_SHA1_3DES_3KEY: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01, 0x03];
const OID_PBE_SHA1_3DES_2KEY: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01, 0x04];
const OID_PBE_SHA1_RC2_128: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01, 0x05];
const OID_PBE_SHA1_RC2_40: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01, 0x06];

#[derive(Clone, Copy)]
struct BerTlv<'a> {
    tag: u8,
    content: &'a [u8],
    rest: &'a [u8],
}

/// Parses both definite-length DER and indefinite-length (`0x80 ... 0x00 0x00`) BER TLVs,
/// which OpenSSL and Java `keytool` commonly emit in PKCS#12 files.
fn read_ber_tlv(input: &[u8]) -> Option<BerTlv<'_>> {
    let &tag = input.first()?;
    let &lb = input.get(1)?;
    if lb == 0x80 {
        // Indefinite length: only valid for constructed tags (bit 5 set)
        if (tag & 0x20) == 0 {
            return None;
        }
        let body_start = 2usize;
        let mut cur = &input[body_start..];
        let mut content_len = 0usize;
        loop {
            if cur.len() < 2 {
                return None;
            }
            if cur[0] == 0x00 && cur[1] == 0x00 {
                return Some(BerTlv {
                    tag,
                    content: &input[body_start..body_start + content_len],
                    rest: &cur[2..],
                });
            }
            let child = read_ber_tlv(cur)?;
            let consumed = cur.len() - child.rest.len();
            content_len += consumed;
            cur = child.rest;
        }
    }

    let (len, hdr) = if (lb & 0x80) == 0 {
        (lb as usize, 2usize)
    } else {
        let cnt = (lb & 0x7f) as usize;
        if cnt == 0 || cnt > 4 || input.len() < 2 + cnt {
            return None;
        }
        let mut l = 0usize;
        for &b in &input[2..2 + cnt] {
            l = (l << 8) | (b as usize);
        }
        (l, 2 + cnt)
    };
    let end = hdr.checked_add(len)?;
    if end > input.len() {
        return None;
    }
    Some(BerTlv {
        tag,
        content: &input[hdr..end],
        rest: &input[end..],
    })
}

/// Extracts raw byte content from a primitive OCTET STRING (`0x04`), implicit `[0]` primitive
/// (`0x80`), or constructed BER OCTET STRING (`0x24` / `0xa0` chunks).
fn extract_ber_octet_bytes(tlv: BerTlv<'_>) -> Option<Vec<u8>> {
    if tlv.tag == 0x04 || tlv.tag == 0x80 {
        return Some(tlv.content.to_vec());
    }
    if (tlv.tag & 0x20) != 0 {
        let mut out = Vec::new();
        let mut cur = tlv.content;
        while !cur.is_empty() {
            let child = read_ber_tlv(cur)?;
            out.extend_from_slice(&extract_ber_octet_bytes(child)?);
            cur = child.rest;
        }
        return Some(out);
    }
    None
}

struct ExtractedKey {
    key: SigningKey,
    alias: Option<String>,
    local_key_id: Option<Vec<u8>>,
}

struct ExtractedCert {
    der: Vec<u8>,
    alias: Option<String>,
    local_key_id: Option<Vec<u8>>,
}

fn parse_pkcs12(
    data: &[u8],
    store_pass: &str,
    key_pass: &str,
    want_alias: Option<&str>,
) -> Result<(SigningKey, Vec<u8>, Option<String>), ContainerError> {
    let pfx = read_ber_tlv(data)
        .filter(|t| t.tag == 0x30)
        .ok_or_else(|| ContainerError::InvalidArchive("invalid PKCS#12 PFX SEQUENCE".into()))?;
    let ver = read_ber_tlv(pfx.content)
        .filter(|t| t.tag == 0x02)
        .ok_or_else(|| ContainerError::InvalidArchive("missing PKCS#12 version".into()))?;
    let auth_safe = read_ber_tlv(ver.rest)
        .filter(|t| t.tag == 0x30)
        .ok_or_else(|| ContainerError::InvalidArchive("missing PKCS#12 authSafe".into()))?;

    let content_type = read_ber_tlv(auth_safe.content)
        .filter(|t| t.tag == 0x06)
        .ok_or_else(|| ContainerError::InvalidArchive("missing authSafe contentType OID".into()))?;
    if content_type.content != OID_PKCS7_DATA {
        return Err(ContainerError::InvalidArchive(
            "unsupported PKCS#12 authSafe type (expected pkcs7-data)".into(),
        ));
    }
    let explicit_0 = read_ber_tlv(content_type.rest)
        .filter(|t| t.tag == 0xa0)
        .ok_or_else(|| ContainerError::InvalidArchive("missing authSafe [0] content".into()))?;
    let oct_tlv = read_ber_tlv(explicit_0.content)
        .ok_or_else(|| ContainerError::InvalidArchive("missing authSafe OCTET STRING".into()))?;
    let auth_safe_bytes = extract_ber_octet_bytes(oct_tlv)
        .ok_or_else(|| ContainerError::InvalidArchive("malformed authSafe OCTET STRING".into()))?;

    let safe_seq = read_ber_tlv(&auth_safe_bytes)
        .filter(|t| t.tag == 0x30)
        .ok_or_else(|| {
            ContainerError::InvalidArchive("invalid PKCS#12 AuthenticatedSafe SEQUENCE".into())
        })?;

    let mut keys = Vec::new();
    let mut certs = Vec::new();

    let mut cur = safe_seq.content;
    while !cur.is_empty() {
        let ci = read_ber_tlv(cur).filter(|t| t.tag == 0x30).ok_or_else(|| {
            ContainerError::InvalidArchive("malformed ContentInfo inside PKCS#12".into())
        })?;
        cur = ci.rest;

        let oid = read_ber_tlv(ci.content)
            .filter(|t| t.tag == 0x06)
            .ok_or_else(|| {
                ContainerError::InvalidArchive("missing ContentInfo OID in PKCS#12".into())
            })?;
        let wrapped = match read_ber_tlv(oid.rest).filter(|t| t.tag == 0xa0) {
            Some(w) => w,
            None => continue,
        };

        if oid.content == OID_PKCS7_DATA {
            if let Some(oct) = read_ber_tlv(wrapped.content)
                && let Some(bytes) = extract_ber_octet_bytes(oct)
            {
                collect_safe_contents(&bytes, store_pass, key_pass, &mut keys, &mut certs)?;
            }
        } else if oid.content == OID_PKCS7_ENCRYPTED_DATA {
            let enc_data = read_ber_tlv(wrapped.content)
                .filter(|t| t.tag == 0x30)
                .ok_or_else(|| {
                    ContainerError::InvalidArchive("malformed pkcs7-encryptedData".into())
                })?;
            let _enc_ver = read_ber_tlv(enc_data.content).ok_or_else(|| {
                ContainerError::InvalidArchive("missing EncryptedData version".into())
            })?;
            let eci = read_ber_tlv(_enc_ver.rest)
                .filter(|t| t.tag == 0x30)
                .ok_or_else(|| {
                    ContainerError::InvalidArchive("missing EncryptedContentInfo".into())
                })?;
            let _inner_oid = read_ber_tlv(eci.content).ok_or_else(|| {
                ContainerError::InvalidArchive("missing EncryptedContentInfo OID".into())
            })?;
            let alg_id = read_ber_tlv(_inner_oid.rest)
                .filter(|t| t.tag == 0x30)
                .ok_or_else(|| {
                    ContainerError::InvalidArchive("missing EncryptedContentInfo AlgId".into())
                })?;
            let Some(enc_content_tlv) = read_ber_tlv(alg_id.rest) else {
                continue;
            };
            let ciphertext = extract_ber_octet_bytes(enc_content_tlv).ok_or_else(|| {
                ContainerError::InvalidArchive("malformed PKCS#12 encryptedContent".into())
            })?;
            let plaintext = decrypt_pkcs_pbe(alg_id.content, &ciphertext, store_pass)?;
            collect_safe_contents(&plaintext, store_pass, key_pass, &mut keys, &mut certs)?;
        }
    }

    if keys.is_empty() {
        return Err(ContainerError::InvalidArchive(
            "PKCS#12 keystore contains no readable RSA or EC private key".into(),
        ));
    }

    let chosen_key = if let Some(target) = want_alias {
        keys.into_iter()
            .find(|k| {
                k.alias
                    .as_deref()
                    .is_some_and(|a| a.eq_ignore_ascii_case(target))
            })
            .ok_or_else(|| {
                ContainerError::InvalidArchive(format!(
                    "alias '{target}' not found in PKCS#12 keystore"
                ))
            })?
    } else {
        keys.into_iter().next().unwrap()
    };

    // Match leaf X.509 certificate: 1) SPKI exact equality, 2) localKeyId, 3) alias, 4) first cert
    let key_spki = chosen_key.key.public_key_spki_der();
    let matched_cert = certs
        .iter()
        .find(|c| extract_cert_spki_full_der(&c.der) == Some(key_spki.as_slice()))
        .or_else(|| {
            chosen_key.local_key_id.as_ref().and_then(|id| {
                certs
                    .iter()
                    .find(|c| c.local_key_id.as_deref() == Some(id.as_slice()))
            })
        })
        .or_else(|| {
            chosen_key.alias.as_deref().and_then(|al| {
                certs.iter().find(|c| {
                    c.alias
                        .as_deref()
                        .is_some_and(|a| a.eq_ignore_ascii_case(al))
                })
            })
        })
        .or_else(|| certs.first())
        .ok_or_else(|| {
            ContainerError::InvalidArchive(
                "PKCS#12 keystore contains a private key but no X.509 certificate".into(),
            )
        })?;

    let resolved_alias = chosen_key.alias.or_else(|| matched_cert.alias.clone());
    Ok((chosen_key.key, matched_cert.der.clone(), resolved_alias))
}

fn collect_safe_contents(
    bytes: &[u8],
    store_pass: &str,
    key_pass: &str,
    keys: &mut Vec<ExtractedKey>,
    certs: &mut Vec<ExtractedCert>,
) -> Result<(), ContainerError> {
    let seq = read_ber_tlv(bytes)
        .filter(|t| t.tag == 0x30)
        .ok_or_else(|| {
            ContainerError::InvalidArchive(
                "failed to decode PKCS#12 SafeContents (incorrect password or unsupported cipher)"
                    .into(),
            )
        })?;
    let mut cur = seq.content;
    while !cur.is_empty() {
        let bag = read_ber_tlv(cur)
            .filter(|t| t.tag == 0x30)
            .ok_or_else(|| ContainerError::InvalidArchive("malformed PKCS#12 SafeBag".into()))?;
        cur = bag.rest;

        let bag_id = read_ber_tlv(bag.content)
            .filter(|t| t.tag == 0x06)
            .ok_or_else(|| ContainerError::InvalidArchive("missing SafeBag OID".into()))?;
        let bag_val = read_ber_tlv(bag_id.rest)
            .filter(|t| t.tag == 0xa0)
            .ok_or_else(|| ContainerError::InvalidArchive("missing SafeBag [0] value".into()))?;
        let (alias, local_key_id) = parse_bag_attributes(bag_val.rest);

        if bag_id.content == OID_BAG_SHROUDED_KEY {
            let epki = read_ber_tlv(bag_val.content)
                .filter(|t| t.tag == 0x30)
                .ok_or_else(|| {
                    ContainerError::InvalidArchive("malformed pkcs8ShroudedKeyBag".into())
                })?;
            let alg = read_ber_tlv(epki.content)
                .filter(|t| t.tag == 0x30)
                .ok_or_else(|| {
                    ContainerError::InvalidArchive("missing shrouded key AlgId".into())
                })?;
            let oct = read_ber_tlv(alg.rest).ok_or_else(|| {
                ContainerError::InvalidArchive("missing shrouded key OCTET STRING".into())
            })?;
            let cipher = extract_ber_octet_bytes(oct).ok_or_else(|| {
                ContainerError::InvalidArchive("malformed shrouded key OCTET STRING".into())
            })?;
            let plain = decrypt_pkcs_pbe(alg.content, &cipher, key_pass)
                .or_else(|_| decrypt_pkcs_pbe(alg.content, &cipher, store_pass))?;
            let key = SigningKey::from_der(&plain)?;
            keys.push(ExtractedKey {
                key,
                alias,
                local_key_id,
            });
        } else if bag_id.content == OID_BAG_KEY {
            let key = SigningKey::from_der(bag_val.content)?;
            keys.push(ExtractedKey {
                key,
                alias,
                local_key_id,
            });
        } else if bag_id.content == OID_BAG_CERT {
            if let Some(cbag) = read_ber_tlv(bag_val.content).filter(|t| t.tag == 0x30)
                && let Some(cid) = read_ber_tlv(cbag.content).filter(|t| t.tag == 0x06)
                && cid.content == OID_CERT_X509
                && let Some(cwrap) = read_ber_tlv(cid.rest).filter(|t| t.tag == 0xa0)
                && let Some(coct) = read_ber_tlv(cwrap.content)
                && let Some(der) = extract_ber_octet_bytes(coct)
            {
                certs.push(ExtractedCert {
                    der,
                    alias,
                    local_key_id,
                });
            }
        } else if bag_id.content == OID_BAG_SAFE_CONTENTS {
            collect_safe_contents(bag_val.content, store_pass, key_pass, keys, certs)?;
        }
    }
    Ok(())
}

fn parse_bag_attributes(rest: &[u8]) -> (Option<String>, Option<Vec<u8>>) {
    let mut alias = None;
    let mut key_id = None;
    let Some(attrs_set) = read_ber_tlv(rest).filter(|t| t.tag == 0x31) else {
        return (None, None);
    };
    let mut cur = attrs_set.content;
    while !cur.is_empty() {
        let Some(attr) = read_ber_tlv(cur).filter(|t| t.tag == 0x30) else {
            break;
        };
        cur = attr.rest;
        let Some(oid) = read_ber_tlv(attr.content).filter(|t| t.tag == 0x06) else {
            continue;
        };
        let Some(vals) = read_ber_tlv(oid.rest).filter(|t| t.tag == 0x31) else {
            continue;
        };
        let Some(first_val) = read_ber_tlv(vals.content) else {
            continue;
        };
        if oid.content == OID_ATTR_FRIENDLY_NAME {
            alias = match first_val.tag {
                0x1e => {
                    // BMPString (UTF-16BE)
                    let units: Vec<u16> = first_val
                        .content
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|c| u16::from_be_bytes(*c))
                        .collect();
                    Some(String::from_utf16_lossy(&units))
                }
                0x0c | 0x13 | 0x16 => Some(String::from_utf8_lossy(first_val.content).into_owned()),
                _ => None,
            };
        } else if oid.content == OID_ATTR_LOCAL_KEY_ID {
            key_id = extract_ber_octet_bytes(first_val);
        }
    }
    (alias, key_id)
}

// ============================= PBE / PBES2 / PKCS#12 KDF Decryption =============================

fn decrypt_pkcs_pbe(
    alg_id_content: &[u8],
    ciphertext: &[u8],
    password: &str,
) -> Result<Vec<u8>, ContainerError> {
    let oid = read_ber_tlv(alg_id_content)
        .filter(|t| t.tag == 0x06)
        .ok_or_else(|| ContainerError::InvalidArchive("missing PBE algorithm OID".into()))?;
    let params = read_ber_tlv(oid.rest)
        .filter(|t| t.tag == 0x30)
        .ok_or_else(|| ContainerError::InvalidArchive("missing PBE algorithm parameters".into()))?;

    if oid.content == OID_PBES2 {
        return decrypt_pbes2(params.content, ciphertext, password);
    }

    // PKCS#12 PBES1: pkcs-12PbeParams ::= SEQUENCE { salt OCTET STRING, iterations INTEGER }
    let salt_tlv = read_ber_tlv(params.content)
        .filter(|t| t.tag == 0x04)
        .ok_or_else(|| ContainerError::InvalidArchive("missing PKCS#12 PBE salt".into()))?;
    let iter_tlv = read_ber_tlv(salt_tlv.rest)
        .filter(|t| t.tag == 0x02)
        .ok_or_else(|| ContainerError::InvalidArchive("missing PKCS#12 PBE iterations".into()))?;
    let iterations = parse_asn1_usize(iter_tlv.content).max(1);

    if oid.content == OID_PBE_SHA1_3DES_3KEY {
        let key = pkcs12_kdf_sha1(password, salt_tlv.content, iterations, 1, 24);
        let iv = pkcs12_kdf_sha1(password, salt_tlv.content, iterations, 2, 8);
        return des3_cbc_decrypt(&key, &iv, ciphertext);
    }
    if oid.content == OID_PBE_SHA1_3DES_2KEY {
        let key = pkcs12_kdf_sha1(password, salt_tlv.content, iterations, 1, 16);
        let iv = pkcs12_kdf_sha1(password, salt_tlv.content, iterations, 2, 8);
        return des3_cbc_decrypt(&key, &iv, ciphertext);
    }
    if oid.content == OID_PBE_SHA1_RC2_40 {
        let key = pkcs12_kdf_sha1(password, salt_tlv.content, iterations, 1, 5);
        let iv = pkcs12_kdf_sha1(password, salt_tlv.content, iterations, 2, 8);
        return rc2_cbc_decrypt(&key, 40, &iv, ciphertext);
    }
    if oid.content == OID_PBE_SHA1_RC2_128 {
        let key = pkcs12_kdf_sha1(password, salt_tlv.content, iterations, 1, 16);
        let iv = pkcs12_kdf_sha1(password, salt_tlv.content, iterations, 2, 8);
        return rc2_cbc_decrypt(&key, 128, &iv, ciphertext);
    }

    Err(ContainerError::InvalidArchive(
        "unsupported PKCS#12 PBE encryption algorithm".into(),
    ))
}

#[derive(Clone, Copy)]
enum HmacAlg {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

fn decrypt_pbes2(
    params_content: &[u8],
    ciphertext: &[u8],
    password: &str,
) -> Result<Vec<u8>, ContainerError> {
    let kdf_seq = read_ber_tlv(params_content)
        .filter(|t| t.tag == 0x30)
        .ok_or_else(|| ContainerError::InvalidArchive("missing PBES2 keyDerivationFunc".into()))?;
    let enc_seq = read_ber_tlv(kdf_seq.rest)
        .filter(|t| t.tag == 0x30)
        .ok_or_else(|| ContainerError::InvalidArchive("missing PBES2 encryptionScheme".into()))?;

    // Parse PBKDF2 parameters
    let kdf_oid = read_ber_tlv(kdf_seq.content)
        .filter(|t| t.tag == 0x06)
        .ok_or_else(|| ContainerError::InvalidArchive("missing PBES2 KDF OID".into()))?;
    if kdf_oid.content != OID_PBKDF2 {
        return Err(ContainerError::InvalidArchive(
            "unsupported PBES2 KDF (only PBKDF2 is supported)".into(),
        ));
    }
    let kdf_params = read_ber_tlv(kdf_oid.rest)
        .filter(|t| t.tag == 0x30)
        .ok_or_else(|| ContainerError::InvalidArchive("missing PBKDF2 params".into()))?;
    let salt = read_ber_tlv(kdf_params.content)
        .filter(|t| t.tag == 0x04)
        .ok_or_else(|| ContainerError::InvalidArchive("missing PBKDF2 salt".into()))?;
    let iter_tlv = read_ber_tlv(salt.rest)
        .filter(|t| t.tag == 0x02)
        .ok_or_else(|| ContainerError::InvalidArchive("missing PBKDF2 iterationCount".into()))?;
    let iterations = parse_asn1_usize(iter_tlv.content).max(1);

    // Optional keyLength INTEGER + optional prf AlgorithmIdentifier SEQUENCE
    let mut prf = HmacAlg::Sha1;
    let mut rem = iter_tlv.rest;
    while !rem.is_empty() {
        let Some(opt) = read_ber_tlv(rem) else {
            break;
        };
        rem = opt.rest;
        if opt.tag == 0x30
            && let Some(prf_oid) = read_ber_tlv(opt.content).filter(|t| t.tag == 0x06)
        {
            prf = if prf_oid.content == OID_HMAC_SHA256 {
                HmacAlg::Sha256
            } else if prf_oid.content == OID_HMAC_SHA384 {
                HmacAlg::Sha384
            } else if prf_oid.content == OID_HMAC_SHA512 {
                HmacAlg::Sha512
            } else if prf_oid.content == OID_HMAC_SHA1 {
                HmacAlg::Sha1
            } else {
                return Err(ContainerError::InvalidArchive(
                    "unsupported PBKDF2 PRF algorithm".into(),
                ));
            };
        }
    }

    // Parse encryptionScheme
    let enc_oid = read_ber_tlv(enc_seq.content)
        .filter(|t| t.tag == 0x06)
        .ok_or_else(|| ContainerError::InvalidArchive("missing PBES2 cipher OID".into()))?;
    let iv_tlv = read_ber_tlv(enc_oid.rest)
        .filter(|t| t.tag == 0x04)
        .ok_or_else(|| ContainerError::InvalidArchive("missing PBES2 cipher IV".into()))?;

    if enc_oid.content == OID_AES128_CBC {
        let key = pbkdf2(password.as_bytes(), salt.content, iterations, 16, prf);
        return aes_cbc_decrypt(&key, iv_tlv.content, ciphertext);
    }
    if enc_oid.content == OID_AES192_CBC {
        let key = pbkdf2(password.as_bytes(), salt.content, iterations, 24, prf);
        return aes_cbc_decrypt(&key, iv_tlv.content, ciphertext);
    }
    if enc_oid.content == OID_AES256_CBC {
        let key = pbkdf2(password.as_bytes(), salt.content, iterations, 32, prf);
        return aes_cbc_decrypt(&key, iv_tlv.content, ciphertext);
    }
    if enc_oid.content == OID_DES_EDE3_CBC {
        let key = pbkdf2(password.as_bytes(), salt.content, iterations, 24, prf);
        return des3_cbc_decrypt(&key, iv_tlv.content, ciphertext);
    }
    Err(ContainerError::InvalidArchive(
        "unsupported PBES2 symmetric cipher (supported: AES-128/192/256-CBC, 3DES-CBC)".into(),
    ))
}

fn parse_asn1_usize(bytes: &[u8]) -> usize {
    let mut v = 0usize;
    for &b in bytes {
        v = (v << 8) | (b as usize);
    }
    v
}

// ============================= HMAC & PBKDF2 & PKCS#12 KDF =============================

fn hmac(alg: HmacAlg, key: &[u8], msg: &[u8]) -> Vec<u8> {
    let block_size = match alg {
        HmacAlg::Sha1 | HmacAlg::Sha256 => 64,
        HmacAlg::Sha384 | HmacAlg::Sha512 => 128,
    };
    let mut k = vec![0u8; block_size];
    if key.len() > block_size {
        let kh = hash_bytes(alg, key);
        k[..kh.len()].copy_from_slice(&kh);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(block_size + msg.len());
    for &b in &k {
        inner.push(b ^ 0x36);
    }
    inner.extend_from_slice(msg);
    let inner_hash = hash_bytes(alg, &inner);

    let mut outer = Vec::with_capacity(block_size + inner_hash.len());
    for &b in &k {
        outer.push(b ^ 0x5c);
    }
    outer.extend_from_slice(&inner_hash);
    hash_bytes(alg, &outer)
}

fn hash_bytes(alg: HmacAlg, data: &[u8]) -> Vec<u8> {
    match alg {
        HmacAlg::Sha1 => sha1_digest(data).to_vec(),
        HmacAlg::Sha256 => Sha256::digest(data).to_vec(),
        HmacAlg::Sha384 => Sha384::digest(data).to_vec(),
        HmacAlg::Sha512 => Sha512::digest(data).to_vec(),
    }
}

fn pbkdf2(password: &[u8], salt: &[u8], iterations: usize, dk_len: usize, alg: HmacAlg) -> Vec<u8> {
    let mut out = Vec::with_capacity(dk_len);
    let mut block_idx = 1u32;
    while out.len() < dk_len {
        let mut s = Vec::with_capacity(salt.len() + 4);
        s.extend_from_slice(salt);
        s.extend_from_slice(&block_idx.to_be_bytes());
        let mut u = hmac(alg, password, &s);
        let mut t = u.clone();
        for _ in 1..iterations {
            u = hmac(alg, password, &u);
            for (ti, &ui) in t.iter_mut().zip(u.iter()) {
                *ti ^= ui;
            }
        }
        let need = (dk_len - out.len()).min(t.len());
        out.extend_from_slice(&t[..need]);
        block_idx += 1;
    }
    out
}

/// RFC 7292 Appendix B PKCS#12 KDF with SHA-1 (`u = 20`, `v = 64`).
fn pkcs12_kdf_sha1(
    password: &str,
    salt: &[u8],
    iterations: usize,
    id: u8,
    out_len: usize,
) -> Vec<u8> {
    const V: usize = 64;
    const U: usize = 20;

    // BMPString with trailing 0x0000 null terminator (empty password -> empty byte slice per RFC 7292)
    let pass_bytes: Vec<u8> = if password.is_empty() {
        Vec::new()
    } else {
        let mut p = password_to_utf16be(password);
        p.extend_from_slice(&[0x00, 0x00]);
        p
    };

    let d = [id; V];
    let s_len = salt.len().div_ceil(V) * V;
    let p_len = pass_bytes.len().div_ceil(V) * V;
    let mut i_buf = Vec::with_capacity(s_len + p_len);
    if !salt.is_empty() {
        for idx in 0..s_len {
            i_buf.push(salt[idx % salt.len()]);
        }
    }
    if !pass_bytes.is_empty() {
        for idx in 0..p_len {
            i_buf.push(pass_bytes[idx % pass_bytes.len()]);
        }
    }

    let c = out_len.div_ceil(U);
    let mut derived = Vec::with_capacity(c * U);
    let one = BigUint::one();

    for round in 0..c {
        let mut a_in = Vec::with_capacity(V + i_buf.len());
        a_in.extend_from_slice(&d);
        a_in.extend_from_slice(&i_buf);
        let mut a = sha1_digest(&a_in);
        for _ in 1..iterations {
            a = sha1_digest(&a);
        }
        derived.extend_from_slice(&a);
        if round + 1 == c {
            break;
        }
        // B = copy of A repeated to length V
        let mut b = [0u8; V];
        for idx in 0..V {
            b[idx] = a[idx % U];
        }
        let b_plus_1 = BigUint::from_be_bytes(&b).add(&one);
        // For each V-byte block I_j in I: I_j = (I_j + B + 1) mod 2^(8*V)
        for chunk in i_buf.as_chunks_mut::<V>().0 {
            let sum = BigUint::from_be_bytes(chunk).add(&b_plus_1);
            let full = sum.to_be_bytes();
            if full.len() >= V {
                chunk.copy_from_slice(&full[full.len() - V..]);
            } else {
                chunk.fill(0);
                chunk[V - full.len()..].copy_from_slice(&full);
            }
        }
    }

    derived.truncate(out_len);
    derived
}

// ============================= Self-Contained AES-CBC, 3DES-CBC, RC2-CBC =============================

fn remove_pkcs7_padding(raw: &[u8], block_size: usize) -> Result<Vec<u8>, ContainerError> {
    if raw.is_empty() || !raw.len().is_multiple_of(block_size) {
        return Err(ContainerError::InvalidArchive(
            "invalid padded ciphertext length".into(),
        ));
    }
    let pad = *raw.last().unwrap() as usize;
    if pad == 0 || pad > block_size || pad > raw.len() {
        return Err(ContainerError::InvalidArchive(
            "PKCS#12 decryption failed (invalid PKCS#7 padding — likely wrong password)".into(),
        ));
    }
    if !raw[raw.len() - pad..].iter().all(|&b| b as usize == pad) {
        return Err(ContainerError::InvalidArchive(
            "PKCS#12 decryption failed (corrupted PKCS#7 padding — likely wrong password)".into(),
        ));
    }
    Ok(raw[..raw.len() - pad].to_vec())
}

// --- AES (FIPS 197) ---

const AES_SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const fn build_inv_sbox() -> [u8; 256] {
    let mut inv = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        inv[AES_SBOX[i] as usize] = i as u8;
        i += 1;
    }
    inv
}

const AES_INV_SBOX: [u8; 256] = build_inv_sbox();
const AES_RCON: [u8; 11] = [
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36,
];

#[inline]
fn xtime(a: u8) -> u8 {
    (a << 1) ^ if a & 0x80 != 0 { 0x1b } else { 0 }
}

#[inline]
fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if b & 1 != 0 {
            p ^= a;
        }
        a = xtime(a);
        b >>= 1;
    }
    p
}

fn aes_expand_key(key: &[u8]) -> (Vec<u8>, usize) {
    let nk = key.len() / 4;
    let nr = nk + 6;
    let total_words = 4 * (nr + 1);
    let mut w = vec![0u8; total_words * 4];
    w[..key.len()].copy_from_slice(key);
    for i in nk..total_words {
        let mut temp = [
            w[(i - 1) * 4],
            w[(i - 1) * 4 + 1],
            w[(i - 1) * 4 + 2],
            w[(i - 1) * 4 + 3],
        ];
        if i % nk == 0 {
            let t0 = temp[0];
            temp[0] = AES_SBOX[temp[1] as usize] ^ AES_RCON[i / nk];
            temp[1] = AES_SBOX[temp[2] as usize];
            temp[2] = AES_SBOX[temp[3] as usize];
            temp[3] = AES_SBOX[t0 as usize];
        } else if nk > 6 && i % nk == 4 {
            for t in &mut temp {
                *t = AES_SBOX[*t as usize];
            }
        }
        let prev = (i - nk) * 4;
        let cur = i * 4;
        for j in 0..4 {
            w[cur + j] = w[prev + j] ^ temp[j];
        }
    }
    (w, nr)
}

fn aes_decrypt_block(input: &[u8], rk: &[u8], rounds: usize) -> [u8; 16] {
    let mut s = [0u8; 16];
    let last = rounds * 16;
    for i in 0..16 {
        s[i] = input[i] ^ rk[last + i];
    }
    for r in (0..rounds).rev() {
        let t = s[13];
        s[13] = s[9];
        s[9] = s[5];
        s[5] = s[1];
        s[1] = t;
        s.swap(2, 10);
        s.swap(6, 14);
        let t = s[3];
        s[3] = s[7];
        s[7] = s[11];
        s[11] = s[15];
        s[15] = t;

        for b in &mut s {
            *b = AES_INV_SBOX[*b as usize];
        }
        let off = r * 16;
        for i in 0..16 {
            s[i] ^= rk[off + i];
        }
        if r > 0 {
            for c in 0..4 {
                let i = c * 4;
                let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
                s[i] = gmul(a0, 14) ^ gmul(a1, 11) ^ gmul(a2, 13) ^ gmul(a3, 9);
                s[i + 1] = gmul(a0, 9) ^ gmul(a1, 14) ^ gmul(a2, 11) ^ gmul(a3, 13);
                s[i + 2] = gmul(a0, 13) ^ gmul(a1, 9) ^ gmul(a2, 14) ^ gmul(a3, 11);
                s[i + 3] = gmul(a0, 11) ^ gmul(a1, 13) ^ gmul(a2, 9) ^ gmul(a3, 14);
            }
        }
    }
    s
}

#[cfg(test)]
fn aes_encrypt_block(input: &[u8], rk: &[u8], rounds: usize) -> [u8; 16] {
    let mut s = [0u8; 16];
    for i in 0..16 {
        s[i] = input[i] ^ rk[i];
    }
    for r in 1..=rounds {
        for b in &mut s {
            *b = AES_SBOX[*b as usize];
        }
        let t = s[1];
        s[1] = s[5];
        s[5] = s[9];
        s[9] = s[13];
        s[13] = t;
        s.swap(2, 10);
        s.swap(6, 14);
        let t = s[15];
        s[15] = s[11];
        s[11] = s[7];
        s[7] = s[3];
        s[3] = t;
        if r < rounds {
            for c in 0..4 {
                let i = c * 4;
                let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
                let u = a0 ^ a1 ^ a2 ^ a3;
                s[i] = a0 ^ u ^ xtime(a0 ^ a1);
                s[i + 1] = a1 ^ u ^ xtime(a1 ^ a2);
                s[i + 2] = a2 ^ u ^ xtime(a2 ^ a3);
                s[i + 3] = a3 ^ u ^ xtime(a3 ^ a0);
            }
        }
        let off = r * 16;
        for i in 0..16 {
            s[i] ^= rk[off + i];
        }
    }
    s
}

fn aes_cbc_decrypt(key: &[u8], iv: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, ContainerError> {
    if iv.len() != 16 || ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
        return Err(ContainerError::InvalidArchive(
            "invalid AES-CBC IV or ciphertext length".into(),
        ));
    }
    let (rk, rounds) = aes_expand_key(key);
    let mut prev = [0u8; 16];
    prev.copy_from_slice(iv);
    let mut raw = Vec::with_capacity(ciphertext.len());
    for blk in ciphertext.as_chunks::<16>().0 {
        let mut dec = aes_decrypt_block(blk, &rk, rounds);
        for i in 0..16 {
            dec[i] ^= prev[i];
        }
        raw.extend_from_slice(&dec);
        prev = *blk;
    }
    remove_pkcs7_padding(&raw, 16)
}

#[cfg(test)]
fn aes_cbc_encrypt(key: &[u8], iv: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let (rk, rounds) = aes_expand_key(key);
    let pad = 16 - (plaintext.len() % 16);
    let mut padded = Vec::with_capacity(plaintext.len() + pad);
    padded.extend_from_slice(plaintext);
    padded.resize(plaintext.len() + pad, pad as u8);
    let mut prev = [0u8; 16];
    prev.copy_from_slice(iv);
    let mut out = Vec::with_capacity(padded.len());
    for blk in padded.as_chunks::<16>().0 {
        let mut x = [0u8; 16];
        for i in 0..16 {
            x[i] = blk[i] ^ prev[i];
        }
        let enc = aes_encrypt_block(&x, &rk, rounds);
        out.extend_from_slice(&enc);
        prev = enc;
    }
    out
}

// --- 3DES / DESede (FIPS 46-3) ---

const DES_IP: [u8; 64] = [
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8, 57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3, 61,
    53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
];
const DES_FP: [u8; 64] = [
    40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29, 36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25,
];
const DES_PC1: [u8; 56] = [
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60,
    52, 44, 36, 63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29,
    21, 13, 5, 28, 20, 12, 4,
];
const DES_PC2: [u8; 48] = [
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2, 41, 52,
    31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
];
const DES_SHIFTS: [usize; 16] = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];
const DES_E: [u8; 48] = [
    32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17, 16, 17, 18,
    19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
];
const DES_P: [u8; 32] = [
    16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19,
    13, 30, 6, 22, 11, 4, 25,
];
const DES_SBOX: [[u8; 64]; 8] = [
    [
        14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12,
        11, 9, 5, 3, 8, 4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0, 15, 12, 8, 2, 4, 9,
        1, 7, 5, 11, 3, 14, 10, 0, 6, 13,
    ],
    [
        15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10, 3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1,
        10, 6, 9, 11, 5, 0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15, 13, 8, 10, 1, 3, 15,
        4, 2, 11, 6, 7, 12, 0, 5, 14, 9,
    ],
    [
        10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8, 13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5,
        14, 12, 11, 15, 1, 13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7, 1, 10, 13, 0, 6,
        9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12,
    ],
    [
        7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15, 13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2,
        12, 1, 10, 14, 9, 10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4, 3, 15, 0, 6, 10, 1,
        13, 8, 9, 4, 5, 11, 12, 7, 2, 14,
    ],
    [
        2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9, 14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15,
        10, 3, 9, 8, 6, 4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14, 11, 8, 12, 7, 1, 14,
        2, 13, 6, 15, 0, 9, 10, 4, 5, 3,
    ],
    [
        12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11, 10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13,
        14, 0, 11, 3, 8, 9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6, 4, 3, 2, 12, 9, 5,
        15, 10, 11, 14, 1, 7, 6, 0, 8, 13,
    ],
    [
        4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1, 13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5,
        12, 2, 15, 8, 6, 1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2, 6, 11, 13, 8, 1, 4,
        10, 7, 9, 5, 0, 15, 14, 2, 3, 12,
    ],
    [
        13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7, 1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6,
        11, 0, 14, 9, 2, 7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8, 2, 1, 14, 7, 4, 10,
        8, 13, 15, 12, 9, 0, 3, 5, 6, 11,
    ],
];

fn des_subkeys(key8: &[u8]) -> [[u8; 48]; 16] {
    let mut bits = [0u8; 64];
    for i in 0..8 {
        for j in 0..8 {
            bits[i * 8 + j] = (key8[i] >> (7 - j)) & 1;
        }
    }
    let mut c = [0u8; 28];
    let mut d = [0u8; 28];
    for i in 0..28 {
        c[i] = bits[(DES_PC1[i] - 1) as usize];
        d[i] = bits[(DES_PC1[i + 28] - 1) as usize];
    }
    let mut out = [[0u8; 48]; 16];
    for (r, &sh) in DES_SHIFTS.iter().enumerate() {
        c.rotate_left(sh);
        d.rotate_left(sh);
        for (i, &p) in DES_PC2.iter().enumerate() {
            let idx = (p - 1) as usize;
            out[r][i] = if idx < 28 { c[idx] } else { d[idx - 28] };
        }
    }
    out
}

fn des_block(block8: &[u8; 8], subkeys: &[[u8; 48]; 16], decrypt: bool) -> [u8; 8] {
    let mut bits = [0u8; 64];
    for i in 0..8 {
        for j in 0..8 {
            bits[i * 8 + j] = (block8[i] >> (7 - j)) & 1;
        }
    }
    let mut l = [0u8; 32];
    let mut r = [0u8; 32];
    for i in 0..32 {
        l[i] = bits[(DES_IP[i] - 1) as usize];
        r[i] = bits[(DES_IP[i + 32] - 1) as usize];
    }
    for round in 0..16 {
        let sk = if decrypt {
            &subkeys[15 - round]
        } else {
            &subkeys[round]
        };
        let mut exp = [0u8; 48];
        for i in 0..48 {
            exp[i] = r[(DES_E[i] - 1) as usize] ^ sk[i];
        }
        let mut sout = [0u8; 32];
        for b in 0..8 {
            let off = b * 6;
            let row = ((exp[off] << 1) | exp[off + 5]) as usize;
            let col =
                ((exp[off + 1] << 3) | (exp[off + 2] << 2) | (exp[off + 3] << 1) | exp[off + 4])
                    as usize;
            let v = DES_SBOX[b][row * 16 + col];
            sout[b * 4] = (v >> 3) & 1;
            sout[b * 4 + 1] = (v >> 2) & 1;
            sout[b * 4 + 2] = (v >> 1) & 1;
            sout[b * 4 + 3] = v & 1;
        }
        let mut next_r = [0u8; 32];
        for i in 0..32 {
            next_r[i] = l[i] ^ sout[(DES_P[i] - 1) as usize];
        }
        l = r;
        r = next_r;
    }
    let mut combined = [0u8; 64];
    combined[..32].copy_from_slice(&r);
    combined[32..].copy_from_slice(&l);
    let mut out = [0u8; 8];
    for i in 0..8 {
        let mut byte = 0u8;
        for j in 0..8 {
            byte = (byte << 1) | combined[(DES_FP[i * 8 + j] - 1) as usize];
        }
        out[i] = byte;
    }
    out
}

fn des3_cbc_decrypt(key: &[u8], iv: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, ContainerError> {
    if (key.len() != 16 && key.len() != 24)
        || iv.len() != 8
        || ciphertext.is_empty()
        || !ciphertext.len().is_multiple_of(8)
    {
        return Err(ContainerError::InvalidArchive(
            "invalid 3DES-CBC key, IV, or ciphertext length".into(),
        ));
    }
    let sk1 = des_subkeys(&key[0..8]);
    let sk2 = des_subkeys(&key[8..16]);
    let sk3 = if key.len() == 24 {
        des_subkeys(&key[16..24])
    } else {
        sk1
    };

    let mut prev = [0u8; 8];
    prev.copy_from_slice(iv);
    let mut raw = Vec::with_capacity(ciphertext.len());
    for blk in ciphertext.as_chunks::<8>().0 {
        let s1 = des_block(blk, &sk3, true);
        let s2 = des_block(&s1, &sk2, false);
        let mut dec = des_block(&s2, &sk1, true);
        for i in 0..8 {
            dec[i] ^= prev[i];
        }
        raw.extend_from_slice(&dec);
        prev = *blk;
    }
    remove_pkcs7_padding(&raw, 8)
}

#[cfg(test)]
fn des3_cbc_encrypt(key: &[u8], iv: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let sk1 = des_subkeys(&key[0..8]);
    let sk2 = des_subkeys(&key[8..16]);
    let sk3 = if key.len() == 24 {
        des_subkeys(&key[16..24])
    } else {
        sk1
    };
    let pad = 8 - (plaintext.len() % 8);
    let mut padded = Vec::with_capacity(plaintext.len() + pad);
    padded.extend_from_slice(plaintext);
    padded.resize(plaintext.len() + pad, pad as u8);

    let mut prev = [0u8; 8];
    prev.copy_from_slice(iv);
    let mut out = Vec::with_capacity(padded.len());
    for blk in padded.as_chunks::<8>().0 {
        let mut x = [0u8; 8];
        for i in 0..8 {
            x[i] = blk[i] ^ prev[i];
        }
        let s1 = des_block(&x, &sk1, false);
        let s2 = des_block(&s1, &sk2, true);
        let enc = des_block(&s2, &sk3, false);
        out.extend_from_slice(&enc);
        prev = enc;
    }
    out
}

// --- RC2-CBC (RFC 2268, for legacy OpenSSL 1.1 PKCS#12 cert bags) ---

const RC2_PITABLE: [u8; 256] = [
    0xd9, 0x78, 0xf9, 0xc4, 0x19, 0xdd, 0xb5, 0xed, 0x28, 0xe9, 0xfd, 0x79, 0x4a, 0xa0, 0xd8, 0x9d,
    0xc6, 0x7e, 0x37, 0x83, 0x2b, 0x76, 0x53, 0x8e, 0x62, 0x4c, 0x64, 0x88, 0x44, 0x8b, 0xfb, 0xa2,
    0x17, 0x9a, 0x59, 0xf5, 0x87, 0xb3, 0x4f, 0x13, 0x61, 0x45, 0x6d, 0x8d, 0x09, 0x81, 0x7d, 0x32,
    0xbd, 0x8f, 0x40, 0xeb, 0x86, 0xb7, 0x7b, 0x0b, 0xf0, 0x95, 0x21, 0x22, 0x5c, 0x6b, 0x4e, 0x82,
    0x54, 0xd6, 0x65, 0x93, 0xce, 0x60, 0xb2, 0x1c, 0x73, 0x56, 0xc0, 0x14, 0xa7, 0x8c, 0xf1, 0xdc,
    0x12, 0x75, 0xca, 0x1f, 0x3b, 0xbe, 0xe4, 0xd1, 0x42, 0x3d, 0xd4, 0x30, 0xa3, 0x3c, 0xb6, 0x26,
    0x6f, 0xbf, 0x0e, 0xda, 0x46, 0x69, 0x07, 0x57, 0x27, 0xf2, 0x1d, 0x9b, 0xbc, 0x94, 0x43, 0x03,
    0xf8, 0x11, 0xc7, 0xf6, 0x90, 0xef, 0x3e, 0xe7, 0x06, 0xc3, 0xd5, 0x2f, 0xc8, 0x66, 0x1e, 0xd7,
    0x08, 0xe8, 0xea, 0xde, 0x80, 0x52, 0xee, 0xf7, 0x84, 0xaa, 0x72, 0xac, 0x35, 0x4d, 0x6a, 0x2a,
    0x96, 0x1a, 0xd2, 0x71, 0x5a, 0x15, 0x49, 0x74, 0x4b, 0x9f, 0xd0, 0x5e, 0x04, 0x18, 0xa4, 0xec,
    0xc2, 0xe0, 0x41, 0x6e, 0x0f, 0x51, 0xcb, 0xcc, 0x24, 0x91, 0xaf, 0x50, 0xa1, 0xf4, 0x70, 0x39,
    0x99, 0x7c, 0x3a, 0x85, 0x23, 0xb8, 0xb4, 0x7a, 0xfc, 0x02, 0x36, 0x5b, 0x25, 0x55, 0x97, 0x31,
    0x2d, 0x5d, 0xfa, 0x98, 0xe3, 0x8a, 0x92, 0xae, 0x05, 0xdf, 0x29, 0x10, 0x67, 0x6c, 0xba, 0xc9,
    0xd3, 0x00, 0xe6, 0xcf, 0xe1, 0x9e, 0xa8, 0x2c, 0x63, 0x16, 0x01, 0x3f, 0x58, 0xe2, 0x89, 0xa9,
    0x0d, 0x38, 0x34, 0x1b, 0xab, 0x33, 0xff, 0xb0, 0xbb, 0x48, 0x0c, 0x5f, 0xb9, 0xb1, 0xcd, 0x2e,
    0xc5, 0xf3, 0xdb, 0x47, 0xe5, 0xa5, 0x9c, 0x77, 0x0a, 0xa6, 0x20, 0x68, 0xfe, 0x7f, 0xc1, 0xad,
];

fn rc2_expand_key(key: &[u8], effective_bits: usize) -> [u16; 64] {
    let mut l = [0u8; 128];
    let t = key.len().min(128);
    l[..t].copy_from_slice(&key[..t]);
    for i in t..128 {
        l[i] = RC2_PITABLE[l[i - 1].wrapping_add(l[i - t]) as usize];
    }
    let t8 = effective_bits.div_ceil(8);
    let tm = 255u8 >> (8 * t8 - effective_bits);
    l[128 - t8] = RC2_PITABLE[(l[128 - t8] & tm) as usize];
    for i in (0..128 - t8).rev() {
        l[i] = RC2_PITABLE[(l[i + 1] ^ l[i + t8]) as usize];
    }
    let mut k = [0u16; 64];
    for i in 0..64 {
        k[i] = u16::from_le_bytes([l[2 * i], l[2 * i + 1]]);
    }
    k
}

fn rc2_decrypt_block(blk: &[u8; 8], k: &[u16; 64]) -> [u8; 8] {
    let mut r = [
        u16::from_le_bytes([blk[0], blk[1]]),
        u16::from_le_bytes([blk[2], blk[3]]),
        u16::from_le_bytes([blk[4], blk[5]]),
        u16::from_le_bytes([blk[6], blk[7]]),
    ];
    let mut j = 63usize;
    let r_mix = |r: &mut [u16; 4], j: &mut usize| {
        const SHIFTS: [u32; 4] = [1, 2, 3, 5];
        for idx in (0..4).rev() {
            r[idx] = r[idx].rotate_right(SHIFTS[idx]);
            let a = r[(idx + 3) & 3];
            let b = r[(idx + 2) & 3];
            let c = r[(idx + 1) & 3];
            let sub = k[*j].wrapping_add(a & b).wrapping_add((!a) & c);
            r[idx] = r[idx].wrapping_sub(sub);
            *j = j.wrapping_sub(1);
        }
    };
    let r_mash = |r: &mut [u16; 4]| {
        for idx in (0..4).rev() {
            let prev = r[(idx + 3) & 3];
            r[idx] = r[idx].wrapping_sub(k[(prev & 63) as usize]);
        }
    };

    for _ in 0..5 {
        r_mix(&mut r, &mut j);
    }
    r_mash(&mut r);
    for _ in 0..6 {
        r_mix(&mut r, &mut j);
    }
    r_mash(&mut r);
    for _ in 0..5 {
        r_mix(&mut r, &mut j);
    }

    let mut out = [0u8; 8];
    for i in 0..4 {
        out[2 * i..2 * i + 2].copy_from_slice(&r[i].to_le_bytes());
    }
    out
}

fn rc2_cbc_decrypt(
    key: &[u8],
    effective_bits: usize,
    iv: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, ContainerError> {
    if iv.len() != 8 || ciphertext.is_empty() || !ciphertext.len().is_multiple_of(8) {
        return Err(ContainerError::InvalidArchive(
            "invalid RC2-CBC IV or ciphertext length".into(),
        ));
    }
    let k = rc2_expand_key(key, effective_bits);
    let mut prev = [0u8; 8];
    prev.copy_from_slice(iv);
    let mut raw = Vec::with_capacity(ciphertext.len());
    for blk in ciphertext.as_chunks::<8>().0 {
        let mut dec = rc2_decrypt_block(blk, &k);
        for i in 0..8 {
            dec[i] ^= prev[i];
        }
        raw.extend_from_slice(&dec);
        prev = *blk;
    }
    remove_pkcs7_padding(&raw, 8)
}

// ============================= Synthetic Test Builders & Unit Tests =============================

/// Encodes a single-entry Java KeyStore v2 (`.jks`) binary with Sun `KeyProtector` encryption
/// and a standard SHA-1 keystore integrity MAC.
pub fn build_jks_v2_bytes(
    alias: &str,
    store_pass: &str,
    key_pass: &str,
    pkcs8_der: &[u8],
    cert_der: &[u8],
) -> Result<Vec<u8>, ContainerError> {
    let mut salt = [0u8; 20];
    fill_os_random(&mut salt)?;
    let pw = password_to_utf16be(key_pass);
    let mut digest = salt.to_vec();
    let mut encr = Vec::with_capacity(pkcs8_der.len());
    let mut offset = 0usize;
    while offset < pkcs8_der.len() {
        let mut h_in = Vec::with_capacity(pw.len() + digest.len());
        h_in.extend_from_slice(&pw);
        h_in.extend_from_slice(&digest);
        digest = sha1_digest(&h_in).to_vec();
        let take = (pkcs8_der.len() - offset).min(20);
        for i in 0..take {
            encr.push(pkcs8_der[offset + i] ^ digest[i]);
        }
        offset += take;
    }
    let mut check_in = Vec::with_capacity(pw.len() + pkcs8_der.len());
    check_in.extend_from_slice(&pw);
    check_in.extend_from_slice(pkcs8_der);
    let check = sha1_digest(&check_in);

    let mut protected = Vec::with_capacity(20 + encr.len() + 20);
    protected.extend_from_slice(&salt);
    protected.extend_from_slice(&encr);
    protected.extend_from_slice(&check);

    let alg_id = der_wrap(0x30, &der_wrap(0x06, OID_SUN_KEY_PROTECTOR));
    let mut epki_body = Vec::new();
    epki_body.extend_from_slice(&alg_id);
    epki_body.extend_from_slice(&der_wrap(0x04, &protected));
    let epki = der_wrap(0x30, &epki_body);

    let mut out = Vec::new();
    out.extend_from_slice(&0xfeed_feedu32.to_be_bytes());
    out.extend_from_slice(&2u32.to_be_bytes()); // v2
    out.extend_from_slice(&1u32.to_be_bytes()); // 1 entry
    out.extend_from_slice(&1u32.to_be_bytes()); // PrivateKeyEntry
    out.extend_from_slice(&(alias.len() as u16).to_be_bytes());
    out.extend_from_slice(alias.as_bytes());
    out.extend_from_slice(&1_700_000_000_000u64.to_be_bytes());
    out.extend_from_slice(&(epki.len() as u32).to_be_bytes());
    out.extend_from_slice(&epki);
    out.extend_from_slice(&1u32.to_be_bytes()); // 1 cert
    out.extend_from_slice(&(5u16).to_be_bytes());
    out.extend_from_slice(b"X.509");
    out.extend_from_slice(&(cert_der.len() as u32).to_be_bytes());
    out.extend_from_slice(cert_der);

    let mut mac_in = password_to_utf16be(store_pass);
    mac_in.extend_from_slice(b"Mighty Aphrodite");
    mac_in.extend_from_slice(&out);
    out.extend_from_slice(&sha1_digest(&mac_in));
    Ok(out)
}

#[cfg(test)]
pub(crate) fn build_test_pkcs12_pbes2_bytes(
    alias: &str,
    pass: &str,
    pkcs8_der: &[u8],
    cert_der: &[u8],
) -> Vec<u8> {
    use crate::rsa_crypto::der_integer_unsigned;

    let salt = [0x11u8; 16];
    let iv = [0x22u8; 16];
    let iterations = 100usize; // fast in unit tests
    let key = pbkdf2(pass.as_bytes(), &salt, iterations, 32, HmacAlg::Sha256);
    let cipher_key = aes_cbc_encrypt(&key, &iv, pkcs8_der);

    // PBES2 AlgorithmIdentifier (PBKDF2-HMAC-SHA256 + AES-256-CBC)
    let prf_seq = der_wrap(0x30, &der_wrap(0x06, OID_HMAC_SHA256));
    let mut pbkdf2_params_body = Vec::new();
    pbkdf2_params_body.extend_from_slice(&der_wrap(0x04, &salt));
    pbkdf2_params_body.extend_from_slice(&der_integer_unsigned(&[iterations as u8]));
    pbkdf2_params_body.extend_from_slice(&prf_seq);
    let mut kdf_body = Vec::new();
    kdf_body.extend_from_slice(&der_wrap(0x06, OID_PBKDF2));
    kdf_body.extend_from_slice(&der_wrap(0x30, &pbkdf2_params_body));
    let mut enc_body = Vec::new();
    enc_body.extend_from_slice(&der_wrap(0x06, OID_AES256_CBC));
    enc_body.extend_from_slice(&der_wrap(0x04, &iv));
    let mut pbes2_params = Vec::new();
    pbes2_params.extend_from_slice(&der_wrap(0x30, &kdf_body));
    pbes2_params.extend_from_slice(&der_wrap(0x30, &enc_body));
    let mut pbes2_alg = Vec::new();
    pbes2_alg.extend_from_slice(&der_wrap(0x06, OID_PBES2));
    pbes2_alg.extend_from_slice(&der_wrap(0x30, &pbes2_params));
    let alg_seq = der_wrap(0x30, &pbes2_alg);

    // Shrouded key SafeBag with friendlyName attribute
    let mut epki_body = Vec::new();
    epki_body.extend_from_slice(&alg_seq);
    epki_body.extend_from_slice(&der_wrap(0x04, &cipher_key));
    let bmp_alias = password_to_utf16be(alias);
    let mut fname_attr = Vec::new();
    fname_attr.extend_from_slice(&der_wrap(0x06, OID_ATTR_FRIENDLY_NAME));
    fname_attr.extend_from_slice(&der_wrap(0x31, &der_wrap(0x1e, &bmp_alias)));
    let attrs = der_wrap(0x31, &der_wrap(0x30, &fname_attr));

    let mut key_bag_body = Vec::new();
    key_bag_body.extend_from_slice(&der_wrap(0x06, OID_BAG_SHROUDED_KEY));
    key_bag_body.extend_from_slice(&der_wrap(0xa0, &der_wrap(0x30, &epki_body)));
    key_bag_body.extend_from_slice(&attrs);
    let key_safe_contents = der_wrap(0x30, &der_wrap(0x30, &key_bag_body));

    // Cert SafeBag inside PBES1 3DES-CBC encryptedData (tests both PBES2 & PBES1 in one blob!)
    let mut cbag_inner = Vec::new();
    cbag_inner.extend_from_slice(&der_wrap(0x06, OID_CERT_X509));
    cbag_inner.extend_from_slice(&der_wrap(0xa0, &der_wrap(0x04, cert_der)));
    let mut cert_bag_body = Vec::new();
    cert_bag_body.extend_from_slice(&der_wrap(0x06, OID_BAG_CERT));
    cert_bag_body.extend_from_slice(&der_wrap(0xa0, &der_wrap(0x30, &cbag_inner)));
    cert_bag_body.extend_from_slice(&attrs);
    let cert_safe_contents = der_wrap(0x30, &der_wrap(0x30, &cert_bag_body));

    let salt3 = [0x33u8; 8];
    let k3 = pkcs12_kdf_sha1(pass, &salt3, 50, 1, 24);
    let iv3 = pkcs12_kdf_sha1(pass, &salt3, 50, 2, 8);
    let enc_certs = des3_cbc_encrypt(&k3, &iv3, &cert_safe_contents);
    let mut pbes1_p = Vec::new();
    pbes1_p.extend_from_slice(&der_wrap(0x04, &salt3));
    pbes1_p.extend_from_slice(&der_integer_unsigned(&[50]));
    let mut pbes1_alg = Vec::new();
    pbes1_alg.extend_from_slice(&der_wrap(0x06, OID_PBE_SHA1_3DES_3KEY));
    pbes1_alg.extend_from_slice(&der_wrap(0x30, &pbes1_p));
    let mut eci_body = Vec::new();
    eci_body.extend_from_slice(&der_wrap(0x06, OID_PKCS7_DATA));
    eci_body.extend_from_slice(&der_wrap(0x30, &pbes1_alg));
    eci_body.extend_from_slice(&der_wrap(0x80, &enc_certs));
    let mut ed_body = Vec::new();
    ed_body.extend_from_slice(&der_integer_unsigned(&[0]));
    ed_body.extend_from_slice(&der_wrap(0x30, &eci_body));

    let mut ci_keys = Vec::new();
    ci_keys.extend_from_slice(&der_wrap(0x06, OID_PKCS7_DATA));
    ci_keys.extend_from_slice(&der_wrap(0xa0, &der_wrap(0x04, &key_safe_contents)));
    let mut ci_certs = Vec::new();
    ci_certs.extend_from_slice(&der_wrap(0x06, OID_PKCS7_ENCRYPTED_DATA));
    ci_certs.extend_from_slice(&der_wrap(0xa0, &der_wrap(0x30, &ed_body)));

    let mut auth_safe_items = Vec::new();
    auth_safe_items.extend_from_slice(&der_wrap(0x30, &ci_keys));
    auth_safe_items.extend_from_slice(&der_wrap(0x30, &ci_certs));
    let auth_safe_der = der_wrap(0x30, &auth_safe_items);

    let mut outer_ci = Vec::new();
    outer_ci.extend_from_slice(&der_wrap(0x06, OID_PKCS7_DATA));
    outer_ci.extend_from_slice(&der_wrap(0xa0, &der_wrap(0x04, &auth_safe_der)));

    let mut pfx_body = Vec::new();
    pfx_body.extend_from_slice(&der_integer_unsigned(&[3]));
    pfx_body.extend_from_slice(&der_wrap(0x30, &outer_ci));
    der_wrap(0x30, &pfx_body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_jks_and_pkcs12_keystores_for_rsa_and_ec_p256() {
        // 1) RSA inside JKS with separate storepass & keypass
        let rsa = RsaPrivateKey::generate(512).expect("gen RSA");
        let rsa_cert = rsa
            .build_self_signed_x509_der("FE JKS RSA")
            .expect("RSA cert");
        let jks = build_jks_v2_bytes(
            "releaseKey",
            "store-secret",
            "key-secret",
            &rsa.to_pkcs8_der(),
            &rsa_cert,
        )
        .expect("build JKS");
        let (loaded_key, loaded_cert, loaded_alias) =
            load_keystore_from_bytes(&jks, "store-secret", "key-secret", Some("releasekey"))
                .expect("load JKS RSA");
        assert_eq!(loaded_alias.as_deref(), Some("releaseKey"));
        assert_eq!(loaded_cert, rsa_cert);
        assert_eq!(loaded_key.public_key_spki_der(), rsa.public_key_spki_der());
        assert_eq!(loaded_key.algorithm_label(), "RSA");
        // Wrong store password must fail cleanly
        assert!(load_keystore_from_bytes(&jks, "wrong", "key-secret", None).is_err());

        // 2) EC P-256 inside PKCS#12 (PBES2 AES-256-CBC + PBES1 3DES-CBC)
        let ec = EcPrivateKey::generate(EcCurve::P256).expect("gen EC P-256");
        let ec_cert = ec.build_self_signed_x509_der("FE P12 EC").expect("EC cert");
        let p12 = build_test_pkcs12_pbes2_bytes("ecAlias", "android", &ec.to_pkcs8_der(), &ec_cert);
        let (loaded_ec, loaded_ec_cert, alias_ec) =
            load_keystore_from_bytes(&p12, "android", "android", Some("ecAlias"))
                .expect("load PKCS#12 EC");
        assert_eq!(alias_ec.as_deref(), Some("ecAlias"));
        assert_eq!(loaded_ec_cert, ec_cert);
        assert_eq!(loaded_ec.public_key_spki_der(), ec.public_key_spki_der());
        assert_eq!(loaded_ec.algorithm_label(), "EC-P256");
        // Wrong password must fail cleanly
        assert!(load_keystore_from_bytes(&p12, "badpass", "badpass", None).is_err());
    }
}
