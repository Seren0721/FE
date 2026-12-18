//! Minimal pure-Rust ASN.1 DER & X.509 certificate / PKCS#7 SignedData extractor.
//!
//! Zero external OpenSSL / C dependencies — parses Subject/Issuer DNs, serial, validity,
//! key/signature OIDs, SHA-256 and SHA-1 fingerprints from DER-encoded certificates.

use serde::Serialize;
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Serialize)]
pub struct CertificateInfo {
    pub sha256: String,
    pub sha1: String,
    pub serial_hex: String,
    pub subject: String,
    pub issuer: String,
    pub not_before: Option<String>,
    pub not_after: Option<String>,
    pub signature_algorithm: String,
    pub public_key_algorithm: String,
    pub der_len: usize,
}

#[derive(Clone, Copy)]
struct DerItem<'a> {
    tag: u8,
    content: &'a [u8],
    full: &'a [u8],
    rest: &'a [u8],
}

fn read_der(input: &[u8]) -> Option<DerItem<'_>> {
    let &tag = input.first()?;
    let &len_byte = input.get(1)?;
    let (len, hdr_len) = if (len_byte & 0x80) == 0 {
        (len_byte as usize, 2usize)
    } else {
        let count = (len_byte & 0x7f) as usize;
        if count == 0 || count > 4 || input.len() < 2 + count {
            return None;
        }
        let mut l = 0usize;
        for &b in &input[2..2 + count] {
            l = (l << 8) | (b as usize);
        }
        (l, 2 + count)
    };
    let end = hdr_len.checked_add(len)?;
    if end > input.len() {
        return None;
    }
    Some(DerItem {
        tag,
        content: &input[hdr_len..end],
        full: &input[..end],
        rest: &input[end..],
    })
}

/// Parses an X.509 DER certificate into structured metadata.
pub fn parse_x509_der(der: &[u8]) -> Option<CertificateInfo> {
    let sha256 = hex_lower(&Sha256::digest(der));
    let sha1 = hex_lower(&sha1_digest(der));

    let cert_seq = read_der(der)?;
    if cert_seq.tag != 0x30 {
        return None;
    }
    let tbs = read_der(cert_seq.content)?;
    if tbs.tag != 0x30 {
        return None;
    }
    let sig_alg_seq = read_der(tbs.rest)?;

    let mut cur = tbs.content;
    // Optional [0] EXPLICIT version
    let first = read_der(cur)?;
    let serial_item = if first.tag == 0xa0 {
        cur = first.rest;
        read_der(cur)?
    } else {
        first
    };
    let serial_hex = hex_lower(serial_item.content);

    // signature AlgorithmIdentifier inside TBSCertificate
    let tbs_sig_alg = read_der(serial_item.rest)?;
    let issuer_item = read_der(tbs_sig_alg.rest)?;
    let validity_item = read_der(issuer_item.rest)?;
    let subject_item = read_der(validity_item.rest)?;
    let spki_item = read_der(subject_item.rest)?;

    let issuer = parse_name_dn(issuer_item.content);
    let subject = parse_name_dn(subject_item.content);
    let (not_before, not_after) = parse_validity(validity_item.content);

    let sig_oid = first_oid(sig_alg_seq.content)
        .or_else(|| first_oid(tbs_sig_alg.content))
        .unwrap_or_else(|| "unknown".into());
    let spki_alg_oid = read_der(spki_item.content)
        .and_then(|alg_seq| first_oid(alg_seq.content))
        .unwrap_or_else(|| "unknown".into());

    Some(CertificateInfo {
        sha256,
        sha1,
        serial_hex,
        subject,
        issuer,
        not_before,
        not_after,
        signature_algorithm: oid_friendly_name(&sig_oid),
        public_key_algorithm: oid_friendly_name(&spki_alg_oid),
        der_len: der.len(),
    })
}

/// Extracts embedded X.509 DER certificates from a PKCS#7 / CMS SignedData block (`META-INF/*.RSA`).
pub fn extract_pkcs7_certificates(der: &[u8]) -> Vec<CertificateInfo> {
    let mut certs = Vec::new();
    let Some(outer) = read_der(der) else {
        return certs;
    };
    if outer.tag != 0x30 {
        return certs;
    }
    // ContentInfo ::= SEQUENCE { contentType OID, [0] EXPLICIT SignedData }
    let Some(oid_item) = read_der(outer.content) else {
        return certs;
    };
    let Some(explicit_0) = read_der(oid_item.rest) else {
        return certs;
    };
    if explicit_0.tag != 0xa0 {
        return certs;
    }
    let Some(signed_data) = read_der(explicit_0.content) else {
        return certs;
    };
    if signed_data.tag != 0x30 {
        return certs;
    }
    // Walk SignedData children until context tag [0] (0xa0 = certificates IMPLICIT SET OF Certificate)
    let mut cur = signed_data.content;
    while let Some(child) = read_der(cur) {
        if child.tag == 0xa0 {
            let mut ccur = child.content;
            while let Some(cert_item) = read_der(ccur) {
                if cert_item.tag == 0x30
                    && let Some(parsed) = parse_x509_der(cert_item.full)
                {
                    certs.push(parsed);
                }
                ccur = cert_item.rest;
            }
            break;
        }
        cur = child.rest;
    }
    certs
}

fn parse_name_dn(mut content: &[u8]) -> String {
    let mut parts = Vec::new();
    while let Some(rdn_set) = read_der(content) {
        if rdn_set.tag == 0x31 {
            let mut scur = rdn_set.content;
            while let Some(atv) = read_der(scur) {
                if atv.tag == 0x30
                    && let Some(oid_item) = read_der(atv.content)
                    && oid_item.tag == 0x06
                    && let Some(val_item) = read_der(oid_item.rest)
                {
                    let oid = decode_oid(oid_item.content);
                    let key = match oid.as_str() {
                        "2.5.4.3" => "CN",
                        "2.5.4.6" => "C",
                        "2.5.4.7" => "L",
                        "2.5.4.8" => "ST",
                        "2.5.4.10" => "O",
                        "2.5.4.11" => "OU",
                        "1.2.840.113549.1.9.1" => "E",
                        other => other,
                    };
                    let val = String::from_utf8_lossy(val_item.content);
                    parts.push(format!("{key}={val}"));
                }
                scur = atv.rest;
            }
        }
        content = rdn_set.rest;
    }
    parts.join(", ")
}

fn parse_validity(content: &[u8]) -> (Option<String>, Option<String>) {
    let Some(t1) = read_der(content) else {
        return (None, None);
    };
    let t2 = read_der(t1.rest);
    (
        format_asn1_time(t1.tag, t1.content),
        t2.and_then(|x| format_asn1_time(x.tag, x.content)),
    )
}

fn format_asn1_time(tag: u8, bytes: &[u8]) -> Option<String> {
    let s = std::str::from_utf8(bytes).ok()?;
    match tag {
        // UTCTime: YYMMDDHHMMSSZ
        0x17 if s.len() >= 12 => {
            let yy: u32 = s[0..2].parse().ok()?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            Some(format!(
                "{year:04}-{}-{}T{}:{}:{}Z",
                &s[2..4],
                &s[4..6],
                &s[6..8],
                &s[8..10],
                &s[10..12]
            ))
        }
        // GeneralizedTime: YYYYMMDDHHMMSSZ
        0x18 if s.len() >= 14 => Some(format!(
            "{}-{}-{}T{}:{}:{}Z",
            &s[0..4],
            &s[4..6],
            &s[6..8],
            &s[8..10],
            &s[10..12],
            &s[12..14]
        )),
        _ => Some(s.to_string()),
    }
}

fn first_oid(content: &[u8]) -> Option<String> {
    let item = read_der(content)?;
    (item.tag == 0x06).then(|| decode_oid(item.content))
}

fn decode_oid(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    let first = bytes[0];
    let mut arcs = vec![(first / 40) as u64, (first % 40) as u64];
    let mut val: u64 = 0;
    for &b in &bytes[1..] {
        val = (val << 7) | ((b & 0x7f) as u64);
        if (b & 0x80) == 0 {
            arcs.push(val);
            val = 0;
        }
    }
    arcs.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(".")
}

fn oid_friendly_name(oid: &str) -> String {
    match oid {
        "1.2.840.113549.1.1.1" => "RSA".into(),
        "1.2.840.113549.1.1.5" => "SHA1withRSA".into(),
        "1.2.840.113549.1.1.11" => "SHA256withRSA".into(),
        "1.2.840.113549.1.1.12" => "SHA384withRSA".into(),
        "1.2.840.113549.1.1.13" => "SHA512withRSA".into(),
        "1.2.840.10045.2.1" => "EC".into(),
        "1.2.840.10045.4.3.2" => "SHA256withECDSA".into(),
        "1.2.840.10045.4.3.3" => "SHA384withECDSA".into(),
        "1.2.840.10040.4.1" => "DSA".into(),
        other => other.to_string(),
    }
}

pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

/// Compact FIPS 180-4 SHA-1 used for X.509 fingerprints and JKS/PKCS#12 keystores.
pub(crate) fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xefcd_ab89,
        0x98ba_dcfe,
        0x1032_5476,
        0xc3d2_e1f0,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for block in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*chunk);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5a82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ed9_eba1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc),
                _ => (b ^ c ^ d, 0xca62_c1d6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}
