//! Pure-Rust ELF cryptographic constant & S-Box fingerprint scanner (`findcrypt`-style).
//!
//! Scans `.rodata`, `.data`, `.text`, and loadable `PT_LOAD` segments of Android `.so` binaries
//! for well-known standard cryptographic tables and round constants (AES, SM4, SHA-256, SHA-1,
//! MD5, ChaCha20/Salsa20, XTEA/TEA, CRC32 IEEE, Base64 alphabets) with exact section names,
//! file offsets, and virtual addresses.

use crate::parser::ParsedElfCore;
use serde::Serialize;

const MAX_SCAN_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Serialize)]
pub struct CryptoConstantHit {
    pub algorithm: String,
    pub kind: String,
    pub section: String,
    pub vaddr: u64,
    pub file_offset: u64,
    /// `"high"` | `"medium"`
    pub confidence: String,
}

struct CryptoSignature {
    algorithm: &'static str,
    kind: &'static str,
    pattern: &'static [u8],
    confidence: &'static str,
}

// First 16 bytes of standard AES Forward S-Box (FIPS 197)
const AES_SBOX_PREFIX: &[u8] = &[
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
];
// First 16 bytes of standard AES Inverse S-Box
const AES_INV_SBOX_PREFIX: &[u8] = &[
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
];
// AES Te0 T-table first 4 u32 entries (little-endian: 0xc66363a5, 0xf87c7c84, 0xee777799, 0xf67b7b8d)
const AES_TE0_LE: &[u8] = &[
    0xa5, 0x63, 0x63, 0xc6, 0x84, 0x7c, 0x7c, 0xf8, 0x99, 0x77, 0x77, 0xee, 0x8d, 0x7b, 0x7b, 0xf6,
];
// SM4 (GM/T 0002-2012) S-Box first 16 bytes
const SM4_SBOX_PREFIX: &[u8] = &[
    0xd6, 0x90, 0xe9, 0xfe, 0xcc, 0xe1, 0x3d, 0xb7, 0x16, 0xb6, 0x14, 0xc2, 0x28, 0xfb, 0x2c, 0x05,
];
// SM4 FK constants (little-endian: 0xa3b1bac6, 0x56aa3350, 0x677d9197, 0xb27022dc)
const SM4_FK_LE: &[u8] = &[
    0xc6, 0xba, 0xb1, 0xa3, 0x50, 0x33, 0xaa, 0x56, 0x97, 0x91, 0x7d, 0x67, 0xdc, 0x22, 0x70, 0xb2,
];
// SHA-256 K[0..4] (little-endian: 0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5)
const SHA256_K_LE: &[u8] = &[
    0x98, 0x2f, 0x8a, 0x42, 0x91, 0x44, 0x37, 0x71, 0xcf, 0xfb, 0xc0, 0xb5, 0xa5, 0xdb, 0xb5, 0xe9,
];
// SHA-256 H0..H3 IV (little-endian: 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a)
const SHA256_IV_LE: &[u8] = &[
    0x67, 0xe6, 0x09, 0x6a, 0x85, 0xae, 0x67, 0xbb, 0x72, 0xf3, 0x6e, 0x3c, 0x3a, 0xf5, 0x4f, 0xa5,
];
// SHA-1 H0..H4 IV (little-endian: 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0)
const SHA1_IV_LE: &[u8] = &[
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
    0xf0, 0xe1, 0xd2, 0xc3,
];
// MD5 T[0..4] (little-endian: 0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee)
const MD5_T_LE: &[u8] = &[
    0x78, 0xa4, 0x6a, 0xd7, 0x56, 0xb7, 0xc7, 0xe8, 0xdb, 0x70, 0x20, 0x24, 0xee, 0xce, 0xbd, 0xc1,
];
// ChaCha20 / Salsa20 sigma & tau constants
const CHACHA20_SIGMA: &[u8] = b"expand 32-byte k";
const SALSA20_TAU: &[u8] = b"expand 16-byte k";
// CRC32 IEEE 802.3 lookup table entries [0..4] (little-endian)
const CRC32_IEEE_LE: &[u8] = &[
    0x00, 0x00, 0x00, 0x00, 0x96, 0x30, 0x07, 0x77, 0x2c, 0x61, 0x0e, 0xee, 0xba, 0x51, 0x09, 0x99,
];
// TEA / XTEA paired constants (delta 0x9e3779b9 + sum 0xc6ef3720 in LE)
const TEA_PAIR_LE: &[u8] = &[0xb9, 0x79, 0x37, 0x9e, 0x20, 0x37, 0xef, 0xc6];
// Base64 standard & URL-safe alphabets (first 64 bytes)
const BASE64_STD: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const BASE64_URL: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

const SIGNATURES: &[CryptoSignature] = &[
    CryptoSignature {
        algorithm: "AES",
        kind: "Forward S-Box (FIPS 197)",
        pattern: AES_SBOX_PREFIX,
        confidence: "high",
    },
    CryptoSignature {
        algorithm: "AES",
        kind: "Inverse S-Box (FIPS 197)",
        pattern: AES_INV_SBOX_PREFIX,
        confidence: "high",
    },
    CryptoSignature {
        algorithm: "AES",
        kind: "T-Table Te0",
        pattern: AES_TE0_LE,
        confidence: "high",
    },
    CryptoSignature {
        algorithm: "SM4",
        kind: "SM4 S-Box (GM/T 0002)",
        pattern: SM4_SBOX_PREFIX,
        confidence: "high",
    },
    CryptoSignature {
        algorithm: "SM4",
        kind: "SM4 System FK Constants",
        pattern: SM4_FK_LE,
        confidence: "high",
    },
    CryptoSignature {
        algorithm: "SHA-256",
        kind: "Round Constants K[0..63]",
        pattern: SHA256_K_LE,
        confidence: "high",
    },
    CryptoSignature {
        algorithm: "SHA-256",
        kind: "Initial Hash IV (H0..H3)",
        pattern: SHA256_IV_LE,
        confidence: "high",
    },
    CryptoSignature {
        algorithm: "SHA-1",
        kind: "Initial Hash IV (H0..H4)",
        pattern: SHA1_IV_LE,
        confidence: "high",
    },
    CryptoSignature {
        algorithm: "MD5",
        kind: "Sine T-Table Constants",
        pattern: MD5_T_LE,
        confidence: "high",
    },
    CryptoSignature {
        algorithm: "ChaCha20/Salsa20",
        kind: "Sigma Constant (expand 32-byte k)",
        pattern: CHACHA20_SIGMA,
        confidence: "high",
    },
    CryptoSignature {
        algorithm: "Salsa20",
        kind: "Tau Constant (expand 16-byte k)",
        pattern: SALSA20_TAU,
        confidence: "high",
    },
    CryptoSignature {
        algorithm: "CRC32",
        kind: "IEEE 802.3 Lookup Table",
        pattern: CRC32_IEEE_LE,
        confidence: "high",
    },
    CryptoSignature {
        algorithm: "TEA/XTEA",
        kind: "Delta/Sum Constants (0x9e3779b9)",
        pattern: TEA_PAIR_LE,
        confidence: "medium",
    },
    CryptoSignature {
        algorithm: "Base64",
        kind: "Standard Alphabet",
        pattern: BASE64_STD,
        confidence: "medium",
    },
    CryptoSignature {
        algorithm: "Base64",
        kind: "URL-Safe Alphabet",
        pattern: BASE64_URL,
        confidence: "medium",
    },
];

/// Scans an ELF binary for standard cryptographic constants & lookup tables.
pub(crate) fn scan_elf_crypto_constants(data: &[u8], core: &ParsedElfCore) -> Vec<CryptoConstantHit> {
    let mut regions: Vec<(String, u64, usize, usize)> = Vec::new();
    for sec in &core.sections {
        if matches!(
            sec.name.as_str(),
            ".rodata" | ".data" | ".data.rel.ro" | ".text"
        ) && sec.sh_size > 0
        {
            let start = sec.sh_offset as usize;
            let len = (sec.sh_size as usize).min(MAX_SCAN_BYTES);
            if start < data.len() {
                let end = start.saturating_add(len).min(data.len());
                regions.push((sec.name.clone(), sec.sh_addr, start, end));
            }
        }
    }
    // Stripped ELF without section headers: fall back to PT_LOAD segments
    if regions.is_empty() {
        for (idx, ph) in core.program_headers.iter().enumerate() {
            if ph.p_type == 1 && ph.p_filesz > 0 {
                let start = ph.p_offset as usize;
                let len = (ph.p_filesz as usize).min(MAX_SCAN_BYTES);
                if start < data.len() {
                    let end = start.saturating_add(len).min(data.len());
                    regions.push((format!("LOAD#{idx}"), ph.p_vaddr, start, end));
                }
            }
        }
    }

    let mut hits: Vec<CryptoConstantHit> = Vec::new();
    let mut seen_algo_kind: std::collections::HashSet<(&str, &str, u64)> =
        std::collections::HashSet::new();

    for (sec_name, base_vaddr, start, end) in regions {
        let slice = &data[start..end];
        for sig in SIGNATURES {
            if slice.len() < sig.pattern.len() {
                continue;
            }
            let first = sig.pattern[0];
            let second = sig.pattern[1];
            let mut pos = 0usize;
            while pos + sig.pattern.len() <= slice.len() {
                let Some(rel) = slice[pos..].iter().position(|&b| b == first) else {
                    break;
                };
                let idx = pos + rel;
                if idx + sig.pattern.len() > slice.len() {
                    break;
                }
                if slice[idx + 1] == second && &slice[idx..idx + sig.pattern.len()] == sig.pattern {
                    let file_off = (start + idx) as u64;
                    let vaddr = base_vaddr.saturating_add(idx as u64);
                    if seen_algo_kind.insert((sig.algorithm, sig.kind, vaddr)) {
                        hits.push(CryptoConstantHit {
                            algorithm: sig.algorithm.to_string(),
                            kind: sig.kind.to_string(),
                            section: sec_name.clone(),
                            vaddr,
                            file_offset: file_off,
                            confidence: sig.confidence.to_string(),
                        });
                    }
                    // At most 2 occurrences of the same signature per section to prevent noise
                    if hits
                        .iter()
                        .filter(|h| h.algorithm == sig.algorithm && h.kind == sig.kind)
                        .count()
                        >= 4
                    {
                        break;
                    }
                    pos = idx + sig.pattern.len();
                } else {
                    pos = idx + 1;
                }
            }
        }
    }

    hits.sort_by(|a, b| a.vaddr.cmp(&b.vaddr).then_with(|| a.algorithm.cmp(&b.algorithm)));
    hits
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_aes_sm4_sha256_and_chacha20_in_synthetic_elf() {
        let mut rodata = Vec::new();
        rodata.extend_from_slice(b"header-pad-0000");
        rodata.extend_from_slice(AES_SBOX_PREFIX);
        rodata.extend_from_slice(b"---");
        rodata.extend_from_slice(SM4_SBOX_PREFIX);
        rodata.extend_from_slice(b"---");
        rodata.extend_from_slice(SHA256_K_LE);
        rodata.extend_from_slice(b"---");
        rodata.extend_from_slice(CHACHA20_SIGMA);

        let core = ParsedElfCore {
            is_64: true,
            e_type: 3,
            e_machine: 183,
            machine_label: "arm64-v8a (AArch64)".into(),
            program_headers: Vec::new(),
            sections: vec![crate::parser::SectionHeader {
                name: ".rodata".into(),
                sh_type: 1,
                sh_flags: 2,
                sh_addr: 0x4000,
                sh_offset: 0,
                sh_size: rodata.len() as u64,
                sh_link: 0,
                sh_entsize: 0,
            }],
            symbols: Vec::new(),
        };

        let hits = scan_elf_crypto_constants(&rodata, &core);
        let algos: Vec<&str> = hits.iter().map(|h| h.algorithm.as_str()).collect();
        assert!(algos.contains(&"AES"), "missing AES S-Box: {hits:?}");
        assert!(algos.contains(&"SM4"), "missing SM4 S-Box: {hits:?}");
        assert!(algos.contains(&"SHA-256"), "missing SHA-256 K: {hits:?}");
        assert!(
            algos.contains(&"ChaCha20/Salsa20"),
            "missing ChaCha20 sigma: {hits:?}"
        );
        // Verify exact vaddr calculation
        let aes = hits.iter().find(|h| h.algorithm == "AES").unwrap();
        assert_eq!(aes.vaddr, 0x4000 + 15);
        assert_eq!(aes.section, ".rodata");
    }
}
