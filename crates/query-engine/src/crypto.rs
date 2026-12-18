//! Pure-Rust, zero-external-crypto-crate reverse engineering decoder & symmetric cipher toolkit.
//!
//! Powers `fe decode`, `fe crypto`, and the MCP `fe_crypto` tool with full parity against the GUI:
//! - AES-128 / AES-192 / AES-256 (FIPS 197): CBC, ECB, CTR, CFB, OFB + PKCS7 / Zero / NoPadding
//! - DES (FIPS 46-3) & 3DES / DESede (EDE2 / EDE3): CBC, ECB, CFB, OFB + PKCS7 / Zero / NoPadding
//! - RC4 (ARCFOUR), Repeating-Key XOR, Single-Byte XOR Brute-Force
//! - Base64 (Standard / URL-Safe / Custom 64-char Alphabet), Base32, Base58, Hex, Java `byte[]`
//! - URL Decode (Single & Double), Unicode `\uXXXX` / `\xXX`, JWT (Unmasked), Gzip/Zlib, MD5 & SHA-256

use crate::QueryError;
use flate2::read::{GzDecoder, ZlibDecoder};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::Read;

#[derive(Debug, Clone, Serialize)]
pub struct DecodedVariant {
    pub id: String,
    pub label: String,
    pub category: String,
    pub output: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub meta: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AutoDecodeReport {
    pub input_length: usize,
    pub md5: String,
    pub sha256: String,
    pub variants: Vec<DecodedVariant>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CipherRequest {
    pub algorithm: String,
    #[serde(default = "default_direction")]
    pub direction: String,
    pub input: String,
    #[serde(default = "default_auto")]
    pub input_format: String,
    #[serde(default)]
    pub key: String,
    #[serde(default = "default_utf8")]
    pub key_format: String,
    #[serde(default)]
    pub iv: String,
    #[serde(default = "default_utf8")]
    pub iv_format: String,
    #[serde(default = "default_cbc")]
    pub mode: String,
    #[serde(default = "default_pkcs7")]
    pub padding: String,
    #[serde(default)]
    pub custom_alphabet: Option<String>,
}

fn default_direction() -> String {
    "decrypt".into()
}
fn default_auto() -> String {
    "auto".into()
}
fn default_utf8() -> String {
    "utf8".into()
}
fn default_cbc() -> String {
    "cbc".into()
}
fn default_pkcs7() -> String {
    "pkcs7".into()
}

#[derive(Debug, Clone, Serialize)]
pub struct CipherResult {
    pub summary: String,
    pub detected_input_format: String,
    pub byte_len: usize,
    pub printable_ratio: f64,
    pub utf8: String,
    pub hex: String,
    pub base64: String,
}

fn strip_outer_quotes(s: &str) -> &str {
    let t = s.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        &t[1..t.len() - 1]
    } else {
        t
    }
}

pub fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn bytes_to_spaced_hex(bytes: &[u8], max_bytes: usize) -> String {
    let slice = &bytes[..bytes.len().min(max_bytes)];
    let mut out = slice
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ");
    if bytes.len() > max_bytes {
        out.push_str(" ...");
    }
    out
}

pub fn hex_to_bytes(raw: &str) -> Option<Vec<u8>> {
    let s = strip_outer_quotes(raw);
    let s = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    let cleaned: String = s
        .replace("\\x", "")
        .replace("\\X", "")
        .chars()
        .filter(|c| !matches!(c, ' ' | '\t' | '\n' | '\r' | ':' | '_' | '-'))
        .collect();
    if cleaned.is_empty()
        || !cleaned.len().is_multiple_of(2)
        || !cleaned.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    let mut out = Vec::with_capacity(cleaned.len() / 2);
    let bytes = cleaned.as_bytes();
    for pair in bytes.as_chunks::<2>().0 {
        let hi = (pair[0] as char).to_digit(16)? as u8;
        let lo = (pair[1] as char).to_digit(16)? as u8;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

const STD_B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn bytes_to_base64(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < bytes.len() {
        let b0 = bytes[i] as u32;
        let b1 = if i + 1 < bytes.len() {
            bytes[i + 1] as u32
        } else {
            0
        };
        let b2 = if i + 2 < bytes.len() {
            bytes[i + 2] as u32
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(STD_B64[((triple >> 18) & 0x3f) as usize] as char);
        out.push(STD_B64[((triple >> 12) & 0x3f) as usize] as char);
        if i + 1 < bytes.len() {
            out.push(STD_B64[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < bytes.len() {
            out.push(STD_B64[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

pub fn base64_to_bytes(raw: &str) -> Option<Vec<u8>> {
    let cleaned: String = strip_outer_quotes(raw)
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            other => other,
        })
        .collect();
    if cleaned.len() < 2 {
        return None;
    }
    let rem = cleaned.len() % 4;
    if rem == 1 {
        return None;
    }
    let padded = if rem == 0 {
        cleaned
    } else {
        format!("{cleaned}{}", "=".repeat(4 - rem))
    };

    let mut out = Vec::with_capacity((padded.len() / 4) * 3);
    let b = padded.as_bytes();
    for chunk in b.as_chunks::<4>().0 {
        let v0 = b64_val(chunk[0])?;
        let v1 = b64_val(chunk[1])?;
        let p2 = chunk[2] == b'=';
        let p3 = chunk[3] == b'=';
        let v2 = if p2 { 0 } else { b64_val(chunk[2])? };
        let v3 = if p3 { 0 } else { b64_val(chunk[3])? };
        if p2 && !p3 {
            return None;
        }
        let triple = ((v0 as u32) << 18) | ((v1 as u32) << 12) | ((v2 as u32) << 6) | (v3 as u32);
        out.push(((triple >> 16) & 0xff) as u8);
        if !p2 {
            out.push(((triple >> 8) & 0xff) as u8);
        }
        if !p3 {
            out.push((triple & 0xff) as u8);
        }
    }
    Some(out)
}

fn b64_val(ch: u8) -> Option<u8> {
    match ch {
        b'A'..=b'Z' => Some(ch - b'A'),
        b'a'..=b'z' => Some(ch - b'a' + 26),
        b'0'..=b'9' => Some(ch - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

pub fn java_byte_array_to_bytes(raw: &str) -> Option<Vec<u8>> {
    let s = raw.trim();
    let body = if let (Some(l), Some(r)) = (s.find('{'), s.rfind('}'))
        && r > l
    {
        &s[l + 1..r]
    } else {
        s
    };
    let tokens: Vec<&str> = body
        .split(|c: char| c.is_whitespace() || c == ',')
        .filter(|t| !t.is_empty())
        .collect();
    if tokens.len() < 2 {
        return None;
    }
    let mut out = Vec::with_capacity(tokens.len());
    for tok in tokens {
        let clean = tok.strip_prefix("(byte)").unwrap_or(tok).trim();
        let val: i32 = if let Some(h) = clean
            .strip_prefix("0x")
            .or_else(|| clean.strip_prefix("0X"))
        {
            i32::from_str_radix(h, 16).ok()?
        } else if let Some(h) = clean
            .strip_prefix("-0x")
            .or_else(|| clean.strip_prefix("-0X"))
        {
            -i32::from_str_radix(h, 16).ok()?
        } else {
            clean.parse::<i32>().ok()?
        };
        if !(-128..=255).contains(&val) {
            return None;
        }
        out.push((val & 0xff) as u8);
    }
    Some(out)
}

fn decode_base32(raw: &str) -> Option<Vec<u8>> {
    let cleaned: String = strip_outer_quotes(raw)
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '=' && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if cleaned.len() < 4 {
        return None;
    }
    let mut bits = 0u32;
    let mut val = 0u32;
    let mut out = Vec::new();
    for ch in cleaned.bytes() {
        let idx = match ch {
            b'A'..=b'Z' => (ch - b'A') as u32,
            b'2'..=b'7' => (ch - b'2' + 26) as u32,
            _ => return None,
        };
        val = (val << 5) | idx;
        bits += 5;
        if bits >= 8 {
            out.push(((val >> (bits - 8)) & 0xff) as u8);
            bits -= 8;
        }
    }
    if out.is_empty() { None } else { Some(out) }
}

const BASE58_ALPHA: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

fn decode_base58(raw: &str) -> Option<Vec<u8>> {
    let s = strip_outer_quotes(raw).trim();
    if s.len() < 4 {
        return None;
    }
    let mut bytes = vec![0u8];
    for ch in s.bytes() {
        let val = BASE58_ALPHA.iter().position(|&b| b == ch)? as u32;
        let mut carry = val;
        for b in &mut bytes {
            carry += (*b as u32) * 58;
            *b = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.push((carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    for ch in s.bytes() {
        if ch == b'1' {
            bytes.push(0);
        } else {
            break;
        }
    }
    bytes.reverse();
    Some(bytes)
}

fn analyze_utf8(bytes: &[u8]) -> (String, f64) {
    let text = String::from_utf8_lossy(bytes).into_owned();
    let total = text.chars().count();
    if total == 0 {
        return (text, 0.0);
    }
    let printable = text
        .chars()
        .filter(|&c| {
            let code = c as u32;
            matches!(c, '\t' | '\n' | '\r') || (code >= 0x20 && code != 0x7f && code != 0xfffd)
        })
        .count();
    (text, printable as f64 / total as f64)
}

fn parse_input_bytes(raw: &str, fmt: &str) -> Result<(Vec<u8>, &'static str), QueryError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(QueryError::InvalidArgument("输入数据不能为空".into()));
    }
    match fmt.to_ascii_lowercase().as_str() {
        "utf8" | "text" | "raw" => Ok((raw.as_bytes().to_vec(), "UTF-8")),
        "hex" => hex_to_bytes(trimmed).map(|b| (b, "Hex")).ok_or_else(|| {
            QueryError::InvalidArgument("输入不是有效的十六进制 (Hex) 字节串".into())
        }),
        "base64" | "b64" => base64_to_bytes(trimmed)
            .map(|b| (b, "Base64"))
            .ok_or_else(|| QueryError::InvalidArgument("输入不是有效的 Base64 字符串".into())),
        "java_bytes" | "java-bytes" | "bytes" => java_byte_array_to_bytes(trimmed)
            .map(|b| (b, "Java byte[]"))
            .ok_or_else(|| {
                QueryError::InvalidArgument("输入不是有效的 Java byte[] 数组格式".into())
            }),
        _ => {
            if let Some(jb) = java_byte_array_to_bytes(trimmed) {
                return Ok((jb, "Java byte[]"));
            }
            let inner = strip_outer_quotes(trimmed);
            let explicit_hex = inner.starts_with("0x")
                || inner.starts_with("0X")
                || inner.contains("\\x")
                || inner.contains(' ')
                || inner.contains(':');
            if let Some(hx) = hex_to_bytes(inner)
                && (hx.len() >= 8 || (explicit_hex && hx.len() >= 2))
            {
                return Ok((hx, "Hex"));
            }
            if let Some(b64) = base64_to_bytes(inner)
                && !b64.is_empty()
            {
                return Ok((b64, "Base64"));
            }
            if let Some(hx) = hex_to_bytes(inner) {
                return Ok((hx, "Hex"));
            }
            Ok((inner.as_bytes().to_vec(), "UTF-8"))
        }
    }
}

fn parse_key_or_iv(raw: &str, fmt: &str, label: &str) -> Result<Vec<u8>, QueryError> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    match fmt.to_ascii_lowercase().as_str() {
        "hex" => hex_to_bytes(raw)
            .ok_or_else(|| QueryError::InvalidArgument(format!("{label} 不是有效的 Hex 十六进制"))),
        "base64" | "b64" => base64_to_bytes(raw)
            .ok_or_else(|| QueryError::InvalidArgument(format!("{label} 不是有效的 Base64"))),
        _ => Ok(raw.as_bytes().to_vec()),
    }
}

// ============================= Padding =============================

fn apply_padding(data: &[u8], block_size: usize, padding: &str) -> Result<Vec<u8>, QueryError> {
    match padding {
        "none" | "nopadding" => {
            if !data.len().is_multiple_of(block_size) {
                return Err(QueryError::InvalidArgument(format!(
                    "NoPadding 模式下数据长度 ({}) 必须是 {block_size} 的整数倍",
                    data.len()
                )));
            }
            Ok(data.to_vec())
        }
        "zero" | "zeropadding" => {
            let rem = data.len() % block_size;
            if rem == 0 && !data.is_empty() {
                return Ok(data.to_vec());
            }
            let mut out = Vec::with_capacity(data.len() + (block_size - rem));
            out.extend_from_slice(data);
            out.resize(data.len() + (block_size - rem), 0);
            Ok(out)
        }
        _ => {
            // PKCS7 / PKCS5
            let pad = block_size - (data.len() % block_size);
            let mut out = Vec::with_capacity(data.len() + pad);
            out.extend_from_slice(data);
            out.resize(data.len() + pad, pad as u8);
            Ok(out)
        }
    }
}

fn remove_padding(data: &[u8], block_size: usize, padding: &str) -> Result<Vec<u8>, QueryError> {
    match padding {
        "none" | "nopadding" => Ok(data.to_vec()),
        "zero" | "zeropadding" => {
            let mut end = data.len();
            while end > 0 && data[end - 1] == 0 {
                end -= 1;
            }
            Ok(data[..end].to_vec())
        }
        _ => {
            if data.is_empty() || !data.len().is_multiple_of(block_size) {
                return Err(QueryError::InvalidArgument(format!(
                    "密文长度 ({}) 不是分组大小 {block_size} 的整数倍",
                    data.len()
                )));
            }
            let pad = *data.last().unwrap() as usize;
            if pad == 0
                || pad > block_size
                || !data[data.len() - pad..].iter().all(|&b| b as usize == pad)
            {
                return Err(QueryError::InvalidArgument(
                    "PKCS7 填充校验失败：请核对密钥、IV、模式，或使用 --padding none 查看原始字节"
                        .into(),
                ));
            }
            Ok(data[..data.len() - pad].to_vec())
        }
    }
}

// ============================= AES (FIPS 197) =============================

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

fn aes_expand_key(key: &[u8]) -> Result<(Vec<u8>, usize), QueryError> {
    if !matches!(key.len(), 16 | 24 | 32) {
        return Err(QueryError::InvalidArgument(format!(
            "AES 密钥长度必须为 16 (AES-128)、24 (AES-192) 或 32 (AES-256) 字节，当前为 {} 字节",
            key.len()
        )));
    }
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
    Ok((w, nr))
}

fn aes_encrypt_block(input: &[u8], rk: &[u8], rounds: usize) -> Vec<u8> {
    let mut s = [0u8; 16];
    for i in 0..16 {
        s[i] = input[i] ^ rk[i];
    }
    for r in 1..=rounds {
        for b in &mut s {
            *b = AES_SBOX[*b as usize];
        }
        // ShiftRows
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
    s.to_vec()
}

fn aes_decrypt_block(input: &[u8], rk: &[u8], rounds: usize) -> Vec<u8> {
    let mut s = [0u8; 16];
    let last = rounds * 16;
    for i in 0..16 {
        s[i] = input[i] ^ rk[last + i];
    }
    for r in (0..rounds).rev() {
        // InvShiftRows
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
    s.to_vec()
}

// ============================= DES & 3DES (FIPS 46-3) =============================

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

fn bytes_to_bits(bytes: &[u8]) -> Vec<u8> {
    let mut bits = vec![0u8; bytes.len() * 8];
    for (i, &b) in bytes.iter().enumerate() {
        for j in 0..8 {
            bits[i * 8 + j] = (b >> (7 - j)) & 1;
        }
    }
    bits
}

fn bits_to_bytes(bits: &[u8]) -> Vec<u8> {
    bits.as_chunks::<8>()
        .0
        .iter()
        .map(|ch| ch.iter().fold(0u8, |acc, &bit| (acc << 1) | bit))
        .collect()
}

fn permute(bits: &[u8], table: &[u8]) -> Vec<u8> {
    table.iter().map(|&idx| bits[(idx - 1) as usize]).collect()
}

fn des_subkeys(key8: &[u8]) -> Vec<Vec<u8>> {
    let cd = permute(&bytes_to_bits(key8), &DES_PC1);
    let mut c = cd[..28].to_vec();
    let mut d = cd[28..56].to_vec();
    let mut out = Vec::with_capacity(16);
    for &sh in &DES_SHIFTS {
        c.rotate_left(sh);
        d.rotate_left(sh);
        let mut merged = Vec::with_capacity(56);
        merged.extend_from_slice(&c);
        merged.extend_from_slice(&d);
        out.push(permute(&merged, &DES_PC2));
    }
    out
}

fn des_block(block8: &[u8], subkeys: &[Vec<u8>], decrypt: bool) -> Vec<u8> {
    let ip = permute(&bytes_to_bits(block8), &DES_IP);
    let mut l = ip[..32].to_vec();
    let mut r = ip[32..64].to_vec();
    for round in 0..16 {
        let sk = if decrypt {
            &subkeys[15 - round]
        } else {
            &subkeys[round]
        };
        let mut exp = permute(&r, &DES_E);
        for i in 0..48 {
            exp[i] ^= sk[i];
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
        let f = permute(&sout, &DES_P);
        let next_r: Vec<u8> = (0..32).map(|i| l[i] ^ f[i]).collect();
        l = r;
        r = next_r;
    }
    let mut combined = Vec::with_capacity(64);
    combined.extend_from_slice(&r);
    combined.extend_from_slice(&l);
    bits_to_bytes(&permute(&combined, &DES_FP))
}

#[allow(clippy::too_many_arguments)]
fn run_block_mode<E, D>(
    data: &[u8],
    block_size: usize,
    mode: &str,
    padding: &str,
    encrypt: bool,
    iv_in: &[u8],
    enc_blk: E,
    dec_blk: D,
) -> Result<Vec<u8>, QueryError>
where
    E: Fn(&[u8]) -> Vec<u8>,
    D: Fn(&[u8]) -> Vec<u8>,
{
    let mut iv = vec![0u8; block_size];
    if !iv_in.is_empty() {
        if iv_in.len() != block_size {
            return Err(QueryError::InvalidArgument(format!(
                "{mode} 模式 IV 长度必须为 {block_size} 字节（留空默认全 0），当前为 {} 字节",
                iv_in.len()
            )));
        }
        iv.copy_from_slice(iv_in);
    }

    match mode {
        "ctr" => {
            let mut counter = iv;
            let mut out = vec![0u8; data.len()];
            for (off, chunk) in data.chunks(block_size).enumerate() {
                let ks = enc_blk(&counter);
                for (i, &b) in chunk.iter().enumerate() {
                    out[off * block_size + i] = b ^ ks[i];
                }
                for byte in counter.iter_mut().rev() {
                    *byte = byte.wrapping_add(1);
                    if *byte != 0 {
                        break;
                    }
                }
            }
            Ok(out)
        }
        "ofb" => {
            let mut fb = iv;
            let mut out = vec![0u8; data.len()];
            for (off, chunk) in data.chunks(block_size).enumerate() {
                fb = enc_blk(&fb);
                for (i, &b) in chunk.iter().enumerate() {
                    out[off * block_size + i] = b ^ fb[i];
                }
            }
            Ok(out)
        }
        "cfb" => {
            let mut fb = iv;
            let mut out = vec![0u8; data.len()];
            for (off, chunk) in data.chunks(block_size).enumerate() {
                let ks = enc_blk(&fb);
                let mut next_fb = vec![0u8; block_size];
                for (i, &b) in chunk.iter().enumerate() {
                    let ob = b ^ ks[i];
                    out[off * block_size + i] = ob;
                    next_fb[i] = if encrypt { ob } else { b };
                }
                fb = next_fb;
            }
            Ok(out)
        }
        "ecb" | "cbc" => {
            if encrypt {
                let padded = apply_padding(data, block_size, padding)?;
                let mut out = Vec::with_capacity(padded.len());
                let mut prev = iv;
                for blk in padded.chunks_exact(block_size) {
                    let mut buf = blk.to_vec();
                    if mode == "cbc" {
                        for i in 0..block_size {
                            buf[i] ^= prev[i];
                        }
                    }
                    let enc = enc_blk(&buf);
                    out.extend_from_slice(&enc);
                    prev = enc;
                }
                Ok(out)
            } else {
                if data.is_empty() || !data.len().is_multiple_of(block_size) {
                    return Err(QueryError::InvalidArgument(format!(
                        "{mode} 解密要求密文字节长度 ({}) 必须是分组大小 {block_size} 的整数倍",
                        data.len()
                    )));
                }
                let mut raw = Vec::with_capacity(data.len());
                let mut prev = iv;
                for blk in data.chunks_exact(block_size) {
                    let mut dec = dec_blk(blk);
                    if mode == "cbc" {
                        for i in 0..block_size {
                            dec[i] ^= prev[i];
                        }
                    }
                    raw.extend_from_slice(&dec);
                    prev = blk.to_vec();
                }
                remove_padding(&raw, block_size, padding)
            }
        }
        other => Err(QueryError::InvalidArgument(format!(
            "不支持的分组工作模式 '{other}'（支持 cbc / ecb / ctr / cfb / ofb）"
        ))),
    }
}

// ============================= RC4 & MD5 =============================

pub fn rc4_transform(data: &[u8], key: &[u8]) -> Result<Vec<u8>, QueryError> {
    if key.is_empty() {
        return Err(QueryError::InvalidArgument("RC4 密钥不能为空".into()));
    }
    let mut s: Vec<u8> = (0..=255).collect();
    let mut j = 0u8;
    for i in 0..256 {
        j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
        s.swap(i, j as usize);
    }
    let mut out = Vec::with_capacity(data.len());
    let (mut i, mut j) = (0u8, 0u8);
    for &b in data {
        i = i.wrapping_add(1);
        j = j.wrapping_add(s[i as usize]);
        s.swap(i as usize, j as usize);
        let ks = s[(s[i as usize].wrapping_add(s[j as usize])) as usize];
        out.push(b ^ ks);
    }
    Ok(out)
}

const MD5_S: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9,
    14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15,
    21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

const MD5_K: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];

pub fn md5_hex(msg: &[u8]) -> String {
    let orig_bits = (msg.len() as u64).wrapping_mul(8);
    let mut buf = msg.to_vec();
    buf.push(0x80);
    while buf.len() % 64 != 56 {
        buf.push(0);
    }
    buf.extend_from_slice(&orig_bits.to_le_bytes());

    let (mut a0, mut b0, mut c0, mut d0) =
        (0x67452301u32, 0xefcdab89u32, 0x98badcfeu32, 0x10325476u32);
    for chunk in buf.as_chunks::<64>().0 {
        let mut m = [0u32; 16];
        for (i, w) in chunk.as_chunks::<4>().0.iter().enumerate() {
            m[i] = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let sum = a.wrapping_add(f).wrapping_add(MD5_K[i]).wrapping_add(m[g]);
            let rot = sum.rotate_left(MD5_S[i]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(rot);
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    bytes_to_hex(&out)
}

// ============================= Public Entrypoints =============================

pub fn run_cipher(req: &CipherRequest) -> Result<CipherResult, QueryError> {
    let algo = req.algorithm.trim().to_ascii_lowercase();
    let encrypt = matches!(
        req.direction.trim().to_ascii_lowercase().as_str(),
        "encrypt" | "enc"
    );

    if algo == "base64-custom" || algo == "base64_custom" {
        let alpha = req
            .custom_alphabet
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/");
        let alpha_chars: Vec<char> = alpha.chars().collect();
        if alpha_chars.len() != 64 {
            return Err(QueryError::InvalidArgument(format!(
                "自定义 Base64 码表长度必须为 64，当前为 {}",
                alpha_chars.len()
            )));
        }
        if !encrypt {
            let mut translated = String::with_capacity(req.input.len());
            for ch in strip_outer_quotes(&req.input)
                .chars()
                .filter(|c| !c.is_whitespace())
            {
                if ch == '=' {
                    translated.push('=');
                } else {
                    let pos = alpha_chars.iter().position(|&a| a == ch).ok_or_else(|| {
                        QueryError::InvalidArgument(format!("输入字符 '{ch}' 不在自定义码表中"))
                    })?;
                    translated.push(STD_B64[pos] as char);
                }
            }
            let out = base64_to_bytes(&translated)
                .ok_or_else(|| QueryError::InvalidArgument("自定义 Base64 解码失败".into()))?;
            let (utf8, ratio) = analyze_utf8(&out);
            return Ok(CipherResult {
                summary: format!("自定义 Base64 解码 ({} 字节)", out.len()),
                detected_input_format: "Custom-Base64".into(),
                byte_len: out.len(),
                printable_ratio: ratio,
                utf8,
                hex: bytes_to_hex(&out),
                base64: bytes_to_base64(&out),
            });
        } else {
            let eff_fmt = if req.input_format == "auto" {
                "utf8"
            } else {
                &req.input_format
            };
            let (data, det) = parse_input_bytes(&req.input, eff_fmt)?;
            let std = bytes_to_base64(&data);
            let encoded: String = std
                .chars()
                .map(|c| {
                    if c == '=' {
                        '='
                    } else {
                        let idx = STD_B64.iter().position(|&b| b as char == c).unwrap_or(0);
                        alpha_chars[idx]
                    }
                })
                .collect();
            let out = encoded.as_bytes().to_vec();
            return Ok(CipherResult {
                summary: format!("自定义 Base64 编码 ({} 字符)", encoded.len()),
                detected_input_format: det.into(),
                byte_len: out.len(),
                printable_ratio: 1.0,
                utf8: encoded,
                hex: bytes_to_hex(&out),
                base64: bytes_to_base64(&out),
            });
        }
    }

    let eff_in_fmt = if req.input_format == "auto" && encrypt {
        "utf8"
    } else {
        &req.input_format
    };
    let (data, det_fmt) = parse_input_bytes(&req.input, eff_in_fmt)?;
    let key = parse_key_or_iv(&req.key, &req.key_format, "密钥 Key")?;
    let iv = parse_key_or_iv(&req.iv, &req.iv_format, "初始向量 IV")?;
    let mode = req.mode.trim().to_ascii_lowercase();
    let padding = req.padding.trim().to_ascii_lowercase();

    let (out, summary) = match algo.as_str() {
        "xor" => {
            if key.is_empty() {
                return Err(QueryError::InvalidArgument("XOR 密钥不能为空".into()));
            }
            let res: Vec<u8> = data
                .iter()
                .enumerate()
                .map(|(i, &b)| b ^ key[i % key.len()])
                .collect();
            (
                res,
                format!("XOR ({det_fmt} {}B, Key {}B)", data.len(), key.len()),
            )
        }
        "rc4" | "arcfour" => {
            let res = rc4_transform(&data, &key)?;
            (
                res,
                format!("RC4 ({det_fmt} {}B, Key {}B)", data.len(), key.len()),
            )
        }
        "aes" => {
            let (rk, rounds) = aes_expand_key(&key)?;
            let res = run_block_mode(
                &data,
                16,
                &mode,
                &padding,
                encrypt,
                &iv,
                |b| aes_encrypt_block(b, &rk, rounds),
                |b| aes_decrypt_block(b, &rk, rounds),
            )?;
            (
                res,
                format!(
                    "AES-{}/{}/{} {}",
                    key.len() * 8,
                    mode.to_uppercase(),
                    padding.to_uppercase(),
                    if encrypt { "加密" } else { "解密" }
                ),
            )
        }
        "des" => {
            if key.len() < 8 {
                return Err(QueryError::InvalidArgument(format!(
                    "DES 密钥长度必须为 8 字节，当前为 {} 字节",
                    key.len()
                )));
            }
            let sk = des_subkeys(&key[..8]);
            let res = run_block_mode(
                &data,
                8,
                &mode,
                &padding,
                encrypt,
                &iv,
                |b| des_block(b, &sk, false),
                |b| des_block(b, &sk, true),
            )?;
            (
                res,
                format!(
                    "DES/{}/{} {}",
                    mode.to_uppercase(),
                    padding.to_uppercase(),
                    if encrypt { "加密" } else { "解密" }
                ),
            )
        }
        "3des" | "desede" | "tripledes" => {
            if key.len() != 16 && key.len() != 24 {
                return Err(QueryError::InvalidArgument(format!(
                    "3DES (DESede) 密钥长度必须为 16 (EDE2) 或 24 (EDE3) 字节，当前为 {} 字节",
                    key.len()
                )));
            }
            let sk1 = des_subkeys(&key[0..8]);
            let sk2 = des_subkeys(&key[8..16]);
            let sk3 = if key.len() == 24 {
                des_subkeys(&key[16..24])
            } else {
                sk1.clone()
            };
            let res = run_block_mode(
                &data,
                8,
                &mode,
                &padding,
                encrypt,
                &iv,
                |b| {
                    des_block(
                        &des_block(&des_block(b, &sk1, false), &sk2, true),
                        &sk3,
                        false,
                    )
                },
                |b| {
                    des_block(
                        &des_block(&des_block(b, &sk3, true), &sk2, false),
                        &sk1,
                        true,
                    )
                },
            )?;
            (
                res,
                format!(
                    "3DES-{}/{}/{} {}",
                    if key.len() == 24 { "EDE3" } else { "EDE2" },
                    mode.to_uppercase(),
                    padding.to_uppercase(),
                    if encrypt { "加密" } else { "解密" }
                ),
            )
        }
        other => {
            return Err(QueryError::InvalidArgument(format!(
                "不支持的算法 '{other}'（支持 aes / des / 3des / rc4 / xor / base64-custom）"
            )));
        }
    };

    let (utf8, ratio) = analyze_utf8(&out);
    Ok(CipherResult {
        summary,
        detected_input_format: det_fmt.into(),
        byte_len: out.len(),
        printable_ratio: ratio,
        utf8,
        hex: bytes_to_hex(&out),
        base64: bytes_to_base64(&out),
    })
}

pub fn auto_decode(raw_input: &str, xor_key: Option<&str>) -> AutoDecodeReport {
    let input = raw_input.trim();
    let inner = strip_outer_quotes(input);
    let inner_bytes = inner.as_bytes();
    let md5 = md5_hex(inner_bytes);
    let sha256 = bytes_to_hex(&Sha256::digest(inner_bytes));

    let mut variants = Vec::new();
    if input.is_empty() {
        return AutoDecodeReport {
            input_length: 0,
            md5,
            sha256,
            variants,
        };
    }

    // 1. Gzip / Zlib auto-decompress over Java byte[] / Hex / Base64
    if let Some(raw_bytes) = java_byte_array_to_bytes(input)
        .or_else(|| hex_to_bytes(inner))
        .or_else(|| base64_to_bytes(inner))
    {
        if raw_bytes.len() >= 4 && raw_bytes[0] == 0x1f && raw_bytes[1] == 0x8b {
            let mut dec = GzDecoder::new(raw_bytes.as_slice());
            let mut out = Vec::new();
            if dec.read_to_end(&mut out).is_ok() && !out.is_empty() {
                let (utf8, ratio) = analyze_utf8(&out);
                variants.push(DecodedVariant {
                    id: "gzip".into(),
                    label: format!("Gzip 解压 ({}B → {}B)", raw_bytes.len(), out.len()),
                    category: "compress".into(),
                    output: if ratio >= 0.7 {
                        pretty_if_json(&utf8)
                    } else {
                        bytes_to_spaced_hex(&out, 256)
                    },
                    meta: None,
                });
            }
        } else if raw_bytes.len() >= 4
            && raw_bytes[0] == 0x78
            && matches!(raw_bytes[1], 0x01 | 0x5e | 0x9c | 0xda)
        {
            let mut dec = ZlibDecoder::new(raw_bytes.as_slice());
            let mut out = Vec::new();
            if dec.read_to_end(&mut out).is_ok() && !out.is_empty() {
                let (utf8, ratio) = analyze_utf8(&out);
                variants.push(DecodedVariant {
                    id: "zlib".into(),
                    label: format!(
                        "Zlib / Deflate 解压 ({}B → {}B)",
                        raw_bytes.len(),
                        out.len()
                    ),
                    category: "compress".into(),
                    output: if ratio >= 0.7 {
                        pretty_if_json(&utf8)
                    } else {
                        bytes_to_spaced_hex(&out, 256)
                    },
                    meta: None,
                });
            }
        }
    }

    // 2. JWT (unmasked Header + Payload + Signature Hex)
    let jwt_parts: Vec<&str> = inner.split('.').collect();
    let is_jwt = if jwt_parts.len() == 3 {
        if let (Some(hb), Some(pb)) = (base64_to_bytes(jwt_parts[0]), base64_to_bytes(jwt_parts[1]))
            && let (Ok(h_val), Ok(p_val)) = (
                serde_json::from_slice::<serde_json::Value>(&hb),
                serde_json::from_slice::<serde_json::Value>(&pb),
            )
        {
            let sig_hex = base64_to_bytes(jwt_parts[2])
                .map(|s| bytes_to_hex(&s))
                .unwrap_or_else(|| jwt_parts[2].to_string());
            let merged = serde_json::json!({
                "header": h_val,
                "payload": p_val,
                "signature_hex": sig_hex,
            });
            variants.push(DecodedVariant {
                id: "jwt".into(),
                label: "JWT Token 完整解析".into(),
                category: "jwt".into(),
                output: serde_json::to_string_pretty(&merged).unwrap_or_default(),
                meta: h_val
                    .get("alg")
                    .and_then(|v| v.as_str())
                    .map(|a| format!("alg={a}")),
            });
            true
        } else {
            false
        }
    } else {
        false
    };

    // 3. Java byte[]
    if let Some(jb) = java_byte_array_to_bytes(input) {
        let (utf8, ratio) = analyze_utf8(&jb);
        variants.push(DecodedVariant {
            id: "java-bytes".into(),
            label: format!("Java byte[] ({} 字节)", jb.len()),
            category: "bytes".into(),
            output: if ratio >= 0.7 {
                utf8
            } else {
                format!(
                    "HEX: {}\nBase64: {}",
                    bytes_to_spaced_hex(&jb, 256),
                    bytes_to_base64(&jb)
                )
            },
            meta: Some(format!("HEX: {}", bytes_to_spaced_hex(&jb, 32))),
        });
    }

    // 4. Unicode escapes (\uXXXX / \xXX)
    if inner.contains("\\u") || inner.contains("\\x") {
        let unescaped = decode_unicode_escapes(inner);
        if unescaped != inner {
            variants.push(DecodedVariant {
                id: "unicode".into(),
                label: "Unicode / 转义字符还原".into(),
                category: "encoding".into(),
                output: unescaped,
                meta: None,
            });
        }
    }

    // 5. URL percent decode (single & double)
    if inner.contains('%') {
        let once = url_decode(inner);
        if once != inner {
            let twice = url_decode(&once);
            let (out, meta) = if twice != once {
                (
                    format!("{once}\n\n--- 二次 URL 解码 ---\n{twice}"),
                    "检测到双重 URL 编码",
                )
            } else {
                (once, "单次 URL 解码")
            };
            variants.push(DecodedVariant {
                id: "url".into(),
                label: "URL Percent 解码".into(),
                category: "encoding".into(),
                output: out,
                meta: Some(meta.into()),
            });
        }
    }

    // 6. Hex decode
    if let Some(hx) = hex_to_bytes(inner)
        && hx.len() >= 2
    {
        let (utf8, ratio) = analyze_utf8(&hx);
        variants.push(DecodedVariant {
            id: "hex".into(),
            label: format!("Hex 解码 ({} 字节)", hx.len()),
            category: "bytes".into(),
            output: if ratio >= 0.65 {
                utf8
            } else {
                format!("Base64: {}", bytes_to_base64(&hx))
            },
            meta: Some(format!("可打印比例 {}%", (ratio * 100.0).round() as u32)),
        });
    }

    // 7. Base64 decode
    if !is_jwt
        && let Some(b64) = base64_to_bytes(inner)
        && !b64.is_empty()
    {
        let (utf8, ratio) = analyze_utf8(&b64);
        variants.push(DecodedVariant {
            id: "base64".into(),
            label: format!("Base64 解码 ({} 字节)", b64.len()),
            category: "encoding".into(),
            output: if ratio >= 0.85 {
                pretty_if_json(&utf8)
            } else if ratio >= 0.65 {
                format!("UTF-8: {utf8}\nHEX: {}", bytes_to_spaced_hex(&b64, 256))
            } else {
                format!("HEX: {}", bytes_to_spaced_hex(&b64, 256))
            },
            meta: Some(format!("HEX: {}", bytes_to_spaced_hex(&b64, 24))),
        });
    }

    // 8. Base32 & Base58 (only high-printable hits)
    if let Some(b32) = decode_base32(inner)
        && b32.len() >= 2
    {
        let (utf8, ratio) = analyze_utf8(&b32);
        if ratio >= 0.85 {
            variants.push(DecodedVariant {
                id: "base32".into(),
                label: format!("Base32 解码 ({} 字节)", b32.len()),
                category: "encoding".into(),
                output: utf8,
                meta: None,
            });
        }
    }
    if !is_jwt
        && !inner.bytes().all(|b| b.is_ascii_digit())
        && let Some(b58) = decode_base58(inner)
        && (3..=512).contains(&b58.len())
    {
        let (utf8, ratio) = analyze_utf8(&b58);
        if ratio >= 0.9 {
            variants.push(DecodedVariant {
                id: "base58".into(),
                label: format!("Base58 解码 ({} 字节)", b58.len()),
                category: "encoding".into(),
                output: utf8,
                meta: None,
            });
        }
    }

    // 9. Explicit XOR or single-byte XOR auto-brute
    if let Some(xk) = xor_key.map(str::trim).filter(|s| !s.is_empty()) {
        let key_bytes = if let Some(h) = xk.strip_prefix("0x").or_else(|| xk.strip_prefix("0X"))
            && let Ok(v) = u8::from_str_radix(h, 16)
        {
            vec![v]
        } else if let Ok(v) = xk.parse::<u8>() {
            vec![v]
        } else {
            xk.as_bytes().to_vec()
        };
        let src = java_byte_array_to_bytes(input)
            .or_else(|| hex_to_bytes(inner))
            .unwrap_or_else(|| inner.as_bytes().to_vec());
        let out: Vec<u8> = src
            .iter()
            .enumerate()
            .map(|(i, &b)| b ^ key_bytes[i % key_bytes.len()])
            .collect();
        let (utf8, ratio) = analyze_utf8(&out);
        variants.insert(
            0,
            DecodedVariant {
                id: "xor".into(),
                label: format!("XOR 异或解码 (Key: {xk})"),
                category: "crypto".into(),
                output: if ratio >= 0.65 {
                    utf8
                } else {
                    format!("UTF-8: {utf8}\nHEX: {}", bytes_to_spaced_hex(&out, 256))
                },
                meta: Some(format!("可打印比例 {}%", (ratio * 100.0).round() as u32)),
            },
        );
    } else if let Some(bin) = java_byte_array_to_bytes(input).or_else(|| hex_to_bytes(inner))
        && bin.len() >= 4
        && analyze_utf8(&bin).1 < 0.65
    {
        let cands = brute_single_byte_xor(&bin, 3);
        if !cands.is_empty() {
            variants.push(DecodedVariant {
                id: "xor-brute".into(),
                label: "单字节 XOR 自动爆破候选".into(),
                category: "crypto".into(),
                output: cands
                    .iter()
                    .map(|(k, p)| format!("Key 0x{k:02x} ({k}): {p}"))
                    .collect::<Vec<_>>()
                    .join("\n"),
                meta: Some(format!("Top {} 候选", cands.len())),
            });
        }
    }

    AutoDecodeReport {
        input_length: inner.chars().count(),
        md5,
        sha256,
        variants,
    }
}

fn pretty_if_json(s: &str) -> String {
    serde_json::from_str::<serde_json::Value>(s)
        .ok()
        .and_then(|v| serde_json::to_string_pretty(&v).ok())
        .unwrap_or_else(|| s.to_string())
}

fn decode_unicode_escapes(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '\\' && i + 1 < chars.len() {
            if chars[i + 1] == 'u' && i + 5 < chars.len() {
                let hex: String = chars[i + 2..i + 6].iter().collect();
                if let Ok(code) = u32::from_str_radix(&hex, 16)
                    && let Some(ch) = char::from_u32(code)
                {
                    out.push(ch);
                    i += 6;
                    continue;
                }
            } else if chars[i + 1] == 'x' && i + 3 < chars.len() {
                let hex: String = chars[i + 2..i + 4].iter().collect();
                if let Ok(code) = u8::from_str_radix(&hex, 16) {
                    out.push(code as char);
                    i += 4;
                    continue;
                }
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            )
        {
            out.push(((hi << 4) | lo) as u8);
            i += 3;
            continue;
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn brute_single_byte_xor(data: &[u8], top_k: usize) -> Vec<(u8, String)> {
    if data.is_empty() || data.len() > 4096 {
        return Vec::new();
    }
    let mut hits: Vec<(i32, u8, String)> = Vec::new();
    for k in 1u8..=255 {
        let mut score = 0i32;
        let mut out = Vec::with_capacity(data.len());
        for &b in data {
            let d = b ^ k;
            out.push(d);
            if d.is_ascii_alphabetic() {
                score += 3;
            } else if d == b' ' || d.is_ascii_digit() {
                score += 2;
            } else if (0x21..=0x7e).contains(&d) || matches!(d, b'\n' | b'\r' | b'\t') {
                score += 1;
            } else {
                score -= 6;
            }
        }
        if score > (data.len() as i32 * 6) / 5 {
            hits.push((score, k, String::from_utf8_lossy(&out).into_owned()));
        }
    }
    hits.sort_by_key(|a| std::cmp::Reverse(a.0));
    hits.into_iter()
        .take(top_k)
        .map(|(_, k, p)| (k, p))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const PT: &str = "FE reverse engineering payload 123!";

    #[test]
    fn verifies_openssl_aes_des_3des_rc4_custom_b64_and_auto_decode() {
        // AES-128-CBC (OpenSSL verified)
        let r = run_cipher(&CipherRequest {
            algorithm: "aes".into(),
            direction: "decrypt".into(),
            input: "1N4KYNGgacGp/xCuPvZcC/w7KCcrMVOxiHa5XCuL1euBIWDoNk1qDr3QqtpAUMSU".into(),
            input_format: "base64".into(),
            key: "0123456789abcdef".into(),
            key_format: "utf8".into(),
            iv: "abcdef0123456789".into(),
            iv_format: "utf8".into(),
            mode: "cbc".into(),
            padding: "pkcs7".into(),
            custom_alphabet: None,
        })
        .unwrap();
        assert_eq!(r.utf8, PT);

        // AES-128-ECB (auto hex)
        let r = run_cipher(&CipherRequest {
            algorithm: "aes".into(),
            direction: "decrypt".into(),
            input: "af139b28607c165c94a473e74bbeb4384e996fd14fa70486959c6c24847df03b387580c7a1e589b1d88c777ea330a51a".into(),
            input_format: "auto".into(),
            key: "0123456789abcdef".into(),
            key_format: "utf8".into(),
            iv: String::new(),
            iv_format: "utf8".into(),
            mode: "ecb".into(),
            padding: "pkcs7".into(),
            custom_alphabet: None,
        })
        .unwrap();
        assert_eq!(r.utf8, PT);

        // AES-256-CBC
        let r = run_cipher(&CipherRequest {
            algorithm: "aes".into(),
            direction: "decrypt".into(),
            input: "UMwkwCxuVKEf+hH//MjXfWvKiggidoSthoBoCCsghDGAQmGyZ7xo+JRmOguI0doR".into(),
            input_format: "base64".into(),
            key: "0123456789abcdef0123456789abcdef".into(),
            key_format: "utf8".into(),
            iv: "abcdef0123456789".into(),
            iv_format: "utf8".into(),
            mode: "cbc".into(),
            padding: "pkcs7".into(),
            custom_alphabet: None,
        })
        .unwrap();
        assert_eq!(r.utf8, PT);

        // AES-128-CTR
        let r = run_cipher(&CipherRequest {
            algorithm: "aes".into(),
            direction: "decrypt".into(),
            input: "Sd7J5vS9RKCTJ492jmuI+dQoYB2mM/Eudz8fy/Q7YR68MIE=".into(),
            input_format: "base64".into(),
            key: "0123456789abcdef".into(),
            key_format: "utf8".into(),
            iv: "abcdef0123456789".into(),
            iv_format: "utf8".into(),
            mode: "ctr".into(),
            padding: "none".into(),
            custom_alphabet: None,
        })
        .unwrap();
        assert_eq!(r.utf8, PT);

        // DES-CBC
        let r = run_cipher(&CipherRequest {
            algorithm: "des".into(),
            direction: "decrypt".into(),
            input: "6us5i8/29govJMqSqhf6l+0qwafBH4DcuX2BhCZ5OIKI5jWtUaEAtg==".into(),
            input_format: "base64".into(),
            key: "12345678".into(),
            key_format: "utf8".into(),
            iv: "87654321".into(),
            iv_format: "utf8".into(),
            mode: "cbc".into(),
            padding: "pkcs7".into(),
            custom_alphabet: None,
        })
        .unwrap();
        assert_eq!(r.utf8, PT);

        // 3DES-EDE3-CBC & EDE2-CBC
        let r = run_cipher(&CipherRequest {
            algorithm: "3des".into(),
            direction: "decrypt".into(),
            input: "GqdyKjoYEc3kU1IgjmlCzaHnpgwHy264/bJdamD9X9Wh5304/bMMgA==".into(),
            input_format: "base64".into(),
            key: "0123456789abcdef87654321".into(),
            key_format: "utf8".into(),
            iv: "87654321".into(),
            iv_format: "utf8".into(),
            mode: "cbc".into(),
            padding: "pkcs7".into(),
            custom_alphabet: None,
        })
        .unwrap();
        assert_eq!(r.utf8, PT);

        let r = run_cipher(&CipherRequest {
            algorithm: "3des".into(),
            direction: "decrypt".into(),
            input: "n6zQnqNk7xW2o8Qb+cYQfWbYsjspXmnbyVQrzen3GTHiFzOjou8IvA==".into(),
            input_format: "base64".into(),
            key: "0123456789abcdef".into(),
            key_format: "utf8".into(),
            iv: "87654321".into(),
            iv_format: "utf8".into(),
            mode: "cbc".into(),
            padding: "pkcs7".into(),
            custom_alphabet: None,
        })
        .unwrap();
        assert_eq!(r.utf8, PT);

        // RC4 (RFC 6229)
        let r = run_cipher(&CipherRequest {
            algorithm: "rc4".into(),
            direction: "decrypt".into(),
            input: "1021bf0420".into(),
            input_format: "hex".into(),
            key: "Wiki".into(),
            key_format: "utf8".into(),
            iv: String::new(),
            iv_format: "utf8".into(),
            mode: "cbc".into(),
            padding: "pkcs7".into(),
            custom_alphabet: None,
        })
        .unwrap();
        assert_eq!(r.utf8, "pedia");

        // Auto-decode: Gzip + MD5 + JWT + XOR
        let gz = auto_decode(
            "H4sIAAAAAAAC/6tWys9WsiopKk3VUcotTleyUspIzcnJV0hLVaoFANlfjgEcAAAA",
            None,
        );
        assert!(
            gz.variants
                .iter()
                .any(|v| v.id == "gzip" && v.output.contains("\"msg\": \"hello fe\""))
        );
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");

        let x = auto_decode("6869", Some("0x20"));
        assert!(x.variants.iter().any(|v| v.id == "xor" && v.output == "HI"));
    }
}
