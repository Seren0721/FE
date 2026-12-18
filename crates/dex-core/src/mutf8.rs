//! Modified UTF-8 (MUTF-8) decoder per the DEX file format specification.
//!
//! Unlike standard UTF-8:
//! - U+0000 is encoded as the 2-byte sequence `0xC0 0x80`
//! - Supplementary characters (U+10000..U+10FFFF) are encoded as two 3-byte CESU-8 surrogates.

pub fn decode_mutf8(bytes: &[u8]) -> String {
    // Fast path: pure ASCII with no NUL escapes or multi-byte sequences.
    if bytes.is_ascii() {
        return std::str::from_utf8(bytes).unwrap_or_default().to_string();
    }

    let mut utf16: Vec<u16> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let a = bytes[i];
        if a < 0x80 {
            utf16.push(a as u16);
            i += 1;
        } else if (a & 0xe0) == 0xc0 && i + 1 < bytes.len() {
            let b = bytes[i + 1];
            if (b & 0xc0) == 0x80 {
                let unit = (((a & 0x1f) as u16) << 6) | ((b & 0x3f) as u16);
                utf16.push(unit);
                i += 2;
            } else {
                utf16.push(0xfffd);
                i += 1;
            }
        } else if (a & 0xf0) == 0xe0 && i + 2 < bytes.len() {
            let b = bytes[i + 1];
            let c = bytes[i + 2];
            if (b & 0xc0) == 0x80 && (c & 0xc0) == 0x80 {
                let unit =
                    (((a & 0x0f) as u16) << 12) | (((b & 0x3f) as u16) << 6) | ((c & 0x3f) as u16);
                utf16.push(unit);
                i += 3;
            } else {
                utf16.push(0xfffd);
                i += 1;
            }
        } else if (a & 0xf8) == 0xf0 && i + 3 < bytes.len() {
            // Tolerate standard 4-byte UTF-8 if an obfuscator/tool emitted non-MUTF-8.
            if let Ok(s) = std::str::from_utf8(&bytes[i..i + 4]) {
                utf16.extend(s.encode_utf16());
                i += 4;
            } else {
                utf16.push(0xfffd);
                i += 1;
            }
        } else {
            utf16.push(0xfffd);
            i += 1;
        }
    }
    String::from_utf16_lossy(&utf16)
}
