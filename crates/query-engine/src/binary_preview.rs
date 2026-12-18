//! Binary & media asset inspection (PNG/JPEG/GIF/BMP/WebP dimensions, audio preview,
//! ASCII string extraction, base64 encoding, and hex dumps).

use crate::types::ResourceResponse;

pub(crate) fn looks_like_binary(bytes: &[u8]) -> bool {
    let sample = &bytes[..bytes.len().min(4096)];
    if sample.is_empty() {
        return false;
    }
    if sample.contains(&0) {
        return true;
    }
    let non_text = sample
        .iter()
        .filter(|&&b| b < 0x09 || (b > 0x0d && b < 0x20))
        .count();
    non_text * 10 > sample.len()
}

/// Detects images, audio, and generic binary assets so the GUI can render real visual/audio
/// previews, readable string extraction, AND a hex dump instead of raw garbled text.
pub(crate) fn inspect_media_or_binary(path: &str, bytes: &[u8]) -> Option<ResourceResponse> {
    const MAX_INLINE_MEDIA_BYTES: usize = 8 * 1024 * 1024;
    let lower = path.to_ascii_lowercase();

    let (mime, media_kind, magic_label, dims): (&str, &str, &str, Option<(u32, u32)>) =
        if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
            let label = if lower.ends_with(".9.png") {
                "PNG 九宫格图片 (.9.png)"
            } else {
                "PNG 图片"
            };
            ("image/png", "image", label, parse_png_dimensions(bytes))
        } else if bytes.starts_with(b"\xff\xd8\xff") {
            (
                "image/jpeg",
                "image",
                "JPEG 图片",
                parse_jpeg_dimensions(bytes),
            )
        } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
            (
                "image/webp",
                "image",
                "WebP 图片",
                parse_webp_dimensions(bytes),
            )
        } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
            (
                "image/gif",
                "image",
                "GIF 图片",
                parse_gif_dimensions(bytes),
            )
        } else if bytes.starts_with(b"BM") && lower.ends_with(".bmp") {
            (
                "image/bmp",
                "image",
                "BMP 位图",
                parse_bmp_dimensions(bytes),
            )
        } else if bytes.starts_with(&[0, 0, 1, 0]) && lower.ends_with(".ico") {
            ("image/x-icon", "image", "ICO 图标", None)
        } else if lower.ends_with(".svg") && bytes.windows(4).any(|w| w == b"<svg") {
            ("image/svg+xml", "image", "SVG 矢量图", None)
        } else if lower.ends_with(".mp3")
            || bytes.starts_with(b"ID3")
            || (bytes.len() >= 2
                && bytes[0] == 0xff
                && (bytes[1] & 0xe0) == 0xe0
                && lower.ends_with(".mp3"))
        {
            ("audio/mpeg", "audio", "MP3 音频", None)
        } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WAVE" {
            ("audio/wav", "audio", "WAV 音频", None)
        } else if bytes.starts_with(b"OggS") {
            ("audio/ogg", "audio", "OGG 音频", None)
        } else if lower.ends_with(".m4a") && bytes.len() >= 8 && &bytes[4..8] == b"ftyp" {
            ("audio/mp4", "audio", "M4A 音频", None)
        } else if looks_like_binary(bytes) {
            let label = if bytes.starts_with(b"\x7fELF") {
                "ELF 原生二进制"
            } else if bytes.starts_with(b"PK\x03\x04") {
                "ZIP / 压缩归档"
            } else if bytes.starts_with(b"dex\n") {
                "Dalvik DEX 字节码"
            } else if bytes.starts_with(b"SQLite format 3\0") {
                "SQLite 数据库"
            } else if bytes.starts_with(b"\x00\x01\x00\x00") || bytes.starts_with(b"OTTO") {
                "字体文件 (TTF / OTF)"
            } else if bytes.starts_with(b"wOFF") || bytes.starts_with(b"wOF2") {
                "Web 字体 (WOFF)"
            } else if bytes.starts_with(b"%PDF-") {
                "PDF 文档"
            } else if bytes.starts_with(b"\x1f\x8b") {
                "GZIP 压缩数据"
            } else {
                "二进制文件"
            };
            ("application/octet-stream", "binary", label, None)
        } else {
            return None;
        };

    let data_base64 =
        if matches!(media_kind, "image" | "audio") && bytes.len() <= MAX_INLINE_MEDIA_BYTES {
            Some(encode_base64(bytes))
        } else {
            None
        };

    let strings = if media_kind == "binary" {
        extract_ascii_strings(bytes, 5, 250)
    } else {
        Vec::new()
    };

    Some(ResourceResponse::FileBinary {
        file: path.to_string(),
        mime: mime.to_string(),
        media_kind: media_kind.to_string(),
        magic_label: magic_label.to_string(),
        size: bytes.len(),
        data_base64,
        width: dims.map(|d| d.0),
        height: dims.map(|d| d.1),
        strings,
        hex_preview: format_binary_hex_preview(path, bytes),
    })
}

fn parse_png_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() >= 24 && &bytes[12..16] == b"IHDR" {
        let w = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let h = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        return Some((w, h));
    }
    None
}

fn parse_gif_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() >= 10 {
        let w = u16::from_le_bytes([bytes[6], bytes[7]]) as u32;
        let h = u16::from_le_bytes([bytes[8], bytes[9]]) as u32;
        return Some((w, h));
    }
    None
}

fn parse_bmp_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() >= 26 {
        let w = i32::from_le_bytes([bytes[18], bytes[19], bytes[20], bytes[21]]).unsigned_abs();
        let h = i32::from_le_bytes([bytes[22], bytes[23], bytes[24], bytes[25]]).unsigned_abs();
        return Some((w, h));
    }
    None
}

fn parse_jpeg_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    let mut i = 2usize;
    while i + 9 < bytes.len() {
        if bytes[i] != 0xff {
            i += 1;
            continue;
        }
        while i < bytes.len() && bytes[i] == 0xff {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let marker = bytes[i];
        i += 1;
        // SOF0 / SOF1 / SOF2 markers carry frame dimensions
        if matches!(marker, 0xc0..=0xc2) && i + 7 < bytes.len() {
            let h = u16::from_be_bytes([bytes[i + 3], bytes[i + 4]]) as u32;
            let w = u16::from_be_bytes([bytes[i + 5], bytes[i + 6]]) as u32;
            return Some((w, h));
        }
        if marker == 0xd9 || marker == 0xda {
            break;
        }
        if i + 2 > bytes.len() {
            break;
        }
        let seg_len = u16::from_be_bytes([bytes[i], bytes[i + 1]]) as usize;
        if seg_len < 2 {
            break;
        }
        i += seg_len;
    }
    None
}

fn parse_webp_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() < 30 {
        return None;
    }
    match &bytes[12..16] {
        b"VP8X" => {
            let w = 1 + u32::from_le_bytes([bytes[24], bytes[25], bytes[26], 0]);
            let h = 1 + u32::from_le_bytes([bytes[27], bytes[28], bytes[29], 0]);
            Some((w, h))
        }
        b"VP8 " if bytes.len() >= 30 && bytes[23..26] == [0x9d, 0x01, 0x2a] => {
            let w = (u16::from_le_bytes([bytes[26], bytes[27]]) & 0x3fff) as u32;
            let h = (u16::from_le_bytes([bytes[28], bytes[29]]) & 0x3fff) as u32;
            Some((w, h))
        }
        b"VP8L" if bytes.len() >= 25 && bytes[20] == 0x2f => {
            let bits = u32::from_le_bytes([bytes[21], bytes[22], bytes[23], bytes[24]]);
            let w = (bits & 0x3fff) + 1;
            let h = ((bits >> 14) & 0x3fff) + 1;
            Some((w, h))
        }
        _ => None,
    }
}

fn extract_ascii_strings(bytes: &[u8], min_len: usize, limit: usize) -> Vec<String> {
    let mut out = Vec::new();
    let scan = &bytes[..bytes.len().min(2 * 1024 * 1024)];
    let mut start: Option<usize> = None;
    for (i, &b) in scan.iter().enumerate() {
        if (0x20..=0x7e).contains(&b) {
            if start.is_none() {
                start = Some(i);
            }
        } else if let Some(s) = start.take()
            && i - s >= min_len
            && let Ok(text) = std::str::from_utf8(&scan[s..i])
        {
            out.push(text.chars().take(240).collect());
            if out.len() >= limit {
                return out;
            }
        }
    }
    if let Some(s) = start
        && scan.len() - s >= min_len
        && out.len() < limit
        && let Ok(text) = std::str::from_utf8(&scan[s..])
    {
        out.push(text.chars().take(240).collect());
    }
    out
}

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let (chunks, rem) = input.as_chunks::<3>();
    for c in chunks {
        let n = ((c[0] as u32) << 16) | ((c[1] as u32) << 8) | (c[2] as u32);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push(TABLE[(n & 0x3f) as usize] as char);
    }
    if rem.len() == 1 {
        let n = (rem[0] as u32) << 16;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push('=');
        out.push('=');
    } else if rem.len() == 2 {
        let n = ((rem[0] as u32) << 16) | ((rem[1] as u32) << 8);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push('=');
    }
    out
}

fn format_binary_hex_preview(path: &str, bytes: &[u8]) -> String {
    let preview_len = bytes.len().min(2048);
    let mut out = format!(
        "// 路径: {path}  |  大小: {} 字节（十六进制预览前 {preview_len} 字节）\n\n",
        bytes.len()
    );
    for (row_idx, chunk) in bytes[..preview_len].chunks(16).enumerate() {
        let offset = row_idx * 16;
        out.push_str(&format!("{offset:08x}  "));
        for i in 0..16 {
            if let Some(b) = chunk.get(i) {
                out.push_str(&format!("{b:02x} "));
            } else {
                out.push_str("   ");
            }
            if i == 7 {
                out.push(' ');
            }
        }
        out.push_str(" |");
        for &b in chunk {
            if b.is_ascii_graphic() || b == b' ' {
                out.push(b as char);
            } else {
                out.push('.');
            }
        }
        out.push_str("|\n");
    }
    out
}

