//! Pure-Rust Android NinePatch (`.9.png` / `npTc` chunk) decoder and border restorer.
//!
//! When `aapt` / `aapt2` compiles a `.9.png` into an APK, it strips the 1-pixel black stretch
//! and padding guide borders and embeds a binary `npTc` chunk (`Res_png_9patch`).
//! This module reverses that process cleanly during resource & Gradle project export so exported
//! `.9.png` drawables open directly in Android Studio and recompile cleanly with `aapt2`.

use flate2::Compression;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use std::io::{Read, Write};

const PNG_SIGNATURE: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
const MAX_DIM: u32 = 8192;
const MAX_DECOMPRESSED_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone)]
struct NinePatchChunk {
    padding_left: i32,
    padding_right: i32,
    padding_top: i32,
    padding_bottom: i32,
    x_divs: Vec<i32>,
    y_divs: Vec<i32>,
}

/// Restores an `aapt`/`aapt2`-compiled `.9.png` containing an `npTc` chunk back into an editable
/// `(width + 2) x (height + 2)` RGBA8 `.9.png` with 1-pixel `#FF000000` stretch & padding guide bars.
///
/// Returns `None` if the PNG has no `npTc` chunk, is already decoded, or uses an unsupported
/// exotic encoding (e.g., Adam7 interlaced / 16-bit), allowing callers to keep the raw bytes safely.
pub fn restore_nine_patch_png(raw: &[u8]) -> Option<Vec<u8>> {
    if raw.len() < 33 || &raw[..8] != PNG_SIGNATURE {
        return None;
    }

    let mut width = 0u32;
    let mut height = 0u32;
    let mut bit_depth = 0u8;
    let mut color_type = 0u8;
    let mut interlace = 0u8;
    let mut idat = Vec::new();
    let mut plte: Option<&[u8]> = None;
    let mut trns: Option<&[u8]> = None;
    let mut nptc: Option<NinePatchChunk> = None;

    let mut pos = 8usize;
    while pos + 12 <= raw.len() {
        let len = u32::from_be_bytes([raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]]) as usize;
        let kind = &raw[pos + 4..pos + 8];
        let data_start = pos + 8;
        let data_end = data_start.checked_add(len)?;
        if data_end + 4 > raw.len() {
            break;
        }
        let data = &raw[data_start..data_end];
        match kind {
            b"IHDR" if data.len() >= 13 => {
                width = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
                height = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
                bit_depth = data[8];
                color_type = data[9];
                interlace = data[12];
            }
            b"PLTE" => plte = Some(data),
            b"tRNS" => trns = Some(data),
            b"IDAT" => idat.extend_from_slice(data),
            b"npTc" => nptc = parse_nptc_chunk(data),
            b"IEND" => break,
            _ => {}
        }
        pos = data_end + 4;
    }

    let patch = nptc?;
    if width == 0
        || height == 0
        || width > MAX_DIM
        || height > MAX_DIM
        || bit_depth != 8
        || interlace != 0
        || idat.is_empty()
    {
        return None;
    }

    let bpp: usize = match color_type {
        0 => 1, // Grayscale
        2 => 3, // RGB
        3 => 1, // Indexed (PLTE)
        4 => 2, // Grayscale + Alpha
        6 => 4, // RGBA
        _ => return None,
    };

    let w = width as usize;
    let h = height as usize;
    let stride = w.checked_mul(bpp)?;
    let expected_raw = h.checked_mul(stride.checked_add(1)?)?;
    if expected_raw > MAX_DECOMPRESSED_BYTES {
        return None;
    }

    let mut decoder = ZlibDecoder::new(idat.as_slice());
    let mut inflated = Vec::with_capacity(expected_raw);
    decoder
        .by_ref()
        .take((MAX_DECOMPRESSED_BYTES + 1) as u64)
        .read_to_end(&mut inflated)
        .ok()?;
    if inflated.len() < expected_raw {
        return None;
    }

    // Unfilter PNG scanlines into raw pixel buffer
    let mut unfiltered = vec![0u8; h * stride];
    for row in 0..h {
        let src_row = &inflated[row * (stride + 1)..(row + 1) * (stride + 1)];
        let filter = src_row[0];
        let src_px = &src_row[1..];
        let (prev_slice, cur_slice) = unfiltered.split_at_mut(row * stride);
        let cur = &mut cur_slice[..stride];
        let prev = if row > 0 {
            Some(&prev_slice[(row - 1) * stride..])
        } else {
            None
        };

        for i in 0..stride {
            let x = src_px[i];
            let a = if i >= bpp { cur[i - bpp] } else { 0 };
            let b = prev.map(|p| p[i]).unwrap_or(0);
            let c = if i >= bpp {
                prev.map(|p| p[i - bpp]).unwrap_or(0)
            } else {
                0
            };
            cur[i] = match filter {
                0 => x,
                1 => x.wrapping_add(a),
                2 => x.wrapping_add(b),
                3 => x.wrapping_add(((a as u16 + b as u16) / 2) as u8),
                4 => x.wrapping_add(paeth_predictor(a, b, c)),
                _ => return None,
            };
        }
    }

    // Allocate (w + 2) x (h + 2) RGBA8 canvas initialized to transparent (0, 0, 0, 0)
    let out_w = w + 2;
    let out_h = h + 2;
    let mut rgba = vec![0u8; out_w * out_h * 4];

    for y in 0..h {
        let row_src = &unfiltered[y * stride..(y + 1) * stride];
        let dst_y = y + 1;
        for x in 0..w {
            let px = match color_type {
                6 => [
                    row_src[x * 4],
                    row_src[x * 4 + 1],
                    row_src[x * 4 + 2],
                    row_src[x * 4 + 3],
                ],
                2 => {
                    let r = row_src[x * 3];
                    let g = row_src[x * 3 + 1];
                    let b = row_src[x * 3 + 2];
                    let a = if let Some(t) = trns
                        && t.len() >= 6
                        && r == t[1]
                        && g == t[3]
                        && b == t[5]
                    {
                        0
                    } else {
                        255
                    };
                    [r, g, b, a]
                }
                0 => {
                    let g = row_src[x];
                    let a = if let Some(t) = trns
                        && t.len() >= 2
                        && g == t[1]
                    {
                        0
                    } else {
                        255
                    };
                    [g, g, g, a]
                }
                4 => {
                    let g = row_src[x * 2];
                    let a = row_src[x * 2 + 1];
                    [g, g, g, a]
                }
                3 => {
                    let idx = row_src[x] as usize;
                    let pal = plte?;
                    if idx * 3 + 2 >= pal.len() {
                        [0, 0, 0, 0]
                    } else {
                        let a = trns.and_then(|t| t.get(idx).copied()).unwrap_or(255);
                        [pal[idx * 3], pal[idx * 3 + 1], pal[idx * 3 + 2], a]
                    }
                }
                _ => return None,
            };
            let off = (dst_y * out_w + (x + 1)) * 4;
            rgba[off..off + 4].copy_from_slice(&px);
        }
    }

    // Draw 1-pixel `#FF000000` stretch & content-padding guide lines onto the 4 borders
    let set_black = |buf: &mut [u8], x: usize, y: usize| {
        if x < out_w && y < out_h {
            let off = (y * out_w + x) * 4;
            buf[off..off + 4].copy_from_slice(&[0, 0, 0, 255]);
        }
    };

    // Top border (y = 0): horizontal stretch ranges from xDivs pairs [start, end)
    for &[start, end] in patch.x_divs.as_chunks::<2>().0 {
        let s = start.clamp(0, w as i32) as usize;
        let e = end.clamp(0, w as i32) as usize;
        for x in s..e {
            set_black(&mut rgba, x + 1, 0);
        }
    }
    // Left border (x = 0): vertical stretch ranges from yDivs pairs [start, end)
    for &[start, end] in patch.y_divs.as_chunks::<2>().0 {
        let s = start.clamp(0, h as i32) as usize;
        let e = end.clamp(0, h as i32) as usize;
        for y in s..e {
            set_black(&mut rgba, 0, y + 1);
        }
    }
    // Bottom border (y = h + 1): horizontal content padding
    if patch.padding_left >= 0 && patch.padding_right >= 0 {
        let left = (patch.padding_left as usize).min(w);
        let right = w.saturating_sub(patch.padding_right as usize);
        if left < right {
            for x in left..right {
                set_black(&mut rgba, x + 1, out_h - 1);
            }
        }
    }
    // Right border (x = w + 1): vertical content padding
    if patch.padding_top >= 0 && patch.padding_bottom >= 0 {
        let top = (patch.padding_top as usize).min(h);
        let bottom = h.saturating_sub(patch.padding_bottom as usize);
        if top < bottom {
            for y in top..bottom {
                set_black(&mut rgba, out_w - 1, y + 1);
            }
        }
    }

    encode_rgba8_png(out_w as u32, out_h as u32, &rgba)
}

fn parse_nptc_chunk(data: &[u8]) -> Option<NinePatchChunk> {
    if data.len() < 32 {
        return None;
    }
    let num_x_divs = data[1] as usize;
    let num_y_divs = data[2] as usize;
    let padding_left = i32::from_be_bytes([data[12], data[13], data[14], data[15]]);
    let padding_right = i32::from_be_bytes([data[16], data[17], data[18], data[19]]);
    let padding_top = i32::from_be_bytes([data[20], data[21], data[22], data[23]]);
    let padding_bottom = i32::from_be_bytes([data[24], data[25], data[26], data[27]]);

    let divs_needed = 32usize.checked_add((num_x_divs + num_y_divs).checked_mul(4)?)?;
    if data.len() < divs_needed {
        return None;
    }

    let mut pos = 32usize;
    let mut x_divs = Vec::with_capacity(num_x_divs);
    for _ in 0..num_x_divs {
        x_divs.push(i32::from_be_bytes([
            data[pos],
            data[pos + 1],
            data[pos + 2],
            data[pos + 3],
        ]));
        pos += 4;
    }
    let mut y_divs = Vec::with_capacity(num_y_divs);
    for _ in 0..num_y_divs {
        y_divs.push(i32::from_be_bytes([
            data[pos],
            data[pos + 1],
            data[pos + 2],
            data[pos + 3],
        ]));
        pos += 4;
    }

    Some(NinePatchChunk {
        padding_left,
        padding_right,
        padding_top,
        padding_bottom,
        x_divs,
        y_divs,
    })
}

fn paeth_predictor(a: u8, b: u8, c: u8) -> u8 {
    let a = a as i32;
    let b = b as i32;
    let c = c as i32;
    let p = a + b - c;
    let pa = (p - a).abs();
    let pb = (p - b).abs();
    let pc = (p - c).abs();
    if pa <= pb && pa <= pc {
        a as u8
    } else if pb <= pc {
        b as u8
    } else {
        c as u8
    }
}

fn encode_rgba8_png(width: u32, height: u32, rgba: &[u8]) -> Option<Vec<u8>> {
    let stride = (width as usize) * 4;
    if rgba.len() != stride * (height as usize) {
        return None;
    }

    let mut raw_scanlines = Vec::with_capacity((stride + 1) * (height as usize));
    for row in 0..height as usize {
        raw_scanlines.push(0u8); // Filter type 0 (None)
        raw_scanlines.extend_from_slice(&rgba[row * stride..(row + 1) * stride]);
    }

    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&raw_scanlines).ok()?;
    let compressed = encoder.finish().ok()?;

    let mut out = Vec::with_capacity(64 + compressed.len());
    out.extend_from_slice(PNG_SIGNATURE);

    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8; // bit depth
    ihdr[9] = 6; // RGBA
    ihdr[10] = 0; // compression
    ihdr[11] = 0; // filter
    ihdr[12] = 0; // non-interlaced
    write_png_chunk(&mut out, b"IHDR", &ihdr);
    write_png_chunk(&mut out, b"IDAT", &compressed);
    write_png_chunk(&mut out, b"IEND", &[]);
    Some(out)
}

fn write_png_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let mut crc = !0u32;
    for &b in kind.iter().chain(data.iter()) {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    out.extend_from_slice(&(!crc).to_be_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restores_compiled_nptc_ninepatch_png_borders() {
        // Build a synthetic 4x4 compiled .9.png with an npTc chunk:
        // xDivs = [1, 3], yDivs = [1, 3], padding = (1, 1, 1, 1)
        let inner_rgba = vec![200u8; 4 * 4 * 4];
        let base_png = encode_rgba8_png(4, 4, &inner_rgba).expect("encode base png");

        // Inject npTc right before IEND (last 12 bytes)
        let mut nptc_data = vec![0u8; 32 + 16];
        nptc_data[1] = 2; // numXDivs
        nptc_data[2] = 2; // numYDivs
        nptc_data[12..16].copy_from_slice(&1i32.to_be_bytes()); // padLeft
        nptc_data[16..20].copy_from_slice(&1i32.to_be_bytes()); // padRight
        nptc_data[20..24].copy_from_slice(&1i32.to_be_bytes()); // padTop
        nptc_data[24..28].copy_from_slice(&1i32.to_be_bytes()); // padBottom
        nptc_data[32..36].copy_from_slice(&1i32.to_be_bytes()); // xDiv[0]
        nptc_data[36..40].copy_from_slice(&3i32.to_be_bytes()); // xDiv[1]
        nptc_data[40..44].copy_from_slice(&1i32.to_be_bytes()); // yDiv[0]
        nptc_data[44..48].copy_from_slice(&3i32.to_be_bytes()); // yDiv[1]

        let mut compiled = base_png[..base_png.len() - 12].to_vec();
        write_png_chunk(&mut compiled, b"npTc", &nptc_data);
        write_png_chunk(&mut compiled, b"IEND", &[]);

        let restored = restore_nine_patch_png(&compiled).expect("restore .9.png");
        assert_eq!(&restored[..8], PNG_SIGNATURE);
        // Check restored IHDR dimensions are 6x6 (4+2 x 4+2) and npTc chunk was stripped
        let out_w = u32::from_be_bytes([restored[16], restored[17], restored[18], restored[19]]);
        let out_h = u32::from_be_bytes([restored[20], restored[21], restored[22], restored[23]]);
        assert_eq!((out_w, out_h), (6, 6));
        assert!(restore_nine_patch_png(&restored).is_none());

        // Inflate IDAT of restored image and check top border (y=0, x=2..4) is opaque black
        let idat_start = 8 + 12 + 13; // sig + IHDR chunk
        let idat_len = u32::from_be_bytes([
            restored[idat_start],
            restored[idat_start + 1],
            restored[idat_start + 2],
            restored[idat_start + 3],
        ]) as usize;
        let idat_bytes = &restored[idat_start + 8..idat_start + 8 + idat_len];
        let mut dec = ZlibDecoder::new(idat_bytes);
        let mut scanlines = Vec::new();
        dec.read_to_end(&mut scanlines).unwrap();
        let row_bytes = 1 + 6 * 4;
        // Top border y=0: x=0 transparent, x=1 transparent, x=2 black, x=3 black, x=4 transparent
        assert_eq!(&scanlines[1 + 2 * 4..1 + 3 * 4], &[0, 0, 0, 255]);
        assert_eq!(&scanlines[1 + 3 * 4..1 + 4 * 4], &[0, 0, 0, 255]);
        assert_eq!(&scanlines[1 + 4 * 4..1 + 5 * 4], &[0, 0, 0, 0]);
        // Inner pixel (x=1, y=1) preserved as [200, 200, 200, 200]
        let y1 = row_bytes;
        assert_eq!(&scanlines[y1 + 1 + 4..y1 + 1 + 8], &[200, 200, 200, 200]);
        // Bottom border y=5: x=2..4 black (paddingLeft=1, paddingRight=1 -> inner x in 1..3 -> out x in 2..4)
        let y5 = 5 * row_bytes;
        assert_eq!(&scanlines[y5 + 1 + 2 * 4..y5 + 1 + 3 * 4], &[0, 0, 0, 255]);
        assert_eq!(&scanlines[y5 + 1 + 3 * 4..y5 + 1 + 4 * 4], &[0, 0, 0, 255]);
    }
}
