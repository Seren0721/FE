//! Pure-Rust lossless binary `resources.arsc` (`RES_TABLE_TYPE`) patcher & `res/values/*.xml` compiler.
//!
//! Replaces `apktool b` / `aapt2` resource editing without full ARSC decompile/rebuild:
//! - Preserves 100% of original package chunks, styles, `FLAG_SPARSE`, `FLAG_OFFSET16`, `FLAG_COMPACT`,
//!   overlayables, staged aliases, and unknown Android 14–16 chunks byte-for-byte.
//! - Copy-on-write appends modified string values into the global `RES_STRING_POOL_TYPE` (supporting
//!   both UTF-8 and UTF-16 pools + preserving `style_data` spans untouched).
//! - Patches `string`, `bool`, `integer`, `color`, and `@ref` / `0x7f...` entries in-place across
//!   classic 16-byte `ResTable_entry + Res_value` AND Android 15 8-byte `FLAG_COMPACT` entries.
//! - Parses `res/values[-<config>]/{strings,bools,integers,colors}.xml` directly for seamless
//!   `fe repack --overlay` integration.

use crate::arsc::{ArscError, decode_arsc, parse_config_qualifier};
use crate::axml::parse_string_pool_chunk;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

const RES_STRING_POOL_TYPE: u16 = 0x0001;
const RES_TABLE_TYPE: u16 = 0x0002;
const RES_TABLE_PACKAGE_TYPE: u16 = 0x0200;
const RES_TABLE_TYPE_TYPE: u16 = 0x0201;

const TYPE_FLAG_SPARSE: u8 = 0x01;
const TYPE_FLAG_OFFSET16: u8 = 0x02;
const ENTRY_FLAG_COMPLEX: u16 = 0x0001;
const ENTRY_FLAG_COMPACT: u16 = 0x0008;
const UTF8_FLAG: u32 = 0x0000_0100;
const SORTED_FLAG: u32 = 0x0000_0001;

const NO_ENTRY_32: u32 = 0xffff_ffff;
const NO_ENTRY_16: u16 = 0xffff;

const VAL_TYPE_REFERENCE: u8 = 0x01;
const VAL_TYPE_STRING: u8 = 0x03;
const VAL_TYPE_INT_DEC: u8 = 0x10;
const VAL_TYPE_INT_HEX: u8 = 0x11;
const VAL_TYPE_INT_BOOLEAN: u8 = 0x12;
const VAL_TYPE_INT_COLOR_ARGB8: u8 = 0x1c;
const VAL_TYPE_INT_COLOR_RGB8: u8 = 0x1d;

/// A single resource edit request targeting a resource by symbolic name (`string/app_name`,
/// `@string/app_name`, `bool/is_debug`, `integer/timeout`, `color/primary`) or hex ID (`0x7f010000`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArscPatchOp {
    /// Resource selector: `string/app_name`, `@string/app_name`, or `0x7f010000`.
    pub target: String,
    /// New value string (e.g. `"My Patched App"`, `"true"`, `"42"`, `"#ff00aaff"`, `"@string/other"`).
    pub value: String,
    /// Optional Android config qualifier filter (e.g. `"default"`, `"zh-rCN"`). `None` patches all configs.
    #[serde(default)]
    pub config: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ArscAppliedPatch {
    pub res_id: String,
    pub full_name: String,
    pub config: String,
    pub new_value: String,
}

type ResolvedOpMap = HashMap<u32, Vec<(String, String, Option<String>, usize)>>;

#[derive(Debug, Clone)]
pub struct ArscPatchOutput {
    pub bytes: Vec<u8>,
    pub applied: Vec<ArscAppliedPatch>,
    pub unmatched: Vec<String>,
    pub appended_strings: usize,
}

/// Parses a plain-text Android `res/values[-<config>]/*.xml` file (`strings.xml`, `bools.xml`,
/// `integers.xml`, `colors.xml`) into [`ArscPatchOp`] entries.
///
/// If `rel_path` contains a config suffix such as `res/values-zh-rCN/strings.xml`, that qualifier
/// (`zh-rCN`) is automatically attached to every parsed op; `res/values/strings.xml` targets
/// `"default"` (or all configs if `config_override` is `None` and `rel_path` is empty).
pub fn parse_values_xml_patches(xml_text: &str, rel_path: Option<&str>) -> Vec<ArscPatchOp> {
    let config = rel_path.and_then(extract_values_dir_config);
    let mut ops = Vec::new();
    let bytes = xml_text.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        let Some(lt_rel) = xml_text[i..].find('<') else {
            break;
        };
        i += lt_rel;
        if xml_text[i..].starts_with("<!--") {
            if let Some(end) = xml_text[i + 4..].find("-->") {
                i += 4 + end + 3;
                continue;
            } else {
                break;
            }
        }
        if xml_text[i..].starts_with("<?") || xml_text[i..].starts_with("</") {
            if let Some(gt) = xml_text[i..].find('>') {
                i += gt + 1;
                continue;
            } else {
                break;
            }
        }
        let Some(gt_rel) = xml_text[i..].find('>') else {
            break;
        };
        let open_tag = &xml_text[i + 1..i + gt_rel];
        let self_closing = open_tag.trim_end().ends_with('/');
        i += gt_rel + 1;
        if self_closing {
            continue;
        }

        let mut parts = open_tag.split_whitespace();
        let Some(tag_name) = parts.next() else {
            continue;
        };
        let res_type = match tag_name {
            "string" => Some("string"),
            "bool" => Some("bool"),
            "integer" => Some("integer"),
            "color" => Some("color"),
            "item" => extract_xml_attr(open_tag, "type"),
            _ => None,
        };
        let Some(res_type) = res_type else {
            continue;
        };
        if !matches!(res_type, "string" | "bool" | "integer" | "color") {
            continue;
        }
        let Some(res_name) = extract_xml_attr(open_tag, "name") else {
            continue;
        };

        let close_pat = format!("</{tag_name}>");
        let Some(close_rel) = xml_text[i..].find(&close_pat) else {
            break;
        };
        let raw_body = &xml_text[i..i + close_rel];
        i += close_rel + close_pat.len();

        let value = if res_type == "string" {
            unescape_android_string_xml(raw_body)
        } else {
            unescape_xml_entities(raw_body.trim())
        };
        ops.push(ArscPatchOp {
            target: format!("{res_type}/{res_name}"),
            value,
            config: config.clone(),
        });
    }

    ops
}

fn extract_values_dir_config(rel_path: &str) -> Option<String> {
    let norm = rel_path.replace('\\', "/");
    for seg in norm.split('/') {
        if seg == "values" {
            return Some("default".to_string());
        }
        if let Some(cfg) = seg.strip_prefix("values-")
            && !cfg.is_empty()
        {
            return Some(cfg.to_string());
        }
    }
    None
}

fn extract_xml_attr<'a>(tag_header: &'a str, attr_name: &str) -> Option<&'a str> {
    let pat_dq = format!("{attr_name}=\"");
    if let Some(pos) = tag_header.find(&pat_dq) {
        let rest = &tag_header[pos + pat_dq.len()..];
        if let Some(end) = rest.find('"') {
            return Some(&rest[..end]);
        }
    }
    let pat_sq = format!("{attr_name}='");
    if let Some(pos) = tag_header.find(&pat_sq) {
        let rest = &tag_header[pos + pat_sq.len()..];
        if let Some(end) = rest.find('\'') {
            return Some(&rest[..end]);
        }
    }
    None
}

fn unescape_xml_entities(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

fn unescape_android_string_xml(raw: &str) -> String {
    let mut s = unescape_xml_entities(raw);
    // Strip enclosing Android XML quotes (`"..."`) when present
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        s = s[1..s.len() - 1].to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('r') => out.push('\r'),
                Some('\'') => out.push('\''),
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some(other) => out.push(other),
                None => break,
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Losslessly patches a binary `resources.arsc` buffer with one or more [`ArscPatchOp`] edits.
pub fn patch_arsc(raw: &[u8], ops: &[ArscPatchOp]) -> Result<ArscPatchOutput, ArscError> {
    if raw.len() < 12 {
        return Err(ArscError::Truncated(raw.len()));
    }
    let root_type = read_u16(raw, 0).unwrap();
    if root_type != RES_TABLE_TYPE {
        return Err(ArscError::InvalidMagic(root_type));
    }
    let root_header = read_u16(raw, 2).unwrap() as usize;
    let declared_size = read_u32(raw, 4).unwrap() as usize;
    if root_header < 12 || root_header > raw.len() || declared_size < root_header {
        return Err(ArscError::InvalidHeaderBounds {
            header: root_header,
            size: declared_size,
            actual: raw.len(),
        });
    }
    if ops.is_empty() {
        return Ok(ArscPatchOutput {
            bytes: raw.to_vec(),
            applied: Vec::new(),
            unmatched: Vec::new(),
            appended_strings: 0,
        });
    }

    // Decode table once to resolve symbolic `@type/name` targets -> 32-bit Resource IDs
    let table = decode_arsc(raw)?;
    let mut resolved_ops: Vec<(u32, String, String, Option<String>, usize)> = Vec::new();
    let mut unmatched_flags = vec![true; ops.len()];

    for (idx, op) in ops.iter().enumerate() {
        if let Some(res_id) = table.resolve_ref_to_id(&op.target)
            && let Some(entry) = table.get(res_id)
        {
            resolved_ops.push((
                res_id,
                entry.type_name.clone(),
                entry.full_name.clone(),
                op.config.clone(),
                idx,
            ));
        }
    }

    let end = declared_size.min(raw.len());
    // Locate global string pool chunk and package chunks at root level
    let mut global_pool_span: Option<(usize, usize)> = None;
    let mut root_chunks: Vec<(u16, usize, usize)> = Vec::new();
    let mut pos = root_header;
    while pos + 8 <= end {
        let ctype = read_u16(raw, pos).unwrap();
        let chdr = read_u16(raw, pos + 2).unwrap() as usize;
        let csize = read_u32(raw, pos + 4).unwrap() as usize;
        if chdr < 8 || csize < chdr || pos + csize > end {
            break;
        }
        if ctype == RES_STRING_POOL_TYPE && global_pool_span.is_none() {
            global_pool_span = Some((pos, pos + csize));
        }
        root_chunks.push((ctype, pos, pos + csize));
        pos += csize;
    }

    let Some((gp_start, gp_end)) = global_pool_span else {
        return Err(ArscError::InvalidHeaderBounds {
            header: root_header,
            size: declared_size,
            actual: raw.len(),
        });
    };

    let gp_chunk = &raw[gp_start..gp_end];
    let old_string_count = read_u32(gp_chunk, 8).unwrap_or(0);
    let mut appended_strings: Vec<String> = Vec::new();
    let mut intern_string = |s: &str| -> u32 {
        if let Some(pos) = appended_strings.iter().position(|x| x == s) {
            return old_string_count + pos as u32;
        }
        let idx = old_string_count + appended_strings.len() as u32;
        appended_strings.push(s.to_string());
        idx
    };

    // Group ops by res_id for fast O(1) lookup while scanning RES_TABLE_TYPE_TYPE chunks
    let mut ops_by_id: ResolvedOpMap = HashMap::new();
    for (res_id, type_name, full_name, cfg, op_idx) in resolved_ops {
        ops_by_id
            .entry(res_id)
            .or_default()
            .push((type_name, full_name, cfg, op_idx));
    }

    let mut applied: Vec<ArscAppliedPatch> = Vec::new();
    let mut patched_chunks: Vec<(usize, Vec<u8>)> = Vec::new();

    for (chunk_idx, &(ctype, cstart, cend)) in root_chunks.iter().enumerate() {
        if ctype != RES_TABLE_PACKAGE_TYPE {
            continue;
        }
        let mut pkg_buf = raw[cstart..cend].to_vec();
        patch_package_chunk(
            &mut pkg_buf,
            &table,
            ops,
            &ops_by_id,
            &mut intern_string,
            &mut applied,
            &mut unmatched_flags,
        );
        patched_chunks.push((chunk_idx, pkg_buf));
    }

    let new_global_pool = if appended_strings.is_empty() {
        gp_chunk.to_vec()
    } else {
        append_to_string_pool_chunk(gp_chunk, &appended_strings)?
    };

    // Reassemble complete `resources.arsc` preserving all untouched root chunks byte-for-byte
    let mut out = Vec::with_capacity(raw.len() + appended_strings.len() * 32);
    out.extend_from_slice(&raw[..root_header]);

    let patched_map: HashMap<usize, Vec<u8>> = patched_chunks.into_iter().collect();
    for (chunk_idx, &(ctype, cstart, cend)) in root_chunks.iter().enumerate() {
        if ctype == RES_STRING_POOL_TYPE && cstart == gp_start {
            out.extend_from_slice(&new_global_pool);
        } else if let Some(pb) = patched_map.get(&chunk_idx) {
            out.extend_from_slice(pb);
        } else {
            out.extend_from_slice(&raw[cstart..cend]);
        }
    }
    // Preserve any trailing bytes after parsed root chunks (if any)
    if pos < raw.len() {
        out.extend_from_slice(&raw[pos..]);
    }

    // Update root RES_TABLE_TYPE total chunk size (bytes 4..8)
    let total_size = out.len() as u32;
    out[4..8].copy_from_slice(&total_size.to_le_bytes());

    let unmatched: Vec<String> = ops
        .iter()
        .enumerate()
        .filter(|(i, _)| unmatched_flags[*i])
        .map(|(_, op)| match &op.config {
            Some(c) => format!("{} ({c})", op.target),
            None => op.target.clone(),
        })
        .collect();

    Ok(ArscPatchOutput {
        bytes: out,
        applied,
        unmatched,
        appended_strings: appended_strings.len(),
    })
}

#[allow(clippy::too_many_arguments)]
fn patch_package_chunk<F>(
    pkg: &mut [u8],
    table: &crate::ResourceTable,
    ops: &[ArscPatchOp],
    ops_by_id: &ResolvedOpMap,
    intern_string: &mut F,
    applied: &mut Vec<ArscAppliedPatch>,
    unmatched_flags: &mut [bool],
) where
    F: FnMut(&str) -> u32,
{
    let header_size = read_u16(pkg, 2).unwrap_or(0) as usize;
    if header_size < 284 || pkg.len() < 284 {
        return;
    }
    let pkg_id = read_u32(pkg, 8).unwrap_or(0x7f);

    // Optional type pool check (not strictly needed since we match by res_id, but safe)
    let type_strings_off = read_u32(pkg, 268).unwrap_or(0) as usize;
    let mut type_pool = Vec::new();
    let mut tmp_anoms = Vec::new();
    if type_strings_off >= header_size && type_strings_off + 8 <= pkg.len() {
        let th = read_u16(pkg, type_strings_off + 2).unwrap_or(0) as usize;
        let ts = read_u32(pkg, type_strings_off + 4).unwrap_or(0) as usize;
        if type_strings_off + ts <= pkg.len() && ts >= th {
            let _ = parse_string_pool_chunk(
                &pkg[type_strings_off..type_strings_off + ts],
                th,
                0,
                "arsc:patch_type_pool",
                &mut type_pool,
                &mut tmp_anoms,
            );
        }
    }

    let mut pos = header_size;
    while pos + 8 <= pkg.len() {
        let ctype = read_u16(pkg, pos).unwrap();
        let chdr = read_u16(pkg, pos + 2).unwrap() as usize;
        let csize = read_u32(pkg, pos + 4).unwrap() as usize;
        if chdr < 8 || csize < chdr || pos + csize > pkg.len() {
            break;
        }
        if ctype == RES_TABLE_TYPE_TYPE {
            patch_type_chunk(
                &mut pkg[pos..pos + csize],
                chdr,
                pkg_id,
                table,
                ops,
                ops_by_id,
                intern_string,
                applied,
                unmatched_flags,
            );
        }
        pos += csize;
    }
}

#[allow(clippy::too_many_arguments)]
fn patch_type_chunk<F>(
    chunk: &mut [u8],
    header_size: usize,
    pkg_id: u32,
    table: &crate::ResourceTable,
    ops: &[ArscPatchOp],
    ops_by_id: &ResolvedOpMap,
    intern_string: &mut F,
    applied: &mut Vec<ArscAppliedPatch>,
    unmatched_flags: &mut [bool],
) where
    F: FnMut(&str) -> u32,
{
    if header_size < 20 || chunk.len() < header_size {
        return;
    }
    let type_id = chunk[8];
    let type_flags = chunk[9];
    let entry_count = read_u32(chunk, 12).unwrap_or(0) as usize;
    let entries_start = read_u32(chunk, 16).unwrap_or(0) as usize;
    if entries_start > chunk.len() {
        return;
    }
    let config_str = parse_config_qualifier(&chunk[20..header_size]);

    let is_sparse = (type_flags & TYPE_FLAG_SPARSE) != 0;
    let is_offset16 = (type_flags & TYPE_FLAG_OFFSET16) != 0;

    let mut index_offsets: Vec<(u16, usize)> = Vec::new();
    let table_end = entries_start.min(chunk.len());
    let table_slice = &chunk[header_size..table_end];

    if is_sparse {
        let fit = (table_slice.len() / 4).min(entry_count);
        for i in 0..fit {
            let idx = read_u16(table_slice, i * 4).unwrap_or(0);
            let off16 = read_u16(table_slice, i * 4 + 2).unwrap_or(NO_ENTRY_16);
            if off16 != NO_ENTRY_16 {
                index_offsets.push((idx, (off16 as usize) * 4));
            }
        }
    } else if is_offset16 {
        let fit = (table_slice.len() / 2).min(entry_count);
        for i in 0..fit {
            let off16 = read_u16(table_slice, i * 2).unwrap_or(NO_ENTRY_16);
            if off16 != NO_ENTRY_16 {
                index_offsets.push((i as u16, (off16 as usize) * 4));
            }
        }
    } else {
        let fit = (table_slice.len() / 4).min(entry_count);
        for i in 0..fit {
            let off32 = read_u32(table_slice, i * 4).unwrap_or(NO_ENTRY_32);
            if off32 != NO_ENTRY_32 {
                index_offsets.push((i as u16, off32 as usize));
            }
        }
    }

    for (entry_idx, rel_off) in index_offsets {
        let res_id = ((pkg_id & 0xff) << 24) | ((type_id as u32) << 16) | (entry_idx as u32);
        let Some(candidates) = ops_by_id.get(&res_id) else {
            continue;
        };
        let abs = entries_start.saturating_add(rel_off);
        if abs + 8 > chunk.len() {
            continue;
        }

        for (type_name, full_name, cfg_filter, op_idx) in candidates {
            if let Some(want_cfg) = cfg_filter
                && !want_cfg.eq_ignore_ascii_case(&config_str)
            {
                continue;
            }
            let op = &ops[*op_idx];
            let entry_flags = read_u16(chunk, abs + 2).unwrap_or(0);
            let is_compact = (entry_flags & ENTRY_FLAG_COMPACT) != 0;
            let is_complex = (entry_flags & ENTRY_FLAG_COMPLEX) != 0;
            if is_complex && !is_compact {
                // Complex bag entries (styles/arrays) are skipped in scalar patcher
                continue;
            }

            let Some((new_data_type, new_data)) =
                encode_scalar_res_value(type_name, &op.value, table, intern_string)
            else {
                continue;
            };

            if is_compact {
                // Android 15 FLAG_COMPACT: u16 key, u16 flags (data_type in high byte), u32 data
                let updated_flags = (entry_flags & 0x00ff) | ((new_data_type as u16) << 8);
                chunk[abs + 2..abs + 4].copy_from_slice(&updated_flags.to_le_bytes());
                chunk[abs + 4..abs + 8].copy_from_slice(&new_data.to_le_bytes());
            } else {
                let entry_size = read_u16(chunk, abs).unwrap_or(8) as usize;
                let val_off = abs.saturating_add(entry_size);
                if val_off + 8 > chunk.len() {
                    continue;
                }
                // Res_value: u16 size (8), u8 res0 (0), u8 dataType, u32 data
                chunk[val_off + 3] = new_data_type;
                chunk[val_off + 4..val_off + 8].copy_from_slice(&new_data.to_le_bytes());
            }

            unmatched_flags[*op_idx] = false;
            applied.push(ArscAppliedPatch {
                res_id: format!("0x{res_id:08x}"),
                full_name: full_name.clone(),
                config: config_str.clone(),
                new_value: op.value.clone(),
            });
        }
    }
}

fn encode_scalar_res_value<F>(
    type_name: &str,
    raw_val: &str,
    table: &crate::ResourceTable,
    intern_string: &mut F,
) -> Option<(u8, u32)>
where
    F: FnMut(&str) -> u32,
{
    let t = raw_val.trim();
    // Explicit `@type/name` or `@0x...` reference override (for non-string types, or `@string/...`)
    if t.starts_with('@')
        && let Some(ref_id) = table.resolve_ref_to_id(t)
    {
        return Some((VAL_TYPE_REFERENCE, ref_id));
    }
    match type_name {
        "bool" => {
            if t.eq_ignore_ascii_case("true") || t == "1" {
                Some((VAL_TYPE_INT_BOOLEAN, 0xffff_ffff))
            } else if t.eq_ignore_ascii_case("false") || t == "0" {
                Some((VAL_TYPE_INT_BOOLEAN, 0))
            } else {
                None
            }
        }
        "integer" => {
            if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
                u32::from_str_radix(hex, 16)
                    .ok()
                    .map(|v| (VAL_TYPE_INT_HEX, v))
            } else {
                t.parse::<i32>().ok().map(|v| (VAL_TYPE_INT_DEC, v as u32))
            }
        }
        "color" => {
            let hex = t.strip_prefix('#')?;
            match hex.len() {
                6 => u32::from_str_radix(hex, 16)
                    .ok()
                    .map(|rgb| (VAL_TYPE_INT_COLOR_RGB8, 0xff00_0000 | rgb)),
                8 => u32::from_str_radix(hex, 16)
                    .ok()
                    .map(|argb| (VAL_TYPE_INT_COLOR_ARGB8, argb)),
                _ => None,
            }
        }
        _ => {
            // Default (`string` or custom string-backed resource): append to global string pool
            let idx = intern_string(raw_val);
            Some((VAL_TYPE_STRING, idx))
        }
    }
}

/// Copy-on-write appends `new_strings` to an existing `RES_STRING_POOL_TYPE` chunk while preserving
/// every original string byte, original UTF-8/UTF-16 encoding, and original `style_data` untouched!
fn append_to_string_pool_chunk(chunk: &[u8], new_strings: &[String]) -> Result<Vec<u8>, ArscError> {
    if chunk.len() < 28 {
        return Err(ArscError::Truncated(chunk.len()));
    }
    let header_size = read_u16(chunk, 2).unwrap() as usize;
    let old_string_count = read_u32(chunk, 8).unwrap() as usize;
    let style_count = read_u32(chunk, 12).unwrap() as usize;
    let old_flags = read_u32(chunk, 16).unwrap();
    let old_strings_start = read_u32(chunk, 20).unwrap() as usize;
    let old_styles_start = read_u32(chunk, 24).unwrap() as usize;

    let offsets_end = header_size
        .checked_add(old_string_count * 4)
        .and_then(|v| v.checked_add(style_count * 4))
        .filter(|&v| v <= chunk.len())
        .ok_or(ArscError::InvalidHeaderBounds {
            header: header_size,
            size: chunk.len(),
            actual: chunk.len(),
        })?;
    let _ = offsets_end;

    if old_strings_start > chunk.len() {
        return Err(ArscError::InvalidHeaderBounds {
            header: header_size,
            size: old_strings_start,
            actual: chunk.len(),
        });
    }

    let old_str_offsets_slice = &chunk[header_size..header_size + old_string_count * 4];
    let old_style_offsets_start = header_size + old_string_count * 4;
    let old_style_offsets_slice =
        &chunk[old_style_offsets_start..old_style_offsets_start + style_count * 4];

    let (old_strings_data, old_styles_data): (&[u8], &[u8]) = if style_count > 0
        && old_styles_start >= old_strings_start
        && old_styles_start <= chunk.len()
    {
        (
            &chunk[old_strings_start..old_styles_start],
            &chunk[old_styles_start..],
        )
    } else {
        (&chunk[old_strings_start..], &[])
    };

    let is_utf8 = (old_flags & UTF8_FLAG) != 0;
    let mut new_strings_data = Vec::with_capacity(old_strings_data.len() + new_strings.len() * 32);
    new_strings_data.extend_from_slice(old_strings_data);

    let mut appended_offsets = Vec::with_capacity(new_strings.len());
    for s in new_strings {
        // UTF-16 entries are 2-byte aligned inside string data
        if !is_utf8 && !new_strings_data.len().is_multiple_of(2) {
            new_strings_data.push(0);
        }
        appended_offsets.push(new_strings_data.len() as u32);
        if is_utf8 {
            encode_res_utf8_string(s, &mut new_strings_data);
        } else {
            encode_res_utf16_string(s, &mut new_strings_data);
        }
    }
    while !new_strings_data.len().is_multiple_of(4) {
        new_strings_data.push(0);
    }

    let new_string_count = old_string_count + new_strings.len();
    let new_flags = old_flags & !SORTED_FLAG;
    let new_strings_start = header_size + new_string_count * 4 + style_count * 4;
    let new_styles_start = if style_count > 0 {
        new_strings_start + new_strings_data.len()
    } else {
        0
    };
    let mut new_total_size = new_strings_start + new_strings_data.len() + old_styles_data.len();
    let trailing_pad = (4 - (new_total_size % 4)) % 4;
    new_total_size += trailing_pad;

    let mut out = Vec::with_capacity(new_total_size);
    // Preserve header bytes verbatim then patch updated header fields
    out.extend_from_slice(&chunk[..header_size]);
    out[4..8].copy_from_slice(&(new_total_size as u32).to_le_bytes());
    out[8..12].copy_from_slice(&(new_string_count as u32).to_le_bytes());
    out[16..20].copy_from_slice(&new_flags.to_le_bytes());
    out[20..24].copy_from_slice(&(new_strings_start as u32).to_le_bytes());
    out[24..28].copy_from_slice(&(new_styles_start as u32).to_le_bytes());

    out.extend_from_slice(old_str_offsets_slice);
    for off in appended_offsets {
        out.extend_from_slice(&off.to_le_bytes());
    }
    out.extend_from_slice(old_style_offsets_slice);
    out.extend_from_slice(&new_strings_data);
    out.extend_from_slice(old_styles_data);
    out.resize(new_total_size, 0);

    Ok(out)
}

fn encode_res_utf8_string(s: &str, out: &mut Vec<u8>) {
    let utf16_len = s.encode_utf16().count();
    let utf8_bytes = s.as_bytes();
    let utf8_len = utf8_bytes.len();
    write_utf8_pool_len(utf16_len, out);
    write_utf8_pool_len(utf8_len, out);
    out.extend_from_slice(utf8_bytes);
    out.push(0);
}

fn write_utf8_pool_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        out.push((((len >> 8) & 0x7f) | 0x80) as u8);
        out.push((len & 0xff) as u8);
    }
}

fn encode_res_utf16_string(s: &str, out: &mut Vec<u8>) {
    let units: Vec<u16> = s.encode_utf16().collect();
    let len = units.len();
    if len < 0x8000 {
        out.extend_from_slice(&(len as u16).to_le_bytes());
    } else {
        out.extend_from_slice(&((((len >> 16) & 0x7fff) | 0x8000) as u16).to_le_bytes());
        out.extend_from_slice(&((len & 0xffff) as u16).to_le_bytes());
    }
    for u in units {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out.extend_from_slice(&0u16.to_le_bytes());
}

#[inline]
fn read_u16(data: &[u8], off: usize) -> Option<u16> {
    data.get(off..off + 2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
}

#[inline]
fn read_u32(data: &[u8], off: usize) -> Option<u32> {
    data.get(off..off + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patches_classic_offset16_and_compact_resources_losslessly() {
        let orig = fe_fixtures::sample_modern_arsc(false);
        let before = decode_arsc(&orig).expect("decode orig arsc");

        // 1. Parse locale-specific `res/values-zh-rCN/strings.xml` + default bool/integer XML
        let zh_xml = r#"<?xml version="1.0" encoding="utf-8"?>
<resources>
    <string name="app_name">FE 补丁中文 &amp; 测试</string>
</resources>
"#;
        let def_xml = r#"<?xml version="1.0" encoding="utf-8"?>
<resources>
    <bool name="enable_tls_pin">false</bool>
    <integer name="api_timeout_ms">42000</integer>
</resources>
"#;
        let mut ops = parse_values_xml_patches(zh_xml, Some("res/values-zh-rCN/strings.xml"));
        ops.extend(parse_values_xml_patches(
            def_xml,
            Some("res/values/config.xml"),
        ));
        assert_eq!(ops.len(), 3);

        let patched = patch_arsc(&orig, &ops).expect("patch modern arsc");
        assert_eq!(patched.applied.len(), 3);
        assert!(patched.unmatched.is_empty());
        assert_eq!(patched.appended_strings, 1);

        let after = decode_arsc(&patched.bytes).expect("decode patched arsc");
        assert!(
            after.anomalies.is_empty(),
            "anomalies: {:?}",
            after.anomalies
        );
        assert_eq!(after.entries.len(), before.entries.len());

        // Classic string zh-rCN updated while default locale remains untouched!
        assert_eq!(
            after.resolve_preferred_string(0x7f01_0000).as_deref(),
            Some("FE 补丁中文 & 测试")
        );
        // Android 13/14 FLAG_OFFSET16 bool patched to false!
        assert_eq!(after.get(0x7f03_0001).unwrap().values[0].display, "false");
        // Android 15 FLAG_COMPACT integer patched to 42000!
        assert_eq!(after.get(0x7f04_0000).unwrap().values[0].display, "42000");
        // Complex bag style preserved untouched!
        assert_eq!(after.get(0x7f05_0000).unwrap().values[0].bag_items.len(), 1);
    }
}
