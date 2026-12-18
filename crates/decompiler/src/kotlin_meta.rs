//! Pure-Rust `@kotlin.Metadata` (`k`, `mv`, `d1`, `d2`) decoder.
//!
//! Decodes Kotlin JVM metadata embedded in DEX class annotations without external Protobuf
//! or Kotlin runtime libraries:
//! - 7-bit Kotlin `BitEncoding` (`d1` UTF-16 string array -> raw bytes)
//! - `JvmProtoBuf.StringTableTypes` string reconstruction over `d2`
//! - `ProtoBuf.Class` (`k=1`) & `ProtoBuf.Package` (`k=2`) flags (`data class`, `sealed class`,
//!   `object`, `companion object`, `value class`, `enum class`), properties, and function/ctor
//!   parameter names (recovering original Kotlin parameter names even when R8 stripped debug info).

use dex_core::DecodedAnnotation;
use std::collections::HashMap;

#[derive(Debug, Clone, Default)]
pub struct KotlinClassMetadata {
    #[allow(dead_code)]
    pub kind: u32,
    pub version: Option<String>,
    /// Semantic modifier/role such as `"data class"`, `"sealed class"`, `"object"`,
    /// `"companion object"`, `"value class"`, `"file facade"`, `"synthetic / lambda"`.
    pub semantic_kind: String,
    pub properties: Vec<String>,
    /// Maps method name (or `"<init>"`) -> ordered Kotlin parameter names (with optional `= ...` flag).
    pub method_params: HashMap<String, Vec<KotlinParamInfo>>,
}

#[derive(Debug, Clone)]
pub struct KotlinParamInfo {
    pub name: String,
    #[allow(dead_code)]
    pub has_default: bool,
}

impl KotlinClassMetadata {
    /// Decodes `@kotlin.Metadata` from a class's decoded annotations list if present.
    pub fn from_annotations(anns: &[DecodedAnnotation]) -> Option<Self> {
        let meta = anns.iter().find(|a| a.type_name == "kotlin.Metadata")?;
        let kind = meta.kotlin_metadata_kind()?;

        let version = meta
            .elements
            .iter()
            .find(|(k, _)| k == "mv")
            .and_then(|(_, v)| parse_int_array(v))
            .filter(|arr| arr.len() >= 2)
            .map(|arr| {
                if arr.len() >= 3 {
                    format!("{}.{}.{}", arr[0], arr[1], arr[2])
                } else {
                    format!("{}.{}", arr[0], arr[1])
                }
            });

        let d1 = meta
            .elements
            .iter()
            .find(|(k, _)| k == "d1")
            .map(|(_, v)| parse_string_array(v))
            .unwrap_or_default();
        let d2 = meta
            .elements
            .iter()
            .find(|(k, _)| k == "d2")
            .map(|(_, v)| parse_string_array(v))
            .unwrap_or_default();

        let mut out = Self {
            kind,
            version,
            semantic_kind: default_kind_label(kind).to_string(),
            properties: Vec::new(),
            method_params: HashMap::new(),
        };

        if !d1.is_empty()
            && !d2.is_empty()
            && let Some(raw_bytes) = decode_bit_encoding(&d1)
        {
            parse_jvm_metadata_blob(&raw_bytes, &d2, kind, &mut out);
        }

        Some(out)
    }

    /// Formats a compact, human-readable header comment line for the decompiled class.
    pub fn format_header_comment(&self) -> String {
        let ver = self
            .version
            .as_deref()
            .map(|v| format!(" {v}"))
            .unwrap_or_default();
        if self.properties.is_empty() {
            format!("// [Kotlin{ver} {}]", self.semantic_kind)
        } else {
            let shown: Vec<&str> = self.properties.iter().take(8).map(String::as_str).collect();
            let suffix = if self.properties.len() > 8 {
                format!(", +{} more", self.properties.len() - 8)
            } else {
                String::new()
            };
            format!(
                "// [Kotlin{ver} {} | properties: {}{suffix}]",
                self.semantic_kind,
                shown.join(", ")
            )
        }
    }
}

fn default_kind_label(kind: u32) -> &'static str {
    match kind {
        1 => "class",
        2 => "file facade",
        3 => "synthetic / lambda",
        4 => "multi-file facade",
        5 => "multi-file part",
        _ => "metadata",
    }
}

// ============================= Kotlin BitEncoding Decoder =============================

/// Decodes Kotlin `BitEncoding.decodeBytes(String[])` into raw ProtoBuf payload bytes.
fn decode_bit_encoding(d1: &[String]) -> Option<Vec<u8>> {
    if d1.is_empty() {
        return None;
    }
    // Check UTF-8 marker mode: first string starts with `\u0000`
    if let Some(first) = d1.first()
        && let Some(stripped) = first.strip_prefix('\u{0000}')
    {
        let mut raw = Vec::new();
        raw.extend_from_slice(stripped.as_bytes());
        for s in &d1[1..] {
            raw.extend_from_slice(s.as_bytes());
        }
        return Some(raw);
    }

    // Standard 7-bit packed mode: each UTF-16 code unit carries 7 bits as `(b + 1) & 0x7f`
    let mut septets: Vec<u8> = Vec::new();
    for s in d1 {
        for unit in s.encode_utf16() {
            let b = (unit as u8).wrapping_sub(1) & 0x7f;
            septets.push(b);
        }
    }
    if septets.is_empty() {
        return None;
    }
    let out_len = (septets.len() * 7) / 8;
    let mut out = Vec::with_capacity(out_len);
    let mut bit_buf: u32 = 0;
    let mut bit_cnt: u32 = 0;
    for b in septets {
        bit_buf |= (b as u32) << bit_cnt;
        bit_cnt += 7;
        while bit_cnt >= 8 {
            out.push((bit_buf & 0xff) as u8);
            bit_buf >>= 8;
            bit_cnt -= 8;
        }
    }
    Some(out)
}

// ============================= Minimal ProtoBuf Reader =============================

const PREDEFINED_STRINGS: &[&str] = &[
    "kotlin/Any",
    "kotlin/Nothing",
    "kotlin/Unit",
    "kotlin/Throwable",
    "kotlin/Number",
    "kotlin/Byte",
    "kotlin/Double",
    "kotlin/Float",
    "kotlin/Int",
    "kotlin/Long",
    "kotlin/Short",
    "kotlin/Boolean",
    "kotlin/Char",
    "kotlin/CharSequence",
    "kotlin/String",
    "kotlin/Comparable",
    "kotlin/Enum",
    "kotlin/Array",
    "kotlin/ByteArray",
    "kotlin/DoubleArray",
    "kotlin/FloatArray",
    "kotlin/IntArray",
    "kotlin/LongArray",
    "kotlin/ShortArray",
    "kotlin/BooleanArray",
    "kotlin/CharArray",
    "kotlin/Cloneable",
    "kotlin/Annotation",
    "kotlin/collections/Iterable",
    "kotlin/collections/MutableIterable",
    "kotlin/collections/Collection",
    "kotlin/collections/MutableCollection",
    "kotlin/collections/List",
    "kotlin/collections/MutableList",
    "kotlin/collections/Set",
    "kotlin/collections/MutableSet",
    "kotlin/collections/Map",
    "kotlin/collections/MutableMap",
    "kotlin/collections/Map.Entry",
    "kotlin/collections/MutableMap.MutableEntry",
    "kotlin/collections/Iterator",
    "kotlin/collections/MutableIterator",
    "kotlin/collections/ListIterator",
    "kotlin/collections/MutableListIterator",
];

fn read_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let mut res = 0u64;
    let mut shift = 0u32;
    while *pos < buf.len() && shift < 64 {
        let b = buf[*pos];
        *pos += 1;
        res |= ((b & 0x7f) as u64) << shift;
        if (b & 0x80) == 0 {
            return Some(res);
        }
        shift += 7;
    }
    None
}

fn read_bytes_field<'a>(buf: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    let len = read_varint(buf, pos)? as usize;
    let end = pos.checked_add(len)?;
    if end > buf.len() {
        return None;
    }
    let slice = &buf[*pos..end];
    *pos = end;
    Some(slice)
}

fn skip_pb_field(buf: &[u8], pos: &mut usize, wire_type: u64) -> Option<()> {
    match wire_type {
        0 => {
            read_varint(buf, pos)?;
            Some(())
        }
        1 => {
            *pos = pos.checked_add(8)?;
            (*pos <= buf.len()).then_some(())
        }
        2 => {
            read_bytes_field(buf, pos)?;
            Some(())
        }
        5 => {
            *pos = pos.checked_add(4)?;
            (*pos <= buf.len()).then_some(())
        }
        _ => None,
    }
}

fn parse_jvm_metadata_blob(raw: &[u8], d2: &[String], kind: u32, out: &mut KotlinClassMetadata) {
    let mut pos = 0usize;
    let Some(st_bytes) = read_bytes_field(raw, &mut pos) else {
        return;
    };
    let table = build_string_table(st_bytes, d2);
    let msg_bytes = &raw[pos..];

    match kind {
        1 => parse_proto_class(msg_bytes, &table, out),
        2 | 5 => parse_proto_package(msg_bytes, &table, out),
        _ => {}
    }
}

/// Decodes `JvmProtoBuf.StringTableTypes` (field 1 = repeated Record) into indexed string table,
/// matching Kotlin `JvmNameResolverBase.getString(index)` semantics over `d2`.
fn build_string_table(st_bytes: &[u8], d2: &[String]) -> Vec<String> {
    let mut records: Vec<String> = Vec::new();
    let mut pos = 0usize;
    while pos < st_bytes.len() {
        let Some(tag) = read_varint(st_bytes, &mut pos) else {
            break;
        };
        let field_num = tag >> 3;
        let wire_type = tag & 7;
        if field_num == 1 && wire_type == 2 {
            let Some(rec_bytes) = read_bytes_field(st_bytes, &mut pos) else {
                break;
            };
            let base_idx = records.len();
            let expanded = parse_string_record(rec_bytes, base_idx, d2);
            records.extend(expanded);
        } else if skip_pb_field(st_bytes, &mut pos, wire_type).is_none() {
            break;
        }
    }
    // Extend with any remaining `d2` entries beyond explicit `StringTableTypes` records
    for item in d2.iter().skip(records.len()) {
        records.push(item.clone());
    }
    records
}

fn parse_string_record(buf: &[u8], base_idx: usize, d2: &[String]) -> Vec<String> {
    let mut pos = 0usize;
    let mut range = 1usize;
    let mut predefined_idx: Option<usize> = None;
    let mut explicit_str: Option<String> = None;
    let mut operation = 0u64;
    let mut substr: Vec<usize> = Vec::new();
    let mut replace_chars: Vec<u32> = Vec::new();

    while pos < buf.len() {
        let Some(tag) = read_varint(buf, &mut pos) else {
            break;
        };
        let f = tag >> 3;
        let w = tag & 7;
        match (f, w) {
            (1, 0) => range = read_varint(buf, &mut pos).unwrap_or(1) as usize,
            (2, 0) => predefined_idx = read_varint(buf, &mut pos).map(|v| v as usize),
            (3, 0) => operation = read_varint(buf, &mut pos).unwrap_or(0),
            (4, 0) => {
                if let Some(v) = read_varint(buf, &mut pos) {
                    substr.push(v as usize);
                }
            }
            (4, 2) => {
                if let Some(packed) = read_bytes_field(buf, &mut pos) {
                    let mut p = 0;
                    while p < packed.len() {
                        if let Some(v) = read_varint(packed, &mut p) {
                            substr.push(v as usize);
                        } else {
                            break;
                        }
                    }
                }
            }
            (5, 0) => {
                if let Some(v) = read_varint(buf, &mut pos) {
                    replace_chars.push(v as u32);
                }
            }
            (5, 2) => {
                if let Some(packed) = read_bytes_field(buf, &mut pos) {
                    let mut p = 0;
                    while p < packed.len() {
                        if let Some(v) = read_varint(packed, &mut p) {
                            replace_chars.push(v as u32);
                        } else {
                            break;
                        }
                    }
                }
            }
            (6, 2) => {
                if let Some(s) = read_bytes_field(buf, &mut pos) {
                    explicit_str = Some(String::from_utf8_lossy(s).into_owned());
                }
            }
            _ => {
                if skip_pb_field(buf, &mut pos, w).is_none() {
                    break;
                }
            }
        }
    }

    let count = range.clamp(1, 512);
    let mut out = Vec::with_capacity(count);
    for step in 0..count {
        let idx = base_idx + step;
        let mut s = if let Some(ref es) = explicit_str {
            es.clone()
        } else if let Some(pi) = predefined_idx
            && let Some(&pre) = PREDEFINED_STRINGS.get(pi)
        {
            pre.to_string()
        } else {
            d2.get(idx).cloned().unwrap_or_default()
        };

        if substr.len() >= 2 {
            let a = substr[0];
            let b = substr[1];
            if a <= b && b <= s.len() && s.is_char_boundary(a) && s.is_char_boundary(b) {
                s = s[a..b].to_string();
            }
        }
        if replace_chars.len() >= 2
            && let (Some(from_c), Some(to_c)) = (
                char::from_u32(replace_chars[0]),
                char::from_u32(replace_chars[1]),
            )
        {
            s = s.replace(from_c, &to_c.to_string());
        }
        match operation {
            1 => s = s.replace('$', "."), // INTERNAL_TO_CLASS_ID
            2 if s.len() >= 2 => {
                s = s[1..s.len() - 1].replace('$', ".");
            } // DESC_TO_CLASS_ID
            _ => {}
        }
        out.push(s);
    }
    out
}

fn lookup_str(table: &[String], idx: usize) -> Option<&str> {
    table.get(idx).map(String::as_str).filter(|s| !s.is_empty())
}

/// Decodes `ProtoBuf.Class` (Kotlin `metadata.proto`):
/// - field 1: `flags` (varint)
///   - bits 4..=5: Modality (0=FINAL, 1=OPEN, 2=ABSTRACT, 3=SEALED)
///   - bits 6..=8: Class.Kind (0=CLASS, 1=INTERFACE, 2=ENUM_CLASS, 3=ENUM_ENTRY, 4=ANNOTATION_CLASS, 5=OBJECT, 6=COMPANION_OBJECT)
///   - bit 11: IS_DATA (`data class`)
///   - bit 14: IS_VALUE_CLASS (`value class` / `inline class`)
/// - field 8: `constructor` (repeated ProtoBuf.Constructor)
/// - field 9: `function` (repeated ProtoBuf.Function)
/// - field 10: `property` (repeated ProtoBuf.Property)
fn parse_proto_class(buf: &[u8], table: &[String], out: &mut KotlinClassMetadata) {
    let mut pos = 0usize;
    let mut flags: u32 = 0;

    while pos < buf.len() {
        let Some(tag) = read_varint(buf, &mut pos) else {
            break;
        };
        let f = tag >> 3;
        let w = tag & 7;
        match (f, w) {
            (1, 0) => flags = read_varint(buf, &mut pos).unwrap_or(0) as u32,
            (8, 2) => {
                if let Some(ctor_bytes) = read_bytes_field(buf, &mut pos) {
                    let params = parse_constructor_params(ctor_bytes, table);
                    if !params.is_empty() {
                        out.method_params
                            .entry("<init>".to_string())
                            .or_insert(params);
                    }
                }
            }
            (9, 2) => {
                if let Some(fn_bytes) = read_bytes_field(buf, &mut pos)
                    && let Some((name, params)) = parse_function(fn_bytes, table)
                    && !params.is_empty()
                {
                    out.method_params.entry(name).or_insert(params);
                }
            }
            (10, 2) => {
                if let Some(prop_bytes) = read_bytes_field(buf, &mut pos)
                    && let Some(prop_name) = parse_property_name(prop_bytes, table)
                    && !out.properties.contains(&prop_name)
                {
                    out.properties.push(prop_name);
                }
            }
            _ => {
                if skip_pb_field(buf, &mut pos, w).is_none() {
                    break;
                }
            }
        }
    }

    let modality = (flags >> 4) & 0x3;
    let class_kind = (flags >> 6) & 0x7;
    let is_data = (flags & (1 << 11)) != 0;
    let is_value = (flags & (1 << 14)) != 0;

    out.semantic_kind = match class_kind {
        1 => {
            if modality == 3 {
                "sealed interface".into()
            } else {
                "interface".into()
            }
        }
        2 => "enum class".into(),
        4 => "annotation class".into(),
        5 => {
            if is_data {
                "data object".into()
            } else {
                "object".into()
            }
        }
        6 => "companion object".into(),
        _ => {
            if is_data {
                "data class".into()
            } else if is_value {
                "value class".into()
            } else if modality == 3 {
                "sealed class".into()
            } else {
                "class".into()
            }
        }
    };
}

/// Decodes `ProtoBuf.Package` (file facade `k=2`):
/// - field 3: `function` (repeated ProtoBuf.Function)
/// - field 4: `property` (repeated ProtoBuf.Property)
fn parse_proto_package(buf: &[u8], table: &[String], out: &mut KotlinClassMetadata) {
    let mut pos = 0usize;
    while pos < buf.len() {
        let Some(tag) = read_varint(buf, &mut pos) else {
            break;
        };
        let f = tag >> 3;
        let w = tag & 7;
        match (f, w) {
            (3, 2) => {
                if let Some(fn_bytes) = read_bytes_field(buf, &mut pos)
                    && let Some((name, params)) = parse_function(fn_bytes, table)
                    && !params.is_empty()
                {
                    out.method_params.entry(name).or_insert(params);
                }
            }
            (4, 2) => {
                if let Some(prop_bytes) = read_bytes_field(buf, &mut pos)
                    && let Some(prop_name) = parse_property_name(prop_bytes, table)
                    && !out.properties.contains(&prop_name)
                {
                    out.properties.push(prop_name);
                }
            }
            _ => {
                if skip_pb_field(buf, &mut pos, w).is_none() {
                    break;
                }
            }
        }
    }
}

/// `ProtoBuf.Constructor`: field 2 = repeated `ValueParameter`
fn parse_constructor_params(buf: &[u8], table: &[String]) -> Vec<KotlinParamInfo> {
    let mut params = Vec::new();
    let mut pos = 0usize;
    while pos < buf.len() {
        let Some(tag) = read_varint(buf, &mut pos) else {
            break;
        };
        let f = tag >> 3;
        let w = tag & 7;
        if f == 2 && w == 2 {
            if let Some(vp) = read_bytes_field(buf, &mut pos)
                && let Some(info) = parse_value_parameter(vp, table)
            {
                params.push(info);
            }
        } else if skip_pb_field(buf, &mut pos, w).is_none() {
            break;
        }
    }
    params
}

/// `ProtoBuf.Function`: field 6 = `name` (varint string idx), field 15 = repeated `ValueParameter`
fn parse_function(buf: &[u8], table: &[String]) -> Option<(String, Vec<KotlinParamInfo>)> {
    let mut pos = 0usize;
    let mut name_idx: Option<usize> = None;
    let mut params = Vec::new();

    while pos < buf.len() {
        let Some(tag) = read_varint(buf, &mut pos) else {
            break;
        };
        let f = tag >> 3;
        let w = tag & 7;
        match (f, w) {
            (6, 0) => name_idx = read_varint(buf, &mut pos).map(|v| v as usize),
            (15, 2) => {
                if let Some(vp) = read_bytes_field(buf, &mut pos)
                    && let Some(info) = parse_value_parameter(vp, table)
                {
                    params.push(info);
                }
            }
            _ => {
                if skip_pb_field(buf, &mut pos, w).is_none() {
                    break;
                }
            }
        }
    }

    let name = name_idx.and_then(|i| lookup_str(table, i))?.to_string();
    Some((name, params))
}

/// `ProtoBuf.Property`: field 6 = `name` (varint string idx)
fn parse_property_name(buf: &[u8], table: &[String]) -> Option<String> {
    let mut pos = 0usize;
    while pos < buf.len() {
        let Some(tag) = read_varint(buf, &mut pos) else {
            break;
        };
        let f = tag >> 3;
        let w = tag & 7;
        if f == 6 && w == 0 {
            let idx = read_varint(buf, &mut pos)? as usize;
            return lookup_str(table, idx)
                .filter(|s| is_clean_kotlin_ident(s))
                .map(str::to_string);
        }
        skip_pb_field(buf, &mut pos, w)?;
    }
    None
}

/// `ProtoBuf.ValueParameter`: field 1 = `flags` (bit 1 = DECLARES_DEFAULT_VALUE), field 2 = `name`
fn parse_value_parameter(buf: &[u8], table: &[String]) -> Option<KotlinParamInfo> {
    let mut pos = 0usize;
    let mut flags: u32 = 0;
    let mut name_idx: Option<usize> = None;
    while pos < buf.len() {
        let Some(tag) = read_varint(buf, &mut pos) else {
            break;
        };
        let f = tag >> 3;
        let w = tag & 7;
        match (f, w) {
            (1, 0) => flags = read_varint(buf, &mut pos).unwrap_or(0) as u32,
            (2, 0) => name_idx = read_varint(buf, &mut pos).map(|v| v as usize),
            _ => {
                if skip_pb_field(buf, &mut pos, w).is_none() {
                    break;
                }
            }
        }
    }
    let name = name_idx
        .and_then(|i| lookup_str(table, i))
        .filter(|s| is_clean_kotlin_ident(s))?
        .to_string();
    Some(KotlinParamInfo {
        name,
        has_default: (flags & 0x2) != 0,
    })
}

fn is_clean_kotlin_ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars().enumerate().all(|(i, c)| {
            (i == 0 && (c.is_ascii_alphabetic() || c == '_'))
                || (i > 0 && (c.is_ascii_alphanumeric() || c == '_'))
        })
}

// ============================= Annotation Value Parsers =============================

fn parse_int_array(raw: &str) -> Option<Vec<i64>> {
    let inner = raw
        .trim()
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .unwrap_or(raw.trim());
    let mut out = Vec::new();
    for tok in inner.split(',') {
        let t = tok.trim();
        if t.is_empty() {
            continue;
        }
        out.push(t.parse::<i64>().ok()?);
    }
    (!out.is_empty()).then_some(out)
}

fn parse_string_array(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    let inner = trimmed
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .unwrap_or(trimmed);
    let mut out = Vec::new();
    let mut chars = inner.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '"' {
            continue;
        }
        let mut s = String::new();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some('n') => s.push('\n'),
                    Some('r') => s.push('\r'),
                    Some('t') => s.push('\t'),
                    Some('0') => s.push('\0'),
                    Some('\\') => s.push('\\'),
                    Some('"') => s.push('"'),
                    Some('\'') => s.push('\''),
                    Some('u') => {
                        if chars.peek() == Some(&'{') {
                            chars.next();
                            let mut hex = String::new();
                            for hc in chars.by_ref() {
                                if hc == '}' {
                                    break;
                                }
                                hex.push(hc);
                            }
                            if let Ok(cp) = u32::from_str_radix(&hex, 16)
                                && let Some(decoded) = char::from_u32(cp)
                            {
                                s.push(decoded);
                            }
                        } else {
                            let mut hex = String::with_capacity(4);
                            for _ in 0..4 {
                                if let Some(hc) = chars.next() {
                                    hex.push(hc);
                                }
                            }
                            if let Ok(cp) = u32::from_str_radix(&hex, 16)
                                && let Some(decoded) = char::from_u32(cp)
                            {
                                s.push(decoded);
                            }
                        }
                    }
                    Some(other) => s.push(other),
                    None => break,
                }
            } else if ch == '"' {
                break;
            } else {
                s.push(ch);
            }
        }
        out.push(s);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                break;
            }
        }
    }

    fn encode_bytes_field(field_num: u64, data: &[u8], out: &mut Vec<u8>) {
        encode_varint((field_num << 3) | 2, out);
        encode_varint(data.len() as u64, out);
        out.extend_from_slice(data);
    }

    fn encode_bit_encoding(raw: &[u8]) -> String {
        let mut out = String::new();
        let mut bit_buf: u32 = 0;
        let mut bit_cnt: u32 = 0;
        for &b in raw {
            bit_buf |= (b as u32) << bit_cnt;
            bit_cnt += 8;
            while bit_cnt >= 7 {
                let septet = (bit_buf & 0x7f) as u8;
                bit_buf >>= 7;
                bit_cnt -= 7;
                out.push(((septet.wrapping_add(1)) & 0x7f) as char);
            }
        }
        if bit_cnt > 0 {
            let septet = (bit_buf & 0x7f) as u8;
            out.push(((septet.wrapping_add(1)) & 0x7f) as char);
        }
        out
    }

    #[test]
    fn decodes_kotlin_metadata_data_class_properties_and_params() {
        // StringTableTypes: 0="userId", 1="login", 2="token"
        let mut st = Vec::new();
        for s in ["userId", "login", "token"] {
            let mut rec = Vec::new();
            encode_bytes_field(6, s.as_bytes(), &mut rec);
            encode_bytes_field(1, &rec, &mut st);
        }

        // ProtoBuf.Class: flags = (1 << 11) [IS_DATA], property(name=0), function(name=1, param(name=2, default=true))
        let mut cls = Vec::new();
        encode_varint(1 << 3, &mut cls);
        encode_varint(1 << 11, &mut cls);

        let mut prop = Vec::new();
        encode_varint(6 << 3, &mut prop);
        encode_varint(0, &mut prop); // "userId"
        encode_bytes_field(10, &prop, &mut cls);

        let mut vp = Vec::new();
        encode_varint(1 << 3, &mut vp);
        encode_varint(2, &mut vp); // DECLARES_DEFAULT_VALUE
        encode_varint(2 << 3, &mut vp);
        encode_varint(2, &mut vp); // "token"

        let mut func = Vec::new();
        encode_varint(6 << 3, &mut func);
        encode_varint(1, &mut func); // "login"
        encode_bytes_field(15, &vp, &mut func);
        encode_bytes_field(9, &func, &mut cls);

        let mut blob = Vec::new();
        encode_varint(st.len() as u64, &mut blob);
        blob.extend_from_slice(&st);
        blob.extend_from_slice(&cls);

        let d1_str = encode_bit_encoding(&blob);
        let ann = DecodedAnnotation {
            type_name: "kotlin.Metadata".into(),
            simple_name: "Metadata".into(),
            elements: vec![
                ("k".into(), "1".into()),
                ("mv".into(), "{1, 9, 0}".into()),
                ("d1".into(), format!("{{{d1_str:?}}}")),
                ("d2".into(), "{\"userId\", \"login\", \"token\"}".into()),
            ],
        };

        let meta = KotlinClassMetadata::from_annotations(&[ann]).expect("decode kotlin.Metadata");
        assert_eq!(meta.version.as_deref(), Some("1.9.0"));
        assert_eq!(meta.semantic_kind, "data class");
        assert_eq!(meta.properties, vec!["userId"]);
        let login_params = meta.method_params.get("login").expect("login params");
        assert_eq!(login_params.len(), 1);
        assert_eq!(login_params[0].name, "token");
        assert!(login_params[0].has_default);
        assert!(
            meta.format_header_comment()
                .contains("Kotlin 1.9.0 data class")
        );
    }
}
