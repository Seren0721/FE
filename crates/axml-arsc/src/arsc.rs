//! Modern fault-isolated `resources.arsc` (`RES_TABLE_TYPE`) binary parser.
//!
//! Covers real-world Android 5–15 formats that commonly break `apktool`:
//! - Classic dense 32-bit offset tables
//! - Android 12 `FLAG_SPARSE` (`ResTable_sparseTypeEntry`)
//! - Android 13/14 `FLAG_OFFSET16` (16-bit `* 4` entry offsets)
//! - Android 15 `FLAG_COMPACT` (8-byte packed `ResTable_entry`)
//! - Variable-length `ResTable_config` (language/country/density/SDK qualifiers)
//! - Complex bag/map entries (`ResTable_map_entry`), shared libraries, overlayables, staged aliases
//! - Entry-level fault isolation with structured `anomalies[]`

use crate::axml::{AxmlAnomaly, AxmlValue, decode_typed_value, parse_string_pool_chunk};
use serde::Serialize;
use std::collections::BTreeMap;
use thiserror::Error;

const RES_STRING_POOL_TYPE: u16 = 0x0001;
const RES_TABLE_TYPE: u16 = 0x0002;
const RES_TABLE_PACKAGE_TYPE: u16 = 0x0200;
const RES_TABLE_TYPE_TYPE: u16 = 0x0201;
const RES_TABLE_TYPE_SPEC_TYPE: u16 = 0x0202;
const RES_TABLE_LIBRARY_TYPE: u16 = 0x0203;
const RES_TABLE_OVERLAYABLE_TYPE: u16 = 0x0204;
const RES_TABLE_STAGED_ALIAS_TYPE: u16 = 0x0206;

const TYPE_FLAG_SPARSE: u8 = 0x01;
const TYPE_FLAG_OFFSET16: u8 = 0x02;

const ENTRY_FLAG_COMPLEX: u16 = 0x0001;
const ENTRY_FLAG_COMPACT: u16 = 0x0008;

const NO_ENTRY_32: u32 = 0xffff_ffff;
const NO_ENTRY_16: u16 = 0xffff;

#[derive(Debug, Error)]
pub enum ArscError {
    #[error("ARSC buffer too small ({0} bytes)")]
    Truncated(usize),
    #[error("invalid ARSC root chunk type 0x{0:04x} (expected 0x0002)")]
    InvalidMagic(u16),
    #[error("invalid ARSC header bounds (header={header}, size={size}, actual={actual})")]
    InvalidHeaderBounds {
        header: usize,
        size: usize,
        actual: usize,
    },
}

#[derive(Debug, Clone, Serialize)]
pub struct ResourceBagItem {
    pub name_id: u32,
    pub value: AxmlValue,
    pub display: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ResourceValueEntry {
    pub config: String,
    pub value: Option<AxmlValue>,
    pub display: String,
    pub bag_parent: Option<u32>,
    pub bag_items: Vec<ResourceBagItem>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ResourceEntry {
    pub id: u32,
    pub canonical_id: String,
    pub package_name: String,
    pub type_name: String,
    pub entry_name: String,
    pub full_name: String,
    pub values: Vec<ResourceValueEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ResourcePackageSummary {
    pub id: u32,
    pub name: String,
    pub type_names: Vec<String>,
    pub entry_count: usize,
    pub shared_libraries: Vec<(u32, String)>,
    pub staged_alias_count: usize,
    pub overlayable_count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct ResourceTable {
    pub packages: Vec<ResourcePackageSummary>,
    pub entries: BTreeMap<u32, ResourceEntry>,
    pub anomalies: Vec<AxmlAnomaly>,
}

impl ResourceTable {
    pub fn get(&self, res_id: u32) -> Option<&ResourceEntry> {
        self.entries.get(&res_id)
    }

    /// Resolves a resource ID (`0x7fxxxxxx` or `0x01xxxxxx`) into a standard Android XML reference
    /// such as `@string/app_name`, `@layout/activity_main`, or `@android:style/Theme.Material`.
    pub fn resolve_xml_ref(&self, res_id: u32) -> Option<String> {
        if let Some(fw) = android_framework_db::format_framework_ref(res_id) {
            return Some(fw);
        }
        let entry = self.entries.get(&res_id)?;
        Some(format!("@{}", entry.full_name))
    }

    /// Resolves a resource ID into its concrete value from `resources.arsc` for plain-text
    /// XML restoration (e.g. `@string/ver` -> `1.0`). Falls back to the symbolic
    /// `@type/name` reference when no concrete value is available (framework/attr/missing).
    pub fn resolve_xml_value(&self, res_id: u32) -> Option<String> {
        self.resolve_xml_value_inner(res_id, 0)
    }

    fn resolve_xml_value_inner(&self, res_id: u32, depth: usize) -> Option<String> {
        if depth > 8 || android_framework_db::format_framework_ref(res_id).is_some() {
            return self.resolve_xml_ref(res_id);
        }
        let entry = self.entries.get(&res_id)?;
        if entry.type_name == "attr" {
            return self.resolve_xml_ref(res_id);
        }
        let value = entry
            .values
            .iter()
            .min_by_key(|v| if v.config == "default" { 0u8 } else { 1u8 })
            .and_then(|v| v.value.as_ref())?;
        let resolved = match value {
            AxmlValue::String(s) => Some(s.clone()),
            AxmlValue::Reference(0) => Some("@null".into()),
            AxmlValue::Reference(r) => self.resolve_xml_value_inner(*r, depth + 1),
            other => Some(other.as_display_string()),
        };
        resolved.or_else(|| self.resolve_xml_ref(res_id))
    }

    /// Reverse lookup: resolves `@string/app_name`, `@android:style/Theme.Material`, or `@0x7f010000`
    /// back into its 32-bit Android Resource ID for binary AXML compilation.
    pub fn resolve_ref_to_id(&self, reference: &str) -> Option<u32> {
        let trimmed = reference
            .trim()
            .trim_start_matches('@')
            .trim_start_matches('?')
            .trim_start_matches('+');
        if let Some(hex) = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
        {
            return u32::from_str_radix(hex, 16).ok();
        }
        if let Some(id) = android_framework_db::lookup_framework_ref_id(trimmed) {
            return Some(id);
        }
        self.entries
            .values()
            .find(|e| e.full_name == trimmed)
            .map(|e| e.id)
    }

    /// Reconstructs Apktool / Android Studio standard `res/values[-<config>]/*.xml` files
    /// (`strings.xml`, `colors.xml`, `dimens.xml`, `bools.xml`, `integers.xml`, `ids.xml`,
    /// `styles.xml`, `arrays.xml`, `plurals.xml`, `attrs.xml`, and `public.xml`) from ARSC.
    pub fn reconstruct_values_xmls(&self) -> BTreeMap<String, String> {
        let mut files: BTreeMap<String, String> = BTreeMap::new();
        let resolve = |id: u32| self.resolve_xml_ref(id);

        // 1. Always emit `res/values/public.xml` mapping every resource ID to type + name
        if !self.entries.is_empty() {
            let mut public_xml =
                String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<resources>\n");
            for entry in self.entries.values() {
                public_xml.push_str(&format!(
                    "    <public type=\"{}\" name=\"{}\" id=\"0x{:08x}\" />\n",
                    xml_escape_attr(&entry.type_name),
                    xml_escape_attr(&entry.entry_name),
                    entry.id
                ));
            }
            public_xml.push_str("</resources>\n");
            files.insert("res/values/public.xml".into(), public_xml);
        }

        // 2. Group value entries by (target_file_path) -> rendered XML item lines
        let mut buckets: BTreeMap<String, Vec<String>> = BTreeMap::new();

        for entry in self.entries.values() {
            let file_stem = match entry.type_name.as_str() {
                "string" => "strings.xml",
                "color" => "colors.xml",
                "dimen" => "dimens.xml",
                "bool" => "bools.xml",
                "integer" => "integers.xml",
                "id" => "ids.xml",
                "style" => "styles.xml",
                "array" => "arrays.xml",
                "plurals" => "plurals.xml",
                "attr" => "attrs.xml",
                "fraction" => "fractions.xml",
                _ => continue,
            };

            for val_entry in &entry.values {
                // Skip file-backed entries (e.g. `res/color/selector.xml` stored as string path)
                if entry.type_name == "color"
                    && val_entry
                        .value
                        .as_ref()
                        .and_then(AxmlValue::as_str)
                        .is_some_and(|s| s.starts_with("res/"))
                {
                    continue;
                }

                let dir = if val_entry.config.is_empty() || val_entry.config == "default" {
                    "res/values".to_string()
                } else {
                    format!("res/values-{}", val_entry.config)
                };
                let rel_path = format!("{dir}/{file_stem}");
                let escaped_name = xml_escape_attr(&entry.entry_name);

                let line = match entry.type_name.as_str() {
                    "id" => format!("    <item type=\"id\" name=\"{escaped_name}\" />"),
                    "string" => {
                        let text = val_entry
                            .value
                            .as_ref()
                            .map(|v| v.as_resolved_string(&resolve))
                            .unwrap_or_else(|| val_entry.display.clone());
                        format!(
                            "    <string name=\"{escaped_name}\">{}</string>",
                            xml_escape_string_body(&text)
                        )
                    }
                    "color" | "dimen" | "bool" | "integer" | "fraction" => {
                        let text = val_entry
                            .value
                            .as_ref()
                            .map(|v| v.as_resolved_string(&resolve))
                            .unwrap_or_else(|| val_entry.display.clone());
                        let tag = entry.type_name.as_str();
                        format!(
                            "    <{tag} name=\"{escaped_name}\">{}</{tag}>",
                            xml_escape_text(&text)
                        )
                    }
                    "style" => {
                        let parent_attr = match val_entry.bag_parent {
                            Some(pid) if pid != 0 => {
                                let p = self
                                    .resolve_xml_ref(pid)
                                    .unwrap_or_else(|| format!("@0x{pid:08x}"));
                                format!(" parent=\"{}\"", xml_escape_attr(&p))
                            }
                            _ => String::new(),
                        };
                        let mut block = format!("    <style name=\"{escaped_name}\"{parent_attr}>");
                        if val_entry.bag_items.is_empty() {
                            block.push_str("</style>");
                        } else {
                            block.push('\n');
                            for item in &val_entry.bag_items {
                                let attr_name = self.format_bag_attr_name(item.name_id);
                                let val_str = item.value.as_resolved_string(&resolve);
                                block.push_str(&format!(
                                    "        <item name=\"{}\">{}</item>\n",
                                    xml_escape_attr(&attr_name),
                                    xml_escape_text(&val_str)
                                ));
                            }
                            block.push_str("    </style>");
                        }
                        block
                    }
                    "array" => {
                        let all_strings = !val_entry.bag_items.is_empty()
                            && val_entry
                                .bag_items
                                .iter()
                                .all(|i| matches!(i.value, AxmlValue::String(_)));
                        let all_ints = !val_entry.bag_items.is_empty()
                            && val_entry.bag_items.iter().all(|i| {
                                matches!(i.value, AxmlValue::IntDec(_) | AxmlValue::IntHex(_))
                            });
                        let tag = if all_strings {
                            "string-array"
                        } else if all_ints {
                            "integer-array"
                        } else {
                            "array"
                        };
                        let mut block = format!("    <{tag} name=\"{escaped_name}\">");
                        if val_entry.bag_items.is_empty() {
                            block.push_str(&format!("</{tag}>"));
                        } else {
                            block.push('\n');
                            for item in &val_entry.bag_items {
                                let val_str = item.value.as_resolved_string(&resolve);
                                block.push_str(&format!(
                                    "        <item>{}</item>\n",
                                    xml_escape_text(&val_str)
                                ));
                            }
                            block.push_str(&format!("    </{tag}>"));
                        }
                        block
                    }
                    "plurals" => {
                        let mut block = format!("    <plurals name=\"{escaped_name}\">");
                        if val_entry.bag_items.is_empty() {
                            block.push_str("</plurals>");
                        } else {
                            block.push('\n');
                            for item in &val_entry.bag_items {
                                let qty = match item.name_id {
                                    0x0100_0004 => "other",
                                    0x0100_0005 => "zero",
                                    0x0100_0006 => "one",
                                    0x0100_0007 => "two",
                                    0x0100_0008 => "few",
                                    0x0100_0009 => "many",
                                    _ => "other",
                                };
                                let val_str = item.value.as_resolved_string(&resolve);
                                block.push_str(&format!(
                                    "        <item quantity=\"{qty}\">{}</item>\n",
                                    xml_escape_string_body(&val_str)
                                ));
                            }
                            block.push_str("    </plurals>");
                        }
                        block
                    }
                    "attr" => {
                        let mut format_flags: Option<u32> = None;
                        let mut enum_or_flags: Vec<(String, i64)> = Vec::new();
                        for item in &val_entry.bag_items {
                            if item.name_id == 0x0100_0000 {
                                format_flags = item.value.as_i64().map(|v| v as u32);
                            } else if item.name_id >= 0x0100_0000 && item.name_id <= 0x0100_0003 {
                                continue;
                            } else if let Some(n) = item.value.as_i64() {
                                let label = self.format_bag_attr_name(item.name_id);
                                enum_or_flags.push((label, n));
                            }
                        }
                        let fmt_str = format_flags
                            .map(decode_attr_format_flags)
                            .unwrap_or_default();
                        let fmt_attr = if fmt_str.is_empty() {
                            String::new()
                        } else {
                            format!(" format=\"{fmt_str}\"")
                        };
                        if enum_or_flags.is_empty() {
                            format!("    <attr name=\"{escaped_name}\"{fmt_attr} />")
                        } else {
                            let is_flag = format_flags.is_some_and(|f| (f & (1 << 17)) != 0);
                            let child_tag = if is_flag { "flag" } else { "enum" };
                            let mut block =
                                format!("    <attr name=\"{escaped_name}\"{fmt_attr}>\n");
                            for (ename, eval) in enum_or_flags {
                                let short = ename.rsplit('/').next().unwrap_or(&ename);
                                block.push_str(&format!(
                                    "        <{child_tag} name=\"{}\" value=\"{eval}\" />\n",
                                    xml_escape_attr(short)
                                ));
                            }
                            block.push_str("    </attr>");
                            block
                        }
                    }
                    _ => continue,
                };

                buckets.entry(rel_path).or_default().push(line);
            }
        }

        for (rel_path, lines) in buckets {
            if lines.is_empty() {
                continue;
            }
            let mut xml = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<resources>\n");
            for l in lines {
                xml.push_str(&l);
                xml.push('\n');
            }
            xml.push_str("</resources>\n");
            files.insert(rel_path, xml);
        }

        files
    }

    fn format_bag_attr_name(&self, name_id: u32) -> String {
        if let Some(a) = android_framework_db::lookup_android_attr(name_id) {
            return format!("android:{a}");
        }
        if let Some(entry) = self.entries.get(&name_id) {
            return entry.entry_name.clone();
        }
        format!("attr_0x{name_id:08x}")
    }

    /// Resolves a resource ID (`0x7fxxxxxx` or `0x01xxxxxx`) into a concise human/AI inline annotation.
    pub fn resolve_display(&self, res_id: u32) -> Option<String> {
        if let Some(fw) = android_framework_db::format_framework_ref(res_id) {
            return Some(fw);
        }
        let entry = self.entries.get(&res_id)?;
        let preferred = self.best_value(entry);
        match preferred {
            Some(v) if !v.display.is_empty() => {
                Some(format!("@{} = {:?}", entry.full_name, v.display))
            }
            _ => Some(format!("@{}", entry.full_name)),
        }
    }

    /// Resolves a localized string (preferring `zh-rCN`, `zh`, then `default`, then first available).
    pub fn resolve_preferred_string(&self, res_id: u32) -> Option<String> {
        let entry = self.entries.get(&res_id)?;
        self.best_value(entry)
            .map(|v| v.display.clone())
            .filter(|s| !s.is_empty())
    }

    fn best_value<'a>(&self, entry: &'a ResourceEntry) -> Option<&'a ResourceValueEntry> {
        for pref in ["zh-rCN", "zh", "default"] {
            if let Some(v) = entry
                .values
                .iter()
                .find(|v| v.config == pref && !v.display.is_empty())
            {
                return Some(v);
            }
        }
        entry
            .values
            .iter()
            .find(|v| !v.display.is_empty())
            .or_else(|| entry.values.first())
    }

    /// Searches entries by resource name, type, hex ID, or resolved value substring.
    pub fn search(
        &self,
        query: &str,
        type_filter: Option<&str>,
        limit: usize,
    ) -> Vec<&ResourceEntry> {
        let q = query.to_lowercase();
        let mut out = Vec::new();
        for entry in self.entries.values() {
            if let Some(tf) = type_filter
                && entry.type_name != tf
            {
                continue;
            }
            let hit = q.is_empty()
                || entry.full_name.to_lowercase().contains(&q)
                || entry.canonical_id.to_lowercase().contains(&q)
                || entry
                    .values
                    .iter()
                    .any(|v| v.display.to_lowercase().contains(&q));
            if hit {
                out.push(entry);
                if out.len() >= limit {
                    break;
                }
            }
        }
        out
    }
}

pub fn decode_arsc(raw: &[u8]) -> Result<ResourceTable, ArscError> {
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

    let mut anomalies = Vec::new();
    let end = if declared_size > raw.len() {
        anomalies.push(AxmlAnomaly {
            location: "arsc:header".into(),
            offset: 4,
            kind: "arsc_declared_size_exceeds_buffer".into(),
            message: format!(
                "ARSC header size ({declared_size}) exceeds actual buffer ({})",
                raw.len()
            ),
            recovery: "clamped parsing end to actual buffer length".into(),
        });
        raw.len()
    } else {
        declared_size
    };

    let mut global_pool: Vec<String> = Vec::new();
    let mut packages = Vec::new();
    let mut entries: BTreeMap<u32, ResourceEntry> = BTreeMap::new();

    let mut pos = root_header;
    while pos + 8 <= end {
        let chunk_type = read_u16(raw, pos).unwrap();
        let chunk_header = read_u16(raw, pos + 2).unwrap() as usize;
        let chunk_size = read_u32(raw, pos + 4).unwrap() as usize;

        if chunk_header < 8 || chunk_size < chunk_header || pos + chunk_size > end {
            anomalies.push(AxmlAnomaly {
                location: "arsc:chunk".into(),
                offset: pos as u64,
                kind: "arsc_malformed_chunk_bounds".into(),
                message: format!(
                    "chunk 0x{chunk_type:04x} has invalid header={chunk_header} size={chunk_size}"
                ),
                recovery:
                    "stopped scanning remaining root chunks while preserving parsed resources"
                        .into(),
            });
            break;
        }

        let chunk = &raw[pos..pos + chunk_size];
        match chunk_type {
            RES_STRING_POOL_TYPE => {
                if let Err(err) = parse_string_pool_chunk(
                    chunk,
                    chunk_header,
                    pos as u64,
                    "arsc:global_pool",
                    &mut global_pool,
                    &mut anomalies,
                ) {
                    anomalies.push(AxmlAnomaly {
                        location: "arsc:global_pool".into(),
                        offset: pos as u64,
                        kind: "arsc_string_pool_error".into(),
                        message: err.to_string(),
                        recovery: "continued with partial global string pool".into(),
                    });
                }
            }
            RES_TABLE_PACKAGE_TYPE => {
                parse_package_chunk(
                    chunk,
                    chunk_header,
                    pos as u64,
                    &global_pool,
                    &mut packages,
                    &mut entries,
                    &mut anomalies,
                );
            }
            other => {
                anomalies.push(AxmlAnomaly {
                    location: "arsc:root".into(),
                    offset: pos as u64,
                    kind: "unknown_arsc_root_chunk".into(),
                    message: format!(
                        "unknown ARSC root chunk type 0x{other:04x} (size {chunk_size})"
                    ),
                    recovery: "skipped unknown root chunk".into(),
                });
            }
        }
        pos += chunk_size;
    }

    Ok(ResourceTable {
        packages,
        entries,
        anomalies,
    })
}

fn parse_package_chunk(
    chunk: &[u8],
    header_size: usize,
    chunk_offset: u64,
    global_pool: &[String],
    packages: &mut Vec<ResourcePackageSummary>,
    entries: &mut BTreeMap<u32, ResourceEntry>,
    anomalies: &mut Vec<AxmlAnomaly>,
) {
    if header_size < 284 || chunk.len() < 284 {
        anomalies.push(AxmlAnomaly {
            location: "arsc:package".into(),
            offset: chunk_offset,
            kind: "truncated_package_header".into(),
            message: format!("package header size {header_size} smaller than 284 bytes"),
            recovery: "skipped malformed package chunk".into(),
        });
        return;
    }

    let pkg_id = read_u32(chunk, 8).unwrap_or(0x7f);
    let pkg_name = read_utf16_fixed(&chunk[12..268]);
    let type_strings_off = read_u32(chunk, 268).unwrap_or(0) as usize;
    let key_strings_off = read_u32(chunk, 276).unwrap_or(0) as usize;

    let mut type_pool: Vec<String> = Vec::new();
    let mut key_pool: Vec<String> = Vec::new();

    if type_strings_off >= header_size && type_strings_off + 8 <= chunk.len() {
        let th = read_u16(chunk, type_strings_off + 2).unwrap_or(0) as usize;
        let ts = read_u32(chunk, type_strings_off + 4).unwrap_or(0) as usize;
        if type_strings_off + ts <= chunk.len() && ts >= th {
            let _ = parse_string_pool_chunk(
                &chunk[type_strings_off..type_strings_off + ts],
                th,
                chunk_offset + type_strings_off as u64,
                "arsc:type_pool",
                &mut type_pool,
                anomalies,
            );
        }
    }
    if key_strings_off >= header_size && key_strings_off + 8 <= chunk.len() {
        let kh = read_u16(chunk, key_strings_off + 2).unwrap_or(0) as usize;
        let ks = read_u32(chunk, key_strings_off + 4).unwrap_or(0) as usize;
        if key_strings_off + ks <= chunk.len() && ks >= kh {
            let _ = parse_string_pool_chunk(
                &chunk[key_strings_off..key_strings_off + ks],
                kh,
                chunk_offset + key_strings_off as u64,
                "arsc:key_pool",
                &mut key_pool,
                anomalies,
            );
        }
    }

    let mut shared_libraries = Vec::new();
    let mut staged_alias_count = 0usize;
    let mut overlayable_count = 0usize;
    let before_entries = entries.len();

    let mut pos = header_size;
    while pos + 8 <= chunk.len() {
        let ctype = read_u16(chunk, pos).unwrap();
        let chdr = read_u16(chunk, pos + 2).unwrap() as usize;
        let csize = read_u32(chunk, pos + 4).unwrap() as usize;
        if chdr < 8 || csize < chdr || pos + csize > chunk.len() {
            anomalies.push(AxmlAnomaly {
                location: format!("arsc:package:{pkg_name}"),
                offset: chunk_offset + pos as u64,
                kind: "arsc_package_subchunk_bounds".into(),
                message: format!(
                    "subchunk 0x{ctype:04x} invalid bounds (header={chdr}, size={csize})"
                ),
                recovery: "stopped scanning package subchunks while keeping parsed entries".into(),
            });
            break;
        }

        let sub = &chunk[pos..pos + csize];
        match ctype {
            RES_STRING_POOL_TYPE | RES_TABLE_TYPE_SPEC_TYPE => {
                // String pools were already loaded by header offset; TYPE_SPEC holds config flags only.
            }
            RES_TABLE_TYPE_TYPE => {
                parse_type_chunk(
                    sub,
                    chdr,
                    chunk_offset + pos as u64,
                    pkg_id,
                    &pkg_name,
                    global_pool,
                    &type_pool,
                    &key_pool,
                    entries,
                    anomalies,
                );
            }
            RES_TABLE_LIBRARY_TYPE => {
                if chdr + 4 <= sub.len() {
                    let count = read_u32(sub, chdr).unwrap_or(0) as usize;
                    let mut lpos = chdr + 4;
                    for _ in 0..count {
                        if lpos + 260 > sub.len() {
                            break;
                        }
                        let lib_pkg_id = read_u32(sub, lpos).unwrap_or(0);
                        let lib_name = read_utf16_fixed(&sub[lpos + 4..lpos + 260]);
                        shared_libraries.push((lib_pkg_id, lib_name));
                        lpos += 260;
                    }
                }
            }
            RES_TABLE_OVERLAYABLE_TYPE => {
                overlayable_count += 1;
            }
            RES_TABLE_STAGED_ALIAS_TYPE => {
                if chdr + 4 <= sub.len() {
                    staged_alias_count += read_u32(sub, chdr).unwrap_or(0) as usize;
                }
            }
            other => {
                anomalies.push(AxmlAnomaly {
                    location: format!("arsc:package:{pkg_name}"),
                    offset: chunk_offset + pos as u64,
                    kind: "unknown_arsc_package_chunk".into(),
                    message: format!("unknown package subchunk 0x{other:04x} (size {csize})"),
                    recovery: "skipped unknown package subchunk safely".into(),
                });
            }
        }
        pos += csize;
    }

    packages.push(ResourcePackageSummary {
        id: pkg_id,
        name: pkg_name,
        type_names: type_pool,
        entry_count: entries.len().saturating_sub(before_entries),
        shared_libraries,
        staged_alias_count,
        overlayable_count,
    });
}

#[allow(clippy::too_many_arguments)]
fn parse_type_chunk(
    chunk: &[u8],
    header_size: usize,
    chunk_offset: u64,
    pkg_id: u32,
    pkg_name: &str,
    global_pool: &[String],
    type_pool: &[String],
    key_pool: &[String],
    entries: &mut BTreeMap<u32, ResourceEntry>,
    anomalies: &mut Vec<AxmlAnomaly>,
) {
    // ResTable_type header minimum is 20 bytes + ResTable_config (>= 28 bytes in practice, variable).
    if header_size < 20 || chunk.len() < header_size {
        anomalies.push(AxmlAnomaly {
            location: format!("arsc:type:{pkg_name}"),
            offset: chunk_offset,
            kind: "truncated_type_chunk".into(),
            message: "ResTable_type header truncated".into(),
            recovery: "skipped malformed type chunk".into(),
        });
        return;
    }

    let type_id = chunk[8];
    let type_flags = chunk[9];
    let entry_count = read_u32(chunk, 12).unwrap_or(0) as usize;
    let entries_start = read_u32(chunk, 16).unwrap_or(0) as usize;
    let config_str = parse_config_qualifier(&chunk[20..header_size]);

    let type_name = type_id
        .checked_sub(1)
        .and_then(|i| type_pool.get(i as usize))
        .cloned()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("type_{type_id:02x}"));

    if entries_start > chunk.len() {
        anomalies.push(AxmlAnomaly {
            location: format!("arsc:type:{type_name}"),
            offset: chunk_offset,
            kind: "invalid_entries_start".into(),
            message: format!(
                "entries_start ({entries_start}) exceeds type chunk length ({})",
                chunk.len()
            ),
            recovery: "skipped type chunk".into(),
        });
        return;
    }

    let is_sparse = (type_flags & TYPE_FLAG_SPARSE) != 0;
    let is_offset16 = (type_flags & TYPE_FLAG_OFFSET16) != 0;

    // Build (entry_index, relative_byte_offset_from_entries_start) pairs for all 3 encoding modes!
    let mut index_offsets: Vec<(u16, usize)> = Vec::new();
    let table_slice = &chunk[header_size..entries_start.min(chunk.len())];

    if is_sparse {
        // Android 12+ FLAG_SPARSE: array of { idx: u16, offset16: u16 } where byte offset = offset16 * 4.
        let fit = (table_slice.len() / 4).min(entry_count);
        index_offsets.reserve(fit);
        for i in 0..fit {
            let idx = read_u16(table_slice, i * 4).unwrap_or(0);
            let off16 = read_u16(table_slice, i * 4 + 2).unwrap_or(NO_ENTRY_16);
            if off16 != NO_ENTRY_16 {
                index_offsets.push((idx, (off16 as usize) * 4));
            }
        }
    } else if is_offset16 {
        // Android 13/14+ FLAG_OFFSET16: array of u16 offsets (* 4), 0xffff = NO_ENTRY.
        let fit = (table_slice.len() / 2).min(entry_count);
        index_offsets.reserve(fit);
        for i in 0..fit {
            let off16 = read_u16(table_slice, i * 2).unwrap_or(NO_ENTRY_16);
            if off16 != NO_ENTRY_16 {
                index_offsets.push((i as u16, (off16 as usize) * 4));
            }
        }
    } else {
        // Classic 32-bit offset table: array of u32 offsets, 0xffffffff = NO_ENTRY.
        let fit = (table_slice.len() / 4).min(entry_count);
        index_offsets.reserve(fit);
        for i in 0..fit {
            let off32 = read_u32(table_slice, i * 4).unwrap_or(NO_ENTRY_32);
            if off32 != NO_ENTRY_32 {
                index_offsets.push((i as u16, off32 as usize));
            }
        }
    }

    for (entry_idx, rel_off) in index_offsets {
        let abs = entries_start.saturating_add(rel_off);
        let res_id = ((pkg_id & 0xff) << 24) | ((type_id as u32) << 16) | (entry_idx as u32);
        if abs + 8 > chunk.len() {
            anomalies.push(AxmlAnomaly {
                location: format!("res:0x{res_id:08x}"),
                offset: chunk_offset + abs as u64,
                kind: "corrupted_resource_entry".into(),
                message: format!(
                    "entry offset {abs} out of bounds in type '{type_name}' (chunk len {})",
                    chunk.len()
                ),
                recovery: "isolated corrupted entry and continued decoding remaining resources"
                    .into(),
            });
            continue;
        }

        let eslice = &chunk[abs..];
        let size_or_key_lo = read_u16(eslice, 0).unwrap_or(0);
        let entry_flags = read_u16(eslice, 2).unwrap_or(0);

        // Android 15 FLAG_COMPACT packs the entire ResTable_entry + Res_value into 8 bytes!
        // Layout: u16 key_index, u16 flags (with data_type in high byte), u32 data
        let (key_idx, val_entry) = if (entry_flags & ENTRY_FLAG_COMPACT) != 0 {
            let key_idx = size_or_key_lo as u32;
            let data_type = (entry_flags >> 8) as u8;
            let data = read_u32(eslice, 4).unwrap_or(0);
            let value = decode_typed_value(0xffff_ffff, data_type, data, global_pool);
            let display = value.as_display_string();
            (
                key_idx,
                ResourceValueEntry {
                    config: config_str.clone(),
                    value: Some(value),
                    display,
                    bag_parent: None,
                    bag_items: Vec::new(),
                },
            )
        } else if (entry_flags & ENTRY_FLAG_COMPLEX) != 0 {
            let entry_size = size_or_key_lo as usize;
            let key_idx = read_u32(eslice, 4).unwrap_or(0);
            if entry_size < 16 || abs + entry_size > chunk.len() {
                anomalies.push(AxmlAnomaly {
                    location: format!("res:0x{res_id:08x}"),
                    offset: chunk_offset + abs as u64,
                    kind: "corrupted_complex_entry".into(),
                    message: format!("complex bag entry header truncated (size={entry_size})"),
                    recovery: "isolated malformed bag entry".into(),
                });
                continue;
            }
            let parent = read_u32(eslice, 8).unwrap_or(0);
            let count = read_u32(eslice, 12).unwrap_or(0) as usize;
            let mut bag_items = Vec::new();
            let mut bpos = entry_size;
            let max_items = count.min(4096);
            for _ in 0..max_items {
                if bpos + 12 > eslice.len() {
                    break;
                }
                let name_id = read_u32(eslice, bpos).unwrap_or(0);
                let val_type = eslice[bpos + 7];
                let val_data = read_u32(eslice, bpos + 8).unwrap_or(0);
                let val = decode_typed_value(0xffff_ffff, val_type, val_data, global_pool);
                let disp = val.as_display_string();
                bag_items.push(ResourceBagItem {
                    name_id,
                    value: val,
                    display: disp,
                });
                bpos += 12;
            }
            let summary = format!("bag({} items)", bag_items.len());
            (
                key_idx,
                ResourceValueEntry {
                    config: config_str.clone(),
                    value: None,
                    display: summary,
                    bag_parent: (parent != 0).then_some(parent),
                    bag_items,
                },
            )
        } else {
            let entry_size = size_or_key_lo as usize;
            let key_idx = read_u32(eslice, 4).unwrap_or(0);
            if entry_size < 8 || entry_size + 8 > eslice.len() {
                anomalies.push(AxmlAnomaly {
                    location: format!("res:0x{res_id:08x}"),
                    offset: chunk_offset + abs as u64,
                    kind: "corrupted_simple_entry".into(),
                    message: format!("simple resource entry truncated (entry_size={entry_size})"),
                    recovery: "isolated malformed resource entry".into(),
                });
                continue;
            }
            let val_type = eslice[entry_size + 3];
            let val_data = read_u32(eslice, entry_size + 4).unwrap_or(0);
            let value = decode_typed_value(0xffff_ffff, val_type, val_data, global_pool);
            let display = value.as_display_string();
            (
                key_idx,
                ResourceValueEntry {
                    config: config_str.clone(),
                    value: Some(value),
                    display,
                    bag_parent: None,
                    bag_items: Vec::new(),
                },
            )
        };

        let entry_name = key_pool
            .get(key_idx as usize)
            .cloned()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("entry_{entry_idx:04x}"));
        let full_name = format!("{type_name}/{entry_name}");

        let record = entries.entry(res_id).or_insert_with(|| ResourceEntry {
            id: res_id,
            canonical_id: format!("res:0x{res_id:08x}"),
            package_name: pkg_name.to_string(),
            type_name: type_name.clone(),
            entry_name,
            full_name,
            values: Vec::new(),
        });
        record.values.push(val_entry);
    }
}

/// Parses variable-length `ResTable_config` into standard Android resource qualifier strings
/// (e.g., `default`, `zh-rCN`, `en-xxhdpi`, `v31`).
pub(crate) fn parse_config_qualifier(cfg: &[u8]) -> String {
    if cfg.len() < 8 {
        return "default".into();
    }
    let mut parts = Vec::new();

    // language (bytes 8..10) & country (bytes 10..12)
    if cfg.len() >= 12
        && let Some(lang) = decode_iso_pair(cfg[8], cfg[9], b'a')
    {
        if let Some(country) = decode_iso_pair(cfg[10], cfg[11], b'0') {
            parts.push(format!("{lang}-r{country}"));
        } else {
            parts.push(lang);
        }
    }

    // smallestScreenWidthDp (bytes 32..34)
    if cfg.len() >= 34 {
        let sw = read_u16(cfg, 32).unwrap_or(0);
        if sw > 0 {
            parts.push(format!("sw{sw}dp"));
        }
    }

    // orientation (byte 18): 1=port, 2=land
    if cfg.len() >= 19 {
        match cfg[18] {
            1 => parts.push("port".into()),
            2 => parts.push("land".into()),
            _ => {}
        }
    }

    // uiMode night (byte 31, bits 0x30): 0x20=night, 0x10=notnight
    if cfg.len() >= 32 {
        match cfg[31] & 0x30 {
            0x20 => parts.push("night".into()),
            0x10 => parts.push("notnight".into()),
            _ => {}
        }
    }

    // density (bytes 14..16)
    if cfg.len() >= 16 {
        let density = read_u16(cfg, 14).unwrap_or(0);
        let label = match density {
            0 => None,
            120 => Some("ldpi"),
            160 => Some("mdpi"),
            213 => Some("tvdpi"),
            240 => Some("hdpi"),
            320 => Some("xhdpi"),
            480 => Some("xxhdpi"),
            640 => Some("xxxhdpi"),
            0xfffe => Some("anydpi"),
            0xffff => Some("nodpi"),
            _ => None,
        };
        if let Some(d) = label {
            parts.push(d.to_string());
        }
    }

    // sdkVersion (bytes 24..26)
    if cfg.len() >= 26 {
        let sdk = read_u16(cfg, 24).unwrap_or(0);
        if sdk > 0 {
            parts.push(format!("v{sdk}"));
        }
    }

    if parts.is_empty() {
        "default".into()
    } else {
        parts.join("-")
    }
}

fn decode_iso_pair(b0: u8, b1: u8, _base: u8) -> Option<String> {
    if b0 == 0 && b1 == 0 {
        return None;
    }
    if b0.is_ascii_alphanumeric() && b1.is_ascii_alphanumeric() {
        let mut s = String::with_capacity(2);
        s.push(b0 as char);
        s.push(b1 as char);
        Some(s)
    } else {
        None
    }
}

fn xml_escape_attr(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn xml_escape_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
    out
}

fn xml_escape_string_body(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\'' => out.push_str("\\'"),
            '"' => out.push_str("\\\""),
            _ => out.push(ch),
        }
    }
    out
}

fn decode_attr_format_flags(flags: u32) -> String {
    let mut parts = Vec::new();
    let table: &[(u32, &str)] = &[
        (1 << 0, "reference"),
        (1 << 1, "string"),
        (1 << 2, "integer"),
        (1 << 3, "boolean"),
        (1 << 4, "color"),
        (1 << 5, "float"),
        (1 << 6, "dimension"),
        (1 << 7, "fraction"),
    ];
    for &(mask, name) in table {
        if (flags & mask) != 0 {
            parts.push(name);
        }
    }
    parts.join("|")
}

fn read_utf16_fixed(bytes: &[u8]) -> String {
    let mut units = Vec::new();
    for &chunk in bytes.as_chunks::<2>().0 {
        let u = u16::from_le_bytes(chunk);
        if u == 0 {
            break;
        }
        units.push(u);
    }
    String::from_utf16_lossy(&units)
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
    fn decodes_classic_sparse_offset16_compact_and_bag_arsc() {
        let raw = fe_fixtures::sample_modern_arsc(true);
        let table = decode_arsc(&raw).expect("decode modern arsc");
        assert_eq!(table.packages.len(), 1);
        assert_eq!(table.packages[0].name, "com.fe.demo");

        // Classic dense entry with default + zh-rCN locale
        assert_eq!(
            table.resolve_preferred_string(0x7f01_0000).as_deref(),
            Some("FE 演示")
        );
        let app_name = table.get(0x7f01_0000).expect("app_name entry");
        assert_eq!(app_name.full_name, "string/app_name");
        assert_eq!(app_name.values.len(), 2);

        // Android 12 FLAG_SPARSE entry (idx 7)
        let sparse = table.get(0x7f02_0007).expect("FLAG_SPARSE entry");
        assert_eq!(sparse.full_name, "xml/network_security_config");
        assert_eq!(
            sparse.values[0].display,
            "res/xml/network_security_config.xml"
        );

        // Android 13/14 FLAG_OFFSET16 entry (idx 1)
        let off16 = table.get(0x7f03_0001).expect("FLAG_OFFSET16 entry");
        assert_eq!(off16.full_name, "bool/enable_tls_pin");
        assert_eq!(off16.values[0].display, "true");

        // Android 15 FLAG_COMPACT entry (idx 0)
        let compact = table.get(0x7f04_0000).expect("FLAG_COMPACT entry");
        assert_eq!(compact.full_name, "integer/api_timeout_ms");
        assert_eq!(compact.values[0].display, "15000");

        // Complex bag entry
        let style = table.get(0x7f05_0000).expect("complex bag entry");
        assert_eq!(style.values[0].bag_items.len(), 1);
        assert_eq!(style.values[0].bag_parent, Some(0x0103_0224));

        // Corrupted entry was isolated into anomalies without losing other entries!
        assert!(
            table
                .anomalies
                .iter()
                .any(|a| a.kind == "corrupted_resource_entry")
        );

        // Verify Apktool-style `res/values/*.xml` reconstruction + symbol resolution + complex dimension
        let xmls = table.reconstruct_values_xmls();
        assert!(xmls.contains_key("res/values/public.xml"));
        assert!(xmls.contains_key("res/values/strings.xml"));
        assert!(xmls.contains_key("res/values/bools.xml"));
        assert!(xmls.contains_key("res/values/integers.xml"));
        assert!(xmls.contains_key("res/values/styles.xml"));
        assert!(xmls["res/values/public.xml"].contains("0x7f010000"));
        assert!(xmls["res/values/strings.xml"].contains("<string name=\"app_name\">"));
        assert!(xmls["res/values/bools.xml"].contains("<bool name=\"enable_tls_pin\">true</bool>"));
        assert!(
            xmls["res/values/integers.xml"]
                .contains("<integer name=\"api_timeout_ms\">15000</integer>")
        );
        assert!(xmls["res/values/styles.xml"].contains("<style name="));
        assert_eq!(
            table.resolve_xml_ref(0x7f01_0000).as_deref(),
            Some("@string/app_name")
        );
        // 16dp: mantissa=16 (0x10 << 8 = 0x1000), radix=0, unit=1 (dp) -> 0x00001001
        assert_eq!(
            AxmlValue::Dimension(0x0000_1001).as_display_string(),
            "16dp"
        );
        // 50%: mantissa=0x40 (64) * (1/128) = 0.5 -> 50% (radix=1 => 0x10, unit=0 => 0x0)
        assert_eq!(AxmlValue::Fraction(0x0000_4010).as_display_string(), "50%");
    }
}
