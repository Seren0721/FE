use serde::Serialize;
use std::collections::HashMap;
use thiserror::Error;

const RES_STRING_POOL_TYPE: u16 = 0x0001;
const RES_XML_TYPE: u16 = 0x0003;
const RES_XML_START_NAMESPACE_TYPE: u16 = 0x0100;
const RES_XML_END_NAMESPACE_TYPE: u16 = 0x0101;
const RES_XML_START_ELEMENT_TYPE: u16 = 0x0102;
const RES_XML_END_ELEMENT_TYPE: u16 = 0x0103;
const RES_XML_CDATA_TYPE: u16 = 0x0104;
const RES_XML_RESOURCE_MAP_TYPE: u16 = 0x0180;

const UTF8_FLAG: u32 = 0x0000_0100;
const NO_INDEX: u32 = 0xffff_ffff;

const MAX_STRING_POOL_COUNT: usize = 256_000;
const MAX_STRING_POOL_BYTES: usize = 32 * 1024 * 1024;
const MAX_EVENTS: usize = 200_000;
const MAX_ATTRS_PER_ELEM: usize = 512;

#[derive(Debug, Error)]
pub enum AxmlError {
    #[error("input is empty or too short for AXML header")]
    Truncated,
    #[error("unrecognized XML encoding (expected AXML type 0x0003, got 0x{0:04x})")]
    InvalidMagic(u16),
    #[error("AXML header declares invalid bounds (header={header}, size={size}, actual={actual})")]
    InvalidHeaderBounds {
        header: usize,
        size: usize,
        actual: usize,
    },
    #[error("string pool budget exceeded: {0}")]
    BudgetExceeded(String),
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AxmlAnomaly {
    pub location: String,
    pub offset: u64,
    pub kind: String,
    pub message: String,
    pub recovery: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum AxmlValue {
    Null,
    String(String),
    Reference(u32),
    Attribute(u32),
    IntDec(i32),
    IntHex(u32),
    Bool(bool),
    Float(u32),
    Dimension(u32),
    Fraction(u32),
    Color(u32),
    Raw { data_type: u8, data: u32 },
}

impl AxmlValue {
    pub fn as_display_string(&self) -> String {
        self.as_resolved_string(&|id| android_framework_db::format_framework_ref(id))
    }

    pub fn as_resolved_string<F>(&self, resolve_ref: &F) -> String
    where
        F: Fn(u32) -> Option<String>,
    {
        match self {
            AxmlValue::Null => "@null".into(),
            AxmlValue::String(s) => s.clone(),
            AxmlValue::Reference(0) => "@null".into(),
            AxmlValue::Reference(r) => resolve_ref(*r)
                .or_else(|| android_framework_db::format_framework_ref(*r))
                .unwrap_or_else(|| format!("@0x{r:08x}")),
            AxmlValue::Attribute(0) => "?null".into(),
            AxmlValue::Attribute(a) => {
                if let Some(sym) =
                    resolve_ref(*a).or_else(|| android_framework_db::format_framework_ref(*a))
                {
                    let stripped = sym.strip_prefix('@').unwrap_or(&sym);
                    format!("?{stripped}")
                } else {
                    format!("?0x{a:08x}")
                }
            }
            AxmlValue::IntDec(n) => n.to_string(),
            AxmlValue::IntHex(n) => format!("0x{n:x}"),
            AxmlValue::Bool(b) => b.to_string(),
            AxmlValue::Float(bits) => format_compact_f64(f32::from_bits(*bits) as f64),
            AxmlValue::Dimension(d) => decode_android_dimension(*d),
            AxmlValue::Fraction(f) => decode_android_fraction(*f),
            AxmlValue::Color(c) => format!("#{c:08x}"),
            AxmlValue::Raw { data_type, data } => format!("raw(0x{data_type:02x},0x{data:08x})"),
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            AxmlValue::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            AxmlValue::Bool(b) => Some(*b),
            AxmlValue::String(s) if s == "true" => Some(true),
            AxmlValue::String(s) if s == "false" => Some(false),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            AxmlValue::IntDec(n) => Some(*n as i64),
            AxmlValue::IntHex(n) => Some(*n as i64),
            AxmlValue::String(s) => s.parse::<i64>().ok(),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct AxmlAttribute {
    pub namespace: Option<String>,
    pub name: String,
    pub resource_id: Option<u32>,
    pub value: AxmlValue,
}

#[derive(Debug, Clone, Serialize)]
pub enum AxmlEvent {
    StartNamespace {
        prefix: String,
        uri: String,
    },
    EndNamespace {
        prefix: String,
        uri: String,
    },
    StartElement {
        namespace: Option<String>,
        name: String,
        attributes: Vec<AxmlAttribute>,
    },
    EndElement {
        namespace: Option<String>,
        name: String,
    },
    Cdata {
        text: String,
    },
}

#[derive(Debug, Clone, Serialize)]
pub struct AxmlDocument {
    pub events: Vec<AxmlEvent>,
    pub anomalies: Vec<AxmlAnomaly>,
}

fn core_android_attr_name(res_id: u32) -> Option<&'static str> {
    android_framework_db::lookup_android_attr(res_id)
}

pub fn decode_axml(raw: &[u8]) -> Result<AxmlDocument, AxmlError> {
    if raw.len() < 8 {
        return Err(AxmlError::Truncated);
    }
    let root_type = read_u16(raw, 0).unwrap();
    if root_type != RES_XML_TYPE {
        return Err(AxmlError::InvalidMagic(root_type));
    }
    let root_header = read_u16(raw, 2).unwrap() as usize;
    let declared_size = read_u32(raw, 4).unwrap() as usize;
    if root_header < 8 || root_header > raw.len() {
        return Err(AxmlError::InvalidHeaderBounds {
            header: root_header,
            size: declared_size,
            actual: raw.len(),
        });
    }

    let mut anomalies = Vec::new();
    let end = if declared_size > raw.len() {
        anomalies.push(AxmlAnomaly {
            location: "axml:header".into(),
            offset: 4,
            kind: "declared_size_exceeds_buffer".into(),
            message: format!(
                "AXML header size ({declared_size}) exceeds actual buffer ({})",
                raw.len()
            ),
            recovery: "clamped parsing end offset to actual buffer length".into(),
        });
        raw.len()
    } else if declared_size < root_header {
        return Err(AxmlError::InvalidHeaderBounds {
            header: root_header,
            size: declared_size,
            actual: raw.len(),
        });
    } else {
        if declared_size < raw.len() {
            anomalies.push(AxmlAnomaly {
                location: "axml:header".into(),
                offset: declared_size as u64,
                kind: "trailing_bytes".into(),
                message: format!(
                    "{} trailing bytes after AXML root chunk",
                    raw.len() - declared_size
                ),
                recovery: "stopped cleanly at declared root chunk size".into(),
            });
        }
        declared_size
    };

    let mut pool: Vec<String> = Vec::new();
    let mut res_map: Vec<u32> = Vec::new();
    let mut events: Vec<AxmlEvent> = Vec::new();

    let mut pos = root_header;
    while pos + 8 <= end {
        let chunk_type = read_u16(raw, pos).unwrap();
        let chunk_header = read_u16(raw, pos + 2).unwrap() as usize;
        let chunk_size = read_u32(raw, pos + 4).unwrap() as usize;

        if chunk_header < 8 || chunk_size < chunk_header || pos + chunk_size > end {
            anomalies.push(AxmlAnomaly {
                location: "axml:chunk".into(),
                offset: pos as u64,
                kind: "malformed_chunk_bounds".into(),
                message: format!(
                    "chunk 0x{chunk_type:04x} has invalid header={chunk_header} size={chunk_size} at offset {pos}"
                ),
                recovery: "aborted remaining chunk scan while preserving decoded events".into(),
            });
            break;
        }

        let chunk = &raw[pos..pos + chunk_size];
        match chunk_type {
            RES_STRING_POOL_TYPE => {
                parse_string_pool_chunk(
                    chunk,
                    chunk_header,
                    pos as u64,
                    "axml:string_pool",
                    &mut pool,
                    &mut anomalies,
                )?;
                // AXML string pools may store XML-escaped entities; decode them once here so
                // render_xml does not double-escape `&quot;` into `&amp;quot;`.
                for s in &mut pool {
                    *s = unescape_xml_entities(s);
                }
            }
            RES_XML_RESOURCE_MAP_TYPE => {
                let count = (chunk_size - chunk_header) / 4;
                res_map.clear();
                res_map.reserve(count);
                for i in 0..count {
                    if let Some(id) = read_u32(chunk, chunk_header + i * 4) {
                        res_map.push(id);
                    }
                }
            }
            RES_XML_START_NAMESPACE_TYPE | RES_XML_END_NAMESPACE_TYPE => {
                if chunk_header + 8 <= chunk_size {
                    let prefix_idx = read_u32(chunk, chunk_header).unwrap_or(NO_INDEX);
                    let uri_idx = read_u32(chunk, chunk_header + 4).unwrap_or(NO_INDEX);
                    let prefix = pool_get(&pool, prefix_idx).unwrap_or_default();
                    let uri = pool_get(&pool, uri_idx).unwrap_or_default();
                    if events.len() < MAX_EVENTS {
                        events.push(if chunk_type == RES_XML_START_NAMESPACE_TYPE {
                            AxmlEvent::StartNamespace { prefix, uri }
                        } else {
                            AxmlEvent::EndNamespace { prefix, uri }
                        });
                    }
                }
            }
            RES_XML_START_ELEMENT_TYPE => {
                if events.len() >= MAX_EVENTS {
                    return Err(AxmlError::BudgetExceeded(
                        "AXML event count exceeded safety limit".into(),
                    ));
                }
                if let Some(ev) = parse_start_element(
                    chunk,
                    chunk_header,
                    pos as u64,
                    &pool,
                    &res_map,
                    &mut anomalies,
                ) {
                    events.push(ev);
                }
            }
            RES_XML_END_ELEMENT_TYPE => {
                if chunk_header + 8 <= chunk_size && events.len() < MAX_EVENTS {
                    let ns_idx = read_u32(chunk, chunk_header).unwrap_or(NO_INDEX);
                    let name_idx = read_u32(chunk, chunk_header + 4).unwrap_or(NO_INDEX);
                    let namespace = pool_get(&pool, ns_idx);
                    let name = pool_get(&pool, name_idx).unwrap_or_else(|| "<invalid>".into());
                    events.push(AxmlEvent::EndElement { namespace, name });
                }
            }
            RES_XML_CDATA_TYPE => {
                if chunk_header + 4 <= chunk_size && events.len() < MAX_EVENTS {
                    let data_idx = read_u32(chunk, chunk_header).unwrap_or(NO_INDEX);
                    let text = pool_get(&pool, data_idx).unwrap_or_default();
                    events.push(AxmlEvent::Cdata { text });
                }
            }
            other => {
                anomalies.push(AxmlAnomaly {
                    location: "axml:chunk".into(),
                    offset: pos as u64,
                    kind: "unknown_axml_chunk".into(),
                    message: format!(
                        "encountered unknown AXML chunk type 0x{other:04x} (size {chunk_size} bytes)"
                    ),
                    recovery: "skipped unknown chunk safely and continued parsing".into(),
                });
            }
        }

        pos += chunk_size;
    }

    Ok(AxmlDocument { events, anomalies })
}

pub(crate) fn parse_string_pool_chunk(
    chunk: &[u8],
    header_size: usize,
    chunk_offset: u64,
    loc_prefix: &str,
    pool: &mut Vec<String>,
    anomalies: &mut Vec<AxmlAnomaly>,
) -> Result<(), AxmlError> {
    if header_size < 28 || chunk.len() < 28 {
        anomalies.push(AxmlAnomaly {
            location: loc_prefix.into(),
            offset: chunk_offset,
            kind: "truncated_string_pool_header".into(),
            message: "string pool header smaller than 28 bytes".into(),
            recovery: "skipped string pool chunk".into(),
        });
        return Ok(());
    }
    let string_count = read_u32(chunk, 8).unwrap_or(0) as usize;
    let flags = read_u32(chunk, 16).unwrap_or(0);
    let strings_start = read_u32(chunk, 20).unwrap_or(0) as usize;
    let is_utf8 = (flags & UTF8_FLAG) != 0;

    if string_count > MAX_STRING_POOL_COUNT {
        return Err(AxmlError::BudgetExceeded(format!(
            "string pool count {string_count} exceeds {MAX_STRING_POOL_COUNT}"
        )));
    }
    let max_offsets = chunk.len().saturating_sub(header_size) / 4;
    let effective_count = string_count.min(max_offsets);
    if effective_count != string_count {
        anomalies.push(AxmlAnomaly {
            location: "axml:string_pool".into(),
            offset: chunk_offset,
            kind: "string_pool_count_clamped".into(),
            message: format!(
                "string pool declares {string_count} entries but only {effective_count} fit in chunk"
            ),
            recovery: "clamped string count to available offset table entries".into(),
        });
    }
    if strings_start > chunk.len() {
        anomalies.push(AxmlAnomaly {
            location: "axml:string_pool".into(),
            offset: chunk_offset,
            kind: "invalid_strings_start".into(),
            message: format!(
                "strings_start ({strings_start}) exceeds chunk length ({})",
                chunk.len()
            ),
            recovery: "left string pool empty".into(),
        });
        return Ok(());
    }

    pool.clear();
    pool.reserve(effective_count);
    let mut total_decoded_bytes = 0usize;

    for i in 0..effective_count {
        let off = read_u32(chunk, header_size + i * 4).unwrap_or(u32::MAX) as usize;
        let abs = strings_start.saturating_add(off);
        if abs >= chunk.len() {
            anomalies.push(AxmlAnomaly {
                location: format!("axml:string_pool[{i}]"),
                offset: chunk_offset + (header_size + i * 4) as u64,
                kind: "string_offset_out_of_bounds".into(),
                message: format!("string offset {off} out of bounds"),
                recovery: "substituted empty string".into(),
            });
            pool.push(String::new());
            continue;
        }
        let slice = &chunk[abs..];
        let decoded = if is_utf8 {
            decode_pool_utf8(slice, i, chunk_offset + abs as u64, anomalies)
        } else {
            decode_pool_utf16(slice, i, chunk_offset + abs as u64, anomalies)
        };
        total_decoded_bytes = total_decoded_bytes.saturating_add(decoded.len());
        if total_decoded_bytes > MAX_STRING_POOL_BYTES {
            return Err(AxmlError::BudgetExceeded(
                "decoded string pool exceeded 32 MiB safety budget".into(),
            ));
        }
        pool.push(decoded);
    }
    Ok(())
}

fn decode_pool_utf8(
    slice: &[u8],
    index: usize,
    offset: u64,
    anomalies: &mut Vec<AxmlAnomaly>,
) -> String {
    let Some((_, n1)) = read_len8(slice) else {
        return String::new();
    };
    let Some((byte_len, n2)) = read_len8(&slice[n1..]) else {
        return String::new();
    };
    let start = n1 + n2;
    let avail = slice.len().saturating_sub(start);
    let take = byte_len.min(avail);
    if take != byte_len {
        anomalies.push(AxmlAnomaly {
            location: format!("axml:string_pool[{index}]"),
            offset,
            kind: "truncated_utf8_string".into(),
            message: format!("declared byte length {byte_len} exceeds remaining {avail} bytes"),
            recovery: "clamped string slice to chunk end".into(),
        });
    }
    let raw = &slice[start..start + take];
    match std::str::from_utf8(raw) {
        Ok(s) => s.to_string(),
        Err(_) => {
            anomalies.push(AxmlAnomaly {
                location: format!("axml:string_pool[{index}]"),
                offset,
                kind: "invalid_utf8_string".into(),
                message: "invalid UTF-8 bytes in AXML string pool".into(),
                recovery: "recovered lossily with U+FFFD replacement".into(),
            });
            String::from_utf8_lossy(raw).into_owned()
        }
    }
}

fn decode_pool_utf16(
    slice: &[u8],
    index: usize,
    offset: u64,
    anomalies: &mut Vec<AxmlAnomaly>,
) -> String {
    let Some((unit_len, n)) = read_len16(slice) else {
        return String::new();
    };
    let avail_units = slice.len().saturating_sub(n) / 2;
    let take = unit_len.min(avail_units);
    if take != unit_len {
        anomalies.push(AxmlAnomaly {
            location: format!("axml:string_pool[{index}]"),
            offset,
            kind: "truncated_utf16_string".into(),
            message: format!(
                "declared UTF-16 length {unit_len} exceeds remaining {avail_units} units"
            ),
            recovery: "clamped string slice to chunk end".into(),
        });
    }
    let mut units = Vec::with_capacity(take);
    for i in 0..take {
        let u = u16::from_le_bytes([slice[n + i * 2], slice[n + i * 2 + 1]]);
        units.push(u);
    }
    match String::from_utf16(&units) {
        Ok(s) => s,
        Err(_) => {
            anomalies.push(AxmlAnomaly {
                location: format!("axml:string_pool[{index}]"),
                offset,
                kind: "invalid_utf16_surrogate".into(),
                message: "unpaired UTF-16 surrogate in AXML string pool".into(),
                recovery: "recovered lossily with U+FFFD replacement".into(),
            });
            String::from_utf16_lossy(&units)
        }
    }
}

fn parse_start_element(
    chunk: &[u8],
    header_size: usize,
    chunk_offset: u64,
    pool: &[String],
    res_map: &[u32],
    anomalies: &mut Vec<AxmlAnomaly>,
) -> Option<AxmlEvent> {
    if header_size + 20 > chunk.len() {
        anomalies.push(AxmlAnomaly {
            location: "axml:start_element".into(),
            offset: chunk_offset,
            kind: "truncated_start_element".into(),
            message: "START_ELEMENT chunk truncated before attribute extension".into(),
            recovery: "skipped malformed element".into(),
        });
        return None;
    }

    let ns_idx = read_u32(chunk, header_size).unwrap_or(NO_INDEX);
    let name_idx = read_u32(chunk, header_size + 4).unwrap_or(NO_INDEX);
    let attr_start = read_u16(chunk, header_size + 8).unwrap_or(20) as usize;
    let attr_size = read_u16(chunk, header_size + 10).unwrap_or(20) as usize;
    let attr_count = read_u16(chunk, header_size + 12).unwrap_or(0) as usize;

    let namespace = pool_get(pool, ns_idx);
    let name = pool_get(pool, name_idx).unwrap_or_else(|| "<invalid>".into());

    let mut attributes = Vec::new();
    if attr_size >= 20 && attr_count <= MAX_ATTRS_PER_ELEM {
        let base = header_size.saturating_add(attr_start);
        let max_fit = chunk.len().saturating_sub(base) / attr_size;
        let count = attr_count.min(max_fit);
        if count != attr_count {
            anomalies.push(AxmlAnomaly {
                location: format!("axml:element<{name}>"),
                offset: chunk_offset,
                kind: "truncated_attributes".into(),
                message: format!("declared {attr_count} attributes but only {count} fit in chunk"),
                recovery: "parsed available attributes".into(),
            });
        }
        attributes.reserve(count);
        for i in 0..count {
            let a = &chunk[base + i * attr_size..base + (i + 1) * attr_size];
            let a_ns_idx = read_u32(a, 0).unwrap_or(NO_INDEX);
            let a_name_idx = read_u32(a, 4).unwrap_or(NO_INDEX);
            let a_raw_idx = read_u32(a, 8).unwrap_or(NO_INDEX);
            let a_val_type = a[15];
            let a_val_data = read_u32(a, 16).unwrap_or(0);

            let res_id = res_map.get(a_name_idx as usize).copied();
            let raw_name = pool_get(pool, a_name_idx).unwrap_or_default();

            // Resource-ID-first resilience: if an obfuscator wiped the attribute's string-pool name
            // to "", recover the canonical name from the embedded AOSP attribute table!
            let attr_name = if raw_name.is_empty() {
                if let Some(rid) = res_id {
                    if let Some(canonical) = core_android_attr_name(rid) {
                        anomalies.push(AxmlAnomaly {
                            location: format!("axml:element<{name}>"),
                            offset: chunk_offset + (base + i * attr_size) as u64,
                            kind: "wiped_attribute_name_recovered".into(),
                            message: format!(
                                "attribute string-pool name was empty; resolved resource ID 0x{rid:08x} -> '{canonical}'"
                            ),
                            recovery: "resolved attribute name via RES_XML_RESOURCE_MAP_TYPE + AOSP attr table".into(),
                        });
                        canonical.to_string()
                    } else {
                        format!("attr_0x{rid:08x}")
                    }
                } else {
                    format!("attr_idx_{a_name_idx}")
                }
            } else {
                raw_name
            };

            let value = decode_typed_value(a_raw_idx, a_val_type, a_val_data, pool);
            attributes.push(AxmlAttribute {
                namespace: pool_get(pool, a_ns_idx),
                name: attr_name,
                resource_id: res_id,
                value,
            });
        }
    }

    Some(AxmlEvent::StartElement {
        namespace,
        name,
        attributes,
    })
}

pub(crate) fn decode_typed_value(
    raw_idx: u32,
    data_type: u8,
    data: u32,
    pool: &[String],
) -> AxmlValue {
    if data_type == 0x03
        && let Some(s) = pool_get(pool, data)
    {
        return AxmlValue::String(s);
    }
    if raw_idx != NO_INDEX
        && let Some(s) = pool_get(pool, raw_idx)
    {
        return AxmlValue::String(s);
    }
    match data_type {
        0x00 => AxmlValue::Null,
        0x01 => AxmlValue::Reference(data),
        0x02 => AxmlValue::Attribute(data),
        0x03 => AxmlValue::String(pool_get(pool, data).unwrap_or_default()),
        0x04 => AxmlValue::Float(data),
        0x05 => AxmlValue::Dimension(data),
        0x06 => AxmlValue::Fraction(data),
        0x10 => AxmlValue::IntDec(data as i32),
        0x11 => AxmlValue::IntHex(data),
        0x12 => AxmlValue::Bool(data != 0),
        0x1c..=0x1f => AxmlValue::Color(data),
        other => AxmlValue::Raw {
            data_type: other,
            data,
        },
    }
}

/// Reconstructs clean, indented human-readable XML from decoded AXML events,
/// resolving Android framework `@android:*` IDs automatically.
pub fn render_xml(doc: &AxmlDocument) -> String {
    render_xml_with_resolver(doc, android_framework_db::format_framework_ref)
}

/// Reconstructs clean, indented human-readable XML from decoded AXML events,
/// resolving both app (`0x7fxxxxxx`) and framework (`0x01xxxxxx`) resource IDs into
/// symbolic references like `@string/app_name`, `@layout/activity_main`, and `?attr/colorPrimary`.
pub fn render_xml_with_resolver<F>(doc: &AxmlDocument, resolve_ref: F) -> String
where
    F: Fn(u32) -> Option<String>,
{
    let mut out = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
    let mut uri_to_prefix: HashMap<String, String> = HashMap::new();
    let mut pending_ns: Vec<(String, String)> = Vec::new();
    let mut depth = 0usize;

    for ev in &doc.events {
        match ev {
            AxmlEvent::StartNamespace { prefix, uri } => {
                if !prefix.is_empty() && !uri.is_empty() {
                    uri_to_prefix.insert(uri.clone(), prefix.clone());
                    pending_ns.push((prefix.clone(), uri.clone()));
                }
            }
            AxmlEvent::EndNamespace { .. } => {}
            AxmlEvent::StartElement {
                namespace,
                name,
                attributes,
            } => {
                indent(&mut out, depth);
                out.push('<');
                if let Some(ns) = namespace
                    && let Some(prefix) = uri_to_prefix.get(ns)
                {
                    out.push_str(prefix);
                    out.push(':');
                }
                out.push_str(name);
                for (p, u) in pending_ns.drain(..) {
                    out.push_str(" xmlns:");
                    out.push_str(&p);
                    out.push_str("=\"");
                    escape_xml(&mut out, &u);
                    out.push('"');
                }
                for attr in attributes {
                    out.push(' ');
                    if let Some(ns) = &attr.namespace {
                        if let Some(prefix) = uri_to_prefix.get(ns) {
                            out.push_str(prefix);
                            out.push(':');
                        } else if ns == "http://schemas.android.com/apk/res/android" {
                            out.push_str("android:");
                        }
                    }
                    out.push_str(&attr.name);
                    out.push_str("=\"");
                    let rendered_val = format_attr_value(&attr.name, &attr.value, &resolve_ref);
                    escape_xml(&mut out, &rendered_val);
                    out.push('"');
                }
                out.push_str(">\n");
                depth += 1;
            }
            AxmlEvent::EndElement { namespace, name } => {
                depth = depth.saturating_sub(1);
                indent(&mut out, depth);
                out.push_str("</");
                if let Some(ns) = namespace
                    && let Some(prefix) = uri_to_prefix.get(ns)
                {
                    out.push_str(prefix);
                    out.push(':');
                }
                out.push_str(name);
                out.push_str(">\n");
            }
            AxmlEvent::Cdata { text } => {
                indent(&mut out, depth);
                escape_xml_text(&mut out, text);
                out.push('\n');
            }
        }
    }
    out
}

fn format_attr_value<F>(attr_name: &str, value: &AxmlValue, resolve_ref: &F) -> String
where
    F: Fn(u32) -> Option<String>,
{
    if let AxmlValue::IntDec(n) = value {
        match attr_name {
            "layout_width" | "layout_height" => match *n {
                -1 => return "match_parent".into(),
                -2 => return "wrap_content".into(),
                _ => {}
            },
            "orientation" => match *n {
                0 => return "horizontal".into(),
                1 => return "vertical".into(),
                _ => {}
            },
            "visibility" => match *n {
                0 => return "visible".into(),
                1 => return "invisible".into(),
                2 => return "gone".into(),
                _ => {}
            },
            "launchMode" => match *n {
                0 => return "standard".into(),
                1 => return "singleTop".into(),
                2 => return "singleTask".into(),
                3 => return "singleInstance".into(),
                4 => return "singleInstancePerTask".into(),
                _ => {}
            },
            _ => {}
        }
    }
    value.as_resolved_string(resolve_ref)
}

fn complex_to_f64(complex: u32) -> f64 {
    let mantissa = (complex as i32) >> 8;
    let radix = (complex >> 4) & 0x3;
    let mult = match radix {
        0 => 1.0_f64,
        1 => 1.0_f64 / 128.0_f64,
        2 => 1.0_f64 / 32768.0_f64,
        _ => 1.0_f64 / 8_388_608.0_f64,
    };
    (mantissa as f64) * mult
}

fn format_compact_f64(v: f64) -> String {
    if !v.is_finite() {
        return "0".into();
    }
    if (v - v.round()).abs() < 1e-4 {
        format!("{}", v.round() as i64)
    } else {
        let s = format!("{v:.4}");
        s.trim_end_matches('0').trim_end_matches('.').to_string()
    }
}

fn decode_android_dimension(complex: u32) -> String {
    let val = complex_to_f64(complex);
    let unit = match complex & 0x0f {
        0 => "px",
        1 => "dp",
        2 => "sp",
        3 => "pt",
        4 => "in",
        5 => "mm",
        _ => "px",
    };
    format!("{}{unit}", format_compact_f64(val))
}

fn decode_android_fraction(complex: u32) -> String {
    let val = complex_to_f64(complex) * 100.0;
    let unit = match complex & 0x0f {
        0 => "%",
        1 => "%p",
        _ => "%",
    };
    format!("{}{unit}", format_compact_f64(val))
}

fn indent(out: &mut String, depth: usize) {
    for _ in 0..depth {
        out.push_str("  ");
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AxmlResourceRef {
    pub element: String,
    pub owner_tag: Option<String>,
    pub owner_name: Option<String>,
    pub attr_name: String,
    pub event_index: u32,
}

/// Scans a binary AXML document for attributes referencing `target_rid` (`@0x...` or `?0x...`).
/// Performs a fast 4-byte little-endian pre-check before decoding so bulk `res/**/*.xml` scans stay cheap.
pub fn find_axml_resource_refs(raw: &[u8], target_rid: u32) -> Vec<AxmlResourceRef> {
    let needle = target_rid.to_le_bytes();
    if !raw.windows(4).any(|w| w == needle) {
        return Vec::new();
    }
    let Ok(doc) = decode_axml(raw) else {
        return Vec::new();
    };
    let mut hits = Vec::new();
    let mut stack: Vec<(String, Option<String>)> = Vec::new();
    for (idx, ev) in doc.events.into_iter().enumerate() {
        match ev {
            AxmlEvent::StartElement {
                name, attributes, ..
            } => {
                let elem_name_attr = attributes
                    .iter()
                    .find(|a| a.name == "name")
                    .and_then(|a| a.value.as_str())
                    .map(str::to_string);
                stack.push((name.clone(), elem_name_attr));
                let owner = stack.iter().rev().find(|(tag, nm)| {
                    nm.is_some()
                        && matches!(
                            tag.as_str(),
                            "activity"
                                | "activity-alias"
                                | "service"
                                | "receiver"
                                | "provider"
                                | "application"
                        )
                });
                for attr in &attributes {
                    let matched = match attr.value {
                        AxmlValue::Reference(r) | AxmlValue::Attribute(r) => r == target_rid,
                        _ => false,
                    };
                    if matched {
                        hits.push(AxmlResourceRef {
                            element: name.clone(),
                            owner_tag: owner.map(|(t, _)| t.clone()),
                            owner_name: owner.and_then(|(_, n)| n.clone()),
                            attr_name: attr.name.clone(),
                            event_index: idx as u32,
                        });
                    }
                }
            }
            AxmlEvent::EndElement { .. } => {
                stack.pop();
            }
            _ => {}
        }
    }
    hits
}

fn escape_xml(out: &mut String, s: &str) {
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
}

fn escape_xml_text(out: &mut String, s: &str) {
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            c => out.push(c),
        }
    }
}

/// Single-pass XML entity decoder for AXML string pool entries; avoids chained
/// replacement so `&amp;quot;` decodes to literal `&quot;` rather than `"`.
fn unescape_xml_entities(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        rest = &rest[amp..];
        let decoded = if let Some(after) = rest.strip_prefix("&amp;") {
            Some(('&', after))
        } else if let Some(after) = rest.strip_prefix("&lt;") {
            Some(('<', after))
        } else if let Some(after) = rest.strip_prefix("&gt;") {
            Some(('>', after))
        } else if let Some(after) = rest.strip_prefix("&quot;") {
            Some(('"', after))
        } else {
            rest.strip_prefix("&apos;").map(|after| ('\'', after))
        };
        if let Some((ch, tail)) = decoded {
            out.push(ch);
            rest = tail;
        } else {
            out.push('&');
            rest = &rest[1..];
        }
    }
    out.push_str(rest);
    out
}

fn pool_get(pool: &[String], idx: u32) -> Option<String> {
    if idx == NO_INDEX {
        return None;
    }
    pool.get(idx as usize).cloned()
}

fn read_len8(slice: &[u8]) -> Option<(usize, usize)> {
    let b0 = *slice.first()?;
    if b0 & 0x80 == 0 {
        Some((b0 as usize, 1))
    } else {
        let b1 = *slice.get(1)?;
        Some(((((b0 & 0x7f) as usize) << 8) | (b1 as usize), 2))
    }
}

fn read_len16(slice: &[u8]) -> Option<(usize, usize)> {
    let u0 = read_u16(slice, 0)?;
    if u0 & 0x8000 == 0 {
        Some((u0 as usize, 2))
    } else {
        let u1 = read_u16(slice, 2)?;
        Some(((((u0 & 0x7fff) as usize) << 16) | (u1 as usize), 4))
    }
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
