//! Pure-Rust Binary Android XML (AXML / `ResXMLTree`) compiler.
//!
//! Compiles plain-text Android XML (such as edited `AndroidManifest.xml`, `res/xml/network_security_config.xml`,
//! `res/xml/file_paths.xml`, or `res/layout/*.xml`) back into binary AXML (`RES_XML_TYPE = 0x0003`)
//! directly usable inside a repacked APK — eliminating external `aapt2` / `apktool` dependencies.

use crate::arsc::ResourceTable;
use crate::axml::{AxmlAttribute, AxmlDocument, AxmlError, AxmlEvent, AxmlValue};
use crate::proto_res::decode_plain_xml;
use std::collections::{BTreeMap, HashMap};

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
const ANDROID_NS_URI: &str = "http://schemas.android.com/apk/res/android";

// Android `Res_value` type constants
const TYPE_NULL: u8 = 0x00;
const TYPE_REFERENCE: u8 = 0x01;
const TYPE_ATTRIBUTE: u8 = 0x02;
const TYPE_STRING: u8 = 0x03;
const TYPE_FLOAT: u8 = 0x04;
const TYPE_DIMENSION: u8 = 0x05;
const TYPE_FRACTION: u8 = 0x06;
const TYPE_INT_DEC: u8 = 0x10;
const TYPE_INT_HEX: u8 = 0x11;
const TYPE_INT_BOOLEAN: u8 = 0x12;
const TYPE_INT_COLOR_ARGB8: u8 = 0x1c;
const TYPE_INT_COLOR_RGB8: u8 = 0x1d;

/// Compiles plain-text Android XML into binary AXML (`0x0003`), optionally resolving
/// `@type/name` references against an existing `ResourceTable` (e.g. from the base APK's `resources.arsc`).
pub fn compile_xml_to_axml(
    xml_text: &str,
    res_table: Option<&ResourceTable>,
) -> Result<Vec<u8>, AxmlError> {
    let mut doc = decode_plain_xml(xml_text)?;
    if doc.events.is_empty() {
        return Err(AxmlError::Truncated);
    }

    // Balance any opened namespaces and infer typed values & framework resource IDs
    let mut opened_ns: Vec<(String, String)> = Vec::new();
    let mut closed_ns = 0usize;
    for ev in &mut doc.events {
        match ev {
            AxmlEvent::StartNamespace { prefix, uri } => {
                opened_ns.push((prefix.clone(), uri.clone()));
            }
            AxmlEvent::EndNamespace { .. } => {
                closed_ns += 1;
            }
            AxmlEvent::StartElement { attributes, .. } => {
                for attr in attributes.iter_mut() {
                    let is_android_ns = attr.namespace.as_deref() == Some(ANDROID_NS_URI);
                    if attr.resource_id.is_none() && is_android_ns {
                        attr.resource_id = android_framework_db::lookup_android_attr_id(&attr.name);
                    }
                    if let AxmlValue::String(raw_s) = &attr.value {
                        attr.value = classify_attr_value(&attr.name, raw_s, res_table);
                    }
                }
            }
            _ => {}
        }
    }
    if closed_ns < opened_ns.len() {
        for (prefix, uri) in opened_ns.into_iter().skip(closed_ns).rev() {
            doc.events.push(AxmlEvent::EndNamespace { prefix, uri });
        }
    }

    Ok(encode_axml_document(&doc))
}

/// Encodes an already-parsed `AxmlDocument` into a valid binary Android XML (`ResXMLTree`) buffer.
pub fn encode_axml_document(doc: &AxmlDocument) -> Vec<u8> {
    // 1. Collect all attribute names that carry a Resource ID first so their string pool indices
    //    `0..res_map.len()` align 1:1 with `RES_XML_RESOURCE_MAP_TYPE`.
    let mut id_attr_map: BTreeMap<u32, String> = BTreeMap::new();
    for ev in &doc.events {
        if let AxmlEvent::StartElement { attributes, .. } = ev {
            for attr in attributes {
                let res_id = attr.resource_id.or_else(|| {
                    (attr.namespace.as_deref() == Some(ANDROID_NS_URI))
                        .then(|| android_framework_db::lookup_android_attr_id(&attr.name))
                        .flatten()
                });
                if let Some(id) = res_id {
                    id_attr_map.entry(id).or_insert_with(|| attr.name.clone());
                }
            }
        }
    }

    let mut pool = StringPoolBuilder::new();
    let mut res_map: Vec<u32> = Vec::with_capacity(id_attr_map.len());
    let mut attr_name_by_res_id: HashMap<u32, u32> = HashMap::with_capacity(id_attr_map.len());
    for (res_id, attr_name) in &id_attr_map {
        let idx = pool.push_unique_indexed(attr_name);
        // Keep res_map length synchronized with string pool prefix
        while res_map.len() < idx as usize {
            res_map.push(0);
        }
        if res_map.len() == idx as usize {
            res_map.push(*res_id);
        }
        attr_name_by_res_id.insert(*res_id, idx);
    }

    // 2. Pre-intern all remaining strings in event order so pool is immutable while emitting chunks.
    for ev in &doc.events {
        match ev {
            AxmlEvent::StartNamespace { prefix, uri } | AxmlEvent::EndNamespace { prefix, uri } => {
                pool.intern(prefix);
                pool.intern(uri);
            }
            AxmlEvent::StartElement {
                namespace,
                name,
                attributes,
            } => {
                if let Some(ns) = namespace {
                    pool.intern(ns);
                }
                pool.intern(name);
                for attr in attributes {
                    if let Some(ns) = &attr.namespace {
                        pool.intern(ns);
                    }
                    pool.intern(&attr.name);
                    if let AxmlValue::String(s) = &attr.value {
                        pool.intern(s);
                    }
                }
            }
            AxmlEvent::EndElement { namespace, name } => {
                if let Some(ns) = namespace {
                    pool.intern(ns);
                }
                pool.intern(name);
            }
            AxmlEvent::Cdata { text } => {
                pool.intern(text);
            }
        }
    }

    // 3. Emit body chunks: StringPool + ResourceMap (if non-empty) + XML event chunks.
    let mut body = Vec::new();
    body.extend_from_slice(&pool.build_chunk());
    if !res_map.is_empty() {
        body.extend_from_slice(&build_resource_map_chunk(&res_map));
    }

    let mut line_no = 1u32;
    for ev in &doc.events {
        line_no += 1;
        match ev {
            AxmlEvent::StartNamespace { prefix, uri } => {
                let p_idx = pool.get(prefix);
                let u_idx = pool.get(uri);
                emit_namespace_chunk(
                    &mut body,
                    RES_XML_START_NAMESPACE_TYPE,
                    line_no,
                    p_idx,
                    u_idx,
                );
            }
            AxmlEvent::EndNamespace { prefix, uri } => {
                let p_idx = pool.get(prefix);
                let u_idx = pool.get(uri);
                emit_namespace_chunk(&mut body, RES_XML_END_NAMESPACE_TYPE, line_no, p_idx, u_idx);
            }
            AxmlEvent::StartElement {
                namespace,
                name,
                attributes,
            } => {
                emit_start_element_chunk(
                    &mut body,
                    line_no,
                    namespace.as_deref(),
                    name,
                    attributes,
                    &pool,
                    &attr_name_by_res_id,
                );
            }
            AxmlEvent::EndElement { namespace, name } => {
                let ns_idx = namespace
                    .as_deref()
                    .map(|s| pool.get(s))
                    .unwrap_or(NO_INDEX);
                let name_idx = pool.get(name);
                // ResXMLTree_node (16 bytes) + ResXMLTree_endElementExt (8 bytes) = 24 bytes
                write_u16(&mut body, RES_XML_END_ELEMENT_TYPE);
                write_u16(&mut body, 16);
                write_u32(&mut body, 24);
                write_u32(&mut body, line_no);
                write_u32(&mut body, NO_INDEX); // comment
                write_u32(&mut body, ns_idx);
                write_u32(&mut body, name_idx);
            }
            AxmlEvent::Cdata { text } => {
                let data_idx = pool.get(text);
                // ResXMLTree_node (16) + data_idx (4) + Res_value (8) = 28 bytes
                write_u16(&mut body, RES_XML_CDATA_TYPE);
                write_u16(&mut body, 16);
                write_u32(&mut body, 28);
                write_u32(&mut body, line_no);
                write_u32(&mut body, NO_INDEX);
                write_u32(&mut body, data_idx);
                write_u16(&mut body, 8);
                body.push(0);
                body.push(TYPE_NULL);
                write_u32(&mut body, 0);
            }
        }
    }

    // 4. Wrap in root `RES_XML_TYPE` chunk (header=8, total_size=8+body.len())
    let total_size = (8 + body.len()) as u32;
    let mut out = Vec::with_capacity(total_size as usize);
    write_u16(&mut out, RES_XML_TYPE);
    write_u16(&mut out, 8);
    write_u32(&mut out, total_size);
    out.extend_from_slice(&body);
    out
}

fn emit_namespace_chunk(out: &mut Vec<u8>, chunk_type: u16, line: u32, prefix: u32, uri: u32) {
    // ResXMLTree_node (16) + prefix (4) + uri (4) = 24 bytes
    write_u16(out, chunk_type);
    write_u16(out, 16);
    write_u32(out, 24);
    write_u32(out, line);
    write_u32(out, NO_INDEX);
    write_u32(out, prefix);
    write_u32(out, uri);
}

fn emit_start_element_chunk(
    out: &mut Vec<u8>,
    line: u32,
    namespace: Option<&str>,
    name: &str,
    attributes: &[AxmlAttribute],
    pool: &StringPoolBuilder,
    attr_name_by_res_id: &HashMap<u32, u32>,
) {
    // Android AssetManager requires framework attributes sorted ascending by resource_id.
    let mut ordered: Vec<&AxmlAttribute> = attributes.iter().collect();
    ordered.sort_by_key(|a| {
        let rid = a.resource_id.or_else(|| {
            (a.namespace.as_deref() == Some(ANDROID_NS_URI))
                .then(|| android_framework_db::lookup_android_attr_id(&a.name))
                .flatten()
        });
        (
            rid.is_none(),
            rid.unwrap_or(u32::MAX),
            a.namespace.as_deref().unwrap_or(""),
            a.name.as_str(),
        )
    });

    let attr_count = ordered.len() as u16;
    // ResXMLTree_node (16) + ResXMLTree_attrExt (20) + 20 * attr_count
    let chunk_size = 16u32 + 20 + (ordered.len() as u32) * 20;
    let ns_idx = namespace.map(|s| pool.get(s)).unwrap_or(NO_INDEX);
    let name_idx = pool.get(name);

    let mut id_index = 0u16;
    let mut class_index = 0u16;
    let mut style_index = 0u16;
    for (i, attr) in ordered.iter().enumerate() {
        if attr.namespace.is_none() {
            match attr.name.as_str() {
                "id" => id_index = (i + 1) as u16,
                "class" => class_index = (i + 1) as u16,
                "style" => style_index = (i + 1) as u16,
                _ => {}
            }
        }
    }

    write_u16(out, RES_XML_START_ELEMENT_TYPE);
    write_u16(out, 16);
    write_u32(out, chunk_size);
    write_u32(out, line);
    write_u32(out, NO_INDEX); // comment

    // ResXMLTree_attrExt (20 bytes)
    write_u32(out, ns_idx);
    write_u32(out, name_idx);
    write_u16(out, 20); // attributeStart
    write_u16(out, 20); // attributeSize
    write_u16(out, attr_count);
    write_u16(out, id_index);
    write_u16(out, class_index);
    write_u16(out, style_index);

    for attr in ordered {
        let a_ns_idx = attr
            .namespace
            .as_deref()
            .map(|s| pool.get(s))
            .unwrap_or(NO_INDEX);
        let resolved_rid = attr.resource_id.or_else(|| {
            (attr.namespace.as_deref() == Some(ANDROID_NS_URI))
                .then(|| android_framework_db::lookup_android_attr_id(&attr.name))
                .flatten()
        });
        let a_name_idx = resolved_rid
            .and_then(|rid| attr_name_by_res_id.get(&rid).copied())
            .unwrap_or_else(|| pool.get(&attr.name));

        let (raw_str_idx, val_type, val_data) = encode_typed_value(&attr.value, pool);
        write_u32(out, a_ns_idx);
        write_u32(out, a_name_idx);
        write_u32(out, raw_str_idx);
        write_u16(out, 8); // Res_value.size
        out.push(0); // Res_value.res0
        out.push(val_type);
        write_u32(out, val_data);
    }
}

fn encode_typed_value(val: &AxmlValue, pool: &StringPoolBuilder) -> (u32, u8, u32) {
    match val {
        AxmlValue::Null => (NO_INDEX, TYPE_NULL, 0),
        AxmlValue::String(s) => {
            let idx = pool.get(s);
            (idx, TYPE_STRING, idx)
        }
        AxmlValue::Reference(r) => (NO_INDEX, TYPE_REFERENCE, *r),
        AxmlValue::Attribute(a) => (NO_INDEX, TYPE_ATTRIBUTE, *a),
        AxmlValue::IntDec(n) => (NO_INDEX, TYPE_INT_DEC, *n as u32),
        AxmlValue::IntHex(n) => (NO_INDEX, TYPE_INT_HEX, *n),
        AxmlValue::Bool(b) => (NO_INDEX, TYPE_INT_BOOLEAN, if *b { 0xffff_ffff } else { 0 }),
        AxmlValue::Float(bits) => (NO_INDEX, TYPE_FLOAT, *bits),
        AxmlValue::Dimension(d) => (NO_INDEX, TYPE_DIMENSION, *d),
        AxmlValue::Fraction(f) => (NO_INDEX, TYPE_FRACTION, *f),
        AxmlValue::Color(c) => (NO_INDEX, TYPE_INT_COLOR_ARGB8, *c),
        AxmlValue::Raw { data_type, data } => (NO_INDEX, *data_type, *data),
    }
}

/// Converts a plain-text XML attribute string into a strongly typed `AxmlValue`
/// matching `aapt2` conventions (booleans, resource references, hex/decimal ints, colors).
fn classify_attr_value(attr_name: &str, raw: &str, res_table: Option<&ResourceTable>) -> AxmlValue {
    if raw == "@null" {
        return AxmlValue::Reference(0);
    }
    if raw == "?null" {
        return AxmlValue::Attribute(0);
    }
    if let Some(rest) = raw.strip_prefix('@') {
        if let Some(hex) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X"))
            && let Ok(id) = u32::from_str_radix(hex, 16)
        {
            return AxmlValue::Reference(id);
        }
        if let Some(id) = res_table
            .and_then(|t| t.resolve_ref_to_id(raw))
            .or_else(|| android_framework_db::lookup_framework_ref_id(raw))
        {
            return AxmlValue::Reference(id);
        }
        return AxmlValue::String(raw.to_string());
    }
    if let Some(rest) = raw.strip_prefix('?') {
        if let Some(hex) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X"))
            && let Ok(id) = u32::from_str_radix(hex, 16)
        {
            return AxmlValue::Attribute(id);
        }
        if let Some(id) = res_table
            .and_then(|t| t.resolve_ref_to_id(raw))
            .or_else(|| android_framework_db::lookup_framework_ref_id(rest))
        {
            return AxmlValue::Attribute(id);
        }
        return AxmlValue::String(raw.to_string());
    }

    // Keep explicitly string-typed attributes as strings even if numeric (e.g. versionName="1", port="8080")
    let force_string = matches!(
        attr_name,
        "name"
            | "package"
            | "versionName"
            | "compileSdkVersionCodename"
            | "label"
            | "process"
            | "taskAffinity"
            | "authorities"
            | "permission"
            | "readPermission"
            | "writePermission"
            | "scheme"
            | "host"
            | "port"
            | "path"
            | "pathPrefix"
            | "pathPattern"
            | "mimeType"
            | "targetActivity"
            | "parentActivityName"
            | "appComponentFactory"
            | "text"
            | "hint"
            | "tag"
    );
    if force_string {
        return AxmlValue::String(raw.to_string());
    }

    if raw == "true" {
        return AxmlValue::Bool(true);
    }
    if raw == "false" {
        return AxmlValue::Bool(false);
    }
    if let Some(hex) = raw.strip_prefix('#') {
        if hex.len() == 8
            && let Ok(c) = u32::from_str_radix(hex, 16)
        {
            return AxmlValue::Color(c);
        }
        if hex.len() == 6
            && let Ok(rgb) = u32::from_str_radix(hex, 16)
        {
            return AxmlValue::Raw {
                data_type: TYPE_INT_COLOR_RGB8,
                data: 0xff00_0000 | rgb,
            };
        }
    }
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X"))
        && let Ok(n) = u32::from_str_radix(hex, 16)
    {
        return AxmlValue::IntHex(n);
    }
    if let Ok(n) = raw.parse::<i32>() {
        return AxmlValue::IntDec(n);
    }
    AxmlValue::String(raw.to_string())
}

fn build_resource_map_chunk(ids: &[u32]) -> Vec<u8> {
    let chunk_size = (8 + ids.len() * 4) as u32;
    let mut out = Vec::with_capacity(chunk_size as usize);
    write_u16(&mut out, RES_XML_RESOURCE_MAP_TYPE);
    write_u16(&mut out, 8);
    write_u32(&mut out, chunk_size);
    for &id in ids {
        write_u32(&mut out, id);
    }
    out
}

struct StringPoolBuilder {
    strings: Vec<String>,
    lookup: HashMap<String, u32>,
}

impl StringPoolBuilder {
    fn new() -> Self {
        Self {
            strings: Vec::new(),
            lookup: HashMap::new(),
        }
    }

    /// Always appends a new entry for resource-mapped attribute names if not yet present,
    /// returning its pool index.
    fn push_unique_indexed(&mut self, s: &str) -> u32 {
        if let Some(&idx) = self.lookup.get(s) {
            return idx;
        }
        let idx = self.strings.len() as u32;
        self.strings.push(s.to_string());
        self.lookup.insert(s.to_string(), idx);
        idx
    }

    fn intern(&mut self, s: &str) -> u32 {
        self.push_unique_indexed(s)
    }

    fn get(&self, s: &str) -> u32 {
        self.lookup.get(s).copied().unwrap_or(NO_INDEX)
    }

    fn build_chunk(&self) -> Vec<u8> {
        let mut offsets = Vec::with_capacity(self.strings.len());
        let mut data = Vec::new();
        for s in &self.strings {
            offsets.push(data.len() as u32);
            let utf16_len = s.encode_utf16().count();
            let utf8_bytes = s.as_bytes();
            write_len8(&mut data, utf16_len);
            write_len8(&mut data, utf8_bytes.len());
            data.extend_from_slice(utf8_bytes);
            data.push(0); // NUL terminator
        }
        // Pad string data to 4-byte boundary
        while !data.len().is_multiple_of(4) {
            data.push(0);
        }

        let header_size = 28u16;
        let strings_start = header_size as u32 + (offsets.len() as u32) * 4;
        let chunk_size = strings_start + data.len() as u32;

        let mut out = Vec::with_capacity(chunk_size as usize);
        write_u16(&mut out, RES_STRING_POOL_TYPE);
        write_u16(&mut out, header_size);
        write_u32(&mut out, chunk_size);
        write_u32(&mut out, self.strings.len() as u32); // stringCount
        write_u32(&mut out, 0); // styleCount
        write_u32(&mut out, UTF8_FLAG); // flags
        write_u32(&mut out, strings_start);
        write_u32(&mut out, 0); // stylesStart
        for off in offsets {
            write_u32(&mut out, off);
        }
        out.extend_from_slice(&data);
        out
    }
}

fn write_len8(out: &mut Vec<u8>, len: usize) {
    if len >= 0x80 {
        out.push(((len >> 8) as u8) | 0x80);
        out.push((len & 0xff) as u8);
    } else {
        out.push(len as u8);
    }
}

fn write_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn write_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{decode_axml, extract_manifest, render_xml};

    #[test]
    fn compiles_plain_manifest_xml_to_binary_axml_and_roundtrips() {
        let plain = r#"<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.fe.compiled"
    android:versionCode="42"
    android:versionName="2.1.0">
    <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="35" />
    <uses-permission android:name="android.permission.INTERNET" />
    <application
        android:label="FE Compiled"
        android:debuggable="true"
        android:allowBackup="false"
        android:networkSecurityConfig="@0x7f070001">
        <activity
            android:name=".MainActivity"
            android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
    </application>
</manifest>"#;

        let binary = compile_xml_to_axml(plain, None).expect("compile plain XML to AXML");
        assert_eq!(&binary[0..2], &0x0003u16.to_le_bytes());

        let decoded = decode_axml(&binary).expect("decode compiled AXML");
        assert!(
            decoded.anomalies.is_empty(),
            "unexpected anomalies: {:?}",
            decoded.anomalies
        );
        let manifest = extract_manifest(&decoded);
        assert_eq!(manifest.package, "com.fe.compiled");
        assert_eq!(manifest.version_code, Some(42));
        assert_eq!(manifest.version_name.as_deref(), Some("2.1.0"));
        assert_eq!(manifest.min_sdk, Some(24));
        assert_eq!(manifest.target_sdk, Some(35));
        assert_eq!(manifest.application.debuggable, Some(true));
        assert_eq!(manifest.application.allow_backup, Some(false));
        assert_eq!(
            manifest.application.network_security_config.as_deref(),
            Some("@0x7f070001")
        );
        assert_eq!(manifest.permissions, vec!["android.permission.INTERNET"]);
        assert_eq!(manifest.components.len(), 1);
        assert_eq!(manifest.components[0].name, "com.fe.compiled.MainActivity");
        assert!(manifest.components[0].effective_exported);

        let rendered = render_xml(&decoded);
        assert!(rendered.contains("android:debuggable=\"true\""));
        assert!(rendered.contains("com.fe.compiled"));
    }
}
