//! Pure-Rust, zero-external-crate decoders for:
//! 1. Google Play Android App Bundle (`.aab`) Protobuf XML (`aapt.pb.XmlNode`)
//! 2. Google Play `.aab` Protobuf resource table (`aapt.pb.ResourceTable` / `resources.pb`)
//! 3. Plain-text UTF-8 Android XML (used by `.aar` libraries and plain `res/` XML files)
//!
//! All three decode into the exact same `AxmlDocument` / `ResourceTable` models used across FE.

use crate::arsc::{
    ArscError, ResourceBagItem, ResourceEntry, ResourcePackageSummary, ResourceTable,
    ResourceValueEntry,
};
use crate::axml::{AxmlAttribute, AxmlDocument, AxmlError, AxmlEvent, AxmlValue, decode_axml};
use std::collections::{BTreeMap, HashMap};

/// Auto-detects and decodes any Android XML representation:
/// - Binary AXML (`0x0003` magic, standard `.apk`)
/// - Plain-text UTF-8 XML (`.aar` `AndroidManifest.xml` or raw XML)
/// - Protobuf `aapt.pb.XmlNode` (Google Play `.aab`)
pub fn decode_any_android_xml(data: &[u8]) -> Result<AxmlDocument, AxmlError> {
    if data.len() >= 2 && u16::from_le_bytes([data[0], data[1]]) == 0x0003 {
        return decode_axml(data);
    }
    let trimmed = strip_utf8_bom(data);
    if trimmed.starts_with(b"<")
        && let Ok(text) = std::str::from_utf8(trimmed)
    {
        return decode_plain_xml(text);
    }
    decode_proto_xml(data)
}

fn strip_utf8_bom(data: &[u8]) -> &[u8] {
    let mut s = data.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(data);
    while let Some(&b) = s.first() {
        if b.is_ascii_whitespace() {
            s = &s[1..];
        } else {
            break;
        }
    }
    s
}

// ============================= Protobuf Wire Reader =============================

#[derive(Debug, Clone, Copy)]
enum WireValue<'a> {
    Varint(u64),
    Fixed64,
    Bytes(&'a [u8]),
    Fixed32(u32),
}

struct PbReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> PbReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn read_varint(&mut self) -> Option<u64> {
        let mut result: u64 = 0;
        let mut shift = 0u32;
        while self.pos < self.data.len() && shift < 64 {
            let b = self.data[self.pos];
            self.pos += 1;
            result |= ((b & 0x7f) as u64) << shift;
            if (b & 0x80) == 0 {
                return Some(result);
            }
            shift += 7;
        }
        None
    }

    fn next_field(&mut self) -> Option<(u32, WireValue<'a>)> {
        if self.pos >= self.data.len() {
            return None;
        }
        let tag = self.read_varint()?;
        let field_num = (tag >> 3) as u32;
        let wire_type = (tag & 0x07) as u8;
        if field_num == 0 {
            return None;
        }
        let val = match wire_type {
            0 => WireValue::Varint(self.read_varint()?),
            1 => {
                let end = self.pos.checked_add(8)?;
                let _ = self.data.get(self.pos..end)?;
                self.pos = end;
                WireValue::Fixed64
            }
            2 => {
                let len = self.read_varint()? as usize;
                let end = self.pos.checked_add(len)?;
                let b = self.data.get(self.pos..end)?;
                self.pos = end;
                WireValue::Bytes(b)
            }
            5 => {
                let end = self.pos.checked_add(4)?;
                let b = self.data.get(self.pos..end)?;
                self.pos = end;
                WireValue::Fixed32(u32::from_le_bytes(b.try_into().ok()?))
            }
            _ => return None,
        };
        Some((field_num, val))
    }
}

// ============================= AAB Protobuf XmlNode =============================

/// Decodes an AOSP `aapt.pb.XmlNode` message (used in `.aab` `base/manifest/AndroidManifest.xml`
/// and `base/res/**/*.xml`) into a standard `AxmlDocument`.
pub fn decode_proto_xml(data: &[u8]) -> Result<AxmlDocument, AxmlError> {
    if data.is_empty() {
        return Err(AxmlError::Truncated);
    }
    let mut events = Vec::new();
    parse_xml_node(data, &mut events, 0);
    if events.is_empty() {
        return Err(AxmlError::InvalidMagic(u16::from_le_bytes([
            data[0],
            *data.get(1).unwrap_or(&0),
        ])));
    }
    Ok(AxmlDocument {
        events,
        anomalies: Vec::new(),
    })
}

fn parse_xml_node(data: &[u8], events: &mut Vec<AxmlEvent>, depth: usize) {
    if depth > 128 {
        return;
    }
    let mut r = PbReader::new(data);
    while let Some((field, val)) = r.next_field() {
        match (field, val) {
            (1, WireValue::Bytes(elem_bytes)) => parse_xml_element(elem_bytes, events, depth),
            (2, WireValue::Bytes(text_bytes)) => {
                let text = String::from_utf8_lossy(text_bytes).into_owned();
                if !text.trim().is_empty() {
                    events.push(AxmlEvent::Cdata { text });
                }
            }
            _ => {}
        }
    }
}

fn parse_xml_element(data: &[u8], events: &mut Vec<AxmlEvent>, depth: usize) {
    let mut namespaces: Vec<(String, String)> = Vec::new();
    let mut namespace_uri: Option<String> = None;
    let mut name = String::new();
    let mut attributes: Vec<AxmlAttribute> = Vec::new();
    let mut children: Vec<&[u8]> = Vec::new();

    let mut r = PbReader::new(data);
    while let Some((field, val)) = r.next_field() {
        match (field, val) {
            (1, WireValue::Bytes(ns_bytes)) => {
                let (p, u) = parse_xml_namespace(ns_bytes);
                if !p.is_empty() || !u.is_empty() {
                    namespaces.push((p, u));
                }
            }
            (2, WireValue::Bytes(b)) => {
                let s = String::from_utf8_lossy(b).into_owned();
                if !s.is_empty() {
                    namespace_uri = Some(s);
                }
            }
            (3, WireValue::Bytes(b)) => {
                name = String::from_utf8_lossy(b).into_owned();
            }
            (4, WireValue::Bytes(attr_bytes)) => {
                if let Some(a) = parse_xml_attribute(attr_bytes) {
                    attributes.push(a);
                }
            }
            (5, WireValue::Bytes(child_bytes)) => {
                children.push(child_bytes);
            }
            _ => {}
        }
    }

    if name.is_empty() {
        return;
    }
    for (prefix, uri) in &namespaces {
        events.push(AxmlEvent::StartNamespace {
            prefix: prefix.clone(),
            uri: uri.clone(),
        });
    }
    events.push(AxmlEvent::StartElement {
        namespace: namespace_uri.clone(),
        name: name.clone(),
        attributes,
    });
    for child in children {
        parse_xml_node(child, events, depth + 1);
    }
    events.push(AxmlEvent::EndElement {
        namespace: namespace_uri,
        name,
    });
    for (prefix, uri) in namespaces.into_iter().rev() {
        events.push(AxmlEvent::EndNamespace { prefix, uri });
    }
}

fn parse_xml_namespace(data: &[u8]) -> (String, String) {
    let mut prefix = String::new();
    let mut uri = String::new();
    let mut r = PbReader::new(data);
    while let Some((field, val)) = r.next_field() {
        if let WireValue::Bytes(b) = val {
            match field {
                1 => prefix = String::from_utf8_lossy(b).into_owned(),
                2 => uri = String::from_utf8_lossy(b).into_owned(),
                _ => {}
            }
        }
    }
    (prefix, uri)
}

fn parse_xml_attribute(data: &[u8]) -> Option<AxmlAttribute> {
    let mut namespace: Option<String> = None;
    let mut name = String::new();
    let mut raw_value = String::new();
    let mut resource_id: Option<u32> = None;
    let mut compiled: Option<AxmlValue> = None;

    let mut r = PbReader::new(data);
    while let Some((field, val)) = r.next_field() {
        match (field, val) {
            (1, WireValue::Bytes(b)) => {
                let s = String::from_utf8_lossy(b).into_owned();
                if !s.is_empty() {
                    namespace = Some(s);
                }
            }
            (2, WireValue::Bytes(b)) => {
                name = String::from_utf8_lossy(b).into_owned();
            }
            (3, WireValue::Bytes(b)) => {
                raw_value = String::from_utf8_lossy(b).into_owned();
            }
            (5, WireValue::Varint(id)) if id != 0 => {
                resource_id = Some(id as u32);
            }
            (6, WireValue::Bytes(item_bytes)) => {
                compiled = parse_pb_item(item_bytes);
            }
            _ => {}
        }
    }

    if name.is_empty()
        && let Some(rid) = resource_id
        && let Some(attr) = android_framework_db::lookup_android_attr(rid)
    {
        name = attr.to_string();
    }
    if name.is_empty() {
        return None;
    }

    let value = compiled.unwrap_or_else(|| {
        if raw_value == "true" {
            AxmlValue::Bool(true)
        } else if raw_value == "false" {
            AxmlValue::Bool(false)
        } else {
            AxmlValue::String(raw_value)
        }
    });

    Some(AxmlAttribute {
        namespace,
        name,
        resource_id,
        value,
    })
}

fn parse_pb_item(data: &[u8]) -> Option<AxmlValue> {
    let mut r = PbReader::new(data);
    while let Some((field, val)) = r.next_field() {
        if let WireValue::Bytes(b) = val {
            match field {
                // Reference (field 1: type, field 2: id, field 3: name)
                1 => {
                    let mut ref_type = 0u64;
                    let mut id = 0u32;
                    let mut ref_name = String::new();
                    let mut ir = PbReader::new(b);
                    while let Some((rf, rv)) = ir.next_field() {
                        match (rf, rv) {
                            (1, WireValue::Varint(t)) => ref_type = t,
                            (2, WireValue::Varint(v)) => id = v as u32,
                            (3, WireValue::Bytes(nb)) => {
                                ref_name = String::from_utf8_lossy(nb).into_owned();
                            }
                            _ => {}
                        }
                    }
                    if id != 0 {
                        return if ref_type == 1 {
                            Some(AxmlValue::Attribute(id))
                        } else {
                            Some(AxmlValue::Reference(id))
                        };
                    }
                    if !ref_name.is_empty() {
                        let prefix = if ref_type == 1 { "?" } else { "@" };
                        return Some(AxmlValue::String(format!("{prefix}{ref_name}")));
                    }
                }
                // String / RawString / StyledString / FileReference (all have string value at field 1)
                2..=5 => {
                    let mut ir = PbReader::new(b);
                    while let Some((sf, sv)) = ir.next_field() {
                        if sf == 1
                            && let WireValue::Bytes(sb) = sv
                        {
                            return Some(AxmlValue::String(
                                String::from_utf8_lossy(sb).into_owned(),
                            ));
                        }
                    }
                }
                // Id
                6 => return Some(AxmlValue::Null),
                // Primitive
                7 => return parse_pb_primitive(b),
                _ => {}
            }
        }
    }
    None
}

fn parse_pb_primitive(data: &[u8]) -> Option<AxmlValue> {
    let mut r = PbReader::new(data);
    while let Some((field, val)) = r.next_field() {
        match (field, val) {
            (1 | 2, _) => return Some(AxmlValue::Null),
            (3, WireValue::Fixed32(bits)) => return Some(AxmlValue::Float(bits)),
            (4 | 13, WireValue::Varint(v)) => return Some(AxmlValue::Dimension(v as u32)),
            (5 | 14, WireValue::Varint(v)) => return Some(AxmlValue::Fraction(v as u32)),
            (6, WireValue::Varint(v)) => return Some(AxmlValue::IntDec(v as i32)),
            (7, WireValue::Varint(v)) => return Some(AxmlValue::IntHex(v as u32)),
            (8, WireValue::Varint(v)) => return Some(AxmlValue::Bool(v != 0)),
            (9..=12, WireValue::Varint(v)) => return Some(AxmlValue::Color(v as u32)),
            _ => {}
        }
    }
    None
}

// ============================= AAB Protobuf resources.pb =============================

/// Decodes an AOSP `aapt.pb.ResourceTable` (`base/resources.pb`) into FE's standard `ResourceTable`.
pub fn decode_proto_arsc(data: &[u8]) -> Result<ResourceTable, ArscError> {
    if data.is_empty() {
        return Err(ArscError::Truncated(0));
    }
    let mut packages = Vec::new();
    let mut entries = BTreeMap::new();

    let mut r = PbReader::new(data);
    while let Some((field, val)) = r.next_field() {
        if field == 2
            && let WireValue::Bytes(pkg_bytes) = val
        {
            parse_pb_package(pkg_bytes, &mut packages, &mut entries);
        }
    }

    Ok(ResourceTable {
        packages,
        entries,
        anomalies: Vec::new(),
    })
}

fn parse_pb_package(
    data: &[u8],
    packages: &mut Vec<ResourcePackageSummary>,
    entries: &mut BTreeMap<u32, ResourceEntry>,
) {
    let mut pkg_id = 0x7fu32;
    let mut pkg_name = String::new();
    let mut type_blobs: Vec<&[u8]> = Vec::new();

    let mut r = PbReader::new(data);
    while let Some((field, val)) = r.next_field() {
        match (field, val) {
            (1, WireValue::Bytes(b)) => {
                let mut ir = PbReader::new(b);
                while let Some((f, v)) = ir.next_field() {
                    if f == 1
                        && let WireValue::Varint(id) = v
                    {
                        pkg_id = id as u32;
                    }
                }
            }
            (2, WireValue::Bytes(b)) => {
                pkg_name = String::from_utf8_lossy(b).into_owned();
            }
            (3, WireValue::Bytes(b)) => {
                type_blobs.push(b);
            }
            _ => {}
        }
    }

    let mut type_names = Vec::new();
    let mut entry_count = 0usize;

    for tb in type_blobs {
        let mut type_id = 0u32;
        let mut type_name = String::new();
        let mut entry_blobs: Vec<&[u8]> = Vec::new();

        let mut tr = PbReader::new(tb);
        while let Some((f, v)) = tr.next_field() {
            match (f, v) {
                (1, WireValue::Bytes(b)) => {
                    let mut ir = PbReader::new(b);
                    while let Some((tf, tv)) = ir.next_field() {
                        if tf == 1
                            && let WireValue::Varint(id) = tv
                        {
                            type_id = id as u32;
                        }
                    }
                }
                (2, WireValue::Bytes(b)) => {
                    type_name = String::from_utf8_lossy(b).into_owned();
                }
                (3, WireValue::Bytes(b)) => {
                    entry_blobs.push(b);
                }
                _ => {}
            }
        }
        if !type_name.is_empty() {
            type_names.push(type_name.clone());
        }

        for eb in entry_blobs {
            let mut entry_id = 0u32;
            let mut entry_name = String::new();
            let mut values = Vec::new();

            let mut er = PbReader::new(eb);
            while let Some((f, v)) = er.next_field() {
                match (f, v) {
                    (1, WireValue::Bytes(b)) => {
                        let mut ir = PbReader::new(b);
                        while let Some((ef, ev)) = ir.next_field() {
                            if ef == 1
                                && let WireValue::Varint(id) = ev
                            {
                                entry_id = id as u32;
                            }
                        }
                    }
                    (2, WireValue::Bytes(b)) => {
                        entry_name = String::from_utf8_lossy(b).into_owned();
                    }
                    (5, WireValue::Bytes(cv_bytes)) => {
                        if let Some(ve) = parse_pb_config_value(cv_bytes) {
                            values.push(ve);
                        }
                    }
                    _ => {}
                }
            }

            let res_id = (pkg_id << 24) | ((type_id & 0xff) << 16) | (entry_id & 0xffff);
            let full_name = format!("{type_name}/{entry_name}");
            entries.insert(
                res_id,
                ResourceEntry {
                    id: res_id,
                    canonical_id: format!("res:0x{res_id:08x}"),
                    package_name: pkg_name.clone(),
                    type_name: type_name.clone(),
                    entry_name,
                    full_name,
                    values,
                },
            );
            entry_count += 1;
        }
    }

    packages.push(ResourcePackageSummary {
        id: pkg_id,
        name: pkg_name,
        type_names,
        entry_count,
        shared_libraries: Vec::new(),
        staged_alias_count: 0,
        overlayable_count: 0,
    });
}

fn parse_pb_config_value(data: &[u8]) -> Option<ResourceValueEntry> {
    let mut config = "default".to_string();
    let mut value_bytes: Option<&[u8]> = None;

    let mut r = PbReader::new(data);
    while let Some((f, v)) = r.next_field() {
        match (f, v) {
            (1, WireValue::Bytes(cb)) => {
                config = parse_pb_configuration(cb);
            }
            (2, WireValue::Bytes(vb)) => {
                value_bytes = Some(vb);
            }
            _ => {}
        }
    }

    let vb = value_bytes?;
    let mut vr = PbReader::new(vb);
    while let Some((f, v)) = vr.next_field() {
        if let WireValue::Bytes(b) = v {
            if f == 4
                && let Some(item) = parse_pb_item(b)
            {
                let display = item.as_display_string();
                return Some(ResourceValueEntry {
                    config,
                    value: Some(item),
                    display,
                    bag_parent: None,
                    bag_items: Vec::new(),
                });
            } else if f == 5 {
                let (parent, bag_items) = parse_pb_compound_value(b);
                let display = if !bag_items.is_empty() {
                    format!("bag({} items)", bag_items.len())
                } else {
                    String::new()
                };
                return Some(ResourceValueEntry {
                    config,
                    value: None,
                    display,
                    bag_parent: parent,
                    bag_items,
                });
            }
        }
    }
    None
}

fn parse_pb_configuration(data: &[u8]) -> String {
    let mut parts = Vec::new();
    let mut r = PbReader::new(data);
    while let Some((f, v)) = r.next_field() {
        match (f, v) {
            (3, WireValue::Bytes(b)) => {
                let loc = String::from_utf8_lossy(b);
                if !loc.is_empty() {
                    parts.push(loc.replace('-', "-r"));
                }
            }
            (16, WireValue::Varint(d)) if d > 0 => {
                let label = match d {
                    120 => Some("ldpi"),
                    160 => Some("mdpi"),
                    240 => Some("hdpi"),
                    320 => Some("xhdpi"),
                    480 => Some("xxhdpi"),
                    640 => Some("xxxhdpi"),
                    _ => None,
                };
                if let Some(l) = label {
                    parts.push(l.to_string());
                }
            }
            (21, WireValue::Varint(sdk)) if sdk > 0 => {
                parts.push(format!("v{sdk}"));
            }
            _ => {}
        }
    }
    if parts.is_empty() {
        "default".into()
    } else {
        parts.join("-")
    }
}

fn parse_pb_compound_value(data: &[u8]) -> (Option<u32>, Vec<ResourceBagItem>) {
    let mut parent = None;
    let mut items = Vec::new();
    let mut r = PbReader::new(data);
    while let Some((f, v)) = r.next_field() {
        if let WireValue::Bytes(b) = v {
            match f {
                // Style (field 1: parent Reference, field 3: repeated Entry)
                2 => {
                    let mut sr = PbReader::new(b);
                    while let Some((sf, sv)) = sr.next_field() {
                        if let WireValue::Bytes(sb) = sv {
                            if sf == 1 {
                                let mut pr = PbReader::new(sb);
                                while let Some((pf, pv)) = pr.next_field() {
                                    if pf == 2
                                        && let WireValue::Varint(id) = pv
                                        && id != 0
                                    {
                                        parent = Some(id as u32);
                                    }
                                }
                            } else if sf == 3 {
                                let mut key_id = 0u32;
                                let mut val_item = None;
                                let mut er = PbReader::new(sb);
                                while let Some((ef, ev)) = er.next_field() {
                                    if let WireValue::Bytes(eb) = ev {
                                        if ef == 1 {
                                            let mut kr = PbReader::new(eb);
                                            while let Some((kf, kv)) = kr.next_field() {
                                                if kf == 2
                                                    && let WireValue::Varint(id) = kv
                                                {
                                                    key_id = id as u32;
                                                }
                                            }
                                        } else if ef == 2 {
                                            val_item = parse_pb_item(eb);
                                        }
                                    }
                                }
                                if let Some(val) = val_item {
                                    let display = val.as_display_string();
                                    items.push(ResourceBagItem {
                                        name_id: key_id,
                                        value: val,
                                        display,
                                    });
                                }
                            }
                        }
                    }
                }
                // Array (field 1: repeated Element { field 2: Item })
                4 => {
                    let mut ar = PbReader::new(b);
                    let mut idx = 0u32;
                    while let Some((af, av)) = ar.next_field() {
                        if af == 1
                            && let WireValue::Bytes(eb) = av
                        {
                            let mut er = PbReader::new(eb);
                            while let Some((ef, ev)) = er.next_field() {
                                if ef == 2
                                    && let WireValue::Bytes(ib) = ev
                                    && let Some(val) = parse_pb_item(ib)
                                {
                                    let display = val.as_display_string();
                                    items.push(ResourceBagItem {
                                        name_id: idx,
                                        value: val,
                                        display,
                                    });
                                    idx += 1;
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
    (parent, items)
}

// ============================= Plain-Text UTF-8 XML (.aar) =============================

/// Lightweight plain-text XML parser into `AxmlDocument` so `.aar` libraries' plain-text
/// `AndroidManifest.xml` parses into the exact same `ManifestInfo` model as binary APKs.
pub fn decode_plain_xml(text: &str) -> Result<AxmlDocument, AxmlError> {
    let bytes = text.as_bytes();
    let mut pos = 0usize;
    let mut events = Vec::new();
    let mut prefix_to_uri: HashMap<String, String> = HashMap::new();
    prefix_to_uri.insert(
        "android".into(),
        "http://schemas.android.com/apk/res/android".into(),
    );

    while pos < bytes.len() {
        let Some(lt_rel) = text[pos..].find('<') else {
            break;
        };
        let text_chunk = &text[pos..pos + lt_rel];
        if !text_chunk.trim().is_empty() {
            events.push(AxmlEvent::Cdata {
                text: xml_unescape(text_chunk.trim()),
            });
        }
        pos += lt_rel;

        // Skip XML declaration `<?...?>`, comments `<!--...-->`, and DOCTYPE `<!...>`
        if text[pos..].starts_with("<!--") {
            pos = match text[pos + 4..].find("-->") {
                Some(end) => pos + 4 + end + 3,
                None => break,
            };
            continue;
        }
        if text[pos..].starts_with("<?") {
            pos = match text[pos + 2..].find("?>") {
                Some(end) => pos + 2 + end + 2,
                None => break,
            };
            continue;
        }
        if text[pos..].starts_with("<!") {
            pos = match text[pos + 2..].find('>') {
                Some(end) => pos + 2 + end + 1,
                None => break,
            };
            continue;
        }

        // Find end of tag (respecting quotes)
        let tag_end = find_tag_close(text, pos + 1).ok_or(AxmlError::Truncated)?;
        let raw_tag = text[pos + 1..tag_end].trim();
        pos = tag_end + 1;

        if let Some(close_name) = raw_tag.strip_prefix('/') {
            let (ns, local) = split_qname(close_name.trim(), &prefix_to_uri);
            events.push(AxmlEvent::EndElement {
                namespace: ns,
                name: local,
            });
            continue;
        }

        let self_closing = raw_tag.ends_with('/');
        let tag_body = raw_tag.trim_end_matches('/').trim();
        let (tag_name_raw, attrs_slice) = split_first_word(tag_body);
        if tag_name_raw.is_empty() {
            continue;
        }

        let parsed_attrs = parse_plain_attrs(attrs_slice);
        let mut attrs = Vec::new();
        for (k, v) in parsed_attrs {
            if let Some(prefix) = k.strip_prefix("xmlns:") {
                prefix_to_uri.insert(prefix.to_string(), v.clone());
                events.push(AxmlEvent::StartNamespace {
                    prefix: prefix.to_string(),
                    uri: v,
                });
            } else if k == "xmlns" {
                continue;
            } else {
                let (ns, local) = split_qname(&k, &prefix_to_uri);
                let val = if v == "true" {
                    AxmlValue::Bool(true)
                } else if v == "false" {
                    AxmlValue::Bool(false)
                } else {
                    AxmlValue::String(v)
                };
                attrs.push(AxmlAttribute {
                    namespace: ns,
                    name: local,
                    resource_id: None,
                    value: val,
                });
            }
        }

        let (elem_ns, elem_local) = split_qname(tag_name_raw, &prefix_to_uri);
        events.push(AxmlEvent::StartElement {
            namespace: elem_ns.clone(),
            name: elem_local.clone(),
            attributes: attrs,
        });
        if self_closing {
            events.push(AxmlEvent::EndElement {
                namespace: elem_ns,
                name: elem_local,
            });
        }
    }

    if events.is_empty() {
        return Err(AxmlError::Truncated);
    }
    Ok(AxmlDocument {
        events,
        anomalies: Vec::new(),
    })
}

fn find_tag_close(text: &str, start: usize) -> Option<usize> {
    let mut quote: Option<u8> = None;
    for (i, b) in text.as_bytes()[start..].iter().enumerate() {
        match quote {
            Some(q) if *b == q => quote = None,
            Some(_) => {}
            None if *b == b'"' || *b == b'\'' => quote = Some(*b),
            None if *b == b'>' => return Some(start + i),
            _ => {}
        }
    }
    None
}

fn split_first_word(s: &str) -> (&str, &str) {
    match s.find(char::is_whitespace) {
        Some(idx) => (&s[..idx], s[idx..].trim_start()),
        None => (s, ""),
    }
}

fn split_qname(raw: &str, map: &HashMap<String, String>) -> (Option<String>, String) {
    if let Some((p, local)) = raw.split_once(':') {
        let uri = map.get(p).cloned().or_else(|| {
            if p == "android" {
                Some("http://schemas.android.com/apk/res/android".into())
            } else {
                None
            }
        });
        (uri, local.to_string())
    } else {
        (None, raw.to_string())
    }
}

fn parse_plain_attrs(s: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let key_start = i;
        while i < bytes.len() && bytes[i] != b'=' && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let key = s[key_start..i].trim();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            break;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let quote = bytes[i];
        if quote != b'"' && quote != b'\'' {
            break;
        }
        i += 1;
        let val_start = i;
        while i < bytes.len() && bytes[i] != quote {
            i += 1;
        }
        let val = xml_unescape(&s[val_start..i]);
        if i < bytes.len() {
            i += 1;
        }
        if !key.is_empty() {
            out.push((key.to_string(), val));
        }
    }
    out
}

fn xml_unescape(s: &str) -> String {
    s.replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extract_manifest;

    fn pb_varint(out: &mut Vec<u8>, mut v: u64) {
        loop {
            let mut byte = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if v == 0 {
                break;
            }
        }
    }

    fn pb_bytes_field(out: &mut Vec<u8>, field: u32, payload: &[u8]) {
        pb_varint(out, ((field as u64) << 3) | 2);
        pb_varint(out, payload.len() as u64);
        out.extend_from_slice(payload);
    }

    fn pb_varint_field(out: &mut Vec<u8>, field: u32, val: u64) {
        pb_varint(out, (field as u64) << 3);
        pb_varint(out, val);
    }

    #[test]
    fn decodes_aab_protobuf_manifest_and_aar_plain_xml() {
        // Build synthetic AAB Protobuf XmlNode for <manifest package="com.fe.aab">
        let mut attr_pkg = Vec::new();
        pb_bytes_field(&mut attr_pkg, 2, b"package");
        pb_bytes_field(&mut attr_pkg, 3, b"com.fe.aab");

        let mut attr_name = Vec::new();
        pb_bytes_field(
            &mut attr_name,
            1,
            b"http://schemas.android.com/apk/res/android",
        );
        pb_bytes_field(&mut attr_name, 2, b"name");
        pb_bytes_field(&mut attr_name, 3, b".MainActivity");
        pb_varint_field(&mut attr_name, 5, 0x0101_0003);

        let mut attr_exp = Vec::new();
        pb_bytes_field(
            &mut attr_exp,
            1,
            b"http://schemas.android.com/apk/res/android",
        );
        pb_bytes_field(&mut attr_exp, 2, b"exported");
        pb_bytes_field(&mut attr_exp, 3, b"true");
        pb_varint_field(&mut attr_exp, 5, 0x0101_0010);

        let mut act_elem = Vec::new();
        pb_bytes_field(&mut act_elem, 3, b"activity");
        pb_bytes_field(&mut act_elem, 4, &attr_name);
        pb_bytes_field(&mut act_elem, 4, &attr_exp);
        let mut act_node = Vec::new();
        pb_bytes_field(&mut act_node, 1, &act_elem);

        let mut app_elem = Vec::new();
        pb_bytes_field(&mut app_elem, 3, b"application");
        pb_bytes_field(&mut app_elem, 5, &act_node);
        let mut app_node = Vec::new();
        pb_bytes_field(&mut app_node, 1, &app_elem);

        let mut root_elem = Vec::new();
        pb_bytes_field(&mut root_elem, 3, b"manifest");
        pb_bytes_field(&mut root_elem, 4, &attr_pkg);
        pb_bytes_field(&mut root_elem, 5, &app_node);
        let mut root_node = Vec::new();
        pb_bytes_field(&mut root_node, 1, &root_elem);

        let doc = decode_any_android_xml(&root_node).expect("decode proto manifest");
        let man = extract_manifest(&doc);
        assert_eq!(man.package, "com.fe.aab");
        assert_eq!(man.components.len(), 1);
        assert_eq!(man.components[0].name, "com.fe.aab.MainActivity");
        assert!(man.components[0].effective_exported);

        // Plain-text .aar manifest
        let aar_xml = r#"<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.fe.sdk">
    <uses-permission android:name="android.permission.INTERNET" />
    <application>
        <service android:name=".SdkService" android:exported="false" />
    </application>
</manifest>"#;
        let doc2 = decode_any_android_xml(aar_xml.as_bytes()).expect("decode aar xml");
        let man2 = extract_manifest(&doc2);
        assert_eq!(man2.package, "com.fe.sdk");
        assert_eq!(man2.permissions, vec!["android.permission.INTERNET"]);
        assert_eq!(man2.components.len(), 1);
    }
}
