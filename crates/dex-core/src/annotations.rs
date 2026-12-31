//! DEX `annotations_directory_item` and `debug_info_item` binary parsers.
//!
//! Recovers:
//! - Class, field, method, and parameter Java/Kotlin annotations (`@JavascriptInterface`,
//!   Retrofit `@GET`/`@POST`/`@Query`, `@SerializedName`, `@Keep`, etc.)
//! - Original method parameter names and local variable names from `debug_info_item`
//! - High-speed parallel extraction of `@JavascriptInterface` methods and Retrofit HTTP routes
//!   for the static security auditor.

use crate::{DexFile, format_type_descriptor, next_uleb, read_u32};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};

#[derive(Debug, Clone, Serialize)]
pub struct DecodedAnnotation {
    pub type_name: String,
    pub simple_name: String,
    pub elements: Vec<(String, String)>,
}

impl DecodedAnnotation {
    /// Returns true if this annotation is internal DEX/Kotlin compiler metadata that would
    /// clutter Java source views.
    pub fn is_internal_metadata(&self) -> bool {
        self.type_name.starts_with("dalvik.annotation.")
            || self.type_name == "kotlin.Metadata"
            || self.type_name == "kotlin.jvm.internal.SourceDebugExtension"
    }

    /// Formats the annotation in clean Java syntax (`@JavascriptInterface`, `@POST("/v1/pay")`).
    pub fn format_java(&self) -> String {
        if self.elements.is_empty() {
            return format!("@{}", self.simple_name);
        }
        if self.elements.len() == 1 && self.elements[0].0 == "value" {
            return format!("@{}({})", self.simple_name, self.elements[0].1);
        }
        let pairs: Vec<String> = self
            .elements
            .iter()
            .map(|(k, v)| format!("{k} = {v}"))
            .collect();
        format!("@{}({})", self.simple_name, pairs.join(", "))
    }

    /// Formats the annotation as a standard `baksmali` `.annotation ... .end annotation` block.
    pub fn format_smali(&self, indent: &str) -> String {
        let desc = format!("L{};", self.type_name.replace('.', "/"));
        let visibility = if self.type_name.starts_with("dalvik.annotation.") {
            "system"
        } else {
            "runtime"
        };
        let mut out = format!("{indent}.annotation {visibility} {desc}\n");
        let child_indent = format!("{indent}    ");
        for (k, v) in &self.elements {
            let nested = v.replace('\n', &format!("\n{child_indent}"));
            out.push_str(&format!("{child_indent}{k} = {nested}\n"));
        }
        out.push_str(&format!("{indent}.end annotation\n"));
        out
    }

    /// Formats this annotation as a nested `.subannotation ... .end subannotation` block.
    fn format_smali_subannotation(&self) -> String {
        let desc = format!("L{};", self.type_name.replace('.', "/"));
        let mut out = format!(".subannotation {desc}");
        for (k, v) in &self.elements {
            let nested = v.replace('\n', "\n    ");
            out.push_str(&format!("\n    {k} = {nested}"));
        }
        out.push_str("\n.end subannotation");
        out
    }

    /// Extracts the concatenated JVM generic signature string from `dalvik.annotation.Signature`.
    pub fn extract_signature_string(&self) -> Option<String> {
        if self.type_name != "dalvik.annotation.Signature" {
            return None;
        }
        let (_, raw) = self.elements.iter().find(|(k, _)| k == "value")?;
        let trimmed = raw.trim();
        let inner = trimmed
            .strip_prefix('{')
            .and_then(|s| s.strip_suffix('}'))
            .unwrap_or(trimmed);
        // Unquote Rust-debug-formatted string pieces `"..."` and concatenate
        let mut result = String::new();
        let mut chars = inner.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '"' {
                while let Some(ch) = chars.next() {
                    if ch == '\\' {
                        if let Some(esc) = chars.next() {
                            match esc {
                                'n' => result.push('\n'),
                                't' => result.push('\t'),
                                'r' => result.push('\r'),
                                '\\' => result.push('\\'),
                                '"' => result.push('"'),
                                other => result.push(other),
                            }
                        }
                    } else if ch == '"' {
                        break;
                    } else {
                        result.push(ch);
                    }
                }
            }
        }
        (!result.is_empty()).then_some(result)
    }

    /// Extracts Kotlin `@kotlin.Metadata(k = N)` kind (`1`=Class, `2`=FileFacade, `3`=Synthetic/Lambda,
    /// `4`=MultiFileFacade, `5`=MultiFilePart).
    pub fn kotlin_metadata_kind(&self) -> Option<u32> {
        if self.type_name != "kotlin.Metadata" {
            return None;
        }
        self.elements
            .iter()
            .find(|(k, _)| k == "k")
            .and_then(|(_, v)| v.trim().parse::<u32>().ok())
    }
}

#[derive(Debug, Clone, Default)]
pub struct ClassAnnotations {
    pub class_annotations: Vec<DecodedAnnotation>,
    /// Keyed by canonical field ID (`field:pkg.Cls#name:type`).
    pub field_annotations: HashMap<String, Vec<DecodedAnnotation>>,
    /// Keyed by canonical method ID (`method:pkg.Cls#name(params):ret`).
    pub method_annotations: HashMap<String, Vec<DecodedAnnotation>>,
    /// Keyed by canonical method ID -> per-parameter annotation lists.
    pub param_annotations: HashMap<String, Vec<Vec<DecodedAnnotation>>>,
}

#[derive(Debug, Clone, Default)]
pub struct MethodDebugInfo {
    pub line_start: u32,
    pub param_names: Vec<Option<String>>,
    pub local_names: HashMap<u16, String>,
    pub local_types: HashMap<u16, String>,
    pub line_numbers: BTreeMap<u32, u32>,
}

#[derive(Debug, Clone)]
pub struct SecurityAnnotationHit {
    /// `"jsbridge_method"` | `"retrofit_endpoint"`
    pub kind: &'static str,
    pub class_name: String,
    pub method_id: String,
    /// For `jsbridge_method`: `"methodName(params):ret"`;
    /// For `retrofit_endpoint`: `"POST /api/v1/order"`.
    pub detail: String,
}

impl<'a> DexFile<'a> {
    /// Decodes all class, field, method, and parameter annotations for a single `class_def_idx`.
    pub fn class_annotations(&self, class_def_idx: u32) -> ClassAnnotations {
        let mut out = ClassAnnotations::default();
        if class_def_idx >= self.header.class_defs_size {
            return out;
        }
        let off = self.header.class_defs_off as usize + (class_def_idx as usize) * 32;
        let annotations_off = read_u32(self.data, off + 20).unwrap_or(0) as usize;
        if annotations_off == 0 || annotations_off + 16 > self.data.len() {
            return out;
        }

        let class_ann_off = read_u32(self.data, annotations_off).unwrap_or(0) as usize;
        let fields_size = read_u32(self.data, annotations_off + 4).unwrap_or(0) as usize;
        let methods_size = read_u32(self.data, annotations_off + 8).unwrap_or(0) as usize;
        let params_size = read_u32(self.data, annotations_off + 12).unwrap_or(0) as usize;

        if class_ann_off != 0 {
            out.class_annotations = self.read_annotation_set(class_ann_off);
        }

        let mut cursor = annotations_off + 16;

        // field_annotations: (field_idx: u32, annotations_off: u32)
        for _ in 0..fields_size.min(4096) {
            if cursor + 8 > self.data.len() {
                return out;
            }
            let field_idx = read_u32(self.data, cursor).unwrap_or(0);
            let set_off = read_u32(self.data, cursor + 4).unwrap_or(0) as usize;
            cursor += 8;
            if set_off != 0
                && let Ok((cls_desc, ty_desc, fname)) = self.get_field_ref(field_idx)
            {
                let anns = self.read_annotation_set(set_off);
                if !anns.is_empty() {
                    let cid = format!(
                        "field:{}#{fname}:{}",
                        format_type_descriptor(&cls_desc),
                        format_type_descriptor(&ty_desc)
                    );
                    out.field_annotations.insert(cid, anns);
                }
            }
        }

        // method_annotations: (method_idx: u32, annotations_off: u32)
        for _ in 0..methods_size.min(4096) {
            if cursor + 8 > self.data.len() {
                return out;
            }
            let method_idx = read_u32(self.data, cursor).unwrap_or(0);
            let set_off = read_u32(self.data, cursor + 4).unwrap_or(0) as usize;
            cursor += 8;
            if set_off != 0
                && let Ok((cls_desc, params, ret, mname)) = self.get_method_ref(method_idx)
            {
                let anns = self.read_annotation_set(set_off);
                if !anns.is_empty() {
                    let cid = format!(
                        "method:{}#{mname}({}):{ret}",
                        format_type_descriptor(&cls_desc),
                        params.join(",")
                    );
                    out.method_annotations.insert(cid, anns);
                }
            }
        }

        // parameter_annotations: (method_idx: u32, ref_list_off: u32)
        for _ in 0..params_size.min(4096) {
            if cursor + 8 > self.data.len() {
                return out;
            }
            let method_idx = read_u32(self.data, cursor).unwrap_or(0);
            let list_off = read_u32(self.data, cursor + 4).unwrap_or(0) as usize;
            cursor += 8;
            if list_off != 0
                && list_off + 4 <= self.data.len()
                && let Ok((cls_desc, params, ret, mname)) = self.get_method_ref(method_idx)
            {
                let count = read_u32(self.data, list_off).unwrap_or(0) as usize;
                let mut per_param = Vec::with_capacity(count.min(64));
                for p in 0..count.min(64) {
                    let entry_off = list_off + 4 + p * 4;
                    if entry_off + 4 > self.data.len() {
                        break;
                    }
                    let set_off = read_u32(self.data, entry_off).unwrap_or(0) as usize;
                    per_param.push(if set_off != 0 {
                        self.read_annotation_set(set_off)
                    } else {
                        Vec::new()
                    });
                }
                if per_param.iter().any(|v| !v.is_empty()) {
                    let cid = format!(
                        "method:{}#{mname}({}):{ret}",
                        format_type_descriptor(&cls_desc),
                        params.join(",")
                    );
                    out.param_annotations.insert(cid, per_param);
                }
            }
        }

        out
    }

    /// Convenience helper that resolves `class_name` to `class_def_idx` and parses annotations.
    pub fn class_annotations_by_name(&self, class_name: &str) -> ClassAnnotations {
        match self.find_class_def(class_name) {
            Ok(Some(idx)) => self.class_annotations(idx),
            _ => ClassAnnotations::default(),
        }
    }

    /// Parses `debug_info_item` referenced by `code_item + 8` to recover original parameter
    /// names and local variable names when present in the DEX.
    pub fn decode_debug_info(&self, code_off: u32) -> Option<MethodDebugInfo> {
        let base = code_off as usize;
        if base + 12 > self.data.len() {
            return None;
        }
        let debug_off = read_u32(self.data, base + 8)? as usize;
        if debug_off == 0 || debug_off >= self.data.len() {
            return None;
        }

        let mut pos = debug_off;
        let line_start = next_uleb(self.data, &mut pos).ok()?;
        let params_size = next_uleb(self.data, &mut pos).ok()? as usize;
        let mut param_names = Vec::with_capacity(params_size.min(64));

        for _ in 0..params_size.min(64) {
            let raw = next_uleb(self.data, &mut pos).ok()?;
            let name = if raw == 0 {
                None
            } else {
                self.get_string(raw - 1)
                    .ok()
                    .filter(|s| is_valid_java_ident(s))
            };
            param_names.push(name);
        }

        // Walk debug state machine opcodes to extract line numbers and DBG_START_LOCAL names & types
        let mut local_names: HashMap<u16, String> = HashMap::new();
        let mut local_types: HashMap<u16, String> = HashMap::new();
        let mut line_numbers: BTreeMap<u32, u32> = BTreeMap::new();
        let mut cur_pc: u32 = 0;
        let mut cur_line: i64 = line_start as i64;
        let mut steps = 0usize;
        while pos < self.data.len() && steps < 4096 {
            steps += 1;
            let op = self.data[pos];
            pos += 1;
            match op {
                0x00 => break, // DBG_END_SEQUENCE
                0x01 => {
                    // DBG_ADVANCE_PC
                    let Ok(delta) = next_uleb(self.data, &mut pos) else {
                        break;
                    };
                    cur_pc = cur_pc.saturating_add(delta);
                }
                0x02 => {
                    // DBG_ADVANCE_LINE (SLEB128)
                    let Ok(delta) = read_sleb128_i32(self.data, &mut pos) else {
                        break;
                    };
                    cur_line = cur_line.saturating_add(delta as i64);
                }
                0x03 | 0x04 => {
                    // DBG_START_LOCAL / DBG_START_LOCAL_EXTENDED
                    let Ok(reg_num) = next_uleb(self.data, &mut pos) else {
                        break;
                    };
                    let Ok(name_raw) = next_uleb(self.data, &mut pos) else {
                        break;
                    };
                    let Ok(type_raw) = next_uleb(self.data, &mut pos) else {
                        break;
                    };
                    if op == 0x04 && next_uleb(self.data, &mut pos).is_err() {
                        break;
                    }
                    if let Ok(reg_u16) = u16::try_from(reg_num) {
                        if name_raw > 0
                            && let Ok(name) = self.get_string(name_raw - 1)
                            && is_valid_java_ident(&name)
                        {
                            local_names.entry(reg_u16).or_insert(name);
                        }
                        if type_raw > 0
                            && let Ok(desc) = self.get_type_descriptor(type_raw - 1)
                        {
                            local_types
                                .entry(reg_u16)
                                .or_insert_with(|| format_type_descriptor(&desc));
                        }
                    }
                }
                0x05 | 0x06 | 0x09 => {
                    // DBG_END_LOCAL | DBG_RESTART_LOCAL | DBG_SET_FILE
                    if next_uleb(self.data, &mut pos).is_err() {
                        break;
                    }
                }
                0x07 | 0x08 => {} // DBG_SET_PROLOGUE_END | DBG_SET_EPILOGUE_BEGIN
                _ => {
                    // Special opcode 0x0a..=0xff: advances both PC and source line
                    let adjusted = (op - 0x0a) as i64;
                    cur_pc = cur_pc.saturating_add((adjusted / 15) as u32);
                    cur_line = cur_line.saturating_add(-4 + (adjusted % 15));
                    if cur_line > 0 {
                        line_numbers.entry(cur_pc).or_insert(cur_line as u32);
                    }
                }
            }
        }

        Some(MethodDebugInfo {
            line_start,
            param_names,
            local_names,
            local_types,
            line_numbers,
        })
    }

    /// Fast parallel-safe DEX scan that extracts `@JavascriptInterface` exposed methods,
    /// Retrofit/HTTP `@GET`/`@POST`/`@PUT`/`@DELETE`/`@PATCH`/`@HTTP` API routes,
    /// and class-level Router/DeepLink entry annotations (`@Route`, `@RouterUri`, `@DeepLink`, `ARouter`, `WMRouter`).
    pub fn scan_security_annotations(&self) -> Vec<SecurityAnnotationHit> {
        // Pre-identify target annotation type_ids so we skip 99.8% of annotations in O(1)!
        let mut js_iface_tidx: Option<u32> = None;
        let mut http_verb_by_tidx: HashMap<u32, &'static str> = HashMap::new();
        let mut router_ann_tidxs: std::collections::HashSet<u32> = std::collections::HashSet::new();
        let mut system_ann_tidxs: std::collections::HashSet<u32> = std::collections::HashSet::new();

        for tidx in 0..self.header.type_ids_size {
            let Ok(desc) = self.get_type_descriptor(tidx) else {
                continue;
            };
            match desc.as_str() {
                "Landroid/webkit/JavascriptInterface;" => js_iface_tidx = Some(tidx),
                "Lretrofit2/http/GET;" | "Lretrofit/http/GET;" => {
                    http_verb_by_tidx.insert(tidx, "GET");
                }
                "Lretrofit2/http/POST;" | "Lretrofit/http/POST;" => {
                    http_verb_by_tidx.insert(tidx, "POST");
                }
                "Lretrofit2/http/PUT;" | "Lretrofit/http/PUT;" => {
                    http_verb_by_tidx.insert(tidx, "PUT");
                }
                "Lretrofit2/http/DELETE;" | "Lretrofit/http/DELETE;" => {
                    http_verb_by_tidx.insert(tidx, "DELETE");
                }
                "Lretrofit2/http/PATCH;" | "Lretrofit/http/PATCH;" => {
                    http_verb_by_tidx.insert(tidx, "PATCH");
                }
                "Lretrofit2/http/HTTP;" => {
                    http_verb_by_tidx.insert(tidx, "HTTP");
                }
                _ => {
                    if is_router_annotation_desc(&desc) {
                        router_ann_tidxs.insert(tidx);
                    } else if is_system_non_router_annotation(&desc) {
                        system_ann_tidxs.insert(tidx);
                    }
                }
            }
        }

        let mut hits = Vec::new();
        for class_idx in 0..self.header.class_defs_size {
            let off = self.header.class_defs_off as usize + (class_idx as usize) * 32;
            let annotations_off = read_u32(self.data, off + 20).unwrap_or(0) as usize;
            if annotations_off == 0 || annotations_off + 16 > self.data.len() {
                continue;
            }
            let class_ann_set_off = read_u32(self.data, annotations_off).unwrap_or(0) as usize;
            let fields_size = read_u32(self.data, annotations_off + 4).unwrap_or(0) as usize;
            let methods_size = read_u32(self.data, annotations_off + 8).unwrap_or(0) as usize;

            // 1. Class-level Router / DeepLink annotations (both named `@Route`/`@DeepLink` AND
            //    R8-obfuscated custom annotations like `@f("/module/page")` carrying route path values!)
            if class_ann_set_off != 0 && class_ann_set_off + 4 <= self.data.len() {
                let csize = read_u32(self.data, class_ann_set_off).unwrap_or(0) as usize;
                for i in 0..csize.min(32) {
                    let item_ptr = class_ann_set_off + 4 + i * 4;
                    if item_ptr + 4 > self.data.len() {
                        break;
                    }
                    let ann_item_off = read_u32(self.data, item_ptr).unwrap_or(0) as usize;
                    if ann_item_off == 0 || ann_item_off + 2 >= self.data.len() {
                        continue;
                    }
                    let mut p = ann_item_off + 1;
                    let Ok(tidx) = next_uleb(self.data, &mut p) else {
                        continue;
                    };
                    let is_named_router = router_ann_tidxs.contains(&tidx);
                    if !is_named_router && system_ann_tidxs.contains(&tidx) {
                        continue;
                    }
                    let Some(dec) = self.read_encoded_annotation(ann_item_off + 1, 0) else {
                        continue;
                    };
                    let route_val = dec
                        .elements
                        .iter()
                        .find(|(k, _)| {
                            matches!(
                                k.as_str(),
                                "value" | "path" | "uri" | "url" | "schemes" | "hosts"
                            )
                        })
                        .map(|(_, v)| {
                            v.trim_matches('"')
                                .trim_matches('{')
                                .trim_matches('}')
                                .trim()
                                .trim_matches('"')
                                .to_string()
                        })
                        .unwrap_or_default();
                    if !is_named_router && !looks_like_route_annotation_value(&route_val) {
                        continue;
                    }
                    let class_type_idx = read_u32(self.data, off).unwrap_or(0);
                    if let Ok(cls_desc) = self.get_type_descriptor(class_type_idx) {
                        let cls = format_type_descriptor(&cls_desc);
                        let ann_short = dec.type_name.rsplit('.').next().unwrap_or(&dec.type_name);
                        let route_detail = if route_val.is_empty() {
                            format!("@{ann_short}")
                        } else {
                            format!("@{ann_short}({route_val})")
                        };
                        hits.push(SecurityAnnotationHit {
                            kind: "router_entry",
                            class_name: cls.clone(),
                            method_id: format!("class:{cls}"),
                            detail: route_detail,
                        });
                        break;
                    }
                }
            }

            if methods_size == 0 || (js_iface_tidx.is_none() && http_verb_by_tidx.is_empty()) {
                continue;
            }
            let mut cursor = annotations_off + 16 + fields_size.saturating_mul(8);

            for _ in 0..methods_size.min(4096) {
                if cursor + 8 > self.data.len() {
                    break;
                }
                let method_idx = read_u32(self.data, cursor).unwrap_or(0);
                let set_off = read_u32(self.data, cursor + 4).unwrap_or(0) as usize;
                cursor += 8;
                if set_off == 0 || set_off + 4 > self.data.len() {
                    continue;
                }
                let set_size = read_u32(self.data, set_off).unwrap_or(0) as usize;
                for i in 0..set_size.min(64) {
                    let item_ptr = set_off + 4 + i * 4;
                    if item_ptr + 4 > self.data.len() {
                        break;
                    }
                    let ann_item_off = read_u32(self.data, item_ptr).unwrap_or(0) as usize;
                    if ann_item_off == 0 || ann_item_off + 2 >= self.data.len() {
                        continue;
                    }
                    let mut p = ann_item_off + 1; // skip visibility u8
                    let Ok(tidx) = next_uleb(self.data, &mut p) else {
                        continue;
                    };
                    if js_iface_tidx == Some(tidx) {
                        if let Ok((cls_desc, params, ret, mname)) = self.get_method_ref(method_idx)
                        {
                            let cls = format_type_descriptor(&cls_desc);
                            let mid = format!("method:{cls}#{mname}({}):{ret}", params.join(","));
                            hits.push(SecurityAnnotationHit {
                                kind: "jsbridge_method",
                                class_name: cls,
                                method_id: mid,
                                detail: format!("{mname}({}): {ret}", params.join(", ")),
                            });
                        }
                    } else if let Some(&verb) = http_verb_by_tidx.get(&tidx)
                        && let Some(decoded) = self.read_encoded_annotation(ann_item_off + 1, 0)
                        && let Ok((cls_desc, params, ret, mname)) = self.get_method_ref(method_idx)
                    {
                        let path_val = decoded
                            .elements
                            .iter()
                            .find(|(k, _)| k == "value" || k == "path")
                            .map(|(_, v)| v.trim_matches('"').to_string())
                            .unwrap_or_default();
                        if !path_val.is_empty() {
                            let cls = format_type_descriptor(&cls_desc);
                            let mid = format!("method:{cls}#{mname}({}):{ret}", params.join(","));
                            hits.push(SecurityAnnotationHit {
                                kind: "retrofit_endpoint",
                                class_name: cls,
                                method_id: mid,
                                detail: format!("{verb} {path_val}"),
                            });
                        }
                    }
                }
            }
        }
        hits
    }

    fn read_annotation_set(&self, set_off: usize) -> Vec<DecodedAnnotation> {
        if set_off + 4 > self.data.len() {
            return Vec::new();
        }
        let size = read_u32(self.data, set_off).unwrap_or(0) as usize;
        let mut out = Vec::with_capacity(size.min(64));
        for i in 0..size.min(64) {
            let ptr_off = set_off + 4 + i * 4;
            if ptr_off + 4 > self.data.len() {
                break;
            }
            let item_off = read_u32(self.data, ptr_off).unwrap_or(0) as usize;
            if item_off != 0
                && item_off + 1 < self.data.len()
                && let Some(ann) = self.read_encoded_annotation(item_off + 1, 0)
            {
                out.push(ann);
            }
        }
        out
    }

    fn read_encoded_annotation(&self, start_off: usize, depth: u8) -> Option<DecodedAnnotation> {
        let mut pos = start_off;
        self.read_encoded_annotation_at(&mut pos, depth)
    }

    fn read_encoded_annotation_at(&self, pos: &mut usize, depth: u8) -> Option<DecodedAnnotation> {
        if depth > 6 || *pos >= self.data.len() {
            return None;
        }
        let type_idx = next_uleb(self.data, pos).ok()?;
        let elem_count = next_uleb(self.data, pos).ok()? as usize;
        let desc = self.get_type_descriptor(type_idx).ok()?;
        let type_name = format_type_descriptor(&desc);
        let simple_name = type_name
            .rsplit('.')
            .next()
            .unwrap_or(&type_name)
            .to_string();

        let elem_limit = elem_count.min(self.data.len());
        let mut elements = Vec::with_capacity(elem_limit);
        for _ in 0..elem_limit {
            let name_idx = next_uleb(self.data, pos).ok()?;
            let key = self.get_string(name_idx).ok()?;
            let val = self.read_encoded_value(pos, depth + 1)?;
            elements.push((key, val));
        }

        Some(DecodedAnnotation {
            type_name,
            simple_name,
            elements,
        })
    }

    fn read_encoded_value(&self, pos: &mut usize, depth: u8) -> Option<String> {
        if depth > 8 || *pos >= self.data.len() {
            return None;
        }
        let header = self.data[*pos];
        *pos += 1;
        let val_type = header & 0x1f;
        let val_arg = ((header >> 5) & 0x07) as usize;

        match val_type {
            0x00 => {
                // BYTE (1 byte signed)
                if *pos >= self.data.len() {
                    return None;
                }
                let v = self.data[*pos] as i8;
                *pos += 1;
                Some(format!("{v}t"))
            }
            0x02 | 0x04 | 0x06 => {
                // SHORT / INT / LONG (signed LE)
                let n = (val_arg + 1).min(8);
                let v = read_signed_le(self.data, pos, n)?;
                match val_type {
                    0x02 => Some(format!("{v}s")),
                    0x06 => Some(format!("{v}L")),
                    _ => Some(v.to_string()),
                }
            }
            0x03 => {
                // CHAR (unsigned LE)
                let n = (val_arg + 1).min(2);
                let v = read_unsigned_le(self.data, pos, n)? as u32;
                Some(format_java_char_lit(v))
            }
            0x10 => {
                // FLOAT (right zero-extended into 4 bytes)
                let n = (val_arg + 1).min(4);
                if *pos + n > self.data.len() {
                    return None;
                }
                let mut buf = [0u8; 4];
                buf[4 - n..4].copy_from_slice(&self.data[*pos..*pos + n]);
                *pos += n;
                Some(format_smali_float(f32::from_le_bytes(buf)))
            }
            0x11 => {
                // DOUBLE (right zero-extended into 8 bytes)
                let n = (val_arg + 1).min(8);
                if *pos + n > self.data.len() {
                    return None;
                }
                let mut buf = [0u8; 8];
                buf[8 - n..8].copy_from_slice(&self.data[*pos..*pos + n]);
                *pos += n;
                Some(format_smali_double(f64::from_le_bytes(buf)))
            }
            0x15 | 0x16 => {
                // METHOD_TYPE / METHOD_HANDLE
                let n = (val_arg + 1).min(4);
                let idx = read_unsigned_le(self.data, pos, n)?;
                Some(format!("ref#{idx}"))
            }
            0x17 => {
                // STRING
                let n = (val_arg + 1).min(4);
                let idx = read_unsigned_le(self.data, pos, n)? as u32;
                let s = self.get_string(idx).ok()?;
                Some(format_java_string_lit(&s))
            }
            0x18 => {
                // TYPE: keep the full type descriptor so smali reassembly stays lossless
                let n = (val_arg + 1).min(4);
                let idx = read_unsigned_le(self.data, pos, n)? as u32;
                let d = self.get_type_descriptor(idx).ok()?;
                Some(d)
            }
            0x19 | 0x1b => {
                // FIELD / ENUM: keep full class + field type descriptors
                let n = (val_arg + 1).min(4);
                let idx = read_unsigned_le(self.data, pos, n)? as u32;
                let (cls_desc, type_desc, fname) = self.get_field_ref(idx).ok()?;
                Some(format!("{cls_desc}->{fname}:{type_desc}"))
            }
            0x1a => {
                // METHOD: keep full class + prototype descriptors
                let n = (val_arg + 1).min(4);
                let idx = read_unsigned_le(self.data, pos, n)? as u32;
                let (cls_desc, params, ret, mname) = self.get_method_ref(idx).ok()?;
                Some(format!("{cls_desc}->{mname}({}){ret}", params.concat()))
            }
            0x1c => {
                // ARRAY: always preserve array braces, even for 0/1 elements
                let size = next_uleb(self.data, pos).ok()? as usize;
                let item_limit = size.min(self.data.len());
                let mut items = Vec::with_capacity(item_limit);
                for _ in 0..item_limit {
                    items.push(self.read_encoded_value(pos, depth + 1)?);
                }
                Some(format!("{{{}}}", items.join(", ")))
            }
            0x1d => {
                // Nested ANNOTATION
                let nested = self.read_encoded_annotation_at(pos, depth + 1)?;
                Some(nested.format_smali_subannotation())
            }
            0x1e => Some("null".into()),
            0x1f => Some(if val_arg != 0 { "true" } else { "false" }.into()),
            _ => None,
        }
    }

    /// Decodes a `class_def_item.static_values_off` (`encoded_array_item`) into Java/Smali literal
    /// representations aligned 1-to-1 with the first `size` static fields in `class_data_item`.
    pub(crate) fn read_static_values(&self, static_values_off: u32) -> Vec<Option<String>> {
        if static_values_off == 0 {
            return Vec::new();
        }
        let mut pos = static_values_off as usize;
        if pos >= self.data.len() {
            return Vec::new();
        }
        let Ok(size) = next_uleb(self.data, &mut pos) else {
            return Vec::new();
        };
        let count = (size as usize).min(4096);
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            match self.read_static_encoded_value(&mut pos, 0) {
                Some(v) => out.push(Some(v)),
                None => break,
            }
        }
        out
    }

    /// Fast scanner over `static_values_off` checking whether any static field initializer references
    /// a string, type, or field index in the target candidate sets (used by `search -s code`).
    pub(crate) fn static_values_match_refs(
        &self,
        static_values_off: u32,
        hit_strings: &std::collections::HashSet<u32>,
        hit_types: &std::collections::HashSet<u32>,
        hit_fields: &std::collections::HashSet<u32>,
    ) -> bool {
        if static_values_off == 0
            || (hit_strings.is_empty() && hit_types.is_empty() && hit_fields.is_empty())
        {
            return false;
        }
        let mut pos = static_values_off as usize;
        if pos >= self.data.len() {
            return false;
        }
        let Ok(size) = next_uleb(self.data, &mut pos) else {
            return false;
        };
        for _ in 0..(size as usize).min(4096) {
            match self.scan_encoded_value_refs(&mut pos, 0, hit_strings, hit_types, hit_fields) {
                Some(true) => return true,
                Some(false) => {}
                None => break,
            }
        }
        false
    }

    fn scan_encoded_value_refs(
        &self,
        pos: &mut usize,
        depth: u8,
        hit_strings: &std::collections::HashSet<u32>,
        hit_types: &std::collections::HashSet<u32>,
        hit_fields: &std::collections::HashSet<u32>,
    ) -> Option<bool> {
        if depth > 8 || *pos >= self.data.len() {
            return None;
        }
        let header = self.data[*pos];
        *pos += 1;
        let val_type = header & 0x1f;
        let val_arg = ((header >> 5) & 0x07) as usize;
        match val_type {
            0x00 => {
                if *pos >= self.data.len() {
                    return None;
                }
                *pos += 1;
                Some(false)
            }
            0x02 | 0x03 | 0x04 | 0x06 | 0x10 | 0x11 | 0x15 | 0x16 | 0x1a => {
                let n = (val_arg + 1).min(8);
                if *pos + n > self.data.len() {
                    return None;
                }
                *pos += n;
                Some(false)
            }
            0x17 => {
                let n = (val_arg + 1).min(4);
                let idx = read_unsigned_le(self.data, pos, n)? as u32;
                Some(hit_strings.contains(&idx))
            }
            0x18 => {
                let n = (val_arg + 1).min(4);
                let idx = read_unsigned_le(self.data, pos, n)? as u32;
                Some(hit_types.contains(&idx))
            }
            0x19 | 0x1b => {
                let n = (val_arg + 1).min(4);
                let idx = read_unsigned_le(self.data, pos, n)? as u32;
                Some(hit_fields.contains(&idx))
            }
            0x1c => {
                let size = next_uleb(self.data, pos).ok()? as usize;
                let mut hit = false;
                for _ in 0..size.min(256) {
                    if self.scan_encoded_value_refs(
                        pos,
                        depth + 1,
                        hit_strings,
                        hit_types,
                        hit_fields,
                    )? {
                        hit = true;
                    }
                }
                Some(hit)
            }
            0x1d => {
                let type_idx = next_uleb(self.data, pos).ok()?;
                let elem_count = next_uleb(self.data, pos).ok()? as usize;
                let mut hit = hit_types.contains(&type_idx);
                for _ in 0..elem_count.min(64) {
                    let _name_idx = next_uleb(self.data, pos).ok()?;
                    if self.scan_encoded_value_refs(
                        pos,
                        depth + 1,
                        hit_strings,
                        hit_types,
                        hit_fields,
                    )? {
                        hit = true;
                    }
                }
                Some(hit)
            }
            0x1e | 0x1f => Some(false),
            _ => None,
        }
    }

    /// Reads an `encoded_value` for static field initializers: preserves `{elem}` for 1-element
    /// arrays and formats NaN/Infinity floats & doubles as valid Java constants.
    fn read_static_encoded_value(&self, pos: &mut usize, depth: u8) -> Option<String> {
        if depth > 8 || *pos >= self.data.len() {
            return None;
        }
        let header = self.data[*pos];
        *pos += 1;
        let val_type = header & 0x1f;
        let val_arg = ((header >> 5) & 0x07) as usize;

        match val_type {
            0x00 => {
                if *pos >= self.data.len() {
                    return None;
                }
                let v = self.data[*pos] as i8;
                *pos += 1;
                Some(v.to_string())
            }
            0x02 | 0x04 | 0x06 => {
                let n = (val_arg + 1).min(8);
                let v = read_signed_le(self.data, pos, n)?;
                if val_type == 0x06 {
                    Some(format!("{v}L"))
                } else {
                    Some(v.to_string())
                }
            }
            0x03 => {
                let n = (val_arg + 1).min(2);
                let v = read_unsigned_le(self.data, pos, n)? as u32;
                Some(format_java_char_lit(v))
            }
            0x10 => {
                let n = (val_arg + 1).min(4);
                if *pos + n > self.data.len() {
                    return None;
                }
                let mut buf = [0u8; 4];
                buf[4 - n..4].copy_from_slice(&self.data[*pos..*pos + n]);
                *pos += n;
                let f = f32::from_le_bytes(buf);
                if f.is_nan() {
                    Some("Float.NaN".into())
                } else if f.is_infinite() {
                    Some(if f.is_sign_negative() {
                        "Float.NEGATIVE_INFINITY".into()
                    } else {
                        "Float.POSITIVE_INFINITY".into()
                    })
                } else {
                    Some(format!("{f}f"))
                }
            }
            0x11 => {
                let n = (val_arg + 1).min(8);
                if *pos + n > self.data.len() {
                    return None;
                }
                let mut buf = [0u8; 8];
                buf[8 - n..8].copy_from_slice(&self.data[*pos..*pos + n]);
                *pos += n;
                let d = f64::from_le_bytes(buf);
                if d.is_nan() {
                    Some("Double.NaN".into())
                } else if d.is_infinite() {
                    Some(if d.is_sign_negative() {
                        "Double.NEGATIVE_INFINITY".into()
                    } else {
                        "Double.POSITIVE_INFINITY".into()
                    })
                } else {
                    Some(format!("{d}d"))
                }
            }
            0x15 | 0x16 => {
                let n = (val_arg + 1).min(4);
                let idx = read_unsigned_le(self.data, pos, n)?;
                Some(format!("ref#{idx}"))
            }
            0x17 => {
                let n = (val_arg + 1).min(4);
                let idx = read_unsigned_le(self.data, pos, n)? as u32;
                let s = self.get_string(idx).ok()?;
                Some(format_java_string_lit(&s))
            }
            0x18 => {
                let n = (val_arg + 1).min(4);
                let idx = read_unsigned_le(self.data, pos, n)? as u32;
                let d = self.get_type_descriptor(idx).ok()?;
                let full = format_type_descriptor(&d);
                let short = full.rsplit('.').next().unwrap_or(&full);
                Some(format!("{short}.class"))
            }
            0x19 | 0x1b => {
                let n = (val_arg + 1).min(4);
                let idx = read_unsigned_le(self.data, pos, n)? as u32;
                let (cls_desc, _, fname) = self.get_field_ref(idx).ok()?;
                let full = format_type_descriptor(&cls_desc);
                let short = full.rsplit('.').next().unwrap_or(&full);
                Some(format!("{short}.{fname}"))
            }
            0x1a => {
                let n = (val_arg + 1).min(4);
                let idx = read_unsigned_le(self.data, pos, n)? as u32;
                let (cls_desc, _, _, mname) = self.get_method_ref(idx).ok()?;
                let full = format_type_descriptor(&cls_desc);
                let short = full.rsplit('.').next().unwrap_or(&full);
                Some(format!("{short}::{mname}"))
            }
            0x1c => {
                let size = next_uleb(self.data, pos).ok()? as usize;
                let mut items = Vec::with_capacity(size.min(64));
                for _ in 0..size.min(64) {
                    items.push(self.read_static_encoded_value(pos, depth + 1)?);
                }
                if size > 64 {
                    items.push(format!("/* ... {} total */", size));
                }
                Some(format!("{{{}}}", items.join(", ")))
            }
            0x1d => {
                let nested = self.read_encoded_annotation_at(pos, depth + 1)?;
                Some(nested.format_java())
            }
            0x1e => Some("null".into()),
            0x1f => Some(if val_arg != 0 { "true" } else { "false" }.into()),
            _ => None,
        }
    }
}

fn format_java_char_lit(code: u32) -> String {
    match code {
        0 => "'\\0'".into(),
        0x08 => "'\\b'".into(),
        0x09 => "'\\t'".into(),
        0x0a => "'\\n'".into(),
        0x0c => "'\\f'".into(),
        0x0d => "'\\r'".into(),
        0x27 => "'\\''".into(),
        0x5c => "'\\\\'".into(),
        0x20..=0x7e => format!("'{}'", code as u8 as char),
        _ => format!("'\\u{code:04x}'"),
    }
}

fn format_smali_float(f: f32) -> String {
    if f.is_nan() {
        "NaNf".into()
    } else if f.is_infinite() {
        if f.is_sign_negative() {
            "-Infinityf".into()
        } else {
            "Infinityf".into()
        }
    } else {
        let mut s = format!("{f}");
        if !s.contains('.') && !s.contains('e') && !s.contains('E') {
            s.push_str(".0");
        }
        s.push('f');
        s
    }
}

fn format_smali_double(d: f64) -> String {
    if d.is_nan() {
        "NaNd".into()
    } else if d.is_infinite() {
        if d.is_sign_negative() {
            "-Infinityd".into()
        } else {
            "Infinityd".into()
        }
    } else {
        let mut s = format!("{d}");
        if !s.contains('.') && !s.contains('e') && !s.contains('E') {
            s.push_str(".0");
        }
        s.push('d');
        s
    }
}

fn format_java_string_lit(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            c if (c as u32) < 0x20 || c == '\x7f' => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn read_unsigned_le(data: &[u8], pos: &mut usize, n: usize) -> Option<u64> {
    if *pos + n > data.len() {
        return None;
    }
    let mut val = 0u64;
    for i in 0..n {
        val |= (data[*pos + i] as u64) << (i * 8);
    }
    *pos += n;
    Some(val)
}

fn read_signed_le(data: &[u8], pos: &mut usize, n: usize) -> Option<i64> {
    if n == 0 || *pos + n > data.len() {
        return None;
    }
    let mut val = 0u64;
    for i in 0..n {
        val |= (data[*pos + i] as u64) << (i * 8);
    }
    *pos += n;
    let shift = 64 - (n * 8);
    Some(((val << shift) as i64) >> shift)
}

fn read_sleb128_i32(data: &[u8], pos: &mut usize) -> Result<i32, ()> {
    let mut result = 0i32;
    let mut shift = 0u32;
    for _ in 0..5 {
        if *pos >= data.len() {
            return Err(());
        }
        let b = data[*pos];
        *pos += 1;
        result |= ((b & 0x7f) as i32) << shift;
        shift += 7;
        if (b & 0x80) == 0 {
            if shift < 32 && (b & 0x40) != 0 {
                result |= !0i32 << shift;
            }
            return Ok(result);
        }
    }
    Err(())
}

fn is_valid_java_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_' || first == '$') {
        return false;
    }
    if s.len() > 64 || matches!(s, "this" | "super" | "class" | "null" | "true" | "false") {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
}

/// Identifies common Android router / deeplink class-level annotations
/// (`@Route`, `@Routes`, `@Router`, `@RouterUri`, `@DeepLink`, `ARouter`, `WMRouter`).
fn is_system_non_router_annotation(desc: &str) -> bool {
    desc.starts_with("Ldalvik/annotation/")
        || desc.starts_with("Lkotlin/")
        || desc.starts_with("Ljava/")
        || desc.starts_with("Ljavax/")
        || desc.starts_with("Landroid/")
        || desc.starts_with("Landroidx/")
        || desc.starts_with("Lorg/jetbrains/")
        || desc.starts_with("Lcom/google/")
        || desc.starts_with("Lretrofit")
        || desc.starts_with("Ldagger/")
        || desc.starts_with("Lorg/greenrobot/")
}

fn looks_like_route_annotation_value(val: &str) -> bool {
    let s = val.trim();
    if s.len() < 4 || s.len() > 140 || s.contains([' ', '\n', '\r', '\t', '<', '>']) {
        return false;
    }
    if s.starts_with('/') {
        // e.g. `/module/page` or `/shop/detail` (at least 2 segments, valid URL path chars)
        let segs: Vec<&str> = s.split('/').filter(|p| !p.is_empty()).collect();
        return segs.len() >= 2
            && segs.iter().all(|seg| {
                !seg.is_empty()
                    && seg.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':' | b'*')
                    })
            });
    }
    if let Some((scheme, rest)) = s.split_once("://") {
        let lower = scheme.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "http" | "https" | "file" | "content" | "data"
        ) {
            return false;
        }
        return scheme.len() >= 2
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            && !rest.is_empty();
    }
    false
}

fn is_router_annotation_desc(desc: &str) -> bool {
    if !desc.starts_with('L') || !desc.ends_with(';') {
        return false;
    }
    let simple = desc.trim_end_matches(';').rsplit('/').next().unwrap_or("");
    let simple_lower = simple.to_ascii_lowercase();
    if matches!(
        simple_lower.as_str(),
        "route"
            | "routes"
            | "router"
            | "routeruri"
            | "routerpage"
            | "routerservice"
            | "deeplink"
            | "appdeeplink"
            | "webdeeplink"
            | "injecturi"
            | "urirouter"
    ) {
        return true;
    }
    let desc_lower = desc.to_ascii_lowercase();
    (desc_lower.contains("router") || desc_lower.contains("deeplink"))
        && (simple_lower.contains("route")
            || simple_lower.contains("uri")
            || simple_lower.contains("launcher"))
}
