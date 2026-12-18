//! Direct zero-index XRef/caller scanning, filtered ref queries, and SSL bypass checks.

use super::{DexXRef, DirectDexXRefHit, FilteredRefHit, SslBypassCandidate, XRefKind};
use crate::bytecode::{RefKind, decode_instruction_stream};
use crate::{DexFile, format_type_descriptor, next_uleb, read_u16, read_u32};
use std::collections::{HashMap, HashSet};

struct DirectTargetMatcher {
    kind_prefix: Option<&'static str>,
    exact_raw: String,
    cls_hint: Option<String>,
    cls_is_full: bool,
    member_name: Option<String>,
    wanted_params: Option<Vec<String>>,
}

impl DirectTargetMatcher {
    fn parse(raw: &str) -> Self {
        let q = raw.trim().replace("::", "#");
        let (kind_prefix, body) = if let Some(rest) = q.strip_prefix("method:") {
            (Some("method:"), rest)
        } else if let Some(rest) = q.strip_prefix("field:") {
            (Some("field:"), rest)
        } else if let Some(rest) = q.strip_prefix("class:") {
            (Some("class:"), rest)
        } else {
            (None, q.as_str())
        };

        // Normalize `pkg.Cls.member` / `pkg.Cls.member(Args)` -> `pkg.Cls#member...`
        let normalized = if !body.contains('#') {
            let head = body.split('(').next().unwrap_or(body);
            if let Some(dot_idx) = head.rfind('.') {
                let tail = &head[dot_idx + 1..];
                if !tail.is_empty()
                    && kind_prefix != Some("class:")
                    && (tail.starts_with('<')
                        || tail.as_bytes()[0].is_ascii_lowercase()
                        || tail.chars().all(|c| c.is_ascii_uppercase() || c == '_'))
                {
                    let mut alt = body.to_string();
                    alt.replace_range(dot_idx..=dot_idx, "#");
                    alt
                } else {
                    body.to_string()
                }
            } else {
                body.to_string()
            }
        } else {
            body.to_string()
        };

        let (cls_hint, member_name, wanted_params) =
            if let Some((c_part, m_part)) = normalized.split_once('#') {
                let c_trim = c_part.trim();
                let m_no_ret = m_part.split(':').next().unwrap_or(m_part);
                let (mname, params) = if let Some((mn, rest)) = m_no_ret.split_once('(') {
                    let inner = rest.trim_end_matches(')').trim();
                    let list: Vec<String> = if inner.is_empty() {
                        Vec::new()
                    } else {
                        inner.split(',').map(|s| s.trim().to_string()).collect()
                    };
                    (mn.trim().to_string(), Some(list))
                } else {
                    (m_no_ret.trim().to_string(), None)
                };
                (
                    (!c_trim.is_empty()).then(|| c_trim.to_string()),
                    (!mname.is_empty()).then_some(mname),
                    params,
                )
            } else if normalized.contains('.') || kind_prefix == Some("class:") {
                (Some(normalized.clone()), None, None)
            } else {
                // Bare token (could be short class name OR method name)
                (Some(normalized.clone()), Some(normalized.clone()), None)
            };

        let cls_is_full = cls_hint.as_deref().is_some_and(|c| c.contains('.'));
        Self {
            kind_prefix,
            exact_raw: q,
            cls_hint,
            cls_is_full,
            member_name,
            wanted_params,
        }
    }

    fn wants_methods(&self) -> bool {
        self.kind_prefix != Some("field:")
    }

    fn wants_fields(&self) -> bool {
        self.kind_prefix != Some("method:") && self.wanted_params.is_none()
    }

    fn wants_types(&self) -> bool {
        self.kind_prefix == Some("class:")
            || (self.kind_prefix.is_none()
                && self.wanted_params.is_none()
                && (self.member_name.is_none() || self.cls_hint == self.member_name))
    }

    fn class_desc_matches_hint(&self, cls_desc: &str, hint: &str) -> bool {
        let inner = cls_desc
            .strip_prefix('L')
            .and_then(|s| s.strip_suffix(';'))
            .unwrap_or(cls_desc);
        if self.cls_is_full {
            if inner.len() != hint.len() {
                return false;
            }
            inner
                .bytes()
                .zip(hint.bytes())
                .all(|(a, b)| a == b || (a == b'/' && b == b'.'))
        } else {
            let simple = inner.rsplit('/').next().unwrap_or(inner);
            simple == hint || simple.rsplit('$').next() == Some(hint)
        }
    }

    fn quick_class_and_member_match(&self, cls_desc: &str, mname: &str) -> bool {
        // Bare token mode: match EITHER class name OR method name
        if self.cls_hint.is_some() && self.cls_hint == self.member_name && !self.cls_is_full {
            let tok = self.member_name.as_deref().unwrap_or("");
            return mname == tok || self.class_desc_matches_hint(cls_desc, tok);
        }
        if let Some(ref want_m) = self.member_name
            && mname != want_m
        {
            return false;
        }
        if let Some(ref ch) = self.cls_hint
            && !self.class_desc_matches_hint(cls_desc, ch)
        {
            return false;
        }
        true
    }

    fn matches_method(&self, cls_dotted: &str, mname: &str, params: &[String], cid: &str) -> bool {
        if cid == self.exact_raw {
            return true;
        }
        if self.cls_hint.is_some() && self.cls_hint == self.member_name && !self.cls_is_full {
            let tok = self.member_name.as_deref().unwrap_or("");
            let simple_cls = cls_dotted.rsplit('.').next().unwrap_or(cls_dotted);
            return mname == tok
                || simple_cls == tok
                || simple_cls.rsplit('$').next() == Some(tok);
        }
        if let Some(ref ch) = self.cls_hint {
            let ok = if self.cls_is_full {
                cls_dotted == ch
            } else {
                let simple = cls_dotted.rsplit('.').next().unwrap_or(cls_dotted);
                simple == ch || simple.rsplit('$').next() == Some(ch.as_str())
            };
            if !ok {
                return false;
            }
        }
        if let Some(ref wm) = self.member_name
            && mname != wm
        {
            return false;
        }
        if let Some(ref wp) = self.wanted_params {
            if params.len() != wp.len() {
                return false;
            }
            for (act, want) in params.iter().zip(wp.iter()) {
                if act == want {
                    continue;
                }
                let ab = act.trim_end_matches("[]");
                let wb = want.trim_end_matches("[]");
                if (act.len() - ab.len()) != (want.len() - wb.len()) {
                    return false;
                }
                if ab != wb && ab.rsplit(['.', '$']).next() != Some(wb) {
                    return false;
                }
            }
        }
        true
    }

    fn matches_field(&self, cls_dotted: &str, fname: &str, cid: &str) -> bool {
        if cid == self.exact_raw {
            return true;
        }
        if self.cls_hint.is_some() && self.cls_hint == self.member_name && !self.cls_is_full {
            let tok = self.member_name.as_deref().unwrap_or("");
            return fname == tok;
        }
        let Some(ref wm) = self.member_name else {
            return false;
        };
        if fname != wm {
            return false;
        }
        if let Some(ref ch) = self.cls_hint {
            if self.cls_is_full {
                cls_dotted == ch
            } else {
                let simple = cls_dotted.rsplit('.').next().unwrap_or(cls_dotted);
                simple == ch || simple.rsplit('$').next() == Some(ch.as_str())
            }
        } else {
            true
        }
    }

    fn matches_type(&self, cls_dotted: &str, cid: &str) -> bool {
        if cid == self.exact_raw {
            return true;
        }
        let Some(ref ch) = self.cls_hint else {
            return false;
        };
        if self.cls_is_full {
            cls_dotted == ch
        } else {
            let simple = cls_dotted.rsplit('.').next().unwrap_or(cls_dotted);
            simple == ch || simple.rsplit('$').next() == Some(ch.as_str())
        }
    }
}


impl<'a> DexFile<'a> {
    /// Zero-index direct DEX cross-reference scan targeting `target` (supports full canonical IDs
    /// AND shorthand forms like `pkg.Cls#m`, `pkg.Cls.m`, `SimpleCls#m`, `pkg.Cls#m(String,int)`,
    /// `class:pkg.Cls`, `field:pkg.Cls#f`, `string:needle`, `res:0x7f...`).
    ///
    /// Pre-filters solely via DEX ID tables (`method_ids`/`field_ids`/`type_ids`/`string_ids`)
    /// so DEX shards that do not reference the target skip bytecode decoding completely (~2ms).
    pub fn scan_direct_xrefs_to(
        &self,
        target: &str,
        kind_filter: Option<&str>,
        limit: usize,
    ) -> DirectDexXRefHit {
        let mut hit = DirectDexXRefHit::default();
        let q = target.trim().replace("::", "#");
        if q.is_empty() || limit == 0 {
            return hit;
        }
        let allow_kind = |k: XRefKind| kind_filter.is_none_or(|f| f.eq_ignore_ascii_case(k.as_str()));

        // Check for resource hex ID (`res:0x7f...` or `0x7f...`)
        let res_hex = q
            .strip_prefix("res:")
            .unwrap_or(q.as_str())
            .strip_prefix("0x")
            .or_else(|| q.strip_prefix("res:").unwrap_or(q.as_str()).strip_prefix("0X"));
        if let Some(hex) = res_hex
            && (q.starts_with("res:") || hex.len() == 8)
            && let Ok(rid) = u32::from_str_radix(hex, 16)
            && rid >= 0x7f00_0000
        {
            let target_id = format!("res:0x{rid:08x}");
            hit.resolved_targets.push(target_id.clone());
            if !allow_kind(XRefKind::ResourceRef) {
                return hit;
            }
            self.scan_bytecode_for_direct_hits(
                &HashMap::new(),
                &HashMap::new(),
                &HashMap::new(),
                &HashMap::new(),
                Some((rid as i64, &target_id)),
                kind_filter,
                limit,
                &mut hit.items,
            );
            return hit;
        }

        // Check for explicit `string:...` target
        if let Some(needle) = q.strip_prefix("string:") {
            let mut hit_strings: HashMap<u32, String> = HashMap::new();
            for idx in 0..self.header.string_ids_size {
                if let Ok(s) = self.get_string(idx)
                    && (s == needle || s.contains(needle))
                {
                    let cid = format!("string:{s}");
                    if hit.resolved_targets.len() < 16 {
                        hit.resolved_targets.push(cid.clone());
                    }
                    hit_strings.insert(idx, cid);
                }
            }
            if !hit_strings.is_empty() && allow_kind(XRefKind::StringRef) {
                self.scan_bytecode_for_direct_hits(
                    &HashMap::new(),
                    &HashMap::new(),
                    &HashMap::new(),
                    &hit_strings,
                    None,
                    kind_filter,
                    limit,
                    &mut hit.items,
                );
            }
            return hit;
        }

        let matcher = DirectTargetMatcher::parse(&q);
        let mut hit_methods: HashMap<u32, String> = HashMap::new();
        let mut hit_fields: HashMap<u32, String> = HashMap::new();
        let mut hit_types: HashMap<u32, String> = HashMap::new();

        // 1. Scan method_ids (fast linear table walk)
        if matcher.wants_methods() && (kind_filter.is_none() || allow_kind(XRefKind::Call)) {
            for idx in 0..self.header.method_ids_size {
                let Ok((cls_desc, mname)) = self.get_method_class_and_name(idx) else {
                    continue;
                };
                if !matcher.quick_class_and_member_match(&cls_desc, &mname) {
                    continue;
                }
                if let Ok((c, params, ret, name)) = self.get_method_ref(idx) {
                    let cls_dotted = format_type_descriptor(&c);
                    let cid = format!("method:{cls_dotted}#{name}({}):{ret}", params.join(","));
                    if matcher.matches_method(&cls_dotted, &name, &params, &cid) {
                        if hit.resolved_targets.len() < 16 && !hit.resolved_targets.contains(&cid) {
                            hit.resolved_targets.push(cid.clone());
                        }
                        hit_methods.insert(idx, cid);
                    }
                }
            }
        }

        // 2. Scan field_ids
        if matcher.wants_fields()
            && (kind_filter.is_none()
                || allow_kind(XRefKind::FieldRead)
                || allow_kind(XRefKind::FieldWrite))
        {
            for idx in 0..self.header.field_ids_size {
                if let Ok((c, t, fname)) = self.get_field_ref(idx) {
                    let cls_dotted = format_type_descriptor(&c);
                    let ty_dotted = format_type_descriptor(&t);
                    let cid = format!("field:{cls_dotted}#{fname}:{ty_dotted}");
                    if matcher.matches_field(&cls_dotted, &fname, &cid) {
                        if hit.resolved_targets.len() < 16 && !hit.resolved_targets.contains(&cid) {
                            hit.resolved_targets.push(cid.clone());
                        }
                        hit_fields.insert(idx, cid);
                    }
                }
            }
        }

        // 3. Scan type_ids
        if matcher.wants_types() && (kind_filter.is_none() || allow_kind(XRefKind::TypeRef)) {
            for idx in 0..self.header.type_ids_size {
                if let Ok(desc) = self.get_type_descriptor(idx) {
                    let cls_dotted = format_type_descriptor(&desc);
                    let cid = format!("class:{cls_dotted}");
                    if matcher.matches_type(&cls_dotted, &cid) {
                        if hit.resolved_targets.len() < 16 && !hit.resolved_targets.contains(&cid) {
                            hit.resolved_targets.push(cid.clone());
                        }
                        hit_types.insert(idx, cid);
                    }
                }
            }
        }

        if hit_methods.is_empty() && hit_fields.is_empty() && hit_types.is_empty() {
            // Collect up to 8 helpful suggestions from method_ids on the same class
            if let Some(ref cls_hint) = matcher.cls_hint {
                for idx in 0..self.header.method_ids_size {
                    if hit.suggestions.len() >= 8 {
                        break;
                    }
                    if let Ok((cls_desc, _)) = self.get_method_class_and_name(idx)
                        && matcher.class_desc_matches_hint(&cls_desc, cls_hint)
                        && let Ok((c, params, ret, name)) = self.get_method_ref(idx)
                    {
                        let cid = format!(
                            "method:{}#{name}({}):{ret}",
                            format_type_descriptor(&c),
                            params.join(",")
                        );
                        if !hit.suggestions.contains(&cid) {
                            hit.suggestions.push(cid);
                        }
                    }
                }
            }
            return hit;
        }

        // 4. Class-level type_ref (extends / implements / field types)
        if !hit_types.is_empty() && allow_kind(XRefKind::TypeRef) {
            for class_idx in 0..self.header.class_defs_size {
                if hit.items.len() >= limit {
                    break;
                }
                let off = self.header.class_defs_off as usize + (class_idx as usize) * 32;
                let class_type_idx = read_u32(self.data, off).unwrap_or(0);
                let super_type_idx = read_u32(self.data, off + 8).unwrap_or(crate::NO_INDEX);
                let interfaces_off = read_u32(self.data, off + 12).unwrap_or(0);
                let class_data_off = read_u32(self.data, off + 24).unwrap_or(0);

                let mut class_cid: Option<String> = None;
                let mut get_class_cid = || -> String {
                    class_cid
                        .get_or_insert_with(|| {
                            let d = self.get_type_descriptor(class_type_idx).unwrap_or_default();
                            format!("class:{}", format_type_descriptor(&d))
                        })
                        .clone()
                };

                if super_type_idx != crate::NO_INDEX
                    && let Some(to_cid) = hit_types.get(&super_type_idx)
                {
                    hit.items.push(DexXRef {
                        from_method_id: get_class_cid(),
                        to_id: to_cid.clone(),
                        kind: XRefKind::TypeRef,
                        pc: 0,
                    });
                }
                if interfaces_off != 0
                    && let Ok(ifaces) = self.read_type_list_indices(interfaces_off)
                {
                    for tidx in ifaces {
                        if hit.items.len() >= limit {
                            break;
                        }
                        if let Some(to_cid) = hit_types.get(&tidx) {
                            hit.items.push(DexXRef {
                                from_method_id: get_class_cid(),
                                to_id: to_cid.clone(),
                                kind: XRefKind::TypeRef,
                                pc: 0,
                            });
                        }
                    }
                }
                if class_data_off != 0 && hit.items.len() < limit {
                    let mut pos = class_data_off as usize;
                    if let (Ok(sf), Ok(inf), Ok(_dm), Ok(_vm)) = (
                        next_uleb(self.data, &mut pos),
                        next_uleb(self.data, &mut pos),
                        next_uleb(self.data, &mut pos),
                        next_uleb(self.data, &mut pos),
                    ) {
                        for count in [sf, inf] {
                            let mut fidx = 0u32;
                            for _ in 0..count {
                                let Ok(diff) = next_uleb(self.data, &mut pos) else {
                                    break;
                                };
                                if next_uleb(self.data, &mut pos).is_err() {
                                    break;
                                }
                                fidx = fidx.saturating_add(diff);
                                if let Some((_cidx, ftype_idx)) = self.get_field_id_indices(fidx)
                                    && let Some(to_cid) = hit_types.get(&ftype_idx)
                                    && let Ok((fc, ft, fnm)) = self.get_field_ref(fidx)
                                {
                                    hit.items.push(DexXRef {
                                        from_method_id: format!(
                                            "field:{}#{fnm}:{}",
                                            format_type_descriptor(&fc),
                                            format_type_descriptor(&ft)
                                        ),
                                        to_id: to_cid.clone(),
                                        kind: XRefKind::TypeRef,
                                        pc: 0,
                                    });
                                    if hit.items.len() >= limit {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // 5. Fast bytecode scan across methods in this DEX
        if hit.items.len() < limit {
            self.scan_bytecode_for_direct_hits(
                &hit_methods,
                &hit_fields,
                &hit_types,
                &HashMap::new(),
                None,
                kind_filter,
                limit,
                &mut hit.items,
            );
        }

        hit
    }

    /// Zero-index batch caller scan across one DEX: given a frontier set of exact canonical method IDs
    /// (`method:pkg.Cls#name(params):ret`), finds every caller edge in a single pass (~2ms if DEX has no refs).
    pub fn scan_direct_callers_batch(
        &self,
        canonical_targets: &HashSet<String>,
        limit: usize,
    ) -> Vec<DexXRef> {
        if canonical_targets.is_empty() || limit == 0 {
            return Vec::new();
        }
        // Build quick `(simple_mname)` set so 99% of `method_ids` skip full signature formatting
        let mnames: HashSet<&str> = canonical_targets
            .iter()
            .filter_map(|cid| {
                cid.strip_prefix("method:")
                    .and_then(|s| s.split_once('#'))
                    .and_then(|(_, rest)| rest.split('(').next())
            })
            .collect();
        let mut hit_methods: HashMap<u32, String> = HashMap::new();
        for idx in 0..self.header.method_ids_size {
            let Ok((_, mname)) = self.get_method_class_and_name(idx) else {
                continue;
            };
            if !mnames.contains(mname.as_str()) {
                continue;
            }
            if let Ok((c, params, ret, name)) = self.get_method_ref(idx) {
                let cid = format!(
                    "method:{}#{name}({}):{ret}",
                    format_type_descriptor(&c),
                    params.join(",")
                );
                if canonical_targets.contains(&cid) {
                    hit_methods.insert(idx, cid);
                }
            }
        }
        if hit_methods.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::new();
        self.scan_bytecode_for_direct_hits(
            &hit_methods,
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::new(),
            None,
            Some("call"),
            limit,
            &mut out,
        );
        out
    }

    /// Zero-index outgoing XRef / callee extractor for a single class (and optional method selector).
    /// Decodes ONLY matching methods of that one class (microseconds).
    pub fn scan_direct_xrefs_from(
        &self,
        class_def_idx: u32,
        method_selector: Option<&str>,
        kind_filter: Option<&str>,
        limit: usize,
    ) -> (Vec<String>, Vec<DexXRef>) {
        let mut resolved = Vec::new();
        let mut out = Vec::new();
        let Ok(outline) = self.class_outline(class_def_idx) else {
            return (resolved, out);
        };
        let matcher = method_selector.map(DirectTargetMatcher::parse);
        for m in &outline.methods {
            if let Some(ref mt) = matcher
                && !mt.matches_method(&outline.name, &m.name, &m.params, &m.canonical_id)
            {
                continue;
            }
            resolved.push(m.canonical_id.clone());
            let Some(code_off) = m.code_off else {
                continue;
            };
            let include_full = kind_filter.is_none_or(|k| !k.eq_ignore_ascii_case("call"));
            let mut local = Vec::new();
            self.scan_method_code_xrefs(code_off, &m.canonical_id, include_full, &mut local);
            for xr in local {
                if kind_filter.is_none_or(|k| k.eq_ignore_ascii_case(xr.kind.as_str())) {
                    out.push(xr);
                    if out.len() >= limit {
                        return (resolved, out);
                    }
                }
            }
        }
        (resolved, out)
    }

    fn read_type_list_indices(&self, off: u32) -> Result<Vec<u32>, crate::DexError> {
        let base = off as usize;
        let Some(size) = read_u32(self.data, base).map(|n| n as usize) else {
            return Ok(Vec::new());
        };
        let start = base + 4;
        if start.saturating_add(size.saturating_mul(2)) > self.data.len() {
            return Ok(Vec::new());
        }
        let mut out = Vec::with_capacity(size);
        for i in 0..size {
            out.push(read_u16(self.data, start + i * 2).unwrap_or(0) as u32);
        }
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_bytecode_for_direct_hits(
        &self,
        hit_methods: &HashMap<u32, String>,
        hit_fields: &HashMap<u32, String>,
        hit_types: &HashMap<u32, String>,
        hit_strings: &HashMap<u32, String>,
        res_target: Option<(i64, &str)>,
        kind_filter: Option<&str>,
        limit: usize,
        out: &mut Vec<DexXRef>,
    ) {
        let allow_kind =
            |k: XRefKind| kind_filter.is_none_or(|f| f.eq_ignore_ascii_case(k.as_str()));
        let want_call = !hit_methods.is_empty() && allow_kind(XRefKind::Call);
        let want_fread = !hit_fields.is_empty() && allow_kind(XRefKind::FieldRead);
        let want_fwrite = !hit_fields.is_empty() && allow_kind(XRefKind::FieldWrite);
        let want_type = !hit_types.is_empty() && allow_kind(XRefKind::TypeRef);
        let want_str = !hit_strings.is_empty() && allow_kind(XRefKind::StringRef);
        let want_res = res_target.is_some() && allow_kind(XRefKind::ResourceRef);
        if !(want_call || want_fread || want_fwrite || want_type || want_str || want_res) {
            return;
        }

        let mut units: Vec<u16> = Vec::with_capacity(256);
        for class_idx in 0..self.header.class_defs_size {
            if out.len() >= limit {
                break;
            }
            let off = self.header.class_defs_off as usize + (class_idx as usize) * 32;
            let class_data_off = read_u32(self.data, off + 24).unwrap_or(0);
            if class_data_off == 0 {
                continue;
            }
            let mut pos = class_data_off as usize;
            let Ok(sf) = next_uleb(self.data, &mut pos) else {
                continue;
            };
            let Ok(inf) = next_uleb(self.data, &mut pos) else {
                continue;
            };
            let Ok(dm) = next_uleb(self.data, &mut pos) else {
                continue;
            };
            let Ok(vm) = next_uleb(self.data, &mut pos) else {
                continue;
            };
            for _ in 0..(sf.saturating_add(inf)) {
                if next_uleb(self.data, &mut pos).is_err()
                    || next_uleb(self.data, &mut pos).is_err()
                {
                    break;
                }
            }
            for count in [dm, vm] {
                let mut method_idx = 0u32;
                for _ in 0..count {
                    if out.len() >= limit {
                        break;
                    }
                    let Ok(diff) = next_uleb(self.data, &mut pos) else {
                        break;
                    };
                    if next_uleb(self.data, &mut pos).is_err() {
                        break;
                    }
                    let Ok(code_off) = next_uleb(self.data, &mut pos) else {
                        break;
                    };
                    method_idx = method_idx.saturating_add(diff);
                    if code_off == 0 {
                        continue;
                    }
                    let base = code_off as usize;
                    if base + 16 > self.data.len() {
                        continue;
                    }
                    let insns_size = read_u32(self.data, base + 12).unwrap_or(0) as usize;
                    let start = base + 16;
                    let end = start.saturating_add(insns_size.saturating_mul(2));
                    if end > self.data.len() || insns_size == 0 {
                        continue;
                    }
                    units.clear();
                    units.reserve(insns_size);
                    for i in 0..insns_size {
                        units.push(read_u16(self.data, start + i * 2).unwrap_or(0));
                    }
                    let insns = decode_instruction_stream(&units);
                    let mut from_cid: Option<String> = None;
                    for insn in &insns {
                        if insn.is_payload {
                            continue;
                        }
                        if want_res
                            && let Some((rid, rstr)) = res_target
                            && insn.literal == Some(rid)
                        {
                            let fid = from_cid
                                .get_or_insert_with(|| self.format_method_cid(method_idx))
                                .clone();
                            out.push(DexXRef {
                                from_method_id: fid,
                                to_id: rstr.to_string(),
                                kind: XRefKind::ResourceRef,
                                pc: insn.pc,
                            });
                            if out.len() >= limit {
                                break;
                            }
                            continue;
                        }
                        let (Some(rk), Some(idx)) = (insn.ref_kind, insn.ref_index) else {
                            continue;
                        };
                        match rk {
                            RefKind::Method if want_call => {
                                if let Some(to_cid) = hit_methods.get(&idx) {
                                    let fid = from_cid
                                        .get_or_insert_with(|| self.format_method_cid(method_idx))
                                        .clone();
                                    out.push(DexXRef {
                                        from_method_id: fid,
                                        to_id: to_cid.clone(),
                                        kind: XRefKind::Call,
                                        pc: insn.pc,
                                    });
                                }
                            }
                            RefKind::Field if want_fread || want_fwrite => {
                                if let Some(to_cid) = hit_fields.get(&idx) {
                                    let is_write =
                                        matches!(insn.opcode, 0x59..=0x5f | 0x67..=0x6d);
                                    let k = if is_write {
                                        XRefKind::FieldWrite
                                    } else {
                                        XRefKind::FieldRead
                                    };
                                    if (is_write && want_fwrite) || (!is_write && want_fread) {
                                        let fid = from_cid
                                            .get_or_insert_with(|| {
                                                self.format_method_cid(method_idx)
                                            })
                                            .clone();
                                        out.push(DexXRef {
                                            from_method_id: fid,
                                            to_id: to_cid.clone(),
                                            kind: k,
                                            pc: insn.pc,
                                        });
                                    }
                                }
                            }
                            RefKind::Type if want_type => {
                                if let Some(to_cid) = hit_types.get(&idx) {
                                    let fid = from_cid
                                        .get_or_insert_with(|| self.format_method_cid(method_idx))
                                        .clone();
                                    out.push(DexXRef {
                                        from_method_id: fid,
                                        to_id: to_cid.clone(),
                                        kind: XRefKind::TypeRef,
                                        pc: insn.pc,
                                    });
                                }
                            }
                            RefKind::String if want_str => {
                                if let Some(to_cid) = hit_strings.get(&idx) {
                                    let fid = from_cid
                                        .get_or_insert_with(|| self.format_method_cid(method_idx))
                                        .clone();
                                    out.push(DexXRef {
                                        from_method_id: fid,
                                        to_id: to_cid.clone(),
                                        kind: XRefKind::StringRef,
                                        pc: insn.pc,
                                    });
                                }
                            }
                            _ => {}
                        }
                        if out.len() >= limit {
                            break;
                        }
                    }
                }
            }
        }
    }

    fn format_method_cid(&self, method_idx: u32) -> String {
        match self.get_method_ref(method_idx) {
            Ok((c, params, ret, name)) => format!(
                "method:{}#{name}({}):{ret}",
                format_type_descriptor(&c),
                params.join(",")
            ),
            Err(_) => format!("method:unknown#{method_idx}"),
        }
    }

    /// Zero-false-negative DEX pre-filter for full-APK decompiled Java code search.
    /// Given anchor identifier/literal tokens extracted from a user query (e.g. `["as8$d"]` for
    /// `"new as8$d"` or `["QRCodeScanPresenter"]`), returns EVERY `class_def_idx` in this DEX
    /// that defines OR references any matching type, method, field, or string — across 100% of
    /// classes in milliseconds, with ZERO arbitrary truncation!
    pub fn find_candidate_classes_for_tokens(
        &self,
        tokens: &[String],
        case_sensitive: bool,
    ) -> Vec<u32> {
        if tokens.is_empty() {
            return Vec::new();
        }
        let mut expanded_tokens: Vec<String> = Vec::with_capacity(tokens.len() * 2);
        for t in tokens {
            if !t.is_empty() {
                expanded_tokens.push(t.clone());
                if t.contains('.') {
                    expanded_tokens.push(t.replace('.', "/"));
                }
            }
        }
        if expanded_tokens.is_empty() {
            return Vec::new();
        }
        let needles_lower: Vec<String> = expanded_tokens
            .iter()
            .map(|t| t.to_ascii_lowercase())
            .collect();
        let matches_any = |bytes: &[u8]| -> bool {
            let Ok(s) = std::str::from_utf8(bytes) else {
                return false;
            };
            if case_sensitive {
                expanded_tokens.iter().any(|t| s.contains(t.as_str()))
            } else {
                let low = s.to_ascii_lowercase();
                needles_lower.iter().any(|t| low.contains(t.as_str()))
            }
        };

        let mut hit_strings: HashSet<u32> = HashSet::new();
        for sidx in 0..self.header.string_ids_size {
            if let Some(b) = self.get_string_bytes(sidx)
                && matches_any(b)
            {
                hit_strings.insert(sidx);
            }
        }
        if hit_strings.is_empty() {
            return Vec::new();
        }

        let mut hit_types: HashSet<u32> = HashSet::new();
        for tidx in 0..self.header.type_ids_size {
            let off = self.header.type_ids_off as usize + (tidx as usize) * 4;
            if let Some(sidx) = read_u32(self.data, off)
                && hit_strings.contains(&sidx)
            {
                hit_types.insert(tidx);
            }
        }

        let mut hit_protos: HashSet<u32> = HashSet::new();
        if !hit_types.is_empty() {
            for pidx in 0..self.header.proto_ids_size {
                let off = self.header.proto_ids_off as usize + (pidx as usize) * 12;
                let ret_idx = read_u32(self.data, off + 4).unwrap_or(u32::MAX);
                if hit_types.contains(&ret_idx) {
                    hit_protos.insert(pidx);
                    continue;
                }
                let params_off = read_u32(self.data, off + 8).unwrap_or(0);
                if params_off != 0 {
                    let base = params_off as usize;
                    if let Some(cnt) = read_u32(self.data, base).map(|n| n as usize) {
                        let start = base + 4;
                        if start.saturating_add(cnt.saturating_mul(2)) <= self.data.len() {
                            for i in 0..cnt {
                                let pt = read_u16(self.data, start + i * 2).unwrap_or(0) as u32;
                                if hit_types.contains(&pt) {
                                    hit_protos.insert(pidx);
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }

        let mut hit_fields: HashSet<u32> = HashSet::new();
        for fidx in 0..self.header.field_ids_size {
            let off = self.header.field_ids_off as usize + (fidx as usize) * 8;
            let cidx = read_u16(self.data, off).unwrap_or(u16::MAX) as u32;
            let tidx = read_u16(self.data, off + 2).unwrap_or(u16::MAX) as u32;
            let nidx = read_u32(self.data, off + 4).unwrap_or(u32::MAX);
            if hit_types.contains(&cidx) || hit_types.contains(&tidx) || hit_strings.contains(&nidx)
            {
                hit_fields.insert(fidx);
            }
        }

        let mut hit_methods: HashSet<u32> = HashSet::new();
        for midx in 0..self.header.method_ids_size {
            let off = self.header.method_ids_off as usize + (midx as usize) * 8;
            let cidx = read_u16(self.data, off).unwrap_or(u16::MAX) as u32;
            let pidx = read_u16(self.data, off + 2).unwrap_or(u16::MAX) as u32;
            let nidx = read_u32(self.data, off + 4).unwrap_or(u32::MAX);
            if hit_types.contains(&cidx)
                || hit_protos.contains(&pidx)
                || hit_strings.contains(&nidx)
            {
                hit_methods.insert(midx);
            }
        }

        let mut out = Vec::new();
        for class_idx in 0..self.header.class_defs_size {
            let off = self.header.class_defs_off as usize + (class_idx as usize) * 32;
            let class_type_idx = read_u32(self.data, off).unwrap_or(u32::MAX);
            let super_type_idx = read_u32(self.data, off + 8).unwrap_or(crate::NO_INDEX);
            let interfaces_off = read_u32(self.data, off + 12).unwrap_or(0);
            let class_data_off = read_u32(self.data, off + 24).unwrap_or(0);
            let static_values_off = read_u32(self.data, off + 28).unwrap_or(0);

            if hit_types.contains(&class_type_idx)
                || (super_type_idx != crate::NO_INDEX && hit_types.contains(&super_type_idx))
                || self.static_values_match_refs(
                    static_values_off,
                    &hit_strings,
                    &hit_types,
                    &hit_fields,
                )
            {
                out.push(class_idx);
                continue;
            }
            if interfaces_off != 0 {
                let base = interfaces_off as usize;
                if let Some(if_count) = read_u32(self.data, base).map(|n| n as usize) {
                    let list_start = base + 4;
                    if list_start.saturating_add(if_count.saturating_mul(2)) <= self.data.len() {
                        let mut iface_hit = false;
                        for i in 0..if_count {
                            let tidx = read_u16(self.data, list_start + i * 2).unwrap_or(0) as u32;
                            if hit_types.contains(&tidx) {
                                iface_hit = true;
                                break;
                            }
                        }
                        if iface_hit {
                            out.push(class_idx);
                            continue;
                        }
                    }
                }
            }
            if class_data_off == 0 {
                continue;
            }
            let mut pos = class_data_off as usize;
            let Ok(static_fields) = next_uleb(self.data, &mut pos) else {
                continue;
            };
            let Ok(instance_fields) = next_uleb(self.data, &mut pos) else {
                continue;
            };
            let Ok(direct_methods) = next_uleb(self.data, &mut pos) else {
                continue;
            };
            let Ok(virtual_methods) = next_uleb(self.data, &mut pos) else {
                continue;
            };

            let mut matched = false;
            for count in [static_fields, instance_fields] {
                let mut fidx = 0u32;
                for _ in 0..count {
                    let Ok(diff) = next_uleb(self.data, &mut pos) else {
                        break;
                    };
                    if next_uleb(self.data, &mut pos).is_err() {
                        break;
                    }
                    fidx = fidx.saturating_add(diff);
                    if hit_fields.contains(&fidx) {
                        matched = true;
                    }
                }
            }
            if matched {
                out.push(class_idx);
                continue;
            }

            'methods: for count in [direct_methods, virtual_methods] {
                let mut midx = 0u32;
                for _ in 0..count {
                    let Ok(diff) = next_uleb(self.data, &mut pos) else {
                        break;
                    };
                    let Ok(_flags) = next_uleb(self.data, &mut pos) else {
                        break;
                    };
                    let Ok(code_off) = next_uleb(self.data, &mut pos) else {
                        break;
                    };
                    midx = midx.saturating_add(diff);
                    if hit_methods.contains(&midx) {
                        matched = true;
                        break 'methods;
                    }
                    if code_off == 0 {
                        continue;
                    }
                    let base = code_off as usize;
                    if base + 16 > self.data.len() {
                        continue;
                    }
                    let insns_size = read_u32(self.data, base + 12).unwrap_or(0) as usize;
                    let start = base + 16;
                    let end = start.saturating_add(insns_size.saturating_mul(2));
                    if end > self.data.len() || insns_size == 0 {
                        continue;
                    }
                    let mut units = Vec::with_capacity(insns_size);
                    for i in 0..insns_size {
                        units.push(read_u16(self.data, start + i * 2).unwrap_or(0));
                    }
                    for insn in decode_instruction_stream(&units) {
                        if insn.is_payload {
                            continue;
                        }
                        let (Some(rk), Some(idx)) = (insn.ref_kind, insn.ref_index) else {
                            continue;
                        };
                        let hit = match rk {
                            RefKind::String => hit_strings.contains(&idx),
                            RefKind::Type => hit_types.contains(&idx),
                            RefKind::Field => hit_fields.contains(&idx),
                            RefKind::Method => hit_methods.contains(&idx),
                            RefKind::Proto => hit_protos.contains(&idx),
                            RefKind::CallSite | RefKind::MethodHandle => false,
                        };
                        if hit {
                            matched = true;
                            break 'methods;
                        }
                    }
                }
            }
            if matched {
                out.push(class_idx);
            }
        }
        out
    }

    /// High-speed targeted bytecode scan that only resolves strings/methods when an instruction
    /// hits a pre-filtered `string_ids` or `method_ids` set.
    pub fn scan_filtered_refs(
        &self,
        string_ids: &HashSet<u32>,
        method_ids: &HashSet<u32>,
    ) -> Vec<FilteredRefHit> {
        let mut hits = Vec::new();
        if string_ids.is_empty() && method_ids.is_empty() {
            return hits;
        }
        for class_idx in 0..self.header.class_defs_size {
            let off = self.header.class_defs_off as usize + (class_idx as usize) * 32;
            let class_data_off = read_u32(self.data, off + 24).unwrap_or(0);
            if class_data_off == 0 {
                continue;
            }
            let mut pos = class_data_off as usize;
            let Ok(static_fields) = next_uleb(self.data, &mut pos) else {
                continue;
            };
            let Ok(instance_fields) = next_uleb(self.data, &mut pos) else {
                continue;
            };
            let Ok(direct_methods) = next_uleb(self.data, &mut pos) else {
                continue;
            };
            let Ok(virtual_methods) = next_uleb(self.data, &mut pos) else {
                continue;
            };
            for _ in 0..static_fields.saturating_add(instance_fields) {
                if next_uleb(self.data, &mut pos).is_err()
                    || next_uleb(self.data, &mut pos).is_err()
                {
                    break;
                }
            }

            for count in [direct_methods, virtual_methods] {
                let mut method_idx = 0u32;
                for _ in 0..count {
                    let Ok(diff) = next_uleb(self.data, &mut pos) else {
                        break;
                    };
                    let Ok(_flags) = next_uleb(self.data, &mut pos) else {
                        break;
                    };
                    let Ok(code_off) = next_uleb(self.data, &mut pos) else {
                        break;
                    };
                    method_idx = method_idx.saturating_add(diff);
                    if code_off == 0 {
                        continue;
                    }
                    self.scan_method_filtered_refs(
                        code_off, method_idx, string_ids, method_ids, &mut hits,
                    );
                }
            }
        }
        hits
    }

    fn scan_method_filtered_refs(
        &self,
        code_off: u32,
        method_idx: u32,
        string_ids: &HashSet<u32>,
        method_ids: &HashSet<u32>,
        out: &mut Vec<FilteredRefHit>,
    ) {
        let base = code_off as usize;
        if base + 16 > self.data.len() {
            return;
        }
        let insns_size = read_u32(self.data, base + 12).unwrap_or(0) as usize;
        let start = base + 16;
        let end = start.saturating_add(insns_size.saturating_mul(2));
        if end > self.data.len() || insns_size == 0 {
            return;
        }
        let mut units = Vec::with_capacity(insns_size);
        for i in 0..insns_size {
            units.push(read_u16(self.data, start + i * 2).unwrap_or(0));
        }
        let insns = decode_instruction_stream(&units);
        let mut resolved_owner: Option<(String, String)> = None;

        for insn in insns {
            if insn.is_payload {
                continue;
            }
            let (Some(rk), Some(idx)) = (insn.ref_kind, insn.ref_index) else {
                continue;
            };
            let is_string = match rk {
                RefKind::String if string_ids.contains(&idx) => true,
                RefKind::Method if method_ids.contains(&idx) => false,
                _ => continue,
            };
            let (class_name, method_id) = match resolved_owner {
                Some(ref pair) => pair.clone(),
                None => {
                    let Ok((cls_desc, params, ret, mname)) = self.get_method_ref(method_idx) else {
                        return;
                    };
                    let cls = format_type_descriptor(&cls_desc);
                    let mid = format!("method:{cls}#{mname}({}):{ret}", params.join(","));
                    resolved_owner = Some((cls.clone(), mid.clone()));
                    (cls, mid)
                }
            };
            out.push(FilteredRefHit {
                class_name,
                method_id,
                pc: insn.pc,
                ref_idx: idx,
                is_string,
            });
        }
    }

    /// Detects custom `X509TrustManager` implementations with empty `checkServerTrusted`
    /// and custom `HostnameVerifier` implementations that unconditionally return `true`.
    pub fn scan_ssl_bypass_candidates(&self) -> Vec<SslBypassCandidate> {
        let mut trust_mgr_tidx: Option<u16> = None;
        let mut host_ver_tidx: Option<u16> = None;
        for tidx in 0..self.header.type_ids_size {
            if let Ok(desc) = self.get_type_descriptor(tidx) {
                if desc == "Ljavax/net/ssl/X509TrustManager;" {
                    trust_mgr_tidx = u16::try_from(tidx).ok();
                } else if desc == "Ljavax/net/ssl/HostnameVerifier;" {
                    host_ver_tidx = u16::try_from(tidx).ok();
                }
            }
        }
        if trust_mgr_tidx.is_none() && host_ver_tidx.is_none() {
            return Vec::new();
        }

        let mut out = Vec::new();
        for class_idx in 0..self.header.class_defs_size {
            let off = self.header.class_defs_off as usize + (class_idx as usize) * 32;
            let interfaces_off = read_u32(self.data, off + 12).unwrap_or(0);
            if interfaces_off == 0 {
                continue;
            }
            let base = interfaces_off as usize;
            let Some(if_count) = read_u32(self.data, base).map(|n| n as usize) else {
                continue;
            };
            let list_start = base + 4;
            if list_start.saturating_add(if_count.saturating_mul(2)) > self.data.len() {
                continue;
            }

            let mut impl_trust = false;
            let mut impl_host = false;
            for i in 0..if_count {
                let tidx = read_u16(self.data, list_start + i * 2).unwrap_or(u16::MAX);
                if trust_mgr_tidx == Some(tidx) {
                    impl_trust = true;
                }
                if host_ver_tidx == Some(tidx) {
                    impl_host = true;
                }
            }
            if !impl_trust && !impl_host {
                continue;
            }

            let Ok(outline) = self.class_outline(class_idx) else {
                continue;
            };
            for m in &outline.methods {
                let Some(code_off) = m.code_off else {
                    continue;
                };
                if impl_trust
                    && m.name == "checkServerTrusted"
                    && m.insns_size.is_some_and(|n| n <= 2)
                    && let Ok(code) = self.decode_code_item_light(code_off)
                    && code.insns.len() == 1
                    && code.insns[0].opcode == 0x0e
                {
                    out.push(SslBypassCandidate {
                        kind: "empty_trust_manager",
                        class_name: outline.name.clone(),
                        method_id: m.canonical_id.clone(),
                    });
                } else if impl_host
                    && m.name == "verify"
                    && m.insns_size.is_some_and(|n| n <= 4)
                    && let Ok(code) = self.decode_code_item_light(code_off)
                    && code.insns.len() == 2
                    && code.insns[0].opcode == 0x12
                    && code.insns[0].literal == Some(1)
                    && code.insns[1].opcode == 0x0f
                {
                    out.push(SslBypassCandidate {
                        kind: "always_true_hostname_verifier",
                        class_name: outline.name.clone(),
                        method_id: m.canonical_id.clone(),
                    });
                }
            }
        }
        out
    }

}
