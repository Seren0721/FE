//! Tier 1 Fast Linear XRef Scanner.
//!
//! Scans all method bytecodes linearly WITHOUT allocating IR, AST, or CFG objects,
//! extracting call edges, field reads/writes, string usages, type references, and
//! Android `0x7fxxxxxx` resource ID usages directly for indexing.

use crate::bytecode::{RefKind, decode_instruction_stream};
use crate::{DexFile, format_type_descriptor, next_uleb, read_u16, read_u32};
use serde::Serialize;
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum XRefKind {
    Call,
    FieldRead,
    FieldWrite,
    StringRef,
    TypeRef,
    ResourceRef,
    /// Indirect runtime dispatch edge: callback/lambda/coroutine/Fragment/WebViewClient instantiation
    /// or stateless `.INSTANCE`, explicit `Intent`/`ComponentName`, `Class.forName`/reflection, or
    /// route-table target registration (`caller_method -> class:Target`).
    Dispatch,
}

impl XRefKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            XRefKind::Call => "call",
            XRefKind::FieldRead => "field_read",
            XRefKind::FieldWrite => "field_write",
            XRefKind::StringRef => "string_ref",
            XRefKind::TypeRef => "type_ref",
            XRefKind::ResourceRef => "resource_ref",
            XRefKind::Dispatch => "dispatch",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DexXRef {
    pub from_method_id: String,
    pub to_id: String,
    pub kind: XRefKind,
    pub pc: u32,
}

#[derive(Debug, Clone, Default)]
pub struct DirectDexXRefHit {
    pub resolved_targets: Vec<String>,
    pub suggestions: Vec<String>,
    pub items: Vec<DexXRef>,
}


mod direct;
mod sast;
#[cfg(test)]
mod tests;

pub use sast::{
    CallSiteFlow, MethodTaintSummary, SAN_HTML, SAN_PATH, SAN_SQL, SAN_URL, TaintSinkUse,
    TaintSourceHit,
};

#[derive(Debug, Clone)]
pub struct FilteredRefHit {
    pub class_name: String,
    pub method_id: String,
    pub pc: u32,
    pub ref_idx: u32,
    pub is_string: bool,
}

#[derive(Debug, Clone)]
pub struct SslBypassCandidate {
    /// `"empty_trust_manager"` | `"always_true_hostname_verifier"`
    pub kind: &'static str,
    pub class_name: String,
    pub method_id: String,
}

#[derive(Debug, Clone)]
pub struct MethodSastHit {
    pub rule_id: &'static str,
    pub class_name: String,
    pub method_id: String,
    pub pc: u32,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct XBridgeMethodEntry {
    pub class_name: String,
    pub method_name: String,
    /// `"PUBLIC"` | `"PROTECT"` | `"PRIVATE"` | `"SECURE"`
    pub access: String,
}

#[derive(Debug, Clone)]
pub struct HardcodedCryptoSecret {
    /// `"aes_key"` | `"crypto_key"` | `"static_iv"`
    pub kind: &'static str,
    pub algorithm: String,
    pub value: String,
    pub class_name: String,
    pub method_id: String,
    pub pc: u32,
}

#[derive(Debug, Clone)]
pub struct LocalServerCandidate {
    pub class_name: String,
    pub method_id: String,
    pub pc: u32,
    pub framework: String,
    pub bind_hints: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct DexSastScanResult {
    pub hits: Vec<MethodSastHit>,
    pub js_prompt_bridges: Vec<String>,
    pub dexvmp_bridge_classes: Vec<String>,
    pub dexvmp_call_sites: usize,
    pub xbridge_methods: Vec<XBridgeMethodEntry>,
    pub crypto_secrets: Vec<HardcodedCryptoSecret>,
    pub local_servers: Vec<LocalServerCandidate>,
}

impl<'a> DexFile<'a> {
    /// Streams across all `class_defs` in this DEX and extracts all cross-references linearly
    /// (including class-level `extends`/`implements`/field type_refs + full bytecode refs).
    pub fn scan_xrefs(&self) -> Vec<DexXRef> {
        self.scan_xrefs_with_mode(true)
    }

    /// Streams across all `class_defs` in this DEX.
    /// - Always emits: class-level `extends`/`implements` `TypeRef`, non-trivial field declared
    ///   `TypeRef` (e.g. `as8#a:zr8 -> class:zr8`), and method `Call` edges.
    /// - When `include_full_body_refs` is `true`, also emits method-body `FieldRead`/`FieldWrite`/
    ///   `StringRef`/`ResourceRef`/in-method `TypeRef` edges.
    pub fn scan_xrefs_with_mode(&self, include_full_body_refs: bool) -> Vec<DexXRef> {
        let mut xrefs = Vec::new();
        for class_idx in 0..self.header.class_defs_size {
            let off = self.header.class_defs_off as usize + (class_idx as usize) * 32;
            let class_type_idx = read_u32(self.data, off).unwrap_or(0);
            let super_type_idx = read_u32(self.data, off + 8).unwrap_or(crate::NO_INDEX);
            let interfaces_off = read_u32(self.data, off + 12).unwrap_or(0);
            let class_data_off = read_u32(self.data, off + 24).unwrap_or(0);

            let class_name = self
                .get_type_descriptor(class_type_idx)
                .map(|d| format_type_descriptor(&d))
                .unwrap_or_default();
            if !class_name.is_empty() {
                let from_cls = format!("class:{class_name}");
                // 1. Class-level `extends` type_ref
                if super_type_idx != crate::NO_INDEX
                    && let Ok(sup_desc) = self.get_type_descriptor(super_type_idx)
                    && sup_desc != "Ljava/lang/Object;"
                    && sup_desc != "Ljava/lang/Enum;"
                {
                    xrefs.push(DexXRef {
                        from_method_id: from_cls.clone(),
                        to_id: format!("class:{}", format_type_descriptor(&sup_desc)),
                        kind: XRefKind::TypeRef,
                        pc: 0,
                    });
                }
                // 2. Class-level `implements` interface type_refs (fixes `xref -k type_ref` for interfaces!)
                if interfaces_off != 0 {
                    let base = interfaces_off as usize;
                    if let Some(if_count) = read_u32(self.data, base).map(|n| n as usize) {
                        let list_start = base + 4;
                        if list_start.saturating_add(if_count.saturating_mul(2)) <= self.data.len()
                        {
                            for i in 0..if_count {
                                let tidx =
                                    read_u16(self.data, list_start + i * 2).unwrap_or(0) as u32;
                                if let Ok(iface_desc) = self.get_type_descriptor(tidx) {
                                    xrefs.push(DexXRef {
                                        from_method_id: from_cls.clone(),
                                        to_id: format!(
                                            "class:{}",
                                            format_type_descriptor(&iface_desc)
                                        ),
                                        kind: XRefKind::TypeRef,
                                        pc: 0,
                                    });
                                }
                            }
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

            // 3. Emit declared field reference-type `type_ref` edges (fixes `as8`'s `zr8 a` field xref!)
            let is_android_r = class_name.contains(".R$") || class_name.ends_with(".R");
            for count in [static_fields, instance_fields] {
                let mut field_idx = 0u32;
                for _ in 0..count {
                    let Ok(diff) = next_uleb(self.data, &mut pos) else {
                        break;
                    };
                    if next_uleb(self.data, &mut pos).is_err() {
                        break;
                    }
                    field_idx = field_idx.saturating_add(diff);
                    if is_android_r {
                        continue;
                    }
                    if let Ok((owner_desc, fty_desc, fname)) = self.get_field_ref(field_idx) {
                        let base_desc = fty_desc.trim_start_matches('[');
                        if base_desc.starts_with('L')
                            && !matches!(
                                base_desc,
                                "Ljava/lang/String;"
                                    | "Ljava/lang/Object;"
                                    | "Ljava/lang/Integer;"
                                    | "Ljava/lang/Long;"
                                    | "Ljava/lang/Boolean;"
                                    | "Ljava/lang/Class;"
                            )
                        {
                            let owner = format_type_descriptor(&owner_desc);
                            let fty = format_type_descriptor(&fty_desc);
                            let target_cls = format_type_descriptor(base_desc);
                            xrefs.push(DexXRef {
                                from_method_id: format!("field:{owner}#{fname}:{fty}"),
                                to_id: format!("class:{target_cls}"),
                                kind: XRefKind::TypeRef,
                                pc: 0,
                            });
                        }
                    }
                }
            }

            // Scan direct + virtual methods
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
                    let Ok((cls_desc, params, ret, mname)) = self.get_method_ref(method_idx) else {
                        continue;
                    };
                    let from_id = format!(
                        "method:{}#{mname}({}):{ret}",
                        format_type_descriptor(&cls_desc),
                        params.join(",")
                    );
                    self.scan_method_code_xrefs(
                        code_off,
                        &from_id,
                        include_full_body_refs,
                        &mut xrefs,
                    );
                }
            }
        }
        xrefs
    }

    fn scan_method_code_xrefs(
        &self,
        code_off: u32,
        from_id: &str,
        include_full_body_refs: bool,
        out: &mut Vec<DexXRef>,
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
        let owner_cls = from_id
            .strip_prefix("method:")
            .and_then(|s| s.split('#').next())
            .unwrap_or("");
        let mut dispatch_targets: Vec<(u32, String)> = Vec::new();
        let mut const_class_refs: Vec<(u32, u32)> = Vec::new();
        let mut const_str_refs: Vec<(u32, u32)> = Vec::new();
        let mut saw_component_launch = false;
        let mut saw_reflection_or_class_name = false;

        for insn in insns {
            if insn.is_payload {
                continue;
            }
            if include_full_body_refs
                && let Some(lit) = insn.literal
                && matches!(insn.opcode, 0x14 | 0x15)
                && (0x7f00_0000..=0x7fff_ffff).contains(&lit)
            {
                out.push(DexXRef {
                    from_method_id: from_id.to_string(),
                    to_id: format!("res:0x{:08x}", lit as u32),
                    kind: XRefKind::ResourceRef,
                    pc: insn.pc,
                });
            }
            let (Some(rk), Some(idx)) = (insn.ref_kind, insn.ref_index) else {
                continue;
            };
            match rk {
                RefKind::Method => {
                    if let Ok((c, params, ret, name)) = self.get_method_ref(idx) {
                        let c_dot = format_type_descriptor(&c);
                        if name == "<init>"
                            && c_dot != owner_cls
                            && is_dispatchable_callback_or_component_class(&c_dot)
                        {
                            dispatch_targets.push((insn.pc, c_dot.clone()));
                        }
                        if is_component_or_route_launch_call(&c, &name) {
                            saw_component_launch = true;
                        }
                        if is_reflection_or_classname_call(&c, &name) {
                            saw_reflection_or_class_name = true;
                        }
                        out.push(DexXRef {
                            from_method_id: from_id.to_string(),
                            to_id: format!(
                                "method:{c_dot}#{name}({}):{ret}",
                                params.join(",")
                            ),
                            kind: XRefKind::Call,
                            pc: insn.pc,
                        });
                    }
                }
                RefKind::Field => {
                    // Detect stateless Kotlin lambda / object singleton references (`Outer$foo$1.INSTANCE`)
                    if insn.opcode == 0x62
                        && self.field_name_is_instance(idx)
                        && let Ok((c, _, _)) = self.get_field_ref(idx)
                    {
                        let c_dot = format_type_descriptor(&c);
                        if c_dot != owner_cls
                            && c_dot.contains('$')
                            && !c_dot.ends_with("$Companion")
                            && !is_framework_or_std_class(&c_dot)
                        {
                            dispatch_targets.push((insn.pc, c_dot));
                        }
                    }
                    if include_full_body_refs
                        && let Ok((c, t, name)) = self.get_field_ref(idx)
                    {
                        let is_write = matches!(insn.opcode, 0x59..=0x5f | 0x67..=0x6d);
                        out.push(DexXRef {
                            from_method_id: from_id.to_string(),
                            to_id: format!(
                                "field:{}#{name}:{}",
                                format_type_descriptor(&c),
                                format_type_descriptor(&t)
                            ),
                            kind: if is_write {
                                XRefKind::FieldWrite
                            } else {
                                XRefKind::FieldRead
                            },
                            pc: insn.pc,
                        });
                    }
                }
                RefKind::String => {
                    if matches!(insn.opcode, 0x1a | 0x1b) && const_str_refs.len() < 24 {
                        const_str_refs.push((insn.pc, idx));
                    }
                    if include_full_body_refs
                        && let Ok(s) = self.get_string(idx)
                    {
                        out.push(DexXRef {
                            from_method_id: from_id.to_string(),
                            to_id: format!("string:{s}"),
                            kind: XRefKind::StringRef,
                            pc: insn.pc,
                        });
                    }
                }
                RefKind::Type => {
                    if insn.opcode == 0x1c && const_class_refs.len() < 32 {
                        const_class_refs.push((insn.pc, idx));
                    }
                    if include_full_body_refs
                        && let Ok(t) = self.get_type_descriptor(idx)
                    {
                        out.push(DexXRef {
                            from_method_id: from_id.to_string(),
                            to_id: format!("class:{}", format_type_descriptor(&t)),
                            kind: XRefKind::TypeRef,
                            pc: insn.pc,
                        });
                    }
                }
                _ => {}
            }
        }

        // Resolve deferred `const-class` & reflection FQCN dispatch targets ONLY when the method
        // actually invokes an Intent/Component/Fragment/Router/Reflection API (zero overhead otherwise).
        if saw_component_launch {
            for (pc, tidx) in const_class_refs {
                if let Ok(desc) = self.get_type_descriptor(tidx)
                    && desc.starts_with('L')
                {
                    let c_dot = format_type_descriptor(&desc);
                    if c_dot != owner_cls && !is_framework_or_std_class(&c_dot) {
                        dispatch_targets.push((pc, c_dot));
                    }
                }
            }
        }
        if saw_reflection_or_class_name {
            for (pc, sidx) in const_str_refs {
                if let Ok(s) = self.get_string(sidx)
                    && looks_like_app_fqcn(&s)
                    && s != owner_cls
                {
                    dispatch_targets.push((pc, s));
                }
            }
        }
        if !dispatch_targets.is_empty() {
            let mut seen_disp: HashSet<String> = HashSet::with_capacity(dispatch_targets.len());
            for (pc, target_cls) in dispatch_targets {
                if seen_disp.insert(target_cls.clone()) {
                    out.push(DexXRef {
                        from_method_id: from_id.to_string(),
                        to_id: format!("class:{target_cls}"),
                        kind: XRefKind::Dispatch,
                        pc,
                    });
                }
            }
        }
    }

    fn field_name_is_instance(&self, field_idx: u32) -> bool {
        if field_idx >= self.header.field_ids_size {
            return false;
        }
        let off = self.header.field_ids_off as usize + (field_idx as usize) * 8;
        let Some(name_idx) = read_u32(self.data, off + 4) else {
            return false;
        };
        self.get_string(name_idx)
            .map(|s| s == "INSTANCE")
            .unwrap_or(false)
    }

    /// Scans bytecode-generated route registration tables (ARouter `loadInto`, `RoutesBean`,
    /// WMRouter, TheRouter, DRouter, and custom `Map.put("/path", TargetActivity.class)` tables)
    /// without any framework-specific hardcoding.
    pub fn scan_bytecode_route_tables(&self) -> Vec<(String, String)> {
        let mut route_str_by_idx: HashMap<u32, String> = HashMap::new();
        let mut fqcn_str_by_idx: HashMap<u32, String> = HashMap::new();
        for sidx in 0..self.header.string_ids_size {
            let Ok(s) = self.get_string(sidx) else {
                continue;
            };
            if looks_like_bytecode_route_path(&s) {
                route_str_by_idx.insert(sidx, s);
            } else if looks_like_app_fqcn(&s) {
                fqcn_str_by_idx.insert(sidx, s);
            }
        }
        if route_str_by_idx.is_empty() {
            return Vec::new();
        }

        let mut results: Vec<(String, String)> = Vec::new();
        let mut seen_targets: HashSet<String> = HashSet::new();

        for class_idx in 0..self.header.class_defs_size {
            if results.len() >= 512 {
                break;
            }
            let off = self.header.class_defs_off as usize + (class_idx as usize) * 32;
            let class_data_off = read_u32(self.data, off + 24).unwrap_or(0) as usize;
            if class_data_off == 0 || class_data_off >= self.data.len() {
                continue;
            }
            let class_type_idx = read_u32(self.data, off).unwrap_or(0);
            let Ok(owner_desc) = self.get_type_descriptor(class_type_idx) else {
                continue;
            };
            let owner_dot = format_type_descriptor(&owner_desc);
            if is_framework_or_std_class(&owner_dot) {
                continue;
            }
            let owner_lower = owner_dot.to_ascii_lowercase();
            let class_looks_router = owner_lower.contains("route")
                || owner_lower.contains("deeplink")
                || owner_lower.contains("pagemap")
                || owner_lower.contains("navgraph")
                || owner_lower.contains("navigator")
                || owner_lower.contains("dispatch");

            let mut pos = class_data_off;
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
            for _ in 0..(static_fields + instance_fields) {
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
                    if !class_looks_router {
                        let Ok((_, _, _, mname)) = self.get_method_ref(method_idx) else {
                            continue;
                        };
                        let ml = mname.to_ascii_lowercase();
                        if !matches!(mname.as_str(), "<clinit>" | "loadInto" | "register" | "init")
                            && !ml.contains("route")
                        {
                            continue;
                        }
                    }

                    let base = code_off as usize;
                    if base + 16 > self.data.len() {
                        continue;
                    }
                    let insns_size = read_u32(self.data, base + 12).unwrap_or(0) as usize;
                    let start = base + 16;
                    let end = start.saturating_add(insns_size.saturating_mul(2));
                    if end > self.data.len() || insns_size == 0 || insns_size > 16384 {
                        continue;
                    }
                    let mut units = Vec::with_capacity(insns_size);
                    for i in 0..insns_size {
                        units.push(read_u16(self.data, start + i * 2).unwrap_or(0));
                    }
                    let insns = decode_instruction_stream(&units);
                    let mut recent_route: Option<(usize, &str)> = None;
                    let mut recent_target: Option<(usize, String)> = None;

                    for (seq, insn) in insns.iter().enumerate() {
                        if insn.is_payload {
                            continue;
                        }
                        match (insn.opcode, insn.ref_kind, insn.ref_index) {
                            (0x1a | 0x1b, Some(RefKind::String), Some(sidx)) => {
                                if let Some(path) = route_str_by_idx.get(&sidx) {
                                    if let Some((tseq, ref tcls)) = recent_target
                                        && seq.saturating_sub(tseq) <= 12
                                        && seen_targets.insert(tcls.clone())
                                    {
                                        results.push((tcls.clone(), format!("RouteTable({path})")));
                                        recent_target = None;
                                        recent_route = None;
                                    } else {
                                        recent_route = Some((seq, path.as_str()));
                                    }
                                } else if class_looks_router
                                    && let Some(fqcn) = fqcn_str_by_idx.get(&sidx)
                                    && fqcn != &owner_dot
                                {
                                    if let Some((rseq, rpath)) = recent_route
                                        && seq.saturating_sub(rseq) <= 12
                                        && seen_targets.insert(fqcn.clone())
                                    {
                                        results
                                            .push((fqcn.clone(), format!("RouteTable({rpath})")));
                                        recent_route = None;
                                        recent_target = None;
                                    } else {
                                        recent_target = Some((seq, fqcn.clone()));
                                    }
                                }
                            }
                            (0x1c, Some(RefKind::Type), Some(tidx)) => {
                                if let Ok(desc) = self.get_type_descriptor(tidx)
                                    && desc.starts_with('L')
                                {
                                    let tcls = format_type_descriptor(&desc);
                                    if tcls != owner_dot && !is_framework_or_std_class(&tcls) {
                                        if let Some((rseq, rpath)) = recent_route
                                            && seq.saturating_sub(rseq) <= 12
                                            && seen_targets.insert(tcls.clone())
                                        {
                                            results.push((
                                                tcls.clone(),
                                                format!("RouteTable({rpath})"),
                                            ));
                                            recent_route = None;
                                            recent_target = None;
                                        } else {
                                            recent_target = Some((seq, tcls));
                                        }
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
        results
    }

    /// Fast zero-allocation search for all classes in this DEX directly implementing `target_descriptor`
    /// (e.g. `"Ljavax/net/ssl/X509TrustManager;"`).
    pub fn find_interface_implementors(&self, target_descriptor: &str) -> Vec<String> {
        let mut target_tidx: Option<u16> = None;
        for tidx in 0..self.header.type_ids_size {
            if let Ok(desc) = self.get_type_descriptor(tidx)
                && desc == target_descriptor
            {
                target_tidx = u16::try_from(tidx).ok();
                break;
            }
        }
        let Some(target_tidx) = target_tidx else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for class_idx in 0..self.header.class_defs_size {
            let off = self.header.class_defs_off as usize + (class_idx as usize) * 32;
            let interfaces_off = read_u32(self.data, off + 12).unwrap_or(0) as usize;
            if interfaces_off == 0 || interfaces_off + 4 > self.data.len() {
                continue;
            }
            let count = read_u32(self.data, interfaces_off).unwrap_or(0) as usize;
            let list_start = interfaces_off + 4;
            if list_start.saturating_add(count.saturating_mul(2)) > self.data.len() {
                continue;
            }
            let mut matched = false;
            for i in 0..count {
                if read_u16(self.data, list_start + i * 2) == Some(target_tidx) {
                    matched = true;
                    break;
                }
            }
            if matched {
                let class_type_idx = read_u32(self.data, off).unwrap_or(0);
                if let Ok(desc) = self.get_type_descriptor(class_type_idx) {
                    out.push(format_type_descriptor(&desc));
                }
            }
        }
        out
    }

    /// Computes compact per-class method bytecode FNV-1a fingerprints for fast dual-APK diffing
    /// without decoding instructions or building IR.
    pub fn class_method_fingerprints(&self) -> Vec<(String, Vec<(String, u64)>)> {
        let mut out = Vec::with_capacity(self.header.class_defs_size as usize);
        for class_idx in 0..self.header.class_defs_size {
            let off = self.header.class_defs_off as usize + (class_idx as usize) * 32;
            let class_type_idx = read_u32(self.data, off).unwrap_or(0);
            let Ok(cls_desc) = self.get_type_descriptor(class_type_idx) else {
                continue;
            };
            let cls_name = format_type_descriptor(&cls_desc);
            let class_data_off = read_u32(self.data, off + 24).unwrap_or(0);
            if class_data_off == 0 {
                out.push((cls_name, Vec::new()));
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

            let mut methods =
                Vec::with_capacity((direct_methods.saturating_add(virtual_methods)) as usize);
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
                    let Ok((_, params, ret, mname)) = self.get_method_ref(method_idx) else {
                        continue;
                    };
                    let sig = format!("{mname}({}):{ret}", params.join(","));
                    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
                    if code_off != 0 {
                        let base = code_off as usize;
                        if base + 16 <= self.data.len() {
                            let insns_size = read_u32(self.data, base + 12).unwrap_or(0) as usize;
                            let start = base + 16;
                            let end = start.saturating_add(insns_size.saturating_mul(2));
                            if end <= self.data.len() {
                                // Hash insns length + opcode bytes (masking pool indices so constant pool
                                // renumbering across builds doesn't cause false diffs on identical code!).
                                hash ^= insns_size as u64;
                                hash = hash.wrapping_mul(0x0100_0000_01b3);
                                for chunk in self.data[start..end].as_chunks::<2>().0 {
                                    hash ^= chunk[0] as u64;
                                    hash = hash.wrapping_mul(0x0100_0000_01b3);
                                }
                            }
                        }
                    }
                    methods.push((sig, hash));
                }
            }
            out.push((cls_name, methods));
        }
        out
    }
}

fn is_framework_or_std_class(cls: &str) -> bool {
    cls.starts_with("java.")
        || cls.starts_with("javax.")
        || cls.starts_with("kotlin.")
        || cls.starts_with("kotlinx.")
        || cls.starts_with("android.")
        || cls.starts_with("androidx.")
        || cls.starts_with("dalvik.")
        || cls.starts_with("sun.")
        || cls.starts_with("org.json.")
        || cls.starts_with("org.xml.")
        || cls.starts_with("org.w3c.")
        || cls.starts_with("com.android.internal.")
        || cls.ends_with(".R")
        || cls.contains(".R$")
}

fn is_dispatchable_callback_or_component_class(cls: &str) -> bool {
    if is_framework_or_std_class(cls) {
        return false;
    }
    if cls.contains('$') {
        if cls.ends_with("$Companion")
            || cls.ends_with("$Builder")
            || cls.ends_with("$Creator")
            || cls.ends_with("$DefaultImpls")
        {
            return false;
        }
        return true;
    }
    let simple = cls.rsplit('.').next().unwrap_or(cls);
    const SUFFIXES: &[&str] = &[
        "Listener",
        "Callback",
        "Runnable",
        "Callable",
        "Handler",
        "Thread",
        "Task",
        "Worker",
        "Observer",
        "Consumer",
        "Function",
        "Lambda",
        "Client",
        "Fragment",
        "Activity",
        "Service",
        "Receiver",
        "Provider",
        "Bridge",
        "Router",
        "Interceptor",
        "Filter",
        "Dispatcher",
        "Processor",
        "Action",
        "Command",
        "Job",
        "Controller",
        "Presenter",
        "ViewModel",
    ];
    SUFFIXES.iter().any(|s| simple.ends_with(s))
}

fn is_component_or_route_launch_call(class_desc: &str, method_name: &str) -> bool {
    if matches!(
        method_name,
        "setClass"
            | "setComponent"
            | "setClassName"
            | "startActivity"
            | "startActivityForResult"
            | "startActivities"
            | "startService"
            | "startForegroundService"
            | "bindService"
            | "sendBroadcast"
            | "sendOrderedBroadcast"
            | "instantiate"
            | "loadInto"
            | "addRoute"
            | "registerRoute"
            | "register"
            | "newInstance"
            | "getConstructor"
            | "getDeclaredConstructor"
            | "getMethod"
            | "getDeclaredMethod"
            | "forName"
            | "loadClass"
    ) {
        return true;
    }
    matches!(
        (class_desc, method_name),
        ("Landroid/content/Intent;", "<init>")
            | ("Landroid/content/ComponentName;", "<init>")
            | ("Ljava/util/Map;", "put")
            | ("Ljava/util/HashMap;", "put")
            | ("Ljava/util/concurrent/ConcurrentHashMap;", "put")
    )
}

fn is_reflection_or_classname_call(class_desc: &str, method_name: &str) -> bool {
    matches!(
        method_name,
        "forName" | "loadClass" | "setClassName" | "instantiate"
    ) || matches!(
        (class_desc, method_name),
        ("Landroid/content/ComponentName;", "<init>")
    )
}

fn looks_like_app_fqcn(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.len() < 7 || trimmed.len() > 180 || trimmed.contains([' ', '/', ':', '\n', '\r']) {
        return false;
    }
    if is_framework_or_std_class(trimmed) {
        return false;
    }
    let segs: Vec<&str> = trimmed.split('.').collect();
    if segs.len() < 3 {
        return false;
    }
    let last = segs[segs.len() - 1];
    if !last.as_bytes().first().is_some_and(u8::is_ascii_uppercase) {
        return false;
    }
    // Reject obvious URLs/domains (`.com`, `.cn`, `.net`, `.org`, `.io`) or file extensions
    let last_lower = last.to_ascii_lowercase();
    if matches!(
        last_lower.as_str(),
        "com" | "cn" | "net" | "org" | "io" | "xml" | "json" | "png" | "jpg" | "js" | "css" | "html"
    ) {
        return false;
    }
    segs.iter().all(|seg| {
        !seg.is_empty()
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
    })
}

fn looks_like_bytecode_route_path(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.len() < 4 || trimmed.len() > 120 || trimmed.contains([' ', '\n', '\r', '\t', '<', '>'])
    {
        return false;
    }
    if trimmed.starts_with('/') {
        let segs: Vec<&str> = trimmed.split('/').filter(|p| !p.is_empty()).collect();
        if segs.len() < 2 {
            return false;
        }
        // Filter out common filesystem paths (`/system/`, `/proc/`, `/data/`, `/sdcard/`, `/dev/`)
        if matches!(
            segs[0],
            "system" | "proc" | "data" | "sdcard" | "dev" | "etc" | "mnt" | "storage" | "vendor"
                | "sys" | "tmp" | "bin" | "lib" | "lib64" | "assets" | "res" | "META-INF"
        ) {
            return false;
        }
        return segs.iter().all(|seg| {
            !seg.is_empty()
                && seg.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':' | b'*')
                })
        });
    }
    if let Some((scheme, rest)) = trimmed.split_once("://") {
        let lower = scheme.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "http" | "https" | "file" | "content" | "data" | "ws" | "wss" | "ftp" | "mailto"
                | "tel" | "sms" | "geo" | "market" | "javascript" | "about"
        ) {
            return false;
        }
        return scheme.len() >= 2
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            && !rest.is_empty()
            && rest.len() <= 96;
    }
    false
}

