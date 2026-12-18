//! Tier 2 Arena-based lazy Dalvik-to-Java/Kotlin decompiler (`fe-decompiler-1.0`)
//! with Cytron SSA, bidirectional type-bounds inference, Post-Dominator control-flow structuring,
//! expression inlining, StringBuilder folding, Kotlin parameter-name recovery,
//! automatic import emission, and per-method complexity fuse.
//!
//! Architecture invariants (ARCHITECTURE.md Section 3.3):
//! - Never decompiles an entire APK upfront; operates strictly on a single requested class/method.
//! - Each method allocates a contiguous `IrArena` and drops it immediately upon emission.
//! - Pathological/obfuscated methods exceeding `DecompileBudget` trip the fuse and fall back
//!   gracefully to labeled Smali + CFG without crashing or blowing RSS.

mod dom;
mod generics;
mod ir;
mod kotlin_meta;
mod opt;
mod ssa;
mod structurer;
mod sugar;
#[cfg(test)]
mod tests;

pub use sugar::try_inline_anonymous_class;
use sugar::{
    SyntheticAccessor, detect_synthetic_accessor, fold_coroutine_state_machine,
    fold_hotpatch_boilerplate, rewrite_synthetic_accessor_calls,
};

use crate::dom::DomInfo;
use crate::generics::{
    ParsedMethodSignature, parse_class_signature, parse_field_signature, parse_method_signature,
};
use crate::ir::{
    IrArena, LiftContext, LiftedBlock, Stmt, alloc_unique_ident, format_class_display_safe,
    suggested_var_base,
};
use crate::kotlin_meta::KotlinClassMetadata;
use crate::opt::optimize_method_blocks;
use crate::structurer::{CoroutineDebugMeta, StructuredEmitter};
use dex_core::{
    ClassAnnotations, ClassOutline, ControlFlowGraph, DecodedAnnotation, DexError, DexFile,
    MethodCode, MethodOutline, RefKind,
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::time::Instant;

pub const ENGINE_VERSION: &str = "fe-decompiler-1.3";

/// Parses standard Kotlin `@kotlin.coroutines.jvm.internal.DebugMetadata` annotations
/// (`f = "File.kt"`, `l = {91, 95, ...}`, `n = {...}`, `s = {"L$0", "L$1", ...}`) to recover
/// original `.kt` suspend line numbers and human-readable names for spilled `L$N` fields.
fn extract_coroutine_debug_meta(anns: &[DecodedAnnotation]) -> Option<CoroutineDebugMeta> {
    let ann = anns
        .iter()
        .find(|a| a.type_name == "kotlin.coroutines.jvm.internal.DebugMetadata")?;
    let mut meta = CoroutineDebugMeta::default();
    let mut names: Vec<String> = Vec::new();
    let mut slots: Vec<String> = Vec::new();

    for (k, raw) in &ann.elements {
        match k.as_str() {
            "f" => {
                let unq = parse_quoted_strings(raw);
                if let Some(first) = unq.into_iter().next()
                    && !first.is_empty()
                {
                    meta.source_file = Some(first);
                }
            }
            "l" => {
                let inner = raw
                    .trim()
                    .strip_prefix('{')
                    .and_then(|s| s.strip_suffix('}'))
                    .unwrap_or(raw);
                for tok in inner.split(',') {
                    if let Ok(n) = tok.trim().parse::<u32>() {
                        meta.resume_lines.push(n);
                    }
                }
            }
            "n" => names = parse_quoted_strings(raw),
            "s" => slots = parse_quoted_strings(raw),
            _ => {}
        }
    }
    for (slot, name) in slots.into_iter().zip(names) {
        if !slot.is_empty() && !name.is_empty() {
            let list = meta.spilled_fields.entry(slot).or_default();
            if !list.contains(&name) {
                list.push(name);
            }
        }
    }
    if meta.source_file.is_none()
        && meta.resume_lines.is_empty()
        && meta.spilled_fields.is_empty()
    {
        None
    } else {
        Some(meta)
    }
}

fn parse_quoted_strings(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '"' {
            let mut s = String::new();
            while let Some(ch) = chars.next() {
                if ch == '\\' {
                    if let Some(esc) = chars.next() {
                        match esc {
                            'n' => s.push('\n'),
                            't' => s.push('\t'),
                            'r' => s.push('\r'),
                            '\\' => s.push('\\'),
                            '"' => s.push('"'),
                            other => s.push(other),
                        }
                    }
                } else if ch == '"' {
                    break;
                } else {
                    s.push(ch);
                }
            }
            out.push(s);
        }
    }
    out
}

fn is_default_zero_literal(val: &str) -> bool {
    matches!(
        val,
        "0" | "0L" | "0f" | "0.0f" | "0d" | "0.0d" | "false" | "null" | "'\\0'"
    )
}

#[derive(Debug, Clone, Copy)]
pub struct DecompileBudget {
    pub max_blocks: usize,
    pub max_insns: usize,
    pub max_ms: u64,
}

impl Default for DecompileBudget {
    fn default() -> Self {
        Self {
            max_blocks: 1024,
            max_insns: 8192,
            max_ms: 3000,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DecompiledMethod {
    pub canonical_id: String,
    pub name: String,
    pub code: String,
    pub fallback_to_smali: bool,
    pub fallback_reason: Option<String>,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DecompiledClass {
    pub class_id: String,
    pub class_name: String,
    pub engine_version: String,
    pub source_code: String,
    pub any_fallback: bool,
    pub fallback_methods: Vec<(String, String)>,
    pub elapsed_ms: u64,
}

/// Decompiles a single class (or a single filtered method) on demand using local arenas
/// with hotpatch boilerplate folding enabled by default.
pub fn decompile_class<F>(
    dex: &DexFile<'_>,
    outline: &ClassOutline,
    method_filter: Option<&str>,
    budget: DecompileBudget,
    renames: &BTreeMap<String, String>,
    comments: &BTreeMap<String, String>,
    resolve_res: F,
) -> DecompiledClass
where
    F: Fn(u32) -> Option<String>,
{
    decompile_class_with_full_options(
        dex,
        outline,
        method_filter,
        budget,
        renames,
        comments,
        DecompileOptions::default(),
        resolve_res,
    )
}

#[derive(Debug, Clone, Copy)]
pub struct DecompileOptions {
    pub strip_boilerplate: bool,
    pub fold_coroutines: bool,
}

impl Default for DecompileOptions {
    fn default() -> Self {
        Self {
            strip_boilerplate: true,
            fold_coroutines: false,
        }
    }
}

/// Decompiles a single class (or a single filtered method) with explicit control over
/// hotpatch boilerplate folding (`strip_boilerplate`).
#[allow(clippy::too_many_arguments)]
pub fn decompile_class_with_options<F>(
    dex: &DexFile<'_>,
    outline: &ClassOutline,
    method_filter: Option<&str>,
    budget: DecompileBudget,
    renames: &BTreeMap<String, String>,
    comments: &BTreeMap<String, String>,
    strip_boilerplate: bool,
    resolve_res: F,
) -> DecompiledClass
where
    F: Fn(u32) -> Option<String>,
{
    decompile_class_with_full_options(
        dex,
        outline,
        method_filter,
        budget,
        renames,
        comments,
        DecompileOptions {
            strip_boilerplate,
            fold_coroutines: false,
        },
        resolve_res,
    )
}

/// Decompiles a single class (or a single filtered method) with full control over hotpatch
/// boilerplate stripping and Kotlin coroutine state-machine folding.
#[allow(clippy::too_many_arguments)]
pub fn decompile_class_with_full_options<F>(
    dex: &DexFile<'_>,
    outline: &ClassOutline,
    method_filter: Option<&str>,
    budget: DecompileBudget,
    renames: &BTreeMap<String, String>,
    comments: &BTreeMap<String, String>,
    options: DecompileOptions,
    resolve_res: F,
) -> DecompiledClass
where
    F: Fn(u32) -> Option<String>,
{
    let started = Instant::now();
    let cur_pkg = outline.name.rsplit_once('.').map(|(p, _)| p).unwrap_or("");
    let mut imports: BTreeSet<String> = BTreeSet::new();

    // Decode DEX class/field/method/param annotations once per class in O(1) via `class_def_idx`
    let class_anns = if outline.class_def_idx != u32::MAX {
        dex.class_annotations(outline.class_def_idx)
    } else {
        dex.class_annotations_by_name(&outline.name)
    };

    // Decode selected method `code_item`s ONCE upfront so we can detect R8 same-simple-name
    // import collisions (`u91.e` vs `x72.e` vs `cur_pkg.e`) with zero double-decoding!
    let mut selected_methods: Vec<(&MethodOutline, Option<Result<MethodCode, DexError>>)> =
        Vec::with_capacity(outline.methods.len());
    for m in &outline.methods {
        if let Some(mf) = method_filter {
            let matches = m.canonical_id == mf
                || m.canonical_id.strip_prefix("method:") == Some(mf)
                || m.name == mf;
            if !matches {
                continue;
            }
        }
        let predecoded = m.code_off.map(|off| dex.decode_code_item_light(off));
        selected_methods.push((m, predecoded));
    }

    let colliding_names = compute_colliding_simple_names(
        dex,
        outline,
        &class_anns,
        &selected_methods,
    );

    let mut add_import = |full: &str| {
        let base = full.trim_end_matches("[]");
        if !base.contains('.') || (base.starts_with("java.lang.") && !base[10..].contains('.')) {
            return;
        }
        let simple = base.rsplit('.').next().unwrap_or(base);
        if colliding_names.contains(simple) {
            return;
        }
        let target_pkg = base.rsplit_once('.').map(|(p, _)| p).unwrap_or("");
        if target_pkg != cur_pkg && !base.contains('$') {
            imports.insert(base.to_string());
        }
    };

    if let Some(sup) = &outline.super_class
        && sup != "java.lang.Object"
    {
        add_import(sup);
    }
    for iface in &outline.interfaces {
        add_import(iface);
    }
    for f in &outline.fields {
        add_import(&f.field_type);
    }
    for m in &outline.methods {
        add_import(&m.return_type);
        for p in &m.params {
            add_import(p);
        }
    }

    let simple_orig = outline.name.rsplit('.').next().unwrap_or(&outline.name);
    let display_class_name = renames
        .get(&outline.canonical_id)
        .cloned()
        .unwrap_or_else(|| simple_orig.to_string());

    for ann in &class_anns.class_annotations {
        if !ann.is_internal_metadata() {
            add_import(&ann.type_name);
        }
    }
    for list in class_anns.field_annotations.values() {
        for ann in list {
            if !ann.is_internal_metadata() {
                add_import(&ann.type_name);
            }
        }
    }
    for list in class_anns.method_annotations.values() {
        for ann in list {
            if !ann.is_internal_metadata() {
                add_import(&ann.type_name);
            }
        }
    }
    for plist in class_anns.param_annotations.values() {
        for list in plist {
            for ann in list {
                if !ann.is_internal_metadata() {
                    add_import(&ann.type_name);
                }
            }
        }
    }

    // Render class body first so we can merge all method-body imports into the top import block!
    let mut body_out = String::with_capacity(
        outline.methods.len().saturating_mul(256) + outline.fields.len().saturating_mul(64) + 256,
    );

    if let Some(note) = comments.get(&outline.canonical_id) {
        for line in note.lines() {
            body_out.push_str(&format!("// [note] {line}\n"));
        }
    }
    if renames.contains_key(&outline.canonical_id) {
        body_out.push_str(&format!("// [renamed from {}]\n", outline.name));
    }
    // Extract generic class signature (`dalvik.annotation.Signature`) & Kotlin `@Metadata` role hint
    let class_generic_sig = class_anns
        .class_annotations
        .iter()
        .find_map(DecodedAnnotation::extract_signature_string)
        .and_then(|raw| parse_class_signature(&raw));
    if let Some(ref gs) = class_generic_sig {
        for imp in &gs.imports {
            add_import(imp);
        }
    }
    let kotlin_meta = KotlinClassMetadata::from_annotations(&class_anns.class_annotations);
    let coroutine_meta = extract_coroutine_debug_meta(&class_anns.class_annotations);
    if outline.name.contains("$$ExternalSyntheticLambda") || outline.name.contains("-$Lambda$") {
        body_out.push_str("// [D8/R8 synthetic lambda]\n");
    } else if outline
        .super_class
        .as_deref()
        .is_some_and(|s| s.ends_with("SuspendLambda") || s.ends_with("ContinuationImpl"))
    {
        body_out.push_str("// [Kotlin coroutine state machine]\n");
    }
    if let Some(ref km) = kotlin_meta {
        body_out.push_str(&format!("{}\n", km.format_header_comment()));
    }

    for ann in &class_anns.class_annotations {
        if !ann.is_internal_metadata() {
            body_out.push_str(&format!("{}\n", ann.format_java()));
        }
    }

    let mut header_mods: Vec<&str> = outline
        .access_flags
        .iter()
        .filter(|f| {
            !matches!(
                f.as_str(),
                "interface" | "enum" | "annotation" | "synthetic"
            )
        })
        .map(String::as_str)
        .collect();
    let kind_kw = if outline.access_flags.iter().any(|f| f == "interface") {
        "interface"
    } else if outline.access_flags.iter().any(|f| f == "enum") {
        "enum"
    } else {
        "class"
    };
    if header_mods.is_empty() {
        header_mods.push("public");
    }

    let class_tparams = class_generic_sig
        .as_ref()
        .and_then(|g| g.type_params.as_deref())
        .unwrap_or("");
    body_out.push_str(&format!(
        "{} {kind_kw} {display_class_name}{class_tparams}",
        header_mods.join(" ")
    ));
    if let Some(sup) = &outline.super_class
        && sup != "java.lang.Object"
        && !(kind_kw == "enum" && sup == "java.lang.Enum")
    {
        let sup_disp = class_generic_sig
            .as_ref()
            .and_then(|g| g.super_class.clone())
            .filter(|s| s != "Object")
            .unwrap_or_else(|| {
                renames
                    .get(&format!("class:{sup}"))
                    .cloned()
                    .unwrap_or_else(|| format_class_display_safe(sup, cur_pkg, &colliding_names))
            });
        body_out.push_str(&format!(" extends {sup_disp}"));
    }
    if !outline.interfaces.is_empty() {
        let ifaces: Vec<String> = if let Some(ref g) = class_generic_sig
            && g.interfaces.len() == outline.interfaces.len()
        {
            g.interfaces.clone()
        } else {
            outline
                .interfaces
                .iter()
                .map(|i| {
                    renames
                        .get(&format!("class:{i}"))
                        .cloned()
                        .unwrap_or_else(|| format_class_display_safe(i, cur_pkg, &colliding_names))
                })
                .collect()
        };
        body_out.push_str(&format!(" implements {}", ifaces.join(", ")));
    }
    body_out.push_str(" {\n");

    let mut field_generics: HashMap<String, String> = HashMap::new();
    for f in &outline.fields {
        let fname = renames
            .get(&f.canonical_id)
            .cloned()
            .unwrap_or_else(|| f.name.clone());
        if let Some(fanns) = class_anns.field_annotations.get(&f.canonical_id)
            && let Some((gen_ty, _)) = fanns
                .iter()
                .find_map(DecodedAnnotation::extract_signature_string)
                .and_then(|s| parse_field_signature(&s))
            && gen_ty.contains('<')
        {
            field_generics.insert(fname.clone(), gen_ty.clone());
            field_generics.insert(format!("this.{fname}"), gen_ty);
        } else if f.field_type.ends_with("[]") {
            let short_arr = format_class_display_safe(&f.field_type, cur_pkg, &colliding_names);
            field_generics.insert(fname.clone(), short_arr.clone());
            field_generics.insert(format!("this.{fname}"), short_arr);
        }
    }

    if method_filter.is_none() && !outline.fields.is_empty() {
        // For `enum` classes, render enum constant fields first as clean `CONST_A, CONST_B;`
        let mut enum_consts = Vec::new();
        let mut regular_fields = Vec::new();
        for f in &outline.fields {
            if kind_kw == "enum"
                && f.field_type == outline.name
                && f.access_flags.iter().any(|fl| fl == "static")
                && f.access_flags.iter().any(|fl| fl == "final")
                && f.access_flags.iter().any(|fl| fl == "enum")
            {
                enum_consts.push(f.name.clone());
            } else {
                regular_fields.push(f);
            }
        }
        if !enum_consts.is_empty() {
            body_out.push_str(&format!("    {};\n\n", enum_consts.join(",\n    ")));
        }
        for f in regular_fields {
            if let Some(note) = comments.get(&f.canonical_id) {
                body_out.push_str(&format!("    // [note] {note}\n"));
            }
            let mut field_type_display =
                format_class_display_safe(&f.field_type, cur_pkg, &colliding_names);
            if let Some(fanns) = class_anns.field_annotations.get(&f.canonical_id) {
                if let Some((gen_ty, gen_imps)) = fanns
                    .iter()
                    .find_map(DecodedAnnotation::extract_signature_string)
                    .and_then(|s| parse_field_signature(&s))
                {
                    field_type_display = gen_ty;
                    for imp in gen_imps {
                        add_import(&imp);
                    }
                }
                for ann in fanns {
                    if !ann.is_internal_metadata() {
                        body_out.push_str(&format!("    {}\n", ann.format_java()));
                    }
                }
            }
            let fname = renames
                .get(&f.canonical_id)
                .cloned()
                .unwrap_or_else(|| f.name.clone());
            let mods = f.access_flags.join(" ");
            let prefix = if mods.is_empty() {
                String::new()
            } else {
                format!("{mods} ")
            };
            let is_final = f.access_flags.iter().any(|fl| fl == "final");
            let init_suffix = match f.initial_value.as_deref() {
                Some(val) if is_final || !is_default_zero_literal(val) => {
                    let res_note = if f.field_type == "int"
                        && let Ok(iv) = val.parse::<i32>()
                        && (iv as u32) >= 0x7f00_0000
                        && let Some(r) = resolve_res(iv as u32)
                    {
                        format!(" /* {r} */")
                    } else {
                        String::new()
                    };
                    format!(" = {val}{res_note}")
                }
                _ => String::new(),
            };
            let spilled_comment = coroutine_meta
                .as_ref()
                .and_then(|cm| cm.spilled_fields.get(&f.name))
                .map(|names| format!(" // coroutine local: {}", names.join(" / ")))
                .unwrap_or_default();
            body_out.push_str(&format!(
                "    {prefix}{field_type_display} {fname}{init_suffix};{spilled_comment}\n"
            ));
        }
        body_out.push('\n');
    }

    let mut fallback_methods = Vec::new();
    let mut synthetic_accessors: Vec<(String, SyntheticAccessor)> = Vec::new();
    for (m, predecoded_code) in selected_methods {
        let (dm, method_imports) = decompile_single_method_with_imports(
            dex,
            &outline.name,
            &display_class_name,
            m,
            predecoded_code,
            &class_anns,
            kotlin_meta.as_ref(),
            coroutine_meta.as_ref(),
            &field_generics,
            &colliding_names,
            budget,
            renames,
            comments,
            options,
            &resolve_res,
        );
        imports.extend(method_imports);
        if dm.fallback_to_smali {
            fallback_methods.push((
                dm.canonical_id.clone(),
                dm.fallback_reason
                    .unwrap_or_else(|| "complexity budget exceeded".into()),
            ));
        }
        // Detect compiler-generated `static synthetic access$NNN(...)` bridge methods for JADX-style inlining
        if method_filter.is_none()
            && !dm.fallback_to_smali
            && m.name.starts_with("access$")
            && m.access_flags.iter().any(|f| f == "static")
            && let Some(acc) = detect_synthetic_accessor(&m.name, m.params.len(), &dm.code)
        {
            synthetic_accessors.push((m.name.clone(), acc));
            continue;
        }
        body_out.push_str(&dm.code);
        body_out.push('\n');
    }

    body_out.push_str("}\n");

    if !synthetic_accessors.is_empty() {
        body_out = rewrite_synthetic_accessor_calls(&body_out, &display_class_name, &synthetic_accessors);
    }

    let mut out = String::with_capacity(body_out.len() + imports.len() * 32 + 64);
    if !cur_pkg.is_empty() {
        out.push_str(&format!("package {cur_pkg};\n\n"));
    }
    if !imports.is_empty() {
        for imp in &imports {
            out.push_str(&format!("import {imp};\n"));
        }
        out.push('\n');
    }
    out.push_str(&body_out);

    // Apply per-line user comments (`line:{class_name}#{1-based line}`) inline so line numbers never shift!
    if !comments.is_empty() {
        let line_prefix = format!("line:{}#", outline.name);
        let mut line_notes: HashMap<usize, String> = HashMap::new();
        for (k, v) in comments {
            if let Some(rest) = k.strip_prefix(&line_prefix)
                && let Ok(ln) = rest.parse::<usize>()
                && ln >= 1
            {
                line_notes.insert(ln, v.replace('\n', " "));
            }
        }
        if !line_notes.is_empty() {
            let annotated: Vec<String> = out
                .lines()
                .enumerate()
                .map(|(i, line)| {
                    if let Some(note) = line_notes.get(&(i + 1)) {
                        format!("{line} // [note] {note}")
                    } else {
                        line.to_string()
                    }
                })
                .collect();
            out = annotated.join("\n") + "\n";
        }
    }

    DecompiledClass {
        class_id: outline.canonical_id.clone(),
        class_name: outline.name.clone(),
        engine_version: ENGINE_VERSION.to_string(),
        source_code: out,
        any_fallback: !fallback_methods.is_empty(),
        fallback_methods,
        elapsed_ms: started.elapsed().as_millis() as u64,
    }
}

pub fn decompile_single_method<F>(
    dex: &DexFile<'_>,
    class_display_name: &str,
    method: &MethodOutline,
    budget: DecompileBudget,
    renames: &BTreeMap<String, String>,
    comments: &BTreeMap<String, String>,
    resolve_res: &F,
) -> DecompiledMethod
where
    F: Fn(u32) -> Option<String>,
{
    let empty_anns = ClassAnnotations::default();
    let empty_field_generics = HashMap::new();
    let empty_colliding = HashSet::new();
    decompile_single_method_with_imports(
        dex,
        class_display_name,
        class_display_name,
        method,
        None,
        &empty_anns,
        None,
        None,
        &empty_field_generics,
        &empty_colliding,
        budget,
        renames,
        comments,
        DecompileOptions::default(),
        resolve_res,
    )
    .0
}

#[allow(clippy::too_many_arguments)]
fn decompile_single_method_with_imports<F>(
    dex: &DexFile<'_>,
    class_full_name: &str,
    class_display_name: &str,
    method: &MethodOutline,
    predecoded_code: Option<Result<MethodCode, DexError>>,
    class_anns: &ClassAnnotations,
    kotlin_meta: Option<&KotlinClassMetadata>,
    coroutine_meta: Option<&CoroutineDebugMeta>,
    field_generics: &HashMap<String, String>,
    colliding_names: &HashSet<String>,
    budget: DecompileBudget,
    renames: &BTreeMap<String, String>,
    comments: &BTreeMap<String, String>,
    options: DecompileOptions,
    resolve_res: &F,
) -> (DecompiledMethod, BTreeSet<String>)
where
    F: Fn(u32) -> Option<String>,
{
    let started = Instant::now();
    let cur_pkg = class_full_name.rsplit_once('.').map(|(p, _)| p).unwrap_or("");
    let mut out = String::new();

    if let Some(note) = comments.get(&method.canonical_id) {
        for line in note.lines() {
            out.push_str(&format!("    // [note] {line}\n"));
        }
    }
    if let Some(manns) = class_anns.method_annotations.get(&method.canonical_id) {
        for ann in manns {
            if !ann.is_internal_metadata() {
                out.push_str(&format!("    {}\n", ann.format_java()));
            }
        }
    }

    let method_generic_sig = class_anns
        .method_annotations
        .get(&method.canonical_id)
        .and_then(|anns| {
            anns.iter()
                .find_map(DecodedAnnotation::extract_signature_string)
                .and_then(|s| parse_method_signature(&s))
        });

    let param_anns = class_anns.param_annotations.get(&method.canonical_id);
    let make_default_sig = || {
        let mut used = BTreeSet::new();
        used.insert("this".to_string());
        let kotlin_pnames: Option<Vec<String>> = kotlin_meta
            .and_then(|km| km.method_params.get(&method.name))
            .filter(|ps| ps.len() == method.params.len())
            .map(|ps| ps.iter().map(|p| p.name.clone()).collect());
        let default_pnames: Vec<String> = method
            .params
            .iter()
            .enumerate()
            .map(|(i, pty)| {
                if let Some(custom) = renames
                    .get(&format!("param:{}#{i}", method.canonical_id))
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                {
                    used.insert(custom.to_string());
                    return custom.to_string();
                }
                if let Some(kp) = kotlin_pnames
                    .as_ref()
                    .and_then(|v| v.get(i))
                    .filter(|n| !n.is_empty())
                {
                    return alloc_unique_ident(kp, &mut used);
                }
                let short_ty = format_class_display_safe(pty, cur_pkg, colliding_names);
                let base = suggested_var_base(&short_ty);
                if base == "v" {
                    alloc_unique_ident(&format!("p{i}"), &mut used)
                } else {
                    alloc_unique_ident(&base, &mut used)
                }
            })
            .collect();
        format_method_signature(
            class_display_name,
            cur_pkg,
            method,
            renames,
            colliding_names,
            &default_pnames,
            param_anns,
            method_generic_sig.as_ref(),
        )
    };

    let Some(code_off) = method.code_off else {
        let default_sig = make_default_sig();
        out.push_str(&format!("    {default_sig};\n"));
        return (
            DecompiledMethod {
                canonical_id: method.canonical_id.clone(),
                name: method.name.clone(),
                code: out,
                fallback_to_smali: false,
                fallback_reason: None,
                elapsed_ms: started.elapsed().as_millis() as u64,
            },
            method_generic_sig.map(|g| g.imports).unwrap_or_default(),
        );
    };

    let code = match predecoded_code.unwrap_or_else(|| dex.decode_code_item_light(code_off)) {
        Ok(c) => c,
        Err(err) => {
            let default_sig = make_default_sig();
            out.push_str(&format!(
                "    {default_sig} {{\n        // [FE decompile_fallback: bytecode decode error: {err}]\n    }}\n"
            ));
            return (
                DecompiledMethod {
                    canonical_id: method.canonical_id.clone(),
                    name: method.name.clone(),
                    code: out,
                    fallback_to_smali: true,
                    fallback_reason: Some(format!("bytecode decode error: {err}")),
                    elapsed_ms: started.elapsed().as_millis() as u64,
                },
                BTreeSet::new(),
            );
        }
    };

    // Complexity Fuse Check #1: instruction count budget
    if code.insns.len() > budget.max_insns {
        let default_sig = make_default_sig();
        let reason = format!(
            "instruction count {} exceeds budget {}",
            code.insns.len(),
            budget.max_insns
        );
        let smali = dex.render_smali(&code, resolve_res);
        out.push_str(&render_smali_fallback(&default_sig, &reason, &smali));
        return (
            DecompiledMethod {
                canonical_id: method.canonical_id.clone(),
                name: method.name.clone(),
                code: out,
                fallback_to_smali: true,
                fallback_reason: Some(reason),
                elapsed_ms: started.elapsed().as_millis() as u64,
            },
            BTreeSet::new(),
        );
    }

    let mut cfg = ControlFlowGraph::build(&code);

    // Complexity Fuse Check #2: basic block budget
    if cfg.blocks.len() > budget.max_blocks {
        let default_sig = make_default_sig();
        let reason = format!(
            "CFG block count {} exceeds budget {}",
            cfg.blocks.len(),
            budget.max_blocks
        );
        let smali = dex.render_smali(&code, resolve_res);
        out.push_str(&render_smali_fallback(&default_sig, &reason, &smali));
        return (
            DecompiledMethod {
                canonical_id: method.canonical_id.clone(),
                name: method.name.clone(),
                code: out,
                fallback_to_smali: true,
                fallback_reason: Some(reason),
                elapsed_ms: started.elapsed().as_millis() as u64,
            },
            BTreeSet::new(),
        );
    }

    let dom = DomInfo::compute(&cfg);

    // Identify blocks inside any natural loop so register names remain stable across back-edges.
    let mut loop_blocks: HashSet<usize> = HashSet::new();
    for b in &cfg.blocks {
        if let Some(body) = dom.loop_body_for_header(b.id) {
            loop_blocks.extend(body.iter().copied());
        }
    }

    // Local Arena allocated ONLY for this single method and dropped at function return!
    let debug_info = dex.decode_debug_info(code_off);
    let kotlin_pnames: Option<Vec<String>> = kotlin_meta
        .and_then(|km| km.method_params.get(&method.name))
        .filter(|ps| ps.len() == method.params.len())
        .map(|ps| ps.iter().map(|p| p.name.clone()).collect());
    let mut arena = IrArena::with_capacity(code.insns.len().saturating_mul(2));
    let mut lift_ctx = LiftContext::new(
        dex,
        class_full_name,
        method,
        &code,
        resolve_res,
        renames,
        colliding_names,
        debug_info.as_ref(),
        kotlin_pnames.as_deref(),
    );
    let recovered_pnames = lift_ctx.ordered_param_names();
    let sig_line = format_method_signature(
        class_display_name,
        cur_pkg,
        method,
        renames,
        colliding_names,
        &recovered_pnames,
        param_anns,
        method_generic_sig.as_ref(),
    );
    let param_set: HashSet<String> = lift_ctx
        .param_names
        .values()
        .map(|(n, _)| n.clone())
        .collect();
    let param_types: HashMap<String, String> = lift_ctx
        .param_names
        .values()
        .map(|(n, ty)| (n.clone(), ty.clone()))
        .collect();

    let mut lifted_blocks: Vec<LiftedBlock> = if cfg.blocks.len() == 1 {
        // Fast-path: single basic block needs zero reg-state snapshotting/cloning or RPO deduplication.
        let in_loop = loop_blocks.contains(&0);
        let is_leaf_exit =
            cfg.blocks[0].succs.is_empty() && cfg.blocks[0].exception_succs.is_empty();
        vec![lift_ctx.lift_block(&mut arena, &cfg.blocks[0].insn_indices, in_loop, is_leaf_exit)]
    } else {
        // Lift blocks in dominator-tree order (`rpo` guarantees `idom(b)` is always lifted before `b`),
        // initializing each block's register types from its immediate dominator's exit state.
        let entry_types = lift_ctx.snapshot_reg_types();
        let mut exit_types: Vec<Option<HashMap<u16, String>>> = vec![None; cfg.blocks.len()];
        let mut lifted_slots: Vec<Option<LiftedBlock>> = vec![None; cfg.blocks.len()];

        let mut visit_order: Vec<usize> = dom.rpo.clone();
        if visit_order.len() < cfg.blocks.len() {
            let mut in_rpo = vec![false; cfg.blocks.len()];
            for &id in &visit_order {
                in_rpo[id] = true;
            }
            for b in &cfg.blocks {
                if !in_rpo[b.id] {
                    visit_order.push(b.id);
                }
            }
        }

        for (step_idx, bid) in visit_order.into_iter().enumerate() {
            if step_idx > 0
                && (step_idx & 7) == 0
                && started.elapsed().as_millis() as u64 > budget.max_ms
            {
                let reason = format!("decompile wall-clock exceeded {}ms fuse", budget.max_ms);
                let smali = dex.render_smali(&code, resolve_res);
                out.push_str(&render_smali_fallback(&sig_line, &reason, &smali));
                return (
                    DecompiledMethod {
                        canonical_id: method.canonical_id.clone(),
                        name: method.name.clone(),
                        code: out,
                        fallback_to_smali: true,
                        fallback_reason: Some(reason),
                        elapsed_ms: started.elapsed().as_millis() as u64,
                    },
                    BTreeSet::new(),
                );
            }
            let parent_types = dom
                .idom
                .get(bid)
                .copied()
                .flatten()
                .filter(|&p| p != bid)
                .and_then(|p| exit_types.get(p).and_then(|s| s.as_ref()))
                .unwrap_or(&entry_types);
            lift_ctx.restore_reg_types(parent_types);
            let in_loop = loop_blocks.contains(&bid);
            let is_leaf_exit =
                cfg.blocks[bid].succs.is_empty() && cfg.blocks[bid].exception_succs.is_empty();
            let blk = lift_ctx.lift_block(
                &mut arena,
                &cfg.blocks[bid].insn_indices,
                in_loop,
                is_leaf_exit,
            );
            if !dom.dom_children[bid].is_empty() {
                exit_types[bid] = Some(lift_ctx.snapshot_reg_types());
            }
            lifted_slots[bid] = Some(blk);
        }

        lifted_slots
            .into_iter()
            .map(|slot| {
                slot.unwrap_or(LiftedBlock {
                    stmts: Vec::new(),
                    terminator: crate::ir::Terminator::Return,
                })
            })
            .collect()
    };

    let short_return_type = lift_ctx.fmt_type(&method.return_type);
    let mut method_imports = lift_ctx.imports;
    let mut method_generics = field_generics.clone();
    for (pname, pty) in &param_types {
        if pty.ends_with("[]") {
            method_generics.insert(pname.clone(), pty.clone());
        }
    }
    if let Some(g) = method_generic_sig {
        for (pname, gty) in recovered_pnames.iter().zip(g.param_types.iter()) {
            if gty.contains('<') || gty.ends_with("[]") {
                method_generics.insert(pname.clone(), gty.clone());
            }
        }
        method_imports.extend(g.imports);
    }

    // Run `fe-decompiler-1.1` Cytron SSA + Phi + Bidirectional Type-Bounds Inference + Coalescing
    let _ssa_var_types = ssa::run_ssa_and_type_inference(
        &cfg,
        &dom,
        &mut arena,
        &mut lifted_blocks,
        &lift_ctx.param_names,
        &lift_ctx.debug_locals,
        &short_return_type,
    );

    // Run optimization pipeline + recompute Dominators/Post-Dominators ONLY if CFG edges changed
    let cfg_changed = optimize_method_blocks(
        &mut cfg,
        &dom,
        &mut arena,
        &mut lifted_blocks,
        &short_return_type,
        &param_types,
    );
    let dom = if cfg_changed {
        DomInfo::compute(&cfg)
    } else {
        dom
    };
    if !renames.is_empty() {
        let local_prefix = format!("local:{}#", method.canonical_id);
        let mut local_map: HashMap<String, String> = HashMap::new();
        for (k, v) in renames {
            if let Some(orig) = k.strip_prefix(&local_prefix)
                && !v.trim().is_empty()
            {
                local_map.insert(orig.to_string(), v.trim().to_string());
            }
        }
        if !local_map.is_empty() {
            arena.apply_local_renames(&local_map);
            for blk in &mut lifted_blocks {
                for stmt in &mut blk.stmts {
                    match stmt {
                        Stmt::Assign { dst_name, .. }
                        | Stmt::CompoundAssign { dst_name, .. }
                        | Stmt::IncDec { dst_name, .. }
                        | Stmt::CatchBind { dst_name } => {
                            if let Some(alias) = local_map.get(dst_name) {
                                *dst_name = alias.clone();
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    let is_void = method.return_type == "void";
    let is_coroutine_suspend = method.name == "invokeSuspend";
    let raw_body = StructuredEmitter::emit(
        &cfg,
        &dom,
        &code,
        &arena,
        &lifted_blocks,
        &param_set,
        is_void,
        is_coroutine_suspend,
        coroutine_meta,
        &method_generics,
    );
    let mut body = if options.strip_boilerplate {
        fold_hotpatch_boilerplate(raw_body)
    } else {
        raw_body
    };
    if options.fold_coroutines && is_coroutine_suspend {
        body = fold_coroutine_state_machine(body);
    }
    let _arena_nodes = arena.node_count();

    out.push_str(&format!("    {sig_line} {{\n"));
    out.push_str(&body);
    out.push_str("    }\n");

    (
        DecompiledMethod {
            canonical_id: method.canonical_id.clone(),
            name: method.name.clone(),
            code: out,
            fallback_to_smali: false,
            fallback_reason: None,
            elapsed_ms: started.elapsed().as_millis() as u64,
        },
        method_imports,
    )
}


#[allow(clippy::too_many_arguments)]
fn format_method_signature(
    class_display_name: &str,
    cur_pkg: &str,
    method: &MethodOutline,
    renames: &BTreeMap<String, String>,
    colliding_names: &HashSet<String>,
    param_names: &[String],
    param_anns: Option<&Vec<Vec<DecodedAnnotation>>>,
    generic_sig: Option<&ParsedMethodSignature>,
) -> String {
    let mods: Vec<&str> = method
        .access_flags
        .iter()
        .filter(|f| {
            !matches!(
                f.as_str(),
                "constructor" | "declared_synchronized" | "synthetic" | "bridge"
            )
        })
        .map(String::as_str)
        .collect();
    let use_generic_params =
        generic_sig.is_some_and(|g| g.param_types.len() == method.params.len());
    let params: Vec<String> = method
        .params
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let pname = param_names.get(i).map(String::as_str).unwrap_or("arg");
            let ann_prefix = param_anns
                .and_then(|all| all.get(i))
                .map(|list| {
                    list.iter()
                        .filter(|a| !a.is_internal_metadata())
                        .map(DecodedAnnotation::format_java)
                        .collect::<Vec<_>>()
                        .join(" ")
                })
                .filter(|s| !s.is_empty())
                .map(|s| format!("{s} "))
                .unwrap_or_default();
            let pty = match generic_sig {
                Some(gs) if use_generic_params => gs.param_types[i].clone(),
                _ => format_class_display_safe(p, cur_pkg, colliding_names),
            };
            format!("{ann_prefix}{pty} {pname}")
        })
        .collect();

    let mod_prefix = if mods.is_empty() {
        String::new()
    } else {
        format!("{} ", mods.join(" "))
    };
    let tparam_prefix = generic_sig
        .and_then(|g| g.type_params.as_deref())
        .map(|tp| format!("{tp} "))
        .unwrap_or_default();

    if method.name == "<init>" {
        format!(
            "{mod_prefix}{tparam_prefix}{class_display_name}({})",
            params.join(", ")
        )
    } else if method.name == "<clinit>" {
        "static".to_string()
    } else {
        let mname = renames
            .get(&method.canonical_id)
            .cloned()
            .unwrap_or_else(|| method.name.clone());
        let ret_ty = generic_sig
            .map(|g| g.return_type.clone())
            .unwrap_or_else(|| format_class_display_safe(&method.return_type, cur_pkg, colliding_names));
        format!(
            "{mod_prefix}{tparam_prefix}{ret_ty} {mname}({})",
            params.join(", ")
        )
    }
}

/// Detects all Java simple class names (`e`, `a`, `Builder`, etc.) that map to 2+ distinct
/// fully-qualified types within this compilation unit (e.g. `u91.e` vs `x72.e`, or `cur_pkg.e`
/// vs foreign `u91.e`). Colliding types are never imported and always emitted as FQCNs.
fn compute_colliding_simple_names(
    dex: &DexFile<'_>,
    outline: &ClassOutline,
    class_anns: &ClassAnnotations,
    methods: &[(&MethodOutline, Option<Result<MethodCode, DexError>>)],
) -> HashSet<String> {
    let mut first_seen: HashMap<String, String> = HashMap::new();
    let mut colliding: HashSet<String> = HashSet::new();

    let mut register_dotted = |full: &str| {
        let base = full.trim_end_matches("[]");
        if !base.contains('.') || base.contains('$') {
            return;
        }
        let simple = base.rsplit('.').next().unwrap_or(base);
        if simple.is_empty() || colliding.contains(simple) {
            return;
        }
        match first_seen.get(simple) {
            None => {
                first_seen.insert(simple.to_string(), base.to_string());
            }
            Some(prev) if prev != base => {
                colliding.insert(simple.to_string());
            }
            _ => {}
        }
    };

    register_dotted(&outline.name);
    if let Some(sup) = &outline.super_class {
        register_dotted(sup);
    }
    for iface in &outline.interfaces {
        register_dotted(iface);
    }
    for f in &outline.fields {
        register_dotted(&f.field_type);
    }
    for m in &outline.methods {
        register_dotted(&m.return_type);
        for p in &m.params {
            register_dotted(p);
        }
    }
    for ann in &class_anns.class_annotations {
        if !ann.is_internal_metadata() {
            register_dotted(&ann.type_name);
        }
    }
    for list in class_anns.field_annotations.values() {
        for ann in list {
            if !ann.is_internal_metadata() {
                register_dotted(&ann.type_name);
            }
        }
    }
    for list in class_anns.method_annotations.values() {
        for ann in list {
            if !ann.is_internal_metadata() {
                register_dotted(&ann.type_name);
            }
        }
    }

    let mut register_desc_bytes = |raw: &[u8]| {
        let mut s = raw;
        while let Some(rest) = s.strip_prefix(b"[") {
            s = rest;
        }
        let Some(inner) = s.strip_prefix(b"L").and_then(|x| x.strip_suffix(b";")) else {
            return;
        };
        if inner.contains(&b'$') {
            return;
        }
        let Some(slash_pos) = inner.iter().rposition(|&b| b == b'/') else {
            return;
        };
        let Ok(simple) = std::str::from_utf8(&inner[(slash_pos + 1)..]) else {
            return;
        };
        if simple.is_empty() || colliding.contains(simple) {
            return;
        }
        let Ok(inner_str) = std::str::from_utf8(inner) else {
            return;
        };
        let dotted = inner_str.replace('/', ".");
        match first_seen.get(simple) {
            None => {
                first_seen.insert(simple.to_string(), dotted);
            }
            Some(prev) if prev != &dotted => {
                colliding.insert(simple.to_string());
            }
            _ => {}
        }
    };

    for (_, code_opt) in methods {
        if let Some(Ok(code)) = code_opt {
            for insn in &code.insns {
                let (Some(kind), Some(idx)) = (insn.ref_kind, insn.ref_index) else {
                    continue;
                };
                match kind {
                    RefKind::Type => {
                        if let Some(b) = dex.get_type_descriptor_bytes(idx) {
                            register_desc_bytes(b);
                        }
                    }
                    RefKind::Field => {
                        if let Some((cidx, tidx)) = dex.get_field_id_indices(idx) {
                            if let Some(b) = dex.get_type_descriptor_bytes(cidx) {
                                register_desc_bytes(b);
                            }
                            if let Some(b) = dex.get_type_descriptor_bytes(tidx) {
                                register_desc_bytes(b);
                            }
                        }
                    }
                    RefKind::Method => {
                        if let Some((cidx, _)) = dex.get_method_id_indices(idx)
                            && let Some(b) = dex.get_type_descriptor_bytes(cidx)
                        {
                            register_desc_bytes(b);
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    colliding
}

fn render_smali_fallback(sig_line: &str, reason: &str, smali: &str) -> String {
    let mut out = format!(
        "    {sig_line} {{\n        // [FE decompile_fallback: {reason}]\n        /* Smali fallback:\n"
    );
    for line in smali.lines() {
        out.push_str("        ");
        out.push_str(line);
        out.push('\n');
    }
    out.push_str("        */\n    }\n");
    out
}

