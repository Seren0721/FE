//! Human-readable terminal text formatters (`-t` / `--format text`) for all FE CLI commands.

use apk_container::{SignSummary, SignatureReport};
use query_engine::{
    AnnotateResponse, ApkDiffReport, ApkSizeReport, AppIntelligenceReport, ArscPatchResult,
    AutoDecodeReport, CachePruneReport, CacheSummary, CallGraphResult, CipherResult,
    ClassOutlineData, ClassSourceDiff, ClassesPage, DecompileResponse, DecryptedStringsResponse,
    DeobfSummary,
    DexDumpResponse, DisasmResponse, ExportSummary, Il2CppMetadataResponse, IndexBuildStats,
    InspectSummary, ManifestData, NativeFunctionDisasm, NativeFunctionsReport, NativeResponse,
    QueryError, RecentProjectEntry, RepackWorkflowResult, ResourceResponse, ResponseEnvelope,
    SearchResponse,
    SecurityAuditReport, SmaliAssembleResult, StringsBrowserResponse, TypeHierarchyResponse,
    XRefResponse, XmlCompileResult, render_intel_markdown,
};
use serde::Serialize;

fn fmt_opt_display<T: std::fmt::Display>(v: Option<T>) -> String {
    match v {
        Some(x) => x.to_string(),
        None => "-".into(),
    }
}

fn fmt_human_bytes(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.1} MB ({bytes} bytes)", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KB ({bytes} bytes)", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} bytes")
    }
}

pub(crate) fn format_inspect_text(env: &ResponseEnvelope<InspectSummary>) -> String {
    let d = &env.data;
    let mut out = String::new();
    out.push_str(&format!(
        "APK: {} ({})\n",
        d.canonical_apk_id,
        fmt_human_bytes(d.file_size)
    ));
    out.push_str(&format!("SHA-256: {}\n", env.apk_sha256));
    out.push_str(&format!(
        "ZIP 条目: {} | APK 签名块 v2/v3: {}\n",
        d.entry_count, d.has_apk_sig_block
    ));
    if let Some(m) = &d.manifest {
        out.push_str(&format!(
            "Package: {} | Version: {} ({}) | SDK: min={} target={}\n",
            m.package,
            m.version_name.as_deref().unwrap_or("-"),
            fmt_opt_display(m.version_code),
            fmt_opt_display(m.min_sdk),
            fmt_opt_display(m.target_sdk)
        ));
        out.push_str(&format!(
            "Permissions: {} | Deep Links: {}\n",
            m.permission_count, m.deep_link_count
        ));
    }
    out.push_str(&format!(
        "DEX 文件: {} | 总类数: {}\n",
        d.dex_files.len(),
        d.total_class_count
    ));
    if d.plugin_dex_count > 0 || !d.embedded_plugins.is_empty() {
        out.push_str(&format!(
            "内置插件容器: {} 个 (已挂载 {} 个插件 DEX)\n",
            d.embedded_plugins.len(),
            d.plugin_dex_count
        ));
    }
    for dex in &d.dex_files {
        out.push_str(&format!(
            "  - {} (dex {}, {} classes, {} methods)\n",
            dex.member, dex.version, dex.class_count, dex.method_id_count
        ));
    }
    if !d.native_libs_by_abi.is_empty() {
        let total_so: usize = d.native_libs_by_abi.values().map(Vec::len).sum();
        out.push_str(&format!("Native 库 (共 {total_so} 个):\n"));
        const MAX_INLINE_LIBS: usize = 12;
        for (abi, libs) in &d.native_libs_by_abi {
            if libs.len() > MAX_INLINE_LIBS {
                let preview = libs[..MAX_INLINE_LIBS].join(", ");
                out.push_str(&format!(
                    "  - {abi} ({} 个): {preview} ... (使用 fe native <apk> 查看全部)\n",
                    libs.len()
                ));
            } else {
                out.push_str(&format!(
                    "  - {abi} ({} 个): {}\n",
                    libs.len(),
                    libs.join(", ")
                ));
            }
        }
    }
    append_diagnostics_text(&mut out, env);
    out
}

pub(crate) fn format_manifest_text(env: &ResponseEnvelope<ManifestData>) -> String {
    let mut out = String::new();
    match &env.data {
        ManifestData::Xml { xml } => out.push_str(xml),
        ManifestData::Full(m) => {
            out.push_str(&format!("Package: {}\n", m.package));
            out.push_str(&format!("Permissions ({}):\n", m.permissions.len()));
            for p in &m.permissions {
                out.push_str(&format!("  - {p}\n"));
            }
            out.push_str(&format!("Components ({}):\n", m.components.len()));
            for c in &m.components {
                out.push_str(&format!(
                    "  - [{}] {} exported={} (default={})\n",
                    c.kind, c.name, c.effective_exported, c.default_exported
                ));
            }
            if !m.deep_links.is_empty() {
                out.push_str(&format!("Deep Links ({}):\n", m.deep_links.len()));
                for dl in &m.deep_links {
                    out.push_str(&format!("  - {} -> {}\n", dl.uri, dl.component));
                }
            }
        }
        ManifestData::Components {
            package,
            components,
            ..
        } => {
            out.push_str(&format!(
                "Package: {package} | Components ({}):\n",
                components.len()
            ));
            for c in components {
                out.push_str(&format!(
                    "  - [{}] {} exported={} (default={})\n",
                    c.kind, c.name, c.effective_exported, c.default_exported
                ));
            }
        }
        ManifestData::ComponentsCompact {
            package,
            components,
            ..
        } => {
            out.push_str(&format!(
                "Package: {package} | Components compact ({}):\n",
                components.len()
            ));
            for c in components {
                let mut extras = Vec::new();
                if let Some(ref p) = c.permission {
                    extras.push(format!("perm={p}"));
                }
                if !c.authorities.is_empty() {
                    extras.push(format!("auth={}", c.authorities.join(",")));
                }
                if c.intent_filter_count > 0 {
                    extras.push(format!("filters={}", c.intent_filter_count));
                }
                if c.deep_link_count > 0 {
                    extras.push(format!("deeplinks={}", c.deep_link_count));
                }
                if !c.enabled {
                    extras.push("disabled".into());
                }
                let suffix = if extras.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", extras.join(", "))
                };
                out.push_str(&format!(
                    "  - [{}] {} exported={}{}\n",
                    c.kind, c.name, c.exported, suffix
                ));
            }
        }
        ManifestData::DeepLinks {
            package,
            deep_links,
        } => {
            out.push_str(&format!(
                "Package: {package} | Deep Links ({}):\n",
                deep_links.len()
            ));
            for dl in deep_links {
                out.push_str(&format!(
                    "  - {} -> {} (exported={}, browsable={}, view={})\n",
                    dl.uri, dl.component, dl.effective_exported, dl.browsable, dl.view
                ));
            }
        }
    }
    append_diagnostics_text(&mut out, env);
    out
}

pub(crate) fn format_sign_text(env: &ResponseEnvelope<SignatureReport>) -> String {
    let r = &env.data;
    let mut out = format!(
        "签名方案: {} | 内容摘要校验: {} | 公钥验签 (RSA/ECDSA): {}\n",
        if r.schemes_present.is_empty() {
            "none".to_string()
        } else {
            r.schemes_present.join(", ")
        },
        fmt_opt_display(r.content_digest_verified),
        fmt_opt_display(r.crypto_signature_verified),
    );
    for signer in &r.signers {
        out.push_str(&format!(
            "  [{}] algorithms={} digest_ok={} sig_ok={} sdk={}..{}\n",
            signer.scheme,
            signer.digest_algorithms.join(","),
            fmt_opt_display(signer.content_digest_verified),
            fmt_opt_display(signer.crypto_signature_verified),
            fmt_opt_display(signer.min_sdk),
            fmt_opt_display(signer.max_sdk)
        ));
        for cert in &signer.certificates {
            out.push_str(&format!(
                "    Cert: {} | SHA-256={} | Alg={}\n",
                cert.subject, cert.sha256, cert.signature_algorithm
            ));
        }
    }
    if r.v1.present {
        out.push_str(&format!(
            "  [v1 JAR] sf={} blocks={} certs={}\n",
            r.v1.sf_files.join(","),
            r.v1.cert_blocks.join(","),
            r.v1.certificates.len()
        ));
        for cert in &r.v1.certificates {
            out.push_str(&format!(
                "    Cert: {} | SHA-256={}\n",
                cert.subject, cert.sha256
            ));
        }
    }
    append_diagnostics_text(&mut out, env);
    out
}

pub(crate) fn format_il2cpp_text(env: &ResponseEnvelope<Il2CppMetadataResponse>) -> String {
    let d = &env.data;
    let mut out = String::new();
    if !d.present {
        out.push_str(
            d.note
                .as_deref()
                .unwrap_or("APK 中未发现 Unity global-metadata.dat。"),
        );
        out.push('\n');
        return out;
    }
    out.push_str(&format!(
        "Unity IL2CPP 元数据: {} ({:.2} MiB | magic={} | version={})\n",
        d.member.as_deref().unwrap_or("global-metadata.dat"),
        d.size_bytes as f64 / (1024.0 * 1024.0),
        d.magic_hex.as_deref().unwrap_or("-"),
        d.version
            .map(|v| format!("v{v}"))
            .unwrap_or_else(|| "未知".into()),
    ));
    if let Some(ref note) = d.note {
        out.push_str(&format!("  提示: {note}\n"));
    }
    out.push_str(&format!(
        "  总计: 类型 {} | 方法 {} | 字面量 {} | 大写命令常量 {}\n",
        d.total_types, d.total_methods, d.total_literals, d.total_commands
    ));
    if !d.commands.is_empty() {
        out.push_str(&format!(
            "\n── 大写协议/命令常量 ({}/{}) ──\n",
            d.commands.len(),
            d.matched_commands
        ));
        for c in &d.commands {
            out.push_str(&format!("  {c}\n"));
        }
    }
    if !d.methods.is_empty() {
        out.push_str(&format!(
            "\n── C# 方法定义 ({}/{}) ──\n",
            d.methods.len(),
            d.matched_methods
        ));
        for m in &d.methods {
            out.push_str(&format!(
                "  {}  {} (params={})\n",
                m.token, m.full_name, m.param_count
            ));
        }
    }
    if !d.types.is_empty() {
        out.push_str(&format!(
            "\n── C# 类型定义 ({}/{}) ──\n",
            d.types.len(),
            d.matched_types
        ));
        for t in &d.types {
            out.push_str(&format!("  [{}] {}\n", t.index, t.full_name));
        }
    }
    if !d.literals.is_empty() {
        out.push_str(&format!(
            "\n── 字符串字面量 ({}/{}) ──\n",
            d.literals.len(),
            d.matched_literals
        ));
        for l in &d.literals {
            let preview: String = l
                .value
                .replace('\r', "\\r")
                .replace('\n', "\\n")
                .chars()
                .take(180)
                .collect();
            out.push_str(&format!("  #{} [{}] {}\n", l.index, l.category, preview));
        }
    }
    append_diagnostics_text(&mut out, env);
    out
}

pub(crate) fn format_res_text(env: &ResponseEnvelope<ResourceResponse>) -> String {
    let mut out = String::new();
    match &env.data {
        ResourceResponse::Summary {
            packages,
            total_entries,
            items,
        } => {
            out.push_str(&format!(
                "Resources: {} packages, {} total entries (showing {})\n",
                packages.len(),
                total_entries,
                items.len()
            ));
            for item in items {
                let vals: Vec<String> = item
                    .values
                    .iter()
                    .map(|v| format!("[{}]={}", v.config, v.display))
                    .collect();
                out.push_str(&format!(
                    "  - {} @{} => {}\n",
                    item.canonical_id,
                    item.full_name,
                    vals.join(", ")
                ));
            }
        }
        ResourceResponse::ById {
            entry,
            framework_ref,
            decoded_file_path,
            decoded_xml,
        } => {
            if let Some(fw) = framework_ref {
                out.push_str(&format!("Framework ref: {fw}\n"));
            }
            if let Some(item) = entry {
                out.push_str(&format!("{} @{}\n", item.canonical_id, item.full_name));
                for v in &item.values {
                    out.push_str(&format!("  [{}] {}\n", v.config, v.display));
                }
            }
            if let Some(xml) = decoded_xml {
                out.push_str(&format!(
                    "\n<!-- {} -->\n{}",
                    decoded_file_path.as_deref().unwrap_or("decoded.xml"),
                    xml
                ));
                if !xml.ends_with('\n') {
                    out.push('\n');
                }
            }
        }
        ResourceResponse::FileXml { file, xml } => {
            out.push_str(&format!("<!-- {file} -->\n{xml}"));
        }
        ResourceResponse::FileText { file, content } => {
            out.push_str(&format!("# {file}\n{content}\n"));
        }
        ResourceResponse::FileBinary {
            file,
            mime,
            magic_label,
            size,
            width,
            height,
            hex_preview,
            ..
        } => {
            let dim_str = match (width, height) {
                (Some(w), Some(h)) => format!(" ({w}x{h})"),
                _ => String::new(),
            };
            out.push_str(&format!(
                "# {file} [{magic_label} | {mime} | {size} bytes{dim_str}]\n{hex_preview}\n"
            ));
        }
    }
    append_diagnostics_text(&mut out, env);
    out
}

pub(crate) fn format_classes_text(env: &ResponseEnvelope<ClassesPage>) -> String {
    let p = &env.data;
    let mut out = format!(
        "Classes: showing {} of {} (offset={}, next_cursor={})\n",
        p.items.len(),
        p.total_matched,
        p.offset,
        env.next_cursor.as_deref().unwrap_or("-")
    );
    for c in &p.items {
        out.push_str(&format!(
            "  - {} [{}] extends {}\n",
            c.name,
            c.dex,
            c.super_class.as_deref().unwrap_or("-")
        ));
    }
    append_diagnostics_text(&mut out, env);
    out
}

pub(crate) fn format_native_text(env: &ResponseEnvelope<NativeResponse>) -> String {
    let mut out = String::new();
    match &env.data {
        NativeResponse::List { libraries } => {
            out.push_str(&format!("Native libraries ({}):\n", libraries.len()));
            for lib in libraries {
                if let Some(m) = &lib.metadata {
                    let crypto_tag = if m.crypto_constants.is_empty() {
                        String::new()
                    } else {
                        let algos: Vec<&str> = m
                            .crypto_constants
                            .iter()
                            .map(|c| c.algorithm.as_str())
                            .collect();
                        format!(" Crypto=[{}]", algos.join(","))
                    };
                    out.push_str(&format!(
                        "  - {} [{}] PIE={} NX={} RELRO={} Canary={} JNI_OnLoad={} Java_*={}{}\n",
                        lib.member,
                        m.machine,
                        m.hardening.pie,
                        fmt_opt_display(m.hardening.nx),
                        m.hardening.relro,
                        m.hardening.stack_canary,
                        m.has_jni_onload,
                        m.jni_bindings.len(),
                        crypto_tag
                    ));
                } else {
                    out.push_str(&format!("  - {} [unparsed]\n", lib.member));
                }
            }
        }
        NativeResponse::Detail {
            member,
            metadata,
            strings,
        } => {
            out.push_str(&format!(
                "{member}: {}-bit {} ({}) | PIE={} NX={} RELRO={} Canary={}\n",
                metadata.bits,
                metadata.machine,
                metadata.elf_type,
                metadata.hardening.pie,
                fmt_opt_display(metadata.hardening.nx),
                metadata.hardening.relro,
                metadata.hardening.stack_canary
            ));
            if !metadata.needed_libs.is_empty() {
                out.push_str(&format!(
                    "  DT_NEEDED: {}\n",
                    metadata.needed_libs.join(", ")
                ));
            }
            if !metadata.crypto_constants.is_empty() {
                out.push_str(&format!(
                    "  Crypto constants / S-Boxes ({}):\n",
                    metadata.crypto_constants.len()
                ));
                for c in &metadata.crypto_constants {
                    out.push_str(&format!(
                        "    - [{}] {} @ 0x{:x} ({}, confidence={})\n",
                        c.algorithm, c.kind, c.vaddr, c.section, c.confidence
                    ));
                }
            }
            if !metadata.jni_bindings.is_empty() {
                out.push_str("  JNI static bindings:\n");
                for j in &metadata.jni_bindings {
                    out.push_str(&format!(
                        "    - {} -> {}#{}\n",
                        j.symbol, j.class_name, j.method_name
                    ));
                }
            }
            if !strings.is_empty() {
                out.push_str(&format!("  Strings ({}):\n", strings.len()));
                for s in strings {
                    out.push_str(&format!("    0x{:06x}: {}\n", s.offset, s.value));
                }
            }
        }
    }
    append_diagnostics_text(&mut out, env);
    out
}

pub(crate) fn format_native_functions_text(
    env: &ResponseEnvelope<NativeFunctionsReport>,
    limit: usize,
) -> String {
    let d = &env.data;
    let mut out = format!(
        "Native Functions: {} ({}-bit) | total={} | dynamic_jni={} | disasm={} | ext_decomp={}\n",
        d.arch,
        d.bits,
        d.function_count,
        d.dynamic_jni_bindings.len(),
        if d.supported_disasm {
            "supported"
        } else {
            "unsupported"
        },
        d.external_decompiler_available
            .as_deref()
            .unwrap_or("builtin")
    );
    if !d.dynamic_jni_bindings.is_empty() {
        out.push_str("\nDynamic JNI (JNI_OnLoad -> RegisterNatives):\n");
        for b in &d.dynamic_jni_bindings {
            out.push_str(&format!(
                "  - 0x{:08x}  {}#{} {}  [{}]\n",
                b.fn_addr, b.class_name, b.method_name, b.signature, b.fn_name
            ));
        }
    }
    let show = if limit == 0 {
        d.functions.len()
    } else {
        limit.min(d.functions.len())
    };
    out.push_str(&format!(
        "\nFunctions (showing {show}/{}):\n",
        d.functions.len()
    ));
    for f in d.functions.iter().take(show) {
        out.push_str(&format!(
            "  0x{:08x}  {:10}  {:>6}B  {}{}\n",
            f.addr,
            f.kind,
            f.size,
            f.name,
            if f.is_thumb { " [Thumb]" } else { "" }
        ));
    }
    append_diagnostics_text(&mut out, env);
    out
}

pub(crate) fn format_native_disasm_text(
    env: &ResponseEnvelope<NativeFunctionDisasm>,
    pseudo_only: bool,
    include_cfg: bool,
) -> String {
    let d = &env.data;
    let mut out = format!(
        "Native Function: {} @ 0x{:x} ({}, {} insns, backend={}{})\n",
        d.function.name,
        d.function.addr,
        d.arch,
        d.insn_count,
        d.decompiler_backend,
        if d.truncated { ", TRUNCATED" } else { "" }
    );
    if !d.jni_calls.is_empty() {
        out.push_str(&format!("  JNI Calls: {}\n", d.jni_calls.join(", ")));
    }
    if !d.called_symbols.is_empty() {
        out.push_str(&format!("  Calls:     {}\n", d.called_symbols.join(", ")));
    }
    if !d.referenced_strings.is_empty() {
        out.push_str(&format!(
            "  Strings:   {}\n",
            d.referenced_strings
                .iter()
                .map(|s| format!("\"{s}\""))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    out.push('\n');
    if pseudo_only {
        out.push_str(&d.pseudo_c);
    } else {
        out.push_str(&d.asm_text);
        out.push_str("\n--- Pseudo-C ---\n");
        out.push_str(&d.pseudo_c);
    }
    if include_cfg && !d.cfg_blocks.is_empty() {
        out.push_str(&format!("\n--- CFG ({} blocks) ---\n", d.cfg_blocks.len()));
        for b in &d.cfg_blocks {
            let succs = b
                .succs
                .iter()
                .map(|s| format!("B{s}"))
                .collect::<Vec<_>>()
                .join(", ");
            out.push_str(&format!(
                "  B{} [0x{:x}..0x{:x}] ({} insns) -> [{}]\n",
                b.id, b.start_addr, b.end_addr, b.insn_count, succs
            ));
        }
    }
    append_diagnostics_text(&mut out, env);
    out
}

pub(crate) fn format_xref_text(env: &ResponseEnvelope<XRefResponse>) -> String {
    let mut out = format!(
        "XRefs ({}, cache_hit={}):\n",
        env.data.total, env.stats.cache_hit
    );
    if !env.data.resolved_targets.is_empty() {
        out.push_str(&format!(
            "  resolved_targets ({}): {}\n",
            env.data.resolved_targets.len(),
            env.data
                .resolved_targets
                .iter()
                .take(4)
                .cloned()
                .collect::<Vec<_>>()
                .join(" | ")
        ));
    }
    for x in &env.data.items {
        out.push_str(&format!(
            "  - [{}] {} -> {} ({}@0x{:04x})\n",
            x.kind, x.from_id, x.to_id, x.dex, x.pc
        ));
    }
    if env.data.items.is_empty() && !env.data.suggestions.is_empty() {
        out.push_str("  未找到精确符号，相近候选符号:\n");
        for s in &env.data.suggestions {
            out.push_str(&format!("    ? {s}\n"));
        }
    }
    append_diagnostics_text(&mut out, env);
    out
}

pub(crate) fn format_callgraph_text(env: &ResponseEnvelope<CallGraphResult>) -> String {
    let g = &env.data;
    let mut out = format!(
        "CallGraph root={} direction={} depth={} (nodes={}, edges={}):\n",
        g.root,
        g.direction,
        g.max_depth,
        g.nodes.len(),
        g.edges.len()
    );
    if g.resolved_roots.len() > 1 {
        out.push_str(&format!(
            "  resolved_roots ({}): {}\n",
            g.resolved_roots.len(),
            g.resolved_roots.join(" | ")
        ));
    }
    for e in &g.edges {
        let arrow = if e.kind == "dispatch" {
            "==[dispatch]==>"
        } else {
            "->"
        };
        out.push_str(&format!(
            "  {} {arrow} {} ({}@0x{:04x})\n",
            e.from_id, e.to_id, e.dex, e.pc
        ));
    }
    if g.edges.is_empty() && !g.suggestions.is_empty() {
        out.push_str("  未找到精确入口符号，相近候选符号:\n");
        for s in &g.suggestions {
            out.push_str(&format!("    ? {s}\n"));
        }
    }
    append_diagnostics_text(&mut out, env);
    out
}

pub(crate) fn format_search_text(env: &ResponseEnvelope<SearchResponse>) -> String {
    let mut out = format!(
        "Search {:?}: {} hits (cache_hit={}):\n",
        env.data.query, env.data.total, env.stats.cache_hit
    );
    for h in &env.data.hits {
        out.push_str(&format!(
            "  - [{}] {} | {} — {}\n",
            h.scope, h.canonical_id, h.title, h.snippet
        ));
    }
    append_diagnostics_text(&mut out, env);
    out
}

pub(crate) fn format_annotate_text(env: &ResponseEnvelope<AnnotateResponse>) -> String {
    let mut out = String::new();
    match &env.data {
        AnnotateResponse::Upserted { entry } => {
            out.push_str(&format!(
                "Saved [{}] {} ({}={}) by {}\n",
                entry.kind, entry.canonical_id, entry.key, entry.value, entry.author
            ));
        }
        AnnotateResponse::Deleted { count } => {
            out.push_str(&format!("Deleted {count} annotation(s)\n"));
        }
        AnnotateResponse::List { items } => {
            out.push_str(&format!("Annotations ({}):\n", items.len()));
            for a in items {
                out.push_str(&format!(
                    "  - [{}] {} {}={} (by {})\n",
                    a.kind, a.canonical_id, a.key, a.value, a.author
                ));
            }
        }
    }
    out
}

pub(crate) fn format_decompile_text(env: &ResponseEnvelope<DecompileResponse>) -> String {
    let mut out = format!(
        "// {} [{}] ({}ms, cache_hit={})\n{}",
        env.data.result.class_id,
        env.data.dex,
        env.data.result.elapsed_ms,
        env.stats.cache_hit,
        env.data.result.source_code
    );
    append_diagnostics_text(&mut out, env);
    out
}

pub(crate) fn format_disasm_text(env: &ResponseEnvelope<DisasmResponse>) -> String {
    let d = &env.data;
    let mut out = format!("# {} [{}]\n", d.class_id, d.dex);
    for m in &d.methods {
        out.push_str(&format!("\n.method {}\n", m.signature));
        out.push_str(&m.smali);
        if let Some(cfg) = &m.cfg {
            out.push_str(&format!("# CFG: {} basic blocks\n", cfg.blocks.len()));
            for b in &cfg.blocks {
                out.push_str(&format!(
                    "#   B{} [{:04x}..{:04x}) -> {:?}\n",
                    b.id, b.start_pc, b.end_pc, b.succs
                ));
            }
        }
        out.push_str(".end method\n");
    }
    append_diagnostics_text(&mut out, env);
    out
}

pub(crate) fn format_outline_text(env: &ResponseEnvelope<ClassOutlineData>) -> String {
    let o = &env.data.outline;
    let mut out = format!(
        "{} class {} [{}]\n",
        o.access_flags.join(" "),
        o.name,
        env.data.dex
    );
    if let Some(sup) = &o.super_class {
        out.push_str(&format!("  extends {sup}\n"));
    }
    if !o.interfaces.is_empty() {
        out.push_str(&format!("  implements {}\n", o.interfaces.join(", ")));
    }
    if !o.fields.is_empty() {
        out.push_str("Fields:\n");
        for f in &o.fields {
            if let Some(ref val) = f.initial_value {
                out.push_str(&format!(
                    "  - {} {}: {} = {val}\n",
                    f.access_flags.join(" "),
                    f.name,
                    f.field_type
                ));
            } else {
                out.push_str(&format!(
                    "  - {} {}: {}\n",
                    f.access_flags.join(" "),
                    f.name,
                    f.field_type
                ));
            }
        }
    }
    if !o.methods.is_empty() {
        out.push_str("Methods:\n");
        for m in &o.methods {
            out.push_str(&format!(
                "  - {} {}({}): {} [insns={}, tries={}]\n",
                m.access_flags.join(" "),
                m.name,
                m.params.join(", "),
                m.return_type,
                fmt_opt_display(m.insns_size),
                fmt_opt_display(m.tries_size)
            ));
        }
    }
    append_diagnostics_text(&mut out, env);
    out
}

pub(crate) fn format_intel_text(env: &ResponseEnvelope<AppIntelligenceReport>) -> String {
    let mut out = render_intel_markdown(&env.data, &env.apk_sha256);
    append_diagnostics_text(&mut out, env);
    out
}

pub(crate) fn severity_score(sev: &str) -> u8 {
    match sev.to_ascii_lowercase().as_str() {
        "critical" => 5,
        "high" => 4,
        "medium" => 3,
        "low" => 2,
        "info" => 1,
        _ => 0,
    }
}

pub(crate) fn severity_rank(flag: &str) -> Result<u8, QueryError> {
    match flag.to_ascii_lowercase().as_str() {
        "all" | "" => Ok(0),
        "info" => Ok(1),
        "low" => Ok(2),
        "medium" | "med" => Ok(3),
        "high" => Ok(4),
        "critical" | "crit" => Ok(5),
        other => Err(QueryError::InvalidArgument(format!(
            "invalid --severity '{other}' (expected: all|critical|high|medium|low|info)"
        ))),
    }
}

pub(crate) fn format_audit_text_filtered(
    env: &ResponseEnvelope<SecurityAuditReport>,
    limit: usize,
    summary_only: bool,
) -> String {
    let d = &env.data;
    let take_cap = if limit == 0 { usize::MAX } else { limit };
    let mut out = format!(
        "=== FE 深度静态安全审计 ({}ms) ===\n代码/配置漏洞 (SAST): {} (高危 {}, 外部直达/配置 {}, 疑似死代码 {}) | 攻击面线索: {} | Native 基线告警: {} | 敏感凭证: {} | URL 端点: {} (高危/内网 {}, 域名 {})\n",
        env.stats.elapsed_ms,
        d.code_finding_count,
        d.high_severity_code_count,
        d.exposed_finding_count,
        d.dead_code_finding_count,
        d.attack_surface_count,
        d.native_audit_count,
        d.secret_count,
        d.endpoint_count,
        d.high_risk_endpoint_count,
        d.unique_domains.len()
    );
    if d.custom_rules_loaded > 0 {
        out.push_str(&format!(
            "自定义 SAST 规则: 已加载 {} 条 | 命中 {} 条\n",
            d.custom_rules_loaded, d.custom_findings_count
        ));
    }
    if d.attack_chain_count > 0 {
        out.push_str(&format!(
            "跨组件攻击链 (Attack Chains): {} 条\n",
            d.attack_chain_count
        ));
    }
    if !summary_only && !d.attack_chains.is_empty() {
        out.push_str(&format!(
            "\n--- 跨组件攻击链 ({} 条) ---\n",
            d.attack_chains.len()
        ));
        for ch in &d.attack_chains {
            out.push_str(&format!(
                "  [{}|置信度:{}|{}] {}\n    {}\n",
                ch.severity.to_uppercase(),
                ch.confidence,
                ch.cwe,
                ch.title,
                ch.summary
            ));
            for st in &ch.stages {
                out.push_str(&format!("      · [{}] {} — {}\n", st.role, st.target, st.detail));
            }
        }
    }
    if d.taint_flow_count > 0 {
        let unsanitized = d.taint_flows.iter().filter(|t| !t.sanitized).count();
        out.push_str(&format!(
            "跨方法污点链路 (Taint): {} 条 (未净化 {}, 已净化 {})\n",
            d.taint_flow_count,
            unsanitized,
            d.taint_flow_count.saturating_sub(unsanitized)
        ));
    }
    if !summary_only && !d.taint_flows.is_empty() {
        out.push_str(&format!(
            "\n--- 跨方法污点链路 (Source → Sanitizer → Sink, 展示 {}/{}) ---\n",
            d.taint_flows.len().min(take_cap),
            d.taint_flows.len()
        ));
        for tf in d.taint_flows.iter().take(take_cap) {
            let san_tag = if tf.sanitized {
                format!("已净化:{}", tf.sanitizers.join("+"))
            } else {
                "未净化".into()
            };
            out.push_str(&format!(
                "  [{}|{}|{}|{}] {} ({})\n    链路 ({}跳): {}\n",
                tf.severity.to_uppercase(),
                tf.reachability,
                san_tag,
                tf.cwe,
                tf.title,
                tf.sink_dex,
                tf.hop_count,
                tf.hop_chain.join(" -> ")
            ));
        }
    }
    if !d.reachability_indexed {
        out.push_str(
            "[!] 警告: 当前 APK 尚未构建本地索引，全部代码告警可达性均降级为 [待建索引]（\"外部直达\"仅统计配置项，未计入调用链可达漏洞）。\n    建议先执行: fe build-index <apk>  再重新运行 fe audit\n",
        );
    }
    if !d.findings_by_rule.is_empty() {
        out.push_str("\n[按规则分组统计]\n");
        for g in d.findings_by_rule.iter().take(20) {
            out.push_str(&format!(
                "  - [{}] {}: {} 处 (外部直达/配置 {}) — {}\n",
                g.severity.to_uppercase(),
                g.id,
                g.count,
                g.exposed_count,
                g.title
            ));
        }
    }
    if summary_only {
        append_diagnostics_text(&mut out, env);
        return out;
    }
    if !d.code_findings.is_empty() {
        let shown = d.code_findings.len().min(take_cap);
        out.push_str(&format!(
            "\n[代码与配置安全审计 (SAST · 显示 {shown}/{})]\n",
            d.code_findings.len()
        ));
        for item in d.code_findings.iter().take(take_cap) {
            let reach = match item.reachability.as_str() {
                "exposed" => "外部直达",
                "config" => "配置暴露",
                "indirect" | "internal" => "间接/未证实",
                "dead_code" => "疑似死代码",
                _ => "待建索引",
            };
            let path_suffix = item
                .entry_path
                .as_deref()
                .map(|p| format!(" | {p}"))
                .unwrap_or_default();
            out.push_str(&format!(
                "  - [{}][{}][{}] {} ({}) @ {} [{} pc={}]{}\n",
                item.severity.to_uppercase(),
                reach,
                item.cwe,
                item.title,
                item.category,
                item.class_name,
                item.dex,
                item.pc,
                path_suffix
            ));
        }
    }
    if !d.attack_surface.is_empty() {
        let cap = take_cap.min(25);
        out.push_str(&format!(
            "\n[攻击面线索表 (Leads · Top {cap}/{})]\n",
            d.attack_surface.len()
        ));
        for lead in d.attack_surface.iter().take(cap) {
            out.push_str(&format!(
                "  - [{}][{}] {} -> {} ({})\n",
                lead.priority.to_uppercase(),
                lead.kind,
                lead.title,
                lead.target,
                lead.detail
            ));
        }
    }
    if !d.native_findings.is_empty() {
        let cap = take_cap.min(20);
        out.push_str(&format!(
            "\n[Native .so 安全基线与危险导入 (Top {cap}/{})]\n",
            d.native_findings.len()
        ));
        for n in d.native_findings.iter().take(cap) {
            out.push_str(&format!(
                "  - [{}] {} (PIE={} NX={} RELRO={} Canary={}) -> {}\n",
                n.severity.to_uppercase(),
                n.member,
                n.pie,
                fmt_opt_display(n.nx),
                n.relro,
                n.stack_canary,
                n.issues.join("; ")
            ));
        }
    }
    if !d.secrets.is_empty() {
        let cap = take_cap.min(30);
        out.push_str(&format!(
            "\n[疑似硬编码密钥 / 凭证 (完整明文 · {}/{})]\n",
            d.secrets.len().min(cap),
            d.secrets.len()
        ));
        for s in d.secrets.iter().take(cap) {
            out.push_str(&format!(
                "  - [{}] {}: {} @ {}\n",
                s.severity.to_uppercase(),
                s.kind,
                s.value_preview,
                s.location
            ));
        }
    }
    if !d.endpoints.is_empty() {
        let cap = take_cap.min(30);
        out.push_str(&format!(
            "\n[后端 URL 端点与内网地址 (Top {cap}/{})]\n",
            d.endpoints.len()
        ));
        for ep in d.endpoints.iter().take(cap) {
            out.push_str(&format!(
                "  - [{}] {} ({})\n",
                ep.risk.to_uppercase(),
                ep.url,
                ep.location
            ));
        }
    }
    append_diagnostics_text(&mut out, env);
    out
}

pub(crate) fn format_deobf_text(env: &ResponseEnvelope<DeobfSummary>) -> String {
    let d = &env.data;
    let mut out = format!(
        "Deobfuscation mode: {} ({}ms)\nClasses renamed: {} | Methods renamed: {} | Fields renamed: {} | Total written: {}\n",
        d.mode,
        env.stats.elapsed_ms,
        d.classes_renamed,
        d.methods_renamed,
        d.fields_renamed,
        d.total_written
    );
    if !d.sample_mappings.is_empty() {
        out.push_str("Sample recovered names:\n");
        for (obf, clean) in &d.sample_mappings {
            out.push_str(&format!("  {obf} -> {clean}\n"));
        }
    }
    append_diagnostics_text(&mut out, env);
    out
}

pub(crate) fn format_hierarchy_text(env: &ResponseEnvelope<TypeHierarchyResponse>) -> String {
    let d = &env.data;
    let mut out = format!(
        "Type Hierarchy: {} ({}ms)\n",
        d.target, env.stats.elapsed_ms
    );
    if !d.super_chain.is_empty() {
        out.push_str(&format!("  Superclasses: {}\n", d.super_chain.join(" -> ")));
    }
    if !d.interfaces.is_empty() {
        out.push_str(&format!("  Interfaces: {}\n", d.interfaces.join(", ")));
    }
    out.push_str(&format!("  Subclasses ({}):\n", d.subclasses.len()));
    for s in d.subclasses.iter().take(40) {
        out.push_str(&format!("    - {} [{}]\n", s.class_name, s.dex));
    }
    out.push_str(&format!(
        "  Implementations ({}):\n",
        d.implementations.len()
    ));
    for s in d.implementations.iter().take(40) {
        out.push_str(&format!("    - {} [{}]\n", s.class_name, s.dex));
    }
    out
}

pub(crate) fn format_strings_text(env: &ResponseEnvelope<StringsBrowserResponse>) -> String {
    let d = &env.data;
    let mut out = format!(
        "DEX Strings: matched {} / {} unique ({}ms)\n",
        d.matched_total, d.total_unique, env.stats.elapsed_ms
    );
    for item in &d.items {
        let single_line = item
            .value
            .replace('\r', "\\r")
            .replace('\n', "\\n")
            .replace('\t', "\\t");
        out.push_str(&format!("  [{}] {single_line}\n", item.dex));
    }
    out
}

pub(crate) fn format_decrypted_strings_text(
    env: &ResponseEnvelope<DecryptedStringsResponse>,
) -> String {
    let d = &env.data;
    let mut out = format!(
        "Micro-VM Decrypted Strings: {} hits ({}ms)\n",
        d.total_decrypted, env.stats.elapsed_ms
    );
    for item in &d.items {
        let single_line = item
            .value
            .replace('\r', "\\r")
            .replace('\n', "\\n")
            .replace('\t', "\\t");
        out.push_str(&format!(
            "  [{}@0x{:04x}] {}#{} via {} => {:?}\n",
            item.dex,
            item.pc,
            item.caller_class,
            item.caller_method,
            item.callee_method,
            single_line
        ));
    }
    out
}

pub(crate) fn format_diff_text(env: &ResponseEnvelope<ApkDiffReport>) -> String {
    let d = &env.data;
    let mut out = format!(
        "=== FE 双版本 APK 静态 Diff ({}ms) ===\nBase:   {} v{} ({} classes)\nTarget: {} v{} ({} classes)\n",
        env.stats.elapsed_ms,
        d.base_package,
        d.base_version,
        d.base_class_count,
        d.target_package,
        d.target_version,
        d.target_class_count
    );
    out.push_str(&format!(
        "Code: +{} classes | -{} classes | ~{} modified classes\n",
        d.code.added_class_count, d.code.removed_class_count, d.code.modified_class_count
    ));
    out.push_str(&format!(
        "Manifest: +{} / -{} perms | {} export changes | +{} / -{} deeplinks\n",
        d.manifest.added_permissions.len(),
        d.manifest.removed_permissions.len(),
        d.manifest.export_changed_components.len(),
        d.manifest.added_deeplinks.len(),
        d.manifest.removed_deeplinks.len()
    ));
    if let Some(a) = &d.audit {
        out.push_str(&format!(
            "Audit Delta: fixed {} findings | new {} findings | +{} / -{} domains\n",
            a.fixed_count,
            a.new_count,
            a.added_domains.len(),
            a.removed_domains.len()
        ));
    }
    out
}

pub(crate) fn format_diff_class_text(env: &ResponseEnvelope<ClassSourceDiff>) -> String {
    let d = &env.data;
    let mut out = format!(
        "--- a/{}\n+++ b/{} (+{} / -{})\n",
        d.class_name, d.class_name, d.added_lines, d.removed_lines
    );
    for l in &d.lines {
        let prefix = match l.kind.as_str() {
            "add" => "+",
            "del" => "-",
            _ => " ",
        };
        out.push_str(&format!("{prefix}{}\n", l.text));
    }
    out
}

pub(crate) fn format_export_text(env: &ResponseEnvelope<ExportSummary>) -> String {
    let d = &env.data;
    let mut out = format!(
        "导出目录: {} (耗时 {}ms)\n",
        d.output_dir, env.stats.elapsed_ms
    );
    if !d.matched_packages.is_empty() {
        out.push_str(&format!(
            "  包名过滤: {}\n",
            d.matched_packages.join(", ")
        ));
    }
    if d.java_classes_exported > 0 || d.smali_classes_exported > 0 {
        out.push_str(&format!(
            "  代码: Java {} 类 (熔断降级 {}) | Smali {} 类 | 失败 {} | DEX 分片 {}\n",
            d.java_classes_exported,
            d.java_fallback_classes,
            d.smali_classes_exported,
            d.failed_classes,
            d.dex_count.max(d.per_dex.len()),
        ));
        for dex in &d.per_dex {
            if dex.failed_classes > 0 {
                out.push_str(&format!(
                    "    [!] {}: 预期 {} / Java {} / Smali {} / 失败 {}\n",
                    dex.dex,
                    dex.expected_classes,
                    dex.java_exported,
                    dex.smali_exported,
                    dex.failed_classes
                ));
            }
        }
    }
    for gap in &env.coverage_gaps {
        if gap.kind == "main_package_low_match" {
            out.push_str(&format!("  [提示] {} — {}\n", gap.message, gap.hint));
        }
    }
    if d.resource_files_exported > 0 {
        out.push_str(&format!(
            "  静态资源: {} 个文件 (自动还原二进制 XML {} 个)\n",
            d.resource_files_exported, d.decoded_xml_files
        ));
    }
    if d.components_exported > 0 || d.deeplinks_exported > 0 {
        out.push_str(&format!(
            "  组件与路由: {} 个组件 | {} 条 DeepLink (structure/components.md)\n",
            d.components_exported, d.deeplinks_exported
        ));
    }
    if d.structure_classes_indexed > 0 {
        out.push_str(&format!(
            "  工程结构: 已索引 {} 个类与包树 (structure/apk-structure.md & class-index.json)\n",
            d.structure_classes_indexed
        ));
    }
    if d.native_libs_analyzed > 0 || d.native_binaries_exported > 0 {
        out.push_str(&format!(
            "  Native: 已分析 {} 个 ELF | 提取原始 .so {} 个\n",
            d.native_libs_analyzed, d.native_binaries_exported
        ));
    }
    if d.strings_exported > 0 {
        out.push_str(&format!(
            "  字符串常量: {} 条去重高价值字符串 (strings/dex-strings.txt)\n",
            d.strings_exported
        ));
    }
    if d.report_generated || d.audit_report_generated || d.annotations_exported > 0 {
        out.push_str(&format!(
            "  报告与批注: 情报报告={} | 安全审计={} ({} 项发现) | 批注备份={} 条\n",
            d.report_generated,
            d.audit_report_generated,
            d.audit_findings_count,
            d.annotations_exported
        ));
    }
    if d.gradle_project_generated {
        out.push_str("  Gradle 工程: 已生成 Android Studio 工程结构 (gradle-project/)\n");
    }
    if !d.generated_files.is_empty() {
        out.push_str(&format!(
            "  产出目录/文件: {}\n",
            d.generated_files.join(", ")
        ));
    }
    if d.skipped_unsafe_paths > 0 {
        out.push_str(&format!(
            "  安全拦截不安全路径 (Zip-Slip): {} 个\n",
            d.skipped_unsafe_paths
        ));
    }
    append_diagnostics_text(&mut out, env);
    out
}

pub(crate) fn format_decode_text(r: &AutoDecodeReport) -> String {
    let mut out = format!(
        "输入长度: {} 字节 | MD5: {} | SHA-256: {}\n",
        r.input_length, r.md5, r.sha256
    );
    if r.variants.is_empty() {
        out.push_str("未自动识别出可解码变体（可尝试 `fe crypto` 指定对称密钥/算法）。\n");
    } else {
        out.push_str(&format!("识别到 {} 种解码结果:\n", r.variants.len()));
        for v in &r.variants {
            let meta = v
                .meta
                .as_deref()
                .map(|m| format!(" ({m})"))
                .unwrap_or_default();
            out.push_str(&format!("\n  [{}]{meta}\n", v.label));
            for line in v.output.lines() {
                out.push_str(&format!("    {line}\n"));
            }
        }
    }
    out
}

pub(crate) fn format_crypto_text(r: &CipherResult) -> String {
    let pct = (r.printable_ratio * 100.0).round() as u32;
    format!(
        "{} | 输入格式: {} | 输出: {} 字节 (可打印率 {pct}%)\nUTF-8 : {}\nHex   : {}\nBase64: {}",
        r.summary, r.detected_input_format, r.byte_len, r.utf8, r.hex, r.base64
    )
}

pub(crate) fn format_size_text(env: &ResponseEnvelope<ApkSizeReport>) -> String {
    let r = &env.data;
    let mut out = format!(
        "APK 体积分析 (apkanalyzer 等价)\n  安装包大小: {} | 解压总大小: {} | 归档条目数: {}\n\n[分类占比]\n",
        fmt_human_bytes(r.file_size),
        fmt_human_bytes(r.total_raw_bytes),
        r.entry_count,
    );
    for c in &r.categories {
        out.push_str(&format!(
            "  {:<28} {:>5.1}% | 压缩: {:>18} | 解压: {:>18} | 文件: {}\n",
            c.label,
            c.share_percent,
            fmt_human_bytes(c.compressed_bytes),
            fmt_human_bytes(c.raw_bytes),
            c.file_count
        ));
    }
    if !r.abi_breakdown.is_empty() {
        out.push_str("\n[Native .so 按 ABI]\n");
        for a in &r.abi_breakdown {
            out.push_str(&format!(
                "  {:<14} {} 个 .so ({:>5.1}%) | 压缩: {} | 解压: {}\n",
                a.abi,
                a.lib_count,
                a.share_percent,
                fmt_human_bytes(a.compressed_bytes),
                fmt_human_bytes(a.raw_bytes)
            ));
        }
    }
    if !r.dex_limits.is_empty() {
        out.push_str("\n[MultiDEX 65,536 引用上限]\n");
        for d in &r.dex_limits {
            out.push_str(&format!(
                "  {:<16} {:>5.1}% | methods={}/65536 | strings={} | classes={} | raw={}\n",
                d.member,
                d.method_limit_percent,
                d.method_id_count,
                d.string_id_count,
                d.class_count,
                fmt_human_bytes(d.raw_bytes)
            ));
        }
    }
    if !r.largest_files.is_empty() {
        out.push_str(&format!(
            "\n[最大文件 Top {}]\n",
            r.largest_files.len().min(15)
        ));
        for f in r.largest_files.iter().take(15) {
            out.push_str(&format!(
                "  {:>18} ({:>5.1}%)  [{:<8}] {}\n",
                fmt_human_bytes(f.compressed_bytes),
                f.share_percent,
                f.category,
                f.path
            ));
        }
    }
    append_diagnostics_text(&mut out, env);
    out
}

pub(crate) fn format_dexdump_text(env: &ResponseEnvelope<DexDumpResponse>) -> String {
    let r = &env.data;
    let mut out = format!(
        "DEX 完整性与头结构校验 (dexdump 等价) | DEX 数量: {} | 全部完整: {}\n",
        r.total_dex,
        if r.all_intact {
            "是 (PASS)"
        } else {
            "否 (发现异常)"
        }
    );
    for e in &r.dex_files {
        let h = &e.integrity;
        let pct = (h.method_ids_size as f64 / 65536.0) * 100.0;
        out.push_str(&format!(
            "\n  [{}] version={} size={}/{} intact={}\n    Adler32: {} vs {} (ok={})\n    SHA-1  : {} (ok={})\n    Tables : strings={} types={} protos={} fields={} methods={} ({:.1}% of 65K) classes={}\n",
            e.member,
            h.version,
            h.file_size_declared,
            h.actual_bytes,
            h.intact,
            h.adler32_declared,
            h.adler32_computed,
            h.adler32_valid,
            h.sha1_declared,
            h.sha1_valid,
            h.string_ids_size,
            h.type_ids_size,
            h.proto_ids_size,
            h.field_ids_size,
            h.method_ids_size,
            pct,
            h.class_defs_size
        ));
        if !h.sha1_valid {
            out.push_str(&format!("    Computed SHA-1: {}\n", h.sha1_computed));
        }
    }
    append_diagnostics_text(&mut out, env);
    out
}

pub(crate) fn format_xml_compile_text(r: &XmlCompileResult) -> String {
    format!(
        "二进制 AXML 编译完成\n  输入: {}\n  输出: {} ({} 字节)\n  ARSC 符号解析: {}",
        r.input_path, r.output_path, r.output_bytes, r.resolved_with_arsc
    )
}

pub(crate) fn format_arsc_patch_text(r: &ArscPatchResult) -> String {
    let mut out = format!(
        "resources.arsc 无损补丁完成\n  输入: {}\n  输出: {} ({})\n  已修改条目: {} | 追加字符串池: {}\n",
        r.input_path,
        r.output_path,
        fmt_human_bytes(r.output_bytes as u64),
        r.applied.len(),
        r.appended_strings,
    );
    for a in &r.applied {
        out.push_str(&format!(
            "  + {} ({}) [{}] = {:?}\n",
            a.full_name, a.res_id, a.config, a.new_value
        ));
    }
    if !r.unmatched.is_empty() {
        out.push_str(&format!("  ! 未匹配项: {}\n", r.unmatched.join(", ")));
    }
    out
}

pub(crate) fn format_smali_asm_text(r: &SmaliAssembleResult) -> String {
    format!(
        "Smali 汇编为 DEX 035 完成\n  输入: {} ({} 个 .smali 文件)\n  输出: {} ({} 字节)\n  类 ({}): {}\n  方法: {} | 字段: {}",
        r.input_path,
        r.smali_files_count,
        r.output_path,
        r.output_bytes,
        r.class_descriptors.len(),
        r.class_descriptors.join(", "),
        r.method_count,
        r.field_count,
    )
}

pub(crate) fn format_repack_text(r: &RepackWorkflowResult) -> String {
    let mut out = format!(
        "非破坏性重打包完成\n  基准 APK: {}\n  输出 APK: {} ({})\n  条目总计: {} (覆盖 {}, 新增 {}, 移除旧签名 {}, zipalign 对齐 {})\n",
        r.base_apk,
        r.output_path,
        fmt_human_bytes(r.repack.output_bytes),
        r.repack.total_entries,
        r.repack.overlaid_entries,
        r.repack.added_entries,
        r.repack.stripped_signature_entries,
        r.repack.aligned_entries,
    );
    if !r.compiled_xml_files.is_empty() {
        out.push_str(&format!(
            "  自动编译为二进制 AXML ({}): {}\n",
            r.compiled_xml_files.len(),
            r.compiled_xml_files.join(", ")
        ));
    }
    if !r.patched_arsc_entries.is_empty() {
        let names: Vec<String> = r
            .patched_arsc_entries
            .iter()
            .map(|e| format!("{}[{}]", e.full_name, e.config))
            .collect();
        out.push_str(&format!(
            "  无损补丁 resources.arsc ({}): {}\n",
            r.patched_arsc_entries.len(),
            names.join(", ")
        ));
    }
    if !r.assembled_smali_classes.is_empty() {
        out.push_str(&format!(
            "  自动汇编 Smali 补丁类 ({}): {}\n",
            r.assembled_smali_classes.len(),
            r.assembled_smali_classes.join(", ")
        ));
    }
    if !r.patched_dex_files.is_empty() {
        out.push_str(&format!(
            "  无损裁剪/追加 DEX ({}): {}\n",
            r.patched_dex_files.len(),
            r.patched_dex_files.join(", ")
        ));
    }
    if let Some(s) = &r.sign {
        out.push('\n');
        out.push_str(&format_resign_text(s));
    }
    out
}

pub(crate) fn format_resign_text(s: &SignSummary) -> String {
    format!(
        "APK 重签名完成 (非破坏性)\n  输出 APK: {} ({})\n  签名方案: {} | 已签名条目: {}\n  证书主体: {}\n  证书 SHA-256: {}\n  内容摘要自验: {} | 公钥自验 (RSA/ECDSA): {}\n  密钥来源: {}",
        s.output_path,
        fmt_human_bytes(s.output_bytes),
        s.schemes.join(", "),
        s.signed_entries,
        s.cert_subject,
        s.cert_sha256,
        fmt_opt_display(s.content_digest_verified),
        fmt_opt_display(s.crypto_signature_verified),
        s.key_source
    )
}

pub(crate) fn format_build_index_text(env: &ResponseEnvelope<IndexBuildStats>) -> String {
    let d = &env.data;
    format!(
        "索引就绪 ({})\n  模式: {} | 索引体积: {} | DEX: {} | 类总数: {} | 耗时: {} ms",
        if env.stats.cache_hit {
            "命中缓存"
        } else {
            "新建完成"
        },
        d.index_mode,
        fmt_human_bytes(d.index_bytes),
        d.dex_count,
        d.class_count,
        env.stats.elapsed_ms
    )
}

pub(crate) fn format_cache_ls_text(s: &CacheSummary) -> String {
    let notes_bytes = s.total_bytes.saturating_sub(s.total_index_bytes);
    let mut out = format!(
        "FE 索引缓存目录: {}\n总索引体积: {} | 批注体积: {} | 缓存项: {} 个 (已建索引 {} 个) | 自动清理策略: 闲置 {} 天 / 上限 {} MB\n",
        s.cache_dir,
        fmt_human_bytes(s.total_index_bytes),
        fmt_human_bytes(notes_bytes),
        s.workspace_count,
        s.indexed_count,
        s.ttl_days,
        s.max_mb
    );
    if s.entries.is_empty() {
        out.push_str("  (当前无缓存工作区)");
        return out;
    }
    for e in &s.entries {
        let label = match (&e.app_name, &e.package) {
            (Some(name), Some(pkg)) if name != pkg => format!("{name} ({pkg})"),
            (_, Some(pkg)) => pkg.clone(),
            (Some(name), None) => name.clone(),
            (None, None) => "(未识别包名)".to_string(),
        };
        let short_sha: String = e.apk_sha256.chars().take(12).collect();
        let mode = e.index_mode.as_deref().unwrap_or("-");
        let expired_tag = if e.expired { " [已超 14 天]" } else { "" };
        let notes_tag = if e.annotation_count > 0 {
            format!(" | 批注: {} 条", e.annotation_count)
        } else {
            String::new()
        };
        out.push_str(&format!(
            "  - {}  {}  索引: {} [{}]  {} 天前{}{}\n",
            short_sha,
            label,
            fmt_human_bytes(e.index_bytes),
            mode,
            e.age_days,
            expired_tag,
            notes_tag
        ));
    }
    out
}

pub(crate) fn format_cache_prune_text(r: &CachePruneReport) -> String {
    format!(
        "索引清理完成\n  已删索引: {} 个 | 已清幽灵目录: {} 个 | 释放空间: {} | 保留批注工作区: {} 个",
        r.removed_indexes.len(),
        r.removed_empty_dirs,
        fmt_human_bytes(r.freed_bytes),
        r.preserved_notes_count
    )
}

pub(crate) fn format_recent_text(items: &[RecentProjectEntry]) -> String {
    if items.is_empty() {
        return "最近打开的项目: (暂无记录)".to_string();
    }
    let mut out = format!("最近打开的项目 ({} 项):\n", items.len());
    for (idx, item) in items.iter().enumerate() {
        let pin = if item.pinned { "[置顶] " } else { "" };
        let pkg = item
            .package
            .as_deref()
            .map(|p| format!(" ({p})"))
            .unwrap_or_default();
        let idx_tag = if item.has_index { " [已索引]" } else { "" };
        let missing_tag = if !item.exists { " [文件缺失]" } else { "" };
        out.push_str(&format!(
            "  {}. {}{}{} · {} · {} 类{}{}\n     {}\n",
            idx + 1,
            pin,
            item.file_name,
            pkg,
            fmt_human_bytes(item.file_size),
            item.class_count,
            idx_tag,
            missing_tag,
            item.path
        ));
    }
    out
}

fn append_diagnostics_text<T: Serialize>(out: &mut String, env: &ResponseEnvelope<T>) {
    if !env.anomalies.is_empty() {
        out.push_str(&format!("Anomalies ({}):\n", env.anomalies.len()));
        for a in &env.anomalies {
            out.push_str(&format!(
                "  ! [{}] {} @ {}: {}\n",
                a.layer, a.kind, a.location, a.message
            ));
        }
    }
    if !env.coverage_gaps.is_empty() {
        out.push_str(&format!("Coverage gaps ({}):\n", env.coverage_gaps.len()));
        for g in &env.coverage_gaps {
            out.push_str(&format!("  ? [{}] {}: {}\n", g.kind, g.location, g.message));
        }
    }
}

