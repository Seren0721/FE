//! Compact per-method Dalvik taint summary extractor for inter-procedural
//! Source -> Sanitizer -> Sink analysis.
//!
//! Uses a fixed-size `Copy` 4-field register lattice (`param_mask: u16`, `src_mask: u16`,
//! `call_ret_mask: u32`, `san_mask: u8`) with a bounded 2-pass linear scan over method
//! bytecode, keeping memory tiny and runtime fast even on 200k-class commercial APKs.

use crate::{DexFile, format_type_descriptor};
use serde::Serialize;
use std::collections::HashMap;

pub const SAN_PATH: u8 = 1 << 0;
pub const SAN_URL: u8 = 1 << 1;
pub const SAN_SQL: u8 = 1 << 2;
pub const SAN_HTML: u8 = 1 << 3;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct RegTaint {
    /// Bit `k` set if register may carry data from incoming parameter `k` (0..16; excludes `this`).
    param_mask: u16,
    /// Bit `i` set if register may carry data from `summary.local_sources[i]`.
    src_mask: u16,
    /// Bit `c` set if register may carry return value of `summary.call_sites[c]`.
    call_ret_mask: u32,
    /// Bitmask of sanitizers (`SAN_*`) applied along flow into this register.
    san_mask: u8,
}

impl RegTaint {
    fn is_tainted(self) -> bool {
        self.param_mask != 0 || self.src_mask != 0 || self.call_ret_mask != 0
    }

    fn join(self, other: Self) -> Self {
        let san = if self.is_tainted() && other.is_tainted() {
            // Intersection of sanitizers when joining two tainted paths (sound!)
            self.san_mask & other.san_mask
        } else if self.is_tainted() {
            self.san_mask
        } else {
            other.san_mask
        };
        Self {
            param_mask: self.param_mask | other.param_mask,
            src_mask: self.src_mask | other.src_mask,
            call_ret_mask: self.call_ret_mask | other.call_ret_mask,
            san_mask: san,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct TaintSourceHit {
    pub kind: String,
    pub pc: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct TaintSinkUse {
    pub sink_kind: String,
    pub title: String,
    pub cwe: String,
    pub severity: String,
    /// Which sanitizer bit(s) neutralize this sink (`SAN_PATH` / `SAN_URL` / `SAN_SQL` / `SAN_HTML`).
    pub expected_san_mask: u8,
    pub pc: u32,
    pub param_mask: u16,
    pub src_mask: u16,
    pub call_ret_mask: u32,
    pub reg_san_mask: u8,
}

#[derive(Debug, Clone, Serialize)]
pub struct CallSiteFlow {
    pub callee_method_id: String,
    pub pc: u32,
    /// `(arg_param_index, param_mask, src_mask, call_ret_mask, san_mask)` for each tainted argument.
    pub tainted_args: Vec<(u8, u16, u16, u32, u8)>,
}

/// Compact per-method taint transfer summary across one DEX method.
#[derive(Debug, Clone, Serialize)]
pub struct MethodTaintSummary {
    pub class_name: String,
    pub method_id: String,
    pub dex_name: String,
    pub local_sources: Vec<TaintSourceHit>,
    pub method_sanitizers: Vec<String>,
    pub method_san_mask: u8,
    pub sinks: Vec<TaintSinkUse>,
    pub call_sites: Vec<CallSiteFlow>,
    pub return_param_mask: u16,
    pub return_src_mask: u16,
    pub return_call_ret_mask: u32,
    pub return_san_mask: u8,
}

#[derive(Debug, Clone, Copy)]
enum MethodRole {
    Source(&'static str),
    Sink {
        kind: &'static str,
        title: &'static str,
        cwe: &'static str,
        severity: &'static str,
        /// Bitmask of logical argument indices (excluding `this` for virtual calls; 0 = first arg)
        arg_mask: u32,
        /// If true, receiver (`this`) is checked instead of args
        check_recv: bool,
        expected_san: u8,
    },
    Sanitizer(&'static str, u8),
    Propagator {
        /// Also taints receiver (e.g. `StringBuilder.append`, `Intent.putExtra`/`setData`)
        mutates_recv: bool,
    },
    AppCall,
    Ignore,
}

fn classify_method_role(cls_desc: &str, mname: &str) -> MethodRole {
    // 1. External / IPC / Web / Clipboard / ContentResolver Sources
    match (cls_desc, mname) {
        (
            "Landroid/net/Uri;",
            "getQueryParameter"
            | "getQueryParameters"
            | "getQuery"
            | "getEncodedQuery"
            | "getPath"
            | "getEncodedPath"
            | "getFragment"
            | "getSchemeSpecificPart",
        ) => return MethodRole::Source("Uri.query/path"),
        (
            "Landroid/content/Intent;",
            "getStringExtra"
            | "getCharSequenceExtra"
            | "getData"
            | "getDataString"
            | "getExtras"
            | "getBundleExtra"
            | "getParcelableExtra"
            | "getSerializableExtra"
            | "getStringArrayExtra"
            | "getStringArrayListExtra",
        ) => return MethodRole::Source("Intent.extra/data"),
        (
            "Landroid/os/Bundle;" | "Landroid/os/BaseBundle;",
            "getString" | "getCharSequence" | "get" | "getParcelable" | "getSerializable",
        ) => return MethodRole::Source("Bundle.param"),
        ("Landroid/webkit/WebResourceRequest;", "getUrl") => {
            return MethodRole::Source("WebResourceRequest.getUrl");
        }
        (
            "Landroid/content/ClipboardManager;",
            "getPrimaryClip" | "getText",
        )
        | (
            "Landroid/content/ClipData$Item;",
            "getText" | "coerceToText" | "getHtmlText" | "getUri",
        ) => return MethodRole::Source("Clipboard.data"),
        ("Landroid/database/Cursor;", "getString") => {
            return MethodRole::Source("Cursor.getString");
        }
        _ => {}
    }

    // 2. Security Sanitizers
    match (cls_desc, mname) {
        ("Ljava/io/File;", "getCanonicalPath" | "getCanonicalFile") => {
            return MethodRole::Sanitizer("File.getCanonicalPath", SAN_PATH);
        }
        ("Landroid/net/Uri;", "getLastPathSegment") => {
            return MethodRole::Sanitizer("Uri.getLastPathSegment", SAN_PATH);
        }
        ("Landroid/net/Uri;" | "Ljava/net/URL;", "getHost") => {
            return MethodRole::Sanitizer("Uri.getHost", SAN_URL);
        }
        ("Landroid/text/TextUtils;", "htmlEncode")
        | ("Landroid/text/Html;", "escapeHtml")
        | ("Ljava/net/URLEncoder;", "encode") => {
            return MethodRole::Sanitizer("Html/UrlEncode", SAN_HTML | SAN_URL);
        }
        ("Landroid/database/sqlite/SQLiteStatement;", "bindString") => {
            return MethodRole::Sanitizer("SQLiteStatement.bindString", SAN_SQL);
        }
        _ => {}
    }

    // 3. High-Impact Sinks
    match (cls_desc, mname) {
        (
            "Landroid/webkit/WebView;" | "Lcom/tencent/smtt/sdk/WebView;",
            "evaluateJavascript" | "evaluateJavaScript",
        ) => {
            return MethodRole::Sink {
                kind: "webview_eval_js",
                title: "跨方法污点流入 WebView.evaluateJavascript (脚本注入风险)",
                cwe: "CWE-79",
                severity: "high",
                arg_mask: 1 << 0,
                check_recv: false,
                expected_san: SAN_HTML | SAN_URL,
            };
        }
        ("Landroid/webkit/WebView;" | "Lcom/tencent/smtt/sdk/WebView;", "loadUrl") => {
            return MethodRole::Sink {
                kind: "webview_load_url",
                title: "跨方法污点流入 WebView.loadUrl (任意 URL/JS 加载风险)",
                cwe: "CWE-79",
                severity: "high",
                arg_mask: 1 << 0,
                check_recv: false,
                expected_san: SAN_URL,
            };
        }
        (
            "Landroid/webkit/WebView;" | "Lcom/tencent/smtt/sdk/WebView;",
            "loadDataWithBaseURL" | "loadData",
        ) => {
            return MethodRole::Sink {
                kind: "webview_load_data",
                title: "跨方法污点流入 WebView.loadData/loadDataWithBaseURL",
                cwe: "CWE-79",
                severity: "high",
                arg_mask: (1 << 0) | (1 << 1),
                check_recv: false,
                expected_san: SAN_HTML | SAN_URL,
            };
        }
        ("Ljava/lang/Runtime;", "exec") | ("Ljava/lang/ProcessBuilder;", "<init>" | "command") => {
            return MethodRole::Sink {
                kind: "command_exec",
                title: "跨方法污点流入命令执行 (Runtime.exec / ProcessBuilder)",
                cwe: "CWE-78",
                severity: "high",
                arg_mask: 1 << 0,
                check_recv: false,
                expected_san: 0,
            };
        }
        (
            "Landroid/database/sqlite/SQLiteDatabase;",
            "rawQuery" | "execSQL" | "rawQueryWithFactory",
        ) => {
            return MethodRole::Sink {
                kind: "sql_exec",
                title: "跨方法污点流入原生 SQL 执行 (SQLiteDatabase.rawQuery/execSQL)",
                cwe: "CWE-89",
                severity: "high",
                arg_mask: 1 << 0,
                check_recv: false,
                expected_san: SAN_SQL,
            };
        }
        (
            "Ljava/io/FileOutputStream;" | "Ljava/io/FileInputStream;" | "Ljava/io/FileWriter;"
            | "Ljava/io/FileReader;",
            "<init>",
        ) => {
            return MethodRole::Sink {
                kind: "file_io",
                title: "跨方法污点流入文件读写路径 (路径穿越 / Dirty Stream 风险)",
                cwe: "CWE-22",
                severity: "high",
                arg_mask: 1 << 0,
                check_recv: false,
                expected_san: SAN_PATH,
            };
        }
        (
            "Ldalvik/system/DexClassLoader;"
            | "Ldalvik/system/PathClassLoader;"
            | "Ldalvik/system/InMemoryDexClassLoader;",
            "<init>",
        )
        | ("Ljava/lang/System;", "load") => {
            return MethodRole::Sink {
                kind: "dynamic_code_load",
                title: "跨方法污点流入动态代码/原生库加载 (DexClassLoader / System.load)",
                cwe: "CWE-427",
                severity: "high",
                arg_mask: 1 << 0,
                check_recv: false,
                expected_san: SAN_PATH,
            };
        }
        ("Landroid/content/Intent;", "parseUri") => {
            return MethodRole::Sink {
                kind: "intent_parse_uri",
                title: "跨方法污点流入 Intent.parseUri (Intent 重定向风险)",
                cwe: "CWE-927",
                severity: "high",
                arg_mask: 1 << 0,
                check_recv: false,
                expected_san: SAN_URL,
            };
        }
        (
            "Landroid/content/Context;"
            | "Landroid/app/Activity;"
            | "Landroid/content/ContextWrapper;",
            "startActivity" | "startActivityForResult" | "sendBroadcast" | "startService",
        ) => {
            return MethodRole::Sink {
                kind: "intent_redirect",
                title: "跨方法污点流入组件拉起 (startActivity / sendBroadcast 重定向)",
                cwe: "CWE-927",
                severity: "medium",
                arg_mask: 1 << 0,
                check_recv: false,
                expected_san: SAN_URL,
            };
        }
        ("Ljava/io/ObjectInputStream;", "readObject") => {
            return MethodRole::Sink {
                kind: "unsafe_deserialization",
                title: "跨方法污点流入 ObjectInputStream.readObject 反序列化",
                cwe: "CWE-502",
                severity: "high",
                arg_mask: 0,
                check_recv: true,
                expected_san: 0,
            };
        }
        _ => {}
    }

    // 4. Common pure propagators (strings, builders, files, URIs, intents, JSON, collections)
    if matches!(
        cls_desc,
        "Ljava/lang/String;"
            | "Ljava/lang/CharSequence;"
            | "Ljava/net/URLDecoder;"
            | "Lkotlin/text/StringsKt;"
            | "Lkotlin/jvm/internal/Intrinsics;"
            | "Ljava/util/Objects;"
            | "Lorg/json/JSONObject;"
            | "Lorg/json/JSONArray;"
            | "Landroid/net/Uri;"
            | "Ljava/net/URI;"
            | "Ljava/net/URL;"
    ) {
        return MethodRole::Propagator {
            mutates_recv: false,
        };
    }
    if matches!(
        cls_desc,
        "Ljava/lang/StringBuilder;"
            | "Ljava/lang/StringBuffer;"
            | "Ljava/io/File;"
            | "Landroid/content/Intent;"
            | "Landroid/net/Uri$Builder;"
            | "Landroid/os/Bundle;"
            | "Ljava/io/ByteArrayInputStream;"
            | "Ljava/io/ObjectInputStream;"
    ) {
        return MethodRole::Propagator {
            mutates_recv: matches!(
                mname,
                "<init>"
                    | "append"
                    | "putExtra"
                    | "setData"
                    | "setClassName"
                    | "setComponent"
                    | "appendPath"
                    | "appendQueryParameter"
                    | "putString"
            ),
        };
    }

    // 5. Ignore JDK/AndroidX/Kotlin stdlib methods for inter-procedural edges
    if is_ignored_framework_desc(cls_desc) {
        MethodRole::Ignore
    } else {
        MethodRole::AppCall
    }
}

fn is_ignored_framework_desc(desc: &str) -> bool {
    desc.starts_with("Ljava/")
        || desc.starts_with("Ljavax/")
        || desc.starts_with("Landroid/")
        || desc.starts_with("Landroidx/")
        || desc.starts_with("Lkotlin/")
        || desc.starts_with("Lkotlinx/")
        || desc.starts_with("Ldalvik/")
        || desc.starts_with("Lcom/google/android/")
        || desc.starts_with("Lcom/google/gson/")
        || desc.starts_with("Lorg/apache/")
        || desc.starts_with("Lorg/json/")
        || desc.starts_with("Lorg/xml/")
        || desc.starts_with("Lorg/w3c/")
        || desc.starts_with("Lokhttp3/")
        || desc.starts_with("Lokio/")
}

impl<'a> DexFile<'a> {
    /// Extracts compact per-method taint transfer summaries across all non-framework classes
    /// in this DEX for cross-method / cross-DEX taint propagation.
    pub fn extract_taint_summaries(&self, dex_name: &str) -> Vec<MethodTaintSummary> {
        let num_mids = self.header.method_ids_size as usize;
        if num_mids == 0 {
            return Vec::new();
        }
        // Step 1: Classify every method_id in O(method_ids_size)
        let mut roles: Vec<MethodRole> = Vec::with_capacity(num_mids);
        for mid in 0..num_mids {
            let role = match self.get_method_class_and_name(mid as u32) {
                Ok((cls_desc, mname)) => classify_method_role(&cls_desc, &mname),
                Err(_) => MethodRole::Ignore,
            };
            roles.push(role);
        }

        let mut summaries: Vec<MethodTaintSummary> = Vec::new();
        let mut class_name_cache: HashMap<u32, String> = HashMap::new();
        let mut method_id_cache: HashMap<u32, String> = HashMap::new();

        for (class_type_idx, midx, code_off) in self.iter_method_code_offs() {
            let Some(desc_bytes) = self.get_type_descriptor_bytes(class_type_idx) else {
                continue;
            };
            let Ok(desc_str) = std::str::from_utf8(desc_bytes) else {
                continue;
            };
            if is_ignored_framework_desc(desc_str) {
                continue;
            }
            let Ok(code) = self.decode_code_item_light(code_off) else {
                continue;
            };
            if code.registers_size == 0 || code.registers_size > 256 || code.insns.len() > 1500 {
                continue;
            }

            // Fast pre-filter: skip methods that contain zero sources, sinks, sanitizers, app calls,
            // AND cannot return a transformed parameter (`return-object` / `Propagator`).
            let mut has_interesting = false;
            let mut has_return_val = false;
            let mut has_back_branch = false;
            for insn in &code.insns {
                if insn.is_invoke()
                    && let Some(callee) = insn.ref_index
                    && let Some(r) = roles.get(callee as usize)
                    && !matches!(r, MethodRole::Ignore)
                {
                    has_interesting = true;
                }
                if matches!(insn.opcode, 0x0f..=0x11) {
                    has_return_val = true;
                }
                if let Some(t) = insn.branch_target
                    && t <= insn.pc
                {
                    has_back_branch = true;
                }
            }
            if !has_interesting && !(has_return_val && code.ins_size > 0) {
                continue;
            }

            let Ok((_, params, ret_ty, mname)) = self.get_method_ref(midx) else {
                continue;
            };
            if mname == "<clinit>" {
                continue;
            }

            let reg_count = code.registers_size as usize;
            let ins_size = code.ins_size as usize;
            if ins_size > reg_count {
                continue;
            }
            let mut regs = vec![RegTaint::default(); reg_count];

            // Compute whether this method has an implicit `this` slot by comparing `ins_size`
            // against total parameter width!
            let param_slots: usize = params
                .iter()
                .map(|p| if matches!(p.as_str(), "long" | "double") { 2 } else { 1 })
                .sum();
            let has_this = ins_size > param_slots;
            let mut reg_pos = reg_count - ins_size + usize::from(has_this);
            for (pidx, pty) in params.iter().enumerate() {
                if reg_pos < reg_count && pidx < 16 {
                    regs[reg_pos].param_mask = 1u16 << pidx;
                }
                reg_pos += if matches!(pty.as_str(), "long" | "double") {
                    2
                } else {
                    1
                };
            }

            let mut local_sources: Vec<TaintSourceHit> = Vec::new();
            let mut method_sanitizers: Vec<String> = Vec::new();
            let mut method_san_mask: u8 = 0;
            let mut sinks: Vec<TaintSinkUse> = Vec::new();
            let mut call_sites: Vec<CallSiteFlow> = Vec::new();
            let mut call_site_by_pc: HashMap<u32, usize> = HashMap::new();
            let mut return_taint = RegTaint::default();

            let passes = if has_back_branch { 2 } else { 1 };
            for pass in 0..passes {
                let record_outputs = pass == passes - 1;
                let mut last_result = RegTaint::default();

                for insn in &code.insns {
                    if insn.is_payload {
                        continue;
                    }
                    match insn.opcode {
                        // move*
                        0x01..=0x09 => {
                            if let (Some(&d), Some(&s)) = (insn.regs.first(), insn.regs.get(1))
                                && (d as usize) < reg_count
                                && (s as usize) < reg_count
                            {
                                regs[d as usize] = regs[s as usize];
                            }
                        }
                        // move-result*
                        0x0a..=0x0c => {
                            if let Some(&d) = insn.regs.first()
                                && (d as usize) < reg_count
                            {
                                regs[d as usize] = last_result;
                            }
                        }
                        // return / return-wide / return-object
                        0x0f..=0x11 => {
                            if record_outputs
                                && let Some(&s) = insn.regs.first()
                                && (s as usize) < reg_count
                            {
                                return_taint = return_taint.join(regs[s as usize]);
                            }
                        }
                        // const* clears taint
                        0x12..=0x1c => {
                            if let Some(&d) = insn.regs.first()
                                && (d as usize) < reg_count
                            {
                                regs[d as usize] = RegTaint::default();
                            }
                        }
                        // check-cast preserves taint
                        0x1f => {}
                        // new-instance / new-array clears taint on fresh allocation
                        0x22 | 0x23 => {
                            if let Some(&d) = insn.regs.first()
                                && (d as usize) < reg_count
                            {
                                regs[d as usize] = RegTaint::default();
                            }
                        }
                        // aget* propagates array taint to element
                        0x44..=0x4a => {
                            if let (Some(&d), Some(&arr)) = (insn.regs.first(), insn.regs.get(1))
                                && (d as usize) < reg_count
                                && (arr as usize) < reg_count
                            {
                                regs[d as usize] = regs[arr as usize];
                            }
                        }
                        // aput* propagates value taint into array
                        0x4b..=0x51 => {
                            if let (Some(&v), Some(&arr)) = (insn.regs.first(), insn.regs.get(1))
                                && (v as usize) < reg_count
                                && (arr as usize) < reg_count
                            {
                                regs[arr as usize] = regs[arr as usize].join(regs[v as usize]);
                            }
                        }
                        // iget* propagates receiver taint when receiver is tainted
                        0x52..=0x58 => {
                            if let (Some(&d), Some(&obj)) = (insn.regs.first(), insn.regs.get(1))
                                && (d as usize) < reg_count
                                && (obj as usize) < reg_count
                            {
                                regs[d as usize] = regs[obj as usize];
                            }
                        }
                        // invoke-*
                        0x6e..=0x72 | 0x74..=0x78 => {
                            last_result = RegTaint::default();
                            let Some(callee) = insn.ref_index else {
                                continue;
                            };
                            let Some(&role) = roles.get(callee as usize) else {
                                continue;
                            };
                            let is_static = matches!(insn.opcode, 0x71 | 0x77);
                            let arg_slice = if is_static || insn.regs.is_empty() {
                                insn.regs.as_slice()
                            } else {
                                &insn.regs[1..]
                            };
                            let recv_taint = if !is_static && !insn.regs.is_empty() {
                                regs.get(insn.regs[0] as usize).copied().unwrap_or_default()
                            } else {
                                RegTaint::default()
                            };

                            match role {
                                MethodRole::Source(kind) => {
                                    let src_idx = if let Some(existing) = local_sources
                                        .iter()
                                        .position(|s| s.kind == kind && s.pc == insn.pc)
                                    {
                                        existing
                                    } else if local_sources.len() < 16 {
                                        let idx = local_sources.len();
                                        local_sources.push(TaintSourceHit {
                                            kind: kind.to_string(),
                                            pc: insn.pc,
                                        });
                                        idx
                                    } else {
                                        15
                                    };
                                    last_result = RegTaint {
                                        param_mask: 0,
                                        src_mask: 1u16 << (src_idx.min(15)),
                                        call_ret_mask: 0,
                                        san_mask: 0,
                                    };
                                }
                                MethodRole::Sanitizer(sname, sbit) => {
                                    method_san_mask |= sbit;
                                    if !method_sanitizers.iter().any(|s| s == sname) {
                                        method_sanitizers.push(sname.to_string());
                                    }
                                    let mut combined = recv_taint;
                                    for &r in arg_slice {
                                        if let Some(&rt) = regs.get(r as usize) {
                                            combined = combined.join(rt);
                                        }
                                    }
                                    if combined.is_tainted() {
                                        combined.san_mask |= sbit;
                                    }
                                    last_result = combined;
                                }
                                MethodRole::Sink {
                                    kind,
                                    title,
                                    cwe,
                                    severity,
                                    arg_mask,
                                    check_recv,
                                    expected_san,
                                } => {
                                    if record_outputs {
                                        let mut agg = RegTaint::default();
                                        if check_recv {
                                            agg = agg.join(recv_taint);
                                        }
                                        for (ai, &r) in arg_slice.iter().enumerate() {
                                            if ai < 32
                                                && (arg_mask & (1u32 << ai)) != 0
                                                && let Some(&rt) = regs.get(r as usize)
                                            {
                                                agg = agg.join(rt);
                                            }
                                        }
                                        if agg.is_tainted() {
                                            sinks.push(TaintSinkUse {
                                                sink_kind: kind.to_string(),
                                                title: title.to_string(),
                                                cwe: cwe.to_string(),
                                                severity: severity.to_string(),
                                                expected_san_mask: expected_san,
                                                pc: insn.pc,
                                                param_mask: agg.param_mask,
                                                src_mask: agg.src_mask,
                                                call_ret_mask: agg.call_ret_mask,
                                                reg_san_mask: agg.san_mask,
                                            });
                                        }
                                    }
                                }
                                MethodRole::Propagator { mutates_recv } => {
                                    let mut combined = recv_taint;
                                    for &r in arg_slice {
                                        if let Some(&rt) = regs.get(r as usize) {
                                            combined = combined.join(rt);
                                        }
                                    }
                                    last_result = combined;
                                    if mutates_recv
                                        && !is_static
                                        && let Some(&rr) = insn.regs.first()
                                        && (rr as usize) < reg_count
                                    {
                                        regs[rr as usize] = combined;
                                    }
                                }
                                MethodRole::AppCall => {
                                    let mut tainted_args = Vec::new();
                                    // Map register positions to logical callee param indices
                                    let callee_params = self
                                        .get_method_ref(callee)
                                        .map(|(_, p, _, _)| p)
                                        .unwrap_or_default();
                                    let mut rcur = 0usize;
                                    for (pidx, pty) in callee_params.iter().enumerate() {
                                        if let Some(&r) = arg_slice.get(rcur)
                                            && let Some(&rt) = regs.get(r as usize)
                                            && rt.is_tainted()
                                            && pidx < 16
                                        {
                                            tainted_args.push((
                                                pidx as u8,
                                                rt.param_mask,
                                                rt.src_mask,
                                                rt.call_ret_mask,
                                                rt.san_mask,
                                            ));
                                        }
                                        rcur += if matches!(pty.as_str(), "long" | "double") {
                                            2
                                        } else {
                                            1
                                        };
                                    }
                                    let site_idx =
                                        if let Some(&idx) = call_site_by_pc.get(&insn.pc) {
                                            if record_outputs {
                                                call_sites[idx].tainted_args = tainted_args;
                                            }
                                            Some(idx)
                                        } else if call_sites.len() < 32 {
                                            let callee_id = method_id_cache
                                                .entry(callee)
                                                .or_insert_with(|| match self.get_method_ref(callee) {
                                                    Ok((cd, cp, cr, cm)) => format!(
                                                        "method:{}#{cm}({}):{cr}",
                                                        format_type_descriptor(&cd),
                                                        cp.join(",")
                                                    ),
                                                    Err(_) => format!("method:unknown#m{callee}"),
                                                })
                                                .clone();
                                            let idx = call_sites.len();
                                            call_sites.push(CallSiteFlow {
                                                callee_method_id: callee_id,
                                                pc: insn.pc,
                                                tainted_args,
                                            });
                                            call_site_by_pc.insert(insn.pc, idx);
                                            Some(idx)
                                        } else {
                                            None
                                        };
                                    if let Some(sidx) = site_idx {
                                        last_result = RegTaint {
                                            param_mask: 0,
                                            src_mask: 0,
                                            call_ret_mask: 1u32 << sidx,
                                            san_mask: 0,
                                        };
                                    }
                                }
                                MethodRole::Ignore => {}
                            }
                        }
                        _ => {}
                    }
                }
            }

            // Retain only summaries that participate in a source, sink, return-taint, or tainted call!
            let has_tainted_call = call_sites.iter().any(|c| !c.tainted_args.is_empty());
            let has_ret_flow = return_taint.is_tainted() && ret_ty != "void";
            let keeps_ret_source_site =
                !call_sites.is_empty() && (!sinks.is_empty() || has_ret_flow || has_tainted_call);
            if local_sources.is_empty()
                && sinks.is_empty()
                && !has_tainted_call
                && !has_ret_flow
                && !keeps_ret_source_site
            {
                continue;
            }

            let class_name = class_name_cache
                .entry(class_type_idx)
                .or_insert_with(|| format_type_descriptor(desc_str))
                .clone();
            let method_id = format!(
                "method:{class_name}#{mname}({}):{ret_ty}",
                params.join(",")
            );
            summaries.push(MethodTaintSummary {
                class_name,
                method_id,
                dex_name: dex_name.to_string(),
                local_sources,
                method_sanitizers,
                method_san_mask,
                sinks,
                call_sites,
                return_param_mask: return_taint.param_mask,
                return_src_mask: return_taint.src_mask,
                return_call_ret_mask: return_taint.call_ret_mask,
                return_san_mask: return_taint.san_mask,
            });
        }

        summaries
    }
}
