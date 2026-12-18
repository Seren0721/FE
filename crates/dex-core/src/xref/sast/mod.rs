//! Single-pass bitmask-accelerated DEX SAST vulnerability scanner.
//!
//! Uses `u128` method-tag bitmasks and `u32` string-tag bitmasks built once per DEX,
//! keeping method scanning fast and extensible without hitting 64-bit tag ceilings.

mod helpers;
mod rules;
mod tags;
pub mod taint;

pub use taint::{
    CallSiteFlow, MethodTaintSummary, SAN_HTML, SAN_PATH, SAN_SQL, SAN_URL, TaintSinkUse,
    TaintSourceHit,
};

use super::{
    DexSastScanResult, LocalServerCandidate, MethodSastHit, XBridgeMethodEntry,
};
use crate::bytecode::{DecodedInsn, RefKind, decode_instruction_stream};
use crate::{DexFile, format_type_descriptor, next_uleb, read_u16, read_u32};
use helpers::{
    CryptoLiteralOrigin, classify_local_server_framework, extract_fill_array_bytes,
    is_excluded_aidl_framework, is_excluded_local_server_framework, is_plausible_bridge_name,
};
use rules::{
    eval_component_and_path_rules, eval_storage_crypto_and_exec_rules, eval_webview_and_url_rules,
};
use std::collections::{HashMap, HashSet};
use tags::*;

#[derive(Default)]
struct ClassSastState {
    is_aidl_stub_subclass: bool,
    is_raw_binder_subclass: bool,
    is_local_server_subclass: bool,
    has_caller_uid_check: bool,
    overrides_on_transact: bool,
    aidl_ipc_methods: Vec<(String, String, u32)>,
    xbridge_access: Option<&'static str>,
    xbridge_name: Option<String>,
    static_str_fields: HashMap<u32, u32>,
    emitted_local_server: bool,
    compiled_regexes: Vec<String>,
    has_ext_input: bool,
    js_sinks: Vec<(u32, String, u32, bool)>,
    clip_get: Option<(String, u32)>,
    has_clip_parse: bool,
    has_clip_dispatch: bool,
    has_foreground_hook: bool,
    emitted_clipboard: bool,
}

struct MethodBytecodeScan {
    calls: u128,
    dexvmp_call_sites: usize,
    saw_flag_mutable: bool,
    saw_flag_immutable: bool,
    saw_display_name: bool,
    saw_dotdot_str: bool,
    saw_hotpatch_str: bool,
    hotpatch_pc: u32,
    mixed_content_zero: bool,
    saw_http_scheme_str: bool,
    saw_non_http_scheme_str: bool,
    saw_js_scheme_str: bool,
    startswith_url_hit: Option<(u32, u32)>,
    eval_js_dynamic_pc: Option<u32>,
    compiled_regex_sites: Vec<(u32, Option<u32>)>,
    called_method_idxs: Vec<u32>,
    sql_exec_sites: Vec<(u32, bool, bool)>,
    method_xbridge_access: Option<&'static str>,
    method_stored_name: Option<String>,
    method_returned_str: Option<u32>,
    method_const_strings: Vec<u32>,
    localhost_hints: Vec<String>,
    cred_key_hits: Vec<String>,
    key_spec_sites: Vec<(u32, u32, Option<CryptoLiteralOrigin>, Option<u32>)>,
    iv_spec_sites: Vec<(u32, Option<CryptoLiteralOrigin>)>,
    local_server_site: Option<(u32, u32, Option<i64>)>,
}

struct MethodRuleCtx<'a> {
    class_desc: &'a str,
    class_name: String,
    method_id: String,
    mname: String,
    ret: String,
    params: Vec<String>,
    method_idx: u32,
    code_off: u32,
    tries_size: u16,
    implicit_mutable_sdk: bool,
    exported_classes: &'a HashSet<String>,
    insns: &'a [DecodedInsn],
    scan: &'a MethodBytecodeScan,
}

impl<'a> MethodRuleCtx<'a> {
    fn first_pc_for(&self, tags: &SastTagTables, target_tag: u128) -> u32 {
        self.insns
            .iter()
            .find(|i| {
                i.ref_kind == Some(RefKind::Method)
                    && i.ref_index
                        .and_then(|r| tags.method_tags.get(&r))
                        .is_some_and(|t| (t & target_tag) != 0)
            })
            .map(|i| i.pc)
            .unwrap_or(0)
    }

    fn push_hit(
        &self,
        result: &mut DexSastScanResult,
        rule_id: &'static str,
        pc: u32,
        detail: Option<String>,
    ) {
        result.hits.push(MethodSastHit {
            rule_id,
            class_name: self.class_name.clone(),
            method_id: self.method_id.clone(),
            pc,
            detail,
        });
    }
}

fn scan_method_bytecode(
    dex: &DexFile<'_>,
    units: &[u16],
    insns: &[DecodedInsn],
    tags: &SastTagTables,
    class_state: &mut ClassSastState,
) -> MethodBytecodeScan {
    let mut calls: u128 = 0;
    let mut dexvmp_call_sites: usize = 0;
    let mut saw_flag_mutable = false;
    let mut saw_flag_immutable = false;
    let mut saw_display_name = false;
    let mut saw_dotdot_str = false;
    let mut saw_hotpatch_str = false;
    let mut hotpatch_pc = 0u32;
    let mut mixed_content_zero = false;
    let mut saw_http_scheme_str = false;
    let mut saw_non_http_scheme_str = false;
    let mut saw_js_scheme_str = false;
    let mut startswith_url_hit: Option<(u32, u32)> = None;
    let mut eval_js_dynamic_pc: Option<u32> = None;
    let mut compiled_regex_sites: Vec<(u32, Option<u32>)> = Vec::new();
    let mut called_method_idxs: Vec<u32> = Vec::new();
    let mut sql_exec_sites: Vec<(u32, bool, bool)> = Vec::new();
    let mut method_xbridge_access: Option<&'static str> = None;
    let mut method_stored_name: Option<String> = None;
    let mut method_returned_str: Option<u32> = None;
    let mut reg_consts: [Option<i64>; 32] = [None; 32];
    let mut reg_strings: [Option<u32>; 32] = [None; 32];
    let mut reg_from_concat: [bool; 32] = [false; 32];
    let mut reg_bytes_origin: [Option<CryptoLiteralOrigin>; 32] = std::array::from_fn(|_| None);
    let mut pending_bytes_origin: Option<CryptoLiteralOrigin> = None;
    let mut pending_from_concat = false;
    let mut method_const_strings: Vec<u32> = Vec::new();
    let mut localhost_hints: Vec<String> = Vec::new();
    let mut cred_key_hits: Vec<String> = Vec::new();
    let mut key_spec_sites: Vec<(u32, u32, Option<CryptoLiteralOrigin>, Option<u32>)> = Vec::new();
    let mut iv_spec_sites: Vec<(u32, Option<CryptoLiteralOrigin>)> = Vec::new();
    let mut local_server_site: Option<(u32, u32, Option<i64>)> = None;

    for insn in insns {
        if insn.is_payload {
            continue;
        }
        // Capture `move-result-object` (`0x0c`) after `String.getBytes()` / `toCharArray()` / concat
        if insn.opcode == 0x0c {
            if let Some(&dst) = insn.regs.first()
                && (dst as usize) < reg_strings.len()
            {
                // Dynamic return overwrites any prior compile-time const-string in `dst`
                reg_strings[dst as usize] = None;
                reg_consts[dst as usize] = None;
                reg_from_concat[dst as usize] = pending_from_concat;
                if let Some(origin) = pending_bytes_origin.take() {
                    reg_bytes_origin[dst as usize] = Some(origin);
                } else {
                    reg_bytes_origin[dst as usize] = None;
                }
            } else {
                pending_bytes_origin = None;
            }
            pending_from_concat = false;
        } else if !matches!(insn.opcode, 0x6e..=0x78) {
            pending_bytes_origin = None;
            pending_from_concat = false;
        }

        // Capture `fill-array-data` (`0x26`) byte arrays for hardcoded key/IV literals
        if insn.opcode == 0x26
            && let Some(&arr_reg) = insn.regs.first()
            && (arr_reg as usize) < reg_bytes_origin.len()
            && let Some(target_pc) = insn.branch_target
            && let Some(bytes) = extract_fill_array_bytes(units, target_pc)
            && (8..=64).contains(&bytes.len())
        {
            reg_bytes_origin[arr_reg as usize] =
                Some(CryptoLiteralOrigin::Bytes(bytes));
        }

        if let Some(lit) = insn.literal {
            if let Some(&dst) = insn.regs.first()
                && (dst as usize) < reg_consts.len()
                && matches!(insn.opcode, 0x12..=0x15)
            {
                reg_consts[dst as usize] = Some(lit);
                reg_strings[dst as usize] = None;
                reg_bytes_origin[dst as usize] = None;
            }
            if lit > 0 && lit < 0x4000_0000 {
                if (lit & 0x0200_0000) != 0 {
                    saw_flag_mutable = true;
                }
                if (lit & 0x0400_0000) != 0 {
                    saw_flag_immutable = true;
                }
            }
        }
        // Propagate `move-object` (`0x07..=0x09`) for const-string & bytes origin tracking
        if matches!(insn.opcode, 0x07..=0x09)
            && insn.regs.len() >= 2
            && (insn.regs[0] as usize) < reg_strings.len()
            && (insn.regs[1] as usize) < reg_strings.len()
        {
            reg_strings[insn.regs[0] as usize] =
                reg_strings[insn.regs[1] as usize];
            reg_from_concat[insn.regs[0] as usize] =
                reg_from_concat[insn.regs[1] as usize];
            reg_bytes_origin[insn.regs[0] as usize] =
                reg_bytes_origin[insn.regs[1] as usize].clone();
        } else if insn.opcode == 0x11
            && let Some(&ret_reg) = insn.regs.first()
            && (ret_reg as usize) < reg_strings.len()
            && let Some(sidx) = reg_strings[ret_reg as usize]
        {
            method_returned_str = Some(sidx);
        }

        let (Some(rk), Some(idx)) = (insn.ref_kind, insn.ref_index) else {
            continue;
        };
        match rk {
            RefKind::Method => {
                if matches!(insn.opcode, 0x6e..=0x78)
                    && called_method_idxs.len() < 48
                {
                    called_method_idxs.push(idx);
                }
                if let Some(&tag) = tags.method_tags.get(&idx) {
                    calls |= tag;
                    if (tag & M_DEXVMP_BRIDGE) != 0 {
                        dexvmp_call_sites += 1;
                    }
                    if (tag & (M_STR_GET_BYTES | M_STR_TO_CHAR_ARRAY)) != 0
                        && let Some(&src_reg) = insn.regs.first()
                        && (src_reg as usize) < reg_strings.len()
                        && let Some(sidx) = reg_strings[src_reg as usize]
                    {
                        pending_bytes_origin =
                            Some(CryptoLiteralOrigin::StringIdx(sidx));
                    }
                    if (tag & M_SECRET_KEY_SPEC) != 0 {
                        let key_origin = insn
                            .regs
                            .get(1)
                            .and_then(|&r| {
                                reg_bytes_origin.get(r as usize).and_then(|o| o.clone())
                            });
                        let algo_sidx = insn.regs.get(2).and_then(|&r| {
                            reg_strings.get(r as usize).copied().flatten()
                        });
                        key_spec_sites.push((insn.pc, idx, key_origin, algo_sidx));
                    }
                    if (tag & M_IV_SPEC_INIT) != 0 {
                        let iv_origin = insn
                            .regs
                            .get(1)
                            .and_then(|&r| {
                                reg_bytes_origin.get(r as usize).and_then(|o| o.clone())
                            });
                        iv_spec_sites.push((insn.pc, iv_origin));
                    }
                    if (tag & M_LOCAL_SERVER) != 0 && local_server_site.is_none() {
                        let port_lit = insn
                            .regs
                            .iter()
                            .skip(1)
                            .find_map(|&r| {
                                reg_consts
                                    .get(r as usize)
                                    .copied()
                                    .flatten()
                                    .filter(|&v| (1..=65535).contains(&v))
                            });
                        local_server_site = Some((insn.pc, idx, port_lit));
                    }
                    if (tag & M_WEB_MIXED_CONTENT) != 0
                        && let Some(&mode_reg) = insn.regs.get(1)
                        && (mode_reg as usize) < reg_consts.len()
                        && reg_consts[mode_reg as usize] == Some(0)
                    {
                        mixed_content_zero = true;
                    }
                    if (tag & M_STR_STARTS_WITH) != 0
                        && startswith_url_hit.is_none()
                        && let Some(&arg_reg) = insn.regs.get(1)
                        && (arg_reg as usize) < reg_strings.len()
                        && let Some(sidx) = reg_strings[arg_reg as usize]
                        && tags.special_strings
                            .get(&sidx)
                            .is_some_and(|f| (f & S_URL_PREFIX_NO_SLASH) != 0)
                    {
                        startswith_url_hit = Some((insn.pc, sidx));
                    }
                    if (tag & M_SB_TO_STRING) != 0
                        || ((tag & M_STR_CONCAT) != 0
                            && matches!(insn.opcode, 0x6e | 0x71 | 0x74 | 0x77))
                    {
                        pending_from_concat = true;
                    }
                    if (tag & M_SQL_EXEC) != 0 {
                        let sql_reg = insn.regs.get(1).copied();
                        let is_const = sql_reg
                            .and_then(|r| reg_strings.get(r as usize).copied().flatten())
                            .is_some();
                        let is_concat = sql_reg
                            .and_then(|r| reg_from_concat.get(r as usize).copied())
                            .unwrap_or(false);
                        sql_exec_sites.push((insn.pc, is_const, is_concat));
                    }
                    if (tag & M_WEB_EVAL_JS) != 0 && eval_js_dynamic_pc.is_none() {
                        let is_static_call = matches!(insn.opcode, 0x71 | 0x77);
                        let script_reg = if is_static_call {
                            insn.regs.first().copied()
                        } else {
                            insn.regs.get(1).copied()
                        };
                        let is_const = script_reg
                            .and_then(|r| reg_strings.get(r as usize).copied().flatten())
                            .is_some();
                        if !is_const {
                            eval_js_dynamic_pc = Some(insn.pc);
                        }
                    }
                    if (tag & M_WEB_LOAD_URL) != 0
                        && eval_js_dynamic_pc.is_none()
                        && saw_js_scheme_str
                    {
                        let url_reg = insn.regs.get(1).copied();
                        let is_const = url_reg
                            .and_then(|r| reg_strings.get(r as usize).copied().flatten())
                            .is_some();
                        if !is_const {
                            eval_js_dynamic_pc = Some(insn.pc);
                        }
                    }
                    if (tag & M_PATTERN_COMPILE) != 0
                        && compiled_regex_sites.len() < 8
                    {
                        let is_static_call = matches!(insn.opcode, 0x71 | 0x77);
                        let pat_reg = if is_static_call {
                            insn.regs.first().copied()
                        } else {
                            insn.regs.get(1).copied()
                        };
                        let pat_sidx = pat_reg.and_then(|r| {
                            reg_strings.get(r as usize).copied().flatten()
                        });
                        if let Some(sidx) = pat_sidx
                            && class_state.compiled_regexes.len() < 16
                            && let Ok(p) = dex.get_string(sidx)
                            && !class_state.compiled_regexes.contains(&p)
                        {
                            class_state.compiled_regexes.push(p);
                        }
                        compiled_regex_sites.push((insn.pc, pat_sidx));
                    }
                } else if matches!(insn.opcode, 0x6e..=0x78) {
                    // Propagate `const-string` through 1-hop decode helpers (e.g. hexToBytes / Base64.decode)
                    if let Some(sidx) = insn.regs.iter().find_map(|&r| {
                        reg_strings.get(r as usize).copied().flatten()
                    }) {
                        pending_bytes_origin =
                            Some(CryptoLiteralOrigin::StringIdx(sidx));
                    }
                }
            }
            RefKind::String => {
                if matches!(insn.opcode, 0x1a | 0x1b)
                    && let Some(&dst) = insn.regs.first()
                    && (dst as usize) < reg_strings.len()
                {
                    reg_strings[dst as usize] = Some(idx);
                    reg_consts[dst as usize] = None;
                    reg_from_concat[dst as usize] = false;
                    reg_bytes_origin[dst as usize] = None;
                    if method_const_strings.len() < 16 {
                        method_const_strings.push(idx);
                    }
                }
                if let Some(&stag) = tags.special_strings.get(&idx) {
                    if (stag & S_DISPLAY_NAME) != 0 {
                        saw_display_name = true;
                    }
                    if (stag & S_DOTDOT) != 0 {
                        saw_dotdot_str = true;
                    }
                    if (stag & S_HOTPATCH_HOOK) != 0 {
                        saw_hotpatch_str = true;
                        hotpatch_pc = insn.pc;
                    }
                    if (stag & S_HTTP_SCHEME) != 0 {
                        saw_http_scheme_str = true;
                    }
                    if (stag & S_NON_HTTP_SCHEME) != 0 {
                        saw_non_http_scheme_str = true;
                    }
                    if (stag & S_JS_SCHEME) != 0 {
                        saw_js_scheme_str = true;
                    }
                    if (stag & S_LOCALHOST_BIND) != 0
                        && localhost_hints.len() < 4
                        && let Ok(sval) = dex.get_string(idx)
                    {
                        localhost_hints.push(sval);
                    }
                    if (stag & S_CREDENTIAL_KEY) != 0
                        && cred_key_hits.len() < 4
                        && let Ok(sval) = dex.get_string(idx)
                        && !cred_key_hits.contains(&sval)
                    {
                        cred_key_hits.push(sval);
                    }
                }
            }
            RefKind::Field => {
                // Track static string field writes in `<clinit>` / reads via `sget-object`
                if insn.opcode == 0x69
                    && let Some(&val_reg) = insn.regs.first()
                    && (val_reg as usize) < reg_strings.len()
                    && let Some(sidx) = reg_strings[val_reg as usize]
                {
                    class_state.static_str_fields.insert(idx, sidx);
                } else if insn.opcode == 0x62
                    && let Some(&dst_reg) = insn.regs.first()
                    && (dst_reg as usize) < reg_strings.len()
                    && let Some(&sidx) = class_state.static_str_fields.get(&idx)
                {
                    reg_strings[dst_reg as usize] = Some(sidx);
                }
                if insn.opcode == 0x62
                    && let Some(&level) = tags.xbridge_access_fields.get(&idx)
                {
                    method_xbridge_access = Some(level);
                } else if insn.opcode == 0x5b
                    && let Some(&val_reg) = insn.regs.first()
                    && (val_reg as usize) < reg_strings.len()
                    && let Some(sidx) = reg_strings[val_reg as usize]
                    && let Ok((_, fty, fname)) = dex.get_field_ref(idx)
                    && fty == "Ljava/lang/String;"
                    && let Ok(sval) = dex.get_string(sidx)
                    && is_plausible_bridge_name(&sval)
                    && (method_stored_name.is_none()
                        || fname.to_ascii_lowercase().contains("name"))
                {
                    method_stored_name = Some(sval);
                }
            }
            _ => {}
        }
    }

    MethodBytecodeScan {
        calls,
        dexvmp_call_sites,
        saw_flag_mutable,
        saw_flag_immutable,
        saw_display_name,
        saw_dotdot_str,
        saw_hotpatch_str,
        hotpatch_pc,
        mixed_content_zero,
        saw_http_scheme_str,
        saw_non_http_scheme_str,
        saw_js_scheme_str,
        startswith_url_hit,
        eval_js_dynamic_pc,
        compiled_regex_sites,
        called_method_idxs,
        sql_exec_sites,
        method_xbridge_access,
        method_stored_name,
        method_returned_str,
        method_const_strings,
        localhost_hints,
        cred_key_hits,
        key_spec_sites,
        iv_spec_sites,
        local_server_site,
    }
}

fn emit_class_level_findings(
    class_desc: &str,
    super_desc: &str,
    class_state: ClassSastState,
    dex_js_sink_methods: &mut HashMap<u32, (String, String, u32, bool)>,
    result: &mut DexSastScanResult,
) {
    // Class-level 2-hop correlation #13: class reads external Uri/Intent/Bundle/JSON input
    // in one method and executes dynamic JS (`evaluateJavascript`/`runScript`) in another!
    if class_state.has_ext_input {
        let cname = format_type_descriptor(class_desc);
        for (midx, mid, eval_pc, already) in &class_state.js_sinks {
            if !*already {
                result.hits.push(MethodSastHit {
                    rule_id: "webview-js-injection",
                    class_name: cname.clone(),
                    method_id: mid.clone(),
                    pc: *eval_pc,
                    detail: Some(
                        "同类中其他方法读取了 Uri Query / Intent Extra / Bundle / JSON 外部输入，并通过字段或辅助方法流向动态 evaluateJavascript / runScript 执行点。"
                            .into(),
                    ),
                });
                if let Some(entry) = dex_js_sink_methods.get_mut(midx) {
                    entry.3 = true;
                }
            }
        }
    }

    // Class-level correlation #15: foreground lifecycle OR clipboard read -> regex/Uri parse -> router/Activity dispatch!
    if !class_state.emitted_clipboard
        && let Some((clip_mid, clip_pc)) = class_state.clip_get
        && (class_state.has_foreground_hook || (class_state.has_clip_parse && class_state.has_clip_dispatch))
    {
        let cname = format_type_descriptor(class_desc);
        let note = if class_state.has_clip_parse && class_state.has_clip_dispatch {
            "同类内存在「读取剪贴板 → 正则/Uri 解析 → 路由/Activity 跳转」自动分发链路，恶意网页写入剪贴板即可在前台切回时触发零点击路由跳转。"
        } else {
            "同类在前台生命周期回调关联链路中自动读取剪贴板内容，存在零点击隐私窃取或剪贴板触发跳转风险。"
        };
        result.hits.push(MethodSastHit {
            rule_id: "clipboard-auto-dispatch",
            class_name: cname,
            method_id: clip_mid,
            pc: clip_pc,
            detail: Some(note.into()),
        });
    }

    if class_state.is_local_server_subclass && !class_state.emitted_local_server {
        let cname = format_type_descriptor(class_desc);
        result.local_servers.push(LocalServerCandidate {
            class_name: cname.clone(),
            method_id: format!("class:{cname}"),
            pc: 0,
            framework: classify_local_server_framework(super_desc),
            bind_hints: vec![format!("extends {}", format_type_descriptor(super_desc))],
        });
    }

    // Class-level Rule 18: AIDL `.Stub` / raw `Binder.onTransact` missing caller UID/PID/permission check (CWE-284)
    let is_aidl_target = class_state.is_aidl_stub_subclass
        || (class_state.is_raw_binder_subclass && class_state.overrides_on_transact);
    if is_aidl_target && !class_state.has_caller_uid_check && !class_state.aidl_ipc_methods.is_empty() {
        let cname = format_type_descriptor(class_desc);
        let super_name = format_type_descriptor(super_desc);
        let first_mid = class_state.aidl_ipc_methods[0].1.clone();
        let first_pc = class_state.aidl_ipc_methods[0].2;
        let method_names: Vec<&str> = class_state.aidl_ipc_methods
            .iter()
            .map(|(n, _, _)| n.as_str())
            .take(6)
            .collect();
        let suffix = if class_state.aidl_ipc_methods.len() > 6 {
            format!(" 等 {} 个方法", class_state.aidl_ipc_methods.len())
        } else {
            String::new()
        };
        result.hits.push(MethodSastHit {
            rule_id: "aidl-stub-missing-uid-check",
            class_name: cname,
            method_id: first_mid,
            pc: first_pc,
            detail: Some(format!(
                "继承自 {super_name}，暴露 IPC 方法 [{}]{suffix}，全类未见 Binder.getCallingUid/Pid 或 checkCallingPermission 鉴权调用。",
                method_names.join(", ")
            )),
        });
    }

    // Class-level Feature 19: Static XBridge / JSBridge Permission Matrix (`funcName × Access`)
    if let Some(access) = class_state.xbridge_access {
        let cname = format_type_descriptor(class_desc);
        let bridge_name = class_state.xbridge_name.unwrap_or_else(|| {
            cname.rsplit('.').next().unwrap_or(&cname).to_string()
        });
        result.xbridge_methods.push(XBridgeMethodEntry {
            class_name: cname,
            method_name: bridge_name,
            access: access.to_string(),
        });
    }
}

impl<'a> DexFile<'a> {
    /// Single-pass bitmask-accelerated method-level SAST structural scanner.
    /// Evaluates compound dataflow & bytecode patterns (PendingIntent 3-condition hijack,
    /// Zip Slip without canonicalization, Dirty Stream, URI.create fail-open catch, WebView
    /// resource proxy LFI, dynamic SQL concatenation, XXE, BiometricPrompt, DexVMP quantifier, etc.).
    pub fn scan_deep_sast(
        &self,
        target_sdk: Option<u32>,
        exported_classes: &HashSet<String>,
    ) -> DexSastScanResult {
        let tags = SastTagTables::build(self);
        let mut result = DexSastScanResult::default();
        let implicit_mutable_sdk = target_sdk.is_some_and(|sdk| sdk < 31);
        let mut dex_ext_input_callers: Vec<(String, Vec<u32>)> = Vec::new();
        let mut dex_js_sink_methods: HashMap<u32, (String, String, u32, bool)> = HashMap::new();

        for class_idx in 0..self.header.class_defs_size {
            let off = self.header.class_defs_off as usize + (class_idx as usize) * 32;
            let class_type_idx = read_u32(self.data, off).unwrap_or(0);
            let access_flags = read_u32(self.data, off + 4).unwrap_or(0);
            let super_type_idx = read_u32(self.data, off + 8).unwrap_or(crate::NO_INDEX);
            let class_data_off = read_u32(self.data, off + 24).unwrap_or(0);

            let class_desc = self.get_type_descriptor(class_type_idx).unwrap_or_default();
            if class_desc.starts_with("Lcom/fort/andJni/JniLib")
                || class_desc.starts_with("Lcom/fort/andjni/JniLib")
            {
                result
                    .dexvmp_bridge_classes
                    .push(format_type_descriptor(&class_desc));
            }
            if class_data_off == 0 {
                continue;
            }

            let super_desc = if super_type_idx != crate::NO_INDEX {
                self.get_type_descriptor(super_type_idx).unwrap_or_default()
            } else {
                String::new()
            };
            let is_concrete_class = (access_flags & (0x0400 | 0x0200)) == 0;
            let is_aidl_stub_subclass = is_concrete_class
                && super_desc.ends_with("$Stub;")
                && !is_excluded_aidl_framework(&class_desc, &super_desc);
            let is_raw_binder_subclass = is_concrete_class
                && super_desc == "Landroid/os/Binder;"
                && !class_desc.ends_with("$Stub;")
                && !is_excluded_aidl_framework(&class_desc, &super_desc);
            let is_local_server_subclass = is_concrete_class
                && !is_excluded_local_server_framework(&class_desc)
                && (super_desc.ends_with("/NanoHTTPD;")
                    || super_desc.ends_with("/WebSocketServer;")
                    || super_desc.ends_with("/AsyncHttpServer;"));

            let mut class_state = ClassSastState {
                is_aidl_stub_subclass,
                is_raw_binder_subclass,
                is_local_server_subclass,
                ..Default::default()
            };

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

            for (mgroup_idx, count) in [direct_methods, virtual_methods].into_iter().enumerate() {
                let mut method_idx = 0u32;
                for _ in 0..count {
                    let Ok(diff) = next_uleb(self.data, &mut pos) else {
                        break;
                    };
                    let Ok(mflags) = next_uleb(self.data, &mut pos) else {
                        break;
                    };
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
                    let tries_size = read_u16(self.data, base + 6).unwrap_or(0);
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
                    let insns = decode_instruction_stream(&units);

                    let mut scan =
                        scan_method_bytecode(self, &units, &insns, &tags, &mut class_state);
                    result.dexvmp_call_sites += scan.dexvmp_call_sites;

                    if (scan.calls & M_BINDER_CALLER_CHECK) != 0 {
                        class_state.has_caller_uid_check = true;
                    }

                    if (is_aidl_stub_subclass
                        || is_raw_binder_subclass
                        || scan.method_xbridge_access.is_some()
                        || scan.method_stored_name.is_some()
                        || scan.method_returned_str.is_some())
                        && let Ok((_cls_desc, params, ret, mname)) = self.get_method_ref(method_idx)
                    {
                        if mname == "onTransact" {
                            class_state.overrides_on_transact = true;
                        }
                        if (is_aidl_stub_subclass || is_raw_binder_subclass)
                            && mgroup_idx == 1
                            && (mflags & 0x1000) == 0
                            && !matches!(
                                mname.as_str(),
                                "<init>" | "<clinit>" | "asBinder" | "asInterface"
                            )
                        {
                            let cname = format_type_descriptor(&class_desc);
                            let mid =
                                format!("method:{cname}#{mname}({}):{ret}", params.join(","));
                            class_state.aidl_ipc_methods.push((mname.clone(), mid, 0));
                        }
                        if let Some(level) = scan.method_xbridge_access
                            && (mname == "<init>" || mname.to_ascii_lowercase().contains("access"))
                        {
                            class_state.xbridge_access = Some(level);
                        }
                        if mname == "<init>" && scan.method_stored_name.is_some() {
                            class_state.xbridge_name = scan.method_stored_name.clone();
                        } else if mname == "getName"
                            && ret == "java.lang.String"
                            && class_state.xbridge_name.is_none()
                            && let Some(sidx) = scan.method_returned_str
                            && let Ok(sval) = self.get_string(sidx)
                            && is_plausible_bridge_name(&sval)
                        {
                            class_state.xbridge_name = Some(sval);
                        }
                    }

                    if (scan.calls & M_EXT_INPUT_SOURCE) != 0 {
                        class_state.has_ext_input = true;
                        if !scan.called_method_idxs.is_empty()
                            && let Ok((cls_d, ps, r, mn)) = self.get_method_ref(method_idx)
                        {
                            let cname = format_type_descriptor(&cls_d);
                            let mid = format!("method:{cname}#{mn}({}):{r}", ps.join(","));
                            dex_ext_input_callers
                                .push((mid, std::mem::take(&mut scan.called_method_idxs)));
                        }
                    }
                    if (scan.calls
                        & (M_PATTERN_COMPILE | M_MATCHER_FIND | M_MATCHER_MATCHES | M_URI_PARSE))
                        != 0
                    {
                        class_state.has_clip_parse = true;
                    }
                    if (scan.calls & (M_START_ACTIVITY | M_ROUTE_DISPATCH)) != 0 {
                        class_state.has_clip_dispatch = true;
                    }

                    if (scan.calls & ANY_TRIGGER_MASK) == 0
                        && !scan.saw_hotpatch_str
                        && scan.startswith_url_hit.is_none()
                        && !(scan.saw_http_scheme_str && (scan.calls & M_URI_GET_HOST) != 0)
                    {
                        continue;
                    }

                    let Ok((cls_desc, params, ret, mname)) = self.get_method_ref(method_idx) else {
                        continue;
                    };
                    let class_name = format_type_descriptor(&cls_desc);
                    let method_id =
                        format!("method:{class_name}#{mname}({}):{ret}", params.join(","));

                    if mname == "onJsPrompt" && (scan.calls & M_JS_PROMPT_CONFIRM) != 0 {
                        result.js_prompt_bridges.push(class_name.clone());
                    }

                    let ctx = MethodRuleCtx {
                        class_desc: &class_desc,
                        class_name,
                        method_id,
                        mname,
                        ret,
                        params,
                        method_idx,
                        code_off,
                        tries_size,
                        implicit_mutable_sdk,
                        exported_classes,
                        insns: &insns,
                        scan: &scan,
                    };

                    eval_component_and_path_rules(&ctx, &tags, &mut result);
                    eval_webview_and_url_rules(
                        self,
                        &ctx,
                        &tags,
                        &mut class_state,
                        &mut dex_js_sink_methods,
                        &mut result,
                    );
                    eval_storage_crypto_and_exec_rules(
                        self,
                        &ctx,
                        &tags,
                        &mut class_state,
                        &mut result,
                    );
                }
            }

            emit_class_level_findings(
                &class_desc,
                &super_desc,
                class_state,
                &mut dex_js_sink_methods,
                &mut result,
            );
        }

        // Cross-class 1-hop taint correlation (#13): caller reading Uri Query / Intent / Bundle / JSON
        // directly invokes a dynamic JS execution wrapper (`evaluateJavascript`/`runScript`) taking a String.
        if !dex_js_sink_methods.is_empty() && !dex_ext_input_callers.is_empty() {
            for (caller_mid, callees) in dex_ext_input_callers {
                for callee_idx in callees {
                    if let Some((sink_cls, sink_mid, sink_pc, reported)) =
                        dex_js_sink_methods.get_mut(&callee_idx)
                        && !*reported
                    {
                        *reported = true;
                        result.hits.push(MethodSastHit {
                            rule_id: "webview-js-injection",
                            class_name: sink_cls.clone(),
                            method_id: sink_mid.clone(),
                            pc: *sink_pc,
                            detail: Some(format!(
                                "跨方法污点链路：外部输入读取点 {caller_mid} 直接调用当前动态脚本执行点（请复核 Query/Intent 参数是否未经转义进入脚本）。"
                            )),
                        });
                    }
                }
            }
        }

        result
    }
}
