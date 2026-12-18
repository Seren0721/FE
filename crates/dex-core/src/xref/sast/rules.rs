//! Domain-grouped method-level SAST rule evaluators.

use super::helpers::{
    catch_block_returns_true, classify_local_server_framework, detect_non_http_scheme_fail_open,
    detect_regex_allowlist_flaw, is_domain_or_url_regex, is_excluded_local_server_framework,
    is_plausible_crypto_literal, is_strong_fallback_key_literal, is_url_gate_class_or_method,
};
use super::tags::*;
use super::{ClassSastState, MethodRuleCtx};
use crate::xref::{DexSastScanResult, HardcodedCryptoSecret, LocalServerCandidate};
use crate::DexFile;
use std::collections::HashMap;

pub(super) fn eval_component_and_path_rules(
    ctx: &MethodRuleCtx<'_>,
    tags: &SastTagTables,
    result: &mut DexSastScanResult,
) {
    // 1. PendingIntent 3-condition hijack (CWE-927)
    if (ctx.scan.calls & M_PENDING_INTENT_GET) != 0
        && (ctx.scan.calls & M_INTENT_EXPLICIT) == 0
        && (ctx.scan.saw_flag_mutable || (ctx.implicit_mutable_sdk && !ctx.scan.saw_flag_immutable))
    {
        let reason = if ctx.scan.saw_flag_mutable {
            "显式使用了 FLAG_MUTABLE 且同方法内未见 setComponent/setClass/setPackage 锁定目标组件。"
        } else {
            "在 targetSdk < 31 环境下未显式设置 FLAG_IMMUTABLE（默认可变）且未锁定目标组件。"
        };
        ctx.push_hit(result, 
            "pending-intent-hijack",
            ctx.first_pc_for(tags, M_PENDING_INTENT_GET),
            Some(reason.into()),
        );
    }

    // 2. Zip Slip path traversal (CWE-22)
    if (ctx.scan.calls & M_ZIP_ENTRY_NAME) != 0
        && (ctx.scan.calls & (M_FILE_CTOR | M_FILE_WRITE)) != 0
        && (ctx.scan.calls & M_CANONICAL_PATH) == 0
    {
        ctx.push_hit(result, "zip-slip", ctx.first_pc_for(tags, M_ZIP_ENTRY_NAME), None);
    }

    // 3. Dirty Stream receiver file-name traversal (CWE-22)
    // Exclude benign MediaStore `ContentValues.put("_display_name", ...)` writes
    // that never read an external filename via `Cursor.getString` or `Uri.getLastPathSegment`.
    let has_untrusted_name_source = (ctx.scan.calls & M_URI_LAST_SEGMENT) != 0
        || (ctx.scan.saw_display_name
            && ((ctx.scan.calls & M_CURSOR_GET_STR) != 0
                || (ctx.scan.calls & M_CONTENT_VALUES_PUT) == 0));
    if has_untrusted_name_source
        && (ctx.scan.calls & M_FILE_CTOR) != 0
        && (ctx.scan.calls & M_FILE_WRITE) != 0
        && (ctx.scan.calls & M_CANONICAL_PATH) == 0
    {
        ctx.push_hit(result, "dirty-stream-traversal", ctx.first_pc_for(tags, M_FILE_WRITE), None);
    }

    // 9. Intent.parseUri & reflective intent routing (CWE-940 / CWE-470)
    if (ctx.scan.calls & M_INTENT_PARSE_URI) != 0 {
        ctx.push_hit(result, "intent-parse-uri", ctx.first_pc_for(tags, M_INTENT_PARSE_URI), None);
    }
    if (ctx.scan.calls & M_CLASS_FOR_NAME) != 0 && (ctx.scan.calls & M_START_ACTIVITY) != 0 {
        ctx.push_hit(result, 
            "reflective-intent-routing",
            ctx.first_pc_for(tags, M_CLASS_FOR_NAME),
            None,
        );
    }
}

pub(super) fn eval_webview_and_url_rules(
    dex: &DexFile<'_>,
    ctx: &MethodRuleCtx<'_>,
    tags: &SastTagTables,
    class_state: &mut ClassSastState,
    dex_js_sink_methods: &mut HashMap<u32, (String, String, u32, bool)>,
    result: &mut DexSastScanResult,
) {
    let mname = ctx.mname.as_str();
    // 4. WebView URI.create fail-open catch `return true` (CWE-20)
    if (ctx.scan.calls & M_URI_CREATE) != 0
        && ctx.tries_size > 0
        && ctx.ret == "boolean"
        && let Ok(code) = dex.decode_code_item_light(ctx.code_off)
        && catch_block_returns_true(&code.insns, &code.tries)
    {
        ctx.push_hit(result, "webview-uri-fail-open", ctx.first_pc_for(tags, M_URI_CREATE), None);
    }

    // 4b. StartsWith URL string prefix gate vulnerable to userinfo `@` / suffix bypass (CWE-20)
    if let Some((pc, sidx)) = ctx.scan.startswith_url_hit
        && (ctx.scan.calls & M_URI_GET_HOST) == 0
        && (ctx.ret == "boolean"
            || (ctx.scan.calls & M_WEB_LOAD_URL) != 0
            || matches!(
                ctx.mname.as_str(),
                "shouldOverrideUrlLoading" | "shouldInterceptRequest"
            )
            || is_url_gate_class_or_method(&ctx.class_name, mname))
        && let Ok(prefix) = dex.get_string(sidx)
    {
        ctx.push_hit(result, 
            "webview-url-startswith-gate",
            pc,
            Some(format!(
                "检测到使用原始字符串前缀 startsWith(\"{prefix}\") 做 URL 门禁且未调用 getHost()，末尾无 '/' 时可被 userinfo (@) 或后缀域名解析差异绕过。"
            )),
        );
    }

    // 4c. Non-http(s) scheme fail-open bypass (e.g. `data:`/`file:` skips host/risk gate) (CWE-20)
    let checks_http_scheme = (ctx.scan.calls & (M_URI_GET_SCHEME | M_URL_UTIL_NET)) != 0
        || ((ctx.scan.calls & (M_STR_STARTS_WITH | M_STR_EQUALS)) != 0
            && ctx.scan.saw_http_scheme_str);
    if ctx.ret == "boolean"
        && checks_http_scheme
        && !ctx.scan.saw_non_http_scheme_str
        && ((ctx.scan.calls & M_URI_GET_HOST) != 0
            || is_url_gate_class_or_method(&ctx.class_name, mname))
        && let Some((pc, evidence_msg)) = detect_non_http_scheme_fail_open(dex, ctx.insns, tags)
    {
        ctx.push_hit(result, 
            "webview-non-http-scheme-bypass",
            pc,
            Some(evidence_msg),
        );
    }

    // 5. WebView resource proxy local file read (CWE-22) — catches BOTH direct
    // `shouldInterceptRequest` AND delegated obfuscated helpers (e.g. `as8#f`).
    // Downgrade to `webview-resource-proxy-lfi-guarded` when custom `..` rejection /
    // path normalization + prefix validation is detected so hardened proxies don't spam High FPs.
    let is_web_resp_method = (ctx.scan.calls & M_WEB_RESOURCE_RESP) != 0
        || ctx.ret == "android.webkit.WebResourceResponse"
        || ctx.ret.ends_with(".WebResourceResponse");
    if is_web_resp_method
        && ((ctx.scan.calls & M_FILE_INPUT_STREAM) != 0 || (ctx.scan.calls & M_FILE_CTOR) != 0)
        && (ctx.scan.calls & M_CANONICAL_PATH) == 0
    {
        let pc = ctx.first_pc_for(tags, M_WEB_RESOURCE_RESP);
        let target_pc = if pc != 0 {
            pc
        } else {
            ctx.first_pc_for(tags, M_FILE_CTOR | M_FILE_INPUT_STREAM)
        };
        let has_custom_path_guard = ctx.scan.saw_dotdot_str
            && ((ctx.scan.calls & M_STR_STARTS_WITH) != 0
                || (ctx.scan.calls & M_PATH_NORMALIZE_GUARD) != 0);
        if has_custom_path_guard {
            let evidence = format!(
                "方法 {mname}() 构造或返回 WebResourceResponse 并读取本地文件，未调用 getCanonicalPath() 但检测到 '..' 过滤与前缀/路径归一化逻辑，已降级为待复核提示。"
            );
            ctx.push_hit(result, 
                "webview-resource-proxy-lfi-guarded",
                target_pc,
                Some(evidence),
            );
        } else {
            let evidence = format!(
                "方法 {mname}() 构造或返回 WebResourceResponse 并直接读取本地 File/FileInputStream，且未见 getCanonicalPath() 目录穿越边界校验。"
            );
            ctx.push_hit(result, "webview-resource-proxy-lfi", target_pc, Some(evidence));
        }
    }

    // 6. WebView onPermissionRequest blind grant (CWE-276)
    if ctx.mname == "onPermissionRequest" && (ctx.scan.calls & M_WEB_PERM_GRANT) != 0 {
        ctx.push_hit(result, 
            "webview-permission-blind-grant",
            ctx.first_pc_for(tags, M_WEB_PERM_GRANT),
            None,
        );
    }

    // 7. WebView Mixed Content Always Allow (CWE-319)
    if ctx.scan.mixed_content_zero {
        ctx.push_hit(result, 
            "webview-mixed-content",
            ctx.first_pc_for(tags, M_WEB_MIXED_CONTENT),
            None,
        );
    }

    // 8. Core WebView & SSL sinks (+ dynamic JSBridge lifecycle race!)
    if (ctx.scan.calls & M_SSL_PROCEED) != 0 {
        ctx.push_hit(result, "ssl-error-proceed", ctx.first_pc_for(tags, M_SSL_PROCEED), None);
    }
    if (ctx.scan.calls & M_WEB_FILE_ACCESS) != 0 {
        ctx.push_hit(result, "webview-file-access", ctx.first_pc_for(tags, M_WEB_FILE_ACCESS), None);
    }
    if (ctx.scan.calls & M_WEB_JS_BRIDGE) != 0 {
        if matches!(
            ctx.mname.as_str(),
            "shouldOverrideUrlLoading"
                | "onPageStarted"
                | "onPageFinished"
                | "onLoadResource"
                | "doUpdateVisitedHistory"
                | "shouldInterceptRequest"
        ) {
            let extra = if (ctx.scan.calls & M_WEB_REMOVE_JS_BRIDGE) != 0 {
                format!(
                    "在 WebView 导航回调 {mname}() 内动态调用 addJavascriptInterface/removeJavascriptInterface，易因生命周期时序或子 iframe 条件竞争导致桥权限泄漏。"
                )
            } else {
                format!(
                    "在 WebView 生命周期回调 {mname}() 内动态挂载 addJavascriptInterface，易导致跨导航/子 iframe 挂载窗口竞态。"
                )
            };
            ctx.push_hit(result, 
                "webview-dynamic-jsbridge-race",
                ctx.first_pc_for(tags, M_WEB_JS_BRIDGE),
                Some(extra),
            );
        }
        ctx.push_hit(result, "webview-jsbridge", ctx.first_pc_for(tags, M_WEB_JS_BRIDGE), None);
    }
    if (ctx.scan.calls & M_WEB_DEBUG) != 0 {
        ctx.push_hit(result, "webview-debug", ctx.first_pc_for(tags, M_WEB_DEBUG), None);
    }

    // 6b. WebView dynamic JS injection (`evaluateJavascript` / `loadUrl("javascript:...")` / `runScript`, CWE-79/94)
    let is_webview_lifecycle = matches!(
        ctx.mname.as_str(),
        "shouldOverrideUrlLoading" | "onPageFinished" | "onPageStarted"
    );
    let mut emitted_js_inj = false;
    if let Some(eval_pc) = ctx.scan.eval_js_dynamic_pc {
        if (ctx.scan.calls & M_EXT_INPUT_SOURCE) != 0
            || (ctx.scan.saw_js_scheme_str && (ctx.scan.calls & M_STR_CONCAT) != 0)
            || (is_webview_lifecycle && (ctx.scan.calls & M_STR_CONCAT) != 0)
        {
            let src_note = if (ctx.scan.calls & M_EXT_INPUT_SOURCE) != 0 {
                "同方法内读取了 Uri Query / Intent Extra / Bundle / JSON / WebMessage 外部输入并调用动态 evaluateJavascript / runScript / javascript: 执行点。"
            } else if is_webview_lifecycle {
                "在 WebView 生命周期回调内动态拼接脚本并送入 evaluateJavascript / javascript: 执行点。"
            } else {
                "同方法内动态拼接 javascript: 协议脚本并送入 WebView 执行。"
            };
            ctx.push_hit(result, "webview-js-injection", eval_pc, Some(src_note.into()));
            emitted_js_inj = true;
        }
        class_state.js_sinks.push((ctx.method_idx, ctx.method_id.clone(), eval_pc, emitted_js_inj));
        if ctx.params.iter().any(|p| p == "java.lang.String" || p == "java.lang.CharSequence") {
            dex_js_sink_methods.insert(
                ctx.method_idx,
                (ctx.class_name.clone(), ctx.method_id.clone(), eval_pc, emitted_js_inj),
            );
        }
    }

    // 6c. Regex domain/URL allowlist bypass (`Pattern.compile(...).matcher(...).find()`, CWE-20)
    // Inspect BOTH method-local regexes AND class-level static/field compiled regexes (`<clinit>`),
    // and suppress the fallback when a concrete anchored `^...$` regex is verified safe!
    let mut emitted_regex_bypass = false;
    let mut saw_safe_anchored_regex = false;
    let used_find = (ctx.scan.calls & M_MATCHER_FIND) != 0
        && (ctx.scan.calls & M_MATCHER_MATCHES) == 0;
    for &(pat_pc, pat_sidx) in &ctx.scan.compiled_regex_sites {
        if let Some(sidx) = pat_sidx
            && let Ok(pat) = dex.get_string(sidx)
            && is_domain_or_url_regex(&pat)
        {
            if let Some(flaw) = detect_regex_allowlist_flaw(&pat, used_find) {
                ctx.push_hit(result, 
                    "url-regex-allowlist-bypass",
                    pat_pc,
                    Some(format!(
                        "正则白名单 \"{pat}\" 存在绕过缺陷：{flaw}"
                    )),
                );
                emitted_regex_bypass = true;
                break;
            } else {
                saw_safe_anchored_regex = true;
            }
        }
    }
    if !emitted_regex_bypass && !saw_safe_anchored_regex && used_find {
        // Also inspect class-level `<clinit>` / `<init>` compiled regex fields!
        for pat in &class_state.compiled_regexes {
            if is_domain_or_url_regex(pat) {
                if let Some(flaw) = detect_regex_allowlist_flaw(pat, true) {
                    ctx.push_hit(result, 
                        "url-regex-allowlist-bypass",
                        ctx.first_pc_for(tags, M_MATCHER_FIND),
                        Some(format!(
                            "类级正则白名单 \"{pat}\" 配合 Matcher.find() 存在绕过缺陷：{flaw}"
                        )),
                    );
                    emitted_regex_bypass = true;
                    break;
                } else {
                    saw_safe_anchored_regex = true;
                }
            }
        }
    }
    // Fallback when regex is dynamic/external: DO NOT false-positive on `getHost()` + `find()`
    // if either a safe `^...$` regex was seen OR only `getHost()` is matched without full-URL risk.
    if !emitted_regex_bypass
        && !saw_safe_anchored_regex
        && used_find
        && (ctx.scan.calls & M_URI_GET_HOST) == 0
        && (ctx.ret == "boolean" || (ctx.scan.calls & M_WEB_LOAD_URL) != 0)
        && ((ctx.scan.calls & M_URI_GET_SCHEME) != 0
            || is_url_gate_class_or_method(&ctx.class_name, mname))
    {
        let pc = if let Some(&(pat_pc, _)) = ctx.scan.compiled_regex_sites.first() {
            pat_pc
        } else {
            ctx.first_pc_for(tags, M_MATCHER_FIND)
        };
        ctx.push_hit(result, 
            "url-regex-allowlist-bypass",
            pc,
            Some(format!(
                "URL 校验方法 {mname}() 对整串 URL 使用 Matcher.find()/containsMatchIn() 且未调用 getHost()，若正则未同时锚定 ^ 与 $ 易被路径/子串绕过。"
            )),
        );
    }
}

pub(super) fn eval_storage_crypto_and_exec_rules(
    dex: &DexFile<'_>,
    ctx: &MethodRuleCtx<'_>,
    tags: &SastTagTables,
    class_state: &mut ClassSastState,
    result: &mut DexSastScanResult,
) {
    let mname = ctx.mname.as_str();
    // 5b. Plaintext storage of sensitive account/session credentials (tokens/cookies/secrets)
    // in SQLiteDatabase / ContentValues / SharedPreferences without encryption (CWE-312)
    if (ctx.scan.calls & M_PLAINTEXT_STORAGE) != 0
        && !ctx.scan.cred_key_hits.is_empty()
        && (ctx.scan.calls & M_CRYPTO_OR_ENC_STORE) == 0
    {
        let keys_preview: Vec<String> = ctx.scan.cred_key_hits
            .iter()
            .map(|s| s.chars().take(48).collect())
            .collect();
        ctx.push_hit(result, 
            "plaintext-credential-storage",
            ctx.first_pc_for(tags, M_PLAINTEXT_STORAGE),
            Some(format!(
                "在方法 {mname}() 内将敏感凭证键/列 ({}) 明文写入 SQLite / ContentValues / SharedPreferences，未见同方法加密或 SQLCipher/EncryptedSharedPreferences 保护。",
                keys_preview.join(", ")
            )),
        );
    }

    // 10. Dynamic SQL concatenation (CWE-89) — exclude parameterized queries whose SQL arg is a compile-time constant
    if (ctx.scan.calls & M_SQL_EXEC) != 0 && (ctx.scan.calls & M_STR_CONCAT) != 0 {
        let dynamic_sql_pc = ctx.scan.sql_exec_sites
            .iter()
            .find(|&&(_, _, is_concat)| is_concat)
            .map(|&(pc, _, _)| pc)
            .or_else(|| {
                let has_unparameterized_sql_lit =
                    ctx.scan.method_const_strings.iter().any(|&sidx| {
                        dex.get_string(sidx).ok().is_some_and(|s| {
                            let u = s.to_ascii_uppercase();
                            (u.contains("SELECT ")
                                || u.contains("DELETE ")
                                || u.contains("UPDATE ")
                                || u.contains("INSERT ")
                                || u.contains(" WHERE "))
                                && !u.contains('?')
                        })
                    });
                if has_unparameterized_sql_lit {
                    ctx.scan.sql_exec_sites
                        .iter()
                        .find(|&&(_, is_const, _)| !is_const)
                        .map(|&(pc, _, _)| pc)
                } else {
                    None
                }
            });
        if let Some(sql_pc) = dynamic_sql_pc {
            ctx.push_hit(result, "sql-injection", sql_pc, None);
        }
    }

    // 11. Insecure deserialization (CWE-502)
    if (ctx.scan.calls & M_OBJ_READ_OBJ) != 0 {
        ctx.push_hit(result, 
            "insecure-deserialization",
            ctx.first_pc_for(tags, M_OBJ_READ_OBJ),
            None,
        );
    }
    if (ctx.scan.calls & M_GET_SERIALIZABLE) != 0 {
        let outer = ctx.class_name.split('$').next().unwrap_or(&ctx.class_name);
        if ctx.exported_classes.contains(&ctx.class_name)
            || ctx.exported_classes.contains(outer)
        {
            ctx.push_hit(result, 
                "intent-deserialization",
                ctx.first_pc_for(tags, M_GET_SERIALIZABLE),
                None,
            );
        }
    }

    // 12. XXE (CWE-611)
    if (ctx.scan.calls & M_XML_FACTORY) != 0 && (ctx.scan.calls & M_XML_SET_FEATURE) == 0 {
        ctx.push_hit(result, "xxe-external-entity", ctx.first_pc_for(tags, M_XML_FACTORY), None);
    }

    // 13. BiometricPrompt without CryptoObject (CWE-287)
    if (ctx.scan.calls & M_BIOMETRIC_AUTH_1) != 0 {
        ctx.push_hit(result, 
            "biometric-no-crypto",
            ctx.first_pc_for(tags, M_BIOMETRIC_AUTH_1),
            None,
        );
    }

    // 14. Dynamic code / native library / hotpatch loading (CWE-94 / 494)
    if (ctx.scan.calls & M_DEX_LOADER) != 0 {
        ctx.push_hit(result, "dynamic-dex-load", ctx.first_pc_for(tags, M_DEX_LOADER), None);
    }
    if (ctx.scan.calls & M_SYSTEM_LOAD) != 0 {
        ctx.push_hit(result, "dynamic-native-load", ctx.first_pc_for(tags, M_SYSTEM_LOAD), None);
    }
    if ctx.scan.saw_hotpatch_str {
        ctx.push_hit(result, "hotpatch-loader-hook", ctx.scan.hotpatch_pc, None);
    }

    // 15. Command execution (CWE-78)
    if (ctx.scan.calls & M_CMD_EXEC) != 0 {
        ctx.push_hit(result, "cmd-exec", ctx.first_pc_for(tags, M_CMD_EXEC), None);
    }

    // 16. Crypto & randomness misuse (CWE-329 / 330 / 798)
    if (ctx.scan.calls & M_SECURE_RAND_SEED) != 0 {
        ctx.push_hit(result, "crypto-static-seed", ctx.first_pc_for(tags, M_SECURE_RAND_SEED), None);
    }
    if !ctx.scan.iv_spec_sites.is_empty() {
        let resolved_iv = ctx.scan.iv_spec_sites.iter().find_map(|(pc, orig)| {
            orig.as_ref()
                .and_then(|o| o.resolve_literal(dex))
                .filter(|v| is_plausible_crypto_literal(v))
                .map(|v| (*pc, v))
        });
        if let Some((pc, iv_val)) = resolved_iv {
            ctx.push_hit(result, 
                "crypto-static-iv",
                pc,
                Some(format!(
                    "IvParameterSpec 使用固定硬编码 IV 常量 \"{iv_val}\"，相同明文/密钥将产生相同密文。"
                )),
            );
            result.crypto_secrets.push(HardcodedCryptoSecret {
                kind: "static_iv",
                algorithm: "IV".into(),
                value: iv_val,
                class_name: ctx.class_name.clone(),
                method_id: ctx.method_id.clone(),
                pc,
            });
        } else if (ctx.scan.calls & M_STR_GET_BYTES) != 0 {
            ctx.push_hit(result, "crypto-static-iv", ctx.first_pc_for(tags, M_IV_SPEC_INIT), None);
        }
    }
    if !ctx.scan.key_spec_sites.is_empty() {
        for (pc, ctor_idx, orig, algo_sidx) in &ctx.scan.key_spec_sites {
            let algo = algo_sidx
                .and_then(|s| dex.get_string(s).ok())
                .filter(|s| !s.is_empty() && s.len() <= 24)
                .unwrap_or_else(|| {
                    dex.get_method_class_and_name(*ctor_idx)
                        .map(|(c, _)| {
                            if c.contains("DESede") {
                                "3DES".into()
                            } else if c.contains("DESKey") {
                                "DES".into()
                            } else if c.contains("PBEKey") {
                                "PBE".into()
                            } else {
                                "AES/HMAC".into()
                            }
                        })
                        .unwrap_or_else(|_| "AES/HMAC".into())
                });

            let direct_key = orig
                .as_ref()
                .and_then(|o| o.resolve_literal(dex))
                .filter(|v| is_plausible_crypto_literal(v) && v != &algo);

            // Fallback: when `SecretKeySpec` + `String.getBytes` coexist and the method has a clear
            // 16/24/32/64-char key literal (not an algorithm name or charset name), capture it!
            let fallback_key = if direct_key.is_none()
                && (ctx.scan.calls & (M_STR_GET_BYTES | M_STR_TO_CHAR_ARRAY)) != 0
            {
                ctx.scan.method_const_strings.iter().find_map(|&sidx| {
                    let s = dex.get_string(sidx).ok()?;
                    if s != algo && is_strong_fallback_key_literal(&s) {
                        Some(s)
                    } else {
                        None
                    }
                })
            } else {
                None
            };

            if let Some(key_val) = direct_key.or(fallback_key) {
                let secret_kind = if algo.to_ascii_uppercase().contains("AES") {
                    "aes_key"
                } else {
                    "crypto_key"
                };
                ctx.push_hit(result, 
                    "crypto-hardcoded-key",
                    *pc,
                    Some(format!(
                        "SecretKeySpec ({algo}) 检测到硬编码密钥常量 \"{key_val}\"，本地静态提取密钥即可离线加解密或伪造签名。"
                    )),
                );
                result.crypto_secrets.push(HardcodedCryptoSecret {
                    kind: secret_kind,
                    algorithm: algo,
                    value: key_val,
                    class_name: ctx.class_name.clone(),
                    method_id: ctx.method_id.clone(),
                    pc: *pc,
                });
                break;
            }
        }
    }

    // 16b. Local Network Server / Socket Listening Surface (NanoHTTPD, ServerSocket, LocalServerSocket, Netty)
    if let Some((pc, srv_idx, port_lit)) = ctx.scan.local_server_site
        && !is_excluded_local_server_framework(ctx.class_desc)
    {
        let framework = dex
            .get_method_class_and_name(srv_idx)
            .map(|(c, _)| classify_local_server_framework(&c))
            .unwrap_or_else(|_| "ServerSocket".into());
        let mut bind_hints = ctx.scan.localhost_hints.clone();
        if let Some(port) = port_lit {
            bind_hints.push(format!("port={port}"));
        }
        result.local_servers.push(LocalServerCandidate {
            class_name: ctx.class_name.clone(),
            method_id: ctx.method_id.clone(),
            pc,
            framework,
            bind_hints,
        });
        class_state.emitted_local_server = true;
    }

    // 17. Clipboard 0-click auto-dispatch (CWE-200)
    let is_fg_hook = matches!(
        ctx.mname.as_str(),
        "onResume"
            | "onPostResume"
            | "onStart"
            | "onWindowFocusChanged"
            | "onActivityResumed"
            | "onForeground"
            | "onAppForeground"
    );
    if is_fg_hook {
        class_state.has_foreground_hook = true;
    }
    if (ctx.scan.calls & M_CLIPBOARD_GET) != 0 {
        let cpc = ctx.first_pc_for(tags, M_CLIPBOARD_GET);
        if class_state.clip_get.is_none() {
            class_state.clip_get = Some((ctx.method_id.clone(), cpc));
        }
        if is_fg_hook
            || (ctx.scan.calls & (M_START_ACTIVITY | M_ROUTE_DISPATCH)) != 0
            || ((ctx.scan.calls & (M_PATTERN_COMPILE | M_MATCHER_FIND | M_MATCHER_MATCHES | M_URI_PARSE)) != 0
                && (ctx.scan.calls & M_URI_GET_SCHEME) != 0)
        {
            let detail = if (ctx.scan.calls & M_ROUTE_DISPATCH) != 0 {
                Some("同方法内读取剪贴板内容并直接触发路由/页面跳转（clipboard → parse/routeTo）。".into())
            } else if is_fg_hook {
                Some(format!("在前台生命周期回调 {mname}() 内自动读取剪贴板内容，存在零点击隐私窃取或剪贴板路由劫持风险。"))
            } else {
                None
            };
            ctx.push_hit(result, "clipboard-auto-dispatch", cpc, detail);
            class_state.emitted_clipboard = true;
        }
    }
}
