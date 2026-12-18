//! Manifest/XML security config, asset/RN bundle secret & endpoint scanning, and Native ELF hardening audit.

use super::detectors::{
    classify_url, detect_secrets, extract_urls, make_code_finding, make_config_finding,
    severity_rank,
};
use super::{AttackSurfaceLead, CodeAuditFinding, EndpointFinding, NativeAuditItem, SecretFinding};
use crate::ApkSession;
use axml_arsc::{ManifestInfo, decode_axml, render_xml};
use elf_meta::parse_elf;
use rayon::prelude::*;
use std::collections::{BTreeMap, BTreeSet, HashSet};

pub(super) fn audit_manifest_and_xml_configs(
    session: &ApkSession,
    m: &ManifestInfo,
    out_code: &mut Vec<CodeAuditFinding>,
    out_leads: &mut Vec<AttackSurfaceLead>,
) {
    if m.application.debuggable == Some(true) {
        out_code.push(make_config_finding(
            "manifest-debuggable",
            "AndroidManifest.xml",
            None,
        ));
    }
    if m.application.uses_cleartext_traffic == Some(true) {
        out_code.push(make_config_finding(
            "manifest-cleartext",
            "AndroidManifest.xml",
            None,
        ));
    }

    // Component attack surface & FileProvider exported / debug遗留 checks
    for comp in &m.components {
        if !comp.effective_exported || !comp.enabled {
            continue;
        }
        let lower = comp.name.to_ascii_lowercase();
        let has_perm = comp.permission.as_deref().is_some_and(|p| !p.is_empty());

        if comp.kind == "provider" && lower.contains("fileprovider") {
            out_code.push(make_code_finding(
                "fileprovider-exported",
                comp.name.clone(),
                format!("class:{}", comp.name),
                "AndroidManifest.xml",
                0,
                None,
                "config",
                Some("Manifest 导出 FileProvider".into()),
            ));
        }

        if comp.kind == "provider" && !has_perm {
            out_leads.push(AttackSurfaceLead {
                kind: "exported_provider".into(),
                title: "无权限保护的导出 ContentProvider".into(),
                priority: "high".into(),
                target: comp.name.clone(),
                class_name: Some(comp.name.clone()),
                detail: format!(
                    "authorities={}；建议核查 query/openFile 是否存在 SQL 注入或路径穿越。",
                    if comp.authorities.is_empty() {
                        "-".to_string()
                    } else {
                        comp.authorities.join(", ")
                    }
                ),
            });
        }

        // High-risk exported services (e.g. ACCS push distribute or permissionless service)
        if comp.kind == "service" && !has_perm {
            let is_accs = lower.contains("msgdistributeservice")
                || lower.contains("accs")
                || lower.contains("pushservice");
            out_leads.push(AttackSurfaceLead {
                kind: "exported_service".into(),
                title: if is_accs {
                    "高危导出推送分发 Service（需核查入站鉴权）".into()
                } else {
                    "无权限保护的导出 Service".into()
                },
                priority: if is_accs { "high".into() } else { "medium".into() },
                target: comp.name.clone(),
                class_name: Some(comp.name.clone()),
                detail: if comp.default_exported {
                    "targetSdk<31 且带 intent-filter 导致默认导出，建议检查 onStartCommand/onBind 权限校验。".into()
                } else {
                    "显式导出且未声明 android:permission，建议核查外部 startService/bindService 入参校验。".into()
                },
            });
        }

        // Debug / mock / autotest / Weex exposed components
        if lower.contains("autotest")
            || lower.contains("debugactivity")
            || lower.contains("testactivity")
            || lower.contains("mockactivity")
            || lower.contains("wxpageactivity")
        {
            out_leads.push(AttackSurfaceLead {
                kind: "debug_entry".into(),
                title: if lower.contains("wxpageactivity") {
                    "导出 Weex 容器入口 (WXPageActivity)".into()
                } else {
                    "疑似 Release 遗留测试/调试导出组件".into()
                },
                priority: "high".into(),
                target: comp.name.clone(),
                class_name: Some(comp.name.clone()),
                detail: "对外可拉起，建议排查是否支持任意 URL/bundle/调试命令执行或信息泄露。"
                    .into(),
            });
        }
    }

    // DeepLink BROWSABLE & OAuth custom scheme leads — group BROWSABLE routes by target component
    // so a single router Activity with 160+ paths becomes 1 clean lead instead of flooding the list.
    let mut seen_uris: HashSet<String> = HashSet::new();
    let mut grouped_browsable: BTreeMap<String, Vec<(String, String, bool)>> = BTreeMap::new();
    for dl in &m.deep_links {
        if !dl.effective_exported || !dl.enabled || !seen_uris.insert(dl.uri.clone()) {
            continue;
        }
        let scheme_lower = dl.scheme.to_ascii_lowercase();
        let uri_lower = dl.uri.to_ascii_lowercase();
        let is_http = scheme_lower == "http" || scheme_lower == "https";
        let is_oauth = !is_http
            && dl.browsable
            && (uri_lower.contains("oauth")
                || uri_lower.contains("callback")
                || uri_lower.contains("sso")
                || uri_lower.contains("auth"));

        if is_oauth {
            out_leads.push(AttackSurfaceLead {
                kind: "oauth_scheme".into(),
                title: "自定义 Scheme OAuth/SSO 回调入口（劫持风险）".into(),
                priority: "high".into(),
                target: dl.uri.clone(),
                class_name: Some(dl.component.clone()),
                detail: format!(
                    "BROWSABLE 自定义 scheme 回调 {} → {}，同机恶意应用可注册同 scheme 截获授权码/令牌，建议改用 Android App Links + PKCE。",
                    dl.uri, dl.component
                ),
            });
        } else if dl.browsable {
            grouped_browsable
                .entry(dl.component.clone())
                .or_default()
                .push((dl.uri.clone(), dl.scheme.clone(), is_http));
        }
    }
    for (component, routes) in grouped_browsable {
        let total = routes.len();
        let has_custom_scheme = routes.iter().any(|(_, _, is_http)| !*is_http);
        let priority = if has_custom_scheme {
            "high".into()
        } else {
            "medium".into()
        };
        if total == 1 {
            let uri = routes[0].0.clone();
            out_leads.push(AttackSurfaceLead {
                kind: "deeplink_browsable".into(),
                title: "BROWSABLE 深链入口（浏览器点链接可拉起）".into(),
                priority,
                target: uri,
                class_name: Some(component.clone()),
                detail: format!(
                    "目标组件 {component}；建议核查 URL/路由参数白名单及是否透传进 WebView/Intent.parseUri。"
                ),
            });
        } else {
            let mut schemes: BTreeSet<String> = BTreeSet::new();
            let mut samples: Vec<String> = Vec::new();
            for (uri, scheme, _) in &routes {
                if !scheme.is_empty() {
                    schemes.insert(scheme.clone());
                }
                if samples.len() < 4 && !samples.contains(uri) {
                    samples.push(uri.clone());
                }
            }
            let first_uri = samples.first().cloned().unwrap_or_default();
            let scheme_list: Vec<String> = schemes.into_iter().take(6).collect();
            out_leads.push(AttackSurfaceLead {
                kind: "deeplink_browsable".into(),
                title: format!("BROWSABLE 深链路由入口 ({total} 条路由)"),
                priority,
                target: format!("{first_uri} (+{} 条)", total - 1),
                class_name: Some(component.clone()),
                detail: format!(
                    "目标组件 {component} 共注册 {total} 条 BROWSABLE 路由（scheme: {}）；示例: {}。建议核查路由分发白名单及是否透传进 WebView/Intent.parseUri。",
                    scheme_list.join(", "),
                    samples.join(" | ")
                ),
            });
        }
    }

    // Decode res/xml/*.xml to inspect FileProvider paths & Network Security Config
    let mut xml_checked = 0usize;
    for entry in session.archive.entries() {
        if xml_checked >= 80 {
            break;
        }
        if !entry.name.starts_with("res/xml/")
            || !entry.name.ends_with(".xml")
            || entry.uncompressed_size == 0
            || entry.uncompressed_size > 256 * 1024
        {
            continue;
        }
        xml_checked += 1;
        let Ok((bytes, _)) = session.archive.read_entry(entry, session.read_limits) else {
            continue;
        };
        let xml_text = if bytes.starts_with(b"<?xml") || bytes.starts_with(b"<") {
            String::from_utf8_lossy(&bytes).into_owned()
        } else if let Ok(doc) = decode_axml(&bytes) {
            render_xml(&doc)
        } else {
            continue;
        };
        let lower = xml_text.to_ascii_lowercase();

        // Network Security Config checks
        if lower.contains("<network-security-config") {
            if lower.contains("cleartexttrafficpermitted=\"true\"") {
                out_code.push(make_config_finding("nsc-cleartext", &entry.name, None));
            }
            // Flag <certificates src="user" /> outside <debug-overrides>
            let stripped_debug =
                strip_xml_section(&lower, "<debug-overrides", "</debug-overrides>");
            if stripped_debug.contains("src=\"user\"") {
                out_code.push(make_config_finding("nsc-trust-user-ca", &entry.name, None));
            }
        }

        // FileProvider <paths> checks
        if lower.contains("<paths") {
            if lower.contains("<root-path") {
                out_code.push(make_config_finding(
                    "fileprovider-root-path",
                    &entry.name,
                    Some(format!("在 {} 中发现 <root-path> 配置。", entry.name)),
                ));
            }
            for tag in ["<external-path", "<files-path", "<cache-path"] {
                if let Some(pos) = lower.find(tag) {
                    let tail = &lower[pos..];
                    let end = tail.find('>').unwrap_or(tail.len().min(160));
                    let elem = &tail[..end];
                    if elem.contains("path=\".\"")
                        || elem.contains("path=\"\"")
                        || elem.contains("path=\"/\"")
                    {
                        out_code.push(make_config_finding(
                            "fileprovider-broad-path",
                            &entry.name,
                            Some(format!(
                                "在 {} 中发现宽路径元素 {tag} path=\".\"/\"/\"。",
                                entry.name
                            )),
                        ));
                        break;
                    }
                }
            }
        }
    }
}

fn strip_xml_section(text: &str, open_tag: &str, close_tag: &str) -> String {
    let mut out = text.to_string();
    while let Some(start) = out.find(open_tag) {
        if let Some(rel_end) = out[start..].find(close_tag) {
            out.replace_range(start..start + rel_end + close_tag.len(), "");
        } else {
            break;
        }
    }
    out
}

pub(super) fn scan_assets_and_bundles(
    session: &ApkSession,
    raw_secrets: &mut Vec<SecretFinding>,
    raw_endpoints: &mut Vec<EndpointFinding>,
    attack_surface: &mut Vec<AttackSurfaceLead>,
) {
    let mut scanned_assets = 0usize;
    let mut cordova_js_files = 0usize;
    let mut cordova_has_marker = false;
    let mut cordova_secrets = 0usize;
    let mut cordova_endpoints = 0usize;
    let mut xamarin_blob_info: Option<(String, usize, String)> = None;
    let mut xamarin_dll_count = 0usize;

    for entry in session.archive.entries() {
        let lower = entry.name.to_ascii_lowercase();

        // Xamarin `.NET` assemblies carrier (`assemblies/assemblies.blob` or bundled `.dll`)
        if lower.ends_with("assemblies.blob") {
            if let Ok((bytes, _)) = session.archive.read_entry(entry, session.read_limits) {
                let magic = if bytes.len() >= 4 {
                    String::from_utf8_lossy(&bytes[0..4]).into_owned()
                } else {
                    String::new()
                };
                xamarin_blob_info = Some((entry.name.clone(), bytes.len(), magic));
            }
            continue;
        }
        if lower.starts_with("assemblies/") && lower.ends_with(".dll") {
            xamarin_dll_count += 1;
            continue;
        }

        if !entry.name.starts_with("assets/") || entry.uncompressed_size == 0 {
            continue;
        }

        // Cordova / Ionic `assets/www/` plaintext JS/HTML business carrier
        if lower.starts_with("assets/www/") {
            if lower.ends_with("/cordova.js") || lower.ends_with("/cordova_plugins.js") {
                cordova_has_marker = true;
            }
            let is_web_src = lower.ends_with(".js")
                || lower.ends_with(".html")
                || lower.ends_with(".htm")
                || lower.ends_with(".json");
            if is_web_src
                && cordova_js_files < 60
                && entry.uncompressed_size <= 512 * 1024
                && let Ok((bytes, _)) = session.archive.read_entry(entry, session.read_limits)
                && let Ok(text) = std::str::from_utf8(&bytes)
            {
                cordova_js_files += 1;
                let bs = raw_secrets.len();
                let be = raw_endpoints.len();
                for (kind, sev, preview) in detect_secrets(text) {
                    raw_secrets.push(SecretFinding {
                        kind: kind.to_string(),
                        severity: sev.to_string(),
                        value_preview: preview,
                        location: entry.name.clone(),
                        class_name: None,
                    });
                }
                for url in extract_urls(text) {
                    if let Some((scheme, host, risk)) = classify_url(&url) {
                        raw_endpoints.push(EndpointFinding {
                            url,
                            scheme,
                            host,
                            risk,
                            location: entry.name.clone(),
                            class_name: None,
                        });
                    }
                }
                cordova_secrets += raw_secrets.len() - bs;
                cordova_endpoints += raw_endpoints.len() - be;
            }
            continue;
        }

        // Special handling for React Native `index.android.bundle` (plaintext JS vs Hermes bytecode)
        if lower.ends_with("index.android.bundle") {
            if entry.uncompressed_size <= 16 * 1024 * 1024
                && let Ok((bytes, _)) = session.archive.read_entry(entry, session.read_limits)
            {
                let is_hermes = bytes.len() >= 4 && bytes[0..4] == [0xc6, 0x1f, 0xbc, 0x03];
                if is_hermes {
                    attack_surface.push(AttackSurfaceLead {
                        kind: "rn_bundle".into(),
                        title: "React Native Hermes 字节码业务载体".into(),
                        priority: "info".into(),
                        target: entry.name.clone(),
                        class_name: None,
                        detail: format!(
                            "{} ({:.1} KiB) 为 Hermes 二进制字节码，核心业务逻辑位于此包内而非 DEX。",
                            entry.name,
                            bytes.len() as f64 / 1024.0
                        ),
                    });
                } else {
                    let scan_slice = &bytes[..bytes.len().min(8 * 1024 * 1024)];
                    if let Ok(text) = std::str::from_utf8(scan_slice) {
                        let before_s = raw_secrets.len();
                        let before_e = raw_endpoints.len();
                        for (kind, sev, preview) in detect_secrets(text) {
                            raw_secrets.push(SecretFinding {
                                kind: kind.to_string(),
                                severity: sev.to_string(),
                                value_preview: preview,
                                location: entry.name.clone(),
                                class_name: None,
                            });
                        }
                        for url in extract_urls(text) {
                            if let Some((scheme, host, risk)) = classify_url(&url) {
                                raw_endpoints.push(EndpointFinding {
                                    url,
                                    scheme,
                                    host,
                                    risk,
                                    location: entry.name.clone(),
                                    class_name: None,
                                });
                            }
                        }
                        attack_surface.push(AttackSurfaceLead {
                            kind: "rn_bundle".into(),
                            title: "React Native 明文 JS Bundle 业务载体".into(),
                            priority: "medium".into(),
                            target: entry.name.clone(),
                            class_name: None,
                            detail: format!(
                                "{} ({:.1} KiB) 为明文 JS，已自动扫描提取 {} 处疑似密钥与 {} 条 URL 端点。",
                                entry.name,
                                bytes.len() as f64 / 1024.0,
                                raw_secrets.len() - before_s,
                                raw_endpoints.len() - before_e
                            ),
                        });
                    }
                }
            }
            continue;
        }

        if scanned_assets >= 64 || entry.uncompressed_size > 256 * 1024 {
            continue;
        }
        let is_text_cfg = [
            ".json",
            ".xml",
            ".properties",
            ".yml",
            ".yaml",
            ".txt",
            ".conf",
            ".cfg",
            ".ini",
            ".pem",
            ".key",
        ]
        .iter()
        .any(|ext| lower.ends_with(ext));
        if !is_text_cfg {
            continue;
        }
        scanned_assets += 1;
        if let Ok((bytes, _)) = session.archive.read_entry(entry, session.read_limits)
            && let Ok(text) = std::str::from_utf8(&bytes)
        {
            for (kind, sev, preview) in detect_secrets(text) {
                raw_secrets.push(SecretFinding {
                    kind: kind.to_string(),
                    severity: sev.to_string(),
                    value_preview: preview,
                    location: entry.name.clone(),
                    class_name: None,
                });
            }
            for url in extract_urls(text) {
                if let Some((scheme, host, risk)) = classify_url(&url) {
                    raw_endpoints.push(EndpointFinding {
                        url,
                        scheme,
                        host,
                        risk,
                        location: entry.name.clone(),
                        class_name: None,
                    });
                }
            }
        }
    }

    if cordova_has_marker || cordova_js_files > 0 {
        attack_surface.push(AttackSurfaceLead {
            kind: "cordova_carrier".into(),
            title: "Cordova / Ionic 明文前端业务载体 (assets/www/)".into(),
            priority: if cordova_secrets > 0 {
                "high".into()
            } else {
                "medium".into()
            },
            target: "assets/www/".into(),
            class_name: None,
            detail: format!(
                "已自动扫描 {cordova_js_files} 个明文 JS/HTML/JSON 文件，提取 {cordova_secrets} 处疑似密钥与 {cordova_endpoints} 条 URL 端点；建议同步核查 Cordova 插件域管控策略。"
            ),
        });
    }

    if let Some((path, size, magic)) = xamarin_blob_info {
        let fmt = if magic == "XABA" {
            "XABA (Xamarin Assembly Store)"
        } else if magic == "XALZ" {
            "XALZ (LZ4 压缩程序集)"
        } else {
            "自定义/未知头"
        };
        attack_surface.push(AttackSurfaceLead {
            kind: "xamarin_carrier".into(),
            title: "Xamarin / .NET 业务载体 (assemblies.blob)".into(),
            priority: "medium".into(),
            target: path,
            class_name: None,
            detail: format!(
                "大小 {:.1} KiB，格式标识 {fmt}；业务核心在 .NET C# 程序集而非 DEX，即使包体加壳通常也无需 DEX 脱壳。",
                size as f64 / 1024.0
            ),
        });
    } else if xamarin_dll_count > 0 {
        attack_surface.push(AttackSurfaceLead {
            kind: "xamarin_carrier".into(),
            title: format!("Xamarin / .NET 捆绑 DLL 载体（{xamarin_dll_count} 个程序集）"),
            priority: "medium".into(),
            target: "assemblies/".into(),
            class_name: None,
            detail: "检测到 assemblies/*.dll，核心业务逻辑位于 C# 程序集中。".into(),
        });
    }

    // Unity IL2CPP `global-metadata.dat` automatic secret/endpoint & symbol summary scan
    if let Some(meta) = crate::il2cpp::parse_apk_il2cpp_metadata(session) {
        let before_s = raw_secrets.len();
        let before_e = raw_endpoints.len();
        if !meta.encrypted_or_custom {
            for lit in &meta.literals {
                if lit.value.len() < 8 || lit.value.len() > 2048 {
                    continue;
                }
                for (kind, sev, preview) in detect_secrets(&lit.value) {
                    raw_secrets.push(SecretFinding {
                        kind: kind.to_string(),
                        severity: sev.to_string(),
                        value_preview: preview,
                        location: format!("global-metadata.dat · literal #{}", lit.index),
                        class_name: None,
                    });
                }
                for url in extract_urls(&lit.value) {
                    if let Some((scheme, host, risk)) = classify_url(&url) {
                        raw_endpoints.push(EndpointFinding {
                            url,
                            scheme,
                            host,
                            risk,
                            location: format!("global-metadata.dat · literal #{}", lit.index),
                            class_name: None,
                        });
                    }
                }
            }
        }
        let sec_found = raw_secrets.len() - before_s;
        let ep_found = raw_endpoints.len() - before_e;
        let detail = if meta.encrypted_or_custom {
            meta.note.unwrap_or_else(|| {
                format!(
                    "魔数 {} 非标准 0xfab11baf，疑似加密/魔改元数据。",
                    meta.magic_hex
                )
            })
        } else {
            format!(
                "Unity IL2CPP 元数据 v{}（{:.1} MiB）：解析 {} 个 C# 类型、{} 个方法、{} 条字面量、{} 个大写协议命令常量；已提取 {} 处疑似密钥与 {} 条 URL 端点。可用 `fe il2cpp` 或「工具箱 → Unity IL2CPP」检索。",
                meta.version.unwrap_or(0),
                meta.size_bytes as f64 / (1024.0 * 1024.0),
                meta.types.len(),
                meta.methods.len(),
                meta.literals.len(),
                meta.commands.len(),
                sec_found,
                ep_found
            )
        };
        attack_surface.push(AttackSurfaceLead {
            kind: "il2cpp_metadata".into(),
            title: if meta.encrypted_or_custom {
                "Unity IL2CPP 元数据（已加密/魔改）".into()
            } else {
                "Unity IL2CPP 符号与字面量元数据".into()
            },
            priority: if sec_found > 0 {
                "high".into()
            } else {
                "medium".into()
            },
            target: meta.member,
            class_name: None,
            detail,
        });
    }
}

pub(super) fn audit_native_libraries(session: &ApkSession) -> Vec<NativeAuditItem> {
    const HIGH_RISK_C_FUNCS: &[&str] = &["system", "popen", "execve", "execl", "execlp", "gets"];
    const DYNAMIC_LOAD_C_FUNCS: &[&str] = &["dlopen", "dlsym"];
    const LEGACY_STR_C_FUNCS: &[&str] = &["strcpy", "strcat", "sprintf", "vsprintf"];

    let entries = session.archive.native_lib_entries();
    if entries.is_empty() {
        return Vec::new();
    }
    let preferred_abi: Option<&str> =
        if entries.iter().any(|e| e.name.starts_with("lib/arm64-v8a/")) {
            Some("lib/arm64-v8a/")
        } else {
            entries
                .first()
                .and_then(|e| e.name.strip_prefix("lib/"))
                .and_then(|rest| rest.find('/').map(|i| &entries[0].name[..4 + i + 1]))
        };

    let filtered: Vec<_> = entries
        .into_iter()
        .filter(|e| preferred_abi.is_none_or(|p| e.name.starts_with(p)))
        .filter(|e| e.uncompressed_size <= 24 * 1024 * 1024)
        .take(120)
        .collect();

    let mut items: Vec<NativeAuditItem> = filtered
        .par_iter()
        .filter_map(|lib| {
            let (raw, _) = session.archive.read_entry(lib, session.read_limits).ok()?;
            let meta = parse_elf(&raw).ok()?;
            let abi = lib
                .name
                .strip_prefix("lib/")
                .and_then(|r| r.split('/').next())
                .unwrap_or("unknown")
                .to_string();

            let mut issues = Vec::new();
            let mut max_sev = 2u8; // 0=high, 1=medium, 2=low

            if meta.hardening.nx == Some(false) {
                issues.push("栈可执行 (NX 未开启)".into());
                max_sev = 0;
            }
            if !meta.hardening.pie {
                issues.push("未启用 PIE 地址随机化".into());
                max_sev = 0;
            }
            if !meta.hardening.stack_canary {
                issues.push("缺少 Stack Canary 栈溢出保护".into());
                max_sev = max_sev.min(1);
            }
            if meta.hardening.relro == "none" {
                issues.push("未启用 RELRO 重定位只读保护".into());
                max_sev = max_sev.min(1);
            } else if meta.hardening.relro == "partial" {
                issues.push("仅启用 Partial RELRO（GOT 可写）".into());
            }

            let mut high_risk: BTreeSet<String> = BTreeSet::new();
            let mut dyn_load: BTreeSet<String> = BTreeSet::new();
            let mut legacy_str: BTreeSet<String> = BTreeSet::new();
            for sym in &meta.imported_symbols {
                let base_name = sym.name.split('@').next().unwrap_or(&sym.name);
                if HIGH_RISK_C_FUNCS.contains(&base_name) {
                    high_risk.insert(base_name.to_string());
                } else if DYNAMIC_LOAD_C_FUNCS.contains(&base_name) {
                    dyn_load.insert(base_name.to_string());
                } else if LEGACY_STR_C_FUNCS.contains(&base_name) {
                    legacy_str.insert(base_name.to_string());
                }
            }

            let mut dangerous_imports: Vec<String> = Vec::new();
            if !high_risk.is_empty() {
                let list: Vec<String> = high_risk.into_iter().collect();
                issues.push(format!("导入高危命令/无界输入函数: {}", list.join(", ")));
                dangerous_imports.extend(list);
                max_sev = 0;
            }
            if !dyn_load.is_empty() {
                let list: Vec<String> = dyn_load.into_iter().collect();
                issues.push(format!("导入动态库加载函数: {}", list.join(", ")));
                dangerous_imports.extend(list);
                max_sev = max_sev.min(1);
            }
            if !legacy_str.is_empty() {
                let list: Vec<String> = legacy_str.into_iter().collect();
                issues.push(format!(
                    "导入传统 C 字符串函数 (低噪声基线): {}",
                    list.join(", ")
                ));
                dangerous_imports.extend(list);
                // Pure legacy strcpy/strcat/sprintf stays `low` (2) so hardened libs do not flood medium alerts
            }

            if issues.is_empty() {
                return None;
            }

            let severity = match max_sev {
                0 => "high",
                1 => "medium",
                _ => "low",
            }
            .to_string();

            Some(NativeAuditItem {
                member: lib.name.clone(),
                abi,
                pie: meta.hardening.pie,
                nx: meta.hardening.nx,
                relro: meta.hardening.relro,
                stack_canary: meta.hardening.stack_canary,
                dangerous_imports,
                issues,
                severity,
            })
        })
        .collect();

    items.sort_by(|a, b| {
        severity_rank(&a.severity)
            .cmp(&severity_rank(&b.severity))
            .then_with(|| b.issues.len().cmp(&a.issues.len()))
            .then_with(|| b.dangerous_imports.len().cmp(&a.dangerous_imports.len()))
            .then_with(|| a.member.cmp(&b.member))
    });
    // Preserve ALL high & medium native findings; cap pure-low baseline items at 15 to avoid spam.
    let mut kept: Vec<NativeAuditItem> = Vec::new();
    let mut low_count = 0usize;
    for item in items {
        if item.severity == "low" {
            if low_count >= 15 {
                continue;
            }
            low_count += 1;
        }
        kept.push(item);
        if kept.len() >= 80 {
            break;
        }
    }
    kept
}

