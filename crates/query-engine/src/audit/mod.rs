//! Deep Static Security Auditor (Secrets, API Endpoints, Knowledge-Base SAST,
//! Manifest/FileProvider/NSC Config, Native ELF Hardening, Attack Surface Leads,
//! and Exported Entry x XRef Call Graph Reachability).
//!
//! Strictly defensive, read-only static analysis.

use crate::{
    ApkSession, CoverageGap, QueryStats, ResponseEnvelope, SCHEMA_VERSION,
};
use dex_core::DexFile;
use rayon::prelude::*;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::time::Instant;

mod assets;
mod chains;
pub mod custom_rules;
mod detectors;
mod rules;
pub mod taint;

pub use chains::{AttackChainFinding, AttackChainStage};
pub use custom_rules::{
    AuditOptions, CustomAuditRule, CustomRuleEntry, CustomRulesListReport, ExportRulesReport,
    ImportRulesReport, RuleFileSummary, default_custom_rules_dir, delete_custom_rule_file,
    export_custom_rules, export_custom_rules_to_file, import_custom_rules_file,
    import_custom_rules_from_str, init_starter_rules_file, list_custom_rules,
};
pub use taint::TaintFlowFinding;

use assets::{audit_manifest_and_xml_configs, audit_native_libraries, scan_assets_and_bundles};
use detectors::{
    classify_common_third_party_sdk, classify_url, detect_secrets, detect_weak_cipher_literal,
    extract_quoted_crypto_literal, extract_urls, is_in_main_pkgs, is_lifecycle_or_callback,
    make_code_finding, priority_rank, reachability_rank, risk_rank, severity_rank,
};

#[derive(Debug, Clone, Serialize)]
pub struct SecretFinding {
    pub kind: String,
    /// `"high"` | `"medium"`
    pub severity: String,
    pub value_preview: String,
    pub location: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub class_name: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EndpointFinding {
    pub url: String,
    pub scheme: String,
    pub host: String,
    /// `"high"` | `"warn"` | `"info"`
    pub risk: String,
    pub location: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub class_name: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CodeAuditFinding {
    pub id: String,
    pub cwe: String,
    pub title: String,
    /// `"high"` | `"medium"` | `"low"`
    pub severity: String,
    pub category: String,
    pub description: String,
    pub remediation: String,
    pub class_name: String,
    pub method_id: String,
    pub dex: String,
    pub pc: u32,
    /// `"exposed"` | `"config"` | `"internal"` | `"dead_code"` | `"unknown"`
    pub reachability: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entry_path: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AttackSurfaceLead {
    /// `"deeplink_browsable"` | `"oauth_scheme"` | `"exported_provider"` | `"exported_service"`
    /// | `"debug_entry"` | `"jsbridge"` | `"dex_vmp"` | `"rn_bundle"`
    pub kind: String,
    pub title: String,
    /// `"high"` | `"medium"` | `"info"`
    pub priority: String,
    pub target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub class_name: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct NativeAuditItem {
    pub member: String,
    pub abi: String,
    pub pie: bool,
    pub nx: Option<bool>,
    pub relro: String,
    pub stack_canary: bool,
    pub dangerous_imports: Vec<String>,
    pub issues: Vec<String>,
    /// `"high"` | `"medium"` | `"low"`
    pub severity: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RuleFindingGroup {
    pub id: String,
    pub title: String,
    pub severity: String,
    pub count: usize,
    pub exposed_count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct SecurityAuditReport {
    pub secret_count: usize,
    pub endpoint_count: usize,
    pub high_risk_endpoint_count: usize,
    pub code_finding_count: usize,
    pub high_severity_code_count: usize,
    pub exposed_finding_count: usize,
    pub dead_code_finding_count: usize,
    pub reachability_indexed: bool,
    pub attack_surface_count: usize,
    pub native_audit_count: usize,
    #[serde(default)]
    pub custom_rules_loaded: usize,
    #[serde(default)]
    pub custom_findings_count: usize,
    #[serde(default)]
    pub taint_flow_count: usize,
    #[serde(default)]
    pub attack_chain_count: usize,
    pub unique_domains: Vec<String>,
    #[serde(default)]
    pub findings_by_rule: Vec<RuleFindingGroup>,
    #[serde(default)]
    pub attack_chains: Vec<AttackChainFinding>,
    #[serde(default)]
    pub taint_flows: Vec<TaintFlowFinding>,
    pub secrets: Vec<SecretFinding>,
    pub endpoints: Vec<EndpointFinding>,
    pub code_findings: Vec<CodeAuditFinding>,
    pub attack_surface: Vec<AttackSurfaceLead>,
    pub native_findings: Vec<NativeAuditItem>,
}


struct StringSignal {
    secrets: Vec<(&'static str, &'static str, String)>,
    urls: Vec<String>,
    weak_cipher: Option<&'static str>,
}

struct DexAuditChunk {
    secrets: Vec<SecretFinding>,
    endpoints: Vec<EndpointFinding>,
    code_findings: Vec<CodeAuditFinding>,
    js_prompt_bridges: Vec<String>,
    js_interface_classes: Vec<String>,
    js_annotated_methods: Vec<(String, String, String)>, // (class_name, method_id, display_sig)
    router_entries: Vec<(String, String)>,               // (class_name, annotation_detail)
    retrofit_routes: Vec<(String, String)>,              // (class_name, "POST /api/...")
    dexvmp_bridge_classes: Vec<String>,
    dexvmp_call_sites: usize,
    xbridge_methods: Vec<dex_core::XBridgeMethodEntry>,
    local_servers: Vec<dex_core::LocalServerCandidate>,
    taint_summaries: Vec<dex_core::MethodTaintSummary>,
}

impl ApkSession {
    /// Runs a comprehensive knowledge-base-backed parallel static security audit:
    /// - Manifest / Network Security Config / FileProvider XML checks
    /// - 24+ structural DEX bytecode SAST rules (PendingIntent, Zip Slip, Dirty Stream,
    ///   URI.create fail-open, WebView resource proxy LFI, SQLi, XXE, Deserialization, Crypto, etc.)
    /// - Hardcoded secrets & deduplicated backend URL endpoints (DEX + ARSC + assets + RN JS bundle)
    /// - Native ELF (.so) hardening & dangerous C import checks
    /// - Attack Surface Leads (BROWSABLE deeplinks, OAuth schemes, exported Providers/Services,
    ///   JSBridge classes, DexVMP quantifier, RN bundle)
    /// - Exported Entry x XRef Call Graph reachability correlation (exposed / internal / dead_code)
    pub fn run_security_audit(&self) -> ResponseEnvelope<SecurityAuditReport> {
        self.run_security_audit_with_options(&AuditOptions::default())
    }

    pub fn run_security_audit_with_options(
        &self,
        options: &AuditOptions,
    ) -> ResponseEnvelope<SecurityAuditReport> {
        let started = Instant::now();
        let mut anomalies = Vec::new();
        let mut coverage_gaps = Vec::new();

        let (manifest_opt, manifest_xml_opt) = match self
            .load_manifest_internal(&mut anomalies, &mut coverage_gaps)
        {
            Some((m, xml)) => (Some(m), Some(xml)),
            None => (None, None),
        };
        let primary_pkgs: Vec<String> = manifest_opt
            .as_ref()
            .map(crate::resolve_primary_packages_from_manifest)
            .unwrap_or_default();
        let target_sdk = manifest_opt.as_ref().and_then(|m| m.target_sdk);

        // Build exported component map for cross-checking & reachability
        let mut exported_labels: HashMap<String, String> = HashMap::new();
        let mut exported_set: HashSet<String> = HashSet::new();
        if let Some(m) = manifest_opt.as_ref() {
            let browsable_comps: HashSet<&str> = m
                .deep_links
                .iter()
                .filter(|d| d.browsable && d.effective_exported && d.enabled)
                .map(|d| d.component.as_str())
                .collect();
            for comp in &m.components {
                if comp.effective_exported && comp.enabled {
                    let label = if browsable_comps.contains(comp.name.as_str()) {
                        "BROWSABLE 深链导出入口".to_string()
                    } else {
                        format!("导出 {}", comp.kind)
                    };
                    exported_labels.insert(comp.name.clone(), label);
                    exported_set.insert(comp.name.clone());
                }
            }
        }

        let mut raw_secrets: Vec<SecretFinding> = Vec::new();
        let mut raw_endpoints: Vec<EndpointFinding> = Vec::new();
        let mut raw_code: Vec<CodeAuditFinding> = Vec::new();
        let mut attack_surface: Vec<AttackSurfaceLead> = Vec::new();

        // 1. Manifest + XML Config Audit (FileProvider paths, Network Security Config, Attack Surface Leads)
        if let Some(m) = manifest_opt.as_ref() {
            audit_manifest_and_xml_configs(self, m, &mut raw_code, &mut attack_surface);
        }

        // 2. Parallel Rayon scan across all DEX files (root + embedded plugin DEXs)
        let dex_entries = self.archive.all_dex_entries();
        let dex_chunks: Vec<DexAuditChunk> = dex_entries
            .par_iter()
            .map(|entry| audit_single_dex(self, &entry.name, target_sdk, &exported_set))
            .collect();

        let mut js_prompt_set: BTreeSet<String> = BTreeSet::new();
        let mut js_iface_set: BTreeSet<String> = BTreeSet::new();
        let mut js_annotated_set: BTreeSet<(String, String, String)> = BTreeSet::new();
        let mut router_entry_map: BTreeMap<String, String> = BTreeMap::new();
        let mut retrofit_set: BTreeSet<(String, String)> = BTreeSet::new();
        let mut dexvmp_classes: BTreeSet<String> = BTreeSet::new();
        let mut dexvmp_calls = 0usize;
        let mut xbridge_all: Vec<dex_core::XBridgeMethodEntry> = Vec::new();
        let mut local_servers_all: Vec<dex_core::LocalServerCandidate> = Vec::new();
        let mut all_taint_summaries: Vec<dex_core::MethodTaintSummary> = Vec::new();

        for chunk in dex_chunks {
            raw_secrets.extend(chunk.secrets);
            raw_endpoints.extend(chunk.endpoints);
            raw_code.extend(chunk.code_findings);
            js_prompt_set.extend(chunk.js_prompt_bridges);
            js_iface_set.extend(chunk.js_interface_classes);
            js_annotated_set.extend(chunk.js_annotated_methods);
            for (rcls, rdet) in chunk.router_entries {
                router_entry_map.entry(rcls).or_insert(rdet);
            }
            retrofit_set.extend(chunk.retrofit_routes);
            dexvmp_classes.extend(chunk.dexvmp_bridge_classes);
            dexvmp_calls += chunk.dexvmp_call_sites;
            xbridge_all.extend(chunk.xbridge_methods);
            local_servers_all.extend(chunk.local_servers);
            all_taint_summaries.extend(chunk.taint_summaries);
        }

        if !router_entry_map.is_empty() {
            let sample: Vec<String> = router_entry_map
                .iter()
                .take(8)
                .map(|(cls, det)| {
                    let short = cls.rsplit('.').next().unwrap_or(cls);
                    format!("{det} -> {short}")
                })
                .collect();
            attack_surface.push(AttackSurfaceLead {
                kind: "router_table".into(),
                title: format!(
                    "静态路由表与路由注解入口（共 {} 个目标类）",
                    router_entry_map.len()
                ),
                priority: "high".into(),
                target: format!("{} 个路由目标类", router_entry_map.len()),
                class_name: router_entry_map.keys().next().cloned(),
                detail: format!(
                    "已通过路由注解（含 R8 混淆后路径注解）与字节码路由注册表自动还原路由映射，并全部纳入可达性入口种子；示例：{}",
                    sample.join(" ; ")
                ),
            });
        }

        // Static Scoped JSBridge Permission Matrix (`funcName × Access`)
        if !xbridge_all.is_empty() {
            let mut dedup: BTreeMap<(String, String), dex_core::XBridgeMethodEntry> = BTreeMap::new();
            for item in xbridge_all {
                dedup
                    .entry((item.method_name.clone(), item.class_name.clone()))
                    .or_insert(item);
            }
            let items: Vec<_> = dedup.into_values().collect();
            let pub_cnt = items.iter().filter(|x| x.access == "PUBLIC").count();
            let prot_cnt = items.iter().filter(|x| x.access == "PROTECT").count();
            let priv_cnt = items.iter().filter(|x| x.access == "PRIVATE").count();
            let sec_cnt = items.iter().filter(|x| x.access == "SECURE").count();
            attack_surface.push(AttackSurfaceLead {
                kind: "xbridge_matrix".into(),
                title: format!(
                    "分级 JSBridge 权限矩阵（共 {} 个方法）",
                    items.len()
                ),
                priority: if pub_cnt > 0 {
                    "high".into()
                } else {
                    "info".into()
                },
                target: format!("PUBLIC:{pub_cnt} / PROTECT:{prot_cnt} / PRIVATE:{priv_cnt} / SECURE:{sec_cnt}"),
                class_name: items.first().map(|x| x.class_name.clone()),
                detail: format!(
                    "已从 DEX 字节码静态枚举全量桥方法权限级别：PUBLIC={pub_cnt}（任意页面可调）、PROTECT={prot_cnt}、PRIVATE={priv_cnt}、SECURE={sec_cnt}；下方已优先列出 PUBLIC 与 PROTECT 接口供重点审计。"
                ),
            });
            for item in items.iter().filter(|x| x.access == "PUBLIC").take(40) {
                attack_surface.push(AttackSurfaceLead {
                    kind: "xbridge_method".into(),
                    title: format!("JSBridge [PUBLIC] 接口: {}", item.method_name),
                    priority: "high".into(),
                    target: format!("{} ({})", item.method_name, item.class_name),
                    class_name: Some(item.class_name.clone()),
                    detail: "访问级别静态写死为 PUBLIC（任意来源页面均可直接调用，无需域名白名单），请核查是否涉及信息泄露或敏感端能力。".into(),
                });
            }
            for item in items.iter().filter(|x| x.access == "PROTECT").take(25) {
                attack_surface.push(AttackSurfaceLead {
                    kind: "xbridge_method".into(),
                    title: format!("JSBridge [PROTECT] 接口: {}", item.method_name),
                    priority: "medium".into(),
                    target: format!("{} ({})", item.method_name, item.class_name),
                    class_name: Some(item.class_name.clone()),
                    detail: "访问级别为 PROTECT，需核查容器规则下发与非 http(s) 协议门禁。".into(),
                });
            }
        }

        // Exact @JavascriptInterface exposed method leads (from DEX annotations_directory_item)
        for (cls, _mid, sig) in js_annotated_set.iter().take(60) {
            attack_surface.push(AttackSurfaceLead {
                kind: "jsbridge_method".into(),
                title: "@JavascriptInterface 暴露方法".into(),
                priority: if is_in_main_pkgs(Some(cls), &primary_pkgs) {
                    "high".into()
                } else {
                    "medium".into()
                },
                target: format!("{cls}#{sig}"),
                class_name: Some(cls.clone()),
                detail: "通过 DEX 注解精准提取的原生 JSBridge 暴露方法，前端网页可直接调用，建议逐项核查权限与参数校验。".into(),
            });
        }

        // Local Network Server / Socket Listening Attack Surface (NanoHTTPD, ServerSocket, LocalServerSocket, Netty)
        {
            let mut seen_srv: BTreeSet<(String, String)> = BTreeSet::new();
            let mut local_srv_classes: HashSet<String> = HashSet::new();
            for srv in &local_servers_all {
                if !seen_srv.insert((srv.class_name.clone(), srv.framework.clone())) {
                    continue;
                }
                local_srv_classes.insert(srv.class_name.clone());
                let hints = if srv.bind_hints.is_empty() {
                    "未见显式固定端口/绑定地址常量，建议审阅 bind/start 参数与请求鉴权".to_string()
                } else {
                    format!("绑定/地址线索: {}", srv.bind_hints.join(" · "))
                };
                attack_surface.push(AttackSurfaceLead {
                    kind: "local_server".into(),
                    title: format!("本地监听服务 ({})", srv.framework),
                    priority: if is_in_main_pkgs(Some(&srv.class_name), &primary_pkgs)
                        || srv.framework.contains("NanoHTTPD")
                        || srv.framework.contains("LocalServerSocket")
                    {
                        "high".into()
                    } else {
                        "medium".into()
                    },
                    target: if srv.method_id.starts_with("method:") {
                        srv.method_id.clone()
                    } else {
                        srv.class_name.clone()
                    },
                    class_name: Some(srv.class_name.clone()),
                    detail: format!(
                        "在同机或局域网可达的本地端口/UNIX Socket 开启监听（pc=0x{:04x}）；{hints}。请核查是否缺少 Origin/Token 鉴权或允许目录穿越/本地代理滥用。",
                        srv.pc
                    ),
                });
                if seen_srv.len() >= 30 {
                    break;
                }
            }
            // Also promote localhost/127.0.0.1 HTTP endpoint templates (e.g. P2P/media proxy `127.0.0.1:%d/...`)
            let mut local_ep_seen: BTreeSet<String> = BTreeSet::new();
            for ep in &raw_endpoints {
                let h = ep.host.as_str();
                let is_benign_http_lib = ep.class_name.as_deref().is_some_and(|c| {
                    c.starts_with("retrofit2.")
                        || c.starts_with("okhttp3.")
                        || c.starts_with("com.android.okhttp.")
                });
                if (h == "127.0.0.1" || h == "0.0.0.0" || h == "localhost")
                    && !is_benign_http_lib
                    && ep.url != "http://localhost/"
                    && ep
                        .class_name
                        .as_deref()
                        .is_none_or(|c| !local_srv_classes.contains(c))
                    && local_ep_seen.insert(ep.url.clone())
                {
                    attack_surface.push(AttackSurfaceLead {
                        kind: "local_server".into(),
                        title: "本地回环 HTTP / 代理服务端点".into(),
                        priority: if is_in_main_pkgs(ep.class_name.as_deref(), &primary_pkgs) {
                            "high".into()
                        } else {
                            "medium".into()
                        },
                        target: ep.url.clone(),
                        class_name: ep.class_name.clone(),
                        detail: format!(
                            "代码引用本地监听端点 {}（定位：{}），同机其他 App 可尝试直接访问该端口，建议核查监听实现与访问控制。",
                            ep.url, ep.location
                        ),
                    });
                    if local_ep_seen.len() >= 15 {
                        break;
                    }
                }
            }
        }

        // Exact Retrofit @GET/@POST/@PUT/@DELETE/@PATCH API route leads
        for (cls, route) in retrofit_set.iter().take(80) {
            attack_surface.push(AttackSurfaceLead {
                kind: "retrofit_api".into(),
                title: "Retrofit 注解后端接口路由".into(),
                priority: "info".into(),
                target: route.clone(),
                class_name: Some(cls.clone()),
                detail: format!("由 {cls} 上的 Retrofit HTTP 注解提取的隐藏 API 路径。"),
            });
        }

        // DexVMP quantifier lead (from Android-自研DexVMP识别.md)
        let has_libdexvmp = self
            .archive
            .native_lib_entries()
            .iter()
            .any(|e| e.name.ends_with("/libdexvmp.so"));
        if has_libdexvmp || !dexvmp_classes.is_empty() {
            let detail = format!(
                "检测到字节系自研方法级 DexVMP（桥接类 {} 个，DEX 内共 {} 处被抽空方法调用点，{} libdexvmp.so）。DEX 主体保持明文，通常无需整包脱壳即可直接静态审计。",
                dexvmp_classes.len(),
                dexvmp_calls,
                if has_libdexvmp { "包含" } else { "未见" }
            );
            attack_surface.push(AttackSurfaceLead {
                kind: "dex_vmp".into(),
                title: "自研方法级 DexVMP 保护量化".into(),
                priority: "info".into(),
                target: dexvmp_classes
                    .iter()
                    .next()
                    .cloned()
                    .unwrap_or_else(|| "libdexvmp.so".into()),
                class_name: dexvmp_classes.iter().next().cloned(),
                detail,
            });
        }

        // Custom JSBridge Leads (`onJsPrompt` & `addJavascriptInterface`)
        for cls in js_prompt_set.iter().take(20) {
            attack_surface.push(AttackSurfaceLead {
                kind: "jsbridge".into(),
                title: "自定义 onJsPrompt JSBridge 分发器".into(),
                priority: if is_in_main_pkgs(Some(cls), &primary_pkgs) {
                    "high".into()
                } else {
                    "medium".into()
                },
                target: cls.clone(),
                class_name: Some(cls.clone()),
                detail: "重写 onJsPrompt 并调用 JsPromptResult.confirm，建议核查门禁是否对 data:/file: 非 http(s) 页面直接放行。".into(),
            });
        }
        for cls in js_iface_set.iter().take(25) {
            if is_in_main_pkgs(Some(cls), &primary_pkgs) {
                attack_surface.push(AttackSurfaceLead {
                    kind: "jsbridge".into(),
                    title: "主包 WebView addJavascriptInterface 注入点".into(),
                    priority: "medium".into(),
                    target: cls.clone(),
                    class_name: Some(cls.clone()),
                    detail: "向 WebView 注入原生 Java 接口对象，建议核查域名白名单与 @JavascriptInterface 方法能力边界。".into(),
                });
            }
        }

        // 3. Scan resources.arsc string values (reusing cached ResourceTable)
        let cached_arsc = self.get_cached_arsc();
        if let Some(table) = cached_arsc.table.as_deref() {
            for entry in table.entries.values() {
                for val in &entry.values {
                    if val.display.len() < 8 || val.display.len() > 2048 {
                        continue;
                    }
                    for (kind, sev, preview) in detect_secrets(&val.display) {
                        raw_secrets.push(SecretFinding {
                            kind: kind.to_string(),
                            severity: sev.to_string(),
                            value_preview: preview,
                            location: format!("resources.arsc · @{}", entry.full_name),
                            class_name: None,
                        });
                    }
                    for url in extract_urls(&val.display) {
                        if let Some((scheme, host, risk)) = classify_url(&url) {
                            raw_endpoints.push(EndpointFinding {
                                url,
                                scheme,
                                host,
                                risk,
                                location: format!("resources.arsc · @{}", entry.full_name),
                                class_name: None,
                            });
                        }
                    }
                }
            }
        }

        // 4. Scan assets/ configs + React Native index.android.bundle + dynamic bundles/routers
        scan_assets_and_bundles(
            self,
            &mut raw_secrets,
            &mut raw_endpoints,
            &mut attack_surface,
        );
        let fast_dex = self.ensure_fast_dex_index();
        for b in crate::intel::detect_dynamic_bundles(self, &fast_dex.classes) {
            if b.bundle_count > 0 {
                let preview: Vec<&str> = b.bundle_names.iter().take(10).map(String::as_str).collect();
                attack_surface.push(AttackSurfaceLead {
                    kind: "dynamic_bundles".into(),
                    title: format!("动态下发插件 / Bundle 清单（{} · {} 个模块）", b.framework, b.bundle_count),
                    priority: "info".into(),
                    target: b.manifest_file.unwrap_or_else(|| b.framework.clone()),
                    class_name: None,
                    detail: format!(
                        "包含模块：{}。{}",
                        preview.join(", "),
                        b.note
                    ),
                });
            }
        }

        // 5. Parallel Native ELF (.so) hardening & dangerous C import audit (primary ABI)
        let native_findings = audit_native_libraries(self);
        let native_audit_count = native_findings.len();

        // 5.5 Declarative Custom SAST Rules (JSON/YAML from ~/.config/fe/rules + --rules paths)
        let (compiled_custom_rules, custom_warnings) = custom_rules::load_custom_rules(options);
        let custom_rules_loaded = compiled_custom_rules.len();
        for w in custom_warnings {
            coverage_gaps.push(CoverageGap {
                location: "custom_rules".into(),
                kind: "custom_rule_warning".into(),
                message: w,
                hint: "检查 ~/.config/fe/rules/ 或 --rules 指定的规则文件格式".into(),
            });
        }
        let manifest_xml_text = manifest_xml_opt.as_ref().map(axml_arsc::render_xml);
        let custom_findings = custom_rules::evaluate_custom_rules(
            self,
            &compiled_custom_rules,
            manifest_xml_text.as_deref(),
        );
        let custom_findings_count = custom_findings.len();
        raw_code.extend(custom_findings);

        // 5.6 Inter-procedural Taint Analysis (Source -> Sanitizer -> Sink, up to 6 hops across DEXs)
        let js_annotated_vec: Vec<(String, String, String)> =
            js_annotated_set.iter().cloned().collect();
        let taint_flows = taint::solve_interprocedural_taint(
            &all_taint_summaries,
            &exported_set,
            &js_annotated_vec,
        );
        let taint_flow_count = taint_flows.len();

        // 6. Deduplicate & rank secrets
        let mut secret_dedup: BTreeMap<(String, String), SecretFinding> = BTreeMap::new();
        for s in raw_secrets {
            let key = (s.kind.clone(), s.value_preview.clone());
            match secret_dedup.get(&key) {
                Some(existing) if existing.class_name.is_some() => {}
                _ => {
                    secret_dedup.insert(key, s);
                }
            }
        }
        let mut secrets: Vec<SecretFinding> = secret_dedup.into_values().collect();
        secrets.sort_by(|a, b| {
            severity_rank(&a.severity)
                .cmp(&severity_rank(&b.severity))
                .then_with(|| {
                    is_in_main_pkgs(b.class_name.as_deref(), &primary_pkgs)
                        .cmp(&is_in_main_pkgs(a.class_name.as_deref(), &primary_pkgs))
                })
                .then_with(|| a.kind.cmp(&b.kind))
                .then_with(|| a.location.cmp(&b.location))
        });
        let secret_count = secrets.len();
        secrets.truncate(120);

        // 7. Deduplicate & rank endpoints
        let mut ep_dedup: BTreeMap<String, EndpointFinding> = BTreeMap::new();
        let mut domains: BTreeSet<String> = BTreeSet::new();
        for ep in raw_endpoints {
            domains.insert(ep.host.clone());
            match ep_dedup.get(&ep.url) {
                Some(existing) if existing.class_name.is_some() => {}
                _ => {
                    ep_dedup.insert(ep.url.clone(), ep);
                }
            }
        }
        let mut endpoints: Vec<EndpointFinding> = ep_dedup.into_values().collect();
        let endpoint_count = endpoints.len();
        let high_risk_endpoint_count = endpoints.iter().filter(|e| e.risk == "high").count();
        endpoints.sort_by(|a, b| {
            risk_rank(&a.risk)
                .cmp(&risk_rank(&b.risk))
                .then_with(|| {
                    is_in_main_pkgs(b.class_name.as_deref(), &primary_pkgs)
                        .cmp(&is_in_main_pkgs(a.class_name.as_deref(), &primary_pkgs))
                })
                .then_with(|| a.host.cmp(&b.host))
                .then_with(|| a.url.cmp(&b.url))
        });
        endpoints.truncate(400);

        // 8. Deduplicate code findings per (rule_id, class_name) and run Exported x XRef Reachability!
        let mut code_dedup: BTreeMap<(String, String), CodeAuditFinding> = BTreeMap::new();
        for f in raw_code {
            code_dedup
                .entry((f.id.clone(), f.class_name.clone()))
                .or_insert(f);
        }
        let mut all_code: Vec<CodeAuditFinding> = code_dedup.into_values().collect();

        // Expand reachability seeds beyond Manifest-only exported components:
        // include `@JavascriptInterface` methods, `onJsPrompt` bridges, and Router-annotated classes (`@Route`/`ARouter`)!
        let mut entry_classes: HashSet<String> = exported_set.clone();
        let mut entry_labels: HashMap<String, String> = exported_labels.clone();
        let mut entry_methods: HashSet<String> = HashSet::new();
        let mut entry_method_labels: HashMap<String, String> = HashMap::new();

        for (cls, mid, sig) in &js_annotated_set {
            entry_methods.insert(mid.clone());
            entry_method_labels.insert(mid.clone(), format!("@JavascriptInterface {cls}#{sig}"));
        }
        for cls in &js_prompt_set {
            entry_classes.insert(cls.clone());
            entry_labels
                .entry(cls.clone())
                .or_insert_with(|| "onJsPrompt JSBridge 入口".into());
        }
        for (rcls, rdet) in &router_entry_map {
            entry_classes.insert(rcls.clone());
            entry_labels
                .entry(rcls.clone())
                .or_insert_with(|| format!("路由入口 {rdet}"));
        }

        // Direct exported-component / router / @JavascriptInterface attribution (works even without SQLite index)
        for item in &mut all_code {
            if item.reachability == "config" {
                continue;
            }
            if let Some(mlabel) = entry_method_labels.get(&item.method_id) {
                item.reachability = "exposed".into();
                item.entry_path = Some(format!("直接位于 {mlabel}"));
                continue;
            }
            let outer = item
                .class_name
                .split('$')
                .next()
                .unwrap_or(&item.class_name);
            if let Some(label) = entry_labels
                .get(&item.class_name)
                .or_else(|| entry_labels.get(outer))
            {
                item.reachability = "exposed".into();
                item.entry_path = Some(format!("直接位于 {label} ({outer})"));
            }
        }

        // Cross-check 1–7 hop Exported/Router/JSBridge -> Sink reachability (with `$` inner-class/lambda `<init>` bridging)
        let mut reachability_indexed = false;
        if let Ok(Some(db)) =
            workspace_db::WorkspaceDb::open_existing(&self.cache_dir, self.archive.sha256())
            && db.is_indexed(self.archive.sha256()).unwrap_or(false)
        {
            reachability_indexed = true;
            let candidate_indices: Vec<usize> = all_code
                .iter()
                .enumerate()
                .filter(|(_, f)| {
                    f.reachability != "config"
                        && f.reachability != "exposed"
                        && f.method_id.starts_with("method:")
                })
                .map(|(idx, _)| idx)
                .collect();
            let method_ids: Vec<String> = candidate_indices
                .iter()
                .map(|&idx| all_code[idx].method_id.clone())
                .collect();

            if let Ok(hits) =
                db.batch_check_exported_reachability(&method_ids, &entry_classes, &entry_methods, 12)
            {
                for (&code_idx, hit) in candidate_indices.iter().zip(hits.iter()) {
                    let f = &mut all_code[code_idx];
                    if let Some(ref entry_cls) = hit.reachable_entry_class {
                        let label = hit
                            .reachable_entry_symbol
                            .as_deref()
                            .and_then(|s| entry_method_labels.get(s))
                            .cloned()
                            .unwrap_or_else(|| {
                                let base = entry_labels
                                    .get(entry_cls)
                                    .map(String::as_str)
                                    .unwrap_or("导出组件");
                                format!("{base} {entry_cls}")
                            });
                        let bridge_note = if hit.via_lambda_bridge {
                            "经回调/Lambda/Intent/反射/路由桥接, "
                        } else {
                            ""
                        };
                        f.reachability = "exposed".into();
                        f.entry_path = Some(format!(
                            "{label} → ({bridge_note}{}跳调用) → {}",
                            hit.hops, f.class_name
                        ));
                    } else if hit.direct_callers > 0 {
                        f.reachability = "indirect".into();
                        f.entry_path = Some(format!(
                            "静态 12 跳内未打通导出入口（被 {} 处调用，可能经路由/反射/多态间接可达，不代表安全）",
                            hit.direct_callers
                        ));
                    } else if is_lifecycle_or_callback(&f.method_id) {
                        f.reachability = "indirect".into();
                        f.entry_path = Some(
                            "系统/框架生命周期回调方法（由运行时/框架隐式触发，需结合宿主入口复核）"
                                .into(),
                        );
                    } else {
                        f.reachability = "dead_code".into();
                        f.entry_path =
                            Some("XRef 入度为 0，疑似未调用死代码（需复核动态反射调用）".into());
                    }
                }
            }
        } else {
            coverage_gaps.push(CoverageGap {
                location: "workspace:index".into(),
                kind: "unindexed_reachability_degraded".into(),
                message: "尚未构建本地交叉引用索引，所有代码告警的可达性已降级为 [待建索引]；\"外部直达\" 仅统计 Manifest/配置类项，不包含调用链可达漏洞，可能严重低估真实攻击面。".into(),
                hint: "请先运行 `fe build-index <apk>` 构建索引，再重新执行 `fe audit <apk>` 获取完整的导出入口→Sink 12 跳可达性分级。".into(),
            });
        }

        // Apply unified post-reachability severity & third-party SDK noise tiering (runs AFTER
        // reachability resolution so `exposed` app findings keep `high`, and NEVER misclassifies
        // classes belonging to the APK's own main package / vendor namespace as 3rd-party SDKs!).
        for f in &mut all_code {
            let is_own_app = is_in_main_pkgs(Some(&f.class_name), &primary_pkgs);
            let sdk_note = if !is_own_app
                && matches!(
                    f.id.as_str(),
                    "hotpatch-loader-hook"
                        | "dirty-stream-traversal"
                        | "crypto-hardcoded-key"
                        | "crypto-static-iv"
                ) {
                classify_common_third_party_sdk(&f.class_name)
            } else {
                None
            };
            if let Some(sdk) = sdk_note {
                f.severity = "low".into();
                if !f.description.starts_with("[第三方 SDK 降噪") {
                    f.description = format!("[第三方 SDK 降噪 · {sdk}] {}", f.description);
                }
            } else if matches!(f.id.as_str(), "crypto-hardcoded-key" | "crypto-static-iv")
                && f.reachability != "exposed"
            {
                f.severity = "medium".into();
            }
        }

        // Sort findings: exposed/config FIRST -> severity -> main app package -> internal -> dead_code
        all_code.sort_by(|a, b| {
            reachability_rank(&a.reachability)
                .cmp(&reachability_rank(&b.reachability))
                .then_with(|| severity_rank(&a.severity).cmp(&severity_rank(&b.severity)))
                .then_with(|| {
                    is_in_main_pkgs(Some(&b.class_name), &primary_pkgs)
                        .cmp(&is_in_main_pkgs(Some(&a.class_name), &primary_pkgs))
                })
                .then_with(|| a.id.cmp(&b.id))
                .then_with(|| a.class_name.cmp(&b.class_name))
        });

        // Deduplicate & aggregate repetitive `crypto-hardcoded-key` / `crypto-static-iv` findings
        // sharing the same extracted secret literal (or same rule+pkg2 when no literal extracted),
        // keeping the highest-reachability/severity representative and noting occurrence count!
        let mut deduped_code: Vec<CodeAuditFinding> = Vec::with_capacity(all_code.len());
        let mut crypto_group_idx: HashMap<(String, String), (usize, usize, Vec<String>)> =
            HashMap::new();
        for f in all_code {
            if matches!(f.id.as_str(), "crypto-hardcoded-key" | "crypto-static-iv") {
                let dedup_key = extract_quoted_crypto_literal(&f.description).unwrap_or_else(|| {
                    let mut parts = f.class_name.split('.');
                    let p1 = parts.next().unwrap_or("");
                    let p2 = parts.next().unwrap_or("");
                    format!("pkg:{p1}.{p2}")
                });
                let key = (f.id.clone(), dedup_key);
                if let Some((rep_idx, total, samples)) = crypto_group_idx.get_mut(&key) {
                    *total += 1;
                    if samples.len() < 3 && !samples.contains(&f.class_name) {
                        samples.push(f.class_name.clone());
                    }
                    let _ = rep_idx;
                    continue;
                } else {
                    let idx = deduped_code.len();
                    crypto_group_idx.insert(key, (idx, 1, vec![f.class_name.clone()]));
                    deduped_code.push(f);
                }
            } else {
                deduped_code.push(f);
            }
        }
        for (_, (rep_idx, total, samples)) in crypto_group_idx {
            if total > 1
                && let Some(rep) = deduped_code.get_mut(rep_idx)
            {
                let others: Vec<&str> = samples
                    .iter()
                    .skip(1)
                    .map(String::as_str)
                    .collect();
                let sample_note = if others.is_empty() {
                    String::new()
                } else {
                    format!("，亦见于 {}", others.join("、"))
                };
                rep.description
                    .push_str(&format!("（同值去重聚合：共 {total} 处命中{sample_note}）"));
            }
        }
        let all_code = deduped_code;

        // Build per-rule summary table (`findings_by_rule`) for crisp AI & human triage
        let mut rule_groups_map: HashMap<String, RuleFindingGroup> = HashMap::new();
        for f in &all_code {
            let entry = rule_groups_map
                .entry(f.id.clone())
                .or_insert_with(|| RuleFindingGroup {
                    id: f.id.clone(),
                    title: f.title.clone(),
                    severity: f.severity.clone(),
                    count: 0,
                    exposed_count: 0,
                });
            entry.count += 1;
            if f.reachability == "exposed" || f.reachability == "config" {
                entry.exposed_count += 1;
            }
            if severity_rank(&f.severity) < severity_rank(&entry.severity) {
                entry.severity = f.severity.clone();
            }
        }
        let mut findings_by_rule: Vec<RuleFindingGroup> = rule_groups_map.into_values().collect();
        findings_by_rule.sort_by(|a, b| {
            b.exposed_count
                .cmp(&a.exposed_count)
                .then_with(|| severity_rank(&a.severity).cmp(&severity_rank(&b.severity)))
                .then_with(|| b.count.cmp(&a.count))
                .then_with(|| a.id.cmp(&b.id))
        });

        let code_finding_count = all_code.len();
        let high_severity_code_count = all_code.iter().filter(|c| c.severity == "high").count();
        let exposed_finding_count = all_code
            .iter()
            .filter(|c| c.reachability == "exposed" || c.reachability == "config")
            .count();
        let dead_code_finding_count = all_code
            .iter()
            .filter(|c| c.reachability == "dead_code")
            .count();

        // Cap noisy crypto rules to 15 and other rules to 50 (total 360) so one category never floods the report
        let mut per_rule_counts: HashMap<String, usize> = HashMap::new();
        let mut code_findings = Vec::with_capacity(all_code.len().min(360));
        for item in all_code {
            let cap = if matches!(item.id.as_str(), "crypto-hardcoded-key" | "crypto-static-iv") {
                15
            } else {
                50
            };
            let count = per_rule_counts.entry(item.id.clone()).or_insert(0);
            if *count < cap && code_findings.len() < 360 {
                *count += 1;
                code_findings.push(item);
            }
        }

        // Rank & cap Attack Surface Leads
        attack_surface.sort_by(|a, b| {
            priority_rank(&a.priority)
                .cmp(&priority_rank(&b.priority))
                .then_with(|| a.kind.cmp(&b.kind))
                .then_with(|| a.target.cmp(&b.target))
        });
        let attack_surface_count = attack_surface.len();
        attack_surface.truncate(200);

        let unique_domains: Vec<String> = domains.into_iter().take(200).collect();

        let attack_chains = chains::correlate_attack_chains(
            self,
            &code_findings,
            &taint_flows,
            &attack_surface,
        );
        let attack_chain_count = attack_chains.len();

        ResponseEnvelope {
            schema_version: SCHEMA_VERSION,
            command: "audit".into(),
            apk_sha256: self.archive.sha256().to_string(),
            partial: false,
            next_cursor: None,
            full_result_path: None,
            data: SecurityAuditReport {
                secret_count,
                endpoint_count,
                high_risk_endpoint_count,
                code_finding_count,
                high_severity_code_count,
                exposed_finding_count,
                dead_code_finding_count,
                reachability_indexed,
                attack_surface_count,
                native_audit_count,
                custom_rules_loaded,
                custom_findings_count,
                taint_flow_count,
                attack_chain_count,
                unique_domains,
                findings_by_rule,
                attack_chains,
                taint_flows,
                secrets,
                endpoints,
                code_findings,
                attack_surface,
                native_findings,
            },
            anomalies,
            coverage_gaps,
            stats: QueryStats {
                elapsed_ms: started.elapsed().as_millis() as u64,
                cache_hit: false,
            },
        }
    }
}


fn audit_single_dex(
    session: &ApkSession,
    member: &str,
    target_sdk: Option<u32>,
    exported_classes: &HashSet<String>,
) -> DexAuditChunk {
    let mut chunk = DexAuditChunk {
        secrets: Vec::new(),
        endpoints: Vec::new(),
        code_findings: Vec::new(),
        js_prompt_bridges: Vec::new(),
        js_interface_classes: Vec::new(),
        js_annotated_methods: Vec::new(),
        router_entries: Vec::new(),
        retrofit_routes: Vec::new(),
        dexvmp_bridge_classes: Vec::new(),
        dexvmp_call_sites: 0,
        xbridge_methods: Vec::new(),
        local_servers: Vec::new(),
        taint_summaries: Vec::new(),
    };
    let Ok((bytes, _)) = session.get_dex_bytes(member) else {
        return chunk;
    };
    let Ok(dex) = DexFile::parse(&bytes) else {
        return chunk;
    };

    // Phase A: Pre-filter DEX string_ids table once (secrets, URLs, weak cipher literals)
    let mut string_signals: HashMap<u32, StringSignal> = HashMap::new();
    let mut interesting_strings: HashSet<u32> = HashSet::new();

    for idx in 0..dex.header().string_ids_size {
        let Ok(s) = dex.get_string(idx) else {
            continue;
        };
        if s.len() < 7 || s.len() > 4096 {
            continue;
        }
        let secrets = detect_secrets(&s);
        let urls = extract_urls(&s);
        let weak_cipher = detect_weak_cipher_literal(&s);
        if !secrets.is_empty() || !urls.is_empty() || weak_cipher.is_some() {
            interesting_strings.insert(idx);
            string_signals.insert(
                idx,
                StringSignal {
                    secrets,
                    urls,
                    weak_cipher,
                },
            );
        }
    }

    // Phase A.2: Sandboxed Micro-VM static string deobfuscation (XOR/Base64/table decoders)
    for dec_hit in dex.scan_decrypted_strings(64) {
        let loc = format!(
            "{member}@0x{:04x} [Micro-VM 解密 · {}#{}]",
            dec_hit.pc, dec_hit.caller_class, dec_hit.caller_method
        );
        for (kind, sev, preview) in detect_secrets(&dec_hit.value) {
            chunk.secrets.push(SecretFinding {
                kind: format!("{kind} (Micro-VM 解密)"),
                severity: sev.into(),
                value_preview: preview,
                location: loc.clone(),
                class_name: Some(dec_hit.caller_class.clone()),
            });
        }
        for url in extract_urls(&dec_hit.value) {
            if let Some((scheme, host, risk)) = classify_url(&url) {
                chunk.endpoints.push(EndpointFinding {
                    url,
                    scheme,
                    host,
                    risk,
                    location: loc.clone(),
                    class_name: Some(dec_hit.caller_class.clone()),
                });
            }
        }
    }

    // Phase B: Structural bytecode check for empty X509TrustManager & always-true HostnameVerifier
    for cand in dex.scan_ssl_bypass_candidates() {
        let rule_id = if cand.kind == "empty_trust_manager" {
            "ssl-empty-trust-manager"
        } else {
            "ssl-hostname-always-true"
        };
        chunk.code_findings.push(make_code_finding(
            rule_id,
            cand.class_name,
            cand.method_id,
            member,
            0,
            None,
            "unknown",
            None,
        ));
    }

    // Phase C: Single-pass bitmask-accelerated method-level SAST scanner (20+ compound rules)
    let deep = dex.scan_deep_sast(target_sdk, exported_classes);
    chunk.js_prompt_bridges.extend(deep.js_prompt_bridges);
    chunk
        .dexvmp_bridge_classes
        .extend(deep.dexvmp_bridge_classes);
    chunk.dexvmp_call_sites = deep.dexvmp_call_sites;
    chunk.xbridge_methods.extend(deep.xbridge_methods);
    chunk.local_servers.extend(deep.local_servers);
    chunk.taint_summaries = dex.extract_taint_summaries(member);
    for sec in deep.crypto_secrets {
        let (kind_label, sev) = match sec.kind {
            "aes_key" => (format!("硬编码 {} 密钥 (SecretKeySpec)", sec.algorithm), "high"),
            "crypto_key" => (format!("硬编码 {} 密钥", sec.algorithm), "high"),
            _ => ("硬编码静态加密 IV (IvParameterSpec)".to_string(), "medium"),
        };
        chunk.secrets.push(SecretFinding {
            kind: kind_label,
            severity: sev.into(),
            value_preview: sec.value,
            location: format!("{member}@0x{:04x} · {}", sec.pc, sec.class_name),
            class_name: Some(sec.class_name),
        });
    }

    for hit in deep.hits {
        if hit.rule_id == "webview-jsbridge" {
            chunk.js_interface_classes.push(hit.class_name.clone());
        }
        chunk.code_findings.push(make_code_finding(
            hit.rule_id,
            hit.class_name,
            hit.method_id,
            member,
            hit.pc,
            hit.detail,
            "unknown",
            None,
        ));
    }

    // Phase C2: Parallel DEX annotation extraction (@JavascriptInterface, Retrofit routes, & Router entries)
    for hit in dex.scan_security_annotations() {
        if hit.kind == "jsbridge_method" {
            chunk
                .js_annotated_methods
                .push((hit.class_name, hit.method_id, hit.detail));
        } else if hit.kind == "retrofit_endpoint" {
            chunk.retrofit_routes.push((hit.class_name, hit.detail));
        } else if hit.kind == "router_entry" {
            chunk.router_entries.push((hit.class_name, hit.detail));
        }
    }
    // Phase C3: Bytecode-generated route registration table recovery (ARouter/WMRouter/generated route tables)
    for (target_cls, route_det) in dex.scan_bytecode_route_tables() {
        chunk.router_entries.push((target_cls, route_det));
    }

    // Phase D: Targeted string ref attribution (secrets, endpoints, weak crypto literals)
    let empty_methods: HashSet<u32> = HashSet::new();
    let mut matched_string_ids: HashSet<u32> = HashSet::new();
    for hit in dex.scan_filtered_refs(&interesting_strings, &empty_methods) {
        matched_string_ids.insert(hit.ref_idx);
        if let Some(sig) = string_signals.get(&hit.ref_idx) {
            for (kind, sev, preview) in &sig.secrets {
                chunk.secrets.push(SecretFinding {
                    kind: (*kind).to_string(),
                    severity: (*sev).to_string(),
                    value_preview: preview.clone(),
                    location: format!("{member} · {}", hit.class_name),
                    class_name: Some(hit.class_name.clone()),
                });
            }
            for url in &sig.urls {
                if let Some((scheme, host, risk)) = classify_url(url) {
                    chunk.endpoints.push(EndpointFinding {
                        url: url.clone(),
                        scheme,
                        host,
                        risk,
                        location: format!("{member} · {}", hit.class_name),
                        class_name: Some(hit.class_name.clone()),
                    });
                }
            }
            if let Some(cipher) = sig.weak_cipher {
                chunk.code_findings.push(make_code_finding(
                    "crypto-weak-cipher",
                    hit.class_name,
                    hit.method_id,
                    member,
                    hit.pc,
                    Some(format!("检测到弱加密变换字面量 \"{cipher}\"。")),
                    "unknown",
                    None,
                ));
            }
        }
    }

    // Phase E: Catch static-final constants in DEX string pool not referenced by `const-string`
    for (idx, sig) in &string_signals {
        if matched_string_ids.contains(idx) {
            continue;
        }
        for (kind, sev, preview) in &sig.secrets {
            chunk.secrets.push(SecretFinding {
                kind: (*kind).to_string(),
                severity: (*sev).to_string(),
                value_preview: preview.clone(),
                location: format!("{member} · 字符串池 #{idx}"),
                class_name: None,
            });
        }
        for url in &sig.urls {
            if let Some((scheme, host, risk)) = classify_url(url) {
                chunk.endpoints.push(EndpointFinding {
                    url: url.clone(),
                    scheme,
                    host,
                    risk,
                    location: format!("{member} · 字符串池 #{idx}"),
                    class_name: None,
                });
            }
        }
    }

    chunk
}

