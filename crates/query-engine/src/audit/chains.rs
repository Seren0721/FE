//! Cross-Component Attack Chain Correlation.
//!
//! Synthesizes multi-stage defensive findings linking Manifest/XML exposure,
//! `FileProvider` path scopes, `FLAG_GRANT_READ/WRITE_URI_PERMISSION` / `getUriForFile`,
//! inter-procedural taint flows, dynamic code loaders, and embedded plugin DEX containers.

use super::{AttackSurfaceLead, CodeAuditFinding, TaintFlowFinding};
use crate::ApkSession;
use axml_arsc::{decode_any_android_xml, render_xml};
use dex_core::DexFile;
use serde::Serialize;
use std::collections::BTreeSet;

/// One verifiable static stage inside a correlated [`AttackChainFinding`].
#[derive(Debug, Clone, Serialize)]
pub struct AttackChainStage {
    pub role: String,
    pub target: String,
    pub detail: String,
}

/// A multi-stage, cross-component security chain built purely from verified static evidence.
#[derive(Debug, Clone, Serialize)]
pub struct AttackChainFinding {
    pub id: String,
    pub title: String,
    /// `"high"` | `"medium"` | `"low"`
    pub severity: String,
    pub cwe: String,
    pub confidence: String,
    pub stages: Vec<AttackChainStage>,
    pub summary: String,
    pub remediation: String,
}

/// Correlates Manifest/XML rules, taint flows, attack-surface leads, and embedded plugin DEX
/// findings into actionable multi-stage attack chains.
pub(super) fn correlate_attack_chains(
    session: &ApkSession,
    code_findings: &[CodeAuditFinding],
    taint_flows: &[TaintFlowFinding],
    attack_surface: &[AttackSurfaceLead],
) -> Vec<AttackChainFinding> {
    let mut chains = Vec::new();

    // ── 1. Gather FileProvider broad-path XML evidence ──
    let mut broad_fp_xmls: Vec<(String, String)> = Vec::new();
    for entry in session.archive.entries() {
        if entry.is_dir()
            || !entry.name.starts_with("res/xml/")
            || !entry.name.ends_with(".xml")
            || entry.uncompressed_size > 256 * 1024
        {
            continue;
        }
        let Ok((bytes, _)) = session.archive.read_entry(entry, session.read_limits) else {
            continue;
        };
        let Ok(doc) = decode_any_android_xml(&bytes) else {
            continue;
        };
        let xml = render_xml(&doc);
        let has_root_path = xml.contains("<root-path");
        let has_broad_ext = (xml.contains("<external-path")
            || xml.contains("<external-files-path")
            || xml.contains("<files-path")
            || xml.contains("<cache-path"))
            && (xml.contains("path=\".\"")
                || xml.contains("path=\"/\"")
                || xml.contains("path=\"\""));
        if has_root_path {
            broad_fp_xmls.push((entry.name.clone(), "root-path (全局根目录)".into()));
        } else if has_broad_ext {
            broad_fp_xmls.push((entry.name.clone(), "path=\".\" / \"/\" (宽泛目录授权)".into()));
        }
    }

    // Check FileProvider / dynamic loader / file-write signals across collected findings
    let has_exported_fp = code_findings.iter().any(|f| f.id == "fileprovider-exported")
        || attack_surface
            .iter()
            .any(|l| l.kind == "exported_provider" && l.target.to_ascii_lowercase().contains("fileprovider"));
    let dynamic_loaders: Vec<&CodeAuditFinding> = code_findings
        .iter()
        .filter(|f| {
            matches!(
                f.id.as_str(),
                "dynamic-dex-load" | "native-dynamic-load" | "hotpatch-loader-hook"
            )
        })
        .take(4)
        .collect();

    // Quick zero-index check for `getUriForFile` callers (fast ID-table pre-filter skips unrelated DEXs)
    let mut uri_for_file_callers: Vec<String> = Vec::new();
    if !broad_fp_xmls.is_empty() || has_exported_fp {
        for dex_entry in session.archive.all_dex_entries() {
            if uri_for_file_callers.len() >= 5 {
                break;
            }
            if let Ok((bytes, _)) = session.get_dex_bytes(&dex_entry.name)
                && let Ok(dex) = DexFile::parse(&bytes)
            {
                let hit = dex.scan_direct_xrefs_to("getUriForFile", Some("call"), 5);
                for xr in hit.items {
                    if !uri_for_file_callers.contains(&xr.from_method_id) {
                        uri_for_file_callers.push(xr.from_method_id);
                    }
                    if uri_for_file_callers.len() >= 5 {
                        break;
                    }
                }
            }
        }
    }

    let file_or_intent_taints: Vec<&TaintFlowFinding> = taint_flows
        .iter()
        .filter(|t| {
            !t.sanitized
                && (t.sink.contains("file")
                    || t.sink.contains("intent")
                    || t.sink.contains("provider")
                    || t.sink.contains("dex")
                    || t.sink.contains("zip"))
        })
        .collect();

    let plugins = session.archive.embedded_plugins();
    let mounted_plugins: Vec<_> = plugins
        .iter()
        .filter(|p| p.skipped_reason.is_none() && !p.dex_members.is_empty())
        .collect();

    // ── Chain A: Broad FileProvider + getUriForFile / Tainted File or Intent + Dynamic Loading ──
    if !broad_fp_xmls.is_empty()
        && (!uri_for_file_callers.is_empty() || has_exported_fp || !file_or_intent_taints.is_empty())
    {
        let mut stages = Vec::new();
        for (xml_path, reason) in broad_fp_xmls.iter().take(3) {
            stages.push(AttackChainStage {
                role: "config".into(),
                target: xml_path.clone(),
                detail: format!("FileProvider 配置暴露 {reason}"),
            });
        }
        if let Some(fp_lead) = attack_surface
            .iter()
            .find(|l| l.kind == "deeplink_browsable" || l.kind == "exported_provider")
        {
            stages.push(AttackChainStage {
                role: "entry".into(),
                target: fp_lead.target.clone(),
                detail: fp_lead.title.clone(),
            });
        }
        for caller in uri_for_file_callers.iter().take(3) {
            stages.push(AttackChainStage {
                role: "uri_grant".into(),
                target: caller.clone(),
                detail: "调用 getUriForFile 生成 content:// URI，建议核查是否附加 FLAG_GRANT_READ/WRITE_URI_PERMISSION".into(),
            });
        }
        for tf in file_or_intent_taints.iter().take(2) {
            stages.push(AttackChainStage {
                role: "taint_flow".into(),
                target: format!("{} -> {}", tf.source, tf.sink),
                detail: tf.hop_chain.join(" -> "),
            });
        }
        if !dynamic_loaders.is_empty() || !mounted_plugins.is_empty() {
            let detail = if !mounted_plugins.is_empty() {
                format!(
                    "检测到 {} 个内置插件容器及 {} 处动态加载点；若可写目录包含插件/SO 存储路径，可被链式升级为任意代码执行。",
                    mounted_plugins.len(),
                    dynamic_loaders.len()
                )
            } else {
                format!(
                    "检测到 {} 处动态 DEX/SO 加载调用（例如 {}），若目标路径可控可升级为代码执行。",
                    dynamic_loaders.len(),
                    dynamic_loaders[0].class_name
                )
            };
            stages.push(AttackChainStage {
                role: "code_load".into(),
                target: dynamic_loaders
                    .first()
                    .map(|f| f.method_id.clone())
                    .or_else(|| mounted_plugins.first().map(|p| p.path.clone()))
                    .unwrap_or_else(|| "dynamic_loader".into()),
                detail,
            });
        }

        let has_rce_amplifier = !dynamic_loaders.is_empty() || !mounted_plugins.is_empty();
        chains.push(AttackChainFinding {
            id: "chain-fileprovider-uri-escalation".into(),
            title: if has_rce_amplifier {
                "跨组件风险链：宽泛 FileProvider + URI 授权 + 动态加载面".into()
            } else {
                "跨组件风险链：宽泛 FileProvider + getUriForFile 授权暴露".into()
            },
            severity: "high".into(),
            cwe: if has_rce_amplifier {
                "CWE-732 / CWE-22 / CWE-94".into()
            } else {
                "CWE-732 / CWE-22".into()
            },
            confidence: if !file_or_intent_taints.is_empty() && !uri_for_file_callers.is_empty() {
                "high".into()
            } else {
                "medium".into()
            },
            stages,
            summary: "静态证据同时命中宽泛 FileProvider 路径映射与 URI 签发/导出入口；请人工沿 getUriForFile 调用链核实是否存在外部参数控制文件路径、缺少 FLAG_GRANT 权限收紧，以及是否可覆盖私有目录插件或 .so。".into(),
            remediation: "移除 <root-path> 与 path=\".\" 通配映射，仅暴露最小专属子目录；签发 content:// URI 前执行 getCanonicalPath() 前缀校验并限制授权包名与只读权限；动态加载插件/.so 前强制校验签名或哈希。".into(),
        });
    }

    // ── Chain B: Exposed Entry Component + Unsanitized Multi-Hop Taint Flow ──
    let mut seen_chain_keys: BTreeSet<(String, String)> = BTreeSet::new();
    for tf in taint_flows
        .iter()
        .filter(|t| !t.sanitized && t.reachability == "exposed" && t.hop_count >= 1)
        .take(5)
    {
        if !seen_chain_keys.insert((tf.source_class.clone(), tf.sink.clone())) {
            continue;
        }
        let mut stages = Vec::new();
        if let Some(lead) = attack_surface
            .iter()
            .find(|l| l.class_name.as_deref() == Some(tf.source_class.as_str()))
        {
            stages.push(AttackChainStage {
                role: "entry".into(),
                target: lead.target.clone(),
                detail: lead.title.clone(),
            });
        }
        stages.push(AttackChainStage {
            role: "source".into(),
            target: tf.source_method.clone(),
            detail: format!("不可信输入源: {}", tf.source),
        });
        stages.push(AttackChainStage {
            role: "propagation".into(),
            target: format!("{} 跳调用链", tf.hop_count),
            detail: tf.hop_chain.join(" -> "),
        });
        stages.push(AttackChainStage {
            role: "sink".into(),
            target: format!("{} ({} @ 0x{:04x})", tf.sink_method, tf.sink_dex, tf.sink_pc),
            detail: format!("未净化汇点: {}", tf.sink),
        });
        chains.push(AttackChainFinding {
            id: format!("chain-exposed-{}", tf.sink),
            title: format!("外部直达攻击链：{} → {}", tf.source, tf.sink),
            severity: "high".into(),
            cwe: tf.cwe.clone(),
            confidence: "high".into(),
            stages,
            summary: format!(
                "从外部可触达入口 {} 经 {} 跳未净化数据流直达敏感汇点 {}。",
                tf.source_class, tf.hop_count, tf.sink
            ),
            remediation: "在入口边界严格校验来源与参数白名单；对文件路径执行 canonical 校验、对 Intent 重定向限制目标组件包名、对 WebView/脚本注入进行转义或禁用。".into(),
        });
    }

    // ── Chain C: Embedded Plugin Container Findings Summary ──
    if !mounted_plugins.is_empty() {
        let plugin_findings: Vec<&CodeAuditFinding> = code_findings
            .iter()
            .filter(|f| f.dex.starts_with("assets/") || f.dex.starts_with("res/raw/"))
            .collect();
        let plugin_taints: Vec<&TaintFlowFinding> = taint_flows
            .iter()
            .filter(|t| {
                !t.sanitized
                    && (t.sink_dex.starts_with("assets/") || t.sink_dex.starts_with("res/raw/"))
            })
            .collect();
        if !plugin_findings.is_empty() || !plugin_taints.is_empty() {
            let mut stages = vec![AttackChainStage {
                role: "plugin_carrier".into(),
                target: format!("{} 个嵌入式插件", mounted_plugins.len()),
                detail: mounted_plugins
                    .iter()
                    .take(5)
                    .map(|p| format!("{} ({} dex)", p.path, p.dex_members.len()))
                    .collect::<Vec<_>>()
                    .join(", "),
            }];
            for pf in plugin_findings.iter().take(4) {
                stages.push(AttackChainStage {
                    role: "plugin_finding".into(),
                    target: format!("{} ({})", pf.method_id, pf.dex),
                    detail: format!("[{}] {}", pf.severity.to_uppercase(), pf.title),
                });
            }
            for pt in plugin_taints.iter().take(3) {
                stages.push(AttackChainStage {
                    role: "plugin_taint".into(),
                    target: format!("{} ({})", pt.sink_method, pt.sink_dex),
                    detail: pt.hop_chain.join(" -> "),
                });
            }
            chains.push(AttackChainFinding {
                id: "chain-embedded-plugin-surface".into(),
                title: "内置插件跨边界攻击面汇总".into(),
                severity: if !plugin_taints.is_empty()
                    || plugin_findings.iter().any(|f| f.severity == "high")
                {
                    "high".into()
                } else {
                    "medium".into()
                },
                cwe: "CWE-494 / CWE-94".into(),
                confidence: "medium".into(),
                stages,
                summary: format!(
                    "已穿透扫描 {} 个内置插件容器（assets/ 或 res/raw/），在插件 DEX 中发现 {} 条规则告警与 {} 条未净化污点链。",
                    mounted_plugins.len(),
                    plugin_findings.len(),
                    plugin_taints.len()
                ),
                remediation: "对所有动态/内置插件执行与宿主相同的安全审计门禁，并在运行时加载前验证插件完整性签名。".into(),
            });
        }
    }

    chains
}
