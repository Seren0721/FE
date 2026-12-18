//! Human- and AI-readable Markdown renderer for app intelligence reports.

use super::AppIntelligenceReport;

/// Renders a crisp human- & AI-readable Markdown intelligence report for one-click export.
pub fn render_intel_markdown(report: &AppIntelligenceReport, apk_sha256: &str) -> String {
    let mut md = String::new();
    md.push_str(&format!(
        "# FE APK 静态逆向智能分析报告 — {}\n\n",
        report.package
    ));
    if let Some(ref name) = report.app_name {
        md.push_str(&format!("- **应用名称**: {name}\n"));
    }
    md.push_str(&format!("- **包名**: `{}`\n", report.package));
    md.push_str(&format!("- **APK SHA-256**: `{apk_sha256}`\n"));
    if !report.summary_tags.is_empty() {
        md.push_str(&format!(
            "- **特征标签**: {}\n",
            report.summary_tags.join(" · ")
        ));
    }
    md.push('\n');

    md.push_str("## 1. 加固壳与反分析防护画像\n\n");
    md.push_str(&format!(
        "- **加壳状态**: {}（`{}`）\n",
        report.protection.packer_label, report.protection.packer_kind
    ));
    md.push_str(&format!(
        "- **判定说明**: {}\n",
        report.protection.packer_summary
    ));
    if !report.protection.packers.is_empty() {
        for p in &report.protection.packers {
            md.push_str(&format!(
                "  - 命中壳/保护: **{}** (`{}` · 置信度 {}) — {}\n",
                p.name,
                p.kind_label,
                p.confidence,
                p.evidence.join("、")
            ));
        }
    }
    if !report.protection.hardening_sdks.is_empty() {
        md.push_str(&format!(
            "- **辅助安全/风控 SDK**: {}\n",
            report.protection.hardening_sdks.join("、")
        ));
    }
    md.push('\n');
    md.push_str("| 防护检测项 | 状态 | 置信度 | 说明 | 命中证据 |\n|---|---|---|---|---|\n");
    for item in &report.protection.checks {
        let status = if item.detected { "已检出" } else { "未检出" };
        let ev = if item.evidence.is_empty() {
            "-".to_string()
        } else {
            item.evidence.iter().take(4).cloned().collect::<Vec<_>>().join("、")
        };
        md.push_str(&format!(
            "| {} | {} | {} | {} | {} |\n",
            item.title, status, item.confidence, item.summary, ev
        ));
    }
    md.push('\n');

    md.push_str("## 2. 安全基线体检\n\n");
    for c in &report.security_checks {
        md.push_str(&format!(
            "- **[{}]** {} — {}\n",
            c.status, c.title, c.detail
        ));
    }
    md.push('\n');

    md.push_str(&format!(
        "## 3. 识别到的核心功能与架构特征（{} 项）\n\n",
        report.features.len()
    ));
    for f in &report.features {
        md.push_str(&format!(
            "### {} (`{}`)\n{}\n- 证据：{}\n\n",
            f.title,
            f.category,
            f.summary,
            f.evidence.join("；")
        ));
    }

    if !report.routers.is_empty() || !report.dynamic_bundles.is_empty() {
        md.push_str("## 3b. 路由框架与动态插件 / Bundle 清单\n\n");
        for r in &report.routers {
            let samples = if r.sample_classes.is_empty() {
                String::new()
            } else {
                format!("（样例：`{}`）", r.sample_classes.iter().take(4).cloned().collect::<Vec<_>>().join("`, `"))
            };
            md.push_str(&format!(
                "- **路由框架 {}**：检出 {} 个路由相关类{} — {}\n",
                r.framework, r.route_class_count, samples, r.hint
            ));
        }
        for b in &report.dynamic_bundles {
            let src = b
                .manifest_file
                .as_deref()
                .map(|f| format!("（清单 `{f}`）"))
                .unwrap_or_default();
            let preview = if b.bundle_names.is_empty() {
                String::new()
            } else {
                let shown: Vec<&str> = b.bundle_names.iter().take(16).map(String::as_str).collect();
                let more = if b.bundle_names.len() > 16 {
                    format!(" 等共 {} 个", b.bundle_names.len())
                } else {
                    String::new()
                };
                format!("：`{}`{more}", shown.join("`, `"))
            };
            md.push_str(&format!(
                "- **动态模块 {}**{src}（{} 项）{preview}\n  - {}\n",
                b.framework, b.bundle_count, b.note
            ));
        }
        md.push('\n');
    }

    md.push_str(&format!(
        "## 4. 第三方 SDK 与组件指纹（{} 个）\n\n",
        report.sdks.len()
    ));
    md.push_str("| 组件名称 | 分类 | 置信度 | 匹配类数 | 证据 |\n|---|---|---|---:|---|\n");
    for s in &report.sdks {
        md.push_str(&format!(
            "| {} | {} | {} | {} | {} |\n",
            s.name,
            s.category,
            s.confidence,
            s.class_count,
            s.evidence.join("、")
        ));
    }
    md.push('\n');

    md.push_str(&format!(
        "## 5. 权限分析（共 {} 项：高敏 {} / 中敏 {} / 普通 {}）\n\n",
        report.permissions.total,
        report.permissions.high_risk_count,
        report.permissions.medium_risk_count,
        report.permissions.normal_count
    ));
    md.push_str("| 风险 | 分类 | 中文含义 | 权限标识 | 说明 |\n|---|---|---|---|---|\n");
    for p in &report.permissions.items {
        md.push_str(&format!(
            "| {} | {} | {} | `{}` | {} |\n",
            p.risk, p.category, p.label, p.name, p.description
        ));
    }
    md
}
