//! Markdown report renderers for components, project structure, native ELF, and SAST audit exports.

use crate::audit::SecurityAuditReport;
use crate::InspectSummary;
use apk_container::SignatureReport;
use axml_arsc::ManifestInfo;

fn md_cell(s: &str) -> String {
    s.replace('|', "\\|").replace(['\n', '\r'], " ")
}

fn fmt_opt_bool(v: Option<bool>) -> &'static str {
    match v {
        Some(true) => "true",
        Some(false) => "false",
        None => "未声明",
    }
}

pub(super) fn render_components_markdown(m: &ManifestInfo, sha256: &str) -> String {
    let mut out = format!(
        "# Android 组件与攻击面结构报告 — `{}`\n\n- **APK SHA-256**: `{sha256}`\n- **版本**: `{}` (code: `{}`)\n- **SDK**: min `{}` / target `{}`\n- **Application**: `{}` | debuggable=`{}` | allowBackup=`{}` | cleartext=`{}`\n- **组件总数**: {} | **DeepLink 路由**: {} | **申请权限**: {}\n\n",
        m.package,
        m.version_name.as_deref().unwrap_or("-"),
        m.version_code
            .map(|v| v.to_string())
            .unwrap_or_else(|| "-".into()),
        m.min_sdk
            .map(|v| v.to_string())
            .unwrap_or_else(|| "-".into()),
        m.target_sdk
            .map(|v| v.to_string())
            .unwrap_or_else(|| "-".into()),
        m.application.class_name.as_deref().unwrap_or("-"),
        fmt_opt_bool(m.application.debuggable),
        fmt_opt_bool(m.application.allow_backup),
        fmt_opt_bool(m.application.uses_cleartext_traffic),
        m.components.len(),
        m.deep_links.len(),
        m.permissions.len(),
    );

    out.push_str("## 1. 组件导出面汇总\n\n| 组件类型 | 总数 | 对外暴露 (exported) | 默认隐式暴露 |\n| --- | ---: | ---: | ---: |\n");
    for (kind, s) in &m.component_summary {
        out.push_str(&format!(
            "| `{kind}` | {} | {} | {} |\n",
            s.total, s.exported, s.default_exported
        ));
    }

    let exported: Vec<_> = m
        .components
        .iter()
        .filter(|c| c.effective_exported && c.enabled)
        .collect();
    out.push_str(&format!(
        "\n## 2. 对外暴露组件清单 ({} 个)\n\n| 类型 | 组件类名 | 权限保护 | Authorities / Intent Actions |\n| --- | --- | --- | --- |\n",
        exported.len()
    ));
    for c in exported {
        let mut details: Vec<String> = Vec::new();
        if !c.authorities.is_empty() {
            details.push(format!("authorities: {}", c.authorities.join(", ")));
        }
        let actions: Vec<&str> = c
            .intent_filters
            .iter()
            .flat_map(|f| f.actions.iter().map(String::as_str))
            .collect();
        if !actions.is_empty() {
            details.push(actions.join(", "));
        }
        out.push_str(&format!(
            "| `{}` | `{}` | `{}` | {} |\n",
            c.kind,
            md_cell(&c.name),
            c.permission.as_deref().unwrap_or("无"),
            md_cell(&details.join(" ; "))
        ));
    }

    if !m.deep_links.is_empty() {
        out.push_str(&format!(
            "\n## 3. DeepLink / URI 路由表 ({} 条)\n\n| URI | 目标组件 | Exported | Browsable | VIEW |\n| --- | --- | --- | --- | --- |\n",
            m.deep_links.len()
        ));
        for dl in &m.deep_links {
            out.push_str(&format!(
                "| `{}` | `{}` | {} | {} | {} |\n",
                md_cell(&dl.uri),
                md_cell(&dl.component),
                dl.effective_exported,
                dl.browsable,
                dl.view
            ));
        }
    }

    out.push_str(&format!(
        "\n## 4. 全量四大组件列表 ({} 个)\n\n| 类型 | 组件类名 | Exported | Enabled | 权限 |\n| --- | --- | --- | --- | --- |\n",
        m.components.len()
    ));
    for c in &m.components {
        out.push_str(&format!(
            "| `{}` | `{}` | {} | {} | `{}` |\n",
            c.kind,
            md_cell(&c.name),
            c.effective_exported,
            c.enabled,
            c.permission.as_deref().unwrap_or("-")
        ));
    }

    if !m.permissions.is_empty() {
        out.push_str(&format!(
            "\n## 5. 申请权限清单 ({} 项)\n\n",
            m.permissions.len()
        ));
        for p in &m.permissions {
            out.push_str(&format!("- `{p}`\n"));
        }
    }
    out
}

pub(super) fn render_structure_markdown(
    insp: &InspectSummary,
    sig: &SignatureReport,
    sha256: &str,
    sorted_pkgs: &[(String, usize)],
) -> String {
    let mut out = format!(
        "# APK 工程与代码结构总览\n\n- **APK ID**: `{}`\n- **SHA-256**: `{sha256}`\n- **文件大小**: {:.2} MB ({} bytes)\n- **ZIP 条目数**: {}\n- **DEX 分片**: {} 个 | **总类数**: {}\n- **包数量**: {} 个\n\n",
        insp.canonical_apk_id,
        insp.file_size as f64 / (1024.0 * 1024.0),
        insp.file_size,
        insp.entry_count,
        insp.dex_files.len(),
        insp.total_class_count,
        sorted_pkgs.len(),
    );

    out.push_str("## 1. 签名与证书信息\n\n");
    out.push_str(&format!(
        "- **签名方案**: {}\n- **内容摘要校验**: `{}`\n",
        if sig.schemes_present.is_empty() {
            "无".into()
        } else {
            sig.schemes_present.join(", ")
        },
        sig.content_digest_verified
            .map(|b| b.to_string())
            .unwrap_or_else(|| "-".into())
    ));
    for signer in &sig.signers {
        for cert in &signer.certificates {
            out.push_str(&format!(
                "- **[{}]** Subject: `{}` | SHA-256: `{}` | Alg: `{}`\n",
                signer.scheme, cert.subject, cert.sha256, cert.signature_algorithm
            ));
        }
    }

    out.push_str("\n## 2. MultiDEX 分片结构\n\n| DEX 文件 | 版本 | 类数 | 方法引用数 | 字符串数 | 解压体积 |\n| --- | --- | ---: | ---: | ---: | ---: |\n");
    for d in &insp.dex_files {
        out.push_str(&format!(
            "| `{}` | `{}` | {} | {} | {} | {:.1} KiB |\n",
            d.member,
            d.version,
            d.class_count,
            d.method_id_count,
            d.string_id_count,
            d.uncompressed_size as f64 / 1024.0
        ));
    }

    if !insp.native_libs_by_abi.is_empty() {
        out.push_str(
            "\n## 3. Native 架构分布\n\n| ABI | `.so` 数量 | 代表库 |\n| --- | ---: | --- |\n",
        );
        for (abi, libs) in &insp.native_libs_by_abi {
            let preview: Vec<&str> = libs.iter().take(8).map(String::as_str).collect();
            let suffix = if libs.len() > 8 { " ..." } else { "" };
            out.push_str(&format!(
                "| `{abi}` | {} | `{}`{suffix} |\n",
                libs.len(),
                preview.join("`, `")
            ));
        }
    }

    out.push_str("\n## 4. 包目录结构分布 (Top 100)\n\n| 包名 | 类数量 |\n| --- | ---: |\n");
    for (pkg, count) in sorted_pkgs.iter().take(100) {
        out.push_str(&format!("| `{}` | {} |\n", md_cell(pkg), count));
    }
    out.push_str(
        "\n> 完整类清单与继承索引请查看同目录下的 `class-index.json` 与 `apk-structure.json`。\n",
    );
    out
}

pub(super) fn render_native_markdown(libraries: &[crate::NativeLibSummary], sha256: &str) -> String {
    let mut out = format!(
        "# Native `.so` ELF 安全基线与 JNI 绑定报告\n\n- **APK SHA-256**: `{sha256}`\n- **Native 库总数**: {}\n\n",
        libraries.len()
    );
    out.push_str("## 1. ELF 编译加固与导出概览\n\n| 成员路径 | ABI | 架构 | PIE | NX | RELRO | Stack Canary | JNI_OnLoad | 静态 `Java_*` |\n| --- | --- | --- | --- | --- | --- | --- | --- | ---: |\n");
    let mut jni_rows: Vec<(String, String, String, String)> = Vec::new();
    for lib in libraries {
        if let Some(m) = &lib.metadata {
            out.push_str(&format!(
                "| `{}` | `{}` | `{}` ({}-bit) | {} | {} | `{}` | {} | {} | {} |\n",
                lib.member,
                lib.abi,
                m.machine,
                m.bits,
                m.hardening.pie,
                m.hardening
                    .nx
                    .map(|b| b.to_string())
                    .unwrap_or_else(|| "-".into()),
                m.hardening.relro,
                m.hardening.stack_canary,
                m.has_jni_onload,
                m.jni_bindings.len()
            ));
            for j in &m.jni_bindings {
                jni_rows.push((
                    lib.member.clone(),
                    j.symbol.clone(),
                    j.class_name.clone(),
                    j.method_name.clone(),
                ));
            }
        } else {
            out.push_str(&format!(
                "| `{}` | `{}` | 未解析 | - | - | - | - | - | 0 |\n",
                lib.member, lib.abi
            ));
        }
    }

    if !jni_rows.is_empty() {
        out.push_str(&format!(
            "\n## 2. 静态 JNI 绑定映射表 ({} 条)\n\n| `.so` 文件 | 导出符号 | Java 类 | 方法名 |\n| --- | --- | --- | --- |\n",
            jni_rows.len()
        ));
        for (member, sym, cls, method) in jni_rows {
            out.push_str(&format!(
                "| `{}` | `{}` | `{}` | `{}` |\n",
                md_cell(&member),
                md_cell(&sym),
                md_cell(&cls),
                md_cell(&method)
            ));
        }
    }
    out
}

pub(super) fn render_audit_markdown(a: &SecurityAuditReport, sha256: &str) -> String {
    let mut out = format!(
        "# FE 深度静态安全审计报告\n\n- **APK SHA-256**: `{sha256}`\n- **代码与配置漏洞 (SAST)**: {}（高危 {} · 外部直达/配置 {} · 疑似死代码 {}）\n- **攻击面线索**: {} | **Native ELF 安全告警**: {} | **敏感凭证 (完整明文)**: {} | **后端 URL 端点**: {}（高危/内网 {} · 独立域名 {}）\n\n",
        a.code_finding_count,
        a.high_severity_code_count,
        a.exposed_finding_count,
        a.dead_code_finding_count,
        a.attack_surface_count,
        a.native_audit_count,
        a.secret_count,
        a.endpoint_count,
        a.high_risk_endpoint_count,
        a.unique_domains.len(),
    );

    if !a.code_findings.is_empty() {
        out.push_str("## 1. 代码与配置安全漏洞 (SAST)\n\n| 级别 | 可达性 | CWE | 标题 | 类位置 | 调用入口 / 说明 |\n| --- | --- | --- | --- | --- | --- |\n");
        for f in &a.code_findings {
            let reach = match f.reachability.as_str() {
                "exposed" => "外部直达",
                "config" => "配置暴露",
                "indirect" | "internal" => "间接/未证实",
                "dead_code" => "疑似死代码",
                _ => "待索引",
            };
            let detail = f.entry_path.as_deref().unwrap_or(f.description.as_str());
            out.push_str(&format!(
                "| `{}` | {} | `{}` | {} | `{}` (`{}` pc={}) | {} |\n",
                f.severity.to_uppercase(),
                reach,
                f.cwe,
                md_cell(&f.title),
                md_cell(&f.class_name),
                f.dex,
                f.pc,
                md_cell(detail)
            ));
        }
    }

    if !a.attack_surface.is_empty() {
        out.push_str("\n## 2. 攻击面线索表 (Leads)\n\n| 优先级 | 类型 | 标题 | 目标 | 详情 |\n| --- | --- | --- | --- | --- |\n");
        for lead in &a.attack_surface {
            out.push_str(&format!(
                "| `{}` | `{}` | {} | `{}` | {} |\n",
                lead.priority.to_uppercase(),
                lead.kind,
                md_cell(&lead.title),
                md_cell(&lead.target),
                md_cell(&lead.detail)
            ));
        }
    }

    if !a.secrets.is_empty() {
        out.push_str("\n## 3. 疑似硬编码密钥与凭证 (完整明文)\n\n| 级别 | 类型 | 凭证内容 | 位置 |\n| --- | --- | --- | --- |\n");
        for s in &a.secrets {
            out.push_str(&format!(
                "| `{}` | `{}` | `{}` | `{}` |\n",
                s.severity.to_uppercase(),
                md_cell(&s.kind),
                md_cell(&s.value_preview),
                md_cell(&s.location)
            ));
        }
    }

    if !a.native_findings.is_empty() {
        out.push_str("\n## 4. Native `.so` 安全基线与危险导入\n\n| 级别 | 成员 | PIE / NX / RELRO / Canary | 发现的问题 |\n| --- | --- | --- | --- |\n");
        for n in &a.native_findings {
            out.push_str(&format!(
                "| `{}` | `{}` | PIE={} NX={} RELRO={} Canary={} | {} |\n",
                n.severity.to_uppercase(),
                md_cell(&n.member),
                n.pie,
                n.nx.map(|b| b.to_string()).unwrap_or_else(|| "-".into()),
                n.relro,
                n.stack_canary,
                md_cell(&n.issues.join("; "))
            ));
        }
    }

    if !a.endpoints.is_empty() {
        out.push_str(
            "\n## 5. 后端 URL 端点与内网地址\n\n| 风险 | URL | 来源位置 |\n| --- | --- | --- |\n",
        );
        for ep in &a.endpoints {
            out.push_str(&format!(
                "| `{}` | `{}` | `{}` |\n",
                ep.risk.to_uppercase(),
                md_cell(&ep.url),
                md_cell(&ep.location)
            ));
        }
    }

    out
}

