//! Declarative Custom SAST Rule Engine (pure-Rust JSON + subset-YAML loader & parallel matcher).
//!
//! Supports user-defined security audit rules loaded from:
//! - Default rules directory (`~/.config/fe/rules/` on macOS/Linux, `%APPDATA%\FE\rules\` on Windows)
//! - `FE_RULES_DIR` environment variable
//! - Explicit CLI/API `--rules <file-or-dir>` paths
//!
//! Supported rule targets:
//! - `dex_string`: regex match over DEX string pool constants
//! - `dex_call`: per-method Dalvik call-pattern match (`all_calls`, `none_calls` sanitizer exclusion,
//!   and optional `match_regex` on strings referenced in the same method) — automatically participates
//!   in FE's callgraph reachability resolution!
//! - `manifest_xml`: regex match against decoded `AndroidManifest.xml`
//! - `asset_text`: regex match across text `assets/`, `res/xml/`, `res/raw/` entries
//! - `native_string`: regex match across printable ASCII strings extracted from `.so` binaries

use super::CodeAuditFinding;
use crate::{ApkSession, QueryError};
use dex_core::{DexFile, format_type_descriptor};
use rayon::prelude::*;
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// Execution options for [`ApkSession::run_security_audit_with_options`].
#[derive(Debug, Clone, Default)]
pub struct AuditOptions {
    /// Additional custom rule `.json` / `.yaml` / `.yml` files or directories to load
    /// (merged with default rules directory unless `disable_default_rules` is true).
    pub custom_rules_paths: Vec<PathBuf>,
    /// Skip auto-loading `~/.config/fe/rules/` & `FE_RULES_DIR` (useful for isolated tests).
    pub disable_default_rules: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomAuditRule {
    pub id: String,
    pub title: String,
    #[serde(default = "default_severity")]
    pub severity: String,
    #[serde(default = "default_cwe")]
    pub cwe: String,
    #[serde(default = "default_category")]
    pub category: String,
    /// `"dex_string"` | `"dex_call"` | `"manifest_xml"` | `"asset_text"` | `"native_string"`
    pub target: String,
    #[serde(default)]
    pub match_regex: Option<String>,
    #[serde(default)]
    pub all_calls: Vec<String>,
    #[serde(default)]
    pub none_calls: Vec<String>,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub remediation: String,
}

fn default_severity() -> String {
    "medium".into()
}
fn default_cwe() -> String {
    "CWE-200".into()
}
fn default_category() -> String {
    "自定义规则".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleFileSummary {
    pub name: String,
    pub path: String,
    pub rule_count: usize,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomRuleEntry {
    pub source_file: String,
    pub source_path: String,
    #[serde(flatten)]
    pub rule: CustomAuditRule,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomRulesListReport {
    pub rules_dir: String,
    pub files: Vec<RuleFileSummary>,
    pub rules: Vec<CustomRuleEntry>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportRulesReport {
    pub saved_path: String,
    pub filename: String,
    pub imported_count: usize,
    pub replaced: bool,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportRulesReport {
    pub format: String,
    pub rule_count: usize,
    pub path: Option<String>,
    pub content: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct RuleFileWrapper {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    schema: Option<String>,
    rules: Vec<CustomAuditRule>,
}

pub struct CompiledCustomRule {
    pub rule: CustomAuditRule,
    pub regex: Option<Regex>,
    pub all_calls_lc: Vec<String>,
    pub none_calls_lc: Vec<String>,
}

/// Returns the default cross-platform custom rules directory (`~/.config/fe/rules` or `%APPDATA%\FE\rules`).
pub fn default_custom_rules_dir() -> Option<PathBuf> {
    if let Ok(env_dir) = std::env::var("FE_RULES_DIR") {
        let trimmed = env_dir.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    #[cfg(target_os = "windows")]
    {
        if let Some(p) = std::env::var_os("APPDATA") {
            return Some(PathBuf::from(p).join("FE").join("rules"));
        }
        std::env::var_os("USERPROFILE")
            .map(|p| PathBuf::from(p).join("AppData").join("Roaming").join("FE").join("rules"))
    }
    #[cfg(not(target_os = "windows"))]
    {
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME")
            && !xdg.is_empty()
        {
            return Some(PathBuf::from(xdg).join("fe").join("rules"));
        }
        std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config").join("fe").join("rules"))
    }
}

/// Returns the built-in documented YAML starter template for custom SAST rules.
pub fn starter_rules_yaml_template() -> &'static str {
    r#"# FE 自定义声明式 SAST 规则模板 (支持 .yaml / .yml / .json)
# 自动加载目录: ~/.config/fe/rules/ (Windows: %APPDATA%\FE\rules\) 或环境变量 FE_RULES_DIR
# 命令行也可通过 `fe audit app.apk --rules ./my-rules.yaml` 显式指定，或用 `fe rules import/export` 管理。
#
# target 可选值:
#   - dex_call      : 按方法匹配字节码调用组合 (all_calls 全部命中且 none_calls 均未命中，自动关联可达性)
#   - dex_string    : 正则匹配 DEX 字符串常量池
#   - manifest_xml  : 正则匹配还原后的明文 AndroidManifest.xml
#   - asset_text    : 正则匹配 assets/ / res/xml/ / res/raw/ 文本资源
#   - native_string : 正则匹配 .so 原生库中的可读 ASCII 字符串

---
id: custom-debug-backdoor-host
title: 自定义规则：内网测试/预发域名残留
severity: medium
cwe: CWE-489
category: 自定义规则
target: dex_string
match_regex: "https?://(?:dev|test|staging|qa|pre)[.-][a-z0-9.-]+\\.[a-z]{2,}"
description: 检测到疑似测试或预发环境后端地址硬编码在 DEX 字符串池中，可能暴露未加固测试接口。
remediation: 在 Release 构建中移除测试/预发环境硬编码域名并通过构建变体隔离。

---
id: custom-unsafe-runtime-exec
title: 自定义规则：直接调用 Runtime.exec 且未做白名单校验
severity: high
cwe: CWE-78
category: 自定义规则
target: dex_call
all_calls:
  - Runtime;->exec
none_calls:
  - Pattern;->matches
  - SecurityValidator
description: 方法直接调用 java.lang.Runtime.exec，且同方法内未观察到显式正则白名单或校验器调用。
remediation: 避免将外部可控参数拼接至 shell 命令，改用安全 API 或严格白名单校验。
"#
}

/// Writes a starter documented YAML rule pack (`example-rules.yaml`) into `dir` (or the default
/// rules directory when `dir` is `None`) and returns the created file path.
pub fn init_starter_rules_file(dir_override: Option<&Path>) -> Result<PathBuf, QueryError> {
    let dir = resolve_rules_dir(dir_override)?;
    std::fs::create_dir_all(&dir)
        .map_err(|e| QueryError::Internal(format!("create rules dir failed: {e}")))?;
    let target = dir.join("example-rules.yaml");
    std::fs::write(&target, starter_rules_yaml_template())
        .map_err(|e| QueryError::Internal(format!("write starter rules failed: {e}")))?;
    Ok(target)
}

fn resolve_rules_dir(dir_override: Option<&Path>) -> Result<PathBuf, QueryError> {
    match dir_override {
        Some(p) => Ok(p.to_path_buf()),
        None => default_custom_rules_dir().ok_or_else(|| {
            QueryError::Internal("unable to resolve default custom rules directory".into())
        }),
    }
}

fn parse_rules_auto(content: &str, filename_hint: &str) -> Result<Vec<CustomAuditRule>, String> {
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return Err("rule content is empty".into());
    }
    let ext = Path::new(filename_hint)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if ext == "json" || trimmed.starts_with('{') || trimmed.starts_with('[') {
        parse_rules_json(trimmed)
    } else {
        parse_rules_yaml(trimmed)
    }
}

fn validate_and_normalize_rules(
    raw_rules: Vec<CustomAuditRule>,
    source_label: &str,
) -> (Vec<CustomAuditRule>, Vec<String>) {
    let mut valid = Vec::new();
    let mut warnings = Vec::new();
    let mut seen_ids = HashSet::new();

    for mut rule in raw_rules {
        rule.id = rule.id.trim().to_string();
        if rule.id.is_empty() {
            warnings.push(format!("{source_label}: 跳过缺少 id 的规则"));
            continue;
        }
        if !seen_ids.insert(rule.id.clone()) {
            warnings.push(format!("{source_label}: 跳过重复规则 id '{}'", rule.id));
            continue;
        }
        rule.severity = normalize_severity(&rule.severity);
        rule.target = rule.target.trim().to_ascii_lowercase();
        if !matches!(
            rule.target.as_str(),
            "dex_call" | "dex_string" | "manifest_xml" | "asset_text" | "native_string"
        ) {
            warnings.push(format!(
                "{source_label}: 规则 {} 的 target '{}' 不受支持（可选: dex_call/dex_string/manifest_xml/asset_text/native_string）",
                rule.id, rule.target
            ));
            continue;
        }
        if rule.title.trim().is_empty() {
            rule.title = rule.id.clone();
        }
        if rule.description.trim().is_empty() {
            rule.description = format!("命中自定义规则 {}", rule.id);
        }
        if rule.remediation.trim().is_empty() {
            rule.remediation = "请结合源码与业务上下文核验并修复。".into();
        }
        let mut has_valid_regex = false;
        if let Some(pat) = rule.match_regex.as_deref().map(str::trim)
            && !pat.is_empty()
        {
            match RegexBuilder::new(pat).size_limit(1 << 20).build() {
                Ok(_) => has_valid_regex = true,
                Err(e) => {
                    warnings.push(format!(
                        "{source_label}: 规则 {} 正则语法错误: {e}",
                        rule.id
                    ));
                    continue;
                }
            }
        }
        rule.all_calls = rule
            .all_calls
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        rule.none_calls = rule
            .none_calls
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        if rule.target != "dex_call" && !has_valid_regex {
            warnings.push(format!(
                "{source_label}: 规则 {} (target={}) 缺少 match_regex，已跳过",
                rule.id, rule.target
            ));
            continue;
        }
        if rule.target == "dex_call" && rule.all_calls.is_empty() && !has_valid_regex {
            warnings.push(format!(
                "{source_label}: 规则 {} (target=dex_call) 缺少 all_calls 与 match_regex，已跳过",
                rule.id
            ));
            continue;
        }
        valid.push(rule);
    }

    (valid, warnings)
}

fn sanitize_rule_filename(hint: &str, is_json: bool) -> String {
    let base = Path::new(hint)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .trim();
    let cleaned: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let cleaned = cleaned.trim_start_matches('.');
    if cleaned.is_empty() {
        return if is_json {
            "imported-rules.json".into()
        } else {
            "imported-rules.yaml".into()
        };
    }
    let lower = cleaned.to_ascii_lowercase();
    if lower.ends_with(".yaml") || lower.ends_with(".yml") || lower.ends_with(".json") {
        cleaned.to_string()
    } else if is_json {
        format!("{cleaned}.json")
    } else {
        format!("{cleaned}.yaml")
    }
}

/// Lists all custom rule packs and individual rules currently installed in the rules directory.
pub fn list_custom_rules(dir_override: Option<&Path>) -> Result<CustomRulesListReport, QueryError> {
    let dir = resolve_rules_dir(dir_override)?;
    let mut files = Vec::new();
    let mut entries = Vec::new();
    let mut warnings = Vec::new();
    let mut seen_ids = HashSet::new();

    if dir.is_dir() {
        let mut rule_files: Vec<PathBuf> = std::fs::read_dir(&dir)
            .map_err(|e| QueryError::Internal(format!("read rules dir failed: {e}")))?
            .flatten()
            .map(|e| e.path())
            .filter(|fp| {
                fp.is_file()
                    && fp
                        .extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|ext| {
                            matches!(ext.to_ascii_lowercase().as_str(), "json" | "yaml" | "yml")
                        })
            })
            .collect();
        rule_files.sort();

        for fp in rule_files {
            let name = fp
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("rules.yaml")
                .to_string();
            let path_str = fp.display().to_string();
            let size_bytes = std::fs::metadata(&fp).map(|m| m.len()).unwrap_or(0);
            let Ok(content) = std::fs::read_to_string(&fp) else {
                warnings.push(format!("无法读取规则文件: {path_str}"));
                continue;
            };
            match parse_rules_auto(&content, &name) {
                Ok(parsed) => {
                    let (valid, mut file_warns) = validate_and_normalize_rules(parsed, &name);
                    warnings.append(&mut file_warns);
                    let mut active_count = 0usize;
                    for rule in valid {
                        if !seen_ids.insert(rule.id.clone()) {
                            warnings.push(format!(
                                "{name}: 规则 id '{}' 与其他规则文件重复，已跳过",
                                rule.id
                            ));
                            continue;
                        }
                        active_count += 1;
                        entries.push(CustomRuleEntry {
                            source_file: name.clone(),
                            source_path: path_str.clone(),
                            rule,
                        });
                    }
                    files.push(RuleFileSummary {
                        name,
                        path: path_str,
                        rule_count: active_count,
                        size_bytes,
                    });
                }
                Err(e) => {
                    warnings.push(format!("解析规则文件失败 ({name}): {e}"));
                    files.push(RuleFileSummary {
                        name,
                        path: path_str,
                        rule_count: 0,
                        size_bytes,
                    });
                }
            }
        }
    }

    Ok(CustomRulesListReport {
        rules_dir: dir.display().to_string(),
        files,
        rules: entries,
        warnings,
    })
}

/// Validates and imports custom YAML or JSON rules text into the user's rules directory.
pub fn import_custom_rules_from_str(
    content: &str,
    filename_hint: &str,
    dir_override: Option<&Path>,
) -> Result<ImportRulesReport, QueryError> {
    let parsed = parse_rules_auto(content, filename_hint)
        .map_err(|e| QueryError::InvalidArgument(format!("规则解析失败: {e}")))?;
    let (valid, warnings) = validate_and_normalize_rules(parsed, filename_hint);
    if valid.is_empty() {
        let detail = if warnings.is_empty() {
            "未解析到任何有效规则（每条规则至少需包含 id、target 以及 match_regex 或 all_calls）"
                .to_string()
        } else {
            warnings.join("; ")
        };
        return Err(QueryError::InvalidArgument(detail));
    }

    let dir = resolve_rules_dir(dir_override)?;
    std::fs::create_dir_all(&dir)
        .map_err(|e| QueryError::Internal(format!("create rules dir failed: {e}")))?;

    let trimmed = content.trim();
    let is_json = filename_hint.to_ascii_lowercase().ends_with(".json")
        || trimmed.starts_with('{')
        || trimmed.starts_with('[');
    let filename = sanitize_rule_filename(filename_hint, is_json);
    let dest = dir.join(&filename);
    let replaced = dest.exists();
    std::fs::write(&dest, content)
        .map_err(|e| QueryError::Internal(format!("write imported rules failed: {e}")))?;

    Ok(ImportRulesReport {
        saved_path: dest.display().to_string(),
        filename,
        imported_count: valid.len(),
        replaced,
        warnings,
    })
}

/// Imports a `.yaml` / `.yml` / `.json` rule file from disk into the user's rules directory.
pub fn import_custom_rules_file(
    src_path: &Path,
    dir_override: Option<&Path>,
) -> Result<ImportRulesReport, QueryError> {
    let content = std::fs::read_to_string(src_path).map_err(|e| {
        QueryError::InvalidArgument(format!("无法读取规则文件 '{}': {e}", src_path.display()))
    })?;
    let hint = src_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("imported-rules.yaml");
    import_custom_rules_from_str(&content, hint, dir_override)
}

fn yaml_quote_scalar(s: &str) -> String {
    let escaped = s
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "");
    format!("\"{escaped}\"")
}

/// Renders a list of `CustomAuditRule` items into FE's clean multi-doc YAML format.
pub fn render_rules_yaml(rules: &[CustomAuditRule]) -> String {
    let mut out = String::from(
        "# FE Custom SAST Rules Export (.yaml)\n\
         # Import via: `fe rules import <file.yaml>` or FE GUI -> Audit -> Rules Manager\n",
    );
    for r in rules {
        out.push_str("\n---\n");
        out.push_str(&format!("id: {}\n", r.id));
        out.push_str(&format!("title: {}\n", yaml_quote_scalar(&r.title)));
        out.push_str(&format!("severity: {}\n", r.severity));
        out.push_str(&format!("cwe: {}\n", r.cwe));
        out.push_str(&format!("category: {}\n", yaml_quote_scalar(&r.category)));
        out.push_str(&format!("target: {}\n", r.target));
        if let Some(ref re) = r.match_regex
            && !re.trim().is_empty()
        {
            out.push_str(&format!("match_regex: {}\n", yaml_quote_scalar(re)));
        }
        if !r.all_calls.is_empty() {
            out.push_str("all_calls:\n");
            for c in &r.all_calls {
                out.push_str(&format!("  - {}\n", yaml_quote_scalar(c)));
            }
        }
        if !r.none_calls.is_empty() {
            out.push_str("none_calls:\n");
            for c in &r.none_calls {
                out.push_str(&format!("  - {}\n", yaml_quote_scalar(c)));
            }
        }
        if !r.description.trim().is_empty() {
            out.push_str(&format!(
                "description: {}\n",
                yaml_quote_scalar(&r.description)
            ));
        }
        if !r.remediation.trim().is_empty() {
            out.push_str(&format!(
                "remediation: {}\n",
                yaml_quote_scalar(&r.remediation)
            ));
        }
    }
    out
}

/// Exports all installed custom rules in `"yaml"` or `"json"` format.
/// When no custom rules exist yet and `include_template_if_empty` is true, exports the starter template.
pub fn export_custom_rules(
    format: &str,
    include_template_if_empty: bool,
    dir_override: Option<&Path>,
) -> Result<ExportRulesReport, QueryError> {
    let listed = list_custom_rules(dir_override)?;
    let fmt = if format.eq_ignore_ascii_case("json") {
        "json"
    } else {
        "yaml"
    };

    let rules: Vec<CustomAuditRule> = if listed.rules.is_empty() && include_template_if_empty {
        parse_rules_yaml(starter_rules_yaml_template()).unwrap_or_default()
    } else {
        listed.rules.into_iter().map(|e| e.rule).collect()
    };

    let content = if fmt == "json" {
        let wrapper = RuleFileWrapper {
            schema: Some("fe-rules-v1".into()),
            rules: rules.clone(),
        };
        serde_json::to_string_pretty(&wrapper)
            .map_err(|e| QueryError::Internal(format!("serialize rules json failed: {e}")))?
    } else if rules.is_empty() {
        "# FE Custom SAST Rules Export (0 rules)\n".to_string()
    } else {
        render_rules_yaml(&rules)
    };

    Ok(ExportRulesReport {
        format: fmt.into(),
        rule_count: rules.len(),
        path: None,
        content,
    })
}

/// Exports custom rules directly to a local file (auto-detects JSON vs YAML from extension when format is None).
pub fn export_custom_rules_to_file(
    out_path: &Path,
    format_override: Option<&str>,
    include_template_if_empty: bool,
    dir_override: Option<&Path>,
) -> Result<ExportRulesReport, QueryError> {
    let inferred = format_override.unwrap_or_else(|| {
        if out_path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
        {
            "json"
        } else {
            "yaml"
        }
    });
    let mut report = export_custom_rules(inferred, include_template_if_empty, dir_override)?;
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .map_err(|e| QueryError::Internal(format!("create export parent dir failed: {e}")))?;
    }
    std::fs::write(out_path, &report.content).map_err(|e| {
        QueryError::Internal(format!(
            "write exported rules to '{}' failed: {e}",
            out_path.display()
        ))
    })?;
    report.path = Some(out_path.display().to_string());
    Ok(report)
}

/// Deletes a single custom rule file by basename inside the rules directory (prevents path traversal).
pub fn delete_custom_rule_file(
    filename: &str,
    dir_override: Option<&Path>,
) -> Result<bool, QueryError> {
    let trimmed = filename.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
    {
        return Err(QueryError::InvalidArgument(format!(
            "非法规则文件名: '{filename}'"
        )));
    }
    let dir = resolve_rules_dir(dir_override)?;
    let target = dir.join(trimmed);
    if !target.is_file() {
        return Ok(false);
    }
    std::fs::remove_file(&target)
        .map_err(|e| QueryError::Internal(format!("delete rule file failed: {e}")))?;
    Ok(true)
}

/// Loads and compiles all custom rules from explicit paths and (optionally) the default rules dir.
pub fn load_custom_rules(options: &AuditOptions) -> (Vec<CompiledCustomRule>, Vec<String>) {
    let mut paths: Vec<PathBuf> = Vec::new();
    if !options.disable_default_rules
        && let Some(dir) = default_custom_rules_dir()
        && dir.exists()
    {
        paths.push(dir);
    }
    paths.extend(options.custom_rules_paths.iter().cloned());

    let mut rule_files: Vec<PathBuf> = Vec::new();
    for p in paths {
        if p.is_file() {
            rule_files.push(p);
        } else if p.is_dir()
            && let Ok(entries) = std::fs::read_dir(&p)
        {
            for entry in entries.flatten() {
                let fp = entry.path();
                if fp.is_file()
                    && let Some(ext) = fp.extension().and_then(|e| e.to_str())
                    && matches!(ext.to_ascii_lowercase().as_str(), "json" | "yaml" | "yml")
                {
                    rule_files.push(fp);
                }
            }
        }
    }
    rule_files.sort();
    rule_files.dedup();

    let mut compiled: Vec<CompiledCustomRule> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut seen_ids: HashSet<String> = HashSet::new();

    for file in rule_files {
        let Ok(content) = std::fs::read_to_string(&file) else {
            warnings.push(format!("无法读取自定义规则文件: {}", file.display()));
            continue;
        };
        let ext = file
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let parsed = if ext == "json" {
            parse_rules_json(&content)
        } else {
            parse_rules_yaml(&content)
        };
        match parsed {
            Ok(rules) => {
                for mut rule in rules {
                    rule.id = rule.id.trim().to_string();
                    if rule.id.is_empty() || !seen_ids.insert(rule.id.clone()) {
                        continue;
                    }
                    rule.severity = normalize_severity(&rule.severity);
                    rule.target = rule.target.trim().to_ascii_lowercase();
                    if rule.title.trim().is_empty() {
                        rule.title = rule.id.clone();
                    }
                    if rule.description.trim().is_empty() {
                        rule.description = format!("命中自定义规则 {}", rule.id);
                    }
                    if rule.remediation.trim().is_empty() {
                        rule.remediation = "请结合源码与业务上下文核验并修复。".into();
                    }
                    let compiled_re = match rule.match_regex.as_deref().map(str::trim) {
                        Some(pat) if !pat.is_empty() => {
                            match RegexBuilder::new(pat).size_limit(1 << 20).build() {
                                Ok(r) => Some(r),
                                Err(e) => {
                                    warnings.push(format!(
                                        "规则 {} 正则语法错误 ({}): {e}",
                                        rule.id,
                                        file.display()
                                    ));
                                    continue;
                                }
                            }
                        }
                        _ => None,
                    };
                    if rule.target != "dex_call" && compiled_re.is_none() {
                        warnings.push(format!(
                            "规则 {} (target={}) 缺少 match_regex，已跳过",
                            rule.id, rule.target
                        ));
                        continue;
                    }
                    if rule.target == "dex_call"
                        && rule.all_calls.is_empty()
                        && compiled_re.is_none()
                    {
                        continue;
                    }
                    let all_calls_lc = rule
                        .all_calls
                        .iter()
                        .map(|s| s.trim().to_ascii_lowercase())
                        .filter(|s| !s.is_empty())
                        .collect();
                    let none_calls_lc = rule
                        .none_calls
                        .iter()
                        .map(|s| s.trim().to_ascii_lowercase())
                        .filter(|s| !s.is_empty())
                        .collect();
                    compiled.push(CompiledCustomRule {
                        rule,
                        regex: compiled_re,
                        all_calls_lc,
                        none_calls_lc,
                    });
                }
            }
            Err(e) => {
                warnings.push(format!("解析规则文件失败 ({}): {e}", file.display()));
            }
        }
    }

    (compiled, warnings)
}

fn normalize_severity(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "critical" | "high" => "high".into(),
        "low" | "info" => "low".into(),
        _ => "medium".into(),
    }
}

pub fn parse_rules_json(text: &str) -> Result<Vec<CustomAuditRule>, String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if trimmed.starts_with('[') {
        serde_json::from_str::<Vec<CustomAuditRule>>(trimmed).map_err(|e| e.to_string())
    } else if let Ok(wrapped) = serde_json::from_str::<RuleFileWrapper>(trimmed) {
        Ok(wrapped.rules)
    } else {
        serde_json::from_str::<CustomAuditRule>(trimmed)
            .map(|r| vec![r])
            .map_err(|e| e.to_string())
    }
}

/// Pure-Rust subset-YAML parser supporting `---` multi-document rules, top-level `rules:`
/// sequences, single-rule mappings, quoted/unquoted scalars, `#` comments, and `- item` lists.
pub fn parse_rules_yaml(text: &str) -> Result<Vec<CustomAuditRule>, String> {
    let mut rules: Vec<CustomAuditRule> = Vec::new();
    let mut current: Option<CustomAuditRule> = None;
    let mut active_list_field: Option<&'static str> = None;

    let flush_current = |cur: &mut Option<CustomAuditRule>, out: &mut Vec<CustomAuditRule>| {
        if let Some(r) = cur.take()
            && !r.id.trim().is_empty()
        {
            out.push(r);
        }
    };

    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed == "---" || trimmed == "..." {
            flush_current(&mut current, &mut rules);
            active_list_field = None;
            continue;
        }
        if trimmed == "rules:" {
            active_list_field = None;
            continue;
        }

        // Sequence item: `- ...`
        if let Some(after_dash) = trimmed.strip_prefix('-')
            && (after_dash.is_empty() || after_dash.starts_with(' ') || after_dash.starts_with('\t'))
        {
            let rest = after_dash.trim();
            // New rule item inside `rules:` sequence (e.g., `- id: foo`)
            if let Some((k, v)) = split_yaml_kv(rest)
                && matches!(
                    k,
                    "id" | "title"
                        | "severity"
                        | "cwe"
                        | "category"
                        | "target"
                        | "match_regex"
                        | "description"
                        | "remediation"
                )
            {
                if k == "id" {
                    flush_current(&mut current, &mut rules);
                }
                let r = current.get_or_insert_with(blank_rule);
                active_list_field = None;
                apply_yaml_scalar(r, k, unquote_yaml_scalar(v));
                continue;
            }
            // String list item for `all_calls` / `none_calls`
            if let Some(field) = active_list_field {
                let val = unquote_yaml_scalar(rest);
                if !val.is_empty() {
                    let r = current.get_or_insert_with(blank_rule);
                    match field {
                        "all_calls" => r.all_calls.push(val),
                        "none_calls" => r.none_calls.push(val),
                        _ => {}
                    }
                }
            }
            continue;
        }

        // Standard `key: value` mapping line
        if let Some((k, v)) = split_yaml_kv(trimmed) {
            let r = current.get_or_insert_with(blank_rule);
            match k {
                "all_calls" | "none_calls" => {
                    let val_trim = v.trim();
                    if val_trim.starts_with('[') && val_trim.ends_with(']') {
                        active_list_field = None;
                        let inner = &val_trim[1..val_trim.len() - 1];
                        for piece in inner.split(',') {
                            let s = unquote_yaml_scalar(piece.trim());
                            if !s.is_empty() {
                                if k == "all_calls" {
                                    r.all_calls.push(s);
                                } else {
                                    r.none_calls.push(s);
                                }
                            }
                        }
                    } else {
                        active_list_field = Some(if k == "all_calls" {
                            "all_calls"
                        } else {
                            "none_calls"
                        });
                    }
                }
                _ => {
                    active_list_field = None;
                    apply_yaml_scalar(r, k, unquote_yaml_scalar(v));
                }
            }
        }
    }

    flush_current(&mut current, &mut rules);
    Ok(rules)
}

fn blank_rule() -> CustomAuditRule {
    CustomAuditRule {
        id: String::new(),
        title: String::new(),
        severity: default_severity(),
        cwe: default_cwe(),
        category: default_category(),
        target: String::new(),
        match_regex: None,
        all_calls: Vec::new(),
        none_calls: Vec::new(),
        description: String::new(),
        remediation: String::new(),
    }
}

fn split_yaml_kv(line: &str) -> Option<(&str, &str)> {
    let colon = line.find(':')?;
    let key = line[..colon].trim();
    if key.is_empty() || !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return None;
    }
    let val = line[colon + 1..].trim();
    Some((key, val))
}

fn unquote_yaml_scalar(raw: &str) -> String {
    let s = raw.trim();
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        let inner = &s[1..s.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                }
            } else {
                out.push(c);
            }
        }
        return out;
    }
    if s.len() >= 2 && s.starts_with('\'') && s.ends_with('\'') {
        return s[1..s.len() - 1].replace("''", "'");
    }
    // Strip trailing inline comment (` # ...`) on unquoted values
    if let Some(pos) = s.find(" #") {
        s[..pos].trim().to_string()
    } else {
        s.to_string()
    }
}

fn apply_yaml_scalar(rule: &mut CustomAuditRule, key: &str, val: String) {
    match key {
        "id" => rule.id = val,
        "title" => rule.title = val,
        "severity" => rule.severity = val,
        "cwe" => rule.cwe = val,
        "category" => rule.category = val,
        "target" => rule.target = val,
        "match_regex" | "regex" | "pattern" => {
            if !val.is_empty() {
                rule.match_regex = Some(val);
            }
        }
        "description" => rule.description = val,
        "remediation" => rule.remediation = val,
        _ => {}
    }
}

/// Evaluates compiled custom rules across Manifest XML, text assets, native `.so` strings,
/// and all DEX files in parallel, returning standard `CodeAuditFinding` items.
pub fn evaluate_custom_rules(
    session: &ApkSession,
    rules: &[CompiledCustomRule],
    manifest_xml: Option<&str>,
) -> Vec<CodeAuditFinding> {
    if rules.is_empty() {
        return Vec::new();
    }

    let manifest_rules: Vec<&CompiledCustomRule> = rules
        .iter()
        .filter(|r| r.rule.target == "manifest_xml")
        .collect();
    let asset_rules: Vec<&CompiledCustomRule> = rules
        .iter()
        .filter(|r| r.rule.target == "asset_text")
        .collect();
    let native_rules: Vec<&CompiledCustomRule> = rules
        .iter()
        .filter(|r| r.rule.target == "native_string")
        .collect();
    let dex_string_rules: Vec<&CompiledCustomRule> = rules
        .iter()
        .filter(|r| r.rule.target == "dex_string")
        .collect();
    let dex_call_rules: Vec<&CompiledCustomRule> = rules
        .iter()
        .filter(|r| r.rule.target == "dex_call")
        .collect();

    let mut findings: Vec<CodeAuditFinding> = Vec::new();

    // 1. Manifest XML rules
    if let Some(xml) = manifest_xml
        && !manifest_rules.is_empty()
    {
        for cr in &manifest_rules {
            if let Some(ref re) = cr.regex
                && let Some(m) = re.find(xml)
            {
                let snippet: String = m.as_str().chars().take(120).collect();
                findings.push(CodeAuditFinding {
                    id: cr.rule.id.clone(),
                    cwe: cr.rule.cwe.clone(),
                    title: cr.rule.title.clone(),
                    severity: cr.rule.severity.clone(),
                    category: cr.rule.category.clone(),
                    description: format!("{}（匹配片段: `{snippet}`）", cr.rule.description),
                    remediation: cr.rule.remediation.clone(),
                    class_name: "AndroidManifest.xml".into(),
                    method_id: "file:AndroidManifest.xml".into(),
                    dex: "AndroidManifest.xml".into(),
                    pc: 0,
                    reachability: "config".into(),
                    entry_path: Some("AndroidManifest.xml".into()),
                });
            }
        }
    }

    // 2. Text asset rules (`assets/`, `res/xml/`, `res/raw/`)
    if !asset_rules.is_empty() {
        let candidates: Vec<&apk_container::ZipEntry> = session
            .archive
            .entries()
            .iter()
            .filter(|e| {
                !e.is_dir()
                    && e.uncompressed_size > 0
                    && e.uncompressed_size <= 512 * 1024
                    && (e.name.starts_with("assets/")
                        || e.name.starts_with("res/xml/")
                        || e.name.starts_with("res/raw/"))
            })
            .collect();
        let asset_hits: Vec<CodeAuditFinding> = candidates
            .par_iter()
            .flat_map(|entry| {
                let member = &entry.name;
                let Ok((bytes, _)) = session.archive.read_entry(entry, session.read_limits) else {
                    return Vec::new();
                };
                let text = if bytes.starts_with(&[0x03, 0x00, 0x08, 0x00]) {
                    axml_arsc::decode_axml(&bytes)
                        .map(|d| axml_arsc::render_xml(&d))
                        .unwrap_or_default()
                } else {
                    match std::str::from_utf8(&bytes) {
                        Ok(s) => s.to_string(),
                        Err(_) => return Vec::new(),
                    }
                };
                let mut local = Vec::new();
                for cr in &asset_rules {
                    if let Some(ref re) = cr.regex
                        && let Some(m) = re.find(&text)
                    {
                        let snippet: String = m.as_str().chars().take(120).collect();
                        local.push(CodeAuditFinding {
                            id: cr.rule.id.clone(),
                            cwe: cr.rule.cwe.clone(),
                            title: cr.rule.title.clone(),
                            severity: cr.rule.severity.clone(),
                            category: cr.rule.category.clone(),
                            description: format!(
                                "{}（文件 {} 匹配: `{snippet}`）",
                                cr.rule.description, member
                            ),
                            remediation: cr.rule.remediation.clone(),
                            class_name: member.clone(),
                            method_id: format!("file:{member}"),
                            dex: member.clone(),
                            pc: 0,
                            reachability: "config".into(),
                            entry_path: Some(member.clone()),
                        });
                    }
                }
                local
            })
            .collect();
        findings.extend(asset_hits);
    }

    // 3. Native `.so` ASCII string rules
    if !native_rules.is_empty() {
        let so_entries = session.archive.native_lib_entries();
        let native_hits: Vec<CodeAuditFinding> = so_entries
            .par_iter()
            .flat_map(|entry| {
                let member = &entry.name;
                let Ok((bytes, _)) = session.archive.read_entry(entry, session.read_limits) else {
                    return Vec::new();
                };
                let cap = bytes.len().min(2 * 1024 * 1024);
                let strings = extract_ascii_runs(&bytes[..cap], 6);
                let mut local = Vec::new();
                for cr in &native_rules {
                    let Some(ref re) = cr.regex else {
                        continue;
                    };
                    for (off, s) in &strings {
                        if let Some(m) = re.find(s) {
                            let snippet: String = m.as_str().chars().take(120).collect();
                            local.push(CodeAuditFinding {
                                id: cr.rule.id.clone(),
                                cwe: cr.rule.cwe.clone(),
                                title: cr.rule.title.clone(),
                                severity: cr.rule.severity.clone(),
                                category: cr.rule.category.clone(),
                                description: format!(
                                    "{}（原生库 {}@0x{:x} 匹配: `{snippet}`）",
                                    cr.rule.description, member, off
                                ),
                                remediation: cr.rule.remediation.clone(),
                                class_name: member.clone(),
                                method_id: format!("file:{member}@0x{off:x}"),
                                dex: member.clone(),
                                pc: *off as u32,
                                reachability: "unknown".into(),
                                entry_path: None,
                            });
                            break;
                        }
                    }
                }
                local
            })
            .collect();
        findings.extend(native_hits);
    }

    // 4. DEX string & DEX method-call rules (parallel per DEX)
    if !dex_string_rules.is_empty() || !dex_call_rules.is_empty() {
        let dex_entries = session.archive.all_dex_entries();
        let dex_hits: Vec<CodeAuditFinding> = dex_entries
            .par_iter()
            .flat_map(|entry| {
                eval_dex_custom_rules(session, &entry.name, &dex_string_rules, &dex_call_rules)
            })
            .collect();
        findings.extend(dex_hits);
    }

    findings
}

fn eval_dex_custom_rules(
    session: &ApkSession,
    member: &str,
    dex_string_rules: &[&CompiledCustomRule],
    dex_call_rules: &[&CompiledCustomRule],
) -> Vec<CodeAuditFinding> {
    let Ok((bytes, _)) = session.get_dex_bytes(member) else {
        return Vec::new();
    };
    let Ok(dex) = DexFile::parse(&bytes) else {
        return Vec::new();
    };

    let mut out: Vec<CodeAuditFinding> = Vec::new();

    // 4a. `dex_string`: scan DEX string_ids once
    if !dex_string_rules.is_empty() {
        let mut per_rule_hits: Vec<usize> = vec![0; dex_string_rules.len()];
        for sidx in 0..dex.header().string_ids_size {
            let Ok(s) = dex.get_string(sidx) else {
                continue;
            };
            if s.len() < 4 || s.len() > 4096 {
                continue;
            }
            for (r_idx, cr) in dex_string_rules.iter().enumerate() {
                if per_rule_hits[r_idx] >= 25 {
                    continue;
                }
                if let Some(ref re) = cr.regex
                    && let Some(m) = re.find(&s)
                {
                    per_rule_hits[r_idx] += 1;
                    let snippet: String = m.as_str().chars().take(120).collect();
                    out.push(CodeAuditFinding {
                        id: cr.rule.id.clone(),
                        cwe: cr.rule.cwe.clone(),
                        title: cr.rule.title.clone(),
                        severity: cr.rule.severity.clone(),
                        category: cr.rule.category.clone(),
                        description: format!("{}（字符串命中: `{snippet}`）", cr.rule.description),
                        remediation: cr.rule.remediation.clone(),
                        class_name: format!("{member}#str:{sidx}"),
                        method_id: format!("file:{member}#str:{sidx}"),
                        dex: member.to_string(),
                        pc: sidx,
                        reachability: "unknown".into(),
                        entry_path: None,
                    });
                }
            }
        }
    }

    // 4b. `dex_call`: pre-tag method_ids per rule (O(method_ids_size)), then scan method bodies!
    if !dex_call_rules.is_empty() {
        let num_rules = dex_call_rules.len();
        let num_mids = dex.header().method_ids_size as usize;
        // For each method_id, list of `(rule_idx, all_call_slot)` and `(rule_idx, true=none_call)`
        let mut mid_all_tags: Vec<Vec<(usize, usize)>> = vec![Vec::new(); num_mids];
        let mut mid_none_tags: Vec<Vec<usize>> = vec![Vec::new(); num_mids];
        let mut any_relevant_mid = vec![false; num_mids];

        for mid in 0..num_mids {
            let Ok((cls_desc, mname)) = dex.get_method_class_and_name(mid as u32) else {
                continue;
            };
            let sig_lc = format!("{cls_desc}->{mname}").to_ascii_lowercase();
            let java_lc = format!("{}#{mname}", format_type_descriptor(&cls_desc))
                .to_ascii_lowercase();
            for (r_idx, cr) in dex_call_rules.iter().enumerate() {
                for (slot, needle) in cr.all_calls_lc.iter().enumerate() {
                    if sig_lc.contains(needle) || java_lc.contains(needle) {
                        mid_all_tags[mid].push((r_idx, slot));
                        any_relevant_mid[mid] = true;
                    }
                }
                if cr
                    .none_calls_lc
                    .iter()
                    .any(|n| sig_lc.contains(n) || java_lc.contains(n))
                {
                    mid_none_tags[mid].push(r_idx);
                    any_relevant_mid[mid] = true;
                }
            }
        }

        // Also pre-tag `string_ids` for any `dex_call` rule that specifies `match_regex`
        let has_str_pred = dex_call_rules.iter().any(|r| r.regex.is_some());
        let mut str_tags: Vec<Vec<usize>> = if has_str_pred {
            vec![Vec::new(); dex.header().string_ids_size as usize]
        } else {
            Vec::new()
        };
        if has_str_pred {
            for sidx in 0..dex.header().string_ids_size {
                if let Ok(s) = dex.get_string(sidx) {
                    for (r_idx, cr) in dex_call_rules.iter().enumerate() {
                        if let Some(ref re) = cr.regex
                            && re.is_match(&s)
                        {
                            str_tags[sidx as usize].push(r_idx);
                        }
                    }
                }
            }
        }

        let mut per_rule_hits: Vec<usize> = vec![0; num_rules];
        let mut cls_name_cache: std::collections::HashMap<u32, String> =
            std::collections::HashMap::new();
        for (class_type_idx, midx, code_off) in dex.iter_method_code_offs() {
            let Ok(code) = dex.decode_code_item_light(code_off) else {
                continue;
            };
            let mut all_masks: Vec<u64> = vec![0; num_rules];
            let mut none_hit: Vec<bool> = vec![false; num_rules];
            let mut str_hit: Vec<bool> = vec![false; num_rules];
            let mut first_pc: Vec<Option<u32>> = vec![None; num_rules];

            for insn in &code.insns {
                match insn.opcode {
                    0x6e..=0x72 | 0x74..=0x78 => {
                        if let Some(callee) = insn.ref_index
                            && (callee as usize) < num_mids
                            && any_relevant_mid[callee as usize]
                        {
                            for &(r_idx, slot) in &mid_all_tags[callee as usize] {
                                if slot < 64 {
                                    all_masks[r_idx] |= 1u64 << slot;
                                    first_pc[r_idx].get_or_insert(insn.pc);
                                }
                            }
                            for &r_idx in &mid_none_tags[callee as usize] {
                                none_hit[r_idx] = true;
                            }
                        }
                    }
                    0x1a | 0x1b if has_str_pred => {
                        if let Some(sidx) = insn.ref_index
                            && (sidx as usize) < str_tags.len()
                        {
                            for &r_idx in &str_tags[sidx as usize] {
                                str_hit[r_idx] = true;
                                first_pc[r_idx].get_or_insert(insn.pc);
                            }
                        }
                    }
                    _ => {}
                }
            }

            for (r_idx, cr) in dex_call_rules.iter().enumerate() {
                if per_rule_hits[r_idx] >= 50 || none_hit[r_idx] {
                    continue;
                }
                let req_count = cr.all_calls_lc.len().min(64);
                let req_mask = if req_count == 64 {
                    u64::MAX
                } else {
                    (1u64 << req_count) - 1
                };
                let calls_ok = (all_masks[r_idx] & req_mask) == req_mask;
                let str_ok = cr.regex.is_none() || str_hit[r_idx];
                if calls_ok && str_ok {
                    per_rule_hits[r_idx] += 1;
                    let cls_name = cls_name_cache
                        .entry(class_type_idx)
                        .or_insert_with(|| {
                            dex.get_type_descriptor(class_type_idx)
                                .map(|d| format_type_descriptor(&d))
                                .unwrap_or_else(|_| "unknown".into())
                        })
                        .clone();
                    let method_id = match dex.get_method_ref(midx) {
                        Ok((_, params, ret, mname)) => {
                            format!("method:{cls_name}#{mname}({}):{ret}", params.join(","))
                        }
                        Err(_) => format!("method:{cls_name}#m{midx}"),
                    };
                    out.push(CodeAuditFinding {
                        id: cr.rule.id.clone(),
                        cwe: cr.rule.cwe.clone(),
                        title: cr.rule.title.clone(),
                        severity: cr.rule.severity.clone(),
                        category: cr.rule.category.clone(),
                        description: cr.rule.description.clone(),
                        remediation: cr.rule.remediation.clone(),
                        class_name: cls_name,
                        method_id,
                        dex: member.to_string(),
                        pc: first_pc[r_idx].unwrap_or(0),
                        reachability: "unknown".into(),
                        entry_path: None,
                    });
                }
            }
        }
    }

    out
}

fn extract_ascii_runs(bytes: &[u8], min_len: usize) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut start: Option<usize> = None;
    for (i, &b) in bytes.iter().enumerate() {
        if (0x20..=0x7e).contains(&b) {
            if start.is_none() {
                start = Some(i);
            }
        } else if let Some(s) = start.take()
            && i - s >= min_len
            && let Ok(txt) = std::str::from_utf8(&bytes[s..i])
        {
            out.push((s, txt.to_string()));
        }
    }
    if let Some(s) = start
        && bytes.len() - s >= min_len
        && let Ok(txt) = std::str::from_utf8(&bytes[s..])
    {
        out.push((s, txt.to_string()));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_multi_doc_yaml_and_json_custom_rules() {
        let yaml = r#"
# Comment line
---
id: rule-yaml-1
title: Detect staging URL
severity: high
cwe: CWE-489
target: dex_string
match_regex: "https://staging\\.acme\\.internal"
description: Hardcoded staging URL
remediation: Remove staging endpoint
---
id: rule-yaml-2
title: Unsafe exec without validator
severity: high
target: dex_call
all_calls:
  - Runtime;->exec
  - Intent;->getStringExtra
none_calls:
  - SecurityValidator;->allow
description: Direct shell invocation
"#;
        let parsed = parse_rules_yaml(yaml).expect("parse yaml");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].id, "rule-yaml-1");
        assert_eq!(
            parsed[0].match_regex.as_deref(),
            Some("https://staging\\.acme\\.internal")
        );
        assert_eq!(parsed[1].all_calls.len(), 2);
        assert_eq!(parsed[1].none_calls, vec!["SecurityValidator;->allow"]);

        let json = r#"{"rules":[{"id":"rule-json-1","title":"Manifest check","target":"manifest_xml","match_regex":"android:debuggable=\"true\""}]}"#;
        let jparsed = parse_rules_json(json).expect("parse json");
        assert_eq!(jparsed.len(), 1);
        assert_eq!(jparsed[0].id, "rule-json-1");
    }

    #[test]
    fn custom_rules_import_list_export_roundtrip_and_delete() {
        let dir = std::env::temp_dir().join(format!("fe-rules-io-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        // 1. Empty dir exports starter template when requested
        let empty_export = export_custom_rules("yaml", true, Some(&dir)).expect("export template");
        assert_eq!(empty_export.rule_count, 2);
        assert!(empty_export.content.contains("custom-unsafe-runtime-exec"));

        // 2. Import JSON rule pack & list
        let json_pack = r#"{
            "rules": [
                {
                    "id": "team-custom-endpoint",
                    "title": "Internal test host",
                    "severity": "high",
                    "cwe": "CWE-489",
                    "target": "dex_string",
                    "match_regex": "https://internal\\.example\\.local"
                }
            ]
        }"#;
        let imp = import_custom_rules_from_str(json_pack, "team-rules.json", Some(&dir))
            .expect("import json");
        assert_eq!(imp.imported_count, 1);
        assert_eq!(imp.filename, "team-rules.json");

        let listed = list_custom_rules(Some(&dir)).expect("list rules");
        assert_eq!(listed.files.len(), 1);
        assert_eq!(listed.rules.len(), 1);
        assert_eq!(listed.rules[0].rule.id, "team-custom-endpoint");

        // 3. Export back to YAML & re-parse cleanly
        let yaml_exp = export_custom_rules("yaml", false, Some(&dir)).expect("export yaml");
        assert_eq!(yaml_exp.rule_count, 1);
        let reparsed = parse_rules_yaml(&yaml_exp.content).expect("reparse exported yaml");
        assert_eq!(reparsed.len(), 1);
        assert_eq!(reparsed[0].id, "team-custom-endpoint");
        assert_eq!(
            reparsed[0].match_regex.as_deref(),
            Some("https://internal\\.example\\.local")
        );

        // 4. Reject path traversal on delete, then delete cleanly
        assert!(delete_custom_rule_file("../escape.yaml", Some(&dir)).is_err());
        assert!(delete_custom_rule_file("team-rules.json", Some(&dir)).expect("delete"));
        assert!(list_custom_rules(Some(&dir)).expect("list empty").rules.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
