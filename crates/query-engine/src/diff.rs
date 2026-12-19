//! Dual-APK Static Patch Diff Engine (`fe diff`).
//!
//! Compares two APK versions (Old/Base vs New/Target) purely in memory:
//! 1. Manifest Diff (permissions, exported component changes, deep links)
//! 2. Class & Method Bytecode Fingerprint Diff (added/removed/modified classes & methods)
//! 3. On-demand Java Source Patch Diff (unified line-level diff of any decompiled class)
//! 4. Security Audit Diff (fixed vs newly introduced SAST findings & domain deltas)

use crate::{
    ApkSession, CodeAuditFinding, DecompileOptions, QueryError, QueryStats, ResponseEnvelope,
    SCHEMA_VERSION,
};
use dex_core::DexFile;
use rayon::prelude::*;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::Instant;

#[derive(Debug, Clone, Serialize)]
pub struct ComponentExportDiff {
    pub kind: String,
    pub name: String,
    pub base_exported: bool,
    pub target_exported: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ManifestDiff {
    pub added_permissions: Vec<String>,
    pub removed_permissions: Vec<String>,
    pub added_components: Vec<String>,
    pub removed_components: Vec<String>,
    pub export_changed_components: Vec<ComponentExportDiff>,
    pub added_deeplinks: Vec<String>,
    pub removed_deeplinks: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ModifiedClassDiff {
    pub class_name: String,
    pub added_methods: Vec<String>,
    pub removed_methods: Vec<String>,
    pub modified_methods: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CodeDiffSummary {
    pub added_class_count: usize,
    pub removed_class_count: usize,
    pub modified_class_count: usize,
    pub added_classes: Vec<String>,
    pub removed_classes: Vec<String>,
    pub modified_classes: Vec<ModifiedClassDiff>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditDiffSummary {
    pub fixed_count: usize,
    pub new_count: usize,
    pub fixed_findings: Vec<CodeAuditFinding>,
    pub new_findings: Vec<CodeAuditFinding>,
    pub added_domains: Vec<String>,
    pub removed_domains: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApkDiffReport {
    pub base_package: String,
    pub target_package: String,
    pub base_version: String,
    pub target_version: String,
    pub base_size: u64,
    pub target_size: u64,
    pub base_class_count: usize,
    pub target_class_count: usize,
    pub manifest: ManifestDiff,
    pub code: CodeDiffSummary,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit: Option<AuditDiffSummary>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SourceDiffLine {
    /// `"same"` | `"add"` | `"del"`
    pub kind: String,
    pub old_line: Option<usize>,
    pub new_line: Option<usize>,
    pub text: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClassSourceDiff {
    pub class_name: String,
    pub added_lines: usize,
    pub removed_lines: usize,
    pub lines: Vec<SourceDiffLine>,
}

impl ApkSession {
    /// Runs a full static patch comparison between `self` (old/base APK) and `other` (new/target APK).
    pub fn diff_with(
        &self,
        other: &ApkSession,
        include_audit: bool,
    ) -> ResponseEnvelope<ApkDiffReport> {
        let started = Instant::now();
        let mut anomalies = Vec::new();
        let mut gaps = Vec::new();

        let base_m = self
            .load_manifest_internal(&mut anomalies, &mut gaps)
            .map(|(m, _)| m);
        let target_m = other
            .load_manifest_internal(&mut anomalies, &mut gaps)
            .map(|(m, _)| m);

        let base_package = base_m
            .as_ref()
            .map(|m| m.package.clone())
            .unwrap_or_default();
        let target_package = target_m
            .as_ref()
            .map(|m| m.package.clone())
            .unwrap_or_default();
        let base_version = base_m
            .as_ref()
            .map(|m| {
                format!(
                    "{} ({})",
                    m.version_name.as_deref().unwrap_or("-"),
                    m.version_code
                        .map(|c| c.to_string())
                        .unwrap_or_else(|| "-".into())
                )
            })
            .unwrap_or_else(|| "-".into());
        let target_version = target_m
            .as_ref()
            .map(|m| {
                format!(
                    "{} ({})",
                    m.version_name.as_deref().unwrap_or("-"),
                    m.version_code
                        .map(|c| c.to_string())
                        .unwrap_or_else(|| "-".into())
                )
            })
            .unwrap_or_else(|| "-".into());

        // 1. Manifest Diff
        let manifest_diff = compute_manifest_diff(base_m.as_ref(), target_m.as_ref());

        // 2. Parallel Class & Method Bytecode Fingerprint Diff
        let (base_fps, target_fps) = rayon::join(
            || collect_apk_fingerprints(self),
            || collect_apk_fingerprints(other),
        );
        let base_class_count = base_fps.len();
        let target_class_count = target_fps.len();
        let code_diff = compute_code_diff(&base_fps, &target_fps);

        // 3. Optional Security Audit Diff (run in parallel on both APKs!)
        let audit_diff = if include_audit {
            let (base_audit, target_audit) =
                rayon::join(|| self.run_security_audit(), || other.run_security_audit());
            Some(compute_audit_diff(&base_audit.data, &target_audit.data))
        } else {
            None
        };

        ResponseEnvelope {
            schema_version: SCHEMA_VERSION,
            command: "diff".into(),
            apk_sha256: other.archive.sha256().to_string(),
            partial: false,
            next_cursor: None,
            full_result_path: None,
            data: ApkDiffReport {
                base_package,
                target_package,
                base_version,
                target_version,
                base_size: self.archive.file_size(),
                target_size: other.archive.file_size(),
                base_class_count,
                target_class_count,
                manifest: manifest_diff,
                code: code_diff,
                audit: audit_diff,
            },
            anomalies,
            coverage_gaps: gaps,
            stats: QueryStats {
                elapsed_ms: started.elapsed().as_millis() as u64,
                cache_hit: false,
            },
        }
    }

    /// Decompiles `class_name` in both APKs and returns a clean line-by-line Java patch diff.
    pub fn diff_class_source(
        &self,
        other: &ApkSession,
        class_name: &str,
    ) -> Result<ResponseEnvelope<ClassSourceDiff>, QueryError> {
        let started = Instant::now();
        let old_src = self
            .decompile(class_name, DecompileOptions::default())
            .map(|r| r.data.result.source_code)
            .unwrap_or_default();
        let new_src = other
            .decompile(class_name, DecompileOptions::default())
            .map(|r| r.data.result.source_code)
            .unwrap_or_default();

        if old_src.is_empty() && new_src.is_empty() {
            return Err(QueryError::NotFound(format!(
                "class '{class_name}' not found in either APK"
            )));
        }

        let lines = compute_line_diff(&old_src, &new_src);
        let added_lines = lines.iter().filter(|l| l.kind == "add").count();
        let removed_lines = lines.iter().filter(|l| l.kind == "del").count();

        Ok(ResponseEnvelope {
            schema_version: SCHEMA_VERSION,
            command: "diff_class".into(),
            apk_sha256: other.archive.sha256().to_string(),
            partial: false,
            next_cursor: None,
            full_result_path: None,
            data: ClassSourceDiff {
                class_name: class_name.to_string(),
                added_lines,
                removed_lines,
                lines,
            },
            anomalies: Vec::new(),
            coverage_gaps: Vec::new(),
            stats: QueryStats {
                elapsed_ms: started.elapsed().as_millis() as u64,
                cache_hit: false,
            },
        })
    }
}

type DexFingerprintChunk = Vec<(String, Vec<(String, u64)>)>;

fn collect_apk_fingerprints(session: &ApkSession) -> HashMap<String, HashMap<String, u64>> {
    let dex_entries = session.archive.all_dex_entries();
    let chunks: Vec<DexFingerprintChunk> = dex_entries
        .par_iter()
        .map(|entry| {
            let Ok((bytes, _)) = session.get_dex_bytes(&entry.name) else {
                return Vec::new();
            };
            let Ok(dex) = DexFile::parse(&bytes) else {
                return Vec::new();
            };
            dex.class_method_fingerprints()
        })
        .collect();

    let mut map: HashMap<String, HashMap<String, u64>> = HashMap::new();
    for chunk in chunks {
        for (cls, methods) in chunk {
            let m_map: HashMap<String, u64> = methods.into_iter().collect();
            map.insert(cls, m_map);
        }
    }
    map
}

fn compute_manifest_diff(
    base: Option<&axml_arsc::ManifestInfo>,
    target: Option<&axml_arsc::ManifestInfo>,
) -> ManifestDiff {
    let base_perms: BTreeSet<String> = base
        .map(|m| m.permissions.iter().cloned().collect())
        .unwrap_or_default();
    let target_perms: BTreeSet<String> = target
        .map(|m| m.permissions.iter().cloned().collect())
        .unwrap_or_default();

    let added_permissions: Vec<String> = target_perms.difference(&base_perms).cloned().collect();
    let removed_permissions: Vec<String> = base_perms.difference(&target_perms).cloned().collect();

    let base_comps: BTreeMap<String, (&str, bool)> = base
        .map(|m| {
            m.components
                .iter()
                .map(|c| (c.name.clone(), (c.kind.as_str(), c.effective_exported)))
                .collect()
        })
        .unwrap_or_default();
    let target_comps: BTreeMap<String, (&str, bool)> = target
        .map(|m| {
            m.components
                .iter()
                .map(|c| (c.name.clone(), (c.kind.as_str(), c.effective_exported)))
                .collect()
        })
        .unwrap_or_default();

    let mut added_components = Vec::new();
    let mut removed_components = Vec::new();
    let mut export_changed_components = Vec::new();

    for (name, &(kind, exp)) in &target_comps {
        match base_comps.get(name) {
            None => {
                added_components.push(format!("[{kind}{}] {name}", if exp { "·导出" } else { "" }))
            }
            Some(&(_, old_exp)) if old_exp != exp => {
                export_changed_components.push(ComponentExportDiff {
                    kind: kind.to_string(),
                    name: name.clone(),
                    base_exported: old_exp,
                    target_exported: exp,
                });
            }
            _ => {}
        }
    }
    for (name, &(kind, exp)) in &base_comps {
        if !target_comps.contains_key(name) {
            removed_components.push(format!("[{kind}{}] {name}", if exp { "·导出" } else { "" }));
        }
    }

    let base_dl: BTreeSet<String> = base
        .map(|m| {
            m.deep_links
                .iter()
                .map(|d| format!("{} -> {}", d.uri, d.component))
                .collect()
        })
        .unwrap_or_default();
    let target_dl: BTreeSet<String> = target
        .map(|m| {
            m.deep_links
                .iter()
                .map(|d| format!("{} -> {}", d.uri, d.component))
                .collect()
        })
        .unwrap_or_default();

    ManifestDiff {
        added_permissions,
        removed_permissions,
        added_components,
        removed_components,
        export_changed_components,
        added_deeplinks: target_dl.difference(&base_dl).cloned().collect(),
        removed_deeplinks: base_dl.difference(&target_dl).cloned().collect(),
    }
}

fn compute_code_diff(
    base: &HashMap<String, HashMap<String, u64>>,
    target: &HashMap<String, HashMap<String, u64>>,
) -> CodeDiffSummary {
    let mut added_classes = Vec::new();
    let mut removed_classes = Vec::new();
    let mut modified_classes = Vec::new();

    for (cls, new_methods) in target {
        match base.get(cls) {
            None => added_classes.push(cls.clone()),
            Some(old_methods) => {
                let mut added_m = Vec::new();
                let mut removed_m = Vec::new();
                let mut mod_m = Vec::new();
                for (sig, &new_h) in new_methods {
                    match old_methods.get(sig) {
                        None => added_m.push(sig.clone()),
                        Some(&old_h) if old_h != new_h => mod_m.push(sig.clone()),
                        _ => {}
                    }
                }
                for sig in old_methods.keys() {
                    if !new_methods.contains_key(sig) {
                        removed_m.push(sig.clone());
                    }
                }
                if !added_m.is_empty() || !removed_m.is_empty() || !mod_m.is_empty() {
                    added_m.sort();
                    removed_m.sort();
                    mod_m.sort();
                    modified_classes.push(ModifiedClassDiff {
                        class_name: cls.clone(),
                        added_methods: added_m,
                        removed_methods: removed_m,
                        modified_methods: mod_m,
                    });
                }
            }
        }
    }
    for cls in base.keys() {
        if !target.contains_key(cls) {
            removed_classes.push(cls.clone());
        }
    }

    added_classes.sort();
    removed_classes.sort();
    modified_classes.sort_by(|a, b| {
        (b.modified_methods.len() + b.added_methods.len() + b.removed_methods.len())
            .cmp(&(a.modified_methods.len() + a.added_methods.len() + a.removed_methods.len()))
            .then_with(|| a.class_name.cmp(&b.class_name))
    });

    let added_class_count = added_classes.len();
    let removed_class_count = removed_classes.len();
    let modified_class_count = modified_classes.len();
    added_classes.truncate(300);
    removed_classes.truncate(300);
    modified_classes.truncate(300);

    CodeDiffSummary {
        added_class_count,
        removed_class_count,
        modified_class_count,
        added_classes,
        removed_classes,
        modified_classes,
    }
}

fn compute_audit_diff(
    base: &crate::SecurityAuditReport,
    target: &crate::SecurityAuditReport,
) -> AuditDiffSummary {
    let base_keys: BTreeMap<(String, String), &CodeAuditFinding> = base
        .code_findings
        .iter()
        .map(|f| ((f.id.clone(), f.class_name.clone()), f))
        .collect();
    let target_keys: BTreeMap<(String, String), &CodeAuditFinding> = target
        .code_findings
        .iter()
        .map(|f| ((f.id.clone(), f.class_name.clone()), f))
        .collect();

    let fixed_findings: Vec<CodeAuditFinding> = base_keys
        .iter()
        .filter(|(k, _)| !target_keys.contains_key(*k))
        .map(|(_, f)| (*f).clone())
        .collect();
    let new_findings: Vec<CodeAuditFinding> = target_keys
        .iter()
        .filter(|(k, _)| !base_keys.contains_key(*k))
        .map(|(_, f)| (*f).clone())
        .collect();

    let base_dom: BTreeSet<String> = base.unique_domains.iter().cloned().collect();
    let target_dom: BTreeSet<String> = target.unique_domains.iter().cloned().collect();

    AuditDiffSummary {
        fixed_count: fixed_findings.len(),
        new_count: new_findings.len(),
        fixed_findings,
        new_findings,
        added_domains: target_dom.difference(&base_dom).cloned().collect(),
        removed_domains: base_dom.difference(&target_dom).cloned().collect(),
    }
}

/// Computes a clean bounded LCS line diff between two Java source files.
fn compute_line_diff(old_src: &str, new_src: &str) -> Vec<SourceDiffLine> {
    let a: Vec<&str> = old_src.lines().collect();
    let b: Vec<&str> = new_src.lines().collect();

    // Trim shared prefix & suffix first to keep DP matrix tiny
    let mut prefix = 0usize;
    while prefix < a.len() && prefix < b.len() && a[prefix] == b[prefix] {
        prefix += 1;
    }
    let mut suffix = 0usize;
    while suffix + prefix < a.len()
        && suffix + prefix < b.len()
        && a[a.len() - 1 - suffix] == b[b.len() - 1 - suffix]
    {
        suffix += 1;
    }

    let mut out = Vec::with_capacity(a.len().max(b.len()) + 16);
    for (i, line) in a.iter().take(prefix).enumerate() {
        out.push(SourceDiffLine {
            kind: "same".into(),
            old_line: Some(i + 1),
            new_line: Some(i + 1),
            text: (*line).to_string(),
        });
    }

    let mid_a = &a[prefix..a.len() - suffix];
    let mid_b = &b[prefix..b.len() - suffix];

    // Guard memory for giant generated classes (>1200 changed lines -> simple del/add block)
    if mid_a.len().saturating_mul(mid_b.len()) > 1_200_000 {
        for (i, line) in mid_a.iter().enumerate() {
            out.push(SourceDiffLine {
                kind: "del".into(),
                old_line: Some(prefix + i + 1),
                new_line: None,
                text: (*line).to_string(),
            });
        }
        for (j, line) in mid_b.iter().enumerate() {
            out.push(SourceDiffLine {
                kind: "add".into(),
                old_line: None,
                new_line: Some(prefix + j + 1),
                text: (*line).to_string(),
            });
        }
    } else {
        let m = mid_a.len();
        let n = mid_b.len();
        let mut dp = vec![vec![0u32; n + 1]; m + 1];
        for i in (0..m).rev() {
            for j in (0..n).rev() {
                dp[i][j] = if mid_a[i] == mid_b[j] {
                    dp[i + 1][j + 1] + 1
                } else {
                    dp[i + 1][j].max(dp[i][j + 1])
                };
            }
        }
        let (mut i, mut j) = (0usize, 0usize);
        while i < m && j < n {
            if mid_a[i] == mid_b[j] {
                out.push(SourceDiffLine {
                    kind: "same".into(),
                    old_line: Some(prefix + i + 1),
                    new_line: Some(prefix + j + 1),
                    text: mid_a[i].to_string(),
                });
                i += 1;
                j += 1;
            } else if dp[i + 1][j] >= dp[i][j + 1] {
                out.push(SourceDiffLine {
                    kind: "del".into(),
                    old_line: Some(prefix + i + 1),
                    new_line: None,
                    text: mid_a[i].to_string(),
                });
                i += 1;
            } else {
                out.push(SourceDiffLine {
                    kind: "add".into(),
                    old_line: None,
                    new_line: Some(prefix + j + 1),
                    text: mid_b[j].to_string(),
                });
                j += 1;
            }
        }
        while i < m {
            out.push(SourceDiffLine {
                kind: "del".into(),
                old_line: Some(prefix + i + 1),
                new_line: None,
                text: mid_a[i].to_string(),
            });
            i += 1;
        }
        while j < n {
            out.push(SourceDiffLine {
                kind: "add".into(),
                old_line: None,
                new_line: Some(prefix + j + 1),
                text: mid_b[j].to_string(),
            });
            j += 1;
        }
    }

    let old_tail_start = a.len() - suffix;
    let new_tail_start = b.len() - suffix;
    for k in 0..suffix {
        out.push(SourceDiffLine {
            kind: "same".into(),
            old_line: Some(old_tail_start + k + 1),
            new_line: Some(new_tail_start + k + 1),
            text: a[old_tail_start + k].to_string(),
        });
    }

    out
}
