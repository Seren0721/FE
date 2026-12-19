//! Rayon multi-core parallel multi-category reverse-engineering exporter.
//!
//! Default export (`ExportOptions::default()`) exports:
//! - Decompiled Java source files under `sources/<pkg>/<Class>.java` (with annotation overlay)
//! - Decoded `AndroidManifest.xml`, decoded binary XMLs under `resources/res/`, `resources/assets/`,
//!   and `resources/resources-arsc.json`
//!
//! Optional export categories selectable from GUI secondary modal or CLI flags:
//! - Dalvik Smali disassembly under `smali/<dex>/<pkg>/<Class>.smali`
//! - Component & route attack-surface manifest under `structure/components.{md,json}`
//! - APK project & class hierarchy structure under `structure/apk-structure.{md,json}` + `class-index.json`
//! - Native `.so` ELF hardening & JNI bindings under `native/native-report.md` + `elf-metadata.json`
//! - Raw `.so` binaries extracted under `native/libs/<abi>/*.so` (for IDA/Ghidra)
//! - Filtered deduplicated DEX strings under `strings/dex-strings.{txt,json}`
//! - Automated app intelligence & SDK profile under `fe-intel-report.{md,json}`
//! - Deep static security audit under `fe-security-audit.{md,json}` (unmasked secrets & endpoints)
//! - Portable workspace annotations & renames backup under `fe-notes.json`
//!
//! Safety invariants:
//! - Strictly read-only on the source APK.
//! - Immune to Zip-Slip / path traversal (`..`, absolute paths, NUL bytes, overlong segments).
//! - Uses `DecompileBudget` per-method complexity fuse so obfuscated methods gracefully fall back.


mod code;
mod markdown;
mod metadata;
mod resources;

use crate::{ApkSession, QueryError, QueryStats, ResponseEnvelope, SCHEMA_VERSION};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Instant;

#[derive(Debug, Clone, Deserialize)]
pub struct ExportOptions {
    pub output_dir: PathBuf,
    /// Optional package prefix filter (e.g. `com.example.demo` or comma-separated `com.a,org.b`); `None` exports all classes.
    #[serde(default)]
    pub package_filter: Option<String>,
    /// Optional explicit list of package prefixes (combined with `package_filter` when provided).
    #[serde(default)]
    pub package_filters: Vec<String>,
    /// Resolve & export all primary first-party app packages (`manifest.package`, vendor root, `<application>` & launcher/component packages).
    #[serde(default)]
    pub main_packages_only: bool,
    /// Export decompiled `.java` files under `sources/` (default: true).
    #[serde(default = "default_true")]
    pub export_java: bool,
    /// Also export disassembled `.smali` files under `smali/` (default: false).
    #[serde(default)]
    pub export_smali: bool,
    /// Export decoded `AndroidManifest.xml`, `res/` (with binary XML decoded), and `assets/` (default: true).
    #[serde(default = "default_true")]
    pub export_resources: bool,
    /// Export Manifest components, exported attack surface, DeepLinks & permissions under `structure/components.*`.
    #[serde(default)]
    pub export_components: bool,
    /// Export APK architecture, signatures, MultiDEX stats, package tree & class index under `structure/`.
    #[serde(default)]
    pub export_structure: bool,
    /// Export Native `.so` ELF hardening metadata & static `Java_*` JNI bindings under `native/`.
    #[serde(default)]
    pub export_native: bool,
    /// Extract raw `.so` binary libraries under `native/libs/<abi>/*.so` for IDA/Ghidra.
    #[serde(default)]
    pub export_native_binaries: bool,
    /// Export deduplicated, noise-filtered DEX string pool under `strings/dex-strings.{txt,json}`.
    #[serde(default)]
    pub export_strings: bool,
    /// Export automated intelligence & SDK profile (`fe-intel-report.md` & `.json`).
    #[serde(default)]
    pub export_report: bool,
    /// Export deep static security audit report (`fe-security-audit.md` & `.json`).
    #[serde(default)]
    pub export_audit: bool,
    /// Export portable workspace renames, comments & bookmarks (`fe-notes.json`).
    #[serde(default)]
    pub export_annotations: bool,
    /// Export an Android Studio-importable Gradle project layout under `gradle-project/`.
    #[serde(default)]
    pub export_gradle: bool,
    /// Overlay collaborative AI/Human renames and comments from `annotations.db` onto exported Java.
    #[serde(default = "default_true")]
    pub apply_annotations: bool,
    /// Merge direct inner & synthetic lambda classes into their outer `.java` file (matching `fe dec`).
    #[serde(default)]
    pub merge_inner_classes: bool,
    /// Fold Kotlin coroutine state-machine boilerplate (`L$N`, `label`, `COROUTINE_SUSPENDED`).
    #[serde(default)]
    pub fold_coroutines: bool,
    /// Include full `per_dex` array in JSON stdout even when > 8 DEX files (always written to `export-manifest.json`).
    #[serde(default)]
    pub verbose_per_dex: bool,
}

fn default_true() -> bool {
    true
}

impl Default for ExportOptions {
    fn default() -> Self {
        Self {
            output_dir: PathBuf::new(),
            package_filter: None,
            package_filters: Vec::new(),
            main_packages_only: false,
            export_java: true,
            export_smali: false,
            export_resources: true,
            export_components: false,
            export_structure: false,
            export_native: false,
            export_native_binaries: false,
            export_strings: false,
            export_report: false,
            export_audit: false,
            export_annotations: false,
            export_gradle: false,
            apply_annotations: true,
            merge_inner_classes: false,
            fold_coroutines: false,
            verbose_per_dex: false,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ExportProgress {
    pub phase: String,
    pub message: String,
    pub completed: usize,
    pub total: usize,
    pub percent: u8,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DexExportStats {
    pub dex: String,
    pub expected_classes: usize,
    pub java_exported: usize,
    pub java_fallbacks: usize,
    pub smali_exported: usize,
    pub failed_classes: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExportSummary {
    pub output_dir: String,
    pub package_filter: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub matched_packages: Vec<String>,
    pub java_classes_exported: usize,
    pub java_fallback_classes: usize,
    pub smali_classes_exported: usize,
    pub decoded_xml_files: usize,
    pub resource_files_exported: usize,
    pub components_exported: usize,
    pub deeplinks_exported: usize,
    pub structure_classes_indexed: usize,
    pub native_libs_analyzed: usize,
    pub native_binaries_exported: usize,
    pub strings_exported: usize,
    pub report_generated: bool,
    pub audit_report_generated: bool,
    pub audit_findings_count: usize,
    pub annotations_exported: usize,
    pub gradle_project_generated: bool,
    pub generated_files: Vec<String>,
    pub failed_classes: usize,
    pub skipped_unsafe_paths: usize,
    pub dex_count: usize,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub per_dex_omitted: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub per_dex: Vec<DexExportStats>,
}


pub(super) struct ProgressEmitter<P> {
    started: Instant,
    w_total: u64,
    cb: Mutex<(P, u8)>,
    last_emit_ms: AtomicU64,
}

impl<P: FnMut(ExportProgress) + Send> ProgressEmitter<P> {
    fn new(started: Instant, w_total: u64, on_progress: P) -> Self {
        Self {
            started,
            w_total: w_total.max(1),
            cb: Mutex::new((on_progress, 0u8)),
            last_emit_ms: AtomicU64::new(0),
        }
    }

    pub(super) fn pct_in(&self, base_w: u64, span_w: u64, done: usize, total: usize) -> u8 {
        let frac = if total == 0 {
            span_w
        } else {
            span_w.saturating_mul(done.min(total) as u64) / (total as u64)
        };
        (((base_w + frac) * 100) / self.w_total).min(99) as u8
    }

    pub(super) fn emit(
        &self,
        phase: &str,
        message: String,
        completed: usize,
        total: usize,
        percent: u8,
        force: bool,
    ) {
        let now_ms = self.started.elapsed().as_millis() as u64;
        if !force {
            let prev = self.last_emit_ms.load(Ordering::Relaxed);
            if now_ms.saturating_sub(prev) < 120 {
                return;
            }
            if self
                .last_emit_ms
                .compare_exchange(prev, now_ms, Ordering::Relaxed, Ordering::Relaxed)
                .is_err()
            {
                return;
            }
        } else {
            self.last_emit_ms.store(now_ms, Ordering::Relaxed);
        }
        if let Ok(mut guard) = self.cb.lock() {
            let monotonic_pct = percent.max(guard.1);
            guard.1 = monotonic_pct;
            (guard.0)(ExportProgress {
                phase: phase.into(),
                message,
                completed,
                total,
                percent: monotonic_pct,
                elapsed_ms: now_ms,
            });
        }
    }
}

impl ApkSession {
    pub fn export_project(
        &self,
        opts: ExportOptions,
    ) -> Result<ResponseEnvelope<ExportSummary>, QueryError> {
        self.export_project_with_progress(opts, |_| {})
    }

    /// Like [`ApkSession::export_project`], but invokes `on_progress` with throttled real-time
    /// phase/count/percentage updates suitable for GUI progress bars and CLI stderr indicators.
    pub fn export_project_with_progress<P>(
        &self,
        opts: ExportOptions,
        on_progress: P,
    ) -> Result<ResponseEnvelope<ExportSummary>, QueryError>
    where
        P: FnMut(ExportProgress) + Send,
    {
        let started = Instant::now();
        if opts.output_dir.as_os_str().is_empty() {
            return Err(QueryError::InvalidArgument(
                "export output_dir must not be empty".into(),
            ));
        }

        let any_selected = opts.export_java
            || opts.export_smali
            || opts.export_resources
            || opts.export_components
            || opts.export_structure
            || opts.export_native
            || opts.export_native_binaries
            || opts.export_strings
            || opts.export_report
            || opts.export_audit
            || opts.export_annotations
            || opts.export_gradle;
        if !any_selected {
            return Err(QueryError::InvalidArgument(
                "at least one export category must be enabled".into(),
            ));
        }

        fs::create_dir_all(&opts.output_dir)
            .map_err(|e| QueryError::Internal(format!("failed creating export directory: {e}")))?;

        let mut anomalies = self.base_anomalies();
        let mut coverage_gaps = Vec::new();
        let mut generated_files: Vec<String> = Vec::new();

        let want_java = opts.export_java || opts.export_gradle;
        let want_code = want_java || opts.export_smali;
        let want_resources = opts.export_resources || opts.export_gradle;
        let want_extras = opts.export_components
            || opts.export_structure
            || opts.export_native
            || opts.export_native_binaries
            || opts.export_strings
            || opts.export_report
            || opts.export_audit
            || opts.export_annotations;

        let w_extra: u64 = if want_extras { 10 } else { 0 };
        let w_res: u64 = if want_resources { 15 } else { 0 };
        let w_code: u64 = if want_code { 75 } else { 0 };
        let progress = ProgressEmitter::new(started, w_extra + w_res + w_code, on_progress);
        progress.emit("prepare", "正在准备索引与导出目录…".into(), 0, 0, 1, true);

        let gradle_root = opts.output_dir.join("gradle-project");
        let gradle_main = gradle_root.join("app").join("src").join("main");
        let gradle_java_root = gradle_main.join("java");
        let skipped_unsafe_paths = AtomicUsize::new(0);

        let active_pkg_filters = self.resolve_export_package_filters(&opts);
        let effective_package_filter_display = if active_pkg_filters.is_empty() {
            opts.package_filter.clone()
        } else {
            Some(active_pkg_filters.join(","))
        };

        // Stage 1: Fast-first metadata, components, structure, Native, strings, intel, audit & notes
        let mut meta_stats = metadata::export_metadata_stage(
            self,
            &opts,
            &active_pkg_filters,
            want_extras,
            w_extra,
            &skipped_unsafe_paths,
            &progress,
        );

        let arsc_cached = (want_code || want_resources).then(|| self.get_cached_arsc());
        let res_table = arsc_cached.as_ref().and_then(|c| c.table.as_deref());

        // Stage 2: Decoded AndroidManifest.xml + res/ + assets/ + META-INF/ + Gradle scaffold
        let res_stats = resources::export_resources_stage(
            self,
            &opts,
            want_resources,
            w_extra,
            w_res,
            &gradle_root,
            &gradle_main,
            res_table,
            &skipped_unsafe_paths,
            &mut anomalies,
            &mut coverage_gaps,
            &progress,
        );

        // Stage 3: Multi-DEX parallel Java / Smali / Gradle code export
        let code_stats = code::export_code_stage(
            self,
            &opts,
            want_java,
            want_code,
            w_extra,
            w_res,
            w_code,
            &gradle_java_root,
            &active_pkg_filters,
            res_table,
            &mut coverage_gaps,
            &progress,
        );

        if opts.export_java && code_stats.java_classes_exported > 0 {
            generated_files.push("sources/".into());
        }
        if opts.export_smali && code_stats.smali_classes_exported > 0 {
            generated_files.push("smali/".into());
        }
        if opts.export_resources {
            generated_files.push("resources/".into());
        }
        if res_stats.gradle_project_generated {
            generated_files.push("gradle-project/".into());
        }
        generated_files.append(&mut meta_stats.generated_files);

        let elapsed_ms = started.elapsed().as_millis() as u64;
        let dex_count = code_stats.per_dex.len();
        let mut summary = ExportSummary {
            output_dir: opts.output_dir.display().to_string(),
            package_filter: effective_package_filter_display,
            matched_packages: active_pkg_filters,
            java_classes_exported: code_stats.java_classes_exported,
            java_fallback_classes: code_stats.java_fallback_classes,
            smali_classes_exported: code_stats.smali_classes_exported,
            decoded_xml_files: res_stats.decoded_xml_files,
            resource_files_exported: res_stats.resource_files_exported,
            components_exported: meta_stats.components_exported,
            deeplinks_exported: meta_stats.deeplinks_exported,
            structure_classes_indexed: meta_stats.structure_classes_indexed,
            native_libs_analyzed: meta_stats.native_libs_analyzed,
            native_binaries_exported: meta_stats.native_binaries_exported,
            strings_exported: meta_stats.strings_exported,
            report_generated: meta_stats.report_generated,
            audit_report_generated: meta_stats.audit_report_generated,
            audit_findings_count: meta_stats.audit_findings_count,
            annotations_exported: meta_stats.annotations_exported,
            gradle_project_generated: res_stats.gradle_project_generated,
            generated_files,
            failed_classes: code_stats.failed_classes,
            skipped_unsafe_paths: skipped_unsafe_paths.load(Ordering::Relaxed),
            dex_count,
            per_dex_omitted: false,
            per_dex: code_stats.per_dex,
        };

        let manifest_doc = serde_json::json!({
            "schema_version": SCHEMA_VERSION,
            "complete": true,
            "apk_sha256": self.archive.sha256(),
            "elapsed_ms": elapsed_ms,
            "summary": &summary,
            "coverage_gaps": &coverage_gaps,
        });
        if let Ok(bytes) = serde_json::to_vec_pretty(&manifest_doc)
            && fs::write(opts.output_dir.join("export-manifest.json"), bytes).is_ok()
        {
            summary.generated_files.push("export-manifest.json".into());
        }

        if !opts.verbose_per_dex && summary.per_dex.len() > 8 {
            summary.per_dex.retain(|d| d.failed_classes > 0);
            summary.per_dex_omitted = true;
        }

        progress.emit("done", "导出完成".into(), 1, 1, 100, true);

        Ok(ResponseEnvelope {
            schema_version: SCHEMA_VERSION,
            command: "export".into(),
            apk_sha256: self.archive.sha256().to_string(),
            partial: false,
            next_cursor: None,
            full_result_path: None,
            data: summary,
            anomalies,
            coverage_gaps,
            stats: QueryStats {
                elapsed_ms,
                cache_hit: false,
            },
        })
    }

    fn resolve_export_package_filters(&self, opts: &ExportOptions) -> Vec<String> {
        let mut active: Vec<String> = Vec::new();
        if let Some(ref pf) = opts.package_filter {
            for part in pf.split(',') {
                let p = part.trim().trim_end_matches('.');
                if !p.is_empty() && !active.iter().any(|x| x == p) {
                    active.push(p.to_string());
                }
            }
        }
        for pf in &opts.package_filters {
            let p = pf.trim().trim_end_matches('.');
            if !p.is_empty() && !active.iter().any(|x| x == p) {
                active.push(p.to_string());
            }
        }
        if active.is_empty() && opts.main_packages_only {
            active = self.resolve_primary_packages();
        }
        active
    }
}

pub(super) fn precreate_dirs(dirs: HashSet<PathBuf>) {
    // Creating unique directories in parallel eliminates hundreds of thousands of per-file
    // `create_dir_all` VFS lock acquisitions AND avoids serial directory creation stalls.
    let sorted: Vec<PathBuf> = dirs.into_iter().collect();
    sorted.par_iter().for_each(|dir| {
        let _ = fs::create_dir_all(dir);
    });
}

pub(super) fn write_file_fast(dest: &Path, bytes: &[u8]) -> std::io::Result<()> {
    match fs::write(dest, bytes) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(dest, bytes)
        }
        Err(e) => Err(e),
    }
}

/// Uses a zero-copy filesystem hard link when an identical sibling file was already written
/// (e.g. `sources/` + `gradle-project/app/src/main/java/` during `--all`), falling back to
/// normal write if the destination already exists or the filesystem disallows hard links.
pub(super) fn write_or_hardlink_fast(existing_src: &Path, dest: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if fs::hard_link(existing_src, dest).is_ok() {
        return Ok(());
    }
    write_file_fast(dest, bytes)
}

pub(super) fn safe_class_rel_path(class_name: &str, ext: &str) -> Option<PathBuf> {
    let mut path = PathBuf::new();
    let segments: Vec<&str> = class_name.split('.').collect();
    if segments.is_empty() {
        return None;
    }
    for (i, seg) in segments.iter().enumerate() {
        let clean = sanitize_filename_segment(seg);
        if i + 1 == segments.len() {
            path.push(format!("{clean}.{ext}"));
        } else {
            path.push(clean);
        }
    }
    Some(path)
}

pub(super) fn sanitize_filename_segment(seg: &str) -> String {
    let mut s: String = seg
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '$') {
                c
            } else {
                '_'
            }
        })
        .take(180)
        .collect();
    if s.is_empty() || s == "." || s == ".." {
        s = "_unnamed".into();
    } else if is_windows_reserved_stem(&s) {
        s.insert(0, '_');
    }
    s
}

/// Guards Windows NTFS reserved DOS device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`..`COM9`,
/// `LPT1`..`LPT9`) that R8/ProGuard obfuscation can emit as package or class names.
fn is_windows_reserved_stem(s: &str) -> bool {
    let upper = s.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Defends against Zip-Slip path traversal (`../`, absolute paths, NUL bytes).
pub(super) fn sanitize_zip_rel_path(name: &str) -> Option<PathBuf> {
    if name.contains('\0') || name.starts_with('/') || name.starts_with('\\') {
        return None;
    }
    let mut out = PathBuf::new();
    for comp in Path::new(name).components() {
        match comp {
            std::path::Component::Normal(os) => {
                let s = os.to_string_lossy();
                if s.is_empty() || s == "." || s == ".." {
                    return None;
                }
                out.push(os);
            }
            _ => return None,
        }
    }
    if out.as_os_str().is_empty() {
        None
    } else {
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::{safe_class_rel_path, sanitize_filename_segment};

    #[test]
    fn sanitizes_windows_reserved_device_names_and_plugin_paths() {
        assert_eq!(sanitize_filename_segment("con"), "_con");
        assert_eq!(sanitize_filename_segment("AUX"), "_AUX");
        assert_eq!(sanitize_filename_segment("com1"), "_com1");
        assert_eq!(sanitize_filename_segment("Lpt9"), "_Lpt9");
        assert_eq!(sanitize_filename_segment("normal"), "normal");
        assert_eq!(
            sanitize_filename_segment("assets/plugins/mod.jar!classes"),
            "assets_plugins_mod_jar_classes"
        );
        let rel = safe_class_rel_path("a.con.aux", "java").expect("safe rel path");
        assert_eq!(rel, std::path::PathBuf::from("a").join("_con").join("_aux.java"));
    }
}
