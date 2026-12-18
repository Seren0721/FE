//! Stage 1 (Fast-first): Metadata, components, structure, Native, strings, intel, audit & notes export.

use super::markdown::{
    render_audit_markdown, render_components_markdown, render_native_markdown,
    render_structure_markdown,
};
use super::{
    ExportOptions, ProgressEmitter, precreate_dirs, sanitize_zip_rel_path, write_file_fast,
};
use crate::intel::render_intel_markdown;
use crate::{
    ApkSession, InspectSummary, ManifestData, ManifestView, NativeQuery, NativeResponse,
    matches_any_package_prefix,
};
use apk_container::SignatureReport;
use rayon::prelude::*;
use serde::Serialize;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Default)]
pub(super) struct MetadataExportStats {
    pub(super) components_exported: usize,
    pub(super) deeplinks_exported: usize,
    pub(super) structure_classes_indexed: usize,
    pub(super) native_libs_analyzed: usize,
    pub(super) native_binaries_exported: usize,
    pub(super) strings_exported: usize,
    pub(super) report_generated: bool,
    pub(super) audit_report_generated: bool,
    pub(super) audit_findings_count: usize,
    pub(super) annotations_exported: usize,
    pub(super) generated_files: Vec<String>,
}

pub(super) fn export_metadata_stage<P: FnMut(super::ExportProgress) + Send>(
    session: &ApkSession,
    opts: &ExportOptions,
    active_pkg_filters: &[String],
    want_extras: bool,
    w_extra: u64,
    skipped_unsafe_paths: &AtomicUsize,
    progress: &ProgressEmitter<P>,
) -> MetadataExportStats {
    let components_exported = AtomicUsize::new(0);
    let deeplinks_exported = AtomicUsize::new(0);
    let structure_classes_indexed = AtomicUsize::new(0);
    let native_libs_analyzed = AtomicUsize::new(0);
    let native_binaries_exported = AtomicUsize::new(0);
    let strings_exported = AtomicUsize::new(0);
    let report_generated = std::sync::atomic::AtomicBool::new(false);
    let audit_report_generated = std::sync::atomic::AtomicBool::new(false);
    let audit_findings_count = AtomicUsize::new(0);
    let annotations_exported = AtomicUsize::new(0);

    let files_comp: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let files_struct: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let files_native: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let files_nlibs: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let files_strings: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let files_report: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let files_audit: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let files_notes: Mutex<Vec<String>> = Mutex::new(Vec::new());

    if want_extras {
        progress.emit(
            "reports",
            "正在优先导出组件、结构、字符串与安全报告…".into(),
            0,
            1,
            progress.pct_in(0, w_extra, 0, 1),
            true,
        );
        let output_dir = &opts.output_dir;
        let pkg_filters_ref = active_pkg_filters;

        rayon::scope(|s| {
            if opts.export_components {
                s.spawn(|_| {
                    if let Ok(man_env) = session.manifest(ManifestView::Full)
                        && let ManifestData::Full(manifest) = man_env.data
                    {
                        let struct_root = output_dir.join("structure");
                        let _ = fs::create_dir_all(&struct_root);
                        components_exported.store(manifest.components.len(), Ordering::Relaxed);
                        deeplinks_exported.store(manifest.deep_links.len(), Ordering::Relaxed);

                        let mut out_files = Vec::new();
                        if let Ok(json_bytes) = serde_json::to_vec_pretty(&manifest)
                            && fs::write(struct_root.join("components.json"), json_bytes)
                                .is_ok()
                        {
                            out_files.push("structure/components.json".into());
                        }
                        let md = render_components_markdown(&manifest, session.archive.sha256());
                        if fs::write(struct_root.join("components.md"), md.as_bytes()).is_ok() {
                            out_files.push("structure/components.md".into());
                        }
                        if let Ok(mut g) = files_comp.lock() {
                            *g = out_files;
                        }
                    }
                });
            }

            if opts.export_structure {
                s.spawn(|_| {
                    let struct_root = output_dir.join("structure");
                    let _ = fs::create_dir_all(&struct_root);

                    let inspect_env = session.inspect();
                    let sig_env = session.signatures();
                    let fast = session.ensure_fast_dex_index();

                    let mut pkg_counts: BTreeMap<&str, usize> = BTreeMap::new();
                    for entry in &fast.classes {
                        let pkg = entry
                            .item
                            .name
                            .rsplit_once('.')
                            .map(|(p, _)| p)
                            .unwrap_or("(default)");
                        *pkg_counts.entry(pkg).or_insert(0) += 1;
                    }
                    let mut sorted_pkgs: Vec<(String, usize)> = pkg_counts
                        .into_iter()
                        .map(|(p, c)| (p.to_string(), c))
                        .collect();
                    sorted_pkgs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

                    #[derive(Serialize)]
                    struct ZipInvItem<'a> {
                        path: &'a str,
                        compressed_size: u64,
                        uncompressed_size: u64,
                    }
                    #[derive(Serialize)]
                    struct PkgStat<'a> {
                        package: &'a str,
                        class_count: usize,
                    }
                    #[derive(Serialize)]
                    struct StructureDoc<'a> {
                        apk_sha256: &'a str,
                        inspect: &'a InspectSummary,
                        signatures: &'a SignatureReport,
                        package_count: usize,
                        packages: Vec<PkgStat<'a>>,
                        zip_file_count: usize,
                        zip_files: Vec<ZipInvItem<'a>>,
                    }

                    let zip_inventory: Vec<ZipInvItem<'_>> = session
                        .archive
                        .entries()
                        .iter()
                        .filter(|e| !e.name.ends_with('/'))
                        .map(|e| ZipInvItem {
                            path: &e.name,
                            compressed_size: e.compressed_size,
                            uncompressed_size: e.uncompressed_size,
                        })
                        .collect();

                    let doc = StructureDoc {
                        apk_sha256: session.archive.sha256(),
                        inspect: &inspect_env.data,
                        signatures: &sig_env.data,
                        package_count: sorted_pkgs.len(),
                        packages: sorted_pkgs
                            .iter()
                            .map(|(p, c)| PkgStat {
                                package: p.as_str(),
                                class_count: *c,
                            })
                            .collect(),
                        zip_file_count: zip_inventory.len(),
                        zip_files: zip_inventory,
                    };

                    let mut out_files = Vec::new();
                    if let Ok(bytes) = serde_json::to_vec_pretty(&doc)
                        && fs::write(struct_root.join("apk-structure.json"), bytes).is_ok()
                    {
                        out_files.push("structure/apk-structure.json".into());
                    }
                    let md = render_structure_markdown(
                        &inspect_env.data,
                        &sig_env.data,
                        session.archive.sha256(),
                        &sorted_pkgs,
                    );
                    if fs::write(struct_root.join("apk-structure.md"), md.as_bytes()).is_ok() {
                        out_files.push("structure/apk-structure.md".into());
                    }

                    let class_items: Vec<_> = fast
                        .classes
                        .iter()
                        .filter(|e| {
                            pkg_filters_ref.is_empty()
                                || matches_any_package_prefix(&e.item.name, pkg_filters_ref)
                        })
                        .map(|e| &e.item)
                        .collect();
                    structure_classes_indexed.store(class_items.len(), Ordering::Relaxed);
                    if let Ok(bytes) = serde_json::to_vec_pretty(&class_items)
                        && fs::write(struct_root.join("class-index.json"), bytes).is_ok()
                    {
                        out_files.push("structure/class-index.json".into());
                    }
                    if let Ok(mut g) = files_struct.lock() {
                        *g = out_files;
                    }
                });
            }

            if opts.export_native {
                s.spawn(|_| {
                    if let Ok(native_env) = session.native(NativeQuery {
                        member: None,
                        include_strings: false,
                        parse_all_metadata: true,
                        min_string_len: 6,
                        string_limit: 0,
                    }) && let NativeResponse::List { libraries } = native_env.data
                    {
                        let native_root = output_dir.join("native");
                        let _ = fs::create_dir_all(&native_root);
                        native_libs_analyzed.store(libraries.len(), Ordering::Relaxed);

                        let mut out_files = Vec::new();
                        if let Ok(bytes) = serde_json::to_vec_pretty(&libraries)
                            && fs::write(native_root.join("elf-metadata.json"), bytes).is_ok()
                        {
                            out_files.push("native/elf-metadata.json".into());
                        }
                        let md = render_native_markdown(&libraries, session.archive.sha256());
                        if fs::write(native_root.join("native-report.md"), md.as_bytes())
                            .is_ok()
                        {
                            out_files.push("native/native-report.md".into());
                        }
                        if let Ok(mut g) = files_native.lock() {
                            *g = out_files;
                        }
                    }
                });
            }

            if opts.export_native_binaries {
                s.spawn(|_| {
                    let libs_root = output_dir.join("native").join("libs");
                    let _ = fs::create_dir_all(&libs_root);
                    let so_limits = apk_container::ReadLimits {
                        max_uncompressed_bytes: 128 * 1024 * 1024,
                        max_compression_ratio: 1000,
                    };

                    let mut lib_targets: Vec<(&apk_container::ZipEntry, PathBuf)> = Vec::new();
                    let mut lib_dirs: HashSet<PathBuf> = HashSet::new();
                    for entry in session.archive.entries() {
                        let name = entry.name.as_str();
                        if !name.starts_with("lib/") || name.ends_with('/') {
                            continue;
                        }
                        let stripped = name.strip_prefix("lib/").unwrap_or(name);
                        let Some(rel) = sanitize_zip_rel_path(stripped) else {
                            skipped_unsafe_paths.fetch_add(1, Ordering::Relaxed);
                            continue;
                        };
                        if let Some(parent) = rel.parent()
                            && !parent.as_os_str().is_empty()
                        {
                            lib_dirs.insert(libs_root.join(parent));
                        }
                        lib_targets.push((entry, rel));
                    }
                    precreate_dirs(lib_dirs);

                    lib_targets.par_iter().for_each(|(entry, rel)| {
                        let Ok((raw, _)) = session.archive.read_entry(entry, so_limits) else {
                            return;
                        };
                        if write_file_fast(&libs_root.join(rel), &raw).is_ok() {
                            native_binaries_exported.fetch_add(1, Ordering::Relaxed);
                        }
                    });
                    if native_binaries_exported.load(Ordering::Relaxed) > 0
                        && let Ok(mut g) = files_nlibs.lock()
                    {
                        g.push("native/libs/".into());
                    }
                });
            }

            if opts.export_strings {
                s.spawn(|_| {
                    let strings_root = output_dir.join("strings");
                    let _ = fs::create_dir_all(&strings_root);
                    let pool = session.ensure_string_pool();
                    strings_exported.store(pool.len(), Ordering::Relaxed);

                    #[derive(Serialize)]
                    struct StringExportItem<'a> {
                        dex: &'a str,
                        length: usize,
                        value: &'a str,
                    }
                    #[derive(Serialize)]
                    struct StringsPayload<'a> {
                        total_unique: usize,
                        items: Vec<StringExportItem<'a>>,
                    }

                    let mut out_files = Vec::new();
                    let payload = StringsPayload {
                        total_unique: pool.len(),
                        items: pool
                            .iter()
                            .map(|(val, dex)| StringExportItem {
                                dex: dex.as_str(),
                                length: val.chars().count(),
                                value: val.as_str(),
                            })
                            .collect(),
                    };
                    if let Ok(bytes) = serde_json::to_vec(&payload)
                        && fs::write(strings_root.join("dex-strings.json"), bytes).is_ok()
                    {
                        out_files.push("strings/dex-strings.json".into());
                    }
                    let mut txt = String::with_capacity(pool.len() * 32 + 256);
                    txt.push_str(&format!(
                        "# FE DEX 全量去重字符串常量表 (已过滤二进制乱码与元数据噪音)\n# APK SHA-256: {}\n# 导出条数: {}\n\n",
                        session.archive.sha256(),
                        pool.len(),
                    ));
                    for (val, dex) in pool {
                        txt.push('[');
                        txt.push_str(dex);
                        txt.push_str("] ");
                        if val.contains(['\n', '\r']) {
                            txt.push_str(&val.replace('\n', "\\n").replace('\r', "\\r"));
                        } else {
                            txt.push_str(val);
                        }
                        txt.push('\n');
                    }
                    if fs::write(strings_root.join("dex-strings.txt"), txt.as_bytes()).is_ok() {
                        out_files.push("strings/dex-strings.txt".into());
                    }
                    if let Ok(mut g) = files_strings.lock() {
                        *g = out_files;
                    }
                });
            }

            if opts.export_report {
                s.spawn(|_| {
                    let intel = session.analyze_intel();
                    let md = render_intel_markdown(&intel.data, session.archive.sha256());
                    let md_ok =
                        fs::write(output_dir.join("fe-intel-report.md"), md.as_bytes()).is_ok();
                    let json_ok = serde_json::to_vec_pretty(&intel.data).ok().is_some_and(|b| {
                        fs::write(output_dir.join("fe-intel-report.json"), b).is_ok()
                    });
                    let mut out_files = Vec::new();
                    if md_ok {
                        out_files.push("fe-intel-report.md".into());
                    }
                    if json_ok {
                        out_files.push("fe-intel-report.json".into());
                    }
                    report_generated.store(md_ok || json_ok, Ordering::Relaxed);
                    if let Ok(mut g) = files_report.lock() {
                        *g = out_files;
                    }
                });
            }

            if opts.export_audit {
                s.spawn(|_| {
                    let audit = session.run_security_audit();
                    let count = audit.data.code_finding_count
                        + audit.data.secret_count
                        + audit.data.native_audit_count;
                    audit_findings_count.store(count, Ordering::Relaxed);
                    let md = render_audit_markdown(&audit.data, session.archive.sha256());
                    let md_ok =
                        fs::write(output_dir.join("fe-security-audit.md"), md.as_bytes())
                            .is_ok();
                    let json_ok = serde_json::to_vec_pretty(&audit.data).ok().is_some_and(|b| {
                        fs::write(output_dir.join("fe-security-audit.json"), b).is_ok()
                    });
                    let mut out_files = Vec::new();
                    if md_ok {
                        out_files.push("fe-security-audit.md".into());
                    }
                    if json_ok {
                        out_files.push("fe-security-audit.json".into());
                    }
                    audit_report_generated.store(md_ok || json_ok, Ordering::Relaxed);
                    if let Ok(mut g) = files_audit.lock() {
                        *g = out_files;
                    }
                });
            }

            if opts.export_annotations {
                s.spawn(|_| {
                    if let Ok(bundle) = session.export_annotations_bundle() {
                        annotations_exported
                            .store(bundle.annotations.len(), Ordering::Relaxed);
                        if let Ok(bytes) = serde_json::to_vec_pretty(&bundle)
                            && fs::write(output_dir.join("fe-notes.json"), bytes).is_ok()
                            && let Ok(mut g) = files_notes.lock()
                        {
                            g.push("fe-notes.json".into());
                        }
                    }
                });
            }
        });

        progress.emit(
            "reports",
            "组件、结构与报告已落盘".into(),
            1,
            1,
            progress.pct_in(0, w_extra, 1, 1),
            true,
        );
    }

    let mut generated_files = Vec::new();
    for bucket in [
        files_comp,
        files_struct,
        files_native,
        files_nlibs,
        files_strings,
        files_report,
        files_audit,
        files_notes,
    ] {
        if let Ok(mut list) = bucket.into_inner() {
            generated_files.append(&mut list);
        }
    }

    MetadataExportStats {
        components_exported: components_exported.load(Ordering::Relaxed),
        deeplinks_exported: deeplinks_exported.load(Ordering::Relaxed),
        structure_classes_indexed: structure_classes_indexed.load(Ordering::Relaxed),
        native_libs_analyzed: native_libs_analyzed.load(Ordering::Relaxed),
        native_binaries_exported: native_binaries_exported.load(Ordering::Relaxed),
        strings_exported: strings_exported.load(Ordering::Relaxed),
        report_generated: report_generated.load(Ordering::Relaxed),
        audit_report_generated: audit_report_generated.load(Ordering::Relaxed),
        audit_findings_count: audit_findings_count.load(Ordering::Relaxed),
        annotations_exported: annotations_exported.load(Ordering::Relaxed),
        generated_files,
    }
}
