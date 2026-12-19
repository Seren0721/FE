//! Stage 3: Multi-DEX parallel Java / Smali / Gradle code export with LPT scheduling & per-DEX integrity stats.

use super::{
    DexExportStats, ExportOptions, ProgressEmitter, precreate_dirs, safe_class_rel_path,
    sanitize_filename_segment, write_file_fast, write_or_hardlink_fast,
};
use crate::{ApkSession, CoverageGap, matches_any_package_prefix};
use axml_arsc::ResourceTable;
use decompiler::{
    DecompileBudget, DecompileOptions as EngineDecompileOptions, decompile_class_with_full_options,
};
use dex_core::DexFile;
use rayon::prelude::*;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Default)]
pub(super) struct CodeExportStats {
    pub(super) java_classes_exported: usize,
    pub(super) java_fallback_classes: usize,
    pub(super) smali_classes_exported: usize,
    pub(super) failed_classes: usize,
    pub(super) per_dex: Vec<DexExportStats>,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn export_code_stage<P: FnMut(super::ExportProgress) + Send>(
    session: &ApkSession,
    opts: &ExportOptions,
    want_java: bool,
    want_code: bool,
    w_extra: u64,
    w_res: u64,
    w_code: u64,
    gradle_java_root: &Path,
    active_pkg_filters: &[String],
    res_table: Option<&ResourceTable>,
    coverage_gaps: &mut Vec<CoverageGap>,
    progress: &ProgressEmitter<P>,
) -> CodeExportStats {
    // Load collaborative annotations once if exporting Java
    let mut renames = BTreeMap::new();
    let mut comments = BTreeMap::new();
    if want_java
        && opts.apply_annotations
        && let Ok(Some(db)) =
            workspace_db::WorkspaceDb::open_existing(&session.cache_dir, session.archive.sha256())
        && let Ok(anns) = db.list_annotations(None, None)
    {
        for a in anns {
            match a.kind.as_str() {
                "rename" => {
                    renames.insert(a.canonical_id, a.value);
                }
                "comment" => {
                    comments.insert(a.canonical_id, a.value);
                }
                _ => {}
            }
        }
    }

    // ── Stage 3: Java / Smali / Gradle code export in natural DEX order with per-DEX integrity stats ──
    let java_count = AtomicUsize::new(0);
    let fallback_count = AtomicUsize::new(0);
    let smali_count = AtomicUsize::new(0);
    let failed_classes = AtomicUsize::new(0);
    let mut per_dex_stats: Vec<DexExportStats> = Vec::new();

    if want_code {
        let fast = session.ensure_fast_dex_index();

        let mut by_dex: std::collections::HashMap<String, Vec<(u32, String)>> =
            std::collections::HashMap::new();
        let mut total_target_classes = 0usize;
        for entry in &fast.classes {
            if !active_pkg_filters.is_empty()
                && !matches_any_package_prefix(&entry.item.name, active_pkg_filters)
            {
                continue;
            }
            total_target_classes += 1;
            by_dex
                .entry(entry.dex.clone())
                .or_default()
                .push((entry.class_def_idx, entry.item.name.clone()));
        }

        if !active_pkg_filters.is_empty()
            && total_target_classes < 50
            && fast.classes.len() >= 500
        {
            let top_hint: String = fast
                .top_packages
                .iter()
                .take(5)
                .map(|p| format!("{}({})", p.package, p.class_count))
                .collect::<Vec<_>>()
                .join(", ");
            coverage_gaps.push(CoverageGap {
                location: "apk:export_package_filter".into(),
                kind: "main_package_low_match".into(),
                message: format!(
                    "包名过滤 [{}] 仅匹配到 {total_target_classes} / {} 个类（疑似多包/壳包或混淆包名）",
                    active_pkg_filters.join(", "),
                    fast.classes.len()
                ),
                hint: format!(
                    "请检查 APK 实际高频包名: [{top_hint}]，并使用 `-p pkg1,pkg2` 或去掉 `-m` 全量导出"
                ),
            });
        }

        // Longest-processing-time-first scheduling (largest DEXs first) so Rayon workers
        // finish simultaneously without tail stragglers; `per_dex_stats` is re-sorted in
        // natural numeric order (`classes.dex`, `classes2.dex`, ..., `classes10.dex`) after.
        let mut dex_groups: Vec<(String, Vec<(u32, String)>)> = by_dex.into_iter().collect();
        dex_groups.sort_by(|a, b| {
            b.1.len()
                .cmp(&a.1.len())
                .then_with(|| dex_natural_sort_key(&a.0).cmp(&dex_natural_sort_key(&b.0)))
        });

        let sources_root = opts.output_dir.join("sources");
        let smali_root = opts.output_dir.join("smali");
        if opts.export_java {
            let _ = fs::create_dir_all(&sources_root);
        }
        if opts.export_gradle {
            let _ = fs::create_dir_all(gradle_java_root);
        }
        if opts.export_smali {
            let _ = fs::create_dir_all(&smali_root);
        }

        // Deduplicate package strings FIRST (~10k unique packages instead of 200k PathBufs)
        // then pre-create directories in parallel across Rayon workers.
        let mut unique_pkgs: HashSet<&str> = HashSet::with_capacity(4096);
        let mut unique_smali_pkgs: HashSet<(String, Option<&str>)> = HashSet::new();
        for (dex_member, targets) in &dex_groups {
            let dex_dir_name = sanitize_filename_segment(
                &dex_member
                    .trim_end_matches(".dex")
                    .replace(['/', '\\', '!'], "_"),
            );
            for (_, class_name) in targets {
                let pkg = class_name.rsplit_once('.').map(|(p, _)| p);
                if let Some(p) = pkg {
                    if opts.export_java || opts.export_gradle {
                        unique_pkgs.insert(p);
                    }
                    if opts.export_smali {
                        unique_smali_pkgs.insert((dex_dir_name.clone(), Some(p)));
                    }
                } else if opts.export_smali {
                    unique_smali_pkgs.insert((dex_dir_name.clone(), None));
                }
            }
        }
        let mut unique_pkg_dirs: HashSet<PathBuf> =
            HashSet::with_capacity(unique_pkgs.len() + unique_smali_pkgs.len());
        for pkg in unique_pkgs {
            let mut pkg_rel = PathBuf::new();
            for seg in pkg.split('.') {
                pkg_rel.push(sanitize_filename_segment(seg));
            }
            if !pkg_rel.as_os_str().is_empty() {
                if opts.export_java {
                    unique_pkg_dirs.insert(sources_root.join(&pkg_rel));
                }
                if opts.export_gradle {
                    unique_pkg_dirs.insert(gradle_java_root.join(&pkg_rel));
                }
            }
        }
        for (dex_dir_name, pkg_opt) in unique_smali_pkgs {
            let mut dir = smali_root.join(dex_dir_name);
            if let Some(pkg) = pkg_opt {
                for seg in pkg.split('.') {
                    dir.push(sanitize_filename_segment(seg));
                }
            }
            unique_pkg_dirs.insert(dir);
        }
        precreate_dirs(unique_pkg_dirs);

        let code_label = match (want_java, opts.export_smali) {
            (true, true) => "正在并行导出 Java 伪代码与 Smali",
            (true, false) => "正在并行反编译 Java 伪代码",
            (false, true) => "正在并行反汇编 Dalvik Smali",
            (false, false) => "正在处理代码",
        };
        progress.emit(
            "code",
            format!("{code_label} (共 {total_target_classes} 类 / {} 个 DEX)…", dex_groups.len()),
            0,
            total_target_classes,
            progress.pct_in(w_extra + w_res, w_code, 0, total_target_classes),
            true,
        );

        let budget = DecompileBudget {
            max_blocks: 1024,
            max_insns: 8192,
            max_ms: 500,
        };
        let engine_opts = EngineDecompileOptions {
            strip_boilerplate: true,
            fold_coroutines: opts.fold_coroutines,
        };
        let processed_classes = AtomicUsize::new(0);
        let dex_gaps: Mutex<Vec<CoverageGap>> = Mutex::new(Vec::new());
        let collected_dex_stats: Mutex<Vec<DexExportStats>> =
            Mutex::new(Vec::with_capacity(dex_groups.len()));

        // Run all DEX groups on the global Rayon work-stealing pool without inter-chunk barriers
        // and read DEX buffers uncached so buffers drop immediately after each DEX completes.
        dex_groups.par_iter().for_each(|(dex_member, targets)| {
            let dex_expected = targets.len();
            let dex_java_ok = AtomicUsize::new(0);
            let dex_java_fb = AtomicUsize::new(0);
            let dex_smali_ok = AtomicUsize::new(0);
            let dex_failed = AtomicUsize::new(0);

            let Ok((bytes, _)) = session
                .archive
                .read_entry_by_name(dex_member, session.read_limits)
            else {
                failed_classes.fetch_add(dex_expected, Ordering::Relaxed);
                processed_classes.fetch_add(dex_expected, Ordering::Relaxed);
                if let Ok(mut g) = dex_gaps.lock() {
                    g.push(CoverageGap {
                        location: format!("file:{dex_member}"),
                        kind: "export_dex_read_failed".into(),
                        message: format!("failed reading {dex_member} during export"),
                        hint: "Skipped classes in this DEX".into(),
                    });
                }
                if let Ok(mut st) = collected_dex_stats.lock() {
                    st.push(DexExportStats {
                        dex: dex_member.clone(),
                        expected_classes: dex_expected,
                        java_exported: 0,
                        java_fallbacks: 0,
                        smali_exported: 0,
                        failed_classes: dex_expected,
                    });
                }
                return;
            };
            let Ok(dex) = DexFile::parse(&bytes) else {
                failed_classes.fetch_add(dex_expected, Ordering::Relaxed);
                processed_classes.fetch_add(dex_expected, Ordering::Relaxed);
                if let Ok(mut g) = dex_gaps.lock() {
                    g.push(CoverageGap {
                        location: format!("file:{dex_member}"),
                        kind: "export_dex_parse_failed".into(),
                        message: format!("failed parsing {dex_member} during export"),
                        hint: "Skipped classes in this DEX".into(),
                    });
                }
                if let Ok(mut st) = collected_dex_stats.lock() {
                    st.push(DexExportStats {
                        dex: dex_member.clone(),
                        expected_classes: dex_expected,
                        java_exported: 0,
                        java_fallbacks: 0,
                        smali_exported: 0,
                        failed_classes: dex_expected,
                    });
                }
                return;
            };
            let dex_dir_name = sanitize_filename_segment(
                &dex_member
                    .trim_end_matches(".dex")
                    .replace(['/', '\\', '!'], "_"),
            );

            // Optional `--merge-inner`: group direct inner/lambda classes into their outer class
            // (matching `fe dec` output structure) while keeping Smali 1:1 per class.
            let mut inner_by_outer: std::collections::HashMap<&str, Vec<(u32, &str)>> =
                std::collections::HashMap::new();
            let mut merged_inner_set: HashSet<&str> = HashSet::new();
            if opts.merge_inner_classes && want_java {
                let outer_set: HashSet<&str> = targets
                    .iter()
                    .filter(|(_, n)| !n.contains('$'))
                    .map(|(_, n)| n.as_str())
                    .collect();
                for (cidx, cname) in targets {
                    if let Some((outer, suffix)) = cname.split_once('$')
                        && outer_set.contains(outer)
                        && (!suffix.contains('$')
                            || suffix.starts_with("$ExternalSyntheticLambda")
                            || suffix.starts_with("-Lambda$"))
                    {
                        let list = inner_by_outer.entry(outer).or_default();
                        if list.len() < 32 {
                            list.push((*cidx, cname.as_str()));
                            merged_inner_set.insert(cname.as_str());
                        }
                    }
                }
                for list in inner_by_outer.values_mut() {
                    list.sort_by(|a, b| a.1.cmp(b.1));
                }
            }

            targets.par_iter().for_each(|(class_idx, class_name)| {
                let Ok(outline) = dex.class_outline(*class_idx) else {
                    failed_classes.fetch_add(1, Ordering::Relaxed);
                    dex_failed.fetch_add(1, Ordering::Relaxed);
                    processed_classes.fetch_add(1, Ordering::Relaxed);
                    return;
                };

                let skip_standalone_java =
                    opts.merge_inner_classes && merged_inner_set.contains(class_name.as_str());

                if want_java && !skip_standalone_java {
                    let mut dec = decompile_class_with_full_options(
                        &dex,
                        &outline,
                        None,
                        budget,
                        &renames,
                        &comments,
                        engine_opts,
                        |rid| res_table.and_then(|t| t.resolve_display(rid)),
                    );
                    if let Some(inners) = inner_by_outer.get(class_name.as_str()) {
                        let mut merged_inners = String::new();
                        for &(inner_idx, _inner_name) in inners {
                            if let Ok(inner_outline) = dex.class_outline(inner_idx) {
                                let inner_dec = decompile_class_with_full_options(
                                    &dex,
                                    &inner_outline,
                                    None,
                                    budget,
                                    &renames,
                                    &comments,
                                    engine_opts,
                                    |rid| res_table.and_then(|t| t.resolve_display(rid)),
                                );
                                if inner_dec.any_fallback {
                                    dec.any_fallback = true;
                                }
                                if !inner_dec.any_fallback
                                    && let Some(inlined) =
                                        decompiler::try_inline_anonymous_class(
                                            &dec.source_code,
                                            &inner_outline,
                                            &inner_dec.source_code,
                                        )
                                {
                                    dec.source_code = inlined;
                                    continue;
                                }
                                let body = strip_pkg_and_imports_for_merge(&inner_dec.source_code);
                                if !body.is_empty() {
                                    merged_inners.push_str("\n    // --- Inner class ---\n");
                                    for line in body.lines() {
                                        if line.is_empty() {
                                            merged_inners.push('\n');
                                        } else {
                                            merged_inners.push_str("    ");
                                            merged_inners.push_str(line);
                                            merged_inners.push('\n');
                                        }
                                    }
                                }
                            }
                        }
                        if !merged_inners.is_empty()
                            && let Some(pos) = dec.source_code.rfind("\n}\n")
                        {
                            dec.source_code.insert_str(pos + 1, &merged_inners);
                        }
                    }
                    if let Some(rel) = safe_class_rel_path(class_name, "java") {
                        let mut wrote_any = false;
                        let src_dest = sources_root.join(&rel);
                        let mut wrote_src = false;
                        if opts.export_java
                            && write_file_fast(&src_dest, dec.source_code.as_bytes()).is_ok()
                        {
                            wrote_any = true;
                            wrote_src = true;
                        }
                        if opts.export_gradle {
                            let gdest = gradle_java_root.join(&rel);
                            let ok = if wrote_src {
                                write_or_hardlink_fast(
                                    &src_dest,
                                    &gdest,
                                    dec.source_code.as_bytes(),
                                )
                                .is_ok()
                            } else {
                                write_file_fast(&gdest, dec.source_code.as_bytes()).is_ok()
                            };
                            if ok {
                                wrote_any = true;
                            }
                        }
                        if wrote_any {
                            let merged_inc = inner_by_outer
                                .get(class_name.as_str())
                                .map(|v| v.len())
                                .unwrap_or(0);
                            let inc = 1 + merged_inc;
                            java_count.fetch_add(inc, Ordering::Relaxed);
                            dex_java_ok.fetch_add(inc, Ordering::Relaxed);
                            if dec.any_fallback {
                                fallback_count.fetch_add(1, Ordering::Relaxed);
                                dex_java_fb.fetch_add(1, Ordering::Relaxed);
                            }
                        } else {
                            failed_classes.fetch_add(1, Ordering::Relaxed);
                            dex_failed.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }

                if opts.export_smali {
                    let smali_buf = dex.render_class_smali(&outline, |rid| {
                        res_table.and_then(|t| t.resolve_display(rid))
                    });
                    if let Some(rel) = safe_class_rel_path(class_name, "smali")
                        && write_file_fast(
                            &smali_root.join(&dex_dir_name).join(rel),
                            smali_buf.as_bytes(),
                        )
                        .is_ok()
                    {
                        smali_count.fetch_add(1, Ordering::Relaxed);
                        dex_smali_ok.fetch_add(1, Ordering::Relaxed);
                    }
                }

                let done = processed_classes.fetch_add(1, Ordering::Relaxed) + 1;
                if (done & 127) == 0 || done == total_target_classes {
                    progress.emit(
                        "code",
                        format!("{code_label} ({done}/{total_target_classes})"),
                        done,
                        total_target_classes,
                        progress.pct_in(w_extra + w_res, w_code, done, total_target_classes),
                        done == total_target_classes,
                    );
                }
            });

            if let Ok(mut st) = collected_dex_stats.lock() {
                st.push(DexExportStats {
                    dex: dex_member.clone(),
                    expected_classes: dex_expected,
                    java_exported: dex_java_ok.load(Ordering::Relaxed),
                    java_fallbacks: dex_java_fb.load(Ordering::Relaxed),
                    smali_exported: dex_smali_ok.load(Ordering::Relaxed),
                    failed_classes: dex_failed.load(Ordering::Relaxed),
                });
            }
        });

        if let Ok(mut g) = dex_gaps.into_inner() {
            coverage_gaps.append(&mut g);
        }
        if let Ok(mut st) = collected_dex_stats.into_inner() {
            st.sort_by(|a, b| dex_natural_sort_key(&a.dex).cmp(&dex_natural_sort_key(&b.dex)));
            per_dex_stats = st;
        }
    }

    CodeExportStats {
        java_classes_exported: java_count.load(Ordering::Relaxed),
        java_fallback_classes: fallback_count.load(Ordering::Relaxed),
        smali_classes_exported: smali_count.load(Ordering::Relaxed),
        failed_classes: failed_classes.load(Ordering::Relaxed),
        per_dex: per_dex_stats,
    }
}

fn dex_natural_sort_key(name: &str) -> (u32, &str) {
    let stem = name.strip_suffix(".dex").unwrap_or(name);
    if stem == "classes" {
        return (1, name);
    }
    if let Some(num) = stem.strip_prefix("classes").and_then(|s| s.parse::<u32>().ok()) {
        return (num, name);
    }
    (u32::MAX, name)
}

fn strip_pkg_and_imports_for_merge(src: &str) -> String {
    let mut out = String::new();
    let mut in_header = true;
    for line in src.lines() {
        if in_header {
            let trimmed = line.trim();
            if trimmed.is_empty()
                || trimmed.starts_with("package ")
                || trimmed.starts_with("import ")
            {
                continue;
            }
            in_header = false;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}


