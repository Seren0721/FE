//! Stage 2: Decoded `AndroidManifest.xml`, `resources.arsc`, `res/`, `assets/`, `META-INF/`, and Gradle scaffold.

use super::{
    ExportOptions, ProgressEmitter, precreate_dirs, sanitize_zip_rel_path, write_file_fast,
    write_or_hardlink_fast,
};
use crate::{Anomaly, ApkSession, CoverageGap};
use axml_arsc::{ManifestInfo, ResourceTable, decode_any_android_xml, render_xml_with_resolver};
use rayon::prelude::*;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Default)]
pub(super) struct ResourceExportStats {
    pub(super) decoded_xml_files: usize,
    pub(super) resource_files_exported: usize,
    pub(super) gradle_project_generated: bool,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn export_resources_stage<P: FnMut(super::ExportProgress) + Send>(
    session: &ApkSession,
    opts: &ExportOptions,
    want_resources: bool,
    w_extra: u64,
    w_res: u64,
    gradle_root: &Path,
    gradle_main: &Path,
    res_table: Option<&ResourceTable>,
    skipped_unsafe_paths: &AtomicUsize,
    anomalies: &mut Vec<Anomaly>,
    coverage_gaps: &mut Vec<CoverageGap>,
    progress: &ProgressEmitter<P>,
) -> ResourceExportStats {
    let decoded_xml_files = AtomicUsize::new(0);
    let resource_files_exported = AtomicUsize::new(0);
    let mut gradle_project_generated = false;

    if want_resources {
        let res_root = opts.output_dir.join("resources");
        if opts.export_resources {
            let _ = fs::create_dir_all(&res_root);
        }
        if opts.export_gradle {
            let _ = fs::create_dir_all(gradle_main);
        }

        progress.emit(
            "resources",
            "正在解码 Manifest 与静态资源…".into(),
            0,
            session.archive.entries().len(),
            progress.pct_in(w_extra, w_res, 0, 1),
            true,
        );

        let manifest_loaded = session.load_manifest_internal(anomalies, coverage_gaps);
        if let Some((ref info, ref doc)) = manifest_loaded {
            let xml = render_xml_with_resolver(doc, |id| {
                res_table.and_then(|t| t.resolve_xml_ref(id))
            });
            let mut wrote_man = false;
            if opts.export_resources
                && fs::write(res_root.join("AndroidManifest.xml"), xml.as_bytes()).is_ok()
            {
                wrote_man = true;
            }
            if opts.export_gradle
                && fs::write(gradle_main.join("AndroidManifest.xml"), xml.as_bytes()).is_ok()
            {
                wrote_man = true;
            }
            if wrote_man {
                decoded_xml_files.fetch_add(1, Ordering::Relaxed);
                resource_files_exported.fetch_add(1, Ordering::Relaxed);
            }
            if opts.export_gradle {
                write_gradle_project_files(gradle_root, Some(info));
                gradle_project_generated = true;
            }
        } else if opts.export_gradle {
            write_gradle_project_files(gradle_root, None);
            gradle_project_generated = true;
        }

        if let Some(table) = res_table {
            if opts.export_resources {
                let summary_entries: Vec<_> = table.entries.values().take(20000).collect();
                if let Ok(json_bytes) = serde_json::to_vec_pretty(&summary_entries) {
                    let _ = fs::write(res_root.join("resources-arsc.json"), json_bytes);
                }
            }
            let reconstructed: Vec<(PathBuf, String)> = table
                .reconstruct_values_xmls()
                .into_iter()
                .filter_map(|(rel_xml, content)| {
                    sanitize_zip_rel_path(&rel_xml).map(|p| (p, content))
                })
                .collect();
            let mut val_dirs: HashSet<PathBuf> = HashSet::new();
            for (safe_rel, _) in &reconstructed {
                if let Some(parent) = safe_rel.parent()
                    && !parent.as_os_str().is_empty()
                {
                    if opts.export_resources {
                        val_dirs.insert(res_root.join(parent));
                    }
                    if opts.export_gradle {
                        val_dirs.insert(gradle_main.join(parent));
                    }
                }
            }
            precreate_dirs(val_dirs);
            reconstructed.par_iter().for_each(|(safe_rel, content)| {
                let mut wrote = false;
                let res_dest = res_root.join(safe_rel);
                let mut wrote_res = false;
                if opts.export_resources
                    && write_file_fast(&res_dest, content.as_bytes()).is_ok()
                {
                    wrote = true;
                    wrote_res = true;
                }
                if opts.export_gradle {
                    let gdest = gradle_main.join(safe_rel);
                    let ok = if wrote_res {
                        write_or_hardlink_fast(&res_dest, &gdest, content.as_bytes()).is_ok()
                    } else {
                        write_file_fast(&gdest, content.as_bytes()).is_ok()
                    };
                    if ok {
                        wrote = true;
                    }
                }
                if wrote {
                    decoded_xml_files.fetch_add(1, Ordering::Relaxed);
                    resource_files_exported.fetch_add(1, Ordering::Relaxed);
                }
            });
        }

        let file_limits = apk_container::ReadLimits {
            max_uncompressed_bytes: 32 * 1024 * 1024,
            max_compression_ratio: 1000,
        };

        let mut res_targets: Vec<(&apk_container::ZipEntry, PathBuf, bool)> = Vec::new();
        let mut res_dirs: HashSet<PathBuf> = HashSet::new();
        for entry in session.archive.entries() {
            let name = entry.name.as_str();
            if name.ends_with('/')
                || name == "AndroidManifest.xml"
                || name == "resources.arsc"
                || name == "resources.pb"
                || (name.starts_with("classes")
                    && name.ends_with(".dex")
                    && !name.contains('/'))
                || name.starts_with("lib/")
            {
                continue;
            }
            let Some(rel) = sanitize_zip_rel_path(name) else {
                skipped_unsafe_paths.fetch_add(1, Ordering::Relaxed);
                continue;
            };
            let is_gradle_res_or_asset =
                name.starts_with("res/") || name.starts_with("assets/");
            if let Some(parent) = rel.parent()
                && !parent.as_os_str().is_empty()
            {
                if opts.export_resources {
                    res_dirs.insert(res_root.join(parent));
                }
                if opts.export_gradle && is_gradle_res_or_asset {
                    res_dirs.insert(gradle_main.join(parent));
                }
            }
            res_targets.push((entry, rel, is_gradle_res_or_asset));
        }
        precreate_dirs(res_dirs);

        let total_res = res_targets.len();
        let processed_res = AtomicUsize::new(0);

        res_targets
            .par_iter()
            .for_each(|(entry, rel, is_gradle_res_or_asset)| {
                let name = entry.name.as_str();
                let Ok((raw, _)) = session.archive.read_entry(entry, file_limits) else {
                    processed_res.fetch_add(1, Ordering::Relaxed);
                    return;
                };
                let is_xml_file = name.to_ascii_lowercase().ends_with(".xml");
                if ((raw.len() >= 2 && u16::from_le_bytes([raw[0], raw[1]]) == 0x0003)
                    || (is_xml_file && !raw.is_empty() && !raw.starts_with(b"<")))
                    && let Ok(doc) = decode_any_android_xml(&raw)
                {
                    let xml = render_xml_with_resolver(&doc, |id| {
                        res_table.and_then(|t| t.resolve_xml_ref(id))
                    });
                    let mut wrote = false;
                    let res_dest = res_root.join(rel);
                    let mut wrote_res = false;
                    if opts.export_resources
                        && write_file_fast(&res_dest, xml.as_bytes()).is_ok()
                    {
                        wrote = true;
                        wrote_res = true;
                    }
                    if opts.export_gradle && *is_gradle_res_or_asset {
                        let gdest = gradle_main.join(rel);
                        let ok = if wrote_res {
                            write_or_hardlink_fast(&res_dest, &gdest, xml.as_bytes()).is_ok()
                        } else {
                            write_file_fast(&gdest, xml.as_bytes()).is_ok()
                        };
                        if ok {
                            wrote = true;
                        }
                    }
                    if wrote {
                        decoded_xml_files.fetch_add(1, Ordering::Relaxed);
                        resource_files_exported.fetch_add(1, Ordering::Relaxed);
                    }
                } else {
                    let output_bytes: std::borrow::Cow<'_, [u8]> =
                        if name.to_ascii_lowercase().ends_with(".9.png")
                            && let Some(restored) = crate::ninepatch::restore_nine_patch_png(&raw)
                        {
                            std::borrow::Cow::Owned(restored)
                        } else {
                            std::borrow::Cow::Borrowed(&raw)
                        };
                    let mut wrote = false;
                    let res_dest = res_root.join(rel);
                    let mut wrote_res = false;
                    if opts.export_resources
                        && write_file_fast(&res_dest, output_bytes.as_ref()).is_ok()
                    {
                        wrote = true;
                        wrote_res = true;
                    }
                    if opts.export_gradle && *is_gradle_res_or_asset {
                        let gdest = gradle_main.join(rel);
                        let ok = if wrote_res {
                            write_or_hardlink_fast(&res_dest, &gdest, output_bytes.as_ref())
                                .is_ok()
                        } else {
                            write_file_fast(&gdest, output_bytes.as_ref()).is_ok()
                        };
                        if ok {
                            wrote = true;
                        }
                    }
                    if wrote {
                        resource_files_exported.fetch_add(1, Ordering::Relaxed);
                    }
                }

                let done = processed_res.fetch_add(1, Ordering::Relaxed) + 1;
                if (done & 255) == 0 || done == total_res {
                    progress.emit(
                        "resources",
                        format!("正在解码静态资源 ({done}/{total_res})"),
                        done,
                        total_res,
                        progress.pct_in(w_extra, w_res, done, total_res),
                        done == total_res,
                    );
                }
            });
    }

    ResourceExportStats {
        decoded_xml_files: decoded_xml_files.load(Ordering::Relaxed),
        resource_files_exported: resource_files_exported.load(Ordering::Relaxed),
        gradle_project_generated,
    }
}

fn write_gradle_project_files(gradle_root: &Path, manifest: Option<&ManifestInfo>) {
    let _ = fs::create_dir_all(gradle_root.join("app"));
    let pkg = manifest
        .map(|m| m.package.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("com.fe.exported");
    let min_sdk = manifest.and_then(|m| m.min_sdk).unwrap_or(24);
    let target_sdk = manifest.and_then(|m| m.target_sdk).unwrap_or(34);
    let compile_sdk = manifest
        .and_then(|m| m.compile_sdk)
        .unwrap_or(target_sdk.max(34));
    let version_code = manifest.and_then(|m| m.version_code).unwrap_or(1);
    let version_name = manifest
        .and_then(|m| m.version_name.as_deref())
        .unwrap_or("1.0");

    let settings = format!(
        "pluginManagement {{\n    repositories {{\n        google()\n        mavenCentral()\n        gradlePluginPortal()\n    }}\n}}\ndependencyResolutionManagement {{\n    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)\n    repositories {{\n        google()\n        mavenCentral()\n    }}\n}}\nrootProject.name = \"{pkg}\"\ninclude ':app'\n"
    );
    let root_build = "// Generated by FE static reverse engineering exporter\nplugins {\n    id 'com.android.application' version '8.5.0' apply false\n}\n";
    let props =
        "org.gradle.jvmargs=-Xmx2048m\nandroid.useAndroidX=true\nandroid.enableJetifier=true\n";
    let app_build = format!(
        "plugins {{\n    id 'com.android.application'\n}}\n\nandroid {{\n    namespace '{pkg}'\n    compileSdk {compile_sdk}\n\n    defaultConfig {{\n        applicationId '{pkg}'\n        minSdk {min_sdk}\n        targetSdk {target_sdk}\n        versionCode {version_code}\n        versionName '{version_name}'\n    }}\n\n    compileOptions {{\n        sourceCompatibility JavaVersion.VERSION_17\n        targetCompatibility JavaVersion.VERSION_17\n    }}\n}}\n"
    );

    let _ = fs::write(gradle_root.join("settings.gradle"), settings);
    let _ = fs::write(gradle_root.join("build.gradle"), root_build);
    let _ = fs::write(gradle_root.join("gradle.properties"), props);
    let _ = fs::write(gradle_root.join("app").join("build.gradle"), app_build);
}


