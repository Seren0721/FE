//! `apkanalyzer`-grade APK size, composition, ABI, Top-N largest files, and DEX 65K reference-limit analyzer.

use crate::{ApkSession, QueryStats, ResponseEnvelope, SCHEMA_VERSION};
use serde::Serialize;
use std::collections::BTreeMap;
use std::time::Instant;

#[derive(Debug, Clone, Serialize)]
pub struct SizeCategoryItem {
    pub id: String,
    pub label: String,
    pub file_count: usize,
    pub raw_bytes: u64,
    pub compressed_bytes: u64,
    pub share_percent: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AbiSizeItem {
    pub abi: String,
    pub lib_count: usize,
    pub raw_bytes: u64,
    pub compressed_bytes: u64,
    pub share_percent: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DexLimitItem {
    pub member: String,
    pub version: String,
    pub class_count: u32,
    pub method_id_count: u32,
    pub method_limit_percent: f64,
    pub string_id_count: u32,
    pub raw_bytes: u64,
    pub compressed_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct LargeFileEntry {
    pub path: String,
    pub category: String,
    pub raw_bytes: u64,
    pub compressed_bytes: u64,
    pub share_percent: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApkSizeReport {
    pub file_size: u64,
    pub total_raw_bytes: u64,
    pub total_compressed_bytes: u64,
    pub entry_count: usize,
    pub categories: Vec<SizeCategoryItem>,
    pub abi_breakdown: Vec<AbiSizeItem>,
    pub dex_limits: Vec<DexLimitItem>,
    pub largest_files: Vec<LargeFileEntry>,
}

impl ApkSession {
    /// Computes an `apkanalyzer`-grade size & composition breakdown (categories, per-ABI native
    /// footprint, per-DEX 65,536 method-ID utilization, and Top 40 largest entries).
    pub fn analyze_size(&self) -> ResponseEnvelope<ApkSizeReport> {
        let started = Instant::now();
        let file_size = self.archive.file_size();

        let mut total_raw = 0u64;
        let mut total_comp = 0u64;
        let mut entry_count = 0usize;

        struct CatAcc {
            label: &'static str,
            count: usize,
            raw: u64,
            comp: u64,
        }
        let mut cats: BTreeMap<&'static str, CatAcc> = BTreeMap::new();
        for (id, label) in [
            ("dex", "DEX 字节码 (classes*.dex)"),
            ("lib", "Native 原生库 (lib/*.so)"),
            ("res", "资源文件 (res/)"),
            ("assets", "Assets 资产 (assets/)"),
            ("arsc", "资源索引表 (resources.arsc/.pb)"),
            ("manifest", "应用清单 (AndroidManifest.xml)"),
            ("meta_inf", "签名与元数据 (META-INF/)"),
            ("other", "其他文件"),
        ] {
            cats.insert(
                id,
                CatAcc {
                    label,
                    count: 0,
                    raw: 0,
                    comp: 0,
                },
            );
        }

        let mut abi_map: BTreeMap<String, (usize, u64, u64)> = BTreeMap::new();
        let mut all_files: Vec<(String, &'static str, u64, u64)> = Vec::new();

        for e in self.archive.entries() {
            if e.is_dir() {
                continue;
            }
            entry_count += 1;
            let raw = e.uncompressed_size;
            let comp = e.compressed_size;
            total_raw = total_raw.saturating_add(raw);
            total_comp = total_comp.saturating_add(comp);

            let cat = classify_entry_category(&e.name);
            if let Some(acc) = cats.get_mut(cat) {
                acc.count += 1;
                acc.raw = acc.raw.saturating_add(raw);
                acc.comp = acc.comp.saturating_add(comp);
            }

            if let Some(rest) = e.name.strip_prefix("lib/")
                && let Some((abi, file)) = rest.split_once('/')
                && file.ends_with(".so")
            {
                let rec = abi_map.entry(abi.to_string()).or_insert((0, 0, 0));
                rec.0 += 1;
                rec.1 = rec.1.saturating_add(raw);
                rec.2 = rec.2.saturating_add(comp);
            }

            all_files.push((e.name.clone(), cat, raw, comp));
        }

        let denom = file_size.max(total_comp).max(1) as f64;

        let mut categories: Vec<SizeCategoryItem> = cats
            .into_iter()
            .filter(|(_, acc)| acc.count > 0)
            .map(|(id, acc)| SizeCategoryItem {
                id: id.to_string(),
                label: acc.label.to_string(),
                file_count: acc.count,
                raw_bytes: acc.raw,
                compressed_bytes: acc.comp,
                share_percent: ((acc.comp as f64 / denom) * 1000.0).round() / 10.0,
            })
            .collect();
        categories.sort_by_key(|c| std::cmp::Reverse(c.compressed_bytes));

        let mut abi_breakdown: Vec<AbiSizeItem> = abi_map
            .into_iter()
            .map(
                |(abi, (lib_count, raw_bytes, compressed_bytes))| AbiSizeItem {
                    abi,
                    lib_count,
                    raw_bytes,
                    compressed_bytes,
                    share_percent: ((compressed_bytes as f64 / denom) * 1000.0).round() / 10.0,
                },
            )
            .collect();
        abi_breakdown.sort_by_key(|a| std::cmp::Reverse(a.compressed_bytes));

        let fast = self.ensure_fast_dex_index();
        let dex_limits: Vec<DexLimitItem> = fast
            .dex_files
            .iter()
            .map(|d| DexLimitItem {
                member: d.member.clone(),
                version: d.version.clone(),
                class_count: d.class_count,
                method_id_count: d.method_id_count,
                method_limit_percent: ((d.method_id_count as f64 / 65536.0) * 1000.0).round()
                    / 10.0,
                string_id_count: d.string_id_count,
                raw_bytes: d.uncompressed_size,
                compressed_bytes: d.compressed_size,
            })
            .collect();

        all_files.sort_by_key(|f| std::cmp::Reverse(f.3));
        let largest_files: Vec<LargeFileEntry> = all_files
            .into_iter()
            .take(40)
            .map(|(path, cat, raw_bytes, compressed_bytes)| LargeFileEntry {
                path,
                category: cat.to_string(),
                raw_bytes,
                compressed_bytes,
                share_percent: ((compressed_bytes as f64 / denom) * 1000.0).round() / 10.0,
            })
            .collect();

        ResponseEnvelope {
            schema_version: SCHEMA_VERSION,
            command: "size".into(),
            apk_sha256: self.archive.sha256().to_string(),
            partial: false,
            next_cursor: None,
            full_result_path: None,
            data: ApkSizeReport {
                file_size,
                total_raw_bytes: total_raw,
                total_compressed_bytes: total_comp,
                entry_count,
                categories,
                abi_breakdown,
                dex_limits,
                largest_files,
            },
            anomalies: self.base_anomalies(),
            coverage_gaps: Vec::new(),
            stats: QueryStats {
                elapsed_ms: started.elapsed().as_millis() as u64,
                cache_hit: false,
            },
        }
    }
}

fn classify_entry_category(name: &str) -> &'static str {
    if name == "AndroidManifest.xml" {
        "manifest"
    } else if name == "resources.arsc" || name == "resources.pb" {
        "arsc"
    } else if name.starts_with("classes") && name.ends_with(".dex") && !name.contains('/') {
        "dex"
    } else if name.starts_with("lib/") {
        "lib"
    } else if name.starts_with("res/") || name.starts_with("r/") {
        "res"
    } else if name.starts_with("assets/") {
        "assets"
    } else if name.starts_with("META-INF/") {
        "meta_inf"
    } else {
        "other"
    }
}
