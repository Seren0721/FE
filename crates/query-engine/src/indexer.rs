//! Tier 1 Rayon parallel streaming indexer.
//!
//! Scans each DEX member concurrently on worker threads without allocating IR/AST objects,
//! extracts classes, methods, fields, deduplicated string literals, and linear bytecode XRefs,
//! plus ARSC resources and native ELF JNI bindings/strings, then commits atomically to `index.db`.

use crate::{Anomaly, ApkSession, CoverageGap, QueryError};
use dex_core::DexFile;
use elf_meta::{extract_elf_strings, parse_elf};
use rayon::prelude::*;
use std::collections::HashSet;
use workspace_db::{FtsDocument, IndexStreamMeta, IndexedXRef, WorkspaceDb};

struct DexScanChunk {
    class_count: usize,
    xrefs: Vec<IndexedXRef>,
    fts_docs: Vec<FtsDocument>,
    anomalies: Vec<Anomaly>,
    gaps: Vec<CoverageGap>,
}

impl ApkSession {
    /// Opens the per-APK SHA-256 `WorkspaceDb` and runs the Tier 1 parallel indexer if cold.
    /// Uses Scheme A lean indexing by default (call + jni + class/interface/field type_ref + lean FTS),
    /// shrinking disk footprint by ~70%, and automatically prunes expired (>=14d) / over-quota indexes.
    pub fn ensure_indexed(
        &self,
    ) -> Result<(WorkspaceDb, bool, Vec<Anomaly>, Vec<CoverageGap>), QueryError> {
        let full = std::env::var("FE_FULL_INDEX")
            .ok()
            .is_some_and(|v| matches!(v.as_str(), "1" | "true" | "yes"));
        self.ensure_indexed_with_mode(full)
    }

    pub fn ensure_indexed_with_mode(
        &self,
        full_mode: bool,
    ) -> Result<(WorkspaceDb, bool, Vec<Anomaly>, Vec<CoverageGap>), QueryError> {
        let sha = self.archive.sha256();
        let (ttl_days, max_mb) = crate::configured_cache_policy();

        // Fast warm-cache hit without recreating or bloating anything
        if let Ok(Some(db)) = WorkspaceDb::open_existing(&self.cache_dir, sha)
            && db
                .is_indexed(sha)
                .map_err(|e| QueryError::Internal(format!("workspace db check failed: {e}")))?
            && (!full_mode || db.index_mode().as_deref() == Some("full"))
        {
            db.touch_last_accessed();
            // Lightweight automatic background-safe prune of other APKs >= 14 days idle
            let _ = workspace_db::prune_cached_workspaces(&self.cache_dir, ttl_days, max_mb, Some(sha));
            return Ok((db, true, Vec::new(), Vec::new()));
        }

        // Automatically prune expired (>=14d unused) and over-quota indexes before writing a new one
        let _ = workspace_db::prune_cached_workspaces(&self.cache_dir, ttl_days, max_mb, Some(sha));

        let mut db = WorkspaceDb::open(&self.cache_dir, sha)
            .map_err(|e| QueryError::Internal(format!("workspace db open failed: {e}")))?;

        let mut anomalies = Vec::new();
        let mut coverage_gaps = Vec::new();
        let dex_entries = self.archive.all_dex_entries();

        if dex_entries.is_empty() {
            coverage_gaps.push(CoverageGap {
                location: "apk:dex".into(),
                kind: "no_standard_dex_found".into(),
                message: "APK contains no root classes*.dex or embedded plugin DEX entries; index contains 0 DEX classes"
                    .into(),
                hint: "Check packed DEX loaders or split APK siblings".into(),
            });
        }

        let manifest_opt = self
            .load_manifest_internal(&mut anomalies, &mut coverage_gaps)
            .map(|(m, _)| m);
        let cached_arsc = self.get_cached_arsc();
        anomalies.extend(cached_arsc.anomalies.iter().cloned());
        coverage_gaps.extend(cached_arsc.gaps.iter().cloned());

        let apk_package = manifest_opt.as_ref().map(|m| m.package.clone());
        let apk_app_name = manifest_opt.as_ref().and_then(|m| {
            m.application
                .label
                .as_deref()
                .and_then(|l| crate::resolve_ref_label(l, cached_arsc.table.as_deref()))
                .or_else(|| m.application.label.clone())
        });

        let mut writer = db
            .begin_index_stream()
            .map_err(|e| QueryError::Internal(format!("workspace db stream init failed: {e}")))?;

        // Tier 1 Streaming Parallel Scan across DEX files in bounded 2-DEX windows:
        // scans at most 2 DEX files concurrently, flushes directly into SQLite, and immediately
        // frees raw DEX bytes + XRef/FTS vectors so peak RSS stays bounded (~400 MB vs 3+ GB).
        // Deduplicate string literals globally via 64-bit hashes so repeated strings across
        // 20+ MultiDEX / plugin shards are indexed only once in FTS5.
        let mut total_class_count: usize = 0;
        let mut global_seen_strings: HashSet<u64> = HashSet::new();
        for window in dex_entries.chunks(2) {
            let dex_results: Vec<DexScanChunk> = window
                .par_iter()
                .map(|entry| scan_single_dex(self, &entry.name, full_mode))
                .collect();
            for chunk in dex_results {
                total_class_count += chunk.class_count;
                anomalies.extend(chunk.anomalies);
                coverage_gaps.extend(chunk.gaps);
                let dedup_docs: Vec<FtsDocument> = chunk
                    .fts_docs
                    .into_iter()
                    .filter(|doc| {
                        if doc.scope != "strings" {
                            return true;
                        }
                        use std::hash::{Hash, Hasher};
                        let mut h = std::collections::hash_map::DefaultHasher::new();
                        doc.body.hash(&mut h);
                        global_seen_strings.insert(h.finish())
                    })
                    .collect();
                writer
                    .push_chunk(&chunk.xrefs, &dedup_docs)
                    .map_err(|e| QueryError::Internal(format!("workspace db write failed: {e}")))?;
            }
        }

        // Index Manifest components/permissions + ARSC resources into FTS
        {
            let mut meta_docs = Vec::new();
            if let Some(ref manifest) = manifest_opt {
                meta_docs.push(FtsDocument {
                    scope: "manifest".into(),
                    canonical_id: "file:AndroidManifest.xml".into(),
                    title: manifest.package.clone(),
                    body: format!(
                        "{} {}",
                        manifest.permissions.join(" "),
                        manifest
                            .deep_links
                            .iter()
                            .map(|d| d.uri.as_str())
                            .collect::<Vec<_>>()
                            .join(" ")
                    ),
                });
            }
            if let Some(arsc) = cached_arsc.table.as_deref() {
                for entry in arsc.entries.values() {
                    let vals: Vec<&str> = entry.values.iter().map(|v| v.display.as_str()).collect();
                    meta_docs.push(FtsDocument {
                        scope: "resources".into(),
                        canonical_id: entry.canonical_id.clone(),
                        title: format!("@{}", entry.full_name),
                        body: vals.join(" "),
                    });
                }
            }
            if !meta_docs.is_empty() {
                writer
                    .push_chunk(&[], &meta_docs)
                    .map_err(|e| QueryError::Internal(format!("workspace db write failed: {e}")))?;
            }
        }

        // Index Native ELF JNI bindings & strings in bounded 8-library parallel windows (primary ABI only)
        let native_entries = self.archive.native_lib_entries();
        let preferred_abi: Option<&str> = if native_entries
            .iter()
            .any(|e| e.name.starts_with("lib/arm64-v8a/"))
        {
            Some("lib/arm64-v8a/")
        } else {
            native_entries
                .first()
                .and_then(|e| e.name.strip_prefix("lib/"))
                .and_then(|rest| rest.find('/').map(|i| &native_entries[0].name[..4 + i + 1]))
        };
        let filtered_natives: Vec<_> = native_entries
            .into_iter()
            .filter(|e| preferred_abi.is_none_or(|p| e.name.starts_with(p)))
            .collect();

        for lib_window in filtered_natives.chunks(8) {
            let native_chunks: Vec<(Vec<IndexedXRef>, Vec<FtsDocument>, Vec<Anomaly>)> = lib_window
                .par_iter()
                .map(|lib| {
                    let mut xrefs = Vec::new();
                    let mut docs = Vec::new();
                    let mut anoms = Vec::new();
                    if let Ok((raw, read_anoms)) = self.archive.read_entry(lib, self.read_limits) {
                        anoms.extend(read_anoms.iter().map(Anomaly::from));
                        if let Ok(meta) = parse_elf(&raw) {
                            for jni in &meta.jni_bindings {
                                let native_id = format!("so:{}!{}", lib.name, jni.symbol);
                                xrefs.push(IndexedXRef {
                                    from_id: native_id.clone(),
                                    to_id: jni.canonical_class_id.clone(),
                                    kind: "jni".into(),
                                    dex: lib.name.clone(),
                                    pc: 0,
                                });
                                docs.push(FtsDocument {
                                    scope: "native".into(),
                                    canonical_id: native_id,
                                    title: jni.symbol.clone(),
                                    body: format!(
                                        "{} {}#{}",
                                        lib.name, jni.class_name, jni.method_name
                                    ),
                                });
                            }
                            if raw.len() <= 8 * 1024 * 1024 {
                                for s in extract_elf_strings(&raw, 8, 120) {
                                    docs.push(FtsDocument {
                                        scope: "native".into(),
                                        canonical_id: format!("file:{}@0x{:x}", lib.name, s.offset),
                                        title: lib.name.clone(),
                                        body: s.value,
                                    });
                                }
                            }
                        }
                    }
                    (xrefs, docs, anoms)
                })
                .collect();

            for (xrefs, docs, anoms) in native_chunks {
                anomalies.extend(anoms);
                writer
                    .push_chunk(&xrefs, &docs)
                    .map_err(|e| QueryError::Internal(format!("workspace db write failed: {e}")))?;
            }
        }

        writer
            .finish(&IndexStreamMeta {
                apk_sha256: sha.to_string(),
                apk_size: self.archive.file_size(),
                apk_package,
                apk_app_name,
                index_mode: if full_mode { "full" } else { "lean" }.into(),
                class_count: total_class_count,
            })
            .map_err(|e| QueryError::Internal(format!("workspace db commit failed: {e}")))?;
        db.finalize_index_pragmas();

        // Post-write quota enforcement (in case this new index pushed total over max_mb)
        let _ = workspace_db::prune_cached_workspaces(&self.cache_dir, ttl_days, max_mb, Some(sha));

        Ok((db, false, anomalies, coverage_gaps))
    }
}

fn scan_single_dex(session: &ApkSession, member: &str, full_mode: bool) -> DexScanChunk {
    let mut chunk = DexScanChunk {
        class_count: 0,
        xrefs: Vec::new(),
        fts_docs: Vec::new(),
        anomalies: Vec::new(),
        gaps: Vec::new(),
    };

    // Read DEX bytes without populating `session.dex_cache`, so decompressed buffers are
    // freed immediately after this chunk finishes scanning.
    let (bytes, read_anoms) = match session.archive.read_entry_by_name(member, session.read_limits) {
        Ok((cow, anoms)) => (cow, anoms.iter().map(Anomaly::from).collect::<Vec<_>>()),
        Err(err) => {
            chunk.gaps.push(CoverageGap {
                location: format!("file:{member}"),
                kind: "dex_read_failed".into(),
                message: format!("failed reading {member}: {err}"),
                hint: "DEX could not be indexed".into(),
            });
            return chunk;
        }
    };
    chunk.anomalies.extend(read_anoms);

    let dex = match DexFile::parse(&bytes) {
        Ok(d) => d,
        Err(err) => {
            chunk.gaps.push(CoverageGap {
                location: format!("file:{member}"),
                kind: "dex_parse_failed".into(),
                message: format!("failed parsing {member}: {err}"),
                hint: "DEX could not be indexed".into(),
            });
            return chunk;
        }
    };
    chunk.class_count = dex.class_count() as usize;
    chunk
        .anomalies
        .extend(dex.anomalies().iter().map(|a| Anomaly::from_dex(member, a)));

    // Scheme A Lean FTS: index classes (including super_class & interfaces!) cleanly using fast `class_summary`
    // without duplicating 530k fields + 640k 3x-redundant method rows into FTS5 (~300 MB saved!).
    // `methods` and `fields` queries are answered directly from `symbols` table in `workspace-db`!
    for idx in 0..dex.class_count() {
        let Ok(summary) = dex.class_summary(idx) else {
            continue;
        };
        let is_android_r = summary.name.contains(".R$") || summary.name.ends_with(".R");
        if is_android_r {
            continue;
        }
        let sup = summary
            .super_class
            .as_deref()
            .filter(|&s| s != "java.lang.Object")
            .unwrap_or("");
        chunk.fts_docs.push(FtsDocument {
            scope: "classes".into(),
            canonical_id: summary.canonical_id,
            title: summary.name,
            body: if summary.interfaces.is_empty() {
                sup.to_string()
            } else if sup.is_empty() {
                summary.interfaces.join(" ")
            } else {
                format!("{sup} {}", summary.interfaces.join(" "))
            },
        });
    }

    // Linear Tier 1 bytecode XRef scan:
    // - Lean (default): class `extends`/`implements`/field `type_ref` + method `call` edges (~70% smaller!)
    // - Full (`--full`): also `field_read`, `field_write`, `string_ref`, `res_ref`, in-method `type_ref`
    for xr in dex.scan_xrefs_with_mode(full_mode) {
        chunk.xrefs.push(IndexedXRef {
            from_id: xr.from_method_id,
            to_id: xr.to_id,
            kind: xr.kind.as_str().to_string(),
            dex: member.to_string(),
            pc: xr.pc,
        });
    }

    // Index deduplicated user string literals directly from `string_ids` (skipping internal type/proto
    // descriptors and avoiding bloating `symbols` with hundreds of thousands of `string:...` rows!).
    let meta_mask = dex.metadata_string_mask();
    let mut seen_strings: HashSet<String> = HashSet::new();
    for sidx in 0..dex.header().string_ids_size {
        if meta_mask.get(sidx as usize).copied().unwrap_or(false) {
            continue;
        }
        let Ok(lit) = dex.get_string(sidx) else {
            continue;
        };
        if lit.len() < 4 || lit.len() > 240 {
            continue;
        }
        if lit.bytes().any(|b| b < 0x20 && !matches!(b, b'\n' | b'\r' | b'\t')) {
            continue;
        }
        if seen_strings.insert(lit.clone()) {
            let title: String = lit.chars().take(120).collect();
            chunk.fts_docs.push(FtsDocument {
                scope: "strings".into(),
                canonical_id: format!("file:{member}#str:{sidx}"),
                title,
                body: lit,
            });
        }
    }

    chunk
}
