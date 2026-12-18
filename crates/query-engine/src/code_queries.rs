//! Code inspection, decompilation, Smali disassembly, DEX integrity, and native `.so` queries.

use crate::types::*;
use crate::{
    ApkSession, matches_package_prefix, normalize_selector_dotted, parse_class_or_method_selector,
};
use decompiler::{
    DecompileOptions as EngineDecompileOptions, DecompiledClass, ENGINE_VERSION,
    decompile_class_with_full_options,
};
use dex_core::{ClassOutline, ControlFlowGraph, DexFile};
use elf_meta::{
    NativeFunctionDisasm, NativeFunctionsReport, analyze_native_functions,
    disassemble_native_function, extract_elf_strings, parse_elf,
};
use std::collections::BTreeMap;
use std::time::Instant;

impl ApkSession {
    pub fn classes(
        &self,
        query: ClassesQuery,
    ) -> Result<ResponseEnvelope<ClassesPage>, QueryError> {
        let started = Instant::now();
        let cache_hit = self.fast_index.get().is_some();
        let fast = self.ensure_fast_dex_index();
        let mut anomalies = self.base_anomalies();
        anomalies.extend(fast.anomalies.iter().cloned());
        let coverage_gaps = fast.gaps.clone();

        let offset: usize = match &query.cursor {
            Some(c) => c.parse::<usize>().map_err(|_| {
                QueryError::InvalidArgument(format!("invalid pagination cursor '{c}'"))
            })?,
            None => 0,
        };
        let limit = if query.limit == 0 {
            100
        } else {
            query.limit.min(5000)
        };

        let pkg_filter = query.pkg.as_deref();
        let super_filter = query.super_class.as_deref();
        let dex_filter = query.dex.as_deref();
        let substr_filter = query
            .query
            .as_deref()
            .map(str::trim)
            .filter(|q| !q.is_empty())
            .map(str::to_lowercase);

        let mut total_matched = 0usize;
        let mut items: Vec<ClassListItem> = Vec::with_capacity(limit.min(256));
        let page_end_target = offset.saturating_add(limit);

        for entry in &fast.classes {
            let c = &entry.item;
            if let Some(df) = dex_filter
                && entry.dex != df
            {
                continue;
            }
            if let Some(pf) = pkg_filter
                && !matches_package_prefix(&c.name, pf)
            {
                continue;
            }
            if let Some(sf) = super_filter {
                let sf_clean = normalize_selector_dotted(sf);
                let dot_suffix = format!(".{sf_clean}");
                let matches_type = |t: &str| {
                    t == sf_clean
                        || t.ends_with(&dot_suffix)
                        || t.rsplit('.').next() == Some(sf_clean.as_str())
                };
                let ok = c.super_class.as_deref().is_some_and(matches_type)
                    || c.interfaces.iter().any(|i| matches_type(i));
                if !ok {
                    continue;
                }
            }
            if let Some(q) = &substr_filter
                && !c.name.to_lowercase().contains(q)
            {
                continue;
            }
            if total_matched >= offset && total_matched < page_end_target {
                items.push(c.clone());
            }
            total_matched += 1;
        }

        let page_end = offset.saturating_add(items.len());
        let next_cursor = (page_end < total_matched).then(|| page_end.to_string());
        let partial = next_cursor.is_some();

        Ok(ResponseEnvelope {
            schema_version: SCHEMA_VERSION,
            command: "classes".into(),
            apk_sha256: self.archive.sha256().to_string(),
            partial,
            next_cursor,
            full_result_path: None,
            data: ClassesPage {
                total_matched,
                offset,
                limit,
                items,
            },
            anomalies,
            coverage_gaps,
            stats: QueryStats {
                elapsed_ms: started.elapsed().as_millis() as u64,
                cache_hit,
            },
        })
    }

    /// Streams native `.so` libraries directly from APK (no disk extraction) to extract ELF metadata,
    /// hardening flags, exported/imported symbols, JNI static bindings, and printable strings.
    pub fn native(
        &self,
        query: NativeQuery,
    ) -> Result<ResponseEnvelope<NativeResponse>, QueryError> {
        let started = Instant::now();
        let mut anomalies = self.base_anomalies();
        let mut coverage_gaps = Vec::new();

        if let Some(member) = query.member {
            let resolved_member = self.resolve_native_member(&member)?;
            let (raw, read_anoms) = self
                .archive
                .read_entry_by_name(&resolved_member, self.read_limits)?;
            anomalies.extend(read_anoms.iter().map(Anomaly::from));
            let metadata = parse_elf(&raw).map_err(|e| {
                QueryError::Internal(format!("failed to parse ELF '{resolved_member}': {e}"))
            })?;
            let strings = if query.include_strings {
                let min_len = if query.min_string_len == 0 {
                    6
                } else {
                    query.min_string_len
                };
                let lim = if query.string_limit == 0 {
                    500
                } else {
                    query.string_limit
                };
                extract_elf_strings(&raw, min_len, lim)
            } else {
                Vec::new()
            };
            return Ok(ResponseEnvelope {
                schema_version: SCHEMA_VERSION,
                command: "native".into(),
                apk_sha256: self.archive.sha256().to_string(),
                partial: false,
                next_cursor: None,
                full_result_path: None,
                data: NativeResponse::Detail {
                    member: resolved_member,
                    metadata: Box::new(metadata),
                    strings,
                },
                anomalies,
                coverage_gaps,
                stats: QueryStats {
                    elapsed_ms: started.elapsed().as_millis() as u64,
                    cache_hit: false,
                },
            });
        }

        let mut libraries = Vec::new();
        for entry in self.archive.native_lib_entries() {
            let abi = entry
                .name
                .strip_prefix("lib/")
                .and_then(|r| r.split('/').next())
                .unwrap_or("unknown")
                .to_string();
            let metadata = if query.parse_all_metadata {
                match self.archive.read_entry(entry, self.read_limits) {
                    Ok((raw, read_anoms)) => {
                        anomalies.extend(read_anoms.iter().map(Anomaly::from));
                        match parse_elf(&raw) {
                            Ok(m) => Some(m),
                            Err(err) => {
                                coverage_gaps.push(CoverageGap {
                                    location: format!("file:{}", entry.name),
                                    kind: "elf_parse_failed".into(),
                                    message: format!("failed parsing ELF {}: {err}", entry.name),
                                    hint: "Library may be packed, corrupted, or non-ELF".into(),
                                });
                                None
                            }
                        }
                    }
                    Err(err) => {
                        coverage_gaps.push(CoverageGap {
                            location: format!("file:{}", entry.name),
                            kind: "elf_read_failed".into(),
                            message: format!("failed reading {}: {err}", entry.name),
                            hint: "Entry could not be read within safety limits".into(),
                        });
                        None
                    }
                }
            } else {
                None
            };
            libraries.push(NativeLibSummary {
                member: entry.name.clone(),
                abi,
                compressed_size: entry.compressed_size,
                uncompressed_size: entry.uncompressed_size,
                metadata,
            });
        }

        Ok(ResponseEnvelope {
            schema_version: SCHEMA_VERSION,
            command: "native".into(),
            apk_sha256: self.archive.sha256().to_string(),
            partial: false,
            next_cursor: None,
            full_result_path: None,
            data: NativeResponse::List { libraries },
            anomalies,
            coverage_gaps,
            stats: QueryStats {
                elapsed_ms: started.elapsed().as_millis() as u64,
                cache_hit: false,
            },
        })
    }

    /// Resolves either a full APK entry path (`lib/arm64-v8a/libfoo.so`) or short basename (`libfoo.so`),
    /// preferring `arm64-v8a` over `armeabi-v7a` when multiple ABIs exist.
    fn resolve_native_member(&self, member: &str) -> Result<String, QueryError> {
        let trimmed = member.trim();
        let entries = self.archive.native_lib_entries();
        if let Some(exact) = entries.iter().find(|e| e.name == trimmed) {
            return Ok(exact.name.clone());
        }
        let mut matches: Vec<&str> = entries
            .iter()
            .filter(|e| e.name.ends_with(trimmed) || e.name.contains(trimmed))
            .map(|e| e.name.as_str())
            .collect();
        if matches.is_empty() {
            return Err(QueryError::NotFound(format!(
                "native library '{trimmed}' not found in APK"
            )));
        }
        matches.sort_by_key(|name| {
            if name.contains("/arm64-v8a/") {
                0u8
            } else if name.contains("/armeabi-v7a/") {
                1
            } else {
                2
            }
        });
        Ok(matches[0].to_string())
    }

    /// Lists all native functions (including static `Java_*`, `JNI_OnLoad`, and automatically
    /// recovered `RegisterNatives` dynamic JNI bindings) in an APK `.so` library.
    pub fn native_functions(
        &self,
        member: &str,
    ) -> Result<ResponseEnvelope<NativeFunctionsReport>, QueryError> {
        let started = Instant::now();
        let mut anomalies = self.base_anomalies();
        let resolved = self.resolve_native_member(member)?;
        let (raw, read_anoms) = self.archive.read_entry_by_name(&resolved, self.read_limits)?;
        anomalies.extend(read_anoms.iter().map(Anomaly::from));
        let report = analyze_native_functions(&raw).map_err(|e| {
            QueryError::Internal(format!("failed analyzing native functions in '{resolved}': {e}"))
        })?;
        Ok(ResponseEnvelope {
            schema_version: SCHEMA_VERSION,
            command: "native_functions".into(),
            apk_sha256: self.archive.sha256().to_string(),
            partial: false,
            next_cursor: None,
            full_result_path: None,
            data: report,
            anomalies,
            coverage_gaps: Vec::new(),
            stats: QueryStats {
                elapsed_ms: started.elapsed().as_millis() as u64,
                cache_hit: false,
            },
        })
    }

    /// Generates an IDA Python or Ghidra Python symbol-sync script containing all resolved
    /// `RegisterNatives` dynamic JNI bindings and detected cryptographic constants/S-Boxes.
    pub fn native_export_script(
        &self,
        member: &str,
        tool: &str,
    ) -> Result<ResponseEnvelope<NativeScriptExport>, QueryError> {
        let started = Instant::now();
        let mut anomalies = self.base_anomalies();
        let resolved = self.resolve_native_member(member)?;
        let (raw, read_anoms) = self.archive.read_entry_by_name(&resolved, self.read_limits)?;
        anomalies.extend(read_anoms.iter().map(Anomaly::from));
        let meta = elf_meta::parse_elf(&raw).map_err(|e| {
            QueryError::Internal(format!("failed parsing ELF '{resolved}': {e}"))
        })?;
        let funcs = analyze_native_functions(&raw).ok();
        let norm_tool = tool.trim().to_ascii_lowercase();
        let (canonical_tool, script) = match norm_tool.as_str() {
            "ghidra" => (
                "ghidra".to_string(),
                elf_meta::generate_ghidra_python_script(&resolved, &meta, funcs.as_ref()),
            ),
            _ => (
                "ida".to_string(),
                elf_meta::generate_ida_python_script(&resolved, &meta, funcs.as_ref()),
            ),
        };
        let dynamic_jni_count = funcs
            .as_ref()
            .map(|f| f.dynamic_jni_bindings.len())
            .unwrap_or(0);
        let crypto_constant_count = meta.crypto_constants.len();

        Ok(ResponseEnvelope {
            schema_version: SCHEMA_VERSION,
            command: "native_script".into(),
            apk_sha256: self.archive.sha256().to_string(),
            partial: false,
            next_cursor: None,
            full_result_path: None,
            data: NativeScriptExport {
                member: resolved,
                tool: canonical_tool,
                dynamic_jni_count,
                crypto_constant_count,
                script,
            },
            anomalies,
            coverage_gaps: Vec::new(),
            stats: QueryStats {
                elapsed_ms: started.elapsed().as_millis() as u64,
                cache_hit: false,
            },
        })
    }

    /// Disassembles a native `.so` function (AArch64 / ARMv7 / Thumb-2) with PLT/GOT, `.rodata`
    /// string, and `JNIEnv*`/`JavaVM*` annotations, basic-block CFG, and Pseudo-C lifting.
    pub fn native_disasm(
        &self,
        member: &str,
        target: &str,
        max_insns: usize,
        external_decomp: bool,
    ) -> Result<ResponseEnvelope<NativeFunctionDisasm>, QueryError> {
        let started = Instant::now();
        let mut anomalies = self.base_anomalies();
        let resolved = self.resolve_native_member(member)?;
        let (raw, read_anoms) = self.archive.read_entry_by_name(&resolved, self.read_limits)?;
        anomalies.extend(read_anoms.iter().map(Anomaly::from));
        let disasm = disassemble_native_function(&raw, target, max_insns, external_decomp)
            .map_err(|e| {
                QueryError::InvalidArgument(format!(
                    "failed disassembling '{target}' in '{resolved}': {e}"
                ))
            })?;
        Ok(ResponseEnvelope {
            schema_version: SCHEMA_VERSION,
            command: "native_disasm".into(),
            apk_sha256: self.archive.sha256().to_string(),
            partial: disasm.truncated,
            next_cursor: None,
            full_result_path: None,
            data: disasm,
            anomalies,
            coverage_gaps: Vec::new(),
            stats: QueryStats {
                elapsed_ms: started.elapsed().as_millis() as u64,
                cache_hit: false,
            },
        })
    }

    /// Tier 2 on-demand lazy decompilation of a single class or method with local Arena,
    /// resource ID inlining, collaborative annotation overlay, SQLite caching, and complexity fuse.
    pub fn decompile(
        &self,
        target: &str,
        opts: DecompileOptions,
    ) -> Result<ResponseEnvelope<DecompileResponse>, QueryError> {
        let started = Instant::now();
        let trimmed = target.trim();
        if trimmed.is_empty() {
            return Err(QueryError::InvalidArgument(
                "decompile target must not be empty".into(),
            ));
        }

        let mut anomalies = self.base_anomalies();
        let mut coverage_gaps = Vec::new();
        let (class_sel, method_filter) = parse_class_or_method_selector(trimmed);

        let db = workspace_db::WorkspaceDb::open_existing(&self.cache_dir, self.archive.sha256())
            .ok()
            .flatten();
        let mut renames = BTreeMap::new();
        let mut comments = BTreeMap::new();
        if opts.apply_annotations
            && let Some(ref wdb) = db
            && let Ok(anns) = wdb.list_annotations(None, None)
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

        // Only serve SQLite decompile_cache for full-class default runs without active annotations.
        let cache_eligible = opts.use_cache
            && method_filter.is_none()
            && renames.is_empty()
            && comments.is_empty()
            && opts.inline_res
            && opts.inline_inner_classes
            && opts.strip_boilerplate;

        let res_table = if opts.inline_res {
            let cached = self.get_cached_arsc();
            anomalies.extend(cached.anomalies.iter().cloned());
            coverage_gaps.extend(cached.gaps.iter().cloned());
            cached.table.as_deref()
        } else {
            None
        };

        let Some((dex_member, idx)) = self.locate_class(&class_sel) else {
            return Err(QueryError::NotFound(format!(
                "target '{target}' not found in any readable DEX member"
            )));
        };

        let (bytes, read_anoms) = self.get_dex_bytes(&dex_member)?;
        anomalies.extend(read_anoms);
        let dex = DexFile::parse(&bytes)
            .map_err(|e| QueryError::Internal(format!("failed parsing {dex_member}: {e}")))?;
        anomalies.extend(
            dex.anomalies()
                .iter()
                .map(|a| Anomaly::from_dex(&dex_member, a)),
        );
        let outline = dex
            .class_outline(idx)
            .map_err(|e| QueryError::Internal(format!("failed decoding class outline: {e}")))?;

        // Fail fast with actionable inner-class / superclass hints when a method selector does not exist on this class.
        if let Some(ref mf) = method_filter {
            let has_match = outline.methods.iter().any(|m| {
                m.canonical_id == trimmed
                    || m.canonical_id.strip_prefix("method:") == Some(trimmed)
                    || m.name == *mf
            });
            if !has_match {
                return Err(QueryError::NotFound(
                    self.format_missing_method_error(trimmed, &outline, mf),
                ));
            }
        }

        // Separate SQLite cache namespace when coroutine folding is enabled so full vs folded
        // outputs never overwrite each other.
        let cache_engine_ver = if opts.fold_coroutines {
            format!("{ENGINE_VERSION}:fold")
        } else {
            ENGINE_VERSION.to_string()
        };
        let engine_opts = EngineDecompileOptions {
            strip_boilerplate: opts.strip_boilerplate,
            fold_coroutines: opts.fold_coroutines,
        };

        if cache_eligible
            && let Some(ref wdb) = db
            && let Ok(Some(cached)) =
                wdb.get_cached_decompile(&outline.canonical_id, &cache_engine_ver)
        {
            return Ok(ResponseEnvelope {
                schema_version: SCHEMA_VERSION,
                command: "decompile".into(),
                apk_sha256: self.archive.sha256().to_string(),
                partial: false,
                next_cursor: None,
                full_result_path: None,
                data: DecompileResponse {
                    dex: dex_member,
                    result: DecompiledClass {
                        class_id: cached.class_id,
                        class_name: outline.name,
                        engine_version: ENGINE_VERSION.into(),
                        source_code: cached.source_code,
                        any_fallback: cached.fallback,
                        fallback_methods: Vec::new(),
                        elapsed_ms: cached.elapsed_ms,
                    },
                },
                anomalies,
                coverage_gaps,
                stats: QueryStats {
                    elapsed_ms: started.elapsed().as_millis() as u64,
                    cache_hit: true,
                },
            });
        }

        let mut result = decompile_class_with_full_options(
            &dex,
            &outline,
            method_filter.as_deref(),
            opts.budget,
            &renames,
            &comments,
            engine_opts,
            |rid| res_table.and_then(|t| t.resolve_display(rid)),
        );

        // JADX-style inner/anonymous/lambda class merging & call-site inlining
        if opts.inline_inner_classes && method_filter.is_none() && !outline.name.contains('$') {
            let inner_prefix = format!("{}$", outline.name);
            let fast = self.ensure_fast_dex_index();
            let mut inner_targets: Vec<(u32, String)> = fast
                .classes
                .iter()
                .filter(|e| {
                    if e.dex != dex_member || !e.item.name.starts_with(&inner_prefix) {
                        return false;
                    }
                    let rest = &e.item.name[inner_prefix.len()..];
                    !rest.contains('$') || rest.starts_with("$ExternalSyntheticLambda")
                })
                .map(|e| (e.class_def_idx, e.item.name.clone()))
                .take(16)
                .collect();
            inner_targets.sort_by(|a, b| a.1.cmp(&b.1));

            if !inner_targets.is_empty() {
                let mut merged_inners = String::new();
                for (inner_idx, _inner_name) in inner_targets {
                    if let Ok(inner_outline) = dex.class_outline(inner_idx) {
                        let inner_dec = decompile_class_with_full_options(
                            &dex,
                            &inner_outline,
                            None,
                            opts.budget,
                            &renames,
                            &comments,
                            engine_opts,
                            |rid| res_table.and_then(|t| t.resolve_display(rid)),
                        );
                        if inner_dec.any_fallback {
                            result.any_fallback = true;
                            result.fallback_methods.extend(inner_dec.fallback_methods);
                        }
                        // First try JADX `AnonymousClassVisitor` inline replacement at `new Outer$1(...)` / lambda site
                        if !inner_dec.any_fallback
                            && let Some(inlined_src) = decompiler::try_inline_anonymous_class(
                                &result.source_code,
                                &inner_outline,
                                &inner_dec.source_code,
                            )
                        {
                            result.source_code = inlined_src;
                            continue;
                        }
                        // Otherwise merge as nested inner class inside outer class body
                        let body = strip_pkg_and_imports(&inner_dec.source_code);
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
                    && let Some(pos) = result.source_code.rfind("\n}\n")
                {
                    result.source_code.insert_str(pos + 1, &merged_inners);
                }
            }
        }

        for (mid, reason) in &result.fallback_methods {
            coverage_gaps.push(CoverageGap {
                location: mid.clone(),
                kind: "decompile_fallback".into(),
                message: format!("method fell back to labeled Smali: {reason}"),
                hint: "Inspect the embedded Smali block or raise complexity budget if needed"
                    .into(),
            });
        }

        if cache_eligible {
            let write_db = db.or_else(|| {
                workspace_db::WorkspaceDb::open(&self.cache_dir, self.archive.sha256()).ok()
            });
            if let Some(ref wdb) = write_db {
                let _ = wdb.put_cached_decompile(&workspace_db::CachedDecompile {
                    class_id: result.class_id.clone(),
                    engine_version: cache_engine_ver,
                    source_code: result.source_code.clone(),
                    fallback: result.any_fallback,
                    elapsed_ms: result.elapsed_ms,
                });
                wdb.touch_last_accessed();
            }
        }

        Ok(ResponseEnvelope {
            schema_version: SCHEMA_VERSION,
            command: "decompile".into(),
            apk_sha256: self.archive.sha256().to_string(),
            partial: false,
            next_cursor: None,
            full_result_path: None,
            data: DecompileResponse {
                dex: dex_member,
                result,
            },
            anomalies,
            coverage_gaps,
            stats: QueryStats {
                elapsed_ms: started.elapsed().as_millis() as u64,
                cache_hit: false,
            },
        })
    }

    /// `dexdump -f`-grade DEX header inspection & Adler32 / SHA-1 integrity verification across all DEX shards.
    pub fn dexdump(
        &self,
        dex_filter: Option<&str>,
    ) -> Result<ResponseEnvelope<DexDumpResponse>, QueryError> {
        let started = Instant::now();
        let mut anomalies = self.base_anomalies();
        let mut coverage_gaps = Vec::new();
        let mut dex_files = Vec::new();

        for entry in self.archive.dex_entries() {
            if let Some(f) = dex_filter
                && !entry.name.eq_ignore_ascii_case(f)
            {
                continue;
            }
            match self.get_dex_bytes(&entry.name) {
                Ok((bytes, read_anoms)) => {
                    anomalies.extend(read_anoms);
                    match DexFile::parse(&bytes) {
                        Ok(dex) => {
                            anomalies.extend(
                                dex.anomalies()
                                    .iter()
                                    .map(|a| Anomaly::from_dex(&entry.name, a)),
                            );
                            dex_files.push(DexDumpEntry {
                                member: entry.name.clone(),
                                integrity: dex.integrity_report(),
                            });
                        }
                        Err(err) => {
                            coverage_gaps.push(CoverageGap {
                                location: format!("file:{}", entry.name),
                                kind: "dex_parse_failed".into(),
                                message: format!("failed parsing {}: {err}", entry.name),
                                hint: "DEX file appears corrupted or truncated".into(),
                            });
                        }
                    }
                }
                Err(err) => {
                    coverage_gaps.push(CoverageGap {
                        location: format!("file:{}", entry.name),
                        kind: "dex_read_failed".into(),
                        message: format!("failed reading {}: {err}", entry.name),
                        hint: "Entry could not be read from container".into(),
                    });
                }
            }
        }

        let all_intact = !dex_files.is_empty() && dex_files.iter().all(|d| d.integrity.intact);
        Ok(ResponseEnvelope {
            schema_version: SCHEMA_VERSION,
            command: "dexdump".into(),
            apk_sha256: self.archive.sha256().to_string(),
            partial: false,
            next_cursor: None,
            full_result_path: None,
            data: DexDumpResponse {
                total_dex: dex_files.len(),
                all_intact,
                dex_files,
            },
            anomalies,
            coverage_gaps,
            stats: QueryStats {
                elapsed_ms: started.elapsed().as_millis() as u64,
                cache_hit: false,
            },
        })
    }

    /// Disassembles a single method (`method:pkg.Cls#name(params):ret` or `pkg.Cls#name`) or all
    /// methods of a class into labeled Smali with optional CFG and inline resource resolution.
    pub fn disasm(
        &self,
        target: &str,
        include_cfg: bool,
    ) -> Result<ResponseEnvelope<DisasmResponse>, QueryError> {
        self.disasm_with_options(target, include_cfg, false)
    }

    /// Disassembles a method or class with optional CFG and `dexdump -d`-style raw 16-bit bytecode hex column.
    pub fn disasm_with_options(
        &self,
        target: &str,
        include_cfg: bool,
        raw_hex: bool,
    ) -> Result<ResponseEnvelope<DisasmResponse>, QueryError> {
        let started = Instant::now();
        let trimmed = target.trim();
        if trimmed.is_empty() {
            return Err(QueryError::InvalidArgument(
                "disasm target must not be empty".into(),
            ));
        }

        let mut anomalies = self.base_anomalies();
        let mut coverage_gaps = Vec::new();
        let cached_arsc = self.get_cached_arsc();
        anomalies.extend(cached_arsc.anomalies.iter().cloned());
        coverage_gaps.extend(cached_arsc.gaps.iter().cloned());
        let res_table = cached_arsc.table.as_deref();

        let (class_sel, method_filter) = parse_class_or_method_selector(trimmed);
        let Some((dex_member, idx)) = self.locate_class(&class_sel) else {
            return Err(QueryError::NotFound(format!(
                "target '{target}' not found in any readable DEX member"
            )));
        };

        let (bytes, read_anoms) = self.get_dex_bytes(&dex_member)?;
        anomalies.extend(read_anoms);
        let dex = DexFile::parse(&bytes)
            .map_err(|e| QueryError::Internal(format!("failed parsing {dex_member}: {e}")))?;
        anomalies.extend(
            dex.anomalies()
                .iter()
                .map(|a| Anomaly::from_dex(&dex_member, a)),
        );
        let outline = dex
            .class_outline(idx)
            .map_err(|e| QueryError::Internal(format!("failed decoding class outline: {e}")))?;

        // Fail fast with actionable inner-class / superclass hints when a method selector does not exist on this class.
        if let Some(ref mf) = method_filter {
            let has_match = outline.methods.iter().any(|m| {
                m.canonical_id == trimmed
                    || m.canonical_id.strip_prefix("method:") == Some(trimmed)
                    || m.name == *mf
            });
            if !has_match {
                return Err(QueryError::NotFound(
                    self.format_missing_method_error(trimmed, &outline, mf),
                ));
            }
        }

        let mut methods = Vec::new();
        for m in &outline.methods {
            if let Some(mf) = &method_filter {
                let exact = m.canonical_id == trimmed
                    || m.canonical_id.strip_prefix("method:") == Some(trimmed)
                    || m.name == *mf;
                if !exact {
                    continue;
                }
            }
            let sig = format!("{}({}):{}", m.name, m.params.join(", "), m.return_type);
            if let Some(code_off) = m.code_off {
                match dex.decode_code_item(code_off) {
                    Ok(code) => {
                        let smali = dex.render_smali_with_hex(
                            &code,
                            |rid| res_table.and_then(|t| t.resolve_display(rid)),
                            raw_hex,
                        );
                        let cfg = include_cfg.then(|| ControlFlowGraph::build(&code));
                        methods.push(DisasmMethodEntry {
                            canonical_id: m.canonical_id.clone(),
                            name: m.name.clone(),
                            signature: sig,
                            smali,
                            cfg,
                            code: None,
                        });
                    }
                    Err(err) => {
                        coverage_gaps.push(CoverageGap {
                            location: m.canonical_id.clone(),
                            kind: "method_bytecode_decode_failed".into(),
                            message: format!("failed decoding bytecode: {err}"),
                            hint: "Method code_item may be corrupted or truncated".into(),
                        });
                    }
                }
            } else {
                methods.push(DisasmMethodEntry {
                    canonical_id: m.canonical_id.clone(),
                    name: m.name.clone(),
                    signature: sig,
                    smali: format!("# no bytecode ({})\n", m.access_flags.join(" ")),
                    cfg: None,
                    code: None,
                });
            }
        }

        if methods.is_empty() {
            if let Some(ref mf) = method_filter {
                return Err(QueryError::NotFound(
                    self.format_missing_method_error(trimmed, &outline, mf),
                ));
            }
            return Err(QueryError::NotFound(format!(
                "no matching method found for '{target}' in class '{}'",
                outline.name
            )));
        }

        let class_smali = if method_filter.is_none() && !raw_hex {
            Some(dex.render_class_smali(&outline, |rid| {
                res_table.and_then(|t| t.resolve_display(rid))
            }))
        } else {
            None
        };

        Ok(ResponseEnvelope {
            schema_version: SCHEMA_VERSION,
            command: "disasm".into(),
            apk_sha256: self.archive.sha256().to_string(),
            partial: false,
            next_cursor: None,
            full_result_path: None,
            data: DisasmResponse {
                dex: dex_member,
                class_id: outline.canonical_id,
                class_smali,
                methods,
            },
            anomalies,
            coverage_gaps,
            stats: QueryStats {
                elapsed_ms: started.elapsed().as_millis() as u64,
                cache_hit: true,
            },
        })
    }


    /// Formats a diagnostic error when `dec Class#method` or `disasm Class#method` finds no matching
    /// method directly on `outline`, checking inner classes (`Class$*`) and superclasses so callers
    /// never get a silent empty class body.
    fn format_missing_method_error(
        &self,
        raw_target: &str,
        outline: &ClassOutline,
        method_name: &str,
    ) -> String {
        let fast = self.ensure_fast_dex_index();
        let inner_prefix = format!("{}$", outline.name);
        let mut inner_hits: Vec<String> = Vec::new();
        for entry in fast
            .classes
            .iter()
            .filter(|e| e.item.name.starts_with(&inner_prefix))
            .take(40)
        {
            if let Ok((bytes, _)) = self.get_dex_bytes(&entry.dex)
                && let Ok(dex) = DexFile::parse(&bytes)
                && let Ok(inner_outline) = dex.class_outline(entry.class_def_idx)
                && inner_outline.methods.iter().any(|m| m.name == method_name)
            {
                inner_hits.push(format!("{}#{method_name}", entry.item.name));
                if inner_hits.len() >= 8 {
                    break;
                }
            }
        }

        let mut super_hits: Vec<String> = Vec::new();
        let mut cur_super = outline.super_class.clone();
        for _ in 0..4 {
            let Some(sup) = cur_super.take() else {
                break;
            };
            if sup == "java.lang.Object" {
                break;
            }
            if let Some((sdex, sidx)) = self.locate_class(&sup)
                && let Ok((bytes, _)) = self.get_dex_bytes(&sdex)
                && let Ok(dex) = DexFile::parse(&bytes)
                && let Ok(sup_outline) = dex.class_outline(sidx)
            {
                if sup_outline.methods.iter().any(|m| m.name == method_name) {
                    super_hits.push(format!("{}#{method_name}", sup_outline.name));
                }
                cur_super = sup_outline.super_class;
            }
        }

        let mut msg = format!(
            "method '{method_name}' not found in class '{}' (selector '{raw_target}'; class declares {} methods)",
            outline.name,
            outline.methods.len()
        );
        if !inner_hits.is_empty() {
            msg.push_str(&format!(
                ". Found in inner class(es): {}",
                inner_hits.join(", ")
            ));
        }
        if !super_hits.is_empty() {
            msg.push_str(&format!(
                ". Found in superclass(es): {}",
                super_hits.join(", ")
            ));
        }
        if inner_hits.is_empty() && super_hits.is_empty() {
            let sample: Vec<&str> = outline
                .methods
                .iter()
                .map(|m| m.name.as_str())
                .filter(|n| *n != "<init>" && *n != "<clinit>")
                .take(8)
                .collect();
            if !sample.is_empty() {
                msg.push_str(&format!(
                    ". Available methods include: {} (run `fe outline {}` for full list)",
                    sample.join(", "),
                    outline.name
                ));
            }
        }
        msg
    }


    /// Level 2 progressive disclosure: class skeleton (fields + method signatures + bytecode header stats, no bodies).
    pub fn outline(
        &self,
        class_selector: &str,
    ) -> Result<ResponseEnvelope<ClassOutlineData>, QueryError> {
        let started = Instant::now();
        if class_selector.trim().is_empty() {
            return Err(QueryError::InvalidArgument(
                "class selector must not be empty".into(),
            ));
        }

        let mut anomalies = self.base_anomalies();
        let coverage_gaps = Vec::new();
        let Some((dex_member, idx)) = self.locate_class(class_selector) else {
            return Err(QueryError::NotFound(format!(
                "class '{class_selector}' not found in any readable DEX member"
            )));
        };

        let (bytes, read_anoms) = self.get_dex_bytes(&dex_member)?;
        anomalies.extend(read_anoms);
        let dex = DexFile::parse(&bytes)
            .map_err(|e| QueryError::Internal(format!("failed parsing {dex_member}: {e}")))?;
        anomalies.extend(
            dex.anomalies()
                .iter()
                .map(|a| Anomaly::from_dex(&dex_member, a)),
        );
        let outline = dex.class_outline(idx).map_err(|e| {
            QueryError::Internal(format!(
                "failed decoding class_data_item in {dex_member}: {e}"
            ))
        })?;

        Ok(ResponseEnvelope {
            schema_version: SCHEMA_VERSION,
            command: "outline".into(),
            apk_sha256: self.archive.sha256().to_string(),
            partial: false,
            next_cursor: None,
            full_result_path: None,
            data: ClassOutlineData {
                dex: dex_member,
                outline,
            },
            anomalies,
            coverage_gaps,
            stats: QueryStats {
                elapsed_ms: started.elapsed().as_millis() as u64,
                cache_hit: true,
            },
        })
    }

}

fn strip_pkg_and_imports(src: &str) -> String {
    let mut lines: Vec<&str> = Vec::new();
    let mut skipping_header = true;
    for line in src.lines() {
        if skipping_header {
            let t = line.trim();
            if t.is_empty() || t.starts_with("package ") || t.starts_with("import ") {
                continue;
            }
            skipping_header = false;
        }
        lines.push(line);
    }
    lines.join("\n")
}

