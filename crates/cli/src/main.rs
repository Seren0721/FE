mod args;
mod completions;
mod format;
mod server;

use crate::args::{
    AdbCommand, CacheCommand, Cli, Commands, OutputFormat, RecentCommand, RulesCommand,
};
use crate::format::*;
use clap::Parser;
use query_engine::{
    AnnotateAction, ApkSession, ArscPatchOp, BudgetConfig, CipherRequest, ClassesQuery,
    DecompileOptions, ExportOptions, Il2CppQuery, InlineRepackPatches, ManifestView,
    McpServerConfig, NativeQuery, QueryError, ResourceQuery, ResponseEnvelope, SearchQuery,
    SigningIdentityRequest, XRefQuery, assemble_smali_path, auto_decode, clear_cache,
    clear_recent_projects, compile_xml_file, list_cache, list_recent_projects,
    parse_values_xml_patches, patch_arsc_file, pin_recent_project, prune_cache,
    remove_recent_project, repack_apk_with_overlay, resign_apk_file, run_cipher, run_mcp_stdio,
    serialize_with_budget,
};
use serde::Serialize;
use std::io::{self, Read};
use std::path::PathBuf;
use std::process::ExitCode;

fn resolve_output_format(cli: &Cli) -> OutputFormat {
    if cli.text {
        return OutputFormat::Text;
    }
    if let Some(fmt) = cli.format {
        return fmt;
    }
    if let Ok(val) = std::env::var("FE_FORMAT")
        && val.eq_ignore_ascii_case("text")
    {
        return OutputFormat::Text;
    }
    OutputFormat::Json
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    if let Some(j) = cli.jobs.or_else(|| {
        std::env::var("FE_JOBS")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
    }) && j > 0
    {
        query_engine::configure_thread_pool(j);
    }
    let format = resolve_output_format(&cli);
    match run(cli, format) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let code = err.exit_code();
            match format {
                OutputFormat::Text => {
                    eprintln!("错误 [exit {code}]: {err}");
                }
                OutputFormat::Json => {
                    let err_json = serde_json::json!({
                        "error": err.to_string(),
                        "exit_code": code,
                    });
                    eprintln!("{err_json}");
                }
            }
            ExitCode::from(code as u8)
        }
    }
}

fn run(cli: Cli, format: OutputFormat) -> Result<(), QueryError> {
    let mut budget = BudgetConfig {
        max_bytes: cli.max_bytes,
        pretty: cli.pretty,
        ..Default::default()
    };
    if let Some(dir) = cli.spill_dir {
        budget.spill_dir = dir;
    }

    let open = |apk: &PathBuf| -> Result<ApkSession, QueryError> {
        let mut s = ApkSession::open(apk)?;
        if cli.no_cache {
            s = s.with_ephemeral_cache();
        } else if let Some(dir) = &cli.cache_dir {
            s = s.with_cache_dir(dir.clone());
        }
        Ok(s)
    };

    match cli.command {
        Commands::Inspect { apk } => {
            let session = open(&apk)?;
            let env = session.inspect();
            emit(&env, format, &budget, format_inspect_text)
        }
        Commands::Manifest {
            apk,
            xml,
            components,
            compact,
            deeplinks,
        } => {
            let session = open(&apk)?;
            let view = if xml {
                ManifestView::Xml
            } else if compact {
                ManifestView::ComponentsCompact
            } else if components {
                ManifestView::Components
            } else if deeplinks {
                ManifestView::DeepLinks
            } else {
                ManifestView::Full
            };
            let env = session.manifest(view)?;
            emit(&env, format, &budget, format_manifest_text)
        }
        Commands::Sign { apk } => {
            let session = open(&apk)?;
            let env = session.signatures();
            emit(&env, format, &budget, format_sign_text)
        }
        Commands::Res {
            apk,
            id,
            search,
            res_type,
            file,
            limit,
        } => {
            let res_id = match id {
                Some(raw) => {
                    let s = raw
                        .trim()
                        .strip_prefix("res:")
                        .unwrap_or(raw.trim())
                        .strip_prefix("@")
                        .unwrap_or(raw.trim());
                    let hex = s
                        .strip_prefix("0x")
                        .or_else(|| s.strip_prefix("0X"))
                        .unwrap_or(s);
                    Some(u32::from_str_radix(hex, 16).map_err(|_| {
                        QueryError::InvalidArgument(format!("invalid hex resource id '{raw}'"))
                    })?)
                }
                None => None,
            };
            let session = open(&apk)?;
            let env = session.resources(ResourceQuery {
                res_id,
                search,
                res_type,
                file,
                limit,
            })?;
            emit(&env, format, &budget, format_res_text)
        }
        Commands::Classes {
            apk,
            pkg,
            super_class,
            dex,
            query,
            limit,
            cursor,
        } => {
            let session = open(&apk)?;
            let env = session.classes(ClassesQuery {
                pkg,
                super_class,
                dex,
                query,
                limit,
                cursor,
            })?;
            emit(&env, format, &budget, format_classes_text)
        }
        Commands::Native {
            apk,
            member,
            strings,
            funcs,
            disasm,
            pseudo_c,
            cfg,
            max_insns,
            external_decomp,
            export_ida,
            export_ghidra,
            min_len,
            limit,
        } => {
            let session = open(&apk)?;
            if export_ida.is_some() || export_ghidra.is_some() {
                let m = member.ok_or_else(|| {
                    QueryError::InvalidArgument(
                        "请通过 -m/--member 指定要导出符号脚本的 `.so`（如 -m libdemo.so）".into(),
                    )
                })?;
                let (tool, out_path) = if let Some(p) = export_ida {
                    ("ida", p)
                } else {
                    ("ghidra", export_ghidra.unwrap())
                };
                let env = session.native_export_script(&m, tool)?;
                if out_path.as_os_str() == "-" {
                    print!("{}", env.data.script);
                } else {
                    if let Some(parent) = out_path.parent()
                        && !parent.as_os_str().is_empty()
                    {
                        let _ = std::fs::create_dir_all(parent);
                    }
                    std::fs::write(&out_path, &env.data.script).map_err(|e| {
                        QueryError::Internal(format!("write script {} failed: {e}", out_path.display()))
                    })?;
                    println!(
                        "Exported {} symbol sync script -> {} (dynamic_jni={}, crypto_constants={})",
                        env.data.tool,
                        out_path.display(),
                        env.data.dynamic_jni_count,
                        env.data.crypto_constant_count
                    );
                }
                return Ok(());
            }
            if let Some(target) = disasm.or(pseudo_c.clone()) {
                let m = member.ok_or_else(|| {
                    QueryError::InvalidArgument(
                        "请通过 -m/--member 指定要反汇编的 `.so`（如 -m libdemo.so）".into(),
                    )
                })?;
                let show_pseudo_only = pseudo_c.is_some();
                let env = session.native_disasm(&m, &target, max_insns, external_decomp)?;
                return emit(&env, format, &budget, |e| {
                    format_native_disasm_text(e, show_pseudo_only, cfg)
                });
            }
            if funcs {
                let m = member.ok_or_else(|| {
                    QueryError::InvalidArgument(
                        "请通过 -m/--member 指定 `.so`（如 -m libdemo.so --funcs）".into(),
                    )
                })?;
                let env = session.native_functions(&m)?;
                return emit(&env, format, &budget, |e| format_native_functions_text(e, limit));
            }
            let env = session.native(NativeQuery {
                member,
                include_strings: strings,
                parse_all_metadata: true,
                min_string_len: min_len,
                string_limit: limit,
            })?;
            emit(&env, format, &budget, format_native_text)
        }
        Commands::Il2cpp {
            apk,
            query,
            kind,
            limit,
        } => {
            let session = open(&apk)?;
            let env = session.il2cpp_metadata(Il2CppQuery {
                query,
                kind: Some(kind),
                limit,
            });
            emit(&env, format, &budget, format_il2cpp_text)
        }
        Commands::Decompile {
            apk,
            targets,
            no_inline_res,
            no_annotations,
            no_inline_inner,
            raw_boilerplate,
            fold_coroutines,
        } => {
            let session = open(&apk)?;
            let opts = DecompileOptions {
                inline_res: !no_inline_res,
                apply_annotations: !no_annotations,
                use_cache: !cli.no_cache,
                inline_inner_classes: !no_inline_inner,
                strip_boilerplate: !raw_boilerplate,
                fold_coroutines,
                ..Default::default()
            };
            if targets.len() == 1 {
                let env = session.decompile(&targets[0], opts)?;
                emit(&env, format, &budget, format_decompile_text)
            } else {
                #[derive(serde::Serialize)]
                struct BatchDecompileItem {
                    target: String,
                    ok: bool,
                    #[serde(skip_serializing_if = "Option::is_none")]
                    source: Option<String>,
                    #[serde(skip_serializing_if = "Option::is_none")]
                    dex: Option<String>,
                    #[serde(skip_serializing_if = "Option::is_none")]
                    error: Option<String>,
                }
                #[derive(serde::Serialize)]
                struct BatchDecompileReport {
                    count: usize,
                    succeeded: usize,
                    failed: usize,
                    items: Vec<BatchDecompileItem>,
                }
                let started = std::time::Instant::now();
                let mut items = Vec::with_capacity(targets.len());
                let mut succeeded = 0usize;
                let mut failed = 0usize;
                for target in targets {
                    match session.decompile(&target, opts.clone()) {
                        Ok(env) => {
                            succeeded += 1;
                            items.push(BatchDecompileItem {
                                target,
                                ok: true,
                                source: Some(env.data.result.source_code),
                                dex: Some(env.data.dex),
                                error: None,
                            });
                        }
                        Err(err) => {
                            failed += 1;
                            items.push(BatchDecompileItem {
                                target,
                                ok: false,
                                source: None,
                                dex: None,
                                error: Some(err.to_string()),
                            });
                        }
                    }
                }
                let batch_env = query_engine::ResponseEnvelope::standalone(
                    "decompile_batch",
                    session.sha256(),
                    BatchDecompileReport {
                        count: items.len(),
                        succeeded,
                        failed,
                        items,
                    },
                    started.elapsed().as_millis() as u64,
                );
                emit(&batch_env, format, &budget, |e| {
                    let mut out = String::new();
                    for item in &e.data.items {
                        out.push_str(&format!("\n// ===== {} =====\n", item.target));
                        if let Some(ref src) = item.source {
                            out.push_str(src);
                            if !src.ends_with('\n') {
                                out.push('\n');
                            }
                        } else if let Some(ref err) = item.error {
                            out.push_str(&format!("// ERROR: {err}\n"));
                        }
                    }
                    out
                })
            }
        }
        Commands::Disasm {
            apk,
            target,
            cfg,
            raw_hex,
        } => {
            let session = open(&apk)?;
            let env = session.disasm_with_options(&target, cfg, raw_hex)?;
            emit(&env, format, &budget, format_disasm_text)
        }
        Commands::Xref {
            apk,
            to,
            from,
            kind,
            limit,
            fast,
        } => {
            let session = open(&apk)?;
            let q = XRefQuery {
                to_id: to,
                from_id: from,
                kind,
                limit,
            };
            let env = if fast {
                session.xrefs_fast(q)?
            } else {
                session.xrefs(q)?
            };
            emit(&env, format, &budget, format_xref_text)
        }
        Commands::Callgraph {
            apk,
            from,
            depth,
            direction,
            fast,
        } => {
            let session = open(&apk)?;
            let env = if fast {
                session.callgraph_fast(&from, depth, &direction)?
            } else {
                session.callgraph(&from, depth, &direction)?
            };
            emit(&env, format, &budget, format_callgraph_text)
        }
        Commands::Search {
            apk,
            query,
            scope,
            files,
            all_files,
            limit,
            case_sensitive,
            exact,
            regex,
        } => {
            let session = open(&apk)?;
            let mut scopes: Vec<String> = scope
                .map(|s| {
                    s.split(',')
                        .map(str::trim)
                        .filter(|x| !x.is_empty())
                        .map(String::from)
                        .collect()
                })
                .unwrap_or_default();
            if files && !scopes.iter().any(|s| s.eq_ignore_ascii_case("files")) {
                scopes.push("files".into());
            }
            if all_files && !scopes.iter().any(|s| s.eq_ignore_ascii_case("content")) {
                scopes.push("content".into());
            }
            let env = session.search(SearchQuery {
                query,
                scopes,
                limit,
                case_sensitive,
                exact,
                regex,
            })?;
            emit(&env, format, &budget, format_search_text)
        }
        Commands::BuildIndex { apk, full } => {
            let session = open(&apk)?;
            let env = session.build_index_with_mode(full)?;
            if env.data.index_bytes >= 100 * 1024 * 1024 {
                eprintln!(
                    "提示: 当前工作区索引体积 {:.1} MB ({} 模式)，如需释放空间可运行 `fe cache prune` 或使用 `--no-cache`。",
                    env.data.index_bytes as f64 / (1024.0 * 1024.0),
                    env.data.index_mode
                );
            }
            emit(&env, format, &budget, format_build_index_text)
        }
        Commands::Annotate {
            apk,
            action,
            id,
            value,
            kind,
            author,
            output,
            file,
        } => {
            let session = open(&apk)?;
            if action == "export" {
                let t0 = std::time::Instant::now();
                let bundle = session.export_annotations_bundle()?;
                let sha = bundle.apk_sha256.clone();
                if let Some(out_path) = output {
                    let pretty = serde_json::to_string_pretty(&bundle)
                        .map_err(|e| QueryError::Internal(format!("serialize notes: {e}")))?;
                    std::fs::write(&out_path, pretty).map_err(|e| {
                        QueryError::InvalidArgument(format!(
                            "failed writing '{}': {e}",
                            out_path.display()
                        ))
                    })?;
                    let env = ResponseEnvelope::standalone(
                        "annotate.export",
                        sha,
                        serde_json::json!({
                            "path": out_path.display().to_string(),
                            "exported": bundle.annotations.len(),
                            "apk_sha256": bundle.apk_sha256,
                        }),
                        t0.elapsed().as_millis() as u64,
                    );
                    return emit(&env, format, &budget, |_| {
                        format!(
                            "已导出 {} 条批注/重命名至 {}",
                            bundle.annotations.len(),
                            out_path.display()
                        )
                    });
                }
                let env = ResponseEnvelope::standalone(
                    "annotate.export",
                    sha,
                    bundle,
                    t0.elapsed().as_millis() as u64,
                );
                return emit(&env, format, &budget, |e| {
                    serde_json::to_string_pretty(&e.data).unwrap_or_default()
                });
            }
            if action == "import" {
                let t0 = std::time::Instant::now();
                let src = file.ok_or_else(|| {
                    QueryError::InvalidArgument(
                        "import 需要指定 --file <notes.fe-notes.json> (或 --file - 从 stdin 读取)"
                            .into(),
                    )
                })?;
                let raw = if src == "-" {
                    read_stdin_all()?
                } else {
                    std::fs::read_to_string(&src).map_err(|e| {
                        QueryError::InvalidArgument(format!("failed reading '{src}': {e}"))
                    })?
                };
                let imported = session.import_annotations_bundle(&raw)?;
                let env = ResponseEnvelope::standalone(
                    "annotate.import",
                    session.sha256(),
                    serde_json::json!({ "imported": imported, "source": src }),
                    t0.elapsed().as_millis() as u64,
                );
                return emit(&env, format, &budget, |_| {
                    format!("已成功导入 {imported} 条批注/重命名 (来源: {src})")
                });
            }
            let act = match action.as_str() {
                "rename" => AnnotateAction::Upsert {
                    canonical_id: id
                        .ok_or_else(|| QueryError::InvalidArgument("--id required".into()))?,
                    kind: "rename".into(),
                    key: "alias".into(),
                    value: value
                        .ok_or_else(|| QueryError::InvalidArgument("--value required".into()))?,
                    author,
                },
                "comment" => AnnotateAction::Upsert {
                    canonical_id: id
                        .ok_or_else(|| QueryError::InvalidArgument("--id required".into()))?,
                    kind: "comment".into(),
                    key: "note".into(),
                    value: value
                        .ok_or_else(|| QueryError::InvalidArgument("--value required".into()))?,
                    author,
                },
                "tag" => {
                    let v = value
                        .ok_or_else(|| QueryError::InvalidArgument("--value required".into()))?;
                    AnnotateAction::Upsert {
                        canonical_id: id
                            .ok_or_else(|| QueryError::InvalidArgument("--id required".into()))?,
                        kind: "tag".into(),
                        key: v.clone(),
                        value: v,
                        author,
                    }
                }
                "bookmark" => AnnotateAction::Upsert {
                    canonical_id: id
                        .ok_or_else(|| QueryError::InvalidArgument("--id required".into()))?,
                    kind: "bookmark".into(),
                    key: "label".into(),
                    value: value.unwrap_or_else(|| "bookmark".into()),
                    author,
                },
                "delete" => AnnotateAction::Delete {
                    canonical_id: id
                        .ok_or_else(|| QueryError::InvalidArgument("--id required".into()))?,
                    kind: kind.unwrap_or_else(|| "comment".into()),
                    key: value,
                },
                "list" => AnnotateAction::List {
                    canonical_id: id,
                    kind,
                },
                other => {
                    return Err(QueryError::InvalidArgument(format!(
                        "unknown annotate action '{other}' (expected: rename|comment|tag|bookmark|delete|list|export|import)"
                    )));
                }
            };
            let env = session.annotate(act)?;
            emit(&env, format, &budget, format_annotate_text)
        }
        Commands::Mcp { apk } => {
            let mcp_cfg = McpServerConfig {
                default_apk: apk,
                cache_dir: cli.cache_dir,
                max_bytes: cli.max_bytes.unwrap_or(16 * 1024),
                spill_dir: budget.spill_dir,
            };
            let stdin = io::stdin();
            let stdout = io::stdout();
            run_mcp_stdio(stdin.lock(), stdout.lock(), &mcp_cfg)
                .map_err(|e| QueryError::Internal(format!("MCP stdio I/O error: {e}")))
        }
        Commands::Serve { apk, addr, dist } => {
            server::run_http_server(&addr, apk, cli.cache_dir, dist)
        }
        Commands::Outline { apk, class } => {
            let session = open(&apk)?;
            let env = session.outline(&class)?;
            emit(&env, format, &budget, format_outline_text)
        }
        Commands::Intel { apk } => {
            let session = open(&apk)?;
            let env = session.analyze_intel();
            emit(&env, format, &budget, format_intel_text)
        }
        Commands::Audit {
            apk,
            severity,
            reachable,
            limit,
            summary,
            rules,
            init_rules,
        } => {
            if init_rules {
                let target = query_engine::init_starter_rules_file(None)?;
                println!("Initialized starter custom SAST rules template: {}", target.display());
                if apk.is_none() {
                    return Ok(());
                }
            }
            let apk_path = apk.ok_or_else(|| {
                query_engine::QueryError::InvalidArgument(
                    "missing <APK> path (or pass --init-rules to create starter custom rules)".into(),
                )
            })?;
            let session = open(&apk_path)?;
            let opts = query_engine::AuditOptions {
                custom_rules_paths: rules,
                disable_default_rules: false,
            };
            let mut env = session.run_security_audit_with_options(&opts);
            let min_rank = severity_rank(&severity)?;
            if min_rank > 0 || reachable {
                env.data.code_findings.retain(|f| {
                    let sev_ok = severity_score(&f.severity) >= min_rank;
                    let reach_ok =
                        !reachable || matches!(f.reachability.as_str(), "exposed" | "config");
                    sev_ok && reach_ok
                });
            }
            emit(&env, format, &budget, |e| {
                format_audit_text_filtered(e, limit, summary)
            })
        }
        Commands::Deobf {
            apk,
            mapping,
            auto: _auto,
            pkg,
        } => {
            let session = open(&apk)?;
            let env = if let Some(map_path) = mapping {
                let text = std::fs::read_to_string(&map_path).map_err(|e| {
                    QueryError::InvalidArgument(format!(
                        "failed reading mapping file {}: {e}",
                        map_path.display()
                    ))
                })?;
                session.import_proguard_mapping(&text)?
            } else {
                session.auto_deobfuscate(pkg.as_deref())?
            };
            emit(&env, format, &budget, format_deobf_text)
        }
        Commands::Hierarchy { apk, class } => {
            let session = open(&apk)?;
            let env = session.type_hierarchy(&class)?;
            emit(&env, format, &budget, format_hierarchy_text)
        }
        Commands::Strings {
            apk,
            query,
            category,
            min_len,
            limit,
            decrypt,
        } => {
            let session = open(&apk)?;
            if decrypt {
                let env = session.scan_decrypted_strings(&query, limit);
                emit(&env, format, &budget, format_decrypted_strings_text)
            } else {
                let env = session.browse_strings(&query, &category, min_len, 0, limit);
                emit(&env, format, &budget, format_strings_text)
            }
        }
        Commands::Diff {
            base_apk,
            target_apk,
            class,
            no_audit,
        } => {
            let base = open(&base_apk)?;
            let target = open(&target_apk)?;
            if let Some(cls) = class {
                let env = base.diff_class_source(&target, &cls)?;
                emit(&env, format, &budget, format_diff_class_text)
            } else {
                let env = base.diff_with(&target, !no_audit);
                emit(&env, format, &budget, format_diff_text)
            }
        }
        Commands::Export {
            apk,
            out,
            pkg,
            main_pkg,
            all,
            smali,
            components,
            structure,
            native,
            native_libs,
            strings,
            report,
            audit,
            notes,
            gradle,
            no_java,
            no_resources,
            no_annotations,
            merge_inner,
            fold_coroutines,
            verbose,
        } => {
            let session = open(&apk)?;
            let is_text = matches!(format, OutputFormat::Text);
            let is_tty = std::io::IsTerminal::is_terminal(&std::io::stderr());
            let mut last_log_ms: u64 = 0;
            let mut last_phase = String::new();
            let env = session.export_project_with_progress(
                ExportOptions {
                    output_dir: out,
                    package_filter: pkg.clone(),
                    main_packages_only: main_pkg && pkg.is_none(),
                    export_java: !no_java,
                    export_smali: all || smali,
                    export_resources: !no_resources,
                    export_components: all || components,
                    export_structure: all || structure,
                    export_native: all || native,
                    export_native_binaries: all || native_libs,
                    export_strings: all || strings,
                    export_report: all || report,
                    export_audit: all || audit,
                    export_annotations: all || notes,
                    export_gradle: all || gradle,
                    apply_annotations: !no_annotations,
                    merge_inner_classes: merge_inner,
                    fold_coroutines,
                    verbose_per_dex: verbose,
                    ..Default::default()
                },
                |p| {
                    use std::io::Write;
                    let mut err = std::io::stderr();
                    if is_text && is_tty {
                        if p.phase == "done" {
                            let _ = write!(err, "\r{:80}\r", "");
                        } else {
                            let sec = p.elapsed_ms as f64 / 1000.0;
                            let _ = write!(
                                err,
                                "\r[FE 导出 {:>3}%] {} ({:.1}s)    ",
                                p.percent, p.message, sec
                            );
                        }
                        let _ = err.flush();
                    } else if !is_tty {
                        // Non-TTY / redirected log heartbeat on stderr (never pollutes JSON stdout):
                        // emit on phase transitions and every 5s so long exports never look hung.
                        let phase_changed = p.phase != last_phase;
                        let elapsed_due = p.elapsed_ms.saturating_sub(last_log_ms) >= 5000;
                        if phase_changed || elapsed_due || p.phase == "done" {
                            last_phase.clone_from(&p.phase);
                            last_log_ms = p.elapsed_ms;
                            let sec = p.elapsed_ms as f64 / 1000.0;
                            let _ = writeln!(
                                err,
                                "[fe-export {:>3}% | {:>5.1}s] {}",
                                p.percent, sec, p.message
                            );
                            let _ = err.flush();
                        }
                    }
                },
            )?;
            emit(&env, format, &budget, format_export_text)
        }
        Commands::Decode { input, xor } => {
            let t0 = std::time::Instant::now();
            let payload = read_input_arg(&input)?;
            let report = auto_decode(&payload, xor.as_deref());
            let env =
                ResponseEnvelope::standalone("decode", "", report, t0.elapsed().as_millis() as u64);
            emit(&env, format, &budget, |e| format_decode_text(&e.data))
        }
        Commands::Crypto {
            algorithm,
            input,
            key,
            iv,
            mode,
            padding,
            input_format,
            key_format,
            iv_format,
            encrypt,
            alphabet,
        } => {
            let t0 = std::time::Instant::now();
            let payload = read_input_arg(&input)?;
            let req = CipherRequest {
                algorithm,
                direction: if encrypt {
                    "encrypt".into()
                } else {
                    "decrypt".into()
                },
                input: payload,
                input_format,
                key,
                key_format,
                iv,
                iv_format,
                mode,
                padding,
                custom_alphabet: alphabet,
            };
            let result = run_cipher(&req)?;
            let env =
                ResponseEnvelope::standalone("crypto", "", result, t0.elapsed().as_millis() as u64);
            emit(&env, format, &budget, |e| format_crypto_text(&e.data))
        }
        Commands::Size { apk } => {
            let session = open(&apk)?;
            let env = session.analyze_size();
            emit(&env, format, &budget, format_size_text)
        }
        Commands::Dexdump { apk, dex } => {
            let session = open(&apk)?;
            let env = session.dexdump(dex.as_deref())?;
            emit(&env, format, &budget, format_dexdump_text)
        }
        Commands::XmlCompile { input, out, apk } => {
            let t0 = std::time::Instant::now();
            let res = compile_xml_file(&input, &out, apk.as_deref())?;
            let env = ResponseEnvelope::standalone(
                "xml-compile",
                "",
                res,
                t0.elapsed().as_millis() as u64,
            );
            emit(&env, format, &budget, |e| format_xml_compile_text(&e.data))
        }
        Commands::SmaliAsm { input, out } => {
            let t0 = std::time::Instant::now();
            let res = assemble_smali_path(&input, &out)?;
            let env =
                ResponseEnvelope::standalone("smali-asm", "", res, t0.elapsed().as_millis() as u64);
            emit(&env, format, &budget, |e| format_smali_asm_text(&e.data))
        }
        Commands::ArscPatch {
            input,
            out,
            set,
            values,
            config,
        } => {
            let t0 = std::time::Instant::now();
            let mut ops = Vec::new();
            for kv in &set {
                ops.push(parse_set_res_arg(kv, config.as_deref())?);
            }
            for vp in &values {
                let text = std::fs::read_to_string(vp).map_err(|e| {
                    QueryError::InvalidArgument(format!(
                        "failed reading values XML '{}': {e}",
                        vp.display()
                    ))
                })?;
                let mut parsed = parse_values_xml_patches(&text, vp.to_str());
                if let Some(ref cfg) = config {
                    for op in &mut parsed {
                        op.config = Some(cfg.clone());
                    }
                }
                ops.extend(parsed);
            }
            let res = patch_arsc_file(&input, &out, &ops)?;
            let env = ResponseEnvelope::standalone(
                "arsc-patch",
                "",
                res,
                t0.elapsed().as_millis() as u64,
            );
            emit(&env, format, &budget, |e| format_arsc_patch_text(&e.data))
        }
        Commands::Repack {
            apk,
            overlay,
            out,
            set_res,
            sign,
            ks,
            ks_pass,
            ks_alias,
            key_pass,
            key,
            cert,
        } => {
            let t0 = std::time::Instant::now();
            let req = SigningIdentityRequest {
                ks_path: ks.as_deref(),
                ks_pass: ks_pass.as_deref(),
                ks_alias: ks_alias.as_deref(),
                key_pass: key_pass.as_deref(),
                key_path: key.as_deref(),
                cert_path: cert.as_deref(),
            };
            let inline = if set_res.is_empty() {
                None
            } else {
                let mut ops = Vec::with_capacity(set_res.len());
                for kv in &set_res {
                    ops.push(parse_set_res_arg(kv, None)?);
                }
                Some(InlineRepackPatches {
                    arsc_ops: ops,
                    ..Default::default()
                })
            };
            let res = repack_apk_with_overlay(
                &apk,
                overlay.as_deref(),
                &out,
                sign,
                &req,
                inline.as_ref(),
            )?;
            let env =
                ResponseEnvelope::standalone("repack", "", res, t0.elapsed().as_millis() as u64);
            emit(&env, format, &budget, |e| format_repack_text(&e.data))
        }
        Commands::Resign {
            apk,
            out,
            ks,
            ks_pass,
            ks_alias,
            key_pass,
            key,
            cert,
        } => {
            let t0 = std::time::Instant::now();
            let req = SigningIdentityRequest {
                ks_path: ks.as_deref(),
                ks_pass: ks_pass.as_deref(),
                ks_alias: ks_alias.as_deref(),
                key_pass: key_pass.as_deref(),
                key_path: key.as_deref(),
                cert_path: cert.as_deref(),
            };
            let res = resign_apk_file(&apk, &out, &req)?;
            let env =
                ResponseEnvelope::standalone("resign", "", res, t0.elapsed().as_millis() as u64);
            emit(&env, format, &budget, |e| format_resign_text(&e.data))
        }
        Commands::Cache { action } => {
            let t0 = std::time::Instant::now();
            match action {
                CacheCommand::Ls => {
                    let summary = list_cache(cli.cache_dir.as_deref());
                    let env = ResponseEnvelope::standalone(
                        "cache.ls",
                        "",
                        summary,
                        t0.elapsed().as_millis() as u64,
                    );
                    emit(&env, format, &budget, |e| format_cache_ls_text(&e.data))
                }
                CacheCommand::Prune { ttl_days, max_mb } => {
                    let report = prune_cache(cli.cache_dir.as_deref(), ttl_days, max_mb);
                    let env = ResponseEnvelope::standalone(
                        "cache.prune",
                        "",
                        report,
                        t0.elapsed().as_millis() as u64,
                    );
                    emit(&env, format, &budget, |e| format_cache_prune_text(&e.data))
                }
                CacheCommand::Clear {
                    targets,
                    all,
                    with_notes,
                } => {
                    if !all && targets.is_empty() {
                        return Err(QueryError::InvalidArgument(
                            "请指定至少一个目标 (SHA-256 / 包名 / APK 路径)，或传 --all 清空全部索引".into(),
                        ));
                    }
                    let report = clear_cache(cli.cache_dir.as_deref(), &targets, all, with_notes);
                    let env = ResponseEnvelope::standalone(
                        "cache.clear",
                        "",
                        report,
                        t0.elapsed().as_millis() as u64,
                    );
                    emit(&env, format, &budget, |e| format_cache_prune_text(&e.data))
                }
            }
        }
        Commands::Recent { action } => {
            let t0 = std::time::Instant::now();
            let (cmd_name, items) = match action.unwrap_or(RecentCommand::Ls) {
                RecentCommand::Ls => ("recent.ls", list_recent_projects(cli.cache_dir.as_deref())),
                RecentCommand::Rm { path } => (
                    "recent.rm",
                    remove_recent_project(cli.cache_dir.as_deref(), &path),
                ),
                RecentCommand::Pin { path, unpin } => (
                    "recent.pin",
                    pin_recent_project(cli.cache_dir.as_deref(), &path, !unpin),
                ),
                RecentCommand::Clear { missing } => (
                    "recent.clear",
                    clear_recent_projects(cli.cache_dir.as_deref(), missing),
                ),
            };
            let env = ResponseEnvelope::standalone(
                cmd_name,
                "",
                items,
                t0.elapsed().as_millis() as u64,
            );
            emit(&env, format, &budget, |e| format_recent_text(&e.data))
        }
        Commands::Rules { action } => {
            let t0 = std::time::Instant::now();
            match action.unwrap_or(RulesCommand::Ls) {
                RulesCommand::Ls => {
                    let report = query_engine::list_custom_rules(None)?;
                    let env = ResponseEnvelope::standalone(
                        "rules_ls",
                        "",
                        report,
                        t0.elapsed().as_millis() as u64,
                    );
                    emit(&env, format, &budget, |e| {
                        let d = &e.data;
                        let mut s = format!(
                            "自定义 SAST 规则目录: {}\n规则文件: {} 个 | 生效规则: {} 条\n",
                            d.rules_dir,
                            d.files.len(),
                            d.rules.len()
                        );
                        for f in &d.files {
                            s.push_str(&format!(
                                "  [文件] {} ({} 条规则, {} B)\n",
                                f.name, f.rule_count, f.size_bytes
                            ));
                        }
                        for r in &d.rules {
                            s.push_str(&format!(
                                "  - [{}|{}|{}] {} ({}) ← {}\n",
                                r.rule.severity.to_ascii_uppercase(),
                                r.rule.cwe,
                                r.rule.target,
                                r.rule.title,
                                r.rule.id,
                                r.source_file
                            ));
                        }
                        for w in &d.warnings {
                            s.push_str(&format!("  ! {w}\n"));
                        }
                        s
                    })
                }
                RulesCommand::Import { file, name } => {
                    let report = if file == "-" {
                        let content = read_stdin_all()?;
                        let hint = name.as_deref().unwrap_or("imported-rules.yaml");
                        query_engine::import_custom_rules_from_str(&content, hint, None)?
                    } else if let Some(ref custom_name) = name {
                        let content = std::fs::read_to_string(&file).map_err(|e| {
                            QueryError::InvalidArgument(format!("无法读取规则文件 '{file}': {e}"))
                        })?;
                        query_engine::import_custom_rules_from_str(&content, custom_name, None)?
                    } else {
                        query_engine::import_custom_rules_file(std::path::Path::new(&file), None)?
                    };
                    let env = ResponseEnvelope::standalone(
                        "rules_import",
                        "",
                        report,
                        t0.elapsed().as_millis() as u64,
                    );
                    emit(&env, format, &budget, |e| {
                        let d = &e.data;
                        format!(
                            "已{}导入 {} 条自定义规则 -> {}",
                            if d.replaced { "覆盖" } else { "" },
                            d.imported_count,
                            d.saved_path
                        )
                    })
                }
                RulesCommand::Export {
                    out,
                    rule_format,
                    template,
                } => {
                    if let Some(ref out_path) = out {
                        let report = query_engine::export_custom_rules_to_file(
                            out_path,
                            rule_format.as_deref(),
                            template,
                            None,
                        )?;
                        let env = ResponseEnvelope::standalone(
                            "rules_export",
                            "",
                            report,
                            t0.elapsed().as_millis() as u64,
                        );
                        emit(&env, format, &budget, |e| {
                            format!(
                                "已导出 {} 条自定义规则 ({}) -> {}",
                                e.data.rule_count,
                                e.data.format,
                                e.data.path.as_deref().unwrap_or("-")
                            )
                        })
                    } else {
                        let fmt = rule_format.as_deref().unwrap_or("yaml");
                        let report = query_engine::export_custom_rules(fmt, template, None)?;
                        match format {
                            OutputFormat::Text => {
                                print!("{}", report.content);
                                Ok(())
                            }
                            OutputFormat::Json => {
                                let env = ResponseEnvelope::standalone(
                                    "rules_export",
                                    "",
                                    report,
                                    t0.elapsed().as_millis() as u64,
                                );
                                emit(&env, format, &budget, |e| e.data.content.clone())
                            }
                        }
                    }
                }
                RulesCommand::Init => {
                    let path = query_engine::init_starter_rules_file(None)?;
                    let env = ResponseEnvelope::standalone(
                        "rules_init",
                        "",
                        serde_json::json!({ "path": path.display().to_string() }),
                        t0.elapsed().as_millis() as u64,
                    );
                    emit(&env, format, &budget, |e| {
                        format!(
                            "已生成自定义 SAST 规则模板: {}",
                            e.data["path"].as_str().unwrap_or("")
                        )
                    })
                }
                RulesCommand::Rm { filename } => {
                    let removed = query_engine::delete_custom_rule_file(&filename, None)?;
                    let env = ResponseEnvelope::standalone(
                        "rules_rm",
                        "",
                        serde_json::json!({ "filename": filename, "removed": removed }),
                        t0.elapsed().as_millis() as u64,
                    );
                    emit(&env, format, &budget, |e| {
                        if e.data["removed"].as_bool().unwrap_or(false) {
                            format!("已删除规则文件: {}", e.data["filename"].as_str().unwrap_or(""))
                        } else {
                            format!("未找到规则文件: {}", e.data["filename"].as_str().unwrap_or(""))
                        }
                    })
                }
            }
        }
        Commands::Trace {
            apk,
            target,
            stack,
            out,
        } => {
            let session = open(&apk)?;
            let env = session.generate_trace_script(&target, stack)?;
            if let Some(out_path) = out {
                if let Some(parent) = out_path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    let _ = std::fs::create_dir_all(parent);
                }
                std::fs::write(&out_path, &env.data.script).map_err(|e| {
                    QueryError::Internal(format!("write trace script failed: {e}"))
                })?;
                println!(
                    "Wrote observational Frida trace script ({} methods) -> {}",
                    env.data.hooked_methods,
                    out_path.display()
                );
                Ok(())
            } else if matches!(format, OutputFormat::Text) {
                print!("{}", env.data.script);
                Ok(())
            } else {
                emit(&env, format, &budget, |e| e.data.script.clone())
            }
        }
        Commands::Adb { action } => {
            let t0 = std::time::Instant::now();
            match action {
                AdbCommand::Devices => {
                    let res = query_engine::adb_list_devices()?;
                    let env = ResponseEnvelope::standalone(
                        "adb_devices",
                        "",
                        res,
                        t0.elapsed().as_millis() as u64,
                    );
                    emit(&env, format, &budget, |e| {
                        let mut s = format!(
                            "ADB: {} ({} devices)\n",
                            e.data.adb_path,
                            e.data.devices.len()
                        );
                        for d in &e.data.devices {
                            s.push_str(&format!(
                                "  - {} [{}] model={} device={}\n",
                                d.serial,
                                d.state,
                                d.model.as_deref().unwrap_or("-"),
                                d.device.as_deref().unwrap_or("-")
                            ));
                        }
                        s
                    })
                }
                AdbCommand::Install { apk, serial } => {
                    let res = query_engine::adb_install_apk(&apk, serial.as_deref())?;
                    let env = ResponseEnvelope::standalone(
                        "adb_install",
                        "",
                        res,
                        t0.elapsed().as_millis() as u64,
                    );
                    emit(&env, format, &budget, |e| {
                        format!(
                            "$ {}\nexit={} | {}\n{}",
                            e.data.command, e.data.exit_code, e.data.stdout, e.data.stderr
                        )
                    })
                }
                AdbCommand::Launch {
                    package,
                    component,
                    uri,
                    serial,
                    dry_run,
                } => {
                    if dry_run {
                        let cmd = query_engine::format_adb_launch_command(
                            &package,
                            component.as_deref(),
                            uri.as_deref(),
                            serial.as_deref(),
                        );
                        println!("{cmd}");
                        return Ok(());
                    }
                    let res = query_engine::adb_launch_intent(
                        &package,
                        component.as_deref(),
                        uri.as_deref(),
                        serial.as_deref(),
                    )?;
                    let env = ResponseEnvelope::standalone(
                        "adb_launch",
                        "",
                        res,
                        t0.elapsed().as_millis() as u64,
                    );
                    emit(&env, format, &budget, |e| {
                        format!(
                            "$ {}\nexit={} | {}\n{}",
                            e.data.command, e.data.exit_code, e.data.stdout, e.data.stderr
                        )
                    })
                }
            }
        }
        Commands::Completions { shell } => {
            let script = completions::generate_completion_script(&shell).ok_or_else(|| {
                QueryError::InvalidArgument(format!(
                    "不支持的 shell '{shell}'，可选: zsh | bash | fish | powershell"
                ))
            })?;
            print!("{script}");
            Ok(())
        }
    }
}

fn read_stdin_all() -> Result<String, QueryError> {
    let mut buf = String::new();
    io::stdin()
        .read_to_string(&mut buf)
        .map_err(|e| QueryError::InvalidArgument(format!("failed reading stdin: {e}")))?;
    Ok(buf)
}

fn read_input_arg(raw: &str) -> Result<String, QueryError> {
    if raw == "-" {
        let s = read_stdin_all()?;
        Ok(s.trim_end_matches(&['\r', '\n'][..]).to_string())
    } else {
        Ok(raw.to_string())
    }
}

fn emit<T, F>(
    env: &ResponseEnvelope<T>,
    format: OutputFormat,
    budget: &BudgetConfig,
    render_text: F,
) -> Result<(), QueryError>
where
    T: Serialize,
    F: Fn(&ResponseEnvelope<T>) -> String,
{
    match format {
        OutputFormat::Json => {
            let s = serialize_with_budget(env, budget)?;
            println!("{s}");
        }
        OutputFormat::Text => {
            println!("{}", render_text(env));
        }
    }
    Ok(())
}


fn parse_set_res_arg(raw: &str, default_cfg: Option<&str>) -> Result<ArscPatchOp, QueryError> {
    let (lhs, val) = raw.split_once('=').ok_or_else(|| {
        QueryError::InvalidArgument(format!(
            "invalid resource patch '{raw}' (expected format: string/app_name=NewValue)"
        ))
    })?;
    let lhs_t = lhs.trim();
    let (target, cfg) = if let Some((t, c)) = lhs_t.rsplit_once('@')
        && !t.is_empty()
        && !c.is_empty()
    {
        (t.to_string(), Some(c.to_string()))
    } else {
        (lhs_t.to_string(), default_cfg.map(str::to_string))
    };
    Ok(ArscPatchOp {
        target,
        value: val.to_string(),
        config: cfg,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn clap_cli_definition_has_zero_flag_or_alias_conflicts() {
        Cli::command().debug_assert();
    }
}
