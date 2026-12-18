//! Tauri v2 in-process Rust backend for FE GUI.
//!
//! Calls `query-engine` directly inside the desktop process — zero CLI subprocess glue.
//! All commands are async and execute CPU/I/O work on `tauri::async_runtime::spawn_blocking`
//! using `Arc<ApkSession>`, keeping the macOS Cocoa/WebKit UI thread 100% responsive.

use query_engine::{
    AnnotateAction, ApkSession, BuildRepackPayload, BuildResignPayload, BuildSmaliAsmPayload,
    BuildXmlCompilePayload, ClassesQuery, DecompileOptions, ExportOptions, Il2CppQuery,
    ManifestView, NativeQuery, ResourceQuery, SearchQuery, XRefQuery, execute_build_repack,
    execute_build_resign, execute_build_smali_asm, execute_build_xml_compile,
};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, Emitter, State};

struct AppState {
    session: Mutex<Option<Arc<ApkSession>>>,
    diff_session: Mutex<Option<(String, Arc<ApkSession>)>>,
}

fn map_err<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}

fn current_session(state: &State<'_, AppState>) -> Result<Arc<ApkSession>, String> {
    let guard = state.session.lock().map_err(map_err)?;
    guard
        .as_ref()
        .map(Arc::clone)
        .ok_or_else(|| "尚未加载 APK 文件".to_string())
}

async fn run_blocking<F>(f: F) -> Result<Value, String>
where
    F: FnOnce() -> Result<Value, String> + Send + 'static,
{
    tauri::async_runtime::spawn_blocking(f)
        .await
        .map_err(|e| format!("后台任务执行失败: {e}"))?
}

#[tauri::command]
async fn fe_open_apk(path: String, state: State<'_, AppState>) -> Result<Value, String> {
    let (session, val) = tauri::async_runtime::spawn_blocking(move || {
        let session = Arc::new(ApkSession::open(&path).map_err(map_err)?);
        let summary = session.inspect();
        let _ = query_engine::record_recent_project(None, std::path::Path::new(&path), &summary);
        let val = serde_json::to_value(summary).map_err(map_err)?;
        Ok::<_, String>((session, val))
    })
    .await
    .map_err(|e| format!("打开 APK 任务异常: {e}"))??;

    *state.session.lock().map_err(map_err)? = Some(session);
    *state.diff_session.lock().map_err(map_err)? = None;
    Ok(val)
}

#[tauri::command]
async fn fe_index_status(state: State<'_, AppState>) -> Result<Value, String> {
    let s = current_session(&state)?;
    run_blocking(move || Ok(json!({ "ready": s.is_persistent_index_ready() }))).await
}

#[tauri::command]
async fn fe_build_index(state: State<'_, AppState>) -> Result<Value, String> {
    let s = current_session(&state)?;
    run_blocking(move || {
        let env = s.build_index().map_err(map_err)?;
        serde_json::to_value(env).map_err(map_err)
    })
    .await
}

#[tauri::command]
async fn fe_inspect(state: State<'_, AppState>) -> Result<Value, String> {
    let s = current_session(&state)?;
    run_blocking(move || serde_json::to_value(s.inspect()).map_err(map_err)).await
}

#[tauri::command]
async fn fe_intel(state: State<'_, AppState>) -> Result<Value, String> {
    let s = current_session(&state)?;
    run_blocking(move || serde_json::to_value(s.analyze_intel()).map_err(map_err)).await
}

#[tauri::command]
async fn fe_export(
    options: ExportOptions,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<Value, String> {
    let s = current_session(&state)?;
    run_blocking(move || {
        let env = s
            .export_project_with_progress(options, move |prog| {
                let _ = app.emit("fe-export-progress", &prog);
            })
            .map_err(map_err)?;
        serde_json::to_value(env).map_err(map_err)
    })
    .await
}

#[tauri::command]
async fn fe_reveal_path(path: String) -> Result<(), String> {
    let target = PathBuf::from(&path);
    if !target.exists() {
        return Err(format!("路径不存在: {path}"));
    }
    #[cfg(target_os = "macos")]
    {
        let mut cmd = std::process::Command::new("open");
        if target.is_file() {
            cmd.arg("-R");
        }
        let status = cmd
            .arg(&target)
            .status()
            .map_err(|e| format!("无法打开访达: {e}"))?;
        if !status.success() {
            return Err("打开访达失败".into());
        }
    }
    #[cfg(target_os = "linux")]
    {
        let status = std::process::Command::new("xdg-open")
            .arg(&target)
            .status()
            .map_err(|e| format!("无法打开文件管理器: {e}"))?;
        if !status.success() {
            return Err("打开文件管理器失败".into());
        }
    }
    #[cfg(target_os = "windows")]
    {
        // Note: Windows explorer.exe frequently returns exit code 1 even on success, so spawn detached.
        let mut cmd = std::process::Command::new("explorer");
        if target.is_file() {
            cmd.arg(format!("/select,{}", target.display()));
        } else {
            cmd.arg(&target);
        }
        cmd.spawn()
            .map_err(|e| format!("无法打开资源管理器: {e}"))?;
    }
    Ok(())
}

#[tauri::command]
async fn fe_manifest(view: Option<String>, state: State<'_, AppState>) -> Result<Value, String> {
    let s = current_session(&state)?;
    run_blocking(move || {
        let mv = match view.as_deref().unwrap_or("full") {
            "xml" => ManifestView::Xml,
            "components_compact" => ManifestView::ComponentsCompact,
            "components" => ManifestView::Components,
            "deeplinks" => ManifestView::DeepLinks,
            _ => ManifestView::Full,
        };
        serde_json::to_value(s.manifest(mv).map_err(map_err)?).map_err(map_err)
    })
    .await
}

#[tauri::command]
async fn fe_sign(state: State<'_, AppState>) -> Result<Value, String> {
    let s = current_session(&state)?;
    run_blocking(move || serde_json::to_value(s.signatures()).map_err(map_err)).await
}

#[tauri::command]
async fn fe_res(
    search: Option<String>,
    res_type: Option<String>,
    file: Option<String>,
    limit: Option<usize>,
    state: State<'_, AppState>,
) -> Result<Value, String> {
    let s = current_session(&state)?;
    run_blocking(move || {
        let env = s
            .resources(ResourceQuery {
                res_id: None,
                search,
                res_type,
                file,
                limit: limit.unwrap_or(200),
            })
            .map_err(map_err)?;
        serde_json::to_value(env).map_err(map_err)
    })
    .await
}

#[tauri::command]
async fn fe_tree(
    parent_id: Option<String>,
    offset: Option<usize>,
    limit: Option<usize>,
    state: State<'_, AppState>,
) -> Result<Value, String> {
    let s = current_session(&state)?;
    run_blocking(move || {
        let res = s.tree_children(
            parent_id.as_deref(),
            offset.unwrap_or(0),
            limit.unwrap_or(500),
        );
        serde_json::to_value(res).map_err(map_err)
    })
    .await
}

#[tauri::command]
async fn fe_classes(
    pkg: Option<String>,
    query: Option<String>,
    limit: Option<usize>,
    cursor: Option<String>,
    state: State<'_, AppState>,
) -> Result<Value, String> {
    let s = current_session(&state)?;
    run_blocking(move || {
        let env = s
            .classes(ClassesQuery {
                pkg,
                super_class: None,
                dex: None,
                query,
                limit: limit.unwrap_or(200),
                cursor,
            })
            .map_err(map_err)?;
        serde_json::to_value(env).map_err(map_err)
    })
    .await
}

#[tauri::command]
async fn fe_outline(class_id: String, state: State<'_, AppState>) -> Result<Value, String> {
    let s = current_session(&state)?;
    run_blocking(move || {
        serde_json::to_value(s.outline(&class_id).map_err(map_err)?).map_err(map_err)
    })
    .await
}

#[tauri::command]
async fn fe_decompile(
    target: String,
    raw_boilerplate: Option<bool>,
    fold_coroutines: Option<bool>,
    state: State<'_, AppState>,
) -> Result<Value, String> {
    let s = current_session(&state)?;
    run_blocking(move || {
        serde_json::to_value(
            s.decompile(
                &target,
                DecompileOptions {
                    strip_boilerplate: !raw_boilerplate.unwrap_or(false),
                    fold_coroutines: fold_coroutines.unwrap_or(false),
                    ..Default::default()
                },
            )
            .map_err(map_err)?,
        )
        .map_err(map_err)
    })
    .await
}

#[tauri::command]
async fn fe_disasm(target: String, cfg: bool, state: State<'_, AppState>) -> Result<Value, String> {
    let s = current_session(&state)?;
    run_blocking(move || {
        serde_json::to_value(s.disasm(&target, cfg).map_err(map_err)?).map_err(map_err)
    })
    .await
}

#[tauri::command]
async fn fe_native(
    member: Option<String>,
    strings: bool,
    parse_all: Option<bool>,
    state: State<'_, AppState>,
) -> Result<Value, String> {
    let s = current_session(&state)?;
    run_blocking(move || {
        let env = s
            .native(NativeQuery {
                member,
                include_strings: strings,
                parse_all_metadata: parse_all.unwrap_or(false),
                min_string_len: 6,
                string_limit: 400,
            })
            .map_err(map_err)?;
        serde_json::to_value(env).map_err(map_err)
    })
    .await
}

#[tauri::command]
async fn fe_native_functions(member: String, state: State<'_, AppState>) -> Result<Value, String> {
    let s = current_session(&state)?;
    run_blocking(move || {
        let env = s.native_functions(&member).map_err(map_err)?;
        serde_json::to_value(env).map_err(map_err)
    })
    .await
}

#[tauri::command]
async fn fe_native_export_script(
    member: String,
    tool: String,
    state: State<'_, AppState>,
) -> Result<Value, String> {
    let s = current_session(&state)?;
    run_blocking(move || {
        let env = s.native_export_script(&member, &tool).map_err(map_err)?;
        serde_json::to_value(env).map_err(map_err)
    })
    .await
}

#[tauri::command]
async fn fe_trace_script(
    target: String,
    include_stack: Option<bool>,
    state: State<'_, AppState>,
) -> Result<Value, String> {
    let s = current_session(&state)?;
    let with_stack = include_stack.unwrap_or(false);
    run_blocking(move || {
        let env = s.generate_trace_script(&target, with_stack).map_err(map_err)?;
        serde_json::to_value(env).map_err(map_err)
    })
    .await
}

#[tauri::command]
async fn fe_adb_devices() -> Result<Value, String> {
    run_blocking(|| {
        let res = query_engine::adb_list_devices().map_err(map_err)?;
        serde_json::to_value(res).map_err(map_err)
    })
    .await
}

#[tauri::command]
async fn fe_adb_install(apk_path: String, serial: Option<String>) -> Result<Value, String> {
    run_blocking(move || {
        let res = query_engine::adb_install_apk(std::path::Path::new(&apk_path), serial.as_deref())
            .map_err(map_err)?;
        serde_json::to_value(res).map_err(map_err)
    })
    .await
}

#[tauri::command]
async fn fe_adb_launch(
    package: String,
    component: Option<String>,
    uri: Option<String>,
    serial: Option<String>,
) -> Result<Value, String> {
    run_blocking(move || {
        let res = query_engine::adb_launch_intent(
            &package,
            component.as_deref(),
            uri.as_deref(),
            serial.as_deref(),
        )
        .map_err(map_err)?;
        serde_json::to_value(res).map_err(map_err)
    })
    .await
}

#[tauri::command]
async fn fe_native_disasm(
    member: String,
    target: String,
    max_insns: Option<usize>,
    external_decomp: Option<bool>,
    state: State<'_, AppState>,
) -> Result<Value, String> {
    let s = current_session(&state)?;
    run_blocking(move || {
        let env = s
            .native_disasm(
                &member,
                &target,
                max_insns.unwrap_or(512),
                external_decomp.unwrap_or(false),
            )
            .map_err(map_err)?;
        serde_json::to_value(env).map_err(map_err)
    })
    .await
}

#[tauri::command]
async fn fe_xref(
    to_id: Option<String>,
    from_id: Option<String>,
    kind: Option<String>,
    if_indexed: Option<bool>,
    state: State<'_, AppState>,
) -> Result<Value, String> {
    let s = current_session(&state)?;
    run_blocking(move || {
        let xq = XRefQuery {
            to_id,
            from_id,
            kind,
            limit: 150,
        };
        let env = if if_indexed.unwrap_or(true) {
            s.xrefs_if_indexed(xq).map_err(map_err)?
        } else {
            s.xrefs(xq).map_err(map_err)?
        };
        serde_json::to_value(env).map_err(map_err)
    })
    .await
}

#[tauri::command]
async fn fe_callgraph(
    from: String,
    depth: usize,
    direction: String,
    if_indexed: Option<bool>,
    state: State<'_, AppState>,
) -> Result<Value, String> {
    let s = current_session(&state)?;
    run_blocking(move || {
        let env = if if_indexed.unwrap_or(true) {
            s.callgraph_if_indexed(&from, depth, &direction)
                .map_err(map_err)?
        } else {
            s.callgraph(&from, depth, &direction).map_err(map_err)?
        };
        serde_json::to_value(env).map_err(map_err)
    })
    .await
}

#[tauri::command]
async fn fe_search(
    query: String,
    scopes: Vec<String>,
    case_sensitive: Option<bool>,
    exact: Option<bool>,
    regex: Option<bool>,
    state: State<'_, AppState>,
) -> Result<Value, String> {
    let s = current_session(&state)?;
    run_blocking(move || {
        let env = s
            .search(SearchQuery {
                query,
                scopes,
                limit: 80,
                case_sensitive: case_sensitive.unwrap_or(false),
                exact: exact.unwrap_or(false),
                regex: regex.unwrap_or(false),
            })
            .map_err(map_err)?;
        serde_json::to_value(env).map_err(map_err)
    })
    .await
}

#[tauri::command]
async fn fe_cache_list() -> Result<Value, String> {
    run_blocking(move || {
        let summary = query_engine::list_cache(None);
        serde_json::to_value(summary).map_err(map_err)
    })
    .await
}

#[tauri::command]
async fn fe_cache_prune(
    ttl_days: Option<u64>,
    max_mb: Option<u64>,
) -> Result<Value, String> {
    run_blocking(move || {
        let report = query_engine::prune_cache(None, ttl_days, max_mb);
        serde_json::to_value(report).map_err(map_err)
    })
    .await
}

#[tauri::command]
async fn fe_cache_clear(
    targets: Vec<String>,
    clear_all: Option<bool>,
    delete_notes: Option<bool>,
) -> Result<Value, String> {
    run_blocking(move || {
        let report = query_engine::clear_cache(
            None,
            &targets,
            clear_all.unwrap_or(false),
            delete_notes.unwrap_or(false),
        );
        serde_json::to_value(report).map_err(map_err)
    })
    .await
}

#[tauri::command]
async fn fe_recent_list() -> Result<Value, String> {
    run_blocking(move || {
        let items = query_engine::list_recent_projects(None);
        serde_json::to_value(items).map_err(map_err)
    })
    .await
}

#[tauri::command]
async fn fe_recent_pin(path: String, pinned: bool) -> Result<Value, String> {
    run_blocking(move || {
        let items = query_engine::pin_recent_project(None, &path, pinned);
        serde_json::to_value(items).map_err(map_err)
    })
    .await
}

#[tauri::command]
async fn fe_recent_remove(path: String) -> Result<Value, String> {
    run_blocking(move || {
        let items = query_engine::remove_recent_project(None, &path);
        serde_json::to_value(items).map_err(map_err)
    })
    .await
}

#[tauri::command]
async fn fe_recent_clear(missing_only: Option<bool>) -> Result<Value, String> {
    run_blocking(move || {
        let items = query_engine::clear_recent_projects(None, missing_only.unwrap_or(false));
        serde_json::to_value(items).map_err(map_err)
    })
    .await
}

#[tauri::command]
async fn fe_annotate_list(state: State<'_, AppState>) -> Result<Value, String> {
    let s = current_session(&state)?;
    run_blocking(move || {
        let env = s
            .annotate(AnnotateAction::List {
                canonical_id: None,
                kind: None,
            })
            .map_err(map_err)?;
        serde_json::to_value(env).map_err(map_err)
    })
    .await
}

#[tauri::command]
async fn fe_annotate_upsert(
    canonical_id: String,
    kind: String,
    key: String,
    value: String,
    state: State<'_, AppState>,
) -> Result<Value, String> {
    let s = current_session(&state)?;
    run_blocking(move || {
        let env = s
            .annotate(AnnotateAction::Upsert {
                canonical_id,
                kind,
                key,
                value,
                author: "gui".into(),
            })
            .map_err(map_err)?;
        serde_json::to_value(env).map_err(map_err)
    })
    .await
}

#[tauri::command]
async fn fe_audit(state: State<'_, AppState>) -> Result<Value, String> {
    let s = current_session(&state)?;
    run_blocking(move || {
        let env = s.run_security_audit();
        serde_json::to_value(env).map_err(map_err)
    })
    .await
}

#[tauri::command]
async fn fe_deobf_mapping(path: String, state: State<'_, AppState>) -> Result<Value, String> {
    let s = current_session(&state)?;
    run_blocking(move || {
        let meta = std::fs::metadata(&path)
            .map_err(|e| format!("无法读取 mapping 文件 {path}: {e}"))?;
        if meta.len() > 64 * 1024 * 1024 {
            return Err("mapping.txt 文件超过 64 MB 安全限制".into());
        }
        let text = std::fs::read_to_string(&path)
            .map_err(|e| format!("无法读取 mapping 文件 {path}: {e}"))?;
        let env = s.import_proguard_mapping(&text).map_err(map_err)?;
        serde_json::to_value(env).map_err(map_err)
    })
    .await
}

#[tauri::command]
async fn fe_deobf_auto(
    package_filter: Option<String>,
    state: State<'_, AppState>,
) -> Result<Value, String> {
    let s = current_session(&state)?;
    run_blocking(move || {
        let env = s
            .auto_deobfuscate(package_filter.as_deref())
            .map_err(map_err)?;
        serde_json::to_value(env).map_err(map_err)
    })
    .await
}

#[tauri::command]
async fn fe_annotate_delete(
    canonical_id: String,
    kind: String,
    key: Option<String>,
    state: State<'_, AppState>,
) -> Result<Value, String> {
    let s = current_session(&state)?;
    run_blocking(move || {
        let env = s
            .annotate(AnnotateAction::Delete {
                canonical_id,
                kind,
                key,
            })
            .map_err(map_err)?;
        serde_json::to_value(env).map_err(map_err)
    })
    .await
}

#[tauri::command]
async fn fe_rules_list() -> Result<Value, String> {
    run_blocking(move || {
        let report = query_engine::list_custom_rules(None).map_err(map_err)?;
        serde_json::to_value(report).map_err(map_err)
    })
    .await
}

#[tauri::command]
async fn fe_rules_import_file(path: String) -> Result<Value, String> {
    run_blocking(move || {
        let report =
            query_engine::import_custom_rules_file(std::path::Path::new(&path), None)
                .map_err(map_err)?;
        serde_json::to_value(report).map_err(map_err)
    })
    .await
}

#[tauri::command]
async fn fe_rules_import_text(content: String, filename: String) -> Result<Value, String> {
    run_blocking(move || {
        let report =
            query_engine::import_custom_rules_from_str(&content, &filename, None)
                .map_err(map_err)?;
        serde_json::to_value(report).map_err(map_err)
    })
    .await
}

#[tauri::command]
async fn fe_rules_export_file(
    path: String,
    format: Option<String>,
    include_template: bool,
) -> Result<Value, String> {
    run_blocking(move || {
        let report = query_engine::export_custom_rules_to_file(
            std::path::Path::new(&path),
            format.as_deref(),
            include_template,
            None,
        )
        .map_err(map_err)?;
        serde_json::to_value(report).map_err(map_err)
    })
    .await
}

#[tauri::command]
async fn fe_rules_init() -> Result<Value, String> {
    run_blocking(move || {
        let path = query_engine::init_starter_rules_file(None).map_err(map_err)?;
        Ok(json!({ "path": path.display().to_string() }))
    })
    .await
}

#[tauri::command]
async fn fe_rules_delete(filename: String) -> Result<Value, String> {
    run_blocking(move || {
        let removed = query_engine::delete_custom_rule_file(&filename, None).map_err(map_err)?;
        Ok(json!({ "filename": filename, "removed": removed }))
    })
    .await
}

#[tauri::command]
async fn fe_notes_export_file(path: String, state: State<'_, AppState>) -> Result<Value, String> {
    let s = current_session(&state)?;
    run_blocking(move || {
        let bundle = s.export_annotations_bundle().map_err(map_err)?;
        let count = bundle.annotations.len();
        let pretty = serde_json::to_string_pretty(&bundle).map_err(map_err)?;
        std::fs::write(&path, pretty).map_err(|e| format!("无法写入笔记文件 {path}: {e}"))?;
        Ok(json!({ "path": path, "exported": count }))
    })
    .await
}

#[tauri::command]
async fn fe_notes_import_file(path: String, state: State<'_, AppState>) -> Result<Value, String> {
    let s = current_session(&state)?;
    run_blocking(move || {
        let meta = std::fs::metadata(&path).map_err(|e| format!("无法读取笔记文件 {path}: {e}"))?;
        if meta.len() > 32 * 1024 * 1024 {
            return Err("笔记 JSON 文件超过 32 MB 限制".into());
        }
        let raw =
            std::fs::read_to_string(&path).map_err(|e| format!("无法读取笔记文件 {path}: {e}"))?;
        let count = s.import_annotations_bundle(&raw).map_err(map_err)?;
        Ok(json!({ "imported": count }))
    })
    .await
}

#[tauri::command]
async fn fe_hierarchy(class_name: String, state: State<'_, AppState>) -> Result<Value, String> {
    let s = current_session(&state)?;
    run_blocking(move || {
        let env = s.type_hierarchy(&class_name).map_err(map_err)?;
        serde_json::to_value(env).map_err(map_err)
    })
    .await
}

#[tauri::command]
async fn fe_strings(
    query: String,
    category: String,
    min_len: usize,
    offset: usize,
    limit: usize,
    state: State<'_, AppState>,
) -> Result<Value, String> {
    let s = current_session(&state)?;
    run_blocking(move || {
        let env = s.browse_strings(&query, &category, min_len, offset, limit);
        serde_json::to_value(env).map_err(map_err)
    })
    .await
}

#[tauri::command]
async fn fe_strings_decrypt(
    query: String,
    limit: usize,
    state: State<'_, AppState>,
) -> Result<Value, String> {
    let s = current_session(&state)?;
    run_blocking(move || {
        let env = s.scan_decrypted_strings(&query, limit);
        serde_json::to_value(env).map_err(map_err)
    })
    .await
}

#[tauri::command]
async fn fe_diff_apk(
    other_path: String,
    include_audit: bool,
    state: State<'_, AppState>,
) -> Result<Value, String> {
    let base = current_session(&state)?;
    let cached_other = {
        let guard = state.diff_session.lock().map_err(map_err)?;
        guard
            .as_ref()
            .filter(|(p, _)| p == &other_path)
            .map(|(_, s)| Arc::clone(s))
    };
    let path_clone = other_path.clone();
    let (other, val) = tauri::async_runtime::spawn_blocking(move || {
        let other = match cached_other {
            Some(s) => s,
            None => Arc::new(ApkSession::open(&path_clone).map_err(map_err)?),
        };
        let env = base.diff_with(&other, include_audit);
        let val = serde_json::to_value(env).map_err(map_err)?;
        Ok::<_, String>((other, val))
    })
    .await
    .map_err(|e| format!("APK 对比任务异常: {e}"))??;

    *state.diff_session.lock().map_err(map_err)? = Some((other_path, other));
    Ok(val)
}

#[tauri::command]
async fn fe_size(state: State<'_, AppState>) -> Result<Value, String> {
    let s = current_session(&state)?;
    run_blocking(move || serde_json::to_value(s.analyze_size()).map_err(map_err)).await
}

#[tauri::command]
async fn fe_dexdump(dex: Option<String>, state: State<'_, AppState>) -> Result<Value, String> {
    let s = current_session(&state)?;
    run_blocking(move || {
        serde_json::to_value(s.dexdump(dex.as_deref()).map_err(map_err)?).map_err(map_err)
    })
    .await
}

#[tauri::command]
async fn fe_diff_class(class_name: String, state: State<'_, AppState>) -> Result<Value, String> {
    let base = current_session(&state)?;
    let other = {
        let guard = state.diff_session.lock().map_err(map_err)?;
        guard
            .as_ref()
            .map(|(_, s)| Arc::clone(s))
            .ok_or_else(|| "尚未选择对比目标 APK".to_string())?
    };
    run_blocking(move || {
        let env = base.diff_class_source(&other, &class_name).map_err(map_err)?;
        serde_json::to_value(env).map_err(map_err)
    })
    .await
}

#[tauri::command]
async fn fe_build_repack(payload: BuildRepackPayload) -> Result<Value, String> {
    run_blocking(move || {
        let res = execute_build_repack(payload).map_err(map_err)?;
        serde_json::to_value(res).map_err(map_err)
    })
    .await
}

#[tauri::command]
async fn fe_build_resign(payload: BuildResignPayload) -> Result<Value, String> {
    run_blocking(move || {
        let res = execute_build_resign(payload).map_err(map_err)?;
        serde_json::to_value(res).map_err(map_err)
    })
    .await
}

#[tauri::command]
async fn fe_build_smali_asm(payload: BuildSmaliAsmPayload) -> Result<Value, String> {
    run_blocking(move || {
        let res = execute_build_smali_asm(payload).map_err(map_err)?;
        serde_json::to_value(res).map_err(map_err)
    })
    .await
}

#[tauri::command]
async fn fe_build_xml_compile(payload: BuildXmlCompilePayload) -> Result<Value, String> {
    run_blocking(move || {
        let res = execute_build_xml_compile(payload).map_err(map_err)?;
        serde_json::to_value(res).map_err(map_err)
    })
    .await
}

#[tauri::command]
async fn fe_il2cpp(
    query: Option<String>,
    kind: Option<String>,
    limit: Option<usize>,
    state: State<'_, AppState>,
) -> Result<Value, String> {
    let s = current_session(&state)?;
    run_blocking(move || {
        let env = s.il2cpp_metadata(Il2CppQuery {
            query,
            kind,
            limit: limit.unwrap_or(200),
        });
        serde_json::to_value(env).map_err(map_err)
    })
    .await
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    // Background automatic 14-day idle TTL + disk-quota index cleanup on desktop launch
    std::thread::spawn(|| {
        let _ = query_engine::prune_cache(None, None, None);
    });

    let initial_session = std::env::args()
        .nth(1)
        .filter(|arg| !arg.starts_with('-'))
        .and_then(|path| {
            let session = ApkSession::open(&path).ok()?;
            let summary = session.inspect();
            let _ = query_engine::record_recent_project(
                None,
                std::path::Path::new(&path),
                &summary,
            );
            Some(Arc::new(session))
        });

    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(AppState {
            session: Mutex::new(initial_session),
            diff_session: Mutex::new(None),
        })
        .invoke_handler(tauri::generate_handler![
            fe_open_apk,
            fe_cache_list,
            fe_cache_prune,
            fe_cache_clear,
            fe_recent_list,
            fe_recent_pin,
            fe_recent_remove,
            fe_recent_clear,
            fe_index_status,
            fe_build_index,
            fe_inspect,
            fe_size,
            fe_dexdump,
            fe_intel,
            fe_export,
            fe_reveal_path,
            fe_manifest,
            fe_sign,
            fe_res,
            fe_tree,
            fe_classes,
            fe_outline,
            fe_decompile,
            fe_disasm,
            fe_native,
            fe_native_functions,
            fe_native_export_script,
            fe_trace_script,
            fe_adb_devices,
            fe_adb_install,
            fe_adb_launch,
            fe_native_disasm,
            fe_xref,
            fe_callgraph,
            fe_search,
            fe_annotate_list,
            fe_annotate_upsert,
            fe_annotate_delete,
            fe_notes_export_file,
            fe_notes_import_file,
            fe_rules_list,
            fe_rules_import_file,
            fe_rules_import_text,
            fe_rules_export_file,
            fe_rules_init,
            fe_rules_delete,
            fe_audit,
            fe_deobf_mapping,
            fe_deobf_auto,
            fe_hierarchy,
            fe_strings,
            fe_strings_decrypt,
            fe_il2cpp,
            fe_diff_apk,
            fe_diff_class,
            fe_build_repack,
            fe_build_resign,
            fe_build_smali_asm,
            fe_build_xml_compile,
        ])
        .run(tauri::generate_context!())
        .expect("error while running FE desktop workbench");
}
