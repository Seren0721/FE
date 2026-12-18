//! Loopback-only (`127.0.0.1`) HTTP JSON API bridge for the FE GUI (`fe serve`).
//!
//! Zero external web-framework dependencies: binds strictly to loopback, validates Host header,
//! calls `query-engine` directly in-process, and optionally serves built `apps/gui/dist` assets.

use query_engine::{
    AnnotateAction, ApkSession, BuildRepackPayload, BuildResignPayload, BuildSmaliAsmPayload,
    BuildXmlCompilePayload, ClassesQuery, DecompileOptions, ExportOptions, Il2CppQuery,
    ManifestView, NativeQuery, QueryError, ResourceQuery, SearchQuery, XRefQuery,
    execute_build_repack, execute_build_resign, execute_build_smali_asm, execute_build_xml_compile,
};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

const MAX_CONCURRENT_CONNS: usize = 64;

fn lock_state(state: &Mutex<ServerState>) -> MutexGuard<'_, ServerState> {
    state.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

struct ConnGuard(Arc<AtomicUsize>);

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

struct ServerState {
    session: Option<Arc<ApkSession>>,
    apk_path: Option<PathBuf>,
    cache_dir: Option<PathBuf>,
    dist_dir: Option<PathBuf>,
}

pub fn run_http_server(
    addr: &str,
    initial_apk: Option<PathBuf>,
    cache_dir: Option<PathBuf>,
    dist_dir: Option<PathBuf>,
) -> Result<(), QueryError> {
    if !addr.starts_with("127.0.0.1:")
        && !addr.starts_with("[::1]:")
        && !addr.starts_with("localhost:")
    {
        return Err(QueryError::InvalidArgument(
            "fe serve only binds to loopback addresses (127.0.0.1 / [::1])".into(),
        ));
    }

    let mut initial_session = None;
    if let Some(ref p) = initial_apk {
        let mut s = ApkSession::open(p)?;
        if let Some(ref c) = cache_dir {
            s = s.with_cache_dir(c.clone());
        }
        let summary = s.inspect();
        let _ = query_engine::record_recent_project(cache_dir.as_deref(), p, &summary);
        initial_session = Some(Arc::new(s));
    }

    let state = Arc::new(Mutex::new(ServerState {
        session: initial_session,
        apk_path: initial_apk,
        cache_dir,
        dist_dir,
    }));

    let listener = TcpListener::bind(addr)
        .map_err(|e| QueryError::Internal(format!("failed binding {addr}: {e}")))?;
    eprintln!("FE local GUI bridge listening on http://{addr}");

    let active_conns = Arc::new(AtomicUsize::new(0));
    for mut stream in listener.incoming().flatten() {
        let prev = active_conns.fetch_add(1, Ordering::Relaxed);
        if prev >= MAX_CONCURRENT_CONNS {
            active_conns.fetch_sub(1, Ordering::Relaxed);
            let _ = write_json(
                &mut stream,
                503,
                &json!({ "error": "server busy: too many concurrent connections" }),
            );
            continue;
        }
        let guard_counter = Arc::clone(&active_conns);
        let st = Arc::clone(&state);
        std::thread::spawn(move || {
            let _conn_guard = ConnGuard(guard_counter);
            let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(120)));
            let _ = handle_connection(stream, st);
        });
    }
    Ok(())
}

fn handle_connection(mut stream: TcpStream, state: Arc<Mutex<ServerState>>) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line)? == 0 {
        return Ok(());
    }
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        return write_json(&mut stream, 400, &json!({ "error": "bad request" }));
    }
    let method = parts[0];
    let target = parts[1];

    let mut content_len: usize = 0;
    let mut host_header = String::new();
    let mut header_line = String::new();
    loop {
        header_line.clear();
        let n = reader.read_line(&mut header_line)?;
        if n == 0 || header_line == "\r\n" || header_line == "\n" {
            break;
        }
        if let Some((k, v)) = header_line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if kl == "content-length" {
                content_len = val.parse().unwrap_or(0).min(16 * 1024 * 1024);
            } else if kl == "host" {
                host_header = val.to_string();
            }
        }
    }

    // Strict loopback Host validation (prevents DNS rebinding)
    if !host_header.is_empty()
        && !host_header.starts_with("127.0.0.1")
        && !host_header.starts_with("localhost")
        && !host_header.starts_with("[::1]")
    {
        return write_json(&mut stream, 403, &json!({ "error": "forbidden host" }));
    }

    if method == "OPTIONS" {
        return write_cors_preflight(&mut stream);
    }

    let mut body_buf = vec![0u8; content_len];
    if content_len > 0 {
        reader.read_exact(&mut body_buf)?;
    }

    let (path, query_str) = target.split_once('?').unwrap_or((target, ""));
    let query_map = parse_query(query_str);

    if path.starts_with("/api/") {
        let body_json: Value = if body_buf.is_empty() {
            json!({})
        } else {
            serde_json::from_slice(&body_buf).unwrap_or_else(|_| json!({}))
        };
        let (status, payload) = dispatch_api(method, path, &query_map, &body_json, &state);
        return write_json(&mut stream, status, &payload);
    }

    // Serve built static GUI assets if available
    let dist_dir = state.lock().ok().and_then(|s| s.dist_dir.clone());
    if let Some(dist) = dist_dir {
        serve_static(&mut stream, &dist, path)
    } else {
        write_json(
            &mut stream,
            200,
            &json!({
                "service": "fe-local-api",
                "status": "ok",
                "hint": "Start apps/gui with `npm run dev` or pass `--dist apps/gui/dist`"
            }),
        )
    }
}

fn dispatch_api(
    method: &str,
    path: &str,
    q: &HashMap<String, String>,
    body: &Value,
    state: &Arc<Mutex<ServerState>>,
) -> (u16, Value) {
    if path == "/api/health" {
        let guard = lock_state(state);
        return (
            200,
            json!({
                "ok": true,
                "apk_path": guard.apk_path,
                "loaded": guard.session.is_some()
            }),
        );
    }

    if path == "/api/open" && method == "POST" {
        let Some(p) = body.get("path").and_then(Value::as_str) else {
            return (400, json!({ "error": "missing 'path'" }));
        };
        let cache_dir = lock_state(state).cache_dir.clone();
        let mut session = match ApkSession::open(p) {
            Ok(s) => s,
            Err(e) => return (400, json!({ "error": e.to_string() })),
        };
        if let Some(c) = cache_dir {
            session = session.with_cache_dir(c);
        }
        let session = Arc::new(session);
        let summary = session.inspect();
        let _ = query_engine::record_recent_project(
            lock_state(state).cache_dir.as_deref(),
            Path::new(p),
            &summary,
        );
        {
            let mut guard = lock_state(state);
            guard.apk_path = Some(PathBuf::from(p));
            guard.session = Some(session);
        }
        return (200, serde_json::to_value(summary).unwrap_or(Value::Null));
    }

    if path == "/api/rules" && method == "GET" {
        return match query_engine::list_custom_rules(None) {
            Ok(res) => (200, serde_json::to_value(res).unwrap_or(Value::Null)),
            Err(e) => (400, json!({ "error": e.to_string() })),
        };
    }
    if path == "/api/rules/import" && method == "POST" {
        let res = if let Some(content) = body.get("content").and_then(Value::as_str) {
            let filename = body
                .get("filename")
                .and_then(Value::as_str)
                .unwrap_or("imported-rules.yaml");
            query_engine::import_custom_rules_from_str(content, filename, None)
        } else if let Some(p) = body.get("path").and_then(Value::as_str) {
            query_engine::import_custom_rules_file(Path::new(p), None)
        } else {
            Err(QueryError::InvalidArgument(
                "missing 'content' or 'path'".into(),
            ))
        };
        return match res {
            Ok(val) => (200, serde_json::to_value(val).unwrap_or(Value::Null)),
            Err(e) => (400, json!({ "error": e.to_string() })),
        };
    }
    if path == "/api/rules/export" && method == "POST" {
        let fmt = body
            .get("format")
            .and_then(Value::as_str)
            .unwrap_or("yaml");
        let include_template = body
            .get("include_template")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        return match query_engine::export_custom_rules(fmt, include_template, None) {
            Ok(val) => (200, serde_json::to_value(val).unwrap_or(Value::Null)),
            Err(e) => (400, json!({ "error": e.to_string() })),
        };
    }
    if path == "/api/rules/init" && method == "POST" {
        return match query_engine::init_starter_rules_file(None) {
            Ok(p) => (200, json!({ "path": p.display().to_string() })),
            Err(e) => (400, json!({ "error": e.to_string() })),
        };
    }
    if path == "/api/rules/delete" && method == "POST" {
        let Some(filename) = body.get("filename").and_then(Value::as_str) else {
            return (400, json!({ "error": "missing 'filename'" }));
        };
        return match query_engine::delete_custom_rule_file(filename, None) {
            Ok(removed) => (200, json!({ "filename": filename, "removed": removed })),
            Err(e) => (400, json!({ "error": e.to_string() })),
        };
    }

    if path == "/api/adb/devices" && method == "GET" {
        return match query_engine::adb_list_devices() {
            Ok(res) => (200, serde_json::to_value(res).unwrap_or(Value::Null)),
            Err(e) => (400, json!({ "error": e.to_string() })),
        };
    }
    if path == "/api/adb/install" && method == "POST" {
        let Some(apk) = body.get("apk_path").and_then(Value::as_str) else {
            return (400, json!({ "error": "missing 'apk_path'" }));
        };
        let serial = body.get("serial").and_then(Value::as_str);
        return match query_engine::adb_install_apk(Path::new(apk), serial) {
            Ok(res) => (200, serde_json::to_value(res).unwrap_or(Value::Null)),
            Err(e) => (400, json!({ "error": e.to_string() })),
        };
    }
    if path == "/api/adb/launch" && method == "POST" {
        let pkg = body.get("package").and_then(Value::as_str).unwrap_or("");
        let comp = body.get("component").and_then(Value::as_str);
        let uri = body.get("uri").and_then(Value::as_str);
        let serial = body.get("serial").and_then(Value::as_str);
        return match query_engine::adb_launch_intent(pkg, comp, uri, serial) {
            Ok(res) => (200, serde_json::to_value(res).unwrap_or(Value::Null)),
            Err(e) => (400, json!({ "error": e.to_string() })),
        };
    }

    if path == "/api/recent" && method == "GET" {
        let cache_dir = lock_state(state).cache_dir.clone();
        let items = query_engine::list_recent_projects(cache_dir.as_deref());
        return (200, serde_json::to_value(items).unwrap_or(Value::Null));
    }
    if path == "/api/recent/pin" && method == "POST" {
        let Some(p) = body.get("path").and_then(Value::as_str) else {
            return (400, json!({ "error": "missing 'path'" }));
        };
        let pinned = body.get("pinned").and_then(Value::as_bool).unwrap_or(true);
        let cache_dir = lock_state(state).cache_dir.clone();
        let items = query_engine::pin_recent_project(cache_dir.as_deref(), p, pinned);
        return (200, serde_json::to_value(items).unwrap_or(Value::Null));
    }
    if path == "/api/recent/remove" && method == "POST" {
        let Some(p) = body.get("path").and_then(Value::as_str) else {
            return (400, json!({ "error": "missing 'path'" }));
        };
        let cache_dir = lock_state(state).cache_dir.clone();
        let items = query_engine::remove_recent_project(cache_dir.as_deref(), p);
        return (200, serde_json::to_value(items).unwrap_or(Value::Null));
    }
    if path == "/api/recent/clear" && method == "POST" {
        let missing_only = body
            .get("missing_only")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let cache_dir = lock_state(state).cache_dir.clone();
        let items = query_engine::clear_recent_projects(cache_dir.as_deref(), missing_only);
        return (200, serde_json::to_value(items).unwrap_or(Value::Null));
    }

    if path == "/api/cache" && method == "GET" {
        let cache_dir = lock_state(state).cache_dir.clone();
        let summary = query_engine::list_cache(cache_dir.as_deref());
        return (200, serde_json::to_value(summary).unwrap_or(Value::Null));
    }
    if path == "/api/cache/prune" && method == "POST" {
        let cache_dir = lock_state(state).cache_dir.clone();
        let ttl_days = body.get("ttl_days").and_then(Value::as_u64);
        let max_mb = body.get("max_mb").and_then(Value::as_u64);
        let report = query_engine::prune_cache(cache_dir.as_deref(), ttl_days, max_mb);
        return (200, serde_json::to_value(report).unwrap_or(Value::Null));
    }
    if path == "/api/cache/clear" && method == "POST" {
        let cache_dir = lock_state(state).cache_dir.clone();
        let targets: Vec<String> = body
            .get("targets")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default();
        let clear_all = body
            .get("clear_all")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let delete_notes = body
            .get("delete_notes")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let report =
            query_engine::clear_cache(cache_dir.as_deref(), &targets, clear_all, delete_notes);
        return (200, serde_json::to_value(report).unwrap_or(Value::Null));
    }

    if path == "/api/build/repack" && method == "POST" {
        return handle_build_repack(body);
    }
    if path == "/api/build/resign" && method == "POST" {
        return handle_build_resign(body);
    }
    if path == "/api/build/smali-asm" && method == "POST" {
        return handle_build_smali_asm(body);
    }
    if path == "/api/build/xml-compile" && method == "POST" {
        return handle_build_xml_compile(body);
    }

    let session = {
        let guard = lock_state(state);
        guard.session.as_ref().map(Arc::clone)
    };
    let Some(session) = session else {
        return (
            400,
            json!({ "error": "no APK loaded; POST /api/open with {\"path\": \"...\"}" }),
        );
    };

    let result: Result<Value, QueryError> = match path {
        "/api/inspect" => Ok(serde_json::to_value(session.inspect()).unwrap_or(Value::Null)),
        "/api/size" => Ok(serde_json::to_value(session.analyze_size()).unwrap_or(Value::Null)),
        "/api/dexdump" => session
            .dexdump(q.get("dex").map(String::as_str))
            .map(|v| serde_json::to_value(v).unwrap_or(Value::Null)),
        "/api/intel" => Ok(serde_json::to_value(session.analyze_intel()).unwrap_or(Value::Null)),
        "/api/audit" => {
            Ok(serde_json::to_value(session.run_security_audit()).unwrap_or(Value::Null))
        }
        "/api/deobf/mapping" if method == "POST" => {
            let text_res: Result<String, QueryError> = if let Some(raw) =
                body.get("mapping_text").and_then(Value::as_str)
            {
                Ok(raw.to_string())
            } else if let Some(p) = body.get("path").and_then(Value::as_str) {
                std::fs::read_to_string(p).map_err(|e| {
                    QueryError::InvalidArgument(format!("failed reading mapping file '{p}': {e}"))
                })
            } else {
                Err(QueryError::InvalidArgument(
                    "missing 'mapping_text' or 'path'".into(),
                ))
            };
            text_res.and_then(|text| {
                session
                    .import_proguard_mapping(&text)
                    .map(|v| serde_json::to_value(v).unwrap_or(Value::Null))
            })
        }
        "/api/deobf/auto" if method == "POST" => {
            let pkg = body.get("package_filter").and_then(Value::as_str);
            session
                .auto_deobfuscate(pkg)
                .map(|v| serde_json::to_value(v).unwrap_or(Value::Null))
        }
        "/api/export" if method == "POST" => serde_json::from_value::<ExportOptions>(body.clone())
            .map_err(|e| QueryError::InvalidArgument(format!("invalid export options: {e}")))
            .and_then(|opts| session.export_project(opts))
            .map(|v| serde_json::to_value(v).unwrap_or(Value::Null)),
        "/api/manifest" => {
            let view = match q.get("view").map(String::as_str).unwrap_or("full") {
                "xml" => ManifestView::Xml,
                "components_compact" => ManifestView::ComponentsCompact,
                "components" => ManifestView::Components,
                "deeplinks" => ManifestView::DeepLinks,
                _ => ManifestView::Full,
            };
            session
                .manifest(view)
                .map(|v| serde_json::to_value(v).unwrap_or(Value::Null))
        }
        "/api/sign" => Ok(serde_json::to_value(session.signatures()).unwrap_or(Value::Null)),
        "/api/res" => {
            let res_id = q
                .get("id")
                .and_then(|raw| u32::from_str_radix(raw.trim_start_matches("0x"), 16).ok());
            session
                .resources(ResourceQuery {
                    res_id,
                    search: q.get("search").cloned(),
                    res_type: q.get("type").cloned(),
                    file: q.get("file").cloned(),
                    limit: q.get("limit").and_then(|x| x.parse().ok()).unwrap_or(200),
                })
                .map(|v| serde_json::to_value(v).unwrap_or(Value::Null))
        }
        "/api/tree" => {
            let parent = q.get("parent").map(String::as_str);
            let offset = q.get("offset").and_then(|x| x.parse().ok()).unwrap_or(0);
            let limit = q.get("limit").and_then(|x| x.parse().ok()).unwrap_or(500);
            Ok(
                serde_json::to_value(session.tree_children(parent, offset, limit))
                    .unwrap_or(Value::Null),
            )
        }
        "/api/classes" => session
            .classes(ClassesQuery {
                pkg: q.get("pkg").cloned(),
                super_class: q.get("super").cloned(),
                dex: q.get("dex").cloned(),
                query: q.get("query").cloned(),
                limit: q.get("limit").and_then(|x| x.parse().ok()).unwrap_or(200),
                cursor: q.get("cursor").cloned(),
            })
            .map(|v| serde_json::to_value(v).unwrap_or(Value::Null)),
        "/api/outline" => {
            let cls = q.get("class").map(String::as_str).unwrap_or("");
            session
                .outline(cls)
                .map(|v| serde_json::to_value(v).unwrap_or(Value::Null))
        }
        "/api/decompile" => {
            let target = q.get("target").map(String::as_str).unwrap_or("");
            let raw_boilerplate = q
                .get("raw_boilerplate")
                .is_some_and(|v| v == "1" || v == "true");
            let fold_coroutines = q
                .get("fold_coroutines")
                .is_some_and(|v| v == "1" || v == "true");
            session
                .decompile(
                    target,
                    DecompileOptions {
                        strip_boilerplate: !raw_boilerplate,
                        fold_coroutines,
                        ..Default::default()
                    },
                )
                .map(|v| serde_json::to_value(v).unwrap_or(Value::Null))
        }
        "/api/disasm" => {
            let target = q.get("target").map(String::as_str).unwrap_or("");
            let cfg = q.get("cfg").is_some_and(|v| v == "1" || v == "true");
            session
                .disasm(target, cfg)
                .map(|v| serde_json::to_value(v).unwrap_or(Value::Null))
        }
        "/api/index-status" => Ok(json!({
            "ready": session.is_persistent_index_ready()
        })),
        "/api/build-index" => session
            .build_index()
            .map(|v| serde_json::to_value(v).unwrap_or(Value::Null)),
        "/api/native" => session
            .native(NativeQuery {
                member: q.get("member").cloned(),
                include_strings: q.get("strings").is_some_and(|v| v == "1" || v == "true"),
                parse_all_metadata: q.get("parse").is_some_and(|v| v == "1" || v == "true"),
                min_string_len: q.get("min_len").and_then(|x| x.parse().ok()).unwrap_or(6),
                string_limit: q.get("limit").and_then(|x| x.parse().ok()).unwrap_or(300),
            })
            .map(|v| serde_json::to_value(v).unwrap_or(Value::Null)),
        "/api/native/functions" => {
            let member = q.get("member").map(String::as_str).unwrap_or("");
            session
                .native_functions(member)
                .map(|v| serde_json::to_value(v).unwrap_or(Value::Null))
        }
        "/api/dev/trace" => {
            let target = q.get("target").map(String::as_str).unwrap_or("");
            let stack = q.get("stack").is_some_and(|v| v == "1" || v == "true");
            session
                .generate_trace_script(target, stack)
                .map(|v| serde_json::to_value(v).unwrap_or(Value::Null))
        }
        "/api/native/script" => {
            let member = q.get("member").map(String::as_str).unwrap_or("");
            let tool = q.get("tool").map(String::as_str).unwrap_or("ida");
            session
                .native_export_script(member, tool)
                .map(|v| serde_json::to_value(v).unwrap_or(Value::Null))
        }
        "/api/native/disasm" => {
            let member = q.get("member").map(String::as_str).unwrap_or("");
            let target = q.get("target").map(String::as_str).unwrap_or("");
            let max_insns = q
                .get("max_insns")
                .and_then(|x| x.parse().ok())
                .unwrap_or(512);
            let external = q
                .get("external")
                .is_some_and(|v| v == "1" || v == "true");
            session
                .native_disasm(member, target, max_insns, external)
                .map(|v| serde_json::to_value(v).unwrap_or(Value::Null))
        }
        "/api/xref" => {
            let xq = XRefQuery {
                to_id: q.get("to").cloned(),
                from_id: q.get("from").cloned(),
                kind: q.get("kind").cloned(),
                limit: q.get("limit").and_then(|x| x.parse().ok()).unwrap_or(100),
            };
            let res = if q.get("if_indexed").is_some_and(|v| v == "1" || v == "true") {
                session.xrefs_if_indexed(xq)
            } else {
                session.xrefs(xq)
            };
            res.map(|v| serde_json::to_value(v).unwrap_or(Value::Null))
        }
        "/api/callgraph" => {
            let from = q.get("from").map(String::as_str).unwrap_or("");
            let depth = q.get("depth").and_then(|x| x.parse().ok()).unwrap_or(2);
            let dir = q.get("direction").map(String::as_str).unwrap_or("callees");
            let res = if q.get("if_indexed").is_some_and(|v| v == "1" || v == "true") {
                session.callgraph_if_indexed(from, depth, dir)
            } else {
                session.callgraph(from, depth, dir)
            };
            res.map(|v| serde_json::to_value(v).unwrap_or(Value::Null))
        }
        "/api/search" => {
            let query = q.get("q").cloned().unwrap_or_default();
            let scopes = q
                .get("scopes")
                .map(|s| {
                    s.split(',')
                        .filter(|x| !x.is_empty())
                        .map(String::from)
                        .collect()
                })
                .unwrap_or_default();
            session
                .search(SearchQuery {
                    query,
                    scopes,
                    limit: q.get("limit").and_then(|x| x.parse().ok()).unwrap_or(50),
                    case_sensitive: q.get("case").is_some_and(|v| v == "1" || v == "true"),
                    exact: q.get("exact").is_some_and(|v| v == "1" || v == "true"),
                    regex: q.get("regex").is_some_and(|v| v == "1" || v == "true"),
                })
                .map(|v| serde_json::to_value(v).unwrap_or(Value::Null))
        }
        "/api/annotations" if method == "GET" => session
            .annotate(AnnotateAction::List {
                canonical_id: q.get("id").cloned(),
                kind: q.get("kind").cloned(),
            })
            .map(|v| serde_json::to_value(v).unwrap_or(Value::Null)),
        "/api/annotations" if method == "POST" => {
            let id = body
                .get("canonical_id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let kind = body
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or("comment")
                .to_string();
            let key = body
                .get("key")
                .and_then(Value::as_str)
                .unwrap_or(if kind == "rename" { "alias" } else { "note" })
                .to_string();
            let value = body
                .get("value")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let author = body
                .get("author")
                .and_then(Value::as_str)
                .unwrap_or("gui")
                .to_string();
            session
                .annotate(AnnotateAction::Upsert {
                    canonical_id: id,
                    kind,
                    key,
                    value,
                    author,
                })
                .map(|v| serde_json::to_value(v).unwrap_or(Value::Null))
        }
        "/api/annotations/delete" if method == "POST" => {
            let id = body
                .get("canonical_id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let kind = body
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or("comment")
                .to_string();
            let key = body.get("key").and_then(Value::as_str).map(String::from);
            session
                .annotate(AnnotateAction::Delete {
                    canonical_id: id,
                    kind,
                    key,
                })
                .map(|v| serde_json::to_value(v).unwrap_or(Value::Null))
        }
        "/api/notes/export" => session
            .export_annotations_bundle()
            .map(|v| serde_json::to_value(v).unwrap_or(Value::Null)),
        "/api/notes/import" if method == "POST" => {
            let raw = if let Some(text) = body.get("json").and_then(Value::as_str) {
                Ok(text.to_string())
            } else if let Some(p) = body.get("path").and_then(Value::as_str) {
                std::fs::read_to_string(p).map_err(|e| {
                    QueryError::InvalidArgument(format!("failed reading notes file '{p}': {e}"))
                })
            } else {
                Err(QueryError::InvalidArgument(
                    "missing 'json' or 'path'".into(),
                ))
            };
            raw.and_then(|s| session.import_annotations_bundle(&s))
                .map(|written| json!({ "imported": written }))
        }
        "/api/hierarchy" => {
            let cls = q.get("class").map(String::as_str).unwrap_or("");
            session
                .type_hierarchy(cls)
                .map(|v| serde_json::to_value(v).unwrap_or(Value::Null))
        }
        "/api/strings" => {
            let query = q.get("q").map(String::as_str).unwrap_or("");
            let cat = q.get("category").map(String::as_str).unwrap_or("all");
            let min_len = q.get("min_len").and_then(|x| x.parse().ok()).unwrap_or(4);
            let offset = q.get("offset").and_then(|x| x.parse().ok()).unwrap_or(0);
            let limit = q.get("limit").and_then(|x| x.parse().ok()).unwrap_or(120);
            Ok(
                serde_json::to_value(session.browse_strings(query, cat, min_len, offset, limit))
                    .unwrap_or(Value::Null),
            )
        }
        "/api/strings/decrypt" => {
            let query = q.get("q").map(String::as_str).unwrap_or("");
            let limit = q.get("limit").and_then(|x| x.parse().ok()).unwrap_or(250);
            Ok(serde_json::to_value(session.scan_decrypted_strings(query, limit))
                .unwrap_or(Value::Null))
        }
        "/api/il2cpp" => {
            let query = q
                .get("q")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let kind = q.get("kind").cloned();
            let limit = q.get("limit").and_then(|x| x.parse().ok()).unwrap_or(200);
            Ok(serde_json::to_value(session.il2cpp_metadata(Il2CppQuery {
                query,
                kind,
                limit,
            }))
            .unwrap_or(Value::Null))
        }
        "/api/diff" if method == "POST" => {
            let other_path = body
                .get("other_path")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            let include_audit = body
                .get("include_audit")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            ApkSession::open(other_path).map(|other| {
                serde_json::to_value(session.diff_with(&other, include_audit))
                    .unwrap_or(Value::Null)
            })
        }
        "/api/diff/class" if method == "POST" => {
            let other_path = body
                .get("other_path")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            let cls = body
                .get("class_name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            ApkSession::open(other_path)
                .and_then(|other| session.diff_class_source(&other, cls))
                .map(|v| serde_json::to_value(v).unwrap_or(Value::Null))
        }
        _ => {
            return (
                404,
                json!({ "error": format!("unknown api route: {path}") }),
            );
        }
    };

    match result {
        Ok(val) => (200, val),
        Err(err) => {
            let status = match err.exit_code() {
                2 => 400,
                4 => 404,
                _ => 500,
            };
            (status, json!({ "error": err.to_string() }))
        }
    }
}

fn serve_static(stream: &mut TcpStream, dist_dir: &Path, req_path: &str) -> std::io::Result<()> {
    let rel = req_path.trim_start_matches('/');
    let rel = if rel.is_empty() { "index.html" } else { rel };
    if rel.contains("..") {
        return write_json(stream, 403, &json!({ "error": "invalid path" }));
    }
    let mut full = dist_dir.join(rel);
    if !full.is_file() {
        full = dist_dir.join("index.html");
    }
    let Ok(bytes) = fs::read(&full) else {
        return write_json(stream, 404, &json!({ "error": "asset not found" }));
    };
    let mime = match full.extension().and_then(|e| e.to_str()) {
        Some("html") => "text/html; charset=utf-8",
        Some("js") | Some("mjs") => "application/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("json") => "application/json",
        _ => "application/octet-stream",
    };
    let hdr = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {mime}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        bytes.len()
    );
    stream.write_all(hdr.as_bytes())?;
    stream.write_all(&bytes)?;
    stream.flush()
}

fn write_cors_preflight(stream: &mut TcpStream) -> std::io::Result<()> {
    let hdr = "HTTP/1.1 204 No Content\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type\r\nConnection: close\r\n\r\n";
    stream.write_all(hdr.as_bytes())?;
    stream.flush()
}

fn write_json(stream: &mut TcpStream, status: u16, value: &Value) -> std::io::Result<()> {
    let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        _ => "Internal Server Error",
    };
    let hdr = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json; charset=utf-8\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(hdr.as_bytes())?;
    stream.write_all(&body)?;
    stream.flush()
}

fn parse_query(q: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(percent_decode(k), percent_decode(v));
        }
    }
    map
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(b) = u8::from_str_radix(hex, 16)
        {
            out.push(b);
            i += 3;
            continue;
        }
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn map_build_result<T: serde::Serialize>(res: Result<T, QueryError>) -> (u16, Value) {
    match res {
        Ok(val) => (200, serde_json::to_value(val).unwrap_or(Value::Null)),
        Err(err) => {
            let status = match err.exit_code() {
                2 => 400,
                4 => 404,
                _ => 500,
            };
            (status, json!({ "error": err.to_string() }))
        }
    }
}

fn handle_build_repack(body: &Value) -> (u16, Value) {
    match serde_json::from_value::<BuildRepackPayload>(body.clone()) {
        Ok(p) => map_build_result(execute_build_repack(p)),
        Err(e) => (400, json!({ "error": format!("invalid repack payload: {e}") })),
    }
}

fn handle_build_resign(body: &Value) -> (u16, Value) {
    match serde_json::from_value::<BuildResignPayload>(body.clone()) {
        Ok(p) => map_build_result(execute_build_resign(p)),
        Err(e) => (400, json!({ "error": format!("invalid resign payload: {e}") })),
    }
}

fn handle_build_smali_asm(body: &Value) -> (u16, Value) {
    match serde_json::from_value::<BuildSmaliAsmPayload>(body.clone()) {
        Ok(p) => map_build_result(execute_build_smali_asm(p)),
        Err(e) => (400, json!({ "error": format!("invalid smali-asm payload: {e}") })),
    }
}

fn handle_build_xml_compile(body: &Value) -> (u16, Value) {
    match serde_json::from_value::<BuildXmlCompilePayload>(body.clone()) {
        Ok(p) => map_build_result(execute_build_xml_compile(p)),
        Err(e) => (400, json!({ "error": format!("invalid xml-compile payload: {e}") })),
    }
}
