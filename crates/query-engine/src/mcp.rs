//! Standard JSON-RPC 2.0 stdio Model Context Protocol (MCP) Server (`fe mcp`).
//!
//! Exposes FE's progressive-disclosure APK reverse engineering tools directly to AI agents
//! (including MCP-compatible AI coding assistants) with deterministic JSON output budgets.

use crate::{
    AnnotateAction, ApkSession, AuditOptions, BudgetConfig, CipherRequest, ClassesQuery,
    DecompileOptions, Il2CppQuery, ManifestView, NativeQuery, QueryError, ResourceQuery,
    ResponseEnvelope, SearchQuery, XRefQuery, auto_decode, run_cipher, serialize_with_budget,
};
use serde_json::{Value, json};
use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::time::Instant;

pub struct McpServerConfig {
    pub default_apk: Option<PathBuf>,
    pub cache_dir: Option<PathBuf>,
    pub max_bytes: usize,
    pub spill_dir: PathBuf,
}

impl Default for McpServerConfig {
    fn default() -> Self {
        Self {
            default_apk: None,
            cache_dir: None,
            max_bytes: 16 * 1024, // 16 KiB default AI-safe inline budget per ARCHITECTURE.md
            spill_dir: std::env::temp_dir().join("fe-spills"),
        }
    }
}

/// Runs a line-delimited JSON-RPC 2.0 MCP server loop over arbitrary `BufRead` / `Write` streams.
pub fn run_mcp_stdio<R: BufRead, W: Write>(
    mut reader: R,
    mut writer: W,
    cfg: &McpServerConfig,
) -> std::io::Result<()> {
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(req) = serde_json::from_str::<Value>(trimmed) else {
            let err_resp = json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32700, "message": "parse error" }
            });
            writeln!(writer, "{err_resp}")?;
            writer.flush()?;
            continue;
        };

        if let Some(resp) = handle_jsonrpc_message(&req, cfg) {
            writeln!(writer, "{resp}")?;
            writer.flush()?;
        }
    }
    Ok(())
}

pub fn handle_jsonrpc_message(req: &Value, cfg: &McpServerConfig) -> Option<Value> {
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let id = req.get("id").cloned();

    // JSON-RPC notifications have no `id` and expect no reply.
    if id.is_none() && method.starts_with("notifications/") {
        return None;
    }
    let id = id.unwrap_or(Value::Null);

    match method {
        "initialize" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": { "tools": {} },
                "serverInfo": {
                    "name": "fe",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }
        })),
        "ping" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {}
        })),
        "tools/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": { "tools": mcp_tool_definitions() }
        })),
        "tools/call" => {
            let params = req.get("params").cloned().unwrap_or(Value::Null);
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            match dispatch_tool_call(name, &args, cfg) {
                Ok(text) => Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{ "type": "text", "text": text }],
                        "isError": false
                    }
                })),
                Err(err) => Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{ "type": "text", "text": json!({ "error": err.to_string(), "exit_code": err.exit_code() }).to_string() }],
                        "isError": true
                    }
                })),
            }
        }
        other => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32601, "message": format!("method not found: {other}") }
        })),
    }
}

fn open_session(args: &Value, cfg: &McpServerConfig) -> Result<ApkSession, QueryError> {
    let apk_path = args
        .get("apk")
        .and_then(Value::as_str)
        .map(PathBuf::from)
        .or_else(|| cfg.default_apk.clone())
        .ok_or_else(|| QueryError::InvalidArgument("missing required 'apk' path".into()))?;
    let mut session = ApkSession::open(apk_path)?;
    if let Some(cdir) = &cfg.cache_dir {
        session = session.with_cache_dir(cdir.clone());
    }
    Ok(session)
}

fn dispatch_tool_call(
    name: &str,
    args: &Value,
    cfg: &McpServerConfig,
) -> Result<String, QueryError> {
    let budget = BudgetConfig {
        max_bytes: Some(
            args.get("max_bytes")
                .and_then(Value::as_u64)
                .map(|v| v as usize)
                .unwrap_or(cfg.max_bytes),
        ),
        pretty: false,
        spill_dir: cfg.spill_dir.clone(),
    };

    if name == "fe_crypto" {
        let t0 = Instant::now();
        let input = args
            .get("input")
            .and_then(Value::as_str)
            .ok_or_else(|| QueryError::InvalidArgument("missing required 'input'".into()))?;
        let algo = args
            .get("algorithm")
            .and_then(Value::as_str)
            .unwrap_or("auto")
            .trim()
            .to_ascii_lowercase();
        if algo.is_empty() || algo == "auto" || algo == "decode" {
            let xor_key = args
                .get("xor_key")
                .or_else(|| args.get("key"))
                .and_then(Value::as_str);
            let report = auto_decode(input, xor_key);
            let env =
                ResponseEnvelope::standalone("decode", "", report, t0.elapsed().as_millis() as u64);
            return serialize_with_budget(&env, &budget);
        }
        let direction = if args
            .get("encrypt")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            "encrypt".to_string()
        } else {
            args.get("direction")
                .and_then(Value::as_str)
                .unwrap_or("decrypt")
                .to_string()
        };
        let req = CipherRequest {
            algorithm: algo,
            direction,
            input: input.to_string(),
            input_format: args
                .get("input_format")
                .and_then(Value::as_str)
                .unwrap_or("auto")
                .to_string(),
            key: args
                .get("key")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            key_format: args
                .get("key_format")
                .and_then(Value::as_str)
                .unwrap_or("utf8")
                .to_string(),
            iv: args
                .get("iv")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            iv_format: args
                .get("iv_format")
                .and_then(Value::as_str)
                .unwrap_or("utf8")
                .to_string(),
            mode: args
                .get("mode")
                .and_then(Value::as_str)
                .unwrap_or("cbc")
                .to_string(),
            padding: args
                .get("padding")
                .and_then(Value::as_str)
                .unwrap_or("pkcs7")
                .to_string(),
            custom_alphabet: args
                .get("custom_alphabet")
                .or_else(|| args.get("alphabet"))
                .and_then(Value::as_str)
                .map(String::from),
        };
        let res = run_cipher(&req)?;
        let env = ResponseEnvelope::standalone("crypto", "", res, t0.elapsed().as_millis() as u64);
        return serialize_with_budget(&env, &budget);
    }

    let session = open_session(args, cfg)?;
    match name {
        "fe_inspect" => serialize_with_budget(&session.inspect(), &budget),
        "fe_intel" => serialize_with_budget(&session.analyze_intel(), &budget),
        "fe_manifest" => {
            let compact = args
                .get("compact")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let view = match args.get("view").and_then(Value::as_str).unwrap_or("full") {
                "xml" => ManifestView::Xml,
                "components_compact" => ManifestView::ComponentsCompact,
                "components" if compact => ManifestView::ComponentsCompact,
                "components" => ManifestView::Components,
                "deeplinks" => ManifestView::DeepLinks,
                _ if compact => ManifestView::ComponentsCompact,
                _ => ManifestView::Full,
            };
            serialize_with_budget(&session.manifest(view)?, &budget)
        }
        "fe_res" => {
            let res_id = args
                .get("id")
                .and_then(Value::as_str)
                .map(parse_hex_id)
                .transpose()?;
            let env = session.resources(ResourceQuery {
                res_id,
                search: args.get("search").and_then(Value::as_str).map(String::from),
                res_type: args.get("type").and_then(Value::as_str).map(String::from),
                file: args.get("file").and_then(Value::as_str).map(String::from),
                limit: args.get("limit").and_then(Value::as_u64).unwrap_or(100) as usize,
            })?;
            serialize_with_budget(&env, &budget)
        }
        "fe_sign" => serialize_with_budget(&session.signatures(), &budget),
        "fe_classes" => {
            let env = session.classes(ClassesQuery {
                pkg: args.get("pkg").and_then(Value::as_str).map(String::from),
                super_class: args.get("super").and_then(Value::as_str).map(String::from),
                dex: args.get("dex").and_then(Value::as_str).map(String::from),
                query: args.get("query").and_then(Value::as_str).map(String::from),
                limit: args.get("limit").and_then(Value::as_u64).unwrap_or(100) as usize,
                cursor: args.get("cursor").and_then(Value::as_str).map(String::from),
            })?;
            serialize_with_budget(&env, &budget)
        }
        "fe_outline" => {
            let class = args
                .get("class")
                .and_then(Value::as_str)
                .ok_or_else(|| QueryError::InvalidArgument("missing 'class'".into()))?;
            serialize_with_budget(&session.outline(class)?, &budget)
        }
        "fe_disasm" => {
            let target = args
                .get("target")
                .and_then(Value::as_str)
                .ok_or_else(|| QueryError::InvalidArgument("missing 'target'".into()))?;
            let cfg_flag = args.get("cfg").and_then(Value::as_bool).unwrap_or(false);
            let raw_hex = args
                .get("raw_hex")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            serialize_with_budget(
                &session.disasm_with_options(target, cfg_flag, raw_hex)?,
                &budget,
            )
        }
        "fe_decompile" => {
            let target = args
                .get("target")
                .and_then(Value::as_str)
                .ok_or_else(|| QueryError::InvalidArgument("missing 'target'".into()))?;
            let inline_res = args
                .get("inline_res")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let apply_annotations = args
                .get("apply_annotations")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let inline_inner_classes = args
                .get("inline_inner")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let strip_boilerplate = !args
                .get("raw_boilerplate")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let fold_coroutines = args
                .get("fold_coroutines")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let env = session.decompile(
                target,
                DecompileOptions {
                    inline_res,
                    apply_annotations,
                    inline_inner_classes,
                    strip_boilerplate,
                    fold_coroutines,
                    ..Default::default()
                },
            )?;
            serialize_with_budget(&env, &budget)
        }
        "fe_native" => {
            let env = session.native(NativeQuery {
                member: args.get("member").and_then(Value::as_str).map(String::from),
                include_strings: args
                    .get("strings")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                parse_all_metadata: true,
                min_string_len: args.get("min_len").and_then(Value::as_u64).unwrap_or(6) as usize,
                string_limit: args.get("limit").and_then(Value::as_u64).unwrap_or(200) as usize,
            })?;
            serialize_with_budget(&env, &budget)
        }
        "fe_native_disasm" => {
            let member = args
                .get("member")
                .and_then(Value::as_str)
                .ok_or_else(|| QueryError::InvalidArgument("missing 'member' (.so path or filename)".into()))?;
            let target = args.get("target").and_then(Value::as_str);
            let action = args
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or(if target.is_some() { "disasm" } else { "functions" });
            if action == "functions" {
                let env = session.native_functions(member)?;
                serialize_with_budget(&env, &budget)
            } else {
                let target_str = target.unwrap_or("JNI_OnLoad");
                let max_insns = args
                    .get("max_insns")
                    .and_then(Value::as_u64)
                    .unwrap_or(512) as usize;
                let external_decomp = args
                    .get("external_decomp")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let env =
                    session.native_disasm(member, target_str, max_insns, external_decomp)?;
                serialize_with_budget(&env, &budget)
            }
        }
        "fe_xref" => {
            let fast = args.get("fast").and_then(Value::as_bool).unwrap_or(false);
            let q = XRefQuery {
                to_id: args.get("to").and_then(Value::as_str).map(String::from),
                from_id: args.get("from").and_then(Value::as_str).map(String::from),
                kind: args.get("kind").and_then(Value::as_str).map(String::from),
                limit: args.get("limit").and_then(Value::as_u64).unwrap_or(100) as usize,
            };
            let env = if fast {
                session.xrefs_fast(q)?
            } else {
                session.xrefs(q)?
            };
            serialize_with_budget(&env, &budget)
        }
        "fe_callgraph" => {
            let from = args
                .get("from")
                .and_then(Value::as_str)
                .ok_or_else(|| QueryError::InvalidArgument("missing 'from'".into()))?;
            let depth = args.get("depth").and_then(Value::as_u64).unwrap_or(2) as usize;
            let direction = args
                .get("direction")
                .and_then(Value::as_str)
                .unwrap_or("callees");
            let fast = args.get("fast").and_then(Value::as_bool).unwrap_or(false);
            let env = if fast {
                session.callgraph_fast(from, depth, direction)?
            } else {
                session.callgraph(from, depth, direction)?
            };
            serialize_with_budget(&env, &budget)
        }
        "fe_search" => {
            let query = args
                .get("query")
                .and_then(Value::as_str)
                .ok_or_else(|| QueryError::InvalidArgument("missing 'query'".into()))?;
            let scopes = args
                .get("scopes")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(String::from)
                        .collect()
                })
                .unwrap_or_default();
            let env = session.search(SearchQuery {
                query: query.to_string(),
                scopes,
                limit: args.get("limit").and_then(Value::as_u64).unwrap_or(50) as usize,
                case_sensitive: args
                    .get("case_sensitive")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                exact: args.get("exact").and_then(Value::as_bool).unwrap_or(false),
                regex: args.get("regex").and_then(Value::as_bool).unwrap_or(false),
            })?;
            serialize_with_budget(&env, &budget)
        }
        "fe_annotate" => {
            let action_str = args.get("action").and_then(Value::as_str).unwrap_or("list");
            if action_str == "export" {
                let t0 = Instant::now();
                let bundle = session.export_annotations_bundle()?;
                let sha = bundle.apk_sha256.clone();
                if let Some(path) = args.get("path").and_then(Value::as_str) {
                    let pretty = serde_json::to_string_pretty(&bundle)
                        .map_err(|e| QueryError::Internal(format!("serialize notes: {e}")))?;
                    std::fs::write(path, pretty).map_err(|e| {
                        QueryError::InvalidArgument(format!("failed writing '{path}': {e}"))
                    })?;
                    let env = ResponseEnvelope::standalone(
                        "annotate.export",
                        sha,
                        json!({
                            "path": path,
                            "exported": bundle.annotations.len(),
                            "bundle": bundle,
                        }),
                        t0.elapsed().as_millis() as u64,
                    );
                    return serialize_with_budget(&env, &budget);
                }
                let env = ResponseEnvelope::standalone(
                    "annotate.export",
                    sha,
                    bundle,
                    t0.elapsed().as_millis() as u64,
                );
                return serialize_with_budget(&env, &budget);
            }
            if action_str == "import" {
                let t0 = Instant::now();
                let raw = if let Some(s) = args.get("json").and_then(Value::as_str) {
                    s.to_string()
                } else if let Some(obj) = args.get("json").filter(|v| v.is_object()) {
                    serde_json::to_string(obj)
                        .map_err(|e| QueryError::InvalidArgument(format!("invalid 'json': {e}")))?
                } else if let Some(path) = args.get("path").and_then(Value::as_str) {
                    std::fs::read_to_string(path).map_err(|e| {
                        QueryError::InvalidArgument(format!("failed reading '{path}': {e}"))
                    })?
                } else {
                    return Err(QueryError::InvalidArgument(
                        "import requires 'path' or 'json'".into(),
                    ));
                };
                let count = session.import_annotations_bundle(&raw)?;
                let env = ResponseEnvelope::standalone(
                    "annotate.import",
                    session.sha256(),
                    json!({ "imported": count }),
                    t0.elapsed().as_millis() as u64,
                );
                return serialize_with_budget(&env, &budget);
            }
            let id = args.get("id").and_then(Value::as_str).map(String::from);
            let value = args.get("value").and_then(Value::as_str).unwrap_or("");
            let author = args
                .get("author")
                .and_then(Value::as_str)
                .unwrap_or("ai")
                .to_string();
            let action = match action_str {
                "rename" => AnnotateAction::Upsert {
                    canonical_id: id
                        .ok_or_else(|| QueryError::InvalidArgument("missing 'id'".into()))?,
                    kind: "rename".into(),
                    key: "alias".into(),
                    value: value.into(),
                    author,
                },
                "comment" => AnnotateAction::Upsert {
                    canonical_id: id
                        .ok_or_else(|| QueryError::InvalidArgument("missing 'id'".into()))?,
                    kind: "comment".into(),
                    key: "note".into(),
                    value: value.into(),
                    author,
                },
                "tag" => AnnotateAction::Upsert {
                    canonical_id: id
                        .ok_or_else(|| QueryError::InvalidArgument("missing 'id'".into()))?,
                    kind: "tag".into(),
                    key: value.into(),
                    value: value.into(),
                    author,
                },
                "bookmark" => AnnotateAction::Upsert {
                    canonical_id: id
                        .ok_or_else(|| QueryError::InvalidArgument("missing 'id'".into()))?,
                    kind: "bookmark".into(),
                    key: "label".into(),
                    value: value.into(),
                    author,
                },
                "delete" => AnnotateAction::Delete {
                    canonical_id: id
                        .ok_or_else(|| QueryError::InvalidArgument("missing 'id'".into()))?,
                    kind: args
                        .get("kind")
                        .and_then(Value::as_str)
                        .unwrap_or("comment")
                        .into(),
                    key: args.get("key").and_then(Value::as_str).map(String::from),
                },
                _ => AnnotateAction::List {
                    canonical_id: id,
                    kind: args.get("kind").and_then(Value::as_str).map(String::from),
                },
            };
            serialize_with_budget(&session.annotate(action)?, &budget)
        }
        "fe_audit" => {
            let mut opts = AuditOptions::default();
            if let Some(rp) = args.get("rules_path").and_then(Value::as_str)
                && !rp.trim().is_empty()
            {
                opts.custom_rules_paths.push(PathBuf::from(rp.trim()));
            }
            serialize_with_budget(&session.run_security_audit_with_options(&opts), &budget)
        }
        "fe_deobf" => {
            let env = if let Some(text) = args.get("mapping_text").and_then(Value::as_str) {
                session.import_proguard_mapping(text)?
            } else if let Some(path) = args.get("mapping_path").and_then(Value::as_str) {
                let text = std::fs::read_to_string(path).map_err(|e| {
                    QueryError::InvalidArgument(format!(
                        "failed reading mapping_path '{path}': {e}"
                    ))
                })?;
                session.import_proguard_mapping(&text)?
            } else {
                let pkg = args.get("pkg").and_then(Value::as_str);
                session.auto_deobfuscate(pkg)?
            };
            serialize_with_budget(&env, &budget)
        }
        "fe_hierarchy" => {
            let class = args
                .get("class")
                .and_then(Value::as_str)
                .ok_or_else(|| QueryError::InvalidArgument("missing required 'class'".into()))?;
            serialize_with_budget(&session.type_hierarchy(class)?, &budget)
        }
        "fe_strings" => {
            let query = args.get("query").and_then(Value::as_str).unwrap_or("");
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .map(|v| v as usize)
                .unwrap_or(100);
            if args
                .get("decrypt")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                return serialize_with_budget(&session.scan_decrypted_strings(query, limit), &budget);
            }
            let category = args
                .get("category")
                .and_then(Value::as_str)
                .unwrap_or("all");
            let min_len = args
                .get("min_len")
                .and_then(Value::as_u64)
                .map(|v| v as usize)
                .unwrap_or(4);
            let offset = args
                .get("offset")
                .and_then(Value::as_u64)
                .map(|v| v as usize)
                .unwrap_or(0);
            serialize_with_budget(
                &session.browse_strings(query, category, min_len, offset, limit),
                &budget,
            )
        }
        "fe_native_script" => {
            let member = args
                .get("member")
                .and_then(Value::as_str)
                .ok_or_else(|| QueryError::InvalidArgument("missing required 'member'".into()))?;
            let tool = args.get("tool").and_then(Value::as_str).unwrap_or("ida");
            serialize_with_budget(&session.native_export_script(member, tool)?, &budget)
        }
        "fe_trace" => {
            let target = args
                .get("target")
                .and_then(Value::as_str)
                .ok_or_else(|| QueryError::InvalidArgument("missing required 'target'".into()))?;
            let include_stack = args
                .get("include_stack")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            serialize_with_budget(&session.generate_trace_script(target, include_stack)?, &budget)
        }
        "fe_size" => serialize_with_budget(&session.analyze_size(), &budget),
        "fe_dexdump" => {
            let dex = args.get("dex").and_then(Value::as_str);
            serialize_with_budget(&session.dexdump(dex)?, &budget)
        }
        "fe_il2cpp" => {
            let query = args.get("query").and_then(Value::as_str).map(String::from);
            let kind = args.get("kind").and_then(Value::as_str).map(String::from);
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .map(|v| v as usize)
                .unwrap_or(150);
            serialize_with_budget(
                &session.il2cpp_metadata(Il2CppQuery { query, kind, limit }),
                &budget,
            )
        }
        "fe_diff" => {
            let other_path = args
                .get("other_apk")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    QueryError::InvalidArgument("missing required 'other_apk' path".into())
                })?;
            let mut other = ApkSession::open(PathBuf::from(other_path))?;
            if let Some(cdir) = &cfg.cache_dir {
                other = other.with_cache_dir(cdir.clone());
            }
            if let Some(class) = args.get("class").and_then(Value::as_str) {
                serialize_with_budget(&session.diff_class_source(&other, class)?, &budget)
            } else {
                let include_audit = args
                    .get("include_audit")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                serialize_with_budget(&session.diff_with(&other, include_audit), &budget)
            }
        }
        other => Err(QueryError::InvalidArgument(format!(
            "unknown MCP tool '{other}'"
        ))),
    }
}

fn parse_hex_id(raw: &str) -> Result<u32, QueryError> {
    let s = raw
        .trim()
        .strip_prefix("res:")
        .unwrap_or(raw.trim())
        .strip_prefix('@')
        .unwrap_or(raw.trim());
    let hex = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    u32::from_str_radix(hex, 16)
        .map_err(|_| QueryError::InvalidArgument(format!("invalid hex resource id '{raw}'")))
}

fn mcp_tool_definitions() -> Value {
    json!([
        {
            "name": "fe_inspect",
            "description": "Level 0 (~500 token) executive summary of an APK: manifest identity, DEX files, native libs, anomalies, and coverage gaps.",
            "inputSchema": {
                "type": "object",
                "properties": { "apk": { "type": "string" } }
            }
        },
        {
            "name": "fe_intel",
            "description": "Automated static APK intelligence report: permission risk classification, 3rd-party SDK & packer fingerprinting, detected features, and security checks.",
            "inputSchema": {
                "type": "object",
                "properties": { "apk": { "type": "string" } }
            }
        },
        {
            "name": "fe_manifest",
            "description": "Decode AndroidManifest.xml with resilient Resource-ID recovery. Supports view: full | components | components_compact | deeplinks | xml (or compact: true to omit bulky intent-filter details).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "apk": { "type": "string" },
                    "view": { "type": "string", "enum": ["full", "components", "components_compact", "deeplinks", "xml"] },
                    "compact": { "type": "boolean" }
                }
            }
        },
        {
            "name": "fe_res",
            "description": "Query resources.arsc (including Android 12–15 SPARSE/OFFSET16/COMPACT) by hex id (auto-decodes linked .xml files inline), search, or decode binary XML files under res/.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "apk": { "type": "string" },
                    "id": { "type": "string" },
                    "search": { "type": "string" },
                    "type": { "type": "string" },
                    "file": { "type": "string" },
                    "limit": { "type": "integer" }
                }
            }
        },
        {
            "name": "fe_sign",
            "description": "Inspect APK Signature Scheme v1/v2/v3/v3.1 certificates and verify v2/v3 chunked SHA-256 content digests.",
            "inputSchema": {
                "type": "object",
                "properties": { "apk": { "type": "string" } }
            }
        },
        {
            "name": "fe_classes",
            "description": "Paginated class listing across MultiDEX with package, superclass, DEX member, and substring filters.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "apk": { "type": "string" },
                    "pkg": { "type": "string" },
                    "super": { "type": "string" },
                    "dex": { "type": "string" },
                    "query": { "type": "string" },
                    "limit": { "type": "integer" },
                    "cursor": { "type": "string" }
                }
            }
        },
        {
            "name": "fe_outline",
            "description": "Level 2 class skeleton (fields, method signatures, and bytecode header metadata without method bodies).",
            "inputSchema": {
                "type": "object",
                "required": ["class"],
                "properties": {
                    "apk": { "type": "string" },
                    "class": { "type": "string" }
                }
            }
        },
        {
            "name": "fe_disasm",
            "description": "Disassemble a method or class into labeled Smali with optional CFG and inline resource value comments.",
            "inputSchema": {
                "type": "object",
                "required": ["target"],
                "properties": {
                    "apk": { "type": "string" },
                    "target": { "type": "string" },
                    "cfg": { "type": "boolean" }
                }
            }
        },
        {
            "name": "fe_decompile",
            "description": "Tier 2 lazy Arena decompiler: decompile a single class or method to Java/Kotlin pseudocode with inline @string/ resource comments, annotation renames, and automatic complexity-fuse Smali fallback.",
            "inputSchema": {
                "type": "object",
                "required": ["target"],
                "properties": {
                    "apk": { "type": "string" },
                    "target": { "type": "string" },
                    "inline_res": { "type": "boolean" },
                    "apply_annotations": { "type": "boolean" },
                    "raw_boilerplate": { "type": "boolean" },
                    "fold_coroutines": { "type": "boolean" }
                }
            }
        },
        {
            "name": "fe_native",
            "description": "Streaming ELF (.so) metadata, PIE/NX/RELRO/Canary flags, static Java_* JNI bindings, and printable strings without disk extraction. Use fe_native_disasm for ARM64/ARMv7 disassembly, RegisterNatives recovery, CFG, and Pseudo-C.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "apk": { "type": "string" },
                    "member": { "type": "string" },
                    "strings": { "type": "boolean" },
                    "min_len": { "type": "integer" },
                    "limit": { "type": "integer" }
                }
            }
        },
        {
            "name": "fe_native_disasm",
            "description": "Pure-Rust ARM64 (AArch64) & ARMv7/Thumb native `.so` function discovery (with automatic JNI_OnLoad RegisterNatives dynamic JNI recovery), annotated disassembly (PLT/GOT, .rodata strings, JNIEnv*/JavaVM* vtable calls), basic-block CFG, and Pseudo-C lifting (optional external rizin/r2ghidra bridge).",
            "inputSchema": {
                "type": "object",
                "required": ["member"],
                "properties": {
                    "apk": { "type": "string" },
                    "member": { "type": "string", "description": "APK .so path (e.g. lib/arm64-v8a/libfoo.so) or short filename (libfoo.so)" },
                    "action": { "type": "string", "enum": ["functions", "disasm"], "description": "List functions + dynamic RegisterNatives ('functions') or disassemble & lift a target ('disasm')" },
                    "target": { "type": "string", "description": "Function symbol name, substring, or hex VA (e.g. 'JNI_OnLoad', 'Java_...', '0x1234')" },
                    "max_insns": { "type": "integer", "description": "Max instructions to decode (default 512, max 4096)" },
                    "external_decomp": { "type": "boolean", "description": "If true and rizin/r2 is installed, use external pdg/pdc decompiler before falling back to FE Pseudo-C" }
                }
            }
        },
        {
            "name": "fe_xref",
            "description": "Query cross-references (call, field_read, field_write, string_ref, type_ref, resource_ref, jni). Automatically uses zero-index parallel DEX scan on large unindexed APKs (or when fast: true) in <1s without building SQLite.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "apk": { "type": "string" },
                    "to": { "type": "string" },
                    "from": { "type": "string" },
                    "kind": { "type": "string" },
                    "limit": { "type": "integer" },
                    "fast": { "type": "boolean" }
                }
            }
        },
        {
            "name": "fe_callgraph",
            "description": "Bounded BFS call graph around a method (supports short forms like pkg.Cls#m, pkg.Cls.m, SimpleCls#m, pkg.Cls#m(String), or full canonical method:... ID; direction: callees | callers | both). Automatically uses zero-index parallel DEX scan on large unindexed APKs (or when fast: true).",
            "inputSchema": {
                "type": "object",
                "required": ["from"],
                "properties": {
                    "apk": { "type": "string" },
                    "from": { "type": "string" },
                    "depth": { "type": "integer" },
                    "direction": { "type": "string", "enum": ["callees", "callers", "both"] },
                    "fast": { "type": "boolean" }
                }
            }
        },
        {
            "name": "fe_search",
            "description": "Search APK filenames (scope='files'), ALL file contents including decoded binary XMLs/assets/res/META-INF/arsc/.so/DEX (scope='content'), decompiled Java code (scope='code'), or SQLite FTS5 indexed symbols (classes, methods, fields, strings, manifest, resources, native).",
            "inputSchema": {
                "type": "object",
                "required": ["query"],
                "properties": {
                    "apk": { "type": "string" },
                    "query": { "type": "string" },
                    "scopes": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional scopes: files, content, code, classes, methods, fields, strings, manifest, resources, native"
                    },
                    "limit": { "type": "integer" },
                    "case_sensitive": { "type": "boolean" },
                    "exact": { "type": "boolean" },
                    "regex": { "type": "boolean" }
                }
            }
        },
        {
            "name": "fe_annotate",
            "description": "Read/write collaborative AI<->Human annotations (rename, comment, tag, bookmark, delete, list, export, import .fe-notes.json) stored outside the APK.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "apk": { "type": "string" },
                    "action": { "type": "string", "enum": ["rename", "comment", "tag", "bookmark", "delete", "list", "export", "import"] },
                    "id": { "type": "string" },
                    "value": { "type": "string" },
                    "kind": { "type": "string" },
                    "author": { "type": "string" },
                    "path": { "type": "string" },
                    "json": { "type": "string" }
                }
            }
        },
        {
            "name": "fe_audit",
            "description": "Knowledge-base-backed parallel static security audit: Manifest/FileProvider/NSC checks, 24+ structural DEX SAST rules (PendingIntent hijack, Zip Slip, Dirty Stream, URI.create fail-open, WebView resource proxy LFI, SSL bypass, SQLi, XXE, Deserialization, Crypto, BiometricPrompt), Exported x XRef call-graph reachability & dead-code filtering, Attack Surface Leads (BROWSABLE deeplinks, OAuth schemes, JSBridge, DexVMP quantifier, RN bundle), Native ELF hardening/dangerous imports, full unmasked secrets, and deduplicated URL endpoints.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "apk": { "type": "string" },
                    "rules_path": { "type": "string", "description": "Optional custom JSON/YAML SAST rules file or directory" }
                }
            }
        },
        {
            "name": "fe_deobf",
            "description": "Import ProGuard/R8 mapping.txt (via mapping_path or mapping_text) or run heuristic auto-deobfuscation (from SourceFile and Android superclass roles) into annotations.db.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "apk": { "type": "string" },
                    "mapping_path": { "type": "string" },
                    "mapping_text": { "type": "string" },
                    "pkg": { "type": "string" }
                }
            }
        },
        {
            "name": "fe_hierarchy",
            "description": "Inspect full Type Hierarchy: superclass chain, implemented interfaces, all subclasses in the APK, and all DEX interface implementors (e.g. X509TrustManager, WebViewClient).",
            "inputSchema": {
                "type": "object",
                "required": ["class"],
                "properties": {
                    "apk": { "type": "string" },
                    "class": { "type": "string" }
                }
            }
        },
        {
            "name": "fe_strings",
            "description": "IDA-style deduplicated DEX Strings Browser with category presets (all, chinese, url, path, sql, secret), wildcard matching, and optional sandboxed Dalvik Micro-VM static string deobfuscation (decrypt=true).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "apk": { "type": "string" },
                    "query": { "type": "string" },
                    "category": { "type": "string", "enum": ["all", "chinese", "url", "path", "sql", "secret"] },
                    "min_len": { "type": "integer" },
                    "offset": { "type": "integer" },
                    "limit": { "type": "integer" },
                    "decrypt": { "type": "boolean", "description": "Run sandboxed Dalvik Micro-VM to statically decrypt XOR/Base64/table string decryptor calls" }
                }
            }
        },
        {
            "name": "fe_native_script",
            "description": "Export a ready-to-run IDA Python or Ghidra Python symbol-sync script containing dynamically resolved RegisterNatives JNI bindings and detected FindCrypt crypto constants/S-Boxes.",
            "inputSchema": {
                "type": "object",
                "required": ["member"],
                "properties": {
                    "apk": { "type": "string" },
                    "member": { "type": "string", "description": "Native .so archive member path or filename" },
                    "tool": { "type": "string", "enum": ["ida", "ghidra"], "description": "Target RE tool (default: ida)" }
                }
            }
        },
        {
            "name": "fe_trace",
            "description": "Generate an overload-accurate, read-only observational Frida Java.perform method/class trace logging script (logs arguments, return values, and optional Java stack trace without modifying behavior).",
            "inputSchema": {
                "type": "object",
                "required": ["target"],
                "properties": {
                    "apk": { "type": "string" },
                    "target": { "type": "string", "description": "Class name or Class#method (e.g. com.foo.Bar#sign)" },
                    "include_stack": { "type": "boolean", "description": "Include Java call stack trace in logs" }
                }
            }
        },
        {
            "name": "fe_diff",
            "description": "Dual-APK static patch diff comparing apk (base/old) against other_apk (target/new): manifest permissions/exports/deeplinks, class/method bytecode fingerprints, security audit delta, or line-level Java patch diff when 'class' is specified.",
            "inputSchema": {
                "type": "object",
                "required": ["other_apk"],
                "properties": {
                    "apk": { "type": "string" },
                    "other_apk": { "type": "string" },
                    "class": { "type": "string" },
                    "include_audit": { "type": "boolean" }
                }
            }
        },
        {
            "name": "fe_size",
            "description": "apkanalyzer-equivalent APK size & structure breakdown: compressed vs uncompressed bytes by category (DEX, Native .so, Resources, Assets, Meta, Other), per-ABI native sizes, per-DEX 65,536 method/field/string ID utilization, and Top 40 largest archive files.",
            "inputSchema": {
                "type": "object",
                "properties": { "apk": { "type": "string" } }
            }
        },
        {
            "name": "fe_dexdump",
            "description": "dexdump-equivalent DEX header & cryptographic integrity inspector: verifies Adler32 checksum and FIPS 180-4 SHA-1 signature, file size bounds, string/type/proto/field/method/class table counts, and 65K reference budget for every DEX (or a single DEX via 'dex'). Ideal for validating unpacked/dumped DEX files.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "apk": { "type": "string" },
                    "dex": { "type": "string" }
                }
            }
        },
        {
            "name": "fe_il2cpp",
            "description": "Pure-Rust Unity IL2CPP global-metadata.dat static parser & search tool (supports Unity metadata v21–v31+): extracts C# TypeDefinitions, MethodDefinitions (with declaring class, ECMA-335 token, param count), string literals (with URL/command classification), and uppercase protocol command constants.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "apk": { "type": "string" },
                    "query": { "type": "string", "description": "Case-insensitive substring filter across C# types, methods, literals, and commands" },
                    "kind": { "type": "string", "enum": ["all", "methods", "literals", "types", "commands"] },
                    "limit": { "type": "integer", "description": "Max returned items per section (default 150)" }
                }
            }
        },
        {
            "name": "fe_crypto",
            "description": "Standalone pure-Rust reverse engineering decoder & symmetric cipher workbench (no APK required). Auto-decodes Base64/URL-Safe/Base32/Base58/Hex/Java byte[]/URL/Unicode/JWT(unmasked)/Gzip/Zlib/single-byte XOR/MD5/SHA-256, or encrypts/decrypts AES-128/192/256 (CBC/ECB/CTR/CFB/OFB), DES, 3DES (EDE2/EDE3), RC4, XOR, and Custom-Alphabet Base64.",
            "inputSchema": {
                "type": "object",
                "required": ["input"],
                "properties": {
                    "input": { "type": "string" },
                    "algorithm": { "type": "string", "enum": ["auto", "aes", "des", "3des", "rc4", "xor", "base64-custom"] },
                    "direction": { "type": "string", "enum": ["decrypt", "encrypt"] },
                    "encrypt": { "type": "boolean" },
                    "input_format": { "type": "string", "enum": ["auto", "base64", "hex", "utf8", "bytes"] },
                    "key": { "type": "string" },
                    "key_format": { "type": "string", "enum": ["utf8", "hex", "base64", "bytes"] },
                    "iv": { "type": "string" },
                    "iv_format": { "type": "string", "enum": ["utf8", "hex", "base64", "bytes"] },
                    "mode": { "type": "string", "enum": ["cbc", "ecb", "ctr", "cfb", "ofb"] },
                    "padding": { "type": "string", "enum": ["pkcs7", "zero", "none"] },
                    "xor_key": { "type": "string" },
                    "alphabet": { "type": "string" }
                }
            }
        }
    ])
}
