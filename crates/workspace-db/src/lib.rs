//! Per-APK SHA-256 isolated SQLite + FTS5 persistent index (`index.db`) and
//! AI/Human collaborative annotation overlay (`annotations.db`).
//!
//! Schema v2 uses integer symbol interning (`symbols` + `dex_names` + integer-keyed `xrefs`)
//! and `UNINDEXED` FTS5 metadata columns so a 200+ MB MultiDEX APK indexes in seconds with
//! an order-of-magnitude smaller disk footprint.

use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

pub const INDEX_SCHEMA_VERSION: &str = "5";
pub const DEFAULT_CACHE_TTL_DAYS: u64 = 14;
pub const DEFAULT_CACHE_MAX_MB: u64 = 2048;

#[derive(Debug, Clone, Serialize)]
pub struct CachedWorkspaceEntry {
    pub apk_sha256: String,
    pub package: Option<String>,
    pub app_name: Option<String>,
    pub index_mode: Option<String>,
    pub index_bytes: u64,
    pub annotations_bytes: u64,
    pub total_bytes: u64,
    pub annotation_count: usize,
    pub has_index: bool,
    pub last_accessed_at: i64,
    pub age_days: u64,
    pub expired: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct CacheSummary {
    pub cache_dir: String,
    pub ttl_days: u64,
    pub max_mb: u64,
    pub total_index_bytes: u64,
    pub total_bytes: u64,
    pub workspace_count: usize,
    pub indexed_count: usize,
    pub entries: Vec<CachedWorkspaceEntry>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct CachePruneReport {
    pub removed_indexes: Vec<String>,
    pub removed_empty_dirs: usize,
    pub freed_bytes: u64,
    pub preserved_notes_count: usize,
}

#[derive(Debug, Error)]
pub enum DbError {
    #[error("database I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
}

#[derive(Debug, Clone, Serialize)]
pub struct IndexedClass {
    pub canonical_id: String,
    pub name: String,
    pub dex: String,
    pub super_class: Option<String>,
    pub access_flags: String,
    pub interface_count: usize,
    pub source_file: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct IndexedMethod {
    pub canonical_id: String,
    pub class_id: String,
    pub name: String,
    pub signature: String,
    pub dex: String,
    pub is_native: bool,
    pub insns_size: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct IndexedField {
    pub canonical_id: String,
    pub class_id: String,
    pub name: String,
    pub field_type: String,
    pub dex: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct IndexedXRef {
    pub from_id: String,
    pub to_id: String,
    pub kind: String,
    pub dex: String,
    pub pc: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct FtsDocument {
    pub scope: String,
    pub canonical_id: String,
    pub title: String,
    pub body: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SearchHit {
    pub scope: String,
    pub canonical_id: String,
    pub title: String,
    pub snippet: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CallGraphNode {
    pub id: String,
    pub depth: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct CallGraphEdge {
    pub from_id: String,
    pub to_id: String,
    pub dex: String,
    pub pc: u32,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CallGraphResult {
    pub root: String,
    pub direction: String,
    pub max_depth: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolved_roots: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suggestions: Vec<String>,
    pub nodes: Vec<CallGraphNode>,
    pub edges: Vec<CallGraphEdge>,
}

#[derive(Debug, Clone)]
pub struct XRefQueryOutcome {
    pub items: Vec<IndexedXRef>,
    pub resolved_targets: Vec<String>,
    pub suggestions: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ReachabilityHit {
    pub reachable_entry_class: Option<String>,
    pub reachable_entry_symbol: Option<String>,
    pub hops: usize,
    pub direct_callers: usize,
    pub via_lambda_bridge: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct AnnotationEntry {
    pub canonical_id: String,
    pub kind: String,
    pub key: String,
    pub value: String,
    pub author: String,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct CachedDecompile {
    pub class_id: String,
    pub engine_version: String,
    pub source_code: String,
    pub fallback: bool,
    pub elapsed_ms: u64,
}

/// Complete batch payload written atomically into `index.db` after Tier 1 parallel scanning.
#[derive(Default)]
pub struct IndexBatch {
    pub apk_sha256: String,
    pub apk_size: u64,
    pub apk_package: Option<String>,
    pub apk_app_name: Option<String>,
    /// `"lean"` (default Scheme A: call + jni + class/interface/field type_ref + lean FTS) or `"full"`
    pub index_mode: String,
    pub classes: Vec<IndexedClass>,
    pub methods: Vec<IndexedMethod>,
    pub fields: Vec<IndexedField>,
    pub xrefs: Vec<IndexedXRef>,
    pub fts_docs: Vec<FtsDocument>,
}

fn kind_to_code(kind: &str) -> i64 {
    match kind {
        "call" => 0,
        "field_read" => 1,
        "field_write" => 2,
        "type_ref" => 3,
        "string_ref" => 4,
        "resource_ref" => 5,
        "jni" => 6,
        "dispatch" => 7,
        _ => 8,
    }
}

fn code_to_kind(code: i64) -> &'static str {
    match code {
        0 => "call",
        1 => "field_read",
        2 => "field_write",
        3 => "type_ref",
        4 => "string_ref",
        5 => "resource_ref",
        6 => "jni",
        7 => "dispatch",
        _ => "other",
    }
}

/// Returns true when a canonical method symbol is an Android/Java/Kotlin lifecycle, callback,
/// listener, coroutine, WebView, or router entry method that can be triggered indirectly via a
/// class-level `dispatch` edge (`Intent`, `Class.forName`, `new Callback()`, `.INSTANCE`, or route table).
fn is_dispatchable_entry_method(raw_sym: &str) -> bool {
    let Some(rest) = raw_sym.strip_prefix("method:") else {
        return false;
    };
    let (cls, meth_part) = match rest.split_once('#') {
        Some(p) => p,
        None => return false,
    };
    let mname = meth_part.split('(').next().unwrap_or(meth_part);
    if cls.contains('$') && mname != "<clinit>" {
        return true;
    }
    matches!(
        mname,
        "onCreate"
            | "onNewIntent"
            | "onResume"
            | "onPostResume"
            | "onStart"
            | "onRestart"
            | "onWindowFocusChanged"
            | "onActivityResult"
            | "onStartCommand"
            | "onHandleIntent"
            | "onBind"
            | "onReceive"
            | "onCreateView"
            | "onViewCreated"
            | "onActivityCreated"
            | "query"
            | "insert"
            | "update"
            | "delete"
            | "openFile"
            | "openAssetFile"
            | "call"
            | "run"
            | "invoke"
            | "invokeSuspend"
            | "accept"
            | "apply"
            | "onClick"
            | "onLongClick"
            | "onReceiveValue"
            | "onChanged"
            | "onNext"
            | "onResponse"
            | "onFailure"
            | "onSuccess"
            | "onError"
            | "onComplete"
            | "onMessage"
            | "onEvent"
            | "handleMessage"
            | "doInBackground"
            | "onPostExecute"
            | "shouldOverrideUrlLoading"
            | "shouldInterceptRequest"
            | "onPageStarted"
            | "onPageFinished"
            | "onJsPrompt"
            | "onJsAlert"
            | "onJsConfirm"
            | "onPermissionRequest"
            | "onReceivedSslError"
            | "handle"
            | "execute"
            | "dispatch"
            | "intercept"
            | "navigate"
            | "open"
            | "route"
            | "process"
            | "onRoute"
            | "onNavigation"
    )
}

/// Computes an exclusive ASCII/UTF-8 upper bound for a B-Tree prefix range scan (`name >= lo AND name < hi`).
fn next_prefix_upper(prefix: &str) -> String {
    let mut bytes = prefix.as_bytes().to_vec();
    while let Some(last) = bytes.pop() {
        if last < 0x7f {
            bytes.push(last + 1);
            if let Ok(s) = String::from_utf8(bytes.clone()) {
                return s;
            }
        }
    }
    format!("{prefix}\u{10ffff}")
}

/// Checks whether a canonical method ID (`method:pkg.Cls#m(java.lang.String,int):void`) matches
/// shorthand parameter type names (e.g. `["String", "int"]` or `["java.lang.String", "int"]`).
fn method_params_match_short(canonical: &str, wanted: &[&str]) -> bool {
    let Some(open) = canonical.find('(') else {
        return false;
    };
    let Some(close) = canonical[open + 1..].find(')') else {
        return false;
    };
    let raw = canonical[open + 1..open + 1 + close].trim();
    let actual: Vec<&str> = if raw.is_empty() {
        Vec::new()
    } else {
        raw.split(',').map(str::trim).collect()
    };
    if actual.len() != wanted.len() {
        return false;
    }
    actual.iter().zip(wanted.iter()).all(|(&act, &want)| {
        if act == want {
            return true;
        }
        // Strip array brackets consistently (`String[]` vs `java.lang.String[]`)
        let act_base = act.trim_end_matches("[]");
        let want_base = want.trim_end_matches("[]");
        let act_arr = act.len() - act_base.len();
        let want_arr = want.len() - want_base.len();
        if act_arr != want_arr {
            return false;
        }
        act_base == want_base
            || act_base.rsplit(['.', '$']).next() == Some(want_base)
    })
}

pub struct WorkspaceDb {
    dir: PathBuf,
    index: Connection,
    annotations: Connection,
}

impl WorkspaceDb {
    /// Opens an existing workspace WITHOUT creating directories or empty `.db` files if absent.
    /// Eliminates 0.1 MB ghost cache directories on read-only probes (`inspect`, `audit`, `dec`).
    pub fn open_existing(cache_root: &Path, apk_sha256: &str) -> Result<Option<Self>, DbError> {
        let dir = cache_root.join(apk_sha256);
        let index_path = dir.join("index.db");
        let ann_path = dir.join("annotations.db");
        if !index_path.exists() && !ann_path.exists() {
            return Ok(None);
        }
        let index = if index_path.exists() {
            Connection::open(&index_path)?
        } else {
            Connection::open_in_memory()?
        };
        let annotations = if ann_path.exists() {
            Connection::open(&ann_path)?
        } else {
            Connection::open_in_memory()?
        };
        if index_path.exists() {
            init_index_schema(&index)?;
        }
        if ann_path.exists() {
            init_annotations_schema(&annotations)?;
        }
        Ok(Some(Self {
            dir,
            index,
            annotations,
        }))
    }

    pub fn open(cache_root: &Path, apk_sha256: &str) -> Result<Self, DbError> {
        let dir = cache_root.join(apk_sha256);
        fs::create_dir_all(&dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
        }

        let index_path = dir.join("index.db");
        let ann_path = dir.join("annotations.db");

        let index = Connection::open(&index_path)?;
        let annotations = Connection::open(&ann_path)?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&index_path, fs::Permissions::from_mode(0o600));
            let _ = fs::set_permissions(&ann_path, fs::Permissions::from_mode(0o600));
        }

        init_index_schema(&index)?;
        init_annotations_schema(&annotations)?;

        Ok(Self {
            dir,
            index,
            annotations,
        })
    }

    /// Updates `last_accessed_at` in `index.db` metadata so the 14-day idle TTL tracks real usage.
    pub fn touch_last_accessed(&self) {
        if !self.dir.join("index.db").exists() {
            return;
        }
        let now = now_unix_secs();
        let _ = self.index.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('last_accessed_at', ?1)",
            [now.to_string()],
        );
    }

    pub fn index_mode(&self) -> Option<String> {
        self.index
            .query_row(
                "SELECT value FROM meta WHERE key = 'index_mode'",
                [],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten()
    }

    pub fn indexed_class_count(&self) -> Option<usize> {
        self.index
            .query_row(
                "SELECT value FROM meta WHERE key = 'class_count'",
                [],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .ok()
            .flatten()
            .and_then(|v| v.parse::<usize>().ok())
    }

    pub fn workspace_dir(&self) -> &Path {
        &self.dir
    }

    pub fn is_indexed(&self, apk_sha256: &str) -> Result<bool, DbError> {
        let ver: Option<String> = self
            .index
            .query_row(
                "SELECT value FROM meta WHERE key = 'schema_version'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        let sha: Option<String> = self
            .index
            .query_row("SELECT value FROM meta WHERE key = 'apk_sha256'", [], |r| {
                r.get(0)
            })
            .optional()?;
        let complete: Option<String> = self
            .index
            .query_row(
                "SELECT value FROM meta WHERE key = 'indexed_complete'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        Ok(ver.as_deref() == Some(INDEX_SCHEMA_VERSION)
            && sha.as_deref() == Some(apk_sha256)
            && complete.as_deref() == Some("1"))
    }
}

#[derive(Debug, Clone, Default)]
pub struct IndexStreamMeta {
    pub apk_sha256: String,
    pub apk_size: u64,
    pub apk_package: Option<String>,
    pub apk_app_name: Option<String>,
    pub index_mode: String,
    pub class_count: usize,
}

/// Streaming transactional writer for `index.db` that interns symbols and inserts XRefs/FTS
/// rows incrementally (e.g., 1-2 DEX chunks at a time) so peak RSS stays bounded even on
/// 25+ DEX / 200k-class commercial APKs.
pub struct IndexStreamWriter<'conn> {
    tx: rusqlite::Transaction<'conn>,
    sym_map: HashMap<Box<str>, i64>,
    dex_map: HashMap<Box<str>, i64>,
    next_sym_id: i64,
    next_dex_id: i64,
}

impl<'conn> IndexStreamWriter<'conn> {
    pub fn push_chunk(
        &mut self,
        xrefs: &[IndexedXRef],
        fts_docs: &[FtsDocument],
    ) -> Result<(), DbError> {
        if !xrefs.is_empty() {
            let mut ins_dex = self
                .tx
                .prepare_cached("INSERT INTO dex_names (id, name) VALUES (?1, ?2)")?;
            let mut ins_sym = self
                .tx
                .prepare_cached("INSERT INTO symbols (id, name) VALUES (?1, ?2)")?;
            let mut ins_xref = self.tx.prepare_cached(
                "INSERT INTO xrefs_v2 (from_sym, to_sym, kind, dex_idx, pc)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )?;

            for x in xrefs {
                let from_id = if let Some(&id) = self.sym_map.get(x.from_id.as_str()) {
                    id
                } else {
                    let id = self.next_sym_id;
                    self.next_sym_id += 1;
                    ins_sym.execute(params![id, x.from_id.as_str()])?;
                    self.sym_map.insert(x.from_id.as_str().into(), id);
                    id
                };
                let to_id = if let Some(&id) = self.sym_map.get(x.to_id.as_str()) {
                    id
                } else {
                    let id = self.next_sym_id;
                    self.next_sym_id += 1;
                    ins_sym.execute(params![id, x.to_id.as_str()])?;
                    self.sym_map.insert(x.to_id.as_str().into(), id);
                    id
                };
                let dex_id = if let Some(&id) = self.dex_map.get(x.dex.as_str()) {
                    id
                } else {
                    let id = self.next_dex_id;
                    self.next_dex_id += 1;
                    ins_dex.execute(params![id, x.dex.as_str()])?;
                    self.dex_map.insert(x.dex.as_str().into(), id);
                    id
                };
                ins_xref.execute(params![
                    from_id,
                    to_id,
                    kind_to_code(&x.kind),
                    dex_id,
                    x.pc as i64
                ])?;
            }
        }
        if !fts_docs.is_empty() {
            let mut ins_fts = self.tx.prepare_cached(
                "INSERT INTO fts_index (scope, canonical_id, title, body) VALUES (?1, ?2, ?3, ?4)",
            )?;
            for doc in fts_docs {
                ins_fts.execute(params![doc.scope, doc.canonical_id, doc.title, doc.body])?;
            }
        }
        Ok(())
    }

    pub fn finish(self, meta: &IndexStreamMeta) -> Result<(), DbError> {
        // Release in-memory symbol interning map BEFORE SQLite sorts & builds B-Tree indexes!
        let Self {
            tx,
            sym_map,
            dex_map,
            ..
        } = self;
        drop(sym_map);
        drop(dex_map);

        tx.execute_batch(
            "CREATE UNIQUE INDEX idx_symbols_name ON symbols(name);
             CREATE INDEX idx_xrefs_to ON xrefs_v2(to_sym, kind);
             CREATE INDEX idx_xrefs_from ON xrefs_v2(from_sym, kind);",
        )?;

        let now = now_unix_secs();
        let mode = if meta.index_mode.is_empty() {
            "lean"
        } else {
            meta.index_mode.as_str()
        };
        tx.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('schema_version', ?1)",
            [INDEX_SCHEMA_VERSION],
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('apk_sha256', ?1)",
            [&meta.apk_sha256],
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('apk_size', ?1)",
            [meta.apk_size.to_string()],
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('index_mode', ?1)",
            [mode],
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('indexed_at', ?1)",
            [now.to_string()],
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('last_accessed_at', ?1)",
            [now.to_string()],
        )?;
        if let Some(ref pkg) = meta.apk_package
            && !pkg.is_empty()
        {
            tx.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES ('apk_package', ?1)",
                [pkg],
            )?;
        }
        if let Some(ref app) = meta.apk_app_name
            && !app.is_empty()
        {
            tx.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES ('apk_app_name', ?1)",
                [app],
            )?;
        }
        if meta.class_count > 0 {
            tx.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES ('class_count', ?1)",
                [meta.class_count.to_string()],
            )?;
        }
        tx.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('indexed_complete', '1')",
            [],
        )?;
        tx.commit()?;
        Ok(())
    }
}

impl WorkspaceDb {
    pub fn begin_index_stream(&mut self) -> Result<IndexStreamWriter<'_>, DbError> {
        // Bound SQLite page cache & use file-backed sort temp storage so 200k-class APKs
        // stay well below ~500 MB peak RSS instead of spiking multiple GB during CREATE INDEX.
        self.index.execute_batch(
            "PRAGMA synchronous = OFF;
             PRAGMA cache_size = -16384;
             PRAGMA temp_store = FILE;",
        )?;

        let tx = self.index.transaction()?;
        tx.execute_batch(
            "DELETE FROM meta;
             DROP INDEX IF EXISTS idx_xrefs_to;
             DROP INDEX IF EXISTS idx_xrefs_from;
             DROP INDEX IF EXISTS idx_symbols_name;
             DELETE FROM xrefs_v2;
             DELETE FROM symbols;
             DELETE FROM dex_names;
             DROP TABLE IF EXISTS fts_index;
             CREATE VIRTUAL TABLE fts_index USING fts5(
                 scope UNINDEXED,
                 canonical_id UNINDEXED,
                 title,
                 body,
                 tokenize='unicode61'
             );",
        )?;

        Ok(IndexStreamWriter {
            tx,
            sym_map: HashMap::with_capacity(4096),
            dex_map: HashMap::with_capacity(32),
            next_sym_id: 1,
            next_dex_id: 1,
        })
    }

    pub fn finalize_index_pragmas(&self) {
        // Switch away from WAL after bulk build so no large `-wal`/`-shm` sidecar lingers on disk.
        let _ = self
            .index
            .execute_batch("PRAGMA journal_mode = DELETE; PRAGMA synchronous = NORMAL;");
    }

    pub fn write_index_batch(&mut self, batch: &IndexBatch) -> Result<(), DbError> {
        let mut writer = self.begin_index_stream()?;
        writer.push_chunk(&batch.xrefs, &batch.fts_docs)?;
        writer.finish(&IndexStreamMeta {
            apk_sha256: batch.apk_sha256.clone(),
            apk_size: batch.apk_size,
            apk_package: batch.apk_package.clone(),
            apk_app_name: batch.apk_app_name.clone(),
            index_mode: batch.index_mode.clone(),
            class_count: 0,
        })?;
        self.finalize_index_pragmas();
        Ok(())
    }

    /// Resolves full canonical IDs OR shorthand queries (`Intent#parseUri`, `Intent.parseUri`,
    /// `method:android.content.Intent#parseUri`, `pkg.Cls#method(String)`) into matching
    /// `(sym_id, canonical_name)` pairs using fast B-Tree range scans before falling back to LIKE.
    #[allow(clippy::type_complexity)]
    fn resolve_symbol_matches(
        &self,
        raw: &str,
        prefer_method: bool,
        max_matches: usize,
    ) -> Result<(Vec<(i64, String)>, Vec<String>), DbError> {
        let q = raw.trim().replace("::", "#");
        if q.is_empty() {
            return Ok((Vec::new(), Vec::new()));
        }
        let lim = max_matches.clamp(1, 200) as i64;
        let mut out: Vec<(i64, String)> = Vec::new();
        let mut seen: HashSet<i64> = HashSet::new();

        let push_rows =
            |out: &mut Vec<(i64, String)>, seen: &mut HashSet<i64>, rows: Vec<(i64, String)>| {
                for (id, name) in rows {
                    if seen.insert(id) && out.len() < max_matches {
                        out.push((id, name));
                    }
                }
            };

        let run_range = |lo: &str, hi: &str, limit: i64| -> Result<Vec<(i64, String)>, DbError> {
            let mut stmt = self.index.prepare(
                "SELECT id, name FROM symbols WHERE name >= ?1 AND name < ?2 LIMIT ?3",
            )?;
            let rows = stmt
                .query_map(params![lo, hi, limit], |r| {
                    Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
                })?
                .flatten()
                .collect();
            Ok(rows)
        };

        let run_like = |pat: &str, limit: i64| -> Result<Vec<(i64, String)>, DbError> {
            let mut stmt = self
                .index
                .prepare("SELECT id, name FROM symbols WHERE name LIKE ?1 LIMIT ?2")?;
            let rows = stmt
                .query_map(params![pat, limit], |r| {
                    Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
                })?
                .flatten()
                .collect();
            Ok(rows)
        };

        // Tier 1: Exact canonical match
        if let Some(exact) = self
            .index
            .query_row(
                "SELECT id, name FROM symbols WHERE name = ?1",
                [q.as_str()],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)),
            )
            .optional()?
        {
            push_rows(&mut out, &mut seen, vec![exact]);
            return Ok((out, Vec::new()));
        }

        // Parse optional prefix (`method:`, `field:`, `class:`, `string:`, `res:`)
        let (kind_prefix, body) = if let Some(rest) = q.strip_prefix("method:") {
            (Some("method:"), rest)
        } else if let Some(rest) = q.strip_prefix("field:") {
            (Some("field:"), rest)
        } else if let Some(rest) = q.strip_prefix("class:") {
            (Some("class:"), rest)
        } else if let Some(rest) = q.strip_prefix("string:") {
            (Some("string:"), rest)
        } else if let Some(rest) = q.strip_prefix("res:") {
            (Some("res:"), rest)
        } else {
            (None, q.as_str())
        };

        // Candidate normalized forms: original body, plus `pkg.Cls.member` / `pkg.Cls.member(Args)` -> `pkg.Cls#member...`
        let mut candidate_bodies: Vec<String> = vec![body.to_string()];
        if !body.contains('#') {
            let head = body.split('(').next().unwrap_or(body);
            if let Some(dot_idx) = head.rfind('.') {
                let tail = &head[dot_idx + 1..];
                if !tail.is_empty()
                    && (tail.starts_with('<')
                        || tail.as_bytes()[0].is_ascii_lowercase()
                        || tail.chars().all(|c| c.is_ascii_uppercase() || c == '_'))
                {
                    let mut alt = body.to_string();
                    alt.replace_range(dot_idx..=dot_idx, "#");
                    candidate_bodies.push(alt);
                }
            }
        }

        // Tier 2: Indexed B-Tree prefix range scan (handles missing signature/return type in <1ms)
        for cand in &candidate_bodies {
            let kinds: &[&str] = match kind_prefix {
                Some(k) => &[k],
                None if prefer_method => &["method:", "field:", "class:"],
                None => &["method:", "field:", "class:"],
            };
            for &kp in kinds {
                if kp == "method:" {
                    if cand.contains('#') {
                        if cand.ends_with(')') {
                            // `pkg.Cls#foo(int,String)` missing `:Ret`
                            let lo = format!("method:{cand}:");
                            let hi = format!("method:{cand};");
                            push_rows(&mut out, &mut seen, run_range(&lo, &hi, lim)?);
                        } else if !cand.contains('(') {
                            // `pkg.Cls#foo` missing `(...):Ret`
                            let lo = format!("method:{cand}(");
                            let hi = format!("method:{cand})");
                            push_rows(&mut out, &mut seen, run_range(&lo, &hi, lim)?);
                        } else {
                            // Partial parameter prefix
                            let lo = format!("method:{cand}");
                            let hi = next_prefix_upper(&lo);
                            push_rows(&mut out, &mut seen, run_range(&lo, &hi, lim)?);
                        }
                    } else if prefer_method || kind_prefix == Some("class:") {
                        let lo = format!("method:{cand}#");
                        let hi = format!("method:{cand}$");
                        push_rows(&mut out, &mut seen, run_range(&lo, &hi, lim)?);
                    }
                } else if kp == "field:" && cand.contains('#') && !cand.contains(':') {
                    let lo = format!("field:{cand}:");
                    let hi = format!("field:{cand};");
                    push_rows(&mut out, &mut seen, run_range(&lo, &hi, lim)?);
                } else if kp == "class:"
                    && !cand.contains('#')
                    && let Some(exact_cls) = self
                        .index
                        .query_row(
                            "SELECT id, name FROM symbols WHERE name = ?1",
                            [format!("class:{cand}")],
                            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)),
                        )
                        .optional()?
                {
                    push_rows(&mut out, &mut seen, vec![exact_cls]);
                }
            }
            if !out.is_empty() {
                return Ok((out, Vec::new()));
            }
        }

        // Tier 3: Short class/method shorthand (`Intent#parseUri`, `Intent.parseUri`, `isBiliDomain`)
        for cand in &candidate_bodies {
            if let Some((cls_part, mem_part)) = cand.split_once('#') {
                let is_short_cls = !cls_part.contains('.');
                let cls_pat = if is_short_cls {
                    format!("%.{cls_part}")
                } else {
                    cls_part.to_string()
                };
                if kind_prefix != Some("field:") {
                    let pat = if mem_part.ends_with(')') {
                        format!("method:{cls_pat}#{mem_part}:%")
                    } else if mem_part.contains('(') {
                        format!("method:{cls_pat}#{mem_part}%")
                    } else {
                        format!("method:{cls_pat}#{mem_part}(%")
                    };
                    push_rows(&mut out, &mut seen, run_like(&pat, lim)?);
                    // Support short Java param types in `cls#m(String,int)` when canonical IDs use FQCN (`java.lang.String,int`)
                    if out.is_empty()
                        && let Some((mname, raw_params)) = mem_part.split_once('(')
                    {
                        let raw_params_clean = raw_params.trim_end_matches(')').trim();
                        let wanted_params: Vec<&str> = if raw_params_clean.is_empty() {
                            Vec::new()
                        } else {
                            raw_params_clean.split(',').map(str::trim).collect()
                        };
                        let broad_pat = format!("method:{cls_pat}#{mname}(%");
                        let broad_rows = run_like(&broad_pat, (lim * 4).min(256))?;
                        let filtered: Vec<(i64, String)> = broad_rows
                            .into_iter()
                            .filter(|(_, name)| {
                                method_params_match_short(name, &wanted_params)
                            })
                            .collect();
                        push_rows(&mut out, &mut seen, filtered);
                    }
                    // Also handle inner-class `$` separator (`Outer$Inner#foo`)
                    if out.is_empty() && is_short_cls {
                        let pat_inner = if mem_part.contains('(') {
                            format!("method:%${cls_part}#{mem_part}%")
                        } else {
                            format!("method:%${cls_part}#{mem_part}(%")
                        };
                        push_rows(&mut out, &mut seen, run_like(&pat_inner, lim)?);
                    }
                }
                if out.is_empty() && kind_prefix != Some("method:") && !mem_part.contains('(') {
                    let pat = format!("field:{cls_pat}#{mem_part}:%");
                    push_rows(&mut out, &mut seen, run_like(&pat, lim)?);
                }
            } else {
                // Bare method/class fragment (e.g. `parseUri` or `AppConfig`)
                if kind_prefix != Some("class:") {
                    push_rows(
                        &mut out,
                        &mut seen,
                        run_like(&format!("method:%#{cand}(%"), lim)?,
                    );
                }
                if out.is_empty() {
                    push_rows(&mut out, &mut seen, run_like(&format!("%{cand}%"), lim)?);
                }
            }
            if !out.is_empty() {
                return Ok((out, Vec::new()));
            }
        }

        // Tier 4: Zero matches -> gather up to 16 helpful suggestions (including class methods
        // for R8 1-2 char obfuscated method names like `u91.e#z`) so callers never get silent 0.
        let mut suggestions: Vec<String> = Vec::new();
        let mut sugg_seen: HashSet<String> = HashSet::new();
        let add_sugg = |suggestions: &mut Vec<String>,
                        sugg_seen: &mut HashSet<String>,
                        rows: Vec<(i64, String)>| {
            for (_, name) in rows {
                if suggestions.len() < 16 && sugg_seen.insert(name.clone()) {
                    suggestions.push(name);
                }
            }
        };
        for cand in &candidate_bodies {
            if let Some((cls_part, _)) = cand.split_once('#') {
                let cls_pat = if cls_part.contains('.') {
                    cls_part.to_string()
                } else {
                    format!("%.{cls_part}")
                };
                add_sugg(
                    &mut suggestions,
                    &mut sugg_seen,
                    run_like(&format!("method:{cls_pat}#%"), 16)?,
                );
                if suggestions.is_empty() && !cls_part.contains('.') {
                    add_sugg(
                        &mut suggestions,
                        &mut sugg_seen,
                        run_like(&format!("method:%${cls_part}#%"), 16)?,
                    );
                }
                if !suggestions.is_empty() {
                    break;
                }
            }
        }
        if suggestions.is_empty() {
            let hint_token = body
                .rsplit(['#', '.'])
                .next()
                .unwrap_or(body)
                .split('(')
                .next()
                .unwrap_or(body)
                .trim();
            if hint_token.len() >= 3 {
                add_sugg(
                    &mut suggestions,
                    &mut sugg_seen,
                    run_like(&format!("%{hint_token}%"), 16)?,
                );
            } else if !hint_token.is_empty() {
                add_sugg(
                    &mut suggestions,
                    &mut sugg_seen,
                    run_like(&format!("method:%#{hint_token}(%"), 16)?,
                );
            }
        }

        Ok((out, suggestions))
    }

    pub fn query_xrefs_detailed(
        &self,
        to_filter: Option<&str>,
        from_filter: Option<&str>,
        kind_filter: Option<&str>,
        limit: usize,
    ) -> Result<XRefQueryOutcome, DbError> {
        let mut resolved_targets: Vec<String> = Vec::new();
        let mut suggestions: Vec<String> = Vec::new();

        let to_ids: Option<Vec<i64>> = if let Some(to) = to_filter {
            let (mut matches, sugg) =
                self.resolve_symbol_matches(to, kind_filter == Some("call"), 64)?;
            // If user passed `class:pkg.Cls` with kind=call (or no type_ref hits), also expand methods of that class
            if matches.len() == 1
                && let Some(cls) = matches[0].1.strip_prefix("class:")
                && kind_filter == Some("call")
            {
                let lo = format!("method:{cls}#");
                let hi = format!("method:{cls}$");
                let mut stmt = self.index.prepare(
                    "SELECT id, name FROM symbols WHERE name >= ?1 AND name < ?2 LIMIT 64",
                )?;
                let mrows: Vec<(i64, String)> = stmt
                    .query_map(params![lo, hi], |r| {
                        Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
                    })?
                    .flatten()
                    .collect();
                if !mrows.is_empty() {
                    matches = mrows;
                }
            }
            if matches.is_empty() {
                suggestions.extend(sugg);
                return Ok(XRefQueryOutcome {
                    items: Vec::new(),
                    resolved_targets,
                    suggestions,
                });
            }
            for (_, name) in &matches {
                if resolved_targets.len() < 16 {
                    resolved_targets.push(name.clone());
                }
            }
            Some(matches.into_iter().map(|(id, _)| id).collect())
        } else {
            None
        };

        let from_ids: Option<Vec<i64>> = if let Some(from) = from_filter {
            let (matches, sugg) = self.resolve_symbol_matches(from, true, 64)?;
            if matches.is_empty() {
                suggestions.extend(sugg);
                return Ok(XRefQueryOutcome {
                    items: Vec::new(),
                    resolved_targets,
                    suggestions,
                });
            }
            if resolved_targets.is_empty() {
                for (_, name) in &matches {
                    if resolved_targets.len() < 16 {
                        resolved_targets.push(name.clone());
                    }
                }
            }
            Some(matches.into_iter().map(|(id, _)| id).collect())
        } else {
            None
        };

        let mut sql = String::from(
            "SELECT sf.name, st.name, x.kind, d.name, x.pc
             FROM xrefs_v2 x
             JOIN symbols sf ON sf.id = x.from_sym
             JOIN symbols st ON st.id = x.to_sym
             JOIN dex_names d ON d.id = x.dex_idx
             WHERE 1=1",
        );
        let mut int_vals: Vec<i64> = Vec::new();

        if let Some(ref ids) = to_ids {
            if ids.len() == 1 {
                sql.push_str(" AND x.to_sym = ?");
                int_vals.push(ids[0]);
            } else {
                let qs = vec!["?"; ids.len()].join(",");
                sql.push_str(&format!(" AND x.to_sym IN ({qs})"));
                int_vals.extend(ids.iter().copied());
            }
        }
        if let Some(ref ids) = from_ids {
            if ids.len() == 1 {
                sql.push_str(" AND x.from_sym = ?");
                int_vals.push(ids[0]);
            } else {
                let qs = vec!["?"; ids.len()].join(",");
                sql.push_str(&format!(" AND x.from_sym IN ({qs})"));
                int_vals.extend(ids.iter().copied());
            }
        }
        if let Some(kind) = kind_filter {
            sql.push_str(" AND x.kind = ?");
            int_vals.push(kind_to_code(kind));
        }
        sql.push_str(" LIMIT ?");
        int_vals.push(limit.clamp(1, 5000) as i64);

        let mut stmt = self.index.prepare(&sql)?;
        let params_dyn: Vec<&dyn rusqlite::ToSql> =
            int_vals.iter().map(|v| v as &dyn rusqlite::ToSql).collect();

        let rows = stmt.query_map(params_dyn.as_slice(), |r| {
            Ok(IndexedXRef {
                from_id: r.get(0)?,
                to_id: r.get(1)?,
                kind: code_to_kind(r.get(2)?).to_string(),
                dex: r.get(3)?,
                pc: r.get::<_, i64>(4)? as u32,
            })
        })?;
        let mut items = Vec::new();
        for row in rows {
            items.push(row?);
        }
        Ok(XRefQueryOutcome {
            items,
            resolved_targets,
            suggestions,
        })
    }

    pub fn query_xrefs(
        &self,
        to_filter: Option<&str>,
        from_filter: Option<&str>,
        kind_filter: Option<&str>,
        limit: usize,
    ) -> Result<Vec<IndexedXRef>, DbError> {
        Ok(self
            .query_xrefs_detailed(to_filter, from_filter, kind_filter, limit)?
            .items)
    }

    pub fn query_callgraph(
        &self,
        root: &str,
        max_depth: usize,
        direction: &str,
        max_nodes: usize,
    ) -> Result<CallGraphResult, DbError> {
        let max_depth = max_depth.min(8);
        let max_nodes = max_nodes.clamp(1, 500);

        let (matched_roots, suggestions) = self.resolve_symbol_matches(root, true, 16)?;
        if matched_roots.is_empty() {
            return Ok(CallGraphResult {
                root: root.to_string(),
                direction: direction.to_string(),
                max_depth,
                resolved_roots: Vec::new(),
                suggestions,
                nodes: vec![CallGraphNode {
                    id: root.to_string(),
                    depth: 0,
                }],
                edges: Vec::new(),
            });
        }

        let resolved_roots: Vec<String> = matched_roots.iter().map(|(_, n)| n.clone()).collect();
        let canonical_root = if resolved_roots.len() == 1 {
            resolved_roots[0].clone()
        } else {
            root.to_string()
        };

        let mut visited: HashMap<i64, usize> = HashMap::new();
        let mut queue: VecDeque<(i64, usize)> = VecDeque::new();
        let mut raw_edges: Vec<(i64, i64, i64, u32, i64)> = Vec::new();
        let mut edge_seen: HashSet<(i64, i64, u32, i64)> = HashSet::new();

        for (rid, _) in &matched_roots {
            if visited.insert(*rid, 0).is_none() {
                queue.push_back((*rid, 0));
            }
        }

        let mut stmt_callees = self.index.prepare(
            "SELECT from_sym, to_sym, dex_idx, pc, kind FROM xrefs_v2 WHERE kind IN (0, 7) AND from_sym = ?1 LIMIT 100",
        )?;
        let mut stmt_callers = self.index.prepare(
            "SELECT from_sym, to_sym, dex_idx, pc, kind FROM xrefs_v2 WHERE kind IN (0, 7) AND to_sym = ?1 LIMIT 100",
        )?;
        let mut stmt_class_disp = self.index.prepare(
            "SELECT from_sym, dex_idx, pc FROM xrefs_v2 WHERE kind = 7 AND to_sym = ?1 LIMIT 40",
        )?;
        let mut stmt_find_sym_id = self
            .index
            .prepare("SELECT id FROM symbols WHERE name = ?1")?;
        let mut stmt_sym_lookup = self
            .index
            .prepare("SELECT name FROM symbols WHERE id = ?1")?;

        while let Some((cur, depth)) = queue.pop_front() {
            if depth >= max_depth || visited.len() >= max_nodes {
                continue;
            }
            if direction == "callees" || direction == "both" {
                let rows = stmt_callees.query_map([cur], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, i64>(3)? as u32,
                        r.get::<_, i64>(4)?,
                    ))
                })?;
                for (f, t, d, pc, k) in rows.flatten() {
                    if edge_seen.insert((f, t, pc, k)) {
                        if !visited.contains_key(&t) && visited.len() < max_nodes {
                            visited.insert(t, depth + 1);
                            queue.push_back((t, depth + 1));
                        }
                        raw_edges.push((f, t, d, pc, k));
                    }
                }
            }
            if direction == "callers" || direction == "both" {
                let rows = stmt_callers.query_map([cur], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, i64>(3)? as u32,
                        r.get::<_, i64>(4)?,
                    ))
                })?;
                for (f, t, d, pc, k) in rows.flatten() {
                    if edge_seen.insert((f, t, pc, k)) {
                        if !visited.contains_key(&f) && visited.len() < max_nodes {
                            visited.insert(f, depth + 1);
                            queue.push_back((f, depth + 1));
                        }
                        raw_edges.push((f, t, d, pc, k));
                    }
                }
                // Also expand class-level `dispatch` edges (Intent / reflection / callback / route)
                // when `cur` is a lifecycle/callback/lambda entry method.
                if let Ok(cur_name) = stmt_sym_lookup.query_row([cur], |r| r.get::<_, String>(0))
                    && is_dispatchable_entry_method(&cur_name)
                    && let Some(cls) = cur_name
                        .strip_prefix("method:")
                        .and_then(|s| s.split('#').next())
                    && let Ok(Some(cls_sym_id)) = stmt_find_sym_id
                        .query_row([format!("class:{cls}")], |r| r.get::<_, i64>(0))
                        .optional()
                {
                    let drows = stmt_class_disp.query_map([cls_sym_id], |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, i64>(1)?,
                            r.get::<_, i64>(2)? as u32,
                        ))
                    })?;
                    for (f, d, pc) in drows.flatten() {
                        if f != cur && edge_seen.insert((f, cur, pc, 7)) {
                            if !visited.contains_key(&f) && visited.len() < max_nodes {
                                visited.insert(f, depth + 1);
                                queue.push_back((f, depth + 1));
                            }
                            raw_edges.push((f, cur, d, pc, 7));
                        }
                    }
                }
            }
        }

        // Resolve only the small set of visited symbol IDs and dex IDs back to strings.
        let mut sym_names: HashMap<i64, String> = HashMap::new();
        let mut stmt_sym = self
            .index
            .prepare("SELECT name FROM symbols WHERE id = ?1")?;
        for &sid in visited.keys() {
            if let Ok(name) = stmt_sym.query_row([sid], |r| r.get::<_, String>(0)) {
                sym_names.insert(sid, name);
            }
        }
        for &(f, t, _, _, _) in &raw_edges {
            for sid in [f, t] {
                if !sym_names.contains_key(&sid)
                    && let Ok(name) = stmt_sym.query_row([sid], |r| r.get::<_, String>(0))
                {
                    sym_names.insert(sid, name);
                }
            }
        }

        let mut dex_names: HashMap<i64, String> = HashMap::new();
        let mut stmt_dex = self
            .index
            .prepare("SELECT name FROM dex_names WHERE id = ?1")?;
        for &(_, _, did, _, _) in &raw_edges {
            if !dex_names.contains_key(&did)
                && let Ok(name) = stmt_dex.query_row([did], |r| r.get::<_, String>(0))
            {
                dex_names.insert(did, name);
            }
        }

        let mut nodes: Vec<CallGraphNode> = visited
            .into_iter()
            .filter_map(|(sid, depth)| {
                sym_names.get(&sid).map(|name| CallGraphNode {
                    id: name.clone(),
                    depth,
                })
            })
            .collect();
        nodes.sort_by(|a, b| a.depth.cmp(&b.depth).then_with(|| a.id.cmp(&b.id)));

        let edges: Vec<CallGraphEdge> = raw_edges
            .into_iter()
            .filter_map(|(f, t, d, pc, k)| {
                Some(CallGraphEdge {
                    from_id: sym_names.get(&f)?.clone(),
                    to_id: sym_names.get(&t)?.clone(),
                    dex: dex_names.get(&d)?.clone(),
                    pc,
                    kind: code_to_kind(k).to_string(),
                })
            })
            .collect();

        Ok(CallGraphResult {
            root: canonical_root,
            direction: direction.to_string(),
            max_depth,
            resolved_roots,
            suggestions: Vec::new(),
            nodes,
            edges,
        })
    }

    /// Batch reverse-BFS reachability from canonical method IDs against exported component
    /// classes, router entry classes, AND `@JavascriptInterface` / callback entry methods.
    /// Bridges `$` inner-class / Kotlin-lambda callbacks (`run`/`invoke`/`invokeSuspend`/`onClick`)
    /// back through their `<init>` instantiation call sites so async/listener chains stay connected.
    pub fn batch_check_exported_reachability(
        &self,
        method_ids: &[String],
        entry_classes: &HashSet<String>,
        entry_methods: &HashSet<String>,
        max_depth: usize,
    ) -> Result<Vec<ReachabilityHit>, DbError> {
        let max_depth = max_depth.clamp(1, 16);
        let mut stmt_find_sym = self
            .index
            .prepare("SELECT id FROM symbols WHERE name = ?1")?;
        let mut stmt_callers = self.index.prepare(
            "SELECT DISTINCT from_sym FROM xrefs_v2 WHERE kind IN (0, 7) AND to_sym = ?1 LIMIT 50",
        )?;
        let mut stmt_class_dispatchers = self.index.prepare(
            "SELECT DISTINCT from_sym FROM xrefs_v2 WHERE kind = 7 AND to_sym = ?1 LIMIT 40",
        )?;
        let mut stmt_sym_name = self
            .index
            .prepare("SELECT name FROM symbols WHERE id = ?1")?;
        let mut stmt_init_syms = self.index.prepare(
            "SELECT id FROM symbols WHERE name >= ?1 AND name < ?2 LIMIT 8",
        )?;

        // Cache sym_id -> (full_symbol_name, enclosing dotted class name)
        let mut sym_info_cache: HashMap<i64, (String, String)> = HashMap::new();
        let mut init_bridged_classes: HashMap<String, Vec<i64>> = HashMap::new();
        let mut class_dispatch_cache: HashMap<String, Vec<i64>> = HashMap::new();
        let mut results = Vec::with_capacity(method_ids.len());

        let get_sym_info = |sid: i64,
                            cache: &mut HashMap<i64, (String, String)>,
                            stmt: &mut rusqlite::Statement<'_>|
         -> (String, String) {
            if let Some(pair) = cache.get(&sid) {
                return pair.clone();
            }
            let raw_name: String = stmt.query_row([sid], |r| r.get(0)).unwrap_or_default();
            let cls = raw_name
                .strip_prefix("method:")
                .or_else(|| raw_name.strip_prefix("class:"))
                .unwrap_or(&raw_name)
                .split('#')
                .next()
                .unwrap_or("")
                .to_string();
            let pair = (raw_name, cls);
            cache.insert(sid, pair.clone());
            pair
        };

        for mid in method_ids {
            let mut root_id: Option<i64> = stmt_find_sym.query_row([mid], |r| r.get(0)).optional()?;
            if root_id.is_none()
                && is_dispatchable_entry_method(mid)
                && let Some(cls) = mid.strip_prefix("method:").and_then(|s| s.split('#').next())
            {
                root_id = stmt_find_sym
                    .query_row([format!("class:{cls}")], |r| r.get(0))
                    .optional()?;
            }
            let Some(root_id) = root_id else {
                results.push(ReachabilityHit {
                    reachable_entry_class: None,
                    reachable_entry_symbol: None,
                    hops: 0,
                    direct_callers: 0,
                    via_lambda_bridge: false,
                });
                continue;
            };

            let mut visited: HashSet<i64> = HashSet::new();
            let mut queue: VecDeque<(i64, usize, bool)> = VecDeque::new();
            visited.insert(root_id);
            queue.push_back((root_id, 0, false));

            let mut direct_callers = 0usize;
            let mut found_entry: Option<(String, Option<String>, usize, bool)> = None;

            while let Some((cur, depth, via_bridge)) = queue.pop_front() {
                if depth >= max_depth || visited.len() >= 600 {
                    continue;
                }
                let mut caller_ids: Vec<(i64, bool)> = stmt_callers
                    .query_map([cur], |r| r.get::<_, i64>(0))?
                    .flatten()
                    .map(|id| (id, via_bridge))
                    .collect();
                if depth == 0 {
                    direct_callers = caller_ids.len();
                }

                // Bridge callbacks, Kotlin lambdas (both `<init>` and stateless `.INSTANCE`),
                // coroutines, explicit `Intent` component launches, `Class.forName` reflection,
                // and route-table registrations back to their upstream dispatchers!
                if caller_ids.len() < 8 {
                    let (cur_raw, cur_cls) =
                        get_sym_info(cur, &mut sym_info_cache, &mut stmt_sym_name);
                    if !cur_cls.is_empty()
                        && (cur_cls.contains('$') || is_dispatchable_entry_method(&cur_raw))
                    {
                        let disp_callers = if let Some(cached) = class_dispatch_cache.get(&cur_cls)
                        {
                            cached.clone()
                        } else {
                            let ids: Vec<i64> = if let Ok(Some(cls_sym_id)) = stmt_find_sym
                                .query_row([format!("class:{cur_cls}")], |r| r.get::<_, i64>(0))
                                .optional()
                            {
                                stmt_class_dispatchers
                                    .query_map([cls_sym_id], |r| r.get::<_, i64>(0))?
                                    .flatten()
                                    .collect()
                            } else {
                                Vec::new()
                            };
                            class_dispatch_cache.insert(cur_cls.clone(), ids.clone());
                            ids
                        };
                        for dc in disp_callers {
                            caller_ids.push((dc, true));
                        }
                    }
                    if cur_cls.contains('$') && !cur_raw.contains("#<init>(") {
                        let init_ids = if let Some(cached) = init_bridged_classes.get(&cur_cls) {
                            cached.clone()
                        } else {
                            let lo = format!("method:{cur_cls}#<init>(");
                            let hi = format!("method:{cur_cls}#<init>)");
                            let ids: Vec<i64> = stmt_init_syms
                                .query_map(params![lo, hi], |r| r.get::<_, i64>(0))?
                                .flatten()
                                .collect();
                            init_bridged_classes.insert(cur_cls.clone(), ids.clone());
                            ids
                        };
                        for init_id in init_ids {
                            for inst_caller in stmt_callers
                                .query_map([init_id], |r| r.get::<_, i64>(0))?
                                .flatten()
                            {
                                caller_ids.push((inst_caller, true));
                            }
                        }
                    }
                    if depth == 0 && direct_callers == 0 && !caller_ids.is_empty() {
                        direct_callers = caller_ids.len();
                    }
                }

                for (caller_id, bridged) in caller_ids {
                    if !visited.insert(caller_id) {
                        continue;
                    }
                    let (caller_raw, caller_cls) =
                        get_sym_info(caller_id, &mut sym_info_cache, &mut stmt_sym_name);

                    if entry_methods.contains(&caller_raw) {
                        found_entry = Some((caller_cls, Some(caller_raw), depth + 1, bridged));
                        break;
                    }
                    let outer_cls = caller_cls.split('$').next().unwrap_or(&caller_cls);
                    if entry_classes.contains(&caller_cls) {
                        found_entry = Some((caller_cls, Some(caller_raw), depth + 1, bridged));
                        break;
                    } else if outer_cls != caller_cls && entry_classes.contains(outer_cls) {
                        found_entry =
                            Some((outer_cls.to_string(), Some(caller_raw), depth + 1, bridged));
                        break;
                    }
                    if depth + 1 < max_depth && visited.len() < 360 {
                        queue.push_back((caller_id, depth + 1, bridged));
                    }
                }
                if found_entry.is_some() {
                    break;
                }
            }

            results.push(ReachabilityHit {
                reachable_entry_class: found_entry.as_ref().map(|(c, _, _, _)| c.clone()),
                reachable_entry_symbol: found_entry.as_ref().and_then(|(_, s, _, _)| s.clone()),
                hops: found_entry.as_ref().map(|(_, _, h, _)| *h).unwrap_or(0),
                direct_callers,
                via_lambda_bridge: found_entry.map(|(_, _, _, b)| b).unwrap_or(false),
            });
        }

        Ok(results)
    }

    pub fn search_fts(
        &self,
        query: &str,
        scopes: &[String],
        limit: usize,
    ) -> Result<Vec<SearchHit>, DbError> {
        let lim = limit.clamp(1, 500) as i64;
        let q_trimmed = query.trim();
        if q_trimmed.is_empty() {
            return Ok(Vec::new());
        }

        // Escape FTS5 phrase safely so dots/colons/slashes in class names or URLs never throw syntax errors.
        let escaped = q_trimmed.replace('"', "\"\"");
        let fts_query = format!("\"{escaped}\"");

        let mut hits = Vec::new();
        let mut scope_clause = String::new();
        if !scopes.is_empty() {
            let placeholders: Vec<&str> = scopes.iter().map(|_| "?").collect();
            scope_clause = format!(" AND scope IN ({})", placeholders.join(","));
        }

        let sql = format!(
            "SELECT scope, canonical_id, title, snippet(fts_index, 3, '[', ']', '...', 16)
             FROM fts_index
             WHERE fts_index MATCH ?{scope_clause}
             ORDER BY rank
             LIMIT ?"
        );

        let mut stmt = self.index.prepare(&sql)?;
        let mut params_dyn: Vec<&dyn rusqlite::ToSql> = Vec::new();
        params_dyn.push(&fts_query);
        for s in scopes {
            params_dyn.push(s);
        }
        params_dyn.push(&lim);

        if let Ok(rows) = stmt.query_map(params_dyn.as_slice(), |r| {
            Ok(SearchHit {
                scope: r.get(0)?,
                canonical_id: r.get(1)?,
                title: r.get(2)?,
                snippet: r.get(3)?,
            })
        }) {
            for row in rows.flatten() {
                hits.push(row);
            }
        }

        // Substring LIKE fallback for partial token queries or `$`-containing names (`as8$d`, `MainAct`, `7f010000`).
        if hits.is_empty() || q_trimmed.contains('$') {
            let like_pat = format!("%{q_trimmed}%");
            let fallback_sql = format!(
                "SELECT scope, canonical_id, title, substr(body, 1, 160)
                 FROM fts_index
                 WHERE (title LIKE ? OR body LIKE ? OR canonical_id LIKE ?){scope_clause}
                 LIMIT ?"
            );
            let mut fstmt = self.index.prepare(&fallback_sql)?;
            let mut fparams: Vec<&dyn rusqlite::ToSql> = Vec::new();
            fparams.push(&like_pat);
            fparams.push(&like_pat);
            fparams.push(&like_pat);
            for s in scopes {
                fparams.push(s);
            }
            fparams.push(&lim);
            let rows = fstmt.query_map(fparams.as_slice(), |r| {
                Ok(SearchHit {
                    scope: r.get(0)?,
                    canonical_id: r.get(1)?,
                    title: r.get(2)?,
                    snippet: r.get(3)?,
                })
            })?;
            let mut seen_ids: HashSet<(String, String)> = hits
                .iter()
                .map(|h| (h.scope.clone(), h.canonical_id.clone()))
                .collect();
            for row in rows {
                let h = row?;
                if seen_ids.insert((h.scope.clone(), h.canonical_id.clone())) {
                    hits.push(h);
                }
            }
        }

        // Also search `symbols` directly for `methods` and `fields` (Scheme A keeps them out of
        // FTS5 to save ~260 MB per large APK while keeping symbol search fast and exact!).
        let wants_methods = scopes.is_empty() || scopes.iter().any(|s| s == "methods");
        let wants_fields = scopes.is_empty() || scopes.iter().any(|s| s == "fields");
        if (wants_methods || wants_fields) && hits.len() < limit {
            let rem = (limit - hits.len()).min(200) as i64;
            let sym_like = format!("%{q_trimmed}%");
            let mut seen_ids: HashSet<(String, String)> = hits
                .iter()
                .map(|h| (h.scope.clone(), h.canonical_id.clone()))
                .collect();
            for (want, prefix, scope_name) in [
                (wants_methods, "method:", "methods"),
                (wants_fields, "field:", "fields"),
            ] {
                if !want || hits.len() >= limit {
                    continue;
                }
                let pat = format!("{prefix}{sym_like}");
                let mut sstmt = self
                    .index
                    .prepare("SELECT name FROM symbols WHERE name LIKE ?1 LIMIT ?2")?;
                let rows = sstmt.query_map(params![pat, rem], |r| r.get::<_, String>(0))?;
                for name in rows.flatten() {
                    let body = name.strip_prefix(prefix).unwrap_or(&name);
                    let title = body.split('(').next().unwrap_or(body).to_string();
                    let snippet: String = body.chars().take(160).collect();
                    if seen_ids.insert((scope_name.to_string(), name.clone())) {
                        hits.push(SearchHit {
                            scope: scope_name.into(),
                            canonical_id: name,
                            title,
                            snippet,
                        });
                        if hits.len() >= limit {
                            break;
                        }
                    }
                }
            }
        }

        Ok(hits)
    }

    pub fn get_cached_decompile(
        &self,
        class_id: &str,
        engine_version: &str,
    ) -> Result<Option<CachedDecompile>, DbError> {
        let row = self
            .index
            .query_row(
                "SELECT class_id, engine_version, source_code, fallback, elapsed_ms
                 FROM decompile_cache
                 WHERE class_id = ?1 AND engine_version = ?2",
                params![class_id, engine_version],
                |r| {
                    Ok(CachedDecompile {
                        class_id: r.get(0)?,
                        engine_version: r.get(1)?,
                        source_code: r.get(2)?,
                        fallback: r.get::<_, i64>(3)? != 0,
                        elapsed_ms: r.get::<_, i64>(4)? as u64,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    pub fn put_cached_decompile(&self, entry: &CachedDecompile) -> Result<(), DbError> {
        self.index.execute(
            "INSERT OR REPLACE INTO decompile_cache
             (class_id, engine_version, source_code, fallback, elapsed_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                entry.class_id,
                entry.engine_version,
                entry.source_code,
                if entry.fallback { 1i64 } else { 0i64 },
                entry.elapsed_ms as i64
            ],
        )?;
        Ok(())
    }

    pub fn upsert_annotation(
        &self,
        canonical_id: &str,
        kind: &str,
        key: &str,
        value: &str,
        author: &str,
    ) -> Result<AnnotationEntry, DbError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        self.annotations.execute(
            "INSERT OR REPLACE INTO annotations
             (canonical_id, kind, key, value, author, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![canonical_id, kind, key, value, author, now],
        )?;
        Ok(AnnotationEntry {
            canonical_id: canonical_id.to_string(),
            kind: kind.to_string(),
            key: key.to_string(),
            value: value.to_string(),
            author: author.to_string(),
            updated_at: now,
        })
    }

    /// Bulk-writes thousands of renames/annotations (e.g. ProGuard mapping import or auto-deobf)
    /// inside a single atomic SQLite transaction.
    pub fn upsert_annotations_batch(
        &mut self,
        entries: &[(String, String, String, String, String)],
    ) -> Result<usize, DbError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let tx = self.annotations.transaction()?;
        {
            let mut stmt = tx.prepare(
                "INSERT OR REPLACE INTO annotations
                 (canonical_id, kind, key, value, author, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )?;
            for (canonical_id, kind, key, value, author) in entries {
                stmt.execute(params![canonical_id, kind, key, value, author, now])?;
            }
        }
        tx.commit()?;
        Ok(entries.len())
    }

    pub fn delete_annotation(
        &self,
        canonical_id: &str,
        kind: &str,
        key: Option<&str>,
    ) -> Result<usize, DbError> {
        let deleted = if let Some(k) = key {
            self.annotations.execute(
                "DELETE FROM annotations WHERE canonical_id = ?1 AND kind = ?2 AND key = ?3",
                params![canonical_id, kind, k],
            )?
        } else {
            self.annotations.execute(
                "DELETE FROM annotations WHERE canonical_id = ?1 AND kind = ?2",
                params![canonical_id, kind],
            )?
        };
        Ok(deleted)
    }

    pub fn list_annotations(
        &self,
        canonical_id: Option<&str>,
        kind: Option<&str>,
    ) -> Result<Vec<AnnotationEntry>, DbError> {
        let mut sql = String::from(
            "SELECT canonical_id, kind, key, value, author, updated_at FROM annotations WHERE 1=1",
        );
        let mut vals: Vec<String> = Vec::new();
        if let Some(id) = canonical_id {
            sql.push_str(" AND canonical_id = ?");
            vals.push(id.to_string());
        }
        if let Some(k) = kind {
            sql.push_str(" AND kind = ?");
            vals.push(k.to_string());
        }
        sql.push_str(" ORDER BY updated_at DESC, canonical_id ASC");

        let mut stmt = self.annotations.prepare(&sql)?;
        let params_dyn: Vec<&dyn rusqlite::ToSql> =
            vals.iter().map(|v| v as &dyn rusqlite::ToSql).collect();
        let rows = stmt.query_map(params_dyn.as_slice(), |r| {
            Ok(AnnotationEntry {
                canonical_id: r.get(0)?,
                kind: r.get(1)?,
                key: r.get(2)?,
                value: r.get(3)?,
                author: r.get(4)?,
                updated_at: r.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn rename_map(&self) -> Result<BTreeMap<String, String>, DbError> {
        let anns = self.list_annotations(None, Some("rename"))?;
        let mut map = BTreeMap::new();
        for a in anns {
            map.insert(a.canonical_id, a.value);
        }
        Ok(map)
    }
}

fn init_index_schema(conn: &Connection) -> Result<(), DbError> {
    conn.execute_batch(
        "PRAGMA page_size = 8192;
         PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA temp_store = MEMORY;
         PRAGMA cache_size = -64000;
         PRAGMA busy_timeout = 5000;
         CREATE TABLE IF NOT EXISTS meta (
             key TEXT PRIMARY KEY,
             value TEXT NOT NULL
         );
         CREATE TABLE IF NOT EXISTS symbols (
             id INTEGER PRIMARY KEY,
             name TEXT NOT NULL
         );
         CREATE TABLE IF NOT EXISTS dex_names (
             id INTEGER PRIMARY KEY,
             name TEXT NOT NULL
         );
         CREATE TABLE IF NOT EXISTS xrefs_v2 (
             from_sym INTEGER NOT NULL,
             to_sym INTEGER NOT NULL,
             kind INTEGER NOT NULL,
             dex_idx INTEGER NOT NULL,
             pc INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS decompile_cache (
             class_id TEXT PRIMARY KEY,
             engine_version TEXT NOT NULL,
             source_code TEXT NOT NULL,
             fallback INTEGER NOT NULL,
             elapsed_ms INTEGER NOT NULL
         );
         CREATE VIRTUAL TABLE IF NOT EXISTS fts_index USING fts5(
             scope UNINDEXED,
             canonical_id UNINDEXED,
             title,
             body,
             tokenize='unicode61'
         );",
    )?;
    Ok(())
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn file_size_or_zero(path: &Path) -> u64 {
    fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

fn file_mtime_unix(path: &Path) -> i64 {
    fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn is_hex_sha256_dir(name: &str) -> bool {
    (name.len() == 64 || name.len() >= 12)
        && name != "debug-key"
        && name.bytes().all(|b| b.is_ascii_hexdigit())
}

fn inspect_workspace_dir(dir: &Path, sha: &str, now: i64, ttl_days: u64) -> CachedWorkspaceEntry {
    let idx_path = dir.join("index.db");
    let ann_path = dir.join("annotations.db");
    let index_bytes = file_size_or_zero(&idx_path)
        + file_size_or_zero(&dir.join("index.db-wal"))
        + file_size_or_zero(&dir.join("index.db-shm"));
    let annotations_bytes = file_size_or_zero(&ann_path)
        + file_size_or_zero(&dir.join("annotations.db-wal"))
        + file_size_or_zero(&dir.join("annotations.db-shm"));

    let mut package = None;
    let mut app_name = None;
    let mut index_mode = None;
    let mut has_index = false;
    let mut last_accessed_at;

    if idx_path.exists() {
        last_accessed_at = file_mtime_unix(&idx_path);
        if let Ok(conn) = Connection::open_with_flags(
            &idx_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        ) {
            let read_meta = |k: &str| -> Option<String> {
                conn.query_row("SELECT value FROM meta WHERE key = ?1", [k], |r| r.get(0))
                    .optional()
                    .ok()
                    .flatten()
            };
            package = read_meta("apk_package");
            app_name = read_meta("apk_app_name");
            index_mode = read_meta("index_mode");
            has_index = read_meta("indexed_complete").as_deref() == Some("1") || index_bytes > 512 * 1024;
            if let Some(ts) = read_meta("last_accessed_at")
                .or_else(|| read_meta("indexed_at"))
                .and_then(|s| s.parse::<i64>().ok())
            {
                last_accessed_at = last_accessed_at.max(ts);
            }
        }
    } else if ann_path.exists() {
        last_accessed_at = file_mtime_unix(&ann_path);
    } else {
        last_accessed_at = file_mtime_unix(dir);
    }

    let mut annotation_count = 0usize;
    if ann_path.exists()
        && let Ok(conn) = Connection::open_with_flags(
            &ann_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
    {
        annotation_count = conn
            .query_row("SELECT COUNT(*) FROM annotations", [], |r| r.get::<_, i64>(0))
            .unwrap_or(0) as usize;
    }

    let age_secs = now.saturating_sub(last_accessed_at).max(0) as u64;
    let age_days = age_secs / 86_400;
    let expired = ttl_days > 0 && age_days >= ttl_days;

    CachedWorkspaceEntry {
        apk_sha256: sha.to_string(),
        package,
        app_name,
        index_mode,
        index_bytes,
        annotations_bytes,
        total_bytes: index_bytes + annotations_bytes,
        annotation_count,
        has_index,
        last_accessed_at,
        age_days,
        expired,
    }
}

/// Lists all per-APK workspaces under `cache_root` with exact index sizes, metadata, and 14-day TTL status.
pub fn list_cached_workspaces(cache_root: &Path, ttl_days: u64, max_mb: u64) -> CacheSummary {
    let now = now_unix_secs();
    let mut entries = Vec::new();
    if let Ok(rd) = fs::read_dir(cache_root) {
        for ent in rd.flatten() {
            let path = ent.path();
            if !path.is_dir() {
                continue;
            }
            let Some(name) = ent.file_name().to_str().map(str::to_string) else {
                continue;
            };
            if !is_hex_sha256_dir(&name) {
                continue;
            }
            entries.push(inspect_workspace_dir(&path, &name, now, ttl_days));
        }
    }
    // Largest index first, then most recently accessed
    entries.sort_by(|a, b| {
        b.index_bytes
            .cmp(&a.index_bytes)
            .then_with(|| b.last_accessed_at.cmp(&a.last_accessed_at))
    });
    let total_index_bytes = entries.iter().map(|e| e.index_bytes).sum();
    let total_bytes = entries.iter().map(|e| e.total_bytes).sum();
    let indexed_count = entries.iter().filter(|e| e.has_index).count();
    let workspace_count = entries.len();
    CacheSummary {
        cache_dir: cache_root.display().to_string(),
        ttl_days,
        max_mb,
        total_index_bytes,
        total_bytes,
        workspace_count,
        indexed_count,
        entries,
    }
}

fn remove_index_files(dir: &Path) -> u64 {
    let mut freed = 0u64;
    for fname in ["index.db", "index.db-wal", "index.db-shm"] {
        let p = dir.join(fname);
        if p.exists() {
            freed += file_size_or_zero(&p);
            let _ = fs::remove_file(&p);
        }
    }
    freed
}

fn remove_annotation_files(dir: &Path) -> u64 {
    let mut freed = 0u64;
    for fname in ["annotations.db", "annotations.db-wal", "annotations.db-shm"] {
        let p = dir.join(fname);
        if p.exists() {
            freed += file_size_or_zero(&p);
            let _ = fs::remove_file(&p);
        }
    }
    freed
}

/// Automatically deletes expired (`age_days >= ttl_days`, default 14 days) and LRU over-quota
/// `index.db` files, plus empty ghost directories with zero user annotations.
/// NEVER deletes non-empty `annotations.db` files!
pub fn prune_cached_workspaces(
    cache_root: &Path,
    ttl_days: u64,
    max_mb: u64,
    exclude_sha256: Option<&str>,
) -> CachePruneReport {
    let summary = list_cached_workspaces(cache_root, ttl_days, max_mb);
    let mut report = CachePruneReport::default();
    let mut kept_indexed: Vec<CachedWorkspaceEntry> = Vec::new();

    for entry in summary.entries {
        if exclude_sha256 == Some(entry.apk_sha256.as_str()) {
            kept_indexed.push(entry);
            continue;
        }
        let dir = cache_root.join(&entry.apk_sha256);

        // 1. Clean empty ghost workspaces (no built index AND no user annotations)
        if !entry.has_index && entry.annotation_count == 0 {
            report.freed_bytes += remove_index_files(&dir);
            report.freed_bytes += remove_annotation_files(&dir);
            if fs::remove_dir_all(&dir).is_ok() {
                report.removed_empty_dirs += 1;
            }
            continue;
        }

        // 2. Auto-clean any index unused for >= ttl_days (14 days default)
        if entry.expired && entry.index_bytes > 0 {
            let freed = remove_index_files(&dir);
            report.freed_bytes += freed;
            report.removed_indexes.push(entry.apk_sha256.clone());
            if entry.annotation_count > 0 {
                report.preserved_notes_count += 1;
            } else {
                report.freed_bytes += remove_annotation_files(&dir);
                if fs::remove_dir_all(&dir).is_ok() {
                    report.removed_empty_dirs += 1;
                }
            }
            continue;
        }

        if entry.index_bytes > 0 {
            kept_indexed.push(entry);
        }
    }

    // 3. Enforce LRU total index size cap (`max_mb`, default 2048 MB)
    if max_mb > 0 {
        let quota_bytes = max_mb.saturating_mul(1024 * 1024);
        let mut total_bytes: u64 = kept_indexed.iter().map(|e| e.index_bytes).sum();
        if total_bytes > quota_bytes {
            // Evict least recently accessed first
            kept_indexed.sort_by_key(|e| e.last_accessed_at);
            for entry in kept_indexed {
                if total_bytes <= quota_bytes {
                    break;
                }
                if exclude_sha256 == Some(entry.apk_sha256.as_str()) {
                    continue;
                }
                let dir = cache_root.join(&entry.apk_sha256);
                let freed = remove_index_files(&dir);
                total_bytes = total_bytes.saturating_sub(freed);
                report.freed_bytes += freed;
                report.removed_indexes.push(entry.apk_sha256.clone());
                if entry.annotation_count > 0 {
                    report.preserved_notes_count += 1;
                } else {
                    report.freed_bytes += remove_annotation_files(&dir);
                    if fs::remove_dir_all(&dir).is_ok() {
                        report.removed_empty_dirs += 1;
                    }
                }
            }
        }
    }

    report
}

/// Explicitly deletes cached indexes for selected APKs (matched by SHA-256, SHA-256 prefix,
/// or package name) or all cached APKs. Preserves `annotations.db` unless `include_notes` is true.
pub fn clear_cached_workspaces(
    cache_root: &Path,
    targets: &[String],
    clear_all: bool,
    include_notes: bool,
) -> CachePruneReport {
    let summary = list_cached_workspaces(cache_root, DEFAULT_CACHE_TTL_DAYS, DEFAULT_CACHE_MAX_MB);
    let mut report = CachePruneReport::default();

    for entry in summary.entries {
        let matched = clear_all
            || targets.iter().any(|raw| {
                let t = raw.trim().to_ascii_lowercase();
                !t.is_empty()
                    && (entry.apk_sha256.to_ascii_lowercase().starts_with(&t)
                        || entry
                            .package
                            .as_deref()
                            .is_some_and(|p| p.to_ascii_lowercase() == t))
            });
        if !matched {
            continue;
        }
        let dir = cache_root.join(&entry.apk_sha256);
        let freed_idx = remove_index_files(&dir);
        report.freed_bytes += freed_idx;
        if freed_idx > 0 || entry.has_index {
            report.removed_indexes.push(entry.apk_sha256.clone());
        }
        if include_notes || entry.annotation_count == 0 {
            report.freed_bytes += remove_annotation_files(&dir);
            if fs::remove_dir_all(&dir).is_ok() {
                report.removed_empty_dirs += 1;
            }
        } else {
            report.preserved_notes_count += 1;
        }
    }

    report
}

fn init_annotations_schema(conn: &Connection) -> Result<(), DbError> {
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA busy_timeout = 5000;
         CREATE TABLE IF NOT EXISTS annotations (
             canonical_id TEXT NOT NULL,
             kind TEXT NOT NULL,
             key TEXT NOT NULL,
             value TEXT NOT NULL,
             author TEXT NOT NULL,
             updated_at INTEGER NOT NULL,
             PRIMARY KEY (canonical_id, kind, key)
         );",
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persists_index_xrefs_callgraph_fts_and_annotations() {
        let dir = std::env::temp_dir().join(format!("fe-wsdb-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        let mut db = WorkspaceDb::open(&dir, "deadbeef01234567").expect("open db");
        assert!(!db.is_indexed("deadbeef01234567").unwrap());

        db.write_index_batch(&IndexBatch {
            apk_sha256: "deadbeef01234567".into(),
            apk_size: 4096,
            classes: vec![IndexedClass {
                canonical_id: "class:com.fe.demo.Main".into(),
                name: "com.fe.demo.Main".into(),
                dex: "classes.dex".into(),
                super_class: Some("java.lang.Object".into()),
                access_flags: "public".into(),
                interface_count: 0,
                source_file: Some("Main.java".into()),
            }],
            methods: vec![],
            fields: vec![],
            xrefs: vec![
                IndexedXRef {
                    from_id: "method:com.fe.demo.Main#onCreate():void".into(),
                    to_id: "method:com.fe.demo.Api#fetch():void".into(),
                    kind: "call".into(),
                    dex: "classes.dex".into(),
                    pc: 4,
                },
                IndexedXRef {
                    from_id: "method:com.fe.demo.Api#fetch():void".into(),
                    to_id: "method:com.fe.demo.Crypto#sign():void".into(),
                    kind: "call".into(),
                    dex: "classes2.dex".into(),
                    pc: 12,
                },
            ],
            fts_docs: vec![FtsDocument {
                scope: "strings".into(),
                canonical_id: "method:com.fe.demo.Api#fetch():void".into(),
                title: "https://api.fe.local/v2/token".into(),
                body: "https://api.fe.local/v2/token".into(),
            }],
            ..Default::default()
        })
        .expect("write batch");

        assert!(db.is_indexed("deadbeef01234567").unwrap());

        let xrefs = db
            .query_xrefs(Some("com.fe.demo.Api#fetch"), None, Some("call"), 10)
            .expect("query xrefs");
        assert_eq!(xrefs.len(), 1);
        assert_eq!(xrefs[0].from_id, "method:com.fe.demo.Main#onCreate():void");

        let cg = db
            .query_callgraph("method:com.fe.demo.Main#onCreate():void", 3, "callees", 50)
            .expect("callgraph");
        assert_eq!(cg.nodes.len(), 3);
        assert_eq!(cg.edges.len(), 2);

        let hits = db
            .search_fts("api.fe.local", &["strings".into()], 10)
            .expect("fts search");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].canonical_id, "method:com.fe.demo.Api#fetch():void");

        let ann = db
            .upsert_annotation(
                "method:com.fe.demo.Crypto#sign():void",
                "rename",
                "alias",
                "signPayload",
                "ai",
            )
            .expect("upsert");
        assert_eq!(ann.value, "signPayload");
        assert_eq!(
            db.rename_map()
                .unwrap()
                .get("method:com.fe.demo.Crypto#sign():void")
                .map(String::as_str),
            Some("signPayload")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cache_listing_14day_auto_prune_and_selective_clear_preserve_annotations() {
        let dir = std::env::temp_dir().join(format!("fe-wsdb-cache-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // 0. `open_existing` on missing workspace must NOT create ghost directory!
        let missing = WorkspaceDb::open_existing(&dir, "0000000000000000").expect("probe");
        assert!(missing.is_none());
        assert!(!dir.join("0000000000000000").exists());

        // 1. Fresh workspace with index + user annotation
        let fresh_sha = "aaaa111122223333";
        let mut fresh_db = WorkspaceDb::open(&dir, fresh_sha).expect("open fresh");
        fresh_db
            .write_index_batch(&IndexBatch {
                apk_sha256: fresh_sha.into(),
                apk_size: 8192,
                apk_package: Some("com.demo.fresh".into()),
                apk_app_name: Some("FreshApp".into()),
                index_mode: "lean".into(),
                ..Default::default()
            })
            .expect("write fresh");
        fresh_db
            .upsert_annotation("class:com.demo.fresh.A", "comment", "note", "keep me", "u")
            .expect("note fresh");
        drop(fresh_db);

        // 2. Expired workspace (last_accessed_at 20 days ago) with index + user annotation
        let old_sha = "bbbb444455556666";
        let mut old_db = WorkspaceDb::open(&dir, old_sha).expect("open old");
        old_db
            .write_index_batch(&IndexBatch {
                apk_sha256: old_sha.into(),
                apk_size: 4096,
                apk_package: Some("com.demo.old".into()),
                apk_app_name: Some("OldApp".into()),
                index_mode: "lean".into(),
                ..Default::default()
            })
            .expect("write old");
        old_db
            .upsert_annotation("class:com.demo.old.B", "rename", "alias", "OldRenamed", "u")
            .expect("note old");
        // Backdate `last_accessed_at` & `indexed_at` meta AND index.db mtime by 20 days
        let twenty_days_ago = now_unix_secs() - 20 * 86400;
        old_db
            .index
            .execute(
                "INSERT OR REPLACE INTO meta(key, value) VALUES ('last_accessed_at', ?1), ('indexed_at', ?1)",
                [twenty_days_ago.to_string()],
            )
            .expect("backdate meta");
        drop(old_db);
        // Set mtime on old index.db to 20 days ago using File::set_modified
        let old_idx_path = dir.join(old_sha).join("index.db");
        let old_time = SystemTime::now() - std::time::Duration::from_secs(20 * 86400);
        fs::OpenOptions::new()
            .write(true)
            .open(&old_idx_path)
            .unwrap()
            .set_modified(old_time)
            .unwrap();

        // 3. Empty ghost dir (no index, 0 annotations)
        let ghost_sha = "cccc777788889999";
        let ghost_db = WorkspaceDb::open(&dir, ghost_sha).expect("open ghost");
        drop(ghost_db);

        // Verify list_cached_workspaces reports metadata, exact sizes, and 14-day expiry accurately
        let summary = list_cached_workspaces(&dir, 14, 2048);
        assert_eq!(summary.workspace_count, 3);
        let old_entry = summary
            .entries
            .iter()
            .find(|e| e.apk_sha256 == old_sha)
            .expect("old entry");
        assert!(old_entry.expired, "20-day-old workspace must be marked expired");
        assert!(old_entry.age_days >= 19);
        assert_eq!(old_entry.package.as_deref(), Some("com.demo.old"));
        assert_eq!(old_entry.annotation_count, 1);
        assert!(old_entry.index_bytes > 0);

        // 4. Auto-prune (14d TTL) removes ONLY old index.db + ghost dir, keeping fresh index + BOTH annotations.db!
        let prune = prune_cached_workspaces(&dir, 14, 2048, None);
        assert!(
            prune.removed_indexes.contains(&old_sha.to_string()),
            "expected old_sha pruned: {prune:?}"
        );
        assert!(prune.removed_empty_dirs >= 1, "expected ghost dir cleaned");
        assert!(!dir.join(ghost_sha).exists());
        assert!(!old_idx_path.exists());
        assert!(dir.join(old_sha).join("annotations.db").exists());
        assert!(dir.join(fresh_sha).join("index.db").exists());

        // Verify preserved annotation on old_sha is still readable!
        let reopen_old = WorkspaceDb::open_existing(&dir, old_sha)
            .expect("reopen")
            .expect("annotations dir still exists");
        assert_eq!(
            reopen_old
                .rename_map()
                .unwrap()
                .get("class:com.demo.old.B")
                .map(String::as_str),
            Some("OldRenamed")
        );
        drop(reopen_old);

        // 5. Selective per-APK clear by package name removes fresh_sha index.db while keeping its note
        let cleared = clear_cached_workspaces(&dir, &["com.demo.fresh".into()], false, false);
        assert!(cleared.removed_indexes.contains(&fresh_sha.to_string()));
        assert!(!dir.join(fresh_sha).join("index.db").exists());
        assert!(dir.join(fresh_sha).join("annotations.db").exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn callgraph_r8_shorthand_short_params_and_short_method_suggestions() {
        let dir = std::env::temp_dir().join(format!("fe-wsdb-r8cg-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut db = WorkspaceDb::open(&dir, "r8cg001122334455").expect("open db");
        db.write_index_batch(&IndexBatch {
            apk_sha256: "r8cg001122334455".into(),
            apk_size: 4096,
            xrefs: vec![
                IndexedXRef {
                    from_id: "method:com.demo.Main#run():void".into(),
                    to_id: "method:u91.e#f(java.lang.String,int):void".into(),
                    kind: "call".into(),
                    dex: "classes8.dex".into(),
                    pc: 10,
                },
                IndexedXRef {
                    from_id: "method:u91.e#f(java.lang.String,int):void".into(),
                    to_id: "method:u91.e#g():void".into(),
                    kind: "call".into(),
                    dex: "classes8.dex".into(),
                    pc: 22,
                },
            ],
            ..Default::default()
        })
        .expect("write batch");

        // 1. Short Java parameter types (`String` instead of `java.lang.String`)
        let cg1 = db
            .query_callgraph("u91.e#f(String,int)", 2, "callers", 50)
            .expect("cg short params");
        assert_eq!(cg1.edges.len(), 1, "expected caller edge via short params: {cg1:?}");
        assert_eq!(cg1.edges[0].from_id, "method:com.demo.Main#run():void");

        // 2. Dot syntax with short parameter types (`u91.e.f(String,int)`)
        let cg2 = db
            .query_callgraph("u91.e.f(String,int)", 2, "both", 50)
            .expect("cg dot + short params");
        assert_eq!(cg2.edges.len(), 2, "expected caller+callee edges: {cg2:?}");

        // 3. Class-only query (`u91.e`) expands methods of `u91.e` automatically
        let cg3 = db
            .query_callgraph("u91.e", 1, "callers", 50)
            .expect("cg class expansion");
        assert!(
            !cg3.edges.is_empty(),
            "expected class-level callgraph expansion for u91.e: {cg3:?}"
        );

        // 4. Missing 1-char R8 method (`u91.e#z`) returns methods of `u91.e` as suggestions
        let cg4 = db
            .query_callgraph("u91.e#z", 1, "callers", 50)
            .expect("cg missing 1-char method");
        assert!(cg4.edges.is_empty());
        assert!(
            cg4.suggestions
                .iter()
                .any(|s| s == "method:u91.e#f(java.lang.String,int):void"),
            "expected suggestions for R8 class u91.e methods, got: {:?}",
            cg4.suggestions
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
