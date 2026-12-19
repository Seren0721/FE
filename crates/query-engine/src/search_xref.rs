//! Indexed XRefs, bounded BFS call graphs, global FTS5 + parallel Java code search,
//! and collaborative annotations storage.

use crate::types::*;
use crate::{ApkSession, matches_package_prefix};
use decompiler::{DecompileBudget, decompile_class};
use dex_core::DexFile;
use elf_meta::parse_elf;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::time::Instant;
use workspace_db::{CallGraphEdge, CallGraphNode, CallGraphResult, IndexedXRef, SearchHit};

impl ApkSession {
    /// Queries cached XRefs ONLY if the SQLite index is already ready (returns empty + `cache_hit: false`
    /// instantly instead of blocking interactive UI clicks on a multi-second full-APK scan).
    pub fn xrefs_if_indexed(
        &self,
        query: XRefQuery,
    ) -> Result<ResponseEnvelope<XRefResponse>, QueryError> {
        let started = Instant::now();
        if !self.is_persistent_index_ready() {
            return Ok(ResponseEnvelope {
                schema_version: SCHEMA_VERSION,
                command: "xref".into(),
                apk_sha256: self.archive.sha256().to_string(),
                partial: true,
                next_cursor: None,
                full_result_path: None,
                data: XRefResponse {
                    total: 0,
                    resolved_targets: Vec::new(),
                    suggestions: Vec::new(),
                    items: Vec::new(),
                },
                anomalies: Vec::new(),
                coverage_gaps: Vec::new(),
                stats: QueryStats {
                    elapsed_ms: started.elapsed().as_millis() as u64,
                    cache_hit: false,
                },
            });
        }
        self.xrefs(query)
    }

    pub fn callgraph_if_indexed(
        &self,
        root_method_id: &str,
        max_depth: usize,
        direction: &str,
    ) -> Result<ResponseEnvelope<CallGraphResult>, QueryError> {
        let started = Instant::now();
        if !self.is_persistent_index_ready() {
            return Ok(ResponseEnvelope {
                schema_version: SCHEMA_VERSION,
                command: "callgraph".into(),
                apk_sha256: self.archive.sha256().to_string(),
                partial: true,
                next_cursor: None,
                full_result_path: None,
                data: CallGraphResult {
                    root: root_method_id.to_string(),
                    direction: direction.to_string(),
                    max_depth,
                    resolved_roots: Vec::new(),
                    suggestions: Vec::new(),
                    nodes: Vec::new(),
                    edges: Vec::new(),
                },
                anomalies: Vec::new(),
                coverage_gaps: Vec::new(),
                stats: QueryStats {
                    elapsed_ms: started.elapsed().as_millis() as u64,
                    cache_hit: false,
                },
            });
        }
        self.callgraph(root_method_id, max_depth, direction)
    }


    /// Returns true if an existing persistent SQLite index is in `lean` mode (i.e. missing
    /// `field_read`/`field_write`/`string_ref`/`resource_ref` body xrefs).
    fn is_persistent_index_lean(&self) -> bool {
        workspace_db::WorkspaceDb::open_existing(&self.cache_dir, self.archive.sha256())
            .ok()
            .flatten()
            .and_then(|db| db.index_mode())
            .is_some_and(|m| m == "lean")
    }

    /// Decides whether `xrefs` / `callgraph` should use the zero-index parallel direct-DEX scan
    /// instead of triggering a multi-minute SQLite full-APK index build:
    /// - Always in `--no-cache` / ephemeral sessions (never build a 1 GB temp DB just to delete it).
    /// - Automatically on large APKs (>15,000 classes) when persistent SQLite index is not built yet.
    /// - Automatically when querying body-level xref kinds (`field_read`/`field_write`/`string_ref`/`resource_ref`)
    ///   OR targeting a resource ID/name (`res:0x...`, `@xml/...`, `0x7f...`) against a `lean` SQLite index
    ///   (so resource XRefs always resolve across DEX bytecode, `AndroidManifest.xml`, and `res/**/*.xml`).
    fn should_use_direct_dex_fast_path(
        &self,
        kind_filter: Option<&str>,
        to_id: Option<&str>,
    ) -> bool {
        if let Some(to) = to_id
            && self.is_resource_selector(to)
        {
            return true;
        }
        if self.ephemeral_cache_dir.is_some() {
            return true;
        }
        let indexed = self.is_persistent_index_ready();
        if !indexed {
            return self.ensure_fast_dex_index().classes.len() > 15_000;
        }
        matches!(
            kind_filter,
            Some("field_read" | "field_write" | "string_ref" | "resource_ref")
        ) && self.is_persistent_index_lean()
    }

    fn is_resource_selector(&self, raw: &str) -> bool {
        let q = raw.trim();
        if q.starts_with("res:") || q.starts_with('@') {
            return true;
        }
        if let Some(hex) = q.strip_prefix("0x").or_else(|| q.strip_prefix("0X")) {
            return hex.len() == 8
                && u32::from_str_radix(hex, 16).is_ok_and(|v| v >= 0x7f00_0000);
        }
        false
    }

    fn resolve_resource_target(&self, raw: &str) -> Option<(u32, String)> {
        let q = raw.trim();
        let body = q
            .strip_prefix("res:")
            .or_else(|| q.strip_prefix('@'))
            .unwrap_or(q);
        if let Some(hex) = body.strip_prefix("0x").or_else(|| body.strip_prefix("0X"))
            && (q.starts_with("res:") || hex.len() == 8)
            && let Ok(rid) = u32::from_str_radix(hex, 16)
            && rid >= 0x7f00_0000
        {
            return Some((rid, format!("res:0x{rid:08x}")));
        }
        if q.starts_with("res:") || q.starts_with('@') {
            let arsc = self.get_cached_arsc();
            if let Some(table) = arsc.table.as_deref() {
                for entry in table.entries.values() {
                    if entry.full_name.eq_ignore_ascii_case(body)
                        || entry.entry_name.eq_ignore_ascii_case(body)
                    {
                        return Some((entry.id, entry.canonical_id.clone()));
                    }
                }
            }
        }
        None
    }

    fn scan_xml_resource_refs(&self, target_rid: u32, target_cid: &str, limit: usize) -> Vec<IndexedXRef> {
        let mut out = Vec::new();
        // 1. AndroidManifest.xml (e.g. FileProvider `android:resource="@xml/provider_paths"`, icons, labels)
        if let Ok((raw, _)) = self
            .archive
            .read_entry_by_name("AndroidManifest.xml", self.read_limits)
        {
            for r in axml_arsc::find_axml_resource_refs(&raw, target_rid) {
                let from_id = match (r.owner_tag.as_deref(), r.owner_name.as_deref()) {
                    (Some(otag), Some(oname)) => {
                        format!("manifest:{otag}:{oname}#{}:android:{}", r.element, r.attr_name)
                    }
                    _ => format!("manifest:{}#android:{}", r.element, r.attr_name),
                };
                out.push(IndexedXRef {
                    from_id,
                    to_id: target_cid.to_string(),
                    kind: "resource_ref".into(),
                    dex: "AndroidManifest.xml".into(),
                    pc: r.event_index,
                });
                if out.len() >= limit {
                    return out;
                }
            }
        }
        // 2. Binary XML files under `res/` (fast 4-byte pre-check skips non-matching XMLs immediately)
        for entry in self.archive.entries() {
            if out.len() >= limit {
                break;
            }
            if entry.is_dir()
                || !entry.name.starts_with("res/")
                || !entry.name.ends_with(".xml")
                || entry.uncompressed_size > 2 * 1024 * 1024
            {
                continue;
            }
            if let Ok((raw, _)) = self.archive.read_entry(entry, self.read_limits) {
                for r in axml_arsc::find_axml_resource_refs(&raw, target_rid) {
                    out.push(IndexedXRef {
                        from_id: format!("xml:{}#{}@{}", entry.name, r.element, r.attr_name),
                        to_id: target_cid.to_string(),
                        kind: "resource_ref".into(),
                        dex: entry.name.clone(),
                        pc: r.event_index,
                    });
                    if out.len() >= limit {
                        break;
                    }
                }
            }
        }
        out
    }

    /// Queries cross-references: uses persistent SQLite cache in ~2ms when ready, OR automatically
    /// uses zero-index parallel direct-DEX scan (<1s, 0 disk) on large unindexed / `--no-cache` APKs.
    pub fn xrefs(&self, query: XRefQuery) -> Result<ResponseEnvelope<XRefResponse>, QueryError> {
        if self.should_use_direct_dex_fast_path(query.kind.as_deref(), query.to_id.as_deref()) {
            return self.xrefs_fast(query);
        }
        let started = Instant::now();
        let mut anomalies = self.base_anomalies();
        let (db, cache_hit, idx_anoms, coverage_gaps) = self.ensure_indexed()?;
        anomalies.extend(idx_anoms);

        let limit = if query.limit == 0 { 100 } else { query.limit };
        let outcome = db
            .query_xrefs_detailed(
                query.to_id.as_deref(),
                query.from_id.as_deref(),
                query.kind.as_deref(),
                limit,
            )
            .map_err(|e| QueryError::Internal(format!("xref query failed: {e}")))?;
        let total = outcome.items.len();

        Ok(ResponseEnvelope {
            schema_version: SCHEMA_VERSION,
            command: "xref".into(),
            apk_sha256: self.archive.sha256().to_string(),
            partial: false,
            next_cursor: None,
            full_result_path: None,
            data: XRefResponse {
                total,
                resolved_targets: outcome.resolved_targets,
                suggestions: outcome.suggestions,
                items: outcome.items,
            },
            anomalies,
            coverage_gaps,
            stats: QueryStats {
                elapsed_ms: started.elapsed().as_millis() as u64,
                cache_hit,
            },
        })
    }

    /// Zero-index parallel direct-DEX XRef query (`--fast` / `--direct`).
    /// Never builds or writes `index.db`; pre-filters via each DEX's ID tables (~2ms per unrelated
    /// DEX) and scans only matching DEX shards inside a bounded Rayon pool.
    pub fn xrefs_fast(
        &self,
        query: XRefQuery,
    ) -> Result<ResponseEnvelope<XRefResponse>, QueryError> {
        use rayon::prelude::*;

        let started = Instant::now();
        let anomalies = self.base_anomalies();
        let limit = if query.limit == 0 { 100 } else { query.limit };
        let kind_filter = query.kind.as_deref();

        let mut items: Vec<IndexedXRef> = Vec::new();
        let mut resolved_targets: Vec<String> = Vec::new();
        let mut suggestions: Vec<String> = Vec::new();

        // Case 1: Native JNI xrefs (`--kind jni`)
        if kind_filter.is_some_and(|k| k.eq_ignore_ascii_case("jni")) {
            let needle = query
                .to_id
                .as_deref()
                .or(query.from_id.as_deref())
                .unwrap_or("")
                .trim()
                .strip_prefix("class:")
                .unwrap_or(
                    query
                        .to_id
                        .as_deref()
                        .or(query.from_id.as_deref())
                        .unwrap_or("")
                        .trim(),
                );
            for lib in self.archive.native_lib_entries() {
                if items.len() >= limit {
                    break;
                }
                if let Ok((raw, _)) = self.archive.read_entry(lib, self.read_limits)
                    && let Ok(meta) = parse_elf(&raw)
                {
                    for jni in meta.jni_bindings {
                        if needle.is_empty()
                            || jni.class_name == needle
                            || jni.class_name.ends_with(&format!(".{needle}"))
                            || jni.symbol.contains(needle)
                        {
                            items.push(IndexedXRef {
                                from_id: format!("so:{}!{}", lib.name, jni.symbol),
                                to_id: jni.canonical_class_id.clone(),
                                kind: "jni".into(),
                                dex: lib.name.clone(),
                                pc: 0,
                            });
                            if items.len() >= limit {
                                break;
                            }
                        }
                    }
                }
            }
            let total = items.len();
            return Ok(ResponseEnvelope {
                schema_version: SCHEMA_VERSION,
                command: "xref".into(),
                apk_sha256: self.archive.sha256().to_string(),
                partial: false,
                next_cursor: None,
                full_result_path: None,
                data: XRefResponse {
                    total,
                    resolved_targets,
                    suggestions,
                    items,
                },
                anomalies,
                coverage_gaps: Vec::new(),
                stats: QueryStats {
                    elapsed_ms: started.elapsed().as_millis() as u64,
                    cache_hit: false,
                },
            });
        }

        // Case 2: Outgoing XRefs (`--from <cls#m>`) -> O(1) class lookup, single-class decode!
        if let Some(ref from_sel) = query.from_id
            && query.to_id.is_none()
        {
            let clean = from_sel.trim().strip_prefix("method:").unwrap_or(from_sel.trim());
            let clean = clean.strip_prefix("class:").unwrap_or(clean);
            let cls_part = clean.split('#').next().unwrap_or(clean);
            let candidates = self.locate_classes_by_selector(cls_part);
            for (dex_member, class_def_idx) in candidates {
                if let Ok((bytes, _)) = self.get_dex_bytes(&dex_member)
                    && let Ok(dex) = DexFile::parse(&bytes)
                {
                    let (res, hits) = dex.scan_direct_xrefs_from(
                        class_def_idx,
                        Some(from_sel.as_str()),
                        kind_filter,
                        limit.saturating_sub(items.len()),
                    );
                    for r in res {
                        if resolved_targets.len() < 16 && !resolved_targets.contains(&r) {
                            resolved_targets.push(r);
                        }
                    }
                    for h in hits {
                        items.push(IndexedXRef {
                            from_id: h.from_method_id,
                            to_id: h.to_id,
                            kind: h.kind.as_str().to_string(),
                            dex: dex_member.clone(),
                            pc: h.pc,
                        });
                    }
                }
                if items.len() >= limit {
                    break;
                }
            }
        } else if let Some(ref to_sel) = query.to_id {
            // Case 3: Incoming XRefs (`--to <target>`) -> parallel per-DEX ID-table pre-filter + scan
            // For resource references (`res:0x7f...`, `@xml/provider_paths`, `0x7f...`), also scan
            // `AndroidManifest.xml` and `res/**/*.xml` binary AXML documents!
            let res_resolved = self.resolve_resource_target(to_sel);
            let dex_target = res_resolved
                .as_ref()
                .map(|(_, cid)| cid.as_str())
                .unwrap_or(to_sel.as_str());
            let from_filter = query.from_id.as_deref();

            if let Some((rid, ref cid)) = res_resolved
                && kind_filter.is_none_or(|k| k.eq_ignore_ascii_case("resource_ref"))
            {
                if !resolved_targets.contains(cid) {
                    resolved_targets.push(cid.clone());
                }
                for xr in self.scan_xml_resource_refs(rid, cid, limit) {
                    if let Some(ff) = from_filter
                        && !xr.from_id.contains(ff)
                    {
                        continue;
                    }
                    items.push(xr);
                    if items.len() >= limit {
                        break;
                    }
                }
            }

            let fast = self.ensure_fast_dex_index();
            let dex_members: Vec<&str> = fast.dex_files.iter().map(|d| d.member.as_str()).collect();
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(crate::effective_code_search_jobs())
                .build()
                .ok();
            let scan_all = || {
                dex_members
                    .par_iter()
                    .filter_map(|&member| {
                        let (bytes, _) = self.get_dex_bytes(member).ok()?;
                        let dex = DexFile::parse(&bytes).ok()?;
                        let hit = dex.scan_direct_xrefs_to(dex_target, kind_filter, limit);
                        Some((member, hit))
                    })
                    .collect::<Vec<_>>()
            };
            let per_dex = match &pool {
                Some(p) => p.install(scan_all),
                None => scan_all(),
            };
            for (member, hit) in per_dex {
                for rt in hit.resolved_targets {
                    if resolved_targets.len() < 16 && !resolved_targets.contains(&rt) {
                        resolved_targets.push(rt);
                    }
                }
                for sg in hit.suggestions {
                    if suggestions.len() < 16 && !suggestions.contains(&sg) {
                        suggestions.push(sg);
                    }
                }
                for xr in hit.items {
                    if items.len() >= limit {
                        break;
                    }
                    if let Some(ff) = from_filter
                        && !xr.from_method_id.contains(ff)
                    {
                        continue;
                    }
                    items.push(IndexedXRef {
                        from_id: xr.from_method_id,
                        to_id: xr.to_id,
                        kind: xr.kind.as_str().to_string(),
                        dex: member.to_string(),
                        pc: xr.pc,
                    });
                }
            }
            items.truncate(limit);
        }

        let total = items.len();
        Ok(ResponseEnvelope {
            schema_version: SCHEMA_VERSION,
            command: "xref".into(),
            apk_sha256: self.archive.sha256().to_string(),
            partial: false,
            next_cursor: None,
            full_result_path: None,
            data: XRefResponse {
                total,
                resolved_targets,
                suggestions,
                items,
            },
            anomalies,
            coverage_gaps: Vec::new(),
            stats: QueryStats {
                elapsed_ms: started.elapsed().as_millis() as u64,
                cache_hit: false,
            },
        })
    }

    /// Computes a bounded BFS call graph from `root_method_id`.
    /// Supports full canonical IDs and short forms (`Intent#parseUri`, `u91.e#f(String,int)`).
    /// Uses SQLite when already indexed; automatically switches to zero-index parallel DEX scan on
    /// large unindexed / `--no-cache` APKs.
    pub fn callgraph(
        &self,
        root_method_id: &str,
        max_depth: usize,
        direction: &str,
    ) -> Result<ResponseEnvelope<CallGraphResult>, QueryError> {
        if !matches!(direction, "callees" | "callers" | "both") {
            return Err(QueryError::InvalidArgument(format!(
                "invalid callgraph direction '{direction}' (expected callees|callers|both)"
            )));
        }
        if self.should_use_direct_dex_fast_path(Some("call"), None) {
            return self.callgraph_fast(root_method_id, max_depth, direction);
        }
        let started = Instant::now();
        let mut anomalies = self.base_anomalies();
        let (db, cache_hit, idx_anoms, coverage_gaps) = self.ensure_indexed()?;
        anomalies.extend(idx_anoms);

        let graph = db
            .query_callgraph(root_method_id, max_depth, direction, 300)
            .map_err(|e| QueryError::Internal(format!("callgraph query failed: {e}")))?;

        Ok(ResponseEnvelope {
            schema_version: SCHEMA_VERSION,
            command: "callgraph".into(),
            apk_sha256: self.archive.sha256().to_string(),
            partial: false,
            next_cursor: None,
            full_result_path: None,
            data: graph,
            anomalies,
            coverage_gaps,
            stats: QueryStats {
                elapsed_ms: started.elapsed().as_millis() as u64,
                cache_hit,
            },
        })
    }

    /// Zero-index parallel direct-DEX BFS call graph (`--fast` / `--direct`).
    /// Expands `callees` in milliseconds via O(1) class lookup and batches each `callers` hop into
    /// a single parallel sweep across DEX shards without building SQLite `index.db`.
    pub fn callgraph_fast(
        &self,
        root_method_id: &str,
        max_depth: usize,
        direction: &str,
    ) -> Result<ResponseEnvelope<CallGraphResult>, QueryError> {
        use rayon::prelude::*;

        let started = Instant::now();
        if !matches!(direction, "callees" | "callers" | "both") {
            return Err(QueryError::InvalidArgument(format!(
                "invalid callgraph direction '{direction}' (expected callees|callers|both)"
            )));
        }
        let max_depth = max_depth.min(6);
        let max_nodes = 200usize;
        let anomalies = self.base_anomalies();
        let fast = self.ensure_fast_dex_index();
        let dex_members: Vec<&str> = fast.dex_files.iter().map(|d| d.member.as_str()).collect();
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(crate::effective_code_search_jobs())
            .build()
            .ok();

        // Step 1: Resolve root canonical method IDs directly via fast class lookup OR parallel DEX method_ids scan
        let mut resolved_roots: Vec<String> = Vec::new();
        let mut suggestions: Vec<String> = Vec::new();
        let clean = root_method_id
            .trim()
            .replace("::", "#");
        let clean_body = clean
            .strip_prefix("method:")
            .or_else(|| clean.strip_prefix("class:"))
            .unwrap_or(clean.as_str());
        let cls_guess = if let Some((c, _)) = clean_body.split_once('#') {
            c
        } else {
            let head = clean_body.split('(').next().unwrap_or(clean_body);
            if let Some(idx) = head.rfind('.') {
                let tail = &head[idx + 1..];
                if !tail.is_empty()
                    && (tail.starts_with('<')
                        || tail.as_bytes()[0].is_ascii_lowercase()
                        || tail.chars().all(|c| c.is_ascii_uppercase() || c == '_'))
                {
                    &head[..idx]
                } else {
                    head
                }
            } else {
                head
            }
        };

        for (dex_member, class_def_idx) in self.locate_classes_by_selector(cls_guess) {
            if let Ok((bytes, _)) = self.get_dex_bytes(&dex_member)
                && let Ok(dex) = DexFile::parse(&bytes)
            {
                let (matched, _) =
                    dex.scan_direct_xrefs_from(class_def_idx, Some(root_method_id), Some("call"), 1);
                for m in matched {
                    if resolved_roots.len() < 16 && !resolved_roots.contains(&m) {
                        resolved_roots.push(m);
                    }
                }
                if resolved_roots.is_empty()
                    && let Ok(ol) = dex.class_outline(class_def_idx)
                {
                    for m in ol.methods.iter().take(16) {
                        if suggestions.len() < 16 && !suggestions.contains(&m.canonical_id) {
                            suggestions.push(m.canonical_id.clone());
                        }
                    }
                }
            }
        }

        // If root is a framework/external API (e.g. `Intent#parseUri`), resolve via parallel DEX method_ids!
        if resolved_roots.is_empty() {
            let probe = || {
                dex_members
                    .par_iter()
                    .filter_map(|&member| {
                        let (bytes, _) = self.get_dex_bytes(member).ok()?;
                        let dex = DexFile::parse(&bytes).ok()?;
                        let hit = dex.scan_direct_xrefs_to(root_method_id, Some("call"), 1);
                        Some(hit)
                    })
                    .collect::<Vec<_>>()
            };
            let hits = match &pool {
                Some(p) => p.install(probe),
                None => probe(),
            };
            for h in hits {
                for r in h.resolved_targets {
                    if resolved_roots.len() < 16 && !resolved_roots.contains(&r) {
                        resolved_roots.push(r);
                    }
                }
                for s in h.suggestions {
                    if suggestions.len() < 16 && !suggestions.contains(&s) {
                        suggestions.push(s);
                    }
                }
            }
        }

        if resolved_roots.is_empty() {
            return Ok(ResponseEnvelope {
                schema_version: SCHEMA_VERSION,
                command: "callgraph".into(),
                apk_sha256: self.archive.sha256().to_string(),
                partial: false,
                next_cursor: None,
                full_result_path: None,
                data: CallGraphResult {
                    root: root_method_id.to_string(),
                    direction: direction.to_string(),
                    max_depth,
                    resolved_roots: Vec::new(),
                    suggestions,
                    nodes: vec![CallGraphNode {
                        id: root_method_id.to_string(),
                        depth: 0,
                    }],
                    edges: Vec::new(),
                },
                anomalies,
                coverage_gaps: Vec::new(),
                stats: QueryStats {
                    elapsed_ms: started.elapsed().as_millis() as u64,
                    cache_hit: false,
                },
            });
        }

        let canonical_root = if resolved_roots.len() == 1 {
            resolved_roots[0].clone()
        } else {
            root_method_id.to_string()
        };

        let mut node_depth: HashMap<String, usize> = HashMap::new();
        let mut edges: Vec<CallGraphEdge> = Vec::new();
        let mut edge_seen: HashSet<(String, String, u32)> = HashSet::new();
        for r in &resolved_roots {
            node_depth.entry(r.clone()).or_insert(0);
        }

        // Step 2a: Expand callees via O(1) class lookup (milliseconds)
        if direction == "callees" || direction == "both" {
            let mut q: VecDeque<(String, usize)> =
                resolved_roots.iter().cloned().map(|r| (r, 0)).collect();
            while let Some((cur, d)) = q.pop_front() {
                if d >= max_depth || node_depth.len() >= max_nodes {
                    continue;
                }
                let Some(cls_name) = cur
                    .strip_prefix("method:")
                    .and_then(|s| s.split('#').next())
                else {
                    continue;
                };
                if let Some((dex_member, class_def_idx)) = self.locate_class(cls_name)
                    && let Ok((bytes, _)) = self.get_dex_bytes(&dex_member)
                    && let Ok(dex) = DexFile::parse(&bytes)
                {
                    let (_, out_calls) =
                        dex.scan_direct_xrefs_from(class_def_idx, Some(&cur), None, 80);
                    for c in out_calls {
                        if !matches!(c.kind, dex_core::XRefKind::Call | dex_core::XRefKind::Dispatch) {
                            continue;
                        }
                        if edge_seen.insert((c.from_method_id.clone(), c.to_id.clone(), c.pc)) {
                            if !node_depth.contains_key(&c.to_id) && node_depth.len() < max_nodes {
                                node_depth.insert(c.to_id.clone(), d + 1);
                                if c.to_id.starts_with("method:") {
                                    q.push_back((c.to_id.clone(), d + 1));
                                }
                            }
                            edges.push(CallGraphEdge {
                                from_id: c.from_method_id,
                                to_id: c.to_id,
                                dex: dex_member.clone(),
                                pc: c.pc,
                                kind: c.kind.as_str().to_string(),
                            });
                        }
                    }
                }
            }
        }

        // Step 2b: Expand callers level-by-level (1 batched parallel DEX sweep per depth hop!)
        if direction == "callers" || direction == "both" {
            let mut frontier: HashSet<String> = resolved_roots.iter().cloned().collect();
            for d in 0..max_depth {
                if frontier.is_empty() || node_depth.len() >= max_nodes {
                    break;
                }
                let sweep = || {
                    dex_members
                        .par_iter()
                        .filter_map(|&member| {
                            let (bytes, _) = self.get_dex_bytes(member).ok()?;
                            let dex = DexFile::parse(&bytes).ok()?;
                            let hits = dex.scan_direct_callers_batch(&frontier, 120);
                            (!hits.is_empty()).then_some((member, hits))
                        })
                        .collect::<Vec<_>>()
                };
                let per_dex = match &pool {
                    Some(p) => p.install(sweep),
                    None => sweep(),
                };
                let mut next_frontier: HashSet<String> = HashSet::new();
                for (member, hits) in per_dex {
                    for c in hits {
                        if edge_seen.insert((c.from_method_id.clone(), c.to_id.clone(), c.pc)) {
                            if !node_depth.contains_key(&c.from_method_id)
                                && node_depth.len() < max_nodes
                            {
                                node_depth.insert(c.from_method_id.clone(), d + 1);
                                next_frontier.insert(c.from_method_id.clone());
                            }
                            edges.push(CallGraphEdge {
                                from_id: c.from_method_id,
                                to_id: c.to_id,
                                dex: member.to_string(),
                                pc: c.pc,
                                kind: c.kind.as_str().to_string(),
                            });
                        }
                    }
                }
                frontier = next_frontier;
            }
        }

        let mut nodes: Vec<CallGraphNode> = node_depth
            .into_iter()
            .map(|(id, depth)| CallGraphNode { id, depth })
            .collect();
        nodes.sort_by(|a, b| a.depth.cmp(&b.depth).then_with(|| a.id.cmp(&b.id)));

        Ok(ResponseEnvelope {
            schema_version: SCHEMA_VERSION,
            command: "callgraph".into(),
            apk_sha256: self.archive.sha256().to_string(),
            partial: false,
            next_cursor: None,
            full_result_path: None,
            data: CallGraphResult {
                root: canonical_root,
                direction: direction.to_string(),
                max_depth,
                resolved_roots,
                suggestions: Vec::new(),
                nodes,
                edges,
            },
            anomalies,
            coverage_gaps: Vec::new(),
            stats: QueryStats {
                elapsed_ms: started.elapsed().as_millis() as u64,
                cache_hit: false,
            },
        })
    }

    /// Locates up to 16 `(dex_member, class_def_idx)` entries matching a dotted OR short simple class name.
    fn locate_classes_by_selector(&self, cls_selector: &str) -> Vec<(String, u32)> {
        let trimmed = cls_selector.trim();
        if trimmed.is_empty() {
            return Vec::new();
        }
        if let Some(exact) = self.locate_class(trimmed) {
            return vec![exact];
        }
        let fast = self.ensure_fast_dex_index();
        let dot_suffix = format!(".{trimmed}");
        let dollar_suffix = format!("${trimmed}");
        let mut out = Vec::new();
        for entry in &fast.classes {
            if entry.item.name == trimmed
                || entry.item.name.ends_with(&dot_suffix)
                || entry.item.name.ends_with(&dollar_suffix)
            {
                out.push((entry.dex.clone(), entry.class_def_idx));
                if out.len() >= 16 {
                    break;
                }
            }
        }
        out
    }

    /// Executes instant SQLite FTS5 search across classes, methods, fields, strings, manifest,
    /// resources, and native libs, OR zero-false-negative full-DEX parallel Java source search
    /// when `scopes` contains `"code"`. Supports `--case`, `--exact`, and `--regex`.
    pub fn search(
        &self,
        query: SearchQuery,
    ) -> Result<ResponseEnvelope<SearchResponse>, QueryError> {
        let started = Instant::now();
        let trimmed = query.query.trim();
        if trimmed.is_empty() {
            return Err(QueryError::InvalidArgument(
                "search query must not be empty".into(),
            ));
        }
        let matcher = CompiledMatcher::compile(
            trimmed,
            query.case_sensitive,
            query.exact,
            query.regex,
        )?;
        let limit = if query.limit == 0 { 50 } else { query.limit };
        let mut wants_code = false;
        let mut wants_files = false;
        let mut wants_content = false;
        let mut fts_scopes: Vec<String> = Vec::new();
        for s in &query.scopes {
            if s.eq_ignore_ascii_case("code") {
                wants_code = true;
            } else if matches!(
                s.to_ascii_lowercase().as_str(),
                "files" | "file" | "filename" | "filenames"
            ) {
                wants_files = true;
            } else if matches!(
                s.to_ascii_lowercase().as_str(),
                "content" | "contents" | "all-files" | "all_files" | "grep"
            ) {
                wants_content = true;
            } else {
                fts_scopes.push(s.clone());
            }
        }

        // Fast zero-index path: when the caller only requests `files`, `content`, and/or `code`
        // (no FTS5 scopes), execute directly against the APK without triggering `build-index`.
        if fts_scopes.is_empty() && (wants_files || wants_content || wants_code) {
            let mut hits: Vec<SearchHit> = Vec::new();
            let mut partial = false;
            let mut gaps: Vec<CoverageGap> = Vec::new();

            if wants_files && hits.len() < limit {
                let remaining = limit - hits.len();
                let (fhits, fpartial) = self.search_filenames(&matcher, remaining);
                hits.extend(fhits);
                partial = partial || fpartial;
            }
            if wants_content && hits.len() < limit {
                let remaining = limit - hits.len();
                let (chits, cpartial, cgaps) = self.search_all_file_contents(&matcher, remaining)?;
                hits.extend(chits);
                partial = partial || cpartial;
                gaps.extend(cgaps);
            }
            if wants_code && hits.len() < limit {
                let remaining = limit - hits.len();
                let (khits, kpartial, kgaps) =
                    self.search_decompiled_code(trimmed, &matcher, remaining)?;
                hits.extend(khits);
                partial = partial || kpartial;
                gaps.extend(kgaps);
            }
            let total = hits.len();
            return Ok(ResponseEnvelope {
                schema_version: SCHEMA_VERSION,
                command: "search".into(),
                apk_sha256: self.archive.sha256().to_string(),
                partial,
                next_cursor: None,
                full_result_path: None,
                data: SearchResponse {
                    query: query.query,
                    total,
                    hits,
                },
                anomalies: self.base_anomalies(),
                coverage_gaps: gaps,
                stats: QueryStats {
                    elapsed_ms: started.elapsed().as_millis() as u64,
                    cache_hit: false,
                },
            });
        }

        let mut anomalies = self.base_anomalies();
        let (db, cache_hit, idx_anoms, mut coverage_gaps) = self.ensure_indexed()?;
        anomalies.extend(idx_anoms);

        let needs_post_filter = query.case_sensitive || query.exact || query.regex;
        let fetch_limit = if needs_post_filter {
            (limit.saturating_mul(20)).clamp(300, 4000)
        } else {
            limit
        };

        let mut hits = if query.regex {
            self.search_indexed_with_regex(&db, &matcher, &fts_scopes, fetch_limit, limit)?
        } else {
            let raw = db
                .search_fts(trimmed, &fts_scopes, fetch_limit)
                .map_err(|e| QueryError::Internal(format!("search query failed: {e}")))?;
            if needs_post_filter {
                raw.into_iter()
                    .filter(|h| {
                        matcher.is_match(&h.title)
                            || matcher.is_match(&h.snippet)
                            || matcher.is_match(&h.canonical_id)
                    })
                    .take(limit)
                    .collect()
            } else {
                raw
            }
        };

        let mut partial = false;
        // Include lightweight filename matches in default "all scopes" search (or when `files` was combined)
        if (wants_files || query.scopes.is_empty()) && hits.len() < limit {
            let file_budget = if wants_files {
                limit - hits.len()
            } else {
                (limit - hits.len()).min(8)
            };
            let (fhits, fpartial) = self.search_filenames(&matcher, file_budget);
            hits.extend(fhits);
            if wants_files {
                partial = partial || fpartial;
            }
        }
        if wants_content && hits.len() < limit {
            let remaining = limit - hits.len();
            let (chits, cpartial, cgaps) = self.search_all_file_contents(&matcher, remaining)?;
            hits.extend(chits);
            partial = partial || cpartial;
            coverage_gaps.extend(cgaps);
        }
        if wants_code && hits.len() < limit {
            let remaining = limit - hits.len();
            let (code_hits, code_partial, code_gaps) =
                self.search_decompiled_code(trimmed, &matcher, remaining)?;
            hits.extend(code_hits);
            partial = partial || code_partial;
            coverage_gaps.extend(code_gaps);
        }
        let total = hits.len();

        Ok(ResponseEnvelope {
            schema_version: SCHEMA_VERSION,
            command: "search".into(),
            apk_sha256: self.archive.sha256().to_string(),
            partial,
            next_cursor: None,
            full_result_path: None,
            data: SearchResponse {
                query: query.query,
                total,
                hits,
            },
            anomalies,
            coverage_gaps,
            stats: QueryStats {
                elapsed_ms: started.elapsed().as_millis() as u64,
                cache_hit,
            },
        })
    }

    /// Instant zero-index filename & path search across every ZIP entry in the APK
    /// (plus virtual `.java`/`.smali` class source paths when relevant).
    fn search_filenames(&self, matcher: &CompiledMatcher, limit: usize) -> (Vec<SearchHit>, bool) {
        if limit == 0 {
            return (Vec::new(), false);
        }
        let mut ranked: Vec<(u8, String, SearchHit)> = Vec::new();
        for entry in self.archive.entries() {
            if entry.name.ends_with('/') {
                continue;
            }
            let basename = entry.name.rsplit('/').next().unwrap_or(&entry.name);
            let rank = if basename.eq_ignore_ascii_case(&matcher.raw)
                || entry.name.eq_ignore_ascii_case(&matcher.raw)
            {
                0u8
            } else if matcher.is_match(basename) {
                1u8
            } else if matcher.is_match(&entry.name) {
                2u8
            } else {
                continue;
            };
            ranked.push((
                rank,
                entry.name.clone(),
                SearchHit {
                    scope: "files".into(),
                    canonical_id: format!("file:{}", entry.name),
                    title: entry.name.clone(),
                    snippet: format!(
                        "{} · {} ({})",
                        basename,
                        format_byte_size_short(entry.uncompressed_size),
                        classify_apk_file_kind(&entry.name)
                    ),
                },
            ));
        }

        // Also match virtual DEX `.java` source filenames when the query explicitly targets
        // `.java`/`.smali` OR when ZIP entry matches didn't already fill the limit (and the
        // query doesn't specifically ask for a non-Java file extension like `.xml`/`.so`/`.json`).
        let q_lower = matcher.raw.to_ascii_lowercase();
        let explicit_java_ext = q_lower.ends_with(".java") || q_lower.ends_with(".smali");
        let non_java_ext = [
            ".xml", ".json", ".so", ".png", ".webp", ".jpg", ".jpeg", ".gif", ".js", ".html",
            ".css", ".dex", ".arsc", ".txt", ".properties", ".pem", ".cer", ".crt", ".p12",
            ".bks", ".ttf", ".otf", ".mp3", ".mp4", ".lua", ".db", ".sqlite", ".proto", ".bin",
            ".dat", ".cfg", ".ini", ".yml", ".yaml", ".mf", ".sf", ".rsa", ".dsa", ".ec",
        ]
        .iter()
        .any(|ext| q_lower.contains(ext));

        if (explicit_java_ext || (ranked.len() < limit && !non_java_ext))
            && !self.archive.all_dex_entries().is_empty()
        {
            let fast = self.ensure_fast_dex_index();
            let mut java_added = 0usize;
            let java_cap = limit.saturating_mul(2).max(64);
            for entry in &fast.classes {
                let c = &entry.item;
                let simple = c.name.rsplit('.').next().unwrap_or(&c.name);
                let simple_java = format!("{simple}.java");
                let rel_path = format!("{}.java", c.name.replace('.', "/"));
                let matched = matcher.is_match(&simple_java) || matcher.is_match(&rel_path);
                if !matched {
                    continue;
                }
                let rank = if simple_java.eq_ignore_ascii_case(&matcher.raw)
                    || simple.eq_ignore_ascii_case(&matcher.raw)
                {
                    1u8
                } else {
                    3u8
                };
                ranked.push((
                    rank,
                    rel_path.clone(),
                    SearchHit {
                        scope: "files".into(),
                        canonical_id: c.canonical_id.clone(),
                        title: rel_path,
                        snippet: format!("{} · {} (DEX 类源码)", c.name, entry.dex),
                    },
                ));
                java_added += 1;
                if java_added >= java_cap {
                    break;
                }
            }
        }

        ranked.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let partial = ranked.len() > limit;
        let hits = ranked.into_iter().take(limit).map(|(_, _, h)| h).collect();
        (hits, partial)
    }

    /// Parallel zero-index string/regex search across the contents of ALL files inside the APK:
    /// - Decoded binary `AndroidManifest.xml` & `res/**/*.xml` (including R8-obfuscated `res/*.xml`)
    /// - Plain-text / JSON / JS / HTML / config / properties / cert / RN bundle files (`assets/**`, `res/raw/**`, `META-INF/**`, etc.)
    /// - Binary data files (printable ASCII/UTF-8 runs with exact hex offsets)
    /// - Decoded `resources.arsc` string & resource table entries
    /// - Native `.so` libraries (`lib/**/*.so`, primary ABI prioritized & deduplicated across ABIs)
    /// - DEX string literals across all `classes*.dex`
    fn search_all_file_contents(
        &self,
        matcher: &CompiledMatcher,
        limit: usize,
    ) -> Result<(Vec<SearchHit>, bool, Vec<CoverageGap>), QueryError> {
        use axml_arsc::{decode_any_android_xml, render_xml_with_resolver};
        use rayon::prelude::*;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        if limit == 0 {
            return Ok((Vec::new(), false, Vec::new()));
        }

        const MAX_WALL_MS: u64 = 20_000;
        let started = Instant::now();
        let max_per_file = if limit >= 12 { 3usize } else { 1usize };
        let hit_budget_cap = limit.saturating_mul(4).clamp(64, 1000);
        let found_total = AtomicUsize::new(0);
        let timed_out = AtomicBool::new(false);

        let arsc_cached = self.get_cached_arsc();
        let res_table = arsc_cached.table.as_deref();

        // Priority buckets: 0=Manifest/XML, 1=Text/Assets/Raw/META-INF/BinData, 2=ARSC, 3=Native .so, 4=DEX strings
        let mut all_hits: Vec<(u8, String, SearchHit)> = Vec::new();
        let mut gaps: Vec<CoverageGap> = Vec::new();

        // 1. Decoded AndroidManifest.xml (Priority 0)
        let mut dummy_a = Vec::new();
        let mut dummy_g = Vec::new();
        if let Some((_, doc)) = self.load_manifest_internal(&mut dummy_a, &mut dummy_g) {
            let xml = render_xml_with_resolver(&doc, |id| {
                res_table.and_then(|t| t.resolve_xml_ref(id))
            });
            let (mhits, _) =
                scan_text_lines_for_hits("AndroidManifest.xml", &xml, matcher, max_per_file);
            for h in mhits {
                found_total.fetch_add(1, Ordering::Relaxed);
                all_hits.push((0, "AndroidManifest.xml".into(), h));
            }
        }

        // Partition remaining ZIP entries cleanly
        let mut xml_and_text_entries: Vec<&apk_container::ZipEntry> = Vec::new();
        let mut native_entries: Vec<&apk_container::ZipEntry> = Vec::new();
        let mut dex_entries: Vec<&apk_container::ZipEntry> = Vec::new();

        for entry in self.archive.entries() {
            let name = entry.name.as_str();
            if name.ends_with('/')
                || name == "AndroidManifest.xml"
                || name == "resources.arsc"
                || name == "resources.pb"
            {
                continue;
            }
            if name.starts_with("classes") && name.ends_with(".dex") && !name.contains('/') {
                dex_entries.push(entry);
            } else if name.starts_with("lib/") && name.ends_with(".so") {
                native_entries.push(entry);
            } else if !is_pure_media_or_archive_file(name) {
                xml_and_text_entries.push(entry);
            }
        }
        dex_entries.extend(self.archive.plugin_dex_entries());

        // Order `xml_and_text_entries` so assets/configs/res/xml scan BEFORE huge drawable XMLs
        xml_and_text_entries.sort_by_key(|e| {
            let n = e.name.as_str();
            if n.starts_with("assets/") || n.starts_with("res/raw/") {
                0u8
            } else if n.starts_with("res/xml/") || n.starts_with("res/values") || n.starts_with("META-INF/") {
                1u8
            } else if n.starts_with("res/drawable") || n.starts_with("res/anim") || n.starts_with("res/color") {
                3u8
            } else {
                2u8
            }
        });

        let entry_limits = apk_container::ReadLimits {
            max_uncompressed_bytes: 32 * 1024 * 1024,
            max_compression_ratio: 1000,
        };

        let jobs = crate::effective_code_search_jobs();
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(jobs)
            .build()
            .ok();

        // 2. Parallel scan of XMLs (binary AXML auto-decoded!) + assets/res/META-INF/text/binary-data files
        let scan_zip_files = || {
            xml_and_text_entries
                .par_iter()
                .filter_map(|entry| {
                    if timed_out.load(Ordering::Relaxed)
                        || found_total.load(Ordering::Relaxed) >= hit_budget_cap
                    {
                        return None;
                    }
                    if started.elapsed().as_millis() as u64 >= MAX_WALL_MS {
                        timed_out.store(true, Ordering::Relaxed);
                        return None;
                    }
                    let (raw, _) = self.archive.read_entry(entry, entry_limits).ok()?;
                    if raw.is_empty() {
                        return None;
                    }
                    let name = entry.name.as_str();
                    let is_xml_ext = name.to_ascii_lowercase().ends_with(".xml");
                    let is_binary_axml = (raw.len() >= 8
                        && u16::from_le_bytes([raw[0], raw[1]]) == 0x0003)
                        || (is_xml_ext && !raw.starts_with(b"<") && !raw.starts_with(b"\xef\xbb\xbf<"));

                    if is_binary_axml {
                        let doc = decode_any_android_xml(&raw).ok()?;
                        let xml = render_xml_with_resolver(&doc, |id| {
                            res_table.and_then(|t| t.resolve_xml_ref(id))
                        });
                        if !matcher.fast_slice_may_match(xml.as_bytes()) {
                            return None;
                        }
                        let (hits, _) = scan_text_lines_for_hits(name, &xml, matcher, max_per_file);
                        if hits.is_empty() {
                            return None;
                        }
                        found_total.fetch_add(hits.len(), Ordering::Relaxed);
                        let prio = if name.starts_with("res/xml/") || name.starts_with("res/layout") {
                            0u8
                        } else {
                            1u8
                        };
                        return Some(
                            hits.into_iter()
                                .map(|h| (prio, entry.name.clone(), h))
                                .collect::<Vec<_>>(),
                        );
                    }

                    // Fast raw-byte pre-filter before UTF-8 decoding or printable run scanning
                    if !matcher.fast_slice_may_match(&raw) {
                        return None;
                    }

                    if let Ok(text) = std::str::from_utf8(&raw)
                        && !looks_binary_text(text)
                    {
                        let (hits, _) = scan_text_lines_for_hits(name, text, matcher, max_per_file);
                        if hits.is_empty() {
                            return None;
                        }
                        found_total.fetch_add(hits.len(), Ordering::Relaxed);
                        return Some(
                            hits.into_iter()
                                .map(|h| (1u8, entry.name.clone(), h))
                                .collect::<Vec<_>>(),
                        );
                    }

                    // Binary data file (e.g. `global-metadata.dat`, `.bin`, `.pb`, `.db`): scan printable runs
                    let hits = scan_binary_printable_runs(name, &raw, matcher, max_per_file);
                    if hits.is_empty() {
                        return None;
                    }
                    found_total.fetch_add(hits.len(), Ordering::Relaxed);
                    Some(
                        hits.into_iter()
                            .map(|h| (1u8, entry.name.clone(), h))
                            .collect::<Vec<_>>(),
                    )
                })
                .flatten()
                .collect::<Vec<(u8, String, SearchHit)>>()
        };

        let zip_hits = match &pool {
            Some(p) => p.install(scan_zip_files),
            None => scan_zip_files(),
        };
        all_hits.extend(zip_hits);

        // 3. Decoded `resources.arsc` entries (Priority 2)
        if let Some(table) = res_table
            && !timed_out.load(Ordering::Relaxed)
        {
            let mut arsc_hits = 0usize;
            let arsc_cap = limit.min(40);
            for entry in table.entries.values() {
                if arsc_hits >= arsc_cap {
                    break;
                }
                let name_label = format!("@{}", entry.full_name);
                let val_joined: String = entry
                    .values
                    .iter()
                    .map(|v| v.display.as_str())
                    .collect::<Vec<_>>()
                    .join(" | ");
                let combined = format!("{name_label} = {val_joined}");
                if let Some(excerpt) = matcher.find_excerpt(&combined, 140) {
                    all_hits.push((
                        2u8,
                        format!("resources.arsc/{}", entry.full_name),
                        SearchHit {
                            scope: "content".into(),
                            canonical_id: entry.canonical_id.clone(),
                            title: format!("resources.arsc ({name_label})"),
                            snippet: excerpt,
                        },
                    ));
                    arsc_hits += 1;
                }
            }
        }

        // 4. Native `.so` libraries (Priority 3 — arm64-v8a preferred, deduplicated per basename+excerpt)
        if !native_entries.is_empty() && !timed_out.load(Ordering::Relaxed) {
            native_entries.sort_by_key(|e| {
                if e.name.starts_with("lib/arm64-v8a/") {
                    0u8
                } else if e.name.starts_with("lib/armeabi-v7a/") {
                    1u8
                } else {
                    2u8
                }
            });
            // Deduplicate identical library basenames across ABIs so arm64-v8a covers the library once
            let mut seen_so_basenames: HashSet<&str> = HashSet::new();
            let unique_natives: Vec<&apk_container::ZipEntry> = native_entries
                .into_iter()
                .filter(|e| {
                    let base = e.name.rsplit('/').next().unwrap_or(&e.name);
                    seen_so_basenames.insert(base)
                })
                .collect();

            let scan_natives = || {
                unique_natives
                    .par_iter()
                    .filter_map(|entry| {
                        if timed_out.load(Ordering::Relaxed) {
                            return None;
                        }
                        if started.elapsed().as_millis() as u64 >= MAX_WALL_MS {
                            timed_out.store(true, Ordering::Relaxed);
                            return None;
                        }
                        let (raw, _) = self.archive.read_entry(entry, entry_limits).ok()?;
                        if !matcher.fast_slice_may_match(&raw) {
                            return None;
                        }
                        let hits =
                            scan_binary_printable_runs(&entry.name, &raw, matcher, max_per_file);
                        if hits.is_empty() {
                            return None;
                        }
                        Some(
                            hits.into_iter()
                                .map(|h| (3u8, entry.name.clone(), h))
                                .collect::<Vec<_>>(),
                        )
                    })
                    .flatten()
                    .collect::<Vec<(u8, String, SearchHit)>>()
            };
            let native_hits = match &pool {
                Some(p) => p.install(scan_natives),
                None => scan_natives(),
            };
            all_hits.extend(native_hits);
        }

        // 5. DEX string pool across ALL `classes*.dex` (Priority 4 — only if budget not already saturated by higher-priority files, or always scan up to remaining cap so DEX strings are covered!)
        if !dex_entries.is_empty() && !timed_out.load(Ordering::Relaxed) {
            let dex_per_file_cap = max_per_file.max(4);
            let scan_dexes = || {
                dex_entries
                    .par_iter()
                    .filter_map(|entry| {
                        if timed_out.load(Ordering::Relaxed) {
                            return None;
                        }
                        if started.elapsed().as_millis() as u64 >= MAX_WALL_MS {
                            timed_out.store(true, Ordering::Relaxed);
                            return None;
                        }
                        let (raw, _) = self.get_dex_bytes(&entry.name).ok()?;
                        if !matcher.fast_slice_may_match(&raw) {
                            return None;
                        }
                        let dex = DexFile::parse(&raw).ok()?;
                        let meta_mask = dex.metadata_string_mask();
                        let mut hits: Vec<(u8, String, SearchHit)> = Vec::new();
                        let mut seen_vals: HashSet<String> = HashSet::new();
                        for sidx in 0..dex.header().string_ids_size {
                            if meta_mask.get(sidx as usize).copied().unwrap_or(false) {
                                continue;
                            }
                            let Ok(lit) = dex.get_string(sidx) else {
                                continue;
                            };
                            if lit.len() < 2 || lit.len() > 2048 {
                                continue;
                            }
                            if let Some(excerpt) = matcher.find_excerpt(&lit, 140)
                                && seen_vals.insert(excerpt.clone())
                            {
                                hits.push((
                                    4u8,
                                    format!("{}#str:{sidx:08}", entry.name),
                                    SearchHit {
                                        scope: "content".into(),
                                        canonical_id: format!("file:{}#str:{sidx}", entry.name),
                                        title: entry.name.clone(),
                                        snippet: format!("DEX 字符串: {excerpt}"),
                                    },
                                ));
                                if hits.len() >= dex_per_file_cap {
                                    break;
                                }
                            }
                        }
                        (!hits.is_empty()).then_some(hits)
                    })
                    .flatten()
                    .collect::<Vec<(u8, String, SearchHit)>>()
            };
            let dex_hits = match &pool {
                Some(p) => p.install(scan_dexes),
                None => scan_dexes(),
            };
            all_hits.extend(dex_hits);
        }

        all_hits.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let partial = all_hits.len() > limit || timed_out.load(Ordering::Relaxed);
        if timed_out.load(Ordering::Relaxed) {
            gaps.push(CoverageGap {
                location: "apk:content_search".into(),
                kind: "content_search_time_budget".into(),
                message: format!("全文件内容检索达到 {}ms 时间预算上限，结果已提前截断", MAX_WALL_MS),
                hint: "缩小关键词、提高精确度 (-E/-C) 或加大并发 (-j)".into(),
            });
        }
        let hits = all_hits.into_iter().take(limit).map(|(_, _, h)| h).collect();
        Ok((hits, partial, gaps))
    }

    /// Executes a regex query over indexed scopes using literal anchor pre-filtering where available,
    /// falling back to fast in-memory class/string scans when a regex has no literal anchors.
    fn search_indexed_with_regex(
        &self,
        db: &workspace_db::WorkspaceDb,
        matcher: &CompiledMatcher,
        scopes: &[String],
        fetch_limit: usize,
        limit: usize,
    ) -> Result<Vec<SearchHit>, QueryError> {
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::new();
        let anchors = matcher.dex_anchor_tokens();
        if !anchors.is_empty() {
            for anchor in &anchors {
                if out.len() >= limit {
                    break;
                }
                let raw = db
                    .search_fts(anchor, scopes, fetch_limit)
                    .map_err(|e| QueryError::Internal(format!("regex search failed: {e}")))?;
                for h in raw {
                    if (matcher.is_match(&h.title)
                        || matcher.is_match(&h.snippet)
                        || matcher.is_match(&h.canonical_id))
                        && seen.insert((h.scope.clone(), h.canonical_id.clone()))
                    {
                        out.push(h);
                        if out.len() >= limit {
                            break;
                        }
                    }
                }
            }
            return Ok(out);
        }

        // Fallback for anchor-less regexes (e.g. `^[a-z]{3}\$[a-z]$`): scan fast in-memory classes
        // if scopes is empty or includes `classes`.
        let include_classes =
            scopes.is_empty() || scopes.iter().any(|s| s.eq_ignore_ascii_case("classes"));
        if include_classes {
            let fast = self.ensure_fast_dex_index();
            for entry in &fast.classes {
                let c = &entry.item;
                if matcher.is_match(&c.name) {
                    let snippet = match &c.super_class {
                        Some(sup) => format!("{} extends {sup}", c.name),
                        None => c.name.clone(),
                    };
                    if seen.insert(("classes".into(), c.canonical_id.clone())) {
                        out.push(SearchHit {
                            scope: "classes".into(),
                            canonical_id: c.canonical_id.clone(),
                            title: c.name.clone(),
                            snippet,
                        });
                        if out.len() >= limit {
                            break;
                        }
                    }
                }
            }
        }
        Ok(out)
    }

    /// Zero-false-negative full-DEX parallel search over decompiled Java pseudocode.
    ///
    /// Stage 1 scans EVERY DEX shard in parallel via `DexFile::find_candidate_classes_for_tokens`
    /// (covering 100% of classes, interfaces, fields, methods, protos, strings, and bytecode refs
    /// across `classes.dex` .. `classesN.dex` without any arbitrary 4,000-class truncation).
    /// Stage 2 decompiles ONLY matched candidate classes into transient local arenas and matches
    /// each line against `matcher` while stripping inline `/* @type/name */` resource comments
    /// unless the query explicitly searches for `@` or `0x7f`.
    fn search_decompiled_code(
        &self,
        raw_query: &str,
        matcher: &CompiledMatcher,
        limit: usize,
    ) -> Result<(Vec<SearchHit>, bool, Vec<CoverageGap>), QueryError> {
        use rayon::prelude::*;
        use std::sync::Mutex;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        const MAX_DECOMPILE_CANDIDATES: usize = 1500;
        const MAX_SEARCH_WALL_MS: u64 = 15_000;
        let search_started = Instant::now();

        let fast = self.ensure_fast_dex_index();
        let mut dummy_anoms = Vec::new();
        let mut dummy_gaps = Vec::new();
        let main_pkg = self
            .load_manifest_internal(&mut dummy_anoms, &mut dummy_gaps)
            .map(|(m, _)| m.package)
            .unwrap_or_default();

        // Load annotations read-only (never create ghost workspace dirs) and optionally consult
        // an already-built SQLite FTS index to boost exact indexed classes to rank 0.
        let mut renames = BTreeMap::new();
        let mut comments = BTreeMap::new();
        let mut indexed_boost_classes: std::collections::HashSet<String> =
            std::collections::HashSet::new();
        let existing_db =
            workspace_db::WorkspaceDb::open_existing(&self.cache_dir, self.archive.sha256())
                .ok()
                .flatten();
        if let Some(ref db) = existing_db {
            if let Ok(anns) = db.list_annotations(None, None) {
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
            if db.is_indexed(self.archive.sha256()).unwrap_or(false) {
                let fts_scopes = vec![
                    "classes".to_string(),
                    "methods".to_string(),
                    "fields".to_string(),
                ];
                if let Ok(fts_hits) = db.search_fts(raw_query, &fts_scopes, 256) {
                    for h in fts_hits {
                        if let Some(cls) = h
                            .canonical_id
                            .strip_prefix("class:")
                            .or_else(|| {
                                h.canonical_id
                                    .strip_prefix("method:")
                                    .and_then(|s| s.split('#').next())
                            })
                            .or_else(|| {
                                h.canonical_id
                                    .strip_prefix("field:")
                                    .and_then(|s| s.split('#').next())
                            })
                        {
                            indexed_boost_classes.insert(cls.to_string());
                        }
                    }
                }
            }
        }
        let arsc_cached = self.get_cached_arsc();
        let res_table = arsc_cached.table.as_deref();

        // Build lookup `(dex_member, class_def_idx) -> class_name` for ranking
        let mut name_by_dex_idx: HashMap<(&str, u32), &str> =
            HashMap::with_capacity(fast.classes.len());
        for entry in &fast.classes {
            name_by_dex_idx.insert(
                (entry.dex.as_str(), entry.class_def_idx),
                entry.item.name.as_str(),
            );
        }

        // Extract anchor tokens for full-DEX linear pre-filter; also include original IDs of any
        // renamed symbol whose alias matches the query so user renames remain searchable!
        let mut anchor_tokens = matcher.dex_anchor_tokens();
        if !anchor_tokens.is_empty() && !renames.is_empty() {
            for (cid, alias) in &renames {
                if matcher.is_match(alias)
                    && let Some(orig) = cid
                        .strip_prefix("class:")
                        .or_else(|| cid.strip_prefix("method:"))
                        .or_else(|| cid.strip_prefix("field:"))
                {
                    let base = orig.split('#').next().unwrap_or(orig);
                    let simple = base.rsplit('.').next().unwrap_or(base);
                    if simple.len() >= 2 {
                        anchor_tokens.push(simple.to_string());
                    }
                }
            }
        }

        // Run Stage 1 + Stage 2 inside a dedicated bounded Rayon pool (`min(cores/2, 4)` by default
        // or explicit `--jobs`/`FE_JOBS`) so concurrent agents never starve the host CPU.
        let search_jobs = crate::effective_code_search_jobs();
        let local_pool = rayon::ThreadPoolBuilder::new()
            .num_threads(search_jobs)
            .build()
            .ok();

        let run_stage1 = || -> Vec<(&str, u32, &str, u8)> {
            let dex_members: Vec<&str> = fast.dex_files.iter().map(|d| d.member.as_str()).collect();
            let mut candidates: Vec<(&str, u32, &str, u8)> = Vec::new();
            if !anchor_tokens.is_empty() {
                let per_dex_hits: Vec<(&str, Vec<u32>)> = dex_members
                    .par_iter()
                    .filter_map(|&dex_member| {
                        let (bytes, _) = self.get_dex_bytes(dex_member).ok()?;
                        let dex = DexFile::parse(&bytes).ok()?;
                        let idxs = dex.find_candidate_classes_for_tokens(
                            &anchor_tokens,
                            matcher.case_sensitive,
                        );
                        (!idxs.is_empty()).then_some((dex_member, idxs))
                    })
                    .collect();

                for (dex_member, idxs) in per_dex_hits {
                    for class_idx in idxs {
                        let cname = name_by_dex_idx
                            .get(&(dex_member, class_idx))
                            .copied()
                            .unwrap_or("");
                        let rank = if indexed_boost_classes.contains(cname) {
                            0
                        } else {
                            code_search_candidate_rank(cname, &main_pkg, matcher)
                        };
                        candidates.push((dex_member, class_idx, cname, rank));
                    }
                }
            } else {
                candidates.reserve(fast.classes.len());
                for entry in &fast.classes {
                    let cname = entry.item.name.as_str();
                    let rank = if indexed_boost_classes.contains(cname) {
                        0
                    } else {
                        code_search_candidate_rank(cname, &main_pkg, matcher)
                    };
                    candidates.push((entry.dex.as_str(), entry.class_def_idx, cname, rank));
                }
            }
            candidates
        };

        let mut candidates = match &local_pool {
            Some(pool) => pool.install(run_stage1),
            None => run_stage1(),
        };

        // Rank exact class-name matches, SQLite-indexed hits, and main-package classes first.
        candidates.sort_by(|a, b| a.3.cmp(&b.3).then_with(|| a.2.cmp(b.2)));

        let total_candidates = candidates.len();
        let truncated_candidates = total_candidates > MAX_DECOMPILE_CANDIDATES;
        if truncated_candidates {
            candidates.truncate(MAX_DECOMPILE_CANDIDATES);
        }

        // Keep DEX batches ordered by highest-priority candidate rank in each DEX
        type CodeCandidate<'a> = (u32, &'a str, u8);
        let mut by_dex: HashMap<&str, (u8, Vec<CodeCandidate<'_>>)> = HashMap::new();
        for (dex_member, idx, cname, rank) in candidates {
            let slot = by_dex.entry(dex_member).or_insert((u8::MAX, Vec::new()));
            if rank < slot.0 {
                slot.0 = rank;
            }
            slot.1.push((idx, cname, rank));
        }
        let mut dex_batches: Vec<(&str, u8, Vec<CodeCandidate<'_>>)> = by_dex
            .into_iter()
            .map(|(dex, (best, items))| (dex, best, items))
            .collect();
        dex_batches.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(b.0)));

        let include_res_comments = raw_query.contains('@')
            || raw_query.contains("0x7f")
            || raw_query.contains("0x7F")
            || raw_query.contains("R.");

        let found = AtomicUsize::new(0);
        let timed_out = AtomicBool::new(false);
        let decompiled_count = AtomicUsize::new(0);
        let hits: Mutex<Vec<(u8, SearchHit)>> = Mutex::new(Vec::with_capacity(limit));
        let budget = DecompileBudget {
            max_blocks: 256,
            max_insns: 2048,
            max_ms: 350,
        };

        let run_stage2 = || {
            for (dex_member, _best_rank, targets) in &dex_batches {
                if found.load(Ordering::Relaxed) >= limit || timed_out.load(Ordering::Relaxed) {
                    break;
                }
                let Ok((bytes, _)) = self.get_dex_bytes(dex_member) else {
                    continue;
                };
                let Ok(dex) = DexFile::parse(&bytes) else {
                    continue;
                };
                targets.par_iter().for_each(|&(class_idx, class_name, rank)| {
                    if found.load(Ordering::Relaxed) >= limit || timed_out.load(Ordering::Relaxed) {
                        return;
                    }
                    let seen = decompiled_count.fetch_add(1, Ordering::Relaxed);
                    if (seen & 15) == 0
                        && search_started.elapsed().as_millis() as u64 > MAX_SEARCH_WALL_MS
                    {
                        timed_out.store(true, Ordering::Relaxed);
                        return;
                    }
                    let Ok(outline) = dex.class_outline(class_idx) else {
                        return;
                    };
                    let dec =
                        decompile_class(&dex, &outline, None, budget, &renames, &comments, |rid| {
                            res_table.and_then(|t| t.resolve_display(rid))
                        });
                    let mut local_hits = 0usize;
                    for (i, line) in dec.source_code.lines().enumerate() {
                        let matched = if include_res_comments {
                            matcher.is_match(line)
                        } else {
                            let clean = strip_inline_res_comment(line);
                            matcher.is_match(clean.as_ref())
                        };
                        if matched {
                            let line_no = i + 1;
                            let snippet: String = line.trim().chars().take(160).collect();
                            let prev = found.fetch_add(1, Ordering::Relaxed);
                            if prev < limit {
                                if let Ok(mut guard) = hits.lock() {
                                    guard.push((
                                        rank,
                                        SearchHit {
                                            scope: "code".into(),
                                            canonical_id: format!("class:{class_name}#L{line_no}"),
                                            title: format!("{class_name}:{line_no}"),
                                            snippet,
                                        },
                                    ));
                                }
                            } else {
                                break;
                            }
                            local_hits += 1;
                            if local_hits >= 3 {
                                break;
                            }
                        }
                    }
                });
            }
        };

        match &local_pool {
            Some(pool) => pool.install(run_stage2),
            None => run_stage2(),
        }

        let mut ranked_out = hits.into_inner().unwrap_or_default();
        ranked_out.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.title.cmp(&b.1.title)));
        ranked_out.truncate(limit);
        let out: Vec<SearchHit> = ranked_out.into_iter().map(|(_, h)| h).collect();

        let hit_timeout = timed_out.load(Ordering::Relaxed);
        let scanned = decompiled_count.load(Ordering::Relaxed);

        // Never return a misleading silent 0-hit result when candidate cap or wall-clock fuse aborted search!
        if out.is_empty() && (truncated_candidates || hit_timeout) {
            return Err(QueryError::InvalidArgument(format!(
                "search -s code 候选范围过宽（匹配 {total_candidates} 个候选类，已扫描高优 {scanned} 类 / 上限 {MAX_DECOMPILE_CANDIDATES}，耗时 {}ms，并发 {} 核）且尚未命中，已熔断以避免误判为「不存在」或打满 CPU。请改用更精确的关键词、加 -E/--exact 或 -C/--case，或优先用 `-s classes,methods,strings` 走毫秒级索引检索。",
                search_started.elapsed().as_millis(),
                search_jobs
            )));
        }

        let mut gaps = Vec::new();
        let partial = (truncated_candidates || hit_timeout) && out.len() < limit;
        if partial {
            gaps.push(CoverageGap {
                location: "search:code".into(),
                kind: if hit_timeout {
                    "code_search_wall_timeout".into()
                } else {
                    "code_search_candidate_cap".into()
                },
                message: format!(
                    "matched {total_candidates} candidate classes; scanned {scanned} prioritized classes (cap {MAX_DECOMPILE_CANDIDATES}, threads {search_jobs})"
                ),
                hint: "Use a more specific query, --exact (-E), --case (-C), or indexed scopes (-s classes,methods,strings)"
                    .into(),
            });
        }
        Ok((out, partial, gaps))
    }


    /// Reads or updates collaborative AI <-> Human annotations stored in `annotations.db` (outside APK).
    pub fn annotate(
        &self,
        action: AnnotateAction,
    ) -> Result<ResponseEnvelope<AnnotateResponse>, QueryError> {
        let started = Instant::now();

        let data = match action {
            AnnotateAction::Upsert {
                canonical_id,
                kind,
                key,
                value,
                author,
            } => {
                let db = workspace_db::WorkspaceDb::open(&self.cache_dir, self.archive.sha256())
                    .map_err(|e| QueryError::Internal(format!("annotations db open failed: {e}")))?;
                let entry = db
                    .upsert_annotation(&canonical_id, &kind, &key, &value, &author)
                    .map_err(|e| QueryError::Internal(format!("annotation write failed: {e}")))?;
                AnnotateResponse::Upserted { entry }
            }
            AnnotateAction::Delete {
                canonical_id,
                kind,
                key,
            } => {
                let Some(db) =
                    workspace_db::WorkspaceDb::open_existing(&self.cache_dir, self.archive.sha256())
                        .map_err(|e| {
                            QueryError::Internal(format!("annotations db open failed: {e}"))
                        })?
                else {
                    return Ok(ResponseEnvelope {
                        schema_version: SCHEMA_VERSION,
                        command: "annotate".into(),
                        apk_sha256: self.archive.sha256().to_string(),
                        partial: false,
                        next_cursor: None,
                        full_result_path: None,
                        data: AnnotateResponse::Deleted { count: 0 },
                        anomalies: Vec::new(),
                        coverage_gaps: Vec::new(),
                        stats: QueryStats {
                            elapsed_ms: started.elapsed().as_millis() as u64,
                            cache_hit: true,
                        },
                    });
                };
                let count = db
                    .delete_annotation(&canonical_id, &kind, key.as_deref())
                    .map_err(|e| QueryError::Internal(format!("annotation delete failed: {e}")))?;
                AnnotateResponse::Deleted { count }
            }
            AnnotateAction::List { canonical_id, kind } => {
                let items = match workspace_db::WorkspaceDb::open_existing(
                    &self.cache_dir,
                    self.archive.sha256(),
                )
                .map_err(|e| QueryError::Internal(format!("annotations db open failed: {e}")))?
                {
                    Some(db) => db
                        .list_annotations(canonical_id.as_deref(), kind.as_deref())
                        .map_err(|e| {
                            QueryError::Internal(format!("annotation list failed: {e}"))
                        })?,
                    None => Vec::new(),
                };
                AnnotateResponse::List { items }
            }
        };

        Ok(ResponseEnvelope {
            schema_version: SCHEMA_VERSION,
            command: "annotate".into(),
            apk_sha256: self.archive.sha256().to_string(),
            partial: false,
            next_cursor: None,
            full_result_path: None,
            data,
            anomalies: Vec::new(),
            coverage_gaps: Vec::new(),
            stats: QueryStats {
                elapsed_ms: started.elapsed().as_millis() as u64,
                cache_hit: true,
            },
        })
    }

}

/// Compiled line/text matcher supporting case-sensitive, whole-identifier exact matching,
/// and regular expressions, plus conservative DEX literal anchor extraction.
struct CompiledMatcher {
    raw: String,
    lower: String,
    case_sensitive: bool,
    exact: bool,
    regex: Option<regex::Regex>,
}

impl CompiledMatcher {
    fn compile(
        raw: &str,
        case_sensitive: bool,
        exact: bool,
        is_regex: bool,
    ) -> Result<Self, QueryError> {
        let regex = if is_regex {
            let re = regex::RegexBuilder::new(raw)
                .case_insensitive(!case_sensitive)
                .build()
                .map_err(|e| QueryError::InvalidArgument(format!("invalid regex '{raw}': {e}")))?;
            Some(re)
        } else {
            None
        };
        Ok(Self {
            raw: raw.to_string(),
            lower: raw.to_lowercase(),
            case_sensitive,
            exact,
            regex,
        })
    }

    fn is_match(&self, haystack: &str) -> bool {
        if let Some(ref re) = self.regex {
            return re.is_match(haystack);
        }
        if !self.exact {
            return if self.case_sensitive {
                haystack.contains(&self.raw)
            } else {
                haystack.to_lowercase().contains(&self.lower)
            };
        }
        let (hay_cow, needle) = if self.case_sensitive {
            (std::borrow::Cow::Borrowed(haystack), self.raw.as_str())
        } else {
            (
                std::borrow::Cow::Owned(haystack.to_lowercase()),
                self.lower.as_str(),
            )
        };
        if needle.is_empty() {
            return false;
        }
        let need_left = needle.chars().next().is_some_and(is_java_ident_char);
        let need_right = needle.chars().next_back().is_some_and(is_java_ident_char);
        let hay = hay_cow.as_ref();
        let mut start = 0usize;
        while let Some(pos) = hay[start..].find(needle) {
            let abs = start + pos;
            let end = abs + needle.len();
            let left_ok = !need_left
                || hay[..abs]
                    .chars()
                    .next_back()
                    .is_none_or(|c| !is_java_ident_char(c));
            let right_ok = !need_right
                || hay[end..]
                    .chars()
                    .next()
                    .is_none_or(|c| !is_java_ident_char(c));
            if left_ok && right_ok {
                return true;
            }
            let step = hay[abs..].chars().next().map_or(1, char::len_utf8);
            start = abs + step;
        }
        false
    }

    /// Fast raw-byte pre-filter used before UTF-8 line splitting or binary printable-run scanning.
    /// Returns `false` only when it is 100% certain no match can exist in `raw`.
    fn fast_slice_may_match(&self, raw: &[u8]) -> bool {
        if self.regex.is_some() {
            // Regexes can match across arbitrary patterns; only pre-filter when a single guaranteed
            // ASCII literal anchor exists (all branches share >=1 anchor -> here only when 1 branch).
            let anchors = self.dex_anchor_tokens();
            if anchors.len() == 1 && anchors[0].is_ascii() && anchors[0].len() >= 3 {
                let low = anchors[0].to_ascii_lowercase();
                return find_ascii_ci_bytes(raw, low.as_bytes()).is_some();
            }
            return true;
        }
        if self.raw.is_empty() {
            return false;
        }
        if self.case_sensitive {
            find_bytes(raw, self.raw.as_bytes()).is_some()
        } else if self.raw.is_ascii() {
            find_ascii_ci_bytes(raw, self.lower.as_bytes()).is_some()
        } else {
            // Non-ASCII UTF-8 (e.g. Chinese): exact UTF-8 byte sequence matches case-insensitively
            // for CJK characters, or fall back to true for mixed Unicode case folding.
            if self.raw.chars().all(|c| !c.is_alphabetic() || (c.to_lowercase().eq(c.to_uppercase())))
            {
                find_bytes(raw, self.raw.as_bytes()).is_some()
            } else {
                true
            }
        }
    }

    /// Finds a match inside `haystack` and returns a clean UTF-8-safe excerpt (`<= max_chars` chars)
    /// centered around the match (crucial for minified single-line JS/JSON bundles).
    fn find_excerpt(&self, haystack: &str, max_chars: usize) -> Option<String> {
        let byte_pos = if let Some(ref re) = self.regex {
            re.find(haystack).map(|m| m.start())
        } else if self.exact {
            if !self.is_match(haystack) {
                None
            } else if self.case_sensitive {
                haystack.find(&self.raw)
            } else if self.raw.is_ascii() {
                find_ascii_ci_bytes(haystack.as_bytes(), self.lower.as_bytes())
            } else {
                Some(0)
            }
        } else if self.case_sensitive {
            haystack.find(&self.raw)
        } else if self.raw.is_ascii() {
            find_ascii_ci_bytes(haystack.as_bytes(), self.lower.as_bytes())
        } else {
            let low = haystack.to_lowercase();
            low.find(&self.lower).map(|p| {
                // Map char count back to valid byte index in `haystack`
                let char_idx = low[..p].chars().count();
                haystack
                    .char_indices()
                    .nth(char_idx)
                    .map(|(bi, _)| bi)
                    .unwrap_or(0)
            })
        }?;
        Some(slice_centered_excerpt(haystack, byte_pos, max_chars))
    }

    /// Extracts sound DEX `string_ids` anchor tokens for full-DEX linear pre-filtering.
    /// Returns an empty vector if no sound literal anchor can be guaranteed (caller then falls back).
    fn dex_anchor_tokens(&self) -> Vec<String> {
        if self.regex.is_some() {
            return extract_regex_anchor_tokens(&self.raw);
        }
        let mut best: Option<String> = None;
        for tok in split_java_ident_tokens(&self.raw) {
            if is_non_dex_java_token(&tok) {
                continue;
            }
            let replace = match &best {
                None => true,
                Some(cur) => anchor_specificity(&tok) > anchor_specificity(cur),
            };
            if replace {
                best = Some(tok);
            }
        }
        best.into_iter().collect()
    }
}

fn is_java_ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '$'
}

fn split_java_ident_tokens(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for ch in s.chars() {
        if is_java_ident_char(ch) || ch == '.' {
            cur.push(ch);
        } else if !cur.is_empty() {
            let trimmed = cur.trim_matches('.');
            if trimmed.len() >= 2 {
                out.push(trimmed.to_string());
            }
            cur.clear();
        }
    }
    if !cur.is_empty() {
        let trimmed = cur.trim_matches('.');
        if trimmed.len() >= 2 {
            out.push(trimmed.to_string());
        }
    }
    out
}

fn is_non_dex_java_token(tok: &str) -> bool {
    let lower = tok.to_ascii_lowercase();
    if tok.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return true;
    }
    if lower.starts_with("0x") {
        return true;
    }
    // Synthetic decompiler register/local names (p0, v1, th, etc.)
    if tok.len() <= 3
        && let Some(first) = tok.as_bytes().first()
        && matches!(first, b'p' | b'v')
        && tok[1..].chars().all(|c| c.is_ascii_digit())
    {
        return true;
    }
    matches!(
        lower.as_str(),
        "public"
            | "private"
            | "protected"
            | "static"
            | "final"
            | "abstract"
            | "synchronized"
            | "native"
            | "transient"
            | "volatile"
            | "class"
            | "interface"
            | "enum"
            | "extends"
            | "implements"
            | "new"
            | "return"
            | "if"
            | "else"
            | "for"
            | "while"
            | "do"
            | "switch"
            | "case"
            | "default"
            | "break"
            | "continue"
            | "try"
            | "catch"
            | "finally"
            | "throw"
            | "throws"
            | "instanceof"
            | "void"
            | "boolean"
            | "byte"
            | "short"
            | "char"
            | "int"
            | "long"
            | "float"
            | "double"
            | "null"
            | "true"
            | "false"
            | "this"
            | "super"
            | "package"
            | "import"
            | "var"
            | "th"
    )
}

fn anchor_specificity(tok: &str) -> usize {
    let mut score = tok.len() * 4;
    if tok.contains('$') {
        score += 12;
    }
    if tok.contains('.') {
        score += 8;
    }
    if tok.chars().any(|c| c.is_ascii_digit()) {
        score += 4;
    }
    if tok.chars().any(|c| c.is_ascii_uppercase()) {
        score += 2;
    }
    score
}

/// Extracts literal anchor tokens from a regex (handling top-level `|` alternations safely).
/// Returns empty if any branch lacks a guaranteed literal anchor (so caller scans safely without FN).
fn extract_regex_anchor_tokens(pat: &str) -> Vec<String> {
    let mut branches = Vec::new();
    let mut cur = String::new();
    let mut depth = 0usize;
    let mut in_class = false;
    let mut escaped = false;
    for ch in pat.chars() {
        if escaped {
            cur.push('\\');
            cur.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if in_class {
            if ch == ']' {
                in_class = false;
            }
            cur.push(ch);
            continue;
        }
        match ch {
            '[' => {
                in_class = true;
                cur.push(ch);
            }
            '(' => {
                depth += 1;
                cur.push(ch);
            }
            ')' => {
                depth = depth.saturating_sub(1);
                cur.push(ch);
            }
            '|' if depth == 0 => {
                branches.push(std::mem::take(&mut cur));
            }
            _ => cur.push(ch),
        }
    }
    if escaped {
        cur.push('\\');
    }
    branches.push(cur);

    let mut anchors = Vec::new();
    for branch in branches {
        let Some(tok) = extract_single_regex_branch_anchor(&branch) else {
            return Vec::new();
        };
        anchors.push(tok);
    }
    anchors
}

fn extract_single_regex_branch_anchor(branch: &str) -> Option<String> {
    let chars: Vec<char> = branch.chars().collect();
    let mut runs: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut i = 0usize;
    let mut depth = 0usize;
    let mut in_class = false;
    while i < chars.len() {
        let ch = chars[i];
        if in_class {
            if ch == '\\' {
                i += 2;
                continue;
            }
            if ch == ']' {
                in_class = false;
            }
            i += 1;
            continue;
        }
        if ch == '[' {
            if !cur.is_empty() {
                runs.push(std::mem::take(&mut cur));
            }
            in_class = true;
            i += 1;
            continue;
        }
        if ch == '(' {
            if !cur.is_empty() {
                runs.push(std::mem::take(&mut cur));
            }
            depth += 1;
            i += 1;
            continue;
        }
        if ch == ')' {
            if !cur.is_empty() {
                runs.push(std::mem::take(&mut cur));
            }
            depth = depth.saturating_sub(1);
            i += 1;
            continue;
        }
        if depth > 0 {
            i += 1;
            continue;
        }
        let lit_opt = if ch == '\\' && i + 1 < chars.len() {
            let next = chars[i + 1];
            i += 2;
            if matches!(
                next,
                'd' | 'D' | 'w' | 'W' | 's' | 'S' | 'b' | 'B' | 'A' | 'z' | 'Z' | 'p' | 'P' | 'x' | 'u'
            ) {
                None
            } else {
                Some(next)
            }
        } else {
            i += 1;
            if matches!(ch, '.' | '*' | '+' | '?' | '^' | '$' | '{' | '}') {
                None
            } else {
                Some(ch)
            }
        };

        // If followed by `?`, `*`, or `{0,...}`, this literal char is optional -> break run!
        let is_optional = i < chars.len()
            && (chars[i] == '?'
                || chars[i] == '*'
                || (chars[i] == '{' && chars.get(i + 1) == Some(&'0')));

        if let Some(lit) = lit_opt
            && !is_optional
            && (is_java_ident_char(lit) || lit == '.')
        {
            cur.push(lit);
        } else if !cur.is_empty() {
            runs.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        runs.push(cur);
    }
    runs.into_iter()
        .map(|r| r.trim_matches('.').to_string())
        .filter(|r| r.len() >= 2 && !is_non_dex_java_token(r))
        .max_by_key(|r| anchor_specificity(r))
}

fn code_search_candidate_rank(class_name: &str, main_pkg: &str, matcher: &CompiledMatcher) -> u8 {
    let simple = class_name.rsplit('.').next().unwrap_or(class_name);
    let in_main = !main_pkg.is_empty() && matches_package_prefix(class_name, main_pkg);
    let name_hit = matcher.is_match(simple) || matcher.is_match(class_name);
    match (name_hit, in_main) {
        (true, true) => 0,
        (true, false) => 1,
        (false, true) => 2,
        (false, false) => 3,
    }
}

/// Strips inline ARSC resource resolution comments (`/* @dimen/tbds8 */`) from a decompiled line
/// so short obfuscated identifier searches (e.g. `ds8`) aren't drowned by unrelated `@dimen` comments.
fn strip_inline_res_comment(line: &str) -> std::borrow::Cow<'_, str> {
    if !line.contains("/* @") && !line.contains("/* @android:") {
        return std::borrow::Cow::Borrowed(line);
    }
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(start) = rest.find("/* @") {
        out.push_str(&rest[..start]);
        if let Some(end_rel) = rest[start..].find("*/") {
            rest = &rest[start + end_rel + 2..];
        } else {
            break;
        }
    }
    out.push_str(rest);
    std::borrow::Cow::Owned(out)
}

fn find_bytes(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > hay.len() {
        return None;
    }
    let first = needle[0];
    let last_start = hay.len() - needle.len();
    let mut i = 0usize;
    while i <= last_start {
        if hay[i] == first && &hay[i..i + needle.len()] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn find_ascii_ci_bytes(hay: &[u8], needle_lower: &[u8]) -> Option<usize> {
    if needle_lower.is_empty() || needle_lower.len() > hay.len() {
        return None;
    }
    let first_lo = needle_lower[0];
    let first_hi = first_lo.to_ascii_uppercase();
    let last_start = hay.len() - needle_lower.len();
    let mut i = 0usize;
    while i <= last_start {
        let b = hay[i];
        if (b == first_lo || b == first_hi)
            && hay[i..i + needle_lower.len()]
                .iter()
                .zip(needle_lower.iter())
                .all(|(hb, nb)| hb.to_ascii_lowercase() == *nb)
        {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn slice_centered_excerpt(text: &str, match_byte: usize, max_chars: usize) -> String {
    // Fast bounded UTF-8 window around `match_byte` so multi-MB single-line minified bundles
    // never allocate a full `Vec<char>` of the entire line.
    if text.len() <= max_chars {
        return text.trim().replace(['\r', '\n', '\t'], " ");
    }
    let safe_match = match_byte.min(text.len());
    let byte_radius = max_chars.saturating_mul(4);
    let mut lo = safe_match.saturating_sub(byte_radius);
    while lo < text.len() && !text.is_char_boundary(lo) {
        lo += 1;
    }
    let mut hi = (safe_match + byte_radius).min(text.len());
    while hi > lo && !text.is_char_boundary(hi) {
        hi -= 1;
    }
    let window = &text[lo..hi];
    let local_match = safe_match.saturating_sub(lo);
    let half = max_chars / 2;
    let match_char = window
        .char_indices()
        .take_while(|(bi, _)| *bi < local_match)
        .count();
    let chars: Vec<char> = window.chars().collect();
    let start_c = match_char.saturating_sub(half);
    let end_c = (start_c + max_chars).min(chars.len());
    let mut out = String::with_capacity(max_chars + 8);
    if lo > 0 || start_c > 0 {
        out.push('…');
    }
    for &c in &chars[start_c..end_c] {
        if matches!(c, '\r' | '\n' | '\t') {
            out.push(' ');
        } else {
            out.push(c);
        }
    }
    if hi < text.len() || end_c < chars.len() {
        out.push('…');
    }
    out.trim().to_string()
}

fn scan_text_lines_for_hits(
    path: &str,
    text: &str,
    matcher: &CompiledMatcher,
    max_per_file: usize,
) -> (Vec<SearchHit>, usize) {
    let mut hits: Vec<SearchHit> = Vec::new();
    let mut total_matches = 0usize;
    for (idx, line) in text.lines().enumerate() {
        if let Some(excerpt) = matcher.find_excerpt(line, 150) {
            total_matches += 1;
            if hits.len() < max_per_file {
                let line_no = idx + 1;
                hits.push(SearchHit {
                    scope: "content".into(),
                    canonical_id: format!("file:{path}#L{line_no}"),
                    title: path.to_string(),
                    snippet: format!("L{line_no}: {excerpt}"),
                });
            }
        }
    }
    if total_matches > hits.len() {
        let extra = total_matches - hits.len();
        if let Some(last) = hits.last_mut() {
            last.snippet.push_str(&format!(" (+{extra} 处)"));
        }
    }
    (hits, total_matches)
}

/// Scans printable ASCII/UTF-8 string runs inside binary files (`.so`, `.dat`, `.bin`, `.db`)
/// and returns matches with exact hex file offsets.
fn scan_binary_printable_runs(
    path: &str,
    raw: &[u8],
    matcher: &CompiledMatcher,
    max_per_file: usize,
) -> Vec<SearchHit> {
    let mut hits: Vec<SearchHit> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut i = 0usize;
    let n = raw.len();
    while i < n && hits.len() < max_per_file {
        while i < n && !is_printable_byte(raw[i]) {
            i += 1;
        }
        let start = i;
        while i < n && is_printable_byte(raw[i]) {
            i += 1;
        }
        if i - start < 4 {
            continue;
        }
        let run = &raw[start..i];
        // Bound single huge run slices cleanly and accept valid UTF-8 (or lossy ASCII prefix)
        let s = match std::str::from_utf8(run) {
            Ok(valid) => std::borrow::Cow::Borrowed(valid),
            Err(_) => String::from_utf8_lossy(run),
        };
        if let Some(excerpt) = matcher.find_excerpt(&s, 140)
            && seen.insert(excerpt.clone())
        {
            hits.push(SearchHit {
                scope: "content".into(),
                canonical_id: format!("file:{path}@0x{start:x}"),
                title: path.to_string(),
                snippet: format!("0x{start:x}: {excerpt}"),
            });
        }
    }
    hits
}

fn is_printable_byte(b: u8) -> bool {
    (0x20..=0x7e).contains(&b) || b >= 0x80 || b == b'\t'
}

fn looks_binary_text(s: &str) -> bool {
    let sample = &s.as_bytes()[..s.len().min(4096)];
    if sample.is_empty() {
        return false;
    }
    let bad = sample
        .iter()
        .filter(|&&b| b == 0 || (b < 0x20 && !matches!(b, b'\n' | b'\r' | b'\t')))
        .count();
    bad * 50 > sample.len()
}

fn is_pure_media_or_archive_file(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        ".png", ".webp", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".heic", ".avif", ".mp3",
        ".mp4", ".m4a", ".wav", ".ogg", ".aac", ".flac", ".avi", ".mov", ".mkv", ".webm", ".ttf",
        ".otf", ".woff", ".woff2", ".ttc", ".zip", ".jar", ".gz", ".7z", ".rar", ".xz", ".zst",
        ".apk",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
}

fn classify_apk_file_kind(name: &str) -> &'static str {
    let lower = name.to_ascii_lowercase();
    if name == "AndroidManifest.xml" {
        "清单 XML"
    } else if lower.ends_with(".dex") {
        "DEX 字节码"
    } else if lower.ends_with(".so") {
        "Native ELF"
    } else if lower.ends_with(".xml") {
        "XML 资源"
    } else if lower.ends_with(".arsc") || lower.ends_with(".pb") {
        "资源表"
    } else if lower.ends_with(".json") {
        "JSON 配置"
    } else if lower.ends_with(".js") || lower.ends_with(".bundle") || lower.ends_with(".html") {
        "脚本/网页"
    } else if lower.ends_with(".png")
        || lower.ends_with(".webp")
        || lower.ends_with(".jpg")
        || lower.ends_with(".jpeg")
        || lower.ends_with(".gif")
    {
        "图片资源"
    } else if name.starts_with("META-INF/") {
        "签名/元数据"
    } else if name.starts_with("assets/") {
        "Asset 文件"
    } else if name.starts_with("res/") {
        "静态资源"
    } else {
        "APK 文件"
    }
}

fn format_byte_size_short(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

