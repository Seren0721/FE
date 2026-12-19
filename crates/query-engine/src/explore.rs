//! Interactive Static Exploration Helpers:
//! - Type Hierarchy (`⌘H`): full superclass chain, implemented interfaces, all subclasses & interface implementors
//! - Strings Browser (`⇧F12`): deduplicated DEX string pool explorer with category & wildcard/pattern filters
//! - Collaborative Notes JSON Export / Import (`annotations.db` portable backup & sharing)

use crate::{ApkSession, QueryError, QueryStats, ResponseEnvelope, SCHEMA_VERSION};
use dex_core::DexFile;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet};
use std::time::Instant;
use workspace_db::AnnotationEntry;

#[derive(Debug, Clone, Serialize)]
pub struct HierarchyNode {
    pub class_name: String,
    pub dex: String,
    pub super_class: Option<String>,
    pub is_interface: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct TypeHierarchyResponse {
    pub target: String,
    pub in_apk: bool,
    pub super_chain: Vec<String>,
    pub interfaces: Vec<String>,
    pub subclasses: Vec<HierarchyNode>,
    pub implementations: Vec<HierarchyNode>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StringPoolItem {
    pub value: String,
    pub dex: String,
    pub length: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct StringsBrowserResponse {
    pub total_unique: usize,
    pub matched_total: usize,
    pub offset: usize,
    pub limit: usize,
    pub items: Vec<StringPoolItem>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DecryptedStringEntry {
    pub dex: String,
    pub caller_class: String,
    pub caller_method: String,
    pub callee_method: String,
    pub pc: u32,
    pub value: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DecryptedStringsResponse {
    pub total_decrypted: usize,
    pub items: Vec<DecryptedStringEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortableAnnotation {
    pub canonical_id: String,
    pub kind: String,
    pub key: String,
    pub value: String,
    #[serde(default = "default_author")]
    pub author: String,
}

fn default_author() -> String {
    "import".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortableNotesBundle {
    pub format: String,
    pub apk_sha256: String,
    pub annotations: Vec<PortableAnnotation>,
}

impl ApkSession {
    /// Computes the full Type Hierarchy (superclass chain, implemented interfaces,
    /// all subclasses in the APK, and all interface implementors across all DEXs).
    pub fn type_hierarchy(
        &self,
        class_selector: &str,
    ) -> Result<ResponseEnvelope<TypeHierarchyResponse>, QueryError> {
        let started = Instant::now();
        let target = normalize_class_name(class_selector);
        if target.is_empty() {
            return Err(QueryError::InvalidArgument(
                "class selector must not be empty".into(),
            ));
        }

        let fast = self.ensure_fast_dex_index();
        let in_apk = fast.by_name.contains_key(&target);

        // 1. Walk superclass chain upwards
        let mut super_chain = Vec::new();
        let mut cur = target.clone();
        let mut guard_seen = HashSet::new();
        guard_seen.insert(cur.clone());
        while let Some(&idx) = fast.by_name.get(&cur) {
            let Some(sup) = fast.classes[idx].item.super_class.clone() else {
                break;
            };
            if !guard_seen.insert(sup.clone()) {
                break;
            }
            super_chain.push(sup.clone());
            cur = sup;
        }

        // 2. Direct interfaces of target (when target exists inside APK)
        let interfaces = if let Some(&idx) = fast.by_name.get(&target) {
            let entry = &fast.classes[idx];
            if let Ok((bytes, _)) = self.get_dex_bytes(&entry.dex)
                && let Ok(dex) = DexFile::parse(&bytes)
                && let Ok(outline) = dex.class_outline(entry.class_def_idx)
            {
                outline.interfaces
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };

        // 3. Direct & transitive subclasses across fast_index (O(N), ~2ms)
        let mut direct_children: std::collections::HashMap<String, Vec<usize>> =
            std::collections::HashMap::new();
        for (i, entry) in fast.classes.iter().enumerate() {
            if let Some(sup) = &entry.item.super_class {
                direct_children.entry(sup.clone()).or_default().push(i);
            }
        }
        let mut subclasses = Vec::new();
        let mut queue = std::collections::VecDeque::new();
        let mut visited_sub = HashSet::new();
        queue.push_back(target.clone());
        visited_sub.insert(target.clone());
        while let Some(parent) = queue.pop_front() {
            if subclasses.len() >= 300 {
                break;
            }
            if let Some(children) = direct_children.get(&parent) {
                for &ci in children {
                    let c = &fast.classes[ci];
                    if visited_sub.insert(c.item.name.clone()) {
                        subclasses.push(HierarchyNode {
                            class_name: c.item.name.clone(),
                            dex: c.dex.clone(),
                            super_class: c.item.super_class.clone(),
                            is_interface: c.item.access_flags.iter().any(|f| f == "interface"),
                        });
                        queue.push_back(c.item.name.clone());
                        if subclasses.len() >= 300 {
                            break;
                        }
                    }
                }
            }
        }

        // 4. Parallel scan across all DEXs for interface implementors
        let target_desc = format!("L{};", target.replace('.', "/"));
        let dex_entries = self.archive.all_dex_entries();
        let impl_names: Vec<(String, String)> = dex_entries
            .par_iter()
            .flat_map(|entry| {
                let Ok((bytes, _)) = self.get_dex_bytes(&entry.name) else {
                    return Vec::new();
                };
                let Ok(dex) = DexFile::parse(&bytes) else {
                    return Vec::new();
                };
                dex.find_interface_implementors(&target_desc)
                    .into_iter()
                    .map(|cls| (cls, entry.name.clone()))
                    .collect()
            })
            .collect();

        let mut seen_impls = HashSet::new();
        let mut implementations = Vec::new();
        for (cls, dex_name) in impl_names {
            if seen_impls.insert(cls.clone()) && !visited_sub.contains(&cls) {
                let (super_class, is_interface) = fast
                    .by_name
                    .get(&cls)
                    .map(|&idx| {
                        let item = &fast.classes[idx].item;
                        (
                            item.super_class.clone(),
                            item.access_flags.iter().any(|f| f == "interface"),
                        )
                    })
                    .unwrap_or((None, false));
                implementations.push(HierarchyNode {
                    class_name: cls,
                    dex: dex_name,
                    super_class,
                    is_interface,
                });
                if implementations.len() >= 300 {
                    break;
                }
            }
        }
        implementations.sort_by(|a, b| a.class_name.cmp(&b.class_name));

        Ok(ResponseEnvelope {
            schema_version: SCHEMA_VERSION,
            command: "hierarchy".into(),
            apk_sha256: self.archive.sha256().to_string(),
            partial: false,
            next_cursor: None,
            full_result_path: None,
            data: TypeHierarchyResponse {
                target,
                in_apk,
                super_chain,
                interfaces,
                subclasses,
                implementations,
            },
            anomalies: Vec::new(),
            coverage_gaps: Vec::new(),
            stats: QueryStats {
                elapsed_ms: started.elapsed().as_millis() as u64,
                cache_hit: true,
            },
        })
    }

    pub(crate) fn ensure_string_pool(&self) -> &[(String, String)] {
        self.string_pool_cache
            .get_or_init(|| {
                let dex_entries = self.archive.all_dex_entries();
                let per_dex: Vec<Vec<(u8, String, String)>> = dex_entries
                    .par_iter()
                    .map(|entry| {
                        let Ok((bytes, _)) = self.get_dex_bytes(&entry.name) else {
                            return Vec::new();
                        };
                        let Ok(dex) = DexFile::parse(&bytes) else {
                            return Vec::new();
                        };
                        let meta_mask = dex.metadata_string_mask();
                        let mut list = Vec::new();
                        for idx in 0..dex.header().string_ids_size {
                            if meta_mask.get(idx as usize).copied().unwrap_or(false) {
                                continue;
                            }
                            if let Ok(s) = dex.get_string(idx)
                                && s.len() >= 4
                                && s.len() <= 512
                                && is_readable_dex_string(&s)
                            {
                                let rank = string_signal_rank(&s);
                                list.push((rank, s, entry.name.clone()));
                            }
                        }
                        list
                    })
                    .collect();

                let mut seen: HashSet<String> = HashSet::new();
                let mut ranked: Vec<(u8, String, String)> = Vec::new();
                for chunk in per_dex {
                    for (rank, val, dex_name) in chunk {
                        if seen.insert(val.clone()) {
                            ranked.push((rank, val, dex_name));
                        }
                    }
                }
                // Precomputed rank sort: O(N) rank computation + zero-alloc unstable sort.
                ranked.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
                ranked.into_iter().map(|(_, v, d)| (v, d)).collect()
            })
            .as_slice()
    }

    /// IDA-style Strings Window browser over all deduplicated DEX string constants,
    /// with category presets (`all`, `chinese`, `url`, `path`, `sql`, `secret`) and
    /// lightweight wildcard/alternation pattern matching (`a|b`, `foo*bar`, `^prefix`, `suffix$`).
    pub fn browse_strings(
        &self,
        query: &str,
        category: &str,
        min_len: usize,
        offset: usize,
        limit: usize,
    ) -> ResponseEnvelope<StringsBrowserResponse> {
        let started = Instant::now();
        let pool = self.ensure_string_pool();

        let lim = limit.clamp(1, 500);
        let q = query.trim();
        let min_l = min_len.max(1);

        let mut matched_total = 0usize;
        let mut items = Vec::with_capacity(lim);

        for (val, dex_name) in pool {
            if val.chars().count() < min_l {
                continue;
            }
            if !matches_string_category(val, category) {
                continue;
            }
            if !q.is_empty() && !matches_simple_pattern(val, q) {
                continue;
            }
            if matched_total >= offset && items.len() < lim {
                items.push(StringPoolItem {
                    length: val.chars().count(),
                    value: val.clone(),
                    dex: dex_name.clone(),
                });
            }
            matched_total += 1;
        }

        ResponseEnvelope {
            schema_version: SCHEMA_VERSION,
            command: "strings".into(),
            apk_sha256: self.archive.sha256().to_string(),
            partial: offset + items.len() < matched_total,
            next_cursor: (offset + items.len() < matched_total)
                .then(|| (offset + items.len()).to_string()),
            full_result_path: None,
            data: StringsBrowserResponse {
                total_unique: pool.len(),
                matched_total,
                offset,
                limit: lim,
                items,
            },
            anomalies: Vec::new(),
            coverage_gaps: Vec::new(),
            stats: QueryStats {
                elapsed_ms: started.elapsed().as_millis() as u64,
                cache_hit: true,
            },
        }
    }

    /// Runs the sandboxed deterministic Dalvik Micro-VM across all DEX files to statically
    /// evaluate pure `String`-returning obfuscator/decryptor calls with constant arguments.
    pub fn scan_decrypted_strings(
        &self,
        query: &str,
        limit: usize,
    ) -> ResponseEnvelope<DecryptedStringsResponse> {
        let started = Instant::now();
        let q = query.trim();
        let lim = limit.clamp(1, 500);
        let dex_entries = self.archive.all_dex_entries();

        let mut all_entries: Vec<DecryptedStringEntry> = dex_entries
            .par_iter()
            .flat_map(|entry| {
                let Ok((bytes, _)) = self.get_dex_bytes(&entry.name) else {
                    return Vec::new();
                };
                let Ok(dex) = DexFile::parse(&bytes) else {
                    return Vec::new();
                };
                dex.scan_decrypted_strings(256)
                    .into_iter()
                    .map(|h| DecryptedStringEntry {
                        dex: entry.name.clone(),
                        caller_class: h.caller_class,
                        caller_method: h.caller_method,
                        callee_method: h.callee_method,
                        pc: h.pc,
                        value: h.value,
                    })
                    .collect::<Vec<_>>()
            })
            .collect();

        if !q.is_empty() {
            all_entries.retain(|e| {
                matches_simple_pattern(&e.value, q)
                    || e.caller_class.to_ascii_lowercase().contains(&q.to_ascii_lowercase())
            });
        }
        all_entries.sort_by(|a, b| {
            a.dex
                .cmp(&b.dex)
                .then_with(|| a.caller_class.cmp(&b.caller_class))
                .then_with(|| a.pc.cmp(&b.pc))
        });
        let total_decrypted = all_entries.len();
        all_entries.truncate(lim);

        ResponseEnvelope {
            schema_version: SCHEMA_VERSION,
            command: "strings_decrypt".into(),
            apk_sha256: self.archive.sha256().to_string(),
            partial: total_decrypted > all_entries.len(),
            next_cursor: None,
            full_result_path: None,
            data: DecryptedStringsResponse {
                total_decrypted,
                items: all_entries,
            },
            anomalies: Vec::new(),
            coverage_gaps: Vec::new(),
            stats: QueryStats {
                elapsed_ms: started.elapsed().as_millis() as u64,
                cache_hit: false,
            },
        }
    }

    /// Exports all collaborative annotations (renames, comments, bookmarks, tags) as portable JSON.
    pub fn export_annotations_bundle(&self) -> Result<PortableNotesBundle, QueryError> {
        let all: Vec<AnnotationEntry> = match workspace_db::WorkspaceDb::open_existing(
            &self.cache_dir,
            self.archive.sha256(),
        )
        .map_err(|e| QueryError::Internal(format!("annotations db open failed: {e}")))?
        {
            Some(db) => db
                .list_annotations(None, None)
                .map_err(|e| QueryError::Internal(format!("annotations list failed: {e}")))?,
            None => Vec::new(),
        };
        Ok(PortableNotesBundle {
            format: "fe-notes-v1".into(),
            apk_sha256: self.archive.sha256().to_string(),
            annotations: all
                .into_iter()
                .map(|a| PortableAnnotation {
                    canonical_id: a.canonical_id,
                    kind: a.kind,
                    key: a.key,
                    value: a.value,
                    author: a.author,
                })
                .collect(),
        })
    }

    /// Imports a portable `.fe-notes.json` bundle into `annotations.db` in a single atomic transaction.
    /// Accepts either a raw `PortableNotesBundle` JSON object or a `ResponseEnvelope`-wrapped export.
    pub fn import_annotations_bundle(&self, raw_json: &str) -> Result<usize, QueryError> {
        let bundle: PortableNotesBundle =
            match serde_json::from_str::<PortableNotesBundle>(raw_json) {
                Ok(b) => b,
                Err(first_err) => {
                    let val: serde_json::Value = serde_json::from_str(raw_json).map_err(|_| {
                        QueryError::InvalidArgument(format!("invalid FE notes JSON: {first_err}"))
                    })?;
                    if let Some(inner) = val.get("data").or_else(|| val.get("bundle")) {
                        serde_json::from_value(inner.clone()).map_err(|e| {
                            QueryError::InvalidArgument(format!("invalid FE notes JSON: {e}"))
                        })?
                    } else {
                        return Err(QueryError::InvalidArgument(format!(
                            "invalid FE notes JSON: {first_err}"
                        )));
                    }
                }
            };
        let rows: Vec<(String, String, String, String, String)> = bundle
            .annotations
            .into_iter()
            .filter(|a| !a.canonical_id.trim().is_empty() && !a.kind.trim().is_empty())
            .map(|a| (a.canonical_id, a.kind, a.key, a.value, a.author))
            .collect();
        let mut db = workspace_db::WorkspaceDb::open(&self.cache_dir, self.archive.sha256())
            .map_err(|e| QueryError::Internal(format!("annotations db open failed: {e}")))?;
        db.upsert_annotations_batch(&rows)
            .map_err(|e| QueryError::Internal(format!("notes import failed: {e}")))
    }
}

fn normalize_class_name(raw: &str) -> String {
    let s = raw.trim().strip_prefix("class:").unwrap_or(raw.trim());
    if let Some(inner) = s.strip_prefix('L').and_then(|v| v.strip_suffix(';')) {
        inner.replace('/', ".")
    } else {
        s.replace('/', ".")
    }
}

fn is_readable_dex_string(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.len() < 4 {
        return false;
    }
    // Filter out pure DEX descriptors & compiler-generated synthetic identifiers
    if (trimmed.starts_with('L') || trimmed.starts_with("[L"))
        && trimmed.ends_with(';')
        && trimmed.contains('/')
    {
        return false;
    }
    if trimmed.starts_with("[[")
        || trimmed.starts_with("$SwitchMap$")
        || trimmed.starts_with("$$Lambda$")
        || trimmed.starts_with("access$")
        || trimmed.starts_with("lambda$")
        || trimmed.contains(".$r8$")
    {
        return false;
    }

    let mut total_chars = 0usize;
    let mut clean_chars = 0usize;
    let mut word_chars = 0usize;

    for c in s.chars() {
        total_chars += 1;
        // Reject any binary/control/replacement/PUA characters (Kotlin @Metadata, Protobuf blobs)
        let code = c as u32;
        if code == 0
            || (code < 0x20 && !matches!(c, '\n' | '\r' | '\t'))
            || code == 0x7f
            || (0x80..=0x9f).contains(&code)
            || code == 0xfffd
            || (0xe000..=0xf8ff).contains(&code)
            || c.is_control() && !matches!(c, '\n' | '\r' | '\t')
        {
            return false;
        }

        let is_ascii_printable = (0x20..=0x7e).contains(&code) || matches!(c, '\n' | '\r' | '\t');
        let is_cjk = (0x4e00..=0x9fff).contains(&code)
            || (0x3400..=0x4dbf).contains(&code)
            || (0x3000..=0x303f).contains(&code)
            || (0xff00..=0xffef).contains(&code)
            || (0x3040..=0x30ff).contains(&code)
            || (0xac00..=0xd7af).contains(&code);

        if is_ascii_printable || is_cjk {
            clean_chars += 1;
        }
        if c.is_ascii_alphanumeric() || (0x4e00..=0x9fff).contains(&code) {
            word_chars += 1;
        }
    }

    // Must contain real textual content and have >= 90% clean ASCII/CJK characters
    // (drops binary Protobuf/encrypted blobs containing stray Latin-1 glyphs like ¢ ¨ † Š Æ).
    total_chars >= 4 && word_chars >= 2 && clean_chars * 100 >= total_chars * 90
}

fn string_signal_rank(s: &str) -> u8 {
    if matches_string_category(s, "url") {
        return 0;
    }
    if matches_string_category(s, "secret") {
        return 1;
    }
    if matches_string_category(s, "chinese") {
        return 2;
    }
    if matches_string_category(s, "sql") || matches_string_category(s, "path") {
        return 3;
    }
    let first = s.trim_start().chars().next().unwrap_or(' ');
    if first.is_ascii_alphabetic() {
        4
    } else if first.is_ascii_digit() {
        5
    } else {
        6
    }
}

fn matches_string_category(s: &str, category: &str) -> bool {
    match category {
        "chinese" => s.chars().any(|c| ('\u{4e00}'..='\u{9fff}').contains(&c)),
        "url" => {
            s.contains("http://")
                || s.contains("https://")
                || s.contains("ws://")
                || s.contains("wss://")
                || s.contains("://")
        }
        "path" => {
            s.starts_with('/')
                || s.contains("/data/")
                || s.contains("shared_prefs")
                || s.ends_with(".so")
                || s.ends_with(".dex")
                || s.ends_with(".db")
                || s.ends_with(".json")
                || s.ends_with(".xml")
        }
        "sql" => {
            let up = s.to_ascii_uppercase();
            up.contains("SELECT ")
                || up.contains("INSERT INTO")
                || up.contains("UPDATE ")
                || up.contains("DELETE FROM")
                || up.contains("CREATE TABLE")
        }
        "secret" => {
            let lo = s.to_ascii_lowercase();
            lo.contains("secret")
                || lo.contains("apikey")
                || lo.contains("api_key")
                || lo.contains("token")
                || lo.contains("password")
                || lo.contains("passwd")
                || lo.contains("private key")
                || lo.contains("aes/")
                || lo.contains("hmac")
                || s.starts_with("AKIA")
                || s.starts_with("LTAI")
                || s.starts_with("eyJ")
        }
        _ => true,
    }
}

/// Safe zero-dependency pattern matcher supporting:
/// - `|` alternation (`aes|des|hmac`)
/// - `^prefix` and `suffix$` anchors
/// - `*` / `.*` wildcards
///
/// Always case-insensitive and linear-time (ReDoS-proof).
pub(crate) fn matches_simple_pattern(text: &str, pattern: &str) -> bool {
    let hay = text.to_ascii_lowercase();
    for branch in pattern.split('|') {
        let b = branch.trim().to_ascii_lowercase();
        if b.is_empty() {
            continue;
        }
        let anchored_start = b.starts_with('^');
        let anchored_end = b.ends_with('$');
        let core = b.trim_start_matches('^').trim_end_matches('$');
        let normalized = core.replace(".*", "*");
        let parts: Vec<&str> = normalized.split('*').filter(|p| !p.is_empty()).collect();
        if parts.is_empty() {
            return true;
        }
        if match_parts(&hay, &parts, anchored_start, anchored_end) {
            return true;
        }
    }
    false
}

fn match_parts(hay: &str, parts: &[&str], anchored_start: bool, anchored_end: bool) -> bool {
    if anchored_start && !hay.starts_with(parts[0]) {
        return false;
    }
    if anchored_end && !hay.ends_with(parts[parts.len() - 1]) {
        return false;
    }
    let mut pos = 0usize;
    for part in parts {
        let Some(rel) = hay[pos..].find(part) else {
            return false;
        };
        pos += rel + part.len();
    }
    true
}

/// Helper used by tests / deduplication to ensure deterministic ordering.
pub(crate) fn _sorted_unique(items: impl IntoIterator<Item = String>) -> Vec<String> {
    items
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}
