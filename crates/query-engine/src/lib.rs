//! Unified query orchestration, Canonical Symbol Addressing, progressive disclosure,
//! coverage-gap aggregation, and output byte-budget spill control.

mod audit;
mod binary_preview;
mod code_queries;
mod search_xref;
pub mod types;
mod budget;
mod build_ops;
pub mod crypto;
mod deobf;
mod dev_bridge;
mod diff;
mod explore;
mod exporter;
mod il2cpp;
mod indexer;
mod intel;
pub mod mcp;
pub mod ninepatch;
mod recent;
mod size;
mod tree;

use apk_container::{ApkArchive, ReadLimits, SignatureReport};
use axml_arsc::{
    ManifestInfo, ResourceEntry, ResourceTable, decode_any_android_xml, decode_arsc,
    decode_proto_arsc, extract_manifest, render_xml_with_resolver,
};
use dex_core::DexFile;
pub use elf_meta::{
    DynamicJniBinding, ElfMetadata, ElfStringHit, NativeCfgBlock, NativeFunctionDisasm,
    NativeFunctionSummary, NativeFunctionsReport, NativeInsn,
};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Instant;
pub use workspace_db::{
    AnnotationEntry, CachePruneReport, CacheSummary, CachedWorkspaceEntry, CallGraphResult,
    DEFAULT_CACHE_MAX_MB, DEFAULT_CACHE_TTL_DAYS, IndexedXRef, SearchHit,
};

pub use apk_container::{EmbeddedPluginInfo, SigningIdentityRequest};
pub use audit::{
    AttackChainFinding, AttackChainStage, AttackSurfaceLead, AuditOptions, CodeAuditFinding,
    CustomAuditRule, CustomRuleEntry, CustomRulesListReport, EndpointFinding, ExportRulesReport,
    ImportRulesReport, NativeAuditItem, RuleFileSummary, RuleFindingGroup, SecretFinding,
    SecurityAuditReport, TaintFlowFinding, default_custom_rules_dir, delete_custom_rule_file,
    export_custom_rules, export_custom_rules_to_file, import_custom_rules_file,
    import_custom_rules_from_str, init_starter_rules_file, list_custom_rules,
};
pub use axml_arsc::{ArscAppliedPatch, ArscPatchOp, parse_values_xml_patches};
pub use budget::{BudgetConfig, serialize_with_budget};
pub use build_ops::{
    ArscPatchResult, BuildRepackPayload, BuildResignPayload, BuildSmaliAsmPayload,
    BuildXmlCompilePayload, InlineRepackPatches, InlineTextFilePatch, RepackWorkflowResult,
    SmaliAssembleResult, XmlCompileResult, assemble_smali_path, assemble_smali_sources_to_file,
    compile_xml_file, compile_xml_text_to_file, execute_build_repack, execute_build_resign,
    execute_build_smali_asm, execute_build_xml_compile, patch_arsc_file, repack_apk_with_overlay,
    resign_apk_file,
};
pub use crypto::{
    AutoDecodeReport, CipherRequest, CipherResult, DecodedVariant, auto_decode, run_cipher,
};
pub use deobf::DeobfSummary;
pub use dev_bridge::{
    AdbCommandResult, AdbDeviceInfo, AdbDevicesResponse, TraceScriptResponse, adb_install_apk,
    adb_launch_intent, adb_list_devices, discover_adb_binary, format_adb_launch_command,
    java_type_to_frida_overload,
};
pub use diff::{
    ApkDiffReport, AuditDiffSummary, ClassSourceDiff, CodeDiffSummary, ComponentExportDiff,
    ManifestDiff, ModifiedClassDiff, SourceDiffLine,
};
pub use explore::{
    DecryptedStringEntry, DecryptedStringsResponse, HierarchyNode, PortableAnnotation,
    PortableNotesBundle, StringPoolItem, StringsBrowserResponse, TypeHierarchyResponse,
};
pub use exporter::{DexExportStats, ExportOptions, ExportProgress, ExportSummary};
pub use il2cpp::{
    Il2CppLiteralItem, Il2CppMetadataResponse, Il2CppMethodItem, Il2CppQuery, Il2CppTypeItem,
};
pub use intel::{
    AppIntelligenceReport, DetectedFeature, DetectedSdk, DynamicBundleInfo, PackerFinding,
    PermissionInsight, PermissionProfile, ProtectionCheckItem, ProtectionProfile,
    RouterFrameworkInfo, SecurityCheckItem, render_intel_markdown,
};
pub use mcp::{McpServerConfig, handle_jsonrpc_message, run_mcp_stdio};
pub use recent::{
    RecentProjectEntry, clear_recent_projects, list_recent_projects, pin_recent_project,
    record_recent_project, remove_recent_project,
};
pub use size::{AbiSizeItem, ApkSizeReport, DexLimitItem, LargeFileEntry, SizeCategoryItem};
pub use tree::{TreeChildrenResponse, TreeNode};


pub use types::*;

pub(crate) struct FastClassEntry {
    pub(crate) dex: String,
    pub(crate) class_def_idx: u32,
    pub(crate) item: ClassListItem,
}

pub(crate) struct CachedDexIndex {
    pub(crate) dex_files: Vec<DexMemberSummary>,
    pub(crate) classes: Vec<FastClassEntry>,
    /// O(1) lookup by normalized dotted class name (`com.foo.Bar`) -> index in `classes`.
    pub(crate) by_name: HashMap<String, usize>,
    pub(crate) top_packages: Vec<PackageBucket>,
    pub(crate) anomalies: Vec<Anomaly>,
    pub(crate) gaps: Vec<CoverageGap>,
}

pub(crate) struct CachedArsc {
    pub(crate) table: Option<Arc<ResourceTable>>,
    pub(crate) anomalies: Vec<Anomaly>,
    pub(crate) gaps: Vec<CoverageGap>,
}

type DexCacheMap = HashMap<String, (u64, Arc<Vec<u8>>)>;
type PluginJarCacheMap = HashMap<String, (u64, Arc<ApkArchive>)>;

static CONFIGURED_JOBS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Configures the global Rayon worker thread count (from CLI `--jobs` / `FE_JOBS`).
/// Safe to call once at startup; subsequent calls still update the bounded `search -s code` limit.
pub fn configure_thread_pool(jobs: usize) {
    let clamped = jobs.clamp(1, 64);
    CONFIGURED_JOBS.store(clamped, Ordering::Relaxed);
    let _ = rayon::ThreadPoolBuilder::new()
        .num_threads(clamped)
        .build_global();
}

/// Returns the bounded thread count for heavy `search -s code` decompilation scans:
/// honors explicit `--jobs`/`FE_JOBS` if set, otherwise defaults to `min(cores / 2, 4)`
/// so concurrent AI agents never saturate the host CPU.
pub(crate) fn effective_code_search_jobs() -> usize {
    let explicit = CONFIGURED_JOBS.load(Ordering::Relaxed);
    if explicit > 0 {
        return explicit;
    }
    let cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    (cores / 2).clamp(1, 4)
}

/// Read-only APK session backed by zero-copy `mmap`, O(1) in-memory class-to-DEX cache,
/// and SHA-256 isolated SQLite+FTS5 persistent cache.
pub struct ApkSession {
    pub(crate) archive: ApkArchive,
    pub(crate) read_limits: ReadLimits,
    pub(crate) cache_dir: PathBuf,
    pub(crate) ephemeral_cache_dir: Option<PathBuf>,
    dex_cache: RwLock<DexCacheMap>,
    dex_cache_tick: AtomicU64,
    plugin_jar_cache: RwLock<PluginJarCacheMap>,
    fast_index: OnceLock<CachedDexIndex>,
    arsc_cache: OnceLock<CachedArsc>,
    pub(crate) tree_cache: OnceLock<tree::CachedTreeIndex>,
    pub(crate) string_pool_cache: OnceLock<Vec<(String, String)>>,
}

impl Drop for ApkSession {
    fn drop(&mut self) {
        if let Some(ref dir) = self.ephemeral_cache_dir {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

impl ApkSession {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, QueryError> {
        let archive = ApkArchive::open(path)?;
        Ok(Self {
            archive,
            read_limits: ReadLimits::default(),
            cache_dir: default_cache_dir(),
            ephemeral_cache_dir: None,
            dex_cache: RwLock::new(HashMap::new()),
            dex_cache_tick: AtomicU64::new(0),
            plugin_jar_cache: RwLock::new(HashMap::new()),
            fast_index: OnceLock::new(),
            arsc_cache: OnceLock::new(),
            tree_cache: OnceLock::new(),
            string_pool_cache: OnceLock::new(),
        })
    }

    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, QueryError> {
        let archive = ApkArchive::from_bytes(bytes)?;
        Ok(Self {
            archive,
            read_limits: ReadLimits::default(),
            cache_dir: default_cache_dir(),
            ephemeral_cache_dir: None,
            dex_cache: RwLock::new(HashMap::new()),
            dex_cache_tick: AtomicU64::new(0),
            plugin_jar_cache: RwLock::new(HashMap::new()),
            fast_index: OnceLock::new(),
            arsc_cache: OnceLock::new(),
            tree_cache: OnceLock::new(),
            string_pool_cache: OnceLock::new(),
        })
    }

    pub fn with_cache_dir(mut self, dir: PathBuf) -> Self {
        self.cache_dir = dir;
        self.ephemeral_cache_dir = None;
        self
    }

    /// Runs this session against an isolated temporary cache directory that is automatically
    /// deleted when the session drops (`--no-cache` / `--ephemeral`).
    pub fn with_ephemeral_cache(mut self) -> Self {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "fe-ephemeral-{}-{ts}-{seq}",
            std::process::id()
        ));
        self.cache_dir = dir.clone();
        self.ephemeral_cache_dir = Some(dir);
        self
    }

    pub fn cache_dir(&self) -> &Path {
        &self.cache_dir
    }

    /// Reads a DEX member once and caches its decompressed bytes inside the session using a
    /// bounded 32-entry LRU cache so repeated clicks never re-inflate multi-MB DEX files and
    /// 33+ DEX APKs never suffer full-cache clear thrashing.
    pub(crate) fn get_dex_bytes(
        &self,
        member: &str,
    ) -> Result<(Arc<Vec<u8>>, Vec<Anomaly>), QueryError> {
        if let Ok(mut guard) = self.dex_cache.write()
            && let Some((tick, buf)) = guard.get_mut(member)
        {
            *tick = self.dex_cache_tick.fetch_add(1, Ordering::Relaxed);
            return Ok((Arc::clone(buf), Vec::new()));
        }
        let (arc, anoms) = if let Some((outer, inner)) = member.split_once('!')
            && self.archive.find_entry(member).is_none()
        {
            let nested = self.get_cached_plugin_archive(outer)?;
            let (cow, read_anoms) = nested.read_entry_by_name(inner, self.read_limits)?;
            (
                Arc::new(cow.into_owned()),
                read_anoms.iter().map(Anomaly::from).collect::<Vec<_>>(),
            )
        } else {
            let (cow, read_anoms) = self.archive.read_entry_by_name(member, self.read_limits)?;
            (
                Arc::new(cow.into_owned()),
                read_anoms.iter().map(Anomaly::from).collect::<Vec<_>>(),
            )
        };
        if let Ok(mut guard) = self.dex_cache.write() {
            // Bounded 32-entry LRU eviction: drop only the single least-recently-used DEX buffer.
            if !guard.contains_key(member)
                && guard.len() >= 32
                && let Some(oldest_key) = guard
                    .iter()
                    .min_by_key(|(_, (t, _))| *t)
                    .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest_key);
            }
            let seq = self.dex_cache_tick.fetch_add(1, Ordering::Relaxed);
            guard.insert(member.to_string(), (seq, Arc::clone(&arc)));
        }
        Ok((arc, anoms))
    }

    fn get_cached_plugin_archive(&self, outer_name: &str) -> Result<Arc<ApkArchive>, QueryError> {
        if let Ok(mut guard) = self.plugin_jar_cache.write()
            && let Some((tick, arc)) = guard.get_mut(outer_name)
        {
            *tick = self.dex_cache_tick.fetch_add(1, Ordering::Relaxed);
            return Ok(Arc::clone(arc));
        }
        let opened = Arc::new(self.archive.open_nested_archive(outer_name)?);
        if let Ok(mut guard) = self.plugin_jar_cache.write() {
            if !guard.contains_key(outer_name)
                && guard.len() >= 4
                && let Some(oldest_key) = guard
                    .iter()
                    .min_by_key(|(_, (t, _))| *t)
                    .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest_key);
            }
            let seq = self.dex_cache_tick.fetch_add(1, Ordering::Relaxed);
            guard.insert(outer_name.to_string(), (seq, Arc::clone(&opened)));
        }
        Ok(opened)
    }

    /// Builds the lightweight in-memory class-to-DEX index ONCE in parallel using Rayon.
    /// Automatically covers both root `classes*.dex` and embedded plugin DEXs (`assets/**/*.jar|apk|zip|dex`).
    pub(crate) fn ensure_fast_dex_index(&self) -> &CachedDexIndex {
        self.fast_index.get_or_init(|| {
            use rayon::prelude::*;

            let dex_entries = self.archive.all_dex_entries();
            if dex_entries.is_empty() {
                return CachedDexIndex {
                    dex_files: Vec::new(),
                    classes: Vec::new(),
                    by_name: HashMap::new(),
                    top_packages: Vec::new(),
                    anomalies: Vec::new(),
                    gaps: vec![CoverageGap {
                        location: "apk:dex".into(),
                        kind: "no_standard_dex_found".into(),
                        message: "APK contains no root classes*.dex entries; absence of classes does not imply absence of code".into(),
                        hint: "Check assets/ or lib/ for native loaders, split APKs, or packed DEX payloads".into(),
                    }],
                };
            }

            let per_dex: Vec<_> = dex_entries
                .par_iter()
                .map(|entry| {
                    let mut anoms = Vec::new();
                    let mut gaps = Vec::new();
                    let mut summary = None;
                    let mut rows = Vec::new();

                    match self.get_dex_bytes(&entry.name) {
                        Ok((bytes, read_anoms)) => {
                            anoms.extend(read_anoms);
                            match DexFile::parse(&bytes) {
                                Ok(dex) => {
                                    anoms.extend(
                                        dex.anomalies()
                                            .iter()
                                            .map(|a| Anomaly::from_dex(&entry.name, a)),
                                    );
                                    let h = dex.header();
                                    summary = Some(DexMemberSummary {
                                        member: entry.name.clone(),
                                        version: h.version.clone(),
                                        compressed_size: entry.compressed_size,
                                        uncompressed_size: entry.uncompressed_size,
                                        class_count: h.class_defs_size,
                                        method_id_count: h.method_ids_size,
                                        string_id_count: h.string_ids_size,
                                    });
                                    match dex.class_summaries() {
                                        Ok(list) => {
                                            rows.reserve(list.len());
                                            for c in list {
                                                rows.push(FastClassEntry {
                                                    dex: entry.name.clone(),
                                                    class_def_idx: c.class_def_index,
                                                    item: ClassListItem {
                                                        canonical_id: c.canonical_id,
                                                        name: c.name,
                                                        dex: entry.name.clone(),
                                                        super_class: c.super_class,
                                                        interfaces: c.interfaces,
                                                        access_flags: c.access_flags,
                                                        interface_count: c.interface_count,
                                                        source_file: c.source_file,
                                                    },
                                                });
                                            }
                                        }
                                        Err(err) => gaps.push(CoverageGap {
                                            location: format!("file:{}", entry.name),
                                            kind: "dex_class_scan_failed".into(),
                                            message: format!(
                                                "failed iterating classes in {}: {err}",
                                                entry.name
                                            ),
                                            hint: "Some classes in this DEX may be missing".into(),
                                        }),
                                    }
                                }
                                Err(err) => gaps.push(CoverageGap {
                                    location: format!("file:{}", entry.name),
                                    kind: "dex_parse_failed".into(),
                                    message: format!("failed to parse {}: {err}", entry.name),
                                    hint: "DEX may be corrupted or unsupported".into(),
                                }),
                            }
                        }
                        Err(err) => gaps.push(CoverageGap {
                            location: format!("file:{}", entry.name),
                            kind: "dex_read_failed".into(),
                            message: format!("failed to read {}: {err}", entry.name),
                            hint: "Entry may be encrypted, truncated, or exceed safety budget"
                                .into(),
                        }),
                    }
                    (summary, rows, anoms, gaps)
                })
                .collect();

            let mut dex_files = Vec::new();
            let mut classes = Vec::new();
            let mut anomalies = Vec::new();
            let mut gaps = Vec::new();
            let mut pkg_counts: BTreeMap<String, usize> = BTreeMap::new();

            for (summary, rows, anoms, g) in per_dex {
                if let Some(s) = summary {
                    dex_files.push(s);
                }
                for r in rows {
                    let prefix = package_bucket_prefix(&r.item.name);
                    *pkg_counts.entry(prefix).or_insert(0) += 1;
                    classes.push(r);
                }
                anomalies.extend(anoms);
                gaps.extend(g);
            }

            let mut by_name = HashMap::with_capacity(classes.len());
            for (idx, entry) in classes.iter().enumerate() {
                by_name.entry(entry.item.name.clone()).or_insert(idx);
            }

            let mut top_packages: Vec<PackageBucket> = pkg_counts
                .into_iter()
                .map(|(package, class_count)| PackageBucket {
                    package,
                    class_count,
                })
                .collect();
            top_packages.sort_by(|a, b| {
                b.class_count
                    .cmp(&a.class_count)
                    .then_with(|| a.package.cmp(&b.package))
            });
            top_packages.truncate(15);

            CachedDexIndex {
                dex_files,
                classes,
                by_name,
                top_packages,
                anomalies,
                gaps,
            }
        })
    }

    /// Returns whether the heavy SQLite XRef + FTS5 index is already built for this APK
    /// WITHOUT creating any workspace directory or empty SQLite files on disk.
    pub fn is_persistent_index_ready(&self) -> bool {
        workspace_db::WorkspaceDb::open_existing(&self.cache_dir, self.archive.sha256())
            .ok()
            .flatten()
            .and_then(|db| db.is_indexed(self.archive.sha256()).ok())
            .unwrap_or(false)
    }

    /// Explicitly builds (or verifies cached) SQLite Tier 1 XRef + FTS5 index, returning
    /// compact build stats for GUI progress dialogs and CLI/API warmup.
    pub fn build_index(&self) -> Result<ResponseEnvelope<IndexBuildStats>, QueryError> {
        let full = std::env::var("FE_FULL_INDEX")
            .ok()
            .is_some_and(|v| matches!(v.as_str(), "1" | "true" | "yes"));
        self.build_index_with_mode(full)
    }

    pub fn build_index_with_mode(
        &self,
        full_mode: bool,
    ) -> Result<ResponseEnvelope<IndexBuildStats>, QueryError> {
        let started = Instant::now();
        let mut anomalies = self.base_anomalies();
        let (db, cache_hit, idx_anoms, coverage_gaps) = self.ensure_indexed_with_mode(full_mode)?;
        anomalies.extend(idx_anoms);
        let index_mode = db
            .index_mode()
            .unwrap_or_else(|| if full_mode { "full" } else { "lean" }.to_string());
        let dex_count = self.archive.all_dex_entries().len();
        let class_count = db
            .indexed_class_count()
            .unwrap_or_else(|| self.ensure_fast_dex_index().classes.len());
        let index_path = self
            .cache_dir
            .join(self.archive.sha256())
            .join("index.db");
        let index_bytes = std::fs::metadata(&index_path).map(|m| m.len()).unwrap_or(0);
        Ok(ResponseEnvelope {
            schema_version: SCHEMA_VERSION,
            command: "build_index".into(),
            apk_sha256: self.archive.sha256().to_string(),
            partial: false,
            next_cursor: None,
            full_result_path: None,
            data: IndexBuildStats {
                indexed: true,
                index_mode,
                index_bytes,
                class_count,
                dex_count,
            },
            anomalies,
            coverage_gaps,
            stats: QueryStats {
                elapsed_ms: started.elapsed().as_millis() as u64,
                cache_hit,
            },
        })
    }

    /// O(1) lookup of `(dex_member, class_def_idx)` for any class selector.
    pub(crate) fn locate_class(&self, selector: &str) -> Option<(String, u32)> {
        let norm = normalize_selector_dotted(selector);
        let idx = self.ensure_fast_dex_index();
        idx.by_name.get(&norm).map(|&i| {
            let e = &idx.classes[i];
            (e.dex.clone(), e.class_def_idx)
        })
    }

    pub(crate) fn get_cached_arsc(&self) -> &CachedArsc {
        self.arsc_cache.get_or_init(|| {
            let mut anomalies = Vec::new();
            let mut gaps = Vec::new();
            let table = self
                .load_arsc_internal(&mut anomalies, &mut gaps)
                .map(Arc::new);
            CachedArsc {
                table,
                anomalies,
                gaps,
            }
        })
    }

    pub fn sha256(&self) -> &str {
        self.archive.sha256()
    }

    pub(crate) fn base_anomalies(&self) -> Vec<Anomaly> {
        self.archive.anomalies().iter().map(Anomaly::from).collect()
    }

    /// Level 0 (~500-token) progressive disclosure summary of the APK.
    pub fn inspect(&self) -> ResponseEnvelope<InspectSummary> {
        let started = Instant::now();
        let cache_hit = self.fast_index.get().is_some();
        let mut anomalies = self.base_anomalies();
        let mut coverage_gaps = Vec::new();

        let arsc_cached = self.get_cached_arsc();
        anomalies.extend(arsc_cached.anomalies.iter().cloned());
        coverage_gaps.extend(arsc_cached.gaps.iter().cloned());
        let res_table = arsc_cached.table.as_deref();

        let manifest = self
            .load_manifest_internal(&mut anomalies, &mut coverage_gaps)
            .map(|(info, _)| {
                let resolved_label = info
                    .application
                    .label
                    .as_deref()
                    .and_then(|l| resolve_ref_label(l, res_table))
                    .or(info.application.label);
                ManifestSummary {
                    package: info.package,
                    version_code: info.version_code,
                    version_name: info.version_name,
                    min_sdk: info.min_sdk,
                    target_sdk: info.target_sdk,
                    app_name: resolved_label,
                    application_class: info.application.class_name,
                    debuggable: info.application.debuggable,
                    uses_cleartext_traffic: info.application.uses_cleartext_traffic,
                    permission_count: info.permissions.len(),
                    component_summary: info.component_summary,
                    deep_link_count: info.deep_links.len(),
                }
            });

        let fast = self.ensure_fast_dex_index();
        anomalies.extend(fast.anomalies.iter().cloned());
        coverage_gaps.extend(fast.gaps.iter().cloned());

        let mut native_libs_by_abi: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for lib in self.archive.native_lib_entries() {
            if let Some(rest) = lib.name.strip_prefix("lib/")
                && let Some((abi, fname)) = rest.split_once('/')
            {
                native_libs_by_abi
                    .entry(abi.to_string())
                    .or_default()
                    .push(fname.to_string());
            }
        }

        let embedded_plugins = self.archive.embedded_plugins().to_vec();
        let plugin_dex_count = self.archive.plugin_dex_entries().len();
        anomalies.extend(self.archive.plugin_anomalies().iter().map(Anomaly::from));
        for p in &embedded_plugins {
            if let Some(ref reason) = p.skipped_reason {
                coverage_gaps.push(CoverageGap {
                    location: format!("file:{}", p.path),
                    kind: "embedded_plugin_skipped".into(),
                    message: format!("embedded plugin {} could not be mounted: {reason}", p.path),
                    hint: "Inspect the nested plugin file separately or raise budget if needed".into(),
                });
            }
        }

        let sha = self.archive.sha256().to_string();
        let canonical_apk_id = format!("apk:{}", &sha[..16]);

        ResponseEnvelope {
            schema_version: SCHEMA_VERSION,
            command: "inspect".into(),
            apk_sha256: sha,
            partial: false,
            next_cursor: None,
            full_result_path: None,
            data: InspectSummary {
                canonical_apk_id,
                file_size: self.archive.file_size(),
                entry_count: self.archive.entries().len(),
                has_apk_sig_block: self.archive.has_apk_sig_block(),
                manifest,
                dex_files: fast.dex_files.clone(),
                total_class_count: fast.classes.len(),
                native_libs_by_abi,
                top_packages: fast.top_packages.clone(),
                plugin_dex_count,
                embedded_plugins,
            },
            anomalies,
            coverage_gaps,
            stats: QueryStats {
                elapsed_ms: started.elapsed().as_millis() as u64,
                cache_hit,
            },
        }
    }

    pub fn manifest(
        &self,
        view: ManifestView,
    ) -> Result<ResponseEnvelope<ManifestData>, QueryError> {
        let started = Instant::now();
        let mut anomalies = self.base_anomalies();
        let mut coverage_gaps = Vec::new();

        let Some((info, doc)) = self.load_manifest_internal(&mut anomalies, &mut coverage_gaps)
        else {
            return Err(QueryError::NotFound(
                "AndroidManifest.xml missing or unreadable".into(),
            ));
        };

        let data = match view {
            ManifestView::Full => ManifestData::Full(Box::new(info)),
            ManifestView::Components => ManifestData::Components {
                package: info.package,
                component_summary: info.component_summary,
                components: info.components,
            },
            ManifestView::ComponentsCompact => {
                let mut dl_counts: HashMap<&str, usize> = HashMap::new();
                for dl in &info.deep_links {
                    *dl_counts.entry(dl.component.as_str()).or_insert(0) += 1;
                }
                let compact: Vec<CompactComponentInfo> = info
                    .components
                    .iter()
                    .map(|c| CompactComponentInfo {
                        kind: c.kind.clone(),
                        name: c.name.clone(),
                        exported: c.effective_exported,
                        default_exported: c.default_exported,
                        enabled: c.enabled,
                        permission: c.permission.clone(),
                        authorities: c.authorities.clone(),
                        intent_filter_count: c.intent_filters.len(),
                        deep_link_count: dl_counts.get(c.name.as_str()).copied().unwrap_or(0),
                    })
                    .collect();
                ManifestData::ComponentsCompact {
                    package: info.package,
                    component_summary: info.component_summary,
                    components: compact,
                }
            }
            ManifestView::DeepLinks => ManifestData::DeepLinks {
                package: info.package,
                deep_links: info.deep_links,
            },
            ManifestView::Xml => {
                let arsc = self.get_cached_arsc();
                let xml = render_xml_with_resolver(&doc, |id| {
                    arsc.table.as_deref().and_then(|t| t.resolve_xml_value(id))
                });
                ManifestData::Xml { xml }
            }
        };

        Ok(ResponseEnvelope {
            schema_version: SCHEMA_VERSION,
            command: "manifest".into(),
            apk_sha256: self.archive.sha256().to_string(),
            partial: false,
            next_cursor: None,
            full_result_path: None,
            data,
            anomalies,
            coverage_gaps,
            stats: QueryStats {
                elapsed_ms: started.elapsed().as_millis() as u64,
                cache_hit: false,
            },
        })
    }

    /// Inspects APK Signature Scheme v1/v2/v3/v3.1, X.509 certificates, and chunked content digests.
    pub fn signatures(&self) -> ResponseEnvelope<SignatureReport> {
        let started = Instant::now();
        let mut anomalies = self.base_anomalies();
        let mut coverage_gaps = Vec::new();

        let report = self.archive.inspect_signatures();
        anomalies.extend(report.anomalies.iter().map(Anomaly::from));
        if report.schemes_present.is_empty() {
            coverage_gaps.push(CoverageGap {
                location: "apk:signatures".into(),
                kind: "unsigned_apk".into(),
                message: "no v1, v2, v3, or v3.1 APK signature scheme found".into(),
                hint: "APK appears unsigned or uses an unrecognized external signature format"
                    .into(),
            });
        }

        ResponseEnvelope {
            schema_version: SCHEMA_VERSION,
            command: "sign".into(),
            apk_sha256: self.archive.sha256().to_string(),
            partial: false,
            next_cursor: None,
            full_result_path: None,
            data: report,
            anomalies,
            coverage_gaps,
            stats: QueryStats {
                elapsed_ms: started.elapsed().as_millis() as u64,
                cache_hit: false,
            },
        }
    }

    /// Queries `resources.arsc` entries (by ID, type, or search substring) or decodes binary XML
    /// resources like `res/xml/network_security_config.xml`.
    pub fn resources(
        &self,
        query: ResourceQuery,
    ) -> Result<ResponseEnvelope<ResourceResponse>, QueryError> {
        let started = Instant::now();
        let mut anomalies = self.base_anomalies();
        let mut coverage_gaps = Vec::new();

        if let Some(file_path) = query.file {
            let (raw, read_anoms) = self.archive.read_entry_by_name(
                &file_path,
                ReadLimits {
                    max_uncompressed_bytes: 16 * 1024 * 1024,
                    max_compression_ratio: 1000,
                },
            )?;
            anomalies.extend(read_anoms.iter().map(Anomaly::from));

            let is_xml_file = file_path.to_ascii_lowercase().ends_with(".xml");
            let data = if (raw.len() >= 2 && u16::from_le_bytes([raw[0], raw[1]]) == 0x0003)
                || (is_xml_file && !raw.is_empty() && !raw.starts_with(b"<"))
            {
                let doc = decode_any_android_xml(&raw).map_err(|e| {
                    QueryError::Internal(format!("failed decoding binary XML '{file_path}': {e}"))
                })?;
                anomalies.extend(doc.anomalies.iter().map(Anomaly::from));
                let arsc = self.get_cached_arsc();
                let xml = render_xml_with_resolver(&doc, |id| {
                    arsc.table.as_deref().and_then(|t| t.resolve_xml_ref(id))
                });
                ResourceResponse::FileXml {
                    file: file_path,
                    xml,
                }
            } else if let Some(bin) = binary_preview::inspect_media_or_binary(&file_path, &raw) {
                bin
            } else {
                const MAX_TEXT_PREVIEW: usize = 512 * 1024;
                let preview = if raw.len() > MAX_TEXT_PREVIEW {
                    format!(
                        "{}\n\n/* ... 文件较大（共 {} 字节），已截断显示前 512 KiB ... */",
                        String::from_utf8_lossy(&raw[..MAX_TEXT_PREVIEW]),
                        raw.len()
                    )
                } else {
                    String::from_utf8_lossy(&raw).into_owned()
                };
                ResourceResponse::FileText {
                    file: file_path,
                    content: preview,
                }
            };

            return Ok(ResponseEnvelope {
                schema_version: SCHEMA_VERSION,
                command: "res".into(),
                apk_sha256: self.archive.sha256().to_string(),
                partial: false,
                next_cursor: None,
                full_result_path: None,
                data,
                anomalies,
                coverage_gaps,
                stats: QueryStats {
                    elapsed_ms: started.elapsed().as_millis() as u64,
                    cache_hit: false,
                },
            });
        }

        if let Some(res_id) = query.res_id {
            let fw = android_framework_db::format_framework_ref(res_id);
            let cached = self.get_cached_arsc();
            anomalies.extend(cached.anomalies.iter().cloned());
            coverage_gaps.extend(cached.gaps.iter().cloned());
            let entry = cached.table.as_ref().and_then(|t| t.get(res_id).cloned());
            if entry.is_none() && fw.is_none() {
                return Err(QueryError::NotFound(format!(
                    "resource 0x{res_id:08x} not found in resources.arsc or AOSP framework table"
                )));
            }
            // If this resource ID points to an `.xml` file inside the APK (e.g. obfuscated
            // `res/MTn.xml` or `res/xml/file_paths.xml`), auto-decode a bounded XML preview so
            // callers don't need a second `fe res -f <path>` round-trip.
            let mut decoded_file_path: Option<String> = None;
            let mut decoded_xml: Option<String> = None;
            if let Some(ref item) = entry {
                let candidate_xml = item
                    .values
                    .iter()
                    .filter(|v| {
                        let p = v.display.trim();
                        p.to_ascii_lowercase().ends_with(".xml")
                            && self.archive.find_entry(p).is_some()
                    })
                    .min_by_key(|v| if v.config == "default" { 0u8 } else { 1u8 })
                    .map(|v| v.display.trim().to_string());
                if let Some(xml_path) = candidate_xml
                    && let Ok((raw, read_anoms)) = self.archive.read_entry_by_name(
                        &xml_path,
                        ReadLimits {
                            max_uncompressed_bytes: 4 * 1024 * 1024,
                            max_compression_ratio: 1000,
                        },
                    )
                {
                    anomalies.extend(read_anoms.iter().map(Anomaly::from));
                    let rendered = if (raw.len() >= 2
                        && u16::from_le_bytes([raw[0], raw[1]]) == 0x0003)
                        || (!raw.is_empty() && !raw.starts_with(b"<"))
                    {
                        decode_any_android_xml(&raw).ok().map(|doc| {
                            anomalies.extend(doc.anomalies.iter().map(Anomaly::from));
                            render_xml_with_resolver(&doc, |id| {
                                cached.table.as_deref().and_then(|t| t.resolve_xml_ref(id))
                            })
                        })
                    } else {
                        Some(String::from_utf8_lossy(&raw).into_owned())
                    };
                    if let Some(xml_full) = rendered {
                        const MAX_INLINE_XML_BYTES: usize = 64 * 1024;
                        let xml_preview = if xml_full.len() > MAX_INLINE_XML_BYTES {
                            let mut cut = MAX_INLINE_XML_BYTES;
                            while cut > 0 && !xml_full.is_char_boundary(cut) {
                                cut -= 1;
                            }
                            format!(
                                "{}\n<!-- ... truncated ({} bytes total); run `fe res <apk> -f {}` for full XML -->\n",
                                &xml_full[..cut],
                                xml_full.len(),
                                xml_path
                            )
                        } else {
                            xml_full
                        };
                        decoded_file_path = Some(xml_path);
                        decoded_xml = Some(xml_preview);
                    }
                }
            }
            return Ok(ResponseEnvelope {
                schema_version: SCHEMA_VERSION,
                command: "res".into(),
                apk_sha256: self.archive.sha256().to_string(),
                partial: false,
                next_cursor: None,
                full_result_path: None,
                data: ResourceResponse::ById {
                    entry,
                    framework_ref: fw,
                    decoded_file_path,
                    decoded_xml,
                },
                anomalies,
                coverage_gaps,
                stats: QueryStats {
                    elapsed_ms: started.elapsed().as_millis() as u64,
                    cache_hit: true,
                },
            });
        }

        let cached = self.get_cached_arsc();
        anomalies.extend(cached.anomalies.iter().cloned());
        coverage_gaps.extend(cached.gaps.iter().cloned());
        let Some(table) = cached.table.as_deref() else {
            return Err(QueryError::NotFound(
                "resources.arsc missing or unreadable".into(),
            ));
        };

        let limit = if query.limit == 0 {
            200
        } else {
            query.limit.min(5000)
        };
        let q = query.search.as_deref().unwrap_or("");
        let items: Vec<ResourceEntry> = table
            .search(q, query.res_type.as_deref(), limit)
            .into_iter()
            .cloned()
            .collect();
        let total_entries = table.entries.len();
        let partial = items.len() == limit && total_entries > items.len();

        Ok(ResponseEnvelope {
            schema_version: SCHEMA_VERSION,
            command: "res".into(),
            apk_sha256: self.archive.sha256().to_string(),
            partial,
            next_cursor: None,
            full_result_path: None,
            data: ResourceResponse::Summary {
                packages: table.packages.clone(),
                total_entries,
                items,
            },
            anomalies,
            coverage_gaps,
            stats: QueryStats {
                elapsed_ms: started.elapsed().as_millis() as u64,
                cache_hit: true,
            },
        })
    }

    pub fn load_resource_table(&self) -> Option<ResourceTable> {
        let mut anomalies = Vec::new();
        let mut gaps = Vec::new();
        self.load_arsc_internal(&mut anomalies, &mut gaps)
    }

    pub(crate) fn load_arsc_internal(
        &self,
        anomalies: &mut Vec<Anomaly>,
        coverage_gaps: &mut Vec<CoverageGap>,
    ) -> Option<ResourceTable> {
        let (entry, is_proto) = if let Some(e) = self.archive.find_entry("resources.arsc") {
            (e, false)
        } else {
            let e = self.archive.find_entry("resources.pb")?;
            (e, true)
        };
        let limits = ReadLimits {
            max_uncompressed_bytes: 128 * 1024 * 1024,
            max_compression_ratio: 1000,
        };
        let (raw, read_anoms) = match self.archive.read_entry(entry, limits) {
            Ok(v) => v,
            Err(err) => {
                coverage_gaps.push(CoverageGap {
                    location: format!("file:{}", entry.name),
                    kind: "arsc_unreadable".into(),
                    message: format!("failed to read {}: {err}", entry.name),
                    hint: "Resource ID resolution will be unavailable for this archive".into(),
                });
                return None;
            }
        };
        anomalies.extend(read_anoms.iter().map(Anomaly::from));
        let parsed = if is_proto {
            decode_proto_arsc(&raw)
        } else {
            decode_arsc(&raw)
        };
        match parsed {
            Ok(table) => {
                anomalies.extend(table.anomalies.iter().map(Anomaly::from));
                Some(table)
            }
            Err(err) => {
                coverage_gaps.push(CoverageGap {
                    location: format!("file:{}", entry.name),
                    kind: "arsc_parse_failed".into(),
                    message: format!("failed to decode {}: {err}", entry.name),
                    hint: "Archive resource table may be corrupted or use an unrecognized variant"
                        .into(),
                });
                None
            }
        }
    }

    pub(crate) fn load_manifest_internal(
        &self,
        anomalies: &mut Vec<Anomaly>,
        coverage_gaps: &mut Vec<CoverageGap>,
    ) -> Option<(ManifestInfo, axml_arsc::AxmlDocument)> {
        if self.archive.container_kind() == "dex"
            || (self.archive.container_kind() == "dex_dir"
                && !self
                    .archive
                    .entries()
                    .iter()
                    .any(|e| e.name == "AndroidManifest.xml"))
        {
            return None;
        }
        let manifest_limits = ReadLimits {
            max_uncompressed_bytes: 16 * 1024 * 1024,
            max_compression_ratio: 1000,
        };
        let (raw, read_anoms) = match self
            .archive
            .read_entry_by_name("AndroidManifest.xml", manifest_limits)
        {
            Ok(v) => v,
            Err(err) => {
                coverage_gaps.push(CoverageGap {
                    location: "file:AndroidManifest.xml".into(),
                    kind: "manifest_unreadable".into(),
                    message: format!("failed to read AndroidManifest.xml: {err}"),
                    hint: "Archive may be missing manifest or use unsupported compression".into(),
                });
                return None;
            }
        };
        anomalies.extend(read_anoms.iter().map(Anomaly::from));

        match decode_any_android_xml(&raw) {
            Ok(doc) => {
                anomalies.extend(doc.anomalies.iter().map(Anomaly::from));
                let info = extract_manifest(&doc);
                Some((info, doc))
            }
            Err(err) => {
                coverage_gaps.push(CoverageGap {
                    location: "file:AndroidManifest.xml".into(),
                    kind: "manifest_parse_failed".into(),
                    message: format!("failed to decode AndroidManifest.xml: {err}"),
                    hint: "Manifest may be severely truncated or encrypted".into(),
                });
                None
            }
        }
    }
}

/// Returns `(ttl_days, max_mb)` cache retention policy (defaults: 14 days idle TTL, 2048 MB LRU cap),
/// overridable via `FE_CACHE_TTL_DAYS` and `FE_CACHE_MAX_MB`.
pub fn configured_cache_policy() -> (u64, u64) {
    let ttl_days = std::env::var("FE_CACHE_TTL_DAYS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(DEFAULT_CACHE_TTL_DAYS);
    let max_mb = std::env::var("FE_CACHE_MAX_MB")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(DEFAULT_CACHE_MAX_MB);
    (ttl_days, max_mb)
}

/// Lists all cached APK workspaces under `cache_dir` (or default cache dir) with exact index sizes,
/// package/app metadata, last-accessed timestamps, and annotation counts.
pub fn list_cache(cache_dir: Option<&Path>) -> CacheSummary {
    let root = cache_dir
        .map(Path::to_path_buf)
        .unwrap_or_else(default_cache_dir);
    let (ttl_days, max_mb) = configured_cache_policy();
    workspace_db::list_cached_workspaces(&root, ttl_days, max_mb)
}

/// Prunes expired (>= `ttl_days` unused, default 14d) and over-quota (`max_mb`, default 2048 MB)
/// APK indexes + empty ghost directories while preserving all user `annotations.db` files.
pub fn prune_cache(
    cache_dir: Option<&Path>,
    ttl_days: Option<u64>,
    max_mb: Option<u64>,
) -> CachePruneReport {
    let root = cache_dir
        .map(Path::to_path_buf)
        .unwrap_or_else(default_cache_dir);
    let (def_ttl, def_max) = configured_cache_policy();
    workspace_db::prune_cached_workspaces(
        &root,
        ttl_days.unwrap_or(def_ttl),
        max_mb.unwrap_or(def_max),
        None,
    )
}

/// Deletes cached `index.db` files for specific APK targets (SHA-256 prefix, package name, or
/// APK path) or all workspaces. Preserves user `annotations.db` unless `delete_notes` is true.
pub fn clear_cache(
    cache_dir: Option<&Path>,
    targets: &[String],
    clear_all: bool,
    delete_notes: bool,
) -> CachePruneReport {
    let root = cache_dir
        .map(Path::to_path_buf)
        .unwrap_or_else(default_cache_dir);
    // Resolve any target that points to an existing local APK file into its SHA-256 hash.
    let resolved_targets: Vec<String> = targets
        .iter()
        .map(|t| {
            let p = Path::new(t);
            if p.is_file()
                && let Ok(arch) = ApkArchive::open(p)
            {
                return arch.sha256().to_string();
            }
            t.clone()
        })
        .collect();
    workspace_db::clear_cached_workspaces(&root, &resolved_targets, clear_all, delete_notes)
}

pub fn default_cache_dir() -> PathBuf {
    if let Ok(env_dir) = std::env::var("FE_CACHE_DIR")
        && !env_dir.trim().is_empty()
    {
        return PathBuf::from(env_dir);
    }
    #[cfg(windows)]
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA")
        && !local_app_data.trim().is_empty()
    {
        let preferred = PathBuf::from(local_app_data).join("FE").join("workspaces");
        if std::fs::create_dir_all(&preferred).is_ok() {
            return preferred;
        }
    }
    if let Ok(home) = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE"))
        && !home.trim().is_empty()
    {
        let preferred = PathBuf::from(home)
            .join(".cache")
            .join("fe")
            .join("workspaces");
        if std::fs::create_dir_all(&preferred).is_ok() {
            return preferred;
        }
    }
    std::env::temp_dir().join("fe-workspaces")
}

pub fn parse_class_or_method_selector(selector: &str) -> (String, Option<String>) {
    let s = selector
        .trim()
        .strip_prefix("method:")
        .or_else(|| selector.trim().strip_prefix("class:"))
        .unwrap_or(selector.trim());
    if let Some((cls, rest)) = s.split_once('#') {
        let method_name = rest.split('(').next().unwrap_or(rest).to_string();
        (cls.to_string(), Some(method_name))
    } else {
        (s.to_string(), None)
    }
}

pub(crate) fn normalize_selector_dotted(selector: &str) -> String {
    let s = selector
        .trim()
        .strip_prefix("class:")
        .or_else(|| selector.trim().strip_prefix("method:"))
        .unwrap_or(selector.trim());
    let cls = s.split('#').next().unwrap_or(s);
    if cls.starts_with('L') && cls.ends_with(';') && cls.len() > 2 {
        cls[1..cls.len() - 1].replace('/', ".")
    } else {
        cls.replace('/', ".")
    }
}

pub(crate) fn resolve_ref_label(label: &str, table: Option<&ResourceTable>) -> Option<String> {
    let hex = label.strip_prefix("@0x")?;
    let id = u32::from_str_radix(hex, 16).ok()?;
    table?.resolve_preferred_string(id)
}

pub(crate) fn matches_package_prefix(class_name: &str, prefix: &str) -> bool {
    let p = prefix.trim_end_matches('.');
    if p.is_empty() {
        return false;
    }
    class_name == p
        || (class_name.len() > p.len()
            && class_name.starts_with(p)
            && class_name.as_bytes()[p.len()] == b'.')
}

pub(crate) fn matches_any_package_prefix(class_name: &str, prefixes: &[String]) -> bool {
    prefixes.iter().any(|p| matches_package_prefix(class_name, p))
}

fn is_generic_second_segment(seg: &str) -> bool {
    matches!(
        seg,
        "android"
            | "google"
            | "example"
            | "app"
            | "apps"
            | "demo"
            | "test"
            | "tests"
            | "client"
            | "mobile"
            | "apache"
            | "github"
            | "sf"
            | "json"
            | "common"
            | "core"
            | "base"
            | "util"
            | "utils"
            | "sdk"
            | "lib"
            | "cn"
            | "com"
            | "uk"
            | "jp"
            | "tw"
            | "hk"
            | "co"
            | "org"
            | "net"
    )
}

fn is_flavor_or_generic_subpkg(seg: &str) -> bool {
    matches!(
        seg,
        "app"
            | "apps"
            | "android"
            | "client"
            | "mobile"
            | "lite"
            | "hd"
            | "pro"
            | "plus"
            | "beta"
            | "alpha"
            | "dev"
            | "debug"
            | "global"
            | "intl"
            | "gp"
            | "play"
            | "china"
            | "cn"
            | "blue"
            | "red"
            | "green"
            | "mini"
            | "pad"
            | "tv"
            | "car"
            | "watch"
            | "release"
            | "official"
            | "ui"
            | "activity"
            | "view"
            | "main"
            | "core"
            | "base"
            | "common"
            | "comm"
            | "splash"
            | "launch"
            | "home"
            | "entry"
            | "shell"
            | "module"
            | "feature"
            | "lib"
            | "impl"
            | "sdk"
            | "web"
            | "webview"
            | "router"
            | "provider"
            | "service"
            | "receiver"
            | "widget"
            | "util"
            | "utils"
            | "helper"
            | "manager"
            | "delegate"
            | "foundation"
            | "framework"
            | "biz"
            | "business"
    )
}

fn is_known_third_party_pkg(pkg: &str, manifest_vendor_root: Option<&str>) -> bool {
    if let Some(root) = manifest_vendor_root
        && matches_package_prefix(pkg, root)
    {
        return false;
    }
    const THIRD_PARTY: &[&str] = &[
        "android",
        "androidx",
        "com.android",
        "com.google",
        "com.huawei",
        "com.xiaomi",
        "com.heytap",
        "com.oppo",
        "com.vivo",
        "com.meizu",
        "com.honor",
        "com.tencent.tauth",
        "com.tencent.connect",
        "com.tencent.mm",
        "com.tencent.midas",
        "com.tencent.smtt",
        "com.tencent.bugly",
        "com.tencent.tpns",
        "com.tencent.android",
        "com.sina.weibo",
        "com.alipay",
        "com.taobao",
        "com.umeng",
        "cn.jpush",
        "cn.jiguang",
        "com.igexin",
        "com.getui",
        "com.facebook",
        "com.bytedance.sdk",
        "com.qq.e",
        "com.kwad",
        "com.mbridge",
        "com.unity3d",
        "io.flutter",
        "com.secneo",
        "com.stub",
        "com.qihoo",
        "com.bangcle",
        "com.ijiami",
        "com.wrapper",
        "s.h.e.l.l",
        "com.fort.andJni",
        "kotlin",
        "kotlinx",
        "okhttp3",
        "retrofit2",
        "com.squareup",
        "com.bumptech",
        "com.airbnb",
        "com.sensorsdata",
        "com.growingio",
        "com.appsflyer",
        "com.adjust",
        "com.firebase",
        "org.chromium",
        "com.amap",
        "com.baidu.location",
        "com.baidu.mapapi",
        "com.baidu.mobstat",
        "com.qiyukf",
        "com.meiqia",
    ];
    THIRD_PARTY.iter().any(|p| matches_package_prefix(pkg, p))
}

fn component_pkg_root(class_name: &str) -> Option<String> {
    let (pkg, _) = class_name.rsplit_once('.')?;
    let segs: Vec<&str> = pkg.split('.').filter(|s| !s.is_empty()).collect();
    if segs.len() < 2 {
        return None;
    }
    if segs.len() == 2 {
        return Some(format!("{}.{}", segs[0], segs[1]));
    }
    // Country-code / multi-level TLDs (e.g. `com.cn.vendor`, `co.jp.vendor`): keep 3 segments.
    if segs[0].len() == 2 && segs[1].len() == 2 || matches!(segs[1], "com" | "cn" | "co" | "org" | "net") {
        return Some(format!("{}.{}.{}", segs[0], segs[1], segs[2]));
    }
    // If 3rd segment is a generic architectural/flavor subpackage (e.g. `com.vendor.app.comm`),
    // promote to the 2-segment vendor root (`com.vendor`) unless 2nd segment itself is generic.
    if !is_generic_second_segment(segs[1])
        && segs[1].len() >= 3
        && is_flavor_or_generic_subpkg(segs[2])
    {
        return Some(format!("{}.{}", segs[0], segs[1]));
    }
    Some(format!("{}.{}.{}", segs[0], segs[1], segs[2]))
}

/// Resolves all first-party primary package prefixes for an Android app from its Manifest.
///
/// Modern multi-module/multi-flavor Android APKs frequently use a channel-specific
/// `applicationId` (e.g., `com.vendor.app.flavor`) while placing core application code under
/// a sibling vendor prefix (`com.vendor.*`) or a distinct legacy package declared on
/// `<application android:name>` / launcher `<activity>` components. This resolver combines:
/// 1. `manifest.package` (and its 2-segment vendor root when multi-flavor or multi-module),
/// 2. `<application android:name>` package root,
/// 3. Launcher (`MAIN`/`LAUNCHER`) and non-SDK exported `<activity>`/`<provider>` package roots.
///
/// Redundant narrower prefixes already covered by a broader root are removed.
pub fn resolve_primary_packages_from_manifest(manifest: &ManifestInfo) -> Vec<String> {
    let mut raw: Vec<String> = Vec::new();
    let pkg = manifest.package.trim();
    let pkg_segs: Vec<&str> = pkg.split('.').filter(|s| !s.is_empty()).collect();

    let vendor_root_2: Option<String> = if pkg_segs.len() >= 3
        && pkg_segs[1].len() >= 3
        && !is_generic_second_segment(pkg_segs[1])
    {
        Some(format!("{}.{}", pkg_segs[0], pkg_segs[1]))
    } else {
        None
    };

    // Check whether any manifest component lives under the same 2-segment vendor root
    // in a sibling 3rd-level module (proving `seg0.seg1` is a shared multi-module prefix).
    let has_sibling_vendor_module = vendor_root_2.as_deref().is_some_and(|root2| {
        let mut iter = manifest
            .application
            .class_name
            .iter()
            .chain(manifest.components.iter().map(|c| &c.name));
        iter.any(|cls| matches_package_prefix(cls, root2) && !matches_package_prefix(cls, pkg))
    });

    if !pkg.is_empty() {
        let promote_vendor_root = vendor_root_2.is_some()
            && (pkg_segs.len() >= 4
                || (pkg_segs.len() == 3 && is_flavor_or_generic_subpkg(pkg_segs[2]))
                || has_sibling_vendor_module);
        if promote_vendor_root
            && let Some(ref root2) = vendor_root_2
        {
            raw.push(root2.clone());
        }
        raw.push(pkg.to_string());
    }

    let push_comp_pkg = |cls: &str, out: &mut Vec<String>| {
        if let Some(root) = component_pkg_root(cls)
            && !is_known_third_party_pkg(&root, vendor_root_2.as_deref())
            && !out.contains(&root)
        {
            out.push(root);
        }
    };

    // 1. <application android:name>
    if let Some(ref app_cls) = manifest.application.class_name {
        push_comp_pkg(app_cls, &mut raw);
    }

    // 2. Launcher (MAIN/LAUNCHER) activities
    for comp in &manifest.components {
        if comp.kind == "activity"
            && comp.intent_filters.iter().any(|f| {
                f.actions.iter().any(|a| a == "android.intent.action.MAIN")
                    || f.categories
                        .iter()
                        .any(|c| c == "android.intent.category.LAUNCHER")
            })
        {
            push_comp_pkg(&comp.name, &mut raw);
        }
    }

    // 3. Frequency-ranked non-SDK component packages (preferring exported activities/providers)
    let mut freq: HashMap<String, usize> = HashMap::new();
    for comp in &manifest.components {
        if let Some(root) = component_pkg_root(&comp.name)
            && !is_known_third_party_pkg(&root, vendor_root_2.as_deref())
        {
            let weight = if comp.effective_exported && matches!(comp.kind.as_str(), "activity" | "provider") {
                3
            } else if comp.kind == "activity" {
                2
            } else {
                1
            };
            *freq.entry(root).or_insert(0) += weight;
        }
    }
    let mut ranked: Vec<(String, usize)> = freq.into_iter().collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    for (root, score) in ranked {
        // Include dominant component packages (score >= 4, or >= 2 when we only have manifest.package)
        if (score >= 4 || raw.len() <= 1) && !raw.contains(&root) && raw.len() < 8 {
            raw.push(root);
        }
    }

    // Deduplicate narrower prefixes already covered by a broader prefix (e.g. drop `com.a.app.blue` if `com.a` is present)
    let mut dedup: Vec<String> = Vec::new();
    for candidate in &raw {
        let covered = raw
            .iter()
            .any(|other| other != candidate && matches_package_prefix(candidate, other));
        if !covered && !dedup.contains(candidate) {
            dedup.push(candidate.clone());
        }
    }
    dedup.truncate(8);
    dedup
}

impl ApkSession {
    /// Resolves all first-party primary package prefixes for this APK (multi-package aware).
    pub fn resolve_primary_packages(&self) -> Vec<String> {
        let mut a = Vec::new();
        let mut g = Vec::new();
        if let Some((manifest, _)) = self.load_manifest_internal(&mut a, &mut g) {
            return resolve_primary_packages_from_manifest(&manifest);
        }
        Vec::new()
    }
}

fn package_bucket_prefix(class_name: &str) -> String {
    let parts: Vec<&str> = class_name.split('.').collect();
    if parts.len() <= 1 {
        return "<default>".into();
    }
    let pkg_parts = &parts[..parts.len() - 1];
    let take = pkg_parts.len().min(3);
    pkg_parts[..take].join(".")
}


#[cfg(test)]
mod tests;
