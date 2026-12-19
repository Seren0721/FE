//! Public query requests, response envelopes, anomaly/coverage-gap diagnostics, and DTO types.

use apk_container::{ContainerAnomaly, ContainerError, EmbeddedPluginInfo};
use axml_arsc::{
    AxmlAnomaly, ComponentExportSummary, ComponentInfo, DeepLinkRoute, ManifestInfo, ResourceEntry,
    ResourcePackageSummary,
};
use decompiler::{DecompileBudget, DecompiledClass};
use dex_core::{ClassOutline, ControlFlowGraph, DexAnomaly, DexIntegrityReport, MethodCode};
use elf_meta::{ElfMetadata, ElfStringHit};
use serde::Serialize;
use std::collections::BTreeMap;
use thiserror::Error;
use workspace_db::{AnnotationEntry, IndexedXRef, SearchHit};

pub const SCHEMA_VERSION: &str = "1.0";

#[derive(Debug, Error)]
pub enum QueryError {
    #[error("container error: {0}")]
    Container(#[from] ContainerError),
    #[error("invalid query argument: {0}")]
    InvalidArgument(String),
    #[error("target not found: {0}")]
    NotFound(String),
    #[error("internal error: {0}")]
    Internal(String),
}

impl QueryError {
    /// Deterministic CLI exit codes per ARCHITECTURE.md section 3.4.
    pub fn exit_code(&self) -> i32 {
        match self {
            QueryError::InvalidArgument(_) => 2,
            QueryError::Container(ContainerError::EntryNotFound(_)) => 4,
            QueryError::Container(ContainerError::LimitExceeded { .. }) => 5,
            QueryError::Container(_) => 3,
            QueryError::NotFound(_) => 4,
            QueryError::Internal(_) => 5,
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Anomaly {
    pub layer: String,
    pub location: String,
    pub offset: u64,
    pub kind: String,
    pub message: String,
    pub recovery: String,
}

impl From<&ContainerAnomaly> for Anomaly {
    fn from(a: &ContainerAnomaly) -> Self {
        Self {
            layer: "apk-container".into(),
            location: a.location.clone(),
            offset: a.offset,
            kind: a.kind.clone(),
            message: a.message.clone(),
            recovery: a.recovery.clone(),
        }
    }
}

impl From<&AxmlAnomaly> for Anomaly {
    fn from(a: &AxmlAnomaly) -> Self {
        Self {
            layer: "axml-arsc".into(),
            location: a.location.clone(),
            offset: a.offset,
            kind: a.kind.clone(),
            message: a.message.clone(),
            recovery: a.recovery.clone(),
        }
    }
}

impl Anomaly {
    pub(crate) fn from_dex(member: &str, a: &DexAnomaly) -> Self {
        Self {
            layer: "dex-core".into(),
            location: format!("file:{member}#{}", a.location),
            offset: a.offset,
            kind: a.kind.clone(),
            message: a.message.clone(),
            recovery: a.recovery.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CoverageGap {
    pub location: String,
    pub kind: String,
    pub message: String,
    pub hint: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct QueryStats {
    pub elapsed_ms: u64,
    pub cache_hit: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ResponseEnvelope<T: Serialize> {
    pub schema_version: &'static str,
    pub command: String,
    pub apk_sha256: String,
    pub partial: bool,
    pub next_cursor: Option<String>,
    pub full_result_path: Option<String>,
    pub data: T,
    pub anomalies: Vec<Anomaly>,
    pub coverage_gaps: Vec<CoverageGap>,
    pub stats: QueryStats,
}

impl<T: Serialize> ResponseEnvelope<T> {
    pub fn standalone(
        command: impl Into<String>,
        apk_sha256: impl Into<String>,
        data: T,
        elapsed_ms: u64,
    ) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            command: command.into(),
            apk_sha256: apk_sha256.into(),
            partial: false,
            next_cursor: None,
            full_result_path: None,
            data,
            anomalies: Vec::new(),
            coverage_gaps: Vec::new(),
            stats: QueryStats {
                elapsed_ms,
                cache_hit: false,
            },
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DexMemberSummary {
    pub member: String,
    pub version: String,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub class_count: u32,
    pub method_id_count: u32,
    pub string_id_count: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct PackageBucket {
    pub package: String,
    pub class_count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct ManifestSummary {
    pub package: String,
    pub version_code: Option<u64>,
    pub version_name: Option<String>,
    pub min_sdk: Option<u32>,
    pub target_sdk: Option<u32>,
    pub app_name: Option<String>,
    pub application_class: Option<String>,
    pub debuggable: Option<bool>,
    pub uses_cleartext_traffic: Option<bool>,
    pub permission_count: usize,
    pub component_summary: BTreeMap<String, ComponentExportSummary>,
    pub deep_link_count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct InspectSummary {
    pub canonical_apk_id: String,
    pub file_size: u64,
    pub entry_count: usize,
    pub has_apk_sig_block: bool,
    pub manifest: Option<ManifestSummary>,
    pub dex_files: Vec<DexMemberSummary>,
    pub total_class_count: usize,
    pub native_libs_by_abi: BTreeMap<String, Vec<String>>,
    pub top_packages: Vec<PackageBucket>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub plugin_dex_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub embedded_plugins: Vec<EmbeddedPluginInfo>,
}

fn is_zero(v: &usize) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Copy, Default)]
pub enum ManifestView {
    #[default]
    Full,
    Components,
    ComponentsCompact,
    DeepLinks,
    Xml,
}

#[derive(Debug, Clone, Serialize)]
pub struct CompactComponentInfo {
    pub kind: String,
    pub name: String,
    pub exported: bool,
    pub default_exported: bool,
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub permission: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub authorities: Vec<String>,
    pub intent_filter_count: usize,
    pub deep_link_count: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(untagged)]
pub enum ManifestData {
    Full(Box<ManifestInfo>),
    Components {
        package: String,
        component_summary: BTreeMap<String, ComponentExportSummary>,
        components: Vec<ComponentInfo>,
    },
    ComponentsCompact {
        package: String,
        component_summary: BTreeMap<String, ComponentExportSummary>,
        components: Vec<CompactComponentInfo>,
    },
    DeepLinks {
        package: String,
        deep_links: Vec<DeepLinkRoute>,
    },
    Xml {
        xml: String,
    },
}

#[derive(Debug, Clone, Default)]
pub struct ClassesQuery {
    pub pkg: Option<String>,
    pub super_class: Option<String>,
    pub dex: Option<String>,
    pub query: Option<String>,
    pub limit: usize,
    pub cursor: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClassListItem {
    pub canonical_id: String,
    pub name: String,
    pub dex: String,
    pub super_class: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interfaces: Vec<String>,
    pub access_flags: Vec<String>,
    pub interface_count: usize,
    pub source_file: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClassesPage {
    pub total_matched: usize,
    pub offset: usize,
    pub limit: usize,
    pub items: Vec<ClassListItem>,
}

#[derive(Debug, Clone, Default)]
pub struct ResourceQuery {
    pub res_id: Option<u32>,
    pub search: Option<String>,
    pub res_type: Option<String>,
    pub file: Option<String>,
    pub limit: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum ResourceResponse {
    Summary {
        packages: Vec<ResourcePackageSummary>,
        total_entries: usize,
        items: Vec<ResourceEntry>,
    },
    ById {
        entry: Option<ResourceEntry>,
        framework_ref: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        decoded_file_path: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        decoded_xml: Option<String>,
    },
    FileXml {
        file: String,
        xml: String,
    },
    FileText {
        file: String,
        content: String,
    },
    FileBinary {
        file: String,
        mime: String,
        media_kind: String,
        magic_label: String,
        size: usize,
        #[serde(skip_serializing_if = "Option::is_none")]
        data_base64: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        width: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        height: Option<u32>,
        strings: Vec<String>,
        hex_preview: String,
    },
}

#[derive(Debug, Clone, Default)]
pub struct NativeQuery {
    pub member: Option<String>,
    pub include_strings: bool,
    pub parse_all_metadata: bool,
    pub min_string_len: usize,
    pub string_limit: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct NativeLibSummary {
    pub member: String,
    pub abi: String,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub metadata: Option<ElfMetadata>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NativeScriptExport {
    pub member: String,
    pub tool: String,
    pub dynamic_jni_count: usize,
    pub crypto_constant_count: usize,
    pub script: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum NativeResponse {
    List {
        libraries: Vec<NativeLibSummary>,
    },
    Detail {
        member: String,
        metadata: Box<ElfMetadata>,
        strings: Vec<ElfStringHit>,
    },
}

#[derive(Debug, Clone, Serialize)]
pub struct DexDumpEntry {
    pub member: String,
    pub integrity: DexIntegrityReport,
}

#[derive(Debug, Clone, Serialize)]
pub struct DexDumpResponse {
    pub total_dex: usize,
    pub all_intact: bool,
    pub dex_files: Vec<DexDumpEntry>,
}

#[derive(Debug, Clone)]
pub struct DecompileOptions {
    pub inline_res: bool,
    pub apply_annotations: bool,
    pub use_cache: bool,
    pub inline_inner_classes: bool,
    pub strip_boilerplate: bool,
    pub fold_coroutines: bool,
    pub budget: DecompileBudget,
}

impl Default for DecompileOptions {
    fn default() -> Self {
        Self {
            inline_res: true,
            apply_annotations: true,
            use_cache: true,
            inline_inner_classes: true,
            strip_boilerplate: true,
            fold_coroutines: false,
            budget: DecompileBudget::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DecompileResponse {
    pub dex: String,
    pub result: DecompiledClass,
}

#[derive(Debug, Clone, Serialize)]
pub struct DisasmMethodEntry {
    pub canonical_id: String,
    pub name: String,
    pub signature: String,
    pub smali: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cfg: Option<ControlFlowGraph>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<MethodCode>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DisasmResponse {
    pub dex: String,
    pub class_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub class_smali: Option<String>,
    pub methods: Vec<DisasmMethodEntry>,
}

#[derive(Debug, Clone, Default)]
pub struct XRefQuery {
    pub to_id: Option<String>,
    pub from_id: Option<String>,
    pub kind: Option<String>,
    pub limit: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct XRefResponse {
    pub total: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolved_targets: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suggestions: Vec<String>,
    pub items: Vec<IndexedXRef>,
}

#[derive(Debug, Clone, Default)]
pub struct SearchQuery {
    pub query: String,
    pub scopes: Vec<String>,
    pub limit: usize,
    pub case_sensitive: bool,
    pub exact: bool,
    pub regex: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct SearchResponse {
    pub query: String,
    pub total: usize,
    pub hits: Vec<SearchHit>,
}

#[derive(Debug, Clone)]
pub enum AnnotateAction {
    Upsert {
        canonical_id: String,
        kind: String,
        key: String,
        value: String,
        author: String,
    },
    Delete {
        canonical_id: String,
        kind: String,
        key: Option<String>,
    },
    List {
        canonical_id: Option<String>,
        kind: Option<String>,
    },
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum AnnotateResponse {
    Upserted { entry: AnnotationEntry },
    Deleted { count: usize },
    List { items: Vec<AnnotationEntry> },
}

#[derive(Debug, Clone, Serialize)]
pub struct ClassOutlineData {
    pub dex: String,
    pub outline: ClassOutline,
}

#[derive(Debug, Clone, Serialize)]
pub struct IndexBuildStats {
    pub indexed: bool,
    pub index_mode: String,
    pub index_bytes: u64,
    pub class_count: usize,
    pub dex_count: usize,
}

