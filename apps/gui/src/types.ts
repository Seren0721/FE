export interface Anomaly {
  layer: string;
  location: string;
  offset: number;
  kind: string;
  message: string;
  recovery: string;
}

export interface CoverageGap {
  location: string;
  kind: string;
  message: string;
  hint: string;
}

export interface QueryStats {
  elapsed_ms: number;
  cache_hit: boolean;
}

export interface ResponseEnvelope<T> {
  schema_version: string;
  command: string;
  apk_sha256: string;
  partial: boolean;
  next_cursor: string | null;
  full_result_path: string | null;
  data: T;
  anomalies: Anomaly[];
  coverage_gaps: CoverageGap[];
  stats: QueryStats;
}

export interface ComponentExportSummary {
  total: number;
  exported: number;
  default_exported: number;
}

export interface ManifestSummary {
  package: string;
  version_code: number | null;
  version_name: string | null;
  min_sdk: number | null;
  target_sdk: number | null;
  app_name: string | null;
  application_class: string | null;
  debuggable: boolean | null;
  uses_cleartext_traffic: boolean | null;
  permission_count: number;
  component_summary: Record<string, ComponentExportSummary>;
  deep_link_count: number;
}

export interface DexMemberSummary {
  member: string;
  version: string;
  compressed_size: number;
  uncompressed_size: number;
  class_count: number;
  method_id_count: number;
  string_id_count: number;
}

export interface PackageBucket {
  package: string;
  class_count: number;
}

export interface InspectSummary {
  canonical_apk_id: string;
  file_size: number;
  entry_count: number;
  has_apk_sig_block: boolean;
  manifest: ManifestSummary | null;
  dex_files: DexMemberSummary[];
  total_class_count: number;
  native_libs_by_abi: Record<string, string[]>;
  top_packages: PackageBucket[];
}

export interface ComponentInfo {
  kind: string;
  element: string;
  name: string;
  canonical_class_id: string;
  exported_attr: boolean | null;
  effective_exported: boolean;
  default_exported: boolean;
  enabled: boolean;
  permission: string | null;
  authorities: string[];
}

export interface DeepLinkRoute {
  component: string;
  filter_index: number;
  scheme: string;
  host: string;
  port: string | null;
  uri: string;
  effective_exported: boolean;
  enabled: boolean;
  browsable: boolean;
  view: boolean;
}

export interface ManifestInfo {
  package: string;
  version_code: number | null;
  version_name: string | null;
  min_sdk: number | null;
  target_sdk: number | null;
  permissions: string[];
  components: ComponentInfo[];
  component_summary: Record<string, ComponentExportSummary>;
  deep_links: DeepLinkRoute[];
}

export interface ClassListItem {
  canonical_id: string;
  name: string;
  dex: string;
  super_class: string | null;
  interfaces?: string[];
  access_flags: string[];
  interface_count: number;
  source_file: string | null;
}

export interface ClassesPage {
  total_matched: number;
  offset: number;
  limit: number;
  items: ClassListItem[];
}

export interface FieldOutline {
  canonical_id: string;
  name: string;
  field_type: string;
  is_static: boolean;
  access_flags: string[];
  initial_value?: string;
}

export interface MethodOutline {
  canonical_id: string;
  name: string;
  params: string[];
  return_type: string;
  is_direct: boolean;
  is_native: boolean;
  is_abstract: boolean;
  access_flags: string[];
  insns_size: number | null;
  tries_size: number | null;
}

export interface ClassOutline {
  canonical_id: string;
  name: string;
  super_class: string | null;
  interfaces: string[];
  source_file: string | null;
  access_flags: string[];
  fields: FieldOutline[];
  methods: MethodOutline[];
}

export interface ClassOutlineData {
  dex: string;
  outline: ClassOutline;
}

export interface DecompileResponse {
  dex: string;
  result: {
    class_id: string;
    class_name: string;
    engine_version: string;
    source_code: string;
    any_fallback: boolean;
    elapsed_ms: number;
  };
}

export interface BasicBlock {
  id: number;
  start_pc: number;
  end_pc: number;
  succs: number[];
  preds: number[];
}

export interface DisasmMethodEntry {
  canonical_id: string;
  name: string;
  signature: string;
  smali: string;
  cfg?: { blocks: BasicBlock[] };
}

export interface DisasmResponse {
  dex: string;
  class_id: string;
  class_smali?: string | null;
  methods: DisasmMethodEntry[];
}

export interface IndexedXRef {
  from_id: string;
  to_id: string;
  kind: string;
  dex: string;
  pc: number;
}

export interface XRefResponse {
  total: number;
  resolved_targets?: string[];
  suggestions?: string[];
  items: IndexedXRef[];
}

export interface CallGraphResult {
  root: string;
  direction: string;
  max_depth: number;
  resolved_roots?: string[];
  suggestions?: string[];
  nodes: { id: string; depth: number }[];
  edges: { from_id: string; to_id: string; dex: string; pc: number }[];
}

export interface SearchHit {
  scope: string;
  canonical_id: string;
  title: string;
  snippet: string;
}

export interface SearchResponse {
  query: string;
  total: number;
  hits: SearchHit[];
}

export interface AnnotationEntry {
  canonical_id: string;
  kind: string;
  key: string;
  value: string;
  author: string;
  updated_at: number;
}

export interface IndexBuildStats {
  indexed: boolean;
  class_count: number;
  dex_count: number;
}

export interface ResourceEntry {
  id: number;
  canonical_id: string;
  package_name: string;
  type_name: string;
  entry_name: string;
  full_name: string;
  values: { config: string; display: string }[];
}

export interface CertificateInfo {
  sha256: string;
  sha1: string;
  serial_hex: string;
  subject: string;
  issuer: string;
  not_before: string | null;
  not_after: string | null;
  signature_algorithm: string;
  public_key_algorithm: string;
}

export interface SignatureReport {
  schemes_present: string[];
  content_digest_verified: boolean | null;
  crypto_signature_verified?: boolean | null;
  v1: { present: boolean; sf_files: string[]; cert_blocks: string[]; certificates: CertificateInfo[] };
  signers: {
    scheme: string;
    digest_algorithms: string[];
    content_digest_verified: boolean | null;
    crypto_signature_verified?: boolean | null;
    certificates: CertificateInfo[];
  }[];
}

export interface CryptoConstantHit {
  algorithm: string;
  kind: string;
  section: string;
  vaddr: number;
  file_offset: number;
  confidence: string;
}

export interface NativeScriptExport {
  member: string;
  tool: string;
  dynamic_jni_count: number;
  crypto_constant_count: number;
  script: string;
}

export interface ElfMetadata {
  bits: number;
  machine: string;
  elf_type: string;
  soname: string | null;
  needed_libs: string[];
  has_jni_onload: boolean;
  hardening: { pie: boolean; nx: boolean | null; relro: string; stack_canary: boolean };
  jni_bindings: { symbol: string; class_name: string; method_name: string; canonical_class_id: string }[];
  exported_symbols: { name: string; value: number; size: number; is_function: boolean }[];
  crypto_constants?: CryptoConstantHit[];
}

export interface NativeFunctionSummary {
  name: string;
  addr: number;
  size: number;
  kind: "jni_onload" | "jni_static" | "jni_dynamic" | "export" | "local" | string;
  is_thumb: boolean;
}

export interface DynamicJniBinding {
  class_name: string;
  method_name: string;
  signature: string;
  fn_addr: number;
  fn_name: string;
}

export interface NativeFunctionsReport {
  arch: string;
  bits: number;
  supported_disasm: boolean;
  function_count: number;
  functions: NativeFunctionSummary[];
  dynamic_jni_bindings: DynamicJniBinding[];
  external_decompiler_available: string | null;
}

export interface NativeInsn {
  addr: number;
  bytes_hex: string;
  mnemonic: string;
  operands: string;
  comment?: string;
  branch_target?: number;
  is_call: boolean;
  is_terminator: boolean;
}

export interface NativeCfgBlock {
  id: number;
  start_addr: number;
  end_addr: number;
  insn_count: number;
  succs: number[];
  asm_preview: string[];
}

export interface NativeFunctionDisasm {
  function: NativeFunctionSummary;
  arch: string;
  insn_count: number;
  truncated: boolean;
  insns: NativeInsn[];
  asm_text: string;
  pseudo_c: string;
  decompiler_backend: string;
  cfg_blocks: NativeCfgBlock[];
  referenced_strings: string[];
  called_symbols: string[];
  jni_calls: string[];
}

export interface NativeLibSummary {
  member: string;
  abi: string;
  compressed_size: number;
  uncompressed_size: number;
  metadata: ElfMetadata | null;
}

export interface ResourceFileResponse {
  mode: "file_xml" | "file_text" | "file_binary" | string;
  file?: string;
  xml?: string;
  content?: string;
  mime?: string;
  media_kind?: "image" | "audio" | "binary" | string;
  magic_label?: string;
  size?: number;
  data_base64?: string | null;
  width?: number | null;
  height?: number | null;
  strings?: string[];
  hex_preview?: string;
}

export interface TreeNode {
  id: string;
  label: string;
  kind:
    | "root"
    | "package"
    | "class"
    | "interface"
    | "enum"
    | "dir"
    | "xml"
    | "arsc"
    | "image"
    | "audio"
    | "sign"
    | "text"
    | "so"
    | "file"
    | string;
  has_children: boolean;
  child_count: number;
  subtitle?: string | null;
  is_app_package?: boolean;
  target?: string | null;
}

export interface TreeChildrenResponse {
  parent_id: string;
  total_children: number;
  offset: number;
  limit: number;
  items: TreeNode[];
}

export interface PermissionInsight {
  name: string;
  short_name: string;
  label: string;
  category: string;
  risk: "high" | "medium" | "normal" | string;
  description: string;
}

export interface PermissionProfile {
  total: number;
  high_risk_count: number;
  medium_risk_count: number;
  normal_count: number;
  by_category: Record<string, number>;
  items: PermissionInsight[];
}

export interface DetectedSdk {
  id: string;
  name: string;
  category: string;
  description: string;
  confidence: string;
  class_count: number;
  evidence: string[];
}

export interface DetectedFeature {
  id: string;
  title: string;
  category: string;
  summary: string;
  level: "high" | "attention" | "info" | string;
  evidence: string[];
}

export interface SecurityCheckItem {
  id: string;
  title: string;
  status: "pass" | "warn" | "risk" | "info" | string;
  detail: string;
}

export interface PackerFinding {
  id: string;
  name: string;
  kind: "whole_packer" | "method_vmp" | "game_shield" | string;
  kind_label: string;
  confidence: string;
  evidence: string[];
}

export interface ProtectionCheckItem {
  id: string;
  title: string;
  detected: boolean;
  confidence: string;
  summary: string;
  evidence: string[];
  sample_classes: string[];
  native_libs: string[];
}

export interface ProtectionProfile {
  is_packed: boolean;
  packer_kind: "none" | "whole_packer" | "method_vmp" | "game_shield" | string;
  packer_label: string;
  packer_summary: string;
  packers: PackerFinding[];
  hardening_sdks: string[];
  checks: ProtectionCheckItem[];
}

export interface RouterFrameworkInfo {
  framework: string;
  route_class_count: number;
  sample_classes: string[];
  hint: string;
}

export interface DynamicBundleInfo {
  framework: string;
  manifest_file?: string;
  bundle_count: number;
  bundle_names: string[];
  note: string;
}

export interface AppIntelligenceReport {
  package: string;
  app_name: string | null;
  summary_tags: string[];
  protection?: ProtectionProfile;
  permissions: PermissionProfile;
  sdks: DetectedSdk[];
  features: DetectedFeature[];
  routers?: RouterFrameworkInfo[];
  dynamic_bundles?: DynamicBundleInfo[];
  security_checks: SecurityCheckItem[];
}

export interface ExportOptionsInput {
  outputDir: string;
  packageFilter?: string | null;
  exportJava: boolean;
  exportSmali: boolean;
  exportResources: boolean;
  exportComponents: boolean;
  exportStructure: boolean;
  exportNative: boolean;
  exportNativeBinaries: boolean;
  exportStrings: boolean;
  exportReport: boolean;
  exportAudit: boolean;
  exportAnnotations: boolean;
  exportGradle: boolean;
  applyAnnotations: boolean;
  mergeInnerClasses?: boolean;
}

export interface ExportProgress {
  phase: string;
  message: string;
  completed: number;
  total: number;
  percent: number;
  elapsed_ms: number;
}

export interface ExportSummary {
  output_dir: string;
  package_filter: string | null;
  matched_packages?: string[];
  java_classes_exported: number;
  java_fallback_classes: number;
  smali_classes_exported: number;
  decoded_xml_files: number;
  resource_files_exported: number;
  components_exported: number;
  deeplinks_exported: number;
  structure_classes_indexed: number;
  native_libs_analyzed: number;
  native_binaries_exported: number;
  strings_exported: number;
  report_generated: boolean;
  audit_report_generated: boolean;
  audit_findings_count: number;
  annotations_exported: number;
  gradle_project_generated: boolean;
  generated_files: string[];
  failed_classes: number;
  skipped_unsafe_paths: number;
  dex_count?: number;
  per_dex_omitted?: boolean;
}

export interface DeobfSummary {
  mode: string;
  classes_renamed: number;
  methods_renamed: number;
  fields_renamed: number;
  total_written: number;
  sample_mappings: [string, string][];
}

export interface SecretFinding {
  kind: string;
  severity: "high" | "medium" | string;
  value_preview: string;
  location: string;
  class_name?: string | null;
}

export interface EndpointFinding {
  url: string;
  scheme: string;
  host: string;
  risk: "high" | "warn" | "info" | string;
  location: string;
  class_name?: string | null;
}

export interface CodeAuditFinding {
  id: string;
  cwe: string;
  title: string;
  severity: "high" | "medium" | "low" | string;
  category: string;
  description: string;
  remediation: string;
  class_name: string;
  method_id: string;
  dex: string;
  pc: number;
  reachability: "exposed" | "config" | "indirect" | "internal" | "dead_code" | "unknown" | string;
  entry_path?: string | null;
}

export interface AttackSurfaceLead {
  kind: string;
  title: string;
  priority: "high" | "medium" | "info" | string;
  target: string;
  class_name?: string | null;
  detail: string;
}

export interface NativeAuditItem {
  member: string;
  abi: string;
  pie: boolean;
  nx: boolean | null;
  relro: string;
  stack_canary: boolean;
  dangerous_imports: string[];
  issues: string[];
  severity: "high" | "medium" | "low" | string;
}

export interface RuleFindingGroup {
  id: string;
  title: string;
  severity: string;
  count: number;
  exposed_count: number;
}

export interface TaintFlowFinding {
  id: string;
  title: string;
  cwe: string;
  severity: string;
  source: string;
  sink: string;
  sanitized: boolean;
  sanitizers: string[];
  hop_count: number;
  hop_chain: string[];
  source_class: string;
  source_method: string;
  sink_class: string;
  sink_method: string;
  sink_dex: string;
  sink_pc: number;
  reachability: string;
}

export interface SecurityAuditReport {
  secret_count: number;
  endpoint_count: number;
  high_risk_endpoint_count: number;
  code_finding_count: number;
  high_severity_code_count: number;
  exposed_finding_count: number;
  dead_code_finding_count: number;
  reachability_indexed: boolean;
  attack_surface_count: number;
  native_audit_count: number;
  custom_rules_loaded?: number;
  custom_findings_count?: number;
  taint_flow_count?: number;
  unique_domains: string[];
  secrets: SecretFinding[];
  endpoints: EndpointFinding[];
  code_findings: CodeAuditFinding[];
  findings_by_rule?: RuleFindingGroup[];
  taint_flows?: TaintFlowFinding[];
  attack_surface: AttackSurfaceLead[];
  native_findings: NativeAuditItem[];
}

export interface HierarchyNode {
  class_name: string;
  dex: string;
  super_class: string | null;
  is_interface: boolean;
}

export interface TypeHierarchyResponse {
  target: string;
  in_apk: boolean;
  super_chain: string[];
  interfaces: string[];
  subclasses: HierarchyNode[];
  implementations: HierarchyNode[];
}

export interface StringPoolItem {
  value: string;
  dex: string;
  length: number;
}

export interface StringsBrowserResponse {
  total_unique: number;
  matched_total: number;
  offset: number;
  limit: number;
  items: StringPoolItem[];
}

export interface DecryptedStringItem {
  dex: string;
  caller_class: string;
  caller_method: string;
  callee_method: string;
  pc: number;
  value: string;
}

export interface DecryptedStringsResponse {
  total_decrypted: number;
  items: DecryptedStringItem[];
}

export interface Il2CppTypeItem {
  index: number;
  namespace: string;
  name: string;
  full_name: string;
}

export interface Il2CppMethodItem {
  index: number;
  declaring_type: string;
  name: string;
  full_name: string;
  token: string;
  param_count: number;
}

export interface Il2CppLiteralItem {
  index: number;
  value: string;
  category: "url" | "command" | "text" | string;
}

export interface Il2CppMetadataResponse {
  present: boolean;
  member: string | null;
  size_bytes: number;
  magic_hex: string | null;
  encrypted_or_custom: boolean;
  version: number | null;
  literal_layout: string | null;
  type_stride: number | null;
  method_stride: number | null;
  total_types: number;
  total_methods: number;
  total_literals: number;
  total_commands: number;
  matched_types: number;
  matched_methods: number;
  matched_literals: number;
  matched_commands: number;
  types: Il2CppTypeItem[];
  methods: Il2CppMethodItem[];
  literals: Il2CppLiteralItem[];
  commands: string[];
  note: string | null;
}

export interface PortableAnnotation {
  canonical_id: string;
  kind: string;
  key: string;
  value: string;
  author: string;
}

export interface PortableNotesBundle {
  format: string;
  apk_sha256: string;
  annotations: PortableAnnotation[];
}

export interface ComponentExportDiff {
  kind: string;
  name: string;
  base_exported: boolean;
  target_exported: boolean;
}

export interface ManifestDiff {
  added_permissions: string[];
  removed_permissions: string[];
  added_components: string[];
  removed_components: string[];
  export_changed_components: ComponentExportDiff[];
  added_deeplinks: string[];
  removed_deeplinks: string[];
}

export interface ModifiedClassDiff {
  class_name: string;
  added_methods: string[];
  removed_methods: string[];
  modified_methods: string[];
}

export interface CodeDiffSummary {
  added_class_count: number;
  removed_class_count: number;
  modified_class_count: number;
  added_classes: string[];
  removed_classes: string[];
  modified_classes: ModifiedClassDiff[];
}

export interface AuditDiffSummary {
  fixed_count: number;
  new_count: number;
  fixed_findings: CodeAuditFinding[];
  new_findings: CodeAuditFinding[];
  added_domains: string[];
  removed_domains: string[];
}

export interface ApkDiffReport {
  base_package: string;
  target_package: string;
  base_version: string;
  target_version: string;
  base_size: number;
  target_size: number;
  base_class_count: number;
  target_class_count: number;
  manifest: ManifestDiff;
  code: CodeDiffSummary;
  audit?: AuditDiffSummary | null;
}

export interface SourceDiffLine {
  kind: "same" | "add" | "del" | string;
  old_line: number | null;
  new_line: number | null;
  text: string;
}

export interface ClassSourceDiff {
  class_name: string;
  added_lines: number;
  removed_lines: number;
  lines: SourceDiffLine[];
}

export interface SizeCategoryItem {
  id: string;
  label: string;
  file_count: number;
  raw_bytes: number;
  compressed_bytes: number;
  share_percent: number;
}

export interface AbiSizeItem {
  abi: string;
  lib_count: number;
  raw_bytes: number;
  compressed_bytes: number;
  share_percent: number;
}

export interface DexLimitItem {
  member: string;
  version: string;
  class_count: number;
  method_id_count: number;
  method_limit_percent: number;
  string_id_count: number;
  raw_bytes: number;
  compressed_bytes: number;
}

export interface LargeFileEntry {
  path: string;
  category: string;
  raw_bytes: number;
  compressed_bytes: number;
  share_percent: number;
}

export interface ApkSizeReport {
  file_size: number;
  total_raw_bytes: number;
  total_compressed_bytes: number;
  entry_count: number;
  categories: SizeCategoryItem[];
  abi_breakdown: AbiSizeItem[];
  dex_limits: DexLimitItem[];
  largest_files: LargeFileEntry[];
}

export interface ArscPatchOp {
  target: string;
  value: string;
  config?: string | null;
}

export interface ArscAppliedPatch {
  res_id: string;
  full_name: string;
  config: string;
  new_value: string;
}

export interface RepackSummary {
  output_path: string;
  total_entries: number;
  overlaid_entries: number;
  added_entries: number;
  stripped_signature_entries: number;
  aligned_entries: number;
  output_bytes: number;
}

export interface SignSummary {
  output_path: string;
  output_bytes: number;
  signed_entries: number;
  schemes: string[];
  cert_sha256: string;
  cert_subject: string;
  content_digest_verified: boolean | null;
  crypto_signature_verified: boolean | null;
  key_source: string;
}

export interface RepackWorkflowResult {
  base_apk: string;
  output_path: string;
  compiled_xml_files: string[];
  patched_arsc_entries: ArscAppliedPatch[];
  assembled_smali_classes: string[];
  patched_dex_files: string[];
  repack: RepackSummary;
  sign: SignSummary | null;
}

export interface SmaliAssembleResult {
  input_path: string;
  output_path: string;
  smali_files_count: number;
  class_descriptors: string[];
  method_count: number;
  field_count: number;
  output_bytes: number;
}

export interface XmlCompileResult {
  input_path: string;
  output_path: string;
  output_bytes: number;
  resolved_with_arsc: boolean;
}

export interface InlineTextFilePatch {
  path: string;
  content: string;
}

export interface StagedTextPatch {
  path: string;
  original: string;
  content: string;
  language: "xml" | "smali" | "java";
}

export interface StagedSmaliPatch {
  className: string;
  original: string;
  content: string;
}

export interface StagedArscPatch {
  resId: string;
  target: string;
  config: string;
  originalValue: string;
  newValue: string;
}

export interface StagedPatchSet {
  textFiles: Record<string, StagedTextPatch>;
  smaliClasses: Record<string, StagedSmaliPatch>;
  arscEntries: Record<string, StagedArscPatch>;
}

export interface BuildRepackRequest {
  base_apk: string;
  overlay_dir?: string | null;
  output_apk: string;
  sign: boolean;
  ks_path?: string | null;
  ks_pass?: string | null;
  ks_alias?: string | null;
  key_pass?: string | null;
  key_path?: string | null;
  cert_path?: string | null;
  arsc_ops?: ArscPatchOp[];
  smali_sources?: string[];
  manifest_xml?: string | null;
  text_files?: InlineTextFilePatch[];
}

export interface BuildResignRequest {
  input_apk: string;
  output_apk: string;
  ks_path?: string | null;
  ks_pass?: string | null;
  ks_alias?: string | null;
  key_pass?: string | null;
  key_path?: string | null;
  cert_path?: string | null;
}

export interface BuildSmaliAsmRequest {
  input_path?: string | null;
  smali_text?: string | null;
  output_dex: string;
}

export interface BuildXmlCompileRequest {
  input_path?: string | null;
  xml_text?: string | null;
  output_axml: string;
  context_apk?: string | null;
}

export interface SearchOptions {
  caseSensitive?: boolean;
  exact?: boolean;
  regex?: boolean;
}

export interface CachedWorkspaceEntry {
  apk_sha256: string;
  package: string | null;
  app_name: string | null;
  index_mode: string | null;
  index_bytes: number;
  annotations_bytes: number;
  total_bytes: number;
  annotation_count: number;
  has_index: boolean;
  last_accessed_at: number;
  age_days: number;
  expired: boolean;
}

export interface CacheSummary {
  cache_dir: string;
  ttl_days: number;
  max_mb: number;
  total_index_bytes: number;
  total_bytes: number;
  workspace_count: number;
  indexed_count: number;
  entries: CachedWorkspaceEntry[];
}

export interface CachePruneReport {
  removed_indexes: string[];
  removed_empty_dirs: number;
  freed_bytes: number;
  preserved_notes_count: number;
}

export interface RecentProjectEntry {
  path: string;
  file_name: string;
  apk_sha256: string;
  package: string | null;
  app_name: string | null;
  version_name: string | null;
  file_size: number;
  class_count: number;
  dex_count: number;
  last_opened_at: number;
  pinned: boolean;
  exists: boolean;
  has_index: boolean;
}

export interface RuleFileSummary {
  name: string;
  path: string;
  rule_count: number;
  size_bytes: number;
}

export interface CustomRuleEntry {
  source_file: string;
  source_path: string;
  id: string;
  title: string;
  severity: string;
  cwe: string;
  category: string;
  target: string;
  match_regex?: string | null;
  all_calls: string[];
  none_calls: string[];
  description: string;
  remediation: string;
}

export interface CustomRulesListReport {
  rules_dir: string;
  files: RuleFileSummary[];
  rules: CustomRuleEntry[];
  warnings: string[];
}

export interface ImportRulesReport {
  saved_path: string;
  filename: string;
  imported_count: number;
  replaced: boolean;
  warnings: string[];
}

export interface ExportRulesReport {
  format: string;
  rule_count: number;
  path?: string | null;
  content: string;
}
