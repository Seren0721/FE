import { invoke as tauriInvoke } from "@tauri-apps/api/core";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { open as openNativeDialog, save as saveNativeDialog } from "@tauri-apps/plugin-dialog";
import { biStatic } from "../i18n";
import type {
  AnnotationEntry,
  ApkDiffReport,
  ApkSizeReport,
  AppIntelligenceReport,
  BuildRepackRequest,
  BuildResignRequest,
  BuildSmaliAsmRequest,
  BuildXmlCompileRequest,
  CachePruneReport,
  CacheSummary,
  CallGraphResult,
  ClassOutlineData,
  ClassSourceDiff,
  ClassesPage,
  CustomRulesListReport,
  DecompileResponse,
  DecryptedStringsResponse,
  DeobfSummary,
  DisasmResponse,
  ElfMetadata,
  ExportOptionsInput,
  ExportRulesReport,
  ExportSummary,
  Il2CppMetadataResponse,
  ImportRulesReport,
  IndexBuildStats,
  InspectSummary,
  ManifestInfo,
  NativeFunctionDisasm,
  NativeFunctionsReport,
  NativeLibSummary,
  PortableNotesBundle,
  RecentProjectEntry,
  RepackWorkflowResult,
  ResourceEntry,
  ResourceFileResponse,
  ResponseEnvelope,
  SearchOptions,
  SearchResponse,
  SecurityAuditReport,
  SignSummary,
  SignatureReport,
  SmaliAssembleResult,
  StringsBrowserResponse,
  TreeChildrenResponse,
  TypeHierarchyResponse,
  XRefResponse,
  XmlCompileResult,
} from "../types";

export function isTauriRuntime(): boolean {
  const w = window as unknown as { __TAURI_INTERNALS__?: unknown };
  return typeof window !== "undefined" && Boolean(w.__TAURI_INTERNALS__);
}

function getTauriInvoke(): (<T>(cmd: string, args?: Record<string, unknown>) => Promise<T>) | null {
  return isTauriRuntime() ? tauriInvoke : null;
}

/** 打开原生 macOS / 系统文件选择对话框 */
export async function pickApkFileNative(): Promise<string | null> {
  if (!isTauriRuntime()) return null;
  const selected = await openNativeDialog({
    title: biStatic(
      "选择 Android 包、DEX 或插件 JAR (.apk / .xapk / .apks / .aab / .dex / .jar / .aar)",
      "Select Android package, DEX, or plugin JAR (.apk / .xapk / .apks / .aab / .dex / .jar / .aar)",
    ),
    multiple: false,
    directory: false,
    filters: [
      {
        name: biStatic("Android 逆向目标", "Android Targets"),
        extensions: ["apk", "apks", "xapk", "apkm", "aab", "dex", "jar", "aar"],
      },
    ],
  });
  if (typeof selected === "string") return selected;
  return null;
}

/** 打开原生 macOS / 系统文件夹选择对话框用于一键导出 */
export async function pickExportDirNative(): Promise<string | null> {
  if (!isTauriRuntime()) return null;
  const selected = await openNativeDialog({
    title: biStatic("选择逆向源码与资源导出目录", "Select export directory for sources & resources"),
    multiple: false,
    directory: true,
  });
  if (typeof selected === "string") return selected;
  return null;
}

/** 在系统访达 / 文件管理器中打开指定本地目录 */
export async function revealPathNative(path: string): Promise<void> {
  const invoke = getTauriInvoke();
  if (!invoke) return;
  await invoke("fe_reveal_path", { path });
}

/** 打开原生 macOS / 系统文件选择对话框用于导入 ProGuard / R8 mapping.txt */
export async function pickMappingFileNative(): Promise<string | null> {
  if (!isTauriRuntime()) return null;
  const selected = await openNativeDialog({
    title: biStatic(
      "选择 ProGuard / R8 混淆映射文件 (mapping.txt)",
      "Select ProGuard / R8 mapping file (mapping.txt)",
    ),
    multiple: false,
    directory: false,
    filters: [{ name: biStatic("混淆映射文件", "Mapping Files"), extensions: ["txt", "map"] }],
  });
  if (typeof selected === "string") return selected;
  return null;
}

/** 打开原生保存对话框用于导出逆向笔记与重命名 JSON */
export async function pickNotesSavePathNative(defaultName = "fe-notes.json"): Promise<string | null> {
  if (!isTauriRuntime()) return null;
  const selected = await saveNativeDialog({
    title: biStatic(
      "导出 FE 逆向笔记、重命名与书签 (.json)",
      "Export FE notes, renames & bookmarks (.json)",
    ),
    defaultPath: defaultName,
    filters: [{ name: biStatic("FE 逆向笔记", "FE Notes"), extensions: ["json"] }],
  });
  return typeof selected === "string" ? selected : null;
}

/** 打开原生文件选择对话框用于导入 FE 逆向笔记 JSON */
export async function pickNotesOpenPathNative(): Promise<string | null> {
  if (!isTauriRuntime()) return null;
  const selected = await openNativeDialog({
    title: biStatic("导入 FE 逆向笔记与重命名 (.json)", "Import FE notes & renames (.json)"),
    multiple: false,
    directory: false,
    filters: [{ name: biStatic("FE 逆向笔记", "FE Notes"), extensions: ["json"] }],
  });
  return typeof selected === "string" ? selected : null;
}

/** 打开原生文件选择对话框用于导入自定义 SAST 规则 (.yaml / .yml / .json) */
export async function pickRulesOpenPathNative(): Promise<string | null> {
  if (!isTauriRuntime()) return null;
  const selected = await openNativeDialog({
    title: biStatic(
      "导入自定义 SAST 审计规则文件 (.yaml / .yml / .json)",
      "Import Custom SAST Rules (.yaml / .yml / .json)",
    ),
    multiple: false,
    directory: false,
    filters: [
      {
        name: biStatic("FE 审计规则集", "FE SAST Rule Pack"),
        extensions: ["yaml", "yml", "json"],
      },
    ],
  });
  return typeof selected === "string" ? selected : null;
}

/** 打开原生保存对话框用于导出自定义 SAST 规则 (.yaml / .json) */
export async function pickRulesSavePathNative(
  defaultName = "fe-custom-rules.yaml",
): Promise<string | null> {
  if (!isTauriRuntime()) return null;
  const isJson = defaultName.toLowerCase().endsWith(".json");
  const selected = await saveNativeDialog({
    title: biStatic(
      "导出自定义 SAST 审计规则集 (.yaml / .json)",
      "Export Custom SAST Rule Pack (.yaml / .json)",
    ),
    defaultPath: defaultName,
    filters: [
      {
        name: isJson
          ? biStatic("JSON 规则集", "JSON Rule Pack")
          : biStatic("YAML 规则集", "YAML Rule Pack"),
        extensions: isJson ? ["json", "yaml", "yml"] : ["yaml", "yml", "json"],
      },
    ],
  });
  return typeof selected === "string" ? selected : null;
}

/** 打开原生文件/目录选择或保存对话框（用于改包/重签/Smali/KeyStore） */
export async function pickDirectoryNative(title: string): Promise<string | null> {
  if (!isTauriRuntime()) return null;
  const selected = await openNativeDialog({ title, multiple: false, directory: true });
  return typeof selected === "string" ? selected : null;
}

export async function pickFileNative(
  title: string,
  filterName: string,
  extensions: string[],
): Promise<string | null> {
  if (!isTauriRuntime()) return null;
  const selected = await openNativeDialog({
    title,
    multiple: false,
    directory: false,
    filters: [{ name: filterName, extensions }],
  });
  return typeof selected === "string" ? selected : null;
}

export async function pickSaveFileNative(
  title: string,
  defaultPath: string,
  filterName: string,
  extensions: string[],
): Promise<string | null> {
  if (!isTauriRuntime()) return null;
  const selected = await saveNativeDialog({
    title,
    defaultPath,
    filters: [{ name: filterName, extensions }],
  });
  return typeof selected === "string" ? selected : null;
}

/** 监听桌面窗口的原生系统文件拖拽事件 */
export async function subscribeNativeFileDrop(
  onDropPath: (path: string) => void,
  onHoverChange: (hovering: boolean) => void,
): Promise<() => void> {
  if (!isTauriRuntime()) return () => {};
  const unlisten = await getCurrentWebview().onDragDropEvent((event) => {
    if (event.payload.type === "over" || event.payload.type === "enter") {
      onHoverChange(true);
    } else if (event.payload.type === "leave") {
      onHoverChange(false);
    } else if (event.payload.type === "drop") {
      onHoverChange(false);
      const apk =
        event.payload.paths.find((p) => /\.(apk|apks|xapk|apkm|aab|dex|jar|aar)$/i.test(p)) ??
        event.payload.paths[0];
      if (apk) onDropPath(apk);
    }
  });
  return unlisten;
}

async function httpJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, init);
  const data = await res.json();
  if (!res.ok) {
    throw new Error(data?.error ?? `HTTP ${res.status}`);
  }
  return data as T;
}

export const feApi = {
  async openApk(path: string): Promise<ResponseEnvelope<InspectSummary>> {
    const invoke = getTauriInvoke();
    if (invoke) {
      return invoke("fe_open_apk", { path });
    }
    return httpJson("/api/open", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ path }),
    });
  },

  async listCache(): Promise<CacheSummary> {
    const invoke = getTauriInvoke();
    if (invoke) return invoke("fe_cache_list");
    return httpJson("/api/cache");
  },

  async pruneCache(ttlDays?: number, maxMb?: number): Promise<CachePruneReport> {
    const invoke = getTauriInvoke();
    if (invoke) {
      return invoke("fe_cache_prune", {
        ttlDays: ttlDays ?? null,
        maxMb: maxMb ?? null,
      });
    }
    return httpJson("/api/cache/prune", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        ttl_days: ttlDays ?? null,
        max_mb: maxMb ?? null,
      }),
    });
  },

  async clearCache(
    targets: string[],
    clearAll = false,
    deleteNotes = false,
  ): Promise<CachePruneReport> {
    const invoke = getTauriInvoke();
    if (invoke) {
      return invoke("fe_cache_clear", {
        targets,
        clearAll,
        deleteNotes,
      });
    }
    return httpJson("/api/cache/clear", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        targets,
        clear_all: clearAll,
        delete_notes: deleteNotes,
      }),
    });
  },

  async listRecent(): Promise<RecentProjectEntry[]> {
    const invoke = getTauriInvoke();
    if (invoke) return invoke("fe_recent_list");
    return httpJson("/api/recent");
  },

  async pinRecent(path: string, pinned: boolean): Promise<RecentProjectEntry[]> {
    const invoke = getTauriInvoke();
    if (invoke) return invoke("fe_recent_pin", { path, pinned });
    return httpJson("/api/recent/pin", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ path, pinned }),
    });
  },

  async removeRecent(path: string): Promise<RecentProjectEntry[]> {
    const invoke = getTauriInvoke();
    if (invoke) return invoke("fe_recent_remove", { path });
    return httpJson("/api/recent/remove", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ path }),
    });
  },

  async clearRecent(missingOnly = false): Promise<RecentProjectEntry[]> {
    const invoke = getTauriInvoke();
    if (invoke) return invoke("fe_recent_clear", { missingOnly });
    return httpJson("/api/recent/clear", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ missing_only: missingOnly }),
    });
  },

  async indexStatus(): Promise<{ ready: boolean }> {
    const invoke = getTauriInvoke();
    if (invoke) return invoke("fe_index_status");
    return httpJson("/api/index-status");
  },

  async buildIndex(): Promise<ResponseEnvelope<IndexBuildStats>> {
    const invoke = getTauriInvoke();
    if (invoke) return invoke("fe_build_index");
    return httpJson("/api/build-index", { method: "POST" });
  },

  async inspect(): Promise<ResponseEnvelope<InspectSummary>> {
    const invoke = getTauriInvoke();
    if (invoke) return invoke("fe_inspect");
    return httpJson("/api/inspect");
  },

  async size(): Promise<ResponseEnvelope<ApkSizeReport>> {
    const invoke = getTauriInvoke();
    if (invoke) return invoke("fe_size");
    return httpJson("/api/size");
  },

  async intel(): Promise<ResponseEnvelope<AppIntelligenceReport>> {
    const invoke = getTauriInvoke();
    if (invoke) return invoke("fe_intel");
    return httpJson("/api/intel");
  },

  async audit(): Promise<ResponseEnvelope<SecurityAuditReport>> {
    const invoke = getTauriInvoke();
    if (invoke) return invoke("fe_audit");
    return httpJson("/api/audit");
  },

  async deobfMapping(path: string): Promise<ResponseEnvelope<DeobfSummary>> {
    const invoke = getTauriInvoke();
    if (invoke) return invoke("fe_deobf_mapping", { path });
    return httpJson("/api/deobf/mapping", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ path }),
    });
  },

  async deobfAuto(packageFilter?: string | null): Promise<ResponseEnvelope<DeobfSummary>> {
    const invoke = getTauriInvoke();
    if (invoke) {
      return invoke("fe_deobf_auto", { packageFilter: packageFilter ?? null });
    }
    return httpJson("/api/deobf/auto", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ package_filter: packageFilter ?? null }),
    });
  },

  async exportProject(opts: ExportOptionsInput): Promise<ResponseEnvelope<ExportSummary>> {
    const payload = {
      output_dir: opts.outputDir,
      package_filter: opts.packageFilter ?? null,
      export_java: opts.exportJava,
      export_smali: opts.exportSmali,
      export_resources: opts.exportResources,
      export_components: opts.exportComponents,
      export_structure: opts.exportStructure,
      export_native: opts.exportNative,
      export_native_binaries: opts.exportNativeBinaries,
      export_strings: opts.exportStrings,
      export_report: opts.exportReport,
      export_audit: opts.exportAudit,
      export_annotations: opts.exportAnnotations,
      export_gradle: opts.exportGradle,
      apply_annotations: opts.applyAnnotations,
      merge_inner_classes: opts.mergeInnerClasses ?? false,
    };
    const invoke = getTauriInvoke();
    if (invoke) {
      return invoke("fe_export", { options: payload });
    }
    return httpJson("/api/export", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
  },

  async manifestFull(): Promise<ResponseEnvelope<ManifestInfo>> {
    const invoke = getTauriInvoke();
    if (invoke) return invoke("fe_manifest", { view: "full" });
    return httpJson("/api/manifest?view=full");
  },

  async manifestXml(): Promise<ResponseEnvelope<{ xml: string }>> {
    const invoke = getTauriInvoke();
    if (invoke) return invoke("fe_manifest", { view: "xml" });
    return httpJson("/api/manifest?view=xml");
  },

  async signatures(): Promise<ResponseEnvelope<SignatureReport>> {
    const invoke = getTauriInvoke();
    if (invoke) return invoke("fe_sign");
    return httpJson("/api/sign");
  },

  async resources(search = "", limit = 300): Promise<
    ResponseEnvelope<{ mode: string; total_entries: number; items: ResourceEntry[] }>
  > {
    const invoke = getTauriInvoke();
    if (invoke) return invoke("fe_res", { search: search || null, limit });
    const params = new URLSearchParams({ limit: String(limit) });
    if (search) params.set("search", search);
    return httpJson(`/api/res?${params.toString()}`);
  },

  async resourceFile(file: string): Promise<ResponseEnvelope<ResourceFileResponse>> {
    const invoke = getTauriInvoke();
    if (invoke) return invoke("fe_res", { file });
    return httpJson(`/api/res?file=${encodeURIComponent(file)}`);
  },

  async tree(
    parentId?: string | null,
    offset = 0,
    limit = 500,
  ): Promise<TreeChildrenResponse> {
    const invoke = getTauriInvoke();
    if (invoke) {
      return invoke("fe_tree", {
        parentId: parentId ?? null,
        offset,
        limit,
      });
    }
    const params = new URLSearchParams({
      offset: String(offset),
      limit: String(limit),
    });
    if (parentId) params.set("parent", parentId);
    return httpJson(`/api/tree?${params.toString()}`);
  },

  async classes(
    query = "",
    limit = 200,
    cursor?: string | null,
  ): Promise<ResponseEnvelope<ClassesPage>> {
    const invoke = getTauriInvoke();
    if (invoke) {
      return invoke("fe_classes", {
        query: query || null,
        limit,
        cursor: cursor ?? null,
      });
    }
    const params = new URLSearchParams({ limit: String(limit) });
    if (query) params.set("query", query);
    if (cursor) params.set("cursor", cursor);
    return httpJson(`/api/classes?${params.toString()}`);
  },

  async outline(classId: string): Promise<ResponseEnvelope<ClassOutlineData>> {
    const invoke = getTauriInvoke();
    if (invoke) return invoke("fe_outline", { classId });
    return httpJson(`/api/outline?class=${encodeURIComponent(classId)}`);
  },

  async decompile(
    target: string,
    rawBoilerplate = false,
    foldCoroutines = false,
  ): Promise<ResponseEnvelope<DecompileResponse>> {
    const invoke = getTauriInvoke();
    if (invoke) return invoke("fe_decompile", { target, rawBoilerplate, foldCoroutines });
    const params = new URLSearchParams({ target });
    if (rawBoilerplate) params.set("raw_boilerplate", "1");
    if (foldCoroutines) params.set("fold_coroutines", "1");
    return httpJson(`/api/decompile?${params.toString()}`);
  },

  async disasm(target: string, cfg = true): Promise<ResponseEnvelope<DisasmResponse>> {
    const invoke = getTauriInvoke();
    if (invoke) return invoke("fe_disasm", { target, cfg });
    return httpJson(`/api/disasm?target=${encodeURIComponent(target)}&cfg=${cfg ? "1" : "0"}`);
  },

  /** 仅从 ZIP 中央目录瞬时列出 .so 文件清单，不提前解压全部原生库 */
  async nativeList(): Promise<ResponseEnvelope<{ mode: string; libraries: NativeLibSummary[] }>> {
    const invoke = getTauriInvoke();
    if (invoke) return invoke("fe_native", { member: null, strings: false, parseAll: false });
    return httpJson("/api/native?parse=0");
  },

  /** 按需解析单个 .so 的 ELF 加固信息、JNI 绑定与可打印字符串 */
  async nativeDetail(
    member: string,
    includeStrings = true,
  ): Promise<
    ResponseEnvelope<{
      mode: string;
      member: string;
      metadata: ElfMetadata;
      strings: { offset: number; value: string }[];
    }>
  > {
    const invoke = getTauriInvoke();
    if (invoke) return invoke("fe_native", { member, strings: includeStrings, parseAll: false });
    return httpJson(
      `/api/native?member=${encodeURIComponent(member)}&strings=${includeStrings ? "1" : "0"}`,
    );
  },

  /** 列出单个 .so 的函数表及从 JNI_OnLoad 自动提取的 RegisterNatives 动态 JNI 绑定 */
  async nativeFunctions(member: string): Promise<ResponseEnvelope<NativeFunctionsReport>> {
    const invoke = getTauriInvoke();
    if (invoke) return invoke("fe_native_functions", { member });
    return httpJson(`/api/native/functions?member=${encodeURIComponent(member)}`);
  },

  /** 导出 IDA Python 或 Ghidra Python 符号/加密常量同步脚本 */
  async nativeExportScript(
    member: string,
    tool: "ida" | "ghidra",
  ): Promise<ResponseEnvelope<{ member: string; tool: string; dynamic_jni_count: number; crypto_constant_count: number; script: string }>> {
    const invoke = getTauriInvoke();
    if (invoke) return invoke("fe_native_export_script", { member, tool });
    return httpJson(
      `/api/native/script?member=${encodeURIComponent(member)}&tool=${encodeURIComponent(tool)}`,
    );
  },

  /** 生成只读观测型 Frida 方法/类调用日志脚本（自动精确匹配重载） */
  async generateTraceScript(
    target: string,
    includeStack = false,
  ): Promise<ResponseEnvelope<{ class_name: string; method_filter?: string; hooked_methods: number; include_stack: boolean; script: string }>> {
    const invoke = getTauriInvoke();
    if (invoke) return invoke("fe_trace_script", { target, includeStack });
    return httpJson(
      `/api/dev/trace?target=${encodeURIComponent(target)}&stack=${includeStack ? "1" : "0"}`,
    );
  },

  /** 列出本机 ADB 已连接的 Android 设备/模拟器 */
  async adbDevices(): Promise<{
    adb_path: string;
    devices: { serial: string; state: string; model?: string; product?: string; device?: string }[];
  }> {
    const invoke = getTauriInvoke();
    if (invoke) return invoke("fe_adb_devices");
    return httpJson("/api/adb/devices");
  },

  /** 通过 `adb install -r` 安装调试/重打包 APK 到已连接设备 */
  async adbInstall(
    apkPath: string,
    serial?: string,
  ): Promise<{ adb_path: string; command: string; exit_code: number; success: boolean; stdout: string; stderr: string }> {
    const invoke = getTauriInvoke();
    if (invoke) return invoke("fe_adb_install", { apkPath, serial: serial ?? null });
    return httpJson("/api/adb/install", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ apk_path: apkPath, serial: serial ?? null }),
    });
  },

  /** 通过 `adb shell am start` 调试拉起 Activity 组件或 DeepLink */
  async adbLaunch(
    pkg: string,
    component?: string,
    uri?: string,
    serial?: string,
  ): Promise<{ adb_path: string; command: string; exit_code: number; success: boolean; stdout: string; stderr: string }> {
    const invoke = getTauriInvoke();
    if (invoke) {
      return invoke("fe_adb_launch", {
        package: pkg,
        component: component ?? null,
        uri: uri ?? null,
        serial: serial ?? null,
      });
    }
    return httpJson("/api/adb/launch", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        package: pkg,
        component: component ?? null,
        uri: uri ?? null,
        serial: serial ?? null,
      }),
    });
  },

  /** 反汇编与伪 C 提升指定 .so 函数（AArch64 / ARMv7 / Thumb-2） */
  async nativeDisasm(
    member: string,
    target: string,
    maxInsns = 512,
    externalDecomp = false,
  ): Promise<ResponseEnvelope<NativeFunctionDisasm>> {
    const invoke = getTauriInvoke();
    if (invoke) {
      return invoke("fe_native_disasm", {
        member,
        target,
        maxInsns,
        externalDecomp,
      });
    }
    return httpJson(
      `/api/native/disasm?member=${encodeURIComponent(member)}&target=${encodeURIComponent(target)}&max_insns=${maxInsns}&external=${externalDecomp ? "1" : "0"}`,
    );
  },

  async xrefs(toId: string, ifIndexed = true): Promise<ResponseEnvelope<XRefResponse>> {
    const invoke = getTauriInvoke();
    if (invoke) return invoke("fe_xref", { toId, ifIndexed });
    return httpJson(
      `/api/xref?to=${encodeURIComponent(toId)}&if_indexed=${ifIndexed ? "1" : "0"}`,
    );
  },

  async callgraph(
    from: string,
    depth = 2,
    direction = "both",
    ifIndexed = true,
  ): Promise<ResponseEnvelope<CallGraphResult>> {
    const invoke = getTauriInvoke();
    if (invoke) return invoke("fe_callgraph", { from, depth, direction, ifIndexed });
    return httpJson(
      `/api/callgraph?from=${encodeURIComponent(from)}&depth=${depth}&direction=${direction}&if_indexed=${ifIndexed ? "1" : "0"}`,
    );
  },

  async search(
    query: string,
    scopes: string[] = [],
    opts?: SearchOptions,
  ): Promise<ResponseEnvelope<SearchResponse>> {
    const invoke = getTauriInvoke();
    if (invoke) {
      return invoke("fe_search", {
        query,
        scopes,
        caseSensitive: Boolean(opts?.caseSensitive),
        exact: Boolean(opts?.exact),
        regex: Boolean(opts?.regex),
      });
    }
    const params = new URLSearchParams({ q: query });
    if (scopes.length > 0) params.set("scopes", scopes.join(","));
    if (opts?.caseSensitive) params.set("case", "1");
    if (opts?.exact) params.set("exact", "1");
    if (opts?.regex) params.set("regex", "1");
    return httpJson(`/api/search?${params.toString()}`);
  },

  async listAnnotations(): Promise<ResponseEnvelope<{ mode: string; items: AnnotationEntry[] }>> {
    const invoke = getTauriInvoke();
    if (invoke) return invoke("fe_annotate_list");
    return httpJson("/api/annotations");
  },

  async upsertAnnotation(
    canonical_id: string,
    kind: "rename" | "comment" | "tag" | "bookmark",
    value: string,
    explicitKey?: string,
  ): Promise<ResponseEnvelope<{ mode: string; entry: AnnotationEntry }>> {
    const key =
      explicitKey ??
      (kind === "rename"
        ? "alias"
        : kind === "comment"
          ? "note"
          : kind === "bookmark"
            ? "label"
            : value);
    const invoke = getTauriInvoke();
    if (invoke) {
      return invoke("fe_annotate_upsert", { canonicalId: canonical_id, kind, key, value });
    }
    return httpJson("/api/annotations", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ canonical_id, kind, key, value, author: "gui" }),
    });
  },

  async deleteAnnotation(
    canonical_id: string,
    kind: string,
    key?: string | null,
  ): Promise<ResponseEnvelope<{ mode: string; deleted: number }>> {
    const invoke = getTauriInvoke();
    if (invoke) {
      return invoke("fe_annotate_delete", {
        canonicalId: canonical_id,
        kind,
        key: key ?? null,
      });
    }
    return httpJson("/api/annotations/delete", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ canonical_id, kind, key: key ?? null }),
    });
  },

  async exportNotesFile(path: string): Promise<{ path: string; exported: number }> {
    const invoke = getTauriInvoke();
    if (invoke) {
      return invoke("fe_notes_export_file", { path });
    }
    const bundle = await this.exportNotesJson();
    return { path, exported: bundle.annotations.length };
  },

  async importNotesFile(path: string): Promise<{ imported: number }> {
    const invoke = getTauriInvoke();
    if (invoke) {
      return invoke("fe_notes_import_file", { path });
    }
    return httpJson("/api/notes/import", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ path }),
    });
  },

  async exportNotesJson(): Promise<PortableNotesBundle> {
    return httpJson("/api/notes/export");
  },

  async importNotesJson(json: string): Promise<{ imported: number }> {
    return httpJson("/api/notes/import", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ json }),
    });
  },

  async hierarchy(className: string): Promise<ResponseEnvelope<TypeHierarchyResponse>> {
    const invoke = getTauriInvoke();
    if (invoke) return invoke("fe_hierarchy", { className });
    return httpJson(`/api/hierarchy?class=${encodeURIComponent(className)}`);
  },

  async strings(
    query = "",
    category = "all",
    minLen = 4,
    offset = 0,
    limit = 120,
  ): Promise<ResponseEnvelope<StringsBrowserResponse>> {
    const invoke = getTauriInvoke();
    if (invoke) {
      return invoke("fe_strings", { query, category, minLen, offset, limit });
    }
    const params = new URLSearchParams({
      q: query,
      category,
      min_len: String(minLen),
      offset: String(offset),
      limit: String(limit),
    });
    return httpJson(`/api/strings?${params.toString()}`);
  },

  async decryptStrings(
    query = "",
    limit = 250,
  ): Promise<ResponseEnvelope<DecryptedStringsResponse>> {
    const invoke = getTauriInvoke();
    if (invoke) {
      return invoke("fe_strings_decrypt", { query, limit });
    }
    const params = new URLSearchParams({
      q: query,
      limit: String(limit),
    });
    return httpJson(`/api/strings/decrypt?${params.toString()}`);
  },

  async il2cpp(
    query = "",
    kind = "all",
    limit = 200,
  ): Promise<ResponseEnvelope<Il2CppMetadataResponse>> {
    const invoke = getTauriInvoke();
    if (invoke) {
      return invoke("fe_il2cpp", { query: query || null, kind, limit });
    }
    const params = new URLSearchParams({ kind, limit: String(limit) });
    if (query) params.set("q", query);
    return httpJson(`/api/il2cpp?${params.toString()}`);
  },

  async diffApk(
    otherPath: string,
    includeAudit = true,
  ): Promise<ResponseEnvelope<ApkDiffReport>> {
    const invoke = getTauriInvoke();
    if (invoke) {
      return invoke("fe_diff_apk", { otherPath, includeAudit });
    }
    return httpJson("/api/diff", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ other_path: otherPath, include_audit: includeAudit }),
    });
  },

  async diffClass(
    otherPath: string,
    className: string,
  ): Promise<ResponseEnvelope<ClassSourceDiff>> {
    const invoke = getTauriInvoke();
    if (invoke) {
      return invoke("fe_diff_class", { className });
    }
    return httpJson("/api/diff/class", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ other_path: otherPath, class_name: className }),
    });
  },

  async buildRepack(payload: BuildRepackRequest): Promise<RepackWorkflowResult> {
    const invoke = getTauriInvoke();
    if (invoke) return invoke("fe_build_repack", { payload });
    return httpJson("/api/build/repack", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
  },

  async buildResign(payload: BuildResignRequest): Promise<SignSummary> {
    const invoke = getTauriInvoke();
    if (invoke) return invoke("fe_build_resign", { payload });
    return httpJson("/api/build/resign", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
  },

  async buildSmaliAsm(payload: BuildSmaliAsmRequest): Promise<SmaliAssembleResult> {
    const invoke = getTauriInvoke();
    if (invoke) return invoke("fe_build_smali_asm", { payload });
    return httpJson("/api/build/smali-asm", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
  },

  async buildXmlCompile(payload: BuildXmlCompileRequest): Promise<XmlCompileResult> {
    const invoke = getTauriInvoke();
    if (invoke) return invoke("fe_build_xml_compile", { payload });
    return httpJson("/api/build/xml-compile", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
  },

  async listRules(): Promise<CustomRulesListReport> {
    const invoke = getTauriInvoke();
    if (invoke) return invoke("fe_rules_list");
    return httpJson("/api/rules");
  },

  async importRulesFile(path: string): Promise<ImportRulesReport> {
    const invoke = getTauriInvoke();
    if (invoke) return invoke("fe_rules_import_file", { path });
    return httpJson("/api/rules/import", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ path }),
    });
  },

  async importRulesText(content: string, filename = "custom-rules.yaml"): Promise<ImportRulesReport> {
    const invoke = getTauriInvoke();
    if (invoke) return invoke("fe_rules_import_text", { content, filename });
    return httpJson("/api/rules/import", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ content, filename }),
    });
  },

  async exportRulesFile(
    path: string,
    format?: "yaml" | "json",
    includeTemplate = true,
  ): Promise<ExportRulesReport> {
    const invoke = getTauriInvoke();
    if (invoke) {
      return invoke("fe_rules_export_file", {
        path,
        format: format ?? null,
        includeTemplate,
      });
    }
    return httpJson("/api/rules/export", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        format: format ?? "yaml",
        include_template: includeTemplate,
      }),
    });
  },

  async exportRulesContent(
    format: "yaml" | "json" = "yaml",
    includeTemplate = true,
  ): Promise<ExportRulesReport> {
    return httpJson("/api/rules/export", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        format,
        include_template: includeTemplate,
      }),
    });
  },

  async initRulesTemplate(): Promise<{ path: string }> {
    const invoke = getTauriInvoke();
    if (invoke) return invoke("fe_rules_init");
    return httpJson("/api/rules/init", { method: "POST" });
  },

  async deleteRuleFile(filename: string): Promise<{ filename: string; removed: boolean }> {
    const invoke = getTauriInvoke();
    if (invoke) return invoke("fe_rules_delete", { filename });
    return httpJson("/api/rules/delete", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ filename }),
    });
  },
};
