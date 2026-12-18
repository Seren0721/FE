import type { RefObject } from "react";
import {
  ArrowLeft,
  ArrowRight,
  Bookmark,
  Copy,
  FileCode,
  Hammer,
  Loader2,
  MessageSquarePlus,
  PanelRightClose,
  PanelRightOpen,
  Pencil,
  RotateCcw,
  Terminal,
  X,
} from "lucide-react";
import { feApi } from "../api/client";
import { useI18n } from "../i18n";
import type {
  CallGraphResult,
  ClassListItem,
  ClassOutlineData,
  DisasmMethodEntry,
  IndexedXRef,
  InspectSummary,
  ResourceEntry,
  SignatureReport,
  StagedArscPatch,
  StagedPatchSet,
} from "../types";
import { IS_MAC, MOD_SHIFT, modKey } from "../utils/platform";
import {
  type CodeMode,
  type WorkbenchPane,
  type WorkbenchTab,
} from "../workbenchTypes";
import { CfgGraphView } from "./CallGraphView";
import {
  CodeViewer,
  type CodeContextAction,
  type CodeViewerHandle,
  type CursorSnapshot,
  type SymbolJumpTarget,
} from "./CodeViewer";
import { FileTree } from "./FileTree";
import { RightInspectorPanel, type InspectorTab } from "./RightInspectorPanel";
import type { IndexState } from "./StatusBar";
import {
  ArscPanel,
  BinaryPreviewPanel,
  NativeInspectorPanel,
  SignaturePanel,
} from "./WorkbenchPanels";

export interface CodeWorkbenchProps {
  sha256: string;
  inspect: InspectSummary;
  showClassRightPanel: boolean;
  inspectorOpen: boolean;
  inspectorTab: InspectorTab;
  classAliases: Record<string, string>;
  modifiedClassesSet: Set<string>;
  modifiedFilesSet: Set<string>;
  arscModified: boolean;
  selectedTreeNodeId: string | null;
  classFilter: string;
  fileTreeInputRef: RefObject<HTMLInputElement | null>;
  classes: ClassListItem[];
  classesTotal: number;
  classesNextCursor: string | null;
  classesLoading: boolean;
  openTabs: WorkbenchTab[];
  activeTabId: string | null;
  navIndex: number;
  navHistoryLength: number;
  pane: WorkbenchPane;
  resources: ResourceEntry[];
  resourceTotal: number;
  resSearch: string;
  resLoading: boolean;
  signatures: SignatureReport | null;
  stagedPatches: StagedPatchSet;
  totalStagedCount: number;
  editingMode: boolean;
  codeViewerRef: RefObject<CodeViewerHandle | null>;
  classLoading: boolean;
  decompileMeta: { elapsedMs: number; cacheHit: boolean; anyFallback: boolean } | null;
  codeMode: CodeMode;
  foldCoroutines: boolean;
  javaCode: string;
  combinedSmali: string;
  disasmLoading: boolean;
  disasmMethods: DisasmMethodEntry[];
  outline: ClassOutlineData | null;
  xrefs: IndexedXRef[];
  visibleXrefs: IndexedXRef[];
  xrefFilter: string;
  xrefTargetLabel: string;
  xrefKindCounts: Record<string, number>;
  callGraph: CallGraphResult | null;
  indexState: IndexState;
  onClassFilterChange: (val: string) => void;
  onLoadMoreClasses: () => void;
  onOpenClass: (cls: string, fromHistory?: boolean, member?: string) => void;
  onSelectManifest: () => void;
  onSelectArsc: () => void;
  onSelectResourceFile: (fp: string, kind: string) => void;
  onSelectNativeLib: (member: string) => void;
  onSelectSignatures: () => void;
  onNavBack: () => void;
  onNavForward: () => void;
  onActivateTab: (tab: WorkbenchTab) => void;
  onCloseTab: (id: string) => void;
  onCloseOtherTabs: () => void;
  onToggleInspector: () => void;
  onInspectorTabChange: (tab: InspectorTab) => void;
  onResSearchChange: (val: string) => void;
  onStageArscPatch: (key: string, patch: StagedArscPatch) => void;
  onRevertArscPatch: (key: string) => void;
  onStageTextChange: (path: string, original: string, next: string, lang: "xml" | "smali" | "java") => void;
  onRevertTextPatch: (path: string) => void;
  onStageSmaliChange: (className: string, original: string, next: string) => void;
  onRevertSmaliPatch: (className: string) => void;
  onSetEditingMode: (next: boolean) => void;
  onOpenQuickRepack: () => void;
  onSetCodeMode: (mode: CodeMode) => void;
  onToggleFoldCoroutines: () => void;
  onSwitchJavaToSmaliEdit: () => void;
  onOpenAnnotateModal: (mode: "rename" | "comment") => void;
  onBookmarkCurrent: () => void;
  onSymbolJump: (target: SymbolJumpTarget) => void;
  onCodeContextAction: (action: CodeContextAction, snapshot: CursorSnapshot) => void;
  onXrefsLoaded: (items: IndexedXRef[], label: string) => void;
  onXrefFilterChange: (filter: string) => void;
  onCallGraphLoaded: (cg: CallGraphResult | null) => void;
  onToast: (msg: string) => void;
}

export function CodeWorkbench(props: CodeWorkbenchProps) {
  const { bi } = useI18n();
  const {
    sha256,
    inspect,
    showClassRightPanel,
    inspectorOpen,
    inspectorTab,
    classAliases,
    modifiedClassesSet,
    modifiedFilesSet,
    arscModified,
    selectedTreeNodeId,
    classFilter,
    fileTreeInputRef,
    classes,
    classesTotal,
    classesNextCursor,
    classesLoading,
    openTabs,
    activeTabId,
    navIndex,
    navHistoryLength,
    pane,
    resources,
    resourceTotal,
    resSearch,
    resLoading,
    signatures,
    stagedPatches,
    totalStagedCount,
    editingMode,
    codeViewerRef,
    classLoading,
    decompileMeta,
    codeMode,
    foldCoroutines,
    javaCode,
    combinedSmali,
    disasmLoading,
    disasmMethods,
    outline,
    xrefs,
    visibleXrefs,
    xrefFilter,
    xrefTargetLabel,
    xrefKindCounts,
    callGraph,
    indexState,
  } = props;

  const getCodeModeLabel = (m: CodeMode): string => {
    switch (m) {
      case "java":
        return "Java";
      case "smali":
        return "Smali";
      case "split":
        return bi("双栏对照", "Split");
      case "cfg":
        return bi("控制流图", "CFG");
    }
  };

  return (
    <div className={`workbench ${showClassRightPanel ? "" : "workbench-wide"}`}>
      <FileTree
        apkKey={sha256}
        mainPackage={inspect.manifest?.package}
        classAliases={classAliases}
        modifiedClasses={modifiedClassesSet}
        modifiedFiles={modifiedFilesSet}
        arscModified={arscModified}
        selectedNodeId={selectedTreeNodeId}
        filterText={classFilter}
        onFilterChange={props.onClassFilterChange}
        filterInputRef={fileTreeInputRef}
        filteredClasses={classes}
        filteredTotal={classesTotal}
        filteredHasMore={Boolean(classesNextCursor)}
        filteredLoading={classesLoading}
        onLoadMoreFiltered={props.onLoadMoreClasses}
        onSelectClass={(cls) => props.onOpenClass(cls)}
        onSelectManifest={props.onSelectManifest}
        onSelectArsc={props.onSelectArsc}
        onSelectResourceFile={props.onSelectResourceFile}
        onSelectNativeLib={props.onSelectNativeLib}
        onSelectSignatures={props.onSelectSignatures}
      />

      <section className="center-pane">
        {/* Clean Uncluttered Tabbar */}
        <div className="ide-tabbar">
          <div className="ide-nav-controls">
            <button
              className="tree-mini-btn"
              onClick={props.onNavBack}
              disabled={navIndex <= 0}
              title={bi(`后退 (${modKey("[")})`, `Back (${modKey("[")})`)}
            >
              <ArrowLeft size={12} />
            </button>
            <button
              className="tree-mini-btn"
              onClick={props.onNavForward}
              disabled={navIndex < 0 || navIndex >= navHistoryLength - 1}
              title={bi(`前进 (${modKey("]")})`, `Forward (${modKey("]")})`)}
            >
              <ArrowRight size={12} />
            </button>
          </div>

          <div className="ide-tabs-strip">
            {openTabs.length === 0 ? (
              <span style={{ fontSize: 11.5, color: "var(--text-muted)", padding: "0 8px" }}>
                {bi(
                  "从左侧目录树选择类、XML、图片或 `.so` 打开标签页",
                  "Select a class, XML, image, or `.so` from the left tree to open a tab",
                )}
              </span>
            ) : (
              openTabs.map((t) => {
                const isActive = t.id === activeTabId;
                const tabModified =
                  (t.kind === "class" && modifiedClassesSet.has(t.target)) ||
                  (t.kind === "manifest" && modifiedFilesSet.has("AndroidManifest.xml")) ||
                  (t.kind === "file" && modifiedFilesSet.has(t.target)) ||
                  (t.kind === "arsc" && arscModified);
                const tabLabel =
                  t.kind === "signatures" ? bi("APK 签名证书", "APK Signatures") : t.label;
                const tabTooltip =
                  t.kind === "signatures"
                    ? bi("APK 签名与 X.509 证书链", "APK Signatures & X.509 Certificate Chain")
                    : t.kind === "arsc"
                      ? bi("resources.arsc 资源表", "resources.arsc Resource Table")
                      : t.tooltip;
                return (
                  <div
                    key={t.id}
                    className={`ide-tab ${isActive ? "active" : ""}`}
                    title={tabTooltip}
                    onClick={() => props.onActivateTab(t)}
                  >
                    <span
                      className="ide-tab-label mono"
                      style={tabModified ? { color: "var(--accent)" } : undefined}
                    >
                      {tabLabel}
                    </span>
                    {tabModified && (
                      <span
                        className="mono"
                        title={bi("已修改，待重打包", "Modified — staged for repack")}
                        style={{ fontSize: 9.5, fontWeight: 700, color: "var(--accent)" }}
                      >
                        M
                      </span>
                    )}
                    <button
                      className="ide-tab-close"
                      title={bi(`关闭标签 (${modKey("W")})`, `Close tab (${modKey("W")})`)}
                      onClick={(e) => {
                        e.stopPropagation();
                        props.onCloseTab(t.id);
                      }}
                    >
                      <X size={11} />
                    </button>
                  </div>
                );
              })
            )}
          </div>

          <div className="ide-tabbar-actions">
            {openTabs.length > 1 && (
              <button
                className="tree-mini-btn"
                onClick={props.onCloseOtherTabs}
                title={bi(`关闭其他标签页 (${MOD_SHIFT}W)`, `Close other tabs (${MOD_SHIFT}W)`)}
              >
                {bi("关闭其他", "Close Others")}
              </button>
            )}
            {pane.kind === "class" && (
              <button
                className="tree-mini-btn"
                onClick={props.onToggleInspector}
                title={
                  inspectorOpen
                    ? bi("收起右侧大纲与引用面板", "Hide right Outline & XRef panel")
                    : bi("展开右侧大纲与引用面板", "Show right Outline & XRef panel")
                }
              >
                {inspectorOpen ? <PanelRightClose size={13} /> : <PanelRightOpen size={13} />}
              </button>
            )}
          </div>
        </div>

        {pane.kind === "binary" ? (
          <BinaryPreviewPanel
            key={pane.path}
            path={pane.path}
            data={pane.data}
            loading={pane.loading}
            onToast={props.onToast}
          />
        ) : pane.kind === "arsc" ? (
          <ArscPanel
            resources={resources}
            total={resourceTotal}
            search={resSearch}
            loading={resLoading}
            stagedArsc={stagedPatches.arscEntries}
            onStageArscPatch={props.onStageArscPatch}
            onRevertArscPatch={props.onRevertArscPatch}
            onSearchChange={props.onResSearchChange}
            onToast={props.onToast}
          />
        ) : pane.kind === "native" ? (
          <NativeInspectorPanel
            key={pane.member}
            member={pane.member}
            metadata={pane.metadata}
            strings={pane.strings}
            loading={pane.loading}
            onOpenClass={(cls) => props.onOpenClass(cls)}
          />
        ) : pane.kind === "signatures" ? (
          <SignaturePanel signatures={signatures} onToast={props.onToast} />
        ) : pane.kind === "text" ? (
          (() => {
            const stagedText = stagedPatches.textFiles[pane.path];
            const effectiveText = stagedText ? stagedText.content : pane.content;
            const isFileModified = Boolean(stagedText);
            return (
              <>
                <div className="editor-toolbar">
                  <span
                    className="mono"
                    style={{
                      fontWeight: 600,
                      overflow: "hidden",
                      textOverflow: "ellipsis",
                      whiteSpace: "nowrap",
                      maxWidth: 420,
                    }}
                    title={pane.path}
                  >
                    {pane.path}
                  </span>
                  <span className={`pill ${isFileModified ? "pill-warn" : ""}`}>
                    {pane.loading
                      ? bi("解码读取中…", "Decoding…")
                      : isFileModified
                        ? bi("已修改 · 待重打包", "Modified · Staged")
                        : editingMode
                          ? bi("原地编辑中", "Editing Inline")
                          : pane.language === "xml"
                            ? bi("XML 解码", "Decoded XML")
                            : bi("文本", "Text")}
                  </span>
                  <div style={{ display: "flex", gap: 6, marginLeft: "auto", alignItems: "center" }}>
                    {!pane.loading && (
                      <button
                        className={`btn ${editingMode ? "btn-primary" : ""}`}
                        onClick={() => {
                          const next = !editingMode;
                          props.onSetEditingMode(next);
                          if (next) {
                            window.setTimeout(() => codeViewerRef.current?.focusEditor(), 20);
                          }
                        }}
                        title={bi(
                          "原地编辑此文件，修改自动暂存，重打包时自动编译 AXML 或写回 APK",
                          "Edit inline — changes are auto-staged and compiled to AXML or written back on repack",
                        )}
                      >
                        <Pencil size={12} /> {editingMode ? bi("完成编辑", "Done") : bi("编辑此文件", "Edit File")}
                      </button>
                    )}
                    {isFileModified && (
                      <>
                        <button
                          className="btn"
                          onClick={() => props.onRevertTextPatch(pane.path)}
                          title={bi("撤销对该文件的全部修改", "Revert all edits to this file")}
                        >
                          <RotateCcw size={12} /> {bi("还原", "Revert")}
                        </button>
                        <button
                          className="btn"
                          style={{ borderColor: "var(--accent)", color: "var(--accent)" }}
                          onClick={props.onOpenQuickRepack}
                        >
                          <Hammer size={12} /> {bi("重打包", "Repack")}
                        </button>
                      </>
                    )}
                    <button
                      className="btn"
                      onClick={async () => {
                        await navigator.clipboard?.writeText(effectiveText);
                        props.onToast(bi(`已复制 ${pane.path} 内容`, `Copied ${pane.path} content`));
                      }}
                    >
                      <Copy size={12} /> {bi("复制", "Copy")}
                    </button>
                  </div>
                </div>
                <div className="split-editors">
                  <div className="editor-col">
                    <CodeViewer
                      ref={codeViewerRef}
                      value={effectiveText}
                      language={pane.language}
                      editable={!pane.loading && editingMode}
                      onChange={(nextVal) =>
                        props.onStageTextChange(pane.path, pane.content, nextVal, pane.language)
                      }
                      onSave={() =>
                        props.onToast(
                          bi(
                            `已暂存 ${pane.path}，点击顶部「重打包 (${Math.max(1, totalStagedCount)})」生成新 APK`,
                            `Staged ${pane.path} — click "Repack (${Math.max(1, totalStagedCount)})" above to build APK`,
                          ),
                        )
                      }
                      onSymbolJump={props.onSymbolJump}
                      onContextAction={props.onCodeContextAction}
                    />
                  </div>
                </div>
              </>
            );
          })()
        ) : pane.kind === "class" ? (
          (() => {
            const stagedSmali = stagedPatches.smaliClasses[pane.className];
            const effectiveSmali = stagedSmali ? stagedSmali.content : combinedSmali;
            const isClassModified = Boolean(stagedSmali);
            return (
              <>
                <div className="editor-toolbar">
                  <span
                    className="mono"
                    style={{
                      fontWeight: 600,
                      fontSize: 12,
                      overflow: "hidden",
                      textOverflow: "ellipsis",
                      whiteSpace: "nowrap",
                      maxWidth: 340,
                      color: isClassModified ? "var(--accent)" : "var(--text)",
                    }}
                    title={pane.className}
                  >
                    {pane.className}
                  </span>
                  {classLoading && (
                    <span
                      className="pill pill-warn"
                      style={{ display: "inline-flex", alignItems: "center", gap: 4 }}
                    >
                      <Loader2 size={11} className="spin" /> {bi("反编译中…", "Decompiling…")}
                    </span>
                  )}
                  {!classLoading && isClassModified && (
                    <span className="pill pill-warn">
                      {bi("Smali 已修改 · 待重打包", "Smali Modified · Staged")}
                    </span>
                  )}
                  {!classLoading && !isClassModified && decompileMeta && (
                    <span
                      className={`pill ${decompileMeta.anyFallback ? "pill-warn" : "pill-ok"}`}
                    >
                      {decompileMeta.cacheHit ? bi("缓存", "Cached") : `${decompileMeta.elapsedMs}ms`}
                      {decompileMeta.anyFallback ? bi(" · Smali降级", " · Smali fallback") : ""}
                    </span>
                  )}

                  <div
                    style={{
                      display: "flex",
                      alignItems: "center",
                      gap: 6,
                      marginLeft: "auto",
                      flexWrap: "wrap",
                    }}
                  >
                    <div className="segmented">
                      {(["java", "smali", "split", "cfg"] as CodeMode[]).map((m, idx) => {
                        const modeLabel = getCodeModeLabel(m);
                        return (
                          <button
                            key={m}
                            className={`seg-btn ${codeMode === m ? "active" : ""}`}
                            onClick={() => props.onSetCodeMode(m)}
                            title={bi(
                              `切换至 ${modeLabel} 视图 (${IS_MAC ? "⌥" : "Alt+"}${idx + 1})`,
                              `Switch to ${modeLabel} view (${IS_MAC ? "⌥" : "Alt+"}${idx + 1})`,
                            )}
                          >
                            {modeLabel}
                          </button>
                        );
                      })}
                    </div>

                    {(codeMode === "java" || codeMode === "split") && !classLoading && (
                      <button
                        className={`tree-mini-btn ${foldCoroutines ? "active" : ""}`}
                        style={
                          foldCoroutines
                            ? {
                                borderColor: "var(--accent-border)",
                                color: "var(--accent)",
                              }
                            : undefined
                        }
                        onClick={props.onToggleFoldCoroutines}
                        title={bi(
                          "折叠 Kotlin 协程状态机样板代码 (L$N / label / COROUTINE_SUSPENDED)",
                          "Fold Kotlin coroutine state-machine boilerplate (L$N / label / COROUTINE_SUSPENDED)",
                        )}
                      >
                        {foldCoroutines
                          ? bi("已折叠协程", "Coroutines Folded")
                          : bi("折叠协程", "Fold Coroutines")}
                      </button>
                    )}

                    {codeMode === "java" && !classLoading && (
                      <button
                        className="btn"
                        style={{
                          borderColor: "var(--accent-border)",
                          color: "var(--accent)",
                          padding: "3px 9px",
                          fontSize: 11.5,
                        }}
                        onClick={props.onSwitchJavaToSmaliEdit}
                        title={bi(
                          "Java 为反编译只读视图；点击直接切到该类可编译的 Smali 字节码原地修改并重打包",
                          "Java view is read-only; switch to editable Smali bytecode to patch and repack",
                        )}
                      >
                        <Hammer size={11} /> {bi("改代码 (Smali)", "Patch (Smali)")}
                      </button>
                    )}

                    {(codeMode === "smali" || codeMode === "split") && !disasmLoading && (
                      <>
                        <button
                          className={`btn ${editingMode ? "btn-primary" : ""}`}
                          style={{ padding: "3px 9px", fontSize: 11.5 }}
                          onClick={() => {
                            const next = !editingMode;
                            props.onSetEditingMode(next);
                            if (next) {
                              window.setTimeout(() => codeViewerRef.current?.focusEditor(), 20);
                            }
                          }}
                          title={bi(
                            "直接在当前窗口编辑 Smali 字节码，重打包时自动纯 Rust 汇编并无损替换原类",
                            "Edit Smali bytecode inline — assembled in pure Rust and patched losslessly on repack",
                          )}
                        >
                          <Pencil size={11} />{" "}
                          {editingMode ? bi("完成编辑", "Done") : bi("编辑 Smali", "Edit Smali")}
                        </button>
                        {isClassModified && (
                          <button
                            className="tree-mini-btn"
                            onClick={() => props.onRevertSmaliPatch(pane.className)}
                            title={bi("还原该类原始 Smali", "Revert original Smali for this class")}
                          >
                            <RotateCcw size={11} /> {bi("还原", "Revert")}
                          </button>
                        )}
                      </>
                    )}

                    {codeMode === "java" && (
                      <>
                        <button
                          className="tree-mini-btn"
                          onClick={() => props.onOpenAnnotateModal("rename")}
                          title={bi(
                            "修改 / 重命名光标处的参数、局部变量、方法、字段或类 (空格 Space / N / F2)",
                            "Rename parameter, local, method, field, or class at cursor (Space / N / F2)",
                          )}
                        >
                          <Pencil size={11} /> {bi("重命名", "Rename")}{" "}
                          <span className="mono" style={{ opacity: 0.6 }}>Space</span>
                        </button>
                        <button
                          className="tree-mini-btn"
                          onClick={() => props.onOpenAnnotateModal("comment")}
                          title={bi(
                            "为当前行、方法、字段或类添加备注 (单键 C)",
                            "Add note to current line, method, field, or class (C)",
                          )}
                        >
                          <MessageSquarePlus size={11} /> {bi("备注", "Note")}{" "}
                          <span className="mono" style={{ opacity: 0.6 }}>C</span>
                        </button>
                        <button
                          className="tree-mini-btn"
                          onClick={props.onBookmarkCurrent}
                          title={bi("加入书签 (单键 B)", "Add bookmark (B)")}
                        >
                          <Bookmark size={11} /> {bi("书签", "Bookmark")}{" "}
                          <span className="mono" style={{ opacity: 0.6 }}>B</span>
                        </button>
                        <button
                          className="tree-mini-btn"
                          onClick={async () => {
                            try {
                              const res = await feApi.generateTraceScript(pane.className, true);
                              await navigator.clipboard.writeText(res.data.script);
                              props.onToast(
                                bi(
                                  `已复制 Frida 观测日志脚本（${res.data.hooked_methods} 个方法重载）`,
                                  `Copied Frida trace script (${res.data.hooked_methods} method overloads)`,
                                ),
                              );
                            } catch (e) {
                              props.onToast(
                                bi(
                                  `生成观测脚本失败: ${String(e)}`,
                                  `Failed to generate trace script: ${String(e)}`,
                                ),
                              );
                            }
                          }}
                          title={bi(
                            "生成只读观测型 Frida 方法调用日志脚本并复制（含精确重载签名与调用栈）",
                            "Generate and copy read-only Frida method trace script (with overload signatures & stack traces)",
                          )}
                        >
                          <Terminal size={11} /> {bi("Trace 脚本", "Frida Trace")}
                        </button>
                      </>
                    )}
                  </div>
                </div>

                <div className="split-editors">
                  {codeMode === "java" && (
                    <div className="editor-col">
                      <CodeViewer
                        ref={codeViewerRef}
                        value={
                          classLoading
                            ? bi(
                                `// 正在按需反编译 ${pane.className}…`,
                                `// Decompiling ${pane.className}…`,
                              )
                            : javaCode
                        }
                        language="java"
                        onSymbolJump={props.onSymbolJump}
                        onContextAction={props.onCodeContextAction}
                      />
                    </div>
                  )}
                  {codeMode === "smali" && (
                    <div className="editor-col">
                      <CodeViewer
                        ref={codeViewerRef}
                        value={
                          disasmLoading
                            ? bi(
                                `# 正在反汇编 ${pane.className} 的 Dalvik 字节码…`,
                                `# Disassembling Dalvik bytecode for ${pane.className}…`,
                              )
                            : effectiveSmali || bi("# 暂无 Smali 反汇编", "# No Smali disassembly available")
                        }
                        language="smali"
                        editable={!disasmLoading && editingMode}
                        onChange={(nextVal) =>
                          props.onStageSmaliChange(pane.className, combinedSmali, nextVal)
                        }
                        onSave={() =>
                          props.onToast(
                            bi(
                              `已暂存 ${pane.className} 的 Smali 修改，点击顶部「重打包」生成新 APK`,
                              `Staged Smali edits for ${pane.className} — click "Repack" above to build APK`,
                            ),
                          )
                        }
                        onSymbolJump={props.onSymbolJump}
                        onContextAction={props.onCodeContextAction}
                      />
                    </div>
                  )}
                  {codeMode === "split" && (
                    <>
                      <div className="editor-col">
                        <CodeViewer
                          ref={codeViewerRef}
                          value={javaCode}
                          language="java"
                          onSymbolJump={props.onSymbolJump}
                          onContextAction={props.onCodeContextAction}
                        />
                      </div>
                      <div className="editor-col">
                        <CodeViewer
                          value={
                            disasmLoading
                              ? bi(`# 正在反汇编 ${pane.className}…`, `# Disassembling ${pane.className}…`)
                              : effectiveSmali
                          }
                          language="smali"
                          editable={!disasmLoading && editingMode}
                          onChange={(nextVal) =>
                            props.onStageSmaliChange(pane.className, combinedSmali, nextVal)
                          }
                          onSave={() =>
                            props.onToast(
                              bi(
                                `已暂存 ${pane.className} 的 Smali 修改，点击顶部「重打包」生成新 APK`,
                                `Staged Smali edits for ${pane.className} — click "Repack" above to build APK`,
                              ),
                            )
                          }
                          onSymbolJump={props.onSymbolJump}
                          onContextAction={props.onCodeContextAction}
                        />
                      </div>
                    </>
                  )}
                  {codeMode === "cfg" && (
                    <div className="scroll-page">
                      {disasmLoading ? (
                        <div className="empty-state">
                          <Loader2 size={20} color="var(--accent)" className="spin" />
                          <div>
                            {bi(
                              "正在构建方法控制流图 (CFG)…",
                              "Building method control flow graph (CFG)…",
                            )}
                          </div>
                        </div>
                      ) : (
                        disasmMethods.map((m) => (
                          <div key={m.canonical_id} className="card" style={{ marginBottom: 12 }}>
                            <div className="section-title mono">{m.signature}</div>
                            <CfgGraphView blocks={m.cfg?.blocks ?? []} />
                          </div>
                        ))
                      )}
                    </div>
                  )}
                </div>
              </>
            );
          })()
        ) : (
          <div className="empty-state">
            <FileCode size={32} color="var(--text-muted)" strokeWidth={1.5} />
            <div style={{ fontSize: 14.5, fontWeight: 600, color: "var(--text)" }}>
              {bi(
                "从左侧目录树选择任意类、清单、资源或 `.so` 文件",
                "Select any class, manifest, resource, or `.so` file from the left tree",
              )}
            </div>
            <div style={{ maxWidth: 440, lineHeight: 1.7, fontSize: 12 }}>
              {bi("按 ", "Press ")}
              <kbd className="kbd-key">{modKey("P")}</kbd>
              {bi(" 快速筛选类名 · 按 ", " to filter classes · ")}
              <kbd className="kbd-key">{modKey("K")}</kbd>
              {bi(" 全局全文检索 · 编辑器内支持 ", " for global search · Use ")}
              <kbd className="kbd-key">
                {IS_MAC ? bi("⌘+点击", "⌘+Click") : bi("Ctrl+点击", "Ctrl+Click")}
              </kbd>
              {bi(" 跳转与右键菜单。", " to jump or right-click for actions.")}
            </div>
          </div>
        )}
      </section>

      {/* Tabbed Right Inspector Island (Full Height per Tab!) */}
      {showClassRightPanel && (
        <RightInspectorPanel
          inspectorTab={inspectorTab}
          outline={outline}
          xrefs={xrefs}
          visibleXrefs={visibleXrefs}
          xrefFilter={xrefFilter}
          xrefTargetLabel={xrefTargetLabel}
          xrefKindCounts={xrefKindCounts}
          callGraph={callGraph}
          indexState={indexState}
          codeViewerRef={codeViewerRef}
          onInspectorTabChange={props.onInspectorTabChange}
          onXrefsLoaded={props.onXrefsLoaded}
          onXrefFilterChange={props.onXrefFilterChange}
          onCallGraphLoaded={props.onCallGraphLoaded}
          onOpenClass={props.onOpenClass}
        />
      )}
    </div>
  );
}
