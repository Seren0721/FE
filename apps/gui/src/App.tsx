import { Suspense, lazy, useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  feApi,
  pickApkFileNative,
  subscribeNativeFileDrop,
} from "./api/client";
import { ActivityRail } from "./components/ActivityRail";
import { AnnotateModal } from "./components/AnnotateModal";
import type {
  CodeContextAction,
  CodeViewerHandle,
  CursorSnapshot,
  SymbolJumpTarget,
} from "./components/CodeViewer";
import { CodeWorkbench } from "./components/CodeWorkbench";
import { DiagnosticsPage } from "./components/DiagnosticsPage";
import { OverviewPage, type OverviewTab } from "./components/OverviewPage";
import {
  PARSE_STEPS,
  ParsingOverlay,
  type ParsingModalState,
} from "./components/ParsingOverlay";
import { RecentProjectsModal } from "./components/RecentProjectsModal";
import type { InspectorTab } from "./components/RightInspectorPanel";
import { SearchModal } from "./components/SearchModal";
import { ShortcutsModal } from "./components/ShortcutsModal";
import { StatusBar, type IndexState } from "./components/StatusBar";
import type { ToolsSubTab } from "./components/ToolsWorkspace";
import { TopCommandBar } from "./components/TopCommandBar";
import { WelcomeScreen } from "./components/WelcomeScreen";
import { useAnnotations } from "./hooks/useAnnotations";
import { useRecentProjects } from "./hooks/useRecentProjects";
import { useStagedPatches } from "./hooks/useStagedPatches";
import { useWorkbenchShortcuts } from "./hooks/useWorkbenchShortcuts";
import { biStatic, useI18n } from "./i18n";
import { extractSuperClassName, inspectCursorContext } from "./utils/symbolJump";
import type {
  Anomaly,
  ApkSizeReport,
  AppIntelligenceReport,
  CacheSummary,
  CallGraphResult,
  ClassListItem,
  ClassOutlineData,
  CoverageGap,
  DeobfSummary,
  DisasmMethodEntry,
  IndexedXRef,
  InspectSummary,
  ManifestInfo,
  ResourceEntry,
  SearchHit,
  SecurityAuditReport,
  SignatureReport,
} from "./types";
import type {
  ActiveTab,
  CodeMode,
  WorkbenchPane,
  WorkbenchTab,
} from "./workbenchTypes";

const AuditPanel = lazy(() =>
  import("./components/AuditPanel").then((m) => ({ default: m.AuditPanel })),
);
const BuildWorkspace = lazy(() =>
  import("./components/BuildWorkspace").then((m) => ({ default: m.BuildWorkspace })),
);
const CacheManagerModal = lazy(() =>
  import("./components/CacheManagerModal").then((m) => ({ default: m.CacheManagerModal })),
);
const DiffPanel = lazy(() =>
  import("./components/DiffPanel").then((m) => ({ default: m.DiffPanel })),
);
const ExportModal = lazy(() =>
  import("./components/ExportModal").then((m) => ({ default: m.ExportModal })),
);
const QuickRepackModal = lazy(() =>
  import("./components/QuickRepackModal").then((m) => ({ default: m.QuickRepackModal })),
);
const ToolsWorkspace = lazy(() =>
  import("./components/ToolsWorkspace").then((m) => ({ default: m.ToolsWorkspace })),
);

function formatFileSize(bytes: number): string {
  if (bytes >= 1024 * 1024) {
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  }
  return `${(bytes / 1024).toFixed(1)} KiB`;
}

function basenameFromPath(p: string): string {
  const clean = p.replace(/\\/g, "/");
  const parts = clean.split("/");
  return parts[parts.length - 1] || p;
}

export function App() {
  const { bi } = useI18n();
  const [apkPathInput, setApkPathInput] = useState("");
  const [activeTab, setActiveTab] = useState<ActiveTab>("overview");
  const [overviewTab, setOverviewTab] = useState<OverviewTab>("profile");
  const [compExportOnly, setCompExportOnly] = useState(false);
  const [inspectorTab, setInspectorTab] = useState<InspectorTab>("outline");
  const [inspectorOpen, setInspectorOpen] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [toast, setToast] = useState<string | null>(null);
  const [searchOpen, setSearchOpen] = useState(false);
  const [searchPreset, setSearchPreset] = useState<{ query?: string; scope?: string }>({});
  const [exportOpen, setExportOpen] = useState(false);
  const [cacheOpen, setCacheOpen] = useState(false);
  const [cacheSummary, setCacheSummary] = useState<CacheSummary | null>(null);
  const [shortcutsOpen, setShortcutsOpen] = useState(false);
  const [toolsTab, setToolsTab] = useState<ToolsSubTab>("strings");
  const [toolsVisited, setToolsVisited] = useState(false);
  const [buildVisited, setBuildVisited] = useState(false);
  const [hierarchyTarget, setHierarchyTarget] = useState("");
  const [hierarchyNonce, setHierarchyNonce] = useState(0);
  const [decoderInitialText, setDecoderInitialText] = useState("");
  const [decoderNonce, setDecoderNonce] = useState(0);
  const [xrefFilter, setXrefFilter] = useState<string>("all");
  const [xrefTargetLabel, setXrefTargetLabel] = useState<string>("");
  const [dragHover, setDragHover] = useState(false);
  const [indexState, setIndexState] = useState<IndexState>("idle");

  const [parsing, setParsing] = useState<ParsingModalState>({
    active: false,
    fileName: "",
    stepIndex: 0,
    percent: 0,
    stageTitle: "",
    stageDetail: "",
    statsLine: "",
    canSkipIndex: false,
  });
  const skipModalRef = useRef(false);
  const loadGenRef = useRef(0);

  const [sha256, setSha256] = useState<string>("");
  const [inspect, setInspect] = useState<InspectSummary | null>(null);
  const [anomalies, setAnomalies] = useState<Anomaly[]>([]);
  const [coverageGaps, setCoverageGaps] = useState<CoverageGap[]>([]);

  const [manifest, setManifest] = useState<ManifestInfo | null>(null);
  const [manifestXml, setManifestXml] = useState<string>("");
  const [signatures, setSignatures] = useState<SignatureReport | null>(null);
  const [intel, setIntel] = useState<AppIntelligenceReport | null>(null);
  const [sizeReport, setSizeReport] = useState<ApkSizeReport | null>(null);
  const [sizeLoading, setSizeLoading] = useState(false);
  const [auditReport, setAuditReport] = useState<SecurityAuditReport | null>(null);
  const [auditElapsedMs, setAuditElapsedMs] = useState<number | null>(null);
  const [auditLoading, setAuditLoading] = useState(false);

  // IDE multi-tab bar + Back/Forward navigation history
  const [openTabs, setOpenTabs] = useState<WorkbenchTab[]>([]);
  const [activeTabId, setActiveTabId] = useState<string | null>(null);
  const [navHistory, setNavHistory] = useState<WorkbenchTab[]>([]);
  const [navIndex, setNavIndex] = useState<number>(-1);
  const navHistoryRef = useRef<WorkbenchTab[]>([]);
  const navIndexRef = useRef<number>(-1);

  // Embedded resources.arsc state (inside unified Code workbench)
  const [resources, setResources] = useState<ResourceEntry[]>([]);
  const [resourceTotal, setResourceTotal] = useState<number>(0);
  const [resSearch, setResSearch] = useState("");
  const [resLoaded, setResLoaded] = useState(false);
  const [resLoading, setResLoading] = useState(false);

  // Unified JADX Code Workbench state
  const [pane, setPane] = useState<WorkbenchPane>({ kind: "empty" });
  const [selectedTreeNodeId, setSelectedTreeNodeId] = useState<string | null>(null);

  const [classes, setClasses] = useState<ClassListItem[]>([]);
  const [classesTotal, setClassesTotal] = useState<number>(0);
  const [classesNextCursor, setClassesNextCursor] = useState<string | null>(null);
  const [classesLoading, setClassesLoading] = useState(false);
  const [classFilter, setClassFilter] = useState("");

  const [classLoading, setClassLoading] = useState(false);
  const [decompileMeta, setDecompileMeta] = useState<{
    elapsedMs: number;
    cacheHit: boolean;
    anyFallback: boolean;
  } | null>(null);
  const [outline, setOutline] = useState<ClassOutlineData | null>(null);
  const [javaCode, setJavaCode] = useState<string>("");
  const [disasmMethods, setDisasmMethods] = useState<DisasmMethodEntry[]>([]);
  const [classSmaliSource, setClassSmaliSource] = useState<string>("");
  const [disasmLoading, setDisasmLoading] = useState(false);
  const [codeMode, setCodeMode] = useState<CodeMode>("java");
  const [foldCoroutines, setFoldCoroutines] = useState(false);
  const [editingMode, setEditingMode] = useState(false);
  const [quickRepackOpen, setQuickRepackOpen] = useState(false);
  const [xrefs, setXrefs] = useState<IndexedXRef[]>([]);
  const [callGraph, setCallGraph] = useState<CallGraphResult | null>(null);

  const paneReqRef = useRef(0);
  const disasmLoadedForRef = useRef<string | null>(null);
  const pendingSmaliMethodRef = useRef<string | null>(null);
  const toastTimerRef = useRef<number | null>(null);
  const codeViewerRef = useRef<CodeViewerHandle | null>(null);
  const fileTreeInputRef = useRef<HTMLInputElement | null>(null);
  const pendingJumpMemberRef = useRef<{ className: string; member?: string; line?: number } | null>(
    null,
  );

  const selectedClass = pane.kind === "class" ? pane.className : null;

  const openApkByPathRef = useRef<(path: string) => Promise<void>>(async () => {});
  const openClassRef = useRef<
    (cls: string, fromHistory?: boolean, member?: string, targetLine?: number) => Promise<void>
  >(async () => {});

  const showToast = useCallback((msg: string) => {
    setToast(msg);
    if (toastTimerRef.current) {
      window.clearTimeout(toastTimerRef.current);
    }
    toastTimerRef.current = window.setTimeout(() => setToast(null), 2800);
  }, []);

  const refreshCacheSummary = useCallback(async () => {
    try {
      const summary = await feApi.listCache();
      setCacheSummary(summary);
    } catch (err) {
      console.debug("[FE] listCache skipped:", err);
    }
  }, []);

  const {
    recentOpen,
    setRecentOpen,
    recentProjects,
    refreshRecentProjects,
    handleOpenRecentModal,
    handleOpenRecentProject,
    handleTogglePinRecent,
    handleRemoveRecent,
    handleClearRecent,
  } = useRecentProjects(
    useCallback((path: string) => openApkByPathRef.current(path), []),
    showToast,
  );

  const {
    annotations,
    annotateReq,
    setAnnotateReq,
    classAliases,
    existingAnnotationsMap,
    refreshAnnotations,
    clearAnnotations,
    openAnnotateModal,
    handleSaveAnnotation,
    handleDeleteAnnotation,
    handleBookmarkCurrent,
    handleJumpToAnnotation,
  } = useAnnotations({
    selectedClass,
    javaCode,
    outline,
    codeViewerRef,
    openClass: useCallback(
      (cls, fromHistory, member, targetLine) =>
        openClassRef.current(cls, fromHistory, member, targetLine),
      [],
    ),
    showToast,
    setError,
  });

  const handleCacheChanged = useCallback(
    (s: CacheSummary) => {
      setCacheSummary(s);
      void refreshRecentProjects();
      if (sha256 && !s.entries.some((e) => e.apk_sha256 === sha256 && e.has_index)) {
        setIndexState("idle");
      }
    },
    [refreshRecentProjects, sha256],
  );

  const {
    stagedPatches,
    modifiedClassesSet,
    modifiedFilesSet,
    arscModified,
    totalStagedCount,
    resetStagedPatches,
    handleStageTextChange,
    handleStageSmaliChange,
    handleStageArscPatch,
    handleRevertTextPatch,
    handleRevertSmaliPatch,
    handleRevertArscPatch,
  } = useStagedPatches(showToast);

  const resetLazyState = useCallback(() => {
    setActiveTab("overview");
    setManifestXml("");
    setIntel(null);
    setAuditReport(null);
    setAuditElapsedMs(null);
    setAuditLoading(false);
    setResources([]);
    setResourceTotal(0);
    setResSearch("");
    setResLoaded(false);
    setClassFilter("");
    setPane({ kind: "empty" });
    setEditingMode(false);
    resetStagedPatches();
    setQuickRepackOpen(false);
    setClassSmaliSource("");
    setSelectedTreeNodeId(null);
    setOpenTabs([]);
    setActiveTabId(null);
    setNavHistory([]);
    setNavIndex(-1);
    navHistoryRef.current = [];
    navIndexRef.current = -1;
    setOutline(null);
    setJavaCode("");
    setDecompileMeta(null);
    setDisasmMethods([]);
    setXrefs([]);
    setXrefFilter("all");
    setXrefTargetLabel("");
    setCallGraph(null);
    clearAnnotations();
    setCodeMode("java");
    disasmLoadedForRef.current = null;
  }, []);

  const recordWorkbenchVisit = useCallback((tab: WorkbenchTab, fromHistory = false) => {
    setOpenTabs((prev) => {
      if (prev.some((t) => t.id === tab.id)) return prev;
      const next = [...prev, tab];
      return next.length > 20 ? next.slice(next.length - 20) : next;
    });
    setActiveTabId(tab.id);
    if (!fromHistory) {
      const curIdx = navIndexRef.current;
      const curHist = navHistoryRef.current;
      if (curIdx >= 0 && curHist[curIdx]?.id === tab.id) return;
      const trimmed = curHist.slice(0, curIdx + 1);
      trimmed.push(tab);
      const capped = trimmed.length > 60 ? trimmed.slice(trimmed.length - 60) : trimmed;
      navHistoryRef.current = capped;
      navIndexRef.current = capped.length - 1;
      setNavHistory(capped);
      setNavIndex(capped.length - 1);
    }
  }, []);

  const runSecurityAudit = useCallback(async () => {
    setAuditLoading(true);
    try {
      const res = await feApi.audit();
      setAuditReport(res.data);
      setAuditElapsedMs(res.stats.elapsed_ms);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setAuditLoading(false);
    }
  }, []);

  useEffect(() => {
    if (activeTab === "audit" && inspect && !auditReport && !auditLoading) {
      void runSecurityAudit();
    }
  }, [activeTab, inspect, auditReport, auditLoading, runSecurityAudit]);

  const runApkLoadPipeline = useCallback(
    async (pathToOpen: string | null) => {
      const gen = ++loadGenRef.current;
      skipModalRef.current = false;
      const startedAt = performance.now();
      const displayFile = pathToOpen
        ? basenameFromPath(pathToOpen)
        : biStatic("已加载的 APK 会话", "Loaded APK Session");

      setError(null);
      resetLazyState();
      setParsing({
        active: true,
        fileName: displayFile,
        stepIndex: 0,
        percent: 15,
        stageTitle: biStatic(...PARSE_STEPS[0]),
        stageDetail: biStatic(
          "正在通过零拷贝 mmap 打开安装包并并发解析 DEX 类目录…",
          "Opening package via zero-copy mmap and parsing DEX class tables in parallel…",
        ),
        statsLine: "",
        canSkipIndex: false,
      });

      try {
        const insp = pathToOpen ? await feApi.openApk(pathToOpen) : await feApi.inspect();
        if (loadGenRef.current !== gen) return;

        setSha256(insp.apk_sha256);
        setInspect(insp.data);
        setAnomalies(insp.anomalies);
        setCoverageGaps(insp.coverage_gaps);
        void refreshRecentProjects();

        const statsLine = biStatic(
          `${insp.data.dex_files.length} 个 DEX · ${insp.data.total_class_count.toLocaleString()} 个类 · ${formatFileSize(insp.data.file_size)}`,
          `${insp.data.dex_files.length} DEX · ${insp.data.total_class_count.toLocaleString()} classes · ${formatFileSize(insp.data.file_size)}`,
        );

        setParsing({
          active: true,
          fileName: insp.data.manifest?.package
            ? `${displayFile} (${insp.data.manifest.package})`
            : displayFile,
          stepIndex: 1,
          percent: 45,
          stageTitle: biStatic(...PARSE_STEPS[1]),
          stageDetail: biStatic(
            "正在读取组件导出面、深度链接、APK 签名完整性与目录树索引…",
            "Reading exported components, deep links, APK signature integrity & file tree index…",
          ),
          statsLine,
          canSkipIndex: false,
        });

        const [clsRes, manRes, sigRes, idxStatusRes, intelRes] = await Promise.allSettled([
          feApi.classes("", 200),
          feApi.manifestFull(),
          feApi.signatures(),
          feApi.indexStatus(),
          feApi.intel(),
        ]);
        if (loadGenRef.current !== gen) return;

        if (clsRes.status === "fulfilled") {
          setClasses(clsRes.value.data.items);
          setClassesTotal(clsRes.value.data.total_matched);
          setClassesNextCursor(clsRes.value.next_cursor);
        } else {
          setClasses([]);
          setClassesTotal(0);
          setClassesNextCursor(null);
        }
        if (manRes.status === "fulfilled") setManifest(manRes.value.data);
        else setManifest(null);
        if (sigRes.status === "fulfilled") setSignatures(sigRes.value.data);
        else setSignatures(null);
        if (intelRes.status === "fulfilled") setIntel(intelRes.value.data);
        else setIntel(null);
        setSizeReport(null);
        void refreshAnnotations();

        const alreadyIndexed = idxStatusRes.status === "fulfilled" && idxStatusRes.value.ready;

        if (alreadyIndexed) {
          setIndexState("ready");
          setParsing({
            active: true,
            fileName: insp.data.manifest?.package
              ? `${displayFile} (${insp.data.manifest.package})`
              : displayFile,
            stepIndex: 3,
            percent: 100,
            stageTitle: biStatic("命中本地持久化索引缓存，秒级就绪", "Hit local persistent index cache — ready instantly"),
            stageDetail: biStatic(
              "所有类目录、交叉引用与全文搜索索引已加载完成。",
              "All class tables, XRefs & full-text search indexes are loaded.",
            ),
            statsLine,
            canSkipIndex: false,
          });
        } else {
          setIndexState("building");
          setParsing({
            active: true,
            fileName: insp.data.manifest?.package
              ? `${displayFile} (${insp.data.manifest.package})`
              : displayFile,
            stepIndex: 2,
            percent: 72,
            stageTitle: biStatic(...PARSE_STEPS[2]),
            stageDetail: biStatic(
              "正在多线程扫描字节码交叉引用与字符串并写入本地 SQLite 缓存（仅首次需要，后续打开秒开）…",
              "Scanning bytecode XRefs & strings across threads into local SQLite cache (first open only; instant thereafter)…",
            ),
            statsLine,
            canSkipIndex: true,
          });

          const indexPromise = feApi
            .buildIndex()
            .then(() => {
              if (loadGenRef.current === gen) {
                setIndexState("ready");
                void refreshCacheSummary();
                void refreshRecentProjects();
                if (skipModalRef.current) {
                  showToast(
                    biStatic(
                      "后台全局索引已构建完成，现已支持交叉引用与全文检索",
                      "Background global index ready — XRefs & full-text search are now enabled",
                    ),
                  );
                }
              }
            })
            .catch(() => {
              if (loadGenRef.current === gen) {
                setIndexState("idle");
              }
            });

          await new Promise<void>((resolve) => {
            let done = false;
            const finish = () => {
              if (!done) {
                done = true;
                resolve();
              }
            };
            indexPromise.finally(finish);
            const poll = window.setInterval(() => {
              if (skipModalRef.current || loadGenRef.current !== gen) {
                window.clearInterval(poll);
                finish();
              }
            }, 80);
            indexPromise.finally(() => window.clearInterval(poll));
          });

          if (loadGenRef.current !== gen) return;

          if (!skipModalRef.current) {
            setParsing({
              active: true,
              fileName: insp.data.manifest?.package
                ? `${displayFile} (${insp.data.manifest.package})`
                : displayFile,
              stepIndex: 3,
              percent: 100,
              stageTitle: biStatic("解析完成，正在进入工作台…", "Analysis complete — entering workbench…"),
              stageDetail: biStatic(
                "全部 DEX 索引与 XRef 数据库已就绪。",
                "All DEX indexes and XRef database are ready.",
              ),
              statsLine,
              canSkipIndex: false,
            });
          }
        }

        if (!skipModalRef.current) {
          await new Promise((r) => window.setTimeout(r, 180));
        }
        if (loadGenRef.current !== gen) return;

        setParsing((prev) => ({ ...prev, active: false }));
        const elapsedSec = ((performance.now() - startedAt) / 1000).toFixed(2);
        const pkgLabel = insp.data.manifest?.package || displayFile;
        showToast(
          skipModalRef.current
            ? biStatic(
                `已打开 ${pkgLabel}（全局索引正在后台继续构建）`,
                `Opened ${pkgLabel} (global index continues building in background)`,
              )
            : biStatic(
                `解析完成：${pkgLabel} · ${insp.data.total_class_count.toLocaleString()} 个类 · 耗时 ${elapsedSec}s`,
                `Parsed ${pkgLabel} · ${insp.data.total_class_count.toLocaleString()} classes · ${elapsedSec}s`,
              ),
        );
      } catch (err) {
        if (loadGenRef.current !== gen) return;
        setParsing((prev) => ({ ...prev, active: false }));
        if (pathToOpen) {
          setError(err instanceof Error ? err.message : String(err));
        }
      }
    },
    [refreshAnnotations, refreshCacheSummary, refreshRecentProjects, resetLazyState, showToast],
  );

  useEffect(() => {
    void refreshCacheSummary();
    void refreshRecentProjects();
    feApi
      .inspect()
      .then(() => {
        void runApkLoadPipeline(null);
      })
      .catch(() => {});
  }, [refreshCacheSummary, refreshRecentProjects, runApkLoadPipeline]);

  const openApkByPath = useCallback(
    async (path: string) => {
      const trimmed = path.trim();
      if (!trimmed) return;
      setApkPathInput(trimmed);
      setActiveTab("overview");
      await runApkLoadPipeline(trimmed);
    },
    [runApkLoadPipeline],
  );
  openApkByPathRef.current = openApkByPath;

  const handleBrowseNativeApk = useCallback(async () => {
    try {
      const picked = await pickApkFileNative();
      if (picked) {
        await openApkByPath(picked);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }, [openApkByPath]);

  useEffect(() => {
    let cleanup: (() => void) | undefined;
    subscribeNativeFileDrop(
      (path) => {
        void openApkByPath(path);
      },
      (hovering) => setDragHover(hovering),
    ).then((fn) => {
      cleanup = fn;
    });
    return () => cleanup?.();
  }, [openApkByPath]);

  // 切换到总览「体积结构」子页签时按需加载 APK 体积构成报告
  useEffect(() => {
    if (!inspect || activeTab !== "overview" || overviewTab !== "size") return;
    if (sizeReport || sizeLoading) return;
    let cancelled = false;
    setSizeLoading(true);
    feApi
      .size()
      .then((res) => {
        if (!cancelled) setSizeReport(res.data);
      })
      .catch(() => {
        // 忽略错误
      })
      .finally(() => {
        if (!cancelled) setSizeLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [activeTab, inspect, overviewTab, sizeLoading, sizeReport]);

  // 仅当用户输入筛选词时，通过服务端防抖检索类名
  useEffect(() => {
    if (!inspect || !classFilter.trim()) return;
    let cancelled = false;
    const timer = window.setTimeout(async () => {
      setClassesLoading(true);
      try {
        const res = await feApi.classes(classFilter.trim(), 200);
        if (!cancelled) {
          setClasses(res.data.items);
          setClassesTotal(res.data.total_matched);
          setClassesNextCursor(res.next_cursor);
        }
      } catch {
        // 保留已有结果
      } finally {
        if (!cancelled) setClassesLoading(false);
      }
    }, 150);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [classFilter, inspect]);

  const handleLoadMoreClasses = async () => {
    if (!classesNextCursor || classesLoading) return;
    setClassesLoading(true);
    try {
      const res = await feApi.classes(classFilter.trim(), 200, classesNextCursor);
      setClasses((prev) => [...prev, ...res.data.items]);
      setClassesTotal(res.data.total_matched);
      setClassesNextCursor(res.next_cursor);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setClassesLoading(false);
    }
  };

  // 当工作台切换到 resources.arsc 视图时懒加载资源表 + 服务端防抖搜索
  useEffect(() => {
    if (!inspect || activeTab !== "code" || pane.kind !== "arsc") return;
    if (!resLoaded && !resLoading) {
      setResLoading(true);
      feApi
        .resources(resSearch.trim(), 300)
        .then((res) => {
          setResources(res.data.items);
          setResourceTotal(res.data.total_entries);
          setResLoaded(true);
        })
        .catch(() => {
          setResources([]);
          setResourceTotal(0);
          setResLoaded(true);
        })
        .finally(() => setResLoading(false));
    }
  }, [activeTab, inspect, pane.kind, resLoaded, resLoading, resSearch]);

  useEffect(() => {
    if (!inspect || activeTab !== "code" || pane.kind !== "arsc" || !resLoaded) return;
    let cancelled = false;
    const timer = window.setTimeout(async () => {
      setResLoading(true);
      try {
        const res = await feApi.resources(resSearch.trim(), 300);
        if (!cancelled) {
          setResources(res.data.items);
          setResourceTotal(res.data.total_entries);
        }
      } catch {
        if (!cancelled) setResources([]);
      } finally {
        if (!cancelled) setResLoading(false);
      }
    }, 180);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [resSearch, inspect, activeTab, pane.kind, resLoaded]);

  // 点击类：按需反编译 Java + 大纲 + 非阻塞 XRef，并支持跳转到指定方法/字段行或行号
  const openClass = useCallback(
    async (
      classIdOrName: string,
      fromHistory = false,
      targetMember?: string,
      targetLine?: number,
    ) => {
      const clean = classIdOrName.replace(/^class:/, "");
      const simpleName = clean.split(".").pop() || clean;
      recordWorkbenchVisit(
        {
          id: `class:${clean}`,
          kind: "class",
          label: `${simpleName}.java`,
          tooltip: clean,
          target: clean,
        },
        fromHistory,
      );

      // If already viewing this loaded class and only jumping to a member/line, scroll directly
      if (
        (targetMember || targetLine) &&
        pane.kind === "class" &&
        pane.className === clean &&
        !classLoading &&
        javaCode
      ) {
        setActiveTab("code");
        if (codeMode !== "java" && codeMode !== "split") {
          setCodeMode("java");
        }
        window.setTimeout(() => {
          if (targetLine) {
            codeViewerRef.current?.goToLine(targetLine);
          } else if (targetMember) {
            codeViewerRef.current?.jumpToMember(targetMember, true);
          }
        }, 30);
        return;
      }

      pendingJumpMemberRef.current =
        targetMember || targetLine
          ? { className: clean, member: targetMember, line: targetLine }
          : null;

      const reqId = ++paneReqRef.current;
      setPane({ kind: "class", className: clean });
      setSelectedTreeNodeId(clean);
      setActiveTab("code");
      setClassLoading(true);
      setDisasmMethods([]);
      setClassSmaliSource("");
      disasmLoadedForRef.current = null;
      setCallGraph(null);
      setXrefFilter("all");
      setXrefTargetLabel(simpleName);

      try {
        setError(null);
        const [outRes, decRes, xrRes] = await Promise.allSettled([
          feApi.outline(clean),
          feApi.decompile(clean, false, foldCoroutines),
          feApi.xrefs(clean, true),
        ]);
        if (paneReqRef.current !== reqId) return;

        if (outRes.status === "fulfilled") {
          setOutline(outRes.value.data);
          const firstMethod = outRes.value.data.outline.methods[0];
          if (firstMethod) {
            feApi
              .callgraph(firstMethod.canonical_id, 2, "both", true)
              .then((cg) => {
                if (paneReqRef.current === reqId) setCallGraph(cg.data);
              })
              .catch(() => {
                if (paneReqRef.current === reqId) setCallGraph(null);
              });
          }
        } else {
          setOutline(null);
        }

        if (decRes.status === "fulfilled") {
          setJavaCode(decRes.value.data.result.source_code);
          setDecompileMeta({
            elapsedMs: decRes.value.stats.elapsed_ms,
            cacheHit: decRes.value.stats.cache_hit,
            anyFallback: decRes.value.data.result.any_fallback,
          });
        } else {
          setJavaCode(biStatic(`// 反编译失败：${decRes.reason}`, `// Decompilation failed: ${decRes.reason}`));
          setDecompileMeta(null);
        }

        if (xrRes.status === "fulfilled") setXrefs(xrRes.value.data.items);
        else setXrefs([]);
      } catch (err) {
        if (paneReqRef.current === reqId) {
          setError(err instanceof Error ? err.message : String(err));
        }
      } finally {
        if (paneReqRef.current === reqId) {
          setClassLoading(false);
        }
      }
    },
    [classLoading, codeMode, foldCoroutines, javaCode, pane, recordWorkbenchVisit],
  );

  const handleToggleFoldCoroutines = useCallback(async () => {
    const next = !foldCoroutines;
    setFoldCoroutines(next);
    if (pane.kind !== "class") return;
    const reqId = ++paneReqRef.current;
    setClassLoading(true);
    try {
      const decRes = await feApi.decompile(pane.className, false, next);
      if (paneReqRef.current !== reqId) return;
      setJavaCode(decRes.data.result.source_code);
      setDecompileMeta({
        elapsedMs: decRes.stats.elapsed_ms,
        cacheHit: decRes.stats.cache_hit,
        anyFallback: decRes.data.result.any_fallback,
      });
    } catch (err) {
      if (paneReqRef.current === reqId) {
        setError(err instanceof Error ? err.message : String(err));
      }
    } finally {
      if (paneReqRef.current === reqId) {
        setClassLoading(false);
      }
    }
  }, [foldCoroutines, pane]);

  // Decompiled Java ready: execute pending member or line jump & flash highlight
  useEffect(() => {
    const pending = pendingJumpMemberRef.current;
    if (!pending || classLoading || pane.kind !== "class" || pane.className !== pending.className) {
      return;
    }
    if (!javaCode) return;
    pendingJumpMemberRef.current = null;
    const timer = window.setTimeout(() => {
      if (pending.line) {
        codeViewerRef.current?.goToLine(pending.line);
      } else if (pending.member) {
        codeViewerRef.current?.jumpToMember(pending.member, true);
      }
    }, 35);
    return () => window.clearTimeout(timer);
  }, [classLoading, javaCode, pane]);

  // 仅当切换到 Smali / 双栏对照 / 控制流图时才按需反汇编
  useEffect(() => {
    if (!selectedClass || codeMode === "java") return;
    if (disasmLoadedForRef.current === selectedClass) return;

    const targetClass = selectedClass;
    let cancelled = false;
    setDisasmLoading(true);
    feApi
      .disasm(targetClass, true)
      .then((res) => {
        if (!cancelled && disasmLoadedForRef.current !== targetClass) {
          disasmLoadedForRef.current = targetClass;
          setDisasmMethods(res.data.methods);
          setClassSmaliSource(res.data.class_smali ?? "");
        }
      })
      .catch(() => {
        if (!cancelled) {
          setDisasmMethods([]);
          setClassSmaliSource("");
        }
      })
      .finally(() => {
        if (!cancelled) setDisasmLoading(false);
      });

    return () => {
      cancelled = true;
    };
  }, [selectedClass, codeMode]);

  // 切换到 Smali 编辑模式并加载完成后，自动滚动定位到刚才在 Java 中查看的方法
  useEffect(() => {
    if (pane.kind !== "class" || codeMode !== "smali" || disasmLoading) return;
    const targetMethod = pendingSmaliMethodRef.current;
    if (!targetMethod) return;
    pendingSmaliMethodRef.current = null;
    const timer = window.setTimeout(() => {
      codeViewerRef.current?.jumpToSmaliMethod(targetMethod);
      if (editingMode) codeViewerRef.current?.focusEditor();
    }, 45);
    return () => window.clearTimeout(timer);
  }, [codeMode, disasmLoading, editingMode, pane.kind, classSmaliSource]);

  const handleSwitchJavaToSmaliEdit = useCallback(() => {
    const snap = codeViewerRef.current?.getCursorSnapshot();
    let enclosingMethod: string | null = null;
    if (snap && selectedClass) {
      const ctx = inspectCursorContext(javaCode, snap.lineNumber, snap.col, selectedClass, outline?.outline);
      if (ctx?.canonicalId.startsWith("method:")) {
        const hashIdx = ctx.canonicalId.indexOf("#");
        const parenIdx = ctx.canonicalId.indexOf("(", hashIdx);
        if (hashIdx !== -1 && parenIdx > hashIdx) {
          enclosingMethod = ctx.canonicalId.slice(hashIdx + 1, parenIdx);
        }
      }
    }
    pendingSmaliMethodRef.current = enclosingMethod;
    setCodeMode("smali");
    setEditingMode(true);
    showToast(
      enclosingMethod
        ? biStatic(
            `已切至 Smali 编辑模式并定位方法 ${enclosingMethod}()，改完点顶部「重打包」`,
            `Switched to Smali edit mode at ${enclosingMethod}() — click "Repack" above when done`,
          )
        : biStatic(
            "已切至 Smali 原地编辑模式，改完点顶部「重打包」即可生成新 APK",
            'Switched to inline Smali edit mode — click "Repack" above to build a new APK',
          ),
    );
  }, [javaCode, outline, selectedClass, showToast]);

  const openManifestInWorkbench = useCallback(
    async (fromHistory = false, targetLine?: number) => {
      recordWorkbenchVisit(
        {
          id: "manifest:AndroidManifest.xml",
          kind: "manifest",
          label: "AndroidManifest.xml",
          tooltip: "AndroidManifest.xml",
          target: "AndroidManifest.xml",
        },
        fromHistory,
      );
      const reqId = ++paneReqRef.current;
      setSelectedTreeNodeId("manifest:AndroidManifest.xml");
      setActiveTab("code");
      setPane({
        kind: "text",
        path: "AndroidManifest.xml",
        content: biStatic("<!-- 正在解码 AndroidManifest.xml… -->", "<!-- Decoding AndroidManifest.xml… -->"),
        language: "xml",
        loading: true,
      });
      try {
        const xml = manifestXml || (await feApi.manifestXml()).data.xml;
        if (!manifestXml) setManifestXml(xml);
        if (paneReqRef.current === reqId) {
          setPane({
            kind: "text",
            path: "AndroidManifest.xml",
            content: xml,
            language: "xml",
            loading: false,
          });
          if (targetLine && targetLine > 0) {
            window.setTimeout(() => codeViewerRef.current?.goToLine(targetLine), 40);
          }
        }
      } catch (err) {
        if (paneReqRef.current === reqId) {
          setPane({
            kind: "text",
            path: "AndroidManifest.xml",
            content: biStatic(
              `<!-- 解码失败：${err instanceof Error ? err.message : String(err)} -->`,
              `<!-- Decode failed: ${err instanceof Error ? err.message : String(err)} -->`,
            ),
            language: "xml",
            loading: false,
          });
        }
      }
    },
    [manifestXml, recordWorkbenchVisit],
  );

  const openArscInWorkbench = useCallback(
    (initialQuery?: string, fromHistory = false) => {
      recordWorkbenchVisit(
        {
          id: "arsc:resources.arsc",
          kind: "arsc",
          label: "resources.arsc",
          tooltip: biStatic("resources.arsc 资源表", "resources.arsc Resource Table"),
          target: "resources.arsc",
        },
        fromHistory,
      );
      ++paneReqRef.current;
      setSelectedTreeNodeId("arsc:resources.arsc");
      setActiveTab("code");
      if (typeof initialQuery === "string") {
        setResSearch(initialQuery);
      }
      setPane({ kind: "arsc" });
    },
    [recordWorkbenchVisit],
  );

  const openSignaturesInWorkbench = useCallback(
    (fromHistory = false) => {
      recordWorkbenchVisit(
        {
          id: "sign:signatures",
          kind: "signatures",
          label: biStatic("APK 签名证书", "APK Signatures"),
          tooltip: biStatic("APK 签名与 X.509 证书链", "APK Signatures & X.509 Certificate Chain"),
          target: "signatures",
        },
        fromHistory,
      );
      ++paneReqRef.current;
      setSelectedTreeNodeId("sign:signatures");
      setActiveTab("code");
      setPane({ kind: "signatures" });
    },
    [recordWorkbenchVisit],
  );

  const openResourceFileInWorkbench = useCallback(
    async (filePath: string, treeKind: string, fromHistory = false, targetLine?: number) => {
      recordWorkbenchVisit(
        {
          id: `file:${filePath}`,
          kind: "file",
          label: basenameFromPath(filePath),
          tooltip: filePath,
          target: filePath,
          treeKind,
        },
        fromHistory,
      );
      const reqId = ++paneReqRef.current;
      const isXml = treeKind === "xml" || filePath.toLowerCase().endsWith(".xml");
      const expectBinary = treeKind === "image" || treeKind === "audio" || treeKind === "file";
      setSelectedTreeNodeId(filePath);
      setActiveTab("code");

      if (expectBinary) {
        setPane({ kind: "binary", path: filePath, data: null, loading: true });
      } else {
        setPane({
          kind: "text",
          path: filePath,
          content: isXml
            ? biStatic(`<!-- 正在解码 ${filePath}… -->`, `<!-- Decoding ${filePath}… -->`)
            : biStatic(`// 正在读取 ${filePath}…`, `// Reading ${filePath}…`),
          language: isXml ? "xml" : "smali",
          loading: true,
        });
      }

      try {
        const res = await feApi.resourceFile(filePath);
        if (paneReqRef.current !== reqId) return;
        const d = res.data;
        if (d.mode === "file_binary") {
          setPane({ kind: "binary", path: filePath, data: d, loading: false });
        } else {
          setPane({
            kind: "text",
            path: filePath,
            content: d.xml ?? d.content ?? "",
            language: d.xml ? "xml" : "smali",
            loading: false,
          });
          if (targetLine && targetLine > 0) {
            window.setTimeout(() => codeViewerRef.current?.goToLine(targetLine), 40);
          }
        }
      } catch (err) {
        if (paneReqRef.current === reqId) {
          setPane({
            kind: "text",
            path: filePath,
            content: biStatic(
              `// 无法读取 ${filePath}：${err instanceof Error ? err.message : String(err)}`,
              `// Failed to read ${filePath}: ${err instanceof Error ? err.message : String(err)}`,
            ),
            language: "smali",
            loading: false,
          });
        }
      }
    },
    [recordWorkbenchVisit],
  );

  const openNativeLibInWorkbench = useCallback(
    async (member: string, fromHistory = false) => {
      recordWorkbenchVisit(
        {
          id: `native:${member}`,
          kind: "native",
          label: basenameFromPath(member),
          tooltip: member,
          target: member,
        },
        fromHistory,
      );
      const reqId = ++paneReqRef.current;
      setSelectedTreeNodeId(member);
      setActiveTab("code");
      setPane({
        kind: "native",
        member,
        metadata: null,
        strings: [],
        loading: true,
      });
      try {
        const res = await feApi.nativeDetail(member, true);
        if (paneReqRef.current !== reqId) return;
        setPane({
          kind: "native",
          member,
          metadata: res.data.metadata,
          strings: res.data.strings ?? [],
          loading: false,
        });
      } catch (err) {
        if (paneReqRef.current === reqId) {
          setError(err instanceof Error ? err.message : String(err));
          setPane({
            kind: "native",
            member,
            metadata: null,
            strings: [],
            loading: false,
          });
        }
      }
    },
    [recordWorkbenchVisit],
  );

  const activateWorkbenchTab = useCallback(
    (tab: WorkbenchTab, fromHistory = false) => {
      switch (tab.kind) {
        case "class":
          void openClass(tab.target, fromHistory);
          break;
        case "manifest":
          void openManifestInWorkbench(fromHistory);
          break;
        case "arsc":
          openArscInWorkbench(undefined, fromHistory);
          break;
        case "signatures":
          openSignaturesInWorkbench(fromHistory);
          break;
        case "file":
          void openResourceFileInWorkbench(tab.target, tab.treeKind ?? "file", fromHistory);
          break;
        case "native":
          void openNativeLibInWorkbench(tab.target, fromHistory);
          break;
      }
    },
    [
      openArscInWorkbench,
      openClass,
      openManifestInWorkbench,
      openNativeLibInWorkbench,
      openResourceFileInWorkbench,
      openSignaturesInWorkbench,
    ],
  );

  const handleNavBack = useCallback(() => {
    const idx = navIndexRef.current;
    if (idx <= 0) return;
    const nextIdx = idx - 1;
    navIndexRef.current = nextIdx;
    setNavIndex(nextIdx);
    const target = navHistoryRef.current[nextIdx];
    if (target) activateWorkbenchTab(target, true);
  }, [activateWorkbenchTab]);

  const handleNavForward = useCallback(() => {
    const idx = navIndexRef.current;
    const hist = navHistoryRef.current;
    if (idx < 0 || idx >= hist.length - 1) return;
    const nextIdx = idx + 1;
    navIndexRef.current = nextIdx;
    setNavIndex(nextIdx);
    const target = hist[nextIdx];
    if (target) activateWorkbenchTab(target, true);
  }, [activateWorkbenchTab]);

  const handleCloseTab = useCallback(
    (tabId: string) => {
      setOpenTabs((prev) => {
        const idx = prev.findIndex((t) => t.id === tabId);
        if (idx === -1) return prev;
        const next = prev.filter((t) => t.id !== tabId);
        if (activeTabId === tabId) {
          const fallback = next[Math.min(idx, next.length - 1)];
          if (fallback) {
            window.setTimeout(() => activateWorkbenchTab(fallback, false), 0);
          } else {
            setActiveTabId(null);
            setPane({ kind: "empty" });
            setSelectedTreeNodeId(null);
          }
        }
        return next;
      });
    },
    [activeTabId, activateWorkbenchTab],
  );

  const handleCloseOtherTabs = useCallback(() => {
    if (!activeTabId) return;
    setOpenTabs((prev) => prev.filter((t) => t.id === activeTabId));
  }, [activeTabId]);
  openClassRef.current = openClass;

  useEffect(() => {
    if (activeTab === "tools") setToolsVisited(true);
    if (activeTab === "build") setBuildVisited(true);
  }, [activeTab]);

  const openToolsPage = useCallback((sub: ToolsSubTab) => {
    setToolsTab(sub);
    setActiveTab("tools");
  }, []);

  const handleOpenDecoder = useCallback(
    (textOverride?: string) => {
      if (typeof textOverride === "string") {
        if (textOverride) {
          setDecoderInitialText(textOverride);
          setDecoderNonce((n) => n + 1);
        }
        openToolsPage("decoder");
        return;
      }
      const snap = codeViewerRef.current?.getCursorSnapshot();
      let initial = snap?.selectedText?.trim() || "";
      if (!initial && snap?.lineText) {
        const quoted = snap.lineText.match(/"([^"\\]*(?:\\.[^"\\]*)*)"/);
        initial = quoted?.[1] || snap.word || "";
      }
      if (initial) {
        setDecoderInitialText(initial);
        setDecoderNonce((n) => n + 1);
      }
      openToolsPage("decoder");
    },
    [openToolsPage],
  );

  const handleOpenHierarchy = useCallback(
    (classOverride?: string) => {
      const snap = codeViewerRef.current?.getCursorSnapshot();
      const target =
        classOverride ||
        (snap?.target?.kind === "class" ? snap.target.className : null) ||
        selectedClass ||
        "";
      if (target) {
        setHierarchyTarget(target);
        setHierarchyNonce((n) => n + 1);
      }
      openToolsPage("hierarchy");
    },
    [openToolsPage, selectedClass],
  );

  const handleSymbolJump = useCallback(
    async (target: SymbolJumpTarget) => {
      if (target.kind === "local_member") {
        const jumpedLocally = codeViewerRef.current?.jumpToMember(target.member, target.isMethod);
        if (jumpedLocally) {
          showToast(biStatic(`已定位到当前类成员：${target.member}`, `Jumped to member: ${target.member}`));
          return;
        }
        // Fallback: try superclass in APK for inherited methods/fields
        const sup = extractSuperClassName(javaCode);
        if (sup) {
          try {
            await feApi.outline(sup);
            await openClass(sup, false, target.member);
            return;
          } catch {
            // Superclass is likely Android/Java framework class
          }
        }
        showToast(
          biStatic(
            `未在当前类及 APK 父类中找到成员：${target.member}`,
            `Member not found in current class or APK superclasses: ${target.member}`,
          ),
        );
        return;
      }

      if (target.kind === "resource") {
        // Direct XML jump for `@layout/foo`, `R.layout.foo`, `@xml/bar`, `@menu/...`
        const xmlResTypes = new Set(["layout", "xml", "menu", "anim", "animator", "navigation", "drawable"]);
        if (target.resType && target.resName && xmlResTypes.has(target.resType)) {
          const candidatePath = `res/${target.resType}/${target.resName}.xml`;
          try {
            await feApi.resourceFile(candidatePath);
            await openResourceFileInWorkbench(candidatePath, "xml");
            showToast(biStatic(`已打开资源文件：${candidatePath}`, `Opened resource file: ${candidatePath}`));
            return;
          } catch {
            // Fallback to resources.arsc table filtered by type/name
          }
        }
        openArscInWorkbench(target.query);
        showToast(biStatic(`已跳转至资源检索：${target.query}`, `Jumped to resource lookup: ${target.query}`));
        return;
      }

      // Class (or cross-class Class#member) jump
      const tryOpenInApk = async (clsName: string): Promise<boolean> => {
        try {
          await feApi.outline(clsName);
          await openClass(clsName, false, target.member);
          return true;
        } catch {
          return false;
        }
      };

      if (await tryOpenInApk(target.className)) return;

      // Inner class `com.foo.Outer.Inner` -> `com.foo.Outer$Inner` fallback
      const lastDot = target.className.lastIndexOf(".");
      if (lastDot > 0) {
        const innerCandidate = `${target.className.slice(0, lastDot)}$${target.className.slice(lastDot + 1)}`;
        if (await tryOpenInApk(innerCandidate)) return;
      }

      // Suffix match via indexed classes
      const simple = target.className.split(".").pop() || target.className;
      try {
        const found = await feApi.classes(simple, 10);
        const exact = found.data.items.find(
          (c) =>
            c.name === target.className ||
            c.name.endsWith(`.${simple}`) ||
            c.name.endsWith(`$${simple}`),
        );
        if (exact) {
          await openClass(exact.name, false, target.member);
          return;
        }
      } catch {
        // ignore
      }
      showToast(
        biStatic(
          `${target.className} 为系统框架类或不在当前 APK DEX 中`,
          `${target.className} is a framework class or not in this APK's DEX`,
        ),
      );
    },
    [javaCode, openArscInWorkbench, openClass, openResourceFileInWorkbench, showToast],
  );

  const handleFindUsagesAtCursor = useCallback(async () => {
    if (!selectedClass) return;
    if (indexState !== "ready") {
      showToast(
        biStatic(
          "全局索引尚未就绪，请等待构建完成或点击顶部「构建全局索引」",
          "Global index is not ready yet — wait for indexing to finish or build it from the status bar",
        ),
      );
      return;
    }
    const { target, word } = codeViewerRef.current?.getSymbolAtCursor() ?? {
      target: null,
      word: null,
    };
    let queryTarget = selectedClass;
    let label = selectedClass.split(".").pop() || selectedClass;
    if (target?.kind === "class") {
      queryTarget = target.member ? `${target.className}#${target.member}` : target.className;
      label = queryTarget;
    } else if (target?.kind === "local_member") {
      queryTarget = `${selectedClass}#${target.member}`;
      label = target.member;
    } else if (target?.kind === "resource") {
      queryTarget = target.query;
      label = target.query;
    } else if (word) {
      queryTarget = `${selectedClass}#${word}`;
      label = word;
    }
    try {
      const res = await feApi.xrefs(queryTarget, true);
      setXrefs(res.data.items);
      setXrefFilter("all");
      setXrefTargetLabel(label);
      setInspectorOpen(true);
      setInspectorTab("xrefs");
      showToast(
        biStatic(
          `交叉引用 (XRef)：${label} 共命中 ${res.data.items.length} 处`,
          `XRefs for ${label}: ${res.data.items.length} matches`,
        ),
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }, [indexState, selectedClass, showToast]);

  const handleSearchStringFromPool = useCallback(
    async (strVal: string) => {
      if (indexState === "ready") {
        try {
          const res = await feApi.xrefs(`string:${strVal}`, true);
          if (res.data.items.length > 0) {
            const first = res.data.items[0];
            if (first.from_id.startsWith("method:") || first.from_id.startsWith("class:")) {
              const stripped = first.from_id.replace(/^(method|class):/, "");
              const [cls, rest] = stripped.split("#");
              const member = rest?.split(/[(:]/)[0];
              await openClass(cls, false, member);
            }
            setXrefs(res.data.items);
            setXrefFilter("string_ref");
            setXrefTargetLabel(`"${strVal.slice(0, 24)}${strVal.length > 24 ? "…" : ""}"`);
            setInspectorOpen(true);
            setInspectorTab("xrefs");
            showToast(
              biStatic(
                `字符串引用命中 ${res.data.items.length} 处，已定位至首个调用点`,
                `Found ${res.data.items.length} string XRefs — jumped to first call site`,
              ),
            );
            return;
          }
        } catch {
          // fallback to search modal
        }
      }
      setSearchPreset({ query: strVal, scope: "strings" });
      setSearchOpen(true);
    },
    [indexState, openClass, showToast],
  );

  const handleCodeContextAction = useCallback(
    (action: CodeContextAction, snapshot: CursorSnapshot) => {
      switch (action) {
        case "goto_def":
          if (snapshot.target) {
            void handleSymbolJump(snapshot.target);
          }
          break;
        case "find_xrefs":
          void handleFindUsagesAtCursor();
          break;
        case "type_hierarchy":
          handleOpenHierarchy(
            snapshot.target?.kind === "class" ? snapshot.target.className : undefined,
          );
          break;
        case "rename":
          openAnnotateModal("rename", snapshot);
          break;
        case "comment":
          openAnnotateModal("comment", snapshot);
          break;
        case "bookmark":
          void handleBookmarkCurrent(snapshot);
          break;
        case "decode": {
          const quoted = snapshot.lineText.match(/"([^"\\]*(?:\\.[^"\\]*)*)"/);
          handleOpenDecoder(snapshot.selectedText || quoted?.[1] || snapshot.word || "");
          break;
        }
      }
    },
    [
      handleBookmarkCurrent,
      handleFindUsagesAtCursor,
      handleOpenDecoder,
      handleOpenHierarchy,
      handleSymbolJump,
      openAnnotateModal,
    ],
  );

  const handleDeobfCompleted = useCallback(
    (summary: DeobfSummary) => {
      showToast(
        biStatic(
          `反混淆完成：共写入 ${summary.total_written} 条别名（类 ${summary.classes_renamed} / 方法 ${summary.methods_renamed} / 字段 ${summary.fields_renamed}）`,
          `Deobfuscation complete: ${summary.total_written} aliases written (${summary.classes_renamed} classes / ${summary.methods_renamed} methods / ${summary.fields_renamed} fields)`,
        ),
      );
      void refreshAnnotations();
      if (selectedClass) {
        void openClass(selectedClass, true);
      }
    },
    [openClass, refreshAnnotations, selectedClass, showToast],
  );

  // Unified JADX + IntelliJ IDEA + VS Code keyboard shortcut hub
  useWorkbenchShortcuts({
    parsingActive: parsing.active,
    hasInspect: Boolean(inspect),
    activeTab,
    paneKind: pane.kind,
    selectedClass,
    openTabs,
    activeTabId,
    searchOpen,
    exportOpen,
    cacheOpen,
    recentOpen,
    quickRepackOpen,
    shortcutsOpen,
    annotateReq,
    codeViewerRef,
    fileTreeInputRef,
    setAnnotateReq,
    setCacheOpen,
    setRecentOpen,
    setQuickRepackOpen,
    setShortcutsOpen,
    setExportOpen,
    setSearchOpen,
    setActiveTab,
    setCodeMode,
    onBrowseApk: handleBrowseNativeApk,
    onOpenRecent: handleOpenRecentModal,
    onOpenDecoder: handleOpenDecoder,
    onOpenToolsPage: openToolsPage,
    onOpenHierarchy: handleOpenHierarchy,
    onBookmarkCurrent: handleBookmarkCurrent,
    onNavBack: handleNavBack,
    onNavForward: handleNavForward,
    onActivateTab: activateWorkbenchTab,
    onCloseTab: handleCloseTab,
    onCloseOtherTabs: handleCloseOtherTabs,
    onFindUsagesAtCursor: handleFindUsagesAtCursor,
    onOpenAnnotateModal: openAnnotateModal,
    onToast: showToast,
  });

  const handleOpenApk = async (e: React.FormEvent) => {
    e.preventDefault();
    await openApkByPath(apkPathInput);
  };

  const handleTriggerBuildIndex = async () => {
    if (indexState === "building") return;
    setIndexState("building");
    try {
      await feApi.buildIndex();
      setIndexState("ready");
      void refreshCacheSummary();
      void refreshRecentProjects();
      showToast(
        biStatic("全局交叉引用与全文检索索引已就绪", "Global XRef & full-text search index is ready"),
      );
    } catch (err) {
      setIndexState("idle");
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleSelectSearchHit = (hit: SearchHit) => {
    if (hit.canonical_id.startsWith("class:")) {
      const stripped = hit.canonical_id.slice("class:".length);
      const lineMatch = stripped.match(/^(.*)#L(\d+)$/);
      if (lineMatch) {
        void openClass(lineMatch[1], false, undefined, Number(lineMatch[2]));
      } else {
        void openClass(hit.canonical_id);
      }
    } else if (hit.canonical_id.startsWith("method:") || hit.canonical_id.startsWith("field:")) {
      const stripped = hit.canonical_id.replace(/^(method|field):/, "");
      const [cls, rest] = stripped.split("#");
      const member = rest?.split(/[(:]/)[0];
      void openClass(cls, false, member);
    } else if (hit.canonical_id.startsWith("res:")) {
      const m = hit.title.match(/@([^\s)]+)/);
      openArscInWorkbench(m ? m[1] : hit.title.replace(/^@/, ""));
    } else if (hit.canonical_id.startsWith("file:")) {
      const raw = hit.canonical_id.slice("file:".length);
      const lineMatch = raw.match(/^(.*)#L(\d+)$/);
      const filePath = (lineMatch ? lineMatch[1] : raw).split(/[#@]/)[0];
      const targetLine = lineMatch ? Number(lineMatch[2]) : undefined;
      if (filePath === "AndroidManifest.xml") {
        void openManifestInWorkbench(false, targetLine);
      } else if (filePath === "resources.arsc" || filePath === "resources.pb") {
        openArscInWorkbench();
      } else if (filePath.endsWith(".so")) {
        void openNativeLibInWorkbench(filePath);
      } else if (filePath.endsWith(".dex")) {
        setActiveTab("tools");
        setToolsTab("strings");
      } else {
        const lower = filePath.toLowerCase();
        const kind = lower.endsWith(".xml")
          ? "xml"
          : /\.(png|webp|jpg|jpeg|gif|bmp|ico)$/.test(lower)
            ? "image"
            : "text";
        void openResourceFileInWorkbench(filePath, kind, false, targetLine);
      }
    } else if (hit.scope === "manifest") {
      void openManifestInWorkbench();
    } else if (hit.scope === "resources") {
      openArscInWorkbench(hit.title.replace(/^@/, ""));
    } else if (hit.scope === "native") {
      const member = hit.canonical_id
        .replace(/^(so|file):/, "")
        .split(/[!@]/)[0];
      if (member.endsWith(".so")) {
        void openNativeLibInWorkbench(member);
      } else {
        setActiveTab("code");
      }
    }
  };

  const combinedSmali = useMemo(() => {
    if (classSmaliSource) return classSmaliSource;
    return disasmMethods
      .map((m) => `.method ${m.signature}\n${m.smali}.end method`)
      .join("\n\n");
  }, [classSmaliSource, disasmMethods]);

  const totalNativeCount = useMemo(
    () => (inspect ? Object.values(inspect.native_libs_by_abi).flat().length : 0),
    [inspect],
  );

  const xrefKindCounts = useMemo(() => {
    const counts: Record<string, number> = {};
    for (const x of xrefs) {
      counts[x.kind] = (counts[x.kind] ?? 0) + 1;
    }
    return counts;
  }, [xrefs]);

  const visibleXrefs = useMemo(
    () => (xrefFilter === "all" ? xrefs : xrefs.filter((x) => x.kind === xrefFilter)),
    [xrefFilter, xrefs],
  );

  const showClassRightPanel = pane.kind === "class" && inspectorOpen;
  const auditAlertCount = auditReport
    ? auditReport.high_severity_code_count + auditReport.secret_count
    : 0;
  const diagCount = anomalies.length + coverageGaps.length;
  const exportedCompCount = useMemo(
    () => (manifest?.components ?? []).filter((c) => c.effective_exported).length,
    [manifest],
  );
  const filteredComponents = useMemo(() => {
    const all = manifest?.components ?? [];
    return compExportOnly ? all.filter((c) => c.effective_exported) : all;
  }, [compExportOnly, manifest]);

  return (
    <div className="app-shell">
      <TopCommandBar
        inspect={inspect}
        parsingActive={parsing.active}
        totalStagedCount={totalStagedCount}
        recentCount={recentProjects.length}
        cacheSummary={cacheSummary}
        apkPathInput={apkPathInput}
        onApkPathInputChange={setApkPathInput}
        onOpenSearch={() => setSearchOpen(true)}
        onOpenQuickRepack={() => setQuickRepackOpen(true)}
        onOpenExport={() => setExportOpen(true)}
        onOpenRecent={handleOpenRecentModal}
        onBrowseApk={() => void handleBrowseNativeApk()}
        onSubmitApkPath={handleOpenApk}
        onOpenCache={() => setCacheOpen(true)}
        onOpenShortcuts={() => setShortcutsOpen(true)}
      />

      {error && (
        <div className="error-banner">
          {bi("错误：", "Error: ")}
          {error}
        </div>
      )}
      {toast && (
        <div
          style={{
            position: "fixed",
            right: 18,
            bottom: 34,
            padding: "8px 14px",
            borderRadius: 6,
            background: "var(--bg-elevated)",
            border: "1px solid var(--accent-border)",
            borderLeft: "3px solid var(--accent)",
            color: "var(--text)",
            fontSize: 12,
            zIndex: 120,
            boxShadow: "0 14px 36px rgba(0,0,0,0.7)",
          }}
        >
          {toast}
        </div>
      )}

      {/* 2. Middle Body: Left Vertical Activity Rail + Main Content Stage */}
      <div className="ide-body">
        <ActivityRail
          activeTab={activeTab}
          hasInspect={Boolean(inspect)}
          auditAlertCount={auditAlertCount}
          diagCount={diagCount}
          annotationCount={annotations.length}
          totalStagedCount={totalStagedCount}
          onSelectTab={setActiveTab}
          onOpenTools={() => {
            if (!inspect) setToolsTab("decoder");
            setActiveTab("tools");
          }}
        />

        <main className="main-area">
          {dragHover && !parsing.active && (
            <div className="modal-backdrop" style={{ alignItems: "center", paddingTop: 0 }}>
              <div
                className="card"
                style={{
                  padding: "32px 48px",
                  borderColor: "var(--accent)",
                  textAlign: "center",
                  fontSize: 15,
                  fontWeight: 600,
                  color: "var(--text)",
                }}
              >
                {bi("松开鼠标即可在 FE 中解析此 APK", "Drop to analyze this APK in FE")}
              </div>
            </div>
          )}

          <ParsingOverlay
            parsing={parsing}
            onSkipToBackground={() => {
              skipModalRef.current = true;
              setParsing((prev) => ({ ...prev, active: false }));
            }}
          />

          {(toolsVisited || activeTab === "tools") && (
            <Suspense
              fallback={<div className="empty-state">{bi("加载逆向工具箱…", "Loading Reverse Tools…")}</div>}
            >
              <ToolsWorkspace
                visible={activeTab === "tools"}
                subTab={toolsTab}
                onChangeSubTab={setToolsTab}
                hasApk={Boolean(inspect)}
                apkKey={sha256}
                packageName={inspect?.manifest?.package}
                annotations={annotations}
                hierarchyTarget={hierarchyTarget}
                hierarchyNonce={hierarchyNonce}
                decoderInitialText={decoderInitialText}
                decoderNonce={decoderNonce}
                onBackToCode={() => setActiveTab(inspect ? "code" : "overview")}
                onOpenClass={(cls) => void openClass(cls)}
                onSearchString={(val) => void handleSearchStringFromPool(val)}
                onDecodeString={(val) => handleOpenDecoder(val)}
                onJumpAnnotation={handleJumpToAnnotation}
                onDeleteAnnotation={(entry) =>
                  handleDeleteAnnotation(entry.canonical_id, entry.kind, entry.key)
                }
                onRefreshAnnotations={async () => {
                  await refreshAnnotations();
                  if (selectedClass) await openClass(selectedClass, true);
                }}
                onDeobfCompleted={handleDeobfCompleted}
                onToast={showToast}
              />
            </Suspense>
          )}

          {(buildVisited || activeTab === "build") && (
            <Suspense
              fallback={
                <div className="empty-state">
                  {bi("加载改包与签名工作台…", "Loading Build & Sign Workspace…")}
                </div>
              }
            >
              <BuildWorkspace
                visible={activeTab === "build"}
                currentApkPath={apkPathInput}
                currentClassName={selectedClass}
                currentClassSmali={
                  selectedClass
                    ? (stagedPatches.smaliClasses[selectedClass]?.content ?? combinedSmali)
                    : combinedSmali
                }
                stagedPatches={stagedPatches}
                onJumpClass={(cls) => {
                  setCodeMode("smali");
                  setEditingMode(true);
                  void openClass(cls);
                }}
                onJumpFile={(fp) => {
                  setEditingMode(true);
                  if (fp === "AndroidManifest.xml") {
                    void openManifestInWorkbench();
                  } else {
                    void openResourceFileInWorkbench(fp, fp.endsWith(".xml") ? "xml" : "text");
                  }
                }}
                onRevertSmali={handleRevertSmaliPatch}
                onRevertText={handleRevertTextPatch}
                onRevertArsc={handleRevertArscPatch}
                onClearAllStaged={() => {
                  resetStagedPatches();
                  showToast(biStatic("已清空全部待打包修改", "Cleared all staged repack edits"));
                }}
                onOpenBuiltApk={(p) => {
                  setApkPathInput(p);
                  setActiveTab("overview");
                  void runApkLoadPipeline(p);
                }}
                onToast={showToast}
              />
            </Suspense>
          )}

          {activeTab === "tools" || activeTab === "build" ? null : !inspect ? (
            <WelcomeScreen
              parsingActive={parsing.active}
              cacheSummary={cacheSummary}
              recentProjects={recentProjects}
              onBrowseApk={handleBrowseNativeApk}
              onOpenRecent={handleOpenRecentProject}
              onTogglePinRecent={(e) => void handleTogglePinRecent(e)}
              onRemoveRecent={(e) => void handleRemoveRecent(e)}
              onClearRecent={(m) => void handleClearRecent(m)}
              onOpenDecoder={() => handleOpenDecoder("")}
              onOpenCache={() => setCacheOpen(true)}
            />
          ) : activeTab === "overview" ? (
            <OverviewPage
              inspect={inspect}
              manifest={manifest}
              signatures={signatures}
              intel={intel}
              sizeReport={sizeReport}
              sizeLoading={sizeLoading}
              sha256={sha256}
              anomalies={anomalies}
              coverageGaps={coverageGaps}
              overviewTab={overviewTab}
              compExportOnly={compExportOnly}
              exportedCompCount={exportedCompCount}
              totalNativeCount={totalNativeCount}
              filteredComponents={filteredComponents}
              formatFileSize={formatFileSize}
              onOverviewTabChange={setOverviewTab}
              onCompExportOnlyChange={setCompExportOnly}
              onOpenSignatures={() => openSignaturesInWorkbench()}
              onOpenCodeTab={() => setActiveTab("code")}
              onOpenAuditTab={() => setActiveTab("audit")}
              onOpenClass={(cls) => void openClass(cls)}
              onOpenNative={(member) => void openNativeLibInWorkbench(member)}
              onSearchEvidence={(query) => {
                setSearchPreset({ query });
                setSearchOpen(true);
              }}
              onJumpToPackage={(pkg) => {
                setClassFilter(pkg);
                setActiveTab("code");
              }}
              onToast={showToast}
            />
          ) : activeTab === "code" ? (
            <CodeWorkbench
              sha256={sha256}
              inspect={inspect}
              showClassRightPanel={showClassRightPanel}
              inspectorOpen={inspectorOpen}
              inspectorTab={inspectorTab}
              classAliases={classAliases}
              modifiedClassesSet={modifiedClassesSet}
              modifiedFilesSet={modifiedFilesSet}
              arscModified={arscModified}
              selectedTreeNodeId={selectedTreeNodeId}
              classFilter={classFilter}
              fileTreeInputRef={fileTreeInputRef}
              classes={classes}
              classesTotal={classesTotal}
              classesNextCursor={classesNextCursor}
              classesLoading={classesLoading}
              openTabs={openTabs}
              activeTabId={activeTabId}
              navIndex={navIndex}
              navHistoryLength={navHistory.length}
              pane={pane}
              resources={resources}
              resourceTotal={resourceTotal}
              resSearch={resSearch}
              resLoading={resLoading}
              signatures={signatures}
              stagedPatches={stagedPatches}
              totalStagedCount={totalStagedCount}
              editingMode={editingMode}
              codeViewerRef={codeViewerRef}
              classLoading={classLoading}
              decompileMeta={decompileMeta}
              codeMode={codeMode}
              foldCoroutines={foldCoroutines}
              javaCode={javaCode}
              combinedSmali={combinedSmali}
              disasmLoading={disasmLoading}
              disasmMethods={disasmMethods}
              outline={outline}
              xrefs={xrefs}
              visibleXrefs={visibleXrefs}
              xrefFilter={xrefFilter}
              xrefTargetLabel={xrefTargetLabel}
              xrefKindCounts={xrefKindCounts}
              callGraph={callGraph}
              indexState={indexState}
              onClassFilterChange={setClassFilter}
              onLoadMoreClasses={handleLoadMoreClasses}
              onOpenClass={(cls, fromHistory, member) => void openClass(cls, fromHistory, member)}
              onSelectManifest={() => void openManifestInWorkbench()}
              onSelectArsc={() => openArscInWorkbench()}
              onSelectResourceFile={(fp, kind) => void openResourceFileInWorkbench(fp, kind)}
              onSelectNativeLib={(member) => void openNativeLibInWorkbench(member)}
              onSelectSignatures={() => openSignaturesInWorkbench()}
              onNavBack={handleNavBack}
              onNavForward={handleNavForward}
              onActivateTab={activateWorkbenchTab}
              onCloseTab={handleCloseTab}
              onCloseOtherTabs={handleCloseOtherTabs}
              onToggleInspector={() => setInspectorOpen((v) => !v)}
              onInspectorTabChange={setInspectorTab}
              onResSearchChange={setResSearch}
              onStageArscPatch={handleStageArscPatch}
              onRevertArscPatch={handleRevertArscPatch}
              onStageTextChange={handleStageTextChange}
              onRevertTextPatch={handleRevertTextPatch}
              onStageSmaliChange={handleStageSmaliChange}
              onRevertSmaliPatch={handleRevertSmaliPatch}
              onSetEditingMode={setEditingMode}
              onOpenQuickRepack={() => setQuickRepackOpen(true)}
              onSetCodeMode={setCodeMode}
              onToggleFoldCoroutines={handleToggleFoldCoroutines}
              onSwitchJavaToSmaliEdit={handleSwitchJavaToSmaliEdit}
              onOpenAnnotateModal={openAnnotateModal}
              onBookmarkCurrent={() => void handleBookmarkCurrent()}
              onSymbolJump={handleSymbolJump}
              onCodeContextAction={handleCodeContextAction}
              onXrefsLoaded={(items, label) => {
                setXrefs(items);
                setXrefFilter("all");
                setXrefTargetLabel(label);
              }}
              onXrefFilterChange={setXrefFilter}
              onCallGraphLoaded={setCallGraph}
              onToast={showToast}
            />
          ) : activeTab === "audit" ? (
            <Suspense
              fallback={<div className="empty-state">{bi("加载安全审计视图…", "Loading Security Audit…")}</div>}
            >
              <AuditPanel
                report={auditReport}
                elapsedMs={auditElapsedMs}
                loading={auditLoading}
                onRescan={() => void runSecurityAudit()}
                onOpenClass={(cls, member) => void openClass(cls, false, member)}
                onOpenFile={(filePath) => {
                  if (filePath === "AndroidManifest.xml") {
                    void openManifestInWorkbench();
                  } else {
                    const kind = filePath.toLowerCase().endsWith(".xml") ? "xml" : "text";
                    void openResourceFileInWorkbench(filePath, kind);
                  }
                }}
                onOpenNative={(member) => void openNativeLibInWorkbench(member)}
                onDecodeText={(txt) => handleOpenDecoder(txt)}
                onToast={showToast}
              />
            </Suspense>
          ) : activeTab === "diff" ? (
            <Suspense
              fallback={<div className="empty-state">{bi("加载双版本对比视图…", "Loading APK Diff View…")}</div>}
            >
              <DiffPanel
                basePackage={inspect.manifest?.package ?? "-"}
                baseVersion={`${inspect.manifest?.version_name ?? "-"} (${inspect.manifest?.version_code ?? "-"})`}
                onOpenBaseClass={(cls) => void openClass(cls)}
                onToast={showToast}
              />
            </Suspense>
          ) : (
            <DiagnosticsPage anomalies={anomalies} coverageGaps={coverageGaps} />
          )}
        </main>
      </div>

      {/* 3. Slim Bottom Precision Status Bar */}
      <StatusBar
        inspect={inspect}
        indexState={indexState}
        selectedClass={selectedClass}
        annotationCount={annotations.length}
        formatFileSize={formatFileSize}
        onTriggerBuildIndex={handleTriggerBuildIndex}
        onOpenNotes={() => openToolsPage("notes")}
      />

      <SearchModal
        open={searchOpen}
        initialQuery={searchPreset.query}
        initialScope={searchPreset.scope}
        onClose={() => {
          setSearchOpen(false);
          setSearchPreset({});
        }}
        onSelectHit={handleSelectSearchHit}
      />

      {exportOpen && (
        <Suspense fallback={null}>
          <ExportModal
            open={exportOpen}
            onClose={() => setExportOpen(false)}
            packageName={inspect?.manifest?.package}
            totalClasses={inspect?.total_class_count ?? 0}
            componentCount={manifest?.components.length ?? 0}
            nativeLibCount={
              inspect
                ? Object.values(inspect.native_libs_by_abi).reduce((acc, arr) => acc + arr.length, 0)
                : 0
            }
            annotationCount={annotations.length}
            onToast={showToast}
          />
        </Suspense>
      )}

      <AnnotateModal
        request={annotateReq}
        existingAnnotations={existingAnnotationsMap}
        onClose={() => setAnnotateReq(null)}
        onSave={handleSaveAnnotation}
        onDelete={handleDeleteAnnotation}
      />

      {quickRepackOpen && (
        <Suspense fallback={null}>
          <QuickRepackModal
            open={quickRepackOpen}
            baseApkPath={apkPathInput}
            staged={stagedPatches}
            onClose={() => setQuickRepackOpen(false)}
            onJumpClass={(cls) => {
              setCodeMode("smali");
              setEditingMode(true);
              void openClass(cls);
            }}
            onJumpFile={(fp) => {
              setEditingMode(true);
              if (fp === "AndroidManifest.xml") {
                void openManifestInWorkbench();
              } else {
                void openResourceFileInWorkbench(fp, fp.endsWith(".xml") ? "xml" : "text");
              }
            }}
            onJumpArsc={() => openArscInWorkbench()}
            onRevertSmali={handleRevertSmaliPatch}
            onRevertText={handleRevertTextPatch}
            onRevertArsc={handleRevertArscPatch}
            onClearAll={() => {
              resetStagedPatches();
              showToast(biStatic("已清空全部待打包修改", "Cleared all staged repack edits"));
            }}
            onOpenBuiltApk={(p) => {
              setApkPathInput(p);
              setActiveTab("overview");
              void runApkLoadPipeline(p);
            }}
            onOpenFullBuildTab={() => setActiveTab("build")}
            onToast={showToast}
          />
        </Suspense>
      )}

      {cacheOpen && (
        <Suspense fallback={null}>
          <CacheManagerModal
            open={cacheOpen}
            onClose={() => setCacheOpen(false)}
            currentApkSha256={sha256 || undefined}
            onCacheChanged={handleCacheChanged}
            onToast={showToast}
          />
        </Suspense>
      )}

      <RecentProjectsModal
        open={recentOpen}
        entries={recentProjects}
        currentSha256={sha256}
        parsingActive={parsing.active}
        onClose={() => setRecentOpen(false)}
        onOpenProject={handleOpenRecentProject}
        onBrowseNew={() => void handleBrowseNativeApk()}
        onTogglePin={(e) => void handleTogglePinRecent(e)}
        onRemove={(e) => void handleRemoveRecent(e)}
        onClear={(m) => void handleClearRecent(m)}
      />

      <ShortcutsModal open={shortcutsOpen} onClose={() => setShortcutsOpen(false)} />
    </div>
  );
}
