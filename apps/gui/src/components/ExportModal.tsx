import { useEffect, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import {
  CheckCircle2,
  Copy,
  Download,
  ExternalLink,
  FolderOpen,
  Loader2,
  X,
} from "lucide-react";
import { feApi, isTauriRuntime, pickExportDirNative, revealPathNative } from "../api/client";
import { useI18n } from "../i18n";
import type { ExportProgress, ExportSummary } from "../types";
import { FILE_MANAGER_LABEL, IS_MAC, IS_WINDOWS } from "../utils/platform";

interface ExportModalProps {
  open: boolean;
  onClose: () => void;
  packageName?: string | null;
  totalClasses: number;
  componentCount?: number;
  nativeLibCount?: number;
  annotationCount?: number;
  onToast: (msg: string) => void;
}

type ScopeMode = "main_pkg" | "all" | "custom";
type PresetId = "default" | "structure" | "audit" | "full" | "custom";

interface ExportFlags {
  exportJava: boolean;
  exportResources: boolean;
  exportSmali: boolean;
  exportComponents: boolean;
  exportStructure: boolean;
  exportNative: boolean;
  exportNativeBinaries: boolean;
  exportStrings: boolean;
  exportAudit: boolean;
  exportReport: boolean;
  exportAnnotations: boolean;
  exportGradle: boolean;
}

const DEFAULT_FLAGS: ExportFlags = {
  exportJava: true,
  exportResources: true,
  exportSmali: false,
  exportComponents: false,
  exportStructure: false,
  exportNative: false,
  exportNativeBinaries: false,
  exportStrings: false,
  exportAudit: false,
  exportReport: false,
  exportAnnotations: false,
  exportGradle: false,
};

const PRESET_FLAGS: Record<Exclude<PresetId, "custom">, ExportFlags> = {
  default: DEFAULT_FLAGS,
  structure: {
    exportJava: false,
    exportResources: false,
    exportSmali: false,
    exportComponents: true,
    exportStructure: true,
    exportNative: true,
    exportNativeBinaries: false,
    exportStrings: false,
    exportAudit: false,
    exportReport: false,
    exportAnnotations: false,
    exportGradle: false,
  },
  audit: {
    exportJava: false,
    exportResources: false,
    exportSmali: false,
    exportComponents: true,
    exportStructure: true,
    exportNative: true,
    exportNativeBinaries: false,
    exportStrings: true,
    exportAudit: true,
    exportReport: true,
    exportAnnotations: false,
    exportGradle: false,
  },
  full: {
    exportJava: true,
    exportResources: true,
    exportSmali: true,
    exportComponents: true,
    exportStructure: true,
    exportNative: true,
    exportNativeBinaries: true,
    exportStrings: true,
    exportAudit: true,
    exportReport: true,
    exportAnnotations: true,
    exportGradle: true,
  },
};

const LAST_DIR_STORAGE_KEY = "fe.export.lastBaseDir";

function detectPreset(f: ExportFlags): PresetId {
  for (const key of ["default", "structure", "audit", "full"] as const) {
    const p = PRESET_FLAGS[key];
    if (
      p.exportJava === f.exportJava &&
      p.exportResources === f.exportResources &&
      p.exportSmali === f.exportSmali &&
      p.exportComponents === f.exportComponents &&
      p.exportStructure === f.exportStructure &&
      p.exportNative === f.exportNative &&
      p.exportNativeBinaries === f.exportNativeBinaries &&
      p.exportStrings === f.exportStrings &&
      p.exportAudit === f.exportAudit &&
      p.exportReport === f.exportReport &&
      p.exportAnnotations === f.exportAnnotations &&
      p.exportGradle === f.exportGradle
    ) {
      return key;
    }
  }
  return "custom";
}

function countSelected(f: ExportFlags): number {
  return Object.values(f).filter(Boolean).length;
}

export function ExportModal({
  open,
  onClose,
  packageName,
  totalClasses,
  componentCount = 0,
  nativeLibCount = 0,
  annotationCount = 0,
  onToast,
}: ExportModalProps) {
  const { bi } = useI18n();
  const fileManagerEn = IS_MAC ? "Finder" : IS_WINDOWS ? "Explorer" : "File Manager";
  const defaultFolderName = `FE-Export-${(packageName || "apk").replace(/[^a-zA-Z0-9._-]/g, "_")}`;
  const [baseDir, setBaseDir] = useState(() => {
    try {
      return window.localStorage.getItem(LAST_DIR_STORAGE_KEY) || "";
    } catch {
      return "";
    }
  });
  const [subFolder, setSubFolder] = useState(defaultFolderName);
  const [scopeMode, setScopeMode] = useState<ScopeMode>(packageName ? "main_pkg" : "all");
  const [customPkg, setCustomPkg] = useState(packageName ?? "");
  const [flags, setFlags] = useState<ExportFlags>(DEFAULT_FLAGS);
  const [applyAnnotations, setApplyAnnotations] = useState(true);
  const [mergeInnerClasses, setMergeInnerClasses] = useState(false);

  const [running, setRunning] = useState(false);
  const [progress, setProgress] = useState<ExportProgress | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<{ summary: ExportSummary; elapsedMs: number } | null>(null);

  useEffect(() => {
    if (open) {
      setSubFolder(`FE-Export-${(packageName || "apk").replace(/[^a-zA-Z0-9._-]/g, "_")}`);
      setScopeMode(packageName ? "main_pkg" : "all");
      setCustomPkg(packageName ?? "");
      setFlags(DEFAULT_FLAGS);
      setProgress(null);
      setError(null);
      setResult(null);
    }
  }, [open, packageName]);

  useEffect(() => {
    if (!open || !running || !isTauriRuntime()) return;
    let active = true;
    let unlisten: (() => void) | null = null;
    void listen<ExportProgress>("fe-export-progress", (ev) => {
      if (active) setProgress(ev.payload);
    }).then((fn) => {
      if (active) {
        unlisten = fn;
      } else {
        fn();
      }
    });
    return () => {
      active = false;
      if (unlisten) unlisten();
    };
  }, [open, running]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !running) onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, running, onClose]);

  if (!open) return null;

  const activePreset = detectPreset(flags);
  const selectedCount = countSelected(flags);
  const needsCodeScope = flags.exportJava || flags.exportSmali || flags.exportGradle;

  const fullOutputPath = baseDir.trim()
    ? subFolder.trim()
      ? `${baseDir.trim().replace(/\/+$/, "")}/${subFolder.trim().replace(/^\/+/, "")}`
      : baseDir.trim()
    : "";

  const toggleFlag = (key: keyof ExportFlags) => {
    setFlags((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  const presetMeta: Record<Exclude<PresetId, "custom">, { label: string; hint: string }> = {
    default: {
      label: bi("标准（默认）", "Standard (Default)"),
      hint: bi("Java 伪代码 + 静态资源与清单", "Java pseudocode + static resources & manifest"),
    },
    structure: {
      label: bi("组件与结构", "Components & Structure"),
      hint: bi("组件路由 + 工程结构树 + Native ELF", "Component routes + project tree + Native ELF"),
    },
    audit: {
      label: bi("安全审计包", "Security Audit Bundle"),
      hint: bi("安全审计 + 情报画像 + 组件结构 + 字符串 + ELF", "Security audit + intel profile + structure + strings + ELF"),
    },
    full: {
      label: bi("完整工程", "Full Project"),
      hint: bi(
        "全部 12 项（含源码、Gradle 工程、Smali、资源、结构、.so、审计与批注）",
        "All 12 items (source, Gradle project, Smali, resources, structure, .so, audit & notes)",
      ),
    },
  };

  const applyPreset = (id: Exclude<PresetId, "custom">) => {
    setFlags({ ...PRESET_FLAGS[id] });
    setError(null);
  };

  const handlePickDir = async () => {
    try {
      const picked = await pickExportDirNative();
      if (picked) {
        setBaseDir(picked);
        try {
          window.localStorage.setItem(LAST_DIR_STORAGE_KEY, picked);
        } catch {
          // ignore storage quota errors
        }
        setError(null);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  };

  const handleStartExport = async () => {
    if (!fullOutputPath) {
      setError(bi("请先选择或填写导出目标目录。", "Please select or enter an export destination directory."));
      return;
    }
    if (selectedCount === 0) {
      setError(bi("请至少勾选一项要导出的内容。", "Please select at least one item to export."));
      return;
    }
    try {
      window.localStorage.setItem(LAST_DIR_STORAGE_KEY, baseDir.trim());
    } catch {
      // ignore
    }

    const pkgFilter =
      scopeMode === "main_pkg"
        ? packageName || null
        : scopeMode === "custom"
          ? customPkg.trim() || null
          : null;

    setRunning(true);
    setProgress(null);
    setError(null);
    setResult(null);
    try {
      const res = await feApi.exportProject({
        outputDir: fullOutputPath,
        packageFilter: pkgFilter,
        ...flags,
        applyAnnotations,
        mergeInnerClasses,
      });
      setResult({ summary: res.data, elapsedMs: res.stats.elapsed_ms });
      const parts: string[] = [];
      if (res.data.java_classes_exported > 0) {
        parts.push(
          bi(
            `${res.data.java_classes_exported.toLocaleString()} 个 Java 类`,
            `${res.data.java_classes_exported.toLocaleString()} Java classes`,
          ),
        );
      }
      if (res.data.resource_files_exported > 0) {
        parts.push(
          bi(
            `${res.data.resource_files_exported.toLocaleString()} 个资源`,
            `${res.data.resource_files_exported.toLocaleString()} resources`,
          ),
        );
      }
      if (res.data.components_exported > 0) {
        parts.push(bi(`${res.data.components_exported} 个组件`, `${res.data.components_exported} components`));
      }
      if (res.data.audit_report_generated) {
        parts.push(bi("安全审计报告", "Security Audit Report"));
      }
      const summaryLabel =
        parts.length > 0
          ? parts.join(" · ")
          : bi(`${res.data.generated_files.length} 项产出`, `${res.data.generated_files.length} artifacts`);
      onToast(
        bi(
          `导出完成：${summaryLabel}（耗时 ${(res.stats.elapsed_ms / 1000).toFixed(2)}s）`,
          `Export complete: ${summaryLabel} (${(res.stats.elapsed_ms / 1000).toFixed(2)}s)`,
        ),
      );
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setRunning(false);
    }
  };

  const renderCard = (
    key: keyof ExportFlags,
    title: string,
    pathHint: string,
    desc: string,
    badge?: string,
  ) => {
    const checked = flags[key];
    return (
      <label key={key} className={`export-card ${checked ? "selected" : ""}`}>
        <input
          type="checkbox"
          checked={checked}
          onChange={() => toggleFlag(key)}
          disabled={running}
        />
        <div className="export-card-body">
          <div className="export-card-title-row">
            <span className="export-card-title">
              <span>{title}</span>
              {badge && (
                <span className="pill" style={{ fontSize: 10, padding: "1px 6px" }}>
                  {badge}
                </span>
              )}
            </span>
            <span className="export-card-path">{pathHint}</span>
          </div>
          <div className="export-card-desc">{desc}</div>
        </div>
      </label>
    );
  };

  return (
    <div className="modal-backdrop" onClick={() => !running && onClose()}>
      <div
        className="modal-box"
        style={{ width: "min(720px, 95vw)", maxHeight: "88vh" }}
        onClick={(e) => e.stopPropagation()}
      >
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            padding: "12px 16px",
            borderBottom: "1px solid var(--border)",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <Download size={16} color="var(--accent)" />
            <span style={{ fontWeight: 600, fontSize: 14 }}>
              {bi("导出逆向工程与分析产物", "Export Reverse Engineering & Analysis Artifacts")}
            </span>
            <span className="pill">{bi(`已选 ${selectedCount} 项`, `${selectedCount} selected`)}</span>
          </div>
          <button className="btn" onClick={onClose} disabled={running} title={bi("关闭 (Esc)", "Close (Esc)")}>
            <X size={13} />
          </button>
        </div>

        <div style={{ padding: 16, overflow: "auto", display: "flex", flexDirection: "column", gap: 15 }}>
          {error && (
            <div
              style={{
                padding: "8px 12px",
                borderRadius: 6,
                background: "var(--red-bg)",
                border: "1px solid var(--red-border)",
                color: "var(--red)",
                fontSize: 12,
              }}
            >
              {error}
            </div>
          )}

          {/* 1. Destination directory */}
          <div>
            <div className="export-section-head">
              <span>{bi("导出目标目录", "Export Destination Directory")}</span>
              {fullOutputPath && (
                <span className="mono" style={{ fontWeight: 400, fontSize: 10.5 }}>
                  {fullOutputPath}
                </span>
              )}
            </div>
            <div style={{ display: "flex", gap: 8 }}>
              <input
                className="input"
                style={{ flex: 1 }}
                placeholder={
                  isTauriRuntime()
                    ? bi("点击右侧按钮选择本地导出文件夹…", "Click the button on the right to choose a local folder…")
                    : bi("输入本地目录，如 /tmp/fe-out", "Enter local directory, e.g. /tmp/fe-out")
                }
                value={baseDir}
                onChange={(e) => setBaseDir(e.target.value)}
                disabled={running}
              />
              <input
                className="input"
                style={{ width: 220, fontSize: 11.5 }}
                placeholder={bi("子文件夹名", "Subfolder name")}
                title={bi("导出子目录名", "Export subfolder name")}
                value={subFolder}
                onChange={(e) => setSubFolder(e.target.value)}
                disabled={running}
              />
              {isTauriRuntime() && (
                <button type="button" className="btn btn-primary" onClick={handlePickDir} disabled={running}>
                  <FolderOpen size={13} /> {bi("选择目录…", "Choose Folder…")}
                </button>
              )}
            </div>
          </div>

          {/* 2. Quick presets */}
          <div>
            <div className="export-section-head">
              <span>{bi("快捷方案", "Quick Presets")}</span>
              <span style={{ fontWeight: 400 }}>
                {activePreset === "custom" ? bi("已自定义勾选组合", "Custom selection") : presetMeta[activePreset].hint}
              </span>
            </div>
            <div className="export-preset-bar">
              {(["default", "structure", "audit", "full"] as const).map((id) => (
                <button
                  key={id}
                  type="button"
                  className={`export-preset-btn ${activePreset === id ? "active" : ""}`}
                  onClick={() => applyPreset(id)}
                  disabled={running}
                >
                  {presetMeta[id].label}
                </button>
              ))}
            </div>
          </div>

          {/* 3. Core code & static resources */}
          <div>
            <div className="export-section-head">
              <span>{bi("核心代码与静态资源", "Core Code & Static Resources")}</span>
              <span style={{ fontWeight: 400 }}>{bi("默认勾选前两项", "First two selected by default")}</span>
            </div>
            <div className="export-grid">
              {renderCard(
                "exportJava",
                bi("Java 逆向伪代码", "Decompiled Java Pseudocode"),
                "sources/",
                bi(
                  "多核反编译为 Java 源码，复杂混淆方法自动熔断降级",
                  "Multi-core Java decompilation with automatic circuit-breaker fallback on heavy obfuscation",
                ),
              )}
              {renderCard(
                "exportResources",
                bi("静态资源与清单", "Static Resources & Manifest"),
                "resources/",
                bi(
                  "符号化 AndroidManifest.xml、重建 res/values/*.xml、图片与 assets",
                  "Decoded AndroidManifest.xml, reconstructed res/values/*.xml, images & assets",
                ),
              )}
              {renderCard(
                "exportSmali",
                bi("Dalvik Smali 字节码", "Dalvik Smali Bytecode"),
                "smali/",
                bi(
                  "完整 baksmali 格式 (.annotation/.line/.catch/.array-data)",
                  "Full baksmali format (.annotation/.line/.catch/.array-data)",
                ),
              )}
              {renderCard(
                "exportGradle",
                bi("Android Studio Gradle 工程", "Android Studio Gradle Project"),
                "gradle-project/",
                bi(
                  "生成 settings.gradle / app/build.gradle 及标准 src/main 目录",
                  "Generates settings.gradle, app/build.gradle, and standard src/main layout",
                ),
              )}
            </div>
          </div>

          {/* 4. Components & project structure */}
          <div>
            <div className="export-section-head">
              <span>{bi("组件、工程结构与 Native", "Components, Project Structure & Native")}</span>
            </div>
            <div className="export-grid">
              {renderCard(
                "exportComponents",
                bi("组件与路由结构", "Components & Routes"),
                "structure/components.*",
                bi(
                  "四大组件导出面、权限保护、DeepLink 路由与声明权限表",
                  "Exported components, permissions, DeepLink routes & declared permission table",
                ),
                componentCount > 0 ? bi(`${componentCount} 个组件`, `${componentCount} comps`) : undefined,
              )}
              {renderCard(
                "exportStructure",
                bi("APK 工程与类结构树", "APK Structure & Class Tree"),
                "structure/apk-structure.*",
                bi(
                  "签名证书、MultiDEX 统计、包目录树、类继承索引与 ZIP 清单",
                  "Signing certs, MultiDEX stats, package tree, type hierarchy index & ZIP inventory",
                ),
                bi(`${totalClasses.toLocaleString()} 类`, `${totalClasses.toLocaleString()} classes`),
              )}
              {renderCard(
                "exportNative",
                bi("Native ELF 与 JNI 绑定", "Native ELF & JNI Bindings"),
                "native/native-report.*",
                bi(
                  "所有 .so 的 PIE/NX/RELRO/Canary 基线与静态 Java_* 映射表",
                  "PIE/NX/RELRO/Canary baseline and static Java_* symbol mappings for all .so libs",
                ),
                nativeLibCount > 0 ? bi(`${nativeLibCount} 个 .so`, `${nativeLibCount} .so`) : undefined,
              )}
              {renderCard(
                "exportNativeBinaries",
                bi("提取原始 .so 二进制库", "Extract Raw .so Binaries"),
                "native/libs/",
                bi(
                  "按 ABI 架构提取原始 .so 文件，便于拖入 IDA / Ghidra 深度分析",
                  "Extract raw .so binaries by ABI for deep analysis in IDA / Ghidra",
                ),
              )}
            </div>
          </div>

          {/* 5. Security audit & symbol assets */}
          <div>
            <div className="export-section-head">
              <span>{bi("安全审计与符号资产", "Security Audit & Symbol Assets")}</span>
            </div>
            <div className="export-grid">
              {renderCard(
                "exportAudit",
                bi("深度静态安全审计报告", "Deep Static Security Audit Report"),
                "fe-security-audit.*",
                bi(
                  "SAST 漏洞、外部可达性、攻击面、完整明文凭证与 URL 端点",
                  "SAST findings, external reachability, attack surface, unmasked secrets & URL endpoints",
                ),
              )}
              {renderCard(
                "exportReport",
                bi("应用情报与 SDK 画像", "App Intelligence & SDK Profile"),
                "fe-intel-report.*",
                bi(
                  "权限风险分级、第三方 SDK 指纹识别、功能特征与安全检查",
                  "Permission risk tiers, third-party SDK fingerprints, capabilities & security checks",
                ),
              )}
              {renderCard(
                "exportStrings",
                bi("DEX 字符串常量表", "DEX String Constant Table"),
                "strings/dex-strings.*",
                bi(
                  "已过滤二进制乱码的去重高价值字符串清单（.txt + .json）",
                  "Deduplicated high-signal string inventory with binary noise filtered (.txt + .json)",
                ),
              )}
              {renderCard(
                "exportAnnotations",
                bi("逆向批注与重命名备份", "Annotations & Renames Backup"),
                "fe-notes.json",
                bi(
                  "导出自定义重命名、行内备注与书签，可直接导入他人 FE 共享",
                  "Export custom renames, inline comments, and bookmarks to share with teammates",
                ),
                annotationCount > 0 ? bi(`${annotationCount} 条`, `${annotationCount}`) : undefined,
              )}
            </div>
          </div>

          {/* 6. Code scope & annotation overlay */}
          {needsCodeScope && (
            <div>
              <div className="export-section-head">
                <span>{bi("代码导出范围与批注叠加", "Code Export Scope & Annotation Overlay")}</span>
              </div>
              <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                {packageName && (
                  <label className="export-option-row">
                    <input
                      type="radio"
                      name="exportScope"
                      checked={scopeMode === "main_pkg"}
                      onChange={() => setScopeMode("main_pkg")}
                      disabled={running}
                    />
                    <span>
                      {bi(
                        <>
                          <strong>仅导出应用主包</strong>（<span className="mono">{packageName}.*</span> · 极速导出核心业务代码）
                        </>,
                        <>
                          <strong>Main application package only</strong> (<span className="mono">{packageName}.*</span> · fastest core code export)
                        </>,
                      )}
                    </span>
                  </label>
                )}
                <label className="export-option-row">
                  <input
                    type="radio"
                    name="exportScope"
                    checked={scopeMode === "all"}
                    onChange={() => setScopeMode("all")}
                    disabled={running}
                  />
                  <span>
                    {bi(
                      <>
                        <strong>导出全部 DEX 类</strong>（共 {totalClasses.toLocaleString()} 个类 · 多核并行反编译）
                      </>,
                      <>
                        <strong>All DEX classes</strong> ({totalClasses.toLocaleString()} classes · parallel multi-core decompilation)
                      </>,
                    )}
                  </span>
                </label>
                <label className="export-option-row">
                  <input
                    type="radio"
                    name="exportScope"
                    checked={scopeMode === "custom"}
                    onChange={() => setScopeMode("custom")}
                    disabled={running}
                  />
                  <span>{bi("自定义包名前缀：", "Custom package prefix:")}</span>
                  <input
                    className="input"
                    style={{ flex: 1, fontSize: 11.5 }}
                    placeholder={bi("例如 com.example.app 或 com.example.pay", "e.g. com.example.app or com.example.pay")}
                    value={customPkg}
                    onFocus={() => setScopeMode("custom")}
                    onChange={(e) => setCustomPkg(e.target.value)}
                    disabled={running}
                  />
                </label>
                {flags.exportJava && (
                  <>
                    <label className="export-option-row">
                      <input
                        type="checkbox"
                        checked={applyAnnotations}
                        onChange={(e) => setApplyAnnotations(e.target.checked)}
                        disabled={running}
                      />
                      <span>
                        {bi(
                          "在导出的 Java 源码中叠加工作区自定义重命名与分析备注",
                          "Overlay workspace custom renames and comments in exported Java source",
                        )}
                      </span>
                    </label>
                    <label className="export-option-row">
                      <input
                        type="checkbox"
                        checked={mergeInnerClasses}
                        onChange={(e) => setMergeInnerClasses(e.target.checked)}
                        disabled={running}
                      />
                      <span>
                        {bi(
                          "将直接内部类与 Lambda 合并至外部类 .java 文件（与代码视图一致）",
                          "Merge direct inner classes and lambdas into outer .java files (matches Code view)",
                        )}
                      </span>
                    </label>
                  </>
                )}
              </div>
            </div>
          )}

          {/* 7. Export progress & receipt */}
          {running && (
            <div
              className="card"
              style={{
                borderColor: "var(--border-strong)",
                display: "flex",
                flexDirection: "column",
                gap: 8,
              }}
            >
              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10 }}>
                <div style={{ display: "flex", alignItems: "center", gap: 8, minWidth: 0 }}>
                  <Loader2 size={16} color="var(--accent)" className="spin" />
                  <span style={{ fontWeight: 600, fontSize: 12.5 }}>
                    {progress?.message || bi("正在多核并行导出所选逆向产物…", "Exporting selected artifacts in parallel…")}
                  </span>
                </div>
                <span className="mono" style={{ fontSize: 12, color: "var(--accent)", fontWeight: 600, flexShrink: 0 }}>
                  {progress ? `${progress.percent}%` : "…"}
                </span>
              </div>
              <div
                style={{
                  height: 6,
                  borderRadius: 3,
                  background: "var(--bg-elevated)",
                  overflow: "hidden",
                  border: "1px solid var(--border)",
                }}
              >
                <div
                  style={{
                    height: "100%",
                    width: `${progress ? Math.max(2, progress.percent) : 8}%`,
                    background: "var(--accent)",
                    transition: "width 120ms linear",
                  }}
                />
              </div>
              <div
                className="mono"
                style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  fontSize: 11,
                  color: "var(--text-muted)",
                }}
              >
                <span>
                  {progress && progress.total > 0
                    ? bi(
                        `已完成 ${progress.completed.toLocaleString()} / ${progress.total.toLocaleString()}${
                          progress.phase === "code" && progress.elapsed_ms > 200
                            ? ` · ${Math.round((progress.completed * 1000) / progress.elapsed_ms).toLocaleString()} 类/秒`
                            : ""
                        }`,
                        `Completed ${progress.completed.toLocaleString()} / ${progress.total.toLocaleString()}${
                          progress.phase === "code" && progress.elapsed_ms > 200
                            ? ` · ${Math.round((progress.completed * 1000) / progress.elapsed_ms).toLocaleString()} classes/s`
                            : ""
                        }`,
                      )
                    : bi(
                        "复杂混淆方法自动触发 500ms 熔断并降级 Smali，不卡死不爆内存",
                        "Heavily obfuscated methods trip a 500ms circuit breaker and fall back to Smali safely",
                      )}
                </span>
                <span>{progress ? `${(progress.elapsed_ms / 1000).toFixed(1)}s` : bi("准备中", "Preparing")}</span>
              </div>
            </div>
          )}

          {result && (
            <div
              className="card"
              style={{
                borderColor: "var(--green-border)",
                background: "var(--green-bg)",
              }}
            >
              <div
                style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: 8,
                  marginBottom: 8,
                  flexWrap: "wrap",
                }}
              >
                <div style={{ display: "flex", alignItems: "center", gap: 6, color: "var(--green)", fontWeight: 600 }}>
                  <CheckCircle2 size={16} />{" "}
                  {bi(
                    `导出成功（耗时 ${(result.elapsedMs / 1000).toFixed(2)}s）`,
                    `Export succeeded (${(result.elapsedMs / 1000).toFixed(2)}s)`,
                  )}
                </div>
                <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                  <button
                    type="button"
                    className="btn"
                    onClick={async () => {
                      await navigator.clipboard?.writeText(result.summary.output_dir);
                      onToast(bi("已复制导出目录路径", "Copied export directory path"));
                    }}
                  >
                    <Copy size={11} /> {bi("复制路径", "Copy Path")}
                  </button>
                  {isTauriRuntime() && (
                    <button
                      type="button"
                      className="btn btn-primary"
                      onClick={() => {
                        void revealPathNative(result.summary.output_dir).catch((e) =>
                          setError(e instanceof Error ? e.message : String(e)),
                        );
                      }}
                    >
                      <ExternalLink size={11} />{" "}
                      {bi(`在${FILE_MANAGER_LABEL}中打开`, `Open in ${fileManagerEn}`)}
                    </button>
                  )}
                </div>
              </div>
              <div className="mono" style={{ fontSize: 11.5, lineHeight: 1.75, color: "var(--text)" }}>
                <div>{bi(`输出路径：${result.summary.output_dir}`, `Output path: ${result.summary.output_dir}`)}</div>
                {(result.summary.java_classes_exported > 0 || result.summary.smali_classes_exported > 0) && (
                  <div>
                    {bi(
                      `逆向代码：Java ${result.summary.java_classes_exported.toLocaleString()} 类${
                        result.summary.java_fallback_classes > 0
                          ? `（含 ${result.summary.java_fallback_classes} 个熔断降级）`
                          : ""
                      }${
                        result.summary.smali_classes_exported > 0
                          ? ` · Smali ${result.summary.smali_classes_exported.toLocaleString()} 类`
                          : ""
                      }`,
                      `Decompiled code: ${result.summary.java_classes_exported.toLocaleString()} Java classes${
                        result.summary.java_fallback_classes > 0
                          ? ` (${result.summary.java_fallback_classes} Smali fallbacks)`
                          : ""
                      }${
                        result.summary.smali_classes_exported > 0
                          ? ` · ${result.summary.smali_classes_exported.toLocaleString()} Smali classes`
                          : ""
                      }`,
                    )}
                  </div>
                )}
                {result.summary.resource_files_exported > 0 && (
                  <div>
                    {bi(
                      `静态资源：${result.summary.resource_files_exported.toLocaleString()} 个文件（自动解码 XML ${result.summary.decoded_xml_files.toLocaleString()} 个）`,
                      `Static resources: ${result.summary.resource_files_exported.toLocaleString()} files (${result.summary.decoded_xml_files.toLocaleString()} decoded XMLs)`,
                    )}
                  </div>
                )}
                {(result.summary.components_exported > 0 || result.summary.deeplinks_exported > 0) && (
                  <div>
                    {bi(
                      `组件与路由：${result.summary.components_exported} 个组件 · ${result.summary.deeplinks_exported} 条 DeepLink`,
                      `Components & routes: ${result.summary.components_exported} components · ${result.summary.deeplinks_exported} DeepLinks`,
                    )}
                  </div>
                )}
                {result.summary.structure_classes_indexed > 0 && (
                  <div>
                    {bi(
                      `工程结构：已索引 ${result.summary.structure_classes_indexed.toLocaleString()} 个类与包目录树`,
                      `Project structure: indexed ${result.summary.structure_classes_indexed.toLocaleString()} classes & package tree`,
                    )}
                  </div>
                )}
                {(result.summary.native_libs_analyzed > 0 || result.summary.native_binaries_exported > 0) && (
                  <div>
                    {bi(
                      `Native：ELF 分析 ${result.summary.native_libs_analyzed} 个${
                        result.summary.native_binaries_exported > 0
                          ? ` · 原始 .so 提取 ${result.summary.native_binaries_exported} 个`
                          : ""
                      }`,
                      `Native: ${result.summary.native_libs_analyzed} ELF analyzed${
                        result.summary.native_binaries_exported > 0
                          ? ` · ${result.summary.native_binaries_exported} raw .so extracted`
                          : ""
                      }`,
                    )}
                  </div>
                )}
                {result.summary.strings_exported > 0 && (
                  <div>
                    {bi(
                      `DEX 字符串：${result.summary.strings_exported.toLocaleString()} 条去重常量`,
                      `DEX strings: ${result.summary.strings_exported.toLocaleString()} unique constants`,
                    )}
                  </div>
                )}
                {(result.summary.audit_report_generated ||
                  result.summary.report_generated ||
                  result.summary.annotations_exported > 0) && (
                  <div>
                    {bi("报告与批注：", "Reports & notes: ")}
                    {[
                      result.summary.audit_report_generated
                        ? bi(
                            `安全审计 (${result.summary.audit_findings_count} 项)`,
                            `Security Audit (${result.summary.audit_findings_count} findings)`,
                          )
                        : null,
                      result.summary.report_generated ? bi("应用情报画像", "App Intelligence Profile") : null,
                      result.summary.annotations_exported > 0
                        ? bi(
                            `批注备份 (${result.summary.annotations_exported} 条)`,
                            `Notes Backup (${result.summary.annotations_exported})`,
                          )
                        : null,
                    ]
                      .filter(Boolean)
                      .join(" · ")}
                  </div>
                )}
                {result.summary.gradle_project_generated && (
                  <div>
                    {bi(
                      "Gradle 工程：已生成 Android Studio 工程目录 (gradle-project/)",
                      "Gradle project: generated Android Studio project (gradle-project/)",
                    )}
                  </div>
                )}
                {result.summary.generated_files.length > 0 && (
                  <div style={{ color: "var(--text-secondary)", marginTop: 2 }}>
                    {bi(
                      `产出清单：${result.summary.generated_files.join("  ")}`,
                      `Generated files: ${result.summary.generated_files.join("  ")}`,
                    )}
                  </div>
                )}
              </div>
            </div>
          )}
        </div>

        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 8,
            padding: "12px 16px",
            borderTop: "1px solid var(--border)",
          }}
        >
          <span style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
            {bi(
              "默认仅导出 Java 伪代码与静态资源，其余项目按需勾选",
              "Only Java pseudocode and static resources are selected by default; check others as needed",
            )}
          </span>
          <div style={{ display: "flex", gap: 8 }}>
            <button className="btn" onClick={onClose} disabled={running}>
              {bi("关闭", "Close")}
            </button>
            <button
              className="btn btn-primary"
              onClick={handleStartExport}
              disabled={running || selectedCount === 0}
            >
              {running ? (
                <>
                  <Loader2 size={13} className="spin" /> {bi("导出中…", "Exporting…")}
                </>
              ) : (
                <>
                  <Download size={13} /> {bi(`开始导出 (${selectedCount} 项)`, `Start Export (${selectedCount})`)}
                </>
              )}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
