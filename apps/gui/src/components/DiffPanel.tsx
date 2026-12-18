import { useMemo, useState } from "react";
import {
  FileDiff,
  FolderOpen,
  GitCompareArrows,
  Globe,
  Loader2,
  ShieldCheck,
  ShieldAlert,
  X,
} from "lucide-react";
import { feApi, isTauriRuntime, pickApkFileNative } from "../api/client";
import { useI18n } from "../i18n";
import type { ApkDiffReport, ClassSourceDiff } from "../types";

interface DiffPanelProps {
  basePackage: string;
  baseVersion: string;
  onOpenBaseClass: (className: string) => void;
  onToast: (msg: string) => void;
}

type DiffSubTab = "code" | "manifest" | "audit" | "domains";

function formatSizeDelta(oldBytes: number, newBytes: number): string {
  const diff = newBytes - oldBytes;
  const sign = diff >= 0 ? "+" : "-";
  const abs = Math.abs(diff);
  if (abs >= 1024 * 1024) return `${sign}${(abs / (1024 * 1024)).toFixed(2)} MB`;
  return `${sign}${(abs / 1024).toFixed(1)} KiB`;
}

export function DiffPanel({ basePackage, baseVersion, onOpenBaseClass, onToast }: DiffPanelProps) {
  const { bi } = useI18n();
  const [targetPath, setTargetPath] = useState("");
  const [includeAudit, setIncludeAudit] = useState(true);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<ApkDiffReport | null>(null);
  const [elapsedMs, setElapsedMs] = useState<number | null>(null);
  const [subTab, setSubTab] = useState<DiffSubTab>("code");
  const [filterText, setFilterText] = useState("");

  // Line-by-line Java patch diff viewer state
  const [selectedDiffClass, setSelectedDiffClass] = useState<string | null>(null);
  const [classDiff, setClassDiff] = useState<ClassSourceDiff | null>(null);
  const [classDiffLoading, setClassDiffLoading] = useState(false);
  const [onlyChangedLines, setOnlyChangedLines] = useState(false);

  const runDiff = async (pathOverride?: string) => {
    const path = (pathOverride ?? targetPath).trim();
    if (!path) return;
    setTargetPath(path);
    setLoading(true);
    setError(null);
    setSelectedDiffClass(null);
    setClassDiff(null);
    try {
      const res = await feApi.diffApk(path, includeAudit);
      setReport(res.data);
      setElapsedMs(res.stats.elapsed_ms);
      onToast(
        bi(
          `版本对比完成（${res.stats.elapsed_ms}ms）：+${res.data.code.added_class_count} / -${res.data.code.removed_class_count} / ~${res.data.code.modified_class_count} 类`,
          `APK diff completed (${res.stats.elapsed_ms}ms): +${res.data.code.added_class_count} / -${res.data.code.removed_class_count} / ~${res.data.code.modified_class_count} classes`,
        ),
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  };

  const handlePickTargetApk = async () => {
    try {
      const picked = await pickApkFileNative();
      if (picked) {
        await runDiff(picked);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const openClassPatchDiff = async (className: string) => {
    if (!targetPath.trim()) return;
    setSelectedDiffClass(className);
    setClassDiffLoading(true);
    try {
      const res = await feApi.diffClass(targetPath.trim(), className);
      setClassDiff(res.data);
    } catch (err) {
      setClassDiff(null);
      onToast(
        bi(
          `源码补丁对比失败：${err instanceof Error ? err.message : String(err)}`,
          `Class patch diff failed: ${err instanceof Error ? err.message : String(err)}`,
        ),
      );
    } finally {
      setClassDiffLoading(false);
    }
  };

  const filteredModified = useMemo(() => {
    if (!report) return [];
    const q = filterText.trim().toLowerCase();
    return report.code.modified_classes.filter((c) => {
      if (!q) return true;
      return (
        c.class_name.toLowerCase().includes(q) ||
        c.modified_methods.some((m) => m.toLowerCase().includes(q)) ||
        c.added_methods.some((m) => m.toLowerCase().includes(q))
      );
    });
  }, [report, filterText]);

  const filteredAdded = useMemo(() => {
    if (!report) return [];
    const q = filterText.trim().toLowerCase();
    return report.code.added_classes.filter((c) => !q || c.toLowerCase().includes(q));
  }, [report, filterText]);

  const filteredRemoved = useMemo(() => {
    if (!report) return [];
    const q = filterText.trim().toLowerCase();
    return report.code.removed_classes.filter((c) => !q || c.toLowerCase().includes(q));
  }, [report, filterText]);

  const visibleDiffLines = useMemo(() => {
    if (!classDiff) return [];
    if (!onlyChangedLines) return classDiff.lines;
    // Keep changed lines plus ±3 context lines around changes
    const lines = classDiff.lines;
    const keep = new Set<number>();
    for (let i = 0; i < lines.length; i++) {
      if (lines[i].kind !== "same") {
        for (let d = -3; d <= 3; d++) {
          const j = i + d;
          if (j >= 0 && j < lines.length) keep.add(j);
        }
      }
    }
    return lines.filter((_, idx) => keep.has(idx));
  }, [classDiff, onlyChangedLines]);

  return (
    <div className="scroll-page">
      <div className="hero-card" style={{ display: "block", padding: "16px 18px" }}>
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 10,
            flexWrap: "wrap",
          }}
        >
          <div>
            <div style={{ display: "flex", alignItems: "center", gap: 8, fontWeight: 700, fontSize: 15 }}>
              <GitCompareArrows size={16} color="var(--accent)" />
              <span>
                {bi("双 APK 静态版本补丁对比 (Patch Diff)", "Dual-APK Static Patch Diff")}
              </span>
              {elapsedMs !== null && <span className="pill pill-accent">{elapsedMs} ms</span>}
            </div>
            <div style={{ fontSize: 12, color: "var(--text-secondary)", marginTop: 4 }}>
              {bi("当前基准 APK（旧版）：", "Base APK (old): ")}
              <span className="mono">{basePackage}</span> · v{baseVersion}
            </div>
          </div>

          <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
            <label
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: 5,
                fontSize: 11.5,
                color: "var(--text-muted)",
                cursor: "pointer",
              }}
            >
              <input
                type="checkbox"
                checked={includeAudit}
                onChange={(e) => setIncludeAudit(e.target.checked)}
              />
              {bi(
                "同步对比安全漏洞修复与新增域名",
                "Include SAST vulnerability fixes & domain delta",
              )}
            </label>
            {isTauriRuntime() ? (
              <button
                className="btn btn-accent"
                disabled={loading}
                onClick={() => void handlePickTargetApk()}
              >
                {loading ? <Loader2 size={13} className="spin" /> : <FolderOpen size={13} />}{" "}
                {bi("选择对比目标 APK（新版）…", "Select Target APK (new)…")}
              </button>
            ) : null}
          </div>
        </div>

        <form
          style={{ display: "flex", gap: 8, marginTop: 10 }}
          onSubmit={(e) => {
            e.preventDefault();
            void runDiff();
          }}
        >
          <input
            className="input mono"
            style={{ flex: 1 }}
            placeholder={bi(
              "输入或选择对比目标 APK 路径（如新版 v2.apk）…",
              "Enter or select target APK path (e.g. v2.apk)…",
            )}
            value={targetPath}
            onChange={(e) => setTargetPath(e.target.value)}
            disabled={loading}
          />
          <button type="submit" className="btn btn-primary" disabled={loading || !targetPath.trim()}>
            {loading ? <Loader2 size={13} className="spin" /> : <FileDiff size={13} />}{" "}
            {bi("开始对比", "Compare")}
          </button>
        </form>
        {error && (
          <div className="error-banner" style={{ marginTop: 10, borderRadius: 6 }}>
            {error}
          </div>
        )}
      </div>

      {!report ? (
        <div className="empty-state" style={{ minHeight: 280 }}>
          <GitCompareArrows size={32} color="var(--text-muted)" strokeWidth={1.5} />
          <div style={{ fontSize: 15, fontWeight: 600, color: "var(--text)" }}>
            {bi(
              "选择第二个 APK，秒级定位两版本间的补丁与漏洞修复点",
              "Select a second APK to pinpoint code patches and security fixes in seconds",
            )}
          </div>
          <div style={{ maxWidth: 540, lineHeight: 1.7, fontSize: 12.5 }}>
            {bi(
              "自动对比 AndroidManifest 权限与导出面变更、全量 DEX 类与方法字节码指纹差异、行级 Java 源码红绿 Patch 视图，以及 SAST 漏洞修复与新增域名资产。",
              "Automatically compares AndroidManifest permissions and exported components, DEX class/method bytecode fingerprints, line-level Java patch diffs, SAST vulnerability fixes, and added/removed domains.",
            )}
          </div>
        </div>
      ) : (
        <>
          <div className="kpi-grid" style={{ marginBottom: 14 }}>
            <div className="card">
              <div className="kpi-label">{bi("版本与体积变更", "Version & Size Delta")}</div>
              <div className="kpi-value" style={{ fontSize: 13.5 }}>
                {report.base_version} → {report.target_version}
              </div>
              <div style={{ fontSize: 11, color: "var(--text-muted)", marginTop: 4 }}>
                {bi("体积差：", "Size: ")}
                {formatSizeDelta(report.base_size, report.target_size)} ·{" "}
                {bi("类数", "Classes")} {report.base_class_count.toLocaleString()} →{" "}
                {report.target_class_count.toLocaleString()}
              </div>
            </div>
            <div className="card">
              <div className="kpi-label">{bi("类字节码变更", "Class Bytecode Changes")}</div>
              <div className="kpi-value" style={{ fontSize: 15 }}>
                <span style={{ color: "var(--green)" }}>+{report.code.added_class_count}</span>{" "}
                <span style={{ color: "var(--red)" }}>-{report.code.removed_class_count}</span>{" "}
                <span style={{ color: "var(--amber)" }}>~{report.code.modified_class_count}</span>
              </div>
              <div style={{ fontSize: 11, color: "var(--text-muted)", marginTop: 4 }}>
                {bi("新增 / 删除 / 字节码修改类", "Added / Removed / Modified classes")}
              </div>
            </div>
            <div className="card">
              <div className="kpi-label">{bi("清单与导出面差异", "Manifest & Export Delta")}</div>
              <div className="kpi-value" style={{ fontSize: 15 }}>
                +{report.manifest.added_permissions.length} {bi("权限", "perms")} ·{" "}
                {report.manifest.export_changed_components.length}{" "}
                {bi("导出变更", "export changes")}
              </div>
              <div style={{ fontSize: 11, color: "var(--text-muted)", marginTop: 4 }}>
                {bi("深链", "DeepLinks")} +{report.manifest.added_deeplinks.length} / -
                {report.manifest.removed_deeplinks.length}
              </div>
            </div>
            <div className="card">
              <div className="kpi-label">{bi("安全审计 Delta", "Security Audit Delta")}</div>
              <div className="kpi-value" style={{ fontSize: 15 }}>
                {report.audit ? (
                  <>
                    <span style={{ color: "var(--green)" }}>
                      {bi("修", "Fixed")} {report.audit.fixed_count}
                    </span>{" "}
                    ·{" "}
                    <span style={{ color: "var(--red)" }}>
                      {bi("增", "New")} {report.audit.new_count}
                    </span>
                  </>
                ) : (
                  <span style={{ color: "var(--text-muted)" }}>{bi("未勾选", "Disabled")}</span>
                )}
              </div>
              <div style={{ fontSize: 11, color: "var(--text-muted)", marginTop: 4 }}>
                {report.audit
                  ? bi(
                      `域名 +${report.audit.added_domains.length} / -${report.audit.removed_domains.length}`,
                      `Domains +${report.audit.added_domains.length} / -${report.audit.removed_domains.length}`,
                    )
                  : bi(
                      "勾选上方选项可同步对比 SAST 差异",
                      "Enable the checkbox above to diff SAST findings",
                    )}
              </div>
            </div>
          </div>

          <div
            style={{
              display: "flex",
              alignItems: "center",
              gap: 6,
              marginBottom: 12,
              flexWrap: "wrap",
            }}
          >
            <button
              className={`nav-tab ${subTab === "code" ? "active" : ""}`}
              onClick={() => setSubTab("code")}
            >
              <FileDiff size={13} /> {bi("代码变更", "Code Changes")} (~
              {report.code.modified_class_count} / +{report.code.added_class_count})
            </button>
            <button
              className={`nav-tab ${subTab === "manifest" ? "active" : ""}`}
              onClick={() => setSubTab("manifest")}
            >
              {bi("清单与导出面", "Manifest & Exports")} (
              {report.manifest.added_permissions.length +
                report.manifest.export_changed_components.length +
                report.manifest.added_deeplinks.length}
              )
            </button>
            {report.audit && (
              <>
                <button
                  className={`nav-tab ${subTab === "audit" ? "active" : ""}`}
                  onClick={() => setSubTab("audit")}
                >
                  <ShieldAlert size={13} /> {bi("漏洞修复对比", "Audit Diff")} ({bi("修", "Fixed")}{" "}
                  {report.audit.fixed_count} / {bi("增", "New")} {report.audit.new_count})
                </button>
                <button
                  className={`nav-tab ${subTab === "domains" ? "active" : ""}`}
                  onClick={() => setSubTab("domains")}
                >
                  <Globe size={13} /> {bi("域名资产", "Domains")} (+
                  {report.audit.added_domains.length} / -{report.audit.removed_domains.length})
                </button>
              </>
            )}
            {subTab === "code" && (
              <input
                className="input"
                style={{ marginLeft: "auto", width: 240 }}
                placeholder={bi("按包名、类名或方法名过滤…", "Filter by package, class, or method…")}
                value={filterText}
                onChange={(e) => setFilterText(e.target.value)}
              />
            )}
          </div>

          {subTab === "code" && (
            <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
              {selectedDiffClass && (
                <div className="card" style={{ borderColor: "var(--border-strong)" }}>
                  <div
                    style={{
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      gap: 8,
                      marginBottom: 10,
                      flexWrap: "wrap",
                    }}
                  >
                    <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                      <span className="mono" style={{ fontWeight: 600, color: "var(--accent)" }}>
                        {selectedDiffClass}
                      </span>
                      {classDiff && (
                        <>
                          <span className="pill pill-ok">
                            +{classDiff.added_lines} {bi("行", "lines")}
                          </span>
                          <span className="pill pill-err">
                            -{classDiff.removed_lines} {bi("行", "lines")}
                          </span>
                        </>
                      )}
                    </div>
                    <div style={{ display: "flex", gap: 6 }}>
                      <button
                        className={`tree-mini-btn ${onlyChangedLines ? "active-mini" : ""}`}
                        onClick={() => setOnlyChangedLines((v) => !v)}
                      >
                        {onlyChangedLines
                          ? bi("仅看变更上下文 (±3)", "Changes Only (±3)")
                          : bi("显示全部源码", "Full Source")}
                      </button>
                      <button
                        className="tree-mini-btn"
                        onClick={() => onOpenBaseClass(selectedDiffClass)}
                      >
                        {bi("在工作台打开旧版", "Open Base Class")}
                      </button>
                      <button
                        className="tree-mini-btn"
                        onClick={() => {
                          setSelectedDiffClass(null);
                          setClassDiff(null);
                        }}
                      >
                        <X size={12} />
                      </button>
                    </div>
                  </div>

                  {classDiffLoading ? (
                    <div style={{ padding: 24, textAlign: "center", color: "var(--text-muted)" }}>
                      <Loader2 size={18} className="spin" />{" "}
                      {bi(
                        "正在反编译新旧版本并生成行级 Patch Diff…",
                        "Decompiling base and target versions to compute line-level patch diff…",
                      )}
                    </div>
                  ) : classDiff ? (
                    <div className="diff-code-box mono">
                      {visibleDiffLines.map((line, i) => (
                        <div key={i} className={`diff-line diff-${line.kind}`}>
                          <span className="diff-ln">{line.old_line ?? ""}</span>
                          <span className="diff-ln">{line.new_line ?? ""}</span>
                          <span className="diff-sign">
                            {line.kind === "add" ? "+" : line.kind === "del" ? "-" : " "}
                          </span>
                          <span className="diff-text">{line.text}</span>
                        </div>
                      ))}
                    </div>
                  ) : null}
                </div>
              )}

              <div className="card">
                <h3 className="section-title">
                  {bi(
                    "字节码发生变更的类（点击任意类查看 Java 红/绿源码补丁 Diff）",
                    "Modified Classes (click any class to inspect line-level Java patch diff)",
                  )}
                  <span className="pill pill-warn">{filteredModified.length}</span>
                </h3>
                {filteredModified.length === 0 ? (
                  <div style={{ color: "var(--text-muted)", fontSize: 12 }}>
                    {bi(
                      "两版本间无字节码修改类（或被筛选词过滤）。",
                      "No modified classes between versions (or none match the filter).",
                    )}
                  </div>
                ) : (
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>{bi("类名", "Class")}</th>
                        <th>{bi("变更方法摘要", "Changed Methods")}</th>
                        <th style={{ width: 110, textAlign: "right" }}>
                          {bi("源码对比", "Patch Diff")}
                        </th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredModified.slice(0, 150).map((mc) => (
                        <tr key={mc.class_name}>
                          <td className="mono" style={{ fontSize: 11.5, wordBreak: "break-all" }}>
                            {mc.class_name}
                          </td>
                          <td style={{ fontSize: 11.5 }}>
                            {mc.modified_methods.length > 0 && (
                              <span className="pill pill-warn" style={{ marginRight: 4 }}>
                                {bi("修改", "Mod")} {mc.modified_methods.length}
                              </span>
                            )}
                            {mc.added_methods.length > 0 && (
                              <span className="pill pill-ok" style={{ marginRight: 4 }}>
                                +{mc.added_methods.length}
                              </span>
                            )}
                            {mc.removed_methods.length > 0 && (
                              <span className="pill pill-err" style={{ marginRight: 4 }}>
                                -{mc.removed_methods.length}
                              </span>
                            )}
                            <span className="mono" style={{ color: "var(--text-muted)", fontSize: 11 }}>
                              {[...mc.modified_methods, ...mc.added_methods]
                                .slice(0, 3)
                                .join(", ")}
                            </span>
                          </td>
                          <td style={{ textAlign: "right" }}>
                            <button
                              className="tree-mini-btn active-mini"
                              onClick={() => void openClassPatchDiff(mc.class_name)}
                            >
                              {bi("查看补丁", "View Diff")}
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>

              <div className="two-col">
                <div className="card">
                  <h3 className="section-title">
                    {bi("新增类", "Added Classes")}{" "}
                    <span className="pill pill-ok">+{filteredAdded.length}</span>
                  </h3>
                  <div style={{ maxHeight: 240, overflow: "auto" }}>
                    {filteredAdded.slice(0, 150).map((cls) => (
                      <div key={cls} className="mono" style={{ fontSize: 11.5, padding: "3px 0", color: "var(--green)" }}>
                        + {cls}
                      </div>
                    ))}
                  </div>
                </div>
                <div className="card">
                  <h3 className="section-title">
                    {bi("删除类", "Removed Classes")}{" "}
                    <span className="pill pill-err">-{filteredRemoved.length}</span>
                  </h3>
                  <div style={{ maxHeight: 240, overflow: "auto" }}>
                    {filteredRemoved.slice(0, 150).map((cls) => (
                      <div key={cls} className="mono" style={{ fontSize: 11.5, padding: "3px 0", color: "var(--red)" }}>
                        - {cls}
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            </div>
          )}

          {subTab === "manifest" && (
            <div className="two-col">
              <div className="card">
                <h3 className="section-title">{bi("权限变更", "Permission Changes")}</h3>
                {report.manifest.added_permissions.length === 0 &&
                report.manifest.removed_permissions.length === 0 ? (
                  <div style={{ color: "var(--text-muted)", fontSize: 12 }}>
                    {bi("权限声明无变化。", "No permission changes.")}
                  </div>
                ) : (
                  <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                    {report.manifest.added_permissions.map((p) => (
                      <div key={`+${p}`} className="mono" style={{ fontSize: 11.5, color: "var(--green)" }}>
                        + {p}
                      </div>
                    ))}
                    {report.manifest.removed_permissions.map((p) => (
                      <div key={`-${p}`} className="mono" style={{ fontSize: 11.5, color: "var(--red)" }}>
                        - {p}
                      </div>
                    ))}
                  </div>
                )}

                <h3 className="section-title" style={{ marginTop: 16 }}>
                  {bi("深度链接 (DeepLink) 变更", "DeepLink Changes")}
                </h3>
                {report.manifest.added_deeplinks.length === 0 &&
                report.manifest.removed_deeplinks.length === 0 ? (
                  <div style={{ color: "var(--text-muted)", fontSize: 12 }}>
                    {bi("深链路由无变化。", "No DeepLink route changes.")}
                  </div>
                ) : (
                  <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                    {report.manifest.added_deeplinks.map((d) => (
                      <div key={`+${d}`} className="mono" style={{ fontSize: 11.5, color: "var(--green)" }}>
                        + {d}
                      </div>
                    ))}
                    {report.manifest.removed_deeplinks.map((d) => (
                      <div key={`-${d}`} className="mono" style={{ fontSize: 11.5, color: "var(--red)" }}>
                        - {d}
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="card">
                <h3 className="section-title">
                  {bi(
                    "组件导出状态变更（高危重点关注）",
                    "Component Export Status Changes (High Priority)",
                  )}
                </h3>
                {report.manifest.export_changed_components.length === 0 ? (
                  <div style={{ color: "var(--text-muted)", fontSize: 12 }}>
                    {bi("无组件导出状态切换。", "No component export status changes.")}
                  </div>
                ) : (
                  report.manifest.export_changed_components.map((ec) => (
                    <div
                      key={ec.name}
                      style={{ padding: "6px 0", borderBottom: "1px solid var(--border)", fontSize: 12 }}
                    >
                      <span className="pill">{ec.kind}</span>{" "}
                      <span className="mono">{ec.name}</span>{" "}
                      <span className={`pill ${ec.target_exported ? "pill-err" : "pill-ok"}`}>
                        {ec.base_exported ? bi("导出", "Exported") : bi("私有", "Private")} →{" "}
                        {ec.target_exported ? bi("导出", "Exported") : bi("私有", "Private")}
                      </span>
                    </div>
                  ))
                )}

                <h3 className="section-title" style={{ marginTop: 16 }}>
                  {bi("新增 / 移除组件", "Added / Removed Components")}
                </h3>
                <div style={{ maxHeight: 220, overflow: "auto" }}>
                  {report.manifest.added_components.map((c) => (
                    <div key={`+${c}`} className="mono" style={{ fontSize: 11.5, color: "var(--green)" }}>
                      + {c}
                    </div>
                  ))}
                  {report.manifest.removed_components.map((c) => (
                    <div key={`-${c}`} className="mono" style={{ fontSize: 11.5, color: "var(--red)" }}>
                      - {c}
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}

          {subTab === "audit" && report.audit && (
            <div className="two-col">
              <div className="card">
                <h3 className="section-title">
                  <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                    <ShieldCheck size={14} color="var(--green)" />{" "}
                    {bi("新版已修复 / 消失的漏洞风险", "Fixed / Resolved Findings in Target")}
                  </span>
                  <span className="pill pill-ok">{report.audit.fixed_count}</span>
                </h3>
                {report.audit.fixed_findings.length === 0 ? (
                  <div style={{ color: "var(--text-muted)", fontSize: 12 }}>
                    {bi("无已修复漏洞项。", "No fixed vulnerability findings.")}
                  </div>
                ) : (
                  report.audit.fixed_findings.map((f, idx) => (
                    <div
                      key={idx}
                      style={{ padding: "8px 0", borderBottom: "1px solid var(--border)" }}
                    >
                      <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                        <span className="pill pill-ok">{f.cwe}</span>
                        <span style={{ fontWeight: 600, fontSize: 12.5 }}>{f.title}</span>
                      </div>
                      <button
                        className="link-btn mono"
                        style={{ fontSize: 11, marginTop: 3 }}
                        onClick={() => void openClassPatchDiff(f.class_name)}
                      >
                        {bi("对比该类修复补丁：", "Inspect fix patch: ")}
                        {f.class_name}
                      </button>
                    </div>
                  ))
                )}
              </div>

              <div className="card">
                <h3 className="section-title">
                  <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                    <ShieldAlert size={14} color="var(--red)" />{" "}
                    {bi("新版新引入的漏洞风险", "Newly Introduced Findings in Target")}
                  </span>
                  <span className="pill pill-err">{report.audit.new_count}</span>
                </h3>
                {report.audit.new_findings.length === 0 ? (
                  <div style={{ color: "var(--text-muted)", fontSize: 12 }}>
                    {bi("未检测到新引入的 SAST 风险。", "No newly introduced SAST findings detected.")}
                  </div>
                ) : (
                  report.audit.new_findings.map((f, idx) => (
                    <div
                      key={idx}
                      style={{ padding: "8px 0", borderBottom: "1px solid var(--border)" }}
                    >
                      <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                        <span className="pill pill-err">{f.cwe}</span>
                        <span style={{ fontWeight: 600, fontSize: 12.5 }}>{f.title}</span>
                      </div>
                      <button
                        className="link-btn mono"
                        style={{ fontSize: 11, marginTop: 3 }}
                        onClick={() => void openClassPatchDiff(f.class_name)}
                      >
                        {bi("查看该类新增补丁：", "Inspect patch: ")}
                        {f.class_name}
                      </button>
                    </div>
                  ))
                )}
              </div>
            </div>
          )}

          {subTab === "domains" && report.audit && (
            <div className="two-col">
              <div className="card">
                <h3 className="section-title">
                  {bi("新增外联域名", "Added Domains")}{" "}
                  <span className="pill pill-ok">+{report.audit.added_domains.length}</span>
                </h3>
                {report.audit.added_domains.length === 0 ? (
                  <div style={{ color: "var(--text-muted)", fontSize: 12 }}>
                    {bi("无新增域名。", "No added domains.")}
                  </div>
                ) : (
                  report.audit.added_domains.map((d) => (
                    <div key={d} className="mono" style={{ fontSize: 12, padding: "3px 0", color: "var(--green)" }}>
                      + {d}
                    </div>
                  ))
                )}
              </div>
              <div className="card">
                <h3 className="section-title">
                  {bi("下线 / 移除域名", "Removed Domains")}{" "}
                  <span className="pill pill-err">-{report.audit.removed_domains.length}</span>
                </h3>
                {report.audit.removed_domains.length === 0 ? (
                  <div style={{ color: "var(--text-muted)", fontSize: 12 }}>
                    {bi("无移除域名。", "No removed domains.")}
                  </div>
                ) : (
                  report.audit.removed_domains.map((d) => (
                    <div key={d} className="mono" style={{ fontSize: 12, padding: "3px 0", color: "var(--red)" }}>
                      - {d}
                    </div>
                  ))
                )}
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
}
