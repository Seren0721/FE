import { Copy, FileCode, ShieldAlert } from "lucide-react";
import { biStatic, useI18n } from "../i18n";
import type {
  Anomaly,
  ApkSizeReport,
  AppIntelligenceReport,
  CoverageGap,
  InspectSummary,
  ManifestInfo,
  ProtectionProfile,
  SignatureReport,
} from "../types";
import { IntelPermissionsPanel, IntelProfilePanel, IntelSdksPanel } from "./IntelSection";
import { SizePanel } from "./SizePanel";

export type OverviewTab = "profile" | "components" | "sdks" | "permissions" | "dex" | "size";

function getComponentKindLabel(kind: string): string {
  switch (kind) {
    case "activity":
      return "Activity";
    case "activity-alias":
      return biStatic("Activity 别名", "Activity Alias");
    case "service":
      return "Service";
    case "receiver":
      return biStatic("广播接收器", "Receiver");
    case "provider":
      return biStatic("内容提供者", "Provider");
    default:
      return kind;
  }
}

function formatPackerBadge(protection: ProtectionProfile, isEn: boolean): string {
  if (!isEn) {
    return protection.packer_label.replace(/\s*\([^)]*\)/g, "");
  }
  const names = protection.packers
    .filter((p) => p.kind === protection.packer_kind)
    .map((p) => p.name.replace(/\s*\([^)]*\)/g, ""))
    .join(" + ");
  switch (protection.packer_kind) {
    case "whole_packer":
      return names ? `Packed · ${names}` : "Packed";
    case "method_vmp":
      return names ? `Method VMP · ${names}` : "Method VMP";
    case "game_shield":
      return names ? `Game Shield · ${names}` : "Game Shield";
    case "none":
      return "No Packer";
    default:
      return protection.packer_label.replace(/\s*\([^)]*\)/g, "");
  }
}

interface OverviewPageProps {
  inspect: InspectSummary;
  manifest: ManifestInfo | null;
  signatures: SignatureReport | null;
  intel: AppIntelligenceReport | null;
  sizeReport: ApkSizeReport | null;
  sizeLoading: boolean;
  sha256: string;
  anomalies: Anomaly[];
  coverageGaps: CoverageGap[];
  overviewTab: OverviewTab;
  compExportOnly: boolean;
  exportedCompCount: number;
  totalNativeCount: number;
  filteredComponents: ManifestInfo["components"];
  formatFileSize: (bytes: number) => string;
  onOverviewTabChange: (tab: OverviewTab) => void;
  onCompExportOnlyChange: (exportOnly: boolean) => void;
  onOpenSignatures: () => void;
  onOpenCodeTab: () => void;
  onOpenAuditTab: () => void;
  onOpenClass: (cls: string) => void;
  onOpenNative: (member: string) => void;
  onSearchEvidence: (query: string) => void;
  onJumpToPackage: (pkg: string) => void;
  onToast: (msg: string) => void;
}

export function OverviewPage({
  inspect,
  manifest,
  signatures,
  intel,
  sizeReport,
  sizeLoading,
  sha256,
  anomalies,
  coverageGaps,
  overviewTab,
  compExportOnly,
  exportedCompCount,
  totalNativeCount,
  filteredComponents,
  formatFileSize,
  onOverviewTabChange,
  onCompExportOnlyChange,
  onOpenSignatures,
  onOpenCodeTab,
  onOpenAuditTab,
  onOpenClass,
  onOpenNative,
  onSearchEvidence,
  onJumpToPackage,
  onToast,
}: OverviewPageProps) {
  const { bi, isEn } = useI18n();

  return (
    <div className="scroll-page">
      <div className="ov-shell">
        {/* Unified Compact Header: Identity + Integrated 5-Col Hairline Metrics */}
        <div className="ov-header">
          <div className="ov-header-top">
            <div style={{ minWidth: 0, flex: 1 }}>
              <div className="ov-title-row">
                <span className="ov-app-name">
                  {inspect.manifest?.app_name ||
                    inspect.manifest?.package ||
                    bi("APK 安装包", "APK Package")}
                </span>
                <span className="ov-version">
                  v{inspect.manifest?.version_name ?? "-"} ({inspect.manifest?.version_code ?? "-"})
                </span>
                <button
                  type="button"
                  className={`pill ${
                    signatures?.content_digest_verified === true
                      ? "pill-ok"
                      : signatures?.content_digest_verified === false
                        ? "pill-err"
                        : "pill-warn"
                  }`}
                  style={{ cursor: "pointer", padding: "1px 7px", fontSize: 10.5 }}
                  onClick={onOpenSignatures}
                  title={bi(
                    "点击查看完整签名与 X.509 证书链",
                    "Click to inspect full signatures and X.509 certificate chain",
                  )}
                >
                  {signatures?.schemes_present.length
                    ? `${signatures.schemes_present.join("+")}${
                        signatures.content_digest_verified === true
                          ? " ✓"
                          : signatures.content_digest_verified === false
                            ? bi(" 异常", " Invalid")
                            : ""
                      }`
                    : bi("未签名", "Unsigned")}
                </button>
                {intel?.protection && (
                  <button
                    type="button"
                    className={`pill ${
                      intel.protection.packer_kind === "whole_packer"
                        ? "pill-err"
                        : intel.protection.is_packed
                          ? "pill-warn"
                          : "pill-ok"
                    }`}
                    style={{ cursor: "pointer", padding: "1px 7px", fontSize: 10.5 }}
                    onClick={() => onOverviewTabChange("profile")}
                    title={intel.protection.packer_summary}
                  >
                    {formatPackerBadge(intel.protection, isEn)}
                  </button>
                )}
              </div>

              <div className="ov-meta-line mono">
                <span>{inspect.manifest?.package ?? "-"}</span>
                <span className="ov-meta-sep">·</span>
                <span>
                  SDK {inspect.manifest?.min_sdk ?? "-"}→{inspect.manifest?.target_sdk ?? "-"}
                </span>
                <span className="ov-meta-sep">·</span>
                <span>{formatFileSize(inspect.file_size)}</span>
                <span className="ov-meta-sep">·</span>
                <span>
                  {inspect.entry_count.toLocaleString()} {bi("条目", "entries")}
                </span>
              </div>

              {sha256 && (
                <div className="ov-sha-row mono">
                  <span>SHA-256</span>
                  <span className="ov-sha-val">{sha256}</span>
                  <button
                    type="button"
                    className="ov-copy-mini"
                    title={bi("复制完整 SHA-256", "Copy full SHA-256")}
                    onClick={async () => {
                      await navigator.clipboard?.writeText(sha256);
                      onToast(bi("已复制完整 SHA-256", "Copied full SHA-256"));
                    }}
                  >
                    <Copy size={10} /> {bi("复制", "Copy")}
                  </button>
                </div>
              )}
            </div>

            <div style={{ display: "flex", gap: 6, flexShrink: 0 }}>
              <button
                className="btn btn-accent"
                style={{ padding: "5px 11px", fontSize: 12 }}
                onClick={onOpenCodeTab}
              >
                <FileCode size={13} /> {bi("浏览代码", "Browse Code")}
              </button>
              <button
                className="btn"
                style={{ padding: "5px 11px", fontSize: 12 }}
                onClick={onOpenAuditTab}
              >
                <ShieldAlert size={13} /> {bi("安全审计", "Security Audit")}
              </button>
            </div>
          </div>

          {/* Integrated 5-Column Hairline Metrics Strip */}
          <div className="ov-metrics-strip">
            <div className="ov-metric-cell">
              <span className="ov-metric-label">{bi("DEX 类数", "DEX Classes")}</span>
              <div className="ov-metric-main">
                <span className="ov-metric-num">
                  {inspect.total_class_count.toLocaleString()}
                </span>
                <span className="ov-metric-sub">
                  {inspect.dex_files.length} DEX · {totalNativeCount} .so
                </span>
              </div>
            </div>
            <div className="ov-metric-cell">
              <span className="ov-metric-label">{bi("外部导出面", "Exported Surface")}</span>
              <div className="ov-metric-main">
                <span
                  className="ov-metric-num"
                  style={{
                    color: exportedCompCount > 0 ? "var(--accent-bright)" : "var(--text)",
                  }}
                >
                  {exportedCompCount}
                </span>
                <span className="ov-metric-sub">
                  / {manifest?.components.length ?? 0} {bi("组件", "components")} ·{" "}
                  {inspect.manifest?.deep_link_count ?? 0} DL
                </span>
              </div>
            </div>
            <div className="ov-metric-cell">
              <span className="ov-metric-label">{bi("权限风险", "Permission Risk")}</span>
              <div className="ov-metric-main">
                <span
                  className="ov-metric-num"
                  style={{
                    color:
                      (intel?.permissions.high_risk_count ?? 0) > 0 ? "var(--red)" : "var(--text)",
                  }}
                >
                  {intel?.permissions.high_risk_count ?? 0}
                </span>
                <span className="ov-metric-sub">
                  {bi("高敏 / 共", "high /")} {inspect.manifest?.permission_count ?? 0} · SDK{" "}
                  {intel?.sdks.length ?? 0}
                </span>
              </div>
            </div>
            <div className="ov-metric-cell">
              <span className="ov-metric-label">{bi("加固与反分析", "Packer / Hardening")}</span>
              <div className="ov-metric-main">
                <span
                  className="ov-metric-num"
                  style={{
                    color:
                      intel?.protection?.packer_kind === "whole_packer"
                        ? "var(--red)"
                        : intel?.protection?.is_packed ||
                            (intel?.protection?.checks.some((c) => c.detected) ?? false)
                          ? "var(--amber)"
                          : "var(--green)",
                  }}
                >
                  {intel?.protection
                    ? `${intel.protection.checks.filter((c) => c.detected).length}/${intel.protection.checks.length}`
                    : "-"}
                </span>
                <span className="ov-metric-sub">
                  {intel?.protection
                    ? intel.protection.packer_kind === "whole_packer"
                      ? bi("整包加固壳", "Whole-APK Packer")
                      : intel.protection.packer_kind === "method_vmp"
                        ? bi("方法级 VMP", "Method VMP")
                        : intel.protection.packer_kind === "game_shield"
                          ? bi("游戏保护", "Game Shield")
                          : bi("无加固壳", "Unpacked")
                    : bi("分析中", "Analyzing")}
                </span>
              </div>
            </div>
            <div className="ov-metric-cell">
              <span className="ov-metric-label">{bi("异常 / 缺口", "Anomalies / Gaps")}</span>
              <div className="ov-metric-main">
                <span className="ov-metric-num">
                  {anomalies.length}/{coverageGaps.length}
                </span>
                <span className="ov-metric-sub">
                  {anomalies.length === 0 && coverageGaps.length === 0
                    ? bi("结构完整", "Clean")
                    : bi("存在告警", "Warnings")}
                </span>
              </div>
            </div>
          </div>
        </div>

        {/* Clean Underline Sub-Tab Navigation */}
        <div className="ov-tabs">
          {(
            [
              ["profile", bi("加固防护与画像", "Protection & Profile")],
              [
                "components",
                bi(
                  `组件导出面 (${manifest?.components.length ?? 0})`,
                  `Exported Components (${manifest?.components.length ?? 0})`,
                ),
              ],
              [
                "sdks",
                bi(
                  `第三方 SDK (${intel?.sdks.length ?? 0})`,
                  `Third-Party SDKs (${intel?.sdks.length ?? 0})`,
                ),
              ],
              [
                "permissions",
                bi(
                  `权限分级 (${intel?.permissions.total ?? inspect.manifest?.permission_count ?? 0})`,
                  `Permissions (${intel?.permissions.total ?? inspect.manifest?.permission_count ?? 0})`,
                ),
              ],
              [
                "dex",
                bi(
                  `DEX 与包分布 (${inspect.dex_files.length})`,
                  `DEX & Packages (${inspect.dex_files.length})`,
                ),
              ],
              ["size", bi("体积结构", "APK Size")],
            ] as [OverviewTab, string][]
          ).map(([id, label]) => (
            <button
              key={id}
              className={`ov-tab ${overviewTab === id ? "active" : ""}`}
              onClick={() => onOverviewTabChange(id)}
            >
              {label}
            </button>
          ))}
        </div>

        {overviewTab === "profile" && (
          <IntelProfilePanel
            intel={intel}
            onOpenClass={onOpenClass}
            onOpenNative={onOpenNative}
            onSearchEvidence={onSearchEvidence}
          />
        )}

        {overviewTab === "components" && (
          <div className="card">
            <div
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                marginBottom: 12,
                flexWrap: "wrap",
                gap: 8,
              }}
            >
              <h3 className="section-title" style={{ margin: 0 }}>
                {bi(
                  "四大组件与导出状态（点击类名直接查看反编译源码）",
                  "App Components & Export Status (click class to view decompiled source)",
                )}
              </h3>
              <div className="segmented">
                <button
                  className={`seg-btn ${!compExportOnly ? "active" : ""}`}
                  onClick={() => onCompExportOnlyChange(false)}
                >
                  {bi("全部", "All")} ({manifest?.components.length ?? 0})
                </button>
                <button
                  className={`seg-btn ${compExportOnly ? "active" : ""}`}
                  onClick={() => onCompExportOnlyChange(true)}
                >
                  {bi("仅看导出", "Exported Only")} ({exportedCompCount})
                </button>
              </div>
            </div>
            <table className="data-table">
              <thead>
                <tr>
                  <th style={{ width: 120 }}>{bi("类型", "Kind")}</th>
                  <th>{bi("组件类名", "Component Class")}</th>
                  <th style={{ width: 110 }}>{bi("导出状态", "Export Status")}</th>
                </tr>
              </thead>
              <tbody>
                {filteredComponents.map((c) => (
                  <tr key={`${c.kind}:${c.name}`}>
                    <td>
                      <span className="pill">{getComponentKindLabel(c.kind)}</span>
                    </td>
                    <td>
                      <button className="link-btn" onClick={() => onOpenClass(c.name)}>
                        {c.name}
                      </button>
                    </td>
                    <td>
                      <span
                        className={`pill ${
                          c.effective_exported
                            ? c.default_exported
                              ? "pill-warn"
                              : "pill-accent"
                            : ""
                        }`}
                      >
                        {c.effective_exported
                          ? c.default_exported
                            ? bi("默认导出", "Default Exported")
                            : bi("显式导出", "Exported")
                          : bi("私有", "Private")}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {overviewTab === "sdks" && (
          <IntelSdksPanel intel={intel} onJumpToPackage={onJumpToPackage} />
        )}

        {overviewTab === "permissions" && <IntelPermissionsPanel intel={intel} />}

        {overviewTab === "dex" && (
          <div className="two-col">
            <div className="card">
              <h3 className="section-title">{bi("MultiDEX 模块列表", "MultiDEX Modules")}</h3>
              <table className="data-table">
                <thead>
                  <tr>
                    <th>{bi("DEX 文件", "DEX File")}</th>
                    <th>{bi("版本", "Version")}</th>
                    <th>{bi("类数量", "Classes")}</th>
                    <th>{bi("方法数", "Methods")}</th>
                  </tr>
                </thead>
                <tbody>
                  {inspect.dex_files.map((d) => (
                    <tr key={d.member}>
                      <td className="mono">{d.member}</td>
                      <td className="mono">{d.version}</td>
                      <td className="mono">{d.class_count.toLocaleString()}</td>
                      <td className="mono">{d.method_id_count.toLocaleString()}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="card">
              <h3 className="section-title">
                {bi(
                  "高频包名分布（点击跳转代码筛选）",
                  "Top Packages (click to filter in Code)",
                )}
              </h3>
              <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
                {inspect.top_packages.map((p) => (
                  <button
                    key={p.package}
                    className="btn"
                    style={{ padding: "4px 9px", fontSize: 11.5 }}
                    onClick={() => onJumpToPackage(p.package === "<default>" ? "" : p.package)}
                  >
                    <span className="mono">{p.package}</span>
                    <span style={{ color: "var(--text-muted)" }}>({p.class_count})</span>
                  </button>
                ))}
              </div>
            </div>
          </div>
        )}

        {overviewTab === "size" && <SizePanel report={sizeReport} loading={sizeLoading} />}
      </div>
    </div>
  );
}
