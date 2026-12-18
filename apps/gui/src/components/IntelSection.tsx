import { useMemo, useState } from "react";
import {
  Bug,
  Cpu,
  FileCode2,
  Fingerprint,
  Lock,
  Monitor,
  Puzzle,
  Shield,
  ShieldAlert,
  Terminal,
  Wifi,
} from "lucide-react";
import { biStatic, useI18n } from "../i18n";
import type { AppIntelligenceReport, ProtectionCheckItem, ProtectionProfile } from "../types";

// Backend-emitted protocol prefixes from Rust query-engine
const NATIVE_LIB_PREFIX = "\u539f\u751f\u5e93 "; // "原生库 "
const NON_SEARCHABLE_PREFIXES = [
  NATIVE_LIB_PREFIX,
  "\u539f\u751f\u53cd", // "原生反"
  "\u539f\u751f Root", // "原生 Root"
  "\u98ce\u63a7 SDK:", // "风控 SDK:"
];
const PKG_PREFIX_MARKER = "\u5305\u524d\u7f00: "; // "包前缀: "
const ALL_SDK_CAT = "__all__";

function getRiskBadge(risk: string): { label: string; cls: string } {
  switch (risk) {
    case "high":
      return { label: biStatic("高敏", "High Risk"), cls: "pill-err" };
    case "medium":
      return { label: biStatic("中敏", "Medium"), cls: "pill-warn" };
    default:
      return { label: biStatic("普通", "Normal"), cls: "" };
  }
}

function getCheckStatusMeta(status: string): { label: string; dot: string; color: string } {
  switch (status) {
    case "pass":
      return { label: biStatic("通过", "Pass"), dot: "prot-dot-ok", color: "var(--green)" };
    case "warn":
      return { label: biStatic("注意", "Warn"), dot: "prot-dot-warn", color: "var(--amber)" };
    case "risk":
      return { label: biStatic("风险", "Risk"), dot: "prot-dot-err", color: "var(--red)" };
    default:
      return {
        label: biStatic("信息", "Info"),
        dot: "prot-dot-muted",
        color: "var(--text-muted)",
      };
  }
}

function getShortCheckTitle(id: string, fallback: string): string {
  switch (id) {
    case "anti_debug":
      return biStatic("反调试", "Anti-Debug");
    case "anti_emulator":
      return biStatic("反虚拟机 / 模拟器", "Anti-Emulator");
    case "root_detect":
      return biStatic("Root 检测", "Root Detection");
    case "anti_hook":
      return biStatic("反 Hook / 注入", "Anti-Hook / Frida");
    case "anti_tamper":
      return biStatic("签名 / 防篡改", "Anti-Tamper");
    case "anti_proxy":
      return biStatic("代理 / VPN 抓包", "Anti-Proxy / VPN");
    default:
      return fallback;
  }
}

function isHighConfidence(confidence: string): boolean {
  const c = confidence.trim().toLowerCase();
  return c === "\u9ad8" || c === "high"; // "高"
}

function formatConfidence(confidence: string): string {
  const c = confidence.trim().toLowerCase();
  if (c === "\u9ad8" || c === "high") return biStatic("高", "High"); // "高"
  if (c === "\u4e2d" || c === "medium") return biStatic("中", "Med"); // "中"
  if (c === "\u4f4e" || c === "low") return biStatic("低", "Low"); // "低"
  return confidence;
}

function formatPackerTitle(protection: ProtectionProfile, isEn: boolean): string {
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
      return "No Packer Detected";
    default:
      return protection.packer_label.replace(/\s*\([^)]*\)/g, "");
  }
}

function renderProtectionIcon(id: string, detected: boolean) {
  const color = detected ? "var(--amber)" : "var(--text-muted)";
  switch (id) {
    case "anti_debug":
      return <Bug size={13} color={color} />;
    case "anti_emulator":
      return <Monitor size={13} color={color} />;
    case "root_detect":
      return <Terminal size={13} color={color} />;
    case "anti_hook":
      return <ShieldAlert size={13} color={color} />;
    case "anti_tamper":
      return <Fingerprint size={13} color={color} />;
    case "anti_proxy":
      return <Wifi size={13} color={color} />;
    default:
      return <Shield size={13} color={color} />;
  }
}

function compactEvidenceLabel(ev: string): string {
  const idx = ev.indexOf(": ");
  if (idx >= 0) {
    const prefix = ev.slice(0, idx);
    const body = ev.slice(idx + 2).trim();
    if (prefix.startsWith(NATIVE_LIB_PREFIX)) {
      const soName = prefix.slice(NATIVE_LIB_PREFIX.length).trim();
      return `${soName} · ${body}`;
    }
    return body;
  }
  return ev;
}

function extractSearchableKeyword(ev: string): string | null {
  if (NON_SEARCHABLE_PREFIXES.some((prefix) => ev.startsWith(prefix))) {
    return null;
  }
  const idx = ev.indexOf(": ");
  const raw = idx >= 0 ? ev.slice(idx + 2).trim() : ev.trim();
  const cleaned = raw.replace(/\(\)$/, "");
  if (cleaned.length < 3) return null;
  return cleaned;
}

export function IntelProfilePanel({
  intel,
  onOpenClass,
  onOpenNative,
  onSearchEvidence,
}: {
  intel: AppIntelligenceReport | null;
  onOpenClass?: (cls: string) => void;
  onOpenNative?: (member: string) => void;
  onSearchEvidence?: (query: string) => void;
}) {
  const { bi, isEn } = useI18n();
  const [expandedChecks, setExpandedChecks] = useState<Record<string, boolean>>({});

  if (!intel) {
    return (
      <div className="card" style={{ color: "var(--text-muted)", fontSize: 12.5 }}>
        {bi("暂无自动画像数据。", "No app intelligence profile available.")}
      </div>
    );
  }

  const protection = intel.protection;
  const detectedChecksCount = protection?.checks.filter((c) => c.detected).length ?? 0;
  const packerDotCls =
    protection?.packer_kind === "whole_packer"
      ? "prot-dot-err"
      : protection?.is_packed
        ? "prot-dot-warn"
        : "prot-dot-ok";
  const packerTextColor =
    protection?.packer_kind === "whole_packer"
      ? "var(--red)"
      : protection?.is_packed
        ? "var(--amber)"
        : "var(--green)";
  const cleanPackerLabel = protection ? formatPackerTitle(protection, isEn) : "";

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
      {/* Unified Compact Protection & Anti-Analysis Matrix */}
      {protection && (
        <div className="prot-panel">
          {/* Top Packer Status Strip */}
          <div className="prot-banner" style={{ alignItems: "flex-start" }}>
            <div style={{ display: "flex", flexDirection: "column", gap: 3, minWidth: 0, flex: 1 }}>
              <div className="prot-banner-left">
                <span className={`prot-dot ${packerDotCls}`} />
                <span className="prot-verdict-title" style={{ color: packerTextColor }}>
                  {cleanPackerLabel}
                </span>
                <span className="ov-meta-sep">·</span>
                <span style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                  {protection.packer_kind === "whole_packer"
                    ? bi("整包加固壳", "Whole-APK Packer")
                    : protection.packer_kind === "method_vmp"
                      ? bi("方法级虚拟化", "Method Virtualization")
                      : protection.packer_kind === "game_shield"
                        ? bi("游戏反外挂保护", "Game Anti-Cheat Shield")
                        : bi("DEX 明文可读", "Plaintext DEX Readable")}
                </span>
              </div>
              <div className="prot-verdict-note" style={{ paddingLeft: 16 }}>
                {protection.packer_summary}
              </div>
            </div>
            <div style={{ display: "flex", alignItems: "center", gap: 8, flexShrink: 0, paddingTop: 2 }}>
              <span
                className="mono"
                style={{
                  fontSize: 11,
                  color: detectedChecksCount > 0 ? "var(--amber)" : "var(--text-muted)",
                  fontWeight: 600,
                }}
              >
                {bi(
                  `反分析命中 ${detectedChecksCount}/${protection.checks.length}`,
                  `Anti-Analysis ${detectedChecksCount}/${protection.checks.length}`,
                )}
              </span>
            </div>
          </div>

          {/* Optional Single-Line Packer Evidence + Hardening SDKs Metadata Strip */}
          {(protection.packers.length > 0 || protection.hardening_sdks.length > 0) && (
            <div className="prot-meta-strip">
              {protection.packers.length > 0 && (
                <div className="prot-meta-group">
                  <span className="prot-meta-key">{bi("壳证据", "Packer Evidence")}</span>
                  {protection.packers.flatMap((pk) =>
                    pk.evidence.slice(0, 4).map((ev, i) => (
                      <span
                        key={`${pk.id}-${i}`}
                        className="prot-token"
                        style={{ cursor: "default" }}
                        title={`${pk.name} (${pk.kind_label}) — ${ev}`}
                      >
                        {compactEvidenceLabel(ev)}
                      </span>
                    )),
                  )}
                </div>
              )}
              {protection.hardening_sdks.length > 0 && (
                <div className="prot-meta-group" style={{ minWidth: 0 }}>
                  <span className="prot-meta-key">{bi("风控 SDK", "Security SDKs")}</span>
                  <span style={{ color: "var(--text-secondary)", fontSize: 11.5 }}>
                    {protection.hardening_sdks.map((s) => s.replace(/\s*\([^)]*\)/g, "")).join(" · ")}
                  </span>
                </div>
              )}
            </div>
          )}

          {/* Razor-Sharp 3×2 Hairline Anti-Analysis Grid */}
          <div className="prot-grid">
            {protection.checks.map((item: ProtectionCheckItem) => {
              const isExpanded = Boolean(expandedChecks[item.id]);
              const linkedNames = new Set([
                ...item.native_libs.map((m) => m.split("/").pop() ?? m),
                ...item.sample_classes.map((c) => c.split(".").pop() ?? c),
              ]);
              const dedupedEvidence = item.evidence.filter((ev) => {
                const compact = compactEvidenceLabel(ev);
                return !linkedNames.has(compact);
              });
              const maxInitial = Math.max(
                1,
                3 - Math.min(2, item.native_libs.length) - Math.min(1, item.sample_classes.length),
              );
              const visibleEvidence = isExpanded
                ? dedupedEvidence
                : dedupedEvidence.slice(0, maxInitial);
              const hiddenCount = Math.max(0, dedupedEvidence.length - visibleEvidence.length);
              const shortTitle = getShortCheckTitle(item.id, item.title);
              const highConf = isHighConfidence(item.confidence);
              const confLabel = formatConfidence(item.confidence);

              return (
                <div
                  key={item.id}
                  className={`prot-cell ${item.detected ? "" : "is-clean"}`}
                  title={item.summary}
                >
                  <div className="prot-cell-head">
                    <span className="prot-cell-title">
                      <span
                        className={`prot-dot ${
                          item.detected
                            ? highConf
                              ? "prot-dot-warn"
                              : "prot-dot-muted"
                            : "prot-dot-muted"
                        }`}
                      />
                      {renderProtectionIcon(item.id, item.detected)}
                      <span>{shortTitle}</span>
                    </span>
                    <span
                      className={`prot-status-text ${
                        item.detected
                          ? highConf
                            ? "prot-status-hit"
                            : "prot-status-med"
                          : "prot-status-none"
                      }`}
                    >
                      {item.detected
                        ? bi(`已检出·${confLabel}`, `Detected · ${confLabel}`)
                        : bi("未检出", "Not Detected")}
                    </span>
                  </div>

                  {!item.detected ? (
                    <div style={{ fontSize: 11, color: "var(--text-muted)" }}>
                      {bi("未命中静态特征", "No static signatures matched")}
                    </div>
                  ) : (
                    <div className="prot-tokens">
                      {item.native_libs.slice(0, 2).map((member) => {
                        const fname = member.split("/").pop() ?? member;
                        return (
                          <button
                            key={member}
                            type="button"
                            className="prot-token prot-token-link"
                            onClick={() => onOpenNative?.(member)}
                            title={bi(`打开原生库 ${member}`, `Inspect native library ${member}`)}
                          >
                            <Cpu size={10} /> {fname}
                          </button>
                        );
                      })}
                      {item.sample_classes.slice(0, 2).map((cls) => {
                        const shortName = cls.split(".").pop() ?? cls;
                        return (
                          <button
                            key={cls}
                            type="button"
                            className="prot-token prot-token-link"
                            onClick={() => onOpenClass?.(cls)}
                            title={bi(`跳转至类 ${cls}`, `Jump to class ${cls}`)}
                          >
                            <FileCode2 size={10} /> {shortName}
                          </button>
                        );
                      })}
                      {visibleEvidence.map((ev, idx) => {
                        const kw = extractSearchableKeyword(ev);
                        const label = compactEvidenceLabel(ev);
                        return kw && onSearchEvidence ? (
                          <button
                            key={idx}
                            type="button"
                            className="prot-token"
                            onClick={() => onSearchEvidence(kw)}
                            title={bi(`${ev}（点击全局检索）`, `${ev} (click to search globally)`)}
                          >
                            {label}
                          </button>
                        ) : (
                          <span
                            key={idx}
                            className="prot-token"
                            style={{ cursor: "default" }}
                            title={ev}
                          >
                            {label}
                          </span>
                        );
                      })}
                      {hiddenCount > 0 && (
                        <button
                          type="button"
                          className="prot-token-more"
                          onClick={() =>
                            setExpandedChecks((prev) => ({ ...prev, [item.id]: true }))
                          }
                          title={bi("展开剩余证据", "Show remaining evidence")}
                        >
                          +{hiddenCount}
                        </button>
                      )}
                      {isExpanded && dedupedEvidence.length > maxInitial && (
                        <button
                          type="button"
                          className="prot-token-more"
                          onClick={() =>
                            setExpandedChecks((prev) => ({ ...prev, [item.id]: false }))
                          }
                        >
                          {bi("收起", "Collapse")}
                        </button>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* Compact Two-Column Hairline Split: Capabilities + Security Baseline */}
      <div className="two-col">
        <div className="compact-panel">
          <div className="compact-panel-head">
            <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
              <Cpu size={13} color="var(--text-muted)" />{" "}
              {bi("核心功能与架构画像", "Capabilities & Architecture Profile")}
            </span>
            <span className="mono" style={{ fontSize: 11, color: "var(--text-muted)", fontWeight: 500 }}>
              {bi(`${intel.features.length} 项`, `${intel.features.length} items`)}
            </span>
          </div>
          {intel.summary_tags.length > 0 && (
            <div
              style={{
                padding: "7px 14px",
                background: "var(--bg)",
                borderBottom: "1px solid var(--border)",
                display: "flex",
                gap: 6,
                flexWrap: "wrap",
                alignItems: "center",
              }}
            >
              {intel.summary_tags.map((tag) => (
                <span
                  key={tag}
                  className="prot-token"
                  style={{ cursor: "default", fontFamily: "var(--sans)", fontSize: 11 }}
                >
                  {tag}
                </span>
              ))}
            </div>
          )}
          <div className="compact-list">
            {intel.features.map((f) => (
              <div key={f.id} className="compact-row">
                <div className="compact-row-head">
                  <span className="compact-row-title">{f.title}</span>
                  <span
                    style={{
                      fontSize: 11,
                      color:
                        f.level === "high"
                          ? "var(--red)"
                          : f.level === "attention"
                            ? "var(--amber)"
                            : "var(--text-muted)",
                      flexShrink: 0,
                    }}
                  >
                    {f.category}
                  </span>
                </div>
                <div className="compact-row-desc">{f.summary}</div>
                {f.evidence.length > 0 && (
                  <div className="compact-row-ev" title={f.evidence.join(" · ")}>
                    {f.evidence.slice(0, 4).join(" · ")}
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>

        <div className="compact-panel">
          <div className="compact-panel-head">
            <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
              <ShieldAlert size={13} color="var(--text-muted)" />{" "}
              {bi("安全基线体检", "Security Baseline Checks")}
            </span>
            <span className="mono" style={{ fontSize: 11, color: "var(--text-muted)", fontWeight: 500 }}>
              {bi(`${intel.security_checks.length} 项`, `${intel.security_checks.length} checks`)}
            </span>
          </div>
          <div className="compact-list">
            {intel.security_checks.map((c) => {
              const meta = getCheckStatusMeta(c.status);
              return (
                <div key={c.id} className="compact-row">
                  <div className="compact-row-head">
                    <span className="compact-row-title">
                      <span className={`prot-dot ${meta.dot}`} />
                      {c.title}
                    </span>
                    <span
                      className="mono"
                      style={{ fontSize: 11, fontWeight: 600, color: meta.color, flexShrink: 0 }}
                    >
                      {meta.label}
                    </span>
                  </div>
                  <div className="compact-row-desc">{c.detail}</div>
                </div>
              );
            })}
          </div>
        </div>
      </div>
    </div>
  );
}

export function IntelSdksPanel({
  intel,
  onJumpToPackage,
}: {
  intel: AppIntelligenceReport | null;
  onJumpToPackage: (pkgPrefix: string) => void;
}) {
  const { bi } = useI18n();
  const [sdkCat, setSdkCat] = useState<string>(ALL_SDK_CAT);

  const sdkCategoryCounts = useMemo(() => {
    const counts: Record<string, number> = {};
    for (const s of intel?.sdks ?? []) {
      counts[s.category] = (counts[s.category] ?? 0) + 1;
    }
    return counts;
  }, [intel]);

  const sdkCategories = useMemo(() => {
    if (!intel) return [ALL_SDK_CAT];
    const cats = Array.from(new Set(intel.sdks.map((s) => s.category)));
    return [ALL_SDK_CAT, ...cats];
  }, [intel]);

  const filteredSdks = useMemo(() => {
    if (!intel) return [];
    if (sdkCat === ALL_SDK_CAT) return intel.sdks;
    return intel.sdks.filter((s) => s.category === sdkCat);
  }, [intel, sdkCat]);

  if (!intel) return null;

  return (
    <div className="card">
      <h3 className="section-title">
        <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
          <Puzzle size={14} color="var(--text-secondary)" />{" "}
          {bi("第三方组件与 SDK 指纹库", "Third-Party Libraries & SDK Fingerprints")}
        </span>
        <span className="pill">
          {bi(`共 ${intel.sdks.length} 个组件`, `${intel.sdks.length} detected`)}
        </span>
      </h3>

      <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 14 }}>
        {sdkCategories.map((cat) => {
          const count = cat === ALL_SDK_CAT ? intel.sdks.length : (sdkCategoryCounts[cat] ?? 0);
          return (
            <button
              key={cat}
              className={`tree-mini-btn ${sdkCat === cat ? "active-mini" : ""}`}
              style={{ padding: "5px 11px", fontSize: 12, whiteSpace: "nowrap" }}
              onClick={() => setSdkCat(cat)}
            >
              <span>{cat === ALL_SDK_CAT ? bi("全部", "All") : cat}</span>
              <span className="mono" style={{ opacity: 0.7, marginLeft: 3 }}>
                {count}
              </span>
            </button>
          );
        })}
      </div>

      {filteredSdks.length === 0 ? (
        <div style={{ color: "var(--text-muted)", fontSize: 12 }}>
          {bi("未匹配到第三方 SDK 指纹。", "No third-party SDK fingerprints matched.")}
        </div>
      ) : (
        <div style={{ overflowX: "auto" }}>
          <table className="data-table">
            <thead>
              <tr>
                <th style={{ minWidth: 160, whiteSpace: "nowrap" }}>{bi("组件名称", "SDK / Library")}</th>
                <th style={{ width: 132, minWidth: 120, whiteSpace: "nowrap" }}>{bi("分类", "Category")}</th>
                <th style={{ minWidth: 230 }}>{bi("作用说明", "Description")}</th>
                <th style={{ width: 76, whiteSpace: "nowrap", textAlign: "right" }}>{bi("类数", "Classes")}</th>
                <th style={{ minWidth: 220 }}>
                  {bi("命中包前缀（点击定位代码）", "Matched Package Prefixes (click to browse)")}
                </th>
              </tr>
            </thead>
            <tbody>
              {filteredSdks.map((sdk) => (
                <tr key={sdk.id}>
                  <td style={{ fontWeight: 600, whiteSpace: "nowrap" }}>{sdk.name}</td>
                  <td style={{ whiteSpace: "nowrap" }}>
                    <span className="pill" style={{ fontFamily: "var(--sans)", fontSize: 11.5 }}>
                      {sdk.category}
                    </span>
                  </td>
                  <td style={{ color: "var(--text-secondary)", lineHeight: 1.5 }}>{sdk.description}</td>
                  <td className="mono" style={{ whiteSpace: "nowrap", textAlign: "right" }}>
                    {sdk.class_count > 0 ? sdk.class_count.toLocaleString() : "-"}
                  </td>
                  <td>
                    <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
                      {sdk.evidence.map((ev, idx) => {
                        const pkgPrefix = ev.startsWith(PKG_PREFIX_MARKER)
                          ? ev.slice(PKG_PREFIX_MARKER.length)
                          : null;
                        return pkgPrefix ? (
                          <button
                            key={idx}
                            className="link-btn"
                            style={{ fontSize: 11.5, wordBreak: "break-all" }}
                            onClick={() => onJumpToPackage(pkgPrefix)}
                            title={bi(`在代码页筛选 ${pkgPrefix}`, `Filter ${pkgPrefix} in Code`)}
                          >
                            {pkgPrefix}
                          </button>
                        ) : (
                          <span key={idx} className="pill" style={{ fontSize: 10.5 }}>
                            {ev}
                          </span>
                        );
                      })}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

export function IntelPermissionsPanel({ intel }: { intel: AppIntelligenceReport | null }) {
  const { bi } = useI18n();
  const [permRisk, setPermRisk] = useState<string>("all");
  const [permQuery, setPermQuery] = useState<string>("");

  const filteredPerms = useMemo(() => {
    if (!intel) return [];
    const q = permQuery.trim().toLowerCase();
    return intel.permissions.items.filter((p) => {
      if (permRisk !== "all" && p.risk !== permRisk) return false;
      if (!q) return true;
      return (
        p.name.toLowerCase().includes(q) ||
        p.label.toLowerCase().includes(q) ||
        p.category.toLowerCase().includes(q) ||
        p.description.toLowerCase().includes(q)
      );
    });
  }, [intel, permRisk, permQuery]);

  if (!intel) return null;

  return (
    <div className="card">
      <h3 className="section-title">
        <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
          <Lock size={14} color="var(--text-secondary)" />{" "}
          {bi("权限识别与隐私风险分级", "Permissions & Privacy Risk Breakdown")}
        </span>
        <div style={{ display: "flex", gap: 6 }}>
          <span className="pill pill-err">
            {bi("高敏", "High Risk")} {intel.permissions.high_risk_count}
          </span>
          <span className="pill pill-warn">
            {bi("中敏", "Medium")} {intel.permissions.medium_risk_count}
          </span>
          <span className="pill">
            {bi("普通", "Normal")} {intel.permissions.normal_count}
          </span>
        </div>
      </h3>

      <div style={{ display: "flex", gap: 8, marginBottom: 12, flexWrap: "wrap", alignItems: "center" }}>
        {(
          [
            ["all", bi(`全部 (${intel.permissions.total})`, `All (${intel.permissions.total})`)],
            [
              "high",
              bi(
                `高敏 (${intel.permissions.high_risk_count})`,
                `High Risk (${intel.permissions.high_risk_count})`,
              ),
            ],
            [
              "medium",
              bi(
                `中敏 (${intel.permissions.medium_risk_count})`,
                `Medium (${intel.permissions.medium_risk_count})`,
              ),
            ],
            [
              "normal",
              bi(
                `普通 (${intel.permissions.normal_count})`,
                `Normal (${intel.permissions.normal_count})`,
              ),
            ],
          ] as const
        ).map(([val, label]) => (
          <button
            key={val}
            className={`tree-mini-btn ${permRisk === val ? "active-mini" : ""}`}
            style={{ padding: "4px 9px", fontSize: 11.5 }}
            onClick={() => setPermRisk(val)}
          >
            {label}
          </button>
        ))}
        <input
          className="input"
          style={{ marginLeft: "auto", width: 240 }}
          placeholder={bi(
            "搜索权限名、中文含义或分类…",
            "Search permission name, label, or category…",
          )}
          value={permQuery}
          onChange={(e) => setPermQuery(e.target.value)}
        />
      </div>

      <div style={{ overflowX: "auto" }}>
        <table className="data-table">
          <thead>
            <tr>
              <th style={{ width: 72, whiteSpace: "nowrap" }}>{bi("风险", "Risk")}</th>
              <th style={{ width: 118, minWidth: 108, whiteSpace: "nowrap" }}>
                {bi("分类", "Category")}
              </th>
              <th style={{ minWidth: 130, whiteSpace: "nowrap" }}>{bi("中文含义", "Label")}</th>
              <th style={{ minWidth: 180, whiteSpace: "nowrap" }}>{bi("权限标识", "Permission")}</th>
              <th style={{ minWidth: 240 }}>
                {bi("行为与隐私说明", "Behavior & Privacy Impact")}
              </th>
            </tr>
          </thead>
          <tbody>
            {filteredPerms.map((p) => {
              const badge = getRiskBadge(p.risk);
              return (
                <tr key={p.name}>
                  <td style={{ whiteSpace: "nowrap" }}>
                    <span className={`pill ${badge.cls}`}>{badge.label}</span>
                  </td>
                  <td style={{ whiteSpace: "nowrap" }}>
                    <span className="pill" style={{ fontFamily: "var(--sans)", fontSize: 11.5 }}>
                      {p.category}
                    </span>
                  </td>
                  <td style={{ fontWeight: 600, whiteSpace: "nowrap" }}>{p.label}</td>
                  <td className="mono" style={{ fontSize: 11.5, color: "var(--text-secondary)", wordBreak: "break-all" }}>
                    {p.short_name}
                  </td>
                  <td style={{ color: "var(--text-secondary)", fontSize: 12, lineHeight: 1.5 }}>{p.description}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}
