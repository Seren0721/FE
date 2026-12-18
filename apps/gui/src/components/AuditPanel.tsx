import { useMemo, useState } from "react";
import {
  Copy,
  Cpu,
  ExternalLink,
  GitBranch,
  Globe,
  KeyRound,
  Loader2,
  Radar,
  RefreshCw,
  ShieldAlert,
  SlidersHorizontal,
} from "lucide-react";
import { biStatic, useI18n } from "../i18n";
import type { SecurityAuditReport } from "../types";
import { IS_WINDOWS } from "../utils/platform";
import { RulesManagerModal } from "./RulesManagerModal";

interface AuditPanelProps {
  report: SecurityAuditReport | null;
  elapsedMs: number | null;
  loading: boolean;
  onRescan: () => void;
  onOpenClass: (className: string, memberName?: string) => void;
  onOpenFile: (filePath: string) => void;
  onOpenNative: (member: string) => void;
  onDecodeText?: (text: string) => void;
  onToast: (msg: string) => void;
}

type AuditSubTab = "sast" | "taint" | "leads" | "native" | "secrets" | "endpoints";

function getReachMeta(reachability: string): { label: string; cls: string } {
  switch (reachability) {
    case "exposed":
      return { label: biStatic("外部直达", "Exposed"), cls: "pill-err" };
    case "config":
      return { label: biStatic("配置暴露", "Config Exposed"), cls: "pill-warn" };
    case "indirect":
    case "internal":
      return { label: biStatic("间接/未证实", "Indirect"), cls: "" };
    case "dead_code":
      return { label: biStatic("疑似死代码", "Dead Code"), cls: "" };
    default:
      return { label: biStatic("待建索引", "Unindexed"), cls: "" };
  }
}

const LEAD_KIND_ORDER = [
  "oauth_scheme",
  "deeplink_browsable",
  "router_table",
  "exported_provider",
  "exported_service",
  "local_server",
  "debug_entry",
  "jsbridge",
  "jsbridge_method",
  "xbridge_matrix",
  "xbridge_method",
  "retrofit_api",
  "dex_vmp",
  "rn_bundle",
  "cordova_carrier",
  "xamarin_carrier",
  "il2cpp_metadata",
] as const;

function getLeadKindLabel(kind: string): string {
  switch (kind) {
    case "oauth_scheme":
      return biStatic("OAuth 回调", "OAuth Callback");
    case "deeplink_browsable":
      return biStatic("BROWSABLE 深链", "BROWSABLE DeepLink");
    case "router_table":
      return biStatic("静态路由表入口", "Static Router Table");
    case "exported_provider":
      return biStatic("导出 Provider", "Exported Provider");
    case "exported_service":
      return biStatic("导出 Service", "Exported Service");
    case "local_server":
      return biStatic("本地监听服务", "Local Listener");
    case "debug_entry":
      return biStatic("调试/容器入口", "Debug / Container Entry");
    case "jsbridge":
      return "JSBridge";
    case "jsbridge_method":
      return biStatic("@JavascriptInterface 方法", "@JavascriptInterface Method");
    case "xbridge_matrix":
      return biStatic("分级 JSBridge 权限矩阵", "Scoped JSBridge Matrix");
    case "xbridge_method":
      return biStatic("分级 JSBridge 接口", "Scoped JSBridge Method");
    case "retrofit_api":
      return biStatic("Retrofit 接口路由", "Retrofit API Route");
    case "dex_vmp":
      return biStatic("DexVMP 量化", "DexVMP Metrics");
    case "rn_bundle":
      return biStatic("RN 载体", "RN Bundle");
    case "cordova_carrier":
      return biStatic("Cordova 明文载体", "Cordova Assets");
    case "xamarin_carrier":
      return biStatic("Xamarin .NET 载体", "Xamarin .NET Assemblies");
    case "il2cpp_metadata":
      return biStatic("Unity IL2CPP 元数据", "Unity IL2CPP Metadata");
    default:
      return kind;
  }
}

export function AuditPanel({
  report,
  elapsedMs,
  loading,
  onRescan,
  onOpenClass,
  onOpenFile,
  onOpenNative,
  onDecodeText,
  onToast,
}: AuditPanelProps) {
  const { bi } = useI18n();
  const [subTab, setSubTab] = useState<AuditSubTab>("sast");
  const [sevFilter, setSevFilter] = useState<"all" | "high" | "medium" | "low">("all");
  const [reachFilter, setReachFilter] = useState<"all" | "exposed" | "hide_dead">("hide_dead");
  const [leadKindFilter, setLeadKindFilter] = useState<string>("all");
  const [epRiskFilter, setEpRiskFilter] = useState<"all" | "high" | "warn" | "info">("all");
  const [query, setQuery] = useState("");
  const [rulesOpen, setRulesOpen] = useState(false);

  const filteredCode = useMemo(() => {
    if (!report) return [];
    const q = query.trim().toLowerCase();
    return report.code_findings.filter((item) => {
      if (sevFilter !== "all" && item.severity !== sevFilter) return false;
      if (reachFilter === "exposed" && item.reachability !== "exposed" && item.reachability !== "config") {
        return false;
      }
      if (reachFilter === "hide_dead" && item.reachability === "dead_code") {
        return false;
      }
      if (!q) return true;
      return (
        item.title.toLowerCase().includes(q) ||
        item.category.toLowerCase().includes(q) ||
        item.cwe.toLowerCase().includes(q) ||
        item.class_name.toLowerCase().includes(q) ||
        item.description.toLowerCase().includes(q) ||
        (item.entry_path?.toLowerCase().includes(q) ?? false)
      );
    });
  }, [report, sevFilter, reachFilter, query]);

  const filteredTaint = useMemo(() => {
    const flows = report?.taint_flows ?? [];
    const q = query.trim().toLowerCase();
    return flows.filter((t) => {
      if (sevFilter !== "all" && t.severity !== sevFilter) return false;
      if (!q) return true;
      return (
        t.title.toLowerCase().includes(q) ||
        t.cwe.toLowerCase().includes(q) ||
        t.source.toLowerCase().includes(q) ||
        t.sink.toLowerCase().includes(q) ||
        t.source_class.toLowerCase().includes(q) ||
        t.sink_class.toLowerCase().includes(q) ||
        t.hop_chain.some((h) => h.toLowerCase().includes(q))
      );
    });
  }, [report, sevFilter, query]);

  const filteredLeads = useMemo(() => {
    if (!report) return [];
    const q = query.trim().toLowerCase();
    return report.attack_surface.filter((lead) => {
      if (leadKindFilter !== "all" && lead.kind !== leadKindFilter) return false;
      if (!q) return true;
      return (
        lead.title.toLowerCase().includes(q) ||
        lead.target.toLowerCase().includes(q) ||
        lead.detail.toLowerCase().includes(q)
      );
    });
  }, [report, leadKindFilter, query]);

  const filteredNative = useMemo(() => {
    if (!report) return [];
    const q = query.trim().toLowerCase();
    return report.native_findings.filter((n) => {
      if (!q) return true;
      return (
        n.member.toLowerCase().includes(q) ||
        n.issues.some((i) => i.toLowerCase().includes(q)) ||
        n.dangerous_imports.some((d) => d.toLowerCase().includes(q))
      );
    });
  }, [report, query]);

  const filteredSecrets = useMemo(() => {
    if (!report) return [];
    const q = query.trim().toLowerCase();
    return report.secrets.filter((s) => {
      if (!q) return true;
      return (
        s.kind.toLowerCase().includes(q) ||
        s.location.toLowerCase().includes(q) ||
        s.value_preview.toLowerCase().includes(q)
      );
    });
  }, [report, query]);

  const filteredEndpoints = useMemo(() => {
    if (!report) return [];
    const q = query.trim().toLowerCase();
    return report.endpoints.filter((e) => {
      if (epRiskFilter !== "all" && e.risk !== epRiskFilter) return false;
      if (!q) return true;
      return (
        e.url.toLowerCase().includes(q) ||
        e.host.toLowerCase().includes(q) ||
        e.location.toLowerCase().includes(q)
      );
    });
  }, [report, epRiskFilter, query]);

  if (loading && !report) {
    return (
      <div className="empty-state">
        <Loader2 size={24} color="var(--text-secondary)" className="spin" />
        <div style={{ fontSize: 15, fontWeight: 600, color: "var(--text)" }}>
          {bi("正在并发执行知识库级静态安全审计…", "Running parallel static security audit…")}
        </div>
        <div style={{ maxWidth: 520, fontSize: 12.5, lineHeight: 1.6 }}>
          {bi(
            "正在多线程分析 Manifest/FileProvider/NSC 配置、24+ 项 DEX 字节码结构化漏洞规则、Exported × 调用图可达性路径、攻击面线索（Leads）、Native ELF 基线与硬编码密钥/API 端点。",
            "Analyzing Manifest/FileProvider/NSC configs, 24+ DEX bytecode SAST rules, Exported × Call-Graph reachability paths, Attack Surface leads, Native ELF hardening, and hardcoded secrets/endpoints in parallel.",
          )}
        </div>
      </div>
    );
  }

  if (!report) {
    return (
      <div className="empty-state">
        <ShieldAlert size={30} color="var(--text-muted)" strokeWidth={1.5} />
        <div style={{ fontSize: 15, fontWeight: 600, color: "var(--text)" }}>
          {bi(
            "深度静态安全审计（SAST · 可达性 · 攻击面 · Native · 凭证 · 端点）",
            "Deep Static Security Audit (SAST · Reachability · Attack Surface · Native · Secrets · Endpoints)",
          )}
        </div>
        <div style={{ display: "flex", gap: 8 }}>
          <button className="btn btn-primary" onClick={onRescan}>
            <RefreshCw size={13} /> {bi("立即开始全量扫描", "Run Full Security Scan")}
          </button>
          <button type="button" className="btn" onClick={() => setRulesOpen(true)}>
            <SlidersHorizontal size={13} /> {bi("规则管理", "Rules")}
          </button>
        </div>
        <RulesManagerModal
          open={rulesOpen}
          onClose={() => setRulesOpen(false)}
          onRulesChanged={onRescan}
          onToast={onToast}
        />
      </div>
    );
  }

  return (
    <div className="scroll-page">
      <div className="hero-card" style={{ padding: "14px 18px" }}>
        <div>
          <div className="hero-title" style={{ fontSize: 15.5 }}>
            <ShieldAlert size={16} color="var(--accent)" />
            <span>{bi("静态安全审计引擎", "Static Security Audit Engine")}</span>
            {elapsedMs !== null && <span className="pill pill-accent">{elapsedMs} ms</span>}
            <span className={`pill ${report.reachability_indexed ? "pill-ok" : "pill-warn"}`}>
              {report.reachability_indexed
                ? bi("已联动 XRef 多跳调用图", "Linked with XRef Multi-Hop Call Graph")
                : bi(
                    "未建索引（可达性已降级，请先构建索引）",
                    "Unindexed (build global index for reachability)",
                  )}
            </span>
            {(report.custom_rules_loaded ?? 0) > 0 && (
              <span className="pill pill-accent">
                {bi(
                  `自定义规则 ${report.custom_rules_loaded} 条 · 命中 ${report.custom_findings_count ?? 0}`,
                  `${report.custom_rules_loaded} Custom Rules · ${report.custom_findings_count ?? 0} Hits`,
                )}
              </span>
            )}
          </div>
          <div className="hero-sub">
            {bi(
              "24+ 字节码 SAST 结构规则 · 跨方法污点流分析 · 自定义 JSON/YAML 规则 · Manifest / FileProvider / NSC · Native ELF 加固",
              "24+ Bytecode SAST Rules · Inter-procedural Taint Flow · Custom JSON/YAML Rules · Manifest / FileProvider / NSC · Native ELF Hardening",
            )}
          </div>
        </div>
        <div style={{ display: "flex", gap: 6, flexShrink: 0 }}>
          <button
            type="button"
            className="btn"
            onClick={() => setRulesOpen(true)}
            title={bi(
              "管理、导入或导出自定义 YAML / JSON SAST 审计规则包",
              "Manage, import, or export custom YAML / JSON SAST rule packs",
            )}
          >
            <SlidersHorizontal size={12} />{" "}
            {(report.custom_rules_loaded ?? 0) > 0
              ? bi(`规则管理 (${report.custom_rules_loaded})`, `Rules (${report.custom_rules_loaded})`)
              : bi("规则管理", "Rules")}
          </button>
          <button className="btn btn-accent" onClick={onRescan} disabled={loading}>
            <RefreshCw size={12} className={loading ? "spin" : ""} />{" "}
            {loading ? bi("扫描中…", "Scanning…") : bi("重新扫描", "Rescan")}
          </button>
        </div>
      </div>

      <RulesManagerModal
        open={rulesOpen}
        onClose={() => setRulesOpen(false)}
        onRulesChanged={onRescan}
        onToast={onToast}
      />

      <div className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-label">
            {bi("代码与配置漏洞 (SAST)", "Code & Config Findings (SAST)")}
          </div>
          <div className="kpi-value">
            <span style={{ color: report.exposed_finding_count > 0 ? "var(--red)" : "var(--text)" }}>
              {report.code_finding_count.toLocaleString()}
            </span>
          </div>
          <div style={{ marginTop: 6, display: "flex", gap: 5, flexWrap: "wrap" }}>
            <span className={`pill ${report.exposed_finding_count > 0 ? "pill-err" : "pill-ok"}`}>
              {bi("外部直达/配置", "Exposed/Config")} {report.exposed_finding_count}
            </span>
            <span className="pill pill-warn">
              {bi("高危", "High")} {report.high_severity_code_count}
            </span>
            {report.dead_code_finding_count > 0 && (
              <span className="pill">
                {bi("死代码", "Dead Code")} {report.dead_code_finding_count}
              </span>
            )}
          </div>
        </div>

        <div className="kpi-card">
          <div className="kpi-label">
            {bi("攻击面线索 / Native 基线", "Attack Surface / Native ELF")}
          </div>
          <div className="kpi-value">
            {report.attack_surface_count}
            <span style={{ fontSize: 13, color: "var(--text-muted)", fontWeight: 500 }}>
              {" "}
              / {report.native_audit_count}
            </span>
          </div>
          <div style={{ marginTop: 6, fontSize: 11.5, color: "var(--text-secondary)" }}>
            {bi(
              "深链 · OAuth · JSBridge · Retrofit · ELF",
              "DeepLink · OAuth · JSBridge · Retrofit · ELF",
            )}
          </div>
        </div>

        <div className="kpi-card">
          <div className="kpi-label">
            {bi("硬编码密钥 / 凭证（明文）", "Hardcoded Secrets (Plaintext)")}
          </div>
          <div className="kpi-value">
            <span style={{ color: report.secret_count > 0 ? "var(--accent-bright)" : "var(--text)" }}>
              {report.secret_count.toLocaleString()}
            </span>
          </div>
          <div style={{ marginTop: 6, fontSize: 11.5, color: "var(--text-secondary)" }}>
            DEX · ARSC · Assets · RN Bundle
          </div>
        </div>

        <div className="kpi-card">
          <div className="kpi-label">
            {bi("后端 API / URL 端点", "Backend APIs / URL Endpoints")}
          </div>
          <div className="kpi-value">{report.endpoint_count.toLocaleString()}</div>
          <div style={{ marginTop: 6, display: "flex", gap: 5, flexWrap: "wrap" }}>
            <span className={`pill ${report.high_risk_endpoint_count > 0 ? "pill-warn" : "pill-ok"}`}>
              {bi("内网/测试", "Internal/Dev")} {report.high_risk_endpoint_count}
            </span>
            <span className="pill">
              {bi(
                `${report.unique_domains.length} 域名`,
                `${report.unique_domains.length} domains`,
              )}
            </span>
          </div>
        </div>
      </div>

      <div className="card">
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 10,
            flexWrap: "wrap",
            marginBottom: 12,
          }}
        >
          <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
            <button
              className={`nav-tab ${subTab === "sast" ? "active" : ""}`}
              onClick={() => setSubTab("sast")}
            >
              <ShieldAlert size={13} /> {bi("漏洞审计", "SAST Findings")} ({report.code_findings.length})
            </button>
            <button
              className={`nav-tab ${subTab === "taint" ? "active" : ""}`}
              onClick={() => setSubTab("taint")}
            >
              <GitBranch size={13} /> {bi("污点链路", "Taint Flow")} ({(report.taint_flows ?? []).length})
            </button>
            <button
              className={`nav-tab ${subTab === "leads" ? "active" : ""}`}
              onClick={() => setSubTab("leads")}
            >
              <Radar size={13} /> {bi("攻击面线索", "Attack Surface")} ({report.attack_surface.length})
            </button>
            <button
              className={`nav-tab ${subTab === "native" ? "active" : ""}`}
              onClick={() => setSubTab("native")}
            >
              <Cpu size={13} /> {bi("Native 基线", "Native ELF")} ({report.native_findings.length})
            </button>
            <button
              className={`nav-tab ${subTab === "secrets" ? "active" : ""}`}
              onClick={() => setSubTab("secrets")}
            >
              <KeyRound size={13} /> {bi("硬编码凭证", "Hardcoded Secrets")} ({report.secrets.length})
            </button>
            <button
              className={`nav-tab ${subTab === "endpoints" ? "active" : ""}`}
              onClick={() => setSubTab("endpoints")}
            >
              <Globe size={13} /> {bi("URL 端点", "Endpoints")} ({report.endpoints.length})
            </button>
          </div>

          <input
            className="input"
            style={{ width: 250 }}
            placeholder={bi(
              "按 CWE、类名、漏洞、域名或路径过滤…",
              "Filter by CWE, class, finding, domain, or path…",
            )}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </div>

        {subTab === "sast" && (
          <>
            <div
              style={{
                display: "flex",
                gap: 8,
                marginBottom: 12,
                flexWrap: "wrap",
                alignItems: "center",
              }}
            >
              <div style={{ display: "flex", gap: 4 }}>
                {(
                  [
                    ["hide_dead", bi("智能降噪（隐藏死代码）", "Smart Filter (Hide Dead Code)")],
                    ["exposed", bi("仅看外部直达 / 配置暴露", "Exposed / Config Only")],
                    ["all", bi("全部含死代码", "All (incl. Dead Code)")],
                  ] as const
                ).map(([k, label]) => (
                  <button
                    key={k}
                    className={`tree-mini-btn ${reachFilter === k ? "active-mini" : ""}`}
                    onClick={() => setReachFilter(k)}
                  >
                    {label}
                  </button>
                ))}
              </div>
              <span style={{ color: "var(--border)" }}>|</span>
              <div style={{ display: "flex", gap: 4 }}>
                {(
                  [
                    ["all", bi("全部级别", "All Severities")],
                    ["high", bi("高危", "High")],
                    ["medium", bi("中危", "Medium")],
                    ["low", bi("低危", "Low")],
                  ] as const
                ).map(([k, label]) => (
                  <button
                    key={k}
                    className={`tree-mini-btn ${sevFilter === k ? "active-mini" : ""}`}
                    onClick={() => setSevFilter(k)}
                  >
                    {label}
                  </button>
                ))}
              </div>
              <span style={{ marginLeft: "auto", fontSize: 11.5, color: "var(--text-muted)" }}>
                {bi(
                  `显示 ${filteredCode.length} / ${report.code_findings.length} 条`,
                  `Showing ${filteredCode.length} / ${report.code_findings.length}`,
                )}
              </span>
            </div>

            {filteredCode.length === 0 ? (
              <div style={{ color: "var(--text-muted)", padding: "18px 0" }}>
                {bi(
                  "当前筛选条件下未检出代码或配置安全漏洞。",
                  "No code or configuration vulnerabilities match the current filter.",
                )}
              </div>
            ) : (
              <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                {filteredCode.map((item, idx) => {
                  const reachMeta = getReachMeta(item.reachability);
                  const isConfigFile = item.method_id.startsWith("file:");
                  return (
                    <div
                      key={`${item.id}:${item.class_name}:${idx}`}
                      style={{
                        padding: "11px 13px",
                        borderRadius: 8,
                        background: "var(--bg)",
                        border:
                          item.reachability === "exposed"
                            ? "1px solid var(--red-border)"
                            : "1px solid var(--border)",
                        opacity: item.reachability === "dead_code" ? 0.65 : 1,
                      }}
                    >
                      <div
                        style={{
                          display: "flex",
                          alignItems: "center",
                          gap: 6,
                          flexWrap: "wrap",
                        }}
                      >
                        <span
                          className={`pill ${
                            item.severity === "high"
                              ? "pill-err"
                              : item.severity === "medium"
                                ? "pill-warn"
                                : ""
                          }`}
                        >
                          {item.severity === "high"
                            ? bi("高危", "High")
                            : item.severity === "medium"
                              ? bi("中危", "Medium")
                              : bi("低危", "Low")}
                        </span>
                        <span className={`pill ${reachMeta.cls}`}>{reachMeta.label}</span>
                        <span className="pill mono">{item.cwe}</span>
                        <span className="pill">{item.category}</span>
                        <strong style={{ fontSize: 13 }}>{item.title}</strong>
                        <button
                          className="btn"
                          style={{ marginLeft: "auto", padding: "3px 9px", fontSize: 11.5 }}
                          onClick={() => {
                            if (isConfigFile) {
                              onOpenFile(item.class_name);
                            } else {
                              const member = item.method_id.split("#")[1]?.split("(")[0];
                              onOpenClass(item.class_name, member);
                            }
                          }}
                        >
                          <ExternalLink size={11} />{" "}
                          {isConfigFile
                            ? bi("查看配置 XML", "View Config XML")
                            : bi("跳转反编译源码", "Open Source")}
                        </button>
                      </div>
                      <div
                        className="mono"
                        style={{ fontSize: 11.5, color: "var(--accent)", marginTop: 6 }}
                      >
                        {item.class_name}{" "}
                        <span style={{ color: "var(--text-muted)" }}>
                          [{item.dex}
                          {!isConfigFile ? ` · pc=0x${item.pc.toString(16)}` : ""}]
                        </span>
                      </div>
                      {item.entry_path && (
                        <div
                          className="mono"
                          style={{
                            fontSize: 11,
                            color:
                              item.reachability === "exposed" ? "var(--red)" : "var(--text-muted)",
                            marginTop: 4,
                          }}
                        >
                          {bi("可达性链路：", "Reachability Path: ")}
                          {item.entry_path}
                        </div>
                      )}
                      <div
                        style={{
                          fontSize: 12,
                          color: "var(--text)",
                          marginTop: 5,
                          lineHeight: 1.55,
                        }}
                      >
                        {item.description}
                      </div>
                      <div
                        style={{
                          fontSize: 11.5,
                          color: "var(--text-muted)",
                          marginTop: 4,
                          lineHeight: 1.5,
                        }}
                      >
                        {bi("修复建议：", "Remediation: ")}
                        {item.remediation}
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </>
        )}

        {subTab === "taint" && (
          <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            {filteredTaint.length === 0 ? (
              <div className="empty-state" style={{ padding: "28px 16px" }}>
                <div style={{ color: "var(--text-secondary)", fontSize: 13 }}>
                  {bi(
                    "未检出匹配的跨方法 Source → Sink 污点流。",
                    "No matching inter-procedural Source → Sink taint flows found.",
                  )}
                </div>
              </div>
            ) : (
              filteredTaint.map((tf, idx) => (
                <div
                  key={`${tf.sink_method}-${tf.sink_pc}-${idx}`}
                  className="finding-card"
                  style={{
                    padding: "12px 14px",
                    border: "1px solid var(--border)",
                    borderRadius: 6,
                    background: "var(--surface-raised)",
                  }}
                >
                  <div
                    style={{
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      gap: 8,
                      flexWrap: "wrap",
                      marginBottom: 8,
                    }}
                  >
                    <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                      <span
                        className={`pill ${
                          tf.sanitized
                            ? "pill-ok"
                            : tf.severity === "high"
                              ? "pill-err"
                              : "pill-warn"
                        }`}
                      >
                        {tf.sanitized ? bi("已净化", "Sanitized") : tf.severity.toUpperCase()}
                      </span>
                      <span className={`pill ${tf.reachability === "exposed" ? "pill-err" : ""}`}>
                        {tf.reachability === "exposed"
                          ? bi("外部直达", "Exposed")
                          : bi("间接流", "Indirect Flow")}
                      </span>
                      <span className="pill">{tf.cwe}</span>
                      <span style={{ fontWeight: 600, fontSize: 13, color: "var(--text)" }}>
                        {tf.title}
                      </span>
                    </div>
                    <div style={{ display: "flex", gap: 6 }}>
                      <button
                        className="btn btn-sm"
                        onClick={() => onOpenClass(tf.source_class)}
                      >
                        <ExternalLink size={11} /> {bi("源头类", "Source Class")}
                      </button>
                      <button
                        className="btn btn-sm btn-accent"
                        onClick={() => onOpenClass(tf.sink_class)}
                      >
                        <ExternalLink size={11} /> {bi("汇聚点", "Sink")} ({tf.sink_dex}@0x
                        {tf.sink_pc.toString(16)})
                      </button>
                    </div>
                  </div>
                  <div
                    style={{
                      display: "flex",
                      alignItems: "center",
                      gap: 6,
                      flexWrap: "wrap",
                      fontSize: 12,
                      fontFamily: "var(--font-mono)",
                      color: "var(--text-secondary)",
                    }}
                  >
                    {tf.hop_chain.map((hop, hi) => (
                      <span key={hi} style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                        <span className="pill" style={{ fontFamily: "var(--font-mono)" }}>
                          {hop}
                        </span>
                        {hi < tf.hop_chain.length - 1 && <span>→</span>}
                      </span>
                    ))}
                  </div>
                  {tf.sanitizers.length > 0 && (
                    <div style={{ marginTop: 6, fontSize: 11.5, color: "var(--text-muted)" }}>
                      {bi("途径净化器：", "Sanitizers: ")}
                      {tf.sanitizers.join(" · ")}
                    </div>
                  )}
                </div>
              ))
            )}
          </div>
        )}

        {subTab === "leads" && (
          <>
            <div style={{ display: "flex", gap: 5, marginBottom: 12, flexWrap: "wrap" }}>
              <button
                className={`tree-mini-btn ${leadKindFilter === "all" ? "active-mini" : ""}`}
                onClick={() => setLeadKindFilter("all")}
              >
                {bi("全部线索", "All Leads")} ({report.attack_surface.length})
              </button>
              {LEAD_KIND_ORDER.map((k) => {
                const count = report.attack_surface.filter((l) => l.kind === k).length;
                if (count === 0) return null;
                return (
                  <button
                    key={k}
                    className={`tree-mini-btn ${leadKindFilter === k ? "active-mini" : ""}`}
                    onClick={() => setLeadKindFilter(k)}
                  >
                    {getLeadKindLabel(k)} ({count})
                  </button>
                );
              })}
            </div>

            {filteredLeads.length === 0 ? (
              <div style={{ color: "var(--text-muted)", padding: "18px 0" }}>
                {bi("当前筛选条件下无攻击面线索。", "No attack surface leads match the current filter.")}
              </div>
            ) : (
              <table className="data-table">
                <thead>
                  <tr>
                    <th>{bi("优先级", "Priority")}</th>
                    <th>{bi("线索类型", "Kind")}</th>
                    <th>{bi("入口 / 目标", "Entry / Target")}</th>
                    <th>{bi("审计说明", "Audit Note")}</th>
                    <th>{bi("操作", "Actions")}</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredLeads.map((lead, idx) => (
                    <tr key={`${lead.kind}:${lead.target}:${idx}`}>
                      <td>
                        <span
                          className={`pill ${
                            lead.priority === "high"
                              ? "pill-err"
                              : lead.priority === "medium"
                                ? "pill-warn"
                                : "pill-ok"
                          }`}
                        >
                          {lead.priority === "high"
                            ? bi("高优先", "High")
                            : lead.priority === "medium"
                              ? bi("中优先", "Medium")
                              : bi("信息", "Info")}
                        </span>
                      </td>
                      <td>
                        <span className="pill">{getLeadKindLabel(lead.kind)}</span>
                      </td>
                      <td className="mono" style={{ wordBreak: "break-all", maxWidth: 260 }}>
                        {lead.target}
                      </td>
                      <td style={{ fontSize: 11.5, lineHeight: 1.45 }}>{lead.detail}</td>
                      <td style={{ whiteSpace: "nowrap" }}>
                        <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
                          {lead.class_name ? (
                            <button
                              className="link-btn"
                              onClick={() => onOpenClass(lead.class_name!)}
                            >
                              {bi("看源码", "Source")}
                            </button>
                          ) : lead.target.startsWith("assets/") ? (
                            <button className="link-btn" onClick={() => onOpenFile(lead.target)}>
                              {bi("看文件", "File")}
                            </button>
                          ) : (
                            <span style={{ color: "var(--text-muted)", fontSize: 11 }}>—</span>
                          )}
                          {(lead.kind === "deeplink_browsable" || lead.kind === "oauth_scheme") && (
                            <button
                              className="link-btn"
                              title={bi(
                                "复制标准 ADB DeepLink 调试拉起命令",
                                "Copy ADB command to launch this DeepLink",
                              )}
                              onClick={() => {
                                const uri = lead.target.includes("://")
                                  ? lead.target.split(/\s+/)[0]
                                  : lead.target;
                                const quoted = IS_WINDOWS
                                  ? `"${uri.replace(/"/g, '\\"')}"`
                                  : `'${uri.replace(/'/g, "'\\''")}'`;
                                const cmd = `adb shell am start -a android.intent.action.VIEW -d ${quoted}`;
                                void navigator.clipboard.writeText(cmd);
                                onToast(bi("已复制 ADB 调试拉起命令", "Copied ADB launch command"));
                              }}
                            >
                              {bi("ADB 命令", "ADB Cmd")}
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </>
        )}

        {subTab === "native" &&
          (filteredNative.length === 0 ? (
            <div style={{ color: "var(--text-muted)", padding: "18px 0" }}>
              {bi(
                "未检出 Native `.so` 加固缺失或高危 C 函数导入问题。",
                "No missing ELF hardening flags or dangerous C imports detected.",
              )}
            </div>
          ) : (
            <table className="data-table">
              <thead>
                <tr>
                  <th>{bi("级别", "Severity")}</th>
                  <th>{bi("Native 库（主 ABI）", "Native Library (Primary ABI)")}</th>
                  <th>{bi("编译加固标志", "ELF Hardening")}</th>
                  <th>{bi("危险导入函数", "Dangerous Imports")}</th>
                  <th>{bi("风险项", "Issues")}</th>
                </tr>
              </thead>
              <tbody>
                {filteredNative.map((n) => (
                  <tr key={n.member}>
                    <td>
                      <span
                        className={`pill ${
                          n.severity === "high"
                            ? "pill-err"
                            : n.severity === "medium"
                              ? "pill-warn"
                              : ""
                        }`}
                      >
                        {n.severity === "high"
                          ? bi("高危", "High")
                          : n.severity === "medium"
                            ? bi("中危", "Medium")
                            : bi("低危", "Low")}
                      </span>
                    </td>
                    <td>
                      <button
                        className="link-btn mono"
                        onClick={() => onOpenNative(n.member)}
                      >
                        {n.member}
                      </button>
                    </td>
                    <td>
                      <div style={{ display: "flex", gap: 4, flexWrap: "wrap" }}>
                        <span className={`pill ${n.pie ? "pill-ok" : "pill-err"}`}>
                          PIE {n.pie ? "✓" : "✗"}
                        </span>
                        <span
                          className={`pill ${
                            n.nx === true ? "pill-ok" : n.nx === false ? "pill-err" : ""
                          }`}
                        >
                          NX {n.nx === true ? "✓" : n.nx === false ? "✗" : "?"}
                        </span>
                        <span
                          className={`pill ${
                            n.relro === "full"
                              ? "pill-ok"
                              : n.relro === "partial"
                                ? "pill-warn"
                                : "pill-err"
                          }`}
                        >
                          RELRO:{n.relro}
                        </span>
                        <span className={`pill ${n.stack_canary ? "pill-ok" : "pill-warn"}`}>
                          Canary {n.stack_canary ? "✓" : "✗"}
                        </span>
                      </div>
                    </td>
                    <td className="mono" style={{ fontSize: 11 }}>
                      {n.dangerous_imports.length > 0 ? n.dangerous_imports.join(", ") : "—"}
                    </td>
                    <td style={{ fontSize: 11.5 }}>{n.issues.join(bi("；", "; "))}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ))}

        {subTab === "secrets" &&
          (filteredSecrets.length === 0 ? (
            <div style={{ color: "var(--text-muted)", padding: "18px 0" }}>
              {bi(
                "未检出高置信度硬编码云密钥、私钥证书、JWT 或群机器人 Webhook。",
                "No high-confidence hardcoded cloud keys, private certs, JWTs, or webhooks found.",
              )}
            </div>
          ) : (
            <table className="data-table">
              <thead>
                <tr>
                  <th>{bi("级别", "Severity")}</th>
                  <th>{bi("凭证类型", "Secret Type")}</th>
                  <th>{bi("完整明文", "Plaintext Value")}</th>
                  <th>{bi("发现位置", "Location")}</th>
                  <th>{bi("操作", "Actions")}</th>
                </tr>
              </thead>
              <tbody>
                {filteredSecrets.map((s, idx) => (
                  <tr key={`${s.kind}:${s.value_preview}:${idx}`}>
                    <td>
                      <span className={`pill ${s.severity === "high" ? "pill-err" : "pill-warn"}`}>
                        {s.severity === "high" ? bi("高危", "High") : bi("中危", "Medium")}
                      </span>
                    </td>
                    <td>{s.kind}</td>
                    <td
                      className="mono"
                      style={{
                        wordBreak: "break-all",
                        maxWidth: 420,
                        whiteSpace: "pre-wrap",
                        fontSize: 11.5,
                      }}
                    >
                      {s.value_preview}
                    </td>
                    <td className="mono" style={{ wordBreak: "break-all" }}>
                      {s.location}
                    </td>
                    <td style={{ whiteSpace: "nowrap" }}>
                      <div style={{ display: "inline-flex", gap: 6, alignItems: "center" }}>
                        <button
                          className="tree-mini-btn"
                          title={bi("复制完整明文", "Copy full plaintext")}
                          onClick={async () => {
                            await navigator.clipboard?.writeText(s.value_preview);
                            onToast(bi("已复制完整凭证内容", "Copied full secret value"));
                          }}
                        >
                          <Copy size={11} /> {bi("复制", "Copy")}
                        </button>
                        {onDecodeText && (
                          <button
                            className="tree-mini-btn"
                            title={bi(
                              "送入解密工具箱进一步解码/解密",
                              "Send to Crypto Workbench for decoding/decryption",
                            )}
                            onClick={() => onDecodeText(s.value_preview)}
                          >
                            <KeyRound size={11} /> {bi("解密", "Decode")}
                          </button>
                        )}
                        {s.class_name ? (
                          <button className="link-btn" onClick={() => onOpenClass(s.class_name!)}>
                            {bi("源码", "Source")}
                          </button>
                        ) : s.location.startsWith("assets/") ? (
                          <button className="link-btn" onClick={() => onOpenFile(s.location)}>
                            {bi("文件", "File")}
                          </button>
                        ) : null}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          ))}

        {subTab === "endpoints" && (
          <>
            <div style={{ display: "flex", gap: 6, marginBottom: 10, flexWrap: "wrap" }}>
              {(
                [
                  ["all", bi("全部端点", "All Endpoints")],
                  ["high", bi("高危（内网 / 测试 / 管理端）", "High Risk (Internal / Dev / Admin)")],
                  ["warn", bi("明文 HTTP / WS", "Cleartext HTTP / WS")],
                  ["info", "HTTPS / WSS"],
                ] as const
              ).map(([k, label]) => (
                <button
                  key={k}
                  className={`tree-mini-btn ${epRiskFilter === k ? "active-mini" : ""}`}
                  onClick={() => setEpRiskFilter(k)}
                >
                  {label}
                </button>
              ))}
            </div>

            {report.unique_domains.length > 0 && (
              <div style={{ marginBottom: 12 }}>
                <div className="kpi-label" style={{ marginBottom: 6 }}>
                  {bi(
                    `去重域名聚合 (${report.unique_domains.length} 个，点击按域名过滤)`,
                    `Unique Domains (${report.unique_domains.length} — click to filter)`,
                  )}
                </div>
                <div
                  style={{
                    display: "flex",
                    flexWrap: "wrap",
                    gap: 5,
                    maxHeight: 96,
                    overflow: "auto",
                  }}
                >
                  {report.unique_domains.slice(0, 60).map((dom) => (
                    <button
                      key={dom}
                      className={`tree-mini-btn mono ${query === dom ? "active-mini" : ""}`}
                      onClick={() => setQuery(query === dom ? "" : dom)}
                    >
                      {dom}
                    </button>
                  ))}
                </div>
              </div>
            )}

            {filteredEndpoints.length === 0 ? (
              <div style={{ color: "var(--text-muted)", padding: "18px 0" }}>
                {bi("当前筛选条件下无匹配 URL 端点。", "No URL endpoints match the current filter.")}
              </div>
            ) : (
              <table className="data-table">
                <thead>
                  <tr>
                    <th>{bi("风险", "Risk")}</th>
                    <th>{bi("URL 端点", "URL Endpoint")}</th>
                    <th>{bi("来源位置", "Location")}</th>
                    <th>{bi("操作", "Actions")}</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredEndpoints.map((ep, idx) => (
                    <tr key={`${ep.url}:${idx}`}>
                      <td>
                        <span
                          className={`pill ${
                            ep.risk === "high"
                              ? "pill-err"
                              : ep.risk === "warn"
                                ? "pill-warn"
                                : "pill-ok"
                          }`}
                        >
                          {ep.risk === "high"
                            ? bi("高危/内网", "High / Internal")
                            : ep.risk === "warn"
                              ? bi("明文传输", "Cleartext")
                              : "HTTPS"}
                        </span>
                      </td>
                      <td className="mono" style={{ wordBreak: "break-all" }}>
                        {ep.url}
                      </td>
                      <td className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
                        {ep.location}
                      </td>
                      <td style={{ whiteSpace: "nowrap" }}>
                        <div style={{ display: "flex", gap: 6 }}>
                          {ep.class_name && (
                            <button
                              className="link-btn"
                              onClick={() => onOpenClass(ep.class_name!)}
                            >
                              {bi("源码", "Source")}
                            </button>
                          )}
                          <button
                            className="tree-mini-btn"
                            title={bi("复制 URL", "Copy URL")}
                            onClick={async () => {
                              await navigator.clipboard?.writeText(ep.url);
                              onToast(bi("已复制端点 URL", "Copied endpoint URL"));
                            }}
                          >
                            <Copy size={11} />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </>
        )}
      </div>
    </div>
  );
}
