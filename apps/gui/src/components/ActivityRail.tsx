import {
  AlertTriangle,
  FileCode,
  GitCompareArrows,
  Hammer,
  Languages,
  LayoutDashboard,
  ShieldAlert,
  Wrench,
} from "lucide-react";
import { useI18n } from "../i18n";
import { modKey } from "../utils/platform";
import type { ActiveTab } from "../workbenchTypes";

interface ActivityRailProps {
  activeTab: ActiveTab;
  hasInspect: boolean;
  auditAlertCount: number;
  diagCount: number;
  annotationCount: number;
  totalStagedCount: number;
  onSelectTab: (tab: ActiveTab) => void;
  onOpenTools: () => void;
}

export function ActivityRail({
  activeTab,
  hasInspect,
  auditAlertCount,
  diagCount,
  annotationCount,
  totalStagedCount,
  onSelectTab,
  onOpenTools,
}: ActivityRailProps) {
  const { locale, toggleLocale, bi } = useI18n();

  return (
    <aside className="activity-rail" aria-label={bi("主导航与逆向工具栏", "Primary navigation and tools")}>
      <button
        className={`rail-btn ${activeTab === "overview" ? "active" : ""}`}
        onClick={() => onSelectTab("overview")}
        disabled={!hasInspect}
        title={bi(
          `应用总览、画像、组件与权限 (${modKey("1")})`,
          `App Overview, Intelligence, Components & Permissions (${modKey("1")})`,
        )}
      >
        <LayoutDashboard size={17} />
        <span className="rail-btn-label">{bi("总览", "Info")}</span>
      </button>

      <button
        className={`rail-btn ${activeTab === "code" ? "active" : ""}`}
        onClick={() => onSelectTab("code")}
        disabled={!hasInspect}
        title={bi(
          `代码反编译、清单、资源、Native 与签名 (${modKey("2")})`,
          `Code Decompiler, Manifest, Resources, Native & Signatures (${modKey("2")})`,
        )}
      >
        <FileCode size={17} />
        <span className="rail-btn-label">{bi("代码", "Code")}</span>
      </button>

      <button
        className={`rail-btn ${activeTab === "audit" ? "active" : ""}`}
        onClick={() => onSelectTab("audit")}
        disabled={!hasInspect}
        title={bi(
          `深度 SAST 漏洞审计、攻击面与凭证 (${modKey("3")})`,
          `Deep SAST Security Audit, Attack Surface & Secrets (${modKey("3")})`,
        )}
      >
        <ShieldAlert size={17} />
        <span className="rail-btn-label">{bi("审计", "Audit")}</span>
        {auditAlertCount > 0 && (
          <span className="rail-badge rail-badge-alert">
            {auditAlertCount > 99 ? "99+" : auditAlertCount}
          </span>
        )}
      </button>

      <button
        className={`rail-btn ${activeTab === "diff" ? "active" : ""}`}
        onClick={() => onSelectTab("diff")}
        disabled={!hasInspect}
        title={bi(
          `双 APK 静态补丁与漏洞修复对比 (${modKey("5")})`,
          `Dual-APK Static Patch & Vulnerability Diff (${modKey("5")})`,
        )}
      >
        <GitCompareArrows size={17} />
        <span className="rail-btn-label">{bi("对比", "Diff")}</span>
      </button>

      <button
        className={`rail-btn ${activeTab === "diagnostics" ? "active" : ""}`}
        onClick={() => onSelectTab("diagnostics")}
        disabled={!hasInspect}
        title={bi(
          `二进制容错异常与覆盖缺口诊断 (${modKey("4")})`,
          `Binary Anomalies & Coverage Gap Diagnostics (${modKey("4")})`,
        )}
      >
        <AlertTriangle size={17} />
        <span className="rail-btn-label">{bi("诊断", "Diag")}</span>
        {diagCount > 0 && <span className="rail-badge">{diagCount}</span>}
      </button>

      <div className="rail-sep" />

      <button
        className={`rail-btn ${activeTab === "tools" ? "active" : ""}`}
        onClick={onOpenTools}
        title={bi(
          `逆向工具箱：字符串池 (S) · 类继承树 (H) · 笔记书签 · 加解密 (D) · 反混淆 (${modKey("6")})`,
          `Reverse Tools: Strings (S) · Hierarchy (H) · Notes · Crypto (D) · Deobf (${modKey("6")})`,
        )}
      >
        <Wrench size={17} />
        <span className="rail-btn-label">{bi("工具", "Tools")}</span>
        {annotationCount > 0 && (
          <span className="rail-badge">
            {annotationCount > 99 ? "99+" : annotationCount}
          </span>
        )}
      </button>

      <button
        className={`rail-btn ${activeTab === "build" ? "active" : ""}`}
        onClick={() => onSelectTab("build")}
        title={bi(
          "改包与签名工作台：非破坏性重打包 · resources.arsc 无损补丁 · Smali 汇编 · JKS/PKCS#12 签名",
          "Build & Sign Workbench: Non-destructive Repack · ARSC Patch · Smali Asm · JKS/PKCS#12 Signing",
        )}
      >
        <Hammer size={17} />
        <span className="rail-btn-label">{bi("改包", "Build")}</span>
        {totalStagedCount > 0 && (
          <span className="rail-badge rail-badge-alert">{totalStagedCount}</span>
        )}
      </button>

      <button
        type="button"
        className="rail-btn"
        style={{ marginTop: "auto" }}
        onClick={toggleLocale}
        title={locale === "zh" ? "Switch UI language to English" : "切换界面语言为简体中文"}
      >
        <Languages size={16} />
        <span className="rail-btn-label">{locale === "zh" ? "中文" : "EN"}</span>
      </button>
    </aside>
  );
}
