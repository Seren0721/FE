import type { FormEvent } from "react";
import {
  Database,
  Download,
  FolderOpen,
  Hammer,
  History,
  Keyboard,
  Search,
} from "lucide-react";
import { isTauriRuntime } from "../api/client";
import { useI18n } from "../i18n";
import type { CacheSummary, InspectSummary } from "../types";
import { formatCacheSize } from "../utils/format";
import { MOD_SHIFT, modKey } from "../utils/platform";
import { BrandMark } from "./BrandMark";

interface TopCommandBarProps {
  inspect: InspectSummary | null;
  parsingActive: boolean;
  totalStagedCount: number;
  recentCount: number;
  cacheSummary: CacheSummary | null;
  apkPathInput: string;
  onApkPathInputChange: (val: string) => void;
  onOpenSearch: () => void;
  onOpenQuickRepack: () => void;
  onOpenExport: () => void;
  onOpenRecent: () => void;
  onBrowseApk: () => void;
  onSubmitApkPath: (e: FormEvent) => void;
  onOpenCache: () => void;
  onOpenShortcuts: () => void;
}

export function TopCommandBar({
  inspect,
  parsingActive,
  totalStagedCount,
  recentCount,
  cacheSummary,
  apkPathInput,
  onApkPathInputChange,
  onOpenSearch,
  onOpenQuickRepack,
  onOpenExport,
  onOpenRecent,
  onBrowseApk,
  onSubmitApkPath,
  onOpenCache,
  onOpenShortcuts,
}: TopCommandBarProps) {
  const { bi } = useI18n();
  const recentTitle =
    recentCount > 0
      ? bi(
          `打开最近项目（${recentCount} 项 · ${MOD_SHIFT}O）`,
          `Open Recent Projects (${recentCount} · ${MOD_SHIFT}O)`,
        )
      : bi(`打开最近项目 (${MOD_SHIFT}O)`, `Open Recent Projects (${MOD_SHIFT}O)`);

  return (
    <header className="topbar">
      <div className="topbar-left">
        <div className="brand">
          <BrandMark size={24} />
          <span>FE</span>
        </div>
        {inspect ? (
          <div
            className="apk-title-chip"
            title={`${inspect.manifest?.package ?? ""} · v${inspect.manifest?.version_name ?? "-"}`}
          >
            <span className="apk-title-chip-name mono">
              {inspect.manifest?.package || bi("已加载 APK", "Loaded APK")}
            </span>
            {inspect.manifest?.version_name && (
              <span className="mono" style={{ color: "var(--text-muted)", flexShrink: 0 }}>
                v{inspect.manifest.version_name}
              </span>
            )}
          </div>
        ) : (
          <span className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
            {isTauriRuntime()
              ? bi("原生桌面逆向工作台", "Native Desktop RE Workbench")
              : bi("本地逆向服务", "Local RE Server")}
          </span>
        )}
      </div>

      <button
        type="button"
        className="cmd-search-trigger"
        onClick={onOpenSearch}
        disabled={!inspect || parsingActive}
        title={bi(
          `全局全文搜索类、方法、字段、字符串、资源与 Native (${modKey("K")})`,
          `Global search across classes, methods, fields, strings, resources & native (${modKey("K")})`,
        )}
      >
        <Search size={13} />
        <span
          style={{
            flex: 1,
            textAlign: "left",
            overflow: "hidden",
            textOverflow: "ellipsis",
            whiteSpace: "nowrap",
          }}
        >
          {inspect
            ? bi(
                "搜索类、方法、文件名、所有文件内容…",
                "Search classes, methods, filenames, all file contents…",
              )
            : bi("打开 APK 后启用全局命令检索…", "Open an APK to enable global search…")}
        </span>
        <kbd className="kbd-key">{modKey("K")}</kbd>
      </button>

      <div className="topbar-right">
        {inspect && (
          <>
            <button
              type="button"
              className="btn"
              style={
                totalStagedCount > 0
                  ? {
                      borderColor: "var(--accent)",
                      color: "var(--accent)",
                      background: "rgba(229, 160, 44, 0.12)",
                      fontWeight: 600,
                    }
                  : undefined
              }
              onClick={onOpenQuickRepack}
              disabled={parsingActive}
              title={
                totalStagedCount > 0
                  ? bi(
                      `已暂存 ${totalStagedCount} 项代码/资源修改，点击一键重打包并签名`,
                      `${totalStagedCount} staged code/resource edits ready — click to repack & sign`,
                    )
                  : bi(
                      "一键重打包并签名（可在代码页直接编辑 Smali / Manifest / XML / 资源）",
                      "One-click repack & sign (edit Smali / Manifest / XML / resources inline in Code view)",
                    )
              }
            >
              <Hammer size={13} />
              {totalStagedCount > 0
                ? bi(`重打包 (${totalStagedCount})`, `Repack (${totalStagedCount})`)
                : bi("重打包", "Repack")}
            </button>

            <button
              type="button"
              className="btn"
              onClick={onOpenExport}
              disabled={parsingActive}
              title={bi(
                `一键导出逆向代码、静态资源、组件、工程结构、安全审计报告等 (${modKey("E")})`,
                `Export decompiled sources, resources, components, structure, audit reports & more (${modKey("E")})`,
              )}
            >
              <Download size={13} /> {bi("导出", "Export")}
            </button>

            <span className="topbar-sep" aria-hidden="true" />
          </>
        )}

        <form className="open-form" onSubmit={onSubmitApkPath}>
          {isTauriRuntime() ? (
            <div className="topbar-split">
              <button
                type="button"
                className="btn btn-primary topbar-split-main"
                onClick={onBrowseApk}
                disabled={parsingActive}
                title={bi(`打开本地 APK 安装包 (${modKey("O")})`, `Open local APK package (${modKey("O")})`)}
              >
                <FolderOpen size={13} /> {bi("打开", "Open")}
              </button>
              <button
                type="button"
                className="btn topbar-split-side"
                onClick={onOpenRecent}
                disabled={parsingActive}
                title={recentTitle}
              >
                <History size={13} />
              </button>
            </div>
          ) : (
            <>
              <input
                className="input"
                style={{ width: 170, height: 28 }}
                placeholder={bi("输入 APK 路径…", "Enter APK path…")}
                value={apkPathInput}
                onChange={(e) => onApkPathInputChange(e.target.value)}
                disabled={parsingActive}
              />
              <button type="submit" className="btn btn-primary" disabled={parsingActive}>
                {bi("打开", "Open")}
              </button>
              <button
                type="button"
                className="btn topbar-icon-btn"
                onClick={onOpenRecent}
                disabled={parsingActive}
                title={recentTitle}
              >
                <History size={13} />
              </button>
            </>
          )}
        </form>

        <span className="topbar-sep" aria-hidden="true" />

        <button
          type="button"
          className="btn"
          onClick={onOpenCache}
          disabled={parsingActive}
          title={
            cacheSummary
              ? bi(
                  `管理与清理本地 APK 索引缓存（当前索引占用 ${formatCacheSize(cacheSummary.total_index_bytes)}，14 天未用自动清理）`,
                  `Manage local APK index cache (using ${formatCacheSize(cacheSummary.total_index_bytes)}, auto-pruned after 14 idle days)`,
                )
              : bi("管理与清理本地 APK 索引缓存", "Manage & clear local APK index cache")
          }
        >
          <Database size={13} />
          {cacheSummary && cacheSummary.total_index_bytes > 0 && (
            <span className="mono" style={{ fontSize: 11 }}>
              {formatCacheSize(cacheSummary.total_index_bytes)}
            </span>
          )}
        </button>

        <button
          type="button"
          className="btn topbar-icon-btn"
          onClick={onOpenShortcuts}
          disabled={parsingActive}
          title={bi(`快捷键速查表 (${modKey("/")} 或 F1)`, `Keyboard shortcuts (${modKey("/")} or F1)`)}
        >
          <Keyboard size={14} />
        </button>
      </div>
    </header>
  );
}
