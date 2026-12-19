import { Database, FolderOpen, History, KeyRound, ShieldCheck } from "lucide-react";
import { isTauriRuntime } from "../api/client";
import { useI18n } from "../i18n";
import type { CacheSummary, RecentProjectEntry } from "../types";
import { modKey } from "../utils/platform";
import { formatCacheSize } from "../utils/format";
import { BrandMark } from "./BrandMark";
import { RecentProjectRow } from "./RecentProjectsModal";

interface WelcomeScreenProps {
  parsingActive: boolean;
  cacheSummary: CacheSummary | null;
  recentProjects: RecentProjectEntry[];
  onBrowseApk: () => void;
  onOpenRecent: (entry: RecentProjectEntry) => void;
  onTogglePinRecent: (entry: RecentProjectEntry) => void;
  onRemoveRecent: (entry: RecentProjectEntry) => void;
  onClearRecent: (missingOnly: boolean) => void;
  onOpenDecoder: () => void;
  onOpenCache: () => void;
}

export function WelcomeScreen({
  parsingActive,
  cacheSummary,
  recentProjects,
  onBrowseApk,
  onOpenRecent,
  onTogglePinRecent,
  onRemoveRecent,
  onClearRecent,
  onOpenDecoder,
  onOpenCache,
}: WelcomeScreenProps) {
  const { bi } = useI18n();
  const missingCount = recentProjects.filter((p) => !p.exists).length;

  return (
    <div className="welcome-stage">
      <div className="welcome-card">
        <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
          <BrandMark size={40} />
          <div>
            <div style={{ fontSize: 18, fontWeight: 700, letterSpacing: "-0.01em" }}>
              {bi("FE 静态逆向工作台", "FE Static Reverse Workbench")}
            </div>
            <div style={{ fontSize: 12, color: "var(--text-secondary)", marginTop: 2 }}>
              {bi(
                "零 JVM 依赖 · 原生 Rust 并发引擎 · 严格只读静态分析",
                "Zero JVM · Native Rust Engine · Strictly Read-Only Static Analysis",
              )}
            </div>
          </div>
        </div>

        <div className="welcome-dropzone">
          <ShieldCheck size={28} color="var(--accent)" strokeWidth={1.6} />
          <div style={{ fontSize: 13.5, fontWeight: 600, color: "var(--text)" }}>
            {isTauriRuntime()
              ? bi(
                  "将任意 .apk / .jar / .dex 文件拖入此窗口，或点击下方按钮打开",
                  "Drop any .apk / .aab / .xapk / .jar / .dex file or DEX folder here, or click below",
                )
              : bi(
                  "请在顶部输入本地 APK 路径开始静态分析",
                  "Enter a local APK path in the top bar to start static analysis",
                )}
          </div>
          <div
            style={{
              fontSize: 12,
              color: "var(--text-muted)",
              maxWidth: 460,
              lineHeight: 1.55,
            }}
          >
            {bi(
              "支持 MultiDEX 并发解析、Android 12–15 ARSC 资源还原、DEX 注解反编译、知识库 SAST 审计与双版本补丁对比。",
              "Parallel MultiDEX parsing, Android 12–15 ARSC decoding, Java/Kotlin decompilation, SAST + taint auditing, and dual-APK patch diffing.",
            )}
          </div>
          <div
            style={{
              display: "flex",
              gap: 8,
              marginTop: 6,
              flexWrap: "wrap",
              justifyContent: "center",
            }}
          >
            {isTauriRuntime() && (
              <button
                className="btn btn-accent"
                style={{ padding: "8px 18px", fontSize: 12.5 }}
                onClick={onBrowseApk}
                disabled={parsingActive}
              >
                <FolderOpen size={14} />{" "}
                {bi(`选择 APK 安装包… (${modKey("O")})`, `Open APK Package… (${modKey("O")})`)}
              </button>
            )}
            <button
              className="btn"
              style={{ padding: "8px 14px", fontSize: 12.5 }}
              onClick={onOpenDecoder}
            >
              <KeyRound size={14} /> {bi("打开加解密工具箱", "Crypto & Decoder")}
            </button>
            <button
              className="btn"
              style={{ padding: "8px 14px", fontSize: 12.5 }}
              onClick={onOpenCache}
              disabled={parsingActive}
              title={bi(
                "按 APK 查看并选择清理本地索引缓存（默认保留批注与重命名，闲置满 14 天自动清理）",
                "Inspect & clear local index caches per APK (preserves notes & renames; auto-prunes after 14 idle days)",
              )}
            >
              <Database size={14} />
              {cacheSummary && cacheSummary.total_index_bytes > 0
                ? bi(
                    `清理索引 (${formatCacheSize(cacheSummary.total_index_bytes)})`,
                    `Index Cache (${formatCacheSize(cacheSummary.total_index_bytes)})`,
                  )
                : bi("清理索引", "Index Cache")}
            </button>
          </div>
        </div>

        {recentProjects.length > 0 && (
          <div className="welcome-recent">
            <div className="welcome-recent-header">
              <div style={{ display: "flex", alignItems: "center", gap: 7 }}>
                <History size={13.5} color="var(--accent)" />
                <span style={{ fontSize: 12.5, fontWeight: 600, color: "var(--text)" }}>
                  {bi("最近打开的项目", "Recent Projects")}
                </span>
                <span className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
                  {recentProjects.length}
                </span>
              </div>
              <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                {missingCount > 0 && (
                  <button
                    type="button"
                    className="welcome-recent-link"
                    onClick={() => onClearRecent(true)}
                    disabled={parsingActive}
                  >
                    {bi(`清理失效 (${missingCount})`, `Remove Missing (${missingCount})`)}
                  </button>
                )}
                <button
                  type="button"
                  className="welcome-recent-link"
                  onClick={() => onClearRecent(false)}
                  disabled={parsingActive}
                >
                  {bi("清空", "Clear")}
                </button>
              </div>
            </div>

            <div className="welcome-recent-scroll">
              <div className="recent-list">
                {recentProjects.map((entry) => (
                  <RecentProjectRow
                    key={entry.path}
                    entry={entry}
                    disabled={parsingActive}
                    onOpen={onOpenRecent}
                    onTogglePin={onTogglePinRecent}
                    onRemove={onRemoveRecent}
                  />
                ))}
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
