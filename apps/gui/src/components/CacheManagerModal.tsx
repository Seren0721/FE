import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  CheckSquare,
  Clock,
  Database,
  Loader2,
  RefreshCw,
  Square,
  Trash2,
  X,
} from "lucide-react";
import { feApi } from "../api/client";
import { biStatic, useI18n } from "../i18n";
import type { CacheSummary, CachedWorkspaceEntry } from "../types";

interface CacheManagerModalProps {
  open: boolean;
  onClose: () => void;
  currentApkSha256?: string;
  onCacheChanged: (summary: CacheSummary) => void;
  onToast: (msg: string) => void;
}

export function formatCacheSize(bytes: number): string {
  if (bytes >= 1024 * 1024 * 1024) {
    return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
  }
  if (bytes >= 1024 * 1024) {
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  }
  if (bytes >= 1024) {
    return `${(bytes / 1024).toFixed(1)} KB`;
  }
  return `${bytes} B`;
}

function formatAgeLabel(ageDays: number, lastAccessedAt: number): string {
  if (lastAccessedAt <= 0) return biStatic("未知时间", "Unknown time");
  if (ageDays === 0) return biStatic("今天使用", "Used today");
  if (ageDays === 1) return biStatic("1 天前", "1 day ago");
  return biStatic(`${ageDays} 天前`, `${ageDays} days ago`);
}

function entryDisplayName(entry: CachedWorkspaceEntry): { primary: string; secondary: string | null } {
  if (entry.app_name && entry.package && entry.app_name !== entry.package) {
    return { primary: entry.app_name, secondary: entry.package };
  }
  if (entry.package) {
    return { primary: entry.package, secondary: null };
  }
  if (entry.app_name) {
    return { primary: entry.app_name, secondary: null };
  }
  return { primary: biStatic("历史缓存 APK（未记录包名）", "Cached APK (package unknown)"), secondary: null };
}

export function CacheManagerModal({
  open,
  onClose,
  currentApkSha256,
  onCacheChanged,
  onToast,
}: CacheManagerModalProps) {
  const { bi } = useI18n();
  const [summary, setSummary] = useState<CacheSummary | null>(null);
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [deleteNotes, setDeleteNotes] = useState(false);

  const onCacheChangedRef = useRef(onCacheChanged);
  onCacheChangedRef.current = onCacheChanged;
  const reqIdRef = useRef(0);

  const loadSummary = useCallback(async () => {
    const reqId = ++reqIdRef.current;
    setLoading(true);
    setError(null);
    try {
      const data = await feApi.listCache();
      if (reqId !== reqIdRef.current) return;
      setSummary(data);
      onCacheChangedRef.current(data);
      setSelected((prev) => {
        const existing = new Set(data.entries.map((e) => e.apk_sha256));
        const next = new Set<string>();
        for (const sha of prev) {
          if (existing.has(sha)) next.add(sha);
        }
        return next;
      });
    } catch (err) {
      if (reqId !== reqIdRef.current) return;
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      if (reqId === reqIdRef.current) {
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    if (open) {
      setDeleteNotes(false);
      void loadSummary();
    } else {
      reqIdRef.current += 1;
      setLoading(false);
    }
  }, [open, loadSummary]);

  const entries = summary?.entries ?? [];
  const allSelected = entries.length > 0 && selected.size === entries.length;

  const selectedBytes = useMemo(() => {
    let sum = 0;
    for (const e of entries) {
      if (selected.has(e.apk_sha256)) {
        sum += deleteNotes ? e.total_bytes : e.index_bytes;
      }
    }
    return sum;
  }, [entries, selected, deleteNotes]);

  const expiredCount = useMemo(() => entries.filter((e) => e.expired).length, [entries]);

  const toggleOne = (sha: string) => {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(sha)) next.delete(sha);
      else next.add(sha);
      return next;
    });
  };

  const toggleAll = () => {
    if (allSelected) {
      setSelected(new Set());
    } else {
      setSelected(new Set(entries.map((e) => e.apk_sha256)));
    }
  };

  const handleDeleteTargets = async (targets: string[], clearAll = false) => {
    if (!clearAll && targets.length === 0) return;
    setBusy(true);
    setError(null);
    try {
      const report = await feApi.clearCache(targets, clearAll, deleteNotes);
      await loadSummary();
      setSelected(new Set());
      const removedCnt = report.removed_indexes.length + report.removed_empty_dirs;
      const freed = formatCacheSize(report.freed_bytes);
      const notesHint =
        !deleteNotes && report.preserved_notes_count > 0
          ? bi(
              `（已保留 ${report.preserved_notes_count} 份批注/重命名）`,
              ` (preserved ${report.preserved_notes_count} notes/renames)`,
            )
          : "";
      onToast(
        bi(
          `已清理 ${removedCnt} 项索引，释放 ${freed}${notesHint}`,
          `Cleared ${removedCnt} cache items, freed ${freed}${notesHint}`,
        ),
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handlePruneExpired = async () => {
    setBusy(true);
    setError(null);
    try {
      const report = await feApi.pruneCache();
      await loadSummary();
      const totalCleaned = report.removed_indexes.length + report.removed_empty_dirs;
      if (totalCleaned === 0 && report.freed_bytes === 0) {
        onToast(
          bi(
            `暂无超过 ${summary?.ttl_days ?? 14} 天未使用的过期索引`,
            `No expired indexes unused for more than ${summary?.ttl_days ?? 14} days`,
          ),
        );
      } else {
        onToast(
          bi(
            `已清理 ${report.removed_indexes.length} 个过期索引与 ${report.removed_empty_dirs} 个空目录，释放 ${formatCacheSize(report.freed_bytes)}`,
            `Pruned ${report.removed_indexes.length} expired indexes and ${report.removed_empty_dirs} empty dirs, freed ${formatCacheSize(report.freed_bytes)}`,
          ),
        );
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  if (!open) return null;

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div
        className="modal-box"
        style={{ width: 760, maxWidth: "94vw", maxHeight: "82vh" }}
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 10,
            padding: "12px 16px",
            borderBottom: "1px solid var(--border)",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 9, minWidth: 0 }}>
            <Database size={16} color="var(--accent)" />
            <div style={{ minWidth: 0 }}>
              <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                <span style={{ fontSize: 14, fontWeight: 600, color: "var(--text)" }}>
                  {bi("索引缓存管理", "Index Cache Manager")}
                </span>
                <span className="pill pill-accent mono" style={{ fontSize: 11 }}>
                  {bi(
                    `总索引 ${formatCacheSize(summary?.total_index_bytes ?? 0)}`,
                    `Total ${formatCacheSize(summary?.total_index_bytes ?? 0)}`,
                  )}
                </span>
                <span className="pill mono" style={{ fontSize: 10.5 }}>
                  {bi(`${entries.length} 个 APK`, `${entries.length} APKs`)}
                </span>
              </div>
              <div style={{ fontSize: 11.5, color: "var(--text-muted)", marginTop: 2 }}>
                {bi(
                  `未使用满 ${summary?.ttl_days ?? 14} 天自动清理过期索引（上限 ${summary?.max_mb ?? 2048} MB）· 默认仅删索引，始终保留批注与重命名`,
                  `Auto-prunes indexes unused for ${summary?.ttl_days ?? 14} days (quota ${summary?.max_mb ?? 2048} MB) · Deletes indexes only by default; annotations & renames are preserved`,
                )}
              </div>
            </div>
          </div>

          <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
            <button
              type="button"
              className="btn"
              onClick={() => void loadSummary()}
              disabled={loading || busy}
              title={bi("刷新缓存列表", "Refresh cache list")}
              style={{ padding: "5px 8px" }}
            >
              <RefreshCw size={13} className={loading ? "spin" : undefined} />
            </button>
            <button type="button" className="btn" onClick={onClose} title={bi("关闭 (Esc)", "Close (Esc)")}>
              <X size={13} />
            </button>
          </div>
        </div>

        {/* Cache path bar */}
        {summary && (
          <div
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 10,
              padding: "7px 16px",
              background: "var(--bg-subtle)",
              borderBottom: "1px solid var(--border)",
              fontSize: 11,
              color: "var(--text-muted)",
            }}
          >
            <span
              className="mono"
              style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}
              title={summary.cache_dir}
            >
              {bi(`缓存目录：${summary.cache_dir}`, `Cache dir: ${summary.cache_dir}`)}
            </span>
            <span style={{ flexShrink: 0, display: "inline-flex", alignItems: "center", gap: 4 }}>
              <Clock size={11} />
              {bi(`闲置 ≥ ${summary.ttl_days} 天自动回收`, `Auto-pruned after ≥ ${summary.ttl_days}d idle`)}
            </span>
          </div>
        )}

        {error && (
          <div
            style={{
              padding: "8px 16px",
              background: "rgba(239, 68, 68, 0.12)",
              borderBottom: "1px solid rgba(239, 68, 68, 0.35)",
              color: "#fca5a5",
              fontSize: 12,
            }}
          >
            {bi(`读取或清理索引失败：${error}`, `Failed to read or clear cache: ${error}`)}
          </div>
        )}

        {/* Entry list */}
        <div style={{ flex: 1, overflow: "auto", padding: "8px 12px", minHeight: 220 }}>
          {loading && !summary ? (
            <div
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "center",
                gap: 8,
                padding: 40,
                color: "var(--text-muted)",
                fontSize: 12.5,
              }}
            >
              <Loader2 size={15} className="spin" /> {bi("正在扫描本地 APK 索引缓存…", "Scanning local APK index cache…")}
            </div>
          ) : entries.length === 0 ? (
            <div
              style={{
                textAlign: "center",
                padding: "44px 16px",
                color: "var(--text-muted)",
                fontSize: 12.5,
              }}
            >
              {bi("当前没有本地 APK 索引缓存（磁盘占用 0 B）。", "No local APK index cache found (0 B on disk).")}
            </div>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
              {entries.map((entry) => {
                const isSelected = selected.has(entry.apk_sha256);
                const isCurrent = Boolean(
                  currentApkSha256 && entry.apk_sha256 === currentApkSha256,
                );
                const { primary, secondary } = entryDisplayName(entry);
                const shortSha = entry.apk_sha256.slice(0, 12);
                const modeLabel =
                  entry.index_mode === "lean"
                    ? bi("精简索引", "Lean Index")
                    : entry.index_mode === "full"
                      ? bi("全量索引", "Full Index")
                      : entry.has_index
                        ? bi("旧版索引", "Legacy Index")
                        : bi("仅批注", "Notes Only");
                const largeIndex = entry.index_bytes >= 200 * 1024 * 1024;

                return (
                  <div
                    key={entry.apk_sha256}
                    onClick={() => toggleOne(entry.apk_sha256)}
                    style={{
                      display: "flex",
                      alignItems: "center",
                      gap: 10,
                      padding: "9px 11px",
                      borderRadius: 6,
                      cursor: "pointer",
                      background: isSelected ? "rgba(229, 160, 44, 0.08)" : "var(--bg-subtle)",
                      border: `1px solid ${
                        isSelected ? "var(--accent-border)" : "var(--border)"
                      }`,
                    }}
                  >
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        toggleOne(entry.apk_sha256);
                      }}
                      style={{
                        background: "none",
                        border: "none",
                        padding: 0,
                        display: "flex",
                        color: isSelected ? "var(--accent)" : "var(--text-muted)",
                        cursor: "pointer",
                        flexShrink: 0,
                      }}
                      aria-label={bi(`选择 ${primary}`, `Select ${primary}`)}
                    >
                      {isSelected ? <CheckSquare size={15} /> : <Square size={15} />}
                    </button>

                    <div style={{ flex: 1, minWidth: 0 }}>
                      <div
                        style={{
                          display: "flex",
                          alignItems: "center",
                          gap: 6,
                          minWidth: 0,
                        }}
                      >
                        <span
                          style={{
                            fontSize: 12.5,
                            fontWeight: 600,
                            color: "var(--text)",
                            overflow: "hidden",
                            textOverflow: "ellipsis",
                            whiteSpace: "nowrap",
                          }}
                          title={secondary ? `${primary} (${secondary})` : primary}
                        >
                          {primary}
                        </span>
                        {isCurrent && (
                          <span className="pill pill-accent" style={{ fontSize: 10 }}>
                            {bi("当前打开", "Current")}
                          </span>
                        )}
                        {entry.expired && (
                          <span className="pill pill-err" style={{ fontSize: 10 }}>
                            {bi(`已超 ${summary?.ttl_days ?? 14} 天`, `Expired >${summary?.ttl_days ?? 14}d`)}
                          </span>
                        )}
                        <span className="pill" style={{ fontSize: 10 }}>
                          {modeLabel}
                        </span>
                      </div>

                      <div
                        className="mono"
                        style={{
                          display: "flex",
                          alignItems: "center",
                          gap: 10,
                          marginTop: 3,
                          fontSize: 11,
                          color: "var(--text-muted)",
                          flexWrap: "wrap",
                        }}
                      >
                        {secondary && <span>{secondary}</span>}
                        <span title={entry.apk_sha256}>SHA {shortSha}</span>
                        <span>{formatAgeLabel(entry.age_days, entry.last_accessed_at)}</span>
                        {entry.annotation_count > 0 && (
                          <span style={{ color: "#6ee7b7" }}>
                            {bi(
                              `批注/重命名 ${entry.annotation_count} 条`,
                              `${entry.annotation_count} notes/renames`,
                            )}
                          </span>
                        )}
                      </div>
                    </div>

                    {/* Exact index size column */}
                    <div
                      style={{
                        textAlign: "right",
                        flexShrink: 0,
                        minWidth: 92,
                      }}
                    >
                      <div
                        className="mono"
                        style={{
                          fontSize: 13,
                          fontWeight: 700,
                          fontVariantNumeric: "tabular-nums",
                          color: largeIndex
                            ? "var(--accent)"
                            : entry.index_bytes > 0
                              ? "var(--text)"
                              : "var(--text-muted)",
                        }}
                      >
                        {formatCacheSize(entry.index_bytes)}
                      </div>
                      <div style={{ fontSize: 10, color: "var(--text-muted)" }}>
                        {entry.annotations_bytes > 0
                          ? bi(
                              `批注 ${formatCacheSize(entry.annotations_bytes)}`,
                              `Notes ${formatCacheSize(entry.annotations_bytes)}`,
                            )
                          : bi("索引体积", "Index size")}
                      </div>
                    </div>

                    <button
                      type="button"
                      className="btn"
                      disabled={busy}
                      onClick={(e) => {
                        e.stopPropagation();
                        void handleDeleteTargets([entry.apk_sha256], false);
                      }}
                      title={
                        deleteNotes
                          ? bi(`删除 ${primary} 的索引和批注`, `Delete index and notes for ${primary}`)
                          : bi(`仅删除 ${primary} 的索引文件（保留批注）`, `Delete index only for ${primary} (keep notes)`)
                      }
                      style={{
                        padding: "5px 8px",
                        flexShrink: 0,
                        color: "var(--text-secondary)",
                      }}
                    >
                      <Trash2 size={13} />
                    </button>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        {/* Footer actions */}
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 10,
            padding: "10px 16px",
            borderTop: "1px solid var(--border)",
            background: "var(--bg-subtle)",
            flexWrap: "wrap",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 14, flexWrap: "wrap" }}>
            {entries.length > 0 && (
              <button
                type="button"
                className="btn"
                onClick={toggleAll}
                disabled={busy}
                style={{ padding: "4px 9px", fontSize: 11.5 }}
              >
                {allSelected ? bi("取消全选", "Deselect All") : bi(`全选 (${entries.length})`, `Select All (${entries.length})`)}
              </button>
            )}
            <label
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: 6,
                fontSize: 11.5,
                color: deleteNotes ? "#fca5a5" : "var(--text-muted)",
                cursor: "pointer",
                userSelect: "none",
              }}
            >
              <input
                type="checkbox"
                checked={deleteNotes}
                onChange={(e) => setDeleteNotes(e.target.checked)}
                disabled={busy}
              />
              {bi("同时删除批注与重命名", "Also delete annotations & renames")}
            </label>
          </div>

          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <button
              type="button"
              className="btn"
              disabled={busy || entries.length === 0}
              onClick={() => void handlePruneExpired()}
              title={bi(
                `清理闲置满 ${summary?.ttl_days ?? 14} 天或超配额的过期索引`,
                `Prune indexes idle ≥ ${summary?.ttl_days ?? 14} days or over quota`,
              )}
            >
              <Clock size={13} />
              {bi(
                `清理过期${expiredCount > 0 ? ` (${expiredCount})` : ""}`,
                `Prune Expired${expiredCount > 0 ? ` (${expiredCount})` : ""}`,
              )}
            </button>

            <button
              type="button"
              className="btn btn-accent"
              disabled={busy || selected.size === 0}
              onClick={() => void handleDeleteTargets(Array.from(selected), false)}
            >
              <Trash2 size={13} />
              {bi(
                `删除所选${selected.size > 0 ? ` (${selected.size} · ${formatCacheSize(selectedBytes)})` : ""}`,
                `Delete Selected${selected.size > 0 ? ` (${selected.size} · ${formatCacheSize(selectedBytes)})` : ""}`,
              )}
            </button>

            <button
              type="button"
              className="btn"
              disabled={busy || entries.length === 0}
              onClick={() => void handleDeleteTargets([], true)}
              style={{
                borderColor: entries.length > 0 ? "rgba(239, 68, 68, 0.45)" : undefined,
                color: entries.length > 0 ? "#fca5a5" : undefined,
              }}
            >
              {bi("清空全部", "Clear All")}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
