import { useEffect, useMemo, useRef, useState } from "react";
import {
  AlertCircle,
  FolderOpen,
  History,
  Pin,
  Search,
  Trash2,
  X,
} from "lucide-react";
import { isTauriRuntime, revealPathNative } from "../api/client";
import { biStatic, useI18n } from "../i18n";
import type { RecentProjectEntry } from "../types";
import { formatCacheSize } from "../utils/format";

export function formatRelativeTime(unixSecs: number): string {
  if (!unixSecs) return "";
  const nowSec = Math.floor(Date.now() / 1000);
  const diff = Math.max(0, nowSec - unixSecs);
  if (diff < 60) return biStatic("刚刚", "Just now");
  if (diff < 3600) return biStatic(`${Math.floor(diff / 60)} 分钟前`, `${Math.floor(diff / 60)}m ago`);
  if (diff < 86400) return biStatic(`${Math.floor(diff / 3600)} 小时前`, `${Math.floor(diff / 3600)}h ago`);
  const days = Math.floor(diff / 86400);
  if (days < 30) return biStatic(`${days} 天前`, `${days}d ago`);
  const d = new Date(unixSecs * 1000);
  const m = String(d.getMonth() + 1).padStart(2, "0");
  const day = String(d.getDate()).padStart(2, "0");
  return `${d.getFullYear()}-${m}-${day}`;
}

export function shortenParentDir(fullPath: string): string {
  const norm = fullPath.replace(/\\/g, "/");
  const idx = norm.lastIndexOf("/");
  if (idx <= 0) return fullPath;
  const dir = norm.slice(0, idx);
  const parts = dir.split("/").filter(Boolean);
  if (parts.length <= 3) return dir;
  return `${dir.startsWith("/") ? "/" : ""}${parts[0]}/…/${parts.slice(-2).join("/")}`;
}

interface RecentProjectRowProps {
  entry: RecentProjectEntry;
  isCurrent?: boolean;
  isSelected?: boolean;
  disabled?: boolean;
  onOpen: (entry: RecentProjectEntry) => void;
  onTogglePin: (entry: RecentProjectEntry) => void;
  onRemove: (entry: RecentProjectEntry) => void;
}

export function RecentProjectRow({
  entry,
  isCurrent = false,
  isSelected = false,
  disabled = false,
  onOpen,
  onTogglePin,
  onRemove,
}: RecentProjectRowProps) {
  const { bi } = useI18n();
  const primaryTitle =
    entry.app_name && entry.app_name !== entry.package
      ? `${entry.file_name} · ${entry.app_name}`
      : entry.file_name;

  return (
    <div
      className={`recent-row${isSelected ? " is-selected" : ""}${isCurrent ? " is-current" : ""}${
        !entry.exists ? " is-missing" : ""
      }`}
      role="button"
      tabIndex={disabled ? -1 : 0}
      aria-disabled={disabled}
      onClick={() => {
        if (!disabled) onOpen(entry);
      }}
      onKeyDown={(e) => {
        if (!disabled && (e.key === "Enter" || e.key === " ")) {
          e.preventDefault();
          onOpen(entry);
        }
      }}
      title={entry.path}
    >
      <div className="recent-row-main">
        <div className="recent-row-top">
          <span className="recent-row-name">{primaryTitle}</span>
          {entry.package && (
            <span className="recent-row-pkg mono">
              {entry.package}
              {entry.version_name ? ` v${entry.version_name}` : ""}
            </span>
          )}
          <div className="recent-row-tags">
            {isCurrent && <span className="recent-tag recent-tag-current">{bi("当前", "Current")}</span>}
            {entry.exists && entry.has_index && (
              <span
                className="recent-tag recent-tag-indexed"
                title={bi("本地 SQLite 索引已就绪，点击秒开", "Local SQLite index ready — opens instantly")}
              >
                {bi("已索引", "Indexed")}
              </span>
            )}
            {!entry.exists && (
              <span
                className="recent-tag recent-tag-missing"
                title={bi("本地文件不存在或已被移动", "Local file is missing or was moved")}
              >
                <AlertCircle size={10} /> {bi("文件缺失", "Missing")}
              </span>
            )}
          </div>
        </div>

        <div className="recent-row-sub">
          <span className="recent-row-path mono">{shortenParentDir(entry.path)}</span>
          <span className="recent-row-meta mono">
            {formatCacheSize(entry.file_size)}
            {entry.class_count > 0
              ? bi(` · ${entry.class_count.toLocaleString()} 类`, ` · ${entry.class_count.toLocaleString()} classes`)
              : ""}
            {entry.last_opened_at > 0 ? ` · ${formatRelativeTime(entry.last_opened_at)}` : ""}
          </span>
        </div>
      </div>

      <div className="recent-row-actions" onClick={(e) => e.stopPropagation()}>
        <button
          type="button"
          className={`recent-icon-btn${entry.pinned ? " is-pinned" : ""}`}
          title={entry.pinned ? bi("取消置顶", "Unpin project") : bi("置顶此项目", "Pin project")}
          onClick={() => onTogglePin(entry)}
          disabled={disabled}
        >
          <Pin size={12} />
        </button>
        {isTauriRuntime() && entry.exists && (
          <button
            type="button"
            className="recent-icon-btn"
            title={bi("在系统文件管理器中定位", "Reveal in file manager")}
            onClick={() => void revealPathNative(entry.path)}
          >
            <FolderOpen size={12} />
          </button>
        )}
        <button
          type="button"
          className="recent-icon-btn recent-icon-btn-danger"
          title={bi("从最近列表移除", "Remove from recent list")}
          onClick={() => onRemove(entry)}
          disabled={disabled}
        >
          <X size={12} />
        </button>
      </div>
    </div>
  );
}

interface RecentProjectsModalProps {
  open: boolean;
  entries: RecentProjectEntry[];
  currentSha256: string;
  parsingActive: boolean;
  onClose: () => void;
  onOpenProject: (entry: RecentProjectEntry) => void;
  onBrowseNew: () => void;
  onTogglePin: (entry: RecentProjectEntry) => void;
  onRemove: (entry: RecentProjectEntry) => void;
  onClear: (missingOnly: boolean) => void;
}

export function RecentProjectsModal({
  open,
  entries,
  currentSha256,
  parsingActive,
  onClose,
  onOpenProject,
  onBrowseNew,
  onTogglePin,
  onRemove,
  onClear,
}: RecentProjectsModalProps) {
  const { bi } = useI18n();
  const [filter, setFilter] = useState("");
  const [selectedIdx, setSelectedIdx] = useState(0);
  const inputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (open) {
      setFilter("");
      setSelectedIdx(0);
      window.setTimeout(() => inputRef.current?.focus(), 20);
    }
  }, [open]);

  const filtered = useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return entries;
    return entries.filter((e) => {
      const hay = `${e.file_name} ${e.package ?? ""} ${e.app_name ?? ""} ${e.path}`.toLowerCase();
      return hay.includes(q);
    });
  }, [entries, filter]);

  useEffect(() => {
    setSelectedIdx((idx) => (filtered.length === 0 ? 0 : Math.min(idx, filtered.length - 1)));
  }, [filtered.length]);

  const missingCount = useMemo(() => entries.filter((e) => !e.exists).length, [entries]);

  if (!open) return null;

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div
        className="modal-box"
        style={{ width: "min(680px, 94vw)", maxHeight: "82vh" }}
        onClick={(e) => e.stopPropagation()}
      >
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            padding: "11px 14px",
            borderBottom: "1px solid var(--border)",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 8, fontWeight: 600 }}>
            <History size={15} color="var(--accent)" />
            <span>{bi("打开最近项目", "Open Recent Projects")}</span>
            <span className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
              {bi(`${entries.length} 项`, `${entries.length}`)}
            </span>
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
            {isTauriRuntime() && (
              <button
                type="button"
                className="btn"
                style={{ padding: "4px 9px", fontSize: 11.5 }}
                onClick={() => {
                  onClose();
                  onBrowseNew();
                }}
                disabled={parsingActive}
              >
                <FolderOpen size={12} /> {bi("浏览其他 APK…", "Browse Other APK…")}
              </button>
            )}
            <button
              type="button"
              className="btn"
              style={{ padding: "4px 7px" }}
              onClick={onClose}
              title={bi("关闭 (Esc)", "Close (Esc)")}
            >
              <X size={13} />
            </button>
          </div>
        </div>

        <div
          style={{
            padding: "9px 12px",
            borderBottom: "1px solid var(--border)",
            display: "flex",
            alignItems: "center",
            gap: 8,
            background: "var(--bg)",
          }}
        >
          <Search size={13} color="var(--text-muted)" />
          <input
            ref={inputRef}
            className="input"
            style={{
              flex: 1,
              border: "none",
              background: "transparent",
              padding: "2px 0",
              fontSize: 12.5,
            }}
            placeholder={bi(
              "输入文件名、包名或路径快速筛选…（↑↓ 选择，Enter 打开）",
              "Filter by file name, package, or path… (↑↓ select, Enter open)",
            )}
            value={filter}
            onChange={(e) => {
              setFilter(e.target.value);
              setSelectedIdx(0);
            }}
            onKeyDown={(e) => {
              if (e.key === "ArrowDown") {
                e.preventDefault();
                if (filtered.length > 0) {
                  setSelectedIdx((i) => (i + 1) % filtered.length);
                }
              } else if (e.key === "ArrowUp") {
                e.preventDefault();
                if (filtered.length > 0) {
                  setSelectedIdx((i) => (i - 1 + filtered.length) % filtered.length);
                }
              } else if (e.key === "Enter" && filtered[selectedIdx]) {
                e.preventDefault();
                onOpenProject(filtered[selectedIdx]);
              }
            }}
          />
          {filter && (
            <button
              type="button"
              className="recent-icon-btn"
              onClick={() => setFilter("")}
              title={bi("清空筛选", "Clear filter")}
            >
              <X size={12} />
            </button>
          )}
        </div>

        <div style={{ flex: 1, overflow: "auto", padding: "8px 10px" }}>
          {filtered.length === 0 ? (
            <div
              style={{
                padding: "36px 16px",
                textAlign: "center",
                color: "var(--text-muted)",
                fontSize: 12.5,
              }}
            >
              {entries.length === 0
                ? bi(
                    "暂无最近打开的项目记录。打开任意 APK 后将自动保存在此处。",
                    "No recent projects yet. Open any APK and it will be saved here automatically.",
                  )
                : bi(`未找到与「${filter}」匹配的最近项目。`, `No recent projects match "${filter}".`)}
            </div>
          ) : (
            <div className="recent-list">
              {filtered.map((entry, idx) => (
                <RecentProjectRow
                  key={entry.path}
                  entry={entry}
                  isCurrent={Boolean(currentSha256) && entry.apk_sha256 === currentSha256}
                  isSelected={idx === selectedIdx}
                  disabled={parsingActive}
                  onOpen={onOpenProject}
                  onTogglePin={onTogglePin}
                  onRemove={onRemove}
                />
              ))}
            </div>
          )}
        </div>

        {entries.length > 0 && (
          <div
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              padding: "8px 12px",
              borderTop: "1px solid var(--border)",
              background: "var(--bg)",
              fontSize: 11.5,
              color: "var(--text-muted)",
            }}
          >
            <span>
              {bi(
                "支持置顶常用目标 · 仅移除历史记录，不会删除本地 APK 与批注",
                "Pin frequent targets · Only clears history; local APKs and notes are untouched",
              )}
            </span>
            <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
              {missingCount > 0 && (
                <button
                  type="button"
                  className="btn"
                  style={{ padding: "3px 8px", fontSize: 11.5 }}
                  onClick={() => onClear(true)}
                  disabled={parsingActive}
                >
                  {bi(`清理失效 (${missingCount})`, `Remove Missing (${missingCount})`)}
                </button>
              )}
              <button
                type="button"
                className="btn"
                style={{ padding: "3px 8px", fontSize: 11.5, color: "var(--red)" }}
                onClick={() => onClear(false)}
                disabled={parsingActive}
              >
                <Trash2 size={11} /> {bi("清空全部", "Clear All")}
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
