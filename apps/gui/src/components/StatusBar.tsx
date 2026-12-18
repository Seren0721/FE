import { useI18n } from "../i18n";
import type { InspectSummary } from "../types";

export type IndexState = "idle" | "building" | "ready";

interface StatusBarProps {
  inspect: InspectSummary | null;
  indexState: IndexState;
  selectedClass: string | null;
  annotationCount: number;
  formatFileSize: (bytes: number) => string;
  onTriggerBuildIndex: () => void;
  onOpenNotes: () => void;
}

export function StatusBar({
  inspect,
  indexState,
  selectedClass,
  annotationCount,
  formatFileSize,
  onTriggerBuildIndex,
  onOpenNotes,
}: StatusBarProps) {
  const { bi } = useI18n();

  return (
    <footer className="statusbar">
      <div className="statusbar-group">
        {inspect ? (
          <>
            {indexState === "ready" ? (
              <span>
                <span className="status-dot status-dot-ok" />
                {bi("全局索引就绪", "Index Ready")}
              </span>
            ) : indexState === "building" ? (
              <span>
                <span className="status-dot status-dot-warn" />
                {bi("后台索引构建中…", "Indexing in background…")}
              </span>
            ) : (
              <button className="status-action" onClick={onTriggerBuildIndex}>
                <span className="status-dot status-dot-idle" />
                {bi("点击构建全局索引", "Click to build global index")}
              </button>
            )}
            <span className="mono">
              {inspect.dex_files.length} DEX · {inspect.total_class_count.toLocaleString()}{" "}
              {bi("类", "classes")} · {formatFileSize(inspect.file_size)}
            </span>
            {selectedClass && (
              <span
                className="mono"
                style={{
                  color: "var(--text-secondary)",
                  overflow: "hidden",
                  textOverflow: "ellipsis",
                  whiteSpace: "nowrap",
                  maxWidth: 360,
                }}
              >
                {selectedClass}
              </span>
            )}
          </>
        ) : (
          <span>{bi("就绪 · 只读静态分析模式", "Ready · Read-only Static Analysis")}</span>
        )}
      </div>

      <div className="statusbar-group">
        {inspect && (
          <button className="status-action mono" onClick={onOpenNotes}>
            {bi(`笔记 ${annotationCount}`, `Notes ${annotationCount}`)}
          </button>
        )}
        <span className="mono">fe-decompiler-1.3</span>
        <span>
          {bi(
            "Space 改名/备注 · Enter 跳转 · X 引用 · D 解密 · ? 快捷键",
            "Space Rename/Note · Enter Jump · X XRef · D Decode · ? Keys",
          )}
        </span>
      </div>
    </footer>
  );
}
