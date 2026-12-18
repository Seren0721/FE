import { CheckCircle2, Loader2 } from "lucide-react";
import { useI18n } from "../i18n";

export interface ParsingModalState {
  active: boolean;
  fileName: string;
  stepIndex: number;
  percent: number;
  stageTitle: string;
  stageDetail: string;
  statsLine: string;
  canSkipIndex: boolean;
}

export const PARSE_STEPS: readonly [string, string][] = [
  ["读取 APK 容器与 Manifest 清单", "Reading APK container & AndroidManifest.xml"],
  ["并发扫描 MultiDEX 类目录与签名校验", "Scanning MultiDEX class tables & verifying signatures"],
  ["构建全局交叉引用 (XRef) 与全文检索索引", "Building global XRef & full-text search index"],
  ["载入工作台视图", "Loading workbench views"],
];

interface ParsingOverlayProps {
  parsing: ParsingModalState;
  onSkipToBackground: () => void;
}

export function ParsingOverlay({ parsing, onSkipToBackground }: ParsingOverlayProps) {
  const { bi } = useI18n();
  if (!parsing.active) return null;

  return (
    <div
      className="modal-backdrop"
      style={{ alignItems: "center", paddingTop: 0, zIndex: 200 }}
    >
      <div className="progress-modal">
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          <Loader2 size={18} color="var(--accent)" className="spin" />
          <div style={{ flex: 1, minWidth: 0 }}>
            <div style={{ fontSize: 15, fontWeight: 600, color: "var(--text)" }}>
              {bi("正在解析 APK 安装包…", "Parsing APK package…")}
            </div>
            <div
              className="mono"
              style={{
                fontSize: 11.5,
                color: "var(--text-muted)",
                overflow: "hidden",
                textOverflow: "ellipsis",
                whiteSpace: "nowrap",
                marginTop: 2,
              }}
            >
              {parsing.fileName}
            </div>
          </div>
          <span className="pill pill-accent">{parsing.percent}%</span>
        </div>

        <div className="progress-track">
          <div className="progress-fill" style={{ width: `${parsing.percent}%` }} />
        </div>

        <div style={{ fontSize: 12.5, color: "var(--text)" }}>
          <div style={{ fontWeight: 600 }}>{parsing.stageTitle}</div>
          <div style={{ color: "var(--text-secondary)", marginTop: 4, lineHeight: 1.5 }}>
            {parsing.stageDetail}
          </div>
        </div>

        {parsing.statsLine && (
          <div className="pill" style={{ alignSelf: "flex-start" }}>
            {bi("已识别：", "Detected: ")}
            {parsing.statsLine}
          </div>
        )}

        <div className="progress-steps">
          {PARSE_STEPS.map(([zh, en], idx) => {
            const label = bi(zh, en);
            const isDone = idx < parsing.stepIndex || parsing.percent === 100;
            const isActive = idx === parsing.stepIndex && parsing.percent < 100;
            return (
              <div
                key={en}
                className={`progress-step-row ${isDone ? "done" : isActive ? "active" : ""}`}
              >
                {isDone ? (
                  <CheckCircle2 size={13} />
                ) : isActive ? (
                  <Loader2 size={13} color="var(--accent)" className="spin" />
                ) : (
                  <span
                    style={{
                      width: 13,
                      display: "inline-block",
                      textAlign: "center",
                      opacity: 0.45,
                    }}
                  >
                    ·
                  </span>
                )}
                <span>
                  {idx + 1}. {label}
                </span>
              </div>
            );
          })}
        </div>

        {parsing.canSkipIndex && (
          <div
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 8,
              paddingTop: 4,
            }}
          >
            <span style={{ fontSize: 11, color: "var(--text-muted)" }}>
              {bi(
                "大包首次建索引可能需要数秒，完成后 XRef / 全局搜索将瞬时响应",
                "Initial indexing for large APKs may take a few seconds; XRef & search will be instant once ready",
              )}
            </span>
            <button className="btn" onClick={onSkipToBackground}>
              {bi("后台继续，先看代码", "Continue in background")}
            </button>
          </div>
        )}
      </div>
    </div>
  );
}
