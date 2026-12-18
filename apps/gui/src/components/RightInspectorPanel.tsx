import type { RefObject } from "react";
import { feApi } from "../api/client";
import { useI18n } from "../i18n";
import type { CallGraphResult, ClassOutlineData, IndexedXRef } from "../types";
import { CallGraphView } from "./CallGraphView";
import type { CodeViewerHandle } from "./CodeViewer";
import type { IndexState } from "./StatusBar";

export type InspectorTab = "outline" | "xrefs" | "callgraph";

interface RightInspectorPanelProps {
  inspectorTab: InspectorTab;
  outline: ClassOutlineData | null;
  xrefs: IndexedXRef[];
  visibleXrefs: IndexedXRef[];
  xrefFilter: string;
  xrefTargetLabel: string;
  xrefKindCounts: Record<string, number>;
  callGraph: CallGraphResult | null;
  indexState: IndexState;
  codeViewerRef: RefObject<CodeViewerHandle | null>;
  onInspectorTabChange: (tab: InspectorTab) => void;
  onXrefsLoaded: (items: IndexedXRef[], label: string) => void;
  onXrefFilterChange: (filter: string) => void;
  onCallGraphLoaded: (graph: CallGraphResult) => void;
  onOpenClass: (cls: string, fromHistory?: boolean, member?: string) => void;
}

export function RightInspectorPanel({
  inspectorTab,
  outline,
  xrefs,
  visibleXrefs,
  xrefFilter,
  xrefTargetLabel,
  xrefKindCounts,
  callGraph,
  indexState,
  codeViewerRef,
  onInspectorTabChange,
  onXrefsLoaded,
  onXrefFilterChange,
  onCallGraphLoaded,
  onOpenClass,
}: RightInspectorPanelProps) {
  const { bi } = useI18n();

  const xrefKindLabel = (kind: string): string => {
    switch (kind) {
      case "call":
        return bi("方法调用", "Call");
      case "field_read":
        return bi("字段读取", "Field Read");
      case "field_write":
        return bi("字段写入", "Field Write");
      case "type_ref":
        return bi("类型引用", "Type Ref");
      case "string_ref":
        return bi("字符串引用", "String Ref");
      case "resource_ref":
        return bi("资源引用", "Resource Ref");
      case "jni":
        return bi("JNI 绑定", "JNI Binding");
      default:
        return kind;
    }
  };

  return (
    <aside className="right-panel">
      <div className="sidebar-head" style={{ padding: "7px 8px" }}>
        <div className="segmented" style={{ width: "100%" }}>
          <button
            className={`seg-btn ${inspectorTab === "outline" ? "active" : ""}`}
            style={{ flex: 1, justifyContent: "center" }}
            onClick={() => onInspectorTabChange("outline")}
          >
            {bi("大纲", "Outline")} ({outline?.outline.methods.length ?? 0})
          </button>
          <button
            className={`seg-btn ${inspectorTab === "xrefs" ? "active" : ""}`}
            style={{ flex: 1, justifyContent: "center" }}
            onClick={() => onInspectorTabChange("xrefs")}
          >
            {bi("引用", "XRefs")} ({xrefs.length})
          </button>
          <button
            className={`seg-btn ${inspectorTab === "callgraph" ? "active" : ""}`}
            style={{ flex: 1, justifyContent: "center" }}
            onClick={() => onInspectorTabChange("callgraph")}
          >
            {bi("调用图", "Call Graph")}
          </button>
        </div>
      </div>

      <div className="right-scroll">
        {inspectorTab === "outline" && (
          <div>
            {outline && outline.outline.fields.length > 0 && (
              <div style={{ marginBottom: 12 }}>
                <div className="kpi-label" style={{ marginBottom: 5 }}>
                  {bi("字段", "Fields")} ({outline.outline.fields.length})
                </div>
                {outline.outline.fields.map((f) => (
                  <button
                    key={f.canonical_id}
                    className="tree-item"
                    onClick={() => {
                      codeViewerRef.current?.jumpToMember(f.name, false);
                      feApi
                        .xrefs(f.canonical_id, true)
                        .then((xr) => onXrefsLoaded(xr.data.items, f.name))
                        .catch(() => {});
                    }}
                    title={
                      f.initial_value !== undefined
                        ? `${f.field_type} ${f.name} = ${f.initial_value}`
                        : `${f.field_type} ${f.name}`
                    }
                  >
                    <span style={{ overflow: "hidden", textOverflow: "ellipsis" }}>
                      {f.name}
                      {f.initial_value !== undefined && (
                        <span style={{ color: "var(--accent)", marginLeft: 4, fontSize: 10 }}>
                          = {f.initial_value}
                        </span>
                      )}
                    </span>
                    <span style={{ fontSize: 10, color: "var(--text-muted)", flexShrink: 0 }}>
                      {f.field_type.split(".").pop()}
                    </span>
                  </button>
                ))}
              </div>
            )}

            {outline && (
              <div>
                <div className="kpi-label" style={{ marginBottom: 5 }}>
                  {bi("方法", "Methods")} ({outline.outline.methods.length})
                </div>
                {outline.outline.methods.map((m) => (
                  <button
                    key={m.canonical_id}
                    className="tree-item"
                    onClick={() => {
                      codeViewerRef.current?.jumpToMember(m.name, true);
                      feApi
                        .callgraph(m.canonical_id, 2, "both", true)
                        .then((cg) => onCallGraphLoaded(cg.data))
                        .catch(() => {});
                      feApi
                        .xrefs(m.canonical_id, true)
                        .then((xr) => onXrefsLoaded(xr.data.items, `${m.name}()`))
                        .catch(() => {});
                    }}
                  >
                    <span style={{ overflow: "hidden", textOverflow: "ellipsis" }}>
                      {m.name}({m.params.map((p) => p.split(".").pop()).join(", ")})
                    </span>
                    {m.is_native && <span className="pill pill-warn">JNI</span>}
                  </button>
                ))}
              </div>
            )}
          </div>
        )}

        {inspectorTab === "xrefs" && (
          <div>
            {xrefTargetLabel && (
              <div className="kpi-label" style={{ marginBottom: 8 }}>
                {bi("目标：", "Target: ")}
                {xrefTargetLabel}
              </div>
            )}
            {xrefs.length > 0 && (
              <div style={{ display: "flex", flexWrap: "wrap", gap: 4, marginBottom: 10 }}>
                <button
                  className={`tree-mini-btn ${xrefFilter === "all" ? "active-mini" : ""}`}
                  onClick={() => onXrefFilterChange("all")}
                >
                  {bi("全部", "All")} ({xrefs.length})
                </button>
                {Object.entries(xrefKindCounts).map(([kind, count]) => (
                  <button
                    key={kind}
                    className={`tree-mini-btn ${xrefFilter === kind ? "active-mini" : ""}`}
                    onClick={() => onXrefFilterChange(kind)}
                  >
                    {xrefKindLabel(kind)} ({count})
                  </button>
                ))}
              </div>
            )}
            {indexState !== "ready" ? (
              <div style={{ fontSize: 12, color: "var(--text-muted)" }}>
                {indexState === "building"
                  ? bi(
                      "全局索引构建中，完成后自动显示交叉引用。",
                      "Building global index — XRefs will appear automatically when ready.",
                    )
                  : bi(
                      "尚未构建全局索引，点击底部状态栏「构建全局索引」启用。",
                      'Global index not built yet — click "Click to build global index" in the status bar.',
                    )}
              </div>
            ) : visibleXrefs.length === 0 ? (
              <div style={{ fontSize: 12, color: "var(--text-muted)" }}>
                {bi(
                  "暂无匹配的交叉引用记录。在代码处按 X 或右键可查询任意符号引用。",
                  "No matching XRefs. Press X or right-click any symbol in code to find usages.",
                )}
              </div>
            ) : (
              visibleXrefs.slice(0, 80).map((x, idx) => (
                <div
                  key={idx}
                  style={{ padding: "6px 0", borderBottom: "1px solid var(--border)" }}
                >
                  <span className="pill">{xrefKindLabel(x.kind)}</span>{" "}
                  <button
                    className="link-btn"
                    style={{ fontSize: 11, wordBreak: "break-all", marginTop: 2 }}
                    onClick={() => {
                      if (x.from_id.startsWith("method:") || x.from_id.startsWith("class:")) {
                        const stripped = x.from_id.replace(/^(method|class):/, "");
                        const [cls, rest] = stripped.split("#");
                        const member = rest?.split(/[(:]/)[0];
                        onOpenClass(cls, false, member);
                      }
                    }}
                  >
                    {x.from_id.replace(/^method:/, "")}
                  </button>
                </div>
              ))
            )}
          </div>
        )}

        {inspectorTab === "callgraph" && (
          <CallGraphView
            graph={callGraph}
            indexReady={indexState === "ready"}
            onSelect={(mid) => {
              const stripped = mid.replace(/^method:/, "");
              const [cls, rest] = stripped.split("#");
              const member = rest?.split(/[(:]/)[0];
              onOpenClass(cls, false, member);
            }}
          />
        )}
      </div>
    </aside>
  );
}
