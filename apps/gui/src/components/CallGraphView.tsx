import { useI18n } from "../i18n";
import type { BasicBlock, CallGraphResult } from "../types";

export function CfgGraphView({ blocks }: { blocks: BasicBlock[] }) {
  const { bi } = useI18n();
  if (blocks.length === 0) {
    return (
      <div className="empty-state">
        {bi(
          "该方法暂无控制流图（可能为抽象或原生 JNI 方法）。",
          "No control flow graph for this method (may be abstract or native JNI).",
        )}
      </div>
    );
  }
  const rowHeight = 62;
  const width = 320;
  const height = Math.max(180, blocks.length * rowHeight + 24);

  return (
    <svg width="100%" viewBox={`0 0 ${width} ${height}`} style={{ display: "block" }}>
      <defs>
        <marker id="arrow" markerWidth="8" markerHeight="6" refX="7" refY="3" orient="auto">
          <polygon points="0 0, 8 3, 0 6" fill="#8e8e98" />
        </marker>
      </defs>
      {blocks.map((b, i) => {
        const y1 = 16 + i * rowHeight + 34;
        return b.succs.map((s) => {
          const y2 = 16 + s * rowHeight;
          const isBack = s <= i;
          const xCurve = isBack ? 292 : 24 + (s % 3) * 14;
          const d = isBack
            ? `M 250 ${y1 - 16} C ${xCurve} ${y1}, ${xCurve} ${y2}, 250 ${y2 + 16}`
            : `M 140 ${y1} C ${xCurve} ${(y1 + y2) / 2}, 140 ${(y1 + y2) / 2}, 140 ${y2}`;
          return (
            <path
              key={`${b.id}-${s}`}
              d={d}
              fill="none"
              stroke={isBack ? "#c99d56" : "#71717a"}
              strokeWidth={1.3}
              markerEnd="url(#arrow)"
            />
          );
        });
      })}
      {blocks.map((b, i) => {
        const y = 16 + i * rowHeight;
        return (
          <g key={b.id} transform={`translate(30, ${y})`}>
            <rect width="220" height="34" rx="5" fill="#1a1c22" stroke="#353845" />
            <text x="10" y="15" fill="#f3f4f6" fontSize="11" fontFamily="monospace">
              {bi("基本块", "Block")} B{b.id} [0x{b.start_pc.toString(16)}..0x{b.end_pc.toString(16)})
            </text>
            <text x="10" y="28" fill="#8e94a6" fontSize="10" fontFamily="monospace">
              {bi("后继", "Succs")}: [{b.succs.join(", ")}]
            </text>
          </g>
        );
      })}
    </svg>
  );
}

export function CallGraphView({
  graph,
  onSelect,
  indexReady = true,
}: {
  graph: CallGraphResult | null;
  onSelect: (methodId: string) => void;
  indexReady?: boolean;
}) {
  const { bi } = useI18n();
  if (!indexReady) {
    return (
      <div style={{ color: "var(--text-muted)", fontSize: 12 }}>
        {bi(
          "全局索引构建完成后将自动显示方法调用图。",
          "Method call graph will appear once the global index is ready.",
        )}
      </div>
    );
  }
  if (!graph || graph.nodes.length === 0) {
    return (
      <div style={{ color: "var(--text-muted)", fontSize: 12 }}>
        {bi(
          "点击上方任意方法即可查看其上下游调用图。",
          "Click any method in Outline to inspect its callers and callees.",
        )}
      </div>
    );
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
      <div style={{ fontSize: 11, color: "var(--text-muted)" }}>
        {bi(
          `节点数: ${graph.nodes.length} · 边数: ${graph.edges.length}`,
          `Nodes: ${graph.nodes.length} · Edges: ${graph.edges.length}`,
        )}
      </div>
      {graph.nodes.map((n) => (
        <button
          key={n.id}
          className="tree-item"
          onClick={() => onSelect(n.id)}
          title={n.id}
        >
          <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
            {"  ".repeat(n.depth)}
            {n.id.replace(/^method:/, "")}
          </span>
          <span className="pill">{bi(`深度 ${n.depth}`, `Depth ${n.depth}`)}</span>
        </button>
      ))}
    </div>
  );
}
