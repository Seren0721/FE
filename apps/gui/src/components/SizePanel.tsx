import { biStatic, useI18n } from "../i18n";
import type { ApkSizeReport } from "../types";

interface SizePanelProps {
  report: ApkSizeReport | null;
  loading: boolean;
}

function fmtBytes(bytes: number): string {
  if (bytes >= 1024 * 1024) {
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  }
  if (bytes >= 1024) {
    return `${(bytes / 1024).toFixed(1)} KB`;
  }
  return `${bytes} B`;
}

const CAT_COLORS: Record<string, string> = {
  lib: "#e5a02c",
  dex: "#4ea8de",
  res: "#52b788",
  arsc: "#3da58a",
  assets: "#9b87f5",
  manifest: "#d97757",
  meta_inf: "#8b92a1",
  other: "#6c7380",
};

function getSizeCategoryLabel(id: string, fallback: string): string {
  switch (id) {
    case "dex":
      return biStatic("DEX 字节码 (classes*.dex)", "DEX Bytecode (classes*.dex)");
    case "lib":
      return biStatic("Native 原生库 (lib/*.so)", "Native Libraries (lib/*.so)");
    case "res":
      return biStatic("资源文件 (res/)", "Resources (res/)");
    case "assets":
      return biStatic("Assets 资产 (assets/)", "Assets (assets/)");
    case "arsc":
      return biStatic("资源索引表 (resources.arsc/.pb)", "Resource Table (resources.arsc/.pb)");
    case "manifest":
      return biStatic("应用清单 (AndroidManifest.xml)", "Manifest (AndroidManifest.xml)");
    case "meta_inf":
      return biStatic("签名与元数据 (META-INF/)", "Signatures & Metadata (META-INF/)");
    case "other":
      return biStatic("其他文件", "Other Files");
    default:
      return fallback;
  }
}

export function SizePanel({ report, loading }: SizePanelProps) {
  const { bi } = useI18n();

  if (loading && !report) {
    return (
      <div className="card" style={{ color: "var(--text-muted)", fontSize: 13 }}>
        {bi(
          "正在计算 APK 体积构成、各 ABI Native 占用与 DEX 65K 引用上限…",
          "Calculating APK size breakdown, ABI native footprint, and DEX 65K method limits…",
        )}
      </div>
    );
  }
  if (!report) {
    return (
      <div className="card" style={{ color: "var(--text-muted)", fontSize: 13 }}>
        {bi("暂无体积结构数据。", "No APK size report available.")}
      </div>
    );
  }

  const ratio =
    report.total_raw_bytes > 0
      ? ((report.total_compressed_bytes / report.total_raw_bytes) * 100).toFixed(1)
      : "100.0";

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
      {/* Summary KPIs */}
      <div className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-label">{bi("安装包大小", "APK Size")}</div>
          <div className="kpi-value">{fmtBytes(report.file_size)}</div>
          <div style={{ color: "var(--text-secondary)", marginTop: 4, fontSize: 11.5 }}>
            {bi("压缩条目总计", "Compressed entries")} {fmtBytes(report.total_compressed_bytes)}
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">{bi("解压后总大小", "Uncompressed Size")}</div>
          <div className="kpi-value">{fmtBytes(report.total_raw_bytes)}</div>
          <div style={{ color: "var(--text-secondary)", marginTop: 4, fontSize: 11.5 }}>
            {bi("平均压缩比", "Avg compression")} {ratio}%
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">{bi("归档文件总数", "Archive Entries")}</div>
          <div className="kpi-value">{report.entry_count.toLocaleString()}</div>
          <div style={{ color: "var(--text-secondary)", marginTop: 4, fontSize: 11.5 }}>
            {bi(
              `按 ${report.categories.length} 个功能维度归类`,
              `Grouped across ${report.categories.length} categories`,
            )}
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">{bi("Native ABI / DEX 分片", "Native ABIs / DEX Shards")}</div>
          <div className="kpi-value">
            {report.abi_breakdown.length} / {report.dex_limits.length}
          </div>
          <div style={{ color: "var(--text-secondary)", marginTop: 4, fontSize: 11.5 }}>
            {report.abi_breakdown.map((a) => a.abi).join(", ") ||
              bi("纯 Dalvik / 无 .so", "Pure Dalvik / No .so")}
          </div>
        </div>
      </div>

      {/* Category Breakdown Bars */}
      <div className="card">
        <h3 className="section-title">
          <span>{bi("安装包分类占比（压缩体积）", "Size Breakdown by Category (Compressed)")}</span>
          <span className="pill">
            {bi(`${report.categories.length} 类`, `${report.categories.length} categories`)}
          </span>
        </h3>
        <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
          {report.categories.map((cat) => {
            const barColor = CAT_COLORS[cat.id] ?? "#6c7380";
            const pct = Math.max(0, Math.min(100, cat.share_percent));
            return (
              <div key={cat.id}>
                <div
                  style={{
                    display: "flex",
                    justifyContent: "space-between",
                    alignItems: "baseline",
                    gap: 12,
                    fontSize: 12,
                    marginBottom: 4,
                  }}
                >
                  <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                    <span
                      style={{
                        display: "inline-block",
                        width: 8,
                        height: 8,
                        borderRadius: 2,
                        background: barColor,
                      }}
                    />
                    <span style={{ fontWeight: 600, color: "var(--text)" }}>
                      {getSizeCategoryLabel(cat.id, cat.label)}
                    </span>
                    <span style={{ color: "var(--text-muted)", fontSize: 11.5 }}>
                      {bi(
                        `${cat.file_count.toLocaleString()} 个文件`,
                        `${cat.file_count.toLocaleString()} files`,
                      )}
                    </span>
                  </div>
                  <div className="mono" style={{ fontSize: 11.5, color: "var(--text-secondary)" }}>
                    <span style={{ color: "var(--text)", fontWeight: 600 }}>
                      {fmtBytes(cat.compressed_bytes)}
                    </span>{" "}
                    ({pct.toFixed(1)}%) · {bi("解压", "Raw")} {fmtBytes(cat.raw_bytes)}
                  </div>
                </div>
                <div
                  style={{
                    height: 6,
                    background: "var(--bg)",
                    borderRadius: 3,
                    overflow: "hidden",
                    border: "1px solid var(--border)",
                  }}
                >
                  <div
                    style={{
                      width: `${Math.max(pct, pct > 0 ? 0.6 : 0)}%`,
                      height: "100%",
                      background: barColor,
                    }}
                  />
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* Native ABI + DEX 65K Side-by-Side */}
      <div className="two-col">
        <div className="card">
          <h3 className="section-title">
            <span>{bi("Native `.so` 按 ABI 分布", "Native `.so` Footprint by ABI")}</span>
            <span className="pill">
              {bi(`${report.abi_breakdown.length} 架构`, `${report.abi_breakdown.length} ABIs`)}
            </span>
          </h3>
          {report.abi_breakdown.length === 0 ? (
            <div style={{ color: "var(--text-muted)", fontSize: 12 }}>
              {bi("未包含 Native 动态库。", "No native shared libraries found.")}
            </div>
          ) : (
            <table className="data-table">
              <thead>
                <tr>
                  <th>{bi("ABI 架构", "ABI")}</th>
                  <th>{bi(".so 数量", ".so Count")}</th>
                  <th>{bi("占比", "Share")}</th>
                  <th>{bi("压缩大小", "Compressed")}</th>
                  <th>{bi("解压大小", "Uncompressed")}</th>
                </tr>
              </thead>
              <tbody>
                {report.abi_breakdown.map((a) => (
                  <tr key={a.abi}>
                    <td className="mono" style={{ fontWeight: 600 }}>
                      {a.abi}
                    </td>
                    <td className="mono">{a.lib_count}</td>
                    <td className="mono">{a.share_percent.toFixed(1)}%</td>
                    <td className="mono">{fmtBytes(a.compressed_bytes)}</td>
                    <td className="mono">{fmtBytes(a.raw_bytes)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>

        <div className="card">
          <h3 className="section-title">
            <span>{bi("MultiDEX 65,536 方法数上限水位", "MultiDEX 65,536 Method Limit Usage")}</span>
            <span className="pill">{report.dex_limits.length} DEX</span>
          </h3>
          {report.dex_limits.length === 0 ? (
            <div style={{ color: "var(--text-muted)", fontSize: 12 }}>
              {bi("无 DEX 模块。", "No DEX modules found.")}
            </div>
          ) : (
            <table className="data-table">
              <thead>
                <tr>
                  <th>DEX</th>
                  <th>{bi("方法数 / 65K", "Methods / 65K")}</th>
                  <th>{bi("字符串", "Strings")}</th>
                  <th>{bi("类数", "Classes")}</th>
                </tr>
              </thead>
              <tbody>
                {report.dex_limits.map((d) => {
                  const pct = Math.min(100, d.method_limit_percent);
                  const meterColor =
                    pct >= 90 ? "var(--red)" : pct >= 75 ? "var(--accent)" : "var(--green)";
                  return (
                    <tr key={d.member}>
                      <td className="mono">{d.member}</td>
                      <td>
                        <div className="mono" style={{ fontSize: 11.5 }}>
                          {d.method_id_count.toLocaleString()} ({d.method_limit_percent.toFixed(1)}%)
                        </div>
                        <div
                          style={{
                            height: 4,
                            background: "var(--bg)",
                            borderRadius: 2,
                            marginTop: 3,
                            overflow: "hidden",
                          }}
                        >
                          <div style={{ width: `${pct}%`, height: "100%", background: meterColor }} />
                        </div>
                      </td>
                      <td className="mono">{d.string_id_count.toLocaleString()}</td>
                      <td className="mono">{d.class_count.toLocaleString()}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
      </div>

      {/* Largest Files Top 40 */}
      <div className="card">
        <h3 className="section-title">
          <span>
            {bi(
              `体积最大文件 Top ${report.largest_files.length}`,
              `Top ${report.largest_files.length} Largest Files`,
            )}
          </span>
          <span className="pill">{bi("按压缩体积降序", "Sorted by compressed size")}</span>
        </h3>
        <table className="data-table">
          <thead>
            <tr>
              <th>{bi("归档路径", "Archive Path")}</th>
              <th style={{ width: 92 }}>{bi("类别", "Category")}</th>
              <th style={{ width: 72 }}>{bi("占比", "Share")}</th>
              <th style={{ width: 108 }}>{bi("压缩大小", "Compressed")}</th>
              <th style={{ width: 108 }}>{bi("解压大小", "Uncompressed")}</th>
            </tr>
          </thead>
          <tbody>
            {report.largest_files.map((f) => (
              <tr key={f.path}>
                <td className="mono" style={{ fontSize: 11.5, wordBreak: "break-all" }}>
                  {f.path}
                </td>
                <td>
                  <span className="pill">{f.category}</span>
                </td>
                <td className="mono" style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                  {f.share_percent.toFixed(1)}%
                </td>
                <td className="mono" style={{ fontWeight: 600 }}>
                  {fmtBytes(f.compressed_bytes)}
                </td>
                <td className="mono" style={{ color: "var(--text-secondary)" }}>
                  {fmtBytes(f.raw_bytes)}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
