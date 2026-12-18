import { useI18n } from "../i18n";
import type { Anomaly, CoverageGap } from "../types";

interface DiagnosticsPageProps {
  anomalies: Anomaly[];
  coverageGaps: CoverageGap[];
}

export function DiagnosticsPage({ anomalies, coverageGaps }: DiagnosticsPageProps) {
  const { bi } = useI18n();

  return (
    <div className="scroll-page">
      <div className="two-col">
        <div className="card">
          <h3 className="section-title">
            {bi("已容错恢复的二进制结构异常", "Recovered Binary Anomalies")}
            <span className="pill pill-warn">{anomalies.length}</span>
          </h3>
          {anomalies.length === 0 ? (
            <div style={{ color: "var(--text-muted)" }}>
              {bi(
                "未检测到畸形或对抗性二进制结构异常。",
                "No malformed or adversarial binary anomalies detected.",
              )}
            </div>
          ) : (
            <table className="data-table">
              <thead>
                <tr>
                  <th>{bi("解析层", "Layer")}</th>
                  <th>{bi("异常类型", "Kind")}</th>
                  <th>{bi("位置", "Location")}</th>
                  <th>{bi("容错恢复策略", "Recovery Strategy")}</th>
                </tr>
              </thead>
              <tbody>
                {anomalies.map((a, idx) => (
                  <tr key={idx}>
                    <td className="mono">{a.layer}</td>
                    <td>
                      <span className="pill pill-warn">{a.kind}</span>
                    </td>
                    <td className="mono">{a.location}</td>
                    <td>{a.recovery}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>

        <div className="card">
          <h3 className="section-title">
            {bi("诚实覆盖缺口报告", "Coverage Gaps")}
            <span className="pill pill-err">{coverageGaps.length}</span>
          </h3>
          {coverageGaps.length === 0 ? (
            <div style={{ color: "var(--text-muted)" }}>
              {bi("当前 APK 解析无覆盖缺口。", "No parsing coverage gaps for this APK.")}
            </div>
          ) : (
            coverageGaps.map((g, idx) => (
              <div
                key={idx}
                style={{ padding: "8px 0", borderBottom: "1px solid var(--border)" }}
              >
                <div className="mono">
                  <span className="pill pill-err">{g.kind}</span> {g.location}
                </div>
                <div style={{ marginTop: 4 }}>{g.message}</div>
                <div style={{ fontSize: 11, color: "var(--text-muted)", marginTop: 2 }}>
                  {bi("排查建议：", "Hint: ")}
                  {g.hint}
                </div>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
