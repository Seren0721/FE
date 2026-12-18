import { useCallback, useEffect, useState } from "react";
import { ArrowDown, ArrowUp, GitFork, Loader2, Search } from "lucide-react";
import { feApi } from "../api/client";
import { useI18n } from "../i18n";
import type { TypeHierarchyResponse } from "../types";

interface TypeHierarchyModalProps {
  apkKey: string;
  initialClass: string;
  requestNonce: number;
  onOpenClass: (className: string) => void;
}

const PRESET_CLASSES = [
  { label: "X509TrustManager", cls: "javax.net.ssl.X509TrustManager" },
  { label: "HostnameVerifier", cls: "javax.net.ssl.HostnameVerifier" },
  { label: "WebViewClient", cls: "android.webkit.WebViewClient" },
  { label: "ContentProvider", cls: "android.content.ContentProvider" },
  { label: "BroadcastReceiver", cls: "android.content.BroadcastReceiver" },
  { label: "Service", cls: "android.app.Service" },
];

export function TypeHierarchyModal({
  apkKey,
  initialClass,
  requestNonce,
  onOpenClass,
}: TypeHierarchyModalProps) {
  const { bi } = useI18n();
  const [queryClass, setQueryClass] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<TypeHierarchyResponse | null>(null);
  const [elapsedMs, setElapsedMs] = useState<number | null>(null);

  useEffect(() => {
    setQueryClass("");
    setResult(null);
    setError(null);
    setElapsedMs(null);
  }, [apkKey]);

  const loadHierarchy = useCallback(async (cls: string) => {
    const trimmed = cls.trim();
    if (!trimmed) return;
    setQueryClass(trimmed);
    setLoading(true);
    setError(null);
    try {
      const res = await feApi.hierarchy(trimmed);
      setResult(res.data);
      setElapsedMs(res.stats.elapsed_ms);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      setResult(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (requestNonce > 0 && initialClass.trim()) {
      void loadHierarchy(initialClass);
    }
  }, [requestNonce, initialClass, loadHierarchy]);

  return (
    <div style={{ display: "flex", flexDirection: "column", flex: 1, minHeight: 0, overflow: "hidden" }}>
      <div
        style={{
          padding: "12px 18px",
          borderBottom: "1px solid var(--border)",
          background: "var(--bg-panel)",
          display: "flex",
          flexDirection: "column",
          gap: 10,
          flexShrink: 0,
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
          <GitFork size={14} color="var(--accent)" />
          <span style={{ fontWeight: 600, fontSize: 13 }}>
            {bi("类继承树与全 DEX 接口实现", "Type Hierarchy & Cross-DEX Implementations")}
          </span>
          {elapsedMs !== null && <span className="pill">{elapsedMs}ms</span>}
        </div>
        <form
          style={{ display: "flex", gap: 8 }}
          onSubmit={(e) => {
            e.preventDefault();
            void loadHierarchy(queryClass);
          }}
        >
          <input
            className="input mono"
            style={{ flex: 1 }}
            placeholder={bi(
              "输入任意类名或系统接口（如 javax.net.ssl.X509TrustManager）",
              "Enter any class or framework interface (e.g. javax.net.ssl.X509TrustManager)",
            )}
            value={queryClass}
            onChange={(e) => setQueryClass(e.target.value)}
          />
          <button type="submit" className="btn btn-primary" disabled={loading || !queryClass.trim()}>
            {loading ? <Loader2 size={13} className="spin" /> : <Search size={13} />}{" "}
            {bi("查询继承树", "Inspect Hierarchy")}
          </button>
        </form>
        <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
          <span style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
            {bi("审计常用接口速查：", "Quick audit presets:")}
          </span>
          {PRESET_CLASSES.map((p) => (
            <button
              key={p.cls}
              className="tree-mini-btn mono"
              style={{ padding: "3px 8px" }}
              onClick={() => void loadHierarchy(p.cls)}
            >
              {p.label}
            </button>
          ))}
        </div>
      </div>

      <div className="scroll-page" style={{ flex: 1, minHeight: 0 }}>
        {error && <div className="error-banner" style={{ marginBottom: 12 }}>{error}</div>}
        {loading ? (
          <div style={{ padding: 48, textAlign: "center", color: "var(--text-muted)" }}>
            <Loader2 size={20} className="spin" style={{ marginBottom: 8 }} />
            <div>{bi("正在跨 MultiDEX 并发扫描子类与接口实现…", "Scanning subclasses and implementations across MultiDEX…")}</div>
          </div>
        ) : !result ? (
          <div className="card" style={{ padding: 36, textAlign: "center", color: "var(--text-muted)", fontSize: 12.5 }}>
            {bi(
              <>
                输入完整类名或点击上方审计预设接口，即可跨所有 DEX 列出完整继承链、子类与接口实现类；在代码页按{" "}
                <kbd className="kbd-key">H</kbd> 可直接查询当前类继承树。
              </>,
              <>
                Enter a full class name or pick an audit preset above to list the full inheritance chain, subclasses, and implementations across all DEX files; press{" "}
                <kbd className="kbd-key">H</kbd> in Code view to inspect the current class.
              </>,
            )}
          </div>
        ) : (
          <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
            <div className="card" style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
              <span className="mono" style={{ fontWeight: 600, fontSize: 14, color: "var(--accent)" }}>
                {result.target}
              </span>
              <span className={`pill ${result.in_apk ? "pill-ok" : ""}`}>
                {result.in_apk ? bi("APK 内定义类", "Defined in APK") : bi("Android/Java 框架类", "Android/Java Framework Class")}
              </span>
              <span className="pill">{bi(`子类 ${result.subclasses.length}`, `Subclasses ${result.subclasses.length}`)}</span>
              <span className="pill">{bi(`实现类 ${result.implementations.length}`, `Implementations ${result.implementations.length}`)}</span>
              {result.in_apk && (
                <button
                  className="btn btn-primary"
                  style={{ marginLeft: "auto" }}
                  onClick={() => onOpenClass(result.target)}
                >
                  {bi("跳转查看源码", "Open Source")}
                </button>
              )}
            </div>

            {(result.super_chain.length > 0 || result.interfaces.length > 0) && (
              <div className="two-col" style={{ gap: 12 }}>
                <div className="card">
                  <div className="kpi-label" style={{ display: "flex", alignItems: "center", gap: 5, marginBottom: 8 }}>
                    <ArrowUp size={12} color="var(--text-secondary)" />{" "}
                    {bi(`父类继承链 (${result.super_chain.length})`, `Superclass Chain (${result.super_chain.length})`)}
                  </div>
                  {result.super_chain.length === 0 ? (
                    <div style={{ fontSize: 12, color: "var(--text-muted)" }}>{bi("无父类信息。", "No superclass information.")}</div>
                  ) : (
                    <div style={{ display: "flex", flexDirection: "column", gap: 5 }}>
                      {result.super_chain.map((sup, i) => (
                        <div
                          key={sup}
                          style={{ display: "flex", alignItems: "center", gap: 6, paddingLeft: i * 14 }}
                        >
                          <span style={{ color: "var(--text-muted)", fontSize: 11 }}>↳</span>
                          <button
                            className="link-btn mono"
                            style={{ fontSize: 12 }}
                            onClick={() => void loadHierarchy(sup)}
                          >
                            {sup}
                          </button>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                <div className="card">
                  <div className="kpi-label" style={{ marginBottom: 8 }}>
                    {bi(`实现的接口 (${result.interfaces.length})`, `Implemented Interfaces (${result.interfaces.length})`)}
                  </div>
                  {result.interfaces.length === 0 ? (
                    <div style={{ fontSize: 12, color: "var(--text-muted)" }}>
                      {bi("未声明实现接口。", "No implemented interfaces declared.")}
                    </div>
                  ) : (
                    <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
                      {result.interfaces.map((iface) => (
                        <button
                          key={iface}
                          className="btn mono"
                          style={{ padding: "3px 8px", fontSize: 11.5 }}
                          onClick={() => void loadHierarchy(iface)}
                        >
                          {iface}
                        </button>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            )}

            <div className="two-col" style={{ gap: 12 }}>
              <div className="card">
                <div className="kpi-label" style={{ display: "flex", alignItems: "center", gap: 5, marginBottom: 10 }}>
                  <ArrowDown size={12} color="var(--text-secondary)" />{" "}
                  {bi(`子类 (${result.subclasses.length})`, `Subclasses (${result.subclasses.length})`)}
                </div>
                {result.subclasses.length === 0 ? (
                  <div style={{ fontSize: 12, color: "var(--text-muted)" }}>
                    {bi("APK 中未发现直接子类。", "No direct subclasses found in this APK.")}
                  </div>
                ) : (
                  <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                    {result.subclasses.map((node) => (
                      <div
                        key={`${node.dex}:${node.class_name}`}
                        style={{
                          display: "flex",
                          alignItems: "center",
                          justifyContent: "space-between",
                          gap: 8,
                          padding: "4px 0",
                          borderBottom: "1px solid var(--border)",
                        }}
                      >
                        <button
                          className="link-btn mono"
                          style={{ fontSize: 12, textAlign: "left", wordBreak: "break-all" }}
                          onClick={() => onOpenClass(node.class_name)}
                        >
                          {node.class_name}
                        </button>
                        <button
                          className="tree-mini-btn"
                          title={bi("以此类为中心继续展开继承树", "Center hierarchy on this class")}
                          onClick={() => void loadHierarchy(node.class_name)}
                        >
                          {bi("展开", "Expand")}
                        </button>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="card">
                <div className="kpi-label" style={{ display: "flex", alignItems: "center", gap: 5, marginBottom: 10 }}>
                  <ArrowDown size={12} color="var(--text-secondary)" />{" "}
                  {bi(`接口实现类 (${result.implementations.length})`, `Implementations (${result.implementations.length})`)}
                </div>
                {result.implementations.length === 0 ? (
                  <div style={{ fontSize: 12, color: "var(--text-muted)" }}>
                    {bi("APK 中未发现直接实现类。", "No direct implementations found in this APK.")}
                  </div>
                ) : (
                  <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                    {result.implementations.map((node) => (
                      <div
                        key={`${node.dex}:${node.class_name}`}
                        style={{
                          display: "flex",
                          alignItems: "center",
                          justifyContent: "space-between",
                          gap: 8,
                          padding: "4px 0",
                          borderBottom: "1px solid var(--border)",
                        }}
                      >
                        <button
                          className="link-btn mono"
                          style={{ fontSize: 12, textAlign: "left", wordBreak: "break-all" }}
                          onClick={() => onOpenClass(node.class_name)}
                        >
                          {node.class_name}
                        </button>
                        <span className="jadx-meta">{node.dex.replace("classes", "d").replace(".dex", "")}</span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
