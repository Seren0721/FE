import { useEffect, useState } from "react";
import { Copy, Cpu, KeyRound, Loader2, RefreshCw, Search } from "lucide-react";
import { feApi } from "../api/client";
import { useI18n } from "../i18n";
import type { Il2CppMetadataResponse } from "../types";

interface Il2CppPanelProps {
  active: boolean;
  apkKey: string;
  onDecodeString: (value: string) => void;
  onToast: (msg: string) => void;
}

type Il2CppTab = "methods" | "literals" | "commands" | "types";

export function Il2CppPanel({
  active,
  apkKey,
  onDecodeString,
  onToast,
}: Il2CppPanelProps) {
  const { bi } = useI18n();
  const [tab, setTab] = useState<Il2CppTab>("methods");
  const [query, setQuery] = useState("");
  const [data, setData] = useState<Il2CppMetadataResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [loadedKey, setLoadedKey] = useState("");

  const runQuery = async (q: string, kind: Il2CppTab = tab) => {
    setLoading(true);
    setError(null);
    try {
      const env = await feApi.il2cpp(q.trim(), kind, 250);
      setData(env.data);
      setLoadedKey(apkKey);
    } catch (e) {
      setError(String(e));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (!active || !apkKey) return;
    if (loadedKey !== apkKey) {
      setQuery("");
      void runQuery("", tab);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [active, apkKey]);

  const handleTabChange = (next: Il2CppTab) => {
    setTab(next);
    if (apkKey) {
      void runQuery(query, next);
    }
  };

  const copyText = (text: string, label?: string) => {
    void navigator.clipboard?.writeText(text);
    const target = label ?? bi("内容", "content");
    onToast(bi(`已复制${target}`, `Copied ${target}`));
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", flex: 1, minHeight: 0, overflow: "hidden" }}>
      {/* Top Toolbar */}
      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          gap: 10,
          padding: "10px 16px",
          borderBottom: "1px solid var(--border)",
          background: "var(--bg-surface)",
          flexWrap: "wrap",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 8, flex: 1, minWidth: 260 }}>
          <div style={{ position: "relative", flex: 1, maxWidth: 460 }}>
            <Search
              size={13}
              style={{
                position: "absolute",
                left: 10,
                top: "50%",
                transform: "translateY(-50%)",
                color: "var(--text-muted)",
              }}
            />
            <input
              type="text"
              className="input"
              style={{ width: "100%", paddingLeft: 30, fontSize: 12 }}
              placeholder={bi(
                "检索 C# 类名、方法名、0x06 Token、URL 字面量或大写命令常量 (Enter 搜索)...",
                "Search C# classes, methods, 0x06 tokens, URL literals, or command constants (Enter)…",
              )}
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") void runQuery(query, tab);
              }}
            />
          </div>
          <button
            className="btn btn-primary"
            disabled={loading}
            onClick={() => void runQuery(query, tab)}
          >
            {loading ? <Loader2 size={12} className="spin" /> : <RefreshCw size={12} />}
            <span>{bi("检索", "Search")}</span>
          </button>
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
          {(
            [
              [
                "methods",
                bi(
                  `C# 方法 (${data?.total_methods ?? 0})`,
                  `C# Methods (${data?.total_methods ?? 0})`,
                ),
              ],
              [
                "literals",
                bi(
                  `字符串字面量 (${data?.total_literals ?? 0})`,
                  `String Literals (${data?.total_literals ?? 0})`,
                ),
              ],
              [
                "commands",
                bi(
                  `大写命令常量 (${data?.total_commands ?? 0})`,
                  `Command Constants (${data?.total_commands ?? 0})`,
                ),
              ],
              [
                "types",
                bi(
                  `C# 类型 (${data?.total_types ?? 0})`,
                  `C# Types (${data?.total_types ?? 0})`,
                ),
              ],
            ] as [Il2CppTab, string][]
          ).map(([id, label]) => (
            <button
              key={id}
              className={`nav-tab ${tab === id ? "active" : ""}`}
              onClick={() => handleTabChange(id)}
              style={{ fontSize: 11.5 }}
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      {/* Metadata Summary Strip */}
      {data && (
        <div
          style={{
            display: "flex",
            alignItems: "center",
            gap: 14,
            padding: "8px 16px",
            borderBottom: "1px solid var(--border)",
            background: "var(--bg-chrome)",
            fontSize: 11.5,
            color: "var(--text-secondary)",
            flexWrap: "wrap",
          }}
        >
          <span style={{ display: "inline-flex", alignItems: "center", gap: 6, color: "var(--text-primary)", fontWeight: 500 }}>
            <Cpu size={13} />
            {data.present
              ? data.member
              : bi("未检测到 global-metadata.dat", "global-metadata.dat not detected")}
          </span>
          {data.present && (
            <>
              <span>
                {bi("体积:", "Size:")} {(data.size_bytes / (1024 * 1024)).toFixed(2)} MiB
              </span>
              <span>
                {bi("魔数:", "Magic:")} <code className="mono">{data.magic_hex}</code>
              </span>
              {data.version != null && (
                <span>
                  {bi("版本:", "Version:")} <code className="mono">v{data.version}</code>
                </span>
              )}
              {data.literal_layout && (
                <span>
                  {bi("字面量表:", "Literal Layout:")}{" "}
                  <code className="mono">{data.literal_layout}</code>
                </span>
              )}
              {data.encrypted_or_custom && (
                <span className="pill pill-warn">
                  {bi(
                    "魔数异常（疑似加密/TPRT 保护）",
                    "Invalid Magic (Possibly Encrypted / TPRT)",
                  )}
                </span>
              )}
            </>
          )}
        </div>
      )}

      {/* Main Content */}
      <div style={{ flex: 1, overflowY: "auto", padding: "12px 16px" }}>
        {error && (
          <div className="card" style={{ borderColor: "var(--danger)", color: "var(--danger)", padding: 12, fontSize: 12 }}>
            {bi("解析失败：", "Parse failed: ")}
            {error}
          </div>
        )}

        {!loading && data && !data.present && (
          <div className="empty-state" style={{ padding: "48px 24px" }}>
            <Cpu size={28} style={{ opacity: 0.45, marginBottom: 8 }} />
            <div style={{ fontSize: 13, color: "var(--text-primary)", marginBottom: 4 }}>
              {bi(
                "当前安装包不包含 Unity IL2CPP 元数据",
                "No Unity IL2CPP metadata found in this APK",
              )}
            </div>
            <div style={{ fontSize: 12, color: "var(--text-muted)", maxWidth: 520, textAlign: "center" }}>
              {data.note ??
                bi(
                  "仅 Unity IL2CPP 应用在 assets/bin/Data/Managed/Metadata/global-metadata.dat 下包含 C# 符号与字面量元数据。",
                  "Only Unity IL2CPP apps include C# symbol and literal metadata at assets/bin/Data/Managed/Metadata/global-metadata.dat.",
                )}
            </div>
          </div>
        )}

        {!loading && data?.present && data.note && (
          <div
            className="card"
            style={{
              padding: "10px 14px",
              marginBottom: 12,
              fontSize: 12,
              color: "var(--warn)",
              borderColor: "var(--warn)",
            }}
          >
            {data.note}
          </div>
        )}

        {data?.present && !data.encrypted_or_custom && tab === "methods" && (
          <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
            <div style={{ fontSize: 11.5, color: "var(--text-muted)", marginBottom: 4 }}>
              {bi(
                `展示 ${data.methods.length} / 匹配 ${data.matched_methods} 条 C# 方法定义`,
                `Showing ${data.methods.length} of ${data.matched_methods} matched C# methods`,
              )}
            </div>
            {data.methods.map((m) => (
              <div
                key={`${m.index}-${m.token}`}
                className="card"
                style={{
                  padding: "8px 12px",
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: 10,
                }}
              >
                <div style={{ minWidth: 0, flex: 1 }}>
                  <div className="mono" style={{ fontSize: 12, color: "var(--text-primary)", wordBreak: "break-all" }}>
                    {m.full_name}
                  </div>
                  <div style={{ fontSize: 11, color: "var(--text-muted)", marginTop: 2 }}>
                    Token <code className="mono">{m.token}</code> · {bi("参数", "Params")}{" "}
                    {m.param_count} · {bi("索引", "Index")} #{m.index}
                  </div>
                </div>
                <button
                  className="btn"
                  style={{ fontSize: 11 }}
                  onClick={() =>
                    copyText(`${m.full_name} (${m.token})`, bi("方法签名", "method signature"))
                  }
                >
                  <Copy size={11} /> {bi("复制", "Copy")}
                </button>
              </div>
            ))}
          </div>
        )}

        {data?.present && !data.encrypted_or_custom && tab === "literals" && (
          <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
            <div style={{ fontSize: 11.5, color: "var(--text-muted)", marginBottom: 4 }}>
              {bi(
                `展示 ${data.literals.length} / 匹配 ${data.matched_literals} 条字符串字面量`,
                `Showing ${data.literals.length} of ${data.matched_literals} matched string literals`,
              )}
            </div>
            {data.literals.map((l) => (
              <div
                key={l.index}
                className="card"
                style={{
                  padding: "8px 12px",
                  display: "flex",
                  alignItems: "flex-start",
                  justifyContent: "space-between",
                  gap: 10,
                }}
              >
                <div style={{ minWidth: 0, flex: 1 }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 6, marginBottom: 3 }}>
                    <span className="mono" style={{ fontSize: 10.5, color: "var(--text-muted)" }}>
                      #{l.index}
                    </span>
                    <span className={`pill ${l.category === "url" ? "pill-warn" : l.category === "command" ? "pill-ok" : ""}`}>
                      {l.category === "url"
                        ? "URL"
                        : l.category === "command"
                          ? bi("命令常量", "Command")
                          : bi("文本", "Text")}
                    </span>
                  </div>
                  <div className="mono" style={{ fontSize: 12, color: "var(--text-primary)", wordBreak: "break-all", whiteSpace: "pre-wrap" }}>
                    {l.value.length > 400 ? `${l.value.slice(0, 400)}...` : l.value}
                  </div>
                </div>
                <div style={{ display: "flex", gap: 4, flexShrink: 0 }}>
                  <button className="btn" style={{ fontSize: 11 }} onClick={() => onDecodeString(l.value)}>
                    <KeyRound size={11} /> {bi("解码", "Decode")}
                  </button>
                  <button
                    className="btn"
                    style={{ fontSize: 11 }}
                    title={bi("复制字面量", "Copy literal")}
                    onClick={() => copyText(l.value, bi("字面量", "literal"))}
                  >
                    <Copy size={11} />
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}

        {data?.present && !data.encrypted_or_custom && tab === "commands" && (
          <div>
            <div style={{ fontSize: 11.5, color: "var(--text-muted)", marginBottom: 8 }}>
              {bi(
                `展示 ${data.commands.length} / 匹配 ${data.matched_commands} 个大写协议/命令常量（常对应游戏自定义深链或路由表）`,
                `Showing ${data.commands.length} of ${data.matched_commands} uppercase protocol/command constants (often game deep links or route keys)`,
              )}
            </div>
            <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
              {data.commands.map((cmd) => (
                <button
                  key={cmd}
                  className="btn mono"
                  style={{ fontSize: 11.5, padding: "4px 9px" }}
                  onClick={() => copyText(cmd, bi("命令常量", "command constant"))}
                  title={bi("点击复制", "Click to copy")}
                >
                  {cmd}
                </button>
              ))}
            </div>
          </div>
        )}

        {data?.present && !data.encrypted_or_custom && tab === "types" && (
          <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
            <div style={{ fontSize: 11.5, color: "var(--text-muted)", marginBottom: 4 }}>
              {bi(
                `展示 ${data.types.length} / 匹配 ${data.matched_types} 个 C# 类型定义`,
                `Showing ${data.types.length} of ${data.matched_types} matched C# types`,
              )}
            </div>
            {data.types.map((t) => (
              <div
                key={t.index}
                className="card"
                style={{
                  padding: "7px 12px",
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: 10,
                }}
              >
                <div className="mono" style={{ fontSize: 12, color: "var(--text-primary)", wordBreak: "break-all" }}>
                  <span style={{ color: "var(--text-muted)", marginRight: 8 }}>#{t.index}</span>
                  {t.full_name}
                </div>
                <button
                  className="btn"
                  style={{ fontSize: 11 }}
                  onClick={() => {
                    setQuery(t.name);
                    setTab("methods");
                    void runQuery(t.name, "methods");
                  }}
                >
                  {bi("查看方法", "View Methods")}
                </button>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
