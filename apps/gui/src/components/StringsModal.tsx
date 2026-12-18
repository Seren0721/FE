import { useCallback, useEffect, useRef, useState } from "react";
import { Copy, FileText, KeyRound, Loader2, Radar, Sparkles } from "lucide-react";
import { feApi } from "../api/client";
import { useI18n } from "../i18n";
import type { DecryptedStringItem, StringPoolItem } from "../types";

interface StringsModalProps {
  active: boolean;
  apkKey: string;
  onSearchString: (value: string) => void;
  onDecodeString: (value: string) => void;
  onOpenClass?: (className: string) => void;
  onToast: (msg: string) => void;
}

const PAGE_SIZE = 150;

export function StringsModal({
  active,
  apkKey,
  onSearchString,
  onDecodeString,
  onOpenClass,
  onToast,
}: StringsModalProps) {
  const { bi } = useI18n();
  const categories: { id: string; label: string }[] = [
    { id: "all", label: bi("全部", "All") },
    { id: "chinese", label: bi("中文", "Chinese") },
    { id: "url", label: bi("URL / 接口", "URL / API") },
    { id: "path", label: bi("路径 / 路由", "Path / Route") },
    { id: "sql", label: bi("SQL 语句", "SQL") },
    { id: "secret", label: bi("密钥 / Token 特征", "Keys / Tokens") },
    { id: "decrypted", label: bi("Micro-VM 解密", "Micro-VM Decrypted") },
  ];
  const [query, setQuery] = useState("");
  const [category, setCategory] = useState("all");
  const [minLen, setMinLen] = useState(4);
  const [offset, setOffset] = useState(0);
  const [loading, setLoading] = useState(false);
  const [totalUnique, setTotalUnique] = useState(0);
  const [matchedTotal, setMatchedTotal] = useState(0);
  const [items, setItems] = useState<StringPoolItem[]>([]);
  const [decryptedItems, setDecryptedItems] = useState<DecryptedStringItem[]>([]);
  const [decryptedTotal, setDecryptedTotal] = useState(0);
  const [elapsedMs, setElapsedMs] = useState<number | null>(null);
  const lastFetchedSig = useRef<string>("");

  const isDecryptedMode = category === "decrypted";

  useEffect(() => {
    setQuery("");
    setCategory("all");
    setMinLen(4);
    setOffset(0);
    setItems([]);
    setDecryptedItems([]);
    setDecryptedTotal(0);
    setTotalUnique(0);
    setMatchedTotal(0);
    setElapsedMs(null);
    lastFetchedSig.current = "";
  }, [apkKey]);

  const fetchStrings = useCallback(
    async (q: string, cat: string, ml: number, off: number, sig: string) => {
      setLoading(true);
      try {
        if (cat === "decrypted") {
          const res = await feApi.decryptStrings(q, 250);
          setDecryptedTotal(res.data.total_decrypted);
          setDecryptedItems(res.data.items);
          setElapsedMs(res.stats.elapsed_ms);
          lastFetchedSig.current = sig;
        } else {
          const res = await feApi.strings(q, cat, ml, off, PAGE_SIZE);
          setTotalUnique(res.data.total_unique);
          setMatchedTotal(res.data.matched_total);
          setItems(res.data.items);
          setElapsedMs(res.stats.elapsed_ms);
          lastFetchedSig.current = sig;
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        onToast(bi(`字符串加载失败：${msg}`, `Failed to load strings: ${msg}`));
      } finally {
        setLoading(false);
      }
    },
    [bi, onToast],
  );

  useEffect(() => {
    if (!active || !apkKey) return;
    const sig = `${apkKey}|${query}|${category}|${minLen}|${offset}`;
    if (lastFetchedSig.current === sig) return;
    const delay = lastFetchedSig.current === "" ? 0 : 150;
    const timer = window.setTimeout(() => {
      void fetchStrings(query, category, minLen, offset, sig);
    }, delay);
    return () => window.clearTimeout(timer);
  }, [active, apkKey, query, category, minLen, offset, fetchStrings]);

  const canPrev = offset > 0;
  const canNext = offset + items.length < matchedTotal;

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
        <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
          {isDecryptedMode ? (
            <>
              <Sparkles size={14} color="var(--accent)" />
              <span style={{ fontWeight: 600, fontSize: 13 }}>
                {bi("沙箱 Dalvik Micro-VM 静态求解密文", "Sandboxed Dalvik Micro-VM Static String Decryption")}
              </span>
              <span className="pill">
                {bi(
                  `成功还原 ${decryptedTotal.toLocaleString()} 条（显示 ${decryptedItems.length}）`,
                  `Recovered ${decryptedTotal.toLocaleString()} (showing ${decryptedItems.length})`,
                )}
              </span>
            </>
          ) : (
            <>
              <FileText size={14} color="var(--accent)" />
              <span style={{ fontWeight: 600, fontSize: 13 }}>
                {bi("DEX 去重字符串常量池", "Deduplicated DEX String Pool")}
              </span>
              <span className="pill">
                {bi(
                  `匹配 ${matchedTotal.toLocaleString()} / 去重池 ${totalUnique.toLocaleString()}`,
                  `Matched ${matchedTotal.toLocaleString()} / Unique ${totalUnique.toLocaleString()}`,
                )}
              </span>
            </>
          )}
          {elapsedMs !== null && <span className="pill">{elapsedMs}ms</span>}
          {!isDecryptedMode && (
            <div style={{ marginLeft: "auto", display: "flex", alignItems: "center", gap: 6 }}>
              <label
                style={{
                  display: "flex",
                  alignItems: "center",
                  gap: 5,
                  fontSize: 11.5,
                  color: "var(--text-muted)",
                }}
              >
                {bi("最短长度", "Min length")}
                <input
                  type="number"
                  min={4}
                  max={128}
                  className="input mono"
                  style={{ width: 62, padding: "4px 6px" }}
                  value={minLen}
                  onChange={(e) => {
                    const n = Math.max(4, Number.parseInt(e.target.value || "4", 10));
                    setMinLen(Number.isFinite(n) ? n : 4);
                    setOffset(0);
                  }}
                />
              </label>
            </div>
          )}
        </div>

        <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
          <input
            className="input mono"
            style={{ flex: 1, minWidth: 260 }}
            placeholder={bi(
              "筛选模式（支持多选 a|b、通配符 *、行首 ^、行尾 $，如 ^https://*api|token）",
              "Filter pattern (supports a|b, *, ^prefix, suffix$, e.g. ^https://*api|token)",
            )}
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setOffset(0);
            }}
          />
          <div style={{ display: "flex", gap: 5, flexWrap: "wrap", alignItems: "center" }}>
            {categories.map((c) => (
              <button
                key={c.id}
                className={`tree-mini-btn ${category === c.id ? "active-mini" : ""}`}
                style={{ padding: "4px 9px", fontSize: 11.5 }}
                onClick={() => {
                  setCategory(c.id);
                  setOffset(0);
                }}
              >
                {c.label}
              </button>
            ))}
            {loading && <Loader2 size={13} className="spin" color="var(--accent)" />}
          </div>
        </div>
      </div>

      <div style={{ overflow: "auto", flex: 1, minHeight: 0, background: "var(--bg)" }}>
        {isDecryptedMode ? (
          decryptedItems.length === 0 && !loading ? (
            <div style={{ padding: 48, textAlign: "center", color: "var(--text-muted)", fontSize: 12.5 }}>
              {bi(
                "未在纯函数常量参数调用中求解到混淆密文字符串（可尝试清空筛选条件或检查是否使用 Native 加密）。",
                "No obfuscated string literals recovered from pure-function constant calls (try clearing filters or check for Native encryption).",
              )}
            </div>
          ) : (
            <table className="data-table">
              <thead>
                <tr>
                  <th style={{ width: 64 }}>DEX</th>
                  <th style={{ width: 260 }}>{bi("调用位置 (类#方法 @ PC)", "Call Site (Class#Method @ PC)")}</th>
                  <th>{bi("Micro-VM 还原明文", "Micro-VM Decrypted Value")}</th>
                  <th style={{ width: 150, textAlign: "right" }}>{bi("操作", "Actions")}</th>
                </tr>
              </thead>
              <tbody>
                {decryptedItems.map((item, idx) => (
                  <tr key={`${item.dex}:${item.caller_class}:${item.pc}:${idx}`}>
                    <td className="mono" style={{ color: "var(--text-muted)", fontSize: 11 }}>
                      {item.dex.replace("classes", "d").replace(".dex", "")}
                    </td>
                    <td className="mono" style={{ fontSize: 11.5 }}>
                      <button
                        type="button"
                        className="tree-mini-btn"
                        style={{ textAlign: "left", maxWidth: 250, overflow: "hidden", textOverflow: "ellipsis" }}
                        title={bi(
                          `跳转反编译 ${item.caller_class} (解密函数: ${item.callee_method})`,
                          `Jump to decompiled ${item.caller_class} (decryptor: ${item.callee_method})`,
                        )}
                        onClick={() => onOpenClass?.(item.caller_class)}
                      >
                        {item.caller_class.split(".").pop()}#{item.caller_method} @0x{item.pc.toString(16)}
                      </button>
                      <div style={{ fontSize: 10.5, color: "var(--text-muted)", marginTop: 2, wordBreak: "break-all" }}>
                        ← {item.callee_method}
                      </div>
                    </td>
                    <td
                      className="mono"
                      style={{
                        fontSize: 11.5,
                        wordBreak: "break-all",
                        color: "var(--text)",
                      }}
                    >
                      {item.value.replace(/\r/g, "\\r").replace(/\n/g, "\\n").replace(/\t/g, "\\t")}
                    </td>
                    <td style={{ textAlign: "right", whiteSpace: "nowrap" }}>
                      <div style={{ display: "inline-flex", gap: 4 }}>
                        <button
                          className="tree-mini-btn"
                          title={bi("送入加解密子页签继续解码", "Send to Decoder tab for further decoding")}
                          onClick={() => onDecodeString(item.value)}
                        >
                          <KeyRound size={11} /> {bi("解密", "Decode")}
                        </button>
                        <button
                          className="tree-mini-btn"
                          title={bi("复制还原明文", "Copy decrypted text")}
                          onClick={async () => {
                            await navigator.clipboard?.writeText(item.value);
                            onToast(bi("已复制 Micro-VM 还原明文", "Copied Micro-VM decrypted text"));
                          }}
                        >
                          <Copy size={11} />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )
        ) : items.length === 0 && !loading ? (
          <div style={{ padding: 48, textAlign: "center", color: "var(--text-muted)", fontSize: 12.5 }}>
            {bi("当前过滤条件下没有匹配的 DEX 字符串常量。", "No DEX string constants match the current filter.")}
          </div>
        ) : (
          <table className="data-table">
            <thead>
              <tr>
                <th style={{ width: 70 }}>DEX</th>
                <th style={{ width: 60 }}>{bi("长度", "Length")}</th>
                <th>{bi("字符串常量", "String Constant")}</th>
                <th style={{ width: 185, textAlign: "right" }}>{bi("操作", "Actions")}</th>
              </tr>
            </thead>
            <tbody>
              {items.map((item, idx) => (
                <tr key={`${offset + idx}:${item.dex}`}>
                  <td className="mono" style={{ color: "var(--text-muted)", fontSize: 11 }}>
                    {item.dex.replace("classes", "d").replace(".dex", "")}
                  </td>
                  <td className="mono" style={{ color: "var(--text-muted)", fontSize: 11 }}>
                    {item.length}
                  </td>
                  <td
                    className="mono"
                    style={{
                      fontSize: 11.5,
                      wordBreak: "break-all",
                      color: "var(--text)",
                    }}
                  >
                    {item.value.replace(/\r/g, "\\r").replace(/\n/g, "\\n").replace(/\t/g, "\\t")}
                  </td>
                  <td style={{ textAlign: "right", whiteSpace: "nowrap" }}>
                    <div style={{ display: "inline-flex", gap: 4 }}>
                      <button
                        className="tree-mini-btn"
                        title={bi("在全局索引中定位引用此字符串的方法", "Find methods referencing this string in the global index")}
                        onClick={() => onSearchString(item.value)}
                      >
                        <Radar size={11} /> {bi("查引用", "XRef")}
                      </button>
                      <button
                        className="tree-mini-btn"
                        title={bi("送入加解密子页签分析 Base64/Hex/JWT/XOR/AES", "Send to Decoder tab to analyze Base64/Hex/JWT/XOR/AES")}
                        onClick={() => onDecodeString(item.value)}
                      >
                        <KeyRound size={11} /> {bi("解密", "Decode")}
                      </button>
                      <button
                        className="tree-mini-btn"
                        title={bi("复制字符串", "Copy string")}
                        onClick={async () => {
                          await navigator.clipboard?.writeText(item.value);
                          onToast(bi("已复制字符串常量", "Copied string constant"));
                        }}
                      >
                        <Copy size={11} />
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          padding: "8px 18px",
          borderTop: "1px solid var(--border)",
          background: "var(--bg-panel)",
          fontSize: 11.5,
          color: "var(--text-muted)",
          flexShrink: 0,
        }}
      >
        {isDecryptedMode ? (
          <span>
            {bi(
              `Dalvik Micro-VM 静态求解 ${decryptedItems.length} / ${decryptedTotal.toLocaleString()} 条（点击调用类直接跳转反编译，代码内已自动附加 /* => "..." */ 注释）`,
              `Dalvik Micro-VM statically solved ${decryptedItems.length} / ${decryptedTotal.toLocaleString()} strings (click caller class to open source; inline /* => "..." */ comments added automatically)`,
            )}
          </span>
        ) : (
          <>
            <span>
              {bi(
                `显示 ${matchedTotal === 0 ? 0 : offset + 1} – ${offset + items.length} / 共 ${matchedTotal.toLocaleString()} 条`,
                `Showing ${matchedTotal === 0 ? 0 : offset + 1} – ${offset + items.length} of ${matchedTotal.toLocaleString()}`,
              )}
            </span>
            <div style={{ display: "flex", gap: 6 }}>
              <button
                className="btn"
                disabled={!canPrev || loading}
                onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}
              >
                {bi("上一页", "Previous")}
              </button>
              <button
                className="btn"
                disabled={!canNext || loading}
                onClick={() => setOffset(offset + PAGE_SIZE)}
              >
                {bi("下一页", "Next")}
              </button>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
