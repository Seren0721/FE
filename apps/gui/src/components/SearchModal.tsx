import { useEffect, useState } from "react";
import { Search, X } from "lucide-react";
import { feApi } from "../api/client";
import { useI18n } from "../i18n";
import type { SearchHit } from "../types";

interface SearchModalProps {
  open: boolean;
  initialQuery?: string;
  initialScope?: string;
  onClose: () => void;
  onSelectHit: (hit: SearchHit) => void;
}

export function SearchModal({
  open,
  initialQuery,
  initialScope,
  onClose,
  onSelectHit,
}: SearchModalProps) {
  const { bi } = useI18n();
  const [query, setQuery] = useState("");
  const [scope, setScope] = useState<string>("");
  const [caseSensitive, setCaseSensitive] = useState(false);
  const [exact, setExact] = useState(false);
  const [regex, setRegex] = useState(false);
  const [searchError, setSearchError] = useState<string | null>(null);
  const [hits, setHits] = useState<SearchHit[]>([]);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (open && initialQuery !== undefined) {
      setQuery(initialQuery);
    }
    if (open && initialScope !== undefined) {
      setScope(initialScope);
    }
  }, [open, initialQuery, initialScope]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  useEffect(() => {
    if (!open || !query.trim()) {
      setHits([]);
      setSearchError(null);
      return;
    }
    let cancelled = false;
    const timer = window.setTimeout(async () => {
      setLoading(true);
      setSearchError(null);
      try {
        const res = await feApi.search(query.trim(), scope ? [scope] : [], {
          caseSensitive,
          exact,
          regex,
        });
        if (!cancelled) setHits(res.data.hits);
      } catch (err) {
        if (!cancelled) {
          setHits([]);
          setSearchError(err instanceof Error ? err.message : String(err));
        }
      } finally {
        if (!cancelled) setLoading(false);
      }
    }, 150);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [open, query, scope, caseSensitive, exact, regex]);

  if (!open) return null;

  const scopes: { id: string; label: string }[] = [
    { id: "files", label: bi("文件名", "File Names") },
    { id: "content", label: bi("所有文件内容", "All File Contents") },
    { id: "classes", label: bi("类", "Classes") },
    { id: "methods", label: bi("方法", "Methods") },
    { id: "fields", label: bi("字段", "Fields") },
    { id: "strings", label: bi("字符串", "Strings") },
    { id: "code", label: bi("反编译源码", "Decompiled Code") },
    { id: "resources", label: bi("资源", "Resources") },
    { id: "native", label: "Native" },
  ];

  const scopeLabels: Record<string, string> = {
    files: bi("文件名", "File"),
    content: bi("文件内容", "Content"),
    classes: bi("类", "Class"),
    methods: bi("方法", "Method"),
    fields: bi("字段", "Field"),
    strings: bi("字符串", "String"),
    code: bi("反编译源码", "Code"),
    resources: bi("资源", "Resource"),
    native: "Native",
    manifest: bi("清单", "Manifest"),
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-box" onClick={(e) => e.stopPropagation()}>
        <div
          style={{
            display: "flex",
            alignItems: "center",
            gap: 8,
            padding: "10px 12px",
            borderBottom: "1px solid var(--border)",
          }}
        >
          <Search size={15} color="var(--text-secondary)" />
          <input
            autoFocus
            className="input"
            style={{ flex: 1, border: "none", background: "transparent" }}
            placeholder={bi(
              "搜索文件名、所有文件内容（含二进制 XML/assets/.so/DEX）、类、方法、字段、字符串、源码…",
              "Search file names, all file contents (binary XML/assets/.so/DEX), classes, methods, fields, strings, code…",
            )}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
          <button
            type="button"
            className={`nav-tab mono ${caseSensitive ? "active" : ""}`}
            style={{ padding: "3px 7px", fontSize: 11.5 }}
            onClick={() => setCaseSensitive((v) => !v)}
            title={bi("区分大小写 (-C)", "Match case (-C)")}
          >
            Aa
          </button>
          <button
            type="button"
            className={`nav-tab ${exact ? "active" : ""}`}
            style={{ padding: "3px 7px", fontSize: 11.5 }}
            onClick={() => setExact((v) => !v)}
            title={bi("整词 / 标识符精确边界匹配 (-E)", "Exact word / identifier boundary (-E)")}
          >
            {bi("整词", "Word")}
          </button>
          <button
            type="button"
            className={`nav-tab mono ${regex ? "active" : ""}`}
            style={{ padding: "3px 7px", fontSize: 11.5 }}
            onClick={() => setRegex((v) => !v)}
            title={bi("正则表达式匹配 (-R)", "Regular expression (-R)")}
          >
            .*
          </button>
          <button className="btn" onClick={onClose} title={bi("关闭 (Esc)", "Close (Esc)")}>
            <X size={13} />
          </button>
        </div>

        <div style={{ display: "flex", gap: 6, flexWrap: "wrap", padding: "8px 12px", borderBottom: "1px solid var(--border)" }}>
          <button
            className={`nav-tab ${scope === "" ? "active" : ""}`}
            onClick={() => setScope("")}
          >
            {bi("全部", "All")}
          </button>
          {scopes.map((s) => (
            <button
              key={s.id}
              className={`nav-tab ${scope === s.id ? "active" : ""}`}
              onClick={() => setScope(s.id)}
            >
              {s.label}
            </button>
          ))}
        </div>

        <div style={{ overflow: "auto", padding: 8, flex: 1 }}>
          {loading && (
            <div style={{ padding: 12, color: "var(--text-muted)" }}>
              {scope === "code"
                ? bi("正在多核并行扫描反编译 Java 源码…", "Scanning decompiled Java source in parallel…")
                : scope === "content"
                  ? bi(
                      "正在多核并行检索所有文件内容（自动解码二进制 XML / assets / res / .so / DEX）…",
                      "Searching all file contents in parallel (auto-decoding binary XML / assets / res / .so / DEX)…",
                    )
                  : scope === "files"
                    ? bi("正在检索全 APK 文件名与路径…", "Searching all APK file names and paths…")
                    : bi("正在检索全局索引…", "Searching global index…")}
            </div>
          )}
          {!loading && searchError && (
            <div style={{ padding: 12, color: "#fca5a5", fontSize: 12 }}>
              {bi(`检索失败：${searchError}`, `Search failed: ${searchError}`)}
            </div>
          )}
          {!loading && !searchError && hits.length === 0 && query.trim() && (
            <div style={{ padding: 12, color: "var(--text-muted)" }}>
              {bi("未找到匹配的符号或字符串。", "No matching symbols or strings found.")}
            </div>
          )}
          {!loading && !query.trim() && (
            <div style={{ padding: 12, color: "var(--text-muted)", fontSize: 12 }}>
              {bi(
                "支持「文件名」瞬时定位 APK 内任意文件，「所有文件内容」穿透搜索二进制 XML/assets/res/.so/DEX，以及全局符号与源码检索（按 Esc 关闭）。",
                "Use File Names to locate any APK entry instantly, All File Contents to search across binary XML/assets/res/.so/DEX, or search global symbols and decompiled code (Esc to close).",
              )}
            </div>
          )}
          {hits.map((h, i) => (
            <button
              key={`${h.canonical_id}-${i}`}
              className="tree-item"
              onClick={() => {
                onSelectHit(h);
                onClose();
              }}
            >
              <div style={{ overflow: "hidden" }}>
                <div style={{ color: "var(--text)" }}>{h.title}</div>
                <div style={{ fontSize: 11, color: "var(--text-muted)" }}>{h.snippet}</div>
              </div>
              <span className="pill">{scopeLabels[h.scope] ?? h.scope}</span>
            </button>
          ))}
        </div>
      </div>
    </div>
  );
}
