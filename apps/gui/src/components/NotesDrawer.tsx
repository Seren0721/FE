import { useMemo, useState } from "react";
import {
  Bookmark,
  Download,
  ExternalLink,
  MessageSquare,
  Pencil,
  Trash2,
  Upload,
} from "lucide-react";
import {
  feApi,
  isTauriRuntime,
  pickNotesOpenPathNative,
  pickNotesSavePathNative,
} from "../api/client";
import { biStatic, useI18n } from "../i18n";
import type { AnnotationEntry } from "../types";

interface NotesDrawerProps {
  packageName?: string | null;
  annotations: AnnotationEntry[];
  onJump: (canonicalId: string) => void;
  onDelete: (entry: AnnotationEntry) => Promise<void>;
  onRefresh: () => Promise<void>;
  onToast: (msg: string) => void;
}

type FilterKind = "all" | "bookmark" | "rename" | "comment";

function describeCanonicalId(id: string): { badge: string; shortTarget: string } {
  if (id.startsWith("param:")) {
    const rest = id.slice("param:".length);
    const hashIdx = rest.lastIndexOf("#");
    const methodPart = hashIdx >= 0 ? rest.slice(0, hashIdx).replace(/^method:/, "") : rest;
    const paramIdx = hashIdx >= 0 ? rest.slice(hashIdx + 1) : "?";
    return { badge: biStatic(`参数 #${paramIdx}`, `Param #${paramIdx}`), shortTarget: methodPart };
  }
  if (id.startsWith("local:")) {
    const rest = id.slice("local:".length);
    const hashIdx = rest.lastIndexOf("#");
    const methodPart = hashIdx >= 0 ? rest.slice(0, hashIdx).replace(/^method:/, "") : rest;
    const varName = hashIdx >= 0 ? rest.slice(hashIdx + 1) : "?";
    return { badge: biStatic(`变量 ${varName}`, `Local ${varName}`), shortTarget: methodPart };
  }
  if (id.startsWith("line:")) {
    const rest = id.slice("line:".length);
    const [cls, ln] = rest.split("#");
    return { badge: biStatic(`第 ${ln ?? "?"} 行`, `Line ${ln ?? "?"}`), shortTarget: cls };
  }
  if (id.startsWith("method:")) {
    return { badge: biStatic("方法", "Method"), shortTarget: id.slice("method:".length) };
  }
  if (id.startsWith("field:")) {
    return { badge: biStatic("字段", "Field"), shortTarget: id.slice("field:".length) };
  }
  if (id.startsWith("class:")) {
    return { badge: biStatic("类", "Class"), shortTarget: id.slice("class:".length) };
  }
  return { badge: biStatic("符号", "Symbol"), shortTarget: id };
}

export function NotesDrawer({
  packageName,
  annotations,
  onJump,
  onDelete,
  onRefresh,
  onToast,
}: NotesDrawerProps) {
  const { bi } = useI18n();
  const [filterKind, setFilterKind] = useState<FilterKind>("all");
  const [query, setQuery] = useState("");
  const [busy, setBusy] = useState(false);

  const counts = useMemo(() => {
    let bookmark = 0;
    let rename = 0;
    let comment = 0;
    for (const a of annotations) {
      if (a.kind === "bookmark") bookmark++;
      else if (a.kind === "rename") rename++;
      else if (a.kind === "comment") comment++;
    }
    return { all: annotations.length, bookmark, rename, comment };
  }, [annotations]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return annotations.filter((a) => {
      if (filterKind !== "all" && a.kind !== filterKind) return false;
      if (!q) return true;
      return (
        a.canonical_id.toLowerCase().includes(q) ||
        a.value.toLowerCase().includes(q) ||
        a.author.toLowerCase().includes(q)
      );
    });
  }, [annotations, filterKind, query]);

  const handleExport = async () => {
    setBusy(true);
    try {
      const defaultName = `${packageName || "apk"}-fe-notes.json`;
      if (isTauriRuntime()) {
        const path = await pickNotesSavePathNative(defaultName);
        if (!path) return;
        const res = await feApi.exportNotesFile(path);
        onToast(
          bi(
            `已导出 ${res.exported} 条笔记与重命名至 ${path}`,
            `Exported ${res.exported} notes & renames to ${path}`,
          ),
        );
      } else {
        const bundle = await feApi.exportNotesJson();
        const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: "application/json" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = defaultName;
        a.click();
        URL.revokeObjectURL(url);
        onToast(
          bi(
            `已下载 ${bundle.annotations.length} 条笔记与重命名 JSON`,
            `Downloaded ${bundle.annotations.length} notes & renames JSON`,
          ),
        );
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      onToast(bi(`导出失败：${msg}`, `Export failed: ${msg}`));
    } finally {
      setBusy(false);
    }
  };

  const handleImport = async () => {
    setBusy(true);
    try {
      if (isTauriRuntime()) {
        const path = await pickNotesOpenPathNative();
        if (!path) return;
        const res = await feApi.importNotesFile(path);
        await onRefresh();
        onToast(
          bi(
            `已成功导入 ${res.imported} 条逆向笔记与重命名`,
            `Imported ${res.imported} notes & renames`,
          ),
        );
      } else {
        const input = document.createElement("input");
        input.type = "file";
        input.accept = ".json,application/json";
        input.onchange = async () => {
          const file = input.files?.[0];
          if (!file) return;
          const text = await file.text();
          const res = await feApi.importNotesJson(text);
          await onRefresh();
          onToast(
            bi(
              `已成功导入 ${res.imported} 条逆向笔记与重命名`,
              `Imported ${res.imported} notes & renames`,
            ),
          );
        };
        input.click();
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      onToast(bi(`导入失败：${msg}`, `Import failed: ${msg}`));
    } finally {
      setBusy(false);
    }
  };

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
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 8,
            flexWrap: "wrap",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 8, fontWeight: 600, fontSize: 13 }}>
            <Bookmark size={14} color="var(--accent)" />
            <span>{bi("逆向笔记 · 书签 · 自定义重命名", "Notes · Bookmarks · Custom Renames")}</span>
            <span className="pill">{bi(`${annotations.length} 条`, `${annotations.length}`)}</span>
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
            <button
              className="btn"
              disabled={busy}
              onClick={() => void handleImport()}
              title={bi(
                "从团队成员分享的 .fe-notes.json 导入重命名、备注与书签",
                "Import renames, comments, and bookmarks from a shared .fe-notes.json file",
              )}
            >
              <Upload size={12} /> {bi("导入笔记 JSON", "Import Notes JSON")}
            </button>
            <button
              className="btn"
              disabled={busy || annotations.length === 0}
              onClick={() => void handleExport()}
              title={bi(
                "将当前 APK 的所有重命名、备注与书签导出为便携 JSON",
                "Export all renames, comments, and bookmarks for this APK to portable JSON",
              )}
            >
              <Download size={12} /> {bi("导出笔记 JSON", "Export Notes JSON")}
            </button>
          </div>
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
          {(
            [
              ["all", bi(`全部 (${counts.all})`, `All (${counts.all})`)],
              ["bookmark", bi(`书签 (${counts.bookmark})`, `Bookmarks (${counts.bookmark})`)],
              ["rename", bi(`重命名 (${counts.rename})`, `Renames (${counts.rename})`)],
              ["comment", bi(`备注 (${counts.comment})`, `Comments (${counts.comment})`)],
            ] as [FilterKind, string][]
          ).map(([k, label]) => (
            <button
              key={k}
              className={`tree-mini-btn ${filterKind === k ? "active-mini" : ""}`}
              style={{ padding: "4px 9px", fontSize: 11.5 }}
              onClick={() => setFilterKind(k)}
            >
              {label}
            </button>
          ))}
          <input
            className="input"
            style={{ marginLeft: "auto", width: 280 }}
            placeholder={bi("过滤符号、备注或新名称…", "Filter symbols, comments, or new names…")}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </div>
      </div>

      <div className="scroll-page" style={{ flex: 1, minHeight: 0 }}>
        {filtered.length === 0 ? (
          <div className="card" style={{ padding: 36, textAlign: "center", color: "var(--text-muted)", fontSize: 12.5 }}>
            {bi(
              <>
                暂无匹配的逆向笔记。在代码编辑器中按 <kbd className="kbd-key">Space</kbd> 重命名参数/变量/方法、按{" "}
                <kbd className="kbd-key">C</kbd> 添加行级备注，或按 <kbd className="kbd-key">B</kbd> 添加书签。
              </>,
              <>
                No matching notes yet. Press <kbd className="kbd-key">Space</kbd> in the code editor to rename a parameter/variable/method,{" "}
                <kbd className="kbd-key">C</kbd> to add a line comment, or <kbd className="kbd-key">B</kbd> to add a bookmark.
              </>,
            )}
          </div>
        ) : (
          <div className="card" style={{ padding: 0, overflow: "hidden" }}>
            <table className="data-table">
              <thead>
                <tr>
                  <th style={{ width: 96 }}>{bi("类型", "Type")}</th>
                  <th style={{ width: 260 }}>{bi("内容 / 别名", "Content / Alias")}</th>
                  <th>{bi("目标符号", "Target Symbol")}</th>
                  <th style={{ width: 72 }}>{bi("来源", "Author")}</th>
                  <th style={{ width: 128, textAlign: "right" }}>{bi("操作", "Actions")}</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((entry) => {
                  const meta = describeCanonicalId(entry.canonical_id);
                  const kindIcon =
                    entry.kind === "bookmark" ? (
                      <Bookmark size={12} color="var(--accent)" />
                    ) : entry.kind === "rename" ? (
                      <Pencil size={12} color="var(--amber)" />
                    ) : (
                      <MessageSquare size={12} color="var(--text-secondary)" />
                    );

                  return (
                    <tr key={`${entry.canonical_id}:${entry.kind}:${entry.key}`}>
                      <td>
                        <span style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
                          {kindIcon}
                          <span className="pill">{meta.badge}</span>
                        </span>
                      </td>
                      <td style={{ fontWeight: 600, color: "var(--text)", fontSize: 12.5, wordBreak: "break-word" }}>
                        {entry.kind === "rename" ? `→ ${entry.value}` : entry.value}
                      </td>
                      <td className="mono" style={{ fontSize: 11.5, color: "var(--text-secondary)", wordBreak: "break-all" }}>
                        {meta.shortTarget}
                      </td>
                      <td className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
                        {entry.author}
                      </td>
                      <td style={{ textAlign: "right", whiteSpace: "nowrap" }}>
                        <div style={{ display: "inline-flex", gap: 4 }}>
                          <button
                            className="tree-mini-btn"
                            title={bi("跳转到源码位置", "Jump to source location")}
                            onClick={() => onJump(entry.canonical_id)}
                          >
                            <ExternalLink size={11} /> {bi("定位", "Jump")}
                          </button>
                          <button
                            className="tree-mini-btn"
                            title={bi("删除 / 撤销此条记录", "Delete / revert this entry")}
                            style={{ color: "var(--err)" }}
                            onClick={() => void onDelete(entry)}
                          >
                            <Trash2 size={11} />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
