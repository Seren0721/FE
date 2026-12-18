import { useEffect, useMemo, useRef, useState } from "react";
import { MessageSquarePlus, Pencil, Trash2, X } from "lucide-react";
import { useI18n } from "../i18n";
import type { CursorAnnotateTarget } from "../utils/symbolJump";

export interface AnnotateModalRequest {
  mode: "rename" | "comment";
  className: string;
  target: CursorAnnotateTarget;
  existingValue?: string;
}

interface AnnotateModalProps {
  request: AnnotateModalRequest | null;
  existingAnnotations: Record<string, string>;
  onClose: () => void;
  onSave: (canonicalId: string, kind: "rename" | "comment", value: string) => Promise<void>;
  onDelete: (canonicalId: string, kind: "rename" | "comment") => Promise<void>;
}

export function AnnotateModal({
  request,
  existingAnnotations,
  onClose,
  onSave,
  onDelete,
}: AnnotateModalProps) {
  const { bi } = useI18n();
  const inputRef = useRef<HTMLInputElement | null>(null);
  const textareaRef = useRef<HTMLTextAreaElement | null>(null);

  const [mode, setMode] = useState<"rename" | "comment">("rename");
  const [selectedScopeId, setSelectedScopeId] = useState("");
  const [value, setValue] = useState("");
  const [saving, setSaving] = useState(false);

  const baseScopes = useMemo(() => {
    if (!request) return [];
    const list: { id: string; kind: string; initialName: string; role: string }[] = [];
    const simpleClass = request.className.split(".").pop() || request.className;

    if (mode === "rename") {
      if (request.target.targetKind !== "class") {
        list.push({
          id: request.target.canonicalId,
          kind: request.target.targetKind,
          initialName: request.target.currentName,
          role: "target",
        });
      }
      if (
        request.target.enclosingMethodId &&
        request.target.enclosingMethodId !== request.target.canonicalId
      ) {
        list.push({
          id: request.target.enclosingMethodId,
          kind: "method",
          initialName: request.target.enclosingMethodLabel ?? "",
          role: "enclosingMethod",
        });
      }
      list.push({
        id: `class:${request.className}`,
        kind: "class",
        initialName: existingAnnotations[`rename::class:${request.className}`] || simpleClass,
        role: "class",
      });
    } else {
      const lineId = `line:${request.className}#${request.target.lineNumber}`;
      list.push({
        id: lineId,
        kind: "line",
        initialName: "",
        role: "line",
      });
      if (request.target.targetKind === "field") {
        list.push({
          id: request.target.canonicalId,
          kind: "field",
          initialName: "",
          role: "target",
        });
      }
      if (request.target.enclosingMethodId) {
        list.push({
          id: request.target.enclosingMethodId,
          kind: "method",
          initialName: "",
          role: "enclosingMethod",
        });
      }
      list.push({
        id: `class:${request.className}`,
        kind: "class",
        initialName: "",
        role: "class",
      });
    }
    return list;
  }, [existingAnnotations, mode, request]);

  const targetKindLabels = useMemo<Record<string, string>>(
    () => ({
      class: bi("类 (Class)", "Class"),
      method: bi("方法 (Method)", "Method"),
      field: bi("字段 (Field)", "Field"),
      param: bi("方法参数 (Param)", "Parameter"),
      local: bi("局部变量 (Local)", "Local Variable"),
      line: bi("代码行 (Line)", "Code Line"),
    }),
    [bi],
  );

  const scopes = useMemo(() => {
    if (!request) return [];
    const simpleClass = request.className.split(".").pop() || request.className;
    return baseScopes.map((item) => {
      let label = request.target.label;
      if (mode === "rename") {
        if (item.role === "enclosingMethod") {
          label = bi(
            `所在方法 ${request.target.enclosingMethodLabel ?? ""}()`,
            `Enclosing method ${request.target.enclosingMethodLabel ?? ""}()`,
          );
        } else if (item.role === "class") {
          label = bi(`当前类 ${simpleClass}`, `Current class ${simpleClass}`);
        }
      } else {
        if (item.role === "line") {
          label = bi(
            `第 ${request.target.lineNumber} 行（行尾内联备注）`,
            `Line ${request.target.lineNumber} (inline comment)`,
          );
        } else if (item.role === "enclosingMethod") {
          label = bi(
            `方法 ${request.target.enclosingMethodLabel ?? ""}() 头部备注`,
            `Method ${request.target.enclosingMethodLabel ?? ""}() header comment`,
          );
        } else if (item.role === "class") {
          label = bi(`类 ${simpleClass} 顶部备注`, `Class ${simpleClass} header comment`);
        }
      }
      return {
        id: item.id,
        label,
        kindLabel: targetKindLabels[item.kind] ?? item.kind,
        initialName: item.initialName,
      };
    });
  }, [baseScopes, bi, mode, request, targetKindLabels]);

  // Sync initial mode whenever a new request opens
  useEffect(() => {
    if (request) {
      setMode(request.mode);
    }
  }, [request]);

  // Sync default scope & focus whenever request or mode changes
  useEffect(() => {
    if (!request || baseScopes.length === 0) return;
    const first = baseScopes[0];
    setSelectedScopeId(first.id);
    const existing = existingAnnotations[`${mode}::${first.id}`];
    setValue(existing ?? (mode === "rename" ? first.initialName : ""));
    window.setTimeout(() => {
      if (mode === "rename") {
        inputRef.current?.focus();
        inputRef.current?.select();
      } else {
        textareaRef.current?.focus();
      }
    }, 20);
  }, [request, mode, baseScopes, existingAnnotations]);

  if (!request) return null;

  const selectedScopeBadge =
    scopes.find((s) => s.id === selectedScopeId)?.kindLabel ?? scopes[0]?.kindLabel ?? "";
  const hasExisting = Boolean(existingAnnotations[`${mode}::${selectedScopeId}`]);

  const handleSelectScope = (scopeId: string) => {
    const found = scopes.find((s) => s.id === scopeId);
    if (!found) return;
    setSelectedScopeId(found.id);
    const existing = existingAnnotations[`${mode}::${found.id}`];
    setValue(existing ?? (mode === "rename" ? found.initialName : ""));
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = value.trim();
    if (!trimmed || !selectedScopeId) return;
    setSaving(true);
    try {
      await onSave(selectedScopeId, mode, trimmed);
      onClose();
    } finally {
      setSaving(false);
    }
  };

  const handleRemove = async () => {
    if (!selectedScopeId) return;
    setSaving(true);
    try {
      await onDelete(selectedScopeId, mode);
      onClose();
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div
        className="modal-box"
        style={{ width: "min(560px, 94vw)" }}
        onClick={(e) => e.stopPropagation()}
      >
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            padding: "11px 16px",
            borderBottom: "1px solid var(--border)",
            gap: 10,
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <div className="segmented">
              <button
                type="button"
                className={`seg-btn ${mode === "rename" ? "active" : ""}`}
                onClick={() => setMode("rename")}
              >
                <Pencil size={12} /> {bi("重命名", "Rename")}
              </button>
              <button
                type="button"
                className={`seg-btn ${mode === "comment" ? "active" : ""}`}
                onClick={() => setMode("comment")}
              >
                <MessageSquarePlus size={12} /> {bi("加备注", "Comment")}
              </button>
            </div>
            <span className="pill pill-accent">{selectedScopeBadge}</span>
          </div>
          <button className="btn" onClick={onClose} style={{ padding: "3px 7px" }}>
            <X size={13} />
          </button>
        </div>

        <form onSubmit={handleSubmit} style={{ padding: 16, display: "flex", flexDirection: "column", gap: 12 }}>
          <div>
            <div className="kpi-label" style={{ marginBottom: 6 }}>
              {bi(
                "修改目标（已自动识别光标位置，也可点击切换范围）",
                "Target (auto-detected from cursor; click to switch scope)",
              )}
            </div>
            <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
              {scopes.map((s) => (
                <button
                  type="button"
                  key={s.id}
                  className={`tree-mini-btn ${selectedScopeId === s.id ? "active-mini" : ""}`}
                  style={{ padding: "4px 9px", fontSize: 11.5 }}
                  onClick={() => handleSelectScope(s.id)}
                >
                  {s.label}
                </button>
              ))}
            </div>
            <div
              className="mono"
              style={{
                marginTop: 7,
                fontSize: 10.5,
                color: "var(--text-muted)",
                wordBreak: "break-all",
              }}
            >
              ID: {selectedScopeId}
            </div>
          </div>

          {mode === "rename" ? (
            <div>
              <div className="kpi-label" style={{ marginBottom: 6 }}>
                {bi(
                  "新名称（回车直接保存，写入外部 annotations.db，不修改原 APK）",
                  "New name (press Enter to save to external annotations.db without modifying APK)",
                )}
              </div>
              <input
                ref={inputRef}
                className="input mono"
                style={{ width: "100%", fontSize: 13 }}
                value={value}
                onChange={(e) => setValue(e.target.value)}
                placeholder={bi("例如：userId、authToken、decryptPayload", "e.g. userId, authToken, decryptPayload")}
              />
            </div>
          ) : (
            <div>
              <div className="kpi-label" style={{ marginBottom: 6 }}>
                {bi(
                  "备注内容（支持中文，按 Enter 保存，Shift+Enter 换行）",
                  "Comment text (Enter to save, Shift+Enter for newline)",
                )}
              </div>
              <textarea
                ref={textareaRef}
                className="input"
                style={{
                  width: "100%",
                  minHeight: 84,
                  resize: "vertical",
                  lineHeight: 1.5,
                  fontFamily: "var(--sans)",
                }}
                value={value}
                onChange={(e) => setValue(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !e.shiftKey) {
                    e.preventDefault();
                    void handleSubmit(e);
                  }
                }}
                placeholder={bi(
                  "例如：此处使用硬编码 AES-CBC 密钥对登录请求体加密",
                  "e.g. Encrypts login payload with hardcoded AES-CBC key",
                )}
              />
            </div>
          )}

          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
            <div>
              {hasExisting && (
                <button
                  type="button"
                  className="btn"
                  style={{ color: "var(--err)", borderColor: "var(--red-border)" }}
                  disabled={saving}
                  onClick={() => void handleRemove()}
                >
                  <Trash2 size={12} />{" "}
                  {mode === "rename"
                    ? bi("撤销已有重命名", "Revert Existing Rename")
                    : bi("撤销已有备注", "Delete Existing Comment")}
                </button>
              )}
            </div>
            <div style={{ display: "flex", gap: 8 }}>
              <button type="button" className="btn" onClick={onClose} disabled={saving}>
                {bi("取消 (Esc)", "Cancel (Esc)")}
              </button>
              <button type="submit" className="btn btn-accent" disabled={saving || !value.trim()}>
                {saving ? bi("保存中…", "Saving…") : bi("保存并刷新 (Enter)", "Save & Refresh (Enter)")}
              </button>
            </div>
          </div>
        </form>
      </div>
    </div>
  );
}
