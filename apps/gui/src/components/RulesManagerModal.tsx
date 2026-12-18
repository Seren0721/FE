import { useCallback, useEffect, useRef, useState } from "react";
import {
  Download,
  FileCode2,
  FolderOpen,
  Loader2,
  Plus,
  RefreshCw,
  ShieldCheck,
  Trash2,
  Upload,
  X,
} from "lucide-react";
import {
  feApi,
  isTauriRuntime,
  pickRulesOpenPathNative,
  pickRulesSavePathNative,
  revealPathNative,
} from "../api/client";
import { useI18n } from "../i18n";
import type { CustomRulesListReport } from "../types";
import { formatCacheSize } from "../utils/format";

interface RulesManagerModalProps {
  open: boolean;
  onClose: () => void;
  onRulesChanged: () => void;
  onToast: (msg: string) => void;
}

const SAMPLE_PASTE_YAML = `---
id: custom-sample-rule
title: Custom Rule Example
severity: medium
cwe: CWE-200
category: Custom
target: dex_string
match_regex: "https?://internal\\\\.example\\\\.local"
description: Example declarative custom SAST rule.
remediation: Verify usage and remove hardcoded internal URLs.
`;

export function RulesManagerModal({
  open,
  onClose,
  onRulesChanged,
  onToast,
}: RulesManagerModalProps) {
  const { bi } = useI18n();
  const [report, setReport] = useState<CustomRulesListReport | null>(null);
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [showPaste, setShowPaste] = useState(false);
  const [pasteFileName, setPasteFileName] = useState("my-rules.yaml");
  const [pasteText, setPasteText] = useState(SAMPLE_PASTE_YAML);
  const [dirty, setDirty] = useState(false);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const loadRules = useCallback(async () => {
    setLoading(true);
    try {
      const data = await feApi.listRules();
      setReport(data);
    } catch (err) {
      onToast(
        bi(
          `加载自定义规则失败：${err instanceof Error ? err.message : String(err)}`,
          `Failed loading custom rules: ${err instanceof Error ? err.message : String(err)}`,
        ),
      );
    } finally {
      setLoading(false);
    }
  }, [bi, onToast]);

  useEffect(() => {
    if (!open) return;
    setDirty(false);
    void loadRules();
  }, [open, loadRules]);

  if (!open) return null;

  const handleImportFile = async () => {
    if (isTauriRuntime()) {
      const picked = await pickRulesOpenPathNative();
      if (!picked) return;
      setBusy(true);
      try {
        const res = await feApi.importRulesFile(picked);
        setDirty(true);
        await loadRules();
        onToast(
          bi(
            `已${res.replaced ? "更新" : "导入"} ${res.imported_count} 条规则 (${res.filename})`,
            `${res.replaced ? "Updated" : "Imported"} ${res.imported_count} rules (${res.filename})`,
          ),
        );
      } catch (err) {
        onToast(
          bi(
            `导入规则失败：${err instanceof Error ? err.message : String(err)}`,
            `Rule import failed: ${err instanceof Error ? err.message : String(err)}`,
          ),
        );
      } finally {
        setBusy(false);
      }
      return;
    }
    fileInputRef.current?.click();
  };

  const handleBrowserFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    setBusy(true);
    try {
      const text = await file.text();
      const res = await feApi.importRulesText(text, file.name);
      setDirty(true);
      await loadRules();
      onToast(
        bi(
          `已${res.replaced ? "更新" : "导入"} ${res.imported_count} 条规则 (${res.filename})`,
          `${res.replaced ? "Updated" : "Imported"} ${res.imported_count} rules (${res.filename})`,
        ),
      );
    } catch (err) {
      onToast(
        bi(
          `导入规则失败：${err instanceof Error ? err.message : String(err)}`,
          `Rule import failed: ${err instanceof Error ? err.message : String(err)}`,
        ),
      );
    } finally {
      setBusy(false);
    }
  };

  const handleImportPaste = async () => {
    if (!pasteText.trim()) return;
    setBusy(true);
    try {
      const res = await feApi.importRulesText(pasteText, pasteFileName.trim() || "my-rules.yaml");
      setDirty(true);
      setShowPaste(false);
      await loadRules();
      onToast(
        bi(
          `已保存 ${res.imported_count} 条规则到 ${res.filename}`,
          `Saved ${res.imported_count} rules to ${res.filename}`,
        ),
      );
    } catch (err) {
      onToast(
        bi(
          `规则校验失败：${err instanceof Error ? err.message : String(err)}`,
          `Rule validation failed: ${err instanceof Error ? err.message : String(err)}`,
        ),
      );
    } finally {
      setBusy(false);
    }
  };

  const handleExport = async (fmt: "yaml" | "json") => {
    const defaultName = fmt === "json" ? "fe-custom-rules.json" : "fe-custom-rules.yaml";
    setBusy(true);
    try {
      if (isTauriRuntime()) {
        const dest = await pickRulesSavePathNative(defaultName);
        if (!dest) return;
        const res = await feApi.exportRulesFile(dest, fmt, true);
        onToast(
          bi(
            `已导出 ${res.rule_count} 条规则至 ${res.path ?? dest}`,
            `Exported ${res.rule_count} rules to ${res.path ?? dest}`,
          ),
        );
      } else {
        const res = await feApi.exportRulesContent(fmt, true);
        const blob = new Blob([res.content], {
          type: fmt === "json" ? "application/json" : "text/yaml",
        });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = defaultName;
        a.click();
        URL.revokeObjectURL(url);
        onToast(
          bi(
            `已下载 ${res.rule_count} 条规则 (${defaultName})`,
            `Downloaded ${res.rule_count} rules (${defaultName})`,
          ),
        );
      }
    } catch (err) {
      onToast(
        bi(
          `导出规则失败：${err instanceof Error ? err.message : String(err)}`,
          `Rule export failed: ${err instanceof Error ? err.message : String(err)}`,
        ),
      );
    } finally {
      setBusy(false);
    }
  };

  const handleInitTemplate = async () => {
    setBusy(true);
    try {
      const res = await feApi.initRulesTemplate();
      setDirty(true);
      await loadRules();
      onToast(
        bi(`已生成示例规则模板：${res.path}`, `Created starter template: ${res.path}`),
      );
    } catch (err) {
      onToast(
        bi(
          `生成模板失败：${err instanceof Error ? err.message : String(err)}`,
          `Failed creating template: ${err instanceof Error ? err.message : String(err)}`,
        ),
      );
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteFile = async (filename: string) => {
    setBusy(true);
    try {
      const res = await feApi.deleteRuleFile(filename);
      if (res.removed) {
        setDirty(true);
        await loadRules();
        onToast(bi(`已移除规则文件 ${filename}`, `Removed rule file ${filename}`));
      }
    } catch (err) {
      onToast(
        bi(
          `删除规则文件失败：${err instanceof Error ? err.message : String(err)}`,
          `Failed deleting rule file: ${err instanceof Error ? err.message : String(err)}`,
        ),
      );
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div
        className="modal-box"
        style={{ width: "min(860px, 94vw)", maxHeight: "84vh" }}
        onClick={(e) => e.stopPropagation()}
      >
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            padding: "13px 16px",
            borderBottom: "1px solid var(--border)",
            background: "var(--bg-elevated)",
            gap: 10,
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <ShieldCheck size={16} color="var(--accent)" />
            <span style={{ fontWeight: 600, fontSize: 14, color: "var(--text)" }}>
              {bi("自定义 SAST 审计规则管理", "Custom SAST Rules Manager")}
            </span>
            {report && (
              <span className="pill pill-accent">
                {bi(
                  `${report.files.length} 个文件 · ${report.rules.length} 条生效`,
                  `${report.files.length} files · ${report.rules.length} active`,
                )}
              </span>
            )}
          </div>
          <button
            type="button"
            className="btn topbar-icon-btn"
            onClick={onClose}
            title={bi("关闭", "Close")}
          >
            <X size={15} />
          </button>
        </div>

        <div
          style={{
            padding: "10px 16px",
            borderBottom: "1px solid var(--border)",
            background: "var(--bg-chrome)",
            display: "flex",
            flexWrap: "wrap",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 8,
          }}
        >
          <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
            <button
              type="button"
              className="btn btn-primary"
              onClick={handleImportFile}
              disabled={busy}
            >
              <Upload size={12} /> {bi("导入规则文件…", "Import File…")}
            </button>
            <button
              type="button"
              className="btn"
              onClick={() => setShowPaste((v) => !v)}
              disabled={busy}
            >
              <Plus size={12} /> {bi("粘贴 / 编写规则", "Paste / Author")}
            </button>
            <button
              type="button"
              className="btn"
              onClick={() => handleExport("yaml")}
              disabled={busy}
              title={bi(
                "导出当前全部自定义规则为 YAML（无规则时导出模板）",
                "Export all custom rules as YAML (or starter template if empty)",
              )}
            >
              <Download size={12} /> {bi("导出 YAML", "Export YAML")}
            </button>
            <button
              type="button"
              className="btn"
              onClick={() => handleExport("json")}
              disabled={busy}
              title={bi(
                "导出当前全部自定义规则为 JSON（无规则时导出模板）",
                "Export all custom rules as JSON (or starter template if empty)",
              )}
            >
              <Download size={12} /> {bi("导出 JSON", "Export JSON")}
            </button>
            <button
              type="button"
              className="btn"
              onClick={handleInitTemplate}
              disabled={busy}
            >
              <FileCode2 size={12} /> {bi("生成模板", "Init Template")}
            </button>
            <input
              ref={fileInputRef}
              type="file"
              accept=".yaml,.yml,.json"
              style={{ display: "none" }}
              onChange={handleBrowserFileChange}
            />
          </div>

          <div style={{ display: "flex", gap: 6, alignItems: "center" }}>
            {isTauriRuntime() && report?.rules_dir && (
              <button
                type="button"
                className="btn"
                onClick={() => revealPathNative(report.rules_dir)}
                title={report.rules_dir}
              >
                <FolderOpen size={12} /> {bi("打开规则目录", "Open Folder")}
              </button>
            )}
            <button
              type="button"
              className={`btn ${dirty ? "btn-accent" : ""}`}
              onClick={() => {
                setDirty(false);
                onRulesChanged();
                onClose();
              }}
            >
              <RefreshCw size={12} />{" "}
              {dirty
                ? bi("应用并重新扫描", "Apply & Rescan")
                : bi("重新扫描", "Rescan")}
            </button>
          </div>
        </div>

        <div
          style={{
            padding: "14px 16px",
            overflowY: "auto",
            flex: 1,
            background: "var(--bg-panel)",
            display: "flex",
            flexDirection: "column",
            gap: 12,
          }}
        >
          {report?.rules_dir && (
            <div style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
              {bi("规则自动加载目录：", "Auto-loaded rules directory: ")}
              <span className="mono" style={{ color: "var(--text-secondary)" }}>
                {report.rules_dir}
              </span>
            </div>
          )}

          {showPaste && (
            <div
              style={{
                border: "1px solid var(--border-strong)",
                borderRadius: 8,
                padding: 12,
                background: "var(--bg-elevated)",
                display: "flex",
                flexDirection: "column",
                gap: 8,
              }}
            >
              <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                <span style={{ fontSize: 12, fontWeight: 600 }}>
                  {bi("保存文件名", "Filename")}
                </span>
                <input
                  className="input mono"
                  style={{ width: 220, height: 28, fontSize: 12 }}
                  value={pasteFileName}
                  onChange={(e) => setPasteFileName(e.target.value)}
                  placeholder="my-rules.yaml"
                />
                <span style={{ fontSize: 11, color: "var(--text-muted)" }}>
                  {bi(
                    "支持 YAML（--- 多文档）或 JSON（{ rules: [...] }）",
                    "Supports YAML (--- multi-doc) or JSON ({ rules: [...] })",
                  )}
                </span>
              </div>
              <textarea
                className="input mono"
                rows={10}
                style={{ width: "100%", fontSize: 11.5, lineHeight: 1.5, resize: "vertical" }}
                value={pasteText}
                onChange={(e) => setPasteText(e.target.value)}
              />
              <div style={{ display: "flex", justifyContent: "flex-end", gap: 6 }}>
                <button type="button" className="btn" onClick={() => setShowPaste(false)}>
                  {bi("取消", "Cancel")}
                </button>
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={handleImportPaste}
                  disabled={busy}
                >
                  {bi("校验并导入", "Validate & Save")}
                </button>
              </div>
            </div>
          )}

          {report && report.warnings.length > 0 && (
            <div
              style={{
                border: "1px solid rgba(229, 160, 44, 0.35)",
                background: "rgba(229, 160, 44, 0.08)",
                borderRadius: 6,
                padding: "8px 12px",
                fontSize: 11.5,
                color: "var(--amber)",
              }}
            >
              {report.warnings.map((w, i) => (
                <div key={i}>! {w}</div>
              ))}
            </div>
          )}

          {loading ? (
            <div style={{ padding: 28, textAlign: "center", color: "var(--text-muted)" }}>
              <Loader2 size={18} className="spin" />
            </div>
          ) : !report || report.files.length === 0 ? (
            <div
              style={{
                padding: "28px 16px",
                textAlign: "center",
                border: "1px dashed var(--border)",
                borderRadius: 8,
                color: "var(--text-muted)",
                fontSize: 12.5,
                lineHeight: 1.7,
              }}
            >
              <div>
                {bi(
                  "当前规则目录中还没有自定义 SAST 规则文件。",
                  "No custom SAST rule packs installed yet.",
                )}
              </div>
              <div style={{ fontSize: 11.5, marginTop: 4 }}>
                {bi(
                  "点击上方「导入规则文件…」导入团队/个人 .yaml / .json 规则包，或点击「生成模板」快速开始。所有导入的规则都会在 CLI、MCP 和 GUI 审计中自动生效。",
                  "Click 'Import File…' to load .yaml / .json rule packs, or click 'Init Template' to start from an example. Installed rules automatically run across CLI, MCP, and GUI audits.",
                )}
              </div>
            </div>
          ) : (
            <>
              <div>
                <div style={{ fontSize: 11.5, fontWeight: 600, color: "var(--text-secondary)", marginBottom: 6 }}>
                  {bi("已安装的规则文件", "Installed Rule Packs")}
                </div>
                <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
                  {report.files.map((f) => (
                    <div
                      key={f.name}
                      style={{
                        display: "inline-flex",
                        alignItems: "center",
                        gap: 6,
                        padding: "4px 8px",
                        borderRadius: 6,
                        border: "1px solid var(--border-strong)",
                        background: "var(--bg-elevated)",
                        fontSize: 11.5,
                      }}
                    >
                      <span className="mono">{f.name}</span>
                      <span className="pill">{bi(`${f.rule_count} 条`, `${f.rule_count}`)}</span>
                      <span className="mono" style={{ fontSize: 10.5, color: "var(--text-muted)" }}>
                        {formatCacheSize(f.size_bytes)}
                      </span>
                      <button
                        type="button"
                        className="tree-mini-btn"
                        style={{ padding: "2px 4px" }}
                        disabled={busy}
                        title={bi(`删除规则文件 ${f.name}`, `Delete ${f.name}`)}
                        onClick={() => handleDeleteFile(f.name)}
                      >
                        <Trash2 size={11} />
                      </button>
                    </div>
                  ))}
                </div>
              </div>

              <div>
                <div style={{ fontSize: 11.5, fontWeight: 600, color: "var(--text-secondary)", marginBottom: 6 }}>
                  {bi(`已生效的自定义规则 (${report.rules.length})`, `Active Custom Rules (${report.rules.length})`)}
                </div>
                <table className="data-table">
                  <thead>
                    <tr>
                      <th style={{ width: 70 }}>{bi("级别", "Sev")}</th>
                      <th style={{ width: 105 }}>{bi("扫描目标", "Target")}</th>
                      <th>{bi("规则名称 / ID / 匹配条件", "Rule Title / ID / Pattern")}</th>
                      <th style={{ width: 130 }}>{bi("来源文件", "Source")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {report.rules.map((item) => (
                      <tr key={`${item.source_file}:${item.id}`}>
                        <td>
                          <span
                            className={`pill ${
                              item.severity === "high"
                                ? "pill-err"
                                : item.severity === "medium"
                                  ? "pill-warn"
                                  : ""
                            }`}
                          >
                            {item.severity.toUpperCase()}
                          </span>
                        </td>
                        <td className="mono" style={{ fontSize: 11 }}>
                          {item.target}
                        </td>
                        <td>
                          <div style={{ fontWeight: 600, fontSize: 12 }}>
                            {item.title}{" "}
                            <span className="mono" style={{ fontSize: 10.5, color: "var(--text-muted)", fontWeight: 400 }}>
                              ({item.id} · {item.cwe})
                            </span>
                          </div>
                          {item.match_regex && (
                            <div className="mono" style={{ fontSize: 11, color: "var(--accent)", marginTop: 2, wordBreak: "break-all" }}>
                              /{item.match_regex}/
                            </div>
                          )}
                          {item.all_calls.length > 0 && (
                            <div className="mono" style={{ fontSize: 10.5, color: "var(--text-secondary)", marginTop: 2 }}>
                              all_calls: {item.all_calls.join(", ")}
                              {item.none_calls.length > 0 ? ` | none_calls: ${item.none_calls.join(", ")}` : ""}
                            </div>
                          )}
                        </td>
                        <td className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
                          {item.source_file}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
