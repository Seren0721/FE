import { useEffect, useMemo, useState } from "react";
import {
  CheckCircle2,
  Code2,
  Database,
  FileCode2,
  FolderOpen,
  Hammer,
  Loader2,
  PackageCheck,
  RotateCcw,
  Trash2,
  X,
} from "lucide-react";
import {
  feApi,
  isTauriRuntime,
  pickFileNative,
  pickSaveFileNative,
  revealPathNative,
} from "../api/client";
import { useI18n } from "../i18n";
import type { RepackWorkflowResult, StagedPatchSet } from "../types";
import { FILE_MANAGER_LABEL, IS_MAC, IS_WINDOWS } from "../utils/platform";

type KeyMode = "debug" | "keystore" | "pem" | "unsigned";

interface QuickRepackModalProps {
  open: boolean;
  baseApkPath: string;
  staged: StagedPatchSet;
  onClose: () => void;
  onJumpClass: (className: string) => void;
  onJumpFile: (path: string) => void;
  onJumpArsc: () => void;
  onRevertSmali: (className: string) => void;
  onRevertText: (path: string) => void;
  onRevertArsc: (key: string) => void;
  onClearAll: () => void;
  onOpenBuiltApk: (path: string) => void;
  onOpenFullBuildTab: () => void;
  onToast: (msg: string) => void;
}

function suggestOutputApk(basePath: string): string {
  const trimmed = basePath.trim();
  if (!trimmed) return "";
  if (trimmed.toLowerCase().endsWith(".apk")) {
    return `${trimmed.slice(0, -4)}-patched.apk`;
  }
  return `${trimmed}-patched.apk`;
}

function formatBytes(bytes: number): string {
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${bytes} B`;
}

export function QuickRepackModal({
  open,
  baseApkPath,
  staged,
  onClose,
  onJumpClass,
  onJumpFile,
  onJumpArsc,
  onRevertSmali,
  onRevertText,
  onRevertArsc,
  onClearAll,
  onOpenBuiltApk,
  onOpenFullBuildTab,
  onToast,
}: QuickRepackModalProps) {
  const { bi } = useI18n();
  const fileManagerEn = IS_MAC ? "Finder" : IS_WINDOWS ? "Explorer" : "File Manager";
  const native = isTauriRuntime();
  const [outApk, setOutApk] = useState(suggestOutputApk(baseApkPath));
  const [keyMode, setKeyMode] = useState<KeyMode>("debug");
  const [ksPath, setKsPath] = useState("");
  const [ksPass, setKsPass] = useState("");
  const [ksAlias, setKsAlias] = useState("");
  const [keyPass, setKeyPass] = useState("");
  const [pemKeyPath, setPemKeyPath] = useState("");
  const [pemCertPath, setPemCertPath] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [result, setResult] = useState<RepackWorkflowResult | null>(null);

  useEffect(() => {
    if (baseApkPath) {
      setOutApk(suggestOutputApk(baseApkPath));
    }
  }, [baseApkPath]);

  useEffect(() => {
    if (open) {
      setErr(null);
    }
  }, [open]);

  const smaliList = useMemo(() => Object.values(staged.smaliClasses), [staged.smaliClasses]);
  const textList = useMemo(() => Object.values(staged.textFiles), [staged.textFiles]);
  const arscList = useMemo(() => Object.entries(staged.arscEntries), [staged.arscEntries]);
  const totalCount = smaliList.length + textList.length + arscList.length;

  if (!open) return null;

  const handleRunRepack = async () => {
    if (!baseApkPath.trim() || !outApk.trim()) {
      setErr(bi("请确认源 APK 路径和输出 APK 路径", "Please verify both source APK and output APK paths"));
      return;
    }
    if (keyMode === "keystore" && (!ksPath.trim() || !ksPass)) {
      setErr(
        bi(
          "使用 JKS / PKCS12 证书时请填写证书路径和密码",
          "Please enter both keystore path and password for JKS / PKCS12 signing",
        ),
      );
      return;
    }
    if (keyMode === "pem" && (!pemKeyPath.trim() || !pemCertPath.trim())) {
      setErr(
        bi(
          "使用 PEM 签名时请同时指定私钥和证书路径",
          "Please provide both private key and certificate paths for PEM signing",
        ),
      );
      return;
    }
    setBusy(true);
    setErr(null);
    setResult(null);
    try {
      const res = await feApi.buildRepack({
        base_apk: baseApkPath.trim(),
        output_apk: outApk.trim(),
        sign: keyMode !== "unsigned",
        ks_path: keyMode === "keystore" ? ksPath.trim() : null,
        ks_pass: keyMode === "keystore" ? ksPass : null,
        ks_alias: keyMode === "keystore" && ksAlias.trim() ? ksAlias.trim() : null,
        key_pass: keyMode === "keystore" && keyPass ? keyPass : null,
        key_path: keyMode === "pem" ? pemKeyPath.trim() : null,
        cert_path: keyMode === "pem" ? pemCertPath.trim() : null,
        smali_sources: smaliList.map((s) => s.content),
        text_files: textList.map((f) => ({ path: f.path, content: f.content })),
        arsc_ops: arscList.map(([, a]) => ({
          target: a.target,
          value: a.newValue,
          config: a.config && a.config !== "default" ? a.config : null,
        })),
      });
      setResult(res);
      onToast(bi(`重打包完成：${res.output_path}`, `Repack complete: ${res.output_path}`));
    } catch (e) {
      setErr(String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div
        className="modal-panel"
        style={{ width: "min(680px, 92vw)", maxHeight: "86vh", display: "flex", flexDirection: "column" }}
        onClick={(e) => e.stopPropagation()}
      >
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            padding: "12px 16px",
            borderBottom: "1px solid var(--border)",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <Hammer size={15} color="var(--accent)" />
            <span style={{ fontWeight: 600, fontSize: 13.5 }}>{bi("一键重打包并签名", "Quick Repack & Sign")}</span>
            <span className={`pill ${totalCount > 0 ? "pill-warn" : ""}`}>
              {bi(`已暂存 ${totalCount} 项修改`, `${totalCount} staged`)}
            </span>
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
            <button
              type="button"
              className="tree-mini-btn"
              onClick={() => {
                onClose();
                onOpenFullBuildTab();
              }}
              title={bi(
                "打开完整改包与签名工作台（支持外部补丁目录与独立编译）",
                "Open full Repack & Signing Workbench (supports overlay directories & standalone compilers)",
              )}
            >
              {bi("高级工作台", "Advanced Workbench")}
            </button>
            <button type="button" className="tree-mini-btn" onClick={onClose} title={bi("关闭 (Esc)", "Close (Esc)")}>
              <X size={14} />
            </button>
          </div>
        </div>

        <div style={{ flex: 1, overflowY: "auto", padding: "14px 16px", display: "flex", flexDirection: "column", gap: 14 }}>
          {/* 1. Staged Modifications List */}
          <div>
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 8 }}>
              <span style={{ fontSize: 12, fontWeight: 600, color: "var(--text-secondary)" }}>
                {bi("待合入的修改清单", "Staged Modifications")}
              </span>
              {totalCount > 0 && (
                <button
                  type="button"
                  className="tree-mini-btn"
                  onClick={onClearAll}
                  title={bi("撤销全部未打包的修改", "Revert all unpacked edits")}
                >
                  <Trash2 size={11} /> {bi("清空全部", "Clear All")}
                </button>
              )}
            </div>

            {totalCount === 0 ? (
              <div
                className="card"
                style={{
                  padding: "12px 14px",
                  fontSize: 12,
                  color: "var(--text-muted)",
                  lineHeight: 1.65,
                }}
              >
                {bi(
                  <>
                    当前暂未在代码区修改任何文件。你可以直接在「代码」页打开：
                    <span className="mono" style={{ color: "var(--text-secondary)" }}> AndroidManifest.xml</span>、
                    <span className="mono" style={{ color: "var(--text-secondary)" }}> res/**/*.xml</span>、
                    <span className="mono" style={{ color: "var(--text-secondary)" }}> resources.arsc</span>、
                    <span className="mono" style={{ color: "var(--text-secondary)" }}> assets/*</span> 或任意类的
                    <span className="mono" style={{ color: "var(--text-secondary)" }}> Smali </span>
                    点击「编辑」直接修改；也可以直接点下方按钮对原包做一次 zipalign + 重签名。
                  </>,
                  <>
                    No staged edits yet. Open{" "}
                    <span className="mono" style={{ color: "var(--text-secondary)" }}>AndroidManifest.xml</span>,{" "}
                    <span className="mono" style={{ color: "var(--text-secondary)" }}>res/**/*.xml</span>,{" "}
                    <span className="mono" style={{ color: "var(--text-secondary)" }}>resources.arsc</span>,{" "}
                    <span className="mono" style={{ color: "var(--text-secondary)" }}>assets/*</span>, or any class{" "}
                    <span className="mono" style={{ color: "var(--text-secondary)" }}>Smali</span> in Code view and click
                    &ldquo;Edit&rdquo;; or click below to zipalign &amp; resign the original APK as-is.
                  </>,
                )}
              </div>
            ) : (
              <div style={{ display: "flex", flexDirection: "column", gap: 6, maxHeight: 200, overflowY: "auto" }}>
                {smaliList.map((s) => (
                  <div
                    key={`smali:${s.className}`}
                    className="card"
                    style={{ padding: "7px 10px", display: "flex", alignItems: "center", gap: 8 }}
                  >
                    <Code2 size={13} color="var(--accent)" style={{ flexShrink: 0 }} />
                    <span className="pill pill-warn" style={{ fontSize: 10 }}>Smali</span>
                    <button
                      type="button"
                      className="link-btn mono"
                      style={{ flex: 1, textAlign: "left", fontSize: 12, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}
                      onClick={() => {
                        onClose();
                        onJumpClass(s.className);
                      }}
                    >
                      {s.className}
                    </button>
                    <button
                      type="button"
                      className="tree-mini-btn"
                      onClick={() => onRevertSmali(s.className)}
                      title={bi("撤销此类的修改", "Revert edits to this class")}
                    >
                      <RotateCcw size={11} /> {bi("撤销", "Revert")}
                    </button>
                  </div>
                ))}

                {textList.map((f) => (
                  <div
                    key={`file:${f.path}`}
                    className="card"
                    style={{ padding: "7px 10px", display: "flex", alignItems: "center", gap: 8 }}
                  >
                    <FileCode2 size={13} color="var(--accent)" style={{ flexShrink: 0 }} />
                    <span className="pill pill-warn" style={{ fontSize: 10 }}>
                      {f.path.endsWith(".xml") ? "XML→AXML" : bi("文件", "File")}
                    </span>
                    <button
                      type="button"
                      className="link-btn mono"
                      style={{ flex: 1, textAlign: "left", fontSize: 12, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}
                      onClick={() => {
                        onClose();
                        onJumpFile(f.path);
                      }}
                    >
                      {f.path}
                    </button>
                    <button
                      type="button"
                      className="tree-mini-btn"
                      onClick={() => onRevertText(f.path)}
                      title={bi("撤销此文件的修改", "Revert edits to this file")}
                    >
                      <RotateCcw size={11} /> {bi("撤销", "Revert")}
                    </button>
                  </div>
                ))}

                {arscList.map(([key, a]) => (
                  <div
                    key={`arsc:${key}`}
                    className="card"
                    style={{ padding: "7px 10px", display: "flex", alignItems: "center", gap: 8 }}
                  >
                    <Database size={13} color="var(--accent)" style={{ flexShrink: 0 }} />
                    <span className="pill pill-warn" style={{ fontSize: 10 }}>ARSC</span>
                    <button
                      type="button"
                      className="link-btn mono"
                      style={{ flex: 1, textAlign: "left", fontSize: 12, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}
                      onClick={() => {
                        onClose();
                        onJumpArsc();
                      }}
                    >
                      @{a.target} = "{a.newValue}"
                    </button>
                    <button
                      type="button"
                      className="tree-mini-btn"
                      onClick={() => onRevertArsc(key)}
                      title={bi("撤销此资源项修改", "Revert edits to this resource")}
                    >
                      <RotateCcw size={11} /> {bi("撤销", "Revert")}
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* 2. Output Path */}
          <div>
            <label style={{ display: "block", fontSize: 12, fontWeight: 600, color: "var(--text-secondary)", marginBottom: 6 }}>
              {bi("输出 APK 路径", "Output APK Path")}
            </label>
            <div style={{ display: "flex", gap: 6 }}>
              <input
                className="input mono"
                style={{ flex: 1, fontSize: 12 }}
                value={outApk}
                onChange={(e) => setOutApk(e.target.value)}
                placeholder="/path/to/app-patched.apk"
              />
              {native && (
                <button
                  type="button"
                  className="btn"
                  onClick={async () => {
                    const p = await pickSaveFileNative(
                      bi("选择输出 APK 路径", "Choose Output APK Path"),
                      outApk || "patched.apk",
                      "APK",
                      ["apk"],
                    );
                    if (p) setOutApk(p);
                  }}
                >
                  <FolderOpen size={12} /> {bi("浏览…", "Browse…")}
                </button>
              )}
            </div>
          </div>

          {/* 3. Signing Mode */}
          <div>
            <label style={{ display: "block", fontSize: 12, fontWeight: 600, color: "var(--text-secondary)", marginBottom: 6 }}>
              {bi("签名方案（自动 zipalign 对齐）", "Signing Mode (auto zipalign)")}
            </label>
            <div style={{ display: "flex", gap: 6, flexWrap: "wrap", marginBottom: 8 }}>
              {(
                [
                  ["debug", bi("默认调试签 (v1+v2)", "Default Debug (v1+v2)")],
                  ["keystore", "JKS / PKCS12 (.jks/.p12)"],
                  ["pem", bi("PEM 私钥 + 证书", "PEM Key + Cert")],
                  ["unsigned", bi("仅重打包不签名", "Repack Only (Unsigned)")],
                ] as [KeyMode, string][]
              ).map(([m, label]) => (
                <button
                  key={m}
                  type="button"
                  className={`nav-tab ${keyMode === m ? "active" : ""}`}
                  style={{ fontSize: 11.5 }}
                  onClick={() => setKeyMode(m)}
                >
                  {label}
                </button>
              ))}
            </div>

            {keyMode === "keystore" && (
              <div className="card" style={{ padding: 10, display: "flex", flexDirection: "column", gap: 8 }}>
                <div style={{ display: "flex", gap: 6 }}>
                  <input
                    className="input mono"
                    style={{ flex: 1, fontSize: 11.5 }}
                    placeholder={bi("证书路径 (.jks / .p12 / .pfx)", "Keystore path (.jks / .p12 / .pfx)")}
                    value={ksPath}
                    onChange={(e) => setKsPath(e.target.value)}
                  />
                  {native && (
                    <button
                      type="button"
                      className="btn"
                      onClick={async () => {
                        const p = await pickFileNative(
                          bi("选择 KeyStore 证书", "Select KeyStore"),
                          "KeyStore",
                          ["jks", "keystore", "p12", "pfx"],
                        );
                        if (p) setKsPath(p);
                      }}
                    >
                      {bi("选择…", "Browse…")}
                    </button>
                  )}
                </div>
                <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: 6 }}>
                  <input
                    type="password"
                    className="input"
                    style={{ fontSize: 11.5 }}
                    placeholder={bi("KeyStore 密码 (必填)", "KeyStore password (required)")}
                    value={ksPass}
                    onChange={(e) => setKsPass(e.target.value)}
                  />
                  <input
                    className="input"
                    style={{ fontSize: 11.5 }}
                    placeholder={bi("别名 Alias (可选)", "Alias (optional)")}
                    value={ksAlias}
                    onChange={(e) => setKsAlias(e.target.value)}
                  />
                  <input
                    type="password"
                    className="input"
                    style={{ fontSize: 11.5 }}
                    placeholder={bi("私钥密码 (默认同上)", "Key password (defaults to store pass)")}
                    value={keyPass}
                    onChange={(e) => setKeyPass(e.target.value)}
                  />
                </div>
              </div>
            )}

            {keyMode === "pem" && (
              <div className="card" style={{ padding: 10, display: "flex", flexDirection: "column", gap: 8 }}>
                <div style={{ display: "flex", gap: 6 }}>
                  <input
                    className="input mono"
                    style={{ flex: 1, fontSize: 11.5 }}
                    placeholder={bi("PEM 私钥 (.pem / .key)", "PEM private key (.pem / .key)")}
                    value={pemKeyPath}
                    onChange={(e) => setPemKeyPath(e.target.value)}
                  />
                  {native && (
                    <button
                      type="button"
                      className="btn"
                      onClick={async () => {
                        const p = await pickFileNative(
                          bi("选择 PEM 私钥", "Select PEM Private Key"),
                          "PEM",
                          ["pem", "key"],
                        );
                        if (p) setPemKeyPath(p);
                      }}
                    >
                      {bi("选择…", "Browse…")}
                    </button>
                  )}
                </div>
                <div style={{ display: "flex", gap: 6 }}>
                  <input
                    className="input mono"
                    style={{ flex: 1, fontSize: 11.5 }}
                    placeholder={bi("X.509 证书 (.pem / .crt)", "X.509 certificate (.pem / .crt)")}
                    value={pemCertPath}
                    onChange={(e) => setPemCertPath(e.target.value)}
                  />
                  {native && (
                    <button
                      type="button"
                      className="btn"
                      onClick={async () => {
                        const p = await pickFileNative(
                          bi("选择 X.509 证书", "Select X.509 Certificate"),
                          "Cert",
                          ["pem", "crt", "cer"],
                        );
                        if (p) setPemCertPath(p);
                      }}
                    >
                      {bi("选择…", "Browse…")}
                    </button>
                  )}
                </div>
              </div>
            )}
          </div>

          {err && (
            <div className="card" style={{ borderColor: "var(--danger)", color: "var(--danger)", padding: "10px 12px", fontSize: 12 }}>
              {bi(`重打包失败：${err}`, `Repack failed: ${err}`)}
            </div>
          )}

          {result && (
            <div className="card" style={{ borderColor: "var(--ok)", padding: "10px 12px", fontSize: 12, display: "flex", flexDirection: "column", gap: 6 }}>
              <div style={{ display: "flex", alignItems: "center", gap: 6, color: "var(--ok)", fontWeight: 600 }}>
                <CheckCircle2 size={14} />{" "}
                {bi(
                  `重打包成功 · ${formatBytes(result.repack.output_bytes)}`,
                  `Repack Succeeded · ${formatBytes(result.repack.output_bytes)}`,
                )}
              </div>
              <div className="mono" style={{ fontSize: 11.5, color: "var(--text-secondary)", wordBreak: "break-all" }}>
                {result.output_path}
              </div>
              <div style={{ fontSize: 11.5, color: "var(--text-muted)", display: "flex", gap: 10, flexWrap: "wrap" }}>
                <span>{bi(`编译 XML: ${result.compiled_xml_files.length}`, `Compiled XML: ${result.compiled_xml_files.length}`)}</span>
                <span>{bi(`补丁 ARSC: ${result.patched_arsc_entries.length}`, `Patched ARSC: ${result.patched_arsc_entries.length}`)}</span>
                <span>{bi(`汇编 Smali 类: ${result.assembled_smali_classes.length}`, `Assembled Smali: ${result.assembled_smali_classes.length}`)}</span>
                {result.sign && (
                  <span>
                    {bi(
                      `签名: ${result.sign.schemes.join("+")} (${result.sign.key_source})`,
                      `Signed: ${result.sign.schemes.join("+")} (${result.sign.key_source})`,
                    )}
                  </span>
                )}
              </div>
              <div style={{ display: "flex", gap: 8, marginTop: 4 }}>
                <button
                  type="button"
                  className="btn btn-primary"
                  style={{ fontSize: 11.5 }}
                  onClick={() => {
                    onClose();
                    onOpenBuiltApk(result.output_path);
                  }}
                >
                  <PackageCheck size={12} /> {bi("打开新 APK 验证", "Open Built APK to Verify")}
                </button>
                {native && (
                  <button
                    type="button"
                    className="btn"
                    style={{ fontSize: 11.5 }}
                    onClick={() => void revealPathNative(result.output_path)}
                  >
                    {bi(`在${FILE_MANAGER_LABEL}中显示`, `Reveal in ${fileManagerEn}`)}
                  </button>
                )}
              </div>
            </div>
          )}
        </div>

        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "flex-end",
            gap: 8,
            padding: "10px 16px",
            borderTop: "1px solid var(--border)",
            background: "var(--bg-chrome)",
          }}
        >
          <button type="button" className="btn" onClick={onClose}>
            {bi("取消", "Cancel")}
          </button>
          <button
            type="button"
            className="btn btn-primary"
            disabled={busy || !baseApkPath.trim()}
            onClick={() => void handleRunRepack()}
          >
            {busy ? <Loader2 size={13} className="spin" /> : <Hammer size={13} />}
            <span>
              {keyMode === "unsigned"
                ? bi("立即重打包", "Repack Now")
                : bi("立即重打包并签名", "Repack & Sign Now")}
            </span>
          </button>
        </div>
      </div>
    </div>
  );
}
