import { useMemo, useState } from "react";
import {
  Check,
  Copy,
  Database,
  Image as ImageIcon,
  Loader2,
  Music,
  Pencil,
  RotateCcw,
  ShieldCheck,
  X,
} from "lucide-react";
import { useI18n } from "../i18n";
import { CodeViewer } from "./CodeViewer";
import type {
  ResourceEntry,
  ResourceFileResponse,
  SignatureReport,
  StagedArscPatch,
} from "../types";

function formatSize(bytes: number): string {
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${bytes} B`;
}

/** 图片 / 音频 / 通用二进制文件的富媒体预览面板 */
export function BinaryPreviewPanel({
  path,
  data,
  loading,
  onToast,
}: {
  path: string;
  data: ResourceFileResponse | null;
  loading: boolean;
  onToast: (msg: string) => void;
}) {
  const { bi } = useI18n();
  const [imgBg, setImgBg] = useState<"checker" | "dark" | "light">("checker");
  const [zoom, setZoom] = useState<"fit" | 1 | 2 | 4>("fit");
  const [subTab, setSubTab] = useState<"preview" | "strings" | "hex">("preview");
  const [strFilter, setStrFilter] = useState("");

  const isImage = data?.media_kind === "image" && Boolean(data?.data_base64);
  const isAudio = data?.media_kind === "audio" && Boolean(data?.data_base64);
  const isMedia = isImage || isAudio;

  // 通用二进制无媒体预览时，默认优先展示「可读字符串」，其次切「十六进制」
  const effectiveTab = useMemo(() => {
    if (isMedia) return subTab === "strings" ? "preview" : subTab;
    return subTab === "preview" ? "strings" : subTab;
  }, [isMedia, subTab]);

  const filteredStrings = useMemo(() => {
    const list = data?.strings ?? [];
    const q = strFilter.trim().toLowerCase();
    if (!q) return list;
    return list.filter((s) => s.toLowerCase().includes(q));
  }, [data?.strings, strFilter]);

  if (loading || !data) {
    return (
      <div className="empty-state">
        <Loader2 size={22} color="var(--text-secondary)" className="spin" />
        <div>{bi(`正在读取 ${path}…`, `Reading ${path}…`)}</div>
      </div>
    );
  }

  const dataUri = data.data_base64 ? `data:${data.mime ?? "application/octet-stream"};base64,${data.data_base64}` : "";

  return (
    <div style={{ display: "flex", flexDirection: "column", flex: 1, minHeight: 0 }}>
      <div className="editor-toolbar">
        {isImage ? (
          <ImageIcon size={14} color="var(--text-secondary)" />
        ) : isAudio ? (
          <Music size={14} color="var(--text-secondary)" />
        ) : (
          <Database size={14} color="var(--text-secondary)" />
        )}
        <span
          className="mono"
          style={{
            fontWeight: 600,
            overflow: "hidden",
            textOverflow: "ellipsis",
            whiteSpace: "nowrap",
            maxWidth: 360,
          }}
          title={path}
        >
          {path}
        </span>
        <span className="pill pill-ok">{data.magic_label ?? bi("二进制文件", "Binary File")}</span>
        {data.width && data.height && (
          <span className="pill">
            {data.width} × {data.height} px
          </span>
        )}
        {typeof data.size === "number" && <span className="pill">{formatSize(data.size)}</span>}

        <div style={{ display: "flex", gap: 4, marginLeft: "auto", flexWrap: "wrap" }}>
          {isMedia ? (
            <>
              <button
                className={`nav-tab ${effectiveTab === "preview" ? "active" : ""}`}
                onClick={() => setSubTab("preview")}
              >
                {isImage ? bi("图片预览", "Preview") : bi("音频播放", "Audio Player")}
              </button>
              <button
                className={`nav-tab ${effectiveTab === "hex" ? "active" : ""}`}
                onClick={() => setSubTab("hex")}
              >
                {bi("十六进制", "Hex")}
              </button>
            </>
          ) : (
            <>
              <button
                className={`nav-tab ${effectiveTab === "strings" ? "active" : ""}`}
                onClick={() => setSubTab("strings")}
              >
                {bi("可读字符串", "Strings")} ({data.strings?.length ?? 0})
              </button>
              <button
                className={`nav-tab ${effectiveTab === "hex" ? "active" : ""}`}
                onClick={() => setSubTab("hex")}
              >
                {bi("十六进制", "Hex")}
              </button>
            </>
          )}
          <button
            className="btn"
            onClick={async () => {
              await navigator.clipboard?.writeText(data.hex_preview ?? "");
              onToast(bi("已复制十六进制预览", "Copied hex preview"));
            }}
          >
            <Copy size={12} /> {bi("复制 Hex", "Copy Hex")}
          </button>
        </div>
      </div>

      {isImage && effectiveTab === "preview" ? (
        <div style={{ display: "flex", flexDirection: "column", flex: 1, minHeight: 0 }}>
          <div className="img-controls-bar">
            <span style={{ fontSize: 11.5, color: "var(--text-muted)" }}>{bi("背景：", "Background:")}</span>
            {(
              [
                ["checker", bi("透明棋盘格", "Checker")],
                ["dark", bi("深色底", "Dark")],
                ["light", bi("浅色底", "Light")],
              ] as const
            ).map(([bgKey, label]) => (
              <button
                key={bgKey}
                className={`tree-mini-btn ${imgBg === bgKey ? "active-mini" : ""}`}
                onClick={() => setImgBg(bgKey)}
              >
                {label}
              </button>
            ))}

            <span style={{ fontSize: 11.5, color: "var(--text-muted)", marginLeft: 10 }}>
              {bi("缩放：", "Zoom:")}
            </span>
            {(
              [
                ["fit", bi("适应窗口", "Fit")],
                [1, "100%"],
                [2, "200%"],
                [4, "400%"],
              ] as const
            ).map(([zVal, label]) => (
              <button
                key={String(zVal)}
                className={`tree-mini-btn ${zoom === zVal ? "active-mini" : ""}`}
                onClick={() => setZoom(zVal)}
              >
                {label}
              </button>
            ))}
          </div>

          <div className={`img-stage img-stage-${imgBg}`}>
            <img
              src={dataUri}
              alt={path}
              style={
                zoom === "fit"
                  ? {
                      maxWidth: "90%",
                      maxHeight: "90%",
                      objectFit: "contain",
                      boxShadow: "0 10px 30px rgba(0,0,0,0.35)",
                      borderRadius: 4,
                    }
                  : {
                      width: data.width ? data.width * zoom : undefined,
                      height: data.height ? data.height * zoom : undefined,
                      transform: !data.width ? `scale(${zoom})` : undefined,
                      imageRendering: zoom >= 2 ? "pixelated" : "auto",
                      boxShadow: "0 10px 30px rgba(0,0,0,0.35)",
                      borderRadius: 4,
                    }
              }
            />
          </div>
        </div>
      ) : isAudio && effectiveTab === "preview" ? (
        <div className="empty-state">
          <Music size={38} color="var(--text-muted)" strokeWidth={1.5} />
          <div className="mono" style={{ fontSize: 13, color: "var(--text)" }}>
            {path}
          </div>
          <audio controls src={dataUri} style={{ width: "min(420px, 85%)", marginTop: 8 }} />
        </div>
      ) : effectiveTab === "strings" ? (
        <div className="scroll-page">
          <div style={{ display: "flex", gap: 8, marginBottom: 12, alignItems: "center" }}>
            <input
              className="input"
              style={{ flex: 1 }}
              placeholder={bi(
                "筛选该二进制文件内提取的可读字符串（URL、密钥、配置项等）…",
                "Filter extracted printable strings (URLs, keys, configs…)",
              )}
              value={strFilter}
              onChange={(e) => setStrFilter(e.target.value)}
            />
            <span className="pill">
              {bi(`共 ${filteredStrings.length} 条`, `${filteredStrings.length} items`)}
            </span>
          </div>
          {filteredStrings.length === 0 ? (
            <div style={{ color: "var(--text-muted)", fontSize: 12 }}>
              {bi(
                "未匹配到可读 ASCII 字符串，可点击右上角「十六进制」查看原始字节。",
                'No printable ASCII strings matched — switch to "Hex" at top right to inspect raw bytes.',
              )}
            </div>
          ) : (
            <div className="card mono" style={{ fontSize: 12, lineHeight: 1.65 }}>
              {filteredStrings.map((s, idx) => (
                <div
                  key={idx}
                  style={{
                    padding: "3px 0",
                    borderBottom: "1px solid var(--border)",
                    wordBreak: "break-all",
                  }}
                >
                  {s}
                </div>
              ))}
            </div>
          )}
        </div>
      ) : (
        <div className="split-editors">
          <div className="editor-col">
            <CodeViewer value={data.hex_preview ?? bi("// 无十六进制数据", "// No hex data")} language="smali" />
          </div>
        </div>
      )}
    </div>
  );
}

/** resources.arsc 资源表检索与原地修改面板（内嵌于统一代码工作台） */
export function ArscPanel({
  resources,
  total,
  search,
  loading,
  stagedArsc,
  onStageArscPatch,
  onRevertArscPatch,
  onSearchChange,
  onToast,
}: {
  resources: ResourceEntry[];
  total: number;
  search: string;
  loading: boolean;
  stagedArsc?: Record<string, StagedArscPatch>;
  onStageArscPatch?: (key: string, patch: StagedArscPatch) => void;
  onRevertArscPatch?: (key: string) => void;
  onSearchChange: (q: string) => void;
  onToast: (msg: string) => void;
}) {
  const { bi } = useI18n();
  const [editingKey, setEditingKey] = useState<string | null>(null);
  const [draftValue, setDraftValue] = useState("");
  const stagedCount = stagedArsc ? Object.keys(stagedArsc).length : 0;

  const isPatchableType = (resType: string) =>
    ["string", "bool", "integer", "color", "dimen", "fraction"].includes(resType.toLowerCase());

  return (
    <div style={{ display: "flex", flexDirection: "column", flex: 1, minHeight: 0 }}>
      <div className="editor-toolbar">
        <Database size={14} color="var(--text-secondary)" />
        <span className="mono" style={{ fontWeight: 600 }}>
          {bi("resources.arsc（资源表）", "resources.arsc (Resource Table)")}
        </span>
        <span className="pill pill-ok">
          {bi(
            `显示 ${resources.length} / 共 ${total.toLocaleString()} 项`,
            `Showing ${resources.length} / ${total.toLocaleString()} entries`,
          )}
        </span>
        {stagedCount > 0 && (
          <span className="pill pill-warn">
            {bi(`已修改 ${stagedCount} 项 · 待重打包`, `${stagedCount} modified · Staged`)}
          </span>
        )}
        {loading && <Loader2 size={13} className="spin" />}
      </div>

      <div className="scroll-page">
        <div style={{ display: "flex", gap: 8, marginBottom: 12, alignItems: "center" }}>
          <input
            className="input"
            style={{ flex: 1 }}
            placeholder={bi(
              "检索 resources.arsc（支持 @资源名、0x7f... 或字符串取值；string/bool/integer/color 支持行内直接修改）…",
              "Search resources.arsc (@name, 0x7f…, or value; string/bool/integer/color editable inline)…",
            )}
            value={search}
            onChange={(e) => onSearchChange(e.target.value)}
          />
        </div>

        <table className="data-table">
          <thead>
            <tr>
              <th>{bi("资源 ID", "Resource ID")}</th>
              <th>{bi("资源名称", "Resource Name")}</th>
              <th>{bi("配置与取值", "Config & Value")}</th>
            </tr>
          </thead>
          <tbody>
            {resources.map((r) => {
              const canEdit = Boolean(onStageArscPatch) && isPatchableType(r.type_name);
              return (
                <tr key={r.canonical_id}>
                  <td className="mono">
                    <button
                      className="link-btn"
                      title={bi("点击复制资源 ID", "Click to copy resource ID")}
                      onClick={async () => {
                        await navigator.clipboard?.writeText(r.canonical_id);
                        onToast(bi(`已复制 ${r.canonical_id}`, `Copied ${r.canonical_id}`));
                      }}
                    >
                      {r.canonical_id}
                    </button>
                  </td>
                  <td className="mono">@{r.full_name}</td>
                  <td className="mono">
                    {r.values.map((v, i) => {
                      const patchKey = `${r.full_name}|${v.config}`;
                      const patched = stagedArsc?.[patchKey];
                      const isEditing = editingKey === patchKey;
                      return (
                        <div
                          key={i}
                          style={{
                            display: "flex",
                            alignItems: "center",
                            gap: 6,
                            flexWrap: "wrap",
                            padding: "2px 0",
                          }}
                        >
                          <span className="pill">{v.config}</span>
                          {isEditing ? (
                            <>
                              <input
                                className="input mono"
                                style={{ flex: 1, minWidth: 180, fontSize: 11.5, padding: "3px 7px" }}
                                value={draftValue}
                                autoFocus
                                onChange={(e) => setDraftValue(e.target.value)}
                                onKeyDown={(e) => {
                                  if (e.key === "Enter") {
                                    onStageArscPatch?.(patchKey, {
                                      resId: r.canonical_id,
                                      target: r.full_name,
                                      config: v.config,
                                      originalValue: v.display,
                                      newValue: draftValue,
                                    });
                                    setEditingKey(null);
                                    onToast(
                                      bi(
                                        `已暂存 @${r.full_name} 修改，点击顶部「重打包」生效`,
                                        `Staged edit for @${r.full_name} — click "Repack" above to apply`,
                                      ),
                                    );
                                  } else if (e.key === "Escape") {
                                    setEditingKey(null);
                                  }
                                }}
                              />
                              <button
                                type="button"
                                className="tree-mini-btn"
                                title={bi("保存至待打包补丁", "Save to staged patches")}
                                onClick={() => {
                                  onStageArscPatch?.(patchKey, {
                                    resId: r.canonical_id,
                                    target: r.full_name,
                                    config: v.config,
                                    originalValue: v.display,
                                    newValue: draftValue,
                                  });
                                  setEditingKey(null);
                                  onToast(
                                    bi(
                                      `已暂存 @${r.full_name} 修改，点击顶部「重打包」生效`,
                                      `Staged edit for @${r.full_name} — click "Repack" above to apply`,
                                    ),
                                  );
                                }}
                              >
                                <Check size={11} /> {bi("保存", "Save")}
                              </button>
                              <button
                                type="button"
                                className="tree-mini-btn"
                                onClick={() => setEditingKey(null)}
                              >
                                <X size={11} />
                              </button>
                            </>
                          ) : (
                            <>
                              <span style={patched ? { color: "var(--accent)", fontWeight: 600 } : undefined}>
                                {patched ? patched.newValue : v.display}
                              </span>
                              {patched && (
                                <span
                                  className="pill pill-warn"
                                  style={{ fontSize: 10 }}
                                  title={bi(`原始值：${patched.originalValue}`, `Original: ${patched.originalValue}`)}
                                >
                                  {bi("已改", "Edited")}
                                </span>
                              )}
                              {canEdit && (
                                <button
                                  type="button"
                                  className="tree-mini-btn"
                                  style={{ marginLeft: "auto", fontSize: 10.5 }}
                                  onClick={() => {
                                    setEditingKey(patchKey);
                                    setDraftValue(patched ? patched.newValue : v.display);
                                  }}
                                >
                                  <Pencil size={10} /> {bi("修改", "Edit")}
                                </button>
                              )}
                              {patched && onRevertArscPatch && (
                                <button
                                  type="button"
                                  className="tree-mini-btn"
                                  style={{ fontSize: 10.5 }}
                                  onClick={() => onRevertArscPatch(patchKey)}
                                  title={bi("还原原始值", "Revert to original value")}
                                >
                                  <RotateCcw size={10} />
                                </button>
                              )}
                            </>
                          )}
                        </div>
                      );
                    })}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export { NativeInspectorPanel } from "./NativeInspectorPanel";

/** APK 签名方案与 X.509 证书链面板（内嵌于统一代码工作台） */
export function SignaturePanel({
  signatures,
  onToast,
}: {
  signatures: SignatureReport | null;
  onToast: (msg: string) => void;
}) {
  const { bi } = useI18n();
  return (
    <div style={{ display: "flex", flexDirection: "column", flex: 1, minHeight: 0 }}>
      <div className="editor-toolbar">
        <ShieldCheck size={14} color="var(--text-secondary)" />
        <span style={{ fontWeight: 600 }}>
          {bi("APK 签名方案与 X.509 证书链", "APK Signature Schemes & X.509 Certificates")}
        </span>
        <span
          className={`pill ${
            signatures?.content_digest_verified === true
              ? "pill-ok"
              : signatures?.content_digest_verified === false
                ? "pill-err"
                : "pill-warn"
          }`}
        >
          {signatures?.schemes_present.length
            ? `${signatures.schemes_present.join(" / ")}${
                signatures.content_digest_verified === true
                  ? bi(" · 摘要校验通过", " · Digest OK")
                  : signatures.content_digest_verified === false
                    ? bi(" · 摘要校验异常", " · Digest Mismatch")
                    : ""
              }${
                signatures.crypto_signature_verified === true
                  ? bi(" · RSA/ECDSA 公钥验签通过", " · RSA/ECDSA Verified")
                  : signatures.crypto_signature_verified === false
                    ? bi(" · RSA/ECDSA 验签失败", " · RSA/ECDSA Failed")
                    : ""
              }`
            : bi("未检测到签名", "No signature detected")}
        </span>
      </div>

      <div className="scroll-page">
        {!signatures || (signatures.signers.length === 0 && !signatures.v1.present) ? (
          <div className="card" style={{ color: "var(--text-muted)" }}>
            {bi("未检测到 v1 / v2 / v3 APK 签名信息。", "No v1 / v2 / v3 APK signature found.")}
          </div>
        ) : (
          <>
            {signatures.signers.map((s, idx) => (
              <div key={idx} className="card" style={{ marginBottom: 14 }}>
                <h3 className="section-title">
                  <span>
                    {bi("签名方案", "Scheme")} <span className="mono">{s.scheme}</span>
                  </span>
                  <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                    <span
                      className={`pill ${
                        s.content_digest_verified === true
                          ? "pill-ok"
                          : s.content_digest_verified === false
                            ? "pill-err"
                            : "pill-warn"
                      }`}
                    >
                      {s.content_digest_verified === true
                        ? bi("1 MiB 分块摘要校验通过", "1 MiB Chunk Digest Verified")
                        : s.content_digest_verified === false
                          ? bi("摘要校验失败（文件可能被篡改）", "Digest Failed (file may be tampered)")
                          : bi("已解析证书", "Certificate Parsed")}
                    </span>
                    {s.crypto_signature_verified !== undefined && s.crypto_signature_verified !== null && (
                      <span
                        className={`pill ${
                          s.crypto_signature_verified ? "pill-ok" : "pill-err"
                        }`}
                      >
                        {s.crypto_signature_verified
                          ? bi("RSA/ECDSA 公钥验签通过", "RSA/ECDSA Signature Verified")
                          : bi("RSA/ECDSA 公钥验签失败", "RSA/ECDSA Signature Failed")}
                      </span>
                    )}
                  </div>
                </h3>
                <div className="mono" style={{ fontSize: 12, color: "var(--text-muted)", marginBottom: 10 }}>
                  {bi("摘要算法：", "Digest Algorithms: ")}
                  {s.digest_algorithms.join(", ") || "-"}
                </div>
                {s.certificates.map((cert) => (
                  <div
                    key={cert.sha256}
                    style={{
                      padding: 12,
                      borderRadius: 8,
                      background: "var(--bg)",
                      border: "1px solid var(--border)",
                      marginBottom: 8,
                    }}
                  >
                    <div style={{ display: "flex", justifyContent: "space-between", gap: 8, alignItems: "center" }}>
                      <div className="mono" style={{ fontSize: 12, fontWeight: 600 }}>
                        {cert.subject}
                      </div>
                      <button
                        className="btn"
                        onClick={async () => {
                          await navigator.clipboard?.writeText(cert.sha256);
                          onToast(bi("已复制证书 SHA-256 指纹", "Copied certificate SHA-256 fingerprint"));
                        }}
                      >
                        <Copy size={11} /> {bi("复制 SHA-256", "Copy SHA-256")}
                      </button>
                    </div>
                    <div className="mono" style={{ fontSize: 11.5, color: "var(--text-muted)", marginTop: 6, lineHeight: 1.7 }}>
                      <div>
                        {bi("颁发者 (Issuer)：", "Issuer: ")}
                        {cert.issuer}
                      </div>
                      <div>
                        {bi("SHA-256：", "SHA-256: ")}
                        {cert.sha256}
                      </div>
                      <div>
                        {bi("SHA-1：", "SHA-1: ")}
                        {cert.sha1}
                      </div>
                      <div>
                        {bi("签名算法：", "Signature Alg: ")}
                        {cert.signature_algorithm} · {bi("公钥：", "Public Key: ")}
                        {cert.public_key_algorithm} · {bi("序列号：", "Serial: ")}
                        {cert.serial_hex}
                      </div>
                      {(cert.not_before || cert.not_after) && (
                        <div>
                          {bi("有效期：", "Validity: ")}
                          {cert.not_before ?? "-"} {bi("至", "to")} {cert.not_after ?? "-"}
                        </div>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            ))}

            {signatures.v1.present && (
              <div className="card">
                <h3 className="section-title">
                  {bi("JAR v1 签名 (META-INF)", "JAR v1 Signature (META-INF)")}
                  <span className="pill">{signatures.v1.cert_blocks.join(", ")}</span>
                </h3>
                <div className="mono" style={{ fontSize: 11.5, color: "var(--text-muted)", marginBottom: 8 }}>
                  {bi("签名文件：", "Signature Files: ")}
                  {signatures.v1.sf_files.join(", ")}
                </div>
                {signatures.v1.certificates.map((cert) => (
                  <div
                    key={cert.sha256}
                    className="mono"
                    style={{ fontSize: 11.5, color: "var(--text-muted)", padding: "4px 0" }}
                  >
                    {bi("主体：", "Subject: ")}
                    {cert.subject} | {bi("SHA-256：", "SHA-256: ")}
                    {cert.sha256}
                  </div>
                ))}
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
}
