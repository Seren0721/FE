import { useEffect, useState } from "react";
import {
  CheckCircle2,
  FileCode2,
  FolderOpen,
  Hammer,
  Loader2,
  Plus,
  Smartphone,
  Trash2,
} from "lucide-react";
import {
  feApi,
  isTauriRuntime,
  pickApkFileNative,
  pickDirectoryNative,
  pickSaveFileNative,
  revealPathNative,
} from "../../api/client";
import { useI18n } from "../../i18n";
import type { ArscPatchOp, RepackWorkflowResult, StagedPatchSet } from "../../types";
import { FILE_MANAGER_LABEL, IS_MAC, IS_WINDOWS } from "../../utils/platform";
import {
  SignResultBox,
  SigningCredentialsCard,
  buildSigningFields,
  formatBuildBytes,
  suggestOutputApk,
  type SigningFormState,
} from "./SigningCredentialsCard";

interface BuildRepackTabProps {
  currentApkPath: string;
  currentClassName: string | null;
  currentClassSmali: string;
  stagedPatches?: StagedPatchSet;
  signing: SigningFormState;
  onChangeSigning: (next: SigningFormState) => void;
  onJumpClass?: (className: string) => void;
  onJumpFile?: (path: string) => void;
  onRevertSmali?: (className: string) => void;
  onRevertText?: (path: string) => void;
  onRevertArsc?: (key: string) => void;
  onClearAllStaged?: () => void;
  onOpenBuiltApk: (path: string) => void;
  onToast: (msg: string) => void;
}

export function BuildRepackTab({
  currentApkPath,
  currentClassName,
  currentClassSmali,
  stagedPatches,
  signing,
  onChangeSigning,
  onJumpClass,
  onJumpFile,
  onRevertSmali,
  onRevertText,
  onRevertArsc,
  onClearAllStaged,
  onOpenBuiltApk,
  onToast,
}: BuildRepackTabProps) {
  const { bi } = useI18n();
  const fileManagerEn = IS_MAC ? "Finder" : IS_WINDOWS ? "Explorer" : "File Manager";
  const native = isTauriRuntime();
  const [repackBaseApk, setRepackBaseApk] = useState(currentApkPath);
  const [repackOutApk, setRepackOutApk] = useState(suggestOutputApk(currentApkPath, "patched"));
  const [overlayDir, setOverlayDir] = useState("");
  const [repackSign, setRepackSign] = useState(true);
  const [arscOps, setArscOps] = useState<ArscPatchOp[]>([]);
  const [newResTarget, setNewResTarget] = useState("string/app_name");
  const [newResValue, setNewResValue] = useState("");
  const [newResConfig, setNewResConfig] = useState("");
  const [inlineSmali, setInlineSmali] = useState("");
  const [repackBusy, setRepackBusy] = useState(false);
  const [repackErr, setRepackErr] = useState<string | null>(null);
  const [repackResult, setRepackResult] = useState<RepackWorkflowResult | null>(null);
  const [adbInstalling, setAdbInstalling] = useState(false);

  const handleAdbInstall = async (apkPath: string) => {
    setAdbInstalling(true);
    try {
      const res = await feApi.adbInstall(apkPath);
      if (res.success) {
        onToast(
          bi(
            `ADB 安装成功：${res.stdout || "Success"}`,
            `ADB install succeeded: ${res.stdout || "Success"}`,
          ),
        );
      } else {
        onToast(
          bi(
            `ADB 安装失败 (exit ${res.exit_code})：${res.stderr || res.stdout}`,
            `ADB install failed (exit ${res.exit_code}): ${res.stderr || res.stdout}`,
          ),
        );
      }
    } catch (e) {
      onToast(String(e));
    } finally {
      setAdbInstalling(false);
    }
  };

  useEffect(() => {
    if (!currentApkPath) return;
    setRepackBaseApk(currentApkPath);
    setRepackOutApk(suggestOutputApk(currentApkPath, "patched"));
  }, [currentApkPath]);

  const handleAddArscOp = () => {
    const t = newResTarget.trim();
    if (!t) return;
    setArscOps((prev) => [
      ...prev,
      {
        target: t,
        value: newResValue,
        config: newResConfig.trim() || null,
      },
    ]);
    setNewResValue("");
  };

  const handleRunRepack = async () => {
    if (!repackBaseApk.trim()) {
      setRepackErr(bi("请先选择基准 APK 路径", "Please select a base APK path first"));
      return;
    }
    if (!repackOutApk.trim()) {
      setRepackErr(
        bi(
          "请指定新的输出 APK 路径（FE 禁止原位覆盖源 APK）",
          "Please specify a new output APK path (FE never overwrites the source APK in place)",
        ),
      );
      return;
    }
    setRepackBusy(true);
    setRepackErr(null);
    setRepackResult(null);
    try {
      const stagedSmali = stagedPatches
        ? Object.values(stagedPatches.smaliClasses).map((s) => s.content)
        : [];
      const stagedText = stagedPatches
        ? Object.values(stagedPatches.textFiles).map((f) => ({ path: f.path, content: f.content }))
        : [];
      const stagedArsc: ArscPatchOp[] = stagedPatches
        ? Object.values(stagedPatches.arscEntries).map((a) => ({
            target: a.target,
            value: a.newValue,
            config: a.config && a.config !== "default" ? a.config : null,
          }))
        : [];
      const mergedSmali = inlineSmali.trim() ? [...stagedSmali, inlineSmali] : stagedSmali;
      const res = await feApi.buildRepack({
        base_apk: repackBaseApk.trim(),
        overlay_dir: overlayDir.trim() || null,
        output_apk: repackOutApk.trim(),
        sign: repackSign,
        ...buildSigningFields(signing),
        arsc_ops: [...stagedArsc, ...arscOps],
        smali_sources: mergedSmali,
        text_files: stagedText,
      });
      setRepackResult(res);
      onToast(
        bi(`非破坏性重打包完成：${res.output_path}`, `Non-destructive repack complete: ${res.output_path}`),
      );
    } catch (e) {
      setRepackErr(String(e));
    } finally {
      setRepackBusy(false);
    }
  };

  return (
          <div style={{ maxWidth: 980 }}>
            {stagedPatches &&
              (Object.keys(stagedPatches.smaliClasses).length > 0 ||
                Object.keys(stagedPatches.textFiles).length > 0 ||
                Object.keys(stagedPatches.arscEntries).length > 0) && (
                <div
                  className="card"
                  style={{
                    marginBottom: 14,
                    borderColor: "var(--accent-border)",
                  }}
                >
                  <div className="section-title" style={{ marginBottom: 8 }}>
                    <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                      <Hammer size={13} color="var(--accent)" />
                      {bi(
                        "来自「代码」页的原地修改（将自动合入本次重打包）",
                        "Staged edits from Code view (will be merged into this repack)",
                      )}
                    </span>
                    {onClearAllStaged && (
                      <button
                        type="button"
                        className="tree-mini-btn"
                        onClick={onClearAllStaged}
                      >
                        <Trash2 size={11} /> {bi("清空全部", "Clear All")}
                      </button>
                    )}
                  </div>
                  <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                    {Object.values(stagedPatches.smaliClasses).map((s) => (
                      <div
                        key={`bs-smali:${s.className}`}
                        style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 12 }}
                      >
                        <span className="pill pill-warn" style={{ fontSize: 10 }}>Smali</span>
                        <button
                          type="button"
                          className="link-btn mono"
                          onClick={() => onJumpClass?.(s.className)}
                        >
                          {s.className}
                        </button>
                        {onRevertSmali && (
                          <button
                            type="button"
                            className="tree-mini-btn"
                            style={{ marginLeft: "auto" }}
                            onClick={() => onRevertSmali(s.className)}
                          >
                            {bi("撤销", "Revert")}
                          </button>
                        )}
                      </div>
                    ))}
                    {Object.values(stagedPatches.textFiles).map((f) => (
                      <div
                        key={`bs-file:${f.path}`}
                        style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 12 }}
                      >
                        <span className="pill pill-warn" style={{ fontSize: 10 }}>
                          {f.path.endsWith(".xml") ? "XML→AXML" : bi("文件", "File")}
                        </span>
                        <button
                          type="button"
                          className="link-btn mono"
                          onClick={() => onJumpFile?.(f.path)}
                        >
                          {f.path}
                        </button>
                        {onRevertText && (
                          <button
                            type="button"
                            className="tree-mini-btn"
                            style={{ marginLeft: "auto" }}
                            onClick={() => onRevertText(f.path)}
                          >
                            {bi("撤销", "Revert")}
                          </button>
                        )}
                      </div>
                    ))}
                    {Object.entries(stagedPatches.arscEntries).map(([k, a]) => (
                      <div
                        key={`bs-arsc:${k}`}
                        style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 12 }}
                      >
                        <span className="pill pill-warn" style={{ fontSize: 10 }}>ARSC</span>
                        <span className="mono">
                          @{a.target} = &quot;{a.newValue}&quot;
                        </span>
                        {onRevertArsc && (
                          <button
                            type="button"
                            className="tree-mini-btn"
                            style={{ marginLeft: "auto" }}
                            onClick={() => onRevertArsc(k)}
                          >
                            {bi("撤销", "Revert")}
                          </button>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              )}

            {/* Input / Output / Overlay Paths */}
            <div className="card" style={{ marginBottom: 14 }}>
              <div className="section-title" style={{ marginBottom: 10 }}>
                <span>{bi("1. 基准 APK、覆盖目录与输出路径", "1. Base APK, Overlay Directory & Output Path")}</span>
                <span style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                  {bi("严格只读保护：绝不覆盖原 APK", "Strict read-only guard: never overwrites original APK")}
                </span>
              </div>
              <div style={{ display: "grid", gap: 10 }}>
                <div>
                  <div className="kpi-label" style={{ marginBottom: 4 }}>
                    {bi("基准 APK（只读）", "Base APK (read-only)")}
                  </div>
                  <div style={{ display: "flex", gap: 8 }}>
                    <input
                      className="input mono"
                      style={{ flex: 1 }}
                      value={repackBaseApk}
                      onChange={(e) => setRepackBaseApk(e.target.value)}
                      placeholder="/path/to/original.apk"
                    />
                    {native && (
                      <button
                        type="button"
                        className="btn"
                        onClick={async () => {
                          const p = await pickApkFileNative();
                          if (p) {
                            setRepackBaseApk(p);
                            if (!repackOutApk) setRepackOutApk(suggestOutputApk(p, "patched"));
                          }
                        }}
                      >
                        <FolderOpen size={13} /> {bi("选择 APK…", "Select APK…")}
                      </button>
                    )}
                  </div>
                </div>

                <div>
                  <div className="kpi-label" style={{ marginBottom: 4 }}>
                    {bi(
                      "覆盖目录 Overlay（可选：自动识别明文 Manifest/XML、res/values/*.xml、*.smali、assets、lib/*.so）",
                      "Overlay Directory (optional: auto-detects plain Manifest/XML, res/values/*.xml, *.smali, assets, lib/*.so)",
                    )}
                  </div>
                  <div style={{ display: "flex", gap: 8 }}>
                    <input
                      className="input mono"
                      style={{ flex: 1 }}
                      value={overlayDir}
                      onChange={(e) => setOverlayDir(e.target.value)}
                      placeholder={bi(
                        "留空则仅应用下方内联补丁或仅执行 zipalign + 重签名",
                        "Leave empty to apply only inline patches below or zipalign + resign",
                      )}
                    />
                    {native && (
                      <button
                        type="button"
                        className="btn"
                        onClick={async () => {
                          const d = await pickDirectoryNative(
                            bi("选择重打包覆盖目录 (Overlay)", "Select Repack Overlay Directory"),
                          );
                          if (d) setOverlayDir(d);
                        }}
                      >
                        <FolderOpen size={13} /> {bi("选目录…", "Browse…")}
                      </button>
                    )}
                  </div>
                </div>

                <div>
                  <div className="kpi-label" style={{ marginBottom: 4 }}>
                    {bi("输出新 APK 路径", "Output APK Path")}
                  </div>
                  <div style={{ display: "flex", gap: 8 }}>
                    <input
                      className="input mono"
                      style={{ flex: 1 }}
                      value={repackOutApk}
                      onChange={(e) => setRepackOutApk(e.target.value)}
                      placeholder="/path/to/app-patched.apk"
                    />
                    {native && (
                      <button
                        type="button"
                        className="btn"
                        onClick={async () => {
                          const p = await pickSaveFileNative(
                            bi("保存重打包输出 APK", "Save Repacked APK"),
                            repackOutApk || "patched.apk",
                            "Android APK",
                            ["apk"],
                          );
                          if (p) setRepackOutApk(p);
                        }}
                      >
                        <FolderOpen size={13} /> {bi("另存为…", "Save As…")}
                      </button>
                    )}
                  </div>
                </div>
              </div>
            </div>

            {/* Inline ARSC Resource Patching */}
            <div className="card" style={{ marginBottom: 14 }}>
              <div className="section-title" style={{ marginBottom: 8 }}>
                <span>
                  {bi(
                    "2. 内联无损修改 resources.arsc（可选，免建 values XML）",
                    "2. Inline Lossless resources.arsc Patching (optional, no values XML needed)",
                  )}
                </span>
                <span className="pill">{bi(`${arscOps.length} 项待补丁`, `${arscOps.length} pending`)}</span>
              </div>
              <div style={{ display: "grid", gridTemplateColumns: "1.3fr 1.6fr 0.8fr auto", gap: 8 }}>
                <input
                  className="input mono"
                  value={newResTarget}
                  onChange={(e) => setNewResTarget(e.target.value)}
                  placeholder={bi("string/app_name 或 bool/debug", "string/app_name or bool/debug")}
                />
                <input
                  className="input"
                  value={newResValue}
                  onChange={(e) => setNewResValue(e.target.value)}
                  placeholder={bi(
                    "新值（如：我的修改版 / false / 30000 / #ff00cc）",
                    "New value (e.g. MyPatchedApp / false / 30000 / #ff00cc)",
                  )}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") handleAddArscOp();
                  }}
                />
                <input
                  className="input mono"
                  value={newResConfig}
                  onChange={(e) => setNewResConfig(e.target.value)}
                  placeholder={bi("配置(可空,如zh-rCN)", "Config (optional, e.g. zh-rCN)")}
                />
                <button type="button" className="btn" onClick={handleAddArscOp}>
                  <Plus size={13} /> {bi("添加", "Add")}
                </button>
              </div>
              {arscOps.length > 0 && (
                <div style={{ marginTop: 10, display: "grid", gap: 6 }}>
                  {arscOps.map((op, idx) => (
                    <div
                      key={`${op.target}-${idx}`}
                      style={{
                        display: "flex",
                        alignItems: "center",
                        justifyContent: "space-between",
                        padding: "6px 10px",
                        borderRadius: 6,
                        border: "1px solid var(--border)",
                        background: "var(--bg)",
                        fontSize: 12,
                      }}
                    >
                      <span className="mono">
                        <strong style={{ color: "var(--accent-bright)" }}>{op.target}</strong>
                        {op.config && (
                          <span style={{ color: "var(--text-muted)" }}> [{op.config}]</span>
                        )}{" "}
                        = {JSON.stringify(op.value)}
                      </span>
                      <button
                        type="button"
                        className="btn"
                        style={{ padding: "2px 6px" }}
                        onClick={() => setArscOps((prev) => prev.filter((_, i) => i !== idx))}
                      >
                        <Trash2 size={12} />
                      </button>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* Inline Smali Patching */}
            <div className="card" style={{ marginBottom: 14 }}>
              <div className="section-title" style={{ marginBottom: 8 }}>
                <span>
                  {bi(
                    "3. 内联 Smali 类补丁（可选：自动汇编 DEX 035 并无损替换原类）",
                    "3. Inline Smali Class Patch (optional: assembles DEX 035 and replaces class losslessly)",
                  )}
                </span>
                {currentClassName && currentClassSmali && (
                  <button
                    type="button"
                    className="btn"
                    onClick={() => {
                      setInlineSmali(currentClassSmali);
                      onToast(
                        bi(
                          `已载入当前类 ${currentClassName} 的 Smali`,
                          `Loaded Smali for ${currentClassName}`,
                        ),
                      );
                    }}
                  >
                    <FileCode2 size={12} />{" "}
                    {bi(
                      `载入当前类 (${currentClassName.split(".").pop()}) Smali`,
                      `Load Current Class (${currentClassName.split(".").pop()}) Smali`,
                    )}
                  </button>
                )}
              </div>
              <textarea
                className="input mono"
                rows={7}
                style={{ width: "100%", resize: "vertical", fontSize: 11.5, lineHeight: 1.5 }}
                value={inlineSmali}
                onChange={(e) => setInlineSmali(e.target.value)}
                placeholder={bi(
                  "可选：直接粘贴修改后的 .smali 源码（兼容标准 baksmali 与 FE disasm 格式），留空则跳过…",
                  "Optional: paste modified .smali source (compatible with baksmali & FE disasm), leave empty to skip…",
                )}
              />
            </div>

            {/* Sign Toggle + Credentials */}
            <div style={{ marginBottom: 10 }}>
              <label
                style={{
                  display: "inline-flex",
                  alignItems: "center",
                  gap: 8,
                  fontSize: 12.5,
                  cursor: "pointer",
                  fontWeight: 600,
                }}
              >
                <input
                  type="checkbox"
                  checked={repackSign}
                  onChange={(e) => setRepackSign(e.target.checked)}
                />
                {bi(
                  "重打包后立即执行 zipalign + v1/v2 签名并密码学自验",
                  "Run zipalign + v1/v2 signing & cryptographic self-verification right after repacking",
                )}
              </label>
            </div>
            {repackSign && (
              <SigningCredentialsCard value={signing} onChange={onChangeSigning} />
            )}

            {repackErr && (
              <div
                className="card"
                style={{
                  marginBottom: 12,
                  borderColor: "var(--err)",
                  color: "var(--err)",
                  fontSize: 12.5,
                }}
              >
                {repackErr}
              </div>
            )}

            <div style={{ display: "flex", gap: 10, alignItems: "center", marginBottom: 16 }}>
              <button
                type="button"
                className="btn btn-accent"
                style={{ padding: "8px 20px", fontSize: 13 }}
                disabled={repackBusy}
                onClick={() => void handleRunRepack()}
              >
                {repackBusy ? <Loader2 size={14} className="spin" /> : <Hammer size={14} />}
                {repackBusy ? bi("正在重打包与签名…", "Repacking & signing…") : bi("开始非破坏性重打包", "Start Non-Destructive Repack")}
              </button>
            </div>

            {repackResult && (
              <div className="card" style={{ borderColor: "var(--ok)" }}>
                <div className="section-title" style={{ marginBottom: 8 }}>
                  <span style={{ display: "inline-flex", alignItems: "center", gap: 6, color: "var(--ok)" }}>
                    <CheckCircle2 size={15} /> {bi("重打包成功", "Repack Succeeded")}
                  </span>
                  <div style={{ display: "flex", gap: 8 }}>
                    {native && (
                      <button
                        type="button"
                        className="btn"
                        onClick={() => void revealPathNative(repackResult.output_path)}
                      >
                        <FolderOpen size={12} /> {bi(`在${FILE_MANAGER_LABEL}中显示`, `Reveal in ${fileManagerEn}`)}
                      </button>
                    )}
                    <button
                      type="button"
                      className="btn"
                      disabled={adbInstalling}
                      onClick={() => void handleAdbInstall(repackResult.output_path)}
                      title={bi(
                        "通过本机 Android SDK adb install -r 安装该调试/重打包 APK 到已连接设备",
                        "Install this repacked APK onto a connected device via local adb install -r",
                      )}
                    >
                      {adbInstalling ? <Loader2 size={12} className="spin" /> : <Smartphone size={12} />}
                      {adbInstalling ? bi("ADB 安装中…", "Installing via ADB…") : bi("ADB 安装到设备", "Install via ADB")}
                    </button>
                    <button
                      type="button"
                      className="btn btn-accent"
                      onClick={() => onOpenBuiltApk(repackResult.output_path)}
                    >
                      {bi("立即在 FE 中打开验证", "Open in FE to Verify")}
                    </button>
                  </div>
                </div>
                <div className="mono" style={{ fontSize: 12, color: "var(--text-secondary)", lineHeight: 1.7 }}>
                  <div>
                    {bi(
                      `输出文件：${repackResult.output_path} (${formatBuildBytes(repackResult.repack.output_bytes)})`,
                      `Output file: ${repackResult.output_path} (${formatBuildBytes(repackResult.repack.output_bytes)})`,
                    )}
                  </div>
                  <div>
                    {bi(
                      `ZIP 条目：${repackResult.repack.total_entries}（覆盖 ${repackResult.repack.overlaid_entries} · 新增 ${repackResult.repack.added_entries} · 清除旧签名 ${repackResult.repack.stripped_signature_entries} · zipalign 对齐 ${repackResult.repack.aligned_entries}）`,
                      `ZIP entries: ${repackResult.repack.total_entries} (overlaid ${repackResult.repack.overlaid_entries} · added ${repackResult.repack.added_entries} · stripped old sig ${repackResult.repack.stripped_signature_entries} · zipaligned ${repackResult.repack.aligned_entries})`,
                    )}
                  </div>
                  {repackResult.compiled_xml_files.length > 0 && (
                    <div>
                      {bi(
                        `自动编译二进制 AXML：${repackResult.compiled_xml_files.join(", ")}`,
                        `Auto-compiled binary AXML: ${repackResult.compiled_xml_files.join(", ")}`,
                      )}
                    </div>
                  )}
                  {repackResult.patched_arsc_entries.length > 0 && (
                    <div>
                      {bi("无损补丁 resources.arsc：", "Losslessly patched resources.arsc: ")}
                      {repackResult.patched_arsc_entries
                        .map((p) => `${p.full_name}[${p.config}]=${JSON.stringify(p.new_value)}`)
                        .join(" · ")}
                    </div>
                  )}
                  {repackResult.assembled_smali_classes.length > 0 && (
                    <div>
                      {bi(
                        `汇编 Smali 类：${repackResult.assembled_smali_classes.join(", ")}（DEX 变动：${repackResult.patched_dex_files.join(", ")}）`,
                        `Assembled Smali classes: ${repackResult.assembled_smali_classes.join(", ")} (DEX modified: ${repackResult.patched_dex_files.join(", ")})`,
                      )}
                    </div>
                  )}
                </div>
                {repackResult.sign && <SignResultBox summary={repackResult.sign} />}
              </div>
            )}
          </div>
  );
}
