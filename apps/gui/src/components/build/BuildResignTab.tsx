import { useEffect, useState } from "react";
import { CheckCircle2, FolderOpen, Loader2, ShieldCheck } from "lucide-react";
import {
  feApi,
  isTauriRuntime,
  pickApkFileNative,
  pickSaveFileNative,
  revealPathNative,
} from "../../api/client";
import { useI18n } from "../../i18n";
import type { SignSummary } from "../../types";
import { FILE_MANAGER_LABEL, IS_MAC, IS_WINDOWS } from "../../utils/platform";
import {
  SignResultBox,
  SigningCredentialsCard,
  buildSigningFields,
  suggestOutputApk,
  type SigningFormState,
} from "./SigningCredentialsCard";

interface BuildResignTabProps {
  currentApkPath: string;
  signing: SigningFormState;
  onChangeSigning: (next: SigningFormState) => void;
  onOpenBuiltApk: (path: string) => void;
  onToast: (msg: string) => void;
}

export function BuildResignTab({
  currentApkPath,
  signing,
  onChangeSigning,
  onOpenBuiltApk,
  onToast,
}: BuildResignTabProps) {
  const { bi } = useI18n();
  const fileManagerEn = IS_MAC ? "Finder" : IS_WINDOWS ? "Explorer" : "File Manager";
  const native = isTauriRuntime();
  const [resignInApk, setResignInApk] = useState(currentApkPath);
  const [resignOutApk, setResignOutApk] = useState(suggestOutputApk(currentApkPath, "signed"));
  const [resignBusy, setResignBusy] = useState(false);
  const [resignErr, setResignErr] = useState<string | null>(null);
  const [resignResult, setResignResult] = useState<SignSummary | null>(null);

  useEffect(() => {
    if (!currentApkPath) return;
    setResignInApk(currentApkPath);
    setResignOutApk(suggestOutputApk(currentApkPath, "signed"));
  }, [currentApkPath]);

  const handleRunResign = async () => {
    if (!resignInApk.trim() || !resignOutApk.trim()) {
      setResignErr(bi("请填写输入 APK 与新的输出 APK 路径", "Please provide both input APK and new output APK paths"));
      return;
    }
    setResignBusy(true);
    setResignErr(null);
    setResignResult(null);
    try {
      const res = await feApi.buildResign({
        input_apk: resignInApk.trim(),
        output_apk: resignOutApk.trim(),
        ...buildSigningFields(signing),
      });
      setResignResult(res);
      onToast(bi(`重签名并通过自验：${res.output_path}`, `Resigned & self-verified: ${res.output_path}`));
    } catch (e) {
      setResignErr(String(e));
    } finally {
      setResignBusy(false);
    }
  };

  return (
    <div style={{ maxWidth: 920 }}>
      <div className="card" style={{ marginBottom: 14 }}>
        <div className="section-title" style={{ marginBottom: 10 }}>
          <span>
            {bi(
              "独立 APK 重签名 (zipalign + v1 JAR + v2 APK Sig Block 42)",
              "Standalone APK Resign (zipalign + v1 JAR + v2 APK Sig Block 42)",
            )}
          </span>
        </div>
        <div style={{ display: "grid", gap: 10 }}>
          <div>
            <div className="kpi-label" style={{ marginBottom: 4 }}>
              {bi("输入 APK（只读）", "Input APK (read-only)")}
            </div>
            <div style={{ display: "flex", gap: 8 }}>
              <input
                className="input mono"
                style={{ flex: 1 }}
                value={resignInApk}
                onChange={(e) => setResignInApk(e.target.value)}
                placeholder="/path/to/unsigned.apk"
              />
              {native && (
                <button
                  type="button"
                  className="btn"
                  onClick={async () => {
                    const p = await pickApkFileNative();
                    if (p) {
                      setResignInApk(p);
                      if (!resignOutApk) setResignOutApk(suggestOutputApk(p, "signed"));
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
              {bi("签名后新 APK 路径", "Signed Output APK Path")}
            </div>
            <div style={{ display: "flex", gap: 8 }}>
              <input
                className="input mono"
                style={{ flex: 1 }}
                value={resignOutApk}
                onChange={(e) => setResignOutApk(e.target.value)}
                placeholder="/path/to/signed.apk"
              />
              {native && (
                <button
                  type="button"
                  className="btn"
                  onClick={async () => {
                    const p = await pickSaveFileNative(
                      bi("保存重签名 APK", "Save Resigned APK"),
                      resignOutApk || "signed.apk",
                      "Android APK",
                      ["apk"],
                    );
                    if (p) setResignOutApk(p);
                  }}
                >
                  <FolderOpen size={13} /> {bi("另存为…", "Save As…")}
                </button>
              )}
            </div>
          </div>
        </div>
      </div>

      <SigningCredentialsCard value={signing} onChange={onChangeSigning} />

      {resignErr && (
        <div
          className="card"
          style={{
            marginBottom: 12,
            borderColor: "var(--err)",
            color: "var(--err)",
            fontSize: 12.5,
          }}
        >
          {resignErr}
        </div>
      )}

      <button
        type="button"
        className="btn btn-accent"
        style={{ padding: "8px 20px", fontSize: 13 }}
        disabled={resignBusy}
        onClick={() => void handleRunResign()}
      >
        {resignBusy ? <Loader2 size={14} className="spin" /> : <ShieldCheck size={14} />}
        {resignBusy ? bi("正在签名与校验…", "Signing & verifying…") : bi("执行非破坏性重签名", "Run Non-Destructive Resign")}
      </button>

      {resignResult && (
        <div className="card" style={{ marginTop: 14, borderColor: "var(--ok)" }}>
          <div className="section-title" style={{ marginBottom: 6 }}>
            <span style={{ display: "inline-flex", alignItems: "center", gap: 6, color: "var(--ok)" }}>
              <CheckCircle2 size={15} /> {bi("重签名完成", "Resigning Complete")}
            </span>
            <div style={{ display: "flex", gap: 8 }}>
              {native && (
                <button
                  type="button"
                  className="btn"
                  onClick={() => void revealPathNative(resignResult.output_path)}
                >
                  <FolderOpen size={12} /> {bi(`在${FILE_MANAGER_LABEL}中显示`, `Reveal in ${fileManagerEn}`)}
                </button>
              )}
              <button
                type="button"
                className="btn btn-accent"
                onClick={() => onOpenBuiltApk(resignResult.output_path)}
              >
                {bi("在 FE 中打开验证", "Open in FE to Verify")}
              </button>
            </div>
          </div>
          <SignResultBox summary={resignResult} />
        </div>
      )}
    </div>
  );
}
