import { useState } from "react";
import { Code2, Hammer, PackageCheck, ShieldCheck } from "lucide-react";
import { useI18n } from "../i18n";
import type { StagedPatchSet } from "../types";
import { BuildCompileTab } from "./build/BuildCompileTab";
import { BuildRepackTab } from "./build/BuildRepackTab";
import { BuildResignTab } from "./build/BuildResignTab";
import {
  INITIAL_SIGNING_STATE,
  type SigningFormState,
} from "./build/SigningCredentialsCard";

export type BuildSubTab = "repack" | "resign" | "compile";

interface BuildWorkspaceProps {
  visible: boolean;
  currentApkPath: string;
  currentClassName: string | null;
  currentClassSmali: string;
  stagedPatches?: StagedPatchSet;
  onJumpClass?: (className: string) => void;
  onJumpFile?: (path: string) => void;
  onRevertSmali?: (className: string) => void;
  onRevertText?: (path: string) => void;
  onRevertArsc?: (key: string) => void;
  onClearAllStaged?: () => void;
  onOpenBuiltApk: (path: string) => void;
  onToast: (msg: string) => void;
}

export function BuildWorkspace({
  visible,
  currentApkPath,
  currentClassName,
  currentClassSmali,
  stagedPatches,
  onJumpClass,
  onJumpFile,
  onRevertSmali,
  onRevertText,
  onRevertArsc,
  onClearAllStaged,
  onOpenBuiltApk,
  onToast,
}: BuildWorkspaceProps) {
  const { bi } = useI18n();
  const [subTab, setSubTab] = useState<BuildSubTab>("repack");
  const [signing, setSigning] = useState<SigningFormState>(INITIAL_SIGNING_STATE);

  return (
    <div
      style={{
        display: visible ? "flex" : "none",
        flexDirection: "column",
        flex: 1,
        minHeight: 0,
        overflow: "hidden",
      }}
    >
      {/* Top Sub-Tab Bar */}
      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          gap: 12,
          padding: "8px 16px",
          borderBottom: "1px solid var(--border)",
          background: "var(--bg-elevated)",
          flexShrink: 0,
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          <Hammer size={15} color="var(--accent)" />
          <span style={{ fontSize: 13.5, fontWeight: 600 }}>
            {bi("改包与签名工作台", "Repack & Signing Workbench")}
          </span>
          <span className="pill">
            {bi("纯 Rust · 非破坏性 · 零 JDK / SDK", "Pure Rust · Non-destructive · Zero JDK / SDK")}
          </span>
        </div>
        <div className="segmented">
          <button
            type="button"
            className={`seg-btn ${subTab === "repack" ? "active" : ""}`}
            onClick={() => setSubTab("repack")}
          >
            <PackageCheck size={13} /> {bi("重打包与补丁", "Repack & Patch")}
          </button>
          <button
            type="button"
            className={`seg-btn ${subTab === "resign" ? "active" : ""}`}
            onClick={() => setSubTab("resign")}
          >
            <ShieldCheck size={13} /> {bi("独立重签名", "Resign APK")}
          </button>
          <button
            type="button"
            className={`seg-btn ${subTab === "compile" ? "active" : ""}`}
            onClick={() => setSubTab("compile")}
          >
            <Code2 size={13} /> {bi("Smali / AXML 编译", "Smali / AXML Compile")}
          </button>
        </div>
      </div>

      <div className="scroll-page" style={{ flex: 1 }}>
        {subTab === "repack" && (
          <BuildRepackTab
            currentApkPath={currentApkPath}
            currentClassName={currentClassName}
            currentClassSmali={currentClassSmali}
            stagedPatches={stagedPatches}
            signing={signing}
            onChangeSigning={setSigning}
            onJumpClass={onJumpClass}
            onJumpFile={onJumpFile}
            onRevertSmali={onRevertSmali}
            onRevertText={onRevertText}
            onRevertArsc={onRevertArsc}
            onClearAllStaged={onClearAllStaged}
            onOpenBuiltApk={onOpenBuiltApk}
            onToast={onToast}
          />
        )}

        {subTab === "resign" && (
          <BuildResignTab
            currentApkPath={currentApkPath}
            signing={signing}
            onChangeSigning={setSigning}
            onOpenBuiltApk={onOpenBuiltApk}
            onToast={onToast}
          />
        )}

        {subTab === "compile" && (
          <BuildCompileTab currentApkPath={currentApkPath} onToast={onToast} />
        )}
      </div>
    </div>
  );
}
