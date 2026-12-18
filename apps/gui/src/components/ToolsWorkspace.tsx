import {
  ArrowLeft,
  Bookmark,
  Cpu,
  FileText,
  GitFork,
  KeyRound,
  Wand2,
} from "lucide-react";
import { useI18n } from "../i18n";
import type { AnnotationEntry, DeobfSummary } from "../types";
import { modKey } from "../utils/platform";
import { DecoderModal } from "./DecoderModal";
import { DeobfModal } from "./DeobfModal";
import { Il2CppPanel } from "./Il2CppPanel";
import { NotesDrawer } from "./NotesDrawer";
import { StringsModal } from "./StringsModal";
import { TypeHierarchyModal } from "./TypeHierarchyModal";

export type ToolsSubTab = "strings" | "hierarchy" | "notes" | "decoder" | "deobf" | "il2cpp";

interface ToolsWorkspaceProps {
  visible: boolean;
  subTab: ToolsSubTab;
  onChangeSubTab: (tab: ToolsSubTab) => void;
  hasApk: boolean;
  apkKey: string;
  packageName?: string | null;
  annotations: AnnotationEntry[];
  hierarchyTarget: string;
  hierarchyNonce: number;
  decoderInitialText: string;
  decoderNonce: number;
  onBackToCode: () => void;
  onOpenClass: (className: string) => void;
  onSearchString: (value: string) => void;
  onDecodeString: (value: string) => void;
  onJumpAnnotation: (canonicalId: string) => void;
  onDeleteAnnotation: (entry: AnnotationEntry) => Promise<void>;
  onRefreshAnnotations: () => Promise<void>;
  onDeobfCompleted: (summary: DeobfSummary) => void;
  onToast: (msg: string) => void;
}

export function ToolsWorkspace({
  visible,
  subTab,
  onChangeSubTab,
  hasApk,
  apkKey,
  packageName,
  annotations,
  hierarchyTarget,
  hierarchyNonce,
  decoderInitialText,
  decoderNonce,
  onBackToCode,
  onOpenClass,
  onSearchString,
  onDecodeString,
  onJumpAnnotation,
  onDeleteAnnotation,
  onRefreshAnnotations,
  onDeobfCompleted,
  onToast,
}: ToolsWorkspaceProps) {
  const { bi } = useI18n();
  const effectiveSubTab: ToolsSubTab = hasApk ? subTab : "decoder";

  const tabs: {
    id: ToolsSubTab;
    label: string;
    shortcut?: string;
    requiresApk: boolean;
    icon: React.ReactNode;
  }[] = [
    {
      id: "strings",
      label: bi("字符串池", "String Pool"),
      shortcut: "S",
      requiresApk: true,
      icon: <FileText size={13} />,
    },
    {
      id: "hierarchy",
      label: bi("类继承树", "Type Hierarchy"),
      shortcut: "H",
      requiresApk: true,
      icon: <GitFork size={13} />,
    },
    {
      id: "notes",
      label: bi(`笔记与书签 (${annotations.length})`, `Notes & Bookmarks (${annotations.length})`),
      requiresApk: true,
      icon: <Bookmark size={13} />,
    },
    {
      id: "decoder",
      label: bi("加解密", "Decoder"),
      shortcut: "D",
      requiresApk: false,
      icon: <KeyRound size={13} />,
    },
    {
      id: "deobf",
      label: bi("反混淆", "Deobfuscate"),
      requiresApk: true,
      icon: <Wand2 size={13} />,
    },
    {
      id: "il2cpp",
      label: "Unity IL2CPP",
      requiresApk: true,
      icon: <Cpu size={13} />,
    },
  ];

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
      {/* Unified Tools Sub-page Header */}
      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          gap: 10,
          padding: "8px 16px",
          background: "var(--bg-chrome)",
          borderBottom: "1px solid var(--border)",
          flexShrink: 0,
          flexWrap: "wrap",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
          {tabs.map((t) => {
            const disabled = t.requiresApk && !hasApk;
            const active = effectiveSubTab === t.id;
            return (
              <button
                key={t.id}
                className={`nav-tab ${active ? "active" : ""}`}
                disabled={disabled}
                onClick={() => onChangeSubTab(t.id)}
                title={disabled ? bi("请先打开 APK 安装包", "Open an APK package first") : t.label}
              >
                {t.icon}
                <span>{t.label}</span>
                {t.shortcut && (
                  <kbd
                    className="kbd-key"
                    style={{ fontSize: 9.5, padding: "0 4px", marginLeft: 2, opacity: 0.75 }}
                  >
                    {t.shortcut}
                  </kbd>
                )}
              </button>
            );
          })}
        </div>

        <button
          className="btn"
          onClick={onBackToCode}
          title={
            hasApk
              ? bi(`返回代码工作台 (${modKey("2")})`, `Back to Code Workbench (${modKey("2")})`)
              : bi("返回首页", "Back to Home")
          }
        >
          <ArrowLeft size={12} /> {hasApk ? bi("返回代码", "Back to Code") : bi("返回首页", "Back to Home")}
        </button>
      </div>

      {/* Sub-pages (kept mounted to preserve filter/cipher/hierarchy/deobf state across switches) */}
      <div
        style={{
          display: effectiveSubTab === "strings" ? "flex" : "none",
          flexDirection: "column",
          flex: 1,
          minHeight: 0,
          overflow: "hidden",
        }}
      >
        {hasApk && (
          <StringsModal
            active={visible && effectiveSubTab === "strings"}
            apkKey={apkKey}
            onSearchString={onSearchString}
            onDecodeString={onDecodeString}
            onOpenClass={onOpenClass}
            onToast={onToast}
          />
        )}
      </div>

      <div
        style={{
          display: effectiveSubTab === "hierarchy" ? "flex" : "none",
          flexDirection: "column",
          flex: 1,
          minHeight: 0,
          overflow: "hidden",
        }}
      >
        {hasApk && (
          <TypeHierarchyModal
            apkKey={apkKey}
            initialClass={hierarchyTarget}
            requestNonce={hierarchyNonce}
            onOpenClass={onOpenClass}
          />
        )}
      </div>

      <div
        style={{
          display: effectiveSubTab === "notes" ? "flex" : "none",
          flexDirection: "column",
          flex: 1,
          minHeight: 0,
          overflow: "hidden",
        }}
      >
        {hasApk && (
          <NotesDrawer
            packageName={packageName}
            annotations={annotations}
            onJump={onJumpAnnotation}
            onDelete={onDeleteAnnotation}
            onRefresh={onRefreshAnnotations}
            onToast={onToast}
          />
        )}
      </div>

      <div
        style={{
          display: effectiveSubTab === "decoder" ? "flex" : "none",
          flexDirection: "column",
          flex: 1,
          minHeight: 0,
          overflow: "hidden",
        }}
      >
        <DecoderModal
          active={visible && effectiveSubTab === "decoder"}
          initialText={decoderInitialText}
          requestNonce={decoderNonce}
          onToast={onToast}
        />
      </div>

      <div
        style={{
          display: effectiveSubTab === "deobf" ? "flex" : "none",
          flexDirection: "column",
          flex: 1,
          minHeight: 0,
          overflow: "hidden",
        }}
      >
        {hasApk && (
          <DeobfModal
            apkKey={apkKey}
            mainPackage={packageName}
            onCompleted={onDeobfCompleted}
            onJumpClass={onOpenClass}
          />
        )}
      </div>

      <div
        style={{
          display: effectiveSubTab === "il2cpp" ? "flex" : "none",
          flexDirection: "column",
          flex: 1,
          minHeight: 0,
          overflow: "hidden",
        }}
      >
        {hasApk && (
          <Il2CppPanel
            active={visible && effectiveSubTab === "il2cpp"}
            apkKey={apkKey}
            onDecodeString={onDecodeString}
            onToast={onToast}
          />
        )}
      </div>
    </div>
  );
}
