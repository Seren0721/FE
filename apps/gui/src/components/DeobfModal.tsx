import { useEffect, useState } from "react";
import { FileUp, Loader2, Wand2 } from "lucide-react";
import { feApi, isTauriRuntime, pickMappingFileNative } from "../api/client";
import { useI18n } from "../i18n";
import type { DeobfSummary } from "../types";

interface DeobfModalProps {
  apkKey: string;
  mainPackage?: string | null;
  onCompleted: (summary: DeobfSummary) => void;
  onJumpClass: (className: string) => void;
}

export function DeobfModal({
  apkKey,
  mainPackage,
  onCompleted,
  onJumpClass,
}: DeobfModalProps) {
  const { bi } = useI18n();
  const [pkgFilter, setPkgFilter] = useState("");
  const [mappingPath, setMappingPath] = useState("");
  const [running, setRunning] = useState<"auto" | "mapping" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<DeobfSummary | null>(null);

  useEffect(() => {
    setPkgFilter("");
    setMappingPath("");
    setError(null);
    setResult(null);
  }, [apkKey]);

  const handleAutoDeobf = async () => {
    setRunning("auto");
    setError(null);
    try {
      const res = await feApi.deobfAuto(pkgFilter.trim() || null);
      setResult(res.data);
      onCompleted(res.data);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setRunning(null);
    }
  };

  const handleImportMapping = async (explicitPath?: string) => {
    let targetPath = explicitPath ?? mappingPath.trim();
    if (!targetPath && isTauriRuntime()) {
      const picked = await pickMappingFileNative();
      if (!picked) return;
      targetPath = picked;
      setMappingPath(picked);
    }
    if (!targetPath) {
      setError(bi("请选择或输入 ProGuard / R8 mapping.txt 文件路径", "Please select or enter a ProGuard / R8 mapping.txt file path"));
      return;
    }
    setRunning("mapping");
    setError(null);
    try {
      const res = await feApi.deobfMapping(targetPath);
      setResult(res.data);
      onCompleted(res.data);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setRunning(null);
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
          alignItems: "center",
          gap: 8,
          flexShrink: 0,
        }}
      >
        <Wand2 size={14} color="var(--accent)" />
        <span style={{ fontWeight: 600, fontSize: 13 }}>{bi("反混淆与符号还原", "Deobfuscation & Symbol Recovery")}</span>
        <span className="pill">{bi("非破坏性写入外部 annotations.db", "Non-destructive · saved to external annotations.db")}</span>
      </div>

      <div className="scroll-page" style={{ flex: 1, minHeight: 0 }}>
        {error && <div className="error-banner" style={{ borderRadius: 6, marginBottom: 14 }}>{error}</div>}

        <div className="two-col" style={{ gap: 14, marginBottom: 14 }}>
          <div className="card">
            <div style={{ fontWeight: 600, fontSize: 13.5, marginBottom: 6 }}>
              {bi("方式一：导入 ProGuard / R8 映射表 (mapping.txt)", "Method 1: Import ProGuard / R8 Mapping (mapping.txt)")}
            </div>
            <div style={{ fontSize: 12, color: "var(--text-muted)", lineHeight: 1.6, marginBottom: 12 }}>
              {bi(
                "批量解析混淆映射表中的类、方法与字段原名，单事务写入本地持久化数据库，所有反编译视图与源码导出自动生效。",
                "Parse original class, method, and field names in bulk and persist them in a single transaction. Takes effect across all decompiled views and source exports.",
              )}
            </div>
            <div style={{ display: "flex", gap: 8 }}>
              {isTauriRuntime() ? (
                <button
                  className="btn btn-primary"
                  onClick={() => void handleImportMapping()}
                  disabled={running !== null}
                >
                  {running === "mapping" ? (
                    <Loader2 size={13} className="spin" />
                  ) : (
                    <FileUp size={13} />
                  )}
                  {bi("选择 mapping.txt 并导入…", "Select mapping.txt & Import…")}
                </button>
              ) : (
                <>
                  <input
                    className="input"
                    style={{ flex: 1 }}
                    placeholder={bi("输入本地 mapping.txt 路径…", "Enter local mapping.txt path…")}
                    value={mappingPath}
                    onChange={(e) => setMappingPath(e.target.value)}
                  />
                  <button
                    className="btn btn-primary"
                    onClick={() => void handleImportMapping(mappingPath)}
                    disabled={running !== null}
                  >
                    {bi("导入映射", "Import Mapping")}
                  </button>
                </>
              )}
            </div>
          </div>

          <div className="card">
            <div style={{ fontWeight: 600, fontSize: 13.5, marginBottom: 6 }}>
              {bi("方式二：无映射表一键启发式智能反混淆", "Method 2: One-Click Heuristic Auto-Deobfuscation")}
            </div>
            <div style={{ fontSize: 12, color: "var(--text-muted)", lineHeight: 1.6, marginBottom: 12 }}>
              {bi(
                "即使没有 mapping.txt，FE 也可结合 DEX 的 SourceFile 调试属性与 Android 四大组件/父类继承角色，自动为短混淆名（如 a / b / o0O0）还原高可读类名。",
                "Even without mapping.txt, FE combines DEX SourceFile debug attributes, Android components, and superclass roles to recover readable names for short obfuscated classes (e.g. a / b / o0O0).",
              )}
            </div>
            <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
              <input
                className="input mono"
                style={{ flex: 1 }}
                placeholder={
                  mainPackage
                    ? bi(
                        `留空扫描全量 APK，或输入包名前缀如 ${mainPackage}`,
                        `Leave empty for full APK, or enter package prefix e.g. ${mainPackage}`,
                      )
                    : bi("留空表示扫描全量 APK", "Leave empty to scan full APK")
                }
                value={pkgFilter}
                onChange={(e) => setPkgFilter(e.target.value)}
              />
              <button
                className="btn btn-primary"
                onClick={() => void handleAutoDeobf()}
                disabled={running !== null}
              >
                {running === "auto" ? (
                  <Loader2 size={13} className="spin" />
                ) : (
                  <Wand2 size={13} />
                )}
                {bi("开始智能还原", "Run Auto-Deobf")}
              </button>
            </div>
            {mainPackage && (
              <div style={{ marginTop: 8, display: "flex", gap: 6, alignItems: "center" }}>
                <button
                  type="button"
                  className="tree-mini-btn"
                  onClick={() => setPkgFilter("")}
                >
                  {bi("全量 APK", "Full APK")}
                </button>
                <button
                  type="button"
                  className="tree-mini-btn"
                  onClick={() => setPkgFilter(mainPackage)}
                >
                  {bi(`仅限主包 (${mainPackage})`, `Main Package Only (${mainPackage})`)}
                </button>
              </div>
            )}
          </div>
        </div>

        {result && (
          <div className="card" style={{ borderColor: "var(--green-border)" }}>
            <h3 className="section-title">
              <span style={{ color: "var(--green)" }}>
                {bi(
                  `还原完成：类 ${result.classes_renamed} 个 · 方法 ${result.methods_renamed} 个 · 字段 ${result.fields_renamed} 个`,
                  `Recovery complete: ${result.classes_renamed} classes · ${result.methods_renamed} methods · ${result.fields_renamed} fields`,
                )}
              </span>
              <span className="pill pill-ok">
                {bi(`共写入 ${result.total_written} 条别名`, `${result.total_written} aliases written`)}
              </span>
            </h3>
            {result.sample_mappings.length > 0 && (
              <table className="data-table">
                <thead>
                  <tr>
                    <th>{bi("原混淆类名（点击跳转源码）", "Obfuscated Class (click to open)")}</th>
                    <th>{bi("还原后名称", "Recovered Name")}</th>
                  </tr>
                </thead>
                <tbody>
                  {result.sample_mappings.map(([obf, clean]) => (
                    <tr key={obf}>
                      <td className="mono" style={{ fontSize: 12 }}>
                        <button className="link-btn" onClick={() => onJumpClass(obf)}>
                          {obf}
                        </button>
                      </td>
                      <td className="mono" style={{ fontSize: 12, color: "var(--green)" }}>
                        {clean}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
