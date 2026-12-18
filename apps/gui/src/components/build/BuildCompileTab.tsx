import { useState } from "react";
import { Code2, FileCode2, Loader2 } from "lucide-react";
import {
  feApi,
  isTauriRuntime,
  pickFileNative,
  pickSaveFileNative,
} from "../../api/client";
import { useI18n } from "../../i18n";
import type { SmaliAssembleResult, XmlCompileResult } from "../../types";
import { formatBuildBytes } from "./SigningCredentialsCard";

interface BuildCompileTabProps {
  currentApkPath: string;
  onToast: (msg: string) => void;
}

export function BuildCompileTab({ currentApkPath, onToast }: BuildCompileTabProps) {
  const { bi } = useI18n();
  const native = isTauriRuntime();

  const [smaliInputPath, setSmaliInputPath] = useState("");
  const [smaliEditorText, setSmaliEditorText] = useState("");
  const [smaliOutDex, setSmaliOutDex] = useState("");
  const [smaliBusy, setSmaliBusy] = useState(false);
  const [smaliErr, setSmaliErr] = useState<string | null>(null);
  const [smaliResult, setSmaliResult] = useState<SmaliAssembleResult | null>(null);

  const [xmlInputPath, setXmlInputPath] = useState("");
  const [xmlEditorText, setXmlEditorText] = useState("");
  const [xmlOutPath, setXmlOutPath] = useState("");
  const [xmlUseCurrentArsc, setXmlUseCurrentArsc] = useState(true);
  const [xmlBusy, setXmlBusy] = useState(false);
  const [xmlErr, setXmlErr] = useState<string | null>(null);
  const [xmlResult, setXmlResult] = useState<XmlCompileResult | null>(null);

  const handleRunSmaliAsm = async () => {
    if (!smaliOutDex.trim()) {
      setSmaliErr(bi("请指定输出 .dex 文件路径", "Please specify an output .dex file path"));
      return;
    }
    setSmaliBusy(true);
    setSmaliErr(null);
    setSmaliResult(null);
    try {
      const res = await feApi.buildSmaliAsm({
        input_path: smaliEditorText.trim() ? null : smaliInputPath.trim() || null,
        smali_text: smaliEditorText.trim() ? smaliEditorText : null,
        output_dex: smaliOutDex.trim(),
      });
      setSmaliResult(res);
      onToast(
        bi(
          `Smali 汇编完成：${res.class_descriptors.length} 个类`,
          `Smali assembled: ${res.class_descriptors.length} classes`,
        ),
      );
    } catch (e) {
      setSmaliErr(String(e));
    } finally {
      setSmaliBusy(false);
    }
  };

  const handleRunXmlCompile = async () => {
    if (!xmlOutPath.trim()) {
      setXmlErr(bi("请指定输出二进制 AXML 文件路径", "Please specify an output binary AXML file path"));
      return;
    }
    setXmlBusy(true);
    setXmlErr(null);
    setXmlResult(null);
    try {
      const res = await feApi.buildXmlCompile({
        input_path: xmlEditorText.trim() ? null : xmlInputPath.trim() || null,
        xml_text: xmlEditorText.trim() ? xmlEditorText : null,
        output_axml: xmlOutPath.trim(),
        context_apk: xmlUseCurrentArsc && currentApkPath ? currentApkPath : null,
      });
      setXmlResult(res);
      onToast(
        bi(
          `二进制 AXML 编译完成 (${res.output_bytes} B)`,
          `Binary AXML compiled (${res.output_bytes} B)`,
        ),
      );
    } catch (e) {
      setXmlErr(String(e));
    } finally {
      setXmlBusy(false);
    }
  };

  return (
    <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 14, maxWidth: 1180 }}>
      {/* Smali Assembler */}
      <div className="card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
        <div className="section-title">
          <span>{bi("纯 Rust Smali → DEX 035 汇编器", "Pure Rust Smali → DEX 035 Assembler")}</span>
          <span className="pill">{bi("替代 smali", "replaces smali")}</span>
        </div>
        <div style={{ display: "flex", gap: 8 }}>
          <input
            className="input mono"
            style={{ flex: 1 }}
            value={smaliInputPath}
            onChange={(e) => setSmaliInputPath(e.target.value)}
            placeholder={bi(
              ".smali 文件或目录（留空则汇编下方文本框）",
              ".smali file or directory (leave empty to assemble editor below)",
            )}
          />
          {native && (
            <button
              type="button"
              className="btn"
              onClick={async () => {
                const p = await pickFileNative(bi("选择 .smali 文件", "Select .smali File"), "Smali", ["smali"]);
                if (p) setSmaliInputPath(p);
              }}
            >
              {bi("选文件…", "Browse…")}
            </button>
          )}
        </div>
        <textarea
          className="input mono"
          rows={10}
          style={{ width: "100%", resize: "vertical", fontSize: 11.5, lineHeight: 1.5 }}
          value={smaliEditorText}
          onChange={(e) => setSmaliEditorText(e.target.value)}
          placeholder=".class public final Lcom/example/Demo;&#10;.super Ljava/lang/Object;&#10;..."
        />
        <div style={{ display: "flex", gap: 8 }}>
          <input
            className="input mono"
            style={{ flex: 1 }}
            value={smaliOutDex}
            onChange={(e) => setSmaliOutDex(e.target.value)}
            placeholder={bi("输出 DEX 路径 (如 /tmp/classes_patch.dex)", "Output DEX path (e.g. /tmp/classes_patch.dex)")}
          />
          {native && (
            <button
              type="button"
              className="btn"
              onClick={async () => {
                const p = await pickSaveFileNative(
                  bi("保存输出 DEX", "Save Output DEX"),
                  "classes_patch.dex",
                  "DEX",
                  ["dex"],
                );
                if (p) setSmaliOutDex(p);
              }}
            >
              {bi("另存为…", "Save As…")}
            </button>
          )}
        </div>
        {smaliErr && <div style={{ color: "var(--err)", fontSize: 12 }}>{smaliErr}</div>}
        <button
          type="button"
          className="btn btn-accent"
          style={{ alignSelf: "flex-start" }}
          disabled={smaliBusy}
          onClick={() => void handleRunSmaliAsm()}
        >
          {smaliBusy ? <Loader2 size={13} className="spin" /> : <Code2 size={13} />}
          {bi("汇编为 DEX 035", "Assemble to DEX 035")}
        </button>
        {smaliResult && (
          <div className="mono" style={{ fontSize: 11.5, color: "var(--ok)", lineHeight: 1.6 }}>
            {bi(
              `✓ 输出 ${smaliResult.output_path} (${formatBuildBytes(smaliResult.output_bytes)}) · 类：${smaliResult.class_descriptors.join(", ")} · 方法 ${smaliResult.method_count} / 字段 ${smaliResult.field_count}`,
              `✓ Output ${smaliResult.output_path} (${formatBuildBytes(smaliResult.output_bytes)}) · Classes: ${smaliResult.class_descriptors.join(", ")} · ${smaliResult.method_count} methods / ${smaliResult.field_count} fields`,
            )}
          </div>
        )}
      </div>

      {/* Binary AXML Compiler */}
      <div className="card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
        <div className="section-title">
          <span>{bi("纯 Rust 明文 XML → 二进制 AXML 编译器", "Pure Rust Plain XML → Binary AXML Compiler")}</span>
          <span className="pill">{bi("替代 aapt2", "replaces aapt2")}</span>
        </div>
        <div style={{ display: "flex", gap: 8 }}>
          <input
            className="input mono"
            style={{ flex: 1 }}
            value={xmlInputPath}
            onChange={(e) => setXmlInputPath(e.target.value)}
            placeholder={bi(
              "明文 Android XML 文件路径（留空则编译下方文本框）",
              "Plain Android XML file path (leave empty to compile editor below)",
            )}
          />
          {native && (
            <button
              type="button"
              className="btn"
              onClick={async () => {
                const p = await pickFileNative(bi("选择明文 Android XML", "Select Plain Android XML"), "XML", ["xml"]);
                if (p) setXmlInputPath(p);
              }}
            >
              {bi("选文件…", "Browse…")}
            </button>
          )}
        </div>
        <textarea
          className="input mono"
          rows={10}
          style={{ width: "100%", resize: "vertical", fontSize: 11.5, lineHeight: 1.5 }}
          value={xmlEditorText}
          onChange={(e) => setXmlEditorText(e.target.value)}
          placeholder={'<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example">\n    ...\n</manifest>'}
        />
        <label style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: 12 }}>
          <input
            type="checkbox"
            checked={xmlUseCurrentArsc}
            onChange={(e) => setXmlUseCurrentArsc(e.target.checked)}
            disabled={!currentApkPath}
          />
          {bi(
            "借用当前已打开 APK 的 resources.arsc 自动解析 @string/@drawable 符号引用",
            "Use resources.arsc from the open APK to resolve @string/@drawable references",
          )}
        </label>
        <div style={{ display: "flex", gap: 8 }}>
          <input
            className="input mono"
            style={{ flex: 1 }}
            value={xmlOutPath}
            onChange={(e) => setXmlOutPath(e.target.value)}
            placeholder={bi("输出二进制 AXML 路径 (如 /tmp/AndroidManifest.xml)", "Output binary AXML path (e.g. /tmp/AndroidManifest.xml)")}
          />
          {native && (
            <button
              type="button"
              className="btn"
              onClick={async () => {
                const p = await pickSaveFileNative(
                  bi("保存输出二进制 AXML", "Save Binary AXML"),
                  "AndroidManifest.xml",
                  "Binary XML",
                  ["xml"],
                );
                if (p) setXmlOutPath(p);
              }}
            >
              {bi("另存为…", "Save As…")}
            </button>
          )}
        </div>
        {xmlErr && <div style={{ color: "var(--err)", fontSize: 12 }}>{xmlErr}</div>}
        <button
          type="button"
          className="btn btn-accent"
          style={{ alignSelf: "flex-start" }}
          disabled={xmlBusy}
          onClick={() => void handleRunXmlCompile()}
        >
          {xmlBusy ? <Loader2 size={13} className="spin" /> : <FileCode2 size={13} />}
          {bi("编译为二进制 AXML", "Compile to Binary AXML")}
        </button>
        {xmlResult && (
          <div className="mono" style={{ fontSize: 11.5, color: "var(--ok)", lineHeight: 1.6 }}>
            {bi(
              `✓ 输出 ${xmlResult.output_path} (${formatBuildBytes(xmlResult.output_bytes)}) · ARSC 符号解析：${xmlResult.resolved_with_arsc ? "已启用" : "未启用"}`,
              `✓ Output ${xmlResult.output_path} (${formatBuildBytes(xmlResult.output_bytes)}) · ARSC resolution: ${xmlResult.resolved_with_arsc ? "Enabled" : "Disabled"}`,
            )}
          </div>
        )}
      </div>
    </div>
  );
}
