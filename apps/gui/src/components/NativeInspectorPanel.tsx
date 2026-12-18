import { useEffect, useMemo, useRef, useState } from "react";
import { Code2, Copy, Cpu, GitBranch, KeyRound, Loader2, Terminal } from "lucide-react";
import { feApi } from "../api/client";
import { useI18n } from "../i18n";
import { CodeViewer } from "./CodeViewer";
import type { ElfMetadata, NativeFunctionDisasm, NativeFunctionsReport } from "../types";

/** 单个 Native .so 原生动态库分析与机器码逆向面板（内嵌于统一代码工作台） */
export function NativeInspectorPanel({
  member,
  metadata,
  strings,
  loading,
  onOpenClass,
}: {
  member: string;
  metadata: ElfMetadata | null;
  strings: { offset: number; value: string }[];
  loading: boolean;
  onOpenClass: (cls: string) => void;
}) {
  const { bi } = useI18n();
  const [strFilter, setStrFilter] = useState("");
  const [symFilter, setSymFilter] = useState("");
  const [funcFilter, setFuncFilter] = useState("");
  const [addrInput, setAddrInput] = useState("");
  const [activeSub, setActiveSub] = useState<"overview" | "disasm" | "symbols" | "strings">("overview");
  const [codeView, setCodeView] = useState<"pseudo_c" | "asm" | "cfg">("pseudo_c");
  const [useExternalDecomp, setUseExternalDecomp] = useState(false);

  const [funcsReport, setFuncsReport] = useState<NativeFunctionsReport | null>(null);
  const [funcsLoading, setFuncsLoading] = useState(false);
  const [selectedTarget, setSelectedTarget] = useState<string>("");
  const [disasmData, setDisasmData] = useState<NativeFunctionDisasm | null>(null);
  const [disasmLoading, setDisasmLoading] = useState(false);
  const [disasmError, setDisasmError] = useState<string | null>(null);
  const [scriptCopied, setScriptCopied] = useState<string | null>(null);
  const disasmReqRef = useRef(0);

  const copySyncScript = async (tool: "ida" | "ghidra") => {
    if (!member) return;
    try {
      const res = await feApi.nativeExportScript(member, tool);
      await navigator.clipboard.writeText(res.data.script);
      setScriptCopied(
        bi(
          `已复制 ${tool.toUpperCase()} 脚本（${res.data.dynamic_jni_count} JNI · ${res.data.crypto_constant_count} 加密常量）`,
          `Copied ${tool.toUpperCase()} script (${res.data.dynamic_jni_count} JNI · ${res.data.crypto_constant_count} crypto consts)`,
        ),
      );
      window.setTimeout(() => setScriptCopied(null), 2600);
    } catch {
      setScriptCopied(bi("脚本导出失败", "Failed to export script"));
      window.setTimeout(() => setScriptCopied(null), 2000);
    }
  };

  // 切换 .so 时自动流式加载函数表 + JNI_OnLoad RegisterNatives 动态绑定
  useEffect(() => {
    let cancelled = false;
    disasmReqRef.current += 1;
    setFuncsReport(null);
    setDisasmData(null);
    setDisasmError(null);
    setSelectedTarget("");
    setDisasmLoading(false);
    if (!member) return;
    setFuncsLoading(true);
    feApi
      .nativeFunctions(member)
      .then((res) => {
        if (!cancelled) setFuncsReport(res.data);
      })
      .catch(() => {
        if (!cancelled) setFuncsReport(null);
      })
      .finally(() => {
        if (!cancelled) setFuncsLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [member]);

  const loadNativeDisasm = async (target: string, extOverride?: boolean) => {
    const t = target.trim();
    if (!t || !member) return;
    const reqId = ++disasmReqRef.current;
    setActiveSub("disasm");
    setSelectedTarget(t);
    setDisasmLoading(true);
    setDisasmError(null);
    const ext = extOverride ?? useExternalDecomp;
    try {
      const res = await feApi.nativeDisasm(member, t, 512, ext);
      if (disasmReqRef.current !== reqId) return;
      setDisasmData(res.data);
    } catch (e) {
      if (disasmReqRef.current !== reqId) return;
      setDisasmData(null);
      setDisasmError(e instanceof Error ? e.message : String(e));
    } finally {
      if (disasmReqRef.current === reqId) {
        setDisasmLoading(false);
      }
    }
  };

  // 切到「反汇编 / 伪 C」标签页时，若尚未选定函数则自动加载首个 JNI/导出函数
  useEffect(() => {
    if (
      activeSub === "disasm" &&
      !selectedTarget &&
      funcsReport &&
      funcsReport.supported_disasm &&
      funcsReport.functions.length > 0
    ) {
      void loadNativeDisasm(funcsReport.functions[0].name);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activeSub, funcsReport]);

  const filteredStrings = useMemo(() => {
    const q = strFilter.trim().toLowerCase();
    if (!q) return strings;
    return strings.filter((s) => s.value.toLowerCase().includes(q));
  }, [strings, strFilter]);

  const filteredSymbols = useMemo(() => {
    const list = metadata?.exported_symbols ?? [];
    const q = symFilter.trim().toLowerCase();
    if (!q) return list;
    return list.filter((s) => s.name.toLowerCase().includes(q));
  }, [metadata?.exported_symbols, symFilter]);

  const filteredFunctions = useMemo(() => {
    const list = funcsReport?.functions ?? [];
    const q = funcFilter.trim().toLowerCase();
    if (!q) return list;
    return list.filter(
      (f) =>
        f.name.toLowerCase().includes(q) ||
        `0x${f.addr.toString(16)}`.includes(q) ||
        f.kind.includes(q),
    );
  }, [funcsReport?.functions, funcFilter]);

  const kindLabel = (kind: string) => {
    switch (kind) {
      case "jni_onload":
        return { text: "OnLoad", cls: "pill-ok" };
      case "jni_static":
        return { text: "Java_*", cls: "pill-ok" };
      case "jni_dynamic":
        return { text: bi("动态JNI", "Dynamic JNI"), cls: "pill-warn" };
      case "export":
        return { text: bi("导出", "Export"), cls: "" };
      default:
        return { text: bi("内部", "Local"), cls: "" };
    }
  };

  const dynCount = funcsReport?.dynamic_jni_bindings.length ?? 0;

  return (
    <div style={{ display: "flex", flexDirection: "column", flex: 1, minHeight: 0 }}>
      <div className="editor-toolbar">
        <Cpu size={14} color="var(--text-secondary)" />
        <span className="mono" style={{ fontWeight: 600 }}>
          {member}
        </span>
        {metadata && (
          <span className="pill pill-ok">
            {metadata.machine} · {metadata.bits}-bit
          </span>
        )}
        {metadata && (
          <div style={{ display: "flex", gap: 4, alignItems: "center" }}>
            <button
              className="btn btn-sm"
              title={bi(
                "复制 IDA Python 符号与加密常量同步脚本",
                "Copy IDA Python sync script (symbols & crypto constants)",
              )}
              onClick={() => void copySyncScript("ida")}
            >
              <Copy size={11} /> {bi("IDA 脚本", "IDA Script")}
            </button>
            <button
              className="btn btn-sm"
              title={bi(
                "复制 Ghidra Python 符号与加密常量同步脚本",
                "Copy Ghidra Python sync script (symbols & crypto constants)",
              )}
              onClick={() => void copySyncScript("ghidra")}
            >
              <Copy size={11} /> {bi("Ghidra 脚本", "Ghidra Script")}
            </button>
            {scriptCopied && (
              <span className="pill pill-accent" style={{ fontSize: 11 }}>
                {scriptCopied}
              </span>
            )}
          </div>
        )}
        <div style={{ display: "flex", gap: 4, marginLeft: "auto" }}>
          <button
            className={`nav-tab ${activeSub === "overview" ? "active" : ""}`}
            onClick={() => setActiveSub("overview")}
          >
            {bi("加固与 JNI", "Hardening & JNI")} ({(metadata?.jni_bindings.length ?? 0) + dynCount})
          </button>
          <button
            className={`nav-tab ${activeSub === "disasm" ? "active" : ""}`}
            onClick={() => setActiveSub("disasm")}
          >
            {bi("反汇编 / 伪 C", "Disasm / Pseudo-C")} ({funcsReport?.function_count ?? 0})
          </button>
          <button
            className={`nav-tab ${activeSub === "symbols" ? "active" : ""}`}
            onClick={() => setActiveSub("symbols")}
          >
            {bi("导出符号", "Exports")} ({metadata?.exported_symbols.length ?? 0})
          </button>
          <button
            className={`nav-tab ${activeSub === "strings" ? "active" : ""}`}
            onClick={() => setActiveSub("strings")}
          >
            {bi("可打印字符串", "Strings")} ({strings.length})
          </button>
        </div>
      </div>

      {loading ? (
        <div className="empty-state">
          <Loader2 size={22} color="var(--text-secondary)" className="spin" />
          <div>
            {bi(
              "正在流式解析 ELF 元数据、JNI 绑定与可打印字符串…",
              "Parsing ELF metadata, JNI bindings, and printable strings…",
            )}
          </div>
        </div>
      ) : !metadata ? (
        <div className="empty-state">
          {bi(
            "无法解析该 ELF 文件（可能已加壳或非标准 ELF 格式）。",
            "Unable to parse this ELF binary (possibly packed or non-standard ELF).",
          )}
        </div>
      ) : activeSub === "overview" ? (
        <div className="scroll-page">
          <div className="kpi-grid" style={{ marginBottom: 14 }}>
            <div className="card">
              <div className="kpi-label">{bi("目标架构 / 类型", "Architecture / Type")}</div>
              <div className="kpi-value" style={{ fontSize: 15 }}>
                {metadata.machine} ({metadata.bits}-bit)
              </div>
              <div className="mono" style={{ fontSize: 11, color: "var(--text-muted)", marginTop: 4 }}>
                {metadata.elf_type} {metadata.soname ? `· ${metadata.soname}` : ""}
              </div>
            </div>
            <div className="card">
              <div className="kpi-label">{bi("二进制安全加固", "Binary Hardening")}</div>
              <div style={{ display: "flex", gap: 5, flexWrap: "wrap", marginTop: 8 }}>
                <span className={`pill ${metadata.hardening.pie ? "pill-ok" : "pill-warn"}`}>
                  PIE: {metadata.hardening.pie ? bi("开启", "ON") : bi("关闭", "OFF")}
                </span>
                <span className={`pill ${metadata.hardening.nx ? "pill-ok" : "pill-warn"}`}>
                  NX: {metadata.hardening.nx ? bi("开启", "ON") : bi("关闭", "OFF")}
                </span>
                <span className="pill">RELRO: {metadata.hardening.relro}</span>
                <span className={`pill ${metadata.hardening.stack_canary ? "pill-ok" : "pill-warn"}`}>
                  Canary: {metadata.hardening.stack_canary ? bi("有", "YES") : bi("无", "NO")}
                </span>
              </div>
            </div>
            <div className="card">
              <div className="kpi-label">{bi("JNI 注册与机器码逆向", "JNI Bindings & Native RE")}</div>
              <div className="kpi-value" style={{ fontSize: 15 }}>
                {bi("静态", "Static")} {metadata.jni_bindings.length} · {bi("动态", "Dynamic")}{" "}
                {dynCount}
              </div>
              <div style={{ fontSize: 11, color: "var(--text-muted)", marginTop: 4, display: "flex", alignItems: "center", gap: 8 }}>
                <span>
                  {bi("JNI_OnLoad：", "JNI_OnLoad: ")}
                  {metadata.has_jni_onload ? bi("存在", "Present") : bi("未检测到", "Not found")}
                </span>
                {metadata.has_jni_onload && funcsReport?.supported_disasm && (
                  <button
                    className="link-btn"
                    style={{ fontSize: 11 }}
                    onClick={() => void loadNativeDisasm("JNI_OnLoad")}
                  >
                    {bi("查看 JNI_OnLoad 伪 C →", "Inspect JNI_OnLoad Pseudo-C →")}
                  </button>
                )}
              </div>
            </div>
          </div>

          {metadata.crypto_constants && metadata.crypto_constants.length > 0 && (
            <div className="card" style={{ marginBottom: 14 }}>
              <h3 className="section-title">
                <KeyRound size={14} style={{ verticalAlign: "middle", marginRight: 6 }} />
                {bi(
                  "加密算法常量 / S-Box 指纹（FindCrypt）",
                  "Crypto Constants / S-Box Fingerprints (FindCrypt)",
                )}
                <span className="pill pill-warn">
                  {bi(
                    `${metadata.crypto_constants.length} 处`,
                    `${metadata.crypto_constants.length} hits`,
                  )}
                </span>
              </h3>
              <table className="data-table">
                <thead>
                  <tr>
                    <th>{bi("算法", "Algorithm")}</th>
                    <th>{bi("常量表类型", "Constant Type")}</th>
                    <th>{bi("节区", "Section")}</th>
                    <th>{bi("虚拟地址 (VA)", "Virtual Addr (VA)")}</th>
                    <th>{bi("置信度", "Confidence")}</th>
                  </tr>
                </thead>
                <tbody>
                  {metadata.crypto_constants.map((c, idx) => (
                    <tr key={`${c.algorithm}-${c.vaddr}-${idx}`}>
                      <td>
                        <span className="pill pill-accent">{c.algorithm}</span>
                      </td>
                      <td style={{ fontSize: 12 }}>{c.kind}</td>
                      <td className="mono" style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                        {c.section}
                      </td>
                      <td className="mono" style={{ fontSize: 11.5 }}>
                        0x{c.vaddr.toString(16)}
                      </td>
                      <td>
                        <span className={`pill ${c.confidence === "high" ? "pill-ok" : ""}`}>
                          {c.confidence}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {dynCount > 0 && funcsReport && (
            <div className="card" style={{ marginBottom: 14 }}>
              <h3 className="section-title">
                {bi(
                  "动态 JNI 绑定（从 JNI_OnLoad / RegisterNatives 自动还原）",
                  "Dynamic JNI Bindings (recovered from JNI_OnLoad / RegisterNatives)",
                )}
                <span className="pill pill-warn">
                  {bi(`${dynCount} 项`, `${dynCount} bindings`)}
                </span>
              </h3>
              <table className="data-table">
                <thead>
                  <tr>
                    <th>{bi("Java 类与方法", "Java Class & Method")}</th>
                    <th>{bi("JNI 签名", "JNI Signature")}</th>
                    <th>{bi("Native 地址", "Native Addr")}</th>
                    <th>{bi("操作", "Action")}</th>
                  </tr>
                </thead>
                <tbody>
                  {funcsReport.dynamic_jni_bindings.map((b, i) => (
                    <tr key={`${b.fn_addr}-${b.method_name}-${i}`}>
                      <td>
                        <button className="link-btn" onClick={() => onOpenClass(b.class_name)}>
                          {b.class_name}#{b.method_name}
                        </button>
                      </td>
                      <td className="mono" style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                        {b.signature}
                      </td>
                      <td className="mono" style={{ fontSize: 11.5 }}>
                        0x{b.fn_addr.toString(16)}
                      </td>
                      <td>
                        <button
                          className="btn"
                          style={{ padding: "2px 8px", fontSize: 11 }}
                          onClick={() => void loadNativeDisasm(`0x${b.fn_addr.toString(16)}`)}
                        >
                          {bi("反汇编 / 伪 C", "Disasm / Pseudo-C")}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <div className="card" style={{ marginBottom: 14 }}>
            <h3 className="section-title">
              {bi(
                "JNI 静态绑定映射（点击跳转 Java 类或直接看伪 C）",
                "Static JNI Bindings (jump to Java class or open Pseudo-C)",
              )}
              <span className="pill">
                {bi(
                  `${metadata.jni_bindings.length} 项`,
                  `${metadata.jni_bindings.length} bindings`,
                )}
              </span>
            </h3>
            {metadata.jni_bindings.length === 0 ? (
              <div style={{ color: "var(--text-muted)", fontSize: 12 }}>
                {metadata.has_jni_onload
                  ? dynCount > 0
                    ? bi(
                        "该库通过 JNI_OnLoad RegisterNatives 动态注册，详见上方动态 JNI 绑定表。",
                        "Registered dynamically via JNI_OnLoad RegisterNatives — see the Dynamic JNI table above.",
                      )
                    : bi(
                        "该库包含 JNI_OnLoad，可点击右上「反汇编 / 伪 C」直接分析 JNI_OnLoad 注册逻辑。",
                        "This library exports JNI_OnLoad; switch to Disasm / Pseudo-C to analyze registration logic.",
                      )
                  : bi(
                      "未发现静态导出的 Java_* JNI 符号。",
                      "No statically exported Java_* JNI symbols found.",
                    )}
              </div>
            ) : (
              <table className="data-table">
                <thead>
                  <tr>
                    <th>{bi("Java 类与方法", "Java Class & Method")}</th>
                    <th>{bi("Native 导出符号", "Exported Symbol")}</th>
                    <th style={{ width: 110 }}>{bi("逆向", "Inspect")}</th>
                  </tr>
                </thead>
                <tbody>
                  {metadata.jni_bindings.map((j) => (
                    <tr key={j.symbol}>
                      <td>
                        <button className="link-btn" onClick={() => onOpenClass(j.class_name)}>
                          {j.class_name}#{j.method_name}
                        </button>
                      </td>
                      <td className="mono" style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                        {j.symbol}
                      </td>
                      <td>
                        <button
                          className="btn"
                          style={{ padding: "2px 8px", fontSize: 11 }}
                          onClick={() => void loadNativeDisasm(j.symbol)}
                        >
                          {bi("反汇编 / 伪 C", "Disasm / Pseudo-C")}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>

          <div className="card">
            <h3 className="section-title">
              {bi("依赖动态库 (DT_NEEDED)", "Shared Dependencies (DT_NEEDED)")}
              <span className="pill">
                {bi(`${metadata.needed_libs.length} 个`, `${metadata.needed_libs.length} libs`)}
              </span>
            </h3>
            <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
              {metadata.needed_libs.length === 0 ? (
                <span style={{ color: "var(--text-muted)", fontSize: 12 }}>
                  {bi("无外部依赖库。", "No external shared library dependencies.")}
                </span>
              ) : (
                metadata.needed_libs.map((dep) => (
                  <span key={dep} className="pill">
                    {dep}
                  </span>
                ))
              )}
            </div>
          </div>
        </div>
      ) : activeSub === "disasm" ? (
        <div style={{ display: "flex", flex: 1, minHeight: 0 }}>
          {/* 左侧函数索引栏 */}
          <div
            style={{
              width: 270,
              minWidth: 220,
              borderRight: "1px solid var(--border)",
              display: "flex",
              flexDirection: "column",
              background: "var(--bg-surface)",
            }}
          >
            <div style={{ padding: 8, borderBottom: "1px solid var(--border)", display: "flex", flexDirection: "column", gap: 6 }}>
              <input
                className="input"
                style={{ width: "100%", fontSize: 11.5 }}
                placeholder={bi("筛选函数名 / 0x地址…", "Filter function name or 0x addr…")}
                value={funcFilter}
                onChange={(e) => setFuncFilter(e.target.value)}
              />
              <form
                style={{ display: "flex", gap: 4 }}
                onSubmit={(e) => {
                  e.preventDefault();
                  if (addrInput.trim()) void loadNativeDisasm(addrInput.trim());
                }}
              >
                <input
                  className="input mono"
                  style={{ flex: 1, fontSize: 11 }}
                  placeholder={bi("跳转到 VA (如 0x1a40)", "Jump to VA (e.g. 0x1a40)")}
                  value={addrInput}
                  onChange={(e) => setAddrInput(e.target.value)}
                />
                <button type="submit" className="btn" style={{ padding: "3px 8px", fontSize: 11 }}>
                  {bi("跳", "Go")}
                </button>
              </form>
            </div>
            <div style={{ flex: 1, overflowY: "auto" }}>
              {funcsLoading ? (
                <div className="empty-state" style={{ padding: 20 }}>
                  <Loader2 size={16} className="spin" />
                  <div style={{ fontSize: 11 }}>
                    {bi("正在扫描函数与 RegisterNatives…", "Scanning functions and RegisterNatives…")}
                  </div>
                </div>
              ) : !funcsReport?.supported_disasm ? (
                <div style={{ padding: 14, fontSize: 12, color: "var(--text-muted)" }}>
                  {bi(
                    `当前架构（${funcsReport?.arch ?? metadata.machine}）暂不支持机器码反汇编（支持 arm64-v8a 与 armeabi-v7a）。`,
                    `Disassembly is not yet supported for ${funcsReport?.arch ?? metadata.machine} (supports arm64-v8a and armeabi-v7a).`,
                  )}
                </div>
              ) : filteredFunctions.length === 0 ? (
                <div style={{ padding: 14, fontSize: 12, color: "var(--text-muted)" }}>
                  {bi(
                    "未匹配到函数符号，可在上方输入十六进制虚拟地址直接反汇编。",
                    "No matching function symbols. Enter a hex VA above to disassemble directly.",
                  )}
                </div>
              ) : (
                filteredFunctions.slice(0, 500).map((f) => {
                  const badge = kindLabel(f.kind);
                  const active =
                    disasmData?.function.addr === f.addr || selectedTarget === f.name;
                  return (
                    <button
                      key={`${f.addr}-${f.name}`}
                      onClick={() => void loadNativeDisasm(f.name)}
                      style={{
                        width: "100%",
                        textAlign: "left",
                        padding: "6px 10px",
                        border: "none",
                        borderBottom: "1px solid var(--border)",
                        background: active ? "var(--bg-elevated)" : "transparent",
                        color: active ? "var(--text-primary)" : "var(--text-secondary)",
                        cursor: "pointer",
                        display: "flex",
                        flexDirection: "column",
                        gap: 2,
                      }}
                    >
                      <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                        <span className={`pill ${badge.cls}`} style={{ fontSize: 10, padding: "0 5px" }}>
                          {badge.text}
                        </span>
                        <span className="mono" style={{ fontSize: 10.5, color: "var(--text-muted)" }}>
                          0x{f.addr.toString(16)}
                        </span>
                        {f.size > 0 && (
                          <span className="mono" style={{ fontSize: 10, color: "var(--text-muted)", marginLeft: "auto" }}>
                            {f.size}B
                          </span>
                        )}
                      </div>
                      <div
                        className="mono"
                        title={f.name}
                        style={{
                          fontSize: 11.5,
                          overflow: "hidden",
                          textOverflow: "ellipsis",
                          whiteSpace: "nowrap",
                        }}
                      >
                        {f.name}
                      </div>
                    </button>
                  );
                })
              )}
            </div>
          </div>

          {/* 右侧伪 C / 汇编 ASM / CFG 视图 */}
          <div style={{ flex: 1, minWidth: 0, display: "flex", flexDirection: "column" }}>
            <div
              style={{
                display: "flex",
                alignItems: "center",
                gap: 6,
                padding: "6px 10px",
                borderBottom: "1px solid var(--border)",
                background: "var(--bg-surface)",
                flexWrap: "wrap",
              }}
            >
              <button
                className={`nav-tab ${codeView === "pseudo_c" ? "active" : ""}`}
                onClick={() => setCodeView("pseudo_c")}
              >
                <Code2 size={12} style={{ marginRight: 4 }} />
                {bi("伪 C", "Pseudo-C")}
              </button>
              <button
                className={`nav-tab ${codeView === "asm" ? "active" : ""}`}
                onClick={() => setCodeView("asm")}
              >
                <Terminal size={12} style={{ marginRight: 4 }} />
                {bi("汇编 ASM", "ASM")} ({disasmData?.insn_count ?? 0})
              </button>
              <button
                className={`nav-tab ${codeView === "cfg" ? "active" : ""}`}
                onClick={() => setCodeView("cfg")}
              >
                <GitBranch size={12} style={{ marginRight: 4 }} />
                {bi("控制流 CFG", "CFG")} ({disasmData?.cfg_blocks.length ?? 0})
              </button>
              {disasmData && (
                <span className="pill mono" style={{ fontSize: 10.5 }}>
                  {disasmData.decompiler_backend}
                </span>
              )}
              {funcsReport?.external_decompiler_available && (
                <label
                  style={{
                    display: "inline-flex",
                    alignItems: "center",
                    gap: 4,
                    fontSize: 11,
                    color: "var(--text-secondary)",
                    marginLeft: "auto",
                    cursor: "pointer",
                  }}
                >
                  <input
                    type="checkbox"
                    checked={useExternalDecomp}
                    onChange={(e) => {
                      const next = e.target.checked;
                      setUseExternalDecomp(next);
                      if (selectedTarget) void loadNativeDisasm(selectedTarget, next);
                    }}
                  />
                  {bi(
                    `调用本机 ${funcsReport.external_decompiler_available} (Ghidra)`,
                    `Use local ${funcsReport.external_decompiler_available} (Ghidra)`,
                  )}
                </label>
              )}
            </div>

            {disasmLoading ? (
              <div className="empty-state">
                <Loader2 size={20} className="spin" />
                <div>
                  {bi(
                    `正在反汇编并提升 ${selectedTarget}…`,
                    `Disassembling and lifting ${selectedTarget}…`,
                  )}
                </div>
              </div>
            ) : disasmError ? (
              <div className="empty-state" style={{ color: "var(--severity-high)" }}>
                {disasmError}
              </div>
            ) : !disasmData ? (
              <div className="empty-state">
                {bi(
                  "从左侧选择一个函数（支持 JNI_OnLoad / Java_* / 动态 JNI / 任意 0x 地址）开始纯 Rust 机器码分析。",
                  "Select a function on the left (JNI_OnLoad, Java_*, Dynamic JNI, or any 0x VA) to start pure-Rust native analysis.",
                )}
              </div>
            ) : (
              <>
                {(disasmData.jni_calls.length > 0 ||
                  disasmData.referenced_strings.length > 0 ||
                  disasmData.called_symbols.length > 0) && (
                  <div
                    style={{
                      padding: "6px 10px",
                      borderBottom: "1px solid var(--border)",
                      display: "flex",
                      flexWrap: "wrap",
                      gap: 6,
                      fontSize: 11,
                      background: "var(--bg-base)",
                    }}
                  >
                    {disasmData.jni_calls.map((j) => (
                      <span key={j} className="pill pill-ok mono">
                        {j}
                      </span>
                    ))}
                    {disasmData.called_symbols
                      .filter((c) => !c.startsWith("JNIEnv->") && !c.startsWith("JavaVM->"))
                      .slice(0, 8)
                      .map((c) => (
                        <span key={c} className="pill mono">
                          {c}
                        </span>
                      ))}
                    {disasmData.referenced_strings.slice(0, 6).map((s, idx) => (
                      <span
                        key={idx}
                        className="pill mono"
                        style={{ maxWidth: 260, overflow: "hidden", textOverflow: "ellipsis" }}
                        title={s}
                      >
                        &quot;{s}&quot;
                      </span>
                    ))}
                  </div>
                )}

                {codeView === "pseudo_c" ? (
                  <div style={{ flex: 1, minHeight: 0, display: "flex" }}>
                    <CodeViewer value={disasmData.pseudo_c} language="java" />
                  </div>
                ) : codeView === "asm" ? (
                  <div style={{ flex: 1, overflowY: "auto", padding: "6px 10px", background: "var(--bg-base)" }}>
                    <table className="data-table mono" style={{ fontSize: 11.5 }}>
                      <thead>
                        <tr>
                          <th style={{ width: 92 }}>{bi("地址", "Address")}</th>
                          <th style={{ width: 108 }}>{bi("机器码", "Bytes")}</th>
                          <th style={{ width: 84 }}>{bi("指令", "Mnemonic")}</th>
                          <th>{bi("操作数", "Operands")}</th>
                          <th>{bi("注释 (字符串 / PLT / JNI)", "Comment (Strings / PLT / JNI)")}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {disasmData.insns.map((ins) => (
                          <tr key={ins.addr}>
                            <td style={{ color: "var(--text-muted)" }}>
                              0x{ins.addr.toString(16).padStart(8, "0")}
                            </td>
                            <td style={{ color: "var(--text-muted)", fontSize: 10.5 }}>
                              {ins.bytes_hex}
                            </td>
                            <td
                              style={{
                                fontWeight: 600,
                                color: ins.is_call
                                  ? "#60a5fa"
                                  : ins.is_terminator
                                    ? "#f59e0b"
                                    : "var(--text-primary)",
                              }}
                            >
                              {ins.mnemonic}
                            </td>
                            <td>
                              {ins.is_call && ins.branch_target ? (
                                <button
                                  className="link-btn mono"
                                  style={{ fontSize: 11.5 }}
                                  onClick={() =>
                                    void loadNativeDisasm(`0x${ins.branch_target!.toString(16)}`)
                                  }
                                >
                                  {ins.operands}
                                </button>
                              ) : (
                                ins.operands
                              )}
                            </td>
                            <td style={{ color: "#4ade80" }}>{ins.comment ?? ""}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <div className="scroll-page" style={{ display: "grid", gap: 10, gridTemplateColumns: "repeat(auto-fill, minmax(320px, 1fr))" }}>
                    {disasmData.cfg_blocks.map((blk) => (
                      <div key={blk.id} className="card" style={{ padding: 10 }}>
                        <div style={{ display: "flex", alignItems: "center", gap: 6, marginBottom: 6 }}>
                          <span className="pill pill-ok mono">B{blk.id}</span>
                          <span className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
                            0x{blk.start_addr.toString(16)}..0x{blk.end_addr.toString(16)} ({blk.insn_count} insns)
                          </span>
                          {blk.succs.length > 0 && (
                            <span className="mono" style={{ fontSize: 11, marginLeft: "auto", color: "#60a5fa" }}>
                              → {blk.succs.map((s) => `B${s}`).join(", ")}
                            </span>
                          )}
                        </div>
                        <pre className="mono" style={{ margin: 0, fontSize: 11, lineHeight: 1.5, overflowX: "auto" }}>
                          {blk.asm_preview.join("\n")}
                        </pre>
                      </div>
                    ))}
                  </div>
                )}
              </>
            )}
          </div>
        </div>
      ) : activeSub === "symbols" ? (
        <div className="scroll-page">
          <div style={{ display: "flex", gap: 8, marginBottom: 12 }}>
            <input
              className="input"
              style={{ flex: 1 }}
              placeholder={bi(
                "筛选导出符号名（如 JNI_OnLoad、AES、encrypt）…",
                "Filter exported symbols (e.g. JNI_OnLoad, AES, encrypt)…",
              )}
              value={symFilter}
              onChange={(e) => setSymFilter(e.target.value)}
            />
            <span className="pill">
              {bi(
                `显示 ${Math.min(filteredSymbols.length, 400)} / 共 ${filteredSymbols.length}`,
                `Showing ${Math.min(filteredSymbols.length, 400)} / ${filteredSymbols.length}`,
              )}
            </span>
          </div>
          <table className="data-table">
            <thead>
              <tr>
                <th>{bi("符号名称", "Symbol")}</th>
                <th>{bi("地址", "Address")}</th>
                <th>{bi("大小", "Size")}</th>
                <th>{bi("类型", "Kind")}</th>
              </tr>
            </thead>
            <tbody>
              {filteredSymbols.slice(0, 400).map((s, idx) => (
                <tr key={`${s.name}-${idx}`}>
                  <td className="mono">
                    {s.is_function && funcsReport?.supported_disasm ? (
                      <button
                        className="link-btn mono"
                        onClick={() => void loadNativeDisasm(s.name)}
                      >
                        {s.name}
                      </button>
                    ) : (
                      s.name
                    )}
                  </td>
                  <td className="mono">0x{s.value.toString(16)}</td>
                  <td className="mono">{s.size}</td>
                  <td>
                    <span className="pill">
                      {s.is_function ? bi("函数", "Func") : bi("符号", "Symbol")}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <div className="scroll-page">
          <div style={{ display: "flex", gap: 8, marginBottom: 12 }}>
            <input
              className="input"
              style={{ flex: 1 }}
              placeholder={bi("筛选 .so 中的可打印字符串…", "Filter printable strings in .so…")}
              value={strFilter}
              onChange={(e) => setStrFilter(e.target.value)}
            />
            <span className="pill">
              {bi(`共 ${filteredStrings.length} 条`, `${filteredStrings.length} strings`)}
            </span>
          </div>
          <div className="card mono" style={{ fontSize: 11.5, lineHeight: 1.65 }}>
            {filteredStrings.map((s, idx) => (
              <div
                key={idx}
                style={{
                  padding: "2px 0",
                  borderBottom: "1px solid var(--border)",
                  wordBreak: "break-all",
                }}
              >
                <span style={{ color: "var(--text-muted)" }}>0x{s.offset.toString(16)}:</span>{" "}
                {s.value}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

