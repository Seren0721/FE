import { useEffect, useMemo, useState } from "react";
import { ArrowRightLeft, Binary, Copy, KeyRound, LockOpen } from "lucide-react";
import { biStatic, useI18n } from "../i18n";
import {
  computeDigests,
  parseKeyOrIv,
  runAllDecoders,
  runCipher,
  tryAutoDecompress,
  type BlockMode,
  type ByteInputFormat,
  type CipherAlgorithm,
  type CipherDirection,
  type CipherResult,
  type DecodedVariant,
  type DigestSummary,
  type KeyInputFormat,
  type PaddingMode,
} from "../utils/decoder";

interface DecoderModalProps {
  active: boolean;
  initialText: string;
  requestNonce: number;
  onToast: (msg: string) => void;
}

type DecoderTab = "auto" | "cipher";

const STD_B64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

function formatKeyLengthBadge(raw: string, fmt: KeyInputFormat, algo: CipherAlgorithm): string {
  if (!raw) return "0 B";
  try {
    const len = parseKeyOrIv(raw, fmt, "").length;
    if (algo === "aes") {
      if (len === 16) return "16 B · AES-128";
      if (len === 24) return "24 B · AES-192";
      if (len === 32) return "32 B · AES-256";
      return biStatic(`${len} B（需 16/24/32）`, `${len} B (need 16/24/32)`);
    }
    if (algo === "des") {
      return len === 8 ? "8 B · DES" : biStatic(`${len} B（需 8）`, `${len} B (need 8)`);
    }
    if (algo === "3des") {
      if (len === 16) return "16 B · EDE2";
      if (len === 24) return "24 B · EDE3";
      return biStatic(`${len} B（需 16/24）`, `${len} B (need 16/24)`);
    }
    return `${len} B`;
  } catch {
    return biStatic("格式无效", "Invalid format");
  }
}

export function DecoderModal({
  active,
  initialText,
  requestNonce,
  onToast,
}: DecoderModalProps) {
  const { bi } = useI18n();
  const algorithms: { id: CipherAlgorithm; label: string; hint: string }[] = [
    { id: "aes", label: "AES", hint: bi("16/24/32 字节密钥 (AES-128/192/256)", "16/24/32-byte key (AES-128/192/256)") },
    { id: "des", label: "DES", hint: bi("8 字节密钥 (FIPS 46-3)", "8-byte key (FIPS 46-3)") },
    { id: "3des", label: "3DES (DESede)", hint: bi("16 字节 (EDE2) 或 24 字节 (EDE3)", "16-byte (EDE2) or 24-byte (EDE3) key") },
    { id: "rc4", label: "RC4", hint: bi("任意长度流密码密钥", "Variable-length stream cipher key") },
    { id: "xor", label: "XOR", hint: bi("循环异或密钥（支持 UTF-8 / Hex / Base64）", "Repeating XOR key (UTF-8 / Hex / Base64)") },
    {
      id: "base64_custom",
      label: bi("自定义 Base64", "Custom Base64"),
      hint: bi("64 字符魔改码表（常见于加固与自研协议）", "64-char custom alphabet (common in packers & custom protocols)"),
    },
  ];
  const [tab, setTab] = useState<DecoderTab>("auto");
  const [input, setInput] = useState("");
  const [quickXorKey, setQuickXorKey] = useState("");
  const [digests, setDigests] = useState<DigestSummary | null>(null);
  const [decompressHit, setDecompressHit] = useState<DecodedVariant | null>(null);

  // Symmetric Cipher state
  const [algo, setAlgo] = useState<CipherAlgorithm>("aes");
  const [direction, setDirection] = useState<CipherDirection>("decrypt");
  const [inputFormat, setInputFormat] = useState<ByteInputFormat>("auto");
  const [mode, setMode] = useState<BlockMode>("CBC");
  const [padding, setPadding] = useState<PaddingMode>("pkcs7");
  const [keyStr, setKeyStr] = useState("");
  const [keyFormat, setKeyFormat] = useState<KeyInputFormat>("utf8");
  const [ivStr, setIvStr] = useState("");
  const [ivFormat, setIvFormat] = useState<KeyInputFormat>("utf8");
  const [customAlphabet, setCustomAlphabet] = useState(STD_B64_ALPHABET);
  const [cipherResult, setCipherResult] = useState<CipherResult | null>(null);
  const [cipherError, setCipherError] = useState<string | null>(null);
  const [cipherBusy, setCipherBusy] = useState(false);

  useEffect(() => {
    if (requestNonce > 0 && initialText) {
      setInput(initialText);
      setCipherResult(null);
      setCipherError(null);
    }
  }, [requestNonce, initialText]);

  useEffect(() => {
    if (!active || !input.trim()) {
      setDigests(null);
      setDecompressHit(null);
      return;
    }
    let cancelled = false;
    void computeDigests(input).then((d) => {
      if (!cancelled) setDigests(d);
    });
    void tryAutoDecompress(input).then((hit) => {
      if (!cancelled) setDecompressHit(hit);
    });
    return () => {
      cancelled = true;
    };
  }, [active, input]);

  const variants = useMemo(() => {
    if (!active || !input.trim()) return [];
    const syncList = runAllDecoders(input, quickXorKey);
    return decompressHit ? [decompressHit, ...syncList] : syncList;
  }, [active, decompressHit, input, quickXorKey]);

  const isBlockCipher = algo === "aes" || algo === "des" || algo === "3des";
  const needsIv = isBlockCipher && mode !== "ECB";
  const needsPadding = isBlockCipher && (mode === "ECB" || mode === "CBC");
  const availableModes: BlockMode[] =
    algo === "aes" ? ["CBC", "ECB", "CTR", "CFB", "OFB", "GCM"] : ["CBC", "ECB", "CFB", "OFB"];

  const handleRunCipher = async () => {
    setCipherBusy(true);
    setCipherError(null);
    try {
      const res = await runCipher({
        algorithm: algo,
        direction,
        input,
        inputFormat,
        key: keyStr,
        keyFormat,
        iv: ivStr,
        ivFormat,
        mode,
        padding,
        customAlphabet,
      });
      setCipherResult(res);
    } catch (err) {
      setCipherResult(null);
      setCipherError(err instanceof Error ? err.message : String(err));
    } finally {
      setCipherBusy(false);
    }
  };

  const formattedCipherUtf8 = (() => {
    if (!cipherResult) return "";
    if (cipherResult.printableRatio >= 0.85) {
      try {
        return JSON.stringify(JSON.parse(cipherResult.utf8), null, 2);
      } catch {
        return cipherResult.utf8;
      }
    }
    return cipherResult.utf8;
  })();

  const chainOutput = (nextText: string, switchToTab?: DecoderTab) => {
    setInput(nextText);
    setCipherResult(null);
    setCipherError(null);
    if (switchToTab) setTab(switchToTab);
    onToast(
      bi(
        "已将结果送回输入框，可继续链式解密 / 解码",
        "Result sent back to input for chained decoding / decryption",
      ),
    );
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", flex: 1, minHeight: 0, overflow: "hidden" }}>
      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          padding: "12px 18px",
          borderBottom: "1px solid var(--border)",
          background: "var(--bg-panel)",
          gap: 8,
          flexWrap: "wrap",
          flexShrink: 0,
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 8, fontWeight: 600, fontSize: 13 }}>
          <KeyRound size={14} color="var(--accent)" />
          <span>
            {bi(
              "逆向全能加解密工作台（不脱敏 · 支持多算法链式加解密 · 无需打开 APK 也可离线使用）",
              "All-in-One Decoder & Cipher Workbench (Unmasked · Chained Ops · Works Offline Without APK)",
            )}
          </span>
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
          <button
            className={`nav-tab ${tab === "auto" ? "active" : ""}`}
            onClick={() => setTab("auto")}
          >
            <Binary size={12} /> {bi("编码自动解码 (Base64/Hex/Gzip/JWT)", "Auto Decode (Base64/Hex/Gzip/JWT)")}
          </button>
          <button
            className={`nav-tab ${tab === "cipher" ? "active" : ""}`}
            onClick={() => setTab("cipher")}
          >
            <KeyRound size={12} /> {bi("对称加解密 (AES/DES/3DES/RC4/XOR)", "Symmetric Cipher (AES/DES/3DES/RC4/XOR)")}
          </button>
        </div>
      </div>

      {/* Shared Input Area */}
      <div
        style={{
          padding: "12px 18px",
          borderBottom: "1px solid var(--border)",
          background: "var(--bg-panel)",
          display: "flex",
          flexDirection: "column",
          gap: 8,
          flexShrink: 0,
        }}
      >
          <textarea
            className="input mono"
            style={{ width: "100%", minHeight: 74, resize: "vertical", fontSize: 12 }}
            placeholder={bi(
              "输入待解码/解密内容：支持 Base64、Base32/58、Hex、Java new byte[]{...}、JWT、Gzip/Zlib、AES/DES/3DES/RC4 密文…",
              "Enter text to decode/decrypt: Base64, Base32/58, Hex, Java new byte[]{...}, JWT, Gzip/Zlib, AES/DES/3DES/RC4 ciphertext…",
            )}
            value={input}
            onChange={(e) => setInput(e.target.value)}
          />

          {digests && (
            <div
              style={{
                display: "flex",
                alignItems: "center",
                gap: 10,
                flexWrap: "wrap",
                fontSize: 11,
                color: "var(--text-muted)",
              }}
            >
              <button
                className="tree-mini-btn mono"
                title={bi(`点击复制完整 MD5: ${digests.md5}`, `Copy full MD5: ${digests.md5}`)}
                onClick={async () => {
                  await navigator.clipboard?.writeText(digests.md5);
                  onToast(bi("已复制完整 MD5", "Copied full MD5"));
                }}
              >
                MD5: {digests.md5}
              </button>
              {digests.sha1 && (
                <button
                  className="tree-mini-btn mono"
                  title={bi(`点击复制完整 SHA-1: ${digests.sha1}`, `Copy full SHA-1: ${digests.sha1}`)}
                  onClick={async () => {
                    await navigator.clipboard?.writeText(digests.sha1!);
                    onToast(bi("已复制完整 SHA-1", "Copied full SHA-1"));
                  }}
                >
                  SHA-1: {digests.sha1}
                </button>
              )}
              {digests.sha256 && (
                <button
                  className="tree-mini-btn mono"
                  title={bi(`点击复制完整 SHA-256: ${digests.sha256}`, `Copy full SHA-256: ${digests.sha256}`)}
                  onClick={async () => {
                    await navigator.clipboard?.writeText(digests.sha256!);
                    onToast(bi("已复制完整 SHA-256", "Copied full SHA-256"));
                  }}
                >
                  SHA-256: {digests.sha256.slice(0, 24)}…
                </button>
              )}
            </div>
          )}
        </div>

        {tab === "auto" ? (
          <div style={{ overflow: "auto", flex: 1, padding: 14, display: "flex", flexDirection: "column", gap: 10 }}>
            <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
              <span style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                {bi("快捷 XOR 密钥（可选）：", "Quick XOR key (optional):")}
              </span>
              <input
                className="input mono"
                style={{ width: 180 }}
                placeholder={bi("如 0x5A 或 secret", "e.g. 0x5A or secret")}
                value={quickXorKey}
                onChange={(e) => setQuickXorKey(e.target.value)}
              />
              <button
                className="tree-mini-btn active-mini"
                style={{ marginLeft: "auto" }}
                onClick={() => setTab("cipher")}
              >
                <KeyRound size={11} /> {bi("切换到 AES / DES / 3DES / RC4 解密 →", "Switch to AES / DES / 3DES / RC4 →")}
              </button>
            </div>

            {!input.trim() ? (
              <div style={{ textAlign: "center", padding: 28, color: "var(--text-muted)", fontSize: 12.5 }}>
                {bi(
                  <>
                    在代码编辑器选中密文后右键「解码选中文本」或按 <kbd className="kbd-key">D</kbd> 自动带入，也可在安全审计页或「字符串池」子页签点击任意密文的「解密」按钮。
                  </>,
                  <>
                    Select ciphertext in the code editor and right-click &ldquo;Decode Selection&rdquo; or press{" "}
                    <kbd className="kbd-key">D</kbd>, or click &ldquo;Decode&rdquo; on any item in Security Audit or String Pool.
                  </>,
                )}
              </div>
            ) : variants.length === 0 ? (
              <div style={{ textAlign: "center", padding: 28, color: "var(--text-muted)", fontSize: 12.5 }}>
                {bi(
                  "未匹配到常见明文编码格式，请点击上方「对称加解密」使用 AES / DES / 3DES / RC4 / 自定义 Base64 解密。",
                  "No common text encoding detected. Switch to Symmetric Cipher above for AES / DES / 3DES / RC4 / Custom Base64.",
                )}
              </div>
            ) : (
              variants.map((v) => (
                <div
                  key={v.id}
                  style={{
                    background: "var(--bg)",
                    border: "1px solid var(--border)",
                    borderRadius: 8,
                    padding: "10px 12px",
                  }}
                >
                  <div
                    style={{
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      gap: 8,
                      marginBottom: 6,
                      flexWrap: "wrap",
                    }}
                  >
                    <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                      <span className="pill pill-ok">{v.label}</span>
                      {v.meta && (
                        <span className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
                          {v.meta}
                        </span>
                      )}
                    </div>
                    <div style={{ display: "flex", gap: 5 }}>
                      <button
                        className="tree-mini-btn"
                        title={bi(
                          "将此结果送回输入框继续下一层解码或对称解密",
                          "Send this output back to input for chained decoding or decryption",
                        )}
                        onClick={() => chainOutput(v.output)}
                      >
                        <ArrowRightLeft size={11} /> {bi("继续链式解密", "Chain Output")}
                      </button>
                      <button
                        className="tree-mini-btn"
                        onClick={async () => {
                          await navigator.clipboard?.writeText(v.output);
                          onToast(bi(`已复制 ${v.label} 结果`, `Copied ${v.label} output`));
                        }}
                      >
                        <Copy size={11} /> {bi("复制", "Copy")}
                      </button>
                    </div>
                  </div>
                  <pre
                    className="mono"
                    style={{
                      margin: 0,
                      padding: "8px 10px",
                      borderRadius: 6,
                      background: "var(--bg)",
                      border: "1px solid var(--border)",
                      color: "var(--text)",
                      fontSize: 12,
                      lineHeight: 1.5,
                      whiteSpace: "pre-wrap",
                      wordBreak: "break-all",
                      maxHeight: 220,
                      overflow: "auto",
                    }}
                  >
                    {v.output}
                  </pre>
                </div>
              ))
            )}
          </div>
        ) : (
          <div style={{ overflow: "auto", flex: 1, padding: 14, display: "flex", flexDirection: "column", gap: 12 }}>
            {/* Algorithm pills */}
            <div style={{ display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center" }}>
              {algorithms.map((a) => (
                <button
                  key={a.id}
                  className={`tree-mini-btn ${algo === a.id ? "active-mini" : ""}`}
                  style={{ padding: "5px 10px", fontSize: 12 }}
                  title={a.hint}
                  onClick={() => {
                    setAlgo(a.id);
                    if (a.id !== "aes" && (mode === "GCM" || mode === "CTR")) {
                      setMode("CBC");
                    }
                    setCipherError(null);
                  }}
                >
                  {a.label}
                </button>
              ))}
              <div style={{ marginLeft: "auto", display: "flex", gap: 4 }}>
                <button
                  className={`tree-mini-btn ${direction === "decrypt" ? "active-mini" : ""}`}
                  onClick={() => setDirection("decrypt")}
                >
                  {bi("解密", "Decrypt")}
                </button>
                <button
                  className={`tree-mini-btn ${direction === "encrypt" ? "active-mini" : ""}`}
                  onClick={() => setDirection("encrypt")}
                >
                  {bi("加密", "Encrypt")}
                </button>
              </div>
            </div>

            {/* Parameters grid */}
            <div
              style={{
                display: "grid",
                gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))",
                gap: 10,
                padding: 12,
                background: "var(--bg)",
                border: "1px solid var(--border)",
                borderRadius: 8,
              }}
            >
              <div>
                <div className="kpi-label" style={{ marginBottom: 4 }}>
                  {bi("输入数据编码格式", "Input Encoding")}
                </div>
                <select
                  className="input"
                  style={{ width: "100%" }}
                  value={inputFormat}
                  onChange={(e) => setInputFormat(e.target.value as ByteInputFormat)}
                >
                  <option value="auto">{bi("自动识别 (Base64 / Hex / byte[] / UTF-8)", "Auto-detect (Base64 / Hex / byte[] / UTF-8)")}</option>
                  <option value="base64">{bi("Base64（标准 / URL-Safe）", "Base64 (Standard / URL-Safe)")}</option>
                  <option value="hex">{bi("Hex 十六进制", "Hex")}</option>
                  <option value="java_bytes">{bi("Java byte[] 数组", "Java byte[] Array")}</option>
                  <option value="utf8">{bi("原始 UTF-8 文本", "Raw UTF-8 Text")}</option>
                </select>
              </div>

              {isBlockCipher && (
                <div>
                  <div className="kpi-label" style={{ marginBottom: 4 }}>
                    {bi("工作模式 (Mode)", "Block Mode")}
                  </div>
                  <select
                    className="input mono"
                    style={{ width: "100%" }}
                    value={mode}
                    onChange={(e) => setMode(e.target.value as BlockMode)}
                  >
                    {availableModes.map((m) => (
                      <option key={m} value={m}>
                        {m}
                      </option>
                    ))}
                  </select>
                </div>
              )}

              {needsPadding && (
                <div>
                  <div className="kpi-label" style={{ marginBottom: 4 }}>
                    {bi("填充方式 (Padding)", "Padding")}
                  </div>
                  <select
                    className="input"
                    style={{ width: "100%" }}
                    value={padding}
                    onChange={(e) => setPadding(e.target.value as PaddingMode)}
                  >
                    <option value="pkcs7">{bi("PKCS7 / PKCS5Padding（Android 最常用）", "PKCS7 / PKCS5Padding (Android default)")}</option>
                    <option value="zero">{bi("ZeroPadding（补 0x00）", "ZeroPadding (0x00 bytes)")}</option>
                    <option value="none">{bi("NoPadding（查看原始字节）", "NoPadding (raw bytes)")}</option>
                  </select>
                </div>
              )}
            </div>

            {algo === "base64_custom" ? (
              <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
                  <span className="kpi-label">
                    {bi(
                      `64 字符自定义 Base64 码表（当前 ${customAlphabet.trim().length} 字符）`,
                      `64-char Custom Base64 Alphabet (${customAlphabet.trim().length} chars)`,
                    )}
                  </span>
                  <button
                    className="tree-mini-btn"
                    onClick={() => setCustomAlphabet(STD_B64_ALPHABET)}
                  >
                    {bi("重置标准码表", "Reset Standard")}
                  </button>
                </div>
                <input
                  className="input mono"
                  style={{ width: "100%" }}
                  value={customAlphabet}
                  onChange={(e) => setCustomAlphabet(e.target.value)}
                />
              </div>
            ) : (
              <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
                  <span style={{ width: 64, fontSize: 12, fontWeight: 600 }}>{bi("密钥 Key", "Key")}</span>
                  <select
                    className="input"
                    style={{ width: 92 }}
                    value={keyFormat}
                    onChange={(e) => setKeyFormat(e.target.value as KeyInputFormat)}
                  >
                    <option value="utf8">UTF-8</option>
                    <option value="hex">Hex</option>
                    <option value="base64">Base64</option>
                  </select>
                  <input
                    className="input mono"
                    style={{ flex: 1, minWidth: 200 }}
                    placeholder={algorithms.find((a) => a.id === algo)?.hint ?? bi("输入密钥", "Enter key")}
                    value={keyStr}
                    onChange={(e) => setKeyStr(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") {
                        e.preventDefault();
                        void handleRunCipher();
                      }
                    }}
                  />
                  <span className="pill mono">{formatKeyLengthBadge(keyStr, keyFormat, algo)}</span>
                </div>

                {needsIv && (
                  <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
                    <span style={{ width: 64, fontSize: 12, fontWeight: 600 }}>{bi("向量 IV", "IV")}</span>
                    <select
                      className="input"
                      style={{ width: 92 }}
                      value={ivFormat}
                      onChange={(e) => setIvFormat(e.target.value as KeyInputFormat)}
                    >
                      <option value="utf8">UTF-8</option>
                      <option value="hex">Hex</option>
                      <option value="base64">Base64</option>
                    </select>
                    <input
                      className="input mono"
                      style={{ flex: 1, minWidth: 200 }}
                      placeholder={
                        algo === "aes"
                          ? mode === "GCM"
                            ? bi("12 字节 Nonce/IV（留空默认全 0）", "12-byte Nonce/IV (empty = all zeros)")
                            : bi("16 字节 IV（留空默认全 0）", "16-byte IV (empty = all zeros)")
                          : bi("8 字节 IV（留空默认全 0）", "8-byte IV (empty = all zeros)")
                      }
                      value={ivStr}
                      onChange={(e) => setIvStr(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") {
                          e.preventDefault();
                          void handleRunCipher();
                        }
                      }}
                    />
                    <span className="pill mono">
                      {ivStr
                        ? `${(() => { try { return parseKeyOrIv(ivStr, ivFormat, "").length; } catch { return "?"; } })()} B`
                        : bi("全 0 默认", "All-0 default")}
                    </span>
                  </div>
                )}
              </div>
            )}

            <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
              <button
                className="btn btn-primary"
                disabled={cipherBusy || !input.trim()}
                onClick={() => void handleRunCipher()}
              >
                <LockOpen size={13} />{" "}
                {cipherBusy
                  ? bi("运算中…", "Running…")
                  : bi(
                      `执行 ${algo.toUpperCase()}${isBlockCipher ? `/${mode}` : ""} ${direction === "decrypt" ? "解密" : "加密"}`,
                      `Run ${algo.toUpperCase()}${isBlockCipher ? `/${mode}` : ""} ${direction === "decrypt" ? "Decrypt" : "Encrypt"}`,
                    )}
              </button>
              {cipherError && (
                <span style={{ color: "var(--err)", fontSize: 12 }}>{cipherError}</span>
              )}
            </div>

            {cipherResult && (
              <div
                style={{
                  background: "var(--bg)",
                  border: "1px solid var(--green-border)",
                  borderRadius: 8,
                  padding: 12,
                  display: "flex",
                  flexDirection: "column",
                  gap: 10,
                }}
              >
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                    <span className="pill pill-ok">{cipherResult.summary}</span>
                    <span style={{ fontSize: 11, color: "var(--text-muted)" }}>
                      {bi(
                        `可打印比例 ${Math.round(cipherResult.printableRatio * 100)}%`,
                        `Printable ${Math.round(cipherResult.printableRatio * 100)}%`,
                      )}
                    </span>
                  </div>
                  <div style={{ display: "flex", gap: 5 }}>
                    <button
                      className="tree-mini-btn active-mini"
                      onClick={() =>
                        chainOutput(
                          cipherResult.printableRatio >= 0.7 ? cipherResult.utf8 : cipherResult.base64,
                          "auto",
                        )
                      }
                    >
                      <ArrowRightLeft size={11} /> {bi("送回自动解码（链式）", "Send to Auto Decode (Chain)")}
                    </button>
                    <button
                      className="tree-mini-btn"
                      onClick={async () => {
                        await navigator.clipboard?.writeText(formattedCipherUtf8);
                        onToast(bi("已复制 UTF-8 结果", "Copied UTF-8 output"));
                      }}
                    >
                      <Copy size={11} /> {bi("复制明文", "Copy Plaintext")}
                    </button>
                  </div>
                </div>

                <div>
                  <div className="kpi-label" style={{ marginBottom: 4 }}>
                    {bi("UTF-8 文本结果", "UTF-8 Text Output")}
                  </div>
                  <pre
                    className="mono"
                    style={{
                      margin: 0,
                      padding: "8px 10px",
                      borderRadius: 6,
                      background: "var(--bg)",
                      border: "1px solid var(--border)",
                      color: "var(--text)",
                      fontSize: 12,
                      lineHeight: 1.5,
                      whiteSpace: "pre-wrap",
                      wordBreak: "break-all",
                      maxHeight: 200,
                      overflow: "auto",
                    }}
                  >
                    {formattedCipherUtf8}
                  </pre>
                </div>

                <div className="two-col" style={{ gap: 10 }}>
                  <div>
                    <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 4 }}>
                      <span className="kpi-label">{bi("HEX 十六进制", "HEX")}</span>
                      <button
                        className="tree-mini-btn"
                        onClick={async () => {
                          await navigator.clipboard?.writeText(cipherResult.hex);
                          onToast(bi("已复制 HEX", "Copied HEX"));
                        }}
                      >
                        <Copy size={10} />
                      </button>
                    </div>
                    <pre
                      className="mono"
                      style={{
                        margin: 0,
                        padding: "6px 8px",
                        borderRadius: 6,
                        background: "var(--bg)",
                      border: "1px solid var(--border)",
                        fontSize: 11,
                        wordBreak: "break-all",
                        whiteSpace: "pre-wrap",
                        maxHeight: 90,
                        overflow: "auto",
                      }}
                    >
                      {cipherResult.hex}
                    </pre>
                  </div>

                  <div>
                    <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 4 }}>
                      <span className="kpi-label">Base64</span>
                      <button
                        className="tree-mini-btn"
                        onClick={async () => {
                          await navigator.clipboard?.writeText(cipherResult.base64);
                          onToast(bi("已复制 Base64", "Copied Base64"));
                        }}
                      >
                        <Copy size={10} />
                      </button>
                    </div>
                    <pre
                      className="mono"
                      style={{
                        margin: 0,
                        padding: "6px 8px",
                        borderRadius: 6,
                        background: "var(--bg)",
                      border: "1px solid var(--border)",
                        fontSize: 11,
                        wordBreak: "break-all",
                        whiteSpace: "pre-wrap",
                        maxHeight: 90,
                        overflow: "auto",
                      }}
                    >
                      {cipherResult.base64}
                    </pre>
                  </div>
                </div>
              </div>
            )}
          </div>
        )}
    </div>
  );
}
