import { biStatic } from "../i18n";
import {
  analyzeUtf8,
  base64ToBytes,
  bruteForceSingleByteXor,
  bytesToBase64,
  bytesToHex,
  decodeBase32,
  decodeBase58,
  hexToBytes,
  javaByteArrayToBytes,
  md5Hex,
  stripOuterQuotes,
} from "./crypto";

export * from "./crypto";

export interface DecodedVariant {
  id: string;
  label: string;
  category: "encoding" | "bytes" | "jwt" | "time" | "crypto" | "compress";
  output: string;
  meta?: string;
}

export interface DigestSummary {
  md5: string;
  sha1: string | null;
  sha256: string | null;
}

export function decodeJwt(raw: string): DecodedVariant | null {
  const cleaned = stripOuterQuotes(raw).trim();
  const parts = cleaned.split(".");
  if (parts.length !== 3) return null;
  const hBytes = base64ToBytes(parts[0]);
  const pBytes = base64ToBytes(parts[1]);
  const sBytes = base64ToBytes(parts[2]);
  if (!hBytes || !pBytes) return null;

  try {
    const headerObj = JSON.parse(new TextDecoder().decode(hBytes));
    const payloadObj = JSON.parse(new TextDecoder().decode(pBytes));
    const metaParts: string[] = [];
    if (typeof headerObj?.alg === "string") metaParts.push(`alg=${headerObj.alg}`);
    if (typeof payloadObj?.iat === "number") {
      metaParts.push(`iat=${new Date(payloadObj.iat * 1000).toISOString()}`);
    }
    if (typeof payloadObj?.exp === "number") {
      const expDate = new Date(payloadObj.exp * 1000);
      const expired = expDate.getTime() < Date.now();
      metaParts.push(
        `exp=${expDate.toISOString()}${expired ? biStatic(" (已过期)", " (expired)") : biStatic(" (有效)", " (valid)")}`,
      );
    }
    return {
      id: "jwt",
      label: biStatic(
        "JWT Token 完整解析 (Header + Payload + Signature)",
        "JWT Token Decoded (Header + Payload + Signature)",
      ),
      category: "jwt",
      output: JSON.stringify(
        {
          header: headerObj,
          payload: payloadObj,
          signature_hex: sBytes ? bytesToHex(sBytes) : parts[2],
        },
        null,
        2,
      ),
      meta: metaParts.join(" · ") || undefined,
    };
  } catch {
    return null;
  }
}

export function decodeJavaByteArray(raw: string): DecodedVariant | null {
  const u8 = javaByteArrayToBytes(raw);
  if (!u8) return null;
  const { utf8, printableRatio } = analyzeUtf8(u8);
  const hex = bytesToHex(u8, " ");
  const output =
    printableRatio >= 0.7
      ? utf8
      : `${biStatic("[二进制数据]", "[Binary data]")}\nUTF-8: ${utf8}\nHEX: ${hex}\nBase64: ${bytesToBase64(u8)}`;
  return {
    id: "java-bytes",
    label: biStatic(`Java byte[] 字节数组 (${u8.length} 字节)`, `Java byte[] Array (${u8.length} B)`),
    category: "bytes",
    output,
    meta: `HEX: ${hex.slice(0, 72)}${hex.length > 72 ? "…" : ""}`,
  };
}

export function decodeHex(raw: string): DecodedVariant | null {
  const stripped = stripOuterQuotes(raw)
    .replace(/^0x/i, "")
    .replace(/\\x/gi, "")
    .replace(/[\s:_-]+/g, "");
  if (stripped.length < 4 || stripped.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(stripped)) {
    return null;
  }
  const u8 = hexToBytes(stripped);
  if (!u8) return null;
  const { utf8, printableRatio } = analyzeUtf8(u8);
  return {
    id: "hex",
    label: biStatic(`Hex 十六进制解码 (${u8.length} 字节)`, `Hex Decode (${u8.length} B)`),
    category: "bytes",
    output:
      printableRatio >= 0.65
        ? utf8
        : `${biStatic("[二进制 / 含不可打印字节]", "[Binary / non-printable bytes]")}\nUTF-8: ${utf8}\nBase64: ${bytesToBase64(u8)}`,
    meta: biStatic(
      `可打印比例 ${Math.round(printableRatio * 100)}%`,
      `Printable ${Math.round(printableRatio * 100)}%`,
    ),
  };
}

export function decodeUnicodeEscapes(raw: string): DecodedVariant | null {
  const s = stripOuterQuotes(raw);
  if (!/\\u[0-9a-fA-F]{4}|\\x[0-9a-fA-F]{2}/.test(s)) return null;
  const decoded = s
    .replace(/\\u([0-9a-fA-F]{4})/g, (_, h) => String.fromCharCode(Number.parseInt(h, 16)))
    .replace(/\\x([0-9a-fA-F]{2})/g, (_, h) => String.fromCharCode(Number.parseInt(h, 16)))
    .replace(/\\n/g, "\n")
    .replace(/\\r/g, "\r")
    .replace(/\\t/g, "\t");
  if (decoded === s) return null;
  return {
    id: "unicode",
    label: biStatic("Unicode / 转义字符还原 (\\uXXXX)", "Unicode / Escape Unescape (\\uXXXX)"),
    category: "encoding",
    output: decoded,
  };
}

export function decodeUrlEncoding(raw: string): DecodedVariant | null {
  const s = stripOuterQuotes(raw);
  if (!/%[0-9a-fA-F]{2}/.test(s)) return null;
  try {
    const once = decodeURIComponent(s.replace(/\+/g, " "));
    if (once === s) return null;
    let out = once;
    let meta = biStatic("单次 URL 解码", "Single URL decode");
    if (/%[0-9a-fA-F]{2}/.test(once)) {
      try {
        const twice = decodeURIComponent(once);
        if (twice !== once) {
          out = `${once}\n\n--- ${biStatic("二次 URL 解码", "Double URL Decode")} ---\n${twice}`;
          meta = biStatic("检测到双重 URL 编码", "Double URL-encoding detected");
        }
      } catch {
        // keep single decode
      }
    }
    return {
      id: "url",
      label: biStatic("URL Percent 解码", "URL Percent Decode"),
      category: "encoding",
      output: out,
      meta,
    };
  } catch {
    return null;
  }
}

export function decodeTimestamp(raw: string): DecodedVariant | null {
  const s = stripOuterQuotes(raw).replace(/[lL]$/, "").trim();
  if (!/^\d{10}$|^\d{13}$/.test(s)) return null;
  const num = Number(s);
  const ms = s.length === 10 ? num * 1000 : num;
  if (ms < 946684800000 || ms > 4102444800000) return null;
  const d = new Date(ms);
  return {
    id: "timestamp",
    label:
      s.length === 10
        ? biStatic("Unix 时间戳（秒）", "Unix Timestamp (seconds)")
        : biStatic("Unix 时间戳（毫秒）", "Unix Timestamp (milliseconds)"),
    category: "time",
    output: `UTC:  ${d.toISOString()}\n${biStatic("本地", "Local")}: ${d.toLocaleString(biStatic("zh-CN", "en-US"), { hour12: false })}`,
  };
}

export function decodeRot13(raw: string): string {
  return raw.replace(/[A-Za-z]/g, (ch) => {
    const base = ch <= "Z" ? 65 : 97;
    return String.fromCharCode(((ch.charCodeAt(0) - base + 13) % 26) + base);
  });
}

export function decodeXor(raw: string, keyInput: string): DecodedVariant | null {
  const keyStr = keyInput.trim();
  if (!raw.trim() || !keyStr) return null;

  let keyBytes: Uint8Array;
  if (/^0x[0-9a-fA-F]{1,2}$/.test(keyStr)) {
    keyBytes = new Uint8Array([Number.parseInt(keyStr, 16)]);
  } else if (/^\d{1,3}$/.test(keyStr) && Number(keyStr) <= 255) {
    keyBytes = new Uint8Array([Number(keyStr)]);
  } else {
    keyBytes = new TextEncoder().encode(keyStr);
  }
  if (keyBytes.length === 0) return null;

  const jb = javaByteArrayToBytes(raw);
  const inner = stripOuterQuotes(raw);
  const hx = !jb ? hexToBytes(inner) : null;
  const srcBytes = jb ?? hx ?? new TextEncoder().encode(inner);

  const out = new Uint8Array(srcBytes.length);
  for (let i = 0; i < srcBytes.length; i++) {
    out[i] = srcBytes[i] ^ keyBytes[i % keyBytes.length];
  }
  const { utf8, printableRatio } = analyzeUtf8(out);
  const hex = bytesToHex(out, " ");
  return {
    id: "xor",
    label: biStatic(`XOR 异或解码 (Key: ${keyStr})`, `XOR Decode (Key: ${keyStr})`),
    category: "crypto",
    output:
      printableRatio >= 0.65
        ? utf8
        : `${biStatic("[含不可打印字节]", "[Contains non-printable bytes]")}\nUTF-8: ${utf8}\nHEX: ${hex}`,
    meta: biStatic(
      `输入 ${srcBytes.length} 字节 · 可打印比例 ${Math.round(printableRatio * 100)}%`,
      `Input ${srcBytes.length} B · Printable ${Math.round(printableRatio * 100)}%`,
    ),
  };
}

/**
 * Automatically detects and decompresses Gzip (`1f 8b`) or Zlib (`78 01 / 78 9c / 78 da`) payloads
 * encoded as Base64, Hex, or Java `byte[]` using the native Web `DecompressionStream` API.
 */
export async function tryAutoDecompress(rawInput: string): Promise<DecodedVariant | null> {
  if (typeof DecompressionStream === "undefined") return null;
  const input = rawInput.trim();
  if (!input) return null;

  const inner = stripOuterQuotes(input);
  const bytes = javaByteArrayToBytes(input) ?? hexToBytes(inner) ?? base64ToBytes(inner);
  if (!bytes || bytes.length < 4) return null;

  let fmt: "gzip" | "deflate" | null = null;
  let label = "";
  if (bytes[0] === 0x1f && bytes[1] === 0x8b) {
    fmt = "gzip";
    label = biStatic("Gzip 解压", "Gzip Decompress");
  } else if (bytes[0] === 0x78 && (bytes[1] === 0x01 || bytes[1] === 0x5e || bytes[1] === 0x9c || bytes[1] === 0xda)) {
    fmt = "deflate";
    label = biStatic("Zlib / Deflate 解压", "Zlib / Deflate Decompress");
  }
  if (!fmt) return null;

  try {
    const ds = new DecompressionStream(fmt);
    const writer = ds.writable.getWriter();
    await writer.write(new Uint8Array(bytes));
    await writer.close();
    const outBuf = await new Response(ds.readable).arrayBuffer();
    const outBytes = new Uint8Array(outBuf);
    const { utf8, printableRatio } = analyzeUtf8(outBytes);
    let formatted = utf8;
    if (printableRatio >= 0.85) {
      try {
        formatted = JSON.stringify(JSON.parse(utf8), null, 2);
      } catch {
        // plain text
      }
    } else {
      formatted = `${biStatic("[二进制数据]", "[Binary data]")}\nHEX: ${bytesToHex(outBytes, " ")}`;
    }
    return {
      id: `decompress-${fmt}`,
      label: `${label} (${bytes.length}B → ${outBytes.length}B)`,
      category: "compress",
      output: formatted,
      meta: biStatic(
        `压缩比 ${(bytes.length / Math.max(1, outBytes.length) * 100).toFixed(1)}%`,
        `Ratio ${(bytes.length / Math.max(1, outBytes.length) * 100).toFixed(1)}%`,
      ),
    };
  } catch {
    return null;
  }
}

/**
 * Auto-detects and runs all synchronous encoding / format decoders on an arbitrary string snippet.
 */
export function runAllDecoders(rawInput: string, xorKey = ""): DecodedVariant[] {
  const input = rawInput.trim();
  if (!input) return [];

  const results: DecodedVariant[] = [];
  const inner = stripOuterQuotes(input);

  const jwt = decodeJwt(inner);
  if (jwt) results.push(jwt);

  const javaBytes = decodeJavaByteArray(input);
  if (javaBytes) results.push(javaBytes);

  const uni = decodeUnicodeEscapes(inner);
  if (uni) results.push(uni);

  const url = decodeUrlEncoding(inner);
  if (url) results.push(url);

  const ts = decodeTimestamp(inner);
  if (ts) results.push(ts);

  const hex = decodeHex(inner);
  if (hex) results.push(hex);

  // Base64 (standard & URL-safe)
  const b64Bytes = !jwt ? base64ToBytes(inner) : null;
  if (b64Bytes && b64Bytes.length > 0) {
    const { utf8, printableRatio } = analyzeUtf8(b64Bytes);
    const b64Hex = bytesToHex(b64Bytes, " ");
    let formatted = utf8;
    if (printableRatio >= 0.85) {
      try {
        const parsed = JSON.parse(utf8);
        formatted = JSON.stringify(parsed, null, 2);
      } catch {
        // plain UTF-8
      }
    } else {
      formatted = `${biStatic("[二进制数据]", "[Binary data]")}\nUTF-8: ${utf8}\nHEX: ${b64Hex}`;
    }
    results.push({
      id: "base64",
      label: biStatic(`Base64 解码 (${b64Bytes.length} 字节)`, `Base64 Decode (${b64Bytes.length} B)`),
      category: "encoding",
      output: formatted,
      meta: `HEX: ${b64Hex.slice(0, 56)}${b64Hex.length > 56 ? "…" : ""}`,
    });
  }

  // Base32 (only show if result is high-printable UTF-8 to avoid noise)
  const b32 = decodeBase32(inner);
  if (b32 && b32.length >= 2) {
    const { utf8, printableRatio } = analyzeUtf8(b32);
    if (printableRatio >= 0.85) {
      results.push({
        id: "base32",
        label: biStatic(`Base32 解码 (${b32.length} 字节)`, `Base32 Decode (${b32.length} B)`),
        category: "encoding",
        output: utf8,
      });
    }
  }

  // Base58 (only show if result is high-printable UTF-8 and looks distinct)
  const b58 = !jwt && !hex ? decodeBase58(inner) : null;
  if (b58 && b58.length >= 3 && b58.length <= 512) {
    const { utf8, printableRatio } = analyzeUtf8(b58);
    if (printableRatio >= 0.9 && !/^[\d\s]+$/.test(inner)) {
      results.push({
        id: "base58",
        label: biStatic(`Base58 解码 (${b58.length} 字节)`, `Base58 Decode (${b58.length} B)`),
        category: "encoding",
        output: utf8,
      });
    }
  }

  // Always offer Base64 Encode & UTF-8 Hex view as reverse engineering helpers
  if (inner.length <= 4096) {
    try {
      const utf8 = new TextEncoder().encode(inner);
      results.push({
        id: "base64-enc",
        label: biStatic("Base64 编码", "Base64 Encode"),
        category: "encoding",
        output: bytesToBase64(utf8),
        meta: biStatic(`UTF-8 ${utf8.length} 字节`, `UTF-8 ${utf8.length} B`),
      });
      results.push({
        id: "hex-enc",
        label: biStatic("UTF-8 转 Hex 十六进制", "UTF-8 to Hex"),
        category: "bytes",
        output: bytesToHex(utf8),
        meta: biStatic(`${utf8.length} 字节`, `${utf8.length} B`),
      });
    } catch {
      // ignore
    }
  }

  if (xorKey.trim()) {
    const xored = decodeXor(input, xorKey);
    if (xored) results.unshift(xored);
  } else {
    // If input looks like Hex or Java byte[] with low printability, try single-byte XOR brute-force
    const maybeBin = javaByteArrayToBytes(input) ?? hexToBytes(inner);
    if (maybeBin && maybeBin.length >= 4 && analyzeUtf8(maybeBin).printableRatio < 0.65) {
      const cands = bruteForceSingleByteXor(maybeBin, 3);
      if (cands.length > 0) {
        results.push({
          id: "xor-brute",
          label: biStatic("单字节 XOR 自动爆破候选", "Single-byte XOR Brute-force Candidates"),
          category: "crypto",
          output: cands
            .map((c) => `Key 0x${c.keyByte.toString(16).padStart(2, "0")} (${c.keyByte}): ${c.preview}`)
            .join("\n"),
          meta: biStatic(`Top ${cands.length} 可打印候选`, `Top ${cands.length} printable candidates`),
        });
      }
    }
  }

  return results;
}

export async function computeDigests(rawInput: string): Promise<DigestSummary | null> {
  if (!rawInput) return null;
  const clean = stripOuterQuotes(rawInput);
  const bytes = new TextEncoder().encode(clean);
  const md5 = md5Hex(bytes);

  if (typeof crypto === "undefined" || !crypto.subtle) {
    return { md5, sha1: null, sha256: null };
  }
  try {
    const [s1, s256] = await Promise.all([
      crypto.subtle.digest("SHA-1", new Uint8Array(bytes)),
      crypto.subtle.digest("SHA-256", new Uint8Array(bytes)),
    ]);
    return {
      md5,
      sha1: bytesToHex(new Uint8Array(s1)),
      sha256: bytesToHex(new Uint8Array(s256)),
    };
  } catch {
    return { md5, sha1: null, sha256: null };
  }
}

export async function computeSha256Hex(rawInput: string): Promise<string | null> {
  const d = await computeDigests(rawInput);
  return d?.sha256 ?? null;
}
