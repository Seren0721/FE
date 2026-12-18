/**
 * Pure TypeScript, zero-dependency cryptographic & encoding primitives for FE reverse engineering.
 *
 * Implements standard Java JCA / OpenSSL compatible algorithms:
 * - AES-128 / AES-192 / AES-256 (FIPS 197): ECB, CBC, CTR, CFB, OFB, GCM
 * - DES (FIPS 46-3) & 3DES / DESede (EDE2 / EDE3): ECB, CBC, CFB, OFB
 * - RC4 (ARCFOUR)
 * - Repeating-key XOR & Single-byte XOR frequency brute-force
 * - Base64 (Standard / URL-Safe / Custom 64-char Alphabet), Base32, Base58
 * - MD5 (RFC 1321)
 */

import { biStatic } from "../i18n";

export type ByteInputFormat = "auto" | "base64" | "hex" | "java_bytes" | "utf8";
export type KeyInputFormat = "utf8" | "hex" | "base64";
export type CipherAlgorithm = "aes" | "des" | "3des" | "rc4" | "xor" | "base64_custom";
export type BlockMode = "CBC" | "ECB" | "CTR" | "CFB" | "OFB" | "GCM";
export type PaddingMode = "pkcs7" | "zero" | "none";
export type CipherDirection = "decrypt" | "encrypt";

export interface CipherRequest {
  algorithm: CipherAlgorithm;
  direction: CipherDirection;
  input: string;
  inputFormat: ByteInputFormat;
  key: string;
  keyFormat: KeyInputFormat;
  iv?: string;
  ivFormat?: KeyInputFormat;
  mode?: BlockMode;
  padding?: PaddingMode;
  customAlphabet?: string;
}

export interface CipherResult {
  bytes: Uint8Array;
  utf8: string;
  hex: string;
  base64: string;
  printableRatio: number;
  summary: string;
}

export function stripOuterQuotes(input: string): string {
  const s = input.trim();
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    return s.slice(1, -1);
  }
  return s;
}

export function bytesToHex(bytes: Uint8Array, sep = ""): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    if (i > 0 && sep) out += sep;
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function bytesToBase64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

export function hexToBytes(raw: string): Uint8Array | null {
  const cleaned = stripOuterQuotes(raw)
    .replace(/^0x/i, "")
    .replace(/\\x/gi, "")
    .replace(/[\s:_-]+/g, "");
  if (cleaned.length === 0 || cleaned.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(cleaned)) {
    return null;
  }
  const out = new Uint8Array(cleaned.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(cleaned.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function base64ToBytes(raw: string): Uint8Array | null {
  const cleaned = stripOuterQuotes(raw)
    .replace(/\s+/g, "")
    .replace(/-/g, "+")
    .replace(/_/g, "/");
  if (cleaned.length < 2 || !/^[A-Za-z0-9+/]+={0,2}$/.test(cleaned)) {
    return null;
  }
  const rem = cleaned.length % 4;
  if (rem === 1) return null;
  const padded = rem === 0 ? cleaned : cleaned + "=".repeat(4 - rem);
  try {
    const bin = atob(padded);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  } catch {
    return null;
  }
}

export function javaByteArrayToBytes(raw: string): Uint8Array | null {
  const s = raw.trim();
  const braceMatch = s.match(/\{([^{}]+)\}/);
  const body = braceMatch ? braceMatch[1] : s;
  const tokens = body
    .split(/[\s,]+/)
    .map((t) => t.trim())
    .filter(Boolean);
  if (tokens.length < 2) return null;

  const bytes: number[] = [];
  for (const tok of tokens) {
    const clean = tok.replace(/^\(byte\)\s*/i, "");
    let n: number;
    if (/^-?0x[0-9a-f]+$/i.test(clean)) {
      n = Number.parseInt(clean, 16);
    } else if (/^-?\d+$/.test(clean)) {
      n = Number.parseInt(clean, 10);
    } else {
      return null;
    }
    if (!Number.isFinite(n) || n < -128 || n > 255) return null;
    bytes.push((n + 256) & 0xff);
  }
  return new Uint8Array(bytes);
}

export function parseInputBytes(raw: string, format: ByteInputFormat): {
  bytes: Uint8Array;
  detectedFormat: string;
} {
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new Error(biStatic("输入内容不能为空", "Input cannot be empty"));
  }
  if (format === "utf8") {
    return { bytes: new TextEncoder().encode(raw), detectedFormat: "UTF-8" };
  }
  if (format === "hex") {
    const b = hexToBytes(trimmed);
    if (!b) throw new Error(biStatic("输入不是有效的十六进制 (Hex) 字节串", "Input is not a valid Hex byte string"));
    return { bytes: b, detectedFormat: "Hex" };
  }
  if (format === "base64") {
    const b = base64ToBytes(trimmed);
    if (!b) throw new Error(biStatic("输入不是有效的 Base64 字符串", "Input is not a valid Base64 string"));
    return { bytes: b, detectedFormat: "Base64" };
  }
  if (format === "java_bytes") {
    const b = javaByteArrayToBytes(trimmed);
    if (!b) throw new Error(biStatic("输入不是有效的 Java byte[] 数组格式", "Input is not a valid Java byte[] array"));
    return { bytes: b, detectedFormat: "Java byte[]" };
  }

  // Auto mode: Java byte[] -> Hex -> Base64 -> UTF-8
  const jb = javaByteArrayToBytes(trimmed);
  if (jb) return { bytes: jb, detectedFormat: "Java byte[]" };

  const inner = stripOuterQuotes(trimmed);
  const hx = hexToBytes(inner);
  // Treat as Hex only when length >= 8 bytes (16 hex chars) or explicitly prefixed/delimited
  const explicitHexHint = /^0x|\\x|[\s:]/.test(inner);
  if (hx && (hx.length >= 8 || (explicitHexHint && hx.length >= 2))) {
    // Disambiguate pure-hex vs base64: if it contains only hex chars and has even length >= 16,
    // Hex is overwhelmingly likely for ciphertext blobs (e.g. 32/48/64 hex chars = 16/24/32 bytes).
    return { bytes: hx, detectedFormat: "Hex" };
  }

  const b64 = base64ToBytes(inner);
  if (b64 && b64.length >= 1) {
    return { bytes: b64, detectedFormat: "Base64" };
  }

  if (hx) {
    return { bytes: hx, detectedFormat: "Hex" };
  }

  return { bytes: new TextEncoder().encode(inner), detectedFormat: "UTF-8" };
}

export function parseKeyOrIv(raw: string, format: KeyInputFormat, label: string): Uint8Array {
  if (!raw) return new Uint8Array(0);
  if (format === "utf8") {
    return new TextEncoder().encode(raw);
  }
  if (format === "hex") {
    const b = hexToBytes(raw);
    if (!b) throw new Error(biStatic(`${label} 不是有效的 Hex 十六进制`, `${label} is not valid Hex`));
    return b;
  }
  const b = base64ToBytes(raw);
  if (!b) throw new Error(biStatic(`${label} 不是有效的 Base64`, `${label} is not valid Base64`));
  return b;
}

export function analyzeUtf8(bytes: Uint8Array): { utf8: string; printableRatio: number } {
  const utf8 = new TextDecoder("utf-8", { fatal: false }).decode(bytes);
  let printable = 0;
  for (let i = 0; i < utf8.length; i++) {
    const c = utf8.charCodeAt(i);
    if (c === 9 || c === 10 || c === 13 || (c >= 32 && c !== 127 && c !== 0xfffd)) {
      printable++;
    }
  }
  return {
    utf8,
    printableRatio: utf8.length > 0 ? printable / utf8.length : 0,
  };
}

function buildResult(bytes: Uint8Array, summary: string): CipherResult {
  const { utf8, printableRatio } = analyzeUtf8(bytes);
  return {
    bytes,
    utf8,
    hex: bytesToHex(bytes),
    base64: bytesToBase64(bytes),
    printableRatio,
    summary,
  };
}

// ============================= Padding =============================

function applyPadding(data: Uint8Array, blockSize: number, padding: PaddingMode): Uint8Array {
  if (padding === "none") {
    if (data.length % blockSize !== 0) {
      throw new Error(
        biStatic(
          `NoPadding 模式下数据长度 (${data.length}) 必须是 ${blockSize} 的整数倍`,
          `In NoPadding mode, data length (${data.length}) must be a multiple of ${blockSize}`,
        ),
      );
    }
    return data;
  }
  if (padding === "zero") {
    const rem = data.length % blockSize;
    if (rem === 0 && data.length > 0) return data;
    const out = new Uint8Array(data.length + (blockSize - rem));
    out.set(data);
    return out;
  }
  // PKCS7 / PKCS5
  const padLen = blockSize - (data.length % blockSize);
  const out = new Uint8Array(data.length + padLen);
  out.set(data);
  out.fill(padLen, data.length);
  return out;
}

function removePadding(data: Uint8Array, blockSize: number, padding: PaddingMode): Uint8Array {
  if (padding === "none") return data;
  if (padding === "zero") {
    let end = data.length;
    while (end > 0 && data[end - 1] === 0) end--;
    return data.slice(0, end);
  }
  // PKCS7 / PKCS5
  if (data.length === 0 || data.length % blockSize !== 0) {
    throw new Error(
      biStatic(
        `密文长度 (${data.length}) 不是分组大小 ${blockSize} 的整数倍`,
        `Ciphertext length (${data.length}) is not a multiple of block size ${blockSize}`,
      ),
    );
  }
  const padLen = data[data.length - 1];
  if (padLen < 1 || padLen > blockSize) {
    throw new Error(
      biStatic(
        `PKCS7 填充校验失败 (末字节 0x${padLen.toString(16)})：请核对密钥、IV、工作模式或切换为 NoPadding 查看原始字节`,
        `Invalid PKCS7 padding (last byte 0x${padLen.toString(16)}): verify Key, IV, Mode, or switch to NoPadding to inspect raw bytes`,
      ),
    );
  }
  for (let i = data.length - padLen; i < data.length; i++) {
    if (data[i] !== padLen) {
      throw new Error(
        biStatic(
          `PKCS7 填充字节不一致：请核对密钥、IV、工作模式或切换为 NoPadding 查看原始字节`,
          `Inconsistent PKCS7 padding bytes: verify Key, IV, Mode, or switch to NoPadding to inspect raw bytes`,
        ),
      );
    }
  }
  return data.slice(0, data.length - padLen);
}

// ============================= AES (FIPS 197) =============================

const AES_SBOX = new Uint8Array([
  0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
  0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
  0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
  0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
  0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
  0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
  0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
  0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
  0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
  0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
  0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
  0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
  0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
  0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
  0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
  0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
]);

const AES_INV_SBOX = new Uint8Array(256);
for (let i = 0; i < 256; i++) {
  AES_INV_SBOX[AES_SBOX[i]] = i;
}

const AES_RCON = [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

function xtime(a: number): number {
  return ((a << 1) ^ (a & 0x80 ? 0x1b : 0)) & 0xff;
}

function gmul(a: number, b: number): number {
  let p = 0;
  let aa = a;
  let bb = b;
  for (let i = 0; i < 8; i++) {
    if (bb & 1) p ^= aa;
    aa = xtime(aa);
    bb >>= 1;
  }
  return p;
}

function aesExpandKey(key: Uint8Array): { roundKeys: Uint8Array; rounds: number } {
  const keyLen = key.length;
  if (keyLen !== 16 && keyLen !== 24 && keyLen !== 32) {
    throw new Error(
      biStatic(
        `AES 密钥长度必须为 16 (AES-128)、24 (AES-192) 或 32 (AES-256) 字节，当前为 ${keyLen} 字节`,
        `AES key length must be 16 (AES-128), 24 (AES-192), or 32 (AES-256) bytes, got ${keyLen}`,
      ),
    );
  }
  const nk = keyLen / 4;
  const nr = nk + 6;
  const totalWords = 4 * (nr + 1);
  const w = new Uint8Array(totalWords * 4);
  w.set(key);

  const temp = new Uint8Array(4);
  for (let i = nk; i < totalWords; i++) {
    temp[0] = w[(i - 1) * 4];
    temp[1] = w[(i - 1) * 4 + 1];
    temp[2] = w[(i - 1) * 4 + 2];
    temp[3] = w[(i - 1) * 4 + 3];

    if (i % nk === 0) {
      const t0 = temp[0];
      temp[0] = AES_SBOX[temp[1]] ^ AES_RCON[i / nk];
      temp[1] = AES_SBOX[temp[2]];
      temp[2] = AES_SBOX[temp[3]];
      temp[3] = AES_SBOX[t0];
    } else if (nk > 6 && i % nk === 4) {
      temp[0] = AES_SBOX[temp[0]];
      temp[1] = AES_SBOX[temp[1]];
      temp[2] = AES_SBOX[temp[2]];
      temp[3] = AES_SBOX[temp[3]];
    }

    const prevOff = (i - nk) * 4;
    const curOff = i * 4;
    w[curOff] = w[prevOff] ^ temp[0];
    w[curOff + 1] = w[prevOff + 1] ^ temp[1];
    w[curOff + 2] = w[prevOff + 2] ^ temp[2];
    w[curOff + 3] = w[prevOff + 3] ^ temp[3];
  }
  return { roundKeys: w, rounds: nr };
}

function aesEncryptBlock(input: Uint8Array, roundKeys: Uint8Array, rounds: number): Uint8Array {
  const s = new Uint8Array(input);
  // AddRoundKey 0
  for (let i = 0; i < 16; i++) s[i] ^= roundKeys[i];

  for (let r = 1; r <= rounds; r++) {
    // SubBytes
    for (let i = 0; i < 16; i++) s[i] = AES_SBOX[s[i]];
    // ShiftRows (column-major layout: row = i % 4, col = floor(i / 4))
    let t = s[1];
    s[1] = s[5];
    s[5] = s[9];
    s[9] = s[13];
    s[13] = t;

    t = s[2];
    s[2] = s[10];
    s[10] = t;
    t = s[6];
    s[6] = s[14];
    s[14] = t;

    t = s[15];
    s[15] = s[11];
    s[11] = s[7];
    s[7] = s[3];
    s[3] = t;

    // MixColumns (except final round)
    if (r < rounds) {
      for (let c = 0; c < 4; c++) {
        const i = c * 4;
        const a0 = s[i];
        const a1 = s[i + 1];
        const a2 = s[i + 2];
        const a3 = s[i + 3];
        const u = a0 ^ a1 ^ a2 ^ a3;
        s[i] = a0 ^ u ^ xtime(a0 ^ a1);
        s[i + 1] = a1 ^ u ^ xtime(a1 ^ a2);
        s[i + 2] = a2 ^ u ^ xtime(a2 ^ a3);
        s[i + 3] = a3 ^ u ^ xtime(a3 ^ a0);
      }
    }

    // AddRoundKey r
    const rkOff = r * 16;
    for (let i = 0; i < 16; i++) s[i] ^= roundKeys[rkOff + i];
  }
  return s;
}

function aesDecryptBlock(input: Uint8Array, roundKeys: Uint8Array, rounds: number): Uint8Array {
  const s = new Uint8Array(input);
  const lastOff = rounds * 16;
  for (let i = 0; i < 16; i++) s[i] ^= roundKeys[lastOff + i];

  for (let r = rounds - 1; r >= 0; r--) {
    // InvShiftRows
    let t = s[13];
    s[13] = s[9];
    s[9] = s[5];
    s[5] = s[1];
    s[1] = t;

    t = s[2];
    s[2] = s[10];
    s[10] = t;
    t = s[6];
    s[6] = s[14];
    s[14] = t;

    t = s[3];
    s[3] = s[7];
    s[7] = s[11];
    s[11] = s[15];
    s[15] = t;

    // InvSubBytes
    for (let i = 0; i < 16; i++) s[i] = AES_INV_SBOX[s[i]];

    // AddRoundKey r
    const rkOff = r * 16;
    for (let i = 0; i < 16; i++) s[i] ^= roundKeys[rkOff + i];

    // InvMixColumns (except round 0)
    if (r > 0) {
      for (let c = 0; c < 4; c++) {
        const i = c * 4;
        const a0 = s[i];
        const a1 = s[i + 1];
        const a2 = s[i + 2];
        const a3 = s[i + 3];
        s[i] = gmul(a0, 14) ^ gmul(a1, 11) ^ gmul(a2, 13) ^ gmul(a3, 9);
        s[i + 1] = gmul(a0, 9) ^ gmul(a1, 14) ^ gmul(a2, 11) ^ gmul(a3, 13);
        s[i + 2] = gmul(a0, 13) ^ gmul(a1, 9) ^ gmul(a2, 14) ^ gmul(a3, 11);
        s[i + 3] = gmul(a0, 11) ^ gmul(a1, 13) ^ gmul(a2, 9) ^ gmul(a3, 14);
      }
    }
  }
  return s;
}

// ============================= DES & 3DES (FIPS 46-3) =============================

const DES_IP = [
  58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4,
  62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
  57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
  61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
];

const DES_FP = [
  40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31,
  38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29,
  36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
  34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25,
];

const DES_PC1 = [
  57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18,
  10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36,
  63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22,
  14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4,
];

const DES_PC2 = [
  14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10,
  23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2,
  41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48,
  44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
];

const DES_SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];

const DES_E = [
  32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9,
  8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17,
  16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25,
  24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
];

const DES_P = [
  16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10,
  2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25,
];

const DES_SBOX: number[][] = [
  [
    14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7,
    0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8,
    4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0,
    15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13,
  ],
  [
    15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10,
    3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5,
    0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15,
    13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9,
  ],
  [
    10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8,
    13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1,
    13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7,
    1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12,
  ],
  [
    7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15,
    13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9,
    10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4,
    3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14,
  ],
  [
    2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9,
    14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6,
    4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14,
    11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3,
  ],
  [
    12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11,
    10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8,
    9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6,
    4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13,
  ],
  [
    4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1,
    13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6,
    1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2,
    6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12,
  ],
  [
    13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7,
    1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2,
    7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8,
    2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11,
  ],
];

function bytesToBits(bytes: Uint8Array): Uint8Array {
  const bits = new Uint8Array(bytes.length * 8);
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    for (let j = 0; j < 8; j++) {
      bits[i * 8 + j] = (b >>> (7 - j)) & 1;
    }
  }
  return bits;
}

function bitsToBytes(bits: Uint8Array): Uint8Array {
  const out = new Uint8Array(bits.length / 8);
  for (let i = 0; i < out.length; i++) {
    let v = 0;
    for (let j = 0; j < 8; j++) {
      v = (v << 1) | bits[i * 8 + j];
    }
    out[i] = v;
  }
  return out;
}

function permute(bits: Uint8Array, table: number[]): Uint8Array {
  const out = new Uint8Array(table.length);
  for (let i = 0; i < table.length; i++) {
    out[i] = bits[table[i] - 1];
  }
  return out;
}

function rotateLeft28(half: Uint8Array, shift: number): Uint8Array {
  const out = new Uint8Array(28);
  for (let i = 0; i < 28; i++) {
    out[i] = half[(i + shift) % 28];
  }
  return out;
}

function desGenerateSubkeys(key8: Uint8Array): Uint8Array[] {
  const kBits = bytesToBits(key8);
  const cd = permute(kBits, DES_PC1);
  let c: Uint8Array = cd.slice(0, 28);
  let d: Uint8Array = cd.slice(28, 56);
  const subkeys: Uint8Array[] = [];
  for (let r = 0; r < 16; r++) {
    c = rotateLeft28(c, DES_SHIFTS[r]);
    d = rotateLeft28(d, DES_SHIFTS[r]);
    const merged = new Uint8Array(56);
    merged.set(c, 0);
    merged.set(d, 28);
    subkeys.push(permute(merged, DES_PC2));
  }
  return subkeys;
}

function desFeistel(right32: Uint8Array, subkey48: Uint8Array): Uint8Array {
  const expanded = permute(right32, DES_E);
  for (let i = 0; i < 48; i++) expanded[i] ^= subkey48[i];
  const sOut = new Uint8Array(32);
  for (let box = 0; box < 8; box++) {
    const off = box * 6;
    const row = (expanded[off] << 1) | expanded[off + 5];
    const col =
      (expanded[off + 1] << 3) |
      (expanded[off + 2] << 2) |
      (expanded[off + 3] << 1) |
      expanded[off + 4];
    const val = DES_SBOX[box][row * 16 + col];
    const outOff = box * 4;
    sOut[outOff] = (val >>> 3) & 1;
    sOut[outOff + 1] = (val >>> 2) & 1;
    sOut[outOff + 2] = (val >>> 1) & 1;
    sOut[outOff + 3] = val & 1;
  }
  return permute(sOut, DES_P);
}

function desProcessBlock(block8: Uint8Array, subkeys: Uint8Array[], decrypt: boolean): Uint8Array {
  const ip = permute(bytesToBits(block8), DES_IP);
  let l = ip.slice(0, 32);
  let r = ip.slice(32, 64);

  for (let round = 0; round < 16; round++) {
    const sk = decrypt ? subkeys[15 - round] : subkeys[round];
    const f = desFeistel(r, sk);
    const nextR = new Uint8Array(32);
    for (let i = 0; i < 32; i++) nextR[i] = l[i] ^ f[i];
    l = r;
    r = nextR;
  }
  const combined = new Uint8Array(64);
  combined.set(r, 0);
  combined.set(l, 32);
  return bitsToBytes(permute(combined, DES_FP));
}

// ============================= Generic Block Modes =============================

function runBlockCipherMode(
  data: Uint8Array,
  blockSize: number,
  mode: BlockMode,
  padding: PaddingMode,
  direction: CipherDirection,
  ivIn: Uint8Array,
  encryptBlock: (b: Uint8Array) => Uint8Array,
  decryptBlock: (b: Uint8Array) => Uint8Array,
): Uint8Array {
  const iv = new Uint8Array(blockSize);
  if (ivIn.length > 0) {
    if (ivIn.length !== blockSize) {
      throw new Error(
        biStatic(
          `${mode} 模式下 IV 长度必须为 ${blockSize} 字节（留空则默认全 0），当前为 ${ivIn.length} 字节`,
          `${mode} mode requires a ${blockSize}-byte IV (leave empty for all zeros), got ${ivIn.length}`,
        ),
      );
    }
    iv.set(ivIn);
  }

  if (mode === "CTR") {
    const counter = new Uint8Array(iv);
    const out = new Uint8Array(data.length);
    for (let offset = 0; offset < data.length; offset += blockSize) {
      const keystream = encryptBlock(counter);
      const chunkLen = Math.min(blockSize, data.length - offset);
      for (let i = 0; i < chunkLen; i++) {
        out[offset + i] = data[offset + i] ^ keystream[i];
      }
      // Increment big-endian counter
      for (let i = blockSize - 1; i >= 0; i--) {
        counter[i] = (counter[i] + 1) & 0xff;
        if (counter[i] !== 0) break;
      }
    }
    return out;
  }

  if (mode === "OFB") {
    let feedback: Uint8Array = new Uint8Array(iv);
    const out = new Uint8Array(data.length);
    for (let offset = 0; offset < data.length; offset += blockSize) {
      feedback = encryptBlock(feedback);
      const chunkLen = Math.min(blockSize, data.length - offset);
      for (let i = 0; i < chunkLen; i++) {
        out[offset + i] = data[offset + i] ^ feedback[i];
      }
    }
    return out;
  }

  if (mode === "CFB") {
    let feedback: Uint8Array = new Uint8Array(iv);
    const out = new Uint8Array(data.length);
    for (let offset = 0; offset < data.length; offset += blockSize) {
      const keystream = encryptBlock(feedback);
      const chunkLen = Math.min(blockSize, data.length - offset);
      const nextFeedback = new Uint8Array(blockSize);
      for (let i = 0; i < chunkLen; i++) {
        const outByte = data[offset + i] ^ keystream[i];
        out[offset + i] = outByte;
        nextFeedback[i] = direction === "encrypt" ? outByte : data[offset + i];
      }
      feedback = nextFeedback;
    }
    return out;
  }

  // ECB / CBC require full block alignment
  if (direction === "encrypt") {
    const padded = applyPadding(data, blockSize, padding);
    const out = new Uint8Array(padded.length);
    let prev: Uint8Array = iv;
    for (let offset = 0; offset < padded.length; offset += blockSize) {
      const blk = padded.slice(offset, offset + blockSize);
      if (mode === "CBC") {
        for (let i = 0; i < blockSize; i++) blk[i] ^= prev[i];
      }
      const enc = encryptBlock(blk);
      out.set(enc, offset);
      prev = enc;
    }
    return out;
  } else {
    if (data.length === 0 || data.length % blockSize !== 0) {
      throw new Error(
        biStatic(
          `${mode} 解密要求密文字节长度 (${data.length}) 必须是分组大小 ${blockSize} 的整数倍（请检查输入编码是否为 Base64/Hex）`,
          `${mode} decryption requires ciphertext length (${data.length}) to be a multiple of ${blockSize} (check Base64/Hex input format)`,
        ),
      );
    }
    const raw = new Uint8Array(data.length);
    let prev: Uint8Array = iv;
    for (let offset = 0; offset < data.length; offset += blockSize) {
      const blk = data.slice(offset, offset + blockSize);
      const dec = decryptBlock(blk);
      if (mode === "CBC") {
        for (let i = 0; i < blockSize; i++) dec[i] ^= prev[i];
      }
      raw.set(dec, offset);
      prev = blk;
    }
    return removePadding(raw, blockSize, padding);
  }
}

// ============================= RC4 =============================

export function rc4Transform(data: Uint8Array, key: Uint8Array): Uint8Array {
  if (key.length === 0) throw new Error(biStatic("RC4 密钥不能为空", "RC4 key cannot be empty"));
  const s = new Uint8Array(256);
  for (let i = 0; i < 256; i++) s[i] = i;
  let j = 0;
  for (let i = 0; i < 256; i++) {
    j = (j + s[i] + key[i % key.length]) & 0xff;
    const tmp = s[i];
    s[i] = s[j];
    s[j] = tmp;
  }
  const out = new Uint8Array(data.length);
  let i = 0;
  j = 0;
  for (let k = 0; k < data.length; k++) {
    i = (i + 1) & 0xff;
    j = (j + s[i]) & 0xff;
    const tmp = s[i];
    s[i] = s[j];
    s[j] = tmp;
    const ks = s[(s[i] + s[j]) & 0xff];
    out[k] = data[k] ^ ks;
  }
  return out;
}

// ============================= Custom Base64 / Base32 / Base58 =============================

const STD_B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

export function decodeCustomBase64(raw: string, alphabet: string): Uint8Array {
  const alpha = alphabet.trim();
  if (alpha.length !== 64) {
    throw new Error(
      biStatic(
        `自定义 Base64 码表长度必须为 64 个不重复字符，当前为 ${alpha.length}`,
        `Custom Base64 alphabet must be 64 unique characters, got ${alpha.length}`,
      ),
    );
  }
  const map = new Map<string, string>();
  for (let i = 0; i < 64; i++) {
    if (map.has(alpha[i])) {
      throw new Error(
        biStatic(
          `自定义 Base64 码表存在重复字符 '${alpha[i]}'`,
          `Duplicate character '${alpha[i]}' in custom Base64 alphabet`,
        ),
      );
    }
    map.set(alpha[i], STD_B64[i]);
  }
  const cleaned = stripOuterQuotes(raw).replace(/\s+/g, "");
  let translated = "";
  for (const ch of cleaned) {
    if (ch === "=") {
      translated += "=";
    } else {
      const mapped = map.get(ch);
      if (!mapped) {
        throw new Error(
          biStatic(
            `输入中包含不在自定义码表中的字符 '${ch}'`,
            `Input contains character '${ch}' not found in custom alphabet`,
          ),
        );
      }
      translated += mapped;
    }
  }
  const bytes = base64ToBytes(translated);
  if (!bytes) throw new Error(biStatic("自定义 Base64 解码失败", "Custom Base64 decode failed"));
  return bytes;
}

export function encodeCustomBase64(data: Uint8Array, alphabet: string): string {
  const alpha = alphabet.trim();
  if (alpha.length !== 64) {
    throw new Error(
      biStatic(
        `自定义 Base64 码表长度必须为 64，当前为 ${alpha.length}`,
        `Custom Base64 alphabet length must be 64, got ${alpha.length}`,
      ),
    );
  }
  const std = bytesToBase64(data);
  let out = "";
  for (const ch of std) {
    if (ch === "=") out += "=";
    else {
      const idx = STD_B64.indexOf(ch);
      out += idx >= 0 ? alpha[idx] : ch;
    }
  }
  return out;
}

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function decodeBase32(raw: string): Uint8Array | null {
  const cleaned = stripOuterQuotes(raw).replace(/[\s=-]+/g, "").toUpperCase();
  if (cleaned.length < 4 || !/^[A-Z2-7]+$/.test(cleaned)) return null;
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const ch of cleaned) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) return null;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return out.length > 0 ? new Uint8Array(out) : null;
}

const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

export function decodeBase58(raw: string): Uint8Array | null {
  const s = stripOuterQuotes(raw).trim();
  if (s.length < 4 || !/^[1-9A-HJ-NP-Za-km-z]+$/.test(s)) return null;
  const bytes = [0];
  for (const ch of s) {
    const val = BASE58_ALPHABET.indexOf(ch);
    if (val === -1) return null;
    let carry = val;
    for (let j = 0; j < bytes.length; j++) {
      carry += bytes[j] * 58;
      bytes[j] = carry & 0xff;
      carry >>= 8;
    }
    while (carry > 0) {
      bytes.push(carry & 0xff);
      carry >>= 8;
    }
  }
  for (let i = 0; i < s.length && s[i] === "1"; i++) {
    bytes.push(0);
  }
  return new Uint8Array(bytes.reverse());
}

// ============================= Single-Byte XOR Brute Force =============================

export function bruteForceSingleByteXor(
  data: Uint8Array,
  topK = 5,
): { keyByte: number; score: number; preview: string }[] {
  if (data.length === 0 || data.length > 4096) return [];
  const results: { keyByte: number; score: number; preview: string }[] = [];
  for (let k = 1; k < 256; k++) {
    let score = 0;
    const out = new Uint8Array(data.length);
    for (let i = 0; i < data.length; i++) {
      const b = data[i] ^ k;
      out[i] = b;
      if ((b >= 0x61 && b <= 0x7a) || (b >= 0x41 && b <= 0x5a)) score += 3;
      else if (b === 0x20 || (b >= 0x30 && b <= 0x39)) score += 2;
      else if (b >= 0x21 && b <= 0x7e) score += 1;
      else if (b === 0x0a || b === 0x0d || b === 0x09) score += 1;
      else score -= 6;
    }
    if (score > data.length * 1.2) {
      const preview = new TextDecoder("utf-8", { fatal: false }).decode(out);
      results.push({ keyByte: k, score, preview });
    }
  }
  results.sort((a, b) => b.score - a.score);
  return results.slice(0, topK);
}

// ============================= Pure TS MD5 (RFC 1321) =============================

const MD5_S = [
  7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
  5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
  4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
  6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

const MD5_K = new Uint32Array(64);
for (let i = 0; i < 64; i++) {
  MD5_K[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 0x100000000) >>> 0;
}

export function md5Hex(input: Uint8Array | string): string {
  const msg = typeof input === "string" ? new TextEncoder().encode(input) : input;
  const origBitLen = msg.length * 8;
  const padLen = ((56 - ((msg.length + 1) % 64)) + 64) % 64;
  const buf = new Uint8Array(msg.length + 1 + padLen + 8);
  buf.set(msg);
  buf[msg.length] = 0x80;
  const view = new DataView(buf.buffer);
  view.setUint32(buf.length - 8, origBitLen >>> 0, true);
  view.setUint32(buf.length - 4, Math.floor(origBitLen / 0x100000000) >>> 0, true);

  let a0 = 0x67452301;
  let b0 = 0xefcdab89;
  let c0 = 0x98badcfe;
  let d0 = 0x10325476;

  const m = new Uint32Array(16);
  for (let off = 0; off < buf.length; off += 64) {
    for (let i = 0; i < 16; i++) m[i] = view.getUint32(off + i * 4, true);
    let a = a0;
    let b = b0;
    let c = c0;
    let d = d0;
    for (let i = 0; i < 64; i++) {
      let f: number;
      let g: number;
      if (i < 16) {
        f = (b & c) | (~b & d);
        g = i;
      } else if (i < 32) {
        f = (d & b) | (~d & c);
        g = (5 * i + 1) % 16;
      } else if (i < 48) {
        f = b ^ c ^ d;
        g = (3 * i + 5) % 16;
      } else {
        f = c ^ (b | ~d);
        g = (7 * i) % 16;
      }
      const sum = (a + f + MD5_K[i] + m[g]) >>> 0;
      const rot = ((sum << MD5_S[i]) | (sum >>> (32 - MD5_S[i]))) >>> 0;
      a = d;
      d = c;
      c = b;
      b = (b + rot) >>> 0;
    }
    a0 = (a0 + a) >>> 0;
    b0 = (b0 + b) >>> 0;
    c0 = (c0 + c) >>> 0;
    d0 = (d0 + d) >>> 0;
  }

  const out = new Uint8Array(16);
  const ov = new DataView(out.buffer);
  ov.setUint32(0, a0, true);
  ov.setUint32(4, b0, true);
  ov.setUint32(8, c0, true);
  ov.setUint32(12, d0, true);
  return bytesToHex(out);
}

// ============================= Unified Cipher Runner =============================

export async function runCipher(req: CipherRequest): Promise<CipherResult> {
  const direction = req.direction;

  if (req.algorithm === "base64_custom") {
    const alphabet = req.customAlphabet?.trim() || STD_B64;
    if (direction === "decrypt") {
      const out = decodeCustomBase64(req.input, alphabet);
      return buildResult(
        out,
        biStatic(`自定义码表 Base64 解码 (${out.length} 字节)`, `Custom Base64 Decode (${out.length} B)`),
      );
    }
    const { bytes } = parseInputBytes(req.input, req.inputFormat === "auto" ? "utf8" : req.inputFormat);
    const encoded = encodeCustomBase64(bytes, alphabet);
    return buildResult(
      new TextEncoder().encode(encoded),
      biStatic(`自定义码表 Base64 编码 (${encoded.length} 字符)`, `Custom Base64 Encode (${encoded.length} chars)`),
    );
  }

  const effectiveInputFmt: ByteInputFormat =
    req.inputFormat === "auto" && direction === "encrypt" ? "utf8" : req.inputFormat;
  const { bytes: data, detectedFormat } = parseInputBytes(req.input, effectiveInputFmt);
  const key = parseKeyOrIv(req.key, req.keyFormat, biStatic("密钥 Key", "Key"));
  const iv = parseKeyOrIv(req.iv ?? "", req.ivFormat ?? req.keyFormat, biStatic("初始向量 IV", "IV"));
  const mode: BlockMode = req.mode ?? "CBC";
  const padding: PaddingMode = req.padding ?? "pkcs7";
  const opLabel = direction === "decrypt" ? biStatic("解密", "Decrypt") : biStatic("加密", "Encrypt");

  if (req.algorithm === "xor") {
    if (key.length === 0) throw new Error(biStatic("XOR 密钥不能为空", "XOR key cannot be empty"));
    const out = new Uint8Array(data.length);
    for (let i = 0; i < data.length; i++) {
      out[i] = data[i] ^ key[i % key.length];
    }
    return buildResult(out, `XOR (${detectedFormat} ${data.length}B, Key ${key.length}B)`);
  }

  if (req.algorithm === "rc4") {
    const out = rc4Transform(data, key);
    return buildResult(out, `RC4 (${detectedFormat} ${data.length}B, Key ${key.length}B)`);
  }

  if (req.algorithm === "aes") {
    if (mode === "GCM") {
      if (typeof crypto === "undefined" || !crypto.subtle) {
        throw new Error(biStatic("当前运行环境不支持 WebCrypto AES-GCM", "WebCrypto AES-GCM is unavailable in this runtime"));
      }
      if (key.length !== 16 && key.length !== 24 && key.length !== 32) {
        throw new Error(
          biStatic(
            `AES-GCM 密钥长度必须为 16/24/32 字节，当前为 ${key.length} 字节`,
            `AES-GCM key length must be 16/24/32 bytes, got ${key.length}`,
          ),
        );
      }
      const gcmIv = iv.length > 0 ? iv : new Uint8Array(12);
      const rawKey = new Uint8Array(key);
      const rawData = new Uint8Array(data);
      const rawIv = new Uint8Array(gcmIv);
      const cryptoKey = await crypto.subtle.importKey(
        "raw",
        rawKey,
        { name: "AES-GCM" },
        false,
        [direction],
      );
      const buf =
        direction === "decrypt"
          ? await crypto.subtle.decrypt({ name: "AES-GCM", iv: rawIv }, cryptoKey, rawData)
          : await crypto.subtle.encrypt({ name: "AES-GCM", iv: rawIv }, cryptoKey, rawData);
      const out = new Uint8Array(buf);
      return buildResult(
        out,
        `AES-${key.length * 8}-GCM ${opLabel} (${detectedFormat} -> ${out.length}B)`,
      );
    }

    const { roundKeys, rounds } = aesExpandKey(key);
    const out = runBlockCipherMode(
      data,
      16,
      mode,
      padding,
      direction,
      iv,
      (b) => aesEncryptBlock(b, roundKeys, rounds),
      (b) => aesDecryptBlock(b, roundKeys, rounds),
    );
    return buildResult(
      out,
      `AES-${key.length * 8}/${mode}/${padding.toUpperCase()} ${opLabel} (${detectedFormat} -> ${out.length}B)`,
    );
  }

  if (req.algorithm === "des") {
    if (key.length < 8) {
      throw new Error(
        biStatic(
          `DES 密钥长度必须为 8 字节，当前为 ${key.length} 字节`,
          `DES key length must be 8 bytes, got ${key.length}`,
        ),
      );
    }
    const key8 = key.slice(0, 8);
    const subkeys = desGenerateSubkeys(key8);
    const desMode: BlockMode = mode === "GCM" ? "CBC" : mode;
    const out = runBlockCipherMode(
      data,
      8,
      desMode,
      padding,
      direction,
      iv,
      (b) => desProcessBlock(b, subkeys, false),
      (b) => desProcessBlock(b, subkeys, true),
    );
    return buildResult(
      out,
      `DES/${desMode}/${padding.toUpperCase()} ${opLabel} (${detectedFormat} -> ${out.length}B)`,
    );
  }

  if (req.algorithm === "3des") {
    if (key.length !== 16 && key.length !== 24) {
      throw new Error(
        biStatic(
          `3DES (DESede) 密钥长度必须为 16 字节 (EDE2) 或 24 字节 (EDE3)，当前为 ${key.length} 字节`,
          `3DES (DESede) key length must be 16 bytes (EDE2) or 24 bytes (EDE3), got ${key.length}`,
        ),
      );
    }
    const sk1 = desGenerateSubkeys(key.slice(0, 8));
    const sk2 = desGenerateSubkeys(key.slice(8, 16));
    const sk3 = key.length === 24 ? desGenerateSubkeys(key.slice(16, 24)) : sk1;
    const desMode: BlockMode = mode === "GCM" ? "CBC" : mode;
    const out = runBlockCipherMode(
      data,
      8,
      desMode,
      padding,
      direction,
      iv,
      (b) => desProcessBlock(desProcessBlock(desProcessBlock(b, sk1, false), sk2, true), sk3, false),
      (b) => desProcessBlock(desProcessBlock(desProcessBlock(b, sk3, true), sk2, false), sk1, true),
    );
    return buildResult(
      out,
      `3DES-${key.length === 24 ? "EDE3" : "EDE2"}/${desMode}/${padding.toUpperCase()} ${opLabel} (${detectedFormat} -> ${out.length}B)`,
    );
  }

  throw new Error(biStatic(`不支持的算法: ${req.algorithm}`, `Unsupported algorithm: ${req.algorithm}`));
}
