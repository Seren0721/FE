import { describe, expect, it } from "vitest";
import { biStatic, getLocale, setGlobalLocale, toggleGlobalLocale } from "./i18n";
import { getCodeModeLabel } from "./workbenchTypes";
import {
  findMemberLineInJava,
  inspectCursorContext,
  resolveSymbolAtPosition,
} from "./utils/symbolJump";
import {
  decodeHex,
  decodeJavaByteArray,
  decodeJwt,
  decodeTimestamp,
  decodeUnicodeEscapes,
  decodeUrlEncoding,
  decodeXor,
  md5Hex,
  runAllDecoders,
  runCipher,
  tryAutoDecompress,
} from "./utils/decoder";

const SAMPLE_JAVA = `package com.fe.demo.ui;

import com.fe.demo.net.ApiClient;
import com.fe.demo.util.CryptoUtil;

public class MainActivity extends BaseActivity {
    private ApiClient mClient;

    public void initView() {
        int layout = R.layout.activity_main;
        int raw = 0x7f040001;
        CryptoUtil.encrypt("hello");
        mClient.fetchUser();
        this.bindEvents();
    }

    private void bindEvents() {
    }
}
`;

describe("FE IDE click-to-jump symbol resolver", () => {
  it("resolves imported class, static call, local var call, local member, R.layout, and 0x7f IDs in Java", () => {
    const lines = SAMPLE_JAVA.split("\n");
    const lineAt = (needle: string) => {
      const idx = lines.findIndex((l) => l.includes(needle));
      const text = lines[idx];
      const offset = SAMPLE_JAVA.indexOf(text);
      return { text, offset };
    };

    // R.layout.activity_main
    const rLine = lineAt("R.layout.activity_main");
    const rTarget = resolveSymbolAtPosition(
      SAMPLE_JAVA,
      rLine.text,
      rLine.text.indexOf("activity_main") + 2,
      rLine.offset,
      "java",
    );
    expect(rTarget).toMatchObject({
      kind: "resource",
      query: "layout/activity_main",
      resType: "layout",
      resName: "activity_main",
    });

    // 0x7f040001
    const hexLine = lineAt("0x7f040001");
    const hexTarget = resolveSymbolAtPosition(
      SAMPLE_JAVA,
      hexLine.text,
      hexLine.text.indexOf("0x7f") + 4,
      hexLine.offset,
      "java",
    );
    expect(hexTarget).toMatchObject({ kind: "resource", query: "0x7f040001" });

    // Static cross-class method call: CryptoUtil.encrypt(...)
    const statLine = lineAt("CryptoUtil.encrypt");
    const statTarget = resolveSymbolAtPosition(
      SAMPLE_JAVA,
      statLine.text,
      statLine.text.indexOf("encrypt") + 2,
      statLine.offset,
      "java",
    );
    expect(statTarget).toMatchObject({
      kind: "class",
      className: "com.fe.demo.util.CryptoUtil",
      member: "encrypt",
    });

    // Instance variable cross-class call: mClient.fetchUser()
    const varLine = lineAt("mClient.fetchUser");
    const varTarget = resolveSymbolAtPosition(
      SAMPLE_JAVA,
      varLine.text,
      varLine.text.indexOf("fetchUser") + 2,
      varLine.offset,
      "java",
    );
    expect(varTarget).toMatchObject({
      kind: "class",
      className: "com.fe.demo.net.ApiClient",
      member: "fetchUser",
    });

    // Same-class member call: this.bindEvents()
    const localLine = lineAt("this.bindEvents");
    const localTarget = resolveSymbolAtPosition(
      SAMPLE_JAVA,
      localLine.text,
      localLine.text.indexOf("bindEvents") + 2,
      localLine.offset,
      "java",
    );
    expect(localTarget).toMatchObject({
      kind: "local_member",
      member: "bindEvents",
      isMethod: true,
    });
    expect(findMemberLineInJava(SAMPLE_JAVA, "bindEvents", true)).toBe(17);
  });

  it("resolves XML @layout/@string references, relative android:name, and Smali descriptors", () => {
    const manifest = `<manifest package="com.fe.demo">\n  <activity android:name=".ui.MainActivity" android:label="@string/app_name" />\n</manifest>`;
    const line = manifest.split("\n")[1];
    const lineFrom = manifest.indexOf(line);

    const relAct = resolveSymbolAtPosition(
      manifest,
      line,
      line.indexOf(".ui.MainActivity") + 5,
      lineFrom,
      "xml",
    );
    expect(relAct).toMatchObject({ kind: "class", className: "com.fe.demo.ui.MainActivity" });

    const strRef = resolveSymbolAtPosition(
      manifest,
      line,
      line.indexOf("@string/app_name") + 4,
      lineFrom,
      "xml",
    );
    expect(strRef).toMatchObject({
      kind: "resource",
      query: "string/app_name",
      resType: "string",
      resName: "app_name",
    });

    const smaliLine = "    invoke-virtual {v0}, Lcom/fe/demo/net/ApiClient;->fetchUser()V";
    const smaliTarget = resolveSymbolAtPosition(
      smaliLine,
      smaliLine,
      smaliLine.indexOf("fetchUser") + 2,
      0,
      "smali",
    );
    expect(smaliTarget).toMatchObject({
      kind: "class",
      className: "com.fe.demo.net.ApiClient",
      member: "fetchUser",
    });
  });
});

describe("FE cursor-aware fine-grained symbol context inspector", () => {
  const OUTLINE = {
    fields: [{ canonical_id: "field:com.fe.demo.Auth#secretKey:java.lang.String", name: "secretKey" }],
    methods: [
      {
        canonical_id: "method:com.fe.demo.Auth#sign(java.lang.String,int):java.lang.String",
        name: "sign",
        params: ["java.lang.String", "int"],
      },
    ],
  };

  const JAVA = `package com.fe.demo;

public class Auth {
    private String secretKey;

    public String sign(String payload, int nonce) {
        String digest = payload + nonce;
        return digest;
    }
}
`;

  it("identifies param index, local var, field, method, and class under cursor", () => {
    const lines = JAVA.split("\n");

    // 1. Parameter #1 (`nonce`) inside method signature
    const sigLineIdx = lines.findIndex((l) => l.includes("public String sign("));
    const paramCtx = inspectCursorContext(
      JAVA,
      sigLineIdx + 1,
      lines[sigLineIdx].indexOf("nonce") + 2,
      "com.fe.demo.Auth",
      OUTLINE,
    );
    expect(paramCtx).toMatchObject({
      targetKind: "param",
      canonicalId: "param:method:com.fe.demo.Auth#sign(java.lang.String,int):java.lang.String#1",
      currentName: "nonce",
    });

    // 2. Parameter #0 (`payload`) referenced inside method body
    const bodyLineIdx = lines.findIndex((l) => l.includes("String digest ="));
    const bodyParamCtx = inspectCursorContext(
      JAVA,
      bodyLineIdx + 1,
      lines[bodyLineIdx].indexOf("payload") + 2,
      "com.fe.demo.Auth",
      OUTLINE,
    );
    expect(bodyParamCtx).toMatchObject({
      targetKind: "param",
      canonicalId: "param:method:com.fe.demo.Auth#sign(java.lang.String,int):java.lang.String#0",
    });

    // 3. Local variable `digest` inside method body
    const localCtx = inspectCursorContext(
      JAVA,
      bodyLineIdx + 1,
      lines[bodyLineIdx].indexOf("digest") + 2,
      "com.fe.demo.Auth",
      OUTLINE,
    );
    expect(localCtx).toMatchObject({
      targetKind: "local",
      canonicalId: "local:method:com.fe.demo.Auth#sign(java.lang.String,int):java.lang.String#digest",
    });

    // 4. Field declaration `secretKey`
    const fieldLineIdx = lines.findIndex((l) => l.includes("private String secretKey"));
    const fieldCtx = inspectCursorContext(
      JAVA,
      fieldLineIdx + 1,
      lines[fieldLineIdx].indexOf("secretKey") + 2,
      "com.fe.demo.Auth",
      OUTLINE,
    );
    expect(fieldCtx).toMatchObject({
      targetKind: "field",
      canonicalId: "field:com.fe.demo.Auth#secretKey:java.lang.String",
    });

    // 5. Method name on signature line
    const methodCtx = inspectCursorContext(
      JAVA,
      sigLineIdx + 1,
      lines[sigLineIdx].indexOf("sign") + 1,
      "com.fe.demo.Auth",
      OUTLINE,
    );
    expect(methodCtx).toMatchObject({
      targetKind: "method",
      canonicalId: "method:com.fe.demo.Auth#sign(java.lang.String,int):java.lang.String",
    });
  });
});

describe("FE built-in reverse engineering inline decoder", () => {
  it("decodes Base64, Hex, Java byte[], Unicode, URL, JWT, Unix timestamp, and XOR", () => {
    // Base64
    const b64List = runAllDecoders("aGVsbG8gZmU=");
    expect(b64List.find((v) => v.id === "base64")?.output).toBe("hello fe");

    // Hex
    expect(decodeHex("68656c6c6f")?.output).toBe("hello");

    // Java byte[]
    expect(decodeJavaByteArray("new byte[]{104, 101, 108, 108, 111}")?.output).toBe("hello");

    // Unicode escapes
    expect(decodeUnicodeEscapes("\\u4e2d\\u6587")?.output).toBe("中文");

    // URL encoding (double-encoded)
    expect(decodeUrlEncoding("https%253A%252F%252Ffe.dev")?.output).toContain("https://fe.dev");

    // JWT
    const jwt = decodeJwt(
      "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NSIsImV4cCI6MTcwMDAwMDAwMH0.sig",
    );
    expect(jwt?.output).toContain('"sub": "12345"');
    expect(jwt?.meta).toContain("alg=HS256");

    // Unix timestamp
    expect(decodeTimestamp("1700000000")?.output).toContain("2023-11-14T22:13:20.000Z");

    // XOR single-byte key
    // "hi" ^ 0x20 => "HI"
    expect(decodeXor("6869", "0x20")?.output).toBe("HI");

    // MD5 (RFC 1321)
    expect(md5Hex("abc")).toBe("900150983cd24fb0d6963f7d28e17f72");
  });

  it("decrypts OpenSSL-verified AES-128/256 (CBC/ECB/CTR/GCM), DES (CBC/ECB), 3DES (EDE2/EDE3), RC4, Custom Base64, and Gzip/Zlib", async () => {
    const PT = "FE reverse engineering payload 123!";

    // AES-128-CBC (OpenSSL verified)
    const aes128Cbc = await runCipher({
      algorithm: "aes",
      direction: "decrypt",
      input: "1N4KYNGgacGp/xCuPvZcC/w7KCcrMVOxiHa5XCuL1euBIWDoNk1qDr3QqtpAUMSU",
      inputFormat: "base64",
      key: "0123456789abcdef",
      keyFormat: "utf8",
      iv: "abcdef0123456789",
      ivFormat: "utf8",
      mode: "CBC",
      padding: "pkcs7",
    });
    expect(aes128Cbc.utf8).toBe(PT);

    // AES-128-ECB (OpenSSL verified, auto hex input)
    const aes128Ecb = await runCipher({
      algorithm: "aes",
      direction: "decrypt",
      input: "af139b28607c165c94a473e74bbeb4384e996fd14fa70486959c6c24847df03b387580c7a1e589b1d88c777ea330a51a",
      inputFormat: "auto",
      key: "0123456789abcdef",
      keyFormat: "utf8",
      mode: "ECB",
      padding: "pkcs7",
    });
    expect(aes128Ecb.utf8).toBe(PT);

    // AES-256-CBC (OpenSSL verified)
    const aes256Cbc = await runCipher({
      algorithm: "aes",
      direction: "decrypt",
      input: "UMwkwCxuVKEf+hH//MjXfWvKiggidoSthoBoCCsghDGAQmGyZ7xo+JRmOguI0doR",
      inputFormat: "base64",
      key: "0123456789abcdef0123456789abcdef",
      keyFormat: "utf8",
      iv: "abcdef0123456789",
      ivFormat: "utf8",
      mode: "CBC",
      padding: "pkcs7",
    });
    expect(aes256Cbc.utf8).toBe(PT);

    // AES-128-CTR (OpenSSL verified)
    const aes128Ctr = await runCipher({
      algorithm: "aes",
      direction: "decrypt",
      input: "Sd7J5vS9RKCTJ492jmuI+dQoYB2mM/Eudz8fy/Q7YR68MIE=",
      inputFormat: "base64",
      key: "0123456789abcdef",
      keyFormat: "utf8",
      iv: "abcdef0123456789",
      ivFormat: "utf8",
      mode: "CTR",
    });
    expect(aes128Ctr.utf8).toBe(PT);

    // AES-128-GCM roundtrip via WebCrypto
    const gcmEnc = await runCipher({
      algorithm: "aes",
      direction: "encrypt",
      input: PT,
      inputFormat: "utf8",
      key: "0123456789abcdef",
      keyFormat: "utf8",
      iv: "123456789012",
      ivFormat: "utf8",
      mode: "GCM",
    });
    const gcmDec = await runCipher({
      algorithm: "aes",
      direction: "decrypt",
      input: gcmEnc.base64,
      inputFormat: "base64",
      key: "0123456789abcdef",
      keyFormat: "utf8",
      iv: "123456789012",
      ivFormat: "utf8",
      mode: "GCM",
    });
    expect(gcmDec.utf8).toBe(PT);

    // DES-CBC (OpenSSL verified)
    const desCbc = await runCipher({
      algorithm: "des",
      direction: "decrypt",
      input: "6us5i8/29govJMqSqhf6l+0qwafBH4DcuX2BhCZ5OIKI5jWtUaEAtg==",
      inputFormat: "base64",
      key: "12345678",
      keyFormat: "utf8",
      iv: "87654321",
      ivFormat: "utf8",
      mode: "CBC",
      padding: "pkcs7",
    });
    expect(desCbc.utf8).toBe(PT);

    // DES-ECB (OpenSSL verified)
    const desEcb = await runCipher({
      algorithm: "des",
      direction: "decrypt",
      input: "alId3wpcmz5L9JmfXOHwePTJ6dRDqiGNkTE6Z7E/qwcLc3uXm/v1OA==",
      inputFormat: "base64",
      key: "12345678",
      keyFormat: "utf8",
      mode: "ECB",
      padding: "pkcs7",
    });
    expect(desEcb.utf8).toBe(PT);

    // 3DES-EDE3-CBC (24-byte key, OpenSSL verified)
    const tdes3 = await runCipher({
      algorithm: "3des",
      direction: "decrypt",
      input: "GqdyKjoYEc3kU1IgjmlCzaHnpgwHy264/bJdamD9X9Wh5304/bMMgA==",
      inputFormat: "base64",
      key: "0123456789abcdef87654321",
      keyFormat: "utf8",
      iv: "87654321",
      ivFormat: "utf8",
      mode: "CBC",
      padding: "pkcs7",
    });
    expect(tdes3.utf8).toBe(PT);

    // 3DES-EDE2-CBC (16-byte key, OpenSSL verified)
    const tdes2 = await runCipher({
      algorithm: "3des",
      direction: "decrypt",
      input: "n6zQnqNk7xW2o8Qb+cYQfWbYsjspXmnbyVQrzen3GTHiFzOjou8IvA==",
      inputFormat: "base64",
      key: "0123456789abcdef",
      keyFormat: "utf8",
      iv: "87654321",
      ivFormat: "utf8",
      mode: "CBC",
      padding: "pkcs7",
    });
    expect(tdes2.utf8).toBe(PT);

    // RC4 (RFC 6229 / standard test vector: Key="Wiki", PT="pedia" -> 1021bf0420)
    const rc4Dec = await runCipher({
      algorithm: "rc4",
      direction: "decrypt",
      input: "1021bf0420",
      inputFormat: "hex",
      key: "Wiki",
      keyFormat: "utf8",
    });
    expect(rc4Dec.utf8).toBe("pedia");

    // Custom Base64 alphabet roundtrip
    const customAlpha = "zyxwvutsrqponmlkjihgfedcbaZYXWVUTSRQPONMLKJIHGFEDCBA9876543210-_";
    const cbEnc = await runCipher({
      algorithm: "base64_custom",
      direction: "encrypt",
      input: "secret_token=42",
      inputFormat: "utf8",
      key: "",
      keyFormat: "utf8",
      customAlphabet: customAlpha,
    });
    const cbDec = await runCipher({
      algorithm: "base64_custom",
      direction: "decrypt",
      input: cbEnc.utf8,
      inputFormat: "utf8",
      key: "",
      keyFormat: "utf8",
      customAlphabet: customAlpha,
    });
    expect(cbDec.utf8).toBe("secret_token=42");

    // Gzip & Zlib automatic decompression
    const gz = await tryAutoDecompress(
      "H4sIAAAAAAAC/6tWys9WsiopKk3VUcotTleyUspIzcnJV0hLVaoFANlfjgEcAAAA",
    );
    expect(gz?.output).toContain('"msg": "hello fe"');

    const zl = await tryAutoDecompress("eJyrVqrKyUxSsjKsBQATQwNZ");
    expect(zl?.output).toContain('"zlib": 1');
  });
});

describe("FE GUI bilingual Chinese/English i18n switching", () => {
  it("switches locale dynamically and updates static helpers, decoder, and cipher labels", async () => {
    setGlobalLocale("zh");
    expect(getLocale()).toBe("zh");
    expect(biStatic("总览", "Overview")).toBe("总览");
    expect(getCodeModeLabel("split")).toBe("双栏对照");
    expect(decodeHex("48656c6c6f")?.label).toContain("十六进制解码");

    const next = toggleGlobalLocale();
    expect(next).toBe("en");
    expect(getLocale()).toBe("en");
    expect(biStatic("总览", "Overview")).toBe("Overview");
    expect(getCodeModeLabel("split")).toBe("Split View");
    expect(decodeHex("48656c6c6f")?.label).toBe("Hex Decode (5 B)");
    await expect(
      runCipher({
        algorithm: "rc4",
        direction: "decrypt",
        input: "1021bf0420",
        inputFormat: "hex",
        key: "",
        keyFormat: "utf8",
      }),
    ).rejects.toThrow("RC4 key cannot be empty");

    // Restore default zh locale for test isolation
    setGlobalLocale("zh");
  });
});
