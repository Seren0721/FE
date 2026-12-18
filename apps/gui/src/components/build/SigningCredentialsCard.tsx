import { FolderOpen, KeyRound, ShieldCheck } from "lucide-react";
import { isTauriRuntime, pickFileNative } from "../../api/client";
import { useI18n } from "../../i18n";
import type { SignSummary } from "../../types";

export type KeyMode = "debug" | "keystore" | "pem";

export interface SigningFormState {
  keyMode: KeyMode;
  ksPath: string;
  ksPass: string;
  ksAlias: string;
  keyPass: string;
  pemKeyPath: string;
  pemCertPath: string;
}

export const INITIAL_SIGNING_STATE: SigningFormState = {
  keyMode: "debug",
  ksPath: "",
  ksPass: "",
  ksAlias: "",
  keyPass: "",
  pemKeyPath: "",
  pemCertPath: "",
};

export function buildSigningFields(s: SigningFormState) {
  if (s.keyMode === "keystore") {
    return {
      ks_path: s.ksPath.trim() || null,
      ks_pass: s.ksPass,
      ks_alias: s.ksAlias.trim() || null,
      key_pass: s.keyPass || null,
      key_path: null,
      cert_path: null,
    };
  }
  if (s.keyMode === "pem") {
    return {
      ks_path: null,
      ks_pass: null,
      ks_alias: null,
      key_pass: null,
      key_path: s.pemKeyPath.trim() || null,
      cert_path: s.pemCertPath.trim() || null,
    };
  }
  return {
    ks_path: null,
    ks_pass: null,
    ks_alias: null,
    key_pass: null,
    key_path: null,
    cert_path: null,
  };
}

export function suggestOutputApk(basePath: string, suffix: string): string {
  const trimmed = basePath.trim();
  if (!trimmed) return "";
  if (trimmed.toLowerCase().endsWith(".apk")) {
    return `${trimmed.slice(0, -4)}-${suffix}.apk`;
  }
  return `${trimmed}-${suffix}.apk`;
}

export function formatBuildBytes(bytes: number): string {
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${bytes} B`;
}

interface SigningCredentialsCardProps {
  value: SigningFormState;
  onChange: (next: SigningFormState) => void;
}

export function SigningCredentialsCard({ value, onChange }: SigningCredentialsCardProps) {
  const { bi } = useI18n();
  const native = isTauriRuntime();
  const patch = (partial: Partial<SigningFormState>) => onChange({ ...value, ...partial });

  return (
    <div className="card" style={{ marginBottom: 14 }}>
      <div className="section-title" style={{ marginBottom: 10 }}>
        <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
          <KeyRound size={14} color="var(--accent)" />{" "}
          {bi("签名凭据配置 (支持 RSA & ECDSA P-256 / P-384)", "Signing Credentials (RSA & ECDSA P-256 / P-384)")}
        </span>
        <div className="segmented">
          <button
            type="button"
            className={`seg-btn ${value.keyMode === "debug" ? "active" : ""}`}
            onClick={() => patch({ keyMode: "debug" })}
          >
            {bi("本地 Debug 密钥", "Local Debug Key")}
          </button>
          <button
            type="button"
            className={`seg-btn ${value.keyMode === "keystore" ? "active" : ""}`}
            onClick={() => patch({ keyMode: "keystore" })}
          >
            JKS / PKCS#12 (.jks/.p12)
          </button>
          <button
            type="button"
            className={`seg-btn ${value.keyMode === "pem" ? "active" : ""}`}
            onClick={() => patch({ keyMode: "pem" })}
          >
            {bi("PEM 私钥 + 证书", "PEM Key + Cert")}
          </button>
        </div>
      </div>

      {value.keyMode === "debug" && (
        <div style={{ fontSize: 12, color: "var(--text-secondary)", lineHeight: 1.6 }}>
          {bi(
            <>
              零配置自动使用本地缓存目录生成的 RSA-2048 调试密钥，自动完成 <span className="mono">zipalign</span> + v1 (JAR) + v2 (<span className="mono">APK Sig Block 42</span>) 签名并立即执行密码学自验。
            </>,
            <>
              Zero-config RSA-2048 debug key stored in the local cache directory. Automatically runs <span className="mono">zipalign</span> + v1 (JAR) + v2 (<span className="mono">APK Sig Block 42</span>) signing with immediate cryptographic self-verification.
            </>,
          )}
        </div>
      )}

      {value.keyMode === "keystore" && (
        <div style={{ display: "grid", gap: 10 }}>
          <div style={{ display: "flex", gap: 8 }}>
            <input
              className="input mono"
              style={{ flex: 1 }}
              value={value.ksPath}
              onChange={(e) => patch({ ksPath: e.target.value })}
              placeholder={bi("选择或输入 .jks / .p12 / .pfx 密钥库路径…", "Select or enter .jks / .p12 / .pfx keystore path…")}
            />
            {native && (
              <button
                type="button"
                className="btn"
                onClick={async () => {
                  const p = await pickFileNative(
                    bi("选择 Android 密钥库 (.jks / .p12 / .pfx)", "Select Android KeyStore (.jks / .p12 / .pfx)"),
                    "KeyStore",
                    ["jks", "keystore", "p12", "pfx"],
                  );
                  if (p) patch({ ksPath: p });
                }}
              >
                <FolderOpen size={13} /> {bi("浏览…", "Browse…")}
              </button>
            )}
          </div>
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: 8 }}>
            <input
              type="password"
              className="input"
              value={value.ksPass}
              onChange={(e) => patch({ ksPass: e.target.value })}
              placeholder={bi("Store 密码 (--ks-pass)", "Store password (--ks-pass)")}
            />
            <input
              className="input mono"
              value={value.ksAlias}
              onChange={(e) => patch({ ksAlias: e.target.value })}
              placeholder={bi("别名 (--ks-alias，留空取首个)", "Alias (--ks-alias, empty = first)")}
            />
            <input
              type="password"
              className="input"
              value={value.keyPass}
              onChange={(e) => patch({ keyPass: e.target.value })}
              placeholder={bi("Key 密码 (留空同 Store 密码)", "Key password (empty = store pass)")}
            />
          </div>
        </div>
      )}

      {value.keyMode === "pem" && (
        <div style={{ display: "grid", gap: 8 }}>
          <div style={{ display: "flex", gap: 8 }}>
            <input
              className="input mono"
              style={{ flex: 1 }}
              value={value.pemKeyPath}
              onChange={(e) => patch({ pemKeyPath: e.target.value })}
              placeholder={bi("私钥 PEM 路径 (PKCS#1 / PKCS#8 / SEC1 EC)…", "Private key PEM path (PKCS#1 / PKCS#8 / SEC1 EC)…")}
            />
            {native && (
              <button
                type="button"
                className="btn"
                onClick={async () => {
                  const p = await pickFileNative(bi("选择 PEM 私钥", "Select PEM Private Key"), "PEM Key", ["pem", "key"]);
                  if (p) patch({ pemKeyPath: p });
                }}
              >
                <FolderOpen size={13} /> {bi("私钥…", "Key…")}
              </button>
            )}
          </div>
          <div style={{ display: "flex", gap: 8 }}>
            <input
              className="input mono"
              style={{ flex: 1 }}
              value={value.pemCertPath}
              onChange={(e) => patch({ pemCertPath: e.target.value })}
              placeholder={bi("X.509 证书 PEM / DER 路径…", "X.509 certificate PEM / DER path…")}
            />
            {native && (
              <button
                type="button"
                className="btn"
                onClick={async () => {
                  const p = await pickFileNative(bi("选择 X.509 证书", "Select X.509 Certificate"), "Certificate", [
                    "pem",
                    "crt",
                    "cer",
                    "der",
                  ]);
                  if (p) patch({ pemCertPath: p });
                }}
              >
                <FolderOpen size={13} /> {bi("证书…", "Cert…")}
              </button>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

export function SignResultBox({ summary }: { summary: SignSummary }) {
  const { bi } = useI18n();
  return (
    <div
      style={{
        marginTop: 10,
        padding: 12,
        borderRadius: 6,
        border: "1px solid var(--border)",
        background: "var(--bg)",
        display: "grid",
        gap: 6,
        fontSize: 12,
      }}
    >
      <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
        <ShieldCheck size={15} color="var(--ok)" />
        <strong>{bi("签名自验报告", "Signature Self-Verification Report")}</strong>
        <span className="pill pill-accent">{summary.schemes.join(" + ")}</span>
        <span className={`pill ${summary.content_digest_verified ? "pill-ok" : "pill-err"}`}>
          {bi(
            `摘要自验：${summary.content_digest_verified ? "通过" : "失败"}`,
            `Digest check: ${summary.content_digest_verified ? "PASS" : "FAIL"}`,
          )}
        </span>
        <span className={`pill ${summary.crypto_signature_verified ? "pill-ok" : "pill-err"}`}>
          {bi(
            `RSA/ECDSA 公钥自验：${summary.crypto_signature_verified ? "通过" : "失败"}`,
            `RSA/ECDSA verify: ${summary.crypto_signature_verified ? "PASS" : "FAIL"}`,
          )}
        </span>
      </div>
      <div className="mono" style={{ color: "var(--text-secondary)", fontSize: 11.5 }}>
        {bi(
          `主体：${summary.cert_subject || "-"} · 已签条目：${summary.signed_entries} · 体积：${formatBuildBytes(summary.output_bytes)}`,
          `Subject: ${summary.cert_subject || "-"} · Signed entries: ${summary.signed_entries} · Size: ${formatBuildBytes(summary.output_bytes)}`,
        )}
      </div>
      <div className="mono" style={{ color: "var(--text-muted)", fontSize: 11, wordBreak: "break-all" }}>
        SHA-256: {summary.cert_sha256}
      </div>
    </div>
  );
}
