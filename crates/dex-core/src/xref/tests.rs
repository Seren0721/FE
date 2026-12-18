use super::*;
use crate::assemble_smali_to_dex;

#[test]
fn sast_detects_four_kb_rules_and_xbridge_matrix() {
    let smali = r#"
.class public Lcom/demo/UrlGate;
.super Ljava/lang/Object;

.method public isAllowedPrefix(Ljava/lang/String;)Z
.registers 3
const-string v0, "https://trusted.example.org"
invoke-virtual {p1, v0}, Ljava/lang/String;->startsWith(Ljava/lang/String;)Z
move-result v0
return v0
.end method

.method public allowNonHttp(Landroid/net/Uri;)Z
.registers 4
invoke-virtual {p1}, Landroid/net/Uri;->getScheme()Ljava/lang/String;
move-result-object v0
const-string v1, "https"
invoke-virtual {v1, v0}, Ljava/lang/String;->equalsIgnoreCase(Ljava/lang/String;)Z
move-result v0
if-nez v0, :check_host
const/4 v0, 0x1
return v0
:check_host
invoke-virtual {p1}, Landroid/net/Uri;->getHost()Ljava/lang/String;
move-result-object v0
const-string v1, "trusted.example.org"
invoke-virtual {v1, v0}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z
move-result v0
return v0
.end method

.method public safeNonHttp(Landroid/net/Uri;)Z
.registers 4
invoke-virtual {p1}, Landroid/net/Uri;->getScheme()Ljava/lang/String;
move-result-object v0
const-string v1, "https"
invoke-virtual {v1, v0}, Ljava/lang/String;->equalsIgnoreCase(Ljava/lang/String;)Z
move-result v0
if-nez v0, :check_host2
const/4 v0, 0x0
return v0
:check_host2
invoke-virtual {p1}, Landroid/net/Uri;->getHost()Ljava/lang/String;
move-result-object v0
const-string v1, "trusted.example.org"
invoke-virtual {v1, v0}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z
move-result v0
return v0
.end method
"#;

    let smali_web = r#"
.class public Lcom/demo/MyWebClient;
.super Landroid/webkit/WebViewClient;

.method public shouldOverrideUrlLoading(Landroid/webkit/WebView;Ljava/lang/String;)Z
.registers 4
const-string v0, "NativeBridge"
invoke-virtual {p1, p0, v0}, Landroid/webkit/WebView;->addJavascriptInterface(Ljava/lang/Object;Ljava/lang/String;)V
const/4 v0, 0x0
return v0
.end method
"#;

    let smali_aidl = r#"
.class public Lcom/demo/MyServiceImpl;
.super Lcom/demo/IMyService$Stub;

.method public constructor <init>()V
.registers 1
invoke-direct {p0}, Lcom/demo/IMyService$Stub;-><init>()V
return-void
.end method

.method public readSecretToken(Ljava/lang/String;)Ljava/lang/String;
.registers 2
const-string v0, "secret"
return-object v0
.end method
"#;

    let smali_xbridge = r#"
.class public abstract Lcom/demo/AbstractGetUserInfo;
.super Ljava/lang/Object;
.field public final name:Ljava/lang/String;
.field public final access:Lcom/demo/bridge/IDynamicBridgeMethod$Access;

.method public constructor <init>()V
.registers 2
invoke-direct {p0}, Ljava/lang/Object;-><init>()V
const-string v0, "x.getUserInfo"
iput-object v0, p0, Lcom/demo/AbstractGetUserInfo;->name:Ljava/lang/String;
sget-object v0, Lcom/demo/bridge/IDynamicBridgeMethod$Access;->PUBLIC:Lcom/demo/bridge/IDynamicBridgeMethod$Access;
iput-object v0, p0, Lcom/demo/AbstractGetUserInfo;->access:Lcom/demo/bridge/IDynamicBridgeMethod$Access;
return-void
.end method
"#;

    let asm = assemble_smali_to_dex(&[smali, smali_web, smali_aidl, smali_xbridge])
        .expect("assemble test smali");
    let dex = DexFile::parse(&asm.dex_bytes).expect("parse assembled dex");
    let res = dex.scan_deep_sast(Some(33), &HashSet::new());

    let rules: Vec<(&str, &str)> = res
        .hits
        .iter()
        .map(|h| (h.rule_id, h.method_id.as_str()))
        .collect();

    assert!(
        rules
            .iter()
            .any(|(r, m)| *r == "webview-url-startswith-gate" && m.contains("isAllowedPrefix")),
        "expected webview-url-startswith-gate, got {rules:?}"
    );
    assert!(
        rules
            .iter()
            .any(|(r, m)| *r == "webview-non-http-scheme-bypass" && m.contains("allowNonHttp")),
        "expected webview-non-http-scheme-bypass on allowNonHttp, got {rules:?}"
    );
    assert!(
        !rules
            .iter()
            .any(|(r, m)| *r == "webview-non-http-scheme-bypass" && m.contains("safeNonHttp")),
        "safeNonHttp returning false must NOT trigger webview-non-http-scheme-bypass"
    );
    assert!(
        rules
            .iter()
            .any(|(r, _)| *r == "webview-dynamic-jsbridge-race"),
        "expected webview-dynamic-jsbridge-race, got {rules:?}"
    );
    assert!(
        rules
            .iter()
            .any(|(r, c)| *r == "aidl-stub-missing-uid-check" && c.contains("MyServiceImpl")),
        "expected aidl-stub-missing-uid-check, got {rules:?}"
    );
    assert_eq!(res.xbridge_methods.len(), 1);
    assert_eq!(res.xbridge_methods[0].method_name, "x.getUserInfo");
    assert_eq!(res.xbridge_methods[0].access, "PUBLIC");
}

#[test]
fn sast_rejects_custom_scheme_allowlist_and_extracts_crypto_keys_and_local_servers() {
    let smali_custom_scheme = r#"
.class public Lcom/demo/AppConfig;
.super Ljava/lang/Object;

.method public static isTrustedDomain(Landroid/net/Uri;)Z
.registers 4
invoke-virtual {p0}, Landroid/net/Uri;->getScheme()Ljava/lang/String;
move-result-object v0
const-string v1, "myapp"
invoke-virtual {v1, v0}, Ljava/lang/String;->equalsIgnoreCase(Ljava/lang/String;)Z
move-result v1
if-eqz v1, :L_allow_custom
const-string v1, "https"
invoke-virtual {v1, v0}, Ljava/lang/String;->equalsIgnoreCase(Ljava/lang/String;)Z
move-result v0
if-nez v0, :L_host
const/4 v0, 0x0
return v0
:L_host
invoke-virtual {p0}, Landroid/net/Uri;->getHost()Ljava/lang/String;
move-result-object v0
const-string v1, "example.com"
invoke-virtual {v1, v0}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z
move-result v0
return v0
:L_allow_custom
const/4 v0, 0x1
return v0
.end method
"#;
    let smali_crypto = r#"
.class public Lcom/demo/CommentCrypto;
.super Ljava/lang/Object;

.method public static encrypt()[B
.registers 5
const-string v0, "2b72cc3d8901234567890abcdef12345"
invoke-virtual {v0}, Ljava/lang/String;->getBytes()[B
move-result-object v0
const-string v1, "AES"
new-instance v2, Ljavax/crypto/spec/SecretKeySpec;
invoke-direct {v2, v0, v1}, Ljavax/crypto/spec/SecretKeySpec;-><init>([BLjava/lang/String;)V
const-string v3, "fixedIv123456789"
invoke-virtual {v3}, Ljava/lang/String;->getBytes()[B
move-result-object v3
new-instance v4, Ljavax/crypto/spec/IvParameterSpec;
invoke-direct {v4, v3}, Ljavax/crypto/spec/IvParameterSpec;-><init>([B)V
return-object v0
.end method
"#;
    let smali_srv = r#"
.class public Lcom/demo/LocalMediaProxy;
.super Lfi/iki/elonen/NanoHTTPD;

.method public startProxy()V
.registers 4
const/16 v0, 0x1f98
new-instance v1, Ljava/net/ServerSocket;
invoke-direct {v1, v0}, Ljava/net/ServerSocket;-><init>(I)V
const-string v2, "http://127.0.0.1:%d/localserver.m4s"
return-void
.end method
"#;
    let asm = assemble_smali_to_dex(&[smali_custom_scheme, smali_crypto, smali_srv])
        .expect("assemble test smali");
    let dex = DexFile::parse(&asm.dex_bytes).expect("parse dex");
    let res = dex.scan_deep_sast(Some(33), &HashSet::new());

    assert!(
        !res.hits
            .iter()
            .any(|h| h.rule_id == "webview-non-http-scheme-bypass"
                && h.method_id.contains("isTrustedDomain")),
        "explicit custom-scheme allowlist (`myapp`) must NOT false-positive as non-http fail-open: {:?}",
        res.hits
    );
    assert!(
        res.hits
            .iter()
            .any(|h| h.rule_id == "crypto-hardcoded-key"
                && h.detail
                    .as_deref()
                    .is_some_and(|d| d.contains("2b72cc3d8901234567890abcdef12345"))),
        "expected crypto-hardcoded-key with extracted literal: {:?}",
        res.hits
    );
    assert!(
        res.crypto_secrets
            .iter()
            .any(|s| s.kind == "aes_key" && s.value == "2b72cc3d8901234567890abcdef12345"),
        "expected AES key promoted to crypto_secrets: {:?}",
        res.crypto_secrets
    );
    assert!(
        res.crypto_secrets
            .iter()
            .any(|s| s.kind == "static_iv" && s.value == "fixedIv123456789"),
        "expected static IV promoted to crypto_secrets: {:?}",
        res.crypto_secrets
    );
    assert!(
        res.local_servers
            .iter()
            .any(|s| s.class_name == "com.demo.LocalMediaProxy"
                && s.bind_hints.iter().any(|h| h.contains("8088"))
                && s.bind_hints.iter().any(|h| h.contains("localserver.m4s"))),
        "expected local_servers candidate with port & bind hints: {:?}",
        res.local_servers
    );
}
