//! Secret/URL/cipher detectors, SDK classification, finding constructors, and ranking helpers.

use super::rules::rule_meta;
use super::CodeAuditFinding;

pub(super) fn make_config_finding(rule_id: &str, file_path: &str, extra: Option<String>) -> CodeAuditFinding {
    make_code_finding(
        rule_id,
        file_path.to_string(),
        format!("file:{file_path}"),
        file_path,
        0,
        extra,
        "config",
        Some(format!("配置文件 {file_path}")),
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn make_code_finding(
    rule_id: &str,
    class_name: String,
    method_id: String,
    dex: &str,
    pc: u32,
    extra_desc: Option<String>,
    reachability: &str,
    entry_path: Option<String>,
) -> CodeAuditFinding {
    let meta = rule_meta(rule_id);
    let description = match extra_desc {
        Some(extra) => format!("{extra}{}", meta.description),
        None => meta.description.to_string(),
    };
    CodeAuditFinding {
        id: meta.id.to_string(),
        cwe: meta.cwe.to_string(),
        title: meta.title.to_string(),
        severity: meta.severity.to_string(),
        category: meta.category.to_string(),
        description,
        remediation: meta.remediation.to_string(),
        class_name,
        method_id,
        dex: dex.to_string(),
        pc,
        reachability: reachability.to_string(),
        entry_path,
    }
}

pub(super) fn classify_common_third_party_sdk(class_name: &str) -> Option<&'static str> {
    const SDK_PREFIXES: &[(&str, &str)] = &[
        ("com.tencent.open.", "QQ OpenSDK"),
        ("com.tencent.mm.opensdk.", "微信 OpenSDK"),
        ("com.tencent.smtt.", "腾讯 TBS/X5 SDK"),
        ("com.tencent.tbs.", "腾讯 TBS/X5 SDK"),
        ("com.tencent.bugly.", "腾讯 Bugly SDK"),
        ("com.tencent.beacon.", "腾讯灯塔 SDK"),
        ("com.tencent.stat.", "腾讯 MTA SDK"),
        ("com.tencent.connect.", "QQ 互联 SDK"),
        ("com.bytedance.sdk.", "穿山甲/字节 SDK"),
        ("com.pgl.ssdk.", "穿山甲风控 SDK"),
        ("com.umeng.", "友盟 SDK"),
        ("com.amap.", "高德地图 SDK"),
        ("com.autonavi.", "高德导航 SDK"),
        ("com.alipay.sdk.", "支付宝 SDK"),
        ("com.alipay.security.", "支付宝风控 SDK"),
        ("com.alibaba.sdk.", "阿里云 SDK"),
        ("com.taobao.accs.", "阿里推送 SDK"),
        ("com.meicam.", "美摄 SDK"),
        ("com.cdv.", "美摄 SDK"),
        ("com.baidu.mobads.", "百度广告 SDK"),
        ("com.baidu.location.", "百度定位 SDK"),
        ("com.huawei.hms.", "华为 HMS SDK"),
        ("com.hihonor.push.", "荣耀推送 SDK"),
        ("com.xiaomi.mipush.", "小米推送 SDK"),
        ("com.xiaomi.push.", "小米推送 SDK"),
        ("com.heytap.msp.", "OPPO 推送 SDK"),
        ("com.vivo.push.", "vivo 推送 SDK"),
        ("com.igexin.", "个推 SDK"),
        ("com.getui.", "个推 SDK"),
        ("cn.jpush.", "极光推送 SDK"),
        ("com.sina.weibo.sdk.", "微博 SDK"),
        ("com.google.android.gms.", "Google Play Services SDK"),
        ("com.google.firebase.", "Firebase SDK"),
        ("com.facebook.", "Facebook SDK"),
        ("com.sensorsdata.analytics.", "神策统计 SDK"),
        ("com.growingio.", "GrowingIO 统计 SDK"),
        ("com.geetest.", "极验验证码 SDK"),
    ];
    for &(prefix, label) in SDK_PREFIXES {
        if class_name.starts_with(prefix) {
            return Some(label);
        }
    }
    None
}

pub(super) fn is_lifecycle_or_callback(method_id: &str) -> bool {
    let mname = method_id
        .split('#')
        .nth(1)
        .and_then(|rest| rest.split('(').next())
        .unwrap_or("");
    matches!(
        mname,
        "<init>"
            | "<clinit>"
            | "onCreate"
            | "onStart"
            | "onResume"
            | "onPause"
            | "onStop"
            | "onDestroy"
            | "onNewIntent"
            | "onActivityResult"
            | "onStartCommand"
            | "onBind"
            | "onReceive"
            | "query"
            | "insert"
            | "update"
            | "delete"
            | "openFile"
            | "shouldInterceptRequest"
            | "shouldOverrideUrlLoading"
            | "onReceivedSslError"
            | "onPermissionRequest"
            | "onJsPrompt"
            | "onPageStarted"
            | "onPageFinished"
            | "checkServerTrusted"
            | "checkClientTrusted"
            | "verify"
            | "run"
            | "call"
            | "onClick"
            | "handleMessage"
            | "doInBackground"
    )
}

pub(super) fn detect_weak_cipher_literal(s: &str) -> Option<&'static str> {
    let trimmed = s.trim();
    if trimmed.len() > 40 {
        return None;
    }
    let upper = trimmed.to_ascii_uppercase();
    if upper.starts_with("AES/ECB/") || upper == "AES/ECB" {
        Some("AES/ECB")
    } else if upper.starts_with("DES/ECB/") || upper == "DES/ECB" || upper == "DES" {
        Some("DES/ECB")
    } else if upper.starts_with("DESEDE/ECB/") || upper == "DESEDE/ECB" {
        Some("DESede/ECB")
    } else if upper == "RSA/NONE/NOPADDING" || upper == "RSA/ECB/NOPADDING" {
        Some("RSA/NoPadding")
    } else if upper == "RC4" || upper == "ARCFOUR" {
        Some("RC4")
    } else {
        None
    }
}

pub(super) fn detect_secrets(text: &str) -> Vec<(&'static str, &'static str, String)> {
    let mut out = Vec::new();

    for (header, footer) in [
        (
            "-----BEGIN RSA PRIVATE KEY-----",
            "-----END RSA PRIVATE KEY-----",
        ),
        ("-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----"),
        (
            "-----BEGIN EC PRIVATE KEY-----",
            "-----END EC PRIVATE KEY-----",
        ),
        (
            "-----BEGIN OPENSSH PRIVATE KEY-----",
            "-----END OPENSSH PRIVATE KEY-----",
        ),
    ] {
        if let Some(start) = text.find(header) {
            let tail = &text[start..];
            let full = if let Some(end_pos) = tail.find(footer) {
                &tail[..end_pos + footer.len()]
            } else {
                let cap = tail
                    .char_indices()
                    .nth(1024)
                    .map(|(i, _)| i)
                    .unwrap_or(tail.len());
                &tail[..cap]
            };
            out.push(("私钥文件 / PEM 证书", "high", full.trim().to_string()));
            break;
        }
    }

    for (needle, label) in [
        (
            "oapi.dingtalk.com/robot/send?access_token=",
            "钉钉群机器人 Webhook",
        ),
        (
            "qyapi.weixin.qq.com/cgi-bin/webhook/send?key=",
            "企业微信机器人 Webhook",
        ),
        (
            "open.feishu.cn/open-apis/bot/v2/hook/",
            "飞书机器人 Webhook",
        ),
        ("hooks.slack.com/services/T", "Slack Webhook"),
    ] {
        if let Some(pos) = text.find(needle) {
            let tail = &text[pos..];
            let end = tail
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ')' | ']')
                })
                .unwrap_or(tail.len());
            let tok = &tail[..end];
            if tok.len() > needle.len() + 6 {
                out.push((label, "high", tok.to_string()));
            }
        }
    }

    for token in text.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '"' | '\''
                    | '`'
                    | ','
                    | ';'
                    | '('
                    | ')'
                    | '['
                    | ']'
                    | '{'
                    | '}'
                    | '<'
                    | '>'
                    | '='
                    | ':'
                    | '?'
                    | '&'
            )
    }) {
        let t = token.trim();
        if t.len() < 16 || t.len() > 2048 {
            continue;
        }
        if t.len() == 20
            && (t.starts_with("AKIA") || t.starts_with("ASIA"))
            && t[4..]
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            && t[4..].bytes().any(|b| b.is_ascii_digit())
        {
            out.push(("AWS Access Key ID", "high", t.to_string()));
            continue;
        }
        if (20..=28).contains(&t.len())
            && t.starts_with("LTAI")
            && t[4..].bytes().all(|b| b.is_ascii_alphanumeric())
            && t[4..].bytes().any(|b| b.is_ascii_digit())
            && t[4..].bytes().any(|b| b.is_ascii_alphabetic())
        {
            out.push(("阿里云 AccessKey ID", "high", t.to_string()));
            continue;
        }
        if (32..=40).contains(&t.len())
            && t.starts_with("AKID")
            && t[4..].bytes().all(|b| b.is_ascii_alphanumeric())
        {
            out.push(("腾讯云 SecretId", "high", t.to_string()));
            continue;
        }
        if t.len() == 39
            && t.starts_with("AIza")
            && t[4..]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            out.push(("Google / Firebase API Key", "medium", t.to_string()));
            continue;
        }
        if t.starts_with("eyJ") && t.len() >= 40 {
            let parts: Vec<&str> = t.split('.').collect();
            if parts.len() == 3
                && parts[0].len() >= 10
                && parts[1].starts_with("eyJ")
                && parts[1].len() >= 10
                && parts[2].len() >= 10
                && parts.iter().all(|p| {
                    p.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                })
            {
                out.push(("硬编码 JWT 令牌", "medium", t.to_string()));
            }
        }
    }

    out
}

pub(super) fn extract_urls(text: &str) -> Vec<String> {
    if !text.contains("://") {
        return Vec::new();
    }
    let mut urls = Vec::new();
    let bytes = text.as_bytes();
    for (colon_pos, _) in text.match_indices("://") {
        let prefix = &text[..colon_pos];
        let scheme_start = if prefix.ends_with("https") {
            colon_pos - 5
        } else if prefix.ends_with("http") {
            colon_pos - 4
        } else if prefix.ends_with("wss") {
            colon_pos - 3
        } else if prefix.ends_with("ws") {
            colon_pos - 2
        } else {
            continue;
        };

        if scheme_start > 0 && bytes[scheme_start - 1].is_ascii_alphanumeric() {
            continue;
        }

        let after_scheme_pos = colon_pos + 3;
        let after_scheme = &text[after_scheme_pos..];
        let end_rel = after_scheme
            .find(|c: char| {
                c.is_whitespace()
                    || c.is_control()
                    || !c.is_ascii()
                    || matches!(
                        c,
                        '"' | '\''
                            | '`'
                            | '<'
                            | '>'
                            | '{'
                            | '}'
                            | '('
                            | ')'
                            | '['
                            | ']'
                            | '\\'
                            | ','
                            | ';'
                            | '|'
                    )
            })
            .unwrap_or(after_scheme.len());

        let mut url = &text[scheme_start..after_scheme_pos + end_rel];
        url = url.trim_end_matches(['.', ':', ')']);
        if url.len() > (after_scheme_pos - scheme_start) + 3 && url.len() <= 320 {
            urls.push(url.to_string());
        }
    }
    urls
}

pub(super) fn classify_url(url: &str) -> Option<(String, String, String)> {
    let (scheme, after) = url.split_once("://")?;
    let authority = after.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit('@').next()?;
    let host = host_port.split(':').next()?.to_ascii_lowercase();

    if host.is_empty()
        || host.len() > 128
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains('%')
        || host.contains('$')
        || host.contains('*')
        || (!host.contains('.') && host != "localhost")
        || !host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
    {
        return None;
    }

    const IGNORED_HOSTS: &[&str] = &[
        "schemas.android.com",
        "www.w3.org",
        "w3.org",
        "ns.adobe.com",
        "xmlpull.org",
        "xml.org",
        "www.apache.org",
        "apache.org",
        "example.com",
        "www.example.com",
        "example.org",
        "opensource.org",
        "creativecommons.org",
        "purl.org",
        "ietf.org",
        "tools.ietf.org",
        "java.sun.com",
        "jcp.org",
        "plus.google.com",
        "play.google.com",
    ];
    if IGNORED_HOSTS.contains(&host.as_str()) {
        return None;
    }

    let risk = if is_internal_or_dev_host(&host) {
        "high"
    } else if scheme == "http" || scheme == "ws" {
        "warn"
    } else {
        "info"
    };

    Some((scheme.to_string(), host, risk.to_string()))
}

fn is_internal_or_dev_host(host: &str) -> bool {
    if host == "localhost"
        || host == "127.0.0.1"
        || host == "0.0.0.0"
        || host.starts_with("10.")
        || host.starts_with("192.168.")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host.ends_with(".lan")
        || host.ends_with(".corp")
    {
        return true;
    }
    if let Some(rest) = host.strip_prefix("172.")
        && let Some((second, _)) = rest.split_once('.')
        && let Ok(n) = second.parse::<u8>()
        && (16..=31).contains(&n)
    {
        return true;
    }
    for seg in host.split('.') {
        if matches!(
            seg,
            "dev" | "test" | "qa" | "staging" | "pre" | "sandbox" | "intranet" | "admin" | "debug"
        ) || seg.starts_with("test-")
            || seg.starts_with("dev-")
            || seg.ends_with("-test")
            || seg.ends_with("-dev")
            || seg.ends_with("-staging")
        {
            return true;
        }
    }
    false
}

pub(super) fn is_in_main_pkgs(class_name: Option<&str>, primary_pkgs: &[String]) -> bool {
    if primary_pkgs.is_empty() {
        return false;
    }
    class_name.is_some_and(|c| crate::matches_any_package_prefix(c, primary_pkgs))
}

pub(super) fn severity_rank(s: &str) -> u8 {
    match s {
        "high" => 0,
        "medium" => 1,
        "low" => 2,
        _ => 3,
    }
}

pub(super) fn priority_rank(p: &str) -> u8 {
    match p {
        "high" => 0,
        "medium" => 1,
        _ => 2,
    }
}

pub(super) fn reachability_rank(r: &str) -> u8 {
    match r {
        "exposed" => 0,
        "config" => 1,
        "indirect" | "internal" => 2,
        "unknown" => 3,
        "dead_code" => 4,
        _ => 5,
    }
}

pub(super) fn risk_rank(r: &str) -> u8 {
    match r {
        "high" => 0,
        "warn" => 1,
        _ => 2,
    }
}

pub(super) fn extract_quoted_crypto_literal(desc: &str) -> Option<String> {
    let start = desc.find('"')?;
    let rest = &desc[start + 1..];
    let end = rest.find('"')?;
    let lit = &rest[..end];
    (lit.len() >= 4).then(|| format!("lit:{lit}"))
}
