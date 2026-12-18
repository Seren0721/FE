//! Pure helper predicates and bytecode analyzers for DEX-level SAST scanning.

use crate::bytecode::RefKind;
use crate::DexFile;

/// Checks whether any try/catch handler block returns boolean `true` (`const/4 vX, 1` + `return vX`)
/// within the first 8 instructions of the catch handler — classic `URI.create` fail-open pattern.
pub(super) fn catch_block_returns_true(insns: &[crate::DecodedInsn], tries: &[crate::TryCatchBlock]) -> bool {
    for t in tries {
        for h in &t.handlers {
            let Some(start_idx) = insns.iter().position(|i| i.pc == h.handler_pc) else {
                continue;
            };
            let window = &insns[start_idx..(start_idx + 8).min(insns.len())];
            let mut true_reg: Option<u16> = None;
            for insn in window {
                if insn.opcode == 0x12 && insn.literal == Some(1) {
                    true_reg = insn.regs.first().copied();
                } else if insn.opcode == 0x0f
                    && insn.regs.first().copied() == true_reg
                    && true_reg.is_some()
                {
                    return true;
                } else if insn.is_return() || insn.is_throw() {
                    break;
                }
            }
        }
    }
    false
}

pub(super) fn is_sensitive_credential_storage_key(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.len() < 4 || trimmed.len() > 240 {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "session_token"
            | "sessiontoken"
            | "pass_token"
            | "passtoken"
            | "access_token"
            | "accesstoken"
            | "refresh_token"
            | "refreshtoken"
            | "session_key"
            | "sessionkey"
            | "auth_token"
            | "authtoken"
            | "oauth_token"
            | "oauthtoken"
            | "id_token"
            | "user_token"
            | "usertoken"
            | "login_token"
            | "logintoken"
            | "login_cookie"
            | "session_cookie"
            | "auth_cookie"
            | "user_secret"
            | "private_key"
    ) {
        return true;
    }
    // Also detect SQL DDL/DML statements defining or writing plaintext credential columns
    let is_sql = lower.contains("create table")
        || lower.contains("insert into")
        || lower.contains("insert or replace")
        || lower.contains("update ");
    if is_sql {
        return lower.contains("session_token")
            || lower.contains("login_token")
            || lower.contains("access_token")
            || lower.contains("refresh_token")
            || lower.contains("session_key")
            || lower.contains("auth_token")
            || lower.contains("pass_token")
            || lower.contains("session_cookie");
    }
    false
}

pub(super) fn is_domain_or_url_regex(pat: &str) -> bool {
    let trimmed = pat.trim();
    if trimmed.len() < 4 || trimmed.len() > 256 {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    let has_tld = [
        "\\.com", "\\.cn", "\\.net", "\\.org", "\\.io", "\\.app", "\\.dev", "\\.ai", "\\.co",
        "\\.me", "\\.tv", "\\.cc", "\\.gov", "\\.edu", "\\.jp", "\\.uk", "\\.de", "\\.hk",
        "\\.tw", "\\.xyz", "\\.cloud", "\\.top", "\\.site", ".com", ".cn", ".net", ".org", ".io",
        ".app", ".dev", ".tv", ".gov", ".edu",
    ]
    .iter()
    .any(|t| lower.contains(t));
    let has_url_hint = lower.contains("https?") || lower.contains("http://") || lower.contains("https://");
    (has_tld || has_url_hint)
        && !lower.contains("select ")
        && !lower.contains("@")
        && !lower.contains("\\s")
}

pub(super) fn detect_regex_allowlist_flaw(pat: &str, used_find: bool) -> Option<&'static str> {
    let p = pat.trim();
    let has_start_anchor = p.starts_with('^') || p.starts_with("\\A");
    let has_end_anchor = p.ends_with('$') || p.ends_with("\\z") || p.ends_with("\\Z");
    if used_find && (!has_start_anchor || !has_end_anchor) {
        if !has_start_anchor && !has_end_anchor {
            return Some(
                "使用 Matcher.find() 且正则同时缺少 ^ 与 $ 锚点，任意 URL 路径/查询参数包含目标域名即可绕过。",
            );
        }
        if !has_end_anchor {
            return Some(
                "使用 Matcher.find() 且正则缺少结尾 $ 锚点，可构造 trusted.com.evil.com 后缀绕过。",
            );
        }
        return Some(
            "使用 Matcher.find() 且正则缺少开头 ^ 锚点，可构造 evil-trusted.com 或子串前缀绕过。",
        );
    }
    // Check unescaped dot right before common TLDs (e.g. `example.com` matches `examplexcom`)
    for tld in [
        ".com", ".cn", ".net", ".org", ".io", ".app", ".dev", ".tv", ".gov", ".edu",
    ] {
        if let Some(pos) = p.to_ascii_lowercase().find(tld) {
            let escaped = pos > 0 && p.as_bytes()[pos - 1] == b'\\';
            if !escaped {
                return Some(
                    "正则域名点号未转义（`.` 匹配任意单字符），可注册形近域名绕过白名单。",
                );
            }
        }
    }
    if p.contains(".*") && (p.contains("http") || !has_start_anchor) && !p.contains("[^") {
        return Some(
            "正则包含未限定字符集的 `.*` 通配符，易被 `https://evil.com/trusted.com` 或 `https://evil.com@trusted.com` 绕过。",
        );
    }
    None
}

pub(super) fn is_url_prefix_without_trailing_slash(s: &str) -> bool {
    let lower = s.trim().to_ascii_lowercase();
    let rest = if let Some(r) = lower.strip_prefix("https://") {
        r
    } else if let Some(r) = lower.strip_prefix("http://") {
        r
    } else {
        return false;
    };
    if rest.is_empty() || rest.len() > 120 || rest.contains('/') || !rest.contains('.') {
        return false;
    }
    if rest.contains('*') || rest.contains('%') || rest.contains(' ') {
        return false;
    }
    let host = rest.split(':').next().unwrap_or(rest);
    if !host
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
    {
        return false;
    }
    !matches!(
        host,
        "schemas.android.com"
            | "www.w3.org"
            | "w3.org"
            | "ns.adobe.com"
            | "xml.org"
            | "xmlpull.org"
            | "www.apache.org"
            | "example.com"
            | "www.example.com"
    )
}

pub(super) fn is_url_gate_class_or_method(class_name: &str, method_name: &str) -> bool {
    let cl = class_name.to_ascii_lowercase();
    let ml = method_name.to_ascii_lowercase();
    let kw = [
        "webview", "bridge", "jsapi", "jsb", "whitelist", "allowlist", "white", "url", "host",
        "domain", "auth", "verify", "verifier", "check", "guard", "risk", "safe", "allow",
        "trust", "router", "deeplink", "scheme", "filter", "perm", "policy",
    ];
    kw.iter().any(|k| cl.contains(k) || ml.contains(k))
}

pub(super) fn is_excluded_aidl_framework(class_desc: &str, super_desc: &str) -> bool {
    const EXCLUDED: &[&str] = &[
        "Landroid/",
        "Landroidx/",
        "Lcom/android/",
        "Lcom/google/android/gms/",
        "Lcom/google/firebase/",
        "Lcom/google/android/play/",
        "Lkotlin/",
        "Lkotlinx/",
    ];
    let super_lower = super_desc.to_ascii_lowercase();
    if super_lower.ends_with("callback$stub;") || super_lower.ends_with("listener$stub;") {
        return true;
    }
    EXCLUDED
        .iter()
        .any(|p| class_desc.starts_with(p) || super_desc.starts_with(p))
}

pub(super) fn is_plausible_bridge_name(s: &str) -> bool {
    let t = s.trim();
    if t.len() < 2 || t.len() > 80 {
        return false;
    }
    if t.starts_with("http://") || t.starts_with("https://") || t.contains('/') || t.contains(' ') {
        return false;
    }
    t.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
        && t.bytes().any(|b| b.is_ascii_alphabetic())
}

#[derive(Debug, Clone)]
pub(super) enum CryptoLiteralOrigin {
    StringIdx(u32),
    Bytes(Vec<u8>),
}

impl CryptoLiteralOrigin {
    pub(super) fn resolve_literal(&self, dex: &DexFile<'_>) -> Option<String> {
        match self {
            CryptoLiteralOrigin::StringIdx(idx) => dex.get_string(*idx).ok(),
            CryptoLiteralOrigin::Bytes(bytes) => {
                if bytes.iter().all(|&b| (0x20..=0x7e).contains(&b)) {
                    String::from_utf8(bytes.clone()).ok()
                } else {
                    let mut hex = String::with_capacity(bytes.len() * 2 + 2);
                    hex.push_str("0x");
                    for b in bytes {
                        use std::fmt::Write;
                        let _ = write!(&mut hex, "{b:02x}");
                    }
                    Some(hex)
                }
            }
        }
    }
}

pub(super) fn extract_fill_array_bytes(units: &[u16], target_pc: u32) -> Option<Vec<u8>> {
    let idx = target_pc as usize;
    if idx + 4 > units.len() || units[idx] != 0x0300 {
        return None;
    }
    let elem_width = units[idx + 1] as usize;
    let elem_count = (units[idx + 2] as u32 | ((units[idx + 3] as u32) << 16)) as usize;
    if elem_width != 1 || elem_count == 0 || elem_count > 64 {
        return None;
    }
    let data_units = elem_count.div_ceil(2);
    if idx + 4 + data_units > units.len() {
        return None;
    }
    let mut out = Vec::with_capacity(elem_count);
    for u in &units[idx + 4..idx + 4 + data_units] {
        out.push((u & 0xff) as u8);
        if out.len() < elem_count {
            out.push((u >> 8) as u8);
        }
    }
    Some(out)
}

pub(super) fn is_plausible_crypto_literal(s: &str) -> bool {
    let t = s.trim();
    if t.len() < 8 || t.len() > 128 {
        return false;
    }
    if t.starts_with("http://") || t.starts_with("https://") || t.contains(' ') {
        return false;
    }
    let upper = t.to_ascii_uppercase();
    if upper.starts_with("PBKDF2")
        || upper.starts_with("HMACSHA")
        || upper.starts_with("SHA-")
        || upper.starts_with("SHA1")
        || upper.starts_with("SHA256")
        || upper.starts_with("AES/")
        || upper.starts_with("DES/")
        || upper.starts_with("DESEDE/")
        || upper.starts_with("RSA/")
        || upper.starts_with("PBEWITH")
    {
        return false;
    }
    !matches!(
        upper.as_str(),
        "UTF-8" | "UTF8" | "US-ASCII" | "ISO-8859-1" | "ANDROIDKEYSTORE" | "SHA1PRNG"
    )
}

pub(super) fn is_strong_fallback_key_literal(s: &str) -> bool {
    if !is_plausible_crypto_literal(s) {
        return false;
    }
    let len = s.len();
    // Typical AES-128/192/256 raw (16/24/32), hex (32/48/64), or Base64 (24/44) key lengths
    let typical_len = matches!(len, 16 | 24 | 32 | 44 | 48 | 64);
    if !typical_len {
        return false;
    }
    let has_digit = s.bytes().any(|b| b.is_ascii_digit());
    let has_alpha = s.bytes().any(|b| b.is_ascii_alphabetic());
    (has_digit && has_alpha) || s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(super) fn is_excluded_local_server_framework(class_desc: &str) -> bool {
    const EXCLUDED: &[&str] = &[
        "Landroid/",
        "Landroidx/",
        "Ljava/",
        "Ljavax/",
        "Lfi/iki/elonen/",
        "Lorg/nanohttpd/",
        "Lio/netty/",
        "Lorg/java_websocket/",
        "Lokhttp3/",
        "Lretrofit2/",
        "Lkotlin/",
        "Lkotlinx/",
        "Lio/grpc/",
    ];
    EXCLUDED.iter().any(|p| class_desc.starts_with(p))
}

pub(super) fn classify_local_server_framework(desc: &str) -> String {
    if desc.contains("NanoHTTPD") {
        "NanoHTTPD".into()
    } else if desc.contains("LocalServerSocket") {
        "Android LocalServerSocket".into()
    } else if desc.contains("ServerBootstrap") {
        "Netty ServerBootstrap".into()
    } else if desc.contains("WebSocketServer") {
        "WebSocketServer".into()
    } else if desc.contains("AsyncHttpServer") {
        "AsyncHttpServer".into()
    } else if desc.contains("ServerSocketChannel") {
        "NIO ServerSocketChannel".into()
    } else {
        "Java ServerSocket".into()
    }
}

/// Detects genuine non-http(s) fail-open bypasses where a boolean URL/domain gate checks whether
/// the scheme is `http`/`https` (via `URLUtil.isNetworkUrl/isHttpUrl/isHttpsUrl` OR string
/// comparison against `"http"`/`"https"`) and returns `true` on the **FALSE** branch BEFORE
/// reaching `getHost()`.
///
/// Explicitly rejects custom-scheme allowlists (e.g., `if ("myapp".equals(scheme)) return true;`)
/// and returns concrete bytecode evidence (observed API/literal & PC) instead of a fixed template.
pub(super) fn detect_non_http_scheme_fail_open(
    dex: &DexFile<'_>,
    insns: &[crate::DecodedInsn],
    tags: &super::tags::SastTagTables,
) -> Option<(u32, String)> {
    use super::tags::*;
    let method_tags = &tags.method_tags;
    let special_strings = &tags.special_strings;
    let scheme_method_mask = M_URI_GET_SCHEME | M_URL_UTIL_NET;
    let url_util_net_mask = M_URL_UTIL_NET;
    let host_method_mask = M_URI_GET_HOST;
    let str_cmp_mask = M_STR_EQUALS | M_STR_STARTS_WITH;
    let http_str_flag = S_HTTP_SCHEME;
    let mut first_scheme_pc: Option<u32> = None;
    let mut first_host_pc: Option<u32> = None;

    for insn in insns {
        if insn.is_payload {
            continue;
        }
        if let (Some(rk), Some(idx)) = (insn.ref_kind, insn.ref_index) {
            match rk {
                RefKind::Method => {
                    if let Some(&tag) = method_tags.get(&idx) {
                        if first_scheme_pc.is_none() && (tag & scheme_method_mask) != 0 {
                            first_scheme_pc = Some(insn.pc);
                        }
                        if first_host_pc.is_none() && (tag & host_method_mask) != 0 {
                            first_host_pc = Some(insn.pc);
                        }
                    }
                }
                RefKind::String
                    if first_scheme_pc.is_none()
                        && special_strings
                            .get(&idx)
                            .is_some_and(|f| (f & http_str_flag) != 0) =>
                {
                    first_scheme_pc = Some(insn.pc);
                }
                _ => {}
            }
        }
    }

    let scheme_pc = first_scheme_pc?;
    let host_pc = first_host_pc?;
    if host_pc <= scheme_pc {
        return None;
    }

    #[derive(Clone)]
    enum BoolCondOrigin {
        HttpCheck(String),
        CustomAllow,
    }

    let mut reg_strings: [Option<u32>; 32] = [None; 32];
    let mut reg_cond: [Option<BoolCondOrigin>; 32] = std::array::from_fn(|_| None);
    let mut pending_cond: Option<BoolCondOrigin> = None;
    let mut last_fallthrough_cond: Option<(u32, bool, BoolCondOrigin)> = None; // (branch_pc, fallthrough_is_false, origin)
    let mut true_reg: Option<u16> = None;

    let target_returns_true = |target_pc: u32| -> bool {
        let Some(idx) = insns.iter().position(|i| i.pc == target_pc) else {
            return false;
        };
        let window = &insns[idx..(idx + 4).min(insns.len())];
        let mut treg: Option<u16> = None;
        for w in window {
            if w.opcode == 0x12 && w.literal == Some(1) {
                treg = w.regs.first().copied();
            } else if w.opcode == 0x0f && w.regs.first().copied() == treg && treg.is_some() {
                return true;
            } else if w.is_return() || w.is_throw() {
                break;
            }
        }
        false
    };

    for insn in insns {
        if insn.is_payload {
            continue;
        }
        if insn.pc >= host_pc {
            break;
        }

        // Track `const-string` and `move-object`
        if matches!(insn.opcode, 0x1a | 0x1b)
            && let (Some(RefKind::String), Some(sidx), Some(&dst)) =
                (insn.ref_kind, insn.ref_index, insn.regs.first())
            && (dst as usize) < reg_strings.len()
        {
            reg_strings[dst as usize] = Some(sidx);
        } else if matches!(insn.opcode, 0x07..=0x09)
            && insn.regs.len() >= 2
            && (insn.regs[0] as usize) < reg_strings.len()
            && (insn.regs[1] as usize) < reg_strings.len()
        {
            reg_strings[insn.regs[0] as usize] = reg_strings[insn.regs[1] as usize];
        }

        // Capture `move-result` (`0x0a`) for boolean conditions
        if insn.opcode == 0x0a
            && let Some(orig) = pending_cond.take()
            && let Some(&dst) = insn.regs.first()
            && (dst as usize) < reg_cond.len()
        {
            reg_cond[dst as usize] = Some(orig);
        } else if !matches!(insn.opcode, 0x6e..=0x78) {
            pending_cond = None;
        }

        if let (Some(RefKind::Method), Some(midx)) = (insn.ref_kind, insn.ref_index)
            && let Some(&tag) = method_tags.get(&midx)
        {
            if (tag & url_util_net_mask) != 0 {
                let mlabel = dex
                    .get_method_class_and_name(midx)
                    .map(|(_, m)| format!("URLUtil.{m}()"))
                    .unwrap_or_else(|_| "URLUtil.isNetworkUrl()".into());
                pending_cond = Some(BoolCondOrigin::HttpCheck(mlabel));
            } else if (tag & str_cmp_mask) != 0 {
                let cmp_str = insn
                    .regs
                    .iter()
                    .find_map(|&r| reg_strings.get(r as usize).copied().flatten());
                if let Some(sidx) = cmp_str
                    && let Ok(sval) = dex.get_string(sidx)
                {
                    let mname = dex
                        .get_method_class_and_name(midx)
                        .map(|(_, m)| m)
                        .unwrap_or_else(|_| "equals".into());
                    let is_http = special_strings
                        .get(&sidx)
                        .is_some_and(|f| (f & http_str_flag) != 0);
                    if is_http {
                        pending_cond = Some(BoolCondOrigin::HttpCheck(format!(
                            "{mname}(\"{sval}\")"
                        )));
                    } else {
                        pending_cond = Some(BoolCondOrigin::CustomAllow);
                    }
                }
            }
        }

        if insn.pc <= scheme_pc {
            continue;
        }

        // Conditional branch: `0x38` = `if-eqz` (branch on FALSE, fallthrough on TRUE),
        // `0x39` = `if-nez` (branch on TRUE, fallthrough on FALSE).
        if matches!(insn.opcode, 0x38 | 0x39)
            && let Some(&creg) = insn.regs.first()
            && let Some(orig) = reg_cond.get(creg as usize).and_then(|o| o.clone())
        {
            let branch_on_false = insn.opcode == 0x38;
            let fallthrough_is_false = insn.opcode == 0x39;
            // Branch-taken `return true`: only flag if `if-eqz` (cond == FALSE) on an HTTP check!
            if branch_on_false
                && let Some(target_pc) = insn.branch_target
                && target_returns_true(target_pc)
                && let BoolCondOrigin::HttpCheck(desc) = &orig
            {
                return Some((
                    insn.pc,
                    format!(
                        "pc=0x{:04x}: 当 {desc} 返回 false（非 http/https 协议）时跳转到 return true，绕过后续 getHost() 校验且未拦截 data:/file:/javascript:。",
                        insn.pc
                    ),
                ));
            }
            last_fallthrough_cond = Some((insn.pc, fallthrough_is_false, orig));
            true_reg = None;
            continue;
        }

        // Inline fallthrough `const/4 vR, 1; return vR`
        if insn.opcode == 0x12 && insn.literal == Some(1) {
            true_reg = insn.regs.first().copied();
        } else if insn.opcode == 0x0f
            && insn.regs.first().copied() == true_reg
            && true_reg.is_some()
        {
            if let Some((bpc, fallthrough_is_false, BoolCondOrigin::HttpCheck(desc))) =
                &last_fallthrough_cond
                && *fallthrough_is_false
            {
                return Some((
                    insn.pc,
                    format!(
                        "pc=0x{:04x} (条件分支 0x{:04x}): 当 {desc} 为 false（非 http/https 协议）时直接 return true，跳过后续 getHost() 校验且未显式拦截 data:/file:/javascript:。",
                        insn.pc, bpc
                    ),
                ));
            }
            true_reg = None;
        } else if insn.opcode == 0x12 && insn.regs.first().copied() == true_reg {
            true_reg = None;
        }
    }

    None
}

