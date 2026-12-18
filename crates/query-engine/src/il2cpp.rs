//! Pure-Rust Unity IL2CPP `global-metadata.dat` static parser & query engine.
//!
//! Extracts C# type definitions, method definitions (with declaring class, ECMA-335 token,
//! and parameter count), string literals, and uppercase protocol/command constants directly
//! from `assets/bin/Data/Managed/Metadata/global-metadata.dat` without external tools.
//!
//! Uses self-verifying stride and literal-layout detection across Unity metadata versions
//! v21–v31+ so it degrades gracefully on custom or obfuscated game builds.

use crate::{ApkSession, QueryStats, ResponseEnvelope, SCHEMA_VERSION};
use serde::Serialize;
use std::collections::BTreeSet;
use std::time::Instant;

const IL2CPP_METADATA_MAGIC: u32 = 0xFAB1_1BAF;

#[derive(Debug, Clone, Default)]
pub struct Il2CppQuery {
    pub query: Option<String>,
    /// `"all"` | `"methods"` | `"literals"` | `"types"` | `"commands"`
    pub kind: Option<String>,
    pub limit: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct Il2CppTypeItem {
    pub index: usize,
    pub namespace: String,
    pub name: String,
    pub full_name: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Il2CppMethodItem {
    pub index: usize,
    pub declaring_type: String,
    pub name: String,
    pub full_name: String,
    pub token: String,
    pub param_count: u16,
}

#[derive(Debug, Clone, Serialize)]
pub struct Il2CppLiteralItem {
    pub index: usize,
    pub value: String,
    /// `"url"` | `"command"` | `"text"`
    pub category: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Il2CppMetadataResponse {
    pub present: bool,
    pub member: Option<String>,
    pub size_bytes: usize,
    pub magic_hex: Option<String>,
    pub encrypted_or_custom: bool,
    pub version: Option<i32>,
    pub literal_layout: Option<String>,
    pub type_stride: Option<usize>,
    pub method_stride: Option<usize>,
    pub total_types: usize,
    pub total_methods: usize,
    pub total_literals: usize,
    pub total_commands: usize,
    pub matched_types: usize,
    pub matched_methods: usize,
    pub matched_literals: usize,
    pub matched_commands: usize,
    pub types: Vec<Il2CppTypeItem>,
    pub methods: Vec<Il2CppMethodItem>,
    pub literals: Vec<Il2CppLiteralItem>,
    pub commands: Vec<String>,
    pub note: Option<String>,
}

/// Compact parsed view used both for direct queries and `audit.rs` secret/endpoint scanning.
pub(crate) struct ParsedIl2CppMetadata {
    pub member: String,
    pub size_bytes: usize,
    pub magic_hex: String,
    pub encrypted_or_custom: bool,
    pub version: Option<i32>,
    pub literal_layout: Option<String>,
    pub type_stride: Option<usize>,
    pub method_stride: Option<usize>,
    pub types: Vec<Il2CppTypeItem>,
    pub methods: Vec<Il2CppMethodItem>,
    pub literals: Vec<Il2CppLiteralItem>,
    pub commands: Vec<String>,
    pub note: Option<String>,
}

impl ApkSession {
    /// Inspects and queries Unity `global-metadata.dat` inside the APK (if present).
    pub fn il2cpp_metadata(&self, query: Il2CppQuery) -> ResponseEnvelope<Il2CppMetadataResponse> {
        let started = Instant::now();
        let anomalies = self.base_anomalies();
        let coverage_gaps = Vec::new();
        let limit = if query.limit == 0 { 150 } else { query.limit.min(2000) };
        let kind = query
            .kind
            .as_deref()
            .unwrap_or("all")
            .trim()
            .to_ascii_lowercase();
        let q_lower = query
            .query
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);

        let Some(parsed) = parse_apk_il2cpp_metadata(self) else {
            return ResponseEnvelope {
                schema_version: SCHEMA_VERSION,
                command: "il2cpp".into(),
                apk_sha256: self.archive.sha256().to_string(),
                partial: false,
                next_cursor: None,
                full_result_path: None,
                data: Il2CppMetadataResponse {
                    present: false,
                    member: None,
                    size_bytes: 0,
                    magic_hex: None,
                    encrypted_or_custom: false,
                    version: None,
                    literal_layout: None,
                    type_stride: None,
                    method_stride: None,
                    total_types: 0,
                    total_methods: 0,
                    total_literals: 0,
                    total_commands: 0,
                    matched_types: 0,
                    matched_methods: 0,
                    matched_literals: 0,
                    matched_commands: 0,
                    types: Vec::new(),
                    methods: Vec::new(),
                    literals: Vec::new(),
                    commands: Vec::new(),
                    note: Some(
                        "当前 APK 中未发现 Unity global-metadata.dat（非 Unity IL2CPP 应用或元数据路径非标准）。"
                            .into(),
                    ),
                },
                anomalies,
                coverage_gaps,
                stats: QueryStats {
                    elapsed_ms: started.elapsed().as_millis() as u64,
                    cache_hit: false,
                },
            };
        };

        let want_all = kind.is_empty() || kind == "all";
        let want_types = want_all || kind == "types" || kind == "type";
        let want_methods = want_all || kind == "methods" || kind == "method";
        let want_literals = want_all || kind == "literals" || kind == "literal" || kind == "strings";
        let want_commands = want_all || kind == "commands" || kind == "command" || kind == "cmd";

        let mut matched_types = 0usize;
        let mut types_out = Vec::new();
        if want_types {
            for t in &parsed.types {
                let ok = q_lower
                    .as_deref()
                    .is_none_or(|q| t.full_name.to_ascii_lowercase().contains(q));
                if ok {
                    matched_types += 1;
                    if types_out.len() < limit {
                        types_out.push(t.clone());
                    }
                }
            }
        }

        let mut matched_methods = 0usize;
        let mut methods_out = Vec::new();
        if want_methods {
            for m in &parsed.methods {
                let ok = q_lower.as_deref().is_none_or(|q| {
                    m.full_name.to_ascii_lowercase().contains(q)
                        || m.token.to_ascii_lowercase().contains(q)
                });
                if ok {
                    matched_methods += 1;
                    if methods_out.len() < limit {
                        methods_out.push(m.clone());
                    }
                }
            }
        }

        let mut matched_literals = 0usize;
        let mut literals_out = Vec::new();
        if want_literals {
            for l in &parsed.literals {
                let ok = q_lower
                    .as_deref()
                    .is_none_or(|q| l.value.to_ascii_lowercase().contains(q));
                if ok {
                    matched_literals += 1;
                    if literals_out.len() < limit {
                        literals_out.push(l.clone());
                    }
                }
            }
        }

        let mut matched_commands = 0usize;
        let mut commands_out = Vec::new();
        if want_commands {
            for c in &parsed.commands {
                let ok = q_lower
                    .as_deref()
                    .is_none_or(|q| c.to_ascii_lowercase().contains(q));
                if ok {
                    matched_commands += 1;
                    if commands_out.len() < limit {
                        commands_out.push(c.clone());
                    }
                }
            }
        }

        ResponseEnvelope {
            schema_version: SCHEMA_VERSION,
            command: "il2cpp".into(),
            apk_sha256: self.archive.sha256().to_string(),
            partial: false,
            next_cursor: None,
            full_result_path: None,
            data: Il2CppMetadataResponse {
                present: true,
                member: Some(parsed.member),
                size_bytes: parsed.size_bytes,
                magic_hex: Some(parsed.magic_hex),
                encrypted_or_custom: parsed.encrypted_or_custom,
                version: parsed.version,
                literal_layout: parsed.literal_layout,
                type_stride: parsed.type_stride,
                method_stride: parsed.method_stride,
                total_types: parsed.types.len(),
                total_methods: parsed.methods.len(),
                total_literals: parsed.literals.len(),
                total_commands: parsed.commands.len(),
                matched_types,
                matched_methods,
                matched_literals,
                matched_commands,
                types: types_out,
                methods: methods_out,
                literals: literals_out,
                commands: commands_out,
                note: parsed.note,
            },
            anomalies,
            coverage_gaps,
            stats: QueryStats {
                elapsed_ms: started.elapsed().as_millis() as u64,
                cache_hit: false,
            },
        }
    }
}

pub(crate) fn parse_apk_il2cpp_metadata(session: &ApkSession) -> Option<ParsedIl2CppMetadata> {
    let entry = session.archive.entries().iter().find(|e| {
        let lower = e.name.to_ascii_lowercase();
        lower.ends_with("/global-metadata.dat") || lower == "global-metadata.dat"
    })?;
    if entry.uncompressed_size == 0 || entry.uncompressed_size > 160 * 1024 * 1024 {
        return None;
    }
    let (bytes, _) = session.archive.read_entry(entry, session.read_limits).ok()?;
    Some(parse_global_metadata_bytes(&entry.name, &bytes))
}

pub(crate) fn parse_global_metadata_bytes(member: &str, data: &[u8]) -> ParsedIl2CppMetadata {
    if data.len() < 0xA8 {
        return ParsedIl2CppMetadata {
            member: member.to_string(),
            size_bytes: data.len(),
            magic_hex: format!("0x{:08x}", read_u32(data, 0).unwrap_or(0)),
            encrypted_or_custom: true,
            version: None,
            literal_layout: None,
            type_stride: None,
            method_stride: None,
            types: Vec::new(),
            methods: Vec::new(),
            literals: Vec::new(),
            commands: Vec::new(),
            note: Some("global-metadata.dat 文件长度小于标准头 (168 字节)，疑似截断或自定义格式。".into()),
        };
    }

    let sanity = read_u32(data, 0).unwrap_or(0);
    let magic_hex = format!("0x{sanity:08x}");
    if sanity != IL2CPP_METADATA_MAGIC {
        return ParsedIl2CppMetadata {
            member: member.to_string(),
            size_bytes: data.len(),
            magic_hex,
            encrypted_or_custom: true,
            version: None,
            literal_layout: None,
            type_stride: None,
            method_stride: None,
            types: Vec::new(),
            methods: Vec::new(),
            literals: Vec::new(),
            commands: Vec::new(),
            note: Some(format!(
                "global-metadata.dat 魔数为 0x{sanity:08x}（标准应为 0xfab11baf），表明元数据头已被厂商加密或魔改（如 TPRT/自定义壳），需运行时内存提取后再导入分析。"
            )),
        };
    }

    let version = read_i32(data, 4).unwrap_or(0);
    let str_lit_off = read_u32(data, 0x08).unwrap_or(0) as usize;
    let str_lit_size = read_u32(data, 0x0C).unwrap_or(0) as usize;
    let str_lit_data_off = read_u32(data, 0x10).unwrap_or(0) as usize;
    let str_lit_data_size = read_u32(data, 0x14).unwrap_or(0) as usize;
    let string_off = read_u32(data, 0x18).unwrap_or(0) as usize;
    let string_size = read_u32(data, 0x1C).unwrap_or(0) as usize;
    let methods_off = read_u32(data, 0x30).unwrap_or(0) as usize;
    let methods_size = read_u32(data, 0x34).unwrap_or(0) as usize;
    let type_defs_off = read_u32(data, 0xA0).unwrap_or(0) as usize;
    let type_defs_size = read_u32(data, 0xA4).unwrap_or(0) as usize;

    let str_table = slice_checked(data, string_off, string_size).unwrap_or(&[]);

    // 1. Parse string literals (self-verifying layout across v21..v31+)
    let (literal_layout, literals) = parse_string_literals(
        data,
        version,
        str_lit_off,
        str_lit_size,
        str_lit_data_off,
        str_lit_data_size,
    );

    // Extract uppercase protocol / command constants from literals
    let mut cmd_set: BTreeSet<String> = BTreeSet::new();
    for lit in &literals {
        if lit.category == "command" {
            cmd_set.insert(lit.value.clone());
        }
    }
    let commands: Vec<String> = cmd_set.into_iter().collect();

    // 2. Parse TypeDefinitions (self-verifying struct stride)
    let (type_stride, types) =
        parse_type_definitions(data, version, type_defs_off, type_defs_size, str_table);

    // 3. Parse MethodDefinitions (self-verifying struct stride + ECMA-335 0x06xxxxxx token)
    let (method_stride, methods) = parse_method_definitions(
        data,
        version,
        methods_off,
        methods_size,
        str_table,
        &types,
    );

    let note = if types.is_empty() && methods.is_empty() && literals.is_empty() {
        Some(format!(
            "检测到 Unity IL2CPP 元数据 v{version}，但表偏移未匹配标准结构，可能存在字段重排或加密。"
        ))
    } else {
        None
    };

    ParsedIl2CppMetadata {
        member: member.to_string(),
        size_bytes: data.len(),
        magic_hex,
        encrypted_or_custom: false,
        version: Some(version),
        literal_layout,
        type_stride,
        method_stride,
        types,
        methods,
        literals,
        commands,
        note,
    }
}

fn parse_string_literals(
    data: &[u8],
    version: i32,
    lit_off: usize,
    lit_size: usize,
    lit_data_off: usize,
    lit_data_size: usize,
) -> (Option<String>, Vec<Il2CppLiteralItem>) {
    let Some(lit_slice) = slice_checked(data, lit_off, lit_size) else {
        return (None, Vec::new());
    };
    let Some(data_slice) = slice_checked(data, lit_data_off, lit_data_size) else {
        return (None, Vec::new());
    };
    if lit_slice.is_empty() || data_slice.is_empty() {
        return (None, Vec::new());
    }

    #[derive(Clone, Copy)]
    enum LitLayout {
        LenThenIdx,  // { u32 length, u32 dataIndex } (v21..v29 classic)
        IdxThenLen,  // { u32 dataIndex, u32 length } (alternate v29)
        OffsetOnly4, // u32 dataIndex[] (v31+ Unity 6)
    }

    let candidates: &[LitLayout] = if version >= 31 {
        &[LitLayout::OffsetOnly4, LitLayout::LenThenIdx, LitLayout::IdxThenLen]
    } else {
        &[LitLayout::LenThenIdx, LitLayout::IdxThenLen, LitLayout::OffsetOnly4]
    };

    let chosen = candidates.iter().copied().find(|&layout| match layout {
        LitLayout::LenThenIdx | LitLayout::IdxThenLen => {
            if lit_slice.len() < 8 || !lit_slice.len().is_multiple_of(8) {
                return false;
            }
            let count = lit_slice.len() / 8;
            let sample = count.min(32);
            let mut prev_end = 0usize;
            let mut monotonic_hits = 0usize;
            for i in 0..sample {
                let a = read_u32(lit_slice, i * 8).unwrap_or(u32::MAX) as usize;
                let b = read_u32(lit_slice, i * 8 + 4).unwrap_or(u32::MAX) as usize;
                let (len, idx) = match layout {
                    LitLayout::LenThenIdx => (a, b),
                    LitLayout::IdxThenLen => (b, a),
                    LitLayout::OffsetOnly4 => unreachable!(),
                };
                if idx.saturating_add(len) > data_slice.len() || len > 1024 * 1024 {
                    return false;
                }
                if i == 0 && idx != 0 {
                    return false;
                }
                if i > 0 && idx == prev_end {
                    monotonic_hits += 1;
                }
                prev_end = idx.saturating_add(len);
            }
            sample <= 1 || monotonic_hits * 2 >= sample.saturating_sub(1)
        }
        LitLayout::OffsetOnly4 => {
            if lit_slice.len() < 4 || !lit_slice.len().is_multiple_of(4) {
                return false;
            }
            let count = lit_slice.len() / 4;
            let sample = count.min(32);
            let mut prev = 0usize;
            for i in 0..sample {
                let off = read_u32(lit_slice, i * 4).unwrap_or(u32::MAX) as usize;
                if off > data_slice.len() {
                    return false;
                }
                if i == 0 && off != 0 {
                    return false;
                }
                if off < prev {
                    return false;
                }
                prev = off;
            }
            true
        }
    });

    let Some(layout) = chosen else {
        return (None, Vec::new());
    };

    let layout_name = match layout {
        LitLayout::LenThenIdx => "pair_len_idx_8b",
        LitLayout::IdxThenLen => "pair_idx_len_8b",
        LitLayout::OffsetOnly4 => "offset_u32_v31",
    };

    let mut out = Vec::new();
    match layout {
        LitLayout::LenThenIdx | LitLayout::IdxThenLen => {
            let count = lit_slice.len() / 8;
            out.reserve(count.min(65536));
            for i in 0..count {
                let a = read_u32(lit_slice, i * 8).unwrap_or(0) as usize;
                let b = read_u32(lit_slice, i * 8 + 4).unwrap_or(0) as usize;
                let (len, idx) = match layout {
                    LitLayout::LenThenIdx => (a, b),
                    LitLayout::IdxThenLen => (b, a),
                    LitLayout::OffsetOnly4 => unreachable!(),
                };
                if len == 0 || idx.saturating_add(len) > data_slice.len() {
                    continue;
                }
                let raw = &data_slice[idx..idx + len];
                let s = String::from_utf8_lossy(raw).into_owned();
                if s.is_empty() {
                    continue;
                }
                let category = classify_literal(&s).to_string();
                out.push(Il2CppLiteralItem {
                    index: i,
                    value: s,
                    category,
                });
            }
        }
        LitLayout::OffsetOnly4 => {
            let count = lit_slice.len() / 4;
            out.reserve(count.min(65536));
            for i in 0..count {
                let start = read_u32(lit_slice, i * 4).unwrap_or(0) as usize;
                let end = if i + 1 < count {
                    read_u32(lit_slice, (i + 1) * 4).unwrap_or(data_slice.len() as u32) as usize
                } else {
                    data_slice.len()
                };
                if start >= end || end > data_slice.len() {
                    continue;
                }
                let raw = &data_slice[start..end];
                let s = String::from_utf8_lossy(raw).into_owned();
                if s.is_empty() {
                    continue;
                }
                let category = classify_literal(&s).to_string();
                out.push(Il2CppLiteralItem {
                    index: i,
                    value: s,
                    category,
                });
            }
        }
    }

    (Some(layout_name.to_string()), out)
}

fn parse_type_definitions(
    data: &[u8],
    version: i32,
    off: usize,
    size: usize,
    str_table: &[u8],
) -> (Option<usize>, Vec<Il2CppTypeItem>) {
    let Some(slice) = slice_checked(data, off, size) else {
        return (None, Vec::new());
    };
    if slice.is_empty() || str_table.is_empty() {
        return (None, Vec::new());
    }

    let candidates: &[usize] = if version >= 27 {
        &[88, 92, 96, 84, 100, 104, 108, 80, 112]
    } else {
        &[92, 100, 104, 88, 108, 96, 84, 80, 112]
    };

    let mut best: Option<(usize, usize)> = None; // (stride, score)
    for &stride in candidates {
        if !slice.len().is_multiple_of(stride) {
            continue;
        }
        let count = slice.len() / stride;
        if count == 0 {
            continue;
        }
        let sample = count.min(24);
        let mut valid = 0usize;
        let mut token_hits = 0usize;
        for i in 0..sample {
            let base = i * stride;
            let name_idx = read_u32(slice, base).unwrap_or(u32::MAX) as usize;
            let ns_idx = read_u32(slice, base + 4).unwrap_or(u32::MAX) as usize;
            let Some(name) = read_cstr(str_table, name_idx) else {
                valid = 0;
                break;
            };
            let Some(ns) = read_cstr(str_table, ns_idx) else {
                valid = 0;
                break;
            };
            if name.is_empty() || !is_ident_like(name) || (!ns.is_empty() && !is_ident_like(ns)) {
                valid = 0;
                break;
            }
            valid += 1;
            // Check for ECMA-335 TypeDef token `0x02xxxxxx` inside struct body
            for off_tok in (8..stride).step_by(4) {
                if let Some(tok) = read_u32(slice, base + off_tok)
                    && (tok & 0xFF00_0000) == 0x0200_0000
                {
                    token_hits += 1;
                    break;
                }
            }
        }
        if valid == sample {
            // Also verify the last entry in the table to reject harmonic-divisor false strides
            let last_base = (count - 1) * stride;
            let last_ok = read_u32(slice, last_base)
                .and_then(|idx| read_cstr(str_table, idx as usize))
                .is_some_and(|s| !s.is_empty() && is_ident_like(s));
            if last_ok {
                let score = valid * 10 + token_hits * 5;
                if best.is_none_or(|(_, bs)| score > bs) {
                    best = Some((stride, score));
                }
            }
        }
    }

    let Some((stride, _)) = best else {
        return (None, Vec::new());
    };
    let count = slice.len() / stride;
    let mut out = Vec::with_capacity(count.min(65536));
    for i in 0..count {
        let base = i * stride;
        let name_idx = read_u32(slice, base).unwrap_or(u32::MAX) as usize;
        let ns_idx = read_u32(slice, base + 4).unwrap_or(u32::MAX) as usize;
        let name = read_cstr(str_table, name_idx).unwrap_or("").to_string();
        let namespace = read_cstr(str_table, ns_idx).unwrap_or("").to_string();
        if name.is_empty() {
            continue;
        }
        let full_name = if namespace.is_empty() {
            name.clone()
        } else {
            format!("{namespace}.{name}")
        };
        out.push(Il2CppTypeItem {
            index: i,
            namespace,
            name,
            full_name,
        });
    }
    (Some(stride), out)
}

fn parse_method_definitions(
    data: &[u8],
    version: i32,
    off: usize,
    size: usize,
    str_table: &[u8],
    types: &[Il2CppTypeItem],
) -> (Option<usize>, Vec<Il2CppMethodItem>) {
    let Some(slice) = slice_checked(data, off, size) else {
        return (None, Vec::new());
    };
    if slice.is_empty() || str_table.is_empty() {
        return (None, Vec::new());
    }

    let candidates: &[usize] = if version >= 27 {
        &[32, 36, 40, 44, 48, 52, 56]
    } else {
        &[40, 52, 48, 44, 32, 36, 56]
    };

    let chosen_stride = candidates.iter().copied().find(|&stride| {
        if !slice.len().is_multiple_of(stride) || stride < 20 {
            return false;
        }
        let count = slice.len() / stride;
        if count == 0 {
            return false;
        }
        let sample = count.min(24);
        for i in 0..sample {
            let base = i * stride;
            let name_idx = read_u32(slice, base).unwrap_or(u32::MAX) as usize;
            let decl_type = read_u32(slice, base + 4).unwrap_or(u32::MAX) as usize;
            let token = read_u32(slice, base + stride - 12).unwrap_or(0);
            let param_count = read_u16(slice, base + stride - 2).unwrap_or(u16::MAX);

            let Some(name) = read_cstr(str_table, name_idx) else {
                return false;
            };
            if name.is_empty() || !is_ident_like(name) {
                return false;
            }
            if !types.is_empty() && decl_type >= types.len() {
                return false;
            }
            if (token & 0xFF00_0000) != 0x0600_0000 {
                return false;
            }
            if param_count > 128 {
                return false;
            }
        }
        // Check last entry as well
        let last_base = (count - 1) * stride;
        let last_tok = read_u32(slice, last_base + stride - 12).unwrap_or(0);
        (last_tok & 0xFF00_0000) == 0x0600_0000
    });

    let Some(stride) = chosen_stride else {
        return (None, Vec::new());
    };
    let count = slice.len() / stride;
    let mut out = Vec::with_capacity(count.min(65536));
    for i in 0..count {
        let base = i * stride;
        let name_idx = read_u32(slice, base).unwrap_or(u32::MAX) as usize;
        let decl_type = read_u32(slice, base + 4).unwrap_or(u32::MAX) as usize;
        let token = read_u32(slice, base + stride - 12).unwrap_or(0);
        let param_count = read_u16(slice, base + stride - 2).unwrap_or(0);

        let name = read_cstr(str_table, name_idx).unwrap_or("").to_string();
        if name.is_empty() {
            continue;
        }
        let declaring_type = types
            .get(decl_type)
            .map(|t| t.full_name.clone())
            .unwrap_or_else(|| format!("Type#{decl_type}"));
        let full_name = format!("{declaring_type}::{name}");
        out.push(Il2CppMethodItem {
            index: i,
            declaring_type,
            name,
            full_name,
            token: format!("0x{token:08x}"),
            param_count,
        });
    }

    (Some(stride), out)
}

fn classify_literal(s: &str) -> &'static str {
    let t = s.trim();
    if t.contains("://")
        && (t.contains("http://")
            || t.contains("https://")
            || t.contains("ws://")
            || t.contains("wss://"))
    {
        return "url";
    }
    if is_command_constant(t) {
        return "command";
    }
    "text"
}

fn is_command_constant(s: &str) -> bool {
    if s.len() < 4 || s.len() > 64 {
        return false;
    }
    let bytes = s.as_bytes();
    if !bytes[0].is_ascii_uppercase() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
        return false;
    }
    let mut has_underscore = false;
    let mut upper_count = 0usize;
    for &b in bytes {
        if b.is_ascii_uppercase() {
            upper_count += 1;
        } else if b == b'_' {
            has_underscore = true;
        } else if !b.is_ascii_digit() {
            return false;
        }
    }
    upper_count >= 4 && (has_underscore || s.len() >= 5)
}

fn is_ident_like(s: &str) -> bool {
    s.len() <= 512
        && s.bytes()
            .all(|b| (0x20..=0x7e).contains(&b) || b >= 0x80)
}

fn read_cstr(table: &[u8], off: usize) -> Option<&str> {
    if off >= table.len() {
        return None;
    }
    let tail = &table[off..];
    let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
    std::str::from_utf8(&tail[..end]).ok()
}

fn slice_checked(data: &[u8], off: usize, size: usize) -> Option<&[u8]> {
    let end = off.checked_add(size)?;
    if end > data.len() {
        return None;
    }
    Some(&data[off..end])
}

fn read_u16(data: &[u8], off: usize) -> Option<u16> {
    let b: [u8; 2] = data.get(off..off + 2)?.try_into().ok()?;
    Some(u16::from_le_bytes(b))
}

fn read_u32(data: &[u8], off: usize) -> Option<u32> {
    let b: [u8; 4] = data.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(b))
}

fn read_i32(data: &[u8], off: usize) -> Option<i32> {
    let b: [u8; 4] = data.get(off..off + 4)?.try_into().ok()?;
    Some(i32::from_le_bytes(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_synthetic_metadata(version: i32, use_v31_literals: bool) -> Vec<u8> {
        let mut buf = vec![0u8; 0x100]; // 256-byte header area

        // String identifier table (NUL-terminated)
        let string_off = buf.len() as u32;
        let mut str_offsets = Vec::new();
        for s in ["", "Game.Network", "DeepLinkRouter", "OpenWebView", "GetAccessToken"] {
            str_offsets.push((buf.len() as u32) - string_off);
            buf.extend_from_slice(s.as_bytes());
            buf.push(0);
        }
        let string_size = (buf.len() as u32) - string_off;

        // String literal data
        let lit_data_off = buf.len() as u32;
        let lits = [
            "https://api.game.internal/v1/login?access_token=",
            "OPEN_WEBVIEW",
            "MSDK_AUTH_LOGIN",
            "hello world",
        ];
        let mut lit_spans = Vec::new();
        for s in lits {
            let idx = (buf.len() as u32) - lit_data_off;
            buf.extend_from_slice(s.as_bytes());
            lit_spans.push((s.len() as u32, idx));
        }
        let lit_data_size = (buf.len() as u32) - lit_data_off;

        // Align to 4 bytes
        while !buf.len().is_multiple_of(4) {
            buf.push(0);
        }

        // String literal descriptors
        let lit_off = buf.len() as u32;
        if use_v31_literals {
            for &(_len, idx) in &lit_spans {
                buf.extend_from_slice(&idx.to_le_bytes());
            }
        } else {
            for &(len, idx) in &lit_spans {
                buf.extend_from_slice(&len.to_le_bytes());
                buf.extend_from_slice(&idx.to_le_bytes());
            }
        }
        let lit_size = (buf.len() as u32) - lit_off;

        // TypeDefinitions (stride = 88 bytes, 1 entry: Game.Network.DeepLinkRouter)
        let type_defs_off = buf.len() as u32;
        let mut td = [0u8; 88];
        td[0..4].copy_from_slice(&str_offsets[2].to_le_bytes()); // name = DeepLinkRouter
        td[4..8].copy_from_slice(&str_offsets[1].to_le_bytes()); // ns = Game.Network
        td[80..84].copy_from_slice(&0x0200_0001u32.to_le_bytes()); // TypeDef token
        buf.extend_from_slice(&td);
        let type_defs_size = 88u32;

        // MethodDefinitions (stride = 32 bytes, 2 entries)
        let methods_off = buf.len() as u32;
        for (i, &(name_off, token, params)) in [
            (str_offsets[3], 0x0600_0001u32, 2u16),
            (str_offsets[4], 0x0600_0002u32, 0u16),
        ]
        .iter()
        .enumerate()
        {
            let _ = i;
            let mut md = [0u8; 32];
            md[0..4].copy_from_slice(&name_off.to_le_bytes());
            md[4..8].copy_from_slice(&0u32.to_le_bytes()); // declaringType = 0
            md[20..24].copy_from_slice(&token.to_le_bytes());
            md[30..32].copy_from_slice(&params.to_le_bytes());
            buf.extend_from_slice(&md);
        }
        let methods_size = 64u32;

        // Patch header
        let write_u32 = |b: &mut [u8], off: usize, v: u32| {
            b[off..off + 4].copy_from_slice(&v.to_le_bytes());
        };
        write_u32(&mut buf, 0x00, IL2CPP_METADATA_MAGIC);
        write_u32(&mut buf, 0x04, version as u32);
        write_u32(&mut buf, 0x08, lit_off);
        write_u32(&mut buf, 0x0C, lit_size);
        write_u32(&mut buf, 0x10, lit_data_off);
        write_u32(&mut buf, 0x14, lit_data_size);
        write_u32(&mut buf, 0x18, string_off);
        write_u32(&mut buf, 0x1C, string_size);
        write_u32(&mut buf, 0x30, methods_off);
        write_u32(&mut buf, 0x34, methods_size);
        write_u32(&mut buf, 0xA0, type_defs_off);
        write_u32(&mut buf, 0xA4, type_defs_size);
        buf
    }

    #[test]
    fn parses_v29_and_v31_metadata_and_extracts_commands() {
        for (ver, v31, expected_layout) in [(29, false, "pair_len_idx_8b"), (31, true, "offset_u32_v31")] {
            let bytes = build_synthetic_metadata(ver, v31);
            let parsed = parse_global_metadata_bytes(
                "assets/bin/Data/Managed/Metadata/global-metadata.dat",
                &bytes,
            );
            assert!(!parsed.encrypted_or_custom);
            assert_eq!(parsed.version, Some(ver));
            assert_eq!(parsed.literal_layout.as_deref(), Some(expected_layout));
            assert_eq!(parsed.types.len(), 1);
            assert_eq!(parsed.types[0].full_name, "Game.Network.DeepLinkRouter");
            assert_eq!(parsed.methods.len(), 2);
            assert_eq!(parsed.methods[0].full_name, "Game.Network.DeepLinkRouter::OpenWebView");
            assert_eq!(parsed.methods[0].token, "0x06000001");
            assert_eq!(parsed.methods[0].param_count, 2);
            assert_eq!(parsed.literals.len(), 4);
            assert_eq!(parsed.literals[0].category, "url");
            assert!(parsed.commands.contains(&"OPEN_WEBVIEW".to_string()));
            assert!(parsed.commands.contains(&"MSDK_AUTH_LOGIN".to_string()));
        }
    }

    #[test]
    fn detects_encrypted_or_custom_magic_gracefully() {
        let mut bad = vec![0xDEu8; 256];
        bad[0..4].copy_from_slice(&0x1337_BEEFu32.to_le_bytes());
        let parsed = parse_global_metadata_bytes("global-metadata.dat", &bad);
        assert!(parsed.encrypted_or_custom);
        assert_eq!(parsed.magic_hex, "0x1337beef");
        assert!(parsed.note.is_some());
    }
}
