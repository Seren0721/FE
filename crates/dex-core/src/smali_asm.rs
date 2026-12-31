//! Pure-Rust Smali assembler (`.smali` -> DEX 035 binary) and lossless DEX class stripper.
//!
//! Enables a complete `smali`/`apktool b`-free Android bytecode patching pipeline:
//! 1. Assemble one or more `.smali` files (both standard `baksmali` syntax AND FE `fe disasm` output)
//!    into a verified DEX 035 binary with sorted string/type/proto/field/method tables, `code_item`s,
//!    try/catch handlers, packed/sparse switches, array payloads, `map_list`, SHA-1, and Adler-32.
//! 2. Losslessly strip replaced class definitions from base `classes*.dex` (`strip_classes_from_dex`)
//!    without re-encoding untouched classes, debug info, or annotations, so patched classes can live
//!    cleanly in an appended `classesN.dex` without duplicate-class runtime collisions.

use crate::{DexFile, adler32, read_u16, read_u32, sha1_bytes};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use thiserror::Error;

const NO_INDEX: u32 = 0xffff_ffff;
const ENDIAN_CONSTANT: u32 = 0x1234_5678;

#[derive(Debug, Error)]
pub enum SmaliAsmError {
    #[error("smali syntax error at line {line}: {message}")]
    Syntax { line: usize, message: String },
    #[error("smali assembly error: {0}")]
    Assembly(String),
    #[error("DEX patch error: {0}")]
    DexPatch(String),
}

#[derive(Debug, Clone)]
pub struct AssembleOutput {
    pub dex_bytes: Vec<u8>,
    pub class_descriptors: Vec<String>,
    pub method_count: usize,
    pub field_count: usize,
}

// ============================= Smali AST =============================

#[derive(Debug, Clone)]
struct SmaliClass {
    descriptor: String,
    access_flags: u32,
    super_descriptor: Option<String>,
    source_file: Option<String>,
    interfaces: Vec<String>,
    annotations: Vec<SmaliAnnotation>,
    fields: Vec<SmaliField>,
    methods: Vec<SmaliMethod>,
}

#[derive(Debug, Clone)]
struct SmaliAnnotation {
    /// DEX visibility: 0 = build, 1 = runtime, 2 = system.
    visibility: u8,
    type_desc: String,
    elements: Vec<(String, SmaliEncodedValue)>,
}

#[derive(Debug, Clone)]
enum SmaliEncodedValue {
    Byte(i8),
    Short(i16),
    Char(u16),
    Int(i32),
    Long(i64),
    Float(f32),
    Double(f64),
    String(String),
    Type(String),
    Field {
        class_desc: String,
        name: String,
        type_desc: String,
    },
    Method {
        class_desc: String,
        name: String,
        params: Vec<String>,
        return_type: String,
    },
    Array(Vec<SmaliEncodedValue>),
    Annotation(SmaliAnnotation),
    Null,
    Bool(bool),
}

#[derive(Debug, Clone)]
enum SmaliStaticValue {
    Byte(i8),
    Short(i16),
    Char(u16),
    Int(i32),
    Long(i64),
    Float(f32),
    Double(f64),
    Str(String),
    Null,
    Bool(bool),
}

#[derive(Debug, Clone)]
struct SmaliField {
    name: String,
    type_desc: String,
    access_flags: u32,
    initial_value: Option<SmaliStaticValue>,
    annotations: Vec<SmaliAnnotation>,
}

#[derive(Debug, Clone)]
struct SmaliMethod {
    name: String,
    params: Vec<String>,
    return_type: String,
    access_flags: u32,
    registers_directive: Option<u16>,
    locals_directive: Option<u16>,
    items: Vec<MethodItem>,
    catches: Vec<SmaliCatch>,
    annotations: Vec<SmaliAnnotation>,
    has_code: bool,
}

#[derive(Debug, Clone)]
struct SmaliCatch {
    exception_desc: Option<String>, // None = catchall
    start_label: String,
    end_label: String,
    handler_label: String,
}

#[derive(Debug, Clone)]
enum MethodItem {
    Label(String),
    Insn(ParsedInsn),
    PackedSwitch {
        first_key: i32,
        targets: Vec<String>,
    },
    SparseSwitch {
        entries: Vec<(i32, String)>,
    },
    ArrayData {
        element_width: u16,
        data: Vec<u8>,
    },
}

#[derive(Debug, Clone)]
enum RegToken {
    V(u16),
    P(u16),
}

#[derive(Debug, Clone)]
enum RefToken {
    String(String),
    Type(String),
    Field {
        class_desc: String,
        name: String,
        type_desc: String,
    },
    Method {
        class_desc: String,
        name: String,
        params: Vec<String>,
        return_type: String,
    },
}

#[derive(Debug, Clone)]
struct ParsedInsn {
    line: usize,
    opcode: u8,
    fmt: InsnFmt,
    regs: Vec<RegToken>,
    literal: Option<i64>,
    target_label: Option<String>,
    ref_tok: Option<RefToken>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InsnFmt {
    F10x,
    F12x,
    F11n,
    F11x,
    F10t,
    F20t,
    F22x,
    F21t,
    F21s,
    F21h,
    F21c,
    F23x,
    F22b,
    F22t,
    F22s,
    F22c,
    F30t,
    F32x,
    F31i,
    F31t,
    F31c,
    F35c,
    F3rc,
    F51l,
}

impl InsnFmt {
    fn width(self) -> usize {
        match self {
            InsnFmt::F10x | InsnFmt::F12x | InsnFmt::F11n | InsnFmt::F11x | InsnFmt::F10t => 1,
            InsnFmt::F20t
            | InsnFmt::F22x
            | InsnFmt::F21t
            | InsnFmt::F21s
            | InsnFmt::F21h
            | InsnFmt::F21c
            | InsnFmt::F23x
            | InsnFmt::F22b
            | InsnFmt::F22t
            | InsnFmt::F22s
            | InsnFmt::F22c => 2,
            InsnFmt::F30t
            | InsnFmt::F32x
            | InsnFmt::F31i
            | InsnFmt::F31t
            | InsnFmt::F31c
            | InsnFmt::F35c
            | InsnFmt::F3rc => 3,
            InsnFmt::F51l => 5,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExpectedRef {
    None,
    String,
    Type,
    Field,
    Method,
}

// ============================= Public API =============================

/// Assembles one or more Smali class source strings into a valid DEX 035 binary.
///
/// Accepts both standard `baksmali` `.smali` syntax and FE's own `fe disasm` output
/// (including optional PC / hex prefixes and readable `com.foo.Bar->baz(int):void` refs).
pub fn assemble_smali_to_dex(sources: &[&str]) -> Result<AssembleOutput, SmaliAsmError> {
    if sources.is_empty() {
        return Err(SmaliAsmError::Assembly(
            "no Smali sources provided for assembly".into(),
        ));
    }
    let mut classes = Vec::with_capacity(sources.len());
    for src in sources {
        classes.push(parse_smali_class(src)?);
    }
    build_dex_from_classes(&classes)
}

/// Losslessly strips every `class_def` whose descriptor is in `remove_descriptors` from an
/// existing DEX binary, preserving all untouched classes, annotations, debug info, and pools.
///
/// Returns `(patched_dex_bytes, removed_class_count)`.
pub fn strip_classes_from_dex(
    raw_dex: &[u8],
    remove_descriptors: &HashSet<String>,
) -> Result<(Vec<u8>, usize), SmaliAsmError> {
    if remove_descriptors.is_empty() {
        return Ok((raw_dex.to_vec(), 0));
    }
    let dex = DexFile::parse(raw_dex)
        .map_err(|e| SmaliAsmError::DexPatch(format!("failed to parse base DEX: {e}")))?;
    let hdr = dex.header();
    let count = hdr.class_defs_size as usize;
    let off = hdr.class_defs_off as usize;
    if count == 0 || off == 0 {
        return Ok((raw_dex.to_vec(), 0));
    }
    let table_end = off
        .checked_add(count * 32)
        .filter(|&end| end <= raw_dex.len())
        .ok_or_else(|| SmaliAsmError::DexPatch("base DEX class_defs table out of bounds".into()))?;

    let mut kept_entries: Vec<&[u8]> = Vec::with_capacity(count);
    let mut removed = 0usize;
    for i in 0..count {
        let entry_off = off + i * 32;
        let class_type_idx = read_u32(raw_dex, entry_off)
            .ok_or_else(|| SmaliAsmError::DexPatch("truncated class_def entry".into()))?;
        let desc = dex.get_type_descriptor(class_type_idx).unwrap_or_default();
        if remove_descriptors.contains(&desc) {
            removed += 1;
        } else {
            kept_entries.push(&raw_dex[entry_off..entry_off + 32]);
        }
    }

    if removed == 0 {
        return Ok((raw_dex.to_vec(), 0));
    }

    let mut out = raw_dex.to_vec();
    let new_count = kept_entries.len();

    // Repack surviving 32-byte class_def entries contiguously, zero-filling freed slots
    for (idx, slice) in kept_entries.iter().enumerate() {
        let dst = off + idx * 32;
        out[dst..dst + 32].copy_from_slice(slice);
    }
    let zero_start = off + new_count * 32;
    out[zero_start..table_end].fill(0);

    // Patch header class_defs_size (offset 96) and class_defs_off (offset 100)
    out[96..100].copy_from_slice(&(new_count as u32).to_le_bytes());
    if new_count == 0 {
        out[100..104].copy_from_slice(&0u32.to_le_bytes());
    }

    // Patch map_list entry for TYPE_CLASS_DEF_ITEM (0x0006) if map_off is valid
    let map_off = read_u32(&out, 52).unwrap_or(0) as usize;
    if map_off != 0
        && map_off + 4 <= out.len()
        && let Some(map_count) = read_u32(&out, map_off)
    {
        let map_count_usize = map_count as usize;
        if map_off + 4 + map_count_usize * 12 <= out.len() {
            let mut found_idx = None;
            for i in 0..map_count_usize {
                let item_off = map_off + 4 + i * 12;
                if read_u16(&out, item_off) == Some(0x0006) {
                    found_idx = Some(i);
                    break;
                }
            }
            if let Some(i) = found_idx {
                if new_count > 0 {
                    let item_off = map_off + 4 + i * 12;
                    out[item_off + 4..item_off + 8]
                        .copy_from_slice(&(new_count as u32).to_le_bytes());
                } else {
                    // Remove TYPE_CLASS_DEF_ITEM entry from map_list cleanly
                    for j in i..map_count_usize - 1 {
                        let dst = map_off + 4 + j * 12;
                        let src = dst + 12;
                        out.copy_within(src..src + 12, dst);
                    }
                    let last = map_off + 4 + (map_count_usize - 1) * 12;
                    out[last..last + 12].fill(0);
                    out[map_off..map_off + 4]
                        .copy_from_slice(&((map_count_usize - 1) as u32).to_le_bytes());
                }
            }
        }
    }

    // Recompute SHA-1 signature (bytes 32..EOF -> [12..32]) and Adler-32 checksum (bytes 12..EOF -> [8..12])
    let sha1 = sha1_bytes(&out[32..]);
    out[12..32].copy_from_slice(&sha1);
    let csum = adler32(&out[12..]);
    out[8..12].copy_from_slice(&csum.to_le_bytes());

    Ok((out, removed))
}

// ============================= Smali Parser =============================

fn parse_smali_class(src: &str) -> Result<SmaliClass, SmaliAsmError> {
    let mut descriptor: Option<String> = None;
    let mut access_flags: u32 = 0;
    let mut super_descriptor: Option<String> = None;
    let mut source_file: Option<String> = None;
    let mut interfaces: Vec<String> = Vec::new();
    let mut annotations: Vec<SmaliAnnotation> = Vec::new();
    let mut fields: Vec<SmaliField> = Vec::new();
    let mut methods: Vec<SmaliMethod> = Vec::new();

    let lines: Vec<&str> = src.lines().collect();
    let mut i = 0usize;
    let mut in_field_block = false;
    let mut annotated_field_idx: Option<usize> = None;
    let mut in_param_block = false;
    let mut cur_method: Option<SmaliMethod> = None;

    while i < lines.len() {
        let line_no = i + 1;
        let raw = strip_comment(lines[i]).trim();
        i += 1;
        if raw.is_empty() {
            continue;
        }

        if in_field_block {
            if raw == ".end field" {
                in_field_block = false;
                annotated_field_idx = None;
            } else if let Some(rest) = raw.strip_prefix(".annotation ")
                && let Some(fi) = annotated_field_idx
                && let Some(field) = fields.get_mut(fi)
            {
                field
                    .annotations
                    .push(parse_annotation_block(&lines, &mut i, line_no, rest)?);
            }
            continue;
        }

        if let Some(ref mut method) = cur_method {
            if raw == ".end method" {
                in_param_block = false;
                if let Some(done) = cur_method.take() {
                    methods.push(done);
                }
                continue;
            }
            if let Some(rest) = raw.strip_prefix(".annotation ") {
                let ann = parse_annotation_block(&lines, &mut i, line_no, rest)?;
                if !in_param_block {
                    method.annotations.push(ann);
                }
                continue;
            }
            if raw == ".param" || raw.starts_with(".param ") {
                in_param_block = true;
                continue;
            }
            if raw == ".end param" {
                in_param_block = false;
                continue;
            }
            if let Some(rest) = raw.strip_prefix(".registers ") {
                let n: u16 = parse_int_literal(rest.trim(), line_no)? as u16;
                method.registers_directive = Some(n);
                method.has_code = true;
                continue;
            }
            if let Some(rest) = raw.strip_prefix(".locals ") {
                let n: u16 = parse_int_literal(rest.trim(), line_no)? as u16;
                method.locals_directive = Some(n);
                method.has_code = true;
                continue;
            }
            if raw.starts_with(".line ")
                || raw.starts_with(".local ")
                || raw.starts_with(".end local")
                || raw.starts_with(".restart local")
                || raw == ".prologue"
                || raw == ".epilogue"
            {
                continue;
            }
            if raw.starts_with(".catch ") || raw.starts_with(".catchall ") {
                method.catches.push(parse_catch_directive(raw, line_no)?);
                continue;
            }
            if let Some(rest) = raw.strip_prefix(".packed-switch ") {
                let first_key = parse_int_literal(rest.trim(), line_no)? as i32;
                let mut targets = Vec::new();
                while i < lines.len() {
                    let sub_line_no = i + 1;
                    let sub = strip_comment(lines[i]).trim();
                    i += 1;
                    if sub.is_empty() {
                        continue;
                    }
                    if sub == ".end packed-switch" {
                        break;
                    }
                    if !sub.starts_with(':') {
                        return Err(SmaliAsmError::Syntax {
                            line: sub_line_no,
                            message: format!("expected label inside .packed-switch, got '{sub}'"),
                        });
                    }
                    targets.push(sub.to_string());
                }
                method
                    .items
                    .push(MethodItem::PackedSwitch { first_key, targets });
                continue;
            }
            if raw == ".sparse-switch" {
                let mut entries = Vec::new();
                while i < lines.len() {
                    let sub_line_no = i + 1;
                    let sub = strip_comment(lines[i]).trim();
                    i += 1;
                    if sub.is_empty() {
                        continue;
                    }
                    if sub == ".end sparse-switch" {
                        break;
                    }
                    let (k_str, lbl) =
                        sub.split_once("->").ok_or_else(|| SmaliAsmError::Syntax {
                            line: sub_line_no,
                            message: format!(
                                "expected 'key -> :label' in .sparse-switch, got '{sub}'"
                            ),
                        })?;
                    let key = parse_int_literal(k_str.trim(), sub_line_no)? as i32;
                    entries.push((key, lbl.trim().to_string()));
                }
                entries.sort_by_key(|(k, _)| *k);
                method.items.push(MethodItem::SparseSwitch { entries });
                continue;
            }
            if let Some(rest) = raw.strip_prefix(".array-data ") {
                let elem_w = parse_int_literal(rest.trim(), line_no)? as u16;
                if !matches!(elem_w, 1 | 2 | 4 | 8) {
                    return Err(SmaliAsmError::Syntax {
                        line: line_no,
                        message: format!("unsupported .array-data element width {elem_w}"),
                    });
                }
                let mut data = Vec::new();
                while i < lines.len() {
                    let sub_line_no = i + 1;
                    let sub = strip_comment(lines[i]).trim();
                    i += 1;
                    if sub.is_empty() {
                        continue;
                    }
                    if sub == ".end array-data" {
                        break;
                    }
                    let val = parse_int_literal(sub, sub_line_no)?;
                    match elem_w {
                        1 => data.push(val as u8),
                        2 => data.extend_from_slice(&(val as u16).to_le_bytes()),
                        4 => data.extend_from_slice(&(val as u32).to_le_bytes()),
                        8 => data.extend_from_slice(&(val as u64).to_le_bytes()),
                        _ => unreachable!(),
                    }
                }
                method.items.push(MethodItem::ArrayData {
                    element_width: elem_w,
                    data,
                });
                continue;
            }
            if raw.starts_with(':') {
                method.items.push(MethodItem::Label(raw.to_string()));
                continue;
            }

            // Instruction line (strip optional FE PC / raw-hex prefix like `0000: ` or `0000: 1210 | `)
            let insn_text = strip_disasm_pc_prefix(raw);
            let insn = parse_instruction(insn_text, line_no)?;
            method.has_code = true;
            method.items.push(MethodItem::Insn(insn));
            continue;
        }

        // Top-level class directives
        if let Some(rest) = raw.strip_prefix(".annotation ") {
            annotations.push(parse_annotation_block(&lines, &mut i, line_no, rest)?);
        } else if let Some(rest) = raw.strip_prefix(".class ") {
            let tokens: Vec<&str> = rest.split_whitespace().collect();
            let Some(&last_tok) = tokens.last() else {
                return Err(SmaliAsmError::Syntax {
                    line: line_no,
                    message: "empty .class directive".into(),
                });
            };
            let desc = normalize_type_descriptor(last_tok);
            let flags = parse_access_flags(&tokens[..tokens.len() - 1]);
            descriptor = Some(desc);
            access_flags = flags;
        } else if let Some(rest) = raw.strip_prefix(".super ") {
            super_descriptor = Some(normalize_type_descriptor(rest.trim()));
        } else if let Some(rest) = raw.strip_prefix(".source ") {
            source_file = Some(parse_quoted_string(rest.trim(), line_no)?);
        } else if let Some(rest) = raw.strip_prefix(".implements ") {
            interfaces.push(normalize_type_descriptor(rest.trim()));
        } else if let Some(rest) = raw.strip_prefix(".field ") {
            let rest = rest.trim();
            // Parse optional `= <initial value>` for static fields
            let (before_eq, after_eq) = split_unquoted_eq(rest);
            let before_eq = before_eq.trim();
            let tokens: Vec<&str> = before_eq.split_whitespace().collect();
            let Some(&name_and_type) = tokens.last() else {
                return Err(SmaliAsmError::Syntax {
                    line: line_no,
                    message: "malformed .field directive".into(),
                });
            };
            let (fname, ftype) =
                name_and_type
                    .split_once(':')
                    .ok_or_else(|| SmaliAsmError::Syntax {
                        line: line_no,
                        message: format!("expected name:type in .field, got '{name_and_type}'"),
                    })?;
            let fflags = parse_access_flags(&tokens[..tokens.len() - 1]);
            let type_desc = normalize_type_descriptor(ftype);
            let initial_value = after_eq.and_then(|rhs| {
                if (fflags & 0x0008) != 0 {
                    parse_smali_static_value(rhs.trim(), &type_desc, line_no).ok()
                } else {
                    None
                }
            });
            let field_idx = fields.len();
            fields.push(SmaliField {
                name: fname.to_string(),
                type_desc,
                access_flags: fflags,
                initial_value,
                annotations: Vec::new(),
            });
            // Look ahead to see if `.end field` closes an annotated field block
            if let Some(next_nonempty) = lines[i..].iter().find_map(|l| {
                let t = strip_comment(l).trim();
                (!t.is_empty()).then_some(t)
            }) && next_nonempty.starts_with(".annotation")
            {
                in_field_block = true;
                annotated_field_idx = Some(field_idx);
            }
        } else if raw.starts_with(".end field") {
            in_field_block = false;
        } else if let Some(rest) = raw.strip_prefix(".method ") {
            let rest = rest.trim();
            let tokens: Vec<&str> = rest.split_whitespace().collect();
            let Some(&sig) = tokens.last() else {
                return Err(SmaliAsmError::Syntax {
                    line: line_no,
                    message: "empty .method directive".into(),
                });
            };
            let mut mflags = parse_access_flags(&tokens[..tokens.len() - 1]);
            let (mname, params, ret) = parse_method_signature(sig, line_no)?;
            if mname == "<init>" || mname == "<clinit>" {
                mflags |= 0x10000; // ACC_CONSTRUCTOR
            }
            cur_method = Some(SmaliMethod {
                name: mname,
                params,
                return_type: ret,
                access_flags: mflags,
                registers_directive: None,
                locals_directive: None,
                items: Vec::new(),
                catches: Vec::new(),
                annotations: Vec::new(),
                has_code: false,
            });
        }
    }

    if cur_method.is_some() {
        return Err(SmaliAsmError::Assembly(
            "unclosed .method block (missing .end method)".into(),
        ));
    }

    let descriptor = descriptor.ok_or_else(|| {
        SmaliAsmError::Assembly("missing .class directive in Smali source".into())
    })?;

    Ok(SmaliClass {
        descriptor,
        access_flags,
        super_descriptor: super_descriptor.or_else(|| Some("Ljava/lang/Object;".into())),
        source_file,
        interfaces,
        annotations,
        fields,
        methods,
    })
}

// ============================= Annotation Parsing =============================

fn parse_annotation_block(
    lines: &[&str],
    i: &mut usize,
    header_line: usize,
    header: &str,
) -> Result<SmaliAnnotation, SmaliAsmError> {
    let mut parts = header.splitn(2, char::is_whitespace);
    let vis_tok = parts.next().unwrap_or("").trim();
    let type_tok = parts.next().unwrap_or("").trim();
    let visibility = match vis_tok {
        "build" => 0u8,
        "runtime" => 1u8,
        "system" => 2u8,
        _ => {
            return Err(SmaliAsmError::Syntax {
                line: header_line,
                message: format!("invalid annotation visibility '{vis_tok}'"),
            });
        }
    };
    if type_tok.is_empty() {
        return Err(SmaliAsmError::Syntax {
            line: header_line,
            message: "missing annotation type descriptor".into(),
        });
    }
    let type_desc = normalize_type_descriptor(type_tok);

    let mut elements: Vec<(String, SmaliEncodedValue)> = Vec::new();
    loop {
        if *i >= lines.len() {
            return Err(SmaliAsmError::Syntax {
                line: header_line,
                message: "unclosed .annotation block (missing .end annotation)".into(),
            });
        }
        let line_no = *i + 1;
        let raw = strip_comment(lines[*i]).trim().to_string();
        *i += 1;
        if raw.is_empty() {
            continue;
        }
        if raw == ".end annotation" {
            break;
        }
        if raw.starts_with(".annotation") || raw.starts_with(".subannotation") {
            continue;
        }
        let (name_part, rhs_part) = raw.split_once('=').ok_or_else(|| SmaliAsmError::Syntax {
            line: line_no,
            message: format!("expected 'name = value' in annotation, got '{raw}'"),
        })?;
        let name = name_part.trim();
        if name.is_empty() {
            return Err(SmaliAsmError::Syntax {
                line: line_no,
                message: "empty annotation element name".into(),
            });
        }
        let mut value_text = rhs_part.trim().to_string();
        let mut value_line = line_no;
        while !annotation_value_complete(&value_text) {
            if *i >= lines.len() {
                return Err(SmaliAsmError::Syntax {
                    line: line_no,
                    message: format!("unclosed value for annotation element '{name}'"),
                });
            }
            let cont = strip_comment(lines[*i]).trim();
            *i += 1;
            if cont.is_empty() {
                continue;
            }
            if cont == ".end annotation" {
                return Err(SmaliAsmError::Syntax {
                    line: line_no,
                    message: format!("unclosed value for annotation element '{name}'"),
                });
            }
            if value_text.is_empty() {
                value_line = *i;
                value_text.push_str(cont);
            } else {
                value_text.push('\n');
                value_text.push_str(cont);
            }
        }
        let mut vp = AnnotationValueParser::new(&value_text, value_line);
        let val = vp.parse_value()?;
        vp.skip_ws();
        if vp.pos < vp.s.len() {
            return Err(SmaliAsmError::Syntax {
                line: vp.current_line(),
                message: format!(
                    "unexpected trailing text in annotation value for '{name}': '{}'",
                    &vp.s[vp.pos..]
                ),
            });
        }
        elements.push((name.to_string(), val));
    }

    Ok(SmaliAnnotation {
        visibility,
        type_desc,
        elements,
    })
}

fn annotation_value_complete(s: &str) -> bool {
    let t = s.trim();
    if t.is_empty() {
        return false;
    }
    let bytes = t.as_bytes();
    let mut pos = 0usize;
    let mut brace_depth = 0i32;
    let mut sub_depth = 0i32;
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    while pos < bytes.len() {
        let b = bytes[pos];
        if in_double || in_single {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if in_double && b == b'"' {
                in_double = false;
            } else if in_single && b == b'\'' {
                in_single = false;
            }
            pos += 1;
            continue;
        }
        match b {
            b'"' => {
                in_double = true;
                pos += 1;
            }
            b'\'' => {
                in_single = true;
                pos += 1;
            }
            b'{' => {
                brace_depth += 1;
                pos += 1;
            }
            b'}' => {
                brace_depth -= 1;
                pos += 1;
            }
            b'.' if t[pos..].starts_with(".end subannotation")
                && keyword_boundary(t, pos + ".end subannotation".len()) =>
            {
                sub_depth -= 1;
                pos += ".end subannotation".len();
            }
            b'.' if t[pos..].starts_with(".subannotation")
                && keyword_boundary(t, pos + ".subannotation".len()) =>
            {
                sub_depth += 1;
                pos += ".subannotation".len();
            }
            _ => pos += 1,
        }
    }
    brace_depth <= 0 && sub_depth <= 0
}

fn keyword_boundary(s: &str, pos: usize) -> bool {
    match s.as_bytes().get(pos) {
        None => true,
        Some(&b) => b.is_ascii_whitespace() || b == b';' || b == b',' || b == b'}' || b == b'{',
    }
}

struct AnnotationValueParser<'a> {
    s: &'a str,
    pos: usize,
    base_line: usize,
}

impl<'a> AnnotationValueParser<'a> {
    fn new(s: &'a str, base_line: usize) -> Self {
        Self {
            s,
            pos: 0,
            base_line,
        }
    }

    fn current_line(&self) -> usize {
        self.base_line
            + self.s[..self.pos.min(self.s.len())]
                .bytes()
                .filter(|&b| b == b'\n')
                .count()
    }

    fn err(&self, message: impl Into<String>) -> SmaliAsmError {
        SmaliAsmError::Syntax {
            line: self.current_line(),
            message: message.into(),
        }
    }

    fn skip_ws(&mut self) {
        while let Some(c) = self.s[self.pos..].chars().next() {
            if c.is_whitespace() {
                self.pos += c.len_utf8();
            } else {
                break;
            }
        }
    }

    fn eat_keyword(&mut self, kw: &str) -> bool {
        if self.s[self.pos..].starts_with(kw) && keyword_boundary(self.s, self.pos + kw.len()) {
            self.pos += kw.len();
            true
        } else {
            false
        }
    }

    fn read_token(&mut self) -> String {
        self.skip_ws();
        let start = self.pos;
        while let Some(c) = self.s[self.pos..].chars().next() {
            if c.is_whitespace() || c == ',' || c == '}' {
                break;
            }
            self.pos += c.len_utf8();
        }
        self.s[start..self.pos].to_string()
    }

    fn parse_value(&mut self) -> Result<SmaliEncodedValue, SmaliAsmError> {
        self.skip_ws();
        if self.s[self.pos..].starts_with(".subannotation") {
            return self.parse_subannotation();
        }
        match self.s[self.pos..].chars().next() {
            Some('{') => self.parse_array(),
            Some('"') => {
                let s = self.parse_quoted_string()?;
                Ok(SmaliEncodedValue::String(s))
            }
            Some('\'') => {
                let c = self.parse_char_literal()?;
                Ok(SmaliEncodedValue::Char(c))
            }
            Some(_) => {
                let tok = self.read_token();
                self.classify_token(&tok)
            }
            None => Err(self.err("unexpected end of annotation value")),
        }
    }

    fn parse_array(&mut self) -> Result<SmaliEncodedValue, SmaliAsmError> {
        self.skip_ws();
        if !self.s[self.pos..].starts_with('{') {
            return Err(self.err("expected '{'"));
        }
        self.pos += 1;
        let mut items = Vec::new();
        loop {
            self.skip_ws();
            match self.s[self.pos..].chars().next() {
                Some('}') => {
                    self.pos += 1;
                    break;
                }
                None => return Err(self.err("unclosed annotation array")),
                _ => {}
            }
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.s[self.pos..].chars().next() {
                Some(',') => {
                    self.pos += 1;
                }
                Some('}') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(self.err(format!(
                        "expected ',' or '}}' in annotation array near '{}'",
                        &self.s[self.pos..self.pos.min(self.s.len()).min(self.pos + 24)]
                    )));
                }
            }
        }
        Ok(SmaliEncodedValue::Array(items))
    }

    fn parse_subannotation(&mut self) -> Result<SmaliEncodedValue, SmaliAsmError> {
        if !self.eat_keyword(".subannotation") {
            return Err(self.err("expected .subannotation"));
        }
        self.skip_ws();
        let type_tok = self.read_token();
        if type_tok.is_empty() {
            return Err(self.err("missing .subannotation type descriptor"));
        }
        let type_desc = normalize_type_descriptor(&type_tok);
        let mut elements = Vec::new();
        loop {
            self.skip_ws();
            if self.eat_keyword(".end") {
                self.skip_ws();
                if !self.eat_keyword("subannotation") {
                    return Err(self.err("expected '.end subannotation'"));
                }
                break;
            }
            if self.pos >= self.s.len() {
                return Err(self.err("unclosed .subannotation block"));
            }
            let name_start = self.pos;
            let Some(eq_rel) =
                self.s[self.pos..].find(|c: char| c == '=' || c == '\n' || c == '\r')
            else {
                return Err(self.err("unclosed .subannotation block"));
            };
            if self.s.as_bytes()[self.pos + eq_rel] != b'=' {
                return Err(self.err("expected 'name = value' in .subannotation"));
            }
            self.pos += eq_rel;
            let name = self.s[name_start..self.pos].trim().to_string();
            if name.is_empty() {
                return Err(self.err("empty element name in .subannotation"));
            }
            self.pos += 1; // '='
            let val = self.parse_value()?;
            elements.push((name, val));
        }
        Ok(SmaliEncodedValue::Annotation(SmaliAnnotation {
            visibility: 1,
            type_desc,
            elements,
        }))
    }

    fn parse_quoted_string(&mut self) -> Result<String, SmaliAsmError> {
        let start = self.pos;
        self.pos += 1; // opening quote
        let mut escaped = false;
        let mut closed = false;
        while let Some(c) = self.s[self.pos..].chars().next() {
            self.pos += c.len_utf8();
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                closed = true;
                break;
            }
        }
        if !closed {
            return Err(self.err("unterminated string literal in annotation"));
        }
        parse_quoted_string(&self.s[start..self.pos], self.current_line())
    }

    fn parse_char_literal(&mut self) -> Result<u16, SmaliAsmError> {
        self.pos += 1; // opening '
        let start = self.pos;
        let mut escaped = false;
        let mut closed = false;
        while let Some(c) = self.s[self.pos..].chars().next() {
            self.pos += c.len_utf8();
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '\'' {
                closed = true;
                break;
            }
        }
        if !closed {
            return Err(self.err("unterminated char literal in annotation"));
        }
        let inner = &self.s[start..self.pos - 1];
        let mut chars = inner.chars();
        let first = chars.next().ok_or_else(|| self.err("empty char literal"))?;
        if first == '\\' {
            let esc = chars
                .next()
                .ok_or_else(|| self.err("incomplete char escape"))?;
            let v: u32 = match esc {
                '0' => 0,
                'b' => 0x08,
                't' => 0x09,
                'n' => 0x0a,
                'f' => 0x0c,
                'r' => 0x0d,
                '\'' => 0x27,
                '"' => 0x22,
                '\\' => 0x5c,
                'u' => {
                    let rest: String = chars.collect();
                    if let Some(hex) = rest.strip_prefix('{').and_then(|r| r.strip_suffix('}')) {
                        u32::from_str_radix(hex, 16)
                            .map_err(|_| self.err("invalid \\u{...} char escape"))?
                    } else if rest.len() == 4 {
                        u32::from_str_radix(&rest, 16)
                            .map_err(|_| self.err("invalid \\uXXXX char escape"))?
                    } else {
                        return Err(self.err("invalid \\u char escape"));
                    }
                }
                'x' => {
                    let rest: String = chars.collect();
                    u32::from_str_radix(&rest, 16)
                        .map_err(|_| self.err("invalid \\x char escape"))?
                }
                other => other as u32,
            };
            return u16::try_from(v).map_err(|_| self.err("char escape out of range"));
        }
        if chars.next().is_some() {
            return Err(self.err("char literal contains more than one character"));
        }
        Ok(first as u32 as u16)
    }

    fn classify_token(&self, tok: &str) -> Result<SmaliEncodedValue, SmaliAsmError> {
        match tok {
            "true" => return Ok(SmaliEncodedValue::Bool(true)),
            "false" => return Ok(SmaliEncodedValue::Bool(false)),
            "null" => return Ok(SmaliEncodedValue::Null),
            "NaN" | "NaNf" | "NaNd" => return Ok(SmaliEncodedValue::Float(f32::NAN)),
            "Infinityf" | "inf" | "inff" | "Infinity" | "infinity" => {
                return Ok(SmaliEncodedValue::Float(f32::INFINITY));
            }
            "-Infinityf" | "-inf" | "-inff" | "-Infinity" | "-infinity" => {
                return Ok(SmaliEncodedValue::Float(f32::NEG_INFINITY));
            }
            _ => {}
        }
        if tok.is_empty() {
            return Err(self.err("empty annotation value"));
        }
        if let Some(base) = tok.strip_suffix(".class") {
            // Legacy FE disasm printed only the simple class name. Recover the implicit
            // java.lang package for common JDK types (e.g. `Exception.class`).
            let desc = if matches!(
                base,
                "Object"
                    | "Class"
                    | "String"
                    | "Throwable"
                    | "Exception"
                    | "RuntimeException"
                    | "IllegalArgumentException"
                    | "IllegalStateException"
                    | "NullPointerException"
                    | "UnsupportedOperationException"
                    | "IndexOutOfBoundsException"
                    | "Number"
                    | "Integer"
                    | "Boolean"
                    | "Long"
                    | "Double"
                    | "Float"
                    | "Short"
                    | "Byte"
                    | "Character"
                    | "Void"
                    | "Enum"
                    | "Iterable"
                    | "Runnable"
                    | "Thread"
            ) && !base.contains('.')
                && !base.contains('/')
            {
                format!("Ljava/lang/{base};")
            } else {
                normalize_type_descriptor(base)
            };
            return Ok(SmaliEncodedValue::Type(desc));
        }
        if tok.contains("->") {
            let (cls, rest) = tok.split_once("->").unwrap();
            let class_desc = normalize_type_descriptor(cls);
            if rest.contains('(') {
                let (name, params, return_type) =
                    parse_method_signature(rest, self.current_line())?;
                return Ok(SmaliEncodedValue::Method {
                    class_desc,
                    name,
                    params,
                    return_type,
                });
            }
            let (name, ty) = rest.split_once(':').ok_or_else(|| {
                self.err(format!("expected field:type in annotation value '{tok}'"))
            })?;
            return Ok(SmaliEncodedValue::Field {
                class_desc,
                name: name.trim().to_string(),
                type_desc: normalize_type_descriptor(ty.trim()),
            });
        }
        if tok.contains("::") {
            // Legacy FE disasm syntax `Short::methodName` (lossy); best-effort `()V`.
            let (cls, name) = tok.split_once("::").unwrap();
            return Ok(SmaliEncodedValue::Method {
                class_desc: normalize_type_descriptor(cls),
                name: name.trim().to_string(),
                params: Vec::new(),
                return_type: "V".into(),
            });
        }
        if let Some(v) = self.try_parse_number(tok)? {
            return Ok(v);
        }
        if matches!(tok, "V" | "Z" | "B" | "S" | "C" | "I" | "J" | "F" | "D")
            || tok.starts_with('L')
            || tok.starts_with('[')
        {
            return Ok(SmaliEncodedValue::Type(normalize_type_descriptor(tok)));
        }
        if let Some((cls, name)) = tok.rsplit_once('.') {
            // Legacy FE disasm syntax `Short.ENUM_CONSTANT`; assume enum type == class.
            let class_desc = normalize_type_descriptor(cls);
            return Ok(SmaliEncodedValue::Field {
                type_desc: class_desc.clone(),
                class_desc,
                name: name.trim().to_string(),
            });
        }
        Err(self.err(format!("unrecognized annotation value '{tok}'")))
    }

    fn try_parse_number(&self, tok: &str) -> Result<Option<SmaliEncodedValue>, SmaliAsmError> {
        let starts_numeric = tok
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_digit() || c == '-' || c == '+')
            || tok.starts_with('.');
        if !starts_numeric {
            return Ok(None);
        }
        let is_hex = tok.starts_with("0x")
            || tok.starts_with("0X")
            || tok.starts_with("-0x")
            || tok.starts_with("-0X")
            || tok.starts_with("+0x")
            || tok.starts_with("+0X");
        if !is_hex {
            if let Some(num) = tok.strip_suffix(['f', 'F']) {
                let f: f32 = num
                    .parse()
                    .map_err(|_| self.err(format!("invalid float literal '{tok}'")))?;
                return Ok(Some(SmaliEncodedValue::Float(f)));
            }
            if let Some(num) = tok.strip_suffix(['d', 'D']) {
                let d: f64 = num
                    .parse()
                    .map_err(|_| self.err(format!("invalid double literal '{tok}'")))?;
                return Ok(Some(SmaliEncodedValue::Double(d)));
            }
            if tok.contains('.') || tok.contains('e') || tok.contains('E') {
                let d: f64 = tok
                    .parse()
                    .map_err(|_| self.err(format!("invalid floating literal '{tok}'")))?;
                return Ok(Some(SmaliEncodedValue::Double(d)));
            }
        }
        if !(tok.starts_with(|c: char| c.is_ascii_digit() || c == '-' || c == '+')) {
            return Ok(None);
        }
        let (core, kind) = match tok.chars().last() {
            Some('t') | Some('T') => (&tok[..tok.len() - 1], 't'),
            Some('s') | Some('S') => (&tok[..tok.len() - 1], 's'),
            Some('L') | Some('l') => (&tok[..tok.len() - 1], 'L'),
            _ => (tok, 'i'),
        };
        let (neg, body) = if let Some(r) = core.strip_prefix('-') {
            (true, r)
        } else if let Some(r) = core.strip_prefix('+') {
            (false, r)
        } else {
            (false, core)
        };
        let mag = if let Some(hex) = body.strip_prefix("0x").or_else(|| body.strip_prefix("0X")) {
            u64::from_str_radix(hex, 16)
        } else {
            body.parse::<u64>()
        }
        .map_err(|_| self.err(format!("invalid integer literal '{tok}'")))?;
        let value = if neg {
            (mag as i64).wrapping_neg()
        } else {
            mag as i64
        };
        Ok(Some(match kind {
            't' => SmaliEncodedValue::Byte(value as i8),
            's' => SmaliEncodedValue::Short(value as i16),
            'L' => SmaliEncodedValue::Long(value),
            _ => {
                let int_val = if is_hex && !neg && mag <= u32::MAX as u64 {
                    Some((mag as u32) as i32)
                } else if value >= i32::MIN as i64 && value <= i32::MAX as i64 {
                    Some(value as i32)
                } else {
                    None
                };
                match int_val {
                    Some(i) => SmaliEncodedValue::Int(i),
                    None => SmaliEncodedValue::Long(value),
                }
            }
        }))
    }
}

fn parse_catch_directive(raw: &str, line: usize) -> Result<SmaliCatch, SmaliAsmError> {
    let (exception_desc, rest) = if let Some(after) = raw.strip_prefix(".catchall ") {
        (None, after.trim())
    } else if let Some(after) = raw.strip_prefix(".catch ") {
        let (exc, rem) = after
            .trim()
            .split_once(char::is_whitespace)
            .ok_or_else(|| SmaliAsmError::Syntax {
                line,
                message: format!("malformed .catch directive: '{raw}'"),
            })?;
        (Some(normalize_type_descriptor(exc.trim())), rem.trim())
    } else {
        return Err(SmaliAsmError::Syntax {
            line,
            message: format!("unexpected catch directive: '{raw}'"),
        });
    };

    let lbrace = rest.find('{').ok_or_else(|| SmaliAsmError::Syntax {
        line,
        message: format!("missing '{{' in catch range: '{raw}'"),
    })?;
    let rbrace = rest.find('}').ok_or_else(|| SmaliAsmError::Syntax {
        line,
        message: format!("missing '}}' in catch range: '{raw}'"),
    })?;
    let range = rest[lbrace + 1..rbrace].trim();
    let (s_lbl, e_lbl) = range
        .split_once("..")
        .ok_or_else(|| SmaliAsmError::Syntax {
            line,
            message: format!("expected ':start .. :end' in catch range: '{raw}'"),
        })?;
    let handler_label = rest[rbrace + 1..].trim().to_string();
    if !handler_label.starts_with(':') {
        return Err(SmaliAsmError::Syntax {
            line,
            message: format!("expected handler :label after '}}', got '{handler_label}'"),
        });
    }
    Ok(SmaliCatch {
        exception_desc,
        start_label: s_lbl.trim().to_string(),
        end_label: e_lbl.trim().to_string(),
        handler_label,
    })
}

fn strip_disasm_pc_prefix(raw: &str) -> &str {
    // Strip FE `fe disasm` line prefixes:
    //   `0004: if-eqz v0, :L_0008` -> `if-eqz v0, :L_0008`
    //   `0004: 3800 0400 | if-eqz v0, :L_0008` -> `if-eqz v0, :L_0008`
    if let Some((prefix, rest)) = raw.split_once(':')
        && !prefix.is_empty()
        && prefix.len() <= 8
        && prefix.bytes().all(|b| b.is_ascii_hexdigit())
    {
        let after = rest.trim_start();
        if let Some((hex_part, insn_part)) = after.split_once('|')
            && hex_part
                .split_whitespace()
                .all(|tok| !tok.is_empty() && tok.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return insn_part.trim_start();
        }
        return after;
    }
    raw
}

fn parse_instruction(raw: &str, line: usize) -> Result<ParsedInsn, SmaliAsmError> {
    let (mnemonic, operands_str) = match raw.split_once(char::is_whitespace) {
        Some((m, rest)) => (m.trim(), rest.trim()),
        None => (raw.trim(), ""),
    };
    let (opcode, fmt, ref_kind) =
        lookup_mnemonic(mnemonic).ok_or_else(|| SmaliAsmError::Syntax {
            line,
            message: format!("unsupported Dalvik mnemonic '{mnemonic}'"),
        })?;

    match fmt {
        InsnFmt::F10x => Ok(ParsedInsn {
            line,
            opcode,
            fmt,
            regs: Vec::new(),
            literal: None,
            target_label: None,
            ref_tok: None,
        }),
        InsnFmt::F11x => Ok(ParsedInsn {
            line,
            opcode,
            fmt,
            regs: vec![parse_reg(operands_str, line)?],
            literal: None,
            target_label: None,
            ref_tok: None,
        }),
        InsnFmt::F12x | InsnFmt::F22x | InsnFmt::F32x => {
            let parts = split_operands(operands_str);
            if parts.len() != 2 {
                return Err(SmaliAsmError::Syntax {
                    line,
                    message: format!("'{mnemonic}' expects 2 registers"),
                });
            }
            Ok(ParsedInsn {
                line,
                opcode,
                fmt,
                regs: vec![parse_reg(&parts[0], line)?, parse_reg(&parts[1], line)?],
                literal: None,
                target_label: None,
                ref_tok: None,
            })
        }
        InsnFmt::F23x => {
            let parts = split_operands(operands_str);
            if parts.len() != 3 {
                return Err(SmaliAsmError::Syntax {
                    line,
                    message: format!("'{mnemonic}' expects 3 registers"),
                });
            }
            Ok(ParsedInsn {
                line,
                opcode,
                fmt,
                regs: vec![
                    parse_reg(&parts[0], line)?,
                    parse_reg(&parts[1], line)?,
                    parse_reg(&parts[2], line)?,
                ],
                literal: None,
                target_label: None,
                ref_tok: None,
            })
        }
        InsnFmt::F11n | InsnFmt::F21s | InsnFmt::F21h | InsnFmt::F31i | InsnFmt::F51l => {
            let parts = split_operands(operands_str);
            if parts.len() != 2 {
                return Err(SmaliAsmError::Syntax {
                    line,
                    message: format!("'{mnemonic}' expects register and literal"),
                });
            }
            Ok(ParsedInsn {
                line,
                opcode,
                fmt,
                regs: vec![parse_reg(&parts[0], line)?],
                literal: Some(parse_int_literal(&parts[1], line)?),
                target_label: None,
                ref_tok: None,
            })
        }
        InsnFmt::F22b | InsnFmt::F22s => {
            let parts = split_operands(operands_str);
            if parts.len() != 3 {
                return Err(SmaliAsmError::Syntax {
                    line,
                    message: format!("'{mnemonic}' expects 2 registers and literal"),
                });
            }
            Ok(ParsedInsn {
                line,
                opcode,
                fmt,
                regs: vec![parse_reg(&parts[0], line)?, parse_reg(&parts[1], line)?],
                literal: Some(parse_int_literal(&parts[2], line)?),
                target_label: None,
                ref_tok: None,
            })
        }
        InsnFmt::F10t | InsnFmt::F20t | InsnFmt::F30t => {
            if !operands_str.starts_with(':') {
                return Err(SmaliAsmError::Syntax {
                    line,
                    message: format!("'{mnemonic}' expects branch :label, got '{operands_str}'"),
                });
            }
            Ok(ParsedInsn {
                line,
                opcode,
                fmt,
                regs: Vec::new(),
                literal: None,
                target_label: Some(operands_str.to_string()),
                ref_tok: None,
            })
        }
        InsnFmt::F21t | InsnFmt::F31t => {
            let parts = split_operands(operands_str);
            if parts.len() != 2 || !parts[1].starts_with(':') {
                return Err(SmaliAsmError::Syntax {
                    line,
                    message: format!("'{mnemonic}' expects register and :label"),
                });
            }
            Ok(ParsedInsn {
                line,
                opcode,
                fmt,
                regs: vec![parse_reg(&parts[0], line)?],
                literal: None,
                target_label: Some(parts[1].clone()),
                ref_tok: None,
            })
        }
        InsnFmt::F22t => {
            let parts = split_operands(operands_str);
            if parts.len() != 3 || !parts[2].starts_with(':') {
                return Err(SmaliAsmError::Syntax {
                    line,
                    message: format!("'{mnemonic}' expects 2 registers and :label"),
                });
            }
            Ok(ParsedInsn {
                line,
                opcode,
                fmt,
                regs: vec![parse_reg(&parts[0], line)?, parse_reg(&parts[1], line)?],
                literal: None,
                target_label: Some(parts[2].clone()),
                ref_tok: None,
            })
        }
        InsnFmt::F21c | InsnFmt::F31c => {
            let (reg_str, ref_str) =
                split_first_operand(operands_str).ok_or_else(|| SmaliAsmError::Syntax {
                    line,
                    message: format!("'{mnemonic}' expects register and reference"),
                })?;
            Ok(ParsedInsn {
                line,
                opcode,
                fmt,
                regs: vec![parse_reg(reg_str, line)?],
                literal: None,
                target_label: None,
                ref_tok: Some(parse_ref_token(ref_kind, ref_str, line)?),
            })
        }
        InsnFmt::F22c => {
            let parts = split_operands_max(operands_str, 3);
            if parts.len() != 3 {
                return Err(SmaliAsmError::Syntax {
                    line,
                    message: format!("'{mnemonic}' expects 2 registers and reference"),
                });
            }
            Ok(ParsedInsn {
                line,
                opcode,
                fmt,
                regs: vec![parse_reg(&parts[0], line)?, parse_reg(&parts[1], line)?],
                literal: None,
                target_label: None,
                ref_tok: Some(parse_ref_token(ref_kind, &parts[2], line)?),
            })
        }
        InsnFmt::F35c => {
            let (brace_part, ref_part) = split_brace_and_ref(operands_str, line)?;
            let mut regs = Vec::new();
            if !brace_part.is_empty() {
                for tok in brace_part.split(',') {
                    let t = tok.trim();
                    if !t.is_empty() {
                        regs.push(parse_reg(t, line)?);
                    }
                }
            }
            if regs.len() > 5 {
                return Err(SmaliAsmError::Syntax {
                    line,
                    message: format!(
                        "'{mnemonic}' takes at most 5 registers (use /range for more)"
                    ),
                });
            }
            Ok(ParsedInsn {
                line,
                opcode,
                fmt,
                regs,
                literal: None,
                target_label: None,
                ref_tok: Some(parse_ref_token(ref_kind, ref_part, line)?),
            })
        }
        InsnFmt::F3rc => {
            let (brace_part, ref_part) = split_brace_and_ref(operands_str, line)?;
            let mut regs = Vec::new();
            if !brace_part.is_empty() {
                if let Some((start_r, end_r)) = brace_part.split_once("..") {
                    let s = parse_reg(start_r.trim(), line)?;
                    let e = parse_reg(end_r.trim(), line)?;
                    match (s, e) {
                        (RegToken::V(a), RegToken::V(b)) if b >= a => {
                            for r in a..=b {
                                regs.push(RegToken::V(r));
                            }
                        }
                        (RegToken::P(a), RegToken::P(b)) if b >= a => {
                            for r in a..=b {
                                regs.push(RegToken::P(r));
                            }
                        }
                        _ => {
                            return Err(SmaliAsmError::Syntax {
                                line,
                                message: format!("invalid register range '{{{brace_part}}}'"),
                            });
                        }
                    }
                } else {
                    // Also support FE `fe disasm` comma-listed `{v0, v1, v2}` on `/range`
                    for tok in brace_part.split(',') {
                        let t = tok.trim();
                        if !t.is_empty() {
                            regs.push(parse_reg(t, line)?);
                        }
                    }
                }
            }
            Ok(ParsedInsn {
                line,
                opcode,
                fmt,
                regs,
                literal: None,
                target_label: None,
                ref_tok: Some(parse_ref_token(ref_kind, ref_part, line)?),
            })
        }
    }
}

fn parse_ref_token(kind: ExpectedRef, raw: &str, line: usize) -> Result<RefToken, SmaliAsmError> {
    let s = raw.trim();
    match kind {
        ExpectedRef::String => Ok(RefToken::String(parse_quoted_string(s, line)?)),
        ExpectedRef::Type => Ok(RefToken::Type(normalize_type_descriptor(s))),
        ExpectedRef::Field => {
            let (cls, rest) = s.split_once("->").ok_or_else(|| SmaliAsmError::Syntax {
                line,
                message: format!("expected class->field:type, got '{s}'"),
            })?;
            let (fname, ftype) = rest.split_once(':').ok_or_else(|| SmaliAsmError::Syntax {
                line,
                message: format!("expected field:type, got '{rest}'"),
            })?;
            Ok(RefToken::Field {
                class_desc: normalize_type_descriptor(cls.trim()),
                name: fname.trim().to_string(),
                type_desc: normalize_type_descriptor(ftype.trim()),
            })
        }
        ExpectedRef::Method => {
            let (cls, rest) = s.split_once("->").ok_or_else(|| SmaliAsmError::Syntax {
                line,
                message: format!("expected class->method(params)ret, got '{s}'"),
            })?;
            let (name, params, return_type) = parse_method_signature(rest.trim(), line)?;
            Ok(RefToken::Method {
                class_desc: normalize_type_descriptor(cls.trim()),
                name,
                params,
                return_type,
            })
        }
        ExpectedRef::None => Err(SmaliAsmError::Syntax {
            line,
            message: format!("unexpected reference operand '{s}'"),
        }),
    }
}

/// Parses BOTH standard Smali method signatures (`foo(ILjava/lang/String;)Z`)
/// AND FE readable `format_ref` signatures (`foo(int,java.lang.String):boolean`).
fn parse_method_signature(
    sig: &str,
    line: usize,
) -> Result<(String, Vec<String>, String), SmaliAsmError> {
    let lparen = sig.find('(').ok_or_else(|| SmaliAsmError::Syntax {
        line,
        message: format!("missing '(' in method signature '{sig}'"),
    })?;
    let rparen = sig.rfind(')').ok_or_else(|| SmaliAsmError::Syntax {
        line,
        message: format!("missing ')' in method signature '{sig}'"),
    })?;
    if rparen < lparen {
        return Err(SmaliAsmError::Syntax {
            line,
            message: format!("malformed method signature '{sig}'"),
        });
    }
    let name = sig[..lparen].trim().to_string();
    let params_raw = sig[lparen + 1..rparen].trim();
    let ret_raw = sig[rparen + 1..].trim();

    // FE readable style uses `):retType` (leading `:`) and comma-separated Java types
    if let Some(fe_ret) = ret_raw.strip_prefix(':') {
        let params = if params_raw.is_empty() {
            Vec::new()
        } else {
            params_raw
                .split(',')
                .map(|p| normalize_type_descriptor(p.trim()))
                .collect()
        };
        return Ok((name, params, normalize_type_descriptor(fe_ret.trim())));
    }

    // Standard Smali descriptor style: `foo(I[BLjava/lang/String;)V`
    let params = split_smali_param_descriptors(params_raw, line)?;
    let ret = normalize_type_descriptor(ret_raw);
    Ok((name, params, ret))
}

fn split_smali_param_descriptors(raw: &str, line: usize) -> Result<Vec<String>, SmaliAsmError> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    // If comma-separated readable types slipped through without leading `:`, handle cleanly
    if raw.contains(',') {
        return Ok(raw
            .split(',')
            .map(|p| normalize_type_descriptor(p.trim()))
            .collect());
    }
    let bytes = raw.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let start = i;
        while i < bytes.len() && bytes[i] == b'[' {
            i += 1;
        }
        if i >= bytes.len() {
            return Err(SmaliAsmError::Syntax {
                line,
                message: format!("truncated array type in params '{raw}'"),
            });
        }
        match bytes[i] {
            b'Z' | b'B' | b'S' | b'C' | b'I' | b'J' | b'F' | b'D' | b'V' => {
                i += 1;
                out.push(raw[start..i].to_string());
            }
            b'L' => {
                let semi = raw[i..].find(';').ok_or_else(|| SmaliAsmError::Syntax {
                    line,
                    message: format!("unterminated object descriptor in params '{raw}'"),
                })?;
                i += semi + 1;
                out.push(raw[start..i].to_string());
            }
            other => {
                return Err(SmaliAsmError::Syntax {
                    line,
                    message: format!(
                        "invalid descriptor character '{}' in params '{raw}'",
                        other as char
                    ),
                });
            }
        }
    }
    Ok(out)
}

fn normalize_type_descriptor(raw: &str) -> String {
    let t = raw.trim();
    if t.is_empty() {
        return "V".into();
    }
    // Already a valid Smali descriptor
    if matches!(t, "V" | "Z" | "B" | "S" | "C" | "I" | "J" | "F" | "D")
        || (t.starts_with('L') && t.ends_with(';'))
        || (t.starts_with('[') && !t.ends_with("[]"))
    {
        return t.to_string();
    }
    if let Some(inner) = t.strip_suffix("[]") {
        return format!("[{}", normalize_type_descriptor(inner));
    }
    match t {
        "void" => "V".into(),
        "boolean" => "Z".into(),
        "byte" => "B".into(),
        "short" => "S".into(),
        "char" => "C".into(),
        "int" => "I".into(),
        "long" => "J".into(),
        "float" => "F".into(),
        "double" => "D".into(),
        cls => format!("L{};", cls.replace('.', "/")),
    }
}

fn shorty_char(desc: &str) -> char {
    match desc.as_bytes().first().copied().unwrap_or(b'V') {
        b'V' => 'V',
        b'Z' => 'Z',
        b'B' => 'B',
        b'S' => 'S',
        b'C' => 'C',
        b'I' => 'I',
        b'J' => 'J',
        b'F' => 'F',
        b'D' => 'D',
        _ => 'L',
    }
}

fn parse_reg(tok: &str, line: usize) -> Result<RegToken, SmaliAsmError> {
    let t = tok.trim();
    if let Some(num) = t.strip_prefix('v') {
        let n = num.parse::<u16>().map_err(|_| SmaliAsmError::Syntax {
            line,
            message: format!("invalid register '{t}'"),
        })?;
        return Ok(RegToken::V(n));
    }
    if let Some(num) = t.strip_prefix('p') {
        let n = num.parse::<u16>().map_err(|_| SmaliAsmError::Syntax {
            line,
            message: format!("invalid parameter register '{t}'"),
        })?;
        return Ok(RegToken::P(n));
    }
    Err(SmaliAsmError::Syntax {
        line,
        message: format!("expected register vN/pN, got '{t}'"),
    })
}

fn parse_int_literal(raw: &str, line: usize) -> Result<i64, SmaliAsmError> {
    let mut s = raw.trim();
    // Strip Smali type suffixes: `t` (byte), `s` (short), `L`/`l` (long)
    if s.ends_with('t') || s.ends_with('s') || s.ends_with('L') || s.ends_with('l') {
        s = &s[..s.len() - 1];
    }
    let neg = if let Some(rest) = s.strip_prefix('-') {
        s = rest;
        true
    } else if let Some(rest) = s.strip_prefix('+') {
        s = rest;
        false
    } else {
        false
    };

    let mag: u64 = if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).map_err(|_| SmaliAsmError::Syntax {
            line,
            message: format!("invalid hex literal '{raw}'"),
        })?
    } else {
        s.parse::<u64>().map_err(|_| SmaliAsmError::Syntax {
            line,
            message: format!("invalid integer literal '{raw}'"),
        })?
    };

    if neg {
        Ok((mag as i64).wrapping_neg())
    } else {
        Ok(mag as i64)
    }
}

fn parse_quoted_string(raw: &str, line: usize) -> Result<String, SmaliAsmError> {
    let s = raw.trim();
    if s.len() < 2 || !s.starts_with('"') || !s.ends_with('"') {
        return Err(SmaliAsmError::Syntax {
            line,
            message: format!("expected quoted string literal, got '{s}'"),
        });
    }
    let inner = &s[1..s.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('b') => out.push('\u{0008}'),
            Some('f') => out.push('\u{000c}'),
            Some('0') => out.push('\0'),
            Some('\\') => out.push('\\'),
            Some('"') => out.push('"'),
            Some('\'') => out.push('\''),
            Some('u') => {
                // Support both `\uXXXX` and Rust Debug `\u{XXXX}`!
                if chars.peek() == Some(&'{') {
                    chars.next();
                    let mut hex = String::new();
                    for hc in chars.by_ref() {
                        if hc == '}' {
                            break;
                        }
                        hex.push(hc);
                    }
                    if let Ok(cp) = u32::from_str_radix(&hex, 16)
                        && let Some(ch) = char::from_u32(cp)
                    {
                        out.push(ch);
                    }
                } else {
                    let mut hex = String::with_capacity(4);
                    for _ in 0..4 {
                        if let Some(hc) = chars.next() {
                            hex.push(hc);
                        }
                    }
                    if let Ok(cp) = u32::from_str_radix(&hex, 16)
                        && let Some(ch) = char::from_u32(cp)
                    {
                        out.push(ch);
                    }
                }
            }
            Some(other) => out.push(other),
            None => break,
        }
    }
    Ok(out)
}

fn strip_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_quotes = false;
    let mut escaped = false;
    for (i, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if b == b'\\' && in_quotes {
            escaped = true;
            continue;
        }
        if b == b'"' {
            in_quotes = !in_quotes;
        } else if b == b'#' && !in_quotes {
            return &line[..i];
        }
    }
    line
}

fn split_unquoted_eq(s: &str) -> (&str, Option<&str>) {
    let mut in_quotes = false;
    let mut escaped = false;
    for (i, b) in s.bytes().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if b == b'\\' && in_quotes {
            escaped = true;
            continue;
        }
        if b == b'"' {
            in_quotes = !in_quotes;
        } else if b == b'=' && !in_quotes {
            return (&s[..i], Some(&s[i + 1..]));
        }
    }
    (s, None)
}

fn parse_smali_static_value(
    rhs: &str,
    type_desc: &str,
    line_no: usize,
) -> Result<SmaliStaticValue, SmaliAsmError> {
    let s = rhs.trim();
    if s == "null" {
        return Ok(SmaliStaticValue::Null);
    }
    if s == "true" {
        return Ok(SmaliStaticValue::Bool(true));
    }
    if s == "false" {
        return Ok(SmaliStaticValue::Bool(false));
    }
    if s.starts_with('"') && s.ends_with('"') && s.len() >= 2 {
        return Ok(SmaliStaticValue::Str(parse_quoted_string(s, line_no)?));
    }
    if s.starts_with('\'') && s.ends_with('\'') && s.len() >= 3 {
        let inner = &s[1..s.len() - 1];
        let ch: u16 = match inner {
            "\\0" => 0,
            "\\b" => 0x08,
            "\\t" => 0x09,
            "\\n" => 0x0a,
            "\\f" => 0x0c,
            "\\r" => 0x0d,
            "\\'" => 0x27,
            "\\\\" => 0x5c,
            _ if inner.starts_with("\\u") && inner.len() == 6 => {
                u16::from_str_radix(&inner[2..], 16).map_err(|_| SmaliAsmError::Syntax {
                    line: line_no,
                    message: format!("invalid char literal '{s}'"),
                })?
            }
            _ => inner.chars().next().unwrap_or('\0') as u16,
        };
        return Ok(SmaliStaticValue::Char(ch));
    }
    let parse_int = |raw: &str| -> Result<i64, SmaliAsmError> {
        let clean = raw.trim_end_matches(['L', 'l', 't', 'T', 's', 'S']).trim();
        let (neg, body) = if let Some(r) = clean.strip_prefix('-') {
            (true, r)
        } else {
            (false, clean)
        };
        let mag = if let Some(hex) = body.strip_prefix("0x").or_else(|| body.strip_prefix("0X")) {
            u64::from_str_radix(hex, 16)
        } else {
            body.parse::<u64>()
        }
        .map_err(|_| SmaliAsmError::Syntax {
            line: line_no,
            message: format!("invalid numeric static literal '{raw}'"),
        })?;
        Ok(if neg {
            (mag as i64).wrapping_neg()
        } else {
            mag as i64
        })
    };
    match type_desc {
        "Z" => Ok(SmaliStaticValue::Bool(parse_int(s)? != 0)),
        "B" => Ok(SmaliStaticValue::Byte(parse_int(s)? as i8)),
        "S" => Ok(SmaliStaticValue::Short(parse_int(s)? as i16)),
        "C" => Ok(SmaliStaticValue::Char(parse_int(s)? as u16)),
        "I" => Ok(SmaliStaticValue::Int(parse_int(s)? as i32)),
        "J" => Ok(SmaliStaticValue::Long(parse_int(s)?)),
        "F" => {
            let f = if s == "Float.NaN" || s == "NaNf" {
                f32::NAN
            } else if s == "Float.POSITIVE_INFINITY" || s == "Infinityf" {
                f32::INFINITY
            } else if s == "Float.NEGATIVE_INFINITY" || s == "-Infinityf" {
                f32::NEG_INFINITY
            } else {
                s.trim_end_matches(['f', 'F']).parse::<f32>().map_err(|_| {
                    SmaliAsmError::Syntax {
                        line: line_no,
                        message: format!("invalid float literal '{s}'"),
                    }
                })?
            };
            Ok(SmaliStaticValue::Float(f))
        }
        "D" => {
            let d = if s == "Double.NaN" || s == "NaN" {
                f64::NAN
            } else if s == "Double.POSITIVE_INFINITY" || s == "Infinity" {
                f64::INFINITY
            } else if s == "Double.NEGATIVE_INFINITY" || s == "-Infinity" {
                f64::NEG_INFINITY
            } else {
                s.trim_end_matches(['d', 'D']).parse::<f64>().map_err(|_| {
                    SmaliAsmError::Syntax {
                        line: line_no,
                        message: format!("invalid double literal '{s}'"),
                    }
                })?
            };
            Ok(SmaliStaticValue::Double(d))
        }
        _ => Err(SmaliAsmError::Syntax {
            line: line_no,
            message: format!("unsupported static initializer '{s}' for type '{type_desc}'"),
        }),
    }
}

fn default_static_value_for_type(type_desc: &str) -> SmaliStaticValue {
    match type_desc {
        "Z" => SmaliStaticValue::Bool(false),
        "B" => SmaliStaticValue::Byte(0),
        "S" => SmaliStaticValue::Short(0),
        "C" => SmaliStaticValue::Char(0),
        "I" => SmaliStaticValue::Int(0),
        "J" => SmaliStaticValue::Long(0),
        "F" => SmaliStaticValue::Float(0.0),
        "D" => SmaliStaticValue::Double(0.0),
        _ => SmaliStaticValue::Null,
    }
}

fn write_signed_encoded(out: &mut Vec<u8>, val_type: u8, v: i64, max_bytes: usize) {
    let raw = v.to_le_bytes();
    let mut len = max_bytes;
    while len > 1 {
        let top = raw[len - 1];
        let prev_sign = (raw[len - 2] & 0x80) != 0;
        if (top == 0x00 && !prev_sign) || (top == 0xff && prev_sign) {
            len -= 1;
        } else {
            break;
        }
    }
    let header = (((len - 1) as u8) << 5) | (val_type & 0x1f);
    out.push(header);
    out.extend_from_slice(&raw[..len]);
}

fn write_unsigned_encoded(out: &mut Vec<u8>, val_type: u8, v: u64, max_bytes: usize) {
    let raw = v.to_le_bytes();
    let mut len = max_bytes;
    while len > 1 && raw[len - 1] == 0 {
        len -= 1;
    }
    let header = (((len - 1) as u8) << 5) | (val_type & 0x1f);
    out.push(header);
    out.extend_from_slice(&raw[..len]);
}

fn write_encoded_static_value(
    out: &mut Vec<u8>,
    val: &SmaliStaticValue,
    string_idx: &HashMap<String, u32>,
) {
    match val {
        SmaliStaticValue::Byte(b) => {
            out.push(0x00);
            out.push(*b as u8);
        }
        SmaliStaticValue::Short(s) => write_signed_encoded(out, 0x02, *s as i64, 2),
        SmaliStaticValue::Char(c) => write_unsigned_encoded(out, 0x03, *c as u64, 2),
        SmaliStaticValue::Int(i) => write_signed_encoded(out, 0x04, *i as i64, 4),
        SmaliStaticValue::Long(l) => write_signed_encoded(out, 0x06, *l, 8),
        SmaliStaticValue::Float(f) => {
            let raw = f.to_le_bytes();
            let mut start = 0usize;
            while start < 3 && raw[start] == 0 {
                start += 1;
            }
            let len = 4 - start;
            out.push((((len - 1) as u8) << 5) | 0x10);
            out.extend_from_slice(&raw[start..]);
        }
        SmaliStaticValue::Double(d) => {
            let raw = d.to_le_bytes();
            let mut start = 0usize;
            while start < 7 && raw[start] == 0 {
                start += 1;
            }
            let len = 8 - start;
            out.push((((len - 1) as u8) << 5) | 0x11);
            out.extend_from_slice(&raw[start..]);
        }
        SmaliStaticValue::Str(s) => {
            let idx = string_idx.get(s).copied().unwrap_or(0);
            write_unsigned_encoded(out, 0x17, idx as u64, 4);
        }
        SmaliStaticValue::Null => out.push(0x1e),
        SmaliStaticValue::Bool(b) => out.push((if *b { 1u8 } else { 0u8 } << 5) | 0x1f),
    }
}

fn split_operands(s: &str) -> Vec<String> {
    split_operands_max(s, usize::MAX)
}

fn split_operands_max(s: &str, max_parts: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut escaped = false;
    let mut paren_depth = 0usize;
    for ch in s.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && in_quotes {
            cur.push(ch);
            escaped = true;
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
            cur.push(ch);
        } else if !in_quotes && ch == '(' {
            paren_depth += 1;
            cur.push(ch);
        } else if !in_quotes && ch == ')' {
            paren_depth = paren_depth.saturating_sub(1);
            cur.push(ch);
        } else if !in_quotes && paren_depth == 0 && ch == ',' && out.len() + 1 < max_parts {
            out.push(cur.trim().to_string());
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    let rem = cur.trim();
    if !rem.is_empty() {
        out.push(rem.to_string());
    }
    out
}

fn split_first_operand(s: &str) -> Option<(&str, &str)> {
    let (a, b) = s.split_once(',')?;
    Some((a.trim(), b.trim()))
}

fn split_brace_and_ref(s: &str, line: usize) -> Result<(&str, &str), SmaliAsmError> {
    let l = s.find('{').ok_or_else(|| SmaliAsmError::Syntax {
        line,
        message: format!("expected '{{regs}}, ref', got '{s}'"),
    })?;
    let r = s.find('}').ok_or_else(|| SmaliAsmError::Syntax {
        line,
        message: format!("missing '}}' in '{s}'"),
    })?;
    let after = s[r + 1..].trim();
    let ref_part = after
        .strip_prefix(',')
        .ok_or_else(|| SmaliAsmError::Syntax {
            line,
            message: format!("expected ',' after '}}' in '{s}'"),
        })?
        .trim();
    Ok((s[l + 1..r].trim(), ref_part))
}

fn parse_access_flags(tokens: &[&str]) -> u32 {
    let mut flags = 0u32;
    for &tok in tokens {
        flags |= match tok {
            "public" => 0x0001,
            "private" => 0x0002,
            "protected" => 0x0004,
            "static" => 0x0008,
            "final" => 0x0010,
            "synchronized" => 0x0020,
            "volatile" | "bridge" => 0x0040,
            "transient" | "varargs" => 0x0080,
            "native" => 0x0100,
            "interface" => 0x0200,
            "abstract" => 0x0400,
            "strictfp" => 0x0800,
            "synthetic" => 0x1000,
            "annotation" => 0x2000,
            "enum" => 0x4000,
            "constructor" => 0x10000,
            "declared-synchronized" => 0x20000,
            _ => 0,
        };
    }
    flags
}

fn lookup_mnemonic(m: &str) -> Option<(u8, InsnFmt, ExpectedRef)> {
    use ExpectedRef::*;
    use InsnFmt::*;
    Some(match m {
        "nop" => (0x00, F10x, None),
        "move" => (0x01, F12x, None),
        "move/from16" => (0x02, F22x, None),
        "move/16" => (0x03, F32x, None),
        "move-wide" => (0x04, F12x, None),
        "move-wide/from16" => (0x05, F22x, None),
        "move-wide/16" => (0x06, F32x, None),
        "move-object" => (0x07, F12x, None),
        "move-object/from16" => (0x08, F22x, None),
        "move-object/16" => (0x09, F32x, None),
        "move-result" => (0x0a, F11x, None),
        "move-result-wide" => (0x0b, F11x, None),
        "move-result-object" => (0x0c, F11x, None),
        "move-exception" => (0x0d, F11x, None),
        "return-void" => (0x0e, F10x, None),
        "return" => (0x0f, F11x, None),
        "return-wide" => (0x10, F11x, None),
        "return-object" => (0x11, F11x, None),
        "const/4" => (0x12, F11n, None),
        "const/16" => (0x13, F21s, None),
        "const" => (0x14, F31i, None),
        "const/high16" => (0x15, F21h, None),
        "const-wide/16" => (0x16, F21s, None),
        "const-wide/32" => (0x17, F31i, None),
        "const-wide" => (0x18, F51l, None),
        "const-wide/high16" => (0x19, F21h, None),
        "const-string" => (0x1a, F21c, String),
        "const-string/jumbo" => (0x1b, F31c, String),
        "const-class" => (0x1c, F21c, Type),
        "monitor-enter" => (0x1d, F11x, None),
        "monitor-exit" => (0x1e, F11x, None),
        "check-cast" => (0x1f, F21c, Type),
        "instance-of" => (0x20, F22c, Type),
        "array-length" => (0x21, F12x, None),
        "new-instance" => (0x22, F21c, Type),
        "new-array" => (0x23, F22c, Type),
        "filled-new-array" => (0x24, F35c, Type),
        "filled-new-array/range" => (0x25, F3rc, Type),
        "fill-array-data" => (0x26, F31t, None),
        "throw" => (0x27, F11x, None),
        "goto" => (0x28, F10t, None),
        "goto/16" => (0x29, F20t, None),
        "goto/32" => (0x2a, F30t, None),
        "packed-switch" => (0x2b, F31t, None),
        "sparse-switch" => (0x2c, F31t, None),
        "cmpl-float" => (0x2d, F23x, None),
        "cmpg-float" => (0x2e, F23x, None),
        "cmpl-double" => (0x2f, F23x, None),
        "cmpg-double" => (0x30, F23x, None),
        "cmp-long" => (0x31, F23x, None),
        "if-eq" => (0x32, F22t, None),
        "if-ne" => (0x33, F22t, None),
        "if-lt" => (0x34, F22t, None),
        "if-ge" => (0x35, F22t, None),
        "if-gt" => (0x36, F22t, None),
        "if-le" => (0x37, F22t, None),
        "if-eqz" => (0x38, F21t, None),
        "if-nez" => (0x39, F21t, None),
        "if-ltz" => (0x3a, F21t, None),
        "if-gez" => (0x3b, F21t, None),
        "if-gtz" => (0x3c, F21t, None),
        "if-lez" => (0x3d, F21t, None),
        "aget" => (0x44, F23x, None),
        "aget-wide" => (0x45, F23x, None),
        "aget-object" => (0x46, F23x, None),
        "aget-boolean" => (0x47, F23x, None),
        "aget-byte" => (0x48, F23x, None),
        "aget-char" => (0x49, F23x, None),
        "aget-short" => (0x4a, F23x, None),
        "aput" => (0x4b, F23x, None),
        "aput-wide" => (0x4c, F23x, None),
        "aput-object" => (0x4d, F23x, None),
        "aput-boolean" => (0x4e, F23x, None),
        "aput-byte" => (0x4f, F23x, None),
        "aput-char" => (0x50, F23x, None),
        "aput-short" => (0x51, F23x, None),
        "iget" => (0x52, F22c, Field),
        "iget-wide" => (0x53, F22c, Field),
        "iget-object" => (0x54, F22c, Field),
        "iget-boolean" => (0x55, F22c, Field),
        "iget-byte" => (0x56, F22c, Field),
        "iget-char" => (0x57, F22c, Field),
        "iget-short" => (0x58, F22c, Field),
        "iput" => (0x59, F22c, Field),
        "iput-wide" => (0x5a, F22c, Field),
        "iput-object" => (0x5b, F22c, Field),
        "iput-boolean" => (0x5c, F22c, Field),
        "iput-byte" => (0x5d, F22c, Field),
        "iput-char" => (0x5e, F22c, Field),
        "iput-short" => (0x5f, F22c, Field),
        "sget" => (0x60, F21c, Field),
        "sget-wide" => (0x61, F21c, Field),
        "sget-object" => (0x62, F21c, Field),
        "sget-boolean" => (0x63, F21c, Field),
        "sget-byte" => (0x64, F21c, Field),
        "sget-char" => (0x65, F21c, Field),
        "sget-short" => (0x66, F21c, Field),
        "sput" => (0x67, F21c, Field),
        "sput-wide" => (0x68, F21c, Field),
        "sput-object" => (0x69, F21c, Field),
        "sput-boolean" => (0x6a, F21c, Field),
        "sput-byte" => (0x6b, F21c, Field),
        "sput-char" => (0x6c, F21c, Field),
        "sput-short" => (0x6d, F21c, Field),
        "invoke-virtual" => (0x6e, F35c, Method),
        "invoke-super" => (0x6f, F35c, Method),
        "invoke-direct" => (0x70, F35c, Method),
        "invoke-static" => (0x71, F35c, Method),
        "invoke-interface" => (0x72, F35c, Method),
        "invoke-virtual/range" => (0x74, F3rc, Method),
        "invoke-super/range" => (0x75, F3rc, Method),
        "invoke-direct/range" => (0x76, F3rc, Method),
        "invoke-static/range" => (0x77, F3rc, Method),
        "invoke-interface/range" => (0x78, F3rc, Method),
        "neg-int" => (0x7b, F12x, None),
        "not-int" => (0x7c, F12x, None),
        "neg-long" => (0x7d, F12x, None),
        "not-long" => (0x7e, F12x, None),
        "neg-float" => (0x7f, F12x, None),
        "neg-double" => (0x80, F12x, None),
        "int-to-long" => (0x81, F12x, None),
        "int-to-float" => (0x82, F12x, None),
        "int-to-double" => (0x83, F12x, None),
        "long-to-int" => (0x84, F12x, None),
        "long-to-float" => (0x85, F12x, None),
        "long-to-double" => (0x86, F12x, None),
        "float-to-int" => (0x87, F12x, None),
        "float-to-long" => (0x88, F12x, None),
        "float-to-double" => (0x89, F12x, None),
        "double-to-int" => (0x8a, F12x, None),
        "double-to-long" => (0x8b, F12x, None),
        "double-to-float" => (0x8c, F12x, None),
        "int-to-byte" => (0x8d, F12x, None),
        "int-to-char" => (0x8e, F12x, None),
        "int-to-short" => (0x8f, F12x, None),
        "add-int" => (0x90, F23x, None),
        "sub-int" => (0x91, F23x, None),
        "mul-int" => (0x92, F23x, None),
        "div-int" => (0x93, F23x, None),
        "rem-int" => (0x94, F23x, None),
        "and-int" => (0x95, F23x, None),
        "or-int" => (0x96, F23x, None),
        "xor-int" => (0x97, F23x, None),
        "shl-int" => (0x98, F23x, None),
        "shr-int" => (0x99, F23x, None),
        "ushr-int" => (0x9a, F23x, None),
        "add-long" => (0x9b, F23x, None),
        "sub-long" => (0x9c, F23x, None),
        "mul-long" => (0x9d, F23x, None),
        "div-long" => (0x9e, F23x, None),
        "rem-long" => (0x9f, F23x, None),
        "and-long" => (0xa0, F23x, None),
        "or-long" => (0xa1, F23x, None),
        "xor-long" => (0xa2, F23x, None),
        "shl-long" => (0xa3, F23x, None),
        "shr-long" => (0xa4, F23x, None),
        "ushr-long" => (0xa5, F23x, None),
        "add-float" => (0xa6, F23x, None),
        "sub-float" => (0xa7, F23x, None),
        "mul-float" => (0xa8, F23x, None),
        "div-float" => (0xa9, F23x, None),
        "rem-float" => (0xaa, F23x, None),
        "add-double" => (0xab, F23x, None),
        "sub-double" => (0xac, F23x, None),
        "mul-double" => (0xad, F23x, None),
        "div-double" => (0xae, F23x, None),
        "rem-double" => (0xaf, F23x, None),
        "add-int/2addr" => (0xb0, F12x, None),
        "sub-int/2addr" => (0xb1, F12x, None),
        "mul-int/2addr" => (0xb2, F12x, None),
        "div-int/2addr" => (0xb3, F12x, None),
        "rem-int/2addr" => (0xb4, F12x, None),
        "and-int/2addr" => (0xb5, F12x, None),
        "or-int/2addr" => (0xb6, F12x, None),
        "xor-int/2addr" => (0xb7, F12x, None),
        "shl-int/2addr" => (0xb8, F12x, None),
        "shr-int/2addr" => (0xb9, F12x, None),
        "ushr-int/2addr" => (0xba, F12x, None),
        "add-long/2addr" => (0xbb, F12x, None),
        "sub-long/2addr" => (0xbc, F12x, None),
        "mul-long/2addr" => (0xbd, F12x, None),
        "div-long/2addr" => (0xbe, F12x, None),
        "rem-long/2addr" => (0xbf, F12x, None),
        "and-long/2addr" => (0xc0, F12x, None),
        "or-long/2addr" => (0xc1, F12x, None),
        "xor-long/2addr" => (0xc2, F12x, None),
        "shl-long/2addr" => (0xc3, F12x, None),
        "shr-long/2addr" => (0xc4, F12x, None),
        "ushr-long/2addr" => (0xc5, F12x, None),
        "add-float/2addr" => (0xc6, F12x, None),
        "sub-float/2addr" => (0xc7, F12x, None),
        "mul-float/2addr" => (0xc8, F12x, None),
        "div-float/2addr" => (0xc9, F12x, None),
        "rem-float/2addr" => (0xca, F12x, None),
        "add-double/2addr" => (0xcb, F12x, None),
        "sub-double/2addr" => (0xcc, F12x, None),
        "mul-double/2addr" => (0xcd, F12x, None),
        "div-double/2addr" => (0xce, F12x, None),
        "rem-double/2addr" => (0xcf, F12x, None),
        "add-int/lit16" => (0xd0, F22s, None),
        "rsub-int" => (0xd1, F22s, None),
        "mul-int/lit16" => (0xd2, F22s, None),
        "div-int/lit16" => (0xd3, F22s, None),
        "rem-int/lit16" => (0xd4, F22s, None),
        "and-int/lit16" => (0xd5, F22s, None),
        "or-int/lit16" => (0xd6, F22s, None),
        "xor-int/lit16" => (0xd7, F22s, None),
        "add-int/lit8" => (0xd8, F22b, None),
        "rsub-int/lit8" => (0xd9, F22b, None),
        "mul-int/lit8" => (0xda, F22b, None),
        "div-int/lit8" => (0xdb, F22b, None),
        "rem-int/lit8" => (0xdc, F22b, None),
        "and-int/lit8" => (0xdd, F22b, None),
        "or-int/lit8" => (0xde, F22b, None),
        "xor-int/lit8" => (0xdf, F22b, None),
        "shl-int/lit8" => (0xe0, F22b, None),
        "shr-int/lit8" => (0xe1, F22b, None),
        "ushr-int/lit8" => (0xe2, F22b, None),
        _ => return Option::None,
    })
}

// ============================= DEX 035 Binary Builder =============================

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct ProtoKey {
    return_type: String,
    params: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct FieldKey {
    class_desc: String,
    name: String,
    type_desc: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct MethodKey {
    class_desc: String,
    name: String,
    proto: ProtoKey,
}

struct DexPools {
    strings: Vec<String>,
    string_idx: HashMap<String, u32>,
    types: Vec<u32>, // descriptor string_idx
    type_idx: HashMap<String, u32>,
    protos: Vec<(u32, u32, Vec<u16>)>, // (shorty_str_idx, ret_type_idx, param_type_idxs)
    fields: Vec<(u16, u16, u32)>,      // (class_idx, type_idx, name_idx)
    field_idx: HashMap<FieldKey, u32>,
    methods: Vec<(u16, u16, u32)>, // (class_idx, proto_idx, name_idx)
    method_idx: HashMap<MethodKey, u32>,
}

fn add_type_ref(t: &str, strings: &mut HashSet<String>, types: &mut HashSet<String>) {
    strings.insert(t.to_string());
    types.insert(t.to_string());
}

fn add_proto_ref(
    p: &ProtoKey,
    strings: &mut HashSet<String>,
    types: &mut HashSet<String>,
    protos: &mut HashSet<ProtoKey>,
) {
    let mut shorty = String::with_capacity(1 + p.params.len());
    shorty.push(shorty_char(&p.return_type));
    add_type_ref(&p.return_type, strings, types);
    for param in &p.params {
        shorty.push(shorty_char(param));
        add_type_ref(param, strings, types);
    }
    strings.insert(shorty);
    protos.insert(p.clone());
}

fn collect_annotation_refs(
    ann: &SmaliAnnotation,
    string_set: &mut HashSet<String>,
    type_set: &mut HashSet<String>,
    proto_set: &mut HashSet<ProtoKey>,
    field_set: &mut HashSet<FieldKey>,
    method_set: &mut HashSet<MethodKey>,
) {
    add_type_ref(&ann.type_desc, string_set, type_set);
    for (name, value) in &ann.elements {
        string_set.insert(name.clone());
        collect_annotation_value_refs(
            value, string_set, type_set, proto_set, field_set, method_set,
        );
    }
}

fn collect_annotation_value_refs(
    value: &SmaliEncodedValue,
    string_set: &mut HashSet<String>,
    type_set: &mut HashSet<String>,
    proto_set: &mut HashSet<ProtoKey>,
    field_set: &mut HashSet<FieldKey>,
    method_set: &mut HashSet<MethodKey>,
) {
    match value {
        SmaliEncodedValue::Type(desc) => add_type_ref(desc, string_set, type_set),
        SmaliEncodedValue::Field {
            class_desc,
            name,
            type_desc,
        } => {
            add_type_ref(class_desc, string_set, type_set);
            add_type_ref(type_desc, string_set, type_set);
            string_set.insert(name.clone());
            field_set.insert(FieldKey {
                class_desc: class_desc.clone(),
                name: name.clone(),
                type_desc: type_desc.clone(),
            });
        }
        SmaliEncodedValue::Method {
            class_desc,
            name,
            params,
            return_type,
        } => {
            add_type_ref(class_desc, string_set, type_set);
            string_set.insert(name.clone());
            let pk = ProtoKey {
                return_type: return_type.clone(),
                params: params.clone(),
            };
            add_proto_ref(&pk, string_set, type_set, proto_set);
            method_set.insert(MethodKey {
                class_desc: class_desc.clone(),
                name: name.clone(),
                proto: pk,
            });
        }
        SmaliEncodedValue::String(s) => {
            string_set.insert(s.clone());
        }
        SmaliEncodedValue::Array(items) => {
            for item in items {
                collect_annotation_value_refs(
                    item, string_set, type_set, proto_set, field_set, method_set,
                );
            }
        }
        SmaliEncodedValue::Annotation(nested) => {
            collect_annotation_refs(
                nested, string_set, type_set, proto_set, field_set, method_set,
            );
        }
        SmaliEncodedValue::Byte(_)
        | SmaliEncodedValue::Short(_)
        | SmaliEncodedValue::Char(_)
        | SmaliEncodedValue::Int(_)
        | SmaliEncodedValue::Long(_)
        | SmaliEncodedValue::Float(_)
        | SmaliEncodedValue::Double(_)
        | SmaliEncodedValue::Null
        | SmaliEncodedValue::Bool(_) => {}
    }
}

fn collect_dex_pools(classes: &[SmaliClass]) -> DexPools {
    let mut string_set: HashSet<String> = HashSet::new();
    let mut type_set: HashSet<String> = HashSet::new();
    let mut proto_set: HashSet<ProtoKey> = HashSet::new();
    let mut field_set: HashSet<FieldKey> = HashSet::new();
    let mut method_set: HashSet<MethodKey> = HashSet::new();

    let add_type = |t: &str, strings: &mut HashSet<String>, types: &mut HashSet<String>| {
        strings.insert(t.to_string());
        types.insert(t.to_string());
    };
    let add_proto = |p: &ProtoKey,
                     strings: &mut HashSet<String>,
                     types: &mut HashSet<String>,
                     protos: &mut HashSet<ProtoKey>| {
        let mut shorty = String::with_capacity(1 + p.params.len());
        shorty.push(shorty_char(&p.return_type));
        add_type(&p.return_type, strings, types);
        for param in &p.params {
            shorty.push(shorty_char(param));
            add_type(param, strings, types);
        }
        strings.insert(shorty);
        protos.insert(p.clone());
    };

    for cls in classes {
        add_type(&cls.descriptor, &mut string_set, &mut type_set);
        if let Some(ref sup) = cls.super_descriptor {
            add_type(sup, &mut string_set, &mut type_set);
        }
        if let Some(ref src) = cls.source_file {
            string_set.insert(src.clone());
        }
        for iface in &cls.interfaces {
            add_type(iface, &mut string_set, &mut type_set);
        }
        for ann in &cls.annotations {
            collect_annotation_refs(
                ann,
                &mut string_set,
                &mut type_set,
                &mut proto_set,
                &mut field_set,
                &mut method_set,
            );
        }
        for f in &cls.fields {
            string_set.insert(f.name.clone());
            add_type(&f.type_desc, &mut string_set, &mut type_set);
            if let Some(SmaliStaticValue::Str(ref s)) = f.initial_value {
                string_set.insert(s.clone());
            }
            field_set.insert(FieldKey {
                class_desc: cls.descriptor.clone(),
                name: f.name.clone(),
                type_desc: f.type_desc.clone(),
            });
            for ann in &f.annotations {
                collect_annotation_refs(
                    ann,
                    &mut string_set,
                    &mut type_set,
                    &mut proto_set,
                    &mut field_set,
                    &mut method_set,
                );
            }
        }
        for m in &cls.methods {
            string_set.insert(m.name.clone());
            let pk = ProtoKey {
                return_type: m.return_type.clone(),
                params: m.params.clone(),
            };
            add_proto(&pk, &mut string_set, &mut type_set, &mut proto_set);
            method_set.insert(MethodKey {
                class_desc: cls.descriptor.clone(),
                name: m.name.clone(),
                proto: pk,
            });
            for ann in &m.annotations {
                collect_annotation_refs(
                    ann,
                    &mut string_set,
                    &mut type_set,
                    &mut proto_set,
                    &mut field_set,
                    &mut method_set,
                );
            }
            for c in &m.catches {
                if let Some(ref exc) = c.exception_desc {
                    add_type(exc, &mut string_set, &mut type_set);
                }
            }
            for item in &m.items {
                if let MethodItem::Insn(insn) = item
                    && let Some(ref r) = insn.ref_tok
                {
                    match r {
                        RefToken::String(s) => {
                            string_set.insert(s.clone());
                        }
                        RefToken::Type(t) => add_type(t, &mut string_set, &mut type_set),
                        RefToken::Field {
                            class_desc,
                            name,
                            type_desc,
                        } => {
                            add_type(class_desc, &mut string_set, &mut type_set);
                            add_type(type_desc, &mut string_set, &mut type_set);
                            string_set.insert(name.clone());
                            field_set.insert(FieldKey {
                                class_desc: class_desc.clone(),
                                name: name.clone(),
                                type_desc: type_desc.clone(),
                            });
                        }
                        RefToken::Method {
                            class_desc,
                            name,
                            params,
                            return_type,
                        } => {
                            add_type(class_desc, &mut string_set, &mut type_set);
                            string_set.insert(name.clone());
                            let pk = ProtoKey {
                                return_type: return_type.clone(),
                                params: params.clone(),
                            };
                            add_proto(&pk, &mut string_set, &mut type_set, &mut proto_set);
                            method_set.insert(MethodKey {
                                class_desc: class_desc.clone(),
                                name: name.clone(),
                                proto: pk,
                            });
                        }
                    }
                }
            }
        }
    }

    // 1. Sort strings in DEX UTF-16 code unit order
    let mut strings: Vec<String> = string_set.into_iter().collect();
    strings.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
    let string_idx: HashMap<String, u32> = strings
        .iter()
        .enumerate()
        .map(|(i, s)| (s.clone(), i as u32))
        .collect();

    // 2. Sort types by descriptor string_idx
    let mut type_descs: Vec<String> = type_set.into_iter().collect();
    type_descs.sort_by_key(|d| string_idx[d]);
    let types: Vec<u32> = type_descs.iter().map(|d| string_idx[d]).collect();
    let type_idx: HashMap<String, u32> = type_descs
        .iter()
        .enumerate()
        .map(|(i, d)| (d.clone(), i as u32))
        .collect();

    // 3. Sort protos by (return_type_idx, param_type_idxs)
    let mut proto_entries: Vec<(ProtoKey, u32, u32, Vec<u16>)> = proto_set
        .into_iter()
        .map(|pk| {
            let mut shorty = String::with_capacity(1 + pk.params.len());
            shorty.push(shorty_char(&pk.return_type));
            for p in &pk.params {
                shorty.push(shorty_char(p));
            }
            let s_idx = string_idx[&shorty];
            let r_idx = type_idx[&pk.return_type];
            let p_idxs: Vec<u16> = pk.params.iter().map(|p| type_idx[p] as u16).collect();
            (pk, s_idx, r_idx, p_idxs)
        })
        .collect();
    proto_entries.sort_by(|a, b| (a.2, &a.3).cmp(&(b.2, &b.3)));
    let mut proto_idx = HashMap::new();
    let mut protos = Vec::with_capacity(proto_entries.len());
    for (i, (pk, s_idx, r_idx, p_idxs)) in proto_entries.into_iter().enumerate() {
        proto_idx.insert(pk, i as u32);
        protos.push((s_idx, r_idx, p_idxs));
    }

    // 4. Sort fields by (class_idx, name_idx, type_idx)
    let mut field_entries: Vec<(FieldKey, u16, u16, u32)> = field_set
        .into_iter()
        .map(|fk| {
            let c_idx = type_idx[&fk.class_desc] as u16;
            let t_idx = type_idx[&fk.type_desc] as u16;
            let n_idx = string_idx[&fk.name];
            (fk, c_idx, t_idx, n_idx)
        })
        .collect();
    field_entries.sort_by_key(|&(_, c, t, n)| (c, n, t));
    let mut field_idx = HashMap::new();
    let mut fields = Vec::with_capacity(field_entries.len());
    for (i, (fk, c, t, n)) in field_entries.into_iter().enumerate() {
        field_idx.insert(fk, i as u32);
        fields.push((c, t, n));
    }

    // 5. Sort methods by (class_idx, name_idx, proto_idx)
    let mut method_entries: Vec<(MethodKey, u16, u16, u32)> = method_set
        .into_iter()
        .map(|mk| {
            let c_idx = type_idx[&mk.class_desc] as u16;
            let p_idx = proto_idx[&mk.proto] as u16;
            let n_idx = string_idx[&mk.name];
            (mk, c_idx, p_idx, n_idx)
        })
        .collect();
    method_entries.sort_by_key(|&(_, c, p, n)| (c, n, p));
    let mut method_idx = HashMap::new();
    let mut methods = Vec::with_capacity(method_entries.len());
    for (i, (mk, c, p, n)) in method_entries.into_iter().enumerate() {
        method_idx.insert(mk, i as u32);
        methods.push((c, p, n));
    }

    DexPools {
        strings,
        string_idx,
        types,
        type_idx,
        protos,
        fields,
        field_idx,
        methods,
        method_idx,
    }
}

fn write_encoded_value(out: &mut Vec<u8>, val: &SmaliEncodedValue, pools: &DexPools) {
    match val {
        SmaliEncodedValue::Byte(b) => {
            out.push(0x00);
            out.push(*b as u8);
        }
        SmaliEncodedValue::Short(v) => write_signed_encoded(out, 0x02, *v as i64, 2),
        SmaliEncodedValue::Char(v) => write_unsigned_encoded(out, 0x03, *v as u64, 2),
        SmaliEncodedValue::Int(v) => write_signed_encoded(out, 0x04, *v as i64, 4),
        SmaliEncodedValue::Long(v) => write_signed_encoded(out, 0x06, *v, 8),
        SmaliEncodedValue::Float(f) => {
            let raw = f.to_le_bytes();
            let mut start = 0usize;
            while start < 3 && raw[start] == 0 {
                start += 1;
            }
            let len = 4 - start;
            out.push((((len - 1) as u8) << 5) | 0x10);
            out.extend_from_slice(&raw[start..]);
        }
        SmaliEncodedValue::Double(d) => {
            let raw = d.to_le_bytes();
            let mut start = 0usize;
            while start < 7 && raw[start] == 0 {
                start += 1;
            }
            let len = 8 - start;
            out.push((((len - 1) as u8) << 5) | 0x11);
            out.extend_from_slice(&raw[start..]);
        }
        SmaliEncodedValue::String(s) => {
            let idx = pools.string_idx[s.as_str()];
            write_unsigned_encoded(out, 0x17, idx as u64, 4);
        }
        SmaliEncodedValue::Type(desc) => {
            let idx = pools.type_idx[desc.as_str()];
            write_unsigned_encoded(out, 0x18, idx as u64, 4);
        }
        SmaliEncodedValue::Field {
            class_desc,
            name,
            type_desc,
        } => {
            let idx = pools.field_idx[&FieldKey {
                class_desc: class_desc.clone(),
                name: name.clone(),
                type_desc: type_desc.clone(),
            }];
            write_unsigned_encoded(out, 0x1b, idx as u64, 4);
        }
        SmaliEncodedValue::Method {
            class_desc,
            name,
            params,
            return_type,
        } => {
            let idx = pools.method_idx[&MethodKey {
                class_desc: class_desc.clone(),
                name: name.clone(),
                proto: ProtoKey {
                    return_type: return_type.clone(),
                    params: params.clone(),
                },
            }];
            write_unsigned_encoded(out, 0x1a, idx as u64, 4);
        }
        SmaliEncodedValue::Array(items) => {
            out.push(0x1c); // VALUE_ARRAY
            write_uleb128(out, items.len() as u32);
            for item in items {
                write_encoded_value(out, item, pools);
            }
        }
        SmaliEncodedValue::Annotation(nested) => {
            out.push(0x1d); // VALUE_ANNOTATION
            write_encoded_annotation(out, nested, pools);
        }
        SmaliEncodedValue::Null => out.push(0x1e),
        SmaliEncodedValue::Bool(b) => {
            out.push(((if *b { 1u8 } else { 0u8 }) << 5) | 0x1f);
        }
    }
}

fn write_encoded_annotation(out: &mut Vec<u8>, ann: &SmaliAnnotation, pools: &DexPools) {
    let type_idx = pools.type_idx[ann.type_desc.as_str()];
    write_uleb128(out, type_idx);
    write_uleb128(out, ann.elements.len() as u32);
    for (name, value) in &ann.elements {
        let name_idx = pools.string_idx[name.as_str()];
        write_uleb128(out, name_idx);
        write_encoded_value(out, value, pools);
    }
}

fn build_dex_from_classes(classes: &[SmaliClass]) -> Result<AssembleOutput, SmaliAsmError> {
    let pools = collect_dex_pools(classes);

    // Compute fixed section table offsets right after 112-byte header
    let header_size = 112u32;
    let mut cursor = header_size;

    let string_ids_off = if pools.strings.is_empty() { 0 } else { cursor };
    cursor += (pools.strings.len() as u32) * 4;

    let type_ids_off = if pools.types.is_empty() { 0 } else { cursor };
    cursor += (pools.types.len() as u32) * 4;

    let proto_ids_off = if pools.protos.is_empty() { 0 } else { cursor };
    cursor += (pools.protos.len() as u32) * 12;

    let field_ids_off = if pools.fields.is_empty() { 0 } else { cursor };
    cursor += (pools.fields.len() as u32) * 8;

    let method_ids_off = if pools.methods.is_empty() { 0 } else { cursor };
    cursor += (pools.methods.len() as u32) * 8;

    let class_defs_off = if classes.is_empty() { 0 } else { cursor };
    cursor += (classes.len() as u32) * 32;

    let data_off = cursor;
    let mut data = Vec::<u8>::new();
    let mut map_items: Vec<(u16, u32, u32)> = Vec::new();

    // 1. Write type_list items (for protos with params + classes with interfaces), deduplicated!
    let mut type_lists: HashMap<Vec<u16>, u32> = HashMap::new();
    let mut type_list_count = 0u32;
    let mut type_list_first_off = 0u32;

    let mut intern_type_list = |list: &[u16], buf: &mut Vec<u8>| -> u32 {
        if list.is_empty() {
            return 0;
        }
        if let Some(&off) = type_lists.get(list) {
            return off;
        }
        align4(buf);
        let off = data_off + buf.len() as u32;
        if type_list_count == 0 {
            type_list_first_off = off;
        }
        type_list_count += 1;
        buf.extend_from_slice(&(list.len() as u32).to_le_bytes());
        for &t in list {
            buf.extend_from_slice(&t.to_le_bytes());
        }
        type_lists.insert(list.to_vec(), off);
        off
    };

    let mut proto_param_offs = Vec::with_capacity(pools.protos.len());
    for (_, _, p_idxs) in &pools.protos {
        proto_param_offs.push(intern_type_list(p_idxs, &mut data));
    }
    let mut class_iface_offs = Vec::with_capacity(classes.len());
    for cls in classes {
        let ifaces: Vec<u16> = cls
            .interfaces
            .iter()
            .map(|d| pools.type_idx[d] as u16)
            .collect();
        class_iface_offs.push(intern_type_list(&ifaces, &mut data));
    }
    if type_list_count > 0 {
        map_items.push((0x1001, type_list_count, type_list_first_off));
    }

    // 2. Write code_items (4-byte aligned)
    let mut code_item_count = 0u32;
    let mut code_item_first_off = 0u32;
    let mut method_code_offs: Vec<Vec<u32>> = Vec::with_capacity(classes.len());
    let mut total_methods = 0usize;
    let mut total_fields = 0usize;

    for cls in classes {
        total_fields += cls.fields.len();
        total_methods += cls.methods.len();
        let mut cls_offs = Vec::with_capacity(cls.methods.len());
        for m in &cls.methods {
            if !m.has_code || (m.access_flags & 0x0500) != 0 {
                // native (0x100) or abstract (0x400) or empty body without code
                cls_offs.push(0);
            } else {
                align4(&mut data);
                let off = data_off + data.len() as u32;
                if code_item_count == 0 {
                    code_item_first_off = off;
                }
                code_item_count += 1;
                let code_bytes = assemble_method_code(m, &pools)?;
                data.extend_from_slice(&code_bytes);
                cls_offs.push(off);
            }
        }
        method_code_offs.push(cls_offs);
    }
    if code_item_count > 0 {
        map_items.push((0x2001, code_item_count, code_item_first_off));
    }

    // 3. Write string_data_items
    let mut string_data_offs = Vec::with_capacity(pools.strings.len());
    let string_data_first_off = data_off + data.len() as u32;
    for s in &pools.strings {
        let off = data_off + data.len() as u32;
        string_data_offs.push(off);
        let utf16_len = s.encode_utf16().count() as u32;
        write_uleb128(&mut data, utf16_len);
        encode_mutf8(s, &mut data);
        data.push(0);
    }
    if !pools.strings.is_empty() {
        map_items.push((0x2002, pools.strings.len() as u32, string_data_first_off));
    }

    // 4. Write class_data_items & static_values encoded_array_items
    let mut class_data_offs = Vec::with_capacity(classes.len());
    let mut class_data_count = 0u32;
    let mut class_data_first_off = 0u32;
    let mut class_static_entries: Vec<Vec<(u32, String, Option<SmaliStaticValue>)>> =
        Vec::with_capacity(classes.len());

    for (ci, cls) in classes.iter().enumerate() {
        if cls.fields.is_empty() && cls.methods.is_empty() {
            class_data_offs.push(0);
            class_static_entries.push(Vec::new());
            continue;
        }
        let off = data_off + data.len() as u32;
        if class_data_count == 0 {
            class_data_first_off = off;
        }
        class_data_count += 1;
        class_data_offs.push(off);

        let mut static_fields: Vec<(u32, u32, String, Option<SmaliStaticValue>)> = Vec::new();
        let mut instance_fields: Vec<(u32, u32)> = Vec::new();
        for f in &cls.fields {
            let fidx = pools.field_idx[&FieldKey {
                class_desc: cls.descriptor.clone(),
                name: f.name.clone(),
                type_desc: f.type_desc.clone(),
            }];
            if (f.access_flags & 0x0008) != 0 {
                static_fields.push((
                    fidx,
                    f.access_flags,
                    f.type_desc.clone(),
                    f.initial_value.clone(),
                ));
            } else {
                instance_fields.push((fidx, f.access_flags));
            }
        }
        static_fields.sort_by_key(|(idx, _, _, _)| *idx);
        instance_fields.sort_by_key(|&(idx, _)| idx);
        let static_field_pairs: Vec<(u32, u32)> = static_fields
            .iter()
            .map(|&(idx, fl, _, _)| (idx, fl))
            .collect();
        class_static_entries.push(
            static_fields
                .into_iter()
                .map(|(idx, _, td, init)| (idx, td, init))
                .collect(),
        );

        let mut direct_methods: Vec<(u32, u32, u32)> = Vec::new();
        let mut virtual_methods: Vec<(u32, u32, u32)> = Vec::new();
        for (mi, m) in cls.methods.iter().enumerate() {
            let midx = pools.method_idx[&MethodKey {
                class_desc: cls.descriptor.clone(),
                name: m.name.clone(),
                proto: ProtoKey {
                    return_type: m.return_type.clone(),
                    params: m.params.clone(),
                },
            }];
            let code_off = method_code_offs[ci][mi];
            let is_direct = (m.access_flags & (0x0002 | 0x0008 | 0x10000)) != 0
                || m.name == "<init>"
                || m.name == "<clinit>";
            if is_direct {
                direct_methods.push((midx, m.access_flags, code_off));
            } else {
                virtual_methods.push((midx, m.access_flags, code_off));
            }
        }
        direct_methods.sort_by_key(|&(idx, _, _)| idx);
        virtual_methods.sort_by_key(|&(idx, _, _)| idx);

        write_uleb128(&mut data, static_field_pairs.len() as u32);
        write_uleb128(&mut data, instance_fields.len() as u32);
        write_uleb128(&mut data, direct_methods.len() as u32);
        write_uleb128(&mut data, virtual_methods.len() as u32);

        let write_encoded_fields = |buf: &mut Vec<u8>, list: &[(u32, u32)]| {
            let mut prev = 0u32;
            for &(idx, flags) in list {
                write_uleb128(buf, idx - prev);
                write_uleb128(buf, flags);
                prev = idx;
            }
        };
        let write_encoded_methods = |buf: &mut Vec<u8>, list: &[(u32, u32, u32)]| {
            let mut prev = 0u32;
            for &(idx, flags, code_off) in list {
                write_uleb128(buf, idx - prev);
                write_uleb128(buf, flags);
                write_uleb128(buf, code_off);
                prev = idx;
            }
        };
        write_encoded_fields(&mut data, &static_field_pairs);
        write_encoded_fields(&mut data, &instance_fields);
        write_encoded_methods(&mut data, &direct_methods);
        write_encoded_methods(&mut data, &virtual_methods);
    }
    if class_data_count > 0 {
        map_items.push((0x2000, class_data_count, class_data_first_off));
    }

    // 4b. Write encoded_array_items (static_values_off, TYPE_ENCODED_ARRAY_ITEM = 0x2005)
    let mut static_values_offs = Vec::with_capacity(classes.len());
    let mut encoded_array_count = 0u32;
    let mut encoded_array_first_off = 0u32;
    for sfields in &class_static_entries {
        let Some(last_init_idx) = sfields.iter().rposition(|(_, _, v)| v.is_some()) else {
            static_values_offs.push(0);
            continue;
        };
        let off = data_off + data.len() as u32;
        if encoded_array_count == 0 {
            encoded_array_first_off = off;
        }
        encoded_array_count += 1;
        static_values_offs.push(off);
        let count = last_init_idx + 1;
        write_uleb128(&mut data, count as u32);
        for (_, td, val_opt) in sfields.iter().take(count) {
            let val = val_opt
                .clone()
                .unwrap_or_else(|| default_static_value_for_type(td));
            write_encoded_static_value(&mut data, &val, &pools.string_idx);
        }
    }
    if encoded_array_count > 0 {
        map_items.push((0x2005, encoded_array_count, encoded_array_first_off));
    }

    // 4c. Write annotation_item / annotation_set_item / annotations_directory_item
    let mut class_set_slots: Vec<Option<usize>> = vec![None; classes.len()];
    let mut field_set_slots: Vec<Vec<(u32, usize)>> = vec![Vec::new(); classes.len()];
    let mut method_set_slots: Vec<Vec<(u32, usize)>> = vec![Vec::new(); classes.len()];
    let mut set_specs: Vec<Vec<&SmaliAnnotation>> = Vec::new();

    for (ci, cls) in classes.iter().enumerate() {
        if !cls.annotations.is_empty() {
            let slot = set_specs.len();
            set_specs.push(cls.annotations.iter().collect());
            class_set_slots[ci] = Some(slot);
        }
        for f in &cls.fields {
            if f.annotations.is_empty() {
                continue;
            }
            let fidx = pools.field_idx[&FieldKey {
                class_desc: cls.descriptor.clone(),
                name: f.name.clone(),
                type_desc: f.type_desc.clone(),
            }];
            let slot = set_specs.len();
            set_specs.push(f.annotations.iter().collect());
            field_set_slots[ci].push((fidx, slot));
        }
        for m in &cls.methods {
            if m.annotations.is_empty() {
                continue;
            }
            let midx = pools.method_idx[&MethodKey {
                class_desc: cls.descriptor.clone(),
                name: m.name.clone(),
                proto: ProtoKey {
                    return_type: m.return_type.clone(),
                    params: m.params.clone(),
                },
            }];
            let slot = set_specs.len();
            set_specs.push(m.annotations.iter().collect());
            method_set_slots[ci].push((midx, slot));
        }
        field_set_slots[ci].sort_by_key(|&(idx, _)| idx);
        method_set_slots[ci].sort_by_key(|&(idx, _)| idx);
    }

    let mut set_items: Vec<Vec<u32>> = Vec::with_capacity(set_specs.len());
    let mut annotation_item_count = 0u32;
    let mut annotation_item_first_off = 0u32;
    for anns in &set_specs {
        let mut ordered: Vec<&SmaliAnnotation> = anns.clone();
        ordered.sort_by_key(|a| pools.type_idx[a.type_desc.as_str()]);
        let mut item_offs = Vec::with_capacity(ordered.len());
        for ann in ordered {
            let off = data_off + data.len() as u32;
            if annotation_item_count == 0 {
                annotation_item_first_off = off;
            }
            annotation_item_count += 1;
            data.push(ann.visibility);
            write_encoded_annotation(&mut data, ann, &pools);
            item_offs.push(off);
        }
        set_items.push(item_offs);
    }

    let mut set_item_offs: Vec<u32> = vec![0; set_specs.len()];
    let mut annotation_set_count = 0u32;
    let mut annotation_set_first_off = 0u32;
    for (si, item_offs) in set_items.iter().enumerate() {
        align4(&mut data);
        let off = data_off + data.len() as u32;
        if annotation_set_count == 0 {
            annotation_set_first_off = off;
        }
        annotation_set_count += 1;
        set_item_offs[si] = off;
        data.extend_from_slice(&(item_offs.len() as u32).to_le_bytes());
        for &item_off in item_offs {
            data.extend_from_slice(&item_off.to_le_bytes());
        }
    }

    let mut class_annotation_dir_offs: Vec<u32> = vec![0; classes.len()];
    let mut annotation_dir_count = 0u32;
    let mut annotation_dir_first_off = 0u32;
    for ci in 0..classes.len() {
        let class_ann_off = class_set_slots[ci]
            .map(|slot| set_item_offs[slot])
            .unwrap_or(0);
        let field_entries = &field_set_slots[ci];
        let method_entries = &method_set_slots[ci];
        if class_ann_off == 0 && field_entries.is_empty() && method_entries.is_empty() {
            continue;
        }
        align4(&mut data);
        let off = data_off + data.len() as u32;
        if annotation_dir_count == 0 {
            annotation_dir_first_off = off;
        }
        annotation_dir_count += 1;
        class_annotation_dir_offs[ci] = off;
        data.extend_from_slice(&class_ann_off.to_le_bytes());
        data.extend_from_slice(&(field_entries.len() as u32).to_le_bytes());
        data.extend_from_slice(&(method_entries.len() as u32).to_le_bytes());
        data.extend_from_slice(&0u32.to_le_bytes()); // annotated_parameters_size
        for &(fidx, slot) in field_entries {
            data.extend_from_slice(&fidx.to_le_bytes());
            data.extend_from_slice(&set_item_offs[slot].to_le_bytes());
        }
        for &(midx, slot) in method_entries {
            data.extend_from_slice(&midx.to_le_bytes());
            data.extend_from_slice(&set_item_offs[slot].to_le_bytes());
        }
    }

    if annotation_item_count > 0 {
        map_items.push((0x2004, annotation_item_count, annotation_item_first_off));
    }
    if annotation_set_count > 0 {
        map_items.push((0x1003, annotation_set_count, annotation_set_first_off));
    }
    if annotation_dir_count > 0 {
        map_items.push((0x2006, annotation_dir_count, annotation_dir_first_off));
    }

    // 5. Write map_list (4-byte aligned at end of data section)
    align4(&mut data);
    let map_off = data_off + data.len() as u32;
    let mut full_map: Vec<(u16, u32, u32)> = vec![(0x0000, 1, 0)];
    if !pools.strings.is_empty() {
        full_map.push((0x0001, pools.strings.len() as u32, string_ids_off));
    }
    if !pools.types.is_empty() {
        full_map.push((0x0002, pools.types.len() as u32, type_ids_off));
    }
    if !pools.protos.is_empty() {
        full_map.push((0x0003, pools.protos.len() as u32, proto_ids_off));
    }
    if !pools.fields.is_empty() {
        full_map.push((0x0004, pools.fields.len() as u32, field_ids_off));
    }
    if !pools.methods.is_empty() {
        full_map.push((0x0005, pools.methods.len() as u32, method_ids_off));
    }
    if !classes.is_empty() {
        full_map.push((0x0006, classes.len() as u32, class_defs_off));
    }
    full_map.extend_from_slice(&map_items);
    full_map.push((0x1000, 1, map_off));

    data.extend_from_slice(&(full_map.len() as u32).to_le_bytes());
    for (item_type, size, offset) in &full_map {
        data.extend_from_slice(&item_type.to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes());
        data.extend_from_slice(&size.to_le_bytes());
        data.extend_from_slice(&offset.to_le_bytes());
    }
    align4(&mut data);

    let data_size = data.len() as u32;
    let file_size = data_off + data_size;

    // 6. Assemble final DEX buffer
    let mut out = Vec::with_capacity(file_size as usize);
    out.extend_from_slice(b"dex\n035\0");
    out.extend_from_slice(&[0u8; 4]); // checksum placeholder
    out.extend_from_slice(&[0u8; 20]); // SHA-1 placeholder
    out.extend_from_slice(&file_size.to_le_bytes());
    out.extend_from_slice(&header_size.to_le_bytes());
    out.extend_from_slice(&ENDIAN_CONSTANT.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // link_size
    out.extend_from_slice(&0u32.to_le_bytes()); // link_off
    out.extend_from_slice(&map_off.to_le_bytes());
    out.extend_from_slice(&(pools.strings.len() as u32).to_le_bytes());
    out.extend_from_slice(&string_ids_off.to_le_bytes());
    out.extend_from_slice(&(pools.types.len() as u32).to_le_bytes());
    out.extend_from_slice(&type_ids_off.to_le_bytes());
    out.extend_from_slice(&(pools.protos.len() as u32).to_le_bytes());
    out.extend_from_slice(&proto_ids_off.to_le_bytes());
    out.extend_from_slice(&(pools.fields.len() as u32).to_le_bytes());
    out.extend_from_slice(&field_ids_off.to_le_bytes());
    out.extend_from_slice(&(pools.methods.len() as u32).to_le_bytes());
    out.extend_from_slice(&method_ids_off.to_le_bytes());
    out.extend_from_slice(&(classes.len() as u32).to_le_bytes());
    out.extend_from_slice(&class_defs_off.to_le_bytes());
    out.extend_from_slice(&data_size.to_le_bytes());
    out.extend_from_slice(&data_off.to_le_bytes());
    debug_assert_eq!(out.len(), 112);

    // string_ids
    for off in &string_data_offs {
        out.extend_from_slice(&off.to_le_bytes());
    }
    // type_ids
    for desc_idx in &pools.types {
        out.extend_from_slice(&desc_idx.to_le_bytes());
    }
    // proto_ids
    for (i, &(shorty_idx, ret_idx, _)) in pools.protos.iter().enumerate() {
        out.extend_from_slice(&shorty_idx.to_le_bytes());
        out.extend_from_slice(&ret_idx.to_le_bytes());
        out.extend_from_slice(&proto_param_offs[i].to_le_bytes());
    }
    // field_ids
    for &(class_idx, type_idx, name_idx) in &pools.fields {
        out.extend_from_slice(&class_idx.to_le_bytes());
        out.extend_from_slice(&type_idx.to_le_bytes());
        out.extend_from_slice(&name_idx.to_le_bytes());
    }
    // method_ids
    for &(class_idx, proto_idx, name_idx) in &pools.methods {
        out.extend_from_slice(&class_idx.to_le_bytes());
        out.extend_from_slice(&proto_idx.to_le_bytes());
        out.extend_from_slice(&name_idx.to_le_bytes());
    }
    // class_defs
    for (ci, cls) in classes.iter().enumerate() {
        let class_idx = pools.type_idx[&cls.descriptor];
        let super_idx = cls
            .super_descriptor
            .as_ref()
            .map(|s| pools.type_idx[s])
            .unwrap_or(NO_INDEX);
        let src_idx = cls
            .source_file
            .as_ref()
            .map(|s| pools.string_idx[s])
            .unwrap_or(NO_INDEX);
        out.extend_from_slice(&class_idx.to_le_bytes());
        out.extend_from_slice(&cls.access_flags.to_le_bytes());
        out.extend_from_slice(&super_idx.to_le_bytes());
        out.extend_from_slice(&class_iface_offs[ci].to_le_bytes());
        out.extend_from_slice(&src_idx.to_le_bytes());
        out.extend_from_slice(&class_annotation_dir_offs[ci].to_le_bytes()); // annotations_off
        out.extend_from_slice(&class_data_offs[ci].to_le_bytes());
        out.extend_from_slice(&static_values_offs[ci].to_le_bytes()); // static_values_off
    }
    debug_assert_eq!(out.len(), data_off as usize);
    out.extend_from_slice(&data);

    // Finalize SHA-1 & Adler-32
    let sha1 = sha1_bytes(&out[32..]);
    out[12..32].copy_from_slice(&sha1);
    let csum = adler32(&out[12..]);
    out[8..12].copy_from_slice(&csum.to_le_bytes());

    Ok(AssembleOutput {
        dex_bytes: out,
        class_descriptors: classes.iter().map(|c| c.descriptor.clone()).collect(),
        method_count: total_methods,
        field_count: total_fields,
    })
}

// ============================= Two-Pass Method Bytecode Assembler =============================

fn assemble_method_code(m: &SmaliMethod, pools: &DexPools) -> Result<Vec<u8>, SmaliAsmError> {
    // Compute ins_size: 1 for `this` if non-static + 1 per param (2 for J/D)
    let mut ins_size: u16 = if (m.access_flags & 0x0008) != 0 { 0 } else { 1 };
    for p in &m.params {
        ins_size += if p == "J" || p == "D" { 2 } else { 1 };
    }

    // Determine registers_size (either explicit `.registers`, `.locals + ins_size`, or auto-inferred)
    let mut max_v_reg: Option<u16> = None;
    let mut max_p_reg: Option<u16> = None;
    let mut outs_size: u16 = 0;

    for item in &m.items {
        if let MethodItem::Insn(insn) = item {
            if matches!(insn.opcode, 0x6e..=0x72 | 0x74..=0x78) {
                outs_size = outs_size.max(insn.regs.len() as u16);
            }
            for r in &insn.regs {
                match *r {
                    RegToken::V(v) => max_v_reg = Some(max_v_reg.map_or(v, |cur| cur.max(v))),
                    RegToken::P(p) => max_p_reg = Some(max_p_reg.map_or(p, |cur| cur.max(p))),
                }
            }
        }
    }

    let registers_size: u16 = if let Some(r) = m.registers_directive {
        r.max(ins_size)
    } else if let Some(l) = m.locals_directive {
        l.saturating_add(ins_size)
    } else {
        let min_v = max_v_reg.map_or(0, |v| v + 1);
        let min_p = max_p_reg.map_or(ins_size, |p| (p + 1).max(ins_size));
        min_v.max(min_p)
    };
    let param_base = registers_size.saturating_sub(ins_size);
    let resolve_reg = |r: &RegToken| -> u16 {
        match *r {
            RegToken::V(v) => v,
            RegToken::P(p) => param_base.saturating_add(p),
        }
    };

    // Pass 1: Assign code-unit offsets to labels, instructions, and 2-unit aligned payloads.
    // Also record which switch instruction PC owns each switch payload label!
    let mut labels: HashMap<String, usize> = HashMap::new();
    let mut payload_owner_pc: HashMap<String, usize> = HashMap::new();
    let mut pc = 0usize;
    let mut pending_labels: Vec<String> = Vec::new();

    for item in &m.items {
        match item {
            MethodItem::Label(lbl) => {
                labels.insert(lbl.clone(), pc);
                pending_labels.push(lbl.clone());
            }
            MethodItem::Insn(insn) => {
                pending_labels.clear();
                if matches!(insn.opcode, 0x2b | 0x2c)
                    && let Some(ref lbl) = insn.target_label
                {
                    payload_owner_pc.insert(lbl.clone(), pc);
                }
                pc += insn.fmt.width();
            }
            MethodItem::PackedSwitch { targets, .. } => {
                if !pc.is_multiple_of(2) {
                    pc += 1; // NOP alignment unit before payload
                    for lbl in &pending_labels {
                        labels.insert(lbl.clone(), pc);
                    }
                }
                pending_labels.clear();
                pc += 4 + targets.len() * 2;
            }
            MethodItem::SparseSwitch { entries } => {
                if !pc.is_multiple_of(2) {
                    pc += 1;
                    for lbl in &pending_labels {
                        labels.insert(lbl.clone(), pc);
                    }
                }
                pending_labels.clear();
                pc += 2 + entries.len() * 4;
            }
            MethodItem::ArrayData { data, .. } => {
                if !pc.is_multiple_of(2) {
                    pc += 1;
                    for lbl in &pending_labels {
                        labels.insert(lbl.clone(), pc);
                    }
                }
                pending_labels.clear();
                pc += 4 + data.len().div_ceil(2);
            }
        }
    }

    // Pass 2: Emit 16-bit code units
    let mut units: Vec<u16> = Vec::with_capacity(pc);
    let mut active_labels: Vec<String> = Vec::new();

    for item in &m.items {
        match item {
            MethodItem::Label(lbl) => active_labels.push(lbl.clone()),
            MethodItem::Insn(insn) => {
                active_labels.clear();
                let insn_pc = units.len();
                encode_insn(insn, insn_pc, &resolve_reg, &labels, pools, &mut units)?;
            }
            MethodItem::PackedSwitch { first_key, targets } => {
                if !units.len().is_multiple_of(2) {
                    units.push(0x0000);
                }
                let owner_pc = active_labels
                    .iter()
                    .find_map(|l| payload_owner_pc.get(l).copied())
                    .unwrap_or(units.len());
                active_labels.clear();
                units.push(0x0100);
                units.push(targets.len() as u16);
                let fk = *first_key as u32;
                units.push((fk & 0xffff) as u16);
                units.push((fk >> 16) as u16);
                for tlbl in targets {
                    let tpc = *labels.get(tlbl).ok_or_else(|| {
                        SmaliAsmError::Assembly(format!(
                            "undefined label '{tlbl}' in .packed-switch"
                        ))
                    })?;
                    let rel = (tpc as i32 - owner_pc as i32) as u32;
                    units.push((rel & 0xffff) as u16);
                    units.push((rel >> 16) as u16);
                }
            }
            MethodItem::SparseSwitch { entries } => {
                if !units.len().is_multiple_of(2) {
                    units.push(0x0000);
                }
                let owner_pc = active_labels
                    .iter()
                    .find_map(|l| payload_owner_pc.get(l).copied())
                    .unwrap_or(units.len());
                active_labels.clear();
                units.push(0x0200);
                units.push(entries.len() as u16);
                for (k, _) in entries {
                    let ku = *k as u32;
                    units.push((ku & 0xffff) as u16);
                    units.push((ku >> 16) as u16);
                }
                for (_, tlbl) in entries {
                    let tpc = *labels.get(tlbl).ok_or_else(|| {
                        SmaliAsmError::Assembly(format!(
                            "undefined label '{tlbl}' in .sparse-switch"
                        ))
                    })?;
                    let rel = (tpc as i32 - owner_pc as i32) as u32;
                    units.push((rel & 0xffff) as u16);
                    units.push((rel >> 16) as u16);
                }
            }
            MethodItem::ArrayData {
                element_width,
                data,
            } => {
                if !units.len().is_multiple_of(2) {
                    units.push(0x0000);
                }
                active_labels.clear();
                let elem_count = (data.len() / (*element_width as usize)) as u32;
                units.push(0x0300);
                units.push(*element_width);
                units.push((elem_count & 0xffff) as u16);
                units.push((elem_count >> 16) as u16);
                for pair in data.chunks(2) {
                    let lo = pair[0];
                    let hi = pair.get(1).copied().unwrap_or(0);
                    units.push(u16::from_le_bytes([lo, hi]));
                }
            }
        }
    }

    // Group catches by (start_pc, end_pc) into sorted try_items + encoded_catch_handler_list
    type CatchGroup = (Vec<(u32, u32)>, Option<u32>);
    let mut try_groups: BTreeMap<(u32, u32), CatchGroup> = BTreeMap::new();
    for c in &m.catches {
        let s_pc = *labels.get(&c.start_label).ok_or_else(|| {
            SmaliAsmError::Assembly(format!("undefined try start label '{}'", c.start_label))
        })? as u32;
        let e_pc = *labels.get(&c.end_label).ok_or_else(|| {
            SmaliAsmError::Assembly(format!("undefined try end label '{}'", c.end_label))
        })? as u32;
        let h_pc = *labels.get(&c.handler_label).ok_or_else(|| {
            SmaliAsmError::Assembly(format!(
                "undefined catch handler label '{}'",
                c.handler_label
            ))
        })? as u32;
        if e_pc <= s_pc {
            continue;
        }
        let entry = try_groups.entry((s_pc, e_pc)).or_default();
        if let Some(ref exc) = c.exception_desc {
            let type_idx = pools.type_idx[exc];
            entry.0.push((type_idx, h_pc));
        } else {
            entry.1 = Some(h_pc);
        }
    }

    let tries_size = try_groups.len() as u16;
    let insns_size = units.len() as u32;

    let mut out = Vec::with_capacity(16 + units.len() * 2 + 32);
    out.extend_from_slice(&registers_size.to_le_bytes());
    out.extend_from_slice(&ins_size.to_le_bytes());
    out.extend_from_slice(&outs_size.to_le_bytes());
    out.extend_from_slice(&tries_size.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // debug_info_off
    out.extend_from_slice(&insns_size.to_le_bytes());
    for u in &units {
        out.extend_from_slice(&u.to_le_bytes());
    }

    if tries_size > 0 {
        if !insns_size.is_multiple_of(2) {
            out.extend_from_slice(&0u16.to_le_bytes()); // 4-byte alignment padding before tries
        }
        let mut handler_list = Vec::new();
        write_uleb128(&mut handler_list, try_groups.len() as u32);
        let mut try_items: Vec<(u32, u16, u16)> = Vec::with_capacity(try_groups.len());

        for ((s_pc, e_pc), (typed, catch_all)) in &try_groups {
            let handler_off = handler_list.len() as u16;
            let count = typed.len() as i32;
            let signed_size = if catch_all.is_some() { -count } else { count };
            write_sleb128(&mut handler_list, signed_size);
            for &(t_idx, h_pc) in typed {
                write_uleb128(&mut handler_list, t_idx);
                write_uleb128(&mut handler_list, h_pc);
            }
            if let Some(ca_pc) = catch_all {
                write_uleb128(&mut handler_list, *ca_pc);
            }
            try_items.push((*s_pc, (e_pc - s_pc) as u16, handler_off));
        }

        for (start_addr, insn_count, handler_off) in try_items {
            out.extend_from_slice(&start_addr.to_le_bytes());
            out.extend_from_slice(&insn_count.to_le_bytes());
            out.extend_from_slice(&handler_off.to_le_bytes());
        }
        out.extend_from_slice(&handler_list);
    }

    Ok(out)
}

fn encode_insn<F>(
    insn: &ParsedInsn,
    pc: usize,
    resolve_reg: &F,
    labels: &HashMap<String, usize>,
    pools: &DexPools,
    out: &mut Vec<u16>,
) -> Result<(), SmaliAsmError>
where
    F: Fn(&RegToken) -> u16,
{
    let op = insn.opcode as u16;
    let r = |idx: usize| -> u16 { resolve_reg(&insn.regs[idx]) };
    let resolve_rel = || -> Result<i32, SmaliAsmError> {
        let lbl = insn
            .target_label
            .as_deref()
            .ok_or_else(|| SmaliAsmError::Syntax {
                line: insn.line,
                message: "missing branch label".into(),
            })?;
        let target = *labels.get(lbl).ok_or_else(|| SmaliAsmError::Syntax {
            line: insn.line,
            message: format!("undefined target label '{lbl}'"),
        })?;
        Ok(target as i32 - pc as i32)
    };
    let resolve_ref = || -> Result<u32, SmaliAsmError> {
        match insn.ref_tok.as_ref() {
            Some(RefToken::String(s)) => Ok(pools.string_idx[s]),
            Some(RefToken::Type(t)) => Ok(pools.type_idx[t]),
            Some(RefToken::Field {
                class_desc,
                name,
                type_desc,
            }) => Ok(pools.field_idx[&FieldKey {
                class_desc: class_desc.clone(),
                name: name.clone(),
                type_desc: type_desc.clone(),
            }]),
            Some(RefToken::Method {
                class_desc,
                name,
                params,
                return_type,
            }) => Ok(pools.method_idx[&MethodKey {
                class_desc: class_desc.clone(),
                name: name.clone(),
                proto: ProtoKey {
                    return_type: return_type.clone(),
                    params: params.clone(),
                },
            }]),
            None => Err(SmaliAsmError::Syntax {
                line: insn.line,
                message: "missing reference index".into(),
            }),
        }
    };

    match insn.fmt {
        InsnFmt::F10x => out.push(op),
        InsnFmt::F11x => out.push(op | ((r(0) & 0xff) << 8)),
        InsnFmt::F12x => out.push(op | ((r(0) & 0x0f) << 8) | ((r(1) & 0x0f) << 12)),
        InsnFmt::F11n => {
            let imm4 = (insn.literal.unwrap_or(0) as u16) & 0x0f;
            out.push(op | ((r(0) & 0x0f) << 8) | (imm4 << 12));
        }
        InsnFmt::F10t => {
            let rel = resolve_rel()?;
            if !(-128..=127).contains(&rel) {
                return Err(SmaliAsmError::Syntax {
                    line: insn.line,
                    message: format!("goto offset {rel} out of 8-bit range (use goto/16)"),
                });
            }
            out.push(op | (((rel as i8) as u8 as u16) << 8));
        }
        InsnFmt::F20t => {
            let rel = resolve_rel()?;
            out.push(op);
            out.push((rel as i16) as u16);
        }
        InsnFmt::F22x => {
            out.push(op | ((r(0) & 0xff) << 8));
            out.push(r(1));
        }
        InsnFmt::F21t => {
            let rel = resolve_rel()?;
            out.push(op | ((r(0) & 0xff) << 8));
            out.push((rel as i16) as u16);
        }
        InsnFmt::F21s => {
            out.push(op | ((r(0) & 0xff) << 8));
            out.push((insn.literal.unwrap_or(0) as i16) as u16);
        }
        InsnFmt::F21h => {
            let lit = insn.literal.unwrap_or(0) as u64;
            let hi16 = if insn.opcode == 0x19 {
                if (lit & 0xffff_ffff_ffff) == 0 {
                    (lit >> 48) as u16
                } else {
                    lit as u16
                }
            } else if (lit & 0xffff) == 0 {
                (lit >> 16) as u16
            } else {
                lit as u16
            };
            out.push(op | ((r(0) & 0xff) << 8));
            out.push(hi16);
        }
        InsnFmt::F21c => {
            let idx = resolve_ref()?;
            out.push(op | ((r(0) & 0xff) << 8));
            out.push(idx as u16);
        }
        InsnFmt::F23x => {
            out.push(op | ((r(0) & 0xff) << 8));
            out.push((r(1) & 0xff) | ((r(2) & 0xff) << 8));
        }
        InsnFmt::F22b => {
            let imm8 = (insn.literal.unwrap_or(0) as i8) as u8 as u16;
            out.push(op | ((r(0) & 0xff) << 8));
            out.push((r(1) & 0xff) | (imm8 << 8));
        }
        InsnFmt::F22t => {
            let rel = resolve_rel()?;
            out.push(op | ((r(0) & 0x0f) << 8) | ((r(1) & 0x0f) << 12));
            out.push((rel as i16) as u16);
        }
        InsnFmt::F22s => {
            out.push(op | ((r(0) & 0x0f) << 8) | ((r(1) & 0x0f) << 12));
            out.push((insn.literal.unwrap_or(0) as i16) as u16);
        }
        InsnFmt::F22c => {
            let idx = resolve_ref()?;
            out.push(op | ((r(0) & 0x0f) << 8) | ((r(1) & 0x0f) << 12));
            out.push(idx as u16);
        }
        InsnFmt::F30t => {
            let rel = resolve_rel()? as u32;
            out.push(op);
            out.push((rel & 0xffff) as u16);
            out.push((rel >> 16) as u16);
        }
        InsnFmt::F32x => {
            out.push(op);
            out.push(r(0));
            out.push(r(1));
        }
        InsnFmt::F31i => {
            let v = (insn.literal.unwrap_or(0) as i32) as u32;
            out.push(op | ((r(0) & 0xff) << 8));
            out.push((v & 0xffff) as u16);
            out.push((v >> 16) as u16);
        }
        InsnFmt::F31t => {
            let rel = resolve_rel()? as u32;
            out.push(op | ((r(0) & 0xff) << 8));
            out.push((rel & 0xffff) as u16);
            out.push((rel >> 16) as u16);
        }
        InsnFmt::F31c => {
            let idx = resolve_ref()?;
            out.push(op | ((r(0) & 0xff) << 8));
            out.push((idx & 0xffff) as u16);
            out.push((idx >> 16) as u16);
        }
        InsnFmt::F35c => {
            let idx = resolve_ref()?;
            let cnt = insn.regs.len() as u16;
            let resolved: Vec<u16> = insn.regs.iter().map(resolve_reg).collect();
            let c = resolved.first().copied().unwrap_or(0) & 0x0f;
            let d = resolved.get(1).copied().unwrap_or(0) & 0x0f;
            let e = resolved.get(2).copied().unwrap_or(0) & 0x0f;
            let f = resolved.get(3).copied().unwrap_or(0) & 0x0f;
            let g = resolved.get(4).copied().unwrap_or(0) & 0x0f;
            out.push(op | (g << 8) | ((cnt & 0x0f) << 12));
            out.push(idx as u16);
            out.push(c | (d << 4) | (e << 8) | (f << 12));
        }
        InsnFmt::F3rc => {
            let idx = resolve_ref()?;
            let cnt = insn.regs.len() as u16;
            let first = insn.regs.first().map(resolve_reg).unwrap_or(0);
            out.push(op | ((cnt & 0xff) << 8));
            out.push(idx as u16);
            out.push(first);
        }
        InsnFmt::F51l => {
            let v = insn.literal.unwrap_or(0) as u64;
            out.push(op | ((r(0) & 0xff) << 8));
            out.push((v & 0xffff) as u16);
            out.push(((v >> 16) & 0xffff) as u16);
            out.push(((v >> 32) & 0xffff) as u16);
            out.push(((v >> 48) & 0xffff) as u16);
        }
    }
    Ok(())
}

// ============================= Low-Level DEX Encoding Helpers =============================

fn align4(buf: &mut Vec<u8>) {
    while !buf.len().is_multiple_of(4) {
        buf.push(0);
    }
}

fn write_uleb128(out: &mut Vec<u8>, mut v: u32) {
    loop {
        let mut byte = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if v == 0 {
            break;
        }
    }
}

fn write_sleb128(out: &mut Vec<u8>, mut v: i32) {
    loop {
        let byte = (v & 0x7f) as u8;
        v >>= 7;
        let done = (v == 0 && (byte & 0x40) == 0) || (v == -1 && (byte & 0x40) != 0);
        if done {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
}

fn encode_mutf8(s: &str, out: &mut Vec<u8>) {
    for unit in s.encode_utf16() {
        if unit == 0 {
            out.push(0xc0);
            out.push(0x80);
        } else if unit < 0x80 {
            out.push(unit as u8);
        } else if unit < 0x800 {
            out.push(0xc0 | ((unit >> 6) as u8));
            out.push(0x80 | ((unit & 0x3f) as u8));
        } else {
            out.push(0xe0 | ((unit >> 12) as u8));
            out.push(0x80 | (((unit >> 6) & 0x3f) as u8));
            out.push(0x80 | ((unit & 0x3f) as u8));
        }
    }
}

/// Helper to collect all unique class descriptors declared in a list of Smali sources without full assembly.
pub fn extract_smali_class_descriptors(sources: &[&str]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for src in sources {
        for line in src.lines() {
            let t = strip_comment(line).trim();
            if let Some(rest) = t.strip_prefix(".class ")
                && let Some(last) = rest.split_whitespace().last()
            {
                out.insert(normalize_type_descriptor(last));
                break;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assembles_complex_smali_with_try_catch_switch_and_array_into_intact_dex() {
        let smali = r#"
.class public final Lcom/fe/patch/Validator;
.super Ljava/lang/Object;
.source "Validator.java"

.field public static final TAG:Ljava/lang/String;

.method public constructor <init>()V
    .locals 0
    invoke-direct {p0}, Ljava/lang/Object;-><init>()V
    return-void
.end method

.method public static isValid(I)Ljava/lang/String;
    .registers 3
    :try_start_0
    packed-switch p0, :pswitch_data_0
    goto :L_default

    :L_case0
    const-string v0, "UNLOCKED_BY_FE"
    return-object v0

    :L_case1
    const/4 v1, 0x3
    new-array v1, v1, [B
    fill-array-data v1, :array_data_0
    const-string v0, "CASE_ONE"
    return-object v0

    :L_default
    const-string v0, "DENIED"
    :try_end_0
    .catch Ljava/lang/Exception; {:try_start_0 .. :try_end_0} :L_catch
    return-object v0

    :L_catch
    move-exception v0
    const-string v1, "ERR"
    return-object v1

    :pswitch_data_0
    .packed-switch 0x0
        :L_case0
        :L_case1
    .end packed-switch

    :array_data_0
    .array-data 1
        0x46t
        0x45t
        0x21t
    .end array-data
.end method
"#;

        let assembled = assemble_smali_to_dex(&[smali]).expect("assemble Smali");
        assert_eq!(
            assembled.class_descriptors,
            vec!["Lcom/fe/patch/Validator;"]
        );
        assert_eq!(assembled.method_count, 2);
        assert_eq!(assembled.field_count, 1);

        let dex = DexFile::parse(&assembled.dex_bytes).expect("parse assembled DEX");
        let integrity = dex.integrity_report();
        assert!(
            integrity.intact,
            "assembled DEX must pass SHA-1 + Adler-32 integrity: {integrity:?}"
        );
        assert!(integrity.adler32_valid);
        assert!(integrity.sha1_valid);

        let idx = dex
            .find_class_def("com.fe.patch.Validator")
            .unwrap()
            .expect("find assembled class");
        let outline = dex.class_outline(idx).expect("outline");
        assert_eq!(outline.methods.len(), 2);
        let is_valid = outline
            .methods
            .iter()
            .find(|m| m.name == "isValid")
            .expect("isValid");
        let code = dex
            .decode_code_item(is_valid.code_off.expect("code_off"))
            .expect("decode code");
        assert_eq!(code.tries.len(), 1);
        assert_eq!(code.tries[0].handlers.len(), 1);
        assert!(
            code.insns
                .iter()
                .any(|i| i.mnemonic == "packed-switch" && i.switch_cases.len() == 2)
        );
        assert!(code.insns.iter().any(|i| {
            i.mnemonic == "fill-array-data"
                && i.array_data
                    .as_ref()
                    .is_some_and(|a| a.element_width == 1 && a.data == b"FE!")
        }));

        // Round-trip: disassemble with FE's own `render_class_smali` and re-assemble!
        let re_smali = dex.render_class_smali(&outline, |_| None);
        let assembled2 = assemble_smali_to_dex(&[&re_smali]).expect("re-assemble FE disasm output");
        let dex2 = DexFile::parse(&assembled2.dex_bytes).expect("re-parse roundtrip DEX");
        assert!(dex2.integrity_report().intact);
    }

    #[test]
    fn roundtrips_fe_fixture_bytecode_dex_and_losslessly_strips_classes() {
        // 1. Roundtrip `sample_bytecode_dex` through `render_class_smali` -> `assemble_smali_to_dex`
        let raw = fe_fixtures::sample_bytecode_dex();
        let dex = DexFile::parse(&raw).expect("parse fixture");
        let outline = dex.class_outline(0).expect("outline");
        let smali = dex.render_class_smali(&outline, |_| None);
        let assembled = assemble_smali_to_dex(&[&smali]).expect("reassemble fixture smali");
        let dex2 = DexFile::parse(&assembled.dex_bytes).expect("parse reassembled");
        assert!(dex2.integrity_report().intact);
        assert_eq!(dex2.class_count(), 1);

        // 2. Losslessly strip 1 of 2 classes from `sample_primary_dex`
        let multi = fe_fixtures::sample_primary_dex();
        let mut drop_set = HashSet::new();
        drop_set.insert("Lcom/fe/demo/ui/MainActivity;".to_string());
        let (stripped, removed) = strip_classes_from_dex(&multi, &drop_set).expect("strip class");
        assert_eq!(removed, 1);
        let stripped_dex = DexFile::parse(&stripped).expect("parse stripped dex");
        assert!(stripped_dex.integrity_report().intact);
        assert_eq!(stripped_dex.class_count(), 1);
        assert!(
            stripped_dex
                .find_class_def("com.fe.demo.ui.MainActivity")
                .unwrap()
                .is_none()
        );
    }
    #[test]
    fn preserves_class_field_and_method_annotations_through_assembly_and_disasm() {
        let smali = r#"
.class public Lcom/fe/patch/Annotated;
.super Ljava/lang/Object;
.annotation runtime Lkotlin/Metadata;
    d1 = {
        "hello",
        "world"
    }
    k = 1
    mv = {2, 1, 0}
    xi = 48
.end annotation
.annotation system Ldalvik/annotation/Signature;
    value = {"Ljava/lang/Object;", "Ljava/lang/Runnable;"}
.end annotation

.field private static final name:Ljava/lang/String;
    .annotation runtime Lcom/google/gson/annotations/SerializedName;
        value = "user_name"
        alternate = {"userName", "username"}
    .end annotation
.end field

.field private static final mode:Lorg/greenrobot/eventbus/ThreadMode;
    .annotation runtime Lfoo/EnumAnn;
        value = Lorg/greenrobot/eventbus/ThreadMode;->MAIN:Lorg/greenrobot/eventbus/ThreadMode;
        cls = Ljava/lang/String;
        flag = true
        count = 7L
        ratio = 1.5f
        nested = .subannotation Lfoo/Nested;
            x = 1
            s = "ok"
        .end subannotation
    .end annotation
.end field

.method public getMsg(Ljava/lang/Object;)V
    .annotation runtime Lorg/greenrobot/eventbus/Subscribe;
        threadMode = Lorg/greenrobot/eventbus/ThreadMode;->MAIN:Lorg/greenrobot/eventbus/ThreadMode;
    .end annotation
    .locals 0
    return-void
.end method
"#;

        let assembled = assemble_smali_to_dex(&[smali]).expect("assemble annotated smali");
        let dex = DexFile::parse(&assembled.dex_bytes).expect("parse annotated dex");
        assert!(dex.integrity_report().intact);
        let idx = dex
            .find_class_def("com.fe.patch.Annotated")
            .unwrap()
            .expect("find class");
        let anns = dex.class_annotations(idx);

        let meta = anns
            .class_annotations
            .iter()
            .find(|a| a.type_name == "kotlin.Metadata")
            .expect("kotlin.Metadata class annotation");
        assert!(meta.elements.contains(&("k".into(), "1".into())));
        assert!(
            meta.elements.contains(&("mv".into(), "{2, 1, 0}".into())),
            "meta elements: {:?}",
            meta.elements
        );
        let d1 = meta
            .elements
            .iter()
            .find(|(k, _)| k == "d1")
            .map(|(_, v)| v.as_str())
            .unwrap();
        assert_eq!(
            d1, "{\"hello\", \"world\"}",
            "array braces must be preserved"
        );

        let signature = anns
            .class_annotations
            .iter()
            .find(|a| a.type_name == "dalvik.annotation.Signature")
            .expect("Signature annotation");
        assert!(signature.elements.iter().any(|(k, v)| {
            k == "value" && v == "{\"Ljava/lang/Object;\", \"Ljava/lang/Runnable;\"}"
        }));

        let name_anns = anns
            .field_annotations
            .iter()
            .find(|(k, _)| k.starts_with("field:com.fe.patch.Annotated#name:"))
            .map(|(_, v)| v)
            .expect("SerializedName field annotation");
        assert_eq!(
            name_anns[0].type_name,
            "com.google.gson.annotations.SerializedName"
        );
        assert!(
            name_anns[0]
                .elements
                .contains(&("value".into(), "\"user_name\"".into()))
        );
        assert!(
            name_anns[0]
                .elements
                .iter()
                .any(|(k, v)| { k == "alternate" && v == "{\"userName\", \"username\"}" })
        );

        let enum_anns = anns
            .field_annotations
            .iter()
            .find(|(k, _)| k.starts_with("field:com.fe.patch.Annotated#mode:"))
            .map(|(_, v)| v)
            .expect("EnumAnn field annotation");
        let enum_val = &enum_anns[0].elements;
        assert!(enum_val.iter().any(|(k, v)| {
            k == "value"
                && v == "Lorg/greenrobot/eventbus/ThreadMode;->MAIN:Lorg/greenrobot/eventbus/ThreadMode;"
        }));
        assert!(
            enum_val
                .iter()
                .any(|(k, v)| k == "cls" && v == "Ljava/lang/String;")
        );
        assert!(enum_val.iter().any(|(k, v)| k == "flag" && v == "true"));
        assert!(enum_val.iter().any(|(k, v)| k == "count" && v == "7L"));
        assert!(enum_val.iter().any(|(k, v)| k == "ratio" && v == "1.5f"));
        assert!(enum_val.iter().any(|(k, v)| {
            k == "nested"
                && v.contains(".subannotation Lfoo/Nested;")
                && v.contains(".end subannotation")
        }));

        let method_anns = anns
            .method_annotations
            .iter()
            .find(|(k, _)| k.starts_with("method:com.fe.patch.Annotated#getMsg("))
            .map(|(_, v)| v)
            .expect("Subscribe method annotation");
        assert_eq!(
            method_anns[0].type_name,
            "org.greenrobot.eventbus.Subscribe"
        );
        assert!(method_anns[0].elements.iter().any(|(k, v)| {
            k == "threadMode"
                && v == "Lorg/greenrobot/eventbus/ThreadMode;->MAIN:Lorg/greenrobot/eventbus/ThreadMode;"
        }));

        // Disassemble with FE and reassemble again: annotations must survive both directions.
        let outline = dex.class_outline(idx).expect("outline");
        let rendered = dex.render_class_smali(&outline, |_| None);
        assert!(rendered.contains(".annotation runtime Lorg/greenrobot/eventbus/Subscribe;"));
        assert!(rendered.contains("d1 = {\"hello\", \"world\"}"));
        let assembled2 = assemble_smali_to_dex(&[&rendered]).expect("reassemble disasm output");
        let dex2 = DexFile::parse(&assembled2.dex_bytes).expect("parse reassembled dex");
        assert!(dex2.integrity_report().intact);
        let idx2 = dex2
            .find_class_def("com.fe.patch.Annotated")
            .unwrap()
            .unwrap();
        let anns2 = dex2.class_annotations(idx2);
        assert_eq!(anns2.class_annotations.len(), 2);
        assert!(anns2.method_annotations.values().any(|v| {
            v.iter()
                .any(|a| a.type_name == "org.greenrobot.eventbus.Subscribe")
        }));
        assert!(
            anns2
                .field_annotations
                .values()
                .flatten()
                .any(|a| a.type_name == "com.google.gson.annotations.SerializedName")
        );
    }
}
