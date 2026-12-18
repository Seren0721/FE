//! Complete Dalvik (DEX 035–041) bytecode decoder, try/catch parser, and Smali renderer.

use crate::{
    ClassOutline, DexError, DexFile, format_type_descriptor, next_uleb, read_u16, read_u32,
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fmt {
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
    F45cc,
    F4rcc,
    F51l,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RefKind {
    String,
    Type,
    Field,
    Method,
    Proto,
    CallSite,
    MethodHandle,
}

#[derive(Debug, Clone, Serialize)]
pub struct ArrayDataPayload {
    pub element_width: u16,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DecodedInsn {
    pub pc: u32,
    pub width: u16,
    pub opcode: u8,
    pub mnemonic: &'static str,
    pub regs: Vec<u16>,
    pub literal: Option<i64>,
    pub branch_target: Option<u32>,
    pub ref_kind: Option<RefKind>,
    pub ref_index: Option<u32>,
    pub switch_cases: Vec<(i32, u32)>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload_target: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub array_data: Option<ArrayDataPayload>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub raw_units: Vec<u16>,
    pub is_payload: bool,
}

impl DecodedInsn {
    pub fn is_return(&self) -> bool {
        matches!(self.opcode, 0x0e..=0x11)
    }

    pub fn is_throw(&self) -> bool {
        self.opcode == 0x27
    }

    pub fn is_unconditional_goto(&self) -> bool {
        matches!(self.opcode, 0x28..=0x2a)
    }

    pub fn is_conditional_branch(&self) -> bool {
        matches!(self.opcode, 0x32..=0x3d)
    }

    pub fn is_switch(&self) -> bool {
        matches!(self.opcode, 0x2b | 0x2c)
    }

    pub fn is_invoke(&self) -> bool {
        matches!(self.opcode, 0x6e..=0x72 | 0x74..=0x78 | 0xfa..=0xfc)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CatchHandler {
    /// `None` represents a `catchall` handler.
    pub exception_type: Option<String>,
    pub handler_pc: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct TryCatchBlock {
    pub start_pc: u32,
    pub end_pc: u32,
    pub handlers: Vec<CatchHandler>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MethodCode {
    pub code_off: u32,
    pub registers_size: u16,
    pub ins_size: u16,
    pub outs_size: u16,
    pub insns_size: u32,
    pub insns: Vec<DecodedInsn>,
    pub tries: Vec<TryCatchBlock>,
}

fn opcode_spec(op: u8) -> (&'static str, Fmt, Option<RefKind>) {
    use Fmt::*;
    use RefKind::*;
    match op {
        0x00 => ("nop", F10x, None),
        0x01 => ("move", F12x, None),
        0x02 => ("move/from16", F22x, None),
        0x03 => ("move/16", F32x, None),
        0x04 => ("move-wide", F12x, None),
        0x05 => ("move-wide/from16", F22x, None),
        0x06 => ("move-wide/16", F32x, None),
        0x07 => ("move-object", F12x, None),
        0x08 => ("move-object/from16", F22x, None),
        0x09 => ("move-object/16", F32x, None),
        0x0a => ("move-result", F11x, None),
        0x0b => ("move-result-wide", F11x, None),
        0x0c => ("move-result-object", F11x, None),
        0x0d => ("move-exception", F11x, None),
        0x0e => ("return-void", F10x, None),
        0x0f => ("return", F11x, None),
        0x10 => ("return-wide", F11x, None),
        0x11 => ("return-object", F11x, None),
        0x12 => ("const/4", F11n, None),
        0x13 => ("const/16", F21s, None),
        0x14 => ("const", F31i, None),
        0x15 => ("const/high16", F21h, None),
        0x16 => ("const-wide/16", F21s, None),
        0x17 => ("const-wide/32", F31i, None),
        0x18 => ("const-wide", F51l, None),
        0x19 => ("const-wide/high16", F21h, None),
        0x1a => ("const-string", F21c, Some(String)),
        0x1b => ("const-string/jumbo", F31c, Some(String)),
        0x1c => ("const-class", F21c, Some(Type)),
        0x1d => ("monitor-enter", F11x, None),
        0x1e => ("monitor-exit", F11x, None),
        0x1f => ("check-cast", F21c, Some(Type)),
        0x20 => ("instance-of", F22c, Some(Type)),
        0x21 => ("array-length", F12x, None),
        0x22 => ("new-instance", F21c, Some(Type)),
        0x23 => ("new-array", F22c, Some(Type)),
        0x24 => ("filled-new-array", F35c, Some(Type)),
        0x25 => ("filled-new-array/range", F3rc, Some(Type)),
        0x26 => ("fill-array-data", F31t, None),
        0x27 => ("throw", F11x, None),
        0x28 => ("goto", F10t, None),
        0x29 => ("goto/16", F20t, None),
        0x2a => ("goto/32", F30t, None),
        0x2b => ("packed-switch", F31t, None),
        0x2c => ("sparse-switch", F31t, None),
        0x2d => ("cmpl-float", F23x, None),
        0x2e => ("cmpg-float", F23x, None),
        0x2f => ("cmpl-double", F23x, None),
        0x30 => ("cmpg-double", F23x, None),
        0x31 => ("cmp-long", F23x, None),
        0x32 => ("if-eq", F22t, None),
        0x33 => ("if-ne", F22t, None),
        0x34 => ("if-lt", F22t, None),
        0x35 => ("if-ge", F22t, None),
        0x36 => ("if-gt", F22t, None),
        0x37 => ("if-le", F22t, None),
        0x38 => ("if-eqz", F21t, None),
        0x39 => ("if-nez", F21t, None),
        0x3a => ("if-ltz", F21t, None),
        0x3b => ("if-gez", F21t, None),
        0x3c => ("if-gtz", F21t, None),
        0x3d => ("if-lez", F21t, None),
        0x44 => ("aget", F23x, None),
        0x45 => ("aget-wide", F23x, None),
        0x46 => ("aget-object", F23x, None),
        0x47 => ("aget-boolean", F23x, None),
        0x48 => ("aget-byte", F23x, None),
        0x49 => ("aget-char", F23x, None),
        0x4a => ("aget-short", F23x, None),
        0x4b => ("aput", F23x, None),
        0x4c => ("aput-wide", F23x, None),
        0x4d => ("aput-object", F23x, None),
        0x4e => ("aput-boolean", F23x, None),
        0x4f => ("aput-byte", F23x, None),
        0x50 => ("aput-char", F23x, None),
        0x51 => ("aput-short", F23x, None),
        0x52 => ("iget", F22c, Some(Field)),
        0x53 => ("iget-wide", F22c, Some(Field)),
        0x54 => ("iget-object", F22c, Some(Field)),
        0x55 => ("iget-boolean", F22c, Some(Field)),
        0x56 => ("iget-byte", F22c, Some(Field)),
        0x57 => ("iget-char", F22c, Some(Field)),
        0x58 => ("iget-short", F22c, Some(Field)),
        0x59 => ("iput", F22c, Some(Field)),
        0x5a => ("iput-wide", F22c, Some(Field)),
        0x5b => ("iput-object", F22c, Some(Field)),
        0x5c => ("iput-boolean", F22c, Some(Field)),
        0x5d => ("iput-byte", F22c, Some(Field)),
        0x5e => ("iput-char", F22c, Some(Field)),
        0x5f => ("iput-short", F22c, Some(Field)),
        0x60 => ("sget", F21c, Some(Field)),
        0x61 => ("sget-wide", F21c, Some(Field)),
        0x62 => ("sget-object", F21c, Some(Field)),
        0x63 => ("sget-boolean", F21c, Some(Field)),
        0x64 => ("sget-byte", F21c, Some(Field)),
        0x65 => ("sget-char", F21c, Some(Field)),
        0x66 => ("sget-short", F21c, Some(Field)),
        0x67 => ("sput", F21c, Some(Field)),
        0x68 => ("sput-wide", F21c, Some(Field)),
        0x69 => ("sput-object", F21c, Some(Field)),
        0x6a => ("sput-boolean", F21c, Some(Field)),
        0x6b => ("sput-byte", F21c, Some(Field)),
        0x6c => ("sput-char", F21c, Some(Field)),
        0x6d => ("sput-short", F21c, Some(Field)),
        0x6e => ("invoke-virtual", F35c, Some(Method)),
        0x6f => ("invoke-super", F35c, Some(Method)),
        0x70 => ("invoke-direct", F35c, Some(Method)),
        0x71 => ("invoke-static", F35c, Some(Method)),
        0x72 => ("invoke-interface", F35c, Some(Method)),
        0x74 => ("invoke-virtual/range", F3rc, Some(Method)),
        0x75 => ("invoke-super/range", F3rc, Some(Method)),
        0x76 => ("invoke-direct/range", F3rc, Some(Method)),
        0x77 => ("invoke-static/range", F3rc, Some(Method)),
        0x78 => ("invoke-interface/range", F3rc, Some(Method)),
        0x7b => ("neg-int", F12x, None),
        0x7c => ("not-int", F12x, None),
        0x7d => ("neg-long", F12x, None),
        0x7e => ("not-long", F12x, None),
        0x7f => ("neg-float", F12x, None),
        0x80 => ("neg-double", F12x, None),
        0x81 => ("int-to-long", F12x, None),
        0x82 => ("int-to-float", F12x, None),
        0x83 => ("int-to-double", F12x, None),
        0x84 => ("long-to-int", F12x, None),
        0x85 => ("long-to-float", F12x, None),
        0x86 => ("long-to-double", F12x, None),
        0x87 => ("float-to-int", F12x, None),
        0x88 => ("float-to-long", F12x, None),
        0x89 => ("float-to-double", F12x, None),
        0x8a => ("double-to-int", F12x, None),
        0x8b => ("double-to-long", F12x, None),
        0x8c => ("double-to-float", F12x, None),
        0x8d => ("int-to-byte", F12x, None),
        0x8e => ("int-to-char", F12x, None),
        0x8f => ("int-to-short", F12x, None),
        0x90 => ("add-int", F23x, None),
        0x91 => ("sub-int", F23x, None),
        0x92 => ("mul-int", F23x, None),
        0x93 => ("div-int", F23x, None),
        0x94 => ("rem-int", F23x, None),
        0x95 => ("and-int", F23x, None),
        0x96 => ("or-int", F23x, None),
        0x97 => ("xor-int", F23x, None),
        0x98 => ("shl-int", F23x, None),
        0x99 => ("shr-int", F23x, None),
        0x9a => ("ushr-int", F23x, None),
        0x9b => ("add-long", F23x, None),
        0x9c => ("sub-long", F23x, None),
        0x9d => ("mul-long", F23x, None),
        0x9e => ("div-long", F23x, None),
        0x9f => ("rem-long", F23x, None),
        0xa0 => ("and-long", F23x, None),
        0xa1 => ("or-long", F23x, None),
        0xa2 => ("xor-long", F23x, None),
        0xa3 => ("shl-long", F23x, None),
        0xa4 => ("shr-long", F23x, None),
        0xa5 => ("ushr-long", F23x, None),
        0xa6 => ("add-float", F23x, None),
        0xa7 => ("sub-float", F23x, None),
        0xa8 => ("mul-float", F23x, None),
        0xa9 => ("div-float", F23x, None),
        0xaa => ("rem-float", F23x, None),
        0xab => ("add-double", F23x, None),
        0xac => ("sub-double", F23x, None),
        0xad => ("mul-double", F23x, None),
        0xae => ("div-double", F23x, None),
        0xaf => ("rem-double", F23x, None),
        0xb0 => ("add-int/2addr", F12x, None),
        0xb1 => ("sub-int/2addr", F12x, None),
        0xb2 => ("mul-int/2addr", F12x, None),
        0xb3 => ("div-int/2addr", F12x, None),
        0xb4 => ("rem-int/2addr", F12x, None),
        0xb5 => ("and-int/2addr", F12x, None),
        0xb6 => ("or-int/2addr", F12x, None),
        0xb7 => ("xor-int/2addr", F12x, None),
        0xb8 => ("shl-int/2addr", F12x, None),
        0xb9 => ("shr-int/2addr", F12x, None),
        0xba => ("ushr-int/2addr", F12x, None),
        0xbb => ("add-long/2addr", F12x, None),
        0xbc => ("sub-long/2addr", F12x, None),
        0xbd => ("mul-long/2addr", F12x, None),
        0xbe => ("div-long/2addr", F12x, None),
        0xbf => ("rem-long/2addr", F12x, None),
        0xc0 => ("and-long/2addr", F12x, None),
        0xc1 => ("or-long/2addr", F12x, None),
        0xc2 => ("xor-long/2addr", F12x, None),
        0xc3 => ("shl-long/2addr", F12x, None),
        0xc4 => ("shr-long/2addr", F12x, None),
        0xc5 => ("ushr-long/2addr", F12x, None),
        0xc6 => ("add-float/2addr", F12x, None),
        0xc7 => ("sub-float/2addr", F12x, None),
        0xc8 => ("mul-float/2addr", F12x, None),
        0xc9 => ("div-float/2addr", F12x, None),
        0xca => ("rem-float/2addr", F12x, None),
        0xcb => ("add-double/2addr", F12x, None),
        0xcc => ("sub-double/2addr", F12x, None),
        0xcd => ("mul-double/2addr", F12x, None),
        0xce => ("div-double/2addr", F12x, None),
        0xcf => ("rem-double/2addr", F12x, None),
        0xd0 => ("add-int/lit16", F22s, None),
        0xd1 => ("rsub-int", F22s, None),
        0xd2 => ("mul-int/lit16", F22s, None),
        0xd3 => ("div-int/lit16", F22s, None),
        0xd4 => ("rem-int/lit16", F22s, None),
        0xd5 => ("and-int/lit16", F22s, None),
        0xd6 => ("or-int/lit16", F22s, None),
        0xd7 => ("xor-int/lit16", F22s, None),
        0xd8 => ("add-int/lit8", F22b, None),
        0xd9 => ("rsub-int/lit8", F22b, None),
        0xda => ("mul-int/lit8", F22b, None),
        0xdb => ("div-int/lit8", F22b, None),
        0xdc => ("rem-int/lit8", F22b, None),
        0xdd => ("and-int/lit8", F22b, None),
        0xde => ("or-int/lit8", F22b, None),
        0xdf => ("xor-int/lit8", F22b, None),
        0xe0 => ("shl-int/lit8", F22b, None),
        0xe1 => ("shr-int/lit8", F22b, None),
        0xe2 => ("ushr-int/lit8", F22b, None),
        0xfa => ("invoke-polymorphic", F45cc, Some(Method)),
        0xfb => ("invoke-polymorphic/range", F4rcc, Some(Method)),
        0xfc => ("invoke-custom", F35c, Some(CallSite)),
        0xfd => ("invoke-custom/range", F3rc, Some(CallSite)),
        0xfe => ("const-method-handle", F21c, Some(MethodHandle)),
        0xff => ("const-method-type", F21c, Some(Proto)),
        _ => ("unused", F10x, None),
    }
}

impl<'a> DexFile<'a> {
    /// Decodes a `code_item` at byte offset `code_off` into structured Dalvik instructions and try/catch blocks
    /// including `raw_units` for raw-hex disassembly rendering.
    pub fn decode_code_item(&self, code_off: u32) -> Result<MethodCode, DexError> {
        self.decode_code_item_inner(code_off, true)
    }

    /// Lightweight `code_item` decoder that omits per-instruction `raw_units` allocations.
    /// Used by bulk decompilation, Smali rendering, and XRef scanning.
    pub fn decode_code_item_light(&self, code_off: u32) -> Result<MethodCode, DexError> {
        self.decode_code_item_inner(code_off, false)
    }

    fn decode_code_item_inner(
        &self,
        code_off: u32,
        include_raw_units: bool,
    ) -> Result<MethodCode, DexError> {
        let base = code_off as usize;
        if base + 16 > self.data.len() {
            return Err(DexError::MalformedData(base));
        }
        let registers_size = read_u16(self.data, base).unwrap();
        let ins_size = read_u16(self.data, base + 2).unwrap();
        let outs_size = read_u16(self.data, base + 4).unwrap();
        let tries_size = read_u16(self.data, base + 6).unwrap();
        let insns_size = read_u32(self.data, base + 12).unwrap();

        let insns_byte_start = base + 16;
        let insns_byte_len = (insns_size as usize)
            .checked_mul(2)
            .ok_or(DexError::MalformedData(base))?;
        let insns_byte_end = insns_byte_start
            .checked_add(insns_byte_len)
            .ok_or(DexError::MalformedData(base))?;
        if insns_byte_end > self.data.len() {
            return Err(DexError::MalformedData(insns_byte_start));
        }

        let mut units = Vec::with_capacity(insns_size as usize);
        for i in 0..insns_size as usize {
            units.push(read_u16(self.data, insns_byte_start + i * 2).unwrap());
        }

        let insns = decode_instruction_stream_inner(&units, include_raw_units);
        let tries = if tries_size > 0 {
            let mut tries_off = insns_byte_end;
            if !insns_size.is_multiple_of(2) {
                tries_off += 2; // 4-byte alignment padding
            }
            self.parse_tries(tries_off, tries_size as usize)
        } else {
            Vec::new()
        };

        Ok(MethodCode {
            code_off,
            registers_size,
            ins_size,
            outs_size,
            insns_size,
            insns,
            tries,
        })
    }

    fn parse_tries(&self, tries_off: usize, tries_size: usize) -> Vec<TryCatchBlock> {
        let tries_bytes = tries_size.saturating_mul(8);
        let handlers_base = tries_off.saturating_add(tries_bytes);
        if handlers_base > self.data.len() {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(tries_size);
        for i in 0..tries_size {
            let off = tries_off + i * 8;
            let start_pc = read_u32(self.data, off).unwrap_or(0);
            let insn_count = read_u16(self.data, off + 4).unwrap_or(0) as u32;
            let handler_off = read_u16(self.data, off + 6).unwrap_or(0) as usize;
            let mut pos = handlers_base.saturating_add(handler_off);
            let mut handlers = Vec::new();
            if pos < self.data.len()
                && let Some((size_signed, n)) = read_sleb128(&self.data[pos..])
            {
                pos += n;
                let pair_count = size_signed.unsigned_abs() as usize;
                for _ in 0..pair_count.min(256) {
                    let Ok(type_idx) = next_uleb(self.data, &mut pos) else {
                        break;
                    };
                    let Ok(addr) = next_uleb(self.data, &mut pos) else {
                        break;
                    };
                    let exc_type = self
                        .get_type_descriptor(type_idx)
                        .ok()
                        .map(|d| format_type_descriptor(&d));
                    handlers.push(CatchHandler {
                        exception_type: exc_type,
                        handler_pc: addr,
                    });
                }
                if size_signed <= 0
                    && let Ok(catch_all_pc) = next_uleb(self.data, &mut pos)
                {
                    handlers.push(CatchHandler {
                        exception_type: None,
                        handler_pc: catch_all_pc,
                    });
                }
            }
            out.push(TryCatchBlock {
                start_pc,
                end_pc: start_pc.saturating_add(insn_count),
                handlers,
            });
        }
        out
    }

    /// Renders complete, `baksmali`-grade Smali disassembly for a decoded method body,
    /// including `.registers`, `.param`, `.line`, `:try_start_N`/`:try_end_N`, `.catch`/`.catchall`,
    /// `.packed-switch`, `.sparse-switch`, `.array-data`, and inline Android resource comments.
    pub fn render_smali<F>(&self, code: &MethodCode, resolve_res: F) -> String
    where
        F: Fn(u32) -> Option<String>,
    {
        self.render_smali_with_hex(code, resolve_res, false)
    }

    /// Same as `render_smali`, with optional `dexdump -d`-style 16-bit raw bytecode hex column.
    pub fn render_smali_with_hex<F>(
        &self,
        code: &MethodCode,
        resolve_res: F,
        show_raw_hex: bool,
    ) -> String
    where
        F: Fn(u32) -> Option<String>,
    {
        let mut labels: BTreeSet<u32> = BTreeSet::new();
        let mut try_starts: BTreeMap<u32, Vec<usize>> = BTreeMap::new();
        let mut try_ends: BTreeMap<u32, Vec<usize>> = BTreeMap::new();
        type PayloadRefEntry = (u8, Vec<(i32, u32)>, Option<ArrayDataPayload>);
        let mut payload_refs: BTreeMap<u32, PayloadRefEntry> = BTreeMap::new();

        for insn in &code.insns {
            if let Some(t) = insn.branch_target {
                labels.insert(t);
            }
            for &(_, t) in &insn.switch_cases {
                labels.insert(t);
            }
            if let Some(pt) = insn.payload_target {
                payload_refs.insert(
                    pt,
                    (
                        insn.opcode,
                        insn.switch_cases.clone(),
                        insn.array_data.clone(),
                    ),
                );
            }
        }
        for (ti, t) in code.tries.iter().enumerate() {
            try_starts.entry(t.start_pc).or_default().push(ti);
            try_ends.entry(t.end_pc).or_default().push(ti);
            for h in &t.handlers {
                labels.insert(h.handler_pc);
            }
        }

        let dbg = if code.code_off > 0 {
            self.decode_debug_info(code.code_off)
        } else {
            None
        };

        let mut out = format!(
            "    .registers {} # ins={} outs={} insns={}\n",
            code.registers_size, code.ins_size, code.outs_size, code.insns_size
        );
        if let Some(ref d) = dbg {
            let param_base = code.registers_size.saturating_sub(code.ins_size);
            for (idx, pname) in d.param_names.iter().enumerate() {
                if let Some(name) = pname {
                    let preg = param_base.saturating_add(idx as u16);
                    out.push_str(&format!("    .param v{preg}, \"{name}\"\n"));
                }
            }
        }

        let mut emitted_try_ends: BTreeSet<usize> = BTreeSet::new();

        for insn in &code.insns {
            if insn.is_payload {
                continue;
            }
            if let Some(end_ids) = try_ends.get(&insn.pc) {
                for &ti in end_ids {
                    if emitted_try_ends.insert(ti) {
                        out.push_str(&format!("    :try_end_{ti}\n"));
                        for h in &code.tries[ti].handlers {
                            match &h.exception_type {
                                Some(exc) => {
                                    let desc = format!("L{};", exc.replace('.', "/"));
                                    out.push_str(&format!(
                                        "    .catch {desc} {{:try_start_{ti} .. :try_end_{ti}}} :L_{:04x}\n",
                                        h.handler_pc
                                    ));
                                }
                                None => {
                                    out.push_str(&format!(
                                        "    .catchall {{:try_start_{ti} .. :try_end_{ti}}} :L_{:04x}\n",
                                        h.handler_pc
                                    ));
                                }
                            }
                        }
                    }
                }
            }
            if let Some(start_ids) = try_starts.get(&insn.pc) {
                for &ti in start_ids {
                    out.push_str(&format!("    :try_start_{ti}\n"));
                }
            }
            if labels.contains(&insn.pc) {
                out.push_str(&format!("    :L_{:04x}\n", insn.pc));
            }
            if let Some(ref d) = dbg
                && let Some(&src_line) = d.line_numbers.get(&insn.pc)
            {
                out.push_str(&format!("    .line {src_line}\n"));
            }

            let regs_str = format_regs(insn);
            let mut line = if show_raw_hex {
                let hex_col: String = insn
                    .raw_units
                    .iter()
                    .take(5)
                    .map(|u| format!("{u:04x}"))
                    .collect::<Vec<_>>()
                    .join(" ");
                format!("    {:04x}: {:<24} | {}", insn.pc, hex_col, insn.mnemonic)
            } else {
                format!("    {:04x}: {}", insn.pc, insn.mnemonic)
            };
            if !regs_str.is_empty() {
                line.push(' ');
                line.push_str(&regs_str);
            }
            if let Some(lit) = insn.literal {
                if !regs_str.is_empty() {
                    line.push_str(", ");
                } else {
                    line.push(' ');
                }
                if lit < 0 {
                    line.push_str(&format!("-0x{:x}", lit.unsigned_abs()));
                } else {
                    line.push_str(&format!("0x{lit:x}"));
                }
                if (0x7f00_0000..=0x7fff_ffff).contains(&lit)
                    && let Some(resolved) = resolve_res(lit as u32)
                {
                    line.push_str(&format!(" # {resolved}"));
                }
            }
            if let Some(target) = insn.branch_target {
                if !regs_str.is_empty() {
                    line.push_str(", ");
                } else {
                    line.push(' ');
                }
                line.push_str(&format!(":L_{target:04x}"));
            }
            if let Some(pt) = insn.payload_target {
                if !regs_str.is_empty() {
                    line.push_str(", ");
                } else {
                    line.push(' ');
                }
                let pfx = match insn.opcode {
                    0x2b => ":pswitch_data",
                    0x2c => ":sswitch_data",
                    _ => ":array_data",
                };
                line.push_str(&format!("{pfx}_{pt:04x}"));
            }
            if let (Some(kind), Some(idx)) = (insn.ref_kind, insn.ref_index) {
                if !regs_str.is_empty() {
                    line.push_str(", ");
                } else {
                    line.push(' ');
                }
                line.push_str(&self.format_ref(kind, idx));
            }
            out.push_str(&line);
            out.push('\n');
        }

        // Emit any trailing `:try_end_N` positioned at the end of the instruction stream
        for (ti, t) in code.tries.iter().enumerate() {
            if emitted_try_ends.insert(ti) {
                out.push_str(&format!("    :try_end_{ti}\n"));
                for h in &t.handlers {
                    match &h.exception_type {
                        Some(exc) => {
                            let desc = format!("L{};", exc.replace('.', "/"));
                            out.push_str(&format!(
                                "    .catch {desc} {{:try_start_{ti} .. :try_end_{ti}}} :L_{:04x}\n",
                                h.handler_pc
                            ));
                        }
                        None => {
                            out.push_str(&format!(
                                "    .catchall {{:try_start_{ti} .. :try_end_{ti}}} :L_{:04x}\n",
                                h.handler_pc
                            ));
                        }
                    }
                }
            }
        }

        // Emit standard `baksmali` payload tables (`.packed-switch`, `.sparse-switch`, `.array-data`)
        for (pt, (op, cases, array_data)) in payload_refs {
            match op {
                0x2b if !cases.is_empty() => {
                    let first_key = cases[0].0;
                    out.push_str(&format!(
                        "\n    :pswitch_data_{pt:04x}\n    .packed-switch 0x{:x}\n",
                        first_key
                    ));
                    for (_, target) in cases {
                        out.push_str(&format!("        :L_{target:04x}\n"));
                    }
                    out.push_str("    .end packed-switch\n");
                }
                0x2c if !cases.is_empty() => {
                    out.push_str(&format!(
                        "\n    :sswitch_data_{pt:04x}\n    .sparse-switch\n"
                    ));
                    for (k, target) in cases {
                        out.push_str(&format!("        0x{k:x} -> :L_{target:04x}\n"));
                    }
                    out.push_str("    .end sparse-switch\n");
                }
                0x26 => {
                    if let Some(arr) = array_data {
                        out.push_str(&format!(
                            "\n    :array_data_{pt:04x}\n    .array-data {}\n",
                            arr.element_width
                        ));
                        let w = (arr.element_width as usize).max(1);
                        let mut i = 0;
                        let limit = arr.data.len().min(4096);
                        while i + w <= limit {
                            let mut v: u64 = 0;
                            for j in 0..w.min(8) {
                                v |= (arr.data[i + j] as u64) << (j * 8);
                            }
                            let suffix = match w {
                                1 => "t",
                                2 => "s",
                                8 => "L",
                                _ => "",
                            };
                            out.push_str(&format!("        0x{v:x}{suffix}\n"));
                            i += w;
                        }
                        if arr.data.len() > limit {
                            out.push_str(&format!(
                                "        # ... ({} bytes total)\n",
                                arr.data.len()
                            ));
                        }
                        out.push_str("    .end array-data\n");
                    }
                }
                _ => {}
            }
        }
        out
    }

    /// Renders a complete `baksmali`-standard `.smali` class file (`.class`, `.super`, `.source`,
    /// `.implements`, class/field/method `.annotation` blocks, `.field`, and full `.method` bodies).
    pub fn render_class_smali<F>(&self, outline: &ClassOutline, resolve_res: F) -> String
    where
        F: Fn(u32) -> Option<String>,
    {
        let flags = if outline.access_flags.is_empty() {
            String::new()
        } else {
            format!("{} ", outline.access_flags.join(" "))
        };
        let mut out = format!(".class {flags}{}\n", outline.descriptor);
        if let Some(ref sup) = outline.super_class {
            let sup_desc = java_type_to_descriptor(sup);
            out.push_str(&format!(".super {sup_desc}\n"));
        }
        if let Some(ref src) = outline.source_file {
            out.push_str(&format!(".source \"{src}\"\n"));
        }
        if !outline.interfaces.is_empty() {
            out.push('\n');
            for iface in &outline.interfaces {
                out.push_str(&format!(".implements {}\n", java_type_to_descriptor(iface)));
            }
        }

        let class_anns = if outline.class_def_idx != u32::MAX {
            self.class_annotations(outline.class_def_idx)
        } else {
            self.class_annotations_by_name(&outline.name)
        };
        if !class_anns.class_annotations.is_empty() {
            out.push_str("\n# annotations\n");
            for ann in &class_anns.class_annotations {
                out.push_str(&ann.format_smali(""));
            }
        }

        if !outline.fields.is_empty() {
            out.push_str("\n# fields\n");
            for f in &outline.fields {
                let fflags = if f.access_flags.is_empty() {
                    String::new()
                } else {
                    format!("{} ", f.access_flags.join(" "))
                };
                if let Some(ref val) = f.initial_value {
                    out.push_str(&format!(
                        ".field {fflags}{}:{} = {val}\n",
                        f.name,
                        java_type_to_descriptor(&f.field_type)
                    ));
                } else {
                    out.push_str(&format!(
                        ".field {fflags}{}:{}\n",
                        f.name,
                        java_type_to_descriptor(&f.field_type)
                    ));
                }
                if let Some(fanns) = class_anns.field_annotations.get(&f.canonical_id) {
                    for ann in fanns {
                        out.push_str(&ann.format_smali("    "));
                    }
                    out.push_str(".end field\n");
                }
            }
        }

        if !outline.methods.is_empty() {
            out.push_str("\n# methods\n");
            for m in &outline.methods {
                let mflags = if m.access_flags.is_empty() {
                    String::new()
                } else {
                    format!("{} ", m.access_flags.join(" "))
                };
                let params_desc: String = m
                    .params
                    .iter()
                    .map(|p| java_type_to_descriptor(p))
                    .collect();
                let ret_desc = java_type_to_descriptor(&m.return_type);
                out.push_str(&format!(
                    ".method {mflags}{}({params_desc}){ret_desc}\n",
                    m.name
                ));
                if let Some(manns) = class_anns.method_annotations.get(&m.canonical_id) {
                    for ann in manns {
                        out.push_str(&ann.format_smali("    "));
                    }
                }
                if let Some(off) = m.code_off
                    && let Ok(code) = self.decode_code_item_light(off)
                {
                    out.push_str(&self.render_smali(&code, &resolve_res));
                }
                out.push_str(".end method\n\n");
            }
        }
        out
    }

    pub fn format_ref(&self, kind: RefKind, idx: u32) -> String {
        match kind {
            RefKind::String => self
                .get_string(idx)
                .map(|s| format!("{s:?}"))
                .unwrap_or_else(|_| format!("string#{idx}")),
            RefKind::Type => self
                .get_type_descriptor(idx)
                .unwrap_or_else(|_| format!("type#{idx}")),
            RefKind::Field => self
                .get_field_ref(idx)
                .map(|(c, t, n)| format!("{c}->{n}:{t}"))
                .unwrap_or_else(|_| format!("field#{idx}")),
            RefKind::Method => self
                .get_method_ref(idx)
                .map(|(c, params, ret, n)| format!("{c}->{n}({}):{ret}", params.join(",")))
                .unwrap_or_else(|_| format!("method#{idx}")),
            RefKind::Proto => self
                .get_proto(idx)
                .map(|(params, ret)| format!("({}):{ret}", params.join(",")))
                .unwrap_or_else(|_| format!("proto#{idx}")),
            RefKind::CallSite => format!("call_site#{idx}"),
            RefKind::MethodHandle => format!("method_handle#{idx}"),
        }
    }
}

fn format_regs(insn: &DecodedInsn) -> String {
    if insn.is_invoke() || matches!(insn.opcode, 0x24 | 0x25) {
        let joined: Vec<String> = insn.regs.iter().map(|r| format!("v{r}")).collect();
        format!("{{{}}}", joined.join(", "))
    } else {
        insn.regs
            .iter()
            .map(|r| format!("v{r}"))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

pub fn decode_instruction_stream(units: &[u16]) -> Vec<DecodedInsn> {
    decode_instruction_stream_inner(units, true)
}

fn decode_instruction_stream_inner(units: &[u16], include_raw_units: bool) -> Vec<DecodedInsn> {
    let mut out = Vec::with_capacity(units.len() / 2 + 1);
    let mut pc = 0usize;

    while pc < units.len() {
        let u0 = units[pc];
        // Handle Dalvik pseudo-instruction payloads embedded in code stream.
        if u0 == 0x0100 && pc + 2 <= units.len() {
            // packed-switch-payload: size (u16), first_key (i32), targets ([i32; size])
            let size = units[pc + 1] as usize;
            let width = (4 + size * 2).min(units.len() - pc);
            out.push(DecodedInsn {
                pc: pc as u32,
                width: width as u16,
                opcode: 0x00,
                mnemonic: "packed-switch-payload",
                regs: Vec::new(),
                literal: None,
                branch_target: None,
                ref_kind: None,
                ref_index: None,
                switch_cases: Vec::new(),
                payload_target: None,
                array_data: None,
                raw_units: Vec::new(),
                is_payload: true,
            });
            pc += width.max(1);
            continue;
        }
        if u0 == 0x0200 && pc + 2 <= units.len() {
            // sparse-switch-payload: size (u16), keys ([i32; size]), targets ([i32; size])
            let size = units[pc + 1] as usize;
            let width = (2 + size * 4).min(units.len() - pc);
            out.push(DecodedInsn {
                pc: pc as u32,
                width: width as u16,
                opcode: 0x00,
                mnemonic: "sparse-switch-payload",
                regs: Vec::new(),
                literal: None,
                branch_target: None,
                ref_kind: None,
                ref_index: None,
                switch_cases: Vec::new(),
                payload_target: None,
                array_data: None,
                raw_units: Vec::new(),
                is_payload: true,
            });
            pc += width.max(1);
            continue;
        }
        if u0 == 0x0300 && pc + 4 <= units.len() {
            // fill-array-data-payload: element_width (u16), size (u32), data
            let elem_w = units[pc + 1] as usize;
            let count = (units[pc + 2] as usize) | ((units[pc + 3] as usize) << 16);
            let data_units = elem_w.saturating_mul(count).div_ceil(2);
            let width = (4 + data_units).min(units.len() - pc);
            out.push(DecodedInsn {
                pc: pc as u32,
                width: width as u16,
                opcode: 0x00,
                mnemonic: "fill-array-data-payload",
                regs: Vec::new(),
                literal: None,
                branch_target: None,
                ref_kind: None,
                ref_index: None,
                switch_cases: Vec::new(),
                payload_target: None,
                array_data: None,
                raw_units: Vec::new(),
                is_payload: true,
            });
            pc += width.max(1);
            continue;
        }

        let op = (u0 & 0xff) as u8;
        let hi = (u0 >> 8) as u8;
        let (mnemonic, fmt, ref_kind) = opcode_spec(op);

        let mut regs = Vec::new();
        let mut literal: Option<i64> = None;
        let mut branch_target: Option<u32> = None;
        let mut ref_index: Option<u32> = None;
        let mut switch_cases: Vec<(i32, u32)> = Vec::new();
        let mut payload_target: Option<u32> = None;
        let mut array_data: Option<ArrayDataPayload> = None;

        let width: usize = match fmt {
            Fmt::F10x => 1,
            Fmt::F12x => {
                regs.push((hi & 0x0f) as u16);
                regs.push((hi >> 4) as u16);
                1
            }
            Fmt::F11n => {
                regs.push((hi & 0x0f) as u16);
                let imm4 = ((hi as i8) >> 4) as i64;
                literal = Some(imm4);
                1
            }
            Fmt::F11x => {
                regs.push(hi as u16);
                1
            }
            Fmt::F10t => {
                let rel = (hi as i8) as i32;
                branch_target = Some((pc as i32 + rel).max(0) as u32);
                1
            }
            Fmt::F20t => {
                if pc + 2 <= units.len() {
                    let rel = (units[pc + 1] as i16) as i32;
                    branch_target = Some((pc as i32 + rel).max(0) as u32);
                }
                2
            }
            Fmt::F22x => {
                if pc + 2 <= units.len() {
                    regs.push(hi as u16);
                    regs.push(units[pc + 1]);
                }
                2
            }
            Fmt::F21t => {
                if pc + 2 <= units.len() {
                    regs.push(hi as u16);
                    let rel = (units[pc + 1] as i16) as i32;
                    branch_target = Some((pc as i32 + rel).max(0) as u32);
                }
                2
            }
            Fmt::F21s => {
                if pc + 2 <= units.len() {
                    regs.push(hi as u16);
                    literal = Some((units[pc + 1] as i16) as i64);
                }
                2
            }
            Fmt::F21h => {
                if pc + 2 <= units.len() {
                    regs.push(hi as u16);
                    let v = units[pc + 1] as i64;
                    literal = Some(if op == 0x19 {
                        v << 48
                    } else {
                        (v as i32 as i64) << 16
                    });
                }
                2
            }
            Fmt::F21c => {
                if pc + 2 <= units.len() {
                    regs.push(hi as u16);
                    ref_index = Some(units[pc + 1] as u32);
                }
                2
            }
            Fmt::F23x => {
                if pc + 2 <= units.len() {
                    regs.push(hi as u16);
                    regs.push(units[pc + 1] & 0xff);
                    regs.push(units[pc + 1] >> 8);
                }
                2
            }
            Fmt::F22b => {
                if pc + 2 <= units.len() {
                    regs.push(hi as u16);
                    regs.push(units[pc + 1] & 0xff);
                    literal = Some(((units[pc + 1] >> 8) as i8) as i64);
                }
                2
            }
            Fmt::F22t => {
                if pc + 2 <= units.len() {
                    regs.push((hi & 0x0f) as u16);
                    regs.push((hi >> 4) as u16);
                    let rel = (units[pc + 1] as i16) as i32;
                    branch_target = Some((pc as i32 + rel).max(0) as u32);
                }
                2
            }
            Fmt::F22s => {
                if pc + 2 <= units.len() {
                    regs.push((hi & 0x0f) as u16);
                    regs.push((hi >> 4) as u16);
                    literal = Some((units[pc + 1] as i16) as i64);
                }
                2
            }
            Fmt::F22c => {
                if pc + 2 <= units.len() {
                    regs.push((hi & 0x0f) as u16);
                    regs.push((hi >> 4) as u16);
                    ref_index = Some(units[pc + 1] as u32);
                }
                2
            }
            Fmt::F30t => {
                if pc + 3 <= units.len() {
                    let rel = (units[pc + 1] as u32 | ((units[pc + 2] as u32) << 16)) as i32;
                    branch_target = Some((pc as i32 + rel).max(0) as u32);
                }
                3
            }
            Fmt::F32x => {
                if pc + 3 <= units.len() {
                    regs.push(units[pc + 1]);
                    regs.push(units[pc + 2]);
                }
                3
            }
            Fmt::F31i => {
                if pc + 3 <= units.len() {
                    regs.push(hi as u16);
                    let v = (units[pc + 1] as u32 | ((units[pc + 2] as u32) << 16)) as i32;
                    literal = Some(v as i64);
                }
                3
            }
            Fmt::F31t => {
                if pc + 3 <= units.len() {
                    regs.push(hi as u16);
                    let rel = (units[pc + 1] as u32 | ((units[pc + 2] as u32) << 16)) as i32;
                    let payload_pc = (pc as i32 + rel).max(0) as usize;
                    payload_target = Some(payload_pc as u32);
                    if op == 0x26 {
                        array_data = read_fill_array_data(units, payload_pc);
                    } else if op == 0x2b {
                        switch_cases = read_packed_switch(units, pc, payload_pc);
                    } else if op == 0x2c {
                        switch_cases = read_sparse_switch(units, pc, payload_pc);
                    }
                }
                3
            }
            Fmt::F31c => {
                if pc + 3 <= units.len() {
                    regs.push(hi as u16);
                    ref_index = Some(units[pc + 1] as u32 | ((units[pc + 2] as u32) << 16));
                }
                3
            }
            Fmt::F35c => {
                if pc + 3 <= units.len() {
                    let count = (hi >> 4) as usize;
                    let g = (hi & 0x0f) as u16;
                    ref_index = Some(units[pc + 1] as u32);
                    let cdef = units[pc + 2];
                    let cand = [
                        cdef & 0x0f,
                        (cdef >> 4) & 0x0f,
                        (cdef >> 8) & 0x0f,
                        (cdef >> 12) & 0x0f,
                        g,
                    ];
                    for &r in cand.iter().take(count.min(5)) {
                        regs.push(r);
                    }
                }
                3
            }
            Fmt::F3rc => {
                if pc + 3 <= units.len() {
                    let count = hi as u16;
                    ref_index = Some(units[pc + 1] as u32);
                    let start = units[pc + 2];
                    for r in 0..count {
                        regs.push(start.saturating_add(r));
                    }
                }
                3
            }
            Fmt::F45cc => {
                if pc + 4 <= units.len() {
                    let count = (hi >> 4) as usize;
                    let g = (hi & 0x0f) as u16;
                    ref_index = Some(units[pc + 1] as u32);
                    let cdef = units[pc + 2];
                    let cand = [
                        cdef & 0x0f,
                        (cdef >> 4) & 0x0f,
                        (cdef >> 8) & 0x0f,
                        (cdef >> 12) & 0x0f,
                        g,
                    ];
                    for &r in cand.iter().take(count.min(5)) {
                        regs.push(r);
                    }
                }
                4
            }
            Fmt::F4rcc => {
                if pc + 4 <= units.len() {
                    let count = hi as u16;
                    ref_index = Some(units[pc + 1] as u32);
                    let start = units[pc + 2];
                    for r in 0..count {
                        regs.push(start.saturating_add(r));
                    }
                }
                4
            }
            Fmt::F51l => {
                if pc + 5 <= units.len() {
                    regs.push(hi as u16);
                    let v = (units[pc + 1] as u64)
                        | ((units[pc + 2] as u64) << 16)
                        | ((units[pc + 3] as u64) << 32)
                        | ((units[pc + 4] as u64) << 48);
                    literal = Some(v as i64);
                }
                5
            }
        };

        let end_u = pc.saturating_add(width).min(units.len());
        out.push(DecodedInsn {
            pc: pc as u32,
            width: width as u16,
            opcode: op,
            mnemonic,
            regs,
            literal,
            branch_target,
            ref_kind,
            ref_index,
            switch_cases,
            payload_target,
            array_data,
            raw_units: if include_raw_units {
                units[pc..end_u].to_vec()
            } else {
                Vec::new()
            },
            is_payload: false,
        });
        pc = pc.saturating_add(width);
    }

    out
}

fn read_fill_array_data(units: &[u16], payload_pc: usize) -> Option<ArrayDataPayload> {
    if payload_pc + 4 > units.len() || units[payload_pc] != 0x0300 {
        return None;
    }
    let element_width = units[payload_pc + 1];
    let size = (units[payload_pc + 2] as usize) | ((units[payload_pc + 3] as usize) << 16);
    if element_width == 0 || size == 0 || element_width > 8 {
        return None;
    }
    let total_bytes = (element_width as usize).saturating_mul(size).min(65536);
    let data_units = total_bytes.div_ceil(2);
    if payload_pc + 4 + data_units > units.len() {
        return None;
    }
    let mut data = Vec::with_capacity(total_bytes);
    for i in 0..data_units {
        let [lo, hi] = units[payload_pc + 4 + i].to_le_bytes();
        if data.len() < total_bytes {
            data.push(lo);
        }
        if data.len() < total_bytes {
            data.push(hi);
        }
    }
    Some(ArrayDataPayload {
        element_width,
        data,
    })
}

fn java_type_to_descriptor(ty: &str) -> String {
    let mut s = ty.trim();
    let mut dims = 0usize;
    while let Some(rest) = s.strip_suffix("[]") {
        dims += 1;
        s = rest;
    }
    let base = match s {
        "void" => "V".to_string(),
        "boolean" => "Z".to_string(),
        "byte" => "B".to_string(),
        "short" => "S".to_string(),
        "char" => "C".to_string(),
        "int" => "I".to_string(),
        "long" => "J".to_string(),
        "float" => "F".to_string(),
        "double" => "D".to_string(),
        other if other.starts_with('L') && other.ends_with(';') => other.to_string(),
        other => format!("L{};", other.replace('.', "/")),
    };
    if dims > 0 {
        format!("{}{base}", "[".repeat(dims))
    } else {
        base
    }
}

fn read_packed_switch(units: &[u16], switch_pc: usize, payload_pc: usize) -> Vec<(i32, u32)> {
    if payload_pc + 4 > units.len() || units[payload_pc] != 0x0100 {
        return Vec::new();
    }
    let size = units[payload_pc + 1] as usize;
    let first_key = (units[payload_pc + 2] as u32 | ((units[payload_pc + 3] as u32) << 16)) as i32;
    let mut cases = Vec::with_capacity(size.min(4096));
    for i in 0..size.min(4096) {
        let base = payload_pc + 4 + i * 2;
        if base + 2 > units.len() {
            break;
        }
        let rel = (units[base] as u32 | ((units[base + 1] as u32) << 16)) as i32;
        let target = (switch_pc as i32 + rel).max(0) as u32;
        cases.push((first_key.wrapping_add(i as i32), target));
    }
    cases
}

fn read_sparse_switch(units: &[u16], switch_pc: usize, payload_pc: usize) -> Vec<(i32, u32)> {
    if payload_pc + 2 > units.len() || units[payload_pc] != 0x0200 {
        return Vec::new();
    }
    let size = units[payload_pc + 1] as usize;
    let keys_base = payload_pc + 2;
    let targets_base = keys_base + size * 2;
    let mut cases = Vec::with_capacity(size.min(4096));
    for i in 0..size.min(4096) {
        let kb = keys_base + i * 2;
        let tb = targets_base + i * 2;
        if tb + 2 > units.len() {
            break;
        }
        let key = (units[kb] as u32 | ((units[kb + 1] as u32) << 16)) as i32;
        let rel = (units[tb] as u32 | ((units[tb + 1] as u32) << 16)) as i32;
        let target = (switch_pc as i32 + rel).max(0) as u32;
        cases.push((key, target));
    }
    cases
}

fn read_sleb128(data: &[u8]) -> Option<(i32, usize)> {
    let mut result: i32 = 0;
    let mut shift = 0u32;
    for i in 0..5 {
        let byte = *data.get(i)?;
        result |= ((byte & 0x7f) as i32) << shift;
        shift += 7;
        if (byte & 0x80) == 0 {
            if shift < 32 && (byte & 0x40) != 0 {
                result |= !0i32 << shift;
            }
            return Some((result, i + 1));
        }
    }
    None
}
