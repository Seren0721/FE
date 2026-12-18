//! Sandboxed deterministic Dalvik Micro-VM for static string deobfuscation.
//!
//! Safely evaluates pure static Dalvik bytecode methods (XOR/bit-shift loops, byte/char array
//! decoders, Base64, `String`/`StringBuilder` transforms, static constant tables initialized
//! via `static_values` or pure `<clinit>`) with strict execution fuses:
//! - Maximum instruction steps: 4,096
//! - Maximum heap allocations: 16 KiB
//! - Maximum nested call depth: 4
//! - Zero filesystem, network, reflection, JNI, or side-effecting operations

use crate::{DexFile, DecodedInsn, MethodCode, format_type_descriptor, next_uleb, read_u32};
use serde::Serialize;
use std::collections::HashMap;

const MAX_STEPS: usize = 4096;
const MAX_CLINIT_STEPS: usize = 1024;
const MAX_ALLOC_BYTES: usize = 16_384;
const MAX_CALL_DEPTH: usize = 4;
const MAX_STRING_LEN: usize = 4096;

/// Value held in a Micro-VM register or static field slot.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum VmValue {
    Null,
    Int(i32),
    Long(i64),
    FloatBits(u32),
    DoubleBits(u64),
    Str(String),
    ByteArray(Vec<u8>),
    CharArray(Vec<u16>),
    IntArray(Vec<i32>),
    StringArray(Vec<Option<String>>),
    StringBuilder(String),
    /// Placeholder object for pure helper singletons like `StandardCharsets.UTF_8` or `Base64.Decoder`.
    Marker(&'static str),
}

impl VmValue {
    fn as_i32(&self) -> Option<i32> {
        match self {
            VmValue::Int(v) => Some(*v),
            VmValue::Null => Some(0),
            _ => None,
        }
    }

    fn as_i64(&self) -> Option<i64> {
        match self {
            VmValue::Long(v) => Some(*v),
            VmValue::Int(v) => Some(*v as i64),
            VmValue::Null => Some(0),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            VmValue::Str(s) | VmValue::StringBuilder(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn is_wide(&self) -> bool {
        matches!(self, VmValue::Long(_) | VmValue::DoubleBits(_))
    }
}

/// A statically decrypted string recovered by evaluating a pure Dalvik decryptor call site.
#[derive(Debug, Clone, Serialize)]
pub struct DecryptedStringHit {
    pub caller_class: String,
    pub caller_method: String,
    pub callee_method: String,
    pub pc: u32,
    pub value: String,
}

struct VmState<'a> {
    dex: &'a DexFile<'a>,
    steps: usize,
    step_limit: usize,
    alloc_bytes: usize,
    /// Cached static fields keyed by `"class_desc->field_name"`.
    static_fields: HashMap<String, VmValue>,
    /// Tracks classes whose `<clinit>` has already been attempted in this VM run.
    clinit_attempted: HashMap<String, bool>,
}

impl<'a> VmState<'a> {
    fn new(dex: &'a DexFile<'a>) -> Self {
        Self {
            dex,
            steps: 0,
            step_limit: MAX_STEPS,
            alloc_bytes: 0,
            static_fields: HashMap::new(),
            clinit_attempted: HashMap::new(),
        }
    }

    fn charge_alloc(&mut self, bytes: usize) -> Option<()> {
        let next = self.alloc_bytes.checked_add(bytes)?;
        if next > MAX_ALLOC_BYTES {
            return None;
        }
        self.alloc_bytes = next;
        Some(())
    }

    fn eval_method_code(
        &mut self,
        code: &MethodCode,
        args: &[VmValue],
        depth: usize,
        allow_void: bool,
    ) -> Option<VmValue> {
        if depth > MAX_CALL_DEPTH || code.registers_size == 0 || code.registers_size > 256 {
            return None;
        }
        let reg_count = code.registers_size as usize;
        let ins_size = code.ins_size as usize;
        if ins_size > reg_count {
            return None;
        }
        let mut regs = vec![VmValue::Null; reg_count];
        let mut reg_pos = reg_count - ins_size;
        for arg in args {
            if reg_pos >= reg_count {
                return None;
            }
            let wide = arg.is_wide();
            regs[reg_pos] = arg.clone();
            reg_pos += if wide { 2 } else { 1 };
        }

        let mut pc_to_idx: HashMap<u32, usize> = HashMap::with_capacity(code.insns.len());
        for (i, insn) in code.insns.iter().enumerate() {
            pc_to_idx.insert(insn.pc, i);
        }

        let mut ip = 0usize;
        let mut last_result: VmValue = VmValue::Null;

        while ip < code.insns.len() {
            self.steps += 1;
            if self.steps > self.step_limit {
                return None;
            }
            let insn = &code.insns[ip];
            if insn.is_payload {
                ip += 1;
                continue;
            }
            let mut next_ip = ip + 1;

            match insn.opcode {
                0x00 => {} // nop
                // move / move-wide / move-object
                0x01..=0x09 => {
                    let dst = *insn.regs.first()? as usize;
                    let src = *insn.regs.get(1)? as usize;
                    if dst >= reg_count || src >= reg_count {
                        return None;
                    }
                    regs[dst] = regs[src].clone();
                }
                // move-result / move-result-wide / move-result-object
                0x0a..=0x0c => {
                    let dst = *insn.regs.first()? as usize;
                    if dst >= reg_count {
                        return None;
                    }
                    regs[dst] = last_result.clone();
                }
                // return-void
                0x0e => {
                    return if allow_void { Some(VmValue::Null) } else { None };
                }
                // return / return-wide / return-object
                0x0f..=0x11 => {
                    let src = *insn.regs.first()? as usize;
                    return regs.get(src).cloned();
                }
                // const/4, const/16, const, const/high16
                0x12..=0x15 => {
                    let dst = *insn.regs.first()? as usize;
                    if dst >= reg_count {
                        return None;
                    }
                    regs[dst] = VmValue::Int(insn.literal? as i32);
                }
                // const-wide/16, const-wide/32, const-wide, const-wide/high16
                0x16..=0x19 => {
                    let dst = *insn.regs.first()? as usize;
                    if dst >= reg_count {
                        return None;
                    }
                    regs[dst] = VmValue::Long(insn.literal?);
                }
                // const-string / const-string/jumbo
                0x1a | 0x1b => {
                    let dst = *insn.regs.first()? as usize;
                    if dst >= reg_count {
                        return None;
                    }
                    let s = self.dex.get_string(insn.ref_index?).ok()?;
                    if s.len() > MAX_STRING_LEN {
                        return None;
                    }
                    self.charge_alloc(s.len())?;
                    regs[dst] = VmValue::Str(s);
                }
                // check-cast (safe no-op in pure evaluator)
                0x1f => {}
                // array-length
                0x21 => {
                    let dst = *insn.regs.first()? as usize;
                    let arr_r = *insn.regs.get(1)? as usize;
                    if dst >= reg_count || arr_r >= reg_count {
                        return None;
                    }
                    let len = match &regs[arr_r] {
                        VmValue::ByteArray(v) => v.len(),
                        VmValue::CharArray(v) => v.len(),
                        VmValue::IntArray(v) => v.len(),
                        VmValue::StringArray(v) => v.len(),
                        _ => return None,
                    };
                    regs[dst] = VmValue::Int(len as i32);
                }
                // new-instance
                0x22 => {
                    let dst = *insn.regs.first()? as usize;
                    if dst >= reg_count {
                        return None;
                    }
                    let desc = self.dex.get_type_descriptor(insn.ref_index?).ok()?;
                    regs[dst] = match desc.as_str() {
                        "Ljava/lang/String;" => VmValue::Str(String::new()),
                        "Ljava/lang/StringBuilder;" | "Ljava/lang/StringBuffer;" => {
                            VmValue::StringBuilder(String::new())
                        }
                        _ => return None,
                    };
                }
                // new-array
                0x23 => {
                    let dst = *insn.regs.first()? as usize;
                    let len_r = *insn.regs.get(1)? as usize;
                    if dst >= reg_count || len_r >= reg_count {
                        return None;
                    }
                    let len = regs[len_r].as_i32()?;
                    if !(0..=4096).contains(&len) {
                        return None;
                    }
                    let n = len as usize;
                    let desc = self.dex.get_type_descriptor(insn.ref_index?).ok()?;
                    match desc.as_str() {
                        "[B" | "[Z" => {
                            self.charge_alloc(n)?;
                            regs[dst] = VmValue::ByteArray(vec![0u8; n]);
                        }
                        "[C" | "[S" => {
                            self.charge_alloc(n * 2)?;
                            regs[dst] = VmValue::CharArray(vec![0u16; n]);
                        }
                        "[I" => {
                            self.charge_alloc(n * 4)?;
                            regs[dst] = VmValue::IntArray(vec![0i32; n]);
                        }
                        "[Ljava/lang/String;" => {
                            self.charge_alloc(n * 16)?;
                            regs[dst] = VmValue::StringArray(vec![None; n]);
                        }
                        _ => return None,
                    }
                }
                // filled-new-array / filled-new-array/range
                0x24 | 0x25 => {
                    let desc = self.dex.get_type_descriptor(insn.ref_index?).ok()?;
                    let n = insn.regs.len();
                    if n > 2048 {
                        return None;
                    }
                    match desc.as_str() {
                        "[B" => {
                            self.charge_alloc(n)?;
                            let mut v = Vec::with_capacity(n);
                            for &r in &insn.regs {
                                v.push(regs.get(r as usize)?.as_i32()? as u8);
                            }
                            last_result = VmValue::ByteArray(v);
                        }
                        "[C" => {
                            self.charge_alloc(n * 2)?;
                            let mut v = Vec::with_capacity(n);
                            for &r in &insn.regs {
                                v.push(regs.get(r as usize)?.as_i32()? as u16);
                            }
                            last_result = VmValue::CharArray(v);
                        }
                        "[I" => {
                            self.charge_alloc(n * 4)?;
                            let mut v = Vec::with_capacity(n);
                            for &r in &insn.regs {
                                v.push(regs.get(r as usize)?.as_i32()?);
                            }
                            last_result = VmValue::IntArray(v);
                        }
                        "[Ljava/lang/String;" => {
                            self.charge_alloc(n * 16)?;
                            let mut v = Vec::with_capacity(n);
                            for &r in &insn.regs {
                                match regs.get(r as usize)? {
                                    VmValue::Str(s) => v.push(Some(s.clone())),
                                    VmValue::Null => v.push(None),
                                    _ => return None,
                                }
                            }
                            last_result = VmValue::StringArray(v);
                        }
                        _ => return None,
                    }
                }
                // fill-array-data
                0x26 => {
                    let arr_r = *insn.regs.first()? as usize;
                    let payload = insn.array_data.as_ref()?;
                    self.charge_alloc(payload.data.len())?;
                    apply_array_payload(regs.get_mut(arr_r)?, payload)?;
                }
                // goto / goto/16 / goto/32
                0x28..=0x2a => {
                    let target_pc = insn.branch_target?;
                    next_ip = *pc_to_idx.get(&target_pc)?;
                }
                // packed-switch / sparse-switch
                0x2b | 0x2c => {
                    let key_r = *insn.regs.first()? as usize;
                    let key = regs.get(key_r)?.as_i32()?;
                    if let Some((_, target_pc)) = insn.switch_cases.iter().find(|(k, _)| *k == key)
                    {
                        next_ip = *pc_to_idx.get(target_pc)?;
                    }
                }
                // cmp-long
                0x31 => {
                    let dst = *insn.regs.first()? as usize;
                    let a = regs.get(*insn.regs.get(1)? as usize)?.as_i64()?;
                    let b = regs.get(*insn.regs.get(2)? as usize)?.as_i64()?;
                    if dst >= reg_count {
                        return None;
                    }
                    regs[dst] = VmValue::Int(match a.cmp(&b) {
                        std::cmp::Ordering::Less => -1,
                        std::cmp::Ordering::Equal => 0,
                        std::cmp::Ordering::Greater => 1,
                    });
                }
                // if-eq..=if-le (2 regs)
                0x32..=0x37 => {
                    let a_v = regs.get(*insn.regs.first()? as usize)?;
                    let b_v = regs.get(*insn.regs.get(1)? as usize)?;
                    let taken = match (a_v, b_v) {
                        (VmValue::Int(a), VmValue::Int(b)) => match insn.opcode {
                            0x32 => a == b,
                            0x33 => a != b,
                            0x34 => a < b,
                            0x35 => a >= b,
                            0x36 => a > b,
                            0x37 => a <= b,
                            _ => false,
                        },
                        (VmValue::Null, VmValue::Null) => insn.opcode == 0x32,
                        (VmValue::Null, _) | (_, VmValue::Null) => match insn.opcode {
                            0x32 => false,
                            0x33 => true,
                            _ => return None,
                        },
                        _ => return None,
                    };
                    if taken {
                        next_ip = *pc_to_idx.get(&insn.branch_target?)?;
                    }
                }
                // if-eqz..=if-lez (1 reg vs 0/null)
                0x38..=0x3d => {
                    let v = regs.get(*insn.regs.first()? as usize)?;
                    let taken = match v {
                        VmValue::Int(a) => match insn.opcode {
                            0x38 => *a == 0,
                            0x39 => *a != 0,
                            0x3a => *a < 0,
                            0x3b => *a >= 0,
                            0x3c => *a > 0,
                            0x3d => *a <= 0,
                            _ => false,
                        },
                        VmValue::Null => insn.opcode == 0x38,
                        _ => match insn.opcode {
                            0x38 => false,
                            0x39 => true,
                            _ => return None,
                        },
                    };
                    if taken {
                        next_ip = *pc_to_idx.get(&insn.branch_target?)?;
                    }
                }
                // aget / aget-object / aget-boolean / aget-byte / aget-char / aget-short
                0x44 | 0x46..=0x4a => {
                    let dst = *insn.regs.first()? as usize;
                    let arr_r = *insn.regs.get(1)? as usize;
                    let idx_r = *insn.regs.get(2)? as usize;
                    if dst >= reg_count || arr_r >= reg_count || idx_r >= reg_count {
                        return None;
                    }
                    let idx = usize::try_from(regs[idx_r].as_i32()?).ok()?;
                    let elem = match &regs[arr_r] {
                        VmValue::ByteArray(v) => {
                            let b = *v.get(idx)?;
                            if insn.opcode == 0x47 {
                                VmValue::Int(i32::from(b != 0))
                            } else {
                                // Dalvik `aget-byte` sign-extends byte to int
                                VmValue::Int((b as i8) as i32)
                            }
                        }
                        VmValue::CharArray(v) => {
                            let c = *v.get(idx)?;
                            if insn.opcode == 0x4a {
                                VmValue::Int((c as i16) as i32)
                            } else {
                                // Dalvik `aget-char` zero-extends char to int
                                VmValue::Int(c as i32)
                            }
                        }
                        VmValue::IntArray(v) => VmValue::Int(*v.get(idx)?),
                        VmValue::StringArray(v) => match v.get(idx)? {
                            Some(s) => VmValue::Str(s.clone()),
                            None => VmValue::Null,
                        },
                        _ => return None,
                    };
                    regs[dst] = elem;
                }
                // aput / aput-object / aput-boolean / aput-byte / aput-char / aput-short
                0x4b | 0x4d..=0x51 => {
                    let val_r = *insn.regs.first()? as usize;
                    let arr_r = *insn.regs.get(1)? as usize;
                    let idx_r = *insn.regs.get(2)? as usize;
                    if val_r >= reg_count || arr_r >= reg_count || idx_r >= reg_count {
                        return None;
                    }
                    let idx = usize::try_from(regs[idx_r].as_i32()?).ok()?;
                    let val = regs[val_r].clone();
                    match &mut regs[arr_r] {
                        VmValue::ByteArray(v) => {
                            *v.get_mut(idx)? = val.as_i32()? as u8;
                        }
                        VmValue::CharArray(v) => {
                            *v.get_mut(idx)? = val.as_i32()? as u16;
                        }
                        VmValue::IntArray(v) => {
                            *v.get_mut(idx)? = val.as_i32()?;
                        }
                        VmValue::StringArray(v) => {
                            *v.get_mut(idx)? = match val {
                                VmValue::Str(s) => Some(s),
                                VmValue::Null => None,
                                _ => return None,
                            };
                        }
                        _ => return None,
                    }
                }
                // sget*
                0x60..=0x66 => {
                    let dst = *insn.regs.first()? as usize;
                    if dst >= reg_count {
                        return None;
                    }
                    let val = self.resolve_static_field(insn.ref_index?, depth)?;
                    regs[dst] = val;
                }
                // sput* (allowed during `<clinit>` initialization so static tables populate!)
                0x67..=0x6d => {
                    if !allow_void {
                        return None;
                    }
                    let src = *insn.regs.first()? as usize;
                    if src >= reg_count {
                        return None;
                    }
                    let (cls_desc, _ty, fname) = self.dex.get_field_ref(insn.ref_index?).ok()?;
                    let key = format!("{cls_desc}->{fname}");
                    self.static_fields.insert(key, regs[src].clone());
                }
                // invoke-*
                0x6e..=0x72 | 0x74..=0x78 => {
                    last_result = self.eval_invoke(insn, &mut regs, depth)?;
                }
                // Unary ops
                0x7b => {
                    // neg-int
                    let (dst, src) = (insn.regs[0] as usize, insn.regs[1] as usize);
                    regs[dst] = VmValue::Int(regs.get(src)?.as_i32()?.wrapping_neg());
                }
                0x7c => {
                    // not-int
                    let (dst, src) = (insn.regs[0] as usize, insn.regs[1] as usize);
                    regs[dst] = VmValue::Int(!regs.get(src)?.as_i32()?);
                }
                0x7d => {
                    // neg-long
                    let (dst, src) = (insn.regs[0] as usize, insn.regs[1] as usize);
                    regs[dst] = VmValue::Long(regs.get(src)?.as_i64()?.wrapping_neg());
                }
                0x7e => {
                    // not-long
                    let (dst, src) = (insn.regs[0] as usize, insn.regs[1] as usize);
                    regs[dst] = VmValue::Long(!regs.get(src)?.as_i64()?);
                }
                0x81 => {
                    // int-to-long
                    let (dst, src) = (insn.regs[0] as usize, insn.regs[1] as usize);
                    regs[dst] = VmValue::Long(regs.get(src)?.as_i32()? as i64);
                }
                0x84 => {
                    // long-to-int
                    let (dst, src) = (insn.regs[0] as usize, insn.regs[1] as usize);
                    regs[dst] = VmValue::Int(regs.get(src)?.as_i64()? as i32);
                }
                0x8d => {
                    // int-to-byte
                    let (dst, src) = (insn.regs[0] as usize, insn.regs[1] as usize);
                    regs[dst] = VmValue::Int((regs.get(src)?.as_i32()? as i8) as i32);
                }
                0x8e => {
                    // int-to-char
                    let (dst, src) = (insn.regs[0] as usize, insn.regs[1] as usize);
                    regs[dst] = VmValue::Int((regs.get(src)?.as_i32()? as u16) as i32);
                }
                0x8f => {
                    // int-to-short
                    let (dst, src) = (insn.regs[0] as usize, insn.regs[1] as usize);
                    regs[dst] = VmValue::Int((regs.get(src)?.as_i32()? as i16) as i32);
                }
                // Binary int 3-reg (0x90..=0x9a)
                0x90..=0x9a => {
                    let (dst, a_r, b_r) = (
                        *insn.regs.first()? as usize,
                        *insn.regs.get(1)? as usize,
                        *insn.regs.get(2)? as usize,
                    );
                    if dst >= reg_count {
                        return None;
                    }
                    let a = regs.get(a_r)?.as_i32()?;
                    let b = regs.get(b_r)?.as_i32()?;
                    regs[dst] = VmValue::Int(eval_int_binop(insn.opcode - 0x90, a, b)?);
                }
                // Binary long 3-reg (0x9b..=0xa5)
                0x9b..=0xa5 => {
                    let (dst, a_r, b_r) = (
                        *insn.regs.first()? as usize,
                        *insn.regs.get(1)? as usize,
                        *insn.regs.get(2)? as usize,
                    );
                    if dst >= reg_count {
                        return None;
                    }
                    let op = insn.opcode - 0x9b;
                    let a = regs.get(a_r)?.as_i64()?;
                    let b = if op >= 8 {
                        regs.get(b_r)?.as_i32()? as i64
                    } else {
                        regs.get(b_r)?.as_i64()?
                    };
                    regs[dst] = VmValue::Long(eval_long_binop(op, a, b)?);
                }
                // Binary int 2addr (0xb0..=0xba)
                0xb0..=0xba => {
                    let (dst, b_r) = (*insn.regs.first()? as usize, *insn.regs.get(1)? as usize);
                    let a = regs.get(dst)?.as_i32()?;
                    let b = regs.get(b_r)?.as_i32()?;
                    regs[dst] = VmValue::Int(eval_int_binop(insn.opcode - 0xb0, a, b)?);
                }
                // Binary long 2addr (0xbb..=0xc5)
                0xbb..=0xc5 => {
                    let (dst, b_r) = (*insn.regs.first()? as usize, *insn.regs.get(1)? as usize);
                    let op = insn.opcode - 0xbb;
                    let a = regs.get(dst)?.as_i64()?;
                    let b = if op >= 8 {
                        regs.get(b_r)?.as_i32()? as i64
                    } else {
                        regs.get(b_r)?.as_i64()?
                    };
                    regs[dst] = VmValue::Long(eval_long_binop(op, a, b)?);
                }
                // Binary int lit16 (0xd0..=0xd7)
                0xd0..=0xd7 => {
                    let (dst, a_r) = (*insn.regs.first()? as usize, *insn.regs.get(1)? as usize);
                    if dst >= reg_count {
                        return None;
                    }
                    let a = regs.get(a_r)?.as_i32()?;
                    let lit = insn.literal? as i32;
                    let res = match insn.opcode {
                        0xd0 => a.wrapping_add(lit),
                        0xd1 => lit.wrapping_sub(a), // rsub-int
                        0xd2 => a.wrapping_mul(lit),
                        0xd3 => {
                            if lit == 0 {
                                return None;
                            }
                            a.wrapping_div(lit)
                        }
                        0xd4 => {
                            if lit == 0 {
                                return None;
                            }
                            a.wrapping_rem(lit)
                        }
                        0xd5 => a & lit,
                        0xd6 => a | lit,
                        0xd7 => a ^ lit,
                        _ => return None,
                    };
                    regs[dst] = VmValue::Int(res);
                }
                // Binary int lit8 (0xd8..=0xe2)
                0xd8..=0xe2 => {
                    let (dst, a_r) = (*insn.regs.first()? as usize, *insn.regs.get(1)? as usize);
                    if dst >= reg_count {
                        return None;
                    }
                    let a = regs.get(a_r)?.as_i32()?;
                    let lit = insn.literal? as i32;
                    let res = match insn.opcode {
                        0xd8 => a.wrapping_add(lit),
                        0xd9 => lit.wrapping_sub(a),
                        0xda => a.wrapping_mul(lit),
                        0xdb => {
                            if lit == 0 {
                                return None;
                            }
                            a.wrapping_div(lit)
                        }
                        0xdc => {
                            if lit == 0 {
                                return None;
                            }
                            a.wrapping_rem(lit)
                        }
                        0xdd => a & lit,
                        0xde => a | lit,
                        0xdf => a ^ lit,
                        0xe0 => a.wrapping_shl((lit & 0x1f) as u32),
                        0xe1 => a.wrapping_shr((lit & 0x1f) as u32),
                        0xe2 => ((a as u32).wrapping_shr((lit & 0x1f) as u32)) as i32,
                        _ => return None,
                    };
                    regs[dst] = VmValue::Int(res);
                }
                // Any unsupported / side-effecting opcode cleanly aborts evaluation.
                _ => return None,
            }

            ip = next_ip;
        }

        if allow_void {
            Some(VmValue::Null)
        } else {
            None
        }
    }

    fn resolve_static_field(&mut self, field_idx: u32, depth: usize) -> Option<VmValue> {
        let (cls_desc, _ty_desc, fname) = self.dex.get_field_ref(field_idx).ok()?;
        // Pure JDK constants
        if cls_desc == "Ljava/nio/charset/StandardCharsets;" && fname == "UTF_8" {
            return Some(VmValue::Marker("UTF-8"));
        }
        let key = format!("{cls_desc}->{fname}");
        if let Some(v) = self.static_fields.get(&key) {
            return Some(v.clone());
        }
        // Try DEX encoded static_values first (instant, zero execution)
        let cls_name = format_type_descriptor(&cls_desc);
        if let Ok(Some(cidx)) = self.dex.find_class_def(&cls_name) {
            if let Ok(outline) = self.dex.class_outline(cidx) {
                for f in &outline.fields {
                    if f.is_static
                        && f.name == fname
                        && let Some(ref iv) = f.initial_value
                        && let Some(parsed) = parse_static_initial_value(&f.field_type, iv)
                    {
                        self.static_fields.insert(key, parsed.clone());
                        return Some(parsed);
                    }
                }
            }
            // Fallback: run `<clinit>` once with a tight step budget to populate static byte/char/String arrays
            if !self.clinit_attempted.contains_key(&cls_desc) && depth < MAX_CALL_DEPTH {
                self.clinit_attempted.insert(cls_desc.clone(), true);
                if let Some(clinit_off) = self.dex.find_clinit_code_off(cidx)
                    && let Ok(clinit_code) = self.dex.decode_code_item_light(clinit_off)
                {
                    let prev_limit = self.step_limit;
                    self.step_limit = self.steps.saturating_add(MAX_CLINIT_STEPS).min(MAX_STEPS);
                    let _ = self.eval_method_code(&clinit_code, &[], depth + 1, true);
                    self.step_limit = prev_limit;
                }
                if let Some(v) = self.static_fields.get(&key) {
                    return Some(v.clone());
                }
            }
        }
        None
    }

    fn eval_invoke(
        &mut self,
        insn: &DecodedInsn,
        regs: &mut [VmValue],
        depth: usize,
    ) -> Option<VmValue> {
        let midx = insn.ref_index?;
        let (cls_desc, params, ret_ty, mname) = self.dex.get_method_ref(midx).ok()?;
        let is_static = matches!(insn.opcode, 0x71 | 0x77);

        // Extract argument values respecting wide (2-slot) parameter types
        let mut reg_cursor = if is_static { 0 } else { 1 };
        let mut call_args = Vec::with_capacity(params.len());
        for p in &params {
            let r = *insn.regs.get(reg_cursor)? as usize;
            call_args.push(regs.get(r)?.clone());
            reg_cursor += if matches!(p.as_str(), "long" | "double") {
                2
            } else {
                1
            };
        }

        // 1. Pure JDK / Android built-in methods
        match (cls_desc.as_str(), mname.as_str()) {
            ("Ljava/lang/String;", "<init>") => {
                let recv_r = *insn.regs.first()? as usize;
                let s = match call_args.as_slice() {
                    [VmValue::ByteArray(b)]
                    | [VmValue::ByteArray(b), VmValue::Str(_)]
                    | [VmValue::ByteArray(b), VmValue::Marker(_)] => {
                        String::from_utf8(b.clone()).ok()?
                    }
                    [VmValue::ByteArray(b), VmValue::Int(off), VmValue::Int(len)]
                    | [
                        VmValue::ByteArray(b),
                        VmValue::Int(off),
                        VmValue::Int(len),
                        VmValue::Str(_),
                    ]
                    | [
                        VmValue::ByteArray(b),
                        VmValue::Int(off),
                        VmValue::Int(len),
                        VmValue::Marker(_),
                    ] => {
                        let o = usize::try_from(*off).ok()?;
                        let l = usize::try_from(*len).ok()?;
                        String::from_utf8(b.get(o..o.checked_add(l)?)?.to_vec()).ok()?
                    }
                    [VmValue::CharArray(c)] => String::from_utf16(c).ok()?,
                    [VmValue::CharArray(c), VmValue::Int(off), VmValue::Int(len)] => {
                        let o = usize::try_from(*off).ok()?;
                        let l = usize::try_from(*len).ok()?;
                        String::from_utf16(c.get(o..o.checked_add(l)?)?).ok()?
                    }
                    [VmValue::Str(s)] => s.clone(),
                    _ => return None,
                };
                if s.len() > MAX_STRING_LEN {
                    return None;
                }
                self.charge_alloc(s.len())?;
                regs[recv_r] = VmValue::Str(s);
                return Some(VmValue::Null);
            }
            ("Ljava/lang/String;", "length") => {
                let recv = regs.get(*insn.regs.first()? as usize)?.as_str()?;
                return Some(VmValue::Int(recv.encode_utf16().count() as i32));
            }
            ("Ljava/lang/String;", "isEmpty") => {
                let recv = regs.get(*insn.regs.first()? as usize)?.as_str()?;
                return Some(VmValue::Int(i32::from(recv.is_empty())));
            }
            ("Ljava/lang/String;", "charAt") => {
                let recv = regs.get(*insn.regs.first()? as usize)?.as_str()?;
                let idx = usize::try_from(call_args.first()?.as_i32()?).ok()?;
                let ch = recv.encode_utf16().nth(idx)?;
                return Some(VmValue::Int(ch as i32));
            }
            ("Ljava/lang/String;", "toCharArray") => {
                let recv = regs.get(*insn.regs.first()? as usize)?.as_str()?;
                let chars: Vec<u16> = recv.encode_utf16().collect();
                self.charge_alloc(chars.len() * 2)?;
                return Some(VmValue::CharArray(chars));
            }
            ("Ljava/lang/String;", "getBytes") => {
                let recv = regs.get(*insn.regs.first()? as usize)?.as_str()?;
                let bytes = recv.as_bytes().to_vec();
                self.charge_alloc(bytes.len())?;
                return Some(VmValue::ByteArray(bytes));
            }
            ("Ljava/lang/String;", "substring") => {
                let recv = regs.get(*insn.regs.first()? as usize)?.as_str()?;
                let utf16: Vec<u16> = recv.encode_utf16().collect();
                let start = usize::try_from(call_args.first()?.as_i32()?).ok()?;
                let end = match call_args.get(1) {
                    Some(v) => usize::try_from(v.as_i32()?).ok()?,
                    None => utf16.len(),
                };
                if start > end || end > utf16.len() {
                    return None;
                }
                let sub = String::from_utf16(&utf16[start..end]).ok()?;
                self.charge_alloc(sub.len())?;
                return Some(VmValue::Str(sub));
            }
            ("Ljava/lang/String;", "concat") => {
                let recv = regs.get(*insn.regs.first()? as usize)?.as_str()?;
                let other = call_args.first()?.as_str()?;
                if recv.len() + other.len() > MAX_STRING_LEN {
                    return None;
                }
                let out = format!("{recv}{other}");
                self.charge_alloc(out.len())?;
                return Some(VmValue::Str(out));
            }
            ("Ljava/lang/String;", "intern") => {
                let recv = regs.get(*insn.regs.first()? as usize)?.as_str()?;
                return Some(VmValue::Str(recv.to_string()));
            }
            ("Ljava/lang/String;", "trim") => {
                let recv = regs.get(*insn.regs.first()? as usize)?.as_str()?;
                return Some(VmValue::Str(recv.trim().to_string()));
            }
            ("Ljava/lang/String;", "toLowerCase") => {
                let recv = regs.get(*insn.regs.first()? as usize)?.as_str()?;
                return Some(VmValue::Str(recv.to_lowercase()));
            }
            ("Ljava/lang/String;", "toUpperCase") => {
                let recv = regs.get(*insn.regs.first()? as usize)?.as_str()?;
                return Some(VmValue::Str(recv.to_uppercase()));
            }
            ("Ljava/lang/String;", "replace") => {
                let recv = regs.get(*insn.regs.first()? as usize)?.as_str()?;
                let out = match call_args.as_slice() {
                    [VmValue::Int(a), VmValue::Int(b)] => {
                        let ca = char::from_u32(*a as u32)?;
                        let cb = char::from_u32(*b as u32)?;
                        recv.replace(ca, &cb.to_string())
                    }
                    [a, b] => recv.replace(a.as_str()?, b.as_str()?),
                    _ => return None,
                };
                if out.len() > MAX_STRING_LEN {
                    return None;
                }
                self.charge_alloc(out.len())?;
                return Some(VmValue::Str(out));
            }
            ("Ljava/lang/String;", "indexOf") => {
                let recv = regs.get(*insn.regs.first()? as usize)?.as_str()?;
                let pos = match call_args.first()? {
                    VmValue::Int(c) => {
                        let ch = char::from_u32(*c as u32)?;
                        recv.find(ch)
                            .map(|bi| recv[..bi].encode_utf16().count() as i32)
                            .unwrap_or(-1)
                    }
                    VmValue::Str(needle) => recv
                        .find(needle.as_str())
                        .map(|bi| recv[..bi].encode_utf16().count() as i32)
                        .unwrap_or(-1),
                    _ => return None,
                };
                return Some(VmValue::Int(pos));
            }
            ("Ljava/lang/String;", "equals") => {
                let recv = regs.get(*insn.regs.first()? as usize)?.as_str()?;
                let eq = call_args
                    .first()
                    .and_then(VmValue::as_str)
                    .is_some_and(|s| s == recv);
                return Some(VmValue::Int(i32::from(eq)));
            }
            ("Ljava/lang/String;", "valueOf") => {
                let s = match call_args.first()? {
                    VmValue::Str(s) => s.clone(),
                    VmValue::Int(i) => {
                        if params.first().map(String::as_str) == Some("char") {
                            char::from_u32(*i as u32)?.to_string()
                        } else {
                            i.to_string()
                        }
                    }
                    VmValue::Long(l) => l.to_string(),
                    VmValue::CharArray(c) => String::from_utf16(c).ok()?,
                    VmValue::Null => "null".to_string(),
                    _ => return None,
                };
                self.charge_alloc(s.len())?;
                return Some(VmValue::Str(s));
            }
            ("Ljava/lang/StringBuilder;" | "Ljava/lang/StringBuffer;", "<init>") => {
                let recv_r = *insn.regs.first()? as usize;
                let init = match call_args.first() {
                    Some(VmValue::Str(s)) => s.clone(),
                    _ => String::new(),
                };
                regs[recv_r] = VmValue::StringBuilder(init);
                return Some(VmValue::Null);
            }
            ("Ljava/lang/StringBuilder;" | "Ljava/lang/StringBuffer;", "append") => {
                let recv_r = *insn.regs.first()? as usize;
                let piece = match call_args.first()? {
                    VmValue::Str(s) | VmValue::StringBuilder(s) => s.clone(),
                    VmValue::Int(i) => {
                        if params.first().map(String::as_str) == Some("char") {
                            char::from_u32(*i as u32)?.to_string()
                        } else {
                            i.to_string()
                        }
                    }
                    VmValue::Long(l) => l.to_string(),
                    VmValue::CharArray(c) => String::from_utf16(c).ok()?,
                    VmValue::Null => "null".to_string(),
                    _ => return None,
                };
                self.charge_alloc(piece.len())?;
                if let VmValue::StringBuilder(buf) = regs.get_mut(recv_r)? {
                    if buf.len() + piece.len() > MAX_STRING_LEN {
                        return None;
                    }
                    buf.push_str(&piece);
                    return Some(VmValue::StringBuilder(buf.clone()));
                }
                return None;
            }
            ("Ljava/lang/StringBuilder;" | "Ljava/lang/StringBuffer;", "reverse") => {
                let recv_r = *insn.regs.first()? as usize;
                if let VmValue::StringBuilder(buf) = regs.get_mut(recv_r)? {
                    let rev: String = buf.chars().rev().collect();
                    *buf = rev.clone();
                    return Some(VmValue::StringBuilder(rev));
                }
                return None;
            }
            ("Ljava/lang/StringBuilder;" | "Ljava/lang/StringBuffer;", "toString") => {
                let recv = regs.get(*insn.regs.first()? as usize)?.as_str()?;
                return Some(VmValue::Str(recv.to_string()));
            }
            ("Ljava/lang/StringBuilder;" | "Ljava/lang/StringBuffer;", "length") => {
                let recv = regs.get(*insn.regs.first()? as usize)?.as_str()?;
                return Some(VmValue::Int(recv.encode_utf16().count() as i32));
            }
            ("Ljava/nio/charset/Charset;", "forName") => {
                return Some(VmValue::Marker("UTF-8"));
            }
            ("Landroid/util/Base64;", "decode") => {
                let raw_bytes: &[u8] = match call_args.first()? {
                    VmValue::Str(s) => s.as_bytes(),
                    VmValue::ByteArray(b) => b.as_slice(),
                    _ => return None,
                };
                let decoded = decode_base64_permissive(raw_bytes)?;
                self.charge_alloc(decoded.len())?;
                return Some(VmValue::ByteArray(decoded));
            }
            ("Ljava/util/Base64;", "getDecoder" | "getUrlDecoder") => {
                return Some(VmValue::Marker("B64Decoder"));
            }
            ("Ljava/util/Base64$Decoder;", "decode") => {
                let raw_bytes: &[u8] = match call_args.first()? {
                    VmValue::Str(s) => s.as_bytes(),
                    VmValue::ByteArray(b) => b.as_slice(),
                    _ => return None,
                };
                let decoded = decode_base64_permissive(raw_bytes)?;
                self.charge_alloc(decoded.len())?;
                return Some(VmValue::ByteArray(decoded));
            }
            ("Ljava/lang/Integer;", "parseInt") => {
                let s = call_args.first()?.as_str()?.trim();
                let radix = call_args
                    .get(1)
                    .and_then(VmValue::as_i32)
                    .unwrap_or(10) as u32;
                let v = i32::from_str_radix(s, radix).ok()?;
                return Some(VmValue::Int(v));
            }
            ("Ljava/lang/Math;", "abs") => {
                return Some(VmValue::Int(call_args.first()?.as_i32()?.wrapping_abs()));
            }
            ("Ljava/lang/Math;", "min") => {
                let a = call_args.first()?.as_i32()?;
                let b = call_args.get(1)?.as_i32()?;
                return Some(VmValue::Int(a.min(b)));
            }
            ("Ljava/lang/Math;", "max") => {
                let a = call_args.first()?.as_i32()?;
                let b = call_args.get(1)?.as_i32()?;
                return Some(VmValue::Int(a.max(b)));
            }
            _ => {}
        }

        // 2. Bounded intra-DEX static helper call
        if is_static
            && depth < MAX_CALL_DEPTH
            && !is_framework_class_desc(&cls_desc)
            && let Some((_, callee_code_off)) = self.dex.find_method_code_off(midx)
            && callee_code_off != 0
            && let Ok(callee_code) = self.dex.decode_code_item_light(callee_code_off)
        {
            return self.eval_method_code(
                &callee_code,
                &call_args,
                depth + 1,
                ret_ty == "void",
            );
        }

        None
    }
}

fn eval_int_binop(op: u8, a: i32, b: i32) -> Option<i32> {
    Some(match op {
        0 => a.wrapping_add(b),
        1 => a.wrapping_sub(b),
        2 => a.wrapping_mul(b),
        3 => {
            if b == 0 {
                return None;
            }
            a.wrapping_div(b)
        }
        4 => {
            if b == 0 {
                return None;
            }
            a.wrapping_rem(b)
        }
        5 => a & b,
        6 => a | b,
        7 => a ^ b,
        8 => a.wrapping_shl((b & 0x1f) as u32),
        9 => a.wrapping_shr((b & 0x1f) as u32),
        10 => ((a as u32).wrapping_shr((b & 0x1f) as u32)) as i32,
        _ => return None,
    })
}

fn eval_long_binop(op: u8, a: i64, b: i64) -> Option<i64> {
    Some(match op {
        0 => a.wrapping_add(b),
        1 => a.wrapping_sub(b),
        2 => a.wrapping_mul(b),
        3 => {
            if b == 0 {
                return None;
            }
            a.wrapping_div(b)
        }
        4 => {
            if b == 0 {
                return None;
            }
            a.wrapping_rem(b)
        }
        5 => a & b,
        6 => a | b,
        7 => a ^ b,
        8 => a.wrapping_shl((b & 0x3f) as u32),
        9 => a.wrapping_shr((b & 0x3f) as u32),
        10 => ((a as u64).wrapping_shr((b & 0x3f) as u32)) as i64,
        _ => return None,
    })
}

fn apply_array_payload(target: &mut VmValue, payload: &crate::ArrayDataPayload) -> Option<()> {
    match (target, payload.element_width) {
        (VmValue::ByteArray(dst), 1) => {
            let n = dst.len().min(payload.data.len());
            dst[..n].copy_from_slice(&payload.data[..n]);
            Some(())
        }
        (VmValue::CharArray(dst), 2) => {
            let n = dst.len().min(payload.data.len() / 2);
            for (i, slot) in dst.iter_mut().take(n).enumerate() {
                *slot = u16::from_le_bytes([payload.data[i * 2], payload.data[i * 2 + 1]]);
            }
            Some(())
        }
        (VmValue::IntArray(dst), 4) => {
            let n = dst.len().min(payload.data.len() / 4);
            for (i, slot) in dst.iter_mut().take(n).enumerate() {
                *slot = i32::from_le_bytes([
                    payload.data[i * 4],
                    payload.data[i * 4 + 1],
                    payload.data[i * 4 + 2],
                    payload.data[i * 4 + 3],
                ]);
            }
            Some(())
        }
        _ => None,
    }
}

fn parse_static_initial_value(field_type: &str, raw: &str) -> Option<VmValue> {
    let trimmed = raw.trim();
    match field_type {
        "java.lang.String" => {
            let unquoted = trimmed
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .unwrap_or(trimmed);
            Some(VmValue::Str(unquoted.to_string()))
        }
        "int" | "short" | "byte" | "char" => {
            let v = if let Some(hex) = trimmed.strip_prefix("0x") {
                i32::from_str_radix(hex, 16).ok()?
            } else {
                trimmed.parse::<i32>().ok()?
            };
            Some(VmValue::Int(v))
        }
        "boolean" => Some(VmValue::Int(i32::from(trimmed == "true"))),
        "long" => {
            let s = trimmed.trim_end_matches(['L', 'l']);
            let v = if let Some(hex) = s.strip_prefix("0x") {
                i64::from_str_radix(hex, 16).ok()?
            } else {
                s.parse::<i64>().ok()?
            };
            Some(VmValue::Long(v))
        }
        _ => None,
    }
}

fn decode_base64_permissive(input: &[u8]) -> Option<Vec<u8>> {
    let mut vals: Vec<u8> = Vec::with_capacity(input.len());
    for &b in input {
        if b.is_ascii_whitespace() || b == b'=' {
            continue;
        }
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        vals.push(v);
    }
    if vals.len() < 2 || vals.len() > MAX_ALLOC_BYTES {
        return None;
    }
    let mut out = Vec::with_capacity((vals.len() * 3) / 4);
    let mut i = 0usize;
    while i + 4 <= vals.len() {
        let n = ((vals[i] as u32) << 18)
            | ((vals[i + 1] as u32) << 12)
            | ((vals[i + 2] as u32) << 6)
            | (vals[i + 3] as u32);
        out.push(((n >> 16) & 0xff) as u8);
        out.push(((n >> 8) & 0xff) as u8);
        out.push((n & 0xff) as u8);
        i += 4;
    }
    match vals.len() - i {
        2 => {
            let n = ((vals[i] as u32) << 18) | ((vals[i + 1] as u32) << 12);
            out.push(((n >> 16) & 0xff) as u8);
        }
        3 => {
            let n = ((vals[i] as u32) << 18)
                | ((vals[i + 1] as u32) << 12)
                | ((vals[i + 2] as u32) << 6);
            out.push(((n >> 16) & 0xff) as u8);
            out.push(((n >> 8) & 0xff) as u8);
        }
        0 => {}
        _ => return None,
    }
    Some(out)
}

fn is_framework_class_desc(desc: &str) -> bool {
    desc.starts_with("Ljava/")
        || desc.starts_with("Ljavax/")
        || desc.starts_with("Landroid/")
        || desc.starts_with("Landroidx/")
        || desc.starts_with("Lkotlin/")
        || desc.starts_with("Lkotlinx/")
        || desc.starts_with("Ldalvik/")
        || desc.starts_with("Lorg/json/")
}

/// Filters Micro-VM string outputs to plausible human/protocol plaintext (rejecting binary noise).
pub fn is_plausible_decrypted_string(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.len() < 2 || s.len() > MAX_STRING_LEN || s.contains('\0') {
        return false;
    }
    let total = s.chars().count();
    if total == 0 {
        return false;
    }
    let printable = s
        .chars()
        .filter(|&c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
        .count();
    printable * 100 >= total * 90
}

impl<'a> DexFile<'a> {
    /// Looks up `(class_def_idx, code_off)` for a DEX `method_idx` without full outline parsing.
    pub fn find_method_code_off(&self, target_method_idx: u32) -> Option<(u32, u32)> {
        let (class_type_idx, _) = self.get_method_id_indices(target_method_idx)?;
        let base = self.header.class_defs_off as usize;
        for cidx in 0..self.header.class_defs_size {
            let off = base + (cidx as usize) * 32;
            if read_u32(self.data, off)? != class_type_idx {
                continue;
            }
            let class_data_off = read_u32(self.data, off + 24)?;
            if class_data_off == 0 {
                return None;
            }
            let mut pos = class_data_off as usize;
            let static_fields = next_uleb(self.data, &mut pos).ok()?;
            let inst_fields = next_uleb(self.data, &mut pos).ok()?;
            let direct_methods = next_uleb(self.data, &mut pos).ok()?;
            let virtual_methods = next_uleb(self.data, &mut pos).ok()?;
            for _ in 0..static_fields.saturating_add(inst_fields) {
                let _ = next_uleb(self.data, &mut pos).ok()?;
                let _ = next_uleb(self.data, &mut pos).ok()?;
            }
            for count in [direct_methods, virtual_methods] {
                let mut midx = 0u32;
                for _ in 0..count {
                    midx = midx.checked_add(next_uleb(self.data, &mut pos).ok()?)?;
                    let _flags = next_uleb(self.data, &mut pos).ok()?;
                    let code_off = next_uleb(self.data, &mut pos).ok()?;
                    if midx == target_method_idx {
                        return Some((cidx, code_off));
                    }
                }
            }
            return None;
        }
        None
    }

    fn find_clinit_code_off(&self, class_def_idx: u32) -> Option<u32> {
        let off = self.header.class_defs_off as usize + (class_def_idx as usize) * 32;
        let class_data_off = read_u32(self.data, off + 24)?;
        if class_data_off == 0 {
            return None;
        }
        let mut pos = class_data_off as usize;
        let static_fields = next_uleb(self.data, &mut pos).ok()?;
        let inst_fields = next_uleb(self.data, &mut pos).ok()?;
        let direct_methods = next_uleb(self.data, &mut pos).ok()?;
        let _virtual_methods = next_uleb(self.data, &mut pos).ok()?;
        for _ in 0..static_fields.saturating_add(inst_fields) {
            let _ = next_uleb(self.data, &mut pos).ok()?;
            let _ = next_uleb(self.data, &mut pos).ok()?;
        }
        let mut midx = 0u32;
        for _ in 0..direct_methods {
            midx = midx.checked_add(next_uleb(self.data, &mut pos).ok()?)?;
            let _flags = next_uleb(self.data, &mut pos).ok()?;
            let code_off = next_uleb(self.data, &mut pos).ok()?;
            if let Ok((_, name)) = self.get_method_class_and_name(midx)
                && name == "<clinit>"
            {
                return (code_off != 0).then_some(code_off);
            }
        }
        None
    }

    /// Evaluates a pure same-DEX static `String`-returning method using the sandboxed Micro-VM.
    /// Returns `Some(decrypted)` only if execution terminates cleanly within strict step/memory
    /// limits and yields a plausible printable string distinct from any single trivial identity arg.
    pub fn try_eval_static_string_decryptor(
        &self,
        method_idx: u32,
        args: &[VmValue],
    ) -> Option<String> {
        let (cls_desc, _params, ret_ty, mname) = self.get_method_ref(method_idx).ok()?;
        if ret_ty != "java.lang.String"
            || mname == "<clinit>"
            || mname == "<init>"
            || is_framework_class_desc(&cls_desc)
        {
            return None;
        }
        let (_, code_off) = self.find_method_code_off(method_idx)?;
        if code_off == 0 {
            return None;
        }
        let code = self.decode_code_item_light(code_off).ok()?;
        if code.insns.len() > 256 {
            return None;
        }
        let mut vm = VmState::new(self);
        let result = vm.eval_method_code(&code, args, 0, false)?;
        let VmValue::Str(decrypted) = result else {
            return None;
        };
        if !is_plausible_decrypted_string(&decrypted) {
            return None;
        }
        // Reject trivial identity wrappers where output equals the single input string unchanged.
        if args.len() == 1
            && let VmValue::Str(ref inp) = args[0]
            && inp == &decrypted
        {
            return None;
        }
        Some(decrypted)
    }

    /// Scans the DEX for constant-argument calls to pure static `String`-returning methods
    /// (e.g. XOR/Base64/byte-table string obfuscators) and returns recovered plaintext strings.
    pub fn scan_decrypted_strings(&self, max_evals: usize) -> Vec<DecryptedStringHit> {
        if max_evals == 0 {
            return Vec::new();
        }
        // Step 1: Collect candidate same-DEX static `String`-returning methods in one O(N) pass.
        // Restrict to compact decryptor bodies (insns_size <= 256) with non-empty arguments or
        // static table reads.
        let mut decryptor_candidates: HashMap<u32, (String, u32)> = HashMap::new();
        let base = self.header.class_defs_off as usize;
        for cidx in 0..self.header.class_defs_size {
            let off = base + (cidx as usize) * 32;
            let Some(class_type_idx) = read_u32(self.data, off) else {
                continue;
            };
            let Some(desc_bytes) = self.get_type_descriptor_bytes(class_type_idx) else {
                continue;
            };
            let Ok(desc_str) = std::str::from_utf8(desc_bytes) else {
                continue;
            };
            if is_framework_class_desc(desc_str) {
                continue;
            }
            let Some(class_data_off) = read_u32(self.data, off + 24) else {
                continue;
            };
            if class_data_off == 0 {
                continue;
            }
            let mut pos = class_data_off as usize;
            let Ok(sf) = next_uleb(self.data, &mut pos) else {
                continue;
            };
            let Ok(if_) = next_uleb(self.data, &mut pos) else {
                continue;
            };
            let Ok(dm) = next_uleb(self.data, &mut pos) else {
                continue;
            };
            let Ok(_vm) = next_uleb(self.data, &mut pos) else {
                continue;
            };
            for _ in 0..sf.saturating_add(if_) {
                if next_uleb(self.data, &mut pos).is_err()
                    || next_uleb(self.data, &mut pos).is_err()
                {
                    break;
                }
            }
            let mut midx = 0u32;
            for _ in 0..dm {
                let (Ok(diff), Ok(flags), Ok(code_off)) = (
                    next_uleb(self.data, &mut pos),
                    next_uleb(self.data, &mut pos),
                    next_uleb(self.data, &mut pos),
                ) else {
                    break;
                };
                midx = midx.saturating_add(diff);
                // Must be ACC_STATIC (0x0008) with code
                if (flags & 0x0008) == 0 || code_off == 0 {
                    continue;
                }
                let insns_size = read_u32(self.data, code_off as usize + 12).unwrap_or(u32::MAX);
                if !(4..=256).contains(&insns_size) {
                    continue;
                }
                if let Ok((cdesc, params, ret, mname)) = self.get_method_ref(midx)
                    && ret == "java.lang.String"
                    && !params.is_empty()
                    && params.len() <= 4
                    && params.iter().all(|p| {
                        matches!(
                            p.as_str(),
                            "int" | "long" | "java.lang.String" | "byte[]" | "char[]" | "int[]"
                        )
                    })
                {
                    let fq = format!("{}#{}", format_type_descriptor(&cdesc), mname);
                    decryptor_candidates.insert(midx, (fq, code_off));
                }
            }
        }
        if decryptor_candidates.is_empty() {
            return Vec::new();
        }

        // Step 2: Scan methods for `invoke-static` sites targeting candidate decryptors with
        // constant literal/array arguments, evaluating each unique `(midx, args)` once.
        let mut hits: Vec<DecryptedStringHit> = Vec::new();
        let mut eval_cache: HashMap<(u32, Vec<VmValue>), Option<String>> = HashMap::new();
        let mut evals_used = 0usize;

        'outer: for cidx in 0..self.header.class_defs_size {
            let off = base + (cidx as usize) * 32;
            let Some(class_type_idx) = read_u32(self.data, off) else {
                continue;
            };
            let Some(desc_bytes) = self.get_type_descriptor_bytes(class_type_idx) else {
                continue;
            };
            let Ok(desc_str) = std::str::from_utf8(desc_bytes) else {
                continue;
            };
            if is_framework_class_desc(desc_str) {
                continue;
            }
            let Some(class_data_off) = read_u32(self.data, off + 24) else {
                continue;
            };
            if class_data_off == 0 {
                continue;
            }
            let mut pos = class_data_off as usize;
            let (Ok(sf), Ok(if_), Ok(dm), Ok(vm)) = (
                next_uleb(self.data, &mut pos),
                next_uleb(self.data, &mut pos),
                next_uleb(self.data, &mut pos),
                next_uleb(self.data, &mut pos),
            ) else {
                continue;
            };
            for _ in 0..sf.saturating_add(if_) {
                if next_uleb(self.data, &mut pos).is_err()
                    || next_uleb(self.data, &mut pos).is_err()
                {
                    break;
                }
            }
            let mut caller_cls_name: Option<String> = None;
            for count in [dm, vm] {
                let mut midx = 0u32;
                for _ in 0..count {
                    let (Ok(diff), Ok(_flags), Ok(code_off)) = (
                        next_uleb(self.data, &mut pos),
                        next_uleb(self.data, &mut pos),
                        next_uleb(self.data, &mut pos),
                    ) else {
                        break;
                    };
                    midx = midx.saturating_add(diff);
                    if code_off == 0 {
                        continue;
                    }
                    let Ok(code) = self.decode_code_item_light(code_off) else {
                        continue;
                    };
                    // Fast pre-check: does this method even invoke any candidate decryptor?
                    if !code.insns.iter().any(|i| {
                        matches!(i.opcode, 0x71 | 0x77)
                            && i.ref_index
                                .is_some_and(|r| decryptor_candidates.contains_key(&r))
                    }) {
                        continue;
                    }

                    let mut const_regs: HashMap<u16, VmValue> = HashMap::new();
                    let mut last_filled: Option<VmValue> = None;
                    for insn in &code.insns {
                        match insn.opcode {
                            0x01..=0x09 => {
                                if let (Some(&d), Some(&s)) =
                                    (insn.regs.first(), insn.regs.get(1))
                                {
                                    if let Some(v) = const_regs.get(&s).cloned() {
                                        const_regs.insert(d, v);
                                    } else {
                                        const_regs.remove(&d);
                                    }
                                }
                            }
                            0x0a..=0x0c => {
                                if let Some(&d) = insn.regs.first() {
                                    if let Some(v) = last_filled.take() {
                                        const_regs.insert(d, v);
                                    } else {
                                        const_regs.remove(&d);
                                    }
                                }
                            }
                            0x12..=0x15 => {
                                if let (Some(&d), Some(lit)) = (insn.regs.first(), insn.literal) {
                                    const_regs.insert(d, VmValue::Int(lit as i32));
                                }
                            }
                            0x16..=0x19 => {
                                if let (Some(&d), Some(lit)) = (insn.regs.first(), insn.literal) {
                                    const_regs.insert(d, VmValue::Long(lit));
                                }
                            }
                            0x1a | 0x1b => {
                                if let (Some(&d), Some(sidx)) =
                                    (insn.regs.first(), insn.ref_index)
                                    && let Ok(s) = self.get_string(sidx)
                                    && s.len() <= MAX_STRING_LEN
                                {
                                    const_regs.insert(d, VmValue::Str(s));
                                }
                            }
                            0x23 => {
                                if let (Some(&d), Some(&lr), Some(tidx)) =
                                    (insn.regs.first(), insn.regs.get(1), insn.ref_index)
                                    && let Some(VmValue::Int(len)) = const_regs.get(&lr)
                                    && (0..=1024).contains(len)
                                    && let Ok(desc) = self.get_type_descriptor(tidx)
                                {
                                    let n = *len as usize;
                                    match desc.as_str() {
                                        "[B" => {
                                            const_regs.insert(d, VmValue::ByteArray(vec![0; n]));
                                        }
                                        "[C" => {
                                            const_regs.insert(d, VmValue::CharArray(vec![0; n]));
                                        }
                                        "[I" => {
                                            const_regs.insert(d, VmValue::IntArray(vec![0; n]));
                                        }
                                        _ => {
                                            const_regs.remove(&d);
                                        }
                                    }
                                }
                            }
                            0x24 | 0x25 => {
                                last_filled = None;
                                if let Some(tidx) = insn.ref_index
                                    && let Ok(desc) = self.get_type_descriptor(tidx)
                                    && insn.regs.len() <= 512
                                {
                                    if desc == "[B" {
                                        let mut out = Vec::with_capacity(insn.regs.len());
                                        if insn.regs.iter().all(|r| {
                                            if let Some(VmValue::Int(v)) = const_regs.get(r) {
                                                out.push(*v as u8);
                                                true
                                            } else {
                                                false
                                            }
                                        }) {
                                            last_filled = Some(VmValue::ByteArray(out));
                                        }
                                    } else if desc == "[I" {
                                        let mut out = Vec::with_capacity(insn.regs.len());
                                        if insn.regs.iter().all(|r| {
                                            if let Some(VmValue::Int(v)) = const_regs.get(r) {
                                                out.push(*v);
                                                true
                                            } else {
                                                false
                                            }
                                        }) {
                                            last_filled = Some(VmValue::IntArray(out));
                                        }
                                    }
                                }
                            }
                            0x26 => {
                                if let (Some(&ar), Some(payload)) =
                                    (insn.regs.first(), insn.array_data.as_ref())
                                    && let Some(arr) = const_regs.get_mut(&ar)
                                {
                                    let _ = apply_array_payload(arr, payload);
                                }
                            }
                            0x4b | 0x4f | 0x50 => {
                                if let (Some(&vr), Some(&ar), Some(&ir)) = (
                                    insn.regs.first(),
                                    insn.regs.get(1),
                                    insn.regs.get(2),
                                ) && let (Some(VmValue::Int(val)), Some(VmValue::Int(idx))) =
                                    (const_regs.get(&vr).cloned(), const_regs.get(&ir).cloned())
                                    && let Ok(u) = usize::try_from(idx)
                                    && let Some(arr) = const_regs.get_mut(&ar)
                                {
                                    match arr {
                                        VmValue::ByteArray(b) => {
                                            if let Some(slot) = b.get_mut(u) {
                                                *slot = val as u8;
                                            }
                                        }
                                        VmValue::CharArray(c) => {
                                            if let Some(slot) = c.get_mut(u) {
                                                *slot = val as u16;
                                            }
                                        }
                                        VmValue::IntArray(v) => {
                                            if let Some(slot) = v.get_mut(u) {
                                                *slot = val;
                                            }
                                        }
                                        _ => {}
                                    }
                                }
                            }
                            0x71 | 0x77 => {
                                last_filled = None;
                                if let Some(callee_idx) = insn.ref_index
                                    && let Some((callee_fq, callee_off)) =
                                        decryptor_candidates.get(&callee_idx)
                                    && let Ok((_, params, _, _)) = self.get_method_ref(callee_idx)
                                {
                                    let mut rcur = 0usize;
                                    let mut args = Vec::with_capacity(params.len());
                                    let mut all_const = true;
                                    for p in &params {
                                        let Some(&r) = insn.regs.get(rcur) else {
                                            all_const = false;
                                            break;
                                        };
                                        if let Some(v) = const_regs.get(&r) {
                                            args.push(v.clone());
                                        } else {
                                            all_const = false;
                                            break;
                                        }
                                        rcur += if matches!(p.as_str(), "long" | "double") {
                                            2
                                        } else {
                                            1
                                        };
                                    }
                                    if all_const && !args.is_empty() {
                                        let key = (callee_idx, args.clone());
                                        let decrypted = if let Some(cached) = eval_cache.get(&key) {
                                            cached.clone()
                                        } else {
                                            if evals_used >= max_evals {
                                                break 'outer;
                                            }
                                            evals_used += 1;
                                            let res = self
                                                .decode_code_item_light(*callee_off)
                                                .ok()
                                                .and_then(|cc| {
                                                    let mut vm = VmState::new(self);
                                                    match vm.eval_method_code(&cc, &args, 0, false) {
                                                        Some(VmValue::Str(s))
                                                            if is_plausible_decrypted_string(&s)
                                                                && !(args.len() == 1
                                                                    && matches!(&args[0], VmValue::Str(inp) if inp == &s)) =>
                                                        {
                                                            Some(s)
                                                        }
                                                        _ => None,
                                                    }
                                                });
                                            eval_cache.insert(key, res.clone());
                                            res
                                        };
                                        if let Some(val) = decrypted {
                                            let cname = caller_cls_name
                                                .get_or_insert_with(|| format_type_descriptor(desc_str))
                                                .clone();
                                            let mname = self
                                                .get_method_class_and_name(midx)
                                                .map(|(_, m)| m)
                                                .unwrap_or_else(|_| "?".into());
                                            hits.push(DecryptedStringHit {
                                                caller_class: cname,
                                                caller_method: mname,
                                                callee_method: callee_fq.clone(),
                                                pc: insn.pc,
                                                value: val,
                                            });
                                        }
                                    }
                                }
                            }
                            // Any branch target / side-effecting overwrite resets tracked constants conservatively
                            0x28..=0x3d => {
                                last_filled = None;
                            }
                            _ => {
                                last_filled = None;
                                if let Some(&d) = insn.regs.first() {
                                    const_regs.remove(&d);
                                }
                            }
                        }
                    }
                }
            }
        }
        hits
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assemble_smali_to_dex;

    #[test]
    fn micro_vm_decrypts_xor_byte_array_and_base64_and_stops_infinite_loop() {
        // "https://secret.fe.dev" XOR 0x5A
        let secret = b"https://secret.fe.dev";
        let xored: Vec<u8> = secret.iter().map(|b| b ^ 0x5a).collect();
        let array_lines: String = xored
            .iter()
            .map(|b| format!("        {:#04x}t", *b as i8))
            .collect::<Vec<_>>()
            .join("\n");

        let smali = format!(
            r#"
.class public Lcom/demo/ObfStrings;
.super Ljava/lang/Object;

.method public static xorDecode([BI)Ljava/lang/String;
    .registers 6
    array-length v0, p0
    new-array v1, v0, [B
    const/4 v2, 0x0
    :loop
    if-ge v2, v0, :done
    aget-byte v3, p0, v2
    xor-int/2addr v3, p1
    int-to-byte v3, v3
    aput-byte v3, v1, v2
    add-int/lit8 v2, v2, 0x1
    goto :loop
    :done
    new-instance v2, Ljava/lang/String;
    invoke-direct {{v2, v1}}, Ljava/lang/String;-><init>([B)V
    return-object v2
.end method

.method public static b64Decode(Ljava/lang/String;)Ljava/lang/String;
    .registers 4
    const/4 v0, 0x0
    invoke-static {{p0, v0}}, Landroid/util/Base64;->decode(Ljava/lang/String;I)[B
    move-result-object v1
    new-instance v2, Ljava/lang/String;
    invoke-direct {{v2, v1}}, Ljava/lang/String;-><init>([B)V
    return-object v2
.end method

.method public static infiniteLoop(I)Ljava/lang/String;
    .registers 2
    :spin
    add-int/lit8 p0, p0, 0x1
    goto :spin
.end method

.method public static useSecrets()V
    .registers 4
    const/16 v0, {len}
    new-array v1, v0, [B
    fill-array-data v1, :xor_data
    const/16 v2, 0x5a
    invoke-static {{v1, v2}}, Lcom/demo/ObfStrings;->xorDecode([BI)Ljava/lang/String;
    move-result-object v3

    const-string v0, "QVBJX0tFWV8xMjM0NTY="
    invoke-static {{v0}}, Lcom/demo/ObfStrings;->b64Decode(Ljava/lang/String;)Ljava/lang/String;
    move-result-object v1

    const/4 v0, 0x1
    invoke-static {{v0}}, Lcom/demo/ObfStrings;->infiniteLoop(I)Ljava/lang/String;
    move-result-object v2
    return-void

    :xor_data
    .array-data 1
{array_lines}
    .end array-data
.end method
"#,
            len = xored.len(),
            array_lines = array_lines
        );

        let assembled = assemble_smali_to_dex(&[smali.as_str()]).expect("assemble smali");
        let dex = DexFile::parse(&assembled.dex_bytes).expect("parse dex");

        let hits = dex.scan_decrypted_strings(64);
        let values: Vec<&str> = hits.iter().map(|h| h.value.as_str()).collect();
        assert!(
            values.contains(&"https://secret.fe.dev"),
            "Micro-VM must decrypt XOR byte[] via fill-array-data: {values:?}"
        );
        assert!(
            values.contains(&"API_KEY_123456"),
            "Micro-VM must decrypt Android Base64 string: {values:?}"
        );
        // Infinite loop must cleanly trip MAX_STEPS fuse and produce no bogus output or hang!
        assert_eq!(hits.len(), 2, "expected exactly 2 decrypted hits: {hits:?}");
    }
}
