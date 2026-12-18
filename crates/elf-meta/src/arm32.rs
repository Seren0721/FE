//! Pure-Rust ARMv7 (32-bit ARM + 16/32-bit Thumb/Thumb-2) machine-code decoder,
//! PIC literal-pool / `.rodata` string & `JNIEnv*` vtable annotator, basic-block CFG builder,
//! and Pseudo-C lifter for Android `armeabi-v7a` `.so` libraries.

use crate::arm64::{NativeCfgBlock, NativeInsn, RawRegisterNativesCall};
use crate::jni_table::{
    JNI_ENV_FIND_CLASS_SLOT, JNI_ENV_REGISTER_NATIVES_SLOT, jni_env_method_by_offset,
    jni_vm_method_by_offset,
};
use std::collections::{BTreeSet, HashMap};

const ARM_CONDS: [&str; 16] = [
    "eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "", "nv",
];

#[derive(Debug, Clone)]
pub enum Arm32Op {
    MovImm { rd: u8, imm: u32 },
    Movt { rd: u8, imm16: u16 },
    MovReg { rd: u8, rm: u8 },
    AddImm { rd: u8, rn: u8, imm: u32 },
    SubImm { rd: u8, rn: u8, imm: u32 },
    AddReg { rd: u8, rn: u8, rm: u8 },
    AddPc { rd: u8, pc_val: u64 },
    LdrLit { rt: u8, lit_va: u64 },
    LdrImm { rt: u8, rn: u8, off: i32 },
    StrImm { rt: u8, rn: u8, off: i32 },
    CmpImm { rn: u8, imm: u32 },
    CmpReg { rn: u8, rm: u8 },
    Branch { target: u64, cond: &'static str },
    BranchLink { target: u64 },
    BranchReg { rm: u8, is_call: bool },
    Return,
    Svc { imm: u32 },
    PushPop,
    Nop,
    Other,
}

#[derive(Debug, Clone)]
pub struct DecodedArm32 {
    pub insn: NativeInsn,
    pub op: Arm32Op,
}

pub struct Arm32AnalysisResult {
    pub insns: Vec<NativeInsn>,
    pub cfg_blocks: Vec<NativeCfgBlock>,
    pub pseudo_c: String,
    pub referenced_strings: Vec<String>,
    pub called_symbols: Vec<String>,
    pub jni_calls: Vec<String>,
}

fn sign_extend32(val: u32, bits: u8) -> i32 {
    let shift = 32 - bits;
    ((val << shift) as i32) >> shift
}

fn rname(r: u8) -> &'static str {
    match r {
        0 => "r0",
        1 => "r1",
        2 => "r2",
        3 => "r3",
        4 => "r4",
        5 => "r5",
        6 => "r6",
        7 => "r7",
        8 => "r8",
        9 => "r9",
        10 => "r10",
        11 => "fp",
        12 => "ip",
        13 => "sp",
        14 => "lr",
        _ => "pc",
    }
}

fn fmt_reglist(mask: u16) -> String {
    let mut parts = Vec::new();
    for r in 0..16u8 {
        if (mask & (1 << r)) != 0 {
            parts.push(rname(r));
        }
    }
    format!("{{{}}}", parts.join(", "))
}

/// Decodes a sequence of ARMv7 instructions (either ARM mode or Thumb/Thumb-2 mode).
pub fn decode_arm32_stream(
    bytes: &[u8],
    base_addr: u64,
    is_thumb: bool,
    max_insns: usize,
) -> Vec<DecodedArm32> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < bytes.len() && out.len() < max_insns {
        let addr = base_addr + off as u64;
        if is_thumb {
            if off + 2 > bytes.len() {
                break;
            }
            let hw1 = u16::from_le_bytes([bytes[off], bytes[off + 1]]);
            let is_32 = (hw1 >> 11) >= 0x1d;
            if is_32 && off + 4 <= bytes.len() {
                let hw2 = u16::from_le_bytes([bytes[off + 2], bytes[off + 3]]);
                out.push(decode_thumb32(addr, hw1, hw2));
                off += 4;
            } else {
                out.push(decode_thumb16(addr, hw1));
                off += 2;
            }
        } else {
            if off + 4 > bytes.len() {
                break;
            }
            let word = u32::from_le_bytes([
                bytes[off],
                bytes[off + 1],
                bytes[off + 2],
                bytes[off + 3],
            ]);
            out.push(decode_arm_word(addr, word));
            off += 4;
        }
    }
    out
}

fn decode_arm_word(addr: u64, word: u32) -> DecodedArm32 {
    let bytes_hex = format!(
        "{:02x} {:02x} {:02x} {:02x}",
        word & 0xff,
        (word >> 8) & 0xff,
        (word >> 16) & 0xff,
        (word >> 24) & 0xff
    );
    let make = |mnemonic: String,
                operands: String,
                branch_target: Option<u64>,
                is_call: bool,
                is_terminator: bool,
                op: Arm32Op| DecodedArm32 {
        insn: NativeInsn {
            addr,
            bytes_hex: bytes_hex.clone(),
            mnemonic,
            operands,
            comment: None,
            branch_target,
            is_call,
            is_terminator,
        },
        op,
    };

    if word == 0xe320_f000 || word == 0xe1a0_0000 {
        return make("nop".into(), String::new(), None, false, false, Arm32Op::Nop);
    }

    let cond_idx = ((word >> 28) & 0xf) as usize;
    let cond = ARM_CONDS[cond_idx];
    let pc = addr.wrapping_add(8);

    // BLX immediate (unconditional, cond == 0xf)
    if (word & 0xfe00_0000) == 0xfa00_0000 {
        let h = ((word >> 24) & 1) as i64;
        let imm24 = sign_extend32(word & 0x00ff_ffff, 24) as i64;
        let target = (pc as i64).wrapping_add((imm24 << 2) | (h << 1)) as u64;
        return make(
            "blx".into(),
            format!("0x{target:x}"),
            Some(target),
            true,
            false,
            Arm32Op::BranchLink { target },
        );
    }

    // B / BL
    if (word & 0x0e00_0000) == 0x0a00_0000 {
        let is_bl = ((word >> 24) & 1) != 0;
        let imm24 = sign_extend32(word & 0x00ff_ffff, 24) as i64;
        let target = (pc as i64).wrapping_add(imm24 << 2) as u64;
        if is_bl {
            return make(
                format!("bl{cond}"),
                format!("0x{target:x}"),
                Some(target),
                true,
                false,
                Arm32Op::BranchLink { target },
            );
        }
        return make(
            format!("b{cond}"),
            format!("0x{target:x}"),
            Some(target),
            false,
            cond.is_empty(),
            Arm32Op::Branch { target, cond },
        );
    }

    // BX / BLX Rm
    if (word & 0x0fff_ffd0) == 0x012f_ff10 {
        let is_call = ((word >> 5) & 1) != 0;
        let rm = (word & 0xf) as u8;
        if !is_call && rm == 14 && cond.is_empty() {
            return make("bx".into(), "lr".into(), None, false, true, Arm32Op::Return);
        }
        let mn = if is_call {
            format!("blx{cond}")
        } else {
            format!("bx{cond}")
        };
        return make(
            mn,
            rname(rm).into(),
            None,
            is_call,
            !is_call && cond.is_empty(),
            Arm32Op::BranchReg { rm, is_call },
        );
    }

    // SVC
    if (word & 0x0f00_0000) == 0x0f00_0000 {
        let imm = word & 0x00ff_ffff;
        return make(
            format!("svc{cond}"),
            format!("#0x{imm:x}"),
            None,
            true,
            false,
            Arm32Op::Svc { imm },
        );
    }

    // MOVW / MOVT
    if (word & 0x0fb0_0000) == 0x0300_0000 {
        let is_t = ((word >> 22) & 1) != 0;
        let rd = ((word >> 12) & 0xf) as u8;
        let imm16 = ((((word >> 16) & 0xf) << 12) | (word & 0xfff)) as u16;
        if is_t {
            return make(
                format!("movt{cond}"),
                format!("{}, #0x{imm16:x}", rname(rd)),
                None,
                false,
                false,
                Arm32Op::Movt { rd, imm16 },
            );
        }
        return make(
            format!("movw{cond}"),
            format!("{}, #0x{imm16:x}", rname(rd)),
            None,
            false,
            false,
            Arm32Op::MovImm {
                rd,
                imm: imm16 as u32,
            },
        );
    }

    // PUSH / POP / LDM / STM
    if (word & 0x0e00_0000) == 0x0800_0000 {
        let p = ((word >> 24) & 1) != 0;
        let u = ((word >> 23) & 1) != 0;
        let w = ((word >> 21) & 1) != 0;
        let l = ((word >> 20) & 1) != 0;
        let rn = ((word >> 16) & 0xf) as u8;
        let reglist = (word & 0xffff) as u16;
        let pops_pc = l && (reglist & 0x8000) != 0;
        if rn == 13 && w && !l && p && !u {
            return make(
                format!("push{cond}"),
                fmt_reglist(reglist),
                None,
                false,
                false,
                Arm32Op::PushPop,
            );
        }
        if rn == 13 && w && l && !p && u {
            return make(
                format!("pop{cond}"),
                fmt_reglist(reglist),
                None,
                false,
                pops_pc && cond.is_empty(),
                if pops_pc {
                    Arm32Op::Return
                } else {
                    Arm32Op::PushPop
                },
            );
        }
        let mn = if l { format!("ldm{cond}") } else { format!("stm{cond}") };
        return make(
            mn,
            format!("{}{}, {}", rname(rn), if w { "!" } else { "" }, fmt_reglist(reglist)),
            None,
            false,
            pops_pc && cond.is_empty(),
            if pops_pc {
                Arm32Op::Return
            } else {
                Arm32Op::Other
            },
        );
    }

    // LDR / STR immediate offset
    if (word & 0x0c00_0000) == 0x0400_0000 {
        let u = ((word >> 23) & 1) != 0;
        let b = ((word >> 22) & 1) != 0;
        let l = ((word >> 20) & 1) != 0;
        let rn = ((word >> 16) & 0xf) as u8;
        let rt = ((word >> 12) & 0xf) as u8;
        let imm12 = (word & 0xfff) as i32;
        let off = if u { imm12 } else { -imm12 };
        let mn = match (l, b) {
            (true, false) => format!("ldr{cond}"),
            (true, true) => format!("ldrb{cond}"),
            (false, false) => format!("str{cond}"),
            (false, true) => format!("strb{cond}"),
        };
        if l && rn == 15 {
            let lit_va = (pc as i64).wrapping_add(off as i64) as u64;
            return make(
                mn,
                format!("{}, [pc, #{}0x{:x}]", rname(rt), if off < 0 { "-" } else { "" }, off.unsigned_abs()),
                None,
                false,
                rt == 15 && cond.is_empty(),
                Arm32Op::LdrLit { rt, lit_va },
            );
        }
        let mem = if off == 0 {
            format!("[{}]", rname(rn))
        } else if off > 0 {
            format!("[{}, #0x{off:x}]", rname(rn))
        } else {
            format!("[{}, #-0x{:x}]", rname(rn), off.unsigned_abs())
        };
        let op = if l {
            Arm32Op::LdrImm { rt, rn, off }
        } else {
            Arm32Op::StrImm { rt, rn, off }
        };
        return make(
            mn,
            format!("{}, {mem}", rname(rt)),
            None,
            false,
            l && rt == 15 && cond.is_empty(),
            op,
        );
    }

    // Data processing (immediate & register)
    if (word & 0x0c00_0000) == 0x0000_0000 {
        let is_imm = ((word >> 25) & 1) != 0;
        let opcode = ((word >> 21) & 0xf) as u8;
        let rn = ((word >> 16) & 0xf) as u8;
        let rd = ((word >> 12) & 0xf) as u8;
        let op_names = [
            "and", "eor", "sub", "rsb", "add", "adc", "sbc", "rsc", "tst", "teq", "cmp", "cmn",
            "orr", "mov", "bic", "mvn",
        ];
        let base_mn = op_names[opcode as usize];
        if is_imm {
            let rot = ((word >> 8) & 0xf) * 2;
            let imm = (word & 0xff).rotate_right(rot);
            if opcode == 13 {
                return make(
                    format!("mov{cond}"),
                    format!("{}, #0x{imm:x}", rname(rd)),
                    None,
                    false,
                    false,
                    Arm32Op::MovImm { rd, imm },
                );
            }
            if opcode == 10 {
                return make(
                    format!("cmp{cond}"),
                    format!("{}, #0x{imm:x}", rname(rn)),
                    None,
                    false,
                    false,
                    Arm32Op::CmpImm { rn, imm },
                );
            }
            let op = match opcode {
                4 => Arm32Op::AddImm { rd, rn, imm },
                2 => Arm32Op::SubImm { rd, rn, imm },
                _ => Arm32Op::Other,
            };
            return make(
                format!("{base_mn}{cond}"),
                format!("{}, {}, #0x{imm:x}", rname(rd), rname(rn)),
                None,
                false,
                false,
                op,
            );
        } else {
            let rm = (word & 0xf) as u8;
            if opcode == 13 {
                return make(
                    format!("mov{cond}"),
                    format!("{}, {}", rname(rd), rname(rm)),
                    None,
                    false,
                    rd == 15 && cond.is_empty(),
                    if rd == 15 && rm == 14 {
                        Arm32Op::Return
                    } else {
                        Arm32Op::MovReg { rd, rm }
                    },
                );
            }
            if opcode == 10 {
                return make(
                    format!("cmp{cond}"),
                    format!("{}, {}", rname(rn), rname(rm)),
                    None,
                    false,
                    false,
                    Arm32Op::CmpReg { rn, rm },
                );
            }
            let op = if opcode == 4 && rn == 15 {
                Arm32Op::AddPc {
                    rd,
                    pc_val: pc,
                }
            } else if opcode == 4 {
                Arm32Op::AddReg { rd, rn, rm }
            } else {
                Arm32Op::Other
            };
            return make(
                format!("{base_mn}{cond}"),
                format!("{}, {}, {}", rname(rd), rname(rn), rname(rm)),
                None,
                false,
                false,
                op,
            );
        }
    }

    make(
        ".word".into(),
        format!("0x{word:08x}"),
        None,
        false,
        false,
        Arm32Op::Other,
    )
}

fn decode_thumb16(addr: u64, hw: u16) -> DecodedArm32 {
    let bytes_hex = format!("{:02x} {:02x}", hw & 0xff, (hw >> 8) & 0xff);
    let make = |mnemonic: &str,
                operands: String,
                branch_target: Option<u64>,
                is_call: bool,
                is_terminator: bool,
                op: Arm32Op| DecodedArm32 {
        insn: NativeInsn {
            addr,
            bytes_hex: bytes_hex.clone(),
            mnemonic: mnemonic.to_string(),
            operands,
            comment: None,
            branch_target,
            is_call,
            is_terminator,
        },
        op,
    };

    if hw == 0xbf00 {
        return make("nop", String::new(), None, false, false, Arm32Op::Nop);
    }

    // MOVS / CMP / ADDS / SUBS imm8
    if (hw & 0xe000) == 0x2000 {
        let op = (hw >> 11) & 3;
        let rd = ((hw >> 8) & 7) as u8;
        let imm = (hw & 0xff) as u32;
        return match op {
            0 => make(
                "movs",
                format!("{}, #0x{imm:x}", rname(rd)),
                None,
                false,
                false,
                Arm32Op::MovImm { rd, imm },
            ),
            1 => make(
                "cmp",
                format!("{}, #0x{imm:x}", rname(rd)),
                None,
                false,
                false,
                Arm32Op::CmpImm { rn: rd, imm },
            ),
            2 => make(
                "adds",
                format!("{}, #0x{imm:x}", rname(rd)),
                None,
                false,
                false,
                Arm32Op::AddImm { rd, rn: rd, imm },
            ),
            _ => make(
                "subs",
                format!("{}, #0x{imm:x}", rname(rd)),
                None,
                false,
                false,
                Arm32Op::SubImm { rd, rn: rd, imm },
            ),
        };
    }

    // ADD / CMP / MOV high registers + BX / BLX
    if (hw & 0xfc00) == 0x4400 {
        let op = (hw >> 8) & 3;
        let d = ((hw >> 7) & 1) as u8;
        let rm = ((hw >> 3) & 0xf) as u8;
        let rd = (d << 3) | ((hw & 7) as u8);
        match op {
            0 => {
                // `add rd, pc` is Android's Thumb PIC string/GOT calculation
                if rm == 15 {
                    return make(
                        "add",
                        format!("{}, pc", rname(rd)),
                        None,
                        false,
                        false,
                        Arm32Op::AddPc {
                            rd,
                            pc_val: addr.wrapping_add(4),
                        },
                    );
                }
                return make(
                    "add",
                    format!("{}, {}", rname(rd), rname(rm)),
                    None,
                    false,
                    false,
                    Arm32Op::AddReg { rd, rn: rd, rm },
                );
            }
            1 => {
                return make(
                    "cmp",
                    format!("{}, {}", rname(rd), rname(rm)),
                    None,
                    false,
                    false,
                    Arm32Op::CmpReg { rn: rd, rm },
                );
            }
            2 => {
                return make(
                    "mov",
                    format!("{}, {}", rname(rd), rname(rm)),
                    None,
                    false,
                    rd == 15,
                    if rd == 15 && rm == 14 {
                        Arm32Op::Return
                    } else {
                        Arm32Op::MovReg { rd, rm }
                    },
                );
            }
            _ => {
                let is_call = ((hw >> 7) & 1) != 0;
                if !is_call && rm == 14 {
                    return make("bx", "lr".into(), None, false, true, Arm32Op::Return);
                }
                return make(
                    if is_call { "blx" } else { "bx" },
                    rname(rm).into(),
                    None,
                    is_call,
                    !is_call,
                    Arm32Op::BranchReg { rm, is_call },
                );
            }
        }
    }

    // LDR Rt, [pc, #imm8*4]
    if (hw & 0xf800) == 0x4800 {
        let rt = ((hw >> 8) & 7) as u8;
        let imm = ((hw & 0xff) as u64) << 2;
        let lit_va = ((addr.wrapping_add(4)) & !3).wrapping_add(imm);
        return make(
            "ldr",
            format!("{}, [pc, #0x{imm:x}]", rname(rt)),
            None,
            false,
            false,
            Arm32Op::LdrLit { rt, lit_va },
        );
    }

    // LDR / STR imm5*4
    if (hw & 0xf000) == 0x6000 {
        let is_load = ((hw >> 11) & 1) != 0;
        let imm = (((hw >> 6) & 0x1f) as i32) << 2;
        let rn = ((hw >> 3) & 7) as u8;
        let rt = (hw & 7) as u8;
        let mem = if imm == 0 {
            format!("[{}]", rname(rn))
        } else {
            format!("[{}, #0x{imm:x}]", rname(rn))
        };
        return make(
            if is_load { "ldr" } else { "str" },
            format!("{}, {mem}", rname(rt)),
            None,
            false,
            false,
            if is_load {
                Arm32Op::LdrImm { rt, rn, off: imm }
            } else {
                Arm32Op::StrImm { rt, rn, off: imm }
            },
        );
    }

    // LDR / STR SP-relative
    if (hw & 0xf000) == 0x9000 {
        let is_load = ((hw >> 11) & 1) != 0;
        let rt = ((hw >> 8) & 7) as u8;
        let imm = ((hw & 0xff) as i32) << 2;
        return make(
            if is_load { "ldr" } else { "str" },
            format!("{}, [sp, #0x{imm:x}]", rname(rt)),
            None,
            false,
            false,
            if is_load {
                Arm32Op::LdrImm { rt, rn: 13, off: imm }
            } else {
                Arm32Op::StrImm { rt, rn: 13, off: imm }
            },
        );
    }

    // PUSH / POP
    if (hw & 0xfe00) == 0xb400 {
        let mut mask = hw & 0xff;
        if (hw & 0x100) != 0 {
            mask |= 1 << 14;
        }
        return make("push", fmt_reglist(mask), None, false, false, Arm32Op::PushPop);
    }
    if (hw & 0xfe00) == 0xbc00 {
        let mut mask = hw & 0xff;
        let pops_pc = (hw & 0x100) != 0;
        if pops_pc {
            mask |= 1 << 15;
        }
        return make(
            "pop",
            fmt_reglist(mask),
            None,
            false,
            pops_pc,
            if pops_pc {
                Arm32Op::Return
            } else {
                Arm32Op::PushPop
            },
        );
    }

    // CBZ / CBNZ
    if (hw & 0xf500) == 0xb100 {
        let nz = ((hw >> 11) & 1) != 0;
        let i = ((hw >> 9) & 1) as u64;
        let imm5 = ((hw >> 3) & 0x1f) as u64;
        let rn = (hw & 7) as u8;
        let target = addr.wrapping_add(4).wrapping_add((i << 6) | (imm5 << 1));
        return make(
            if nz { "cbnz" } else { "cbz" },
            format!("{}, 0x{target:x}", rname(rn)),
            Some(target),
            false,
            false,
            Arm32Op::Branch {
                target,
                cond: if nz { "ne" } else { "eq" },
            },
        );
    }

    // Conditional branch B<cond> & SVC
    if (hw & 0xf000) == 0xd000 {
        let cond_idx = ((hw >> 8) & 0xf) as usize;
        if cond_idx == 15 {
            let imm = (hw & 0xff) as u32;
            return make("svc", format!("#0x{imm:x}"), None, true, false, Arm32Op::Svc { imm });
        }
        if cond_idx < 14 {
            let off = (sign_extend32((hw & 0xff) as u32, 8) as i64) << 1;
            let target = (addr.wrapping_add(4) as i64).wrapping_add(off) as u64;
            let cond = ARM_CONDS[cond_idx];
            return make(
                &format!("b{cond}"),
                format!("0x{target:x}"),
                Some(target),
                false,
                false,
                Arm32Op::Branch { target, cond },
            );
        }
    }

    // Unconditional B
    if (hw & 0xf800) == 0xe000 {
        let off = (sign_extend32((hw & 0x7ff) as u32, 11) as i64) << 1;
        let target = (addr.wrapping_add(4) as i64).wrapping_add(off) as u64;
        return make(
            "b",
            format!("0x{target:x}"),
            Some(target),
            false,
            true,
            Arm32Op::Branch { target, cond: "" },
        );
    }

    make(".short", format!("0x{hw:04x}"), None, false, false, Arm32Op::Other)
}

fn decode_thumb32(addr: u64, hw1: u16, hw2: u16) -> DecodedArm32 {
    let bytes_hex = format!(
        "{:02x} {:02x} {:02x} {:02x}",
        hw1 & 0xff,
        (hw1 >> 8) & 0xff,
        hw2 & 0xff,
        (hw2 >> 8) & 0xff
    );
    let make = |mnemonic: &str,
                operands: String,
                branch_target: Option<u64>,
                is_call: bool,
                is_terminator: bool,
                op: Arm32Op| DecodedArm32 {
        insn: NativeInsn {
            addr,
            bytes_hex: bytes_hex.clone(),
            mnemonic: mnemonic.to_string(),
            operands,
            comment: None,
            branch_target,
            is_call,
            is_terminator,
        },
        op,
    };

    // BL / BLX / B.W
    if (hw1 & 0xf800) == 0xf000 && (hw2 & 0x8000) != 0 {
        let s = ((hw1 >> 10) & 1) as u32;
        let j1 = ((hw2 >> 13) & 1) as u32;
        let j2 = ((hw2 >> 11) & 1) as u32;
        let i1 = (!(j1 ^ s)) & 1;
        let i2 = (!(j2 ^ s)) & 1;
        let imm25 = (s << 24)
            | (i1 << 23)
            | (i2 << 22)
            | (((hw1 & 0x3ff) as u32) << 12)
            | (((hw2 & 0x7ff) as u32) << 1);
        let off = sign_extend32(imm25, 25) as i64;
        if (hw2 & 0xd000) == 0xd000 {
            let target = (addr.wrapping_add(4) as i64).wrapping_add(off) as u64;
            return make(
                "bl",
                format!("0x{target:x}"),
                Some(target),
                true,
                false,
                Arm32Op::BranchLink { target },
            );
        }
        if (hw2 & 0xd000) == 0xc000 {
            let base = addr.wrapping_add(4) & !3;
            let target = (base as i64).wrapping_add(off & !3) as u64;
            return make(
                "blx",
                format!("0x{target:x}"),
                Some(target),
                true,
                false,
                Arm32Op::BranchLink { target },
            );
        }
        if (hw2 & 0xd000) == 0x9000 {
            let target = (addr.wrapping_add(4) as i64).wrapping_add(off) as u64;
            return make(
                "b.w",
                format!("0x{target:x}"),
                Some(target),
                false,
                true,
                Arm32Op::Branch { target, cond: "" },
            );
        }
    }

    // MOVW / MOVT (Thumb-2)
    if (hw1 & 0xfbf0) == 0xf240 || (hw1 & 0xfbf0) == 0xf2c0 {
        let is_t = (hw1 & 0x0080) != 0;
        let i = (hw1 >> 10) & 1;
        let imm4 = hw1 & 0xf;
        let imm3 = (hw2 >> 12) & 7;
        let rd = ((hw2 >> 8) & 0xf) as u8;
        let imm8 = hw2 & 0xff;
        let imm16 = (imm4 << 12) | (i << 11) | (imm3 << 8) | imm8;
        if is_t {
            return make(
                "movt",
                format!("{}, #0x{imm16:x}", rname(rd)),
                None,
                false,
                false,
                Arm32Op::Movt { rd, imm16 },
            );
        }
        return make(
            "movw",
            format!("{}, #0x{imm16:x}", rname(rd)),
            None,
            false,
            false,
            Arm32Op::MovImm {
                rd,
                imm: imm16 as u32,
            },
        );
    }

    // LDR.W / STR.W imm12
    if (hw1 & 0xfff0) == 0xf8d0 || (hw1 & 0xfff0) == 0xf8c0 {
        let is_load = (hw1 & 0x0010) != 0;
        let rn = (hw1 & 0xf) as u8;
        let rt = ((hw2 >> 12) & 0xf) as u8;
        let imm12 = (hw2 & 0xfff) as i32;
        return make(
            if is_load { "ldr.w" } else { "str.w" },
            format!("{}, [{}, #0x{imm12:x}]", rname(rt), rname(rn)),
            None,
            false,
            false,
            if is_load {
                Arm32Op::LdrImm { rt, rn, off: imm12 }
            } else {
                Arm32Op::StrImm { rt, rn, off: imm12 }
            },
        );
    }

    // LDR.W PC-relative literal
    if (hw1 & 0xff7f) == 0xf85f {
        let u = ((hw1 >> 7) & 1) != 0;
        let rt = ((hw2 >> 12) & 0xf) as u8;
        let imm12 = (hw2 & 0xfff) as i64;
        let base = (addr.wrapping_add(4) & !3) as i64;
        let lit_va = if u { base + imm12 } else { base - imm12 } as u64;
        return make(
            "ldr.w",
            format!("{}, [pc, #{}0x{:x}]", rname(rt), if u { "" } else { "-" }, imm12),
            None,
            false,
            false,
            Arm32Op::LdrLit { rt, lit_va },
        );
    }

    // PUSH.W / POP.W
    if hw1 == 0xe92d {
        return make("push.w", fmt_reglist(hw2), None, false, false, Arm32Op::PushPop);
    }
    if hw1 == 0xe8bd {
        let pops_pc = (hw2 & 0x8000) != 0;
        return make(
            "pop.w",
            fmt_reglist(hw2),
            None,
            false,
            pops_pc,
            if pops_pc {
                Arm32Op::Return
            } else {
                Arm32Op::PushPop
            },
        );
    }

    make(
        ".inst.w",
        format!("0x{hw1:04x}{hw2:04x}"),
        None,
        false,
        false,
        Arm32Op::Other,
    )
}

#[derive(Debug, Clone)]
enum Tag32 {
    Unknown,
    Const(u32),
    Addr(u64),
    JniEnv,
    JniEnvVtable,
    JniEnvMethod(&'static str),
    JavaVm,
    JavaVmVtable,
    JavaVmMethod(&'static str),
    JClass(String),
}

/// Annotates decoded ARMv7/Thumb instructions with literal-pool strings, PLT/symbol targets,
/// and 32-bit `JNIEnv*` / `JavaVM*` calls, builds CFG, and emits clean Pseudo-C.
#[allow(clippy::too_many_arguments)]
pub fn analyze_and_lift_arm32<FStr, FSym, FWord>(
    func_name: &str,
    func_addr: u64,
    is_thumb: bool,
    mut decoded: Vec<DecodedArm32>,
    read_cstr_at_va: FStr,
    resolve_sym_at_va: FSym,
    read_u32_at_va: FWord,
) -> Arm32AnalysisResult
where
    FStr: Fn(u64) -> Option<String>,
    FSym: Fn(u64) -> Option<String>,
    FWord: Fn(u64) -> Option<u32>,
{
    let is_jni_static = func_name.starts_with("Java_");
    let is_jni_onload = func_name == "JNI_OnLoad";

    let mut tags: [Tag32; 16] = std::array::from_fn(|_| Tag32::Unknown);
    if is_jni_static {
        tags[0] = Tag32::JniEnv;
    } else if is_jni_onload {
        tags[0] = Tag32::JavaVm;
    }

    let mut referenced_strings = Vec::new();
    let mut called_symbols = Vec::new();
    let mut jni_calls = Vec::new();
    let mut resolved_addrs: HashMap<u64, u64> = HashMap::new();
    let mut resolved_jni: HashMap<u64, String> = HashMap::new();
    let mut seen_get_env = false;

    for item in &mut decoded {
        let addr = item.insn.addr;
        match &item.op {
            Arm32Op::MovImm { rd, imm } if (*rd as usize) < 15 => {
                tags[*rd as usize] = Tag32::Const(*imm);
            }
            Arm32Op::Movt { rd, imm16 } if (*rd as usize) < 15 => {
                let lo = match tags[*rd as usize] {
                    Tag32::Const(v) => v & 0xffff,
                    _ => 0,
                };
                tags[*rd as usize] = Tag32::Const(lo | ((*imm16 as u32) << 16));
            }
            Arm32Op::MovReg { rd, rm } if (*rd as usize) < 15 && (*rm as usize) < 15 => {
                tags[*rd as usize] = tags[*rm as usize].clone();
            }
            Arm32Op::LdrLit { rt, lit_va } if (*rt as usize) < 15 => {
                if let Some(val) = read_u32_at_va(*lit_va) {
                    tags[*rt as usize] = Tag32::Const(val);
                    if let Some(s) = read_cstr_at_va(val as u64) {
                        item.insn.comment = Some(format!("\"{}\"", escape_preview(&s)));
                        push_unique(&mut referenced_strings, s, 64);
                        resolved_addrs.insert(addr, val as u64);
                    } else {
                        item.insn.comment = Some(format!("=0x{val:x}"));
                    }
                }
            }
            Arm32Op::AddPc { rd, pc_val } if (*rd as usize) < 15 => {
                if let Tag32::Const(delta) = tags[*rd as usize] {
                    let target = (*pc_val as i64).wrapping_add(delta as i32 as i64) as u64;
                    tags[*rd as usize] = Tag32::Addr(target);
                    resolved_addrs.insert(addr, target);
                    if let Some(s) = read_cstr_at_va(target) {
                        item.insn.comment = Some(format!("\"{}\"", escape_preview(&s)));
                        push_unique(&mut referenced_strings, s, 64);
                    } else if let Some(sym) = resolve_sym_at_va(target) {
                        item.insn.comment = Some(format!("&{sym}"));
                    } else {
                        item.insn.comment = Some(format!("0x{target:x}"));
                    }
                }
            }
            Arm32Op::LdrImm { rt, rn, off } if (*rt as usize) < 15 && (*rn as usize) < 15 => {
                let rn_tag = tags[*rn as usize].clone();
                match rn_tag {
                    Tag32::JniEnv if *off == 0 => {
                        tags[*rt as usize] = Tag32::JniEnvVtable;
                        item.insn.comment = Some("(*env) JNINativeInterface*".into());
                    }
                    Tag32::JniEnvVtable if *off >= 16 => {
                        if let Some(m) = jni_env_method_by_offset(*off as u64, false) {
                            tags[*rt as usize] = Tag32::JniEnvMethod(m);
                            item.insn.comment = Some(format!("JNIEnv->{m}"));
                        } else {
                            tags[*rt as usize] = Tag32::Unknown;
                        }
                    }
                    Tag32::JavaVm if *off == 0 => {
                        tags[*rt as usize] = Tag32::JavaVmVtable;
                        item.insn.comment = Some("(*vm) JNIInvokeInterface*".into());
                    }
                    Tag32::JavaVmVtable if *off >= 12 => {
                        if let Some(m) = jni_vm_method_by_offset(*off as u64, false) {
                            tags[*rt as usize] = Tag32::JavaVmMethod(m);
                            item.insn.comment = Some(format!("JavaVM->{m}"));
                        } else {
                            tags[*rt as usize] = Tag32::Unknown;
                        }
                    }
                    _ if (is_jni_static || is_jni_onload)
                        && *off >= 16
                        && *off <= 232 * 4
                        && (*off % 4) == 0
                        && *rn != 13
                        && *rn != 11 =>
                    {
                        if is_jni_onload
                            && !seen_get_env
                            && *off == 0x18
                            && let Some(m) = jni_vm_method_by_offset(*off as u64, false)
                        {
                            tags[*rt as usize] = Tag32::JavaVmMethod(m);
                            item.insn.comment = Some(format!("JavaVM->{m}"));
                        } else if let Some(m) = jni_env_method_by_offset(*off as u64, false) {
                            tags[*rt as usize] = Tag32::JniEnvMethod(m);
                            item.insn.comment = Some(format!("JNIEnv->{m}?"));
                        } else {
                            tags[*rt as usize] = Tag32::Unknown;
                        }
                    }
                    _ => {
                        tags[*rt as usize] = Tag32::Unknown;
                    }
                }
            }
            Arm32Op::BranchLink { target } => {
                if let Some(sym) = resolve_sym_at_va(*target)
                    .or_else(|| resolve_sym_at_va(*target | 1))
                {
                    item.insn.comment = Some(sym.clone());
                    push_unique(&mut called_symbols, sym, 64);
                }
                for t in tags.iter_mut().take(4) {
                    *t = Tag32::Unknown;
                }
                tags[12] = Tag32::Unknown;
            }
            Arm32Op::BranchReg { rm, is_call: true } if (*rm as usize) < 15 => {
                match tags[*rm as usize] {
                    Tag32::JniEnvMethod(m) => {
                        let lbl = format!("JNIEnv->{m}");
                        item.insn.comment = Some(lbl.clone());
                        resolved_jni.insert(addr, lbl.clone());
                        push_unique(&mut jni_calls, lbl.clone(), 64);
                        push_unique(&mut called_symbols, lbl, 64);
                    }
                    Tag32::JavaVmMethod(m) => {
                        let lbl = format!("JavaVM->{m}");
                        item.insn.comment = Some(lbl.clone());
                        resolved_jni.insert(addr, lbl.clone());
                        push_unique(&mut jni_calls, lbl.clone(), 64);
                        push_unique(&mut called_symbols, lbl, 64);
                        if m == "GetEnv" {
                            seen_get_env = true;
                        }
                    }
                    _ => {}
                }
                for t in tags.iter_mut().take(4) {
                    *t = Tag32::Unknown;
                }
            }
            _ => {}
        }
    }

    let cfg_blocks = build_arm32_cfg(&decoded);
    let pseudo_c = lift_arm32_to_pseudo_c(
        func_name,
        func_addr,
        is_thumb,
        &decoded,
        &cfg_blocks,
        &resolved_addrs,
        &resolved_jni,
        &read_cstr_at_va,
        &resolve_sym_at_va,
    );

    Arm32AnalysisResult {
        insns: decoded.into_iter().map(|d| d.insn).collect(),
        cfg_blocks,
        pseudo_c,
        referenced_strings,
        called_symbols,
        jni_calls,
    }
}

pub fn scan_arm32_register_natives<FStr, FWord>(
    decoded: &[DecodedArm32],
    read_cstr_at_va: FStr,
    read_u32_at_va: FWord,
) -> (Vec<RawRegisterNativesCall>, Vec<u64>)
where
    FStr: Fn(u64) -> Option<String>,
    FWord: Fn(u64) -> Option<u32>,
{
    let mut tags: [Tag32; 16] = std::array::from_fn(|_| Tag32::Unknown);
    let mut last_class: Option<String> = None;
    let mut calls = Vec::new();
    let mut callees = Vec::new();

    for item in decoded {
        match &item.op {
            Arm32Op::MovImm { rd, imm } if (*rd as usize) < 15 => {
                tags[*rd as usize] = Tag32::Const(*imm);
            }
            Arm32Op::Movt { rd, imm16 } if (*rd as usize) < 15 => {
                let lo = match tags[*rd as usize] {
                    Tag32::Const(v) => v & 0xffff,
                    _ => 0,
                };
                tags[*rd as usize] = Tag32::Const(lo | ((*imm16 as u32) << 16));
            }
            Arm32Op::MovReg { rd, rm } if (*rd as usize) < 15 && (*rm as usize) < 15 => {
                tags[*rd as usize] = tags[*rm as usize].clone();
            }
            Arm32Op::LdrLit { rt, lit_va } if (*rt as usize) < 15 => {
                if let Some(v) = read_u32_at_va(*lit_va) {
                    tags[*rt as usize] = Tag32::Const(v);
                }
            }
            Arm32Op::AddPc { rd, pc_val } if (*rd as usize) < 15 => {
                if let Tag32::Const(delta) = tags[*rd as usize] {
                    let target = (*pc_val as i64).wrapping_add(delta as i32 as i64) as u64;
                    tags[*rd as usize] = Tag32::Addr(target);
                    if let Some(s) = read_cstr_at_va(target)
                        && s.contains('/')
                        && !s.contains(' ')
                    {
                        last_class = Some(s);
                    }
                }
            }
            Arm32Op::LdrImm { rt, off, .. } if (*rt as usize) < 15 => {
                if *off == (JNI_ENV_REGISTER_NATIVES_SLOT as i32) * 4 {
                    tags[*rt as usize] = Tag32::JniEnvMethod("RegisterNatives");
                } else if *off == (JNI_ENV_FIND_CLASS_SLOT as i32) * 4 {
                    tags[*rt as usize] = Tag32::JniEnvMethod("FindClass");
                } else {
                    tags[*rt as usize] = Tag32::Unknown;
                }
            }
            Arm32Op::BranchLink { target } => {
                if !callees.contains(target) && callees.len() < 16 {
                    callees.push(*target);
                }
                for t in tags.iter_mut().take(4) {
                    *t = Tag32::Unknown;
                }
            }
            Arm32Op::BranchReg { rm, is_call: true } if (*rm as usize) < 15 => {
                let mut ret = Tag32::Unknown;
                match tags[*rm as usize] {
                    Tag32::JniEnvMethod("FindClass") => {
                        if let Tag32::Addr(va) = tags[1]
                            && let Some(cls) = read_cstr_at_va(va)
                        {
                            last_class = Some(cls.clone());
                            ret = Tag32::JClass(cls);
                        }
                    }
                    Tag32::JniEnvMethod("RegisterNatives") => {
                        let cls = match &tags[1] {
                            Tag32::JClass(c) => c.clone(),
                            _ => last_class.clone().unwrap_or_else(|| "<dynamic_class>".into()),
                        };
                        let m_va = match tags[2] {
                            Tag32::Addr(va) => Some(va),
                            Tag32::Const(v) if v > 0x100 => Some(v as u64),
                            _ => None,
                        };
                        let cnt = match tags[3] {
                            Tag32::Const(n) if n > 0 && n <= 256 => n as usize,
                            _ => 1,
                        };
                        if let Some(va) = m_va {
                            calls.push(RawRegisterNativesCall {
                                class_name: cls,
                                methods_va: va,
                                count: cnt,
                            });
                        }
                    }
                    _ => {}
                }
                for t in tags.iter_mut().take(4) {
                    *t = Tag32::Unknown;
                }
                tags[0] = ret;
            }
            _ => {}
        }
    }
    (calls, callees)
}

fn build_arm32_cfg(decoded: &[DecodedArm32]) -> Vec<NativeCfgBlock> {
    if decoded.is_empty() {
        return Vec::new();
    }
    let min_addr = decoded.first().map(|d| d.insn.addr).unwrap_or(0);
    let max_addr = decoded.last().map(|d| d.insn.addr).unwrap_or(0);
    let mut addr_to_idx: HashMap<u64, usize> = HashMap::with_capacity(decoded.len());
    for (i, d) in decoded.iter().enumerate() {
        addr_to_idx.insert(d.insn.addr, i);
    }

    let mut leaders: BTreeSet<usize> = BTreeSet::new();
    leaders.insert(0);
    for (i, d) in decoded.iter().enumerate() {
        if let Some(t) = d.insn.branch_target
            && !d.insn.is_call
            && t >= min_addr
            && t <= max_addr
            && let Some(&tidx) = addr_to_idx.get(&t)
        {
            leaders.insert(tidx);
            if i + 1 < decoded.len() {
                leaders.insert(i + 1);
            }
        }
        if d.insn.is_terminator && i + 1 < decoded.len() {
            leaders.insert(i + 1);
        }
    }

    let leader_list: Vec<usize> = leaders.into_iter().collect();
    let mut start_to_bid = HashMap::new();
    for (bid, &l) in leader_list.iter().enumerate() {
        start_to_bid.insert(l, bid);
    }

    let mut blocks = Vec::with_capacity(leader_list.len());
    for (bid, &start_i) in leader_list.iter().enumerate() {
        let end_i = leader_list
            .get(bid + 1)
            .copied()
            .unwrap_or(decoded.len())
            .saturating_sub(1);
        let last = &decoded[end_i];
        let mut succs = Vec::new();
        if let Some(t) = last.insn.branch_target
            && !last.insn.is_call
            && let Some(&tidx) = addr_to_idx.get(&t)
            && let Some(&tbid) = start_to_bid.get(&tidx)
        {
            succs.push(tbid);
        }
        if !last.insn.is_terminator
            && end_i + 1 < decoded.len()
            && let Some(&nbid) = start_to_bid.get(&(end_i + 1))
            && !succs.contains(&nbid)
        {
            succs.push(nbid);
        }
        let preview = decoded[start_i..=end_i]
            .iter()
            .take(8)
            .map(|d| {
                let mut l = format!("{:x}: {} {}", d.insn.addr, d.insn.mnemonic, d.insn.operands);
                if let Some(ref c) = d.insn.comment {
                    l.push_str(&format!("  ; {c}"));
                }
                l
            })
            .collect();
        blocks.push(NativeCfgBlock {
            id: bid,
            start_addr: decoded[start_i].insn.addr,
            end_addr: decoded[end_i].insn.addr,
            insn_count: end_i - start_i + 1,
            succs,
            asm_preview: preview,
        });
    }
    blocks
}

#[allow(clippy::too_many_arguments)]
fn lift_arm32_to_pseudo_c<FStr, FSym>(
    func_name: &str,
    func_addr: u64,
    is_thumb: bool,
    decoded: &[DecodedArm32],
    cfg_blocks: &[NativeCfgBlock],
    resolved_addrs: &HashMap<u64, u64>,
    resolved_jni: &HashMap<u64, String>,
    read_cstr_at_va: &FStr,
    resolve_sym_at_va: &FSym,
) -> String
where
    FStr: Fn(u64) -> Option<String>,
    FSym: Fn(u64) -> Option<String>,
{
    let mode = if is_thumb { "Thumb-2" } else { "ARMv7" };
    let mut out = format!("// FE Pure-Rust {mode} Pseudo-C @ 0x{func_addr:x}\n");
    let sig = if func_name == "JNI_OnLoad" {
        "jint JNI_OnLoad(JavaVM *vm, void *reserved)".to_string()
    } else if func_name.starts_with("Java_") {
        format!("int32_t {func_name}(JNIEnv *env, jobject thiz, int32_t a2, int32_t a3)")
    } else {
        format!("int32_t {func_name}(int32_t a0, int32_t a1, int32_t a2, int32_t a3)")
    };
    out.push_str(&format!("{sig} {{\n"));

    let mut rval: [String; 16] = std::array::from_fn(|i| match i {
        0 if func_name == "JNI_OnLoad" => "vm".into(),
        0 if func_name.starts_with("Java_") => "env".into(),
        1 if func_name == "JNI_OnLoad" => "reserved".into(),
        1 if func_name.starts_with("Java_") => "thiz".into(),
        0..=3 => format!("a{i}"),
        _ => rname(i as u8).into(),
    });
    let mut last_cmp: Option<(String, String)> = None;

    let mut idx = 0usize;
    for blk in cfg_blocks {
        if blk.id > 0 {
            out.push_str(&format!("loc_{:x}:\n", blk.start_addr));
            // Reset per-block register aliases & comparison flags at CFG labels to prevent
            // cross-branch leakage between mutually exclusive paths.
            rval = std::array::from_fn(|i| rname(i as u8).into());
            last_cmp = None;
        }
        let end = (idx + blk.insn_count).min(decoded.len());
        let slice = &decoded[idx..end];
        idx = end;
        for item in slice {
            let a = item.insn.addr;
            match &item.op {
                Arm32Op::PushPop | Arm32Op::Nop => {}
                Arm32Op::MovImm { rd, imm } if (*rd as usize) < 15 => {
                    let v = format!("0x{imm:x}");
                    rval[*rd as usize] = v.clone();
                    out.push_str(&format!("    r{rd} = {v};\n"));
                }
                Arm32Op::MovReg { rd, rm } if (*rd as usize) < 15 && (*rm as usize) < 15 => {
                    let s = rval[*rm as usize].clone();
                    rval[*rd as usize] = s.clone();
                    if rd != rm {
                        out.push_str(&format!("    r{rd} = {s};\n"));
                    }
                }
                Arm32Op::AddImm { rd, rn, imm } if (*rd as usize) < 15 && *rn != 13 => {
                    let expr = format!("{} + 0x{imm:x}", rval[*rn as usize]);
                    rval[*rd as usize] = format!("r{rd}");
                    out.push_str(&format!("    r{rd} = {expr};\n"));
                }
                Arm32Op::SubImm { rd, rn, imm } if (*rd as usize) < 15 && *rn != 13 => {
                    let expr = format!("{} - 0x{imm:x}", rval[*rn as usize]);
                    rval[*rd as usize] = format!("r{rd}");
                    out.push_str(&format!("    r{rd} = {expr};\n"));
                }
                Arm32Op::AddPc { rd, .. } if (*rd as usize) < 15 => {
                    if let Some(&target) = resolved_addrs.get(&a) {
                        let expr = if let Some(s) = read_cstr_at_va(target) {
                            format!("\"{}\"", escape_preview(&s))
                        } else if let Some(sym) = resolve_sym_at_va(target) {
                            format!("&{sym}")
                        } else {
                            format!("0x{target:x}")
                        };
                        rval[*rd as usize] = expr.clone();
                        out.push_str(&format!("    r{rd} = {expr};\n"));
                    }
                }
                Arm32Op::LdrImm { rt, rn, off } if (*rt as usize) < 15 => {
                    if item
                        .insn
                        .comment
                        .as_deref()
                        .is_some_and(|c| c.starts_with("(*env)") || c.starts_with("(*vm)") || c.starts_with("JNIEnv->") || c.starts_with("JavaVM->"))
                    {
                        continue;
                    }
                    if *rn == 13 || *rn == 11 {
                        let slot = format_arm32_stack_slot(*rn, *off);
                        rval[*rt as usize] = slot.clone();
                        out.push_str(&format!("    r{rt} = {slot};\n"));
                    } else {
                        let addr_expr = format_arm32_mem_offset(&rval[*rn as usize], *off);
                        let expr = format!("*(uint32_t*)({addr_expr})");
                        rval[*rt as usize] = format!("r{rt}");
                        out.push_str(&format!("    r{rt} = {expr};\n"));
                    }
                }
                Arm32Op::StrImm { rt, rn, off } if (*rt as usize) < 15 => {
                    if *rn == 13 || *rn == 11 {
                        let slot = format_arm32_stack_slot(*rn, *off);
                        out.push_str(&format!("    {slot} = {};\n", rval[*rt as usize]));
                    } else {
                        let addr_expr = format_arm32_mem_offset(&rval[*rn as usize], *off);
                        out.push_str(&format!(
                            "    *(uint32_t*)({addr_expr}) = {};\n",
                            rval[*rt as usize]
                        ));
                    }
                }
                Arm32Op::CmpImm { rn, imm } => {
                    last_cmp = Some((rval[*rn as usize].clone(), format!("0x{imm:x}")));
                }
                Arm32Op::CmpReg { rn, rm } => {
                    last_cmp = Some((rval[*rn as usize].clone(), rval[*rm as usize].clone()));
                }
                Arm32Op::BranchLink { target } => {
                    let callee = resolve_sym_at_va(*target)
                        .or_else(|| resolve_sym_at_va(*target | 1))
                        .unwrap_or_else(|| format!("sub_{target:x}"));
                    let clean = callee.strip_suffix("@plt").unwrap_or(&callee);
                    out.push_str(&format!(
                        "    r0 = {clean}({}, {}, {});\n",
                        rval[0], rval[1], rval[2]
                    ));
                    rval[0] = "r0".into();
                }
                Arm32Op::BranchReg { rm, is_call: true } => {
                    if let Some(jni) = resolved_jni.get(&a) {
                        if let Some(m) = jni.strip_prefix("JNIEnv->") {
                            out.push_str(&format!(
                                "    r0 = (*env)->{m}(env, {}, {}, {});\n",
                                rval[1], rval[2], rval[3]
                            ));
                        } else if let Some(m) = jni.strip_prefix("JavaVM->") {
                            out.push_str(&format!(
                                "    r0 = (*vm)->{m}(vm, {}, {});\n",
                                rval[1], rval[2]
                            ));
                        }
                    } else {
                        out.push_str(&format!(
                            "    r0 = ((int32_t(*)())r{rm})({}, {}, {});\n",
                            rval[0], rval[1], rval[2]
                        ));
                    }
                    rval[0] = "r0".into();
                }
                Arm32Op::Branch { target, cond } => {
                    if cond.is_empty() {
                        out.push_str(&format!("    goto loc_{target:x};\n"));
                    } else {
                        let (l, r) = last_cmp
                            .as_ref()
                            .map(|(a, b)| (a.as_str(), b.as_str()))
                            .unwrap_or(("flags", "0"));
                        let op = match *cond {
                            "eq" => "==",
                            "ne" => "!=",
                            "lt" | "cc" | "mi" => "<",
                            "le" | "ls" => "<=",
                            "gt" | "hi" => ">",
                            "ge" | "cs" | "pl" => ">=",
                            _ => "==",
                        };
                        out.push_str(&format!("    if ({l} {op} {r}) goto loc_{target:x};\n"));
                    }
                }
                Arm32Op::Return => {
                    out.push_str(&format!("    return {};\n", rval[0]));
                }
                Arm32Op::Svc { imm } => {
                    out.push_str(&format!("    syscall(r7 /* svc #0x{imm:x} */, r0, r1, r2);\n"));
                }
                _ => {}
            }
        }
    }

    out.push_str("}\n");
    out
}

fn format_arm32_mem_offset(base: &str, off: i32) -> String {
    if off == 0 {
        base.to_string()
    } else if off > 0 {
        format!("{base} + 0x{off:x}")
    } else {
        format!("{base} - 0x{:x}", off.unsigned_abs())
    }
}

fn format_arm32_stack_slot(rn: u8, off: i32) -> String {
    let prefix = if rn == 11 { "fp" } else { "sp" };
    if off < 0 {
        format!("{prefix}_neg_{:x}", off.unsigned_abs())
    } else {
        format!("{prefix}_{off:x}")
    }
}

fn escape_preview(s: &str) -> String {
    let mut out = String::new();
    for ch in s.chars().take(80) {
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => out.push_str(&format!("\\x{:02x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn push_unique(vec: &mut Vec<String>, val: String, cap: usize) {
    if vec.len() < cap && !vec.contains(&val) {
        vec.push(val);
    }
}
