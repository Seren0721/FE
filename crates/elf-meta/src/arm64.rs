//! Pure-Rust AArch64 (ARM64) machine-code decoder, PC-relative/PLT/JNIEnv annotator,
//! CFG builder, and structured ARM64 -> Pseudo-C lifter for Android `arm64-v8a` `.so` libraries.

use crate::jni_table::{jni_env_method_by_offset, jni_vm_method_by_offset};
use serde::Serialize;
use std::collections::{BTreeSet, HashMap};

#[derive(Debug, Clone, Serialize)]
pub struct NativeInsn {
    pub addr: u64,
    pub bytes_hex: String,
    pub mnemonic: String,
    pub operands: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub branch_target: Option<u64>,
    pub is_call: bool,
    pub is_terminator: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct NativeCfgBlock {
    pub id: usize,
    pub start_addr: u64,
    pub end_addr: u64,
    pub insn_count: usize,
    pub succs: Vec<usize>,
    pub asm_preview: Vec<String>,
}

/// Decoded structured ARM64 operation for dataflow annotation and Pseudo-C lifting.
#[derive(Debug, Clone)]
pub enum Arm64Op {
    Adrp { rd: u8, page: u64 },
    Adr { rd: u8, target: u64 },
    AddImm { rd: u8, rn: u8, imm: u64, is64: bool, set_flags: bool },
    SubImm { rd: u8, rn: u8, imm: u64, is64: bool, set_flags: bool },
    AddReg { rd: u8, rn: u8, rm: u8, is64: bool, set_flags: bool },
    SubReg { rd: u8, rn: u8, rm: u8, is64: bool, set_flags: bool },
    MovReg { rd: u8, rm: u8, is64: bool },
    MovImm { rd: u8, imm: u64, is64: bool },
    Movk { rd: u8, imm16: u16, shift: u8, is64: bool },
    BitOpReg { op: &'static str, rd: u8, rn: u8, rm: u8, is64: bool },
    ShiftImm { op: &'static str, rd: u8, rn: u8, shift: u8, is64: bool },
    Mul { rd: u8, rn: u8, rm: u8, is64: bool },
    Div { rd: u8, rn: u8, rm: u8, signed: bool, is64: bool },
    Cset { rd: u8, cond: &'static str, is64: bool },
    Csel { rd: u8, rn: u8, rm: u8, cond: &'static str, is64: bool },
    LdrImm { rt: u8, rn: u8, off: i64, bytes: u8, signed: bool, is64: bool },
    StrImm { rt: u8, rn: u8, off: i64, bytes: u8, is64: bool },
    LdrLit { rt: u8, target: u64, is64: bool },
    Ldp { rt: u8, rt2: u8, rn: u8, off: i64, is64: bool },
    Stp { rt: u8, rt2: u8, rn: u8, off: i64, is64: bool },
    Branch { target: u64 },
    BranchLink { target: u64 },
    BranchReg { rn: u8, is_call: bool },
    Ret { rn: u8 },
    BranchCond { cond: &'static str, target: u64 },
    Cbz { rt: u8, non_zero: bool, target: u64, is64: bool },
    Tbz { rt: u8, bit: u8, non_zero: bool, target: u64 },
    CmpImm { rn: u8, imm: u64, is64: bool },
    CmpReg { rn: u8, rm: u8, is64: bool },
    TstReg { rn: u8, rm: u8, is64: bool },
    Svc { imm: u16 },
    MrsTls { rd: u8 },
    Nop,
    Other,
}

#[derive(Debug, Clone)]
pub struct DecodedArm64 {
    pub insn: NativeInsn,
    pub op: Arm64Op,
}

const CONDS: [&str; 16] = [
    "eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al", "nv",
];

fn sign_extend(val: u64, bits: u8) -> i64 {
    let shift = 64 - bits;
    ((val << shift) as i64) >> shift
}

fn reg_name(r: u8, is64: bool, allow_sp: bool) -> String {
    if r == 31 {
        if allow_sp {
            return if is64 { "sp".into() } else { "wsp".into() };
        }
        return if is64 { "xzr".into() } else { "wzr".into() };
    }
    if is64 {
        format!("x{r}")
    } else {
        format!("w{r}")
    }
}

fn fp_reg_name(r: u8, size_code: u8) -> String {
    let prefix = match size_code {
        0 => 'b',
        1 => 'h',
        2 => 's',
        3 => 'd',
        _ => 'q',
    };
    format!("{prefix}{r}")
}

fn fmt_hex_imm(v: u64) -> String {
    if v <= 9 {
        format!("#{v}")
    } else {
        format!("#0x{v:x}")
    }
}

fn fmt_signed_imm(v: i64) -> String {
    if v < 0 {
        format!("#-0x{:x}", v.unsigned_abs())
    } else if v <= 9 {
        format!("#{v}")
    } else {
        format!("#0x{v:x}")
    }
}

/// Decodes a single 32-bit little-endian AArch64 instruction at virtual address `addr`.
pub fn decode_arm64(addr: u64, word: u32) -> DecodedArm64 {
    let bytes_hex = format!(
        "{:02x} {:02x} {:02x} {:02x}",
        word & 0xff,
        (word >> 8) & 0xff,
        (word >> 16) & 0xff,
        (word >> 24) & 0xff
    );

    let make = |mnemonic: &str,
                operands: String,
                branch_target: Option<u64>,
                is_call: bool,
                is_terminator: bool,
                op: Arm64Op| {
        DecodedArm64 {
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
        }
    };

    // 1. NOP / PAC / BTI / HINT
    if word == 0xd503_201f {
        return make("nop", String::new(), None, false, false, Arm64Op::Nop);
    }
    if word == 0xd503_233f {
        return make("paciasp", String::new(), None, false, false, Arm64Op::Nop);
    }
    if word == 0xd503_23bf {
        return make("autiasp", String::new(), None, false, false, Arm64Op::Nop);
    }
    if (word & 0xffff_ff3f) == 0xd503_241f {
        let kind = match (word >> 6) & 3 {
            1 => "c",
            2 => "j",
            3 => "jc",
            _ => "",
        };
        return make("bti", kind.into(), None, false, false, Arm64Op::Nop);
    }
    // MRS Xt, TPIDR_EL0 (Android ARM64 TLS / stack-canary base)
    if (word & 0xffff_ffe0) == 0xd53b_d040 {
        let rd = (word & 31) as u8;
        return make(
            "mrs",
            format!("{}, tpidr_el0", reg_name(rd, true, false)),
            None,
            false,
            false,
            Arm64Op::MrsTls { rd },
        );
    }

    // 2. Unconditional Branch B / BL
    if (word & 0x7c00_0000) == 0x1400_0000 {
        let is_bl = (word >> 31) != 0;
        let imm26 = sign_extend((word & 0x03ff_ffff) as u64, 26) << 2;
        let target = (addr as i64).wrapping_add(imm26) as u64;
        return if is_bl {
            make(
                "bl",
                format!("0x{target:x}"),
                Some(target),
                true,
                false,
                Arm64Op::BranchLink { target },
            )
        } else {
            make(
                "b",
                format!("0x{target:x}"),
                Some(target),
                false,
                true,
                Arm64Op::Branch { target },
            )
        };
    }

    // 3. Conditional Branch B.cond
    if (word & 0xff00_0010) == 0x5400_0000 {
        let imm19 = sign_extend(((word >> 5) & 0x7ffff) as u64, 19) << 2;
        let target = (addr as i64).wrapping_add(imm19) as u64;
        let cond = CONDS[(word & 0xf) as usize];
        return make(
            &format!("b.{cond}"),
            format!("0x{target:x}"),
            Some(target),
            false,
            false,
            Arm64Op::BranchCond { cond, target },
        );
    }

    // 4. CBZ / CBNZ
    if (word & 0x7e00_0000) == 0x3400_0000 {
        let is64 = (word >> 31) != 0;
        let non_zero = ((word >> 24) & 1) != 0;
        let rt = (word & 31) as u8;
        let imm19 = sign_extend(((word >> 5) & 0x7ffff) as u64, 19) << 2;
        let target = (addr as i64).wrapping_add(imm19) as u64;
        let mn = if non_zero { "cbnz" } else { "cbz" };
        return make(
            mn,
            format!("{}, 0x{target:x}", reg_name(rt, is64, false)),
            Some(target),
            false,
            false,
            Arm64Op::Cbz {
                rt,
                non_zero,
                target,
                is64,
            },
        );
    }

    // 5. TBZ / TBNZ
    if (word & 0x7e00_0000) == 0x3600_0000 {
        let b5 = ((word >> 31) & 1) as u8;
        let non_zero = ((word >> 24) & 1) != 0;
        let b40 = ((word >> 19) & 31) as u8;
        let bit = (b5 << 5) | b40;
        let rt = (word & 31) as u8;
        let imm14 = sign_extend(((word >> 5) & 0x3fff) as u64, 14) << 2;
        let target = (addr as i64).wrapping_add(imm14) as u64;
        let mn = if non_zero { "tbnz" } else { "tbz" };
        return make(
            mn,
            format!("{}, #{bit}, 0x{target:x}", reg_name(rt, b5 != 0, false)),
            Some(target),
            false,
            false,
            Arm64Op::Tbz {
                rt,
                bit,
                non_zero,
                target,
            },
        );
    }

    // 6. Unconditional Branch Register: BR / BLR / RET
    if (word & 0xfe1f_fc1f) == 0xd61f_0000 {
        let op = (word >> 21) & 3;
        let rn = ((word >> 5) & 31) as u8;
        match op {
            0 => {
                return make(
                    "br",
                    reg_name(rn, true, false),
                    None,
                    false,
                    true,
                    Arm64Op::BranchReg { rn, is_call: false },
                );
            }
            1 => {
                return make(
                    "blr",
                    reg_name(rn, true, false),
                    None,
                    true,
                    false,
                    Arm64Op::BranchReg { rn, is_call: true },
                );
            }
            2 => {
                let ops = if rn == 30 {
                    String::new()
                } else {
                    reg_name(rn, true, false)
                };
                return make("ret", ops, None, false, true, Arm64Op::Ret { rn });
            }
            _ => {}
        }
    }
    if word == 0xd65f_0fff {
        return make("retaa", String::new(), None, false, true, Arm64Op::Ret { rn: 30 });
    }

    // 7. SVC / BRK
    if (word & 0xffe0_001f) == 0xd400_0001 {
        let imm = ((word >> 5) & 0xffff) as u16;
        return make(
            "svc",
            fmt_hex_imm(imm as u64),
            None,
            true,
            false,
            Arm64Op::Svc { imm },
        );
    }
    if (word & 0xffe0_001f) == 0xd420_0000 {
        let imm = ((word >> 5) & 0xffff) as u16;
        return make("brk", fmt_hex_imm(imm as u64), None, false, true, Arm64Op::Other);
    }

    // 8. PC-relative ADR / ADRP
    if (word & 0x1f00_0000) == 0x1000_0000 {
        let is_adrp = (word >> 31) != 0;
        let immlo = ((word >> 29) & 3) as u64;
        let immhi = ((word >> 5) & 0x7ffff) as u64;
        let imm21 = sign_extend((immhi << 2) | immlo, 21);
        let rd = (word & 31) as u8;
        if is_adrp {
            let page = ((addr & !0xfff) as i64).wrapping_add(imm21 << 12) as u64;
            return make(
                "adrp",
                format!("{}, 0x{page:x}", reg_name(rd, true, false)),
                None,
                false,
                false,
                Arm64Op::Adrp { rd, page },
            );
        } else {
            let target = (addr as i64).wrapping_add(imm21) as u64;
            return make(
                "adr",
                format!("{}, 0x{target:x}", reg_name(rd, true, false)),
                None,
                false,
                false,
                Arm64Op::Adr { rd, target },
            );
        }
    }

    // 9. ADD/ADDS/SUB/SUBS (immediate)
    if (word & 0x1f80_0000) == 0x1100_0000 {
        let is64 = (word >> 31) != 0;
        let is_sub = ((word >> 30) & 1) != 0;
        let set_flags = ((word >> 29) & 1) != 0;
        let sh = ((word >> 22) & 1) != 0;
        let imm12 = ((word >> 10) & 0xfff) as u64;
        let imm = if sh { imm12 << 12 } else { imm12 };
        let rn = ((word >> 5) & 31) as u8;
        let rd = (word & 31) as u8;

        if set_flags && rd == 31 {
            let mn = if is_sub { "cmp" } else { "cmn" };
            let op = if is_sub {
                Arm64Op::CmpImm { rn, imm, is64 }
            } else {
                Arm64Op::Other
            };
            return make(
                mn,
                format!("{}, {}", reg_name(rn, is64, true), fmt_hex_imm(imm)),
                None,
                false,
                false,
                op,
            );
        }
        // `mov sp, x29` / `mov x1, sp` is encoded as `add rd, rn, #0`
        if !is_sub && !set_flags && imm == 0 && (rd == 31 || rn == 31) {
            return make(
                "mov",
                format!("{}, {}", reg_name(rd, is64, true), reg_name(rn, is64, true)),
                None,
                false,
                false,
                Arm64Op::AddImm {
                    rd,
                    rn,
                    imm: 0,
                    is64,
                    set_flags: false,
                },
            );
        }
        let mn = match (is_sub, set_flags) {
            (false, false) => "add",
            (false, true) => "adds",
            (true, false) => "sub",
            (true, true) => "subs",
        };
        let op = if is_sub {
            Arm64Op::SubImm {
                rd,
                rn,
                imm,
                is64,
                set_flags,
            }
        } else {
            Arm64Op::AddImm {
                rd,
                rn,
                imm,
                is64,
                set_flags,
            }
        };
        return make(
            mn,
            format!(
                "{}, {}, {}",
                reg_name(rd, is64, !set_flags),
                reg_name(rn, is64, true),
                fmt_hex_imm(imm)
            ),
            None,
            false,
            false,
            op,
        );
    }

    // 10. Move wide immediate: MOVN / MOVZ / MOVK
    if (word & 0x1f80_0000) == 0x1280_0000 {
        let is64 = (word >> 31) != 0;
        let opc = (word >> 29) & 3;
        let hw = ((word >> 21) & 3) as u8;
        let shift = hw * 16;
        let imm16 = ((word >> 5) & 0xffff) as u16;
        let rd = (word & 31) as u8;
        match opc {
            0 => {
                // MOVN
                let raw = !((imm16 as u64) << shift);
                let val = if is64 { raw } else { raw & 0xffff_ffff };
                let ops = if shift == 0 {
                    format!("{}, {}", reg_name(rd, is64, false), fmt_hex_imm(imm16 as u64))
                } else {
                    format!(
                        "{}, {}, lsl #{shift}",
                        reg_name(rd, is64, false),
                        fmt_hex_imm(imm16 as u64)
                    )
                };
                return make("movn", ops, None, false, false, Arm64Op::MovImm { rd, imm: val, is64 });
            }
            2 => {
                // MOVZ (alias MOV when shift==0)
                let val = (imm16 as u64) << shift;
                let (mn, ops) = if shift == 0 {
                    ("mov", format!("{}, {}", reg_name(rd, is64, false), fmt_hex_imm(val)))
                } else {
                    (
                        "movz",
                        format!(
                            "{}, {}, lsl #{shift}",
                            reg_name(rd, is64, false),
                            fmt_hex_imm(imm16 as u64)
                        ),
                    )
                };
                return make(mn, ops, None, false, false, Arm64Op::MovImm { rd, imm: val, is64 });
            }
            3 => {
                let ops = if shift == 0 {
                    format!("{}, {}", reg_name(rd, is64, false), fmt_hex_imm(imm16 as u64))
                } else {
                    format!(
                        "{}, {}, lsl #{shift}",
                        reg_name(rd, is64, false),
                        fmt_hex_imm(imm16 as u64)
                    )
                };
                return make(
                    "movk",
                    ops,
                    None,
                    false,
                    false,
                    Arm64Op::Movk {
                        rd,
                        imm16,
                        shift,
                        is64,
                    },
                );
            }
            _ => {}
        }
    }

    // 11. Bitfield: SBFM / BFM / UBFM -> LSL / LSR / ASR / UXTB / UXTH / SXTB / SXTH / SXTW
    if (word & 0x1f80_0000) == 0x1300_0000 {
        let is64 = (word >> 31) != 0;
        let opc = (word >> 29) & 3;
        let immr = ((word >> 16) & 0x3f) as u8;
        let imms = ((word >> 10) & 0x3f) as u8;
        let rn = ((word >> 5) & 31) as u8;
        let rd = (word & 31) as u8;
        let max_bit = if is64 { 63u8 } else { 31u8 };

        if opc == 2 {
            // UBFM
            if imms == max_bit {
                return make(
                    "lsr",
                    format!(
                        "{}, {}, #{immr}",
                        reg_name(rd, is64, false),
                        reg_name(rn, is64, false)
                    ),
                    None,
                    false,
                    false,
                    Arm64Op::ShiftImm {
                        op: ">>",
                        rd,
                        rn,
                        shift: immr,
                        is64,
                    },
                );
            }
            if imms + 1 == immr {
                let sh = max_bit - imms;
                return make(
                    "lsl",
                    format!(
                        "{}, {}, #{sh}",
                        reg_name(rd, is64, false),
                        reg_name(rn, is64, false)
                    ),
                    None,
                    false,
                    false,
                    Arm64Op::ShiftImm {
                        op: "<<",
                        rd,
                        rn,
                        shift: sh,
                        is64,
                    },
                );
            }
            if immr == 0 && (imms == 7 || imms == 15) {
                let mn = if imms == 7 { "uxtb" } else { "uxth" };
                return make(
                    mn,
                    format!("{}, {}", reg_name(rd, false, false), reg_name(rn, false, false)),
                    None,
                    false,
                    false,
                    Arm64Op::MovReg { rd, rm: rn, is64: false },
                );
            }
            return make(
                "ubfm",
                format!(
                    "{}, {}, #{immr}, #{imms}",
                    reg_name(rd, is64, false),
                    reg_name(rn, is64, false)
                ),
                None,
                false,
                false,
                Arm64Op::Other,
            );
        } else if opc == 0 {
            // SBFM
            if imms == max_bit {
                return make(
                    "asr",
                    format!(
                        "{}, {}, #{immr}",
                        reg_name(rd, is64, false),
                        reg_name(rn, is64, false)
                    ),
                    None,
                    false,
                    false,
                    Arm64Op::ShiftImm {
                        op: ">>",
                        rd,
                        rn,
                        shift: immr,
                        is64,
                    },
                );
            }
            if immr == 0 && matches!(imms, 7 | 15 | 31) {
                let mn = match imms {
                    7 => "sxtb",
                    15 => "sxth",
                    _ => "sxtw",
                };
                return make(
                    mn,
                    format!("{}, {}", reg_name(rd, is64, false), reg_name(rn, false, false)),
                    None,
                    false,
                    false,
                    Arm64Op::MovReg { rd, rm: rn, is64 },
                );
            }
        }
    }

    // 12. Load/Store Pair: LDP / STP
    if (word & 0x3a00_0000) == 0x2800_0000 {
        let opc = (word >> 30) & 3;
        let is_fp = ((word >> 26) & 1) != 0;
        let mode = (word >> 23) & 3; // 1=post, 2=signed-off, 3=pre
        let is_load = ((word >> 22) & 1) != 0;
        let imm7 = sign_extend(((word >> 15) & 0x7f) as u64, 7);
        let rt2 = ((word >> 10) & 31) as u8;
        let rn = ((word >> 5) & 31) as u8;
        let rt = (word & 31) as u8;
        let (scale, is64) = if is_fp {
            (4i64 << opc, opc >= 1)
        } else {
            let s = if opc == 2 { 8 } else { 4 };
            (s, opc == 2)
        };
        let off = imm7 * scale;
        let r1 = if is_fp {
            fp_reg_name(rt, (opc + 2) as u8)
        } else {
            reg_name(rt, is64, false)
        };
        let r2 = if is_fp {
            fp_reg_name(rt2, (opc + 2) as u8)
        } else {
            reg_name(rt2, is64, false)
        };
        let base = reg_name(rn, true, true);
        let addr_str = match mode {
            1 => format!("[{base}], {}", fmt_signed_imm(off)),
            3 => format!("[{base}, {}]!", fmt_signed_imm(off)),
            _ if off == 0 => format!("[{base}]"),
            _ => format!("[{base}, {}]", fmt_signed_imm(off)),
        };
        let mn = if is_load {
            if !is_fp && opc == 1 { "ldpsw" } else { "ldp" }
        } else {
            "stp"
        };
        let op = if is_fp {
            Arm64Op::Other
        } else if is_load {
            Arm64Op::Ldp {
                rt,
                rt2,
                rn,
                off,
                is64,
            }
        } else {
            Arm64Op::Stp {
                rt,
                rt2,
                rn,
                off,
                is64,
            }
        };
        return make(mn, format!("{r1}, {r2}, {addr_str}"), None, false, false, op);
    }

    // 13. Load literal (PC-relative): LDR Xt/Wt, #label
    if (word & 0x3b00_0000) == 0x1800_0000 {
        let opc = (word >> 30) & 3;
        let is_fp = ((word >> 26) & 1) != 0;
        let imm19 = sign_extend(((word >> 5) & 0x7ffff) as u64, 19) << 2;
        let target = (addr as i64).wrapping_add(imm19) as u64;
        let rt = (word & 31) as u8;
        let is64 = opc >= 1;
        let r_str = if is_fp {
            fp_reg_name(rt, (opc + 2) as u8)
        } else {
            reg_name(rt, is64, false)
        };
        let mn = if !is_fp && opc == 2 { "ldrsw" } else { "ldr" };
        let op = if is_fp {
            Arm64Op::Other
        } else {
            Arm64Op::LdrLit { rt, target, is64 }
        };
        return make(mn, format!("{r_str}, 0x{target:x}"), None, false, false, op);
    }

    // 14. Load/Store register (unsigned immediate offset)
    if (word & 0x3b00_0000) == 0x3900_0000 {
        let size = ((word >> 30) & 3) as u8;
        let is_fp = ((word >> 26) & 1) != 0;
        let opc = ((word >> 22) & 3) as u8;
        let imm12 = ((word >> 10) & 0xfff) as u64;
        let rn = ((word >> 5) & 31) as u8;
        let rt = (word & 31) as u8;

        let (scale, mn, is_load, signed, is64, reg_s) = if is_fp {
            let eff_size = if (opc & 2) != 0 && size == 0 { 4 } else { size };
            let is_l = (opc & 1) != 0;
            (
                eff_size,
                if is_l { "ldr" } else { "str" },
                is_l,
                false,
                eff_size >= 3,
                fp_reg_name(rt, eff_size),
            )
        } else {
            match (size, opc) {
                (0, 0) => (0, "strb", false, false, false, reg_name(rt, false, false)),
                (0, 1) => (0, "ldrb", true, false, false, reg_name(rt, false, false)),
                (0, 2) => (0, "ldrsb", true, true, true, reg_name(rt, true, false)),
                (0, 3) => (0, "ldrsb", true, true, false, reg_name(rt, false, false)),
                (1, 0) => (1, "strh", false, false, false, reg_name(rt, false, false)),
                (1, 1) => (1, "ldrh", true, false, false, reg_name(rt, false, false)),
                (1, 2) => (1, "ldrsh", true, true, true, reg_name(rt, true, false)),
                (1, 3) => (1, "ldrsh", true, true, false, reg_name(rt, false, false)),
                (2, 0) => (2, "str", false, false, false, reg_name(rt, false, false)),
                (2, 1) => (2, "ldr", true, false, false, reg_name(rt, false, false)),
                (2, 2) => (2, "ldrsw", true, true, true, reg_name(rt, true, false)),
                (3, 0) => (3, "str", false, false, true, reg_name(rt, true, false)),
                (3, 1) => (3, "ldr", true, false, true, reg_name(rt, true, false)),
                _ => (3, "prfm", true, false, true, format!("#{rt}")),
            }
        };
        let byte_off = (imm12 << scale) as i64;
        let base = reg_name(rn, true, true);
        let mem = if byte_off == 0 {
            format!("[{base}]")
        } else {
            format!("[{base}, {}]", fmt_hex_imm(byte_off as u64))
        };
        let bytes = 1u8 << scale.min(3);
        let op = if is_fp || mn == "prfm" {
            Arm64Op::Other
        } else if is_load {
            Arm64Op::LdrImm {
                rt,
                rn,
                off: byte_off,
                bytes,
                signed,
                is64,
            }
        } else {
            Arm64Op::StrImm {
                rt,
                rn,
                off: byte_off,
                bytes,
                is64,
            }
        };
        return make(mn, format!("{reg_s}, {mem}"), None, false, false, op);
    }

    // 15. Load/Store register (unscaled LDUR/STUR, pre-index, post-index)
    if (word & 0x3b20_0000) == 0x3800_0000 {
        let size = ((word >> 30) & 3) as u8;
        let is_fp = ((word >> 26) & 1) != 0;
        let opc = ((word >> 22) & 3) as u8;
        let mode = (word >> 10) & 3; // 0=unscaled, 1=post, 3=pre
        let imm9 = sign_extend(((word >> 12) & 0x1ff) as u64, 9);
        let rn = ((word >> 5) & 31) as u8;
        let rt = (word & 31) as u8;
        if matches!(mode, 0 | 1 | 3) {
            let is_load = (opc & 1) != 0 || (!is_fp && opc == 2);
            let is64 = size == 3 || (!is_fp && opc == 2);
            let mn = if mode == 0 && !is_fp {
                match (size, opc) {
                    (0, 0) => "sturb",
                    (0, 1) => "ldurb",
                    (1, 0) => "sturh",
                    (1, 1) => "ldurh",
                    (2, 2) => "ldursw",
                    (_, 0) => "stur",
                    _ => "ldur",
                }
            } else if is_load {
                match size {
                    0 => "ldrb",
                    1 => "ldrh",
                    _ => "ldr",
                }
            } else {
                match size {
                    0 => "strb",
                    1 => "strh",
                    _ => "str",
                }
            };
            let reg_s = if is_fp {
                fp_reg_name(rt, if (opc & 2) != 0 && size == 0 { 4 } else { size })
            } else {
                reg_name(rt, is64, false)
            };
            let base = reg_name(rn, true, true);
            let mem = match mode {
                1 => format!("[{base}], {}", fmt_signed_imm(imm9)),
                3 => format!("[{base}, {}]!", fmt_signed_imm(imm9)),
                _ if imm9 == 0 => format!("[{base}]"),
                _ => format!("[{base}, {}]", fmt_signed_imm(imm9)),
            };
            let bytes = 1u8 << size.min(3);
            let op = if is_fp {
                Arm64Op::Other
            } else if is_load {
                Arm64Op::LdrImm {
                    rt,
                    rn,
                    off: imm9,
                    bytes,
                    signed: opc >= 2,
                    is64,
                }
            } else {
                Arm64Op::StrImm {
                    rt,
                    rn,
                    off: imm9,
                    bytes,
                    is64,
                }
            };
            return make(mn, format!("{reg_s}, {mem}"), None, false, false, op);
        }
    }

    // 16. Load/Store register (register offset): LDR/STR Xt, [Xn, Xm]
    if (word & 0x3b20_0c00) == 0x3820_0800 {
        let size = ((word >> 30) & 3) as u8;
        let is_fp = ((word >> 26) & 1) != 0;
        let opc = ((word >> 22) & 3) as u8;
        let rm = ((word >> 16) & 31) as u8;
        let rn = ((word >> 5) & 31) as u8;
        let rt = (word & 31) as u8;
        let is_load = (opc & 1) != 0 || (!is_fp && opc == 2);
        let is64 = size == 3;
        let mn = if is_load {
            match size {
                0 if !is_fp => "ldrb",
                1 if !is_fp => "ldrh",
                _ => "ldr",
            }
        } else {
            match size {
                0 if !is_fp => "strb",
                1 if !is_fp => "strh",
                _ => "str",
            }
        };
        let reg_s = if is_fp {
            fp_reg_name(rt, size)
        } else {
            reg_name(rt, is64, false)
        };
        return make(
            mn,
            format!(
                "{reg_s}, [{}, {}]",
                reg_name(rn, true, true),
                reg_name(rm, true, false)
            ),
            None,
            false,
            false,
            Arm64Op::Other,
        );
    }

    // 17. Logical shifted register: AND / BIC / ORR / ORN / MOV / MVN / EOR / EON / ANDS / TST
    if (word & 0x1f00_0000) == 0x0a00_0000 {
        let is64 = (word >> 31) != 0;
        let opc = (word >> 29) & 3;
        let n_bit = ((word >> 21) & 1) != 0;
        let shift_ty = (word >> 22) & 3;
        let rm = ((word >> 16) & 31) as u8;
        let imm6 = ((word >> 10) & 0x3f) as u8;
        let rn = ((word >> 5) & 31) as u8;
        let rd = (word & 31) as u8;

        // `mov rd, rm` is `orr rd, xzr, rm, lsl #0`
        if opc == 1 && !n_bit && rn == 31 && imm6 == 0 {
            return make(
                "mov",
                format!("{}, {}", reg_name(rd, is64, false), reg_name(rm, is64, false)),
                None,
                false,
                false,
                Arm64Op::MovReg { rd, rm, is64 },
            );
        }
        if opc == 3 && !n_bit && rd == 31 {
            return make(
                "tst",
                format!("{}, {}", reg_name(rn, is64, false), reg_name(rm, is64, false)),
                None,
                false,
                false,
                Arm64Op::TstReg { rn, rm, is64 },
            );
        }
        let (mn, sym) = match (opc, n_bit) {
            (0, false) => ("and", "&"),
            (0, true) => ("bic", "& ~"),
            (1, false) => ("orr", "|"),
            (1, true) => ("orn", "| ~"),
            (2, false) => ("eor", "^"),
            (2, true) => ("eon", "^ ~"),
            (3, false) => ("ands", "&"),
            _ => ("bics", "& ~"),
        };
        let sh_name = ["lsl", "lsr", "asr", "ror"][shift_ty as usize];
        let ops = if imm6 == 0 {
            format!(
                "{}, {}, {}",
                reg_name(rd, is64, false),
                reg_name(rn, is64, false),
                reg_name(rm, is64, false)
            )
        } else {
            format!(
                "{}, {}, {}, {sh_name} #{imm6}",
                reg_name(rd, is64, false),
                reg_name(rn, is64, false),
                reg_name(rm, is64, false)
            )
        };
        return make(
            mn,
            ops,
            None,
            false,
            false,
            Arm64Op::BitOpReg {
                op: sym,
                rd,
                rn,
                rm,
                is64,
            },
        );
    }

    // 18. ADD/ADDS/SUB/SUBS shifted register (+ CMP/CMN/NEG aliases)
    if (word & 0x1f20_0000) == 0x0b00_0000 {
        let is64 = (word >> 31) != 0;
        let is_sub = ((word >> 30) & 1) != 0;
        let set_flags = ((word >> 29) & 1) != 0;
        let rm = ((word >> 16) & 31) as u8;
        let imm6 = ((word >> 10) & 0x3f) as u8;
        let rn = ((word >> 5) & 31) as u8;
        let rd = (word & 31) as u8;

        if set_flags && rd == 31 {
            let mn = if is_sub { "cmp" } else { "cmn" };
            return make(
                mn,
                format!("{}, {}", reg_name(rn, is64, false), reg_name(rm, is64, false)),
                None,
                false,
                false,
                if is_sub {
                    Arm64Op::CmpReg { rn, rm, is64 }
                } else {
                    Arm64Op::Other
                },
            );
        }
        let mn = match (is_sub, set_flags) {
            (false, false) => "add",
            (false, true) => "adds",
            (true, false) => "sub",
            (true, true) => "subs",
        };
        let ops = if imm6 == 0 {
            format!(
                "{}, {}, {}",
                reg_name(rd, is64, false),
                reg_name(rn, is64, false),
                reg_name(rm, is64, false)
            )
        } else {
            let sh = ["lsl", "lsr", "asr", "lsl"][((word >> 22) & 3) as usize];
            format!(
                "{}, {}, {}, {sh} #{imm6}",
                reg_name(rd, is64, false),
                reg_name(rn, is64, false),
                reg_name(rm, is64, false)
            )
        };
        let op = if is_sub {
            Arm64Op::SubReg {
                rd,
                rn,
                rm,
                is64,
                set_flags,
            }
        } else {
            Arm64Op::AddReg {
                rd,
                rn,
                rm,
                is64,
                set_flags,
            }
        };
        return make(mn, ops, None, false, false, op);
    }

    // 19. Conditional select: CSEL / CSINC (CSET) / CSINV / CSNEG
    if (word & 0x1fe0_0800) == 0x1a80_0000 {
        let is64 = (word >> 31) != 0;
        let op = (word >> 30) & 1;
        let op2 = (word >> 10) & 1;
        let rm = ((word >> 16) & 31) as u8;
        let cond_idx = ((word >> 12) & 0xf) as usize;
        let rn = ((word >> 5) & 31) as u8;
        let rd = (word & 31) as u8;
        // `cset rd, cond` is `csinc rd, xzr, xzr, invert(cond)`
        if op == 0 && op2 == 1 && rn == 31 && rm == 31 {
            let inv = CONDS[cond_idx ^ 1];
            return make(
                "cset",
                format!("{}, {inv}", reg_name(rd, is64, false)),
                None,
                false,
                false,
                Arm64Op::Cset { rd, cond: inv, is64 },
            );
        }
        let mn = match (op, op2) {
            (0, 0) => "csel",
            (0, 1) => "csinc",
            (1, 0) => "csinv",
            _ => "csneg",
        };
        let cond = CONDS[cond_idx];
        return make(
            mn,
            format!(
                "{}, {}, {}, {cond}",
                reg_name(rd, is64, false),
                reg_name(rn, is64, false),
                reg_name(rm, is64, false)
            ),
            None,
            false,
            false,
            Arm64Op::Csel {
                rd,
                rn,
                rm,
                cond,
                is64,
            },
        );
    }

    // 20. Data processing 3-source (MADD / MUL / MSUB) & 2-source (UDIV / SDIV / LSLV / LSRV / ASRV)
    if (word & 0x1fe0_0000) == 0x1b00_0000 {
        let is64 = (word >> 31) != 0;
        let o0 = ((word >> 15) & 1) != 0;
        let rm = ((word >> 16) & 31) as u8;
        let ra = ((word >> 10) & 31) as u8;
        let rn = ((word >> 5) & 31) as u8;
        let rd = (word & 31) as u8;
        if !o0 && ra == 31 {
            return make(
                "mul",
                format!(
                    "{}, {}, {}",
                    reg_name(rd, is64, false),
                    reg_name(rn, is64, false),
                    reg_name(rm, is64, false)
                ),
                None,
                false,
                false,
                Arm64Op::Mul { rd, rn, rm, is64 },
            );
        }
        let mn = if o0 { "msub" } else { "madd" };
        return make(
            mn,
            format!(
                "{}, {}, {}, {}",
                reg_name(rd, is64, false),
                reg_name(rn, is64, false),
                reg_name(rm, is64, false),
                reg_name(ra, is64, false)
            ),
            None,
            false,
            false,
            Arm64Op::Other,
        );
    }
    if (word & 0x5fe0_0000) == 0x1ac0_0000 {
        let is64 = (word >> 31) != 0;
        let opcode = (word >> 10) & 0x3f;
        let rm = ((word >> 16) & 31) as u8;
        let rn = ((word >> 5) & 31) as u8;
        let rd = (word & 31) as u8;
        let (mn, op) = match opcode {
            0x02 => ("udiv", Arm64Op::Div { rd, rn, rm, signed: false, is64 }),
            0x03 => ("sdiv", Arm64Op::Div { rd, rn, rm, signed: true, is64 }),
            0x08 => ("lsl", Arm64Op::BitOpReg { op: "<<", rd, rn, rm, is64 }),
            0x09 => ("lsr", Arm64Op::BitOpReg { op: ">>", rd, rn, rm, is64 }),
            0x0a => ("asr", Arm64Op::BitOpReg { op: ">>", rd, rn, rm, is64 }),
            _ => ("dp2", Arm64Op::Other),
        };
        if mn != "dp2" {
            return make(
                mn,
                format!(
                    "{}, {}, {}",
                    reg_name(rd, is64, false),
                    reg_name(rn, is64, false),
                    reg_name(rm, is64, false)
                ),
                None,
                false,
                false,
                op,
            );
        }
    }

    // 21. Logical immediate: AND/ORR/EOR/ANDS (common bitmask checks like `and w0, w0, #0xff`)
    if (word & 0x1f80_0000) == 0x1200_0000 {
        let is64 = (word >> 31) != 0;
        let opc = (word >> 29) & 3;
        let rn = ((word >> 5) & 31) as u8;
        let rd = (word & 31) as u8;
        let mn = match opc {
            0 => "and",
            1 => "orr",
            2 => "eor",
            _ if rd == 31 => "tst",
            _ => "ands",
        };
        let imm_str = decode_bitmask_imm(word, is64)
            .map(fmt_hex_imm)
            .unwrap_or_else(|| "#imm".into());
        let ops = if mn == "tst" {
            format!("{}, {imm_str}", reg_name(rn, is64, false))
        } else {
            format!(
                "{}, {}, {imm_str}",
                reg_name(rd, is64, false),
                reg_name(rn, is64, false)
            )
        };
        return make(mn, ops, None, false, false, Arm64Op::Other);
    }

    make(".inst", format!("0x{word:08x}"), None, false, false, Arm64Op::Other)
}

/// Decodes AArch64 N:immr:imms logical bitmask immediate.
fn decode_bitmask_imm(word: u32, is64: bool) -> Option<u64> {
    let n = (word >> 22) & 1;
    let immr = (word >> 16) & 0x3f;
    let imms = (word >> 10) & 0x3f;
    if !is64 && n != 0 {
        return None;
    }
    let len = if n == 1 {
        6u32
    } else {
        let not_s = (!imms) & 0x3f;
        let highest = 31u32.checked_sub(not_s.leading_zeros())?;
        if highest < 1 {
            return None;
        }
        highest
    };
    let esize = 1u32 << len;
    let levels = esize - 1;
    let s = imms & levels;
    let r = immr & levels;
    if s == levels {
        return None;
    }
    let welem = if s + 1 >= 64 {
        u64::MAX
    } else {
        (1u64 << (s + 1)) - 1
    };
    let ror = if r == 0 {
        welem
    } else {
        ((welem >> r) | (welem << (esize - r))) & if esize >= 64 { u64::MAX } else { (1u64 << esize) - 1 }
    };
    let mut result = 0u64;
    let total_bits = if is64 { 64 } else { 32 };
    let mut pos = 0;
    while pos < total_bits {
        result |= ror << pos;
        pos += esize;
    }
    Some(result)
}

#[derive(Debug, Clone)]
enum RegTag {
    Unknown,
    TlsBase,
    Page(u64),
    Addr(u64),
    StackAddr(i64),
    Const(u64),
    JniEnv,
    JniEnvVtable,
    JniEnvMethod(&'static str),
    JavaVm,
    JavaVmVtable,
    JavaVmMethod(&'static str),
    JClass(String),
}

#[derive(Debug, Clone)]
pub struct RawRegisterNativesCall {
    pub class_name: String,
    pub methods_va: u64,
    pub count: usize,
}

pub struct Arm64AnalysisResult {
    pub insns: Vec<NativeInsn>,
    pub cfg_blocks: Vec<NativeCfgBlock>,
    pub pseudo_c: String,
    pub referenced_strings: Vec<String>,
    pub called_symbols: Vec<String>,
    pub jni_calls: Vec<String>,
}

/// Annotates decoded AArch64 instructions with PC-relative strings, PLT/symbol targets, and
/// `JNIEnv*` / `JavaVM*` vtable calls, builds basic-block CFG, and lifts structured Pseudo-C.
#[allow(clippy::too_many_arguments)]
pub fn analyze_and_lift_arm64<FStr, FSym, FPtr>(
    func_name: &str,
    func_addr: u64,
    mut decoded: Vec<DecodedArm64>,
    read_cstr_at_va: FStr,
    resolve_sym_at_va: FSym,
    read_ptr_at_va: FPtr,
) -> Arm64AnalysisResult
where
    FStr: Fn(u64) -> Option<String>,
    FSym: Fn(u64) -> Option<String>,
    FPtr: Fn(u64) -> Option<u64>,
{
    let is_jni_static = func_name.starts_with("Java_");
    let is_jni_onload = func_name == "JNI_OnLoad";

    let mut reg_tags: [RegTag; 32] = std::array::from_fn(|_| RegTag::Unknown);
    if is_jni_static {
        reg_tags[0] = RegTag::JniEnv;
    } else if is_jni_onload {
        reg_tags[0] = RegTag::JavaVm;
    }

    let mut referenced_strings: Vec<String> = Vec::new();
    let mut called_symbols: Vec<String> = Vec::new();
    let mut jni_calls: Vec<String> = Vec::new();
    let mut resolved_addrs: HashMap<u64, u64> = HashMap::new();
    let mut resolved_jni_call: HashMap<u64, String> = HashMap::new();
    let mut env_stack_off: Option<i64> = None;
    let mut seen_get_env = false;

    // Pass 1: linear dataflow annotation (ADRP+ADD, ADRP+LDR, MOVZ+MOVK, JNIEnv vtable chains, BL symbols)
    for item in &mut decoded {
        let addr = item.insn.addr;
        match &item.op {
            Arm64Op::MrsTls { rd } if (*rd as usize) < 31 => {
                reg_tags[*rd as usize] = RegTag::TlsBase;
                item.insn.comment = Some("TLS base (tpidr_el0)".into());
            }
            Arm64Op::Adrp { rd, page } if (*rd as usize) < 31 => {
                reg_tags[*rd as usize] = RegTag::Page(*page);
            }
            Arm64Op::Adr { rd, target } if (*rd as usize) < 31 => {
                reg_tags[*rd as usize] = RegTag::Addr(*target);
                resolved_addrs.insert(addr, *target);
                if let Some(s) = read_cstr_at_va(*target) {
                    item.insn.comment = Some(format!("\"{}\"", escape_preview(&s)));
                    push_unique(&mut referenced_strings, s, 64);
                } else if let Some(sym) = resolve_sym_at_va(*target) {
                    item.insn.comment = Some(format!("&{sym}"));
                }
            }
            Arm64Op::AddImm { rd, rn, imm, .. } if (*rd as usize) < 31 => {
                if let RegTag::Page(page) = reg_tags[*rn as usize] {
                    let target = page.wrapping_add(*imm);
                    reg_tags[*rd as usize] = RegTag::Addr(target);
                    resolved_addrs.insert(addr, target);
                    if let Some(s) = read_cstr_at_va(target) {
                        item.insn.comment = Some(format!("\"{}\"", escape_preview(&s)));
                        push_unique(&mut referenced_strings, s, 64);
                    } else if let Some(sym) = resolve_sym_at_va(target) {
                        item.insn.comment = Some(format!("&{sym}"));
                    } else {
                        item.insn.comment = Some(format!("0x{target:x}"));
                    }
                } else if *rn == 31 || *rn == 29 {
                    reg_tags[*rd as usize] = RegTag::StackAddr(*imm as i64);
                } else {
                    reg_tags[*rd as usize] = RegTag::Unknown;
                }
            }
            Arm64Op::SubImm { rd, rn, imm, .. } if (*rd as usize) < 31 => {
                if *rn == 29 || *rn == 31 {
                    reg_tags[*rd as usize] = RegTag::StackAddr(-(*imm as i64));
                } else {
                    reg_tags[*rd as usize] = RegTag::Unknown;
                }
            }
            Arm64Op::MovImm { rd, imm, .. } if (*rd as usize) < 31 => {
                reg_tags[*rd as usize] = RegTag::Const(*imm);
            }
            Arm64Op::Movk { rd, imm16, shift, .. } if (*rd as usize) < 31 => {
                if let RegTag::Const(prev) = reg_tags[*rd as usize] {
                    let mask = !(0xffffu64 << *shift);
                    reg_tags[*rd as usize] =
                        RegTag::Const((prev & mask) | ((*imm16 as u64) << *shift));
                }
            }
            Arm64Op::MovReg { rd, rm, .. } if (*rd as usize) < 31 && (*rm as usize) < 31 => {
                reg_tags[*rd as usize] = reg_tags[*rm as usize].clone();
            }
            Arm64Op::LdrImm { rt, rn, off, .. } if (*rt as usize) < 31 => {
                if (*rn == 31 || *rn == 29) && env_stack_off == Some(*off) {
                    reg_tags[*rt as usize] = RegTag::JniEnv;
                    item.insn.comment = Some("JNIEnv *env".into());
                    continue;
                }
                let rn_tag = reg_tags[*rn as usize].clone();
                match rn_tag {
                    RegTag::TlsBase if *off == 0x28 => {
                        item.insn.comment = Some("stack_canary (tpidr_el0+0x28)".into());
                        reg_tags[*rt as usize] = RegTag::Unknown;
                    }
                    RegTag::TlsBase => {
                        item.insn.comment = Some(format!("TLS+0x{:x}", off.unsigned_abs()));
                        reg_tags[*rt as usize] = RegTag::Unknown;
                    }
                    RegTag::Page(page) if *off >= 0 => {
                        let got_va = page.wrapping_add(*off as u64);
                        if let Some(sym) = resolve_sym_at_va(got_va) {
                            item.insn.comment = Some(format!("GOT:{sym}"));
                            reg_tags[*rt as usize] = RegTag::Addr(got_va);
                        } else if let Some(ptr) = read_ptr_at_va(got_va) {
                            reg_tags[*rt as usize] = RegTag::Addr(ptr);
                            resolved_addrs.insert(addr, ptr);
                            if let Some(s) = read_cstr_at_va(ptr) {
                                item.insn.comment = Some(format!("\"{}\"", escape_preview(&s)));
                                push_unique(&mut referenced_strings, s, 64);
                            }
                        } else {
                            reg_tags[*rt as usize] = RegTag::Unknown;
                        }
                    }
                    RegTag::JniEnv if *off == 0 => {
                        reg_tags[*rt as usize] = RegTag::JniEnvVtable;
                        item.insn.comment = Some("(*env) JNINativeInterface*".into());
                    }
                    RegTag::JniEnvVtable if *off >= 32 => {
                        if let Some(m) = jni_env_method_by_offset(*off as u64, true) {
                            reg_tags[*rt as usize] = RegTag::JniEnvMethod(m);
                            item.insn.comment = Some(format!("JNIEnv->{m}"));
                        } else {
                            reg_tags[*rt as usize] = RegTag::Unknown;
                        }
                    }
                    RegTag::JavaVm if *off == 0 => {
                        reg_tags[*rt as usize] = RegTag::JavaVmVtable;
                        item.insn.comment = Some("(*vm) JNIInvokeInterface*".into());
                    }
                    RegTag::JavaVmVtable if *off >= 24 => {
                        if let Some(m) = jni_vm_method_by_offset(*off as u64, true) {
                            reg_tags[*rt as usize] = RegTag::JavaVmMethod(m);
                            item.insn.comment = Some(format!("JavaVM->{m}"));
                        } else {
                            reg_tags[*rt as usize] = RegTag::Unknown;
                        }
                    }
                    // Heuristic: loading from [xN, #0x6b8] / [xN, #0x548] etc. inside a JNI function
                    _ if (is_jni_static || is_jni_onload)
                        && *off >= 32
                        && *off <= 232 * 8
                        && (*off % 8) == 0
                        && *rn != 29
                        && *rn != 31 =>
                    {
                        if is_jni_onload
                            && !seen_get_env
                            && *off == 0x30
                            && let Some(m) = jni_vm_method_by_offset(*off as u64, true)
                        {
                            reg_tags[*rt as usize] = RegTag::JavaVmMethod(m);
                            item.insn.comment = Some(format!("JavaVM->{m}"));
                        } else if let Some(m) = jni_env_method_by_offset(*off as u64, true) {
                            reg_tags[*rt as usize] = RegTag::JniEnvMethod(m);
                            item.insn.comment = Some(format!("JNIEnv->{m}?"));
                        } else {
                            reg_tags[*rt as usize] = RegTag::Unknown;
                        }
                    }
                    _ => {
                        reg_tags[*rt as usize] = RegTag::Unknown;
                    }
                }
            }
            Arm64Op::BranchLink { target } | Arm64Op::Branch { target } => {
                if let Some(sym) = resolve_sym_at_va(*target) {
                    item.insn.comment = Some(sym.clone());
                    if matches!(item.op, Arm64Op::BranchLink { .. }) {
                        push_unique(&mut called_symbols, sym, 64);
                    }
                }
                if matches!(item.op, Arm64Op::BranchLink { .. }) {
                    // Caller-saved scratch registers clobbered across call (keep x19..x28)
                    for r in reg_tags.iter_mut().take(19) {
                        *r = RegTag::Unknown;
                    }
                }
            }
            Arm64Op::BranchReg { rn, is_call: true } => {
                let mut ret_tag = RegTag::Unknown;
                match reg_tags[*rn as usize] {
                    RegTag::JniEnvMethod(m) => {
                        let label = format!("JNIEnv->{m}");
                        item.insn.comment = Some(label.clone());
                        resolved_jni_call.insert(addr, label.clone());
                        push_unique(&mut jni_calls, label, 64);
                        push_unique(&mut called_symbols, format!("JNIEnv->{m}"), 64);
                        if m == "FindClass"
                            && let RegTag::Addr(va) = reg_tags[1]
                            && let Some(cls) = read_cstr_at_va(va)
                        {
                            ret_tag = RegTag::JClass(cls);
                        }
                    }
                    RegTag::JavaVmMethod(m) => {
                        let label = format!("JavaVM->{m}");
                        item.insn.comment = Some(label.clone());
                        resolved_jni_call.insert(addr, label.clone());
                        push_unique(&mut jni_calls, label, 64);
                        push_unique(&mut called_symbols, format!("JavaVM->{m}"), 64);
                        if m == "GetEnv" {
                            seen_get_env = true;
                            if let RegTag::StackAddr(off) = reg_tags[1] {
                                env_stack_off = Some(off);
                            }
                        }
                    }
                    _ => {}
                }
                for r in reg_tags.iter_mut().take(19) {
                    *r = RegTag::Unknown;
                }
                reg_tags[0] = ret_tag;
            }
            _ => {}
        }
    }

    // Pass 2: Build basic-block CFG
    let cfg_blocks = build_native_cfg(&decoded);

    // Pass 3: Structured ARM64 -> Pseudo-C lifting
    let pseudo_c = lift_arm64_to_pseudo_c(
        func_name,
        func_addr,
        &decoded,
        &cfg_blocks,
        &resolved_addrs,
        &resolved_jni_call,
        &read_cstr_at_va,
        &resolve_sym_at_va,
    );

    let insns = decoded.into_iter().map(|d| d.insn).collect();
    Arm64AnalysisResult {
        insns,
        cfg_blocks,
        pseudo_c,
        referenced_strings,
        called_symbols,
        jni_calls,
    }
}

pub fn build_native_cfg(decoded: &[DecodedArm64]) -> Vec<NativeCfgBlock> {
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
    let mut start_to_bid: HashMap<usize, usize> = HashMap::new();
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
        let preview: Vec<String> = decoded[start_i..=end_i]
            .iter()
            .take(8)
            .map(|d| {
                let mut line = format!("{:x}: {} {}", d.insn.addr, d.insn.mnemonic, d.insn.operands);
                if let Some(ref c) = d.insn.comment {
                    line.push_str(&format!("  ; {c}"));
                }
                line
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
fn lift_arm64_to_pseudo_c<FStr, FSym>(
    func_name: &str,
    func_addr: u64,
    decoded: &[DecodedArm64],
    cfg_blocks: &[NativeCfgBlock],
    resolved_addrs: &HashMap<u64, u64>,
    resolved_jni_call: &HashMap<u64, String>,
    read_cstr_at_va: &FStr,
    resolve_sym_at_va: &FSym,
) -> String
where
    FStr: Fn(u64) -> Option<String>,
    FSym: Fn(u64) -> Option<String>,
{
    let mut out = String::new();
    let sig = if func_name == "JNI_OnLoad" {
        "jint JNI_OnLoad(JavaVM *vm, void *reserved)".to_string()
    } else if func_name.starts_with("Java_") {
        format!("int64_t {func_name}(JNIEnv *env, jobject thiz, int64_t a2, int64_t a3, int64_t a4)")
    } else {
        format!("int64_t {func_name}(int64_t a0, int64_t a1, int64_t a2, int64_t a3)")
    };
    out.push_str(&format!("// FE Pure-Rust AArch64 Pseudo-C @ 0x{func_addr:x}\n"));
    out.push_str(&format!("{sig} {{\n"));

    let mut addr_to_bid: HashMap<u64, usize> = HashMap::new();
    for b in cfg_blocks {
        addr_to_bid.insert(b.start_addr, b.id);
    }

    // Track friendly symbolic names for registers across straight-line sequences
    let mut rval: [String; 32] = std::array::from_fn(|i| match i {
        0 if func_name == "JNI_OnLoad" => "vm".into(),
        0 if func_name.starts_with("Java_") => "env".into(),
        1 if func_name == "JNI_OnLoad" => "reserved".into(),
        1 if func_name.starts_with("Java_") => "thiz".into(),
        0..=7 => format!("a{i}"),
        29 => "fp".into(),
        31 => "0".into(),
        _ => format!("v{i}"),
    });
    let mut last_cmp: Option<(String, String)> = None;
    let mut const_val: [Option<u64>; 32] = [None; 32];

    // Group instructions by CFG block for clean label & branch rendering
    let mut insn_idx = 0usize;
    for blk in cfg_blocks {
        if blk.id > 0 {
            out.push_str(&format!("loc_{:x}:\n", blk.start_addr));
            // Reset per-block register aliases & flags at CFG merge/branch labels so values
            // assigned in one mutually exclusive branch never leak linearly into another.
            rval = std::array::from_fn(|i| match i {
                29 => "fp".into(),
                31 => "0".into(),
                _ => format!("x{i}"),
            });
            const_val = [None; 32];
            last_cmp = None;
        }
        let end = (insn_idx + blk.insn_count).min(decoded.len());
        let slice = &decoded[insn_idx..end];
        insn_idx = end;

        for item in slice {
            let a = item.insn.addr;
            match &item.op {
                Arm64Op::Nop => {}
                // Elide standard frame prologue/epilogue stack manipulation
                Arm64Op::Stp { rt, rt2, rn, .. }
                    if (*rn == 31 || *rn == 29)
                        && ((*rt == 29 && *rt2 == 30) || (*rt >= 19 && *rt <= 28)) => {}
                Arm64Op::Ldp { rt, rt2, rn, .. }
                    if (*rn == 31 || *rn == 29)
                        && ((*rt == 29 && *rt2 == 30) || (*rt >= 19 && *rt <= 28)) => {}
                Arm64Op::SubImm { rd: 31, rn: 31, .. }
                | Arm64Op::AddImm { rd: 31, rn: 31, .. }
                | Arm64Op::AddImm { rd: 29, rn: 31, .. }
                | Arm64Op::MrsTls { .. } => {}
                Arm64Op::MovReg { rd: 29, rm: 31, .. } => {}

                Arm64Op::Adrp { rd, page } if (*rd as usize) < 31 => {
                    rval[*rd as usize] = format!("0x{page:x}");
                }
                Arm64Op::Adr { rd, target } if (*rd as usize) < 31 => {
                    let expr = format_va_expr(*target, read_cstr_at_va, resolve_sym_at_va);
                    rval[*rd as usize] = expr.clone();
                    out.push_str(&format!("    x{rd} = {expr};\n"));
                }
                Arm64Op::AddImm { rd, rn, imm, .. } if (*rd as usize) < 31 => {
                    if let Some(&target) = resolved_addrs.get(&a) {
                        let expr = format_va_expr(target, read_cstr_at_va, resolve_sym_at_va);
                        rval[*rd as usize] = expr.clone();
                        out.push_str(&format!("    x{rd} = {expr};\n"));
                    } else if *rn == 31 || *rn == 29 {
                        let slot = format!("&stack_{imm:x}");
                        rval[*rd as usize] = slot.clone();
                        out.push_str(&format!("    x{rd} = {slot};\n"));
                    } else {
                        let expr = format!("{} + 0x{imm:x}", rval[*rn as usize]);
                        rval[*rd as usize] = format!("x{rd}");
                        out.push_str(&format!("    x{rd} = {expr};\n"));
                    }
                }
                Arm64Op::SubImm { rd, rn, imm, set_flags, .. } if (*rd as usize) < 31 => {
                    let expr = format!("{} - 0x{imm:x}", rval[*rn as usize]);
                    if *set_flags {
                        last_cmp = Some((rval[*rn as usize].clone(), format!("0x{imm:x}")));
                    }
                    rval[*rd as usize] = format!("x{rd}");
                    out.push_str(&format!("    x{rd} = {expr};\n"));
                }
                Arm64Op::AddReg { rd, rn, rm, .. } if (*rd as usize) < 31 => {
                    let expr = format!("{} + {}", rval[*rn as usize], rval[*rm as usize]);
                    rval[*rd as usize] = format!("x{rd}");
                    out.push_str(&format!("    x{rd} = {expr};\n"));
                }
                Arm64Op::SubReg { rd, rn, rm, set_flags, .. } if (*rd as usize) < 31 => {
                    let expr = format!("{} - {}", rval[*rn as usize], rval[*rm as usize]);
                    if *set_flags {
                        last_cmp = Some((rval[*rn as usize].clone(), rval[*rm as usize].clone()));
                    }
                    rval[*rd as usize] = format!("x{rd}");
                    out.push_str(&format!("    x{rd} = {expr};\n"));
                }
                Arm64Op::MovImm { rd, imm, .. } if (*rd as usize) < 31 => {
                    const_val[*rd as usize] = Some(*imm);
                    let v = if *imm <= 9 {
                        format!("{imm}")
                    } else {
                        format!("0x{imm:x}")
                    };
                    rval[*rd as usize] = v.clone();
                    out.push_str(&format!("    x{rd} = {v};\n"));
                }
                Arm64Op::Movk { rd, imm16, shift, .. } if (*rd as usize) < 31 => {
                    if let Some(prev) = const_val[*rd as usize] {
                        let combined =
                            (prev & !(0xffffu64 << *shift)) | ((*imm16 as u64) << *shift);
                        const_val[*rd as usize] = Some(combined);
                        let v = format!("0x{combined:x}");
                        rval[*rd as usize] = v.clone();
                        out.push_str(&format!("    x{rd} = {v};\n"));
                    } else {
                        out.push_str(&format!(
                            "    x{rd} = (x{rd} & ~(0xffffULL << {shift})) | (0x{imm16:x}ULL << {shift});\n"
                        ));
                        rval[*rd as usize] = format!("x{rd}");
                    }
                }
                Arm64Op::MovReg { rd, rm, .. } if (*rd as usize) < 31 => {
                    const_val[*rd as usize] = if *rm == 31 { Some(0) } else { const_val[*rm as usize] };
                    let src = if *rm == 31 {
                        "0".to_string()
                    } else {
                        rval[*rm as usize].clone()
                    };
                    rval[*rd as usize] = src.clone();
                    if *rd != *rm {
                        out.push_str(&format!("    x{rd} = {src};\n"));
                    }
                }
                Arm64Op::BitOpReg { op, rd, rn, rm, .. } if (*rd as usize) < 31 => {
                    let expr = format!("{} {op} {}", rval[*rn as usize], rval[*rm as usize]);
                    rval[*rd as usize] = format!("x{rd}");
                    out.push_str(&format!("    x{rd} = {expr};\n"));
                }
                Arm64Op::ShiftImm { op, rd, rn, shift, .. } if (*rd as usize) < 31 => {
                    let expr = format!("{} {op} {shift}", rval[*rn as usize]);
                    rval[*rd as usize] = format!("x{rd}");
                    out.push_str(&format!("    x{rd} = {expr};\n"));
                }
                Arm64Op::Mul { rd, rn, rm, .. } if (*rd as usize) < 31 => {
                    let expr = format!("{} * {}", rval[*rn as usize], rval[*rm as usize]);
                    rval[*rd as usize] = format!("x{rd}");
                    out.push_str(&format!("    x{rd} = {expr};\n"));
                }
                Arm64Op::Div { rd, rn, rm, .. } if (*rd as usize) < 31 => {
                    let expr = format!("{} / {}", rval[*rn as usize], rval[*rm as usize]);
                    rval[*rd as usize] = format!("x{rd}");
                    out.push_str(&format!("    x{rd} = {expr};\n"));
                }
                Arm64Op::CmpImm { rn, imm, .. } => {
                    let rhs = if *imm <= 9 {
                        format!("{imm}")
                    } else {
                        format!("0x{imm:x}")
                    };
                    last_cmp = Some((rval[*rn as usize].clone(), rhs));
                }
                Arm64Op::CmpReg { rn, rm, .. } => {
                    last_cmp = Some((rval[*rn as usize].clone(), rval[*rm as usize].clone()));
                }
                Arm64Op::TstReg { rn, rm, .. } => {
                    last_cmp = Some((
                        format!("({} & {})", rval[*rn as usize], rval[*rm as usize]),
                        "0".into(),
                    ));
                }
                Arm64Op::Cset { rd, cond, .. } if (*rd as usize) < 31 => {
                    let c = format_cond_c(cond, last_cmp.as_ref());
                    rval[*rd as usize] = format!("x{rd}");
                    out.push_str(&format!("    x{rd} = ({c}) ? 1 : 0;\n"));
                }
                Arm64Op::Csel { rd, rn, rm, cond, .. } if (*rd as usize) < 31 => {
                    let c = format_cond_c(cond, last_cmp.as_ref());
                    rval[*rd as usize] = format!("x{rd}");
                    out.push_str(&format!(
                        "    x{rd} = ({c}) ? {} : {};\n",
                        rval[*rn as usize], rval[*rm as usize]
                    ));
                }
                Arm64Op::LdrImm { rt, rn, off, bytes, .. } if (*rt as usize) < 31 => {
                    // Suppress intermediate JNIEnv vtable pointer loads when next BLR renders `(*env)->Method(...)`
                    if item
                        .insn
                        .comment
                        .as_deref()
                        .is_some_and(|c| c.starts_with("(*env)") || c.starts_with("(*vm)") || c.starts_with("JNIEnv->") || c.starts_with("JavaVM->"))
                    {
                        continue;
                    }
                    if let Some(&ptr) = resolved_addrs.get(&a) {
                        let expr = format_va_expr(ptr, read_cstr_at_va, resolve_sym_at_va);
                        rval[*rt as usize] = expr.clone();
                        out.push_str(&format!("    x{rt} = {expr};\n"));
                    } else if *rn == 31 || *rn == 29 {
                        let slot = format_arm64_stack_slot(*rn, *off);
                        rval[*rt as usize] = slot.clone();
                        out.push_str(&format!("    x{rt} = {slot};\n"));
                    } else {
                        let cty = match *bytes {
                            1 => "uint8_t*",
                            2 => "uint16_t*",
                            4 => "uint32_t*",
                            _ => "uint64_t*",
                        };
                        let addr_expr = format_mem_offset(&rval[*rn as usize], *off);
                        let deref = format!("*({cty})({addr_expr})");
                        rval[*rt as usize] = format!("x{rt}");
                        out.push_str(&format!("    x{rt} = {deref};\n"));
                    }
                }
                Arm64Op::StrImm { rt, rn, off, bytes, .. } => {
                    let src = if *rt == 31 {
                        "0".to_string()
                    } else {
                        rval[*rt as usize].clone()
                    };
                    if *rn == 31 || *rn == 29 {
                        let slot = format_arm64_stack_slot(*rn, *off);
                        out.push_str(&format!("    {slot} = {src};\n"));
                    } else {
                        let cty = match *bytes {
                            1 => "uint8_t*",
                            2 => "uint16_t*",
                            4 => "uint32_t*",
                            _ => "uint64_t*",
                        };
                        let addr_expr = format_mem_offset(&rval[*rn as usize], *off);
                        out.push_str(&format!("    *({cty})({addr_expr}) = {src};\n"));
                    }
                }
                Arm64Op::LdrLit { rt, target, .. } if (*rt as usize) < 31 => {
                    let expr = format_va_expr(*target, read_cstr_at_va, resolve_sym_at_va);
                    rval[*rt as usize] = expr.clone();
                    out.push_str(&format!("    x{rt} = {expr};\n"));
                }
                Arm64Op::BranchLink { target } => {
                    let callee = resolve_sym_at_va(*target)
                        .unwrap_or_else(|| format!("sub_{target:x}"));
                    let clean_callee = callee.strip_suffix("@plt").unwrap_or(&callee);
                    out.push_str(&format!(
                        "    x0 = {clean_callee}({}, {}, {});\n",
                        rval[0], rval[1], rval[2]
                    ));
                    rval[0] = "x0".into();
                }
                Arm64Op::BranchReg { rn, is_call: true } => {
                    if let Some(jni_lbl) = resolved_jni_call.get(&a) {
                        if let Some(m) = jni_lbl.strip_prefix("JNIEnv->") {
                            out.push_str(&format!(
                                "    x0 = (*env)->{m}(env, {}, {}, {});\n",
                                rval[1], rval[2], rval[3]
                            ));
                        } else if let Some(m) = jni_lbl.strip_prefix("JavaVM->") {
                            out.push_str(&format!(
                                "    x0 = (*vm)->{m}(vm, {}, {});\n",
                                rval[1], rval[2]
                            ));
                        } else {
                            out.push_str(&format!("    x0 = {jni_lbl}({}, {});\n", rval[0], rval[1]));
                        }
                    } else {
                        out.push_str(&format!(
                            "    x0 = ((int64_t(*)())x{rn})({}, {}, {});\n",
                            rval[0], rval[1], rval[2]
                        ));
                    }
                    rval[0] = "x0".into();
                }
                Arm64Op::BranchReg { rn, is_call: false } => {
                    out.push_str(&format!("    return ((int64_t(*)())x{rn})({}); // tail-call\n", rval[0]));
                }
                Arm64Op::Branch { target } => {
                    if addr_to_bid.contains_key(target) {
                        out.push_str(&format!("    goto loc_{target:x};\n"));
                    } else {
                        let callee = resolve_sym_at_va(*target)
                            .unwrap_or_else(|| format!("sub_{target:x}"));
                        let clean = callee.strip_suffix("@plt").unwrap_or(&callee);
                        out.push_str(&format!("    return {clean}({}, {}); // tail-call\n", rval[0], rval[1]));
                    }
                }
                Arm64Op::BranchCond { cond, target } => {
                    let c = format_cond_c(cond, last_cmp.as_ref());
                    out.push_str(&format!("    if ({c}) goto loc_{target:x};\n"));
                }
                Arm64Op::Cbz { rt, non_zero, target, .. } => {
                    let op = if *non_zero { "!=" } else { "==" };
                    out.push_str(&format!(
                        "    if ({} {op} 0) goto loc_{target:x};\n",
                        rval[*rt as usize]
                    ));
                }
                Arm64Op::Tbz { rt, bit, non_zero, target } => {
                    let op = if *non_zero { "!=" } else { "==" };
                    out.push_str(&format!(
                        "    if (({} & (1ULL << {bit})) {op} 0) goto loc_{target:x};\n",
                        rval[*rt as usize]
                    ));
                }
                Arm64Op::Ret { .. } => {
                    out.push_str(&format!("    return {};\n", rval[0]));
                }
                Arm64Op::Svc { imm } => {
                    out.push_str(&format!("    syscall(x8 /* svc #0x{imm:x} */, x0, x1, x2);\n"));
                }
                _ => {}
            }
        }
    }

    out.push_str("}\n");
    out
}

fn format_mem_offset(base: &str, off: i64) -> String {
    if off == 0 {
        base.to_string()
    } else if off > 0 {
        format!("{base} + 0x{off:x}")
    } else {
        format!("{base} - 0x{:x}", off.unsigned_abs())
    }
}

fn format_arm64_stack_slot(rn: u8, off: i64) -> String {
    let prefix = if rn == 29 { "fp" } else { "sp" };
    if off < 0 {
        format!("{prefix}_neg_{:x}", off.unsigned_abs())
    } else {
        format!("{prefix}_{off:x}")
    }
}

fn format_cond_c(cond: &str, last_cmp: Option<&(String, String)>) -> String {
    let (lhs, rhs) = match last_cmp {
        Some((l, r)) => (l.as_str(), r.as_str()),
        None => ("flags", "0"),
    };
    let op = match cond {
        "eq" => "==",
        "ne" => "!=",
        "lt" | "cc" | "mi" => "<",
        "le" | "ls" => "<=",
        "gt" | "hi" => ">",
        "ge" | "cs" | "pl" => ">=",
        _ => "==",
    };
    format!("{lhs} {op} {rhs}")
}

fn format_va_expr<FStr, FSym>(va: u64, read_cstr: &FStr, resolve_sym: &FSym) -> String
where
    FStr: Fn(u64) -> Option<String>,
    FSym: Fn(u64) -> Option<String>,
{
    if let Some(s) = read_cstr(va) {
        return format!("\"{}\"", escape_preview(&s));
    }
    if let Some(sym) = resolve_sym(va) {
        return format!("&{sym}");
    }
    format!("0x{va:x}")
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

/// Scans decoded AArch64 instructions (typically `JNI_OnLoad` or its direct helpers)
/// for `(*env)->FindClass(...)` + `(*env)->RegisterNatives(env, cls, methods, count)` calls.
pub fn scan_arm64_register_natives<FStr, FPtr>(
    decoded: &[DecodedArm64],
    read_cstr_at_va: FStr,
    read_ptr_at_va: FPtr,
) -> (Vec<RawRegisterNativesCall>, Vec<u64>)
where
    FStr: Fn(u64) -> Option<String>,
    FPtr: Fn(u64) -> Option<u64>,
{
    let mut reg_tags: [RegTag; 32] = std::array::from_fn(|_| RegTag::Unknown);
    let mut stack_jclass: HashMap<i64, String> = HashMap::new();
    let mut last_class_name: Option<String> = None;
    let mut calls = Vec::new();
    let mut direct_callees = Vec::new();

    for item in decoded {
        match &item.op {
            Arm64Op::MrsTls { rd } if (*rd as usize) < 31 => {
                reg_tags[*rd as usize] = RegTag::TlsBase;
            }
            Arm64Op::Adrp { rd, page } if (*rd as usize) < 31 => {
                reg_tags[*rd as usize] = RegTag::Page(*page);
            }
            Arm64Op::Adr { rd, target } if (*rd as usize) < 31 => {
                reg_tags[*rd as usize] = RegTag::Addr(*target);
                if let Some(s) = read_cstr_at_va(*target)
                    && looks_like_jni_class_path(&s)
                {
                    last_class_name = Some(s);
                }
            }
            Arm64Op::AddImm { rd, rn, imm, .. } if (*rd as usize) < 31 => {
                if let RegTag::Page(page) = reg_tags[*rn as usize] {
                    let target = page.wrapping_add(*imm);
                    reg_tags[*rd as usize] = RegTag::Addr(target);
                    if let Some(s) = read_cstr_at_va(target)
                        && looks_like_jni_class_path(&s)
                    {
                        last_class_name = Some(s);
                    }
                } else {
                    reg_tags[*rd as usize] = RegTag::Unknown;
                }
            }
            Arm64Op::MovImm { rd, imm, .. } if (*rd as usize) < 31 => {
                reg_tags[*rd as usize] = RegTag::Const(*imm);
            }
            Arm64Op::Movk { rd, imm16, shift, .. } if (*rd as usize) < 31 => {
                if let RegTag::Const(prev) = reg_tags[*rd as usize] {
                    let mask = !(0xffffu64 << *shift);
                    reg_tags[*rd as usize] =
                        RegTag::Const((prev & mask) | ((*imm16 as u64) << *shift));
                }
            }
            Arm64Op::MovReg { rd, rm, .. } if (*rd as usize) < 31 && (*rm as usize) < 31 => {
                reg_tags[*rd as usize] = reg_tags[*rm as usize].clone();
            }
            Arm64Op::StrImm { rt, rn, off, .. } if (*rn == 31 || *rn == 29) && (*rt as usize) < 31 => {
                if let RegTag::JClass(ref cls) = reg_tags[*rt as usize] {
                    stack_jclass.insert(*off, cls.clone());
                }
            }
            Arm64Op::LdrImm { rt, rn, off, .. } if (*rt as usize) < 31 => {
                if (*rn == 31 || *rn == 29)
                    && let Some(cls) = stack_jclass.get(off)
                {
                    reg_tags[*rt as usize] = RegTag::JClass(cls.clone());
                    continue;
                }
                if let RegTag::Page(page) = reg_tags[*rn as usize]
                    && *off >= 0
                {
                    let got_va = page.wrapping_add(*off as u64);
                    if let Some(ptr) = read_ptr_at_va(got_va) {
                        reg_tags[*rt as usize] = RegTag::Addr(ptr);
                    } else {
                        reg_tags[*rt as usize] = RegTag::Addr(got_va);
                    }
                } else if *off == (crate::jni_table::JNI_ENV_REGISTER_NATIVES_SLOT as i64) * 8 {
                    reg_tags[*rt as usize] = RegTag::JniEnvMethod("RegisterNatives");
                } else if *off == (crate::jni_table::JNI_ENV_FIND_CLASS_SLOT as i64) * 8 {
                    // Could be JavaVM->GetEnv or JNIEnv->FindClass; resolved at BLR via x1
                    reg_tags[*rt as usize] = RegTag::JniEnvMethod("FindClass");
                } else {
                    reg_tags[*rt as usize] = RegTag::Unknown;
                }
            }
            Arm64Op::BranchLink { target } => {
                if !direct_callees.contains(target) && direct_callees.len() < 16 {
                    direct_callees.push(*target);
                }
                for r in reg_tags.iter_mut().take(19) {
                    *r = RegTag::Unknown;
                }
            }
            Arm64Op::BranchReg { rn, is_call: true } => {
                let mut ret_tag = RegTag::Unknown;
                match reg_tags[*rn as usize] {
                    RegTag::JniEnvMethod("FindClass") => {
                        if let RegTag::Addr(va) = reg_tags[1]
                            && let Some(cls) = read_cstr_at_va(va)
                        {
                            last_class_name = Some(cls.clone());
                            ret_tag = RegTag::JClass(cls);
                        }
                    }
                    RegTag::JniEnvMethod("RegisterNatives") => {
                        let cls = match &reg_tags[1] {
                            RegTag::JClass(c) => c.clone(),
                            _ => last_class_name
                                .clone()
                                .unwrap_or_else(|| "<dynamic_class>".into()),
                        };
                        let methods_va = match reg_tags[2] {
                            RegTag::Addr(va) => Some(va),
                            _ => None,
                        };
                        let count = match reg_tags[3] {
                            RegTag::Const(n) if n > 0 && n <= 256 => n as usize,
                            _ => 1,
                        };
                        if let Some(va) = methods_va {
                            calls.push(RawRegisterNativesCall {
                                class_name: cls,
                                methods_va: va,
                                count,
                            });
                        }
                    }
                    _ => {}
                }
                for r in reg_tags.iter_mut().take(19) {
                    *r = RegTag::Unknown;
                }
                reg_tags[0] = ret_tag;
            }
            _ => {}
        }
    }
    (calls, direct_callees)
}

fn looks_like_jni_class_path(s: &str) -> bool {
    s.len() >= 3
        && s.len() <= 160
        && s.contains('/')
        && !s.starts_with('/')
        && !s.contains(' ')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'$'))
}
