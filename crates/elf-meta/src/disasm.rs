//! ELF virtual-address image loader, PLT/GOT/relocation resolver, automatic `JNI_OnLoad`
//! `RegisterNatives` dynamic JNI binding extractor, function disassembler (AArch64 + ARMv7/Thumb),
//! and optional `rizin`/`r2ghidra` external decompiler bridge.

use crate::arm32::{
    analyze_and_lift_arm32, decode_arm32_stream, scan_arm32_register_natives,
};
use crate::arm64::{
    Arm64Op, NativeCfgBlock, NativeInsn, analyze_and_lift_arm64, decode_arm64,
    scan_arm64_register_natives,
};
use crate::ElfError;
use crate::parser::{
    EM_AARCH64, EM_ARM, PT_LOAD, ParsedElfCore, SHT_REL, SHT_RELA, SectionHeader, read_u32,
    read_u64,
};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::process::Command;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

const SHF_EXECINSTR: u64 = 0x4;

// AArch64 relocation types
const R_AARCH64_ABS64: u32 = 257;
const R_AARCH64_GLOB_DAT: u32 = 1025;
const R_AARCH64_JUMP_SLOT: u32 = 1026;
const R_AARCH64_RELATIVE: u32 = 1027;

// ARM32 relocation types
const R_ARM_ABS32: u32 = 2;
const R_ARM_GLOB_DAT: u32 = 21;
const R_ARM_JUMP_SLOT: u32 = 22;
const R_ARM_RELATIVE: u32 = 23;

#[derive(Debug, Clone, Serialize)]
pub struct NativeFunctionSummary {
    pub name: String,
    pub addr: u64,
    pub size: u64,
    /// `"jni_onload"` | `"jni_static"` | `"jni_dynamic"` | `"export"` | `"local"`
    pub kind: String,
    pub is_thumb: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DynamicJniBinding {
    pub class_name: String,
    pub method_name: String,
    pub signature: String,
    pub fn_addr: u64,
    pub fn_name: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct NativeFunctionsReport {
    pub arch: String,
    pub bits: u8,
    pub supported_disasm: bool,
    pub function_count: usize,
    pub functions: Vec<NativeFunctionSummary>,
    pub dynamic_jni_bindings: Vec<DynamicJniBinding>,
    pub external_decompiler_available: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NativeFunctionDisasm {
    pub function: NativeFunctionSummary,
    pub arch: String,
    pub insn_count: usize,
    pub truncated: bool,
    pub insns: Vec<NativeInsn>,
    pub asm_text: String,
    pub pseudo_c: String,
    pub decompiler_backend: String,
    pub cfg_blocks: Vec<NativeCfgBlock>,
    pub referenced_strings: Vec<String>,
    pub called_symbols: Vec<String>,
    pub jni_calls: Vec<String>,
}

#[derive(Clone)]
struct LoadSegment {
    vaddr: u64,
    offset: u64,
    filesz: u64,
}

struct ElfImage<'a> {
    data: &'a [u8],
    is_64: bool,
    e_machine: u16,
    arch_label: String,
    loads: Vec<LoadSegment>,
    sections: Vec<SectionHeader>,
    addr_to_sym: HashMap<u64, String>,
    got_syms: HashMap<u64, String>,
    plt_syms: HashMap<u64, String>,
    relocated_ptrs: HashMap<u64, u64>,
    functions: Vec<NativeFunctionSummary>,
}

impl<'a> ElfImage<'a> {
    fn parse(data: &'a [u8]) -> Result<Self, ElfError> {
        let core = ParsedElfCore::parse(data)?;
        let is_64 = core.is_64;
        let e_machine = core.e_machine;

        // 1. PT_LOAD segments
        let loads: Vec<LoadSegment> = core
            .program_headers
            .iter()
            .filter(|ph| ph.p_type == PT_LOAD && ph.p_filesz > 0)
            .map(|ph| LoadSegment {
                vaddr: ph.p_vaddr,
                offset: ph.p_offset,
                filesz: ph.p_filesz,
            })
            .collect();

        // 2. Symbols (.dynsym & .symtab) from shared core parser
        let mut dynsym_names: Vec<String> = Vec::new();
        let mut addr_to_sym: HashMap<u64, String> = HashMap::new();
        let mut func_map: BTreeMap<u64, NativeFunctionSummary> = BTreeMap::new();

        for sym in core.symbols {
            if sym.is_dynsym {
                dynsym_names.push(sym.name.clone());
            }
            if sym.name.is_empty() || sym.st_shndx == 0 || sym.st_value == 0 {
                continue;
            }
            let is_thumb = e_machine == EM_ARM && (sym.st_value & 1) != 0;
            let clean_addr = if e_machine == EM_ARM {
                sym.st_value & !1
            } else {
                sym.st_value
            };

            addr_to_sym
                .entry(clean_addr)
                .or_insert_with(|| sym.name.clone());

            let in_exec_sec = core
                .sections
                .get(sym.st_shndx as usize)
                .is_some_and(|s| (s.sh_flags & SHF_EXECINSTR) != 0);
            let is_func = sym.sym_type == 2
                || (sym.sym_type == 0 && in_exec_sec && !sym.name.starts_with('$'));
            if is_func {
                let kind = if sym.name == "JNI_OnLoad" {
                    "jni_onload"
                } else if sym.name.starts_with("Java_") {
                    "jni_static"
                } else if sym.bind == 1 || sym.bind == 2 {
                    "export"
                } else {
                    "local"
                }
                .to_string();

                func_map
                    .entry(clean_addr)
                    .and_modify(|existing| {
                        if existing.size == 0 && sym.st_size > 0 {
                            existing.size = sym.st_size;
                        }
                        if existing.kind == "local" && kind != "local" {
                            existing.kind = kind.clone();
                            existing.name = sym.name.clone();
                        }
                    })
                    .or_insert(NativeFunctionSummary {
                        name: sym.name,
                        addr: clean_addr,
                        size: sym.st_size,
                        kind,
                        is_thumb,
                    });
            }
        }

        let sections = core.sections;
        let arch_label = core.machine_label;

        // 4. Relocations (.rela.plt, .rela.dyn, .rel.plt, .rel.dyn)
        let mut got_syms: HashMap<u64, String> = HashMap::new();
        let mut relocated_ptrs: HashMap<u64, u64> = HashMap::new();

        for sec in &sections {
            if sec.sh_type != SHT_RELA && sec.sh_type != SHT_REL {
                continue;
            }
            let Some(rel_bytes) = data.get(
                sec.sh_offset as usize
                    ..(sec.sh_offset as usize).saturating_add(sec.sh_size as usize),
            ) else {
                continue;
            };
            let is_rela = sec.sh_type == SHT_RELA;
            let entsize = if sec.sh_entsize > 0 {
                sec.sh_entsize as usize
            } else if is_64 {
                if is_rela { 24 } else { 16 }
            } else if is_rela {
                12
            } else {
                8
            };
            if entsize < 8 {
                continue;
            }
            let mut pos = 0usize;
            while pos + entsize <= rel_bytes.len() {
                if is_64 {
                    let r_offset = read_u64(rel_bytes, pos).unwrap_or(0);
                    let r_info = read_u64(rel_bytes, pos + 8).unwrap_or(0);
                    let r_addend = if is_rela && entsize >= 24 {
                        read_u64(rel_bytes, pos + 16).unwrap_or(0)
                    } else {
                        0
                    };
                    let sym_idx = (r_info >> 32) as usize;
                    let r_type = (r_info & 0xffff_ffff) as u32;
                    if matches!(r_type, R_AARCH64_JUMP_SLOT | R_AARCH64_GLOB_DAT | R_AARCH64_ABS64)
                        && let Some(sym) = dynsym_names.get(sym_idx)
                        && !sym.is_empty()
                    {
                        got_syms.insert(r_offset, sym.clone());
                    } else if r_type == R_AARCH64_RELATIVE && r_addend != 0 {
                        relocated_ptrs.insert(r_offset, r_addend);
                    }
                } else {
                    let r_offset = read_u32(rel_bytes, pos).unwrap_or(0) as u64;
                    let r_info = read_u32(rel_bytes, pos + 4).unwrap_or(0);
                    let r_addend = if is_rela && entsize >= 12 {
                        read_u32(rel_bytes, pos + 8).unwrap_or(0) as u64
                    } else {
                        0
                    };
                    let sym_idx = (r_info >> 8) as usize;
                    let r_type = r_info & 0xff;
                    if matches!(r_type, R_ARM_JUMP_SLOT | R_ARM_GLOB_DAT | R_ARM_ABS32)
                        && let Some(sym) = dynsym_names.get(sym_idx)
                        && !sym.is_empty()
                    {
                        got_syms.insert(r_offset, sym.clone());
                    } else if r_type == R_ARM_RELATIVE && r_addend != 0 {
                        relocated_ptrs.insert(r_offset, r_addend);
                    }
                }
                pos += entsize;
            }
        }

        let mut img = Self {
            data,
            is_64,
            e_machine,
            arch_label,
            loads,
            sections,
            addr_to_sym,
            got_syms,
            plt_syms: HashMap::new(),
            relocated_ptrs,
            functions: func_map.into_values().collect(),
        };

        // 5. Decode .plt stubs -> `sym@plt`
        img.resolve_plt_stubs();

        Ok(img)
    }

    fn va_to_file_offset(&self, va: u64) -> Option<usize> {
        for seg in &self.loads {
            if va >= seg.vaddr && va < seg.vaddr.saturating_add(seg.filesz) {
                let off = seg.offset.saturating_add(va - seg.vaddr) as usize;
                if off < self.data.len() {
                    return Some(off);
                }
            }
        }
        // Fallback: section headers (handles synthetic ELFs without PT_LOAD)
        for sec in &self.sections {
            if sec.sh_addr > 0
                && va >= sec.sh_addr
                && va < sec.sh_addr.saturating_add(sec.sh_size)
            {
                let off = sec.sh_offset.saturating_add(va - sec.sh_addr) as usize;
                if off < self.data.len() {
                    return Some(off);
                }
            }
        }
        None
    }

    fn slice_at_va(&self, va: u64, max_len: usize) -> Option<&'a [u8]> {
        let off = self.va_to_file_offset(va)?;
        let avail = self.data.len().saturating_sub(off).min(max_len);
        if avail == 0 {
            return None;
        }
        Some(&self.data[off..off + avail])
    }

    fn read_ptr_at_va(&self, va: u64) -> Option<u64> {
        if let Some(&rel) = self.relocated_ptrs.get(&va) {
            return Some(rel);
        }
        let off = self.va_to_file_offset(va)?;
        let raw = if self.is_64 {
            read_u64(self.data, off)?
        } else {
            read_u32(self.data, off)? as u64
        };
        if raw == 0 { None } else { Some(raw) }
    }

    fn read_u32_at_va(&self, va: u64) -> Option<u32> {
        let off = self.va_to_file_offset(va)?;
        read_u32(self.data, off)
    }

    /// Reads a printable C string at virtual address `va` (strict minimum length for comments).
    fn read_cstr_at_va(&self, va: u64, min_len: usize) -> Option<String> {
        let off = self.va_to_file_offset(va)?;
        let slice = &self.data[off..self.data.len().min(off + 256)];
        let end = slice.iter().position(|&b| b == 0)?;
        if end < min_len {
            return None;
        }
        let raw = &slice[..end];
        let printable = raw
            .iter()
            .filter(|&&b| (0x20..=0x7e).contains(&b) || matches!(b, b'\n' | b'\r' | b'\t'))
            .count();
        if printable * 10 < raw.len() * 9 {
            return None;
        }
        std::str::from_utf8(raw).ok().map(|s| s.to_string())
    }

    fn resolve_sym_at_va(&self, va: u64) -> Option<String> {
        if let Some(s) = self.plt_syms.get(&va) {
            return Some(s.clone());
        }
        if let Some(s) = self.got_syms.get(&va) {
            return Some(s.clone());
        }
        if let Some(s) = self.addr_to_sym.get(&va) {
            return Some(s.clone());
        }
        if self.e_machine == EM_ARM {
            let clean = va & !1;
            if let Some(s) = self.plt_syms.get(&clean) {
                return Some(s.clone());
            }
            if let Some(s) = self.addr_to_sym.get(&clean) {
                return Some(s.clone());
            }
        }
        None
    }

    fn resolve_plt_stubs(&mut self) {
        let Some(plt) = self.sections.iter().find(|s| s.name == ".plt").cloned() else {
            return;
        };
        let Some(bytes) = self
            .data
            .get(plt.sh_offset as usize..(plt.sh_offset as usize).saturating_add(plt.sh_size as usize))
        else {
            return;
        };

        if self.e_machine == EM_AARCH64 {
            let mut off = 0usize;
            while off + 8 <= bytes.len() {
                let va = plt.sh_addr + off as u64;
                let w0 = read_u32(bytes, off).unwrap_or(0);
                let w1 = read_u32(bytes, off + 4).unwrap_or(0);
                let d0 = decode_arm64(va, w0);
                let d1 = decode_arm64(va + 4, w1);
                if let (
                    Arm64Op::Adrp { rd: p_rd, page },
                    Arm64Op::LdrImm { rn: l_rn, off: l_off, .. },
                ) = (d0.op, d1.op)
                    && p_rd == l_rn
                    && l_off >= 0
                {
                    let got_va = page.wrapping_add(l_off as u64);
                    if let Some(sym) = self.got_syms.get(&got_va) {
                        let label = format!("{sym}@plt");
                        self.plt_syms.insert(va, label.clone());
                        // BTI-prefixed PLT entries begin 4 bytes before ADRP
                        if off >= 4 {
                            let prev = read_u32(bytes, off - 4).unwrap_or(0);
                            if (prev & 0xffff_ff3f) == 0xd503_241f {
                                self.plt_syms.insert(va - 4, label);
                            }
                        }
                        off += 8;
                        continue;
                    }
                }
                off += 4;
            }
        } else if self.e_machine == EM_ARM {
            // Classic ARM32 PLT stub:
            //   add ip, pc, #imm1
            //   add ip, ip, #imm2
            //   ldr pc, [ip, #imm3]!
            let mut off = 0usize;
            while off + 12 <= bytes.len() {
                let va = plt.sh_addr + off as u64;
                let w0 = read_u32(bytes, off).unwrap_or(0);
                let w1 = read_u32(bytes, off + 4).unwrap_or(0);
                let w2 = read_u32(bytes, off + 8).unwrap_or(0);
                if (w0 & 0xffff_f000) == 0xe28f_c000
                    && (w1 & 0xffff_f000) == 0xe28c_c000
                    && (w2 & 0xffff_f000) == 0xe5bc_f000
                {
                    let imm0 = (w0 & 0xff).rotate_right(((w0 >> 8) & 0xf) * 2) as u64;
                    let imm1 = (w1 & 0xff).rotate_right(((w1 >> 8) & 0xf) * 2) as u64;
                    let imm2 = (w2 & 0xfff) as u64;
                    let got_va = va.wrapping_add(8).wrapping_add(imm0).wrapping_add(imm1).wrapping_add(imm2);
                    if let Some(sym) = self.got_syms.get(&got_va) {
                        self.plt_syms.insert(va, format!("{sym}@plt"));
                        off += 12;
                        continue;
                    }
                }
                off += 4;
            }
        }
    }

    fn estimate_func_bytes(&self, addr: u64, declared_size: u64, max_bytes: usize) -> usize {
        if declared_size > 0 {
            return (declared_size as usize).min(max_bytes);
        }
        // Bound by next function address if one exists within max_bytes
        if let Some(next_addr) = self
            .functions
            .iter()
            .map(|f| f.addr)
            .filter(|&a| a > addr)
            .min()
        {
            let span = (next_addr - addr) as usize;
            if span >= 4 && span <= max_bytes {
                return span;
            }
        }
        max_bytes.min(4096)
    }

    fn discover_dynamic_jni_bindings(&mut self) -> Vec<DynamicJniBinding> {
        if !matches!(self.e_machine, EM_AARCH64 | EM_ARM) {
            return Vec::new();
        }
        let Some(onload) = self
            .functions
            .iter()
            .find(|f| f.name == "JNI_OnLoad")
            .cloned()
        else {
            return Vec::new();
        };

        let mut to_scan: Vec<(u64, u64, bool)> = vec![(onload.addr, onload.size, onload.is_thumb)];
        let mut scanned: Vec<u64> = Vec::new();
        let mut raw_calls = Vec::new();

        while let Some((addr, size, is_thumb)) = to_scan.pop() {
            if scanned.contains(&addr) || scanned.len() >= 12 {
                continue;
            }
            scanned.push(addr);

            let byte_len = self.estimate_func_bytes(addr, size, 4096);
            let Some(bytes) = self.slice_at_va(addr, byte_len) else {
                continue;
            };

            let (calls, callees) = if self.e_machine == EM_AARCH64 {
                let mut decoded = Vec::new();
                let mut off = 0usize;
                while off + 4 <= bytes.len() && decoded.len() < 1024 {
                    let word = read_u32(bytes, off).unwrap_or(0);
                    let d = decode_arm64(addr + off as u64, word);
                    let is_ret = matches!(d.op, Arm64Op::Ret { .. });
                    decoded.push(d);
                    off += 4;
                    if size == 0 && is_ret && decoded.len() >= 4 {
                        break;
                    }
                }
                scan_arm64_register_natives(
                    &decoded,
                    |va| self.read_cstr_at_va(va, 1),
                    |va| self.read_ptr_at_va(va),
                )
            } else {
                let decoded = decode_arm32_stream(bytes, addr, is_thumb, 1024);
                scan_arm32_register_natives(
                    &decoded,
                    |va| self.read_cstr_at_va(va, 1),
                    |va| self.read_u32_at_va(va),
                )
            };

            raw_calls.extend(calls);

            // Follow direct internal helper callees from JNI_OnLoad (1 hop)
            if addr == onload.addr {
                for callee_va in callees {
                    if self.plt_syms.contains_key(&callee_va) {
                        continue;
                    }
                    let clean = if self.e_machine == EM_ARM {
                        callee_va & !1
                    } else {
                        callee_va
                    };
                    let helper_thumb = if self.e_machine == EM_ARM {
                        (callee_va & 1) != 0 || is_thumb
                    } else {
                        false
                    };
                    let helper_size = self
                        .functions
                        .iter()
                        .find(|f| f.addr == clean)
                        .map(|f| f.size)
                        .unwrap_or(0);
                    to_scan.push((clean, helper_size, helper_thumb));
                }
            }
        }

        // Materialize JNINativeMethod[] tables into DynamicJniBinding entries
        let stride = if self.is_64 { 24u64 } else { 12u64 };
        let ptr_sz = if self.is_64 { 8u64 } else { 4u64 };
        let mut bindings = Vec::new();

        for call in raw_calls {
            for i in 0..call.count.min(128) {
                let entry_va = call.methods_va.saturating_add((i as u64) * stride);
                let Some(name_ptr) = self.read_ptr_at_va(entry_va) else {
                    break;
                };
                let Some(sig_ptr) = self.read_ptr_at_va(entry_va + ptr_sz) else {
                    break;
                };
                let Some(fn_ptr) = self.read_ptr_at_va(entry_va + 2 * ptr_sz) else {
                    break;
                };
                let Some(method_name) = self.read_cstr_at_va(name_ptr, 1) else {
                    break;
                };
                let Some(signature) = self.read_cstr_at_va(sig_ptr, 3) else {
                    break;
                };
                if !signature.starts_with('(') || !signature.contains(')') {
                    break;
                }
                let is_thumb = self.e_machine == EM_ARM && (fn_ptr & 1) != 0;
                let fn_addr = if self.e_machine == EM_ARM {
                    fn_ptr & !1
                } else {
                    fn_ptr
                };
                let java_class = call.class_name.replace('/', ".");
                let fn_name = self
                    .addr_to_sym
                    .get(&fn_addr)
                    .cloned()
                    .unwrap_or_else(|| format!("jni_{}_{}", java_class.rsplit('.').next().unwrap_or("cls"), method_name));

                if !bindings
                    .iter()
                    .any(|b: &DynamicJniBinding| b.fn_addr == fn_addr && b.method_name == method_name)
                {
                    bindings.push(DynamicJniBinding {
                        class_name: java_class,
                        method_name: method_name.clone(),
                        signature,
                        fn_addr,
                        fn_name: fn_name.clone(),
                    });
                }

                // Ensure dynamic JNI target is listed and labeled in `self.functions`
                if let Some(existing) = self.functions.iter_mut().find(|f| f.addr == fn_addr) {
                    existing.kind = "jni_dynamic".into();
                } else {
                    self.addr_to_sym.entry(fn_addr).or_insert_with(|| fn_name.clone());
                    self.functions.push(NativeFunctionSummary {
                        name: fn_name,
                        addr: fn_addr,
                        size: 0,
                        kind: "jni_dynamic".into(),
                        is_thumb,
                    });
                }
            }
        }

        bindings
    }
}

/// Discovers functions (JNI_OnLoad, static `Java_*`, dynamic `RegisterNatives`, exports, locals)
/// inside an ELF `.so` binary without writing to disk.
pub fn analyze_native_functions(data: &[u8]) -> Result<NativeFunctionsReport, ElfError> {
    let mut img = ElfImage::parse(data)?;
    let dynamic_jni_bindings = img.discover_dynamic_jni_bindings();

    // Sort functions: JNI_OnLoad -> jni_static -> jni_dynamic -> export -> local, then by addr
    img.functions.sort_by(|a, b| {
        let rank = |k: &str| match k {
            "jni_onload" => 0u8,
            "jni_static" => 1,
            "jni_dynamic" => 2,
            "export" => 3,
            _ => 4,
        };
        rank(&a.kind)
            .cmp(&rank(&b.kind))
            .then_with(|| a.addr.cmp(&b.addr))
    });

    let supported_disasm = matches!(img.e_machine, EM_AARCH64 | EM_ARM);
    let function_count = img.functions.len();

    Ok(NativeFunctionsReport {
        arch: img.arch_label,
        bits: if img.is_64 { 64 } else { 32 },
        supported_disasm,
        function_count,
        functions: img.functions,
        dynamic_jni_bindings,
        external_decompiler_available: detect_external_decompiler(),
    })
}

/// Disassembles a target function (by symbol name, substring, or hex VA like `0x1234`) into
/// annotated ARM64/ARMv7 assembly, basic-block CFG, and Pseudo-C.
pub fn disassemble_native_function(
    data: &[u8],
    target: &str,
    max_insns: usize,
    use_external_decompiler: bool,
) -> Result<NativeFunctionDisasm, ElfError> {
    let mut img = ElfImage::parse(data)?;
    let _dyn_jni = img.discover_dynamic_jni_bindings();

    let max_insns = max_insns.clamp(16, 4096);
    let func = resolve_target_function(&img, target).ok_or_else(|| {
        // Use Truncated? Better: synthesize fallback or return clear error. Let's add a proper ElfError variant in lib.rs!
        ElfError::SymbolNotFound(target.to_string())
    })?;

    if !matches!(img.e_machine, EM_AARCH64 | EM_ARM) {
        return Err(ElfError::UnsupportedArch(img.arch_label.clone()));
    }

    let max_bytes = max_insns * 4;
    let byte_len = img.estimate_func_bytes(func.addr, func.size, max_bytes);
    let bytes = img
        .slice_at_va(func.addr, byte_len)
        .ok_or(ElfError::UnmappedAddress(func.addr))?;

    let (insns, cfg_blocks, mut pseudo_c, referenced_strings, called_symbols, jni_calls, truncated) =
        if img.e_machine == EM_AARCH64 {
            let mut decoded = Vec::new();
            let mut off = 0usize;
            let mut furthest_branch = func.addr;
            while off + 4 <= bytes.len() && decoded.len() < max_insns {
                let va = func.addr + off as u64;
                let word = read_u32(bytes, off).unwrap_or(0);
                let d = decode_arm64(va, word);
                if let Some(bt) = d.insn.branch_target
                    && !d.insn.is_call
                    && bt > furthest_branch
                    && bt < func.addr + max_bytes as u64
                {
                    furthest_branch = bt;
                }
                let is_ret = matches!(d.op, Arm64Op::Ret { .. });
                decoded.push(d);
                off += 4;
                // When function size was stripped (0), stop cleanly at RET past all forward branch targets
                if func.size == 0 && is_ret && va >= furthest_branch {
                    break;
                }
            }
            let truncated = off < bytes.len() && decoded.len() >= max_insns;
            let res = analyze_and_lift_arm64(
                &func.name,
                func.addr,
                decoded,
                |va| img.read_cstr_at_va(va, 2),
                |va| img.resolve_sym_at_va(va),
                |va| img.read_ptr_at_va(va),
            );
            (
                res.insns,
                res.cfg_blocks,
                res.pseudo_c,
                res.referenced_strings,
                res.called_symbols,
                res.jni_calls,
                truncated,
            )
        } else {
            let decoded = decode_arm32_stream(bytes, func.addr, func.is_thumb, max_insns);
            let truncated = decoded.len() >= max_insns;
            let res = analyze_and_lift_arm32(
                &func.name,
                func.addr,
                func.is_thumb,
                decoded,
                |va| img.read_cstr_at_va(va, 2),
                |va| img.resolve_sym_at_va(va),
                |va| img.read_u32_at_va(va),
            );
            (
                res.insns,
                res.cfg_blocks,
                res.pseudo_c,
                res.referenced_strings,
                res.called_symbols,
                res.jni_calls,
                truncated,
            )
        };

    let mut decompiler_backend = "fe-native-pseudo-c".to_string();
    if use_external_decompiler
        && let Some((backend, ext_c)) = try_external_pseudo_c(data, func.addr)
    {
        pseudo_c = ext_c;
        decompiler_backend = backend;
    }

    let asm_text = format_asm_listing(&func, &img.arch_label, &insns);
    let insn_count = insns.len();

    Ok(NativeFunctionDisasm {
        function: func,
        arch: img.arch_label,
        insn_count,
        truncated,
        insns,
        asm_text,
        pseudo_c,
        decompiler_backend,
        cfg_blocks,
        referenced_strings,
        called_symbols,
        jni_calls,
    })
}

fn resolve_target_function(img: &ElfImage<'_>, target: &str) -> Option<NativeFunctionSummary> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return img.functions.first().cloned();
    }
    // 1. Hex address (e.g. "0x12a0" or "sub_12a0")
    let hex_str = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .or_else(|| trimmed.strip_prefix("sub_"));
    if let Some(h) = hex_str
        && let Ok(raw_addr) = u64::from_str_radix(h, 16)
    {
        let is_thumb = img.e_machine == EM_ARM && (raw_addr & 1) != 0;
        let clean_addr = if img.e_machine == EM_ARM {
            raw_addr & !1
        } else {
            raw_addr
        };
        if let Some(f) = img.functions.iter().find(|f| f.addr == clean_addr) {
            return Some(f.clone());
        }
        if img.va_to_file_offset(clean_addr).is_some() {
            return Some(NativeFunctionSummary {
                name: format!("sub_{clean_addr:x}"),
                addr: clean_addr,
                size: 0,
                kind: "local".into(),
                is_thumb,
            });
        }
    }
    // 2. Exact symbol match
    if let Some(f) = img.functions.iter().find(|f| f.name == trimmed) {
        return Some(f.clone());
    }
    // 3. Case-insensitive substring match
    let q = trimmed.to_ascii_lowercase();
    img.functions
        .iter()
        .find(|f| f.name.to_ascii_lowercase().contains(&q))
        .cloned()
}

fn format_asm_listing(func: &NativeFunctionSummary, arch: &str, insns: &[NativeInsn]) -> String {
    let mut out = format!(
        "; {} @ 0x{:x} ({}, {} insns{})\n",
        func.name,
        func.addr,
        arch,
        insns.len(),
        if func.is_thumb { ", Thumb" } else { "" }
    );
    for insn in insns {
        let mut line = format!(
            "{:08x}:  {:11}  {:8} {}",
            insn.addr, insn.bytes_hex, insn.mnemonic, insn.operands
        );
        if let Some(ref c) = insn.comment {
            while line.len() < 54 {
                line.push(' ');
            }
            line.push_str(&format!("; {c}"));
        }
        out.push_str(&line);
        out.push('\n');
    }
    out
}

fn new_hidden_cmd(bin: &str) -> Command {
    #[allow(unused_mut)]
    let mut cmd = Command::new(bin);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

/// Checks if an optional external native decompiler (`rizin` or `r2`) is available in `PATH`.
/// Cached once per process lifetime via `OnceLock` to avoid repeated subprocess probing.
pub fn detect_external_decompiler() -> Option<String> {
    static CACHED: OnceLock<Option<String>> = OnceLock::new();
    CACHED
        .get_or_init(|| {
            for bin in ["rizin", "r2"] {
                if let Ok(out) = new_hidden_cmd(bin).arg("-v").output()
                    && out.status.success()
                {
                    return Some(bin.to_string());
                }
            }
            None
        })
        .clone()
}

struct TempFileGuard(std::path::PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Invokes `rizin` / `r2` (`pdg` via r2ghidra/rz-ghidra, falling back to `pdc`) on a temporary
/// `.so` copy if installed on the user's machine. Returns `None` cleanly if unavailable.
fn try_external_pseudo_c(data: &[u8], addr: u64) -> Option<(String, String)> {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let bin = detect_external_decompiler()?;
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = TempFileGuard(std::env::temp_dir().join(format!(
        "fe_native_{}_{}_{:x}.so",
        std::process::id(),
        seq,
        addr
    )));
    std::fs::write(&tmp.0, data).ok()?;

    let mut result = None;
    for (cmd_name, backend_label) in [("pdg", format!("{bin}-ghidra")), ("pdc", format!("{bin}-pdc"))]
    {
        let script = format!("af @ 0x{addr:x}; {cmd_name} @ 0x{addr:x}");
        if let Ok(out) = new_hidden_cmd(&bin)
            .args(["-q", "-e", "scr.color=0", "-c", &script])
            .arg(&tmp.0)
            .output()
            && out.status.success()
        {
            let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if text.len() >= 16 && !text.contains("Cannot find") && !text.contains("Unknown command")
            {
                result = Some((backend_label, text));
                break;
            }
        }
    }
    result
}
