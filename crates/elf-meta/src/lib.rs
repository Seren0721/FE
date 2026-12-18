//! Zero-disk-extraction streaming ELF32/ELF64 analyzer & pure-Rust machine-code disassembler
//! for Android `.so` libraries.
//!
//! Extracts ABI/architecture, hardening flags (PIE/NX/RELRO/Stack Canary), DT_NEEDED dependencies,
//! exported/imported symbols, static `Java_*` & dynamic `JNI_OnLoad`/`RegisterNatives` bindings,
//! printable strings, and performs pure-Rust AArch64 & ARMv7/Thumb disassembly, CFG extraction,
//! and Pseudo-C lifting.

pub mod arm32;
pub mod arm64;
pub mod crypto_scan;
pub mod disasm;
pub mod jni_table;
mod parser;
pub mod script_export;

pub use arm64::{NativeCfgBlock, NativeInsn};
pub use crypto_scan::CryptoConstantHit;
pub use disasm::{
    DynamicJniBinding, NativeFunctionDisasm, NativeFunctionSummary, NativeFunctionsReport,
    analyze_native_functions, detect_external_decompiler, disassemble_native_function,
};
pub use script_export::{generate_ghidra_python_script, generate_ida_python_script};

use parser::{
    PT_DYNAMIC, PT_GNU_RELRO, PT_GNU_STACK, ParsedElfCore, read_cstr, read_u32, read_u64,
};
use serde::Serialize;
use thiserror::Error;

const PF_X: u32 = 0x1;

const DT_NULL: u64 = 0;
const DT_NEEDED: u64 = 1;
const DT_SONAME: u64 = 14;
const DT_BIND_NOW: u64 = 24;
const DT_FLAGS: u64 = 30;
const DT_FLAGS_1: u64 = 0x6fff_fffb;
const DF_BIND_NOW: u64 = 0x8;
const DF_1_NOW: u64 = 0x1;

#[derive(Debug, Error)]
pub enum ElfError {
    #[error("buffer too small ({0} bytes) for ELF header")]
    Truncated(usize),
    #[error("invalid ELF magic")]
    InvalidMagic,
    #[error("unsupported ELF class {0} (expected 32 or 64-bit)")]
    UnsupportedClass(u8),
    #[error("unsupported big-endian ELF (Android targets are little-endian)")]
    UnsupportedEndian,
    #[error("native symbol or address not found: {0}")]
    SymbolNotFound(String),
    #[error("disassembly not yet supported for architecture: {0}")]
    UnsupportedArch(String),
    #[error("virtual address 0x{0:x} is not mapped in any ELF segment")]
    UnmappedAddress(u64),
}

#[derive(Debug, Clone, Serialize)]
pub struct ElfHardening {
    pub pie: bool,
    pub nx: Option<bool>,
    pub relro: String,
    pub stack_canary: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ElfSymbol {
    pub name: String,
    pub value: u64,
    pub size: u64,
    pub is_exported: bool,
    pub is_function: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct JniBinding {
    pub symbol: String,
    pub class_name: String,
    pub method_name: String,
    pub canonical_class_id: String,
    pub overload_suffix: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ElfStringHit {
    pub offset: u64,
    pub section: String,
    pub encoding: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ElfMetadata {
    pub bits: u8,
    pub machine: String,
    pub elf_type: String,
    pub soname: Option<String>,
    pub needed_libs: Vec<String>,
    pub has_jni_onload: bool,
    pub hardening: ElfHardening,
    pub jni_bindings: Vec<JniBinding>,
    pub exported_symbols: Vec<ElfSymbol>,
    pub imported_symbols: Vec<ElfSymbol>,
    pub section_names: Vec<String>,
    #[serde(default)]
    pub crypto_constants: Vec<CryptoConstantHit>,
}

pub fn parse_elf(data: &[u8]) -> Result<ElfMetadata, ElfError> {
    let core = ParsedElfCore::parse(data)?;
    let crypto_constants = crypto_scan::scan_elf_crypto_constants(data, &core);
    let is_64 = core.is_64;

    // 1. Extract hardening flags + PT_DYNAMIC slice from program headers
    let mut has_relro = false;
    let mut nx: Option<bool> = None;
    let mut dyn_slice: Option<&[u8]> = None;

    for ph in &core.program_headers {
        let p_offset = ph.p_offset as usize;
        let p_filesz = ph.p_filesz as usize;
        match ph.p_type {
            PT_GNU_RELRO => has_relro = true,
            PT_GNU_STACK => nx = Some((ph.p_flags & PF_X) == 0),
            PT_DYNAMIC if p_offset.saturating_add(p_filesz) <= data.len() => {
                dyn_slice = Some(&data[p_offset..p_offset + p_filesz]);
            }
            _ => {}
        }
    }

    // 2. Parse DT_NEEDED, DT_SONAME, and BIND_NOW via PT_DYNAMIC + .dynstr
    let dynstr = core.sections.iter().find(|s| s.name == ".dynstr").and_then(|s| {
        let start = s.sh_offset as usize;
        data.get(start..start.saturating_add(s.sh_size as usize))
    });

    let mut needed_libs = Vec::new();
    let mut soname = None;
    let mut bind_now = false;

    if let Some(dslice) = dyn_slice {
        let stride = if is_64 { 16 } else { 8 };
        let mut pos = 0;
        while pos + stride <= dslice.len() {
            let (tag, val) = if is_64 {
                (
                    read_u64(dslice, pos).unwrap_or(0),
                    read_u64(dslice, pos + 8).unwrap_or(0),
                )
            } else {
                (
                    read_u32(dslice, pos).unwrap_or(0) as u64,
                    read_u32(dslice, pos + 4).unwrap_or(0) as u64,
                )
            };
            if tag == DT_NULL {
                break;
            }
            match tag {
                DT_NEEDED => {
                    if let Some(strtab) = dynstr {
                        let lib = read_cstr(strtab, val as usize);
                        if !lib.is_empty() && !needed_libs.contains(&lib) {
                            needed_libs.push(lib);
                        }
                    }
                }
                DT_SONAME => {
                    if let Some(strtab) = dynstr {
                        let name = read_cstr(strtab, val as usize);
                        if !name.is_empty() {
                            soname = Some(name);
                        }
                    }
                }
                DT_BIND_NOW => bind_now = true,
                DT_FLAGS if (val & DF_BIND_NOW) != 0 => bind_now = true,
                DT_FLAGS_1 if (val & DF_1_NOW) != 0 => bind_now = true,
                _ => {}
            }
            pos += stride;
        }
    }

    // 3. Classify parsed symbols into exports, imports, and static Java_* JNI bindings
    let mut exported_symbols = Vec::new();
    let mut imported_symbols = Vec::new();
    let mut jni_bindings = Vec::new();
    let mut has_jni_onload = false;
    let mut stack_canary = false;

    for sym in core.symbols {
        if sym.name.is_empty() {
            continue;
        }
        let is_function = sym.sym_type == 2; // STT_FUNC
        let is_defined = sym.st_shndx != 0;

        if sym.name == "__stack_chk_fail" || sym.name == "__stack_chk_guard" {
            stack_canary = true;
        }
        if sym.name == "JNI_OnLoad" && is_defined {
            has_jni_onload = true;
        }

        if is_defined && (sym.bind == 1 || sym.bind == 2) {
            if sym.name.starts_with("Java_")
                && !jni_bindings.iter().any(|j: &JniBinding| j.symbol == sym.name)
                && let Some(binding) = demangle_jni_symbol(&sym.name)
            {
                jni_bindings.push(binding);
            }
            if !exported_symbols
                .iter()
                .any(|s: &ElfSymbol| s.name == sym.name)
            {
                exported_symbols.push(ElfSymbol {
                    name: sym.name,
                    value: sym.st_value,
                    size: sym.st_size,
                    is_exported: true,
                    is_function,
                });
            }
        } else if !is_defined
            && (sym.bind == 1 || sym.bind == 2)
            && !imported_symbols
                .iter()
                .any(|s: &ElfSymbol| s.name == sym.name)
        {
            imported_symbols.push(ElfSymbol {
                name: sym.name,
                value: sym.st_value,
                size: sym.st_size,
                is_exported: false,
                is_function,
            });
        }
    }

    let relro = if has_relro && bind_now {
        "full".to_string()
    } else if has_relro {
        "partial".to_string()
    } else {
        "none".to_string()
    };

    let elf_type = match core.e_type {
        1 => "ET_REL",
        2 => "ET_EXEC",
        3 => "ET_DYN",
        _ => "UNKNOWN",
    }
    .to_string();

    Ok(ElfMetadata {
        bits: if is_64 { 64 } else { 32 },
        machine: core.machine_label,
        elf_type,
        soname,
        needed_libs,
        has_jni_onload,
        hardening: ElfHardening {
            pie: core.e_type == 3,
            nx,
            relro,
            stack_canary,
        },
        jni_bindings,
        exported_symbols,
        imported_symbols,
        section_names: core
            .sections
            .into_iter()
            .map(|s| s.name)
            .filter(|n| !n.is_empty())
            .collect(),
        crypto_constants,
    })
}

/// Extracts printable ASCII/UTF-8 strings from `.rodata` / `.data` (or full binary fallback)
/// without writing `.so` bytes to disk.
pub fn extract_elf_strings(data: &[u8], min_len: usize, limit: usize) -> Vec<ElfStringHit> {
    let min_len = min_len.max(4);
    let limit = limit.clamp(1, 10_000);
    let mut hits = Vec::new();

    // Scan printable ASCII runs directly across the mapped slice.
    let mut start: Option<usize> = None;
    for (i, &b) in data.iter().enumerate() {
        let printable = (0x20..=0x7e).contains(&b);
        if printable {
            if start.is_none() {
                start = Some(i);
            }
        } else if let Some(s) = start.take()
            && i - s >= min_len
        {
            let val = String::from_utf8_lossy(&data[s..i]).into_owned();
            hits.push(ElfStringHit {
                offset: s as u64,
                section: "raw".into(),
                encoding: "ascii".into(),
                value: val,
            });
            if hits.len() >= limit {
                return hits;
            }
        }
    }
    if let Some(s) = start
        && data.len() - s >= min_len
        && hits.len() < limit
    {
        hits.push(ElfStringHit {
            offset: s as u64,
            section: "raw".into(),
            encoding: "ascii".into(),
            value: String::from_utf8_lossy(&data[s..]).into_owned(),
        });
    }
    hits
}

/// Demangles a JNI static native export (`Java_com_example_Foo_bar__Ljava_lang_String_2`)
/// into Java class name, method name, and canonical class ID.
pub fn demangle_jni_symbol(symbol: &str) -> Option<JniBinding> {
    let rest = symbol.strip_prefix("Java_")?;
    let (main_part, overload_suffix) = match rest.split_once("__") {
        Some((m, ov)) => (m, Some(unescape_jni(ov))),
        None => (rest, None),
    };

    // Split on unescaped `_` (preserving `_1`, `_2`, `_3`, `_0xxxx` JNI escapes).
    let mut parts: Vec<String> = Vec::new();
    let mut cur = String::new();
    let bytes = main_part.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'_' {
            match bytes.get(i + 1) {
                Some(b'1') => {
                    cur.push('_');
                    i += 2;
                    continue;
                }
                Some(b'2') => {
                    cur.push(';');
                    i += 2;
                    continue;
                }
                Some(b'3') => {
                    cur.push('[');
                    i += 2;
                    continue;
                }
                Some(b'0') if i + 6 <= bytes.len() => {
                    if let Ok(hex) = std::str::from_utf8(&bytes[i + 2..i + 6])
                        && let Ok(code) = u32::from_str_radix(hex, 16)
                        && let Some(ch) = char::from_u32(code)
                    {
                        cur.push(ch);
                        i += 6;
                        continue;
                    }
                }
                _ => {
                    parts.push(std::mem::take(&mut cur));
                    i += 1;
                    continue;
                }
            }
        }
        cur.push(bytes[i] as char);
        i += 1;
    }
    parts.push(cur);

    if parts.len() < 2 {
        return None;
    }
    let method_name = parts.pop()?;
    let class_name = parts.join(".");
    let canonical_class_id = format!("class:{class_name}");
    Some(JniBinding {
        symbol: symbol.to_string(),
        class_name,
        method_name,
        canonical_class_id,
        overload_suffix,
    })
}

fn unescape_jni(s: &str) -> String {
    s.replace("_1", "_").replace("_2", ";").replace("_3", "[")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_synthetic_arm64_elf_jni_and_hardening() {
        let so = fe_fixtures::sample_arm64_so();
        let meta = parse_elf(&so).expect("parse synthetic ELF64");
        assert_eq!(meta.bits, 64);
        assert!(meta.machine.contains("arm64-v8a"));
        assert!(meta.has_jni_onload);
        assert!(meta.hardening.pie);
        assert_eq!(meta.hardening.nx, Some(true));
        assert_eq!(meta.hardening.relro, "full");
        assert!(meta.hardening.stack_canary);
        assert_eq!(meta.soname.as_deref(), Some("libdemo.so"));
        assert!(meta.needed_libs.contains(&"libc.so".to_string()));
        assert_eq!(meta.jni_bindings.len(), 1);
        assert_eq!(
            meta.jni_bindings[0].class_name,
            "com.fe.demo.ui.MainActivity"
        );
        assert_eq!(meta.jni_bindings[0].method_name, "nativeSign");

        let strs = extract_elf_strings(&so, 6, 100);
        assert!(strs.iter().any(|s| s.value.contains("FE_NATIVE_BANNER")));
    }

    #[test]
    fn demangles_escaped_jni_names() {
        let b = demangle_jni_symbol("Java_com_my_1app_Crypto_sign_1v2__Ljava_lang_String_2")
            .expect("demangle");
        assert_eq!(b.class_name, "com.my_app.Crypto");
        assert_eq!(b.method_name, "sign_v2");
        assert_eq!(b.overload_suffix.as_deref(), Some("Ljava_lang_String;"));
    }

    /// Synthesizes an ELF64 AArch64 `.so` with real executable AArch64 instructions,
    /// `.plt` stub, `.rela.plt` / `.rela.dyn` (`R_AARCH64_RELATIVE`), `.rodata` strings,
    /// `Java_com_fe_demo_Crypto_decrypt`, `JNI_OnLoad` (`FindClass` + `RegisterNatives`),
    /// and a stripped dynamic-JNI target function at `0x1100`.
    fn build_disasm_test_arm64_so() -> Vec<u8> {
        let mut buf = vec![0u8; 0x4000];

        // Helpers to write little-endian integers
        let put_u16 = |b: &mut [u8], off: usize, v: u16| b[off..off + 2].copy_from_slice(&v.to_le_bytes());
        let put_u32 = |b: &mut [u8], off: usize, v: u32| b[off..off + 4].copy_from_slice(&v.to_le_bytes());
        let put_u64 = |b: &mut [u8], off: usize, v: u64| b[off..off + 8].copy_from_slice(&v.to_le_bytes());

        // Memory layout (1:1 VA == file offset via single PT_LOAD at 0..0x4000):
        //   0x0000: ELF64 header (64 bytes)
        //   0x0040: Program header (1 x PT_LOAD, 56 bytes)
        //   0x1000: .text
        //     0x1000: Java_com_fe_demo_Crypto_decrypt (48 bytes)
        //     0x1040: JNI_OnLoad (52 bytes)
        //     0x1100: stripped dynamic JNI target (16 bytes)
        //   0x1200: .plt (16 bytes: strlen@plt -> GOT 0x3000)
        //   0x2000: .rodata
        //     0x2000: "SECRET_AES_KEY\0"
        //     0x2020: "com/fe/demo/NativeBridge\0"
        //     0x2040: "checkLicense\0"
        //     0x2060: "(Ljava/lang/String;)Z\0"
        //   0x3000: .got.plt (strlen slot @ 0x3000)
        //   0x3080: .data.rel.ro (gMethods[1] @ 0x3080, populated via R_AARCH64_RELATIVE!)
        //   0x3100: .dynstr
        //   0x3200: .dynsym
        //   0x3300: .rela.plt (1 entry)
        //   0x3340: .rela.dyn (3 R_AARCH64_RELATIVE entries for gMethods[0])
        //   0x3400: .shstrtab
        //   0x3500: Section Headers (10 sections)

        // ELF64 Header
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // 64-bit
        buf[5] = 1; // LE
        buf[6] = 1;
        put_u16(&mut buf, 16, 3); // ET_DYN
        put_u16(&mut buf, 18, 183); // EM_AARCH64
        put_u32(&mut buf, 20, 1);
        put_u64(&mut buf, 32, 0x40); // e_phoff
        put_u64(&mut buf, 40, 0x3500); // e_shoff
        put_u16(&mut buf, 52, 64); // e_ehsize
        put_u16(&mut buf, 54, 56); // e_phentsize
        put_u16(&mut buf, 56, 1); // e_phnum
        put_u16(&mut buf, 58, 64); // e_shentsize
        put_u16(&mut buf, 60, 10); // e_shnum
        put_u16(&mut buf, 62, 9); // e_shstrndx

        // PT_LOAD covering 0x0000..0x4000
        put_u32(&mut buf, 0x40, 1); // PT_LOAD
        put_u32(&mut buf, 0x44, 7); // R|W|X
        put_u64(&mut buf, 0x48, 0);
        put_u64(&mut buf, 0x50, 0);
        put_u64(&mut buf, 0x58, 0);
        put_u64(&mut buf, 0x60, 0x4000);
        put_u64(&mut buf, 0x68, 0x4000);
        put_u64(&mut buf, 0x70, 0x1000);

        // .rodata strings
        buf[0x2000..0x200f].copy_from_slice(b"SECRET_AES_KEY\0");
        buf[0x2020..0x2039].copy_from_slice(b"com/fe/demo/NativeBridge\0");
        buf[0x2040..0x204d].copy_from_slice(b"checkLicense\0");
        buf[0x2060..0x2076].copy_from_slice(b"(Ljava/lang/String;)Z\0");

        // .text @ 0x1000: Java_com_fe_demo_Crypto_decrypt
        //   0x1000: ldr x8, [x0]            ; 0xf9400008  (*env)
        //   0x1004: ldr x8, [x8, #0x548]    ; 0xf942a508  (JNIEnv->GetStringUTFChars, slot 169 = 0x548)
        //   0x1008: mov x1, x2              ; 0xaa0203e1
        //   0x100c: blr x8                  ; 0xd63f0100
        //   0x1010: adrp x0, 0x2000         ; page diff = +1 => 0x90000000 | (1<<29) = 0xb0000000
        //   0x1014: add x0, x0, #0x0        ; 0x91000000  ("SECRET_AES_KEY")
        //   0x1018: bl 0x1200               ; offset = +0x1e8 => imm26 = 0x7a => 0x9400007a (strlen@plt)
        //   0x101c: cmp x0, #0              ; 0xf100001f
        //   0x1020: b.eq 0x102c             ; offset = +0xc => imm19 = 3 => 0x54000060
        //   0x1024: mov x0, #1              ; 0xd2800020
        //   0x1028: ret                     ; 0xd65f03c0
        //   0x102c: mov x0, #0              ; 0xd2800000
        //   0x1030: ret                     ; 0xd65f03c0
        let dec_insns: [u32; 13] = [
            0xf940_0008,
            0xf942_a508,
            0xaa02_03e1,
            0xd63f_0100,
            0xb000_0000,
            0x9100_0000,
            0x9400_007a,
            0xf100_001f,
            0x5400_0060,
            0xd280_0020,
            0xd65f_03c0,
            0xd280_0000,
            0xd65f_03c0,
        ];
        for (i, w) in dec_insns.iter().enumerate() {
            put_u32(&mut buf, 0x1000 + i * 4, *w);
        }

        // .text @ 0x1040: JNI_OnLoad
        //   0x1040: mov x19, x0             ; 0xaa0003f3 (save env/vm)
        //   0x1044: adrp x1, 0x2000         ; page diff = +1 => 0xb0000001
        //   0x1048: add x1, x1, #0x20       ; 0x91008021 ("com/fe/demo/NativeBridge")
        //   0x104c: ldr x8, [x19, #0x30]    ; 0xf9401a68 (FindClass slot 6 = 0x30)
        //   0x1050: blr x8                  ; 0xd63f0100 -> x0 = jclass
        //   0x1054: mov x1, x0              ; 0xaa0003e1
        //   0x1058: adrp x2, 0x3000         ; page diff = +2 => immhi=0, immlo=2 => 0xd0000002
        //   0x105c: add x2, x2, #0x80       ; 0x91020042 (gMethods @ 0x3080)
        //   0x1060: mov w3, #1              ; 0x52800023 (count = 1)
        //   0x1064: ldr x8, [x19, #0x6b8]   ; imm12 = 0x6b8/8 = 215 = 0xd7 => 0xf9435e68 (RegisterNatives)
        //   0x1068: blr x8                  ; 0xd63f0100
        //   0x106c: mov w0, #0x10006        ; 0x528000c0 (low bits)
        //   0x1070: ret                     ; 0xd65f03c0
        let onload_insns: [u32; 13] = [
            0xaa00_03f3,
            0xb000_0001,
            0x9100_8021,
            0xf940_1a68,
            0xd63f_0100,
            0xaa00_03e1,
            0xd000_0002,
            0x9102_0042,
            0x5280_0023,
            0xf943_5e68,
            0xd63f_0100,
            0x5280_00c0,
            0xd65f_03c0,
        ];
        for (i, w) in onload_insns.iter().enumerate() {
            put_u32(&mut buf, 0x1040 + i * 4, *w);
        }

        // .text @ 0x1100: stripped dynamic JNI target (`checkLicense`)
        //   0x1100: mov w0, #1              ; 0x52800020
        //   0x1104: ret                     ; 0xd65f03c0
        put_u32(&mut buf, 0x1100, 0x5280_0020);
        put_u32(&mut buf, 0x1104, 0xd65f_03c0);

        // .plt @ 0x1200: strlen@plt
        //   0x1200: adrp x16, 0x3000        ; page diff = +2 => 0xd0000010
        //   0x1204: ldr x17, [x16, #0]      ; 0xf9400211
        //   0x1208: br x17                  ; 0xd61f0220
        put_u32(&mut buf, 0x1200, 0xd000_0010);
        put_u32(&mut buf, 0x1204, 0xf940_0211);
        put_u32(&mut buf, 0x1208, 0xd61f_0220);

        // .dynstr @ 0x3100
        let dynstr = b"\0Java_com_fe_demo_Crypto_decrypt\0JNI_OnLoad\0strlen\0";
        buf[0x3100..0x3100 + dynstr.len()].copy_from_slice(dynstr);

        // .dynsym @ 0x3200 (4 entries x 24 bytes: NULL, Java_..., JNI_OnLoad, strlen)
        // Entry 1: Java_com_fe_demo_Crypto_decrypt @ 0x1000, size 52
        put_u32(&mut buf, 0x3200 + 24, 1);
        buf[0x3200 + 24 + 4] = (1 << 4) | 2; // STB_GLOBAL | STT_FUNC
        put_u16(&mut buf, 0x3200 + 24 + 6, 1); // .text
        put_u64(&mut buf, 0x3200 + 24 + 8, 0x1000);
        put_u64(&mut buf, 0x3200 + 24 + 16, 52);
        // Entry 2: JNI_OnLoad @ 0x1040, size 52
        put_u32(&mut buf, 0x3200 + 48, 33);
        buf[0x3200 + 48 + 4] = (1 << 4) | 2;
        put_u16(&mut buf, 0x3200 + 48 + 6, 1);
        put_u64(&mut buf, 0x3200 + 48 + 8, 0x1040);
        put_u64(&mut buf, 0x3200 + 48 + 16, 52);
        // Entry 3: strlen (UND)
        put_u32(&mut buf, 0x3200 + 72, 44);
        buf[0x3200 + 72 + 4] = (1 << 4) | 2;
        put_u16(&mut buf, 0x3200 + 72 + 6, 0);

        // .rela.plt @ 0x3300: GOT 0x3000 -> sym 3 (strlen), R_AARCH64_JUMP_SLOT (1026)
        put_u64(&mut buf, 0x3300, 0x3000);
        put_u64(&mut buf, 0x3308, (3u64 << 32) | 1026);
        put_u64(&mut buf, 0x3310, 0);

        // .rela.dyn @ 0x3340: 3 R_AARCH64_RELATIVE (1027) entries populating gMethods @ 0x3080
        //   0x3080 -> 0x2040 ("checkLicense")
        //   0x3088 -> 0x2060 ("(Ljava/lang/String;)Z")
        //   0x3090 -> 0x1100 (stripped fn)
        for (i, (off, addend)) in [(0x3080u64, 0x2040u64), (0x3088, 0x2060), (0x3090, 0x1100)]
            .iter()
            .enumerate()
        {
            let base = 0x3340 + i * 24;
            put_u64(&mut buf, base, *off);
            put_u64(&mut buf, base + 8, 1027);
            put_u64(&mut buf, base + 16, *addend);
        }

        // .shstrtab @ 0x3400
        let shstrtab = b"\0.text\0.plt\0.rodata\0.data.rel.ro\0.dynstr\0.dynsym\0.rela.plt\0.rela.dyn\0.shstrtab\0";
        buf[0x3400..0x3400 + shstrtab.len()].copy_from_slice(shstrtab);

        // Section headers @ 0x3500 (10 x 64 bytes)
        let write_sh = |b: &mut [u8],
                        idx: usize,
                        name_off: u32,
                        sh_type: u32,
                        flags: u64,
                        addr: u64,
                        off: u64,
                        size: u64,
                        link: u32,
                        entsize: u64| {
            let p = 0x3500 + idx * 64;
            put_u32(b, p, name_off);
            put_u32(b, p + 4, sh_type);
            put_u64(b, p + 8, flags);
            put_u64(b, p + 16, addr);
            put_u64(b, p + 24, off);
            put_u64(b, p + 32, size);
            put_u32(b, p + 40, link);
            put_u64(b, p + 56, entsize);
        };
        write_sh(&mut buf, 1, 1, 1, 0x6, 0x1000, 0x1000, 0x180, 0, 0); // .text
        write_sh(&mut buf, 2, 7, 1, 0x6, 0x1200, 0x1200, 0x20, 0, 0); // .plt
        write_sh(&mut buf, 3, 12, 1, 0x2, 0x2000, 0x2000, 0x100, 0, 0); // .rodata
        write_sh(&mut buf, 4, 20, 1, 0x3, 0x3000, 0x3000, 0x100, 0, 0); // .data.rel.ro
        write_sh(&mut buf, 5, 33, 3, 0x2, 0x3100, 0x3100, dynstr.len() as u64, 0, 0); // .dynstr
        write_sh(&mut buf, 6, 41, 11, 0x2, 0x3200, 0x3200, 96, 5, 24); // .dynsym
        write_sh(&mut buf, 7, 49, 4, 0x2, 0x3300, 0x3300, 24, 6, 24); // .rela.plt
        write_sh(&mut buf, 8, 59, 4, 0x2, 0x3340, 0x3340, 72, 6, 24); // .rela.dyn
        write_sh(&mut buf, 9, 69, 3, 0x0, 0, 0x3400, shstrtab.len() as u64, 0, 0); // .shstrtab

        buf
    }

    #[test]
    fn disassembles_arm64_jni_plt_strings_cfg_and_register_natives() {
        let so = build_disasm_test_arm64_so();

        // 1. Discover functions + automatic JNI_OnLoad RegisterNatives extraction
        let report = analyze_native_functions(&so).expect("analyze_native_functions");
        assert_eq!(report.bits, 64);
        assert!(report.supported_disasm);
        assert_eq!(report.dynamic_jni_bindings.len(), 1);
        let dyn_jni = &report.dynamic_jni_bindings[0];
        assert_eq!(dyn_jni.class_name, "com.fe.demo.NativeBridge");
        assert_eq!(dyn_jni.method_name, "checkLicense");
        assert_eq!(dyn_jni.signature, "(Ljava/lang/String;)Z");
        assert_eq!(dyn_jni.fn_addr, 0x1100);
        // Stripped dynamic target should also be promoted into functions list
        assert!(
            report
                .functions
                .iter()
                .any(|f| f.addr == 0x1100 && f.kind == "jni_dynamic")
        );

        // 2. Disassemble Java_com_fe_demo_Crypto_decrypt
        let dis = disassemble_native_function(&so, "Java_com_fe_demo_Crypto_decrypt", 256, false)
            .expect("disassemble static JNI");
        assert_eq!(dis.insn_count, 13);
        assert_eq!(dis.decompiler_backend, "fe-native-pseudo-c");
        assert!(dis.referenced_strings.contains(&"SECRET_AES_KEY".to_string()));
        assert!(dis.called_symbols.contains(&"strlen@plt".to_string()));
        assert!(dis.jni_calls.contains(&"JNIEnv->GetStringUTFChars".to_string()));
        assert!(dis.cfg_blocks.len() >= 3, "cmp + b.eq should split CFG into >=3 blocks");
        assert!(dis.asm_text.contains("; \"SECRET_AES_KEY\""));
        assert!(dis.asm_text.contains("; JNIEnv->GetStringUTFChars"));
        assert!(dis.asm_text.contains("; strlen@plt"));
        assert!(dis.pseudo_c.contains("(*env)->GetStringUTFChars(env,"));
        assert!(dis.pseudo_c.contains("strlen(\"SECRET_AES_KEY\""));

        // 3. Disassemble stripped dynamic JNI function by recovered address
        let dyn_dis = disassemble_native_function(&so, "0x1100", 64, false)
            .expect("disassemble stripped dynamic JNI");
        assert_eq!(dyn_dis.insn_count, 2);
        assert!(dyn_dis.pseudo_c.contains("return 1;"));
    }

    #[test]
    fn decodes_arm32_thumb_instructions() {
        // Thumb-16:
        //   0xb510: push {r4, lr}
        //   0x202a: movs r0, #0x2a
        //   0xbd10: pop {r4, pc}
        let code: [u8; 6] = [0x10, 0xb5, 0x2a, 0x20, 0x10, 0xbd];
        let decoded = arm32::decode_arm32_stream(&code, 0x1000, true, 16);
        assert_eq!(decoded.len(), 3);
        assert_eq!(decoded[0].insn.mnemonic, "push");
        assert_eq!(decoded[1].insn.mnemonic, "movs");
        assert_eq!(decoded[2].insn.mnemonic, "pop");
        assert!(decoded[2].insn.is_terminator);
    }

    #[test]
    fn arm64_pseudo_c_isolates_cfg_branches_and_renders_negative_offsets() {
        // Synthetic function at 0x1000:
        //   0x1000: cbz x0, 0x1010            ; 0xb4000080 (branch to else block)
        //   0x1004: mov x1, #0x42             ; 0xd2800841 (only in then-branch!)
        //   0x1008: ldur x2, [x29, #-0x18]    ; imm9 = -24 = 0x1e8 => 0xf85e83a2
        //   0x100c: b 0x1018                  ; 0x14000003
        //   0x1010: ldur x0, [x1, #-8]        ; imm9 = -8 = 0x1f8 => 0xf85f8020 (must NOT see 0x42!)
        //   0x1014: ldr x3, [sp, #0x18]       ; imm12 = 3 => 0xf9400fe3 (must be sp_18, not fp_neg_18)
        //   0x1018: ret                       ; 0xd65f03c0
        let words: [u32; 7] = [
            0xb400_0080,
            0xd280_0841,
            0xf85e_83a2,
            0x1400_0003,
            0xf85f_8020,
            0xf940_0fe3,
            0xd65f_03c0,
        ];
        let decoded: Vec<_> = words
            .iter()
            .enumerate()
            .map(|(i, &w)| arm64::decode_arm64(0x1000 + (i as u64) * 4, w))
            .collect();
        let res = arm64::analyze_and_lift_arm64(
            "test_cfg_neg_off",
            0x1000,
            decoded,
            |_| None,
            |_| None,
            |_| None,
        );
        // 1. Negative offsets rendered with `- 0x8` and distinct `fp_neg_18` vs `sp_18`
        assert!(
            res.pseudo_c.contains("fp_neg_18"),
            "expected fp_neg_18 in:\n{}",
            res.pseudo_c
        );
        assert!(
            res.pseudo_c.contains("sp_18"),
            "expected sp_18 in:\n{}",
            res.pseudo_c
        );
        assert!(
            res.pseudo_c.contains("x1 - 0x8"),
            "else block must use x1 (not leaked 0x42) with negative offset `- 0x8`:\n{}",
            res.pseudo_c
        );
        assert!(
            !res.pseudo_c.contains("0x42 - 0x8") && !res.pseudo_c.contains("0x42 + 0x8"),
            "constant 0x42 from then-branch leaked into else-branch:\n{}",
            res.pseudo_c
        );
    }
}
