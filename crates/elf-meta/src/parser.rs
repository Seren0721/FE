//! Shared zero-copy ELF32/ELF64 core parser used by both metadata/hardening inspection
//! (`lib.rs`) and native machine-code disassembly (`disasm.rs`).

use crate::ElfError;

pub(crate) const ELF_MAGIC: &[u8; 4] = b"\x7fELF";

pub(crate) const PT_LOAD: u32 = 1;
pub(crate) const PT_DYNAMIC: u32 = 2;
pub(crate) const PT_GNU_STACK: u32 = 0x6474_e551;
pub(crate) const PT_GNU_RELRO: u32 = 0x6474_e552;

pub(crate) const SHT_SYMTAB: u32 = 2;
pub(crate) const SHT_RELA: u32 = 4;
pub(crate) const SHT_REL: u32 = 9;
pub(crate) const SHT_DYNSYM: u32 = 11;

pub(crate) const EM_ARM: u16 = 40;
pub(crate) const EM_AARCH64: u16 = 183;

#[derive(Clone)]
pub(crate) struct ProgramHeader {
    pub p_type: u32,
    pub p_flags: u32,
    pub p_offset: u64,
    pub p_vaddr: u64,
    pub p_filesz: u64,
}

#[derive(Clone)]
pub(crate) struct SectionHeader {
    pub name: String,
    pub sh_type: u32,
    pub sh_flags: u64,
    pub sh_addr: u64,
    pub sh_offset: u64,
    pub sh_size: u64,
    pub sh_link: u32,
    pub sh_entsize: u64,
}

#[derive(Clone)]
pub(crate) struct RawSymbol {
    pub name: String,
    pub bind: u8,
    pub sym_type: u8,
    pub st_shndx: u16,
    pub st_value: u64,
    pub st_size: u64,
    pub is_dynsym: bool,
}

pub(crate) struct ParsedElfCore {
    pub is_64: bool,
    pub e_type: u16,
    pub e_machine: u16,
    pub machine_label: String,
    pub program_headers: Vec<ProgramHeader>,
    pub sections: Vec<SectionHeader>,
    pub symbols: Vec<RawSymbol>,
}

impl ParsedElfCore {
    pub(crate) fn parse(data: &[u8]) -> Result<Self, ElfError> {
        if data.len() < 52 {
            return Err(ElfError::Truncated(data.len()));
        }
        if &data[0..4] != ELF_MAGIC {
            return Err(ElfError::InvalidMagic);
        }
        if data[5] != 1 {
            return Err(ElfError::UnsupportedEndian);
        }
        let is_64 = match data[4] {
            1 => false,
            2 => true,
            other => return Err(ElfError::UnsupportedClass(other)),
        };
        if is_64 && data.len() < 64 {
            return Err(ElfError::Truncated(data.len()));
        }

        let e_type = read_u16(data, 16).unwrap_or(0);
        let e_machine = read_u16(data, 18).unwrap_or(0);
        let machine_label = match e_machine {
            3 => "x86",
            EM_ARM => "armeabi-v7a (ARM)",
            62 => "x86_64",
            EM_AARCH64 => "arm64-v8a (AArch64)",
            243 => "riscv64",
            _ => "unknown",
        }
        .to_string();

        let (e_phoff, e_shoff, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx) = if is_64 {
            (
                read_u64(data, 32).unwrap_or(0) as usize,
                read_u64(data, 40).unwrap_or(0) as usize,
                read_u16(data, 54).unwrap_or(0) as usize,
                read_u16(data, 56).unwrap_or(0) as usize,
                read_u16(data, 58).unwrap_or(0) as usize,
                read_u16(data, 60).unwrap_or(0) as usize,
                read_u16(data, 62).unwrap_or(0) as usize,
            )
        } else {
            (
                read_u32(data, 28).unwrap_or(0) as usize,
                read_u32(data, 32).unwrap_or(0) as usize,
                read_u16(data, 42).unwrap_or(0) as usize,
                read_u16(data, 44).unwrap_or(0) as usize,
                read_u16(data, 46).unwrap_or(0) as usize,
                read_u16(data, 48).unwrap_or(0) as usize,
                read_u16(data, 50).unwrap_or(0) as usize,
            )
        };

        // 1. Program Headers
        let mut program_headers = Vec::new();
        if e_phoff > 0 && e_phentsize >= 32 {
            for i in 0..e_phnum.min(256) {
                let off = e_phoff.saturating_add(i.saturating_mul(e_phentsize));
                if off.saturating_add(e_phentsize) > data.len() {
                    break;
                }
                let ph = if is_64 {
                    ProgramHeader {
                        p_type: read_u32(data, off).unwrap_or(0),
                        p_flags: read_u32(data, off + 4).unwrap_or(0),
                        p_offset: read_u64(data, off + 8).unwrap_or(0),
                        p_vaddr: read_u64(data, off + 16).unwrap_or(0),
                        p_filesz: read_u64(data, off + 32).unwrap_or(0),
                    }
                } else {
                    ProgramHeader {
                        p_type: read_u32(data, off).unwrap_or(0),
                        p_offset: read_u32(data, off + 4).unwrap_or(0) as u64,
                        p_vaddr: read_u32(data, off + 8).unwrap_or(0) as u64,
                        p_filesz: read_u32(data, off + 16).unwrap_or(0) as u64,
                        p_flags: read_u32(data, off + 24).unwrap_or(0),
                    }
                };
                program_headers.push(ph);
            }
        }

        // 2. Section Headers
        let mut raw_secs = Vec::new();
        if e_shoff > 0 && e_shentsize >= 40 {
            for i in 0..e_shnum.min(4096) {
                let off = e_shoff.saturating_add(i.saturating_mul(e_shentsize));
                if off.saturating_add(e_shentsize) > data.len() {
                    break;
                }
                let tup = if is_64 {
                    (
                        read_u32(data, off).unwrap_or(0),
                        read_u32(data, off + 4).unwrap_or(0),
                        read_u64(data, off + 8).unwrap_or(0),
                        read_u64(data, off + 16).unwrap_or(0),
                        read_u64(data, off + 24).unwrap_or(0),
                        read_u64(data, off + 32).unwrap_or(0),
                        read_u32(data, off + 40).unwrap_or(0),
                        read_u64(data, off + 56).unwrap_or(0),
                    )
                } else {
                    (
                        read_u32(data, off).unwrap_or(0),
                        read_u32(data, off + 4).unwrap_or(0),
                        read_u32(data, off + 8).unwrap_or(0) as u64,
                        read_u32(data, off + 12).unwrap_or(0) as u64,
                        read_u32(data, off + 16).unwrap_or(0) as u64,
                        read_u32(data, off + 20).unwrap_or(0) as u64,
                        read_u32(data, off + 24).unwrap_or(0),
                        read_u32(data, off + 36).unwrap_or(0) as u64,
                    )
                };
                raw_secs.push(tup);
            }
        }

        let shstrtab = raw_secs.get(e_shstrndx).and_then(|s| {
            let start = s.4 as usize;
            data.get(start..start.saturating_add(s.5 as usize))
        });

        let sections: Vec<SectionHeader> = raw_secs
            .into_iter()
            .map(
                |(name_off, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_entsize)| {
                    SectionHeader {
                        name: shstrtab
                            .map(|tab| read_cstr(tab, name_off as usize))
                            .unwrap_or_default(),
                        sh_type,
                        sh_flags,
                        sh_addr,
                        sh_offset,
                        sh_size,
                        sh_link,
                        sh_entsize,
                    }
                },
            )
            .collect();

        // 3. Symbols (.dynsym & .symtab)
        let mut symbols = Vec::new();
        for sec in &sections {
            if sec.sh_type != SHT_DYNSYM && sec.sh_type != SHT_SYMTAB {
                continue;
            }
            let Some(str_sec) = sections.get(sec.sh_link as usize) else {
                continue;
            };
            let Some(strtab) = data.get(
                str_sec.sh_offset as usize
                    ..(str_sec.sh_offset as usize).saturating_add(str_sec.sh_size as usize),
            ) else {
                continue;
            };
            let Some(sym_bytes) = data.get(
                sec.sh_offset as usize
                    ..(sec.sh_offset as usize).saturating_add(sec.sh_size as usize),
            ) else {
                continue;
            };
            let entsize = if sec.sh_entsize > 0 {
                sec.sh_entsize as usize
            } else if is_64 {
                24
            } else {
                16
            };
            if entsize < 16 {
                continue;
            }

            let is_dynsym = sec.sh_type == SHT_DYNSYM;
            let mut pos = 0usize;
            while pos + entsize <= sym_bytes.len() {
                let (st_name, st_info, st_shndx, st_value, st_size) = if is_64 {
                    (
                        read_u32(sym_bytes, pos).unwrap_or(0) as usize,
                        sym_bytes[pos + 4],
                        read_u16(sym_bytes, pos + 6).unwrap_or(0),
                        read_u64(sym_bytes, pos + 8).unwrap_or(0),
                        read_u64(sym_bytes, pos + 16).unwrap_or(0),
                    )
                } else {
                    (
                        read_u32(sym_bytes, pos).unwrap_or(0) as usize,
                        sym_bytes[pos + 12],
                        read_u16(sym_bytes, pos + 14).unwrap_or(0),
                        read_u32(sym_bytes, pos + 4).unwrap_or(0) as u64,
                        read_u32(sym_bytes, pos + 8).unwrap_or(0) as u64,
                    )
                };
                pos += entsize;

                symbols.push(RawSymbol {
                    name: read_cstr(strtab, st_name),
                    bind: st_info >> 4,
                    sym_type: st_info & 0x0f,
                    st_shndx,
                    st_value,
                    st_size,
                    is_dynsym,
                });
            }
        }

        Ok(Self {
            is_64,
            e_type,
            e_machine,
            machine_label,
            program_headers,
            sections,
            symbols,
        })
    }
}

pub(crate) fn read_cstr(tab: &[u8], off: usize) -> String {
    if off >= tab.len() {
        return String::new();
    }
    let slice = &tab[off..];
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).into_owned()
}

#[inline]
pub(crate) fn read_u16(data: &[u8], off: usize) -> Option<u16> {
    data.get(off..off + 2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
}

#[inline]
pub(crate) fn read_u32(data: &[u8], off: usize) -> Option<u32> {
    data.get(off..off + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

#[inline]
pub(crate) fn read_u64(data: &[u8], off: usize) -> Option<u64> {
    data.get(off..off + 8)
        .map(|b| u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
}
