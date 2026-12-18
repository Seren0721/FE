//! Zero-copy DEX (035–041) parser with MUTF-8 support and lazy class/method outline extraction.
//!
//! Opening a DEX file is O(1) — only the 112-byte header and table bounds are validated.
//! Class definitions and `class_data_item` / `code_item` headers are read strictly on demand.

mod annotations;
mod bytecode;
mod cfg;
mod micro_vm;
mod mutf8;
pub mod smali_asm;
mod xref;

use serde::Serialize;
use thiserror::Error;

pub use annotations::{
    ClassAnnotations, DecodedAnnotation, MethodDebugInfo, SecurityAnnotationHit,
};
pub use bytecode::{
    ArrayDataPayload, CatchHandler, DecodedInsn, MethodCode, RefKind, TryCatchBlock,
    decode_instruction_stream,
};
pub use cfg::{BasicBlock, ControlFlowGraph, ExceptionEdge};
pub use micro_vm::{DecryptedStringHit, VmValue, is_plausible_decrypted_string};
pub use mutf8::decode_mutf8;
pub use smali_asm::{
    AssembleOutput, SmaliAsmError, assemble_smali_to_dex, extract_smali_class_descriptors,
    strip_classes_from_dex,
};
pub use xref::{
    CallSiteFlow, DexSastScanResult, DexXRef, DirectDexXRefHit, FilteredRefHit,
    HardcodedCryptoSecret, LocalServerCandidate, MethodSastHit, MethodTaintSummary, SAN_HTML,
    SAN_PATH, SAN_SQL, SAN_URL, SslBypassCandidate, TaintSinkUse, TaintSourceHit,
    XBridgeMethodEntry, XRefKind,
};

const NO_INDEX: u32 = 0xffff_ffff;
const ENDIAN_CONSTANT: u32 = 0x1234_5678;

#[derive(Debug, Error)]
pub enum DexError {
    #[error("DEX buffer too small ({0} bytes; minimum header is 112 bytes)")]
    TruncatedHeader(usize),
    #[error("invalid DEX magic or unsupported version '{0}' (supported: 035–041)")]
    UnsupportedMagic(String),
    #[error("unsupported DEX endian tag 0x{0:08x}")]
    UnsupportedEndian(u32),
    #[error("invalid DEX header_size {0} (expected >= 112)")]
    InvalidHeaderSize(u32),
    #[error(
        "DEX table '{table}' out of bounds (offset={offset}, count={count}, file_size={file_size})"
    )]
    TableOutOfBounds {
        table: &'static str,
        offset: u32,
        count: u32,
        file_size: usize,
    },
    #[error("DEX index out of bounds in {table}: {index} >= {len}")]
    IndexOutOfBounds {
        table: &'static str,
        index: u32,
        len: u32,
    },
    #[error("malformed ULEB128 or truncated data at offset 0x{0:x}")]
    MalformedData(usize),
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DexAnomaly {
    pub location: String,
    pub offset: u64,
    pub kind: String,
    pub message: String,
    pub recovery: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DexIntegrityReport {
    pub version: String,
    pub file_size_declared: u32,
    pub actual_bytes: usize,
    pub header_size: u32,
    pub endian_tag: String,
    pub adler32_declared: String,
    pub adler32_computed: String,
    pub adler32_valid: bool,
    pub sha1_declared: String,
    pub sha1_computed: String,
    pub sha1_valid: bool,
    pub link_size: u32,
    pub map_off: u32,
    pub string_ids_size: u32,
    pub string_ids_off: u32,
    pub type_ids_size: u32,
    pub type_ids_off: u32,
    pub proto_ids_size: u32,
    pub proto_ids_off: u32,
    pub field_ids_size: u32,
    pub field_ids_off: u32,
    pub method_ids_size: u32,
    pub method_ids_off: u32,
    pub class_defs_size: u32,
    pub class_defs_off: u32,
    pub data_size: u32,
    pub data_off: u32,
    pub anomalies_count: usize,
    pub intact: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DexHeader {
    pub version: String,
    pub file_size: u32,
    pub header_size: u32,
    pub string_ids_size: u32,
    pub string_ids_off: u32,
    pub type_ids_size: u32,
    pub type_ids_off: u32,
    pub proto_ids_size: u32,
    pub proto_ids_off: u32,
    pub field_ids_size: u32,
    pub field_ids_off: u32,
    pub method_ids_size: u32,
    pub method_ids_off: u32,
    pub class_defs_size: u32,
    pub class_defs_off: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClassSummary {
    pub class_def_index: u32,
    pub canonical_id: String,
    pub descriptor: String,
    pub name: String,
    pub super_class: Option<String>,
    pub interfaces: Vec<String>,
    pub access_flags: Vec<String>,
    pub access_flags_raw: u32,
    pub interface_count: usize,
    pub source_file: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FieldOutline {
    pub canonical_id: String,
    pub name: String,
    pub field_type: String,
    pub descriptor: String,
    pub is_static: bool,
    pub access_flags: Vec<String>,
    pub access_flags_raw: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub initial_value: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MethodOutline {
    pub canonical_id: String,
    pub name: String,
    pub params: Vec<String>,
    pub return_type: String,
    pub is_direct: bool,
    pub is_native: bool,
    pub is_abstract: bool,
    pub access_flags: Vec<String>,
    pub access_flags_raw: u32,
    pub registers_size: Option<u16>,
    pub ins_size: Option<u16>,
    pub outs_size: Option<u16>,
    pub tries_size: Option<u16>,
    pub insns_size: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code_off: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClassOutline {
    #[serde(default)]
    pub class_def_idx: u32,
    pub canonical_id: String,
    pub descriptor: String,
    pub name: String,
    pub super_class: Option<String>,
    pub interfaces: Vec<String>,
    pub source_file: Option<String>,
    pub access_flags: Vec<String>,
    pub access_flags_raw: u32,
    pub fields: Vec<FieldOutline>,
    pub methods: Vec<MethodOutline>,
}

/// Zero-copy view over a DEX file slice.
pub struct DexFile<'a> {
    data: &'a [u8],
    header: DexHeader,
    anomalies: Vec<DexAnomaly>,
}

impl<'a> DexFile<'a> {
    pub fn parse(raw: &'a [u8]) -> Result<Self, DexError> {
        if raw.len() < 112 {
            return Err(DexError::TruncatedHeader(raw.len()));
        }
        if &raw[0..4] != b"dex\n" || raw[7] != 0 {
            let magic = String::from_utf8_lossy(&raw[0..8]).into_owned();
            return Err(DexError::UnsupportedMagic(magic));
        }
        let ver_bytes = &raw[4..7];
        let version = std::str::from_utf8(ver_bytes)
            .map_err(|_| DexError::UnsupportedMagic(String::from_utf8_lossy(&raw[0..8]).into()))?;
        if !matches!(
            version,
            "035" | "036" | "037" | "038" | "039" | "040" | "041"
        ) {
            return Err(DexError::UnsupportedMagic(version.to_string()));
        }

        let declared_checksum = read_u32(raw, 8).ok_or(DexError::TruncatedHeader(raw.len()))?;
        let file_size = read_u32(raw, 32).ok_or(DexError::TruncatedHeader(raw.len()))?;
        let header_size = read_u32(raw, 36).ok_or(DexError::TruncatedHeader(raw.len()))?;
        let endian_tag = read_u32(raw, 40).ok_or(DexError::TruncatedHeader(raw.len()))?;

        if header_size < 112 {
            return Err(DexError::InvalidHeaderSize(header_size));
        }
        if endian_tag != ENDIAN_CONSTANT {
            return Err(DexError::UnsupportedEndian(endian_tag));
        }

        let mut anomalies = Vec::new();
        let data = if (file_size as usize) > raw.len() {
            anomalies.push(DexAnomaly {
                location: "dex:header".into(),
                offset: 32,
                kind: "dex_file_size_exceeds_buffer".into(),
                message: format!(
                    "DEX header declares file_size={file_size}, buffer has {} bytes",
                    raw.len()
                ),
                recovery: "clamped view to actual buffer size".into(),
            });
            raw
        } else {
            if (file_size as usize) < raw.len() {
                anomalies.push(DexAnomaly {
                    location: "dex:header".into(),
                    offset: file_size as u64,
                    kind: "dex_trailing_bytes".into(),
                    message: format!(
                        "{} trailing bytes after declared DEX file_size",
                        raw.len() - file_size as usize
                    ),
                    recovery: "sliced DEX view to declared file_size".into(),
                });
            }
            &raw[..file_size as usize]
        };

        let computed_checksum = adler32(&data[12..]);
        if computed_checksum != declared_checksum {
            anomalies.push(DexAnomaly {
                location: "dex:header".into(),
                offset: 8,
                kind: "dex_checksum_mismatch".into(),
                message: format!(
                    "DEX Adler-32 checksum mismatch (declared=0x{declared_checksum:08x}, computed=0x{computed_checksum:08x})"
                ),
                recovery: "continued parsing despite checksum mismatch".into(),
            });
        }

        let header = DexHeader {
            version: version.to_string(),
            file_size,
            header_size,
            string_ids_size: read_u32(data, 56).ok_or(DexError::TruncatedHeader(data.len()))?,
            string_ids_off: read_u32(data, 60).ok_or(DexError::TruncatedHeader(data.len()))?,
            type_ids_size: read_u32(data, 64).ok_or(DexError::TruncatedHeader(data.len()))?,
            type_ids_off: read_u32(data, 68).ok_or(DexError::TruncatedHeader(data.len()))?,
            proto_ids_size: read_u32(data, 72).ok_or(DexError::TruncatedHeader(data.len()))?,
            proto_ids_off: read_u32(data, 76).ok_or(DexError::TruncatedHeader(data.len()))?,
            field_ids_size: read_u32(data, 80).ok_or(DexError::TruncatedHeader(data.len()))?,
            field_ids_off: read_u32(data, 84).ok_or(DexError::TruncatedHeader(data.len()))?,
            method_ids_size: read_u32(data, 88).ok_or(DexError::TruncatedHeader(data.len()))?,
            method_ids_off: read_u32(data, 92).ok_or(DexError::TruncatedHeader(data.len()))?,
            class_defs_size: read_u32(data, 96).ok_or(DexError::TruncatedHeader(data.len()))?,
            class_defs_off: read_u32(data, 100).ok_or(DexError::TruncatedHeader(data.len()))?,
        };

        validate_table(
            data.len(),
            "string_ids",
            header.string_ids_off,
            header.string_ids_size,
            4,
        )?;
        validate_table(
            data.len(),
            "type_ids",
            header.type_ids_off,
            header.type_ids_size,
            4,
        )?;
        validate_table(
            data.len(),
            "proto_ids",
            header.proto_ids_off,
            header.proto_ids_size,
            12,
        )?;
        validate_table(
            data.len(),
            "field_ids",
            header.field_ids_off,
            header.field_ids_size,
            8,
        )?;
        validate_table(
            data.len(),
            "method_ids",
            header.method_ids_off,
            header.method_ids_size,
            8,
        )?;
        validate_table(
            data.len(),
            "class_defs",
            header.class_defs_off,
            header.class_defs_size,
            32,
        )?;

        Ok(Self {
            data,
            header,
            anomalies,
        })
    }

    pub fn header(&self) -> &DexHeader {
        &self.header
    }

    pub fn raw_bytes(&self) -> &'a [u8] {
        self.data
    }

    /// Iterates every defined method with bytecode in the DEX, returning
    /// `(class_type_idx, method_idx, code_off)` without allocating strings or outlines.
    pub fn iter_method_code_offs(&self) -> Vec<(u32, u32, u32)> {
        let mut out = Vec::new();
        let base = self.header.class_defs_off as usize;
        for cidx in 0..self.header.class_defs_size {
            let off = base + (cidx as usize) * 32;
            let Some(class_type_idx) = read_u32(self.data, off) else {
                continue;
            };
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
                    if code_off != 0 {
                        out.push((class_type_idx, midx, code_off));
                    }
                }
            }
        }
        out
    }

    pub fn anomalies(&self) -> &[DexAnomaly] {
        &self.anomalies
    }

    /// Produces a full `dexdump -f`-grade DEX header dump and verifies both the Adler32 checksum
    /// (bytes 12..EOF) and SHA-1 signature (bytes 32..EOF) to validate dumped/unpacked DEX integrity.
    pub fn integrity_report(&self) -> DexIntegrityReport {
        let declared_adler = read_u32(self.data, 8).unwrap_or(0);
        let computed_adler = if self.data.len() > 12 {
            adler32(&self.data[12..])
        } else {
            0
        };
        let adler32_valid = declared_adler == computed_adler;

        let sha1_declared = if self.data.len() >= 32 {
            bytes_to_hex_lower(&self.data[12..32])
        } else {
            String::new()
        };
        let sha1_computed = if self.data.len() > 32 {
            sha1_hex(&self.data[32..])
        } else {
            String::new()
        };
        let sha1_valid = !sha1_declared.is_empty() && sha1_declared == sha1_computed;

        let link_size = read_u32(self.data, 44).unwrap_or(0);
        let map_off = read_u32(self.data, 52).unwrap_or(0);
        let data_size = read_u32(self.data, 104).unwrap_or(0);
        let data_off = read_u32(self.data, 108).unwrap_or(0);
        let endian_tag = read_u32(self.data, 40).unwrap_or(0);
        let intact = adler32_valid
            && sha1_valid
            && self.header.file_size as usize == self.data.len()
            && self.anomalies.is_empty();

        DexIntegrityReport {
            version: self.header.version.clone(),
            file_size_declared: self.header.file_size,
            actual_bytes: self.data.len(),
            header_size: self.header.header_size,
            endian_tag: format!("0x{endian_tag:08x}"),
            adler32_declared: format!("0x{declared_adler:08x}"),
            adler32_computed: format!("0x{computed_adler:08x}"),
            adler32_valid,
            sha1_declared,
            sha1_computed,
            sha1_valid,
            link_size,
            map_off,
            string_ids_size: self.header.string_ids_size,
            string_ids_off: self.header.string_ids_off,
            type_ids_size: self.header.type_ids_size,
            type_ids_off: self.header.type_ids_off,
            proto_ids_size: self.header.proto_ids_size,
            proto_ids_off: self.header.proto_ids_off,
            field_ids_size: self.header.field_ids_size,
            field_ids_off: self.header.field_ids_off,
            method_ids_size: self.header.method_ids_size,
            method_ids_off: self.header.method_ids_off,
            class_defs_size: self.header.class_defs_size,
            class_defs_off: self.header.class_defs_off,
            data_size,
            data_off,
            anomalies_count: self.anomalies.len(),
            intact,
        }
    }

    pub fn class_count(&self) -> u32 {
        self.header.class_defs_size
    }

    /// Returns a boolean mask (indexed by `string_idx`) marking internal DEX metadata strings
    /// that belong to `type_ids` (class/array descriptors) or `proto_ids` (method shorties).
    pub fn metadata_string_mask(&self) -> Vec<bool> {
        let mut mask = vec![false; self.header.string_ids_size as usize];
        for i in 0..self.header.type_ids_size as usize {
            let off = self.header.type_ids_off as usize + i * 4;
            if let Some(sidx) = read_u32(self.data, off)
                && (sidx as usize) < mask.len()
            {
                mask[sidx as usize] = true;
            }
        }
        for i in 0..self.header.proto_ids_size as usize {
            let off = self.header.proto_ids_off as usize + i * 12;
            if let Some(sidx) = read_u32(self.data, off)
                && (sidx as usize) < mask.len()
            {
                mask[sidx as usize] = true;
            }
        }
        mask
    }

    pub fn get_string(&self, idx: u32) -> Result<String, DexError> {
        if idx >= self.header.string_ids_size {
            return Err(DexError::IndexOutOfBounds {
                table: "string_ids",
                index: idx,
                len: self.header.string_ids_size,
            });
        }
        let item_off = self.header.string_ids_off as usize + (idx as usize) * 4;
        let data_off =
            read_u32(self.data, item_off).ok_or(DexError::MalformedData(item_off))? as usize;
        if data_off >= self.data.len() {
            return Err(DexError::MalformedData(data_off));
        }
        let (_, n) =
            read_uleb128(&self.data[data_off..]).ok_or(DexError::MalformedData(data_off))?;
        let str_start = data_off + n;
        let tail = &self.data[str_start..];
        let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
        Ok(decode_mutf8(&tail[..end]))
    }

    /// Zero-allocation slice of the raw MUTF-8 bytes for `string_ids[idx]` (without trailing NUL).
    /// Pure ASCII strings are byte-for-byte identical to UTF-8.
    pub fn get_string_bytes(&self, idx: u32) -> Option<&'a [u8]> {
        if idx >= self.header.string_ids_size {
            return None;
        }
        let item_off = self.header.string_ids_off as usize + (idx as usize) * 4;
        let data_off = read_u32(self.data, item_off)? as usize;
        if data_off >= self.data.len() {
            return None;
        }
        let (_, n) = read_uleb128(&self.data[data_off..])?;
        let str_start = data_off + n;
        let tail = &self.data[str_start..];
        let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
        Some(&tail[..end])
    }

    /// Zero-allocation slice of the raw type descriptor bytes for `type_ids[idx]`.
    pub fn get_type_descriptor_bytes(&self, idx: u32) -> Option<&'a [u8]> {
        if idx >= self.header.type_ids_size {
            return None;
        }
        let item_off = self.header.type_ids_off as usize + (idx as usize) * 4;
        let str_idx = read_u32(self.data, item_off)?;
        self.get_string_bytes(str_idx)
    }

    /// Zero-allocation lookup of `(class_type_idx, field_type_idx)` for `field_ids[idx]`.
    pub fn get_field_id_indices(&self, idx: u32) -> Option<(u32, u32)> {
        if idx >= self.header.field_ids_size {
            return None;
        }
        let item_off = self.header.field_ids_off as usize + (idx as usize) * 8;
        let class_idx = read_u16(self.data, item_off)? as u32;
        let type_idx = read_u16(self.data, item_off + 2)? as u32;
        Some((class_idx, type_idx))
    }

    /// Zero-allocation lookup of `(class_type_idx, name_string_idx)` for `method_ids[idx]`.
    pub fn get_method_id_indices(&self, idx: u32) -> Option<(u32, u32)> {
        if idx >= self.header.method_ids_size {
            return None;
        }
        let item_off = self.header.method_ids_off as usize + (idx as usize) * 8;
        let class_idx = read_u16(self.data, item_off)? as u32;
        let name_idx = read_u32(self.data, item_off + 4)?;
        Some((class_idx, name_idx))
    }

    pub fn get_type_descriptor(&self, idx: u32) -> Result<String, DexError> {
        if idx >= self.header.type_ids_size {
            return Err(DexError::IndexOutOfBounds {
                table: "type_ids",
                index: idx,
                len: self.header.type_ids_size,
            });
        }
        let item_off = self.header.type_ids_off as usize + (idx as usize) * 4;
        let str_idx = read_u32(self.data, item_off).ok_or(DexError::MalformedData(item_off))?;
        self.get_string(str_idx)
    }

    pub fn get_proto(&self, idx: u32) -> Result<(Vec<String>, String), DexError> {
        if idx >= self.header.proto_ids_size {
            return Err(DexError::IndexOutOfBounds {
                table: "proto_ids",
                index: idx,
                len: self.header.proto_ids_size,
            });
        }
        let item_off = self.header.proto_ids_off as usize + (idx as usize) * 12;
        let ret_type_idx =
            read_u32(self.data, item_off + 4).ok_or(DexError::MalformedData(item_off))?;
        let params_off =
            read_u32(self.data, item_off + 8).ok_or(DexError::MalformedData(item_off))?;
        let ret_desc = self.get_type_descriptor(ret_type_idx)?;
        let ret = format_type_descriptor(&ret_desc);
        let params = self
            .read_type_list(params_off)?
            .into_iter()
            .map(|d| format_type_descriptor(&d))
            .collect();
        Ok((params, ret))
    }

    fn read_type_list(&self, off: u32) -> Result<Vec<String>, DexError> {
        if off == 0 {
            return Ok(Vec::new());
        }
        let base = off as usize;
        let size = read_u32(self.data, base).ok_or(DexError::MalformedData(base))? as usize;
        let list_start = base + 4;
        if list_start.saturating_add(size.saturating_mul(2)) > self.data.len() {
            return Err(DexError::MalformedData(base));
        }
        let mut out = Vec::with_capacity(size);
        for i in 0..size {
            let tidx = read_u16(self.data, list_start + i * 2)
                .ok_or(DexError::MalformedData(list_start + i * 2))? as u32;
            out.push(self.get_type_descriptor(tidx)?);
        }
        Ok(out)
    }

    pub fn get_field_ref(&self, idx: u32) -> Result<(String, String, String), DexError> {
        if idx >= self.header.field_ids_size {
            return Err(DexError::IndexOutOfBounds {
                table: "field_ids",
                index: idx,
                len: self.header.field_ids_size,
            });
        }
        let item_off = self.header.field_ids_off as usize + (idx as usize) * 8;
        let class_idx =
            read_u16(self.data, item_off).ok_or(DexError::MalformedData(item_off))? as u32;
        let type_idx =
            read_u16(self.data, item_off + 2).ok_or(DexError::MalformedData(item_off))? as u32;
        let name_idx =
            read_u32(self.data, item_off + 4).ok_or(DexError::MalformedData(item_off))?;
        Ok((
            self.get_type_descriptor(class_idx)?,
            self.get_type_descriptor(type_idx)?,
            self.get_string(name_idx)?,
        ))
    }

    /// Lightweight method reference lookup returning `(class_descriptor, method_name)`
    /// without decoding parameter prototypes.
    pub fn get_method_class_and_name(&self, idx: u32) -> Result<(String, String), DexError> {
        if idx >= self.header.method_ids_size {
            return Err(DexError::IndexOutOfBounds {
                table: "method_ids",
                index: idx,
                len: self.header.method_ids_size,
            });
        }
        let item_off = self.header.method_ids_off as usize + (idx as usize) * 8;
        let class_idx =
            read_u16(self.data, item_off).ok_or(DexError::MalformedData(item_off))? as u32;
        let name_idx =
            read_u32(self.data, item_off + 4).ok_or(DexError::MalformedData(item_off))?;
        Ok((
            self.get_type_descriptor(class_idx)?,
            self.get_string(name_idx)?,
        ))
    }

    pub fn get_method_ref(
        &self,
        idx: u32,
    ) -> Result<(String, Vec<String>, String, String), DexError> {
        if idx >= self.header.method_ids_size {
            return Err(DexError::IndexOutOfBounds {
                table: "method_ids",
                index: idx,
                len: self.header.method_ids_size,
            });
        }
        let item_off = self.header.method_ids_off as usize + (idx as usize) * 8;
        let class_idx =
            read_u16(self.data, item_off).ok_or(DexError::MalformedData(item_off))? as u32;
        let proto_idx =
            read_u16(self.data, item_off + 2).ok_or(DexError::MalformedData(item_off))? as u32;
        let name_idx =
            read_u32(self.data, item_off + 4).ok_or(DexError::MalformedData(item_off))?;
        let class_desc = self.get_type_descriptor(class_idx)?;
        let (params, ret) = self.get_proto(proto_idx)?;
        let name = self.get_string(name_idx)?;
        Ok((class_desc, params, ret, name))
    }

    pub fn class_summary(&self, class_def_idx: u32) -> Result<ClassSummary, DexError> {
        if class_def_idx >= self.header.class_defs_size {
            return Err(DexError::IndexOutOfBounds {
                table: "class_defs",
                index: class_def_idx,
                len: self.header.class_defs_size,
            });
        }
        let off = self.header.class_defs_off as usize + (class_def_idx as usize) * 32;
        let class_idx = read_u32(self.data, off).ok_or(DexError::MalformedData(off))?;
        let access_flags_raw =
            read_u32(self.data, off + 4).ok_or(DexError::MalformedData(off + 4))?;
        let super_idx = read_u32(self.data, off + 8).ok_or(DexError::MalformedData(off + 8))?;
        let interfaces_off =
            read_u32(self.data, off + 12).ok_or(DexError::MalformedData(off + 12))?;
        let source_file_idx =
            read_u32(self.data, off + 16).ok_or(DexError::MalformedData(off + 16))?;

        let descriptor = self.get_type_descriptor(class_idx)?;
        let name = format_type_descriptor(&descriptor);
        let super_class = if super_idx == NO_INDEX {
            None
        } else {
            Some(format_type_descriptor(
                &self.get_type_descriptor(super_idx)?,
            ))
        };
        let source_file = if source_file_idx == NO_INDEX {
            None
        } else {
            Some(self.get_string(source_file_idx)?)
        };

        let interfaces: Vec<String> = self
            .read_type_list(interfaces_off)
            .unwrap_or_default()
            .into_iter()
            .map(|d| format_type_descriptor(&d))
            .collect();
        let interface_count = interfaces.len();

        Ok(ClassSummary {
            class_def_index: class_def_idx,
            canonical_id: format!("class:{name}"),
            descriptor,
            name,
            super_class,
            interfaces,
            access_flags: format_class_flags(access_flags_raw),
            access_flags_raw,
            interface_count,
            source_file,
        })
    }

    pub fn class_summaries(&self) -> Result<Vec<ClassSummary>, DexError> {
        let mut out = Vec::with_capacity(self.header.class_defs_size as usize);
        for i in 0..self.header.class_defs_size {
            out.push(self.class_summary(i)?);
        }
        Ok(out)
    }

    /// Finds a class definition index by dotted name (`com.foo.Bar`), canonical ID (`class:com.foo.Bar`),
    /// or DEX descriptor (`Lcom/foo/Bar;`).
    pub fn find_class_def(&self, selector: &str) -> Result<Option<u32>, DexError> {
        let target_desc = normalize_class_selector_to_descriptor(selector);
        let target_bytes = target_desc.as_bytes();
        for i in 0..self.header.class_defs_size {
            let off = self.header.class_defs_off as usize + (i as usize) * 32;
            let class_idx = read_u32(self.data, off).ok_or(DexError::MalformedData(off))?;
            if let Some(raw) = self.get_type_descriptor_bytes(class_idx) {
                if raw == target_bytes {
                    return Ok(Some(i));
                }
            } else if self.get_type_descriptor(class_idx)? == target_desc {
                return Ok(Some(i));
            }
        }
        Ok(None)
    }

    /// Lazily decodes a single class's fields, methods, and bytecode header metadata (without disassembling bodies).
    pub fn class_outline(&self, class_def_idx: u32) -> Result<ClassOutline, DexError> {
        if class_def_idx >= self.header.class_defs_size {
            return Err(DexError::IndexOutOfBounds {
                table: "class_defs",
                index: class_def_idx,
                len: self.header.class_defs_size,
            });
        }
        let off = self.header.class_defs_off as usize + (class_def_idx as usize) * 32;
        let class_idx = read_u32(self.data, off).ok_or(DexError::MalformedData(off))?;
        let access_flags_raw =
            read_u32(self.data, off + 4).ok_or(DexError::MalformedData(off + 4))?;
        let super_idx = read_u32(self.data, off + 8).ok_or(DexError::MalformedData(off + 8))?;
        let interfaces_off =
            read_u32(self.data, off + 12).ok_or(DexError::MalformedData(off + 12))?;
        let source_file_idx =
            read_u32(self.data, off + 16).ok_or(DexError::MalformedData(off + 16))?;
        let class_data_off =
            read_u32(self.data, off + 24).ok_or(DexError::MalformedData(off + 24))?;
        let static_values_off =
            read_u32(self.data, off + 28).ok_or(DexError::MalformedData(off + 28))?;

        let descriptor = self.get_type_descriptor(class_idx)?;
        let name = format_type_descriptor(&descriptor);
        let super_class = if super_idx == NO_INDEX {
            None
        } else {
            Some(format_type_descriptor(
                &self.get_type_descriptor(super_idx)?,
            ))
        };
        let interfaces = self
            .read_type_list(interfaces_off)?
            .into_iter()
            .map(|d| format_type_descriptor(&d))
            .collect();
        let source_file = if source_file_idx == NO_INDEX {
            None
        } else {
            Some(self.get_string(source_file_idx)?)
        };

        let mut fields = Vec::new();
        let mut methods = Vec::new();

        if class_data_off != 0 {
            let mut pos = class_data_off as usize;
            let static_fields_size = next_uleb(self.data, &mut pos)?;
            let instance_fields_size = next_uleb(self.data, &mut pos)?;
            let direct_methods_size = next_uleb(self.data, &mut pos)?;
            let virtual_methods_size = next_uleb(self.data, &mut pos)?;

            let static_values = self.read_static_values(static_values_off);
            self.read_encoded_fields(
                &mut pos,
                static_fields_size,
                true,
                &static_values,
                &mut fields,
            )?;
            self.read_encoded_fields(&mut pos, instance_fields_size, false, &[], &mut fields)?;
            self.read_encoded_methods(&mut pos, direct_methods_size, true, &mut methods)?;
            self.read_encoded_methods(&mut pos, virtual_methods_size, false, &mut methods)?;
        }

        Ok(ClassOutline {
            class_def_idx,
            canonical_id: format!("class:{name}"),
            descriptor,
            name,
            super_class,
            interfaces,
            source_file,
            access_flags: format_class_flags(access_flags_raw),
            access_flags_raw,
            fields,
            methods,
        })
    }

    fn read_encoded_fields(
        &self,
        pos: &mut usize,
        count: u32,
        is_static: bool,
        static_values: &[Option<String>],
        out: &mut Vec<FieldOutline>,
    ) -> Result<(), DexError> {
        let mut field_idx = 0u32;
        for i in 0..count {
            let diff = next_uleb(self.data, pos)?;
            let flags = next_uleb(self.data, pos)?;
            field_idx = field_idx
                .checked_add(diff)
                .ok_or(DexError::MalformedData(*pos))?;
            let (class_desc, type_desc, fname) = self.get_field_ref(field_idx)?;
            let class_name = format_type_descriptor(&class_desc);
            let field_type = format_type_descriptor(&type_desc);
            let initial_value = if is_static {
                static_values.get(i as usize).and_then(|v| v.clone())
            } else {
                None
            };
            out.push(FieldOutline {
                canonical_id: format!("field:{class_name}#{fname}:{field_type}"),
                name: fname,
                field_type,
                descriptor: type_desc,
                is_static,
                access_flags: format_field_flags(flags),
                access_flags_raw: flags,
                initial_value,
            });
        }
        Ok(())
    }

    fn read_encoded_methods(
        &self,
        pos: &mut usize,
        count: u32,
        is_direct: bool,
        out: &mut Vec<MethodOutline>,
    ) -> Result<(), DexError> {
        let mut method_idx = 0u32;
        for _ in 0..count {
            let diff = next_uleb(self.data, pos)?;
            let flags = next_uleb(self.data, pos)?;
            let code_off = next_uleb(self.data, pos)?;
            method_idx = method_idx
                .checked_add(diff)
                .ok_or(DexError::MalformedData(*pos))?;
            let (class_desc, params, return_type, mname) = self.get_method_ref(method_idx)?;
            let class_name = format_type_descriptor(&class_desc);
            let canonical_id = format!(
                "method:{class_name}#{mname}({}):{return_type}",
                params.join(",")
            );

            let (registers_size, ins_size, outs_size, tries_size, insns_size) = if code_off != 0 {
                let c = code_off as usize;
                if c + 16 <= self.data.len() {
                    (
                        read_u16(self.data, c),
                        read_u16(self.data, c + 2),
                        read_u16(self.data, c + 4),
                        read_u16(self.data, c + 6),
                        read_u32(self.data, c + 12),
                    )
                } else {
                    (None, None, None, None, None)
                }
            } else {
                (None, None, None, None, None)
            };

            out.push(MethodOutline {
                canonical_id,
                name: mname,
                params,
                return_type,
                is_direct,
                is_native: (flags & 0x0100) != 0,
                is_abstract: (flags & 0x0400) != 0,
                access_flags: format_method_flags(flags),
                access_flags_raw: flags,
                registers_size,
                ins_size,
                outs_size,
                tries_size,
                insns_size,
                code_off: (code_off != 0).then_some(code_off),
            });
        }
        Ok(())
    }
}

pub fn normalize_class_selector_to_descriptor(selector: &str) -> String {
    let s = selector.trim();
    let s = s.strip_prefix("class:").unwrap_or(s);
    if s.starts_with('L') && s.ends_with(';') {
        return s.to_string();
    }
    format!("L{};", s.replace('.', "/"))
}

pub fn format_type_descriptor(desc: &str) -> String {
    let mut dims = 0usize;
    let mut rest = desc;
    while let Some(r) = rest.strip_prefix('[') {
        dims += 1;
        rest = r;
    }
    let base = match rest {
        "V" => "void".to_string(),
        "Z" => "boolean".to_string(),
        "B" => "byte".to_string(),
        "S" => "short".to_string(),
        "C" => "char".to_string(),
        "I" => "int".to_string(),
        "J" => "long".to_string(),
        "F" => "float".to_string(),
        "D" => "double".to_string(),
        other => {
            if let Some(inner) = other.strip_prefix('L').and_then(|x| x.strip_suffix(';')) {
                inner.replace('/', ".")
            } else {
                other.to_string()
            }
        }
    };
    if dims == 0 {
        base
    } else {
        format!("{base}{}", "[]".repeat(dims))
    }
}

fn format_class_flags(flags: u32) -> Vec<String> {
    let mut out = Vec::new();
    for (bit, name) in [
        (0x0001, "public"),
        (0x0002, "private"),
        (0x0004, "protected"),
        (0x0008, "static"),
        (0x0010, "final"),
        (0x0200, "interface"),
        (0x0400, "abstract"),
        (0x1000, "synthetic"),
        (0x2000, "annotation"),
        (0x4000, "enum"),
    ] {
        if (flags & bit) != 0 {
            out.push(name.to_string());
        }
    }
    out
}

fn format_field_flags(flags: u32) -> Vec<String> {
    let mut out = Vec::new();
    for (bit, name) in [
        (0x0001, "public"),
        (0x0002, "private"),
        (0x0004, "protected"),
        (0x0008, "static"),
        (0x0010, "final"),
        (0x0040, "volatile"),
        (0x0080, "transient"),
        (0x1000, "synthetic"),
        (0x4000, "enum"),
    ] {
        if (flags & bit) != 0 {
            out.push(name.to_string());
        }
    }
    out
}

fn format_method_flags(flags: u32) -> Vec<String> {
    let mut out = Vec::new();
    for (bit, name) in [
        (0x0001, "public"),
        (0x0002, "private"),
        (0x0004, "protected"),
        (0x0008, "static"),
        (0x0010, "final"),
        (0x0020, "synchronized"),
        (0x0040, "bridge"),
        (0x0080, "varargs"),
        (0x0100, "native"),
        (0x0400, "abstract"),
        (0x0800, "strictfp"),
        (0x1000, "synthetic"),
        (0x1_0000, "constructor"),
        (0x2_0000, "declared_synchronized"),
    ] {
        if (flags & bit) != 0 {
            out.push(name.to_string());
        }
    }
    out
}

fn validate_table(
    file_size: usize,
    table: &'static str,
    offset: u32,
    count: u32,
    stride: usize,
) -> Result<(), DexError> {
    if count == 0 {
        return Ok(());
    }
    let start = offset as usize;
    let bytes = (count as usize).checked_mul(stride);
    let end = bytes.and_then(|b| start.checked_add(b));
    if end.is_none_or(|e| e > file_size) {
        return Err(DexError::TableOutOfBounds {
            table,
            offset,
            count,
            file_size,
        });
    }
    Ok(())
}

fn read_uleb128(data: &[u8]) -> Option<(u32, usize)> {
    let mut result = 0u32;
    for i in 0..5 {
        let byte = *data.get(i)?;
        result |= ((byte & 0x7f) as u32) << (i * 7);
        if (byte & 0x80) == 0 {
            return Some((result, i + 1));
        }
    }
    None
}

pub(crate) fn next_uleb(data: &[u8], pos: &mut usize) -> Result<u32, DexError> {
    if *pos >= data.len() {
        return Err(DexError::MalformedData(*pos));
    }
    let (val, n) = read_uleb128(&data[*pos..]).ok_or(DexError::MalformedData(*pos))?;
    *pos += n;
    Ok(val)
}

pub(crate) fn adler32(bytes: &[u8]) -> u32 {
    const MOD: u32 = 65521;
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for &byte in bytes {
        a = (a + byte as u32) % MOD;
        b = (b + a) % MOD;
    }
    (b << 16) | a
}

fn bytes_to_hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Pure-Rust FIPS 180-4 SHA-1 returning raw 20-byte digest for DEX headers (`bytes[32..]`).
pub(crate) fn sha1_bytes(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xefcd_ab89,
        0x98ba_dcfe,
        0x1032_5476,
        0xc3d2_e1f0,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut buf = Vec::with_capacity((data.len() + 9).div_ceil(64) * 64);
    buf.extend_from_slice(data);
    buf.push(0x80);
    while buf.len() % 64 != 56 {
        buf.push(0);
    }
    buf.extend_from_slice(&bit_len.to_be_bytes());

    for block in buf.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (i, ch) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*ch);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5a82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ed9_eba1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc_u32),
                _ => (b ^ c ^ d, 0xca62_c1d6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut digest = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        digest[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    digest
}

/// Pure-Rust FIPS 180-4 SHA-1 hex string for verifying DEX header signatures (bytes 32..EOF).
fn sha1_hex(data: &[u8]) -> String {
    bytes_to_hex_lower(&sha1_bytes(data))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_synthetic_primary_and_dex041() {
        let raw = fe_fixtures::sample_primary_dex();
        let dex = DexFile::parse(&raw).expect("parse dex 039");
        assert_eq!(dex.header().version, "039");
        assert!(dex.anomalies().is_empty());
        assert_eq!(dex.class_count(), 2);

        // Verify MUTF-8 string containing embedded NUL + 4-byte emoji surrogate pair
        let mut found_mutf8 = false;
        for i in 0..dex.header().string_ids_size {
            if dex.get_string(i).unwrap() == "hello\0mutf8🚀" {
                found_mutf8 = true;
            }
        }
        assert!(found_mutf8, "expected MUTF-8 string with NUL and emoji");

        let idx = dex
            .find_class_def("class:com.fe.demo.ui.MainActivity")
            .unwrap()
            .expect("find MainActivity");
        let outline = dex.class_outline(idx).expect("class outline");
        assert_eq!(outline.name, "com.fe.demo.ui.MainActivity");
        assert_eq!(outline.super_class.as_deref(), Some("android.app.Activity"));
        assert_eq!(outline.interfaces, vec!["java.lang.Runnable"]);
        assert_eq!(outline.fields.len(), 2);
        assert_eq!(outline.methods.len(), 3);

        let native_m = outline
            .methods
            .iter()
            .find(|m| m.name == "nativeSign")
            .unwrap();
        assert!(native_m.is_native);
        assert_eq!(
            native_m.canonical_id,
            "method:com.fe.demo.ui.MainActivity#nativeSign(byte[]):java.lang.String"
        );
        assert_eq!(native_m.insns_size, None);

        let on_create = outline
            .methods
            .iter()
            .find(|m| m.name == "onCreate")
            .unwrap();
        assert_eq!(on_create.insns_size, Some(2));
        assert_eq!(on_create.tries_size, Some(1));

        // Verify DEX 041 support
        let raw2 = fe_fixtures::sample_secondary_dex();
        let dex2 = DexFile::parse(&raw2).expect("parse dex 041");
        assert_eq!(dex2.header().version, "041");
        let classes = dex2.class_summaries().unwrap();
        assert_eq!(classes.len(), 1);
        assert_eq!(classes[0].name, "com.fe.demo.net.ApiClient");
    }

    #[test]
    fn tolerates_bad_dex_checksum_with_anomaly() {
        let mut raw = fe_fixtures::sample_primary_dex();
        raw[8] ^= 0xff;
        let dex = DexFile::parse(&raw).expect("parse dex with bad checksum");
        assert!(
            dex.anomalies()
                .iter()
                .any(|a| a.kind == "dex_checksum_mismatch")
        );
        assert_eq!(dex.class_count(), 2);
    }

    #[test]
    fn disassembles_bytecode_builds_cfg_and_scans_xrefs() {
        let raw = fe_fixtures::sample_bytecode_dex();
        let dex = DexFile::parse(&raw).expect("parse bytecode dex");
        let idx = dex
            .find_class_def("com.fe.demo.Logic")
            .unwrap()
            .expect("Logic class");
        let outline = dex.class_outline(idx).expect("outline");
        let check_m = outline
            .methods
            .iter()
            .find(|m| m.name == "check")
            .expect("check method");
        let code = dex
            .decode_code_item(check_m.code_off.expect("code_off"))
            .expect("decode code");
        assert!(code.insns.len() >= 5);
        let smali = dex.render_smali(&code, |rid| {
            (rid == 0x7f01_0000).then(|| "@string/app_name".to_string())
        });
        assert!(smali.contains("if-eqz"));
        assert!(smali.contains("@string/app_name"));
        assert!(smali.contains(":L_"));

        let cfg = ControlFlowGraph::build(&code);
        assert!(
            cfg.blocks.len() >= 3,
            "expected branching CFG with >= 3 blocks"
        );

        let xrefs = dex.scan_xrefs();
        assert!(
            xrefs
                .iter()
                .any(|x| x.kind == XRefKind::ResourceRef && x.to_id == "res:0x7f010000"),
            "expected resource xref in {:?}",
            xrefs
        );
        assert!(
            xrefs.iter().any(|x| x.kind == XRefKind::StringRef),
            "expected string xref"
        );
    }
}
