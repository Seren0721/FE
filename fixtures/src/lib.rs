//! Pure-Rust synthetic binary generators for APK (ZIP), AXML (AndroidManifest.xml),
//! and DEX (035–041) test fixtures — including malformed / obfuscated edge cases.

use flate2::Compression;
use flate2::write::DeflateEncoder;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Write;

// ---------------------------------------------------------------------------
// Synthetic APK (ZIP) Builder
// ---------------------------------------------------------------------------

struct ZipSpec {
    name: String,
    data: Vec<u8>,
    deflate: bool,
    fake_encrypted: bool,
    corrupt_lfh: bool,
    symlink: bool,
}

pub struct SyntheticApkBuilder {
    entries: Vec<ZipSpec>,
    add_apk_sig_block: bool,
    trailing_bytes: Vec<u8>,
}

impl Default for SyntheticApkBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl SyntheticApkBuilder {
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
            add_apk_sig_block: false,
            trailing_bytes: Vec::new(),
        }
    }

    pub fn add_stored(&mut self, name: impl Into<String>, data: &[u8]) -> &mut Self {
        self.entries.push(ZipSpec {
            name: name.into(),
            data: data.to_vec(),
            deflate: false,
            fake_encrypted: false,
            corrupt_lfh: false,
            symlink: false,
        });
        self
    }

    pub fn add_deflated(&mut self, name: impl Into<String>, data: &[u8]) -> &mut Self {
        self.entries.push(ZipSpec {
            name: name.into(),
            data: data.to_vec(),
            deflate: true,
            fake_encrypted: false,
            corrupt_lfh: false,
            symlink: false,
        });
        self
    }

    pub fn add_fake_encrypted(
        &mut self,
        name: impl Into<String>,
        data: &[u8],
        deflate: bool,
    ) -> &mut Self {
        self.entries.push(ZipSpec {
            name: name.into(),
            data: data.to_vec(),
            deflate,
            fake_encrypted: true,
            corrupt_lfh: false,
            symlink: false,
        });
        self
    }

    pub fn add_lfh_mismatch(&mut self, name: impl Into<String>, data: &[u8]) -> &mut Self {
        self.entries.push(ZipSpec {
            name: name.into(),
            data: data.to_vec(),
            deflate: false,
            fake_encrypted: false,
            corrupt_lfh: true,
            symlink: false,
        });
        self
    }

    pub fn add_symlink(&mut self, name: impl Into<String>, target: &[u8]) -> &mut Self {
        self.entries.push(ZipSpec {
            name: name.into(),
            data: target.to_vec(),
            deflate: false,
            fake_encrypted: false,
            corrupt_lfh: false,
            symlink: true,
        });
        self
    }

    pub fn with_apk_sig_block_magic(&mut self) -> &mut Self {
        self.add_apk_sig_block = true;
        self
    }

    pub fn with_trailing_garbage(&mut self, garbage: &[u8]) -> &mut Self {
        self.trailing_bytes = garbage.to_vec();
        self
    }

    pub fn build(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();

        for spec in &self.entries {
            let lfh_offset = out.len() as u32;
            let name_bytes = spec.name.as_bytes();
            let uncomp_len = spec.data.len() as u32;
            let crc = crc32_ieee(&spec.data);

            let (method, payload) = if spec.deflate {
                let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
                enc.write_all(&spec.data).unwrap();
                (8u16, enc.finish().unwrap())
            } else {
                (0u16, spec.data.clone())
            };
            let comp_len = payload.len() as u32;
            let flags: u16 = if spec.fake_encrypted { 0x0001 } else { 0x0000 };
            let ext_attrs: u32 = if spec.symlink {
                0o120777 << 16
            } else {
                0o100644 << 16
            };

            // Local File Header (30 bytes + name)
            let (lfh_method, lfh_comp, lfh_uncomp) = if spec.corrupt_lfh {
                (99u16, 0u32, 0u32)
            } else {
                (method, comp_len, uncomp_len)
            };
            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes()); // version needed
            out.extend_from_slice(&flags.to_le_bytes());
            out.extend_from_slice(&lfh_method.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // mod time
            out.extend_from_slice(&0u16.to_le_bytes()); // mod date
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&lfh_comp.to_le_bytes());
            out.extend_from_slice(&lfh_uncomp.to_le_bytes());
            out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // extra len
            out.extend_from_slice(name_bytes);
            out.extend_from_slice(&payload);

            // Central Directory Header (46 bytes + name)
            cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            cd.extend_from_slice(&(3u16 << 8 | 20u16).to_le_bytes()); // version made by (Unix)
            cd.extend_from_slice(&20u16.to_le_bytes()); // version needed
            cd.extend_from_slice(&flags.to_le_bytes());
            cd.extend_from_slice(&method.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes()); // mod time
            cd.extend_from_slice(&0u16.to_le_bytes()); // mod date
            cd.extend_from_slice(&crc.to_le_bytes());
            cd.extend_from_slice(&comp_len.to_le_bytes());
            cd.extend_from_slice(&uncomp_len.to_le_bytes());
            cd.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes()); // extra len
            cd.extend_from_slice(&0u16.to_le_bytes()); // comment len
            cd.extend_from_slice(&0u16.to_le_bytes()); // disk start
            cd.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
            cd.extend_from_slice(&ext_attrs.to_le_bytes());
            cd.extend_from_slice(&lfh_offset.to_le_bytes());
            cd.extend_from_slice(name_bytes);
        }

        let sig_block_start = out.len();
        let pre_sig_entries = out.clone();

        if self.add_apk_sig_block {
            // Compute genuine Android v2 1 MiB chunked SHA-256 digest over (entries + CD + EOCD with patched CD offset).
            let mut patched_eocd = Vec::with_capacity(22);
            let count = self.entries.len() as u16;
            patched_eocd.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
            patched_eocd.extend_from_slice(&0u16.to_le_bytes());
            patched_eocd.extend_from_slice(&0u16.to_le_bytes());
            patched_eocd.extend_from_slice(&count.to_le_bytes());
            patched_eocd.extend_from_slice(&count.to_le_bytes());
            patched_eocd.extend_from_slice(&(cd.len() as u32).to_le_bytes());
            patched_eocd.extend_from_slice(&(sig_block_start as u32).to_le_bytes());
            patched_eocd.extend_from_slice(&0u16.to_le_bytes());

            let digest = compute_v2_chunked_sha256(&pre_sig_entries, &cd, &patched_eocd);
            let cert_der = sample_x509_der();
            let sig_block = build_v2_signing_block(&digest, &cert_der);
            out.extend_from_slice(&sig_block);
        }

        let cd_offset = out.len() as u32;
        let cd_size = cd.len() as u32;
        out.extend_from_slice(&cd);

        // End of Central Directory (22 bytes)
        let count = self.entries.len() as u16;
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // disk num
        out.extend_from_slice(&0u16.to_le_bytes()); // cd disk
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // comment len
        out.extend_from_slice(&self.trailing_bytes);
        out
    }
}

fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc: u32 = 0xffff_ffff;
    for &b in bytes {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

// ---------------------------------------------------------------------------
// Synthetic AXML (Binary AndroidManifest.xml) Builder
// ---------------------------------------------------------------------------

pub const ANDROID_NS: &str = "http://schemas.android.com/apk/res/android";

#[derive(Clone)]
pub enum AxmlVal {
    Str(String),
    IntDec(i32),
    Bool(bool),
    Ref(u32),
}

#[derive(Clone)]
pub struct AxmlAttrSpec {
    pub android_ns: bool,
    pub name: String,
    pub res_id: Option<u32>,
    pub value: AxmlVal,
}

enum XmlOp {
    StartElem {
        name: String,
        attrs: Vec<AxmlAttrSpec>,
    },
    EndElem {
        name: String,
    },
    Cdata {
        text: String,
    },
    UnknownChunk {
        chunk_type: u16,
        payload: Vec<u8>,
    },
}

pub struct SyntheticAxmlBuilder {
    utf8_pool: bool,
    wipe_attr_names: Vec<String>,
    ops: Vec<XmlOp>,
}

impl Default for SyntheticAxmlBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl SyntheticAxmlBuilder {
    pub fn new() -> Self {
        Self {
            utf8_pool: true,
            wipe_attr_names: Vec::new(),
            ops: Vec::new(),
        }
    }

    pub fn use_utf16_pool(&mut self) -> &mut Self {
        self.utf8_pool = false;
        self
    }

    /// Simulates an obfuscator that wipes an attribute's string name to "" while keeping its Resource ID.
    pub fn wipe_attr_name(&mut self, name: impl Into<String>) -> &mut Self {
        self.wipe_attr_names.push(name.into());
        self
    }

    pub fn inject_unknown_chunk(&mut self, chunk_type: u16, payload: Vec<u8>) -> &mut Self {
        self.ops.push(XmlOp::UnknownChunk {
            chunk_type,
            payload,
        });
        self
    }

    pub fn start(&mut self, name: impl Into<String>, attrs: Vec<AxmlAttrSpec>) -> &mut Self {
        self.ops.push(XmlOp::StartElem {
            name: name.into(),
            attrs,
        });
        self
    }

    pub fn end(&mut self, name: impl Into<String>) -> &mut Self {
        self.ops.push(XmlOp::EndElem { name: name.into() });
        self
    }

    pub fn cdata(&mut self, text: impl Into<String>) -> &mut Self {
        self.ops.push(XmlOp::Cdata { text: text.into() });
        self
    }

    pub fn build(&self) -> Vec<u8> {
        // Reserve string pool indices 0..res_ids.len() for attributes carrying Resource IDs.
        let mut pool: Vec<String> = Vec::new();
        let mut res_ids: Vec<u32> = Vec::new();
        let mut attr_res_index: BTreeMap<(String, u32), u32> = BTreeMap::new();

        for op in &self.ops {
            if let XmlOp::StartElem { attrs, .. } = op {
                for a in attrs {
                    if let Some(rid) = a.res_id {
                        let key = (a.name.clone(), rid);
                        attr_res_index.entry(key).or_insert_with(|| {
                            let idx = pool.len() as u32;
                            let stored = if self.wipe_attr_names.contains(&a.name) {
                                String::new()
                            } else {
                                a.name.clone()
                            };
                            pool.push(stored);
                            res_ids.push(rid);
                            idx
                        });
                    }
                }
            }
        }

        let mut intern = |s: &str| -> u32 {
            // Only reuse indices outside the resource-map prefix to avoid colliding with wiped slots.
            for (i, existing) in pool.iter().enumerate().skip(res_ids.len()) {
                if existing == s {
                    return i as u32;
                }
            }
            let idx = pool.len() as u32;
            pool.push(s.to_string());
            idx
        };

        let prefix_idx = intern("android");
        let uri_idx = intern(ANDROID_NS);

        let mut body = Vec::new();

        // Start namespace
        write_ns_chunk(&mut body, 0x0100, prefix_idx, uri_idx);

        for op in &self.ops {
            match op {
                XmlOp::Cdata { text } => {
                    let data_idx = intern(text);
                    body.extend_from_slice(&0x0104u16.to_le_bytes());
                    body.extend_from_slice(&16u16.to_le_bytes());
                    body.extend_from_slice(&28u32.to_le_bytes());
                    body.extend_from_slice(&1u32.to_le_bytes());
                    body.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
                    body.extend_from_slice(&data_idx.to_le_bytes());
                    body.extend_from_slice(&8u16.to_le_bytes()); // Res_value.size
                    body.push(0);
                    body.push(0x03); // TYPE_STRING
                    body.extend_from_slice(&data_idx.to_le_bytes());
                }
                XmlOp::UnknownChunk {
                    chunk_type,
                    payload,
                } => {
                    let padded_len = (8 + payload.len() + 3) & !3;
                    body.extend_from_slice(&chunk_type.to_le_bytes());
                    body.extend_from_slice(&8u16.to_le_bytes());
                    body.extend_from_slice(&(padded_len as u32).to_le_bytes());
                    body.extend_from_slice(payload);
                    while !body.len().is_multiple_of(4) {
                        body.push(0);
                    }
                }
                XmlOp::StartElem { name, attrs } => {
                    let elem_idx = intern(name);
                    let mut attr_bytes = Vec::with_capacity(attrs.len() * 20);
                    for a in attrs {
                        let ns_idx = if a.android_ns { uri_idx } else { 0xffff_ffff };
                        let name_idx = if let Some(rid) = a.res_id {
                            attr_res_index[&(a.name.clone(), rid)]
                        } else {
                            intern(&a.name)
                        };
                        let (raw_val_idx, val_type, val_data) = match &a.value {
                            AxmlVal::Str(s) => {
                                let si = intern(s);
                                (si, 0x03u8, si)
                            }
                            AxmlVal::IntDec(n) => (0xffff_ffff, 0x10u8, *n as u32),
                            AxmlVal::Bool(b) => {
                                (0xffff_ffff, 0x12u8, if *b { 0xffff_ffff } else { 0 })
                            }
                            AxmlVal::Ref(r) => (0xffff_ffff, 0x01u8, *r),
                        };
                        attr_bytes.extend_from_slice(&ns_idx.to_le_bytes());
                        attr_bytes.extend_from_slice(&name_idx.to_le_bytes());
                        attr_bytes.extend_from_slice(&raw_val_idx.to_le_bytes());
                        attr_bytes.extend_from_slice(&8u16.to_le_bytes()); // Res_value.size
                        attr_bytes.push(0); // res0
                        attr_bytes.push(val_type);
                        attr_bytes.extend_from_slice(&val_data.to_le_bytes());
                    }

                    let chunk_size = (16 + 20 + attr_bytes.len()) as u32;
                    body.extend_from_slice(&0x0102u16.to_le_bytes());
                    body.extend_from_slice(&16u16.to_le_bytes());
                    body.extend_from_slice(&chunk_size.to_le_bytes());
                    body.extend_from_slice(&1u32.to_le_bytes()); // line
                    body.extend_from_slice(&0xffff_ffffu32.to_le_bytes()); // comment
                    body.extend_from_slice(&0xffff_ffffu32.to_le_bytes()); // elem ns
                    body.extend_from_slice(&elem_idx.to_le_bytes());
                    body.extend_from_slice(&20u16.to_le_bytes()); // attr start
                    body.extend_from_slice(&20u16.to_le_bytes()); // attr size
                    body.extend_from_slice(&(attrs.len() as u16).to_le_bytes());
                    body.extend_from_slice(&0u16.to_le_bytes()); // id index
                    body.extend_from_slice(&0u16.to_le_bytes()); // class index
                    body.extend_from_slice(&0u16.to_le_bytes()); // style index
                    body.extend_from_slice(&attr_bytes);
                }
                XmlOp::EndElem { name } => {
                    let elem_idx = intern(name);
                    body.extend_from_slice(&0x0103u16.to_le_bytes());
                    body.extend_from_slice(&16u16.to_le_bytes());
                    body.extend_from_slice(&24u32.to_le_bytes());
                    body.extend_from_slice(&1u32.to_le_bytes());
                    body.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
                    body.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
                    body.extend_from_slice(&elem_idx.to_le_bytes());
                }
            }
        }

        // End namespace
        write_ns_chunk(&mut body, 0x0101, prefix_idx, uri_idx);

        let string_pool_chunk = build_string_pool(&pool, self.utf8_pool);
        let res_map_chunk = if res_ids.is_empty() {
            Vec::new()
        } else {
            let mut r = Vec::with_capacity(8 + res_ids.len() * 4);
            r.extend_from_slice(&0x0180u16.to_le_bytes());
            r.extend_from_slice(&8u16.to_le_bytes());
            r.extend_from_slice(&((8 + res_ids.len() * 4) as u32).to_le_bytes());
            for id in &res_ids {
                r.extend_from_slice(&id.to_le_bytes());
            }
            r
        };

        let total_size = (8 + string_pool_chunk.len() + res_map_chunk.len() + body.len()) as u32;
        let mut out = Vec::with_capacity(total_size as usize);
        out.extend_from_slice(&0x0003u16.to_le_bytes());
        out.extend_from_slice(&8u16.to_le_bytes());
        out.extend_from_slice(&total_size.to_le_bytes());
        out.extend_from_slice(&string_pool_chunk);
        out.extend_from_slice(&res_map_chunk);
        out.extend_from_slice(&body);
        out
    }
}

fn write_ns_chunk(out: &mut Vec<u8>, kind: u16, prefix_idx: u32, uri_idx: u32) {
    out.extend_from_slice(&kind.to_le_bytes());
    out.extend_from_slice(&16u16.to_le_bytes());
    out.extend_from_slice(&24u32.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
    out.extend_from_slice(&prefix_idx.to_le_bytes());
    out.extend_from_slice(&uri_idx.to_le_bytes());
}

fn build_string_pool(strings: &[String], utf8: bool) -> Vec<u8> {
    let mut offsets = Vec::with_capacity(strings.len() * 4);
    let mut data = Vec::new();
    for s in strings {
        offsets.extend_from_slice(&(data.len() as u32).to_le_bytes());
        if utf8 {
            let char_len = s.encode_utf16().count();
            let byte_len = s.len();
            write_len8(&mut data, char_len);
            write_len8(&mut data, byte_len);
            data.extend_from_slice(s.as_bytes());
            data.push(0);
        } else {
            let units: Vec<u16> = s.encode_utf16().collect();
            write_len16(&mut data, units.len());
            for u in units {
                data.extend_from_slice(&u.to_le_bytes());
            }
            data.extend_from_slice(&0u16.to_le_bytes());
        }
    }
    while !data.len().is_multiple_of(4) {
        data.push(0);
    }

    let header_size = 28u16;
    let strings_start = header_size as u32 + offsets.len() as u32;
    let chunk_size = strings_start + data.len() as u32;
    let flags: u32 = if utf8 { 0x0000_0100 } else { 0 };

    let mut out = Vec::with_capacity(chunk_size as usize);
    out.extend_from_slice(&0x0001u16.to_le_bytes());
    out.extend_from_slice(&header_size.to_le_bytes());
    out.extend_from_slice(&chunk_size.to_le_bytes());
    out.extend_from_slice(&(strings.len() as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // styleCount
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&strings_start.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // stylesStart
    out.extend_from_slice(&offsets);
    out.extend_from_slice(&data);
    out
}

fn write_len8(out: &mut Vec<u8>, len: usize) {
    if len >= 0x80 {
        out.push(((len >> 8) as u8) | 0x80);
        out.push((len & 0xff) as u8);
    } else {
        out.push(len as u8);
    }
}

fn write_len16(out: &mut Vec<u8>, len: usize) {
    if len >= 0x8000 {
        out.extend_from_slice(&(((len >> 16) as u16 | 0x8000).to_le_bytes()));
        out.extend_from_slice(&((len & 0xffff) as u16).to_le_bytes());
    } else {
        out.extend_from_slice(&(len as u16).to_le_bytes());
    }
}

// ---------------------------------------------------------------------------
// Synthetic DEX (035–041) Builder
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct DexFieldSpec {
    pub name: String,
    pub ty: String,
    pub access_flags: u32,
    pub is_static: bool,
}

#[derive(Clone)]
pub struct DexMethodSpec {
    pub name: String,
    pub params: Vec<String>,
    pub return_type: String,
    pub access_flags: u32,
    pub is_direct: bool,
    pub insns: Vec<u16>,
    pub registers_size: u16,
    pub ins_size: u16,
    pub tries_size: u16,
}

#[derive(Clone)]
pub struct DexClassSpec {
    pub descriptor: String,
    pub super_descriptor: Option<String>,
    pub interfaces: Vec<String>,
    pub source_file: Option<String>,
    pub access_flags: u32,
    pub fields: Vec<DexFieldSpec>,
    pub methods: Vec<DexMethodSpec>,
}

pub struct SyntheticDexBuilder {
    version: [u8; 3],
    classes: Vec<DexClassSpec>,
    extra_strings: Vec<String>,
}

impl Default for SyntheticDexBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl SyntheticDexBuilder {
    pub fn new() -> Self {
        Self {
            version: *b"039",
            classes: Vec::new(),
            extra_strings: Vec::new(),
        }
    }

    pub fn with_version(mut self, version: [u8; 3]) -> Self {
        self.version = version;
        self
    }

    pub fn add_class(&mut self, class: DexClassSpec) -> &mut Self {
        self.classes.push(class);
        self
    }

    pub fn add_string(&mut self, s: impl Into<String>) -> &mut Self {
        self.extra_strings.push(s.into());
        self
    }

    pub fn build(&self) -> Vec<u8> {
        let mut string_set: Vec<String> = self.extra_strings.clone();
        let mut type_set: Vec<String> = Vec::new();
        let mut proto_set: Vec<(String, String, Vec<String>)> = Vec::new();

        let add_str = |set: &mut Vec<String>, s: &str| {
            if !set.iter().any(|x| x == s) {
                set.push(s.to_string());
            }
        };
        let add_type = |tset: &mut Vec<String>, sset: &mut Vec<String>, d: &str| {
            add_str(sset, d);
            if !tset.iter().any(|x| x == d) {
                tset.push(d.to_string());
            }
        };

        for c in &self.classes {
            add_type(&mut type_set, &mut string_set, &c.descriptor);
            if let Some(sup) = &c.super_descriptor {
                add_type(&mut type_set, &mut string_set, sup);
            }
            for iface in &c.interfaces {
                add_type(&mut type_set, &mut string_set, iface);
            }
            if let Some(src) = &c.source_file {
                add_str(&mut string_set, src);
            }
            for f in &c.fields {
                add_str(&mut string_set, &f.name);
                add_type(&mut type_set, &mut string_set, &f.ty);
            }
            for m in &c.methods {
                add_str(&mut string_set, &m.name);
                add_type(&mut type_set, &mut string_set, &m.return_type);
                for p in &m.params {
                    add_type(&mut type_set, &mut string_set, p);
                }
                let shorty = make_shorty(&m.return_type, &m.params);
                add_str(&mut string_set, &shorty);
                let key = (shorty, m.return_type.clone(), m.params.clone());
                if !proto_set.contains(&key) {
                    proto_set.push(key);
                }
            }
        }

        string_set.sort();
        type_set.sort();
        proto_set.sort();

        let str_idx = |s: &str| -> u32 { string_set.iter().position(|x| x == s).unwrap() as u32 };
        let type_idx = |d: &str| -> u32 { type_set.iter().position(|x| x == d).unwrap() as u32 };
        let proto_idx = |ret: &str, params: &[String]| -> u32 {
            let shorty = make_shorty(ret, params);
            proto_set
                .iter()
                .position(|p| p.0 == shorty && p.1 == ret && p.2 == params)
                .unwrap() as u32
        };

        // Collect unique field_ids and method_ids in canonical DEX sort order.
        let mut field_ids: Vec<(u16, u16, u32)> = Vec::new();
        let mut method_ids: Vec<(u16, u16, u32)> = Vec::new();
        for c in &self.classes {
            let cidx = type_idx(&c.descriptor) as u16;
            for f in &c.fields {
                let item = (cidx, type_idx(&f.ty) as u16, str_idx(&f.name));
                if !field_ids.contains(&item) {
                    field_ids.push(item);
                }
            }
            for m in &c.methods {
                let item = (
                    cidx,
                    proto_idx(&m.return_type, &m.params) as u16,
                    str_idx(&m.name),
                );
                if !method_ids.contains(&item) {
                    method_ids.push(item);
                }
            }
        }
        field_ids.sort();
        method_ids.sort();

        let header_size = 112usize;
        let string_ids_off = header_size;
        let type_ids_off = string_ids_off + string_set.len() * 4;
        let proto_ids_off = type_ids_off + type_set.len() * 4;
        let field_ids_off = proto_ids_off + proto_set.len() * 12;
        let method_ids_off = field_ids_off + field_ids.len() * 8;
        let class_defs_off = method_ids_off + method_ids.len() * 8;
        let data_off = class_defs_off + self.classes.len() * 32;

        let mut data = Vec::new();
        let alloc_data = |buf: &mut Vec<u8>, align: usize| -> u32 {
            while !(data_off + buf.len()).is_multiple_of(align) {
                buf.push(0);
            }
            (data_off + buf.len()) as u32
        };

        // 1. Write string_data_items (MUTF-8)
        let mut string_offs = Vec::with_capacity(string_set.len());
        for s in &string_set {
            let off = alloc_data(&mut data, 1);
            string_offs.push(off);
            let utf16_len = s.encode_utf16().count() as u32;
            write_uleb128(&mut data, utf16_len);
            encode_mutf8(&mut data, s);
            data.push(0);
        }

        // 2. Write proto parameter type_lists
        let mut proto_param_offs = Vec::with_capacity(proto_set.len());
        for (_, _, params) in &proto_set {
            if params.is_empty() {
                proto_param_offs.push(0u32);
            } else {
                let off = alloc_data(&mut data, 4);
                proto_param_offs.push(off);
                data.extend_from_slice(&(params.len() as u32).to_le_bytes());
                for p in params {
                    data.extend_from_slice(&(type_idx(p) as u16).to_le_bytes());
                }
            }
        }

        // 3. Write class interfaces, code_items, and class_data_items
        let mut class_iface_offs = Vec::with_capacity(self.classes.len());
        let mut class_data_offs = Vec::with_capacity(self.classes.len());

        for c in &self.classes {
            if c.interfaces.is_empty() {
                class_iface_offs.push(0u32);
            } else {
                let off = alloc_data(&mut data, 4);
                class_iface_offs.push(off);
                data.extend_from_slice(&(c.interfaces.len() as u32).to_le_bytes());
                for iface in &c.interfaces {
                    data.extend_from_slice(&(type_idx(iface) as u16).to_le_bytes());
                }
            }

            if c.fields.is_empty() && c.methods.is_empty() {
                class_data_offs.push(0u32);
                continue;
            }

            let cidx = type_idx(&c.descriptor) as u16;
            let mut static_fields: Vec<(u32, u32)> = Vec::new();
            let mut instance_fields: Vec<(u32, u32)> = Vec::new();
            for f in &c.fields {
                let key = (cidx, type_idx(&f.ty) as u16, str_idx(&f.name));
                let fidx = field_ids.iter().position(|x| x == &key).unwrap() as u32;
                if f.is_static {
                    static_fields.push((fidx, f.access_flags));
                } else {
                    instance_fields.push((fidx, f.access_flags));
                }
            }
            static_fields.sort_by_key(|x| x.0);
            instance_fields.sort_by_key(|x| x.0);

            let mut direct_methods: Vec<(u32, u32, u32)> = Vec::new();
            let mut virtual_methods: Vec<(u32, u32, u32)> = Vec::new();
            for m in &c.methods {
                let key = (
                    cidx,
                    proto_idx(&m.return_type, &m.params) as u16,
                    str_idx(&m.name),
                );
                let midx = method_ids.iter().position(|x| x == &key).unwrap() as u32;
                let code_off = if m.insns.is_empty() {
                    0u32
                } else {
                    let off = alloc_data(&mut data, 4);
                    data.extend_from_slice(&m.registers_size.to_le_bytes());
                    data.extend_from_slice(&m.ins_size.to_le_bytes());
                    data.extend_from_slice(&0u16.to_le_bytes()); // outs_size
                    data.extend_from_slice(&m.tries_size.to_le_bytes());
                    data.extend_from_slice(&0u32.to_le_bytes()); // debug_info_off
                    data.extend_from_slice(&(m.insns.len() as u32).to_le_bytes());
                    for &u in &m.insns {
                        data.extend_from_slice(&u.to_le_bytes());
                    }
                    off
                };
                if m.is_direct {
                    direct_methods.push((midx, m.access_flags, code_off));
                } else {
                    virtual_methods.push((midx, m.access_flags, code_off));
                }
            }
            direct_methods.sort_by_key(|x| x.0);
            virtual_methods.sort_by_key(|x| x.0);

            let cd_off = alloc_data(&mut data, 1);
            class_data_offs.push(cd_off);
            write_uleb128(&mut data, static_fields.len() as u32);
            write_uleb128(&mut data, instance_fields.len() as u32);
            write_uleb128(&mut data, direct_methods.len() as u32);
            write_uleb128(&mut data, virtual_methods.len() as u32);

            write_encoded_fields(&mut data, &static_fields);
            write_encoded_fields(&mut data, &instance_fields);
            write_encoded_methods(&mut data, &direct_methods);
            write_encoded_methods(&mut data, &virtual_methods);
        }

        while !(data_off + data.len()).is_multiple_of(4) {
            data.push(0);
        }
        let file_size = (data_off + data.len()) as u32;

        let mut out = Vec::with_capacity(file_size as usize);
        // Header (112 bytes)
        out.extend_from_slice(b"dex\n");
        out.extend_from_slice(&self.version);
        out.push(0);
        out.extend_from_slice(&0u32.to_le_bytes()); // checksum placeholder
        out.extend_from_slice(&[0u8; 20]); // sha1 placeholder
        out.extend_from_slice(&file_size.to_le_bytes());
        out.extend_from_slice(&(header_size as u32).to_le_bytes());
        out.extend_from_slice(&0x1234_5678u32.to_le_bytes()); // endian tag
        out.extend_from_slice(&0u32.to_le_bytes()); // link_size
        out.extend_from_slice(&0u32.to_le_bytes()); // link_off
        out.extend_from_slice(&0u32.to_le_bytes()); // map_off
        out.extend_from_slice(&(string_set.len() as u32).to_le_bytes());
        out.extend_from_slice(&(string_ids_off as u32).to_le_bytes());
        out.extend_from_slice(&(type_set.len() as u32).to_le_bytes());
        out.extend_from_slice(&(type_ids_off as u32).to_le_bytes());
        out.extend_from_slice(&(proto_set.len() as u32).to_le_bytes());
        out.extend_from_slice(&(proto_ids_off as u32).to_le_bytes());
        out.extend_from_slice(&(field_ids.len() as u32).to_le_bytes());
        out.extend_from_slice(&(field_ids_off as u32).to_le_bytes());
        out.extend_from_slice(&(method_ids.len() as u32).to_le_bytes());
        out.extend_from_slice(&(method_ids_off as u32).to_le_bytes());
        out.extend_from_slice(&(self.classes.len() as u32).to_le_bytes());
        out.extend_from_slice(&(class_defs_off as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data_off as u32).to_le_bytes());

        // Tables
        for off in string_offs {
            out.extend_from_slice(&off.to_le_bytes());
        }
        for d in &type_set {
            out.extend_from_slice(&str_idx(d).to_le_bytes());
        }
        for (i, (shorty, ret, _)) in proto_set.iter().enumerate() {
            out.extend_from_slice(&str_idx(shorty).to_le_bytes());
            out.extend_from_slice(&type_idx(ret).to_le_bytes());
            out.extend_from_slice(&proto_param_offs[i].to_le_bytes());
        }
        for &(cidx, tidx, nidx) in &field_ids {
            out.extend_from_slice(&cidx.to_le_bytes());
            out.extend_from_slice(&tidx.to_le_bytes());
            out.extend_from_slice(&nidx.to_le_bytes());
        }
        for &(cidx, pidx, nidx) in &method_ids {
            out.extend_from_slice(&cidx.to_le_bytes());
            out.extend_from_slice(&pidx.to_le_bytes());
            out.extend_from_slice(&nidx.to_le_bytes());
        }
        for (i, c) in self.classes.iter().enumerate() {
            out.extend_from_slice(&type_idx(&c.descriptor).to_le_bytes());
            out.extend_from_slice(&c.access_flags.to_le_bytes());
            let sup = c
                .super_descriptor
                .as_deref()
                .map(&type_idx)
                .unwrap_or(0xffff_ffff);
            out.extend_from_slice(&sup.to_le_bytes());
            out.extend_from_slice(&class_iface_offs[i].to_le_bytes());
            let src = c
                .source_file
                .as_deref()
                .map(&str_idx)
                .unwrap_or(0xffff_ffff);
            out.extend_from_slice(&src.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes()); // annotations_off
            out.extend_from_slice(&class_data_offs[i].to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes()); // static_values_off
        }

        out.extend_from_slice(&data);

        // Compute real SHA-1 signature over bytes [32..] then Adler-32 checksum over bytes [12..]
        let sha1 = sha1_bytes(&out[32..]);
        out[12..32].copy_from_slice(&sha1);
        let csum = adler32(&out[12..]);
        out[8..12].copy_from_slice(&csum.to_le_bytes());
        out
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

fn write_encoded_fields(out: &mut Vec<u8>, items: &[(u32, u32)]) {
    let mut prev = 0u32;
    for &(idx, flags) in items {
        write_uleb128(out, idx - prev);
        write_uleb128(out, flags);
        prev = idx;
    }
}

fn write_encoded_methods(out: &mut Vec<u8>, items: &[(u32, u32, u32)]) {
    let mut prev = 0u32;
    for &(idx, flags, code_off) in items {
        write_uleb128(out, idx - prev);
        write_uleb128(out, flags);
        write_uleb128(out, code_off);
        prev = idx;
    }
}

fn encode_mutf8(out: &mut Vec<u8>, s: &str) {
    for unit in s.encode_utf16() {
        if unit != 0 && unit <= 0x007f {
            out.push(unit as u8);
        } else if unit <= 0x07ff {
            out.push(0xc0 | ((unit >> 6) as u8));
            out.push(0x80 | ((unit & 0x3f) as u8));
        } else {
            out.push(0xe0 | ((unit >> 12) as u8));
            out.push(0x80 | (((unit >> 6) & 0x3f) as u8));
            out.push(0x80 | ((unit & 0x3f) as u8));
        }
    }
}

fn make_shorty(ret: &str, params: &[String]) -> String {
    let to_char = |d: &str| match d.as_bytes().first().copied().unwrap_or(b'L') {
        b'[' | b'L' => 'L',
        c => c as char,
    };
    let mut s = String::with_capacity(1 + params.len());
    s.push(to_char(ret));
    for p in params {
        s.push(to_char(p));
    }
    s
}

fn adler32(bytes: &[u8]) -> u32 {
    const MOD: u32 = 65521;
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for &byte in bytes {
        a = (a + byte as u32) % MOD;
        b = (b + a) % MOD;
    }
    (b << 16) | a
}

fn sha1_bytes(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xefcd_ab89,
        0x98ba_dcfe,
        0x1032_5476,
        0xc3d2_e1f0,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for block in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5a82_7999),
                20..=39 => (b ^ c ^ d, 0x6ed9_eba1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc),
                _ => (b ^ c ^ d, 0xca62_c1d6),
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
    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

// ---------------------------------------------------------------------------
// Ready-made Fixture Presets
// ---------------------------------------------------------------------------

pub fn sample_manifest_axml(malformed: bool) -> Vec<u8> {
    let mut b = SyntheticAxmlBuilder::new();
    if malformed {
        b.use_utf16_pool()
            .wipe_attr_name("name")
            .wipe_attr_name("exported")
            .inject_unknown_chunk(0x0999, vec![0xde, 0xad, 0xbe, 0xef]);
    }
    b.start(
        "manifest",
        vec![
            AxmlAttrSpec {
                android_ns: false,
                name: "package".into(),
                res_id: None,
                value: AxmlVal::Str("com.fe.demo".into()),
            },
            AxmlAttrSpec {
                android_ns: true,
                name: "versionCode".into(),
                res_id: Some(0x0101_021b),
                value: AxmlVal::IntDec(42),
            },
            AxmlAttrSpec {
                android_ns: true,
                name: "versionName".into(),
                res_id: Some(0x0101_021c),
                value: AxmlVal::Str("2.1.0".into()),
            },
        ],
    );
    b.start(
        "uses-sdk",
        vec![
            AxmlAttrSpec {
                android_ns: true,
                name: "minSdkVersion".into(),
                res_id: Some(0x0101_020c),
                value: AxmlVal::IntDec(24),
            },
            AxmlAttrSpec {
                android_ns: true,
                name: "targetSdkVersion".into(),
                res_id: Some(0x0101_0270),
                value: AxmlVal::IntDec(34),
            },
        ],
    )
    .end("uses-sdk");

    b.start(
        "uses-permission",
        vec![AxmlAttrSpec {
            android_ns: true,
            name: "name".into(),
            res_id: Some(0x0101_0003),
            value: AxmlVal::Str("android.permission.INTERNET".into()),
        }],
    )
    .end("uses-permission");

    b.start(
        "application",
        vec![
            AxmlAttrSpec {
                android_ns: true,
                name: "name".into(),
                res_id: Some(0x0101_0003),
                value: AxmlVal::Str(".DemoApp".into()),
            },
            AxmlAttrSpec {
                android_ns: true,
                name: "label".into(),
                res_id: Some(0x0101_0001),
                value: AxmlVal::Str("FE Demo".into()),
            },
            AxmlAttrSpec {
                android_ns: true,
                name: "debuggable".into(),
                res_id: Some(0x0101_000f),
                value: AxmlVal::Bool(false),
            },
            AxmlAttrSpec {
                android_ns: true,
                name: "usesCleartextTraffic".into(),
                res_id: Some(0x0101_04ec),
                value: AxmlVal::Bool(true),
            },
        ],
    );

    // Activity with explicit exported=true and a browsable VIEW deeplink
    b.start(
        "activity",
        vec![
            AxmlAttrSpec {
                android_ns: true,
                name: "name".into(),
                res_id: Some(0x0101_0003),
                value: AxmlVal::Str(".ui.MainActivity".into()),
            },
            AxmlAttrSpec {
                android_ns: true,
                name: "exported".into(),
                res_id: Some(0x0101_0010),
                value: AxmlVal::Bool(true),
            },
        ],
    );
    b.start("intent-filter", vec![]);
    b.start(
        "action",
        vec![AxmlAttrSpec {
            android_ns: true,
            name: "name".into(),
            res_id: Some(0x0101_0003),
            value: AxmlVal::Str("android.intent.action.VIEW".into()),
        }],
    )
    .end("action");
    b.start(
        "category",
        vec![AxmlAttrSpec {
            android_ns: true,
            name: "name".into(),
            res_id: Some(0x0101_0003),
            value: AxmlVal::Str("android.intent.category.BROWSABLE".into()),
        }],
    )
    .end("category");
    b.start(
        "data",
        vec![
            AxmlAttrSpec {
                android_ns: true,
                name: "scheme".into(),
                res_id: Some(0x0101_0027),
                value: AxmlVal::Str("fedemo".into()),
            },
            AxmlAttrSpec {
                android_ns: true,
                name: "host".into(),
                res_id: Some(0x0101_0028),
                value: AxmlVal::Str("open".into()),
            },
            AxmlAttrSpec {
                android_ns: true,
                name: "pathPrefix".into(),
                res_id: Some(0x0101_002b),
                value: AxmlVal::Str("/item".into()),
            },
        ],
    )
    .end("data");
    b.end("intent-filter");
    b.end("activity");

    // Service with intent-filter and NO exported attribute (default exported)
    b.start(
        "service",
        vec![AxmlAttrSpec {
            android_ns: true,
            name: "name".into(),
            res_id: Some(0x0101_0003),
            value: AxmlVal::Str("com.fe.demo.SyncService".into()),
        }],
    );
    b.start("intent-filter", vec![])
        .start(
            "action",
            vec![AxmlAttrSpec {
                android_ns: true,
                name: "name".into(),
                res_id: Some(0x0101_0003),
                value: AxmlVal::Str("com.fe.demo.ACTION_SYNC".into()),
            }],
        )
        .end("action")
        .end("intent-filter");
    b.end("service");

    // Provider with unset exported (private on targetSdk 34)
    b.start(
        "provider",
        vec![
            AxmlAttrSpec {
                android_ns: true,
                name: "name".into(),
                res_id: Some(0x0101_0003),
                value: AxmlVal::Str(".DataProvider".into()),
            },
            AxmlAttrSpec {
                android_ns: true,
                name: "authorities".into(),
                res_id: Some(0x0101_0018),
                value: AxmlVal::Str("com.fe.demo.provider".into()),
            },
        ],
    )
    .end("provider");

    b.end("application");
    b.end("manifest");
    b.build()
}

pub fn sample_primary_dex() -> Vec<u8> {
    let mut b = SyntheticDexBuilder::new().with_version(*b"039");
    b.add_string("hello\0mutf8🚀");
    b.add_class(DexClassSpec {
        descriptor: "Lcom/fe/demo/ui/MainActivity;".into(),
        super_descriptor: Some("Landroid/app/Activity;".into()),
        interfaces: vec!["Ljava/lang/Runnable;".into()],
        source_file: Some("MainActivity.java".into()),
        access_flags: 0x0001, // public
        fields: vec![
            DexFieldSpec {
                name: "TAG".into(),
                ty: "Ljava/lang/String;".into(),
                access_flags: 0x0019, // public static final
                is_static: true,
            },
            DexFieldSpec {
                name: "counter".into(),
                ty: "I".into(),
                access_flags: 0x0002, // private
                is_static: false,
            },
        ],
        methods: vec![
            DexMethodSpec {
                name: "<init>".into(),
                params: vec![],
                return_type: "V".into(),
                access_flags: 0x10001, // public constructor
                is_direct: true,
                insns: vec![0x000e], // return-void
                registers_size: 1,
                ins_size: 1,
                tries_size: 0,
            },
            DexMethodSpec {
                name: "onCreate".into(),
                params: vec!["Landroid/os/Bundle;".into()],
                return_type: "V".into(),
                access_flags: 0x0004, // protected
                is_direct: false,
                insns: vec![0x000e, 0x0000],
                registers_size: 2,
                ins_size: 2,
                tries_size: 1,
            },
            DexMethodSpec {
                name: "nativeSign".into(),
                params: vec!["[B".into()],
                return_type: "Ljava/lang/String;".into(),
                access_flags: 0x0101, // public native
                is_direct: false,
                insns: vec![],
                registers_size: 0,
                ins_size: 0,
                tries_size: 0,
            },
        ],
    });
    b.add_class(DexClassSpec {
        descriptor: "Lcom/fe/demo/SyncService;".into(),
        super_descriptor: Some("Landroid/app/Service;".into()),
        interfaces: vec![],
        source_file: Some("SyncService.java".into()),
        access_flags: 0x0001,
        fields: vec![],
        methods: vec![DexMethodSpec {
            name: "onBind".into(),
            params: vec!["Landroid/content/Intent;".into()],
            return_type: "Landroid/os/IBinder;".into(),
            access_flags: 0x0001,
            is_direct: false,
            insns: vec![0x0012, 0x0011], // const/4 v0, 0; return-object v0
            registers_size: 2,
            ins_size: 2,
            tries_size: 0,
        }],
    });
    b.build()
}

/// Synthetic DEX containing rich branching, loop, resource-ID constant, string-ref,
/// field-access, and method-call Dalvik bytecode for testing disassembler, CFG, XRefs, and decompiler.
pub fn sample_bytecode_dex() -> Vec<u8> {
    // First determine string/field/method indices by building with a known deterministic set:
    // Class: Lcom/fe/demo/Logic;
    // Method `helper()I`: const/4 v0, 7; return v0
    // Method `check(I)I`:
    //   0000: if-eqz p1(v3), +5 (target 0005)
    //   0002: const v0, 0x7f010000          (width 3: 0x0014, 0x0000, 0x7f01)
    //   0005: const-string v1, string#0     (width 2: 0x011a, 0x0000)
    //   0007: add-int/lit8 v0, v3, 1        (width 2: 0x00d8, 0x0103)
    //   0009: return v0                     (width 1: 0x000f)
    // Wait: let's make branch targets exact PCs!
    //   pc=0 (w=2): if-eqz v3, +5  -> pc=5  [0x0338, 0x0005]
    //   pc=2 (w=3): const v0, 0x7f010000    [0x0014, 0x0000, 0x7f01]
    //   pc=5 (w=2): const-string v1, str#0  [0x011a, 0x0000]
    //   pc=7 (w=2): add-int/lit8 v0, v3, 1  [0x00d8, 0x0103]
    //   pc=9 (w=1): return v0               [0x000f]
    // And loop method `sum(I)I`: (regs=4: v0=sum, v1=i, v2=this, v3=n)
    //   pc=0 (w=1): const/4 v0, 0           [0x0012]
    //   pc=1 (w=1): const/4 v1, 0           [0x0112]
    //   pc=2 (w=2): if-ge v1, v3, +4 (pc=6) [0x3135, 0x0004]
    //   pc=4 (w=1): add-int/2addr v0, v1    [0x10b0]
    //   pc=5 (w=2): add-int/lit8 v1, v1, 1  [0x01d8, 0x0101] -> wait pc=5+2=7, so let's recompute!
    //   pc=2 (w=2): if-ge v1, v3, +6 (pc=8) [0x3135, 0x0006]
    //   pc=4 (w=1): add-int/2addr v0, v1    [0x10b0]
    //   pc=5 (w=2): add-int/lit8 v1, v1, 1  [0x01d8, 0x0101]
    //   pc=7 (w=1): goto -5 (pc=2)          [0xfb28]
    //   pc=8 (w=1): return v0               [0x000f]
    let mut b = SyntheticDexBuilder::new().with_version(*b"039");
    b.add_string("API_SECRET_HINT");
    b.add_class(DexClassSpec {
        descriptor: "Lcom/fe/demo/Logic;".into(),
        super_descriptor: Some("Ljava/lang/Object;".into()),
        interfaces: vec![],
        source_file: Some("Logic.java".into()),
        access_flags: 0x0001,
        fields: vec![DexFieldSpec {
            name: "flag".into(),
            ty: "I".into(),
            access_flags: 0x0002,
            is_static: false,
        }],
        methods: vec![
            DexMethodSpec {
                name: "check".into(),
                params: vec!["I".into()],
                return_type: "I".into(),
                access_flags: 0x0001,
                is_direct: false,
                insns: vec![
                    0x0338, 0x0005, // if-eqz v3, +5 -> 0005
                    0x0014, 0x0000, 0x7f01, // const v0, 0x7f010000
                    0x011a, 0x0000, // const-string v1, string#0
                    0x00d8, 0x0103, // add-int/lit8 v0, v3, 1
                    0x000f, // return v0
                ],
                registers_size: 4,
                ins_size: 2,
                tries_size: 0,
            },
            DexMethodSpec {
                name: "sum".into(),
                params: vec!["I".into()],
                return_type: "I".into(),
                access_flags: 0x0001,
                is_direct: false,
                insns: vec![
                    0x0012, // const/4 v0, 0
                    0x0112, // const/4 v1, 0
                    0x3135, 0x0006, // if-ge v1, v3, +6 -> 0008
                    0x10b0, // add-int/2addr v0, v1
                    0x01d8, 0x0101, // add-int/lit8 v1, v1, 1
                    0xfb28, // goto -5 -> 0002
                    0x000f, // return v0
                ],
                registers_size: 4,
                ins_size: 2,
                tries_size: 0,
            },
        ],
    });
    b.build()
}

pub fn sample_secondary_dex() -> Vec<u8> {
    let mut b = SyntheticDexBuilder::new().with_version(*b"041");
    b.add_class(DexClassSpec {
        descriptor: "Lcom/fe/demo/net/ApiClient;".into(),
        super_descriptor: Some("Ljava/lang/Object;".into()),
        interfaces: vec![],
        source_file: Some("ApiClient.kt".into()),
        access_flags: 0x0011, // public final
        fields: vec![DexFieldSpec {
            name: "baseUrl".into(),
            ty: "Ljava/lang/String;".into(),
            access_flags: 0x0012, // private final
            is_static: false,
        }],
        methods: vec![DexMethodSpec {
            name: "fetch".into(),
            params: vec!["Ljava/lang/String;".into(), "I".into()],
            return_type: "Z".into(),
            access_flags: 0x0001,
            is_direct: false,
            insns: vec![0x0012, 0x000f],
            registers_size: 3,
            ins_size: 3,
            tries_size: 0,
        }],
    });
    b.build()
}

pub fn sample_netsec_xml() -> Vec<u8> {
    let mut b = SyntheticAxmlBuilder::new();
    b.start("network-security-config", vec![])
        .start(
            "base-config",
            vec![AxmlAttrSpec {
                android_ns: false,
                name: "cleartextTrafficPermitted".into(),
                res_id: None,
                value: AxmlVal::Bool(false),
            }],
        )
        .end("base-config")
        .end("network-security-config");
    b.build()
}

/// Builds a synthetic `resources.arsc` exercising:
/// - Type 1 (`string`): classic 32-bit offsets with both `default` and `zh-rCN` configs
/// - Type 2 (`xml`): Android 12 `FLAG_SPARSE` (entry idx 7) + 1 intentionally corrupted offset
/// - Type 3 (`bool`): Android 13/14 `FLAG_OFFSET16` (entry idx 1)
/// - Type 4 (`integer`): Android 15 `FLAG_COMPACT` (8-byte packed entry)
/// - Type 5 (`style`): complex `ResTable_map_entry` bag with parent reference
pub fn sample_modern_arsc(inject_corrupt: bool) -> Vec<u8> {
    let global_strings = vec![
        "FE Demo".to_string(),
        "FE 演示".to_string(),
        "res/xml/network_security_config.xml".to_string(),
        "#1a73e8".to_string(),
    ];
    let global_pool = build_string_pool(&global_strings, true);

    let type_names = vec![
        "string".to_string(),
        "xml".to_string(),
        "bool".to_string(),
        "integer".to_string(),
        "style".to_string(),
    ];
    let key_names = vec![
        "app_name".to_string(),
        "network_security_config".to_string(),
        "enable_tls_pin".to_string(),
        "api_timeout_ms".to_string(),
        "AppTheme".to_string(),
    ];
    let type_pool = build_string_pool(&type_names, true);
    let key_pool = build_string_pool(&key_names, true);

    // Helper: make a 48-byte ResTable_config with optional language/country
    let make_config = |lang: [u8; 2], country: [u8; 2]| -> Vec<u8> {
        let mut cfg = vec![0u8; 48];
        cfg[0..4].copy_from_slice(&48u32.to_le_bytes());
        cfg[8..10].copy_from_slice(&lang);
        cfg[10..12].copy_from_slice(&country);
        cfg
    };

    // Helper: wrap a ResTable_type chunk
    let make_type_chunk =
        |type_id: u8, flags: u8, entry_count: u32, cfg: &[u8], offsets: &[u8], data: &[u8]| {
            let hdr_size = (20 + cfg.len()) as u16;
            let entries_start = hdr_size as u32 + offsets.len() as u32;
            let total_size = entries_start + data.len() as u32;
            let mut out = Vec::with_capacity(total_size as usize);
            out.extend_from_slice(&0x0201u16.to_le_bytes());
            out.extend_from_slice(&hdr_size.to_le_bytes());
            out.extend_from_slice(&total_size.to_le_bytes());
            out.push(type_id);
            out.push(flags);
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&entry_count.to_le_bytes());
            out.extend_from_slice(&entries_start.to_le_bytes());
            out.extend_from_slice(cfg);
            out.extend_from_slice(offsets);
            out.extend_from_slice(data);
            out
        };

    // Helper: classic 16-byte simple entry (8B ResTable_entry + 8B Res_value)
    let make_simple_entry = |key_idx: u32, val_type: u8, val_data: u32| -> Vec<u8> {
        let mut e = Vec::with_capacity(16);
        e.extend_from_slice(&8u16.to_le_bytes());
        e.extend_from_slice(&0u16.to_le_bytes());
        e.extend_from_slice(&key_idx.to_le_bytes());
        e.extend_from_slice(&8u16.to_le_bytes());
        e.push(0);
        e.push(val_type);
        e.extend_from_slice(&val_data.to_le_bytes());
        e
    };

    // 1a. string/app_name (default = "FE Demo")
    let t1_def = make_type_chunk(
        1,
        0,
        1,
        &make_config([0, 0], [0, 0]),
        &0u32.to_le_bytes(),
        &make_simple_entry(0, 0x03, 0),
    );
    // 1b. string/app_name (zh-rCN = "FE 演示")
    let t1_zh = make_type_chunk(
        1,
        0,
        1,
        &make_config(*b"zh", *b"CN"),
        &0u32.to_le_bytes(),
        &make_simple_entry(0, 0x03, 1),
    );

    // 2. xml/network_security_config (FLAG_SPARSE = 0x01, idx=7 -> offset 0, idx=9 -> corrupted out-of-bounds offset!)
    let mut sparse_offs = Vec::new();
    sparse_offs.extend_from_slice(&7u16.to_le_bytes());
    sparse_offs.extend_from_slice(&0u16.to_le_bytes());
    let sparse_count = if inject_corrupt {
        sparse_offs.extend_from_slice(&9u16.to_le_bytes());
        sparse_offs.extend_from_slice(&0x1000u16.to_le_bytes()); // intentionally OOB to test isolation!
        2
    } else {
        1
    };
    let t2_sparse = make_type_chunk(
        2,
        0x01,
        sparse_count,
        &make_config([0, 0], [0, 0]),
        &sparse_offs,
        &make_simple_entry(1, 0x03, 2),
    );

    // 3. bool/enable_tls_pin (FLAG_OFFSET16 = 0x02, idx=0 NO_ENTRY, idx=1 -> offset 0)
    let mut off16_table = Vec::new();
    off16_table.extend_from_slice(&0xffffu16.to_le_bytes());
    off16_table.extend_from_slice(&0u16.to_le_bytes());
    let t3_off16 = make_type_chunk(
        3,
        0x02,
        2,
        &make_config([0, 0], [0, 0]),
        &off16_table,
        &make_simple_entry(2, 0x12, 0xffff_ffff),
    );

    // 4. integer/api_timeout_ms (Android 15 FLAG_COMPACT = 0x0008, data_type = 0x10 in high byte)
    let mut compact_entry = Vec::with_capacity(8);
    compact_entry.extend_from_slice(&3u16.to_le_bytes()); // key_idx = 3 ("api_timeout_ms")
    let compact_flags: u16 = 0x0008 | (0x10u16 << 8);
    compact_entry.extend_from_slice(&compact_flags.to_le_bytes());
    compact_entry.extend_from_slice(&15000u32.to_le_bytes());
    let t4_compact = make_type_chunk(
        4,
        0,
        1,
        &make_config([0, 0], [0, 0]),
        &0u32.to_le_bytes(),
        &compact_entry,
    );

    // 5. style/AppTheme (complex bag entry with parent = 0x01030224)
    let mut bag = Vec::new();
    bag.extend_from_slice(&16u16.to_le_bytes()); // entry header size
    bag.extend_from_slice(&0x0001u16.to_le_bytes()); // FLAG_COMPLEX
    bag.extend_from_slice(&4u32.to_le_bytes()); // key_idx = 4 ("AppTheme")
    bag.extend_from_slice(&0x0103_0224u32.to_le_bytes()); // parent
    bag.extend_from_slice(&1u32.to_le_bytes()); // count = 1
    // Bag item (12 bytes): name_id (4) + Res_value (8)
    bag.extend_from_slice(&0x0101_0063u32.to_le_bytes());
    bag.extend_from_slice(&8u16.to_le_bytes());
    bag.push(0);
    bag.push(0x03); // string "#1a73e8"
    bag.extend_from_slice(&3u32.to_le_bytes());
    let t5_bag = make_type_chunk(
        5,
        0,
        1,
        &make_config([0, 0], [0, 0]),
        &0u32.to_le_bytes(),
        &bag,
    );

    // Assemble RES_TABLE_PACKAGE_TYPE (header = 288 bytes)
    let pkg_header_size = 288u16;
    let type_strings_off = pkg_header_size as u32;
    let key_strings_off = type_strings_off + type_pool.len() as u32;
    let mut pkg_body = Vec::new();
    pkg_body.extend_from_slice(&type_pool);
    pkg_body.extend_from_slice(&key_pool);
    pkg_body.extend_from_slice(&t1_def);
    pkg_body.extend_from_slice(&t1_zh);
    pkg_body.extend_from_slice(&t2_sparse);
    pkg_body.extend_from_slice(&t3_off16);
    pkg_body.extend_from_slice(&t4_compact);
    pkg_body.extend_from_slice(&t5_bag);

    let pkg_size = pkg_header_size as u32 + pkg_body.len() as u32;
    let mut pkg = Vec::with_capacity(pkg_size as usize);
    pkg.extend_from_slice(&0x0200u16.to_le_bytes());
    pkg.extend_from_slice(&pkg_header_size.to_le_bytes());
    pkg.extend_from_slice(&pkg_size.to_le_bytes());
    pkg.extend_from_slice(&0x7fu32.to_le_bytes()); // pkg id
    // 128 UTF-16 code units (256 bytes) for package name
    let mut name_buf = [0u8; 256];
    for (i, unit) in "com.fe.demo".encode_utf16().enumerate() {
        name_buf[i * 2..i * 2 + 2].copy_from_slice(&unit.to_le_bytes());
    }
    pkg.extend_from_slice(&name_buf);
    pkg.extend_from_slice(&type_strings_off.to_le_bytes());
    pkg.extend_from_slice(&0u32.to_le_bytes()); // lastPublicType
    pkg.extend_from_slice(&key_strings_off.to_le_bytes());
    pkg.extend_from_slice(&0u32.to_le_bytes()); // lastPublicKey
    pkg.extend_from_slice(&0u32.to_le_bytes()); // typeIdOffset
    pkg.extend_from_slice(&pkg_body);

    // Assemble RES_TABLE_TYPE root (header = 12 bytes)
    let total_size = (12 + global_pool.len() + pkg.len()) as u32;
    let mut out = Vec::with_capacity(total_size as usize);
    out.extend_from_slice(&0x0002u16.to_le_bytes());
    out.extend_from_slice(&12u16.to_le_bytes());
    out.extend_from_slice(&total_size.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes()); // packageCount
    out.extend_from_slice(&global_pool);
    out.extend_from_slice(&pkg);
    out
}

pub fn minimal_valid_apk() -> Vec<u8> {
    let cert_der = sample_x509_der();
    let pkcs7 = wrap_pkcs7_signed_data(&cert_der);
    let mut apk = SyntheticApkBuilder::new();
    apk.add_deflated("AndroidManifest.xml", &sample_manifest_axml(false))
        .add_deflated("resources.arsc", &sample_modern_arsc(false))
        .add_deflated("res/xml/network_security_config.xml", &sample_netsec_xml())
        .add_stored("classes.dex", &sample_primary_dex())
        .add_deflated("classes2.dex", &sample_secondary_dex())
        .add_stored("lib/arm64-v8a/libdemo.so", &sample_arm64_so())
        .add_deflated("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\r\n")
        .add_deflated("META-INF/CERT.SF", b"Signature-Version: 1.0\r\n")
        .add_stored("META-INF/CERT.RSA", &pkcs7)
        .with_apk_sig_block_magic();
    apk.build()
}

fn der_wrap(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 6);
    out.push(tag);
    if content.len() < 0x80 {
        out.push(content.len() as u8);
    } else if content.len() <= 0xff {
        out.push(0x81);
        out.push(content.len() as u8);
    } else {
        out.push(0x82);
        out.extend_from_slice(&(content.len() as u16).to_be_bytes());
    }
    out.extend_from_slice(content);
    out
}

fn der_oid(encoded: &[u8]) -> Vec<u8> {
    der_wrap(0x06, encoded)
}

fn der_rdn(oid_bytes: &[u8], value: &str) -> Vec<u8> {
    let mut atv = Vec::new();
    atv.extend_from_slice(&der_oid(oid_bytes));
    atv.extend_from_slice(&der_wrap(0x0c, value.as_bytes())); // UTF8String
    der_wrap(0x31, &der_wrap(0x30, &atv))
}

/// Builds a structurally valid synthetic X.509 v3 DER certificate (`CN=FE Demo Signer, O=FE Project`).
pub fn sample_x509_der() -> Vec<u8> {
    // sha256WithRSAEncryption: 1.2.840.113549.1.1.11
    let sha256_rsa_oid = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
    // rsaEncryption: 1.2.840.113549.1.1.1
    let rsa_oid = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];

    let mut sig_alg_body = der_oid(&sha256_rsa_oid);
    sig_alg_body.extend_from_slice(&[0x05, 0x00]); // NULL
    let sig_alg = der_wrap(0x30, &sig_alg_body);

    let mut dn_body = Vec::new();
    dn_body.extend_from_slice(&der_rdn(&[0x55, 0x04, 0x03], "FE Demo Signer")); // CN
    dn_body.extend_from_slice(&der_rdn(&[0x55, 0x04, 0x0a], "FE Project")); // O
    let dn = der_wrap(0x30, &dn_body);

    let mut validity_body = Vec::new();
    validity_body.extend_from_slice(&der_wrap(0x17, b"250101000000Z"));
    validity_body.extend_from_slice(&der_wrap(0x17, b"350101000000Z"));
    let validity = der_wrap(0x30, &validity_body);

    let mut spki_alg_body = der_oid(&rsa_oid);
    spki_alg_body.extend_from_slice(&[0x05, 0x00]);
    let mut spki_body = der_wrap(0x30, &spki_alg_body);
    spki_body.extend_from_slice(&der_wrap(
        0x03,
        &[0x00, 0x30, 0x05, 0x02, 0x01, 0x03, 0x02, 0x01, 0x05],
    ));
    let spki = der_wrap(0x30, &spki_body);

    let mut tbs_body = Vec::new();
    tbs_body.extend_from_slice(&der_wrap(0xa0, &der_wrap(0x02, &[0x02]))); // v3
    tbs_body.extend_from_slice(&der_wrap(0x02, &[0x01, 0x23, 0x45, 0x67])); // serial
    tbs_body.extend_from_slice(&sig_alg);
    tbs_body.extend_from_slice(&dn); // issuer
    tbs_body.extend_from_slice(&validity);
    tbs_body.extend_from_slice(&dn); // subject
    tbs_body.extend_from_slice(&spki);
    let tbs = der_wrap(0x30, &tbs_body);

    let mut cert_body = Vec::new();
    cert_body.extend_from_slice(&tbs);
    cert_body.extend_from_slice(&sig_alg);
    cert_body.extend_from_slice(&der_wrap(0x03, &[0x00, 0xaa, 0xbb, 0xcc, 0xdd]));
    der_wrap(0x30, &cert_body)
}

fn wrap_pkcs7_signed_data(cert_der: &[u8]) -> Vec<u8> {
    // 1.2.840.113549.1.7.2 (signedData)
    let signed_data_oid = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
    let mut sd_body = Vec::new();
    sd_body.extend_from_slice(&der_wrap(0x02, &[0x01])); // version 1
    sd_body.extend_from_slice(&der_wrap(0x31, &[])); // digestAlgorithms
    sd_body.extend_from_slice(&der_wrap(0x30, &[])); // contentInfo
    sd_body.extend_from_slice(&der_wrap(0xa0, cert_der)); // [0] certificates
    sd_body.extend_from_slice(&der_wrap(0x31, &[])); // signerInfos
    let signed_data = der_wrap(0x30, &sd_body);

    let mut ci_body = der_oid(&signed_data_oid);
    ci_body.extend_from_slice(&der_wrap(0xa0, &signed_data));
    der_wrap(0x30, &ci_body)
}

fn lp_wrap(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + data.len());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(data);
    out
}

fn compute_v2_chunked_sha256(sec1: &[u8], sec2: &[u8], sec3: &[u8]) -> [u8; 32] {
    const CHUNK: usize = 1024 * 1024;
    let mut digests: Vec<[u8; 32]> = Vec::new();
    for sec in [sec1, sec2, sec3] {
        for c in sec.chunks(CHUNK) {
            let mut h = Sha256::new();
            h.update([0xa5u8]);
            h.update((c.len() as u32).to_le_bytes());
            h.update(c);
            digests.push(h.finalize().into());
        }
    }
    let mut top = Sha256::new();
    top.update([0x5au8]);
    top.update((digests.len() as u32).to_le_bytes());
    for d in &digests {
        top.update(d);
    }
    top.finalize().into()
}

fn build_v2_signing_block(sha256_digest: &[u8; 32], cert_der: &[u8]) -> Vec<u8> {
    // digest entry: sig_alg=0x0103 (RSASSA-PKCS1-v1_5-SHA256) + lp(digest)
    let mut digest_entry = Vec::new();
    digest_entry.extend_from_slice(&0x0103u32.to_le_bytes());
    digest_entry.extend_from_slice(&lp_wrap(sha256_digest));
    let digests = lp_wrap(&lp_wrap(&digest_entry));

    let certs = lp_wrap(&lp_wrap(cert_der));
    let attrs = lp_wrap(&[]);

    let mut signed_data_body = Vec::new();
    signed_data_body.extend_from_slice(&digests);
    signed_data_body.extend_from_slice(&certs);
    signed_data_body.extend_from_slice(&attrs);

    let mut signer_body = Vec::new();
    signer_body.extend_from_slice(&lp_wrap(&signed_data_body));
    signer_body.extend_from_slice(&lp_wrap(&[])); // signatures
    signer_body.extend_from_slice(&lp_wrap(&[])); // public key

    let v2_val = lp_wrap(&lp_wrap(&signer_body));

    // Pair: u64 len (4 + v2_val.len()) + u32 id (0x7109871a) + v2_val
    let mut pair = Vec::new();
    pair.extend_from_slice(&((4 + v2_val.len()) as u64).to_le_bytes());
    pair.extend_from_slice(&0x7109_871au32.to_le_bytes());
    pair.extend_from_slice(&v2_val);

    let block_size = (pair.len() + 24) as u64;
    let mut out = Vec::with_capacity(block_size as usize + 8);
    out.extend_from_slice(&block_size.to_le_bytes());
    out.extend_from_slice(&pair);
    out.extend_from_slice(&block_size.to_le_bytes());
    out.extend_from_slice(b"APK Sig Block 42");
    out
}

/// Builds a structurally valid synthetic 64-bit AArch64 Android ELF `.so` containing:
/// - PT_DYNAMIC (`DT_NEEDED=libc.so`, `DT_SONAME=libdemo.so`, `DT_BIND_NOW`), PT_GNU_RELRO, PT_GNU_STACK (NX)
/// - `.dynstr` & `.dynsym`: `JNI_OnLoad`, `Java_com_fe_demo_ui_MainActivity_nativeSign`, `__stack_chk_fail`
/// - `.rodata`: printable banner strings for testing zero-disk string extraction
pub fn sample_arm64_so() -> Vec<u8> {
    let mut shstrtab = vec![0u8];
    let add_str = |tab: &mut Vec<u8>, s: &str| -> u32 {
        let off = tab.len() as u32;
        tab.extend_from_slice(s.as_bytes());
        tab.push(0);
        off
    };

    let sh_dynstr_name = add_str(&mut shstrtab, ".dynstr");
    let sh_dynsym_name = add_str(&mut shstrtab, ".dynsym");
    let sh_rodata_name = add_str(&mut shstrtab, ".rodata");
    let sh_dynamic_name = add_str(&mut shstrtab, ".dynamic");
    let sh_shstrtab_name = add_str(&mut shstrtab, ".shstrtab");

    let mut dynstr = vec![0u8];
    let s_libc = add_str(&mut dynstr, "libc.so");
    let s_soname = add_str(&mut dynstr, "libdemo.so");
    let s_jni_onload = add_str(&mut dynstr, "JNI_OnLoad");
    let s_jni_sign = add_str(&mut dynstr, "Java_com_fe_demo_ui_MainActivity_nativeSign");
    let s_canary = add_str(&mut dynstr, "__stack_chk_fail");

    // .dynsym (ELF64 Elf64_Sym = 24 bytes each): [null, JNI_OnLoad, Java_..., __stack_chk_fail]
    let mut dynsym = vec![0u8; 24]; // null symbol
    let push_sym = |buf: &mut Vec<u8>, name: u32, info: u8, shndx: u16, val: u64, size: u64| {
        buf.extend_from_slice(&name.to_le_bytes());
        buf.push(info);
        buf.push(0); // other
        buf.extend_from_slice(&shndx.to_le_bytes());
        buf.extend_from_slice(&val.to_le_bytes());
        buf.extend_from_slice(&size.to_le_bytes());
    };
    push_sym(&mut dynsym, s_jni_onload, (1 << 4) | 2, 3, 0x1000, 64); // GLOBAL FUNC defined
    push_sym(&mut dynsym, s_jni_sign, (1 << 4) | 2, 3, 0x1040, 128); // GLOBAL FUNC defined
    push_sym(&mut dynsym, s_canary, (1 << 4) | 2, 0, 0, 0); // GLOBAL FUNC undefined (import)

    let rodata = b"FE_NATIVE_BANNER_v1\0https://api.fe.demo/v1\0".to_vec();

    // .dynamic (ELF64 Elf64_Dyn = 16 bytes each)
    let mut dynamic = Vec::new();
    for (tag, val) in [
        (1u64, s_libc as u64),    // DT_NEEDED
        (14u64, s_soname as u64), // DT_SONAME
        (24u64, 0u64),            // DT_BIND_NOW
        (0u64, 0u64),             // DT_NULL
    ] {
        dynamic.extend_from_slice(&tag.to_le_bytes());
        dynamic.extend_from_slice(&val.to_le_bytes());
    }

    // Layout: [64B EHDR][3*56B PHDRS = 168B][sections][6*64B SHDRS]
    let phoff = 64u64;
    let phnum = 3u16;
    let mut body = Vec::new();
    let base_off = (phoff as usize) + (phnum as usize) * 56;
    let alloc = |b: &mut Vec<u8>, bytes: &[u8]| -> (u64, u64) {
        while !(base_off + b.len()).is_multiple_of(8) {
            b.push(0);
        }
        let off = (base_off + b.len()) as u64;
        b.extend_from_slice(bytes);
        (off, bytes.len() as u64)
    };

    let (dynstr_off, dynstr_sz) = alloc(&mut body, &dynstr);
    let (dynsym_off, dynsym_sz) = alloc(&mut body, &dynsym);
    let (rodata_off, rodata_sz) = alloc(&mut body, &rodata);
    let (dyn_off, dyn_sz) = alloc(&mut body, &dynamic);
    let (shstr_off, shstr_sz) = alloc(&mut body, &shstrtab);
    while !(base_off + body.len()).is_multiple_of(8) {
        body.push(0);
    }
    let shoff = (base_off + body.len()) as u64;

    let mut out = Vec::new();
    // ELF64 Header (64 bytes)
    out.extend_from_slice(b"\x7fELF");
    out.extend_from_slice(&[2, 1, 1, 0]); // 64-bit, LE, v1, SYSV
    out.extend_from_slice(&[0u8; 8]);
    out.extend_from_slice(&3u16.to_le_bytes()); // ET_DYN (PIE)
    out.extend_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
    out.extend_from_slice(&1u32.to_le_bytes()); // version
    out.extend_from_slice(&0u64.to_le_bytes()); // entry
    out.extend_from_slice(&phoff.to_le_bytes());
    out.extend_from_slice(&shoff.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // flags
    out.extend_from_slice(&64u16.to_le_bytes()); // ehsize
    out.extend_from_slice(&56u16.to_le_bytes()); // phentsize
    out.extend_from_slice(&phnum.to_le_bytes());
    out.extend_from_slice(&64u16.to_le_bytes()); // shentsize
    out.extend_from_slice(&6u16.to_le_bytes()); // shnum (0=null + 5 sections)
    out.extend_from_slice(&5u16.to_le_bytes()); // shstrndx = 5

    // Program Headers (3 * 56 bytes)
    let push_phdr = |o: &mut Vec<u8>, p_type: u32, p_flags: u32, p_off: u64, p_filesz: u64| {
        o.extend_from_slice(&p_type.to_le_bytes());
        o.extend_from_slice(&p_flags.to_le_bytes());
        o.extend_from_slice(&p_off.to_le_bytes());
        o.extend_from_slice(&0u64.to_le_bytes()); // vaddr
        o.extend_from_slice(&0u64.to_le_bytes()); // paddr
        o.extend_from_slice(&p_filesz.to_le_bytes());
        o.extend_from_slice(&p_filesz.to_le_bytes()); // memsz
        o.extend_from_slice(&8u64.to_le_bytes()); // align
    };
    push_phdr(&mut out, 2, 6, dyn_off, dyn_sz); // PT_DYNAMIC (RW)
    push_phdr(&mut out, 0x6474_e552, 4, dyn_off, dyn_sz); // PT_GNU_RELRO
    push_phdr(&mut out, 0x6474_e551, 6, 0, 0); // PT_GNU_STACK (RW, no X => NX enabled)

    out.extend_from_slice(&body);

    // Section Headers (6 * 64 bytes)
    let push_shdr =
        |o: &mut Vec<u8>, name: u32, stype: u32, off: u64, sz: u64, link: u32, entsz: u64| {
            o.extend_from_slice(&name.to_le_bytes());
            o.extend_from_slice(&stype.to_le_bytes());
            o.extend_from_slice(&0u64.to_le_bytes()); // flags
            o.extend_from_slice(&0u64.to_le_bytes()); // addr
            o.extend_from_slice(&off.to_le_bytes());
            o.extend_from_slice(&sz.to_le_bytes());
            o.extend_from_slice(&link.to_le_bytes());
            o.extend_from_slice(&0u32.to_le_bytes()); // info
            o.extend_from_slice(&8u64.to_le_bytes()); // addralign
            o.extend_from_slice(&entsz.to_le_bytes());
        };
    push_shdr(&mut out, 0, 0, 0, 0, 0, 0); // 0: NULL
    push_shdr(&mut out, sh_dynstr_name, 3, dynstr_off, dynstr_sz, 0, 0); // 1: .dynstr
    push_shdr(&mut out, sh_dynsym_name, 11, dynsym_off, dynsym_sz, 1, 24); // 2: .dynsym -> link 1
    push_shdr(&mut out, sh_rodata_name, 1, rodata_off, rodata_sz, 0, 0); // 3: .rodata
    push_shdr(&mut out, sh_dynamic_name, 6, dyn_off, dyn_sz, 1, 16); // 4: .dynamic
    push_shdr(&mut out, sh_shstrtab_name, 3, shstr_off, shstr_sz, 0, 0); // 5: .shstrtab
    out
}

pub fn malformed_tolerant_apk() -> Vec<u8> {
    let mut apk = SyntheticApkBuilder::new();
    apk.add_fake_encrypted("AndroidManifest.xml", &sample_manifest_axml(true), true)
        .add_deflated("resources.arsc", &sample_modern_arsc(true))
        .add_lfh_mismatch("classes.dex", &sample_primary_dex())
        .add_stored("assets/config.json", b"{\"v\":1}")
        .add_stored("assets/config.json", b"{\"v\":2}")
        .with_trailing_garbage(b"TRAILING_BYTES");
    apk.build()
}

pub fn decompile_test_apk() -> Vec<u8> {
    let mut apk = SyntheticApkBuilder::new();
    apk.add_deflated("AndroidManifest.xml", &sample_manifest_axml(false))
        .add_deflated("resources.arsc", &sample_modern_arsc(false))
        .add_stored("classes.dex", &sample_bytecode_dex());
    apk.build()
}

pub fn no_dex_apk() -> Vec<u8> {
    let mut apk = SyntheticApkBuilder::new();
    apk.add_deflated("AndroidManifest.xml", &sample_manifest_axml(false));
    apk.build()
}
