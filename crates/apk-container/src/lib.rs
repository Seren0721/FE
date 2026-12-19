pub mod ec_crypto;
pub mod keystore;
mod plugins;
mod repack;
pub mod rsa_crypto;
mod signature;
mod x509;

pub use ec_crypto::{EcCurve, EcPrivateKey};
pub use keystore::{
    LoadedSigningIdentity, SigningIdentityRequest, SigningKey, load_keystore_from_bytes,
    load_keystore_identity, load_signing_identity_unified,
};
pub use plugins::EmbeddedPluginInfo;
pub use repack::{RepackSummary, SignSummary, repack_apk, sign_apk_v1_v2, sign_apk_v1_v2_with_key};
pub use rsa_crypto::{RsaHashAlg, RsaPrivateKey, load_or_create_signing_identity};
pub use signature::{SchemeSignerInfo, SignatureReport, V1SignatureSummary};
pub use x509::CertificateInfo;

use flate2::read::DeflateDecoder;
use memmap2::Mmap;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::OnceLock;
use thiserror::Error;

const EOCD_SIG: u32 = 0x0605_4b50;
const ZIP64_EOCD_LOCATOR_SIG: u32 = 0x0706_4b50;
const ZIP64_EOCD_SIG: u32 = 0x0606_4b50;
const CD_SIG: u32 = 0x0201_4b50;
const LFH_SIG: u32 = 0x0403_4b50;
const APK_SIG_BLOCK_MAGIC: &[u8; 16] = b"APK Sig Block 42";

const METHOD_STORED: u16 = 0;
const METHOD_DEFLATE: u16 = 8;

/// Hard read-time safety budgets to defend against ZIP bombs and malformed archives.
#[derive(Debug, Clone, Copy)]
pub struct ReadLimits {
    pub max_uncompressed_bytes: u64,
    pub max_compression_ratio: u64,
}

impl Default for ReadLimits {
    fn default() -> Self {
        Self {
            max_uncompressed_bytes: 256 * 1024 * 1024, // 256 MiB per member
            max_compression_ratio: 1000,
        }
    }
}

#[derive(Debug, Error)]
pub enum ContainerError {
    #[error("failed to read archive: {0}")]
    Io(#[from] std::io::Error),
    #[error("not a valid ZIP/APK archive: {0}")]
    InvalidArchive(String),
    #[error("entry '{0}' not found")]
    EntryNotFound(String),
    #[error("entry '{name}' uses unsupported compression method {method}")]
    UnsupportedCompression { name: String, method: u16 },
    #[error(
        "entry '{name}' appears genuinely encrypted (inflate failed after fake-encryption fallback)"
    )]
    EncryptedEntry { name: String },
    #[error("entry '{name}' exceeded safety limit: {reason}")]
    LimitExceeded { name: String, reason: String },
    #[error("entry '{name}' has unsafe path or symlink mode")]
    UnsafeEntry { name: String },
    #[error("failed to decompress entry '{name}': {source}")]
    Decompress {
        name: String,
        #[source]
        source: std::io::Error,
    },
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ContainerAnomaly {
    pub location: String,
    pub offset: u64,
    pub kind: String,
    pub message: String,
    pub recovery: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ZipEntry {
    pub index: usize,
    pub name: String,
    pub compression_method: u16,
    pub flags: u16,
    pub crc32: u32,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub local_header_offset: u64,
    pub external_attrs: u32,
    pub is_symlink: bool,
    pub is_unsafe_path: bool,
    pub is_fake_encrypted_candidate: bool,
}

impl ZipEntry {
    pub fn is_dir(&self) -> bool {
        self.name.ends_with('/')
    }
}

enum Backing {
    Mmap(Mmap),
    Bytes(Vec<u8>),
}

impl Backing {
    fn as_slice(&self) -> &[u8] {
        match self {
            Backing::Mmap(m) => m,
            Backing::Bytes(b) => b,
        }
    }
}

/// Zero-copy tolerant read-only Android archive container supporting:
/// - Standard `.apk` (aligned with Android `libziparchive` semantics)
/// - Standalone `.dex` files & directories of `.dex` files (zero-copy mmap for single DEX)
/// - Split APK bundles (`.xapk` / `.apks` / `.apkm` — auto-merges base + split APKs)
/// - Google Play Android App Bundles (`.aab` — zero-copy `base/` alias projection)
/// - Android Library Archives (`.aar` — `jni/` -> `lib/` projection + plain Manifest/res)
pub struct ApkArchive {
    backing: Backing,
    sha256: String,
    container_kind: String,
    entries: Vec<ZipEntry>,
    /// Maps entry name -> authoritative index in `entries` (Android keeps the last occurrence in CD).
    name_index: HashMap<String, usize>,
    /// Optional in-memory payloads for virtualized entries (e.g. merged split `.xapk` or multi-`.dex` dir).
    virtual_payloads: HashMap<usize, Vec<u8>>,
    /// When true, entry index 0 points directly to `self.backing.as_slice()` (zero-copy standalone `.dex`).
    standalone_dex_zero_copy: bool,
    anomalies: Vec<ContainerAnomaly>,
    has_apk_sig_block: bool,
    cd_offset: u64,
    eocd_offset: u64,
    /// Lazily discovered embedded plugin DEX containers (`assets/**/*.{jar,apk,zip,dex}`, `res/raw/*`).
    plugin_index: OnceLock<plugins::PluginIndex>,
}

impl ApkArchive {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ContainerError> {
        let p = path.as_ref();
        let meta = std::fs::metadata(p)?;
        if meta.is_dir() {
            return Self::open_dex_directory(p);
        }
        if !meta.is_file() {
            return Err(ContainerError::InvalidArchive(
                "target path is not a regular file or DEX directory".into(),
            ));
        }
        if meta.len() == 0 {
            return Err(ContainerError::InvalidArchive("archive is empty".into()));
        }
        let file = File::open(p)?;
        // SAFETY: We open the file read-only and never mutate it. Callers assume immutable sample files.
        let backing = match unsafe { Mmap::map(&file) } {
            Ok(mmap) => Backing::Mmap(mmap),
            Err(_) => {
                let mut buf = Vec::with_capacity(meta.len() as usize);
                let mut f = file;
                f.read_to_end(&mut buf)?;
                Backing::Bytes(buf)
            }
        };
        Self::parse(backing)
    }

    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, ContainerError> {
        if bytes.is_empty() {
            return Err(ContainerError::InvalidArchive("archive is empty".into()));
        }
        Self::parse(Backing::Bytes(bytes))
    }

    fn open_dex_directory(dir: &Path) -> Result<Self, ContainerError> {
        let mut dex_paths = Vec::new();
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_file()
                && path
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("dex"))
            {
                dex_paths.push(path);
            }
        }
        dex_paths.sort_by(|a, b| {
            let na = a.file_name().and_then(|s| s.to_str()).unwrap_or("");
            let nb = b.file_name().and_then(|s| s.to_str()).unwrap_or("");
            let oa = parse_dex_ordinal(na).unwrap_or(u32::MAX);
            let ob = parse_dex_ordinal(nb).unwrap_or(u32::MAX);
            oa.cmp(&ob).then_with(|| na.cmp(nb))
        });
        if dex_paths.is_empty() {
            return Err(ContainerError::InvalidArchive(
                "directory contains no .dex files".into(),
            ));
        }

        let mut hasher = Sha256::new();
        let mut entries = Vec::new();
        let mut name_index = HashMap::new();
        let mut virtual_payloads = HashMap::new();

        // Also include AndroidManifest.xml if present alongside dumped DEX files
        let manifest_path = dir.join("AndroidManifest.xml");
        if manifest_path.is_file()
            && let Ok(mbytes) = std::fs::read(&manifest_path)
            && !mbytes.is_empty()
        {
            hasher.update(&mbytes);
            let len = mbytes.len() as u64;
            let idx = entries.len();
            name_index.insert("AndroidManifest.xml".into(), idx);
            virtual_payloads.insert(idx, mbytes);
            entries.push(ZipEntry {
                index: idx,
                name: "AndroidManifest.xml".into(),
                compression_method: METHOD_STORED,
                flags: 0,
                crc32: 0,
                compressed_size: len,
                uncompressed_size: len,
                local_header_offset: 0,
                external_attrs: 0,
                is_symlink: false,
                is_unsafe_path: false,
                is_fake_encrypted_candidate: false,
            });
        }

        for (i, dp) in dex_paths.iter().enumerate() {
            let bytes = std::fs::read(dp)?;
            hasher.update(&bytes);
            let name = if i == 0 {
                "classes.dex".to_string()
            } else {
                format!("classes{}.dex", i + 1)
            };
            let len = bytes.len() as u64;
            let idx = entries.len();
            name_index.insert(name.clone(), idx);
            virtual_payloads.insert(idx, bytes);
            entries.push(ZipEntry {
                index: idx,
                name,
                compression_method: METHOD_STORED,
                flags: 0,
                crc32: 0,
                compressed_size: len,
                uncompressed_size: len,
                local_header_offset: 0,
                external_attrs: 0,
                is_symlink: false,
                is_unsafe_path: false,
                is_fake_encrypted_candidate: false,
            });
        }
        let sha256 = hex_digest(hasher.finalize());
        Ok(Self {
            backing: Backing::Bytes(Vec::new()),
            sha256,
            container_kind: "dex_dir".into(),
            entries,
            name_index,
            virtual_payloads,
            standalone_dex_zero_copy: false,
            anomalies: Vec::new(),
            has_apk_sig_block: false,
            cd_offset: 0,
            eocd_offset: 0,
            plugin_index: OnceLock::new(),
        })
    }

    fn parse(backing: Backing) -> Result<Self, ContainerError> {
        let data = backing.as_slice();
        // 1. Standalone raw `.dex` file (`dex\n0XX\0`) — 100% zero-copy mmap!
        if data.len() >= 8 && &data[0..4] == b"dex\n" && data[7] == 0 {
            let sha256 = compute_sha256(data);
            let len = data.len() as u64;
            let entry = ZipEntry {
                index: 0,
                name: "classes.dex".into(),
                compression_method: METHOD_STORED,
                flags: 0,
                crc32: 0,
                compressed_size: len,
                uncompressed_size: len,
                local_header_offset: 0,
                external_attrs: 0,
                is_symlink: false,
                is_unsafe_path: false,
                is_fake_encrypted_candidate: false,
            };
            let mut name_index = HashMap::new();
            name_index.insert("classes.dex".into(), 0);
            return Ok(Self {
                backing,
                sha256,
                container_kind: "dex".into(),
                entries: vec![entry],
                name_index,
                virtual_payloads: HashMap::new(),
                standalone_dex_zero_copy: true,
                anomalies: Vec::new(),
                has_apk_sig_block: false,
                cd_offset: 0,
                eocd_offset: 0,
                plugin_index: OnceLock::new(),
            });
        }

        let mut archive = Self::parse_zip_only(backing)?;

        // 2. Google Play Android App Bundle (`.aab`): project `base/` entries cleanly to APK root!
        if !archive.name_index.contains_key("AndroidManifest.xml")
            && archive
                .name_index
                .contains_key("base/manifest/AndroidManifest.xml")
        {
            archive.apply_aab_projection();
            return Ok(archive);
        }

        // 3. Split APK Bundle (`.xapk` / `.apks` / `.apkm`): outer ZIP containing nested `*.apk`
        if !archive.name_index.contains_key("AndroidManifest.xml")
            && archive
                .entries
                .iter()
                .any(|e| !e.is_dir() && e.name.to_ascii_lowercase().ends_with(".apk"))
            && let Ok(merged) = archive.merge_split_apk_bundle()
        {
            return Ok(merged);
        }

        // 4. Android Library Archive (`.aar`): project `jni/<abi>/*.so` -> `lib/<abi>/*.so`
        if archive
            .entries
            .iter()
            .any(|e| e.name == "classes.jar" || e.name.starts_with("jni/"))
            && !archive.name_index.contains_key("classes.dex")
        {
            archive.apply_aar_projection();
        }

        // 5. Standalone Android DEX-JAR / ZIP containing arbitrarily named `.dex` files (e.g. `plugin.dex`)
        if !archive.name_index.contains_key("AndroidManifest.xml")
            && archive.dex_entries().is_empty()
        {
            archive.apply_dex_jar_projection();
        }

        Ok(archive)
    }

    fn apply_dex_jar_projection(&mut self) {
        let mut dex_candidates: Vec<ZipEntry> = self
            .entries
            .iter()
            .filter(|e| {
                !e.is_dir()
                    && !e.is_symlink
                    && !e.is_unsafe_path
                    && self.name_index.get(&e.name) == Some(&e.index)
                    && e.name.to_ascii_lowercase().ends_with(".dex")
                    && !e.name.to_ascii_lowercase().starts_with("assets/")
                    && !e.name.to_ascii_lowercase().starts_with("res/raw/")
            })
            .cloned()
            .collect();
        if dex_candidates.is_empty() {
            return;
        }
        dex_candidates.sort_by(|a, b| a.name.cmp(&b.name));
        let mut projected = 0u32;
        for entry in dex_candidates {
            // Confirm genuine Dalvik DEX magic before projecting.
            let is_dex = self
                .read_entry(&entry, ReadLimits::default())
                .is_ok_and(|(b, _)| b.len() >= 8 && &b[0..4] == b"dex\n" && b[7] == 0);
            if !is_dex {
                continue;
            }
            projected += 1;
            let alias = if projected == 1 {
                "classes.dex".to_string()
            } else {
                format!("classes{projected}.dex")
            };
            if !self.name_index.contains_key(&alias) {
                let idx = self.entries.len();
                let mut cloned = entry;
                cloned.index = idx;
                cloned.name = alias.clone();
                self.name_index.insert(alias, idx);
                self.entries.push(cloned);
            }
        }
        if projected > 0 {
            self.container_kind = "dex_jar".into();
        }
    }

    fn apply_aab_projection(&mut self) {
        self.container_kind = "aab".into();
        let original = self.entries.clone();
        let mut next_dex_ordinal = 1u32;

        // Pass 1: map `base/` module entries first so primary DEXs keep their natural ordinals
        for e in &original {
            if e.is_dir() || e.is_unsafe_path || e.is_symlink {
                continue;
            }
            let mapped = if e.name == "base/manifest/AndroidManifest.xml" {
                Some("AndroidManifest.xml".to_string())
            } else if e.name == "base/resources.pb" {
                Some("resources.pb".to_string())
            } else if let Some(rest) = e.name.strip_prefix("base/dex/") {
                if parse_dex_ordinal(rest).is_some() {
                    if let Some(ord) = parse_dex_ordinal(rest) {
                        next_dex_ordinal = next_dex_ordinal.max(ord + 1);
                    }
                    Some(rest.to_string())
                } else {
                    None
                }
            } else if let Some(rest) = e.name.strip_prefix("base/lib/") {
                Some(format!("lib/{rest}"))
            } else if let Some(rest) = e.name.strip_prefix("base/res/") {
                Some(format!("res/{rest}"))
            } else {
                e.name
                    .strip_prefix("base/assets/")
                    .map(|rest| format!("assets/{rest}"))
            };

            if let Some(alias) = mapped
                && !self.name_index.contains_key(&alias)
            {
                let idx = self.entries.len();
                let mut cloned = e.clone();
                cloned.index = idx;
                cloned.name = alias.clone();
                self.name_index.insert(alias, idx);
                self.entries.push(cloned);
            }
        }

        // Pass 2: include dynamic feature modules' DEXs and native libs
        for e in &original {
            if e.is_dir() || e.is_unsafe_path || e.is_symlink || e.name.starts_with("base/") {
                continue;
            }
            if let Some((_, rest)) = e.name.split_once("/dex/")
                && parse_dex_ordinal(rest).is_some()
            {
                let alias = if next_dex_ordinal == 1 {
                    "classes.dex".to_string()
                } else {
                    format!("classes{next_dex_ordinal}.dex")
                };
                next_dex_ordinal += 1;
                let idx = self.entries.len();
                let mut cloned = e.clone();
                cloned.index = idx;
                cloned.name = alias.clone();
                self.name_index.insert(alias, idx);
                self.entries.push(cloned);
            } else if let Some((_, rest)) = e.name.split_once("/lib/") {
                let alias = format!("lib/{rest}");
                if !self.name_index.contains_key(&alias) {
                    let idx = self.entries.len();
                    let mut cloned = e.clone();
                    cloned.index = idx;
                    cloned.name = alias.clone();
                    self.name_index.insert(alias, idx);
                    self.entries.push(cloned);
                }
            }
        }
    }

    fn apply_aar_projection(&mut self) {
        self.container_kind = "aar".into();
        let original = self.entries.clone();
        for e in &original {
            if let Some(rest) = e.name.strip_prefix("jni/")
                && !e.is_dir()
                && rest.ends_with(".so")
            {
                let alias = format!("lib/{rest}");
                if !self.name_index.contains_key(&alias) {
                    let idx = self.entries.len();
                    let mut cloned = e.clone();
                    cloned.index = idx;
                    cloned.name = alias.clone();
                    self.name_index.insert(alias, idx);
                    self.entries.push(cloned);
                }
            }
        }
    }

    fn merge_split_apk_bundle(&self) -> Result<Self, ContainerError> {
        let inner_limits = ReadLimits {
            max_uncompressed_bytes: 512 * 1024 * 1024,
            max_compression_ratio: 1000,
        };
        let mut inner_apks: Vec<(String, ApkArchive)> = Vec::new();
        for e in &self.entries {
            if e.is_dir()
                || e.is_unsafe_path
                || e.is_symlink
                || !e.name.to_ascii_lowercase().ends_with(".apk")
            {
                continue;
            }
            if let Ok((bytes, _)) = self.read_entry(e, inner_limits)
                && let Ok(sub) = ApkArchive::parse_zip_only(Backing::Bytes(bytes.into_owned()))
            {
                inner_apks.push((e.name.clone(), sub));
            }
        }
        if inner_apks.is_empty() {
            return Err(ContainerError::InvalidArchive(
                "split bundle contained no readable nested APKs".into(),
            ));
        }

        // Order base APK first (`base.apk` / `base-master.apk` / has AndroidManifest + classes.dex / largest)
        inner_apks.sort_by_key(|(name, sub)| {
            let lower = name.to_ascii_lowercase();
            let base_rank = if lower.ends_with("base.apk") || lower.ends_with("base-master.apk") {
                0
            } else if sub.find_entry("classes.dex").is_some()
                && sub.find_entry("AndroidManifest.xml").is_some()
            {
                1
            } else if sub.find_entry("AndroidManifest.xml").is_some() {
                2
            } else {
                3
            };
            (base_rank, std::cmp::Reverse(sub.file_size()))
        });

        let mut merged_entries = Vec::new();
        let mut merged_index = HashMap::new();
        let mut virtual_payloads = HashMap::new();
        let mut anomalies = self.anomalies.clone();
        let mut next_dex_ord = 1u32;

        let member_limits = ReadLimits::default();
        let mut base_sig_block = false;
        let mut base_raw_bytes = Vec::new();
        let mut base_cd_offset = 0u64;
        let mut base_eocd_offset = 0u64;

        for (apk_idx, (_apk_name, sub)) in inner_apks.into_iter().enumerate() {
            if apk_idx == 0 {
                base_sig_block = sub.has_apk_sig_block;
                base_cd_offset = sub.cd_offset;
                base_eocd_offset = sub.eocd_offset;
                base_raw_bytes = sub.backing.as_slice().to_vec();
            }
            anomalies.extend(sub.anomalies.clone());

            for entry in &sub.entries {
                if entry.is_dir() || entry.is_unsafe_path || entry.is_symlink {
                    continue;
                }
                let target_name = if parse_dex_ordinal(&entry.name).is_some() {
                    if apk_idx == 0 {
                        if let Some(ord) = parse_dex_ordinal(&entry.name) {
                            next_dex_ord = next_dex_ord.max(ord + 1);
                        }
                        entry.name.clone()
                    } else {
                        let name = if next_dex_ord == 1 {
                            "classes.dex".to_string()
                        } else {
                            format!("classes{next_dex_ord}.dex")
                        };
                        next_dex_ord += 1;
                        name
                    }
                } else {
                    if merged_index.contains_key(&entry.name) {
                        continue;
                    }
                    entry.name.clone()
                };

                if let Ok((payload, _)) = sub.read_entry(entry, member_limits) {
                    let bytes = payload.into_owned();
                    let len = bytes.len() as u64;
                    let idx = merged_entries.len();
                    merged_index.insert(target_name.clone(), idx);
                    virtual_payloads.insert(idx, bytes);
                    merged_entries.push(ZipEntry {
                        index: idx,
                        name: target_name,
                        compression_method: METHOD_STORED,
                        flags: 0,
                        crc32: entry.crc32,
                        compressed_size: len,
                        uncompressed_size: len,
                        local_header_offset: 0,
                        external_attrs: entry.external_attrs,
                        is_symlink: false,
                        is_unsafe_path: false,
                        is_fake_encrypted_candidate: false,
                    });
                }
            }
        }

        Ok(Self {
            backing: Backing::Bytes(base_raw_bytes),
            sha256: self.sha256.clone(),
            container_kind: "xapk".into(),
            entries: merged_entries,
            name_index: merged_index,
            virtual_payloads,
            standalone_dex_zero_copy: false,
            anomalies,
            has_apk_sig_block: base_sig_block,
            cd_offset: base_cd_offset,
            eocd_offset: base_eocd_offset,
            plugin_index: OnceLock::new(),
        })
    }

    fn parse_zip_only(backing: Backing) -> Result<Self, ContainerError> {
        let data = backing.as_slice();
        let sha256 = compute_sha256(data);
        let mut anomalies = Vec::new();

        let (eocd_pos, mut cd_entries_total, mut cd_size, mut cd_offset) =
            find_eocd(data, &mut anomalies)?;

        // Check ZIP64 EOCD locator immediately preceding EOCD.
        if eocd_pos >= 20 {
            let loc_pos = eocd_pos - 20;
            if read_u32(data, loc_pos) == Some(ZIP64_EOCD_LOCATOR_SIG) {
                let z64_offset = read_u64(data, loc_pos + 8).unwrap_or(0) as usize;
                if read_u32(data, z64_offset) == Some(ZIP64_EOCD_SIG)
                    && z64_offset + 56 <= data.len()
                {
                    let z_entries = read_u64(data, z64_offset + 32).unwrap_or(0);
                    let z_cd_size = read_u64(data, z64_offset + 40).unwrap_or(0);
                    let z_cd_offset = read_u64(data, z64_offset + 48).unwrap_or(0);
                    if cd_entries_total == u16::MAX as u64 {
                        cd_entries_total = z_entries;
                    }
                    if cd_size == u32::MAX as u64 {
                        cd_size = z_cd_size;
                    }
                    if cd_offset == u32::MAX as u64 {
                        cd_offset = z_cd_offset;
                    }
                }
            }
        }

        let cd_start = cd_offset as usize;
        let cd_end = cd_start.saturating_add(cd_size as usize).min(data.len());
        if cd_start >= data.len() || cd_start > eocd_pos {
            return Err(ContainerError::InvalidArchive(format!(
                "central directory offset {cd_offset} out of bounds (file size {})",
                data.len()
            )));
        }

        // Detect APK Signing Block v2/v3 immediately preceding Central Directory.
        let has_apk_sig_block =
            cd_start >= 24 && &data[cd_start - 16..cd_start] == APK_SIG_BLOCK_MAGIC;

        let mut entries = Vec::with_capacity(cd_entries_total.min(65536) as usize);
        let mut name_index: HashMap<String, usize> = HashMap::new();

        let mut pos = cd_start;
        let mut parsed_count: u64 = 0;
        const MAX_ENTRIES: u64 = 500_000;

        while pos + 46 <= cd_end && parsed_count < MAX_ENTRIES {
            let sig = match read_u32(data, pos) {
                Some(s) => s,
                None => break,
            };
            if sig != CD_SIG {
                anomalies.push(ContainerAnomaly {
                    location: "zip:central_directory".into(),
                    offset: pos as u64,
                    kind: "cd_signature_mismatch".into(),
                    message: format!("unexpected signature 0x{sig:08x} in central directory"),
                    recovery: "stopped scanning central directory at invalid signature".into(),
                });
                break;
            }

            let flags = read_u16(data, pos + 8).unwrap_or(0);
            let compression_method = read_u16(data, pos + 10).unwrap_or(0);
            let crc32 = read_u32(data, pos + 16).unwrap_or(0);
            let mut compressed_size = read_u32(data, pos + 20).unwrap_or(0) as u64;
            let mut uncompressed_size = read_u32(data, pos + 24).unwrap_or(0) as u64;
            let name_len = read_u16(data, pos + 28).unwrap_or(0) as usize;
            let extra_len = read_u16(data, pos + 30).unwrap_or(0) as usize;
            let comment_len = read_u16(data, pos + 32).unwrap_or(0) as usize;
            let external_attrs = read_u32(data, pos + 38).unwrap_or(0);
            let mut local_header_offset = read_u32(data, pos + 42).unwrap_or(0) as u64;

            let name_start = pos + 46;
            let extra_start = name_start.saturating_add(name_len);
            let comment_start = extra_start.saturating_add(extra_len);
            let next_pos = comment_start.saturating_add(comment_len);
            if next_pos > data.len() {
                anomalies.push(ContainerAnomaly {
                    location: "zip:central_directory".into(),
                    offset: pos as u64,
                    kind: "truncated_cd_entry".into(),
                    message: "central directory entry extends beyond EOF".into(),
                    recovery: "skipped truncated trailing entry".into(),
                });
                break;
            }

            // Apply ZIP64 extra field if needed.
            if extra_len >= 4 {
                parse_zip64_extra(
                    &data[extra_start..comment_start],
                    &mut uncompressed_size,
                    &mut compressed_size,
                    &mut local_header_offset,
                );
            }

            let raw_name = &data[name_start..extra_start];
            let name = match std::str::from_utf8(raw_name) {
                Ok(s) => s.to_string(),
                Err(_) => {
                    anomalies.push(ContainerAnomaly {
                        location: format!("zip:entry#{parsed_count}"),
                        offset: pos as u64,
                        kind: "non_utf8_entry_name".into(),
                        message: "ZIP entry name contains invalid UTF-8 bytes".into(),
                        recovery: "decoded lossily using U+FFFD replacement".into(),
                    });
                    String::from_utf8_lossy(raw_name).into_owned()
                }
            };

            let unix_mode = (external_attrs >> 16) & 0o170000;
            let is_symlink = unix_mode == 0o120000;
            let is_unsafe_path = check_unsafe_path(&name);
            let is_fake_encrypted_candidate = (flags & 0x0001) != 0;

            if is_symlink {
                anomalies.push(ContainerAnomaly {
                    location: format!("file:{name}"),
                    offset: pos as u64,
                    kind: "symlink_entry".into(),
                    message: "ZIP entry carries Unix symlink mode".into(),
                    recovery: "marked unsafe and excluded from data reads".into(),
                });
            }
            if is_unsafe_path {
                anomalies.push(ContainerAnomaly {
                    location: format!("file:{name}"),
                    offset: pos as u64,
                    kind: "unsafe_entry_path".into(),
                    message: format!(
                        "ZIP entry path '{name}' contains traversal or control characters"
                    ),
                    recovery: "marked unsafe; read operations refused".into(),
                });
            }
            if is_fake_encrypted_candidate {
                anomalies.push(ContainerAnomaly {
                    location: format!("file:{name}"),
                    offset: pos as u64,
                    kind: "fake_encryption_flag".into(),
                    message: "general purpose bit 0 (encrypted) is set in central directory".into(),
                    recovery: "will attempt Android-tolerant plaintext read on access".into(),
                });
            }

            let idx = entries.len();
            if let Some(&prev_idx) = name_index.get(&name) {
                anomalies.push(ContainerAnomaly {
                    location: format!("file:{name}"),
                    offset: pos as u64,
                    kind: "duplicate_zip_entry".into(),
                    message: format!(
                        "duplicate ZIP entry name '{name}' (previous index {prev_idx}, new index {idx})"
                    ),
                    recovery: "retained all entries in listing; name lookup resolves to latest CD entry like Android libziparchive".into(),
                });
            }
            name_index.insert(name.clone(), idx);

            entries.push(ZipEntry {
                index: idx,
                name,
                compression_method,
                flags,
                crc32,
                compressed_size,
                uncompressed_size,
                local_header_offset,
                external_attrs,
                is_symlink,
                is_unsafe_path,
                is_fake_encrypted_candidate,
            });

            pos = next_pos;
            parsed_count += 1;
        }

        if parsed_count != cd_entries_total {
            anomalies.push(ContainerAnomaly {
                location: "zip:eocd".into(),
                offset: eocd_pos as u64,
                kind: "entry_count_mismatch".into(),
                message: format!(
                    "EOCD declares {cd_entries_total} entries but central directory yielded {parsed_count}"
                ),
                recovery: "used actually parsed central directory entries".into(),
            });
        }

        Ok(Self {
            backing,
            sha256,
            container_kind: "apk".into(),
            entries,
            name_index,
            virtual_payloads: HashMap::new(),
            standalone_dex_zero_copy: false,
            anomalies,
            has_apk_sig_block,
            cd_offset,
            eocd_offset: eocd_pos as u64,
            plugin_index: OnceLock::new(),
        })
    }

    pub fn container_kind(&self) -> &str {
        &self.container_kind
    }

    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    pub fn file_size(&self) -> u64 {
        self.backing.as_slice().len() as u64
    }

    pub fn raw_bytes(&self) -> &[u8] {
        self.backing.as_slice()
    }

    pub fn has_apk_sig_block(&self) -> bool {
        self.has_apk_sig_block
    }

    pub fn central_directory_offset(&self) -> u64 {
        self.cd_offset
    }

    pub fn eocd_offset(&self) -> u64 {
        self.eocd_offset
    }

    pub fn entries(&self) -> &[ZipEntry] {
        &self.entries
    }

    pub fn anomalies(&self) -> &[ContainerAnomaly] {
        &self.anomalies
    }

    pub fn find_entry(&self, name: &str) -> Option<&ZipEntry> {
        self.name_index.get(name).map(|&idx| &self.entries[idx])
    }

    /// Returns all standard root `classes.dex`, `classes2.dex`, ... entries in numeric order.
    pub fn dex_entries(&self) -> Vec<&ZipEntry> {
        let mut dexes: Vec<(u32, &ZipEntry)> = self
            .entries
            .iter()
            .filter_map(|e| parse_dex_ordinal(&e.name).map(|ord| (ord, e)))
            .collect();
        // If duplicate dex names exist, keep authoritative index from name_index.
        dexes.retain(|(_, e)| self.name_index.get(&e.name) == Some(&e.index));
        dexes.sort_by_key(|(ord, _)| *ord);
        dexes.into_iter().map(|(_, e)| e).collect()
    }

    fn ensure_plugin_index(&self) -> &plugins::PluginIndex {
        self.plugin_index
            .get_or_init(|| plugins::discover_embedded_plugins(self))
    }

    /// Returns metadata for embedded plugin DEX containers discovered under `assets/` and `res/raw/`.
    pub fn embedded_plugins(&self) -> &[EmbeddedPluginInfo] {
        &self.ensure_plugin_index().plugins
    }

    /// Returns virtual DEX entries mounted from embedded plugins (e.g. `assets/plugins/foo.jar!classes.dex`).
    pub fn plugin_dex_entries(&self) -> Vec<&ZipEntry> {
        self.ensure_plugin_index().dex_entries.iter().collect()
    }

    /// Returns all analyzable DEX entries: root `classes*.dex` followed by embedded plugin DEXs.
    pub fn all_dex_entries(&self) -> Vec<&ZipEntry> {
        let mut all = self.dex_entries();
        all.extend(self.ensure_plugin_index().dex_entries.iter());
        all
    }

    /// Opens a nested plugin ZIP/JAR/APK container (`assets/plugins/foo.jar`) for cached multi-DEX reads.
    pub fn open_nested_archive(&self, outer_name: &str) -> Result<Self, ContainerError> {
        let outer = self
            .find_entry(outer_name)
            .ok_or_else(|| ContainerError::EntryNotFound(outer_name.to_string()))?;
        let (bytes, _) = self.read_entry(outer, plugins::plugin_read_limits())?;
        Self::parse_zip_only(Backing::Bytes(bytes.into_owned()))
    }

    /// Returns container anomalies discovered while mounting embedded plugins (if initialized).
    pub fn plugin_anomalies(&self) -> &[ContainerAnomaly] {
        &self.ensure_plugin_index().anomalies
    }

    /// Returns all native shared library entries matching `lib/<abi>/*.so`.
    pub fn native_lib_entries(&self) -> Vec<&ZipEntry> {
        let mut libs: Vec<&ZipEntry> = self
            .entries
            .iter()
            .filter(|e| {
                self.name_index.get(&e.name) == Some(&e.index) && is_native_lib_path(&e.name)
            })
            .collect();
        libs.sort_by(|a, b| a.name.cmp(&b.name));
        libs
    }

    /// Reads an entry using Android-aligned Central Directory offsets with ZIP-bomb & LFH-mismatch tolerance.
    /// Returns zero-copy `Cow::Borrowed` for uncompressed (Stored) entries.
    pub fn read_entry(
        &self,
        entry: &ZipEntry,
        limits: ReadLimits,
    ) -> Result<(Cow<'_, [u8]>, Vec<ContainerAnomaly>), ContainerError> {
        if entry.is_symlink || entry.is_unsafe_path {
            return Err(ContainerError::UnsafeEntry {
                name: entry.name.clone(),
            });
        }
        if entry.uncompressed_size > limits.max_uncompressed_bytes {
            return Err(ContainerError::LimitExceeded {
                name: entry.name.clone(),
                reason: format!(
                    "declared uncompressed size {} exceeds limit {}",
                    entry.uncompressed_size, limits.max_uncompressed_bytes
                ),
            });
        }

        if self.standalone_dex_zero_copy && entry.index == 0 {
            return Ok((Cow::Borrowed(self.backing.as_slice()), Vec::new()));
        }
        if let Some(buf) = self.virtual_payloads.get(&entry.index) {
            return Ok((Cow::Borrowed(buf.as_slice()), Vec::new()));
        }

        let data = self.backing.as_slice();
        let lfh_off = entry.local_header_offset as usize;
        if lfh_off + 30 > data.len() {
            return Err(ContainerError::InvalidArchive(format!(
                "local file header offset {} out of bounds for '{}'",
                entry.local_header_offset, entry.name
            )));
        }

        let mut read_anomalies = Vec::new();
        let lfh_sig = read_u32(data, lfh_off).unwrap_or(0);
        if lfh_sig != LFH_SIG {
            return Err(ContainerError::InvalidArchive(format!(
                "invalid local file header signature 0x{lfh_sig:08x} for '{}'",
                entry.name
            )));
        }

        let lfh_flags = read_u16(data, lfh_off + 6).unwrap_or(0);
        let lfh_method = read_u16(data, lfh_off + 8).unwrap_or(0);
        let lfh_comp_size = read_u32(data, lfh_off + 18).unwrap_or(0) as u64;
        let lfh_uncomp_size = read_u32(data, lfh_off + 22).unwrap_or(0) as u64;
        let lfh_name_len = read_u16(data, lfh_off + 26).unwrap_or(0) as usize;
        let lfh_extra_len = read_u16(data, lfh_off + 28).unwrap_or(0) as usize;

        // Detect LFH vs CD tampering (common anti-apktool trick), trusting CD values like Android.
        let has_data_descriptor = (lfh_flags & 0x0008) != 0;
        if lfh_method != entry.compression_method
            || (!has_data_descriptor
                && lfh_comp_size != u32::MAX as u64
                && lfh_comp_size != entry.compressed_size)
            || (!has_data_descriptor
                && lfh_uncomp_size != u32::MAX as u64
                && lfh_uncomp_size != entry.uncompressed_size)
        {
            read_anomalies.push(ContainerAnomaly {
                location: format!("file:{}", entry.name),
                offset: entry.local_header_offset,
                kind: "lfh_cd_mismatch".into(),
                message: format!(
                    "LFH (method={lfh_method}, comp={lfh_comp_size}, uncomp={lfh_uncomp_size}) differs from CD (method={}, comp={}, uncomp={})",
                    entry.compression_method, entry.compressed_size, entry.uncompressed_size
                ),
                recovery: "trusted Central Directory metadata per Android libziparchive semantics".into(),
            });
        }

        let data_start = lfh_off
            .saturating_add(30)
            .saturating_add(lfh_name_len)
            .saturating_add(lfh_extra_len);
        let data_end = data_start.saturating_add(entry.compressed_size as usize);
        if data_end > data.len() {
            return Err(ContainerError::InvalidArchive(format!(
                "compressed payload out of bounds for '{}'",
                entry.name
            )));
        }

        let raw_payload = &data[data_start..data_end];
        match entry.compression_method {
            METHOD_STORED => {
                if raw_payload.len() as u64 > limits.max_uncompressed_bytes {
                    return Err(ContainerError::LimitExceeded {
                        name: entry.name.clone(),
                        reason: "stored payload exceeds uncompressed limit".into(),
                    });
                }
                Ok((Cow::Borrowed(raw_payload), read_anomalies))
            }
            METHOD_DEFLATE => {
                let mut decoder = DeflateDecoder::new(raw_payload);
                let mut out =
                    Vec::with_capacity((entry.uncompressed_size as usize).min(4 * 1024 * 1024));
                let max_read = limits.max_uncompressed_bytes.saturating_add(1);
                let mut limited = (&mut decoder).take(max_read);
                if let Err(err) = limited.read_to_end(&mut out) {
                    if entry.is_fake_encrypted_candidate || (lfh_flags & 0x0001) != 0 {
                        return Err(ContainerError::EncryptedEntry {
                            name: entry.name.clone(),
                        });
                    }
                    return Err(ContainerError::Decompress {
                        name: entry.name.clone(),
                        source: err,
                    });
                }
                if out.len() as u64 > limits.max_uncompressed_bytes {
                    return Err(ContainerError::LimitExceeded {
                        name: entry.name.clone(),
                        reason: format!(
                            "decompressed output exceeded limit of {} bytes (possible ZIP bomb)",
                            limits.max_uncompressed_bytes
                        ),
                    });
                }
                if let Some(ratio) = (out.len() as u64).checked_div(entry.compressed_size)
                    && ratio > limits.max_compression_ratio
                    && out.len() > 1024 * 1024
                {
                    return Err(ContainerError::LimitExceeded {
                        name: entry.name.clone(),
                        reason: format!(
                            "suspicious compression ratio {ratio}x exceeds limit {}x",
                            limits.max_compression_ratio
                        ),
                    });
                }
                Ok((Cow::Owned(out), read_anomalies))
            }
            other => Err(ContainerError::UnsupportedCompression {
                name: entry.name.clone(),
                method: other,
            }),
        }
    }

    pub fn read_entry_by_name(
        &self,
        name: &str,
        limits: ReadLimits,
    ) -> Result<(Cow<'_, [u8]>, Vec<ContainerAnomaly>), ContainerError> {
        if let Some(entry) = self.find_entry(name) {
            return self.read_entry(entry, limits);
        }
        if let Some((outer, inner)) = name.split_once('!') {
            let (bytes, anoms) = plugins::read_nested_entry_bytes(self, outer, inner, limits)?;
            return Ok((Cow::Owned(bytes), anoms));
        }
        Err(ContainerError::EntryNotFound(name.to_string()))
    }
}

fn find_eocd(
    data: &[u8],
    anomalies: &mut Vec<ContainerAnomaly>,
) -> Result<(usize, u64, u64, u64), ContainerError> {
    if data.len() < 22 {
        return Err(ContainerError::InvalidArchive(
            "file smaller than 22-byte ZIP EOCD minimum".into(),
        ));
    }
    let min_pos = data.len().saturating_sub(22 + 65535);
    let mut pos = data.len() - 22;
    loop {
        if read_u32(data, pos) == Some(EOCD_SIG) {
            let comment_len = read_u16(data, pos + 20).unwrap_or(0) as usize;
            let expected_end = pos + 22 + comment_len;
            if expected_end <= data.len() {
                if expected_end < data.len() {
                    anomalies.push(ContainerAnomaly {
                        location: "zip:eocd".into(),
                        offset: expected_end as u64,
                        kind: "trailing_data_after_eocd".into(),
                        message: format!(
                            "{} trailing bytes found after ZIP EOCD",
                            data.len() - expected_end
                        ),
                        recovery: "ignored trailing bytes beyond EOCD comment".into(),
                    });
                }
                let entries_total = read_u16(data, pos + 10).unwrap_or(0) as u64;
                let cd_size = read_u32(data, pos + 12).unwrap_or(0) as u64;
                let cd_offset = read_u32(data, pos + 16).unwrap_or(0) as u64;
                return Ok((pos, entries_total, cd_size, cd_offset));
            }
        }
        if pos == min_pos {
            break;
        }
        pos -= 1;
    }
    Err(ContainerError::InvalidArchive(
        "could not locate ZIP End of Central Directory (EOCD)".into(),
    ))
}

fn parse_zip64_extra(
    extra: &[u8],
    uncompressed: &mut u64,
    compressed: &mut u64,
    local_offset: &mut u64,
) {
    let mut pos = 0;
    while pos + 4 <= extra.len() {
        let header_id = read_u16(extra, pos).unwrap_or(0);
        let data_size = read_u16(extra, pos + 2).unwrap_or(0) as usize;
        pos += 4;
        if pos + data_size > extra.len() {
            break;
        }
        if header_id == 0x0001 {
            let field = &extra[pos..pos + data_size];
            let mut fpos = 0;
            if *uncompressed == u32::MAX as u64 && fpos + 8 <= field.len() {
                *uncompressed = read_u64(field, fpos).unwrap_or(*uncompressed);
                fpos += 8;
            }
            if *compressed == u32::MAX as u64 && fpos + 8 <= field.len() {
                *compressed = read_u64(field, fpos).unwrap_or(*compressed);
                fpos += 8;
            }
            if *local_offset == u32::MAX as u64 && fpos + 8 <= field.len() {
                *local_offset = read_u64(field, fpos).unwrap_or(*local_offset);
            }
            return;
        }
        pos += data_size;
    }
}

fn check_unsafe_path(name: &str) -> bool {
    if name.is_empty() || name.starts_with('/') || name.starts_with('\\') || name.contains('\0') {
        return true;
    }
    name.split(['/', '\\']).any(|seg| seg == "..")
}

pub fn parse_dex_ordinal(name: &str) -> Option<u32> {
    if name == "classes.dex" {
        return Some(1);
    }
    let rest = name.strip_prefix("classes")?.strip_suffix(".dex")?;
    if rest.is_empty() || rest.starts_with('0') {
        return None;
    }
    let n: u32 = rest.parse().ok()?;
    (n >= 2).then_some(n)
}

fn is_native_lib_path(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("lib/") else {
        return false;
    };
    let mut parts = rest.split('/');
    let (Some(abi), Some(file), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    !abi.is_empty() && file.ends_with(".so") && file.len() > 3
}

fn compute_sha256(data: &[u8]) -> String {
    hex_digest(Sha256::digest(data))
}

fn hex_digest(digest: impl AsRef<[u8]>) -> String {
    let bytes = digest.as_ref();
    let mut hex = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

#[inline]
fn read_u16(data: &[u8], off: usize) -> Option<u16> {
    data.get(off..off + 2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
}

#[inline]
fn read_u32(data: &[u8], off: usize) -> Option<u32> {
    data.get(off..off + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

#[inline]
fn read_u64(data: &[u8], off: usize) -> Option<u64> {
    data.get(off..off + 8)
        .map(|b| u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_dex_ordinals() {
        assert_eq!(parse_dex_ordinal("classes.dex"), Some(1));
        assert_eq!(parse_dex_ordinal("classes2.dex"), Some(2));
        assert_eq!(parse_dex_ordinal("classes15.dex"), Some(15));
        assert_eq!(parse_dex_ordinal("classes1.dex"), None);
        assert_eq!(parse_dex_ordinal("classes02.dex"), None);
        assert_eq!(parse_dex_ordinal("assets/classes.dex"), None);
    }

    #[test]
    fn handles_valid_and_anomalous_synthetic_apks() {
        let valid = fe_fixtures::minimal_valid_apk();
        let archive = ApkArchive::from_bytes(valid).expect("open valid synthetic apk");
        assert!(archive.has_apk_sig_block());
        assert_eq!(archive.dex_entries().len(), 2);
        assert_eq!(archive.dex_entries()[0].name, "classes.dex");
        assert_eq!(archive.dex_entries()[1].name, "classes2.dex");
        assert_eq!(archive.native_lib_entries().len(), 1);
        assert_eq!(
            archive.native_lib_entries()[0].name,
            "lib/arm64-v8a/libdemo.so"
        );
        assert!(archive.anomalies().is_empty());

        let malformed = fe_fixtures::malformed_tolerant_apk();
        let mal = ApkArchive::from_bytes(malformed).expect("open malformed synthetic apk");
        assert!(
            mal.anomalies()
                .iter()
                .any(|a| a.kind == "fake_encryption_flag")
        );
        assert!(
            mal.anomalies()
                .iter()
                .any(|a| a.kind == "duplicate_zip_entry")
        );

        // Fake-encrypted AndroidManifest.xml must still be readable!
        let (manifest_bytes, _) = mal
            .read_entry_by_name("AndroidManifest.xml", ReadLimits::default())
            .expect("recover fake-encrypted manifest");
        assert!(manifest_bytes.len() > 8);

        // LFH-vs-CD tampered classes.dex must still be readable and report lfh_cd_mismatch!
        let (dex_bytes, read_anomalies) = mal
            .read_entry_by_name("classes.dex", ReadLimits::default())
            .expect("recover LFH-mismatched dex");
        assert!(dex_bytes.starts_with(b"dex\n"));
        assert!(read_anomalies.iter().any(|a| a.kind == "lfh_cd_mismatch"));
    }

    #[test]
    fn enforces_zip_bomb_limits() {
        let mut builder = fe_fixtures::SyntheticApkBuilder::new();
        builder.add_deflated("payload.bin", &vec![b'A'; 64 * 1024]);
        let archive = ApkArchive::from_bytes(builder.build()).expect("open");
        let err = archive
            .read_entry_by_name(
                "payload.bin",
                ReadLimits {
                    max_uncompressed_bytes: 1024,
                    max_compression_ratio: 1000,
                },
            )
            .unwrap_err();
        assert!(matches!(err, ContainerError::LimitExceeded { .. }));
    }

    #[test]
    fn opens_standalone_dex_xapk_aab_and_aar_containers() {
        // 1. Standalone raw `.dex` (zero-copy)
        let dex_bytes = fe_fixtures::sample_bytecode_dex();
        let dex_arch = ApkArchive::from_bytes(dex_bytes.clone()).expect("open raw .dex");
        assert_eq!(dex_arch.container_kind(), "dex");
        assert_eq!(dex_arch.dex_entries().len(), 1);
        let (read_back, _) = dex_arch
            .read_entry_by_name("classes.dex", ReadLimits::default())
            .expect("read classes.dex");
        assert_eq!(read_back.as_ref(), dex_bytes.as_slice());

        // 2. Split APK `.xapk` bundle merging base.apk + split_config.arm64_v8a.apk
        let mut base = fe_fixtures::SyntheticApkBuilder::new();
        base.add_stored(
            "AndroidManifest.xml",
            &fe_fixtures::sample_manifest_axml(false),
        );
        base.add_stored("classes.dex", &dex_bytes);
        let mut split_abi = fe_fixtures::SyntheticApkBuilder::new();
        split_abi.add_stored("lib/arm64-v8a/libsplit.so", b"\x7fELFsplit");
        let mut xapk = fe_fixtures::SyntheticApkBuilder::new();
        xapk.add_stored("base.apk", &base.build());
        xapk.add_stored("config.arm64_v8a.apk", &split_abi.build());
        let merged = ApkArchive::from_bytes(xapk.build()).expect("open .xapk");
        assert_eq!(merged.container_kind(), "xapk");
        assert!(merged.find_entry("AndroidManifest.xml").is_some());
        assert_eq!(merged.dex_entries().len(), 1);
        assert_eq!(merged.native_lib_entries().len(), 1);
        assert_eq!(
            merged.native_lib_entries()[0].name,
            "lib/arm64-v8a/libsplit.so"
        );

        // 3. Google Play `.aab` bundle projection
        let mut aab = fe_fixtures::SyntheticApkBuilder::new();
        aab.add_stored("base/manifest/AndroidManifest.xml", b"proto-placeholder");
        aab.add_stored("base/dex/classes.dex", &dex_bytes);
        aab.add_stored("base/lib/arm64-v8a/libaab.so", b"\x7fELFaab");
        let aab_arch = ApkArchive::from_bytes(aab.build()).expect("open .aab");
        assert_eq!(aab_arch.container_kind(), "aab");
        assert!(aab_arch.find_entry("AndroidManifest.xml").is_some());
        assert_eq!(aab_arch.dex_entries().len(), 1);
        assert_eq!(aab_arch.native_lib_entries().len(), 1);

        // 4. Android Library `.aar` archive (`jni/` -> `lib/`)
        let mut aar = fe_fixtures::SyntheticApkBuilder::new();
        aar.add_stored("AndroidManifest.xml", b"<manifest package=\"com.fe.lib\"/>");
        aar.add_stored("classes.jar", b"PK\x05\x06");
        aar.add_stored("jni/arm64-v8a/libsdk.so", b"\x7fELFsdk");
        let aar_arch = ApkArchive::from_bytes(aar.build()).expect("open .aar");
        assert_eq!(aar_arch.container_kind(), "aar");
        assert_eq!(aar_arch.native_lib_entries().len(), 1);
        assert_eq!(
            aar_arch.native_lib_entries()[0].name,
            "lib/arm64-v8a/libsdk.so"
        );
    }

    #[test]
    fn discovers_and_reads_embedded_plugin_jars_and_dexes() {
        let primary_dex = fe_fixtures::sample_primary_dex();
        let secondary_dex = fe_fixtures::sample_secondary_dex();

        let mut plugin_jar = fe_fixtures::SyntheticApkBuilder::new();
        plugin_jar.add_stored("classes.dex", &secondary_dex);

        let mut plain_zip = fe_fixtures::SyntheticApkBuilder::new();
        plain_zip.add_stored("readme.txt", b"not a dex plugin");

        let mut apk = fe_fixtures::SyntheticApkBuilder::new();
        apk.add_stored("classes.dex", &primary_dex);
        apk.add_deflated("assets/plugins/feature_a.jar", &plugin_jar.build());
        apk.add_stored("assets/extra/loose.dex", &secondary_dex);
        apk.add_stored("assets/data/bundle.zip", &plain_zip.build());

        let archive = ApkArchive::from_bytes(apk.build()).expect("open apk with plugins");
        // Root dex_entries() stays strictly root-only so repack/65K checks never corrupt plugins.
        assert_eq!(archive.dex_entries().len(), 1);
        assert_eq!(archive.dex_entries()[0].name, "classes.dex");

        // Embedded plugin jars & loose dexes mount automatically; non-DEX zips are ignored silently.
        let plugins = archive.embedded_plugins();
        assert_eq!(plugins.len(), 2, "expected 2 DEX plugins, got {plugins:?}");
        assert_eq!(archive.plugin_dex_entries().len(), 2);
        assert_eq!(archive.all_dex_entries().len(), 3);

        let virtual_name = "assets/plugins/feature_a.jar!classes.dex";
        let (raw, _) = archive
            .read_entry_by_name(virtual_name, ReadLimits::default())
            .expect("read nested plugin dex");
        assert_eq!(raw.as_ref(), secondary_dex.as_slice());
    }

    #[test]
    fn opens_standalone_dex_jar_with_arbitrary_dex_names() {
        let primary_dex = fe_fixtures::sample_primary_dex();
        let secondary_dex = fe_fixtures::sample_secondary_dex();

        let mut jar = fe_fixtures::SyntheticApkBuilder::new();
        jar.add_stored("alpha.dex", &primary_dex);
        jar.add_deflated("sub/beta.dex", &secondary_dex);
        jar.add_stored("fake.dex", b"not-actually-dex");

        let archive = ApkArchive::from_bytes(jar.build()).expect("open standalone dex jar");
        assert_eq!(archive.container_kind(), "dex_jar");
        assert_eq!(archive.dex_entries().len(), 2);
        assert_eq!(archive.dex_entries()[0].name, "classes.dex");
        assert_eq!(archive.dex_entries()[1].name, "classes2.dex");

        let (b1, _) = archive
            .read_entry_by_name("classes.dex", ReadLimits::default())
            .expect("read projected classes.dex");
        let (b2, _) = archive
            .read_entry_by_name("classes2.dex", ReadLimits::default())
            .expect("read projected classes2.dex");
        assert_eq!(b1.as_ref(), primary_dex.as_slice());
        assert_eq!(b2.as_ref(), secondary_dex.as_slice());
    }
}
