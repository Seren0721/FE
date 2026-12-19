//! Discovery and safe read-only mounting of embedded plugin DEX containers
//! inside `assets/` and `res/raw/` (`.jar`, `.apk`, `.zip`, `.dex`, depth = 1).

use crate::{
    ApkArchive, Backing, ContainerAnomaly, ContainerError, METHOD_STORED, ReadLimits, ZipEntry,
    parse_dex_ordinal,
};
use serde::Serialize;
use std::collections::HashMap;

pub const MAX_PLUGIN_CONTAINER_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_TOTAL_PLUGIN_BYTES: u64 = 384 * 1024 * 1024;
pub const MAX_PLUGIN_CONTAINERS: usize = 64;

/// Metadata describing an embedded plugin container or standalone DEX discovered inside an APK.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct EmbeddedPluginInfo {
    /// Entry path inside the outer APK (e.g. `assets/plugins/feature.jar` or `assets/extra.dex`).
    pub path: String,
    /// Container kind: `"jar"` | `"apk"` | `"zip"` | `"dex"`.
    pub kind: String,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    /// Virtual DEX member names mounted from this plugin (e.g. `assets/plugins/feature.jar!classes.dex`).
    pub dex_members: Vec<String>,
    /// Populated when a candidate container could not be mounted (e.g. encrypted or over budget).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped_reason: Option<String>,
}

#[derive(Default)]
pub(crate) struct PluginIndex {
    pub(crate) plugins: Vec<EmbeddedPluginInfo>,
    pub(crate) dex_entries: Vec<ZipEntry>,
    pub(crate) anomalies: Vec<ContainerAnomaly>,
}

fn classify_plugin_candidate(name: &str) -> Option<&'static str> {
    if name.ends_with('/') {
        return None;
    }
    let lower = name.to_ascii_lowercase();
    if !(lower.starts_with("assets/") || lower.starts_with("res/raw/")) {
        return None;
    }
    if lower.ends_with(".jar") {
        Some("jar")
    } else if lower.ends_with(".apk") {
        Some("apk")
    } else if lower.ends_with(".zip") {
        Some("zip")
    } else if lower.ends_with(".dex") {
        Some("dex")
    } else {
        None
    }
}

fn is_dex_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 8 && &bytes[0..4] == b"dex\n" && bytes[7] == 0
}

pub(crate) fn plugin_read_limits() -> ReadLimits {
    ReadLimits {
        max_uncompressed_bytes: MAX_PLUGIN_CONTAINER_BYTES,
        max_compression_ratio: 1000,
    }
}

/// Lists DEX entries inside an opened nested plugin archive (prefers standard `classes*.dex`,
/// falling back to any `.dex` entry in the nested container).
pub(crate) fn nested_archive_dex_entries(sub: &ApkArchive) -> Vec<&ZipEntry> {
    let std_dex = sub.dex_entries();
    if !std_dex.is_empty() {
        return std_dex;
    }
    let mut extras: Vec<&ZipEntry> = sub
        .entries
        .iter()
        .filter(|e| {
            !e.is_dir()
                && !e.is_symlink
                && !e.is_unsafe_path
                && sub.name_index.get(&e.name) == Some(&e.index)
                && e.name.to_ascii_lowercase().ends_with(".dex")
        })
        .collect();
    extras.sort_by(|a, b| a.name.cmp(&b.name));
    extras
}

pub(crate) fn discover_embedded_plugins(archive: &ApkArchive) -> PluginIndex {
    let mut index = PluginIndex::default();
    // Do not scan nested plugins inside standalone DEX files, DEX directories, or sub-archives.
    if archive.standalone_dex_zero_copy || archive.container_kind == "dex_dir" {
        return index;
    }

    let mut candidates: Vec<&ZipEntry> = archive
        .entries
        .iter()
        .filter(|e| {
            !e.is_symlink
                && !e.is_unsafe_path
                && archive.name_index.get(&e.name) == Some(&e.index)
                && classify_plugin_candidate(&e.name).is_some()
        })
        .collect();
    candidates.sort_by(|a, b| a.name.cmp(&b.name));

    let limits = plugin_read_limits();
    let mut scanned = 0usize;
    let mut total_uncompressed = 0u64;
    let mut next_virtual_idx = 0usize;

    for entry in candidates {
        let Some(kind) = classify_plugin_candidate(&entry.name) else {
            continue;
        };
        if scanned >= MAX_PLUGIN_CONTAINERS {
            index.plugins.push(EmbeddedPluginInfo {
                path: entry.name.clone(),
                kind: kind.to_string(),
                compressed_size: entry.compressed_size,
                uncompressed_size: entry.uncompressed_size,
                dex_members: Vec::new(),
                skipped_reason: Some(format!(
                    "embedded plugin container limit ({MAX_PLUGIN_CONTAINERS}) exceeded"
                )),
            });
            continue;
        }
        if entry.uncompressed_size > MAX_PLUGIN_CONTAINER_BYTES {
            index.plugins.push(EmbeddedPluginInfo {
                path: entry.name.clone(),
                kind: kind.to_string(),
                compressed_size: entry.compressed_size,
                uncompressed_size: entry.uncompressed_size,
                dex_members: Vec::new(),
                skipped_reason: Some(format!(
                    "plugin size {} exceeds per-plugin limit {}",
                    entry.uncompressed_size, MAX_PLUGIN_CONTAINER_BYTES
                )),
            });
            continue;
        }
        if total_uncompressed.saturating_add(entry.uncompressed_size) > MAX_TOTAL_PLUGIN_BYTES {
            index.plugins.push(EmbeddedPluginInfo {
                path: entry.name.clone(),
                kind: kind.to_string(),
                compressed_size: entry.compressed_size,
                uncompressed_size: entry.uncompressed_size,
                dex_members: Vec::new(),
                skipped_reason: Some(format!(
                    "total embedded plugin budget ({MAX_TOTAL_PLUGIN_BYTES} bytes) exceeded"
                )),
            });
            continue;
        }

        scanned += 1;

        if kind == "dex" {
            match archive.read_entry(entry, limits) {
                Ok((bytes, read_anoms)) => {
                    if !is_dex_magic(&bytes) {
                        continue;
                    }
                    total_uncompressed = total_uncompressed.saturating_add(bytes.len() as u64);
                    index.anomalies.extend(read_anoms);
                    let mut cloned = entry.clone();
                    cloned.index = (usize::MAX / 2).saturating_add(next_virtual_idx);
                    next_virtual_idx += 1;
                    index.dex_entries.push(cloned);
                    index.plugins.push(EmbeddedPluginInfo {
                        path: entry.name.clone(),
                        kind: "dex".into(),
                        compressed_size: entry.compressed_size,
                        uncompressed_size: bytes.len() as u64,
                        dex_members: vec![entry.name.clone()],
                        skipped_reason: None,
                    });
                }
                Err(ContainerError::EncryptedEntry { .. }) => {
                    index.plugins.push(EmbeddedPluginInfo {
                        path: entry.name.clone(),
                        kind: "dex".into(),
                        compressed_size: entry.compressed_size,
                        uncompressed_size: entry.uncompressed_size,
                        dex_members: Vec::new(),
                        skipped_reason: Some("encrypted entry".into()),
                    });
                }
                Err(err) => {
                    index.plugins.push(EmbeddedPluginInfo {
                        path: entry.name.clone(),
                        kind: "dex".into(),
                        compressed_size: entry.compressed_size,
                        uncompressed_size: entry.uncompressed_size,
                        dex_members: Vec::new(),
                        skipped_reason: Some(err.to_string()),
                    });
                }
            }
            continue;
        }

        // `.jar` / `.apk` / `.zip`
        let (bytes, read_anoms) = match archive.read_entry(entry, limits) {
            Ok(v) => v,
            Err(ContainerError::EncryptedEntry { .. }) => {
                index.plugins.push(EmbeddedPluginInfo {
                    path: entry.name.clone(),
                    kind: kind.to_string(),
                    compressed_size: entry.compressed_size,
                    uncompressed_size: entry.uncompressed_size,
                    dex_members: Vec::new(),
                    skipped_reason: Some("encrypted archive".into()),
                });
                continue;
            }
            Err(_) => continue,
        };

        // Fast magic check: skip non-ZIP asset blobs silently.
        if bytes.len() < 22 || !bytes.starts_with(b"PK") {
            continue;
        }
        let Ok(sub) = ApkArchive::parse_zip_only(Backing::Bytes(bytes.into_owned())) else {
            continue;
        };
        let mut inner_dexes = nested_archive_dex_entries(&sub);
        if inner_dexes.is_empty() {
            // Plain resource/JVM-only ZIP/JAR with no DEX payload — ignore quietly.
            continue;
        }
        inner_dexes.sort_by_key(|e| (parse_dex_ordinal(&e.name).unwrap_or(u32::MAX), e.name.clone()));

        total_uncompressed = total_uncompressed.saturating_add(entry.uncompressed_size);
        index.anomalies.extend(read_anoms);
        let mut dex_members = Vec::with_capacity(inner_dexes.len());
        for inner in inner_dexes {
            let virtual_name = format!("{}!{}", entry.name, inner.name);
            dex_members.push(virtual_name.clone());
            index.dex_entries.push(ZipEntry {
                index: (usize::MAX / 2).saturating_add(next_virtual_idx),
                name: virtual_name,
                compression_method: METHOD_STORED,
                flags: 0,
                crc32: inner.crc32,
                compressed_size: inner.compressed_size,
                uncompressed_size: inner.uncompressed_size,
                local_header_offset: 0,
                external_attrs: inner.external_attrs,
                is_symlink: false,
                is_unsafe_path: false,
                is_fake_encrypted_candidate: false,
            });
            next_virtual_idx += 1;
        }
        index.plugins.push(EmbeddedPluginInfo {
            path: entry.name.clone(),
            kind: kind.to_string(),
            compressed_size: entry.compressed_size,
            uncompressed_size: entry.uncompressed_size,
            dex_members,
            skipped_reason: None,
        });
    }

    // Build a quick sanity lookup — no raw jar buffers kept alive here.
    let _ = HashMap::<String, usize>::new();
    index
}

/// Reads an inner entry from a nested container (`<outer>!<inner>`) safely without recursion.
pub(crate) fn read_nested_entry_bytes(
    archive: &ApkArchive,
    outer_name: &str,
    inner_name: &str,
    inner_limits: ReadLimits,
) -> Result<(Vec<u8>, Vec<ContainerAnomaly>), ContainerError> {
    let outer_entry = archive
        .find_entry(outer_name)
        .ok_or_else(|| ContainerError::EntryNotFound(outer_name.to_string()))?;
    let (outer_bytes, mut anoms) = archive.read_entry(outer_entry, plugin_read_limits())?;
    let sub = ApkArchive::parse_zip_only(Backing::Bytes(outer_bytes.into_owned()))?;
    let (inner_bytes, inner_anoms) = sub.read_entry_by_name(inner_name, inner_limits)?;
    anoms.extend(inner_anoms);
    Ok((inner_bytes.into_owned(), anoms))
}
