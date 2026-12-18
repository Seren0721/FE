//! Persistent "Recent Projects" (`recent_projects.json`) store for FE GUI & local server.
//!
//! Stored inside the workspace cache root (ignored by SHA-256 workspace directory scans),
//! tracks opened APK/DEX paths, package/version metadata, pin state, live file existence,
//! and whether a local SQLite index is currently warm for instant reopen.

use crate::types::{InspectSummary, ResponseEnvelope};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const RECENT_FILE_NAME: &str = "recent_projects.json";
const MAX_RECENT_PROJECTS: usize = 20;

static RECENT_IO_LOCK: Mutex<()> = Mutex::new(());

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecentProjectEntry {
    pub path: String,
    pub file_name: String,
    pub apk_sha256: String,
    pub package: Option<String>,
    pub app_name: Option<String>,
    pub version_name: Option<String>,
    pub file_size: u64,
    pub class_count: usize,
    pub dex_count: usize,
    pub last_opened_at: i64,
    #[serde(default)]
    pub pinned: bool,
    /// Computed live on read: whether `path` still exists on disk.
    #[serde(default)]
    pub exists: bool,
    /// Computed live on read: whether `<cache_root>/<apk_sha256>/index.db` is present.
    #[serde(default)]
    pub has_index: bool,
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn strip_windows_verbatim_prefix(s: String) -> String {
    if let Some(unc) = s.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        s
    }
}

fn normalize_display_path(path: &Path) -> String {
    let resolved = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    strip_windows_verbatim_prefix(resolved.to_string_lossy().into_owned())
}

fn path_match_key(raw: &str) -> String {
    let clean = strip_windows_verbatim_prefix(raw.trim().to_string());
    #[cfg(windows)]
    {
        clean.replace('/', "\\").to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        clean
    }
}

fn recent_file_path(cache_root: &Path) -> PathBuf {
    cache_root.join(RECENT_FILE_NAME)
}

fn hydrate_and_sort(cache_root: &Path, entries: &mut [RecentProjectEntry]) {
    for e in entries.iter_mut() {
        e.exists = Path::new(&e.path).is_file();
        e.has_index = !e.apk_sha256.is_empty()
            && cache_root
                .join(&e.apk_sha256)
                .join("index.db")
                .is_file();
    }
    entries.sort_by(|a, b| {
        b.pinned
            .cmp(&a.pinned)
            .then_with(|| b.last_opened_at.cmp(&a.last_opened_at))
            .then_with(|| a.file_name.cmp(&b.file_name))
    });
}

fn load_raw(cache_root: &Path) -> Vec<RecentProjectEntry> {
    let file = recent_file_path(cache_root);
    let Ok(bytes) = fs::read(&file) else {
        return Vec::new();
    };
    serde_json::from_slice::<Vec<RecentProjectEntry>>(&bytes).unwrap_or_default()
}

fn save_raw(cache_root: &Path, entries: &[RecentProjectEntry]) {
    if fs::create_dir_all(cache_root).is_err() {
        return;
    }
    let target = recent_file_path(cache_root);
    let tmp = cache_root.join(format!(
        "{RECENT_FILE_NAME}.{}.{}.tmp",
        std::process::id(),
        now_unix_secs()
    ));
    let Ok(payload) = serde_json::to_vec_pretty(entries) else {
        return;
    };
    if fs::write(&tmp, payload).is_err() {
        let _ = fs::remove_file(&tmp);
        return;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    if fs::rename(&tmp, &target).is_err() {
        let _ = fs::remove_file(&target);
        if fs::rename(&tmp, &target).is_err() {
            let _ = fs::remove_file(&tmp);
        }
    }
}

/// Lists recently opened APK/DEX projects with live file existence and warm-index flags.
pub fn list_recent_projects(cache_dir: Option<&Path>) -> Vec<RecentProjectEntry> {
    let root = cache_dir
        .map(Path::to_path_buf)
        .unwrap_or_else(crate::default_cache_dir);
    let _guard = RECENT_IO_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let mut entries = load_raw(&root);
    hydrate_and_sort(&root, &mut entries);
    entries
}

/// Records an opened APK/DEX into the persistent recent projects list (deduplicated by path).
pub fn record_recent_project(
    cache_dir: Option<&Path>,
    apk_path: &Path,
    summary: &ResponseEnvelope<InspectSummary>,
) -> Vec<RecentProjectEntry> {
    let root = cache_dir
        .map(Path::to_path_buf)
        .unwrap_or_else(crate::default_cache_dir);
    let display_path = normalize_display_path(apk_path);
    if display_path.is_empty() {
        return list_recent_projects(cache_dir);
    }
    let file_name = Path::new(&display_path)
        .file_name()
        .and_then(|s| s.to_str())
        .map(str::to_string)
        .unwrap_or_else(|| display_path.clone());
    let new_key = path_match_key(&display_path);

    let _guard = RECENT_IO_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let mut entries = load_raw(&root);
    let mut was_pinned = false;
    entries.retain(|e| {
        if path_match_key(&e.path) == new_key {
            was_pinned = was_pinned || e.pinned;
            false
        } else {
            true
        }
    });

    let manifest = summary.data.manifest.as_ref();
    entries.push(RecentProjectEntry {
        path: display_path,
        file_name,
        apk_sha256: summary.apk_sha256.clone(),
        package: manifest.map(|m| m.package.clone()).filter(|s| !s.is_empty()),
        app_name: manifest.and_then(|m| m.app_name.clone()).filter(|s| !s.is_empty()),
        version_name: manifest
            .and_then(|m| m.version_name.clone())
            .filter(|s| !s.is_empty()),
        file_size: summary.data.file_size,
        class_count: summary.data.total_class_count,
        dex_count: summary.data.dex_files.len(),
        last_opened_at: now_unix_secs(),
        pinned: was_pinned,
        exists: true,
        has_index: false,
    });

    hydrate_and_sort(&root, &mut entries);
    if entries.len() > MAX_RECENT_PROJECTS {
        // Keep all pinned items up to MAX_RECENT_PROJECTS and most-recent unpinned items.
        entries.truncate(MAX_RECENT_PROJECTS);
    }
    save_raw(&root, &entries);
    entries
}

/// Toggles pinned status for a recent project entry.
pub fn pin_recent_project(
    cache_dir: Option<&Path>,
    path: &str,
    pinned: bool,
) -> Vec<RecentProjectEntry> {
    let root = cache_dir
        .map(Path::to_path_buf)
        .unwrap_or_else(crate::default_cache_dir);
    let target_key = path_match_key(path);
    let _guard = RECENT_IO_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let mut entries = load_raw(&root);
    for e in &mut entries {
        if path_match_key(&e.path) == target_key {
            e.pinned = pinned;
        }
    }
    hydrate_and_sort(&root, &mut entries);
    save_raw(&root, &entries);
    entries
}

/// Removes a single entry from the recent projects list.
pub fn remove_recent_project(cache_dir: Option<&Path>, path: &str) -> Vec<RecentProjectEntry> {
    let root = cache_dir
        .map(Path::to_path_buf)
        .unwrap_or_else(crate::default_cache_dir);
    let target_key = path_match_key(path);
    let _guard = RECENT_IO_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let mut entries = load_raw(&root);
    entries.retain(|e| path_match_key(&e.path) != target_key);
    hydrate_and_sort(&root, &mut entries);
    save_raw(&root, &entries);
    entries
}

/// Clears recent projects: either only missing/deleted APK paths (`missing_only = true`),
/// or all entries (`missing_only = false`).
pub fn clear_recent_projects(
    cache_dir: Option<&Path>,
    missing_only: bool,
) -> Vec<RecentProjectEntry> {
    let root = cache_dir
        .map(Path::to_path_buf)
        .unwrap_or_else(crate::default_cache_dir);
    let _guard = RECENT_IO_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let mut entries = load_raw(&root);
    if missing_only {
        entries.retain(|e| Path::new(&e.path).is_file());
    } else {
        entries.clear();
    }
    hydrate_and_sort(&root, &mut entries);
    save_raw(&root, &entries);
    entries
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ApkSession;

    #[test]
    fn recent_projects_lifecycle_pin_index_and_missing_cleanup() {
        let base = std::env::temp_dir().join(format!("fe-recent-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let cache_dir = base.join("cache");
        fs::create_dir_all(&cache_dir).unwrap();

        let apk_a = base.join("alpha.apk");
        let apk_b = base.join("beta.apk");
        fs::write(&apk_a, fe_fixtures::minimal_valid_apk()).unwrap();
        fs::write(&apk_b, fe_fixtures::decompile_test_apk()).unwrap();

        let sess_a = ApkSession::open(&apk_a).unwrap().with_cache_dir(cache_dir.clone());
        let sum_a = sess_a.inspect();
        let sess_b = ApkSession::open(&apk_b).unwrap().with_cache_dir(cache_dir.clone());
        let sum_b = sess_b.inspect();
        assert_ne!(sum_a.apk_sha256, sum_b.apk_sha256);

        let list1 = record_recent_project(Some(&cache_dir), &apk_a, &sum_a);
        assert_eq!(list1.len(), 1);
        assert_eq!(list1[0].file_name, "alpha.apk");
        assert!(list1[0].exists);
        assert!(!list1[0].has_index);
        assert!(list1[0].package.is_some());

        // Pin alpha, then open beta -> alpha stays on top because it is pinned
        let pinned = pin_recent_project(Some(&cache_dir), &list1[0].path, true);
        assert!(pinned[0].pinned);

        let list2 = record_recent_project(Some(&cache_dir), &apk_b, &sum_b);
        assert_eq!(list2.len(), 2);
        assert_eq!(list2[0].file_name, "alpha.apk");
        assert!(list2[0].pinned);
        assert_eq!(list2[1].file_name, "beta.apk");

        // Re-recording alpha deduplicates and preserves pin state
        let list3 = record_recent_project(Some(&cache_dir), &apk_a, &sum_a);
        assert_eq!(list3.len(), 2);
        assert!(list3[0].pinned);

        // Create fake index.db for alpha's sha256 only -> live `has_index` reflects per-APK status
        let idx_dir = cache_dir.join(&sum_a.apk_sha256);
        fs::create_dir_all(&idx_dir).unwrap();
        fs::write(idx_dir.join("index.db"), b"sqlite").unwrap();
        let listed = list_recent_projects(Some(&cache_dir));
        let alpha_entry = listed.iter().find(|e| e.file_name == "alpha.apk").unwrap();
        let beta_entry = listed.iter().find(|e| e.file_name == "beta.apk").unwrap();
        assert!(alpha_entry.has_index);
        assert!(!beta_entry.has_index);

        // Delete beta.apk -> live `exists` turns false; missing_only cleanup removes only beta
        fs::remove_file(&apk_b).unwrap();
        let after_del = list_recent_projects(Some(&cache_dir));
        let beta = after_del.iter().find(|e| e.file_name == "beta.apk").unwrap();
        assert!(!beta.exists);

        let pruned = clear_recent_projects(Some(&cache_dir), true);
        assert_eq!(pruned.len(), 1);
        assert_eq!(pruned[0].file_name, "alpha.apk");

        // Remove single and clear all
        let after_rm = remove_recent_project(Some(&cache_dir), &pruned[0].path);
        assert!(after_rm.is_empty());

        assert_eq!(
            strip_windows_verbatim_prefix(r"\\?\C:\Users\dev\app.apk".into()),
            r"C:\Users\dev\app.apk"
        );
        assert_eq!(
            strip_windows_verbatim_prefix(r"\\?\UNC\server\share\app.apk".into()),
            r"\\server\share\app.apk"
        );

        let _ = fs::remove_dir_all(&base);
    }
}
