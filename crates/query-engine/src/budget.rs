use crate::{QueryError, ResponseEnvelope, SCHEMA_VERSION};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct BudgetConfig {
    pub max_bytes: Option<usize>,
    pub pretty: bool,
    pub spill_dir: PathBuf,
}

impl Default for BudgetConfig {
    fn default() -> Self {
        let spill_dir = std::env::temp_dir().join("fe-spills");
        Self {
            max_bytes: None,
            pretty: false,
            spill_dir,
        }
    }
}

/// Serializes a `ResponseEnvelope` to JSON while enforcing optional `--max-bytes` output budget.
/// If exceeded, writes the full JSON to a content-addressed `0600` spill file and returns a
/// compact envelope with `partial: true` and `full_result_path`.
pub fn serialize_with_budget<T: Serialize>(
    envelope: &ResponseEnvelope<T>,
    cfg: &BudgetConfig,
) -> Result<String, QueryError> {
    let full = if cfg.pretty {
        serde_json::to_string_pretty(envelope)
    } else {
        serde_json::to_string(envelope)
    }
    .map_err(|e| QueryError::Internal(format!("json serialization failed: {e}")))?;

    let Some(limit) = cfg.max_bytes else {
        return Ok(full);
    };
    if full.len() <= limit {
        return Ok(full);
    }

    let spill_path = write_spill_file(&cfg.spill_dir, full.as_bytes())?;
    let spill_str = spill_path.to_string_lossy().into_owned();

    let preview = serde_json::json!({
        "truncated_bytes": full.len(),
        "max_bytes": limit,
        "note": "Full response exceeded --max-bytes budget and was written to full_result_path. Use pagination/filters or read the spill file selectively."
    });

    let compact = ResponseEnvelope {
        schema_version: SCHEMA_VERSION,
        command: envelope.command.clone(),
        apk_sha256: envelope.apk_sha256.clone(),
        partial: true,
        next_cursor: envelope.next_cursor.clone(),
        full_result_path: Some(spill_str),
        data: preview,
        anomalies: envelope.anomalies.clone(),
        coverage_gaps: envelope.coverage_gaps.clone(),
        stats: envelope.stats.clone(),
    };

    let out = if cfg.pretty {
        serde_json::to_string_pretty(&compact)
    } else {
        serde_json::to_string(&compact)
    }
    .map_err(|e| QueryError::Internal(format!("compact json serialization failed: {e}")))?;

    Ok(out)
}

fn write_spill_file(dir: &Path, content: &[u8]) -> Result<PathBuf, QueryError> {
    fs::create_dir_all(dir)
        .map_err(|e| QueryError::Internal(format!("failed creating spill dir: {e}")))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }

    let digest = Sha256::digest(content);
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    let path = dir.join(format!("{hex}.json"));

    if path.exists() {
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| QueryError::Internal(format!("spill stat failed: {e}")))?;
        if !meta.file_type().is_file() {
            return Err(QueryError::Internal(
                "refusing to overwrite non-regular spill file".into(),
            ));
        }
        return Ok(path);
    }

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(&path)
        .map_err(|e| QueryError::Internal(format!("failed creating spill file: {e}")))?;
    f.write_all(content)
        .map_err(|e| QueryError::Internal(format!("failed writing spill file: {e}")))?;
    Ok(path)
}
