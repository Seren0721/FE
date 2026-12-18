//! High-level non-destructive APK build operations:
//! - Binary AXML compilation (`compile_xml_file` — `aapt2`-free)
//! - Lossless `resources.arsc` patching & `res/values[-*]/*.xml` compilation (`patch_arsc_file` — `apktool`-free)
//! - Pure-Rust Smali assembly (`assemble_smali_path` / `assemble_smali_sources_to_file` — `smali`-free)
//! - Non-destructive APK overlay + inline repacking with automatic XML -> AXML, `res/values/*.xml` -> ARSC,
//!   `.smali` -> DEX 035 + lossless base-DEX class stripping, and `zipalign` (`repack_apk_with_overlay`)
//! - Non-destructive APK v1 + v2 cryptographic signing with `.jks`/`.p12`/`.pfx` keystores,
//!   RSA/EC PEM keys, or local cached RSA-2048 debug identity (`resign_apk_file`)

use crate::{ApkSession, QueryError, default_cache_dir};
use apk_container::{
    ReadLimits, RepackSummary, SignSummary, SigningIdentityRequest, load_signing_identity_unified,
    repack_apk, sign_apk_v1_v2_with_key,
};
use axml_arsc::{
    ArscAppliedPatch, ArscPatchOp, compile_xml_to_axml, parse_values_xml_patches, patch_arsc,
};
use dex_core::{assemble_smali_to_dex, strip_classes_from_dex};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize)]
pub struct XmlCompileResult {
    pub input_path: String,
    pub output_path: String,
    pub output_bytes: usize,
    pub resolved_with_arsc: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ArscPatchResult {
    pub input_path: String,
    pub output_path: String,
    pub output_bytes: usize,
    pub applied: Vec<ArscAppliedPatch>,
    pub unmatched: Vec<String>,
    pub appended_strings: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct SmaliAssembleResult {
    pub input_path: String,
    pub output_path: String,
    pub smali_files_count: usize,
    pub class_descriptors: Vec<String>,
    pub method_count: usize,
    pub field_count: usize,
    pub output_bytes: usize,
}

/// Optional in-memory patches merged alongside `--overlay <dir>` (used by CLI `--set-res` and GUI in-place editor).
#[derive(Debug, Clone, Default)]
pub struct InlineRepackPatches {
    pub arsc_ops: Vec<ArscPatchOp>,
    pub smali_sources: Vec<String>,
    pub manifest_xml: Option<String>,
    /// Arbitrary archive-relative text/XML/asset file patches `(relative_path, utf8_content)`.
    /// Automatically compiles `AndroidManifest.xml` & `res/**/*.xml` to binary AXML,
    /// parses `res/values[-*]/*.xml` into lossless `resources.arsc` patches,
    /// assembles `*.smali`, and writes all other files (e.g. `assets/**`) verbatim.
    pub text_files: Vec<(String, String)>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RepackWorkflowResult {
    pub base_apk: String,
    pub output_path: String,
    pub compiled_xml_files: Vec<String>,
    pub patched_arsc_entries: Vec<ArscAppliedPatch>,
    pub assembled_smali_classes: Vec<String>,
    pub patched_dex_files: Vec<String>,
    pub repack: RepackSummary,
    pub sign: Option<SignSummary>,
}

/// Compiles a plain-text Android XML file (`AndroidManifest.xml`, `res/xml/*.xml`, `res/layout/*.xml`)
/// into binary AXML (`0x0003`). If `context_apk` is provided, its `resources.arsc` is used to
/// resolve `@string/...` / `@drawable/...` / `@xml/...` symbolic references to 32-bit resource IDs.
pub fn compile_xml_file(
    input_xml: &Path,
    output_axml: &Path,
    context_apk: Option<&Path>,
) -> Result<XmlCompileResult, QueryError> {
    let text = fs::read_to_string(input_xml)
        .map_err(|e| QueryError::InvalidArgument(format!("failed reading XML input: {e}")))?;
    compile_xml_text_to_file(
        &text,
        &input_xml.display().to_string(),
        output_axml,
        context_apk,
    )
}

/// Compiles plain-text Android XML string directly to binary AXML file.
pub fn compile_xml_text_to_file(
    xml_text: &str,
    input_label: &str,
    output_axml: &Path,
    context_apk: Option<&Path>,
) -> Result<XmlCompileResult, QueryError> {
    let mut resolved_with_arsc = false;
    let compiled = if let Some(apk_path) = context_apk {
        let session = ApkSession::open(apk_path)?;
        let arsc = session.get_cached_arsc();
        let table = arsc.table.as_deref();
        resolved_with_arsc = table.is_some();
        compile_xml_to_axml(xml_text, table)
            .map_err(|e| QueryError::InvalidArgument(format!("AXML compile error: {e}")))?
    } else {
        compile_xml_to_axml(xml_text, None)
            .map_err(|e| QueryError::InvalidArgument(format!("AXML compile error: {e}")))?
    };

    write_parent_and_bytes(output_axml, &compiled)?;
    Ok(XmlCompileResult {
        input_path: input_label.to_string(),
        output_path: output_axml.display().to_string(),
        output_bytes: compiled.len(),
        resolved_with_arsc,
    })
}

/// Losslessly patches a `resources.arsc` binary (or extracts and patches `resources.arsc` from an APK)
/// using one or more [`ArscPatchOp`] edits and writes the patched `resources.arsc` to `output_arsc`.
pub fn patch_arsc_file(
    input_apk_or_arsc: &Path,
    output_arsc: &Path,
    ops: &[ArscPatchOp],
) -> Result<ArscPatchResult, QueryError> {
    if ops.is_empty() {
        return Err(QueryError::InvalidArgument(
            "at least one --set or --values resource patch must be supplied".into(),
        ));
    }
    let raw_bytes = fs::read(input_apk_or_arsc)
        .map_err(|e| QueryError::InvalidArgument(format!("failed reading input: {e}")))?;
    let arsc_raw =
        if raw_bytes.len() >= 2 && u16::from_le_bytes([raw_bytes[0], raw_bytes[1]]) == 0x0002 {
            raw_bytes
        } else {
            let session = ApkSession::open(input_apk_or_arsc)?;
            let entry = session
                .archive
                .find_entry("resources.arsc")
                .ok_or_else(|| QueryError::NotFound("resources.arsc not found in APK".into()))?;
            let (bytes, _) = session.archive.read_entry(entry, ReadLimits::default())?;
            bytes.into_owned()
        };

    let patched = patch_arsc(&arsc_raw, ops)
        .map_err(|e| QueryError::InvalidArgument(format!("ARSC patch error: {e}")))?;
    write_parent_and_bytes(output_arsc, &patched.bytes)?;

    Ok(ArscPatchResult {
        input_path: input_apk_or_arsc.display().to_string(),
        output_path: output_arsc.display().to_string(),
        output_bytes: patched.bytes.len(),
        applied: patched.applied,
        unmatched: patched.unmatched,
        appended_strings: patched.appended_strings,
    })
}

/// Assembles a single `.smali` file or a directory of `.smali` files recursively into a valid
/// DEX 035 binary (`output_dex`).
pub fn assemble_smali_path(
    input: &Path,
    output_dex: &Path,
) -> Result<SmaliAssembleResult, QueryError> {
    let mut smali_paths = Vec::new();
    if input.is_file() {
        smali_paths.push(input.to_path_buf());
    } else if input.is_dir() {
        collect_smali_files(input, &mut smali_paths)?;
        smali_paths.sort();
    } else {
        return Err(QueryError::InvalidArgument(format!(
            "Smali input path '{}' does not exist",
            input.display()
        )));
    }
    if smali_paths.is_empty() {
        return Err(QueryError::InvalidArgument(format!(
            "no .smali files found under '{}'",
            input.display()
        )));
    }

    let mut owned_sources = Vec::with_capacity(smali_paths.len());
    for p in &smali_paths {
        let content = fs::read_to_string(p).map_err(|e| {
            QueryError::InvalidArgument(format!("failed reading Smali '{}': {e}", p.display()))
        })?;
        owned_sources.push(content);
    }
    let refs: Vec<&str> = owned_sources.iter().map(String::as_str).collect();
    assemble_smali_sources_to_file(&refs, &input.display().to_string(), output_dex)
}

/// Assembles in-memory Smali source strings directly into a DEX 035 file.
pub fn assemble_smali_sources_to_file(
    sources: &[&str],
    input_label: &str,
    output_dex: &Path,
) -> Result<SmaliAssembleResult, QueryError> {
    let assembled = assemble_smali_to_dex(sources)
        .map_err(|e| QueryError::InvalidArgument(format!("Smali assembly error: {e}")))?;
    write_parent_and_bytes(output_dex, &assembled.dex_bytes)?;

    Ok(SmaliAssembleResult {
        input_path: input_label.to_string(),
        output_path: output_dex.display().to_string(),
        smali_files_count: sources.len(),
        class_descriptors: assembled.class_descriptors,
        method_count: assembled.method_count,
        field_count: assembled.field_count,
        output_bytes: assembled.dex_bytes.len(),
    })
}

/// Non-destructively repacks `base_apk` with an optional `overlay_dir` and optional inline patches:
/// - Auto-compiles plain-text `AndroidManifest.xml` & `res/**/*.xml` into binary AXML
/// - Auto-patches `resources.arsc` from `res/values[-*]/*.xml` & inline `arsc_ops`
/// - Auto-assembles any `*.smali` files / inline Smali into a patched DEX 035 and losslessly strips
///   replaced classes from base `classes*.dex` entries to avoid runtime duplicate-class conflicts
/// - Applies `zipalign` (4K `.so` / 4B stored)
/// - Optionally signs with v1 + v2 RSA or ECDSA (`.jks`, `.p12`/`.pfx`, PEM, or local debug key)
pub fn repack_apk_with_overlay(
    base_apk: &Path,
    overlay_dir: Option<&Path>,
    output_apk: &Path,
    sign: bool,
    signing: &SigningIdentityRequest<'_>,
    inline: Option<&InlineRepackPatches>,
) -> Result<RepackWorkflowResult, QueryError> {
    let session = ApkSession::open(base_apk)?;
    let arsc_cached = session.get_cached_arsc();
    let res_table = arsc_cached.table.as_deref();

    let mut overlay_map: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut compiled_xml_files: Vec<String> = Vec::new();
    let mut arsc_ops: Vec<ArscPatchOp> = Vec::new();
    let mut smali_sources: Vec<String> = Vec::new();
    let mut patched_arsc_entries: Vec<ArscAppliedPatch> = Vec::new();
    let mut assembled_smali_classes: Vec<String> = Vec::new();
    let mut patched_dex_files: Vec<String> = Vec::new();

    if let Some(dir) = overlay_dir {
        if !dir.is_dir() {
            return Err(QueryError::InvalidArgument(format!(
                "overlay path '{}' is not a directory",
                dir.display()
            )));
        }
        let mut files = Vec::new();
        collect_overlay_files(dir, dir, &mut files)?;
        files.sort_by(|a, b| a.0.cmp(&b.0));

        for (rel, full_path) in files {
            if rel.to_ascii_lowercase().ends_with(".smali") {
                let text = fs::read_to_string(&full_path).map_err(|e| {
                    QueryError::InvalidArgument(format!(
                        "failed reading overlay Smali '{rel}': {e}"
                    ))
                })?;
                smali_sources.push(text);
                continue;
            }

            // Auto-parse `res/values[-*]/*.xml` (strings/bools/integers/colors) into ARSC patch ops
            if is_values_xml_path(&rel) {
                let text = fs::read_to_string(&full_path).map_err(|e| {
                    QueryError::InvalidArgument(format!(
                        "failed reading overlay values XML '{rel}': {e}"
                    ))
                })?;
                let parsed = parse_values_xml_patches(&text, Some(&rel));
                arsc_ops.extend(parsed);
                continue;
            }

            let raw = fs::read(&full_path).map_err(|e| {
                QueryError::Internal(format!("failed reading overlay file '{rel}': {e}"))
            })?;
            let is_android_xml_target = rel == "AndroidManifest.xml"
                || (rel.starts_with("res/")
                    && !rel.starts_with("res/values")
                    && rel.to_ascii_lowercase().ends_with(".xml"));
            let already_binary_axml =
                raw.len() >= 2 && u16::from_le_bytes([raw[0], raw[1]]) == 0x0003;

            let final_bytes = if is_android_xml_target && !already_binary_axml {
                let xml_text = std::str::from_utf8(&raw).map_err(|_| {
                    QueryError::InvalidArgument(format!(
                        "overlay XML '{rel}' is neither binary AXML nor valid UTF-8 XML"
                    ))
                })?;
                let compiled = compile_xml_to_axml(xml_text, res_table).map_err(|e| {
                    QueryError::InvalidArgument(format!(
                        "failed compiling overlay XML '{rel}' to binary AXML: {e}"
                    ))
                })?;
                compiled_xml_files.push(rel.clone());
                compiled
            } else {
                raw
            };
            overlay_map.insert(rel, final_bytes);
        }
    }

    // Merge optional inline patches (CLI `--set-res` or GUI in-place CodeViewer edits)
    if let Some(inl) = inline {
        arsc_ops.extend(inl.arsc_ops.iter().cloned());
        smali_sources.extend(inl.smali_sources.iter().cloned());
        for (raw_path, content) in &inl.text_files {
            let rel = raw_path.trim().replace('\\', "/");
            let rel = rel.trim_start_matches('/').to_string();
            if rel.is_empty() || rel.split('/').any(|seg| seg == "..") {
                return Err(QueryError::InvalidArgument(format!(
                    "invalid inline patch path '{raw_path}'"
                )));
            }
            if rel.to_ascii_lowercase().ends_with(".smali") {
                smali_sources.push(content.clone());
                continue;
            }
            if is_values_xml_path(&rel) {
                let parsed = parse_values_xml_patches(content, Some(&rel));
                arsc_ops.extend(parsed);
                continue;
            }
            let is_android_xml_target = rel == "AndroidManifest.xml"
                || (rel.starts_with("res/")
                    && !rel.starts_with("res/values")
                    && rel.to_ascii_lowercase().ends_with(".xml"));
            if is_android_xml_target {
                let compiled = compile_xml_to_axml(content, res_table).map_err(|e| {
                    QueryError::InvalidArgument(format!(
                        "failed compiling inline XML '{rel}' to binary AXML: {e}"
                    ))
                })?;
                if !compiled_xml_files.contains(&rel) {
                    compiled_xml_files.push(rel.clone());
                }
                overlay_map.insert(rel, compiled);
            } else {
                overlay_map.insert(rel, content.as_bytes().to_vec());
            }
        }
        if let Some(ref man_xml) = inl.manifest_xml
            && !man_xml.trim().is_empty()
        {
            let compiled = compile_xml_to_axml(man_xml, res_table).map_err(|e| {
                QueryError::InvalidArgument(format!(
                    "failed compiling inline AndroidManifest.xml to binary AXML: {e}"
                ))
            })?;
            if !compiled_xml_files.iter().any(|x| x == "AndroidManifest.xml") {
                compiled_xml_files.push("AndroidManifest.xml".into());
            }
            overlay_map.insert("AndroidManifest.xml".into(), compiled);
        }
    }

    // Losslessly patch base `resources.arsc` when values XMLs or inline `--set-res` ops are present
    if !arsc_ops.is_empty() && !overlay_map.contains_key("resources.arsc") {
        let entry = session
            .archive
            .find_entry("resources.arsc")
            .ok_or_else(|| {
                QueryError::NotFound(
                    "cannot patch resources: base APK has no resources.arsc".into(),
                )
            })?;
        let (raw_arsc, _) = session.archive.read_entry(entry, ReadLimits::default())?;
        let patched = patch_arsc(&raw_arsc, &arsc_ops)
            .map_err(|e| QueryError::InvalidArgument(format!("resources.arsc patch error: {e}")))?;
        patched_arsc_entries = patched.applied;
        overlay_map.insert("resources.arsc".into(), patched.bytes);
    }

    // Assemble overlay `.smali` files into a patched DEX and losslessly strip replaced classes from base DEXs
    if !smali_sources.is_empty() {
        let refs: Vec<&str> = smali_sources.iter().map(String::as_str).collect();
        let assembled = assemble_smali_to_dex(&refs).map_err(|e| {
            QueryError::InvalidArgument(format!("overlay Smali assembly error: {e}"))
        })?;
        let replace_set: HashSet<String> = assembled.class_descriptors.iter().cloned().collect();
        assembled_smali_classes = assembled.class_descriptors;

        let limits = ReadLimits::default();
        let mut max_ordinal = 0u32;
        for dex_entry in session.archive.dex_entries() {
            if let Some(ord) = dex_ordinal_from_name(&dex_entry.name) {
                max_ordinal = max_ordinal.max(ord);
            }
            if overlay_map.contains_key(&dex_entry.name) {
                continue;
            }
            let (raw_dex, _) = session.archive.read_entry(dex_entry, limits)?;
            let (patched_base, removed) =
                strip_classes_from_dex(&raw_dex, &replace_set).map_err(|e| {
                    QueryError::Internal(format!(
                        "failed stripping replaced classes from '{}': {e}",
                        dex_entry.name
                    ))
                })?;
            if removed > 0 {
                patched_dex_files.push(dex_entry.name.clone());
                overlay_map.insert(dex_entry.name.clone(), patched_base);
            }
        }
        for name in overlay_map.keys() {
            if let Some(ord) = dex_ordinal_from_name(name) {
                max_ordinal = max_ordinal.max(ord);
            }
        }

        let next_dex_name = if max_ordinal == 0 {
            "classes.dex".to_string()
        } else {
            format!("classes{}.dex", max_ordinal + 1)
        };
        patched_dex_files.push(next_dex_name.clone());
        overlay_map.insert(next_dex_name, assembled.dex_bytes);
    }

    // Release read-only mmap on base_apk before repacking (important for Windows file-sharing hygiene)
    drop(session);

    if sign {
        let tmp_unsigned = temp_sibling_path(output_apk);
        let repack_summary = repack_apk(base_apk, &overlay_map, &tmp_unsigned, true)?;
        let cache_dir = default_cache_dir();
        let identity = load_signing_identity_unified(signing, &cache_dir)?;
        let sign_res = sign_apk_v1_v2_with_key(
            &tmp_unsigned,
            output_apk,
            &identity.key,
            &identity.cert_der,
            &identity.source_label,
        );
        let _ = fs::remove_file(&tmp_unsigned);
        let sign_summary = sign_res?;
        Ok(RepackWorkflowResult {
            base_apk: base_apk.display().to_string(),
            output_path: output_apk.display().to_string(),
            compiled_xml_files,
            patched_arsc_entries,
            assembled_smali_classes,
            patched_dex_files,
            repack: repack_summary,
            sign: Some(sign_summary),
        })
    } else {
        let repack_summary = repack_apk(base_apk, &overlay_map, output_apk, true)?;
        Ok(RepackWorkflowResult {
            base_apk: base_apk.display().to_string(),
            output_path: output_apk.display().to_string(),
            compiled_xml_files,
            patched_arsc_entries,
            assembled_smali_classes,
            patched_dex_files,
            repack: repack_summary,
            sign: None,
        })
    }
}

/// Non-destructively zipaligns and signs `input_apk` with APK Signature Scheme v1 + v2 into `output_apk`
/// using `.jks` / `.p12` / `.pfx`, PEM `--key`+`--cert`, or local FE debug key.
pub fn resign_apk_file(
    input_apk: &Path,
    output_apk: &Path,
    signing: &SigningIdentityRequest<'_>,
) -> Result<SignSummary, QueryError> {
    let cache_dir = default_cache_dir();
    let identity = load_signing_identity_unified(signing, &cache_dir)?;
    Ok(sign_apk_v1_v2_with_key(
        input_apk,
        output_apk,
        &identity.key,
        &identity.cert_der,
        &identity.source_label,
    )?)
}

fn is_values_xml_path(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    if !lower.ends_with(".xml") || lower.ends_with("/public.xml") {
        return false;
    }
    lower.starts_with("res/values/") || lower.starts_with("res/values-")
}

fn write_parent_and_bytes(dest: &Path, bytes: &[u8]) -> Result<(), QueryError> {
    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| QueryError::Internal(format!("failed creating output dir: {e}")))?;
    }
    fs::write(dest, bytes)
        .map_err(|e| QueryError::Internal(format!("failed writing output file: {e}")))
}

fn dex_ordinal_from_name(name: &str) -> Option<u32> {
    if name == "classes.dex" {
        return Some(1);
    }
    let rest = name.strip_prefix("classes")?.strip_suffix(".dex")?;
    rest.parse::<u32>().ok().filter(|&n| n >= 2)
}

fn collect_smali_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), QueryError> {
    let entries = fs::read_dir(dir)
        .map_err(|e| QueryError::Internal(format!("failed listing Smali dir: {e}")))?;
    for entry in entries {
        let entry = entry
            .map_err(|e| QueryError::Internal(format!("failed reading Smali dir entry: {e}")))?;
        let path = entry.path();
        if path.is_dir() {
            collect_smali_files(&path, out)?;
        } else if path.is_file()
            && path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("smali"))
        {
            out.push(path);
        }
    }
    Ok(())
}

fn collect_overlay_files(
    root: &Path,
    current: &Path,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), QueryError> {
    let entries = fs::read_dir(current)
        .map_err(|e| QueryError::Internal(format!("failed listing overlay dir: {e}")))?;
    for entry in entries {
        let entry = entry
            .map_err(|e| QueryError::Internal(format!("failed reading overlay entry: {e}")))?;
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str == ".DS_Store" || name_str == "Thumbs.db" || name_str == "resources-arsc.json" {
            continue;
        }
        if path.is_dir() {
            collect_overlay_files(root, &path, out)?;
        } else if path.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|e| QueryError::Internal(e.to_string()))?;
            let rel_posix = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            out.push((rel_posix, path));
        }
    }
    Ok(())
}

fn temp_sibling_path(output_apk: &Path) -> PathBuf {
    let file_name = output_apk
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "repack.apk".into());
    let tmp_name = format!(".{file_name}.fe-unsigned-{}.tmp", std::process::id());
    match output_apk.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct InlineTextFilePatch {
    pub path: String,
    pub content: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BuildRepackPayload {
    pub base_apk: String,
    pub overlay_dir: Option<String>,
    pub output_apk: String,
    #[serde(default)]
    pub sign: bool,
    pub ks_path: Option<String>,
    pub ks_pass: Option<String>,
    pub ks_alias: Option<String>,
    pub key_pass: Option<String>,
    pub key_path: Option<String>,
    pub cert_path: Option<String>,
    #[serde(default)]
    pub arsc_ops: Vec<ArscPatchOp>,
    #[serde(default)]
    pub smali_sources: Vec<String>,
    pub manifest_xml: Option<String>,
    #[serde(default)]
    pub text_files: Vec<InlineTextFilePatch>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BuildResignPayload {
    pub input_apk: String,
    pub output_apk: String,
    pub ks_path: Option<String>,
    pub ks_pass: Option<String>,
    pub ks_alias: Option<String>,
    pub key_pass: Option<String>,
    pub key_path: Option<String>,
    pub cert_path: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BuildSmaliAsmPayload {
    pub input_path: Option<String>,
    pub smali_text: Option<String>,
    pub output_dex: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BuildXmlCompilePayload {
    pub input_path: Option<String>,
    pub xml_text: Option<String>,
    pub output_axml: String,
    pub context_apk: Option<String>,
}

fn non_empty_path_opt(opt: &Option<String>) -> Option<PathBuf> {
    opt.as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
}

fn non_empty_str_opt(opt: &Option<String>) -> Option<&str> {
    opt.as_deref().filter(|s| !s.is_empty())
}

/// Shared execution handler for GUI (Tauri IPC) and local HTTP server (`/api/build/repack`).
pub fn execute_build_repack(payload: BuildRepackPayload) -> Result<RepackWorkflowResult, QueryError> {
    let base_trimmed = payload.base_apk.trim();
    if base_trimmed.is_empty() {
        return Err(QueryError::InvalidArgument("missing 'base_apk'".into()));
    }
    let out_trimmed = payload.output_apk.trim();
    if out_trimmed.is_empty() {
        return Err(QueryError::InvalidArgument("missing 'output_apk'".into()));
    }
    let base_apk = PathBuf::from(base_trimmed);
    let output_apk = PathBuf::from(out_trimmed);
    let overlay_dir = non_empty_path_opt(&payload.overlay_dir);
    let ks_path = non_empty_path_opt(&payload.ks_path);
    let key_path = non_empty_path_opt(&payload.key_path);
    let cert_path = non_empty_path_opt(&payload.cert_path);
    let signing = SigningIdentityRequest {
        ks_path: ks_path.as_deref(),
        ks_pass: payload.ks_pass.as_deref(),
        ks_alias: non_empty_str_opt(&payload.ks_alias),
        key_pass: non_empty_str_opt(&payload.key_pass),
        key_path: key_path.as_deref(),
        cert_path: cert_path.as_deref(),
    };
    let text_files: Vec<(String, String)> = payload
        .text_files
        .into_iter()
        .map(|f| (f.path, f.content))
        .collect();
    let manifest_xml = payload
        .manifest_xml
        .filter(|s| !s.trim().is_empty());
    let has_inline = !payload.arsc_ops.is_empty()
        || !payload.smali_sources.is_empty()
        || !text_files.is_empty()
        || manifest_xml.is_some();
    let inline = has_inline.then_some(InlineRepackPatches {
        arsc_ops: payload.arsc_ops,
        smali_sources: payload.smali_sources,
        manifest_xml,
        text_files,
    });
    repack_apk_with_overlay(
        &base_apk,
        overlay_dir.as_deref(),
        &output_apk,
        payload.sign,
        &signing,
        inline.as_ref(),
    )
}

/// Shared execution handler for GUI (Tauri IPC) and local HTTP server (`/api/build/resign`).
pub fn execute_build_resign(payload: BuildResignPayload) -> Result<SignSummary, QueryError> {
    let inp_trimmed = payload.input_apk.trim();
    if inp_trimmed.is_empty() {
        return Err(QueryError::InvalidArgument("missing 'input_apk'".into()));
    }
    let out_trimmed = payload.output_apk.trim();
    if out_trimmed.is_empty() {
        return Err(QueryError::InvalidArgument("missing 'output_apk'".into()));
    }
    let input_apk = PathBuf::from(inp_trimmed);
    let output_apk = PathBuf::from(out_trimmed);
    let ks_path = non_empty_path_opt(&payload.ks_path);
    let key_path = non_empty_path_opt(&payload.key_path);
    let cert_path = non_empty_path_opt(&payload.cert_path);
    let signing = SigningIdentityRequest {
        ks_path: ks_path.as_deref(),
        ks_pass: payload.ks_pass.as_deref(),
        ks_alias: non_empty_str_opt(&payload.ks_alias),
        key_pass: non_empty_str_opt(&payload.key_pass),
        key_path: key_path.as_deref(),
        cert_path: cert_path.as_deref(),
    };
    resign_apk_file(&input_apk, &output_apk, &signing)
}

/// Shared execution handler for GUI (Tauri IPC) and local HTTP server (`/api/build/smali-asm`).
pub fn execute_build_smali_asm(
    payload: BuildSmaliAsmPayload,
) -> Result<SmaliAssembleResult, QueryError> {
    let out_trimmed = payload.output_dex.trim();
    if out_trimmed.is_empty() {
        return Err(QueryError::InvalidArgument("missing 'output_dex'".into()));
    }
    let out = PathBuf::from(out_trimmed);
    if let Some(text) = payload.smali_text.as_deref().filter(|s| !s.trim().is_empty()) {
        assemble_smali_sources_to_file(&[text], "inline.smali", &out)
    } else if let Some(inp) = non_empty_path_opt(&payload.input_path) {
        assemble_smali_path(&inp, &out)
    } else {
        Err(QueryError::InvalidArgument(
            "请提供 Smali 源码文本或选择 .smali 文件/目录".into(),
        ))
    }
}

/// Shared execution handler for GUI (Tauri IPC) and local HTTP server (`/api/build/xml-compile`).
pub fn execute_build_xml_compile(
    payload: BuildXmlCompilePayload,
) -> Result<XmlCompileResult, QueryError> {
    let out_trimmed = payload.output_axml.trim();
    if out_trimmed.is_empty() {
        return Err(QueryError::InvalidArgument("missing 'output_axml'".into()));
    }
    let out = PathBuf::from(out_trimmed);
    let ctx_apk = non_empty_path_opt(&payload.context_apk);
    if let Some(text) = payload.xml_text.as_deref().filter(|s| !s.trim().is_empty()) {
        compile_xml_text_to_file(text, "inline.xml", &out, ctx_apk.as_deref())
    } else if let Some(inp) = non_empty_path_opt(&payload.input_path) {
        compile_xml_file(&inp, &out, ctx_apk.as_deref())
    } else {
        Err(QueryError::InvalidArgument(
            "请提供明文 XML 内容或选择 XML 输入文件".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inline_text_files_and_class_smali_roundtrip_repack() {
        let mut apk = fe_fixtures::SyntheticApkBuilder::new();
        apk.add_deflated(
            "AndroidManifest.xml",
            &fe_fixtures::sample_manifest_axml(false),
        )
        .add_deflated("resources.arsc", &fe_fixtures::sample_modern_arsc(false))
        .add_stored("classes.dex", &fe_fixtures::sample_bytecode_dex())
        .add_stored("assets/www/app.js", b"const FLAG = false;");

        let tmp_dir = std::env::temp_dir().join(format!("fe-inline-repack-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp_dir);
        fs::create_dir_all(&tmp_dir).unwrap();
        let base_path = tmp_dir.join("base.apk");
        let out_path = tmp_dir.join("patched.apk");
        fs::write(&base_path, apk.build()).unwrap();

        // 1. Disassemble full class Smali just like GUI's CodeViewer does
        let base_session = ApkSession::open(&base_path).unwrap();
        let classes = base_session.classes(crate::ClassesQuery::default()).unwrap();
        let cls_name = &classes.data.items[0].name;
        let dis = base_session.disasm(cls_name, false).unwrap();
        let full_smali = dis
            .data
            .class_smali
            .expect("class disasm must provide compilable class_smali");
        assert!(full_smali.contains(".class "));
        assert!(full_smali.contains(".method "));

        // 2. Repack with inline XML + asset + class Smali
        let nsc_xml = r#"<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
    <base-config cleartextTrafficPermitted="true">
        <trust-anchors><certificates src="user" /></trust-anchors>
    </base-config>
</network-security-config>"#;
        let inline = InlineRepackPatches {
            arsc_ops: Vec::new(),
            smali_sources: vec![full_smali],
            manifest_xml: None,
            text_files: vec![
                ("res/xml/network_security_config.xml".into(), nsc_xml.into()),
                ("assets/www/app.js".into(), "const FLAG = true;".into()),
            ],
        };
        let res = repack_apk_with_overlay(
            &base_path,
            None,
            &out_path,
            true,
            &SigningIdentityRequest::default(),
            Some(&inline),
        )
        .expect("inline repack");

        assert!(
            res.compiled_xml_files
                .contains(&"res/xml/network_security_config.xml".to_string())
        );
        assert_eq!(res.assembled_smali_classes.len(), 1);
        assert!(
            res.sign
                .as_ref()
                .is_some_and(|s| s.schemes.iter().any(|sc| sc == "v2"))
        );

        // Verify repacked APK parses cleanly & contains compiled AXML + updated asset
        let patched_session = ApkSession::open(&out_path).unwrap();
        let sig = patched_session.signatures();
        assert_eq!(sig.data.content_digest_verified, Some(true));
        let js = patched_session
            .resources(crate::ResourceQuery {
                file: Some("assets/www/app.js".into()),
                ..Default::default()
            })
            .unwrap();
        match js.data {
            crate::ResourceResponse::FileText { content, .. } => {
                assert_eq!(content, "const FLAG = true;");
            }
            other => panic!("expected FileText, got {other:?}"),
        }

        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
