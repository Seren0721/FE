//! ProGuard / R8 `mapping.txt` importer and heuristic automatic deobfuscator.
//!
//! Writes recovered class/method/field aliases into the APK's external `annotations.db`
//! in a single SQLite transaction so every subsequent decompile, call site, and one-click
//! source export automatically displays clean deobfuscated identifiers.

use crate::{
    ApkSession, QueryError, QueryStats, ResponseEnvelope, SCHEMA_VERSION, matches_package_prefix,
};
use dex_core::DexFile;
use rayon::prelude::*;
use serde::Serialize;
use std::collections::{BTreeSet, HashMap};
use std::time::Instant;

#[derive(Debug, Clone, Serialize)]
pub struct DeobfSummary {
    pub mode: String,
    pub classes_renamed: usize,
    pub methods_renamed: usize,
    pub fields_renamed: usize,
    pub total_written: usize,
    pub sample_mappings: Vec<(String, String)>,
}

impl ApkSession {
    /// Parses a standard ProGuard / R8 `mapping.txt` payload and imports class, method,
    /// and field renames atomically into `annotations.db` (`author = "mapping"`).
    pub fn import_proguard_mapping(
        &self,
        mapping_text: &str,
    ) -> Result<ResponseEnvelope<DeobfSummary>, QueryError> {
        let started = Instant::now();
        if mapping_text.trim().is_empty() {
            return Err(QueryError::InvalidArgument(
                "ProGuard mapping text must not be empty".into(),
            ));
        }

        let mut rows: Vec<(String, String, String, String, String)> = Vec::new();
        let mut classes_renamed = 0usize;
        let mut methods_renamed = 0usize;
        let mut fields_renamed = 0usize;
        let mut samples: Vec<(String, String)> = Vec::new();

        let mut current_obf_class: Option<String> = None;

        for raw_line in mapping_text.lines() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }

            // Class mapping line: `com.orig.Foo -> a.b.c:`
            if !raw_line.starts_with(' ') && !raw_line.starts_with('\t') {
                let line = trimmed.trim_end_matches(':');
                if let Some((orig, obf)) = line.split_once("->") {
                    let orig_cls = orig.trim();
                    let obf_cls = obf.trim();
                    if !orig_cls.is_empty() && !obf_cls.is_empty() {
                        current_obf_class = Some(obf_cls.to_string());
                        if orig_cls != obf_cls {
                            let simple = orig_cls.rsplit('.').next().unwrap_or(orig_cls);
                            let cid = format!("class:{obf_cls}");
                            rows.push((
                                cid,
                                "rename".into(),
                                "alias".into(),
                                simple.to_string(),
                                "mapping".into(),
                            ));
                            classes_renamed += 1;
                            if samples.len() < 20 {
                                samples.push((obf_cls.to_string(), orig_cls.to_string()));
                            }
                        }
                    }
                }
                continue;
            }

            // Member mapping line (indented):
            //   Method: `12:34:boolean verify(java.lang.String,int) -> b`
            //   Field:  `java.lang.String secretKey -> a`
            let Some(ref obf_cls) = current_obf_class else {
                continue;
            };
            let Some((left_raw, right_raw)) = trimmed.split_once("->") else {
                continue;
            };
            let obf_member = right_raw.trim();
            if obf_member.is_empty() {
                continue;
            }

            // Strip optional leading `startLine:endLine:` prefix
            let mut left = left_raw.trim();
            while let Some((first, rest)) = left.split_once(':') {
                if first.chars().all(|c| c.is_ascii_digit()) {
                    left = rest.trim();
                } else {
                    break;
                }
            }

            if let Some(open_paren) = left.find('(')
                && let Some(close_paren) = left.rfind(')')
                && close_paren > open_paren
            {
                let before_paren = left[..open_paren].trim();
                let params_str = left[open_paren + 1..close_paren].trim();
                if let Some((ret_ty, orig_mname)) = before_paren.rsplit_once(' ') {
                    let orig_name = orig_mname
                        .trim()
                        .rsplit('.')
                        .next()
                        .unwrap_or(orig_mname.trim());
                    // Strip optional trailing `:origLine` from original method name
                    let orig_name = orig_name.split(':').next().unwrap_or(orig_name);
                    if orig_name != obf_member && !orig_name.is_empty() {
                        let clean_params: Vec<&str> = if params_str.is_empty() {
                            Vec::new()
                        } else {
                            params_str.split(',').map(str::trim).collect()
                        };
                        let cid = format!(
                            "method:{obf_cls}#{obf_member}({}):{}",
                            clean_params.join(","),
                            ret_ty.trim()
                        );
                        rows.push((
                            cid,
                            "rename".into(),
                            "alias".into(),
                            orig_name.to_string(),
                            "mapping".into(),
                        ));
                        methods_renamed += 1;
                    }
                }
            } else if let Some((fty, orig_fname)) = left.rsplit_once(' ') {
                let orig_name = orig_fname.trim();
                if orig_name != obf_member && !orig_name.is_empty() {
                    let cid = format!("field:{obf_cls}#{obf_member}:{}", fty.trim());
                    rows.push((
                        cid,
                        "rename".into(),
                        "alias".into(),
                        orig_name.to_string(),
                        "mapping".into(),
                    ));
                    fields_renamed += 1;
                }
            }
        }

        let mut db = workspace_db::WorkspaceDb::open(&self.cache_dir, self.archive.sha256())
            .map_err(|e| QueryError::Internal(format!("annotations db open failed: {e}")))?;
        let total_written = db
            .upsert_annotations_batch(&rows)
            .map_err(|e| QueryError::Internal(format!("mapping batch write failed: {e}")))?;

        Ok(ResponseEnvelope {
            schema_version: SCHEMA_VERSION,
            command: "deobf".into(),
            apk_sha256: self.archive.sha256().to_string(),
            partial: false,
            next_cursor: None,
            full_result_path: None,
            data: DeobfSummary {
                mode: "proguard_mapping".into(),
                classes_renamed,
                methods_renamed,
                fields_renamed,
                total_written,
                sample_mappings: samples,
            },
            anomalies: Vec::new(),
            coverage_gaps: Vec::new(),
            stats: QueryStats {
                elapsed_ms: started.elapsed().as_millis() as u64,
                cache_hit: false,
            },
        })
    }

    /// Semantic & heuristic auto-deobfuscator (works WITHOUT `mapping.txt`):
    /// - Recovers readable class aliases from `SourceFile`, `TAG`/`LOG_TAG` static string constants,
    ///   and Android superclass roles (`Activity`, `Fragment`, `ViewModel`, etc.).
    /// - Recovers readable field names from JSON serialization annotations (`@SerializedName`,
    ///   `@JsonProperty`, `@JSONField`, `@SerialName`) converting keys like `access_token` -> `accessToken`.
    pub fn auto_deobfuscate(
        &self,
        package_filter: Option<&str>,
    ) -> Result<ResponseEnvelope<DeobfSummary>, QueryError> {
        let started = Instant::now();
        let fast = self.ensure_fast_dex_index();
        let pkg_filter = package_filter.map(str::trim).filter(|s| !s.is_empty());

        let mut rows: Vec<(String, String, String, String, String)> = Vec::new();
        let mut samples: Vec<(String, String)> = Vec::new();
        let mut per_pkg_used: HashMap<String, BTreeSet<String>> = HashMap::new();
        let mut classes_renamed = 0usize;
        let mut fields_renamed = 0usize;
        let mut renamed_class_cids: BTreeSet<String> = BTreeSet::new();

        // Pre-populate existing non-obfuscated class names per package to avoid collisions
        for entry in &fast.classes {
            let (pkg, short) = entry
                .item
                .name
                .rsplit_once('.')
                .unwrap_or(("", &entry.item.name));
            per_pkg_used
                .entry(pkg.to_string())
                .or_default()
                .insert(short.to_string());
        }

        // Group classes by DEX so we parse each DEX once in parallel for annotation/TAG semantic signals
        let mut by_dex: HashMap<&str, Vec<(u32, &crate::ClassListItem)>> = HashMap::new();
        for entry in &fast.classes {
            if let Some(pf) = pkg_filter
                && !matches_package_prefix(&entry.item.name, pf)
            {
                continue;
            }
            by_dex
                .entry(entry.dex.as_str())
                .or_default()
                .push((entry.class_def_idx, &entry.item));
        }

        // Phase A: Class-level `SourceFile` + superclass heuristics
        for entry in &fast.classes {
            let c = &entry.item;
            if let Some(pf) = pkg_filter
                && !matches_package_prefix(&c.name, pf)
            {
                continue;
            }
            let (pkg, short) = c.name.rsplit_once('.').unwrap_or(("", &c.name));
            if short.contains('$') || !looks_obfuscated_class_name(short) {
                continue;
            }

            let candidate_from_source = c.source_file.as_deref().and_then(extract_source_stem);
            let candidate_from_super = c
                .super_class
                .as_deref()
                .and_then(|sup| role_alias_from_super(sup, short));

            let Some(mut alias) = candidate_from_source.or(candidate_from_super) else {
                continue;
            };

            let used = per_pkg_used.entry(pkg.to_string()).or_default();
            if used.contains(&alias) {
                alias = format!("{alias}_{short}");
                if used.contains(&alias) {
                    continue;
                }
            }
            used.insert(alias.clone());
            renamed_class_cids.insert(c.canonical_id.clone());

            rows.push((
                c.canonical_id.clone(),
                "rename".into(),
                "alias".into(),
                alias.clone(),
                "auto-deobf".into(),
            ));
            classes_renamed += 1;
            if samples.len() < 25 {
                samples.push((c.name.clone(), alias));
            }
        }

        // Phase B: Parallel per-DEX semantic recovery from JSON field annotations
        // (`@SerializedName` / `@JsonProperty` / `@JSONField` / `@SerialName`) & `TAG` static constants
        type SemanticHit = (String, String, String, bool); // (canonical_id, display_orig, alias, is_class)
        let dex_list: Vec<(&str, Vec<(u32, &crate::ClassListItem)>)> = by_dex.into_iter().collect();
        let semantic_hits: Vec<SemanticHit> = dex_list
            .par_iter()
            .flat_map(|(dex_name, items)| {
                let Ok((dex_bytes, _)) = self.get_dex_bytes(dex_name) else {
                    return Vec::new();
                };
                let Ok(dex) = DexFile::parse(&dex_bytes) else {
                    return Vec::new();
                };
                let mut local: Vec<SemanticHit> = Vec::new();
                for &(cidx, item) in items {
                    // 1. JSON serialization annotations -> semantic field renames
                    let anns = dex.class_annotations(cidx);
                    if !anns.field_annotations.is_empty() {
                        let mut used_fnames: BTreeSet<String> = BTreeSet::new();
                        for (fcid, f_anns) in &anns.field_annotations {
                            // `field:pkg.Cls#name:type`
                            let Some(after_hash) = fcid.split_once('#').map(|(_, r)| r) else {
                                continue;
                            };
                            let fname = after_hash.split(':').next().unwrap_or("");
                            if !looks_obfuscated_field_name(fname) {
                                continue;
                            }
                            if let Some(json_key) = extract_serialized_field_key(f_anns)
                                && let Some(mut clean) = json_key_to_java_ident(&json_key)
                                && clean != fname
                            {
                                if used_fnames.contains(&clean) {
                                    clean = format!("{clean}_{fname}");
                                }
                                used_fnames.insert(clean.clone());
                                local.push((
                                    fcid.clone(),
                                    format!("{}.{}", item.name, fname),
                                    clean,
                                    false,
                                ));
                            }
                        }
                    }

                    // 2. `static final String TAG = "RealClassName"` fallback for stripped obfuscated classes
                    let (_, short) = item.name.rsplit_once('.').unwrap_or(("", &item.name));
                    if !short.contains('$')
                        && looks_obfuscated_class_name(short)
                        && !renamed_class_cids.contains(&item.canonical_id)
                        && let Ok(outline) = dex.class_outline(cidx)
                    {
                        for f in &outline.fields {
                            if matches!(f.name.as_str(), "TAG" | "LOG_TAG" | "sTag")
                                && f.field_type == "java.lang.String"
                                && let Some(ref sv) = f.initial_value
                                && let Some(stem) = extract_tag_class_alias(sv)
                            {
                                local.push((
                                    item.canonical_id.clone(),
                                    item.name.clone(),
                                    stem,
                                    true,
                                ));
                                break;
                            }
                        }
                    }
                }
                local
            })
            .collect();

        for (cid, orig_disp, mut alias, is_class) in semantic_hits {
            if is_class {
                if renamed_class_cids.contains(&cid) {
                    continue;
                }
                let (pkg, short) = orig_disp.rsplit_once('.').unwrap_or(("", &orig_disp));
                let used = per_pkg_used.entry(pkg.to_string()).or_default();
                if used.contains(&alias) {
                    alias = format!("{alias}_{short}");
                    if used.contains(&alias) {
                        continue;
                    }
                }
                used.insert(alias.clone());
                renamed_class_cids.insert(cid.clone());
                classes_renamed += 1;
            } else {
                fields_renamed += 1;
            }
            rows.push((
                cid,
                "rename".into(),
                "alias".into(),
                alias.clone(),
                "auto-deobf".into(),
            ));
            if samples.len() < 25 {
                samples.push((orig_disp, alias));
            }
        }

        let mut db = workspace_db::WorkspaceDb::open(&self.cache_dir, self.archive.sha256())
            .map_err(|e| QueryError::Internal(format!("annotations db open failed: {e}")))?;
        let total_written = db
            .upsert_annotations_batch(&rows)
            .map_err(|e| QueryError::Internal(format!("auto-deobf batch write failed: {e}")))?;

        Ok(ResponseEnvelope {
            schema_version: SCHEMA_VERSION,
            command: "deobf".into(),
            apk_sha256: self.archive.sha256().to_string(),
            partial: false,
            next_cursor: None,
            full_result_path: None,
            data: DeobfSummary {
                mode: "auto_semantic".into(),
                classes_renamed,
                methods_renamed: 0,
                fields_renamed,
                total_written,
                sample_mappings: samples,
            },
            anomalies: Vec::new(),
            coverage_gaps: Vec::new(),
            stats: QueryStats {
                elapsed_ms: started.elapsed().as_millis() as u64,
                cache_hit: false,
            },
        })
    }
}

fn looks_obfuscated_field_name(name: &str) -> bool {
    if name.is_empty() || name.starts_with('$') {
        return false;
    }
    if name.len() <= 2 {
        return true;
    }
    // Classic R8/ProGuard short field names (`f1234a`, `a0`, `o0O0`, `Il1l`)
    if name.len() == 3
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
    {
        return true;
    }
    if name.starts_with('f')
        && name.len() >= 4
        && name.len() <= 8
        && name[1..name.len() - 1]
            .chars()
            .all(|c| c.is_ascii_digit())
    {
        return true;
    }
    name.len() >= 4
        && (name.chars().all(|c| matches!(c, 'I' | 'l' | '1'))
            || name.chars().all(|c| matches!(c, 'O' | 'o' | '0')))
}

fn extract_serialized_field_key(anns: &[dex_core::DecodedAnnotation]) -> Option<String> {
    for ann in anns {
        let is_json_ann = matches!(
            ann.simple_name.as_str(),
            "SerializedName" | "JsonProperty" | "JSONField" | "SerialName" | "Json"
        ) || ann.type_name.ends_with(".SerializedName")
            || ann.type_name.ends_with(".JsonProperty")
            || ann.type_name.ends_with(".JSONField")
            || ann.type_name.ends_with(".SerialName");
        if !is_json_ann {
            continue;
        }
        for (k, v) in &ann.elements {
            if matches!(k.as_str(), "value" | "name") {
                let unquoted = v.trim().trim_matches('"').trim();
                if !unquoted.is_empty() && unquoted.len() <= 48 {
                    return Some(unquoted.to_string());
                }
            }
        }
    }
    None
}

fn json_key_to_java_ident(raw: &str) -> Option<String> {
    let mut out = String::new();
    let mut upper_next = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            if out.is_empty() {
                if ch.is_ascii_digit() {
                    out.push('f');
                }
                out.push(ch.to_ascii_lowercase());
            } else if upper_next {
                out.push(ch.to_ascii_uppercase());
            } else {
                out.push(ch);
            }
            upper_next = false;
        } else if matches!(ch, '_' | '-' | '.' | ' ' | '/') {
            if !out.is_empty() {
                upper_next = true;
            }
        } else {
            return None;
        }
    }
    if out.len() < 2 || out.len() > 48 {
        return None;
    }
    if matches!(
        out.as_str(),
        "class"
            | "return"
            | "public"
            | "private"
            | "protected"
            | "static"
            | "final"
            | "int"
            | "long"
            | "boolean"
            | "byte"
            | "short"
            | "char"
            | "float"
            | "double"
            | "void"
            | "new"
            | "this"
            | "super"
            | "package"
            | "import"
            | "default"
            | "switch"
            | "case"
            | "if"
            | "else"
            | "for"
            | "while"
            | "do"
            | "try"
            | "catch"
            | "finally"
            | "throw"
            | "null"
            | "true"
            | "false"
    ) {
        out.push_str("Val");
    }
    Some(out)
}

fn extract_tag_class_alias(raw_static_val: &str) -> Option<String> {
    let s = raw_static_val.trim().trim_matches('"').trim();
    if s.len() < 4 || s.len() > 40 {
        return None;
    }
    let first = s.chars().next()?;
    if !first.is_ascii_uppercase() {
        return None;
    }
    if s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && s.chars().any(|c| c.is_ascii_lowercase())
    {
        Some(s.to_string())
    } else {
        None
    }
}

fn looks_obfuscated_class_name(short: &str) -> bool {
    if short == "R" {
        return false;
    }
    if short.len() <= 2 {
        return true;
    }
    if short.len() == 3
        && short
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
    {
        return true;
    }
    // Classic Il1 / o0O confusion names
    if short.len() >= 4
        && (short.chars().all(|c| matches!(c, 'I' | 'l' | '1'))
            || short.chars().all(|c| matches!(c, 'O' | 'o' | '0')))
    {
        return true;
    }
    false
}

fn extract_source_stem(src: &str) -> Option<String> {
    let trimmed = src.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("SourceFile")
        || trimmed.eq_ignore_ascii_case("Unknown")
        || trimmed.contains("ProGuard")
    {
        return None;
    }
    let stem = trimmed
        .strip_suffix(".java")
        .or_else(|| trimmed.strip_suffix(".kt"))
        .unwrap_or(trimmed);
    if stem.len() >= 3
        && stem.len() <= 64
        && stem
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && stem.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        Some(stem.to_string())
    } else {
        None
    }
}

fn role_alias_from_super(super_class: &str, short: &str) -> Option<String> {
    let sup_short = super_class.rsplit('.').next().unwrap_or(super_class);
    let prefix = if sup_short.ends_with("Activity") {
        "ObfActivity"
    } else if sup_short.ends_with("Fragment") {
        "ObfFragment"
    } else if sup_short.ends_with("Service") {
        "ObfService"
    } else if sup_short.ends_with("Receiver") {
        "ObfReceiver"
    } else if sup_short.ends_with("Provider") {
        "ObfProvider"
    } else if sup_short.ends_with("ViewModel") {
        "ObfViewModel"
    } else if sup_short.ends_with("Adapter") {
        "ObfAdapter"
    } else if sup_short.ends_with("Dialog") {
        "ObfDialog"
    } else if sup_short.ends_with("View") || sup_short.ends_with("Layout") {
        "ObfView"
    } else if sup_short.ends_with("Application") {
        "ObfApplication"
    } else if sup_short.ends_with("Exception") {
        "ObfException"
    } else {
        return None;
    };
    Some(format!("{prefix}_{short}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use dex_core::DecodedAnnotation;

    #[test]
    fn semantic_json_field_and_tag_helpers_extract_clean_identifiers() {
        let gson = DecodedAnnotation {
            type_name: "com.google.gson.annotations.SerializedName".into(),
            simple_name: "SerializedName".into(),
            elements: vec![("value".into(), "\"access_token_v2\"".into())],
        };
        let key = extract_serialized_field_key(&[gson]).expect("gson key");
        assert_eq!(key, "access_token_v2");
        assert_eq!(
            json_key_to_java_ident(&key).as_deref(),
            Some("accessTokenV2")
        );

        let fastjson = DecodedAnnotation {
            type_name: "com.alibaba.fastjson.annotation.JSONField".into(),
            simple_name: "JSONField".into(),
            elements: vec![("name".into(), "\"user-profile-id\"".into())],
        };
        let fj_key = extract_serialized_field_key(&[fastjson]).expect("fastjson key");
        assert_eq!(
            json_key_to_java_ident(&fj_key).as_deref(),
            Some("userProfileId")
        );

        assert_eq!(
            extract_tag_class_alias("\"PaymentGateway\"").as_deref(),
            Some("PaymentGateway")
        );
        assert_eq!(extract_tag_class_alias("\"TAG\""), None);
        assert_eq!(extract_tag_class_alias("\"a b c\""), None);
    }
}
