use crate::axml::{AxmlAttribute, AxmlDocument, AxmlEvent};
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Default, Serialize)]
pub struct ApplicationInfo {
    pub class_name: Option<String>,
    pub label: Option<String>,
    pub enabled: bool,
    pub debuggable: Option<bool>,
    pub allow_backup: Option<bool>,
    pub uses_cleartext_traffic: Option<bool>,
    pub network_security_config: Option<String>,
    pub app_component_factory: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct IntentFilterInfo {
    pub actions: Vec<String>,
    pub categories: Vec<String>,
    pub schemes: Vec<String>,
    pub hosts: Vec<String>,
    pub ports: Vec<String>,
    pub paths: BTreeMap<String, Vec<String>>,
    pub mime_types: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ComponentInfo {
    pub kind: String,
    pub element: String,
    pub name: String,
    pub canonical_class_id: String,
    pub exported_attr: Option<bool>,
    pub effective_exported: bool,
    pub default_exported: bool,
    pub enabled: bool,
    pub permission: Option<String>,
    pub authorities: Vec<String>,
    pub target_activity: Option<String>,
    pub intent_filters: Vec<IntentFilterInfo>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ComponentExportSummary {
    pub total: usize,
    pub exported: usize,
    pub default_exported: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeepLinkRoute {
    pub component: String,
    pub filter_index: usize,
    pub scheme: String,
    pub host: String,
    pub port: Option<String>,
    pub uri: String,
    pub effective_exported: bool,
    pub enabled: bool,
    pub browsable: bool,
    pub view: bool,
    pub path_constraints: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ManifestInfo {
    pub package: String,
    pub version_code: Option<u64>,
    pub version_name: Option<String>,
    pub min_sdk: Option<u32>,
    pub target_sdk: Option<u32>,
    pub compile_sdk: Option<u32>,
    pub application: ApplicationInfo,
    pub permissions: Vec<String>,
    pub declared_permissions: Vec<String>,
    pub components: Vec<ComponentInfo>,
    pub component_summary: BTreeMap<String, ComponentExportSummary>,
    pub deep_links: Vec<DeepLinkRoute>,
}

struct PendingComponent {
    element: String,
    kind: String,
    name: String,
    exported_attr: Option<bool>,
    enabled: bool,
    permission: Option<String>,
    authorities: Vec<String>,
    target_activity: Option<String>,
    intent_filters: Vec<IntentFilterInfo>,
}

/// Extracts structured AndroidManifest semantics (components, Android default-exported rules,
/// permissions, SDK versions, and browsable/VIEW deep links) from a decoded AXML document.
pub fn extract_manifest(doc: &AxmlDocument) -> ManifestInfo {
    let mut package = String::new();
    let mut version_code_lo: Option<u32> = None;
    let mut version_code_major: Option<u32> = None;
    let mut version_name: Option<String> = None;
    let mut min_sdk: Option<u32> = None;
    let mut target_sdk: Option<u32> = None;
    let mut compile_sdk: Option<u32> = None;

    let mut application = ApplicationInfo {
        enabled: true,
        ..Default::default()
    };

    let mut permissions: Vec<String> = Vec::new();
    let mut declared_permissions: Vec<String> = Vec::new();
    let mut pending_components: Vec<PendingComponent> = Vec::new();
    let mut current_comp: Option<PendingComponent> = None;
    let mut current_filter: Option<IntentFilterInfo> = None;

    for ev in &doc.events {
        match ev {
            AxmlEvent::StartElement {
                name, attributes, ..
            } => match name.as_str() {
                "manifest" => {
                    if let Some(pkg) = attr_str(attributes, "package") {
                        package = pkg;
                    }
                    if let Some(vc) = attr_i64(attributes, "versionCode")
                        && vc >= 0
                    {
                        version_code_lo = Some(vc as u32);
                    }
                    if let Some(vcm) = attr_i64(attributes, "versionCodeMajor")
                        && vcm >= 0
                    {
                        version_code_major = Some(vcm as u32);
                    }
                    version_name = attr_str(attributes, "versionName");
                    if let Some(cs) = attr_i64(attributes, "compileSdkVersion")
                        && cs > 0
                    {
                        compile_sdk = Some(cs as u32);
                    }
                }
                "uses-sdk" => {
                    if let Some(v) = attr_i64(attributes, "minSdkVersion")
                        && v > 0
                    {
                        min_sdk = Some(v as u32);
                    }
                    if let Some(v) = attr_i64(attributes, "targetSdkVersion")
                        && v > 0
                    {
                        target_sdk = Some(v as u32);
                    }
                }
                "uses-permission" | "uses-permission-sdk-23" | "uses-permission-sdk-m" => {
                    if let Some(perm) = attr_str(attributes, "name")
                        && !perm.is_empty()
                        && !permissions.contains(&perm)
                    {
                        permissions.push(perm);
                    }
                }
                "permission" => {
                    if let Some(perm) = attr_str(attributes, "name")
                        && !perm.is_empty()
                        && !declared_permissions.contains(&perm)
                    {
                        declared_permissions.push(perm);
                    }
                }
                "application" => {
                    application.class_name =
                        attr_str(attributes, "name").map(|n| resolve_class_name(&package, &n));
                    application.label = attr_display(attributes, "label");
                    if let Some(en) = attr_bool(attributes, "enabled") {
                        application.enabled = en;
                    }
                    application.debuggable = attr_bool(attributes, "debuggable");
                    application.allow_backup = attr_bool(attributes, "allowBackup");
                    application.uses_cleartext_traffic =
                        attr_bool(attributes, "usesCleartextTraffic");
                    application.network_security_config =
                        attr_display(attributes, "networkSecurityConfig");
                    application.app_component_factory = attr_str(attributes, "appComponentFactory");
                }
                "activity" | "activity-alias" | "service" | "receiver" | "provider" => {
                    let raw_name = attr_str(attributes, "name").unwrap_or_default();
                    let full_name = resolve_class_name(&package, &raw_name);
                    let kind = name.strip_suffix("-alias").unwrap_or(name).to_string();
                    let exported_attr = attr_bool(attributes, "exported");
                    let enabled =
                        application.enabled && attr_bool(attributes, "enabled").unwrap_or(true);
                    let permission = attr_str(attributes, "permission");
                    let authorities = attr_str(attributes, "authorities")
                        .map(|s| {
                            s.split(';')
                                .map(str::trim)
                                .filter(|x| !x.is_empty())
                                .map(ToString::to_string)
                                .collect()
                        })
                        .unwrap_or_default();
                    let target_activity = attr_str(attributes, "targetActivity")
                        .map(|t| resolve_class_name(&package, &t));

                    current_comp = Some(PendingComponent {
                        element: name.clone(),
                        kind,
                        name: full_name,
                        exported_attr,
                        enabled,
                        permission,
                        authorities,
                        target_activity,
                        intent_filters: Vec::new(),
                    });
                }
                "intent-filter" => {
                    if current_comp.is_some() {
                        current_filter = Some(IntentFilterInfo::default());
                    }
                }
                "action" => {
                    if let Some(f) = &mut current_filter
                        && let Some(v) = attr_str(attributes, "name")
                    {
                        push_unique(&mut f.actions, v);
                    }
                }
                "category" => {
                    if let Some(f) = &mut current_filter
                        && let Some(v) = attr_str(attributes, "name")
                    {
                        push_unique(&mut f.categories, v);
                    }
                }
                "data" => {
                    if let Some(f) = &mut current_filter {
                        if let Some(s) = attr_str(attributes, "scheme") {
                            push_unique(&mut f.schemes, s);
                        }
                        if let Some(h) = attr_str(attributes, "host") {
                            push_unique(&mut f.hosts, h);
                        }
                        if let Some(p) = attr_display(attributes, "port") {
                            push_unique(&mut f.ports, p);
                        }
                        if let Some(m) = attr_str(attributes, "mimeType") {
                            push_unique(&mut f.mime_types, m);
                        }
                        for key in ["path", "pathPrefix", "pathPattern"] {
                            if let Some(val) = attr_str(attributes, key) {
                                let entry = f.paths.entry(key.to_string()).or_default();
                                push_unique(entry, val);
                            }
                        }
                    }
                }
                _ => {}
            },
            AxmlEvent::EndElement { name, .. } => {
                if name == "intent-filter" {
                    if let (Some(comp), Some(filter)) = (&mut current_comp, current_filter.take()) {
                        comp.intent_filters.push(filter);
                    }
                } else if let Some(comp) = &current_comp
                    && comp.element == *name
                {
                    pending_components.push(current_comp.take().unwrap());
                }
            }
            _ => {}
        }
    }
    if let Some(comp) = current_comp.take() {
        pending_components.push(comp);
    }

    let eff_target_sdk = target_sdk.unwrap_or(0);
    let mut components = Vec::with_capacity(pending_components.len());
    let mut component_summary: BTreeMap<String, ComponentExportSummary> = BTreeMap::new();
    let mut deep_links: Vec<DeepLinkRoute> = Vec::new();

    for c in pending_components {
        let has_filter = !c.intent_filters.is_empty();
        let (effective_exported, default_exported) = if !c.enabled {
            (false, false)
        } else {
            match c.exported_attr {
                Some(b) => (b, false),
                None => {
                    let def = if c.kind == "provider" {
                        eff_target_sdk > 0 && eff_target_sdk < 17
                    } else {
                        has_filter
                    };
                    (def, def)
                }
            }
        };

        let summary = component_summary.entry(c.kind.clone()).or_default();
        summary.total += 1;
        if effective_exported {
            summary.exported += 1;
        }
        if default_exported {
            summary.default_exported += 1;
        }

        if c.kind == "activity" {
            for (idx, f) in c.intent_filters.iter().enumerate() {
                if f.schemes.is_empty() {
                    continue;
                }
                let view = f.actions.iter().any(|a| a == "android.intent.action.VIEW");
                let browsable = f
                    .categories
                    .iter()
                    .any(|cat| cat == "android.intent.category.BROWSABLE");
                let hosts: Vec<String> = if f.hosts.is_empty() {
                    vec![String::new()]
                } else {
                    f.hosts.clone()
                };
                let port = f.ports.first().cloned();
                for scheme in &f.schemes {
                    for host in &hosts {
                        let mut uri = format!("{scheme}://{host}");
                        if let Some(p) = &port
                            && !host.is_empty()
                        {
                            uri.push(':');
                            uri.push_str(p);
                        }
                        if let Some(first_path) = f.paths.values().flat_map(|v| v.iter()).next() {
                            uri.push_str(first_path);
                        }
                        deep_links.push(DeepLinkRoute {
                            component: c.name.clone(),
                            filter_index: idx,
                            scheme: scheme.clone(),
                            host: host.clone(),
                            port: port.clone(),
                            uri,
                            effective_exported,
                            enabled: c.enabled,
                            browsable,
                            view,
                            path_constraints: f.paths.clone(),
                        });
                    }
                }
            }
        }

        let canonical_class_id = format!("class:{}", c.name);
        components.push(ComponentInfo {
            kind: c.kind,
            element: c.element,
            name: c.name,
            canonical_class_id,
            exported_attr: c.exported_attr,
            effective_exported,
            default_exported,
            enabled: c.enabled,
            permission: c.permission,
            authorities: c.authorities,
            target_activity: c.target_activity,
            intent_filters: c.intent_filters,
        });
    }

    let version_code = match (version_code_major, version_code_lo) {
        (Some(hi), Some(lo)) => Some(((hi as u64) << 32) | (lo as u64)),
        (None, Some(lo)) => Some(lo as u64),
        _ => None,
    };

    ManifestInfo {
        package,
        version_code,
        version_name,
        min_sdk,
        target_sdk,
        compile_sdk,
        application,
        permissions,
        declared_permissions,
        components,
        component_summary,
        deep_links,
    }
}

fn resolve_class_name(package: &str, name: &str) -> String {
    if name.is_empty() || package.is_empty() {
        return name.to_string();
    }
    if name.starts_with('.') {
        format!("{package}{name}")
    } else if !name.contains('.') {
        format!("{package}.{name}")
    } else {
        name.to_string()
    }
}

fn attr_str(attrs: &[AxmlAttribute], name: &str) -> Option<String> {
    attrs
        .iter()
        .find(|a| a.name == name)
        .and_then(|a| a.value.as_str().map(ToString::to_string))
}

fn attr_display(attrs: &[AxmlAttribute], name: &str) -> Option<String> {
    attrs
        .iter()
        .find(|a| a.name == name)
        .map(|a| a.value.as_display_string())
        .filter(|s| !s.is_empty())
}

fn attr_bool(attrs: &[AxmlAttribute], name: &str) -> Option<bool> {
    attrs
        .iter()
        .find(|a| a.name == name)
        .and_then(|a| a.value.as_bool())
}

fn attr_i64(attrs: &[AxmlAttribute], name: &str) -> Option<i64> {
    attrs
        .iter()
        .find(|a| a.name == name)
        .and_then(|a| a.value.as_i64())
}

fn push_unique(list: &mut Vec<String>, val: String) {
    if !list.contains(&val) {
        list.push(val);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::axml::{decode_axml, render_xml};

    #[test]
    fn decodes_valid_manifest_and_semantics() {
        let raw = fe_fixtures::sample_manifest_axml(false);
        let doc = decode_axml(&raw).expect("decode valid axml");
        assert!(doc.anomalies.is_empty());

        let info = extract_manifest(&doc);
        assert_eq!(info.package, "com.fe.demo");
        assert_eq!(info.version_code, Some(42));
        assert_eq!(info.version_name.as_deref(), Some("2.1.0"));
        assert_eq!(info.min_sdk, Some(24));
        assert_eq!(info.target_sdk, Some(34));
        assert_eq!(
            info.application.class_name.as_deref(),
            Some("com.fe.demo.DemoApp")
        );
        assert_eq!(info.application.uses_cleartext_traffic, Some(true));
        assert_eq!(info.permissions, vec!["android.permission.INTERNET"]);
        assert_eq!(info.components.len(), 3);

        // Activity: explicit exported=true
        let act = info
            .components
            .iter()
            .find(|c| c.kind == "activity")
            .unwrap();
        assert_eq!(act.name, "com.fe.demo.ui.MainActivity");
        assert!(act.effective_exported);
        assert!(!act.default_exported);

        // Service: unset exported + intent-filter => default exported
        let svc = info
            .components
            .iter()
            .find(|c| c.kind == "service")
            .unwrap();
        assert!(svc.effective_exported);
        assert!(svc.default_exported);

        // Provider: unset exported on targetSdk 34 => private
        let prov = info
            .components
            .iter()
            .find(|c| c.kind == "provider")
            .unwrap();
        assert!(!prov.effective_exported);

        // Deep link
        assert_eq!(info.deep_links.len(), 1);
        assert_eq!(info.deep_links[0].uri, "fedemo://open/item");
        assert!(info.deep_links[0].browsable && info.deep_links[0].view);

        let xml = render_xml(&doc);
        assert!(xml.contains("package=\"com.fe.demo\""));
        assert!(xml.contains("android:exported=\"true\""));
    }

    #[test]
    fn recovers_wiped_attribute_names_and_skips_unknown_chunks() {
        let raw = fe_fixtures::sample_manifest_axml(true);
        let doc = decode_axml(&raw).expect("decode obfuscated axml");
        assert!(doc.anomalies.iter().any(|a| a.kind == "unknown_axml_chunk"));
        assert!(
            doc.anomalies
                .iter()
                .any(|a| a.kind == "wiped_attribute_name_recovered")
        );

        let info = extract_manifest(&doc);
        assert_eq!(info.package, "com.fe.demo");
        assert_eq!(info.permissions, vec!["android.permission.INTERNET"]);
        let act = info
            .components
            .iter()
            .find(|c| c.kind == "activity")
            .unwrap();
        assert_eq!(act.name, "com.fe.demo.ui.MainActivity");
        assert!(act.effective_exported);
        assert_eq!(info.deep_links.len(), 1);
        assert_eq!(info.deep_links[0].uri, "fedemo://open/item");
    }
}
