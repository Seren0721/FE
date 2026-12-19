//! Tolerant binary Android XML (AXML), modern `resources.arsc` (ARSC), and AndroidManifest engine.
//!
//! Designed to resist real-world anti-apktool obfuscation and Android 12–15 format changes:
//! - Resource-ID-first attribute resolution via embedded AOSP API 1–36 database (`android-framework-db`)
//! - Unknown chunk & corrupted-entry isolation (records anomaly with byte offset and continues)
//! - Modern ARSC `FLAG_SPARSE`, `FLAG_OFFSET16`, `FLAG_COMPACT`, variable `ResTable_config`, and bags

mod arsc;
mod arsc_edit;
mod axml;
mod axml_encode;
mod manifest;
mod proto_res;

pub use arsc::{
    ArscError, ResourceBagItem, ResourceEntry, ResourcePackageSummary, ResourceTable,
    ResourceValueEntry, decode_arsc,
};
pub use arsc_edit::{
    ArscAppliedPatch, ArscPatchOp, ArscPatchOutput, parse_values_xml_patches, patch_arsc,
};
pub use axml::{
    AxmlAnomaly, AxmlAttribute, AxmlDocument, AxmlError, AxmlEvent, AxmlResourceRef, AxmlValue,
    decode_axml, find_axml_resource_refs, render_xml, render_xml_with_resolver,
};
pub use axml_encode::{compile_xml_to_axml, encode_axml_document};
pub use manifest::{
    ApplicationInfo, ComponentExportSummary, ComponentInfo, DeepLinkRoute, IntentFilterInfo,
    ManifestInfo, extract_manifest,
};
pub use proto_res::{
    decode_any_android_xml, decode_plain_xml, decode_proto_arsc, decode_proto_xml,
};
