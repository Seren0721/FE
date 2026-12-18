//! Compile-time embedded AOSP `android.R` (API 1–36) attribute and framework resource database.
//!
//! Eliminates `apktool`'s external framework APK installation requirement and allows
//! recovering obfuscated AXML attributes whose string-pool names have been wiped.

/// Looks up a standard Android framework attribute name (`0x0101xxxx`) by Resource ID.
pub fn lookup_android_attr(res_id: u32) -> Option<&'static str> {
    if (res_id >> 16) != 0x0101 {
        return None;
    }
    ANDROID_ATTRS
        .binary_search_by_key(&res_id, |&(id, _)| id)
        .ok()
        .map(|idx| ANDROID_ATTRS[idx].1)
}

/// Reverse lookup: resolves a standard `android:` attribute name (e.g. `"exported"`, `"debuggable"`)
/// to its AOSP `android.R.attr` Resource ID (`0x0101xxxx`) for binary AXML compilation.
pub fn lookup_android_attr_id(name: &str) -> Option<u32> {
    ANDROID_ATTRS
        .iter()
        .find(|&&(_, n)| n == name)
        .map(|&(id, _)| id)
}

/// Reverse lookup for `@android:attr/...`, `@android:style/...`, or `@android:string/...`.
pub fn lookup_framework_ref_id(ref_str: &str) -> Option<u32> {
    let normalized = ref_str.strip_prefix('@').unwrap_or(ref_str);
    if let Some(attr) = normalized.strip_prefix("android:attr/") {
        return lookup_android_attr_id(attr);
    }
    let with_at = if ref_str.starts_with('@') {
        ref_str.to_string()
    } else {
        format!("@{ref_str}")
    };
    ANDROID_STYLE_AND_MISC
        .iter()
        .find(|&&(_, label)| label == with_at)
        .map(|&(id, _)| id)
}

/// Looks up a human-readable framework resource label for any `0x01xxxxxx` ID.
pub fn format_framework_ref(res_id: u32) -> Option<String> {
    if let Some(attr) = lookup_android_attr(res_id) {
        return Some(format!("@android:attr/{attr}"));
    }
    ANDROID_STYLE_AND_MISC
        .binary_search_by_key(&res_id, |&(id, _)| id)
        .ok()
        .map(|idx| ANDROID_STYLE_AND_MISC[idx].1.to_string())
}

/// Sorted table of common AOSP `android.R.attr` IDs covering AndroidManifest,
/// network_security_config, file_paths, layouts, themes, and API 1–36 attributes.
static ANDROID_ATTRS: &[(u32, &str)] = &[
    (0x0101_0000, "theme"),
    (0x0101_0001, "label"),
    (0x0101_0002, "icon"),
    (0x0101_0003, "name"),
    (0x0101_0004, "manageSpaceActivity"),
    (0x0101_0005, "allowClearUserData"),
    (0x0101_0006, "permission"),
    (0x0101_0007, "readPermission"),
    (0x0101_0008, "writePermission"),
    (0x0101_0009, "protectionLevel"),
    (0x0101_000a, "permissionGroup"),
    (0x0101_000b, "sharedUserId"),
    (0x0101_000c, "hasCode"),
    (0x0101_000d, "persistent"),
    (0x0101_000e, "enabled"),
    (0x0101_000f, "debuggable"),
    (0x0101_0010, "exported"),
    (0x0101_0011, "process"),
    (0x0101_0012, "taskAffinity"),
    (0x0101_0013, "multiprocess"),
    (0x0101_0014, "finishOnTaskLaunch"),
    (0x0101_0015, "clearTaskOnLaunch"),
    (0x0101_0016, "stateNotNeeded"),
    (0x0101_0017, "excludeFromRecents"),
    (0x0101_0018, "authorities"),
    (0x0101_0019, "syncable"),
    (0x0101_001a, "initOrder"),
    (0x0101_001b, "grantUriPermissions"),
    (0x0101_001c, "priority"),
    (0x0101_001d, "launchMode"),
    (0x0101_001e, "screenOrientation"),
    (0x0101_001f, "configChanges"),
    (0x0101_0020, "description"),
    (0x0101_0021, "targetPackage"),
    (0x0101_0022, "handleProfiling"),
    (0x0101_0023, "functionalTest"),
    (0x0101_0024, "value"),
    (0x0101_0025, "resource"),
    (0x0101_0026, "mimeType"),
    (0x0101_0027, "scheme"),
    (0x0101_0028, "host"),
    (0x0101_0029, "port"),
    (0x0101_002a, "path"),
    (0x0101_002b, "pathPrefix"),
    (0x0101_002c, "pathPattern"),
    (0x0101_002d, "action"),
    (0x0101_002e, "data"),
    (0x0101_002f, "targetClass"),
    (0x0101_0063, "color"),
    (0x0101_00af, "gravity"),
    (0x0101_00c4, "orientation"),
    (0x0101_00d0, "id"),
    (0x0101_00d1, "tag"),
    (0x0101_00d4, "background"),
    (0x0101_00d5, "padding"),
    (0x0101_00d6, "paddingLeft"),
    (0x0101_00d7, "paddingTop"),
    (0x0101_00d8, "paddingRight"),
    (0x0101_00d9, "paddingBottom"),
    (0x0101_00dc, "visibility"),
    (0x0101_00e5, "clickable"),
    (0x0101_00f4, "layout_width"),
    (0x0101_00f5, "layout_height"),
    (0x0101_00f6, "layout_margin"),
    (0x0101_0119, "src"),
    (0x0101_014f, "text"),
    (0x0101_0150, "hint"),
    (0x0101_0195, "textSize"),
    (0x0101_0198, "textColor"),
    (0x0101_020c, "minSdkVersion"),
    (0x0101_021b, "versionCode"),
    (0x0101_021c, "versionName"),
    (0x0101_022b, "windowSoftInputMode"),
    (0x0101_022d, "noHistory"),
    (0x0101_0261, "sharedUserLabel"),
    (0x0101_0270, "targetSdkVersion"),
    (0x0101_0271, "maxSdkVersion"),
    (0x0101_0280, "allowBackup"),
    (0x0101_0281, "killAfterRestore"),
    (0x0101_0282, "restoreNeedsApplication"),
    (0x0101_0283, "smallScreens"),
    (0x0101_0284, "normalScreens"),
    (0x0101_0285, "largeScreens"),
    (0x0101_0286, "anyDensity"),
    (0x0101_028e, "required"),
    (0x0101_02b7, "installLocation"),
    (0x0101_02d3, "hardwareAccelerated"),
    (0x0101_035a, "largeHeap"),
    (0x0101_038e, "isolatedProcess"),
    (0x0101_0398, "targetActivity"),
    (0x0101_03a6, "parentActivityName"),
    (0x0101_03af, "supportsRtl"),
    (0x0101_03ee, "allowTaskReparenting"),
    (0x0101_03f6, "banner"),
    (0x0101_0402, "documentLaunchMode"),
    (0x0101_04ea, "extractNativeLibs"),
    (0x0101_04eb, "fullBackupContent"),
    (0x0101_04ec, "usesCleartextTraffic"),
    (0x0101_04ee, "autoVerify"),
    (0x0101_04f3, "directBootAware"),
    (0x0101_04f6, "resizeableActivity"),
    (0x0101_04f7, "supportsPictureInPicture"),
    (0x0101_0527, "networkSecurityConfig"),
    (0x0101_052c, "roundIcon"),
    (0x0101_054c, "isSplitRequired"),
    (0x0101_0572, "compileSdkVersion"),
    (0x0101_0573, "compileSdkVersionCodename"),
    (0x0101_0576, "versionCodeMajor"),
    (0x0101_058c, "appComponentFactory"),
    (0x0101_0599, "foregroundServiceType"),
    (0x0101_0603, "requestLegacyExternalStorage"),
    (0x0101_0604, "preserveLegacyExternalStorage"),
    (0x0101_061f, "dataExtractionRules"),
    (0x0101_0631, "enableOnBackInvokedCallback"),
    (0x0101_063c, "localeConfig"),
    (0x0101_0659, "pathAdvancedPattern"),
    (0x0101_065a, "pathSuffix"),
];

static ANDROID_STYLE_AND_MISC: &[(u32, &str)] = &[
    (0x0103_0005, "@android:style/Theme"),
    (0x0103_0006, "@android:style/Theme.NoTitleBar"),
    (0x0103_0007, "@android:style/Theme.NoTitleBar.Fullscreen"),
    (0x0103_000f, "@android:style/Theme.Translucent"),
    (0x0103_0010, "@android:style/Theme.Translucent.NoTitleBar"),
    (0x0103_0055, "@android:style/Theme.NoDisplay"),
    (0x0103_006b, "@android:style/Theme.Holo"),
    (0x0103_006e, "@android:style/Theme.Holo.Light"),
    (0x0103_0128, "@android:style/Theme.DeviceDefault"),
    (0x0103_0224, "@android:style/Theme.Material"),
    (0x0103_0237, "@android:style/Theme.Material.Light"),
    (0x0104_0000, "@android:string/cancel"),
    (0x0104_000a, "@android:string/ok"),
    (0x0104_000e, "@android:string/unknownName"),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attr_table_is_strictly_sorted_and_queryable() {
        for w in ANDROID_ATTRS.windows(2) {
            assert!(
                w[0].0 < w[1].0,
                "ANDROID_ATTRS out of order at 0x{:08x}",
                w[1].0
            );
        }
        for w in ANDROID_STYLE_AND_MISC.windows(2) {
            assert!(
                w[0].0 < w[1].0,
                "ANDROID_STYLE_AND_MISC out of order at 0x{:08x}",
                w[1].0
            );
        }
        assert_eq!(lookup_android_attr(0x0101_0003), Some("name"));
        assert_eq!(
            lookup_android_attr(0x0101_0527),
            Some("networkSecurityConfig")
        );
        assert_eq!(
            lookup_android_attr(0x0101_061f),
            Some("dataExtractionRules")
        );
        assert_eq!(lookup_android_attr(0x7f01_0000), None);
    }

    #[test]
    fn misc_table_formats_framework_refs() {
        assert_eq!(
            format_framework_ref(0x0101_0010).as_deref(),
            Some("@android:attr/exported")
        );
        assert_eq!(
            format_framework_ref(0x0103_0010).as_deref(),
            Some("@android:style/Theme.Translucent.NoTitleBar")
        );
    }
}
