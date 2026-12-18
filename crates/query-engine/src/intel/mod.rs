//! Automated static APK intelligence profiler:
//! - Permission risk classification with Chinese explanations
//! - Third-party SDK / framework / packer fingerprinting (DEX + `.so` + Manifest evidence)
//! - High-level functional capability & security posture synthesis
//!
//! Strictly evidence-based and read-only: every detected item records concrete APK evidence.

use crate::{ApkSession, QueryStats, ResponseEnvelope, SCHEMA_VERSION};
use axml_arsc::ManifestInfo;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;


mod catalogs;
mod markdown;
mod protection;
mod routers;

use catalogs::{PERM_CATALOG, SDK_CATALOG};
pub use markdown::render_intel_markdown;
pub(crate) use routers::{detect_dynamic_bundles, detect_router_frameworks};

#[derive(Debug, Clone, Serialize)]
pub struct PermissionInsight {
    pub name: String,
    pub short_name: String,
    pub label: String,
    pub category: String,
    /// `"high"` | `"medium"` | `"normal"`
    pub risk: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PermissionProfile {
    pub total: usize,
    pub high_risk_count: usize,
    pub medium_risk_count: usize,
    pub normal_count: usize,
    pub by_category: BTreeMap<String, usize>,
    pub items: Vec<PermissionInsight>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DetectedSdk {
    pub id: String,
    pub name: String,
    pub category: String,
    pub description: String,
    /// `"高"` | `"中"`
    pub confidence: String,
    pub class_count: usize,
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DetectedFeature {
    pub id: String,
    pub title: String,
    pub category: String,
    pub summary: String,
    /// `"high"` | `"attention"` | `"info"`
    pub level: String,
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SecurityCheckItem {
    pub id: String,
    pub title: String,
    /// `"pass"` | `"warn"` | `"risk"` | `"info"`
    pub status: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PackerFinding {
    pub id: String,
    pub name: String,
    /// `"whole_packer"` | `"method_vmp"` | `"game_shield"`
    pub kind: String,
    /// `"整包加固壳"` | `"方法级 VMP"` | `"游戏反外挂保护"`
    pub kind_label: String,
    /// `"高"` | `"中"`
    pub confidence: String,
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProtectionCheckItem {
    /// `"anti_debug"` | `"anti_emulator"` | `"root_detect"` | `"anti_hook"` | `"anti_tamper"` | `"anti_proxy"`
    pub id: String,
    pub title: String,
    pub detected: bool,
    /// `"高"` | `"中"` | `"未检出"`
    pub confidence: String,
    pub summary: String,
    pub evidence: Vec<String>,
    pub sample_classes: Vec<String>,
    pub native_libs: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProtectionProfile {
    pub is_packed: bool,
    /// `"none"` | `"whole_packer"` | `"method_vmp"` | `"game_shield"`
    pub packer_kind: String,
    pub packer_label: String,
    pub packer_summary: String,
    pub packers: Vec<PackerFinding>,
    pub hardening_sdks: Vec<String>,
    pub checks: Vec<ProtectionCheckItem>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RouterFrameworkInfo {
    pub framework: String,
    pub route_class_count: usize,
    pub sample_classes: Vec<String>,
    pub hint: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DynamicBundleInfo {
    pub framework: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest_file: Option<String>,
    pub bundle_count: usize,
    pub bundle_names: Vec<String>,
    pub note: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AppIntelligenceReport {
    pub package: String,
    pub app_name: Option<String>,
    pub summary_tags: Vec<String>,
    pub protection: ProtectionProfile,
    pub permissions: PermissionProfile,
    pub sdks: Vec<DetectedSdk>,
    pub features: Vec<DetectedFeature>,
    pub routers: Vec<RouterFrameworkInfo>,
    pub dynamic_bundles: Vec<DynamicBundleInfo>,
    pub security_checks: Vec<SecurityCheckItem>,
}


impl ApkSession {
    /// Generates an automated Chinese-friendly static intelligence report:
    /// permission risk grading, third-party SDK fingerprinting, capability profiling,
    /// and security posture checks.
    pub fn analyze_intel(&self) -> ResponseEnvelope<AppIntelligenceReport> {
        let started = Instant::now();
        let mut anomalies = self.base_anomalies();
        let mut coverage_gaps = Vec::new();

        let arsc_cached = self.get_cached_arsc();
        anomalies.extend(arsc_cached.anomalies.iter().cloned());
        coverage_gaps.extend(arsc_cached.gaps.iter().cloned());

        let manifest_opt = self
            .load_manifest_internal(&mut anomalies, &mut coverage_gaps)
            .map(|(info, _)| info);

        let fast = self.ensure_fast_dex_index();
        anomalies.extend(fast.anomalies.iter().cloned());
        coverage_gaps.extend(fast.gaps.iter().cloned());

        let sig_report = self.archive.inspect_signatures();

        let package = manifest_opt
            .as_ref()
            .map(|m| m.package.clone())
            .unwrap_or_else(|| "<unknown>".into());
        let app_name = manifest_opt.as_ref().and_then(|m| {
            m.application
                .label
                .as_deref()
                .and_then(|l| crate::resolve_ref_label(l, arsc_cached.table.as_deref()))
                .or_else(|| m.application.label.clone())
        });

        // 1. Permission classification
        let permissions = analyze_permissions(manifest_opt.as_ref());

        // 2. Collect lowercase native lib basenames & manifest component strings
        let mut native_basenames: Vec<String> = Vec::new();
        let mut native_seen: BTreeSet<String> = BTreeSet::new();
        for lib in self.archive.native_lib_entries() {
            if let Some(fname) = lib.name.rsplit('/').next() {
                let lower = fname.to_ascii_lowercase();
                if native_seen.insert(lower) {
                    native_basenames.push(fname.to_string());
                }
            }
        }
        let mut manifest_haystack: Vec<String> = manifest_opt
            .as_ref()
            .map(|m| m.components.iter().map(|c| c.name.clone()).collect())
            .unwrap_or_default();
        if let Some(app_cls) = manifest_opt
            .as_ref()
            .and_then(|m| m.application.class_name.as_deref())
            && !app_cls.is_empty()
        {
            manifest_haystack.push(app_cls.to_string());
        }
        let archive_entry_names: Vec<(String, String)> = self
            .archive
            .entries()
            .iter()
            .filter(|e| !e.name.starts_with("res/"))
            .map(|e| (e.name.clone(), e.name.to_ascii_lowercase()))
            .collect();

        // 3. Fingerprint third-party SDKs (single linear pass over fast.classes)
        let mut sdk_class_counts = vec![0usize; SDK_CATALOG.len()];
        let mut sdk_pkg_hits: Vec<BTreeSet<&'static str>> =
            vec![BTreeSet::new(); SDK_CATALOG.len()];

        for entry in &fast.classes {
            let cname = entry.item.name.as_str();
            for (i, sig) in SDK_CATALOG.iter().enumerate() {
                for &prefix in sig.pkg_prefixes {
                    if cname == prefix
                        || (cname.starts_with(prefix)
                            && cname.as_bytes().get(prefix.len()) == Some(&b'.'))
                    {
                        sdk_class_counts[i] += 1;
                        sdk_pkg_hits[i].insert(prefix);
                        break;
                    }
                }
            }
        }

        let mut sdks: Vec<DetectedSdk> = Vec::new();
        let mut sdk_ids: BTreeSet<&'static str> = BTreeSet::new();
        for (i, sig) in SDK_CATALOG.iter().enumerate() {
            let mut evidence: Vec<String> = Vec::new();
            for p in &sdk_pkg_hits[i] {
                evidence.push(format!("包前缀: {p}"));
            }
            let mut so_hits = 0usize;
            for so in &native_basenames {
                let lower = so.to_ascii_lowercase();
                if sig.so_substrings.iter().any(|sub| {
                    if sub.ends_with(".so") {
                        lower == *sub
                    } else {
                        lower.contains(sub)
                    }
                }) {
                    so_hits += 1;
                    if evidence.len() < 8 {
                        evidence.push(format!("原生库: {so}"));
                    }
                }
            }
            let mut comp_hits = 0usize;
            for comp in &manifest_haystack {
                let comp_lower = comp.to_ascii_lowercase();
                if sig
                    .manifest_substrings
                    .iter()
                    .any(|sub| comp.contains(sub) || comp_lower.contains(&sub.to_ascii_lowercase()))
                {
                    comp_hits += 1;
                    if evidence.len() < 8 {
                        evidence.push(format!("Manifest: {comp}"));
                    }
                }
            }
            let mut asset_hits = 0usize;
            if !sig.asset_substrings.is_empty() {
                for (orig, lower) in &archive_entry_names {
                    if sig.asset_substrings.iter().any(|sub| lower.contains(sub)) {
                        asset_hits += 1;
                        if evidence.len() < 8 {
                            evidence.push(format!("包内资源: {orig}"));
                        }
                        if asset_hits >= 3 {
                            break;
                        }
                    }
                }
            }

            if sdk_class_counts[i] > 0 || so_hits > 0 || comp_hits > 0 || asset_hits > 0 {
                sdk_ids.insert(sig.id);
                let confidence = if (sdk_class_counts[i] >= 5 && so_hits > 0)
                    || sdk_class_counts[i] >= 10
                    || so_hits >= 1
                    || asset_hits >= 1
                {
                    "高"
                } else {
                    "中"
                };
                sdks.push(DetectedSdk {
                    id: sig.id.into(),
                    name: sig.name.into(),
                    category: sig.category.into(),
                    description: sig.description.into(),
                    confidence: confidence.into(),
                    class_count: sdk_class_counts[i],
                    evidence,
                });
            }
        }
        sdks.sort_by(|a, b| {
            a.category
                .cmp(&b.category)
                .then_with(|| b.class_count.cmp(&a.class_count))
                .then_with(|| a.name.cmp(&b.name))
        });

        // 4. Synthesize high-level functional capabilities
        let has_rn_bundle = archive_entry_names.iter().any(|(_, l)| {
            (l.starts_with("assets/") && l.ends_with(".bundle"))
                || l.ends_with("index.android.bundle")
        });
        let has_il2cpp_meta = archive_entry_names
            .iter()
            .any(|(_, l)| l.ends_with("global-metadata.dat"));
        let has_xamarin_blob = archive_entry_names
            .iter()
            .any(|(_, l)| l.ends_with("assemblies.blob") || l.starts_with("assemblies/"));
        let has_cordova_www = archive_entry_names
            .iter()
            .any(|(_, l)| l.starts_with("assets/www/"));
        let features = synthesize_features(
            manifest_opt.as_ref(),
            &permissions,
            &sdk_ids,
            &native_basenames,
            fast.classes.len(),
            has_rn_bundle,
            has_il2cpp_meta,
            has_xamarin_blob,
            has_cordova_www,
            fast.classes
                .iter()
                .any(|c| c.item.name.contains("WebView") || c.item.name.contains("JsBridge")),
        );

        // 5. Protection & anti-analysis posture (packers, anti-debug, anti-emulator, root, anti-hook, anti-tamper, anti-proxy)
        let protection = self.analyze_protection(
            manifest_opt.as_ref(),
            &sdks,
            &sdk_ids,
            &fast.classes,
            &native_basenames,
        );

        // 6. Security posture checks + Router frameworks & Dynamic bundles/plugins
        let security_checks = build_security_checks(
            manifest_opt.as_ref(),
            &permissions,
            &sig_report,
            &sdk_ids,
            native_basenames.len(),
        );
        let routers = detect_router_frameworks(&fast.classes);
        let dynamic_bundles = detect_dynamic_bundles(self, &fast.classes);

        // 7. Executive summary tags
        let mut summary_tags = Vec::new();
        let mut added_framework = false;
        for (id, label) in [
            ("react-native", "React Native 混合应用"),
            ("flutter", "Flutter 跨平台应用"),
            ("cordova", "Cordova / Ionic 混合应用"),
            ("xamarin", "Xamarin / .NET 应用"),
            ("unity", "Unity 游戏应用"),
            ("uniapp", "Uni-App 混合应用"),
        ] {
            if sdk_ids.contains(id) {
                summary_tags.push(label.into());
                added_framework = true;
            }
        }
        if !added_framework {
            summary_tags.push("原生 Android 应用".into());
        }
        if protection.packer_kind == "whole_packer" {
            summary_tags.push("含商业加固壳".into());
        } else if protection.packer_kind == "method_vmp" {
            summary_tags.push("含方法级 VMP".into());
        } else if protection.packer_kind == "game_shield" {
            summary_tags.push("含游戏保护壳".into());
        } else if !protection.hardening_sdks.is_empty() {
            summary_tags.push("含安全风控 SDK".into());
        }
        let active_anti_count = protection.checks.iter().filter(|c| c.detected).count();
        if active_anti_count > 0 {
            summary_tags.push(format!("命中 {active_anti_count} 项反分析检测"));
        }
        if sdk_ids.contains("bytedance-ttnet") {
            summary_tags.push("TTNet 原生网络栈".into());
        }
        if sdk_ids.contains("lynx-hybrid") || sdk_ids.contains("ali-windvane") {
            summary_tags.push("混合容器桥".into());
        }
        if sdk_ids.contains("tencent-msdk") || sdk_ids.contains("tencent-tbs-x5") {
            summary_tags.push("腾讯游戏 / X5 生态".into());
        }
        if sdk_ids.contains("alipay") || sdk_ids.contains("wechat-sdk") {
            summary_tags.push("含支付 / 社交生态".into());
        }
        if sdk_ids.contains("kyc-liveness") {
            summary_tags.push("含人脸活体 KYC".into());
        }
        if sdk_ids.contains("baidu-map")
            || sdk_ids.contains("amap")
            || sdk_ids.contains("tencent-map")
        {
            summary_tags.push("含地图定位".into());
        }
        if sdk_ids.contains("tencent-liteav") || sdk_ids.contains("ffmpeg-media") {
            summary_tags.push("含音视频/RTC".into());
        }
        if permissions.high_risk_count >= 5 {
            summary_tags.push(format!("{} 项高敏权限", permissions.high_risk_count));
        }
        if !routers.is_empty() {
            let names: Vec<&str> = routers.iter().map(|r| r.framework.as_str()).take(2).collect();
            summary_tags.push(format!("路由框架 {}", names.join("/")));
        }
        let total_dyn_bundles: usize = dynamic_bundles.iter().map(|b| b.bundle_count).sum();
        if total_dyn_bundles > 0 {
            summary_tags.push(format!("含 {total_dyn_bundles} 个动态下发 Bundle/插件"));
        } else if !dynamic_bundles.is_empty() {
            summary_tags.push("含动态插件化框架".into());
        }

        ResponseEnvelope {
            schema_version: SCHEMA_VERSION,
            command: "intel".into(),
            apk_sha256: self.archive.sha256().to_string(),
            partial: false,
            next_cursor: None,
            full_result_path: None,
            data: AppIntelligenceReport {
                package,
                app_name,
                summary_tags,
                protection,
                permissions,
                sdks,
                features,
                routers,
                dynamic_bundles,
                security_checks,
            },
            anomalies,
            coverage_gaps,
            stats: QueryStats {
                elapsed_ms: started.elapsed().as_millis() as u64,
                cache_hit: self.fast_index.get().is_some(),
            },
        }
    }
}

fn analyze_permissions(manifest: Option<&ManifestInfo>) -> PermissionProfile {
    let mut items = Vec::new();
    let mut by_category: BTreeMap<String, usize> = BTreeMap::new();
    let mut high = 0usize;
    let mut medium = 0usize;
    let mut normal = 0usize;

    let Some(m) = manifest else {
        return PermissionProfile {
            total: 0,
            high_risk_count: 0,
            medium_risk_count: 0,
            normal_count: 0,
            by_category,
            items,
        };
    };

    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for perm in &m.permissions {
        if !seen.insert(perm.as_str()) {
            continue;
        }
        let short_name = perm.rsplit('.').next().unwrap_or(perm).to_string();
        let insight = if let Some(meta) = PERM_CATALOG.iter().find(|c| c.suffix == short_name) {
            PermissionInsight {
                name: perm.clone(),
                short_name,
                label: meta.label.into(),
                category: meta.category.into(),
                risk: meta.risk.into(),
                description: meta.desc.into(),
            }
        } else if perm.starts_with("android.permission.") {
            PermissionInsight {
                name: perm.clone(),
                short_name: short_name.clone(),
                label: format!("系统权限 {short_name}"),
                category: "其他系统权限".into(),
                risk: "normal".into(),
                description: "Android 标准或厂商扩展系统权限".into(),
            }
        } else {
            PermissionInsight {
                name: perm.clone(),
                short_name,
                label: "应用/SDK 自定义权限".into(),
                category: "自定义权限".into(),
                risk: "normal".into(),
                description: "由本应用或集成 SDK 自定义的跨进程访问保护权限".into(),
            }
        };

        match insight.risk.as_str() {
            "high" => high += 1,
            "medium" => medium += 1,
            _ => normal += 1,
        }
        *by_category.entry(insight.category.clone()).or_insert(0) += 1;
        items.push(insight);
    }

    // Sort high risk first, then medium, then normal
    let risk_rank = |r: &str| match r {
        "high" => 0u8,
        "medium" => 1,
        _ => 2,
    };
    items.sort_by(|a, b| {
        risk_rank(&a.risk)
            .cmp(&risk_rank(&b.risk))
            .then_with(|| a.category.cmp(&b.category))
            .then_with(|| a.name.cmp(&b.name))
    });

    PermissionProfile {
        total: items.len(),
        high_risk_count: high,
        medium_risk_count: medium,
        normal_count: normal,
        by_category,
        items,
    }
}

fn has_whole_packer(sdks: &BTreeSet<&'static str>) -> bool {
    [
        "packer-360",
        "packer-legu",
        "packer-bangcle",
        "packer-yidun",
        "packer-ijiami",
        "packer-baidu",
        "packer-ali",
        "packer-other",
    ]
    .iter()
    .any(|id| sdks.contains(id))
}

#[allow(clippy::too_many_arguments)]
fn synthesize_features(
    manifest: Option<&ManifestInfo>,
    perms: &PermissionProfile,
    sdks: &BTreeSet<&'static str>,
    native_libs: &[String],
    total_classes: usize,
    has_rn_bundle: bool,
    has_il2cpp_meta: bool,
    has_xamarin_blob: bool,
    has_cordova_www: bool,
    has_webview_bridge: bool,
) -> Vec<DetectedFeature> {
    let mut out = Vec::new();
    let has_perm = |suffix: &str| perms.items.iter().any(|p| p.short_name == suffix);
    let mut non_dex_carriers: Vec<&'static str> = Vec::new();

    if sdks.contains("react-native") || has_rn_bundle {
        non_dex_carriers.push("React Native JS Bundle");
        let mut ev = vec!["检测到 React Native / Hermes 引擎".into()];
        if has_rn_bundle {
            ev.push("assets/ 含前端 JS Bundle 资源".into());
        }
        out.push(DetectedFeature {
            id: "hybrid-rn".into(),
            title: "React Native 混合动态界面".into(),
            category: "架构与 UI".into(),
            summary: "业务页面由 JavaScript / Hermes 字节码驱动，逆向业务逻辑时除 Java 代码外建议同步关注 assets/ 下的 JS Bundle。".into(),
            level: "info".into(),
            evidence: ev,
        });
    }
    if sdks.contains("flutter") {
        non_dex_carriers.push("Flutter libapp.so (Dart AOT)");
        out.push(DetectedFeature {
            id: "hybrid-flutter".into(),
            title: "Flutter 跨平台渲染架构".into(),
            category: "架构与 UI".into(),
            summary: "核心 UI 与 Dart 业务逻辑位于 libapp.so，且网络栈内置原生 BoringSSL（不走 Java 层 TLS），Java 层主要承担插件桥接。"
                .into(),
            level: "info".into(),
            evidence: vec!["检测到 Flutter 引擎与插件接口".into()],
        });
    }
    if sdks.contains("cordova") || has_cordova_www {
        non_dex_carriers.push("Cordova assets/www 明文前端代码");
        let mut ev = vec!["检测到 Cordova / Ionic 混合容器特征".into()];
        if has_cordova_www {
            ev.push("存在 assets/www/ 明文 JS/HTML 目录".into());
        }
        out.push(DetectedFeature {
            id: "hybrid-cordova".into(),
            title: "Cordova / Ionic 前端明文业务载体".into(),
            category: "架构与 UI".into(),
            summary: "业务逻辑主要位于 assets/www/ 下的明文 JS/HTML（未经编译），建议直接审阅前端脚本与 Cordova JSBridge 域管控配置。".into(),
            level: "attention".into(),
            evidence: ev,
        });
    }
    if sdks.contains("xamarin") || has_xamarin_blob {
        non_dex_carriers.push("Xamarin assemblies.blob (.NET C#)");
        let mut ev = Vec::new();
        if sdks.contains("xamarin") {
            ev.push("检测到 Mono / Xamarin 运行时".into());
        }
        if has_xamarin_blob {
            ev.push("存在 assemblies/assemblies.blob (.NET 程序集)".into());
        }
        out.push(DetectedFeature {
            id: "hybrid-xamarin".into(),
            title: "Xamarin / .NET 业务载体（C# 程序集）".into(),
            category: "架构与 UI".into(),
            summary: "核心业务逻辑位于 assemblies/assemblies.blob 或捆绑 DLL（C# 程序集）而非 DEX；即使存在 DEX 加固壳，通常也无需对 DEX 脱壳即可直接审计 C# 逻辑。".into(),
            level: "attention".into(),
            evidence: ev,
        });
    }
    if sdks.contains("unity") || has_il2cpp_meta {
        non_dex_carriers.push("Unity IL2CPP (libil2cpp.so + global-metadata.dat)");
        let mut ev = vec!["检测到 Unity / IL2CPP 游戏引擎".into()];
        if has_il2cpp_meta {
            ev.push("含 assets/bin/Data/Managed/Metadata/global-metadata.dat".into());
        }
        if sdks.contains("unity-puerts") {
            ev.push("含 PuerTS (pesapi) JS↔C# 桥接".into());
        }
        out.push(DetectedFeature {
            id: "hybrid-unity".into(),
            title: "Unity IL2CPP 业务载体".into(),
            category: "架构与 UI".into(),
            summary: if has_il2cpp_meta {
                "C# 业务逻辑已编译为 libil2cpp.so，完整类名/方法名/字符串字面量保留在 global-metadata.dat，可直接使用 FE 的 `fe il2cpp` 或「工具箱 → Unity IL2CPP」检索符号与命令常量。".into()
            } else {
                "C# 业务逻辑位于 Unity IL2CPP 原生层，Java 侧主要负责启动壳、SDK 与深链胶水。".into()
            },
            level: "attention".into(),
            evidence: ev,
        });
    }

    let whole_packed = has_whole_packer(sdks);
    if whole_packed
        || sdks.contains("dex-vmp")
        || sdks.contains("baidu-protect")
        || sdks.contains("ali-security")
        || sdks.contains("tencent-tprt")
    {
        let mut ev = Vec::new();
        for (id, label) in [
            ("packer-360", "360 加固保"),
            ("packer-legu", "腾讯乐固"),
            ("packer-bangcle", "梆梆加固 (SecNeo)"),
            ("packer-yidun", "网易易盾"),
            ("packer-ijiami", "爱加密"),
            ("packer-baidu", "百度加固壳"),
            ("packer-ali", "阿里加固壳"),
            ("packer-other", "商业加固壳"),
            ("dex-vmp", "DEX-VMP 方法级虚拟化"),
            ("tencent-tprt", "腾讯 TPRT/TP 手游保护"),
            ("game-shield-other", "游戏反外挂保护"),
            ("baidu-protect", "百度安全防护 SDK"),
            ("zxid-protect", "卓信安全 SDK"),
            ("ali-security", "阿里无线保镖"),
        ] {
            if sdks.contains(id) {
                ev.push(label.into());
            }
        }
        for lib in native_libs {
            let l = lib.to_ascii_lowercase();
            if (l.contains("vmp")
                || l.contains("protect")
                || l.contains("sgcore")
                || l.contains("jiagu")
                || l.contains("shella")
                || l.contains("secshell")
                || l.contains("dexhelper")
                || l.contains("nesec")
                || l.contains("tprt")
                || l.contains("safeenv"))
                && ev.len() < 8
            {
                ev.push(lib.clone());
            }
        }
        let summary = if whole_packed && !non_dex_carriers.is_empty() {
            format!(
                "检测到商业 DEX 加固壳，但同时存在非 DEX 业务载体（{}）。按「业务载体先行」策略，建议优先审计跨平台载体，通常无需强行对 DEX 脱壳。",
                non_dex_carriers.join(" / ")
            )
        } else if whole_packed {
            "检测到商业整包加固壳，静态 DEX 可能仅含壳胶水代码；若业务类缺失，需在真机/模拟器运行时脱壳后将 dump 出的 .dex 目录直接导入 FE 审计。".into()
        } else if sdks.contains("dex-vmp") {
            "检测到 DEX-VMP（方法级 Native 虚拟化），通常业务 DEX 本身保持明文，绝大多数静态审计场景无需整包脱壳。".into()
        } else {
            "应用集成了安全加固、环境检测、反外挂或白盒加密模块，涉及核心算法与签名逻辑常下沉至 Native 层。".into()
        };
        out.push(DetectedFeature {
            id: "app-hardening".into(),
            title: if whole_packed {
                "商业 DEX 加固壳与载体决策提示".into()
            } else {
                "代码加固 / VMP 与风控保护".into()
            },
            category: "安全与对抗".into(),
            summary,
            level: "attention".into(),
            evidence: ev,
        });
    }

    if sdks.contains("bytedance-ttnet") {
        out.push(DetectedFeature {
            id: "native-ttnet".into(),
            title: "TTNet / Cronet 原生网络栈 (BoringSSL)".into(),
            category: "网络与传输".into(),
            summary: "网络请求与 TLS 证书校验主要在 Native 层 TTNet/BoringSSL 执行，Java 层 OkHttp 拦截点可能不触发。".into(),
            level: "attention".into(),
            evidence: vec!["匹配 TTNet / libsscronet / libttboringssl".into()],
        });
    }

    if sdks.contains("lynx-hybrid")
        || sdks.contains("ali-windvane")
        || sdks.contains("tencent-tbs-x5")
        || sdks.contains("tencent-msdk")
    {
        let mut ev = Vec::new();
        if sdks.contains("lynx-hybrid") {
            ev.push("Lynx 跨平台容器".into());
        }
        if sdks.contains("ali-windvane") {
            ev.push("WindVane 混合容器".into());
        }
        if sdks.contains("tencent-tbs-x5") {
            ev.push("腾讯 TBS / X5 内核".into());
        }
        if sdks.contains("tencent-msdk") {
            ev.push("腾讯游戏 MSDK PIX".into());
        }
        out.push(DetectedFeature {
            id: "enterprise-hybrid-stack".into(),
            title: "大厂专项混合容器 / 游戏基础设施".into(),
            category: "攻击面与入口".into(),
            summary: "命中大厂专项容器或游戏 SDK，建议结合「安全审计 → 攻击面线索」重点核查 JSBridge 权限分级表、非 http(s) URL 门禁与深链路由。".into(),
            level: "attention".into(),
            evidence: ev,
        });
    }

    if sdks.contains("alipay") || sdks.contains("wechat-sdk") {
        let mut ev = Vec::new();
        if sdks.contains("alipay") {
            ev.push("支付宝支付 SDK".into());
        }
        if sdks.contains("wechat-sdk") {
            ev.push("微信开放平台/支付 SDK".into());
        }
        out.push(DetectedFeature {
            id: "payment-social".into(),
            title: "移动支付与第三方账号授权".into(),
            category: "核心业务".into(),
            summary: "支持支付宝/微信收银台拉起、交易回调与第三方快捷登录/分享。".into(),
            level: "info".into(),
            evidence: ev,
        });
    }

    if sdks.contains("baidu-map")
        || sdks.contains("amap")
        || sdks.contains("tencent-map")
        || has_perm("ACCESS_FINE_LOCATION")
    {
        let mut ev = Vec::new();
        if has_perm("ACCESS_FINE_LOCATION") {
            ev.push("权限: ACCESS_FINE_LOCATION".into());
        }
        if has_perm("ACCESS_BACKGROUND_LOCATION") {
            ev.push("权限: ACCESS_BACKGROUND_LOCATION (后台定位)".into());
        }
        if sdks.contains("baidu-map") {
            ev.push("百度地图 SDK".into());
        }
        if sdks.contains("amap") {
            ev.push("高德地图 SDK".into());
        }
        out.push(DetectedFeature {
            id: "location-map".into(),
            title: "实时地理定位与地图导航".into(),
            category: "核心业务".into(),
            summary: "具备位置采集、周边检索或实时地图轨迹展示能力。".into(),
            level: if has_perm("ACCESS_BACKGROUND_LOCATION") {
                "attention".into()
            } else {
                "info".into()
            },
            evidence: ev,
        });
    }

    if sdks.contains("kyc-liveness") {
        out.push(DetectedFeature {
            id: "kyc-biometric".into(),
            title: "实名认证与人脸活体核验 (KYC)".into(),
            category: "认证与合规".into(),
            summary:
                "内置本地人脸检测、活体防翻拍与身份证 OCR 核验引擎，常用于实名入驻或敏感风控验证。"
                    .into(),
            level: "attention".into(),
            evidence: vec!["检测到旷视/优图/活体或身份证识别组件".into()],
        });
    }

    if sdks.contains("tencent-liteav") || sdks.contains("ffmpeg-media") || has_perm("RECORD_AUDIO")
    {
        let mut ev = Vec::new();
        if sdks.contains("tencent-liteav") {
            ev.push("腾讯云音视频 LiteAV".into());
        }
        if sdks.contains("ffmpeg-media") {
            ev.push("Native FFmpeg/RTC 编解码库".into());
        }
        if has_perm("RECORD_AUDIO") {
            ev.push("权限: RECORD_AUDIO".into());
        }
        if has_perm("CAMERA") {
            ev.push("权限: CAMERA".into());
        }
        out.push(DetectedFeature {
            id: "media-rtc".into(),
            title: "音视频编解码、拍摄与实时通话 (RTC)".into(),
            category: "多媒体与通信".into(),
            summary: "支持音视频采集、端侧转码播放或实时语音/视频通话能力。".into(),
            level: "info".into(),
            evidence: ev,
        });
    }

    if sdks.contains("getui-push")
        || sdks.contains("jpush")
        || sdks.contains("huawei-hms")
        || sdks.contains("xiaomi-push")
        || sdks.contains("heytap-vivo-push")
    {
        let mut ev = Vec::new();
        for (id, label) in [
            ("getui-push", "个推"),
            ("jpush", "极光"),
            ("huawei-hms", "华为 HMS"),
            ("xiaomi-push", "小米"),
            ("heytap-vivo-push", "OPPO/vivo"),
        ] {
            if sdks.contains(id) {
                ev.push(label.into());
            }
        }
        if has_perm("RECEIVE_BOOT_COMPLETED") {
            ev.push("开机自启广播".into());
        }
        out.push(DetectedFeature {
            id: "multi-push".into(),
            title: "多通道消息推送与后台保活".into(),
            category: "推送与消息".into(),
            summary: "同时接入第三方推送与手机厂商系统级通道，确保离线消息触达。".into(),
            level: "info".into(),
            evidence: ev,
        });
    }

    if let Some(m) = manifest
        && !m.deep_links.is_empty()
    {
        let sample: Vec<String> = m.deep_links.iter().take(5).map(|d| d.uri.clone()).collect();
        out.push(DetectedFeature {
            id: "deep-links".into(),
            title: format!("外部路由唤起 / Deep Link（{} 条）", m.deep_links.len()),
            category: "攻击面与入口".into(),
            summary: "支持通过外部浏览器、短信或第三方 App 的 URL Scheme / App Link 直接拉起指定页面，建议重点审计参数校验逻辑。".into(),
            level: "attention".into(),
            evidence: sample,
        });
    }

    if has_webview_bridge {
        out.push(DetectedFeature {
            id: "webview-bridge".into(),
            title: "WebView 容器与 JSBridge 交互".into(),
            category: "攻击面与入口".into(),
            summary: "检测到自定义 WebView / JS 桥接类，建议审计 @JavascriptInterface 暴露方法与 URL 白名单校验。".into(),
            level: "attention".into(),
            evidence: vec!["DEX 中存在 WebView / JsBridge 相关类".into()],
        });
    }

    if has_perm("REQUEST_INSTALL_PACKAGES") {
        out.push(DetectedFeature {
            id: "in-app-update".into(),
            title: "应用内自更新 / APK 安装能力".into(),
            category: "分发与更新".into(),
            summary: "声明了 REQUEST_INSTALL_PACKAGES，支持下载并触发安装外部 APK 包，建议核查更新包签名校验机制。".into(),
            level: "attention".into(),
            evidence: vec!["权限: REQUEST_INSTALL_PACKAGES".into()],
        });
    }

    if sdks.contains("ad-networks") {
        out.push(DetectedFeature {
            id: "ad-monetization".into(),
            title: "商业广告变现模块".into(),
            category: "商业化".into(),
            summary: "集成了第三方广告联盟 SDK（开屏/信息流/激励视频）。".into(),
            level: "info".into(),
            evidence: vec!["匹配商业广告联盟包名/组件".into()],
        });
    }

    if total_classes > 0 && out.is_empty() {
        out.push(DetectedFeature {
            id: "standard-android".into(),
            title: "标准 Android 客户端应用".into(),
            category: "架构与 UI".into(),
            summary: format!(
                "包含 {total_classes} 个 DEX 类，未检测到复杂混合框架或特殊高危扩展。"
            ),
            level: "info".into(),
            evidence: vec![format!("{total_classes} 个类")],
        });
    }

    out
}

fn build_security_checks(
    manifest: Option<&ManifestInfo>,
    perms: &PermissionProfile,
    sig: &apk_container::SignatureReport,
    sdks: &BTreeSet<&'static str>,
    native_count: usize,
) -> Vec<SecurityCheckItem> {
    let mut checks = Vec::new();

    if let Some(m) = manifest {
        let dbg = m.application.debuggable == Some(true);
        checks.push(SecurityCheckItem {
            id: "debuggable".into(),
            title: "调试开关 (android:debuggable)".into(),
            status: if dbg { "risk".into() } else { "pass".into() },
            detail: if dbg {
                "已开启 debuggable=true！允许任意本机进程附加调试，生产包存在高危风险。".into()
            } else {
                "未开启调试开关（符合生产发布安全基线）。".into()
            },
        });

        let cleartext = m.application.uses_cleartext_traffic == Some(true);
        checks.push(SecurityCheckItem {
            id: "cleartext".into(),
            title: "明文 HTTP 流量策略 (usesCleartextTraffic)".into(),
            status: if cleartext {
                "warn".into()
            } else {
                "pass".into()
            },
            detail: if cleartext {
                "允许明文 HTTP 通信，可能存在中间人窃听或流量劫持风险。".into()
            } else {
                "未显式放开全局明文 HTTP 流量。".into()
            },
        });

        let exported_cnt = m.components.iter().filter(|c| c.effective_exported).count();
        let default_exp_cnt = m.components.iter().filter(|c| c.default_exported).count();
        checks.push(SecurityCheckItem {
            id: "exported-surface".into(),
            title: "导出组件暴露面".into(),
            status: if default_exp_cnt > 0 {
                "warn".into()
            } else {
                "info".into()
            },
            detail: format!(
                "共 {} 个组件，其中 {} 个可被外部应用直接调用（{} 个为未显式声明 exported 的默认导出组件）。",
                m.components.len(),
                exported_cnt,
                default_exp_cnt
            ),
        });
    }

    checks.push(SecurityCheckItem {
        id: "signature".into(),
        title: "APK 签名与内容完整性".into(),
        status: match sig.content_digest_verified {
            Some(true) => "pass".into(),
            Some(false) => "risk".into(),
            None => "warn".into(),
        },
        detail: if sig.schemes_present.is_empty() {
            "未检测到有效 APK 签名方案。".into()
        } else {
            format!(
                "采用 {} 签名方案，分块摘要校验：{}。",
                sig.schemes_present.join(" + "),
                match sig.content_digest_verified {
                    Some(true) => "通过",
                    Some(false) => "失败（可能已被篡改）",
                    None => "仅包含证书块",
                }
            )
        },
    });

    checks.push(SecurityCheckItem {
        id: "privacy-perms".into(),
        title: "隐私与高危权限申请情况".into(),
        status: if perms.high_risk_count >= 8 {
            "warn".into()
        } else {
            "info".into()
        },
        detail: format!(
            "共申请 {} 项权限，其中高敏权限 {} 项、中敏权限 {} 项。",
            perms.total, perms.high_risk_count, perms.medium_risk_count
        ),
    });

    if native_count > 0 {
        let packed_or_vmp = has_whole_packer(sdks) || sdks.contains("dex-vmp");
        checks.push(SecurityCheckItem {
            id: "native-surface".into(),
            title: "Native 原生二进制层".into(),
            status: if packed_or_vmp {
                "warn".into()
            } else {
                "info".into()
            },
            detail: format!(
                "包含 {native_count} 个唯一 .so 原生库{}",
                if has_whole_packer(sdks) {
                    "，检测到商业加固壳相关库，静态 DEX 可能经过加密保护。"
                } else if sdks.contains("dex-vmp") {
                    "，检测到 DEX-VMP 方法级虚拟化库，少数核心方法抽离至 Native 解释执行。"
                } else {
                    "，可在左侧「Native 动态库」逐个查看加固标志、JNI 绑定与字符串。"
                }
            ),
        });
    }

    checks
}


