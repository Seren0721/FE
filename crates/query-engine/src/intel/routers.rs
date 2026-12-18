//! Android routing framework (ARouter/WMRouter/TheRouter/DRouter/DeepLinkDispatch/generated route tables)
//! & dynamic bundle detector.

use super::{DynamicBundleInfo, RouterFrameworkInfo};
use crate::ApkSession;
use std::collections::BTreeSet;

/// Detects mainstream Android routing frameworks (ARouter, WMRouter, TheRouter, DRouter,
/// DeepLinkDispatch, and annotation-generated route tables) and collects registration classes.
pub(crate) fn detect_router_frameworks(
    classes: &[crate::FastClassEntry],
) -> Vec<RouterFrameworkInfo> {
    struct Bucket {
        framework: &'static str,
        hint: &'static str,
        count: usize,
        samples: Vec<String>,
    }
    let mut buckets = [
        Bucket {
            framework: "Annotation Router Table",
            hint: "可用 `fe cls -q RoutesBean` 或反编译 `IRoutes` 实现类查看自动生成的路由映射表。",
            count: 0,
            samples: Vec::new(),
        },
        Bucket {
            framework: "ARouter",
            hint: "检查 `ARouter$$Group$$*` 与 `ARouter$$Root$$*` 类即可获取全部页面路径与拦截器。",
            count: 0,
            samples: Vec::new(),
        },
        Bucket {
            framework: "WMRouter",
            hint: "检查 `UriAnnotationInit_*` / `ServiceInit_*` 注册类以还原路由 URI 与目标 Activity。",
            count: 0,
            samples: Vec::new(),
        },
        Bucket {
            framework: "TheRouter",
            hint: "检查 `RouterMap__TheRouter__*` 路由映射表类以定位深链与页面跳转目标。",
            count: 0,
            samples: Vec::new(),
        },
        Bucket {
            framework: "DRouter",
            hint: "检查 `com.didi.drouter` 路由表加载类 (`RouterLoader`) 还原 URI 映射。",
            count: 0,
            samples: Vec::new(),
        },
        Bucket {
            framework: "DeepLinkDispatch",
            hint: "检查 `DeepLinkRegistry` / `DeepLinkLoader` 还原注解驱动的 DeepLink 路由。",
            count: 0,
            samples: Vec::new(),
        },
    ];

    let mut push_hit = |idx: usize, name: &str, prefer_sample: bool| {
        let b = &mut buckets[idx];
        b.count += 1;
        if b.samples.len() < 8 && (prefer_sample || b.samples.len() < 4) {
            b.samples.push(name.to_string());
        }
    };

    for c in classes {
        let name = c.item.name.as_str();
        let ifaces = &c.item.interfaces;
        if name.ends_with("RoutesBean")
            || name.contains("$$Routes")
            || ifaces.iter().any(|i| i.ends_with(".IRoutes"))
        {
            let prefer = name.contains("RoutesBean")
                || name.contains("$$Routes")
                || ifaces.iter().any(|i| i.ends_with(".IRoutes"));
            push_hit(0, name, prefer);
        } else if name.contains("ARouter$$") || name.starts_with("com.alibaba.android.arouter.") {
            push_hit(1, name, name.contains("ARouter$$"));
        } else if name.contains("UriAnnotationInit_")
            || name.contains("ServiceInit_")
            || name.starts_with("com.sankuai.waimai.router.")
        {
            push_hit(
                2,
                name,
                name.contains("UriAnnotationInit_") || name.contains("ServiceInit_"),
            );
        } else if name.contains("RouterMap__TheRouter__") || name.starts_with("com.therouter.") {
            push_hit(3, name, name.contains("RouterMap__TheRouter__"));
        } else if name.starts_with("com.didi.drouter.") {
            push_hit(4, name, name.contains("RouterLoader"));
        } else if name.starts_with("com.airbnb.deeplinkdispatch.")
            || name.ends_with("DeepLinkRegistry")
        {
            push_hit(5, name, name.ends_with("DeepLinkRegistry"));
        }
    }

    buckets
        .into_iter()
        .filter(|b| b.count > 0)
        .map(|b| RouterFrameworkInfo {
            framework: b.framework.into(),
            route_class_count: b.count,
            sample_classes: b.samples,
            hint: b.hint.into(),
        })
        .collect()
}

/// Detects dynamic plugin / remote bundle manifests (`assets/bundles.json`, Qigsaw, RePlugin,
/// Shadow, SplitInstall) so analysts immediately know when modular packages live in remote
/// dynamic features rather than the base APK.
pub(crate) fn detect_dynamic_bundles(
    session: &ApkSession,
    classes: &[crate::FastClassEntry],
) -> Vec<DynamicBundleInfo> {
    let mut out = Vec::new();
    let json_limits = apk_container::ReadLimits {
        max_uncompressed_bytes: 2 * 1024 * 1024,
        max_compression_ratio: 200,
    };

    for entry in session.archive.entries() {
        let lower = entry.name.to_ascii_lowercase();
        let is_bundle_manifest = lower.ends_with(".json")
            && (lower.ends_with("/bundles.json")
                || lower == "bundles.json"
                || lower.contains("qigsaw")
                || lower.contains("plugin_info")
                || lower.contains("plugins.json")
                || lower.contains("dynamic_bundle")
                || lower.contains("bundle_list"));
        if !is_bundle_manifest || entry.uncompressed_size == 0 {
            continue;
        }
        let Ok((bytes, _)) = session.archive.read_entry(entry, json_limits) else {
            continue;
        };
        let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
            continue;
        };
        let mut names = BTreeSet::new();
        collect_bundle_names_from_json(&val, &mut names);
        if !names.is_empty() {
            let framework = if lower.contains("qigsaw") {
                "Qigsaw 动态 Split"
            } else if lower.contains("plugin") {
                "动态插件清单 (Plugin Manifest)"
            } else {
                "动态 Bundle 清单 (bundles.json)"
            };
            let list: Vec<String> = names.into_iter().take(64).collect();
            let count = list.len();
            out.push(DynamicBundleInfo {
                framework: framework.into(),
                manifest_file: Some(entry.name.clone()),
                bundle_count: count,
                bundle_names: list,
                note: "上述模块声明为动态/插件化 Bundle，若主 APK DEX 中检索对应包名为 0，说明代码位于远端下发包或独立插件 APK 中。".into(),
            });
        }
    }

    // Fallback class-based detection of plugin/dynamic-feature frameworks when no JSON manifest was found
    let mut has_replugin = false;
    let mut has_shadow = false;
    let mut has_qigsaw = false;
    let mut has_play_split = false;
    for c in classes {
        let n = c.item.name.as_str();
        if !has_replugin && n.starts_with("com.qihoo360.replugin.") {
            has_replugin = true;
        }
        if !has_shadow && n.starts_with("com.tencent.shadow.") {
            has_shadow = true;
        }
        if !has_qigsaw && n.starts_with("com.iqiyi.android.qigsaw.") {
            has_qigsaw = true;
        }
        if !has_play_split && n.starts_with("com.google.android.play.core.splitinstall.") {
            has_play_split = true;
        }
    }
    for (flag, fw) in [
        (has_replugin, "360 RePlugin 插件框架"),
        (has_shadow, "腾讯 Shadow 插件框架"),
        (has_qigsaw && !out.iter().any(|b| b.framework.contains("Qigsaw")), "爱奇艺 Qigsaw 动态 Split"),
        (has_play_split, "Google Play Dynamic Feature / SplitInstall"),
    ] {
        if flag {
            out.push(DynamicBundleInfo {
                framework: fw.into(),
                manifest_file: None,
                bundle_count: 0,
                bundle_names: Vec::new(),
                note: "检测到插件化/按需下发框架，部分业务模块代码可能在运行时动态下载加载，不在基础 APK 内。".into(),
            });
        }
    }

    out
}


fn collect_bundle_names_from_json(val: &serde_json::Value, out: &mut BTreeSet<String>) {
    match val {
        serde_json::Value::Array(arr) => {
            for item in arr.iter().take(256) {
                match item {
                    serde_json::Value::String(s) => {
                        let t = s.trim();
                        if !t.is_empty() && t.len() <= 64 {
                            out.insert(t.to_string());
                        }
                    }
                    serde_json::Value::Object(map) => {
                        for key in [
                            "name",
                            "bundleName",
                            "bundle_name",
                            "moduleName",
                            "module_name",
                            "pluginName",
                            "plugin_name",
                            "splitName",
                            "artifactId",
                            "id",
                        ] {
                            if let Some(s) = map.get(key).and_then(|v| v.as_str()) {
                                let t = s.trim();
                                if !t.is_empty() && t.len() <= 64 {
                                    out.insert(t.to_string());
                                    break;
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        serde_json::Value::Object(map) => {
            for key in ["bundles", "modules", "plugins", "splits", "dynamicFeatures", "data", "list"] {
                if let Some(sub) = map.get(key) {
                    collect_bundle_names_from_json(sub, out);
                }
            }
        }
        _ => {}
    }
}
