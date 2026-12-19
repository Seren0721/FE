//! Packer / hardening / anti-debug / anti-Frida / anti-VM / root / proxy / signature-check scanner.

use super::{DetectedSdk, PackerFinding, ProtectionCheckItem, ProtectionProfile};
use crate::ApkSession;
use axml_arsc::ManifestInfo;
use dex_core::DexFile;
use rayon::prelude::*;
use std::collections::{BTreeMap, BTreeSet};

impl ApkSession {

    pub(super) fn analyze_protection(
        &self,
        manifest: Option<&ManifestInfo>,
        sdks: &[DetectedSdk],
        sdk_ids: &BTreeSet<&'static str>,
        classes: &[crate::FastClassEntry],
        native_basenames: &[String],
    ) -> ProtectionProfile {
        // ── 1. Packer & VMP / Game Shield verdict ──
        let mut packers: Vec<PackerFinding> = Vec::new();
        let mut packer_sdk_ids: BTreeSet<&str> = BTreeSet::new();

        for sdk in sdks {
            let kind_pair = match sdk.id.as_str() {
                "packer-360"
                | "packer-legu"
                | "packer-bangcle"
                | "packer-yidun"
                | "packer-ijiami"
                | "packer-baidu"
                | "packer-ali"
                | "packer-other" => Some(("whole_packer", "整包加固壳")),
                "dex-vmp" => Some(("method_vmp", "方法级 VMP")),
                "tencent-tprt" | "game-shield-other" => Some(("game_shield", "游戏反外挂保护")),
                _ => None,
            };
            if let Some((kind, kind_label)) = kind_pair {
                packer_sdk_ids.insert(sdk.id.as_str());
                packers.push(PackerFinding {
                    id: sdk.id.clone(),
                    name: sdk.name.clone(),
                    kind: kind.into(),
                    kind_label: kind_label.into(),
                    confidence: sdk.confidence.clone(),
                    evidence: sdk.evidence.clone(),
                });
            }
        }

        // Order whole_packer first, then method_vmp, then game_shield
        let kind_rank = |k: &str| match k {
            "whole_packer" => 0u8,
            "method_vmp" => 1,
            "game_shield" => 2,
            _ => 3,
        };
        packers.sort_by(|a, b| kind_rank(&a.kind).cmp(&kind_rank(&b.kind)).then_with(|| a.name.cmp(&b.name)));

        let hardening_sdks: Vec<String> = sdks
            .iter()
            .filter(|s| s.category == "加固与安全风控" && !packer_sdk_ids.contains(s.id.as_str()))
            .map(|s| s.name.clone())
            .collect();

        let app_cls = manifest
            .and_then(|m| m.application.class_name.as_deref())
            .unwrap_or("");
        let app_cls_lower = app_cls.to_ascii_lowercase();
        let is_stub_app = [
            "com.stub.stubapp",
            "com.qihoo.util.stubapplication",
            "com.tencent.stubshell",
            "com.secneo.apkwrapper",
            "com.secshell.shellwrapper",
            "com.netease.nis.wrapper",
            "s.h.e.l.l.s",
            "com.shell.superapplication",
            "com.baidu.protect.stubapplication",
            "com.ali.fixhelper",
            "com.alibaba.wireless.security.stubapplication",
        ]
        .iter()
        .any(|p| app_cls_lower.contains(p));

        let total_classes = classes.len();
        let whole_packers: Vec<&PackerFinding> =
            packers.iter().filter(|p| p.kind == "whole_packer").collect();
        let vmp_packers: Vec<&PackerFinding> =
            packers.iter().filter(|p| p.kind == "method_vmp").collect();
        let game_shields: Vec<&PackerFinding> =
            packers.iter().filter(|p| p.kind == "game_shield").collect();

        let (is_packed, packer_kind, packer_label, packer_summary) = if !whole_packers.is_empty() {
            let names = whole_packers
                .iter()
                .map(|p| p.name.as_str())
                .collect::<Vec<_>>()
                .join(" + ");
            let summary = if is_stub_app || total_classes < 180 {
                format!(
                    "检测到商业整包加固壳（{names}），当前静态 DEX 仅含 {total_classes} 个类{}，核心业务类大概率受壳加密保护。",
                    if !app_cls.is_empty() {
                        format!("，Application 入口为 `{app_cls}`")
                    } else {
                        String::new()
                    }
                )
            } else {
                format!(
                    "检测到加固壳特征（{names}），但静态 DEX 仍保留 {total_classes} 个明文类{}，可能为混合保护或部分模块受壳保护。",
                    if !app_cls.is_empty() {
                        format!("（入口 `{app_cls}`）")
                    } else {
                        String::new()
                    }
                )
            };
            (
                true,
                "whole_packer".to_string(),
                format!("已加壳 · {names}"),
                summary,
            )
        } else if !vmp_packers.is_empty() {
            let names = vmp_packers
                .iter()
                .map(|p| p.name.as_str())
                .collect::<Vec<_>>()
                .join(" + ");
            let summary = format!(
                "未检测到整包 DEX 加密壳，但存在方法级虚拟化保护（{names}）；主业务 DEX 仍保持明文（共 {total_classes} 个类），仅少数核心方法下沉至 Native 执行。"
            );
            (
                true,
                "method_vmp".to_string(),
                format!("方法级 VMP · {names}"),
                summary,
            )
        } else if !game_shields.is_empty() {
            let names = game_shields
                .iter()
                .map(|p| p.name.as_str())
                .collect::<Vec<_>>()
                .join(" + ");
            let summary = format!(
                "未检测到整包 DEX 加密壳，但集成了游戏运行时保护（{names}），主要针对 Native 代码段与内存反外挂防护。"
            );
            (
                true,
                "game_shield".to_string(),
                format!("游戏保护 · {names}"),
                summary,
            )
        } else {
            let extra = if hardening_sdks.is_empty() {
                String::new()
            } else {
                format!(
                    " 另检测到 {} 项辅助安全/风控 SDK（{}）。",
                    hardening_sdks.len(),
                    hardening_sdks
                        .iter()
                        .take(3)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join("、")
                )
            };
            (
                false,
                "none".to_string(),
                "未检测到加固壳".to_string(),
                format!(
                    "未命中 360/乐固/梆梆/易盾/爱加密/百度/阿里/DexVMP 等主流加固壳特征，静态 DEX（{total_classes} 个类）可直接反编译分析。{extra}"
                ),
            )
        };

        // ── 2. Parallel DEX scan (zero-alloc method_ids + string_ids) ──
        let dex_acc = self
            .archive
            .all_dex_entries()
            .par_iter()
            .filter_map(|entry| self.get_dex_bytes(&entry.name).ok())
            .map(|(bytes, _)| scan_dex_protection(&bytes))
            .reduce(ProtectionHits::default, ProtectionHits::merge);

        let mut hits = dex_acc;

        // ── 3. Class-name heuristic pass (linear over fast.classes) ──
        for entry in classes {
            let cname = entry.item.name.as_str();
            if cname.starts_with("android.")
                || cname.starts_with("androidx.")
                || cname.starts_with("java.")
                || cname.starts_with("javax.")
                || cname.starts_with("kotlin.")
                || cname.starts_with("kotlinx.")
            {
                continue;
            }
            let lower_full = cname.to_ascii_lowercase();
            let simple = lower_full.rsplit('.').next().unwrap_or(&lower_full);

            if simple.contains("antidebug")
                || simple.contains("debugcheck")
                || simple.contains("debugdetect")
                || simple.contains("debuggercheck")
                || simple.contains("debuggerdetect")
            {
                hits.anti_debug.add_class(cname, true);
            }
            if simple.contains("emulatorcheck")
                || simple.contains("emulatordetect")
                || simple.contains("antiemulator")
                || simple.contains("isemulator")
                || simple.contains("checkemulator")
                || simple.contains("emulatorutil")
                || simple.contains("antivm")
                || simple.contains("vmdetect")
                || simple.contains("vmcheck")
            {
                hits.anti_emulator.add_class(cname, true);
            }
            if lower_full.starts_with("com.scottyab.rootbeer.")
                || simple.contains("rootbeer")
                || simple.contains("rootcheck")
                || simple.contains("rootdetect")
                || simple.contains("antiroot")
                || simple.contains("checkroot")
                || simple.contains("rootutil")
                || simple.contains("magiskcheck")
                || simple.contains("sucheck")
            {
                hits.root_detect.add_class(cname, true);
            }
            if simple.contains("xposedcheck")
                || simple.contains("fridacheck")
                || simple.contains("antifrida")
                || simple.contains("antixposed")
                || simple.contains("antihook")
                || simple.contains("hookdetect")
                || simple.contains("hookcheck")
                || simple.contains("injectdetect")
            {
                hits.anti_hook.add_class(cname, true);
            }
            if !simple.contains("suppress")
                && (simple.contains("signcheck")
                    || simple.contains("signaturecheck")
                    || simple.contains("apksigncheck")
                    || simple.contains("tampercheck")
                    || simple.contains("antitamper")
                    || simple.contains("integritycheck")
                    || simple.contains("verifyapk")
                    || simple.contains("checksign"))
            {
                hits.anti_tamper.add_class(cname, true);
            }
            if simple.contains("proxycheck")
                || simple.contains("vpncheck")
                || simple.contains("antiproxy")
                || simple.contains("proxydetect")
                || simple.contains("vpndetect")
                || simple.contains("sslpinning")
                || simple.contains("certpinner")
            {
                hits.anti_proxy.add_class(cname, true);
            }
        }

        // ── 4. Native .so name + bounded security .so byte scan ──
        let mut preferred_all_sos: BTreeMap<String, (u8, String, u64)> = BTreeMap::new();
        for lib in self.archive.native_lib_entries() {
            let fname = match lib.name.rsplit('/').next() {
                Some(f) => f,
                None => continue,
            };
            let lower = fname.to_ascii_lowercase();
            let abi_rank = if lib.name.contains("/arm64-v8a/") {
                0u8
            } else if lib.name.contains("/armeabi-v7a/") {
                1
            } else if lib.name.contains("/x86_64/") {
                2
            } else {
                3
            };
            let slot = preferred_all_sos
                .entry(lower)
                .or_insert_with(|| (abi_rank, lib.name.clone(), lib.uncompressed_size));
            if abi_rank < slot.0 {
                *slot = (abi_rank, lib.name.clone(), lib.uncompressed_size);
            }
        }

        let mut preferred_security_sos: Vec<(String, String)> = Vec::new();
        for (lower, (_, member, size)) in preferred_all_sos {
            let fname = member.rsplit('/').next().unwrap_or(&member).to_string();

            // Explicit filename indicators (deduplicated across ABIs, preferring arm64-v8a)
            if lower.contains("emulator") || lower.contains("antivm") || lower.contains("vmdetect")
            {
                hits.anti_emulator
                    .add_strong(format!("原生反模拟器库: {fname}"));
                hits.anti_emulator.add_native(&member);
            }
            if lower.contains("antidebug") || lower.contains("debugdetect") {
                hits.anti_debug.add_strong(format!("原生反调试库: {fname}"));
                hits.anti_debug.add_native(&member);
            }
            if lower.contains("rootbeer") || lower.contains("antiroot") || lower.contains("rootcheck")
            {
                hits.root_detect
                    .add_strong(format!("原生 Root 检测库: {fname}"));
                hits.root_detect.add_native(&member);
            }
            if lower.contains("antifrida") || lower.contains("antihook") {
                hits.anti_hook.add_strong(format!("原生反 Hook 库: {fname}"));
                hits.anti_hook.add_native(&member);
            }

            // Pick bounded security-relevant .so files for lightweight raw-string scanning
            let is_sec_so = [
                "emulator",
                "safeenv",
                "protect",
                "dexvmp",
                "jiagu",
                "secshell",
                "shella",
                "nesec",
                "turing",
                "sgcore",
                "antidebug",
                "root",
                "security",
                "shield",
                "sheld",
                "tprt",
                "tersafe",
                "guard",
                "fort",
                "netsec",
            ]
            .iter()
            .any(|k| lower.contains(k));
            if is_sec_so && size <= 4 * 1024 * 1024 && preferred_security_sos.len() < 10 {
                preferred_security_sos.push((member, fname));
            }
        }

        let native_hits = preferred_security_sos
            .par_iter()
            .filter_map(|(member, fname)| {
                let entry = self.archive.find_entry(member)?;
                self.archive
                    .read_entry(entry, apk_container::ReadLimits::default())
                    .ok()
                    .map(|(bytes, _)| scan_native_protection(member, fname, bytes.as_ref()))
            })
            .reduce(ProtectionHits::default, ProtectionHits::merge);
        hits = hits.merge(native_hits);

        // Also tie known risk-control SDKs as contextual medium evidence when applicable
        if sdk_ids.contains("tencent-turing") && hits.anti_emulator.is_empty() {
            hits.anti_emulator
                .add_medium("风控 SDK: 腾讯图灵反模拟器组件 (libturing)".into());
        }

        let _ = native_basenames;

        let checks = vec![
            hits.anti_debug.into_item(
                "anti_debug",
                "反调试检测",
                "检测到调试器状态检测、TracerPid / ptrace 或调试端口监测特征。",
                "未检测到明显反调试 API、TracerPid 或调试器进程探测特征。",
            ),
            hits.anti_emulator.into_item(
                "anti_emulator",
                "反虚拟机 / 模拟器检测",
                "检测到 QEMU/Goldfish/Genymotion/主流安卓模拟器管道、属性或原生反模拟器库。",
                "未检测到 QEMU 管道、模拟器硬件特征或反模拟器专用检测模块。",
            ),
            hits.root_detect.into_item(
                "root_detect",
                "Root 环境检测",
                "检测到 su 二进制路径、Magisk/SuperSU/KernelSU 包名或 Root 检测框架。",
                "未检测到 su 路径遍历、Magisk/SuperSU 包探测或 RootBeer 特征。",
            ),
            hits.anti_hook.into_item(
                "anti_hook",
                "反 Hook / 注入检测",
                "检测到 Frida / Xposed / LSPosed / Substrate 端口、特征库或堆栈探测逻辑。",
                "未检测到 Frida / Xposed / Substrate 特征字符串或反注入检测类。",
            ),
            hits.anti_tamper.into_item(
                "anti_tamper",
                "签名校验 / 防篡改",
                "检测到 APK 签名证书读取、SigningInfo 校验或包完整性核验逻辑。",
                "未检测到显式 APK 签名自校验或 META-INF 完整性校验逻辑。",
            ),
            hits.anti_proxy.into_item(
                "anti_proxy",
                "代理 / VPN 抓包检测",
                "检测到系统代理属性、VPN 虚拟网卡 (tun0/ppp0) 或证书锁定 (CertificatePinner) 特征。",
                "未检测到系统代理读取、VPN 网卡检测或显式证书锁定特征。",
            ),
        ];

        ProtectionProfile {
            is_packed,
            packer_kind,
            packer_label,
            packer_summary,
            packers,
            hardening_sdks,
            checks,
        }
    }
}

#[derive(Default)]
struct CheckBucket {
    strong: BTreeSet<String>,
    medium: BTreeSet<String>,
    classes: BTreeSet<String>,
    native_libs: BTreeSet<String>,
}

impl CheckBucket {
    fn is_empty(&self) -> bool {
        self.strong.is_empty() && self.medium.is_empty() && self.classes.is_empty()
    }

    fn add_strong(&mut self, ev: String) {
        if self.strong.len() < 16 {
            self.strong.insert(ev);
        }
    }

    fn add_medium(&mut self, ev: String) {
        if self.medium.len() < 12 {
            self.medium.insert(ev);
        }
    }

    fn add_class(&mut self, cls: &str, strong: bool) {
        if self.classes.len() < 8 {
            self.classes.insert(cls.to_string());
        }
        if strong && self.strong.len() < 16 {
            let short = cls.rsplit('.').next().unwrap_or(cls);
            self.strong.insert(format!("检测类: {short}"));
        }
    }

    fn add_native(&mut self, member: &str) {
        if self.native_libs.len() < 6 {
            self.native_libs.insert(member.to_string());
        }
    }

    fn merge(mut self, other: Self) -> Self {
        for s in other.strong {
            self.add_strong(s);
        }
        for m in other.medium {
            self.add_medium(m);
        }
        for c in other.classes {
            if self.classes.len() < 8 {
                self.classes.insert(c);
            }
        }
        for n in other.native_libs {
            self.add_native(&n);
        }
        self
    }

    fn into_item(
        self,
        id: &str,
        title: &str,
        detected_summary: &str,
        clean_summary: &str,
    ) -> ProtectionCheckItem {
        let strong_n = self.strong.len();
        let medium_n = self.medium.len();
        let (detected, confidence) = if strong_n >= 1 || medium_n >= 2 {
            (true, "高")
        } else if medium_n == 1 {
            (true, "中")
        } else {
            (false, "未检出")
        };

        let mut evidence: Vec<String> = self.strong.into_iter().collect();
        for m in self.medium {
            if evidence.len() >= 10 {
                break;
            }
            evidence.push(m);
        }
        evidence.truncate(10);

        let summary = if detected {
            if confidence == "中" && id == "anti_tamper" {
                "检测到读取 APK 签名证书字节（可能用于签名自校验或第三方 SDK 鉴权）。".to_string()
            } else {
                detected_summary.to_string()
            }
        } else {
            clean_summary.to_string()
        };

        ProtectionCheckItem {
            id: id.into(),
            title: title.into(),
            detected,
            confidence: confidence.into(),
            summary,
            evidence,
            sample_classes: self.classes.into_iter().collect(),
            native_libs: self.native_libs.into_iter().collect(),
        }
    }
}

#[derive(Default)]
struct ProtectionHits {
    anti_debug: CheckBucket,
    anti_emulator: CheckBucket,
    root_detect: CheckBucket,
    anti_hook: CheckBucket,
    anti_tamper: CheckBucket,
    anti_proxy: CheckBucket,
}

impl ProtectionHits {
    fn merge(self, other: Self) -> Self {
        Self {
            anti_debug: self.anti_debug.merge(other.anti_debug),
            anti_emulator: self.anti_emulator.merge(other.anti_emulator),
            root_detect: self.root_detect.merge(other.root_detect),
            anti_hook: self.anti_hook.merge(other.anti_hook),
            anti_tamper: self.anti_tamper.merge(other.anti_tamper),
            anti_proxy: self.anti_proxy.merge(other.anti_proxy),
        }
    }
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn contains_ascii_ci(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() || needle_lower.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle_lower.len()).any(|w| {
        w.iter()
            .zip(needle_lower.iter())
            .all(|(&a, &b)| a.to_ascii_lowercase() == b)
    })
}

fn scan_dex_protection(dex_bytes: &[u8]) -> ProtectionHits {
    let mut hits = ProtectionHits::default();
    let Ok(dex) = DexFile::parse(dex_bytes) else {
        return hits;
    };
    let h = dex.header();

    // 1. Resolve only the handful of target Android/OkHttp class type_ids once per DEX (zero-alloc)
    let mut debug_tidx = None;
    let mut proxy_tidx = None;
    let mut sig_tidx = None;
    let mut sig_info_tidx = None;
    let mut pm_tidx = None;
    let mut cert_pinner_builder_tidx = None;

    for tidx in 0..h.type_ids_size {
        let Some(desc) = dex.get_type_descriptor_bytes(tidx) else {
            continue;
        };
        match desc {
            b"Landroid/os/Debug;" => debug_tidx = Some(tidx),
            b"Landroid/net/Proxy;" => proxy_tidx = Some(tidx),
            b"Landroid/content/pm/Signature;" => sig_tidx = Some(tidx),
            b"Landroid/content/pm/SigningInfo;" => sig_info_tidx = Some(tidx),
            b"Landroid/content/pm/PackageManager;" => pm_tidx = Some(tidx),
            b"Lokhttp3/CertificatePinner$Builder;" => cert_pinner_builder_tidx = Some(tidx),
            _ => {}
        }
    }

    if debug_tidx.is_some()
        || proxy_tidx.is_some()
        || sig_tidx.is_some()
        || sig_info_tidx.is_some()
        || pm_tidx.is_some()
        || cert_pinner_builder_tidx.is_some()
    {
        for midx in 0..h.method_ids_size {
            let Some((cidx, nidx)) = dex.get_method_id_indices(midx) else {
                continue;
            };
            if Some(cidx) == debug_tidx {
                if let Some(m) = dex.get_string_bytes(nidx) {
                    if m == b"isDebuggerConnected" {
                        hits.anti_debug
                            .add_strong("API: Debug.isDebuggerConnected()".into());
                    } else if m == b"waitingForDebugger" {
                        hits.anti_debug
                            .add_strong("API: Debug.waitingForDebugger()".into());
                    }
                }
            } else if Some(cidx) == proxy_tidx {
                if let Some(m) = dex.get_string_bytes(nidx) {
                    if m == b"getDefaultHost" {
                        hits.anti_proxy
                            .add_strong("API: android.net.Proxy.getDefaultHost()".into());
                    } else if m == b"getDefaultPort" {
                        hits.anti_proxy
                            .add_strong("API: android.net.Proxy.getDefaultPort()".into());
                    }
                }
            } else if Some(cidx) == sig_info_tidx {
                if let Some(m) = dex.get_string_bytes(nidx)
                    && (m == b"getApkContentsSigners" || m == b"getSigningCertificateHistory")
                {
                    hits.anti_tamper.add_strong(format!(
                        "API: SigningInfo.{}()",
                        String::from_utf8_lossy(m)
                    ));
                }
            } else if Some(cidx) == pm_tidx {
                if let Some(m) = dex.get_string_bytes(nidx)
                    && m == b"hasSigningCertificate"
                {
                    hits.anti_tamper
                        .add_strong("API: PackageManager.hasSigningCertificate()".into());
                }
            } else if Some(cidx) == sig_tidx {
                if let Some(m) = dex.get_string_bytes(nidx)
                    && (m == b"toByteArray" || m == b"toCharsString")
                {
                    hits.anti_tamper.add_medium(format!(
                        "API: Signature.{}()",
                        String::from_utf8_lossy(m)
                    ));
                }
            } else if Some(cidx) == cert_pinner_builder_tidx
                && let Some(m) = dex.get_string_bytes(nidx)
                && m == b"add"
            {
                hits.anti_proxy
                    .add_strong("API: OkHttp CertificatePinner.Builder.add()".into());
            }
        }
    }

    // 2. Zero-alloc pass over DEX string_ids table
    for sidx in 0..h.string_ids_size {
        let Some(b) = dex.get_string_bytes(sidx) else {
            continue;
        };
        if b.len() < 4 || b.len() > 160 {
            continue;
        }
        // Skip type descriptors & method signatures early (they start with L / [ / ()
        let first = b[0];
        if first == b'(' || first == b'[' || (first == b'L' && b.ends_with(b";")) {
            continue;
        }

        // Exact short matches first (O(1) length check)
        match b {
            b"TracerPid" | b"TracerPid:" => {
                hits.anti_debug.add_strong("字符串: TracerPid".into());
                continue;
            }
            b"/proc/self/status" => {
                hits.anti_debug
                    .add_medium("路径: /proc/self/status".into());
                continue;
            }
            b"ro.debuggable" => {
                hits.anti_debug
                    .add_medium("系统属性: ro.debuggable".into());
                continue;
            }
            b"ro.kernel.qemu" | b"init.svc.qemud" | b"init.svc.qemu-props"
            | b"qemu.sf.lcd_density" | b"qemu.hw.mainkeys" | b"ro.hardware.virtual_device" => {
                hits.anti_emulator.add_strong(format!(
                    "系统属性: {}",
                    String::from_utf8_lossy(b)
                ));
                continue;
            }
            b"goldfish" | b"ranchu" | b"vbox86p" | b"vbox86tp" | b"ttVM_Hdragon" | b"nox_vbox"
            | b"AndyOS" | b"Droid4X" => {
                hits.anti_emulator.add_strong(format!(
                    "模拟器标识: {}",
                    String::from_utf8_lossy(b)
                ));
                continue;
            }
            b"test-keys" => {
                hits.root_detect.add_medium("系统指纹: test-keys".into());
                continue;
            }
            b"which su" | b"/system/xbin/which" => {
                hits.root_detect
                    .add_strong(format!("命令特征: {}", String::from_utf8_lossy(b)));
                continue;
            }
            b"http.proxyHost" | b"http.proxyPort" | b"https.proxyHost" | b"socksProxyHost" => {
                hits.anti_proxy.add_strong(format!(
                    "系统代理属性: {}",
                    String::from_utf8_lossy(b)
                ));
                continue;
            }
            b"tun0" | b"ppp0" => {
                hits.anti_proxy
                    .add_strong(format!("VPN 网卡特征: {}", String::from_utf8_lossy(b)));
                continue;
            }
            _ => {}
        }

        // Targeted high-signal substring checks (only run fast byte-scans for markers)
        if contains_bytes(b, b"TracerPid") {
            hits.anti_debug.add_strong("字符串: TracerPid".into());
        } else if contains_bytes(b, b"android_server")
            || contains_bytes(b, b"gdbserver")
            || contains_bytes(b, b"PTRACE_TRACEME")
            || contains_bytes(b, b"libjdwp.so")
        {
            hits.anti_debug
                .add_strong(format!("调试器特征: {}", String::from_utf8_lossy(b)));
        }

        if contains_bytes(b, b"/dev/qemu_pipe")
            || contains_bytes(b, b"/dev/socket/qemud")
            || contains_bytes(b, b"/dev/qemu_trace")
            || contains_bytes(b, b"/system/bin/qemu-props")
            || contains_bytes(b, b"libc_malloc_debug_qemu.so")
            || contains_bytes(b, b"com.bluestacks")
            || contains_bytes(b, b"com.bignox")
            || contains_bytes(b, b"com.microvirt")
            || contains_bytes(b, b"com.mumu.launcher")
            || contains_bytes(b, b"com.ldmnq")
            || contains_bytes(b, b"com.vphone.launcher")
            || contains_ascii_ci(b, b"genymotion")
            || contains_bytes(b, b"vbox86p")
            || contains_bytes(b, b"ttVM_Hdragon")
        {
            hits.anti_emulator
                .add_strong(format!("模拟器特征: {}", String::from_utf8_lossy(b)));
        }

        if contains_bytes(b, b"/system/bin/su")
            || contains_bytes(b, b"/system/xbin/su")
            || contains_bytes(b, b"/sbin/su")
            || contains_bytes(b, b"/su/bin/su")
            || contains_bytes(b, b"/data/local/xbin/su")
            || contains_bytes(b, b"/data/local/bin/su")
            || contains_bytes(b, b"/vendor/bin/su")
            || contains_bytes(b, b"Superuser.apk")
            || contains_bytes(b, b"com.topjohnwu.magisk")
            || contains_bytes(b, b"eu.chainfire.supersu")
            || contains_bytes(b, b"com.noshufou.android.su")
            || contains_bytes(b, b"com.koushikdutta.superuser")
            || contains_bytes(b, b"me.weishu.kernelsu")
            || contains_bytes(b, b"/sbin/.magisk")
            || contains_ascii_ci(b, b"magiskhide")
            || contains_ascii_ci(b, b"zygisk")
        {
            hits.root_detect
                .add_strong(format!("Root 特征: {}", String::from_utf8_lossy(b)));
        }

        if contains_bytes(b, b"frida-server")
            || contains_bytes(b, b"re.frida.server")
            || contains_bytes(b, b"frida-agent")
            || contains_bytes(b, b"frida-gadget")
            || contains_bytes(b, b"LIBFRIDA")
            || contains_bytes(b, b"gum-js-loop")
            || contains_bytes(b, b"127.0.0.1:27042")
            || contains_bytes(b, b"0.0.0.0:27042")
            || contains_bytes(b, b"de.robv.android.xposed")
            || contains_bytes(b, b"XposedBridge")
            || contains_bytes(b, b"libxposed_art.so")
            || contains_bytes(b, b"LSPosed")
            || contains_bytes(b, b"EdXposed")
            || contains_bytes(b, b"com.saurik.substrate")
            || contains_bytes(b, b"libsubstrate.so")
            || contains_bytes(b, b"com.elderdrivers.riru")
            || contains_bytes(b, b"com.swift.sandhook")
        {
            hits.anti_hook
                .add_strong(format!("Hook 特征: {}", String::from_utf8_lossy(b)));
        }

        if contains_bytes(b, b"META-INF/CERT.RSA")
            || contains_bytes(b, b"META-INF/CERT.SF")
            || contains_bytes(b, b"META-INF/MANIFEST.MF")
        {
            hits.anti_tamper
                .add_strong(format!("签名文件校验: {}", String::from_utf8_lossy(b)));
        }
    }

    hits
}

fn scan_native_protection(member: &str, fname: &str, bytes: &[u8]) -> ProtectionHits {
    let mut hits = ProtectionHits::default();

    // Anti-debug native indicators
    for (needle, label) in [
        (&b"TracerPid"[..], "TracerPid"),
        (&b"\0ptrace\0"[..], "ptrace 符号"),
        (&b"android_server"[..], "android_server"),
        (&b"gdbserver"[..], "gdbserver"),
    ] {
        if contains_bytes(bytes, needle) {
            hits.anti_debug
                .add_strong(format!("原生库 {fname}: {label}"));
            hits.anti_debug.add_native(member);
        }
    }
    if contains_bytes(bytes, b"/proc/self/status") {
        hits.anti_debug
            .add_medium(format!("原生库 {fname}: /proc/self/status"));
        hits.anti_debug.add_native(member);
    }

    // Anti-emulator native indicators
    for (needle, label) in [
        (&b"/dev/qemu_pipe"[..], "/dev/qemu_pipe"),
        (&b"/dev/socket/qemud"[..], "/dev/socket/qemud"),
        (&b"ro.kernel.qemu"[..], "ro.kernel.qemu"),
        (&b"vbox86"[..], "vbox86"),
        (&b"genymotion"[..], "genymotion"),
        (&b"\0goldfish\0"[..], "goldfish"),
        (&b"\0ranchu\0"[..], "ranchu"),
    ] {
        if contains_bytes(bytes, needle) {
            hits.anti_emulator
                .add_strong(format!("原生库 {fname}: {label}"));
            hits.anti_emulator.add_native(member);
        }
    }

    // Root native indicators
    for (needle, label) in [
        (&b"/system/bin/su"[..], "/system/bin/su"),
        (&b"/system/xbin/su"[..], "/system/xbin/su"),
        (&b"/sbin/su"[..], "/sbin/su"),
        (&b"Superuser.apk"[..], "Superuser.apk"),
        (&b"com.topjohnwu.magisk"[..], "Magisk"),
        (&b"zygisk"[..], "zygisk"),
        (&b"kernelsu"[..], "KernelSU"),
    ] {
        if contains_bytes(bytes, needle) {
            hits.root_detect
                .add_strong(format!("原生库 {fname}: {label}"));
            hits.root_detect.add_native(member);
        }
    }

    // Anti-hook native indicators
    for (needle, label) in [
        (&b"frida-server"[..], "frida-server"),
        (&b"frida-agent"[..], "frida-agent"),
        (&b"LIBFRIDA"[..], "LIBFRIDA"),
        (&b"gum-js-loop"[..], "gum-js-loop"),
        (&b"re.frida.server"[..], "re.frida.server"),
        (&b"XposedBridge"[..], "XposedBridge"),
        (&b"libsubstrate"[..], "Substrate"),
        (&b"LSPosed"[..], "LSPosed"),
    ] {
        if contains_bytes(bytes, needle) {
            hits.anti_hook
                .add_strong(format!("原生库 {fname}: {label}"));
            hits.anti_hook.add_native(member);
        }
    }

    // Anti-tamper native indicators
    if contains_bytes(bytes, b"META-INF/CERT.RSA") || contains_bytes(bytes, b"META-INF/CERT.SF") {
        hits.anti_tamper
            .add_strong(format!("原生库 {fname}: META-INF 签名校验"));
        hits.anti_tamper.add_native(member);
    }

    // Anti-proxy native indicators
    if contains_bytes(bytes, b"http.proxyHost") || contains_bytes(bytes, b"\0tun0\0") {
        hits.anti_proxy
            .add_strong(format!("原生库 {fname}: 代理/VPN 探测"));
        hits.anti_proxy.add_native(member);
    }

    hits
}

