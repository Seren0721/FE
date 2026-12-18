//! Cross-DEX Inter-Procedural Taint Solver (Source -> Sanitizer -> Sink, up to 6 hops).
//!
//! Operates over compact [`dex_core::MethodTaintSummary`] graphs extracted in parallel across
//! every DEX file in the APK:
//! 1. **Return-value summary propagation** (2 bounded passes): resolves helper wrappers such as
//!    `String x = Helper.extractParam(intent)` and `String y = Helper.wrap(x)` so taint flows
//!    cleanly across both return edges and argument edges.
//! 2. **Bounded forward propagation (up to 6 hops)**: seeds from every local Dalvik external
//!    source (`Uri.getQueryParameter`, `Intent.getStringExtra`, `Bundle.getString`,
//!    `WebResourceRequest.getUrl`, `Clipboard`, `Cursor.getString`) plus `@JavascriptInterface`
//!    method parameters, propagating taint through `call_sites` to high-impact sinks while
//!    recording sanitizers (`File.getCanonicalPath`, `Uri.getLastPathSegment`, `Uri.getHost`,
//!    `Html/UrlEncode`, `SQLiteStatement.bindString`).

use dex_core::MethodTaintSummary;
use serde::Serialize;
use std::collections::{HashMap, HashSet, VecDeque};

const MAX_TAINT_HOPS: usize = 6;
const MAX_EMITTED_FLOWS: usize = 100;

/// A verified single- or multi-hop taint flow from an external input source to a dangerous sink.
#[derive(Debug, Clone, Serialize)]
pub struct TaintFlowFinding {
    pub id: String,
    pub title: String,
    pub cwe: String,
    /// `"high"` | `"medium"` | `"low"` (automatically downgraded to `"low"` when sanitized)
    pub severity: String,
    pub source: String,
    pub sink: String,
    pub sanitized: bool,
    pub sanitizers: Vec<String>,
    pub hop_count: usize,
    pub hop_chain: Vec<String>,
    pub source_class: String,
    pub source_method: String,
    pub sink_class: String,
    pub sink_method: String,
    pub sink_dex: String,
    pub sink_pc: u32,
    /// `"exposed"` | `"indirect"` | `"unknown"`
    pub reachability: String,
}

#[derive(Debug, Clone)]
struct ResolvedRetSummary {
    /// Whether returning from this method carries an internal source (and its source label).
    ret_source: Option<String>,
    /// Incoming parameter indices that flow into this method's return value.
    ret_param_mask: u16,
    /// Sanitizers applied before returning.
    ret_san_mask: u8,
    sanitizers: Vec<String>,
}

/// Solves cross-DEX inter-procedural taint flows across all collected method summaries.
pub fn solve_interprocedural_taint(
    summaries: &[MethodTaintSummary],
    exported_classes: &HashSet<String>,
    js_annotated_methods: &[(String, String, String)],
) -> Vec<TaintFlowFinding> {
    if summaries.is_empty() {
        return Vec::new();
    }

    let mut by_method: HashMap<&str, &MethodTaintSummary> =
        HashMap::with_capacity(summaries.len());
    for s in summaries {
        by_method.insert(s.method_id.as_str(), s);
    }

    // Pass 1: Resolve return-value summaries across up to 2 wrapper layers
    // (e.g. `getDeepLinkUrl(Intent)` -> `extractParam(Uri)` -> `Uri.getQueryParameter`)
    let mut ret_info: HashMap<&str, ResolvedRetSummary> = HashMap::with_capacity(summaries.len());
    for s in summaries {
        let local_ret_src = if s.return_src_mask != 0 {
            let idx = s.return_src_mask.trailing_zeros() as usize;
            s.local_sources.get(idx).map(|h| h.kind.clone())
        } else {
            None
        };
        if local_ret_src.is_some() || s.return_param_mask != 0 {
            ret_info.insert(
                s.method_id.as_str(),
                ResolvedRetSummary {
                    ret_source: local_ret_src,
                    ret_param_mask: s.return_param_mask,
                    ret_san_mask: s.return_san_mask | s.method_san_mask,
                    sanitizers: s.method_sanitizers.clone(),
                },
            );
        }
    }

    for _ in 0..2 {
        let mut updates: Vec<(&str, ResolvedRetSummary)> = Vec::new();
        for s in summaries {
            if s.return_call_ret_mask == 0 {
                continue;
            }
            let mut cur = ret_info
                .get(s.method_id.as_str())
                .cloned()
                .unwrap_or(ResolvedRetSummary {
                    ret_source: None,
                    ret_param_mask: s.return_param_mask,
                    ret_san_mask: s.return_san_mask | s.method_san_mask,
                    sanitizers: s.method_sanitizers.clone(),
                });
            let mut changed = false;
            for (cidx, cs) in s.call_sites.iter().enumerate() {
                if cidx >= 32 || (s.return_call_ret_mask & (1u32 << cidx)) == 0 {
                    continue;
                }
                if let Some(callee_ret) = ret_info.get(cs.callee_method_id.as_str()) {
                    if cur.ret_source.is_none()
                        && let Some(ref src) = callee_ret.ret_source
                    {
                        cur.ret_source = Some(src.clone());
                        cur.ret_san_mask |= callee_ret.ret_san_mask;
                        for sn in &callee_ret.sanitizers {
                            if !cur.sanitizers.contains(sn) {
                                cur.sanitizers.push(sn.clone());
                            }
                        }
                        changed = true;
                    }
                    // If caller passes caller's param into callee's param that flows to callee's return!
                    for &(callee_p, caller_pmask, caller_smask, _, arg_san) in &cs.tainted_args {
                        if callee_p < 16 && (callee_ret.ret_param_mask & (1u16 << callee_p)) != 0 {
                            if (cur.ret_param_mask | caller_pmask) != cur.ret_param_mask {
                                cur.ret_param_mask |= caller_pmask;
                                cur.ret_san_mask |= arg_san | callee_ret.ret_san_mask;
                                changed = true;
                            }
                            if cur.ret_source.is_none() && caller_smask != 0 {
                                let si = caller_smask.trailing_zeros() as usize;
                                if let Some(h) = s.local_sources.get(si) {
                                    cur.ret_source = Some(h.kind.clone());
                                    cur.ret_san_mask |= arg_san | callee_ret.ret_san_mask;
                                    changed = true;
                                }
                            }
                        }
                    }
                }
            }
            if changed {
                updates.push((s.method_id.as_str(), cur));
            }
        }
        for (mid, info) in updates {
            ret_info.insert(mid, info);
        }
    }

    // Helper: compute what taint arrives at a call_ret_mask bit inside method `s`
    // given active incoming `param_taint` on `s` (if any).
    let resolve_call_ret_taint = |s: &MethodTaintSummary,
                                  call_ret_mask: u32,
                                  active_param: Option<u8>|
     -> (Option<String>, bool, u8, Vec<String>) {
        let mut via_ret_src: Option<String> = None;
        let mut via_active_param = false;
        let mut san_mask = 0u8;
        let mut sans: Vec<String> = Vec::new();
        if call_ret_mask == 0 {
            return (via_ret_src, via_active_param, san_mask, sans);
        }
        for (cidx, cs) in s.call_sites.iter().enumerate() {
            if cidx >= 32 || (call_ret_mask & (1u32 << cidx)) == 0 {
                continue;
            }
            let Some(callee_ret) = ret_info.get(cs.callee_method_id.as_str()) else {
                continue;
            };
            if via_ret_src.is_none()
                && let Some(ref src) = callee_ret.ret_source
            {
                via_ret_src = Some(src.clone());
                san_mask |= callee_ret.ret_san_mask;
                for sn in &callee_ret.sanitizers {
                    if !sans.contains(sn) {
                        sans.push(sn.clone());
                    }
                }
            }
            for &(callee_p, caller_pmask, caller_smask, _, arg_san) in &cs.tainted_args {
                if callee_p >= 16 || (callee_ret.ret_param_mask & (1u16 << callee_p)) == 0 {
                    continue;
                }
                if let Some(ap) = active_param
                    && ap < 16
                    && (caller_pmask & (1u16 << ap)) != 0
                {
                    via_active_param = true;
                    san_mask |= arg_san | callee_ret.ret_san_mask;
                    for sn in &callee_ret.sanitizers {
                        if !sans.contains(sn) {
                            sans.push(sn.clone());
                        }
                    }
                }
                if via_ret_src.is_none() && caller_smask != 0 {
                    let si = caller_smask.trailing_zeros() as usize;
                    if let Some(h) = s.local_sources.get(si) {
                        via_ret_src = Some(h.kind.clone());
                        san_mask |= arg_san | callee_ret.ret_san_mask;
                        for sn in &callee_ret.sanitizers {
                            if !sans.contains(sn) {
                                sans.push(sn.clone());
                            }
                        }
                    }
                }
            }
        }
        (via_ret_src, via_active_param, san_mask, sans)
    };

    // Pass 2: Seed BFS queue with:
    //  (a) Every method that produces a local source OR receives a source from a helper return
    //  (b) Every `@JavascriptInterface` method's parameters (direct untrusted web input!)
    #[derive(Clone)]
    struct TaintState<'a> {
        method: &'a MethodTaintSummary,
        /// `None` = seed from `local_src_bit` or `call_ret_src` inside `method`; `Some(p)` = incoming param `p`
        active_param: Option<u8>,
        active_local_src_mask: u16,
        active_call_ret_src_mask: u32,
        source_label: String,
        source_class: String,
        source_method: String,
        san_mask: u8,
        sanitizers: Vec<String>,
        chain: Vec<String>,
    }

    let mut queue: VecDeque<TaintState<'_>> = VecDeque::new();
    let mut visited: HashSet<(&str, Option<u8>, String, bool)> = HashSet::new();

    for s in summaries {
        // Seed local sources
        for (si, src) in s.local_sources.iter().enumerate().take(16) {
            queue.push_back(TaintState {
                method: s,
                active_param: None,
                active_local_src_mask: 1u16 << si,
                active_call_ret_src_mask: 0,
                source_label: src.kind.clone(),
                source_class: s.class_name.clone(),
                source_method: s.method_id.clone(),
                san_mask: 0,
                sanitizers: Vec::new(),
                chain: vec![format!("{} [{}]", short_method_label(&s.method_id), src.kind)],
            });
        }
        // Seed helper-returned sources (`x = Helper.getParam(); ...`)
        let mut ret_src_mask = 0u32;
        let mut first_ret_src: Option<(String, u8, Vec<String>, String)> = None;
        for (cidx, cs) in s.call_sites.iter().enumerate().take(32) {
            if let Some(cr) = ret_info.get(cs.callee_method_id.as_str())
                && let Some(ref src) = cr.ret_source
            {
                ret_src_mask |= 1u32 << cidx;
                if first_ret_src.is_none() {
                    first_ret_src = Some((
                        src.clone(),
                        cr.ret_san_mask,
                        cr.sanitizers.clone(),
                        cs.callee_method_id.clone(),
                    ));
                }
            }
        }
        if ret_src_mask != 0
            && let Some((src_lbl, rsan, rsans, helper_mid)) = first_ret_src
        {
            queue.push_back(TaintState {
                method: s,
                active_param: None,
                active_local_src_mask: 0,
                active_call_ret_src_mask: ret_src_mask,
                source_label: src_lbl.clone(),
                source_class: s.class_name.clone(),
                source_method: helper_mid.clone(),
                san_mask: rsan,
                sanitizers: rsans,
                chain: vec![
                    format!("{} [{}]", short_method_label(&helper_mid), src_lbl),
                    short_method_label(&s.method_id),
                ],
            });
        }
    }

    // Seed `@JavascriptInterface` method parameters as direct web-controllable inputs
    for (_cls, mid, _disp) in js_annotated_methods {
        if let Some(&s) = by_method.get(mid.as_str()) {
            // Seed up to 4 parameters of each JSBridge method
            for pidx in 0..4u8 {
                let param_bit = 1u16 << pidx;
                let used = s.sinks.iter().any(|sk| (sk.param_mask & param_bit) != 0)
                    || s.call_sites.iter().any(|cs| {
                        cs.tainted_args
                            .iter()
                            .any(|&(_, pm, _, _, _)| (pm & param_bit) != 0)
                    });
                if used {
                    queue.push_back(TaintState {
                        method: s,
                        active_param: Some(pidx),
                        active_local_src_mask: 0,
                        active_call_ret_src_mask: 0,
                        source_label: format!("@JavascriptInterface(p{pidx})"),
                        source_class: s.class_name.clone(),
                        source_method: s.method_id.clone(),
                        san_mask: 0,
                        sanitizers: Vec::new(),
                        chain: vec![format!(
                            "{} [@JavascriptInterface(p{pidx})]",
                            short_method_label(&s.method_id)
                        )],
                    });
                }
            }
        }
    }

    let mut raw_flows: Vec<TaintFlowFinding> = Vec::new();
    let mut expansions = 0usize;
    const MAX_EXPANSIONS: usize = 25_000;

    while let Some(st) = queue.pop_front() {
        expansions += 1;
        if expansions > MAX_EXPANSIONS {
            break;
        }
        let s = st.method;
        let combined_san_mask = st.san_mask | s.method_san_mask;
        let mut combined_sans = st.sanitizers.clone();
        for sn in &s.method_sanitizers {
            if !combined_sans.contains(sn) {
                combined_sans.push(sn.clone());
            }
        }

        // Check sinks inside `s`
        for sk in &s.sinks {
            let direct_hit = match st.active_param {
                Some(p) => p < 16 && (sk.param_mask & (1u16 << p)) != 0,
                None => {
                    (sk.src_mask & st.active_local_src_mask) != 0
                        || (sk.call_ret_mask & st.active_call_ret_src_mask) != 0
                }
            };
            let (ret_src_opt, ret_param_hit, ret_san, ret_sans) =
                resolve_call_ret_taint(s, sk.call_ret_mask, st.active_param);
            let indirect_ret_hit =
                ret_param_hit || (st.active_param.is_none() && ret_src_opt.is_some());

            if direct_hit || indirect_ret_hit {
                let final_san_mask = combined_san_mask | sk.reg_san_mask | ret_san;
                let mut final_sans = combined_sans.clone();
                for sn in ret_sans {
                    if !final_sans.contains(&sn) {
                        final_sans.push(sn);
                    }
                }
                let sanitized =
                    sk.expected_san_mask != 0 && (final_san_mask & sk.expected_san_mask) != 0;
                let reach = if exported_classes.contains(&st.source_class)
                    || st.source_label.starts_with("@JavascriptInterface")
                {
                    "exposed"
                } else {
                    "indirect"
                };
                let sev = if sanitized {
                    "low".to_string()
                } else {
                    sk.severity.clone()
                };
                let mut hop_chain = st.chain.clone();
                hop_chain.push(format!(
                    "{} [sink: {} @ 0x{:04x}]",
                    short_method_label(&s.method_id),
                    sk.sink_kind,
                    sk.pc
                ));
                // Avoid duplicate consecutive label for 1-hop intra-method flows
                let hop_count = st.chain.len();
                raw_flows.push(TaintFlowFinding {
                    id: format!("taint-{}", sk.sink_kind),
                    title: sk.title.clone(),
                    cwe: sk.cwe.clone(),
                    severity: sev,
                    source: st.source_label.clone(),
                    sink: sk.sink_kind.clone(),
                    sanitized,
                    sanitizers: final_sans,
                    hop_count,
                    hop_chain,
                    source_class: st.source_class.clone(),
                    source_method: st.source_method.clone(),
                    sink_class: s.class_name.clone(),
                    sink_method: s.method_id.clone(),
                    sink_dex: s.dex_name.clone(),
                    sink_pc: sk.pc,
                    reachability: reach.into(),
                });
            }
        }

        // Propagate forward across `call_sites` up to MAX_TAINT_HOPS
        if st.chain.len() >= MAX_TAINT_HOPS {
            continue;
        }
        for cs in &s.call_sites {
            let Some(&callee) = by_method.get(cs.callee_method_id.as_str()) else {
                continue;
            };
            // Avoid recursion cycles
            let callee_short = short_method_label(&callee.method_id);
            if st.chain.iter().any(|c| c.starts_with(&callee_short)) {
                continue;
            }
            for &(callee_p, arg_pmask, arg_smask, arg_crmask, arg_san) in &cs.tainted_args {
                let direct_arg = match st.active_param {
                    Some(p) => p < 16 && (arg_pmask & (1u16 << p)) != 0,
                    None => {
                        (arg_smask & st.active_local_src_mask) != 0
                            || (arg_crmask & st.active_call_ret_src_mask) != 0
                    }
                };
                let (ret_src_opt, ret_param_hit, ret_san, ret_sans) =
                    resolve_call_ret_taint(s, arg_crmask, st.active_param);
                if !(direct_arg || ret_param_hit || (st.active_param.is_none() && ret_src_opt.is_some())) {
                    continue;
                }
                let next_san_mask = combined_san_mask | arg_san | ret_san;
                let vkey = (
                    callee.method_id.as_str(),
                    Some(callee_p),
                    st.source_label.clone(),
                    next_san_mask != 0,
                );
                if !visited.insert(vkey) {
                    continue;
                }
                let mut next_sans = combined_sans.clone();
                for sn in ret_sans {
                    if !next_sans.contains(&sn) {
                        next_sans.push(sn);
                    }
                }
                let mut next_chain = st.chain.clone();
                next_chain.push(callee_short.clone());
                queue.push_back(TaintState {
                    method: callee,
                    active_param: Some(callee_p),
                    active_local_src_mask: 0,
                    active_call_ret_src_mask: 0,
                    source_label: st.source_label.clone(),
                    source_class: st.source_class.clone(),
                    source_method: st.source_method.clone(),
                    san_mask: next_san_mask,
                    sanitizers: next_sans,
                    chain: next_chain,
                });
            }
        }
    }

    // Deduplicate by `(source_class, sink_method, sink)`: prefer unsanitized, then exposed, then shortest chain
    let mut best: HashMap<(String, String, String), TaintFlowFinding> = HashMap::new();
    for flow in raw_flows {
        let key = (
            flow.source_class.clone(),
            flow.sink_method.clone(),
            flow.sink.clone(),
        );
        match best.get(&key) {
            Some(prev) if taint_rank(prev) <= taint_rank(&flow) => {}
            _ => {
                best.insert(key, flow);
            }
        }
    }

    let mut out: Vec<TaintFlowFinding> = best.into_values().collect();
    out.sort_by(|a, b| {
        taint_rank(a)
            .cmp(&taint_rank(b))
            .then_with(|| a.sink_class.cmp(&b.sink_class))
            .then_with(|| a.sink_pc.cmp(&b.sink_pc))
    });
    out.truncate(MAX_EMITTED_FLOWS);
    out
}

fn taint_rank(f: &TaintFlowFinding) -> (u8, u8, u8, usize) {
    let san_r = u8::from(f.sanitized);
    let reach_r = match f.reachability.as_str() {
        "exposed" => 0,
        "indirect" => 1,
        _ => 2,
    };
    let sev_r = match f.severity.as_str() {
        "high" => 0,
        "medium" => 1,
        _ => 2,
    };
    (san_r, reach_r, sev_r, f.hop_count)
}

fn short_method_label(method_id: &str) -> String {
    let stripped = method_id.strip_prefix("method:").unwrap_or(method_id);
    if let Some((cls, rest)) = stripped.split_once('#') {
        let short_cls = cls.rsplit('.').next().unwrap_or(cls);
        let short_m = rest.split('(').next().unwrap_or(rest);
        format!("{short_cls}#{short_m}")
    } else {
        stripped.to_string()
    }
}
