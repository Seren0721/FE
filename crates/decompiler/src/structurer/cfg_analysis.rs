//! Post-dominator merge-point analysis, bounded tail cloning, try-region coalescing, and minimal-scope variable hoisting.

use super::{MergedTryRegion, StructuredEmitter};
use crate::dom::DomInfo;
use crate::ir::{Expr, ExprId, IrArena, LiftedBlock, Stmt, Terminator};
use dex_core::{ControlFlowGraph, MethodCode};
use std::collections::{BTreeMap, HashSet};

impl<'a> StructuredEmitter<'a> {
    pub(super) fn find_loop_exit(&self, header: usize, body: &HashSet<usize>) -> Option<usize> {
        for &s in &self.cfg.blocks[header].succs {
            if !body.contains(&s) {
                return Some(s);
            }
        }
        for &b in body {
            for &s in &self.cfg.blocks[b].succs {
                if !body.contains(&s) {
                    return Some(s);
                }
            }
        }
        None
    }

    pub(super) fn emit_hoisted_decls_for(&mut self, bid: usize, indent: usize) {
        if let Some(decls) = self.hoisted_decls.remove(&bid) {
            for (ty, name) in decls {
                if self.declared_vars.insert(name.clone()) {
                    self.push_indent(indent);
                    self.out.push_str(&format!("{ty} {name};\n"));
                }
            }
        }
    }

    pub(super) fn single_bool_return(&self, bid: usize) -> Option<bool> {
        let blk = self.blocks.get(bid)?;
        if blk.stmts.len() == 1
            && matches!(blk.terminator, Terminator::Return)
            && let Stmt::Return(Some(eid)) = blk.stmts[0]
            && let Expr::BoolLit(b) = self.arena.get(eid)
        {
            return Some(*b);
        }
        None
    }

    pub(super) fn block_exits_directly(&self, bid: usize) -> bool {
        self.blocks.get(bid).is_some_and(|b| {
            matches!(b.terminator, Terminator::Return | Terminator::Throw)
                && self.cfg.blocks[bid].exception_succs.is_empty()
        })
    }

    /// Emits a lexically scoped `{ ... }` region so locals declared inside never leak into
    /// sibling branches or post-block statements.
    pub(super) fn emit_scoped_region(
        &mut self,
        start_bid: usize,
        stop_bid: Option<usize>,
        loop_header: Option<usize>,
        indent: usize,
        inside_try_start: bool,
    ) {
        let saved_decls = self.declared_vars.clone();
        self.emit_region(start_bid, stop_bid, loop_header, indent, inside_try_start);
        self.declared_vars = saved_decls;
    }

    /// Verifies whether `start` heads a small, acyclic shared-tail subgraph (`<=5` blocks,
    /// `<=14` stmts, no `try` regions or back-edges) whose every exit is `Return`/`Throw` or the
    /// current region/loop boundary.
    pub(super) fn collect_cloneable_acyclic_tail(
        &self,
        start: usize,
        stop_bid: Option<usize>,
        loop_header: Option<usize>,
        loop_exit: Option<usize>,
    ) -> Option<Vec<usize>> {
        if Some(start) == stop_bid || Some(start) == loop_header || Some(start) == loop_exit {
            return None;
        }
        let mut tail = Vec::new();
        let mut seen = HashSet::new();
        let mut stack = vec![start];
        let mut total_stmts = 0usize;

        while let Some(b) = stack.pop() {
            if Some(b) == stop_bid || Some(b) == loop_header || Some(b) == loop_exit {
                continue;
            }
            if !seen.insert(b) {
                continue;
            }
            if tail.len() >= 8 {
                return None;
            }
            if self.is_try_region_start(b) {
                return None;
            }
            total_stmts += self.blocks[b].stmts.len();
            if total_stmts > 22 {
                return None;
            }
            tail.push(b);

            match &self.blocks[b].terminator {
                Terminator::Return | Terminator::Throw => {}
                Terminator::Switch { .. } => return None,
                Terminator::Fallthrough | Terminator::Goto(_) | Terminator::CondBranch { .. } => {
                    let succs = &self.cfg.blocks[b].succs;
                    if succs.is_empty() {
                        return None;
                    }
                    for &s in succs {
                        if self.dom.back_edges.contains(&(b, s)) || s == b {
                            return None;
                        }
                        if Some(s) == stop_bid || Some(s) == loop_header || Some(s) == loop_exit {
                            continue;
                        }
                        if seen.contains(&s) {
                            // Convergent diamond inside tail is fine if acyclic; reject cycles.
                            if self.reachable_bounded(s, 8).contains(&b) {
                                return None;
                            }
                        } else {
                            stack.push(s);
                        }
                    }
                }
            }
        }

        if tail.is_empty() || total_stmts == 0 {
            return None;
        }
        Some(tail)
    }

    /// Returns true when every forward path from `start` either reaches `target` or terminates in
    /// a small `Return`/`Throw` exit, and at least one path actually reaches `target`.
    pub(super) fn arm_only_exits_or_reaches(
        &self,
        start: usize,
        target: usize,
        reach_target: &HashSet<usize>,
    ) -> bool {
        let mut seen = HashSet::new();
        let mut stack = vec![start];
        let mut hit_target = false;
        while let Some(b) = stack.pop() {
            if b == target {
                hit_target = true;
                continue;
            }
            if !seen.insert(b) {
                continue;
            }
            if seen.len() > 64 {
                return false;
            }
            if reach_target.contains(&b) {
                // If `start` and `target` genuinely reconverge at a non-leaf block `b` downstream,
                // then `b` (not `target`) is the real merge point — do not swallow `b` into `start`!
                let is_small_leaf_exit = matches!(
                    self.blocks[b].terminator,
                    Terminator::Return | Terminator::Throw
                ) && self.blocks[b].stmts.len() <= 3;
                if !is_small_leaf_exit {
                    return false;
                }
            }
            let fwd_succs: Vec<usize> = self.cfg.blocks[b]
                .succs
                .iter()
                .copied()
                .filter(|&s| !self.dom.back_edges.contains(&(b, s)))
                .collect();
            if fwd_succs.is_empty() {
                let is_exit = matches!(
                    self.blocks[b].terminator,
                    Terminator::Return | Terminator::Throw
                );
                if !is_exit {
                    return false;
                }
                // If this exit block is also reachable from `target`, ensure it can be cleanly
                // re-emitted (<= 3 stmts) so neither arm loses its explicit return/throw.
                if reach_target.contains(&b) && self.blocks[b].stmts.len() > 3 {
                    return false;
                }
            } else {
                for s in fwd_succs {
                    stack.push(s);
                }
            }
        }
        hit_target
    }

    /// Exact post-dominator merge lookup (`dom.post_idom[branch_bid]`) enhanced with asymmetric
    /// arm-reachability detection (catches shared handlers when one arm returns early so `post_idom`
    /// jumps past the shared handler) and bounded-BFS fallback.
    pub(super) fn find_merge_point_for_branch(
        &self,
        branch_bid: usize,
        b1: Option<usize>,
        b2: Option<usize>,
        fallback: Option<usize>,
    ) -> Option<usize> {
        let escapes_fallback = |cand: usize| -> bool {
            if let Some(fb) = fallback
                && cand != fb
            {
                if self.is_outer_loop_target(cand)
                    || self.loop_exit_stack.last().copied().flatten() == Some(cand)
                {
                    return true;
                }
                if self.reachable_bounded(fb, 64).contains(&cand)
                    && !self.reachable_bounded(cand, 64).contains(&fb)
                {
                    return true;
                }
            }
            false
        };
        // If either branch jumps straight to the enclosing region's `stop_bid` (e.g. a counted
        // `for` loop's latch block), `stop_bid` is already the tightest structured merge point.
        if let Some(fb) = fallback
            && (b1 == Some(fb) || b2 == Some(fb))
            && b1 != b2
        {
            return Some(fb);
        }

        // Check asymmetric arm reachability BEFORE `post_idom`:
        // If every non-returning path from `a` enters `b` (and `b` never reaches `a`), then `b`
        // IS the exact merge point — even when `a` has an early-return sub-branch that pushes
        // `post_idom[branch_bid]` down to the method's virtual exit!
        if let (Some(a), Some(b)) = (b1, b2)
            && a != b
        {
            let reach_a = self.reachable_bounded(a, 64);
            let reach_b = self.reachable_bounded(b, 64);
            if reach_a.contains(&b)
                && !reach_b.contains(&a)
                && !self.dom.back_edges.contains(&(branch_bid, b))
                && !escapes_fallback(b)
                && self.arm_only_exits_or_reaches(a, b, &reach_b)
            {
                return Some(b);
            }
            if reach_b.contains(&a)
                && !reach_a.contains(&b)
                && !self.dom.back_edges.contains(&(branch_bid, a))
                && !escapes_fallback(a)
                && self.arm_only_exits_or_reaches(b, a, &reach_a)
            {
                return Some(a);
            }
        }

        if let Some(ipdom) = self.dom.post_idom.get(branch_bid).copied().flatten()
            && ipdom != branch_bid
            && !self.dom.back_edges.contains(&(branch_bid, ipdom))
        {
            // Never let an inner branch's post-dominator escape past the enclosing region's `stop_bid`,
            // which would swallow outer `else`/post-branch blocks into the inner branch!
            if escapes_fallback(ipdom) {
                return fallback;
            }
            return Some(ipdom);
        }
        self.find_merge_point(b1, b2, fallback)
    }

    pub(super) fn find_merge_point(
        &self,
        b1: Option<usize>,
        b2: Option<usize>,
        fallback: Option<usize>,
    ) -> Option<usize> {
        let (Some(a), Some(b)) = (b1, b2) else {
            return fallback;
        };
        if a == b {
            return Some(a);
        }
        let reach_a = self.reachable_bounded(a, 64);
        if reach_a.contains(&b) {
            return Some(b);
        }
        let reach_b = self.reachable_bounded(b, 64);
        if reach_b.contains(&a) {
            return Some(a);
        }
        let reach_fb = fallback.map(|fb| self.reachable_bounded(fb, 64));
        for &cand in &self.dom.rpo {
            if cand != a && cand != b && reach_a.contains(&cand) && reach_b.contains(&cand) {
                if let (Some(fb), Some(rfb)) = (fallback, &reach_fb)
                    && cand != fb
                    && rfb.contains(&cand)
                    && !self.reachable_bounded(cand, 64).contains(&fb)
                {
                    return fallback;
                }
                return Some(cand);
            }
        }
        fallback
    }


    pub(super) fn find_switch_merge(
        &self,
        switch_bid: usize,
        cases: &[(i32, u32)],
        default_bid: Option<usize>,
        fallback: Option<usize>,
    ) -> Option<usize> {
        if let Some(ipdom) = self.dom.post_idom.get(switch_bid).copied().flatten()
            && ipdom != switch_bid
            && !self.dom.back_edges.contains(&(switch_bid, ipdom))
        {
            if let Some(fb) = fallback
                && ipdom != fb
                && self.reachable_bounded(fb, 64).contains(&ipdom)
                && !self.reachable_bounded(ipdom, 64).contains(&fb)
            {
                return fallback;
            }
            return Some(ipdom);
        }
        let mut branch_starts: Vec<usize> = cases
            .iter()
            .filter_map(|(_, pc)| self.pc_to_block.get(pc).copied())
            .collect();
        if let Some(d) = default_bid {
            branch_starts.push(d);
        }
        branch_starts.sort_unstable();
        branch_starts.dedup();
        // Exclude arms that immediately exit (`throw` / `return`, such as coroutine `default: throw IllegalStateException`)
        let active_arms: Vec<usize> = branch_starts
            .iter()
            .copied()
            .filter(|&b| !self.block_exits_directly(b))
            .collect();
        if active_arms.len() < 2 {
            return fallback;
        }
        let reach_sets: Vec<HashSet<usize>> = active_arms
            .iter()
            .map(|&s| self.reachable_bounded(s, 48))
            .collect();
        for &cand in &self.dom.rpo {
            if !branch_starts.contains(&cand) && reach_sets.iter().all(|r| r.contains(&cand)) {
                return Some(cand);
            }
        }
        fallback
    }

    pub(super) fn find_post_try_merge(
        &self,
        try_start_bid: usize,
        try_end_block: Option<usize>,
        exc_edges: &[dex_core::ExceptionEdge],
        fallback: Option<usize>,
    ) -> Option<usize> {
        let handler_starts: HashSet<usize> = exc_edges.iter().map(|e| e.target_block).collect();
        let try_start_pc = self.cfg.blocks[try_start_bid].start_pc;
        let try_end_pc = self
            .merged_tries
            .iter()
            .find(|t| t.start_pc == try_start_pc)
            .map(|t| t.end_pc);
        if let Some(te) = try_end_block {
            if !handler_starts.contains(&te) {
                return Some(te);
            }
            // Empty catch handler (e.g. `try { ... } catch (NoSuchFieldError unused) {}`):
            // if a normal CFG edge inside `[try_start_pc, end_pc)` falls through/jumps directly
            // into `te` AND `te` does not start with `CatchBind`, then `te` IS the real post-try
            // merge block shared with the empty catch!
            if let Some(end_pc) = try_end_pc
                && !matches!(
                    self.blocks[te].stmts.first(),
                    Some(Stmt::CatchBind { .. })
                )
                && self.cfg.blocks.iter().any(|cb| {
                    cb.start_pc >= try_start_pc
                        && cb.start_pc < end_pc
                        && cb.succs.contains(&te)
                })
            {
                return Some(te);
            }
        }
        // D8/R8 frequently places catch handlers immediately at `try.end_pc`, so `try_end_block`
        // aliases a real catch handler! Find the real normal exit target leaving the `try` PC range.
        if let Some(end_pc) = try_end_pc {
            let mut normal_exits: Vec<usize> = Vec::new();
            for cb in &self.cfg.blocks {
                if cb.start_pc >= try_start_pc && cb.start_pc < end_pc {
                    for &s in &cb.succs {
                        let s_pc = self.cfg.blocks[s].start_pc;
                        if (s_pc < try_start_pc || s_pc >= end_pc)
                            && !handler_starts.contains(&s)
                            && !normal_exits.contains(&s)
                        {
                            normal_exits.push(s);
                        }
                    }
                }
            }
            if normal_exits.len() == 1 {
                return Some(normal_exits[0]);
            }
            if normal_exits.len() >= 2 {
                // Pick the earliest RPO block among normal exits (or their common merge)
                for &cand in &self.dom.rpo {
                    if normal_exits.contains(&cand) {
                        return Some(cand);
                    }
                }
            }
        }
        if let Some(&first_h) = exc_edges.first().map(|e| &e.target_block) {
            let r = self.reachable_bounded(first_h, 32);
            for &cand in &self.dom.rpo {
                if cand != first_h && !handler_starts.contains(&cand) && r.contains(&cand) {
                    return Some(cand);
                }
            }
        }
        fallback
    }

    pub(super) fn block_ends_with_exit(&self, bid: usize) -> bool {
        matches!(
            self.blocks[bid].terminator,
            Terminator::Return | Terminator::Throw
        )
    }

    pub(super) fn reachable_bounded(&self, start: usize, limit: usize) -> HashSet<usize> {
        let mut seen = HashSet::new();
        let mut stack = vec![start];
        while let Some(b) = stack.pop() {
            if seen.len() >= limit || !seen.insert(b) {
                continue;
            }
            for &s in &self.cfg.blocks[b].succs {
                if !self.dom.back_edges.contains(&(b, s)) {
                    stack.push(s);
                }
            }
        }
        seen
    }

    pub(super) fn is_try_region_start(&self, bid: usize) -> bool {
        let start_pc = self.cfg.blocks[bid].start_pc;
        self.merged_tries.iter().any(|t| t.start_pc == start_pc)
    }

    pub(super) fn find_try_region_end(&self, bid: usize) -> Option<usize> {
        let start_pc = self.cfg.blocks[bid].start_pc;
        let end_pc = self
            .merged_tries
            .iter()
            .find(|t| t.start_pc == start_pc)
            .map(|t| t.end_pc)?;
        self.pc_to_block.range(end_pc..).next().map(|(_, &b)| b)
    }

    pub(super) fn push_indent(&mut self, level: usize) {
        for _ in 0..level {
            self.out.push_str("    ");
        }
    }
}

fn is_non_throwing_dalvik_opcode(op: u8) -> bool {
    matches!(
        op,
        0x00..=0x1b // nop, move*, return*, const*, const-string*
            | 0x28..=0x3d // goto*, switch*, cmp*, if-*
            | 0x7b..=0x92 // unary, add/sub/mul-int
            | 0x95..=0x9d // bitwise/shift-int, add/sub/mul-long
            | 0xa0..=0xb2 // bitwise/shift-long, float/double, add/sub/mul-int/2addr
            | 0xb5..=0xbd // bitwise-int/2addr, add/sub/mul-long/2addr
            | 0xc0..=0xd2 // bitwise-long/2addr, float/double/2addr, lit16 add/rsub/mul
            | 0xd5..=0xda // lit16 bitwise, lit8 add/rsub/mul
            | 0xdd..=0xe2 // lit8 bitwise/shift
    )
}

/// Coalesces adjacent `code.tries` regions whose catch handler lists are identical and whose
/// intervening gap contains only non-throwing Dalvik instructions and no handler entry points.
pub(super) fn coalesce_try_regions(code: &MethodCode) -> Vec<MergedTryRegion> {
    if code.tries.is_empty() {
        return Vec::new();
    }
    let mut sorted = code.tries.clone();
    sorted.sort_by_key(|t| (t.start_pc, t.end_pc));
    let all_handler_pcs: HashSet<u32> = sorted
        .iter()
        .flat_map(|t| t.handlers.iter().map(|h| h.handler_pc))
        .collect();

    type HandlerKey = Vec<(Option<String>, u32)>;
    let handler_key = |handlers: &[dex_core::CatchHandler]| -> HandlerKey {
        let mut list: HandlerKey = handlers
            .iter()
            .map(|h| (h.exception_type.clone(), h.handler_pc))
            .collect();
        // Order typed catch clauses canonically while keeping catch-all (`None`) last.
        list.sort_by(|a, b| match (&a.0, &b.0) {
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (Some(_), None) => std::cmp::Ordering::Less,
            _ => a.cmp(b),
        });
        list
    };

    let mut merged: Vec<(MergedTryRegion, HandlerKey)> = Vec::new();
    for tr in &sorted {
        let key = handler_key(&tr.handlers);
        if let Some((prev, prev_key)) = merged.last_mut()
            && *prev_key == key
        {
            // Merge overlapping/duplicate try spans sharing identical handlers immediately.
            if tr.start_pc <= prev.end_pc {
                prev.end_pc = prev.end_pc.max(tr.end_pc);
                continue;
            }
            if tr.start_pc.saturating_sub(prev.end_pc) <= 64 {
                let gap_has_handler = all_handler_pcs
                    .iter()
                    .any(|&hpc| hpc >= prev.end_pc && hpc < tr.start_pc);
                let gap_non_throwing = !gap_has_handler
                    && code
                        .insns
                        .iter()
                        .filter(|ins| !ins.is_payload && ins.pc >= prev.end_pc && ins.pc < tr.start_pc)
                        .all(|ins| is_non_throwing_dalvik_opcode(ins.opcode));
                if gap_non_throwing {
                    prev.end_pc = prev.end_pc.max(tr.end_pc);
                    continue;
                }
            }
        }
        merged.push((
            MergedTryRegion {
                start_pc: tr.start_pc,
                end_pc: tr.end_pc,
            },
            key,
        ));
    }
    merged.into_iter().map(|(r, _)| r).collect()
}

/// JADX `ProcessVariables`: computes minimal-scope hoisted local variable declarations using the
/// Dominator Tree LCA of all blocks touching each non-parameter variable, plus exact `try`-region
/// and natural-loop boundary checks so variables assigned inside sibling branches, `try` blocks,
/// or loops and read outside are ALWAYS declared in an enclosing lexical scope.
pub(super) fn compute_hoisted_var_decls(
    cfg: &ControlFlowGraph,
    dom: &DomInfo,
    merged_tries: &[MergedTryRegion],
    arena: &IrArena,
    blocks: &[LiftedBlock],
    param_names: &HashSet<String>,
) -> BTreeMap<usize, Vec<(String, String)>> {
    if blocks.len() <= 1 {
        return BTreeMap::new();
    }
    let n = blocks.len();

    // Map each block to the set of coalesced `merged_tries` indices covering its `start_pc` and
    // its enclosing natural-loop headers so we never confuse distinct `try` blocks or cross loop scopes.
    let block_tries: Vec<Vec<usize>> = cfg
        .blocks
        .iter()
        .map(|cb| {
            merged_tries
                .iter()
                .enumerate()
                .filter_map(|(ti, tr)| {
                    (cb.start_pc >= tr.start_pc && cb.start_pc < tr.end_pc).then_some(ti)
                })
                .collect()
        })
        .collect();
    let mut try_start_block: Vec<Option<usize>> = vec![None; merged_tries.len()];
    for (ti, tr) in merged_tries.iter().enumerate() {
        try_start_block[ti] = cfg
            .blocks
            .iter()
            .find(|cb| cb.start_pc == tr.start_pc)
            .map(|cb| cb.id);
    }
    let mut block_loops: Vec<Vec<usize>> = vec![Vec::new(); n];
    for hdr in 0..n {
        if let Some(body) = dom.loop_body_for_header(hdr) {
            for &b in body {
                if b < n {
                    block_loops[b].push(hdr);
                }
            }
        }
    }

    let mut var_defs: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut var_touches: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut var_types: BTreeMap<String, String> = BTreeMap::new();
    let mut catch_bound: HashSet<String> = HashSet::new();

    for (bid, blk) in blocks.iter().enumerate() {
        for st in &blk.stmts {
            match st {
                Stmt::Assign { dst_name, ty, val } => {
                    if !param_names.contains(dst_name) {
                        var_defs.entry(dst_name.clone()).or_default().push(bid);
                        var_touches.entry(dst_name.clone()).or_default().push(bid);
                        if let Some(t) = ty.as_ref().filter(|t| !t.is_empty() && *t != "var") {
                            var_types.entry(dst_name.clone()).or_insert_with(|| t.clone());
                        }
                    }
                    collect_var_reads_into(arena, *val, bid, param_names, &mut var_touches);
                }
                Stmt::CatchBind { dst_name } => {
                    catch_bound.insert(dst_name.clone());
                }
                Stmt::CompoundAssign { dst_name, rhs, .. } => {
                    if !param_names.contains(dst_name) {
                        var_touches.entry(dst_name.clone()).or_default().push(bid);
                    }
                    collect_var_reads_into(arena, *rhs, bid, param_names, &mut var_touches);
                }
                Stmt::IncDec { dst_name, .. } => {
                    if !param_names.contains(dst_name) {
                        var_touches.entry(dst_name.clone()).or_default().push(bid);
                    }
                }
                Stmt::FieldPut { receiver, val, .. } => {
                    if let Some(r) = receiver {
                        collect_var_reads_into(arena, *r, bid, param_names, &mut var_touches);
                    }
                    collect_var_reads_into(arena, *val, bid, param_names, &mut var_touches);
                }
                Stmt::ArrayPut { arr, idx, val } => {
                    collect_var_reads_into(arena, *arr, bid, param_names, &mut var_touches);
                    collect_var_reads_into(arena, *idx, bid, param_names, &mut var_touches);
                    collect_var_reads_into(arena, *val, bid, param_names, &mut var_touches);
                }
                Stmt::Eval(e)
                | Stmt::Throw(e)
                | Stmt::MonitorEnter(e)
                | Stmt::MonitorExit(e)
                | Stmt::Return(Some(e)) => {
                    collect_var_reads_into(arena, *e, bid, param_names, &mut var_touches);
                }
                Stmt::Return(None) | Stmt::Comment(_) => {}
            }
        }
        match &blk.terminator {
            Terminator::CondBranch { lhs, rhs, .. } => {
                collect_var_reads_into(arena, *lhs, bid, param_names, &mut var_touches);
                if let Some(r) = rhs {
                    collect_var_reads_into(arena, *r, bid, param_names, &mut var_touches);
                }
            }
            Terminator::Switch { expr, .. } => {
                collect_var_reads_into(arena, *expr, bid, param_names, &mut var_touches);
            }
            _ => {}
        }
    }

    let mut hoisted: BTreeMap<usize, Vec<(String, String)>> = BTreeMap::new();
    for (vname, defs) in var_defs {
        if catch_bound.contains(&vname) {
            continue;
        }
        let Some(touches) = var_touches.get(&vname) else {
            continue;
        };
        let mut uniq_defs = defs;
        uniq_defs.sort_unstable();
        uniq_defs.dedup();
        let mut uniq_touches = touches.clone();
        uniq_touches.sort_unstable();
        uniq_touches.dedup();

        if uniq_touches.len() <= 1 {
            continue;
        }

        // A single defining block `d` avoids hoisting ONLY when it dominates every touch AND
        // every touch stays inside every `try` region and natural loop that encloses `d`.
        let has_single_lexical_def = uniq_defs.iter().any(|&d| {
            let d_tries = &block_tries[d];
            let d_loops = &block_loops[d];
            uniq_touches.iter().all(|&u| {
                dom.dominates(d, u)
                    && d_tries.iter().all(|ti| block_tries[u].contains(ti))
                    && d_loops.iter().all(|lh| block_loops[u].contains(lh))
            })
        });
        if has_single_lexical_def {
            continue;
        }

        // Compute dominator-tree LCA of all touching blocks.
        let mut lca = uniq_touches[0];
        for &u in uniq_touches.iter().skip(1) {
            lca = dom_lca(dom, lca, u);
        }
        // If `lca` is still enclosed in a `try` region or natural loop that some touch escapes,
        // lift the declaration right before that `try` start or loop header!
        let mut guard = 0usize;
        while guard < 16 {
            guard += 1;
            let mut moved = false;
            if let Some(&escaped_try) = block_tries[lca]
                .iter()
                .find(|ti| uniq_touches.iter().any(|&u| !block_tries[u].contains(ti)))
                && let Some(ts) = try_start_block[escaped_try]
            {
                if ts != lca {
                    lca = ts;
                    moved = true;
                } else {
                    // `lca` IS `try_start`: `emit_hoisted_decls_for(ts)` runs BEFORE `try {`,
                    // which is already outside the `try` scope!
                }
            }
            if !moved
                && let Some(&escaped_loop) = block_loops[lca]
                    .iter()
                    .find(|lh| uniq_touches.iter().any(|&u| !block_loops[u].contains(lh)))
                && escaped_loop != lca
            {
                lca = escaped_loop;
                moved = true;
            }
            if !moved {
                break;
            }
        }

        // Always hoist if `lca` itself does not define the var inline, OR if `lca` is a `try` start
        // or loop header (where `emit_hoisted_decls_for(lca)` emits BEFORE `{` while inline defs
        // inside `lca` run INSIDE `{ ... }`!).
        let lca_emits_before_scope = block_tries[lca]
            .iter()
            .any(|&ti| try_start_block[ti] == Some(lca) && uniq_touches.iter().any(|&u| !block_tries[u].contains(&ti)))
            || block_loops[lca]
                .iter()
                .any(|&lh| lh == lca && uniq_touches.iter().any(|&u| !block_loops[u].contains(&lh)));

        if !uniq_defs.contains(&lca) || lca_emits_before_scope {
            let ty = var_types
                .get(&vname)
                .cloned()
                .unwrap_or_else(|| "var".into());
            hoisted.entry(lca).or_default().push((ty, vname));
        }
    }

    hoisted
}

fn dom_lca(dom: &DomInfo, a: usize, b: usize) -> usize {
    let mut ancestors_a = HashSet::new();
    let mut cur = a;
    for _ in 0..=dom.idom.len() {
        ancestors_a.insert(cur);
        match dom.idom.get(cur).copied().flatten() {
            Some(p) if p != cur => cur = p,
            _ => break,
        }
    }
    let mut cur = b;
    for _ in 0..=dom.idom.len() {
        if ancestors_a.contains(&cur) {
            return cur;
        }
        match dom.idom.get(cur).copied().flatten() {
            Some(p) if p != cur => cur = p,
            _ => break,
        }
    }
    0
}

fn collect_var_reads_into(
    arena: &IrArena,
    id: ExprId,
    bid: usize,
    param_names: &HashSet<String>,
    out: &mut BTreeMap<String, Vec<usize>>,
) {
    match arena.get(id) {
        Expr::Reg { name } => {
            if !param_names.contains(name) {
                out.entry(name.clone()).or_default().push(bid);
            }
        }
        Expr::Unary { rhs, .. }
        | Expr::Cast { val: rhs, .. }
        | Expr::InstanceOf { val: rhs, .. }
        | Expr::ArrayLen(rhs)
        | Expr::NewArray { len: rhs, .. } => {
            collect_var_reads_into(arena, *rhs, bid, param_names, out);
        }
        Expr::Binary { lhs, rhs, .. }
        | Expr::Compare { lhs, rhs }
        | Expr::ArrayGet { arr: lhs, idx: rhs } => {
            collect_var_reads_into(arena, *lhs, bid, param_names, out);
            collect_var_reads_into(arena, *rhs, bid, param_names, out);
        }
        Expr::StringConcat(parts)
        | Expr::FilledNewArray {
            elements: parts, ..
        } => {
            for &p in parts {
                collect_var_reads_into(arena, p, bid, param_names, out);
            }
        }
        Expr::FieldGet {
            receiver: Some(r), ..
        } => {
            collect_var_reads_into(arena, *r, bid, param_names, out);
        }
        Expr::FieldGet { receiver: None, .. } => {}
        Expr::Call { receiver, args, .. } => {
            if let Some(r) = receiver {
                collect_var_reads_into(arena, *r, bid, param_names, out);
            }
            for &a in args {
                collect_var_reads_into(arena, a, bid, param_names, out);
            }
        }
        _ => {}
    }
}

pub(super) fn strip_trailing_duplicate_lines(try_text: &str, finally_lines: &[String]) -> Option<String> {
    let lines: Vec<&str> = try_text.lines().collect();
    if lines.len() < finally_lines.len() || finally_lines.is_empty() {
        return None;
    }
    let tail_start = lines.len() - finally_lines.len();
    let matches = lines[tail_start..]
        .iter()
        .zip(finally_lines.iter())
        .all(|(l, f)| l.trim() == f.as_str());
    if !matches {
        return None;
    }
    let mut out = String::new();
    for line in &lines[..tail_start] {
        out.push_str(line);
        out.push('\n');
    }
    Some(out)
}

pub(super) fn strip_leading_duplicate_lines(after_text: &str, finally_lines: &[String]) -> Option<String> {
    let lines: Vec<&str> = after_text.lines().collect();
    if lines.len() < finally_lines.len() || finally_lines.is_empty() {
        return None;
    }
    let matches = lines[..finally_lines.len()]
        .iter()
        .zip(finally_lines.iter())
        .all(|(l, f)| l.trim() == f.as_str());
    if !matches {
        return None;
    }
    let mut out = String::new();
    for line in &lines[finally_lines.len()..] {
        out.push_str(line);
        out.push('\n');
    }
    Some(out)
}
