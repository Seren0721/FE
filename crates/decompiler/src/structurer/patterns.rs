//! High-level control-flow & idiom pattern detectors (`synchronized`, `for-each`, short-circuit, ternary, string `switch`, coroutines).

use super::expr_helpers::{
    ArrayForEachPlan, ForEachPlan, count_stmt_var_refs, extract_single_generic_arg,
    extract_two_generic_args, find_inlined_iterator_next, generic_raw_base,
    is_iterator_next_expr, stmt_contains_array_get,
};
use super::{CoroutineSwitchMatch, StringSwitchMatch, StructuredEmitter};
use crate::ir::{Expr, ExprId, Stmt, Terminator, suggested_var_base};
use std::collections::{HashMap, HashSet};

impl<'a> StructuredEmitter<'a> {
    pub(super) fn detect_synchronized_entry(&self, bid: usize) -> Option<(ExprId, usize)> {
        let Some(Stmt::MonitorEnter(lock_expr)) = self.blocks[bid].stmts.last() else {
            return None;
        };
        let next_bid = match self.blocks[bid].terminator {
            Terminator::Fallthrough => *self.cfg.blocks[bid].succs.first()?,
            Terminator::Goto(pc) => *self.pc_to_block.get(&pc)?,
            _ => return None,
        };
        if !self.is_try_region_start(next_bid) {
            return None;
        }
        let has_sync_handler = self.cfg.blocks[next_bid]
            .exception_succs
            .iter()
            .any(|e| self.collect_synthetic_sync_unlock_blocks(e.target_block).is_some());
        has_sync_handler.then_some((*lock_expr, next_bid))
    }

    /// Recognizes both single-block (`[move-exception, monitor-exit, throw]`) and D8/R8 split
    /// self-protected (`[move-exception, monitor-exit] -> [throw]`) synthetic unlock handlers.
    pub(super) fn collect_synthetic_sync_unlock_blocks(&self, handler_bid: usize) -> Option<Vec<usize>> {
        let mut chain = Vec::with_capacity(3);
        let mut cur = handler_bid;
        let mut saw_exit = false;
        for _ in 0..3 {
            if chain.contains(&cur) {
                return None;
            }
            let stmts = &self.blocks[cur].stmts;
            if stmts.len() > 4 {
                return None;
            }
            for s in stmts {
                match s {
                    Stmt::CatchBind { .. } => {}
                    Stmt::MonitorExit(_) => saw_exit = true,
                    Stmt::Assign { val, .. }
                        if matches!(self.arena.get(*val), Expr::Reg { .. }) => {}
                    Stmt::Throw(_) => {}
                    _ => return None,
                }
            }
            chain.push(cur);
            if matches!(stmts.last(), Some(Stmt::Throw(_))) {
                return saw_exit.then_some(chain);
            }
            match self.blocks[cur].terminator {
                Terminator::Fallthrough => {
                    cur = *self.cfg.blocks[cur].succs.first()?;
                }
                Terminator::Goto(pc) => {
                    cur = *self.pc_to_block.get(&pc)?;
                }
                _ => return None,
            }
        }
        None
    }

    pub(super) fn is_synthetic_sync_unlock_handler(&self, handler_bid: usize) -> bool {
        self.collect_synthetic_sync_unlock_blocks(handler_bid)
            .is_some()
    }

    pub(super) fn is_finally_rethrow_handler(&self, handler_bid: usize, catch_var: &str) -> bool {
        let stmts = &self.blocks[handler_bid].stmts;
        if stmts.len() < 2 {
            return false;
        }
        matches!(
            stmts.last(),
            Some(Stmt::Throw(e)) if matches!(self.arena.get(*e), Expr::Reg { name } if name == catch_var)
        )
    }

    pub(super) fn detect_for_loop_step(
        &self,
        header: usize,
        loop_body: &HashSet<usize>,
        body_entry: Option<usize>,
    ) -> Option<(usize, String)> {
        let _ = body_entry?;
        // Find a unique back-edge latch into `header` whose last statement is `i++`, `i--`, or `i += k`
        let latches: Vec<usize> = self
            .dom
            .back_edges
            .iter()
            .filter_map(|&(src, dst)| {
                (dst == header && src != header && loop_body.contains(&src)).then_some(src)
            })
            .collect();
        if latches.len() != 1 {
            return None;
        }
        let latch = latches[0];
        if !matches!(
            self.blocks[latch].terminator,
            Terminator::Goto(_) | Terminator::Fallthrough
        ) {
            return None;
        }
        let step = match self.blocks[latch].stmts.last()? {
            Stmt::IncDec { dst_name, is_inc } => {
                format!("{dst_name}{}", if *is_inc { "++" } else { "--" })
            }
            Stmt::CompoundAssign { dst_name, op, rhs } if matches!(*op, "+" | "-") => {
                format!("{dst_name} {op}= {}", self.arena.render_expr(*rhs))
            }
            _ => return None,
        };
        Some((latch, step))
    }

    pub(super) fn detect_for_each_loop(
        &self,
        while_cond: &str,
        body_entry: Option<usize>,
        loop_body: &HashSet<usize>,
    ) -> Option<ForEachPlan> {
        let it_var = while_cond.strip_suffix(".hasNext()")?.trim();
        if it_var.is_empty() || it_var.contains(' ') {
            return None;
        }
        // Only lift genuine `.iterator()` sources (never custom `descendingIterator()` etc.)
        let iterable_str = self.iterator_sources.get(it_var)?.clone();
        let body_bid = body_entry?;

        // Reject if `it_var` is mutated/used anywhere else in the loop (e.g., `it.remove()`,
        // second `it.next()`, or passed to a helper function).
        let mut total_it_uses = 0usize;
        for &lb in loop_body {
            for stmt in &self.blocks[lb].stmts {
                total_it_uses += count_stmt_var_refs(self.arena, stmt, it_var);
            }
        }
        if total_it_uses != 1 {
            return None;
        }

        let inferred_elem = self.infer_iterable_element_type(&iterable_str);

        // Case A: First statement is `T elem = (T) it.next();`
        if let Some(Stmt::Assign { dst_name, ty, val }) = self.blocks[body_bid].stmts.first()
            && is_iterator_next_expr(self.arena, *val, it_var)
        {
            let raw_ty = ty.as_deref().unwrap_or("Object");
            let item_ty = if raw_ty == "Object" || raw_ty == "var" {
                inferred_elem.unwrap_or_else(|| "Object".into())
            } else {
                raw_ty.to_string()
            };
            return Some(ForEachPlan {
                it_var: it_var.to_string(),
                item_ty,
                item_var: dst_name.clone(),
                iterable_str,
                body_bid,
                skip_first_stmt: true,
                inline_replace: None,
            });
        }

        // Case B: Expression inlining fused `it.next()` / `((T) it.next())` directly into a statement
        // inside `body_bid` (e.g., `((ViewModel) iterator.next()).clear();`).
        for stmt in &self.blocks[body_bid].stmts {
            if let Some((cast_ty, replace_from)) =
                find_inlined_iterator_next(self.arena, stmt, it_var)
            {
                let item_ty = cast_ty
                    .or(inferred_elem)
                    .unwrap_or_else(|| "Object".into());
                let base = suggested_var_base(generic_raw_base(&item_ty));
                let mut cand = if base == "v" { "elem".to_string() } else { base };
                if self.declared_vars.contains(&cand) || cand == it_var {
                    let mut n = 2usize;
                    while self.declared_vars.contains(&format!("{cand}{n}")) {
                        n += 1;
                    }
                    cand = format!("{cand}{n}");
                }
                return Some(ForEachPlan {
                    it_var: it_var.to_string(),
                    item_ty,
                    item_var: cand,
                    iterable_str,
                    body_bid,
                    skip_first_stmt: false,
                    inline_replace: Some(replace_from),
                });
            }
        }
        None
    }

    pub(super) fn detect_array_for_each(
        &self,
        while_cond: &str,
        step_str: &str,
        body_entry: Option<usize>,
        latch_bid: usize,
        loop_body: &HashSet<usize>,
        after_loop: Option<usize>,
    ) -> Option<ArrayForEachPlan> {
        let idx_var = step_str.strip_suffix("++")?.trim();
        let (lhs, rhs) = while_cond.split_once(" < ")?;
        if lhs.trim() != idx_var {
            return None;
        }
        // Require the preceding emitted line to initialize `idx_var = 0;`
        let last_line = self.out.lines().rev().find(|l| !l.trim().is_empty())?.trim();
        let idx_init_ok = last_line == format!("int {idx_var} = 0;")
            || last_line == format!("{idx_var} = 0;");
        if !idx_init_ok {
            return None;
        }
        let rhs_trimmed = rhs.trim();
        let (arr_expr, len_var_opt) = if let Some(a) = rhs_trimmed.strip_suffix(".length") {
            (a.trim().to_string(), None)
        } else {
            let a = self.array_len_sources.get(rhs_trimmed)?;
            (a.clone(), Some(rhs_trimmed.to_string()))
        };
        let body_bid = body_entry?;

        // Check `idx_var` / `len_var` aren't referenced after the loop
        if let Some(after) = after_loop {
            for rb in self.reachable_bounded(after, 24) {
                for s in &self.blocks[rb].stmts {
                    if count_stmt_var_refs(self.arena, s, idx_var) > 0 {
                        return None;
                    }
                    if let Some(ref lv) = len_var_opt
                        && count_stmt_var_refs(self.arena, s, lv) > 0
                    {
                        return None;
                    }
                }
            }
        }

        // Case A: First statement is `T elem = arr[idx];` and `idx` is unused elsewhere in loop
        if let Some(Stmt::Assign { dst_name, ty, val }) = self.blocks[body_bid].stmts.first()
            && let Expr::ArrayGet { arr, idx } = self.arena.get(*val)
            && self.arena.render_expr(*arr) == arr_expr
            && self.arena.render_expr(*idx) == idx_var
        {
            for &lb in loop_body {
                let stmts = &self.blocks[lb].stmts;
                let start = if lb == body_bid { 1 } else { 0 };
                let end = if lb == latch_bid {
                    stmts.len().saturating_sub(1)
                } else {
                    stmts.len()
                };
                for s in &stmts[start..end] {
                    if count_stmt_var_refs(self.arena, s, idx_var) > 0 {
                        return None;
                    }
                }
            }
            let item_ty = ty
                .clone()
                .or_else(|| self.array_elem_types.get(&arr_expr).cloned())
                .unwrap_or_else(|| "Object".into());
            return Some(ArrayForEachPlan {
                idx_var: idx_var.to_string(),
                len_var: len_var_opt,
                item_ty,
                item_var: dst_name.clone(),
                arr_expr,
                body_bid,
                skip_first_stmt: true,
                inline_replace: None,
            });
        }

        // Case B: Expression inlining fused `arr[idx]` directly into a single-use statement
        // inside `body_bid` (e.g., `Helper.consume(strArr[i2]);`).
        let mut total_idx_uses = 0usize;
        for &lb in loop_body {
            let stmts = &self.blocks[lb].stmts;
            let end = if lb == latch_bid {
                stmts.len().saturating_sub(1)
            } else {
                stmts.len()
            };
            for s in &stmts[..end] {
                total_idx_uses += count_stmt_var_refs(self.arena, s, idx_var);
            }
        }
        if total_idx_uses != 1 {
            return None;
        }
        let body_end = if body_bid == latch_bid {
            self.blocks[body_bid].stmts.len().saturating_sub(1)
        } else {
            self.blocks[body_bid].stmts.len()
        };
        let has_matching_aget = self.blocks[body_bid].stmts[..body_end]
            .iter()
            .any(|s| stmt_contains_array_get(self.arena, s, &arr_expr, idx_var));
        if !has_matching_aget {
            return None;
        }
        let item_ty = self
            .array_elem_types
            .get(&arr_expr)
            .cloned()
            .unwrap_or_else(|| "Object".into());
        let base = suggested_var_base(generic_raw_base(&item_ty));
        let mut cand = if base == "v" { "elem".to_string() } else { base };
        if self.declared_vars.contains(&cand) || cand == idx_var || cand == arr_expr {
            let mut n = 2usize;
            while self.declared_vars.contains(&format!("{cand}{n}")) {
                n += 1;
            }
            cand = format!("{cand}{n}");
        }
        Some(ArrayForEachPlan {
            idx_var: idx_var.to_string(),
            len_var: len_var_opt,
            item_ty,
            item_var: cand,
            arr_expr: arr_expr.clone(),
            body_bid,
            skip_first_stmt: false,
            inline_replace: Some(format!("{arr_expr}[{idx_var}]")),
        })
    }

    pub(super) fn infer_expr_generic_type(&self, expr: ExprId) -> Option<String> {
        match self.arena.get(expr) {
            Expr::Reg { name } => self.generic_var_types.get(name).cloned(),
            Expr::FieldGet { receiver, name, .. } => {
                if let Some(r) = receiver
                    && self.arena.render_expr(*r) == "this"
                    && let Some(g) = self.generic_var_types.get(&format!("this.{name}"))
                {
                    return Some(g.clone());
                }
                self.generic_var_types.get(name).cloned()
            }
            Expr::Call {
                receiver: Some(r),
                name,
                args,
                ..
            } if args.is_empty() => {
                let recv_gen = self.infer_expr_generic_type(*r)?;
                let (k, v) = extract_two_generic_args(&recv_gen)?;
                match name.as_str() {
                    "values" => Some(format!("Collection<{v}>")),
                    "keySet" => Some(format!("Set<{k}>")),
                    "entrySet" => Some(format!("Set<Map.Entry<{k}, {v}>>")),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    pub(super) fn infer_iterable_element_type(&self, iterable_expr: &str) -> Option<String> {
        let trimmed = iterable_expr.trim();
        if let Some(base) = trimmed.strip_suffix(".values()") {
            let g = self.generic_var_types.get(base.trim())?;
            let (_, v) = extract_two_generic_args(g)?;
            return Some(v);
        }
        if let Some(base) = trimmed.strip_suffix(".keySet()") {
            let g = self.generic_var_types.get(base.trim())?;
            let (k, _) = extract_two_generic_args(g)?;
            return Some(k);
        }
        if let Some(base) = trimmed.strip_suffix(".entrySet()") {
            let g = self.generic_var_types.get(base.trim())?;
            let (k, v) = extract_two_generic_args(g)?;
            return Some(format!("Map.Entry<{k}, {v}>"));
        }
        let g = self.generic_var_types.get(trimmed)?;
        extract_single_generic_arg(g)
    }

    pub(super) fn resolve_empty_trampoline(
        &self,
        mut bid: usize,
        stop_bid: Option<usize>,
        loop_header: Option<usize>,
        loop_exit: Option<usize>,
    ) -> usize {
        for _ in 0..4 {
            if Some(bid) == stop_bid
                || Some(bid) == loop_header
                || Some(bid) == loop_exit
                || self.is_outer_loop_target(bid)
            {
                break;
            }
            let blk = &self.blocks[bid];
            if !blk.stmts.is_empty() || !self.cfg.blocks[bid].exception_succs.is_empty() {
                break;
            }
            let next = match blk.terminator {
                Terminator::Goto(pc) => self.pc_to_block.get(&pc).copied(),
                Terminator::Fallthrough => self.cfg.blocks[bid].succs.first().copied(),
                _ => None,
            };
            match next {
                Some(n)
                    if n != bid
                        && (!self.dom.back_edges.contains(&(bid, n))
                            || self.is_outer_loop_target(n)) =>
                {
                    bid = n
                }
                _ => break,
            }
        }
        bid
    }

    pub(super) fn detect_short_circuit_and(
        &self,
        second_bid: usize,
        merge: Option<usize>,
    ) -> Option<(String, usize)> {
        if self.visited.contains(&second_bid)
            || !self.blocks[second_bid].stmts.is_empty()
            || self.cfg.blocks[second_bid].preds.len() != 1
        {
            return None;
        }
        let Terminator::CondBranch {
            lhs,
            rhs,
            op,
            neg_op,
            is_null_cmp,
            is_bool_cmp,
            target_pc,
        } = &self.blocks[second_bid].terminator
        else {
            return None;
        };
        let raw_tb = self.pc_to_block.get(target_pc).copied();
        let raw_ft = self.cfg.blocks[second_bid]
            .succs
            .iter()
            .copied()
            .find(|&s| Some(s) != raw_tb);
        let cur_exit = self.loop_exit_stack.last().copied().flatten();
        let target_bid = raw_tb.map(|b| self.resolve_empty_trampoline(b, merge, None, cur_exit));
        let fallthrough_bid =
            raw_ft.map(|b| self.resolve_empty_trampoline(b, merge, None, cur_exit));
        let resolved_merge =
            merge.map(|m| self.resolve_empty_trampoline(m, None, None, cur_exit));
        if target_bid == resolved_merge
            && let Some(body) = fallthrough_bid
        {
            let c = self
                .arena
                .render_condition(*lhs, *rhs, neg_op, *is_null_cmp, *is_bool_cmp);
            return Some((c, body));
        }
        if fallthrough_bid == resolved_merge
            && let Some(body) = target_bid
        {
            let c = self
                .arena
                .render_condition(*lhs, *rhs, op, *is_null_cmp, *is_bool_cmp);
            return Some((c, body));
        }
        None
    }

    /// Matches both `if (a || b) { then_bid }` (no else) AND `if (a || b) { then_bid } else { else_bid }`
    /// returning `(cond_str, else_start_opt, merge_opt)`. Unwraps empty `goto` trampoline blocks
    /// emitted by D8/R8 for nullable checks (`if-nez v0, :L1; goto :L_shared`).
    pub(super) fn detect_short_circuit_or_chain(
        &self,
        second_bid: usize,
        then_bid: usize,
        stop_bid: Option<usize>,
    ) -> Option<(String, Option<usize>, Option<usize>)> {
        if self.visited.contains(&second_bid)
            || !self.blocks[second_bid].stmts.is_empty()
            || self.cfg.blocks[second_bid].preds.len() != 1
        {
            return None;
        }
        let Terminator::CondBranch {
            lhs,
            rhs,
            op,
            neg_op,
            is_null_cmp,
            is_bool_cmp,
            target_pc,
        } = &self.blocks[second_bid].terminator
        else {
            return None;
        };
        let raw_tb = self.pc_to_block.get(target_pc).copied();
        let raw_ft = self.cfg.blocks[second_bid]
            .succs
            .iter()
            .copied()
            .find(|&s| Some(s) != raw_tb);
        let cur_exit = self.loop_exit_stack.last().copied().flatten();
        let target_bid =
            raw_tb.map(|b| self.resolve_empty_trampoline(b, stop_bid, None, cur_exit));
        let fallthrough_bid =
            raw_ft.map(|b| self.resolve_empty_trampoline(b, stop_bid, None, cur_exit));
        let resolved_then = self.resolve_empty_trampoline(then_bid, stop_bid, None, cur_exit);
        if target_bid == Some(resolved_then) && fallthrough_bid.is_some() {
            let merge = self.find_merge_point(Some(resolved_then), fallthrough_bid, stop_bid);
            let c = self
                .arena
                .render_condition(*lhs, *rhs, op, *is_null_cmp, *is_bool_cmp);
            return Some((c, fallthrough_bid, merge));
        }
        if fallthrough_bid == Some(resolved_then) && target_bid.is_some() {
            let merge = self.find_merge_point(Some(resolved_then), target_bid, stop_bid);
            let c = self
                .arena
                .render_condition(*lhs, *rhs, neg_op, *is_null_cmp, *is_bool_cmp);
            return Some((c, target_bid, merge));
        }
        None
    }

    pub(super) fn detect_ternary_assign(
        &self,
        then_bid: usize,
        else_bid: usize,
        merge: usize,
    ) -> Option<(String, Option<String>, ExprId, ExprId)> {
        if self.blocks[then_bid].stmts.len() != 1 || self.blocks[else_bid].stmts.len() != 1 {
            return None;
        }
        let then_next = match self.blocks[then_bid].terminator {
            Terminator::Fallthrough => self.cfg.blocks[then_bid].succs.first().copied(),
            Terminator::Goto(pc) => self.pc_to_block.get(&pc).copied(),
            _ => None,
        };
        let else_next = match self.blocks[else_bid].terminator {
            Terminator::Fallthrough => self.cfg.blocks[else_bid].succs.first().copied(),
            Terminator::Goto(pc) => self.pc_to_block.get(&pc).copied(),
            _ => None,
        };
        if then_next != Some(merge) || else_next != Some(merge) {
            return None;
        }
        let (
            Stmt::Assign {
                dst_name: d1,
                ty: t1,
                val: v1,
            },
            Stmt::Assign {
                dst_name: d2,
                ty: t2,
                val: v2,
            },
        ) = (
            &self.blocks[then_bid].stmts[0],
            &self.blocks[else_bid].stmts[0],
        )
        else {
            return None;
        };
        if d1 != d2 || !self.arena.is_pure(*v1) || !self.arena.is_pure(*v2) {
            return None;
        }
        Some((d1.clone(), t1.clone().or_else(|| t2.clone()), *v1, *v2))
    }

    /// Detects standard javac/kotlinc two-stage String `switch`:
    /// Stage 1: `int idx = -1; switch (s.hashCode()) { case H: if (s.equals("a")) idx = 0; break; ... }`
    /// Stage 2: `switch (idx) { case 0: bodyA; break; ... default: def; }` (or 1..=2 case `if (idx == 0)`)
    pub(super) fn detect_two_stage_string_switch(
        &self,
        expr: ExprId,
        cases: &[(i32, u32)],
        bid: usize,
        stop_bid: Option<usize>,
    ) -> Option<StringSwitchMatch> {
        let Expr::Call {
            receiver: Some(str_recv),
            name,
            args,
            ..
        } = self.arena.get(expr)
        else {
            return None;
        };
        if name != "hashCode" || !args.is_empty() || cases.is_empty() {
            return None;
        }
        let str_var = self.arena.render_expr(*str_recv);
        let default1_bid = self.cfg.blocks[bid].succs.iter().copied().find(|s| {
            !cases
                .iter()
                .any(|(_, pc)| self.pc_to_block.get(pc) == Some(s))
        });
        let cur_exit = self.loop_exit_stack.last().copied().flatten();
        let mid_bid = self
            .find_switch_merge(bid, cases, default1_bid, stop_bid)
            .or(default1_bid)
            .map(|b| self.resolve_empty_trampoline(b, stop_bid, None, cur_exit))?;
        if mid_bid == bid || !self.blocks[mid_bid].stmts.is_empty() {
            return None;
        }

        // Parse stage-2 dispatch on `idx_var`: either `switch (idx_var)` or `if (idx_var == 0)` / `if (idx_var != 0)`
        let (idx_var, idx_to_body, default2_bid, post_switch) = match &self.blocks[mid_bid].terminator
        {
            Terminator::Switch {
                expr: idx_expr,
                cases: s2_cases,
            } => {
                let Expr::Reg { name: iv } = self.arena.get(*idx_expr) else {
                    return None;
                };
                let def2 = self.cfg.blocks[mid_bid].succs.iter().copied().find(|s| {
                    !s2_cases
                        .iter()
                        .any(|(_, pc)| self.pc_to_block.get(pc) == Some(s))
                });
                let post = self.find_switch_merge(mid_bid, s2_cases, def2, stop_bid);
                let mut map: HashMap<i32, usize> = HashMap::new();
                for &(k, pc) in s2_cases {
                    if let Some(&tb) = self.pc_to_block.get(&pc) {
                        map.insert(k, tb);
                    }
                }
                (iv.clone(), map, def2, post)
            }
            Terminator::CondBranch { .. } => {
                let (iv, k, eq_b, ne_b) = self.extract_int_eq_branch(mid_bid)?;
                let mut map = HashMap::new();
                map.insert(k, eq_b);
                let post = self.find_merge_point_for_branch(mid_bid, Some(eq_b), Some(ne_b), stop_bid);
                (iv, map, Some(ne_b), post)
            }
            _ => return None,
        };
        if idx_to_body.is_empty() {
            return None;
        }

        // Walk each stage-1 hash-case chain: `if (str_var.equals("lit")) { idx_var = K; goto mid_bid; }`
        let mut consumed = vec![mid_bid];
        if let Some(d1) = default1_bid
            && d1 != mid_bid
            && self.blocks[d1].stmts.is_empty()
        {
            consumed.push(d1);
        }
        let mut lifted_cases: Vec<(String, usize)> = Vec::new();
        let mut unique_targets: Vec<usize> = cases
            .iter()
            .filter_map(|(_, pc)| self.pc_to_block.get(pc).copied())
            .collect();
        unique_targets.sort_unstable();
        unique_targets.dedup();

        for start_chk in unique_targets {
            if start_chk == mid_bid {
                continue;
            }
            let mut cur_chk = start_chk;
            let mut chain_steps = 0usize;
            loop {
                chain_steps += 1;
                if chain_steps > 6 || !self.blocks[cur_chk].stmts.is_empty() {
                    return None;
                }
                let Terminator::CondBranch {
                    lhs,
                    rhs: None,
                    op,
                    is_bool_cmp: true,
                    target_pc: branch_pc,
                    ..
                } = &self.blocks[cur_chk].terminator
                else {
                    return None;
                };
                let Expr::Call {
                    receiver: Some(eq_recv),
                    name: eq_name,
                    args: eq_args,
                    ..
                } = self.arena.get(*lhs)
                else {
                    return None;
                };
                if eq_name != "equals" || eq_args.len() != 1 {
                    return None;
                }
                // Match BOTH `str.equals("lit")` AND `"lit".equals(str)`!
                let lit = if self.arena.render_expr(*eq_recv) == str_var
                    && let Expr::StrLit(s) = self.arena.get(eq_args[0])
                {
                    s.clone()
                } else if self.arena.render_expr(eq_args[0]) == str_var
                    && let Expr::StrLit(s) = self.arena.get(*eq_recv)
                {
                    s.clone()
                } else {
                    return None;
                };

                let br_bid = self.pc_to_block.get(branch_pc).copied()?;
                let ft_bid = self.cfg.blocks[cur_chk]
                    .succs
                    .iter()
                    .copied()
                    .find(|&s| s != br_bid)?;
                let (eq_arm, ne_arm) = if *op == "!=" {
                    (br_bid, ft_bid)
                } else {
                    (ft_bid, br_bid)
                };
                let eq_arm = self.resolve_empty_trampoline(eq_arm, stop_bid, None, cur_exit);
                let ne_arm = self.resolve_empty_trampoline(ne_arm, stop_bid, None, cur_exit);

                // `eq_arm` must be a single `idx_var = K` assignment jumping to `mid_bid`
                if self.blocks[eq_arm].stmts.len() != 1 {
                    return None;
                }
                let Stmt::Assign { dst_name, val, .. } = &self.blocks[eq_arm].stmts[0] else {
                    return None;
                };
                if dst_name != &idx_var {
                    return None;
                }
                let idx_key = match self.arena.get(*val) {
                    Expr::IntLit {
                        value,
                        res_comment: None,
                    } => *value as i32,
                    Expr::BoolLit(b) => i32::from(*b),
                    _ => return None,
                };
                let eq_next = match self.blocks[eq_arm].terminator {
                    Terminator::Goto(pc) => self.pc_to_block.get(&pc).copied(),
                    Terminator::Fallthrough => self.cfg.blocks[eq_arm].succs.first().copied(),
                    _ => None,
                }
                .map(|b| self.resolve_empty_trampoline(b, stop_bid, None, cur_exit))?;
                if eq_next != mid_bid {
                    return None;
                }
                let body_bid = idx_to_body.get(&idx_key).copied()?;
                consumed.push(cur_chk);
                consumed.push(eq_arm);
                lifted_cases.push((lit, body_bid));

                if ne_arm == mid_bid {
                    break;
                }
                cur_chk = ne_arm;
            }
        }

        if lifted_cases.is_empty() {
            return None;
        }
        Some(StringSwitchMatch {
            str_var,
            cases: lifted_cases,
            consumed_blocks: consumed,
            dead_idx_var: Some(idx_var),
            default_bid: default2_bid,
            post_switch,
        })
    }

    pub(super) fn detect_string_switch(
        &self,
        expr: ExprId,
        cases: &[(i32, u32)],
        bid: usize,
        stop_bid: Option<usize>,
    ) -> Option<StringSwitchMatch> {
        let Expr::Call {
            receiver: Some(str_recv),
            name,
            args,
            ..
        } = self.arena.get(expr)
        else {
            return None;
        };
        if name != "hashCode" || !args.is_empty() || cases.is_empty() {
            return None;
        }
        let str_var = self.arena.render_expr(*str_recv);
        let default_bid = self.cfg.blocks[bid].succs.iter().copied().find(|s| {
            !cases
                .iter()
                .any(|(_, pc)| self.pc_to_block.get(pc) == Some(s))
        });

        let mut str_cases = Vec::new();
        let mut consumed = Vec::new();
        for &(_, target_pc) in cases {
            let check_bid = self.pc_to_block.get(&target_pc).copied()?;
            if !self.blocks[check_bid].stmts.is_empty() {
                return None;
            }
            let Terminator::CondBranch {
                lhs,
                rhs: None,
                op,
                is_bool_cmp: true,
                target_pc: branch_pc,
                ..
            } = &self.blocks[check_bid].terminator
            else {
                return None;
            };
            let Expr::Call {
                receiver: Some(eq_recv),
                name: eq_name,
                args: eq_args,
                ..
            } = self.arena.get(*lhs)
            else {
                return None;
            };
            if eq_name != "equals" || eq_args.len() != 1 {
                return None;
            }
            let lit = if self.arena.render_expr(*eq_recv) == str_var
                && let Expr::StrLit(s) = self.arena.get(eq_args[0])
            {
                s.clone()
            } else if self.arena.render_expr(eq_args[0]) == str_var
                && let Expr::StrLit(s) = self.arena.get(*eq_recv)
            {
                s.clone()
            } else {
                return None;
            };
            let br_bid = self.pc_to_block.get(branch_pc).copied()?;
            let ft_bid = self.cfg.blocks[check_bid]
                .succs
                .iter()
                .copied()
                .find(|&s| s != br_bid)?;
            let body_bid = if *op == "!=" { br_bid } else { ft_bid };
            consumed.push(check_bid);
            str_cases.push((lit, body_bid));
        }
        if str_cases.is_empty() {
            return None;
        }
        let post_switch = self.find_switch_merge(bid, cases, default_bid, stop_bid);
        Some(StringSwitchMatch {
            str_var,
            cases: str_cases,
            consumed_blocks: consumed,
            dead_idx_var: None,
            default_bid,
            post_switch,
        })
    }

    /// Formats long `StringConcat` chains across cleanly indented `+` lines instead of 1000-char lines.
    pub(super) fn render_expr_multiline(&self, id: ExprId, indent: usize) -> String {
        if let Expr::StringConcat(parts) = self.arena.get(id)
            && parts.len() > 3
        {
            let cont_indent = "    ".repeat(indent + 2);
            let mut buf = String::new();
            for (idx, &p) in parts.iter().enumerate() {
                if idx > 0 {
                    buf.push('\n');
                    buf.push_str(&cont_indent);
                    buf.push_str("+ ");
                }
                buf.push_str(&self.arena.render_expr_prec(p, 11));
            }
            return buf;
        }
        self.arena.render_expr(id)
    }

    pub(super) fn extract_catch_var_name(&self, handler_bid: usize) -> Option<String> {
        for stmt in &self.blocks[handler_bid].stmts {
            if let Stmt::CatchBind { dst_name, .. } = stmt {
                return Some(dst_name.clone());
            }
        }
        None
    }

    pub(super) fn detect_do_while_latch(
        &self,
        header: usize,
        body: &HashSet<usize>,
    ) -> Option<(usize, String, Option<usize>)> {
        for &(src, dst) in &self.dom.back_edges {
            if dst == header
                && src != header
                && body.contains(&src)
                && let Terminator::CondBranch {
                    lhs,
                    rhs,
                    op,
                    neg_op,
                    is_null_cmp,
                    is_bool_cmp,
                    target_pc,
                } = &self.blocks[src].terminator
            {
                let target_bid = self.pc_to_block.get(target_pc).copied();
                let fallthrough_bid = self.cfg.blocks[src]
                    .succs
                    .iter()
                    .copied()
                    .find(|&s| Some(s) != target_bid);
                if target_bid == Some(header) {
                    let c = self
                        .arena
                        .render_condition(*lhs, *rhs, op, *is_null_cmp, *is_bool_cmp);
                    return Some((src, c, fallthrough_bid));
                } else if fallthrough_bid == Some(header) {
                    let c =
                        self.arena
                            .render_condition(*lhs, *rhs, neg_op, *is_null_cmp, *is_bool_cmp);
                    return Some((src, c, target_bid));
                }
            }
        }
        None
    }


    pub(super) fn push_coroutine_case_label(&mut self, k: i32) {
        if k == 0 {
            self.out.push_str("case 0: // initial entry\n");
            return;
        }
        if k > 0
            && let Some(meta) = self.coroutine_meta
            && let Some(&line) = meta.resume_lines.get((k - 1) as usize)
        {
            if let Some(ref src) = meta.source_file {
                self.out
                    .push_str(&format!("case {k}: // resume point {k} ({src}:{line})\n"));
            } else {
                self.out
                    .push_str(&format!("case {k}: // resume point {k} (line {line})\n"));
            }
            return;
        }
        self.out.push_str(&format!("case {k}: // resume point {k}\n"));
    }

    /// Extracts `(disc_expr_str, key_int, eq_target_bid, ne_target_bid)` from a CondBranch testing
    /// `disc == K` or `disc != K` against a small integer constant `K`.
    pub(super) fn extract_int_eq_branch(&self, bid: usize) -> Option<(String, i32, usize, usize)> {
        let Terminator::CondBranch {
            lhs,
            rhs,
            op,
            is_null_cmp,
            is_bool_cmp,
            target_pc,
            ..
        } = &self.blocks[bid].terminator
        else {
            return None;
        };
        if *is_null_cmp || *is_bool_cmp || !matches!(*op, "==" | "!=") {
            return None;
        }
        let target_bid = self.pc_to_block.get(target_pc).copied()?;
        let fallthrough_bid = self.cfg.blocks[bid]
            .succs
            .iter()
            .copied()
            .find(|&s| s != target_bid)?;

        let (disc_id, key) = match *rhs {
            None => (*lhs, 0i32),
            Some(r) => match (self.arena.get(*lhs), self.arena.get(r)) {
                (
                    _,
                    Expr::IntLit {
                        value,
                        res_comment: None,
                    },
                ) if (0..=128).contains(value) => (*lhs, *value as i32),
                (
                    Expr::IntLit {
                        value,
                        res_comment: None,
                    },
                    _,
                ) if (0..=128).contains(value) => (r, *value as i32),
                _ => return None,
            },
        };
        if !self.arena.is_pure(disc_id) {
            return None;
        }
        let disc_str = self.arena.render_expr(disc_id);
        let (eq_bid, ne_bid) = if *op == "==" {
            (target_bid, fallthrough_bid)
        } else {
            (fallthrough_bid, target_bid)
        };
        Some((disc_str, key, eq_bid, ne_bid))
    }

    /// Detects a Kotlin coroutine `this.label` if-else dispatch pyramid (`if (v != 0) { if (v != 1) ... }`)
    /// and collects all `(state_key, case_bid)` pairs in ascending state order (`0, 1, 2, ...`).
    pub(super) fn detect_coroutine_dispatch_cascade(&self, start_bid: usize) -> Option<CoroutineSwitchMatch> {
        let (disc_expr, first_key, first_eq, mut next_chk) =
            self.extract_int_eq_branch(start_bid)?;
        let mut cases: Vec<(i32, usize)> = vec![(first_key, first_eq)];
        let mut seen_keys: HashSet<i32> = HashSet::from([first_key]);
        let mut check_blocks: Vec<usize> = Vec::new();
        let mut seen_checks: HashSet<usize> = HashSet::from([start_bid]);

        while check_blocks.len() < 32 {
            if self.visited.contains(&next_chk)
                || !seen_checks.insert(next_chk)
                || !self.blocks[next_chk].stmts.is_empty()
                || self.cfg.blocks[next_chk].preds.len() != 1
                || !self.cfg.blocks[next_chk].exception_succs.is_empty()
            {
                break;
            }
            let Some((next_disc, key, eq_bid, ne_bid)) = self.extract_int_eq_branch(next_chk)
            else {
                break;
            };
            if next_disc != disc_expr || !seen_keys.insert(key) {
                break;
            }
            check_blocks.push(next_chk);
            cases.push((key, eq_bid));
            next_chk = ne_bid;
        }

        // Require at least 2 states including state 0 (standard Kotlin coroutine entry)
        if cases.len() < 2 || !seen_keys.contains(&0) {
            return None;
        }
        // Confirm this is a real coroutine dispatch: either >= 3 states or default throws
        let default_throws = matches!(self.blocks[next_chk].terminator, Terminator::Throw);
        if cases.len() < 3 && !default_throws {
            return None;
        }
        cases.sort_by_key(|(k, _)| *k);
        Some(CoroutineSwitchMatch {
            disc_expr,
            check_blocks,
            cases,
            default_bid: Some(next_chk),
        })
    }

}
