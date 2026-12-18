//! Single-block & branch structuring, statement emission, and terminator rendering.

use super::expr_helpers::{ends_with_unconditional_exit, generic_raw_base, strip_trailing_neg1_init};
use super::StructuredEmitter;
use crate::ir::{Expr, Stmt, Terminator};
use std::collections::HashSet;

impl<'a> StructuredEmitter<'a> {
    pub(super) fn emit_single_or_structured(
        &mut self,
        bid: usize,
        stop_bid: Option<usize>,
        loop_header: Option<usize>,
        indent: usize,
    ) -> Option<usize> {
        self.visited.insert(bid);
        self.emit_stmts(bid, indent, false);
        self.emit_hoisted_decls_for(bid, indent);

        match &self.blocks[bid].terminator {
            Terminator::Return | Terminator::Throw => None,
            Terminator::Fallthrough => self.cfg.blocks[bid].succs.first().copied(),
            Terminator::Goto(target_pc) => {
                let target_bid = self.pc_to_block.get(target_pc).copied();
                let current_loop_exit = self.loop_exit_stack.last().copied().flatten();
                if target_bid.is_some() && target_bid == loop_header {
                    if stop_bid != loop_header && stop_bid != current_loop_exit {
                        self.push_indent(indent);
                        self.out.push_str("continue;\n");
                    }
                    None
                } else if current_loop_exit.is_some()
                    && target_bid == current_loop_exit
                    && stop_bid != current_loop_exit
                {
                    self.push_indent(indent);
                    self.out.push_str("break;\n");
                    None
                } else if let Some(tb) = target_bid
                    && self.try_emit_outer_loop_jump(tb, stop_bid, indent)
                {
                    None
                } else {
                    target_bid
                }
            }
            Terminator::CondBranch {
                lhs,
                rhs,
                op,
                neg_op,
                is_null_cmp,
                is_bool_cmp,
                target_pc,
            } => {
                let raw_target_bid = self.pc_to_block.get(target_pc).copied();
                let raw_fallthrough_bid = self.cfg.blocks[bid]
                    .succs
                    .iter()
                    .copied()
                    .find(|&s| Some(s) != raw_target_bid);
                let current_loop_exit = self.loop_exit_stack.last().copied().flatten();
                let target_bid = raw_target_bid.map(|b| {
                    self.resolve_empty_trampoline(b, stop_bid, loop_header, current_loop_exit)
                });
                let fallthrough_bid = raw_fallthrough_bid.map(|b| {
                    self.resolve_empty_trampoline(b, stop_bid, loop_header, current_loop_exit)
                });

                // Kotlin coroutine state machine dispatch pyramid recovery:
                // D8/R8 often lowers `switch (this.label)` with 2..6 states into nested
                // `if (label != 0) { if (label != 1) { ... } else { ... } } else { ... }`.
                // Flatten it back into a readable, ascending `switch (label)` with resume hints!
                if self.is_coroutine_suspend
                    && let Some(csw) = self.detect_coroutine_dispatch_cascade(bid)
                {
                    for cb in &csw.check_blocks {
                        self.visited.insert(*cb);
                    }
                    let case_targets: Vec<(i32, u32)> = csw
                        .cases
                        .iter()
                        .map(|&(k, tb)| (k, self.cfg.blocks[tb].start_pc))
                        .collect();
                    let post_switch =
                        self.find_switch_merge(bid, &case_targets, csw.default_bid, stop_bid);

                    self.push_indent(indent);
                    self.out.push_str("// [Kotlin coroutine state machine]\n");
                    self.push_indent(indent);
                    self.out
                        .push_str(&format!("switch ({}) {{\n", csw.disc_expr));
                    let mut emitted_targets = HashSet::new();
                    for (k, tb) in csw.cases {
                        self.push_indent(indent + 1);
                        self.push_coroutine_case_label(k);
                        if Some(tb) != post_switch && emitted_targets.insert(tb) {
                            let case_start = self.out.len();
                            self.emit_scoped_region(
                                tb,
                                post_switch,
                                loop_header,
                                indent + 2,
                                false,
                            );
                            if !self.block_ends_with_exit(tb)
                                && !ends_with_unconditional_exit(&self.out[case_start..])
                            {
                                self.push_indent(indent + 2);
                                self.out.push_str("break;\n");
                            }
                        }
                    }
                    if let Some(def) = csw.default_bid
                        && Some(def) != post_switch
                        && !self.visited.contains(&def)
                    {
                        self.push_indent(indent + 1);
                        self.out.push_str("default:\n");
                        self.emit_scoped_region(def, post_switch, loop_header, indent + 2, false);
                    }
                    self.push_indent(indent);
                    self.out.push_str("}\n");
                    return post_switch;
                }

                let cond_expr =
                    self.arena
                        .render_condition(*lhs, *rhs, op, *is_null_cmp, *is_bool_cmp);
                let negated_cond_expr =
                    self.arena
                        .render_condition(*lhs, *rhs, neg_op, *is_null_cmp, *is_bool_cmp);

                // Structured early `break;` / `continue;` inside loops!
                if current_loop_exit.is_some()
                    && target_bid == current_loop_exit
                    && fallthrough_bid != current_loop_exit
                    && let Some(ft) = fallthrough_bid
                {
                    self.push_indent(indent);
                    self.out.push_str(&format!("if ({cond_expr}) {{\n"));
                    self.push_indent(indent + 1);
                    self.out.push_str("break;\n");
                    self.push_indent(indent);
                    self.out.push_str("}\n");
                    return Some(ft);
                }
                if loop_header.is_some()
                    && target_bid == loop_header
                    && fallthrough_bid != loop_header
                    && let Some(ft) = fallthrough_bid
                {
                    self.push_indent(indent);
                    self.out.push_str(&format!("if ({cond_expr}) {{\n"));
                    self.push_indent(indent + 1);
                    self.out.push_str("continue;\n");
                    self.push_indent(indent);
                    self.out.push_str("}\n");
                    return Some(ft);
                }
                if let Some(tb) = target_bid
                    && fallthrough_bid != Some(tb)
                    && let Some(ft) = fallthrough_bid
                    && let Some(outer_stmt) = self.resolve_outer_loop_jump(tb, stop_bid)
                {
                    self.push_indent(indent);
                    self.out.push_str(&format!("if ({cond_expr}) {{\n"));
                    self.push_indent(indent + 1);
                    self.out.push_str(&outer_stmt);
                    self.out.push('\n');
                    self.push_indent(indent);
                    self.out.push_str("}\n");
                    return Some(ft);
                }
                if let Some(ft) = fallthrough_bid
                    && target_bid != Some(ft)
                    && let Some(tb) = target_bid
                    && let Some(outer_stmt) = self.resolve_outer_loop_jump(ft, stop_bid)
                {
                    self.push_indent(indent);
                    self.out.push_str(&format!("if ({negated_cond_expr}) {{\n"));
                    self.push_indent(indent + 1);
                    self.out.push_str(&outer_stmt);
                    self.out.push('\n');
                    self.push_indent(indent);
                    self.out.push_str("}\n");
                    return Some(tb);
                }

                let merge = self.find_merge_point_for_branch(bid, fallthrough_bid, target_bid, stop_bid);

                // Short-circuit chained compound boolean `if (a && b && c ...)` / `if (a || b || c ...)` folding
                // (both polarities: target==merge AND fallthrough==merge!)
                if target_bid == merge
                    && let Some(cur_ft) = fallthrough_bid
                    && let Some((second_cond, mut body_bid)) =
                        self.detect_short_circuit_and(cur_ft, merge)
                {
                    self.visited.insert(cur_ft);
                    let mut conds = vec![negated_cond_expr, second_cond];
                    while let Some((next_cond, next_body)) =
                        self.detect_short_circuit_and(body_bid, merge)
                    {
                        self.visited.insert(body_bid);
                        conds.push(next_cond);
                        body_bid = next_body;
                        if conds.len() >= 8 {
                            break;
                        }
                    }
                    self.push_indent(indent);
                    self.out
                        .push_str(&format!("if ({}) {{\n", conds.join(" && ")));
                    self.emit_scoped_region(body_bid, merge, loop_header, indent + 1, false);
                    self.push_indent(indent);
                    self.out.push_str("}\n");
                    return merge;
                }
                if fallthrough_bid == merge
                    && let Some(cur_tb) = target_bid
                    && let Some((second_cond, mut body_bid)) =
                        self.detect_short_circuit_and(cur_tb, merge)
                {
                    self.visited.insert(cur_tb);
                    let mut conds = vec![cond_expr, second_cond];
                    while let Some((next_cond, next_body)) =
                        self.detect_short_circuit_and(body_bid, merge)
                    {
                        self.visited.insert(body_bid);
                        conds.push(next_cond);
                        body_bid = next_body;
                        if conds.len() >= 8 {
                            break;
                        }
                    }
                    self.push_indent(indent);
                    self.out
                        .push_str(&format!("if ({}) {{\n", conds.join(" && ")));
                    self.emit_scoped_region(body_bid, merge, loop_header, indent + 1, false);
                    self.push_indent(indent);
                    self.out.push_str("}\n");
                    return merge;
                }
                // Short-circuit `||` chain in BOTH polarities:
                // 1) `(second_check = fallthrough, shared_then = target, first_cond = cond_expr)`
                // 2) `(second_check = target, shared_then = fallthrough, first_cond = negated_cond_expr)`
                let or_match = if let (Some(ft), Some(tb)) = (fallthrough_bid, target_bid) {
                    if let Some((second_cond, or_else_bid, or_merge)) =
                        self.detect_short_circuit_or_chain(ft, tb, stop_bid)
                    {
                        Some((ft, tb, cond_expr.clone(), second_cond, or_else_bid, or_merge))
                    } else if let Some((second_cond, or_else_bid, or_merge)) =
                        self.detect_short_circuit_or_chain(tb, ft, stop_bid)
                    {
                        Some((
                            tb,
                            ft,
                            negated_cond_expr.clone(),
                            second_cond,
                            or_else_bid,
                            or_merge,
                        ))
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some((
                    first_second,
                    shared_then,
                    first_cond,
                    second_cond,
                    mut or_else_bid,
                    mut or_merge,
                )) = or_match
                {
                    self.visited.insert(first_second);
                    let mut conds = vec![first_cond, second_cond];
                    while let Some(next_cand) = or_else_bid
                        && Some(next_cand) != or_merge
                        && let Some((next_cond, next_else, next_merge)) =
                            self.detect_short_circuit_or_chain(next_cand, shared_then, stop_bid)
                    {
                        self.visited.insert(next_cand);
                        conds.push(next_cond);
                        or_else_bid = next_else;
                        or_merge = next_merge;
                        if conds.len() >= 8 {
                            break;
                        }
                    }
                    let combined_or = conds.join(" || ");
                    // Fold R8/Kotlin boolean flag pattern:
                    // `if (a || b) { flag1 = true; } else { flag1 = false; }` -> `boolean flag1 = a || b;`
                    if let (Some(eb), Some(m)) = (or_else_bid, or_merge)
                        && eb != m
                        && shared_then != m
                        && !self.visited.contains(&shared_then)
                        && !self.visited.contains(&eb)
                        && let Some((dst_name, dst_ty, then_val, else_val)) =
                            self.detect_ternary_assign(shared_then, eb, m)
                    {
                        self.visited.insert(shared_then);
                        self.visited.insert(eb);
                        let tv = self.arena.render_expr(then_val);
                        let ev = self.arena.render_expr(else_val);
                        let rhs = if tv == "true" && ev == "false" {
                            combined_or
                        } else if tv == "false" && ev == "true" {
                            format!("!({combined_or})")
                        } else {
                            format!("({combined_or}) ? {tv} : {ev}")
                        };
                        self.push_indent(indent);
                        if self.declared_vars.insert(dst_name.clone()) {
                            let ty_s = dst_ty.as_deref().unwrap_or("var");
                            self.out.push_str(&format!("{ty_s} {dst_name} = {rhs};\n"));
                        } else {
                            self.out.push_str(&format!("{dst_name} = {rhs};\n"));
                        }
                        return or_merge;
                    }
                    self.push_indent(indent);
                    self.out.push_str(&format!("if ({combined_or}) {{\n"));
                    let then_start = self.out.len();
                    self.emit_scoped_region(shared_then, or_merge, loop_header, indent + 1, false);
                    let then_exits = ends_with_unconditional_exit(&self.out[then_start..]);
                    if let Some(eb) = or_else_bid
                        && Some(eb) != or_merge
                    {
                        if then_exits && !self.visited.contains(&eb) {
                            self.push_indent(indent);
                            self.out.push_str("}\n");
                            self.emit_region(eb, or_merge, loop_header, indent, false);
                        } else {
                            self.emit_else_branch(eb, or_merge, loop_header, indent);
                        }
                    } else {
                        self.push_indent(indent);
                        self.out.push_str("}\n");
                    }
                    return or_merge;
                }

                // Ternary expression `T x = cond ? a : b;` when both single-stmt arms assign the same var
                if let (Some(ft), Some(tb), Some(m)) = (fallthrough_bid, target_bid, merge)
                    && ft != m
                    && tb != m
                    && let Some((dst_name, dst_ty, then_val, else_val)) =
                        self.detect_ternary_assign(ft, tb, m)
                {
                    self.visited.insert(ft);
                    self.visited.insert(tb);
                    self.push_indent(indent);
                    let tv = self.arena.render_expr(then_val);
                    let ev = self.arena.render_expr(else_val);
                    if self.declared_vars.insert(dst_name.clone()) {
                        let ty_s = dst_ty.as_deref().unwrap_or("var");
                        self.out.push_str(&format!(
                            "{ty_s} {dst_name} = ({negated_cond_expr}) ? {tv} : {ev};\n"
                        ));
                    } else {
                        self.out.push_str(&format!(
                            "{dst_name} = ({negated_cond_expr}) ? {tv} : {ev};\n"
                        ));
                    }
                    return merge;
                }

                if target_bid == merge && fallthrough_bid.is_some() {
                    self.push_indent(indent);
                    self.out.push_str(&format!("if ({negated_cond_expr}) {{\n"));
                    if let Some(ft) = fallthrough_bid {
                        self.emit_scoped_region(ft, merge, loop_header, indent + 1, false);
                    }
                    self.push_indent(indent);
                    self.out.push_str("}\n");
                    merge
                } else if fallthrough_bid == merge && target_bid.is_some() {
                    self.push_indent(indent);
                    self.out.push_str(&format!("if ({cond_expr}) {{\n"));
                    if let Some(tb) = target_bid {
                        self.emit_scoped_region(tb, merge, loop_header, indent + 1, false);
                    }
                    self.push_indent(indent);
                    self.out.push_str("}\n");
                    merge
                } else {
                    // JADX `ReturnVisitor` boolean return folding:
                    // `if (cond) { return true; } else { return false; }` -> `return cond;`
                    if let (Some(ft), Some(tb)) = (fallthrough_bid, target_bid)
                        && !self.visited.contains(&ft)
                        && !self.visited.contains(&tb)
                        && let (Some(ft_bool), Some(tb_bool)) =
                            (self.single_bool_return(ft), self.single_bool_return(tb))
                        && ft_bool != tb_bool
                    {
                        self.visited.insert(ft);
                        self.visited.insert(tb);
                        self.push_indent(indent);
                        if ft_bool {
                            self.out.push_str(&format!("return {negated_cond_expr};\n"));
                        } else {
                            self.out.push_str(&format!("return {cond_expr};\n"));
                        }
                        return None;
                    }

                    // JADX `IfRegionVisitor` / `ReturnVisitor` early-return guard flattening:
                    // When the `then` branch terminates (`return`/`throw`) and `else` continues,
                    // emit `if (cond) { return ...; }` followed by the remaining body un-indented!
                    if let (Some(ft), Some(tb)) = (fallthrough_bid, target_bid)
                        && !self.visited.contains(&ft)
                        && !self.visited.contains(&tb)
                    {
                        let ft_exits = self.block_exits_directly(ft);
                        let tb_exits = self.block_exits_directly(tb);
                        if ft_exits && !tb_exits {
                            self.push_indent(indent);
                            self.out.push_str(&format!("if ({negated_cond_expr}) {{\n"));
                            self.emit_scoped_region(ft, merge, loop_header, indent + 1, false);
                            self.push_indent(indent);
                            self.out.push_str("}\n");
                            return Some(tb);
                        }
                        if tb_exits && !ft_exits {
                            self.push_indent(indent);
                            self.out.push_str(&format!("if ({cond_expr}) {{\n"));
                            self.emit_scoped_region(tb, merge, loop_header, indent + 1, false);
                            self.push_indent(indent);
                            self.out.push_str("}\n");
                            return Some(ft);
                        }
                    }

                    // Full if / else or `else if` chain — automatically strips empty `else {}`,
                    // inverts empty `if {} else { ... }` into clean `if (cond) { ... }`, and
                    // flattens multi-block early-returning `if { ... return; } else { ... }`!
                    let if_start = self.out.len();
                    self.push_indent(indent);
                    self.out.push_str(&format!("if ({negated_cond_expr}) {{\n"));
                    let then_body_start = self.out.len();
                    if let Some(ft) = fallthrough_bid {
                        self.emit_scoped_region(ft, merge, loop_header, indent + 1, false);
                    }
                    let then_slice = &self.out[then_body_start..];
                    let then_empty = then_slice.trim().is_empty();
                    let then_exits = !then_empty && ends_with_unconditional_exit(then_slice);
                    if then_empty {
                        self.out.truncate(if_start);
                        if let Some(tb) = target_bid {
                            let inv_start = self.out.len();
                            self.push_indent(indent);
                            self.out.push_str(&format!("if ({cond_expr}) {{\n"));
                            let inv_body_start = self.out.len();
                            self.emit_scoped_region(tb, merge, loop_header, indent + 1, false);
                            if self.out[inv_body_start..].trim().is_empty() {
                                self.out.truncate(inv_start);
                            } else {
                                self.push_indent(indent);
                                self.out.push_str("}\n");
                            }
                        }
                    } else if let Some(tb) = target_bid {
                        if then_exits && Some(tb) != merge && !self.visited.contains(&tb) {
                            self.push_indent(indent);
                            self.out.push_str("}\n");
                            self.emit_region(tb, merge, loop_header, indent, false);
                        } else {
                            self.emit_else_branch(tb, merge, loop_header, indent);
                        }
                    } else {
                        self.push_indent(indent);
                        self.out.push_str("}\n");
                    }
                    merge
                }
            }
            Terminator::Switch { expr, cases } => {
                // Detect single-stage OR standard two-stage javac/kotlinc `switch (str.hashCode())`
                // + `str.equals("...")` -> clean `switch (str)`!
                if let Some(sw) = self
                    .detect_two_stage_string_switch(*expr, cases, bid, stop_bid)
                    .or_else(|| self.detect_string_switch(*expr, cases, bid, stop_bid))
                {
                    if let Some(ref idx_var) = sw.dead_idx_var {
                        strip_trailing_neg1_init(&mut self.out, idx_var);
                    }
                    for cb in sw.consumed_blocks {
                        self.visited.insert(cb);
                    }
                    self.push_indent(indent);
                    self.out.push_str(&format!("switch ({}) {{\n", sw.str_var));
                    // Group string literals sharing the same target body block
                    let mut grouped_str: Vec<(Vec<String>, usize)> = Vec::new();
                    for (lit, body_bid) in sw.cases {
                        if let Some(entry) = grouped_str.iter_mut().find(|(_, b)| *b == body_bid) {
                            if !entry.0.contains(&lit) {
                                entry.0.push(lit);
                            }
                        } else {
                            grouped_str.push((vec![lit], body_bid));
                        }
                    }
                    let mut emitted = HashSet::new();
                    for (lits, body_bid) in grouped_str {
                        for lit in lits {
                            self.push_indent(indent + 1);
                            self.out.push_str(&format!("case {lit:?}:\n"));
                        }
                        if Some(body_bid) != sw.post_switch && emitted.insert(body_bid) {
                            let case_start = self.out.len();
                            self.emit_scoped_region(
                                body_bid,
                                sw.post_switch,
                                loop_header,
                                indent + 2,
                                false,
                            );
                            if !self.block_ends_with_exit(body_bid)
                                && !ends_with_unconditional_exit(&self.out[case_start..])
                            {
                                self.push_indent(indent + 2);
                                self.out.push_str("break;\n");
                            }
                        }
                    }
                    if let Some(def) = sw.default_bid
                        && Some(def) != sw.post_switch
                        && !self.visited.contains(&def)
                    {
                        self.push_indent(indent + 1);
                        self.out.push_str("default:\n");
                        self.emit_scoped_region(def, sw.post_switch, loop_header, indent + 2, false);
                    }
                    self.push_indent(indent);
                    self.out.push_str("}\n");
                    return sw.post_switch;
                }

                let expr_str = self.arena.render_expr(*expr);
                let default_bid = self.cfg.blocks[bid].succs.iter().copied().find(|s| {
                    !cases
                        .iter()
                        .any(|(_, pc)| self.pc_to_block.get(pc) == Some(s))
                });
                let post_switch = self.find_switch_merge(bid, cases, default_bid, stop_bid);

                // Group case keys that jump to the exact same target block (`case 1: case 2:`).
                let mut grouped: Vec<(Vec<i32>, Option<usize>)> = Vec::new();
                for &(key, target_pc) in cases {
                    let tb = self.pc_to_block.get(&target_pc).copied();
                    if let Some(last) = grouped.iter_mut().find(|(_, t)| *t == tb) {
                        last.0.push(key);
                    } else {
                        grouped.push((vec![key], tb));
                    }
                }

                let is_coroutine_switch = self.is_coroutine_suspend
                    && (expr_str.ends_with(".label") || expr_str == "label" || expr_str == "v0");
                if is_coroutine_switch {
                    self.push_indent(indent);
                    self.out.push_str("// [Kotlin coroutine state machine]\n");
                }
                self.push_indent(indent);
                self.out.push_str(&format!("switch ({expr_str}) {{\n"));
                let mut emitted_targets = HashSet::new();
                for (keys, tb_opt) in grouped {
                    for k in keys {
                        self.push_indent(indent + 1);
                        if is_coroutine_switch {
                            self.push_coroutine_case_label(k);
                        } else {
                            self.out.push_str(&format!("case {k}:\n"));
                        }
                    }
                    if let Some(tb) = tb_opt
                        && Some(tb) != post_switch
                        && emitted_targets.insert(tb)
                    {
                        let case_start = self.out.len();
                        self.emit_scoped_region(tb, post_switch, loop_header, indent + 2, false);
                        if !self.block_ends_with_exit(tb)
                            && !ends_with_unconditional_exit(&self.out[case_start..])
                        {
                            self.push_indent(indent + 2);
                            self.out.push_str("break;\n");
                        }
                    }
                }
                if let Some(def) = default_bid
                    && Some(def) != post_switch
                    && !self.visited.contains(&def)
                {
                    self.push_indent(indent + 1);
                    self.out.push_str("default:\n");
                    self.emit_scoped_region(def, post_switch, loop_header, indent + 2, false);
                }
                self.push_indent(indent);
                self.out.push_str("}\n");
                post_switch
            }
        }
    }

    /// Flattens `} else { if (cond) { ... } }` into clean `} else if (cond) { ... }` chains.
    pub(super) fn emit_else_branch(
        &mut self,
        else_bid: usize,
        merge: Option<usize>,
        loop_header: Option<usize>,
        indent: usize,
    ) {
        if !self.visited.contains(&else_bid)
            && self.blocks[else_bid].stmts.is_empty()
            && self.cfg.blocks[else_bid].exception_succs.is_empty()
            && let Terminator::CondBranch {
                lhs,
                rhs,
                op,
                neg_op,
                is_null_cmp,
                is_bool_cmp,
                target_pc,
            } = &self.blocks[else_bid].terminator
        {
            let raw_tb = self.pc_to_block.get(target_pc).copied();
            let raw_ft = self.cfg.blocks[else_bid]
                .succs
                .iter()
                .copied()
                .find(|&s| Some(s) != raw_tb);
            let cur_exit = self.loop_exit_stack.last().copied().flatten();
            let target_bid =
                raw_tb.map(|b| self.resolve_empty_trampoline(b, merge, loop_header, cur_exit));
            let fallthrough_bid =
                raw_ft.map(|b| self.resolve_empty_trampoline(b, merge, loop_header, cur_exit));
            let inner_merge =
                self.find_merge_point_for_branch(else_bid, fallthrough_bid, target_bid, merge);
            if inner_merge == merge {
                self.visited.insert(else_bid);
                let cond_expr =
                    self.arena
                        .render_condition(*lhs, *rhs, op, *is_null_cmp, *is_bool_cmp);
                let neg_expr =
                    self.arena
                        .render_condition(*lhs, *rhs, neg_op, *is_null_cmp, *is_bool_cmp);

                if target_bid == merge && fallthrough_bid.is_some() {
                    self.push_indent(indent);
                    self.out.push_str(&format!("}} else if ({neg_expr}) {{\n"));
                    if let Some(ft) = fallthrough_bid {
                        self.emit_scoped_region(ft, merge, loop_header, indent + 1, false);
                    }
                    self.push_indent(indent);
                    self.out.push_str("}\n");
                    return;
                } else if fallthrough_bid == merge && target_bid.is_some() {
                    self.push_indent(indent);
                    self.out.push_str(&format!("}} else if ({cond_expr}) {{\n"));
                    if let Some(tb) = target_bid {
                        self.emit_scoped_region(tb, merge, loop_header, indent + 1, false);
                    }
                    self.push_indent(indent);
                    self.out.push_str("}\n");
                    return;
                } else {
                    self.push_indent(indent);
                    self.out.push_str(&format!("}} else if ({neg_expr}) {{\n"));
                    if let Some(ft) = fallthrough_bid {
                        self.emit_scoped_region(ft, merge, loop_header, indent + 1, false);
                    }
                    if let Some(tb) = target_bid {
                        self.emit_else_branch(tb, merge, loop_header, indent);
                    } else {
                        self.push_indent(indent);
                        self.out.push_str("}\n");
                    }
                    return;
                }
            }
        }

        let else_header_start = self.out.len();
        self.push_indent(indent);
        self.out.push_str("} else {\n");
        let else_body_start = self.out.len();
        self.emit_scoped_region(else_bid, merge, loop_header, indent + 1, false);
        if self.out[else_body_start..].trim().is_empty() {
            self.out.truncate(else_header_start);
            self.push_indent(indent);
            self.out.push_str("}\n");
        } else {
            self.push_indent(indent);
            self.out.push_str("}\n");
        }
    }

    pub(super) fn emit_stmts(&mut self, bid: usize, indent: usize, _skip_return: bool) {
        self.emit_stmts_range(bid, 0, self.blocks[bid].stmts.len(), indent);
    }

    pub(super) fn emit_stmts_slice(&mut self, bid: usize, end: usize, indent: usize) {
        let clamped = end.min(self.blocks[bid].stmts.len());
        self.emit_stmts_range(bid, 0, clamped, indent);
    }

    pub(super) fn emit_stmts_from(&mut self, bid: usize, start: usize, indent: usize) {
        let len = self.blocks[bid].stmts.len();
        self.emit_stmts_range(bid, start.min(len), len, indent);
    }

    pub(super) fn emit_stmts_range(&mut self, bid: usize, start: usize, end: usize, indent: usize) {
        for stmt in &self.blocks[bid].stmts[start..end] {
            match stmt {
                Stmt::CatchBind { .. } => {
                    // Already bound cleanly in `catch (ExceptionType varName)` header.
                    continue;
                }
                Stmt::Assign {
                    dst_name, ty, val, ..
                } => {
                    // Track `Iterator it = col.iterator()` for enhanced `for (T item : col)` recovery
                    if let Expr::Call {
                        receiver: Some(r),
                        name,
                        args,
                        ..
                    } = self.arena.get(*val)
                        && name == "iterator"
                        && args.is_empty()
                    {
                        self.iterator_sources
                            .insert(dst_name.clone(), self.arena.render_expr(*r));
                    }
                    // Track `int len = arr.length` for indexed array `for (T elem : arr)` recovery
                    if let Expr::ArrayLen(arr_expr) = self.arena.get(*val) {
                        self.array_len_sources
                            .insert(dst_name.clone(), self.arena.render_expr(*arr_expr));
                    }
                    if let Some(elem) = ty.as_deref().and_then(|t| t.strip_suffix("[]")) {
                        self.array_elem_types
                            .insert(dst_name.clone(), elem.to_string());
                    }
                    let inferred_gen = self.infer_expr_generic_type(*val);
                    if let Some(ref gen_ty) = inferred_gen {
                        self.generic_var_types
                            .insert(dst_name.clone(), gen_ty.clone());
                    }
                    self.push_indent(indent);
                    let rendered = self.render_expr_multiline(*val, indent);
                    if self.declared_vars.insert(dst_name.clone()) {
                        let base_ty = ty.as_deref().unwrap_or("var");
                        let decl_ty = match inferred_gen.as_deref() {
                            Some(g)
                                if !base_ty.contains('<')
                                    && generic_raw_base(g) == base_ty =>
                            {
                                g
                            }
                            _ => base_ty,
                        };
                        self.out
                            .push_str(&format!("{decl_ty} {dst_name} = {rendered};\n"));
                    } else {
                        self.out.push_str(&format!("{dst_name} = {rendered};\n"));
                    }
                }
                Stmt::CompoundAssign { dst_name, op, rhs } => {
                    self.push_indent(indent);
                    self.out.push_str(&format!(
                        "{dst_name} {op}= {};\n",
                        self.arena.render_expr(*rhs)
                    ));
                }
                Stmt::IncDec { dst_name, is_inc } => {
                    self.push_indent(indent);
                    let sym = if *is_inc { "++" } else { "--" };
                    self.out.push_str(&format!("{dst_name}{sym};\n"));
                }
                Stmt::FieldPut {
                    receiver,
                    owner,
                    name,
                    val,
                    ..
                } => {
                    self.push_indent(indent);
                    let lhs = match receiver {
                        Some(r) => format!("{}.{name}", self.arena.render_expr_prec(*r, 15)),
                        None => format!("{owner}.{name}"),
                    };
                    let rhs = self.render_expr_multiline(*val, indent);
                    self.out.push_str(&format!("{lhs} = {rhs};\n"));
                }
                Stmt::ArrayPut { arr, idx, val } => {
                    self.push_indent(indent);
                    self.out.push_str(&format!(
                        "{}[{}] = {};\n",
                        self.arena.render_expr_prec(*arr, 15),
                        self.arena.render_expr(*idx),
                        self.arena.render_expr(*val)
                    ));
                }
                Stmt::Eval(e) => {
                    self.push_indent(indent);
                    let rendered = self.render_expr_multiline(*e, indent);
                    self.out.push_str(&format!("{rendered};\n"));
                }
                Stmt::Return(Some(e)) => {
                    self.push_indent(indent);
                    let rendered = self.render_expr_multiline(*e, indent);
                    self.out.push_str(&format!("return {rendered};\n"));
                }
                Stmt::Return(None) => {
                    self.push_indent(indent);
                    self.out.push_str("return;\n");
                }
                Stmt::Throw(e) => {
                    self.push_indent(indent);
                    self.out
                        .push_str(&format!("throw {};\n", self.arena.render_expr(*e)));
                }
                Stmt::MonitorEnter(e) => {
                    self.push_indent(indent);
                    self.out.push_str(&format!(
                        "// synchronized enter ({})\n",
                        self.arena.render_expr(*e)
                    ));
                }
                Stmt::MonitorExit(e) => {
                    if self.in_sync_depth > 0 {
                        // Already wrapped cleanly in `synchronized (lock) { ... }`
                        continue;
                    }
                    self.push_indent(indent);
                    self.out.push_str(&format!(
                        "// synchronized exit ({})\n",
                        self.arena.render_expr(*e)
                    ));
                }
                Stmt::Comment(c) => {
                    self.push_indent(indent);
                    self.out.push_str(&format!("// {c}\n"));
                }
            }
        }
    }

    pub(super) fn follow_block_terminator(
        &mut self,
        bid: usize,
        stop_bid: Option<usize>,
        loop_header: Option<usize>,
        indent: usize,
    ) -> Option<usize> {
        match &self.blocks[bid].terminator {
            Terminator::Return | Terminator::Throw => None,
            Terminator::Fallthrough => self.cfg.blocks[bid].succs.first().copied(),
            Terminator::Goto(target_pc) => {
                let t = self.pc_to_block.get(target_pc).copied();
                if t == loop_header { None } else { t }
            }
            _ => {
                // Delegate complex terminators on body block
                let saved_stmts_already_emitted = true;
                let _ = saved_stmts_already_emitted;
                self.emit_terminator_only(bid, stop_bid, loop_header, indent)
            }
        }
    }

    pub(super) fn emit_terminator_only(
        &mut self,
        bid: usize,
        stop_bid: Option<usize>,
        loop_header: Option<usize>,
        indent: usize,
    ) -> Option<usize> {
        match &self.blocks[bid].terminator {
            Terminator::CondBranch {
                lhs,
                rhs,
                op,
                neg_op,
                is_null_cmp,
                is_bool_cmp,
                target_pc,
            } => {
                let raw_target_bid = self.pc_to_block.get(target_pc).copied();
                let raw_fallthrough_bid = self.cfg.blocks[bid]
                    .succs
                    .iter()
                    .copied()
                    .find(|&s| Some(s) != raw_target_bid);
                let current_loop_exit = self.loop_exit_stack.last().copied().flatten();
                let target_bid = raw_target_bid.map(|b| {
                    self.resolve_empty_trampoline(b, stop_bid, loop_header, current_loop_exit)
                });
                let fallthrough_bid = raw_fallthrough_bid.map(|b| {
                    self.resolve_empty_trampoline(b, stop_bid, loop_header, current_loop_exit)
                });
                let cond_expr =
                    self.arena
                        .render_condition(*lhs, *rhs, op, *is_null_cmp, *is_bool_cmp);
                let negated_cond_expr =
                    self.arena
                        .render_condition(*lhs, *rhs, neg_op, *is_null_cmp, *is_bool_cmp);
                let merge = self.find_merge_point_for_branch(bid, fallthrough_bid, target_bid, stop_bid);
                if target_bid == merge && fallthrough_bid.is_some() {
                    self.push_indent(indent);
                    self.out.push_str(&format!("if ({negated_cond_expr}) {{\n"));
                    if let Some(ft) = fallthrough_bid {
                        self.emit_scoped_region(ft, merge, loop_header, indent + 1, false);
                    }
                    self.push_indent(indent);
                    self.out.push_str("}\n");
                    merge
                } else if fallthrough_bid == merge && target_bid.is_some() {
                    self.push_indent(indent);
                    self.out.push_str(&format!("if ({cond_expr}) {{\n"));
                    if let Some(tb) = target_bid {
                        self.emit_scoped_region(tb, merge, loop_header, indent + 1, false);
                    }
                    self.push_indent(indent);
                    self.out.push_str("}\n");
                    merge
                } else {
                    self.push_indent(indent);
                    self.out.push_str(&format!("if ({negated_cond_expr}) {{\n"));
                    if let Some(ft) = fallthrough_bid {
                        self.emit_scoped_region(ft, merge, loop_header, indent + 1, false);
                    }
                    if let Some(tb) = target_bid {
                        self.emit_else_branch(tb, merge, loop_header, indent);
                    } else {
                        self.push_indent(indent);
                        self.out.push_str("}\n");
                    }
                    merge
                }
            }
            _ => self.cfg.blocks[bid].succs.first().copied(),
        }
    }

}
