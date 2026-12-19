//! Block-local IR optimization passes for `fe-decompiler-0.2`:
//! - Single-use temporary expression inlining (preserving side-effect evaluation order)
//! - `StringBuilder` / `StringBuffer` chain folding into clean `+` string concatenation
//! - Type-aware `null` / `true` / `false` return-literal coercion
//! - Compound assignments (`+=`, `-=`, ...) and `++` / `--` normalization

use crate::dom::DomInfo;
use crate::ir::{
    Expr, ExprId, IrArena, LiftedBlock, Stmt, Terminator, is_reference_type, suggested_var_base,
    types_compatible,
};
use dex_core::ControlFlowGraph;
use std::collections::{HashMap, HashSet, VecDeque};

pub fn optimize_method_blocks(
    cfg: &mut ControlFlowGraph,
    dom: &DomInfo,
    arena: &mut IrArena,
    blocks: &mut [LiftedBlock],
    return_type: &str,
    param_types: &HashMap<String, String>,
) -> bool {
    // 0. Dominator-safe cross-block constant & `this`/COROUTINE_SUSPENDED alias propagation.
    // D8/R8 routinely hoists shared constants (`0`, `1`, `2`, `null`, short strings, `this`,
    // `COROUTINE_SUSPENDED`) into entry block `B0`; folding them across dominated blocks before
    // local passes enables Kotlin `$default` mask decoding and cleans coroutine state machines.
    if blocks.len() > 1 {
        propagate_cross_block_constants(dom, arena, blocks, param_types);
    }

    // 1. Exact backward CFG liveness analysis (`live_out[b]`) across normal + exception edges!
    // Unlike a naive global read count, this guarantees `live_out[b] == ∅` for leaf `Return`/`Throw`
    // blocks so reused parameter patterns like `p0 = 1; return p0;` inline cleanly into `return true;`.
    let live_out = compute_cfg_live_out(cfg, arena, blocks);

    for (bid, block) in blocks.iter_mut().enumerate() {
        let live_elsewhere = &live_out[bid];

        // Pass 1: propagate tiny immutable constants (`int`/`bool`/`null`/short `String`) across multi-use sites
        propagate_small_constants(arena, block, live_elsewhere);
        // Pass 2: initial inlining so `tmp = "foo"; sb.append(tmp);` folds into `sb.append("foo")`
        inline_single_use_temps(arena, block, live_elsewhere);
        // Pass 3: collapse `new StringBuilder().append(...)...toString()` chains
        fold_string_builders(arena, block);
        // Pass 3b: collapse `T[] a = new T[K]; a[0] = e0; ... a[K-1] = eK;` into `new T[]{e0, ...}`
        fold_array_init_literals(arena, block);
        // Pass 4: second inlining pass after StringBuilder/array collapsing
        inline_single_use_temps(arena, block, live_elsewhere);
        // Pass 5: coerce typed literals (`return 0` -> `null`/`false`, `setEnabled(1)` -> `setEnabled(true)`, field puts, terminators)
        coerce_typed_literals(arena, block, return_type);
        // Pass 5b (v1.0): debox verbose wrapper boxing/unboxing (`Integer.valueOf(x).intValue()` -> `x`)
        debox_block_expressions(arena, block);
        // Pass 6: `x = x + 1` -> `x++`, `x = x + y` -> `x += y`, drop `x = x`
        simplify_updates(arena, block);
    }

    // Pass 6b: Fold shared tail return blocks (`B1: p0 = 1; goto B3`, `B3: return p0;` -> `B1: return true;`)
    let mut cfg_changed = fold_tail_return_predecessors(cfg, arena, blocks, return_type);

    // Pass 6c (v1.0): Cross-block single-use CodeShrink across linear CFG edges (`B1 -> B2`)
    if blocks.len() > 1 && has_linear_shrink_candidate(cfg, blocks) {
        let mid_live_out = compute_cfg_live_out(cfg, arena, blocks);
        shrink_cross_block_single_use(cfg, arena, blocks, &mid_live_out);
        for block in blocks.iter_mut() {
            coerce_typed_literals(arena, block, return_type);
        }
    }

    // Pass 6d (v1.2): Fold constant dead branches (`if (Unit.INSTANCE == null)`, `if (null == null)`,
    // `if (true)` / `if (false)`) left behind by Kotlin compiler `Unit`/Elvis lowering!
    if fold_constant_branches(cfg, arena, blocks) {
        cfg_changed = true;
    }

    // Pass 6e (v1.2): Exact backward-liveness dead store elimination:
    // - Drops dead pure writes including overwritten params (`p0 = Unit.INSTANCE; return;`)
    //   and dead `const-string` left behind by suppressed Kotlin null checks.
    // - Converts dead-result calls (`Unit unit = foo();` where `unit` is dead) into `foo();`!
    eliminate_dead_stores_with_liveness(cfg, arena, blocks);

    // Pass 7 (v0.4): Cross-block type inference to replace `var` with concrete Java types
    if has_untyped_assign(blocks) {
        infer_cross_block_types(arena, blocks);
    }

    // Pass 8 (v0.8): Split incompatible parameter register overwrites (`p1 = p1.getRequestHeaders()` -> `Map map = p1.getRequestHeaders()`)
    if !param_types.is_empty() && has_incompatible_param_overwrite(blocks, param_types) {
        let post_live_out = compute_cfg_live_out(cfg, arena, blocks);
        split_incompatible_param_overwrites(cfg, dom, arena, blocks, param_types, &post_live_out);
    }

    cfg_changed
}

fn has_linear_shrink_candidate(cfg: &ControlFlowGraph, blocks: &[LiftedBlock]) -> bool {
    let n = blocks.len();
    for (b1, blk) in blocks.iter().enumerate() {
        if blk.stmts.is_empty() {
            continue;
        }
        let Some(c1) = cfg.blocks.get(b1) else {
            continue;
        };
        if c1.succs.len() != 1 {
            continue;
        }
        let b2 = c1.succs[0];
        if b2 != b1
            && b2 < n
            && let Some(c2) = cfg.blocks.get(b2)
            && c2.preds.as_slice() == [b1]
            && c1.exception_succs.len() == c2.exception_succs.len()
        {
            return true;
        }
    }
    false
}

fn has_untyped_assign(blocks: &[LiftedBlock]) -> bool {
    blocks.iter().any(|b| {
        b.stmts.iter().any(|s| match s {
            Stmt::Assign { ty: None, .. } => true,
            Stmt::Assign { ty: Some(t), .. } => t.is_empty() || t == "var",
            _ => false,
        })
    })
}

fn has_incompatible_param_overwrite(
    blocks: &[LiftedBlock],
    param_types: &HashMap<String, String>,
) -> bool {
    blocks.iter().any(|b| {
        b.stmts.iter().any(|s| {
            if let Stmt::Assign {
                dst_name,
                ty: Some(t),
                ..
            } = s
                && dst_name != "this"
                && !t.is_empty()
                && t != "var"
                && let Some(pty) = param_types.get(dst_name)
            {
                !types_compatible(pty, t)
            } else {
                false
            }
        })
    })
}

/// Computes exact `live_out[bid]` sets over the method CFG (including exception handler edges)
/// using a bounded iterative backward dataflow fixed-point.
fn compute_cfg_live_out(
    cfg: &ControlFlowGraph,
    arena: &IrArena,
    blocks: &[LiftedBlock],
) -> Vec<HashSet<String>> {
    let n = blocks.len();
    if n == 0 {
        return Vec::new();
    }
    if n == 1
        && cfg.blocks[0].succs.is_empty()
        && cfg.blocks[0].exception_succs.is_empty()
    {
        return vec![HashSet::new()];
    }
    let mut use_before_def: Vec<HashSet<String>> = vec![HashSet::new(); n];
    let mut def_set: Vec<HashSet<String>> = vec![HashSet::new(); n];
    let mut stmt_reads = HashSet::new();

    for (bid, block) in blocks.iter().enumerate() {
        let mut defined = HashSet::new();
        let mut uses = HashSet::new();
        for stmt in &block.stmts {
            stmt_reads.clear();
            collect_stmt_reads(arena, stmt, &mut stmt_reads);
            for v in stmt_reads.drain() {
                if !defined.contains(&v) {
                    uses.insert(v);
                }
            }
            if let Some(d) = stmt_assigned_var(stmt) {
                defined.insert(d.to_string());
            } else if let Stmt::CatchBind { dst_name } = stmt {
                defined.insert(dst_name.clone());
            }
        }
        stmt_reads.clear();
        collect_term_reads(arena, &block.terminator, &mut stmt_reads);
        for v in stmt_reads.drain() {
            if !defined.contains(&v) {
                uses.insert(v);
            }
        }
        use_before_def[bid] = uses;
        def_set[bid] = defined;
    }

    let mut live_in: Vec<HashSet<String>> = use_before_def.clone();
    let mut live_out: Vec<HashSet<String>> = vec![HashSet::new(); n];

    for _iter in 0..32 {
        let mut changed = false;
        for bid in (0..n).rev() {
            let mut out = HashSet::new();
            if let Some(cb) = cfg.blocks.get(bid) {
                for &s in &cb.succs {
                    if s < n {
                        out.extend(live_in[s].iter().cloned());
                    }
                }
                for e in &cb.exception_succs {
                    if e.target_block < n {
                        out.extend(live_in[e.target_block].iter().cloned());
                    }
                }
            }
            let mut new_in = use_before_def[bid].clone();
            for v in &out {
                if !def_set[bid].contains(v) {
                    new_in.insert(v.clone());
                }
            }
            if out != live_out[bid] || new_in != live_in[bid] {
                live_out[bid] = out;
                live_in[bid] = new_in;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    live_out
}

/// When branches assign `retVar = val` and jump/fallthrough to a shared 1-stmt tail return block
/// `{ return retVar; }`, coerce `val` according to `return_type` (`true`/`false`/`null`) AND fold
/// directly into `return <coerced>;` in the predecessor block, removing the dead edge to `tb`.
/// This eliminates both `p0 = 1; return p0;` / `p0 = 0; return p0;` AND dangling `// goto L_ret;`.
fn fold_tail_return_predecessors(
    cfg: &mut ControlFlowGraph,
    arena: &mut IrArena,
    blocks: &mut [LiftedBlock],
    return_type: &str,
) -> bool {
    if return_type == "void" || blocks.len() <= 1 {
        return false;
    }
    let mut any_changed = false;
    let n = blocks.len();
    for tb in 0..n {
        if blocks[tb].stmts.len() != 1 || !matches!(blocks[tb].terminator, Terminator::Return) {
            continue;
        }
        let ret_var = match &blocks[tb].stmts[0] {
            Stmt::Return(Some(eid)) => match arena.get(*eid) {
                Expr::Reg { name } => name.clone(),
                _ => continue,
            },
            _ => continue,
        };
        let Some(tb_cfg) = cfg.blocks.get(tb) else {
            continue;
        };
        if !tb_cfg.succs.is_empty() || !tb_cfg.exception_succs.is_empty() {
            continue;
        }
        let tb_start_pc = tb_cfg.start_pc;
        let mut folded_preds: Vec<usize> = Vec::new();
        for (pred, pred_blk) in blocks.iter_mut().enumerate() {
            if pred == tb {
                continue;
            }
            let Some(pred_cfg) = cfg.blocks.get(pred) else {
                continue;
            };
            // Don't fold across try/synchronized boundaries that could skip a monitor-exit/finally
            if !pred_cfg.exception_succs.is_empty() {
                continue;
            }
            let flows_to_tb = match pred_blk.terminator {
                Terminator::Goto(pc) => pc == tb_start_pc,
                Terminator::Fallthrough => pred_cfg.succs.as_slice() == [tb],
                _ => false,
            };
            if !flows_to_tb {
                continue;
            }
            if let Some(Stmt::Assign { dst_name, val, .. }) = pred_blk.stmts.last()
                && dst_name == &ret_var
            {
                let coerced = coerce_lit_for_type(arena, *val, return_type);
                pred_blk.stmts.pop();
                pred_blk.stmts.push(Stmt::Return(Some(coerced)));
                pred_blk.terminator = Terminator::Return;
                folded_preds.push(pred);
            }
        }
        for pred in folded_preds {
            any_changed = true;
            if let Some(pb) = cfg.blocks.get_mut(pred) {
                pb.succs.retain(|&s| s != tb);
            }
            if let Some(tbb) = cfg.blocks.get_mut(tb) {
                tbb.preds.retain(|&p| p != pred);
            }
        }
    }
    any_changed
}

/// Splits incompatible overwrites of method parameter registers (`p1 = p1.getRequestHeaders()` where
/// `p1` is `WebResourceRequest` and RHS is `Map`) into fresh typed local variables whenever the
/// overwritten value's lifetime is either strictly block-local OR dominated by the defining block
/// with no conflicting redefinitions along reachable paths.
fn fold_array_init_literals(arena: &mut IrArena, block: &mut LiftedBlock) {
    let mut i = 0usize;
    while i < block.stmts.len() {
        let (arr_name, elem_ty, arr_len) = match &block.stmts[i] {
            Stmt::Assign { dst_name, val, .. } => match arena.get(*val) {
                Expr::NewArray { elem_ty, len } => match arena.get(*len) {
                    Expr::IntLit { value, .. } if (1..=16).contains(value) => {
                        (dst_name.clone(), elem_ty.clone(), *value as usize)
                    }
                    _ => {
                        i += 1;
                        continue;
                    }
                },
                _ => {
                    i += 1;
                    continue;
                }
            },
            _ => {
                i += 1;
                continue;
            }
        };
        if i + arr_len >= block.stmts.len() {
            i += 1;
            continue;
        }
        let mut slots: Vec<Option<ExprId>> = vec![None; arr_len];
        let mut ok = true;
        for step in 0..arr_len {
            let st = &block.stmts[i + 1 + step];
            match st {
                Stmt::ArrayPut { arr, idx, val } => {
                    let is_same_arr = matches!(arena.get(*arr), Expr::Reg { name } if name == &arr_name);
                    let idx_opt = match arena.get(*idx) {
                        Expr::IntLit { value, .. } if *value >= 0 && (*value as usize) < arr_len => {
                            Some(*value as usize)
                        }
                        _ => None,
                    };
                    if !is_same_arr {
                        ok = false;
                        break;
                    }
                    let Some(slot_idx) = idx_opt else {
                        ok = false;
                        break;
                    };
                    let mut val_reads = HashSet::new();
                    collect_expr_reads(arena, *val, &mut val_reads);
                    if slots[slot_idx].is_some() || val_reads.contains(&arr_name) {
                        ok = false;
                        break;
                    }
                    slots[slot_idx] = Some(*val);
                }
                _ => {
                    ok = false;
                    break;
                }
            }
        }
        if ok && slots.iter().all(Option::is_some) {
            let elements: Vec<ExprId> = slots.into_iter().flatten().collect();
            let new_expr = arena.alloc(Expr::FilledNewArray { elem_ty, elements });
            if let Stmt::Assign { val, .. } = &mut block.stmts[i] {
                *val = new_expr;
            }
            block.stmts.drain((i + 1)..=(i + arr_len));
        }
        i += 1;
    }
}

fn split_incompatible_param_overwrites(
    cfg: &ControlFlowGraph,
    dom: &DomInfo,
    arena: &mut IrArena,
    blocks: &mut [LiftedBlock],
    param_types: &HashMap<String, String>,
    live_out: &[HashSet<String>],
) {
    if param_types.is_empty() {
        return;
    }

    // Collect every existing variable/parameter name in the method so fresh names never collide.
    let mut used_names: HashSet<String> = param_types.keys().cloned().collect();
    used_names.insert("this".into());
    for blk in blocks.iter() {
        for st in &blk.stmts {
            if let Some(d) = stmt_assigned_var(st) {
                used_names.insert(d.to_string());
            } else if let Stmt::CatchBind { dst_name } = st {
                used_names.insert(dst_name.clone());
            }
            collect_stmt_reads(arena, st, &mut used_names);
        }
        collect_term_reads(arena, &blk.terminator, &mut used_names);
    }

    let alloc_fresh = |ty: &str, used: &mut HashSet<String>| -> String {
        let base = suggested_var_base(ty);
        if base != "v" && used.insert(base.clone()) {
            return base;
        }
        let mut idx = 1usize;
        loop {
            let cand = format!("{base}{idx}");
            if used.insert(cand.clone()) {
                return cand;
            }
            idx += 1;
        }
    };

    let n = blocks.len();
    for bid in 0..n {
        let stmt_len = blocks[bid].stmts.len();
        for i in 0..stmt_len {
            let (orig_param, new_ty) = match &blocks[bid].stmts[i] {
                Stmt::Assign {
                    dst_name,
                    ty: Some(t),
                    ..
                } if dst_name != "this" => {
                    let Some(pty) = param_types.get(dst_name) else {
                        continue;
                    };
                    if t.is_empty() || t == "var" || types_compatible(pty, t) {
                        continue;
                    }
                    (dst_name.clone(), t.clone())
                }
                _ => continue,
            };

            // Check if `orig_param` is redefined later inside the same block `bid`
            let mut next_def_in_blk: Option<usize> = None;
            for (j, st) in blocks[bid].stmts.iter().enumerate().skip(i + 1) {
                if stmt_assigned_var(st) == Some(orig_param.as_str())
                    || matches!(st, Stmt::CatchBind { dst_name } if dst_name == &orig_param)
                {
                    next_def_in_blk = Some(j);
                    break;
                }
            }

            let is_block_local =
                next_def_in_blk.is_some() || !live_out[bid].contains(&orig_param);

            if is_block_local {
                let fresh = alloc_fresh(&new_ty, &mut used_names);
                let fresh_expr = arena.alloc(Expr::Reg {
                    name: fresh.clone(),
                });
                if let Stmt::Assign { dst_name, .. } = &mut blocks[bid].stmts[i] {
                    *dst_name = fresh.clone();
                }
                let end_j = next_def_in_blk.unwrap_or(stmt_len);
                for st in &mut blocks[bid].stmts[(i + 1)..end_j] {
                    rename_var_in_stmt_reads_and_updates(arena, st, &orig_param, &fresh, fresh_expr);
                }
                if let Some(def_j) = next_def_in_blk {
                    // RHS of the subsequent redefinition still reads our freshly-named value
                    substitute_stmt_var(arena, &mut blocks[bid].stmts[def_j], &orig_param, fresh_expr);
                } else {
                    substitute_term_var(arena, &mut blocks[bid].terminator, &orig_param, fresh_expr);
                }
                continue;
            }

            // Multi-block dominator-safe lifetime check:
            // Collect ALL blocks forward-reachable from `bid`'s outgoing edges.
            // If `!reachable.contains(&bid)` (no back-edge into `bid`), `bid` dominates every
            // reachable block, and no reachable block redefines `orig_param`, then every downstream
            // read of `orig_param` unambiguously reads this definition!
            let mut reachable = HashSet::new();
            let mut queue = VecDeque::new();
            if let Some(cb) = cfg.blocks.get(bid) {
                for &s in &cb.succs {
                    if s < n && reachable.insert(s) {
                        queue.push_back(s);
                    }
                }
                for e in &cb.exception_succs {
                    if e.target_block < n && reachable.insert(e.target_block) {
                        queue.push_back(e.target_block);
                    }
                }
            }
            while let Some(u) = queue.pop_front() {
                if let Some(cb) = cfg.blocks.get(u) {
                    for &s in &cb.succs {
                        if s < n && reachable.insert(s) {
                            queue.push_back(s);
                        }
                    }
                    for e in &cb.exception_succs {
                        if e.target_block < n && reachable.insert(e.target_block) {
                            queue.push_back(e.target_block);
                        }
                    }
                }
            }

            if reachable.contains(&bid) {
                continue;
            }
            let all_dominated = reachable.iter().all(|&u| dom.dominates(bid, u));
            if !all_dominated {
                continue;
            }
            let any_downstream_redef = reachable.iter().any(|&u| {
                blocks[u].stmts.iter().any(|st| {
                    stmt_assigned_var(st) == Some(orig_param.as_str())
                        || matches!(st, Stmt::CatchBind { dst_name } if dst_name == &orig_param)
                })
            });
            if any_downstream_redef {
                continue;
            }

            let fresh = alloc_fresh(&new_ty, &mut used_names);
            let fresh_expr = arena.alloc(Expr::Reg {
                name: fresh.clone(),
            });
            if let Stmt::Assign { dst_name, .. } = &mut blocks[bid].stmts[i] {
                *dst_name = fresh.clone();
            }
            for st in &mut blocks[bid].stmts[(i + 1)..] {
                rename_var_in_stmt_reads_and_updates(arena, st, &orig_param, &fresh, fresh_expr);
            }
            substitute_term_var(arena, &mut blocks[bid].terminator, &orig_param, fresh_expr);
            for &u in &reachable {
                for st in &mut blocks[u].stmts {
                    rename_var_in_stmt_reads_and_updates(
                        arena,
                        st,
                        &orig_param,
                        &fresh,
                        fresh_expr,
                    );
                }
                substitute_term_var(arena, &mut blocks[u].terminator, &orig_param, fresh_expr);
            }
        }
    }
}

fn rename_var_in_stmt_reads_and_updates(
    arena: &mut IrArena,
    stmt: &mut Stmt,
    target: &str,
    fresh: &str,
    fresh_expr: ExprId,
) {
    substitute_stmt_var(arena, stmt, target, fresh_expr);
    match stmt {
        Stmt::CompoundAssign { dst_name, .. } | Stmt::IncDec { dst_name, .. }
            if dst_name == target =>
        {
            *dst_name = fresh.to_string();
        }
        _ => {}
    }
}

fn substitute_term_var(
    arena: &mut IrArena,
    term: &mut Terminator,
    target: &str,
    replacement: ExprId,
) {
    match term {
        Terminator::CondBranch { lhs, rhs, .. } => {
            *lhs = substitute_expr_var(arena, *lhs, target, replacement);
            if let Some(r) = rhs {
                *r = substitute_expr_var(arena, *r, target, replacement);
            }
        }
        Terminator::Switch { expr, .. } => {
            *expr = substitute_expr_var(arena, *expr, target, replacement);
        }
        _ => {}
    }
}

fn collect_stmt_reads(arena: &IrArena, stmt: &Stmt, out: &mut HashSet<String>) {
    match stmt {
        Stmt::Assign { val, .. } => collect_expr_reads(arena, *val, out),
        Stmt::CompoundAssign { dst_name, rhs, .. } => {
            out.insert(dst_name.clone());
            collect_expr_reads(arena, *rhs, out);
        }
        Stmt::IncDec { dst_name, .. } => {
            out.insert(dst_name.clone());
        }
        Stmt::FieldPut { receiver, val, .. } => {
            if let Some(r) = receiver {
                collect_expr_reads(arena, *r, out);
            }
            collect_expr_reads(arena, *val, out);
        }
        Stmt::ArrayPut { arr, idx, val } => {
            collect_expr_reads(arena, *arr, out);
            collect_expr_reads(arena, *idx, out);
            collect_expr_reads(arena, *val, out);
        }
        Stmt::Eval(e) | Stmt::Throw(e) | Stmt::MonitorEnter(e) | Stmt::MonitorExit(e) => {
            collect_expr_reads(arena, *e, out);
        }
        Stmt::Return(Some(e)) => collect_expr_reads(arena, *e, out),
        Stmt::Return(None) | Stmt::CatchBind { .. } | Stmt::Comment(_) => {}
    }
}

fn collect_term_reads(arena: &IrArena, term: &Terminator, out: &mut HashSet<String>) {
    match term {
        Terminator::CondBranch { lhs, rhs, .. } => {
            collect_expr_reads(arena, *lhs, out);
            if let Some(r) = rhs {
                collect_expr_reads(arena, *r, out);
            }
        }
        Terminator::Switch { expr, .. } => collect_expr_reads(arena, *expr, out),
        Terminator::Fallthrough | Terminator::Goto(_) | Terminator::Return | Terminator::Throw => {}
    }
}

fn collect_expr_reads(arena: &IrArena, id: ExprId, out: &mut HashSet<String>) {
    match arena.get(id) {
        Expr::Reg { name, .. } => {
            out.insert(name.clone());
        }
        Expr::Unary { rhs, .. }
        | Expr::Cast { val: rhs, .. }
        | Expr::InstanceOf { val: rhs, .. }
        | Expr::ArrayLen(rhs)
        | Expr::NewArray { len: rhs, .. } => collect_expr_reads(arena, *rhs, out),
        Expr::Binary { lhs, rhs, .. }
        | Expr::Compare { lhs, rhs }
        | Expr::ArrayGet { arr: lhs, idx: rhs } => {
            collect_expr_reads(arena, *lhs, out);
            collect_expr_reads(arena, *rhs, out);
        }
        Expr::StringConcat(parts)
        | Expr::FilledNewArray {
            elements: parts, ..
        } => {
            for &p in parts {
                collect_expr_reads(arena, p, out);
            }
        }
        Expr::FieldGet { receiver, .. } => {
            if let Some(r) = receiver {
                collect_expr_reads(arena, *r, out);
            }
        }
        Expr::Call { receiver, args, .. } => {
            if let Some(r) = receiver {
                collect_expr_reads(arena, *r, out);
            }
            for &a in args {
                collect_expr_reads(arena, a, out);
            }
        }
        Expr::IntLit { .. }
        | Expr::FloatLit(_)
        | Expr::DoubleLit(_)
        | Expr::BoolLit(_)
        | Expr::NullLit
        | Expr::StrLit(_)
        | Expr::ClassLit(_)
        | Expr::NewInstance(_)
        | Expr::StaticArrayInit { .. } => {}
    }
}

fn count_expr_var_uses(arena: &IrArena, id: ExprId, target: &str) -> usize {
    match arena.get(id) {
        Expr::Reg { name, .. } => usize::from(name == target),
        Expr::Unary { rhs, .. }
        | Expr::Cast { val: rhs, .. }
        | Expr::InstanceOf { val: rhs, .. }
        | Expr::ArrayLen(rhs)
        | Expr::NewArray { len: rhs, .. } => count_expr_var_uses(arena, *rhs, target),
        Expr::Binary { lhs, rhs, .. }
        | Expr::Compare { lhs, rhs }
        | Expr::ArrayGet { arr: lhs, idx: rhs } => {
            count_expr_var_uses(arena, *lhs, target) + count_expr_var_uses(arena, *rhs, target)
        }
        Expr::StringConcat(parts)
        | Expr::FilledNewArray {
            elements: parts, ..
        } => parts
            .iter()
            .map(|&p| count_expr_var_uses(arena, p, target))
            .sum(),
        Expr::FieldGet { receiver, .. } => receiver
            .map(|r| count_expr_var_uses(arena, r, target))
            .unwrap_or(0),
        Expr::Call { receiver, args, .. } => {
            receiver
                .map(|r| count_expr_var_uses(arena, r, target))
                .unwrap_or(0)
                + args
                    .iter()
                    .map(|&a| count_expr_var_uses(arena, a, target))
                    .sum::<usize>()
        }
        _ => 0,
    }
}

fn count_stmt_var_uses(arena: &IrArena, stmt: &Stmt, target: &str) -> usize {
    match stmt {
        Stmt::Assign { val, .. } => count_expr_var_uses(arena, *val, target),
        Stmt::CompoundAssign { dst_name, rhs, .. } => {
            usize::from(dst_name == target) + count_expr_var_uses(arena, *rhs, target)
        }
        Stmt::IncDec { dst_name, .. } => usize::from(dst_name == target),
        Stmt::FieldPut { receiver, val, .. } => {
            receiver
                .map(|r| count_expr_var_uses(arena, r, target))
                .unwrap_or(0)
                + count_expr_var_uses(arena, *val, target)
        }
        Stmt::ArrayPut { arr, idx, val } => {
            count_expr_var_uses(arena, *arr, target)
                + count_expr_var_uses(arena, *idx, target)
                + count_expr_var_uses(arena, *val, target)
        }
        Stmt::Eval(e) | Stmt::Throw(e) | Stmt::MonitorEnter(e) | Stmt::MonitorExit(e) => {
            count_expr_var_uses(arena, *e, target)
        }
        Stmt::Return(Some(e)) => count_expr_var_uses(arena, *e, target),
        Stmt::Return(None) | Stmt::CatchBind { .. } | Stmt::Comment(_) => 0,
    }
}

fn count_term_var_uses(arena: &IrArena, term: &Terminator, target: &str) -> usize {
    match term {
        Terminator::CondBranch { lhs, rhs, .. } => {
            count_expr_var_uses(arena, *lhs, target)
                + rhs
                    .map(|r| count_expr_var_uses(arena, r, target))
                    .unwrap_or(0)
        }
        Terminator::Switch { expr, .. } => count_expr_var_uses(arena, *expr, target),
        _ => 0,
    }
}

fn substitute_expr_var(
    arena: &mut IrArena,
    id: ExprId,
    target: &str,
    replacement: ExprId,
) -> ExprId {
    match arena.get(id) {
        Expr::Reg { name, .. } => {
            return if name == target { replacement } else { id };
        }
        Expr::IntLit { .. }
        | Expr::FloatLit(_)
        | Expr::DoubleLit(_)
        | Expr::BoolLit(_)
        | Expr::NullLit
        | Expr::StrLit(_)
        | Expr::ClassLit(_)
        | Expr::NewInstance(_)
        | Expr::StaticArrayInit { .. } => return id,
        _ => {}
    }
    let cloned = arena.get(id).clone();
    match cloned {
        Expr::Unary { op, rhs } => {
            let nr = substitute_expr_var(arena, rhs, target, replacement);
            if nr == rhs {
                id
            } else {
                arena.alloc(Expr::Unary { op, rhs: nr })
            }
        }
        Expr::Binary { op, lhs, rhs } => {
            let nl = substitute_expr_var(arena, lhs, target, replacement);
            let nr = substitute_expr_var(arena, rhs, target, replacement);
            if nl == lhs && nr == rhs {
                id
            } else {
                arena.alloc(Expr::Binary {
                    op,
                    lhs: nl,
                    rhs: nr,
                })
            }
        }
        Expr::Compare { lhs, rhs } => {
            let nl = substitute_expr_var(arena, lhs, target, replacement);
            let nr = substitute_expr_var(arena, rhs, target, replacement);
            if nl == lhs && nr == rhs {
                id
            } else {
                arena.alloc(Expr::Compare { lhs: nl, rhs: nr })
            }
        }
        Expr::Cast { ty, val } => {
            let nv = substitute_expr_var(arena, val, target, replacement);
            if nv == val {
                id
            } else {
                arena.alloc(Expr::Cast { ty, val: nv })
            }
        }
        Expr::InstanceOf { val, ty } => {
            let nv = substitute_expr_var(arena, val, target, replacement);
            if nv == val {
                id
            } else {
                arena.alloc(Expr::InstanceOf { val: nv, ty })
            }
        }
        Expr::ArrayLen(a) => {
            let na = substitute_expr_var(arena, a, target, replacement);
            if na == a {
                id
            } else {
                arena.alloc(Expr::ArrayLen(na))
            }
        }
        Expr::ArrayGet { arr, idx } => {
            let na = substitute_expr_var(arena, arr, target, replacement);
            let ni = substitute_expr_var(arena, idx, target, replacement);
            if na == arr && ni == idx {
                id
            } else {
                arena.alloc(Expr::ArrayGet { arr: na, idx: ni })
            }
        }
        Expr::NewArray { elem_ty, len } => {
            let nl = substitute_expr_var(arena, len, target, replacement);
            if nl == len {
                id
            } else {
                arena.alloc(Expr::NewArray { elem_ty, len: nl })
            }
        }
        Expr::FilledNewArray { elem_ty, elements } => {
            let mut changed = false;
            let new_els: Vec<ExprId> = elements
                .into_iter()
                .map(|e| {
                    let ne = substitute_expr_var(arena, e, target, replacement);
                    if ne != e {
                        changed = true;
                    }
                    ne
                })
                .collect();
            if changed {
                arena.alloc(Expr::FilledNewArray {
                    elem_ty,
                    elements: new_els,
                })
            } else {
                id
            }
        }
        Expr::StringConcat(parts) => {
            let mut changed = false;
            let new_parts: Vec<ExprId> = parts
                .into_iter()
                .map(|p| {
                    let np = substitute_expr_var(arena, p, target, replacement);
                    if np != p {
                        changed = true;
                    }
                    np
                })
                .collect();
            if changed {
                arena.alloc(Expr::StringConcat(new_parts))
            } else {
                id
            }
        }
        Expr::FieldGet {
            receiver,
            owner,
            name,
        } => {
            let nr = receiver.map(|r| substitute_expr_var(arena, r, target, replacement));
            if nr == receiver {
                id
            } else {
                arena.alloc(Expr::FieldGet {
                    receiver: nr,
                    owner,
                    name,
                })
            }
        }
        Expr::Call {
            receiver,
            owner,
            name,
            args,
            arg_types,
            is_ctor,
            is_super_ctor,
            is_super_call,
            is_bool_ret,
            decrypted_hint,
        } => {
            let nr = receiver.map(|r| substitute_expr_var(arena, r, target, replacement));
            let mut changed = nr != receiver;
            let new_args: Vec<ExprId> = args
                .into_iter()
                .map(|a| {
                    let na = substitute_expr_var(arena, a, target, replacement);
                    if na != a {
                        changed = true;
                    }
                    na
                })
                .collect();
            if changed {
                arena.alloc(Expr::Call {
                    receiver: nr,
                    owner,
                    name,
                    args: new_args,
                    arg_types,
                    is_ctor,
                    is_super_ctor,
                    is_super_call,
                    is_bool_ret,
                    decrypted_hint,
                })
            } else {
                id
            }
        }
        _ => id,
    }
}

fn substitute_stmt_var(arena: &mut IrArena, stmt: &mut Stmt, target: &str, replacement: ExprId) {
    match stmt {
        Stmt::Assign { val, .. } => *val = substitute_expr_var(arena, *val, target, replacement),
        Stmt::CompoundAssign { rhs, .. } => {
            *rhs = substitute_expr_var(arena, *rhs, target, replacement)
        }
        Stmt::FieldPut { receiver, val, .. } => {
            if let Some(r) = receiver {
                *r = substitute_expr_var(arena, *r, target, replacement);
            }
            *val = substitute_expr_var(arena, *val, target, replacement);
        }
        Stmt::ArrayPut { arr, idx, val } => {
            *arr = substitute_expr_var(arena, *arr, target, replacement);
            *idx = substitute_expr_var(arena, *idx, target, replacement);
            *val = substitute_expr_var(arena, *val, target, replacement);
        }
        Stmt::Eval(e) | Stmt::Throw(e) | Stmt::MonitorEnter(e) | Stmt::MonitorExit(e) => {
            *e = substitute_expr_var(arena, *e, target, replacement);
        }
        Stmt::Return(Some(e)) => *e = substitute_expr_var(arena, *e, target, replacement),
        Stmt::Return(None) | Stmt::IncDec { .. } | Stmt::CatchBind { .. } | Stmt::Comment(_) => {}
    }
}

fn expr_depth(arena: &IrArena, id: ExprId) -> usize {
    match arena.get(id) {
        Expr::Unary { rhs, .. }
        | Expr::Cast { val: rhs, .. }
        | Expr::InstanceOf { val: rhs, .. }
        | Expr::ArrayLen(rhs)
        | Expr::NewArray { len: rhs, .. } => 1 + expr_depth(arena, *rhs),
        Expr::Binary { lhs, rhs, .. }
        | Expr::Compare { lhs, rhs }
        | Expr::ArrayGet { arr: lhs, idx: rhs } => {
            1 + expr_depth(arena, *lhs).max(expr_depth(arena, *rhs))
        }
        Expr::FieldGet { receiver, .. } => receiver.map_or(1, |r| 1 + expr_depth(arena, r)),
        Expr::Call { receiver, args, .. } => {
            let max_arg = args
                .iter()
                .map(|&a| expr_depth(arena, a))
                .max()
                .unwrap_or(0);
            let r = receiver.map_or(0, |x| expr_depth(arena, x));
            1 + max_arg.max(r)
        }
        Expr::StringConcat(parts)
        | Expr::FilledNewArray {
            elements: parts, ..
        } => {
            1 + parts
                .iter()
                .map(|&p| expr_depth(arena, p))
                .max()
                .unwrap_or(0)
        }
        _ => 0,
    }
}

fn stmt_assigned_var(stmt: &Stmt) -> Option<&str> {
    match stmt {
        Stmt::Assign { dst_name, .. }
        | Stmt::CompoundAssign { dst_name, .. }
        | Stmt::IncDec { dst_name, .. }
        | Stmt::CatchBind { dst_name, .. } => Some(dst_name.as_str()),
        _ => None,
    }
}

fn stmt_has_side_effect(arena: &IrArena, stmt: &Stmt) -> bool {
    match stmt {
        Stmt::Assign { val, .. } => !arena.is_pure(*val),
        Stmt::FieldPut { .. }
        | Stmt::ArrayPut { .. }
        | Stmt::Eval(_)
        | Stmt::Throw(_)
        | Stmt::MonitorEnter(_)
        | Stmt::MonitorExit(_)
        | Stmt::Return(_) => true,
        _ => false,
    }
}

fn expr_reads_heap(arena: &IrArena, id: ExprId) -> bool {
    match arena.get(id) {
        Expr::FieldGet { .. } | Expr::ArrayGet { .. } | Expr::ArrayLen(_) => true,
        Expr::Unary { rhs, .. }
        | Expr::Cast { val: rhs, .. }
        | Expr::InstanceOf { val: rhs, .. } => expr_reads_heap(arena, *rhs),
        Expr::Binary { lhs, rhs, .. } | Expr::Compare { lhs, rhs } => {
            expr_reads_heap(arena, *lhs) || expr_reads_heap(arena, *rhs)
        }
        _ => false,
    }
}

/// Inlines single-use temporary definitions inside a basic block without reordering side effects.
fn inline_single_use_temps(
    arena: &mut IrArena,
    block: &mut LiftedBlock,
    live_elsewhere: &HashSet<String>,
) {
    let mut changed = true;
    let mut passes = 0;
    while changed && passes < 6 {
        changed = false;
        passes += 1;
        let mut i = 0;
        while i < block.stmts.len() {
            let Some((dst_name, val_id)) = (match &block.stmts[i] {
                Stmt::Assign { dst_name, val, .. } => Some((dst_name.clone(), *val)),
                _ => None,
            }) else {
                i += 1;
                continue;
            };

            // Never inline `this` or deeply nested expressions (>5 levels)
            if dst_name == "this" || expr_depth(arena, val_id) > 5 {
                i += 1;
                continue;
            }
            // Don't inline `new StringBuilder()` before `fold_string_builders` runs cleanly
            if let Expr::Call {
                owner,
                is_ctor: true,
                ..
            } = arena.get(val_id)
                && matches!(owner.as_str(), "StringBuilder" | "StringBuffer")
            {
                i += 1;
                continue;
            }

            // Find range until next redefinition of `dst_name` in this block
            let mut total_uses = 0usize;
            let mut use_in_stmt: Option<usize> = None;
            let mut use_in_term = false;
            let mut overwritten_later = false;

            for (j, stmt_j) in block.stmts.iter().enumerate().skip(i + 1) {
                let u = count_stmt_var_uses(arena, stmt_j, &dst_name);
                if u > 0 {
                    total_uses += u;
                    use_in_stmt = Some(j);
                }
                if stmt_assigned_var(stmt_j) == Some(dst_name.as_str()) {
                    overwritten_later = true;
                    break;
                }
            }
            if !overwritten_later {
                let tu = count_term_var_uses(arena, &block.terminator, &dst_name);
                if tu > 0 {
                    total_uses += tu;
                    use_in_term = true;
                }
            }

            // Can only eliminate the assignment if it is dead after this single use
            if total_uses != 1 || (!overwritten_later && live_elsewhere.contains(&dst_name)) {
                i += 1;
                continue;
            }

            // Never inline into `x++` or `x += y` LHS
            if let Some(uj) = use_in_stmt
                && matches!(
                    &block.stmts[uj],
                    Stmt::IncDec { dst_name: d, .. } | Stmt::CompoundAssign { dst_name: d, .. }
                        if d == &dst_name
                )
            {
                i += 1;
                continue;
            }

            let is_pure = arena.is_pure(val_id);
            let reads_heap = expr_reads_heap(arena, val_id);
            let mut dep_vars = HashSet::new();
            collect_expr_reads(arena, val_id, &mut dep_vars);

            let target_idx = use_in_stmt.unwrap_or(block.stmts.len());

            // Verify safety across intervening statements (i+1 .. target_idx)
            let mut safe = true;
            if !is_pure && target_idx != i + 1 {
                // Impure calls/allocations only inline into the immediately following statement/terminator
                safe = false;
            }
            if safe {
                for mid in &block.stmts[(i + 1)..target_idx] {
                    if let Some(assigned) = stmt_assigned_var(mid)
                        && dep_vars.contains(assigned)
                    {
                        safe = false;
                        break;
                    }
                    if reads_heap && stmt_has_side_effect(arena, mid) {
                        safe = false;
                        break;
                    }
                }
            }

            if !safe {
                i += 1;
                continue;
            }

            // Perform substitution and remove the now-dead temporary statement!
            if let Some(uj) = use_in_stmt {
                substitute_stmt_var(arena, &mut block.stmts[uj], &dst_name, val_id);
            } else if use_in_term {
                match &mut block.terminator {
                    Terminator::CondBranch { lhs, rhs, .. } => {
                        *lhs = substitute_expr_var(arena, *lhs, &dst_name, val_id);
                        if let Some(r) = rhs {
                            *r = substitute_expr_var(arena, *r, &dst_name, val_id);
                        }
                    }
                    Terminator::Switch { expr, .. } => {
                        *expr = substitute_expr_var(arena, *expr, &dst_name, val_id);
                    }
                    _ => {}
                }
            }
            block.stmts.remove(i);
            changed = true;
        }
    }
}

/// Folds Dalvik `new StringBuilder()` + `.append(x)` chains + `.toString()` into `a + b + c`.
fn fold_string_builders(arena: &mut IrArena, block: &mut LiftedBlock) {
    let mut i = 0;
    while i < block.stmts.len() {
        let Some((sb_var, init_args)) = (match &block.stmts[i] {
            Stmt::Assign { dst_name, val, .. } => match arena.get(*val) {
                Expr::Call {
                    owner,
                    is_ctor: true,
                    args,
                    ..
                } if matches!(owner.as_str(), "StringBuilder" | "StringBuffer") => {
                    Some((dst_name.clone(), args.clone()))
                }
                _ => None,
            },
            _ => None,
        }) else {
            i += 1;
            continue;
        };

        let mut parts: Vec<ExprId> = init_args;
        let mut j = i + 1;
        let mut to_string_found = false;

        while j < block.stmts.len() {
            // Pattern 1: `sb.append(x);` (Eval or Assign to unused/same reg)
            if let Some(arg) = extract_sb_append(arena, &block.stmts[j], &sb_var) {
                parts.push(arg);
                j += 1;
                continue;
            }
            // Pattern 2: `dst = sb.toString();` or `return sb.toString();` or `foo(sb.toString());`
            if stmt_uses_sb_to_string(arena, &block.stmts[j], &sb_var) {
                let concat_id = arena.alloc(Expr::StringConcat(parts.clone()));
                replace_sb_to_string_in_stmt(arena, &mut block.stmts[j], &sb_var, concat_id);
                // Remove statements i..j (the `new StringBuilder()` and all `.append()` calls)
                block.stmts.drain(i..j);
                to_string_found = true;
                break;
            }
            break;
        }

        if !to_string_found {
            i += 1;
        }
    }
}

fn extract_sb_append(arena: &IrArena, stmt: &Stmt, sb_var: &str) -> Option<ExprId> {
    let expr_id = match stmt {
        Stmt::Eval(e) => *e,
        Stmt::Assign { val, .. } => *val,
        _ => return None,
    };
    if let Expr::Call {
        receiver: Some(recv),
        name,
        args,
        ..
    } = arena.get(expr_id)
        && name == "append"
        && args.len() == 1
        && let Expr::Reg { name: rname, .. } = arena.get(*recv)
        && rname == sb_var
    {
        return Some(args[0]);
    }
    None
}

fn is_sb_to_string_expr(arena: &IrArena, id: ExprId, sb_var: &str) -> bool {
    if let Expr::Call {
        receiver: Some(recv),
        name,
        args,
        ..
    } = arena.get(id)
        && name == "toString"
        && args.is_empty()
        && let Expr::Reg { name: rname, .. } = arena.get(*recv)
        && rname == sb_var
    {
        return true;
    }
    false
}

fn expr_contains_sb_to_string(arena: &IrArena, id: ExprId, sb_var: &str) -> bool {
    if is_sb_to_string_expr(arena, id, sb_var) {
        return true;
    }
    match arena.get(id) {
        Expr::Call { receiver, args, .. } => {
            receiver.is_some_and(|r| expr_contains_sb_to_string(arena, r, sb_var))
                || args
                    .iter()
                    .any(|&a| expr_contains_sb_to_string(arena, a, sb_var))
        }
        Expr::Cast { val, .. } => expr_contains_sb_to_string(arena, *val, sb_var),
        _ => false,
    }
}

fn stmt_uses_sb_to_string(arena: &IrArena, stmt: &Stmt, sb_var: &str) -> bool {
    match stmt {
        Stmt::Assign { val, .. }
        | Stmt::FieldPut { val, .. }
        | Stmt::ArrayPut { val, .. }
        | Stmt::Eval(val)
        | Stmt::Return(Some(val)) => expr_contains_sb_to_string(arena, *val, sb_var),
        _ => false,
    }
}

fn replace_sb_to_string_expr(
    arena: &mut IrArena,
    id: ExprId,
    sb_var: &str,
    replacement: ExprId,
) -> ExprId {
    if is_sb_to_string_expr(arena, id, sb_var) {
        return replacement;
    }
    match arena.get(id).clone() {
        Expr::Call {
            receiver,
            owner,
            name,
            args,
            arg_types,
            is_ctor,
            is_super_ctor,
            is_super_call,
            is_bool_ret,
            decrypted_hint,
        } => {
            let nr = receiver.map(|r| replace_sb_to_string_expr(arena, r, sb_var, replacement));
            let new_args: Vec<ExprId> = args
                .into_iter()
                .map(|a| replace_sb_to_string_expr(arena, a, sb_var, replacement))
                .collect();
            arena.alloc(Expr::Call {
                receiver: nr,
                owner,
                name,
                args: new_args,
                arg_types,
                is_ctor,
                is_super_ctor,
                is_super_call,
                is_bool_ret,
                decrypted_hint,
            })
        }
        Expr::Cast { ty, val } => {
            let nv = replace_sb_to_string_expr(arena, val, sb_var, replacement);
            arena.alloc(Expr::Cast { ty, val: nv })
        }
        _ => id,
    }
}

fn replace_sb_to_string_in_stmt(
    arena: &mut IrArena,
    stmt: &mut Stmt,
    sb_var: &str,
    replacement: ExprId,
) {
    match stmt {
        Stmt::Assign { val, .. }
        | Stmt::FieldPut { val, .. }
        | Stmt::ArrayPut { val, .. }
        | Stmt::Eval(val)
        | Stmt::Return(Some(val)) => {
            *val = replace_sb_to_string_expr(arena, *val, sb_var, replacement);
        }
        _ => {}
    }
}

/// Dominator-safe cross-block constant & `this`/`COROUTINE_SUSPENDED` alias propagation.
/// Handles:
/// 1. Single-def immutable literals (`int`, `bool`, `null`, `float`, `double`, short `String`),
///    `this`-aliases (`v1 = this;`), and `IntrinsicsKt.getCOROUTINE_SUSPENDED()` whose defining
///    block dominates every reading block.
/// 2. Multi-def `this`-only aliases (`v9 = this;` across sibling branches in coroutines) where
///    every definition of the local assigns `this`.
fn propagate_cross_block_constants(
    dom: &DomInfo,
    arena: &mut IrArena,
    blocks: &mut [LiftedBlock],
    param_types: &HashMap<String, String>,
) {
    for _round in 0..2 {
        let mut def_count: HashMap<String, usize> = HashMap::new();
        let mut def_site: HashMap<String, (usize, usize, ExprId)> = HashMap::new();
        let mut all_defs_this: HashMap<String, bool> = HashMap::new();
        let mut disqualified: HashSet<String> = HashSet::new();
        disqualified.insert("this".into());
        for p in param_types.keys() {
            disqualified.insert(p.clone());
        }

        for (bid, blk) in blocks.iter().enumerate() {
            for (idx, st) in blk.stmts.iter().enumerate() {
                match st {
                    Stmt::Assign { dst_name, val, .. } => {
                        let cnt = def_count.entry(dst_name.clone()).or_insert(0);
                        *cnt += 1;
                        if *cnt == 1 {
                            def_site.insert(dst_name.clone(), (bid, idx, *val));
                        }
                        let is_this =
                            matches!(arena.get(*val), Expr::Reg { name } if name == "this");
                        all_defs_this
                            .entry(dst_name.clone())
                            .and_modify(|v| *v = *v && is_this)
                            .or_insert(is_this);
                    }
                    Stmt::IncDec { dst_name, .. }
                    | Stmt::CompoundAssign { dst_name, .. }
                    | Stmt::CatchBind { dst_name } => {
                        disqualified.insert(dst_name.clone());
                    }
                    _ => {}
                }
            }
        }

        // Collect all read sites `(bid, Option<stmt_idx>)` and total uses per variable.
        let mut use_sites: HashMap<String, Vec<(usize, Option<usize>)>> = HashMap::new();
        let mut use_counts: HashMap<String, usize> = HashMap::new();
        let mut deref_vars: HashSet<String> = HashSet::new();
        let mut stmt_reads = HashSet::new();
        for (bid, blk) in blocks.iter().enumerate() {
            for (idx, st) in blk.stmts.iter().enumerate() {
                stmt_reads.clear();
                collect_stmt_reads(arena, st, &mut stmt_reads);
                collect_stmt_deref_vars(arena, st, &mut deref_vars);
                for v in stmt_reads.drain() {
                    let c = count_stmt_var_uses(arena, st, &v);
                    *use_counts.entry(v.clone()).or_insert(0) += c;
                    use_sites.entry(v).or_default().push((bid, Some(idx)));
                }
            }
            stmt_reads.clear();
            collect_term_reads(arena, &blk.terminator, &mut stmt_reads);
            for v in stmt_reads.drain() {
                let c = count_term_var_uses(arena, &blk.terminator, &v);
                *use_counts.entry(v.clone()).or_insert(0) += c;
                use_sites.entry(v).or_default().push((bid, None));
            }
        }

        let mut replacements: HashMap<String, ExprId> = HashMap::new();
        let mut remove_all_defs_of: HashSet<String> = HashSet::new();

        for (var, &cnt) in &def_count {
            if disqualified.contains(var) {
                continue;
            }
            let uses = use_counts.get(var).copied().unwrap_or(0);
            if uses == 0 {
                continue;
            }
            if cnt > 1 {
                // Multi-def `this`-only alias (`v9 = this;` in multiple branches)
                if all_defs_this.get(var).copied().unwrap_or(false) && uses <= 64 {
                    let this_expr = arena.alloc(Expr::Reg {
                        name: "this".into(),
                    });
                    replacements.insert(var.clone(), this_expr);
                    remove_all_defs_of.insert(var.clone());
                }
                continue;
            }
            let Some(&(def_bid, def_idx, val_id)) = def_site.get(var) else {
                continue;
            };
            let max_uses: usize = match arena.get(val_id) {
                Expr::NullLit => {
                    if deref_vars.contains(var) {
                        0
                    } else {
                        32
                    }
                }
                Expr::IntLit {
                    res_comment: None, ..
                }
                | Expr::BoolLit(_)
                | Expr::FloatLit(_)
                | Expr::DoubleLit(_) => 32,
                Expr::IntLit {
                    res_comment: Some(_),
                    ..
                } => 8,
                Expr::StrLit(s) if s.len() <= 32 => 8,
                Expr::Reg { name } if name == "this" => 64,
                Expr::Call {
                    receiver: None,
                    owner,
                    name,
                    args,
                    ..
                } if owner == "IntrinsicsKt"
                    && name == "getCOROUTINE_SUSPENDED"
                    && args.is_empty() =>
                {
                    32
                }
                Expr::FieldGet {
                    receiver: None,
                    owner,
                    name,
                } if owner == "Unit" && name == "INSTANCE" => 16,
                _ => 0,
            };
            if max_uses == 0 || uses > max_uses {
                continue;
            }
            let dominated = use_sites.get(var).is_some_and(|sites| {
                sites.iter().all(|&(ubid, ustmt)| {
                    if ubid == def_bid {
                        ustmt.is_none_or(|ui| ui > def_idx)
                    } else {
                        dom.dominates(def_bid, ubid)
                    }
                })
            });
            if dominated {
                replacements.insert(var.clone(), val_id);
                remove_all_defs_of.insert(var.clone());
            }
        }

        if replacements.is_empty() {
            break;
        }

        for blk in blocks.iter_mut() {
            blk.stmts.retain(|st| {
                !matches!(st, Stmt::Assign { dst_name, .. } if remove_all_defs_of.contains(dst_name))
            });
            for st in &mut blk.stmts {
                for (var, &rep) in &replacements {
                    substitute_stmt_var(arena, st, var, rep);
                }
            }
            for (var, &rep) in &replacements {
                substitute_term_var(arena, &mut blk.terminator, var, rep);
            }
        }
    }
}

fn collect_stmt_deref_vars(arena: &IrArena, stmt: &Stmt, out: &mut HashSet<String>) {
    let mut record = |id: ExprId| {
        if let Expr::Reg { name } = arena.get(id) {
            out.insert(name.clone());
        }
    };
    fn visit_expr(arena: &IrArena, id: ExprId, out: &mut HashSet<String>) {
        match arena.get(id) {
            Expr::Call { receiver, args, .. } => {
                if let Some(r) = receiver {
                    if let Expr::Reg { name } = arena.get(*r) {
                        out.insert(name.clone());
                    }
                    visit_expr(arena, *r, out);
                }
                for &a in args {
                    visit_expr(arena, a, out);
                }
            }
            Expr::FieldGet {
                receiver: Some(r), ..
            } => {
                if let Expr::Reg { name } = arena.get(*r) {
                    out.insert(name.clone());
                }
                visit_expr(arena, *r, out);
            }
            Expr::ArrayGet { arr, idx } => {
                if let Expr::Reg { name } = arena.get(*arr) {
                    out.insert(name.clone());
                }
                visit_expr(arena, *arr, out);
                visit_expr(arena, *idx, out);
            }
            Expr::ArrayLen(arr) => {
                if let Expr::Reg { name } = arena.get(*arr) {
                    out.insert(name.clone());
                }
                visit_expr(arena, *arr, out);
            }
            Expr::Unary { rhs, .. }
            | Expr::Cast { val: rhs, .. }
            | Expr::InstanceOf { val: rhs, .. }
            | Expr::NewArray { len: rhs, .. } => visit_expr(arena, *rhs, out),
            Expr::Binary { lhs, rhs, .. } | Expr::Compare { lhs, rhs } => {
                visit_expr(arena, *lhs, out);
                visit_expr(arena, *rhs, out);
            }
            Expr::StringConcat(parts)
            | Expr::FilledNewArray {
                elements: parts, ..
            } => {
                for &p in parts {
                    visit_expr(arena, p, out);
                }
            }
            _ => {}
        }
    }
    match stmt {
        Stmt::Assign { val, .. }
        | Stmt::Eval(val)
        | Stmt::Throw(val)
        | Stmt::MonitorEnter(val)
        | Stmt::MonitorExit(val)
        | Stmt::Return(Some(val)) => visit_expr(arena, *val, out),
        Stmt::CompoundAssign { rhs, .. } => visit_expr(arena, *rhs, out),
        Stmt::FieldPut { receiver, val, .. } => {
            if let Some(r) = receiver {
                record(*r);
                visit_expr(arena, *r, out);
            }
            visit_expr(arena, *val, out);
        }
        Stmt::ArrayPut { arr, idx, val } => {
            record(*arr);
            visit_expr(arena, *arr, out);
            visit_expr(arena, *idx, out);
            visit_expr(arena, *val, out);
        }
        _ => {}
    }
}

fn is_unit_instance_expr(arena: &IrArena, id: ExprId) -> bool {
    matches!(
        arena.get(id),
        Expr::FieldGet {
            receiver: None,
            owner,
            name,
        } if owner == "Unit" && name == "INSTANCE"
    )
}

fn is_strictly_pure_dead_value(arena: &IrArena, id: ExprId) -> bool {
    match arena.get(id) {
        Expr::IntLit {
            res_comment: None, ..
        }
        | Expr::FloatLit(_)
        | Expr::DoubleLit(_)
        | Expr::BoolLit(_)
        | Expr::NullLit
        | Expr::StrLit(_)
        | Expr::ClassLit(_)
        | Expr::Reg { .. } => true,
        Expr::FieldGet {
            receiver: None,
            owner,
            name,
        } => owner == "Unit" && name == "INSTANCE",
        Expr::Call {
            receiver: None,
            owner,
            name,
            args,
            ..
        } => owner == "IntrinsicsKt" && name == "getCOROUTINE_SUSPENDED" && args.is_empty(),
        _ => false,
    }
}

/// Folds provably-constant conditional branches (`Unit.INSTANCE == null`, `null == null`,
/// `true`/`false` literal tests) into direct `Fallthrough`/`Goto` edges so dead Kotlin Elvis
/// branches vanish cleanly.
fn fold_constant_branches(
    cfg: &mut ControlFlowGraph,
    arena: &IrArena,
    blocks: &mut [LiftedBlock],
) -> bool {
    let mut pc_to_bid: HashMap<u32, usize> = HashMap::with_capacity(cfg.blocks.len());
    for cb in &cfg.blocks {
        pc_to_bid.insert(cb.start_pc, cb.id);
    }
    let mut changed = false;
    for bid in 0..blocks.len() {
        let eval_taken: Option<(bool, u32)> = match &blocks[bid].terminator {
            Terminator::CondBranch {
                lhs,
                rhs: None,
                op,
                is_null_cmp: true,
                target_pc,
                ..
            } if matches!(*op, "==" | "!=") => {
                if is_unit_instance_expr(arena, *lhs) {
                    // `Unit.INSTANCE` is a non-null singleton
                    Some((*op == "!=", *target_pc))
                } else if matches!(arena.get(*lhs), Expr::NullLit) {
                    Some((*op == "==", *target_pc))
                } else {
                    None
                }
            }
            Terminator::CondBranch {
                lhs,
                rhs: None,
                op,
                is_bool_cmp: true,
                target_pc,
                ..
            } if matches!(*op, "==" | "!=") => {
                if let Expr::BoolLit(b) = arena.get(*lhs) {
                    Some(((*b && *op == "!=") || (!*b && *op == "=="), *target_pc))
                } else {
                    None
                }
            }
            _ => None,
        };

        let Some((taken, target_pc)) = eval_taken else {
            continue;
        };
        let Some(&target_bid) = pc_to_bid.get(&target_pc) else {
            continue;
        };
        let fallthrough_bid = cfg.blocks[bid]
            .succs
            .iter()
            .copied()
            .find(|&s| s != target_bid);

        if taken {
            blocks[bid].terminator = Terminator::Goto(target_pc);
            if let Some(ft) = fallthrough_bid {
                cfg.blocks[bid].succs.retain(|&s| s != ft);
                cfg.blocks[ft].preds.retain(|&p| p != bid);
            }
        } else {
            blocks[bid].terminator = Terminator::Fallthrough;
            if fallthrough_bid.is_some() {
                cfg.blocks[bid].succs.retain(|&s| s != target_bid);
                cfg.blocks[target_bid].preds.retain(|&p| p != bid);
            }
        }
        changed = true;
    }
    changed
}

/// Exact backward-liveness dead store elimination across the CFG:
/// 1. Removes dead side-effect-free assignments (even overwrites of earlier-read params like
///    `p0 = Unit.INSTANCE; return;` or dead `const-string` left behind by suppressed Kotlin checks).
/// 2. Simplifies dead-result calls (`Unit unit = foo();` where `unit` is never read afterwards)
///    into direct expression statements (`foo();`).
fn eliminate_dead_stores_with_liveness(
    cfg: &ControlFlowGraph,
    arena: &IrArena,
    blocks: &mut [LiftedBlock],
) {
    let live_out = compute_cfg_live_out(cfg, arena, blocks);
    let mut reads = HashSet::new();

    for (bid, blk) in blocks.iter_mut().enumerate() {
        let mut live = live_out[bid].clone();
        collect_term_reads(arena, &blk.terminator, &mut live);

        let mut keep = vec![true; blk.stmts.len()];
        for idx in (0..blk.stmts.len()).rev() {
            let mut convert_to_eval: Option<ExprId> = None;
            if let Stmt::Assign { dst_name, val, .. } = &blk.stmts[idx]
                && !live.contains(dst_name)
            {
                if is_strictly_pure_dead_value(arena, *val) {
                    keep[idx] = false;
                    continue;
                }
                if matches!(arena.get(*val), Expr::Call { .. }) {
                    convert_to_eval = Some(*val);
                }
            }
            if let Some(call_id) = convert_to_eval {
                blk.stmts[idx] = Stmt::Eval(call_id);
            }
            // Update backward liveness: kill assigned var, gen read vars
            if let Some(d) = stmt_assigned_var(&blk.stmts[idx]) {
                live.remove(d);
            } else if let Stmt::CatchBind { dst_name } = &blk.stmts[idx] {
                live.remove(dst_name);
            }
            reads.clear();
            collect_stmt_reads(arena, &blk.stmts[idx], &mut reads);
            live.extend(reads.drain());
        }

        let mut k = 0usize;
        blk.stmts.retain(|_| {
            let r = keep[k];
            k += 1;
            r
        });
    }
}

/// Propagates tiny immutable constant literals (`int`, `bool`, `null`, short `String`)
/// across multiple uses inside the same block (`int i = 1; setEnabled(i); setFocusable(i);`).
fn propagate_small_constants(
    arena: &mut IrArena,
    block: &mut LiftedBlock,
    live_elsewhere: &HashSet<String>,
) {
    let mut i = 0;
    while i < block.stmts.len() {
        let Some((dst_name, val_id)) = (match &block.stmts[i] {
            Stmt::Assign { dst_name, val, .. } => {
                let is_small_const = match arena.get(*val) {
                    Expr::IntLit {
                        res_comment: None, ..
                    }
                    | Expr::BoolLit(_)
                    | Expr::NullLit => true,
                    Expr::StrLit(s) => s.len() <= 24,
                    _ => false,
                };
                is_small_const.then(|| (dst_name.clone(), *val))
            }
            _ => None,
        }) else {
            i += 1;
            continue;
        };

        // Check how far this constant reaches before any reassignment or block exit
        let mut end_idx = block.stmts.len();
        let mut overwritten = false;
        let mut uses = 0usize;
        let mut mutated_in_place = false;

        for (j, st) in block.stmts.iter().enumerate().skip(i + 1) {
            if matches!(
                st,
                Stmt::IncDec { dst_name: d, .. } | Stmt::CompoundAssign { dst_name: d, .. }
                    if d == &dst_name
            ) {
                mutated_in_place = true;
                break;
            }
            uses += count_stmt_var_uses(arena, st, &dst_name);
            if stmt_assigned_var(st) == Some(dst_name.as_str()) {
                overwritten = true;
                end_idx = j;
                break;
            }
        }
        if mutated_in_place || uses == 0 {
            i += 1;
            continue;
        }
        if !overwritten {
            uses += count_term_var_uses(arena, &block.terminator, &dst_name);
        }
        if !overwritten && live_elsewhere.contains(&dst_name) {
            i += 1;
            continue;
        }
        // Only propagate multi-use constants (2..=8 uses); single-use is handled by `inline_single_use_temps`
        if !(2..=8).contains(&uses) {
            i += 1;
            continue;
        }

        for st in &mut block.stmts[(i + 1)..end_idx] {
            substitute_stmt_var(arena, st, &dst_name, val_id);
        }
        if !overwritten {
            match &mut block.terminator {
                Terminator::CondBranch { lhs, rhs, .. } => {
                    *lhs = substitute_expr_var(arena, *lhs, &dst_name, val_id);
                    if let Some(r) = rhs {
                        *r = substitute_expr_var(arena, *r, &dst_name, val_id);
                    }
                }
                Terminator::Switch { expr, .. } => {
                    *expr = substitute_expr_var(arena, *expr, &dst_name, val_id);
                }
                _ => {}
            }
        }
        block.stmts.remove(i);
    }
}

fn coerce_lit_for_type(arena: &mut IrArena, eid: ExprId, expected_ty: &str) -> ExprId {
    if let Expr::IntLit {
        value,
        res_comment: None,
    } = arena.get(eid)
    {
        let v = *value;
        if expected_ty == "boolean" && (v == 0 || v == 1) {
            return arena.alloc(Expr::BoolLit(v != 0));
        } else if expected_ty == "float" {
            return arena.alloc(Expr::FloatLit(f32::from_bits(v as u32)));
        } else if expected_ty == "double" {
            return arena.alloc(Expr::DoubleLit(f64::from_bits(v as u64)));
        } else if is_reference_type(expected_ty) && v == 0 {
            return arena.alloc(Expr::NullLit);
        }
    }
    eid
}

fn coerce_expr_call_args(arena: &mut IrArena, id: ExprId) -> ExprId {
    match arena.get(id).clone() {
        Expr::Call {
            receiver,
            owner,
            name,
            args,
            arg_types,
            is_ctor,
            is_super_ctor,
            is_super_call,
            is_bool_ret,
            decrypted_hint,
        } => {
            let nr = receiver.map(|r| coerce_expr_call_args(arena, r));
            let mut changed = nr != receiver;
            let new_args: Vec<ExprId> = args
                .into_iter()
                .enumerate()
                .map(|(idx, a)| {
                    let rec = coerce_expr_call_args(arena, a);
                    let coerced = arg_types
                        .get(idx)
                        .map(|ty| coerce_lit_for_type(arena, rec, ty))
                        .unwrap_or(rec);
                    if coerced != a {
                        changed = true;
                    }
                    coerced
                })
                .collect();
            if changed {
                arena.alloc(Expr::Call {
                    receiver: nr,
                    owner,
                    name,
                    args: new_args,
                    arg_types,
                    is_ctor,
                    is_super_ctor,
                    is_super_call,
                    is_bool_ret,
                    decrypted_hint,
                })
            } else {
                id
            }
        }
        Expr::Cast { ty, val } => {
            let nv = coerce_expr_call_args(arena, val);
            if nv != val {
                arena.alloc(Expr::Cast { ty, val: nv })
            } else {
                id
            }
        }
        Expr::Unary { op, rhs } => {
            let nr = coerce_expr_call_args(arena, rhs);
            if nr != rhs {
                arena.alloc(Expr::Unary { op, rhs: nr })
            } else {
                id
            }
        }
        Expr::Binary { op, lhs, rhs } => {
            let nl = coerce_expr_call_args(arena, lhs);
            let nr = coerce_expr_call_args(arena, rhs);
            if nl != lhs || nr != rhs {
                arena.alloc(Expr::Binary {
                    op,
                    lhs: nl,
                    rhs: nr,
                })
            } else {
                id
            }
        }
        Expr::Compare { lhs, rhs } => {
            let nl = coerce_expr_call_args(arena, lhs);
            let nr = coerce_expr_call_args(arena, rhs);
            if nl != lhs || nr != rhs {
                arena.alloc(Expr::Compare { lhs: nl, rhs: nr })
            } else {
                id
            }
        }
        Expr::FieldGet {
            receiver,
            owner,
            name,
        } => {
            let nr = receiver.map(|r| coerce_expr_call_args(arena, r));
            if nr != receiver {
                arena.alloc(Expr::FieldGet {
                    receiver: nr,
                    owner,
                    name,
                })
            } else {
                id
            }
        }
        Expr::ArrayGet { arr, idx } => {
            let na = coerce_expr_call_args(arena, arr);
            let ni = coerce_expr_call_args(arena, idx);
            if na != arr || ni != idx {
                arena.alloc(Expr::ArrayGet { arr: na, idx: ni })
            } else {
                id
            }
        }
        Expr::StringConcat(parts) => {
            let mut changed = false;
            let new_parts: Vec<ExprId> = parts
                .into_iter()
                .map(|p| {
                    let np = coerce_expr_call_args(arena, p);
                    if np != p {
                        changed = true;
                    }
                    np
                })
                .collect();
            if changed {
                arena.alloc(Expr::StringConcat(new_parts))
            } else {
                id
            }
        }
        _ => id,
    }
}

/// Simplifies redundant Java primitive wrapper boxing/unboxing chains (JADX `DeboxingVisitor`):
/// - `Integer.valueOf(x).intValue()` -> `x` (and Long/Boolean/Float/Double/Byte/Short/Character)
/// - `StringConcat` elements `Integer.valueOf(x)` -> `x`
fn debox_block_expressions(arena: &mut IrArena, block: &mut LiftedBlock) {
    for st in &mut block.stmts {
        match st {
            Stmt::Assign { val, .. }
            | Stmt::Eval(val)
            | Stmt::Throw(val)
            | Stmt::Return(Some(val)) => {
                *val = debox_expr(arena, *val);
            }
            Stmt::CompoundAssign { rhs, .. } => {
                *rhs = debox_expr(arena, *rhs);
            }
            Stmt::FieldPut { receiver, val, .. } => {
                if let Some(r) = receiver {
                    *r = debox_expr(arena, *r);
                }
                *val = debox_expr(arena, *val);
            }
            Stmt::ArrayPut { arr, idx, val } => {
                *arr = debox_expr(arena, *arr);
                *idx = debox_expr(arena, *idx);
                *val = debox_expr(arena, *val);
            }
            _ => {}
        }
    }
    if let Terminator::CondBranch { lhs, rhs, .. } = &mut block.terminator {
        *lhs = debox_expr(arena, *lhs);
        if let Some(r) = rhs {
            *r = debox_expr(arena, *r);
        }
    }
}

fn is_box_value_of(arena: &IrArena, id: ExprId) -> Option<(&'static str, ExprId)> {
    let Expr::Call {
        receiver: None,
        owner,
        name,
        args,
        ..
    } = arena.get(id)
    else {
        return None;
    };
    if name != "valueOf" || args.len() != 1 {
        return None;
    }
    let unbox = match owner.as_str() {
        "Integer" => "intValue",
        "Long" => "longValue",
        "Boolean" => "booleanValue",
        "Float" => "floatValue",
        "Double" => "doubleValue",
        "Byte" => "byteValue",
        "Short" => "shortValue",
        "Character" => "charValue",
        _ => return None,
    };
    Some((unbox, args[0]))
}

fn debox_expr(arena: &mut IrArena, id: ExprId) -> ExprId {
    match arena.get(id).clone() {
        Expr::Call {
            receiver,
            owner,
            name,
            args,
            arg_types,
            is_ctor,
            is_super_ctor,
            is_super_call,
            is_bool_ret,
            decrypted_hint,
        } => {
            let nr = receiver.map(|r| debox_expr(arena, r));
            if let Some(recv) = nr
                && args.is_empty()
                && let Some((expected_unbox, inner)) = is_box_value_of(arena, recv)
                && name == expected_unbox
            {
                return inner;
            }
            let mut changed = nr != receiver;
            let mut new_args = Vec::with_capacity(args.len());
            for a in args {
                let na = debox_expr(arena, a);
                if na != a {
                    changed = true;
                }
                new_args.push(na);
            }
            if changed {
                arena.alloc(Expr::Call {
                    receiver: nr,
                    owner,
                    name,
                    args: new_args,
                    arg_types,
                    is_ctor,
                    is_super_ctor,
                    is_super_call,
                    is_bool_ret,
                    decrypted_hint,
                })
            } else {
                id
            }
        }
        Expr::StringConcat(parts) => {
            let mut changed = false;
            let mut new_parts = Vec::with_capacity(parts.len());
            for p in parts {
                let dp = debox_expr(arena, p);
                let unwrapped = is_box_value_of(arena, dp).map(|(_, inner)| inner).unwrap_or(dp);
                if unwrapped != p {
                    changed = true;
                }
                new_parts.push(unwrapped);
            }
            if changed {
                arena.alloc(Expr::StringConcat(new_parts))
            } else {
                id
            }
        }
        Expr::Binary { op, lhs, rhs } => {
            let nl = debox_expr(arena, lhs);
            let nr = debox_expr(arena, rhs);
            if nl != lhs || nr != rhs {
                arena.alloc(Expr::Binary { op, lhs: nl, rhs: nr })
            } else {
                id
            }
        }
        Expr::Unary { op, rhs } => {
            let nr = debox_expr(arena, rhs);
            if nr != rhs {
                arena.alloc(Expr::Unary { op, rhs: nr })
            } else {
                id
            }
        }
        Expr::Cast { ty, val } => {
            let nv = debox_expr(arena, val);
            if nv != val {
                arena.alloc(Expr::Cast { ty, val: nv })
            } else {
                id
            }
        }
        _ => id,
    }
}

/// Cross-block single-use temporary shrinking (JADX `CodeShrinkVisitor`):
/// When `B1` flows linearly into `B2` (`B1.succs == [B2]` and `B2.preds == [B1]`, same exception scope),
/// and `B1`'s trailing assignment `tmp = expr` is used exactly once at the start of `B2` (and dead
/// out of `B2`), inline `expr` directly across the block boundary and remove the dead temp.
fn shrink_cross_block_single_use(
    cfg: &ControlFlowGraph,
    arena: &mut IrArena,
    blocks: &mut [LiftedBlock],
    live_out: &[HashSet<String>],
) {
    let n = blocks.len();
    for b1 in 0..n {
        let Some(c1) = cfg.blocks.get(b1) else {
            continue;
        };
        if c1.succs.len() != 1 {
            continue;
        }
        let b2 = c1.succs[0];
        if b2 == b1 || b2 >= n {
            continue;
        }
        let Some(c2) = cfg.blocks.get(b2) else {
            continue;
        };
        if c2.preds.as_slice() != [b1] {
            continue;
        }
        if !c1.exception_succs.is_empty() || !c2.exception_succs.is_empty() {
            continue;
        }
        if !matches!(
            blocks[b1].terminator,
            Terminator::Fallthrough | Terminator::Goto(_)
        ) {
            continue;
        }

        // Only inline if `B1`'s last statement is a clean single-use assignment into `B2`'s first stmt/term
        let Some((dst_name, val_id)) = (match blocks[b1].stmts.last() {
            Some(Stmt::Assign { dst_name, val, .. }) => {
                if expr_depth(arena, *val) <= 3 {
                    Some((dst_name.clone(), *val))
                } else {
                    None
                }
            }
            _ => None,
        }) else {
            continue;
        };

        if live_out[b2].contains(&dst_name) {
            continue;
        }

        // Count uses in `B2`; require total uses == 1 AND located in stmt 0 (or terminator if B2 has 0 stmts)
        let mut total_uses = 0usize;
        let mut first_use_stmt: Option<usize> = None;
        for (idx, st) in blocks[b2].stmts.iter().enumerate() {
            let u = count_stmt_var_uses(arena, st, &dst_name);
            if u > 0 && first_use_stmt.is_none() {
                first_use_stmt = Some(idx);
            }
            total_uses += u;
        }
        let term_uses = count_term_var_uses(arena, &blocks[b2].terminator, &dst_name);
        total_uses += term_uses;
        if total_uses != 1 {
            continue;
        }

        if first_use_stmt == Some(0) && term_uses == 0 {
            if matches!(
                &blocks[b2].stmts[0],
                Stmt::IncDec { dst_name: d, .. } | Stmt::CompoundAssign { dst_name: d, .. }
                    if d == &dst_name
            ) {
                continue;
            }
            substitute_stmt_var(arena, &mut blocks[b2].stmts[0], &dst_name, val_id);
            blocks[b1].stmts.pop();
        } else if first_use_stmt.is_none() && term_uses == 1 && blocks[b2].stmts.is_empty() {
            substitute_term_var(arena, &mut blocks[b2].terminator, &dst_name, val_id);
            blocks[b1].stmts.pop();
        }
    }
}

fn is_boolean_expr(arena: &IrArena, id: ExprId) -> bool {
    matches!(
        arena.get(id),
        Expr::BoolLit(_)
            | Expr::InstanceOf { .. }
            | Expr::Unary { op: "!", .. }
            | Expr::Call {
                is_bool_ret: true,
                ..
            }
    )
}

fn coerce_typed_literals(arena: &mut IrArena, block: &mut LiftedBlock, return_type: &str) {
    for stmt in &mut block.stmts {
        match stmt {
            Stmt::Return(Some(eid)) => {
                *eid = coerce_expr_call_args(arena, *eid);
                *eid = coerce_lit_for_type(arena, *eid, return_type);
            }
            Stmt::Assign { ty, val, .. } => {
                *val = coerce_expr_call_args(arena, *val);
                if let Some(t) = ty.as_deref() {
                    *val = coerce_lit_for_type(arena, *val, t);
                }
            }
            Stmt::Eval(val) => {
                *val = coerce_expr_call_args(arena, *val);
            }
            Stmt::FieldPut { field_ty, val, .. } => {
                *val = coerce_expr_call_args(arena, *val);
                *val = coerce_lit_for_type(arena, *val, field_ty);
            }
            _ => {}
        }
    }
    match &mut block.terminator {
        Terminator::CondBranch {
            lhs,
            rhs,
            op,
            neg_op,
            is_null_cmp,
            is_bool_cmp,
            ..
        } => {
            *lhs = coerce_expr_call_args(arena, *lhs);
            if let Some(r) = rhs {
                *r = coerce_expr_call_args(arena, *r);
            }
            if let Some(r) = *rhs
                && matches!(*op, "==" | "!=")
            {
                if matches!(arena.get(r), Expr::NullLit) {
                    *rhs = None;
                    *is_null_cmp = true;
                    *is_bool_cmp = false;
                } else if matches!(arena.get(*lhs), Expr::NullLit) {
                    *lhs = r;
                    *rhs = None;
                    *is_null_cmp = true;
                    *is_bool_cmp = false;
                } else {
                    let rhs_bool = match arena.get(r) {
                        Expr::BoolLit(b) => Some(*b),
                        Expr::IntLit {
                            value: v @ (0 | 1),
                            res_comment: None,
                        } if is_boolean_expr(arena, *lhs) => Some(*v != 0),
                        _ => None,
                    };
                    if let Some(b) = rhs_bool {
                        let branch_when_true = b ^ (*op == "!=");
                        *rhs = None;
                        *is_bool_cmp = true;
                        *is_null_cmp = false;
                        if branch_when_true {
                            *op = "!=";
                            *neg_op = "==";
                        } else {
                            *op = "==";
                            *neg_op = "!=";
                        }
                    }
                }
            }
        }
        Terminator::Switch { expr, .. } => {
            *expr = coerce_expr_call_args(arena, *expr);
        }
        _ => {}
    }
}

fn simplify_updates(arena: &IrArena, block: &mut LiftedBlock) {
    let mut i = 0;
    while i < block.stmts.len() {
        let replacement = match &block.stmts[i] {
            Stmt::Assign { dst_name, val, .. } => match arena.get(*val) {
                // Drop self-assignment `x = x`
                Expr::Reg { name, .. } if name == dst_name => Some(None),
                Expr::Binary { op, lhs, rhs } => {
                    if let Expr::Reg { name, .. } = arena.get(*lhs)
                        && name == dst_name
                    {
                        if *op == "+"
                            && let Expr::IntLit {
                                value: 1,
                                res_comment: None,
                            } = arena.get(*rhs)
                        {
                            Some(Some(Stmt::IncDec {
                                dst_name: dst_name.clone(),
                                is_inc: true,
                            }))
                        } else if *op == "-"
                            && let Expr::IntLit {
                                value: 1,
                                res_comment: None,
                            } = arena.get(*rhs)
                        {
                            Some(Some(Stmt::IncDec {
                                dst_name: dst_name.clone(),
                                is_inc: false,
                            }))
                        } else if matches!(
                            *op,
                            "+" | "-" | "*" | "/" | "%" | "&" | "|" | "^" | "<<" | ">>"
                        ) {
                            Some(Some(Stmt::CompoundAssign {
                                dst_name: dst_name.clone(),
                                op,
                                rhs: *rhs,
                            }))
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                }
                _ => None,
            },
            _ => None,
        };

        match replacement {
            Some(None) => {
                block.stmts.remove(i);
            }
            Some(Some(new_stmt)) => {
                block.stmts[i] = new_stmt;
                i += 1;
            }
            None => i += 1,
        }
    }
}

/// Cross-block type propagation pass: resolves untyped (`var`) local declarations to concrete
/// Java types inferred from literals, casts, constructors, arrays, and cross-block assignments.
fn infer_cross_block_types(arena: &IrArena, blocks: &mut [LiftedBlock]) {
    let mut var_types: HashMap<String, String> = HashMap::new();

    for _pass in 0..2 {
        for block in blocks.iter_mut() {
            for stmt in &mut block.stmts {
                if let Stmt::Assign { dst_name, ty, val } = stmt {
                    if let Some(existing) = ty.as_ref().filter(|t| *t != "var" && !t.is_empty()) {
                        var_types
                            .entry(dst_name.clone())
                            .or_insert_with(|| existing.clone());
                    } else if let Some(inferred) = infer_expr_type(arena, *val, &var_types) {
                        var_types
                            .entry(dst_name.clone())
                            .or_insert_with(|| inferred.clone());
                        *ty = Some(inferred);
                    }
                }
            }
        }
    }
}

fn infer_expr_type(
    arena: &IrArena,
    id: ExprId,
    var_types: &HashMap<String, String>,
) -> Option<String> {
    match arena.get(id) {
        Expr::StrLit(_) | Expr::StringConcat(_) => Some("String".into()),
        Expr::BoolLit(_) | Expr::InstanceOf { .. } => Some("boolean".into()),
        Expr::IntLit { .. } | Expr::ArrayLen(_) => Some("int".into()),
        Expr::FloatLit(_) => Some("float".into()),
        Expr::DoubleLit(_) => Some("double".into()),
        Expr::ClassLit(_) => Some("Class<?>".into()),
        Expr::Cast { ty, .. } | Expr::NewInstance(ty) => Some(ty.clone()),
        Expr::NewArray { elem_ty, .. }
        | Expr::FilledNewArray { elem_ty, .. }
        | Expr::StaticArrayInit { elem_ty, .. } => Some(format!("{elem_ty}[]")),
        Expr::Reg { name } => var_types.get(name).cloned(),
        Expr::Unary { op, rhs } => {
            if *op == "!" {
                Some("boolean".into())
            } else {
                infer_expr_type(arena, *rhs, var_types)
            }
        }
        Expr::Binary { op, lhs, rhs } => {
            if matches!(*op, "==" | "!=" | "<" | "<=" | ">" | ">=" | "&&" | "||") {
                Some("boolean".into())
            } else {
                infer_expr_type(arena, *lhs, var_types)
                    .or_else(|| infer_expr_type(arena, *rhs, var_types))
            }
        }
        _ => None,
    }
}
