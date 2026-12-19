//! Cytron SSA transformation, pruned Phi placement, useless-Phi elimination,
//! JADX-inspired bidirectional type-bounds inference, and Union-Find SSA coalescing
//! for `fe-decompiler-1.0`.
//!
//! Reference architecture: `jadx-core` `SSATransform` + `TypeInferenceVisitor` + `FixTypesVisitor`.

use crate::dom::DomInfo;
use crate::ir::{
    Expr, ExprId, IrArena, LiftedBlock, Stmt, Terminator, is_reference_type, suggested_var_base,
    types_compatible,
};
use dex_core::ControlFlowGraph;
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Debug, Clone)]
struct PhiNode {
    reg: u16,
    dst_ssa: usize,
    args: Vec<(usize, usize)>, // (pred_bid, ssa_var_id)
    alive: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TypeBound {
    /// Concrete Java type (short name: `String`, `Map`, `boolean`, `int`, `byte[]`, ...)
    Concrete(String),
    /// `0` literal: compatible with `null`, `false`, `0`, `0.0f`, `0.0`
    ZeroConst,
    /// `1` literal: compatible with `true`, `1`
    BoolOrInt,
    /// General integer literal (could also be float/double bit pattern if bound says float/double)
    IntOrBitConst,
    /// Reference-type hint (e.g. null comparison or monitor/throw)
    AnyRef,
}

#[derive(Debug, Clone)]
struct SsaVarInfo {
    reg: u16,
    is_param_entry: bool,
    fixed_name: Option<String>,
    immutable_type: Option<String>,
    assign_bounds: Vec<TypeBound>,
    use_bounds: Vec<TypeBound>,
    solved_type: Option<String>,
}

/// Union-Find (disjoint-set union) for SSA Phi coalescing and variable naming.
struct Dsu {
    parent: Vec<usize>,
}

impl Dsu {
    fn new(n: usize) -> Self {
        Self {
            parent: (0..n).collect(),
        }
    }

    fn find(&mut self, mut x: usize) -> usize {
        while self.parent[x] != x {
            let gp = self.parent[self.parent[x]];
            self.parent[x] = gp;
            x = gp;
        }
        x
    }

    fn union(&mut self, a: usize, b: usize) {
        let ra = self.find(a);
        let rb = self.find(b);
        if ra != rb {
            // Keep lower id as canonical root so entry params naturally anchor their group
            if ra < rb {
                self.parent[rb] = ra;
            } else {
                self.parent[ra] = rb;
            }
        }
    }
}

/// Runs the full `fe-decompiler-1.0` SSA + Phi + Bidirectional Type Inference + Coalescing pipeline
/// over raw register-lifted blocks (`"%r{N}"`) and rewrites all registers into clean, collision-free
/// Java variable names with globally solved types and type-coerced literals/branch conditions.
pub fn run_ssa_and_type_inference(
    cfg: &ControlFlowGraph,
    dom: &DomInfo,
    arena: &mut IrArena,
    blocks: &mut [LiftedBlock],
    param_names: &HashMap<u16, (String, String)>,
    debug_locals: &HashMap<u16, String>,
    return_type: &str,
) -> HashMap<String, String> {
    let n = blocks.len();
    if n == 0 {
        return HashMap::new();
    }

    // Fast-path: acyclic single-block CFG can never have Phi nodes; skip liveness & DF placement.
    let single_acyclic = n == 1
        && cfg.blocks[0].succs.is_empty()
        && cfg.blocks[0].exception_succs.is_empty();

    let mut block_phis = if single_acyclic {
        vec![Vec::new()]
    } else {
        // 1. Collect per-block register definitions and exact live-in sets over normal + exception edges.
        let (def_blocks, live_in) = compute_live_vars(cfg, arena, blocks);
        // 2. Place pruned Phi nodes at dominance frontiers where each register is live-in.
        place_phi_nodes(n, dom, &def_blocks, &live_in)
    };

    // 3. Dominator-tree DFS SSA renaming (`%r{reg}` -> `%s{ssa_id}`).
    let mut vars = rename_to_ssa(cfg, dom, arena, blocks, &mut block_phis, param_names);

    // 4. Eliminate dead & trivial Phis (`phi(a, a)` / `phi(a, self)` -> `a`).
    if block_phis.iter().any(|p| !p.is_empty()) {
        eliminate_trivial_phis(arena, blocks, &mut block_phis, vars.len());
    }

    // 5. Bidirectional type-bounds inference across assignments, uses, copies, and Phis.
    let phi_dsu = solve_ssa_types(
        cfg,
        arena,
        blocks,
        &block_phis,
        &mut vars,
        return_type,
    );

    // 5b. SSA-level constant propagation (exact per-version single-def literals before coalescing):
    // Even when D8/R8 reuses a register (`const/4 v4, 0` passed to Kotlin `$default` and later
    // overwritten), its SSA version `%s{id}` is uniquely constant and folds cleanly everywhere.
    if n > 1 || blocks[0].stmts.len() > 1 {
        propagate_ssa_constants(arena, blocks, &block_phis, &vars);
    }

    // 6. Coalesce SSA versions into final collision-free Java variable names and rewrite IR.
    coalesce_and_rewrite(
        arena,
        blocks,
        &block_phis,
        &vars,
        phi_dsu,
        param_names,
        debug_locals,
    )
}

fn parse_raw_reg(s: &str) -> Option<u16> {
    s.strip_prefix("%r")?.parse::<u16>().ok()
}

fn parse_ssa_id(s: &str) -> Option<usize> {
    s.strip_prefix("%s")?.parse::<usize>().ok()
}

fn collect_expr_raw_regs(arena: &IrArena, id: ExprId, out: &mut HashSet<u16>) {
    match arena.get(id) {
        Expr::Reg { name } => {
            if let Some(r) = parse_raw_reg(name) {
                out.insert(r);
            }
        }
        Expr::Unary { rhs, .. }
        | Expr::Cast { val: rhs, .. }
        | Expr::InstanceOf { val: rhs, .. }
        | Expr::ArrayLen(rhs)
        | Expr::NewArray { len: rhs, .. } => collect_expr_raw_regs(arena, *rhs, out),
        Expr::Binary { lhs, rhs, .. }
        | Expr::Compare { lhs, rhs }
        | Expr::ArrayGet { arr: lhs, idx: rhs } => {
            collect_expr_raw_regs(arena, *lhs, out);
            collect_expr_raw_regs(arena, *rhs, out);
        }
        Expr::StringConcat(parts)
        | Expr::FilledNewArray {
            elements: parts, ..
        } => {
            for &p in parts {
                collect_expr_raw_regs(arena, p, out);
            }
        }
        Expr::FieldGet { receiver, .. } => {
            if let Some(r) = receiver {
                collect_expr_raw_regs(arena, *r, out);
            }
        }
        Expr::Call { receiver, args, .. } => {
            if let Some(r) = receiver {
                collect_expr_raw_regs(arena, *r, out);
            }
            for &a in args {
                collect_expr_raw_regs(arena, a, out);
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

fn collect_stmt_raw_reads(arena: &IrArena, stmt: &Stmt, out: &mut HashSet<u16>) {
    match stmt {
        Stmt::Assign { val, .. } => collect_expr_raw_regs(arena, *val, out),
        Stmt::CompoundAssign { dst_name, rhs, .. } => {
            if let Some(r) = parse_raw_reg(dst_name) {
                out.insert(r);
            }
            collect_expr_raw_regs(arena, *rhs, out);
        }
        Stmt::IncDec { dst_name, .. } => {
            if let Some(r) = parse_raw_reg(dst_name) {
                out.insert(r);
            }
        }
        Stmt::FieldPut { receiver, val, .. } => {
            if let Some(r) = receiver {
                collect_expr_raw_regs(arena, *r, out);
            }
            collect_expr_raw_regs(arena, *val, out);
        }
        Stmt::ArrayPut { arr, idx, val } => {
            collect_expr_raw_regs(arena, *arr, out);
            collect_expr_raw_regs(arena, *idx, out);
            collect_expr_raw_regs(arena, *val, out);
        }
        Stmt::Eval(e) | Stmt::Throw(e) | Stmt::MonitorEnter(e) | Stmt::MonitorExit(e) => {
            collect_expr_raw_regs(arena, *e, out);
        }
        Stmt::Return(Some(e)) => collect_expr_raw_regs(arena, *e, out),
        Stmt::Return(None) | Stmt::CatchBind { .. } | Stmt::Comment(_) => {}
    }
}

fn stmt_def_raw_reg(stmt: &Stmt) -> Option<u16> {
    match stmt {
        Stmt::Assign { dst_name, .. }
        | Stmt::CompoundAssign { dst_name, .. }
        | Stmt::IncDec { dst_name, .. }
        | Stmt::CatchBind { dst_name } => parse_raw_reg(dst_name),
        _ => None,
    }
}

fn compute_live_vars(
    cfg: &ControlFlowGraph,
    arena: &IrArena,
    blocks: &[LiftedBlock],
) -> (BTreeMap<u16, Vec<usize>>, Vec<HashSet<u16>>) {
    let n = blocks.len();
    let mut def_blocks: BTreeMap<u16, Vec<usize>> = BTreeMap::new();
    let mut use_before_def: Vec<HashSet<u16>> = vec![HashSet::new(); n];
    let mut def_set: Vec<HashSet<u16>> = vec![HashSet::new(); n];

    let mut reads = HashSet::new();
    for (bid, blk) in blocks.iter().enumerate() {
        let mut defined = HashSet::new();
        let mut uses = HashSet::new();
        for st in &blk.stmts {
            reads.clear();
            collect_stmt_raw_reads(arena, st, &mut reads);
            for &r in &reads {
                if !defined.contains(&r) {
                    uses.insert(r);
                }
            }
            if let Some(r) = stmt_def_raw_reg(st)
                && defined.insert(r)
            {
                def_blocks.entry(r).or_default().push(bid);
            }
        }
        reads.clear();
        match &blk.terminator {
            Terminator::CondBranch { lhs, rhs, .. } => {
                collect_expr_raw_regs(arena, *lhs, &mut reads);
                if let Some(r) = rhs {
                    collect_expr_raw_regs(arena, *r, &mut reads);
                }
            }
            Terminator::Switch { expr, .. } => {
                collect_expr_raw_regs(arena, *expr, &mut reads);
            }
            _ => {}
        }
        for &r in &reads {
            if !defined.contains(&r) {
                uses.insert(r);
            }
        }
        use_before_def[bid] = uses;
        def_set[bid] = defined;
    }

    let mut live_in: Vec<HashSet<u16>> = use_before_def.clone();
    let mut live_out: Vec<HashSet<u16>> = vec![HashSet::new(); n];

    for _iter in 0..40 {
        let mut changed = false;
        for bid in (0..n).rev() {
            let mut out = HashSet::new();
            if let Some(cb) = cfg.blocks.get(bid) {
                for &s in &cb.succs {
                    if s < n {
                        out.extend(live_in[s].iter().copied());
                    }
                }
                for e in &cb.exception_succs {
                    if e.target_block < n {
                        out.extend(live_in[e.target_block].iter().copied());
                    }
                }
            }
            let mut new_in = use_before_def[bid].clone();
            for &r in &out {
                if !def_set[bid].contains(&r) {
                    new_in.insert(r);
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

    (def_blocks, live_in)
}

fn place_phi_nodes(
    n: usize,
    dom: &DomInfo,
    def_blocks: &BTreeMap<u16, Vec<usize>>,
    live_in: &[HashSet<u16>],
) -> Vec<Vec<PhiNode>> {
    let mut block_phis: Vec<Vec<PhiNode>> = vec![Vec::new(); n];

    for (&reg, defs) in def_blocks {
        let mut has_phi = vec![false; n];
        let mut in_work = vec![false; n];
        let mut work: Vec<usize> = Vec::with_capacity(defs.len());
        for &b in defs {
            if b < n && !in_work[b] {
                in_work[b] = true;
                work.push(b);
            }
        }
        while let Some(b) = work.pop() {
            for &df in &dom.dom_frontier[b] {
                if df < n && !has_phi[df] && live_in[df].contains(&reg) {
                    has_phi[df] = true;
                    block_phis[df].push(PhiNode {
                        reg,
                        dst_ssa: 0,
                        args: Vec::new(),
                        alive: true,
                    });
                    if !in_work[df] {
                        in_work[df] = true;
                        work.push(df);
                    }
                }
            }
        }
    }

    block_phis
}

fn rewrite_expr_regs(
    arena: &mut IrArena,
    id: ExprId,
    map_fn: &mut impl FnMut(&str) -> Option<String>,
) -> ExprId {
    match arena.get(id) {
        Expr::IntLit { .. }
        | Expr::FloatLit(_)
        | Expr::DoubleLit(_)
        | Expr::BoolLit(_)
        | Expr::NullLit
        | Expr::StrLit(_)
        | Expr::ClassLit(_)
        | Expr::NewInstance(_)
        | Expr::StaticArrayInit { .. } => return id,
        Expr::Reg { name } => {
            return if let Some(new_name) = map_fn(name) {
                arena.alloc(Expr::Reg { name: new_name })
            } else {
                id
            };
        }
        _ => {}
    }
    match arena.get(id).clone() {
        Expr::Reg { .. } => id,
        Expr::Unary { op, rhs } => {
            let nr = rewrite_expr_regs(arena, rhs, map_fn);
            if nr != rhs {
                arena.alloc(Expr::Unary { op, rhs: nr })
            } else {
                id
            }
        }
        Expr::Binary { op, lhs, rhs } => {
            let nl = rewrite_expr_regs(arena, lhs, map_fn);
            let nr = rewrite_expr_regs(arena, rhs, map_fn);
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
            let nl = rewrite_expr_regs(arena, lhs, map_fn);
            let nr = rewrite_expr_regs(arena, rhs, map_fn);
            if nl != lhs || nr != rhs {
                arena.alloc(Expr::Compare { lhs: nl, rhs: nr })
            } else {
                id
            }
        }
        Expr::Cast { ty, val } => {
            let nv = rewrite_expr_regs(arena, val, map_fn);
            if nv != val {
                arena.alloc(Expr::Cast { ty, val: nv })
            } else {
                id
            }
        }
        Expr::InstanceOf { val, ty } => {
            let nv = rewrite_expr_regs(arena, val, map_fn);
            if nv != val {
                arena.alloc(Expr::InstanceOf { val: nv, ty })
            } else {
                id
            }
        }
        Expr::ArrayLen(v) => {
            let nv = rewrite_expr_regs(arena, v, map_fn);
            if nv != v {
                arena.alloc(Expr::ArrayLen(nv))
            } else {
                id
            }
        }
        Expr::ArrayGet { arr, idx } => {
            let na = rewrite_expr_regs(arena, arr, map_fn);
            let ni = rewrite_expr_regs(arena, idx, map_fn);
            if na != arr || ni != idx {
                arena.alloc(Expr::ArrayGet { arr: na, idx: ni })
            } else {
                id
            }
        }
        Expr::NewArray { elem_ty, len } => {
            let nl = rewrite_expr_regs(arena, len, map_fn);
            if nl != len {
                arena.alloc(Expr::NewArray { elem_ty, len: nl })
            } else {
                id
            }
        }
        Expr::StringConcat(parts) => {
            let mut changed = false;
            let mut new_parts = Vec::with_capacity(parts.len());
            for p in parts {
                let np = rewrite_expr_regs(arena, p, map_fn);
                if np != p {
                    changed = true;
                }
                new_parts.push(np);
            }
            if changed {
                arena.alloc(Expr::StringConcat(new_parts))
            } else {
                id
            }
        }
        Expr::FilledNewArray { elem_ty, elements } => {
            let mut changed = false;
            let mut new_elems = Vec::with_capacity(elements.len());
            for e in elements {
                let ne = rewrite_expr_regs(arena, e, map_fn);
                if ne != e {
                    changed = true;
                }
                new_elems.push(ne);
            }
            if changed {
                arena.alloc(Expr::FilledNewArray {
                    elem_ty,
                    elements: new_elems,
                })
            } else {
                id
            }
        }
        Expr::FieldGet {
            receiver,
            owner,
            name,
        } => {
            let nr = receiver.map(|r| rewrite_expr_regs(arena, r, map_fn));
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
            let nr = receiver.map(|r| rewrite_expr_regs(arena, r, map_fn));
            let mut changed = nr != receiver;
            let mut new_args = Vec::with_capacity(args.len());
            for a in args {
                let na = rewrite_expr_regs(arena, a, map_fn);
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
        Expr::IntLit { .. }
        | Expr::FloatLit(_)
        | Expr::DoubleLit(_)
        | Expr::BoolLit(_)
        | Expr::NullLit
        | Expr::StrLit(_)
        | Expr::ClassLit(_)
        | Expr::NewInstance(_)
        | Expr::StaticArrayInit { .. } => id,
    }
}

fn rewrite_stmt_reads(
    arena: &mut IrArena,
    stmt: &mut Stmt,
    map_fn: &mut impl FnMut(&str) -> Option<String>,
) {
    match stmt {
        Stmt::Assign { val, .. } => {
            *val = rewrite_expr_regs(arena, *val, map_fn);
        }
        Stmt::CompoundAssign { rhs, .. } => {
            *rhs = rewrite_expr_regs(arena, *rhs, map_fn);
        }
        Stmt::FieldPut { receiver, val, .. } => {
            if let Some(r) = receiver {
                *r = rewrite_expr_regs(arena, *r, map_fn);
            }
            *val = rewrite_expr_regs(arena, *val, map_fn);
        }
        Stmt::ArrayPut { arr, idx, val } => {
            *arr = rewrite_expr_regs(arena, *arr, map_fn);
            *idx = rewrite_expr_regs(arena, *idx, map_fn);
            *val = rewrite_expr_regs(arena, *val, map_fn);
        }
        Stmt::Eval(e) | Stmt::Throw(e) | Stmt::MonitorEnter(e) | Stmt::MonitorExit(e) => {
            *e = rewrite_expr_regs(arena, *e, map_fn);
        }
        Stmt::Return(Some(e)) => {
            *e = rewrite_expr_regs(arena, *e, map_fn);
        }
        Stmt::Return(None) | Stmt::IncDec { .. } | Stmt::CatchBind { .. } | Stmt::Comment(_) => {}
    }
}

fn rewrite_term_reads(
    arena: &mut IrArena,
    term: &mut Terminator,
    map_fn: &mut impl FnMut(&str) -> Option<String>,
) {
    match term {
        Terminator::CondBranch { lhs, rhs, .. } => {
            *lhs = rewrite_expr_regs(arena, *lhs, map_fn);
            if let Some(r) = rhs {
                *r = rewrite_expr_regs(arena, *r, map_fn);
            }
        }
        Terminator::Switch { expr, .. } => {
            *expr = rewrite_expr_regs(arena, *expr, map_fn);
        }
        _ => {}
    }
}

fn rename_to_ssa(
    cfg: &ControlFlowGraph,
    dom: &DomInfo,
    arena: &mut IrArena,
    blocks: &mut [LiftedBlock],
    block_phis: &mut [Vec<PhiNode>],
    param_names: &HashMap<u16, (String, String)>,
) -> Vec<SsaVarInfo> {
    let n = blocks.len();
    let mut vars: Vec<SsaVarInfo> = Vec::new();
    let mut init_env: HashMap<u16, usize> = HashMap::new();

    // Sort param regs deterministically so entry SSA IDs are lowest and stable
    let mut sorted_params: Vec<(u16, &(String, String))> =
        param_names.iter().map(|(&r, v)| (r, v)).collect();
    sorted_params.sort_by_key(|(r, _)| *r);

    for (reg, (pname, pty)) in sorted_params {
        let id = vars.len();
        vars.push(SsaVarInfo {
            reg,
            is_param_entry: true,
            fixed_name: Some(pname.clone()),
            immutable_type: Some(pty.clone()),
            assign_bounds: vec![TypeBound::Concrete(pty.clone())],
            use_bounds: Vec::new(),
            solved_type: Some(pty.clone()),
        });
        init_env.insert(reg, id);
    }

    // Bind initial entry-param args into any Phi at block 0 (when entry block is itself a loop header)
    for phi in &mut block_phis[0] {
        if let Some(&v) = init_env.get(&phi.reg) {
            phi.args.push((usize::MAX, v));
        }
    }

    let mut visited = vec![false; n];
    let mut stack: Vec<(usize, HashMap<u16, usize>)> = vec![(0, init_env.clone())];

    while let Some((bid, mut env)) = stack.pop() {
        if bid >= n || visited[bid] {
            continue;
        }
        visited[bid] = true;

        // 1. Allocate SSA destinations for all Phi nodes in `bid`
        for phi in &mut block_phis[bid] {
            let id = vars.len();
            vars.push(SsaVarInfo {
                reg: phi.reg,
                is_param_entry: false,
                fixed_name: None,
                immutable_type: None,
                assign_bounds: Vec::new(),
                use_bounds: Vec::new(),
                solved_type: None,
            });
            phi.dst_ssa = id;
            env.insert(phi.reg, id);
        }

        // 2. Rename all reads and defs inside `blocks[bid]`
        for stmt in &mut blocks[bid].stmts {
            rewrite_stmt_reads(arena, stmt, &mut |raw| {
                let r = parse_raw_reg(raw)?;
                let ssa_id = if let Some(&cur) = env.get(&r) {
                    cur
                } else {
                    let id = vars.len();
                    vars.push(SsaVarInfo {
                        reg: r,
                        is_param_entry: false,
                        fixed_name: None,
                        immutable_type: None,
                        assign_bounds: Vec::new(),
                        use_bounds: Vec::new(),
                        solved_type: None,
                    });
                    env.insert(r, id);
                    id
                };
                Some(format!("%s{ssa_id}"))
            });

            match stmt {
                Stmt::Assign { dst_name, .. } | Stmt::CatchBind { dst_name } => {
                    if let Some(r) = parse_raw_reg(dst_name) {
                        let id = vars.len();
                        vars.push(SsaVarInfo {
                            reg: r,
                            is_param_entry: false,
                            fixed_name: None,
                            immutable_type: None,
                            assign_bounds: Vec::new(),
                            use_bounds: Vec::new(),
                            solved_type: None,
                        });
                        env.insert(r, id);
                        *dst_name = format!("%s{id}");
                    }
                }
                _ => {}
            }
        }

        rewrite_term_reads(arena, &mut blocks[bid].terminator, &mut |raw| {
            let r = parse_raw_reg(raw)?;
            let ssa_id = if let Some(&cur) = env.get(&r) {
                cur
            } else {
                let id = vars.len();
                vars.push(SsaVarInfo {
                    reg: r,
                    is_param_entry: false,
                    fixed_name: None,
                    immutable_type: None,
                    assign_bounds: Vec::new(),
                    use_bounds: Vec::new(),
                    solved_type: None,
                });
                env.insert(r, id);
                id
            };
            Some(format!("%s{ssa_id}"))
        });

        // 3. Bind incoming Phi operands on all normal + exception successors
        if let Some(cb) = cfg.blocks.get(bid) {
            let mut succs: Vec<usize> = cb.succs.clone();
            for e in &cb.exception_succs {
                if !succs.contains(&e.target_block) {
                    succs.push(e.target_block);
                }
            }
            for s in succs {
                if s >= n {
                    continue;
                }
                for phi in &mut block_phis[s] {
                    if let Some(&v) = env.get(&phi.reg)
                        && !phi.args.iter().any(|&(p, _)| p == bid)
                    {
                        phi.args.push((bid, v));
                    }
                }
            }
        }

        // 4. Push dominator-tree children in reverse order for deterministic RPO-like DFS
        for &child in dom.dom_children[bid].iter().rev() {
            stack.push((child, env.clone()));
        }
    }

    // Safety pass for unreachable dead blocks so zero raw `%r{N}` tokens remain anywhere
    for bid in 0..n {
        if visited[bid] {
            continue;
        }
        let mut env = init_env.clone();
        for stmt in &mut blocks[bid].stmts {
            rewrite_stmt_reads(arena, stmt, &mut |raw| {
                let r = parse_raw_reg(raw)?;
                let id = *env.entry(r).or_insert_with(|| {
                    let nid = vars.len();
                    vars.push(SsaVarInfo {
                        reg: r,
                        is_param_entry: false,
                        fixed_name: None,
                        immutable_type: None,
                        assign_bounds: Vec::new(),
                        use_bounds: Vec::new(),
                        solved_type: None,
                    });
                    nid
                });
                Some(format!("%s{id}"))
            });
            if let Stmt::Assign { dst_name, .. } | Stmt::CatchBind { dst_name } = stmt
                && let Some(r) = parse_raw_reg(dst_name)
            {
                let id = vars.len();
                vars.push(SsaVarInfo {
                    reg: r,
                    is_param_entry: false,
                    fixed_name: None,
                    immutable_type: None,
                    assign_bounds: Vec::new(),
                    use_bounds: Vec::new(),
                    solved_type: None,
                });
                env.insert(r, id);
                *dst_name = format!("%s{id}");
            }
        }
        rewrite_term_reads(arena, &mut blocks[bid].terminator, &mut |raw| {
            let r = parse_raw_reg(raw)?;
            let id = *env.entry(r).or_insert_with(|| {
                let nid = vars.len();
                vars.push(SsaVarInfo {
                    reg: r,
                    is_param_entry: false,
                    fixed_name: None,
                    immutable_type: None,
                    assign_bounds: Vec::new(),
                    use_bounds: Vec::new(),
                    solved_type: None,
                });
                nid
            });
            Some(format!("%s{id}"))
        });
    }

    vars
}

fn collect_expr_ssa_uses(arena: &IrArena, id: ExprId, counts: &mut [usize]) {
    match arena.get(id) {
        Expr::Reg { name } => {
            if let Some(sid) = parse_ssa_id(name)
                && sid < counts.len()
            {
                counts[sid] += 1;
            }
        }
        Expr::Unary { rhs, .. }
        | Expr::Cast { val: rhs, .. }
        | Expr::InstanceOf { val: rhs, .. }
        | Expr::ArrayLen(rhs)
        | Expr::NewArray { len: rhs, .. } => collect_expr_ssa_uses(arena, *rhs, counts),
        Expr::Binary { lhs, rhs, .. }
        | Expr::Compare { lhs, rhs }
        | Expr::ArrayGet { arr: lhs, idx: rhs } => {
            collect_expr_ssa_uses(arena, *lhs, counts);
            collect_expr_ssa_uses(arena, *rhs, counts);
        }
        Expr::StringConcat(parts)
        | Expr::FilledNewArray {
            elements: parts, ..
        } => {
            for &p in parts {
                collect_expr_ssa_uses(arena, p, counts);
            }
        }
        Expr::FieldGet {
            receiver: Some(r), ..
        } => {
            collect_expr_ssa_uses(arena, *r, counts);
        }
        Expr::FieldGet { receiver: None, .. } => {}
        Expr::Call { receiver, args, .. } => {
            if let Some(r) = receiver {
                collect_expr_ssa_uses(arena, *r, counts);
            }
            for &a in args {
                collect_expr_ssa_uses(arena, a, counts);
            }
        }
        _ => {}
    }
}

fn eliminate_trivial_phis(
    arena: &mut IrArena,
    blocks: &mut [LiftedBlock],
    block_phis: &mut [Vec<PhiNode>],
    num_vars: usize,
) {
    if num_vars == 0 {
        return;
    }
    let mut replacements: HashMap<usize, usize> = HashMap::new();

    for _round in 0..16 {
        let mut uses = vec![0usize; num_vars];
        for blk in blocks.iter() {
            for st in &blk.stmts {
                match st {
                    Stmt::Assign { val, .. }
                    | Stmt::Eval(val)
                    | Stmt::Throw(val)
                    | Stmt::MonitorEnter(val)
                    | Stmt::MonitorExit(val)
                    | Stmt::Return(Some(val)) => collect_expr_ssa_uses(arena, *val, &mut uses),
                    Stmt::FieldPut { receiver, val, .. } => {
                        if let Some(r) = receiver {
                            collect_expr_ssa_uses(arena, *r, &mut uses);
                        }
                        collect_expr_ssa_uses(arena, *val, &mut uses);
                    }
                    Stmt::ArrayPut { arr, idx, val } => {
                        collect_expr_ssa_uses(arena, *arr, &mut uses);
                        collect_expr_ssa_uses(arena, *idx, &mut uses);
                        collect_expr_ssa_uses(arena, *val, &mut uses);
                    }
                    _ => {}
                }
            }
            match &blk.terminator {
                Terminator::CondBranch { lhs, rhs, .. } => {
                    collect_expr_ssa_uses(arena, *lhs, &mut uses);
                    if let Some(r) = rhs {
                        collect_expr_ssa_uses(arena, *r, &mut uses);
                    }
                }
                Terminator::Switch { expr, .. } => collect_expr_ssa_uses(arena, *expr, &mut uses),
                _ => {}
            }
        }
        for phis in block_phis.iter() {
            for phi in phis {
                if !phi.alive {
                    continue;
                }
                for &(_, arg) in &phi.args {
                    if arg != phi.dst_ssa && arg < uses.len() {
                        uses[arg] += 1;
                    }
                }
            }
        }

        let mut changed = false;
        let mut round_map: HashMap<usize, usize> = HashMap::new();

        for phis in block_phis.iter_mut() {
            for phi in phis.iter_mut() {
                if !phi.alive {
                    continue;
                }
                if uses[phi.dst_ssa] == 0 {
                    phi.alive = false;
                    changed = true;
                    continue;
                }
                // Check if all non-self operands agree on a single SSA value
                let mut unique: Option<usize> = None;
                let mut multiple = false;
                for &(_, a) in &phi.args {
                    if a == phi.dst_ssa {
                        continue;
                    }
                    match unique {
                        None => unique = Some(a),
                        Some(prev) if prev == a => {}
                        Some(_) => {
                            multiple = true;
                            break;
                        }
                    }
                }
                if !multiple {
                    phi.alive = false;
                    changed = true;
                    if let Some(rep) = unique {
                        round_map.insert(phi.dst_ssa, rep);
                        replacements.insert(phi.dst_ssa, rep);
                    }
                }
            }
        }

        if !round_map.is_empty() {
            let resolve = |mut v: usize| -> usize {
                for _ in 0..16 {
                    if let Some(&next) = replacements.get(&v)
                        && next != v
                    {
                        v = next;
                    } else {
                        break;
                    }
                }
                v
            };
            for phis in block_phis.iter_mut() {
                for phi in phis.iter_mut() {
                    if phi.alive {
                        for (_, a) in &mut phi.args {
                            *a = resolve(*a);
                        }
                    }
                }
            }
            for blk in blocks.iter_mut() {
                for st in &mut blk.stmts {
                    rewrite_stmt_reads(arena, st, &mut |s| {
                        let sid = parse_ssa_id(s)?;
                        let ns = resolve(sid);
                        (ns != sid).then(|| format!("%s{ns}"))
                    });
                }
                rewrite_term_reads(arena, &mut blk.terminator, &mut |s| {
                    let sid = parse_ssa_id(s)?;
                    let ns = resolve(sid);
                    (ns != sid).then(|| format!("%s{ns}"))
                });
            }
        }

        if !changed {
            break;
        }
    }
}

fn solve_ssa_types(
    cfg: &ControlFlowGraph,
    arena: &mut IrArena,
    blocks: &mut [LiftedBlock],
    block_phis: &[Vec<PhiNode>],
    vars: &mut [SsaVarInfo],
    return_type: &str,
) -> Dsu {
    let num_vars = vars.len();
    let mut phi_dsu = Dsu::new(num_vars);

    // 1. Collect catch-handler exception types per block
    let mut block_catch_ty: HashMap<usize, String> = HashMap::new();
    for cb in &cfg.blocks {
        for edge in &cb.exception_succs {
            if let Some(ref ety) = edge.exception_type {
                let short = crate::ir::short_type_name(ety);
                block_catch_ty.entry(edge.target_block).or_insert(short);
            }
        }
    }

    // 2. Collect assign bounds, use bounds, and copy links (`dst = src`)
    let mut copy_edges: Vec<(usize, usize)> = Vec::new();
    for (bid, blk) in blocks.iter().enumerate() {
        for st in &blk.stmts {
            match st {
                Stmt::Assign { dst_name, ty, val } => {
                    if let Some(sid) = parse_ssa_id(dst_name)
                        && sid < num_vars
                    {
                        if let Some(t) = ty.as_ref().filter(|t| !t.is_empty() && *t != "var") {
                            push_bound(&mut vars[sid].assign_bounds, TypeBound::Concrete(t.clone()));
                        }
                        if let Some(eb) = expr_assign_bound(arena, *val) {
                            push_bound(&mut vars[sid].assign_bounds, eb);
                        }
                        if let Expr::Reg { name } = arena.get(*val)
                            && let Some(src) = parse_ssa_id(name)
                            && src < num_vars
                        {
                            copy_edges.push((sid, src));
                        }
                    }
                    collect_expr_use_bounds(arena, *val, vars);
                }
                Stmt::CatchBind { dst_name } => {
                    if let Some(sid) = parse_ssa_id(dst_name)
                        && sid < num_vars
                    {
                        let ty = block_catch_ty
                            .get(&bid)
                            .cloned()
                            .unwrap_or_else(|| "Throwable".into());
                        push_bound(&mut vars[sid].assign_bounds, TypeBound::Concrete(ty));
                    }
                }
                Stmt::FieldPut {
                    receiver,
                    owner,
                    field_ty,
                    val,
                    ..
                } => {
                    if let Some(r) = receiver {
                        attach_reg_use_bound(arena, *r, TypeBound::Concrete(owner.clone()), vars);
                        collect_expr_use_bounds(arena, *r, vars);
                    }
                    attach_reg_use_bound(arena, *val, TypeBound::Concrete(field_ty.clone()), vars);
                    collect_expr_use_bounds(arena, *val, vars);
                }
                Stmt::ArrayPut { arr, idx, val } => {
                    attach_reg_use_bound(arena, *arr, TypeBound::AnyRef, vars);
                    attach_reg_use_bound(arena, *idx, TypeBound::Concrete("int".into()), vars);
                    collect_expr_use_bounds(arena, *arr, vars);
                    collect_expr_use_bounds(arena, *idx, vars);
                    collect_expr_use_bounds(arena, *val, vars);
                }
                Stmt::Return(Some(val)) => {
                    if return_type != "void" {
                        attach_reg_use_bound(
                            arena,
                            *val,
                            TypeBound::Concrete(return_type.to_string()),
                            vars,
                        );
                    }
                    collect_expr_use_bounds(arena, *val, vars);
                }
                Stmt::Throw(val) => {
                    attach_reg_use_bound(
                        arena,
                        *val,
                        TypeBound::Concrete("Throwable".into()),
                        vars,
                    );
                    collect_expr_use_bounds(arena, *val, vars);
                }
                Stmt::MonitorEnter(val) | Stmt::MonitorExit(val) => {
                    attach_reg_use_bound(arena, *val, TypeBound::AnyRef, vars);
                    collect_expr_use_bounds(arena, *val, vars);
                }
                Stmt::Eval(val) => {
                    collect_expr_use_bounds(arena, *val, vars);
                }
                _ => {}
            }
        }
        match &blk.terminator {
            Terminator::CondBranch { lhs, rhs, .. } => {
                collect_expr_use_bounds(arena, *lhs, vars);
                if let Some(r) = rhs {
                    collect_expr_use_bounds(arena, *r, vars);
                }
            }
            Terminator::Switch { expr, .. } => {
                attach_reg_use_bound(arena, *expr, TypeBound::Concrete("int".into()), vars);
                collect_expr_use_bounds(arena, *expr, vars);
            }
            _ => {}
        }
    }

    // 3. Unite Phi-connected SSA variables in Union-Find and merge bounds across Phi groups + copies
    let mut has_alive_phi = false;
    for phis in block_phis {
        for phi in phis {
            if !phi.alive {
                continue;
            }
            has_alive_phi = true;
            for &(_, a) in &phi.args {
                if a < num_vars {
                    phi_dsu.union(phi.dst_ssa, a);
                }
            }
        }
    }

    // Propagate bounds across copy edges (`dst = src`) & Phi groups (up to 4 iterations, early exit when unchanged)
    if has_alive_phi || !copy_edges.is_empty() {
        for _pass in 0..4 {
            let mut changed = false;
            if has_alive_phi {
                let mut group_bounds: HashMap<usize, Vec<TypeBound>> = HashMap::new();
                for (sid, var) in vars.iter().enumerate().take(num_vars) {
                    let root = phi_dsu.find(sid);
                    let entry = group_bounds.entry(root).or_default();
                    for b in &var.assign_bounds {
                        push_bound(entry, b.clone());
                    }
                    for b in &var.use_bounds {
                        push_bound(entry, b.clone());
                    }
                }
                for (sid, var) in vars.iter_mut().enumerate().take(num_vars) {
                    let root = phi_dsu.find(sid);
                    if let Some(gb) = group_bounds.get(&root) {
                        for b in gb {
                            let before = var.use_bounds.len();
                            push_bound(&mut var.use_bounds, b.clone());
                            if var.use_bounds.len() != before {
                                changed = true;
                            }
                        }
                    }
                }
            }
            for &(dst, src) in &copy_edges {
                let src_b = vars[src].assign_bounds.clone();
                let dst_u = vars[dst].use_bounds.clone();
                for b in src_b {
                    let before = vars[dst].assign_bounds.len();
                    push_bound(&mut vars[dst].assign_bounds, b);
                    if vars[dst].assign_bounds.len() != before {
                        changed = true;
                    }
                }
                for b in dst_u {
                    let before = vars[src].use_bounds.len();
                    push_bound(&mut vars[src].use_bounds, b);
                    if vars[src].use_bounds.len() != before {
                        changed = true;
                    }
                }
            }
            if !changed {
                break;
            }
        }
    }

    // 4. Select best concrete Java type per SSA variable
    for v in vars.iter_mut() {
        if let Some(ref imm) = v.immutable_type {
            v.solved_type = Some(imm.clone());
            continue;
        }
        v.solved_type = select_best_type(&v.assign_bounds, &v.use_bounds);
    }

    // Harmonize solved types across Phi groups (prefer concrete class/boolean/float over `var`/`int` from `0` literal)
    if has_alive_phi {
        let mut group_best: HashMap<usize, String> = HashMap::new();
        for (sid, var) in vars.iter().enumerate().take(num_vars) {
            let root = phi_dsu.find(sid);
            if let Some(ref ty) = var.solved_type {
                group_best
                    .entry(root)
                    .and_modify(|cur| *cur = merge_phi_types(cur, ty))
                    .or_insert_with(|| ty.clone());
            }
        }
        for (sid, var) in vars.iter_mut().enumerate().take(num_vars) {
            if var.immutable_type.is_none() {
                let root = phi_dsu.find(sid);
                if let Some(gt) = group_best.get(&root) {
                    var.solved_type = Some(gt.clone());
                }
            }
        }
    }

    // 5. Apply solved types back to Assign stmts (coercing `0`/`1` literals cleanly) AND CondBranch flags!
    for blk in blocks.iter_mut() {
        for st in &mut blk.stmts {
            if let Stmt::Assign { dst_name, ty, val } = st
                && let Some(sid) = parse_ssa_id(dst_name)
                && sid < num_vars
                && let Some(ref solved) = vars[sid].solved_type
            {
                *ty = Some(solved.clone());
                *val = coerce_literal_by_type(arena, *val, solved);
            }
        }
        if let Terminator::CondBranch {
            lhs,
            rhs: None,
            is_null_cmp,
            is_bool_cmp,
            ..
        } = &mut blk.terminator
            && let Expr::Reg { name } = arena.get(*lhs)
            && let Some(sid) = parse_ssa_id(name)
            && sid < num_vars
            && let Some(ref solved) = vars[sid].solved_type
        {
            if solved == "boolean" {
                *is_bool_cmp = true;
                *is_null_cmp = false;
            } else if is_reference_type(solved) {
                *is_null_cmp = true;
                *is_bool_cmp = false;
            } else if matches!(
                solved.as_str(),
                "int" | "long" | "short" | "byte" | "char" | "float" | "double"
            ) {
                *is_null_cmp = false;
                *is_bool_cmp = false;
            }
        }
    }

    phi_dsu
}

fn push_bound(vec: &mut Vec<TypeBound>, b: TypeBound) {
    if vec.len() < 12 && !vec.contains(&b) {
        vec.push(b);
    }
}

fn attach_reg_use_bound(
    arena: &IrArena,
    eid: ExprId,
    bound: TypeBound,
    vars: &mut [SsaVarInfo],
) {
    if let Expr::Reg { name } = arena.get(eid)
        && let Some(sid) = parse_ssa_id(name)
        && sid < vars.len()
    {
        push_bound(&mut vars[sid].use_bounds, bound);
    }
}

fn expr_assign_bound(arena: &IrArena, eid: ExprId) -> Option<TypeBound> {
    match arena.get(eid) {
        Expr::StrLit(_) | Expr::StringConcat(_) => Some(TypeBound::Concrete("String".into())),
        Expr::BoolLit(_) | Expr::InstanceOf { .. } => Some(TypeBound::Concrete("boolean".into())),
        Expr::FloatLit(_) => Some(TypeBound::Concrete("float".into())),
        Expr::DoubleLit(_) => Some(TypeBound::Concrete("double".into())),
        Expr::ClassLit(_) => Some(TypeBound::Concrete("Class<?>".into())),
        Expr::NullLit => Some(TypeBound::AnyRef),
        Expr::ArrayLen(_) => Some(TypeBound::Concrete("int".into())),
        Expr::Cast { ty, .. } | Expr::NewInstance(ty) => Some(TypeBound::Concrete(ty.clone())),
        Expr::NewArray { elem_ty, .. }
        | Expr::FilledNewArray { elem_ty, .. }
        | Expr::StaticArrayInit { elem_ty, .. } => {
            Some(TypeBound::Concrete(format!("{elem_ty}[]")))
        }
        Expr::IntLit {
            value,
            res_comment: None,
        } => match *value {
            0 => Some(TypeBound::ZeroConst),
            1 => Some(TypeBound::BoolOrInt),
            _ => Some(TypeBound::IntOrBitConst),
        },
        Expr::IntLit {
            res_comment: Some(_),
            ..
        } => Some(TypeBound::Concrete("int".into())),
        _ => None,
    }
}

fn collect_expr_use_bounds(arena: &IrArena, id: ExprId, vars: &mut [SsaVarInfo]) {
    match arena.get(id) {
        Expr::Call {
            receiver,
            owner,
            args,
            arg_types,
            ..
        } => {
            if let Some(r) = *receiver {
                if !owner.is_empty() {
                    attach_reg_use_bound(arena, r, TypeBound::Concrete(owner.clone()), vars);
                }
                collect_expr_use_bounds(arena, r, vars);
            }
            for (idx, &a) in args.iter().enumerate() {
                if let Some(aty) = arg_types.get(idx)
                    && !aty.is_empty()
                {
                    attach_reg_use_bound(arena, a, TypeBound::Concrete(aty.clone()), vars);
                }
                collect_expr_use_bounds(arena, a, vars);
            }
        }
        Expr::FieldGet {
            receiver: Some(r),
            owner,
            ..
        } => {
            if !owner.is_empty() {
                attach_reg_use_bound(arena, *r, TypeBound::Concrete(owner.clone()), vars);
            }
            collect_expr_use_bounds(arena, *r, vars);
        }
        Expr::FieldGet { receiver: None, .. } => {}
        Expr::ArrayGet { arr, idx } => {
            attach_reg_use_bound(arena, *arr, TypeBound::AnyRef, vars);
            attach_reg_use_bound(arena, *idx, TypeBound::Concrete("int".into()), vars);
            collect_expr_use_bounds(arena, *arr, vars);
            collect_expr_use_bounds(arena, *idx, vars);
        }
        Expr::ArrayLen(v) => {
            attach_reg_use_bound(arena, *v, TypeBound::AnyRef, vars);
            collect_expr_use_bounds(arena, *v, vars);
        }
        Expr::NewArray { len, .. } => {
            attach_reg_use_bound(arena, *len, TypeBound::Concrete("int".into()), vars);
            collect_expr_use_bounds(arena, *len, vars);
        }
        Expr::Unary { op, rhs } => {
            if *op == "!" {
                attach_reg_use_bound(arena, *rhs, TypeBound::Concrete("boolean".into()), vars);
            }
            collect_expr_use_bounds(arena, *rhs, vars);
        }
        Expr::Binary { lhs, rhs, .. } | Expr::Compare { lhs, rhs } => {
            collect_expr_use_bounds(arena, *lhs, vars);
            collect_expr_use_bounds(arena, *rhs, vars);
        }
        Expr::Cast { val, .. } | Expr::InstanceOf { val, .. } => {
            collect_expr_use_bounds(arena, *val, vars);
        }
        Expr::StringConcat(parts)
        | Expr::FilledNewArray {
            elements: parts, ..
        } => {
            for &p in parts {
                collect_expr_use_bounds(arena, p, vars);
            }
        }
        _ => {}
    }
}

fn select_best_type(assign_bounds: &[TypeBound], use_bounds: &[TypeBound]) -> Option<String> {
    let mut assign_concrete: Vec<&str> = Vec::new();
    let mut use_concrete: Vec<&str> = Vec::new();
    let mut only_zero_or_bool_lit = !assign_bounds.is_empty();
    let mut has_any_ref = false;

    for b in assign_bounds {
        match b {
            TypeBound::Concrete(t) => {
                assign_concrete.push(t.as_str());
                only_zero_or_bool_lit = false;
            }
            TypeBound::ZeroConst | TypeBound::BoolOrInt => {}
            TypeBound::IntOrBitConst => only_zero_or_bool_lit = false,
            TypeBound::AnyRef => {
                has_any_ref = true;
                only_zero_or_bool_lit = false;
            }
        }
    }
    for b in use_bounds {
        match b {
            TypeBound::Concrete(t) => use_concrete.push(t.as_str()),
            TypeBound::AnyRef => has_any_ref = true,
            _ => {}
        }
    }

    // 1. Concrete reference type from assign (most specific)
    if let Some(&t) = assign_concrete
        .iter()
        .find(|&&t| is_reference_type(t) && t != "Object")
    {
        return Some(t.to_string());
    }
    // 2. Concrete non-int primitive from assign (`boolean`, `long`, `float`, `double`)
    if let Some(&t) = assign_concrete
        .iter()
        .find(|&&t| matches!(t, "boolean" | "long" | "float" | "double"))
    {
        return Some(t.to_string());
    }
    // 3. When assigned a `0`/`1` constant (or untyped), let concrete use bounds disambiguate!
    if assign_concrete.is_empty() || assign_concrete.iter().all(|&t| t == "int" || t == "Object") {
        if let Some(&t) = use_concrete
            .iter()
            .find(|&&t| is_reference_type(t) && t != "Object")
            && (assign_bounds.is_empty()
                || assign_bounds.contains(&TypeBound::ZeroConst)
                || assign_bounds.contains(&TypeBound::AnyRef)
                || assign_concrete.contains(&"Object"))
        {
            return Some(t.to_string());
        }
        if use_concrete.contains(&"boolean")
            && (only_zero_or_bool_lit || assign_bounds.is_empty())
        {
            return Some("boolean".into());
        }
        if let Some(&t) = use_concrete
            .iter()
            .find(|&&t| matches!(t, "float" | "double" | "long"))
            && assign_concrete.is_empty()
        {
            return Some(t.to_string());
        }
    }
    // 4. Fallback to any concrete assign type, then concrete use type, then Object/int
    if let Some(&t) = assign_concrete.first() {
        return Some(t.to_string());
    }
    if let Some(&t) = use_concrete.first() {
        return Some(t.to_string());
    }
    if has_any_ref {
        return Some("Object".into());
    }
    if assign_bounds.iter().any(|b| {
        matches!(
            b,
            TypeBound::ZeroConst | TypeBound::BoolOrInt | TypeBound::IntOrBitConst
        )
    }) {
        return Some("int".into());
    }
    None
}

fn merge_phi_types(a: &str, b: &str) -> String {
    if a == b {
        return a.to_string();
    }
    if a == "var" || a.is_empty() {
        return b.to_string();
    }
    if b == "var" || b.is_empty() {
        return a.to_string();
    }
    // Concrete reference beats generic `Object` or `int` (when one branch assigned `0` = null)
    if is_reference_type(a) && a != "Object" && (b == "Object" || b == "int") {
        return a.to_string();
    }
    if is_reference_type(b) && b != "Object" && (a == "Object" || a == "int") {
        return b.to_string();
    }
    if (a == "boolean" && b == "int") || (b == "boolean" && a == "int") {
        return "boolean".into();
    }
    if is_reference_type(a) && is_reference_type(b) {
        return "Object".into();
    }
    a.to_string()
}

fn coerce_literal_by_type(arena: &mut IrArena, eid: ExprId, expected_ty: &str) -> ExprId {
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

/// Propagates single-definition SSA constant literals (`int`, `bool`, `null`, `float`, `double`)
/// across all blocks BEFORE SSA coalescing re-merges register names.
/// - Safe even when a Dalvik register is reused later in the method (distinct SSA version).
/// - If an SSA constant also feeds an alive `PhiNode`, its reads are substituted with the literal
///   while its defining `Stmt::Assign` is preserved so the Phi keeps its initial value.
fn propagate_ssa_constants(
    arena: &mut IrArena,
    blocks: &mut [LiftedBlock],
    block_phis: &[Vec<PhiNode>],
    vars: &[SsaVarInfo],
) {
    let mut phi_results: HashSet<usize> = HashSet::new();
    let mut phi_args: HashSet<usize> = HashSet::new();
    for phis in block_phis {
        for phi in phis {
            if phi.alive {
                phi_results.insert(phi.dst_ssa);
                for &(_, arg) in &phi.args {
                    phi_args.insert(arg);
                }
            }
        }
    }

    let mut const_defs: HashMap<usize, ExprId> = HashMap::new();
    let mut deref_sids: HashSet<usize> = HashSet::new();
    let mut read_counts: HashMap<usize, usize> = HashMap::new();

    for blk in blocks.iter() {
        for st in &blk.stmts {
            if let Stmt::Assign { dst_name, val, .. } = st
                && let Some(sid) = parse_ssa_id(dst_name)
                && sid < vars.len()
                && !vars[sid].is_param_entry
                && !phi_results.contains(&sid)
                && matches!(
                    arena.get(*val),
                    Expr::IntLit {
                        res_comment: None,
                        ..
                    } | Expr::BoolLit(_)
                        | Expr::NullLit
                        | Expr::FloatLit(_)
                        | Expr::DoubleLit(_)
                )
            {
                const_defs.insert(sid, *val);
            }
            collect_ssa_stmt_reads_and_derefs(arena, st, &mut read_counts, &mut deref_sids);
        }
        match &blk.terminator {
            Terminator::CondBranch { lhs, rhs, .. } => {
                collect_ssa_expr_reads_and_derefs(arena, *lhs, &mut read_counts, &mut deref_sids);
                if let Some(r) = rhs {
                    collect_ssa_expr_reads_and_derefs(arena, *r, &mut read_counts, &mut deref_sids);
                }
            }
            Terminator::Switch { expr, .. } => {
                collect_ssa_expr_reads_and_derefs(arena, *expr, &mut read_counts, &mut deref_sids);
            }
            _ => {}
        }
    }

    if const_defs.is_empty() {
        return;
    }

    let mut subs: HashMap<usize, ExprId> = HashMap::new();
    let mut deletable_defs: HashSet<usize> = HashSet::new();
    for (sid, val_id) in const_defs {
        let uses = read_counts.get(&sid).copied().unwrap_or(0);
        if uses == 0 || uses > 32 {
            continue;
        }
        if matches!(arena.get(val_id), Expr::NullLit) && deref_sids.contains(&sid) {
            continue;
        }
        subs.insert(sid, val_id);
        if !phi_args.contains(&sid) {
            deletable_defs.insert(sid);
        }
    }

    if subs.is_empty() {
        return;
    }

    // Track if any substitution was skipped on a bare `CondBranch` unary `lhs` so we don't drop its def.
    let mut kept_for_cond: HashSet<usize> = HashSet::new();
    for blk in blocks.iter_mut() {
        for st in &mut blk.stmts {
            // Never replace the LHS of an in-place arithmetic def (`%s2 = %s1 + 1` stays readable)
            match st {
                Stmt::Assign { val, .. }
                | Stmt::Eval(val)
                | Stmt::Throw(val)
                | Stmt::MonitorEnter(val)
                | Stmt::MonitorExit(val)
                | Stmt::Return(Some(val)) => {
                    *val = replace_ssa_const_in_expr(arena, *val, &subs);
                }
                Stmt::CompoundAssign { rhs, .. } => {
                    *rhs = replace_ssa_const_in_expr(arena, *rhs, &subs);
                }
                Stmt::FieldPut { receiver, val, .. } => {
                    if let Some(r) = receiver {
                        *r = replace_ssa_const_in_expr(arena, *r, &subs);
                    }
                    *val = replace_ssa_const_in_expr(arena, *val, &subs);
                }
                Stmt::ArrayPut { arr, idx, val } => {
                    *arr = replace_ssa_const_in_expr(arena, *arr, &subs);
                    *idx = replace_ssa_const_in_expr(arena, *idx, &subs);
                    *val = replace_ssa_const_in_expr(arena, *val, &subs);
                }
                _ => {}
            }
        }
        match &mut blk.terminator {
            Terminator::CondBranch { lhs, rhs, .. } => {
                if rhs.is_none()
                    && let Expr::Reg { name } = arena.get(*lhs)
                    && let Some(sid) = parse_ssa_id(name)
                    && subs.contains_key(&sid)
                {
                    kept_for_cond.insert(sid);
                } else {
                    *lhs = replace_ssa_const_in_expr(arena, *lhs, &subs);
                }
                if let Some(r) = rhs {
                    *r = replace_ssa_const_in_expr(arena, *r, &subs);
                }
            }
            Terminator::Switch { expr, .. } => {
                if let Expr::Reg { name } = arena.get(*expr)
                    && let Some(sid) = parse_ssa_id(name)
                    && subs.contains_key(&sid)
                {
                    kept_for_cond.insert(sid);
                } else {
                    *expr = replace_ssa_const_in_expr(arena, *expr, &subs);
                }
            }
            _ => {}
        }
    }

    for sid in kept_for_cond {
        deletable_defs.remove(&sid);
    }
    if !deletable_defs.is_empty() {
        for blk in blocks.iter_mut() {
            blk.stmts.retain(|st| {
                if let Stmt::Assign { dst_name, .. } = st
                    && let Some(sid) = parse_ssa_id(dst_name)
                {
                    !deletable_defs.contains(&sid)
                } else {
                    true
                }
            });
        }
    }
}

fn collect_ssa_stmt_reads_and_derefs(
    arena: &IrArena,
    stmt: &Stmt,
    reads: &mut HashMap<usize, usize>,
    derefs: &mut HashSet<usize>,
) {
    let mut mark_deref = |id: ExprId| {
        if let Expr::Reg { name } = arena.get(id)
            && let Some(sid) = parse_ssa_id(name)
        {
            derefs.insert(sid);
        }
    };
    match stmt {
        Stmt::Assign { val, .. }
        | Stmt::Eval(val)
        | Stmt::Throw(val)
        | Stmt::MonitorEnter(val)
        | Stmt::MonitorExit(val)
        | Stmt::Return(Some(val)) => collect_ssa_expr_reads_and_derefs(arena, *val, reads, derefs),
        Stmt::CompoundAssign { rhs, .. } => {
            collect_ssa_expr_reads_and_derefs(arena, *rhs, reads, derefs);
        }
        Stmt::FieldPut { receiver, val, .. } => {
            if let Some(r) = receiver {
                mark_deref(*r);
                collect_ssa_expr_reads_and_derefs(arena, *r, reads, derefs);
            }
            collect_ssa_expr_reads_and_derefs(arena, *val, reads, derefs);
        }
        Stmt::ArrayPut { arr, idx, val } => {
            mark_deref(*arr);
            collect_ssa_expr_reads_and_derefs(arena, *arr, reads, derefs);
            collect_ssa_expr_reads_and_derefs(arena, *idx, reads, derefs);
            collect_ssa_expr_reads_and_derefs(arena, *val, reads, derefs);
        }
        _ => {}
    }
}

fn collect_ssa_expr_reads_and_derefs(
    arena: &IrArena,
    id: ExprId,
    reads: &mut HashMap<usize, usize>,
    derefs: &mut HashSet<usize>,
) {
    match arena.get(id) {
        Expr::Reg { name } => {
            if let Some(sid) = parse_ssa_id(name) {
                *reads.entry(sid).or_insert(0) += 1;
            }
        }
        Expr::Call { receiver, args, .. } => {
            if let Some(r) = receiver {
                if let Expr::Reg { name } = arena.get(*r)
                    && let Some(sid) = parse_ssa_id(name)
                {
                    derefs.insert(sid);
                }
                collect_ssa_expr_reads_and_derefs(arena, *r, reads, derefs);
            }
            for &a in args {
                collect_ssa_expr_reads_and_derefs(arena, a, reads, derefs);
            }
        }
        Expr::FieldGet {
            receiver: Some(r), ..
        } => {
            if let Expr::Reg { name } = arena.get(*r)
                && let Some(sid) = parse_ssa_id(name)
            {
                derefs.insert(sid);
            }
            collect_ssa_expr_reads_and_derefs(arena, *r, reads, derefs);
        }
        Expr::ArrayGet { arr, idx } => {
            if let Expr::Reg { name } = arena.get(*arr)
                && let Some(sid) = parse_ssa_id(name)
            {
                derefs.insert(sid);
            }
            collect_ssa_expr_reads_and_derefs(arena, *arr, reads, derefs);
            collect_ssa_expr_reads_and_derefs(arena, *idx, reads, derefs);
        }
        Expr::ArrayLen(arr) => {
            if let Expr::Reg { name } = arena.get(*arr)
                && let Some(sid) = parse_ssa_id(name)
            {
                derefs.insert(sid);
            }
            collect_ssa_expr_reads_and_derefs(arena, *arr, reads, derefs);
        }
        Expr::Unary { rhs, .. }
        | Expr::Cast { val: rhs, .. }
        | Expr::InstanceOf { val: rhs, .. }
        | Expr::NewArray { len: rhs, .. } => {
            collect_ssa_expr_reads_and_derefs(arena, *rhs, reads, derefs);
        }
        Expr::Binary { lhs, rhs, .. } | Expr::Compare { lhs, rhs } => {
            collect_ssa_expr_reads_and_derefs(arena, *lhs, reads, derefs);
            collect_ssa_expr_reads_and_derefs(arena, *rhs, reads, derefs);
        }
        Expr::StringConcat(parts)
        | Expr::FilledNewArray {
            elements: parts, ..
        } => {
            for &p in parts {
                collect_ssa_expr_reads_and_derefs(arena, p, reads, derefs);
            }
        }
        _ => {}
    }
}

fn replace_ssa_const_in_expr(
    arena: &mut IrArena,
    id: ExprId,
    subs: &HashMap<usize, ExprId>,
) -> ExprId {
    match arena.get(id) {
        Expr::Reg { name } => {
            if let Some(sid) = parse_ssa_id(name)
                && let Some(&rep) = subs.get(&sid)
            {
                return rep;
            }
            return id;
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
    match arena.get(id).clone() {
        Expr::Unary { op, rhs } => {
            let nr = replace_ssa_const_in_expr(arena, rhs, subs);
            if nr == rhs {
                id
            } else {
                arena.alloc(Expr::Unary { op, rhs: nr })
            }
        }
        Expr::Binary { op, lhs, rhs } => {
            let nl = replace_ssa_const_in_expr(arena, lhs, subs);
            let nr = replace_ssa_const_in_expr(arena, rhs, subs);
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
            let nl = replace_ssa_const_in_expr(arena, lhs, subs);
            let nr = replace_ssa_const_in_expr(arena, rhs, subs);
            if nl == lhs && nr == rhs {
                id
            } else {
                arena.alloc(Expr::Compare { lhs: nl, rhs: nr })
            }
        }
        Expr::Cast { ty, val } => {
            let nv = replace_ssa_const_in_expr(arena, val, subs);
            if nv == val {
                id
            } else {
                arena.alloc(Expr::Cast { ty, val: nv })
            }
        }
        Expr::InstanceOf { val, ty } => {
            let nv = replace_ssa_const_in_expr(arena, val, subs);
            if nv == val {
                id
            } else {
                arena.alloc(Expr::InstanceOf { val: nv, ty })
            }
        }
        Expr::ArrayLen(a) => {
            let na = replace_ssa_const_in_expr(arena, a, subs);
            if na == a {
                id
            } else {
                arena.alloc(Expr::ArrayLen(na))
            }
        }
        Expr::ArrayGet { arr, idx } => {
            let na = replace_ssa_const_in_expr(arena, arr, subs);
            let ni = replace_ssa_const_in_expr(arena, idx, subs);
            if na == arr && ni == idx {
                id
            } else {
                arena.alloc(Expr::ArrayGet { arr: na, idx: ni })
            }
        }
        Expr::NewArray { elem_ty, len } => {
            let nl = replace_ssa_const_in_expr(arena, len, subs);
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
                    let ne = replace_ssa_const_in_expr(arena, e, subs);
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
                    let np = replace_ssa_const_in_expr(arena, p, subs);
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
            let nr = receiver.map(|r| replace_ssa_const_in_expr(arena, r, subs));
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
            let nr = receiver.map(|r| replace_ssa_const_in_expr(arena, r, subs));
            let mut changed = nr != receiver;
            let new_args: Vec<ExprId> = args
                .into_iter()
                .map(|a| {
                    let na = replace_ssa_const_in_expr(arena, a, subs);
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

fn coalesce_and_rewrite(
    arena: &mut IrArena,
    blocks: &mut [LiftedBlock],
    block_phis: &[Vec<PhiNode>],
    vars: &[SsaVarInfo],
    mut dsu: Dsu,
    param_names: &HashMap<u16, (String, String)>,
    debug_locals: &HashMap<u16, String>,
) -> HashMap<String, String> {
    let num_vars = vars.len();

    // Also coalesce straight-line in-place updates of the same register with compatible types
    // (`v1 = v1 + 1` -> stays `v1`, while `p0 = p0.getRequestHeaders()` has incompatible types so stays split!)
    for blk in blocks.iter() {
        for st in &blk.stmts {
            if let Stmt::Assign { dst_name, val, .. } = st
                && let Some(dst_id) = parse_ssa_id(dst_name)
                && dst_id < num_vars
            {
                let maybe_src = match arena.get(*val) {
                    Expr::Binary { lhs, .. } => match arena.get(*lhs) {
                        Expr::Reg { name } => parse_ssa_id(name),
                        _ => None,
                    },
                    _ => None,
                };
                if let Some(src_id) = maybe_src
                    && src_id < num_vars
                    && vars[src_id].reg == vars[dst_id].reg
                    && !vars[src_id].is_param_entry
                {
                    let t1 = vars[src_id].solved_type.as_deref().unwrap_or("int");
                    let t2 = vars[dst_id].solved_type.as_deref().unwrap_or("int");
                    if types_compatible(t1, t2) {
                        dsu.union(src_id, dst_id);
                    }
                }
            }
        }
    }

    // Group SSA vars by canonical DSU root
    let mut groups: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for sid in 0..num_vars {
        groups.entry(dsu.find(sid)).or_default().push(sid);
    }

    // Ensure alive Phis are recorded (prevents dead-code warning on `block_phis`)
    let _alive_phis: usize = block_phis
        .iter()
        .flat_map(|v| v.iter())
        .filter(|p| p.alive)
        .count();

    let mut used_names: HashSet<String> = HashSet::new();
    used_names.insert("this".into());
    for (pname, _) in param_names.values() {
        used_names.insert(pname.clone());
    }

    let mut root_names: HashMap<usize, String> = HashMap::new();
    let mut var_types: HashMap<String, String> = HashMap::new();

    // Index each SSA variable's defining expression so local naming prefers readable semantic
    // identifiers (e.g. `getQueryParameter("url")` -> `url`, `getCanonicalPath()` -> `canonicalPath`)
    // instead of numbered type buckets (`str7`, `str14`, `objArr9`).
    let mut def_exprs: HashMap<usize, ExprId> = HashMap::new();
    for blk in blocks.iter() {
        for st in &blk.stmts {
            if let Stmt::Assign { dst_name, val, .. } = st
                && let Some(sid) = parse_ssa_id(dst_name)
            {
                def_exprs.entry(sid).or_insert(*val);
            }
        }
    }

    for (root, members) in &groups {
        // 1. Entry parameter group keeps its exact parameter name (`this`, Kotlin/debug/type-inferred param name)
        if let Some(param_member) = members.iter().copied().find(|&m| vars[m].is_param_entry) {
            let name = vars[param_member]
                .fixed_name
                .clone()
                .unwrap_or_else(|| format!("p{}", vars[param_member].reg));
            let ty = vars[param_member]
                .solved_type
                .clone()
                .unwrap_or_else(|| "Object".into());
            root_names.insert(*root, name.clone());
            var_types.insert(name, ty);
            continue;
        }

        let reg = vars[*root].reg;
        let ty = members
            .iter()
            .find_map(|&m| vars[m].solved_type.clone())
            .unwrap_or_else(|| "var".into());

        let is_param_reg_split = param_names.contains_key(&reg);

        // JADX-style semantic local naming:
        // 1) DEX `debug_info` local name when available
        // 2) Semantic name inferred from defining call/field (when distinct & informative)
        // 3) Type-inferred camelCase identifier (`jSONObject`, `intent`, `view`, `str`, `i`, `z`, ...)
        // 4) Fallback `v{reg}` only when type is genuinely unknown (`var`).
        let chosen = if let Some(dbg) = debug_locals.get(&reg)
            && !is_param_reg_split
        {
            alloc_unique_name(dbg, &mut used_names)
        } else if let Some(sem) = members
            .iter()
            .filter_map(|m| def_exprs.get(m).copied())
            .find_map(|eid| infer_semantic_local_name(arena, eid, &def_exprs))
        {
            alloc_unique_name(&sem, &mut used_names)
        } else {
            let base = suggested_var_base(&ty);
            if base != "v" {
                alloc_unique_name(&base, &mut used_names)
            } else {
                let vname = format!("v{reg}");
                if used_names.insert(vname.clone()) {
                    vname
                } else {
                    alloc_unique_name("v", &mut used_names)
                }
            }
        };

        root_names.insert(*root, chosen.clone());
        if ty != "var" {
            var_types.insert(chosen, ty);
        }
    }

    // Build final `ssa_id -> Java name` lookup
    let mut ssa_to_name: Vec<String> = Vec::with_capacity(num_vars);
    for (sid, var) in vars.iter().enumerate().take(num_vars) {
        let root = dsu.find(sid);
        let name = root_names
            .get(&root)
            .cloned()
            .unwrap_or_else(|| format!("v{}", var.reg));
        ssa_to_name.push(name);
    }

    // Rewrite every `%s{id}` across all statements, expressions, and terminators!
    for blk in blocks.iter_mut() {
        for st in &mut blk.stmts {
            rewrite_stmt_reads(arena, st, &mut |s| {
                let sid = parse_ssa_id(s)?;
                ssa_to_name.get(sid).cloned()
            });
            match st {
                Stmt::Assign { dst_name, .. } | Stmt::CatchBind { dst_name } => {
                    if let Some(sid) = parse_ssa_id(dst_name)
                        && let Some(final_name) = ssa_to_name.get(sid)
                    {
                        *dst_name = final_name.clone();
                    }
                }
                _ => {}
            }
        }
        rewrite_term_reads(arena, &mut blk.terminator, &mut |s| {
            let sid = parse_ssa_id(s)?;
            ssa_to_name.get(sid).cloned()
        });
    }

    var_types
}

fn alloc_unique_name(base: &str, used: &mut HashSet<String>) -> String {
    if base != "v" && used.insert(base.to_string()) {
        return base.to_string();
    }
    let mut idx = if base == "v" { 0usize } else { 2usize };
    loop {
        let cand = format!("{base}{idx}");
        if used.insert(cand.clone()) {
            return cand;
        }
        idx += 1;
    }
}

fn sanitize_camel_ident(raw: &str) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    let mut cur = String::new();
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            cur.push(ch);
        } else if !cur.is_empty() {
            parts.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        parts.push(cur);
    }
    if parts.is_empty() {
        return None;
    }
    let mut out = String::new();
    for (i, p) in parts.iter().enumerate() {
        let mut chars = p.chars();
        let Some(first) = chars.next() else {
            continue;
        };
        if i == 0 {
            out.push(first.to_ascii_lowercase());
        } else {
            out.push(first.to_ascii_uppercase());
        }
        out.push_str(chars.as_str());
    }
    if out.len() < 2
        || out.len() > 28
        || !out.as_bytes()[0].is_ascii_alphabetic()
        || matches!(
            out.as_str(),
            "abstract"
                | "assert"
                | "boolean"
                | "break"
                | "byte"
                | "case"
                | "catch"
                | "char"
                | "class"
                | "const"
                | "continue"
                | "default"
                | "do"
                | "double"
                | "else"
                | "enum"
                | "extends"
                | "final"
                | "finally"
                | "float"
                | "for"
                | "goto"
                | "if"
                | "implements"
                | "import"
                | "instanceof"
                | "int"
                | "interface"
                | "long"
                | "native"
                | "new"
                | "package"
                | "private"
                | "protected"
                | "public"
                | "return"
                | "short"
                | "static"
                | "strictfp"
                | "super"
                | "switch"
                | "synchronized"
                | "this"
                | "throw"
                | "throws"
                | "transient"
                | "try"
                | "void"
                | "volatile"
                | "while"
                | "true"
                | "false"
                | "null"
                | "var"
        )
    {
        return None;
    }
    Some(out)
}

fn infer_semantic_local_name(
    arena: &IrArena,
    eid: ExprId,
    def_exprs: &HashMap<usize, ExprId>,
) -> Option<String> {
    match arena.get(eid) {
        Expr::Call {
            name,
            args,
            is_ctor,
            ..
        } if !*is_ctor => {
            // Parameterized key lookups (e.g. `getQueryParameter("redirect_url")` -> `redirectUrl`),
            // resolving one SSA def hop when `const-string` has not been inlined yet.
            if matches!(
                name.as_str(),
                "getQueryParameter"
                    | "getStringExtra"
                    | "getIntExtra"
                    | "getBooleanExtra"
                    | "getString"
                    | "optString"
                    | "getHeader"
                    | "getParameter"
                    | "getProperty"
                    | "getAttribute"
            ) && let Some(&arg0) = args.first()
            {
                let lit_expr = match arena.get(arg0) {
                    Expr::StrLit(s) => Some(s.as_str()),
                    Expr::Reg { name: rname } => parse_ssa_id(rname)
                        .and_then(|sid| def_exprs.get(&sid).copied())
                        .and_then(|de| match arena.get(de) {
                            Expr::StrLit(s) => Some(s.as_str()),
                            _ => None,
                        }),
                    _ => None,
                };
                if let Some(s) = lit_expr
                    && let Some(ident) = sanitize_camel_ident(s)
                {
                    return Some(ident);
                }
            }

            if matches!(
                name.as_str(),
                "getClass"
                    | "getValue"
                    | "getObject"
                    | "getInstance"
                    | "getDefault"
                    | "getName"
                    | "getText"
                    | "getString"
            ) {
                return None;
            }
            for prefix in [
                "get", "find", "parse", "load", "read", "open", "create", "build", "opt", "decode",
                "encode",
            ] {
                if let Some(rest) = name.strip_prefix(prefix)
                    && let Some(first) = rest.chars().next()
                    && first.is_ascii_uppercase()
                    && rest.len() >= 3
                    && rest.len() <= 28
                    && rest.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                {
                    // Special concise shortenings for verbose Android getters
                    let compact = rest
                        .replace("Directory", "Dir")
                        .replace("Parameter", "Param");
                    return sanitize_camel_ident(&compact);
                }
            }
            None
        }
        Expr::FieldGet { name, .. }
            if name.len() >= 3
                && name.len() <= 24
                && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                && !name.starts_with("val$")
                && !name.starts_with("this$") =>
        {
            sanitize_camel_ident(name)
        }
        _ => None,
    }
}
