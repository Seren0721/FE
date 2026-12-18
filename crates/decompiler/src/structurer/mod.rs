//! Structured control-flow recovery (`while`, `do-while`, `if`/`else if`/`else`, `switch`,
//! multi-block `try`/`catch`) and idiomatic Java/Kotlin source emission for `fe-decompiler-0.2`.

use crate::dom::DomInfo;
use crate::ir::{
    Expr, IrArena, LiftedBlock, Stmt, Terminator, short_type_name,
};
use dex_core::{ControlFlowGraph, MethodCode};
mod blocks;
mod cfg_analysis;
mod expr_helpers;
mod patterns;

use cfg_analysis::{coalesce_try_regions, compute_hoisted_var_decls, strip_leading_duplicate_lines, strip_trailing_duplicate_lines};
use expr_helpers::{ends_with_unconditional_exit, expr_references_var, strip_trailing_var_init};
use std::collections::{BTreeMap, HashMap, HashSet};

struct StringSwitchMatch {
    str_var: String,
    /// `(literal_value, body_bid)`
    cases: Vec<(String, usize)>,
    /// All intermediate check/dispatch/assign blocks consumed by the lifted switch
    consumed_blocks: Vec<usize>,
    /// Optional dead index initializer variable (`int i = -1;`) to strip from preceding output
    dead_idx_var: Option<String>,
    default_bid: Option<usize>,
    post_switch: Option<usize>,
}

/// Coalesced `try` PC span produced by merging adjacent `code.tries` entries whose catch
/// handler lists are identical and whose intervening gap contains only non-throwing opcodes.
#[derive(Debug, Clone)]
struct MergedTryRegion {
    start_pc: u32,
    end_pc: u32,
}

struct CoroutineSwitchMatch {
    disc_expr: String,
    check_blocks: Vec<usize>,
    cases: Vec<(i32, usize)>,
    default_bid: Option<usize>,
}

/// Optional Kotlin `@DebugMetadata` info extracted from `SuspendLambda` / `ContinuationImpl`
/// classes to annotate resume points with original `.kt` line numbers and spilled `L$N` fields.
#[derive(Debug, Clone, Default)]
pub struct CoroutineDebugMeta {
    pub source_file: Option<String>,
    pub resume_lines: Vec<u32>,
    pub spilled_fields: BTreeMap<String, Vec<String>>,
}

/// Metadata for an active enclosing loop so nested loops can emit clean labeled
/// `break loopN;` / `continue loopN;` instead of dangling `// goto L_xxxx;`.
#[derive(Debug, Clone)]
struct LoopFrame {
    header_bid: usize,
    exit_bid: Option<usize>,
    header_pos: usize,
    indent: usize,
    label: Option<String>,
}

pub struct StructuredEmitter<'a> {
    cfg: &'a ControlFlowGraph,
    dom: &'a DomInfo,
    arena: &'a IrArena,
    blocks: &'a [LiftedBlock],
    pc_to_block: BTreeMap<u32, usize>,
    declared_vars: HashSet<String>,
    visited: HashSet<usize>,
    /// Tracks active `synchronized (lock)` regions so matching `MonitorExit` statements are elided.
    in_sync_depth: usize,
    /// Records `iterator_var -> iterable_expr_str` when `Iterator it = col.iterator()` is seen.
    iterator_sources: BTreeMap<String, String>,
    /// Records `len_var -> array_expr_str` when `int len = arr.length` is seen (for array `for-each`).
    array_len_sources: BTreeMap<String, String>,
    /// Known generic type signatures (`"this.field"`, `"field"`, `"param"`, or local var -> `"List<Foo>"`).
    generic_var_types: HashMap<String, String>,
    /// Known array element types (`"strArr"` -> `"String"`) for indexed array `for-each` lifting.
    array_elem_types: HashMap<String, String>,
    /// Enclosing loop exit blocks for structured `break;` recovery.
    loop_exit_stack: Vec<Option<usize>>,
    /// Enclosing loop stack with header/exit blocks and output anchor positions for labeled `break`/`continue`.
    loop_frames: Vec<LoopFrame>,
    /// Counter for lazily allocated loop labels (`loop0`, `loop1`, ...).
    next_loop_label: usize,
    /// True when emitting a Kotlin coroutine `invokeSuspend` state machine.
    is_coroutine_suspend: bool,
    /// Optional `@DebugMetadata` resume-point line numbers for coroutine `invokeSuspend`.
    coroutine_meta: Option<&'a CoroutineDebugMeta>,
    /// Coalesced try regions (merges adjacent D8/R8-split `try_item`s sharing identical handlers).
    merged_tries: Vec<MergedTryRegion>,
    /// JADX `ProcessVariables` minimal-scope hoisted declarations (`lca_block -> [(type, var_name)]`)
    /// for locals assigned across sibling branches or inside `try`/loops and read outside.
    hoisted_decls: BTreeMap<usize, Vec<(String, String)>>,
    /// Recursion guard for bounded acyclic shared-tail region cloning (`DuplicateRegion`).
    tail_clone_depth: usize,
    out: String,
}

impl<'a> StructuredEmitter<'a> {
    #[allow(clippy::too_many_arguments)]
    pub fn emit(
        cfg: &'a ControlFlowGraph,
        dom: &'a DomInfo,
        code: &'a MethodCode,
        arena: &'a IrArena,
        blocks: &'a [LiftedBlock],
        param_names: &HashSet<String>,
        is_void_method: bool,
        is_coroutine_suspend: bool,
        coroutine_meta: Option<&'a CoroutineDebugMeta>,
        initial_generic_types: &HashMap<String, String>,
    ) -> String {
        let mut pc_to_block = BTreeMap::new();
        for b in &cfg.blocks {
            pc_to_block.insert(b.start_pc, b.id);
        }
        let merged_tries = coalesce_try_regions(code);
        let hoisted_decls =
            compute_hoisted_var_decls(cfg, dom, &merged_tries, arena, blocks, param_names);
        let mut emitter = Self {
            cfg,
            dom,
            arena,
            blocks,
            pc_to_block,
            declared_vars: param_names.clone(),
            visited: HashSet::new(),
            in_sync_depth: 0,
            iterator_sources: BTreeMap::new(),
            array_len_sources: BTreeMap::new(),
            generic_var_types: initial_generic_types.clone(),
            array_elem_types: initial_generic_types
                .iter()
                .filter_map(|(k, v)| v.strip_suffix("[]").map(|elem| (k.clone(), elem.to_string())))
                .collect(),
            loop_exit_stack: Vec::new(),
            loop_frames: Vec::new(),
            next_loop_label: 0,
            is_coroutine_suspend,
            coroutine_meta,
            merged_tries,
            hoisted_decls,
            tail_clone_depth: 0,
            out: String::with_capacity(blocks.len().saturating_mul(96) + 64),
        };
        if !cfg.blocks.is_empty() {
            emitter.emit_region(0, None, None, 2, false);
            // Safety net: ensure ZERO forward-reachable non-dead basic blocks (e.g. method tails
            // after complex try/catch or irreducible branches) are ever silently truncated!
            let rpo = dom.rpo.clone();
            let mut exc_handler_starts: HashSet<usize> = HashSet::new();
            for cb in &cfg.blocks {
                for e in &cb.exception_succs {
                    exc_handler_starts.insert(e.target_block);
                }
            }
            for bid in rpo {
                if emitter.visited.contains(&bid) {
                    continue;
                }
                if exc_handler_starts.contains(&bid)
                    && (emitter.is_synthetic_sync_unlock_handler(bid)
                        || emitter.blocks[bid].stmts.is_empty())
                {
                    continue;
                }
                let blk = &emitter.blocks[bid];
                if blk.stmts.is_empty()
                    && matches!(blk.terminator, Terminator::Fallthrough | Terminator::Goto(_))
                {
                    continue;
                }
                emitter.emit_region(bid, None, None, 2, false);
            }
        }
        // Strip redundant trailing `return;` at the end of a void method body.
        if is_void_method && emitter.out.ends_with("        return;\n") {
            let new_len = emitter.out.len() - "        return;\n".len();
            emitter.out.truncate(new_len);
        }
        emitter.out
    }

    fn emit_region(
        &mut self,
        start_bid: usize,
        stop_bid: Option<usize>,
        loop_header: Option<usize>,
        indent: usize,
        inside_try_start: bool,
    ) {
        let mut cur = Some(start_bid);
        let mut guard = 0usize;
        let mut first = true;
        let mut pending_finally_cleanup: Option<(usize, Vec<String>)> = None;

        while let Some(bid) = cur {
            if Some(bid) == stop_bid || guard > self.cfg.blocks.len() * 2 {
                break;
            }
            guard += 1;
            // Only honor deferred `finally` deduplication on the exact `after_try` block;
            // discard immediately if control enters any other block or structured region.
            let active_finally_cleanup = match pending_finally_cleanup.take() {
                Some((expected_bid, lines)) if expected_bid == bid => Some(lines),
                _ => None,
            };

            if Some(bid) == loop_header && self.visited.contains(&bid) {
                break;
            }
            if self.visited.contains(&bid) {
                // Follow up to 4 empty trampoline hops to resolve merge/loop boundaries or shared exits
                let mut resolved_bid = bid;
                let current_loop_exit = self.loop_exit_stack.last().copied().flatten();
                let mut resolved_control = false;
                for _ in 0..4 {
                    if Some(resolved_bid) == stop_bid {
                        resolved_control = true;
                        break;
                    }
                    if Some(resolved_bid) == loop_header {
                        if stop_bid != loop_header && stop_bid != current_loop_exit {
                            self.push_indent(indent);
                            self.out.push_str("continue;\n");
                        }
                        resolved_control = true;
                        break;
                    }
                    if current_loop_exit.is_some() && Some(resolved_bid) == current_loop_exit {
                        if stop_bid != current_loop_exit {
                            self.push_indent(indent);
                            self.out.push_str("break;\n");
                        }
                        resolved_control = true;
                        break;
                    }
                    if self.try_emit_outer_loop_jump(resolved_bid, stop_bid, indent) {
                        resolved_control = true;
                        break;
                    }
                    let blk = &self.blocks[resolved_bid];
                    if !blk.stmts.is_empty() {
                        break;
                    }
                    let next_target = match blk.terminator {
                        Terminator::Goto(pc) => self.pc_to_block.get(&pc).copied(),
                        Terminator::Fallthrough => {
                            self.cfg.blocks[resolved_bid].succs.first().copied()
                        }
                        _ => None,
                    };
                    match next_target {
                        Some(nxt) if nxt != resolved_bid => resolved_bid = nxt,
                        _ => break,
                    }
                }
                if resolved_control {
                    break;
                }

                let blk = &self.blocks[resolved_bid];
                // Re-emit small shared tail `return`/`throw` blocks instead of dangling `// goto L_xxxx;`.
                if blk.stmts.len() <= 3
                    && matches!(blk.terminator, Terminator::Return | Terminator::Throw)
                {
                    self.emit_stmts(resolved_bid, indent, false);
                    break;
                }
                // Re-emit small shared assignment/cleanup block leading directly to stop/loop boundary
                // (or a pure 1-2 stmt flag/value assignment jumping to a post-branch join block)
                if blk.stmts.len() <= 3 && !blk.stmts.is_empty() {
                    let target = match blk.terminator {
                        Terminator::Goto(pc) => self.pc_to_block.get(&pc).copied(),
                        Terminator::Fallthrough => {
                            self.cfg.blocks[resolved_bid].succs.first().copied()
                        }
                        _ => None,
                    };
                    if target.is_some()
                        && (target == stop_bid
                            || target == loop_header
                            || (current_loop_exit.is_some() && target == current_loop_exit))
                    {
                        self.emit_stmts(resolved_bid, indent, false);
                        if target == loop_header
                            && stop_bid != loop_header
                            && stop_bid != current_loop_exit
                        {
                            self.push_indent(indent);
                            self.out.push_str("continue;\n");
                        } else if current_loop_exit.is_some()
                            && target == current_loop_exit
                            && stop_bid != current_loop_exit
                        {
                            self.push_indent(indent);
                            self.out.push_str("break;\n");
                        }
                        break;
                    }
                }
                // Bounded acyclic shared-tail region cloning (JADX `DuplicateRegion`):
                // tried BEFORE the `all_assigns + // goto` fallback so shared assignment+return/throw
                // tails (including tails inside an already-open `try`) render cleanly without `// goto`.
                if self.tail_clone_depth < 3
                    && let Some(tail_blocks) = self.collect_cloneable_acyclic_tail(
                        resolved_bid,
                        stop_bid,
                        loop_header,
                        current_loop_exit,
                    )
                {
                    let saved_visited = self.visited.clone();
                    let saved_decls = self.declared_vars.clone();
                    for tb in &tail_blocks {
                        self.visited.remove(tb);
                    }
                    self.tail_clone_depth += 1;
                    self.emit_region(resolved_bid, stop_bid, loop_header, indent, false);
                    self.tail_clone_depth -= 1;
                    self.visited = saved_visited;
                    self.declared_vars = saved_decls;
                    break;
                }
                if blk.stmts.len() <= 2 && !blk.stmts.is_empty() {
                    let target = match blk.terminator {
                        Terminator::Goto(pc) => self.pc_to_block.get(&pc).copied(),
                        Terminator::Fallthrough => {
                            self.cfg.blocks[resolved_bid].succs.first().copied()
                        }
                        _ => None,
                    };
                    let all_assigns = blk
                        .stmts
                        .iter()
                        .all(|s| matches!(s, Stmt::Assign { .. }));
                    if all_assigns && let Some(tgt) = target {
                        self.emit_stmts(resolved_bid, indent, false);
                        if Some(tgt) != stop_bid {
                            self.push_indent(indent);
                            self.out.push_str(&format!(
                                "// goto L_{:04x};\n",
                                self.cfg.blocks[tgt].start_pc
                            ));
                        }
                        break;
                    }
                }
                self.push_indent(indent);
                self.out.push_str(&format!(
                    "// goto L_{:04x};\n",
                    self.cfg.blocks[resolved_bid].start_pc
                ));
                break;
            }

            // 0. `synchronized (lock) { ... }` recovery: block ends with `MonitorEnter(lock)` and
            // transitions into a `try` region whose catchall handler unlocks & rethrows (including
            // D8/R8 self-protected multi-block `[move-exception, monitor-exit] -> [throw]` handlers).
            if let Some((lock_expr, next_bid)) = self.detect_synchronized_entry(bid) {
                self.emit_hoisted_decls_for(bid, indent);
                self.visited.insert(bid);
                // Emit all statements in `bid` EXCEPT the trailing `MonitorEnter`
                self.emit_stmts_slice(bid, self.blocks[bid].stmts.len().saturating_sub(1), indent);
                self.emit_hoisted_decls_for(next_bid, indent);
                let exc_edges = self.cfg.blocks[next_bid].exception_succs.clone();
                let mut sync_unlock_blocks: HashSet<usize> = HashSet::new();
                for edge in &exc_edges {
                    if let Some(chain) = self.collect_synthetic_sync_unlock_blocks(edge.target_block)
                    {
                        sync_unlock_blocks.extend(chain);
                    }
                }
                let raw_try_end = self.find_try_region_end(next_bid);
                let try_end_block = raw_try_end.or(stop_bid);
                let mut after_sync =
                    self.find_post_try_merge(next_bid, try_end_block, &exc_edges, stop_bid);
                if after_sync.is_some_and(|ab| sync_unlock_blocks.contains(&ab)) {
                    after_sync = None;
                }

                self.push_indent(indent);
                self.out.push_str(&format!(
                    "synchronized ({}) {{\n",
                    self.arena.render_expr(lock_expr)
                ));
                let sync_body_start = self.out.len();
                self.in_sync_depth += 1;
                self.emit_scoped_region(next_bid, try_end_block, loop_header, indent + 1, true);
                self.in_sync_depth -= 1;
                let sync_exits = ends_with_unconditional_exit(&self.out[sync_body_start..]);
                self.push_indent(indent);
                self.out.push_str("}\n");
                // Mark every block in the synthetic compiler unlock-rethrow chain visited so it
                // never leaks out as a dangling `catch (Throwable)` or `throw th;`.
                for ub in sync_unlock_blocks {
                    self.visited.insert(ub);
                }
                if sync_exits && after_sync.is_some_and(|ab| self.visited.contains(&ab)) {
                    cur = None;
                } else {
                    cur = after_sync;
                }
                first = false;
                continue;
            }

            // 1. Multi-block `try { ... } catch (...) { ... } finally { ... }` region
            if !(first && inside_try_start)
                && !self.cfg.blocks[bid].exception_succs.is_empty()
                && self.is_try_region_start(bid)
            {
                self.emit_hoisted_decls_for(bid, indent);
                let exc_edges = self.cfg.blocks[bid].exception_succs.clone();
                let try_end_block = self.find_try_region_end(bid).or(stop_bid);
                let after_try =
                    self.find_post_try_merge(bid, try_end_block, &exc_edges, stop_bid);

                self.push_indent(indent);
                self.out.push_str("try {\n");
                let try_body_start = self.out.len();
                self.emit_scoped_region(bid, try_end_block, loop_header, indent + 1, true);
                let try_body_end = self.out.len();
                let try_exits = ends_with_unconditional_exit(&self.out[try_body_start..try_body_end]);
                self.push_indent(indent);
                self.out.push('}');

                let mut seen_handlers = HashSet::new();
                let mut finally_cleanup_lines: Vec<String> = Vec::new();
                let mut all_handlers_exit = true;
                let mut has_finally = false;
                for edge in &exc_edges {
                    if !seen_handlers.insert((edge.target_block, edge.exception_type.clone())) {
                        continue;
                    }
                    let catch_var = self
                        .extract_catch_var_name(edge.target_block)
                        .unwrap_or_else(|| "th".into());
                    // Detect `finally` block: catchall (`exception_type.is_none()`) ending with `throw catch_var`
                    if edge.exception_type.is_none()
                        && self.is_finally_rethrow_handler(edge.target_block, &catch_var)
                    {
                        has_finally = true;
                        self.visited.insert(edge.target_block);
                        self.out.push_str(" finally {\n");
                        let fin_start = self.out.len();
                        let saved_decls = self.declared_vars.clone();
                        let len = self.blocks[edge.target_block].stmts.len();
                        self.emit_stmts_slice(edge.target_block, len.saturating_sub(1), indent + 1);
                        self.declared_vars = saved_decls;
                        let fin_slice = &self.out[fin_start..];
                        finally_cleanup_lines = fin_slice
                            .lines()
                            .map(|l| l.trim().to_string())
                            .filter(|l| !l.is_empty())
                            .collect();
                        self.push_indent(indent);
                        self.out.push('}');
                        continue;
                    }
                    let exc_ty = edge
                        .exception_type
                        .as_deref()
                        .map(short_type_name)
                        .unwrap_or_else(|| "Throwable".into());
                    // Empty catch handler jumping straight to the normal post-try continuation
                    // (e.g., Java enum `$SwitchMap` `try { ... } catch (NoSuchFieldError unused) {}`):
                    // emit an empty catch block instead of swallowing `after_try` inside `catch`!
                    let target_has_catch_bind = matches!(
                        self.blocks[edge.target_block].stmts.first(),
                        Some(Stmt::CatchBind { .. })
                    );
                    let empty_catch_aliasing_merge =
                        Some(edge.target_block) == after_try && !target_has_catch_bind;
                    let empty_catch_bind_only = self.blocks[edge.target_block]
                        .stmts
                        .iter()
                        .all(|s| matches!(s, Stmt::CatchBind { .. }))
                        && match self.blocks[edge.target_block].terminator {
                            Terminator::Fallthrough => {
                                self.cfg.blocks[edge.target_block].succs.first().copied()
                                    == after_try
                            }
                            Terminator::Goto(pc) => {
                                self.pc_to_block.get(&pc).copied() == after_try
                            }
                            _ => false,
                        };
                    if empty_catch_aliasing_merge || empty_catch_bind_only {
                        if empty_catch_bind_only && Some(edge.target_block) != after_try {
                            self.visited.insert(edge.target_block);
                        }
                        let unused_name = if empty_catch_aliasing_merge {
                            "unused"
                        } else {
                            catch_var.as_str()
                        };
                        self.out
                            .push_str(&format!(" catch ({exc_ty} {unused_name}) {{}}"));
                        all_handlers_exit = false;
                        continue;
                    }
                    let saved_decls = self.declared_vars.clone();
                    self.declared_vars.insert(catch_var.clone());
                    self.out
                        .push_str(&format!(" catch ({exc_ty} {catch_var}) {{\n"));
                    let catch_start = self.out.len();
                    self.emit_region(edge.target_block, after_try, loop_header, indent + 1, false);
                    if !ends_with_unconditional_exit(&self.out[catch_start..]) {
                        all_handlers_exit = false;
                    }
                    self.declared_vars = saved_decls;
                    self.push_indent(indent);
                    self.out.push('}');
                }
                self.out.push('\n');

                // JADX `MarkFinallyVisitor`: strip compiler-duplicated normal-path finally cleanup
                // lines right at the tail of `try { ... }` OR at the head of the exact fallthrough
                // block (`after_try`) immediately following `finally { ... }`.
                if !finally_cleanup_lines.is_empty() && try_body_end > try_body_start {
                    let try_text = self.out[try_body_start..try_body_end].to_string();
                    if let Some(trimmed_try) =
                        strip_trailing_duplicate_lines(&try_text, &finally_cleanup_lines)
                    {
                        self.out.replace_range(try_body_start..try_body_end, &trimmed_try);
                    } else if let Some(after_bid) = after_try {
                        pending_finally_cleanup = Some((after_bid, finally_cleanup_lines));
                    }
                }

                // If both `try` and every `catch` handler unconditionally return/throw/break/continue,
                // do not jump to an already-visited `after_try` and emit a dead `// goto L_xxxx;`.
                if try_exits
                    && all_handlers_exit
                    && !has_finally
                    && after_try.is_some_and(|ab| self.visited.contains(&ab))
                {
                    cur = None;
                } else {
                    cur = after_try;
                }
                first = false;
                continue;
            }

            // 2. Natural loop recovery (`while` or `do-while`)
            if Some(bid) != loop_header
                && let Some(loop_body) = self.dom.loop_body_for_header(bid).cloned()
            {
                self.emit_hoisted_decls_for(bid, indent);
                let exit_block = self.find_loop_exit(bid, &loop_body);

                // Case 2a: Header-controlled `while (cond)` loop
                if let Terminator::CondBranch {
                    lhs,
                    rhs,
                    op,
                    neg_op,
                    is_null_cmp,
                    is_bool_cmp,
                    target_pc,
                } = &self.blocks[bid].terminator
                {
                    let target_bid = self.pc_to_block.get(target_pc).copied();
                    let fallthrough_bid = self.cfg.blocks[bid]
                        .succs
                        .iter()
                        .copied()
                        .find(|&s| Some(s) != target_bid);

                    let exits_at_header = target_bid.is_some_and(|t| !loop_body.contains(&t))
                        || fallthrough_bid.is_some_and(|f| !loop_body.contains(&f));

                    if exits_at_header {
                        self.visited.insert(bid);
                        let header_has_stmts = !self.blocks[bid].stmts.is_empty();
                        let target_exits = target_bid.is_some_and(|t| !loop_body.contains(&t));

                        let cond_s =
                            self.arena
                                .render_condition(*lhs, *rhs, op, *is_null_cmp, *is_bool_cmp);
                        let neg_s = self.arena.render_condition(
                            *lhs,
                            *rhs,
                            neg_op,
                            *is_null_cmp,
                            *is_bool_cmp,
                        );

                        let (while_cond, exit_cond, body_entry, after_loop) = if target_exits {
                            (neg_s, cond_s, fallthrough_bid, target_bid)
                        } else {
                            (cond_s, neg_s, target_bid, fallthrough_bid.or(exit_block))
                        };

                        // Only fold into `for-each` / counted `for` when the header block has NO
                        // side-effecting statements that must re-execute on every back-edge!
                        if !header_has_stmts {
                            // Check for enhanced `for (T item : iterable)` pattern on `while (it.hasNext())`
                            // (supports both `T item = (T) it.next();` AND inlined single-use `it.next()`)
                            if let Some(plan) =
                                self.detect_for_each_loop(&while_cond, body_entry, &loop_body)
                            {
                                // Retroactively remove the preceding `Iterator it = iterable.iterator();` line
                                strip_trailing_var_init(&mut self.out, &plan.it_var, ".iterator();");
                                let saved_decls = self.declared_vars.clone();
                                self.declared_vars.insert(plan.item_var.clone());
                                let loop_header_pos = self.out.len();
                                self.push_indent(indent);
                                self.out.push_str(&format!(
                                    "for ({} {} : {}) {{\n",
                                    plan.item_ty, plan.item_var, plan.iterable_str
                                ));
                                self.visited.insert(plan.body_bid);
                                let body_out_start = self.out.len();
                                if plan.skip_first_stmt {
                                    self.emit_stmts_from(plan.body_bid, 1, indent + 1);
                                } else {
                                    self.emit_stmts_from(plan.body_bid, 0, indent + 1);
                                }
                                if let Some(ref replace_from) = plan.inline_replace {
                                    let rendered_slice = self.out[body_out_start..].to_string();
                                    let replaced =
                                        rendered_slice.replacen(replace_from, &plan.item_var, 1);
                                    self.out.replace_range(body_out_start.., &replaced);
                                }
                                self.push_loop_frame(bid, after_loop, loop_header_pos, indent);
                                let next_after_body = self.follow_block_terminator(
                                    plan.body_bid,
                                    after_loop,
                                    Some(bid),
                                    indent + 1,
                                );
                                if let Some(nb) = next_after_body {
                                    self.emit_region(nb, after_loop, Some(bid), indent + 1, false);
                                }
                                self.declared_vars = saved_decls;
                                self.push_indent(indent);
                                self.out.push_str("}\n");
                                self.pop_loop_frame();
                                cur = after_loop;
                                first = false;
                                continue;
                            }

                            // Check for counted `for ( ; cond ; step)` — and upgrade to indexed array
                            // `for (T elem : arr)` when the loop index is only used to load `arr[i]`!
                            if let Some((latch_bid, step_str)) =
                                self.detect_for_loop_step(bid, &loop_body, body_entry)
                            {
                                if let Some(arr_plan) = self.detect_array_for_each(
                                    &while_cond,
                                    &step_str,
                                    body_entry,
                                    latch_bid,
                                    &loop_body,
                                    after_loop,
                                ) {
                                    strip_trailing_var_init(&mut self.out, &arr_plan.idx_var, " = 0;");
                                    if let Some(ref lv) = arr_plan.len_var {
                                        strip_trailing_var_init(&mut self.out, lv, ".length;");
                                    }
                                    let saved_decls = self.declared_vars.clone();
                                    self.declared_vars.insert(arr_plan.item_var.clone());
                                    let loop_header_pos = self.out.len();
                                    self.push_indent(indent);
                                    self.out.push_str(&format!(
                                        "for ({} {} : {}) {{\n",
                                        arr_plan.item_ty, arr_plan.item_var, arr_plan.arr_expr
                                    ));
                                    self.push_loop_frame(bid, after_loop, loop_header_pos, indent);
                                    self.visited.insert(arr_plan.body_bid);
                                    let body_out_start = self.out.len();
                                    let start_stmt = usize::from(arr_plan.skip_first_stmt);
                                    if arr_plan.body_bid == latch_bid {
                                        let len = self.blocks[latch_bid].stmts.len();
                                        self.emit_stmts_range(
                                            latch_bid,
                                            start_stmt,
                                            len.saturating_sub(1),
                                            indent + 1,
                                        );
                                    } else {
                                        self.emit_stmts_from(arr_plan.body_bid, start_stmt, indent + 1);
                                        let next_after_body = self.follow_block_terminator(
                                            arr_plan.body_bid,
                                            Some(latch_bid),
                                            Some(bid),
                                            indent + 1,
                                        );
                                        if let Some(nb) = next_after_body {
                                            self.emit_region(
                                                nb,
                                                Some(latch_bid),
                                                Some(bid),
                                                indent + 1,
                                                false,
                                            );
                                        }
                                        if !self.visited.contains(&latch_bid) {
                                            self.visited.insert(latch_bid);
                                            let len = self.blocks[latch_bid].stmts.len();
                                            self.emit_stmts_slice(
                                                latch_bid,
                                                len.saturating_sub(1),
                                                indent + 1,
                                            );
                                        }
                                    }
                                    if let Some(ref replace_from) = arr_plan.inline_replace {
                                        let rendered_slice = self.out[body_out_start..].to_string();
                                        let replaced = rendered_slice
                                            .replacen(replace_from, &arr_plan.item_var, 1);
                                        self.out.replace_range(body_out_start.., &replaced);
                                    }
                                    self.declared_vars = saved_decls;
                                    self.push_indent(indent);
                                    self.out.push_str("}\n");
                                    self.pop_loop_frame();
                                    cur = after_loop;
                                    first = false;
                                    continue;
                                }

                                let saved_decls = self.declared_vars.clone();
                                let loop_header_pos = self.out.len();
                                self.push_indent(indent);
                                self.out
                                    .push_str(&format!("for (; {while_cond}; {step_str}) {{\n"));
                                self.push_loop_frame(bid, after_loop, loop_header_pos, indent);
                                if let Some(body_start) = body_entry {
                                    if body_start == latch_bid {
                                        self.visited.insert(latch_bid);
                                        let len = self.blocks[latch_bid].stmts.len();
                                        self.emit_stmts_slice(
                                            latch_bid,
                                            len.saturating_sub(1),
                                            indent + 1,
                                        );
                                    } else {
                                        self.emit_region(
                                            body_start,
                                            Some(latch_bid),
                                            Some(bid),
                                            indent + 1,
                                            false,
                                        );
                                        if !self.visited.contains(&latch_bid) {
                                            self.visited.insert(latch_bid);
                                            let len = self.blocks[latch_bid].stmts.len();
                                            self.emit_stmts_slice(
                                                latch_bid,
                                                len.saturating_sub(1),
                                                indent + 1,
                                            );
                                        }
                                    }
                                }
                                self.declared_vars = saved_decls;
                                self.push_indent(indent);
                                self.out.push_str("}\n");
                                self.pop_loop_frame();
                                cur = after_loop;
                                first = false;
                                continue;
                            }

                            let loop_header_pos = self.out.len();
                            self.push_indent(indent);
                            self.out.push_str(&format!("while ({while_cond}) {{\n"));
                            self.push_loop_frame(bid, after_loop, loop_header_pos, indent);
                            if let Some(body_start) = body_entry {
                                self.emit_scoped_region(
                                    body_start,
                                    after_loop,
                                    Some(bid),
                                    indent + 1,
                                    false,
                                );
                            }
                            self.push_indent(indent);
                            self.out.push_str("}\n");
                            self.pop_loop_frame();
                            cur = after_loop;
                            first = false;
                            continue;
                        }

                        // Header block has statements (e.g. `v6 = in.read(buf);`) that MUST execute
                        // on EVERY back-edge iteration!
                        // Pattern A: idiom `while ((v6 = in.read(buf)) != -1)` / `while ((line = br.readLine()) != null)`
                        let inline_assign_cond = if self.blocks[bid].stmts.len() == 1
                            && !*is_bool_cmp
                            && let Stmt::Assign { dst_name, ty, val } = &self.blocks[bid].stmts[0]
                            && let Expr::Reg { name: lhs_name } = self.arena.get(*lhs)
                            && lhs_name == dst_name
                            && !rhs.is_some_and(|r| expr_references_var(self.arena, r, dst_name))
                            && (self.declared_vars.contains(dst_name)
                                || !expr_references_var(self.arena, *val, dst_name))
                        {
                            let cmp_op = if target_exits { *neg_op } else { *op };
                            let rhs_str = match *rhs {
                                Some(r) => self.arena.render_expr(r),
                                None if *is_null_cmp => "null".to_string(),
                                None => "0".to_string(),
                            };
                            let val_str = self.arena.render_expr(*val);
                            Some((
                                dst_name.clone(),
                                ty.clone(),
                                format!("({dst_name} = {val_str}) {cmp_op} {rhs_str}"),
                            ))
                        } else {
                            None
                        };

                        if let Some((dst_name, dst_ty, cond_expr)) = inline_assign_cond {
                            if self.declared_vars.insert(dst_name.clone()) {
                                let ty_s = dst_ty.as_deref().unwrap_or("var");
                                self.push_indent(indent);
                                self.out.push_str(&format!("{ty_s} {dst_name};\n"));
                            }
                            let loop_header_pos = self.out.len();
                            self.push_indent(indent);
                            self.out.push_str(&format!("while ({cond_expr}) {{\n"));
                            self.push_loop_frame(bid, after_loop, loop_header_pos, indent);
                            if let Some(body_start) = body_entry {
                                self.emit_scoped_region(
                                    body_start,
                                    after_loop,
                                    Some(bid),
                                    indent + 1,
                                    false,
                                );
                            }
                            self.push_indent(indent);
                            self.out.push_str("}\n");
                            self.pop_loop_frame();
                        } else {
                            // Pattern B (general): `while (true) { <header_stmts>; if (<exit_cond>) { break; } <body> }`
                            let saved_decls = self.declared_vars.clone();
                            let loop_header_pos = self.out.len();
                            self.push_indent(indent);
                            self.out.push_str("while (true) {\n");
                            self.emit_stmts(bid, indent + 1, false);
                            self.push_indent(indent + 1);
                            self.out.push_str(&format!("if ({exit_cond}) {{\n"));
                            self.push_indent(indent + 2);
                            self.out.push_str("break;\n");
                            self.push_indent(indent + 1);
                            self.out.push_str("}\n");
                            self.push_loop_frame(bid, after_loop, loop_header_pos, indent);
                            if let Some(body_start) = body_entry {
                                self.emit_region(
                                    body_start,
                                    after_loop,
                                    Some(bid),
                                    indent + 1,
                                    false,
                                );
                            }
                            self.declared_vars = saved_decls;
                            self.push_indent(indent);
                            self.out.push_str("}\n");
                            self.pop_loop_frame();
                        }
                        cur = after_loop;
                        first = false;
                        continue;
                    }
                }

                // Case 2b: Tail-controlled `do { ... } while (cond);` loop
                if let Some((latch_bid, cond_str, after_loop)) =
                    self.detect_do_while_latch(bid, &loop_body)
                {
                    let loop_after = after_loop.or(exit_block);
                    let saved_decls = self.declared_vars.clone();
                    let loop_header_pos = self.out.len();
                    self.push_indent(indent);
                    self.out.push_str("do {\n");
                    self.push_loop_frame(bid, loop_after, loop_header_pos, indent);
                    self.emit_region(bid, Some(latch_bid), Some(bid), indent + 1, false);
                    if !self.visited.contains(&latch_bid) {
                        self.visited.insert(latch_bid);
                        self.emit_stmts(latch_bid, indent + 1, false);
                    }
                    self.declared_vars = saved_decls;
                    self.push_indent(indent);
                    self.out.push_str(&format!("}} while ({cond_str});\n"));
                    self.pop_loop_frame();
                    cur = loop_after;
                    first = false;
                    continue;
                }

                // Case 2c: General `while (true) { ... }` natural loop recovery (e.g. loops whose
                // exit condition sits inside a `try` block, `switch`, or multi-exit branch).
                {
                    let loop_after = exit_block;
                    let saved_decls = self.declared_vars.clone();
                    let loop_header_pos = self.out.len();
                    self.push_indent(indent);
                    self.out.push_str("while (true) {\n");
                    self.push_loop_frame(bid, loop_after, loop_header_pos, indent);
                    self.emit_region(bid, loop_after, Some(bid), indent + 1, inside_try_start);
                    self.declared_vars = saved_decls;
                    self.push_indent(indent);
                    self.out.push_str("}\n");
                    self.pop_loop_frame();
                    cur = loop_after;
                    first = false;
                    continue;
                }
            }

            let post_start = self.out.len();
            cur = self.emit_single_or_structured(bid, stop_bid, loop_header, indent);
            if let Some(cleanup) = active_finally_cleanup {
                let emitted = self.out[post_start..].to_string();
                if let Some(trimmed) = strip_leading_duplicate_lines(&emitted, &cleanup) {
                    self.out.replace_range(post_start.., &trimmed);
                }
            }
            first = false;
        }
    }

    fn push_loop_frame(
        &mut self,
        header_bid: usize,
        exit_bid: Option<usize>,
        header_pos: usize,
        indent: usize,
    ) {
        self.loop_exit_stack.push(exit_bid);
        self.loop_frames.push(LoopFrame {
            header_bid,
            exit_bid,
            header_pos,
            indent,
            label: None,
        });
    }

    fn pop_loop_frame(&mut self) {
        self.loop_exit_stack.pop();
        if let Some(frame) = self.loop_frames.pop()
            && let Some(label) = frame.label
            && frame.header_pos <= self.out.len()
            && self.out.is_char_boundary(frame.header_pos)
        {
            let prefix = format!("{}{label}:\n", "    ".repeat(frame.indent));
            self.out.insert_str(frame.header_pos, &prefix);
        }
    }

    pub(super) fn is_outer_loop_target(&self, bid: usize) -> bool {
        if self.loop_frames.len() < 2 {
            return false;
        }
        self.loop_frames[..self.loop_frames.len() - 1]
            .iter()
            .any(|f| f.header_bid == bid || f.exit_bid == Some(bid))
    }

    /// Resolves a jump targeting an enclosing outer loop's exit or header, lazily assigning
    /// a `loopN:` label and returning `Some("break loopN;")` / `Some("continue loopN;")`.
    pub(super) fn resolve_outer_loop_jump(
        &mut self,
        target_bid: usize,
        stop_bid: Option<usize>,
    ) -> Option<String> {
        let len = self.loop_frames.len();
        if len < 2 {
            return None;
        }
        for frame in self.loop_frames[..len - 1].iter_mut().rev() {
            if frame.exit_bid == Some(target_bid) && stop_bid != frame.exit_bid {
                let lbl = frame.label.get_or_insert_with(|| {
                    let name = format!("loop{}", self.next_loop_label);
                    self.next_loop_label += 1;
                    name
                });
                return Some(format!("break {lbl};"));
            }
            if frame.header_bid == target_bid && stop_bid != Some(frame.header_bid) {
                let lbl = frame.label.get_or_insert_with(|| {
                    let name = format!("loop{}", self.next_loop_label);
                    self.next_loop_label += 1;
                    name
                });
                return Some(format!("continue {lbl};"));
            }
        }
        None
    }

    pub(super) fn try_emit_outer_loop_jump(
        &mut self,
        target_bid: usize,
        stop_bid: Option<usize>,
        indent: usize,
    ) -> bool {
        if let Some(stmt) = self.resolve_outer_loop_jump(target_bid, stop_bid) {
            self.push_indent(indent);
            self.out.push_str(&stmt);
            self.out.push('\n');
            true
        } else {
            false
        }
    }
}
