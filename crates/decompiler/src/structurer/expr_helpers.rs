//! Expression AST inspection, variable-reference counting, and generic type parsing helpers.

use crate::ir::{Expr, ExprId, IrArena, Stmt};

pub(super) struct ForEachPlan {
    pub(super) it_var: String,
    pub(super) item_ty: String,
    pub(super) item_var: String,
    pub(super) iterable_str: String,
    pub(super) body_bid: usize,
    pub(super) skip_first_stmt: bool,
    pub(super) inline_replace: Option<String>,
}

pub(super) struct ArrayForEachPlan {
    pub(super) idx_var: String,
    pub(super) len_var: Option<String>,
    pub(super) item_ty: String,
    pub(super) item_var: String,
    pub(super) arr_expr: String,
    pub(super) body_bid: usize,
    pub(super) skip_first_stmt: bool,
    pub(super) inline_replace: Option<String>,
}

pub(super) fn expr_contains_array_get(arena: &IrArena, id: ExprId, arr_expr: &str, idx_var: &str) -> bool {
    match arena.get(id) {
        Expr::ArrayGet { arr, idx } => {
            arena.render_expr(*arr) == arr_expr && arena.render_expr(*idx) == idx_var
        }
        Expr::Unary { rhs, .. }
        | Expr::Cast { val: rhs, .. }
        | Expr::InstanceOf { val: rhs, .. }
        | Expr::ArrayLen(rhs)
        | Expr::NewArray { len: rhs, .. } => expr_contains_array_get(arena, *rhs, arr_expr, idx_var),
        Expr::Binary { lhs, rhs, .. } | Expr::Compare { lhs, rhs } => {
            expr_contains_array_get(arena, *lhs, arr_expr, idx_var)
                || expr_contains_array_get(arena, *rhs, arr_expr, idx_var)
        }
        Expr::FieldGet {
            receiver: Some(r), ..
        } => expr_contains_array_get(arena, *r, arr_expr, idx_var),
        Expr::Call { receiver, args, .. } => {
            receiver.is_some_and(|r| expr_contains_array_get(arena, r, arr_expr, idx_var))
                || args
                    .iter()
                    .any(|&a| expr_contains_array_get(arena, a, arr_expr, idx_var))
        }
        Expr::StringConcat(parts) | Expr::FilledNewArray { elements: parts, .. } => parts
            .iter()
            .any(|&p| expr_contains_array_get(arena, p, arr_expr, idx_var)),
        _ => false,
    }
}

pub(super) fn stmt_contains_array_get(arena: &IrArena, stmt: &Stmt, arr_expr: &str, idx_var: &str) -> bool {
    match stmt {
        Stmt::Assign { val, .. } | Stmt::Eval(val) | Stmt::Return(Some(val)) | Stmt::Throw(val) => {
            expr_contains_array_get(arena, *val, arr_expr, idx_var)
        }
        Stmt::FieldPut { receiver, val, .. } => {
            receiver.is_some_and(|r| expr_contains_array_get(arena, r, arr_expr, idx_var))
                || expr_contains_array_get(arena, *val, arr_expr, idx_var)
        }
        Stmt::ArrayPut { arr, idx, val } => {
            expr_contains_array_get(arena, *arr, arr_expr, idx_var)
                || expr_contains_array_get(arena, *idx, arr_expr, idx_var)
                || expr_contains_array_get(arena, *val, arr_expr, idx_var)
        }
        Stmt::CompoundAssign { rhs, .. } => {
            expr_contains_array_get(arena, *rhs, arr_expr, idx_var)
        }
        _ => false,
    }
}

pub(super) fn is_iterator_next_expr(arena: &IrArena, id: ExprId, it_var: &str) -> bool {
    match arena.get(id) {
        Expr::Call {
            receiver: Some(r),
            name,
            args,
            ..
        } => name == "next" && args.is_empty() && arena.render_expr(*r) == it_var,
        Expr::Cast { val: inner, .. } => is_iterator_next_expr(arena, *inner, it_var),
        _ => false,
    }
}

fn find_inlined_iterator_next_in_expr(
    arena: &IrArena,
    id: ExprId,
    it_var: &str,
) -> Option<(Option<String>, String)> {
    match arena.get(id) {
        Expr::Cast { ty, val }
            if matches!(
                arena.get(*val),
                Expr::Call { receiver: Some(r), name, args, .. }
                    if name == "next" && args.is_empty() && arena.render_expr(*r) == it_var
            ) =>
        {
            let full = arena.render_expr(id);
            Some((Some(ty.clone()), full))
        }
        Expr::Call {
            receiver: Some(r),
            name,
            args,
            ..
        } if name == "next" && args.is_empty() && arena.render_expr(*r) == it_var => {
            Some((None, format!("{it_var}.next()")))
        }
        Expr::Call { receiver, args, .. } => {
            if let Some(r) = receiver
                && let Some(hit) = find_inlined_iterator_next_in_expr(arena, *r, it_var)
            {
                let wrapped = if matches!(arena.get(*r), Expr::Cast { .. }) {
                    (hit.0, format!("({})", hit.1))
                } else {
                    hit
                };
                return Some(wrapped);
            }
            for &a in args {
                if let Some(hit) = find_inlined_iterator_next_in_expr(arena, a, it_var) {
                    return Some(hit);
                }
            }
            None
        }
        Expr::Unary { rhs, .. }
        | Expr::Cast { val: rhs, .. }
        | Expr::InstanceOf { val: rhs, .. }
        | Expr::ArrayLen(rhs)
        | Expr::NewArray { len: rhs, .. } => find_inlined_iterator_next_in_expr(arena, *rhs, it_var),
        Expr::Binary { lhs, rhs, .. }
        | Expr::Compare { lhs, rhs }
        | Expr::ArrayGet { arr: lhs, idx: rhs } => {
            find_inlined_iterator_next_in_expr(arena, *lhs, it_var)
                .or_else(|| find_inlined_iterator_next_in_expr(arena, *rhs, it_var))
        }
        Expr::FieldGet {
            receiver: Some(r), ..
        } => find_inlined_iterator_next_in_expr(arena, *r, it_var),
        Expr::StringConcat(parts) | Expr::FilledNewArray { elements: parts, .. } => parts
            .iter()
            .find_map(|&p| find_inlined_iterator_next_in_expr(arena, p, it_var)),
        _ => None,
    }
}

pub(super) fn find_inlined_iterator_next(
    arena: &IrArena,
    stmt: &Stmt,
    it_var: &str,
) -> Option<(Option<String>, String)> {
    match stmt {
        Stmt::Assign { val, .. } | Stmt::Eval(val) | Stmt::Return(Some(val)) | Stmt::Throw(val) => {
            find_inlined_iterator_next_in_expr(arena, *val, it_var)
        }
        Stmt::FieldPut { receiver, val, .. } => receiver
            .and_then(|r| find_inlined_iterator_next_in_expr(arena, r, it_var))
            .or_else(|| find_inlined_iterator_next_in_expr(arena, *val, it_var)),
        Stmt::ArrayPut { arr, idx, val } => {
            find_inlined_iterator_next_in_expr(arena, *arr, it_var)
                .or_else(|| find_inlined_iterator_next_in_expr(arena, *idx, it_var))
                .or_else(|| find_inlined_iterator_next_in_expr(arena, *val, it_var))
        }
        Stmt::CompoundAssign { rhs, .. } => {
            find_inlined_iterator_next_in_expr(arena, *rhs, it_var)
        }
        _ => None,
    }
}

pub(super) fn count_expr_var_refs(arena: &IrArena, id: ExprId, target: &str) -> usize {
    match arena.get(id) {
        Expr::Reg { name } => usize::from(name == target),
        Expr::Unary { rhs, .. }
        | Expr::Cast { val: rhs, .. }
        | Expr::InstanceOf { val: rhs, .. }
        | Expr::ArrayLen(rhs)
        | Expr::NewArray { len: rhs, .. } => count_expr_var_refs(arena, *rhs, target),
        Expr::Binary { lhs, rhs, .. }
        | Expr::Compare { lhs, rhs }
        | Expr::ArrayGet { arr: lhs, idx: rhs } => {
            count_expr_var_refs(arena, *lhs, target) + count_expr_var_refs(arena, *rhs, target)
        }
        Expr::StringConcat(parts) | Expr::FilledNewArray { elements: parts, .. } => parts
            .iter()
            .map(|&p| count_expr_var_refs(arena, p, target))
            .sum(),
        Expr::FieldGet { receiver, .. } => receiver
            .map(|r| count_expr_var_refs(arena, r, target))
            .unwrap_or(0),
        Expr::Call { receiver, args, .. } => {
            receiver
                .map(|r| count_expr_var_refs(arena, r, target))
                .unwrap_or(0)
                + args
                    .iter()
                    .map(|&a| count_expr_var_refs(arena, a, target))
                    .sum::<usize>()
        }
        _ => 0,
    }
}

pub(super) fn count_stmt_var_refs(arena: &IrArena, stmt: &Stmt, target: &str) -> usize {
    match stmt {
        Stmt::Assign { val, .. } => count_expr_var_refs(arena, *val, target),
        Stmt::CompoundAssign { dst_name, rhs, .. } => {
            usize::from(dst_name == target) + count_expr_var_refs(arena, *rhs, target)
        }
        Stmt::IncDec { dst_name, .. } => usize::from(dst_name == target),
        Stmt::FieldPut { receiver, val, .. } => {
            receiver
                .map(|r| count_expr_var_refs(arena, r, target))
                .unwrap_or(0)
                + count_expr_var_refs(arena, *val, target)
        }
        Stmt::ArrayPut { arr, idx, val } => {
            count_expr_var_refs(arena, *arr, target)
                + count_expr_var_refs(arena, *idx, target)
                + count_expr_var_refs(arena, *val, target)
        }
        Stmt::Eval(e)
        | Stmt::Return(Some(e))
        | Stmt::Throw(e)
        | Stmt::MonitorEnter(e)
        | Stmt::MonitorExit(e) => count_expr_var_refs(arena, *e, target),
        Stmt::Return(None) | Stmt::CatchBind { .. } | Stmt::Comment(_) => 0,
    }
}

/// Removes the immediately preceding variable initialization line from `out` when a `while`/`for`
/// loop has been cleanly lifted into `for (T elem : iterable)`.
pub(super) fn strip_trailing_var_init(out: &mut String, var_name: &str, suffix: &str) {
    let trimmed_end = out.trim_end_matches('\n');
    let line_start = trimmed_end.rfind('\n').map(|i| i + 1).unwrap_or(0);
    let line = trimmed_end[line_start..].trim();
    let assign_marker = format!("{var_name} =");
    let matches_var = line.starts_with(&assign_marker)
        || line.contains(&format!(" {var_name} ="));
    if matches_var && line.ends_with(suffix) {
        out.truncate(line_start);
    }
}

pub(super) fn generic_raw_base(ty: &str) -> &str {
    ty.split('<').next().unwrap_or(ty).trim()
}

fn split_top_level_generic_args(inner: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut depth = 0usize;
    for ch in inner.chars() {
        match ch {
            '<' => {
                depth += 1;
                cur.push(ch);
            }
            '>' => {
                depth = depth.saturating_sub(1);
                cur.push(ch);
            }
            ',' if depth == 0 => {
                let s = cur.trim().to_string();
                if !s.is_empty() {
                    parts.push(s);
                }
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    let s = cur.trim().to_string();
    if !s.is_empty() {
        parts.push(s);
    }
    parts
}

fn extract_generic_angle_inner(ty: &str) -> Option<&str> {
    let start = ty.find('<')?;
    let end = ty.rfind('>')?;
    (end > start + 1).then_some(&ty[start + 1..end])
}

fn clean_wildcard_type(t: &str) -> String {
    let s = t.trim();
    if let Some(rest) = s.strip_prefix("? extends ") {
        rest.trim().to_string()
    } else if let Some(rest) = s.strip_prefix("? super ") {
        rest.trim().to_string()
    } else if s == "?" {
        "Object".to_string()
    } else {
        s.to_string()
    }
}

pub(super) fn extract_single_generic_arg(ty: &str) -> Option<String> {
    let inner = extract_generic_angle_inner(ty)?;
    let args = split_top_level_generic_args(inner);
    (args.len() == 1).then(|| clean_wildcard_type(&args[0]))
}

pub(super) fn extract_two_generic_args(ty: &str) -> Option<(String, String)> {
    let inner = extract_generic_angle_inner(ty)?;
    let args = split_top_level_generic_args(inner);
    (args.len() == 2).then(|| (clean_wildcard_type(&args[0]), clean_wildcard_type(&args[1])))
}

pub(super) fn expr_references_var(arena: &IrArena, id: ExprId, target: &str) -> bool {
    match arena.get(id) {
        Expr::Reg { name } => name == target,
        Expr::Unary { rhs, .. }
        | Expr::Cast { val: rhs, .. }
        | Expr::InstanceOf { val: rhs, .. }
        | Expr::ArrayLen(rhs)
        | Expr::NewArray { len: rhs, .. } => expr_references_var(arena, *rhs, target),
        Expr::Binary { lhs, rhs, .. }
        | Expr::Compare { lhs, rhs }
        | Expr::ArrayGet { arr: lhs, idx: rhs } => {
            expr_references_var(arena, *lhs, target) || expr_references_var(arena, *rhs, target)
        }
        Expr::StringConcat(parts)
        | Expr::FilledNewArray {
            elements: parts, ..
        } => parts
            .iter()
            .any(|&p| expr_references_var(arena, p, target)),
        Expr::FieldGet { receiver, .. } => {
            receiver.is_some_and(|r| expr_references_var(arena, r, target))
        }
        Expr::Call { receiver, args, .. } => {
            receiver.is_some_and(|r| expr_references_var(arena, r, target))
                || args.iter().any(|&a| expr_references_var(arena, a, target))
        }
        Expr::IntLit { .. }
        | Expr::FloatLit(_)
        | Expr::DoubleLit(_)
        | Expr::BoolLit(_)
        | Expr::NullLit
        | Expr::StrLit(_)
        | Expr::ClassLit(_)
        | Expr::NewInstance(_)
        | Expr::StaticArrayInit { .. } => false,
    }
}

/// Returns true when the last non-empty emitted line in `text` unconditionally transfers control
/// out of the current block (`return`, `throw`, `break`, or `continue`).
pub(super) fn ends_with_unconditional_exit(text: &str) -> bool {
    let Some(last) = text
        .lines()
        .rev()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with("//"))
    else {
        return false;
    };
    last == "return;"
        || last.starts_with("return ")
        || last.starts_with("throw ")
        || last == "break;"
        || last == "continue;"
}

/// Strips a trailing `int <idx_var> = -1;` (or `<idx_var> = -1;`) line emitted immediately before
/// a lifted two-stage Java/Kotlin String `switch`.
pub(super) fn strip_trailing_neg1_init(out: &mut String, idx_var: &str) {
    let trimmed_end = out.trim_end_matches('\n');
    let Some(last_nl) = trimmed_end.rfind('\n') else {
        return;
    };
    let last_line = trimmed_end[last_nl + 1..].trim();
    let pat1 = format!("int {idx_var} = -1;");
    let pat2 = format!("{idx_var} = -1;");
    if last_line == pat1 || last_line == pat2 {
        out.truncate(last_nl + 1);
    }
}
