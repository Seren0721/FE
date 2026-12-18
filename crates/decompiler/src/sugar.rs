//! Post-emission Java/Kotlin syntax-sugar lifting: coroutine state-machine folding,
//! hotpatch boilerplate stripping, synthetic `access$XXX` elimination, and anonymous/lambda inlining.

use crate::ir::format_short_class_display;
use dex_core::{ClassOutline, MethodOutline};

pub(crate) fn fold_coroutine_state_machine(body: String) -> String {
    let lines: Vec<&str> = body.lines().collect();
    if lines.len() < 8 {
        return body;
    }
    let mut kept: Vec<String> = Vec::with_capacity(lines.len());
    let mut folded = 0usize;
    let mut i = 0usize;
    while i < lines.len() {
        let trimmed = lines[i].trim();
        // 1. Fold `if (<expr> == COROUTINE_SUSPENDED) { return COROUTINE_SUSPENDED; }` 3-line guard.
        //    CRITICAL: if `<expr>` contains a call (e.g., `Helper.fetchRemote()` or `emit(x, this)`),
        //    keep it as `<expr>; // suspend` instead of dropping the side-effecting suspend call!
        if let Some(inner) = trimmed
            .strip_prefix("if (")
            .and_then(|s| s.strip_suffix("== COROUTINE_SUSPENDED) {"))
            && i + 2 < lines.len()
            && lines[i + 1].trim() == "return COROUTINE_SUSPENDED;"
            && lines[i + 2].trim() == "}"
        {
            let expr = inner.trim();
            if expr.contains('(') {
                let indent_len = lines[i].len() - lines[i].trim_start().len();
                let indent = &lines[i][..indent_len];
                kept.push(format!("{indent}{expr}; // suspend"));
                folded += 2;
            } else {
                folded += 3;
            }
            i += 3;
            continue;
        }
        // 2. Fold `this.L$0 = ...;`, `this.I$0 = ...;`, `this.J$0 = ...;`, `this.Z$0 = ...;`
        let is_spill_put = trimmed.starts_with("this.L$")
            || trimmed.starts_with("this.I$")
            || trimmed.starts_with("this.J$")
            || trimmed.starts_with("this.Z$")
            || trimmed.starts_with("this.F$")
            || trimmed.starts_with("this.D$");
        // 3. Fold `foo = (Foo) this.L$0;` restore lines
        let is_spill_get = trimmed.ends_with(';')
            && !trimmed.starts_with("return ")
            && (trimmed.contains("this.L$")
                || trimmed.contains("this.I$")
                || trimmed.contains("this.J$")
                || trimmed.contains("this.Z$"))
            && trimmed.contains(" = ");
        // 4. Fold `this.label = N;` & `ResultKt.throwOnFailure(...);`
        let is_label_or_check = (trimmed.starts_with("this.label = ") && trimmed.ends_with(';'))
            || (trimmed.starts_with("ResultKt.throwOnFailure(") && trimmed.ends_with(");"));

        if is_spill_put || is_spill_get || is_label_or_check {
            folded += 1;
            i += 1;
            continue;
        }
        kept.push(lines[i].to_string());
        i += 1;
    }
    if folded == 0 {
        return body;
    }
    let mut out = String::with_capacity(body.len());
    out.push_str(&format!(
        "        // [Coroutine state-machine folded: {folded} spill/label/check lines hidden — omit --fold-coroutines to view full state machine]\n"
    ));
    for line in kept {
        out.push_str(&line);
        out.push('\n');
    }
    out
}

/// Folds leading hotpatch runtime intercept guards (Baidu TitanRuntime `$ic` / `Interceptable` /
/// `InterceptResult`, Meituan Robust `PatchProxy` / `ChangeQuickRedirect`) into a single concise
/// comment line whenever the guard is a pure early-return prologue whose locals are unused later.
pub(crate) fn fold_hotpatch_boilerplate(body: String) -> String {
    // Fast zero-allocation pre-check: 99.9% of methods have no hotpatch prologue.
    let mut maybe_hotpatch = false;
    for line in body.lines().take(31) {
        if line.contains("$ic")
            || line.contains("TitanRuntime")
            || line.contains("Interceptable")
            || line.contains("InterceptResult")
            || line.contains("invokeLLL")
            || line.contains("invokeLL(")
            || line.contains("invokeVL(")
            || line.contains("invokeZL(")
            || line.contains("invokeIL(")
            || line.contains("PatchProxy")
            || line.contains("ChangeQuickRedirect")
            || line.contains("changeQuickRedirect")
        {
            maybe_hotpatch = true;
            break;
        }
    }
    if !maybe_hotpatch {
        return body;
    }

    let lines: Vec<&str> = body.lines().collect();
    if lines.len() < 3 {
        return body;
    }

    // Scan optional leading setup statements (0..=4 lines at method-body indent `        `)
    // followed by a balanced `if (...) { ... }` block at indent `        `.
    let mut if_start: Option<usize> = None;
    for (idx, line) in lines.iter().enumerate().take(5) {
        if line.starts_with("        if (") && line.ends_with('{') {
            if_start = Some(idx);
            break;
        }
        // Prefix lines before `if (` must be single-line top-level statements (no brace blocks)
        if !line.starts_with("        ") || line.contains('{') || line.contains('}') {
            return body;
        }
    }
    let Some(if_idx) = if_start else {
        return body;
    };

    // Find matching closing `        }` of the leading `if` block
    let mut depth = 0i32;
    let mut if_end: Option<usize> = None;
    for (idx, line) in lines.iter().enumerate().skip(if_idx).take(26) {
        for ch in line.chars() {
            match ch {
                '{' => depth += 1,
                '}' => depth -= 1,
                _ => {}
            }
        }
        if depth == 0 {
            if_end = Some(idx);
            break;
        }
    }
    let Some(end_idx) = if_end else {
        return body;
    };
    // Must not swallow the entire method if there's an attached `else` branch carrying real code
    if lines
        .get(end_idx + 1)
        .is_some_and(|l| l.trim_start().starts_with("else"))
        || lines[end_idx].contains("else")
    {
        return body;
    }

    let prologue_slice = &lines[..=end_idx];
    let prologue_text = prologue_slice.join("\n");

    let framework = if prologue_text.contains("$ic")
        || prologue_text.contains("TitanRuntime")
        || prologue_text.contains("Interceptable")
        || prologue_text.contains("InterceptResult")
        || prologue_text.contains("invokeLLL")
        || prologue_text.contains("invokeLL(")
        || prologue_text.contains("invokeVL(")
        || prologue_text.contains("invokeZL(")
        || prologue_text.contains("invokeIL(")
    {
        "TitanRuntime ($ic)"
    } else if prologue_text.contains("PatchProxy")
        || prologue_text.contains("ChangeQuickRedirect")
        || prologue_text.contains("changeQuickRedirect")
    {
        "PatchProxy / ChangeQuickRedirect"
    } else {
        return body;
    };

    // Must be a pure early-return intercept guard
    if !prologue_slice[if_idx..=end_idx]
        .iter()
        .any(|l| l.trim_start().starts_with("return"))
    {
        return body;
    }

    // Verify no variable declared in the folded prologue is referenced in the remaining body
    let rest_lines = &lines[(end_idx + 1)..];
    if rest_lines.is_empty() {
        return body;
    }
    let rest_text = rest_lines.join("\n");
    for line in prologue_slice {
        if let Some(var) = extract_declared_local_name(line)
            && contains_ident_token(&rest_text, var)
        {
            return body;
        }
    }

    let mut out = String::with_capacity(rest_text.len() + 96);
    out.push_str(&format!(
        "        // [hotpatch stub omitted: {framework} — use --raw-boilerplate to view]\n"
    ));
    for line in rest_lines {
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn extract_declared_local_name(line: &str) -> Option<&str> {
    let trimmed = line.trim();
    if trimmed.starts_with("if ")
        || trimmed.starts_with("return")
        || trimmed.starts_with("//")
        || trimmed.starts_with('}')
    {
        return None;
    }
    let lhs = trimmed.split('=').next()?.trim();
    let mut parts = lhs.split_whitespace();
    let _ty = parts.next()?;
    let name = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
    {
        Some(name)
    } else {
        None
    }
}

fn contains_ident_token(haystack: &str, ident: &str) -> bool {
    let is_id = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '$';
    let mut start = 0usize;
    while let Some(pos) = haystack[start..].find(ident) {
        let abs = start + pos;
        let end = abs + ident.len();
        let left_ok = haystack[..abs].chars().next_back().is_none_or(|c| !is_id(c));
        let right_ok = haystack[end..].chars().next().is_none_or(|c| !is_id(c));
        if left_ok && right_ok {
            return true;
        }
        start = abs + ident.len();
    }
    false
}

#[derive(Debug, Clone)]
pub(crate) enum SyntheticAccessor {
    InstanceFieldGet(String),
    InstanceFieldSet(String),
    StaticFieldGet(String),
    InstanceMethodCall(String),
}

/// Detects compiler-generated `static synthetic access$NNN(...)` accessor stubs (JADX `InlineMethods`):
/// - `return p0.field;` -> instance getter
/// - `p0.field = p1; return p1;` -> instance setter
/// - `return Cls.field;` -> static getter
/// - `return p0.method(p1, ...);` / `p0.method(p1, ...);` -> private method bridge
pub(crate) fn detect_synthetic_accessor(
    _name: &str,
    param_count: usize,
    method_code: &str,
) -> Option<SyntheticAccessor> {
    let body_start = method_code.find('{')?;
    let body_end = method_code.rfind('}')?;
    if body_end <= body_start {
        return None;
    }
    let header = &method_code[..body_start];
    let pnames: Vec<&str> = header
        .split_once('(')
        .and_then(|(_, r)| r.rsplit_once(')'))
        .map(|(p, _)| {
            p.split(',')
                .filter_map(|item| item.split_whitespace().last())
                .collect()
        })
        .unwrap_or_default();
    let p0_prefix = pnames.first().map(|p| format!("{p}."));
    let p1_name = pnames.get(1).copied();

    let stmts: Vec<&str> = method_code[body_start + 1..body_end]
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("//"))
        .collect();

    if stmts.len() == 1 {
        let line = stmts[0].trim_end_matches(';').trim();
        let expr = line.strip_prefix("return ").unwrap_or(line).trim();
        if param_count == 1
            && let Some(ref p0p) = p0_prefix
            && let Some(field) = expr.strip_prefix(p0p.as_str())
            && !field.contains('(')
            && !field.contains(' ')
        {
            return Some(SyntheticAccessor::InstanceFieldGet(field.to_string()));
        }
        if param_count == 0
            && !expr.contains('(')
            && !expr.contains(' ')
            && expr.contains('.')
        {
            return Some(SyntheticAccessor::StaticFieldGet(expr.to_string()));
        }
        if param_count >= 1
            && let Some(ref p0p) = p0_prefix
            && let Some(rest) = expr.strip_prefix(p0p.as_str())
            && let Some((mname, args_part)) = rest.split_once('(')
            && args_part.ends_with(')')
            && !mname.contains(' ')
            && !mname.contains('.')
        {
            return Some(SyntheticAccessor::InstanceMethodCall(mname.to_string()));
        }
    } else if stmts.len() == 2 && param_count == 2 {
        let s0 = stmts[0].trim_end_matches(';').trim();
        let s1 = stmts[1].trim_end_matches(';').trim();
        if let (Some(p0p), Some(p1n)) = (&p0_prefix, p1_name)
            && s1 == format!("return {p1n}")
            && let Some(rest) = s0.strip_prefix(p0p.as_str())
            && let Some((field, rhs)) = rest.split_once(" = ")
            && rhs.trim() == p1n
            && !field.contains(' ')
        {
            return Some(SyntheticAccessor::InstanceFieldSet(field.to_string()));
        }
    }
    None
}

pub(crate) fn rewrite_synthetic_accessor_calls(
    src: &str,
    class_simple_name: &str,
    accessors: &[(String, SyntheticAccessor)],
) -> String {
    let is_id = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '$';
    let mut out = src.to_string();
    for (acc_name, kind) in accessors {
        let prefixes = [
            format!("{class_simple_name}.{acc_name}("),
            format!("{acc_name}("),
        ];
        for prefix in prefixes {
            let mut search_from = 0usize;
            while let Some(start) = find_code_occurrence(&out, &prefix, search_from) {
                let args_start = start + prefix.len();
                // Require clean left identifier boundary (so `my_access$0(` never matches `access$0(`)
                if out[..start].chars().next_back().is_some_and(is_id) {
                    search_from = args_start;
                    continue;
                }
                // Never rewrite a method declaration line (`static T access$000(...) {`)
                let line_start = out[..start].rfind('\n').map_or(0, |i| i + 1);
                let line_end = out[args_start..]
                    .find('\n')
                    .map_or(out.len(), |i| args_start + i);
                let before_call = out[line_start..start].trim();
                let full_line = out[line_start..line_end].trim_end();
                if full_line.ends_with('{')
                    && (before_call.starts_with("static ")
                        || before_call.starts_with("public ")
                        || before_call.starts_with("private ")
                        || before_call.starts_with("protected "))
                {
                    search_from = line_end;
                    continue;
                }
                let Some((args_end, args)) = extract_balanced_call_args(&out[args_start..]) else {
                    search_from = args_start;
                    continue;
                };
                let replacement = match kind {
                    SyntheticAccessor::InstanceFieldGet(field) if args.len() == 1 => {
                        format!("{}.{field}", args[0].trim())
                    }
                    SyntheticAccessor::InstanceFieldSet(field) if args.len() == 2 => {
                        format!("{}.{field} = {}", args[0].trim(), args[1].trim())
                    }
                    SyntheticAccessor::StaticFieldGet(expr) if args.is_empty() => expr.clone(),
                    SyntheticAccessor::InstanceMethodCall(mname) if !args.is_empty() => {
                        let recv = args[0].trim();
                        let rest = args[1..].iter().map(|a| a.trim()).collect::<Vec<_>>().join(", ");
                        format!("{recv}.{mname}({rest})")
                    }
                    _ => {
                        search_from = args_start;
                        continue;
                    }
                };
                out.replace_range(start..(args_start + args_end), &replacement);
                search_from = start + replacement.len();
            }
        }
    }
    out
}

/// JADX `AnonymousClassVisitor`: inlines single-use anonymous inner classes (`Outer$1`, `Outer$foo$1`),
/// Kotlin `Lambda` / `Function0..22` classes (both `new Outer$foo$1(...)` and stateless `.INSTANCE`),
/// and D8 synthetic lambdas (`Outer$$ExternalSyntheticLambda0`) directly at their call site.
/// Returns `Some(updated_outer_source)` when cleanly inlined, or `None` to keep the merged inner class.
pub fn try_inline_anonymous_class(
    outer_src: &str,
    inner_outline: &ClassOutline,
    inner_src: &str,
) -> Option<String> {
    let full_simple = inner_outline
        .name
        .rsplit('.')
        .next()
        .unwrap_or(&inner_outline.name);
    let (_outer_part, suffix) = full_simple.split_once('$')?;
    // Never inline coroutine state machines (`SuspendLambda` / `ContinuationImpl`)
    if inner_outline
        .super_class
        .as_deref()
        .is_some_and(|s| s.ends_with("SuspendLambda") || s.ends_with("ContinuationImpl"))
    {
        return None;
    }
    let is_d8_lambda =
        suffix.starts_with("$ExternalSyntheticLambda") || suffix.starts_with("-Lambda$");
    let is_kotlin_lambda = inner_outline
        .super_class
        .as_deref()
        .is_some_and(|s| s == "kotlin.jvm.internal.Lambda")
        || inner_outline
            .interfaces
            .iter()
            .any(|i| i.starts_with("kotlin.jvm.functions.Function"));
    let last_seg = suffix.rsplit('$').next().unwrap_or(suffix);
    let is_anon_num = !last_seg.is_empty() && last_seg.chars().all(|c| c.is_ascii_digit());
    let is_lambda = is_d8_lambda || is_kotlin_lambda;
    if !is_lambda && !is_anon_num {
        return None;
    }

    // Require exactly 1 real non-constructor, non-bridge, non-synthetic SAM method
    let sam_methods: Vec<&MethodOutline> = inner_outline
        .methods
        .iter()
        .filter(|m| {
            m.name != "<init>"
                && m.name != "<clinit>"
                && !m
                    .access_flags
                    .iter()
                    .any(|f| f == "bridge" || f == "synthetic")
        })
        .collect();
    if sam_methods.len() != 1 {
        return None;
    }
    let sam = sam_methods[0];

    // Identify target interface or base class name
    let target_base = inner_outline
        .interfaces
        .first()
        .or(inner_outline.super_class.as_ref())
        .filter(|s| s.as_str() != "java.lang.Object")
        .map(|s| format_short_class_display(s))?;

    // Extract captured instance field names (`f$0`, `val$x`, `this$0`, `$foo`)
    let captured_fields: Vec<&str> = inner_outline
        .fields
        .iter()
        .filter(|f| !f.access_flags.iter().any(|fl| fl == "static"))
        .map(|f| f.name.as_str())
        .collect();

    // Match either unique `new <full_simple>(...)` (with optional trailing ` /* lambda */`)
    // OR stateless Kotlin lambda singleton `<full_simple>.INSTANCE`!
    let new_needle = format!("new {full_simple}(");
    let inst_needle = format!("{full_simple}.INSTANCE");
    let (replace_start, replace_end, ctor_args) =
        if let Some(first_pos) = find_code_occurrence(outer_src, &new_needle, 0) {
            if find_code_occurrence(outer_src, &new_needle, first_pos + new_needle.len()).is_some()
            {
                return None; // instantiated multiple times; keep explicit class definition
            }
            let args_start = first_pos + new_needle.len();
            let (args_end, args) = extract_balanced_call_args(&outer_src[args_start..])?;
            let mut end = args_start + args_end;
            if outer_src[end..].starts_with(" /* lambda */") {
                end += " /* lambda */".len();
            }
            (first_pos, end, args)
        } else if captured_fields.is_empty()
            && inner_outline.fields.iter().any(|f| {
                f.name == "INSTANCE" && f.access_flags.iter().any(|fl| fl == "static")
            })
            && let Some(first_pos) = find_code_occurrence(outer_src, &inst_needle, 0)
        {
            if find_code_occurrence(outer_src, &inst_needle, first_pos + inst_needle.len())
                .is_some()
            {
                return None;
            }
            (first_pos, first_pos + inst_needle.len(), Vec::new())
        } else {
            return None;
        };

    let field_to_arg_idx =
        resolve_ctor_capture_mapping(inner_src, full_simple, &captured_fields, ctor_args.len())?;

    // Extract the non-bridge SAM method signature & body from `inner_src`
    let (sig_header, mut body_lines) =
        extract_sam_method_block(inner_src, &sam.name, sam.params.len())?;
    if body_lines.len() > 24 {
        return None;
    }

    // Substitute captured synthetic fields (`this.f$0` / `f$0` / `this.this$0` / `this.$x`) using
    // identifier-boundary-safe replacement (never corrupts `this.f$00` when replacing `this.f$0`!).
    for (fname, arg_idx) in field_to_arg_idx {
        let Some(arg_expr) = ctor_args.get(arg_idx) else {
            continue;
        };
        let arg_clean = arg_expr.trim();
        if arg_clean.is_empty() {
            continue;
        }
        let with_this = format!("this.{fname}");
        for line in &mut body_lines {
            if line.contains(&with_this) {
                *line = replace_ident_token_in_code(line, &with_this, arg_clean);
            }
            if fname.contains('$') && line.contains(&fname) {
                *line = replace_ident_token_in_code(line, &fname, arg_clean);
            }
        }
    }

    // Determine indentation of the line containing the call site
    let line_start = outer_src[..replace_start].rfind('\n').map_or(0, |i| i + 1);
    let base_indent: String = outer_src[line_start..replace_start]
        .chars()
        .take_while(|c| *c == ' ')
        .collect();

    let inlined = if is_lambda {
        // Render concise Java/Kotlin lambda `(arg1, arg2) -> ...`
        let params_part = sig_header
            .split_once('(')
            .and_then(|(_, r)| r.rsplit_once(')'))
            .map(|(p, _)| {
                p.split(',')
                    .filter_map(|item| item.split_whitespace().last())
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default();
        if body_lines.len() == 1 {
            let single = body_lines[0].trim().trim_end_matches(';');
            let single = single.strip_prefix("return ").unwrap_or(single);
            format!("({params_part}) -> {single}")
        } else {
            let mut s = format!("({params_part}) -> {{\n");
            for l in &body_lines {
                s.push_str(&base_indent);
                s.push_str("    ");
                s.push_str(l.trim());
                s.push('\n');
            }
            s.push_str(&base_indent);
            s.push('}');
            s
        }
    } else {
        // Render idiomatic Java anonymous class `new Runnable() { @Override public void run() { ... } }`
        let mut s = format!("new {target_base}() {{\n");
        s.push_str(&base_indent);
        s.push_str("    @Override\n");
        s.push_str(&base_indent);
        s.push_str("    ");
        s.push_str(sig_header.trim());
        s.push_str(" {\n");
        for l in &body_lines {
            s.push_str(&base_indent);
            s.push_str("        ");
            s.push_str(l.trim());
            s.push('\n');
        }
        s.push_str(&base_indent);
        s.push_str("    }\n");
        s.push_str(&base_indent);
        s.push('}');
        s
    };

    let mut updated = outer_src.to_string();
    updated.replace_range(replace_start..replace_end, &inlined);
    Some(updated)
}

/// Extracts the real (non-bridge) SAM method block matching `method_name` and `expected_params`.
fn extract_sam_method_block(
    src: &str,
    method_name: &str,
    expected_params: usize,
) -> Option<(String, Vec<String>)> {
    let lines: Vec<&str> = src.lines().collect();
    let pat = format!(" {method_name}(");
    let mut fallback: Option<(String, Vec<String>)> = None;

    for (idx, line) in lines.iter().enumerate() {
        if line.starts_with("    ")
            && !line.starts_with("        ")
            && line.contains(&pat)
            && line.trim_end().ends_with('{')
        {
            let sig = line.trim().trim_end_matches('{').trim().to_string();
            let param_count = sig
                .split_once('(')
                .and_then(|(_, r)| r.rsplit_once(')'))
                .map(|(p, _)| {
                    if p.trim().is_empty() {
                        0
                    } else {
                        p.split(',').count()
                    }
                })
                .unwrap_or(0);
            if param_count != expected_params {
                continue;
            }
            let mut body: Vec<String> = Vec::new();
            let mut depth = 1i32;
            for bl in lines.iter().skip(idx + 1) {
                for ch in bl.chars() {
                    match ch {
                        '{' => depth += 1,
                        '}' => depth -= 1,
                        _ => {}
                    }
                }
                if depth == 0 {
                    // Skip Kotlin bridge delegators (`invoke((T) obj); return Unit.INSTANCE;`)
                    let is_bridge_body = body.len() <= 2
                        && body.iter().any(|l| {
                            let t = l.trim();
                            t.starts_with(&format!("{method_name}(("))
                                || t.starts_with(&format!("return {method_name}(("))
                        });
                    if !is_bridge_body {
                        return Some((sig, body));
                    }
                    fallback = Some((sig, body));
                    break;
                }
                if !bl.trim().is_empty() {
                    body.push(bl.to_string());
                }
            }
        }
    }
    fallback
}

fn extract_balanced_call_args(s: &str) -> Option<(usize, Vec<String>)> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    for (i, ch) in s.char_indices() {
        if in_str {
            cur.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => {
                in_str = true;
                cur.push(ch);
            }
            '(' => {
                depth += 1;
                cur.push(ch);
            }
            ')' => {
                if depth == 0 {
                    if !cur.trim().is_empty() || !args.is_empty() {
                        args.push(cur);
                    }
                    return Some((i + 1, args));
                }
                depth -= 1;
                cur.push(ch);
            }
            ',' if depth == 0 => {
                args.push(std::mem::take(&mut cur));
            }
            _ => cur.push(ch),
        }
    }
    None
}

fn extract_single_method_block(src: &str, method_name: &str) -> Option<(String, Vec<String>)> {
    let lines: Vec<&str> = src.lines().collect();
    let pat = format!(" {method_name}(");
    for (idx, line) in lines.iter().enumerate() {
        if line.starts_with("    ")
            && !line.starts_with("        ")
            && line.contains(&pat)
            && line.trim_end().ends_with('{')
        {
            let sig = line.trim().trim_end_matches('{').trim().to_string();
            let mut body: Vec<String> = Vec::new();
            let mut depth = 1i32;
            for bl in lines.iter().skip(idx + 1) {
                for ch in bl.chars() {
                    match ch {
                        '{' => depth += 1,
                        '}' => depth -= 1,
                        _ => {}
                    }
                }
                if depth == 0 {
                    return Some((sig, body));
                }
                if !bl.trim().is_empty() {
                    body.push(bl.to_string());
                }
            }
        }
    }
    None
}

/// Finds `needle` in Java source code starting at byte offset `from`, skipping string/char
/// literals and single-line `//` comments.
fn find_code_occurrence(src: &str, needle: &str, from: usize) -> Option<usize> {
    if needle.is_empty() || from >= src.len() {
        return None;
    }
    let bytes = src.as_bytes();
    let nb = needle.as_bytes();
    let mut i = from;
    let mut in_str = false;
    let mut in_char = false;
    let mut in_line_comment = false;
    let mut escaped = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_line_comment {
            if b == b'\n' {
                in_line_comment = false;
            }
            i += 1;
            continue;
        }
        if in_str || in_char {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if (in_str && b == b'"') || (in_char && b == b'\'') {
                in_str = false;
                in_char = false;
            }
            i += 1;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            in_line_comment = true;
            i += 2;
            continue;
        }
        if b == b'"' {
            in_str = true;
            i += 1;
            continue;
        }
        if b == b'\'' {
            in_char = true;
            i += 1;
            continue;
        }
        if i + nb.len() <= bytes.len() && &bytes[i..i + nb.len()] == nb {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Maps each captured synthetic field to its exact constructor parameter index by inspecting
/// `this.<field> = <param>;` assignments in the inner class constructor.
fn resolve_ctor_capture_mapping(
    inner_src: &str,
    ctor_name: &str,
    captured_fields: &[&str],
    arg_count: usize,
) -> Option<Vec<(String, usize)>> {
    if captured_fields.is_empty() && arg_count == 0 {
        return Some(Vec::new());
    }
    if let Some((ctor_sig, ctor_body)) = extract_single_method_block(inner_src, ctor_name) {
        let param_names: Vec<&str> = ctor_sig
            .split_once('(')
            .and_then(|(_, r)| r.rsplit_once(')'))
            .map(|(p, _)| {
                p.split(',')
                    .filter_map(|item| item.split_whitespace().last())
                    .collect()
            })
            .unwrap_or_default();
        if param_names.len() == arg_count {
            let mut mapping = Vec::new();
            for line in &ctor_body {
                let trimmed = line.trim().trim_end_matches(';');
                if let Some(rest) = trimmed.strip_prefix("this.")
                    && let Some((lhs, rhs)) = rest.split_once(" = ")
                {
                    let fname = lhs.trim();
                    let pname = rhs.trim();
                    if captured_fields.contains(&fname)
                        && let Some(pidx) = param_names.iter().position(|&p| p == pname)
                    {
                        mapping.push((fname.to_string(), pidx));
                    }
                }
            }
            if mapping.len() == captured_fields.len() {
                return Some(mapping);
            }
        }
    }
    // Safe fallback only for unambiguous 0/1-field captures; reject multi-field ambiguity
    if captured_fields.len() == arg_count && captured_fields.len() <= 1 {
        return Some(
            captured_fields
                .iter()
                .enumerate()
                .map(|(i, f)| ((*f).to_string(), i))
                .collect(),
        );
    }
    None
}

pub(crate) fn replace_ident_token_in_code(line: &str, ident: &str, replacement: &str) -> String {
    let is_id = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '$';
    let mut out = String::with_capacity(line.len());
    let mut start = 0usize;
    while let Some(abs) = find_code_occurrence(line, ident, start) {
        let end = abs + ident.len();
        let left_ok = line[..abs].chars().next_back().is_none_or(|c| !is_id(c));
        let right_ok = line[end..].chars().next().is_none_or(|c| !is_id(c));
        out.push_str(&line[start..abs]);
        if left_ok && right_ok {
            out.push_str(replacement);
        } else {
            out.push_str(ident);
        }
        start = end;
    }
    out.push_str(&line[start..]);
    out
}

