//! Contiguous per-method IR Arena, Dalvik-to-IR lifter, Kotlin parameter-name recovery,
//! type-aware literal coercion (`null`/`true`/`false`), precedence-clean rendering,
//! and import collection for `fe-decompiler-0.2`.

use dex_core::{
    DecodedInsn, DexFile, MethodCode, MethodDebugInfo, MethodOutline, VmValue,
    format_type_descriptor,
};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ExprId(pub u32);

#[derive(Debug, Clone)]
pub enum Expr {
    Reg {
        name: String,
    },
    IntLit {
        value: i64,
        res_comment: Option<String>,
    },
    FloatLit(f32),
    DoubleLit(f64),
    BoolLit(bool),
    NullLit,
    StrLit(String),
    ClassLit(String),
    StringConcat(Vec<ExprId>),
    Unary {
        op: &'static str,
        rhs: ExprId,
    },
    Binary {
        op: &'static str,
        lhs: ExprId,
        rhs: ExprId,
    },
    /// Deferred `cmp-long` / `cmpl-float` / `cmpg-double` comparison folded into branch conditions.
    Compare {
        lhs: ExprId,
        rhs: ExprId,
    },
    Cast {
        ty: String,
        val: ExprId,
    },
    InstanceOf {
        val: ExprId,
        ty: String,
    },
    ArrayLen(ExprId),
    ArrayGet {
        arr: ExprId,
        idx: ExprId,
    },
    NewInstance(String),
    NewArray {
        elem_ty: String,
        len: ExprId,
    },
    FilledNewArray {
        elem_ty: String,
        elements: Vec<ExprId>,
    },
    StaticArrayInit {
        elem_ty: String,
        literals: Vec<String>,
    },
    FieldGet {
        receiver: Option<ExprId>,
        owner: String,
        name: String,
    },
    Call {
        receiver: Option<ExprId>,
        owner: String,
        name: String,
        args: Vec<ExprId>,
        arg_types: Vec<String>,
        is_ctor: bool,
        is_super_ctor: bool,
        is_super_call: bool,
        is_bool_ret: bool,
        /// Inline Micro-VM decrypted plaintext hint for static string decryptor calls.
        decrypted_hint: Option<String>,
    },
}

#[derive(Debug, Clone)]
pub enum Stmt {
    Assign {
        dst_name: String,
        ty: Option<String>,
        val: ExprId,
    },
    CompoundAssign {
        dst_name: String,
        op: &'static str,
        rhs: ExprId,
    },
    IncDec {
        dst_name: String,
        is_inc: bool,
    },
    FieldPut {
        receiver: Option<ExprId>,
        owner: String,
        name: String,
        field_ty: String,
        val: ExprId,
    },
    ArrayPut {
        arr: ExprId,
        idx: ExprId,
        val: ExprId,
    },
    Eval(ExprId),
    Return(Option<ExprId>),
    Throw(ExprId),
    MonitorEnter(ExprId),
    MonitorExit(ExprId),
    /// Marker consumed by `try/catch` structurer so the catch clause binds this register directly.
    CatchBind {
        dst_name: String,
    },
    Comment(String),
}

#[derive(Debug, Clone)]
pub enum Terminator {
    Fallthrough,
    Goto(u32),
    CondBranch {
        /// Structured condition expression (rendered cleanly after expression inlining)
        lhs: ExprId,
        rhs: Option<ExprId>,
        op: &'static str,
        neg_op: &'static str,
        /// True when comparing a reference register against `0` (`== null` / `!= null`)
        is_null_cmp: bool,
        /// True when comparing a boolean register against `0` (`!x` / `x`)
        is_bool_cmp: bool,
        target_pc: u32,
    },
    Switch {
        expr: ExprId,
        cases: Vec<(i32, u32)>,
    },
    Return,
    Throw,
}

#[derive(Debug, Clone)]
pub struct LiftedBlock {
    pub stmts: Vec<Stmt>,
    pub terminator: Terminator,
}

/// Contiguous bump-style arena dropped immediately when a single method finishes decompiling.
pub struct IrArena {
    exprs: Vec<Expr>,
}

impl IrArena {
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            exprs: Vec::with_capacity(cap),
        }
    }

    pub fn alloc(&mut self, expr: Expr) -> ExprId {
        let id = ExprId(self.exprs.len() as u32);
        self.exprs.push(expr);
        id
    }

    pub fn get(&self, id: ExprId) -> &Expr {
        &self.exprs[id.0 as usize]
    }

    /// Applies user-defined custom local variable renames across every IR expression in this arena.
    pub fn apply_local_renames(&mut self, local_renames: &HashMap<String, String>) {
        if local_renames.is_empty() {
            return;
        }
        for expr in &mut self.exprs {
            if let Expr::Reg { name } = expr
                && let Some(alias) = local_renames.get(name)
            {
                *name = alias.clone();
            }
        }
    }

    pub fn node_count(&self) -> usize {
        self.exprs.len()
    }

    pub fn render_expr(&self, id: ExprId) -> String {
        self.render_expr_prec(id, 0)
    }

    /// Renders an expression with Java operator precedence so redundant outer parentheses vanish.
    pub fn render_expr_prec(&self, id: ExprId, parent_prec: u8) -> String {
        match self.get(id) {
            Expr::Reg { name, .. } => name.clone(),
            Expr::IntLit { value, res_comment } => {
                let base = if *value >= 0x7f00_0000 && *value <= 0x7fff_ffff {
                    format!("0x{value:08x}")
                } else {
                    value.to_string()
                };
                match res_comment {
                    Some(c) => format!("{base} /* {c} */"),
                    None => base,
                }
            }
            Expr::FloatLit(f) => {
                if f.is_nan() {
                    "Float.NaN".into()
                } else if f.is_infinite() {
                    if f.is_sign_positive() {
                        "Float.POSITIVE_INFINITY".into()
                    } else {
                        "Float.NEGATIVE_INFINITY".into()
                    }
                } else if f.fract() == 0.0 {
                    format!("{f:.1}f")
                } else {
                    format!("{f}f")
                }
            }
            Expr::DoubleLit(d) => {
                if d.is_nan() {
                    "Double.NaN".into()
                } else if d.is_infinite() {
                    if d.is_sign_positive() {
                        "Double.POSITIVE_INFINITY".into()
                    } else {
                        "Double.NEGATIVE_INFINITY".into()
                    }
                } else if d.fract() == 0.0 {
                    format!("{d:.1}d")
                } else {
                    format!("{d}d")
                }
            }
            Expr::BoolLit(b) => if *b { "true" } else { "false" }.into(),
            Expr::NullLit => "null".into(),
            Expr::StrLit(s) => {
                if let Some(decoded) = try_inline_b64_hint(s) {
                    format!("{s:?} /* b64: {decoded:?} */")
                } else {
                    format!("{s:?}")
                }
            }
            Expr::ClassLit(c) => format!("{c}.class"),
            Expr::StringConcat(parts) => {
                if parts.is_empty() {
                    return "\"\"".into();
                }
                let prec = 11u8;
                let rendered: Vec<String> = parts
                    .iter()
                    .map(|&p| self.render_expr_prec(p, prec))
                    .collect();
                let joined = rendered.join(" + ");
                if parent_prec > prec {
                    format!("({joined})")
                } else {
                    joined
                }
            }
            Expr::Unary { op, rhs } => {
                let prec = 14u8;
                let inner = self.render_expr_prec(*rhs, prec);
                let s = format!("{op}{inner}");
                if parent_prec > prec {
                    format!("({s})")
                } else {
                    s
                }
            }
            Expr::Binary { op, lhs, rhs } => {
                let prec = binary_precedence(op);
                let l = self.render_expr_prec(*lhs, prec);
                let r = self.render_expr_prec(*rhs, prec + 1);
                let s = format!("{l} {op} {r}");
                if parent_prec > prec {
                    format!("({s})")
                } else {
                    s
                }
            }
            Expr::Compare { lhs, rhs } => {
                format!(
                    "Long.compare({}, {})",
                    self.render_expr(*lhs),
                    self.render_expr(*rhs)
                )
            }
            Expr::Cast { ty, val } => {
                let prec = 14u8;
                let inner = self.render_expr_prec(*val, prec);
                let s = format!("({ty}) {inner}");
                if parent_prec > prec {
                    format!("({s})")
                } else {
                    s
                }
            }
            Expr::InstanceOf { val, ty } => {
                let prec = 9u8;
                let inner = self.render_expr_prec(*val, prec);
                let s = format!("{inner} instanceof {ty}");
                if parent_prec > prec {
                    format!("({s})")
                } else {
                    s
                }
            }
            Expr::ArrayLen(a) => format!("{}.length", self.render_expr_prec(*a, 15)),
            Expr::ArrayGet { arr, idx } => {
                format!(
                    "{}[{}]",
                    self.render_expr_prec(*arr, 15),
                    self.render_expr(*idx)
                )
            }
            Expr::NewInstance(ty) => format!("new {ty}()"),
            Expr::NewArray { elem_ty, len } => {
                format!("new {elem_ty}[{}]", self.render_expr(*len))
            }
            Expr::FilledNewArray { elem_ty, elements } => {
                let rendered: Vec<String> = elements.iter().map(|&e| self.render_expr(e)).collect();
                format!("new {elem_ty}[]{{{}}}", rendered.join(", "))
            }
            Expr::StaticArrayInit { elem_ty, literals } => {
                format!("new {elem_ty}[]{{{}}}", literals.join(", "))
            }
            Expr::FieldGet {
                receiver,
                owner,
                name,
            } => match receiver {
                Some(r) => {
                    let recv_str = self.render_expr_prec(*r, 15);
                    if recv_str == "this" {
                        format!("this.{name}")
                    } else {
                        format!("{recv_str}.{name}")
                    }
                }
                None => format!("{owner}.{name}"),
            },
            Expr::Call {
                receiver,
                owner,
                name,
                args,
                arg_types,
                is_ctor,
                is_super_ctor,
                is_super_call,
                decrypted_hint,
                ..
            } => {
                // Fold redundant autoboxing+unboxing (`Integer.valueOf(x).intValue()` -> `x`)
                if let Some(r) = receiver
                    && args.is_empty()
                    && matches!(
                        name.as_str(),
                        "intValue"
                            | "longValue"
                            | "booleanValue"
                            | "floatValue"
                            | "doubleValue"
                            | "shortValue"
                            | "byteValue"
                            | "charValue"
                    )
                    && let Expr::Call {
                        receiver: None,
                        owner: box_owner,
                        name: box_name,
                        args: box_args,
                        ..
                    } = self.get(*r)
                    && box_name == "valueOf"
                    && box_args.len() == 1
                    && matches!(
                        box_owner.as_str(),
                        "Integer"
                            | "Long"
                            | "Boolean"
                            | "Float"
                            | "Double"
                            | "Short"
                            | "Byte"
                            | "Character"
                    )
                {
                    return self.render_expr_prec(box_args[0], parent_prec);
                }
                // Simplify Kotlin coroutine Boxing.boxInt(x) -> x and IntrinsicsKt.getCOROUTINE_SUSPENDED()
                if receiver.is_none() && !*is_ctor && !*is_super_ctor {
                    if owner == "Boxing"
                        && args.len() == 1
                        && matches!(
                            name.as_str(),
                            "boxInt"
                                | "boxLong"
                                | "boxBoolean"
                                | "boxFloat"
                                | "boxDouble"
                                | "boxShort"
                                | "boxByte"
                                | "boxChar"
                        )
                    {
                        return self.render_expr_prec(args[0], parent_prec);
                    }
                    if owner == "IntrinsicsKt"
                        && name == "getCOROUTINE_SUSPENDED"
                        && args.is_empty()
                    {
                        return "COROUTINE_SUSPENDED".into();
                    }
                    if owner == "Intrinsics" && name == "areEqual" && args.len() == 2 {
                        return format!(
                            "Objects.equals({}, {})",
                            self.render_expr(args[0]),
                            self.render_expr(args[1])
                        );
                    }
                    // Recover Kotlin `$default` synthetic bridge calls by decoding the trailing
                    // bitmask (`int`) + `Object` marker (`null`) and eliding default zero placeholders!
                    // e.g. `StringsKt.startsWith$default(p0, "http", false, 2, null)` -> `StringsKt.startsWith(p0, "http")`
                    if let Some(base_name) = name.strip_suffix("$default")
                        && !base_name.is_empty()
                        && let Some(recovered) =
                            self.try_render_kotlin_default_call(owner, base_name, args, arg_types)
                    {
                        return recovered;
                    }
                }
                let rendered_args: Vec<String> =
                    args.iter().map(|&a| self.render_expr(a)).collect();
                if *is_super_ctor {
                    format!("{name}({})", rendered_args.join(", "))
                } else if *is_ctor {
                    // Decode Kotlin default-arg synthetic constructors ending in `(..., int mask, DefaultConstructorMarker = null)`
                    if arg_types
                        .last()
                        .is_some_and(|t| t == "DefaultConstructorMarker")
                        && let Some(clean_ctor) =
                            self.try_render_kotlin_default_ctor(owner, args)
                    {
                        return clean_ctor;
                    }
                    if owner.contains("$$ExternalSyntheticLambda") || owner.contains("-$Lambda$") {
                        format!("new {owner}({}) /* lambda */", rendered_args.join(", "))
                    } else {
                        format!("new {owner}({})", rendered_args.join(", "))
                    }
                } else if let Some(r) = receiver {
                    let recv_str = self.render_expr_prec(*r, 15);
                    if *is_super_call && recv_str == "this" {
                        format!("super.{name}({})", rendered_args.join(", "))
                    } else if recv_str == "this" {
                        format!("{name}({})", rendered_args.join(", "))
                    } else {
                        format!("{recv_str}.{name}({})", rendered_args.join(", "))
                    }
                } else if let Some(hint) = decrypted_hint {
                    let safe_hint = hint.replace("*/", "* /");
                    format!(
                        "{owner}.{name}({}) /* => {:?} */",
                        rendered_args.join(", "),
                        safe_hint
                    )
                } else {
                    format!("{owner}.{name}({})", rendered_args.join(", "))
                }
            }
        }
    }

    pub fn render_condition(
        &self,
        lhs: ExprId,
        rhs: Option<ExprId>,
        op: &str,
        is_null_cmp: bool,
        is_bool_cmp: bool,
    ) -> String {
        // Fold `Compare(a, b) <op> 0` directly into `a <op> b`!
        if rhs.is_none()
            && let Expr::Compare { lhs: cl, rhs: cr } = self.get(lhs)
        {
            let prec = binary_precedence(op);
            return format!(
                "{} {op} {}",
                self.render_expr_prec(*cl, prec),
                self.render_expr_prec(*cr, prec + 1)
            );
        }

        if let Some(r) = rhs {
            let prec = binary_precedence(op);
            return format!(
                "{} {op} {}",
                self.render_expr_prec(lhs, prec),
                self.render_expr_prec(r, prec + 1)
            );
        }

        if is_bool_cmp && matches!(op, "==" | "!=") {
            let expr_s = self.render_expr_prec(lhs, 14);
            return if op == "!=" {
                expr_s
            } else {
                negate_simple_expr(&expr_s)
            };
        }

        if is_null_cmp && matches!(op, "==" | "!=") {
            return format!("{} {op} null", self.render_expr_prec(lhs, 8));
        }

        format!("{} {op} 0", self.render_expr_prec(lhs, 8))
    }

    /// Returns true if the expression has no observable side effects (pure literal/local/field).
    pub fn is_pure(&self, id: ExprId) -> bool {
        match self.get(id) {
            Expr::Reg { .. }
            | Expr::IntLit { .. }
            | Expr::FloatLit(_)
            | Expr::DoubleLit(_)
            | Expr::BoolLit(_)
            | Expr::NullLit
            | Expr::StrLit(_)
            | Expr::ClassLit(_) => true,
            Expr::Unary { rhs, .. }
            | Expr::Cast { val: rhs, .. }
            | Expr::InstanceOf { val: rhs, .. } => self.is_pure(*rhs),
            Expr::Binary { lhs, rhs, .. } | Expr::Compare { lhs, rhs } => {
                self.is_pure(*lhs) && self.is_pure(*rhs)
            }
            Expr::StringConcat(parts) => parts.iter().all(|p| self.is_pure(*p)),
            Expr::FieldGet { receiver, .. } => receiver.is_none_or(|r| self.is_pure(r)),
            _ => false,
        }
    }

    fn is_zero_default_expr(&self, id: ExprId) -> bool {
        match self.get(id) {
            Expr::NullLit | Expr::BoolLit(false) => true,
            Expr::IntLit { value: 0, .. } => true,
            Expr::FloatLit(f) => *f == 0.0,
            Expr::DoubleLit(d) => *d == 0.0,
            _ => false,
        }
    }

    /// Decodes a Kotlin `foo$default(..., mask, null)` synthetic bridge call by verifying which
    /// arguments correspond to set bits in the trailing bitmask and omitting defaulted placeholders.
    fn try_render_kotlin_default_call(
        &self,
        owner: &str,
        base_name: &str,
        args: &[ExprId],
        arg_types: &[String],
    ) -> Option<String> {
        // Kotlin `$default` always ends with `(<mask: int>, <marker: Object = null>)` (or multi-mask for >32 params)
        if args.len() < 3 {
            return None;
        }
        if !matches!(
            self.get(*args.last()?),
            Expr::NullLit | Expr::IntLit { value: 0, res_comment: None }
        ) {
            return None;
        }
        let mask_val = match self.get(args[args.len() - 2]) {
            Expr::IntLit { value, .. } if *value >= 0 && *value <= i32::MAX as i64 => *value as u32,
            Expr::BoolLit(b) if arg_types.get(args.len() - 2).map(String::as_str) == Some("int") => {
                u32::from(*b)
            }
            _ => return None,
        };
        let payload = &args[..args.len() - 2];
        let payload_len = payload.len();
        if payload_len == 0 || payload_len > 31 {
            return None;
        }

        let check_layout = |offset: usize| -> bool {
            if payload_len <= offset {
                return false;
            }
            let param_count = payload_len - offset;
            if mask_val != 0 && (32 - mask_val.leading_zeros()) as usize > param_count {
                return false;
            }
            for bit in 0..param_count {
                if (mask_val & (1u32 << bit)) != 0 && !self.is_zero_default_expr(payload[offset + bit])
                {
                    return false;
                }
            }
            true
        };

        let first_ty = arg_types.first().map(String::as_str).unwrap_or("");
        let owner_simple = owner.rsplit('.').next().unwrap_or(owner);
        let r_ok = check_layout(1);
        let n_ok = check_layout(0);
        let offset = match (r_ok, n_ok) {
            (true, false) => 1usize,
            (false, true) => 0usize,
            (true, true) => {
                // Disambiguate: instance method receiver matches owner type (or `$DefaultImpls`),
                // or extension `*Kt` receiver is arg0
                if first_ty == owner_simple
                    || owner_simple.strip_suffix("$DefaultImpls") == Some(first_ty)
                    || (owner_simple.ends_with("Kt")
                        && matches!(
                            first_ty,
                            "CharSequence" | "String" | "List" | "Collection" | "Iterable" | "Map" | "View" | "Context"
                        ))
                {
                    1
                } else {
                    0
                }
            }
            // Kotlin member extension function (`fun Ext.foo(...)` inside `Owner`):
            // payload starts with `(dispatchReceiver: Owner, extensionReceiver: Ext, params...)` -> offset = 2!
            (false, false) if first_ty == owner_simple && check_layout(2) => 2,
            (false, false) => return None,
        };
        let param_count = payload_len - offset;

        // Find highest non-default parameter index so trailing defaults are cleanly dropped,
        // while middle defaulted slots keep `/* default */` so argument positions remain faithful.
        let mut last_explicit: Option<usize> = None;
        for bit in 0..param_count {
            if (mask_val & (1u32 << bit)) == 0 {
                last_explicit = Some(bit);
            }
        }
        let mut rendered_params: Vec<String> = Vec::new();
        if let Some(last_idx) = last_explicit {
            for bit in 0..=last_idx {
                if (mask_val & (1u32 << bit)) != 0 {
                    rendered_params.push("/* default */".into());
                } else {
                    rendered_params.push(self.render_expr(payload[offset + bit]));
                }
            }
        }

        if offset == 2 {
            let dispatch_str = self.render_expr_prec(payload[0], 15);
            let mut full_args = Vec::with_capacity(1 + rendered_params.len());
            full_args.push(self.render_expr(payload[1]));
            full_args.extend(rendered_params);
            if dispatch_str == "this" {
                Some(format!("{base_name}({})", full_args.join(", ")))
            } else {
                Some(format!(
                    "{dispatch_str}.{base_name}({})",
                    full_args.join(", ")
                ))
            }
        } else if offset == 1 {
            let recv_str = self.render_expr_prec(payload[0], 15);
            if (first_ty == owner_simple
                || owner_simple.strip_suffix("$DefaultImpls") == Some(first_ty))
                && !owner_simple.ends_with("Kt")
            {
                if recv_str == "this" {
                    Some(format!("{base_name}({})", rendered_params.join(", ")))
                } else {
                    Some(format!(
                        "{recv_str}.{base_name}({})",
                        rendered_params.join(", ")
                    ))
                }
            } else {
                let mut full_args = Vec::with_capacity(1 + rendered_params.len());
                full_args.push(self.render_expr(payload[0]));
                full_args.extend(rendered_params);
                Some(format!("{owner}.{base_name}({})", full_args.join(", ")))
            }
        } else {
            Some(format!(
                "{owner}.{base_name}({})",
                rendered_params.join(", ")
            ))
        }
    }

    /// Decodes a Kotlin default-parameter constructor `new Foo(..., mask, DefaultConstructorMarker=null)`.
    fn try_render_kotlin_default_ctor(&self, owner: &str, args: &[ExprId]) -> Option<String> {
        if args.len() < 3 {
            return None;
        }
        if !matches!(
            self.get(*args.last()?),
            Expr::NullLit | Expr::IntLit { value: 0, res_comment: None }
        ) {
            return None;
        }
        let mask_val = match self.get(args[args.len() - 2]) {
            Expr::IntLit { value, .. } if *value >= 0 && *value <= i32::MAX as i64 => *value as u32,
            Expr::BoolLit(b) => u32::from(*b),
            _ => return None,
        };
        let payload = &args[..args.len() - 2];
        let param_count = payload.len();
        if param_count == 0 || param_count > 31 {
            return None;
        }
        if mask_val != 0 && (32 - mask_val.leading_zeros()) as usize > param_count {
            return None;
        }
        for (bit, &arg) in payload.iter().enumerate() {
            if (mask_val & (1u32 << bit)) != 0 && !self.is_zero_default_expr(arg) {
                return None;
            }
        }
        let mut last_explicit: Option<usize> = None;
        for bit in 0..param_count {
            if (mask_val & (1u32 << bit)) == 0 {
                last_explicit = Some(bit);
            }
        }
        let mut rendered_params = Vec::new();
        if let Some(last_idx) = last_explicit {
            for (bit, &arg) in payload.iter().enumerate().take(last_idx + 1) {
                if (mask_val & (1u32 << bit)) != 0 {
                    rendered_params.push("/* default */".into());
                } else {
                    rendered_params.push(self.render_expr(arg));
                }
            }
        }
        Some(format!("new {owner}({})", rendered_params.join(", ")))
    }
}

fn negate_simple_expr(expr: &str) -> String {
    if let Some(stripped) = expr.strip_prefix('!') {
        stripped.to_string()
    } else if expr.contains(' ') {
        format!("!({expr})")
    } else {
        format!("!{expr}")
    }
}

fn binary_precedence(op: &str) -> u8 {
    match op {
        "*" | "/" | "%" => 12,
        "+" | "-" => 11,
        "<<" | ">>" | ">>>" => 10,
        "<" | "<=" | ">" | ">=" => 9,
        "==" | "!=" => 8,
        "&" => 7,
        "^" => 6,
        "|" => 5,
        "&&" => 4,
        "||" => 3,
        _ => 1,
    }
}

pub struct LiftContext<'a, F> {
    pub dex: &'a DexFile<'a>,
    pub current_class: &'a str,
    pub method: &'a MethodOutline,
    pub code: &'a MethodCode,
    pub resolve_res: F,
    pub renames: &'a BTreeMap<String, String>,
    pub colliding_names: &'a HashSet<String>,
    pub param_names: HashMap<u16, (String, String)>,
    pub debug_locals: HashMap<u16, String>,
    pub reg_types: HashMap<u16, String>,
    /// Tracks active versioned local name for each register so reusing `v0` across incompatible
    /// types (`int` -> `TextView`) gets a clean fresh local name instead of invalid Java.
    pub reg_var_names: HashMap<u16, String>,
    pub var_counters: HashMap<String, usize>,
    pub imports: BTreeSet<String>,
    /// Set of instruction indices to skip (e.g. Kotlin `Intrinsics.checkNotNullParameter` boilerplate).
    pub skip_insns: BTreeSet<usize>,
    /// When true (`fe-decompiler-1.0` default), emits canonical raw register tokens (`%r{reg}`)
    /// so `ssa::run_ssa_and_type_inference` performs exact Cytron SSA + Phi + type-bounds inference.
    pub raw_ssa_mode: bool,
    /// Per-method cache for sandboxed Micro-VM static string decryptor evaluations.
    decrypted_call_cache: HashMap<(u32, Vec<VmValue>), Option<String>>,
    /// Remaining Micro-VM evaluation budget for this method.
    vm_evals_left: usize,
}

impl<'a, F> LiftContext<'a, F>
where
    F: Fn(u32) -> Option<String>,
{
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        dex: &'a DexFile<'a>,
        current_class: &'a str,
        method: &'a MethodOutline,
        code: &'a MethodCode,
        resolve_res: F,
        renames: &'a BTreeMap<String, String>,
        colliding_names: &'a HashSet<String>,
        debug_info: Option<&MethodDebugInfo>,
        kotlin_param_names: Option<&[String]>,
    ) -> Self {
        let mut param_names = HashMap::new();
        let mut reg_types = HashMap::new();
        let mut reg_var_names = HashMap::new();
        let mut used_param_names: BTreeSet<String> = BTreeSet::new();
        let is_static = method.access_flags.iter().any(|f| f == "static");
        let cur_pkg = current_class.rsplit_once('.').map(|(p, _)| p).unwrap_or("");
        let mut reg = code.registers_size.saturating_sub(code.ins_size);
        if !is_static && code.ins_size > 0 {
            let this_ty = format_class_display_safe(current_class, cur_pkg, colliding_names);
            param_names.insert(reg, ("this".into(), this_ty.clone()));
            reg_types.insert(reg, this_ty);
            reg_var_names.insert(reg, "this".into());
            used_param_names.insert("this".into());
            reg = reg.saturating_add(1);
        }
        let mut param_regs: Vec<(usize, u16, String)> = Vec::with_capacity(method.params.len());
        let mut explicit_param_names: HashMap<u16, String> = HashMap::new();
        for (idx, pty) in method.params.iter().enumerate() {
            let short_ty = format_class_display_safe(pty, cur_pkg, colliding_names);
            // Priority: 1) User rename, 2) DEX debug_info_item, 3) @kotlin.Metadata ValueParameter
            let user_key = format!("param:{}#{idx}", method.canonical_id);
            let explicit = renames
                .get(&user_key)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    debug_info
                        .and_then(|di| di.param_names.get(idx))
                        .and_then(|opt| opt.as_ref())
                        .filter(|n| is_valid_java_ident(n) && !used_param_names.contains(*n))
                        .cloned()
                })
                .or_else(|| {
                    kotlin_param_names
                        .and_then(|kp| kp.get(idx))
                        .filter(|n| is_valid_java_ident(n) && !used_param_names.contains(*n))
                        .cloned()
                });
            if let Some(name) = explicit {
                used_param_names.insert(name.clone());
                explicit_param_names.insert(reg, name.clone());
                param_names.insert(reg, (name.clone(), short_ty.clone()));
                reg_var_names.insert(reg, name);
            } else {
                // Temporary placeholder replaced after `recover_kotlin_param_names()` with type-inferred JADX name
                let placeholder = format!("p{idx}");
                param_names.insert(reg, (placeholder.clone(), short_ty.clone()));
                reg_var_names.insert(reg, placeholder);
            }
            reg_types.insert(reg, short_ty.clone());
            param_regs.push((idx, reg, short_ty));
            let width = if pty == "long" || pty == "double" {
                2
            } else {
                1
            };
            reg = reg.saturating_add(width);
        }

        let debug_locals = debug_info
            .map(|di| di.local_names.clone())
            .unwrap_or_default();
        if let Some(di) = debug_info {
            for (&reg_id, full_ty) in &di.local_types {
                reg_types
                    .entry(reg_id)
                    .or_insert_with(|| format_class_display_safe(full_ty, cur_pkg, colliding_names));
            }
        }

        let mut ctx = Self {
            dex,
            current_class,
            method,
            code,
            resolve_res,
            renames,
            colliding_names,
            param_names,
            debug_locals,
            reg_types,
            reg_var_names,
            var_counters: HashMap::new(),
            imports: BTreeSet::new(),
            skip_insns: BTreeSet::new(),
            raw_ssa_mode: true,
            decrypted_call_cache: HashMap::new(),
            vm_evals_left: 24,
        };
        ctx.recover_kotlin_param_names(&mut explicit_param_names, &mut used_param_names);

        // Assign JADX-style type-inferred names (e.g., `iJsBridgeContextV2`, `jSONObject`,
        // `continuation`, `str`, `z`, `i`) to every parameter that lacked debug/Kotlin/user names.
        for (idx, preg, short_ty) in &param_regs {
            if explicit_param_names.contains_key(preg) {
                continue;
            }
            let base = suggested_var_base(short_ty);
            let inferred = if base == "v" {
                alloc_unique_ident(&format!("p{idx}"), &mut used_param_names)
            } else {
                alloc_unique_ident(&base, &mut used_param_names)
            };
            if let Some(entry) = ctx.param_names.get_mut(preg) {
                entry.0 = inferred.clone();
            }
            ctx.reg_var_names.insert(*preg, inferred);
        }
        ctx
    }

    /// Scans the entry prologue for Kotlin `Intrinsics.checkNotNullParameter(pK, "realName")`,
    /// `Objects.requireNonNull(pK, "realName")`, or `Preconditions.checkNotNull(pK, "realName")`
    /// (including through prologue `move-object` copies) and recovers the original parameter identifiers.
    /// Zero-allocation fast path when no null-check call is present.
    fn recover_kotlin_param_names(
        &mut self,
        explicit_param_names: &mut HashMap<u16, String>,
        used_param_names: &mut BTreeSet<String>,
    ) {
        if self.method.params.is_empty() || self.code.insns.len() < 2 {
            return;
        }
        // Track only `(insn_idx, string_idx)` without decoding strings unless a Kotlin/Objects null-check matches.
        let mut reg_const_str_idx: [(u16, usize, u32); 16] = [(0, 0, 0); 16];
        let mut const_len = 0usize;
        // Track prologue `move-object vDst, pK` copies so D8/R8-moved params still resolve cleanly.
        let mut reg_param_alias: [(u16, u16); 16] = [(0, 0); 16];
        let mut alias_len = 0usize;

        for (i, insn) in self.code.insns.iter().enumerate().take(48) {
            if insn.is_payload {
                continue;
            }
            match insn.opcode {
                0x07..=0x09 => {
                    if insn.regs.len() >= 2 {
                        let dst = insn.regs[0];
                        let src = insn.regs[1];
                        let resolved_param = if self.param_names.contains_key(&src) {
                            Some(src)
                        } else {
                            reg_param_alias[..alias_len]
                                .iter()
                                .find(|(r, _)| *r == src)
                                .map(|(_, p)| *p)
                        };
                        if let Some(orig_param) = resolved_param {
                            if let Some(slot) = reg_param_alias[..alias_len]
                                .iter_mut()
                                .find(|(r, _)| *r == dst)
                            {
                                *slot = (dst, orig_param);
                            } else if alias_len < reg_param_alias.len() {
                                reg_param_alias[alias_len] = (dst, orig_param);
                                alias_len += 1;
                            }
                        }
                    }
                }
                0x1a | 0x1b => {
                    if let (Some(&dst), Some(sidx)) = (insn.regs.first(), insn.ref_index) {
                        if let Some(slot) = reg_const_str_idx[..const_len]
                            .iter_mut()
                            .find(|(r, _, _)| *r == dst)
                        {
                            *slot = (dst, i, sidx);
                        } else if const_len < reg_const_str_idx.len() {
                            reg_const_str_idx[const_len] = (dst, i, sidx);
                            const_len += 1;
                        }
                    }
                }
                0x71 | 0x77 => {
                    // Zero-allocation check for Intrinsics.checkNotNullParameter / Objects.requireNonNull / Preconditions.checkNotNull
                    if const_len > 0
                        && insn.regs.len() == 2
                        && let Some(midx) = insn.ref_index
                        && let Some((cls_idx, name_idx)) = self.dex.get_method_id_indices(midx)
                        && let Some(cls_bytes) = self.dex.get_type_descriptor_bytes(cls_idx)
                        && let Some(name_bytes) = self.dex.get_string_bytes(name_idx)
                    {
                        let is_kotlin_check = cls_bytes.ends_with(b"kotlin/jvm/internal/Intrinsics;")
                            && (name_bytes == b"checkNotNullParameter"
                                || name_bytes == b"checkParameterIsNotNull");
                        let is_objects_check = cls_bytes == b"Ljava/util/Objects;"
                            && name_bytes == b"requireNonNull";
                        let is_preconditions_check = cls_bytes.ends_with(b"/Preconditions;")
                            && name_bytes == b"checkNotNull";
                        if is_kotlin_check || is_objects_check || is_preconditions_check {
                            let raw_reg = insn.regs[0];
                            let param_reg = if self.param_names.contains_key(&raw_reg) {
                                raw_reg
                            } else {
                                reg_param_alias[..alias_len]
                                    .iter()
                                    .find(|(r, _)| *r == raw_reg)
                                    .map(|(_, p)| *p)
                                    .unwrap_or(raw_reg)
                            };
                            let str_reg = insn.regs[1];
                            if self.param_names.contains_key(&param_reg)
                                && !explicit_param_names.contains_key(&param_reg)
                                && let Some(&(_, str_insn_idx, sidx)) = reg_const_str_idx
                                    [..const_len]
                                    .iter()
                                    .find(|(r, _, _)| *r == str_reg)
                                && let Ok(raw_name) = self.dex.get_string(sidx)
                                && is_valid_java_ident(&raw_name)
                                && used_param_names.insert(raw_name.clone())
                            {
                                explicit_param_names.insert(param_reg, raw_name.clone());
                                if let Some(entry) = self.param_names.get_mut(&param_reg) {
                                    entry.0 = raw_name.clone();
                                }
                                self.reg_var_names.insert(param_reg, raw_name);
                                self.skip_insns.insert(str_insn_idx);
                                self.skip_insns.insert(i);
                            }
                        }
                    }
                }
                // Stop prologue scan on first control-flow jump
                0x28..=0x3d | 0x0e..=0x11 | 0x27 => break,
                _ => {}
            }
        }
    }

    pub fn ordered_param_names(&self) -> Vec<String> {
        let is_static = self.method.access_flags.iter().any(|f| f == "static");
        let mut reg = self.code.registers_size.saturating_sub(self.code.ins_size);
        if !is_static && self.code.ins_size > 0 {
            reg = reg.saturating_add(1);
        }
        let mut out = Vec::with_capacity(self.method.params.len());
        for (idx, pty) in self.method.params.iter().enumerate() {
            let name = self
                .param_names
                .get(&reg)
                .map(|(n, _)| n.clone())
                .unwrap_or_else(|| format!("p{idx}"));
            out.push(name);
            let width = if pty == "long" || pty == "double" {
                2
            } else {
                1
            };
            reg = reg.saturating_add(width);
        }
        out
    }

    pub fn is_this_reg(&self, r: u16) -> bool {
        self.param_names
            .get(&r)
            .is_some_and(|(n, _)| n == "this")
    }

    pub fn reg_name(&self, r: u16) -> String {
        if self.raw_ssa_mode {
            return format!("%r{r}");
        }
        if let Some(n) = self.reg_var_names.get(&r) {
            return n.clone();
        }
        self.param_names
            .get(&r)
            .map(|(n, _)| n.clone())
            .unwrap_or_else(|| format!("v{r}"))
    }

    pub fn snapshot_reg_types(&self) -> HashMap<u16, String> {
        self.reg_types.clone()
    }

    pub fn restore_reg_types(&mut self, state: &HashMap<u16, String>) {
        self.reg_types = state.clone();
    }

    /// Collapses Dalvik wide (`long` / `double`) register pairs into single Java call arguments,
    /// eliminating duplicate high-half registers (e.g. `delay(v3, v4, this)` -> `delay(v3, this)`).
    fn lift_call_args(
        &self,
        arena: &mut IrArena,
        params: &[String],
        arg_regs: &[u16],
    ) -> Vec<ExprId> {
        let mut out = Vec::with_capacity(params.len());
        let mut pos = 0usize;
        for p in params {
            let Some(&r) = arg_regs.get(pos) else {
                break;
            };
            out.push(self.reg_expr(arena, r));
            pos += if p == "long" || p == "double" { 2 } else { 1 };
        }
        // Fallback for malformed bytecode where arg_regs exceed params
        if params.is_empty() && !arg_regs.is_empty() {
            for &r in arg_regs {
                out.push(self.reg_expr(arena, r));
            }
        }
        out
    }

    /// Assigns a clean typed variable name when a register switches between incompatible types
    /// (e.g. `int` -> `TextView`), while keeping stable names for same-type updates (`v1 = v1 + 1`).
    /// For parameter registers (`p0`), only splits on incompatible overwrites inside leaf exit blocks
    /// (`allow_param_split`) so diamond CFG merges never lose register alignment while `p0 = 1; return p0;`
    /// cleanly splits & folds into `return true;`.
    fn assign_var_name(
        &mut self,
        r: u16,
        new_ty: Option<&str>,
        allow_split: bool,
        allow_param_split: bool,
    ) -> String {
        if self.raw_ssa_mode {
            if let Some(ty) = new_ty {
                self.reg_types.insert(r, ty.to_string());
            }
            return format!("%r{r}");
        }
        if let Some((pname, pty)) = self.param_names.get(&r) {
            let pname = pname.clone();
            let pty = pty.clone();
            if let Some(ty) = new_ty {
                let prev_ty = self
                    .reg_types
                    .get(&r)
                    .map(String::as_str)
                    .unwrap_or(pty.as_str());
                let compatible = types_compatible(prev_ty, ty);
                if !compatible && allow_split && allow_param_split && pname != "this" {
                    let base = suggested_var_base(ty);
                    let count = self.var_counters.entry(base.clone()).or_insert(0);
                    *count += 1;
                    let fresh = if *count == 1 && base != "v" {
                        base
                    } else {
                        format!("{base}{count}")
                    };
                    self.reg_types.insert(r, ty.to_string());
                    self.reg_var_names.insert(r, fresh.clone());
                    return fresh;
                }
                self.reg_types.insert(r, ty.to_string());
            }
            return self.reg_name(r);
        }
        if let Some(ty) = new_ty {
            let prev_ty = self.reg_types.get(&r).map(String::as_str);
            let compatible = prev_ty.is_none_or(|pt| types_compatible(pt, ty));
            if !compatible && allow_split {
                let base = self
                    .debug_locals
                    .get(&r)
                    .cloned()
                    .unwrap_or_else(|| suggested_var_base(ty));
                let count = self.var_counters.entry(base.clone()).or_insert(0);
                *count += 1;
                let fresh = if *count == 1 && base != "v" {
                    base
                } else {
                    format!("{base}{count}")
                };
                self.reg_types.insert(r, ty.to_string());
                self.reg_var_names.insert(r, fresh.clone());
                return fresh;
            }
            self.reg_types.insert(r, ty.to_string());
        }
        self.reg_name(r)
    }

    fn reg_expr(&self, arena: &mut IrArena, r: u16) -> ExprId {
        arena.alloc(Expr::Reg {
            name: self.reg_name(r),
        })
    }

    fn record_import(&mut self, full_name: &str) {
        let base = full_name.trim_end_matches("[]");
        if !base.contains('.') || base.starts_with("java.lang.") && !base[10..].contains('.') {
            return;
        }
        let simple = base.rsplit('.').next().unwrap_or(base);
        if self.colliding_names.contains(simple) {
            // Never emit an ambiguous `import pkg.e;` when multiple classes share simple name `e`;
            // all colliding references are rendered with their full qualified name (`pkg.e`).
            return;
        }
        let cur_pkg = self
            .current_class
            .rsplit_once('.')
            .map(|(p, _)| p)
            .unwrap_or("");
        let target_pkg = base.rsplit_once('.').map(|(p, _)| p).unwrap_or("");
        if target_pkg != cur_pkg && !base.contains("$") {
            self.imports.insert(base.to_string());
        }
    }

    pub fn fmt_type(&self, full_name: &str) -> String {
        let cur_pkg = self
            .current_class
            .rsplit_once('.')
            .map(|(p, _)| p)
            .unwrap_or("");
        format_class_display_safe(full_name, cur_pkg, self.colliding_names)
    }

    fn apply_class_rename(&mut self, full_name: &str) -> String {
        self.record_import(full_name);
        if !self.renames.is_empty() {
            let cid = format!("class:{full_name}");
            if let Some(alias) = self.renames.get(&cid) {
                return alias.clone();
            }
        }
        self.fmt_type(full_name)
    }

    fn apply_method_rename(
        &self,
        owner_full: &str,
        params: &[String],
        ret: &str,
        mname: &str,
    ) -> String {
        let cid = format!("method:{owner_full}#{mname}({}):{ret}", params.join(","));
        if let Some(alias) = self.renames.get(&cid) {
            return alias.clone();
        }
        mname.to_string()
    }

    fn apply_field_rename(&self, owner_full: &str, fty_full: &str, fname: &str) -> String {
        let cid = format!("field:{owner_full}#{fname}:{fty_full}");
        if let Some(alias) = self.renames.get(&cid) {
            return alias.clone();
        }
        fname.to_string()
    }

    pub fn lift_block(
        &mut self,
        arena: &mut IrArena,
        insn_indices: &[usize],
        is_loop_block: bool,
        is_leaf_exit: bool,
    ) -> LiftedBlock {
        let mut stmts = Vec::new();
        let mut terminator = Terminator::Fallthrough;
        let mut pending_call: Option<(ExprId, String)> = None;
        let mut pending_new: HashMap<u16, String> = HashMap::new();
        let mut pending_new_alias: HashMap<u16, u16> = HashMap::new();
        let mut pending_filled_array: Option<(ExprId, String)> = None;
        let mut const_vm_vals: HashMap<u16, VmValue> = HashMap::new();
        let mut pending_vm_array: Option<VmValue> = None;

        for &idx in insn_indices {
            if self.skip_insns.contains(&idx) {
                continue;
            }
            let insn = &self.code.insns[idx];
            if insn.is_payload {
                continue;
            }

            if !matches!(insn.opcode, 0x0a..=0x0c) {
                if let Some((call_id, _)) = pending_call.take() {
                    stmts.push(Stmt::Eval(call_id));
                }
                pending_filled_array = None;
                pending_vm_array = None;
            }

            // Conservatively invalidate constant VM register value for opcodes that write regs[0]
            if !matches!(
                insn.opcode,
                0x00..=0x1b | 0x23..=0x26 | 0x28..=0x3d | 0x4b..=0x51 | 0x59..=0x5f | 0x67..=0x78
            ) && let Some(&dst) = insn.regs.first()
            {
                const_vm_vals.remove(&dst);
            }

            match insn.opcode {
                0x00 => {} // nop
                // move*
                0x01..=0x09 => {
                    if insn.regs.len() >= 2 {
                        let dst = insn.regs[0];
                        let src = insn.regs[1];
                        if let Some(v) = const_vm_vals.get(&src).cloned() {
                            const_vm_vals.insert(dst, v);
                        } else {
                            const_vm_vals.remove(&dst);
                        }
                        // D8/R8 often inserts `move-object v_range, v_new` right before
                        // `invoke-direct/range <init>` so the receiver sits at the start of a
                        // contiguous register window; track the alias so constructor fusion succeeds.
                        if matches!(insn.opcode, 0x07..=0x09) {
                            let orig = pending_new_alias.get(&src).copied().unwrap_or(src);
                            if pending_new.contains_key(&orig) {
                                pending_new_alias.insert(dst, orig);
                                continue;
                            }
                            pending_new_alias.remove(&dst);
                        }
                        let src_e = self.reg_expr(arena, src);
                        let ty = self.reg_types.get(&src).cloned();
                        let dst_name = self.assign_var_name(dst, ty.as_deref(), !is_loop_block, is_leaf_exit);
                        stmts.push(Stmt::Assign {
                            dst_name,
                            ty,
                            val: src_e,
                        });
                    }
                }
                // move-result*
                0x0a..=0x0c => {
                    if let Some(&dst) = insn.regs.first() {
                        if let Some(v) = pending_vm_array.take() {
                            const_vm_vals.insert(dst, v);
                        } else {
                            const_vm_vals.remove(&dst);
                        }
                        if let Some((arr_id, arr_ty)) = pending_filled_array.take() {
                            let dst_name = self.assign_var_name(dst, Some(&arr_ty), !is_loop_block, is_leaf_exit);
                            stmts.push(Stmt::Assign {
                                dst_name,
                                ty: Some(arr_ty),
                                val: arr_id,
                            });
                        } else if let Some((call_id, ret_ty)) = pending_call.take() {
                            let dst_name = self.assign_var_name(dst, Some(&ret_ty), !is_loop_block, is_leaf_exit);
                            stmts.push(Stmt::Assign {
                                dst_name,
                                ty: Some(ret_ty),
                                val: call_id,
                            });
                        }
                    }
                }
                // move-exception
                0x0d => {
                    if let Some(&dst) = insn.regs.first() {
                        let dst_name = self.assign_var_name(dst, Some("Throwable"), !is_loop_block, is_leaf_exit);
                        stmts.push(Stmt::CatchBind { dst_name });
                    }
                }
                // return-void / return*
                0x0e => {
                    stmts.push(Stmt::Return(None));
                    terminator = Terminator::Return;
                }
                0x0f..=0x11 => {
                    if let Some(&r) = insn.regs.first() {
                        let val = self.reg_expr(arena, r);
                        stmts.push(Stmt::Return(Some(val)));
                    } else {
                        stmts.push(Stmt::Return(None));
                    }
                    terminator = Terminator::Return;
                }
                // const*
                0x12..=0x19 => {
                    if let (Some(&dst), Some(lit)) = (insn.regs.first(), insn.literal) {
                        let is_wide = matches!(insn.opcode, 0x16..=0x19);
                        const_vm_vals.insert(
                            dst,
                            if is_wide {
                                VmValue::Long(lit)
                            } else {
                                VmValue::Int(lit as i32)
                            },
                        );
                        let res_comment = if (0x7f00_0000..=0x7fff_ffff).contains(&lit) {
                            (self.resolve_res)(lit as u32)
                        } else {
                            None
                        };
                        let ty = if is_wide { "long" } else { "int" }.to_string();
                        let dst_name = self.assign_var_name(dst, Some(&ty), !is_loop_block, is_leaf_exit);
                        let expr = arena.alloc(Expr::IntLit {
                            value: lit,
                            res_comment,
                        });
                        stmts.push(Stmt::Assign {
                            dst_name,
                            ty: Some(ty),
                            val: expr,
                        });
                    }
                }
                // const-string*
                0x1a | 0x1b => {
                    if let (Some(&dst), Some(sidx)) = (insn.regs.first(), insn.ref_index) {
                        let s = self.dex.get_string(sidx).unwrap_or_default();
                        if s.len() <= 4096 {
                            const_vm_vals.insert(dst, VmValue::Str(s.clone()));
                        } else {
                            const_vm_vals.remove(&dst);
                        }
                        let dst_name = self.assign_var_name(dst, Some("String"), !is_loop_block, is_leaf_exit);
                        let expr = arena.alloc(Expr::StrLit(s));
                        stmts.push(Stmt::Assign {
                            dst_name,
                            ty: Some("String".into()),
                            val: expr,
                        });
                    }
                }
                // const-class
                0x1c => {
                    if let (Some(&dst), Some(tidx)) = (insn.regs.first(), insn.ref_index) {
                        let t = self
                            .dex
                            .get_type_descriptor(tidx)
                            .map(|d| self.apply_class_rename(&format_type_descriptor(&d)))
                            .unwrap_or_else(|_| "Object".into());
                        let dst_name = self.assign_var_name(dst, Some("Class<?>"), !is_loop_block, is_leaf_exit);
                        let expr = arena.alloc(Expr::ClassLit(t));
                        stmts.push(Stmt::Assign {
                            dst_name,
                            ty: Some("Class<?>".into()),
                            val: expr,
                        });
                    }
                }
                0x1d => {
                    if let Some(&r) = insn.regs.first() {
                        let e = self.reg_expr(arena, r);
                        stmts.push(Stmt::MonitorEnter(e));
                    }
                }
                0x1e => {
                    if let Some(&r) = insn.regs.first() {
                        let e = self.reg_expr(arena, r);
                        stmts.push(Stmt::MonitorExit(e));
                    }
                }
                // check-cast
                0x1f => {
                    if let (Some(&dst), Some(tidx)) = (insn.regs.first(), insn.ref_index) {
                        let ty = self
                            .dex
                            .get_type_descriptor(tidx)
                            .map(|d| self.apply_class_rename(&format_type_descriptor(&d)))
                            .unwrap_or_else(|_| "Object".into());
                        let val = self.reg_expr(arena, dst);
                        let expr = arena.alloc(Expr::Cast {
                            ty: ty.clone(),
                            val,
                        });
                        let dst_name = self.assign_var_name(dst, Some(&ty), !is_loop_block, is_leaf_exit);
                        stmts.push(Stmt::Assign {
                            dst_name,
                            ty: Some(ty),
                            val: expr,
                        });
                    }
                }
                // instance-of
                0x20 => {
                    if insn.regs.len() >= 2
                        && let Some(tidx) = insn.ref_index
                    {
                        let dst = insn.regs[0];
                        let src = insn.regs[1];
                        if let Some(v) = const_vm_vals.get(&src).cloned() {
                            const_vm_vals.insert(dst, v);
                        } else {
                            const_vm_vals.remove(&dst);
                        }
                        let ty = self
                            .dex
                            .get_type_descriptor(tidx)
                            .map(|d| self.apply_class_rename(&format_type_descriptor(&d)))
                            .unwrap_or_else(|_| "Object".into());
                        let val = self.reg_expr(arena, src);
                        let expr = arena.alloc(Expr::InstanceOf { val, ty });
                        let dst_name = self.assign_var_name(dst, Some("boolean"), !is_loop_block, is_leaf_exit);
                        stmts.push(Stmt::Assign {
                            dst_name,
                            ty: Some("boolean".into()),
                            val: expr,
                        });
                    }
                }
                // array-length
                0x21 => {
                    if insn.regs.len() >= 2 {
                        let dst = insn.regs[0];
                        let arr = self.reg_expr(arena, insn.regs[1]);
                        let expr = arena.alloc(Expr::ArrayLen(arr));
                        let dst_name = self.assign_var_name(dst, Some("int"), !is_loop_block, is_leaf_exit);
                        stmts.push(Stmt::Assign {
                            dst_name,
                            ty: Some("int".into()),
                            val: expr,
                        });
                    }
                }
                // new-instance (recorded for folding with subsequent invoke-direct <init>)
                0x22 => {
                    if let (Some(&dst), Some(tidx)) = (insn.regs.first(), insn.ref_index) {
                        let ty = self
                            .dex
                            .get_type_descriptor(tidx)
                            .map(|d| self.apply_class_rename(&format_type_descriptor(&d)))
                            .unwrap_or_else(|_| "Object".into());
                        pending_new.insert(dst, ty);
                    }
                }
                // new-array
                0x23 => {
                    if insn.regs.len() >= 2
                        && let Some(tidx) = insn.ref_index
                    {
                        let dst = insn.regs[0];
                        let len_reg = insn.regs[1];
                        let len = self.reg_expr(arena, len_reg);
                        let ty_full = self
                            .dex
                            .get_type_descriptor(tidx)
                            .map(|d| format_type_descriptor(&d))
                            .unwrap_or_else(|_| "Object[]".into());
                        if let Some(&VmValue::Int(n)) = const_vm_vals.get(&len_reg)
                            && (0..=1024).contains(&n)
                        {
                            let sz = n as usize;
                            match ty_full.as_str() {
                                "byte[]" => {
                                    const_vm_vals.insert(dst, VmValue::ByteArray(vec![0u8; sz]));
                                }
                                "char[]" => {
                                    const_vm_vals.insert(dst, VmValue::CharArray(vec![0u16; sz]));
                                }
                                "int[]" => {
                                    const_vm_vals.insert(dst, VmValue::IntArray(vec![0i32; sz]));
                                }
                                _ => {
                                    const_vm_vals.remove(&dst);
                                }
                            }
                        } else {
                            const_vm_vals.remove(&dst);
                        }
                        self.record_import(&ty_full);
                        let ty_short = self.fmt_type(&ty_full);
                        let elem_ty = ty_short.strip_suffix("[]").unwrap_or(&ty_short).to_string();
                        let expr = arena.alloc(Expr::NewArray { elem_ty, len });
                        let dst_name = self.assign_var_name(dst, Some(&ty_short), !is_loop_block, is_leaf_exit);
                        stmts.push(Stmt::Assign {
                            dst_name,
                            ty: Some(ty_short),
                            val: expr,
                        });
                    }
                }
                // filled-new-array / filled-new-array/range
                0x24 | 0x25 => {
                    if let Some(tidx) = insn.ref_index {
                        let ty_full = self
                            .dex
                            .get_type_descriptor(tidx)
                            .map(|d| format_type_descriptor(&d))
                            .unwrap_or_else(|_| "Object[]".into());
                        self.record_import(&ty_full);
                        let ty_short = self.fmt_type(&ty_full);
                        let elem_ty = ty_short.strip_suffix("[]").unwrap_or(&ty_short).to_string();
                        let elements: Vec<ExprId> =
                            insn.regs.iter().map(|&r| self.reg_expr(arena, r)).collect();
                        let expr = arena.alloc(Expr::FilledNewArray { elem_ty, elements });
                        pending_filled_array = Some((expr, ty_short));
                        pending_vm_array = if ty_full == "byte[]" && insn.regs.len() <= 512 {
                            insn.regs
                                .iter()
                                .map(|r| match const_vm_vals.get(r) {
                                    Some(VmValue::Int(v)) => Some(*v as u8),
                                    _ => None,
                                })
                                .collect::<Option<Vec<u8>>>()
                                .map(VmValue::ByteArray)
                        } else if ty_full == "int[]" && insn.regs.len() <= 512 {
                            insn.regs
                                .iter()
                                .map(|r| match const_vm_vals.get(r) {
                                    Some(VmValue::Int(v)) => Some(*v),
                                    _ => None,
                                })
                                .collect::<Option<Vec<i32>>>()
                                .map(VmValue::IntArray)
                        } else {
                            None
                        };
                    }
                }
                // fill-array-data: fuse with preceding `new <T>[len]` into `new <T>[]{...}` literal!
                0x26 => {
                    if let Some(&arr_r) = insn.regs.first() {
                        let arr_name = self.reg_name(arr_r);
                        if let Some(payload) = &insn.array_data {
                            if let Some(vm_arr) = const_vm_vals.get_mut(&arr_r) {
                                match (vm_arr, payload.element_width) {
                                    (VmValue::ByteArray(dst), 1) => {
                                        let n = dst.len().min(payload.data.len());
                                        dst[..n].copy_from_slice(&payload.data[..n]);
                                    }
                                    (VmValue::CharArray(dst), 2) => {
                                        let n = dst.len().min(payload.data.len() / 2);
                                        for (i, slot) in dst.iter_mut().take(n).enumerate() {
                                            *slot = u16::from_le_bytes([
                                                payload.data[i * 2],
                                                payload.data[i * 2 + 1],
                                            ]);
                                        }
                                    }
                                    (VmValue::IntArray(dst), 4) => {
                                        let n = dst.len().min(payload.data.len() / 4);
                                        for (i, slot) in dst.iter_mut().take(n).enumerate() {
                                            *slot = i32::from_le_bytes([
                                                payload.data[i * 4],
                                                payload.data[i * 4 + 1],
                                                payload.data[i * 4 + 2],
                                                payload.data[i * 4 + 3],
                                            ]);
                                        }
                                    }
                                    _ => {}
                                }
                            }
                            let inferred_elem = self
                                .reg_types
                                .get(&arr_r)
                                .and_then(|t| t.strip_suffix("[]"))
                                .map(String::from)
                                .unwrap_or_else(|| match payload.element_width {
                                    1 => "byte".into(),
                                    2 => "short".into(),
                                    4 => "int".into(),
                                    8 => "long".into(),
                                    _ => "byte".into(),
                                });
                            let literals = format_array_payload_literals(&inferred_elem, payload);
                            let fused = if let Some(Stmt::Assign { dst_name, val, .. }) =
                                stmts.last_mut()
                                && dst_name == &arr_name
                                && matches!(arena.get(*val), Expr::NewArray { .. })
                            {
                                let elem_ty = match arena.get(*val) {
                                    Expr::NewArray { elem_ty, .. } => elem_ty.clone(),
                                    _ => inferred_elem.clone(),
                                };
                                let lit_expr = arena.alloc(Expr::StaticArrayInit {
                                    elem_ty,
                                    literals: literals.clone(),
                                });
                                *val = lit_expr;
                                true
                            } else {
                                false
                            };
                            if !fused {
                                let lit_expr = arena.alloc(Expr::StaticArrayInit {
                                    elem_ty: inferred_elem.clone(),
                                    literals,
                                });
                                stmts.push(Stmt::Assign {
                                    dst_name: arr_name,
                                    ty: Some(format!("{inferred_elem}[]")),
                                    val: lit_expr,
                                });
                            }
                        } else {
                            stmts.push(Stmt::Comment(format!("fill-array-data({arr_name})")));
                        }
                    }
                }
                // throw
                0x27 => {
                    if let Some(&r) = insn.regs.first() {
                        let e = self.reg_expr(arena, r);
                        stmts.push(Stmt::Throw(e));
                    }
                    terminator = Terminator::Throw;
                }
                // goto*
                0x28..=0x2a => {
                    if let Some(t) = insn.branch_target {
                        terminator = Terminator::Goto(t);
                    }
                }
                // packed-switch / sparse-switch
                0x2b | 0x2c => {
                    if let Some(&r) = insn.regs.first() {
                        let expr = self.reg_expr(arena, r);
                        terminator = Terminator::Switch {
                            expr,
                            cases: insn.switch_cases.clone(),
                        };
                    }
                }
                // cmpl-float / cmpg-float / cmpl-double / cmpg-double / cmp-long
                0x2d..=0x31 => {
                    if insn.regs.len() >= 3 {
                        let dst = insn.regs[0];
                        let lhs = self.reg_expr(arena, insn.regs[1]);
                        let rhs = self.reg_expr(arena, insn.regs[2]);
                        let expr = arena.alloc(Expr::Compare { lhs, rhs });
                        let dst_name = self.assign_var_name(dst, Some("int"), !is_loop_block, is_leaf_exit);
                        stmts.push(Stmt::Assign {
                            dst_name,
                            ty: Some("int".into()),
                            val: expr,
                        });
                    }
                }
                // if-eq..if-lez
                0x32..=0x3d => {
                    if let Some(target_pc) = insn.branch_target {
                        terminator = build_branch_terminator(self, arena, insn, target_pc);
                    }
                }
                // aget*
                0x44..=0x4a => {
                    if insn.regs.len() >= 3 {
                        let dst = insn.regs[0];
                        let arr_reg = insn.regs[1];
                        let elem_ty = self
                            .reg_types
                            .get(&arr_reg)
                            .and_then(|t| t.strip_suffix("[]"))
                            .map(String::from)
                            .or_else(|| match insn.opcode {
                                0x47 => Some("boolean".into()),
                                0x48 => Some("byte".into()),
                                0x49 => Some("char".into()),
                                0x4a => Some("short".into()),
                                _ => None,
                            });
                        let arr = self.reg_expr(arena, arr_reg);
                        let idx_e = self.reg_expr(arena, insn.regs[2]);
                        let expr = arena.alloc(Expr::ArrayGet { arr, idx: idx_e });
                        let dst_name =
                            self.assign_var_name(dst, elem_ty.as_deref(), !is_loop_block, is_leaf_exit);
                        stmts.push(Stmt::Assign {
                            dst_name,
                            ty: elem_ty,
                            val: expr,
                        });
                    }
                }
                // aput*
                0x4b..=0x51 => {
                    if insn.regs.len() >= 3 {
                        if let (Some(VmValue::Int(val_i)), Some(VmValue::Int(idx_i))) = (
                            const_vm_vals.get(&insn.regs[0]).cloned(),
                            const_vm_vals.get(&insn.regs[2]).cloned(),
                        ) && let Ok(u) = usize::try_from(idx_i)
                            && let Some(arr) = const_vm_vals.get_mut(&insn.regs[1])
                        {
                            match arr {
                                VmValue::ByteArray(b) => {
                                    if let Some(slot) = b.get_mut(u) {
                                        *slot = val_i as u8;
                                    }
                                }
                                VmValue::CharArray(c) => {
                                    if let Some(slot) = c.get_mut(u) {
                                        *slot = val_i as u16;
                                    }
                                }
                                VmValue::IntArray(v) => {
                                    if let Some(slot) = v.get_mut(u) {
                                        *slot = val_i;
                                    }
                                }
                                _ => {}
                            }
                        }
                        let val = self.reg_expr(arena, insn.regs[0]);
                        let arr = self.reg_expr(arena, insn.regs[1]);
                        let idx_e = self.reg_expr(arena, insn.regs[2]);
                        stmts.push(Stmt::ArrayPut {
                            arr,
                            idx: idx_e,
                            val,
                        });
                    }
                }
                // iget* / sget*
                0x52..=0x58 | 0x60..=0x66 => {
                    let is_static = insn.opcode >= 0x60;
                    if let (Some(&dst), Some(fidx)) = (insn.regs.first(), insn.ref_index)
                        && let Ok((cls_desc, fty_desc, fname)) = self.dex.get_field_ref(fidx)
                    {
                        let owner_full = format_type_descriptor(&cls_desc);
                        let fty_full = format_type_descriptor(&fty_desc);
                        let owner = self.apply_class_rename(&owner_full);
                        let fty = self.fmt_type(&fty_full);
                        let display_fname = self.apply_field_rename(&owner_full, &fty_full, &fname);
                        let receiver = if !is_static && insn.regs.len() >= 2 {
                            Some(self.reg_expr(arena, insn.regs[1]))
                        } else {
                            None
                        };
                        let expr = arena.alloc(Expr::FieldGet {
                            receiver,
                            owner,
                            name: display_fname,
                        });
                        let dst_name = self.assign_var_name(dst, Some(&fty), !is_loop_block, is_leaf_exit);
                        stmts.push(Stmt::Assign {
                            dst_name,
                            ty: Some(fty),
                            val: expr,
                        });
                    }
                }
                // iput* / sput*
                0x59..=0x5f | 0x67..=0x6d => {
                    let is_static = insn.opcode >= 0x67;
                    if let (Some(&val_r), Some(fidx)) = (insn.regs.first(), insn.ref_index)
                        && let Ok((cls_desc, fty_desc, fname)) = self.dex.get_field_ref(fidx)
                    {
                        let owner_full = format_type_descriptor(&cls_desc);
                        let fty_full = format_type_descriptor(&fty_desc);
                        let owner = self.apply_class_rename(&owner_full);
                        let display_fname = self.apply_field_rename(&owner_full, &fty_full, &fname);
                        let val = self.reg_expr(arena, val_r);
                        let receiver = if !is_static && insn.regs.len() >= 2 {
                            Some(self.reg_expr(arena, insn.regs[1]))
                        } else {
                            None
                        };
                        stmts.push(Stmt::FieldPut {
                            receiver,
                            owner,
                            name: display_fname,
                            field_ty: self.fmt_type(&fty_full),
                            val,
                        });
                    }
                }
                // invoke-*
                0x6e..=0x72 | 0x74..=0x78 => {
                    if let Some(midx) = insn.ref_index
                        && let Ok((cls_desc, params, ret, mname)) = self.dex.get_method_ref(midx)
                    {
                        let owner_full = format_type_descriptor(&cls_desc);
                        // Suppress noisy Kotlin Intrinsics.checkNotNullExpressionValue / checkNotNull boilerplate
                        if owner_full == "kotlin.jvm.internal.Intrinsics"
                            && matches!(
                                mname.as_str(),
                                "checkNotNullExpressionValue"
                                    | "checkNotNull"
                                    | "checkExpressionValueIsNotNull"
                                    | "checkReturnedValueIsNotNull"
                                    | "checkFieldIsNotNull"
                            )
                        {
                            continue;
                        }

                        let owner = self.apply_class_rename(&owner_full);
                        let is_static = matches!(insn.opcode, 0x71 | 0x77);
                        let is_ctor = mname == "<init>";
                        let param_short_tys: Vec<String> = params
                            .iter()
                            .map(|p| self.fmt_type(p))
                            .collect();

                        // Fold `new-instance` (+ optional `move-object` alias for invoke-direct/range)
                        // + `invoke-direct <init>` into `new Type(args...)`
                        if is_ctor
                            && let Some(&recv_reg) = insn.regs.first()
                            && let Some((orig_reg, new_ty)) = pending_new
                                .remove(&recv_reg)
                                .map(|ty| (recv_reg, ty))
                                .or_else(|| {
                                    let orig = pending_new_alias.remove(&recv_reg)?;
                                    let ty = pending_new.remove(&orig)?;
                                    Some((orig, ty))
                                })
                        {
                            pending_new_alias.retain(|_, v| *v != orig_reg);
                            let args = self.lift_call_args(arena, &params, &insn.regs[1..]);
                            let call_id = arena.alloc(Expr::Call {
                                receiver: None,
                                owner: new_ty.clone(),
                                name: mname,
                                args,
                                arg_types: param_short_tys,
                                is_ctor: true,
                                is_super_ctor: false,
                                is_super_call: false,
                                is_bool_ret: false,
                                decrypted_hint: None,
                            });
                            let dst_name = self.assign_var_name(
                                orig_reg,
                                Some(&new_ty),
                                !is_loop_block,
                                is_leaf_exit,
                            );
                            stmts.push(Stmt::Assign {
                                dst_name,
                                ty: Some(new_ty),
                                val: call_id,
                            });
                            continue;
                        }

                        // Constructor call on `this` -> `super(...)` or `this(...)`
                        if is_ctor
                            && let Some(&recv_reg) = insn.regs.first()
                            && self.is_this_reg(recv_reg)
                        {
                            let args = self.lift_call_args(arena, &params, &insn.regs[1..]);
                            let ctor_kw = if owner_full == self.current_class {
                                "this"
                            } else {
                                "super"
                            };
                            let call_id = arena.alloc(Expr::Call {
                                receiver: None,
                                owner,
                                name: ctor_kw.into(),
                                args,
                                arg_types: param_short_tys,
                                is_ctor: false,
                                is_super_ctor: true,
                                is_super_call: false,
                                is_bool_ret: false,
                                decrypted_hint: None,
                            });
                            stmts.push(Stmt::Eval(call_id));
                            continue;
                        }

                        let display_mname =
                            self.apply_method_rename(&owner_full, &params, &ret, &mname);
                        let (receiver, arg_regs) = if is_static || insn.regs.is_empty() {
                            (None, insn.regs.as_slice())
                        } else {
                            (Some(self.reg_expr(arena, insn.regs[0])), &insn.regs[1..])
                        };
                        let args = self.lift_call_args(arena, &params, arg_regs);
                        // Sandboxed Micro-VM evaluation for static String decryptor calls with constant args
                        let decrypted_hint = if is_static
                            && ret == "java.lang.String"
                            && !params.is_empty()
                            && params.len() <= 4
                            && self.vm_evals_left > 0
                        {
                            let mut vm_args = Vec::with_capacity(params.len());
                            let mut rc = 0usize;
                            let mut all_const = true;
                            for p in &params {
                                if let Some(&r) = arg_regs.get(rc)
                                    && let Some(v) = const_vm_vals.get(&r)
                                {
                                    vm_args.push(v.clone());
                                } else {
                                    all_const = false;
                                    break;
                                }
                                rc += if matches!(p.as_str(), "long" | "double") {
                                    2
                                } else {
                                    1
                                };
                            }
                            if all_const {
                                let cache_key = (midx, vm_args.clone());
                                if let Some(cached) = self.decrypted_call_cache.get(&cache_key) {
                                    cached.clone()
                                } else {
                                    self.vm_evals_left = self.vm_evals_left.saturating_sub(1);
                                    let res =
                                        self.dex.try_eval_static_string_decryptor(midx, &vm_args);
                                    self.decrypted_call_cache.insert(cache_key, res.clone());
                                    res
                                }
                            } else {
                                None
                            }
                        } else {
                            None
                        };
                        let call_id = arena.alloc(Expr::Call {
                            receiver,
                            owner,
                            name: if is_ctor {
                                "super".into()
                            } else {
                                display_mname
                            },
                            args,
                            arg_types: param_short_tys,
                            is_ctor: false,
                            is_super_ctor: false,
                            is_super_call: matches!(insn.opcode, 0x6f | 0x75) && !is_ctor,
                            is_bool_ret: ret == "boolean",
                            decrypted_hint,
                        });
                        if ret == "void" {
                            stmts.push(Stmt::Eval(call_id));
                        } else {
                            self.record_import(&ret);
                            pending_call = Some((call_id, self.fmt_type(&ret)));
                        }
                    }
                }
                // Unary ops (neg, not, casts)
                0x7b..=0x8f => {
                    if insn.regs.len() >= 2 {
                        let dst = insn.regs[0];
                        let rhs = self.reg_expr(arena, insn.regs[1]);
                        let (expr, ty): (ExprId, Option<String>) = match insn.opcode {
                            0x7b | 0x7d | 0x7f | 0x80 => {
                                (arena.alloc(Expr::Unary { op: "-", rhs }), None)
                            }
                            0x7c | 0x7e => (arena.alloc(Expr::Unary { op: "~", rhs }), None),
                            0x81 | 0x88 | 0x8b => (
                                arena.alloc(Expr::Cast {
                                    ty: "long".into(),
                                    val: rhs,
                                }),
                                Some("long".into()),
                            ),
                            0x82 | 0x85 | 0x8c => (
                                arena.alloc(Expr::Cast {
                                    ty: "float".into(),
                                    val: rhs,
                                }),
                                Some("float".into()),
                            ),
                            0x83 | 0x86 | 0x89 => (
                                arena.alloc(Expr::Cast {
                                    ty: "double".into(),
                                    val: rhs,
                                }),
                                Some("double".into()),
                            ),
                            0x84 | 0x87 | 0x8a => (
                                arena.alloc(Expr::Cast {
                                    ty: "int".into(),
                                    val: rhs,
                                }),
                                Some("int".into()),
                            ),
                            0x8d => (
                                arena.alloc(Expr::Cast {
                                    ty: "byte".into(),
                                    val: rhs,
                                }),
                                Some("byte".into()),
                            ),
                            0x8e => (
                                arena.alloc(Expr::Cast {
                                    ty: "char".into(),
                                    val: rhs,
                                }),
                                Some("char".into()),
                            ),
                            _ => (
                                arena.alloc(Expr::Cast {
                                    ty: "short".into(),
                                    val: rhs,
                                }),
                                Some("short".into()),
                            ),
                        };
                        let dst_name = self.assign_var_name(dst, ty.as_deref(), !is_loop_block, is_leaf_exit);
                        stmts.push(Stmt::Assign {
                            dst_name,
                            ty,
                            val: expr,
                        });
                    }
                }
                // Binary 3-reg arithmetic (0x90..=0xaf)
                0x90..=0xaf => {
                    if insn.regs.len() >= 3 {
                        let dst = insn.regs[0];
                        let lhs = self.reg_expr(arena, insn.regs[1]);
                        let rhs = self.reg_expr(arena, insn.regs[2]);
                        let op = binop_symbol(insn.opcode);
                        let res_ty = binop_result_type(insn.opcode);
                        let expr = arena.alloc(Expr::Binary { op, lhs, rhs });
                        let dst_name = self.assign_var_name(dst, Some(res_ty), !is_loop_block, is_leaf_exit);
                        stmts.push(Stmt::Assign {
                            dst_name,
                            ty: Some(res_ty.into()),
                            val: expr,
                        });
                    }
                }
                // Binary 2addr arithmetic (0xb0..=0xcf)
                0xb0..=0xcf => {
                    if insn.regs.len() >= 2 {
                        let dst = insn.regs[0];
                        let lhs = self.reg_expr(arena, dst);
                        let rhs = self.reg_expr(arena, insn.regs[1]);
                        let op = binop_symbol(insn.opcode);
                        let res_ty = binop_result_type(insn.opcode);
                        let expr = arena.alloc(Expr::Binary { op, lhs, rhs });
                        let dst_name = self.assign_var_name(dst, Some(res_ty), false, false);
                        stmts.push(Stmt::Assign {
                            dst_name,
                            ty: Some(res_ty.into()),
                            val: expr,
                        });
                    }
                }
                // Binary lit16 / lit8 arithmetic (0xd0..=0xe2)
                0xd0..=0xe2 => {
                    if insn.regs.len() >= 2
                        && let Some(lit) = insn.literal
                    {
                        let dst = insn.regs[0];
                        let src = self.reg_expr(arena, insn.regs[1]);
                        let lit_e = arena.alloc(Expr::IntLit {
                            value: lit,
                            res_comment: None,
                        });
                        let op = lit_binop_symbol(insn.opcode);
                        let (lhs, rhs) = if matches!(insn.opcode, 0xd1 | 0xd9) {
                            (lit_e, src) // rsub: lit - src
                        } else {
                            (src, lit_e)
                        };
                        let expr = arena.alloc(Expr::Binary { op, lhs, rhs });
                        let dst_name = self.assign_var_name(dst, Some("int"), false, false);
                        stmts.push(Stmt::Assign {
                            dst_name,
                            ty: Some("int".into()),
                            val: expr,
                        });
                    }
                }
                _ => {
                    let extra = match (insn.ref_kind, insn.ref_index) {
                        (Some(rk), Some(ri)) => format!(" {}", self.dex.format_ref(rk, ri)),
                        _ => String::new(),
                    };
                    stmts.push(Stmt::Comment(format!(
                        "dalvik {} {:?}{extra}",
                        insn.mnemonic, insn.regs
                    )));
                }
            }
        }

        if let Some((call_id, _)) = pending_call.take() {
            stmts.push(Stmt::Eval(call_id));
        }
        for (reg, ty) in pending_new {
            let e = arena.alloc(Expr::NewInstance(ty.clone()));
            let dst_name = self.assign_var_name(reg, Some(&ty), !is_loop_block, is_leaf_exit);
            stmts.push(Stmt::Assign {
                dst_name,
                ty: Some(ty),
                val: e,
            });
        }

        LiftedBlock { stmts, terminator }
    }
}

fn build_branch_terminator<F>(
    ctx: &LiftContext<'_, F>,
    arena: &mut IrArena,
    insn: &DecodedInsn,
    target_pc: u32,
) -> Terminator
where
    F: Fn(u32) -> Option<String>,
{
    if insn.regs.len() >= 2 {
        let lhs = ctx.reg_expr(arena, insn.regs[0]);
        let rhs = ctx.reg_expr(arena, insn.regs[1]);
        let (op, neg_op) = match insn.opcode {
            0x32 => ("==", "!="),
            0x33 => ("!=", "=="),
            0x34 => ("<", ">="),
            0x35 => (">=", "<"),
            0x36 => (">", "<="),
            0x37 => ("<=", ">"),
            _ => ("==", "!="),
        };
        Terminator::CondBranch {
            lhs,
            rhs: Some(rhs),
            op,
            neg_op,
            is_null_cmp: false,
            is_bool_cmp: false,
            target_pc,
        }
    } else if let Some(&r) = insn.regs.first() {
        let lhs = ctx.reg_expr(arena, r);
        let (op, neg_op) = match insn.opcode {
            0x38 => ("==", "!="),
            0x39 => ("!=", "=="),
            0x3a => ("<", ">="),
            0x3b => (">=", "<"),
            0x3c => (">", "<="),
            0x3d => ("<=", ">"),
            _ => ("==", "!="),
        };
        let rty = ctx.reg_types.get(&r).map(String::as_str);
        let is_bool_cmp = rty == Some("boolean");
        let is_null_cmp = rty.is_some_and(is_reference_type);
        Terminator::CondBranch {
            lhs,
            rhs: None,
            op,
            neg_op,
            is_null_cmp,
            is_bool_cmp,
            target_pc,
        }
    } else {
        let t = arena.alloc(Expr::BoolLit(true));
        Terminator::CondBranch {
            lhs: t,
            rhs: None,
            op: "!=",
            neg_op: "==",
            is_null_cmp: false,
            is_bool_cmp: true,
            target_pc,
        }
    }
}

pub fn is_reference_type(ty: &str) -> bool {
    !matches!(
        ty,
        "int" | "long" | "short" | "byte" | "char" | "float" | "double" | "boolean" | "void"
    )
}

pub(crate) fn types_compatible(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    let is_int_like = |t: &str| matches!(t, "int" | "short" | "byte" | "char" | "boolean");
    is_int_like(a) && is_int_like(b)
}

pub(crate) fn alloc_unique_ident(base: &str, used: &mut BTreeSet<String>) -> String {
    if used.insert(base.to_string()) {
        return base.to_string();
    }
    let mut n = 2usize;
    loop {
        let cand = format!("{base}{n}");
        if used.insert(cand.clone()) {
            return cand;
        }
        n += 1;
    }
}

pub(crate) fn suggested_var_base(ty: &str) -> String {
    // Strip generic suffix (`List<String>` -> `List`) before naming
    let ty_no_gen = ty.split('<').next().unwrap_or(ty).trim();
    if let Some(elem) = ty_no_gen.strip_suffix("[]") {
        return match elem {
            "byte" => "bArr".into(),
            "char" => "cArr".into(),
            "short" => "sArr".into(),
            "int" => "iArr".into(),
            "long" => "jArr".into(),
            "float" => "fArr".into(),
            "double" => "dArr".into(),
            "boolean" => "zArr".into(),
            "String" => "strArr".into(),
            "Object" => "objArr".into(),
            other => {
                let inner = suggested_var_base(other);
                if inner == "v" {
                    "arr".into()
                } else {
                    format!("{inner}Arr")
                }
            }
        };
    }
    match ty_no_gen {
        "String" => "str".into(),
        "StringBuilder" | "StringBuffer" => "sb".into(),
        "CharSequence" => "charSequence".into(),
        "boolean" => "z".into(),
        "byte" => "b".into(),
        "char" => "c".into(),
        "short" => "s".into(),
        "int" => "i".into(),
        "long" => "j".into(),
        "float" => "f".into(),
        "double" => "d".into(),
        "Object" => "obj".into(),
        "Class" => "cls".into(),
        "Throwable" | "Exception" | "RuntimeException" => "th".into(),
        "var" | "" => "v".into(),
        other => {
            let tail = other.rsplit(['.', '$']).next().unwrap_or(other);
            if tail.len() == 1
                && tail
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphabetic())
            {
                return format!("{}Var", tail.to_ascii_lowercase());
            }
            if tail.len() >= 2 && tail.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                let mut chars = tail.chars();
                if let Some(first) = chars.next()
                    && first.is_ascii_alphabetic()
                {
                    let lowered = format!("{}{}", first.to_ascii_lowercase(), chars.as_str());
                    if is_java_keyword(&lowered) {
                        return format!("{lowered}Var");
                    }
                    return lowered;
                }
            }
            "v".into()
        }
    }
}

fn is_valid_java_ident(s: &str) -> bool {
    if s.is_empty() || s.len() > 64 || is_java_keyword(s) {
        return false;
    }
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_' || first == '$')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
}

fn is_java_keyword(s: &str) -> bool {
    matches!(
        s,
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
            | "false"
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
            | "null"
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
            | "true"
            | "try"
            | "void"
            | "volatile"
            | "while"
    )
}

fn binop_symbol(op: u8) -> &'static str {
    match op {
        0x90 | 0x9b | 0xa6 | 0xab | 0xb0 | 0xbb | 0xc6 | 0xcb => "+",
        0x91 | 0x9c | 0xa7 | 0xac | 0xb1 | 0xbc | 0xc7 | 0xcc => "-",
        0x92 | 0x9d | 0xa8 | 0xad | 0xb2 | 0xbd | 0xc8 | 0xcd => "*",
        0x93 | 0x9e | 0xa9 | 0xae | 0xb3 | 0xbe | 0xc9 | 0xce => "/",
        0x94 | 0x9f | 0xaa | 0xaf | 0xb4 | 0xbf | 0xca | 0xcf => "%",
        0x95 | 0xa0 | 0xb5 | 0xc0 => "&",
        0x96 | 0xa1 | 0xb6 | 0xc1 => "|",
        0x97 | 0xa2 | 0xb7 | 0xc2 => "^",
        0x98 | 0xa3 | 0xb8 | 0xc3 => "<<",
        0x99 | 0xa4 | 0xb9 | 0xc4 => ">>",
        0x9a | 0xa5 | 0xba | 0xc5 => ">>>",
        _ => "+",
    }
}

fn binop_result_type(op: u8) -> &'static str {
    match op {
        0x9b..=0xa5 | 0xbb..=0xc5 => "long",
        0xa6..=0xaa | 0xc6..=0xca => "float",
        0xab..=0xaf | 0xcb..=0xcf => "double",
        _ => "int",
    }
}

fn lit_binop_symbol(op: u8) -> &'static str {
    match op {
        0xd0 | 0xd8 => "+",
        0xd1 | 0xd9 => "-",
        0xd2 | 0xda => "*",
        0xd3 | 0xdb => "/",
        0xd4 | 0xdc => "%",
        0xd5 | 0xdd => "&",
        0xd6 | 0xde => "|",
        0xd7 | 0xdf => "^",
        0xe0 => "<<",
        0xe1 => ">>",
        0xe2 => ">>>",
        _ => "+",
    }
}

pub fn short_type_name(full: &str) -> String {
    if let Some(rest) = full.strip_prefix("java.lang.")
        && !rest.contains('.')
    {
        return rest.to_string();
    }
    full.rsplit('.').next().unwrap_or(full).to_string()
}

/// Formats short Java class name and cleans Android `R$id` -> `R.id` inner-class syntax.
pub fn format_short_class_display(full: &str) -> String {
    let short = short_type_name(full);
    if let Some(rest) = short.strip_prefix("R$") {
        return format!("R.{rest}");
    }
    short
}

/// Collision-safe Java type formatter: uses concise short names normally, but automatically
/// falls back to the fully-qualified class name (`u91.e`, `x72.e`) whenever multiple distinct
/// classes in the same compilation unit share the same simple name (common in R8 obfuscated APKs).
pub fn format_class_display_safe(
    full: &str,
    _cur_pkg: &str,
    colliding: &HashSet<String>,
) -> String {
    if colliding.is_empty() {
        return format_short_class_display(full);
    }
    let base = full.trim_end_matches("[]");
    if !base.contains('.') {
        return full.to_string();
    }
    if let Some(rest) = base.strip_prefix("java.lang.")
        && !rest.contains('.')
    {
        return format!("{rest}{}", &full[base.len()..]);
    }
    let simple = base.rsplit('.').next().unwrap_or(base);
    if colliding.contains(simple) {
        return full.to_string();
    }
    format_short_class_display(full)
}

fn format_array_payload_literals(
    elem_ty: &str,
    payload: &dex_core::ArrayDataPayload,
) -> Vec<String> {
    let w = (payload.element_width as usize).max(1);
    let max_elems = 128usize;
    let total_elems = payload.data.len() / w;
    let mut out = Vec::with_capacity(total_elems.min(max_elems) + 1);

    for i in 0..total_elems.min(max_elems) {
        let base = i * w;
        let slice = &payload.data[base..base + w];
        let tok = match (elem_ty, w) {
            ("boolean", 1) => {
                if slice[0] != 0 {
                    "true".into()
                } else {
                    "false".into()
                }
            }
            ("byte", 1) => {
                let b = slice[0] as i8;
                if b < 0 {
                    format!("(byte) 0x{:02x}", slice[0])
                } else {
                    format!("0x{:02x}", slice[0])
                }
            }
            ("char", 2) => {
                let ch = u16::from_le_bytes([slice[0], slice[1]]);
                match char::from_u32(ch as u32) {
                    Some(c) if c.is_ascii_graphic() || c == ' ' => format!("{c:?}"),
                    _ => format!("'\\u{ch:04x}'"),
                }
            }
            (_, 2) => i16::from_le_bytes([slice[0], slice[1]]).to_string(),
            ("float", 4) => {
                let f = f32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]);
                format!("{f}f")
            }
            (_, 4) => i32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]).to_string(),
            ("double", 8) => {
                let d = f64::from_le_bytes([
                    slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
                ]);
                format!("{d}d")
            }
            (_, 8) => {
                let v = i64::from_le_bytes([
                    slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
                ]);
                format!("{v}L")
            }
            _ => format!("0x{:02x}", slice[0]),
        };
        out.push(tok);
    }

    if total_elems > max_elems {
        out.push(format!(
            "/* ... {} more elements */",
            total_elems - max_elems
        ));
    }
    out
}

/// Conservative Base64 literal preview helper: only emits an inline comment when
/// a string constant looks like genuine padded/aligned Base64 (>= 12 chars) and
/// decodes to clean printable UTF-8 text (e.g. hidden API URLs, keys, SQL, JSON).
fn try_inline_b64_hint(s: &str) -> Option<String> {
    let trimmed = s.trim();
    if trimmed.len() < 12 || trimmed.len() > 256 || !trimmed.len().is_multiple_of(4) {
        return None;
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
    {
        return None;
    }
    // Require either explicit `=` padding or mixed case/digits to avoid normal English words.
    let has_pad = trimmed.ends_with('=');
    let has_upper = trimmed.bytes().any(|b| b.is_ascii_uppercase());
    let has_lower = trimmed.bytes().any(|b| b.is_ascii_lowercase());
    let has_digit_or_sym = trimmed
        .bytes()
        .any(|b| b.is_ascii_digit() || matches!(b, b'+' | b'/'));
    if !(has_pad || (has_upper && has_lower && has_digit_or_sym)) {
        return None;
    }

    let decoded = decode_base64_strict(trimmed)?;
    if decoded.len() < 6 {
        return None;
    }
    let text = std::str::from_utf8(&decoded).ok()?;
    let printable = text
        .chars()
        .all(|c| !c.is_control() || matches!(c, '\t' | '\n' | '\r'));
    if !printable {
        return None;
    }
    // Only show comment if it contains recognizable ASCII/CJK meaningful characters.
    let meaningful = text
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '/' | '.' | '{' | '=' | '-'))
        .count();
    if meaningful * 2 < text.chars().count() {
        return None;
    }
    let clean: String = text
        .replace("*/", "* /")
        .replace(['\r', '\n'], " ")
        .chars()
        .take(80)
        .collect();
    Some(clean)
}

fn decode_base64_strict(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for chunk in bytes.as_chunks::<4>().0 {
        let mut vals = [0u8; 4];
        let mut pad = 0usize;
        for (i, &b) in chunk.iter().enumerate() {
            vals[i] = match b {
                b'A'..=b'Z' => b - b'A',
                b'a'..=b'z' => b - b'a' + 26,
                b'0'..=b'9' => b - b'0' + 52,
                b'+' | b'-' => 62,
                b'/' | b'_' => 63,
                b'=' => {
                    if i < 2 {
                        return None;
                    }
                    pad += 1;
                    0
                }
                _ => return None,
            };
        }
        out.push((vals[0] << 2) | (vals[1] >> 4));
        if pad < 2 {
            out.push((vals[1] << 4) | (vals[2] >> 2));
        }
        if pad == 0 {
            out.push((vals[2] << 6) | vals[3]);
        }
    }
    Some(out)
}
