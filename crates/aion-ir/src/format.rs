// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//! Canonical `C1t_cc` formatter (1 attr/line, 1 stmt/line, 2-space indent, zero tabs, LF ending).

use crate::{
    EnumDecl, Expr, ExternCppNode, FnNode, Param, Pattern, ScalarLit, StructDecl, TopNode, Type,
};

pub fn format_aion_node(node: &TopNode) -> String {
    let mut out = String::new();
    match node {
        TopNode::Fn(f) => fmt_fn(&mut out, f),
        TopNode::ExternCpp(e) => fmt_extern(&mut out, e),
        TopNode::Struct(s) => fmt_struct(&mut out, s),
        TopNode::Enum(e) => fmt_enum(&mut out, e),
    }
    out.push('\n');
    out
}

pub fn format_aion_module(nodes: &[TopNode]) -> String {
    let mut out = String::new();
    for (idx, node) in nodes.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        out.push_str(&format_aion_node(node));
    }
    out
}

fn fmt_fn(out: &mut String, f: &FnNode) {
    out.push_str(&format!("@epoch({})\n", f.lang_epoch));
    out.push_str("@intent(\"");
    escape_str(out, &f.intent);
    out.push_str("\")\n");
    out.push_str(&format!(
        "@provenance({},{},{})\n",
        f.provenance.author, f.provenance.epoch, f.provenance.tool
    ));
    let mut effs = f.effects.clone();
    effs.sort();
    effs.dedup();
    out.push_str(&format!("@effects({})\n", effs.join(",")));
    out.push_str(&format!("@fp({})\n", f.fp));
    if let Some(md) = f.max_depth {
        out.push_str(&format!("@max_depth({md})\n"));
    }
    for req in &f.requires {
        out.push_str("@requires(");
        fmt_expr(out, req, 0);
        out.push_str(")\n");
    }
    for ens in &f.ensures {
        out.push_str("@ensures(");
        fmt_expr(out, ens, 0);
        out.push_str(")\n");
    }
    if let Some(oracle) = &f.scalar_oracle {
        out.push_str("@oracle{");
        fmt_expr(out, oracle, 0);
        out.push_str("}\n");
    }

    out.push_str("fn ");
    out.push_str(&f.id);
    out.push('(');
    fmt_params(out, &f.inputs);
    out.push_str(")->");
    fmt_param(out, &f.output);
    out.push_str("{\n");
    fmt_block_body(out, &f.body, 1);
    out.push('}');
}

fn fmt_struct(out: &mut String, s: &StructDecl) {
    out.push_str(&format!("@epoch({})\n", s.lang_epoch));
    out.push_str("@intent(\"");
    escape_str(out, &s.intent);
    out.push_str("\")\n");
    out.push_str(&format!(
        "@provenance({},{},{})\n",
        s.provenance.author, s.provenance.epoch, s.provenance.tool
    ));
    let mut effs = s.effects.clone();
    effs.sort();
    effs.dedup();
    out.push_str(&format!("@effects({})\n", effs.join(",")));
    out.push_str(&format!("struct {} align({}){{\n", s.id, s.align));
    for field in &s.fields {
        push_indent(out, 1);
        fmt_param(out, field);
        out.push_str(",\n");
    }
    out.push('}');
}

fn fmt_enum(out: &mut String, e: &EnumDecl) {
    out.push_str(&format!("@epoch({})\n", e.lang_epoch));
    out.push_str("@intent(\"");
    escape_str(out, &e.intent);
    out.push_str("\")\n");
    out.push_str(&format!(
        "@provenance({},{},{})\n",
        e.provenance.author, e.provenance.epoch, e.provenance.tool
    ));
    let mut effs = e.effects.clone();
    effs.sort();
    effs.dedup();
    out.push_str(&format!("@effects({})\n", effs.join(",")));
    if !e.exhaustive {
        out.push_str("@exhaustive(false)\n");
    }
    out.push_str("enum ");
    out.push_str(&e.id);
    out.push(':');
    fmt_type(out, &e.tag_type);
    out.push_str("{\n");
    for v in &e.variants {
        push_indent(out, 1);
        out.push_str(&v.name);
        if let Some(payload) = &v.payload {
            out.push('(');
            fmt_type(out, payload);
            out.push(')');
        }
        out.push('=');
        out.push_str(&v.tag.to_string());
        out.push_str(",\n");
    }
    out.push('}');
}

fn fmt_extern(out: &mut String, e: &ExternCppNode) {
    out.push_str(&format!("@epoch({})\n", e.lang_epoch));
    out.push_str("@intent(\"");
    escape_str(out, &e.intent);
    out.push_str("\")\n");
    out.push_str(&format!(
        "@provenance({},{},{})\n",
        e.provenance.author, e.provenance.epoch, e.provenance.tool
    ));
    let mut effs = e.effects.clone();
    effs.sort();
    effs.dedup();
    out.push_str(&format!("@effects({})\n", effs.join(",")));

    out.push_str("extern \"");
    escape_str(out, &e.abi);
    out.push_str("\" lib(");
    out.push_str(&e.lib_id);
    out.push_str(",\"");
    escape_str(out, &e.semver);
    out.push_str("\") sym(\"");
    escape_str(out, &e.symbol);
    out.push_str("\") trampoline(");
    out.push_str(&e.trampoline);
    out.push(')');
    if !e.mxcsr_guard {
        out.push_str(" mxcsr_guard(false)");
    }
    if !e.vzeroupper {
        out.push_str(" vzeroupper(false)");
    }
    out.push_str(" fn ");
    out.push_str(&e.id);
    out.push('(');
    fmt_params(out, &e.inputs);
    out.push_str(")->");
    fmt_param(out, &e.output);
    out.push(';');
}

fn fmt_params(out: &mut String, params: &[Param]) {
    for (idx, p) in params.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        fmt_param(out, p);
    }
}

fn fmt_param(out: &mut String, p: &Param) {
    out.push_str(&p.name);
    out.push(':');
    fmt_type(out, &p.ty);
}

pub(crate) fn type_to_string(ty: &Type) -> String {
    let mut s = String::new();
    fmt_type(&mut s, ty);
    s
}

fn fmt_type(out: &mut String, ty: &Type) {
    match ty {
        Type::U8 => out.push_str("u8"),
        Type::U16 => out.push_str("u16"),
        Type::U32 => out.push_str("u32"),
        Type::U64 => out.push_str("u64"),
        Type::I8 => out.push_str("i8"),
        Type::I16 => out.push_str("i16"),
        Type::I32 => out.push_str("i32"),
        Type::I64 => out.push_str("i64"),
        Type::F16 => out.push_str("f16"),
        Type::Bf16 => out.push_str("bf16"),
        Type::F32 => out.push_str("f32"),
        Type::F64 => out.push_str("f64"),
        Type::Bool => out.push_str("bool"),
        Type::Unit => out.push_str("unit"),
        Type::Named(name) => out.push_str(name),
        Type::Array { elem, len } => {
            out.push_str("Array<");
            fmt_type(out, elem);
            out.push(',');
            out.push_str(&len.to_string());
            out.push('>');
        }
        Type::Slice { elem } => {
            out.push_str("Slice<");
            fmt_type(out, elem);
            out.push('>');
        }
        Type::SliceMut { elem } => {
            out.push_str("SliceMut<");
            fmt_type(out, elem);
            out.push('>');
        }
        Type::Vec { elem, lanes } => {
            out.push_str("Vec<");
            fmt_type(out, elem);
            out.push(',');
            out.push_str(&lanes.to_string());
            out.push('>');
        }
    }
}

fn push_indent(out: &mut String, indent: usize) {
    for _ in 0..indent {
        out.push_str("  ");
    }
}

fn fmt_block_body(out: &mut String, expr: &Expr, indent: usize) {
    match expr {
        Expr::Let {
            name,
            is_mut,
            ty,
            val,
            body,
        } => {
            push_indent(out, indent);
            out.push_str("let ");
            if *is_mut {
                out.push_str("mut ");
            }
            out.push_str(name);
            out.push(':');
            fmt_type(out, ty);
            out.push('=');
            fmt_expr(out, val, indent);
            out.push_str(";\n");
            if !matches!(body.as_ref(), Expr::Unit) {
                fmt_block_body(out, body, indent);
            }
        }
        Expr::SetMut {
            target,
            field,
            index,
            val,
            body,
        } => {
            push_indent(out, indent);
            out.push_str("set ");
            out.push_str(target);
            if let Some(f) = field {
                out.push('.');
                out.push_str(f);
            }
            if let Some(idx) = index {
                out.push('[');
                fmt_expr(out, idx, indent);
                out.push(']');
            }
            out.push('=');
            fmt_expr(out, val, indent);
            out.push_str(";\n");
            if !matches!(body.as_ref(), Expr::Unit) {
                fmt_block_body(out, body, indent);
            }
        }
        Expr::Seq { stmts, tail } => {
            for stmt in stmts {
                match stmt {
                    Expr::Return(v) => {
                        push_indent(out, indent);
                        out.push_str("return ");
                        fmt_expr(out, v, indent);
                        out.push_str(";\n");
                    }
                    Expr::If { .. }
                    | Expr::Match { .. }
                    | Expr::ForRange { .. }
                    | Expr::While { .. } => {
                        push_indent(out, indent);
                        fmt_expr(out, stmt, indent);
                        out.push('\n');
                    }
                    Expr::SetMut { .. } | Expr::Let { .. } => {
                        fmt_block_body(out, stmt, indent);
                    }
                    other => {
                        push_indent(out, indent);
                        fmt_expr(out, other, indent);
                        out.push_str(";\n");
                    }
                }
            }
            if let Some(t) = tail {
                fmt_block_body(out, t, indent);
            }
        }
        Expr::Return(v) => {
            push_indent(out, indent);
            out.push_str("return ");
            fmt_expr(out, v, indent);
            out.push_str(";\n");
        }
        Expr::Break | Expr::Continue | Expr::Assert(_) | Expr::Unreachable => {
            push_indent(out, indent);
            fmt_expr(out, expr, indent);
            out.push_str(";\n");
        }
        other => {
            push_indent(out, indent);
            fmt_expr(out, other, indent);
            out.push('\n');
        }
    }
}

fn fmt_expr(out: &mut String, expr: &Expr, indent: usize) {
    match expr {
        Expr::Unit => out.push_str("unit"),
        Expr::Ref(name) => out.push_str(name),
        Expr::Lit(lit) => fmt_scalar_lit(out, lit),
        Expr::ByteLit(bytes) => {
            out.push_str("b\"");
            for &b in bytes {
                match b {
                    b'"' => out.push_str("\\\""),
                    b'\\' => out.push_str("\\\\"),
                    b'\n' => out.push_str("\\n"),
                    b'\r' => out.push_str("\\r"),
                    b'\t' => out.push_str("\\t"),
                    0x20..=0x7e => out.push(b as char),
                    _ => out.push_str(&format!("\\x{b:02x}")),
                }
            }
            out.push('"');
        }
        Expr::ArrayLit { elem, len, elems } => {
            out.push_str("Array<");
            fmt_type(out, elem);
            out.push(',');
            out.push_str(&len.to_string());
            out.push_str(">[");
            for (idx, e) in elems.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                fmt_expr(out, e, indent);
            }
            out.push(']');
        }
        Expr::Call {
            callee,
            args,
            ret_type,
        } => {
            out.push_str(callee);
            out.push('(');
            for (idx, a) in args.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                fmt_expr(out, a, indent);
            }
            out.push(')');
            if let Some(rt) = ret_type {
                out.push(':');
                fmt_type(out, rt);
            }
        }
        Expr::SliceView {
            base,
            offset,
            len,
            is_mut,
            elem_type,
        } => {
            out.push_str("slice(");
            fmt_expr(out, base, indent);
            out.push(',');
            fmt_expr(out, offset, indent);
            out.push(',');
            fmt_expr(out, len, indent);
            out.push_str(if *is_mut { ",mut=true)" } else { ",mut=false)" });
            if let Some(et) = elem_type {
                out.push(':');
                fmt_type(out, et);
            }
        }
        Expr::ScalarAlu {
            op,
            ty,
            args,
            overflow,
            rounding,
        } => {
            out.push_str("alu::");
            out.push_str(op);
            out.push('<');
            fmt_type(out, ty);
            out.push_str(">(");
            for (idx, a) in args.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                fmt_expr(out, a, indent);
            }
            out.push(')');
            if rounding.is_some() || overflow.is_some() {
                out.push('[');
                let mut wrote = false;
                if let Some(r) = rounding {
                    out.push_str("rounding=");
                    out.push_str(r);
                    wrote = true;
                }
                if let Some(ov) = overflow {
                    if wrote {
                        out.push(',');
                    }
                    out.push_str("overflow=");
                    out.push_str(ov);
                }
                out.push(']');
            }
        }
        Expr::SimdLaneOp {
            op,
            elem_type,
            lanes,
            args,
            rounding,
            overflow,
        } => {
            out.push_str("simd::");
            out.push_str(op);
            out.push('<');
            fmt_type(out, elem_type);
            out.push(',');
            out.push_str(&lanes.to_string());
            out.push_str(">(");
            for (idx, a) in args.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                fmt_expr(out, a, indent);
            }
            out.push(')');
            if rounding.is_some() || overflow.is_some() {
                out.push('[');
                let mut wrote = false;
                if let Some(r) = rounding {
                    out.push_str("rounding=");
                    out.push_str(r);
                    wrote = true;
                }
                if let Some(ov) = overflow {
                    if wrote {
                        out.push(',');
                    }
                    out.push_str("overflow=");
                    out.push_str(ov);
                }
                out.push(']');
            }
        }
        Expr::If {
            cond,
            then_branch,
            else_branch,
        } => {
            out.push_str("if(");
            fmt_expr(out, cond, indent);
            out.push_str("){\n");
            fmt_block_body(out, then_branch, indent + 1);
            push_indent(out, indent);
            out.push('}');
            if let Some(eb) = else_branch {
                out.push_str("else{\n");
                fmt_block_body(out, eb, indent + 1);
                push_indent(out, indent);
                out.push('}');
            }
        }
        Expr::Let { .. } | Expr::Seq { .. } | Expr::SetMut { .. } => {
            out.push_str("{\n");
            fmt_block_body(out, expr, indent + 1);
            push_indent(out, indent);
            out.push('}');
        }
        Expr::Return(v) => {
            out.push_str("return ");
            fmt_expr(out, v, indent);
        }
        Expr::StructLit { struct_id, fields } => {
            out.push_str(struct_id);
            out.push('{');
            for (idx, (k, v)) in fields.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(k);
                out.push(':');
                fmt_expr(out, v, indent);
            }
            out.push('}');
        }
        Expr::Field { base, name } => {
            match base.as_ref() {
                Expr::Ref(_)
                | Expr::Field { .. }
                | Expr::StructLit { .. }
                | Expr::Call { ret_type: None, .. } => {
                    fmt_expr(out, base, indent);
                }
                _ => {
                    out.push('(');
                    fmt_expr(out, base, indent);
                    out.push(')');
                }
            }
            out.push('.');
            out.push_str(name);
        }
        Expr::EnumLit {
            enum_id,
            variant,
            payload,
        } => {
            out.push_str(enum_id);
            out.push_str("::");
            out.push_str(variant);
            if let Some(p) = payload {
                out.push('(');
                fmt_expr(out, p, indent);
                out.push(')');
            }
        }
        Expr::Match { scrutinee, arms } => {
            out.push_str("match(");
            fmt_expr(out, scrutinee, indent);
            out.push_str("){\n");
            for arm in arms {
                push_indent(out, indent + 1);
                fmt_pattern(out, &arm.pat);
                out.push_str("=>");
                if is_block_arm_body(&arm.body) {
                    out.push_str("{\n");
                    fmt_block_body(out, &arm.body, indent + 2);
                    push_indent(out, indent + 1);
                    out.push_str("},\n");
                } else {
                    fmt_expr(out, &arm.body, indent + 1);
                    out.push_str(",\n");
                }
            }
            push_indent(out, indent);
            out.push('}');
        }
        Expr::IndexGet {
            base,
            index,
            elem_type,
        } => {
            match base.as_ref() {
                Expr::Ref(_)
                | Expr::Field { .. }
                | Expr::IndexGet { .. }
                | Expr::Call { ret_type: None, .. } => {
                    fmt_expr(out, base, indent);
                }
                _ => {
                    out.push('(');
                    fmt_expr(out, base, indent);
                    out.push(')');
                }
            }
            out.push('[');
            fmt_expr(out, index, indent);
            out.push_str("]:");
            fmt_type(out, elem_type);
        }
        Expr::ForRange {
            var,
            ty,
            start,
            end,
            step,
            unroll,
            invariant,
            decreases,
            body,
        } => {
            out.push_str("for ");
            out.push_str(var);
            out.push(':');
            fmt_type(out, ty);
            out.push_str(" in ");
            fmt_expr(out, start, indent);
            out.push_str("..");
            fmt_expr(out, end, indent);
            if let Some(st) = step {
                out.push_str(" step ");
                fmt_expr(out, st, indent);
            }
            if let Some(u) = unroll {
                out.push_str(&format!(" @unroll({u})"));
            }
            if let Some(inv) = invariant {
                out.push_str(" @invariant(");
                fmt_expr(out, inv, indent);
                out.push(')');
            }
            if let Some(dec) = decreases {
                out.push_str(" @decreases(");
                fmt_expr(out, dec, indent);
                out.push(')');
            }
            out.push_str("{\n");
            fmt_block_body(out, body, indent + 1);
            push_indent(out, indent);
            out.push('}');
        }
        Expr::While {
            max_iters,
            invariant,
            decreases,
            cond,
            body,
        } => {
            out.push_str(&format!("@max_iters({max_iters})\n"));
            if let Some(inv) = invariant {
                push_indent(out, indent);
                out.push_str("@invariant(");
                fmt_expr(out, inv, indent);
                out.push_str(")\n");
            }
            push_indent(out, indent);
            out.push_str("@decreases(");
            fmt_expr(out, decreases, indent);
            out.push_str(")\n");
            push_indent(out, indent);
            out.push_str("while(");
            fmt_expr(out, cond, indent);
            out.push_str("){\n");
            fmt_block_body(out, body, indent + 1);
            push_indent(out, indent);
            out.push('}');
        }
        Expr::Break => out.push_str("break"),
        Expr::Continue => out.push_str("continue"),
        Expr::Assert(e) => {
            out.push_str("assert(");
            fmt_expr(out, e, indent);
            out.push(')');
        }
        Expr::Unreachable => out.push_str("unreachable()"),
    }
}

fn is_block_arm_body(expr: &Expr) -> bool {
    matches!(
        expr,
        Expr::Let { .. }
            | Expr::Seq { .. }
            | Expr::Return(_)
            | Expr::SetMut { .. }
            | Expr::ForRange { .. }
            | Expr::While { .. }
            | Expr::If { .. }
            | Expr::Match { .. }
            | Expr::Break
            | Expr::Continue
            | Expr::Assert(_)
            | Expr::Unreachable
    )
}

fn fmt_pattern(out: &mut String, pat: &Pattern) {
    match pat {
        Pattern::Wild => out.push('_'),
        Pattern::Bind(name) => out.push_str(name),
        Pattern::Lit(lit) => fmt_scalar_lit(out, lit),
        Pattern::Enum {
            enum_id,
            variant,
            payload,
        } => {
            out.push_str(enum_id);
            out.push_str("::");
            out.push_str(variant);
            if let Some(p) = payload {
                out.push('(');
                fmt_pattern(out, p);
                out.push(')');
            }
        }
    }
}

fn fmt_scalar_lit(out: &mut String, lit: &ScalarLit) {
    match lit {
        ScalarLit::U8(v) => out.push_str(&format!("u8({v})")),
        ScalarLit::U16(v) => out.push_str(&format!("u16({v})")),
        ScalarLit::U32(v) => out.push_str(&format!("u32({v})")),
        ScalarLit::U64(v) => out.push_str(&format!("u64({v})")),
        ScalarLit::I8(v) => out.push_str(&format!("i8({v})")),
        ScalarLit::I16(v) => out.push_str(&format!("i16({v})")),
        ScalarLit::I32(v) => out.push_str(&format!("i32({v})")),
        ScalarLit::I64(v) => out.push_str(&format!("i64({v})")),
        ScalarLit::F32Bits(bits) => {
            let v = f32::from_bits(*bits);
            out.push_str("f32(");
            if v.is_nan() {
                if *bits == f32::NAN.to_bits() {
                    out.push_str("nan");
                } else {
                    out.push_str(&format!("0x{bits:08x}"));
                }
            } else if v == f32::INFINITY {
                out.push_str("inf");
            } else if v == f32::NEG_INFINITY {
                out.push_str("-inf");
            } else {
                let mut s = format!("{v}");
                if !s.contains('.') && !s.contains('e') && !s.contains('E') {
                    s.push_str(".0");
                }
                out.push_str(&s);
            }
            out.push(')');
        }
        ScalarLit::F64Bits(bits) => {
            let v = f64::from_bits(*bits);
            out.push_str("f64(");
            if v.is_nan() {
                if *bits == f64::NAN.to_bits() {
                    out.push_str("nan");
                } else {
                    out.push_str(&format!("0x{bits:016x}"));
                }
            } else if v == f64::INFINITY {
                out.push_str("inf");
            } else if v == f64::NEG_INFINITY {
                out.push_str("-inf");
            } else {
                let mut s = format!("{v}");
                if !s.contains('.') && !s.contains('e') && !s.contains('E') {
                    s.push_str(".0");
                }
                out.push_str(&s);
            }
            out.push(')');
        }
        ScalarLit::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
    }
}

fn escape_str(out: &mut String, s: &str) {
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
}
