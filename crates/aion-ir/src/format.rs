// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//! Canonical `C1t_cc` formatter (1 attr/line, 1 stmt/line, 2-space indent, zero tabs, LF ending).

use crate::{Expr, ExternCppNode, FnNode, Param, ScalarLit, TopNode, Type};

pub fn format_aion_node(node: &TopNode) -> String {
    let mut out = String::new();
    match node {
        TopNode::Fn(f) => fmt_fn(&mut out, f),
        TopNode::ExternCpp(e) => fmt_extern(&mut out, e),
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
        Expr::Seq { stmts, tail } => {
            for stmt in stmts {
                push_indent(out, indent);
                match stmt {
                    Expr::Return(v) => {
                        out.push_str("return ");
                        fmt_expr(out, v, indent);
                        out.push_str(";\n");
                    }
                    Expr::If { .. } => {
                        fmt_expr(out, stmt, indent);
                        out.push('\n');
                    }
                    other => {
                        fmt_expr(out, other, indent);
                        out.push_str(";\n");
                    }
                }
            }
            if let Some(t) = tail {
                push_indent(out, indent);
                fmt_expr(out, t, indent);
                out.push('\n');
            }
        }
        Expr::Return(v) => {
            push_indent(out, indent);
            out.push_str("return ");
            fmt_expr(out, v, indent);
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
        Expr::Let { .. } | Expr::Seq { .. } => {
            out.push_str("{\n");
            fmt_block_body(out, expr, indent + 1);
            push_indent(out, indent);
            out.push('}');
        }
        Expr::Return(v) => {
            out.push_str("return ");
            fmt_expr(out, v, indent);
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
