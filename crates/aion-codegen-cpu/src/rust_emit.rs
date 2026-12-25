// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//! Deterministic Rust 2024 shadow backend covering all Wave 2 `TopNode` and `Expr` variants.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use aion_ir::{
    AionDiagnostic, EnumDecl, Expr, ExternCppNode, FnNode, Pattern, ScalarLit, StructDecl,
    TopNode, Type, WHILE_FUEL_CAP,
};

use crate::{
    CodegenOptions, CodegenTier, codegen_diag, int_bit_width, is_float_type, is_int_type,
    is_signed_int_type, is_unsigned_int_type, mangle_fn_id, mangle_type_name,
    topo_sort_type_nodes,
};

struct RsCtx<'a> {
    structs: BTreeMap<&'a str, &'a StructDecl>,
    enums: BTreeMap<&'a str, &'a EnumDecl>,
    fns: BTreeMap<&'a str, &'a FnNode>,
    externs: BTreeMap<&'a str, &'a ExternCppNode>,
    opts: &'a CodegenOptions,
    tmp_counter: usize,
}

impl<'a> RsCtx<'a> {
    fn new(nodes: &'a [TopNode], opts: &'a CodegenOptions) -> Self {
        let mut structs = BTreeMap::new();
        let mut enums = BTreeMap::new();
        let mut fns = BTreeMap::new();
        let mut externs = BTreeMap::new();
        for node in nodes {
            match node {
                TopNode::Struct(s) => {
                    structs.insert(s.id.as_str(), s);
                }
                TopNode::Enum(e) => {
                    enums.insert(e.id.as_str(), e);
                }
                TopNode::Fn(f) => {
                    fns.insert(f.id.as_str(), f);
                }
                TopNode::ExternCpp(ext) => {
                    externs.insert(ext.id.as_str(), ext);
                }
            }
        }
        Self {
            structs,
            enums,
            fns,
            externs,
            opts,
            tmp_counter: 0,
        }
    }

    fn fresh_tmp(&mut self, prefix: &str) -> String {
        let id = self.tmp_counter;
        self.tmp_counter += 1;
        format!("__aion_{prefix}_{id}")
    }

    fn infer_type(&self, expr: &Expr, env: &[(String, Type)]) -> Option<Type> {
        match expr {
            Expr::Unit => Some(Type::Unit),
            Expr::Ref(name) => env.iter().rev().find(|(n, _)| n == name).map(|(_, t)| t.clone()),
            Expr::Lit(lit) => Some(scalar_lit_type(lit)),
            Expr::ByteLit(bytes) => Some(Type::Array {
                elem: Box::new(Type::U8),
                len: u32::try_from(bytes.len()).unwrap_or(u32::MAX),
            }),
            Expr::ArrayLit { elem, len, .. } => Some(Type::Array {
                elem: Box::new(elem.clone()),
                len: *len,
            }),
            Expr::Call {
                callee, ret_type, ..
            } => {
                if let Some(rt) = ret_type {
                    return Some(rt.clone());
                }
                if let Some(f) = self.fns.get(callee.as_str()) {
                    return Some(f.output.ty.clone());
                }
                self.externs
                    .get(callee.as_str())
                    .map(|e| e.output.ty.clone())
            }
            Expr::SliceView {
                base,
                is_mut,
                elem_type,
                ..
            } => {
                let elem = elem_type.clone().or_else(|| match self.infer_type(base, env) {
                    Some(Type::Array { elem, .. })
                    | Some(Type::Slice { elem })
                    | Some(Type::SliceMut { elem }) => Some(*elem),
                    _ => None,
                })?;
                if *is_mut {
                    Some(Type::SliceMut {
                        elem: Box::new(elem),
                    })
                } else {
                    Some(Type::Slice {
                        elem: Box::new(elem),
                    })
                }
            }
            Expr::ScalarAlu { op, ty, .. } => {
                if is_cmp_op(op) {
                    Some(Type::Bool)
                } else {
                    Some(ty.clone())
                }
            }
            Expr::SimdLaneOp {
                op,
                elem_type,
                lanes,
                ..
            } => match op.as_str() {
                "vstore" => Some(Type::Unit),
                "vreduce_add" | "vreduce_max" | "vreduce_min" => Some(elem_type.clone()),
                _ => Some(Type::Vec {
                    elem: Box::new(elem_type.clone()),
                    lanes: *lanes,
                }),
            },
            Expr::If {
                then_branch,
                else_branch,
                ..
            } => self
                .infer_type(then_branch, env)
                .or_else(|| else_branch.as_deref().and_then(|e| self.infer_type(e, env))),
            Expr::Let {
                name, ty, body, ..
            } => {
                let mut child = env.to_vec();
                child.push((name.clone(), ty.clone()));
                self.infer_type(body, &child)
            }
            Expr::Seq { tail, .. } => tail.as_deref().and_then(|t| self.infer_type(t, env)),
            Expr::StructLit { struct_id, .. } => Some(Type::Named(struct_id.clone())),
            Expr::Field { base, name } => {
                let base_ty = self.infer_type(base, env)?;
                if name == "len"
                    && matches!(
                        base_ty,
                        Type::Array { .. } | Type::Slice { .. } | Type::SliceMut { .. }
                    )
                {
                    return Some(Type::U64);
                }
                if let Type::Named(sid) = base_ty {
                    if let Some(s) = self.structs.get(sid.as_str()) {
                        return s.fields.iter().find(|f| f.name == *name).map(|f| f.ty.clone());
                    }
                }
                None
            }
            Expr::EnumLit { enum_id, .. } => Some(Type::Named(enum_id.clone())),
            Expr::Match { scrutinee, arms } => {
                let scrut_ty = self.infer_type(scrutinee, env);
                for arm in arms {
                    let mut child = env.to_vec();
                    self.collect_pattern_bindings(&arm.pat, scrut_ty.as_ref(), &mut child);
                    if let Some(t) = self.infer_type(&arm.body, &child) {
                        return Some(t);
                    }
                }
                None
            }
            Expr::IndexGet { elem_type, .. } => Some(elem_type.clone()),
            Expr::SetMut { body, .. } => self.infer_type(body, env),
            Expr::ForRange { .. }
            | Expr::While { .. }
            | Expr::Assert(_)
            | Expr::Break
            | Expr::Continue
            | Expr::Return(_)
            | Expr::Unreachable => Some(Type::Unit),
        }
    }

    fn collect_pattern_bindings(
        &self,
        pat: &Pattern,
        scrut_ty: Option<&Type>,
        env: &mut Vec<(String, Type)>,
    ) {
        match pat {
            Pattern::Wild | Pattern::Lit(_) => {}
            Pattern::Bind(name) => {
                if let Some(ty) = scrut_ty {
                    env.push((name.clone(), ty.clone()));
                }
            }
            Pattern::Enum {
                enum_id,
                variant,
                payload,
            } => {
                if let Some(sub) = payload {
                    let payload_ty = self.enums.get(enum_id.as_str()).and_then(|e| {
                        e.variants
                            .iter()
                            .find(|v| v.name == *variant)
                            .and_then(|v| v.payload.as_ref())
                    });
                    self.collect_pattern_bindings(sub, payload_ty, env);
                }
            }
        }
    }
}

/// Emit deterministic, warning-free Rust 2024 source for a slice of Aion top-level nodes.
pub fn emit_rust(
    nodes: &[TopNode],
    source_name: &str,
    opts: &CodegenOptions,
) -> Result<String, AionDiagnostic> {
    let mut ctx = RsCtx::new(nodes, opts);
    let mut out = String::with_capacity(2048);

    out.push_str("// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception\n");
    let _ = writeln!(
        out,
        "// Generated by aion-codegen-cpu (deterministic Rust 2024 backend) from {source_name}."
    );
    out.push_str("#![allow(\n");
    out.push_str("    dead_code,\n");
    out.push_str("    unused_variables,\n");
    out.push_str("    unused_mut,\n");
    out.push_str("    unused_parens,\n");
    out.push_str("    unreachable_code,\n");
    out.push_str("    non_camel_case_types,\n");
    out.push_str("    non_snake_case\n");
    out.push_str(")]\n\n");

    let type_nodes = topo_sort_type_nodes(nodes);
    for tnode in type_nodes {
        match tnode {
            TopNode::Struct(s) => emit_struct_decl(&mut out, s),
            TopNode::Enum(e) => emit_enum_decl(&mut out, e),
            _ => {}
        }
        out.push('\n');
    }

    for node in nodes {
        if let TopNode::ExternCpp(ext) = node {
            emit_extern_stub(&mut out, ext);
            out.push('\n');
        }
    }

    for node in nodes {
        if let TopNode::Fn(f) = node {
            emit_fn_node(&mut ctx, &mut out, f)?;
            out.push('\n');
        }
    }

    Ok(out)
}

fn emit_struct_decl(out: &mut String, s: &StructDecl) {
    let _ = writeln!(out, "// @node {}", s.id);
    if s.align > 1 {
        let _ = writeln!(out, "#[repr(C, align({}))]", s.align);
    } else {
        out.push_str("#[repr(C)]\n");
    }
    out.push_str("#[derive(Debug, Clone, Copy)]\n");
    let _ = writeln!(out, "pub struct {} {{", mangle_type_name(&s.id));
    for f in &s.fields {
        let _ = writeln!(out, "    pub {}: {},", mangle_var(&f.name), rs_type(&f.ty, None));
    }
    out.push_str("}\n");
}

fn emit_enum_decl(out: &mut String, e: &EnumDecl) {
    let _ = writeln!(out, "// @node {}", e.id);
    let _ = writeln!(out, "#[repr({})]", rs_type(&e.tag_type, None));
    out.push_str("#[derive(Debug, Clone, Copy)]\n");
    let _ = writeln!(out, "pub enum {} {{", mangle_type_name(&e.id));
    for v in &e.variants {
        let v_name = mangle_var(&v.name);
        if let Some(p_ty) = &v.payload {
            let _ = writeln!(out, "    {v_name}({}) = {},", rs_type(p_ty, None), v.tag);
        } else {
            let _ = writeln!(out, "    {v_name} = {},", v.tag);
        }
    }
    out.push_str("}\n");
}

fn emit_extern_stub(out: &mut String, ext: &ExternCppNode) {
    let _ = writeln!(out, "// @node {}", ext.id);
    let fn_name = mangle_fn_id(&ext.id);
    let slice_inputs = ext
        .inputs
        .iter()
        .filter(|p| matches!(p.ty, Type::Slice { .. } | Type::SliceMut { .. }))
        .count();
    let lt = if is_slice_type(&ext.output.ty) && slice_inputs != 1 {
        Some("'a")
    } else {
        None
    };
    let lt_decl = if lt.is_some() { "<'a>" } else { "" };
    let params = ext
        .inputs
        .iter()
        .map(|p| format!("{}: {}", mangle_var(&p.name), rs_type(&p.ty, lt)))
        .collect::<Vec<_>>()
        .join(", ");
    if ext.output.ty == Type::Unit {
        let _ = writeln!(out, "pub fn {fn_name}{lt_decl}({params}) {{");
    } else {
        let _ = writeln!(
            out,
            "pub fn {fn_name}{lt_decl}({params}) -> {} {{",
            rs_type(&ext.output.ty, lt)
        );
    }
    let _ = writeln!(out, "    unimplemented!(\"extern C ABI: {}\");", ext.symbol);
    out.push_str("}\n");
}

fn emit_fn_node(ctx: &mut RsCtx<'_>, out: &mut String, f: &FnNode) -> Result<(), AionDiagnostic> {
    let tier = ctx.opts.tier_for(&f.id);
    let mut mutated = BTreeSet::new();
    collect_mutated_targets(&f.body, &mut mutated);

    let slice_inputs = f
        .inputs
        .iter()
        .filter(|p| matches!(p.ty, Type::Slice { .. } | Type::SliceMut { .. }))
        .count();
    let lt = if is_slice_type(&f.output.ty) && slice_inputs != 1 {
        Some("'a")
    } else {
        None
    };
    let lt_decl = if lt.is_some() { "<'a>" } else { "" };

    let params = f
        .inputs
        .iter()
        .map(|p| {
            let needs_mut = mutated.contains(&p.name) && !matches!(p.ty, Type::SliceMut { .. });
            let mut_kw = if needs_mut { "mut " } else { "" };
            format!("{mut_kw}{}: {}", mangle_var(&p.name), rs_type(&p.ty, lt))
        })
        .collect::<Vec<_>>()
        .join(", ");

    let is_unit = f.output.ty == Type::Unit;
    let fn_name = mangle_fn_id(&f.id);
    let mut env: Vec<(String, Type)> = f
        .inputs
        .iter()
        .map(|p| (p.name.clone(), p.ty.clone()))
        .collect();

    let _ = writeln!(out, "// @node {}", f.id);
    if is_unit {
        let _ = writeln!(out, "pub fn {fn_name}{lt_decl}({params}) {{");
    } else {
        let _ = writeln!(
            out,
            "pub fn {fn_name}{lt_decl}({params}) -> {} {{",
            rs_type(&f.output.ty, lt)
        );
    }

    for req in &f.requires {
        let req_rs = emit_expr(ctx, &f.id, tier, req, &env)?;
        match tier {
            CodegenTier::Tier1SmtProved => {
                let _ = writeln!(
                    out,
                    "    if !({req_rs}) {{ unreachable!(\"aion tier-1 requires violated\"); }}"
                );
            }
            CodegenTier::Tier2FuzzSanitized => {
                let _ = writeln!(out, "    assert!({req_rs}, \"requires clause failed\");");
            }
        }
    }

    if is_unit {
        out.push_str("    '__exit: {\n");
        emit_stmt(ctx, out, &f.id, tier, &f.body, false, true, 0, 2, &mut env, &mutated)?;
        out.push_str("    }\n");
    } else {
        let ret_ty = rs_type(&f.output.ty, lt);
        let _ = writeln!(out, "    let __aion_ret: {ret_ty} = '__exit: {{");
        emit_stmt(ctx, out, &f.id, tier, &f.body, true, true, 0, 2, &mut env, &mutated)?;
        if !expr_always_exits(&f.body) {
            out.push_str("        unreachable!(\"missing return value\");\n");
        }
        out.push_str("    };\n");
    }

    if !f.ensures.is_empty() {
        let mut ens_env = env.clone();
        if !is_unit {
            let out_var = mangle_var(&f.output.name);
            let _ = writeln!(out, "    let {out_var} = __aion_ret;");
            ens_env.push((f.output.name.clone(), f.output.ty.clone()));
        }
        for ens in &f.ensures {
            let ens_rs = emit_expr(ctx, &f.id, tier, ens, &ens_env)?;
            match tier {
                CodegenTier::Tier1SmtProved => {
                    let _ = writeln!(
                        out,
                        "    if !({ens_rs}) {{ unreachable!(\"aion tier-1 ensures violated\"); }}"
                    );
                }
                CodegenTier::Tier2FuzzSanitized => {
                    let _ = writeln!(out, "    assert!({ens_rs}, \"ensures clause failed\");");
                }
            }
        }
    }

    if !is_unit {
        out.push_str("    __aion_ret\n");
    }
    out.push_str("}\n");
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn emit_stmt(
    ctx: &mut RsCtx<'_>,
    out: &mut String,
    fn_id: &str,
    tier: CodegenTier,
    expr: &Expr,
    has_ret: bool,
    is_tail: bool,
    loop_depth: usize,
    indent: usize,
    env: &mut Vec<(String, Type)>,
    mutated: &BTreeSet<String>,
) -> Result<(), AionDiagnostic> {
    let pad = "    ".repeat(indent);
    match expr {
        Expr::Unit => Ok(()),
        Expr::Let {
            name,
            is_mut,
            ty,
            val,
            body,
        } => {
            let val_rs = emit_expr(ctx, fn_id, tier, val, env)?;
            if *ty == Type::Unit {
                if !matches!(val.as_ref(), Expr::Unit) {
                    let _ = writeln!(out, "{pad}let _ = {val_rs};");
                }
            } else {
                let mut_kw = if *is_mut || mutated.contains(name) {
                    "mut "
                } else {
                    ""
                };
                let _ = writeln!(
                    out,
                    "{pad}let {mut_kw}{}: {} = {val_rs};",
                    mangle_var(name),
                    rs_type(ty, None)
                );
                env.push((name.clone(), ty.clone()));
            }
            if !matches!(body.as_ref(), Expr::Unit) {
                emit_stmt(
                    ctx,
                    out,
                    fn_id,
                    tier,
                    body,
                    has_ret,
                    is_tail,
                    loop_depth,
                    indent,
                    env,
                    mutated,
                )?;
            }
            if *ty != Type::Unit {
                env.pop();
            }
            Ok(())
        }
        Expr::SetMut {
            target,
            field,
            index,
            val,
            body,
        } => {
            let target_rs = mangle_var(target);
            let lhs = match field {
                Some(f) => format!("{target_rs}.{}", mangle_var(f)),
                None => target_rs,
            };
            let val_rs = emit_expr(ctx, fn_id, tier, val, env)?;
            if let Some(idx_expr) = index {
                let idx_rs = emit_expr(ctx, fn_id, tier, idx_expr, env)?;
                let _ = writeln!(out, "{pad}{lhs}[({idx_rs}) as usize] = {val_rs};");
            } else {
                let _ = writeln!(out, "{pad}{lhs} = {val_rs};");
            }
            if !matches!(body.as_ref(), Expr::Unit) {
                emit_stmt(
                    ctx,
                    out,
                    fn_id,
                    tier,
                    body,
                    has_ret,
                    is_tail,
                    loop_depth,
                    indent,
                    env,
                    mutated,
                )?;
            }
            Ok(())
        }
        Expr::Return(inner) => {
            if has_ret {
                let inner_rs = emit_expr(ctx, fn_id, tier, inner, env)?;
                let _ = writeln!(out, "{pad}break '__exit ({inner_rs});");
            } else {
                if !matches!(inner.as_ref(), Expr::Unit) {
                    let inner_rs = emit_expr(ctx, fn_id, tier, inner, env)?;
                    let _ = writeln!(out, "{pad}let _ = {inner_rs};");
                }
                let _ = writeln!(out, "{pad}break '__exit;");
            }
            Ok(())
        }
        Expr::Break => {
            let _ = writeln!(out, "{pad}break;");
            Ok(())
        }
        Expr::Continue => {
            let _ = writeln!(out, "{pad}continue;");
            Ok(())
        }
        Expr::Assert(cond) => {
            let cond_rs = emit_expr(ctx, fn_id, tier, cond, env)?;
            match tier {
                CodegenTier::Tier1SmtProved => {
                    let _ = writeln!(
                        out,
                        "{pad}if !({cond_rs}) {{ unreachable!(\"aion tier-1 assert violated\"); }}"
                    );
                }
                CodegenTier::Tier2FuzzSanitized => {
                    let _ = writeln!(out, "{pad}assert!({cond_rs}, \"assertion failed\");");
                }
            }
            Ok(())
        }
        Expr::Unreachable => {
            match tier {
                CodegenTier::Tier1SmtProved => {
                    let _ = writeln!(out, "{pad}unreachable!(\"aion tier-1 unreachable\");");
                }
                CodegenTier::Tier2FuzzSanitized => {
                    let _ = writeln!(out, "{pad}unreachable!(\"reached unreachable\");");
                }
            }
            Ok(())
        }
        Expr::If {
            cond,
            then_branch,
            else_branch,
        } => {
            let cond_rs = emit_expr(ctx, fn_id, tier, cond, env)?;
            let _ = writeln!(out, "{pad}if {cond_rs} {{");
            emit_stmt(
                ctx,
                out,
                fn_id,
                tier,
                then_branch,
                has_ret,
                is_tail,
                loop_depth,
                indent + 1,
                env,
                mutated,
            )?;
            if let Some(else_br) = else_branch {
                let _ = writeln!(out, "{pad}}} else {{");
                emit_stmt(
                    ctx,
                    out,
                    fn_id,
                    tier,
                    else_br,
                    has_ret,
                    is_tail,
                    loop_depth,
                    indent + 1,
                    env,
                    mutated,
                )?;
            }
            let _ = writeln!(out, "{pad}}}");
            Ok(())
        }
        Expr::Match { scrutinee, arms } => {
            let scrut_ty = ctx.infer_type(scrutinee, env);
            let scrut_rs = emit_expr(ctx, fn_id, tier, scrutinee, env)?;
            let _ = writeln!(out, "{pad}match {scrut_rs} {{");
            let mut has_catchall = false;
            for arm in arms {
                let mut arm_env = env.clone();
                let (pat_rs, guard) = compile_pattern(ctx, &arm.pat, scrut_ty.as_ref(), &mut arm_env);
                if matches!(arm.pat, Pattern::Wild | Pattern::Bind(_)) && guard.is_none() {
                    has_catchall = true;
                }
                if let Some(g) = guard {
                    let _ = writeln!(out, "{pad}    {pat_rs} if {g} => {{");
                } else {
                    let _ = writeln!(out, "{pad}    {pat_rs} => {{");
                }
                emit_stmt(
                    ctx,
                    out,
                    fn_id,
                    tier,
                    &arm.body,
                    has_ret,
                    is_tail,
                    loop_depth,
                    indent + 2,
                    &mut arm_env,
                    mutated,
                )?;
                let _ = writeln!(out, "{pad}    }}");
                if has_catchall {
                    break;
                }
            }
            if !has_catchall {
                match tier {
                    CodegenTier::Tier1SmtProved => {
                        let _ = writeln!(
                            out,
                            "{pad}    _ => {{ unreachable!(\"aion tier-1 match unreachable\"); }}"
                        );
                    }
                    CodegenTier::Tier2FuzzSanitized => {
                        let _ = writeln!(
                            out,
                            "{pad}    _ => {{ unreachable!(\"non-exhaustive match\"); }}"
                        );
                    }
                }
            }
            let _ = writeln!(out, "{pad}}}");
            Ok(())
        }
        Expr::ForRange {
            var,
            ty,
            start,
            end,
            step,
            body,
            ..
        } => {
            let var_rs = mangle_var(var);
            let ty_rs = rs_type(ty, None);
            let start_rs = emit_expr(ctx, fn_id, tier, start, env)?;
            let end_rs = emit_expr(ctx, fn_id, tier, end, env)?;
            env.push((var.clone(), ty.clone()));
            if let Some(step_expr) = step {
                let step_rs = emit_expr(ctx, fn_id, tier, step_expr, env)?;
                let end_tmp = ctx.fresh_tmp("end");
                let step_tmp = ctx.fresh_tmp("step");
                let first_tmp = ctx.fresh_tmp("first");
                let _ = writeln!(out, "{pad}{{");
                let _ = writeln!(out, "{pad}    let mut {var_rs}: {ty_rs} = {start_rs};");
                let _ = writeln!(out, "{pad}    let {end_tmp}: {ty_rs} = {end_rs};");
                let _ = writeln!(out, "{pad}    let {step_tmp}: {ty_rs} = {step_rs};");
                let _ = writeln!(
                    out,
                    "{pad}    if {step_tmp} == 0 as {ty_rs} {{ panic!(\"zero step in for range\"); }}"
                );
                let _ = writeln!(out, "{pad}    let mut {first_tmp} = true;");
                let _ = writeln!(out, "{pad}    loop {{");
                let _ = writeln!(out, "{pad}        if {first_tmp} {{");
                let _ = writeln!(out, "{pad}            {first_tmp} = false;");
                let _ = writeln!(out, "{pad}        }} else {{");
                let _ = writeln!(
                    out,
                    "{pad}            match {var_rs}.checked_add({step_tmp}) {{"
                );
                let _ = writeln!(out, "{pad}                Some(__v) => {var_rs} = __v,");
                let _ = writeln!(out, "{pad}                None => break,");
                let _ = writeln!(out, "{pad}            }}");
                let _ = writeln!(out, "{pad}        }}");
                if is_signed_int_type(ty) {
                    let _ = writeln!(
                        out,
                        "{pad}        if !(if {step_tmp} > 0 as {ty_rs} {{ {var_rs} < {end_tmp} }} else {{ {var_rs} > {end_tmp} }}) {{ break; }}"
                    );
                } else {
                    let _ = writeln!(
                        out,
                        "{pad}        if !({var_rs} < {end_tmp}) {{ break; }}"
                    );
                }
                emit_stmt(
                    ctx,
                    out,
                    fn_id,
                    tier,
                    body,
                    has_ret,
                    false,
                    loop_depth + 1,
                    indent + 2,
                    env,
                    mutated,
                )?;
                let _ = writeln!(out, "{pad}    }}");
                let _ = writeln!(out, "{pad}}}");
            } else {
                let _ = writeln!(
                    out,
                    "{pad}for {var_rs} in ({start_rs} as {ty_rs})..({end_rs} as {ty_rs}) {{"
                );
                emit_stmt(
                    ctx,
                    out,
                    fn_id,
                    tier,
                    body,
                    has_ret,
                    false,
                    loop_depth + 1,
                    indent + 1,
                    env,
                    mutated,
                )?;
                let _ = writeln!(out, "{pad}}}");
            }
            env.pop();
            Ok(())
        }
        Expr::While {
            max_iters,
            cond,
            body,
            ..
        } => {
            let fuel_name = if loop_depth == 0 {
                "__fuel".to_owned()
            } else {
                format!("__fuel_{loop_depth}")
            };
            let fuel_val = if *max_iters > 0 {
                (*max_iters).min(WHILE_FUEL_CAP)
            } else {
                WHILE_FUEL_CAP
            };
            let cond_rs = emit_expr(ctx, fn_id, tier, cond, env)?;
            if tier == CodegenTier::Tier2FuzzSanitized {
                let _ = writeln!(out, "{pad}let mut {fuel_name}: u32 = {fuel_val}u32;");
            }
            let _ = writeln!(out, "{pad}while {cond_rs} {{");
            if tier == CodegenTier::Tier2FuzzSanitized {
                let _ = writeln!(
                    out,
                    "{pad}    if {fuel_name} == 0u32 {{ panic!(\"while fuel exhausted\"); }}"
                );
                let _ = writeln!(out, "{pad}    {fuel_name} -= 1u32;");
            }
            emit_stmt(
                ctx,
                out,
                fn_id,
                tier,
                body,
                has_ret,
                false,
                loop_depth + 1,
                indent + 1,
                env,
                mutated,
            )?;
            let _ = writeln!(out, "{pad}}}");
            Ok(())
        }
        Expr::Seq { stmts, tail } => {
            for stmt in stmts {
                emit_stmt(
                    ctx,
                    out,
                    fn_id,
                    tier,
                    stmt,
                    has_ret,
                    false,
                    loop_depth,
                    indent,
                    env,
                    mutated,
                )?;
            }
            if let Some(tail_expr) = tail {
                emit_stmt(
                    ctx,
                    out,
                    fn_id,
                    tier,
                    tail_expr,
                    has_ret,
                    is_tail,
                    loop_depth,
                    indent,
                    env,
                    mutated,
                )?;
            }
            Ok(())
        }
        other => {
            let val_rs = emit_expr(ctx, fn_id, tier, other, env)?;
            if is_tail && has_ret {
                let _ = writeln!(out, "{pad}break '__exit ({val_rs});");
            } else {
                let _ = writeln!(out, "{pad}let _ = {val_rs};");
            }
            Ok(())
        }
    }
}

fn compile_pattern(
    ctx: &mut RsCtx<'_>,
    pat: &Pattern,
    target_ty: Option<&Type>,
    env: &mut Vec<(String, Type)>,
) -> (String, Option<String>) {
    match pat {
        Pattern::Wild => ("_".to_owned(), None),
        Pattern::Bind(name) => {
            if let Some(ty) = target_ty {
                env.push((name.clone(), ty.clone()));
            }
            (mangle_var(name), None)
        }
        Pattern::Lit(lit) => match lit {
            ScalarLit::F32Bits(bits) => {
                let tmp = ctx.fresh_tmp("fp");
                (tmp.clone(), Some(format!("{tmp}.to_bits() == {bits}u32")))
            }
            ScalarLit::F64Bits(bits) => {
                let tmp = ctx.fresh_tmp("fp");
                (tmp.clone(), Some(format!("{tmp}.to_bits() == {bits}u64")))
            }
            other => (emit_scalar_lit(other), None),
        },
        Pattern::Enum {
            enum_id,
            variant,
            payload,
        } => {
            let e_rs = mangle_type_name(enum_id);
            let v_rs = mangle_var(variant);
            if let Some(sub) = payload {
                let p_ty = ctx.enums.get(enum_id.as_str()).and_then(|e| {
                    e.variants
                        .iter()
                        .find(|v| v.name == *variant)
                        .and_then(|v| v.payload.as_ref())
                });
                let (sub_pat, sub_guard) = compile_pattern(ctx, sub, p_ty, env);
                (format!("{e_rs}::{v_rs}({sub_pat})"), sub_guard)
            } else {
                let has_payload = ctx.enums.get(enum_id.as_str()).is_some_and(|e| {
                    e.variants
                        .iter()
                        .find(|v| v.name == *variant)
                        .is_some_and(|v| v.payload.is_some())
                });
                if has_payload {
                    (format!("{e_rs}::{v_rs}(_)"), None)
                } else {
                    (format!("{e_rs}::{v_rs}"), None)
                }
            }
        }
    }
}

fn emit_expr(
    ctx: &mut RsCtx<'_>,
    fn_id: &str,
    tier: CodegenTier,
    expr: &Expr,
    env: &[(String, Type)],
) -> Result<String, AionDiagnostic> {
    match expr {
        Expr::Unit => Ok("()".to_owned()),
        Expr::Ref(name) => Ok(mangle_var(name)),
        Expr::Lit(lit) => Ok(emit_scalar_lit(lit)),
        Expr::ByteLit(bytes) => {
            let items = bytes
                .iter()
                .map(|b| format!("{b}u8"))
                .collect::<Vec<_>>()
                .join(", ");
            Ok(format!("[{items}]"))
        }
        Expr::ArrayLit { elems, .. } => {
            let mut rendered = Vec::with_capacity(elems.len());
            for e in elems {
                rendered.push(emit_expr(ctx, fn_id, tier, e, env)?);
            }
            Ok(format!("[{}]", rendered.join(", ")))
        }
        Expr::Call { callee, args, .. } => {
            let mut rendered = Vec::with_capacity(args.len());
            for a in args {
                rendered.push(emit_expr(ctx, fn_id, tier, a, env)?);
            }
            Ok(format!("{}({})", mangle_fn_id(callee), rendered.join(", ")))
        }
        Expr::SliceView {
            base,
            offset,
            len,
            is_mut,
            ..
        } => {
            let base_rs = emit_expr(ctx, fn_id, tier, base, env)?;
            let off_rs = emit_expr(ctx, fn_id, tier, offset, env)?;
            let len_rs = emit_expr(ctx, fn_id, tier, len, env)?;
            let borrow = if *is_mut { "&mut " } else { "&" };
            Ok(format!(
                "{borrow}({base_rs})[({off_rs}) as usize .. (({off_rs}) as usize).checked_add(({len_rs}) as usize).unwrap()]"
            ))
        }
        Expr::StructLit { struct_id, fields } => {
            let mut inits = Vec::with_capacity(fields.len());
            for (fname, fexpr) in fields {
                let v_rs = emit_expr(ctx, fn_id, tier, fexpr, env)?;
                inits.push(format!("{}: {v_rs}", mangle_var(fname)));
            }
            Ok(format!("{} {{ {} }}", mangle_type_name(struct_id), inits.join(", ")))
        }
        Expr::Field { base, name } => {
            let base_ty = ctx.infer_type(base, env);
            let base_rs = emit_expr(ctx, fn_id, tier, base, env)?;
            if name == "len"
                && matches!(
                    base_ty,
                    Some(Type::Array { .. }) | Some(Type::Slice { .. }) | Some(Type::SliceMut { .. })
                )
            {
                return Ok(format!("(({base_rs}).len() as u64)"));
            }
            Ok(format!("({base_rs}).{}", mangle_var(name)))
        }
        Expr::EnumLit {
            enum_id,
            variant,
            payload,
        } => {
            let e_rs = mangle_type_name(enum_id);
            let v_rs = mangle_var(variant);
            if let Some(p) = payload {
                let p_rs = emit_expr(ctx, fn_id, tier, p, env)?;
                Ok(format!("{e_rs}::{v_rs}({p_rs})"))
            } else {
                Ok(format!("{e_rs}::{v_rs}"))
            }
        }
        Expr::Match { scrutinee, arms } => {
            let scrut_ty = ctx.infer_type(scrutinee, env);
            let scrut_rs = emit_expr(ctx, fn_id, tier, scrutinee, env)?;
            let mut out = format!("match {scrut_rs} {{ ");
            let mut has_catchall = false;
            for arm in arms {
                let mut arm_env = env.to_vec();
                let (pat_rs, guard) = compile_pattern(ctx, &arm.pat, scrut_ty.as_ref(), &mut arm_env);
                if matches!(arm.pat, Pattern::Wild | Pattern::Bind(_)) && guard.is_none() {
                    has_catchall = true;
                }
                let body_rs = emit_expr(ctx, fn_id, tier, &arm.body, &arm_env)?;
                if let Some(g) = guard {
                    let _ = write!(out, "{pat_rs} if {g} => {body_rs}, ");
                } else {
                    let _ = write!(out, "{pat_rs} => {body_rs}, ");
                }
                if has_catchall {
                    break;
                }
            }
            if !has_catchall {
                match tier {
                    CodegenTier::Tier1SmtProved => {
                        out.push_str("_ => unreachable!(\"aion tier-1 match unreachable\"), ");
                    }
                    CodegenTier::Tier2FuzzSanitized => {
                        out.push_str("_ => unreachable!(\"non-exhaustive match\"), ");
                    }
                }
            }
            out.push('}');
            Ok(out)
        }
        Expr::IndexGet { base, index, .. } => {
            let base_rs = emit_expr(ctx, fn_id, tier, base, env)?;
            let idx_rs = emit_expr(ctx, fn_id, tier, index, env)?;
            Ok(format!("({base_rs})[({idx_rs}) as usize]"))
        }
        Expr::SetMut {
            target,
            field,
            index,
            val,
            body,
        } => {
            let target_rs = mangle_var(target);
            let lhs = match field {
                Some(f) => format!("{target_rs}.{}", mangle_var(f)),
                None => target_rs,
            };
            let val_rs = emit_expr(ctx, fn_id, tier, val, env)?;
            let assign = if let Some(idx_expr) = index {
                let idx_rs = emit_expr(ctx, fn_id, tier, idx_expr, env)?;
                format!("{lhs}[({idx_rs}) as usize] = {val_rs};")
            } else {
                format!("{lhs} = {val_rs};")
            };
            if matches!(body.as_ref(), Expr::Unit) {
                Ok(format!("{{ {assign} }}"))
            } else {
                let body_rs = emit_expr(ctx, fn_id, tier, body, env)?;
                Ok(format!("{{ {assign} {body_rs} }}"))
            }
        }
        Expr::ScalarAlu {
            op,
            ty,
            args,
            overflow,
            ..
        } => emit_scalar_alu(ctx, fn_id, tier, op, ty, args, overflow.as_deref(), env),
        Expr::SimdLaneOp {
            op,
            elem_type,
            lanes,
            args,
            overflow,
            ..
        } => emit_simd_lane_op(
            ctx,
            fn_id,
            tier,
            op,
            elem_type,
            *lanes,
            args,
            overflow.as_deref(),
            env,
        ),
        Expr::If {
            cond,
            then_branch,
            else_branch,
        } => {
            let cond_rs = emit_expr(ctx, fn_id, tier, cond, env)?;
            let then_rs = emit_expr(ctx, fn_id, tier, then_branch, env)?;
            let else_rs = match else_branch {
                Some(eb) => emit_expr(ctx, fn_id, tier, eb, env)?,
                None => {
                    return Err(codegen_diag(
                        "E_CODEGEN_IF_EXPR_MISSING_ELSE",
                        fn_id,
                        "add else branch to if expression",
                    ));
                }
            };
            Ok(format!("(if {cond_rs} {{ {then_rs} }} else {{ {else_rs} }})"))
        }
        Expr::Let {
            name,
            is_mut,
            ty,
            val,
            body,
        } => {
            let val_rs = emit_expr(ctx, fn_id, tier, val, env)?;
            let mut child_env = env.to_vec();
            if *ty == Type::Unit {
                let body_rs = emit_expr(ctx, fn_id, tier, body, &child_env)?;
                Ok(format!("{{ let _ = {val_rs}; {body_rs} }}"))
            } else {
                let mut_kw = if *is_mut { "mut " } else { "" };
                child_env.push((name.clone(), ty.clone()));
                let body_rs = emit_expr(ctx, fn_id, tier, body, &child_env)?;
                Ok(format!(
                    "{{ let {mut_kw}{}: {} = {val_rs}; {body_rs} }}",
                    mangle_var(name),
                    rs_type(ty, None)
                ))
            }
        }
        Expr::Seq { stmts, tail } => {
            let mut body_src = String::new();
            let mut seq_env = env.to_vec();
            let mut mutated = BTreeSet::new();
            for s in stmts {
                collect_mutated_targets(s, &mut mutated);
            }
            if let Some(t) = tail {
                collect_mutated_targets(t, &mut mutated);
            }
            for s in stmts {
                emit_stmt(
                    ctx,
                    &mut body_src,
                    fn_id,
                    tier,
                    s,
                    false,
                    false,
                    0,
                    0,
                    &mut seq_env,
                    &mutated,
                )?;
            }
            let tail_rs = match tail {
                Some(t) => emit_expr(ctx, fn_id, tier, t, &seq_env)?,
                None => {
                    return Err(codegen_diag(
                        "E_CODEGEN_SEQ_EXPR_MISSING_TAIL",
                        fn_id,
                        "add tail expression to sequence",
                    ));
                }
            };
            let compact = body_src.lines().collect::<Vec<_>>().join(" ");
            Ok(format!("{{ {compact} {tail_rs} }}"))
        }
        Expr::Assert(cond) => {
            let cond_rs = emit_expr(ctx, fn_id, tier, cond, env)?;
            match tier {
                CodegenTier::Tier1SmtProved => Ok(format!(
                    "{{ if !({cond_rs}) {{ unreachable!(\"aion tier-1 assert violated\"); }} }}"
                )),
                CodegenTier::Tier2FuzzSanitized => {
                    Ok(format!("{{ assert!({cond_rs}, \"assertion failed\"); }}"))
                }
            }
        }
        Expr::Unreachable => match tier {
            CodegenTier::Tier1SmtProved => {
                Ok("unreachable!(\"aion tier-1 unreachable\")".to_owned())
            }
            CodegenTier::Tier2FuzzSanitized => Ok("unreachable!(\"reached unreachable\")".to_owned()),
        },
        Expr::Return(_) | Expr::Break | Expr::Continue | Expr::ForRange { .. } | Expr::While { .. } => {
            Err(codegen_diag(
                "E_CODEGEN_CTRL_IN_EXPR",
                fn_id,
                "hoist control flow expression to statement position",
            ))
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_scalar_alu(
    ctx: &mut RsCtx<'_>,
    fn_id: &str,
    tier: CodegenTier,
    op: &str,
    ty: &Type,
    args: &[Expr],
    overflow: Option<&str>,
    env: &[(String, Type)],
) -> Result<String, AionDiagnostic> {
    let mut rendered = Vec::with_capacity(args.len());
    let mut arg_tys = Vec::with_capacity(args.len());
    for a in args {
        arg_tys.push(ctx.infer_type(a, env));
        rendered.push(emit_expr(ctx, fn_id, tier, a, env)?);
    }

    let check_arity = |n: usize| -> Result<(), AionDiagnostic> {
        if args.len() != n {
            Err(codegen_diag(
                "E_CODEGEN_ALU_ARITY",
                fn_id,
                &format!("supply {n} arguments to alu::{op}"),
            ))
        } else {
            Ok(())
        }
    };

    let t = rs_type(ty, None);
    let wraps = overflow == Some("wrap");
    match op {
        "add" | "sub" | "mul" => {
            check_arity(2)?;
            if is_int_type(ty) {
                let method = if wraps {
                    format!("wrapping_{op}")
                } else {
                    format!("checked_{op}")
                };
                if wraps {
                    Ok(format!(
                        "(({}) as {t}).{method}(({}) as {t})",
                        rendered[0], rendered[1]
                    ))
                } else {
                    Ok(format!(
                        "(({}) as {t}).{method}(({}) as {t}).unwrap()",
                        rendered[0], rendered[1]
                    ))
                }
            } else {
                let sym = match op {
                    "add" => "+",
                    "sub" => "-",
                    _ => "*",
                };
                Ok(format!("(({}) {sym} ({}))", rendered[0], rendered[1]))
            }
        }
        "div_s" => {
            check_arity(2)?;
            if is_int_type(ty) {
                let s = signed_equiv_rs(ty);
                Ok(format!(
                    "((({}) as {s}).checked_div(({}) as {s}).unwrap() as {t})",
                    rendered[0], rendered[1]
                ))
            } else {
                Ok(format!("(({}) / ({}))", rendered[0], rendered[1]))
            }
        }
        "div_u" => {
            check_arity(2)?;
            let u = unsigned_equiv_rs(ty);
            Ok(format!(
                "((({}) as {u}).checked_div(({}) as {u}).unwrap() as {t})",
                rendered[0], rendered[1]
            ))
        }
        "rem_s" => {
            check_arity(2)?;
            if is_int_type(ty) {
                let s = signed_equiv_rs(ty);
                Ok(format!(
                    "((({}) as {s}).checked_rem(({}) as {s}).unwrap() as {t})",
                    rendered[0], rendered[1]
                ))
            } else {
                Ok(format!("(({}) % ({}))", rendered[0], rendered[1]))
            }
        }
        "rem_u" => {
            check_arity(2)?;
            let u = unsigned_equiv_rs(ty);
            Ok(format!(
                "((({}) as {u}).checked_rem(({}) as {u}).unwrap() as {t})",
                rendered[0], rendered[1]
            ))
        }
        "fma" => {
            check_arity(3)?;
            if matches!(ty, Type::F16 | Type::Bf16) {
                return Err(codegen_diag(
                    "UNSUPPORTED_HALF_FLOAT_OP",
                    fn_id,
                    "use_f32_or_f64",
                ));
            }
            Ok(format!(
                "(({}) as {t}).mul_add(({}) as {t}, ({}) as {t})",
                rendered[0], rendered[1], rendered[2]
            ))
        }
        "and" | "or" | "xor" => {
            check_arity(2)?;
            let sym = match op {
                "and" => "&",
                "or" => "|",
                _ => "^",
            };
            if *ty == Type::Bool {
                let bsym = match op {
                    "and" => "&&",
                    "or" => "||",
                    _ => "^",
                };
                Ok(format!("(({}) {bsym} ({}))", rendered[0], rendered[1]))
            } else {
                Ok(format!("((({}) as {t}) {sym} (({}) as {t}))", rendered[0], rendered[1]))
            }
        }
        "not" => {
            check_arity(1)?;
            Ok(format!("(!({}))", rendered[0]))
        }
        "shl" => {
            check_arity(2)?;
            if wraps {
                Ok(format!(
                    "(({}) as {t}).wrapping_shl(({}) as u32)",
                    rendered[0], rendered[1]
                ))
            } else {
                Ok(format!(
                    "(({}) as {t}).checked_shl(u32::try_from({}).unwrap()).unwrap()",
                    rendered[0], rendered[1]
                ))
            }
        }
        "shr_u" => {
            check_arity(2)?;
            let u = unsigned_equiv_rs(ty);
            if wraps {
                Ok(format!(
                    "((({}) as {u}).wrapping_shr(({}) as u32) as {t})",
                    rendered[0], rendered[1]
                ))
            } else {
                Ok(format!(
                    "((({}) as {u}).checked_shr(u32::try_from({}).unwrap()).unwrap() as {t})",
                    rendered[0], rendered[1]
                ))
            }
        }
        "shr_s" => {
            check_arity(2)?;
            let s = signed_equiv_rs(ty);
            if wraps {
                Ok(format!(
                    "((({}) as {s}).wrapping_shr(({}) as u32) as {t})",
                    rendered[0], rendered[1]
                ))
            } else {
                Ok(format!(
                    "((({}) as {s}).checked_shr(u32::try_from({}).unwrap()).unwrap() as {t})",
                    rendered[0], rendered[1]
                ))
            }
        }
        "neg" => {
            check_arity(1)?;
            if is_int_type(ty) {
                if wraps {
                    Ok(format!("(({}) as {t}).wrapping_neg()", rendered[0]))
                } else {
                    Ok(format!("(({}) as {t}).checked_neg().unwrap()", rendered[0]))
                }
            } else {
                Ok(format!("(-({}))", rendered[0]))
            }
        }
        "abs" => {
            check_arity(1)?;
            if matches!(ty, Type::F16 | Type::Bf16) {
                return Err(codegen_diag(
                    "UNSUPPORTED_HALF_FLOAT_OP",
                    fn_id,
                    "use_f32_or_f64",
                ));
            }
            if is_float_type(ty) {
                Ok(format!("(({}) as {t}).abs()", rendered[0]))
            } else if is_signed_int_type(ty) {
                if wraps {
                    Ok(format!("(({}) as {t}).wrapping_abs()", rendered[0]))
                } else {
                    Ok(format!("(({}) as {t}).checked_abs().unwrap()", rendered[0]))
                }
            } else {
                Ok(rendered[0].clone())
            }
        }
        "sqrt" => {
            check_arity(1)?;
            if matches!(ty, Type::F16 | Type::Bf16) {
                return Err(codegen_diag(
                    "UNSUPPORTED_HALF_FLOAT_OP",
                    fn_id,
                    "use_f32_or_f64",
                ));
            }
            Ok(format!("(({}) as {t}).sqrt()", rendered[0]))
        }
        "min" | "max" => {
            check_arity(2)?;
            Ok(format!(
                "(({}) as {t}).{op}(({}) as {t})",
                rendered[0], rendered[1]
            ))
        }
        "select" => {
            check_arity(3)?;
            Ok(format!(
                "(if {} {{ ({}) as {t} }} else {{ ({}) as {t} }})",
                rendered[0], rendered[1], rendered[2]
            ))
        }
        "cast" => {
            check_arity(1)?;
            if *ty == Type::Bool && arg_tys[0].as_ref().is_some_and(is_int_type) {
                Ok(format!("(({}) != 0)", rendered[0]))
            } else {
                Ok(format!("(({}) as {t})", rendered[0]))
            }
        }
        "flt" | "fle" | "fgt" | "fge" | "eq" | "ne" => {
            check_arity(2)?;
            let sym = match op {
                "flt" => "<",
                "fle" => "<=",
                "fgt" => ">",
                "fge" => ">=",
                "eq" => "==",
                _ => "!=",
            };
            Ok(format!("(({}) {sym} ({}))", rendered[0], rendered[1]))
        }
        "lt_s" | "le_s" | "gt_s" | "ge_s" => {
            check_arity(2)?;
            let sym = match op {
                "lt_s" => "<",
                "le_s" => "<=",
                "gt_s" => ">",
                _ => ">=",
            };
            if let (Some(t0), Some(t1)) = (&arg_tys[0], &arg_tys[1]) {
                if t0 == t1 && is_signed_int_type(t0) {
                    return Ok(format!("(({}) {sym} ({}))", rendered[0], rendered[1]));
                }
            }
            let cmp_ty = pick_cmp_int_type(ty, arg_tys[0].as_ref(), arg_tys[1].as_ref());
            let s = signed_equiv_rs(&cmp_ty);
            Ok(format!(
                "((({}) as {s}) {sym} (({}) as {s}))",
                rendered[0], rendered[1]
            ))
        }
        "lt_u" | "le_u" | "gt_u" | "ge_u" => {
            check_arity(2)?;
            let sym = match op {
                "lt_u" => "<",
                "le_u" => "<=",
                "gt_u" => ">",
                _ => ">=",
            };
            if let (Some(t0), Some(t1)) = (&arg_tys[0], &arg_tys[1]) {
                if t0 == t1 && is_unsigned_int_type(t0) {
                    return Ok(format!("(({}) {sym} ({}))", rendered[0], rendered[1]));
                }
            }
            let cmp_ty = pick_cmp_int_type(ty, arg_tys[0].as_ref(), arg_tys[1].as_ref());
            let u = unsigned_equiv_rs(&cmp_ty);
            Ok(format!(
                "((({}) as {u}) {sym} (({}) as {u}))",
                rendered[0], rendered[1]
            ))
        }
        _ => Err(codegen_diag(
            "E_CODEGEN_UNSUPPORTED_OP",
            fn_id,
            &format!("replace unsupported alu op '{op}'"),
        )),
    }
}

fn is_valid_simd_lanes(lanes: u32) -> bool {
    matches!(lanes, 1 | 2 | 4 | 8 | 16 | 32 | 64)
}

#[allow(clippy::too_many_arguments)]
fn emit_simd_lane_op(
    ctx: &mut RsCtx<'_>,
    fn_id: &str,
    tier: CodegenTier,
    op: &str,
    elem_type: &Type,
    lanes: u32,
    args: &[Expr],
    overflow: Option<&str>,
    env: &[(String, Type)],
) -> Result<String, AionDiagnostic> {
    if !is_valid_simd_lanes(lanes) {
        return Err(codegen_diag(
            "E_CODEGEN_INVALID_SIMD_LANES",
            fn_id,
            "use lanes in {1,2,4,8,16,32,64}",
        ));
    }

    let mut rendered = Vec::with_capacity(args.len());
    for a in args {
        rendered.push(emit_expr(ctx, fn_id, tier, a, env)?);
    }

    let check_arity = |n: usize| -> Result<(), AionDiagnostic> {
        if args.len() != n {
            Err(codegen_diag(
                "E_CODEGEN_SIMD_ARITY",
                fn_id,
                &format!("supply {n} arguments to simd::{op}"),
            ))
        } else {
            Ok(())
        }
    };

    let t = rs_type(elem_type, None);
    let is_fp = matches!(elem_type, Type::F32 | Type::F64);
    let is_half = matches!(elem_type, Type::F16 | Type::Bf16);
    let traps = overflow == Some("trap");

    match op {
        "vsplat" => {
            check_arity(1)?;
            Ok(format!("[({}) as {t}; {lanes}]", rendered[0]))
        }
        "vload" => {
            check_arity(2)?;
            Ok(format!(
                "{{ let __aion_src = &({})[..]; let __aion_off = ({}) as usize; let __aion_end = __aion_off.checked_add({lanes}usize).expect(\"vload index overflow\"); assert!(__aion_end <= __aion_src.len(), \"vload out of bounds\"); core::array::from_fn::<{t}, {lanes}, _>(|__aion_i| __aion_src[__aion_off + __aion_i]) }}",
                rendered[0], rendered[1]
            ))
        }
        "vstore" => {
            check_arity(3)?;
            Ok(format!(
                "{{ let __aion_dst = &mut ({})[..]; let __aion_off = ({}) as usize; let __aion_end = __aion_off.checked_add({lanes}usize).expect(\"vstore index overflow\"); let __aion_val: [{t}; {lanes}] = {}; assert!(__aion_end <= __aion_dst.len(), \"vstore out of bounds\"); __aion_dst[__aion_off..__aion_end].copy_from_slice(&__aion_val); }}",
                rendered[0], rendered[1], rendered[2]
            ))
        }
        "vadd" | "vsub" | "vmul" => {
            check_arity(2)?;
            let lane_expr = if is_fp {
                let sym = match op {
                    "vadd" => "+",
                    "vsub" => "-",
                    _ => "*",
                };
                format!("__aion_a[__aion_i] {sym} __aion_b[__aion_i]")
            } else if is_half {
                return Err(codegen_diag(
                    "UNSUPPORTED_HALF_FLOAT_OP",
                    fn_id,
                    "use_f32_or_f64",
                ));
            } else {
                let base_op = &op[1..];
                if traps {
                    format!("__aion_a[__aion_i].checked_{base_op}(__aion_b[__aion_i]).unwrap()")
                } else {
                    format!("__aion_a[__aion_i].wrapping_{base_op}(__aion_b[__aion_i])")
                }
            };
            Ok(format!(
                "{{ let __aion_a: [{t}; {lanes}] = {}; let __aion_b: [{t}; {lanes}] = {}; core::array::from_fn::<{t}, {lanes}, _>(|__aion_i| {lane_expr}) }}",
                rendered[0], rendered[1]
            ))
        }
        "vfma" => {
            check_arity(3)?;
            if is_half {
                return Err(codegen_diag(
                    "UNSUPPORTED_HALF_FLOAT_OP",
                    fn_id,
                    "use_f32_or_f64",
                ));
            }
            let lane_expr = if is_fp {
                "__aion_a[__aion_i].mul_add(__aion_b[__aion_i], __aion_c[__aion_i])"
            } else if traps {
                "__aion_a[__aion_i].checked_mul(__aion_b[__aion_i]).unwrap().checked_add(__aion_c[__aion_i]).unwrap()"
            } else {
                "__aion_a[__aion_i].wrapping_mul(__aion_b[__aion_i]).wrapping_add(__aion_c[__aion_i])"
            };
            Ok(format!(
                "{{ let __aion_a: [{t}; {lanes}] = {}; let __aion_b: [{t}; {lanes}] = {}; let __aion_c: [{t}; {lanes}] = {}; core::array::from_fn::<{t}, {lanes}, _>(|__aion_i| {lane_expr}) }}",
                rendered[0], rendered[1], rendered[2]
            ))
        }
        "vmin" | "vmax" => {
            check_arity(2)?;
            let method = if op == "vmin" { "min" } else { "max" };
            Ok(format!(
                "{{ let __aion_a: [{t}; {lanes}] = {}; let __aion_b: [{t}; {lanes}] = {}; core::array::from_fn::<{t}, {lanes}, _>(|__aion_i| __aion_a[__aion_i].{method}(__aion_b[__aion_i])) }}",
                rendered[0], rendered[1]
            ))
        }
        "vabs" => {
            check_arity(1)?;
            if is_half {
                return Err(codegen_diag(
                    "UNSUPPORTED_HALF_FLOAT_OP",
                    fn_id,
                    "use_f32_or_f64",
                ));
            }
            let lane_expr = if is_fp {
                "__aion_a[__aion_i].abs()"
            } else if is_signed_int_type(elem_type) {
                if traps {
                    "__aion_a[__aion_i].checked_abs().unwrap()"
                } else {
                    "__aion_a[__aion_i].wrapping_abs()"
                }
            } else {
                "__aion_a[__aion_i]"
            };
            Ok(format!(
                "{{ let __aion_a: [{t}; {lanes}] = {}; core::array::from_fn::<{t}, {lanes}, _>(|__aion_i| {lane_expr}) }}",
                rendered[0]
            ))
        }
        "vsqrt" => {
            check_arity(1)?;
            if !is_fp {
                return Err(codegen_diag(
                    "E_CODEGEN_SIMD_TYPE",
                    fn_id,
                    "vsqrt requires f32 or f64 lane type",
                ));
            }
            Ok(format!(
                "{{ let __aion_a: [{t}; {lanes}] = {}; core::array::from_fn::<{t}, {lanes}, _>(|__aion_i| __aion_a[__aion_i].sqrt()) }}",
                rendered[0]
            ))
        }
        "vreduce_add" => {
            check_arity(1)?;
            if is_half {
                return Err(codegen_diag(
                    "UNSUPPORTED_HALF_FLOAT_OP",
                    fn_id,
                    "use_f32_or_f64",
                ));
            }
            let step = if is_fp {
                "__aion_acc = __aion_acc + __aion_a[__aion_i];"
            } else if traps {
                "__aion_acc = __aion_acc.checked_add(__aion_a[__aion_i]).unwrap();"
            } else {
                "__aion_acc = __aion_acc.wrapping_add(__aion_a[__aion_i]);"
            };
            Ok(format!(
                "{{ let __aion_a: [{t}; {lanes}] = {}; let mut __aion_acc: {t} = __aion_a[0]; for __aion_i in 1usize..{lanes}usize {{ {step} }} __aion_acc }}",
                rendered[0]
            ))
        }
        "vreduce_max" | "vreduce_min" => {
            check_arity(1)?;
            let method = if op == "vreduce_max" { "max" } else { "min" };
            Ok(format!(
                "{{ let __aion_a: [{t}; {lanes}] = {}; let mut __aion_acc: {t} = __aion_a[0]; for __aion_i in 1usize..{lanes}usize {{ __aion_acc = __aion_acc.{method}(__aion_a[__aion_i]); }} __aion_acc }}",
                rendered[0]
            ))
        }
        _ => Err(codegen_diag(
            "E_CODEGEN_UNSUPPORTED_SIMD_OP",
            fn_id,
            &format!("replace unsupported simd op '{op}'"),
        )),
    }
}

fn is_cmp_op(op: &str) -> bool {
    matches!(
        op,
        "eq" | "ne"
            | "lt_s"
            | "lt_u"
            | "le_s"
            | "le_u"
            | "gt_s"
            | "gt_u"
            | "ge_s"
            | "ge_u"
            | "flt"
            | "fle"
            | "fgt"
            | "fge"
    )
}

fn pick_cmp_int_type(declared: &Type, a0: Option<&Type>, a1: Option<&Type>) -> Type {
    if is_int_type(declared) {
        return declared.clone();
    }
    match (a0.filter(|t| is_int_type(t)), a1.filter(|t| is_int_type(t))) {
        (Some(t0), Some(t1)) => {
            if int_bit_width(t0) >= int_bit_width(t1) {
                t0.clone()
            } else {
                t1.clone()
            }
        }
        (Some(t0), None) => t0.clone(),
        (None, Some(t1)) => t1.clone(),
        (None, None) => Type::U64,
    }
}

fn collect_mutated_targets(expr: &Expr, out: &mut BTreeSet<String>) {
    match expr {
        Expr::SetMut {
            target,
            index,
            val,
            body,
            ..
        } => {
            out.insert(target.clone());
            if let Some(i) = index {
                collect_mutated_targets(i, out);
            }
            collect_mutated_targets(val, out);
            collect_mutated_targets(body, out);
        }
        Expr::ArrayLit { elems, .. } => {
            for e in elems {
                collect_mutated_targets(e, out);
            }
        }
        Expr::Call { args, .. } | Expr::ScalarAlu { args, .. } => {
            for a in args {
                collect_mutated_targets(a, out);
            }
        }
        Expr::SimdLaneOp { op, args, .. } => {
            if op == "vstore" {
                if let Some(Expr::Ref(name)) = args.first() {
                    out.insert(name.clone());
                }
            }
            for a in args {
                collect_mutated_targets(a, out);
            }
        }
        Expr::SliceView {
            base,
            offset,
            len,
            is_mut,
            ..
        } => {
            if *is_mut {
                if let Expr::Ref(name) = base.as_ref() {
                    out.insert(name.clone());
                }
            }
            collect_mutated_targets(base, out);
            collect_mutated_targets(offset, out);
            collect_mutated_targets(len, out);
        }
        Expr::If {
            cond,
            then_branch,
            else_branch,
        } => {
            collect_mutated_targets(cond, out);
            collect_mutated_targets(then_branch, out);
            if let Some(e) = else_branch {
                collect_mutated_targets(e, out);
            }
        }
        Expr::Let { val, body, .. } => {
            collect_mutated_targets(val, out);
            collect_mutated_targets(body, out);
        }
        Expr::Return(inner) | Expr::Assert(inner) | Expr::Field { base: inner, .. } => {
            collect_mutated_targets(inner, out);
        }
        Expr::Seq { stmts, tail } => {
            for s in stmts {
                collect_mutated_targets(s, out);
            }
            if let Some(t) = tail {
                collect_mutated_targets(t, out);
            }
        }
        Expr::StructLit { fields, .. } => {
            for (_, e) in fields {
                collect_mutated_targets(e, out);
            }
        }
        Expr::EnumLit { payload, .. } => {
            if let Some(p) = payload {
                collect_mutated_targets(p, out);
            }
        }
        Expr::Match { scrutinee, arms } => {
            collect_mutated_targets(scrutinee, out);
            for a in arms {
                collect_mutated_targets(&a.body, out);
            }
        }
        Expr::IndexGet { base, index, .. } => {
            collect_mutated_targets(base, out);
            collect_mutated_targets(index, out);
        }
        Expr::ForRange {
            start,
            end,
            step,
            body,
            ..
        } => {
            collect_mutated_targets(start, out);
            collect_mutated_targets(end, out);
            if let Some(s) = step {
                collect_mutated_targets(s, out);
            }
            collect_mutated_targets(body, out);
        }
        Expr::While { cond, body, .. } => {
            collect_mutated_targets(cond, out);
            collect_mutated_targets(body, out);
        }
        Expr::Unit
        | Expr::Ref(_)
        | Expr::Lit(_)
        | Expr::ByteLit(_)
        | Expr::Break
        | Expr::Continue
        | Expr::Unreachable => {}
    }
}

fn expr_always_exits(expr: &Expr) -> bool {
    match expr {
        Expr::Return(_) | Expr::Unreachable => true,
        Expr::Let { body, .. } | Expr::SetMut { body, .. } => expr_always_exits(body),
        Expr::Seq { stmts, tail } => {
            stmts.iter().any(expr_always_exits)
                || tail.as_deref().is_some_and(expr_always_exits)
        }
        Expr::If {
            then_branch,
            else_branch: Some(else_br),
            ..
        } => expr_always_exits(then_branch) && expr_always_exits(else_br),
        Expr::Match { arms, .. } => !arms.is_empty() && arms.iter().all(|a| expr_always_exits(&a.body)),
        Expr::ForRange { .. }
        | Expr::While { .. }
        | Expr::Assert(_)
        | Expr::If { else_branch: None, .. }
        | Expr::Break
        | Expr::Continue => false,
        _ => true,
    }
}

fn scalar_lit_type(lit: &ScalarLit) -> Type {
    match lit {
        ScalarLit::U8(_) => Type::U8,
        ScalarLit::U16(_) => Type::U16,
        ScalarLit::U32(_) => Type::U32,
        ScalarLit::U64(_) => Type::U64,
        ScalarLit::I8(_) => Type::I8,
        ScalarLit::I16(_) => Type::I16,
        ScalarLit::I32(_) => Type::I32,
        ScalarLit::I64(_) => Type::I64,
        ScalarLit::F32Bits(_) => Type::F32,
        ScalarLit::F64Bits(_) => Type::F64,
        ScalarLit::Bool(_) => Type::Bool,
    }
}

fn emit_scalar_lit(lit: &ScalarLit) -> String {
    match *lit {
        ScalarLit::U8(v) => format!("{v}u8"),
        ScalarLit::U16(v) => format!("{v}u16"),
        ScalarLit::U32(v) => format!("{v}u32"),
        ScalarLit::U64(v) => format!("{v}u64"),
        ScalarLit::I8(i8::MIN) => "i8::MIN".to_owned(),
        ScalarLit::I8(v) => format!("{v}i8"),
        ScalarLit::I16(i16::MIN) => "i16::MIN".to_owned(),
        ScalarLit::I16(v) => format!("{v}i16"),
        ScalarLit::I32(i32::MIN) => "i32::MIN".to_owned(),
        ScalarLit::I32(v) => format!("{v}i32"),
        ScalarLit::I64(i64::MIN) => "i64::MIN".to_owned(),
        ScalarLit::I64(v) => format!("{v}i64"),
        ScalarLit::F32Bits(bits) => format!("f32::from_bits({bits}u32)"),
        ScalarLit::F64Bits(bits) => format!("f64::from_bits({bits}u64)"),
        ScalarLit::Bool(true) => "true".to_owned(),
        ScalarLit::Bool(false) => "false".to_owned(),
    }
}

fn signed_equiv_rs(ty: &Type) -> &'static str {
    match ty {
        Type::U8 | Type::I8 => "i8",
        Type::U16 | Type::I16 => "i16",
        Type::U32 | Type::I32 => "i32",
        Type::U64 | Type::I64 => "i64",
        _ => "i64",
    }
}

fn unsigned_equiv_rs(ty: &Type) -> &'static str {
    match ty {
        Type::U8 | Type::I8 => "u8",
        Type::U16 | Type::I16 => "u16",
        Type::U32 | Type::I32 => "u32",
        Type::U64 | Type::I64 => "u64",
        _ => "u64",
    }
}

fn is_slice_type(ty: &Type) -> bool {
    matches!(ty, Type::Slice { .. } | Type::SliceMut { .. })
}

fn rs_type(ty: &Type, lt: Option<&str>) -> String {
    let lt_sp = match lt {
        Some(l) => format!("{l} "),
        None => String::new(),
    };
    match ty {
        Type::U8 => "u8".to_owned(),
        Type::U16 => "u16".to_owned(),
        Type::U32 => "u32".to_owned(),
        Type::U64 => "u64".to_owned(),
        Type::I8 => "i8".to_owned(),
        Type::I16 => "i16".to_owned(),
        Type::I32 => "i32".to_owned(),
        Type::I64 => "i64".to_owned(),
        Type::F16 | Type::Bf16 => "u16".to_owned(),
        Type::F32 => "f32".to_owned(),
        Type::F64 => "f64".to_owned(),
        Type::Bool => "bool".to_owned(),
        Type::Unit => "()".to_owned(),
        Type::Named(name) => mangle_type_name(name),
        Type::Array { elem, len } => format!("[{}; {len}]", rs_type(elem, None)),
        Type::Vec { elem, lanes } => format!("[{}; {lanes}]", rs_type(elem, None)),
        Type::Slice { elem } => format!("&{lt_sp}[{}]", rs_type(elem, None)),
        Type::SliceMut { elem } => format!("&{lt_sp}mut [{}]", rs_type(elem, None)),
    }
}

fn mangle_var(name: &str) -> String {
    let mut out = String::with_capacity(name.len() + 4);
    for ch in name.chars() {
        match ch {
            'a'..='z' | 'A'..='Z' | '0'..='9' | '_' => out.push(ch),
            _ => out.push('_'),
        }
    }
    if out.is_empty() || out.as_bytes()[0].is_ascii_digit() {
        out.insert(0, '_');
    }
    if is_rust_keyword(&out) {
        out.push_str("_aion");
    }
    out
}

fn is_rust_keyword(ident: &str) -> bool {
    matches!(
        ident,
        "as" | "async"
            | "await"
            | "break"
            | "const"
            | "continue"
            | "crate"
            | "dyn"
            | "else"
            | "enum"
            | "extern"
            | "false"
            | "fn"
            | "for"
            | "gen"
            | "if"
            | "impl"
            | "in"
            | "let"
            | "loop"
            | "match"
            | "mod"
            | "move"
            | "mut"
            | "pub"
            | "ref"
            | "return"
            | "self"
            | "Self"
            | "static"
            | "struct"
            | "super"
            | "trait"
            | "true"
            | "try"
            | "type"
            | "unsafe"
            | "use"
            | "where"
            | "while"
            | "abstract"
            | "become"
            | "box"
            | "do"
            | "final"
            | "macro"
            | "override"
            | "priv"
            | "typeof"
            | "unsized"
            | "virtual"
            | "yield"
    )
}
