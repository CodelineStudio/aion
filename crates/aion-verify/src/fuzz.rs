// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//! Tier-2 differential / ASan+UBSan fuzz harness generator and runner.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::process::Command;

use aion_ir::{
    AionDiagnostic, EnumDecl, Expr, FnNode, Pattern, ScalarLit, StructDecl, TopNode, Type,
    WHILE_FUEL_CAP,
};

use crate::{
    VerifyConfig, collect_callees, make_diag, mangle_fn_id, mangle_type_name, sanitize_filename,
};

/// Returns `true` when `node` has a fuzzable scalar/slice signature with no `ffi.external` calls.
pub(crate) fn can_fuzz_signature(node: &FnNode, all_nodes: &[TopNode]) -> bool {
    if node.effects.iter().any(|e| e == "ffi.external") {
        return false;
    }
    if !node
        .inputs
        .iter()
        .all(|p| is_fuzzable_scalar(&p.ty) || is_fuzzable_slice(&p.ty))
    {
        return false;
    }
    if !is_fuzzable_ret(&node.output.ty) {
        return false;
    }

    let mut node_map: BTreeMap<&str, &TopNode> = BTreeMap::new();
    for n in all_nodes {
        node_map.insert(n.id(), n);
    }

    let mut visited = BTreeSet::new();
    let mut stack = vec![node.id.clone()];
    while let Some(id) = stack.pop() {
        if !visited.insert(id.clone()) {
            continue;
        }
        let Some(TopNode::Fn(f)) = node_map.get(id.as_str()) else {
            return false;
        };
        if f.effects.iter().any(|e| e == "ffi.external") {
            return false;
        }
        let mut callees = Vec::new();
        collect_callees(&f.body, &mut callees);
        for c in callees {
            match node_map.get(c.as_str()) {
                Some(TopNode::Fn(_)) => stack.push(c),
                _ => return false,
            }
        }
    }
    true
}

fn is_fuzzable_scalar(ty: &Type) -> bool {
    matches!(
        ty,
        Type::U8
            | Type::U16
            | Type::U32
            | Type::U64
            | Type::I8
            | Type::I16
            | Type::I32
            | Type::I64
            | Type::F32
            | Type::F64
            | Type::Bool
    )
}

fn is_fuzzable_slice(ty: &Type) -> bool {
    matches!(
        ty,
        Type::Slice { elem } | Type::SliceMut { elem }
            if matches!(elem.as_ref(), Type::F32 | Type::U32 | Type::U8)
    )
}

fn is_slice_len_param(name: &str, ty: &Type) -> bool {
    matches!(ty, Type::U32 | Type::U64)
        && matches!(name, "n" | "len" | "count" | "size" | "elems" | "num")
}

fn is_fuzzable_ret(ty: &Type) -> bool {
    is_fuzzable_scalar(ty) || *ty == Type::Unit || matches!(ty, Type::Array { elem, .. } if is_fuzzable_scalar(elem))
}

/// Compile and execute a standalone C++23 ASan/UBSan fuzz & differential-oracle harness.
pub fn verify_tier2_fuzz_node(
    node: &FnNode,
    all_nodes: &[TopNode],
    cfg: &VerifyConfig,
) -> Result<(), AionDiagnostic> {
    if !can_fuzz_signature(node, all_nodes) {
        return Ok(());
    }

    fs::create_dir_all(&cfg.work_dir).map_err(|e| {
        make_diag(
            "TIER2_FUZZ_WORKDIR",
            &node.id,
            -1,
            serde_json::json!({ "err": e.to_string() }),
            "ensure_verify_work_dir_writable",
        )
    })?;

    let cpp_src = emit_fuzz_cpp(node, all_nodes, cfg.fuzz_runs).ok_or_else(|| {
        make_diag(
            "TIER2_FUZZ_EMIT_ERROR",
            &node.id,
            -1,
            serde_json::json!({ "reason": "unsupported_construct" }),
            "simplify_node_for_tier2_fuzz",
        )
    })?;

    let sanitized = sanitize_filename(&node.id);
    let cpp_path = cfg.work_dir.join(format!("fuzz_{sanitized}.cpp"));
    let exe_path = cfg.work_dir.join(format!("fuzz_{sanitized}"));

    fs::write(&cpp_path, cpp_src).map_err(|e| {
        make_diag(
            "TIER2_FUZZ_WRITE_ERROR",
            &node.id,
            -1,
            serde_json::json!({ "err": e.to_string() }),
            "ensure_verify_work_dir_writable",
        )
    })?;

    let asan_build = Command::new("clang++")
        .arg("-std=c++23")
        .arg("-O2")
        .arg("-fsanitize=address,undefined")
        .arg("-fno-sanitize-recover=all")
        .arg("-ffp-contract=off")
        .arg(&cpp_path)
        .arg("-o")
        .arg(&exe_path)
        .output();

    let built_ok = match asan_build {
        Ok(out) if out.status.success() => true,
        _ => {
            // Fallback cleanly to UBSan only if sandbox restricts ASan runtime/linking.
            let ubsan_build = Command::new("clang++")
                .arg("-std=c++23")
                .arg("-O2")
                .arg("-fsanitize=undefined")
                .arg("-fno-sanitize-recover=all")
                .arg("-ffp-contract=off")
                .arg(&cpp_path)
                .arg("-o")
                .arg(&exe_path)
                .output()
                .map_err(|e| {
                    make_diag(
                        "TIER2_FUZZ_COMPILER_ERROR",
                        &node.id,
                        -1,
                        serde_json::json!({ "err": e.to_string() }),
                        "install_clangpp_for_tier2_fuzz",
                    )
                })?;
            if !ubsan_build.status.success() {
                let err = String::from_utf8_lossy(&ubsan_build.stderr);
                let short: String = err.chars().take(80).collect();
                return Err(make_diag(
                    "TIER2_FUZZ_FAILURE",
                    &node.id,
                    -1,
                    serde_json::json!({ "stage": "compile", "msg": short }),
                    "fix_tier2_fuzz_compile_error",
                ));
            }
            false
        }
    };

    let run = Command::new(&exe_path)
        .env("ASAN_OPTIONS", "detect_leaks=0")
        .env("UBSAN_OPTIONS", "print_stacktrace=1:halt_on_error=1")
        .output()
        .map_err(|e| {
            make_diag(
                "TIER2_FUZZ_RUN_ERROR",
                &node.id,
                -1,
                serde_json::json!({ "err": e.to_string() }),
                "retry_tier2_fuzz_harness",
            )
        })?;

    if !run.status.success() {
        let stderr = String::from_utf8_lossy(&run.stderr);
        let short: String = stderr.trim().chars().take(80).collect();
        return Err(make_diag(
            "TIER2_FUZZ_FAILURE",
            &node.id,
            -1,
            serde_json::json!({
                "asan": built_ok,
                "code": run.status.code(),
                "msg": short,
            }),
            "fix_contract_or_oracle_mismatch",
        ));
    }

    Ok(())
}

pub(crate) fn emit_fuzz_cpp(node: &FnNode, all_nodes: &[TopNode], fuzz_runs: u32) -> Option<String> {
    let mut out = String::with_capacity(8192);
    out.push_str("// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception\n");
    out.push_str("// Generated by aion-verify (Tier-2 ASan/UBSan + oracle fuzz harness).\n");
    out.push_str("#include <algorithm>\n");
    out.push_str("#include <array>\n");
    out.push_str("#include <bit>\n");
    out.push_str("#include <cfloat>\n");
    out.push_str("#include <climits>\n");
    out.push_str("#include <cmath>\n");
    out.push_str("#include <cstddef>\n");
    out.push_str("#include <cstdint>\n");
    out.push_str("#include <cstdio>\n");
    out.push_str("#include <cstdlib>\n");
    out.push_str("#include <cstring>\n");
    out.push_str("#include <limits>\n");
    out.push_str("#include <type_traits>\n");
    out.push_str("#include <vector>\n\n");

    emit_runtime_types(&mut out);

    let mut enums: BTreeMap<&str, &EnumDecl> = BTreeMap::new();
    for n in all_nodes {
        match n {
            TopNode::Enum(e) => {
                enums.insert(e.id.as_str(), e);
                emit_cpp_enum(&mut out, e)?;
            }
            TopNode::Struct(s) => emit_cpp_struct(&mut out, s)?,
            _ => {}
        }
    }

    // Forward-declare all reachable FnNodes.
    let mut node_map: BTreeMap<&str, &TopNode> = BTreeMap::new();
    for n in all_nodes {
        node_map.insert(n.id(), n);
    }
    let mut reachable = Vec::new();
    let mut visited = BTreeSet::new();
    collect_fuzz_closure(node, &node_map, &mut visited, &mut reachable)?;

    for f in &reachable {
        out.push_str(&format!("{};\n", format_cpp_sig(f, &mangle_fn_id(&f.id))?));
    }
    out.push('\n');

    for f in &reachable {
        emit_cpp_fn(&mut out, f, &mangle_fn_id(&f.id), &f.body, &enums)?;
        out.push('\n');
    }

    if let Some(oracle_expr) = &node.scalar_oracle {
        let oracle_name = format!("aion_oracle_{}", sanitize_filename(&node.id));
        emit_cpp_fn(&mut out, node, &oracle_name, oracle_expr, &enums)?;
        out.push('\n');
    }

    emit_fuzz_helpers(&mut out);
    emit_fuzz_main(&mut out, node, fuzz_runs, &enums)?;
    Some(out)
}

fn collect_fuzz_closure<'a>(
    f: &'a FnNode,
    node_map: &BTreeMap<&'a str, &'a TopNode>,
    visited: &mut BTreeSet<String>,
    out: &mut Vec<&'a FnNode>,
) -> Option<()> {
    if !visited.insert(f.id.clone()) {
        return Some(());
    }
    let mut callees = Vec::new();
    collect_callees(&f.body, &mut callees);
    for c in callees {
        if let Some(TopNode::Fn(callee)) = node_map.get(c.as_str()) {
            collect_fuzz_closure(callee, node_map, visited, out)?;
        } else {
            return None;
        }
    }
    out.push(f);
    Some(())
}

fn emit_cpp_enum(out: &mut String, e: &EnumDecl) -> Option<()> {
    let name = mangle_type_name(&e.id);
    let tag_ty = cpp_type(&e.tag_type)?;
    out.push_str(&format!("struct {name} {{\n    {tag_ty} tag{{}};\n"));
    for v in &e.variants {
        if let Some(p_ty) = &v.payload {
            out.push_str(&format!("    {} payload_{}{{}};\n", cpp_type(p_ty)?, mangle_var(&v.name)));
        }
    }
    out.push_str("};\n\n");
    Some(())
}

fn emit_cpp_struct(out: &mut String, s: &StructDecl) -> Option<()> {
    let name = mangle_type_name(&s.id);
    out.push_str(&format!("struct {name} {{\n"));
    for f in &s.fields {
        out.push_str(&format!("    {} {}{{}};\n", cpp_type(&f.ty)?, mangle_var(&f.name)));
    }
    out.push_str("};\n\n");
    Some(())
}

fn format_cpp_sig(f: &FnNode, name: &str) -> Option<String> {
    let ret = cpp_type(&f.output.ty)?;
    let mut params = Vec::with_capacity(f.inputs.len());
    for p in &f.inputs {
        params.push(format!("[[maybe_unused]] {} {}", cpp_type(&p.ty)?, mangle_var(&p.name)));
    }
    Some(format!("inline {ret} {name}({})", params.join(", ")))
}

fn emit_cpp_fn(
    out: &mut String,
    f: &FnNode,
    name: &str,
    body: &Expr,
    enums: &BTreeMap<&str, &EnumDecl>,
) -> Option<()> {
    let sig = format_cpp_sig(f, name)?;
    let is_unit = f.output.ty == Type::Unit;
    out.push_str(&format!("{sig} {{\n"));
    if !is_unit {
        out.push_str(&format!("    {} __aion_ret{{}};\n", cpp_type(&f.output.ty)?));
    }
    out.push_str(&format!("    std::uint32_t __fuel = UINT32_C({WHILE_FUEL_CAP});\n"));
    out.push_str("    bool __returning = false;\n");
    out.push_str("    (void)__fuel; (void)__returning;\n");
    out.push_str("    do {\n");
    emit_cpp_stmt(out, body, !is_unit, true, 2, enums)?;
    out.push_str("    } while (false);\n");
    if !is_unit {
        out.push_str("    return __aion_ret;\n");
    }
    out.push_str("}\n");
    Some(())
}

fn emit_cpp_stmt(
    out: &mut String,
    expr: &Expr,
    has_ret: bool,
    is_tail: bool,
    indent: usize,
    enums: &BTreeMap<&str, &EnumDecl>,
) -> Option<()> {
    let pad = "    ".repeat(indent);
    match expr {
        Expr::Unit => Some(()),
        Expr::Let {
            name,
            is_mut,
            ty,
            val,
            body,
        } => {
            let ct = cpp_type(ty)?;
            let mut_kw = if *is_mut { "" } else { "const " };
            let vname = mangle_var(name);
            let val_cpp = emit_cpp_expr(val, enums, "", "")?;
            out.push_str(&format!("{pad}[[maybe_unused]] {mut_kw}{ct} {vname} = {val_cpp};\n"));
            if !matches!(body.as_ref(), Expr::Unit) {
                emit_cpp_stmt(out, body, has_ret, is_tail, indent, enums)?;
            }
            Some(())
        }
        Expr::SetMut {
            target,
            field,
            index,
            val,
            body,
        } => {
            let mut lhs = mangle_var(target);
            if let Some(f) = field {
                lhs.push('.');
                lhs.push_str(&mangle_var(f));
            }
            if let Some(idx) = index {
                let idx_cpp = emit_cpp_expr(idx, enums, "", "")?;
                lhs.push_str(&format!("[static_cast<std::size_t>({idx_cpp})]"));
            }
            let val_cpp = emit_cpp_expr(val, enums, "", "")?;
            out.push_str(&format!("{pad}{lhs} = {val_cpp};\n"));
            if !matches!(body.as_ref(), Expr::Unit) {
                emit_cpp_stmt(out, body, has_ret, is_tail, indent, enums)?;
            }
            Some(())
        }
        Expr::Return(inner) => {
            if has_ret {
                let inner_cpp = emit_cpp_expr(inner, enums, "", "")?;
                out.push_str(&format!("{pad}__aion_ret = {inner_cpp};\n"));
            } else if !matches!(inner.as_ref(), Expr::Unit) {
                let inner_cpp = emit_cpp_expr(inner, enums, "", "")?;
                out.push_str(&format!("{pad}static_cast<void>({inner_cpp});\n"));
            }
            out.push_str(&format!("{pad}__returning = true;\n"));
            out.push_str(&format!("{pad}break;\n"));
            Some(())
        }
        Expr::Break => {
            out.push_str(&format!("{pad}break;\n"));
            Some(())
        }
        Expr::Continue => {
            out.push_str(&format!("{pad}continue;\n"));
            Some(())
        }
        Expr::Assert(inner) => {
            let inner_cpp = emit_cpp_expr(inner, enums, "", "")?;
            out.push_str(&format!("{pad}if (!({inner_cpp})) {{ std::fprintf(stderr, \"assert failed\\n\"); std::exit(2); }}\n"));
            Some(())
        }
        Expr::Unreachable => {
            out.push_str(&format!("{pad}std::fprintf(stderr, \"unreachable hit\\n\"); std::exit(3);\n"));
            Some(())
        }
        Expr::If {
            cond,
            then_branch,
            else_branch,
        } => {
            let cond_cpp = emit_cpp_expr(cond, enums, "", "")?;
            out.push_str(&format!("{pad}if ({cond_cpp}) {{\n"));
            emit_cpp_stmt(out, then_branch, has_ret, is_tail, indent + 1, enums)?;
            if let Some(eb) = else_branch {
                out.push_str(&format!("{pad}}} else {{\n"));
                emit_cpp_stmt(out, eb, has_ret, is_tail, indent + 1, enums)?;
            }
            out.push_str(&format!("{pad}}}\n"));
            Some(())
        }
        Expr::Match { scrutinee, arms } => {
            let scrut_cpp = emit_cpp_expr(scrutinee, enums, "", "")?;
            out.push_str(&format!("{pad}{{\n"));
            out.push_str(&format!("{pad}    const auto __scrut = ({scrut_cpp});\n"));
            for (i, arm) in arms.iter().enumerate() {
                let cond_cpp = emit_cpp_pat_cond(&arm.pat, "__scrut", enums)?;
                let kw = if i == 0 { "if" } else { "else if" };
                out.push_str(&format!("{pad}    {kw} ({cond_cpp}) {{\n"));
                emit_cpp_pat_binds(out, &arm.pat, "__scrut", enums, indent + 2)?;
                emit_cpp_stmt(out, &arm.body, has_ret, is_tail, indent + 2, enums)?;
                out.push_str(&format!("{pad}    }}\n"));
            }
            out.push_str(&format!("{pad}}}\n"));
            Some(())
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
            let ct = cpp_type(ty)?;
            let vname = mangle_var(var);
            let start_cpp = emit_cpp_expr(start, enums, "", "")?;
            let end_cpp = emit_cpp_expr(end, enums, "", "")?;
            let step_cpp = match step {
                Some(s) => emit_cpp_expr(s, enums, "", "")?,
                None => format!("static_cast<{ct}>(1)"),
            };
            out.push_str(&format!(
                "{pad}for ({ct} {vname} = {start_cpp}; {vname} < {end_cpp}; {vname} = static_cast<{ct}>({vname} + ({step_cpp}))) {{\n"
            ));
            emit_cpp_stmt(out, body, has_ret, false, indent + 1, enums)?;
            out.push_str(&format!("{pad}    if (__returning) break;\n"));
            out.push_str(&format!("{pad}}}\n"));
            out.push_str(&format!("{pad}if (__returning) break;\n"));
            Some(())
        }
        Expr::While { cond, body, .. } => {
            let cond_cpp = emit_cpp_expr(cond, enums, "", "")?;
            out.push_str(&format!("{pad}while ({cond_cpp}) {{\n"));
            out.push_str(&format!(
                "{pad}    if (__fuel == 0u) {{ std::fprintf(stderr, \"fuel exhausted\\n\"); std::exit(4); }}\n"
            ));
            out.push_str(&format!("{pad}    --__fuel;\n"));
            emit_cpp_stmt(out, body, has_ret, false, indent + 1, enums)?;
            out.push_str(&format!("{pad}    if (__returning) break;\n"));
            out.push_str(&format!("{pad}}}\n"));
            out.push_str(&format!("{pad}if (__returning) break;\n"));
            Some(())
        }
        Expr::Seq { stmts, tail } => {
            for s in stmts {
                emit_cpp_stmt(out, s, has_ret, false, indent, enums)?;
            }
            if let Some(t) = tail {
                emit_cpp_stmt(out, t, has_ret, is_tail, indent, enums)?;
            }
            Some(())
        }
        other => {
            let val_cpp = emit_cpp_expr(other, enums, "", "")?;
            if is_tail && has_ret {
                out.push_str(&format!("{pad}__aion_ret = {val_cpp};\n"));
                out.push_str(&format!("{pad}__returning = true;\n"));
                out.push_str(&format!("{pad}break;\n"));
            } else {
                out.push_str(&format!("{pad}static_cast<void>({val_cpp});\n"));
            }
            Some(())
        }
    }
}

fn emit_cpp_expr(
    expr: &Expr,
    enums: &BTreeMap<&str, &EnumDecl>,
    override_name: &str,
    override_expr: &str,
) -> Option<String> {
    match expr {
        Expr::Unit => Some("void()".to_owned()),
        Expr::Ref(name) => {
            if !override_name.is_empty() && name == override_name {
                Some(override_expr.to_owned())
            } else {
                Some(mangle_var(name))
            }
        }
        Expr::Lit(lit) => Some(emit_cpp_lit(lit)),
        Expr::ByteLit(bytes) => {
            let items = bytes
                .iter()
                .map(|b| b.to_string())
                .collect::<Vec<_>>()
                .join(", ");
            Some(format!("std::array<std::uint8_t, {}>{{{items}}}", bytes.len()))
        }
        Expr::ArrayLit { elem, len, elems } => {
            let mut items = Vec::with_capacity(elems.len());
            for e in elems {
                items.push(emit_cpp_expr(e, enums, override_name, override_expr)?);
            }
            Some(format!("std::array<{}, {len}>{{{}}}", cpp_type(elem)?, items.join(", ")))
        }
        Expr::Call { callee, args, .. } => {
            let mut items = Vec::with_capacity(args.len());
            for a in args {
                items.push(emit_cpp_expr(a, enums, override_name, override_expr)?);
            }
            Some(format!("{}({})", mangle_fn_id(callee), items.join(", ")))
        }
        Expr::ScalarAlu {
            op,
            ty,
            args,
            overflow,
            ..
        } => {
            let mut items = Vec::with_capacity(args.len());
            for a in args {
                items.push(emit_cpp_expr(a, enums, override_name, override_expr)?);
            }
            emit_cpp_alu(op, ty, &items, overflow.as_deref())
        }
        Expr::SliceView {
            base,
            offset,
            len,
            is_mut,
            ..
        } => {
            let b = emit_cpp_expr(base, enums, override_name, override_expr)?;
            let o = emit_cpp_expr(offset, enums, override_name, override_expr)?;
            let l = emit_cpp_expr(len, enums, override_name, override_expr)?;
            let helper = if *is_mut {
                "aion_make_slice_mut"
            } else {
                "aion_make_slice"
            };
            Some(format!(
                "{helper}({b}, static_cast<std::size_t>({o}), static_cast<std::size_t>({l}))"
            ))
        }
        Expr::SimdLaneOp {
            op,
            elem_type,
            lanes,
            args,
            overflow,
            ..
        } => {
            let ct = cpp_type(elem_type)?;
            let mut items = Vec::with_capacity(args.len());
            for a in args {
                items.push(emit_cpp_expr(a, enums, override_name, override_expr)?);
            }
            let wrap = overflow.as_deref() == Some("wrap");
            match op.as_str() {
                "vsplat" | "vabs" | "vsqrt" | "vreduce_max" | "vreduce_min"
                    if items.len() == 1 =>
                {
                    Some(format!("aion_{op}<{ct}, {lanes}>({})", items[0]))
                }
                "vreduce_add" if items.len() == 1 => Some(format!(
                    "aion_vreduce_add<{ct}, {lanes}, {wrap}>({})",
                    items[0]
                )),
                "vload" if items.len() == 2 => Some(format!(
                    "aion_vload<{ct}, {lanes}>({}, static_cast<std::size_t>({}))",
                    items[0], items[1]
                )),
                "vstore" if items.len() == 3 => Some(format!(
                    "aion_vstore<{ct}, {lanes}>({}, static_cast<std::size_t>({}), {})",
                    items[0], items[1], items[2]
                )),
                "vadd" | "vsub" | "vmul" if items.len() == 2 => Some(format!(
                    "aion_{op}<{ct}, {lanes}, {wrap}>({}, {})",
                    items[0], items[1]
                )),
                "vmin" | "vmax" if items.len() == 2 => Some(format!(
                    "aion_{op}<{ct}, {lanes}>({}, {})",
                    items[0], items[1]
                )),
                "vfma" if items.len() == 3 => Some(format!(
                    "aion_vfma<{ct}, {lanes}, {wrap}>({}, {}, {})",
                    items[0], items[1], items[2]
                )),
                _ => None,
            }
        }
        Expr::If {
            cond,
            then_branch,
            else_branch,
        } => {
            let c = emit_cpp_expr(cond, enums, override_name, override_expr)?;
            let t = emit_cpp_expr(then_branch, enums, override_name, override_expr)?;
            let e = emit_cpp_expr(else_branch.as_deref()?, enums, override_name, override_expr)?;
            Some(format!("(({c}) ? ({t}) : ({e}))"))
        }
        Expr::Let {
            name,
            is_mut,
            ty,
            val,
            body,
        } => {
            let mut_kw = if *is_mut { "" } else { "const " };
            let ct = cpp_type(ty)?;
            let vname = mangle_var(name);
            let v = emit_cpp_expr(val, enums, override_name, override_expr)?;
            let b = emit_cpp_expr(body, enums, override_name, override_expr)?;
            Some(format!("([&]() {{ [[maybe_unused]] {mut_kw}{ct} {vname} = {v}; return {b}; }}())"))
        }
        Expr::StructLit { struct_id, fields } => {
            let mut parts = Vec::with_capacity(fields.len());
            for (name, val) in fields {
                let v = emit_cpp_expr(val, enums, override_name, override_expr)?;
                parts.push(format!(".{} = {v}", mangle_var(name)));
            }
            Some(format!("{}{{{}}}", mangle_type_name(struct_id), parts.join(", ")))
        }
        Expr::Field { base, name } => {
            let b = emit_cpp_expr(base, enums, override_name, override_expr)?;
            Some(format!("({b}).{}", mangle_var(name)))
        }
        Expr::EnumLit {
            enum_id,
            variant,
            payload,
        } => {
            let decl = enums.get(enum_id.as_str())?;
            let var = decl.variants.iter().find(|v| v.name == *variant)?;
            let mut init = format!(".tag = {}", var.tag);
            if let Some(p) = payload {
                let pv = emit_cpp_expr(p, enums, override_name, override_expr)?;
                init.push_str(&format!(", .payload_{} = {pv}", mangle_var(variant)));
            }
            Some(format!("{}{{{init}}}", mangle_type_name(enum_id)))
        }
        Expr::IndexGet { base, index, .. } => {
            let b = emit_cpp_expr(base, enums, override_name, override_expr)?;
            let i = emit_cpp_expr(index, enums, override_name, override_expr)?;
            Some(format!("({b})[static_cast<std::size_t>({i})]"))
        }
        Expr::Seq { stmts, tail } => {
            let mut buf = String::new();
            for s in stmts {
                emit_cpp_stmt(&mut buf, s, false, false, 0, enums)?;
            }
            let t = emit_cpp_expr(tail.as_deref()?, enums, override_name, override_expr)?;
            let compact = buf.lines().collect::<Vec<_>>().join(" ");
            Some(format!("([&]() {{ {compact} return {t}; }}())"))
        }
        Expr::Match { scrutinee, arms } => {
            let s = emit_cpp_expr(scrutinee, enums, override_name, override_expr)?;
            let mut buf = format!("([&]() {{ const auto __scrut = ({s}); ");
            for (i, arm) in arms.iter().enumerate() {
                let cond = emit_cpp_pat_cond(&arm.pat, "__scrut", enums)?;
                let mut binds = String::new();
                emit_cpp_pat_binds(&mut binds, &arm.pat, "__scrut", enums, 0)?;
                let b = emit_cpp_expr(&arm.body, enums, override_name, override_expr)?;
                let kw = if i == 0 { "if" } else { "else if" };
                buf.push_str(&format!("{kw} ({cond}) {{ {} return {b}; }} ", binds.trim()));
            }
            buf.push_str("std::exit(5); }())");
            Some(buf)
        }
        Expr::SetMut { .. }
        | Expr::ForRange { .. }
        | Expr::While { .. }
        | Expr::Return(_)
        | Expr::Break
        | Expr::Continue
        | Expr::Assert(_)
        | Expr::Unreachable => None,
    }
}

fn emit_cpp_pat_cond(
    pat: &Pattern,
    scrut: &str,
    enums: &BTreeMap<&str, &EnumDecl>,
) -> Option<String> {
    match pat {
        Pattern::Wild | Pattern::Bind(_) => Some("true".to_owned()),
        Pattern::Lit(lit) => Some(format!("({scrut} == {})", emit_cpp_lit(lit))),
        Pattern::Enum {
            enum_id, variant, ..
        } => {
            let decl = enums.get(enum_id.as_str())?;
            let var = decl.variants.iter().find(|v| v.name == *variant)?;
            Some(format!("({scrut}.tag == {})", var.tag))
        }
    }
}

fn emit_cpp_pat_binds(
    out: &mut String,
    pat: &Pattern,
    scrut: &str,
    enums: &BTreeMap<&str, &EnumDecl>,
    indent: usize,
) -> Option<()> {
    let pad = "    ".repeat(indent);
    match pat {
        Pattern::Wild | Pattern::Lit(_) => Some(()),
        Pattern::Bind(name) => {
            out.push_str(&format!("{pad}const auto {} = {scrut};\n", mangle_var(name)));
            Some(())
        }
        Pattern::Enum {
            enum_id,
            variant,
            payload,
        } => {
            if let Some(inner) = payload {
                let decl = enums.get(enum_id.as_str())?;
                let var = decl.variants.iter().find(|v| v.name == *variant)?;
                let _ = var;
                let access = format!("{scrut}.payload_{}", mangle_var(variant));
                emit_cpp_pat_binds(out, inner, &access, enums, indent)?;
            }
            Some(())
        }
    }
}

fn emit_cpp_alu(op: &str, ty: &Type, a: &[String], overflow: Option<&str>) -> Option<String> {
    let ct = cpp_type(ty)?;
    match op {
        "add" | "sub" | "mul" if a.len() == 2 => {
            let sym = match op {
                "add" => "+",
                "sub" => "-",
                _ => "*",
            };
            if overflow == Some("wrap") && is_int_type(ty) {
                let ut = unsigned_arith_type(ty);
                Some(format!(
                    "static_cast<{ct}>(static_cast<{ut}>({}) {sym} static_cast<{ut}>({}))",
                    a[0], a[1]
                ))
            } else {
                Some(format!("static_cast<{ct}>(({}) {sym} ({}))", a[0], a[1]))
            }
        }
        "div" | "div_u" | "div_s" if a.len() == 2 => {
            Some(format!("static_cast<{ct}>(({}) / ({}))", a[0], a[1]))
        }
        "rem" | "mod" | "rem_u" | "rem_s" if a.len() == 2 => {
            Some(format!("static_cast<{ct}>(({}) % ({}))", a[0], a[1]))
        }
        "neg" if a.len() == 1 => {
            if overflow == Some("wrap") && is_int_type(ty) {
                let ut = unsigned_arith_type(ty);
                Some(format!("static_cast<{ct}>(static_cast<{ut}>(0) - static_cast<{ut}>({}))", a[0]))
            } else {
                Some(format!("static_cast<{ct}>(-({}))", a[0]))
            }
        }
        "fma" if a.len() == 3 => Some(format!(
            "static_cast<{ct}>(std::fma(static_cast<{ct}>({}), static_cast<{ct}>({}), static_cast<{ct}>({})))",
            a[0], a[1], a[2]
        )),
        "abs" if a.len() == 1 => Some(format!("std::abs({})", a[0])),
        "sqrt" if a.len() == 1 => Some(format!("std::sqrt({})", a[0])),
        "floor" if a.len() == 1 => Some(format!("std::floor({})", a[0])),
        "ceil" if a.len() == 1 => Some(format!("std::ceil({})", a[0])),
        "round" if a.len() == 1 => Some(format!("std::round({})", a[0])),
        "trunc" if a.len() == 1 => Some(format!("std::trunc({})", a[0])),
        "min" | "fmin" if a.len() == 2 => Some(format!("std::fmin({}, {})", a[0], a[1])),
        "max" | "fmax" if a.len() == 2 => Some(format!("std::fmax({}, {})", a[0], a[1])),
        "flt" | "lt" | "lt_s" | "lt_u" if a.len() == 2 => {
            Some(format!("(({}) < ({}))", a[0], a[1]))
        }
        "fle" | "le" | "le_s" | "le_u" if a.len() == 2 => {
            Some(format!("(({}) <= ({}))", a[0], a[1]))
        }
        "fgt" | "gt" | "gt_s" | "gt_u" if a.len() == 2 => {
            Some(format!("(({}) > ({}))", a[0], a[1]))
        }
        "fge" | "ge" | "ge_s" | "ge_u" if a.len() == 2 => {
            Some(format!("(({}) >= ({}))", a[0], a[1]))
        }
        "eq" | "feq" if a.len() == 2 => Some(format!("(({}) == ({}))", a[0], a[1])),
        "ne" | "fne" if a.len() == 2 => Some(format!("(({}) != ({}))", a[0], a[1])),
        "and" | "bit_and" if a.len() == 2 => {
            if *ty == Type::Bool {
                Some(format!("(({}) && ({}))", a[0], a[1]))
            } else {
                Some(format!("static_cast<{ct}>(({}) & ({}))", a[0], a[1]))
            }
        }
        "or" | "bit_or" if a.len() == 2 => {
            if *ty == Type::Bool {
                Some(format!("(({}) || ({}))", a[0], a[1]))
            } else {
                Some(format!("static_cast<{ct}>(({}) | ({}))", a[0], a[1]))
            }
        }
        "xor" | "bit_xor" if a.len() == 2 => {
            if *ty == Type::Bool {
                Some(format!("(({}) != ({}))", a[0], a[1]))
            } else {
                Some(format!("static_cast<{ct}>(({}) ^ ({}))", a[0], a[1]))
            }
        }
        "not" | "bit_not" if a.len() == 1 => {
            if *ty == Type::Bool {
                Some(format!("(!({}))", a[0]))
            } else {
                Some(format!("static_cast<{ct}>(~({}))", a[0]))
            }
        }
        "shl" if a.len() == 2 => {
            let ut = unsigned_arith_type(ty);
            let bits = match ty {
                Type::U8 | Type::I8 => 8u32,
                Type::U16 | Type::I16 => 16u32,
                Type::U32 | Type::I32 => 32u32,
                Type::U64 | Type::I64 => 64u32,
                _ => return None,
            };
            if overflow == Some("wrap") {
                Some(format!(
                    "static_cast<{ct}>(static_cast<{ut}>({}) << (static_cast<std::uint64_t>({}) & {}ULL))",
                    a[0], a[1], bits - 1
                ))
            } else {
                Some(format!(
                    "([&]() -> {ct} {{ const auto __sh = static_cast<std::uint64_t>({}); if (__sh >= {bits}ULL) std::abort(); return static_cast<{ct}>(static_cast<{ut}>({}) << __sh); }}())",
                    a[1], a[0]
                ))
            }
        }
        "shr_u" if a.len() == 2 => {
            let ut = unsigned_arith_type(ty);
            let bits = match ty {
                Type::U8 | Type::I8 => 8u32,
                Type::U16 | Type::I16 => 16u32,
                Type::U32 | Type::I32 => 32u32,
                Type::U64 | Type::I64 => 64u32,
                _ => return None,
            };
            if overflow == Some("wrap") {
                Some(format!(
                    "static_cast<{ct}>(static_cast<{ut}>({}) >> (static_cast<std::uint64_t>({}) & {}ULL))",
                    a[0], a[1], bits - 1
                ))
            } else {
                Some(format!(
                    "([&]() -> {ct} {{ const auto __sh = static_cast<std::uint64_t>({}); if (__sh >= {bits}ULL) std::abort(); return static_cast<{ct}>(static_cast<{ut}>({}) >> __sh); }}())",
                    a[1], a[0]
                ))
            }
        }
        "shr_s" if a.len() == 2 => {
            let bits = match ty {
                Type::U8 | Type::I8 => 8u32,
                Type::U16 | Type::I16 => 16u32,
                Type::U32 | Type::I32 => 32u32,
                Type::U64 | Type::I64 => 64u32,
                _ => return None,
            };
            let st = match bits {
                8 => "std::int8_t",
                16 => "std::int16_t",
                32 => "std::int32_t",
                _ => "std::int64_t",
            };
            if overflow == Some("wrap") {
                Some(format!(
                    "static_cast<{ct}>(static_cast<{st}>({}) >> (static_cast<std::uint64_t>({}) & {}ULL))",
                    a[0], a[1], bits - 1
                ))
            } else {
                Some(format!(
                    "([&]() -> {ct} {{ const auto __sh = static_cast<std::uint64_t>({}); if (__sh >= {bits}ULL) std::abort(); return static_cast<{ct}>(static_cast<{st}>({}) >> __sh); }}())",
                    a[1], a[0]
                ))
            }
        }
        "cast" if a.len() == 1 => Some(format!("static_cast<{ct}>({})", a[0])),
        _ => None,
    }
}

fn emit_runtime_types(out: &mut String) {
    out.push_str(
        "template <typename T>\n\
struct AionSlice {\n\
    const T* ptr = nullptr;\n\
    std::uint64_t len = 0;\n\
    const T& operator[](std::size_t i) const { return ptr[i]; }\n\
};\n\n\
template <typename T>\n\
struct AionSliceMut {\n\
    T* ptr = nullptr;\n\
    std::uint64_t len = 0;\n\
    T& operator[](std::size_t i) const { return ptr[i]; }\n\
};\n\n\
template <typename T, std::size_t N>\n\
inline AionSlice<T> aion_make_slice(const std::array<T, N>& a, std::size_t off, std::size_t len) {\n\
    return AionSlice<T>{a.data() + off, len};\n\
}\n\
template <typename T, std::size_t N>\n\
inline AionSliceMut<T> aion_make_slice_mut(std::array<T, N>& a, std::size_t off, std::size_t len) {\n\
    return AionSliceMut<T>{a.data() + off, len};\n\
}\n\
template <typename T>\n\
inline AionSlice<T> aion_make_slice(AionSlice<T> s, std::size_t off, std::size_t len) {\n\
    return AionSlice<T>{s.ptr + off, len};\n\
}\n\
template <typename T>\n\
inline AionSlice<T> aion_make_slice(AionSliceMut<T> s, std::size_t off, std::size_t len) {\n\
    return AionSlice<T>{s.ptr + off, len};\n\
}\n\
template <typename T>\n\
inline AionSliceMut<T> aion_make_slice_mut(AionSliceMut<T> s, std::size_t off, std::size_t len) {\n\
    return AionSliceMut<T>{s.ptr + off, len};\n\
}\n\n\
template <typename T, std::size_t L>\n\
struct AionVec {\n\
    std::array<T, L> data{};\n\
    T& operator[](std::size_t i) { return data[i]; }\n\
    const T& operator[](std::size_t i) const { return data[i]; }\n\
};\n\n\
template <typename T, std::size_t L>\n\
inline AionVec<T, L> aion_vsplat(T x) {\n\
    AionVec<T, L> r{};\n\
    for (std::size_t i = 0; i < L; ++i) r.data[i] = x;\n\
    return r;\n\
}\n\
template <typename T, std::size_t L>\n\
inline AionVec<T, L> aion_vload(AionSlice<T> s, std::size_t idx) {\n\
    if (s.ptr == nullptr || idx > s.len || L > s.len - idx) { std::fprintf(stderr, \"simd bounds violation\\n\"); std::abort(); }\n\
    AionVec<T, L> r{};\n\
    for (std::size_t i = 0; i < L; ++i) r.data[i] = s.ptr[idx + i];\n\
    return r;\n\
}\n\
template <typename T, std::size_t L>\n\
inline AionVec<T, L> aion_vload(AionSliceMut<T> s, std::size_t idx) {\n\
    if (s.ptr == nullptr || idx > s.len || L > s.len - idx) { std::fprintf(stderr, \"simd bounds violation\\n\"); std::abort(); }\n\
    AionVec<T, L> r{};\n\
    for (std::size_t i = 0; i < L; ++i) r.data[i] = s.ptr[idx + i];\n\
    return r;\n\
}\n\
template <typename T, std::size_t L, std::size_t N>\n\
inline AionVec<T, L> aion_vload(const std::array<T, N>& a, std::size_t idx) {\n\
    if (idx > N || L > N - idx) { std::fprintf(stderr, \"simd bounds violation\\n\"); std::abort(); }\n\
    AionVec<T, L> r{};\n\
    for (std::size_t i = 0; i < L; ++i) r.data[i] = a[idx + i];\n\
    return r;\n\
}\n\
template <typename T, std::size_t L>\n\
inline void aion_vstore(AionSliceMut<T> s, std::size_t idx, const AionVec<T, L>& v) {\n\
    if (s.ptr == nullptr || idx > s.len || L > s.len - idx) { std::fprintf(stderr, \"simd bounds violation\\n\"); std::abort(); }\n\
    for (std::size_t i = 0; i < L; ++i) s.ptr[idx + i] = v.data[i];\n\
}\n\
template <typename T, std::size_t L, std::size_t N>\n\
inline void aion_vstore(std::array<T, N>& a, std::size_t idx, const AionVec<T, L>& v) {\n\
    if (idx > N || L > N - idx) { std::fprintf(stderr, \"simd bounds violation\\n\"); std::abort(); }\n\
    for (std::size_t i = 0; i < L; ++i) a[idx + i] = v.data[i];\n\
}\n\
template <typename T, std::size_t L, bool Wrap = false>\n\
inline AionVec<T, L> aion_vadd(const AionVec<T, L>& a, const AionVec<T, L>& b) {\n\
    AionVec<T, L> r{};\n\
    for (std::size_t i = 0; i < L; ++i) {\n\
        if constexpr (Wrap && std::is_integral_v<T> && !std::is_same_v<T, bool>) {\n\
            using U = std::make_unsigned_t<T>;\n\
            r.data[i] = static_cast<T>(static_cast<U>(static_cast<U>(a.data[i]) + static_cast<U>(b.data[i])));\n\
        } else {\n\
            r.data[i] = static_cast<T>(a.data[i] + b.data[i]);\n\
        }\n\
    }\n\
    return r;\n\
}\n\
template <typename T, std::size_t L, bool Wrap = false>\n\
inline AionVec<T, L> aion_vsub(const AionVec<T, L>& a, const AionVec<T, L>& b) {\n\
    AionVec<T, L> r{};\n\
    for (std::size_t i = 0; i < L; ++i) {\n\
        if constexpr (Wrap && std::is_integral_v<T> && !std::is_same_v<T, bool>) {\n\
            using U = std::make_unsigned_t<T>;\n\
            r.data[i] = static_cast<T>(static_cast<U>(static_cast<U>(a.data[i]) - static_cast<U>(b.data[i])));\n\
        } else {\n\
            r.data[i] = static_cast<T>(a.data[i] - b.data[i]);\n\
        }\n\
    }\n\
    return r;\n\
}\n\
template <typename T, std::size_t L, bool Wrap = false>\n\
inline AionVec<T, L> aion_vmul(const AionVec<T, L>& a, const AionVec<T, L>& b) {\n\
    AionVec<T, L> r{};\n\
    for (std::size_t i = 0; i < L; ++i) {\n\
        if constexpr (Wrap && std::is_integral_v<T> && !std::is_same_v<T, bool>) {\n\
            using U = std::make_unsigned_t<T>;\n\
            r.data[i] = static_cast<T>(static_cast<U>(static_cast<U>(a.data[i]) * static_cast<U>(b.data[i])));\n\
        } else {\n\
            r.data[i] = static_cast<T>(a.data[i] * b.data[i]);\n\
        }\n\
    }\n\
    return r;\n\
}\n\
template <typename T, std::size_t L, bool Wrap = false>\n\
inline AionVec<T, L> aion_vfma(const AionVec<T, L>& a, const AionVec<T, L>& b, const AionVec<T, L>& c) {\n\
    AionVec<T, L> r{};\n\
    for (std::size_t i = 0; i < L; ++i) {\n\
        if constexpr (std::is_floating_point_v<T>) {\n\
            r.data[i] = static_cast<T>(std::fma(a.data[i], b.data[i], c.data[i]));\n\
        } else if constexpr (Wrap && std::is_integral_v<T> && !std::is_same_v<T, bool>) {\n\
            using U = std::make_unsigned_t<T>;\n\
            r.data[i] = static_cast<T>(static_cast<U>(static_cast<U>(a.data[i]) * static_cast<U>(b.data[i]) + static_cast<U>(c.data[i])));\n\
        } else {\n\
            r.data[i] = static_cast<T>(a.data[i] * b.data[i] + c.data[i]);\n\
        }\n\
    }\n\
    return r;\n\
}\n\
template <typename T, std::size_t L>\n\
inline AionVec<T, L> aion_vmin(const AionVec<T, L>& a, const AionVec<T, L>& b) {\n\
    AionVec<T, L> r{};\n\
    for (std::size_t i = 0; i < L; ++i) {\n\
        if constexpr (std::is_floating_point_v<T>) {\n\
            r.data[i] = std::fmin(a.data[i], b.data[i]);\n\
        } else {\n\
            r.data[i] = a.data[i] < b.data[i] ? a.data[i] : b.data[i];\n\
        }\n\
    }\n\
    return r;\n\
}\n\
template <typename T, std::size_t L>\n\
inline AionVec<T, L> aion_vmax(const AionVec<T, L>& a, const AionVec<T, L>& b) {\n\
    AionVec<T, L> r{};\n\
    for (std::size_t i = 0; i < L; ++i) {\n\
        if constexpr (std::is_floating_point_v<T>) {\n\
            r.data[i] = std::fmax(a.data[i], b.data[i]);\n\
        } else {\n\
            r.data[i] = a.data[i] > b.data[i] ? a.data[i] : b.data[i];\n\
        }\n\
    }\n\
    return r;\n\
}\n\
template <typename T, std::size_t L>\n\
inline AionVec<T, L> aion_vabs(const AionVec<T, L>& a) {\n\
    AionVec<T, L> r{};\n\
    for (std::size_t i = 0; i < L; ++i) {\n\
        if constexpr (std::is_unsigned_v<T> || std::is_same_v<T, bool>) {\n\
            r.data[i] = a.data[i];\n\
        } else if constexpr (std::is_floating_point_v<T>) {\n\
            r.data[i] = std::fabs(a.data[i]);\n\
        } else {\n\
            using U = std::make_unsigned_t<T>;\n\
            r.data[i] = a.data[i] < 0 ? static_cast<T>(static_cast<U>(U{0} - static_cast<U>(a.data[i]))) : a.data[i];\n\
        }\n\
    }\n\
    return r;\n\
}\n\
template <typename T, std::size_t L>\n\
inline AionVec<T, L> aion_vsqrt(const AionVec<T, L>& a) {\n\
    AionVec<T, L> r{};\n\
    for (std::size_t i = 0; i < L; ++i) {\n\
        if constexpr (std::is_floating_point_v<T>) {\n\
            r.data[i] = std::sqrt(a.data[i]);\n\
        } else {\n\
            r.data[i] = static_cast<T>(std::sqrt(static_cast<double>(a.data[i])));\n\
        }\n\
    }\n\
    return r;\n\
}\n\
template <typename T, std::size_t L, bool Wrap = false>\n\
inline T aion_vreduce_add(const AionVec<T, L>& a) {\n\
    T acc = T{};\n\
    for (std::size_t i = 0; i < L; ++i) {\n\
        if constexpr (Wrap && std::is_integral_v<T> && !std::is_same_v<T, bool>) {\n\
            using U = std::make_unsigned_t<T>;\n\
            acc = static_cast<T>(static_cast<U>(static_cast<U>(acc) + static_cast<U>(a.data[i])));\n\
        } else {\n\
            acc = static_cast<T>(acc + a.data[i]);\n\
        }\n\
    }\n\
    return acc;\n\
}\n\
template <typename T, std::size_t L>\n\
inline T aion_vreduce_max(const AionVec<T, L>& a) {\n\
    T acc = a.data[0];\n\
    for (std::size_t i = 1; i < L; ++i) {\n\
        if constexpr (std::is_floating_point_v<T>) {\n\
            acc = std::fmax(acc, a.data[i]);\n\
        } else {\n\
            acc = acc > a.data[i] ? acc : a.data[i];\n\
        }\n\
    }\n\
    return acc;\n\
}\n\
template <typename T, std::size_t L>\n\
inline T aion_vreduce_min(const AionVec<T, L>& a) {\n\
    T acc = a.data[0];\n\
    for (std::size_t i = 1; i < L; ++i) {\n\
        if constexpr (std::is_floating_point_v<T>) {\n\
            acc = std::fmin(acc, a.data[i]);\n\
        } else {\n\
            acc = acc < a.data[i] ? acc : a.data[i];\n\
        }\n\
    }\n\
    return acc;\n\
}\n\n",
    );
}

fn emit_fuzz_helpers(out: &mut String) {
    out.push_str(
        "static inline std::uint64_t xorshift64(std::uint64_t& state) {\n\
    std::uint64_t x = state;\n\
    x ^= x << 13;\n\
    x ^= x >> 7;\n\
    x ^= x << 17;\n\
    state = x;\n\
    return x;\n\
}\n\n\
static inline bool eq_bits_f32(float a, float b) {\n\
    if (std::isnan(a) && std::isnan(b)) return true;\n\
    return std::memcmp(&a, &b, sizeof(float)) == 0;\n\
}\n\n\
static inline bool eq_bits_f64(double a, double b) {\n\
    if (std::isnan(a) && std::isnan(b)) return true;\n\
    return std::memcmp(&a, &b, sizeof(double)) == 0;\n\
}\n\n\
static const std::array<std::int64_t, 6> kIntSeeds = {\n\
    0, 1, -1, INT32_MIN, INT32_MAX, static_cast<std::int64_t>(UINT32_MAX)\n\
};\n\
static const std::array<float, 11> kF32Seeds = {\n\
    0.0f, -0.0f, 1.0f, -1.0f, INFINITY, -INFINITY, NAN, 1e-38f, -1e-38f, FLT_MAX, -FLT_MAX\n\
};\n\
static const std::array<double, 11> kF64Seeds = {\n\
    0.0, -0.0, 1.0, -1.0, static_cast<double>(INFINITY), -static_cast<double>(INFINITY), static_cast<double>(NAN), 1e-308, -1e-308, DBL_MAX, -DBL_MAX\n\
};\n\n\
[[maybe_unused]] static inline void fill_slice_f32(std::vector<float>& buf, std::uint32_t iter, std::uint32_t param_idx, std::uint64_t& rng) {\n\
    const std::uint32_t mode = (iter + param_idx) % 8u;\n\
    for (std::size_t i = 0; i < buf.size(); ++i) {\n\
        if (mode == 0u) {\n\
            buf[i] = kF32Seeds[(iter + i + param_idx) % kF32Seeds.size()];\n\
        } else if (mode == 1u) {\n\
            buf[i] = (i % 2u == 0u) ? -0.0f : std::bit_cast<float>(UINT32_C(0x00000001));\n\
        } else if (mode == 2u) {\n\
            buf[i] = std::bit_cast<float>(static_cast<std::uint32_t>(xorshift64(rng)));\n\
        } else if (mode == 3u) {\n\
            buf[i] = (i % 3u == 0u) ? NAN : ((i % 3u == 1u) ? INFINITY : -INFINITY);\n\
        } else {\n\
            const std::int32_t r = static_cast<std::int32_t>(xorshift64(rng) % UINT64_C(20001)) - 10000;\n\
            buf[i] = static_cast<float>(r) * 0.001f;\n\
        }\n\
    }\n\
}\n\n\
[[maybe_unused]] static inline void fill_slice_u32(std::vector<std::uint32_t>& buf, std::uint32_t iter, std::uint32_t param_idx, std::uint64_t& rng) {\n\
    const std::uint32_t mode = (iter + param_idx) % 4u;\n\
    for (std::size_t i = 0; i < buf.size(); ++i) {\n\
        if (mode == 0u) {\n\
            buf[i] = static_cast<std::uint32_t>(kIntSeeds[(iter + i + param_idx) % kIntSeeds.size()]);\n\
        } else if (mode == 1u) {\n\
            buf[i] = static_cast<std::uint32_t>(xorshift64(rng));\n\
        } else {\n\
            buf[i] = static_cast<std::uint32_t>(xorshift64(rng) % UINT64_C(1024));\n\
        }\n\
    }\n\
}\n\n\
[[maybe_unused]] static inline void fill_slice_u8(std::vector<std::uint8_t>& buf, std::uint32_t iter, std::uint32_t param_idx, std::uint64_t& rng) {\n\
    const std::uint32_t mode = (iter + param_idx) % 3u;\n\
    for (std::size_t i = 0; i < buf.size(); ++i) {\n\
        if (mode == 0u) {\n\
            buf[i] = static_cast<std::uint8_t>(kIntSeeds[(iter + i + param_idx) % kIntSeeds.size()] & UINT64_C(0xFF));\n\
        } else {\n\
            buf[i] = static_cast<std::uint8_t>(xorshift64(rng) & UINT64_C(0xFF));\n\
        }\n\
    }\n\
}\n\n",
    );
}

fn emit_fuzz_main(
    out: &mut String,
    node: &FnNode,
    fuzz_runs: u32,
    enums: &BTreeMap<&str, &EnumDecl>,
) -> Option<()> {
    let fn_name = mangle_fn_id(&node.id);
    let oracle_name = format!("aion_oracle_{}", sanitize_filename(&node.id));
    let has_oracle = node.scalar_oracle.is_some();
    let has_slices = node.inputs.iter().any(|p| is_fuzzable_slice(&p.ty));

    out.push_str("int main() {\n");
    out.push_str("    [[maybe_unused]] std::uint64_t rng = UINT64_C(0x9e3779b97f4a7c15);\n");
    if has_slices {
        let slice_runs = fuzz_runs.min(10_000);
        out.push_str(&format!("    const std::uint32_t total_runs = UINT32_C({slice_runs});\n"));
        out.push_str("    [[maybe_unused]] const std::uint32_t edge_runs = UINT32_C(11);\n");
        out.push_str("    static const std::array<std::size_t, 8> kSliceLens = {0, 1, 7, 15, 16, 17, 64, 256};\n");
        out.push_str("    for (std::uint32_t iter = 0; iter < total_runs; ++iter) {\n");
        out.push_str("        const std::size_t __slice_len = kSliceLens[iter % kSliceLens.size()];\n");
    } else {
        out.push_str(&format!("    const std::uint32_t total_runs = UINT32_C({fuzz_runs});\n"));
        out.push_str("    const std::uint32_t edge_runs = UINT32_C(11);\n");
        out.push_str("    for (std::uint32_t iter = 0; iter < total_runs + edge_runs; ++iter) {\n");
    }

    let mut args = Vec::with_capacity(node.inputs.len());
    let mut oracle_args = Vec::with_capacity(node.inputs.len());
    let mut oracle_setup = Vec::new();
    for (idx, p) in node.inputs.iter().enumerate() {
        let vname = mangle_var(&p.name);
        match &p.ty {
            Type::Slice { elem } => {
                let (ct, fill_fn) = match elem.as_ref() {
                    Type::F32 => ("float", "fill_slice_f32"),
                    Type::U32 => ("std::uint32_t", "fill_slice_u32"),
                    Type::U8 => ("std::uint8_t", "fill_slice_u8"),
                    _ => return None,
                };
                out.push_str(&format!("        std::vector<{ct}> __buf_{idx}(__slice_len);\n"));
                out.push_str(&format!("        {fill_fn}(__buf_{idx}, iter, {idx}u, rng);\n"));
                out.push_str(&format!(
                    "        AionSlice<{ct}> {vname}{{__buf_{idx}.empty() ? nullptr : __buf_{idx}.data(), static_cast<std::uint64_t>(__buf_{idx}.size())}};\n"
                ));
                oracle_args.push(vname.clone());
            }
            Type::SliceMut { elem } => {
                let (ct, fill_fn) = match elem.as_ref() {
                    Type::F32 => ("float", "fill_slice_f32"),
                    Type::U32 => ("std::uint32_t", "fill_slice_u32"),
                    Type::U8 => ("std::uint8_t", "fill_slice_u8"),
                    _ => return None,
                };
                out.push_str(&format!("        std::vector<{ct}> __buf_{idx}(__slice_len);\n"));
                out.push_str(&format!("        {fill_fn}(__buf_{idx}, iter, {idx}u, rng);\n"));
                out.push_str(&format!(
                    "        AionSliceMut<{ct}> {vname}{{__buf_{idx}.empty() ? nullptr : __buf_{idx}.data(), static_cast<std::uint64_t>(__buf_{idx}.size())}};\n"
                ));
                if has_oracle {
                    oracle_setup.push(format!(
                        "        std::vector<{ct}> __oracle_buf_{idx} = __buf_{idx};\n        AionSliceMut<{ct}> __oracle_arg_{idx}{{__oracle_buf_{idx}.empty() ? nullptr : __oracle_buf_{idx}.data(), static_cast<std::uint64_t>(__oracle_buf_{idx}.size())}};\n"
                    ));
                    oracle_args.push(format!("__oracle_arg_{idx}"));
                } else {
                    oracle_args.push(vname.clone());
                }
            }
            _ if has_slices && is_slice_len_param(&p.name, &p.ty) => {
                let ct = cpp_type(&p.ty)?;
                out.push_str(&format!(
                    "        {ct} {vname} = (iter % 4u == 0u) ? static_cast<{ct}>(__slice_len) : ((iter % 4u == 1u || __slice_len == 0u) ? static_cast<{ct}>(0) : static_cast<{ct}>(xorshift64(rng) % (__slice_len + 1u)));\n"
                ));
                oracle_args.push(vname.clone());
            }
            _ => {
                let ct = cpp_type(&p.ty)?;
                let gen_expr = fuzz_gen_expr(&p.ty, idx)?;
                out.push_str(&format!("        {ct} {vname} = {gen_expr};\n"));
                oracle_args.push(vname.clone());
            }
        }
        args.push(vname);
    }

    for req in &node.requires {
        let req_cpp = emit_cpp_expr(req, enums, "", "")?;
        out.push_str(&format!("        if (!({req_cpp})) continue;\n"));
    }

    if has_oracle {
        for line in &oracle_setup {
            out.push_str(line);
        }
    }

    let arg_list = args.join(", ");
    let oracle_arg_list = oracle_args.join(", ");
    if node.output.ty == Type::Unit {
        out.push_str(&format!("        {fn_name}({arg_list});\n"));
        if has_oracle {
            out.push_str(&format!("        {oracle_name}({oracle_arg_list});\n"));
        }
    } else {
        let rt = cpp_type(&node.output.ty)?;
        out.push_str(&format!("        {rt} __aion_out = {fn_name}({arg_list});\n"));

        for ens in &node.ensures {
            let ens_cpp = emit_cpp_expr(ens, enums, &node.output.name, "__aion_out")?;
            out.push_str(&format!(
                "        if (!({ens_cpp})) {{ std::fprintf(stderr, \"ensures failed at iter %u\\n\", iter); return 1; }}\n"
            ));
        }

        if has_oracle {
            out.push_str(&format!("        {rt} __aion_oracle = {oracle_name}({oracle_arg_list});\n"));
            let cmp = match &node.output.ty {
                Type::F32 => "eq_bits_f32(__aion_out, __aion_oracle)".to_owned(),
                Type::F64 => "eq_bits_f64(__aion_out, __aion_oracle)".to_owned(),
                _ => "std::memcmp(&__aion_out, &__aion_oracle, sizeof(__aion_out)) == 0".to_owned(),
            };
            out.push_str(&format!(
                "        if (!({cmp})) {{ std::fprintf(stderr, \"oracle mismatch at iter %u\\n\", iter); return 1; }}\n"
            ));
        } else {
            out.push_str("        static_cast<void>(__aion_out);\n");
        }
    }

    out.push_str("    }\n");
    out.push_str("    return 0;\n");
    out.push_str("}\n");
    Some(())
}

fn fuzz_gen_expr(ty: &Type, param_idx: usize) -> Option<String> {
    let s = match ty {
        Type::Bool => format!("(iter < edge_runs) ? ((iter + {param_idx}u) % 2u != 0u) : ((xorshift64(rng) & 1u) != 0u)"),
        Type::U8 => format!("(iter < edge_runs) ? static_cast<std::uint8_t>(kIntSeeds[(iter + {param_idx}u) % kIntSeeds.size()]) : static_cast<std::uint8_t>(xorshift64(rng))"),
        Type::U16 => format!("(iter < edge_runs) ? static_cast<std::uint16_t>(kIntSeeds[(iter + {param_idx}u) % kIntSeeds.size()]) : static_cast<std::uint16_t>(xorshift64(rng))"),
        Type::U32 => format!("(iter < edge_runs) ? static_cast<std::uint32_t>(kIntSeeds[(iter + {param_idx}u) % kIntSeeds.size()]) : static_cast<std::uint32_t>(xorshift64(rng))"),
        Type::U64 => format!("(iter < edge_runs) ? static_cast<std::uint64_t>(kIntSeeds[(iter + {param_idx}u) % kIntSeeds.size()]) : xorshift64(rng)"),
        Type::I8 => format!("(iter < edge_runs) ? static_cast<std::int8_t>(kIntSeeds[(iter + {param_idx}u) % kIntSeeds.size()]) : static_cast<std::int8_t>(xorshift64(rng))"),
        Type::I16 => format!("(iter < edge_runs) ? static_cast<std::int16_t>(kIntSeeds[(iter + {param_idx}u) % kIntSeeds.size()]) : static_cast<std::int16_t>(xorshift64(rng))"),
        Type::I32 => format!("(iter < edge_runs) ? static_cast<std::int32_t>(kIntSeeds[(iter + {param_idx}u) % kIntSeeds.size()]) : static_cast<std::int32_t>(static_cast<std::uint32_t>(xorshift64(rng)))"),
        Type::I64 => format!("(iter < edge_runs) ? static_cast<std::int64_t>(kIntSeeds[(iter + {param_idx}u) % kIntSeeds.size()]) : std::bit_cast<std::int64_t>(xorshift64(rng))"),
        Type::F32 => format!("(iter < edge_runs) ? kF32Seeds[(iter + {param_idx}u) % kF32Seeds.size()] : std::bit_cast<float>(static_cast<std::uint32_t>(xorshift64(rng)))"),
        Type::F64 => format!("(iter < edge_runs) ? kF64Seeds[(iter + {param_idx}u) % kF64Seeds.size()] : std::bit_cast<double>(xorshift64(rng))"),
        _ => return None,
    };
    Some(s)
}

fn is_int_type(ty: &Type) -> bool {
    matches!(
        ty,
        Type::U8
            | Type::U16
            | Type::U32
            | Type::U64
            | Type::I8
            | Type::I16
            | Type::I32
            | Type::I64
    )
}

fn unsigned_arith_type(ty: &Type) -> &'static str {
    match ty {
        Type::U64 | Type::I64 => "std::uint64_t",
        _ => "std::uint32_t",
    }
}

fn emit_cpp_lit(lit: &ScalarLit) -> String {
    match *lit {
        ScalarLit::U8(v) => format!("static_cast<std::uint8_t>({v}u)"),
        ScalarLit::U16(v) => format!("static_cast<std::uint16_t>({v}u)"),
        ScalarLit::U32(v) => format!("UINT32_C({v})"),
        ScalarLit::U64(v) => format!("UINT64_C({v})"),
        ScalarLit::I8(v) => format!("static_cast<std::int8_t>({v})"),
        ScalarLit::I16(v) => format!("static_cast<std::int16_t>({v})"),
        ScalarLit::I32(i32::MIN) => "(-INT32_C(2147483647) - 1)".to_owned(),
        ScalarLit::I32(v) => format!("INT32_C({v})"),
        ScalarLit::I64(i64::MIN) => "(-INT64_C(9223372036854775807) - 1)".to_owned(),
        ScalarLit::I64(v) => format!("INT64_C({v})"),
        ScalarLit::F32Bits(bits) => format!("std::bit_cast<float>(UINT32_C({bits}))"),
        ScalarLit::F64Bits(bits) => format!("std::bit_cast<double>(UINT64_C({bits}))"),
        ScalarLit::Bool(b) => if b { "true" } else { "false" }.to_owned(),
    }
}

fn cpp_type(ty: &Type) -> Option<String> {
    match ty {
        Type::U8 => Some("std::uint8_t".to_owned()),
        Type::U16 => Some("std::uint16_t".to_owned()),
        Type::U32 => Some("std::uint32_t".to_owned()),
        Type::U64 => Some("std::uint64_t".to_owned()),
        Type::I8 => Some("std::int8_t".to_owned()),
        Type::I16 => Some("std::int16_t".to_owned()),
        Type::I32 => Some("std::int32_t".to_owned()),
        Type::I64 => Some("std::int64_t".to_owned()),
        Type::F32 => Some("float".to_owned()),
        Type::F64 => Some("double".to_owned()),
        Type::Bool => Some("bool".to_owned()),
        Type::Unit => Some("void".to_owned()),
        Type::Named(id) => Some(mangle_type_name(id)),
        Type::Array { elem, len } => Some(format!("std::array<{}, {len}>", cpp_type(elem)?)),
        Type::Slice { elem } => Some(format!("AionSlice<{}>", cpp_type(elem)?)),
        Type::SliceMut { elem } => Some(format!("AionSliceMut<{}>", cpp_type(elem)?)),
        Type::Vec { elem, lanes } => Some(format!("AionVec<{}, {lanes}>", cpp_type(elem)?)),
        Type::F16 | Type::Bf16 => None,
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
    if matches!(
        out.as_str(),
        "auto"
            | "bool"
            | "break"
            | "case"
            | "char"
            | "class"
            | "const"
            | "continue"
            | "default"
            | "do"
            | "double"
            | "else"
            | "enum"
            | "extern"
            | "false"
            | "float"
            | "for"
            | "if"
            | "inline"
            | "int"
            | "long"
            | "new"
            | "return"
            | "short"
            | "signed"
            | "sizeof"
            | "static"
            | "struct"
            | "switch"
            | "true"
            | "unsigned"
            | "void"
            | "while"
    ) {
        out.push_str("_aion");
    }
    out
}
