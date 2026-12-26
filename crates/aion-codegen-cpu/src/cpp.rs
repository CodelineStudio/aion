// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//! Deterministic C++23 `#line`-annotated backend and `clang++` + `mold` driver.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use aion_ir::{
    AionDiagnostic, EnumDecl, Expr, ExternCppNode, FnNode, Pattern, ScalarLit, StructDecl,
    TopNode, Type, WHILE_FUEL_CAP,
};
use serde::{Deserialize, Serialize};

use crate::{
    CodegenOptions, CodegenTier, codegen_diag, contains_loop, int_bit_width, is_float_type,
    is_int_type, is_signed_int_type, is_unsigned_int_type, mangle_fn_id, mangle_type_name,
    topo_sort_type_nodes,
};

const RUNTIME_H_SOURCE: &str = include_str!("../../aion-runtime/c/aion_std_io.h");
const RUNTIME_C_SOURCE: &str = include_str!("../../aion-runtime/c/aion_std_io.c");
const RUNTIME_HELPERS_HPP_SOURCE: &str =
    include_str!("../../aion-runtime/c/aion_rt_helpers.hpp");

struct CppCtx<'a> {
    structs: BTreeMap<&'a str, &'a StructDecl>,
    enums: BTreeMap<&'a str, &'a EnumDecl>,
    fns: BTreeMap<&'a str, &'a FnNode>,
    externs: BTreeMap<&'a str, &'a ExternCppNode>,
    opts: &'a CodegenOptions,
    needs_helpers: bool,
    needs_std_io: bool,
    emitted_memmove: bool,
    tmp_counter: usize,
    div_u_vars: BTreeMap<String, u64>,
    proved_mul_vars: BTreeMap<String, u64>,
    mut_vars: BTreeMap<String, bool>,
    in_contract: bool,
    current_fn_fp: &'a str,
}

impl<'a> CppCtx<'a> {
    fn new(nodes: &'a [TopNode], opts: &'a CodegenOptions) -> Self {
        let mut structs = BTreeMap::new();
        let mut enums = BTreeMap::new();
        let mut fns = BTreeMap::new();
        let mut externs = BTreeMap::new();
        let mut needs_helpers = false;
        let mut needs_std_io = false;

        for node in nodes {
            match node {
                TopNode::Struct(s) => {
                    structs.insert(s.id.as_str(), s);
                    for f in &s.fields {
                        scan_type(&f.ty, &mut needs_helpers, &mut needs_std_io);
                    }
                }
                TopNode::Enum(e) => {
                    enums.insert(e.id.as_str(), e);
                    for v in &e.variants {
                        if let Some(p) = &v.payload {
                            scan_type(p, &mut needs_helpers, &mut needs_std_io);
                        }
                    }
                }
                TopNode::ExternCpp(ext) => {
                    externs.insert(ext.id.as_str(), ext);
                    needs_std_io = true;
                    if ext.mxcsr_guard || ext.vzeroupper {
                        needs_helpers = true;
                    }
                    for p in &ext.inputs {
                        scan_type(&p.ty, &mut needs_helpers, &mut needs_std_io);
                    }
                    scan_type(&ext.output.ty, &mut needs_helpers, &mut needs_std_io);
                }
                TopNode::Fn(f) => {
                    fns.insert(f.id.as_str(), f);
                    for p in &f.inputs {
                        scan_type(&p.ty, &mut needs_helpers, &mut needs_std_io);
                    }
                    scan_type(&f.output.ty, &mut needs_helpers, &mut needs_std_io);
                    for req in &f.requires {
                        scan_expr(req, &mut needs_helpers, &mut needs_std_io);
                    }
                    for ens in &f.ensures {
                        scan_expr(ens, &mut needs_helpers, &mut needs_std_io);
                    }
                    scan_expr(&f.body, &mut needs_helpers, &mut needs_std_io);
                }
            }
        }

        if needs_helpers {
            needs_std_io = true;
        }

        Self {
            structs,
            enums,
            fns,
            externs,
            opts,
            needs_helpers,
            needs_std_io,
            emitted_memmove: false,
            tmp_counter: 0,
            div_u_vars: BTreeMap::new(),
            proved_mul_vars: BTreeMap::new(),
            mut_vars: BTreeMap::new(),
            in_contract: false,
            current_fn_fp: "",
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

    fn natural_align(&self, ty: &Type) -> u32 {
        match ty {
            Type::U8 | Type::I8 | Type::Bool => 1,
            Type::U16 | Type::I16 | Type::F16 | Type::Bf16 => 2,
            Type::U32 | Type::I32 | Type::F32 => 4,
            Type::U64 | Type::I64 | Type::F64 | Type::Slice { .. } | Type::SliceMut { .. } => 8,
            Type::Array { elem, .. } => self.natural_align(elem),
            Type::Vec { elem, lanes } => {
                let bytes = self.natural_align(elem).saturating_mul(*lanes);
                if bytes >= 64 {
                    64
                } else if bytes >= 32 {
                    32
                } else if bytes >= 16 {
                    16
                } else if bytes >= 8 {
                    8
                } else if bytes >= 4 {
                    4
                } else if bytes >= 2 {
                    2
                } else {
                    1
                }
            }
            Type::Named(id) => {
                if let Some(s) = self.structs.get(id.as_str()) {
                    let fields_max = s
                        .fields
                        .iter()
                        .map(|f| self.natural_align(&f.ty))
                        .max()
                        .unwrap_or(1);
                    fields_max.max(s.align)
                } else if let Some(e) = self.enums.get(id.as_str()) {
                    let tag_a = self.natural_align(&e.tag_type);
                    let p_a = e
                        .variants
                        .iter()
                        .filter_map(|v| v.payload.as_ref().map(|t| self.natural_align(t)))
                        .max()
                        .unwrap_or(1);
                    tag_a.max(p_a)
                } else {
                    1
                }
            }
            Type::Unit => 1,
        }
    }

    fn enum_has_payload(&self, enum_id: &str) -> bool {
        self.enums
            .get(enum_id)
            .is_some_and(|e| e.variants.iter().any(|v| v.payload.is_some()))
    }
}

/// Emit deterministic, `#line`-annotated C++23 with explicit [`CodegenOptions`].
pub fn emit_cpp23_with_options(
    nodes: &[TopNode],
    source_name: &str,
    opts: &CodegenOptions,
) -> Result<String, AionDiagnostic> {
    let mut ctx = CppCtx::new(nodes, opts);
    let mut out = String::with_capacity(2048);
    let escaped_src = escape_line_directive_path(source_name);

    out.push_str("// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception\n");
    out.push_str("// Generated by aion-codegen-cpu (deterministic C++23 backend).\n");
    out.push_str("#include <algorithm>\n");
    out.push_str("#include <array>\n");
    out.push_str("#include <bit>\n");
    out.push_str("#include <cmath>\n");
    out.push_str("#include <cstddef>\n");
    out.push_str("#include <cstdint>\n");
    out.push_str("#include <limits>\n");
    out.push_str("#include <type_traits>\n");
    if ctx.needs_helpers {
        out.push_str("\n#include \"aion_rt_helpers.hpp\"\n");
    } else if ctx.needs_std_io {
        out.push_str("\n#include \"aion_std_io.h\"\n");
    }
    out.push('\n');

    // Emit topologically ordered Struct and Enum declarations.
    let type_nodes = topo_sort_type_nodes(nodes);
    for tnode in type_nodes {
        match tnode {
            TopNode::Struct(s) => emit_struct_decl(&mut out, &ctx, s),
            TopNode::Enum(e) => emit_enum_decl(&mut out, e),
            _ => {}
        }
        out.push('\n');
    }

    // Emit forward declarations for all Fn nodes so emission is order-independent.
    let mut has_fn_decls = false;
    for node in nodes {
        if let TopNode::Fn(f) = node {
            let sig = format_fn_signature(f);
            let _ = writeln!(out, "{sig} noexcept;");
            has_fn_decls = true;
        }
    }
    if has_fn_decls {
        out.push('\n');
    }

    // Emit extern "C" declarations and noexcept C++ wrappers for all ExternCpp nodes.
    let mut line: usize = 1;
    for node in nodes {
        if let TopNode::ExternCpp(ext) = node {
            let _ = writeln!(out, "// @node {}", ext.id);
            let _ = writeln!(out, "#line {line} \"{escaped_src}\"");
            emit_extern_cpp_node(&mut out, ext);
            out.push('\n');
        }
        line += 1;
    }

    // Emit all Fn node definitions with single-exit do { ... break; } while (false); lowering.
    line = 1;
    for node in nodes {
        if let TopNode::Fn(f) = node {
            let _ = writeln!(out, "// @node {}", f.id);
            let _ = writeln!(out, "#line {line} \"{escaped_src}\"");
            emit_fn_node(&mut ctx, &mut out, f, &escaped_src, line)?;
            out.push('\n');
        }
        line += 1;
    }

    // Emit int main() shim if demo.main exists.
    if let Some(TopNode::Fn(main_fn)) = nodes
        .iter()
        .find(|n| matches!(n, TopNode::Fn(f) if f.id == "demo.main" && f.inputs.is_empty()))
    {
        out.push_str("int main() {\n");
        if main_fn.output.ty == Type::Unit {
            out.push_str("    aion_fn_demo__main();\n");
            out.push_str("    return 0;\n");
        } else {
            out.push_str("    return static_cast<int>(aion_fn_demo__main());\n");
        }
        out.push_str("}\n");
    }

    if ctx.emitted_memmove {
        out = out.replacen(
            "#include <cstdint>\n",
            "#include <cstdint>\n#include <cstring>\n",
            1,
        );
    }

    Ok(out)
}

/// Write runtime headers/sources and generated C++23 into `work_dir`, compile with
/// `clang`/`clang++` honoring [`CodegenOptions`], and link with `mold`.
pub fn build_native_executable_with_options(
    nodes: &[TopNode],
    source_name: &str,
    out_exe: &Path,
    work_dir: &Path,
    opts: &CodegenOptions,
) -> Result<PathBuf, String> {
    let ctx = CppCtx::new(nodes, opts);
    let needs_helpers = ctx.needs_helpers;
    let cpp_src = emit_cpp23_with_options(nodes, source_name, opts)
        .map_err(|diag| diag.to_json_capped())?;

    fs::create_dir_all(work_dir)
        .map_err(|e| format!("failed to create work_dir {}: {e}", work_dir.display()))?;

    if let Some(parent) = out_exe.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create output dir {}: {e}", parent.display()))?;
        }
    }

    let h_path = work_dir.join("aion_std_io.h");
    let c_path = work_dir.join("aion_std_io.c");
    let cpp_path = work_dir.join("generated.cpp");
    let c_obj = work_dir.join("aion_std_io.o");
    let cpp_obj = work_dir.join("generated.o");

    fs::write(&h_path, RUNTIME_H_SOURCE)
        .map_err(|e| format!("failed to write {}: {e}", h_path.display()))?;
    fs::write(&c_path, RUNTIME_C_SOURCE)
        .map_err(|e| format!("failed to write {}: {e}", c_path.display()))?;
    if needs_helpers {
        let hpp_path = work_dir.join("aion_rt_helpers.hpp");
        fs::write(&hpp_path, RUNTIME_HELPERS_HPP_SOURCE)
            .map_err(|e| format!("failed to write {}: {e}", hpp_path.display()))?;
    }
    fs::write(&cpp_path, cpp_src)
        .map_err(|e| format!("failed to write {}: {e}", cpp_path.display()))?;

    let opt_flag = match opts.opt_level.as_str() {
        "O3" => "-O3",
        _ => "-O2",
    };

    // Pass -ffp-contract=fast at TU scope only when every Fn node is Tier-1 reassociative.
    let mut has_fn = false;
    let mut all_reassoc_t1 = true;
    for node in nodes {
        if let TopNode::Fn(f) = node {
            has_fn = true;
            if opts.tier_for(&f.id) != CodegenTier::Tier1SmtProved || f.fp != "reassociative" {
                all_reassoc_t1 = false;
                break;
            }
        }
    }
    let fp_flag = if has_fn && all_reassoc_t1 {
        "-ffp-contract=fast"
    } else {
        "-ffp-contract=off"
    };

    let mut c_cmd = Command::new("clang");
    c_cmd.arg("-std=c17").arg(opt_flag);
    if let Some(march) = opts.march.as_deref() {
        c_cmd.arg(format!("-march={march}"));
    }
    c_cmd
        .arg("-Wall")
        .arg("-Wextra")
        .arg("-Werror")
        .arg("-I")
        .arg(work_dir)
        .arg("-c")
        .arg(&c_path)
        .arg("-o")
        .arg(&c_obj);
    run_checked(&mut c_cmd, "clang.aion_std_io")?;

    let mut cpp_cmd = Command::new("clang++");
    cpp_cmd.arg("-std=c++23").arg(opt_flag).arg(fp_flag);
    if let Some(march) = opts.march.as_deref() {
        cpp_cmd.arg(format!("-march={march}"));
    }
    cpp_cmd
        .arg("-Wall")
        .arg("-Wextra")
        .arg("-Werror")
        .arg("-I")
        .arg(work_dir)
        .arg("-c")
        .arg(&cpp_path)
        .arg("-o")
        .arg(&cpp_obj);
    run_checked(&mut cpp_cmd, "clang++.generated")?;

    let mut link_cmd = Command::new("clang++");
    link_cmd
        .arg("-fuse-ld=mold")
        .arg(&cpp_obj)
        .arg(&c_obj)
        .arg("-o")
        .arg(out_exe);
    run_checked(&mut link_cmd, "clang++.link")?;

    Ok(out_exe.to_path_buf())
}

/// Metadata for one ISA-specialized shared-library capsule (`.so`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IsaDylibArtifact {
    pub isa: String,
    pub march: String,
    pub so_path: String,
    pub blake3: String,
    pub size_bytes: u64,
    pub compile_ms: u64,
    pub mold_link_ms: u64,
}

/// Manifest describing a multi-ISA `isa-dylibs` capsule bundle gated once at startup.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IsaDylibManifest {
    pub abi_version: u32,
    pub source_name: String,
    pub exported_fns: Vec<String>,
    pub targets: Vec<IsaDylibArtifact>,
}

/// Build per-ISA shared-library capsules (`avx512`, `avx2`, `scalar`) with `-shared -fPIC`
/// and `mold`, emitting `AionAbiV1` handshake symbols and timing each `mold` link step.
pub fn build_isa_dylibs(
    nodes: &[TopNode],
    source_name: &str,
    out_dir: &Path,
    work_dir: &Path,
    opts: &CodegenOptions,
) -> Result<IsaDylibManifest, String> {
    fs::create_dir_all(out_dir)
        .map_err(|e| format!("failed to create out_dir {}: {e}", out_dir.display()))?;
    fs::create_dir_all(work_dir)
        .map_err(|e| format!("failed to create work_dir {}: {e}", work_dir.display()))?;

    let mut base_cpp = emit_cpp23_with_options(nodes, source_name, opts)
        .map_err(|diag| diag.to_json_capped())?;
    if !base_cpp.contains("aion_rt_helpers.hpp") {
        base_cpp = format!("#include \"aion_rt_helpers.hpp\"\n{base_cpp}");
    }

    let mut exported_fns = Vec::new();
    let mut exports = String::from(
        "\nextern \"C\" {\n\
         std::uint32_t aion_capsule_abi_version() noexcept { return 0x00010000u; }\n\
         const char* aion_capsule_isa_name() noexcept { return AION_CAPSULE_ISA; }\n",
    );
    for node in nodes {
        if let TopNode::Fn(f) = node {
            let can_export = f
                .inputs
                .iter()
                .all(|p| !matches!(p.ty, Type::Vec { .. } | Type::Named(_)))
                && !matches!(f.output.ty, Type::Vec { .. } | Type::Named(_));
            if !can_export {
                continue;
            }
            let fn_sym = mangle_fn_id(&f.id);
            let exp_sym = format!("aion_cap_{}", fn_sym.trim_start_matches("aion_fn_"));
            let mut params = Vec::new();
            let mut call_args = Vec::new();
            for p in &f.inputs {
                let vn = mangle_var(&p.name);
                match &p.ty {
                    Type::Slice { elem } => {
                        let et = cpp_type(elem);
                        params.push(format!("const {et}* {vn}_ptr, std::uint64_t {vn}_len"));
                        if elem.as_ref() == &Type::U8 {
                            call_args.push(format!(
                                "AionSliceU8{{{vn}_ptr, static_cast<std::size_t>({vn}_len)}}"
                            ));
                        } else {
                            call_args.push(format!(
                                "aion_rt::AionSlice<{et}>{{{vn}_ptr, static_cast<std::size_t>({vn}_len)}}"
                            ));
                        }
                    }
                    Type::SliceMut { elem } => {
                        let et = cpp_type(elem);
                        params.push(format!("{et}* {vn}_ptr, std::uint64_t {vn}_len"));
                        if elem.as_ref() == &Type::U8 {
                            call_args.push(format!(
                                "AionSliceMutU8{{{vn}_ptr, static_cast<std::size_t>({vn}_len)}}"
                            ));
                        } else {
                            call_args.push(format!(
                                "aion_rt::AionSliceMut<{et}>{{{vn}_ptr, static_cast<std::size_t>({vn}_len)}}"
                            ));
                        }
                    }
                    other => {
                        let ct = cpp_type(other);
                        params.push(format!("{ct} {vn}"));
                        call_args.push(vn);
                    }
                }
            }
            let ret_ct = cpp_type(&f.output.ty);
            let param_str = params.join(", ");
            let arg_str = call_args.join(", ");
            if f.output.ty == Type::Unit {
                let _ = writeln!(
                    exports,
                    "void {exp_sym}({param_str}) noexcept {{ {fn_sym}({arg_str}); }}"
                );
            } else {
                let _ = writeln!(
                    exports,
                    "{ret_ct} {exp_sym}({param_str}) noexcept {{ return {fn_sym}({arg_str}); }}"
                );
            }
            exported_fns.push(exp_sym);
        }
    }
    exports.push_str("}  // extern \"C\"\n");
    base_cpp.push_str(&exports);

    let h_path = work_dir.join("aion_std_io.h");
    let hpp_path = work_dir.join("aion_rt_helpers.hpp");
    let cpp_path = work_dir.join("capsule.cpp");
    fs::write(&h_path, RUNTIME_H_SOURCE)
        .map_err(|e| format!("failed to write {}: {e}", h_path.display()))?;
    fs::write(&hpp_path, RUNTIME_HELPERS_HPP_SOURCE)
        .map_err(|e| format!("failed to write {}: {e}", hpp_path.display()))?;
    fs::write(&cpp_path, &base_cpp)
        .map_err(|e| format!("failed to write {}: {e}", cpp_path.display()))?;

    let targets_spec = [
        ("avx512", "znver4"),
        ("avx2", "x86-64-v3"),
        ("scalar", "x86-64"),
    ];
    let opt_flag = if opts.opt_level == "O3" { "-O3" } else { "-O2" };
    let mut targets = Vec::with_capacity(targets_spec.len());

    for (isa, march) in targets_spec {
        let obj_path = work_dir.join(format!("capsule_{isa}.o"));
        let so_path = out_dir.join(format!("libaion_cap_{isa}.so"));

        let t_comp = std::time::Instant::now();
        let mut comp = Command::new("clang++");
        comp.arg("-std=c++23")
            .arg(opt_flag)
            .arg("-ffp-contract=off")
            .arg("-fPIC")
            .arg(format!("-march={march}"))
            .arg(format!("-DAION_CAPSULE_ISA=\"{isa}\""))
            .arg("-Wall")
            .arg("-Wextra")
            .arg("-Werror")
            .arg("-I")
            .arg(work_dir)
            .arg("-c")
            .arg(&cpp_path)
            .arg("-o")
            .arg(&obj_path);
        run_checked(&mut comp, &format!("clang++.capsule.{isa}"))?;
        let compile_ms = t_comp.elapsed().as_millis() as u64;

        let t_link = std::time::Instant::now();
        let mut link = Command::new("clang++");
        link.arg("-shared")
            .arg("-fuse-ld=mold")
            .arg(&obj_path)
            .arg("-o")
            .arg(&so_path);
        run_checked(&mut link, &format!("mold.capsule.{isa}"))?;
        let mold_link_ms = t_link.elapsed().as_millis() as u64;

        let bytes = fs::read(&so_path)
            .map_err(|e| format!("failed to read {}: {e}", so_path.display()))?;
        let digest = blake3::hash(&bytes).to_hex().to_string();
        targets.push(IsaDylibArtifact {
            isa: isa.to_owned(),
            march: march.to_owned(),
            so_path: so_path.to_string_lossy().to_string(),
            blake3: digest,
            size_bytes: bytes.len() as u64,
            compile_ms,
            mold_link_ms,
        });
    }

    let manifest = IsaDylibManifest {
        abi_version: 0x0001_0000,
        source_name: source_name.to_owned(),
        exported_fns,
        targets,
    };
    let manifest_path = out_dir.join("capsule_manifest.json");
    let json = serde_json::to_string_pretty(&manifest)
        .map_err(|e| format!("failed to serialize capsule manifest: {e}"))?;
    fs::write(&manifest_path, json)
        .map_err(|e| format!("failed to write {}: {e}", manifest_path.display()))?;
    Ok(manifest)
}

fn run_checked(cmd: &mut Command, label: &str) -> Result<(), String> {
    let output = cmd.output().map_err(|e| {
        AionDiagnostic {
            error_code: "CLANG_EXEC_ERROR".to_owned(),
            node_id: label.to_owned(),
            violated_clause_idx: -1,
            minimal_counterexample_inputs: serde_json::Value::Null,
            suggested_ast_repair_op: truncate_ascii_summary(&e.to_string(), 96),
        }
        .to_json_capped()
    })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let summary = summarize_clang_stderr(&stderr, output.status.code());
        let diag = AionDiagnostic {
            error_code: "CLANG_COMPILE_ERROR".to_owned(),
            node_id: label.to_owned(),
            violated_clause_idx: -1,
            minimal_counterexample_inputs: serde_json::Value::Null,
            suggested_ast_repair_op: summary,
        };
        return Err(diag.to_json_capped());
    }
    Ok(())
}

fn summarize_clang_stderr(stderr: &str, exit_code: Option<i32>) -> String {
    let stripped = strip_ansi_codes(stderr);
    let picked = stripped
        .lines()
        .map(str::trim)
        .find(|line| line.contains("error:") || line.contains("fatal error:"))
        .or_else(|| stripped.lines().map(str::trim).find(|line| !line.is_empty()));
    let msg = match picked {
        Some(line) => line.to_owned(),
        None => format!("exit {}", exit_code.unwrap_or(-1)),
    };
    truncate_ascii_summary(&msg, 120)
}

fn strip_ansi_codes(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            if let Some(next) = chars.next() {
                if next == '[' {
                    for esc_ch in chars.by_ref() {
                        if esc_ch.is_ascii_alphabetic() {
                            break;
                        }
                    }
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn truncate_ascii_summary(s: &str, max_bytes: usize) -> String {
    let mut end = 0;
    for (idx, ch) in s.char_indices() {
        let next = idx + ch.len_utf8();
        if next > max_bytes {
            break;
        }
        end = next;
    }
    s[..end].to_owned()
}

fn scan_type(ty: &Type, needs_helpers: &mut bool, needs_std_io: &mut bool) {
    match ty {
        Type::Slice { elem } | Type::SliceMut { elem } => {
            if elem.as_ref() == &Type::U8 {
                *needs_std_io = true;
            } else {
                *needs_helpers = true;
            }
        }
        Type::Array { elem, .. } => scan_type(elem, needs_helpers, needs_std_io),
        Type::Vec { .. } => {
            *needs_helpers = true;
        }
        _ => {}
    }
}

fn scan_expr(expr: &Expr, needs_helpers: &mut bool, needs_std_io: &mut bool) {
    match expr {
        Expr::SliceView { .. } | Expr::IndexGet { .. } => {
            *needs_helpers = true;
        }
        Expr::SetMut {
            index, val, body, ..
        } => {
            if let Some(idx) = index {
                *needs_helpers = true;
                scan_expr(idx, needs_helpers, needs_std_io);
            }
            scan_expr(val, needs_helpers, needs_std_io);
            scan_expr(body, needs_helpers, needs_std_io);
        }
        Expr::ScalarAlu {
            op,
            ty,
            args,
            overflow,
            ..
        } => {
            let wraps = overflow.as_deref() == Some("wrap");
            if is_int_type(ty) {
                match op.as_str() {
                    "add" | "sub" | "mul" | "neg" if !wraps => *needs_helpers = true,
                    "div_s" | "rem_s" | "div_u" | "rem_u" => *needs_helpers = true,
                    "shl" | "shr_u" | "shr_s" if !wraps => *needs_helpers = true,
                    "abs" if is_signed_int_type(ty) && !wraps => *needs_helpers = true,
                    _ => {}
                }
            }
            for a in args {
                scan_expr(a, needs_helpers, needs_std_io);
            }
        }
        Expr::SimdLaneOp { args, .. } => {
            *needs_helpers = true;
            for a in args {
                scan_expr(a, needs_helpers, needs_std_io);
            }
        }
        Expr::ArrayLit { elem, elems, .. } => {
            scan_type(elem, needs_helpers, needs_std_io);
            for e in elems {
                scan_expr(e, needs_helpers, needs_std_io);
            }
        }
        Expr::Call { args, .. } => {
            for a in args {
                scan_expr(a, needs_helpers, needs_std_io);
            }
        }
        Expr::If {
            cond,
            then_branch,
            else_branch,
        } => {
            scan_expr(cond, needs_helpers, needs_std_io);
            scan_expr(then_branch, needs_helpers, needs_std_io);
            if let Some(eb) = else_branch {
                scan_expr(eb, needs_helpers, needs_std_io);
            }
        }
        Expr::Let { ty, val, body, .. } => {
            scan_type(ty, needs_helpers, needs_std_io);
            scan_expr(val, needs_helpers, needs_std_io);
            scan_expr(body, needs_helpers, needs_std_io);
        }
        Expr::Return(inner) | Expr::Assert(inner) => {
            scan_expr(inner, needs_helpers, needs_std_io);
        }
        Expr::Seq { stmts, tail } => {
            for s in stmts {
                scan_expr(s, needs_helpers, needs_std_io);
            }
            if let Some(t) = tail {
                scan_expr(t, needs_helpers, needs_std_io);
            }
        }
        Expr::StructLit { fields, .. } => {
            for (_, e) in fields {
                scan_expr(e, needs_helpers, needs_std_io);
            }
        }
        Expr::Field { base, .. } => scan_expr(base, needs_helpers, needs_std_io),
        Expr::EnumLit { payload, .. } => {
            if let Some(p) = payload {
                scan_expr(p, needs_helpers, needs_std_io);
            }
        }
        Expr::Match { scrutinee, arms } => {
            scan_expr(scrutinee, needs_helpers, needs_std_io);
            for a in arms {
                scan_expr(&a.body, needs_helpers, needs_std_io);
            }
        }
        Expr::ForRange {
            ty,
            start,
            end,
            step,
            body,
            ..
        } => {
            scan_type(ty, needs_helpers, needs_std_io);
            scan_expr(start, needs_helpers, needs_std_io);
            scan_expr(end, needs_helpers, needs_std_io);
            if let Some(s) = step {
                scan_expr(s, needs_helpers, needs_std_io);
            }
            scan_expr(body, needs_helpers, needs_std_io);
        }
        Expr::While { cond, body, .. } => {
            scan_expr(cond, needs_helpers, needs_std_io);
            scan_expr(body, needs_helpers, needs_std_io);
        }
        Expr::Unit | Expr::Ref(_) | Expr::Lit(_) | Expr::ByteLit(_) | Expr::Break | Expr::Continue | Expr::Unreachable => {}
    }
}

fn emit_struct_decl(out: &mut String, ctx: &CppCtx<'_>, s: &StructDecl) {
    let name = mangle_type_name(&s.id);
    let min_field_align = s
        .fields
        .iter()
        .map(|f| ctx.natural_align(&f.ty))
        .max()
        .unwrap_or(1);
    let _ = writeln!(out, "// @node {}", s.id);
    if s.align > min_field_align && s.align > 1 {
        let _ = writeln!(out, "struct alignas({}) {name} {{", s.align);
    } else {
        let _ = writeln!(out, "struct {name} {{");
    }
    for f in &s.fields {
        let _ = writeln!(out, "    {} {}{{}};", cpp_type(&f.ty), mangle_var(&f.name));
    }
    out.push_str("};\n");
}

fn emit_enum_decl(out: &mut String, e: &EnumDecl) {
    let name = mangle_type_name(&e.id);
    let tag_ty = cpp_type(&e.tag_type);
    let has_payload = e.variants.iter().any(|v| v.payload.is_some());

    let _ = writeln!(out, "// @node {}", e.id);
    let _ = writeln!(out, "struct {name} {{");
    let _ = writeln!(out, "    enum class Tag : {tag_ty} {{");
    for v in &e.variants {
        let v_name = mangle_var(&v.name);
        let tag_lit = format_enum_tag_lit(v.tag, &e.tag_type);
        let _ = writeln!(out, "        {v_name} = {tag_lit},");
    }
    out.push_str("    };\n");
    out.push_str("    Tag tag{};\n");
    if has_payload {
        out.push_str("    union {\n");
        for v in &e.variants {
            if let Some(p_ty) = &v.payload {
                let _ = writeln!(
                    out,
                    "        {} {};",
                    cpp_type(p_ty),
                    mangle_var(&v.name)
                );
            }
        }
        out.push_str("    } payload{};\n");
    }
    out.push_str("};\n");
}

fn format_enum_tag_lit(tag: i64, tag_type: &Type) -> String {
    match tag_type {
        Type::I32 => {
            if tag == i32::MIN as i64 {
                "(-INT32_C(2147483647) - 1)".to_owned()
            } else if tag < 0 {
                format!("-INT32_C({})", (tag as i32).unsigned_abs())
            } else {
                format!("INT32_C({tag})")
            }
        }
        Type::I64 => {
            if tag == i64::MIN {
                "(-INT64_C(9223372036854775807) - 1)".to_owned()
            } else if tag < 0 {
                format!("-INT64_C({})", tag.unsigned_abs())
            } else {
                format!("INT64_C({tag})")
            }
        }
        Type::U64 => format!("UINT64_C({})", tag as u64),
        Type::U32 => format!("UINT32_C({})", tag as u32),
        _ => format!("static_cast<{}>({tag})", cpp_type(tag_type)),
    }
}

fn emit_extern_cpp_node(out: &mut String, ext: &ExternCppNode) {
    let ret_ty = cpp_type(&ext.output.ty);
    let params_decl = ext
        .inputs
        .iter()
        .map(|p| format!("{} {}", cpp_type(&p.ty), mangle_var(&p.name)))
        .collect::<Vec<_>>()
        .join(", ");
    let params_wrapper = ext
        .inputs
        .iter()
        .map(|p| {
            format!(
                "[[maybe_unused]] {} {}",
                cpp_type(&p.ty),
                mangle_var(&p.name)
            )
        })
        .collect::<Vec<_>>()
        .join(", ");
    let args = ext
        .inputs
        .iter()
        .map(|p| mangle_var(&p.name))
        .collect::<Vec<_>>()
        .join(", ");

    let wrapper_name = mangle_fn_id(&ext.id);
    // Match C linkage declaration without adding noexcept so it remains identical to aion_std_io.h.
    let _ = writeln!(out, "extern \"C\" {ret_ty} {}({params_decl});", ext.symbol);
    let _ = writeln!(out, "inline {ret_ty} {wrapper_name}({params_wrapper}) noexcept {{");
    if ext.mxcsr_guard {
        out.push_str("    [[maybe_unused]] aion_rt::mxcsr_guard __mxcsr{};\n");
    }
    if ext.vzeroupper {
        out.push_str("    [[maybe_unused]] aion_rt::vzeroupper_guard __vzu{};\n");
    }
    out.push_str("#if defined(__cpp_exceptions)\n");
    out.push_str("    try {\n");
    if ext.output.ty == Type::Unit {
        let _ = writeln!(out, "        {}({args});", ext.symbol);
        out.push_str("    } catch (...) {\n");
        out.push_str("        __builtin_trap();\n");
        out.push_str("    }\n");
    } else {
        let _ = writeln!(out, "        return {}({args});", ext.symbol);
        out.push_str("    } catch (...) {\n");
        if is_signed_int_type(&ext.output.ty) {
            let _ = writeln!(out, "        return static_cast<{ret_ty}>(-1);");
        } else {
            let _ = writeln!(out, "        return {ret_ty}{{}};");
        }
        out.push_str("    }\n");
    }
    out.push_str("#else\n");
    if ext.output.ty == Type::Unit {
        let _ = writeln!(out, "    {}({args});", ext.symbol);
    } else {
        let _ = writeln!(out, "    return {}({args});", ext.symbol);
    }
    out.push_str("#endif\n");
    out.push_str("}\n");
}

fn format_fn_signature(f: &FnNode) -> String {
    let ret_ty = cpp_type(&f.output.ty);
    let fn_name = mangle_fn_id(&f.id);
    let params = f
        .inputs
        .iter()
        .map(|p| {
            format!(
                "[[maybe_unused]] {} {}",
                cpp_type(&p.ty),
                mangle_var(&p.name)
            )
        })
        .collect::<Vec<_>>()
        .join(", ");
    format!("inline {ret_ty} {fn_name}({params})")
}

fn emit_fn_node<'a>(
    ctx: &mut CppCtx<'a>,
    out: &mut String,
    f: &'a FnNode,
    escaped_src: &str,
    line: usize,
) -> Result<(), AionDiagnostic> {
    let prev_fp = ctx.current_fn_fp;
    ctx.current_fn_fp = f.fp.as_str();
    let res = (|| -> Result<(), AionDiagnostic> {
        let tier = ctx.opts.tier_for(&f.id);
        ctx.div_u_vars.clear();
        ctx.proved_mul_vars.clear();
        ctx.mut_vars.clear();
        let sig = format_fn_signature(f);
        let is_unit = f.output.ty == Type::Unit;
        let has_loop = contains_loop(&f.body);

        let mut env: Vec<(String, Type)> = f
            .inputs
            .iter()
            .map(|p| (p.name.clone(), p.ty.clone()))
            .collect();

        let _ = writeln!(out, "{sig} noexcept {{");
        if tier == CodegenTier::Tier1SmtProved && f.fp == "reassociative" {
            out.push_str("#if defined(__clang__)\n");
            out.push_str("#pragma clang fp contract(fast)\n");
            out.push_str("#endif\n");
        }

        // Bind __restrict pointer aliases for disjoint SliceMut params on Tier-1.
        if tier == CodegenTier::Tier1SmtProved {
            for p in &f.inputs {
                if let Type::SliceMut { elem } = &p.ty {
                    let elem_cpp = cpp_type(elem);
                    let pname = mangle_var(&p.name);
                    let _ = writeln!(
                        out,
                        "    [[maybe_unused]] {elem_cpp}* __restrict __rptr_{pname} = {pname}.ptr;"
                    );
                }
            }
        }

        // Emit @requires checks according to tier (keep bounds checks ON inside contracts!).
        ctx.in_contract = true;
        for req in &f.requires {
            let req_cpp = emit_expr(ctx, &f.id, tier, req, &env)?;
            match tier {
                CodegenTier::Tier1SmtProved => {
                    if !req_cpp.contains("aion_rt::trap_")
                        && !req_cpp.contains("aion_rt::index_")
                        && !req_cpp.contains("aion_rt::vload")
                    {
                        let _ = writeln!(out, "    [[assume({req_cpp})]];");
                    } else {
                        let _ = writeln!(out, "    // @tier1-proved requires (trap-helper elided)");
                    }
                }
                CodegenTier::Tier2FuzzSanitized => {
                    let req_cond = strip_outer_parens(&req_cpp);
                    let _ = writeln!(out, "    if (!({req_cond})) __builtin_trap();");
                }
            }
        }
        ctx.in_contract = false;

        if !is_unit {
            let ret_ty = cpp_type(&f.output.ty);
            let _ = writeln!(out, "    {ret_ty} __aion_ret{{}};");
        }
        if has_loop {
            out.push_str("    [[maybe_unused]] bool __returning = false;\n");
        }
        out.push_str("    do {\n");
        let _ = writeln!(out, "#line {line} \"{escaped_src}\"");
        emit_stmt(ctx, out, &f.id, tier, &f.body, !is_unit, true, 0, 2, &mut env)?;
        out.push_str("    } while (false);\n");

        // Emit @ensures checks according to tier.
        if !f.ensures.is_empty() {
            let mut ens_env = env.clone();
            if !is_unit {
                let ret_ty = cpp_type(&f.output.ty);
                let out_var = mangle_var(&f.output.name);
                let _ = writeln!(
                    out,
                    "    [[maybe_unused]] const {ret_ty}& {out_var} = __aion_ret;"
                );
                ens_env.push((f.output.name.clone(), f.output.ty.clone()));
            }
            ctx.in_contract = true;
            for ens in &f.ensures {
                let ens_cpp = emit_expr(ctx, &f.id, tier, ens, &ens_env)?;
                match tier {
                    CodegenTier::Tier1SmtProved => {
                        if !ens_cpp.contains("aion_rt::trap_")
                            && !ens_cpp.contains("aion_rt::index_")
                            && !ens_cpp.contains("aion_rt::vload")
                        {
                            let _ = writeln!(out, "    [[assume({ens_cpp})]];");
                        } else {
                            let _ = writeln!(out, "    // @tier1-proved ensures (trap-helper elided)");
                        }
                    }
                    CodegenTier::Tier2FuzzSanitized => {
                        let ens_cond = strip_outer_parens(&ens_cpp);
                        let _ = writeln!(out, "    if (!({ens_cond})) __builtin_trap();");
                    }
                }
            }
            ctx.in_contract = false;
        }

        if !is_unit {
            out.push_str("    return __aion_ret;\n");
        }
        out.push_str("}\n");
        Ok(())
    })();
    ctx.current_fn_fp = prev_fp;
    res
}

#[allow(clippy::too_many_arguments)]
fn emit_stmt(
    ctx: &mut CppCtx<'_>,
    out: &mut String,
    fn_id: &str,
    tier: CodegenTier,
    expr: &Expr,
    has_ret: bool,
    is_tail: bool,
    loop_depth: usize,
    indent: usize,
    env: &mut Vec<(String, Type)>,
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
            let val_cpp = emit_expr(ctx, fn_id, tier, val, env)?;
            let mut prev_mut = None;
            if *ty == Type::Unit {
                if !matches!(val.as_ref(), Expr::Unit) {
                    let _ = writeln!(out, "{pad}static_cast<void>({val_cpp});");
                }
            } else {
                let var_name = mangle_var(name);
                let ty_cpp = cpp_type(ty);
                let mut_kw = if *is_mut { "" } else { "const " };
                let _ = writeln!(
                    out,
                    "{pad}[[maybe_unused]] {mut_kw}{ty_cpp} {var_name} = {val_cpp};"
                );
                if !*is_mut && is_unsigned_int_type(ty) {
                    if let Some(k) = match_div_u_const(val) {
                        ctx.div_u_vars.insert(name.clone(), k);
                    }
                } else {
                    ctx.div_u_vars.remove(name);
                }
                prev_mut = Some(ctx.mut_vars.insert(name.clone(), *is_mut));
                env.push((name.clone(), ty.clone()));
            }
            if !matches!(body.as_ref(), Expr::Unit) {
                emit_stmt(ctx, out, fn_id, tier, body, has_ret, is_tail, loop_depth, indent, env)?;
            }
            if *ty != Type::Unit {
                env.pop();
                if let Some(Some(old_mut)) = prev_mut {
                    ctx.mut_vars.insert(name.clone(), old_mut);
                } else {
                    ctx.mut_vars.remove(name);
                }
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
            let target_cpp = mangle_var(target);
            let lhs = match field {
                Some(f) => format!("{target_cpp}.{}", mangle_var(f)),
                None => target_cpp,
            };
            let val_cpp = emit_expr(ctx, fn_id, tier, val, env)?;
            if let Some(idx_expr) = index {
                let idx_cpp = emit_expr(ctx, fn_id, tier, idx_expr, env)?;
                let check = ctx.in_contract || !ctx.opts.bounds_proved_nodes.contains(fn_id);
                let _ = writeln!(
                    out,
                    "{pad}aion_rt::index_set<{check}>({lhs}, static_cast<std::size_t>({idx_cpp}), {val_cpp});"
                );
            } else {
                let _ = writeln!(out, "{pad}{lhs} = {val_cpp};");
            }
            if !matches!(body.as_ref(), Expr::Unit) {
                emit_stmt(ctx, out, fn_id, tier, body, has_ret, is_tail, loop_depth, indent, env)?;
            }
            Ok(())
        }
        Expr::Return(inner) => {
            if has_ret {
                let inner_cpp = emit_expr(ctx, fn_id, tier, inner, env)?;
                let _ = writeln!(out, "{pad}__aion_ret = {inner_cpp};");
            } else if !matches!(inner.as_ref(), Expr::Unit) {
                let inner_cpp = emit_expr(ctx, fn_id, tier, inner, env)?;
                let _ = writeln!(out, "{pad}static_cast<void>({inner_cpp});");
            }
            if loop_depth > 0 {
                let _ = writeln!(out, "{pad}__returning = true;");
            }
            let _ = writeln!(out, "{pad}break;");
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
            let cond_cpp = emit_expr(ctx, fn_id, tier, cond, env)?;
            match tier {
                CodegenTier::Tier1SmtProved => {
                    if !cond_cpp.contains("aion_rt::trap_") && !cond_cpp.contains("aion_rt::index_") {
                        let _ = writeln!(out, "{pad}[[assume({cond_cpp})]];");
                    } else {
                        let _ = writeln!(out, "{pad}// @tier1-proved assert (trap-helper elided)");
                    }
                }
                CodegenTier::Tier2FuzzSanitized => {
                    let cond_str = strip_outer_parens(&cond_cpp);
                    let _ = writeln!(out, "{pad}if (!({cond_str})) __builtin_trap();");
                }
            }
            Ok(())
        }
        Expr::Unreachable => {
            match tier {
                CodegenTier::Tier1SmtProved => {
                    let _ = writeln!(out, "{pad}__builtin_unreachable();");
                }
                CodegenTier::Tier2FuzzSanitized => {
                    let _ = writeln!(out, "{pad}__builtin_trap();");
                }
            }
            Ok(())
        }
        Expr::If {
            cond,
            then_branch,
            else_branch,
        } => {
            let cond_cpp = emit_expr(ctx, fn_id, tier, cond, env)?;
            let cond_str = strip_outer_parens(&cond_cpp);
            let _ = writeln!(out, "{pad}if ({cond_str}) {{");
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
                )?;
            }
            let _ = writeln!(out, "{pad}}}");
            Ok(())
        }
        Expr::Match { scrutinee, arms } => {
            emit_match_stmt(
                ctx,
                out,
                fn_id,
                tier,
                scrutinee,
                arms,
                has_ret,
                is_tail,
                loop_depth,
                indent,
                env,
            )
        }
        Expr::ForRange {
            var,
            ty,
            start,
            end,
            step,
            unroll,
            body,
            ..
        } => {
            emit_for_range_stmt(
                ctx,
                out,
                fn_id,
                tier,
                var,
                ty,
                start,
                end,
                step.as_deref(),
                *unroll,
                body,
                has_ret,
                loop_depth,
                indent,
                env,
            )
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
            let cond_cpp = emit_expr(ctx, fn_id, tier, cond, env)?;
            let cond_str = strip_outer_parens(&cond_cpp);
            if tier == CodegenTier::Tier2FuzzSanitized {
                let _ = writeln!(out, "{pad}std::uint32_t {fuel_name} = {fuel_val}u;");
            }
            let _ = writeln!(out, "{pad}while ({cond_str}) {{");
            if tier == CodegenTier::Tier2FuzzSanitized {
                let _ = writeln!(
                    out,
                    "{pad}    if ({fuel_name} == 0u) __builtin_trap();"
                );
                let _ = writeln!(out, "{pad}    --{fuel_name};");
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
            )?;
            let _ = writeln!(out, "{pad}}}");
            let _ = writeln!(out, "{pad}if (__returning) break;");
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
                )?;
            }
            Ok(())
        }
        other => {
            let val_cpp = emit_expr(ctx, fn_id, tier, other, env)?;
            if is_tail && has_ret {
                let _ = writeln!(out, "{pad}__aion_ret = {val_cpp};");
                if loop_depth > 0 {
                    let _ = writeln!(out, "{pad}__returning = true;");
                }
                let _ = writeln!(out, "{pad}break;");
            } else {
                let _ = writeln!(out, "{pad}static_cast<void>({val_cpp});");
            }
            Ok(())
        }
    }
}

struct ByteCopyBase<'a> {
    expr: &'a Expr,
    add_ty: &'a Type,
}

struct ByteCopyLoop<'a> {
    src_name: &'a str,
    dst_name: &'a str,
    src_base: Option<ByteCopyBase<'a>>,
    dst_base: Option<ByteCopyBase<'a>>,
}

fn is_u8_slice_or_mut(ty: &Type) -> bool {
    matches!(ty, Type::Slice { elem } | Type::SliceMut { elem } if elem.as_ref() == &Type::U8)
}

fn is_u8_slice_mut(ty: &Type) -> bool {
    matches!(ty, Type::SliceMut { elem } if elem.as_ref() == &Type::U8)
}

fn unwrap_single_seq(mut expr: &Expr) -> &Expr {
    loop {
        match expr {
            Expr::Seq { stmts, tail: None } if stmts.len() == 1 => expr = &stmts[0],
            Expr::Seq {
                stmts,
                tail: Some(t),
            } if stmts.is_empty() => expr = t.as_ref(),
            _ => return expr,
        }
    }
}

fn is_pure_copy_base_expr(
    expr: &Expr,
    var: &str,
    src_name: &str,
    dst_name: &str,
    blocked_names: &[&str],
    env: &[(String, Type)],
) -> Option<Type> {
    match expr {
        Expr::Lit(
            lit @ (ScalarLit::U8(_) | ScalarLit::U16(_) | ScalarLit::U32(_) | ScalarLit::U64(_)),
        ) => Some(scalar_lit_type(lit)),
        Expr::Ref(name) => {
            if name == var
                || name == src_name
                || name == dst_name
                || blocked_names.contains(&name.as_str())
            {
                return None;
            }
            let ty = env
                .iter()
                .rev()
                .find(|(n, _)| n == name)
                .map(|(_, t)| t.clone())?;
            if is_unsigned_int_type(&ty) {
                Some(ty)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn extract_base_plus_var<'a>(
    expr: &'a Expr,
    var: &str,
    var_ty: &Type,
    src_name: &str,
    dst_name: &str,
    blocked_names: &[&str],
    env: &[(String, Type)],
) -> Option<Option<ByteCopyBase<'a>>> {
    if let Expr::Ref(name) = expr {
        if name == var {
            return Some(None);
        }
        return None;
    }
    let Expr::ScalarAlu {
        op,
        ty,
        args,
        overflow,
        ..
    } = expr
    else {
        return None;
    };
    if op != "add"
        || args.len() != 2
        || !is_unsigned_int_type(ty)
        || !matches!(overflow.as_deref(), None | Some("trap"))
        || int_bit_width(var_ty) > int_bit_width(ty)
    {
        return None;
    }
    let base_expr = if matches!(&args[0], Expr::Ref(r) if r == var) {
        &args[1]
    } else if matches!(&args[1], Expr::Ref(r) if r == var) {
        &args[0]
    } else {
        return None;
    };
    let base_ty = is_pure_copy_base_expr(base_expr, var, src_name, dst_name, blocked_names, env)?;
    if int_bit_width(&base_ty) > int_bit_width(ty) {
        return None;
    }
    Some(Some(ByteCopyBase {
        expr: base_expr,
        add_ty: ty,
    }))
}

fn resolve_copy_idx<'a>(idx: &'a Expr, idx_lets: &[(&'a str, &'a Expr)]) -> &'a Expr {
    if let Expr::Ref(name) = idx {
        if let Some((_, rhs)) = idx_lets.iter().rev().find(|(n, _)| *n == name.as_str()) {
            return rhs;
        }
    }
    idx
}

fn match_byte_copy_loop<'a>(
    var: &str,
    ty: &Type,
    _start: &Expr,
    _end: &Expr,
    step: Option<&Expr>,
    body: &'a Expr,
    env: &[(String, Type)],
) -> Option<ByteCopyLoop<'a>> {
    if !is_unsigned_int_type(ty) {
        return None;
    }
    if let Some(step_expr) = step {
        if uint_const_val(step_expr) != Some(1) {
            return None;
        }
    }

    // Peel up to 2 leading immutable `let idx = alu::add(base, var)` bindings.
    let mut cur = unwrap_single_seq(body);
    let mut idx_lets: Vec<(&'a str, &'a Expr)> = Vec::new();
    let mut blocked_names: Vec<&'a str> = Vec::new();
    while idx_lets.len() < 2 {
        let Expr::Let {
            name,
            is_mut: false,
            ty: let_ty,
            val,
            body: next,
        } = cur
        else {
            break;
        };
        if !is_unsigned_int_type(let_ty) || name == var {
            break;
        }
        if !matches!(
            val.as_ref(),
            Expr::ScalarAlu { op, ty: alu_ty, args, overflow, .. }
                if op == "add"
                    && args.len() == 2
                    && is_unsigned_int_type(alu_ty)
                    && matches!(overflow.as_deref(), None | Some("trap"))
        ) {
            break;
        }
        idx_lets.push((name.as_str(), val.as_ref()));
        blocked_names.push(name.as_str());
        cur = unwrap_single_seq(next);
    }

    // Match Form 1 (`let tmp: u8 = src[src_idx]: u8; set dst[dst_idx] = tmp;`)
    // or Form 2 (`set dst[dst_idx] = src[src_idx]: u8;`).
    let (src_name, src_idx_raw, dst_name, dst_idx_raw, tmp_name) = match cur {
        Expr::Let {
            name: tmp,
            is_mut: false,
            ty: tmp_ty,
            val,
            body: next,
        } if *tmp_ty == Type::U8 => {
            let Expr::IndexGet {
                base,
                index,
                elem_type,
            } = val.as_ref()
            else {
                return None;
            };
            if *elem_type != Type::U8 {
                return None;
            }
            let Expr::Ref(src_name) = base.as_ref() else {
                return None;
            };
            let Expr::SetMut {
                target: dst_name,
                field: None,
                index: Some(dst_idx),
                val: set_val,
                body: set_body,
            } = unwrap_single_seq(next)
            else {
                return None;
            };
            if !matches!(set_val.as_ref(), Expr::Ref(r) if r == tmp)
                || !matches!(unwrap_single_seq(set_body), Expr::Unit)
            {
                return None;
            }
            (
                src_name.as_str(),
                index.as_ref(),
                dst_name.as_str(),
                dst_idx.as_ref(),
                Some(tmp.as_str()),
            )
        }
        Expr::SetMut {
            target: dst_name,
            field: None,
            index: Some(dst_idx),
            val,
            body: set_body,
        } => {
            if !matches!(unwrap_single_seq(set_body), Expr::Unit) {
                return None;
            }
            let Expr::IndexGet {
                base,
                index,
                elem_type,
            } = val.as_ref()
            else {
                return None;
            };
            if *elem_type != Type::U8 {
                return None;
            }
            let Expr::Ref(src_name) = base.as_ref() else {
                return None;
            };
            (
                src_name.as_str(),
                index.as_ref(),
                dst_name.as_str(),
                dst_idx.as_ref(),
                None,
            )
        }
        _ => return None,
    };

    if src_name == var || dst_name == var {
        return None;
    }
    if blocked_names.contains(&src_name) || blocked_names.contains(&dst_name) {
        return None;
    }
    if let Some(tmp) = tmp_name {
        if tmp == var || tmp == src_name || tmp == dst_name {
            return None;
        }
        blocked_names.push(tmp);
    }

    let src_ty = env.iter().rev().find(|(n, _)| n == src_name).map(|(_, t)| t)?;
    let dst_ty = env.iter().rev().find(|(n, _)| n == dst_name).map(|(_, t)| t)?;
    if !is_u8_slice_or_mut(src_ty) || !is_u8_slice_mut(dst_ty) {
        return None;
    }

    // Every peeled index `let` must actually be consumed by `src_idx_raw` or `dst_idx_raw`
    // so an unused trapping `alu::add` is never silently elided.
    for (let_name, _) in &idx_lets {
        let used = matches!(src_idx_raw, Expr::Ref(r) if r == let_name)
            || matches!(dst_idx_raw, Expr::Ref(r) if r == let_name);
        if !used {
            return None;
        }
    }

    let src_idx = resolve_copy_idx(src_idx_raw, &idx_lets);
    let dst_idx = resolve_copy_idx(dst_idx_raw, &idx_lets);
    let src_base =
        extract_base_plus_var(src_idx, var, ty, src_name, dst_name, &blocked_names, env)?;
    let dst_base =
        extract_base_plus_var(dst_idx, var, ty, src_name, dst_name, &blocked_names, env)?;

    Some(ByteCopyLoop {
        src_name,
        dst_name,
        src_base,
        dst_base,
    })
}

#[allow(clippy::too_many_arguments)]
fn emit_byte_copy_loop(
    ctx: &mut CppCtx<'_>,
    out: &mut String,
    fn_id: &str,
    tier: CodegenTier,
    ty: &Type,
    start: &Expr,
    end: &Expr,
    matched: &ByteCopyLoop<'_>,
    indent: usize,
    env: &[(String, Type)],
) -> Result<(), AionDiagnostic> {
    let pad = "    ".repeat(indent);
    let inner_pad = "    ".repeat(indent + 1);
    let body_pad = "    ".repeat(indent + 2);
    let ty_cpp = cpp_type(ty);
    let src_cpp = mangle_var(matched.src_name);
    let dst_cpp = mangle_var(matched.dst_name);
    let start_cpp = emit_expr(ctx, fn_id, tier, start, env)?;
    let end_cpp = emit_expr(ctx, fn_id, tier, end, env)?;

    let cid = ctx.tmp_counter;
    ctx.tmp_counter += 1;
    let st_v = format!("__aion_cp_st_{cid}");
    let en_v = format!("__aion_cp_en_{cid}");
    let s_v = format!("__aion_cp_s_{cid}");
    let e_v = format!("__aion_cp_e_{cid}");
    let n_v = format!("__aion_cp_n_{cid}");
    let sb_v = format!("__aion_cp_sb_{cid}");
    let db_v = format!("__aion_cp_db_{cid}");

    let _ = writeln!(out, "{pad}{{");
    let _ = writeln!(out, "{inner_pad}const {ty_cpp} {st_v} = {start_cpp};");
    let _ = writeln!(out, "{inner_pad}const {ty_cpp} {en_v} = {end_cpp};");
    let _ = writeln!(out, "{inner_pad}if ({st_v} < {en_v}) {{");
    let _ = writeln!(
        out,
        "{body_pad}const std::size_t {s_v} = static_cast<std::size_t>({st_v});"
    );
    let _ = writeln!(
        out,
        "{body_pad}const std::size_t {e_v} = static_cast<std::size_t>({en_v});"
    );
    let _ = writeln!(out, "{body_pad}const std::size_t {n_v} = {e_v} - {s_v};");

    let sb_expr = if let Some(base) = &matched.src_base {
        let base_cpp = emit_expr(ctx, fn_id, tier, base.expr, env)?;
        let add_ty_cpp = cpp_type(base.add_ty);
        let raw_v = format!("__aion_cp_bs_raw_{cid}");
        let last_v = format!("__aion_cp_last_s_{cid}");
        let bs_v = format!("__aion_cp_bs_{cid}");
        let _ = writeln!(
            out,
            "{body_pad}const {add_ty_cpp} {raw_v} = static_cast<{add_ty_cpp}>({base_cpp});"
        );
        let _ = writeln!(
            out,
            "{body_pad}const {add_ty_cpp} {last_v} = static_cast<{add_ty_cpp}>({en_v} - static_cast<{ty_cpp}>(1));"
        );
        let _ = writeln!(
            out,
            "{body_pad}if ({raw_v} > static_cast<{add_ty_cpp}>(std::numeric_limits<{add_ty_cpp}>::max() - {last_v})) {{ __builtin_trap(); }}"
        );
        let _ = writeln!(
            out,
            "{body_pad}const std::size_t {bs_v} = static_cast<std::size_t>({raw_v});"
        );
        Some(bs_v)
    } else {
        None
    };

    let db_expr = if let Some(base) = &matched.dst_base {
        let base_cpp = emit_expr(ctx, fn_id, tier, base.expr, env)?;
        let add_ty_cpp = cpp_type(base.add_ty);
        let raw_v = format!("__aion_cp_bd_raw_{cid}");
        let last_v = format!("__aion_cp_last_d_{cid}");
        let bd_v = format!("__aion_cp_bd_{cid}");
        let _ = writeln!(
            out,
            "{body_pad}const {add_ty_cpp} {raw_v} = static_cast<{add_ty_cpp}>({base_cpp});"
        );
        let _ = writeln!(
            out,
            "{body_pad}const {add_ty_cpp} {last_v} = static_cast<{add_ty_cpp}>({en_v} - static_cast<{ty_cpp}>(1));"
        );
        let _ = writeln!(
            out,
            "{body_pad}if ({raw_v} > static_cast<{add_ty_cpp}>(std::numeric_limits<{add_ty_cpp}>::max() - {last_v})) {{ __builtin_trap(); }}"
        );
        let _ = writeln!(
            out,
            "{body_pad}const std::size_t {bd_v} = static_cast<std::size_t>({raw_v});"
        );
        Some(bd_v)
    } else {
        None
    };

    let mut null_and_base_checks = Vec::with_capacity(6);
    null_and_base_checks.push(format!("{src_cpp}.ptr == nullptr"));
    if matched.src_name != matched.dst_name {
        null_and_base_checks.push(format!("{dst_cpp}.ptr == nullptr"));
    }
    null_and_base_checks.push(format!("{s_v} > {src_cpp}.len"));
    if let Some(bs_v) = &sb_expr {
        null_and_base_checks.push(format!("{bs_v} > {src_cpp}.len - {s_v}"));
    }
    if matched.src_name != matched.dst_name {
        null_and_base_checks.push(format!("{s_v} > {dst_cpp}.len"));
    }
    if let Some(bd_v) = &db_expr {
        null_and_base_checks.push(format!("{bd_v} > {dst_cpp}.len - {s_v}"));
    }
    let _ = writeln!(
        out,
        "{body_pad}if ({}) {{ __builtin_trap(); }}",
        null_and_base_checks.join(" || ")
    );

    if let Some(bs_v) = &sb_expr {
        let _ = writeln!(out, "{body_pad}const std::size_t {sb_v} = {bs_v} + {s_v};");
    } else {
        let _ = writeln!(out, "{body_pad}const std::size_t {sb_v} = {s_v};");
    }
    if let Some(bd_v) = &db_expr {
        let _ = writeln!(out, "{body_pad}const std::size_t {db_v} = {bd_v} + {s_v};");
    } else {
        let _ = writeln!(out, "{body_pad}const std::size_t {db_v} = {s_v};");
    }

    let _ = writeln!(
        out,
        "{body_pad}if ({sb_v} > {src_cpp}.len || {n_v} > {src_cpp}.len - {sb_v} || {db_v} > {dst_cpp}.len || {n_v} > {dst_cpp}.len - {db_v}) {{ __builtin_trap(); }}"
    );

    if matched.src_name == matched.dst_name {
        let i_v = format!("__aion_cp_i_{cid}");
        let _ = writeln!(
            out,
            "{body_pad}if ({db_v} <= {sb_v} || ({db_v} - {sb_v}) >= {n_v}) {{"
        );
        let _ = writeln!(
            out,
            "{body_pad}    std::memmove({dst_cpp}.ptr + {db_v}, {src_cpp}.ptr + {sb_v}, {n_v});"
        );
        let _ = writeln!(out, "{body_pad}}} else {{");
        let _ = writeln!(out, "{body_pad}    if (({db_v} - {sb_v}) == 1u) {{");
        let _ = writeln!(
            out,
            "{body_pad}        std::memset({dst_cpp}.ptr + {db_v}, {dst_cpp}.ptr[{sb_v}], {n_v});"
        );
        let _ = writeln!(out, "{body_pad}    }} else {{");
        let _ = writeln!(
            out,
            "{body_pad}        for (std::size_t {i_v} = 0; {i_v} < {n_v}; ++{i_v}) {{"
        );
        let _ = writeln!(
            out,
            "{body_pad}            {dst_cpp}.ptr[{db_v} + {i_v}] = {src_cpp}.ptr[{sb_v} + {i_v}];"
        );
        let _ = writeln!(out, "{body_pad}        }}");
        let _ = writeln!(out, "{body_pad}    }}");
        let _ = writeln!(out, "{body_pad}}}");
    } else {
        let _ = writeln!(
            out,
            "{body_pad}std::memmove({dst_cpp}.ptr + {db_v}, {src_cpp}.ptr + {sb_v}, {n_v});"
        );
    }

    let _ = writeln!(out, "{inner_pad}}}");
    let _ = writeln!(out, "{pad}}}");
    ctx.emitted_memmove = true;
    Ok(())
}

struct F32DotProductLoop<'a> {
    acc_name: &'a str,
    a_name: &'a str,
    b_name: &'a str,
}

enum DotLetRhs<'a> {
    Load { slice: &'a str },
    Mul { lhs: &'a Expr, rhs: &'a Expr },
}

struct DotLet<'a> {
    name: &'a str,
    rhs: DotLetRhs<'a>,
}

fn is_f32_slice_or_mut(ty: &Type) -> bool {
    matches!(ty, Type::Slice { elem } | Type::SliceMut { elem } if elem.as_ref() == &Type::F32)
}

fn is_f32_slice_mut(ty: &Type) -> bool {
    matches!(ty, Type::SliceMut { elem } if elem.as_ref() == &Type::F32)
}

fn match_f32_index_get<'a>(expr: &'a Expr, var: &str) -> Option<&'a str> {
    let Expr::IndexGet {
        base,
        index,
        elem_type,
    } = expr
    else {
        return None;
    };
    if *elem_type != Type::F32 {
        return None;
    }
    let Expr::Ref(slice_name) = base.as_ref() else {
        return None;
    };
    if !matches!(index.as_ref(), Expr::Ref(idx_var) if idx_var == var) {
        return None;
    }
    Some(slice_name.as_str())
}

fn resolve_dot_operand<'a>(
    expr: &'a Expr,
    var: &str,
    lets: &[DotLet<'a>],
    max_let_idx: usize,
    used: &mut [bool],
) -> Option<&'a str> {
    if let Some(slice_name) = match_f32_index_get(expr, var) {
        if lets.iter().any(|l| l.name == slice_name) {
            return None;
        }
        return Some(slice_name);
    }
    let Expr::Ref(r) = expr else {
        return None;
    };
    let (idx, bound) = lets[..max_let_idx]
        .iter()
        .enumerate()
        .rev()
        .find(|(_, l)| l.name == r.as_str())?;
    let DotLetRhs::Load { slice } = bound.rhs else {
        return None;
    };
    if lets.iter().any(|l| l.name == slice) {
        return None;
    }
    used[idx] = true;
    Some(slice)
}

fn match_f32_dot_product_loop<'a>(
    var: &str,
    ty: &Type,
    step: Option<&Expr>,
    body: &'a Expr,
    env: &[(String, Type)],
) -> Option<F32DotProductLoop<'a>> {
    if !is_unsigned_int_type(ty) {
        return None;
    }
    if let Some(step_expr) = step {
        if uint_const_val(step_expr) != Some(1) {
            return None;
        }
    }

    // Peel up to 2 immutable f32 slice loads and at most 1 immutable f32 product binding.
    let mut cur = unwrap_single_seq(body);
    let mut lets: Vec<DotLet<'a>> = Vec::new();
    let mut load_count = 0usize;
    let mut mul_count = 0usize;
    while lets.len() < 3 {
        let Expr::Let {
            name,
            is_mut: false,
            ty: let_ty,
            val,
            body: next,
        } = cur
        else {
            break;
        };
        if *let_ty != Type::F32
            || name == var
            || lets.iter().any(|l| l.name == name.as_str())
        {
            break;
        }
        if let Some(slice_name) = match_f32_index_get(val.as_ref(), var) {
            if load_count >= 2 {
                break;
            }
            lets.push(DotLet {
                name: name.as_str(),
                rhs: DotLetRhs::Load { slice: slice_name },
            });
            load_count += 1;
            cur = unwrap_single_seq(next);
        } else if let Expr::ScalarAlu {
            op,
            ty: alu_ty,
            args,
            ..
        } = val.as_ref()
        {
            if mul_count >= 1
                || !matches!(op.as_str(), "mul" | "fmul")
                || *alu_ty != Type::F32
                || args.len() != 2
            {
                break;
            }
            lets.push(DotLet {
                name: name.as_str(),
                rhs: DotLetRhs::Mul {
                    lhs: &args[0],
                    rhs: &args[1],
                },
            });
            mul_count += 1;
            cur = unwrap_single_seq(next);
        } else {
            break;
        }
    }

    // Body must terminate in a single `set acc = ...;` with unit continuation.
    let Expr::SetMut {
        target: acc_name,
        field: None,
        index: None,
        val: set_val,
        body: set_body,
    } = cur
    else {
        return None;
    };
    if !matches!(unwrap_single_seq(set_body), Expr::Unit) {
        return None;
    }
    if acc_name == var || lets.iter().any(|l| l.name == acc_name.as_str()) {
        return None;
    }

    let Expr::ScalarAlu {
        op,
        ty: set_ty,
        args,
        ..
    } = set_val.as_ref()
    else {
        return None;
    };
    if *set_ty != Type::F32 {
        return None;
    }

    let mut used = vec![false; lets.len()];
    let (a_name, b_name) = match op.as_str() {
        "fma" if args.len() == 3 => {
            if !matches!(&args[2], Expr::Ref(r) if r == acc_name) {
                return None;
            }
            let a = resolve_dot_operand(&args[0], var, &lets, lets.len(), &mut used)?;
            let b = resolve_dot_operand(&args[1], var, &lets, lets.len(), &mut used)?;
            (a, b)
        }
        "add" | "fadd" if args.len() == 2 => {
            let prod_expr = if matches!(&args[0], Expr::Ref(r) if r == acc_name) {
                &args[1]
            } else if matches!(&args[1], Expr::Ref(r) if r == acc_name) {
                &args[0]
            } else {
                return None;
            };
            match prod_expr {
                Expr::ScalarAlu {
                    op: mul_op,
                    ty: mul_ty,
                    args: mul_args,
                    ..
                } if matches!(mul_op.as_str(), "mul" | "fmul")
                    && *mul_ty == Type::F32
                    && mul_args.len() == 2 =>
                {
                    let a = resolve_dot_operand(&mul_args[0], var, &lets, lets.len(), &mut used)?;
                    let b = resolve_dot_operand(&mul_args[1], var, &lets, lets.len(), &mut used)?;
                    (a, b)
                }
                Expr::Ref(p_name) => {
                    let (p_idx, p_let) = lets
                        .iter()
                        .enumerate()
                        .rev()
                        .find(|(_, l)| l.name == p_name.as_str())?;
                    let DotLetRhs::Mul { lhs, rhs } = p_let.rhs else {
                        return None;
                    };
                    used[p_idx] = true;
                    let a = resolve_dot_operand(lhs, var, &lets, p_idx, &mut used)?;
                    let b = resolve_dot_operand(rhs, var, &lets, p_idx, &mut used)?;
                    (a, b)
                }
                _ => return None,
            }
        }
        _ => return None,
    };

    // Every peeled immutable binding must be consumed so nothing is silently dropped.
    if !used.iter().all(|&u| u) {
        return None;
    }

    if a_name == var || b_name == var || a_name == acc_name.as_str() || b_name == acc_name.as_str()
    {
        return None;
    }

    let acc_ty = env
        .iter()
        .rev()
        .find(|(n, _)| n == acc_name)
        .map(|(_, t)| t)?;
    let a_ty = env.iter().rev().find(|(n, _)| n == a_name).map(|(_, t)| t)?;
    let b_ty = env.iter().rev().find(|(n, _)| n == b_name).map(|(_, t)| t)?;
    if *acc_ty != Type::F32 || !is_f32_slice_or_mut(a_ty) || !is_f32_slice_or_mut(b_ty) {
        return None;
    }

    Some(F32DotProductLoop {
        acc_name: acc_name.as_str(),
        a_name,
        b_name,
    })
}

#[allow(clippy::too_many_arguments)]
fn emit_f32_dot_product_loop(
    ctx: &mut CppCtx<'_>,
    out: &mut String,
    fn_id: &str,
    tier: CodegenTier,
    ty: &Type,
    start: &Expr,
    end: &Expr,
    matched: &F32DotProductLoop<'_>,
    indent: usize,
    env: &[(String, Type)],
) -> Result<(), AionDiagnostic> {
    ctx.needs_helpers = true;
    let pad = "    ".repeat(indent);
    let inner_pad = "    ".repeat(indent + 1);
    let body_pad = "    ".repeat(indent + 2);
    let loop_pad = "    ".repeat(indent + 3);
    let ty_cpp = cpp_type(ty);
    let acc_cpp = mangle_var(matched.acc_name);
    let a_cpp = mangle_var(matched.a_name);
    let b_cpp = mangle_var(matched.b_name);
    let start_cpp = emit_expr(ctx, fn_id, tier, start, env)?;
    let end_cpp = emit_expr(ctx, fn_id, tier, end, env)?;

    let cid = ctx.tmp_counter;
    ctx.tmp_counter += 1;
    let st_v = format!("__aion_dot_st_{cid}");
    let en_v = format!("__aion_dot_en_{cid}");
    let en_sz_v = format!("__aion_dot_en_sz_{cid}");
    let i_v = format!("__aion_dot_i_{cid}");
    let vacc_v = format!("__aion_dot_vacc_{cid}");

    let _ = writeln!(out, "{pad}{{");
    let _ = writeln!(out, "{inner_pad}const {ty_cpp} {st_v} = {start_cpp};");
    let _ = writeln!(out, "{inner_pad}const {ty_cpp} {en_v} = {end_cpp};");
    let _ = writeln!(out, "{inner_pad}if ({st_v} < {en_v}) {{");
    let _ = writeln!(
        out,
        "{body_pad}const std::size_t {en_sz_v} = static_cast<std::size_t>({en_v});"
    );
    if matched.a_name == matched.b_name {
        let _ = writeln!(
            out,
            "{body_pad}if ({a_cpp}.ptr == nullptr || {en_sz_v} > {a_cpp}.len) {{ __builtin_trap(); }}"
        );
    } else {
        let _ = writeln!(
            out,
            "{body_pad}if ({a_cpp}.ptr == nullptr || {b_cpp}.ptr == nullptr || {en_sz_v} > {a_cpp}.len || {en_sz_v} > {b_cpp}.len) {{ __builtin_trap(); }}"
        );
    }
    let _ = writeln!(
        out,
        "{body_pad}aion_rt::AionVec<float, 16> {vacc_v} = aion_rt::vsplat<float, 16>(0.0f);"
    );
    let _ = writeln!(
        out,
        "{body_pad}std::size_t {i_v} = static_cast<std::size_t>({st_v});"
    );
    let _ = writeln!(
        out,
        "{body_pad}for (; {en_sz_v} - {i_v} >= 16u; {i_v} += 16u) {{"
    );
    let _ = writeln!(
        out,
        "{loop_pad}{vacc_v} = aion_rt::vfma(aion_rt::vload<false, 16>({a_cpp}, {i_v}), aion_rt::vload<false, 16>({b_cpp}, {i_v}), {vacc_v});"
    );
    let _ = writeln!(out, "{body_pad}}}");
    let _ = writeln!(
        out,
        "{body_pad}{acc_cpp} = {acc_cpp} + aion_rt::vreduce_add({vacc_v});"
    );
    let _ = writeln!(out, "{body_pad}for (; {i_v} < {en_sz_v}; ++{i_v}) {{");
    let _ = writeln!(
        out,
        "{loop_pad}{acc_cpp} = {acc_cpp} + {a_cpp}.ptr[{i_v}] * {b_cpp}.ptr[{i_v}];"
    );
    let _ = writeln!(out, "{body_pad}}}");
    let _ = writeln!(out, "{inner_pad}}}");
    let _ = writeln!(out, "{pad}}}");
    Ok(())
}

struct ElementwiseF32Loop<'a> {
    dst_name: &'a str,
    rhs: &'a Expr,
    slices: Vec<&'a str>,
}

fn validate_elementwise_f32_expr<'a>(
    expr: &'a Expr,
    var: &str,
    dst_name: &str,
    env: &[(String, Type)],
    mut_vars: &BTreeMap<String, bool>,
    slices: &mut Vec<&'a str>,
) -> bool {
    match expr {
        Expr::Lit(ScalarLit::F32Bits(_)) => true,
        Expr::Ref(name) => {
            if name == var || name == dst_name {
                return false;
            }
            if mut_vars.get(name.as_str()).copied().unwrap_or(false) {
                return false;
            }
            env.iter()
                .rev()
                .find(|(n, _)| n == name)
                .is_some_and(|(_, t)| *t == Type::F32)
        }
        Expr::IndexGet { .. } => {
            let Some(slice_name) = match_f32_index_get(expr, var) else {
                return false;
            };
            if slice_name == var {
                return false;
            }
            let Some((_, s_ty)) = env.iter().rev().find(|(n, _)| n == slice_name) else {
                return false;
            };
            if !is_f32_slice_or_mut(s_ty) {
                return false;
            }
            if !slices.contains(&slice_name) {
                slices.push(slice_name);
            }
            true
        }
        Expr::ScalarAlu {
            op,
            ty,
            args,
            overflow,
            ..
        } => {
            if *ty != Type::F32 || overflow.is_some() {
                return false;
            }
            let expected_arity = match op.as_str() {
                "add" | "sub" | "mul" | "div" | "min" | "max" => 2,
                "fma" => 3,
                "abs" | "sqrt" | "neg" => 1,
                _ => return false,
            };
            if args.len() != expected_arity {
                return false;
            }
            args.iter()
                .all(|a| validate_elementwise_f32_expr(a, var, dst_name, env, mut_vars, slices))
        }
        _ => false,
    }
}

fn match_elementwise_f32_loop<'a>(
    var: &str,
    ty: &Type,
    step: Option<&Expr>,
    body: &'a Expr,
    env: &[(String, Type)],
    mut_vars: &BTreeMap<String, bool>,
) -> Option<ElementwiseF32Loop<'a>> {
    if !is_unsigned_int_type(ty) {
        return None;
    }
    if let Some(step_expr) = step {
        if uint_const_val(step_expr) != Some(1) {
            return None;
        }
    }
    let Expr::SetMut {
        target: dst_name,
        field: None,
        index: Some(dst_idx),
        val: rhs,
        body: set_body,
    } = unwrap_single_seq(body)
    else {
        return None;
    };
    if !matches!(unwrap_single_seq(set_body), Expr::Unit) {
        return None;
    }
    if dst_name == var {
        return None;
    }
    if !matches!(dst_idx.as_ref(), Expr::Ref(idx_var) if idx_var == var) {
        return None;
    }
    let dst_ty = env
        .iter()
        .rev()
        .find(|(n, _)| n == dst_name)
        .map(|(_, t)| t)?;
    if !is_f32_slice_mut(dst_ty) {
        return None;
    }
    let mut slices = vec![dst_name.as_str()];
    if !validate_elementwise_f32_expr(
        rhs.as_ref(),
        var,
        dst_name.as_str(),
        env,
        mut_vars,
        &mut slices,
    ) {
        return None;
    }
    Some(ElementwiseF32Loop {
        dst_name: dst_name.as_str(),
        rhs: rhs.as_ref(),
        slices,
    })
}

fn emit_elementwise_f32_expr(
    expr: &Expr,
    fn_id: &str,
    var: &str,
    idx_var: &str,
) -> Result<String, AionDiagnostic> {
    match expr {
        Expr::Lit(ScalarLit::F32Bits(bits)) => Ok(emit_scalar_lit(&ScalarLit::F32Bits(*bits))),
        Expr::Ref(name) => Ok(mangle_var(name)),
        Expr::IndexGet { .. } => {
            if let Some(slice_name) = match_f32_index_get(expr, var) {
                Ok(format!("{}.ptr[{idx_var}]", mangle_var(slice_name)))
            } else {
                Err(codegen_diag(
                    "E_CODEGEN_INTERNAL",
                    fn_id,
                    "expected validated f32 slice load",
                ))
            }
        }
        Expr::ScalarAlu { op, args, .. } => match (op.as_str(), args.as_slice()) {
            ("add", [a, b]) => Ok(format!(
                "(({}) + ({}))",
                emit_elementwise_f32_expr(a, fn_id, var, idx_var)?,
                emit_elementwise_f32_expr(b, fn_id, var, idx_var)?
            )),
            ("sub", [a, b]) => Ok(format!(
                "(({}) - ({}))",
                emit_elementwise_f32_expr(a, fn_id, var, idx_var)?,
                emit_elementwise_f32_expr(b, fn_id, var, idx_var)?
            )),
            ("mul", [a, b]) => Ok(format!(
                "(({}) * ({}))",
                emit_elementwise_f32_expr(a, fn_id, var, idx_var)?,
                emit_elementwise_f32_expr(b, fn_id, var, idx_var)?
            )),
            ("div", [a, b]) => Ok(format!(
                "(({}) / ({}))",
                emit_elementwise_f32_expr(a, fn_id, var, idx_var)?,
                emit_elementwise_f32_expr(b, fn_id, var, idx_var)?
            )),
            ("min", [a, b]) => Ok(format!(
                "std::fmin({}, {})",
                emit_elementwise_f32_expr(a, fn_id, var, idx_var)?,
                emit_elementwise_f32_expr(b, fn_id, var, idx_var)?
            )),
            ("max", [a, b]) => Ok(format!(
                "std::fmax({}, {})",
                emit_elementwise_f32_expr(a, fn_id, var, idx_var)?,
                emit_elementwise_f32_expr(b, fn_id, var, idx_var)?
            )),
            ("fma", [a, b, c]) => Ok(format!(
                "std::fma({}, {}, {})",
                emit_elementwise_f32_expr(a, fn_id, var, idx_var)?,
                emit_elementwise_f32_expr(b, fn_id, var, idx_var)?,
                emit_elementwise_f32_expr(c, fn_id, var, idx_var)?
            )),
            ("abs", [a]) => Ok(format!(
                "std::fabs({})",
                emit_elementwise_f32_expr(a, fn_id, var, idx_var)?
            )),
            ("sqrt", [a]) => Ok(format!(
                "std::sqrt({})",
                emit_elementwise_f32_expr(a, fn_id, var, idx_var)?
            )),
            ("neg", [a]) => Ok(format!(
                "(-({}))",
                emit_elementwise_f32_expr(a, fn_id, var, idx_var)?
            )),
            _ => Err(codegen_diag(
                "E_CODEGEN_INTERNAL",
                fn_id,
                "expected validated elementwise f32 op",
            )),
        },
        _ => Err(codegen_diag(
            "E_CODEGEN_INTERNAL",
            fn_id,
            "expected validated elementwise f32 expr",
        )),
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_elementwise_f32_loop(
    ctx: &mut CppCtx<'_>,
    out: &mut String,
    fn_id: &str,
    tier: CodegenTier,
    var: &str,
    ty: &Type,
    start: &Expr,
    end: &Expr,
    matched: &ElementwiseF32Loop<'_>,
    indent: usize,
    env: &[(String, Type)],
) -> Result<(), AionDiagnostic> {
    ctx.needs_helpers = true;
    let pad = "    ".repeat(indent);
    let inner_pad = "    ".repeat(indent + 1);
    let body_pad = "    ".repeat(indent + 2);
    let loop_pad = "    ".repeat(indent + 3);
    let ty_cpp = cpp_type(ty);
    let dst_cpp = mangle_var(matched.dst_name);
    let start_cpp = emit_expr(ctx, fn_id, tier, start, env)?;
    let end_cpp = emit_expr(ctx, fn_id, tier, end, env)?;

    let cid = ctx.tmp_counter;
    ctx.tmp_counter += 1;
    let st_v = format!("__aion_ew_st_{cid}");
    let en_v = format!("__aion_ew_en_{cid}");
    let en_sz_v = format!("__aion_ew_en_sz_{cid}");
    let i_v = format!("__aion_ew_i_{cid}");
    let rhs_cpp = emit_elementwise_f32_expr(matched.rhs, fn_id, var, &i_v)?;

    let checks = matched
        .slices
        .iter()
        .map(|s| {
            let s_cpp = mangle_var(s);
            format!("{s_cpp}.ptr == nullptr || {en_sz_v} > {s_cpp}.len")
        })
        .collect::<Vec<_>>()
        .join(" || ");

    let _ = writeln!(out, "{pad}{{");
    let _ = writeln!(out, "{inner_pad}const {ty_cpp} {st_v} = {start_cpp};");
    let _ = writeln!(out, "{inner_pad}const {ty_cpp} {en_v} = {end_cpp};");
    let _ = writeln!(out, "{inner_pad}if ({st_v} < {en_v}) {{");
    let _ = writeln!(
        out,
        "{body_pad}const std::size_t {en_sz_v} = static_cast<std::size_t>({en_v});"
    );
    let _ = writeln!(out, "{body_pad}if ({checks}) {{ __builtin_trap(); }}");
    let _ = writeln!(out, "#if defined(__clang__)");
    let _ = writeln!(out, "{body_pad}#pragma clang loop vectorize(enable)");
    let _ = writeln!(out, "#endif");
    let _ = writeln!(
        out,
        "{body_pad}for (std::size_t {i_v} = static_cast<std::size_t>({st_v}); {i_v} < {en_sz_v}; ++{i_v}) {{"
    );
    let _ = writeln!(out, "{loop_pad}{dst_cpp}.ptr[{i_v}] = {rhs_cpp};");
    let _ = writeln!(out, "{body_pad}}}");
    let _ = writeln!(out, "{inner_pad}}}");
    let _ = writeln!(out, "{pad}}}");
    Ok(())
}

struct ElementwiseIntLoop<'a> {
    dst_name: &'a str,
    elem_ty: Type,
    rhs: &'a Expr,
    slices: Vec<&'a str>,
}

fn is_elementwise_int_type(ty: &Type) -> bool {
    matches!(ty, Type::U8 | Type::U32 | Type::I32)
}

fn is_int_slice_or_mut(ty: &Type, elem_ty: &Type) -> bool {
    matches!(ty, Type::Slice { elem } | Type::SliceMut { elem } if elem.as_ref() == elem_ty)
}

fn match_int_index_get<'a>(expr: &'a Expr, var: &str, elem_ty: &Type) -> Option<&'a str> {
    let Expr::IndexGet {
        base,
        index,
        elem_type,
    } = expr
    else {
        return None;
    };
    if elem_type != elem_ty {
        return None;
    }
    let Expr::Ref(slice_name) = base.as_ref() else {
        return None;
    };
    if !matches!(index.as_ref(), Expr::Ref(idx_var) if idx_var == var) {
        return None;
    }
    Some(slice_name.as_str())
}

fn is_matching_int_lit(lit: &ScalarLit, elem_ty: &Type) -> bool {
    matches!(
        (elem_ty, lit),
        (Type::U8, ScalarLit::U8(_))
            | (Type::U32, ScalarLit::U32(_))
            | (Type::I32, ScalarLit::I32(_))
    )
}

fn int_shift_const_val(expr: &Expr, elem_ty: &Type) -> Option<u32> {
    let bits = int_bit_width(elem_ty);
    let shift = match expr {
        Expr::Lit(ScalarLit::U8(v)) => u64::from(*v),
        Expr::Lit(ScalarLit::U16(v)) => u64::from(*v),
        Expr::Lit(ScalarLit::U32(v)) => u64::from(*v),
        Expr::Lit(ScalarLit::U64(v)) => *v,
        Expr::Lit(ScalarLit::I8(v)) if *v >= 0 => *v as u64,
        Expr::Lit(ScalarLit::I16(v)) if *v >= 0 => *v as u64,
        Expr::Lit(ScalarLit::I32(v)) if *v >= 0 => *v as u64,
        Expr::Lit(ScalarLit::I64(v)) if *v >= 0 => *v as u64,
        _ => return None,
    };
    if shift < u64::from(bits) {
        u32::try_from(shift).ok()
    } else {
        None
    }
}

fn validate_elementwise_int_expr<'a>(
    expr: &'a Expr,
    var: &str,
    dst_name: &str,
    elem_ty: &Type,
    env: &[(String, Type)],
    mut_vars: &BTreeMap<String, bool>,
    slices: &mut Vec<&'a str>,
) -> bool {
    match expr {
        Expr::Lit(lit) => is_matching_int_lit(lit, elem_ty),
        Expr::Ref(name) => {
            if name == var || name == dst_name {
                return false;
            }
            if mut_vars.get(name.as_str()).copied().unwrap_or(false) {
                return false;
            }
            env.iter()
                .rev()
                .find(|(n, _)| n == name)
                .is_some_and(|(_, t)| t == elem_ty)
        }
        Expr::IndexGet { .. } => {
            let Some(slice_name) = match_int_index_get(expr, var, elem_ty) else {
                return false;
            };
            if slice_name == var {
                return false;
            }
            let Some((_, s_ty)) = env.iter().rev().find(|(n, _)| n == slice_name) else {
                return false;
            };
            if !is_int_slice_or_mut(s_ty, elem_ty) {
                return false;
            }
            if !slices.contains(&slice_name) {
                slices.push(slice_name);
            }
            true
        }
        Expr::ScalarAlu {
            op,
            ty,
            args,
            overflow,
            ..
        } => {
            if ty != elem_ty || args.len() != 2 {
                return false;
            }
            match op.as_str() {
                "add" | "sub" | "mul" => {
                    overflow.as_deref() == Some("wrap")
                        && args.iter().all(|a| {
                            validate_elementwise_int_expr(
                                a, var, dst_name, elem_ty, env, mut_vars, slices,
                            )
                        })
                }
                "and" | "or" | "xor" => {
                    overflow.is_none()
                        && args.iter().all(|a| {
                            validate_elementwise_int_expr(
                                a, var, dst_name, elem_ty, env, mut_vars, slices,
                            )
                        })
                }
                "shl" | "shr_u" => {
                    overflow.is_none()
                        && int_shift_const_val(&args[1], elem_ty).is_some()
                        && validate_elementwise_int_expr(
                            &args[0], var, dst_name, elem_ty, env, mut_vars, slices,
                        )
                }
                _ => false,
            }
        }
        _ => false,
    }
}

fn match_elementwise_int_loop<'a>(
    var: &str,
    ty: &Type,
    step: Option<&Expr>,
    body: &'a Expr,
    env: &[(String, Type)],
    mut_vars: &BTreeMap<String, bool>,
) -> Option<ElementwiseIntLoop<'a>> {
    if !is_unsigned_int_type(ty) {
        return None;
    }
    if let Some(step_expr) = step {
        if uint_const_val(step_expr) != Some(1) {
            return None;
        }
    }
    let Expr::SetMut {
        target: dst_name,
        field: None,
        index: Some(dst_idx),
        val: rhs,
        body: set_body,
    } = unwrap_single_seq(body)
    else {
        return None;
    };
    if !matches!(unwrap_single_seq(set_body), Expr::Unit) {
        return None;
    }
    if dst_name == var {
        return None;
    }
    if !matches!(dst_idx.as_ref(), Expr::Ref(idx_var) if idx_var == var) {
        return None;
    }
    let elem_ty = match env.iter().rev().find(|(n, _)| n == dst_name).map(|(_, t)| t)? {
        Type::SliceMut { elem } if is_elementwise_int_type(elem.as_ref()) => {
            elem.as_ref().clone()
        }
        _ => return None,
    };
    let mut slices = vec![dst_name.as_str()];
    if !validate_elementwise_int_expr(
        rhs.as_ref(),
        var,
        dst_name.as_str(),
        &elem_ty,
        env,
        mut_vars,
        &mut slices,
    ) {
        return None;
    }
    Some(ElementwiseIntLoop {
        dst_name: dst_name.as_str(),
        elem_ty,
        rhs: rhs.as_ref(),
        slices,
    })
}

fn emit_elementwise_int_expr(
    expr: &Expr,
    fn_id: &str,
    var: &str,
    elem_ty: &Type,
    idx_var: &str,
) -> Result<String, AionDiagnostic> {
    let t_cpp = cpp_type(elem_ty);
    let u_cpp = unsigned_arith_type(elem_ty);
    let wrap_to_t = |expr_u: String| -> String {
        if t_cpp == u_cpp {
            expr_u
        } else {
            format!("static_cast<{t_cpp}>({expr_u})")
        }
    };
    match expr {
        Expr::Lit(lit) if is_matching_int_lit(lit, elem_ty) => Ok(emit_scalar_lit(lit)),
        Expr::Ref(name) => Ok(mangle_var(name)),
        Expr::IndexGet { .. } => {
            if let Some(slice_name) = match_int_index_get(expr, var, elem_ty) {
                Ok(format!("{}.ptr[{idx_var}]", mangle_var(slice_name)))
            } else {
                Err(codegen_diag(
                    "E_CODEGEN_INTERNAL",
                    fn_id,
                    "expected validated integer slice load",
                ))
            }
        }
        Expr::ScalarAlu {
            op,
            ty,
            args,
            overflow,
            ..
        } if ty == elem_ty => match (op.as_str(), args.as_slice(), overflow.as_deref()) {
            ("add" | "sub" | "mul", [a, b], Some("wrap")) => {
                let sym = match op.as_str() {
                    "add" => "+",
                    "sub" => "-",
                    _ => "*",
                };
                let lhs = emit_elementwise_int_expr(a, fn_id, var, elem_ty, idx_var)?;
                let rhs = emit_elementwise_int_expr(b, fn_id, var, elem_ty, idx_var)?;
                Ok(wrap_to_t(format!(
                    "(static_cast<{u_cpp}>({lhs}) {sym} static_cast<{u_cpp}>({rhs}))"
                )))
            }
            ("and" | "or" | "xor", [a, b], None) => {
                let sym = match op.as_str() {
                    "and" => "&",
                    "or" => "|",
                    _ => "^",
                };
                let lhs = emit_elementwise_int_expr(a, fn_id, var, elem_ty, idx_var)?;
                let rhs = emit_elementwise_int_expr(b, fn_id, var, elem_ty, idx_var)?;
                Ok(wrap_to_t(format!(
                    "(static_cast<{u_cpp}>({lhs}) {sym} static_cast<{u_cpp}>({rhs}))"
                )))
            }
            ("shl" | "shr_u", [a, b], None) => {
                let Some(shift) = int_shift_const_val(b, elem_ty) else {
                    return Err(codegen_diag(
                        "E_CODEGEN_INTERNAL",
                        fn_id,
                        "expected validated constant integer shift",
                    ));
                };
                let sym = if op == "shl" { "<<" } else { ">>" };
                let lhs = emit_elementwise_int_expr(a, fn_id, var, elem_ty, idx_var)?;
                Ok(wrap_to_t(format!(
                    "(static_cast<{u_cpp}>({lhs}) {sym} {shift}u)"
                )))
            }
            _ => Err(codegen_diag(
                "E_CODEGEN_INTERNAL",
                fn_id,
                "expected validated elementwise integer op",
            )),
        },
        _ => Err(codegen_diag(
            "E_CODEGEN_INTERNAL",
            fn_id,
            "expected validated elementwise integer expr",
        )),
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_elementwise_int_loop(
    ctx: &mut CppCtx<'_>,
    out: &mut String,
    fn_id: &str,
    tier: CodegenTier,
    var: &str,
    ty: &Type,
    start: &Expr,
    end: &Expr,
    matched: &ElementwiseIntLoop<'_>,
    indent: usize,
    env: &[(String, Type)],
) -> Result<(), AionDiagnostic> {
    ctx.needs_helpers = true;
    let pad = "    ".repeat(indent);
    let inner_pad = "    ".repeat(indent + 1);
    let body_pad = "    ".repeat(indent + 2);
    let loop_pad = "    ".repeat(indent + 3);
    let ty_cpp = cpp_type(ty);
    let dst_cpp = mangle_var(matched.dst_name);
    let start_cpp = emit_expr(ctx, fn_id, tier, start, env)?;
    let end_cpp = emit_expr(ctx, fn_id, tier, end, env)?;

    let cid = ctx.tmp_counter;
    ctx.tmp_counter += 1;
    let st_v = format!("__aion_ewi_st_{cid}");
    let en_v = format!("__aion_ewi_en_{cid}");
    let en_sz_v = format!("__aion_ewi_en_sz_{cid}");
    let i_v = format!("__aion_ewi_i_{cid}");
    let rhs_cpp = emit_elementwise_int_expr(matched.rhs, fn_id, var, &matched.elem_ty, &i_v)?;

    let checks = matched
        .slices
        .iter()
        .map(|s| {
            let s_cpp = mangle_var(s);
            format!("{s_cpp}.ptr == nullptr || {en_sz_v} > {s_cpp}.len")
        })
        .collect::<Vec<_>>()
        .join(" || ");

    let _ = writeln!(out, "{pad}{{");
    let _ = writeln!(out, "{inner_pad}const {ty_cpp} {st_v} = {start_cpp};");
    let _ = writeln!(out, "{inner_pad}const {ty_cpp} {en_v} = {end_cpp};");
    let _ = writeln!(out, "{inner_pad}if ({st_v} < {en_v}) {{");
    let _ = writeln!(
        out,
        "{body_pad}const std::size_t {en_sz_v} = static_cast<std::size_t>({en_v});"
    );
    let _ = writeln!(out, "{body_pad}if ({checks}) {{ __builtin_trap(); }}");
    let _ = writeln!(out, "#if defined(__clang__)");
    let _ = writeln!(out, "{body_pad}#pragma clang loop vectorize(enable)");
    let _ = writeln!(out, "#endif");
    let _ = writeln!(
        out,
        "{body_pad}for (std::size_t {i_v} = static_cast<std::size_t>({st_v}); {i_v} < {en_sz_v}; ++{i_v}) {{"
    );
    let _ = writeln!(out, "{loop_pad}{dst_cpp}.ptr[{i_v}] = {rhs_cpp};");
    let _ = writeln!(out, "{body_pad}}}");
    let _ = writeln!(out, "{inner_pad}}}");
    let _ = writeln!(out, "{pad}}}");
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum IntReductionOp {
    AddWrap,
    Xor,
    And,
    Or,
    MinU,
    MaxU,
    MinS,
    MaxS,
}

struct IntReductionLoop<'a> {
    acc_name: &'a str,
    src_name: &'a str,
    elem_ty: Type,
    op: IntReductionOp,
}

fn is_int_reduction_type(ty: &Type) -> bool {
    matches!(ty, Type::U8 | Type::U32 | Type::I32 | Type::U64)
}

fn match_int_reduction_loop<'a>(
    var: &str,
    ty: &Type,
    step: Option<&Expr>,
    body: &'a Expr,
    env: &[(String, Type)],
    mut_vars: &BTreeMap<String, bool>,
) -> Option<IntReductionLoop<'a>> {
    if !is_unsigned_int_type(ty) {
        return None;
    }
    if let Some(step_expr) = step {
        if uint_const_val(step_expr) != Some(1) {
            return None;
        }
    }
    let Expr::SetMut {
        target: acc_name,
        field: None,
        index: None,
        val,
        body: set_body,
    } = unwrap_single_seq(body)
    else {
        return None;
    };
    if !matches!(unwrap_single_seq(set_body), Expr::Unit) {
        return None;
    }
    if acc_name == var {
        return None;
    }
    if !mut_vars.get(acc_name.as_str()).copied().unwrap_or(false) {
        return None;
    }
    let elem_ty = match env.iter().rev().find(|(n, _)| n == acc_name).map(|(_, t)| t)? {
        t if is_int_reduction_type(t) => t.clone(),
        _ => return None,
    };
    let Expr::ScalarAlu {
        op,
        ty: alu_ty,
        args,
        overflow,
        rounding,
    } = val.as_ref()
    else {
        return None;
    };
    if alu_ty != &elem_ty || args.len() != 2 || rounding.is_some() {
        return None;
    }
    let red_op = match (op.as_str(), overflow.as_deref()) {
        ("add", Some("wrap")) => IntReductionOp::AddWrap,
        ("xor", None) => IntReductionOp::Xor,
        ("and", None) => IntReductionOp::And,
        ("or", None) => IntReductionOp::Or,
        ("min_u", None) if is_unsigned_int_type(&elem_ty) => IntReductionOp::MinU,
        ("max_u", None) if is_unsigned_int_type(&elem_ty) => IntReductionOp::MaxU,
        ("min_s", None) if elem_ty == Type::I32 => IntReductionOp::MinS,
        ("max_s", None) if elem_ty == Type::I32 => IntReductionOp::MaxS,
        _ => return None,
    };
    let is_acc_ref = |e: &Expr| matches!(e, Expr::Ref(name) if name == acc_name);
    let src_name = if is_acc_ref(&args[0]) {
        match_int_index_get(&args[1], var, &elem_ty)?
    } else if is_acc_ref(&args[1]) {
        match_int_index_get(&args[0], var, &elem_ty)?
    } else {
        return None;
    };
    if src_name == var || src_name == acc_name.as_str() {
        return None;
    }
    let Some((_, src_ty)) = env.iter().rev().find(|(n, _)| n == src_name) else {
        return None;
    };
    if !is_int_slice_or_mut(src_ty, &elem_ty) {
        return None;
    }
    Some(IntReductionLoop {
        acc_name: acc_name.as_str(),
        src_name,
        elem_ty,
        op: red_op,
    })
}

#[allow(clippy::too_many_arguments)]
fn emit_int_reduction_loop(
    ctx: &mut CppCtx<'_>,
    out: &mut String,
    fn_id: &str,
    tier: CodegenTier,
    ty: &Type,
    start: &Expr,
    end: &Expr,
    matched: &IntReductionLoop<'_>,
    indent: usize,
    env: &[(String, Type)],
) -> Result<(), AionDiagnostic> {
    ctx.needs_helpers = true;
    let pad = "    ".repeat(indent);
    let inner_pad = "    ".repeat(indent + 1);
    let body_pad = "    ".repeat(indent + 2);
    let loop_pad = "    ".repeat(indent + 3);
    let ty_cpp = cpp_type(ty);
    let t_cpp = cpp_type(&matched.elem_ty);
    let u_equiv = unsigned_equiv_type(&matched.elem_ty);
    let u_arith = unsigned_arith_type(&matched.elem_ty);
    let acc_ty_cpp = if matched.op == IntReductionOp::AddWrap {
        u_equiv
    } else {
        t_cpp.as_str()
    };
    let acc_cpp = mangle_var(matched.acc_name);
    let src_cpp = mangle_var(matched.src_name);
    let start_cpp = emit_expr(ctx, fn_id, tier, start, env)?;
    let end_cpp = emit_expr(ctx, fn_id, tier, end, env)?;

    let cid = ctx.tmp_counter;
    ctx.tmp_counter += 1;
    let st_v = format!("__aion_red_st_{cid}");
    let en_v = format!("__aion_red_en_{cid}");
    let en_sz_v = format!("__aion_red_en_sz_{cid}");
    let acc_v = format!("__aion_red_acc_{cid}");
    let i_v = format!("__aion_red_i_{cid}");
    let el_v = format!("__aion_red_el_{cid}");

    let wrap_to_acc = |expr_u: String| -> String {
        if acc_ty_cpp == u_arith {
            expr_u
        } else {
            format!("static_cast<{acc_ty_cpp}>({expr_u})")
        }
    };

    let _ = writeln!(out, "{pad}{{");
    let _ = writeln!(out, "{inner_pad}const {ty_cpp} {st_v} = {start_cpp};");
    let _ = writeln!(out, "{inner_pad}const {ty_cpp} {en_v} = {end_cpp};");
    let _ = writeln!(out, "{inner_pad}if ({st_v} < {en_v}) {{");
    let _ = writeln!(
        out,
        "{body_pad}const std::size_t {en_sz_v} = static_cast<std::size_t>({en_v});"
    );
    let _ = writeln!(
        out,
        "{body_pad}if ({src_cpp}.ptr == nullptr || {en_sz_v} > {src_cpp}.len) {{ __builtin_trap(); }}"
    );
    let _ = writeln!(
        out,
        "{body_pad}{acc_ty_cpp} {acc_v} = static_cast<{acc_ty_cpp}>({acc_cpp});"
    );
    let _ = writeln!(out, "#if defined(__clang__)");
    let _ = writeln!(out, "{body_pad}#pragma clang loop vectorize(enable)");
    let _ = writeln!(out, "#endif");
    let _ = writeln!(
        out,
        "{body_pad}for (std::size_t {i_v} = static_cast<std::size_t>({st_v}); {i_v} < {en_sz_v}; ++{i_v}) {{"
    );
    match matched.op {
        IntReductionOp::AddWrap => {
            let rhs = wrap_to_acc(format!(
                "(static_cast<{u_arith}>({acc_v}) + static_cast<{u_arith}>({src_cpp}.ptr[{i_v}]))"
            ));
            let _ = writeln!(out, "{loop_pad}{acc_v} = {rhs};");
        }
        IntReductionOp::Xor | IntReductionOp::And | IntReductionOp::Or => {
            let sym = match matched.op {
                IntReductionOp::Xor => "^",
                IntReductionOp::And => "&",
                IntReductionOp::Or => "|",
                _ => unreachable!(),
            };
            let rhs = wrap_to_acc(format!(
                "(static_cast<{u_arith}>({acc_v}) {sym} static_cast<{u_arith}>({src_cpp}.ptr[{i_v}]))"
            ));
            let _ = writeln!(out, "{loop_pad}{acc_v} = {rhs};");
        }
        IntReductionOp::MinU | IntReductionOp::MinS => {
            let _ = writeln!(out, "{loop_pad}const {t_cpp} {el_v} = {src_cpp}.ptr[{i_v}];");
            let _ = writeln!(
                out,
                "{loop_pad}{acc_v} = static_cast<{t_cpp}>(({el_v} < {acc_v} ? {el_v} : {acc_v}));"
            );
        }
        IntReductionOp::MaxU | IntReductionOp::MaxS => {
            let _ = writeln!(out, "{loop_pad}const {t_cpp} {el_v} = {src_cpp}.ptr[{i_v}];");
            let _ = writeln!(
                out,
                "{loop_pad}{acc_v} = static_cast<{t_cpp}>(({el_v} > {acc_v} ? {el_v} : {acc_v}));"
            );
        }
    }
    let _ = writeln!(out, "{body_pad}}}");
    let _ = writeln!(
        out,
        "{body_pad}{acc_cpp} = static_cast<{t_cpp}>({acc_v});"
    );
    let _ = writeln!(out, "{inner_pad}}}");
    let _ = writeln!(out, "{pad}}}");
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn emit_for_range_stmt(
    ctx: &mut CppCtx<'_>,
    out: &mut String,
    fn_id: &str,
    tier: CodegenTier,
    var: &str,
    ty: &Type,
    start: &Expr,
    end: &Expr,
    step: Option<&Expr>,
    unroll: Option<u32>,
    body: &Expr,
    has_ret: bool,
    loop_depth: usize,
    indent: usize,
    env: &mut Vec<(String, Type)>,
) -> Result<(), AionDiagnostic> {
    if let Some(copy_loop) = match_byte_copy_loop(var, ty, start, end, step, body, env) {
        return emit_byte_copy_loop(
            ctx, out, fn_id, tier, ty, start, end, &copy_loop, indent, env,
        );
    }
    if tier == CodegenTier::Tier1SmtProved && ctx.current_fn_fp == "reassociative" {
        if let Some(dot_loop) = match_f32_dot_product_loop(var, ty, step, body, env) {
            return emit_f32_dot_product_loop(
                ctx, out, fn_id, tier, ty, start, end, &dot_loop, indent, env,
            );
        }
    }
    if let Some(ew_loop) = match_elementwise_f32_loop(var, ty, step, body, env, &ctx.mut_vars) {
        return emit_elementwise_f32_loop(
            ctx, out, fn_id, tier, var, ty, start, end, &ew_loop, indent, env,
        );
    }
    if let Some(ewi_loop) = match_elementwise_int_loop(var, ty, step, body, env, &ctx.mut_vars) {
        return emit_elementwise_int_loop(
            ctx, out, fn_id, tier, var, ty, start, end, &ewi_loop, indent, env,
        );
    }
    if let Some(red_loop) = match_int_reduction_loop(var, ty, step, body, env, &ctx.mut_vars) {
        return emit_int_reduction_loop(
            ctx, out, fn_id, tier, ty, start, end, &red_loop, indent, env,
        );
    }
    let pad = "    ".repeat(indent);
    let ty_cpp = cpp_type(ty);
    let var_cpp = mangle_var(var);
    let start_cpp = emit_expr(ctx, fn_id, tier, start, env)?;
    let end_cpp = emit_expr(ctx, fn_id, tier, end, env)?;
    let start_tmp = ctx.fresh_tmp("start");
    let end_tmp = ctx.fresh_tmp("end");

    let _ = writeln!(out, "{pad}{{");
    let inner_pad = "    ".repeat(indent + 1);
    let _ = writeln!(out, "{inner_pad}const {ty_cpp} {start_tmp} = {start_cpp};");
    let _ = writeln!(out, "{inner_pad}const {ty_cpp} {end_tmp} = {end_cpp};");

    if let Some(step_expr) = step {
        let step_cpp = emit_expr(ctx, fn_id, tier, step_expr, env)?;
        let step_tmp = ctx.fresh_tmp("step");
        let done_tmp = ctx.fresh_tmp("done");
        let ut = unsigned_equiv_type(ty);
        let _ = writeln!(out, "{inner_pad}const {ty_cpp} {step_tmp} = {step_cpp};");
        match tier {
            CodegenTier::Tier1SmtProved => {
                let _ = writeln!(
                    out,
                    "{inner_pad}[[assume({step_tmp} != static_cast<{ty_cpp}>(0))]];"
                );
            }
            CodegenTier::Tier2FuzzSanitized => {
                let _ = writeln!(
                    out,
                    "{inner_pad}if ({step_tmp} == static_cast<{ty_cpp}>(0)) __builtin_trap();"
                );
            }
        }
        let _ = writeln!(out, "{inner_pad}bool {done_tmp} = false;");
        if let Some(n) = unroll {
            if n > 0 {
                let _ = writeln!(out, "#if defined(__clang__)");
                let _ = writeln!(out, "{inner_pad}#pragma clang loop unroll_count({n})");
                let _ = writeln!(out, "#endif");
            }
        }
        if is_signed_int_type(ty) {
            let _ = writeln!(
                out,
                "{inner_pad}for ({ty_cpp} {var_cpp} = {start_tmp}; !{done_tmp} && ({step_tmp} > static_cast<{ty_cpp}>(0) ? ({var_cpp} < {end_tmp}) : ({var_cpp} > {end_tmp})); ({step_tmp} > static_cast<{ty_cpp}>(0) ? (static_cast<{ut}>(static_cast<{ut}>({end_tmp}) - static_cast<{ut}>({var_cpp})) > static_cast<{ut}>({step_tmp}) ? static_cast<void>({var_cpp} = static_cast<{ty_cpp}>(static_cast<{ut}>({var_cpp}) + static_cast<{ut}>({step_tmp}))) : static_cast<void>({done_tmp} = true)) : (static_cast<{ut}>(static_cast<{ut}>({var_cpp}) - static_cast<{ut}>({end_tmp})) > static_cast<{ut}>(static_cast<{ut}>(0) - static_cast<{ut}>({step_tmp})) ? static_cast<void>({var_cpp} = static_cast<{ty_cpp}>(static_cast<{ut}>({var_cpp}) + static_cast<{ut}>({step_tmp}))) : static_cast<void>({done_tmp} = true)))) {{"
            );
        } else {
            let _ = writeln!(
                out,
                "{inner_pad}for ({ty_cpp} {var_cpp} = {start_tmp}; !{done_tmp} && ({var_cpp} < {end_tmp}); static_cast<{ut}>({end_tmp} - {var_cpp}) > {step_tmp} ? static_cast<void>({var_cpp} = static_cast<{ty_cpp}>({var_cpp} + {step_tmp})) : static_cast<void>({done_tmp} = true)) {{"
            );
        }
    } else {
        if let Some(n) = unroll {
            if n > 0 {
                let _ = writeln!(out, "#if defined(__clang__)");
                let _ = writeln!(out, "{inner_pad}#pragma clang loop unroll_count({n})");
                let _ = writeln!(out, "#endif");
            }
        }
        let _ = writeln!(
            out,
            "{inner_pad}for ({ty_cpp} {var_cpp} = {start_tmp}; {var_cpp} < {end_tmp}; ++{var_cpp}) {{"
        );
    }

    let proved_k = if step.is_none() && is_unsigned_int_type(ty) {
        if let Expr::Ref(end_name) = end {
            if matches_uint_zero(start) {
                ctx.div_u_vars.get(end_name).copied()
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };
    let prev_proved = proved_k.and_then(|k| ctx.proved_mul_vars.insert(var.to_owned(), k));
    env.push((var.to_owned(), ty.clone()));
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
    )?;
    env.pop();
    if proved_k.is_some() {
        if let Some(old_k) = prev_proved {
            ctx.proved_mul_vars.insert(var.to_owned(), old_k);
        } else {
            ctx.proved_mul_vars.remove(var);
        }
    }

    let _ = writeln!(out, "{inner_pad}}}");
    let _ = writeln!(out, "{pad}}}");
    let _ = writeln!(out, "{pad}if (__returning) break;");
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn emit_match_stmt(
    ctx: &mut CppCtx<'_>,
    out: &mut String,
    fn_id: &str,
    tier: CodegenTier,
    scrutinee: &Expr,
    arms: &[aion_ir::MatchArm],
    has_ret: bool,
    is_tail: bool,
    loop_depth: usize,
    indent: usize,
    env: &mut Vec<(String, Type)>,
) -> Result<(), AionDiagnostic> {
    // Always lower Match via if / else if / else — NEVER C++ switch (so break is never hijacked).
    let pad = "    ".repeat(indent);
    let inner_pad = "    ".repeat(indent + 1);
    let scrut_ty = ctx.infer_type(scrutinee, env);
    let scrut_cpp = emit_expr(ctx, fn_id, tier, scrutinee, env)?;
    let scrut_var = ctx.fresh_tmp("match");
    let scrut_decl_ty = match &scrut_ty {
        Some(t) if *t != Type::Unit => cpp_type(t),
        _ => "auto".to_owned(),
    };

    let _ = writeln!(out, "{pad}{{");
    let _ = writeln!(
        out,
        "{inner_pad}[[maybe_unused]] const {scrut_decl_ty} {scrut_var} = {scrut_cpp};"
    );

    let mut emitted_any = false;
    let mut has_irrefutable = false;
    for arm in arms {
        let mut conds = Vec::new();
        let mut bindings = Vec::new();
        let mut arm_env = env.clone();
        compile_pattern(
            ctx,
            &arm.pat,
            &scrut_var,
            scrut_ty.as_ref(),
            &mut conds,
            &mut bindings,
            &mut arm_env,
        )?;

        if conds.is_empty() {
            has_irrefutable = true;
            if emitted_any {
                let _ = writeln!(out, "{inner_pad}}} else {{");
            } else {
                let _ = writeln!(out, "{inner_pad}{{");
            }
        } else {
            let cond_expr = conds.join(" && ");
            let cond_str = strip_outer_parens(&cond_expr);
            if emitted_any {
                let _ = writeln!(out, "{inner_pad}}} else if ({cond_str}) {{");
            } else {
                let _ = writeln!(out, "{inner_pad}if ({cond_str}) {{");
            }
        }
        emitted_any = true;

        for (b_name, b_ty_cpp, b_expr) in bindings {
            let _ = writeln!(
                out,
                "{inner_pad}    [[maybe_unused]] const {b_ty_cpp} {b_name} = {b_expr};"
            );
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
        )?;
        if has_irrefutable {
            break;
        }
    }

    if emitted_any {
        if !has_irrefutable {
            let _ = writeln!(out, "{inner_pad}}} else {{");
            match tier {
                CodegenTier::Tier1SmtProved => {
                    let _ = writeln!(out, "{inner_pad}    __builtin_unreachable();");
                }
                CodegenTier::Tier2FuzzSanitized => {
                    let _ = writeln!(out, "{inner_pad}    __builtin_trap();");
                }
            }
        }
        let _ = writeln!(out, "{inner_pad}}}");
    }
    let _ = writeln!(out, "{pad}}}");
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn compile_pattern(
    ctx: &CppCtx<'_>,
    pat: &Pattern,
    target_cpp: &str,
    target_ty: Option<&Type>,
    conds: &mut Vec<String>,
    bindings: &mut Vec<(String, String, String)>,
    env: &mut Vec<(String, Type)>,
) -> Result<(), AionDiagnostic> {
    match pat {
        Pattern::Wild => Ok(()),
        Pattern::Bind(name) => {
            let ty_cpp = match target_ty {
                Some(t) => {
                    env.push((name.clone(), t.clone()));
                    cpp_type(t)
                }
                None => "auto".to_owned(),
            };
            bindings.push((mangle_var(name), ty_cpp, target_cpp.to_owned()));
            Ok(())
        }
        Pattern::Lit(lit) => {
            conds.push(format!("({target_cpp} == {})", emit_scalar_lit(lit)));
            Ok(())
        }
        Pattern::Enum {
            enum_id,
            variant,
            payload,
        } => {
            let e_cpp = mangle_type_name(enum_id);
            let v_cpp = mangle_var(variant);
            conds.push(format!("({target_cpp}.tag == {e_cpp}::Tag::{v_cpp})"));
            if let Some(sub_pat) = payload {
                let p_ty = ctx.enums.get(enum_id.as_str()).and_then(|e| {
                    e.variants
                        .iter()
                        .find(|v| v.name == *variant)
                        .and_then(|v| v.payload.as_ref())
                });
                let sub_target = format!("{target_cpp}.payload.{v_cpp}");
                compile_pattern(ctx, sub_pat, &sub_target, p_ty, conds, bindings, env)?;
            }
            Ok(())
        }
    }
}

fn emit_expr(
    ctx: &mut CppCtx<'_>,
    fn_id: &str,
    tier: CodegenTier,
    expr: &Expr,
    env: &[(String, Type)],
) -> Result<String, AionDiagnostic> {
    match expr {
        Expr::Unit => Ok("void()".to_owned()),
        Expr::Ref(name) => Ok(mangle_var(name)),
        Expr::Lit(lit) => Ok(emit_scalar_lit(lit)),
        Expr::ByteLit(bytes) => {
            let items = bytes
                .iter()
                .map(|b| b.to_string())
                .collect::<Vec<_>>()
                .join(", ");
            Ok(format!("std::array<std::uint8_t, {}>{{{items}}}", bytes.len()))
        }
        Expr::ArrayLit { elem, len, elems } => {
            let mut rendered = Vec::with_capacity(elems.len());
            for e in elems {
                rendered.push(emit_expr(ctx, fn_id, tier, e, env)?);
            }
            Ok(format!(
                "std::array<{}, {len}>{{{}}}",
                cpp_type(elem),
                rendered.join(", ")
            ))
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
            elem_type,
        } => {
            let base_cpp = emit_expr(ctx, fn_id, tier, base, env)?;
            let off_cpp = emit_expr(ctx, fn_id, tier, offset, env)?;
            let len_cpp = emit_expr(ctx, fn_id, tier, len, env)?;
            let inferred_elem = elem_type.clone().or_else(|| match ctx.infer_type(base, env) {
                Some(Type::Array { elem, .. })
                | Some(Type::Slice { elem })
                | Some(Type::SliceMut { elem }) => Some(*elem),
                _ => None,
            });
            let is_u8 = matches!(inferred_elem, None | Some(Type::U8));
            let helper = match (is_u8, *is_mut) {
                (true, false) => "aion_rt::slice_const_u8".to_owned(),
                (true, true) => "aion_rt::slice_mut_u8".to_owned(),
                (false, false) => {
                    let t = cpp_type(inferred_elem.as_ref().unwrap_or(&Type::U8));
                    format!("aion_rt::slice_const<{t}>")
                }
                (false, true) => {
                    let t = cpp_type(inferred_elem.as_ref().unwrap_or(&Type::U8));
                    format!("aion_rt::slice_mut<{t}>")
                }
            };
            Ok(format!(
                "{helper}({base_cpp}, static_cast<std::size_t>({off_cpp}), static_cast<std::size_t>({len_cpp}))"
            ))
        }
        Expr::StructLit { struct_id, fields } => {
            let decl = ctx.structs.get(struct_id.as_str()).ok_or_else(|| {
                codegen_diag(
                    "E_CODEGEN_UNKNOWN_STRUCT",
                    fn_id,
                    &format!("declare struct '{struct_id}'"),
                )
            })?;
            let mut inits = Vec::with_capacity(decl.fields.len());
            for f_decl in &decl.fields {
                let (_, val_expr) = fields
                    .iter()
                    .find(|(fname, _)| fname == &f_decl.name)
                    .ok_or_else(|| {
                        codegen_diag(
                            "E_CODEGEN_MISSING_FIELD",
                            fn_id,
                            &format!("supply field '{}' for struct '{struct_id}'", f_decl.name),
                        )
                    })?;
                let val_cpp = emit_expr(ctx, fn_id, tier, val_expr, env)?;
                inits.push(format!(".{} = {val_cpp}", mangle_var(&f_decl.name)));
            }
            Ok(format!("{}{{{}}}", mangle_type_name(struct_id), inits.join(", ")))
        }
        Expr::Field { base, name } => {
            let base_ty = ctx.infer_type(base, env);
            let base_cpp = emit_expr(ctx, fn_id, tier, base, env)?;
            if name == "len" {
                match base_ty {
                    Some(Type::Array { .. }) => {
                        return Ok(format!("static_cast<std::uint64_t>(({base_cpp}).size())"));
                    }
                    Some(Type::Slice { .. }) | Some(Type::SliceMut { .. }) => {
                        return Ok(format!("static_cast<std::uint64_t>(({base_cpp}).len)"));
                    }
                    _ => {}
                }
            }
            Ok(format!("({base_cpp}).{}", mangle_var(name)))
        }
        Expr::EnumLit {
            enum_id,
            variant,
            payload,
        } => {
            let e_cpp = mangle_type_name(enum_id);
            let v_cpp = mangle_var(variant);
            let has_payload = ctx.enum_has_payload(enum_id);
            if let Some(p_expr) = payload {
                let p_cpp = emit_expr(ctx, fn_id, tier, p_expr, env)?;
                let tmp = ctx.fresh_tmp("enum");
                Ok(format!(
                    "([&]() {{ {e_cpp} {tmp}{{}}; {tmp}.tag = {e_cpp}::Tag::{v_cpp}; {tmp}.payload.{v_cpp} = {p_cpp}; return {tmp}; }}())"
                ))
            } else if has_payload {
                Ok(format!("{e_cpp}{{.tag = {e_cpp}::Tag::{v_cpp}, .payload = {{}}}}"))
            } else {
                Ok(format!("{e_cpp}{{.tag = {e_cpp}::Tag::{v_cpp}}}"))
            }
        }
        Expr::Match { scrutinee, arms } => {
            let scrut_ty = ctx.infer_type(scrutinee, env);
            let scrut_cpp = emit_expr(ctx, fn_id, tier, scrutinee, env)?;
            let scrut_var = ctx.fresh_tmp("match");
            let scrut_decl_ty = match &scrut_ty {
                Some(t) if *t != Type::Unit => cpp_type(t),
                _ => "auto".to_owned(),
            };
            let mut body_src = String::new();
            let _ = write!(
                body_src,
                "[[maybe_unused]] const {scrut_decl_ty} {scrut_var} = {scrut_cpp}; "
            );
            let mut opened_brace = false;
            let mut has_irrefutable = false;
            for arm in arms {
                let mut conds = Vec::new();
                let mut bindings = Vec::new();
                let mut arm_env = env.to_vec();
                compile_pattern(
                    ctx,
                    &arm.pat,
                    &scrut_var,
                    scrut_ty.as_ref(),
                    &mut conds,
                    &mut bindings,
                    &mut arm_env,
                )?;
                if conds.is_empty() {
                    has_irrefutable = true;
                    if opened_brace {
                        body_src.push_str("} else { ");
                    }
                } else {
                    let cond_expr = conds.join(" && ");
                    let cond_str = strip_outer_parens(&cond_expr);
                    if opened_brace {
                        let _ = write!(body_src, "}} else if ({cond_str}) {{ ");
                    } else {
                        let _ = write!(body_src, "if ({cond_str}) {{ ");
                    }
                    opened_brace = true;
                }
                for (b_name, b_ty_cpp, b_expr) in bindings {
                    let _ = write!(
                        body_src,
                        "[[maybe_unused]] const {b_ty_cpp} {b_name} = {b_expr}; "
                    );
                }
                let arm_cpp = emit_expr(ctx, fn_id, tier, &arm.body, &arm_env)?;
                let _ = write!(body_src, "return {arm_cpp}; ");
                if has_irrefutable {
                    break;
                }
            }
            if opened_brace {
                if !has_irrefutable {
                    let trap = match tier {
                        CodegenTier::Tier1SmtProved => "__builtin_unreachable();",
                        CodegenTier::Tier2FuzzSanitized => "__builtin_trap();",
                    };
                    let _ = write!(body_src, "}} else {{ {trap} }}");
                } else {
                    body_src.push('}');
                }
            } else if !has_irrefutable {
                let trap = match tier {
                    CodegenTier::Tier1SmtProved => "__builtin_unreachable();",
                    CodegenTier::Tier2FuzzSanitized => "__builtin_trap();",
                };
                body_src.push_str(trap);
            }
            Ok(format!("([&]() {{ {body_src} }}())"))
        }
        Expr::IndexGet { base, index, .. } => {
            let base_cpp = emit_expr(ctx, fn_id, tier, base, env)?;
            let idx_cpp = emit_expr(ctx, fn_id, tier, index, env)?;
            let check = ctx.in_contract || !ctx.opts.bounds_proved_nodes.contains(fn_id);
            Ok(format!(
                "aion_rt::index_get<{check}>({base_cpp}, static_cast<std::size_t>({idx_cpp}))"
            ))
        }
        Expr::SetMut {
            target,
            field,
            index,
            val,
            body,
        } => {
            let target_cpp = mangle_var(target);
            let lhs = match field {
                Some(f) => format!("{target_cpp}.{}", mangle_var(f)),
                None => target_cpp,
            };
            let val_cpp = emit_expr(ctx, fn_id, tier, val, env)?;
            let assign_stmt = if let Some(idx_expr) = index {
                let idx_cpp = emit_expr(ctx, fn_id, tier, idx_expr, env)?;
                let check = ctx.in_contract || !ctx.opts.bounds_proved_nodes.contains(fn_id);
                format!(
                    "aion_rt::index_set<{check}>({lhs}, static_cast<std::size_t>({idx_cpp}), {val_cpp});"
                )
            } else {
                format!("{lhs} = {val_cpp};")
            };
            if matches!(body.as_ref(), Expr::Unit) {
                Ok(format!("([&]() {{ {assign_stmt} }}())"))
            } else {
                let body_cpp = emit_expr(ctx, fn_id, tier, body, env)?;
                Ok(format!("([&]() {{ {assign_stmt} return {body_cpp}; }}())"))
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
            ..
        } => emit_simd_lane_op(ctx, fn_id, tier, op, elem_type, *lanes, args, env),
        Expr::If {
            cond,
            then_branch,
            else_branch,
        } => {
            let cond_cpp = emit_expr(ctx, fn_id, tier, cond, env)?;
            let then_cpp = emit_expr(ctx, fn_id, tier, then_branch, env)?;
            let else_cpp = match else_branch {
                Some(eb) => emit_expr(ctx, fn_id, tier, eb, env)?,
                None => {
                    return Err(codegen_diag(
                        "E_CODEGEN_IF_EXPR_MISSING_ELSE",
                        fn_id,
                        "add else branch to if expression",
                    ));
                }
            };
            Ok(format!("(({cond_cpp}) ? ({then_cpp}) : ({else_cpp}))"))
        }
        Expr::Let {
            name,
            is_mut,
            ty,
            val,
            body,
        } => {
            let val_cpp = emit_expr(ctx, fn_id, tier, val, env)?;
            let mut child_env = env.to_vec();
            if *ty == Type::Unit {
                let body_cpp = emit_expr(ctx, fn_id, tier, body, &child_env)?;
                Ok(format!(
                    "([&]() {{ static_cast<void>({val_cpp}); return {body_cpp}; }}())"
                ))
            } else {
                let mut_kw = if *is_mut { "" } else { "const " };
                let var_name = mangle_var(name);
                let ty_cpp = cpp_type(ty);
                child_env.push((name.clone(), ty.clone()));
                let body_cpp = emit_expr(ctx, fn_id, tier, body, &child_env)?;
                Ok(format!(
                    "([&]() {{ [[maybe_unused]] {mut_kw}{ty_cpp} {var_name} = {val_cpp}; return {body_cpp}; }}())"
                ))
            }
        }
        Expr::Seq { stmts, tail } => {
            let mut body_src = String::new();
            let mut seq_env = env.to_vec();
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
                )?;
            }
            let tail_cpp = match tail {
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
            Ok(format!("([&]() {{ {compact} return {tail_cpp}; }}())"))
        }
        Expr::Assert(cond) => {
            let cond_cpp = emit_expr(ctx, fn_id, tier, cond, env)?;
            match tier {
                CodegenTier::Tier1SmtProved => {
                    if !cond_cpp.contains("aion_rt::trap_") && !cond_cpp.contains("aion_rt::index_") {
                        Ok(format!("([&]() {{ [[assume({cond_cpp})]]; }}())"))
                    } else {
                        Ok("([&]() {}())".to_owned())
                    }
                }
                CodegenTier::Tier2FuzzSanitized => {
                    let cond_str = strip_outer_parens(&cond_cpp);
                    Ok(format!("([&]() {{ if (!({cond_str})) __builtin_trap(); }}())"))
                }
            }
        }
        Expr::Unreachable => match tier {
            CodegenTier::Tier1SmtProved => Ok("([&]() { __builtin_unreachable(); }())".to_owned()),
            CodegenTier::Tier2FuzzSanitized => Ok("([&]() { __builtin_trap(); }())".to_owned()),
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

fn uint_const_val(expr: &Expr) -> Option<u64> {
    match expr {
        Expr::Lit(ScalarLit::U8(v)) => Some(*v as u64),
        Expr::Lit(ScalarLit::U16(v)) => Some(*v as u64),
        Expr::Lit(ScalarLit::U32(v)) => Some(*v as u64),
        Expr::Lit(ScalarLit::U64(v)) => Some(*v),
        _ => None,
    }
}

fn matches_uint_zero(expr: &Expr) -> bool {
    uint_const_val(expr) == Some(0)
}

fn match_div_u_const(expr: &Expr) -> Option<u64> {
    if let Expr::ScalarAlu { op, ty, args, .. } = expr {
        if op == "div_u" && is_unsigned_int_type(ty) && args.len() == 2 {
            let k = uint_const_val(&args[1])?;
            if k >= 2 {
                return Some(k);
            }
        }
    }
    None
}

fn is_proved_nonoverflow_mul(ctx: &CppCtx<'_>, a: &Expr, b: &Expr) -> bool {
    let check = |var_expr: &Expr, const_expr: &Expr| -> bool {
        if let (Expr::Ref(name), Some(k)) = (var_expr, uint_const_val(const_expr)) {
            if let Some(bound_k) = ctx.proved_mul_vars.get(name) {
                return k <= *bound_k;
            }
        }
        false
    };
    check(a, b) || check(b, a)
}

#[allow(clippy::too_many_arguments)]
fn emit_scalar_alu(
    ctx: &mut CppCtx<'_>,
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

    let t = cpp_type(ty);
    let wraps = overflow == Some("wrap");
    match op {
        "add" | "sub" | "mul" => {
            check_arity(2)?;
            let sym = match op {
                "add" => "+",
                "sub" => "-",
                _ => "*",
            };
            if is_int_type(ty) {
                if wraps {
                    let u = unsigned_arith_type(ty);
                    let a0 = cast_if_needed(&rendered[0], arg_tys[0].as_ref().map(cpp_type).as_deref(), u);
                    let a1 = cast_if_needed(&rendered[1], arg_tys[1].as_ref().map(cpp_type).as_deref(), u);
                    Ok(cast_if_needed(&format!("(({a0}) {sym} ({a1}))"), Some(u), &t))
                } else if op == "mul"
                    && is_unsigned_int_type(ty)
                    && is_proved_nonoverflow_mul(ctx, &args[0], &args[1])
                {
                    // Mathematically overflow-free: 0 <= i < floor(n / K) => 0 <= i * K < n <= T::MAX.
                    let a0 = cast_if_needed(&rendered[0], arg_tys[0].as_ref().map(cpp_type).as_deref(), &t);
                    let a1 = cast_if_needed(&rendered[1], arg_tys[1].as_ref().map(cpp_type).as_deref(), &t);
                    Ok(format!("static_cast<{t}>(({a0}) * ({a1}))"))
                } else {
                    let a0 = cast_if_needed(&rendered[0], arg_tys[0].as_ref().map(cpp_type).as_deref(), &t);
                    let a1 = cast_if_needed(&rendered[1], arg_tys[1].as_ref().map(cpp_type).as_deref(), &t);
                    Ok(format!("aion_rt::trap_{op}<{t}>({a0}, {a1})"))
                }
            } else {
                let a0 = cast_if_needed(&rendered[0], arg_tys[0].as_ref().map(cpp_type).as_deref(), &t);
                let a1 = cast_if_needed(&rendered[1], arg_tys[1].as_ref().map(cpp_type).as_deref(), &t);
                Ok(format!("(({a0}) {sym} ({a1}))"))
            }
        }
        "div_s" => {
            check_arity(2)?;
            if is_int_type(ty) {
                let s = signed_equiv_type(ty);
                let a0 = cast_if_needed(&rendered[0], arg_tys[0].as_ref().map(cpp_type).as_deref(), s);
                let a1 = cast_if_needed(&rendered[1], arg_tys[1].as_ref().map(cpp_type).as_deref(), s);
                Ok(cast_if_needed(
                    &format!("aion_rt::trap_div_s<{s}>({a0}, {a1})"),
                    Some(s),
                    &t,
                ))
            } else {
                Ok(format!("(({}) / ({}))", rendered[0], rendered[1]))
            }
        }
        "div_u" => {
            check_arity(2)?;
            let u = unsigned_equiv_type(ty);
            let a0 = cast_if_needed(&rendered[0], arg_tys[0].as_ref().map(cpp_type).as_deref(), u);
            let a1 = cast_if_needed(&rendered[1], arg_tys[1].as_ref().map(cpp_type).as_deref(), u);
            if uint_const_val(&args[1]).is_some_and(|k| k >= 1) {
                Ok(cast_if_needed(&format!("({a0} / {a1})"), Some(u), &t))
            } else {
                Ok(cast_if_needed(
                    &format!("aion_rt::trap_div_u<{u}>({a0}, {a1})"),
                    Some(u),
                    &t,
                ))
            }
        }
        "rem_s" => {
            check_arity(2)?;
            if is_int_type(ty) {
                let s = signed_equiv_type(ty);
                let a0 = cast_if_needed(&rendered[0], arg_tys[0].as_ref().map(cpp_type).as_deref(), s);
                let a1 = cast_if_needed(&rendered[1], arg_tys[1].as_ref().map(cpp_type).as_deref(), s);
                Ok(cast_if_needed(
                    &format!("aion_rt::trap_rem_s<{s}>({a0}, {a1})"),
                    Some(s),
                    &t,
                ))
            } else {
                let a0 = cast_if_needed(&rendered[0], arg_tys[0].as_ref().map(cpp_type).as_deref(), &t);
                let a1 = cast_if_needed(&rendered[1], arg_tys[1].as_ref().map(cpp_type).as_deref(), &t);
                Ok(format!("std::fmod({a0}, {a1})"))
            }
        }
        "rem_u" => {
            check_arity(2)?;
            let u = unsigned_equiv_type(ty);
            let a0 = cast_if_needed(&rendered[0], arg_tys[0].as_ref().map(cpp_type).as_deref(), u);
            let a1 = cast_if_needed(&rendered[1], arg_tys[1].as_ref().map(cpp_type).as_deref(), u);
            Ok(cast_if_needed(
                &format!("aion_rt::trap_rem_u<{u}>({a0}, {a1})"),
                Some(u),
                &t,
            ))
        }
        "fma" => {
            check_arity(3)?;
            if matches!(ty, Type::F16 | Type::Bf16) {
                Ok(format!(
                    "static_cast<{t}>(std::fma(static_cast<float>({}), static_cast<float>({}), static_cast<float>({})))",
                    rendered[0], rendered[1], rendered[2]
                ))
            } else {
                let a0 = cast_if_needed(&rendered[0], arg_tys[0].as_ref().map(cpp_type).as_deref(), &t);
                let a1 = cast_if_needed(&rendered[1], arg_tys[1].as_ref().map(cpp_type).as_deref(), &t);
                let a2 = cast_if_needed(&rendered[2], arg_tys[2].as_ref().map(cpp_type).as_deref(), &t);
                Ok(cast_if_needed(&format!("std::fma({a0}, {a1}, {a2})"), Some(&t), &t))
            }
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
                    _ => "!=",
                };
                Ok(format!("(({}) {bsym} ({}))", rendered[0], rendered[1]))
            } else {
                let inner = format!("({}) {sym} ({})", rendered[0], rendered[1]);
                if int_bit_width(ty) >= 32
                    && arg_tys[0].as_ref() == Some(ty)
                    && arg_tys[1].as_ref() == Some(ty)
                {
                    Ok(format!("({inner})"))
                } else {
                    Ok(format!("static_cast<{t}>({inner})"))
                }
            }
        }
        "not" => {
            check_arity(1)?;
            if *ty == Type::Bool {
                Ok(format!("(!({}))", rendered[0]))
            } else {
                Ok(format!("static_cast<{t}>(~({}))", rendered[0]))
            }
        }
        "shl" => {
            check_arity(2)?;
            let bits = int_bit_width(ty);
            if wraps {
                let u = unsigned_equiv_type(ty);
                let a0 = cast_if_needed(&rendered[0], arg_tys[0].as_ref().map(cpp_type).as_deref(), u);
                Ok(cast_if_needed(
                    &format!(
                        "{a0} << (static_cast<std::uint32_t>({}) & {}u)",
                        rendered[1],
                        bits - 1
                    ),
                    None,
                    &t,
                ))
            } else {
                let a0 = cast_if_needed(&rendered[0], arg_tys[0].as_ref().map(cpp_type).as_deref(), &t);
                Ok(format!(
                    "aion_rt::trap_shl<{t}>({a0}, {})",
                    rendered[1]
                ))
            }
        }
        "shr_u" => {
            check_arity(2)?;
            let bits = int_bit_width(ty);
            if wraps {
                let u = unsigned_equiv_type(ty);
                let a0 = cast_if_needed(&rendered[0], arg_tys[0].as_ref().map(cpp_type).as_deref(), u);
                Ok(cast_if_needed(
                    &format!(
                        "{a0} >> (static_cast<std::uint32_t>({}) & {}u)",
                        rendered[1],
                        bits - 1
                    ),
                    None,
                    &t,
                ))
            } else {
                let a0 = cast_if_needed(&rendered[0], arg_tys[0].as_ref().map(cpp_type).as_deref(), &t);
                Ok(format!(
                    "aion_rt::trap_shr_u<{t}>({a0}, {})",
                    rendered[1]
                ))
            }
        }
        "shr_s" => {
            check_arity(2)?;
            let bits = int_bit_width(ty);
            if wraps {
                let s = signed_equiv_type(ty);
                let a0 = cast_if_needed(&rendered[0], arg_tys[0].as_ref().map(cpp_type).as_deref(), s);
                Ok(cast_if_needed(
                    &format!(
                        "{a0} >> (static_cast<std::uint32_t>({}) & {}u)",
                        rendered[1],
                        bits - 1
                    ),
                    None,
                    &t,
                ))
            } else {
                let a0 = cast_if_needed(&rendered[0], arg_tys[0].as_ref().map(cpp_type).as_deref(), &t);
                Ok(format!(
                    "aion_rt::trap_shr_s<{t}>({a0}, {})",
                    rendered[1]
                ))
            }
        }
        "neg" => {
            check_arity(1)?;
            if is_int_type(ty) {
                if wraps {
                    let u = unsigned_arith_type(ty);
                    Ok(cast_if_needed(
                        &format!("static_cast<{u}>(0) - static_cast<{u}>({})", rendered[0]),
                        None,
                        &t,
                    ))
                } else {
                    let a0 = cast_if_needed(&rendered[0], arg_tys[0].as_ref().map(cpp_type).as_deref(), &t);
                    Ok(format!("aion_rt::trap_sub<{t}>(static_cast<{t}>(0), {a0})"))
                }
            } else {
                Ok(format!("(-({}))", rendered[0]))
            }
        }
        "abs" => {
            check_arity(1)?;
            if is_float_type(ty) {
                let a0 = cast_if_needed(&rendered[0], arg_tys[0].as_ref().map(cpp_type).as_deref(), &t);
                Ok(format!("std::fabs({a0})"))
            } else if is_signed_int_type(ty) {
                if wraps {
                    let u = unsigned_equiv_type(ty);
                    let a0 = cast_if_needed(&rendered[0], arg_tys[0].as_ref().map(cpp_type).as_deref(), &t);
                    Ok(format!(
                        "static_cast<{t}>(({a0}) < static_cast<{t}>(0) ? (static_cast<{u}>(0) - static_cast<{u}>({a0})) : static_cast<{u}>({a0}))"
                    ))
                } else {
                    let a0 = cast_if_needed(&rendered[0], arg_tys[0].as_ref().map(cpp_type).as_deref(), &t);
                    Ok(format!("aion_rt::trap_abs<{t}>({a0})"))
                }
            } else {
                Ok(rendered[0].clone())
            }
        }
        "sqrt" => {
            check_arity(1)?;
            if matches!(ty, Type::F16 | Type::Bf16) {
                Ok(format!("static_cast<{t}>(std::sqrt(static_cast<float>({})))", rendered[0]))
            } else {
                let a0 = cast_if_needed(&rendered[0], arg_tys[0].as_ref().map(cpp_type).as_deref(), &t);
                Ok(format!("std::sqrt({a0})"))
            }
        }
        "min" | "max" => {
            check_arity(2)?;
            if is_float_type(ty) {
                let ffn = if op == "min" { "std::fmin" } else { "std::fmax" };
                if matches!(ty, Type::F16 | Type::Bf16) {
                    Ok(format!(
                        "static_cast<{t}>({ffn}(static_cast<float>({}), static_cast<float>({})))",
                        rendered[0], rendered[1]
                    ))
                } else {
                    let a0 = cast_if_needed(&rendered[0], arg_tys[0].as_ref().map(cpp_type).as_deref(), &t);
                    let a1 = cast_if_needed(&rendered[1], arg_tys[1].as_ref().map(cpp_type).as_deref(), &t);
                    Ok(format!("{ffn}({a0}, {a1})"))
                }
            } else {
                let sfn = if op == "min" { "std::min" } else { "std::max" };
                let a0 = cast_if_needed(&rendered[0], arg_tys[0].as_ref().map(cpp_type).as_deref(), &t);
                let a1 = cast_if_needed(&rendered[1], arg_tys[1].as_ref().map(cpp_type).as_deref(), &t);
                Ok(format!("{sfn}<{t}>({a0}, {a1})"))
            }
        }
        "select" => {
            check_arity(3)?;
            let a1 = cast_if_needed(&rendered[1], arg_tys[1].as_ref().map(cpp_type).as_deref(), &t);
            let a2 = cast_if_needed(&rendered[2], arg_tys[2].as_ref().map(cpp_type).as_deref(), &t);
            Ok(format!("(({}) ? ({a1}) : ({a2}))", rendered[0]))
        }
        "cast" => {
            check_arity(1)?;
            Ok(cast_if_needed(&rendered[0], arg_tys[0].as_ref().map(cpp_type).as_deref(), &t))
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
            let s = signed_equiv_type(&cmp_ty);
            let a0 = cast_if_needed(&rendered[0], arg_tys[0].as_ref().map(cpp_type).as_deref(), s);
            let a1 = cast_if_needed(&rendered[1], arg_tys[1].as_ref().map(cpp_type).as_deref(), s);
            Ok(format!("(({a0}) {sym} ({a1}))"))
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
            let u = unsigned_equiv_type(&cmp_ty);
            let a0 = cast_if_needed(&rendered[0], arg_tys[0].as_ref().map(cpp_type).as_deref(), u);
            let a1 = cast_if_needed(&rendered[1], arg_tys[1].as_ref().map(cpp_type).as_deref(), u);
            Ok(format!("(({a0}) {sym} ({a1}))"))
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
    ctx: &mut CppCtx<'_>,
    fn_id: &str,
    tier: CodegenTier,
    op: &str,
    elem_type: &Type,
    lanes: u32,
    args: &[Expr],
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
    let mut arg_tys = Vec::with_capacity(args.len());
    for a in args {
        arg_tys.push(ctx.infer_type(a, env));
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

    let elem_cpp = cpp_type(elem_type);
    let check_bounds = ctx.in_contract || !ctx.opts.bounds_proved_nodes.contains(fn_id);

    match op {
        "vsplat" => {
            check_arity(1)?;
            let a0 = cast_if_needed(
                &rendered[0],
                arg_tys[0].as_ref().map(cpp_type).as_deref(),
                &elem_cpp,
            );
            Ok(format!("aion_rt::vsplat<{elem_cpp}, {lanes}>({a0})"))
        }
        "vload" => {
            check_arity(2)?;
            Ok(format!(
                "aion_rt::vload<{check_bounds}, {lanes}>({}, static_cast<std::size_t>({}))",
                rendered[0], rendered[1]
            ))
        }
        "vstore" => {
            check_arity(3)?;
            Ok(format!(
                "aion_rt::vstore<{check_bounds}>({}, static_cast<std::size_t>({}), {})",
                rendered[0], rendered[1], rendered[2]
            ))
        }
        "vadd" | "vsub" | "vmul" | "vmin" | "vmax" => {
            check_arity(2)?;
            Ok(format!("aion_rt::{op}({}, {})", rendered[0], rendered[1]))
        }
        "vfma" => {
            check_arity(3)?;
            Ok(format!(
                "aion_rt::vfma({}, {}, {})",
                rendered[0], rendered[1], rendered[2]
            ))
        }
        "vabs" | "vsqrt" | "vreduce_add" | "vreduce_max" | "vreduce_min" => {
            check_arity(1)?;
            Ok(format!("aion_rt::{op}({})", rendered[0]))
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

fn cast_if_needed(expr_cpp: &str, from_cpp: Option<&str>, to_cpp: &str) -> String {
    if from_cpp == Some(to_cpp) || is_wrapped_in_static_cast(expr_cpp, to_cpp) {
        expr_cpp.to_owned()
    } else {
        format!("static_cast<{to_cpp}>({expr_cpp})")
    }
}

/// Strip redundant balanced outer parentheses from a C++ expression string.
/// Leaves expressions like `(a) == (b)` untouched so inner operands are never mis-stripped.
fn strip_outer_parens(s: &str) -> &str {
    let mut cur = s.trim();
    while cur.len() > 2 && cur.starts_with('(') && cur.ends_with(')') {
        let inner = &cur[1..cur.len() - 1];
        let mut depth: i32 = 0;
        let mut balanced = true;
        for ch in inner.chars() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth < 0 {
                        balanced = false;
                        break;
                    }
                }
                _ => {}
            }
        }
        if balanced && depth == 0 {
            cur = inner.trim();
        } else {
            break;
        }
    }
    cur
}

fn is_wrapped_in_static_cast(expr_cpp: &str, to_cpp: &str) -> bool {
    let prefix = format!("static_cast<{to_cpp}>(");
    if !expr_cpp.starts_with(&prefix) || !expr_cpp.ends_with(')') {
        return false;
    }
    let inner = &expr_cpp[prefix.len()..expr_cpp.len() - 1];
    let mut depth: i32 = 0;
    for ch in inner.chars() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            _ => {}
        }
    }
    depth == 0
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

fn unsigned_arith_type(ty: &Type) -> &'static str {
    match ty {
        Type::U64 | Type::I64 => "std::uint64_t",
        _ => "std::uint32_t",
    }
}

fn unsigned_equiv_type(ty: &Type) -> &'static str {
    match ty {
        Type::U8 | Type::I8 => "std::uint8_t",
        Type::U16 | Type::I16 => "std::uint16_t",
        Type::U32 | Type::I32 => "std::uint32_t",
        Type::U64 | Type::I64 => "std::uint64_t",
        _ => "std::uint64_t",
    }
}

fn signed_equiv_type(ty: &Type) -> &'static str {
    match ty {
        Type::U8 | Type::I8 => "std::int8_t",
        Type::U16 | Type::I16 => "std::int16_t",
        Type::U32 | Type::I32 => "std::int32_t",
        Type::U64 | Type::I64 => "std::int64_t",
        _ => "std::int64_t",
    }
}

fn emit_scalar_lit(lit: &ScalarLit) -> String {
    match *lit {
        ScalarLit::U8(v) => format!("static_cast<std::uint8_t>({v}u)"),
        ScalarLit::U16(v) => format!("static_cast<std::uint16_t>({v}u)"),
        ScalarLit::U32(v) => format!("UINT32_C({v})"),
        ScalarLit::U64(v) => format!("UINT64_C({v})"),
        ScalarLit::I8(v) => format!("static_cast<std::int8_t>({v})"),
        ScalarLit::I16(v) => format!("static_cast<std::int16_t>({v})"),
        ScalarLit::I32(i32::MIN) => "(-INT32_C(2147483647) - 1)".to_owned(),
        ScalarLit::I32(v) if v < 0 => format!("-INT32_C({})", v.unsigned_abs()),
        ScalarLit::I32(v) => format!("INT32_C({v})"),
        ScalarLit::I64(i64::MIN) => "(-INT64_C(9223372036854775807) - 1)".to_owned(),
        ScalarLit::I64(v) if v < 0 => format!("-INT64_C({})", v.unsigned_abs()),
        ScalarLit::I64(v) => format!("INT64_C({v})"),
        ScalarLit::F32Bits(bits) => format!("std::bit_cast<float>(UINT32_C({bits}))"),
        ScalarLit::F64Bits(bits) => format!("std::bit_cast<double>(UINT64_C({bits}))"),
        ScalarLit::Bool(true) => "true".to_owned(),
        ScalarLit::Bool(false) => "false".to_owned(),
    }
}

fn cpp_type(ty: &Type) -> String {
    match ty {
        Type::U8 => "std::uint8_t".to_owned(),
        Type::U16 => "std::uint16_t".to_owned(),
        Type::U32 => "std::uint32_t".to_owned(),
        Type::U64 => "std::uint64_t".to_owned(),
        Type::I8 => "std::int8_t".to_owned(),
        Type::I16 => "std::int16_t".to_owned(),
        Type::I32 => "std::int32_t".to_owned(),
        Type::I64 => "std::int64_t".to_owned(),
        Type::F16 => "_Float16".to_owned(),
        Type::Bf16 => "__bf16".to_owned(),
        Type::F32 => "float".to_owned(),
        Type::F64 => "double".to_owned(),
        Type::Bool => "bool".to_owned(),
        Type::Unit => "void".to_owned(),
        Type::Named(name) => mangle_type_name(name),
        Type::Array { elem, len } => format!("std::array<{}, {len}>", cpp_type(elem)),
        Type::Vec { elem, lanes } => format!("aion_rt::AionVec<{}, {lanes}>", cpp_type(elem)),
        Type::Slice { elem } => {
            if elem.as_ref() == &Type::U8 {
                "AionSliceU8".to_owned()
            } else {
                format!("aion_rt::AionSlice<{}>", cpp_type(elem))
            }
        }
        Type::SliceMut { elem } => {
            if elem.as_ref() == &Type::U8 {
                "AionSliceMutU8".to_owned()
            } else {
                format!("aion_rt::AionSliceMut<{}>", cpp_type(elem))
            }
        }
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
    if is_cpp_keyword(&out) {
        out.push_str("_aion");
    }
    out
}

fn is_cpp_keyword(ident: &str) -> bool {
    matches!(
        ident,
        "alignas"
            | "alignof"
            | "and"
            | "asm"
            | "auto"
            | "bitand"
            | "bitor"
            | "bool"
            | "break"
            | "case"
            | "catch"
            | "char"
            | "class"
            | "compl"
            | "concept"
            | "const"
            | "consteval"
            | "constexpr"
            | "constinit"
            | "continue"
            | "decltype"
            | "default"
            | "delete"
            | "do"
            | "double"
            | "else"
            | "enum"
            | "explicit"
            | "export"
            | "extern"
            | "false"
            | "float"
            | "for"
            | "friend"
            | "goto"
            | "if"
            | "inline"
            | "int"
            | "long"
            | "mutable"
            | "namespace"
            | "new"
            | "noexcept"
            | "not"
            | "nullptr"
            | "operator"
            | "or"
            | "private"
            | "protected"
            | "public"
            | "register"
            | "requires"
            | "return"
            | "short"
            | "signed"
            | "sizeof"
            | "static"
            | "struct"
            | "switch"
            | "template"
            | "this"
            | "throw"
            | "true"
            | "try"
            | "typedef"
            | "typeid"
            | "typename"
            | "union"
            | "unsigned"
            | "using"
            | "virtual"
            | "void"
            | "volatile"
            | "while"
            | "xor"
    )
}

fn escape_line_directive_path(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    for ch in src.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' | '\r' => out.push(' '),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use aion_ir::{LANG_EPOCH, Param, Provenance};

    fn test_fn(id: &str, inputs: Vec<Param>, out_ty: Type, body: Expr) -> TopNode {
        TopNode::Fn(FnNode {
            lang_epoch: LANG_EPOCH,
            id: id.to_owned(),
            intent: format!("test {id}"),
            provenance: Provenance {
                author: "human".to_owned(),
                epoch: LANG_EPOCH,
                tool: "test".to_owned(),
            },
            effects: vec!["pure".to_owned()],
            fp: "strict".to_owned(),
            max_depth: None,
            inputs,
            output: Param {
                name: "out".to_owned(),
                ty: out_ty,
            },
            requires: vec![],
            ensures: vec![],
            scalar_oracle: None,
            body,
        })
    }

    #[test]
    fn strip_outer_parens_respects_balance() {
        assert_eq!(
            strip_outer_parens("((lit_len) == (UINT32_C(15)))"),
            "(lit_len) == (UINT32_C(15))"
        );
        assert_eq!(
            strip_outer_parens("(((lit_len) == (UINT32_C(15))))"),
            "(lit_len) == (UINT32_C(15))"
        );
        assert_eq!(strip_outer_parens("(a) == (b)"), "(a) == (b)");
        assert_eq!(
            strip_outer_parens("((a) == (b)) && ((c) == (d))"),
            "((a) == (b)) && ((c) == (d))"
        );
        assert_eq!(strip_outer_parens("(a == b)"), "a == b");
        assert_eq!(strip_outer_parens("(a)"), "a");
        assert_eq!(strip_outer_parens("((a))"), "a");
        assert_eq!(strip_outer_parens("()"), "()");
        assert_eq!(strip_outer_parens("(a))"), "(a))");
        assert_eq!(strip_outer_parens("  ( (x) < (y) )  "), "(x) < (y)");
    }

    #[test]
    fn if_and_while_conditions_avoid_parentheses_equality() {
        let eq_expr = Expr::ScalarAlu {
            op: "eq".to_owned(),
            ty: Type::Bool,
            args: vec![
                Expr::Ref("lit_len".to_owned()),
                Expr::Lit(ScalarLit::U32(15)),
            ],
            overflow: None,
            rounding: None,
        };
        let node = test_fn(
            "cmp.eq_cond",
            vec![Param {
                name: "lit_len".to_owned(),
                ty: Type::U32,
            }],
            Type::U32,
            Expr::Seq {
                stmts: vec![Expr::While {
                    max_iters: 8,
                    invariant: None,
                    decreases: Box::new(Expr::Ref("lit_len".to_owned())),
                    cond: Box::new(eq_expr.clone()),
                    body: Box::new(Expr::Break),
                }],
                tail: Some(Box::new(Expr::If {
                    cond: Box::new(eq_expr),
                    then_branch: Box::new(Expr::Lit(ScalarLit::U32(1))),
                    else_branch: Some(Box::new(Expr::Lit(ScalarLit::U32(0)))),
                })),
            },
        );
        let cpp = emit_cpp23_with_options(&[node], "cmp.aion", &CodegenOptions::default())
            .expect("emit succeeds");
        assert!(cpp.contains("if ((lit_len) == (UINT32_C(15))) {"));
        assert!(cpp.contains("while ((lit_len) == (UINT32_C(15))) {"));
        assert!(!cpp.contains("if (((lit_len) == (UINT32_C(15))))"));
        assert!(!cpp.contains("while (((lit_len) == (UINT32_C(15))))"));
    }

    #[test]
    fn auto_vectorizes_scalar_byte_copy_and_rle_loops() {
        let u8_slice = Type::Slice {
            elem: Box::new(Type::U8),
        };
        let u8_slice_mut = Type::SliceMut {
            elem: Box::new(Type::U8),
        };
        let add_u32 = |a: Expr, b: Expr| Expr::ScalarAlu {
            op: "add".to_owned(),
            ty: Type::U32,
            args: vec![a, b],
            overflow: Some("trap".to_owned()),
            rounding: None,
        };

        // 1. Cross-slice Form 1 copy: let b: u8 = src[src_off + i]; set dst[dst_off + i] = b;
        let cross_form1 = test_fn(
            "copy.cross_form1",
            vec![
                Param {
                    name: "src".to_owned(),
                    ty: u8_slice.clone(),
                },
                Param {
                    name: "dst".to_owned(),
                    ty: u8_slice_mut.clone(),
                },
                Param {
                    name: "src_off".to_owned(),
                    ty: Type::U32,
                },
                Param {
                    name: "dst_off".to_owned(),
                    ty: Type::U32,
                },
                Param {
                    name: "n".to_owned(),
                    ty: Type::U32,
                },
            ],
            Type::Unit,
            Expr::ForRange {
                var: "i".to_owned(),
                ty: Type::U32,
                start: Box::new(Expr::Lit(ScalarLit::U32(0))),
                end: Box::new(Expr::Ref("n".to_owned())),
                step: None,
                unroll: None,
                invariant: None,
                decreases: None,
                body: Box::new(Expr::Let {
                    name: "tmp".to_owned(),
                    is_mut: false,
                    ty: Type::U8,
                    val: Box::new(Expr::IndexGet {
                        base: Box::new(Expr::Ref("src".to_owned())),
                        index: Box::new(add_u32(
                            Expr::Ref("src_off".to_owned()),
                            Expr::Ref("i".to_owned()),
                        )),
                        elem_type: Type::U8,
                    }),
                    body: Box::new(Expr::SetMut {
                        target: "dst".to_owned(),
                        field: None,
                        index: Some(Box::new(add_u32(
                            Expr::Ref("i".to_owned()),
                            Expr::Ref("dst_off".to_owned()),
                        ))),
                        val: Box::new(Expr::Ref("tmp".to_owned())),
                        body: Box::new(Expr::Unit),
                    }),
                }),
            },
        );

        // 2. Cross-slice Form 2 copy: set dst[i] = src[i]: u8;
        let cross_form2 = test_fn(
            "copy.cross_form2",
            vec![
                Param {
                    name: "src".to_owned(),
                    ty: u8_slice,
                },
                Param {
                    name: "dst".to_owned(),
                    ty: u8_slice_mut.clone(),
                },
                Param {
                    name: "n".to_owned(),
                    ty: Type::U32,
                },
            ],
            Type::Unit,
            Expr::ForRange {
                var: "i".to_owned(),
                ty: Type::U32,
                start: Box::new(Expr::Lit(ScalarLit::U32(0))),
                end: Box::new(Expr::Ref("n".to_owned())),
                step: Some(Box::new(Expr::Lit(ScalarLit::U32(1)))),
                unroll: None,
                invariant: None,
                decreases: None,
                body: Box::new(Expr::SetMut {
                    target: "dst".to_owned(),
                    field: None,
                    index: Some(Box::new(Expr::Ref("i".to_owned()))),
                    val: Box::new(Expr::IndexGet {
                        base: Box::new(Expr::Ref("src".to_owned())),
                        index: Box::new(Expr::Ref("i".to_owned())),
                        elem_type: Type::U8,
                    }),
                    body: Box::new(Expr::Unit),
                }),
            },
        );

        // 3. Self-slice RLE copy (LZ4 match style): let si = match_pos + i; let di = op + i; let b = dst[si]; set dst[di] = b;
        let self_rle = test_fn(
            "copy.self_rle",
            vec![
                Param {
                    name: "dst".to_owned(),
                    ty: u8_slice_mut.clone(),
                },
                Param {
                    name: "match_pos".to_owned(),
                    ty: Type::U32,
                },
                Param {
                    name: "op".to_owned(),
                    ty: Type::U32,
                },
                Param {
                    name: "n".to_owned(),
                    ty: Type::U32,
                },
            ],
            Type::Unit,
            Expr::ForRange {
                var: "i".to_owned(),
                ty: Type::U32,
                start: Box::new(Expr::Lit(ScalarLit::U32(0))),
                end: Box::new(Expr::Ref("n".to_owned())),
                step: None,
                unroll: None,
                invariant: None,
                decreases: None,
                body: Box::new(Expr::Let {
                    name: "si".to_owned(),
                    is_mut: false,
                    ty: Type::U32,
                    val: Box::new(add_u32(
                        Expr::Ref("match_pos".to_owned()),
                        Expr::Ref("i".to_owned()),
                    )),
                    body: Box::new(Expr::Let {
                        name: "di".to_owned(),
                        is_mut: false,
                        ty: Type::U32,
                        val: Box::new(add_u32(
                            Expr::Ref("op".to_owned()),
                            Expr::Ref("i".to_owned()),
                        )),
                        body: Box::new(Expr::Let {
                            name: "b".to_owned(),
                            is_mut: false,
                            ty: Type::U8,
                            val: Box::new(Expr::IndexGet {
                                base: Box::new(Expr::Ref("dst".to_owned())),
                                index: Box::new(Expr::Ref("si".to_owned())),
                                elem_type: Type::U8,
                            }),
                            body: Box::new(Expr::SetMut {
                                target: "dst".to_owned(),
                                field: None,
                                index: Some(Box::new(Expr::Ref("di".to_owned()))),
                                val: Box::new(Expr::Ref("b".to_owned())),
                                body: Box::new(Expr::Unit),
                            }),
                        }),
                    }),
                }),
            },
        );

        // 4. Wrapping index add must NOT be vectorized.
        let wrapping_copy = test_fn(
            "copy.wrapping_skip",
            vec![
                Param {
                    name: "dst".to_owned(),
                    ty: u8_slice_mut,
                },
                Param {
                    name: "base".to_owned(),
                    ty: Type::U32,
                },
                Param {
                    name: "n".to_owned(),
                    ty: Type::U32,
                },
            ],
            Type::Unit,
            Expr::ForRange {
                var: "i".to_owned(),
                ty: Type::U32,
                start: Box::new(Expr::Lit(ScalarLit::U32(0))),
                end: Box::new(Expr::Ref("n".to_owned())),
                step: None,
                unroll: None,
                invariant: None,
                decreases: None,
                body: Box::new(Expr::SetMut {
                    target: "dst".to_owned(),
                    field: None,
                    index: Some(Box::new(Expr::ScalarAlu {
                        op: "add".to_owned(),
                        ty: Type::U32,
                        args: vec![Expr::Ref("base".to_owned()), Expr::Ref("i".to_owned())],
                        overflow: Some("wrap".to_owned()),
                        rounding: None,
                    })),
                    val: Box::new(Expr::IndexGet {
                        base: Box::new(Expr::Ref("dst".to_owned())),
                        index: Box::new(Expr::Ref("i".to_owned())),
                        elem_type: Type::U8,
                    }),
                    body: Box::new(Expr::Unit),
                }),
            },
        );

        let cpp = emit_cpp23_with_options(
            &[cross_form1, cross_form2, self_rle, wrapping_copy],
            "copy.aion",
            &CodegenOptions::default(),
        )
        .expect("emit succeeds");
        assert!(cpp.contains("#include <cstring>"));
        assert!(!cpp.contains("aion_rt::vload"));
        // 3 vectorized loops emit std::memmove; wrapping_skip must not.
        assert_eq!(cpp.matches("std::memmove(").count(), 3);
        // Self-copy RLE emits overlap guard, offset==1 std::memset fast path, and forward fallback loop.
        assert!(cpp.contains("if (__aion_cp_db_2 <= __aion_cp_sb_2 || (__aion_cp_db_2 - __aion_cp_sb_2) >= __aion_cp_n_2)"));
        assert!(cpp.contains("if ((__aion_cp_db_2 - __aion_cp_sb_2) == 1u)"));
        assert!(cpp.contains("std::memset(dst.ptr + __aion_cp_db_2, dst.ptr[__aion_cp_sb_2], __aion_cp_n_2);"));
        assert!(cpp.contains("dst.ptr[__aion_cp_db_2 + __aion_cp_i_2] = dst.ptr[__aion_cp_sb_2 + __aion_cp_i_2];"));
        // Checked base+start overflow guards & null guards present.
        assert!(cpp.contains("src.ptr == nullptr || dst.ptr == nullptr"));
        assert!(cpp.contains("std::numeric_limits<std::uint32_t>::max() - __aion_cp_last_s_0"));
        assert!(cpp.contains("aion_rt::index_set<true>(dst,"));
    }

    #[test]
    fn auto_vectorizes_tier1_reassociative_f32_dot_product() {
        let f32_slice = Type::Slice {
            elem: Box::new(Type::F32),
        };
        let make_dot_fn = |id: &str, fp: &str, loop_body: Expr| TopNode::Fn(FnNode {
            lang_epoch: LANG_EPOCH,
            id: id.to_owned(),
            intent: format!("dot {id}"),
            provenance: Provenance {
                author: "human".to_owned(),
                epoch: LANG_EPOCH,
                tool: "test".to_owned(),
            },
            effects: vec!["pure".to_owned()],
            fp: fp.to_owned(),
            max_depth: None,
            inputs: vec![
                Param {
                    name: "a".to_owned(),
                    ty: f32_slice.clone(),
                },
                Param {
                    name: "b".to_owned(),
                    ty: f32_slice.clone(),
                },
                Param {
                    name: "n".to_owned(),
                    ty: Type::U32,
                },
            ],
            output: Param {
                name: "out".to_owned(),
                ty: Type::F32,
            },
            requires: vec![],
            ensures: vec![],
            scalar_oracle: None,
            body: Expr::Let {
                name: "acc".to_owned(),
                is_mut: true,
                ty: Type::F32,
                val: Box::new(Expr::Lit(ScalarLit::F32Bits(0.0f32.to_bits()))),
                body: Box::new(Expr::Seq {
                    stmts: vec![Expr::ForRange {
                        var: "i".to_owned(),
                        ty: Type::U32,
                        start: Box::new(Expr::Lit(ScalarLit::U32(0))),
                        end: Box::new(Expr::Ref("n".to_owned())),
                        step: None,
                        unroll: None,
                        invariant: None,
                        decreases: None,
                        body: Box::new(loop_body),
                    }],
                    tail: Some(Box::new(Expr::Ref("acc".to_owned()))),
                }),
            },
        });

        let a_i = Expr::IndexGet {
            base: Box::new(Expr::Ref("a".to_owned())),
            index: Box::new(Expr::Ref("i".to_owned())),
            elem_type: Type::F32,
        };
        let b_i = Expr::IndexGet {
            base: Box::new(Expr::Ref("b".to_owned())),
            index: Box::new(Expr::Ref("i".to_owned())),
            elem_type: Type::F32,
        };
        let mul_direct = Expr::ScalarAlu {
            op: "fmul".to_owned(),
            ty: Type::F32,
            args: vec![a_i.clone(), b_i.clone()],
            overflow: None,
            rounding: None,
        };
        let mul_std = Expr::ScalarAlu {
            op: "mul".to_owned(),
            ty: Type::F32,
            args: vec![a_i.clone(), b_i.clone()],
            overflow: None,
            rounding: None,
        };

        // 1. Canonical fadd(acc, fmul(a[i], b[i]))
        let body_fadd_acc_lhs = Expr::SetMut {
            target: "acc".to_owned(),
            field: None,
            index: None,
            val: Box::new(Expr::ScalarAlu {
                op: "fadd".to_owned(),
                ty: Type::F32,
                args: vec![Expr::Ref("acc".to_owned()), mul_direct.clone()],
                overflow: None,
                rounding: None,
            }),
            body: Box::new(Expr::Unit),
        };

        // 1b. Canonical add(acc, mul(a[i], b[i])) (supported by scalar emitter too)
        let body_add_acc_lhs = Expr::SetMut {
            target: "acc".to_owned(),
            field: None,
            index: None,
            val: Box::new(Expr::ScalarAlu {
                op: "add".to_owned(),
                ty: Type::F32,
                args: vec![Expr::Ref("acc".to_owned()), mul_std],
                overflow: None,
                rounding: None,
            }),
            body: Box::new(Expr::Unit),
        };

        // 2. Commuted fadd(fmul(a[i], b[i]), acc)
        let body_fadd_acc_rhs = Expr::SetMut {
            target: "acc".to_owned(),
            field: None,
            index: None,
            val: Box::new(Expr::ScalarAlu {
                op: "fadd".to_owned(),
                ty: Type::F32,
                args: vec![mul_direct.clone(), Expr::Ref("acc".to_owned())],
                overflow: None,
                rounding: None,
            }),
            body: Box::new(Expr::Unit),
        };

        // 3. Optional immutable let p:f32 = fmul(a[i], b[i]); set acc = fadd(acc, p);
        let body_let_prod = Expr::Let {
            name: "p".to_owned(),
            is_mut: false,
            ty: Type::F32,
            val: Box::new(mul_direct),
            body: Box::new(Expr::SetMut {
                target: "acc".to_owned(),
                field: None,
                index: None,
                val: Box::new(Expr::ScalarAlu {
                    op: "fadd".to_owned(),
                    ty: Type::F32,
                    args: vec![Expr::Ref("acc".to_owned()), Expr::Ref("p".to_owned())],
                    overflow: None,
                    rounding: None,
                }),
                body: Box::new(Expr::Unit),
            }),
        };

        // 4. let ai = a[i]; let bi = b[i]; set acc = fma(ai, bi, acc);
        let body_fma_lets = Expr::Let {
            name: "ai".to_owned(),
            is_mut: false,
            ty: Type::F32,
            val: Box::new(a_i),
            body: Box::new(Expr::Let {
                name: "bi".to_owned(),
                is_mut: false,
                ty: Type::F32,
                val: Box::new(b_i),
                body: Box::new(Expr::SetMut {
                    target: "acc".to_owned(),
                    field: None,
                    index: None,
                    val: Box::new(Expr::ScalarAlu {
                        op: "fma".to_owned(),
                        ty: Type::F32,
                        args: vec![
                            Expr::Ref("ai".to_owned()),
                            Expr::Ref("bi".to_owned()),
                            Expr::Ref("acc".to_owned()),
                        ],
                        overflow: None,
                        rounding: Some("rn".to_owned()),
                    }),
                    body: Box::new(Expr::Unit),
                }),
            }),
        };

        let mut opts_t1 = CodegenOptions {
            default_tier: CodegenTier::Tier1SmtProved,
            ..CodegenOptions::default()
        };
        opts_t1
            .node_tiers
            .insert("dot.t2_reassoc".to_owned(), CodegenTier::Tier2FuzzSanitized);

        // Tier-1 @fp(reassociative) auto-vectorizes across all canonical forms.
        let cpp_t1_reassoc = emit_cpp23_with_options(
            &[
                make_dot_fn("dot.t1_fadd_lhs", "reassociative", body_fadd_acc_lhs),
                make_dot_fn("dot.t1_add_lhs", "reassociative", body_add_acc_lhs.clone()),
                make_dot_fn("dot.t1_fadd_rhs", "reassociative", body_fadd_acc_rhs),
                make_dot_fn("dot.t1_let_prod", "reassociative", body_let_prod),
                make_dot_fn("dot.t1_fma_lets", "reassociative", body_fma_lets.clone()),
            ],
            "dot_t1.aion",
            &opts_t1,
        )
        .expect("emit succeeds");
        assert!(cpp_t1_reassoc.contains("#include \"aion_rt_helpers.hpp\""));
        assert_eq!(cpp_t1_reassoc.matches("aion_rt::vfma(").count(), 5);
        assert_eq!(cpp_t1_reassoc.matches("aion_rt::vreduce_add(").count(), 5);
        assert_eq!(cpp_t1_reassoc.matches("aion_rt::vload<false, 16>(").count(), 10);
        assert!(cpp_t1_reassoc.contains("aion_rt::vsplat<float, 16>(0.0f)"));
        assert!(cpp_t1_reassoc.contains("if (a.ptr == nullptr || b.ptr == nullptr || __aion_dot_en_sz_0 > a.len || __aion_dot_en_sz_0 > b.len) { __builtin_trap(); }"));
        assert!(cpp_t1_reassoc.contains("for (; __aion_dot_en_sz_0 - __aion_dot_i_0 >= 16u; __aion_dot_i_0 += 16u)"));
        assert!(cpp_t1_reassoc.contains("acc = acc + a.ptr[__aion_dot_i_0] * b.ptr[__aion_dot_i_0];"));

        // Mixed module: Tier-1 @fp(reassociative) followed by Tier-1 @fp(strict) must NOT leak fp.
        let cpp_mixed = emit_cpp23_with_options(
            &[
                make_dot_fn("dot.t1_reassoc", "reassociative", body_fma_lets.clone()),
                make_dot_fn("dot.t1_strict", "strict", body_fma_lets.clone()),
                make_dot_fn("dot.t2_reassoc", "reassociative", body_fma_lets),
            ],
            "dot_mixed.aion",
            &opts_t1,
        )
        .expect("emit succeeds");
        assert_eq!(cpp_mixed.matches("aion_rt::vfma(").count(), 1);
        assert_eq!(cpp_mixed.matches("aion_rt::vreduce_add(").count(), 1);
        assert_eq!(cpp_mixed.matches("aion_rt::vload<false, 16>(").count(), 2);

        // Tier-1 @fp(strict) alone keeps exact scalar loop (NO vreduce_add).
        let cpp_t1_strict = emit_cpp23_with_options(
            &[make_dot_fn("dot.strict", "strict", body_add_acc_lhs.clone())],
            "dot_strict.aion",
            &CodegenOptions {
                default_tier: CodegenTier::Tier1SmtProved,
                ..CodegenOptions::default()
            },
        )
        .expect("emit succeeds");
        assert!(!cpp_t1_strict.contains("aion_rt::vreduce_add"));
        assert!(!cpp_t1_strict.contains("aion_rt::vfma"));
        assert!(!cpp_t1_strict.contains("aion_rt::vload<false, 16>"));

        // Tier-2 @fp(reassociative) keeps exact scalar loop (NO vreduce_add).
        let cpp_t2_reassoc = emit_cpp23_with_options(
            &[make_dot_fn("dot.t2", "reassociative", body_add_acc_lhs)],
            "dot_t2.aion",
            &CodegenOptions {
                default_tier: CodegenTier::Tier2FuzzSanitized,
                ..CodegenOptions::default()
            },
        )
        .expect("emit succeeds");
        assert!(!cpp_t2_reassoc.contains("aion_rt::vreduce_add"));
        assert!(!cpp_t2_reassoc.contains("aion_rt::vfma"));
        assert!(!cpp_t2_reassoc.contains("aion_rt::vload<false, 16>"));
    }

    #[test]
    fn auto_vectorizes_strict_elementwise_f32_loop() {
        let f32_slice = Type::Slice {
            elem: Box::new(Type::F32),
        };
        let f32_slice_mut = Type::SliceMut {
            elem: Box::new(Type::F32),
        };
        let alu_f32 = |op: &str, args: Vec<Expr>| Expr::ScalarAlu {
            op: op.to_owned(),
            ty: Type::F32,
            args,
            overflow: None,
            rounding: None,
        };
        let idx_f32 = |slice: &str, idx: Expr| Expr::IndexGet {
            base: Box::new(Expr::Ref(slice.to_owned())),
            index: Box::new(idx),
            elem_type: Type::F32,
        };

        // 1. Pure scalar saxpy under @fp(strict): set out[i] = add(mul(a, x[i]), y[i]);
        let saxpy = test_fn(
            "ew.saxpy",
            vec![
                Param {
                    name: "out".to_owned(),
                    ty: f32_slice_mut.clone(),
                },
                Param {
                    name: "x".to_owned(),
                    ty: f32_slice.clone(),
                },
                Param {
                    name: "y".to_owned(),
                    ty: f32_slice.clone(),
                },
                Param {
                    name: "a".to_owned(),
                    ty: Type::F32,
                },
                Param {
                    name: "n".to_owned(),
                    ty: Type::U32,
                },
            ],
            Type::Unit,
            Expr::ForRange {
                var: "i".to_owned(),
                ty: Type::U32,
                start: Box::new(Expr::Lit(ScalarLit::U32(0))),
                end: Box::new(Expr::Ref("n".to_owned())),
                step: None,
                unroll: None,
                invariant: None,
                decreases: None,
                body: Box::new(Expr::SetMut {
                    target: "out".to_owned(),
                    field: None,
                    index: Some(Box::new(Expr::Ref("i".to_owned()))),
                    val: Box::new(alu_f32(
                        "add",
                        vec![
                            alu_f32(
                                "mul",
                                vec![Expr::Ref("a".to_owned()), idx_f32("x", Expr::Ref("i".to_owned()))],
                            ),
                            idx_f32("y", Expr::Ref("i".to_owned())),
                        ],
                    )),
                    body: Box::new(Expr::Unit),
                }),
            },
        );

        // 2. In-place clamp_scale under @fp(strict): set x[i] = mul(min(max(x[i], lo), hi), scale);
        let clamp_scale = test_fn(
            "ew.clamp_scale",
            vec![
                Param {
                    name: "x".to_owned(),
                    ty: f32_slice_mut.clone(),
                },
                Param {
                    name: "lo".to_owned(),
                    ty: Type::F32,
                },
                Param {
                    name: "hi".to_owned(),
                    ty: Type::F32,
                },
                Param {
                    name: "scale".to_owned(),
                    ty: Type::F32,
                },
                Param {
                    name: "n".to_owned(),
                    ty: Type::U32,
                },
            ],
            Type::Unit,
            Expr::ForRange {
                var: "i".to_owned(),
                ty: Type::U32,
                start: Box::new(Expr::Lit(ScalarLit::U32(0))),
                end: Box::new(Expr::Ref("n".to_owned())),
                step: Some(Box::new(Expr::Lit(ScalarLit::U32(1)))),
                unroll: None,
                invariant: None,
                decreases: None,
                body: Box::new(Expr::SetMut {
                    target: "x".to_owned(),
                    field: None,
                    index: Some(Box::new(Expr::Ref("i".to_owned()))),
                    val: Box::new(alu_f32(
                        "mul",
                        vec![
                            alu_f32(
                                "min",
                                vec![
                                    alu_f32(
                                        "max",
                                        vec![
                                            idx_f32("x", Expr::Ref("i".to_owned())),
                                            Expr::Ref("lo".to_owned()),
                                        ],
                                    ),
                                    Expr::Ref("hi".to_owned()),
                                ],
                            ),
                            Expr::Ref("scale".to_owned()),
                        ],
                    )),
                    body: Box::new(Expr::Unit),
                }),
            },
        );

        // 3. Remaining pure elementwise ops: fma, sqrt, abs, neg, div, sub, FloatLit (F32Bits).
        let ops_mix = test_fn(
            "ew.ops_mix",
            vec![
                Param {
                    name: "dst".to_owned(),
                    ty: f32_slice_mut.clone(),
                },
                Param {
                    name: "src".to_owned(),
                    ty: f32_slice.clone(),
                },
                Param {
                    name: "n".to_owned(),
                    ty: Type::U32,
                },
            ],
            Type::Unit,
            Expr::ForRange {
                var: "i".to_owned(),
                ty: Type::U32,
                start: Box::new(Expr::Lit(ScalarLit::U32(0))),
                end: Box::new(Expr::Ref("n".to_owned())),
                step: None,
                unroll: None,
                invariant: None,
                decreases: None,
                body: Box::new(Expr::SetMut {
                    target: "dst".to_owned(),
                    field: None,
                    index: Some(Box::new(Expr::Ref("i".to_owned()))),
                    val: Box::new(alu_f32(
                        "fma",
                        vec![
                            alu_f32("sqrt", vec![alu_f32("abs", vec![idx_f32("src", Expr::Ref("i".to_owned()))])]),
                            alu_f32(
                                "neg",
                                vec![alu_f32(
                                    "div",
                                    vec![
                                        idx_f32("src", Expr::Ref("i".to_owned())),
                                        Expr::Lit(ScalarLit::F32Bits(2.0f32.to_bits())),
                                    ],
                                )],
                            ),
                            alu_f32(
                                "sub",
                                vec![
                                    idx_f32("src", Expr::Ref("i".to_owned())),
                                    Expr::Lit(ScalarLit::F32Bits(1.0f32.to_bits())),
                                ],
                            ),
                        ],
                    )),
                    body: Box::new(Expr::Unit),
                }),
            },
        );

        // 4. Non-elementwise index (x[i + 1]) must fall back to normal scalar emission.
        let non_elem_idx = test_fn(
            "ew.non_elem_idx",
            vec![
                Param {
                    name: "out".to_owned(),
                    ty: f32_slice_mut.clone(),
                },
                Param {
                    name: "x".to_owned(),
                    ty: f32_slice.clone(),
                },
                Param {
                    name: "n".to_owned(),
                    ty: Type::U32,
                },
            ],
            Type::Unit,
            Expr::ForRange {
                var: "i".to_owned(),
                ty: Type::U32,
                start: Box::new(Expr::Lit(ScalarLit::U32(0))),
                end: Box::new(Expr::Ref("n".to_owned())),
                step: None,
                unroll: None,
                invariant: None,
                decreases: None,
                body: Box::new(Expr::SetMut {
                    target: "out".to_owned(),
                    field: None,
                    index: Some(Box::new(Expr::Ref("i".to_owned()))),
                    val: Box::new(idx_f32(
                        "x",
                        Expr::ScalarAlu {
                            op: "add".to_owned(),
                            ty: Type::U32,
                            args: vec![Expr::Ref("i".to_owned()), Expr::Lit(ScalarLit::U32(1))],
                            overflow: Some("trap".to_owned()),
                            rounding: None,
                        },
                    )),
                    body: Box::new(Expr::Unit),
                }),
            },
        );

        // 5. Mutable f32 scalar reference must fall back to normal scalar emission.
        let mut_scalar_skip = test_fn(
            "ew.mut_scalar_skip",
            vec![
                Param {
                    name: "out".to_owned(),
                    ty: f32_slice_mut,
                },
                Param {
                    name: "x".to_owned(),
                    ty: f32_slice,
                },
                Param {
                    name: "n".to_owned(),
                    ty: Type::U32,
                },
            ],
            Type::Unit,
            Expr::Let {
                name: "k".to_owned(),
                is_mut: true,
                ty: Type::F32,
                val: Box::new(Expr::Lit(ScalarLit::F32Bits(2.0f32.to_bits()))),
                body: Box::new(Expr::ForRange {
                    var: "i".to_owned(),
                    ty: Type::U32,
                    start: Box::new(Expr::Lit(ScalarLit::U32(0))),
                    end: Box::new(Expr::Ref("n".to_owned())),
                    step: None,
                    unroll: None,
                    invariant: None,
                    decreases: None,
                    body: Box::new(Expr::SetMut {
                        target: "out".to_owned(),
                        field: None,
                        index: Some(Box::new(Expr::Ref("i".to_owned()))),
                        val: Box::new(alu_f32(
                            "mul",
                            vec![Expr::Ref("k".to_owned()), idx_f32("x", Expr::Ref("i".to_owned()))],
                        )),
                        body: Box::new(Expr::Unit),
                    }),
                }),
            },
        );

        let nodes = vec![saxpy, clamp_scale, ops_mix, non_elem_idx, mut_scalar_skip];
        for tier in [CodegenTier::Tier1SmtProved, CodegenTier::Tier2FuzzSanitized] {
            let cpp = emit_cpp23_with_options(
                &nodes,
                "ew.aion",
                &CodegenOptions {
                    default_tier: tier,
                    ..CodegenOptions::default()
                },
            )
            .expect("emit succeeds");
            assert_eq!(cpp.matches("#pragma clang loop vectorize(enable)").count(), 3);
            assert!(cpp.contains(
                "if (out.ptr == nullptr || __aion_ew_en_sz_0 > out.len || x.ptr == nullptr || __aion_ew_en_sz_0 > x.len || y.ptr == nullptr || __aion_ew_en_sz_0 > y.len) { __builtin_trap(); }"
            ));
            assert!(cpp.contains(
                "out.ptr[__aion_ew_i_0] = ((((a) * (x.ptr[__aion_ew_i_0]))) + (y.ptr[__aion_ew_i_0]));"
            ));
            assert!(cpp.contains(
                "if (x.ptr == nullptr || __aion_ew_en_sz_1 > x.len) { __builtin_trap(); }"
            ));
            assert!(cpp.contains(
                "x.ptr[__aion_ew_i_1] = ((std::fmin(std::fmax(x.ptr[__aion_ew_i_1], lo), hi)) * (scale));"
            ));
            assert!(cpp.contains(
                "if (dst.ptr == nullptr || __aion_ew_en_sz_2 > dst.len || src.ptr == nullptr || __aion_ew_en_sz_2 > src.len) { __builtin_trap(); }"
            ));
            assert!(cpp.contains("std::fma(std::sqrt(std::fabs(src.ptr[__aion_ew_i_2])), (-(((src.ptr[__aion_ew_i_2]) / (std::bit_cast<float>(UINT32_C(1073741824)))))), ((src.ptr[__aion_ew_i_2]) - (std::bit_cast<float>(UINT32_C(1065353216)))))"));
            assert_eq!(cpp.matches("aion_rt::index_get<true>(").count(), 2);
            assert_eq!(cpp.matches("aion_rt::index_set<true>(").count(), 2);
        }
    }

    #[test]
    fn auto_vectorizes_elementwise_int_loop() {
        let slice_of = |t: Type| Type::Slice { elem: Box::new(t) };
        let slice_mut_of = |t: Type| Type::SliceMut { elem: Box::new(t) };
        let alu_int = |op: &str, ty: Type, args: Vec<Expr>, overflow: Option<&str>| Expr::ScalarAlu {
            op: op.to_owned(),
            ty,
            args,
            overflow: overflow.map(str::to_owned),
            rounding: None,
        };
        let idx_int = |slice: &str, elem_type: Type| Expr::IndexGet {
            base: Box::new(Expr::Ref(slice.to_owned())),
            index: Box::new(Expr::Ref("i".to_owned())),
            elem_type,
        };
        let for_set = |target: &str, step: Option<Expr>, val: Expr| Expr::ForRange {
            var: "i".to_owned(),
            ty: Type::U32,
            start: Box::new(Expr::Lit(ScalarLit::U32(0))),
            end: Box::new(Expr::Ref("n".to_owned())),
            step: step.map(Box::new),
            unroll: None,
            invariant: None,
            decreases: None,
            body: Box::new(Expr::SetMut {
                target: target.to_owned(),
                field: None,
                index: Some(Box::new(Expr::Ref("i".to_owned()))),
                val: Box::new(val),
                body: Box::new(Expr::Unit),
            }),
        };

        // 1. u32 wrapping add/xor/shift:
        //    set out[i] = alu::xor<u32>(alu::add<u32>(a[i], k)[overflow=wrap], alu::shl<u32>(b[i], u32(3)));
        let u32_mix = test_fn(
            "ewi.u32_mix",
            vec![
                Param {
                    name: "out".to_owned(),
                    ty: slice_mut_of(Type::U32),
                },
                Param {
                    name: "a".to_owned(),
                    ty: slice_of(Type::U32),
                },
                Param {
                    name: "b".to_owned(),
                    ty: slice_of(Type::U32),
                },
                Param {
                    name: "k".to_owned(),
                    ty: Type::U32,
                },
                Param {
                    name: "n".to_owned(),
                    ty: Type::U32,
                },
            ],
            Type::Unit,
            for_set(
                "out",
                None,
                alu_int(
                    "xor",
                    Type::U32,
                    vec![
                        alu_int(
                            "add",
                            Type::U32,
                            vec![idx_int("a", Type::U32), Expr::Ref("k".to_owned())],
                            Some("wrap"),
                        ),
                        alu_int(
                            "shl",
                            Type::U32,
                            vec![idx_int("b", Type::U32), Expr::Lit(ScalarLit::U32(3))],
                            None,
                        ),
                    ],
                    None,
                ),
            ),
        );

        // 2. i32 wrapping add (must emit unsigned std::uint32_t arithmetic).
        let i32_wrap_add = test_fn(
            "ewi.i32_wrap_add",
            vec![
                Param {
                    name: "out".to_owned(),
                    ty: slice_mut_of(Type::I32),
                },
                Param {
                    name: "a".to_owned(),
                    ty: slice_of(Type::I32),
                },
                Param {
                    name: "b".to_owned(),
                    ty: slice_of(Type::I32),
                },
                Param {
                    name: "n".to_owned(),
                    ty: Type::U32,
                },
            ],
            Type::Unit,
            for_set(
                "out",
                Some(Expr::Lit(ScalarLit::U32(1))),
                alu_int(
                    "add",
                    Type::I32,
                    vec![idx_int("a", Type::I32), idx_int("b", Type::I32)],
                    Some("wrap"),
                ),
            ),
        );

        // 3. u8 bitwise xor mask.
        let u8_xor_mask = test_fn(
            "ewi.u8_xor_mask",
            vec![
                Param {
                    name: "out".to_owned(),
                    ty: slice_mut_of(Type::U8),
                },
                Param {
                    name: "a".to_owned(),
                    ty: slice_of(Type::U8),
                },
                Param {
                    name: "n".to_owned(),
                    ty: Type::U32,
                },
            ],
            Type::Unit,
            for_set(
                "out",
                None,
                alu_int(
                    "xor",
                    Type::U8,
                    vec![idx_int("a", Type::U8), Expr::Lit(ScalarLit::U8(0x5a))],
                    None,
                ),
            ),
        );

        // 4. Reject overflow=trap.
        let reject_trap = test_fn(
            "ewi.reject_trap",
            vec![
                Param {
                    name: "out".to_owned(),
                    ty: slice_mut_of(Type::U32),
                },
                Param {
                    name: "a".to_owned(),
                    ty: slice_of(Type::U32),
                },
                Param {
                    name: "k".to_owned(),
                    ty: Type::U32,
                },
                Param {
                    name: "n".to_owned(),
                    ty: Type::U32,
                },
            ],
            Type::Unit,
            for_set(
                "out",
                None,
                alu_int(
                    "add",
                    Type::U32,
                    vec![idx_int("a", Type::U32), Expr::Ref("k".to_owned())],
                    Some("trap"),
                ),
            ),
        );

        // 5. Reject overflow=sat.
        let reject_sat = test_fn(
            "ewi.reject_sat",
            vec![
                Param {
                    name: "out".to_owned(),
                    ty: slice_mut_of(Type::U32),
                },
                Param {
                    name: "a".to_owned(),
                    ty: slice_of(Type::U32),
                },
                Param {
                    name: "k".to_owned(),
                    ty: Type::U32,
                },
                Param {
                    name: "n".to_owned(),
                    ty: Type::U32,
                },
            ],
            Type::Unit,
            for_set(
                "out",
                None,
                alu_int(
                    "add",
                    Type::U32,
                    vec![idx_int("a", Type::U32), Expr::Ref("k".to_owned())],
                    Some("sat"),
                ),
            ),
        );

        // 6. Reject variable shift amount.
        let reject_var_shift = test_fn(
            "ewi.reject_var_shift",
            vec![
                Param {
                    name: "out".to_owned(),
                    ty: slice_mut_of(Type::U32),
                },
                Param {
                    name: "a".to_owned(),
                    ty: slice_of(Type::U32),
                },
                Param {
                    name: "sh".to_owned(),
                    ty: Type::U32,
                },
                Param {
                    name: "n".to_owned(),
                    ty: Type::U32,
                },
            ],
            Type::Unit,
            for_set(
                "out",
                None,
                alu_int(
                    "shl",
                    Type::U32,
                    vec![idx_int("a", Type::U32), Expr::Ref("sh".to_owned())],
                    None,
                ),
            ),
        );

        // 7. Reject shift amount >= bit_width(T).
        let reject_shift_oob = test_fn(
            "ewi.reject_shift_oob",
            vec![
                Param {
                    name: "out".to_owned(),
                    ty: slice_mut_of(Type::U32),
                },
                Param {
                    name: "a".to_owned(),
                    ty: slice_of(Type::U32),
                },
                Param {
                    name: "n".to_owned(),
                    ty: Type::U32,
                },
            ],
            Type::Unit,
            for_set(
                "out",
                None,
                alu_int(
                    "shl",
                    Type::U32,
                    vec![idx_int("a", Type::U32), Expr::Lit(ScalarLit::U32(32))],
                    None,
                ),
            ),
        );

        let nodes = vec![
            u32_mix,
            i32_wrap_add,
            u8_xor_mask,
            reject_trap,
            reject_sat,
            reject_var_shift,
            reject_shift_oob,
        ];
        for tier in [CodegenTier::Tier1SmtProved, CodegenTier::Tier2FuzzSanitized] {
            let cpp = emit_cpp23_with_options(
                &nodes,
                "ewi.aion",
                &CodegenOptions {
                    default_tier: tier,
                    ..CodegenOptions::default()
                },
            )
            .expect("emit succeeds");
            assert_eq!(cpp.matches("#pragma clang loop vectorize(enable)").count(), 3);
            assert!(cpp.contains(
                "if (out.ptr == nullptr || __aion_ewi_en_sz_0 > out.len || a.ptr == nullptr || __aion_ewi_en_sz_0 > a.len || b.ptr == nullptr || __aion_ewi_en_sz_0 > b.len) { __builtin_trap(); }"
            ));
            assert!(cpp.contains(
                "out.ptr[__aion_ewi_i_0] = (static_cast<std::uint32_t>((static_cast<std::uint32_t>(a.ptr[__aion_ewi_i_0]) + static_cast<std::uint32_t>(k))) ^ static_cast<std::uint32_t>((static_cast<std::uint32_t>(b.ptr[__aion_ewi_i_0]) << 3u)));"
            ));
            assert!(cpp.contains(
                "if (out.ptr == nullptr || __aion_ewi_en_sz_1 > out.len || a.ptr == nullptr || __aion_ewi_en_sz_1 > a.len || b.ptr == nullptr || __aion_ewi_en_sz_1 > b.len) { __builtin_trap(); }"
            ));
            assert!(cpp.contains(
                "out.ptr[__aion_ewi_i_1] = static_cast<std::int32_t>((static_cast<std::uint32_t>(a.ptr[__aion_ewi_i_1]) + static_cast<std::uint32_t>(b.ptr[__aion_ewi_i_1])));"
            ));
            assert!(cpp.contains(
                "if (out.ptr == nullptr || __aion_ewi_en_sz_2 > out.len || a.ptr == nullptr || __aion_ewi_en_sz_2 > a.len) { __builtin_trap(); }"
            ));
            assert!(cpp.contains(
                "out.ptr[__aion_ewi_i_2] = static_cast<std::uint8_t>((static_cast<std::uint32_t>(a.ptr[__aion_ewi_i_2]) ^ static_cast<std::uint32_t>(static_cast<std::uint8_t>(90u))));"
            ));
            assert_eq!(cpp.matches("aion_rt::index_get<true>(").count(), 4);
            assert_eq!(cpp.matches("aion_rt::index_set<true>(").count(), 4);
        }
    }

    #[test]
    fn auto_vectorizes_int_reduction_loop() {
        let slice_of = |t: Type| Type::Slice { elem: Box::new(t) };
        let slice_mut_of = |t: Type| Type::SliceMut { elem: Box::new(t) };
        let alu_int = |op: &str, ty: Type, args: Vec<Expr>, overflow: Option<&str>| Expr::ScalarAlu {
            op: op.to_owned(),
            ty,
            args,
            overflow: overflow.map(str::to_owned),
            rounding: None,
        };
        let idx_int = |slice: &str, elem_type: Type| Expr::IndexGet {
            base: Box::new(Expr::Ref(slice.to_owned())),
            index: Box::new(Expr::Ref("i".to_owned())),
            elem_type,
        };
        let reduce_fn = |id: &str,
                         src_ty: Type,
                         elem_ty: Type,
                         init: ScalarLit,
                         step: Option<Expr>,
                         val: Expr| {
            test_fn(
                id,
                vec![
                    Param {
                        name: "src".to_owned(),
                        ty: src_ty,
                    },
                    Param {
                        name: "n".to_owned(),
                        ty: Type::U32,
                    },
                ],
                elem_ty.clone(),
                Expr::Let {
                    name: "acc".to_owned(),
                    is_mut: true,
                    ty: elem_ty,
                    val: Box::new(Expr::Lit(init)),
                    body: Box::new(Expr::Seq {
                        stmts: vec![Expr::ForRange {
                            var: "i".to_owned(),
                            ty: Type::U32,
                            start: Box::new(Expr::Lit(ScalarLit::U32(0))),
                            end: Box::new(Expr::Ref("n".to_owned())),
                            step: step.map(Box::new),
                            unroll: None,
                            invariant: None,
                            decreases: None,
                            body: Box::new(Expr::SetMut {
                                target: "acc".to_owned(),
                                field: None,
                                index: None,
                                val: Box::new(val),
                                body: Box::new(Expr::Unit),
                            }),
                        }],
                        tail: Some(Box::new(Expr::Ref("acc".to_owned()))),
                    }),
                },
            )
        };

        // 1. u32 wrapping sum.
        let u32_sum_wrap = reduce_fn(
            "red.u32_sum_wrap",
            slice_of(Type::U32),
            Type::U32,
            ScalarLit::U32(0),
            None,
            alu_int(
                "add",
                Type::U32,
                vec![Expr::Ref("acc".to_owned()), idx_int("src", Type::U32)],
                Some("wrap"),
            ),
        );

        // 2. i32 wrapping sum (commuted operands, literal-1 step, unsigned accumulator cast).
        let i32_sum_wrap = reduce_fn(
            "red.i32_sum_wrap",
            slice_mut_of(Type::I32),
            Type::I32,
            ScalarLit::I32(0),
            Some(Expr::Lit(ScalarLit::U32(1))),
            alu_int(
                "add",
                Type::I32,
                vec![idx_int("src", Type::I32), Expr::Ref("acc".to_owned())],
                Some("wrap"),
            ),
        );

        // 3. u32 xor fold.
        let u32_xor_fold = reduce_fn(
            "red.u32_xor_fold",
            slice_of(Type::U32),
            Type::U32,
            ScalarLit::U32(0),
            None,
            alu_int(
                "xor",
                Type::U32,
                vec![Expr::Ref("acc".to_owned()), idx_int("src", Type::U32)],
                None,
            ),
        );

        // 4. u32 max_u fold.
        let u32_max_u_fold = reduce_fn(
            "red.u32_max_u_fold",
            slice_of(Type::U32),
            Type::U32,
            ScalarLit::U32(0),
            None,
            alu_int(
                "max_u",
                Type::U32,
                vec![Expr::Ref("acc".to_owned()), idx_int("src", Type::U32)],
                None,
            ),
        );

        // 5. Reject overflow=trap.
        let reject_trap = reduce_fn(
            "red.reject_trap",
            slice_of(Type::U32),
            Type::U32,
            ScalarLit::U32(0),
            None,
            alu_int(
                "add",
                Type::U32,
                vec![Expr::Ref("acc".to_owned()), idx_int("src", Type::U32)],
                Some("trap"),
            ),
        );

        // 6. Reject overflow=sat.
        let reject_sat = reduce_fn(
            "red.reject_sat",
            slice_of(Type::U32),
            Type::U32,
            ScalarLit::U32(0),
            None,
            alu_int(
                "add",
                Type::U32,
                vec![Expr::Ref("acc".to_owned()), idx_int("src", Type::U32)],
                Some("sat"),
            ),
        );

        // 7. Reject sub.
        let reject_sub = reduce_fn(
            "red.reject_sub",
            slice_of(Type::U32),
            Type::U32,
            ScalarLit::U32(0),
            None,
            alu_int(
                "sub",
                Type::U32,
                vec![Expr::Ref("acc".to_owned()), idx_int("src", Type::U32)],
                Some("wrap"),
            ),
        );

        let nodes = vec![
            u32_sum_wrap,
            i32_sum_wrap,
            u32_xor_fold,
            u32_max_u_fold,
            reject_trap,
            reject_sat,
            reject_sub,
        ];
        for tier in [CodegenTier::Tier1SmtProved, CodegenTier::Tier2FuzzSanitized] {
            let cpp = emit_cpp23_with_options(
                &nodes,
                "red.aion",
                &CodegenOptions {
                    default_tier: tier,
                    ..CodegenOptions::default()
                },
            )
            .expect("emit succeeds");
            assert_eq!(cpp.matches("#pragma clang loop vectorize(enable)").count(), 4);
            assert!(cpp.contains(
                "if (src.ptr == nullptr || __aion_red_en_sz_0 > src.len) { __builtin_trap(); }"
            ));
            assert!(cpp.contains(
                "std::uint32_t __aion_red_acc_0 = static_cast<std::uint32_t>(acc);"
            ));
            assert!(cpp.contains(
                "__aion_red_acc_0 = (static_cast<std::uint32_t>(__aion_red_acc_0) + static_cast<std::uint32_t>(src.ptr[__aion_red_i_0]));"
            ));
            assert!(cpp.contains("acc = static_cast<std::uint32_t>(__aion_red_acc_0);"));
            assert!(cpp.contains(
                "if (src.ptr == nullptr || __aion_red_en_sz_1 > src.len) { __builtin_trap(); }"
            ));
            assert!(cpp.contains(
                "std::uint32_t __aion_red_acc_1 = static_cast<std::uint32_t>(acc);"
            ));
            assert!(cpp.contains(
                "__aion_red_acc_1 = (static_cast<std::uint32_t>(__aion_red_acc_1) + static_cast<std::uint32_t>(src.ptr[__aion_red_i_1]));"
            ));
            assert!(cpp.contains("acc = static_cast<std::int32_t>(__aion_red_acc_1);"));
            assert!(cpp.contains(
                "if (src.ptr == nullptr || __aion_red_en_sz_2 > src.len) { __builtin_trap(); }"
            ));
            assert!(cpp.contains(
                "__aion_red_acc_2 = (static_cast<std::uint32_t>(__aion_red_acc_2) ^ static_cast<std::uint32_t>(src.ptr[__aion_red_i_2]));"
            ));
            assert!(cpp.contains(
                "if (src.ptr == nullptr || __aion_red_en_sz_3 > src.len) { __builtin_trap(); }"
            ));
            assert!(cpp.contains("const std::uint32_t __aion_red_el_3 = src.ptr[__aion_red_i_3];"));
            assert!(cpp.contains(
                "__aion_red_acc_3 = static_cast<std::uint32_t>((__aion_red_el_3 > __aion_red_acc_3 ? __aion_red_el_3 : __aion_red_acc_3));"
            ));
            assert_eq!(cpp.matches("aion_rt::index_get<true>(").count(), 3);
        }
    }
}
