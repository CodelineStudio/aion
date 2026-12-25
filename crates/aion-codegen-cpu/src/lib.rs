// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//! `aion-codegen-cpu`: Deterministic C++23 & Rust 2024 emitters and `clang++ 23` + `mold` builder.

mod cpp;
mod header_import;
mod rust_emit;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use aion_ir::{AionDiagnostic, Expr, TopNode, Type};
use serde::{Deserialize, Serialize};

pub use cpp::{
    IsaDylibArtifact, IsaDylibManifest, build_isa_dylibs, build_native_executable_with_options,
    emit_cpp23_with_options,
};
pub use header_import::*;
pub use rust_emit::emit_rust;

/// Codegen safety/optimization tier derived from `aion-verify` receipts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CodegenTier {
    /// Allows `[[assume]]`, `__builtin_unreachable()`, `__restrict`, and reassociative FMA.
    Tier1SmtProved,
    /// ZERO `[[assume]]`; keeps `__builtin_trap()`, runtime bounds checks, and `__fuel` guards.
    Tier2FuzzSanitized,
}

/// Configuration controlling optimization level, target ISA, and per-node verification tiers.
#[derive(Debug, Clone)]
pub struct CodegenOptions {
    /// Optimization level: `"O2"` or `"O3"` (default `"O2"`).
    pub opt_level: String,
    /// Optional `-march=<arch>` target flag (e.g. `Some("znver4")`).
    pub march: Option<String>,
    /// Default tier applied to nodes missing from `node_tiers` (default `Tier2FuzzSanitized`).
    pub default_tier: CodegenTier,
    /// Per-node tier overrides keyed by canonical Aion node ID.
    pub node_tiers: BTreeMap<String, CodegenTier>,
    /// Canonical Aion node IDs whose static slice bounds have been proved by `aion-verify`.
    pub bounds_proved_nodes: std::collections::BTreeSet<String>,
}

impl Default for CodegenOptions {
    fn default() -> Self {
        Self {
            opt_level: "O2".to_owned(),
            march: None,
            default_tier: CodegenTier::Tier2FuzzSanitized,
            node_tiers: BTreeMap::new(),
            bounds_proved_nodes: std::collections::BTreeSet::new(),
        }
    }
}

impl CodegenOptions {
    /// Look up the effective [`CodegenTier`] for `node_id`.
    pub fn tier_for(&self, node_id: &str) -> CodegenTier {
        self.node_tiers
            .get(node_id)
            .copied()
            .unwrap_or(self.default_tier)
    }
}

/// Emit deterministic, `#line`-annotated C++23 with default [`CodegenOptions`].
pub fn emit_cpp23(nodes: &[TopNode], source_name: &str) -> Result<String, AionDiagnostic> {
    emit_cpp23_with_options(nodes, source_name, &CodegenOptions::default())
}

/// Write runtime sources and generated C++23 into `work_dir`, compile with `clang`/`clang++`,
/// and link with `mold` using default [`CodegenOptions`].
pub fn build_native_executable(
    nodes: &[TopNode],
    source_name: &str,
    out_exe: &Path,
    work_dir: &Path,
) -> Result<PathBuf, String> {
    build_native_executable_with_options(
        nodes,
        source_name,
        out_exe,
        work_dir,
        &CodegenOptions::default(),
    )
}

pub(crate) fn is_int_type(ty: &Type) -> bool {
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

pub(crate) fn is_signed_int_type(ty: &Type) -> bool {
    matches!(ty, Type::I8 | Type::I16 | Type::I32 | Type::I64)
}

pub(crate) fn is_unsigned_int_type(ty: &Type) -> bool {
    matches!(ty, Type::U8 | Type::U16 | Type::U32 | Type::U64)
}

pub(crate) fn is_float_type(ty: &Type) -> bool {
    matches!(ty, Type::F16 | Type::Bf16 | Type::F32 | Type::F64)
}

pub(crate) fn int_bit_width(ty: &Type) -> u32 {
    match ty {
        Type::U8 | Type::I8 => 8,
        Type::U16 | Type::I16 => 16,
        Type::U32 | Type::I32 => 32,
        Type::U64 | Type::I64 => 64,
        _ => 32,
    }
}

pub(crate) fn mangle_fn_id(id: &str) -> String {
    let mut out = String::with_capacity("aion_fn_".len() + id.len() + 4);
    out.push_str("aion_fn_");
    for ch in id.chars() {
        match ch {
            '.' => out.push_str("__"),
            'a'..='z' | 'A'..='Z' | '0'..='9' | '_' => out.push(ch),
            _ => out.push('_'),
        }
    }
    out
}

pub(crate) fn mangle_type_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len() + 4);
    for ch in name.chars() {
        match ch {
            '.' => out.push_str("__"),
            'a'..='z' | 'A'..='Z' | '0'..='9' | '_' => out.push(ch),
            _ => out.push('_'),
        }
    }
    if out.is_empty() || out.as_bytes()[0].is_ascii_digit() {
        out.insert(0, '_');
    }
    out
}

pub(crate) fn codegen_diag(code: &str, node_id: &str, suggested: &str) -> AionDiagnostic {
    AionDiagnostic {
        error_code: code.to_owned(),
        node_id: node_id.to_owned(),
        violated_clause_idx: -1,
        minimal_counterexample_inputs: serde_json::json!({}),
        suggested_ast_repair_op: suggested.to_owned(),
    }
}

pub(crate) fn contains_loop(expr: &Expr) -> bool {
    match expr {
        Expr::ForRange { .. } | Expr::While { .. } => true,
        Expr::ArrayLit { elems, .. } => elems.iter().any(contains_loop),
        Expr::Call { args, .. } => args.iter().any(contains_loop),
        Expr::SliceView {
            base, offset, len, ..
        } => contains_loop(base) || contains_loop(offset) || contains_loop(len),
        Expr::ScalarAlu { args, .. } | Expr::SimdLaneOp { args, .. } => {
            args.iter().any(contains_loop)
        }
        Expr::If {
            cond,
            then_branch,
            else_branch,
        } => {
            contains_loop(cond)
                || contains_loop(then_branch)
                || else_branch.as_deref().is_some_and(contains_loop)
        }
        Expr::Let { val, body, .. } => contains_loop(val) || contains_loop(body),
        Expr::Return(inner) | Expr::Assert(inner) => contains_loop(inner),
        Expr::Seq { stmts, tail } => {
            stmts.iter().any(contains_loop) || tail.as_deref().is_some_and(contains_loop)
        }
        Expr::StructLit { fields, .. } => fields.iter().any(|(_, e)| contains_loop(e)),
        Expr::Field { base, .. } => contains_loop(base),
        Expr::EnumLit { payload, .. } => payload.as_deref().is_some_and(contains_loop),
        Expr::Match { scrutinee, arms } => {
            contains_loop(scrutinee) || arms.iter().any(|a| contains_loop(&a.body))
        }
        Expr::IndexGet { base, index, .. } => contains_loop(base) || contains_loop(index),
        Expr::SetMut {
            index, val, body, ..
        } => {
            index.as_deref().is_some_and(contains_loop)
                || contains_loop(val)
                || contains_loop(body)
        }
        Expr::Unit | Expr::Ref(_) | Expr::Lit(_) | Expr::ByteLit(_) | Expr::Break | Expr::Continue | Expr::Unreachable => false,
    }
}

pub(crate) fn collect_type_deps(ty: &Type, out: &mut Vec<String>) {
    match ty {
        Type::Named(name) => out.push(name.clone()),
        Type::Array { elem, .. }
        | Type::Slice { elem }
        | Type::SliceMut { elem }
        | Type::Vec { elem, .. } => {
            collect_type_deps(elem, out);
        }
        _ => {}
    }
}

/// Topologically sort struct and enum declarations so C++ emits dependencies before dependents.
pub(crate) fn topo_sort_type_nodes(nodes: &[TopNode]) -> Vec<&TopNode> {
    let mut type_nodes: Vec<&TopNode> = Vec::new();
    let mut index_by_id: BTreeMap<&str, usize> = BTreeMap::new();
    for node in nodes {
        match node {
            TopNode::Struct(s) => {
                index_by_id.insert(s.id.as_str(), type_nodes.len());
                type_nodes.push(node);
            }
            TopNode::Enum(e) => {
                index_by_id.insert(e.id.as_str(), type_nodes.len());
                type_nodes.push(node);
            }
            TopNode::Fn(_) | TopNode::ExternCpp(_) => {}
        }
    }

    let mut visited = vec![0u8; type_nodes.len()]; // 0=unvisited, 1=visiting, 2=done
    let mut ordered: Vec<&TopNode> = Vec::with_capacity(type_nodes.len());

    fn visit<'a>(
        idx: usize,
        type_nodes: &[&'a TopNode],
        index_by_id: &BTreeMap<&str, usize>,
        visited: &mut [u8],
        ordered: &mut Vec<&'a TopNode>,
    ) {
        if visited[idx] != 0 {
            return;
        }
        visited[idx] = 1;
        let mut deps = Vec::new();
        match type_nodes[idx] {
            TopNode::Struct(s) => {
                for f in &s.fields {
                    collect_type_deps(&f.ty, &mut deps);
                }
            }
            TopNode::Enum(e) => {
                for v in &e.variants {
                    if let Some(p) = &v.payload {
                        collect_type_deps(p, &mut deps);
                    }
                }
            }
            _ => {}
        }
        for dep in deps {
            if let Some(&dep_idx) = index_by_id.get(dep.as_str()) {
                visit(dep_idx, type_nodes, index_by_id, visited, ordered);
            }
        }
        visited[idx] = 2;
        ordered.push(type_nodes[idx]);
    }

    for idx in 0..type_nodes.len() {
        visit(idx, &type_nodes, &index_by_id, &mut visited, &mut ordered);
    }
    ordered
}

#[cfg(test)]
mod tests {
    use super::*;
    use aion_ir::{
        EnumDecl, EnumVariant, ExternCppNode, FnNode, LANG_EPOCH, MatchArm, Param, Pattern,
        Provenance, ScalarLit, StructDecl,
    };

    fn prov() -> Provenance {
        Provenance {
            author: "human".to_owned(),
            epoch: LANG_EPOCH,
            tool: "test".to_owned(),
        }
    }

    fn base_fn(id: &str, inputs: Vec<Param>, out_ty: Type, body: Expr) -> FnNode {
        FnNode {
            lang_epoch: LANG_EPOCH,
            id: id.to_owned(),
            intent: format!("test {id}"),
            provenance: prov(),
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
        }
    }

    fn hello_world_nodes() -> Vec<TopNode> {
        let hello = TopNode::Fn(base_fn(
            "demo.hello_world",
            vec![],
            Type::Array {
                elem: Box::new(Type::U8),
                len: 14,
            },
            Expr::ByteLit(b"Hello, world!\n".to_vec()),
        ));

        let write_stdout = TopNode::ExternCpp(ExternCppNode {
            lang_epoch: LANG_EPOCH,
            id: "io.write_stdout".to_owned(),
            intent: "Write UTF-8 byte slice to stdout via C ABI".to_owned(),
            provenance: prov(),
            effects: vec!["ffi.external".to_owned()],
            abi: "AionAbiV1".to_owned(),
            lib_id: "aion_std_io".to_owned(),
            semver: "^1.0.0".to_owned(),
            symbol: "aion_write_stdout".to_owned(),
            trampoline: "noexcept_catch_status".to_owned(),
            mxcsr_guard: true,
            vzeroupper: true,
            inputs: vec![Param {
                name: "msg".to_owned(),
                ty: Type::Slice {
                    elem: Box::new(Type::U8),
                },
            }],
            output: Param {
                name: "rc".to_owned(),
                ty: Type::I32,
            },
        });

        let mut main_fn = base_fn(
            "demo.main",
            vec![],
            Type::I32,
            Expr::Let {
                name: "msg".to_owned(),
                is_mut: false,
                ty: Type::Array {
                    elem: Box::new(Type::U8),
                    len: 14,
                },
                val: Box::new(Expr::Call {
                    callee: "demo.hello_world".to_owned(),
                    args: vec![],
                    ret_type: None,
                }),
                body: Box::new(Expr::Let {
                    name: "view".to_owned(),
                    is_mut: false,
                    ty: Type::Slice {
                        elem: Box::new(Type::U8),
                    },
                    val: Box::new(Expr::SliceView {
                        base: Box::new(Expr::Ref("msg".to_owned())),
                        offset: Box::new(Expr::Lit(ScalarLit::U32(0))),
                        len: Box::new(Expr::Lit(ScalarLit::U32(14))),
                        is_mut: false,
                        elem_type: Some(Type::U8),
                    }),
                    body: Box::new(Expr::Return(Box::new(Expr::Call {
                        callee: "io.write_stdout".to_owned(),
                        args: vec![Expr::Ref("view".to_owned())],
                        ret_type: None,
                    }))),
                }),
            },
        );
        main_fn.effects = vec!["ffi.external".to_owned()];

        vec![hello, write_stdout, TopNode::Fn(main_fn)]
    }

    #[test]
    fn emit_cpp23_hello_world_contains_expected_constructs() {
        let nodes = hello_world_nodes();
        let cpp = emit_cpp23(&nodes, "examples/hello_world.aion").expect("emit_cpp23 succeeds");
        assert!(cpp.contains("#line"));
        assert!(cpp.contains("aion_rt_helpers.hpp"));
        assert!(cpp.contains("mxcsr_guard"));
        assert!(cpp.contains("vzeroupper_guard"));
        assert!(cpp.contains("__cpp_exceptions"));
        assert!(cpp.contains("aion_write_stdout"));
        assert!(cpp.contains("std::array<std::uint8_t, 14>"));
        assert!(cpp.contains("aion_fn_demo__hello_world"));
        assert!(cpp.contains("aion_fn_io__write_stdout"));
        assert!(cpp.contains("aion_fn_demo__main"));
        assert!(cpp.contains("int main()"));
    }

    #[test]
    fn pure_alu_module_omits_helpers_header() {
        let node = TopNode::Fn(base_fn(
            "math.fma_cmp",
            vec![
                Param {
                    name: "a".to_owned(),
                    ty: Type::F32,
                },
                Param {
                    name: "b".to_owned(),
                    ty: Type::F32,
                },
                Param {
                    name: "c".to_owned(),
                    ty: Type::F32,
                },
            ],
            Type::F32,
            Expr::If {
                cond: Box::new(Expr::ScalarAlu {
                    op: "flt".to_owned(),
                    ty: Type::Bool,
                    args: vec![Expr::Ref("a".to_owned()), Expr::Ref("b".to_owned())],
                    overflow: None,
                    rounding: None,
                }),
                then_branch: Box::new(Expr::Return(Box::new(Expr::ScalarAlu {
                    op: "fma".to_owned(),
                    ty: Type::F32,
                    args: vec![
                        Expr::Ref("a".to_owned()),
                        Expr::Ref("b".to_owned()),
                        Expr::Ref("c".to_owned()),
                    ],
                    overflow: None,
                    rounding: Some("rn".to_owned()),
                }))),
                else_branch: Some(Box::new(Expr::Return(Box::new(Expr::ScalarAlu {
                    op: "add".to_owned(),
                    ty: Type::F32,
                    args: vec![Expr::Ref("a".to_owned()), Expr::Ref("c".to_owned())],
                    overflow: None,
                    rounding: None,
                })))),
            },
        ));

        let cpp = emit_cpp23(&[node], "math.aion").expect("emit_cpp23 succeeds");
        assert!(!cpp.contains("aion_rt_helpers.hpp"));
        assert!(!cpp.contains("namespace aion_rt"));
        assert!(cpp.contains("std::fma("));
        assert!(!cpp.contains("static_cast<float>(static_cast<float>("));
    }

    #[test]
    fn negative_int32_and_int64_literals_formatted_safely() {
        let f_min = TopNode::Fn(base_fn(
            "lit.i32_min",
            vec![],
            Type::I32,
            Expr::Lit(ScalarLit::I32(i32::MIN)),
        ));
        let f_neg = TopNode::Fn(base_fn(
            "lit.i32_neg",
            vec![],
            Type::I32,
            Expr::Lit(ScalarLit::I32(-42)),
        ));
        let f_i64_min = TopNode::Fn(base_fn(
            "lit.i64_min",
            vec![],
            Type::I64,
            Expr::Lit(ScalarLit::I64(i64::MIN)),
        ));
        let f_i64_neg = TopNode::Fn(base_fn(
            "lit.i64_neg",
            vec![],
            Type::I64,
            Expr::Lit(ScalarLit::I64(-7)),
        ));
        let cpp = emit_cpp23(&[f_min, f_neg, f_i64_min, f_i64_neg], "lits.aion")
            .expect("emit_cpp23 succeeds");
        assert!(cpp.contains("(-INT32_C(2147483647) - 1)"));
        assert!(cpp.contains("-INT32_C(42)"));
        assert!(cpp.contains("(-INT64_C(9223372036854775807) - 1)"));
        assert!(cpp.contains("-INT64_C(7)"));
        assert!(!cpp.contains("INT32_C(-"));
        assert!(!cpp.contains("INT64_C(-"));
    }

    #[test]
    fn u32_comparison_does_not_widen_to_u64() {
        let f = TopNode::Fn(base_fn(
            "cmp.u32_lt",
            vec![
                Param {
                    name: "a".to_owned(),
                    ty: Type::U32,
                },
                Param {
                    name: "b".to_owned(),
                    ty: Type::U32,
                },
            ],
            Type::Bool,
            Expr::ScalarAlu {
                op: "lt_u".to_owned(),
                ty: Type::Bool,
                args: vec![Expr::Ref("a".to_owned()), Expr::Ref("b".to_owned())],
                overflow: None,
                rounding: None,
            },
        ));
        let cpp = emit_cpp23(&[f], "cmp.aion").expect("emit_cpp23 succeeds");
        assert!(!cpp.contains("static_cast<std::uint64_t>"));
        assert!(cpp.contains("((a) < (b))"));
    }

    #[test]
    fn tier1_vs_tier2_assume_and_trap_discipline() {
        let mut f = base_fn(
            "tier.check",
            vec![
                Param {
                    name: "x".to_owned(),
                    ty: Type::U32,
                },
                Param {
                    name: "buf".to_owned(),
                    ty: Type::SliceMut {
                        elem: Box::new(Type::U32),
                    },
                },
            ],
            Type::U32,
            Expr::Seq {
                stmts: vec![
                    Expr::Assert(Box::new(Expr::ScalarAlu {
                        op: "lt_u".to_owned(),
                        ty: Type::Bool,
                        args: vec![Expr::Ref("x".to_owned()), Expr::Lit(ScalarLit::U32(10))],
                        overflow: None,
                        rounding: None,
                    })),
                    Expr::While {
                        max_iters: 16,
                        invariant: None,
                        decreases: Box::new(Expr::Ref("x".to_owned())),
                        cond: Box::new(Expr::Lit(ScalarLit::Bool(false))),
                        body: Box::new(Expr::Unreachable),
                    },
                ],
                tail: Some(Box::new(Expr::IndexGet {
                    base: Box::new(Expr::Ref("buf".to_owned())),
                    index: Box::new(Expr::Ref("x".to_owned())),
                    elem_type: Type::U32,
                })),
            },
        );
        f.requires = vec![Expr::ScalarAlu {
            op: "lt_u".to_owned(),
            ty: Type::Bool,
            args: vec![Expr::Ref("x".to_owned()), Expr::Lit(ScalarLit::U32(16))],
            overflow: None,
            rounding: None,
        }];

        let nodes = vec![TopNode::Fn(f)];

        // Tier 2: ZERO [[assume]], ZERO __builtin_unreachable, keeps trap + bounds + __fuel
        let mut opts_t2 = CodegenOptions::default();
        opts_t2.default_tier = CodegenTier::Tier2FuzzSanitized;
        let cpp_t2 = emit_cpp23_with_options(&nodes, "tier.aion", &opts_t2).unwrap();
        assert!(!cpp_t2.contains("[[assume"));
        assert!(!cpp_t2.contains("__builtin_unreachable"));
        assert!(cpp_t2.contains("__builtin_trap()"));
        assert!(cpp_t2.contains("__fuel"));
        assert!(cpp_t2.contains("index_get<true>"));
        assert!(cpp_t2.contains("if (__returning) break;"));

        // Tier 1 WITHOUT bounds_proved_nodes: emits [[assume]], __builtin_unreachable,
        // but MUST keep bounds checks ON (index_get<true>)!
        let mut opts_t1 = CodegenOptions::default();
        opts_t1.default_tier = CodegenTier::Tier1SmtProved;
        let cpp_t1 = emit_cpp23_with_options(&nodes, "tier.aion", &opts_t1).unwrap();
        assert!(cpp_t1.contains("[[assume("));
        assert!(cpp_t1.contains("__builtin_unreachable()"));
        assert!(cpp_t1.contains("index_get<true>"));
        assert!(!cpp_t1.contains("index_get<false>"));
        assert!(cpp_t1.contains("__restrict"));
        assert!(!cpp_t1.contains("__fuel"));

        // Tier 1 WITH fn_id in bounds_proved_nodes: emits unchecked index_get<false>
        let mut opts_t1_proved = CodegenOptions::default();
        opts_t1_proved.default_tier = CodegenTier::Tier1SmtProved;
        opts_t1_proved
            .bounds_proved_nodes
            .insert("tier.check".to_owned());
        let cpp_t1_proved = emit_cpp23_with_options(&nodes, "tier.aion", &opts_t1_proved).unwrap();
        assert!(cpp_t1_proved.contains("[[assume("));
        assert!(cpp_t1_proved.contains("__builtin_unreachable()"));
        assert!(cpp_t1_proved.contains("index_get<false>"));
        assert!(!cpp_t1_proved.contains("index_get<true>"));
        assert!(cpp_t1_proved.contains("__restrict"));
        assert!(!cpp_t1_proved.contains("__fuel"));

        // Rust Tier 2: ZERO unsafe, ZERO unreachable_unchecked, keeps assert + __fuel
        let rs_t2 = emit_rust(&nodes, "tier.aion", &opts_t2).unwrap();
        assert!(!rs_t2.contains("unsafe"));
        assert!(!rs_t2.contains("unreachable_unchecked"));
        assert!(rs_t2.contains("assert!("));
        assert!(rs_t2.contains("__fuel"));

        // Rust Tier 1: STILL ZERO unsafe (safe unreachable! invariant), omits __fuel
        let rs_t1 = emit_rust(&nodes, "tier.aion", &opts_t1).unwrap();
        assert!(!rs_t1.contains("unsafe"));
        assert!(rs_t1.contains("unreachable!"));
        assert!(!rs_t1.contains("__fuel"));
    }

    #[test]
    fn match_lowers_without_cpp_switch_and_rust_covers_wave2() {
        let point_decl = TopNode::Struct(StructDecl {
            lang_epoch: LANG_EPOCH,
            id: "geom.Point".to_owned(),
            intent: "2D point".to_owned(),
            provenance: prov(),
            effects: vec!["pure".to_owned()],
            align: 8,
            fields: vec![
                Param {
                    name: "x".to_owned(),
                    ty: Type::I32,
                },
                Param {
                    name: "y".to_owned(),
                    ty: Type::I32,
                },
            ],
        });
        let opt_decl = TopNode::Enum(EnumDecl {
            lang_epoch: LANG_EPOCH,
            id: "core.MaybeI32".to_owned(),
            intent: "optional i32".to_owned(),
            provenance: prov(),
            effects: vec!["pure".to_owned()],
            tag_type: Type::I32,
            exhaustive: true,
            variants: vec![
                EnumVariant {
                    name: "None".to_owned(),
                    tag: 0,
                    payload: None,
                },
                EnumVariant {
                    name: "Some".to_owned(),
                    tag: 1,
                    payload: Some(Type::I32),
                },
            ],
        });
        let f = TopNode::Fn(base_fn(
            "geom.unwrap_x",
            vec![Param {
                name: "m".to_owned(),
                ty: Type::Named("core.MaybeI32".to_owned()),
            }],
            Type::I32,
            Expr::Match {
                scrutinee: Box::new(Expr::Ref("m".to_owned())),
                arms: vec![
                    MatchArm {
                        pat: Pattern::Enum {
                            enum_id: "core.MaybeI32".to_owned(),
                            variant: "Some".to_owned(),
                            payload: Some(Box::new(Pattern::Bind("v".to_owned()))),
                        },
                        body: Expr::Return(Box::new(Expr::Field {
                            base: Box::new(Expr::StructLit {
                                struct_id: "geom.Point".to_owned(),
                                fields: vec![
                                    ("y".to_owned(), Expr::Lit(ScalarLit::I32(0))),
                                    ("x".to_owned(), Expr::Ref("v".to_owned())),
                                ],
                            }),
                            name: "x".to_owned(),
                        })),
                    },
                    MatchArm {
                        pat: Pattern::Wild,
                        body: Expr::Return(Box::new(Expr::Lit(ScalarLit::I32(-1)))),
                    },
                ],
            },
        ));

        let nodes = vec![point_decl, opt_decl, f];
        let cpp = emit_cpp23(&nodes, "geom.aion").expect("cpp emit succeeds");
        assert!(!cpp.contains("switch ("));
        assert!(!cpp.contains("switch("));
        assert!(cpp.contains("if ("));
        assert!(cpp.contains("else {"));
        assert!(cpp.contains("enum class Tag : std::int32_t"));
        assert!(cpp.contains(".x = "));

        let rs = emit_rust(&nodes, "geom.aion", &CodegenOptions::default())
            .expect("rust emit succeeds");
        assert!(rs.contains("// @node geom.Point"));
        assert!(rs.contains("// @node core.MaybeI32"));
        assert!(rs.contains("// @node geom.unwrap_x"));
        assert!(rs.contains("pub struct geom__Point"));
        assert!(rs.contains("pub enum core__MaybeI32"));
        assert!(rs.contains("match "));
        assert!(rs.contains("'__exit:"));
        assert!(rs.contains("break '__exit"));
    }

    #[test]
    fn runtime_helpers_include_avx512_intrinsics() {
        let hpp = include_str!("../../aion-runtime/c/aion_rt_helpers.hpp");
        assert!(hpp.contains("struct AionVec"));
        assert!(hpp.contains("__AVX512F__"));
        assert!(hpp.contains("#include <immintrin.h>"));
        for intrinsic in [
            "_mm512_set1_ps",
            "_mm512_loadu_ps",
            "_mm512_storeu_ps",
            "_mm512_add_ps",
            "_mm512_sub_ps",
            "_mm512_mul_ps",
            "_mm512_fmadd_ps",
            "_mm512_min_ps",
            "_mm512_max_ps",
            "_mm512_sqrt_ps",
            "_mm512_reduce_add_ps",
            "_mm512_reduce_max_ps",
            "_mm512_reduce_min_ps",
        ] {
            assert!(hpp.contains(intrinsic), "missing intrinsic {intrinsic}");
        }
    }

    #[test]
    fn simd_vec_cpp23_and_rust_emission_and_tier_bounds() {
        let simd_op = |op: &str, args: Vec<Expr>| Expr::SimdLaneOp {
            op: op.to_owned(),
            elem_type: Type::F32,
            lanes: 16,
            args,
            rounding: Some("rn".to_owned()),
            overflow: None,
        };
        let f = TopNode::Fn(base_fn(
            "simd.fma_reduce",
            vec![
                Param {
                    name: "src".to_owned(),
                    ty: Type::Slice {
                        elem: Box::new(Type::F32),
                    },
                },
                Param {
                    name: "dst".to_owned(),
                    ty: Type::SliceMut {
                        elem: Box::new(Type::F32),
                    },
                },
                Param {
                    name: "idx".to_owned(),
                    ty: Type::U32,
                },
                Param {
                    name: "s".to_owned(),
                    ty: Type::F32,
                },
            ],
            Type::F32,
            Expr::Let {
                name: "v".to_owned(),
                is_mut: false,
                ty: Type::Vec {
                    elem: Box::new(Type::F32),
                    lanes: 16,
                },
                val: Box::new(simd_op(
                    "vload",
                    vec![Expr::Ref("src".to_owned()), Expr::Ref("idx".to_owned())],
                )),
                body: Box::new(Expr::Let {
                    name: "sv".to_owned(),
                    is_mut: false,
                    ty: Type::Vec {
                        elem: Box::new(Type::F32),
                        lanes: 16,
                    },
                    val: Box::new(simd_op("vsplat", vec![Expr::Ref("s".to_owned())])),
                    body: Box::new(Expr::Let {
                        name: "r".to_owned(),
                        is_mut: false,
                        ty: Type::Vec {
                            elem: Box::new(Type::F32),
                            lanes: 16,
                        },
                        val: Box::new(simd_op(
                            "vfma",
                            vec![
                                Expr::Ref("v".to_owned()),
                                Expr::Ref("sv".to_owned()),
                                simd_op(
                                    "vsqrt",
                                    vec![simd_op("vabs", vec![Expr::Ref("v".to_owned())])],
                                ),
                            ],
                        )),
                        body: Box::new(Expr::Seq {
                            stmts: vec![simd_op(
                                "vstore",
                                vec![
                                    Expr::Ref("dst".to_owned()),
                                    Expr::Ref("idx".to_owned()),
                                    Expr::Ref("r".to_owned()),
                                ],
                            )],
                            tail: Some(Box::new(simd_op(
                                "vreduce_add",
                                vec![Expr::Ref("r".to_owned())],
                            ))),
                        }),
                    }),
                }),
            },
        ));

        let nodes = vec![f];

        let mut opts_t2 = CodegenOptions::default();
        opts_t2.default_tier = CodegenTier::Tier2FuzzSanitized;
        let cpp_t2 = emit_cpp23_with_options(&nodes, "simd.aion", &opts_t2).unwrap();
        assert!(cpp_t2.contains("#include \"aion_rt_helpers.hpp\""));
        assert!(cpp_t2.contains("aion_rt::AionVec<float, 16>"));
        assert!(cpp_t2.contains("aion_rt::vload<true, 16>"));
        assert!(cpp_t2.contains("aion_rt::vstore<true>"));
        assert!(cpp_t2.contains("aion_rt::vfma("));
        assert!(cpp_t2.contains("aion_rt::vsqrt("));
        assert!(cpp_t2.contains("aion_rt::vabs("));
        assert!(cpp_t2.contains("aion_rt::vreduce_add("));

        // Tier 1 without bounds_proved_nodes keeps vload<true> / vstore<true>.
        let mut opts_t1 = CodegenOptions::default();
        opts_t1.default_tier = CodegenTier::Tier1SmtProved;
        let cpp_t1 = emit_cpp23_with_options(&nodes, "simd.aion", &opts_t1).unwrap();
        assert!(cpp_t1.contains("aion_rt::vload<true, 16>"));
        assert!(cpp_t1.contains("aion_rt::vstore<true>"));
        assert!(!cpp_t1.contains("aion_rt::vload<false"));
        assert!(!cpp_t1.contains("aion_rt::vstore<false"));

        // Tier 1 WITH bounds_proved_nodes emits unchecked vload<false> / vstore<false>.
        let mut opts_t1_proved = CodegenOptions::default();
        opts_t1_proved.default_tier = CodegenTier::Tier1SmtProved;
        opts_t1_proved
            .bounds_proved_nodes
            .insert("simd.fma_reduce".to_owned());
        let cpp_t1_proved = emit_cpp23_with_options(&nodes, "simd.aion", &opts_t1_proved).unwrap();
        assert!(cpp_t1_proved.contains("aion_rt::vload<false, 16>"));
        assert!(cpp_t1_proved.contains("aion_rt::vstore<false>"));
        assert!(!cpp_t1_proved.contains("aion_rt::vload<true"));
        assert!(!cpp_t1_proved.contains("aion_rt::vstore<true"));

        let rs_t2 = emit_rust(&nodes, "simd.aion", &opts_t2).unwrap();
        assert!(!rs_t2.contains("unsafe"));
        assert!(rs_t2.contains("[f32; 16]"));
        assert!(rs_t2.contains(".mul_add("));
        assert!(rs_t2.contains(".sqrt()"));
        assert!(rs_t2.contains(".abs()"));
        assert!(rs_t2.contains("copy_from_slice"));

        let rs_t1 = emit_rust(&nodes, "simd.aion", &opts_t1).unwrap();
        assert!(!rs_t1.contains("unsafe"));
        assert!(rs_t1.contains(".mul_add("));
    }
}
