// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//! `aion-codegen-accel`: Slang SPIR-V/DXIL/Metal, CUDA `sm_120`, Roofline & IREE packager (v0.4/v0.5).

mod cuda;
pub mod roofline;
mod slang;

use aion_ir::AionDiagnostic;
use serde::{Deserialize, Serialize};

pub use cuda::{emit_cuda, run_cuda_sm120_check};
pub use roofline::{Residency, RouteDecision, RouteTarget, route_module};
pub use slang::{emit_slang, validate_slang_spirv};

/// Hard upper bound (in MiB) enforced on every CUDA test/check allocation.
pub const CUDA_TEST_MEM_CAP_MB: u32 = 1536;

/// Accelerator backend diagnostic payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccelDiagnostic {
    pub error_code: String,
    pub node_id: String,
    pub detail: String,
}

/// Result of compiling and verifying emitted CUDA kernels on an `sm_120` device.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpuCheckReport {
    pub ok: bool,
    pub backend: String, // "cuda-sm120"
    pub mem_cap_mb: u32,
    pub kernels_checked: Vec<String>,
    pub detail: String,
}

pub(crate) fn accel_diag(code: &str, node_id: &str, detail: &str) -> AionDiagnostic {
    AionDiagnostic {
        error_code: code.to_owned(),
        node_id: node_id.to_owned(),
        violated_clause_idx: -1,
        minimal_counterexample_inputs: serde_json::json!({}),
        suggested_ast_repair_op: detail.to_owned(),
    }
}

pub(crate) fn mangle_kernel_id(id: &str) -> String {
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

pub(crate) fn mangle_ident(name: &str) -> String {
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
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use aion_ir::{
        Expr, ExternCppNode, FnNode, LANG_EPOCH, Param, Provenance, ScalarLit, TopNode, Type,
    };

    fn prov() -> Provenance {
        Provenance {
            author: "human".to_owned(),
            epoch: LANG_EPOCH,
            tool: "test".to_owned(),
        }
    }

    fn dot_f32_node() -> TopNode {
        TopNode::Fn(FnNode {
            lang_epoch: LANG_EPOCH,
            id: "vec.dot_f32".to_owned(),
            intent: "Compute f32 dot product over two input slices".to_owned(),
            provenance: prov(),
            effects: vec!["pure".to_owned()],
            fp: "strict".to_owned(),
            max_depth: None,
            inputs: vec![
                Param {
                    name: "a".to_owned(),
                    ty: Type::Slice {
                        elem: Box::new(Type::F32),
                    },
                },
                Param {
                    name: "b".to_owned(),
                    ty: Type::Slice {
                        elem: Box::new(Type::F32),
                    },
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
                val: Box::new(Expr::Lit(ScalarLit::F32Bits(0))),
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
                        body: Box::new(Expr::SetMut {
                            target: "acc".to_owned(),
                            field: None,
                            index: None,
                            val: Box::new(Expr::ScalarAlu {
                                op: "fma".to_owned(),
                                ty: Type::F32,
                                args: vec![
                                    Expr::IndexGet {
                                        base: Box::new(Expr::Ref("a".to_owned())),
                                        index: Box::new(Expr::Ref("i".to_owned())),
                                        elem_type: Type::F32,
                                    },
                                    Expr::IndexGet {
                                        base: Box::new(Expr::Ref("b".to_owned())),
                                        index: Box::new(Expr::Ref("i".to_owned())),
                                        elem_type: Type::F32,
                                    },
                                    Expr::Ref("acc".to_owned()),
                                ],
                                overflow: None,
                                rounding: Some("rn".to_owned()),
                            }),
                            body: Box::new(Expr::Unit),
                        }),
                    }],
                    tail: Some(Box::new(Expr::Return(Box::new(Expr::Ref("acc".to_owned()))))),
                }),
            },
        })
    }

    fn clamp_scale_node() -> TopNode {
        TopNode::Fn(FnNode {
            lang_epoch: LANG_EPOCH,
            id: "array.clamp_scale".to_owned(),
            intent: "Scale and upper-clamp f32 slice in place".to_owned(),
            provenance: prov(),
            effects: vec!["mem.arg_mut".to_owned()],
            fp: "strict".to_owned(),
            max_depth: None,
            inputs: vec![
                Param {
                    name: "dst".to_owned(),
                    ty: Type::SliceMut {
                        elem: Box::new(Type::F32),
                    },
                },
                Param {
                    name: "n".to_owned(),
                    ty: Type::U32,
                },
                Param {
                    name: "scale".to_owned(),
                    ty: Type::F32,
                },
                Param {
                    name: "hi".to_owned(),
                    ty: Type::F32,
                },
            ],
            output: Param {
                name: "out".to_owned(),
                ty: Type::U32,
            },
            requires: vec![],
            ensures: vec![],
            scalar_oracle: None,
            body: Expr::Seq {
                stmts: vec![Expr::ForRange {
                    var: "i".to_owned(),
                    ty: Type::U32,
                    start: Box::new(Expr::Lit(ScalarLit::U32(0))),
                    end: Box::new(Expr::Ref("n".to_owned())),
                    step: None,
                    unroll: None,
                    invariant: None,
                    decreases: None,
                    body: Box::new(Expr::Let {
                        name: "v".to_owned(),
                        is_mut: false,
                        ty: Type::F32,
                        val: Box::new(Expr::ScalarAlu {
                            op: "mul".to_owned(),
                            ty: Type::F32,
                            args: vec![
                                Expr::IndexGet {
                                    base: Box::new(Expr::Ref("dst".to_owned())),
                                    index: Box::new(Expr::Ref("i".to_owned())),
                                    elem_type: Type::F32,
                                },
                                Expr::Ref("scale".to_owned()),
                            ],
                            overflow: None,
                            rounding: Some("rn".to_owned()),
                        }),
                        body: Box::new(Expr::SetMut {
                            target: "dst".to_owned(),
                            field: None,
                            index: Some(Box::new(Expr::Ref("i".to_owned()))),
                            val: Box::new(Expr::If {
                                cond: Box::new(Expr::ScalarAlu {
                                    op: "fgt".to_owned(),
                                    ty: Type::Bool,
                                    args: vec![
                                        Expr::Ref("v".to_owned()),
                                        Expr::Ref("hi".to_owned()),
                                    ],
                                    overflow: None,
                                    rounding: None,
                                }),
                                then_branch: Box::new(Expr::Ref("hi".to_owned())),
                                else_branch: Some(Box::new(Expr::Ref("v".to_owned()))),
                            }),
                            body: Box::new(Expr::Unit),
                        }),
                    }),
                }],
                tail: Some(Box::new(Expr::Return(Box::new(Expr::Ref("n".to_owned()))))),
            },
        })
    }

    #[test]
    fn cuda_test_mem_cap_constant_is_1536() {
        assert_eq!(CUDA_TEST_MEM_CAP_MB, 1536);
        assert_eq!(cuda::clamp_mem_cap_mb(4096), 1536);
        assert_eq!(cuda::clamp_mem_cap_mb(512), 512);
    }

    #[test]
    fn emit_cuda_emits_strict_kernels_and_bounds_checks() {
        let nodes = vec![dot_f32_node(), clamp_scale_node()];
        let cu = emit_cuda(&nodes, "examples/wave2_kernels.aion").expect("emit_cuda succeeds");
        assert!(cu.starts_with("// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception"));
        assert!(cu.contains("--fmad=false"));
        assert!(cu.contains("__global__ void aion_fn_vec__dot_f32_kernel("));
        assert!(cu.contains("__global__ void aion_fn_array__clamp_scale_kernel("));
        assert!(cu.contains("__restrict__"));
        assert!(cu.contains("fmaf("));
        assert!(cu.contains("__fdiv_rn("));
        assert!(cu.contains("i < n && static_cast<std::size_t>(i) < dst_len"));
        assert!(cu.contains("static_cast<std::size_t>(i) < a_len"));
        assert!(cu.contains("static_cast<std::size_t>(i) < b_len"));
    }

    #[test]
    fn emit_cuda_rejects_extern_cpp() {
        let ext = TopNode::ExternCpp(ExternCppNode {
            lang_epoch: LANG_EPOCH,
            id: "io.write_stdout".to_owned(),
            intent: "extern".to_owned(),
            provenance: prov(),
            effects: vec!["ffi.external".to_owned()],
            abi: "AionAbiV1".to_owned(),
            lib_id: "aion_std_io".to_owned(),
            semver: "^1.0.0".to_owned(),
            symbol: "aion_write_stdout".to_owned(),
            trampoline: "noexcept_catch_status".to_owned(),
            mxcsr_guard: false,
            vzeroupper: false,
            inputs: vec![],
            output: Param {
                name: "rc".to_owned(),
                ty: Type::I32,
            },
        });
        let err = emit_cuda(&[ext], "ext.aion").expect_err("extern rejected");
        assert_eq!(err.error_code, "E_ACCEL_UNSUPPORTED_NODE");
    }

    #[test]
    fn emit_slang_emits_compute_shaders_with_unique_bindings() {
        let nodes = vec![dot_f32_node(), clamp_scale_node()];
        let sl = emit_slang(&nodes, "examples/wave2_kernels.aion").expect("emit_slang succeeds");
        assert!(sl.starts_with("// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception"));
        assert!(sl.contains("[shader(\"compute\")]"));
        assert!(sl.contains("[numthreads(256, 1, 1)]"));
        assert!(sl.contains("void main_array__clamp_scale("));
        assert!(sl.contains("void main_vec__dot_f32("));
        assert!(sl.contains("RWStructuredBuffer<float>"));
        assert!(sl.contains("StructuredBuffer<float>"));
        assert!(sl.contains("GetDimensions("));
        assert!(sl.contains("[[vk::binding(0, 0)]]"));
        assert!(sl.contains("[[vk::binding(1, 0)]]"));
        assert!(sl.contains("[[vk::binding(2, 0)]]"));
    }
}
