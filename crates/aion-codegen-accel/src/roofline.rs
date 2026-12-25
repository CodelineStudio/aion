// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//! Deterministic Roofline CPU/GPU dispatch analyzer (`Threadripper 7960X` AVX-512 vs `RTX 5090 sm_120`).

use std::collections::BTreeSet;

use aion_ir::{Expr, FnNode, TopNode, Type};
use serde::{Deserialize, Serialize};

/// Arithmetic intensity threshold (FLOP/byte) distinguishing compute-bound from memory-bound kernels.
const COMPUTE_BOUND_AI_THRESHOLD: f64 = 0.5;

/// Working-set crossover (bytes) for compute-bound kernels (`AI >= 0.5` FLOP/B).
/// Above 256 KiB, RTX 5090 `sm_120` compute throughput amortizes host-device launch overhead.
const COMPUTE_BOUND_CROSSOVER_BYTES: u64 = 262_144;

/// Working-set crossover (bytes) for memory-bound kernels (`AI < 0.5` FLOP/B).
/// Above 4 MiB, RTX 5090 GDDR7 bandwidth outweighs Zen 4 AVX-512 cache-resident streaming.
const MEMORY_BOUND_CROSSOVER_BYTES: u64 = 4_194_304;

/// Memory residency state of a kernel's working set prior to dispatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Residency {
    Host,
    Vram,
    Cold,
}

/// Deterministic execution target selected by the roofline model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RouteTarget {
    Scalar,
    CpuAvx512,
    CudaSm120,
    SlangSpirv,
}

/// Per-function roofline analysis and dispatch recommendation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RouteDecision {
    pub node_id: String,
    pub flops_per_elem: f64,
    pub bytes_per_elem: f64,
    pub arithmetic_intensity: f64,
    pub has_simd_or_loops: bool,
    pub has_extern_ffi: bool,
    pub working_set_bytes: u64,
    pub residency: Residency,
    pub gpu_saturated: bool,
    pub recommended: RouteTarget,
    pub crossover_bytes: u64,
    pub rationale: String,
}

#[derive(Default)]
struct FnStats {
    flops_per_elem: f64,
    bytes_per_elem: f64,
    has_simd_or_loops: bool,
    has_extern_ffi: bool,
}

/// Analyze all `FnNode` entries in `nodes` and produce deterministic CPU/GPU routing decisions.
pub fn route_module(
    nodes: &[TopNode],
    working_set_bytes: u64,
    residency: Residency,
    gpu_saturated: bool,
) -> Vec<RouteDecision> {
    let extern_ids: BTreeSet<&str> = nodes
        .iter()
        .filter_map(|node| match node {
            TopNode::ExternCpp(ext) => Some(ext.id.as_str()),
            _ => None,
        })
        .collect();

    let mut decisions = Vec::new();
    for node in nodes {
        if let TopNode::Fn(f) = node {
            decisions.push(route_fn(
                f,
                &extern_ids,
                working_set_bytes,
                residency,
                gpu_saturated,
            ));
        }
    }
    decisions
}

fn route_fn(
    f: &FnNode,
    extern_ids: &BTreeSet<&str>,
    working_set_bytes: u64,
    residency: Residency,
    gpu_saturated: bool,
) -> RouteDecision {
    let mut stats = FnStats {
        has_extern_ffi: f.effects.iter().any(|eff| eff == "ffi.external"),
        ..FnStats::default()
    };

    let mut env: Vec<(&str, u64)> = f
        .inputs
        .iter()
        .filter_map(|p| container_elem_byte_size(&p.ty).map(|b| (p.name.as_str(), b)))
        .collect();

    walk_expr(&f.body, extern_ids, &mut env, &mut stats);

    let arithmetic_intensity = if stats.bytes_per_elem > 0.0 {
        stats.flops_per_elem / stats.bytes_per_elem
    } else if stats.flops_per_elem > 0.0 {
        stats.flops_per_elem
    } else {
        0.0
    };

    let crossover_bytes = if arithmetic_intensity >= COMPUTE_BOUND_AI_THRESHOLD {
        COMPUTE_BOUND_CROSSOVER_BYTES
    } else {
        MEMORY_BOUND_CROSSOVER_BYTES
    };

    let (recommended, rationale) = if stats.has_extern_ffi {
        (
            RouteTarget::Scalar,
            "pinned to host Scalar: external FFI call or ffi.external effect must never offload to GPU"
                .to_owned(),
        )
    } else if gpu_saturated {
        if stats.has_simd_or_loops {
            (
                RouteTarget::CpuAvx512,
                "GPU saturated: falling back to Threadripper 7960X Zen 4 AVX-512".to_owned(),
            )
        } else {
            (
                RouteTarget::Scalar,
                "GPU saturated and no loops/SIMD detected: keeping on host Scalar".to_owned(),
            )
        }
    } else if residency == Residency::Vram && stats.has_simd_or_loops {
        (
            RouteTarget::CudaSm120,
            format!(
                "data already resident in VRAM with loops/SIMD (AI={arithmetic_intensity:.2} FLOP/B): dispatching directly to RTX 5090 sm_120"
            ),
        )
    } else if working_set_bytes >= crossover_bytes && stats.has_simd_or_loops {
        if residency == Residency::Cold {
            (
                RouteTarget::CpuAvx512,
                format!(
                    "working set {working_set_bytes} B >= crossover {crossover_bytes} B but residency is Cold: keeping on Threadripper 7960X AVX-512 until DMA overlap amortizes PCIe transfer"
                ),
            )
        } else {
            (
                RouteTarget::CudaSm120,
                format!(
                    "working set {working_set_bytes} B >= crossover {crossover_bytes} B at AI={arithmetic_intensity:.2} FLOP/B: dispatching to RTX 5090 sm_120"
                ),
            )
        }
    } else if stats.has_simd_or_loops {
        (
            RouteTarget::CpuAvx512,
            format!(
                "working set {working_set_bytes} B < crossover {crossover_bytes} B at AI={arithmetic_intensity:.2} FLOP/B: Threadripper 7960X Zen 4 AVX-512 avoids GPU launch/transfer overhead"
            ),
        )
    } else {
        (
            RouteTarget::Scalar,
            "no SIMD or loop structure detected: executing on host Scalar".to_owned(),
        )
    };

    RouteDecision {
        node_id: f.id.clone(),
        flops_per_elem: stats.flops_per_elem,
        bytes_per_elem: stats.bytes_per_elem,
        arithmetic_intensity,
        has_simd_or_loops: stats.has_simd_or_loops,
        has_extern_ffi: stats.has_extern_ffi,
        working_set_bytes,
        residency,
        gpu_saturated,
        recommended,
        crossover_bytes,
        rationale,
    }
}

fn walk_expr<'a>(
    expr: &'a Expr,
    extern_ids: &BTreeSet<&str>,
    env: &mut Vec<(&'a str, u64)>,
    stats: &mut FnStats,
) {
    match expr {
        Expr::Unit
        | Expr::Ref(_)
        | Expr::Lit(_)
        | Expr::ByteLit(_)
        | Expr::Break
        | Expr::Continue
        | Expr::Unreachable => {}
        Expr::ArrayLit { elems, .. } => {
            for elem in elems {
                walk_expr(elem, extern_ids, env, stats);
            }
        }
        Expr::Call { callee, args, .. } => {
            if extern_ids.contains(callee.as_str()) {
                stats.has_extern_ffi = true;
            }
            for arg in args {
                walk_expr(arg, extern_ids, env, stats);
            }
        }
        Expr::SliceView {
            base, offset, len, ..
        } => {
            walk_expr(base, extern_ids, env, stats);
            walk_expr(offset, extern_ids, env, stats);
            walk_expr(len, extern_ids, env, stats);
        }
        Expr::ScalarAlu { op, args, .. } => {
            stats.flops_per_elem += scalar_alu_flops(op);
            for arg in args {
                walk_expr(arg, extern_ids, env, stats);
            }
        }
        Expr::SimdLaneOp {
            op,
            elem_type,
            lanes,
            args,
            ..
        } => {
            stats.has_simd_or_loops = true;
            let lane_count = u64::from(*lanes);
            match op.as_str() {
                "vload" | "vstore" => {
                    stats.bytes_per_elem += (type_byte_size(elem_type) * lane_count) as f64;
                }
                "vfma" => {
                    stats.flops_per_elem += (2u64 * lane_count) as f64;
                }
                "vreduce_add" | "vreduce_max" | "vreduce_min" => {
                    stats.flops_per_elem += u64::from(lanes.saturating_sub(1)) as f64;
                }
                "vsplat" => {}
                _ => {
                    stats.flops_per_elem += lane_count as f64;
                }
            }
            for arg in args {
                walk_expr(arg, extern_ids, env, stats);
            }
        }
        Expr::If {
            cond,
            then_branch,
            else_branch,
        } => {
            walk_expr(cond, extern_ids, env, stats);
            walk_expr(then_branch, extern_ids, env, stats);
            if let Some(eb) = else_branch {
                walk_expr(eb, extern_ids, env, stats);
            }
        }
        Expr::Let {
            name,
            ty,
            val,
            body,
            ..
        } => {
            walk_expr(val, extern_ids, env, stats);
            if let Some(elem_b) = container_elem_byte_size(ty) {
                env.push((name.as_str(), elem_b));
                walk_expr(body, extern_ids, env, stats);
                env.pop();
            } else {
                walk_expr(body, extern_ids, env, stats);
            }
        }
        Expr::Return(inner) | Expr::Assert(inner) | Expr::Field { base: inner, .. } => {
            walk_expr(inner, extern_ids, env, stats);
        }
        Expr::Seq { stmts, tail } => {
            for stmt in stmts {
                walk_expr(stmt, extern_ids, env, stats);
            }
            if let Some(t) = tail {
                walk_expr(t, extern_ids, env, stats);
            }
        }
        Expr::StructLit { fields, .. } => {
            for (_, field_expr) in fields {
                walk_expr(field_expr, extern_ids, env, stats);
            }
        }
        Expr::EnumLit { payload, .. } => {
            if let Some(p) = payload {
                walk_expr(p, extern_ids, env, stats);
            }
        }
        Expr::Match { scrutinee, arms } => {
            walk_expr(scrutinee, extern_ids, env, stats);
            for arm in arms {
                walk_expr(&arm.body, extern_ids, env, stats);
            }
        }
        Expr::IndexGet {
            base,
            index,
            elem_type,
        } => {
            stats.bytes_per_elem += type_byte_size(elem_type) as f64;
            walk_expr(base, extern_ids, env, stats);
            walk_expr(index, extern_ids, env, stats);
        }
        Expr::SetMut {
            target,
            field: _,
            index,
            val,
            body,
        } => {
            if let Some(idx) = index {
                let elem_bytes = env
                    .iter()
                    .rev()
                    .find(|(name, _)| *name == target.as_str())
                    .map(|(_, bytes)| *bytes)
                    .unwrap_or(4);
                stats.bytes_per_elem += elem_bytes as f64;
                walk_expr(idx, extern_ids, env, stats);
            }
            walk_expr(val, extern_ids, env, stats);
            walk_expr(body, extern_ids, env, stats);
        }
        Expr::ForRange {
            start,
            end,
            step,
            body,
            ..
        } => {
            stats.has_simd_or_loops = true;
            walk_expr(start, extern_ids, env, stats);
            walk_expr(end, extern_ids, env, stats);
            if let Some(st) = step {
                walk_expr(st, extern_ids, env, stats);
            }
            walk_expr(body, extern_ids, env, stats);
        }
        Expr::While { cond, body, .. } => {
            stats.has_simd_or_loops = true;
            walk_expr(cond, extern_ids, env, stats);
            walk_expr(body, extern_ids, env, stats);
        }
    }
}

fn scalar_alu_flops(op: &str) -> f64 {
    match op {
        "fma" | "fmadd" | "fmsub" | "fnmadd" | "fnmsub" => 2.0,
        _ => 1.0,
    }
}

fn container_elem_byte_size(ty: &Type) -> Option<u64> {
    match ty {
        Type::Slice { elem } | Type::SliceMut { elem } | Type::Array { elem, .. } => {
            Some(type_byte_size(elem))
        }
        _ => None,
    }
}

fn type_byte_size(ty: &Type) -> u64 {
    match ty {
        Type::Unit => 0,
        Type::Bool | Type::U8 | Type::I8 => 1,
        Type::U16 | Type::I16 | Type::F16 | Type::Bf16 => 2,
        Type::U32 | Type::I32 | Type::F32 => 4,
        Type::U64 | Type::I64 | Type::F64 => 8,
        Type::Vec { elem, lanes } => type_byte_size(elem) * u64::from(*lanes),
        Type::Array { elem, len } => type_byte_size(elem) * u64::from(*len),
        Type::Slice { elem } | Type::SliceMut { elem } => type_byte_size(elem),
        Type::Named(_) => 8,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aion_ir::{ExternCppNode, LANG_EPOCH, Param, Provenance, ScalarLit};

    fn prov() -> Provenance {
        Provenance {
            author: "human".to_owned(),
            epoch: LANG_EPOCH,
            tool: "test".to_owned(),
        }
    }

    fn compute_kernel_node() -> TopNode {
        // One f32 load + one f32 store (8 B) with 3 FMAs (6 FLOPs) => AI = 0.75 >= 0.5.
        let load = Expr::IndexGet {
            base: Box::new(Expr::Ref("dst".to_owned())),
            index: Box::new(Expr::Ref("i".to_owned())),
            elem_type: Type::F32,
        };
        let fma = |a: Expr| Expr::ScalarAlu {
            op: "fma".to_owned(),
            ty: Type::F32,
            args: vec![
                a,
                Expr::Ref("scale".to_owned()),
                Expr::Ref("bias".to_owned()),
            ],
            overflow: None,
            rounding: Some("rn".to_owned()),
        };
        TopNode::Fn(FnNode {
            lang_epoch: LANG_EPOCH,
            id: "math.poly3_f32".to_owned(),
            intent: "Apply 3-stage Horner polynomial in place".to_owned(),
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
                    name: "bias".to_owned(),
                    ty: Type::F32,
                },
            ],
            output: Param {
                name: "out".to_owned(),
                ty: Type::Unit,
            },
            requires: vec![],
            ensures: vec![],
            scalar_oracle: None,
            body: Expr::ForRange {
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
                    val: Box::new(fma(fma(fma(load)))),
                    body: Box::new(Expr::Unit),
                }),
            },
        })
    }

    fn mem_bound_simd_node() -> TopNode {
        // Two f32x16 vloads (128 B) + one f32x16 vstore (64 B) + one vfma (32 FLOPs) => AI = 32/192 < 0.5.
        TopNode::Fn(FnNode {
            lang_epoch: LANG_EPOCH,
            id: "vec.saxpy_simd".to_owned(),
            intent: "SIMD saxpy".to_owned(),
            provenance: prov(),
            effects: vec!["mem.arg_mut".to_owned()],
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
                    name: "dst".to_owned(),
                    ty: Type::SliceMut {
                        elem: Box::new(Type::F32),
                    },
                },
            ],
            output: Param {
                name: "out".to_owned(),
                ty: Type::Unit,
            },
            requires: vec![],
            ensures: vec![],
            scalar_oracle: None,
            body: Expr::SimdLaneOp {
                op: "vstore".to_owned(),
                elem_type: Type::F32,
                lanes: 16,
                args: vec![
                    Expr::Ref("dst".to_owned()),
                    Expr::Lit(ScalarLit::U32(0)),
                    Expr::SimdLaneOp {
                        op: "vfma".to_owned(),
                        elem_type: Type::F32,
                        lanes: 16,
                        args: vec![
                            Expr::SimdLaneOp {
                                op: "vload".to_owned(),
                                elem_type: Type::F32,
                                lanes: 16,
                                args: vec![Expr::Ref("a".to_owned()), Expr::Lit(ScalarLit::U32(0))],
                                rounding: None,
                                overflow: None,
                            },
                            Expr::SimdLaneOp {
                                op: "vload".to_owned(),
                                elem_type: Type::F32,
                                lanes: 16,
                                args: vec![Expr::Ref("b".to_owned()), Expr::Lit(ScalarLit::U32(0))],
                                rounding: None,
                                overflow: None,
                            },
                            Expr::Lit(ScalarLit::F32Bits(0)),
                        ],
                        rounding: Some("rn".to_owned()),
                        overflow: None,
                    },
                ],
                rounding: None,
                overflow: None,
            },
        })
    }

    fn extern_and_caller_nodes() -> (TopNode, TopNode, TopNode) {
        let ext = TopNode::ExternCpp(ExternCppNode {
            lang_epoch: LANG_EPOCH,
            id: "io.write_stdout".to_owned(),
            intent: "extern write".to_owned(),
            provenance: prov(),
            effects: vec!["ffi.external".to_owned()],
            abi: "AionAbiV1".to_owned(),
            lib_id: "aion_std_io".to_owned(),
            semver: "^1.0.0".to_owned(),
            symbol: "aion_write_stdout".to_owned(),
            trampoline: "noexcept_catch_status".to_owned(),
            mxcsr_guard: true,
            vzeroupper: false,
            inputs: vec![],
            output: Param {
                name: "rc".to_owned(),
                ty: Type::I32,
            },
        });
        let tagged = TopNode::Fn(FnNode {
            lang_epoch: LANG_EPOCH,
            id: "host.effect_tagged".to_owned(),
            intent: "loop with ffi.external effect".to_owned(),
            provenance: prov(),
            effects: vec!["ffi.external".to_owned()],
            fp: "strict".to_owned(),
            max_depth: None,
            inputs: vec![Param {
                name: "n".to_owned(),
                ty: Type::U32,
            }],
            output: Param {
                name: "rc".to_owned(),
                ty: Type::Unit,
            },
            requires: vec![],
            ensures: vec![],
            scalar_oracle: None,
            body: Expr::ForRange {
                var: "i".to_owned(),
                ty: Type::U32,
                start: Box::new(Expr::Lit(ScalarLit::U32(0))),
                end: Box::new(Expr::Ref("n".to_owned())),
                step: None,
                unroll: None,
                invariant: None,
                decreases: None,
                body: Box::new(Expr::Unit),
            },
        });
        let caller = TopNode::Fn(FnNode {
            lang_epoch: LANG_EPOCH,
            id: "host.calls_extern".to_owned(),
            intent: "calls extern cpp node inside loop".to_owned(),
            provenance: prov(),
            effects: vec!["pure".to_owned()],
            fp: "strict".to_owned(),
            max_depth: None,
            inputs: vec![Param {
                name: "n".to_owned(),
                ty: Type::U32,
            }],
            output: Param {
                name: "rc".to_owned(),
                ty: Type::Unit,
            },
            requires: vec![],
            ensures: vec![],
            scalar_oracle: None,
            body: Expr::ForRange {
                var: "i".to_owned(),
                ty: Type::U32,
                start: Box::new(Expr::Lit(ScalarLit::U32(0))),
                end: Box::new(Expr::Ref("n".to_owned())),
                step: None,
                unroll: None,
                invariant: None,
                decreases: None,
                body: Box::new(Expr::Call {
                    callee: "io.write_stdout".to_owned(),
                    args: vec![],
                    ret_type: Some(Type::I32),
                }),
            },
        });
        (ext, tagged, caller)
    }

    #[test]
    fn ffi_nodes_are_pinned_to_scalar() {
        let (ext, tagged, caller) = extern_and_caller_nodes();
        let decisions = route_module(&[ext, tagged, caller], 64 * 1024 * 1024, Residency::Vram, false);
        assert_eq!(decisions.len(), 2);
        for d in &decisions {
            assert!(d.has_extern_ffi);
            assert_eq!(d.recommended, RouteTarget::Scalar);
            assert!(d.rationale.contains("FFI"));
        }
    }

    #[test]
    fn small_array_routes_to_cpu_avx512() {
        let compute = compute_kernel_node();
        let mem = mem_bound_simd_node();

        let decisions = route_module(&[compute, mem], 65_536, Residency::Host, false);
        assert_eq!(decisions.len(), 2);

        assert_eq!(decisions[0].node_id, "math.poly3_f32");
        assert_eq!(decisions[0].flops_per_elem, 6.0);
        assert_eq!(decisions[0].bytes_per_elem, 8.0);
        assert!((decisions[0].arithmetic_intensity - 0.75).abs() < 1e-9);
        assert_eq!(decisions[0].crossover_bytes, COMPUTE_BOUND_CROSSOVER_BYTES);
        assert_eq!(decisions[0].recommended, RouteTarget::CpuAvx512);

        assert_eq!(decisions[1].node_id, "vec.saxpy_simd");
        assert_eq!(decisions[1].flops_per_elem, 32.0);
        assert_eq!(decisions[1].bytes_per_elem, 192.0);
        assert_eq!(decisions[1].crossover_bytes, MEMORY_BOUND_CROSSOVER_BYTES);
        assert_eq!(decisions[1].recommended, RouteTarget::CpuAvx512);
    }

    #[test]
    fn large_vram_compute_kernel_routes_to_cuda_sm120() {
        let compute = compute_kernel_node();
        let vram_decisions = route_module(&[compute.clone()], 16 * 1024 * 1024, Residency::Vram, false);
        assert_eq!(vram_decisions.len(), 1);
        assert_eq!(vram_decisions[0].recommended, RouteTarget::CudaSm120);
        assert_eq!(vram_decisions[0].crossover_bytes, 262_144);

        let host_large = route_module(&[compute.clone()], 262_144, Residency::Host, false);
        assert_eq!(host_large[0].recommended, RouteTarget::CudaSm120);

        let cold_large = route_module(&[compute], 16 * 1024 * 1024, Residency::Cold, false);
        assert_eq!(cold_large[0].recommended, RouteTarget::CpuAvx512);
        assert!(cold_large[0].rationale.contains("DMA overlap"));
    }

    #[test]
    fn gpu_saturated_falls_back_to_cpu_avx512_or_scalar() {
        let compute = compute_kernel_node();
        let scalar_fn = TopNode::Fn(FnNode {
            lang_epoch: LANG_EPOCH,
            id: "math.add_one".to_owned(),
            intent: "pure scalar add".to_owned(),
            provenance: prov(),
            effects: vec!["pure".to_owned()],
            fp: "strict".to_owned(),
            max_depth: None,
            inputs: vec![Param {
                name: "x".to_owned(),
                ty: Type::F32,
            }],
            output: Param {
                name: "out".to_owned(),
                ty: Type::F32,
            },
            requires: vec![],
            ensures: vec![],
            scalar_oracle: None,
            body: Expr::ScalarAlu {
                op: "fadd".to_owned(),
                ty: Type::F32,
                args: vec![Expr::Ref("x".to_owned()), Expr::Lit(ScalarLit::F32Bits(0))],
                overflow: None,
                rounding: Some("rn".to_owned()),
            },
        });

        let decisions = route_module(
            &[compute, scalar_fn],
            64 * 1024 * 1024,
            Residency::Vram,
            true,
        );
        assert_eq!(decisions.len(), 2);
        assert_eq!(decisions[0].recommended, RouteTarget::CpuAvx512);
        assert!(decisions[0].gpu_saturated);
        assert_eq!(decisions[1].recommended, RouteTarget::Scalar);
        assert!(decisions[1].arithmetic_intensity.is_finite());
        let json = serde_json::to_string_pretty(&decisions).expect("valid JSON");
        assert!(!json.contains("\"CudaSm120\""));
    }
}
