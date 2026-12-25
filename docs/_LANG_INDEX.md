# AION Language Specification Index (`_LANG_INDEX`)

> Auto-synced atomic index (`<= 180` lines). Canonical specs live exclusively in `/workspace/aion/docs/`.

## Core Governance & Vision
| Doc | Purpose | SemVer |
| :--- | :--- | :--- |
| `docs/00_VISION_AND_COMPARISON.md` | Paradigm shift, 7 pillars, Blood/Rattle/C++/Rust matrix | minor |
| `docs/ROADMAP.md` | `v0.1`..`v1.0` milestones, crate map, exit gates, WSL2 caps | minor |
| `docs/00_MASTER_CONTRACTS.md` | 11 foundational invariants (AST, memory, proofs, cross-DLL ABI) | major |

## Active Phase-A Specifications & Studies
| Ref | ID | Doc | Pipeline | SemVer | Status |
| :--- | :---: | :--- | :--- | :--- | :--- |
| `T07` | 7 | `docs/research/01_token_density_and_llguidance.md` | research | minor | spec:green |
| `T08` | 8 | `docs/research/02_esbmc_compositional_benchmarks.md` | research | minor | spec:green |
| `T09` | 9 | `docs/brainstorms/01_silicon_variants_and_residency.md` | brainstorm | minor | spec:green |
| `T10` | 10 | `docs/rfcs/RFC-001_canonical_ast_and_containers.md` | rfc | major | spec:green |
| `T11` | 11 | `docs/rfcs/RFC-002_memory_model_and_shadow_borrow.md` | rfc | major | spec:green |
| `T12` | 12 | `docs/rfcs/RFC-003_verification_calculus_and_effects.md` | rfc | major | spec:green |
| `T13` | 13 | `docs/rfcs/RFC-004_projections_and_advisory_diffs.md` | rfc | major | spec:green |
| `T14` | 14 | `docs/rfcs/RFC-005_mcp_roles_and_diagnostics.md` | rfc | minor | spec:green |
| `T15` | 15 | `docs/rfcs/RFC-006_cpp_bridge_and_assimilation.md` | rfc | major | spec:green |
| `T16` | 16 | `docs/rfcs/RFC-007_silicon_capsules_and_heterogeneous_routing.md` | rfc | major | spec:green |
| `T17` | 17 | `docs/brainstorms/02_evergreen_epochs_iree_hotswap.md` | brainstorm | minor | spec:green |
| `T18` | 18 | `docs/specs/INFRA-001_wave_conformance_runner.md` | infra | minor | spec:green |
| `T19` | 19 | `docs/rfcs/RFC-008_dynamic_lib_gate_and_cross_dll_abi.md` | rfc | major | spec:green |
| `T20` | 20 | `docs/rfcs/RFC-009_structured_concurrency_and_ccd_fibers.md` | rfc | major | spec:green |
| `#21` | 21 | `docs/specs/SPEC-STENCIL-FMT.md` | spec | minor | spec:green |
| `#22` | 22 | `docs/brainstorms/03_arm64_sve2_backend.md` | spec | minor | spec:green |
| `#23` | 23 | `docs/brainstorms/04_gpu_hybrid_work_split.md` | spec | minor | spec:green |
| `T24` | 24 | `docs/rfcs/RFC-010_complete_language_syntax_and_grammar.md` | rfc | major | spec:green |
| `T25` | 25 | `docs/specs/SPEC-001_complete_ast_nodes_and_op_catalog.md` | rfc | major | spec:green |
| `T26` | 26 | `docs/specs/SPEC-002_syntax_extensibility_and_epoch_evolution.md` | rfc | major | spec:green |
| `T27` | 27 | `docs/research/03_canonical_braced_and_tuple_codec.md` | research | minor | spec:green |
| `T28` | 28 | `docs/rfcs/RFC-011_c1t_cc_codec_and_safety_syntax.md` | rfc | major | spec:green |
| `T29` | 29 | `docs/research/04_syntax_safety_and_missing_constructs.md` | research | minor | spec:green |
| `#30` | 30 | `docs/rfcs/RFC-012_const_tables_and_unit_newtypes.md` | rfc | major | spec:green |
| `#31` | 31 | `docs/rfcs/RFC-013_control_flow_return_try_and_loop_proofs.md` | rfc | major | spec:green |
| `#32` | 32 | `docs/rfcs/RFC-014_boot_gate_route_transcode_and_migrate.md` | rfc | major | spec:green |
| `#33` | 33 | `docs/specs/SPEC-RING-DMA-ABI.md` | spec | minor | spec:green |
| `#34` | 34 | `docs/specs/SPEC-HYBRID-REPLAY-TAPE.md` | spec | minor | spec:green |
| `#35` | 35 | `docs/specs/SPEC-FLIGHT-RECORDER.md` | spec | minor | spec:green |
| `#37` | 37 | `docs/specs/SPEC-DIFF-LIFT.md` | spec | minor | spec:green |
| `#38` | 38 | `docs/specs/SPEC-PROJECTION-DIAG-MAP.md` | spec | minor | spec:green |
| `#39` | 39 | `docs/specs/SPEC-AIB-LARGE-LUT.md` | spec | minor | spec:green |
| `#40` | 40 | `docs/specs/SPEC-IDIOM-DB-SCHEMA.md` | spec | minor | spec:green |
| `#41` | 41 | `docs/specs/SPEC-EFFECT-CAP-TAPE.md` | spec | minor | spec:green |
| `#42` | 42 | `docs/specs/INFRA-002_windows_macos_cross_dll_ci.md` | spec | minor | spec:green |
| `#43` | 43 | `docs/specs/SPEC-ABI-SIGN-TRUST.md` | spec | minor | spec:green |
| `#44` | 44 | `docs/specs/SPEC-SLANG-CAPSULE-ABI.md` | spec | minor | spec:green |
| `#45` | 45 | `docs/specs/SPEC-BOOT-PROBE-CALIB.md` | spec | minor | spec:green |
| `#46` | 46 | `docs/specs/SPEC-CPP-SHIM-GEN.md` | spec | minor | spec:green |
| `#48` | 48 | `docs/specs/SPEC-EGGLOG-RULESET.md` | spec | minor | spec:green |
| `#49` | 49 | `docs/specs/SPEC-MINI-MODEL-IREE.md` | spec | minor | spec:green |
| `#50` | 50 | `docs/specs/SPEC-LIVE-SWAP-SHADOW.md` | spec | minor | spec:green |

## Milestone Epics
- `T01` (#1): [Epic] v0.1.0 — Canonical Graph Core, Dual C++23/Rust Emitter & Role-Isolated MCP
- `T02` (#2): [Epic] v0.2.0 — Shadow rustc Ownership, Tiered ESBMC Proofs & Static Capability Runtime
- `T03` (#3): [Epic] v0.3.0 — Zero-Tax C/C++ Native Bridge, Cross-DLL Multi-Version ABI & Differential Assimilation
- `T04` (#4): [Epic] v0.4.0 — Whole-Path Silicon Capsules, Copy-and-Patch, Disk Transcoders & Slang/CUDA sm_120 Variants
- `T05` (#5): [Epic] v0.5.0 — IREE Mini-Model Kernels, Evergreen :lang-epoch AutoUpgrade/egglog & Live Stateful Capsule Hot-Swap
- `T06` (#6): [Epic] v1.0.0 — Production ABI Freeze, 72h Adversarial Fuzz Audit & Head-to-Head Benchmark Suite (vs C++23, Rust, Blood, Rattle)
