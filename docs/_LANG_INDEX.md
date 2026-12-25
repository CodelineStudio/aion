# AION Language Specification Index (`_LANG_INDEX`)

> Atomic index (`<= 180` lines). Canonical specs live exclusively in `/workspace/aion/docs/`.
> Updated atomically via `tempfile.mkstemp` + `os.replace`.

## Core Governance & Vision
| Doc | Purpose | Status | SemVer |
| :--- | :--- | :--- | :--- |
| [00_VISION_AND_COMPARISON.md](00_VISION_AND_COMPARISON.md) | Paradigm shift, 7 pillars, Blood/Rattle/C++/Rust matrix | Seed | minor |
| [ROADMAP.md](ROADMAP.md) | `v0.1`..`v1.0` milestones, crate map, exit gates, WSL2 caps | Seed | minor |
| [00_MASTER_CONTRACTS.md](00_MASTER_CONTRACTS.md) | 11 foundational invariants (AST, memory, proofs, cross-DLL ABI) | Phase-A Skeleton | major |
| [../CHANGELOG.md](../CHANGELOG.md) | SemVer release & milestone log | Active | patch |

## Phase-A Research Studies
| Card | Doc | Scope | Blocks | Status |
| :--- | :--- | :--- | :--- | :--- |
| `T07` | `docs/research/01_token_density_and_llguidance.md` | BPE token density & `llguidance` masking latency (JSONL/CBOR/S-Expr) | `T10`, `T14` | Pending |
| `T08` | `docs/research/02_esbmc_compositional_benchmarks.md` | `ESBMC` compositional contract latency vs Blood `verify` & Rattle `AnTT` | `T12` | Pending |

## Phase-A Architecture Brainstorms
| Card | Doc | Scope | Blocks | Status |
| :--- | :--- | :--- | :--- | :--- |
| `T09` | `docs/brainstorms/01_silicon_variants_and_residency.md` | Multi-algorithm `:variants`, Copy-and-Patch & Zen 4/RTX 5090/ARM64 calibration | `T16` | Pending |
| `T17` | `docs/brainstorms/02_evergreen_epochs_iree_hotswap.md` | `:lang-epoch` `AutoUpgrade`, `egglog`, IREE mini-models & live stateful hot-swap | `T05` | Pending |

## Phase-A Formal RFCs
| Card | Doc | Scope | SemVer | Blocks | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `T10` | `docs/rfcs/RFC-001_canonical_ast_and_containers.md` | ~18-primitive AST, `.ain`/`.aic`/`.aim` containers & 4-way `BLAKE3` split hashing | major | `T11`, `T13`, `T14` | Pending |
| `T11` | `docs/rfcs/RFC-002_memory_model_and_shadow_borrow.md` | `:auto` Epoch/Ring-DMA/Slab, `:policy` overrides & `rustc` shadow borrow | major | `T12`, `T15` | Pending |
| `T12` | `docs/rfcs/RFC-003_verification_calculus_and_effects.md` | Tiered `ESBMC` (300ms) + Tier-2 fuzz fallback, `:effects` & proof-gated `[[assume]]` | major | `T15`, `T16` | Pending |
| `T13` | `docs/rfcs/RFC-004_projections_and_advisory_diffs.md` | Dual C++23/Rust `#line` views (`--simd=*`/`--gpu=*`) & advisory diff re-ingestion | major | `T14`, `T15` | Pending |
| `T14` | `docs/rfcs/RFC-005_mcp_roles_and_diagnostics.md` | Role-separated MCP (`Architect`/`Specialist`/`Breaker`), Idiom DB & `<=250`t JSON errors | minor | `T01` | Pending |
| `T15` | `docs/rfcs/RFC-006_cpp_bridge_and_assimilation.md` | Zero-tax C/C++ bridge, lookahead arena layouts, FFI quarantine & assimilation | major | `T03` | Pending |
| `T16` | `docs/rfcs/RFC-007_silicon_capsules_and_heterogeneous_routing.md` | Boot silicon gate, Copy-and-Patch, `:storage-layout` SIMD transcoders & Slang/CUDA `sm_120` | major | `T04`, `T17` | Pending |
| `T19` | `docs/rfcs/RFC-008_dynamic_lib_gate_and_cross_dll_abi.md` | Gate-level DLL discovery, `AionAbiV1` cross-DLL wire contract & Windows/POSIX multi-version/CRT isolation | major | `T15`, `T16` | Pending |
| `T20` | `docs/rfcs/RFC-009_structured_concurrency_and_ccd_fibers.md` | Static Task DAG, `hwloc` CCD work-stealing fibers & `Send`/`Sync` shadow verification | major | `T16`, `T02` | Pending |

## Phase-A Infrastructure Specs
| Card | Doc | Scope | SemVer | Blocks | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `T18` | `docs/specs/INFRA-001_wave_conformance_runner.md` | Wave runner (`prlimit`, `mold`, `qemu-aarch64`, RTX 5090 `1536MB` cap, dual-compiler `proptest`) | minor | `T01` | Pending |

## Milestone Epics (`T01`..`T06`)
- `T01` (`v0.1.0`): Canonical Graph Core, Dual C++23/Rust Emitter & Role-Isolated MCP → blocks `T02`
- `T02` (`v0.2.0`): Shadow `rustc` Ownership, Tiered `ESBMC` Proofs & Static Capability Runtime → blocks `T03`
- `T03` (`v0.3.0`): Zero-Tax C/C++ Native Bridge, Cross-DLL Multi-Version ABI & Differential Assimilation → blocks `T04`
- `T04` (`v0.4.0`): Whole-Path Silicon Capsules, Copy-and-Patch, Disk Transcoders & Slang/CUDA `sm_120` → blocks `T05`
- `T05` (`v0.5.0`): IREE Mini-Models, Evergreen `:lang-epoch` `AutoUpgrade`/`egglog` & Live Hot-Swap → blocks `T06`
- `T06` (`v1.0.0`): Production ABI Freeze, 72h Adversarial Fuzz Audit & Head-to-Head Benchmarks
