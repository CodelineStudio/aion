# Changelog

All notable changes to **AION (AI-Owned Native Programming Language)** are documented in this file.
This project adheres to [Semantic Versioning](https://semver.org/) under the AION SemVer Governance policy (`semver:major` and `pipeline:meta` changes require explicit human `/approve` from `kuncarous`).

## [Unreleased]

### Wave 5 — `B2-obj` Round-Trip, `.ain`/`.aim` Mix Loader, `:epoch-arena`, `libclang` Import & Hardening (HEAD `038e9e9` + Wave 5)
- **AST & `B2-obj` codec (`crates/aion-ir`):**
  - Added `decode_b2_obj(&serde_json::Value) -> Result<TopNode, AionDiagnostic>` as the bijection inverse of `encode_b2_obj`, re-exported at the crate root.
  - Added `.ain`/`.aim` mix manifest loader (`MixManifest`, `load_mix_manifest`) rejecting `..` path traversal, absolute paths, symlinks (`symlink_metadata`), duplicate node IDs, and effect violations.
  - Defaulted `@effects(pure)` on `struct`/`enum` declarations (`038e9e9`, caught by the hard A/B benchmark) and added global duplicate-ID checks (`47b516e`).
- **Verification & Fuzzing (`crates/aion-verify`):**
  - Extended `ASan`/`UBSan` fuzz harness to cover `Slice<u8>`/`SliceMut<u8>` (4/4 `crc32c_codec` receipts, `ec62d85`), `shl`/`shr`/`cast` ops (`4218ed3`), and `Struct`/`Enum` types (including `ab.State` with `Idle`, `Running(u32)`, `Fault(i32)`).
  - Fixed `shadow_rustc` `.len()` lowering and cleared workspace warnings (`4218ed3`).
  - Added conservative static slice bounds check `has_proved_static_slice_bounds(node: &FnNode) -> bool` verifying `IndexGet`/`SetMut[index]`/`vload`/`vstore` accesses via `@requires` or loop guards.
- **Runtime & CPU Codegen (`crates/aion-runtime`, `crates/aion-codegen-cpu`):**
  - Added `:epoch-arena` C17 allocator (`c/aion_epoch_arena.h`, `c/aion_epoch_arena.c`: `aion_arena_init`, `aion_arena_alloc`, `aion_arena_reset`, `aion_arena_used`, `aion_arena_capacity`, `aion_arena_destroy`) and safe zero-`unsafe` 64-byte-aligned Rust wrapper `EpochArena`.
  - Added `libclang` C header importer (`header_import.rs`: `import_c_header`, `parse_clang_ast_json`).
  - Added multi-ISA `isa-dylibs` builder (`avx512`/`avx2`/`scalar`) linking via `mold` in `55–67 ms` (`a16f15f`).
- **CLI, MCP & Examples (`crates/aion-mcp`, `examples/`):**
  - Added MCP tool `aion_decode_b2` (`validate_b2_obj` → `decode_b2_obj` → `format_aion_node`) with `tools/call` round-trip tests.
  - Added CLI subcommands `decode-b2 <file.jsonl>`, `build-mix <file.aim> -o <exe> [--verify]`, and `import-header <foo.h> --lib=<id> --semver=<range>`.
  - Added `examples/crc32c_codec.aion` (framed CRC32C codec, `1M` differential fuzz runs, 4/4 receipts, `47b516e` / `ec62d85`).
  - Added `examples/mix_demo/` (`crc32c_byte.ain`, `crc32c.ain`, `codec.aim`).
- **Benchmarks & Tooling (`tools/pipeline/`):**
  - Added 24-trial blind A/B reliability benchmark (`tools/pipeline/ab_reliability_bench.py`, `47b516e`) and hard A/B benchmark (`tools/pipeline/ab_hard_bench.py`, `a16f15f`).

### Wave 4 — Boot Silicon Probe, `Slang`/`SPIR-V` Check & `AVX-512` Speedup (`454e14a`)
- Added C17 + Rust boot silicon probe (`aion_silicon_probe.h`/`aion_silicon_probe.c`, `aion probe`, `109 µs` boot probe).
- Added `aion spirv-check <file.aion>` for static `Slang`/`SPIR-V` validation and `aion validate-b2 <file.jsonl>`.
- Enabled proved loop-index `AVX-512` codegen speedup (`180.0 ns` vs C++23 `194.4 ns`).

### Wave 3 — `B2-obj` Schema, Role-Isolated MCP, `AVX-512` & GPU Backends (`1306458`..`301afe5`)
- Added `Vec`/`SimdLaneOp` AST support, slice fuzzing, and tighter `ESBMC` counterexamples (`1306458`).
- Added Zen 4 `AVX-512` intrinsics, RTX 5090 `cuda-sm120` (`<=1536 MB` coexistence cap), and `Slang`/`SPIR-V` backends (`eca6015`).
- Added strict `llguidance 1.11.0`-compatible Draft 2020-12 `B2-obj` JSON Schema, role-isolated stdio MCP server (`architect`/`specialist`/`breaker` contract & oracle hash locking), and `examples/wave3_simd_gpu.aion` (`7c4dd18`).
- Resolved critic findings, enabling 4/4 slice/SIMD fuzz receipts and mixed CUDA/Slang modules (`301afe5`).

### Wave 2 — Shadow `rustc`, Live `ESBMC 8.9.0` & Dual Emitters (`2834527`..`03ff2c9`)
- Added `Struct`, `Enum`, `Match`, loops, contracts, and AST hygiene checks (`2834527`).
- Added tier-gated C++23 emitter, runtime header split, and dual Rust backend (`e3a0374`).
- Added shadow `rustc`, live `ESBMC 8.9.0` Tier-1 proofs, Tier-2 `ASan`/`UBSan` fuzz fallback, CLI subcommands, and `examples/wave2_kernels.aion` (`44670c5`, `03ff2c9`).

### Wave 1 — Canonical `C1t_cc` Core & 6-Crate Workspace (`a6350bd`..`455bd29`)
- Scaffolded 6-crate Rust `2024` workspace (`aion-ir`, `aion-verify`, `aion-codegen-cpu`, `aion-codegen-accel`, `aion-runtime`, `aion-mcp`) under `Apache-2.0 WITH LLVM-exception`.
- Implemented canonical `C1t_cc` `.aion` parser/formatter, 4-way `BLAKE3-256` hashing, `B2-obj` encoder, and initial C++23 codegen (`72241c7`, `c1c87f7`).
- Switched nested-paren unwinding to iterative traversal to avoid debug stack overflow at `MAX_AST_DEPTH` (`455bd29`).

### Bootstrap & Phase-A Spec Convergence (`3d39298`..`c66cebe`)
- Bootstrapped `/workspace/aion` under `Apache-2.0 WITH LLVM-exception` with governance docs (`docs/00_VISION_AND_COMPARISON.md`, `docs/ROADMAP.md`, `docs/00_MASTER_CONTRACTS.md`, `docs/_LANG_INDEX.md`) and Contract 11 cross-DLL ABI/CRT safety.
- Provisioned Vikunja project `AION`, seed DAG (`T01`..`T18`), and autonomous workflow pipeline (`tools/pipeline/`).
- Signed `docs/.phase_a_barrier_passed.json` across 42 `spec:green` tasks.
