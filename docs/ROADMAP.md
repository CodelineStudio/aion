# AION Roadmap & Milestone Exit Gates

**License:** `Apache-2.0 WITH LLVM-exception` | **Governance:** SemVer + Two-Macro-Phase Autonomous Workflow

## SemVer & Approval Policy
- Every RFC, feature, or fix card carries `semver:major | minor | patch` and `milestone:v0.1..v1.0`.
- **`semver:major`** (AST wire format, 4-way hash normalization, ownership/effect soundness laws, verification calculus, cross-DLL capsule C ABI) and **`pipeline:meta`** **HARD-STOP** after critic convergence for an explicit human `/approve` comment from `kuncarous`.
- **Macro-Phase A (`SPEC_CONVERGENCE`)** completed with `docs/.phase_a_barrier_passed.json` signed across 42 `spec:green` tasks.
- **Macro-Phase B (`BOTTOM_UP_IMPLEMENTATION`)** executes strictly leaf-first in isolated ext4 worktrees (`/opt/aion-worktrees/*`), merging into coordinated wave builds in `/opt/aion-build`.

## Workspace Crate Map (6 Rust `2024` Crates + C17/C++23 Runtime)
1. `crates/aion-ir` — Canonical `C1t_cc` `.aion`/`.ain`/`.aim` AST & mix loader (`MixManifest`, `load_mix_manifest`), `B2-obj` bijection (`encode_b2_obj`/`decode_b2_obj`), 4-way `BLAKE3-256`, effect-lattice & specialist-lock checks.
2. `crates/aion-verify` — Shadow `rustc`, live `ESBMC 8.9.0` Tier-1 proofs, Tier-2 `ASan`/`UBSan` fuzz harness (`Slice<u8>`/`SliceMut<u8>`/`Struct`/`Enum`), `has_proved_static_slice_bounds`, `<=250`-byte JSON counterexamples.
3. `crates/aion-codegen-cpu` — Tier-gated C++23 & dual Rust emitters, Zen 4 `AVX-512` intrinsics, multi-ISA `isa-dylibs` builder (`avx512`/`avx2`/`scalar`, `mold` `55–67 ms`), `libclang` C header importer (`import_c_header`, `parse_clang_ast_json`).
4. `crates/aion-codegen-accel` — `Slang`/`SPIR-V` backend (`spirv-check`) and RTX 5090 `cuda-sm120` backend (`<=1536 MB` cap), supporting mixed CUDA/Slang modules.
5. `crates/aion-runtime` — C17 boot silicon probe (`109 µs`), C17 `:epoch-arena` (`aion_epoch_arena.h`/`.c`), safe zero-`unsafe` 64-byte-aligned Rust `EpochArena` wrapper.
6. `crates/aion-mcp` — `llguidance 1.11.0`-compatible Draft 2020-12 `B2-obj` JSON Schema, role-isolated stdio MCP server (`aion_decode_b2`, `aion_validate_b2`, `aion_apply_specialist_edit`, `aion_verify_node`, `aion_emit_view`), and `aion` CLI (`decode-b2`, `build-mix`, `import-header`, `build-capsule`, `probe`, `spirv-check`, `gpu-check`).

## Shipped Snapshot (Waves 1–5 through `038e9e9` + Wave 5)
| Area | Status | Key Shipped Evidence |
| :--- | :--- | :--- |
| Canonical `C1t_cc` + `B2-obj` | Shipped | `encode_b2_obj`/`decode_b2_obj` round-trip, `validate-b2`/`decode-b2`/`aion_decode_b2`, `llguidance 1.11.0`-compatible Draft 2020-12 schema. |
| Mix Modules (`.ain`/`.aim`) | Shipped | `MixManifest` + `load_mix_manifest` (rejects `..`, abs paths, symlinks, dup IDs, effect violations), `aion build-mix`, `examples/mix_demo/`. |
| Verification & Fuzzing | Shipped | Shadow `rustc` (incl. `.len()`), live `ESBMC 8.9.0`, `ASan`/`UBSan` fuzz (`Slice<u8>`/`SliceMut<u8>`/`Struct`/`Enum`), `has_proved_static_slice_bounds`, `@effects(pure)` default on `struct`/`enum` (`038e9e9`). |
| `:epoch-arena` & FFI Import | Shipped | C17 `aion_epoch_arena.h`/`.c` + safe Rust `EpochArena`; `libclang` `import_c_header` + `aion import-header`. |
| CPU Capsules & Performance | Shipped | Proved loop-index `AVX-512` `180.0 ns` vs C++23 `194.4 ns`; `isa-dylibs` (`avx512`/`avx2`/`scalar`) via `mold` in `55–67 ms`; `109 µs` boot silicon probe. |
| GPU Backends | Shipped | `Slang`/`SPIR-V` (`spirv-check`) and RTX 5090 `cuda-sm120` (`gpu-check`, `<=1536 MB` cap). |
| Differential & A/B Validation | Shipped | `examples/crc32c_codec.aion` (`1M` differential fuzz, 4/4 receipts); 24-trial blind A/B reliability benchmark (`ab_reliability_bench.py`) & hard A/B bench (`ab_hard_bench.py`). |

## Milestones

| Milestone | Epic | Scope | Current Status & Hard Exit Gate |
| :--- | :--- | :--- | :--- |
| **v0.1.0** | `T01` | Canonical Graph Core, Dual C++23/Rust Emitter, `llguidance` Grammar & Role-Isolated MCP | **Core shipped (Waves 1–5):** `C1t_cc`, `B2-obj` + `decode-b2`, `llguidance 1.11.0` schema, role-isolated MCP, `.ain`/`.aim` `build-mix`, `mold` `55–67 ms` `isa-dylibs`. Gate: 10k `proptest` AST equivalence & `<400`-token avg `.ain` projection. |
| **v0.2.0** | `T02` | Shadow `rustc` Ownership, Tiered `ESBMC`+Fuzz Proofs, Static `:effects` & Capability Replay | **Core shipped (Waves 2–5):** shadow `rustc`, live `ESBMC 8.9.0`, `ASan`/`UBSan` fuzz (`Slice<u8>`/`Struct`/`Enum`), `has_proved_static_slice_bounds`, `<=250`-byte JSON counterexamples. Gate: 200+ seeded bugs caught, `<=300ms` median verify under `8GiB` `prlimit`, zero Tier-2 `[[assume]]` leaks. |
| **v0.3.0** | `T03` | Zero-Tax C/C++ Native Bridge, Gate-Level DLL Discovery, Cross-DLL ABI & Differential Assimilation | **In progress (Wave 5):** `libclang` `import-header` + `crc32c_codec` `1M` diff fuzz shipped. Remaining gate: boot `PROT_READ` vtables, multi-version DLL isolation, zero cross-CRT `free()` UB, FFI guard pages. |
| **v0.4.0** | `T04` | Whole-Path Silicon Capsules, `:epoch-arena`, Copy-and-Patch Immediates, `AVX-512` & Slang/CUDA `sm_120` | **In progress (Waves 3–5):** `109 µs` boot probe, `:epoch-arena`, `AVX-512` (`180.0 ns` vs C++23 `194.4 ns`), `isa-dylibs` (`55–67 ms`), `Slang`/`SPIR-V`, RTX 5090 `cuda-sm120` shipped. Remaining gate: QEMU `ARM64 NEON`, Copy-and-Patch baker, `:storage-layout` transcoders. |
| **v0.5.0** | `T05` | IREE Mini-Model Kernels, Evergreen `:lang-epoch` `AutoUpgrade`/`egglog` & Live Capsule Hot-Swap | **Planned:** zero-corruption live hot-swap across `8`→`16` lane `AoSoA` migration with epoch-quiescent drain; Epoch 1 corpus compiles cleanly on Epoch 2. |
| **v1.0.0** | `T06` | Production ABI Freeze (`AionAbiV1`), 72h Adversarial Fuzz Audit & Benchmark Publication | **Planned (A/B harness seeded):** 24-trial blind A/B & hard A/B scripts shipped. Gate: 72h fuzz audit & full publication vs C++23, Rust, Blood, and Rattle. |

## Hardware & Container Constraints (WSL2)
- **CUDA Coexistence Cap:** All RTX 5090 (`sm_120`) tests strictly enforce `AION_CUDA_TEST_MEM_CAP_MB=1536`.
- **Vulkan vs. CUDA:** Validate Slang `SPIR-V` statically via `spirv-val` (and optional `llvmpipe` functional checks); run physical GPU throughput/equivalence tests via native `nvcc -ccbin /usr/bin/g++-13 -arch=sm_120`.
- **CPU Profiling:** Use deterministic `llvm-mca -mcpu=znver4` pipeline analysis plus `libhwloc`-pinned wall-clock batch benchmarks.
