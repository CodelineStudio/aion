# AION Roadmap & Milestone Exit Gates

**License:** `Apache-2.0 WITH LLVM-exception` | **Governance:** SemVer + Two-Macro-Phase Autonomous Workflow

## SemVer & Approval Policy
- Every RFC, feature, or fix card carries `semver:major | minor | patch` and `milestone:v0.1..v1.0`.
- **`semver:major`** (AST wire format, 4-way hash normalization, ownership/effect soundness laws, verification calculus, cross-DLL capsule C ABI) and **`pipeline:meta`** **HARD-STOP** after critic convergence for an explicit human `/approve` comment from `kuncarous`.
- **Macro-Phase A (`SPEC_CONVERGENCE`)** produces zero runtime code and completes only when `docs/.phase_a_barrier_passed.json` records a clean cross-DAG consistency audit across all `spec:green` specs.
- **Macro-Phase B (`BOTTOM_UP_IMPLEMENTATION`)** executes strictly leaf-first in isolated ext4 worktrees (`/opt/aion-worktrees/task_<id>`), merging into coordinated wave builds in `/opt/aion-build`.

## Workspace Crate Map (6 Rust `2024` Crates + C++23 Runtime)
1. `crates/aion-ir` — `.ain`/`.aic`/`.aim` JSONL/CBOR AST, 4-way `BLAKE3`, SQLite dep cache, `:lang-epoch` `AutoUpgrade`.
2. `crates/aion-verify` — Shadow `rustc --emit=metadata`, `ESBMC` (`prlimit` `8GiB`/`300ms`), Tier-2 `libFuzzer`+`ASan`/`UBSan` oracle harness, `egglog` modernizer.
3. `crates/aion-codegen-cpu` — C++23/Rust `#line` emitters, proof-gated `[[assume]]`, `AVX-512`/`AVX2`/`NEON`/`WASM128`/`Highway`, `:storage-layout` SIMD transcoders, `libclang` importer, `mold` linker.
4. `crates/aion-codegen-accel` — Slang (`SPIR-V`/`DXIL`/`Metal`/`CUDA`), `nvcc -arch=sm_120`, Roofline analyzer, IREE mini-model packager.
5. `crates/aion-runtime` — C++23 boot loader + Rust bindings: silicon & DLL gate probe, Copy-and-Patch baker, `:epoch-arena`/`:ring-dma`/`:slab-generational`, cross-DLL ABI/CRT bridge, hot-swapper, 8B flight recorder.
6. `crates/aion-mcp` — `llguidance`-constrained MCP server with cryptographic role separation (`Architect`, `Silicon Specialist`, `Adversarial Breaker`), `ingest_cpp_header`, `ingest_human_diff`, Verified Idiom DB.

## Milestones

| Milestone | Epic | Scope | Hard Exit Gate |
| :--- | :--- | :--- | :--- |
| **v0.1.0** | `T01` | Canonical Graph Core, Dual C++23/Rust Emitter, `llguidance` Grammar & Role-Isolated MCP | 10k `proptest` ASTs produce identical results across `clang++ 23` and `rustc`; `<400`-token avg `.ain` projection; `<150ms` cached `.aim` `mold` re-link. |
| **v0.2.0** | `T02` | Shadow `rustc` Ownership, Tiered `ESBMC`+Fuzz Proofs, Static `:effects` & Capability Replay | 200+ seeded aliasing/overflow/NaN/OOB/effect bugs caught with `<=250`-token JSON counterexamples; `<=300ms` median node verification under `8GiB` `prlimit`; zero Tier-2 `[[assume]]` leaks. |
| **v0.3.0** | `T03` | Zero-Tax C/C++ Native Bridge, Gate-Level Third-Party DLL Discovery, Multi-Version Windows/POSIX Cross-DLL ABI & Differential Assimilation | `libclang` ingestion + boot `PROT_READ` vtables + side-by-side multi-version DLL isolation + zero cross-CRT `free()` UB + FFI guard pages; assimilated `lz4`/`zstd`-class module passes 1M differential fuzz runs vs C binary. |
| **v0.4.0** | `T04` | Whole-Path Silicon Capsules, Copy-and-Patch Immediates, `:storage-layout` SIMD Transcoders, Residency Routing & Slang/CUDA `sm_120` Variants | Differential equivalence across `:scalar-oracle`, Zen 4 `AVX-512` (`llvm-mca -mcpu=znver4`), QEMU `ARM64 NEON`, Slang `SPIR-V` (`spirv-val`), and RTX 5090 CUDA `sm_120` (`<=1536 MB` cap). |
| **v0.5.0** | `T05` | IREE Mini-Model Kernels, Evergreen `:lang-epoch` `AutoUpgrade`/`egglog` & Live Stateful Capsule Hot-Swap | Zero-corruption live hot-swap across `8`→`16` lane `AoSoA` migration with epoch-quiescent DLL drain; Epoch 1 corpus compiles cleanly on Epoch 2. |
| **v1.0.0** | `T06` | Production ABI Freeze (`AionAbiV1`), 72h Adversarial Fuzz Audit & Head-to-Head Benchmark Suite | Full reproducibility & benchmark publication vs C++23, Rust, Blood, and Rattle across throughput, compile/verify latency, token density, and defect catch rate. |

## Hardware & Container Constraints (WSL2)
- **CUDA Coexistence Cap:** All RTX 5090 (`sm_120`) tests strictly enforce `AION_CUDA_TEST_MEM_CAP_MB=1536`.
- **Vulkan vs. CUDA:** Validate Slang `SPIR-V` statically via `spirv-val` (and optional `llvmpipe` functional checks); run physical GPU throughput/equivalence tests via native `nvcc -ccbin /usr/bin/g++-13 -arch=sm_120`.
- **CPU Profiling:** Use deterministic `llvm-mca -mcpu=znver4` pipeline analysis plus `libhwloc`-pinned wall-clock batch benchmarks.
