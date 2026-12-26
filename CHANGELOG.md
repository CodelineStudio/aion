# Changelog

All notable changes to **AION (AI-Owned Native Programming Language)** are documented in this file.
This project adheres to [Semantic Versioning](https://semver.org/) under the AION SemVer Governance policy (`semver:major` and `pipeline:meta` changes require explicit human `/approve` from `kuncarous`).

## [Unreleased]

### Wave 19 — Auto `u32` Reduction SIMD, Rust Elementwise Slice-Hoisting & `aion run --route` (`4c91b0a`)
- **Auto `u32` Wrapping Sum Reduction SIMD (`crates/aion-codegen-cpu/src/cpp.rs`, `519bc1b`, `#127`):** Lowered associative integer wrapping sum reduction loops to SIMD vectorization, reaching **`147.5 GB/s`** (**`1,777.1 ns`**, **`bit_exact=true`**).
- **Safe Rust Elementwise Slice-Hoisting (`crates/aion-codegen-cpu/src/rust_emit.rs`, `3e31d24`, `#128`):** Added zero-`unsafe` Rust elementwise loop slice-hoisting across `f32 | u8 | u32 | i32`.
- **`aion run --route` & Wave 18 Docs (`crates/aion-mcp/src/main.rs`, `396cf94`, `#129`):** Wired `--route` on `aion run` to print Roofline JSON to stderr (verified via `examples/hello_world.aion --trace --route`), synced docs through Wave 18 (`6fd7f8c`), and committed `tools/pipeline/phase_b_wave19_workflow.py` (`4c91b0a`); **`119 / 119` workspace tests PASS**, `0` warnings.
- **Explicit Concurrency Law:** Ordinary scalar loops remain **strictly single-threaded by default** (no implicit OS thread spawning); multi-core parallelism is **explicit opt-in** (`aion_parallel_for`).

### Wave 18 — Auto Elementwise `u32` SIMD, Triple-Buffered `:ring-dma`, `aion_route_module` MCP & Regression Gates (`6fd7f8c`)
- **Auto Elementwise Integer SIMD (`crates/aion-codegen-cpu/src/cpp.rs`, `4d87406`, `#122`):** Lowered pure scalar elementwise integer loops (`u8`/`u32`/`i32` wrapping/bitwise/shift) with a single dominating null+bounds check and `#pragma clang loop vectorize(enable)`: auto elementwise `u32` SIMD reached **`125.2 GB/s`** (**`bit_exact=true`**).
- **Triple-Buffered `:ring-dma` (`crates/aion-runtime/src/ring_dma.rs`, `4eb26ed`, `#123`):** Added zero-`unsafe` fixed-depth `RingDma` staging state machine enforcing fenced `Free -> DiskDmaFilling -> AccelInFlight -> CpuReady -> Free` transitions and FIFO epoch draining.
- **MCP `aion_route_module` & Wave 17 Docs (`crates/aion-mcp/src/mcp.rs`, `7d99123`, `#124`):** Exposed `aion_route_module` in `aion mcp` (**`9`** tools total) and synced docs through Wave 17 (`a37ca3f`).
- **Post-Auto-Opt Regression Gates & Pipeline (`6fd7f8c`, `#125`):** Re-verified **`10,000 / 10,000`** ASTs + **`7,680 / 7,680`** bit-exact C++23 vs Rust 2024 evals and **`223 / 223`** seeded negative bugs (**JSON `≤ 248 B`**); committed `tools/pipeline/phase_b_wave18_workflow.py`; **`117 / 117` tests PASS**, zero warnings.

### Wave 17 — Strict Elementwise `f32` Auto-SIMD, Roofline `aion route` & Zstd+CRC32C Archive App (`a37ca3f`)
- **Strict Elementwise `f32` Auto-SIMD (`crates/aion-codegen-cpu/src/cpp.rs`, `9dacda7`, `#117`):** Lowered pure scalar elementwise `f32` loops (`add|sub|mul|div|min|max|fma|abs|sqrt|neg`) with dominating bounds-check hoisting and `#pragma clang loop vectorize(enable)` strictly preserving IEEE-754 order even under `@fp(strict)`/Tier-2: `saxpy` **`121.8 GB/s`** (**`max_err=0.0`**).
- **Deterministic Roofline Router & `aion route` CLI (`crates/aion-codegen-accel/src/roofline.rs`, `crates/aion-mcp/src/main.rs`, `43ea797`, `#118`):** Added static arithmetic-intensity + residency-aware CPU/GPU routing (`Threadripper 7960X` AVX-512 vs `RTX 5090 sm_120`, FFI pinned to `Scalar`, cold/saturated fallback) wired to `aion route <file.aion> [--bytes=<N>] [--residency=host|vram|cold] [--gpu-saturated]`.
- **Zstd+CRC32C+C++ IO Archive Round-Trip App (`tools/benchmarks/archive_roundtrip_app_check.py`, `f915771`, `#119`):** Verified real compress → decompress → AION CRC32C capsule + `aion_cpp_io.hpp` + `libzstd 1.5.5` round-trip bit-exact on `docs/ROADMAP.md` (`0xde6fdadb`), `CHANGELOG.md` (`0x6c922d1e`), and RFC3720 `"123456789"` (`0xe3069283`).
- **Docs, Pipeline & Verification (`f915771`, `a37ca3f`, `#120`):** Synced Wave 16 docs and committed `tools/pipeline/phase_b_wave17_workflow.py`; **`108 / 108` tests PASS**, zero warnings.

### Wave 16 — Auto Tier-1 `@fp(reassociative)` AVX-512 Dot, Multi-File Checksum App & Live MCP + Subword `llguidance` (`6f850fc`)
- **Auto Tier-1 `@fp(reassociative)` Dot SIMD (`crates/aion-codegen-cpu/src/cpp.rs`, `94e0643`, `#112`):** Lowered canonical scalar `f32` dot-product loops to 16-lane `AVX-512` (`vload`/`vfma`/`vreduce_add` + scalar tail) strictly under `Tier1SmtProved && @fp(reassociative)` (preserving IEEE-754 order under `@fp(strict)` and Tier-2): **`20.91×`** speedup (**`3,865.4 → 184.9 ns`**, `abs_err 7.63e-05`).
- **Multi-File C++ IO Checksum App (`examples/file_checksum_app/`, `tools/benchmarks/file_checksum_app_check.py`, `099b6ce`, `6f850fc`, `#113`):** Built multi-file `.aim`/`.ain` CRC32C capsule consuming inherited C++23 `aion_cpp_io.hpp`, verified bit-exact vs Python (**`0xa4bc7b44`**, warm **`2.767 ms`**), and moved `dlclose` after `printf` to prevent use-after-`dlclose`.
- **Live `aion mcp` & Synthetic Subword `llguidance` (`tools/benchmarks/llguidance_bpe_bench.py`, `5b72f4a`, `#114`):** Verified live JSON-RPC 2.0 `aion mcp` (**`8`** tools) and `llguidance 1.11.0` with a synthetic JSON/B2-obj subword vocab (**`153` vs `269` tokens**, **`4.119 µs/token`**).
- **Docs, Pipeline & Verification (`5b72f4a`, `6f850fc`, `#115`):** Synced Wave 15 docs and committed `tools/pipeline/phase_b_wave16_workflow.py`; **`102 / 102` tests PASS**, zero warnings.

### Wave 15 — Rust Auto-Copy Lowering, `aion minimodel-compile` & Honest `std::memmove` Revert (`3f4b6bb`)
- **Honest `fast_copy_bytes` Revert & `std::memset(offset==1)` (`crates/aion-codegen-cpu/src/cpp.rs`, `f31b823`..`3f4b6bb`, `#107`):** Reverted the inline `fast_copy_bytes` branch tree back to `std::memmove` (`+8.7%..+31.4%` faster) while retaining automatic `std::memset` when self-slice `offset == 1`: `repetitive_log` **`4,876.9 MB/s`**, `json_text` **`2,544.3 MB/s`**, `mixed_telemetry` **`2,993.8 MB/s`**, and `incompressible` **`48,789.9 MB/s`** (**`83.2%`** of `liblz4`).
- **Safe Rust Auto-Copy Lowering (`crates/aion-codegen-cpu/src/rust_emit.rs`, `6d36c8d`, `#108`):** Mirrored auto byte-copy loop lowering in zero-`unsafe` Rust 2024 using `copy_from_slice`, `copy_within`, and `.fill()` (`offset == 1` RLE) with forward fallback.
- **`aion minimodel-compile` (`crates/aion-mcp/src/main.rs`, `c6be86c`, `#109`):** Wired `aion minimodel-compile <input.mlir> [--out=<model.vmfb>] [--backend=llvm-cpu]` via `IREE 3.15.0` (**`402.5 ms`** → **`9,037 B`** VMFB + `blake3`).
- **Docs, Pipeline & Verification (`c6be86c`, `3f4b6bb`, `#110`):** Synced Wave 14 docs and committed `tools/pipeline/phase_b_wave15_workflow.py`; **`101 / 101` tests PASS**, zero warnings.

### Wave 14 — Auto Byte-Copy, Zero-SIMD Scalar LZ4 Breakthrough, `aion run`/`upgrade` & `--effect` (`060adb9`)
- **Pure Zero-SIMD Scalar LZ4 (`examples/lz4_scalar_clean.aion`, `#102`, `#103`, `#105`):** Auto byte-copy `std::memmove` lowering and guarded loop bounds enabled pure zero-SIMD scalar `lz4_scalar_clean.aion` to beat hand-written SIMD across all 4 realistic 64 KiB payloads: `repetitive_log` **`4,927.6 MB/s`**, `json_text` **`2,709.5 MB/s`**, `mixed_telemetry` **`3,021.0 MB/s`**, and `incompressible` **`48,217.1 MB/s`** (**`79.1%`** of `liblz4`).
- **CLI, Effects & C++ IO Bridge (`#101`, `#104`):** Wired `aion run --trace`, `aion upgrade`, repeatable `--effect` flags on `import-header`, and `crates/aion-runtime/c/aion_cpp_io.hpp`.
- **Verification & Pipeline (`#105`):** Added `--example` to `tools/benchmarks/lz4_corpus_bench.py` and committed `tools/pipeline/phase_b_wave14_workflow.py`; **`99/99` tests PASS**, zero warnings.

### Wave 11–12 — `v0.1` / `v0.2` / `v0.4` Exit Gates Verified (`f62fd79`..`HEAD`)
- **`v0.1` Exit Gate (`dual_compiler_proptest.py`, `#86`, `#91`):** Wrapped `break '__exit ({ ... });` in `crates/aion-codegen-cpu/src/rust_emit.rs` to eliminate `-D break-with-label-and-loop` under strict `-D unsafe_code -D warnings`; verified **`10,000 / 10,000`** generated ASTs (`fmt` idempotence + `validate-b2` + `decode-b2` bijection) and **`7,680 / 7,680`** bit-exact C++23 vs Rust 2024 evaluations (`0` mismatches, `11.87 s`).
- **`v0.2` Exit Gate (`seeded_bug_audit.py`, `#87`, `#92`):** Verified **`223 / 223` (`100.0%`)** seeded negative bug cases across 8 categories (incl. live `ESBMC 8.9.0` overflow catches). Trimmed `ESBMC_VERIFICATION_FAILED` repair op to keep `max_diag_bytes: 248 <= 250 B` and emitted structured capped JSON diagnostics from `aion validate-b2` / `decode-b2` (`json_diag_count: 223`, `text_diag_count: 0`).
- **`v0.4` Live GPU Matrix (`gpu_matrix_check.py`, `#88`):** Verified `Slang`/`SPIR-V` (`slangc` → `spirv-val`, `1,568 B`) and native RTX 5090 `cuda-sm120` (`AION_CUDA_TEST_MEM_CAP_MB=1536`, `dot_abs_err: 0.0`, `clamp_max_err: 0.0`).
- **Docs & Pipeline (`#89`, `#93`):** Synced `CHANGELOG.md` and `docs/ROADMAP.md`, committed `phase_b_wave11_workflow.py`; **`83 / 83` tests PASS**, zero warnings.

### Wave 10 — `void*` C Import, Copy-and-Patch RW→RX Baker & `AoSoA8↔16` Hot-Swap (`885a6c1`..`cfb1d37`)
- **`header_import.rs` `void*`/`const void*` (`885a6c1`, `#81`):** Mapped `void*`/`const void*` parameters in `header_import.rs`, expanding `libzstd 1.5.5` import to **19/66** symbols including `ZSTD_compress` and `ZSTD_decompress`.
- **Copy-and-Patch RW→RX Stencil Baker (`dbe659f`, `#82`):** Added C17 `aion_stencil_baker.h`/`.c` baking `x >= threshold` via RW→RX `mmap`/`mprotect` (zero RWX), verified on **6/6** thresholds on x86-64.
- **`AoSoA8↔AoSoA16` Live Hot-Swap (`dbe659f`, `#83`):** Added zero-`unsafe` Rust `AoSoAState` migration (`hotswap.rs`) and epoch-drained `EpochSwapController`.
- **Docs, Idioms & Verification (`d8993c5`, `cfb1d37`, `#84`):** Synced roadmap/idioms through Wave 9 and committed Wave 10 workflow script; **`83/83` tests PASS**, zero warnings.

### Wave 9 — `memcpy` SIMD, LZ4 v2 Fast Path, `0-ULP` ARM64, `llvm-mca`, `libzstd` & IREE (`7df086d`..`9d8f5e7`)
- **`memcpy` `vload`/`vstore` & LZ4 v2 Fast Path (`7df086d`, `ab0722a`, `#76`):** Switched `vload`/`vstore` to `std::memcpy`, added `src_len==0` (`-1`) guard and 8B/4B LZ4 fast paths: `repetitive_log` `4,005.5 MB/s`, `json_text` `2,480.5 MB/s`, `mixed_telemetry` `2,511.1 MB/s`, `incompressible` `18,193.2 MB/s`, ASan/UBSan `7,808.8 MB/s` (`10.1×` speedup), `big_clen=338` `12,622.7 MB/s` (`93.1%` of `liblz4`).
- **Cross-ISA Parity & `llvm-mca` (`016fffa`, `0f17a20`, `#77`):** Enforced `-ffp-contract=off` for ARM64 QEMU `0-ULP` bit-exact parity; ran `llvm-mca` on the real 614-line LZ4 body (`IPC 2.18`).
- **`libzstd 1.5.5` Import & `IREE 3.15.0` Smoke Test (`ccce310`, `c860187`, `#78`, `#79`):** Imported `libzstd 1.5.5` (`12/66`, live round-trip) and ran `IREE 3.15.0` mini-model (`257.2 ms` compile, `27.7 µs` exec, `max_abs_err 0.0`).
- **Pipeline (`tools/pipeline/`):** Committed Wave 9 workflow script (`9d8f5e7`).

### Wave 8 — `libhwloc` Topology, `mix.rs` Hardening, Live `llguidance` & LZ4 Corpus (`c790a46`..`a30fdf8`)
- **Topology Probe (`c790a46`, `6c68743`, `#71`):** Added dynamic `libhwloc.so.15` + Rust sysfs cache topology probe (`24c / 4 CCDs / 32K L1d / 1M L2 / 32M L3`).
- **Mix Hardening & Formatting (`bdbd319`, `d73569d`, `#70`, `#73`):** Hardened `mix.rs` with `O_NOFOLLOW` + `deny_unknown_fields`, verified `wave3_simd_gpu.aion` `fmt_clean` (`4/4`), and synced LZ4 SIMD idiom & docs.
- **Live `llguidance` & LZ4 Corpus (`a68db2b`, `b022ada`, `#70`, `#72`, `#74`):** Measured `llguidance 1.11.0` live `LLMatcher` at `2.442 µs/token` (`p99 13.841 µs`) and added realistic 4-payload LZ4 corpus baseline.
- **Pipeline (`tools/pipeline/`):** Committed Wave 8 workflow script (`a30fdf8`).

### Wave 7 — LZ4 16B SIMD, Strict `-Werror`, Atomic 8B Flight Recorder, Idiom DB & `aion schema --llg` (`0a1595e`..`c0bcff7`)
- **LZ4 SIMD Performance (`examples/lz4_decode.aion`):** Added 16B SIMD bulk copy fast path (`offset>=16` guard with scalar tails) reaching `12,639.9 MB/s` (`92.7%` of `liblz4` on compressible `big_clen=338` block), validated with `1M` valid + `100k` garbage differential fuzzing (`95ec8e1`, `#64`).
- **Strict `-Werror` C++23 Codegen (`crates/aion-codegen-cpu/src/cpp.rs`):** Fixed `-Wparentheses-equality` so emitted C++23 compiles cleanly under strict `-Werror` (`bc2225e`, `#65`).
- **Atomic 8B Flight Recorder (`crates/aion-runtime`):** Added TSan-verified atomic 8B Flight Recorder (`c/aion_flight_recorder.h`, `c/aion_flight_recorder.c`, safe Rust wrapper) with `begin_idx` `seq_cst` fence (`bc2225e`, `c0bcff7`, `#66`).
- **Verified Idiom DB & `llguidance`-Native Schema (`crates/aion-mcp`, `tools/benchmarks/`):** Added builtin/JSONL Verified Idiom DB (`idioms.rs`, `aion idioms`, `aion_query_idioms`) and `aion schema --llg` emitting `llguidance 1.11.0`-native `anyOf` JSON Schema in `1.298 ms` (`0a1595e`, `#67`, `#68`).
- **Pipeline (`tools/pipeline/`):** Committed `phase_b_wave7_workflow.py` (`c0bcff7`).

### Wave 6 — `bounds_proved` Receipts, `build-mix --lib` Cache, C `char`/`size_t` Import & Pure LZ4 Decoder (`9bb0264`..`f0b48fb`)
- **Sound Bounds-Check Elision (`crates/aion-codegen-cpu`, `crates/aion-verify`):** Added `CodegenOptions.bounds_proved_nodes` gating `index_get<false>`/`vload<false>`/`vstore<false>` strictly on `NodeReceipt.bounds_proved` (keeping bounds checks in contracts and never eliding on Tier-1 alone) (`9bb0264`, `2266078`, `f0b48fb`, `#59`).
- **Incremental Mix Library Cache (`crates/aion-mcp`):** Added `aion build-mix <file.aim> --lib [--out-dir=<dir>] [--verify]` with hardened BLAKE3 cache keying (`2266078`, `f0b48fb`, `#60`).
- **C Header Import (`crates/aion-codegen-cpu/src/header_import.rs`):** Added C `char`/`const char*`/`size_t`/`ptrdiff_t` support (`9bb0264`, `#62`).
- **LZ4 Decoder & `llguidance` Bench (`examples/`, `tools/`):** Added pure AION LZ4 block decoder (`examples/lz4_decode.aion`, `#58`), `tools/benchmarks/llguidance_b2_bench.py` (`cd15fe7`, `#61`), and `tools/pipeline/phase_b_wave6_workflow.py` (`f0b48fb`).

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
