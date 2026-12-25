# AION Roadmap & Milestone Exit Gates

**License:** `Apache-2.0 WITH LLVM-exception` | **Governance:** SemVer + Two-Macro-Phase Autonomous Workflow

## SemVer & Approval Policy
- Every RFC, feature, or fix card carries `semver:major | minor | patch` and `milestone:v0.1..v1.0`.
- **`semver:major`** (AST wire format, 4-way hash normalization, ownership/effect soundness laws, verification calculus, cross-DLL capsule C ABI) and **`pipeline:meta`** **HARD-STOP** after critic convergence for an explicit human `/approve` comment from `kuncarous`.
- **Macro-Phase A (`SPEC_CONVERGENCE`)** completed with `docs/.phase_a_barrier_passed.json` signed across 42 `spec:green` tasks.
- **Macro-Phase B (`BOTTOM_UP_IMPLEMENTATION`)** executes strictly leaf-first in isolated ext4 worktrees (`/opt/aion-worktrees/*`), merging into coordinated wave builds in `/opt/aion-build`.

## Workspace Crate Map (6 Rust `2024` Crates + C17/C++23 Runtime)
1. `crates/aion-ir` — Canonical `C1t_cc` `.aion`/`.ain`/`.aim` AST & mix loader (`MixManifest`, `load_mix_manifest`, `O_NOFOLLOW` + `deny_unknown_fields`), `B2-obj` bijection (`encode_b2_obj`/`decode_b2_obj`), 4-way `BLAKE3-256`, effect-lattice & specialist-lock checks.
2. `crates/aion-verify` — Shadow `rustc`, live `ESBMC 8.9.0` Tier-1 proofs, Tier-2 `ASan`/`UBSan` fuzz harness (`Slice<u8>`/`SliceMut<u8>`/`Struct`/`Enum`), `has_proved_static_slice_bounds`, `NodeReceipt.bounds_proved`, `<=250`-byte JSON counterexamples.
3. `crates/aion-codegen-cpu` — Tier-gated C++23 (`-Werror` clean, `bounds_proved_nodes` gating, `std::memmove` + `std::memset(offset==1)`, auto Tier-1 `@fp(reassociative)` 16-lane `f32` dot SIMD, strict elementwise `f32` auto-SIMD) & dual zero-`unsafe` Rust emitters (`copy_from_slice`/`copy_within`/`.fill()`), Zen 4 `AVX-512` intrinsics, multi-ISA `isa-dylibs` builder (`mold` `55–67 ms`), `libclang` C header importer (`header_import.rs`: `char`/`size_t`/`ptrdiff_t`/`void*`/`const void*`).
4. `crates/aion-codegen-accel` — `Slang`/`SPIR-V` backend (`spirv-check`), RTX 5090 `cuda-sm120` backend (`<=1536 MB` cap), and deterministic Roofline CPU/GPU router (`roofline.rs`: `route_module`).
5. `crates/aion-runtime` — C17 boot silicon probe (`109 µs`), `libhwloc.so.15` + sysfs topology (`24c / 4 CCDs / 32K L1d / 1M L2 / 32M L3`), C17 `:epoch-arena`, C17 Copy-and-Patch RW→RX stencil baker (zero RWX), TSan 8B Flight Recorder (`seq_cst`), zero-`unsafe` Rust `AoSoA8↔AoSoA16` hot-swap & `EpochSwapController`.
6. `crates/aion-mcp` — `aion schema --llg` (`1.298 ms` native `anyOf` for `llguidance 1.11.0`), Verified Idiom DB (`idioms.rs`, `aion idioms`, `aion_query_idioms`), role-isolated stdio MCP server, and `aion` CLI (`decode-b2`, `build-mix --lib`, `import-header --effect`, `run --trace`, `upgrade`, `route`, `minimodel-compile`, `build-capsule`, `probe`, `spirv-check`, `gpu-check`).

## Shipped Snapshot (Waves 1–17 — **`108/108` tests PASS**, zero warnings, **`v0.1`/`v0.2`/`v0.4` exit gates green**)
| Area | Status | Key Shipped Evidence |
| :--- | :--- | :--- |
| Canonical `C1t_cc` + `B2-obj` | Shipped | `encode_b2_obj`/`decode_b2_obj`, `aion schema --llg` (`1.298 ms`), live `aion mcp` JSON-RPC 2.0 (**`8`** tools in Wave 16), `llguidance 1.11.0` byte `2.442 µs/token` & synthetic subword **`153` vs `269` tokens** (**`4.119 µs/token`**), `wave3_simd_gpu.aion` `fmt_clean` (`4/4`). |
| Mix Modules (`.ain`/`.aim`) | Shipped | `MixManifest` + `load_mix_manifest` (`mix.rs` `O_NOFOLLOW` + `deny_unknown_fields`), `build-mix --lib` BLAKE3 cache, `examples/mix_demo/`, **`examples/file_checksum_app/`** (`0xa4bc7b44`, warm **`2.767 ms`**), **`archive_roundtrip_app_check.py`** (`0xde6fdadb` / `0x6c922d1e` / `0xe3069283`). |
| Verification & Fuzzing | Shipped | Shadow `rustc`, `ESBMC 8.9.0`, `ASan`/`UBSan` fuzz (`7,808.8 MB/s` = `10.1×` LZ4 speedup), `bounds_proved` receipts + `bounds_proved_nodes`, strict `-Werror`. |
| Runtime, Arena, JIT & FFI | Shipped | `109 µs` probe, `libhwloc.so.15` + sysfs (`24c / 4 CCDs / 32K L1d / 1M L2 / 32M L3`), `:epoch-arena`, `aion_cpp_io.hpp`, TSan 8B Flight Recorder, Copy-and-Patch RW→RX baker (**6/6** x86-64 thresholds, zero RWX), `header_import.rs` `void*`/`const void*` + `--effect` (`libzstd 1.5.5` **19/66** incl. `ZSTD_compress`/`ZSTD_decompress`). |
| CPU Capsules & Kernels | Shipped | **Wave 17 (`9dacda7`) strict elementwise `f32` auto-SIMD `saxpy` `121.8 GB/s` (`max_err=0.0`)**; Wave 16 (`94e0643`) auto Tier-1 `@fp(reassociative)` `AVX-512` dot `20.91×` (`3,865.4 → 184.9 ns`, `abs_err 7.63e-05`); manual `AVX-512` dot `180.0 ns`; Wave 15 (`3f4b6bb`) `std::memmove` + `std::memset(offset==1)` (`repetitive_log` `4,876.9`, `json_text` `2,544.3`, `mixed_telemetry` `2,993.8`, `incompressible` `48,789.9 MB/s` = `83.2%` `liblz4`); Rust `copy_from_slice`/`copy_within`/`.fill()`; LZ4 v2 (`big_clen=338` `12,622.7 MB/s` = `93.1%` `liblz4`); `-ffp-contract=off` ARM64 QEMU `0-ULP`; `llvm-mca` (`IPC 2.18`). |
| Idiom DB, IREE, Hot-Swap & GPU | Shipped | Verified Idiom DB (`idioms.rs`), `aion route` Roofline CLI (`43ea797`), `aion run --trace`, `aion upgrade`, `aion minimodel-compile` (`IREE 3.15.0`, `402.5 ms` → `9,037 B` VMFB + `blake3`), zero-`unsafe` Rust `AoSoA8↔AoSoA16` migration & `EpochSwapController`; `IREE 3.15.0` smoke (`257.2 ms` compile, `27.7 µs` exec, `max_abs_err 0.0`); `Slang`/`SPIR-V` & CUDA `sm_120` (`<=1536 MB` cap). |
| Differential & A/B Validation | Shipped | **`archive_roundtrip_app_check.py`** (Zstd+CRC32C+C++ IO: `0xde6fdadb` / `0x6c922d1e` / `0xe3069283`); `file_checksum_app_check.py` (`0xa4bc7b44`, warm **`2.767 ms`**); `crc32c_codec.aion` (`1M` diff fuzz, 4/4 receipts); `lz4_decode.aion` (`1M` valid + `100k` garbage); A/B benches (`ab_reliability_bench.py`, `ab_hard_bench.py`); **`108/108` tests PASS**, zero warnings. |

## Milestones

| Milestone | Epic | Scope | Current Status & Hard Exit Gate |
| :--- | :--- | :--- | :--- |
| **v0.1.0** | `T01` | Canonical Graph Core, Dual C++23/Rust Emitter, `llguidance` Grammar & Role-Isolated MCP | **EXIT GATE PASSED (Wave 12):** **`10,000/10,000`** ASTs (`fmt` + `validate-b2` + `decode-b2`) & **`7,680/7,680`** bit-exact C++23 vs Rust 2024 evals (`0` mismatches); `llguidance` `2.442 µs/token`; `mix.rs` hardened. |
| **v0.2.0** | `T02` | Shadow `rustc` Ownership, Tiered `ESBMC`+Fuzz Proofs, Static `:effects` & Capability Replay | **EXIT GATE PASSED (Wave 12):** **`223/223` (`100.0%`)** seeded bugs caught (incl. live `ESBMC 8.9.0`), **`223` JSON diagnostics**, **`0` plain-text**, **`max_diag_bytes: 248 <= 250 B`**; `bounds_proved` gating. |
| **v0.3.0** | `T03` | Zero-Tax C/C++ Native Bridge, Gate-Level DLL Discovery, Cross-DLL ABI & Differential Assimilation | **In progress (Waves 5–10):** `header_import.rs` `void*`/`const void*` (`libzstd 1.5.5` **19/66** incl. `ZSTD_compress`/`ZSTD_decompress`), `crc32c_codec` & `lz4_decode` v2 (`12,622.7 MB/s`, `93.1%` `liblz4`). Remaining gate: boot `PROT_READ` vtables, multi-version DLL isolation, FFI guard pages. |
| **v0.4.0** | `T04` | Whole-Path Silicon Capsules, `:epoch-arena`, Copy-and-Patch Immediates, `AVX-512` & Slang/CUDA `sm_120` | **GPU/JIT/CPU Matrix PASSED (Wave 11):** `109 µs` probe, `libhwloc.so.15`, `:epoch-arena`, Copy-and-Patch RW→RX (**6/6**, zero RWX), TSan 8B Flight Recorder, `AVX-512` (`180.0 ns`), LZ4 v2 (`IPC 2.18`), ARM64 QEMU `0-ULP`, **`Slang`/`SPIR-V` (`1,568 B`)**, **RTX 5090 `cuda-sm120` (`0.0` err, `1536 MB` cap)**. Remaining: `:storage-layout` transcoders. |
| **v0.5.0** | `T05` | IREE Mini-Model Kernels, Evergreen `:lang-epoch` `AutoUpgrade`/`egglog` & Live Capsule Hot-Swap | **In progress (Waves 9–15):** `aion minimodel-compile` (`IREE 3.15.0`, **`402.5 ms` → `9,037 B` VMFB + `blake3`**); `IREE 3.15.0` smoke (`257.2 ms` compile, `27.7 µs` exec, `max_abs_err 0.0`); zero-`unsafe` Rust `AoSoA8↔AoSoA16` migration & `EpochSwapController`; `aion upgrade` CLI & `aion run --trace`. Remaining gate: Epoch 1 corpus compiles cleanly on Epoch 2 via `AutoUpgrade`/`egglog`. |
| **v1.0.0** | `T06` | Production ABI Freeze (`AionAbiV1`), 72h Adversarial Fuzz Audit & Benchmark Publication | **Planned (A/B harness seeded):** 24-trial blind A/B & hard A/B scripts shipped. Gate: 72h fuzz audit & full publication vs C++23, Rust, Blood, and Rattle. |

## Hardware & Container Constraints (WSL2)
- **CUDA Coexistence Cap:** All RTX 5090 (`sm_120`) tests strictly enforce `AION_CUDA_TEST_MEM_CAP_MB=1536`.
- **Vulkan vs. CUDA:** Validate Slang `SPIR-V` statically via `spirv-val` (and optional `llvmpipe` functional checks); run physical GPU throughput/equivalence tests via native `nvcc -ccbin /usr/bin/g++-13 -arch=sm_120`.
- **CPU Profiling:** Use deterministic `llvm-mca -mcpu=znver4` pipeline analysis plus `libhwloc`-pinned wall-clock batch benchmarks.
