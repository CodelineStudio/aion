# AION Benchmarks — v1.0 Preview (Waves 1–19)

**Scope:** Honest empirical snapshot through Wave 19 (`HEAD` `4c91b0a`, **`119/119` tests PASS**, zero warnings).
**Sources:** `docs/ROADMAP.md`, `CHANGELOG.md`, and `tools/benchmarks/*.py` (live Wave 4–19 runs; no extrapolated figures).
**License:** `Apache-2.0 WITH LLVM-exception` | **Status:** Pre-`v1.0.0` preview (`v0.1`, `v0.2`, and `v0.4` GPU/JIT/CPU gates green).

---

## 1. Hardware & Toolchain Environment

| Component | Measured / Pinned Configuration |
| :--- | :--- |
| **Host CPU** | AMD Ryzen Threadripper 7960X (`24c/48t`, 4-CCD Zen 4, `AVX-512`, `32K L1d / 1M L2 / 32M L3` per CCD) |
| **Host GPU** | NVIDIA GeForce RTX 5090 (`sm_120`), strictly capped via `AION_CUDA_TEST_MEM_CAP_MB=1536` (`1536 MB`) |
| **OS / Kernel** | WSL2 Linux `6.6.x` (`6.6.87.2-microsoft-standard-WSL2 x86_64`) |
| **CPU Compilers** | `clang++` C++23 (`23.1.8`, `-std=c++23 -Wall -Wextra -Werror`), `rustc` `2024` (`1.101.0`, `-D unsafe_code -D warnings`), `mold` linker |
| **Verification & Profiling** | `ESBMC 8.9.0`, `ASan`/`UBSan`, `TSan`, `llvm-mca -mcpu=znver4`, `libhwloc.so.15` |
| **GPU & Cross-ISA** | `nvcc -ccbin /usr/bin/g++-13 -arch=sm_120`, `slangc` / `spirv-val`, `qemu-aarch64` (`8.2.2`) |
| **AI & Native Interop** | `llguidance 1.11.0`, `IREE 3.15.0`, `liblz4.so.1.9.4`, `libzstd 1.5.5` |

---

## 2. Empirical Results

### 2.1 Microkernels, Codecs & Runtime Primitives

| Workload / Primitive | Wave | Measured Result | Notes |
| :--- | :--- | :--- | :--- |
| Auto `u32` wrapping sum reduction SIMD | 19 | **`147.5 GB/s`** (**`1,777.1 ns`**, **`bit_exact=true`**) | Associative integer reduction SIMD (`cpp.rs`, `519bc1b`, `#127`) |
| Auto elementwise `u32` SIMD | 18 | **`125.2 GB/s`** (**`bit_exact=true`**) | Single dominating null+bounds check + `#pragma clang loop vectorize(enable)` (`4d87406`) |
| Strict elementwise `f32` auto-SIMD (`saxpy`) | 17 | **`121.8 GB/s`** (**`max_err=0.0`**) | Dominating bounds hoist + `#pragma clang loop vectorize(enable)` (`9dacda7`) |
| Auto Tier-1 `@fp(reassociative)` `f32` dot | 16 | **`20.91×`** (**`3,865.4 → 184.9 ns`**) | `abs_err 7.63e-05`; preserves scalar order on `@fp(strict)` / Tier-2 (`94e0643`) |
| `vec.dot_f32_avx512` (`AVX-512` dot) | 4 | **`180.0 ns`** vs C++23 **`194.4 ns`** | Proved loop-index `AVX-512` codegen |
| `archive_roundtrip_app` (Zstd+CRC32C+C++ IO) | 17 | **`0xde6fdadb` / `0x6c922d1e` / `0xe3069283`** | `ROADMAP.md`, `CHANGELOG.md`, RFC3720 `"123456789"` bit-exact (`f915771`) |
| `file_checksum_app` (multi-file CRC32C) | 16 | **`0xa4bc7b44`**, warm **`2.767 ms`** | `.aim`/`.ain` + inherited C++23 `aion_cpp_io.hpp`, bit-exact vs Python (`6f850fc`) |
| `crc32c_codec.aion` (framed CRC32C) | 5 | **`1M`** diff fuzz runs, **`4/4`** receipts | `ASan`/`UBSan` slice harness |
| `lz4_scalar_clean.aion` — `repetitive_log` (`64 KiB`) | 15 | **`4,876.9 MB/s`** | Honest revert to `std::memmove` + `std::memset(offset==1)` (`3f4b6bb`, `+8.7%..+31.4%` vs branch tree) |
| `lz4_scalar_clean.aion` — `json_text` (`64 KiB`) | 15 | **`2,544.3 MB/s`** | Wave 15 `std::memmove` + `std::memset(offset==1)` |
| `lz4_scalar_clean.aion` — `mixed_telemetry` (`64 KiB`) | 15 | **`2,993.8 MB/s`** | Wave 15 `std::memmove` + `std::memset(offset==1)` |
| `lz4_scalar_clean.aion` — `incompressible` (`64 KiB`) | 15 | **`48,789.9 MB/s`** (**`83.2%`** of `liblz4`) | Bulk copy passthrough (`3f4b6bb`); Wave 14 (`060adb9`): `4,927.6`/`2,709.5`/`3,021.0`/`48,217.1` (`79.1%`) |
| `lz4_decode.aion` v2 — `repetitive_log` (`64 KiB`) | 9 | **`4,005.5 MB/s`** | Hand-written SIMD baseline (`memcpy` `vload`/`vstore`, 8B/4B) |
| `lz4_decode.aion` v2 — `json_text` (`64 KiB`) | 9 | **`2,480.5 MB/s`** | Realistic JSON payload class |
| `lz4_decode.aion` v2 — `mixed_telemetry` (`64 KiB`) | 9 | **`2,511.1 MB/s`** | Realistic mixed telemetry payload class |
| `lz4_decode.aion` v2 — `incompressible` (`64 KiB`) | 9 | **`18,193.2 MB/s`** | Bulk copy passthrough (not general decompression) |
| `lz4_decode.aion` v2 — `big_clen=338` block | 9 | **`12,622.7 MB/s`** (**`93.1%`** of `liblz4`) | Wave 7 16B SIMD baseline: `12,639.9 MB/s` (`92.7%`) |
| `lz4_decode.aion` — `ASan`/`UBSan` fuzz | 9 | **`7,808.8 MB/s`** (**`10.1×`** speedup) | `1M` valid + `100k` garbage diff fuzz vs `liblz4` |
| `lz4_decode.aion` — `llvm-mca` (`znver4`) | 9 | **`IPC 2.18`** | Real 614-line emitted LZ4 function body |
| Boot silicon probe (`aion probe`) | 4 / 8 | **`109 µs`** | `libhwloc.so.15` + sysfs (`24c / 4 CCDs / 32K / 1M / 32M`) |
| Multi-ISA `isa-dylibs` (`avx512`/`avx2`/`scalar`) | 5 | **`55–67 ms`** link | Linked via `mold` |

### 2.2 Verification, Security & Milestone Exit Gates

| Gate / Check | Milestone | Wave | Measured Result | Notes |
| :--- | :--- | :--- | :--- | :--- |
| AST syntax, `fmt` & `B2-obj` bijection | `v0.1` (`T01`) | 12 / 18 | **`10,000 / 10,000`** pass | Post-auto-opt re-verified (`6fd7f8c`); `fmt` idempotence + `validate-b2` + `decode-b2` |
| Dual-compiler C++23 vs Rust `2024` eval | `v0.1` (`T01`) | 12 / 18 | **`7,680 / 7,680`** bit-exact (`0` mismatches) | Post-auto-opt re-verified (`6fd7f8c`); `120` funcs × `64` vectors, strict `-D unsafe_code -D warnings` |
| Seeded negative bug audit (8 categories) | `v0.2` (`T02`) | 12 / 18 | **`223 / 223`** (**`100.0%`**) caught | Post-auto-opt re-verified (`6fd7f8c`); incl. live `ESBMC 8.9.0` overflow catches |
| Diagnostic format & size cap | `v0.2` (`T02`) | 12 / 18 | **`223`** JSON, **`0`** plain-text, **`max 248 B`** | Post-auto-opt re-verified (`6fd7f8c`); satisfies `<= 250 B` cap |
| Atomic 8B Flight Recorder | `v0.4` (`T04`) | 7 | **`TSan` PASS** | `seq_cst` fence on `begin_idx`, safe Rust wrapper |
| Copy-and-Patch RW→RX stencil baker | `v0.4` (`T04`) | 10 | **`6 / 6`** x86-64 thresholds | `mmap`/`mprotect` RW→RX (**zero RWX**) |
| Cross-ISA ARM64 parity (`qemu-aarch64`) | `v0.4` (`T04`) | 9 | **`0-ULP`** bit-exact | Enforced `-ffp-contract=off` |
| `mix.rs` loader hardening | `v0.1` (`T01`) | 5 / 8 | **PASS** | `O_NOFOLLOW`, `deny_unknown_fields`, traversal/symlink rejection |
| Rust elementwise loop slice-hoisting | `v0.1` (`T01`) | 19 | **PASS** (zero-`unsafe` Rust) | `f32 \| u8 \| u32 \| i32` slice-hoisting (`rust_emit.rs`, `3e31d24`, `#128`) |
| Triple-buffered `:ring-dma` staging | `v0.4` (`T04`) | 18 | **PASS** (zero-`unsafe` Rust) | `RingDma` fenced `Free -> DiskDmaFilling -> AccelInFlight -> CpuReady -> Free` (`4eb26ed`) |
| `AoSoA8↔AoSoA16` live hot-swap | `v0.5` (`T05`) | 10 | **PASS** (zero-`unsafe` Rust) | `AoSoAState` migration + `EpochSwapController` |
| Full workspace test suite | Waves 1–19 | 19 | **`119 / 119`** PASS | Zero compiler warnings (`4c91b0a`, incl. auto `u32` reduction SIMD, Rust slice-hoisting, `aion run --route`) |

*Seeded bug categories (`seeded_bug_audit.py`):* `whitespace_bom_crlf`, `duplicate_and_naming`, `ast_depth_and_limits`, `effect_lattice_escapes`, `b2_schema_and_contract_tamper`, `mix_manifest_security`, `loop_safety_caps`, `live_esbmc_overflow`.

### 2.3 AI Ergonomics, GPU, Native Interop & Neuro-Symbolic

| Area | Wave | Measured Result | Notes |
| :--- | :--- | :--- | :--- |
| `aion run --route` Roofline stderr JSON | 19 | **PASS** (deterministic) | Prints Roofline JSON to stderr (`examples/hello_world.aion --trace --route`, `396cf94`, `#129`) |
| `aion route` Roofline CPU/GPU router CLI | 17 | **PASS** (deterministic) | `roofline.rs` AI + residency (`host`/`vram`/`cold`) + saturation fallback (`43ea797`) |
| `aion mcp` live JSON-RPC 2.0 round-trip | 16 / 18 | **`9` tools** PASS | Added `aion_route_module` (`7d99123`); Wave 16 live test: `8` tools (`5b72f4a`) |
| `llguidance 1.11.0` synthetic subword | 16 | **`153` vs `269` tokens**, **`4.119 µs/token`** | `synthetic-json-subword` vocab (see Caveats) |
| `aion schema --llg` generation | 7 | **`1.298 ms`** | Native `anyOf` JSON Schema for `llguidance 1.11.0` |
| `llguidance 1.11.0` live `LLMatcher` | 8 | **`2.442 µs/token`** (`p99 13.841 µs`) | Byte-level `256+EOS` vocab (see Caveats) |
| Compactness: `C1t_cc` vs `B2-obj` | 8 | `C1t_cc` **`2.43×` smaller** | `wave3_simd_gpu.aion` `fmt_clean` (`4/4`) |
| `Slang` / `SPIR-V` (`slangc` → `spirv-val`) | 11 | **`1,568 B`** valid SPIR-V | `examples/wave3_simd_gpu.aion`, static validation |
| RTX 5090 `cuda-sm120` execution | 11 | **`dot_abs_err: 0.0`**, **`clamp_max_err: 0.0`** | Enforced `AION_CUDA_TEST_MEM_CAP_MB=1536` |
| `libzstd 1.5.5` C header import | 10 | **`19 / 66`** symbols | Incl. `ZSTD_compress`, `ZSTD_decompress` (Wave 9: `12/66` + round-trip) |
| `IREE 3.15.0` `aion minimodel-compile` CLI | 15 | **`402.5 ms`** → **`9,037 B`** VMFB | Emits VMFB + `blake3` digest (`llvm-cpu`, `c6be86c`) |
| `IREE 3.15.0` mini-model smoke | 9 | **`257.2 ms`** compile, **`27.7 µs`** exec, **`max_abs_err 0.0`** | Tiny `tensor<4xf32>` `2*x + 1` on `llvm-cpu` (see Caveats) |

---

## 3. Reproduction Commands

Set `AION_BIN=/opt/aion-build/cargo/release/aion` (or `debug/aion`, matching script defaults) and run from repo root:

```bash
# v0.1 Exit Gate: 10,000 ASTs + 7,680 dual-compiler C++23/Rust 2024 evaluations
python3 tools/benchmarks/dual_compiler_proptest.py --aion-bin "$AION_BIN"

# v0.2 Exit Gate: 223 seeded negative bugs (incl. live ESBMC 8.9.0) + JSON diagnostic size cap
python3 tools/benchmarks/seeded_bug_audit.py --aion-bin "$AION_BIN"

# v0.4 Live GPU Matrix: Slang/SPIR-V (spirv-val) + RTX 5090 cuda-sm120 (1536 MB cap)
AION_CUDA_TEST_MEM_CAP_MB=1536 python3 tools/benchmarks/gpu_matrix_check.py --aion-bin "$AION_BIN" --mem-cap-mb 1536

# LZ4 4-class 64 KiB corpus throughput & bit-exact parity vs liblz4
python3 tools/benchmarks/lz4_corpus_bench.py --aion-bin "$AION_BIN" --strict-empty-parity

# Silicon Matrix: llvm-mca (-mcpu=znver4) & ARM64 QEMU 0-ULP parity
python3 tools/benchmarks/silicon_matrix_check.py --aion-bin "$AION_BIN"

# Live aion mcp JSON-RPC 2.0 (8 tools) + synthetic subword llguidance 1.11.0 bench
python3 tools/benchmarks/llguidance_bpe_bench.py --aion-bin "$AION_BIN"

# Real Zstd + AION CRC32C capsule + inherited C++23 IO round-trip check
python3 tools/benchmarks/archive_roundtrip_app_check.py --aion-bin "$AION_BIN"

# Multi-file AION CRC32C capsule + inherited C++23 IO check
python3 tools/benchmarks/file_checksum_app_check.py --aion-bin "$AION_BIN"

# Live llguidance 1.11.0 B2-obj schema compilation & token latency
python3 tools/benchmarks/llguidance_b2_bench.py --aion-bin "$AION_BIN"

# libzstd 1.5.5 header import check & live C17 round-trip
python3 tools/benchmarks/zstd_import_check.py --aion-bin "$AION_BIN" --header /usr/include/zstd.h --lib zstd --semver '^1.5.5'

# IREE 3.15.0 mini-model compile & execute smoke test (tensor<4xf32>)
python3 tools/benchmarks/iree_minimodel_check.py --target-backend llvm-cpu --driver local-task --cpu-target host
```

---

## 4. Honest Gaps & Caveats

- **Realistic LZ4 throughput is NOT `93%` of `liblz4`:** In Wave 15 (`3f4b6bb`), reverting the `fast_copy_bytes` branch tree back to `std::memmove` while keeping `std::memset(offset==1)` delivered **`4,876.9`/`2,544.3`/`2,993.8`/`48,789.9 MB/s`** (**`83.2%`** of `liblz4`, `+8.7%..+31.4%` vs branch tree). However, **`48,789.9 MB/s`** is incompressible copy passthrough, and the earlier **`93.1%`** (`12,622.7 MB/s`) comes solely from the highly compressible synthetic `big_clen=338` block.
- **`llguidance` benchmarks did NOT use a `128k` pretrained BPE vocab:** `llguidance_b2_bench.py` measured **`2.442 µs/token`** (`p99 13.841 µs`) with a `256+EOS` byte tokenizer (`_ByteLevelGTok`), and `llguidance_bpe_bench.py` measured **`153` vs `269` tokens** (**`4.119 µs/token`**) with an explicitly synthetic JSON/B2-obj subword vocab (`synthetic-json-subword`). Real `128k` BPE vocabularies incur larger bitmask/pre-tokenizer costs (see Phase-A `docs/research/01_token_density_and_llguidance.md`).
- **`IREE 3.15.0` tested a tiny synthetic kernel:** `iree_minimodel_check.py` ran a 2-op `tensor<4xf32>` linear scale (`2*x + 1`) on `llvm-cpu`/`local-task` — **not** a production neural network, quantized model, or GPU/Vulkan HAL target.
- **GPU checks are partial under WSL2:** `Slang`/`SPIR-V` (`1,568 B`) is validated statically via `spirv-val` (no native Vulkan hardware throughput claim). RTX 5090 `cuda-sm120` validates numerical equivalence under `AION_CUDA_TEST_MEM_CAP_MB=1536`, not peak multi-GB bandwidth.
- **C header import coverage is incremental:** `libzstd 1.5.5` imports **`19/66`** declarations (`ZSTD_compress`/`ZSTD_decompress` included, up from `12/66` in Wave 9); full API coverage remains open.
- **Remaining gates for `v1.0.0`:**
  - `v0.3.0`: boot `PROT_READ` vtables, multi-version DLL isolation, FFI guard pages.
  - `v0.4.0`: `:storage-layout` SIMD transcoders.
  - `v0.5.0`: Epoch 1 corpus compiling cleanly on Epoch 2 via `AutoUpgrade` / `egglog`.
  - `v1.0.0`: `AionAbiV1` freeze, **72h adversarial fuzz audit**, and **head-to-head benchmarks against Blood and Rattle** (plus full C++23/Rust comparison suites).
