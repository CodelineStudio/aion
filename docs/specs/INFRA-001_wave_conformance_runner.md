# INFRA-001: Container Conformance Wave Runner

**Status:** `spec:green` | **Milestone:** `v0.1.0` (scales through `v1.0.0`) | **SemVer:** `minor`
**Governs:** `crates/aion-verify`, `crates/aion-codegen-cpu`, `crates/aion-codegen-accel`, `crates/aion-runtime`, CI/Wave orchestration
**Enforces:** Master Contracts `1, 3, 5, 6, 7, 8, 9, 10, 11`

---

## 1. Purpose, Scope & Non-Goals

`INFRA-001` specifies the deterministic, resource-bounded **Container Conformance Wave Runner** (`aion-wave`) used across Macro-Phase B implementation waves and milestone exit gates. It replaces ad-hoc shell invocations with a single sandboxed orchestrator covering:

1. Isolated DAG wave scheduling with cached `mold` incremental re-links (`<150ms`).
2. OS-enforced `prlimit` sandboxing for `ESBMC`, `libFuzzer`, compilers, and `ffi.external` harnesses.
3. Cross-ISA verification (`AVX-512`/`AVX2` via `llvm-mca -mcpu=znver4`, `ARM64 NEON` via `qemu-aarch64`).
4. WSL2 GPU coexistence (`AION_CUDA_TEST_MEM_CAP_MB=1536`, `nvcc -arch=sm_120`, `spirv-val`).
5. Dual-compiler `proptest` AST equivalence (`>=10,000` cases across `clang++ 23` and `rustc`).
6. Contract 11 startup-gate dynamic library discovery and cross-DLL/cross-CRT ABI conformance tests.

**Non-Goals:** Replacing `cargo`/`cmake` build graphs, benchmarking external languages for `v1.0` (`T06`), or defining AST/ABI wire formats (`RFC-001`, `RFC-008`).

---

## 2. Verified Container Toolchain Baseline

All runner lanes bind strictly to the container paths and versions verified on the host (`48` vCPUs, `188 GiB` host RAM, WSL2):

| Tool | Canonical Path | Verified Version | Primary Wave Lane |
| :--- | :--- | :--- | :--- |
| `prlimit` | `/usr/bin/prlimit` | util-linux (system) | Hard OS resource caps (all lanes) |
| `mold` | `/usr/local/bin/mold` | `3.0.0` | Fast `.aim` incremental link (`<150ms`) |
| `clang++` | `/usr/local/bin/clang++` | `23.1.8` | C++23 emitter, `ASan`/`UBSan`, `libFuzzer` |
| `g++-13` | `/usr/bin/g++-13` | `13.3.0` | `nvcc -ccbin` host compiler, secondary C++ |
| `rustc` | `/usr/local/cargo/bin/rustc` | `1.101.0` | Dual-compiler parity, shadow borrow check |
| `aarch64-linux-gnu-g++` | `/usr/bin/aarch64-linux-gnu-g++` | system cross | ARM64/NEON object & harness cross-build |
| `qemu-aarch64` | `/usr/bin/qemu-aarch64` | `8.2.2` | User-mode ARM64 NEON differential execution |
| `llvm-mca` | `/usr/local/bin/llvm-mca` | LLVM `23.1.8` | Deterministic `-mcpu=znver4` pipeline analysis |
| `slangc` | `/opt/slang/bin/slangc` | bundled | Slang shader compilation to `SPIR-V`/`CUDA` |
| `spirv-val` | `/opt/vulkan-sdk/1.4.370.0/x86_64/bin/spirv-val` | `SPIRV-Tools v2026.5` | Static `SPIR-V` module validation |
| `nvcc` | `/usr/local/cuda/bin/nvcc` | CUDA `13.0.88` | RTX 5090 `sm_120` physical GPU execution |
| `esbmc` | `/usr/local/bin/esbmc` | `8.9.0` | Tier-1 compositional SMT proof lane |

Missing tools MUST fail-closed (`EXIT_TOOLCHAIN_MISSING = 20`) unless a lane is explicitly excluded by wave tier flags.

---

## 3. Wave Execution Model & Workspace Isolation

### 3.1 Directory Layout & Worktree Hygiene
- Task source trees reside exclusively in isolated ext4 worktrees: `/opt/aion-worktrees/task_<id>` (mounted read-only during verification lanes).
- Merged wave build artifacts, object caches, and receipts reside in `/opt/aion-build/wave_<wave_id>/`:
  - `obj/` — content-addressed object cache keyed by `BLAKE3(source_hash || compiler_version || flags_hash)`.
  - `bin/` — linked test executables, capsule `.so` artifacts, and `proptest` drivers.
  - `receipts/` — immutable JSONL verification/conformance receipts (`BLAKE3`-signed).
  - `tmp/` — per-job scratch directory wiped after each lane exits (`TMPDIR` overridden).
- **Concurrency & Locks:** Wave runner defaults to `min(nproc, 16)` CPU-bound slots (`--jobs N`), `1` global GPU lock (`/opt/aion-build/.gpu_sm120.lock`), and `1` `mold` link queue per `.aim` target to prevent thrashing and GPU OOM.

### 3.2 Deterministic Environment Scrub
Every child process starts with `env -i` preserving only allowlisted keys:
`PATH`, `CARGO_HOME=/usr/local/cargo`, `RUSTUP_HOME=/usr/local/rustup`, `HOME` (pointed to scratch dir), `TMPDIR`, `TZ=UTC`, `LC_ALL=C.UTF-8`, `SOURCE_DATE_EPOCH=1704067200`, `AION_CUDA_TEST_MEM_CAP_MB=1536`, `AION_WAVE_SEED` (uint64), and lane-specific sanitizer options (`ASAN_OPTIONS`, `UBSAN_OPTIONS`). No ambient credentials, proxies, or host paths leak into test sandboxes.

### 3.3 DAG Wave Phases
A wave executes strictly ordered stages; a failure in stage `k` halts dependent nodes in stage `k+1` while allowing independent DAG branches to finish:

| Stage | Name | Parallelism | Gate Condition |
| :---: | :--- | :--- | :--- |
| `0` | Pre-Flight & Bounds | Serial (`<=500ms`) | Toolchain versions, AST bounds (Contract 10), `BLAKE3` hashes (Contract 1), GPU cap env |
| `1` | Static & Shadow | Parallel (`N` slots) | Shadow `rustc --emit=metadata`, `ESBMC` Tier-1, `spirv-val`, `llvm-mca -mcpu=znver4` |
| `2` | Build & Fast Link | Parallel + `mold` | `clang++ 23`, `rustc`, `aarch64-linux-gnu-g++`, `nvcc -arch=sm_120`, cached `.aim` re-link |
| `3` | Conformance & Fuzz | Bounded (`N` / `1` GPU) | `proptest` dual-compiler, `libFuzzer` Tier-2, `qemu-aarch64`, RTX 5090 `sm_120`, Contract 11 DLL gate |
| `4` | Receipt & Cleanup | Serial | Aggregate JSONL receipt, `<=250`-token diagnostics, wipe scratch `tmp/` |

---

## 4. `prlimit` Sandbox Profiles & Resource Envelopes

Every subprocess runs inside its own process group (`setsid`) wrapped by `/usr/bin/prlimit` with hard (`soft=hard`) limits and an external wall-clock watchdog sending `SIGTERM` followed by `SIGKILL` after `50ms` grace.

| Lane Profile | `--as` (Addr Space) | `--cpu` | Wall-Clock Cap | `--nofile` | `--core` | `--fsize` | Notes |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| `esbmc_node` | `8589934592` (`8 GiB`) | `1s` | `300ms` symex+solve (Contract 6) | `128` | `0` | `64 MiB` | Two-stage (`--output-goto` cached outside cap; `--unwind 33` allowed for small constant loops); timeout demotes to Tier-2 |
| `shadow_rustc` | `4294967296` (`4 GiB`) | `2s` | `1500ms` (med `~50ms`) | `256` | `0` | `64 MiB` | `rustc --emit=metadata --edition=2024` |
| `fuzz_tier2` | `unlimited`† | `1s` | `250ms` | `64` | `0` | `32 MiB` | `>=100k` runs vs `:scalar-oracle`; zero `[[assume]]`; `ASan` RSS cap `4 GiB` |
| `compile_link` | `8589934592` (`8 GiB`) | `30s` | `60s` (`mold <150ms`) | `1024` | `0` | `512 MiB` | Shared `/opt/aion-build/obj` cache |
| `proptest_dual` | `4294967296` (`4 GiB`) | `60s` | `120s` | `256` | `0` | `128 MiB` | `>=10,000` ASTs; sharded across `N` workers |
| `qemu_neon` | `2147483648` (`2 GiB`) | `10s` | `15s` | `128` | `0` | `32 MiB` | User-mode `qemu-aarch64` differential run |
| `cuda_sm120` | Host `16 GiB` VA* | `30s` | `60s` | `256` | `0` | `128 MiB` | *VRAM strictly capped at `1536 MiB` via runtime guard |
| `ffi_quarantine` | `unlimited`† | `5s` | `10s` | `64` | `0` | `16 MiB` | Guard-page arena canaries + `ASan`/`UBSan`; `ASan` RSS cap `2 GiB` |

*Notes:* CUDA UVM/host driver mappings require a higher virtual address limit (`--as`), so RTX 5090 memory safety is enforced in-process by the CUDA cap allocator (Section 6.1), not by `--as`. `--core=0` prevents multi-gigabyte core dumps from exhausting `/opt`.

†*ASan lanes (`fuzz_tier2`, `ffi_quarantine`):* On Linux x86_64, `ASan` reserves ~16–20 TiB of virtual shadow memory, so a `2–4 GiB` `--as` (`RLIMIT_AS`) cap fails immediately at process startup. These lanes omit the `2–4 GiB` `--as` cap and enforce physical memory bounds via cgroup `memory.max`, the runner's RSS watchdog (`4 GiB` for `fuzz_tier2`, `2 GiB` for `ffi_quarantine`), and `RLIMIT_DATA`/`ASAN_OPTIONS` (`hard_rss_limit_mb=4096` / `hard_rss_limit_mb=2048`).

**Canonical `prlimit` two-stage `ESBMC` invocation template:**
```bash
# Stage 1: Frontend parse/typecheck -> GOTO binary (cached outside 300 ms cap)
/usr/local/bin/esbmc --output-goto <capsule.goto> <capsule.c>
# Stage 2: Symex + solve within 300 ms cap (--unwind 33 allowed for small constant loops)
prlimit --as=8589934592 --cpu=1 --nofile=128 --core=0 --fsize=67108864 -- \
  timeout -k 0.05s 0.30s /usr/local/bin/esbmc --binary <capsule.goto> \
  --bitwuzla --floatbv --overflow-check --unsigned-overflow-check [--unwind 33]
```

---

## 5. Fast `mold` Linking & Cross-Architecture CPU Lanes

### 5.1 Cached `.aim` Incremental Re-Link (`<150ms` Gate)
- All C++23 and Rust capsule/harness links pass `-fuse-ld=/usr/local/bin/mold` (or `-C link-arg=-fuse-ld=/usr/local/bin/mold` for `rustc`).
- Split-build discipline: unchanged `.ain`/`.aic` nodes hit `/opt/aion-build/obj/` by content hash; only modified translation units recompile and re-link via `mold 3.0.0`.
- Reproducible links use `--build-id=none` (or fixed salt), `--sort-common`, and deterministic object ordering sorted by canonical node ID.
- The runner records `link_ms` on every `.aim` rebuild; exceeding `150ms` on a single-node cached edit flags a `PERF_LINK_BUDGET_EXCEEDED` warning (hard fail on `v0.1.0` exit gate).
- Internal SIMD capsule symbols are checked via `llvm-nm`/`objdump` to verify `sysv_abi` (Linux) preservation and absence of stray `VZEROUPPER` between AION-to-AION capsule calls (Contract 7).

### 5.2 Zen 4 `AVX-512` Microarchitectural Gate (`llvm-mca`)
- Compiles hot capsule kernels with `-O3 -march=znver4 -mno-fma` (`:fp :strict`) or `-O3 -march=znver4 -mfma` (Tier-1 proved `:fp :reassociative`).
- Pipes extracted kernel assembly through `/usr/local/bin/llvm-mca -mcpu=znver4 -iterations=100 -timeline=false`.
- Checks regression invariants stored in the wave manifest: `IPC`, `Block RThroughput`, `uOps/Cycle`, and zero unexpected spill instructions (`mov`/`vmovaps` stack reload loops).
- Optional wall-clock micro-benchmarks run pinned to a single CCD via `taskset`/`libhwloc` when `--with-bench` is set.

### 5.3 ARM64 `NEON` Cross-Compile & `qemu-aarch64` Gate
- Cross-compiles the `:scalar-oracle` + `NEON` variant harness using:
  `/usr/bin/aarch64-linux-gnu-g++ -std=c++23 -O2 -march=armv8-a+simd -static-libgcc -static-libstdc++ ...`
- Executes under `prlimit` (`qemu_neon` profile):
  `/usr/bin/qemu-aarch64 -L /usr/aarch64-linux-gnu <bin> --oracle-diff --seed=<seed>`
- Requires bit-exact equivalence under `:fp :strict` (including `NaN` payloads normalized per canonical policy, `-0.0`, and subnormals) or declared ULP bound for proved `:fp :reassociative` nodes.

---

## 6. Heterogeneous GPU & Shader Conformance Gates (WSL2)

### 6.1 RTX 5090 `1536 MiB` VRAM Coexistence Cap (Contract 8)
To protect shared WSL2 host VRAM during concurrent runs, every CUDA lane enforces a three-layer cap around `AION_CUDA_TEST_MEM_CAP_MB=1536`:
1. **Pre-Flight Check:** Runner refuses to launch `cuda_sm120` unless `AION_CUDA_TEST_MEM_CAP_MB` is set and `<= 1536`.
2. **In-Process Cap Allocator:** Test harness links a tiny wrapper over `cudaMalloc`/`cudaMallocManaged` tracking live bytes; any allocation pushing `live_bytes > 1536 * 1048576` aborts immediately with `EXIT_CUDA_MEM_CAP = 32` without touching driver memory.
3. **Exclusive Serialization:** Only one process may hold `/opt/aion-build/.gpu_sm120.lock` at a time. `cudaMemGetInfo` is logged before and after execution; a leak `> 1 MiB` fails the test (`EXIT_CUDA_LEAK = 33`).

### 6.2 `nvcc` Physical `sm_120` Lane
- Mandatory invocation flags:
  `/usr/local/cuda/bin/nvcc -ccbin /usr/bin/g++-13 -arch=sm_120 -std=c++20 -O3 --fmad=false` (for `:fp :strict` oracle parity) and `--fmad=true` only for Tier-1 proved `:fp :reassociative` kernels.
- Compares GPU outputs against the host `:scalar-oracle` across edge vectors (`0`, `1`, `warp-1`, `warp`, `warp+1`, large unaligned `N`, `-0.0`, subnormals, `Inf`, `NaN`).

### 6.3 Slang -> `SPIR-V` Static Validation Lane
- Compiles `.slang` capsule sources via `/opt/slang/bin/slangc -target spirv -profile spirv_1_5 -o <out.spv>`.
- Validates statically with `/opt/vulkan-sdk/1.4.370.0/x86_64/bin/spirv-val --target-env spv1.5 <out.spv>`.
- Physical Vulkan execution is intentionally **not** required on WSL2; functional checks may optionally use `llvmpipe` when `--with-llvmpipe` is passed.

---

## 7. Dual-Compiler `proptest` Conformance Gate (`v0.1.0` Exit Gate)

The `proptest_dual` lane proves semantic determinism across both projected host languages from identical canonical `.ain`/CBOR ASTs:

1. **Corpus Generation:** Generates `>= 10,000` well-typed, bounds-checked ASTs (`--cases 10000`, default deterministic `--seed` from wave manifest) covering all 18 core primitives (Contract 2), `u8..u64`/`i8..i64`/`f32`/`f64`/`bool`, `Batch<Struct, N>` `AoSoA` layouts, branches, loops, and explicit `:effects`.
2. **AST Hard Bounds Pre-Check (Contract 10):** Rejects any generated case exceeding nesting depth `64`, token budget `2048`, or loop unroll `16` before emitting.
3. **Dual Emission & Compilation:**
   - Emitter A -> `#line`-annotated C++23 compiled with `clang++ 23.1.8 -std=c++23 -O2 -ffp-contract=off -frounding-math -Werror`.
   - Emitter B -> `#line`-annotated Rust compiled with `rustc 1.101.0 --edition=2024 -C opt-level=2 -D warnings`.
   - Both link with `mold 3.0.0` into harness binaries exposing identical `extern "C"` entry points.
4. **Equivalence Oracle:** Runs identical fuzz-sampled input vectors against both binaries under `prlimit` (`proptest_dual`). Asserts bit-exact equality of return value bits (`memcmp` on integer/IEEE-754 bit patterns, including `-0.0` sign bit and canonicalized quiet `NaN`), mutated output slices, and trapped/status codes.
5. **Shrinking & Diagnostics:** Any mismatch triggers deterministic `proptest` shrinking to the minimal AST + minimal input vector, emitted as a `<= 250`-token JSON diagnostic (Section 10) and persisted under `receipts/repro_<blake3>.ain`.

---

## 8. Contract 11 Dynamic Library Gate & Cross-DLL ABI Harness

Every wave touching `aion-runtime` or `ffi.external` nodes runs the `dll_gate_conformance` suite verifying all five clauses of **Contract 11**:

| Check ID | Assertion | Pass Criterion |
| :--- | :--- | :--- |
| `ABI-01` | Startup Gate Discovery | `.aim` `:extern-libs` ordered tier fallback resolves optimal ISA + vendor lib in `<= 2ms` (cached signature check) |
| `ABI-02` | Secure Isolation | POSIX loads use `RTLD_LOCAL \| RTLD_NOW` (and optional `dlmopen` namespace check on glibc); Windows manifests assert `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR \| LOAD_LIBRARY_SEARCH_SYSTEM32` flags statically |
| `ABI-03` | Multi-Version Coexistence | Two `.so` builds sharing symbol names (`libvendor_v1.so`, `libvendor_v2.so`) load concurrently into distinct `PROT_READ`-locked `ExternVTable`s keyed by `(lib_id, semver_range, abi_fingerprint_blake3)` with zero cross-call collision |
| `ABI-04` | `AionAbiV1` Handshake | `aion_capsule_handshake_v1(const AionHostCaps*, AionCapsuleDescriptor*)` rejects mismatched `contract_hash`, `lang_epoch`, or ISA mask cleanly |
| `ABI-05` | Cross-CRT / Heap Safety | Caller-owned buffers and `AionDropFn(ctx, ptr, size, align)` execute cleanly across separate allocator instances; `mprotect(PROT_READ)` verified on vtables; **Epoch Quiescent Counter** blocks `dlclose` until in-flight count hits `0` |
| `ABI-06` | Boundary Hygiene | C++ exceptions thrown in a mock third-party `.so` are trapped by `noexcept`/`catch(...)` -> `AionStatus`; `MXCSR` denormal flags restored across the trampoline; guard-page arena canaries + `ASan`/`UBSan` detect 1-byte OOB |

*Note:* Native Windows `FreeLibrary` / `ucrtbase` MT-vs-MD matrix runs are outside this Linux container and deferred to a spawned child card (`INFRA-002`).

---

## 9. Security, Quarantine & Proof-Gate Enforcement (Contracts 6 & 10)

- **No Tier-2 `[[assume]]` Leaks:** Static AST/IR scan (`rg` / token check on emitted C++23) fails the wave (`EXIT_UNPROVED_ASSUME = 41`) if any Tier-2 (`:fuzz-sanitized`) node emits `[[assume`, `__builtin_assume`, or `__restrict` without a valid Tier-1 `ESBMC` receipt matching `BLAKE3-256(0xB1 || contract_hash || body_hash || u32_le(fp_reassoc_max_ulp) || verifier_version)`.
- **Anti-Spec-Tampering Verification:** Stage `0` recomputes `contract_hash` and `oracle_hash` over canonical CBOR; any unapproved diff against the wave baseline aborts with `EXIT_SPEC_TAMPER = 42`.
- **FFI Quarantine:** Nodes declaring `:effects [ffi.external]` execute under `ffi_quarantine` with `PROT_NONE` guard pages bracketing arena slabs and `ASAN_OPTIONS=detect_leaks=1:halt_on_error=1:quarantine_size_mb=64:hard_rss_limit_mb=2048`.
- **Network & FS Isolation:** Test lanes inherit no network credentials and cannot write outside `/opt/aion-build/wave_<wave_id>/`.

---

## 10. Normalized Diagnostics, Wave Receipt & Exit Codes

### 10.1 `<= 250`-Token JSON Diagnostic Schema (Contract 9)
All compiler, `ESBMC`, `libFuzzer`, `proptest`, `spirv-val`, `llvm-mca`, and `dll_gate` failures normalize to a single JSON line (`<= 250` BPE tokens; raw C++ template error walls are truncated/summarized into structured fields):
```json
{
  "error_code": "DUAL_COMPILER_MISMATCH",
  "node_id": "fn.vec_dot_f32#a91f",
  "violated_clause_idx": 2,
  "lane": "proptest_dual",
  "minimal_counterexample_inputs": {"a": "-0.0", "b": "0.0", "cpp_bits": "0x80000000", "rs_bits": "0x00000000"},
  "suggested_ast_repair_op": "enforce_fp_strict_neg_zero_preserve"
}
```

### 10.2 Wave Receipt Format (`receipts/wave_<id>.jsonl`)
Each completed lane appends one sorted-key JSONL record containing: `wave_id`, `lane`, `node_id`, `contract_hash`, `body_hash`, `tool_version`, `prlimit_profile`, `seed`, `wall_ms`, `peak_rss_kb`, `cuda_peak_mb`, `status` (`pass|fail|demoted_tier2|skipped`), and optional `diagnostic`.

### 10.3 Runner Exit Codes

| Code | Name | Meaning |
| :---: | :--- | :--- |
| `0` | `EXIT_OK` | All required wave lanes passed |
| `10` | `EXIT_LANE_FAILED` | Functional, oracle, or `proptest` failure |
| `11` | `EXIT_RESOURCE_LIMIT` | Killed by `prlimit` (`--as`/`--cpu`/`--data`), RSS watchdog, cgroup `memory.max`, or wall-clock watchdog |
| `20` | `EXIT_TOOLCHAIN_MISSING` | Required pinned compiler/verifier absent |
| `32` | `EXIT_CUDA_MEM_CAP` | Attempted VRAM allocation `> AION_CUDA_TEST_MEM_CAP_MB` (`1536 MiB`) |
| `33` | `EXIT_CUDA_LEAK` | Post-test GPU memory delta `> 1 MiB` |
| `41` | `EXIT_UNPROVED_ASSUME` | Tier-2 node emitted forbidden `[[assume]]`/`__restrict` |
| `42` | `EXIT_SPEC_TAMPER` | `contract_hash` or `oracle_hash` mutated without Architect role |
| `43` | `EXIT_ABI_CONTRACT_FAIL` | Contract 11 dynamic library / cross-DLL invariant violated |

---

## 11. CLI Invocation Contract

```bash
aion-wave run \
  --wave-id <id> \
  --manifest /opt/aion-build/wave_<id>/manifest.json \
  --worktree /opt/aion-worktrees/task_<id> \
  --build-dir /opt/aion-build/wave_<id> \
  --jobs 16 \
  --seed 0xA10N0018 \
  --lanes preflight,shadow_rustc,esbmc,mold_link,llvm_mca,qemu_neon,spirv_val,cuda_sm120,proptest_dual,dll_gate
```

- `--fail-fast` aborts remaining independent DAG branches on the first hard failure.
- `--with-bench` enables `libhwloc`-pinned wall-clock timings (excluded from deterministic CI pass/fail gates).
- `--recheck-receipt <path>` skips any node whose cached Tier-1 receipt key `BLAKE3-256(0xB1 || contract_hash || body_hash || u32_le(fp_reassoc_max_ulp) || verifier_version)` is already `pass` (matching `tool_version`).

---

## 12. Open Questions & Spawned Child Specs

- **`INFRA-002` (Windows Cross-DLL & MSVC CRT Matrix Runner):** Automated `ucrtbase` `/MT` vs `/MD` vs Debug/Release, `LOAD_LIBRARY_SEARCH_*`, and Authenticode verification runner on Windows CI agents (cannot run natively in this Linux container).
- **`INFRA-003` (`v1.0` 72h Adversarial Fuzz & Head-to-Head Benchmark Harness):** Multi-day persistent corpus scheduler, crash deduplication, and reproducible comparison harness vs C++23, Rust, Blood, and Rattle (`T06`).
