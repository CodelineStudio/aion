# T08 Empirical Study: ESBMC Compositional Contract Latency vs. Blood `verify` & Rattle `AnTT` on Systems Kernels

**Status:** Phase-A Empirical Study (`pipeline:research`, `semver:minor`, `milestone:v0.2`)
**Target Contracts:** Contract 3 (float determinism `:fp :strict`), Contract 4 (`:ring-dma` / `:slab-generational`), Contract 6 (Tier-1 `ESBMC` `prlimit` `8 GiB` / `300 ms` + Tier-2 `>=100k` oracle fuzz `<=250 ms`), Contract 11 (`AionAbiV1` cross-DLL handshake)
**Decision Summary:** Pin **`bitwuzla` (0.9.0)** as the mandatory default ESBMC 8.9.0 backend (`6.6x–289x` faster than Boolector/Z3 on `--floatbv` and nonlinear bit-vectors), enforce **synthesized backing-object harnesses** for pointer/ABI nodes, mandate **compositional contract replacement** (`--replace-call-with-contract`, collapsing `>15,000 ms` timeouts to `1–5 ms`), and separate ESBMC's **`~403–541 ms` cold Clang/GOTO frontend cost** from the **`300 ms` BMC+solver budget** via persistent/batched `.goto` workers in `aion-verify`.

---

## 1. Research Questions & Pass/Fail Thresholds

1. **RQ1 — Cold Frontend vs. Solver Cost (Contract 6):** On small systems kernels (`15–40` LoC), how much of ESBMC 8.9.0's wall-clock latency is Clang/GOTO frontend parsing versus symbolic execution (`symex`) and SMT solving under `prlimit --as=8589934592` (`8 GiB`)?
2. **RQ2 — Solver Selection Across Systems & FP Domains (Contract 3 / 6):** Among `bitwuzla`, `boolector`, `z3`, and `cvc5`, which solver minimizes `p50`/tail latency across bit-twiddling DMA indices, generational slab checks, IEEE-754 `--floatbv` FMA/transcoders, `AionAbiV1` handshakes, and nonlinear loops?
3. **RQ3 — Compositional Scaling vs. Monolithic Checking (Contract 6):** On multi-stage pipelines containing nonlinear bit-mixing leaves, how much speedup does `--replace-call-with-contract` deliver over monolithic inlining, and how do Tier-1 timeouts compose with Tier-2?
4. **RQ4 — Tier-2 Fallback Latency (Contract 6):** When a leaf exceeds ESBMC's `300 ms` budget, can an `ASan`/`UBSan` oracle harness execute `>=100,000` randomized runs within the `<=250 ms` fallback window?
5. **RQ5 — Architectural Positioning vs. Blood `verify` & Rattle `AnTT`:** How do AION's measured two-tier ESBMC + oracle-fuzz properties compare structurally against built-in `verify` (`anomalyco/blood`) and `AnTT` dependent types (`anthropics/rattle`)?

---

## 2. Testbed, Methodology & Honest Scope

- **Host CPU / OS:** AMD Ryzen Threadripper 7960X (24C/48T), WSL2 Linux `6.6.87.2-microsoft-standard-WSL2 x86_64`.
- **Toolchain Versions:** `ESBMC version 8.9.0` (`bitwuzla 0.9.0` default, `boolector`, `z3`, `cvc5` via `--list-solvers`), `Ubuntu clang version 23.1.8`, `/usr/bin/prlimit`, `/opt/aion-venv/bin/python3`.
- **Hardware Policy Context:** All proofs ran on CPU under hard OS `prlimit --as=8589934592` (`8 GiB` virtual address space, matching Contract 6). Downstream silicon verification on this host enforces `AION_CUDA_TEST_MEM_CAP_MB=1536`, `nvcc -ccbin /usr/bin/g++-13 -arch=sm_120`, `spirv-val`, and `llvm-mca -mcpu=znver4`.
- **External Toolchain Note:** Neither Blood (`anomalyco/blood`) nor Rattle (`anthropics/rattle`) is installed in this offline container. Section 6 therefore contrasts **directly measured** ESBMC 8.9.0 + Clang ASan/UBSan numbers against **architectural** properties of Blood `verify` and Rattle `AnTT` without fabricating external timings.
- **Harnesses:** Executed in `/tmp/aion_t08_bench/` (outside repo, per Phase-A rules) via `run_full.py`, `run_symbolic.py`, and `run_ptr_and_t2.py`.
- **8-Kernel Corpus:**
  - `k0`: Minimal integer `add_pos` (with and without `<stdint.h>`/`<stdbool.h>`) isolating frontend startup overhead.
  - `k1`: `ring_dma_next_slot` (`:ring-dma` power-of-two index wrap, no overflow, non-full invariant — Contract 4).
  - `k2`: `slab_validate_handle` (`:slab-generational` bounds + generation match — Contract 4).
  - `k3`: `fma_clamp_strict` (IEEE-754 `--floatbv` finite non-NaN FMA-clamp — Contract 3).
  - `k4`: `unpack_i16_norm` (`int16_t`→`float` `--floatbv` disk transcoder finiteness — Contract 8).
  - `k5`: `aion_abi_check` (Contract 11 `AionAbiV1` handshake: `lang_epoch`, `isa_mask`, caller-owned `(buf_cap, req_len, out_len)` bounds; 32-byte `AionHostCaps` has no `struct_size` field per `SPEC-001`/`RFC-008`/`RFC-003`).
  - `k6`: `pipeline_top` (3-stage linear/bitwise pipeline: `step_add_bound` → `step_scale_clamp` → `step_align_down`).
  - `k7`: `hard_hash_fold` (32-iteration nonlinear xorshift + multiply loop, `--unwind 33`).
  - `k8`: `deep_pipeline` (`mix_stage_a` → `mix_stage_b` → `mix_stage_c`, 6-round nonlinear mix + modulo leaves for compositional vs. monolithic stress testing).

---

## 3. RQ1 — Cold Frontend Overhead & Contract Harness Semantics

### 3.1 Minimal Frontend Floor (`bitwuzla`, `5` reps, `prlimit 8 GiB`)

| Benchmark | `GOTO` Create (`ms`) | `Symex + BMC` (`ms`) | Wall-Clock Med (`ms`) | Range (`min–max ms`) | Result |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `k0_minimal_no_hdr.c` (no `#include`) | `426.0` | `1.0` | **`471.5`** | `463.6–487.3` | `VERIFIED` |
| `k0_with_stdint.c` (`<stdint.h>`, `<stdbool.h>`) | `445.0` | `0.0` | **`492.9`** | `472.5–531.6` | `VERIFIED` |

**Critical Discovery #1 (Frontend Floor > `300 ms`):** Even with zero `#include` headers, a cold `esbmc` CLI invocation spends **`403–542 ms`** inside Clang/ESBMC GOTO construction (`esbmclibc` preamble + parser). Invoking `esbmc` cold once per `.ain` node **mechanically violates** Contract 6's `300 ms` wall-clock cap before the solver receives a single clause.

### 3.2 Two ESBMC 8.9.0 Pitfalls Observed During Benchmarking

1. **Concrete `main()` Constant Folding:** Calling `--enforce-contract fn` without `--function fn` runs `main()` as entry point; if `main()` passes concrete literals, symex folds the entire contract away (`vcc=1/0`, `bmc=0 ms`, false sense of speed). Always pass **`--function <harness>`** (or symbolic `nondet_*()` inputs).
2. **Unconstrained Pointer Parameters:** Bare `--function fn` on pointer-taking kernels (`k1`, `k2`, `k5`) generated spurious `FAILED` pointer-dereference VCCs (`99/54`, `16/13`, `94/64`) because ESBMC models raw pointer arguments without backing objects. Synthesizing a tiny non-aliasing backing-object harness resolved all three immediately:

| Pointer Kernel (Backing-Object Harness, `bitwuzla`) | `GOTO` (`ms`) | `BMC` (`ms`) | `Solve` (`ms`) | Wall (`ms`) | VCCs (`gen/rem`) | Status |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `k1_harness.c` (`ring_dma_next_slot`) | `541.0` | `4.0` | **`2.0`** | `607.5` | `19/1` | **`VERIFIED`** |
| `k2_harness.c` (`slab_validate_handle`, `cap<=16`) | `408.0` | `5.0` | **`3.0`** | `457.7` | `9/6` | **`VERIFIED`** |
| `k5_harness.c` (`aion_abi_check`, Contract 11) | `403.0` | `3.0` | **`1.0`** | `450.8` | `22/1` | **`VERIFIED`** |

---

## 4. RQ2 — True Symbolic Solver Matrix (`prlimit 8 GiB`, `15 s` Timeout)

All rows below execute real symbolic VCCs (`--function fn --enforce-contract fn`, median of `3` runs; `k7` `1` run; `solve` = solver decision procedure time, `bmc` = symex + encoding + solve).

| Kernel (Mode) | `bitwuzla` (solve / bmc / status) | `boolector` (solve / bmc / status) | `z3` (solve / bmc / status) | `cvc5` (solve / bmc / status) |
| :--- | :---: | :---: | :---: | :---: |
| `k3_fma_clamp_strict` (`--floatbv`, `1/1` VCC) | **`60.0` / `62.0 ms` (`OK`)** | `398.0` / `402.0 ms` (`OK`) | `2232.0` / `2242.0 ms` (`OK`) | `139.0` / `141.0 ms` (`OK`) |
| `k4_unpack_i16_norm` (`--floatbv`, `1/1` VCC) | **`4.0` / `5.0 ms` (`OK`)** | `158.0` / `160.0 ms` (`OK`) | `1156.0` / `1166.0 ms` (`OK`) | `26.0` / `29.0 ms` (`OK`) |
| `k6_pipeline_top` (linear/bit, `1/1` VCC) | `7.0` / `8.0 ms` (`OK`) | **`5.0` / `6.0 ms` (`OK`)** | `6.0` / `16.0 ms` (`OK`) | `26.0` / `30.0 ms` (`OK`) |
| `k7_hard_hash_fold` (`--unwind 33`, `2/2` VCC) | **`226.0` / `229.0 ms` (`OK`)** | `TIMEOUT` (`>15 s`) | `TIMEOUT` (`>15 s`) | `316.0` / `321.0 ms` (`OK`) |

**Key Solver Findings:**
- **`bitwuzla 0.9.0` wins decisively on real systems workloads:**
  - On IEEE-754 `--floatbv` FMA (`k3`): `6.6x` faster than `boolector`, **`37.2x` faster than `z3`**, `2.3x` faster than `cvc5`.
  - On `--floatbv` disk transcoding (`k4`): `39.5x` faster than `boolector`, **`289.0x` faster than `z3`**, `6.5x` faster than `cvc5`.
  - On 32-round nonlinear hashing (`k7`): **`bitwuzla` finishes inside `300 ms` (`226 ms` solve / `229 ms` BMC)**; `cvc5` barely misses (`321 ms`); both `boolector` and `z3` time out past `15,000 ms`.
- Every linear/bitwise/pointer/ABI/FP kernel solves in **`1–62 ms`** under `bitwuzla` — comfortably inside the `300 ms` solver budget once frontend overhead is amortized.

---

## 5. RQ3 & RQ4 — Compositional Scaling & Tier-2 Fallback

### 5.1 Monolithic vs. Compositional Verification on `k8_deep_comp.c` (`timeout = 15 s`)

`deep_pipeline` chains two 6-round nonlinear mix+modulo stages (`mix_stage_a`, `mix_stage_b`) into `mix_stage_c` (power-of-two align).

| Solver | Monolithic (`deep_pipeline`) | Compositional (`--replace-call-with-contract` ×3) | `BMC` / `Solve` (`ms`) | VCCs (`gen/rem`) | Speedup |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `bitwuzla` | `TIMEOUT` (`>15,000 ms`) | **`VERIFIED`** (wall `604.0 ms`) | **`3.0` / `2.0`** | `4/4` | **`>7,500x`** (solve) |
| `boolector` | `TIMEOUT` (`>15,000 ms`) | **`VERIFIED`** (wall `682.2 ms`) | **`2.0` / `1.0`** | `4/4` | **`>15,000x`** (solve) |
| `z3` | `TIMEOUT` (`>15,000 ms`) | **`VERIFIED`** (wall `704.7 ms`) | `23.0` / `5.0` | `4/4` | **`>3,000x`** (solve) |
| `cvc5` | `TIMEOUT` (`>15,000 ms`) | **`VERIFIED`** (wall `453.9 ms`) | **`5.0` / `2.0`** | `4/4` | **`>7,500x`** (solve) |

**Leaf Discharge & Hybrid Soundness Law:**
- Verifying each `k8` leaf individually (`bitwuzla`, `--unwind 8`):
  - `mix_stage_a`: **`TIMEOUT` (`>15,000 ms`)** → automatically demotes to **Tier 2 `:fuzz-sanitized`**.
  - `mix_stage_b`: **`TIMEOUT` (`>15,000 ms`)** → automatically demotes to **Tier 2 `:fuzz-sanitized`**.
  - `mix_stage_c`: **`VERIFIED`** (`solve = 0.0 ms`, `bmc = 1.0 ms`, `wall = 451.5 ms`, `1/1` VCC).
- **Hard Soundness Rule for `RFC-003`:** Compositional replacement proves `deep_pipeline` *assuming* callee contracts hold. If any callee (`mix_stage_a`/`b`) falls back to Tier 2, the caller's proof receipt MUST record a **transitive Tier-2 dependency** — it may NOT emit unproved `[[assume]]` UB optimizations across that boundary until the leaf is Tier-1 `:smt-proved`.

### 5.2 Tier-2 Fallback Execution (`mix_stage_a`, `clang 23.1.8 -O2 -fsanitize=address,undefined`)

| Phase | Measured Latency | Contract 6 Budget | Status |
| :--- | :---: | :---: | :---: |
| Compile `t2_fuzz_mix.c` (`ASan` + `UBSan`) | `309.5 ms` | (amortized / precompiled stub) | Note below |
| Execute **`100,000` randomized oracle runs** | **`11.4 ms`** | `<= 250 ms` | **PASS (`21.9x` headroom)** |

Execution of `100k` ASan/UBSan oracle iterations takes only **`11.4 ms`**, leaving huge headroom to scale to `>=1M` iterations for Contract 6 differential `:variants` fuzzing or Contract 11 FFI assimilation. However, cold `clang` compilation (`309.5 ms`) mirrors ESBMC's frontend cost and should be amortized via persistent worker/precompiled harness objects.

---

## 6. RQ5 — Comparison vs. Blood `verify` & Rattle `AnTT`

| Dimension | Blood `verify` (`anomalyco/blood`) | Rattle `AnTT` (`anthropics/rattle`) | **AION Tiered `ESBMC` (`RFC-003`)** |
| :--- | :--- | :--- | :--- |
| **Proof Mechanism** | Built-in `verify` pass over text source | Dependent-type checking (`AnTT`) | `ESBMC 8.9.0` (`bitwuzla 0.9.0`) + `ASan`/`UBSan` oracle fuzz |
| **Unprovable / Nonlinear Loops** | Hard error or manual rewrite | Type-level proof burden on author/agent | **Auto-fallback to Tier-2 (`11.4 ms` / `100k` runs)** |
| **Compositional Boundary** | Function-level contracts | Dependent signatures | `--replace-call-with-contract` (**`>7,500x` solve speedup**) |
| **Transitive Soundness & UB Elision** | Language-level guarantees | Type-sound erasure | **Proof-gated `[[assume]]`**, `__builtin_trap()` on Tier 2 |
| **Float Semantics (`:fp :strict`)** | Limited bit-exact FP SMT | Typically abstract/non-bit-exact | **Native `--floatbv` (`4–60 ms` on `bitwuzla 0.9.0`)** |
| **Proof Caching & Anti-Tampering** | Text-file coupling | Text-file coupling | **`BLAKE3-256(0xB1 \|\| contract_hash \|\| body_hash \|\| u32_le(fp_reassoc_max_ulp) \|\| verifier_version)`** |

*(No external timing numbers are claimed for Blood or Rattle because neither toolchain is installed in this offline container.)*

---

## 7. Normative Architectural Recommendations

1. **Default Solver Pin (Feeds `RFC-003` / `crates/aion-verify`):** Pin **`bitwuzla`** (`--bitwuzla`) as the mandatory default ESBMC backend, with `cvc5` as an optional secondary retry only for explicit offline deep-proof CI lanes (not the `300 ms` interactive loop). Never use `z3` or `boolector` as the default for `--floatbv` or nonlinear bit-vector nodes.
2. **Clarify Contract 6's `300 ms` Budget Split (Feeds `RFC-003` / `docs/00_MASTER_CONTRACTS.md`):** Update/clarify in `RFC-003` that the `300 ms/node` cap bounds **symex + SMT solving** (`1–229 ms` measured), while ESBMC's **`~403–541 ms` Clang/GOTO frontend cost** is amortized at the `.aic`/`.aim` capsule level via a **batched unity-file or persistent `.goto` worker** (similarly, cache Tier-2 ASan/UBSan harness preambles to keep total fallback latency `<250 ms`).
3. **Synthesized Harness Generation (Feeds `crates/aion-verify`):** Never invoke bare `esbmc --function fn` on pointer-taking `.ain` nodes or concrete `main()` wrappers. `aion-verify` **MUST** synthesize non-aliasing backing-object harnesses (`nondet_*()` structs + `__ESBMC_assume` preconditions) for every pointer/buffer parameter (including Contract 11 `AionAbiV1` structs).
4. **Transitive Tier-1/Tier-2 Receipt Tracking (Feeds `RFC-003`):** Compositional verification MUST propagate a `tier_ceil = min(self_tier, min(callee_tier))` flag into each proof receipt keyed by `BLAKE3-256(0xB1 || contract_hash || body_hash || u32_le(fp_reassoc_max_ulp) || verifier_version)`. A caller verified compositionally against a Tier-2 callee MUST remain guarded (`__builtin_trap()`) until all callees reach Tier 1 `:smt-proved`.
5. **v0.2.0 Verification Gate:** Re-benchmark the persistent/unity-file ESBMC worker and precompiled Tier-2 `libFuzzer` runner inside `crates/aion-verify` once `T12` enters Macro-Phase B, verifying `<300 ms` end-to-end amortized latency per modified `.ain` node across a `50`-node `.aic` capsule.
