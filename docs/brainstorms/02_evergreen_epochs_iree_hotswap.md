# T17 Brainstorm: Evergreen `:lang-epoch` `AutoUpgrade`, `egglog` Relational Modernization, IREE Mini-Models & Live Stateful Hot-Swap

**Status:** Phase-A Brainstorm (`pipeline:brainstorm`, `semver:minor`, `milestone:v0.5`) — exploratory design & child-card decomposition; normative wire/soundness changes require `semver:major` RFC `/approve` from `kuncarous`.
**Target Crates:** `crates/aion-ir`, `crates/aion-verify`, `crates/aion-codegen-accel`, `crates/aion-runtime`, `crates/aion-mcp`, `crates/aion-codegen-cpu`.
**Contracts:** Enforces Contracts **1–11** (primary focus: **1**, **3**, **4**, **5**, **6**, **7**, **8**, **9**, **10**, **11**).
**Upstream / Siblings:** `RFC-001`..`RFC-009`, `RFC-010`, `RFC-011` (`C1t_cc`/`B2-obj`/`.aib`/`ByteLit`), `RFC-012`, `RFC-013`, `RFC-014` (`MigrateDecl`/hot-swap), `SPEC-001`, `SPEC-002` (`AutoUpgrade`/`0xB3..0xB5`), `SPEC-STENCIL-FMT`, `SPEC-RING-DMA-ABI`, `SPEC-GPU-HYBRID`, `SPEC-FLIGHT-RECORDER`, `SPEC-IDIOM-DB-SCHEMA`, `INFRA-001`.

> **Core Thesis:** `v0.5.0` closes the loop between **code evolution**, **learned/compiled micro-kernels**, and **zero-downtime execution** without sacrificing determinism or safety. (1) **Evergreen `:lang-epoch`:** separate pure, total syntactic lifts (`SPEC-002` `AutoUpgrade` + `0xB3` chains) from optional, proof-carrying **`egglog` relational modernization** (e-graphs guarded by `:fp`, `tier_ceil`, and `0xA1`/`0xA2` invariance). (2) **IREE `MiniModelNode`:** bind quantized micro-kernels to pinned `model_hash` digests, `tier_ceil = Tier-2` defaults, and Contract 11 isolated HAL/runtime DLLs under WSL2 caps (`1536 MB` CUDA). (3) **Live Stateful Hot-Swap:** reuse `RFC-014`/`RFC-008` slot-global quiescent drains and `MigrateDecl` to migrate `AoSoA-8 -> AoSoA-16` state with zero corruption, zero cross-CRT frees, and re-drained rollback.

---

## 1. End-to-End `v0.5.0` Architecture & `RFC-011` Parity

```mermaid
flowchart LR
  E1["Epoch-1 Corpus\n(.aion C1t_cc / .aib)"] --> AU["AutoUpgrade (SPEC-002)\nPure R1..R5 -> 0xB3 Chain"]
  AU --> EG["egglog Modernizer (opt)\nBounded EqSat <= 500ms"]
  EG --> VF["Re-Verify Gate\nshadow rustc + 0xB1 / 0xB2"]
  MM["IREE .vmfb + Weights\nSafeRelPath + model_hash"] --> EX["Contract 11 HAL Gate\nExternVTable (PROT_READ)"]
  VF --> CP["Capsule v_new\n(AoSoA-16 / SoA-32)"]
  EX --> CP
  CP --> DR["Slot-Global Drain\n(draining=1, <=5000ms)"]
  DR --> MG["MigrateDecl (0xB1/0xB2)\nAoSoA-8 -> AoSoA-16"]
  MG --> SW["Release-Store slot_ptr\nTeardown -> Host dlclose"]
```

- **Codec & Syntax Baseline (`RFC-011`):** Source stays **`C1t_cc`** (2-space indent, zero tabs/CRLF, universal `::`, explicit `return`, `?`, `break`/`continue` banned in `for_lanes`, trailing `,\n` on multiline `struct`/`storage`/`enum`/`match`/`@policy`(>=2 keys)/`@route`, forbidden in params/call args/`@ext`). MCP uses **`B2-obj`** Draft 2020-12 `json_schema` (unconstrained `type: string`, `additionalProperties: false`, zero `prefixItems`, `slices=None`) + post-parse `aion-ir` checks; internal IPC uses `B2`; binary caches/sidecars use **`Tuple-CBOR` (`.aib`, `<=64 MiB`, depth `<=64`, no indefinite lengths/dup keys)**; `ByteLit <= min(4096 B, node<=2048 tok)`.
- **Domain-Tag Reservation Hygiene:** `0xA1..0xFD` are allocated (`SPEC-001`, `SPEC-002`, `SPEC-STENCIL-FMT`, `RFC-004`, `SPEC-HYBRID-REPLAY-TAPE`, `SPEC-FLIGHT-RECORDER`, `RFC-005`, `RFC-009`, `SPEC-EFFECT-CAP-TAPE` reserved `0xF8..0xFB`, `RFC-008` `0xFC`, `SPEC-IDIOM-DB-SCHEMA` `0xFD`). **`0xFE` is strictly reserved for `RFC-006` `assimilate_receipt_hash` and `0xFF` remains reserved.** **This brainstorm claims zero new domain tags**; its spawned child specs allocate **`0xB6..0xB8`** (`SPEC-EGGLOG-RULESET`) and **`0xCB..0xCD`** (`SPEC-MINI-MODEL-IREE`).

---

## 2. Pillar 1: Evergreen `:lang-epoch` `AutoUpgrade` (`v0.5.0` Consumption)

`SPEC-002` (`T26`) owns the normative `AutoUpgrade` protocol (`R1..R5`, `0xB3` chained receipts, `0xB4` cycle guard, `0xB5` `ruleset_hash`, `tombstones.rs`, `.aim` `prev_contract_hash`/`upgrade_chain_hash`). `T17` defines **how `v0.5.0` operates it at corpus scale**:

| Execution Mode | When Run | Latency / Churn | Recommendation |
| :--- | :--- | :--- | :--- |
| **Lazy load-time lift** | On parse/MCP open when `node.epoch < active` | Zero bulk PR churn; minor cold-start lift cost | **Default** for IDE/MCP/mixed-epoch `.aim` linking |
| **Build-cached `0xB3` emit** | Cached in `/opt/aion-build` & SQLite WAL | `<150ms` `mold` re-link unchanged; deterministic | **Default** for CI & release reproducibility |
| **Eager repo codemod** | Explicit `aion upgrade --to N` tool call | One atomic AST diff; removes legacy debt | **Opt-in** once per major epoch milestone |

- **Strict Boundary (`AutoUpgrade` vs. `egglog`):** `AutoUpgrade` MUST remain **total, pure, non-heuristic, and semantics-preserving** — only mandatory schema/syntax/tombstone lifts producing verifiable `0xB3` chains. Optimization or multi-node refactoring NEVER enters `AutoUpgrade`.
- **Corpus Validation Gate (`v0.5.0`):** Freeze a golden Epoch-1 corpus covering all 11 `RFC-011` node kinds, `ext`/`policy_ext`/`body_ext`/`contract_ext`, `ForLanes`, `ByteLit`, `StorageSchema`, and `MigrateDecl`. Require: (1) zero-error `1 -> 2` lift (and synthetic `1 -> 2 -> 3` multi-hop), (2) bit-identical `C1t_cc` round-trip `format(parse(x)) == x`, (3) vendor `ext` preservation & `0xA1`/`0xA2` anti-tamper audit, and (4) `clang++ 23.1.8` / `rustc 1.101.0` differential parity against Epoch-1 binaries.
- **Idiom DB Interaction (`SPEC-IDIOM-DB-SCHEMA`):** Epoch-1 idioms remain `stale_epoch` / `needs_upgrade` on Epoch-2 builds and are never auto-admitted as verified until re-ingested with fresh `(lang_epoch=2, 0xA1..0xA3, 0xB1/0xB2, 0xF5)`.
- **Deprecation Telemetry:** `DEPRECATED_SYMBOL` diagnostics (`<=250` UTF-8 B) aggregate per module without blocking builds during the grace period (`>=2` minor releases AND `>=1` full `:lang-epoch`). Unknown/future epochs fail closed (`UNSUPPORTED_LANG_EPOCH`).

---

## 3. Pillar 2: `egglog` Relational Modernization (`crates/aion-verify`)

While `AutoUpgrade` handles 1:1 schema lifts, **`egglog` (Datalog + equality saturation)** handles **inter-procedural and structural modernization** — fusing obsolete patterns, replacing deprecated multi-op idioms, and discovering ISA-friendly forms without hand-coding pass ordering.

### 3.1 Candidate Modernization Rules & Soundness Guards
| Rewrite Class | Legacy Pattern -> Modern Form | Required Soundness Guard | Hash Impact |
| :--- | :--- | :--- | :---: |
| **FMA / Tree Reduction** | `fadd(fmul(a,b),c) -> fma(a,b,c)`; linear -> tree fold | `fp == "reassociative"` AND `tier_ceil == 1` AND finite non-NaN proof (`0xB1`) | `0xA3` |
| **Transcoder Fusion** | `unpack -> scalar_loop -> pack` -> single-pass SIMD `StorageSchema` | Pure/`mem.arg_mut`, disjoint buffers, `bounds` check remains dominating at ingress | `0xA3` |
| **Lane Vectorization** | Fixed `ForRange` `AoS` -> `ForLanes` `AoSoA-16`/`SoA-32` | Zero `break`/`continue`/`?` in body (`RFC-011`/`RFC-013`); `unroll <= 16`; no aliasing | `0xA3` |
| **Dead `rebind` / Const Hoist** | Redundant SSA `rebind` / loop-invariant `const_slot` guard | `const_slot` stays symbolic over `[min_val, max_val]`; zero move into `@oracle`/`@requires` | `0xA3` |
| **Deprecated Idiom Swap** | Multi-node deprecated helper -> modern capsule call | Exact `effects(new) subset_eq effects(old)` & `oracle_hash` match; emits Architect PR if `0xA1` | `0xA3` (or PR) |
| **FFI Layout Coalescing** | `AoSoA -> AoS` temp copy before `ExternCppNode` | Lookahead `FfiEscape` arena allocated `AoS` directly (`RFC-002` §2.1) | `0xA3` / `0xA4` |

### 3.2 Approach Trade-Offs
| Approach | Completeness | Determinism | Auditability | Role in AION |
| :--- | :--- | :--- | :--- | :--- |
| Hand-written AST passes | Low (phase-order fragile) | High | High | Mandatory `AutoUpgrade` (`SPEC-002`) only |
| **`egglog` equality saturation** | **High** (simultaneous rules) | **High** (fixed tie-break) | **High** (proof trace) | **Recommended** `v0.5` build-time modernizer |
| Direct LLM rewrites | High (creative) | Low | Low until verified | Propose *candidate* rules/idioms into Idiom DB |

### 3.3 Hard Safety & Isolation Laws
1. **Contract & Oracle Invariance (Contract 1):** `egglog` operates on `:body` / `:variants` (`0xA3`) only. Any rule altering `0xA1` (`inputs`, `outputs`, `effects`, `requires`, `ensures`, `fp`) or `0xA2` (`scalar_oracle`) emits an **advisory PR proposal** for `Architect` review — never silent mutation.
2. **Closed `:fp :strict` Gate (Contract 3):** Datalog facts bind `(FpMode, Tier)` to every expression node; algebraic reassociation, distributivity, reciprocal-multiply, and FMA contraction rules are **syntactically unfireable** under `:fp :strict` or Tier-2.
3. **Bounded Saturation & Determinism (Contract 10):** Run per-node/per-capsule under `prlimit --as=4294967296 --cpu=1 --nofile=128 --core=0`: iterations `<= 16`, e-nodes `<= 65,536`, wall-clock `<= 500ms`. Extraction uses a **strict total order** `(cost, ast_nodes, blake3_tiebreak)` respecting depth `<= 64`, `unroll <= 16`, and node tokens `<= 2048` (target `150–400`). Timeout keeps the original AST unchanged and emits a `<=250 B` advisory diagnostic.
4. **Untrusted Output Rule (Contracts 4 & 6):** An `egglog`-rewritten AST carries **zero trust** until it clears: (a) shadow `rustc --emit=metadata` borrow/send/sync check, AND (b) fresh `ESBMC` (`0xB1`, `300ms`/`8 GiB` `prlimit`) or `>=100k` differential oracle fuzz (`0xB2`, zero `[[assume]]`, `EXIT_UNPROVED_ASSUME=41`).
5. **Zero Runtime Footprint:** `egglog` runs solely at **build/CI/MCP time** (`crates/aion-verify`); zero solver/e-graph runtime ships inside production capsules. *(Spawned normative schema: `SPEC-EGGLOG-RULESET`, §7.)*

---

## 4. Pillar 3: `MiniModelNode` & IREE Micro-Kernels (`crates/aion-codegen-accel`)

`MiniModelNode` (`SPEC-001` §2/§8) embeds small, latency-bounded neural/learned kernels (e.g., denoisers, branch/scheduler predictors, learned codecs, physics surrogates) directly into AION's typed graph alongside classical SIMD/GPU capsules.

```aion
@epoch(1)
@intent("Denoise 64-sample frame with pinned fp16 IREE kernel")
@provenance(architect,1,aion.init)
@effects(device.dispatch)
@policy(
  cuda_mem_cap_mb=1536,
  residency_hint="DeviceVRAM",
)
@fp(strict)
model dsp.denoise_m hash("<blake3-hex32>") quant(fp16) runtime(iree_cuda_sm120)
  (inp:Slice<f32>)->out:Slice<f32>;
```
*(Canonical `C1t_cc` sketch matching `RFC-010` §2.2 row 7 / `SPEC-001` `outputs` len == 1; full `@oracle` + `@variant` rules below.)*

### 4.1 `QuantKind` & `MiniModelRuntime` Matrix
| `QuantKind` | Memory / BW | `:scalar-oracle` Parity Law (`:fp :strict` / `Tier-2`) | Proof / Fuzz Gate |
| :--- | :--- | :--- | :--- |
| `none` (`f32`) | `4 B`/weight | Bit-exact vs `:strict` `f32` oracle (`max_ulp == 0`; canonical `qNaN`, `-0.0`, subnormals; 9 `*_strict` transcendentals `<= 1 ULP` per `SPEC-001` §6) | `>=100k` `0xB2` (Tier-1 only for tiny bounded nets) |
| `fp16` / `bf16` | `2 B`/weight | Exact `fp16`/`bf16`-rounded reference oracle with `fp_reassoc_max_ulp == VariantEntry.max_ulp == 0` under `@fp(strict)` & `Tier-2` (`RFC-003` §4.2/§4.3, `RFC-010` §1.3, `SPEC-001` §8–9); nonzero `max_ulp` rejected (`FP_REASSOC_UNPROVED`) | `>=100k` `0xB2` incl. subnormals/`±0`/endpoints |
| `int8_sym` / `int8_asym` | `1 B`/weight | Quantized reference oracle (`dequant` parity, `max_ulp == 0`) | `>=100k` `0xB2` + saturation/rounding check |
| `int4_group` | `~0.5 B`/weight | Group-scale ref oracle (`max_ulp == 0`); reject `scale==0`/`NaN` | `>=100k` `0xB2` + ingress scale validation |

> [!NOTE]
> **Nonzero Quantization Tolerance Gate (`semver:major`):** If black-box `fp16`/`bf16` accelerator backends (e.g., `iree_cuda_sm120` Tensor Cores or `iree_npu`) cannot match an exact `fp16`/`bf16`-rounded oracle at `0` ULP, `SPEC-MINI-MODEL-IREE` MUST NOT relax `fp_reassoc_max_ulp` or `VariantEntry.max_ulp` on Tier-2 `:fp :strict` nodes. Instead, a **separate `semver:major` `quant_tol_ulp` contract field** (distinct from `fp_reassoc_max_ulp`, bound in `0xA1`/`0xB2`) requires explicit human `/approve` from `kuncarous`.

| `MiniModelRuntime` | `isa_mask` / Layout | WSL2 Validation Strategy | Key Caveat |
| :--- | :--- | :--- | :--- |
| `iree_cpu_llvm` | `AVX-512` (`AoSoA-16`) / `AVX2` | `llvm-mca -mcpu=znver4` + `hwloc`-pinned batch | Zero `VZEROUPPER` inside AION; isolate at HAL entry |
| `iree_vulkan_spirv` | `bit 8` (`SoA-32`, `128 B`) | `spirv-val --target-env spv1.5` + optional `llvmpipe` | Static/functional only; no hw Vulkan timing |
| `iree_cuda_sm120` | `bit 6` (`SoA-32`, `128 B`) | `nvcc -ccbin /usr/bin/g++-13 -arch=sm_120` | **Hard cap `AION_CUDA_TEST_MEM_CAP_MB=1536`** |
| `iree_npu` | `bit 11` (`SoA-64`, `128 B`) | CPU fallback equivalence until NPU CI exists | Marked `:calibration :unprobed` on host |
| `iree_metal` | Apple GPU (`SoA-32`) | Deferred to macOS CI (`INFRA-002`) | Zero runtime claim on Linux WSL2 |

### 4.2 Artifact Pinning, Contract 11 Isolation & Proof Ceiling
- **Zero Embedded Weights:** Weights and compiled `.vmfb` blobs NEVER inline into `.aion` (`ByteLit <= min(4096 B, 2048 tok)`). `model_hash` (`BLAKE3-256`, `0xA1`) pins the external artifact manifest; blobs load at boot via `SafeRelPath` (`openat2(O_NOFOLLOW, RESOLVE_BENEATH)` / `FILE_FLAG_OPEN_REPARSE_POINT`, `S_ISREG && st_nlink == 1`, `<= 64 MiB` per file — chunked >64 MiB streaming deferred to `SPEC-MINI-MODEL-IREE`).
- **Contract 11 Runtime Isolation:** Treat `libiree_runtime` and Vulkan/CUDA HAL drivers as **untrusted third-party DLLs** loaded once at boot via `.aim` `extern_libs[]` (`RTLD_LOCAL | RTLD_NOW` / `LOAD_LIBRARY_SEARCH_*`, `PROT_READ` `ExternVTable`, `noexcept`/Win64-SEH trampoline, `MXCSR`/`FPCR`/`VZEROUPPER` hygiene strictly at driver transitions, caller-owned `:ring-dma`/`:epoch-arena` buffers with zero cross-CRT `free()`).
- **Mandatory `tier_ceil = Tier-2` (Contract 6, `RFC-003` §3.4/§4.3, `RFC-007` §2):** Black-box IREE backends are pinned to **`Tier-2`**, transitively capping callers to `Tier-2`, forcing `:fp :strict` (`fp_reassoc_max_ulp == VariantEntry.max_ulp == 0`, `FP_REASSOC_UNPROVED`), and banning `[[assume]]`, `__builtin_assume`, `__builtin_unreachable()`, and `__restrict` (`EXIT_UNPROVED_ASSUME=41`). Only explicit tiny pure models (e.g., `<= 64` MACs verified directly in `ESBMC` under `300ms`/`8 GiB`) could opt into Tier-1.
- **No Hidden Effects & Observability (Contracts 5 & 9):** Inference declares `:effects [device.dispatch]` (zero runtime `io.fs` — weights map during boot). Latency budgets (`@latency`) record into the `8 B` lock-free flight recorder (`SPEC-FLIGHT-RECORDER`), and GPU dispatches support deterministic `.art` replay (`SPEC-HYBRID-REPLAY-TAPE`).
- **Open Architectural Choice:** Bundle `iree_runtime` as a static trimmed profile (`--package=fat-static`, smaller attack surface, higher binary size) vs versioned `.aim` `extern_libs[]` plugin (hot-swappable driver updates, stricter Contract 11 isolation). **Recommendation:** `.aim` `extern_libs[]` plugin for `v0.5.0`, evaluated against static embedding for `v1.0.0`.

---

## 5. Pillar 4: Live Stateful Capsule Hot-Swap (`AoSoA-8 -> AoSoA-16`)

`RFC-014` §5.2/§6.3 and `RFC-008` §5.3 define the wire contracts (`MigrateDecl` `k:"Mg"`, caller-owned vs callee-alloc `AionAbiV1`, packed `_Atomic(uint64_t) epoch_state = (draining:1<<63)|active_epochs:63`, slot-global `ExternSlot` with admit-before-`slot_ptr` and `pending_foreign_drops`). `T17` analyzes **stateful migration orchestration, corner cases, and rollback guarantees** for `v0.5.0`:

| Phase | Required Action & Memory Ordering | Failure / Rollback Action | Bound / Error |
| :---: | :--- | :--- | :--- |
| **1. Stage** | Load `v_new`; verify `AionAbiV1`, `0xC0..0xC4` or `0xB3` chain, `MigrateDecl` `0xB1`/`0xB2` | Unload unactivated `v_new`; `v_old` untouched | `ERR_BAD_ABI` / `ERR_EPOCH_MISMATCH` |
| **2. Drain** | Exclusive `CAS(draining: 0->1, acq_rel)`; reject new admissions; wait `active==0 && pending_foreign_drops==0 && pending_workers==0 && cuda_ops==0` (non-`cudaErrorNotReady`) | Reset `draining=0` (`release`); keep `v_old` live | `<=5000ms` / `DLL_QUIESCENT_TIMEOUT` |
| **3. Alloc** | Allocate fresh `64B`-aligned `AoSoA-16` (or `SoA-32` `:ring-dma`) target arena — **never migrate in place**; retain untouched pre-swap `AoSoA-8` arena read-only for canary rollback until Phase 6 | Roll back arena checkpoint; reset `draining=0` (`release`) | `ERR_OOM` |
| **4. Migrate** | Call `aion_migrate_tile8_to_16` (`pure`/`mem.arg_mut`/`arena.alloc` only); validate ingress `bounds` | Roll back caller cursor (or callee `AionDropFn`); reset `draining=0` (`release`) | `ERR_OOB` / `STORAGE_BOUNDS_NAN` |
| **5. Commit & Canary** | While `draining==1`, `release`-store `slot_ptr = &v_new_ro_table`, then clear `draining=0` (`fetch_and(..., release)`). **Pin slot & all callers to `tier_ceil == Tier-2`** while `v_old` remains reachable as canary `fallback_target` | **Re-drain `v_new` first** (`CAS(draining: 0->1, acq_rel)`, wait all counters `==0`), then restore **untouched RO `AoSoA-8` snapshot** (only if canary epochs are idempotent/discard-safe, logged) **OR** run inverse `AoSoA-16 -> AoSoA-8` `MigrateDecl` (`0xB1`/`0xB2`), THEN `release`-store `slot_ptr = &v_old_ro_table` & clear `draining=0` (`release`) | `<=5000ms` / `DLL_QUIESCENT_TIMEOUT` / zero layout corruption |
| **6. Retire** | Confirm ALL pre-swap `v_old` caller frames, `pending_foreign_drops`, `pending_workers`, & GPU ops drained to `0`. If `draining=0` was cleared before teardown, `v_old->aion_capsule_teardown_v1()` MUST touch **strictly `v_old`-private state** (else hold `draining=1` until teardown + unmap complete). Only **after** teardown returns may host call `dlclose`/`FreeLibrary` (skip if `NODELETE`) | Retain `v_old` handle if `DF_1_NODELETE` / `STB_GNU_UNIQUE` | `TSan` 0 races |

> [!IMPORTANT]
> **Mandatory `RFC-008` §5.3 & Contract 6 Fallback Invariants:**
> 1. **Canary Fallback `tier_ceil == Tier-2` Pin:** While `v_old` remains reachable as a canary `fallback_target` (until Phase 6 retires `v_old` and clears fallback reachability), the slot and **all callers** MUST stay pinned to **`tier_ceil == Tier-2`** — zero `[[assume]]`, `__builtin_assume`, `__builtin_unreachable()`, `__restrict`, or `:fp :reassociative` (`EXIT_UNPROVED_ASSUME=41`, `fp_reassoc_max_ulp == max_ulp == 0`).
> 2. **No Bare `slot_ptr` Rollback:** Once `v_new` executes canary epochs and mutates `AoSoA-16` state, flipping `slot_ptr` back to `v_old` without first re-draining `v_new` (`draining: 0->1`) and restoring compatible `AoSoA-8` state (untouched RO pre-swap snapshot for explicitly discard-safe/idempotent canary epochs, OR a verified inverse `AoSoA-16 -> AoSoA-8` `MigrateDecl`) is **unsound** (layout corruption or silent loss of canary writes).
> 3. **Teardown Isolation vs. Held Drain:** Pre-swap `v_old` frames MUST drain to `0` before Phase 6. If `draining=0` is cleared before teardown, `v_old->aion_capsule_teardown_v1()` MUST touch **strictly `v_old`-private state**; any teardown touching shared slot/arena/global state MUST hold `draining=1` until teardown AND host `dlclose`/`FreeLibrary` unmap complete.

### 5.1 Stateful Corner Cases That Break Naive Hot-Swappers
- **Odd Tails & `Handle<T>` Integrity:** Migrating `N` elements from `AoSoA-8` (`32B` tile) to `AoSoA-16` (`64B` tile) preserves dense indices `0..N-1`; pad lanes `N..ceil16(N)-1` MUST be zeroed/poisoned with `generation == 0` so stale `Handle<T>` lookups fail safely.
- **Schema Evolution Mid-Swap:** Field reordering, default-initialized additions, or narrowing (`f32 -> f16`) MUST execute explicit `StorageSchema` `rounding=rn|rz` + dominating `ordered_bounds` checks (reject `qNaN`/`sNaN`/`±Inf`; preserve `-0.0` and subnormals with `FTZ=0, DAZ=0`).
- **Live `:ring-dma` & Async GPU:** Never migrate a slot in `CpuWrite` or `GpuInFlight` state (`SPEC-RING-DMA-ABI`). Drain events until non-`cudaErrorNotReady` before Phase 4.
- **Re-Entrant Deadlock Ban (`RFC-008` §5.3):** A caller already holding `active_epochs` on slot `X` MUST NOT spin-wait on slot `X`'s drain (either prohibit re-entrant swaps on the same slot or fail closed).
- **Repeated-Swap Leak Control (`NODELETE`):** On glibc/musl, `DF_1_NODELETE` / `STB_GNU_UNIQUE` prevents OS unmap on `dlclose`. Emit telemetry warning after `K` pinned versions so operators recycle worker processes before exhausting address space/TLS `DTV`.
- **Pause-Latency Scaling:** Synchronous quiescent migration works cleanly for small DSP/control state (`<= 4 MiB`, sub-millisecond copy target). Multi-GB stateful workloads require incremental double-buffered shadow migration (epoch delta log / dirty-tile bitmap — deferred to `SPEC-LIVE-SWAP-SHADOW`, §7).

---

## 6. `v0.5.0` Exit Gates, Risks & Open Decisions

| Exit Gate (`ROADMAP.md`) | Concrete Verification Plan (WSL2 / CI) | Hard Pass Criterion |
| :--- | :--- | :--- |
| **Evergreen Epoch `1->2`** | Golden Epoch-1 corpus (`11` kinds) lifted via `SPEC-002` `AutoUpgrade` + `C1t_cc`/`.aib` round-trip | `0` failures; valid `0xB3` chains; `0xA1`/`0xA2` tamper-free |
| **`egglog` Modernization** | 25+ seeded loops/fusions under `prlimit` (`4 GiB`, `500ms`) + shadow `rustc` + `ESBMC`/`100k` fuzz | `0` `:fp :strict` unsound rewrites; `0` Tier-2 `[[assume]]` |
| **IREE `MiniModelNode`** | `fp16`/`int8_sym` smoke net on `iree_cpu_llvm` (`llvm-mca -mcpu=znver4`), `spirv-val`, `cuda-sm120` | `AION_CUDA_TEST_MEM_CAP_MB=1536`; `>=100k` `0xB2` parity (`max_ulp==0` under `:strict`); `tier_ceil=2` |
| **Live `8->16` Hot-Swap** | Preemptive `TSan` stress (`1000+` swaps + injected canary faults) + `ffi_quarantine` (`ASan`/`UBSan`, `2 GiB` RSS) | `0` data races, `0` Tier-2 `[[assume]]` during fallback (`EXIT=41`), clean re-drain + snapshot/inverse rollback, `v_old`-private teardown |
| **Cross-DLL & Link Budget** | Multi-version `ExternVTable` + `mold 3.0.0` incremental capsule re-link (`INFRA-001`) | `<150ms` cached re-link; `<=250` UTF-8 B Contract 9 diagnostics |

### Risk & Mitigation Summary
| Risk | Impact | Mitigation |
| :--- | :--- | :--- |
| `egglog` rule unsoundness or e-graph blowup | Silent semantic drift / CI stall | Mandatory `0xB1`/`0xB2` re-proof + Datalog `fp`/`tier` guards + `16`-iter/`65K`-node/`500ms` caps |
| IREE runtime ABI churn or VRAM spikes | Build breakage / WSL2 OOM | Pin runtime in `.aim` `extern_libs[]` (`abi_fingerprint_blake3`); enforce `1536 MB` CUDA cap |
| `AoSoA` swap pause spikes on large arenas | Tail-latency violation | Synchronous path scoped to `<=4 MiB` control/DSP state; spawn `SPEC-LIVE-SWAP-SHADOW` |
| `DF_1_NODELETE` / `dlmopen` NS exhaustion | Address-space / TLS leak | Track `NODELETE` flag in `AionVTableHeader`; fail closed unless `fallback_local_now: true` |

### Open Decisions for `kuncarous`
1. **Default `MiniModelNode` `iree_runtime` packaging:** `.aim` `extern_libs[]` plugin (recommended for `v0.5`) vs trimmed static link for single-binary `--package=fat-static`?
2. **Synchronous hot-swap state ceiling:** Confirm `<= 4 MiB` synchronous pause threshold before requiring `SPEC-LIVE-SWAP-SHADOW` double-buffered migration.
3. **`egglog` invocation in MCP:** Keep `egglog` strictly offline/CI-triggered (`optimize_capsule` batch tool) or expose it to `Silicon Specialist` during interactive edits?
4. **Domain-tag allocation (resolved by child specs):** `0xFE` remains strictly reserved for `RFC-006` `assimilate_receipt_hash` and `0xFF` remains reserved; confirm registry sync of **`0xB6..0xB8`** (`SPEC-EGGLOG-RULESET`: ruleset/trace/proposal digests) and **`0xCB..0xCD`** (`SPEC-MINI-MODEL-IREE`: model/chunk manifests).

---

## 7. Deferred Normative Subsystems (`spawn_child_cards`)

To keep this brainstorm `<= 285` lines and avoid premature wire-format hacks, three normative child specs are spawned for `v0.5`:
1. **`SPEC-EGGLOG-RULESET`** (`docs/specs/SPEC-EGGLOG-RULESET.md`, `pipeline:rfc`, `semver:minor`): Relational e-graph schema, verified rewrite catalog (`:fp :strict` vs `:reassociative`), deterministic cost extractor, `prlimit` bounds, and proof-trace bundle digest.
2. **`SPEC-MINI-MODEL-IREE`** (`docs/specs/SPEC-MINI-MODEL-IREE.md`, `pipeline:rfc`, `semver:minor`): `.vmfb`/weight chunked manifest (`>64 MiB`), exact-rounded `QuantKind` oracle spec (`max_ulp==0` under `:strict`/`Tier-2`, plus whether to split a `semver:major` `quant_tol_ulp` RFC for `/approve`), `iree_*` Contract 11 `extern_libs[]` isolation, and `cuda_sm120` `1536 MB` cap enforcement.
3. **`SPEC-LIVE-SWAP-SHADOW`** (`docs/specs/SPEC-LIVE-SWAP-SHADOW.md`, `pipeline:spec`, `semver:minor`): Incremental double-buffered / dirty-tile stateful hot-swap for `>4 MiB` arenas, epoch delta-log replay, `Handle<T>` remapping, and re-drained inverse/snapshot `v_new -> v_old` canary rollback.
