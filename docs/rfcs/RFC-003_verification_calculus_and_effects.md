# RFC-003: Tiered Verification Calculus (`ESBMC` 300ms + `:scalar-oracle` Fuzz Fallback), Static `:effects` & Proof-Gated `[[assume]]`

**Status:** Phase-A Normative RFC (`pipeline:rfc`, `semver:major`, `milestone:v0.2`) — requires explicit human `/approve` from `kuncarous` after critic convergence.
**Target Crates:** `crates/aion-verify`, `crates/aion-ir`, `crates/aion-runtime`, `crates/aion-codegen-cpu`, `crates/aion-codegen-accel`, `crates/aion-mcp`.
**Contracts:** Primary owner of **Contracts 5 & 6**; refines **Contract 3** (`:fp :strict` / `:reassociative` proof gate); enforces Contracts 1, 2, 4, 7–11.
**Upstream / Siblings:** `T08` (`docs/research/02_esbmc_compositional_benchmarks.md`), `RFC-001`, `RFC-002`, `RFC-004`, `RFC-010`, `RFC-011`, `RFC-012`, `RFC-013`, `RFC-014`, `SPEC-001`, `SPEC-002`, `SPEC-HYBRID-REPLAY-TAPE` (`#34`), `SPEC-FLIGHT-RECORDER` (`#35`), `INFRA-001`.

> **Executive Decision:** This `semver:major` RFC locks AION's verification and effect calculus into four non-negotiable rules: (1) **Closed 9-effect algebraic lattice** with explicit `extern "C"` `AionCapCtxV1` capability structs, full Contract 11 isolation/hygiene, and deterministic `--record-tape` epoch replay (general `.ect` contract; byte layout spawned to `SPEC-EFFECT-CAP-TAPE`); (2) **Two-stage Tier-1 verification** pinning **`ESBMC 8.9.0` + `bitwuzla 0.9.0`** — Stage A amortized `--output-goto <capsule.goto>` cached by `BLAKE3` outside the cap (`403–541 ms` cold Clang/GOTO floor) and Stage B isolated child `--binary <capsule.goto>` (`prlimit --as=8 GiB --cpu=1`, **`300 ms`/node symex+solve budget**, `env -i` scrub) — with automatic **`libFuzzer` + `ASan`/`UBSan` + `:scalar-oracle`** Tier-2 fallback (`>=100k` runs, `<=250 ms`); (3) **Transitive `tier_ceil` proof-gated optimization law** pinning opaque `ExternCppNode` and unverified `MiniModelNode` to **`Tier-2`**, forbidding `[[assume]]`, `__builtin_assume`, `__restrict`, bounds/`Handle<T>` elision, and `:fp :reassociative` whenever any transitive callee is Tier-2 (`EXIT_UNPROVED_ASSUME=41`); and (4) **`0xB1`/`0xB2` `BLAKE3-256` proof receipts**, live callee-receipt verification on `.aib` load, anti-tampering ACLs, `RFC-011` (`C1t_cc`/`B2-obj`/`.aib`/`ByteLit`) harmony, and `<= 250` UTF-8 B Contract 9 diagnostics.

---

## 1. Scope, Non-Goals & Verification Pipeline

**In Scope:** Closed 9-effect lattice, effect subtyping, static capability structs (`AionCapCtxV1`), semantic `--record-tape` / `--replay-tape` invariants for external effects, Tier-1 `ESBMC 8.9.0`/`bitwuzla 0.9.0` compositional checking & synthesized backing-object harnesses, Tier-2 `ASan`/`UBSan` `:scalar-oracle` fallback, differential `:variants` fuzzing, `Handle<T>` check elision (`RFC-002` §7.4), proof-gated `:fp :reassociative` (`Contract 3`), `0xB1`/`0xB2` receipts, role ACLs, and Contract 9 diagnostics.

**Non-Goals:** Ownership/escape/shadow-`rustc` borrow mirrors (`RFC-002`), hybrid `return`/`?`/`rebind`/loop surface syntax (`RFC-013`), `const_slot`/`@route`/`StorageSchema`/`MigrateDecl` semantics (`RFC-014`), hybrid CPU+GPU chunk-partition `.art` wire format (`SPEC-HYBRID-REPLAY-TAPE` `#34`), 8 B trap/fuel flight recorder (`SPEC-FLIGHT-RECORDER` `#35`), MCP transport (`RFC-005`), `libclang` assimilation (`RFC-006`), and byte-exact `.ect` effect-tape framing (spawned child card `SPEC-EFFECT-CAP-TAPE`).

```mermaid
flowchart LR
    A["C1t_cc (.aion) / B2-obj (MCP)\n+ post-parse aion-ir gate"] --> B["Effect Lattice & Cap Check\n9 closed effects, pure_expr"]
    B --> C["Tier-1 Stage A+B: ESBMC 8.9.0 .goto\nbitwuzla 0.9.0 | env -i | 8 GiB / 300ms"]
    C -- "VERIFIED\n(all callees T1)" --> R1["0xB1 Receipt\ntier_ceil = Tier-1\nUnlocks [[assume]], __restrict, reassoc"]
    C -- "TIMEOUT / UNKNOWN /\nTier-2 callee" --> T2["Tier-2: ASan/UBSan + :scalar-oracle\n>=100k runs, <=250ms, no RLIMIT_AS"]
    T2 -- "0 faults & diff OK" --> R2["0xB2 Receipt\ntier_ceil = Tier-2\nZERO [[assume]]; __builtin_trap() active"]
    T2 -- "fault / ULP fail" --> D["Contract 9 JSON <=250 B\nrepro_<blake3> saved"]
    R1 --> G["Codegen & Variant Gate\n>=100k :variants fuzz"]
    R2 --> G
```

---

## 2. Closed 9-Effect Algebraic Lattice & Static Capabilities (Contract 5)

### 2.1 Closed Effect Enumeration (`SPEC-001` §1, `0xA1` `contract_hash`)
Every top-level node declares `effects` sorted lexicographically, deduplicated, and hashed in **`0xA1`**. Extending this set is `semver:major` + `:lang-epoch` bump (`SPEC-002` §3.1). `"pure"` is **strictly exclusive** of all other effects (`EFFECT_PURE_CONFLICT`).

| Effect | Category | `AionCapCtxV1` Field | `--record-tape` Action | `for_lanes` | `Storage` `unpack`/`pack` | `MigrateDecl` |
| :--- | :--- | :--- | :--- | :---: | :---: | :---: |
| `"pure"` | Referential | None | Not recorded (deterministic) | Legal | Legal | Legal |
| `"mem.arg_mut"` | Local mutation | None | Not recorded (caller-scoped) | Disjoint only | Legal (dst) | Legal |
| `"state.ephemeral"` | Intra-epoch state | None | Reset on epoch boundary | Banned | Banned | Banned |
| `"arena.alloc"` | Region allocation | None | Not recorded (`:epoch-arena`) | Banned | Banned | Legal w/ `mem.arg_mut` |
| `"device.dispatch"` | Accel / DMA | None | Partition tape (`.art`, `#34`) | Banned | Banned | Banned |
| `"io.fs"` | External FS | `fs: *const AionFsCapV1` | Capture `(op, arg_b3, bytes, status)` | Banned | Banned | Banned |
| `"io.net"` | External network | `net: *const AionNetCapV1` | Capture `(op, arg_b3, bytes, status)` | Banned | Banned | Banned |
| `"clock.read"` | External time | `clock: *const AionClockCapV1` | Capture monotonic `u64` ns snapshot | Banned | Banned | Banned |
| `"ffi.external"` | Native C/C++ FFI | `ffi: *const AionFfiCapV1` | Capture `(sym_id, in_b3, out, status)` | Banned | Banned | Banned |

### 2.2 Algebraic Subtyping, Pure Contexts & Static Checking Laws
1. **Call-Site Subset Law:** For every `Call`, `@route` arm (`RFC-014` §3.2), and `ExternCppNode` invocation, `aion-ir` MUST prove **`effects(callee) ⊆ effects(caller)`** (`EFFECT_ESCALATION`). There is **zero** implicit effect polymorphism or hidden ambient I/O in `lang_epoch = 1`.
2. **Non-Callable & Pure Specification Contexts:** `ModuleMix`, `Struct`, `StorageSchema`, `Enum`, `ConstDecl`, `NewtypeDecl`, `ConstSlotDecl`, `@requires`, `@ensures`, `@invariant`, `@decreases`, `@oracle`, and `@variant` MUST declare/satisfy `effects == ["pure"]` (`pure_expr` grammar bans `return`/`break`/`continue`/`?`/`assert`/`unreachable`, `RFC-011` §1.3).
3. **`ExternCppNode` & FFI Quarantine (Contract 11):** Every `ExternCppNode` MUST include `"ffi.external"` (`SPEC-001` §2.2), is **mandatorily pinned to `tier_ceil = Tier-2`** (§3.4; closed foreign bodies are opaque to ESBMC), and routes through a Contract 11 trampoline wrapping `noexcept` / `catch(...)` and Win64 SEH (`__try`/`__except`) -> `AionStatus::ERR_TRAPPED_EXC` (`4`). Load third-party libs via `RTLD_LOCAL | RTLD_NOW` (optional `dlmopen(LM_ID_NEWLM, ...)` on glibc) or `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32` (Windows), locking resolved `ExternVTable` pages `PROT_READ` / `PAGE_READONLY` keyed by `(lib_id, semver_range, abi_fingerprint_blake3)`. Save, normalize (`FTZ=0, DAZ=0`), and restore `MXCSR` plus emit `VZEROUPPER` **strictly** at `ExternCppNode`/driver transitions (`mxcsr_guard`, `vzeroupper` in `0xA1`, default `true`; zero `VZEROUPPER` stalls inside AION-to-AION capsules). Tests run under `ffi_quarantine` (`ASan`/`UBSan` + `PROT_NONE` slab-edge guard pages + `CANARY_GUARD`, RSS cap `2 GiB`, `INFRA-001` §4†).
4. **Effect Masking & `for_lanes`:** Inside `for_lanes` (`tail=mask`), `effects(callee)` MUST be `⊆ {"pure"}` or strictly disjoint per-lane `{"mem.arg_mut"}` (`SLICE_MUT_ALIAS` via shadow `rustc` `E0499`); all other 7 effects are hard-rejected (`RFC-013` §3.3).

### 2.3 Static Capability Struct (`AionCapCtxV1`) & Deterministic Epoch Replay
- **Explicit Zero-Overhead Passing (`#[repr(C)]`, Contract 11):** External effects (`io.fs`, `io.net`, `clock.read`, `ffi.external`) cannot invoke ambient OS syscalls directly; emitters thread an explicit `const AionCapCtxV1* cap` containing plain **`extern "C"`** function-pointer tables + opaque `void* ctx` strictly for the declared external effects (zero STL, zero closures, zero `repr(Rust)`, zero exceptions/SEH). Internal SIMD capsule calls preserve Win64 **`__vectorcall`** / Unix **`sysv_abi`**; `VZEROUPPER` and `MXCSR` (`FTZ=0, DAZ=0`) save/normalize/restore run solely at `ExternCppNode`/driver transitions (never inside AION-to-AION capsules). Calling an external-effect node without a matching initialized capability field fails statically (`CAPABILITY_MISSING`).
- **Vtable Locking & Cross-CRT Ownership Safety:** Like `ExternVTable`, `AionCapCtxV1` function-pointer tables are page-aligned, initialized once at gate load, locked **`PROT_READ` / `PAGE_READONLY`**, and keyed by `(lib_id, semver_range, abi_fingerprint_blake3)`. Allocations **never** cross mismatched CRT heaps (`free()` across DLLs forbidden): buffer returns from `io.fs`, `io.net`, and `ffi.external` MUST be either **caller-owned `(ptr, cap, out_len)`** (`:epoch-arena`/`:ring-dma`) or paired with an explicit **`AionDropFn(ctx, ptr, size, align)`** tied to the allocating DLL and drained by the atomic Epoch Quiescent Counter before `dlclose`/`FreeLibrary`.
- **Shadow-`rustc` Mirror (`RFC-002` §5):** `CapCtx<'e>` borrows capabilities immutably (`!Copy` for exclusive handle adapters) and prevents capability references from escaping an epoch or violating `Send`/`Sync` across CCD fibers.
- **Deterministic `--record-tape` / `--replay-tape` Semantics (General Effect Tape `.ect`):**
  - Separate from `#34` `SPEC-HYBRID-REPLAY-TAPE` (`.art`, `0xE0..0xE3`, hybrid chunk partitions).
  - Under `--record-tape`, `AionCapCtxV1` interposes every external effect call, recording `(epoch_seq, call_ordinal, effect_tag, op_id, arg_digest_blake3, payload_bytes, aion_status)`. Under `--replay-tape`, live OS/network/clock/FFI calls are disabled and each call consumes the next tape record after verifying exact tuple match (`EFFECT_TAPE_MISMATCH`, fail-closed — zero partial state commit).
  - **Security & Path Hygiene:** Tape files open strictly via `SafeRelPath` (`O_NOFOLLOW | RESOLVE_BENEATH`, `fstat` `S_ISREG && st_nlink == 1`, `0600` on POSIX; `FILE_FLAG_OPEN_REPARSE_POINT` on Windows). Secrets, env vars, and host absolute paths are redacted/banned (`RFC-011` §1.2). Byte-exact `.ect` wire layout & domain tags are deferred to spawned child card **`SPEC-EFFECT-CAP-TAPE`**.

---

## 3. Tier-1 Verification Calculus: `ESBMC 8.9.0` / `bitwuzla` (Contract 6, `T08`)

### 3.1 Solver Pin & `T08` Empirical Basis (Threadripper 7960X, `prlimit 8 GiB`)
**Mandatory Default Solver:** Pin **`--bitwuzla`** (`bitwuzla 0.9.0`) as the sole interactive Tier-1 backend in `crates/aion-verify`. `cvc5` is allowed **only** in explicit offline deep-proof CI lanes; `z3` and `boolector` MUST NOT be default (`T08` §4, §7.1).

| Benchmark (`T08` Measured) | `bitwuzla` Solve / BMC | Comparison / Speedup | Key Architectural Consequence |
| :--- | :---: | :--- | :--- |
| `k0` minimal (cold CLI, no `#include`) | `0–1 ms` BMC / **`471.5 ms` wall** | `GOTO` = `426–445 ms` | Cold CLI exceeds `300 ms` before solving begins |
| `k1`/`k2`/`k5` ptr/ABI harnesses | **`1–3 ms`** solve / `3–5 ms` BMC | `GOTO` = `403–541 ms` | Synthesized backing objects eliminate spurious deref VCCs |
| `k3` `fma_clamp_strict` (`--floatbv`) | **`60.0 / 62.0 ms`** (`OK`) | `6.6x` vs Boolector, **`37.2x` vs Z3**, `2.3x` vs `cvc5` | Native bit-exact IEEE-754 `:fp :strict` proofs viable |
| `k4` `unpack_i16_norm` (`--floatbv`) | **`4.0 / 5.0 ms`** (`OK`) | `39.5x` vs Boolector, **`289x` vs Z3**, `6.5x` vs `cvc5` | Disk transcoder finiteness proves in `<10 ms` |
| `k7` `hard_hash_fold` (`--unwind 33`) | **`226.0 / 229.0 ms`** (`OK`) | `cvc5` `321 ms`; Boolector/Z3 **`TIMEOUT >15 s`** | Only `bitwuzla` clears nonlinear 32-round hash in `300 ms` |
| `k8` `deep_pipeline` (`--replace-call-with-contract` ×3) | **`2.0 / 3.0 ms`** (`OK`) | Monolithic **`TIMEOUT >15 s`** (**`>7,500x` speedup**) | Compositional contract replacement is mandatory |

### 3.2 Two-Stage `.goto` Invocation, Worker Isolation, `--unwind` Cap & `overflow=trap` Parity
- **Frontend vs. Solver Split (`T08` §7.2):** Contract 6's **`300 ms`/node** cap bounds **symex + SMT solving** (`1–229 ms` measured under `bitwuzla`). Because cold Clang/GOTO creation alone takes **`403–541 ms`** (`k0`: `426 ms` GOTO / `471.5 ms` wall), `crates/aion-verify` **MUST** split Tier-1 execution normatively into two stages:
  - **Stage A — Amortized GOTO Build (outside `300 ms` cap):** Invoke `/usr/local/bin/esbmc --output-goto <capsule.goto> ...` under `INFRA-001` §3.2 `env -i` scrub and capsule build limits (**never** `timeout 0.30s` or `--cpu=1`), caching `<capsule.goto>` keyed by `BLAKE3` of capsule sources + headers.
  - **Stage B — Isolated Per-Node Solve (inside `300 ms` cap):** Spawn a **fresh forked/child process per node** (or, if batched, **mandatory kill + recycle on any `TIMEOUT`/`OOM`/`ERROR`/`SIGKILL`** so no adversarial `.ain` node can corrupt heap/SMT state or starve siblings), always launched with `INFRA-001` §3.2 `env -i` allowlist (`PATH`, `CARGO_HOME`, `RUSTUP_HOME`, scratch `HOME`, `TMPDIR`, `TZ=UTC`, `LC_ALL=C.UTF-8`, `SOURCE_DATE_EPOCH=1704067200`, `AION_WAVE_SEED`, lane sanitizer opts). **`--cpu=1` applies strictly to the single-node Stage B child — NEVER to a persistent 50-node worker.**
    ```text
    env -i PATH=... TMPDIR=... TZ=UTC LC_ALL=C.UTF-8 SOURCE_DATE_EPOCH=1704067200 \
      prlimit --as=8589934592 --cpu=1 --nofile=128 --core=0 --fsize=67108864 -- \
      timeout -k 0.05s 0.30s /usr/local/bin/esbmc --binary <capsule.goto> --bitwuzla --floatbv \
      --overflow-check --unsigned-overflow-check --unwind <K> --function <harness> --enforce-contract <fn>
    ```
- **No ESBMC `--seed` Flag & Sub-Second Timeout:** Verified via `esbmc --help`: **ESBMC 8.9.0 has no CLI `--seed` flag**, and `--timeout` accepts **integer seconds only** (hence external `timeout -k 0.05s 0.30s` enforces `300 ms`). `AION_WAVE_SEED` applies solely to Tier-2 `libFuzzer` / `:variants` fuzzing (§4.1); Stage B determinism comes from pinned `esbmc`/`bitwuzla` versions and canonical sorted-key harnesses.
- **`--unwind` Reconciliation (`INFRA-001` §4 vs `T08` `k7` vs `RFC-013` §3.2):** Interactive default is **`--unwind 16`** (aligning with codegen `unroll <= 16`). Statically constant small loops (e.g., `k7` 32-round hash) may pass explicit **`--unwind (N+1)`** up to **`N <= 32` (`--unwind 33`)** within the `300 ms` Stage B budget. Larger/symbolic loops (up to **`@max_iters <= 65536`**) **MUST** use unbounded inductive proofs (`@invariant` + `@decreases` + §3.3.5 bound, never `--unwind (N+1)` expansion) or demote to Tier-2 with runtime fuel `<= 16,777,216` steps/call. `--no-unwinding-assertions` is **STRICTLY FORBIDDEN** in Tier-1 (`RFC-013` §3.1).
- **Integer `overflow=trap` Cross-Backend Parity (`SPEC-001` §6, `RFC-013` §4):** Default `+ - * / %` and shifts on **all** `IntType` (`u8..u64`, `i8..i64`) use `overflow=trap` (`wrap`/`sat` via `alu::*` only):
  - **ESBMC 8.9.0:** `--overflow-check` + mandatory **`--unsigned-overflow-check`** (omitting it misses unsigned wrap, `RFC-013` §7.1), **plus explicit trap assertions** for `div_s`/`rem_s` (`b == 0`, `INT_MIN / -1`, and **`INT_MIN % -1`** — `int_min_rem_neg`), `div_u`/`rem_u` (`b == 0`), and shift counts **`amt >= W`**.
  - **C++23:** `__builtin_{add,sub,mul}_overflow` + `__builtin_trap()` (zero signed UB), plus explicit `b == 0 || (a == INT_MIN && b == -1)` and `amt >= W` traps.
  - **Rust (debug AND release):** `.checked_{add,sub,mul,div,rem,shl,shr}` -> panic/`abort()` (release otherwise wraps silently).
  - **GPU `:variants` (`cuda-sm120` / `slang-spirv`):** widened/carry-check + explicit `div_s`/`rem_s`/`amt >= W` guards -> trap/abort (zero silent wrap).
- **Timeout / Unknown Handling:** Any solver verdict of `TIMEOUT (>300 ms)`, `UNKNOWN`, `ERROR`, or `prlimit` kill (`EXIT_RESOURCE_LIMIT=11`) emits `PROOF_TIMEOUT_DEMOTED` (advisory warning) and automatically demotes the node to Tier-2 (§4). A **`FAILED`** counterexample VCC emits `PROOF_CONTRACT_VIOLATION` (`<= 250` B Contract 9 JSON) and blocks codegen until repaired or explicitly scoped.

### 3.3 Synthesized Backing-Object Harnesses (Closing `T08` §3.2 Pitfalls)
`crates/aion-verify` **MUST NEVER** invoke bare `esbmc --function fn` on pointer/ABI nodes or run concrete `main()` wrappers (which constant-fold contracts away). For every `.ain` node, it synthesizes a deterministic harness with:
1. **Symbolic scalars:** `nondet_u8..u64()`, `nondet_i8..i64()`, `nondet_float()`, `nondet_double()`, constrained solely by `__ESBMC_assume(<requires>)`.
2. **Non-aliasing pointer/slice objects (no silent cap):** Every `Slice<T>` / `SliceMut<T>` / `Batch<Struct, N>` gets a fresh bounded backing array (`__ESBMC_is_fresh` + explicit disjointness assumptions matching shadow `rustc` `E0499`). A harness length cap `len <= B` is valid for Tier-1 `0xB1` **ONLY** when `@requires` explicitly enforces `len <= B` (or a **non-elidable** runtime `if (len > B) __builtin_trap();` guard enforces it); **silently clamping unbounded slices** (e.g., `len <= 65536` without a contract/guard) is **FORBIDDEN** and **MUST** demote the node to **Tier-2 (`0xB2`, zero `[[assume]]`)**.
3. **`Result<T, E>` & Contract 11 `AionAbiV1` (`SPEC-001` §10, `RFC-013` §2.2):** Body-top semicolon `__ESBMC_requires` / `__ESBMC_assigns` / `__ESBMC_ensures` over scalar `AionStatus` + `T* out_ret` (+ optional `E* out_err`) with `__ESBMC_is_fresh(out_ret, sizeof(T))` and `AionHostCaps { u32 abi_version, lang_epoch, numa_nodes, flags; u64 isa_mask, cuda_mem_cap_mb; }` invariants (`abi_version == 0x00010000u`, `lang_epoch`, `isa_mask`, `flags` reserved bits `5..31 == 0`, `numa_nodes`, `cuda_mem_cap_mb`; **no** `struct_size` field).
4. **Boot-gate `const_slot` (`RFC-014` §2.3):** Quantified **symbolically over `[min_val, max_val]`** and declared `flags` (default-value folding invalidates `0xB1`).
5. **Loop & `for_lanes` contracts (`RFC-013` §3.2–3.3):** Unbounded inductive `while` requires `@invariant`, `@decreases`, and one of `entry(d) < @max_iters`, `entry(d) <= @max_iters && (d==0 => !cond)`, or explicit `iter < @max_iters`. `ForRange` uses guarded widened `cond ? (hi-i) : 0` / `cond ? (i-hi) : 0` with `wrap` forbidden. `for_lanes` asserts masked `!active_mask || e` with safe operand substitution.
6. **`StorageSchema` ingress (`RFC-014` §4):** Verifies ordered `bounds(lo..hi)` under `--floatbv` (`isfinite` rejecting `qNaN`/`sNaN`/`±Inf`, accepting `-0.0`/`+0.0`/subnormals/`FTZ=0,DAZ=0`).

### 3.4 Compositional Replacement & `Handle<T>` Elision (`RFC-002` §7.4)
- **Compositional Rule & Opaque Boundary Floor:** Callers invoke `--replace-call-with-contract <callee>` (`>7,500x` speedup on `k8`). Because replacement assumes callee contracts hold, every node receipt records **`tier_ceil = min(self_tier, min_{c ∈ callees} c.tier_ceil)`** (`T08` §5.1, §7.4). **Mandatory opaque floor:** Because ESBMC cannot inspect closed foreign DLL/C++ binaries or unproved quantized weight graphs, **`ExternCppNode.tier_ceil == Tier-2`** (always quarantined via `ffi_quarantine`) and unverified **`MiniModelNode.tier_ceil == Tier-2`** — even when a caller supplies `--replace-call-with-contract`. If `self` verifies at Tier-1 against any Tier-2 leaf (e.g., `deep_pipeline` calling `mix_stage_a` or an `ExternCppNode`), `self` receives `tier_ceil = Tier-2` and logs `PROOF_TRANSITIVE_TIER2` — it **cannot** unlock `[[assume]]`, `__restrict`, or elided checks across that boundary.
- **Recursive Helpers & Mutually Recursive SCCs:** Require `@max_depth(N)` (`1 <= N <= 32`, sum stack depth `<= 32` across mutual cycles, `0xA1` `top_keys` `"md"`, `RFC-013` §4); `ESBMC` checks call-graph SCC depth against `<= 32` (`MAX_DEPTH_EXCEEDED`). For any mutually recursive SCC `S`, `tier_ceil` follows the **conservative least fixed point** (initialized to `Tier-2`, never optimistic assumptions): `tier_ceil(S) = Tier-1` **iff** every `v ∈ S` verifies at `self_tier == Tier-1` under total SCC depth `<= 32` (no `ExternCppNode`/unverified `MiniModelNode`) **and** every external callee `c ∉ S` has `c.tier_ceil == Tier-1`; otherwise every `v ∈ S` is pinned to `Tier-2`.
- **Live Callee-Receipt Check on `.aib` Load:** Loading a cached `0xB1` receipt **MUST** re-verify that every recorded `[callee_id_b3, callee_tier]` matches the callee's **current live** `contract_hash`, `body_hash`, `u32_le(fp_reassoc_max_ulp)`, and `tier_ceil == Tier-1`; any drift or missing/demoted callee invalidates the caller's Tier-1 gate (`RECEIPT_HASH_MISMATCH` / `PROOF_TRANSITIVE_TIER2`).
- **`Handle<T>` Check Elision (`RFC-002` §4/§7.4):** `aion-codegen-*` may elide a generational slab lookup check inside a region **ONLY** when **both** hold: (1) `tier_ceil == Tier-1` proves initial validity (`h.generation != 0 && h.index < slab->cap && slab->gen[h.index] == h.generation`) **or** a dominating checked lookup succeeds, **and** (2) `ESBMC` + alias analysis prove the region contains **zero** `slab.free` / `slab.reset` calls on that slab. Otherwise emit `HANDLE_ELISION_UNSOUND` and retain runtime checks.

---

## 4. Tier-2 Fallback (`:fuzz-sanitized`), `:variants` Diff & Optimization Gates

### 4.1 Tier-2 Execution Harness & Linux `ASan` Memory Rule (`INFRA-001` §4†)
- **Trigger:** Any node that hits ESBMC `300 ms` solver timeout, `UNKNOWN`, nonlinear loop exhaustion, or depends on a Tier-2 callee.
- **Execution (`>= 100,000` runs, `<= 250 ms`):** In-memory `libFuzzer` + `ASan`/`UBSan` harness comparing implementation against `:scalar-oracle` (deterministic seed from `AION_WAVE_SEED`). `T08` §5.2 measured **`11.4 ms`** for `100,000` `ASan`/`UBSan` runs (`21.9x` headroom vs `250 ms`). Cold `clang 23.1.8` harness compilation (`309.5 ms`) is amortized via precompiled stub objects in `/opt/aion-build/obj/`.
- **Linux `ASan` `RLIMIT_AS` Rule:** Because `ASan` reserves `~16–20 TiB` of virtual shadow space on x86_64, Tier-2 (`fuzz_tier2`) and `ffi_quarantine` lanes **omit** a `2–4 GiB` `--as` limit and enforce physical memory via cgroup `memory.max`, runner RSS watchdog (`4 GiB` `fuzz_tier2` / `2 GiB` `ffi_quarantine`), and `ASAN_OPTIONS=detect_leaks=1:halt_on_error=1:hard_rss_limit_mb=4096` (`2048` for FFI).
- **Differential `:variants` Fuzz Gate, NaN Canonicalization & `*_strict` Bound (Contract 6):** Whenever `variants` is non-empty (or `MiniModelNode.quant != "none"`), `aion-verify` executes **`>= 100,000` edge-case differential batches** against `:scalar-oracle` (mandatory edge vectors: `N ∈ {0, 1, warp-1, warp, warp+1, unaligned}`, `-0.0`, `+0.0`, min/max subnormals, `±Inf`, canonical `qNaN`/`sNaN`, `INT_MIN`, `INT_MAX`, `u64::MAX`). Under `:fp :strict`: core IEEE-754 ops require bit-exact `0` ULP parity (incl. `-0.0` sign bit and subnormals); because x86, ARM64 NEON, PTX, and SPIR-V differ on raw NaN payload propagation, **`sNaN` inputs are quieted and all produced NaNs are normalized to canonical quiet `NaN`** (`0x7fc00000` `f32` / `0x7ff8000000000000` `f64`) at cross-ISA/oracle comparison boundaries (exact bit patterns remain preserved for `bitcast`/`FpConst`/`PatLit`). The 9 libm-independent `*_strict` transcendentals (`fexp_strict`, `fexp2_strict`, `flog_strict`, `flog2_strict`, `fsin_strict`, `fcos_strict`, `ftan_strict`, `fpow_strict`, `fatan2_strict`) follow `SPEC-001` §6's deterministic **`<= 1 ULP`** polynomial bound across compilers/ISAs. Under proved `:fp :reassociative`: `observed_ulp <= VariantEntry.max_ulp <= Policy.fp_reassoc_max_ulp`. Mismatches emit `ORACLE_DIFF_MISMATCH` and persist `receipts/repro_<blake3>.aib`.

### 4.2 Proof-Gated `:fp :reassociative` Law (Contract 3)
- Default is **IEEE-754 `:fp :strict`** across every backend: `ESBMC --floatbv`, C++23 `-ffp-contract=off -frounding-math`, Rust (no fast-math), `cuda-sm120` `--fmad=false --ftz=false --prec-div=true --prec-sqrt=true`, `slang-spirv` `NoContraction`/`DenormPreserve`/`SignedZeroInfNanPreserve`, and `MXCSR FTZ=0,DAZ=0`.
- **`:fp :reassociative`** (FMA contraction, tree reductions, `SPEC-GPU-HYBRID` §8 Law 2 chunk partial reductions) is **permitted ONLY when**: (1) `tier_ceil == Tier-1` with a valid `0xB1` receipt binding `u32_le(fp_reassoc_max_ulp)`; **and** (2) `ESBMC --floatbv` proves all inputs, intermediates, and outputs are finite and non-NaN. Otherwise `aion-ir` rejects with `FP_REASSOC_UNPROVED` and forces `:fp :strict` (`fp_reassoc_max_ulp == max_ulp == 0`).

### 4.3 Hard `tier_ceil` Optimization-Gate Matrix (`EXIT_UNPROVED_ASSUME = 41`)
> **Inviolable Contract 6 Law:** Codegen queries `tier_ceil` — **never** `self_tier` alone. Any emitted `[[assume]]`, `__builtin_assume`, `__builtin_unreachable()`, or `__restrict` on a node with `tier_ceil == Tier-2` fails the wave with **`EXIT_UNPROVED_ASSUME = 41`** (`UNPROVED_ASSUME_FORBIDDEN`).

| Codegen / Optimization Feature | `tier_ceil == Tier-1` (`0xB1` Valid) | `tier_ceil == Tier-2` (`0xB2` / Fallback) |
| :--- | :--- | :--- |
| `[[assume(...)]]` / `__builtin_assume` | Allowed for proved clauses | **STRICTLY FORBIDDEN** (`EXIT_UNPROVED_ASSUME=41`) |
| `__restrict` / alias elision | Allowed (paired w/ shadow `rustc`) | **STRICTLY FORBIDDEN** (keep aliasing-safe) |
| Bounds, shifts `>= W` & `div_s`/`rem_s`/`overflow=trap` | Elidable when proved unreachable | **`__builtin_trap()` / checked ops active** (C++/Rust/GPU, §3.2) |
| `Handle<T>` lookup check | Elidable iff §3.4 (1) AND (2) proved | **Full `index < cap && gen == h.gen` trap** |
| `assert(e);` (`for_lanes`: masked) | `[[assume(!active_mask \|\| e)]]` or elide | `if (active_mask && !e) __builtin_trap();` |
| `unreachable();` | `__builtin_unreachable()` | `__builtin_trap()` |
| Post-loop `inv && (!cond \|\| broke)` | Allowed (proved inductively) | **Forbidden** (zero `[[assume]]`) |
| `const_slot [min, max]` assumptions | Allowed (symbolically quantified) | **Forbidden** (runtime checks active) |
| `storage bounds(lo..hi)` | Dominating ingress check + downstream `[[assume]]` | **Ingress check -> `__builtin_trap()` only** |
| `:fp :reassociative` / tree reduce | Allowed iff finite non-NaN proved (§4.2) | **Forced `:fp :strict` (`max_ulp == 0`)** |
| `noexcept` / drop-trap elision | Allowed inside pure AION-to-AION capsules | Retain trap guards; `ExternCppNode` keeps `noexcept`/`catch(...)` + Win64 SEH (`__try`/`__except` -> `AionStatus::ERR_TRAPPED_EXC`) |

---

## 5. Proof Receipts (`0xB1`/`0xB2`), Hash Binding & Anti-Tampering

### 5.1 Canonical `BLAKE3-256` Receipt Preimages (`SPEC-001` §11, `RFC-010`)
Receipts use raw binary domain-separated **`BLAKE3-256`** digests (`CRC32` restricted to static opcode tables per Contract 1). `0xB3..0xB5` (`AutoUpgrade` chain, `SPEC-002` §4) are unchanged.

| Tag | Tier | Exact Binary Key Preimage | `.aib` `Tuple-CBOR` Metadata Fields (`canonical=True`) |
| :---: | :--- | :--- | :--- |
| **`0xB1`** | `:smt-proved` | `BLAKE3(0xB1 \|\| contract_hash \|\| body_hash \|\| u32_le(fp_reassoc_max_ulp) \|\| verifier_version)` | `["B1", key, tier_ceil, solver_id, solver_ver, vcc_gen, vcc_rem, solve_ms, goto_ms, [[callee_id_b3, callee_tier],..], flags]` (`~98 B` sample) |
| **`0xB2`** | `:fuzz-sanitized` | `BLAKE3(0xB2 \|\| contract_hash \|\| oracle_hash \|\| body_hash \|\| verifier_version)` | `["B2", key, runs, seed_u64, max_ulp_obs, exec_ms, asan_ubsan_ok, repro_hash\|null]` (`~52 B` sample) |

- **Cache Invalidation & `0xA4` ULP-Bypass Closure:**
  - Mutating **`0xA1` (`contract_hash`)** or **`0xA3` (`body_hash`)** invalidates both `0xB1` and `0xB2` and triggers transitive `tier_ceil` recomputation on all callers (plus live callee-receipt re-verification on `.aib` load, §3.4).
  - Mutating **`0xA2` (`oracle_hash`)** invalidates `0xB2` (and forces re-fuzzing of all `:variants`).
  - Mutating **`0xA4` (`policy_hash`)** preserves `0xB1` **except** `fp_reassoc_max_ulp` (cryptographically bound via `u32_le(fp_reassoc_max_ulp)` inside `0xB1`!) and `VariantEntry.max_ulp <= fp_reassoc_max_ulp`.
  - Mutating **`adv`** (`intent`, `provenance`, `@ext`, `@deprecated`) never invalidates receipts or triggers recompiles.
- **Anti-Spec-Tampering & Role ACLs (Contract 9):** `Architect` owns `0xA1`/`0xA2`/`@contract_ext`. `Silicon Specialist` mutates only `0xA3`/`0xA4` (`effects`, `requires`, `ensures`, `scalar_oracle`, `fp`, `max_depth` locked; `EXT_CONTRACT_TAMPER` / `CONTRACT_HASH_MISMATCH`). `Adversarial Breaker` is read-only over ASTs and contributes counterexample seeds that invalidate weak `0xB2` receipts.
- **Contract 11 Cross-DLL Binding:** `aion_capsule_handshake_v1` verifies `contract_hash`, `lang_epoch`, and `isa_mask` at boot (`<=2ms`). `MigrateDecl` activation requires a valid `0xB1` or `0xB2` receipt (`MIGRATE_RECEIPT_MISSING`, `RFC-014` §5.2). Cross-DLL trampolines never assume unproved caller pointers and always decrement the atomic Epoch Quiescent Counter in the **caller-side trampoline AFTER callee return** (`RFC-011` §3.1.4).

---

## 6. `RFC-011` Harmony, Contract 9 Diagnostics & `v0.2` Exit Gates

### 6.1 Codec, `SafeRelPath` & Contract 10 Bounds Alignment
- **Codecs:** Source uses `C1t_cc` braced `.aion` (`pure_expr` enforces `:fp :strict` and bans `?`/`return`/`break`/`continue`/`assert`/`unreachable`). Internal IPC uses `B2`. MCP **MUST** use `B2-obj` Draft 2020-12 `json_schema` (unconstrained `{"type":"string"}`, `additionalProperties: false`, zero `prefixItems`, `<= 100 µs/tok`) + post-parse `aion-ir` validation of `effects`, `fp`, `RESERVED_CONTRACT_KEYS` (`68`), and `role` ACLs. Receipt caches serialize as deterministic `.aib` `Tuple-CBOR` (`canonical=True`, blob `<= 64 MiB`, depth `<= 64`, array `<= 65536`, map `<= 64`, no indefinite lengths/duplicate keys).
- **Hard Bounds & Safe Open:** AST depth `<= 64`, node tokens `<= 2048` (target `150–400`), per-node & per-line `<= 32 KiB`, `<= 512` lines/node, `unroll <= 16`, `@max_iters <= 65536`, `@max_depth <= 32`, `ByteLit <= min(4096 B, 2048 tok)`. `.aib` receipt stores and `.ect` tapes open via `SafeRelPath` (`O_NOFOLLOW | RESOLVE_BENEATH`, `fstat` `S_ISREG && st_nlink == 1`, `0600`; Windows `FILE_FLAG_OPEN_REPARSE_POINT`). Zero secrets, env vars, or host paths in receipts or diagnostics.

### 6.2 Contract 9 Diagnostics (`12` Codes, `<= 250` UTF-8 B, 4-Step Trim)
All 12 codes emit the 5-key compact JSON envelope (`error_code`, `minimal_counterexample_inputs`, `node_id`, `suggested_ast_repair_op`, `violated_clause_idx`), `encode_bytelit`-escaped (`<= 24` UTF-8 B/val), `SPEC-002` §6 4-step trim, and enum-closed **`suggested_ast_repair_op <= 16` UTF-8 B** (verified live in Python: `12/12` untrimmed max **`214 B`**, adversarial escaped step-4 trimmed **`188 B`**, all printable ASCII; raw ESBMC/libFuzzer/ASan/clang walls stripped):

| `error_code` | `clause` | `suggested_ast_repair_op` | Trigger |
| :--- | :---: | :--- | :--- |
| `EFFECT_ESCALATION` | `2` | `widen_fx_set` | `effects(callee) ⊄ effects(caller)` |
| `EFFECT_PURE_CONFLICT` | `0` | `drop_pure_tag` | `"pure"` combined with another effect |
| `CAPABILITY_MISSING` | `1` | `pass_cap_ctx` | External effect missing `AionCapCtxV1` field |
| `EFFECT_TAPE_MISMATCH` | `3` | `rerecord_ect` | `--replay-tape` ordinal/op/`arg_b3` mismatch |
| `PROOF_TIMEOUT_DEMOTED` | `0` | `split_or_fuzz` | ESBMC solve `>300 ms` or `UNKNOWN` -> Tier-2 |
| `PROOF_CONTRACT_VIOLATION` | `1` | `fix_postcond` | ESBMC `FAILED` VCC on pre/post/assigns/overflow |
| `PROOF_TRANSITIVE_TIER2` | `2` | `keep_trap_guard` | Compositional caller references Tier-2 callee |
| `UNPROVED_ASSUME_FORBIDDEN` | `0` | `replace_w_trap` | `[[assume]]`/`__restrict` emitted at `tier_ceil==2` |
| `FP_REASSOC_UNPROVED` | `0` | `set_fp_strict` | `:reassociative` lacks finite non-NaN `0xB1` proof |
| `ORACLE_DIFF_MISMATCH` | `1` | `fix_variant_op` | `:variant` exceeds `0` / `max_ulp` vs `:scalar-oracle` |
| `HANDLE_ELISION_UNSOUND` | `2` | `keep_gen_check` | `Handle<T>` elision lacks init/no-free proof |
| `RECEIPT_HASH_MISMATCH` | `0` | `reverify_node` | `0xB1`/`0xB2` digest mismatch or tampered cache |

### 6.3 `v0.2` Verification Matrix & WSL2 Silicon Constraints
| Gate | Tooling / Container Constraint | Pass Criterion |
| :--- | :--- | :--- |
| Two-stage `.goto` `ESBMC` | Stage A `--output-goto` (BLAKE3-cached) + Stage B `env -i` `--binary` (`--bitwuzla --floatbv --overflow-check --unsigned-overflow-check`, `prlimit 8 GiB --cpu=1 / 300ms`) | `<300 ms`/node Stage B on `50`-node `.aic` capsule (`T08` §7.5) |
| Tier-2 fallback & `:variants` fuzz | Precompiled `ASan`/`UBSan` + `libFuzzer` (no `--as`, RSS `<=4 GiB`, `<=250 ms`) | `>=100k` runs vs `:scalar-oracle`; canonical `qNaN`, `0` ULP core / `<=1 ULP` `*_strict` |
| Zero Tier-2 `[[assume]]` audit | Static IR + emitted C++23 scan (`INFRA-001` §9) | `0` leaks on `tier_ceil==Tier-2` (`EXIT_UNPROVED_ASSUME=41`) |
| `Handle<T>` & Effect Suite | `shadow_rustc` (`4 GiB`) + `ESBMC` + `AionCapCtxV1` `--record-tape` | `0` escapes/escalations; deterministic `.ect` replay |
| Zen 4 CPU Micro-Arch | `llvm-mca -mcpu=znver4` + `libhwloc` | Zero unexpected spill regressions under Tier-1 vs Tier-2 |
| CUDA `sm_120` Parity | `nvcc -ccbin /usr/bin/g++-13 -arch=sm_120 --fmad=false --ftz=false` | `AION_CUDA_TEST_MEM_CAP_MB=1536`; `0` leaks `>1 MiB` |
| Vulkan `SPIR-V` & ARM64 NEON | `spirv-val --target-env spv1.5` (`llvmpipe`); `qemu-aarch64` | `0` validation errors; bit-exact `:fp :strict` parity |
| Dual-Compiler & FFI Quarantine | `proptest_dual` (`>=10k` ASTs); `ffi_quarantine` (`ASan`/`UBSan`, RSS `<=2 GiB`) | Bit-exact `clang++ 23` vs `rustc 1.101.0`; `0` canary traps |

### 6.4 Spawned Child Specs & Cross-Doc Reconciliation (On `/approve`)
- **Spawned Child Card — `SPEC-EFFECT-CAP-TAPE`:** Byte-exact `.ect` binary wire format for general external-effect replay (`io.fs`, `io.net`, `clock.read`, `ffi.external`), `BLAKE3-256` domain tags **disjoint from `0xA*..0xF6`** (specifically `0xA1..0xA4` AST, `0xB1..0xB5` receipts/`AutoUpgrade`, `0xC0..0xC4` stencils, `0xD0..0xD3` projections & diff-lift [`0xD2` `lift_receipt_hash`, `0xD3` `egglog_ruleset_hash`, `SPEC-DIFF-LIFT` §5.2], `0xE0..0xE3` `.art` `#34`, `0xF0..0xF2` `.afr` `SPEC-FLIGHT-RECORDER` `#35`, and `0xF4..0xF6` `RFC-005` §6 [`0xF4` `audit_entry_hash`, `0xF5` `idiom_record_hash`, `0xF6` `session_grant_mac`]; e.g., reserve unused `0xF8..0xFB`), `AionAbiV1` streaming API, and `SafeRelPath` test harness.
- **Cross-Doc Amendments (Pending Human `/approve`):**
  1. `docs/00_MASTER_CONTRACTS.md` Contract 6: clarify `300 ms`/node bounds **Stage B symex + SMT solving** (`--binary <capsule.goto>`, Stage A `--output-goto` amortized outside cap), mandate `--bitwuzla` default, `--unsigned-overflow-check` + `div_s`/`rem_s`/shift traps, `ExternCppNode`/`MiniModelNode` `Tier-2` floor, and transitive `tier_ceil` propagation (no silent `Slice` cap).
  2. `docs/00_MASTER_CONTRACTS.md` Contract 1/6 index: cross-reference `0xB1`/`0xB2` binary preimages (`SPEC-001` §11), `0xD2..0xD3` (`SPEC-DIFF-LIFT` §5.2), `0xE0..0xE3` (`.art`, `#34`), `0xF0..0xF2` (`.afr`, `#35`), and `0xF4..0xF6` (`RFC-005` §6) alongside future `.ect` tags (`SPEC-EFFECT-CAP-TAPE`, e.g., `0xF8..0xFB`).
- **Open for `kuncarous` `/approve`:** (1) Confirm `cvc5` offline deep-proof CI timeout (e.g., `15 s`/node, never interactive `300 ms` loop); (2) confirm default differential `:variants` iteration bump from `100k` to `1M` for release builds (`v1.0` gate).
