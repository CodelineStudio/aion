# SPEC-DIFF-LIFT: Semantic C++23/Rust Expression & Statement Patch Lifting

**Status:** Phase-A Specification (`Task #37`, `pipeline:spec`, `semver:minor`, `milestone:v0.2`, Round 2)
**Target Crates:** `crates/aion-ir`, `crates/aion-mcp`, `crates/aion-verify`, `crates/aion-codegen-cpu`, `crates/aion-codegen-accel`
**Contracts:** Primary lifting spec for **Contract 7** (one-way advisory diff re-ingestion); enforces Contracts 1–6, 8–11.
**Upstream / Siblings:** `RFC-004` (§6, §8), `RFC-011` (`C1t_cc`/`B2-obj`/`.aib`/`ByteLit`, Option A `lang_epoch=1`), `RFC-012` (`ConstDecl`/`NewtypeDecl`/`CalleeIdent`), `RFC-013` (hybrid `return`/`?`/`rebind`/loop proofs/shadow `rustc`), `SPEC-001` (§3–§7, §10–§11), `SPEC-002` (§6 4-step trim), `SPEC-PROJECTION-DIAG-MAP` (`#38`).
**Verifier:** `/tmp/verify_spec_diff_lift.py` (`cbor2`, `blake3`, `llguidance 1.11.0`, `ESBMC 8.9.0`).

---

## 1. Scope, Core Invariants & Non-Goals

`SPEC-DIFF-LIFT` extends `RFC-004` §6.1 `ingest_human_diff` beyond literal and policy-constant lifts to **deterministic, equivalence-checked lifting of C++23 (`--lang=cpp23`) and Rust (`--lang=rust`) expression and statement patches** edited on read-only `0444` projection views back into canonical `C1t_cc` `.aion` AST (`11` decls, `28` expr/atom tags, `lang_epoch = 1`).

1. **One-Way Advisory Law (Contract 7):** Lifted patches **never** write directly to canonical `.aion` files. Output is strictly a staged `APPLIED_CANDIDATE` (`C1t_cc` + `B2-obj` delta) gated by full verification, an `ADVISORY_NOTE_ONLY` guide to the canonical `ast_path`, or a `REJECTED` Contract 9 diagnostic (`<= 250` UTF-8 B).
2. **Exact-Span Determinism:** Every modified line/column MUST lie inside a mapped, non-`gen_only` `.aion.map.json` (`0xD1`) half-open UTF-8 byte span `[out_col_start, out_col_end)` (`RFC-004` §4.2) verified against `base_proj_hash` (`0xD0`) and `a1..a4`. Sub-line column-span isolation permits editing an `0xA3` expression sub-span without unlocking surrounding `gen_only` tokens; fuzzy or heuristic matching is banned.
3. **Fail-Closed Non-Invertibility:** Edits touching `gen_only` lowering glue (`__ret`, `__ret_init`, `__returning`, `__exit:`, `do/while(false)`, `break '__exit`, `AionDropFn`, `MXCSR`/`VZEROUPPER`, `AionCalibTable`), raw SIMD/GPU intrinsics, inline asm, macros, templates, `unsafe`, STL, exceptions, or RTTI return `ADVISORY_NOTE_ONLY` (`DIFF_NON_INVERTIBLE_LOWLEVEL`) or `REJECTED` — never speculative decompilation.
4. **Zero Semantics / UB Laundering (Contracts 3, 6):** Lifting forbids implicit integer widening, signed UB overflow, `From` coercions, bare Rust `f32::min`/`f32::max`, auto-FMA (`a * b + c` -> `fma`), `return`/`break`/`continue`/`?` in `for_lanes` or `pure_expr`, and **all Tier-2 `[[assume]]` / `__builtin_assume` / `__builtin_unreachable()` / `__restrict` / `:fp :reassociative`** emission (`fp_reassoc_max_ulp = 0`).
5. **Anti-Spec-Tampering & Role ACLs (Contracts 1, 9):** `actor_role` derives solely from the authenticated MCP session credential (never caller JSON). `breaker` is rejected immediately; `specialist` is blocked from any hunk lifting into `0xA1` (`contract_hash`) or `0xA2` (`oracle_hash`); `human`/`architect` edits to `0xA1`/`0xA2` emit approval-gated RFC proposals.
6. **Untrusted Input & Safe File I/O (Contract 10, `RFC-011` §1.2):** Reject (never strip) NUL, C0/C1 (except `\n`), bidi overrides (`U+202A..202E`, `U+2066..2069`), lone surrogates, tabs (`0x09`), and CRLF. Sidecars and staging buffers enforce `SafeRelPath` + POSIX `openat2(O_NOFOLLOW, RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)` + `fstat(S_ISREG && st_nlink == 1)` (Windows: `FILE_FLAG_OPEN_REPARSE_POINT`).
7. **Non-Goals:** Legacy C/C++ codebase assimilation (`RFC-006`), SIMD/PTX/SPIR-V intrinsic decompilation, compiler diagnostic scraping (`SPEC-PROJECTION-DIAG-MAP` `#38`), cross-DLL ABI changes (Contract 11), or auto-promoting `0xA1`/`0xA2` without human `/approve`.

---

## 2. Six-Stage Lifting Pipeline

```mermaid
flowchart LR
  H["Validated Hunk (RFC-004 §6.1)"] --> S1["S1: Span & Mode Gate"]
  S1 --> S2["S2: Sandboxed AST Parse (libclang / syn)"]
  S2 --> S3["S3: Bounded Tree Diff (old vs new AST)"]
  S3 --> S4["S4: Inverse Lowering -> C1t_cc AST"]
  S4 --> S5["S5: egglog / SMT / Oracle Equiv Gate"]
  S5 --> S6["S6: Stage & Verify (aion-ir + rustc + ESBMC/100k)"]
  S6 --> OUT["APPLIED_CANDIDATE | ADVISORY_NOTE_ONLY | REJECTED"]
```

| Stage | Component / Tooling | Input -> Output | Hard Cap / Failure Mode |
| :---: | :--- | :--- | :--- |
| **S1** | `aion-ir` span & ACL resolver | `unified_diff` + `.aion.map.json` (`0xD1`) -> isolated `(ast_path, hash_slot, old_src, new_src)` | Rejects stale `0xD0`, banner/`#line`/`/* @aion: */` tamper, any edit touching `gen_only` byte spans (sub-line `[out_col_start, out_col_end)` isolation), `> 64 KiB` / `> 32` hunks / `> 512` lines |
| **S2** | C++23: `libclang-23.1.8` (virtual TU); Rust: `syn 2` (in-memory tokens) | Isolated subtree + minimal decl stubs -> typed AST pair `(T_old, T_new)` | Zero host `#include`, zero macro/proc-macro exec; `<= 4096` AST nodes, depth `<= 64`, `<= 500 ms` C++ / `<= 250 ms` Rust (`LIFT_PARSE_ERROR`, `LIFT_PREPROC_OR_MACRO`) |
| **S3** | Bounded GumTree-style structural tree diff | `(T_old, T_new)` -> minimal edit script `ops[]` anchored on mapped spans | `<= 8192` diff steps, `<= 64` emitted AST ops (`LIFT_CAP_EXCEEDED`) |
| **S4** | Closed inverse lowering matrix (§3) + `aion-ir` true-linear gate | `ops[]` + base node context (`fp`, `effects`, `tier`, `in_for_lanes`) -> candidate `C1t_cc` / `B2-obj` AST | Rejects non-invertible/UB/FFI/intrinsic/implicit-cast nodes & live true-linear early exits (`RFC-013` §2.4; `LIFT_UNSUPPORTED_CONSTRUCT`, `LIFT_FP_SEMANTICS_MISMATCH`, `LIFT_IMPLICIT_CAST_OR_UB`, `LIFT_UNSAFE_OR_FFI_EDIT`) |
| **S5** | `egglog` e-graph + `ESBMC 8.9.0` / `>=100k` oracle (§4) | `(old_ast, new_ast, lift_mode)` -> `equiv_status` + `0xD2`/`0xD3` digests | `refactor_equiv` fails closed on counterexample/timeout (`LIFT_EQUIV_COUNTEREXAMPLE`, `LIFT_EQUIV_TIMEOUT`); never auto-downgrades to `intent_change` |
| **S6** | `aion-ir` (true-linear/borrow) + shadow `rustc 1.101.0` + `ESBMC 8.9.0` / `>=100k` `ASan`/`UBSan` | Candidate AST -> atomic staging file (`O_CREAT\|O_EXCL\|O_NOFOLLOW` + `fsync`) | `prlimit --as=4G` `rustc`, `8G/300 ms` `ESBMC`, `<= 250 ms` fuzz; zero Tier-2 `[[assume]]`/`__builtin_unreachable()`/`__restrict`/`:reassociative` (`TIER2_ASSUME_LEAK`); transitive `tier_ceil` check; `<= 2048` tok, `<= 32 KiB`/node |

- **Virtual TU Construction (S2):** For C++23, `libclang` receives the target function/statement wrapped in a synthetic unsaved buffer containing **only** forward-declared `Struct`/`Enum`/`NewtypeDecl`/callee prototypes synthesized from canonical `.aion` deps — never reading filesystem headers (`-nostdinc++ -fno-exceptions -fno-rtti -std=c++23 -Werror=implicit-function-declaration`). For Rust, `syn 2` parses strictly tokens with `proc_macro2` isolated (zero `rustc` invocation, zero `include!`, zero `macro_rules!`).
- **Ingest-Only Sugar Normalization (S4):** Lifted `?` and `rebind` normalize identically to `RFC-013` §1.2 before hashing (`Match` + `Return` for `?`; fresh SSA `Let` `__rb_<x>_<k>` with 1-based pre-order ordinal `k` per base ident `x`, `len <= 128 B`; user `__*` banned via `RESERVED_KEYWORD_BINDING`).

---

## 3. Closed C++23 & Rust Inverse Lowering Matrix

### 3.1 Liftable Expression & Statement Patterns (`0xA3` Unless Noted)

| Canonical AION AST | Accepted C++23 Projection Pattern | Accepted Rust Projection Pattern | Soundness Guard / Rejection |
| :--- | :--- | :--- | :--- |
| `ScalarAlu` (arith, `overflow=trap`) | `__builtin_{add,sub,mul}_overflow(a,b,&r)` + `if (ovf) __builtin_trap();` | `a.checked_{add,sub,mul}(b).unwrap_or_else(\|\| abort())` | Plain signed `+ - *` without overflow check rejected (`LIFT_IMPLICIT_CAST_OR_UB`); explicit `wrap`/`sat` helpers map to `alu::*` |
| `ScalarAlu` (`div_s`/`rem_s`/`shl`/`shr_*`) | Explicit `b==0 \|\| (a==INT_MIN && b==-1)` or `amt>=W` trap guard | Explicit guard + `.checked_{div,rem}` / `.checked_{shl,shr}` | Unguarded div/rem/shift rejected (`LIFT_IMPLICIT_CAST_OR_UB`) |
| `ScalarAlu` (`fadd`/`fsub`/`fmul`/`fdiv`) | `a + b`, `a * b + c` (no auto-FMA!) under `-ffp-contract=off` | `a + b`, `a * b + c` (strict IEEE-754) | `a * b + c` **never** lifts to `fma` under `:fp :strict` |
| `ScalarAlu` (`fma`/`fms`/`fnma`/`fnms`) | `std::fma(a,b,c)` / `__builtin_fma*(a,b,c)` | `a.mul_add(b, c)` (single-rounding) | Rejects fused ops substituting for `a*b+c` in `:strict` (`LIFT_FP_SEMANTICS_MISMATCH`) |
| `ScalarAlu` (`fmin`/`fmax`) | Canonical `aion_ieee_min_num`/`max_num` helper | Canonical `aion_ieee_min_num`/`max_num` helper | Bare Rust `f32::min`/`f32::max` rejected (`-0.0`/NaN mismatch) |
| `ScalarAlu` (`fp_to_int*`) | `isnan`/`isfinite`/range float guard + trap (or `sat`: NaN->`0`) | Explicit float-domain guard + trap (or `sat`: NaN->`0`) | Bare `static_cast<int>(f)` / `f as i32` rejected (`LIFT_IMPLICIT_CAST_OR_UB`) |
| `FpConst` / `ByteLit` | `std::bit_cast<F>(uintN_t{0x...u})` / `static constexpr uint8_t[]` | `F::from_bits(0x...)` / `b"..."` | Exact bit width (`f16`/`bf16`=4, `f32`=8, `f64`=16 hex); `ByteLit <= min(4096 B, 2048 tok)` |
| `Let` / `rebind` | `const T x = v;` (`mut`: `T x = v;`) / `const T __rb_<x>_<k> = v;` | `let x: T = v;` (`let mut`) / `let __rb_<x>_<k>: T = v;` | 1-based pre-order `k` per `x`, `len <= 128 B`; user `__*` banned (`RESERVED_KEYWORD_BINDING`); no shadowing (`SHADOWED_BINDING`); banned on params/loop/contract vars (`ILLEGAL_REBIND`); syncs `RFC-004` §3.1 `x__r1` -> `__rb_<x>_<k>` |
| `SetMut` (`@order`) | `t.f[i] = v;` (`field_index`) vs `t[i].f = v;` (`index_field`) | Disjoint `t.f[i] = v;` vs `t[i].f = v;` | Explicit `@order` inferred strictly from syntax; non-local needs `mem.arg_mut` |
| `If` / `Match` | `if`/`else if`/`else` chain (mapped from `Match` span) | Exhaustive `match` (no hiding catch-all) | C++ `switch` **rejected**; `If` branches must match exact type or `!` |
| `Return` / `?` (`stmt_block`) | **Sub-line span `e` only** in `__ret = e;` (`__ret_init = true; __returning = true; break;` locked `gen_only`) | **Sub-line span `e` only** in `break '__exit e;` / `match e { Ok(v)=>v, Err(e)=>break '__exit Err(e) }` | `[out_col_start, out_col_end)` isolates `0xA3` expr `e`; edits to `__ret`/`__ret_init`/`__returning`/`break;`/`do/while(false)`/`break '__exit`/`__exit:` return `ADVISORY_NOTE_ONLY` (`DIFF_NON_INVERTIBLE_LOWLEVEL`); `typeof(e)==outputs[0].type`; banned in `pure_expr`/`for_lanes` & while true-linear live |
| `ForRange` | Counted `for` loop (`step != 0`, `unroll <= 16`, no `wrap` step) | Counted `for`/`while` with checked arithmetic | Direction-aware guarded widened `@decreases` (`RFC-013` §3.2) |
| Bounded `while` (`Wh`) | `while (c)` preserving `@max_iters` `1..65536`, `@invariant`, `@decreases`, fuel `<= 16,777,216` | Same with explicit always-on trap fuel (never `debug_assert!`) | Bare `while`/`loop` rejected (`MAX_ITERS_CAP_EXCEEDED`); `?` banned in `while(c)` |
| `assert(e);` / `unreachable();` | `if (active_mask && !e) __builtin_trap();` (Tier-2) / `__builtin_trap();` | `assert!(...)` / trap (never `debug_assert!`) | Tier-2 `[[assume]]` / `__builtin_assume` / `__builtin_unreachable` / `__restrict` -> `TIER2_ASSUME_LEAK` |
| `ForLanes` lane stmt | Masked pure/disjoint `lane_stmt` (safe operand substitution) | Disjoint per-lane closure body | Bans `return`/`break`/`continue`/`?`/nested loops (`FOR_LANES_CTRL_FLOW`) & unmasked traps (`FOR_LANES_UNMASKED_ASSERT`) |
| `NewtypeDecl` wrap/raw | `Nt::wrap(x)` / `m.raw()` -> `Call` (`CalleeIdent`, `RFC-012` §3.1) | `Nt::wrap(x)` / `m.raw()` | Zero implicit conversion; `Nt::raw(m)` normalized/rejected |
| `Call` | Direct call matching declared prototype | Direct call matching declared prototype | Unknown callee, fn ptr, or effect escalation rejected (`ROUTE_EFFECT_ESCALATION`) |

*(Edits to `0xA1` clauses — `@requires`/`@ensures`, signatures, `ConstDecl`, `NewtypeDecl`, `StorageSchema` `bounds`/`transcode`, `const_slot`, `FnNode.@max_depth` — and `0xA2` `@oracle` classify as `0xA1`/`0xA2`, rejected for `specialist` with `LIFT_SLOT_DRIFT_DENIED` / `CONTRACT_HASH_MISMATCH` / `ORACLE_HASH_MISMATCH`.)*

### 3.2 Hard-Rejected Non-Liftable Constructs
- **Low-Level / Hardware:** Raw SIMD/GPU intrinsics (`_mm256_*`, `_mm512_*`, `sv*_f32`, `vld1q_*`, PTX, CUDA warp shuffles, SPIR-V), inline `asm`, unrolled loop copies, raw `AionCalibTable` / stencil immediates -> `ADVISORY_NOTE_ONLY` (`DIFF_NON_INVERTIBLE_LOWLEVEL`).
- **Preprocessor / Metaprogramming:** `#include`, `#define`, `#if`, `#pragma`, C++ templates/concepts/lambdas, Rust `macro_rules!`, `include!`, `cfg!`, proc macros -> `REJECTED` (`LIFT_PREPROC_OR_MACRO`).
- **Unsafe / ABI / Control Hazards:** `unsafe` blocks, raw pointers (`*T`, `void*`), `reinterpret_cast`, pointer arithmetic, `goto`, C++ `switch`, `try`/`catch`/SEH, `new`/`delete`/`malloc`/`free`/`Box`/`Vec`, STL/RTTI, `defer`/custom RAII destructors, atomics/MMIO, syscalls/I/O, edits crossing `ExternCppNode` trampoline TUs -> `REJECTED` (`LIFT_UNSAFE_OR_FFI_EDIT` or `LIFT_UNSUPPORTED_CONSTRUCT`).

---

## 4. `egglog` E-Graph Canonicalization & Equivalence Checking

Every `lift_human_diff` request declares an explicit `lift_mode` (`"refactor_equiv"` or `"intent_change"`). **Silent mode downgrade is forbidden**: if `"refactor_equiv"` fails to prove equivalence, the request fails closed (`LIFT_EQUIV_COUNTEREXAMPLE` or `LIFT_EQUIV_TIMEOUT`) and the caller must explicitly re-submit as `"intent_change"`.

### 4.1 `"refactor_equiv"` Proof Ladder (Strict Order)
1. **Tier A — `egglog` E-Graph Equality (`EQUIV_PROVED_EGGLOG`):**
   - Loads the canonical rule table hashed under **`0xD3` (`diff_lift_ruleset_hash`; distinct from `SPEC-EGGLOG-RULESET` `0xB6` `egglog_ruleset_hash`)**, enforcing **disjoint `strict_rules` vs `reassoc_rules` subsets** selected per node `fp` mode (`reassoc_rules` enabled **only** for Tier-1 `0xB1`-proved `:fp :reassociative` nodes). Saturates `(old_ast, new_ast)` in an isolated worker (`prlimit --as=2 GiB`, `<= 150 ms`, `<= 4096` e-nodes, `<= 16` iterations, `<= 128` rules).
   - Equivalence holds iff `find(old_ast) == find(new_ast)` within budget with zero cross-subset or prohibited rule firings.
2. **Tier B — `ESBMC 8.9.0` Bitwise + Trap-Set Equivalence (`EQUIV_PROVED_SMT`):**
   - Invoked when `egglog` returns `UNKNOWN` or hits node/iteration caps. Generates a symbolic `nondet_*()` harness asserting **trap-set and bit-exact equivalence**: `trapped_old(x) == trapped_new(x) && (!trapped_old(x) => bits(old(x)) == bits(new(x)))` (preserving `-0.0`, `qNaN`/`sNaN` payloads, subnormals, and exact trap domain across `overflow=trap`, `div_s`/`rem_s`, and shift traps) with `--floatbv --overflow-check --unsigned-overflow-check` and no `--no-unwinding-assertions` (`prlimit --as=8 GiB`, `300 ms`/node).
   - Failure emits `LIFT_EQUIV_COUNTEREXAMPLE` with `encode_bytelit`-escaped, `<= 24 B`-clamped inputs.
3. **Tier C — Differential Oracle Fuzz (`EQUIV_FUZZED_ORACLE`):**
   - Invoked **only** if `ESBMC` exceeds `300 ms` (never after a counterexample!). Runs `>= 100,000` `libFuzzer` + `ASan`/`UBSan` edge-case inputs (`NaN`, `-0.0`, `±Inf`, subnormals, `0`, `-1`, `INT_MIN`, `INT_MAX`, boundary lengths) checking trap-set and bit equality within `<= 250 ms`.
   - **Hard Law (Contracts 3 & 6):** Candidates certified via Tier C are forced to **Tier-2 (`:fuzz-sanitized`, `target_tier: "t2"`)**: **(a)** prohibit/strip `:fp :reassociative` -> force `:fp :strict` and reset `fp_reassoc_max_ulp = 0` (rejecting edits requiring `:reassociative` with `LIFT_FP_SEMANTICS_MISMATCH`); **(b)** strip `[[assume(...)]]`, `__builtin_assume`, **`__builtin_unreachable()`**, and `__restrict`, keeping `__builtin_trap()` active; and **(c)** recompute and propagate **transitive `tier_ceil = min(self_tier, min(callee_tier))`** (`RFC-013` §3.1) — demoting/re-emitting affected callers at `t2` in the staged delta rather than silently weakening callers.

### 4.2 Closed `:fp :strict` vs `:fp :reassociative` Rewrite Ruleset (`0xD3`)

`0xD3` partitions rewrite rules into **disjoint `strict_rules` vs `reassoc_rules` subsets** (`strict_ids ∩ reassoc_ids = ∅`). Tier-A loads strictly `strict_rules` for `:fp :strict` (default) or Tier-2 nodes; `reassoc_rules` are unlocked **only** on Tier-1 `:smt-proved` nodes with a valid `0xB1` finiteness/non-NaN proof and `fp_reassoc_max_ulp` bound.

| Rule Class | `strict_rules` (Default `:fp :strict` & Tier-2) | `reassoc_rules` (Tier-1 `:smt-proved` `:fp :reassociative` ONLY) |
| :--- | :--- | :--- |
| **Integer (`overflow=trap` / `wrap`)** | Commutativity `add`/`mul`/`band`/`bor`/`bxor` (same trap domain), `x + 0 -> x`, **`x & 0 -> 0` (`pure && non-trapping`: effect-free & total)**, `bnot(bnot(x)) -> x` | Same (no signed UB weakening) |
| **Boolean & Branch** | De Morgan, `lnot(lnot(p)) -> p`, `if(p){a}else{b}` <-> `if(lnot(p)){b}else{a}`, `select` parity (pure & non-trapping eager arms) | Same |
| **Pure `Let` / CSE** | Dead `Let` drop, alpha-rename, CSE (`let x=e in f(x,e)` <-> `let x=e in f(x,x)`), reorder — **all require `pure && non-trapping` `e`** | Same |
| **Floating-Point** | Bitwise `fneg(fneg(x)) -> x`, `fabs(fneg(x)) -> fabs(x)`, **`fadd`/`fmul` commutativity ONLY with proved NaN-canonicalization or proved non-NaN inputs** (matching Tier-B bitwise `qNaN`/`sNaN` law) | `a*b+c <-> fma(a,b,c)`, associativity/distributivity, tree reductions (bounded by `fp_reassoc_max_ulp` + `0xB1` proof) |
| **FORBIDDEN in `:strict`** | `a*b+c <-> fma`, `(a+b)+c <-> a+(b+c)`, `x*0 -> 0` (`NaN`/`-0.0`), `x-x -> 0` (`Inf`/`NaN`), `x/x -> 1` (`0`/`Inf`/`NaN`), `x+0 -> x` (`-0.0`), `fmin`/`fmax` payload swaps | Still **forbidden** to erase proved `NaN`/`Inf` finiteness preconditions or exceed `max_ulp` |

*(Empirical check in `/tmp/verify_spec_diff_lift.py`, reading `stdout + stderr`: `ESBMC 8.9.0 --floatbv` returns `FAILED` on `(a*b+c) == fmaf(a,b,c)`, widened `i32->i64` add commutativity returns `VERIFIED`, and dropping a trapping op `(1/x)&0 -> 0` returns `FAILED` under trap-set equivalence.)*

### 4.3 `"intent_change"` Mode
Skips `old == new` equivalence (permitting intentional constant/expression/loop changes inside `0xA3`/`0xA4`/`adv`), emits `equiv_status: "INTENT_CHANGE"`, and **still** runs full S6 verification (`aion-ir`, `shadow rustc`, Tier-1 `ESBMC` or Tier-2 `>= 100k` fuzz against `:scalar-oracle` / `@ensures`). `0xA1`/`0xA2` changes remain role-locked (§1.5).

---

## 5. MCP `B2-obj` Protocol Schema, Domain Tags (`0xD2`, `0xD3`) & Staging

### 5.1 Tool Contract (`lift_human_diff`, Called by `ingest_human_diff`)
Follows `RFC-011` §2.2: Draft 2020-12 `json_schema` with `additionalProperties: false`, unconstrained `type: string` (preserving `llguidance` string slicing), and strict post-parse validation in `crates/aion-ir` (zero `prefixItems`, zero `uniqueItems`). `actor_role` is bound from the authenticated MCP session, never the JSON body.

- **Request (`B2-obj`, verified schema len `632 B` via `llguidance 1.11.0`, `p99 = 49.93 µs/tok`):**
  `{base_hashes: {a1, a2, a3, a4}, base_proj_hash, intent_note?, lift_mode: "refactor_equiv"|"intent_change", node_id, sidecar_path, unified_diff}`
- **Response (`B2-obj`, verified schema len `1259 B` via `llguidance 1.11.0`, `p99 = 36.72 µs/tok`):**
  `{status: "APPLIED_CANDIDATE"|"ADVISORY_NOTE_ONLY"|"REJECTED", node_id, equiv_status: "EQUIV_PROVED_EGGLOG"|"EQUIV_PROVED_SMT"|"EQUIV_FUZZED_ORACLE"|"INTENT_CHANGE"|"NONE", target_tier: "t1"|"t2"|"none", affected_slots: ("0xA1"|"0xA2"|"0xA3"|"0xA4"|"adv"|"gen_only")[], target_ast_paths: string[], requires_approval: bool, candidate_c1t_cc?, lift_receipt_hash?, minimal_diff_ops?: 0..64, diag?}`
  *(When `status == "REJECTED"`, `diag` strictly satisfies the 5-field Contract 9 schema `<= 250` UTF-8 B.)*

### 5.2 Cryptographic Domain Tags (`0xD2`, `0xD3`) & Atomic Staging
Reserved disjoint from `0xA1..0xA4`, `0xB1..0xB5`, `0xC0..0xC4`, and `RFC-004`'s `0xD0..0xD1` (all raw 32-byte digests, not hex ASCII):
- `diff_lift_ruleset_hash` = `BLAKE3-256(0xD3 || cbor_canonical({strict_rules, reassoc_rules}))` *(distinct from `SPEC-EGGLOG-RULESET` `0xB6`)* *(disjoint subsets)*
- `lift_receipt_hash` = `BLAKE3-256(0xD2 || u32_le(lang_epoch) || base_proj_hash || sidecar_hash || blake3(unified_diff) || old_0xA3 || new_0xA3 || u8(equiv_mode) || ruleset_hash_or_zero32)`
  *(`equiv_mode`: `0=refactor_equiv/egglog`, `1=refactor_equiv/smt`, `2=refactor_equiv/fuzz`, `3=intent_change`; `ruleset_hash_or_zero32` is `0^32` for `intent_change`.)*
- **Atomic Staging:** `APPLIED_CANDIDATE` writes canonical `C1t_cc` text + sidecar receipt under `target/aion-staging/<node_id>.<lift_receipt_lo16>.aion` via `O_CREAT | O_EXCL | O_NOFOLLOW` (`0600`), `fsync`, and atomic `rename` upon explicit promotion — preserving untouched canonical `.aion` sources on any failure or unapproved `0xA1`/`0xA2` proposal.

---

## 6. Security Hardening, Sandbox Isolation & Contract 10 Bounds

| Surface / Resource | Static Bound | Sandbox / Isolation Mechanism |
| :--- | :---: | :--- |
| `unified_diff` payload | `<= 64 KiB`, `<= 32` hunks, `<= 512` changed lines | Pre-DOM cap; `SafeRelPath` on `---`/`+++` & `sidecar_path` |
| `libclang-23.1.8` parse worker | `<= 4096` AST nodes, depth `<= 64`, `<= 500 ms` | `prlimit --as=2 GiB --cpu=1`; virtual unsaved TU only; `-nostdinc++ -fno-exceptions -fno-rtti`; zero disk includes/macros |
| Rust `syn 2` parse worker | `<= 4096` AST nodes, depth `<= 64`, `<= 250 ms` | `prlimit --as=1 GiB`; pure token parse; zero `rustc`/proc-macro/`build.rs`/`include!` |
| Tree diff (`GumTree`-bounded) | `<= 8192` steps, `<= 64` emitted AST ops | Deterministic total order tie-breaking on `(span_start, kind)` |
| `egglog` e-graph worker | `<= 4096` e-nodes, `<= 16` iters, `<= 128` rules, `<= 150 ms` | `prlimit --as=2 GiB`; no I/O, no external solvers, fixed `0xD3` ruleset |
| `ESBMC 8.9.0` equiv / S6 verify | `<= 300 ms`/node, no `--no-unwinding-assertions` | `prlimit --as=8 GiB`, `--floatbv --overflow-check --unsigned-overflow-check` |
| Shadow `rustc 1.101.0` (S6) | `<= 1500 ms`, `prlimit --as=4 GiB` | `--edition=2024 --emit=metadata -D unsafe_code -D unused_must_use`, tmpfs `$SHADOW_TMP` |
| Tier-2 differential fuzz (S6/S5C) | `>= 100,000` runs, `<= 250 ms` | In-memory `libFuzzer` + `ASan`/`UBSan`; zero `[[assume]]`/`__builtin_unreachable()`/`__restrict`/`:reassociative` (`fp_reassoc_max_ulp=0`) |
| Lifted candidate node | `<= 32 KiB`/node & line, `<= 512` lines, `<= 2048` tok | Inline `ByteLit <= min(4096 B, 2048 tok)`; externalize larger LUTs to `.aib` |
| Diagnostic JSON payload | `<= 250` UTF-8 B | Contract 9 5-field JSON + `encode_bytelit` + `SPEC-002` §6 4-step trim |

- **True-Linear & Borrow Soundness (`aion-ir` + Shadow `rustc`, `RFC-013` §2.4):** Shadow `rustc 1.101.0` (`-D unsafe_code -D unused_must_use`) uses **affine NLL** and CANNOT catch silent drops of live `#[must_use]` `RingSlot<'r, T>`, `DmaFence<'r>`, `Linear<T>`, or cross-DLL `ForeignOwned<'lib, T>` (`AionDropFn`) on early `return`/`?`/`break`/`continue`/`unreachable()`, `let _ = ...`, `drop()`, or `forget()`. Therefore, S4/S6 **MUST** run `aion-ir`'s true-linear exit checker alongside shadow `rustc`: banning early exits/drops while linear tokens are live unless consumed (`submit`/`wait`/`drop_with`) on **every** CFG exit path (`LINEAR_USE_AFTER_MOVE`, `RING_SLOT_STILL_IN_FLIGHT`, `FFI_CROSS_CRT_FREE`), preserving `(drop_fn, ctx_param)` / `'lib` pairing on `ForeignOwned<'lib, T>`, enforcing `:epoch-arena` `reset(&mut self)` borrow blocking (`E0499`/`E0502`), and checking `E0381` definite return + `E0277` `assert_send_sync`.
- **Zero Shell / Prompt Injection:** Raw `unified_diff` bytes are never interpolated into shell strings, compiler flags, or unvalidated LLM prompts. Counterexamples escape non-printables/quotes/bidi via ASCII-safe `encode_bytelit` clamped to `<= 24` UTF-8 B.
- **Cross-DLL Hygiene (Contract 11):** Any hunk modifying `ExternCppNode` trampoline TUs (`-fexceptions` POSIX / `/EHa` or SEH Win64), `AionAbiV1` handshakes, `AionDropFn`, or caller-side Epoch Quiescent Counter code is hard-rejected (`LIFT_UNSAFE_OR_FFI_EDIT`).

---

## 7. Contract 9 Diagnostic Codes (`<= 250` UTF-8 B, 4-Step Trim)

Reuses `RFC-004` §7.2 (`STALE_PROJECTION_BASE`, `DIFF_CAP_EXCEEDED`, `DIFF_TAMPERED_BANNER`, `DIFF_UNMAPPABLE_HUNK`, `DIFF_NON_INVERTIBLE_LOWLEVEL`, `PROJECTION_PATH_ESCAPE`, `SIDECAR_HASH_MISMATCH`, `TIER2_ASSUME_LEAK`) and `RFC-002`/`RFC-011`/`RFC-013` codes (`CONTRACT_HASH_MISMATCH`, `ORACLE_HASH_MISMATCH`, `SHADOWED_BINDING`, `RESERVED_KEYWORD_BINDING`, `ILLEGAL_REBIND`, `FOR_LANES_CTRL_FLOW`, `FOR_LANES_UNMASKED_ASSERT`, `UNINITIALIZED_RETURN`, `MAX_ITERS_CAP_EXCEEDED`, `PURE_EXPR_VIOLATION`, `ARITH_OVERFLOW_TRAP`, `LINEAR_USE_AFTER_MOVE`, `RING_SLOT_STILL_IN_FLIGHT`, `FFI_CROSS_CRT_FREE`).

Adds **10 `SPEC-DIFF-LIFT` codes** (verified in `/tmp/verify_spec_diff_lift.py` with `128 B` `node_id` + adversarial `\x00\x1b\"\u202e\r\t\\` counterexample; `norm max=179 B`, `adv max=250 B`, 4-step trim guarantees `<= 250` UTF-8 B):

| `error_code` | Trigger | `suggested_ast_repair_op` | Live `norm` / `adv` B |
| :--- | :--- | :--- | :---: |
| `LIFT_PARSE_ERROR` | Subtree fails `libclang` or `syn` isolated parse | `fix_syntax_in_hunk` | `164 / 241 B` |
| `LIFT_UNSUPPORTED_CONSTRUCT` | Construct outside §3.1 closed matrix | `edit_canonical_aion_src` | `179 / 201 B` |
| `LIFT_PREPROC_OR_MACRO` | `#include`/`#define`/`#pragma`/template/macro in hunk | `remove_macro_or_include` | `174 / 196 B` |
| `LIFT_FP_SEMANTICS_MISMATCH` | `a*b+c`->`fma`, bare `f32::min`, or `:strict` drift | `use_strict_ieee_op` | `174 / 196 B` |
| `LIFT_IMPLICIT_CAST_OR_UB` | Plain signed overflow, unguarded div/shift, bare cast | `use_checked_alu_op` | `172 / 249 B` |
| `LIFT_EQUIV_COUNTEREXAMPLE` | `ESBMC` or oracle fuzz disproves `refactor_equiv` | `use_intent_change_mode` | `177 / 199 B` |
| `LIFT_EQUIV_TIMEOUT` | `egglog` + `ESBMC` + fuzz exceed latency caps | `simplify_or_intent_mode` | `171 / 248 B` |
| `LIFT_CAP_EXCEEDED` | AST nodes `>4096`, diff steps `>8192`, ops `>64`, or tok `>2048` | `split_diff_by_node` | `165 / 242 B` |
| `LIFT_SLOT_DRIFT_DENIED` | `specialist` hunk lifts into `0xA1`/`0xA2` | `revert_contract_fields` | `174 / 196 B` |
| `LIFT_UNSAFE_OR_FFI_EDIT` | `unsafe`, raw ptr, `goto`, `switch`, or trampoline TU edit | `edit_extern_cpp_node` | `173 / 250 B` |

---

## 8. Verification Plan, WSL2 Exit Gates & Cross-Doc Amendments

1. **Round-Trip Lifting Property Suite (`v0.2`):** Generate `10,000` `proptest` ASTs across all liftable §3.1 forms; project to `--lang=cpp23` and `--lang=rust`, apply deterministic subtree mutations, invoke `lift_human_diff`, and assert exact AST equality (`0xA1..0xA4`), idempotent `C1t_cc` format, zero `gen_only` inversions, and exact `0xD2` receipt reproducibility.
2. **Equivalence Soundness Suite (`v0.2`):** Assert `:fp :strict` **rejects** `a*b+c -> fma`, `x*0 -> 0`, `x-x -> 0`, `x/x -> 1`, and bare `f32::min`/`f32::max`; assert proved integer commutativity (same trap domain), CSE, De Morgan, and `if`-branch flip return `EQUIV_PROVED_EGGLOG` or `EQUIV_PROVED_SMT`; assert `refactor_equiv` never silently downgrades to `intent_change`.
3. **Adversarial & Sandbox Suite (`v0.2`):** Test `#include "/etc/passwd"`, `#define`, C++ `switch`/`goto`/`try`, Rust `unsafe`/`macro_rules!`, `[[assume]]` in Tier-2, `specialist` `0xA1`/`0xA2` escalation, `breaker` write attempt, `egglog` e-node blowup, bare `while`/`loop`, `for_lanes` `break`/unmasked trap, stale `proj_hash`, bidi/CRLF/NUL injection, and symlink/hardlink staging escape — asserting zero `.aion` mutations and `<= 250` UTF-8 B JSON on every rejection.
4. **WSL2 Target Audit Compatibility (`v0.2`/`v0.4`):** Verify lifted candidates pass `clang++ 23.1.8`, `rustc 1.101.0`, `ESBMC 8.9.0` (`prlimit 8 GiB / 300 ms`, `--floatbv --overflow-check --unsigned-overflow-check`), `llvm-mca -mcpu=znver4`, `spirv-val --target-env spv1.5`, and `nvcc -ccbin /usr/bin/g++-13 -arch=sm_120` under `AION_CUDA_TEST_MEM_CAP_MB=1536`.
5. **Pre-Implementation Live Checks (`/tmp/verify_spec_diff_lift.py`):** Verified `10/10` diagnostic JSON payloads (`norm max=179 B`, `adv max=250 B`), deterministic disjoint `0xD3` (`60c6afecbb01aabf`) / `0xD2` (`884f24b5cba77793`) CBOR+`BLAKE3-256` hashing, `llguidance 1.11.0` Draft 2020-12 `json_schema` compilation + mixed-ASCII 128K mask latency (`req`: `632 B`, `compile=0.33 ms`, `p50=9.58 µs`, `p95=18.95 µs`, `p99=49.93 µs`; `resp`: `1259 B`, `compile=0.73 ms`, `p50=10.64 µs`, `p95=24.06 µs`, `p99=36.72 µs`; both `<=100 µs/tok` & invalid-payload rejection PASS), and `ESBMC 8.9.0` checks parsing `stdout + stderr` (`fmaf` vs `(a*b)+c` `FAILED` under `--floatbv`; widened `i32->i64` add commutativity `VERIFIED` under `--overflow-check`; trap-set mismatch `(1/x)&0 -> 0` `FAILED`).
6. **Cross-Doc Registration (Upon `/approve`):** Register domain tags `0xD2` (`lift_receipt_hash`) and `0xD3` (`diff_lift_ruleset_hash`) in `SPEC-001` §11 / `RFC-011` §6.2 alongside `0xA1..0xA4`, `0xB1..0xB5`, `0xC0..0xC4`, `0xD0..0xD1`; update `RFC-004` §3.1 (`x__r1` -> `__rb_<x>_<k>`), §4.2/§6.1 (sub-line `[out_col_start, out_col_end)` `0xA3` expression-span isolation inside locked `gen_only` `Return`/`?` glue), and §8 (cite `lift_human_diff`).
