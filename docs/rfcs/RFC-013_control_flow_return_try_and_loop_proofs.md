# RFC-013: Control Flow, Return/Try, Loop Proofs & `B2`/`B2-obj` Schema

**Status:** Phase-A Normative RFC (`pipeline:rfc`, `semver:major`, `milestone:v0.1`, Round 2) — requires explicit human `/approve` from `kuncarous` after critic convergence.
**Target Crates:** `crates/aion-ir`, `crates/aion-mcp`, `crates/aion-verify`, `crates/aion-runtime`, `crates/aion-codegen-cpu`, `crates/aion-codegen-accel`.
**Contracts:** Enforces Contracts 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11. **Upstream:** `RFC-002` (§5.1 true-linear shadow rules), `RFC-011` (`C1t_cc`/`B2-obj`/`.aib`/`ByteLit`, Option A `lang_epoch=1`), `RFC-012` (`CalleeIdent`), `SPEC-001`, `SPEC-002`, `T08`, `T29`.
**Verifiers:** `/tmp/verify_rfc013.py`, `/tmp/verify_rfc013_fix.py`, `/tmp/verify_rfc011.py`.

> **Executive Decision:** This `semver:major` RFC normatively specifies all runtime control-flow semantics and wire schemas for `RFC-011`'s `lang_epoch = 1` baseline (keeping `node_k = 11`, `expr_tags = 28`, `Policy = 20`, `RESERVED_CONTRACT_KEYS = 68`, and **bumping `top_keys: 57 -> 58`** to register `"md": "max_depth"` in `0xA1`): (1) **Hybrid Explicit `return`** (`return expr;` in multi-stmt bodies, pure tail expr ONLY in 1-expr blocks); (2) deterministic **`?` / `try`** ingest sugar (normalized to `Match`+`Return`, zero exceptions/RTTI); (3) **single-exit lowering** (`do/while(false)` + `__returning` + `if/else` `match` + LIFO init-guarded `AionDropFn` + **caller-trampoline** Epoch Quiescent decrement per Contract 11) + **true-linear shadow `rustc` enforcement**; (4) **total loop proofs** (`@max_iters<=65536`, strict `entry(@decreases)<@max_iters`, strict non-overflowing `continue` decrease, guarded widened `ForRange` `@decreases`, zero `wrap` on induction step, **transitive `tier_ceil == Tier-1`** UB gate); (5) **`for_lanes` SIMT/GPU safety** (masked trapping ops + masked `assert`); (6) **FP/unsigned/integer overflow parity** (`--floatbv`, `--overflow-check`, `--unsigned-overflow-check`, `INT_MIN % -1`); and (7) **`B2-obj` MCP `json_schema`** fast path (`Wh.iv` optional, `p99 = 43.35–62.12 µs` on mixed-ASCII 128K vocab).

---

## 1. Scope, Non-Goals & Hybrid Explicit `return` Law

**In Scope:** Control-flow surface (`C1t_cc`/`C2t_cc`), `B2` (internal non-masked IPC), `B2-obj` (sole MCP `json_schema` codec), `Tuple-CBOR` (`.aib`), bottom type `!`, definite return, `?`/`rebind` ingest sugar, single-exit C++23/ESBMC/Rust lowering, bounded `while`/inductive proofs, `for_lanes` bans, FP/integer overflow parity, recursion/fuel caps, 4-way hash partitioning, and Contract 9 diagnostics. **Non-Goals:** `ConstDecl`/`NewtypeDecl` (`RFC-012`); `@gate`/`const_slot`/`@route`/`storage transcode`/`migrate` (`RFC-014`); labeled `break 'lbl`, `defer`, coroutines, or exceptions/RTTI (all excluded in `v0.1`).

### 1.1 Multi-Statement `stmt_block`, Pure 1-Expression `expr_block` & `pure_expr`
1. **Multi-Statement `FnNode` Bodies (`stmt_block`):** Any block containing `>= 1` statement **MUST** exit via explicit `return expr;` (or diverging `!` stmt: `break;`, `continue;`, `unreachable();` where legal). Empty `{}`, mixed `stmt + tail_expr`, and missing `;` are syntax errors.
2. **Pure 1-Expression Blocks (`expr_block`, Tail Legal):** Permitted **solely** in: `@oracle{e}`, `@variant(...){e}`, single-expr `match` arm `pat=>e,`, value `if(c){e1}else{e2}`, and 0-stmt `fn f(x:T)->out:T{e}`.
3. **Pure Specification Context (`pure_expr`):** `@requires`, `@ensures`, `@invariant`, `@decreases`, `@oracle`, `@variant`, and `ConstDecl` initializers parse as `pure_expr` with **`:fp :strict` mandatory** (`RFC-011` §1.3). **`return`, `break`, `continue`, `?`, `assert`, and `unreachable` are grammatically forbidden** (`PURE_EXPR_VIOLATION`).

### 1.2 Bottom Type `!`, Definite Return, `?`/`rebind` Sugar & Canonical Round-Trip Rule
- **Bottom Type `!` (`Never`):** `return expr;`, `break;`, `continue;`, and `unreachable();` have bottom type `!`. `!` unifies with any expected type `T` in branch joins (`if(c){return a;}else{return b;}`). Expression-position `return`/`unreachable` never yield a value.
- **Definite-Return Dataflow (`UNINITIALIZED_RETURN`, `rustc E0381`):** `crates/aion-ir` computes a forward must-assign lattice `{NotReturned, Returned}` over the CFG before codegen: (a) `return`/`unreachable` -> `Returned`; (b) `If` with `else` -> `meet(then, else)` (missing `else` -> `NotReturned` unless `outputs[0].type == unit`); (c) exhaustive `Match` -> `meet(all arms)`; (d) `ForRange`/`while` -> **`NotReturned`** (zero-trip entry possible; trailing `return` required unless condition is constant `true` with no non-returning `break`); (e) exit in `NotReturned` for non-`unit` `outputs[0]` rejects with `UNINITIALIZED_RETURN`. `RETURN_TYPE_MISMATCH` enforces exact `typeof(expr) == outputs[0].type` (zero implicit widening or newtype coercion, `RFC-012` §3.3).
- **Ingest-Only Sugar & Canonical Round-Trip Rule (`Contract 2`):** **`?` (`try_expr`) and `rebind` are ingest-only surface sugar normalized before canonical save** — neither has a distinct AST/wire node. Strict idempotence `format(parse(x)) == x` holds on **canonical normalized AST/source** (post-desugar `match` + `return` and fresh SSA `let __rb_<x>_<k>:T=e;`), **not** raw pre-sugar `?`/`rebind`.
  - **Deterministic `?` Desugaring (`TRY_INCOMPATIBLE_TYPE`):** Legal strictly on `Result<T, E>` (enclosing `outputs[0]` MUST be `Result<U, E>` with **identical `E`**, zero `From`) or `Option<T>` (`outputs[0]` MUST be `Option<U>`, zero `Option`→`Result` coercion). **Forbidden in `for_lanes`, `pure_expr`, and `while(expr)` conditions** (hoist `let c:bool=e?;` before the loop or inside the loop body). Canonical `C1t_cc` desugar (`C2t_cc` strips `,\n` and newlines):
```aion
let va:i32=match(check_pos(a)){
  Result<i32,i32>::Ok(v)=>v,
  Result<i32,i32>::Err(e)=>{
    return Result<i32,i32>::Err(e);
  },
};
```
    For `Option<T>`: `Option<T>::Some(v)=>v, Option<T>::None=>{ return Option<U>::None; },`. Zero exceptions, RTTI, or hidden heap allocation.
  - **Deterministic `rebind` SSA Alpha-Renaming (`0xA3` Determinism):** `rebind x:T=e;` lowers to a fresh SSA `Let` (`"L"`) named **`__rb_<x>_<k>`**, where `k` (`1, 2, ...`) is the 1-based monotonic rebind ordinal for base identifier `x` in `FnNode` AST pre-order traversal (`len("__rb_<x>_<k>") > 128` -> `ILLEGAL_REBIND`). The **`__` identifier prefix is reserved** for compiler-lowered locals (`__ret`, `__ret_init`, `__returning`, `__tmp_init`, `__fuel`, `__t*`, `__rb_*`); user identifiers starting with `__` are rejected with `RESERVED_KEYWORD_BINDING`, guaranteeing collision-free parity across `0xA3`, `B2`/`B2-obj`, `.aib`, C++23, and Rust.

---

## 2. Single-Exit Lowering, Contract 11 Trampoline & True-Linear Shadow `rustc`

### 2.1 C++23 / ESBMC 8.9.0 Single-Exit Lowering (Zero `goto`-Bypass UB)
Raw `goto __exit;` bypassing an initialized local fails C++23 (`clang++ -std=c++23`: `cannot jump from this goto statement to its label`, §7.1). Bare `break;` inside a loop or C++ `switch` exits only the innermost scope. Emitters **MUST**:
1. Wrap the function body in **`do { ... } while (false);`** (no `goto` needed; avoids `-Wunused-label` under `-Werror`).
2. Thread **`bool __returning = false;`** checked immediately after **every** enclosing loop (`if (__returning) break;`). Because `?` is banned inside `while(expr)` conditions (§1.2), no condition-level `__returning` check is required.
3. Lower **`match` exclusively via `if` / `else if` / `else`** (never C++ `switch`, preventing `break` hijack).
4. Emit **LIFO init-guarded `AionDropFn(ctx, ptr, sz, al)`** after `} while (false);` strictly for initialized frame-owned temporaries and uncommitted error-path allocations (clear `__tmp_init = false;` upon ownership transfer on `Ok` path — zero uninitialized drops, double-frees, or dropped returned buffers).
5. Emit explicit **`__ESBMC_ensures(...)`** / **`__ESBMC_assert(__ret_init, "definite_return")`** (never `-DNDEBUG`-strippable `assert(...)`).
```cpp
ResI32 nested_loop_match(int32_t n, int32_t a, AionDropFn drop_fn, void* ctx, void* tmp) {
  ResI32 __ret{}; bool __ret_init = false, __returning = false, __tmp_init = false;
  do {
    __tmp_init = true; // uncommitted frame-owned temporary
    for (int32_t i = 0; i < n; i++) {
      ResI32 __t = check_pos(a - i);
      if (!__t.is_ok) { __ret = __t; __ret_init = true; __returning = true; break; }
      if ((__t.ok & 1) == 0) { /* if/else match arm, NOT C++ switch */ }
      else { __ret = {true, __t.ok, 0}; __ret_init = true; __returning = true; break; }
    }
    if (__returning) break;
    __tmp_init = false; // ownership committed on ok path
    __ret = {true, 0, 0}; __ret_init = true;
  } while (false);
  if (__tmp_init) { drop_fn(ctx, tmp, 16, 16); } // LIFO uncommitted frame temps ONLY
  return __ret; // Caller trampoline decrements Epoch Quiescent Counter AFTER return
}
```

### 2.2 ESBMC 8.9.0 `--enforce-contract` Placement & `Result<T, E>` Harness Rule
In **ESBMC 8.9.0** (`bitwuzla` default, `T08`), contract macros are semicolon-terminated statements placed **at the top of the function body** (placing them between `)` and `{` triggers `RC=6` `PARSING ERROR`: `expected function body after function declarator`). Cross-DLL / contract-checked `Result<T, E>` lowers to scalar `AionStatus` + `T* out_ret` (+ optional `E* out_err`) with synthesized non-aliasing backing objects:
```c
AionStatus aion_safe_inc(int32_t x, int32_t* out_ret) {
  __ESBMC_requires(x >= 0 && x < 1000);
  __ESBMC_requires(__ESBMC_is_fresh(out_ret, sizeof(int32_t)));
  __ESBMC_assigns(*out_ret);
  __ESBMC_ensures(__ESBMC_return_value == AION_OK && *out_ret == x + 1);
  *out_ret = x + 1;
  return AION_OK;
}
```
Per `T08` §3.2, `crates/aion-verify` **MUST** invoke `--function <harness>` with symbolic `nondet_*()` inputs (never concrete `main()` constant folding).

### 2.3 Contract 11 Caller-Trampoline Unload Safety & `AionAbiV1` Boundary
- **Unload-While-Executing Prevention:** The atomic **Epoch Quiescent Counter** (guarding `dlclose`/`FreeLibrary` during live hot-swap capsule drain) **MUST** be decremented by the **host/caller-side dispatch trampoline AFTER the callee returns** — **never** inside the callee's own epilogue.
- **Cross-DLL Wire ABI:** `Result`, `Option`, `Batch`, `DiskSpan`, `Vec`, `ResidencyTag`, C++ STL, RTTI, and exceptions are **forbidden** as raw `AbiType` (`SPEC-001` §4). Cross-DLL `Result<T, E>` lowers to `extern "C" AionStatus fn(..., T* out_ret[, E* out_err])` (`out_err` omitted when `E` maps losslessly to the 8 fixed `AionStatus` codes). `NewtypeDecl` wrappers over `AbiType` erase losslessly (`RFC-012` §3.4).
- **Isolation & Hygiene:** Third-party libs load via canonical manifest path (`RTLD_LOCAL|RTLD_NOW` / `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR|LOAD_LIBRARY_SEARCH_SYSTEM32`) into a `PROT_READ`/`PAGE_READONLY` `ExternVTable`. `noexcept`/`catch(...)`→`AionStatus`, `MXCSR`/denormal normalization, and `VZEROUPPER` execute **strictly at `ExternCppNode` transitions**. Allocations never cross mismatched CRT heaps.

### 2.4 Shadow-Rust True-Linear Soundness (`RFC-002` §5.1) & Epoch-1 Desugaring
- **Invocation & Hard Lint Flags (`INFRA-001` §4):** Every modified node lowers to an in-memory Rust `2024` shadow module fed over stdin with out-of-band span mapping:
  ```text
  rustc --edition=2024 --emit=metadata --crate-type=lib --error-format=json -D unsafe_code -D unused_must_use -o "$SHADOW_TMP/shadow.rmeta" -
  ```
  (`$SHADOW_TMP` tmpfs dir, never `/dev/null`; `prlimit --as=4294967296`, `1500 ms` cap). Parallel CCD fibers emit `fn assert_send_sync<F: Send + Sync>(_: &F) {}` (`E0277` -> `SEND_SYNC_VIOLATION`).
- **True-Linear Exit Law (Closing Rust's Affine Gap):** Rust NLL is **affine**, NOT true-linear: `break '__exit val;`, `return`, `?`, `break`, `continue`, `unreachable()`, `let _ = ...`, `drop()`, and `forget()` **silently drop** live `#[must_use]` `RingSlot<'r, T>`, `DmaFence<'r>`, `Linear<T>`, and cross-DLL `ForeignOwned<'lib, T>` (`AionDropFn`) without invoking `submit`/`wait`/`drop_with`. Therefore `aion-ir` + shadow lowering **MUST explicitly ban** early `return`, `?`, `break`, `continue`, `unreachable()`, `let _ = ...`, `drop()`, and `forget()` while any true-linear token is live — OR mandate **explicit consuming transitions** (`submit`/`wait`/`drop_with`) on **every** CFG exit path (`LINEAR_USE_AFTER_MOVE`, `RING_SLOT_STILL_IN_FLIGHT`, `FFI_CROSS_CRT_FREE`).
- **Labeled Block Lowering & Borrow Pairing:** Function bodies lower to `'__exit: { ... break '__exit val; }`; **`?` lowers to `match e { Ok(v) => v, Err(e) => break '__exit Err(e) }`** (never bare `return`/`?`, which escapes `'__exit`). Shadow lowering preserves **`(drop_fn, ctx_param)` pairing** and library lifetime `'lib` on `ForeignOwned<'lib, T>`, **`:epoch-arena` `reset(&mut self)` borrow blocking** (live `&'a mut [T]` / `EpochTail<'a>` rejects `reset(&mut self)` via `E0499`/`E0502`), `E0381` definite return, and `E0499` disjoint `SliceMut` checks.
- **Epoch-1 Desugaring (Legacy `Let`/`If`/`Match` Targets):** Early `return`/`?`/`break`/`continue` nested inside `ForRange`/`while` emit explicit **CPS / exit-flag state threading** (`bool __done`, `Option<R> __ret`).

---

## 3. Loops, Inductive Proofs, `assert`, `unreachable` & `for_lanes` Safety

### 3.1 Normative Control-Flow, Proof & Transitive `tier_ceil` UB Matrix
> **Global Tier-2 & Transitive `tier_ceil` Law (`:fuzz-sanitized`, Contract 6, `T08` §5.1):** Emitting `[[assume(...)]]`, `__builtin_assume`, `__builtin_unreachable()`, or `__restrict` is **permitted ONLY when transitive `tier_ceil == Tier-1`** (`tier_ceil = min(self_tier, min(callee_tier))`). Any node with `tier_ceil == Tier-2` MUST keep `__builtin_trap()` guards active and emit **ZERO `[[assume]]`**. **ESBMC 8.9.0 Flags & Budget (`T08`):** `bitwuzla` runs under **`prlimit --as=8589934592` (`8 GiB`)**, **`--floatbv --overflow-check --unsigned-overflow-check`**, NO `--no-unwinding-assertions`, and **`300 ms`/node** solver cap (cold Clang/GOTO frontend `~415–623 ms` amortized via persistent `.goto` worker; timeout -> Tier-2 `>=100k` `ASan`/`UBSan` oracle runs, `<=250 ms`).

| Construct | Verdict | Normative Soundness Rule | `tier_ceil == Tier-1` / `tier_ceil == Tier-2` Lowering |
| :--- | :---: | :--- | :--- |
| **`?` / `try`** | **ADOPT** | `Result<T,E>`/`Option<T>`, exact type match; banned in `for_lanes`, `pure_expr`, `while(expr)` cond, & while true-linear live. | Single-exit `__returning` + `break` (`break '__exit Err(e)` in shadow Rust); zero exceptions. |
| **`break;` / `continue;`** | **ADOPT** | Loops only (`BREAK_OUTSIDE_LOOP`); no labels; banned in `for_lanes` (`FOR_LANES_CTRL_FLOW`) & while true-linear live. **Assert `@invariant` at every `continue` back-edge AND every `break` exit site** (`@decreases` exempt on `break` only). `ForRange` `continue` jumps to latch before `i += step`. **`while` `continue` requires a strict, non-overflowing `@decreases` update (`prev > next >= 0`, `overflow=wrap` forbidden)** before `continue` (`CONTINUE_STALLS_VARIANT`). | `break` sets `broke=true`; post-loop assumes **`inv && (!cond \|\| broke)`** (strictly `tier_ceil == Tier-1`; zero `[[assume]]` in Tier-2). |
| **Bounded `while`** | **ADOPT** | Bare `while`/`loop` banned. Requires `@max_iters(N)` (`1 <= N <= 65536`; **no `const_slot`**) AND `@decreases(e)` (`MAX_ITERS_CAP_EXCEEDED`). | **`--no-unwinding-assertions` FORBIDDEN** in Tier-1. Tier-2 traps exhaustion + **runtime fuel guard (`<=16,777,216` steps/call)**. |
| **`@invariant(e)`** | **ADOPT** | Pure `bool` (`pure_expr`, `:fp :strict`, `--floatbv`), loop-visible bindings only; **mandatory for unbounded inductive proofs**. | Base (`n==0` & entry) + `havoc` step + `continue`/`break` asserts + post-exit `inv && (!cond \|\| broke)` (`INVARIANT_VIOLATED`). |
| **`@decreases(e)`** | **ADOPT** | Mandatory on `while`. Optional on `ForRange` (§3.2). Pure `IntType`, `entry >= 0`, `overflow=wrap` forbidden, **`prev > next >= 0`**. | Verified with **`--overflow-check --unsigned-overflow-check`** (`DECREASES_NOT_STRICT`); guarantees total termination. |
| **`assert(e);`** | **ADOPT** | Pure `bool` (`--floatbv`). **Inside `for_lanes` (`tail=mask`), MUST predicate on `active_mask` AND mask trapping ops (§3.3)** (`FOR_LANES_UNMASKED_ASSERT`). | **`tier_ceil == Tier-1`:** `[[assume(!active_mask \|\| e)]]` (or elided). **`tier_ceil == Tier-2`:** `if (active_mask && !e) __builtin_trap();` |
| **`unreachable();`** | **ADOPT** | Dead-branch marker; bottom type `!`. | **`tier_ceil == Tier-1`:** `__builtin_unreachable()`. **`tier_ceil == Tier-2`:** `__builtin_trap()`. |
| **`defer`** | **REJECT** | Replaced by `:epoch-arena`, `:slab-generational`, LIFO `AionDropFn` (§2.1), & true-linear exits (§2.4). | Zero hidden unwinding edges. |

### 3.2 Unbounded Inductive `while` Bound & Guarded Widened `ForRange` `@decreases`
1. **Unbounded Inductive `while` Termination Proof (No `--unwind (N+1)`):** To prove `iters <= @max_iters` inductively even when `break` exits exempt `@decreases`, Tier-1 proofs **MUST** establish **one** of:
   - **(a) Strict entry bound:** `entry(@decreases) < @max_iters` (verified §7.1: `d == MAX_ITERS` fails `header_iter_lt_max` on iteration `MAX_ITERS + 1`);
   - **(b) Zero-exit bound:** `entry(@decreases) <= @max_iters && ((@decreases == 0) => !cond)` with zero `break` at `@decreases == 0`; or
   - **(c) Explicit counter invariant:** `@invariant` tracks `iter < @max_iters` with post-check exit assertion.
2. **Direction-Aware, Guarded, Widened `ForRange` `@decreases` (No Induction `wrap`):** Raw `hi - i` / `i - hi` becomes **negative on loop exit when `|step| > 1`** (e.g., `i=0, hi=10, step=3 -> i=12 -> -2`, caught §7.1). Default `ForRange` `@decreases` **MUST** be guarded non-negative as **`cond ? (hi - i) : 0`** (`max(0, hi - i)`) for `step > 0` and **`cond ? (i - hi) : 0`** (`max(0, i - hi)`) for `step < 0` (`step == 0` traps), widened (`i64` for `i32`/`u32`; `i128` for `i64`/`u64`) to prevent signed overflow (`i > 0, hi < 0`). **`overflow=wrap` on `ForRange`'s induction step `var + step` is FORBIDDEN** (superseding `SPEC-001` §3.1's `wrap` option; wraparound enables infinite loops).
3. **Nested-`while` Runtime Fuel Guard (`FUEL_CAP_EXCEEDED`):** Because nested loops with `@max_iters = 65536` can reach $65536^2 = 2^{32}$ steps, Tier-2 (and unproved fallback paths) maintain a call-local `uint32_t __fuel = 16777216u;` decremented per `while` iteration, calling `__builtin_trap()` on zero.

### 3.3 `for_lanes` SIMT/GPU Safety & WSL2 Silicon Verification Matrix
- **`for_lanes` Hard Bans (`FOR_LANES_CTRL_FLOW`):** Grammar (`lane_block`) and `aion-ir` ban `return`, `break`, `continue`, `?`, nested **`for`/`while`/`for_lanes`**, `io.*`, `device.dispatch`, `arena.alloc`, `clock.read`, `ffi.external`, `state.ephemeral`, and cross-lane mutable aliasing (`rustc E0499` -> `SLICE_MUT_ALIAS`). Requires **`effects(callee) subset_eq {"pure"}`** (or strictly disjoint per-lane `{"mem.arg_mut"}`).
- **Inactive-Lane Trap Masking (Branchless SIMD/SIMT):** Under `tail=mask`, scalar short-circuit `if (active_mask && !e) __builtin_trap()` is **insufficient** if evaluating `e` or `lane_stmt` executes trapping `ScalarAlu` ops (`overflow=trap`, `div-by-0`, `INT_MIN/-1`, `INT_MIN%-1`) on inactive lanes. Emitters **MUST** predicate/substitute safe operands before every trapping op inside `assert(e)` and `lane_stmt` (e.g., `safe_den = active_mask ? den : 1`, `safe_num = active_mask ? num : 0`, or masked `ovf_bit & active_mask` + `simd::select_mask`) so inactive lanes **cannot** trigger spurious traps (§7.1 `for_lanes_masked_pos`). Every `assert(e)` inside `for_lanes` MUST check `!active_mask || e` (`FOR_LANES_UNMASKED_ASSERT`).
- **WSL2 Verification Matrix:** `x86-avx512`/`avx2` -> `llvm-mca -mcpu=znver4` + `libhwloc`; `cuda-sm120` -> `nvcc -ccbin /usr/bin/g++-13 -arch=sm_120 --fmad=false` (no FTZ/DAZ, `AION_CUDA_TEST_MEM_CAP_MB=1536`); `slang-spirv` -> `spirv-val` + `llvmpipe` (functional-only); `arm64-neon` -> QEMU `aarch64` (functional-only).

---

## 4. Hygiene, `rebind`, FP/Integer Overflow Parity & Contract 10 Caps

| Rule Domain | Normative Enforcement |
| :--- | :--- |
| **Shadowing & `rebind`** | Silent shadowing banned (`SHADOWED_BINDING`). User `__*` idents banned (`RESERVED_KEYWORD_BINDING`). `rebind x:T=e;` lowers to SSA `Let` **`__rb_<x>_<k>`** (`1`-based pre-order per `x`, `0xA3`, `len <= 128 B`); **banned (`ILLEGAL_REBIND`)** on params, `result`, `outputs[0].name`, `ConstDecl`, `const_slot`, `ForRange` index, `ForLanes` `var`/`mask_var`, or vars in `@invariant`/`@decreases`/`@ensures`. |
| **Definite Assignment** | `let [mut] x:T=expr;` requires initializer; partial-`if` uninitialized returns rejected (`UNINITIALIZED_RETURN`, `E0381`). |
| **Integer `overflow=trap` Parity** | Infix `+ - * / %` on **ALL `IntType` (`u8..u64`, `i8..i64`)** defaults to **`overflow=trap`** (`div-by-0`, `INT_MIN / -1`, **`INT_MIN % -1` `rem_s`** per `SPEC-001` §6 -> `ARITH_OVERFLOW_TRAP`). Lowering: **ESBMC 8.9.0:** `--overflow-check --unsigned-overflow-check` (`--overflow-check` alone misses unsigned wrap, §7.1!) + explicit `rem_s`/`div_s` trap assert; **C++23:** `__builtin_{add,sub,mul}_overflow` + `__builtin_trap()` (no signed UB) + explicit `b==0 \|\| (a==INT_MIN && b==-1)` trap; **Rust (debug & release):** `.checked_{add,sub,mul,div,rem}` -> panic/`abort()`; **GPU `:variants` (`cuda-sm120`, `slang-spirv`):** widened/carry-check + trap/abort (zero silent wrap). `wrap`/`sat` via `alu::*` only. |
| **IEEE-754 Float Parity (`Contract 3`)** | **ESBMC 8.9.0:** **`--floatbv`** mandatory (`bitwuzla 0.9.0` `NaN`/`-0.0`/subnormal/`±Inf` parity in `pure_expr`, `@invariant`, `@requires`, `@ensures`, `assert`, `for_lanes`). **C++23:** `-ffp-contract=off -frounding-math`. **Rust:** strict IEEE-754 (no fast-math). **CUDA:** `--fmad=false`, no FTZ/DAZ. **`slang-spirv`:** strict IEEE-754 (no relaxed-precision/fast-math contraction). |
| **Booleans & Recursion** | `&&`/`\|\|` short-circuit `bool` only (no side effects in `for_lanes`); `alu::select`/`simd::select_mask` eager branchless. Zero implicit coercions. Recursive helpers require **`@max_depth(N)` (`1 <= N <= 32`)** (`MAX_DEPTH_EXCEEDED`, `top_keys` `"md"` in `0xA1`); mutual cycles sum stack depth `<= 32`. |
| **Contract 10 Caps & Safe Open** | AST depth `<= 64`, node tokens `<= 2048` (target `150..400`), per-node & per-line `<= 32 KiB`, `<= 512` lines/node, `unroll <= 16`, `@max_iters <= 65536`, `ShortStr <= 160` UTF-8 B, inline `ByteLit <= min(4096 B, 2048 tok)`, nested `while` fuel `<= 16,777,216` steps/call, `ESBMC` `prlimit --as=8 GiB` / `300 ms` solver cap. Exhaustive `Match`; bitwise float patterns `@fp(f32,0x7fc00000)` only; zero `NULL` outside `OpaqueCtx`. Safe open (`O_NOFOLLOW`, `RESOLVE_BENEATH`, `fstat` `S_ISREG && st_nlink==1`; Windows `FILE_FLAG_OPEN_REPARSE_POINT`). |

---

## 5. Normative `C1t_cc`/`C2t_cc`/`B2`/`B2-obj`/`.aib` Schema & MCP `json_schema`

### 5.1 Unified Control-Flow Tag Table (`top_keys: 57 -> 58` Registration)
Freezes `node_k = 11`, `expr_tags = 28`, `Policy = 20`, `RESERVED_CONTRACT_KEYS = 68`, and **bumps `top_keys: 57 -> 58`**, registering **`"md": "max_depth"`** (optional `1..32` on `FnNode`, hashes in **`0xA1`**; `"Co"` avoids `"Cn"` collision; `Call.callee` uses `RFC-012`'s `CalleeIdent`). Ingest-only **`rebind`** normalizes to fresh SSA `"L"` (`__rb_<x>_<k>`); **`?`** normalizes to `"X"` + `"Rt"`. All body entries hash in **`0xA3`**.

| Construct | `C1t_cc` Surface (`.aion`) | `B2` Tuple (Internal IPC) | `B2-obj` Compact Object (MCP `json_schema`) | Hash |
| :--- | :--- | :--- | :--- | :---: |
| **`FnNode.@max_depth`** | `@max_depth(N)` (`1..32`) | Top **`"md": N`** (optional) | `{"k":"Fn","i":id,"md":N,"b":body}` (`md` optional) | **`0xA1`** |
| **`return`** | `return e;` | `["Rt",e]` | `{"k":"Rt","v":e}` | `0xA3` |
| **`?` / `try`** *(sugar)* | `e?` *(normalized)* | `["X",s,[[p,b],..]]` | `{"k":"X","s":s,"ms":[{"p":p,"b":b},..]}` | `0xA3` |
| **`break` / `continue`** | `break;` / `continue;` | `["Br"]` / `["Co"]` | `{"k":"Br"}` / `{"k":"Co"}` | `0xA3` |
| **Bounded `while`** | `@max_iters(N)` `@invariant(iv)`? `@decreases(dc)` `while(c){...}` | `["Wh",N,iv\|null,dc,c,b]` | `{"k":"Wh","mi":N,"iv":iv,"dc":dc,"c":c,"b":b}` *(`iv` opt)* | `0xA3` |
| **`assert` / `unreachable`** | `assert(e);` / `unreachable();` | `["As",e]` / `["Ur"]` | `{"k":"As","e":e}` / `{"k":"Ur"}` | `0xA3` |
| **`rebind`** *(sugar)* | `rebind x:T=e;` *(normalized)* | `["L","__rb_x_k",T,e,rest]` | `{"k":"L","n":"__rb_x_k","t":T,"v":e,"in":rest}` | `0xA3` |
| **`If` / `ForRange` / `ForLanes`** | `if(c){..}else{..}` / `for` / `for_lanes` | `["I",c,th,el]` / `["Fr",..]` / `["Fl",..]` | `{"k":"I","c":c,"th":th,"el":el}` / `"Fr"` / `"Fl"` | `0xA3` |

*(Canonical formatting: `C1t_cc` requires `,\n` after multiline `match` arms, 2-space indent, 1 `@attr`/line, 1 stmt/line, zero tabs/CRLF, zero comments; `C2t_cc` forbids trailing commas. **`B2-obj` omits `"iv"` when absent (`null` rejected by schema); `B2` uses `null`.** All `.aib` blobs use RFC 8949 `canonical=True`. Namespace: expr `"b"`=`ByteLit` vs top `"b"`=`body`; `"Co"`=`Continue` vs `"Cd"`=`ConstDecl`; `"md"`=`max_depth`.)*

### 5.2 Core `LARK_RFC013` Grammar Fragment (`.aion` Parser)
```lark
stmt_block: "{\n" (ws stmt "\n")+ ws "}"
expr_block: "{" pure_expr "}"
lane_block: "{\n" (ws lane_stmt "\n")+ ws "}"                 // zero return/break/continue/?/nested loops
match_arm: pat "=>" (expr | stmt_block) ","                  // C1t_cc: multiline arms end with ",\n"
ret_stmt: "return " expr ";"
try_expr: postfix_expr "?"                                   // illegal in lane_expr, pure_expr & while_cond
while_cond: cond_expr                                        // bool expr; try_expr ("?") grammatically banned
while_stmt: "@max_iters(" pos_int ")\n" ("@invariant(" pure_expr ")\n")? "@decreases(" pure_expr ")\n" "while(" while_cond ")" stmt_block
stmt: ret_stmt | "break;" | "continue;" | "unreachable();" | "assert(" expr ");"
    | "let " ("mut ")? ident ":" type "=" expr ";" | "rebind " ident ":" type "=" expr ";"
    | while_stmt | for_stmt | for_lanes_stmt | if_stmt | set_stmt
lane_stmt: "let " ("mut ")? ident ":" type "=" lane_expr ";" | "assert(" lane_expr ");" | set_lane_stmt
lane_expr: pure_bin_expr | simd_select_expr | pure_call_expr | lit | ref  // no ?, loops, or banned effects
```

### 5.3 Normative `B2-obj` Draft 2020-12 `json_schema` Fast Path & Validation Gate
1. **Why `B2-obj` Relaxed-String `json_schema` Is Mandatory:** Custom Lark grammars (`C1t_cc`, `LARK_T29`, `B2_SPEC`) trigger regex-trie scans on mixed-ASCII 128K vocabs (`p95 = 408–586 µs/tok`). `B2` `prefixItems` hits `p99 = 431.2 µs` (internal IPC only). **`B2-obj` Draft 2020-12 `json_schema` with unconstrained `{"type":"string"}` + `additionalProperties: false`** preserves `llguidance`'s JSON string-slicing fast path (**`p99 = 43.35 µs` without `iv`, `62.12 µs` with `iv`**, `iv: null` rejected; `slices=[]` regresses to `559.09 µs`, strict `pattern` regresses to `160.17 µs`, §7.1):
```json
{
  "Fn": {"type":"object","additionalProperties":false,"required":["k","i","b"],
         "properties":{"k":{"const":"Fn"},"i":{"type":"string"},"md":{"type":"integer","minimum":1,"maximum":32},"b":{"$ref":"#/$defs/expr"}}},
  "Wh": {"type":"object","additionalProperties":false,"required":["k","mi","dc","c","b"],
         "properties":{"k":{"const":"Wh"},"mi":{"type":"integer","minimum":1,"maximum":65536},"iv":{"$ref":"#/$defs/expr"},"dc":{"$ref":"#/$defs/expr"},"c":{"$ref":"#/$defs/expr"},"b":{"$ref":"#/$defs/expr"}}},
  "Rt": {"type":"object","additionalProperties":false,"required":["k","v"],"properties":{"k":{"const":"Rt"},"v":{"$ref":"#/$defs/expr"}}},
  "As": {"type":"object","additionalProperties":false,"required":["k","e"],"properties":{"k":{"const":"As"},"e":{"$ref":"#/$defs/expr"}}},
  "Br": {"type":"object","additionalProperties":false,"required":["k"],"properties":{"k":{"const":"Br"}}},
  "Co": {"type":"object","additionalProperties":false,"required":["k"],"properties":{"k":{"const":"Co"}}},
  "Ur": {"type":"object","additionalProperties":false,"required":["k"],"properties":{"k":{"const":"Ur"}}}
}
```
2. **Post-Parse `aion-ir` Gate & `.aib` Caps:** Every decoded `B2`/`B2-obj` payload enforces: canonical `ByteLit` escapes & `min(4096 B, <=2048 tok)`, `ShortStr <= 160` UTF-8 B (no C0/C1/bidi/surrogates), `ident <= 128 B` (no user `__*`), `CalleeIdent`, `NsKey` (`\A..\Z`, `3..64 B`), `aion.*` reservation, 68-key `RESERVED_CONTRACT_KEYS`, `ExtVal` caps (`<= 8` keys, `<= 16` elems, depth `<= 4`, no `null`, Ryū finite `jfloat`, `<= 1024 B`/slot, `<= 2048 B` total), duplicate-key rejection, definite return, true-linear exits, loop invariants/bounds, `for_lanes` bans, `role` ACLs (`breaker` RO), `<= 32 KiB`/node & line, `<= 512` lines/node, `<= 2048` tokens. `.aib` RFC 8949 deterministic CBOR (`canonical=True`): blob `<= 64 MiB`, depth `<= 64`, array `<= 65536`, map `<= 64`, reject indefinite-length & duplicate keys.

---

## 6. 4-Way Hash Partitioning, Receipt Binding & Contract 9 Diagnostics

### 6.1 Hash Partitioning (`0xA1..0xA4`) & Receipt Keys (`0xB1`/`0xB2`)
- **`0xA3` (`body_hash`):** Contains `Rt`, `Br`, `Co`, `Wh` (`mi`/`iv`/`dc`/`c`/`b`), `As`, `Ur`, `X` (`?` desugar), fresh `L` (`__rb_<x>_<k>`), `I`, `Fr`, `Fl`. Mutating control flow or `@max_iters`/`@invariant`/`@decreases` **never alters `0xA1` or `0xA2`** (§7.1: `0xA1`/`0xA2` bit-identical, `0xA3` drifted `800a4b86310c` -> `91bdd2abb946`) and invalidates `0xB1`/`0xB2`.
- **`0xA1` (`contract_hash`):** `FnNode.@max_depth` (`top_keys` `"md"`, optional `1..32`) binds stack-depth contract in `0xA1` (Architect/human-locked). `{decreases, invariant, max_depth, max_iters}` remain in `RFC-011`'s **68-key `RESERVED_CONTRACT_KEYS`** (`EXT_CONTRACT_TAMPER`).
- **Receipt Keys:** Tier-1 `BLAKE3-256(0xB1 || contract_hash || body_hash || u32_le(fp_reassoc_max_ulp) || verifier_version)` + transitive `tier_ceil`; Tier-2 `BLAKE3-256(0xB2 || contract_hash || oracle_hash || body_hash || verifier_version)`.

### 6.2 Contract 9 Diagnostics (`16` RFC-013 Codes + 5-Tool Normalizer, `<= 250 B`)
*(Note: `docs/rfcs/RFC-005_mcp_roles_and_diagnostics.md` IS authored and `spec:green`; all RFC-013 error codes conform to Contract 9 / `RFC-005`.)* All **`16` RFC-013 codes** emit 5-field JSON `{error_code, node_id, violated_clause_idx, minimal_counterexample_inputs, suggested_ast_repair_op}` with **`encode_bytelit` ASCII-safe escaping + `<= 24 B` value clamping** (escape-boundary truncation, no raw control chars/quotes/bidi) and `SPEC-002` §6's **4-step trim** (drop `minimal_counterexample_inputs` -> `node_id[:16]` -> `op[:16]` -> `node_id[:8]` + drop `extra`). Live-verified max **`195 B <= 250 B`** (`/tmp/verify_rfc013.py`):

| Error Code | Trigger | Default Repair Op | Live B |
| :--- | :--- | :--- | :---: |
| `UNINITIALIZED_RETURN` | Missing return on non-`unit` path (`E0381` / ESBMC `definite_return`) | `add_return_stmt` | `188 B` |
| `RETURN_TYPE_MISMATCH` | `typeof(ret_expr) != outputs[0].type` | `fix_return_expr` | `187 B` |
| `TRY_INCOMPATIBLE_TYPE` | `?` mismatches `Result` `E`, `Option` vs `Result`, or in `while_cond` | `match_err_variant` | `182 B` |
| `BREAK_OUTSIDE_LOOP` | `break;`/`continue;` outside `ForRange`/`while` | `remove_break_stmt` | `168 B` |
| `CONTINUE_STALLS_VARIANT` | `while` `continue;` skips strict `prev > next >= 0` update | `update_decreases_var` | `180 B` |
| `MAX_ITERS_CAP_EXCEEDED` | Missing `@max_iters`, `>65536`, `0`, `const_slot`, or ESBMC unwinding fail | `cap_max_iters_65536` | `195 B` |
| `INVARIANT_VIOLATED` | `@invariant` fails base, step, `continue`, or `break` | `strengthen_invariant` | `178 B` |
| `DECREASES_NOT_STRICT` | `@decreases < 0`, `wrap`, or fails `prev > next >= 0` | `fix_decreases_step` | `187 B` |
| `FOR_LANES_CTRL_FLOW` | `return`/`break`/`continue`/`?`/nested loop in lanes | `use_select_mask` | `180 B` |
| `FOR_LANES_UNMASKED_ASSERT` | `assert(e)` or trapping op in `for_lanes` lacks `active_mask` guard | `predicate_active_mask` | `187 B` |
| `SHADOWED_BINDING` | Silent variable shadowing without `rebind` | `rename_or_rebind` | `177 B` |
| `ILLEGAL_REBIND` | `rebind` on param/`result`/`const`/loop/contract var or `len > 128` | `use_fresh_let` | `175 B` |
| `MAX_DEPTH_EXCEEDED` | Recursive helper missing `@max_depth` or `> 32` | `cap_max_depth_32` | `180 B` |
| `FUEL_CAP_EXCEEDED` | Nested `while` runtime fuel `> 16,777,216` steps | `split_or_bound_loop` | `186 B` |
| `PURE_EXPR_VIOLATION` | `return`/`break`/`continue`/`?`/`assert`/`unreachable` in `pure_expr` | `remove_impure_op` | `180 B` |
| `ARITH_OVERFLOW_TRAP` | Signed/unsigned `+ - * / %`, `div-by-0`, `INT_MIN/-1`, `INT_MIN%-1` trap | `use_checked_or_sat_alu` | `185 B` |

- **Reused Codes (`RFC-002` §5.3 & `RFC-011` §6.3):** `SLICE_MUT_ALIAS` (`for_lanes` `E0499`), `SEND_SYNC_VIOLATION` (`E0277`), `LINEAR_USE_AFTER_MOVE` / `RING_SLOT_STILL_IN_FLIGHT` / `FFI_CROSS_CRT_FREE` (live true-linear exits), `ARENA_LIFETIME_ESCAPE`, `EXT_CONTRACT_TAMPER`, `DUPLICATE_ATTR`, `DUPLICATE_KEY`, `RESERVED_KEYWORD_BINDING` (incl. user `__*`), `C1T_INDENT_MISMATCH`, `TRAILING_COMMA_MISMATCH`.
- **5-Tool Normalizer Guarantee:** `crates/aion-verify` / `aion-mcp` strip all raw error walls and host paths from **`clang++`**, **`rustc`**, **`ESBMC`**, **`slangc`**, and **`libFuzzer`/`ASan`/`UBSan`** into the 5-field `<= 250 B` schema with `encode_bytelit`-sanitized, `<= 24 B`-clamped `minimal_counterexample_inputs` (unrecognized crashes map to `ARITH_OVERFLOW_TRAP`/`INVARIANT_VIOLATED`/`LINEAR_USE_AFTER_MOVE` with `clause=255`).

---

## 7. Live Verification Evidence, Open Exit Gates & Cross-Doc Amendments

### 7.1 Container Empirical Results (Threadripper 7960X, WSL2 `6.6.87.2 x86_64`)
- **`ESBMC 8.9.0` (`bitwuzla`, `prlimit --as=8589934592 --floatbv --overflow-check --unsigned-overflow-check`, NO `--no-unwinding-assertions`):**
  - `nested_ret_loop_match` (`--unwind 6`): **`VERIFIED`** (`wall=579.8 ms`, `goto=517 ms`, `bmc=8 ms`, `vcc_rem=13`).
  - `while_break_at_zero_neg` (`d <= MAX_ITERS`, `--unwind 18`): **`FAILED`** (`wall=590.8 ms`, `goto=531 ms`, `vcc_rem=40`; `/tmp/verify_rfc013_fix.py`: `467.9 ms`, `unwinding assertion loop 3`) vs `while_strict_pos` (`d < MAX_ITERS`): **`VERIFIED`** (`wall=478.4 ms`, `bmc=10 ms`).
  - `while_inductive_break_pos` (asserted base case + `havoc` step + exact `inv && (!(i < n) || broke)`): **`VERIFIED`** (`wall=617.5 ms`, `goto=508 ms`, `bmc=42 ms`, `vcc_rem=10`).
  - `while_continue_inv_neg` (`--unwind 10`): **`FAILED`** (`wall=553.6 ms`); `while_continue_stall_neg` (`d_next == d_prev`): **`FAILED`** (`wall=505.4 ms`).
  - `for_countdown_naive_ovf_neg`: **`FAILED`** (`wall=540.1 ms`) vs `for_countdown_widened_pos` (`i64`, guarded): **`VERIFIED`** (`wall=532.3 ms`, `bmc=4 ms`).
  - `for_step3_unguarded_neg` (`hi - i == -2`): **`FAILED`** (`wall=528.9 ms`) vs `for_step3_guarded_pos` (`max(0, hi - i)`): **`VERIFIED`** (`wall=517.0 ms`, `bmc=2 ms`).
  - `for_lanes_masked_pos` (masked `assert` + masked `num/den` with inactive `den==0`, `--unwind 9`): **`VERIFIED`** (`wall=680.6 ms`, `bmc=2 ms`) vs `for_lanes_unmasked_neg`: **`FAILED`** (`wall=480.2 ms`).
  - `contract_result_out_ret` (body-top semicolon clauses, `--enforce-contract aion_safe_inc --function aion_safe_inc`): **`VERIFIED`** in **both** `/tmp/verify_rfc013.py` (`wall=550.9 ms`, `goto=495 ms`, `bmc=4 ms`, `vcc_rem=13`) and `/tmp/verify_rfc013_fix.py` (`wall=552.3 ms`, `goto=498 ms`, `bmc=4 ms`, `vcc_rem=13`).
  - `unsigned_ovf_with_flag_neg` (`uint32_t x + 1u`): **`FAILED`** (`wall=469.2 ms`) vs `unsigned_ovf_no_flag_missed`: **`VERIFIED`** (`wall=509.4 ms`, `vcc_rem=0` — **proves `--unsigned-overflow-check` is mandatory**!).
  - `int_min_rem_neg` (`INT32_MIN % -1` guard): **`FAILED`** (`wall=574.8 ms`); `floatbv_ieee754_pos` (`NaN`/`-0.0`/subnormal): **`VERIFIED`** (`wall=616.3 ms`, `bmc=7 ms`).
- **`clang++ 23.1.8 -std=c++23 -Wall -Wextra -Werror`:** `goto_bypass_neg` **`rc=1`** (`32.7 ms`, `cannot jump from this goto statement to its label`); `do_while_strict_pos` (`-ffp-contract=off -frounding-math`, `__builtin_add_overflow`, `INT_MIN % -1` trap) **`rc=0`** (`46.2 ms`); `/tmp/verify_rfc013_fix.py` `do_while_label` **`rc=0`** (`36.2 ms`), `do_while_clean` **`rc=0`** (`34.7 ms`).
- **`rustc 1.101.0 --edition=2024 --emit=metadata --crate-type=lib -D unsafe_code -D unused_must_use`:** `labeled_exit_pos` (`break '__exit Err(e)` + `assert_send_sync`) **`rc=0`** (`36.6 ms`); `uninit_ret_neg` **`rc=1` `E0381`** (`34.4 ms`); `for_lanes_alias_neg` **`rc=1` `E0499`** (`43.5 ms`); `send_sync_neg` **`rc=1` `E0277`** (`58.5 ms`).
- **`llguidance 1.11.0` `B2-obj` `json_schema` (128,256 mixed-ASCII vocab, `Wh.iv` optional):**
  - `with_iv` (`474 B`): `compile=1.33 ms`, `p50=11.74 µs`, `p95=38.54 µs`, **`p99=62.12 µs`** (`ff=29.1%`, **PASS `<= 100 µs/tok`**).
  - `without_iv` (`438 B`): `compile=0.77 ms`, `p50=10.96 µs`, `p95=22.51 µs`, **`p99=43.35 µs`** (`ff=28.5%`, **PASS**); `null_iv_rejected=true`.
  - Ablation `slices=[]`: `p50=10.71 µs`, `p95=29.84 µs`, **`p99=559.09 µs`** (`5.6×` fail).
  - Ablation strict `pattern` on `i`: `p50=11.11 µs`, `p95=71.07 µs`, **`p99=160.17 µs`** (`1.6×` fail).
- **Codecs, Hashes & Diagnostics (`cbor2`, `blake3`):** `top_keys=58`; `B2-obj=474 B`, `B2 tuple=262 B` (`-44.7%`), `Tuple-CBOR=167 B` (`-64.8%`); mutating `Wh`/`L`/`X` body left `0xA1`/`0xA2` bit-identical (`42509b7b27c0`, `f1a915980979`) and changed `0xA3` (`800a4b86310c` -> `91bdd2abb946`); **`16/16` diagnostics `<= 250 B`** (`max=195 B`); adversarial `encode_bytelit` test (`\x00`, `\x1b`, `"`, bidi `\u202e`, `\r`, `\t`, `\\`) emitted **`207 B`**, `all_printable_ascii=true`.

### 7.2 Threats to Validity, Open Exit Gates & Normative Cross-Doc Amendments
- **Disclaimers:** Synthetic mixed-ASCII `llg` vocab used byte-level input tokenization (`n_tokens=438–474`), though `compute_bitmask()` still scans all `128,256` vocab tokens per step; cold `ESBMC` frontend (`415–623 ms`) exceeds `300 ms` (`T08` persistent `.goto` worker required).
- **Open v0.1 Exit Gates:** (1) Full-AST 11-node/28-expr/20-`Policy` `B2-obj` `json_schema` benchmark on real `o200k_base`/`cl100k_base`/`Llama-3`/`Qwen` tokenizers (`p99 <= 100 µs/tok`); (2) persistent `.goto` `ESBMC` worker in `crates/aion-verify` achieving `< 300 ms`/node amortized; (3) `10k`-AST `proptest` fuzz suite verifying definite-return, true-linear exits, `rebind` `__rb_<x>_<k>`, `for_lanes` masked ops, and `do/while(false)` parity; (4) live LLM edit-accuracy study comparing hybrid `return` vs tail-expr.
- **Normative Cross-Doc Amendments (Upon `/approve`):** (1) **`RFC-011` §2.3 / §6.2 & `SPEC-001`:** bump `top_keys: 57 -> 58` registering `"md": "max_depth"` in **`0xA1` (`contract_hash`)** while loop-scoped `@max_iters`/`@invariant`/`@decreases` hash in **`0xA3` (`body_hash`)**; (2) **`SPEC-001` §3.1:** forbid `overflow=wrap` on `ForRange`'s induction step `var + step`; (3) **`RFC-011` §1.1 / §6.3:** cite `?`/`rebind` ingest-only sugar, `__rb_<x>_<k>` renaming, and `RESERVED_KEYWORD_BINDING` on user `__*`.
- **Deferred / Companion Specs:** `RFC-005` (full MCP role-isolated protocol spec), `RFC-014` (`@gate`/`const_slot`, `@route`, `storage transcode`, `@deprecated`/`migrate`), `SPEC-FLIGHT-RECORDER` (runtime trap/fuel telemetry).
