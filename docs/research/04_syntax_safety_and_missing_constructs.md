# T29 Research (Round 2): Complete Syntax Safety Audit — `return` vs Tail Expr, Control Flow, `const`/Newtype, Loop Proofs, Boot-Gate, Routing & Evolution

**Status:** Phase-A Audit (`pipeline:research`, `semver:minor`, `milestone:v0.1`, Round 2) | **Targets:** `C1t_cc` (`.aion`) + `B2`/`B2-obj` (MCP)
**Contracts:** 1–11 | **Upstream:** `T08`, `T09`, `T27`, `RFC-010`, `SPEC-001`, `SPEC-002` | **Harness:** `/tmp/research_t29_verify.py` → `/tmp/t29_verify/results.json`
**Verdict:** Adopt **Hybrid Explicit `return`** (`return expr;` in multi-stmt `FnNode` & all early exits; tail expr ONLY in pure 1-expr blocks); add `?` (`Result`/`Option`), `break`/`continue` (`ForRange`/bounded `while` only; **banned incl. `?` in `for_lanes`**), bounded `while` (`@max_iters<=65536` + `@decreases`), `@invariant`, `assert`/`unreachable`, `const` (`0xA1` fixed), nominal `type` newtypes, `rebind`/no-shadow, definite return, `@gate`/`const_slot` (`[min,max]`), hyphenated `@route` + `storage transcode`, and `@deprecated`/`@migrate`. Do **not** edit RFC/SPEC files here — spawn follow-up RFCs (§7).

---

## 1. Explicit `return` vs Implicit Tail Expression & Single-Exit Lowering

### 1.1 Three-Way Trade-Off Matrix (Measured on `t27_tok_code_128k`, `128,256` Clean-BPE Vocab)

| Criterion | (A) Implicit Tail Only | (B) Explicit `return` Only | **(C) Hybrid Verdict (Adopted)** |
| :--- | :--- | :--- | :--- |
| **LLM Bug Rate** | **High:** stray `;` turns return into `unit`; wrong arm returned | Low, verbose in `@oracle`/`@variant`/1-expr arms | **Lowest:** explicit `return expr;` stops tail-`unit` drift; 1-expr blocks stay crisp |
| **Early-Exit Guards** | Nested `if/else` pyramids | Flat, linear guards | **Flat, linear guards** (`if (c) { return Err(e); }`) |
| **Single-Exit Lowering** | Single exit, deep nesting | Scoped `__ret` + `break`/`'__exit` | **C++23 `do { ... break; } while (false);` / Rust `'__exit: { break '__exit v; }`** (§1.2) |
| **Shadow `rustc` Borrows** | Clean, rigid nesting | Clean NLL drop on `return` | **Verified (`48.82 ms`):** `EpochArena::alloc_slice` + `RingDma::claim_slot` drop cleanly |
| **Minimal `relu` Cost** | `60 tok` (`96 B`, nested `if/else`) | `63 tok` (`112 B`, `else { return }`) | **`57 tok` (`101 B`, `-5.0%` vs nested)**; `return x;` is `3 tok`/`9 B` vs `x` `1 tok`/`1 B` (`+2 tok`) |
| **`ForLanes` SIMT Safety** | Safe (expression-only) | **Unsafe if allowed in lanes** | **Hard-banned (`return`/`break`/`continue`/`?`) in `for_lanes`** (grammar + `aion-ir`) |

### 1.2 Normative Rule, Scoped Single-Exit Lowering & Contract 11 Lifecycle
1. **Multi-Statement `FnNode` Bodies:** Every exit from a block with `>= 1` statement **MUST** use explicit `return expr;`. `LARK_T29` splits `block` into pure 1-expr vs non-empty `stmt+` — empty `{ }`, mixed `stmt + tail_expr`, and missing `;` are syntax errors (§5.4).
2. **Pure 1-Expression Blocks (Tail Legal):** Allowed ONLY in `@oracle{ expr }`, `@variant(...){ expr }`, single-expr `match` arms `pat => expr,`, value `if(c){ e1 }else{ e2 }`, and 0-stmt `fn f(x:T)->out:T{ expr }`.
3. **`ForLanes` SIMT/GPU Prohibition:** Inside `for_lanes`, **`return`, `break`, `continue`, and `?` (`try_expr`)** are forbidden (`lane_stmt` omits control flow; `lane_expr` is `?`-free; `lane_block` allows `lane_stmt+` only, yielding `unit`). Lane divergence uses `simd::select_mask` or `tail=mask`.
4. **Canonical Single-Exit Lowering (C++23 / ESBMC / Rust) & Definite Return:** Raw `goto __exit;` past an initialized scalar (`int32_t va = __t0.ok;`) is a **hard C++23 compile error** (`clang++ -std=c++23`, §5.1). Wrap C/C++23/ESBMC bodies in `do { ... break; } while (false);` (or inner `{ ... }`), emit **Rust labeled blocks** `'__exit: { ... break '__exit val; }`, and enforce **definite-return checking** (all paths assign `__ret` and set `__ret_init = true` — or `rustc E0381` backup) so `__ret` is never read uninitialized:
   ```cpp
   ResI32 good_scoped(int32_t a, int32_t b) {
     ResI32 __ret{}; bool __ret_init = false;
     do {
       ResI32 __t0 = check_pos(a);
       if (!__t0.is_ok) { __ret = __t0; __ret_init = true; break; }
       int32_t va = __t0.ok; // Legal in C++23: break never bypasses initialization
       __ret = {true, va, 0}; __ret_init = true;
     } while (false);
   __exit: // AionDropFn(ctx,ptr,size,align) runs here; atomic Epoch Quiescent Counter dec runs in caller-side trampoline AFTER callee return
     assert(__ret_init && ensures_pred(__ret)); return __ret;
   }
   ```
   - **Contract 11 Cross-DLL Lifecycle:** On every early `return`/`?`, the single `__exit:` epilogue deterministically runs `AionDropFn(ctx, ptr, size, align)` cleanup, while the atomic **Epoch Quiescent Counter** decrement runs in the **caller-side trampoline strictly AFTER callee return** (preventing unload-while-executing races, cross-CRT leaks, and `@migrate` unload deadlocks per `RFC-002`/`004`/`008`/`009`/`011`/`013`/`014`). Allocations never cross mismatched CRT heaps (`ucrtbase`/MT/MD/Debug/Release); third-party libs load via `RTLD_LOCAL|RTLD_NOW` / `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR|LOAD_LIBRARY_SEARCH_SYSTEM32` + `ExternVTable`. `MXCSR`/denormal normalization, `VZEROUPPER`, and `noexcept`/`catch(...)` → `AionStatus` trampolines execute **strictly at `ExternCppNode` transitions** (zero penalty on internal `__vectorcall`/`sysv_abi` AION-to-AION `__exit:` returns). `Result<T,E>`/`Option<T>`/named-`Struct` crossing `AionAbiV1` MUST be `#[repr(C)]` `AbiType`-only via `AionStatus` + trailing `T* out_ret` (register SROA applies only to internal AION-to-AION calls).
5. **Epoch Compatibility & Epoch-1 Desugaring:** `Return` (`k:"Return"` / `B2:"Rt"`) is `semver:major` (`SPEC-002` §1). For Epoch-1 lowering without adding `Return` to `0xA1..0xA3`, desugaring early `return`/`?`/`break`/`continue` **inside loops** cannot use pure nested `Let`/`If`/`Match` — it requires explicit **CPS / exit-flag threading** (`bool __done` / `Option<R>` state).
6. **Deterministic `?` Desugaring:** `let va:i32=check_pos(a)?;` desugars verbatim to `let va:i32=match(check_pos(a)){ Ok(v)=>v, Err(e)=>{ return Err(e); }, };` (exact `E`-type match, zero `From` widening, zero exceptions/RTTI; parses cleanly in `LARK_T29`, §5.4).

---

## 2. Control Flow, Inductive Loop Proofs & Error Propagation

| Construct | Verdict | Normative Grammar / Soundness Rule | `ESBMC` / Tier-2 Lowering |
| :--- | :---: | :--- | :--- |
| **`?` / `try`** | **ADOPT (Sugar)** | On `Result<T,E>`/`Option<T>` with exact `E`-type match; **banned in `for_lanes`** (`lane_expr` is `?`-free). | Single-exit `break`/`'__exit`; zero exceptions. |
| **`break;` / `continue;`** | **ADOPT (Scoped)** | Only inside `ForRange`/`while`; **banned in `for_lanes`** and outside loops (`BREAK_OUTSIDE_LOOP`). No labeled `break 'lbl` in v0.1. **`ForRange` `continue`** jumps to latch before `i += step` + invariant step check. **`while` `continue`** (no implicit step!) MUST execute explicit `@decreases` progress update before `continue` or `aion-ir` rejects `CONTINUE_STALLS_VARIANT`. | `break` records `broke=true` and asserts `@invariant`; post-loop assumes **`inv && (!cond \|\| broke)`** (**never** `!cond` on `break`!). |
| **Bounded `while`** | **ADOPT (Strict)** | Bare `while`/`loop` banned. Requires `@max_iters(N)` with **`1 <= N <= 65536`** (bans `u32::MAX` — `N+1` overflows `u32` and breaks `8 GiB/300 ms` DoS cap) **AND** `@decreases(expr)`. | **`--no-unwinding-assertions` FORBIDDEN** in Tier-1 certification; must prove `iters <= @max_iters` (or inductive proof + bound). Tier-2 traps exhaustion (`__builtin_trap()`). |
| **`@invariant(e)`** | **ADOPT** | Pure `bool` (`effects==["pure"]`), loop-visible bindings only. | Unbounded proof: (1) base case (`n==0` & entry), (2) inductive `havoc` step preserving `inv`, (3) post-exit `inv && (!cond \|\| broke)`. |
| **`@decreases(e)`** | **ADOPT** | Mandatory on `while`; optional on `ForRange` (default `hi - i`). Pure `IntType`, **`entry >= 0`**, **forbidden `overflow=wrap`**, `prev > next >= 0` every iteration. | Verified with **`--overflow-check`**; guarantees total termination. |
| **`assert(e);`** | **ADOPT** | Pure `bool`. **Inside `for_lanes` (`tail=mask`), MUST be predicated by active mask:** `assert(!active_mask \|\| e)` (prevents spurious traps on inactive padding lanes, §5.2). | Tier-1 (`:smt-proved`): elided / `[[assume(e)]]`. Tier-2: `__builtin_trap()` (never unproved `[[assume]]`). |
| **`unreachable();`** | **ADOPT** | Dead branch marker; bottom type (`!`). | Tier-1: `__builtin_unreachable()`. Tier-2: `__builtin_trap()`. |
| **`defer`** | **REJECT (v0.1)** | Replaced by `:epoch-arena`, `:slab-generational`, and `AionDropFn` at `__exit:` (Contract 11). | Zero hidden unwinding edges. |

---

## 3. Missing Declarations, Type-Safety, Hygiene & DoS Bounds

### 3.1 Missing Declarations (Absent from `SPEC-001` §2.2)
1. **`ConstDecl` (`const` & Lookup Tables):** `const dsp.lut4:Array<u32,4>=[u32(1),u32(2),u32(4),u32(8)];` (optional `@align(64)`, `ArrayLen <= 65536`, `sizeof <= 64 MiB`). `effects==["pure"]`, `.rodata` only, compile-time constant initializer. **Fixed hash partition: ALWAYS `0xA1`** (Architect/human-locked — eliminates context-dependent partition drift across `0xA1`/`0xA3` and closes the `@oracle` bypass where a `Specialist` mutating a `const` in `0xA3` alters `0xA2` semantics!). Transitive `const` dependencies fold into `0xA1` and **`0xA2` (`oracle_hash`)** (verified §5.5).
2. **Nominal Newtype (`NewtypeDecl`):** `type phys.Meters=f32;` (`#[repr(transparent)]`, zero overhead, `AionAbiV1` POD if wrapping `AbiType`). **Zero implicit coercion** with `Seconds`/`f32` (`rustc E0308`, §5.3). Because `SPEC-001` §6 restricts `ScalarAlu`/`SimdLaneOp` to `I`/`F`, arithmetic unwraps via `.raw()` and re-wraps via `Meters::wrap(x)`; value refinements live on `@requires`/`@ensures`; `@transparent` aliases bypass nominal separation (discouraged for units).
3. **Multiple Returns:** Keep **`outputs` len == 1** in `lang_epoch = 1` (`Tuple` banned). Return a named `Struct` (`struct DivRem { q: i32, r: i32, }`); internal AION calls SROA in registers while `AionAbiV1` boundaries pass `#[repr(C)]` `T* out_ret`.

### 3.2 Variable Hygiene, Arithmetic Safety, Blind Spots & Contract 10 / `INFRA-001` Caps
| Topic | Normative Safety Law |
| :--- | :--- |
| **Shadowing & `rebind`** | Silent shadowing banned (`SHADOWED_BINDING`). Explicit `rebind x:T=expr;` is **FORBIDDEN** on input parameters, `result`, `outputs[0].name`, `const_slot` bindings, or any var referenced by `@invariant`/`@decreases`/`@ensures`; `@ensures` resolves input names in pre-call scope. |
| **Definite Assignment** | `let [mut] x:T=expr;` requires initializer; partial-`if` uninitialized returns rejected (`rustc E0381`, §5.3). |
| **Arithmetic & Div/Rem** | Infix `+ - * / %` defaults to `overflow=trap` (`SPEC-001` §6; `div-by-0`, `INT_MIN / -1` trapped, verified w/ `--overflow-check` §5.2). Explicit `overflow=wrap` / `overflow=sat` only via `alu::*`. |
| **Boolean & Coercions** | `&&`/`\|\|` short-circuit `bool` only (no side effects in `for_lanes`); `alu::select`/`simd::select_mask` eager branchless. **Zero implicit coercions.** |
| **Recursion & DoS Caps** | Unbounded recursion banned; helpers require **`@max_depth(N)` with `N <= 32`** (`SPEC-001` §11). **AST nesting `<= 64`**, single-node tokens **`<= 2048`**, pre-DOM JSONL line **`<= 32 KiB`** (multiple `ByteLit <= 4096 B` can compound past `32 KiB`!), `unroll <= 16`, `ArrayLen <= 65536`, `sizeof <= 64 MiB`. |
| **`Match` & `NaN`/`-0.0`** | Exhaustive; float patterns match bitwise via **`@fp(f32, 0x7fc00000)` (`FpConst`)**, never bare `NaN`. |
| **Pointers, Bytes & Paths** | No `NULL` outside `OpaqueCtx`. `ShortStr <= 160` UTF-8 B; `ByteLit <= 4096 B` (larger in `.aib`). **`SafeRelPath` + `O_NOFOLLOW`/`RESOLVE_BENEATH`** (no symlinks/hardlinks) mandatory for `.aib` blobs, boot-gate hw-sig cache, disk `mmap`/`io_uring` reads, and `migrate` capsules (§5.5). |
| **`for_lanes` & Atomics** | Pure ALU/SIMD, local `let`/`set`, masked `assert(!active \|\| e)`; no `io.*`, `device.dispatch`, `return`/`break`/`continue`/`?`, or cross-lane mutable aliasing (`E0499`, §5.3). Atomics/MMIO excluded from pure `FnNode`s (`ExternCppNode`/`RFC-009`). |

---

## 4. Boot-Gate, CPU/GPU/NPU Routing, Disk Transcoding, Evolution & WSL2 Matrix

### 4.1 Startup `@gate` & `const_slot` (Copy-and-Patch, Contract 7 & `T09`)
```aion
@epoch(1)
@gate(l3_bytes,gpu_crossover_n,arena_huge_base)
const_slot hw.gpu_n:u32=probe(gpu_crossover_n,u32(65536),u32(1024)..u32(1048576));
```
- **Bounds, Immutability & Types:** Explicit `min..max` bounds required in source and hashed in **`0xA1`** (`min <= default <= max`); types restricted to immediate-patchable scalars **`u32 | u64 | i32 | i64`** (ban `Batch`/`SliceMut`/`Result`/floats). Power-of-two check enforced on ring/arena masks. Strictly immutable (`set_stmt`/`mut`/`SliceMut` alias banned, `E0384`). **Forbidden inside `scalar_oracle`, `@requires`, `@ensures`, and `Array` lengths.** Probed overrides can **never** bypass host safety caps (`cuda_mem_cap_mb <= 1536`).
- **Symbolic Proof & Cache Flush:** `ESBMC` MUST quantify `const_slot` **symbolically over `[min, max]`** — constant-folding the default invalidates Tier-1 `0xB1` receipts when patched at boot (§5.2). Staging RW→RX patching invokes **`FlushInstructionCache` (Windows)** or **`__builtin___clear_cache` (POSIX/ARM64)**; under HVCI/W^X denial, lowers transparently to `PROT_READ`/`PAGE_READONLY` `ConstantTable` + `fat-static` slices.

### 4.2 `@route` + `@variant` + `@oracle` + `policy_ext` `hybrid.*_ratio_pm` (Contract 8, `SPEC-001` §9)
```aion
@epoch(1)
@effects(device.dispatch,io.fs)
@policy(hybrid_split=true,gpu_sat_limit=8,cuda_mem_cap_mb=1536)
@policy_ext{hybrid.cpu_simd_ratio_pm=250,hybrid.gpu_ratio_pm=750}
@route(
  ColdDisk=>io.unpack_and_fma(fallback=x86-avx512),
  HostAoSoA=>dsp.avx512(fallback=x86-avx512),
  UnifiedShared=>dsp.npu(on=npu_queue_saturated,fallback=x86-avx512),
  DeviceVRAM=>dsp.sm120(on=gpu_queue_saturated,fallback=x86-avx512),
)
@oracle{alu::fma<f32>(x,gain,bias)}
@variant(x86-avx512,AoSoA-16,0,16){simd::vfma<f32,16>(x,gain,bias)}
@variant(cuda-sm120,SoA-32,0,32){simd::vfma<f32,32>(x,gain,bias)}
@variant(slang-spirv,SoA-32,0,32){simd::vfma<f32,32>(x,gain,bias)}
@variant(iree-npu,SoA-64,0,64){simd::vfma<f32,64>(x,gain,bias)}
fn dsp.route_fma(x:f32,gain:f32,bias:f32)->out:f32{
  return alu::fma<f32>(x,gain,bias);
}
```
- **Target Parity & Predicate Separation:** Uses `SPEC-001` §9's closed **hyphenated** 12-target enum (`x86-avx512`, `cuda-sm120`, `arm64-neon`, `slang-spirv`, `iree-npu`, etc.; underscored names rejected §5.4). Separates boolean saturation predicate **`on=`** from fallback target **`fallback=`**. **Zero mid-loop ISA/vendor queries** (e.g., `has_avx512`) inside `FnNode` loops.
- **Contract 5/1/9 Invariants:** Every routed callee MUST satisfy **`effects(route_target) subset_eq effects(caller)`** (`ColdDisk` disk read requires `io.fs`!) and match the enclosing `contract_hash`/`oracle_hash`.
- **NPU & `policy_ext` `hybrid.gpu_ratio_pm` / `hybrid.cpu_simd_ratio_pm` Determinism:** Extends `T09`'s indirect table slot to `(residency_tag: 2b, sat_bits: 2b)` (adding NPU queue-saturation bit alongside `gpu_queue_saturated`, reconciling `MiniModelNode` `model_hash`/`quant`/`runtime`). Keeping `Policy` closed at **20 keys**, `policy_ext` **`hybrid.gpu_ratio_pm` / `hybrid.cpu_simd_ratio_pm`** (`0..=1000`, `sum==1000`) partition chunks aligned to `lcm(16, 32)` with fused `AoSoA-16 ↔ SoA-32` transpose at the boundary and deterministic chunk-order reduction trees under `:fp :strict`.

### 4.3 `storage` Disk Layout + Zero-Copy `transcode` (Contract 8)
```aion
@epoch(1)
storage io.frame_v2 endian(le) runtime(FrameTile){
  sample:f16 @bits(0,16) bounds(f16(-1.0)..f16(1.0)) transcode(unpack_fp16_to_f32),
}
```
- Binds bytes-at-rest to `runtime(StructName)` (`StorageSchema.runtime_struct`). Enforces sorted non-overlapping `@bits(off, width)`, `1 <= width <= bitwidth(wire_type)`, and alignment checks. **`bounds(lo..hi)` MUST lower to ordered finiteness `isfinite(x) && fle(lo, x) && fle(x, hi)`** — `!(x < lo || x > hi)` silently passes `NaN` (caught §5.2!). **`effects(transcode_fn)` MUST be `["pure"]`** (or `["mem.arg_mut"]` for in-place dst tile only; no `io.*`/`device.dispatch`/`ffi.external`). Read-only `unpack` requires `:smt-proved` or `>=100k` oracle receipts; bidirectional formats specify an explicit inverse `pack` kernel.

### 4.4 Upgradability: `AutoUpgrade` vs Runtime `migrate` (`SPEC-002`, `T17`)
```aion
@epoch(2)
@deprecated(since=2,min_removal_epoch=3,replace_with="dsp.tile16",rule_id="R_tile16",msg="use tile16")
@migrate(from_epoch=1)
@ext{acme.owner="dsp"}
@policy_ext{acme.hint=1}
migrate dsp.tile8_to_16(src:Batch<Tile8,8>)->Result<Batch<Tile16,16>,i32>{
  return transcode_tile(src);
}
```
- **`@deprecated` (`SPEC-002` §1/§3.2):** `semver:minor`, **zero hash impact (`None`)**, proof receipts retained (NOT `0xA1`!). Enforces grace (`>=2` minor AND `>=1` epoch), records `min_removal_epoch` & `rule_id`, and ties into **`tombstones.rs`** single source of truth (never reuse retired names/CRC32/`isa_mask`/CBOR tags/`AionStatus`).
- **4-Slot Extensions (`SPEC-002` §2.1):** `@ext` (`adv`), `@policy_ext` (`0xA4`), `@body_ext` (`0xA3`, **callable-only**: `FnNode`/`ExternCppNode`/`MiniModelNode`; RFC-014 decides whether `MigrateDecl` is added; unknown keys require `{"<ns>.fallback":"ignore_hint"}` matching outer `<ns>`, never bare strings!), `@contract_ext` (`0xA1`, `architect`/`human` only). Enforces `aion.*` reservation (`EXT_RESERVED_NAMESPACE`), `breaker` RO ACL, `arr<=16`, `ShortStr<=160` UTF-8 B, `<=8` keys/map, depth `<=4`, `<=1024 B`/slot, `<=2048 B` total, `additionalProperties: false` on nested AST objects, and bans `policy_ext`/`ext` touching `fp_reassoc_max_ulp`/`max_ulp`.
- **Compile-Time `AutoUpgrade` vs Runtime `migrate`:** `AutoUpgrade` (`R_k`, total/pure/idempotent, `0xB3` chained receipt, `0xB4` cycle check, `steps<=256`, `hops<=32`, post-upgrade `tokens<=2048`, `0xB5` ruleset hash, `.aim` `prev_contract_hash`/`upgrade_chain_hash`/`min_reader_epoch`/`epoch_skew_policy`) lifts AST schemas offline. Stateful **`migrate`** converts live hot-swap capsules (`1 <= from_epoch < @epoch(N)`, returns `Result<Dst, E>`, rejects tombstoned `from_epoch` symbols unless bridged), runs under atomic epoch-quiescent drain with **effects restricted to `["pure"]` or `["mem.arg_mut","arena.alloc"]`** (blocking `io.*`/`ffi.external` banned), and allocates dst on caller/target arena (zero cross-CRT ownership transfer).

### 4.5 WSL2 Silicon Verification Matrix
| Target | Verification Tool / Flag | Host Limit / Caveat |
| :--- | :--- | :--- |
| `x86-avx512` / `x86-avx2` | `llvm-mca -mcpu=znver4` + `libhwloc` CCD pinning | Cycle-accurate latency/port audit |
| `cuda-sm120` | `nvcc -ccbin /usr/bin/g++-13 -arch=sm_120` | Hard cap `AION_CUDA_TEST_MEM_CAP_MB=1536` |
| `slang-spirv` | `spirv-val` + `llvmpipe` | **Functional-only; no native Vulkan on WSL2** |
| `arm64-neon` | QEMU `aarch64` user-mode | **Functional-only NEON validation** |

---

## 5. Live Verification Results (`/tmp/research_t29_verify.py` → `/tmp/t29_verify/results.json`)

Host: Threadripper 7960X (WSL2 Linux `6.6.87.2 x86_64`), `clang++ 23.1.8`, `ESBMC 8.9.0` (`bitwuzla`), `rustc 1.101.0 --edition=2024`, `llguidance 1.11.0`, `t27_tok_code_128k` (`128,256` clean-BPE vocab).

### 5.1 Single-Exit Lowering (`clang++ -std=c++23` & `rustc`)
| Case | `rc` | Latency | Finding |
| :--- | :---: | :---: | :--- |
| `cpp23_goto_bypass_neg` | `1` | `31.63 ms` | **`error: cannot jump from this goto statement to its label`** (reproduces R1 bug) |
| `cpp23_do_while_pos` | `0` | `45.44 ms` | Scoped `do { ... break; } while (false);` + `__ret_init` compiles cleanly |
| `rust_labeled_block_pos` | `0` | `45.17 ms` | `'__exit: { ... break '__exit val; }` compiles cleanly |

### 5.2 `ESBMC 8.9.0` (`bitwuzla`, `prlimit --as=8589934592`, `--overflow-check`, **NO `--no-unwinding-assertions`**)
| Test Case | Verdict | `GOTO` / `BMC` (`ms`) | VCC (`gen/rem`) | Note |
| :--- | :---: | :---: | :---: | :--- |
| `single_exit_cold_300ms` | `WALL_TIMEOUT` | n/a (`332.74` wall) | n/a | Confirms `T08` persistent `.goto` worker need |
| `single_exit_scoped_bounded` (`--unwind 5`) | **`VERIFIED`** | `521` / `19` | `58/45` | Holds for `n<=4` only (unwinding asserted) |
| `inductive_loop_unbounded_n` (`n<=1,000,000`) | **`VERIFIED`** | `421` / `5263` | `17/17` | Base (`n==0`) + `havoc` step + `break` exit |
| `while_continue_valid` / `stall_neg` | `VERIFIED` / **`FAILED`** | `408`/`4` vs `400`/n/a | `31/18` vs `19/8` | Catches `violated: continue_decreases` |
| `while_max_iters_exhaust_neg` (`n=100, mi=16`) | **`FAILED`** | `399` / n/a | `18/1` | Catches `unwinding assertion loop 3` |
| `overflow_trap` / `div_by_0` / `INT_MIN/-1` | **`FAILED` ×3** | `414`/`436`/`567` | `1/1`, `2/2`, `5/4` | All caught by `--overflow-check` |
| `buggy_early_return` / `buggy_decreases` | **`FAILED` ×2** | `488`/`413` | `2/2`, `21/16` | Caught `single_exit_ensures` / `loop_decreases` |
| `for_lanes_masked_pos` / `unmasked_neg` | `VERIFIED` / **`FAILED`** | `427`/`1` vs `398`/n/a | `8/0` vs `8/1` | Inactive padding lane fails unmasked `assert` |
| `const_slot_symbolic_pos` / `neg` | `VERIFIED` / **`FAILED`** | `396`/`2` vs `402`/n/a | `1/1` / `1/1` | Catches failure at `max=1048576` (`def=65536` safe) |
| `storage_bounds_nan_pos` / `buggy` | `VERIFIED` / **`FAILED`** | `482`/`5` vs `414`/n/a | `2/0` / `1/1` | `!(x<lo\|\|x>hi)` silently passes `NaN` |
| `contract_single_exit` (`--enforce-contract`) | **`VERIFIED`** | `427` / `3` | `2/2` | Compositional scoped contract check |

### 5.3 `rustc 1.101.0 --emit=metadata` Shadow Borrow & Safety Check
- `valid_arena_ring_dma` (`rc=0`, `48.82 ms`, calls `EpochArena::alloc_slice` + `RingDma::claim_slot`); `neg_local_escape` (`E0515`, `39.84 ms`); `neg_newtype_confusion` (`E0308`, `52.86 ms`); `neg_uninit_partial_if` (`E0381`, `33.13 ms`); `neg_alias_early_ret` (`E0499`, `37.47 ms`); `neg_for_lanes_cross_alias` (`E0499`, `38.45 ms`); `neg_const_slot_mut` (`E0384`, `34.42 ms`). *(Note: Rust closures permit local `return`; `for_lanes` early-`return` ban is enforced strictly by `LARK_T29` + `aion-ir`.)*

### 5.4 `llguidance 1.11.0`, `B2-obj json_schema`, Round-Trip, Merge & Contract 9
- **`LARK_T29` (`128,256` vocab):** `compile=5.22 ms`; **`12/12` valid accepted** (all verbatim §4.1–§4.4, `?` desugar match expr, value `if/else`, `rebind`, `@fp`, `@align(64)`, `Meters::wrap`/`.raw()`, `for` `step`/`unroll`, `state.ephemeral`, `iree-npu`/`slang-spirv`); **`16/16` rejected** (`return`/`break`/`continue`/`?` in `for_lanes`, trailing lane expr, empty `{ }`, unbounded/no-`decreases` `while`, uninit `let`, stmt-after-tail, multi-stmt bare tail, missing `;`, `const_slot` no bounds / `f32`, `@max_depth(33)`, underscored target). Lark latency `p50=270.74 µs`, `p95=585.68 µs`, `p99=755.22 µs` (`368` tok) fails Contract 2 (`<=100 µs/tok`).
- **`B2-obj` `json_schema` Probe (extended nodes, `128,256` vocab):** `compile=0.73 ms`, `p50=13.09 µs`, **`p95=46.85 µs`**, `p99=82.60 µs` (`53` tok) — **passes Contract 2!** Keep MCP on `B2-obj` `json_schema` + post-parse `aion-ir` string checks; keep `C1t_cc` canonical on-disk.
- **Round-Trip Idempotency:** `C1t_cc` `12/12`, `B2` tuple `12/12`, `B2-obj` `12/12`, zero `T27` tag collisions (`true`).
- **`git merge-file` Orthogonal Edits:** Non-adjacent 1-entry/line edits (`@route`, `@policy`, `storage`, `@migrate`+`@deprecated`) = **`0/4` conflicts**; adjacent lines conflict under diff3 (`route_adj_lines`, `policy_adj_lines` = `CONFLICT(1)` — concurrent adjacent edits require AST-level merge).
- **Contract 9 `<=250 UTF-8 B` Diagnostics (`SPEC-002` §6 4-step trim):** **`11/11` `<=250 B`** (max `229 B`). Samples: `SHADOWED_BINDING` (`204 B`), `BREAK_OUTSIDE_LOOP` (`186 B`), `DEPRECATED_SYMBOL` (`159 B`, trimmed from `120 B` msg), `MAX_ITERS_CAP_EXCEEDED` (`199 B`), `FOR_LANES_CTRL_FLOW` (`190 B`), `CONST_SLOT_BOUNDS` (`184 B`).

### 5.5 Post-Parse `aion-ir` Security & Hash Sensitivity Checks
All `21/21` assertions passed in `/tmp/research_t29_verify.py`: `rebind` rejected on input/`result`/contract-ref/`const_slot`; `BREAK_OUTSIDE_LOOP`; `@max_iters(4294967295)` rejected / `65536` accepted; `const_slot` OOB / `cuda_cap>1536` / non-pow2 mask rejected; live **`O_NOFOLLOW` symlink blocked** + `../` traversal rejected; `JSONL > 32 KiB` (9× `4096 B` `ByteLit`) rejected; `@body_ext` bare string / mismatched `<ns>.fallback` / `aion.*` squat / non-callable `Struct` / `breaker` write rejected; `migrate` `from_epoch>=epoch` & tombstone rejected; `const` inside `@oracle` mutates `0xA2` (`b5976f075824` → `4fd99bb20733`).

---

## 6. Verified `LARK_T29` Core Delta & Disjoint `C1t_cc` ↔ `B2` / `B2-obj` Schema

Exact 2-space indent, reserved-keyword bans, and `@max_iters <= 65536` enforced post-parse per `T27` §5.2 (`LARK_T29` excerpt):
```lark
gate_decl: "const_slot " ident ":" patch_ty "=" "probe(" ident "," lit "," lit ".." lit ")" ";"
storage_decl: "storage " ident " endian(" ("le" | "be") ")" (" runtime(" ident ")")? "{\n" (ws sfield ",\n")+ "}"
sfield: ident ":" scalar_t " @bits(" nonneg_int "," pos_int ")" (" bounds(" lit ".." lit ")")? (" transcode(" ident ")")?
block: "{\n" (ws stmt "\n")+ ws "}" | "{\n" ws tail_expr "\n" ws "}" | "{" ws expr ws "}"
lane_block: "{\n" (ws lane_stmt "\n")+ ws "}"                                // unit only; ?-free lane_stmt!
match_arm: expr | "{" ws ret_stmt ws "}"
route_entry: res_tag "=>" ident "(" ("on=" ident ",")? "fallback=" target ")"
target: "scalar-ref" | "x86-avx2" | "x86-avx512" | "arm64-neon" | "arm64-sve2" | "wasm128"
      | "cuda-sm120" | "hip-gfx1200" | "slang-spirv" | "slang-dxil" | "slang-metal" | "iree-npu"
eff: "pure" | "mem.arg_mut" | "state.ephemeral" | "arena.alloc" | "device.dispatch" | "io.fs" | "io.net" | "clock.read" | "ffi.external"
```

| Construct | `C1t_cc` Surface | `B2` Tuple Tag / Key (no `T27` collision!) | `B2-obj` Fixed-Key Object | Hash | SemVer |
| :--- | :--- | :--- | :--- | :---: | :---: |
| Explicit `return` | `return expr;` | `"Rt"` | `{"k":"Return","val":e}` | `inh` (`0xA3`) | `major` / E1 flag |
| `?` / `try` | `expr?` | Desugars (`Match`+`Return`) | `{"k":"Try","val":e}` or desugar | `inh` (`0xA3`) | `minor` |
| `break` / `continue` | `break;` / `continue;` | `"Br"` / **`"Co"`** *(not `"Cn"`!)* | `{"k":"Break"}` / `{"k":"Continue"}` | `inh` (`0xA3`) | `major` |
| Bounded `while` | `@max_iters` `@invariant` `@decreases` `while` | `"Wh"` | `{"k":"While","max_iters","inv","dec","cond","body"}` | `inh` (`0xA3`) | `major` |
| `assert` / `unreachable` | `assert(e);` / `unreachable();` | `"As"` / `"Ur"` | `{"k":"Assert","expr":e}` / `{"k":"Unreachable"}` | `inh` (`0xA3`) | `major` |
| `const` table | `@align(64)? const id:T=e;` | Top `k:"Cd"` *(not `"Cn"`!)* | `{"k":"ConstDecl","id","align","ty","val"}` | **`0xA1`** (fixed) | **`major`** |
| Nominal newtype | `type id=T;` (`wrap`/`raw`) | Top `k:"Nt"` | `{"k":"NewtypeDecl","id","ty"}` | `0xA1` | **`major`** |
| `rebind` | `rebind x:T=expr;` | Lowers to fresh SSA `"L"` | Fresh SSA `Let` | `inh` (`0xA3`) | `minor` |
| `@gate`/`const_slot` | `const_slot id:int=probe(k,def,lo..hi);` | Top `k:"Gs"` | `{"k":"ConstSlotDecl","id","ty","key","def","min","max"}` | `0xA1` (bounds+def) | **`major`** |
| `@route` / `@policy_ext` | `@route(Res=>f(on=?,fallback=t))` | Top **`"ro"`** *(not `"rt"`=`rtld`!)* + `px` (`hybrid.*_ratio_pm`) | `{"k":"RouteSpec","arms":[{"res","callee","on","fallback"}]}` | **`0xA3`** (`body_hash`, `ro`) / `0xA4` (`px`) | `minor`/`major` |
| `storage` `bounds`/`transcode` | `f:f16 @bits(0,16) bounds(..) transcode(fn)` | `"bd"`, `"tc"` in `s_field` | `{"bounds":[lo,hi],"transcode":fn}` | `0xA1` | `major` |
| `@deprecated` / `migrate` | `@deprecated(...)` / `migrate id` | `"dep"` meta / Top `k:"Mg"` | `{"k":"MigrateDecl","id","from_epoch","src_ty","dst_ty"}` | **`None`** / `0xA1`+`0xA3` | `minor` / **`major`** |

---

## 7. Threats to Validity & Spawned Follow-Up RFC Cards

- **Disclaimers:** (1) Cold `ESBMC` frontend (`396–567 ms`) exceeds `300 ms` (`T08` persistent `.goto` worker required); unbounded inductive proof took `5.26 s` (`bmc=5263 ms`). (2) Custom Lark `128K` masking (`p95=586 µs`) fails Contract 2; `B2-obj json_schema` probe covers an extended-node subset with unconstrained strings. (3) Token costs (`57/60/63`, `3 vs 1`) use synthetic `t27_tok_code_128k` (no offline `o200k`/`Llama-3`/`Qwen` weights). (4) No live LLM edit-accuracy A/B study was run. (5) Diff3 conflicts on adjacent lines require AST-level merge tooling. (6) Full `crates/aion-ir`/`aion-verify`/`aion-runtime` conformance tests remain pending.
- **Spawned Child Cards (`semver:major` requires human `/approve` from `kuncarous`):**
  1. **`docs/rfcs/RFC-012_const_tables_and_unit_newtypes.md`** (`pipeline:rfc`, `semver:major`): `ConstDecl` (`0xA1` fixed, `@align`, transitive `0xA1`/`0xA2` hashing) & nominal `NewtypeDecl` (`#[repr(transparent)]`, `.raw()`/`::wrap`, `AionAbiV1`).
  2. **`docs/rfcs/RFC-013_control_flow_return_try_and_loop_proofs.md`** (`pipeline:rfc`, `semver:major`): Hybrid `return`, `?` desugar, Epoch-1 CPS threading, scoped `do/while(false)`/`'__exit` lowering, `for_lanes` ban (incl. `?` & masked `assert`), bounded `while` (`@max_iters<=65536`, inductive proof, `--overflow-check`, no `--no-unwinding-assertions`), `rebind`/no-shadow, `B2`/`B2-obj` schema.
  3. **`docs/rfcs/RFC-014_boot_gate_route_transcode_and_migrate.md`** (`pipeline:rfc`, `semver:major`): `@gate`/`const_slot` (`[min,max]`, symbolic ESBMC, `FlushInstructionCache`/HVCI RO), hyphenated `@route` (`on=`/`fallback=`, `iree-npu`/`slang-spirv`, `policy_ext` `hybrid.gpu_ratio_pm`/`hybrid.cpu_simd_ratio_pm`), `storage bounds`/`transcode`, `@deprecated`/`migrate` (`tombstones.rs`, `body_ext` legality, Contract 11 `__exit:` lifecycle, WSL2 silicon matrix).
