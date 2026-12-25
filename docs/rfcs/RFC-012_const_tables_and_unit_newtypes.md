# RFC-012: Const Tables (`ConstDecl`) and Nominal Unit Newtypes (`NewtypeDecl`)

**Status:** Phase-A Normative RFC (`pipeline:rfc`, `semver:major`, `milestone:v0.1`, Round 2) — requires explicit human `/approve` from `kuncarous` after critic convergence.
**Target Crates:** `crates/aion-ir`, `crates/aion-mcp`, `crates/aion-verify`, `crates/aion-runtime`, `crates/aion-codegen-cpu`, `crates/aion-codegen-accel`.
**Contracts:** Enforces Contracts 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11. **Upstream:** `RFC-011` (`C1t_cc`/`B2-obj`/`.aib`/`ByteLit`, Option A `lang_epoch=1`), `SPEC-001`, `SPEC-002`, `RFC-001`, `T29`.
**Verifiers:** `/tmp/verify_rfc012.py`, `/tmp/verify_rfc012_part2.py`, Round-2 inline verification (§7.1).

> **Executive Decision:** This `semver:major` RFC specifies the two compile-time value/type declarations added in `RFC-011` without enlarging the `28` runtime expression/atom tags or the `4`-hash identity model: (1) **`ConstDecl` (`k:"Cd"`)** — immutable, pure, `:fp :strict` `.rodata` constants and lookup tables fixed in **`0xA1` (`contract_hash`)**, with **reachability-partitioned** dependency folding into caller `0xA1` (contract), `0xA2` (`oracle_hash`), and `0xA3` (`body_hash`, preserving Contract 1 immutability); and (2) **`NewtypeDecl` (`k:"Nt"`)** — zero-overhead nominal unit wrappers (`#[repr(transparent)]`, `sizeof`/`alignof` identical to base type, `aion.abi_min_align` **forbidden**, explicit `::wrap`/`.raw()`, zero implicit coercion, ABI-transparent erasure across `AionAbiV1` `extern "C"` boundaries).

---

## 1. Scope, Non-Goals & `ConstDecl` vs `const_slot` Boundary

1. **In Scope:** Syntax (`C1t_cc`/`C2t_cc`), `B2` (internal IPC), `B2-obj` (MCP `json_schema`), `Tuple-CBOR` (`.aib` + `aib_ref`), `const_eval`, reachability-partitioned `0xA1`/`0xA2`/`0xA3` hashing, `.rodata`/GPU placement, nominal type rules, `Batch<Struct, N>` striping, `AionAbiV1` cross-DLL lowering, `ESBMC`/shadow `rustc` verification, role ACLs, and Contract 9 diagnostics.
2. **Non-Goals:** Mutable globals (permanently banned — use `:epoch-arena`/`:slab-generational` or `state.ephemeral` caps); boot-time stencil patching (`const_slot`, `RFC-014`); hybrid `return`/`?`/loop proofs (`RFC-013`); SI dimensional algebra operators (e.g., `Meters / Seconds -> Velocity`, deferred to future epoch / child spec).

| Property | `ConstDecl` (`RFC-012`, `k:"Cd"`) | `const_slot` (`RFC-014`, `k:"Gs"`) |
| :--- | :--- | :--- |
| **Binding Time** | Compile-time constant (`const_eval`) | Startup boot-gate (`<= 2 ms` micro-probe) |
| **Memory Section** | `.rodata`/`.rdata`, GPU `__constant__` / `__ldg` / UBO / SSBO | `RW->RX` stencil immediate or `PROT_READ` `AionCalibTable` |
| **Hash Partition** | Self **`0xA1`**; caller folded by reachability (`0xA1`/`0xA2`/`0xA3`) | Bounds/default/flags in **`0xA1`**; runtime value symbolic |
| **Allowed in `@oracle`/`@requires`/`@ensures`/`@max_iters`/`Array<T,N>`** | **Yes** (`pure_expr`, `:fp :strict`) | **No** (`RFC-011` §5.1) |
| **`ESBMC` Model** | Concrete bit-exact constant values | Symbolic quantifier over `[min, max]` |

---

## 2. `ConstDecl` — Immutable Constants & `.rodata` Lookup Tables

### 2.1 Canonical Syntax (`C1t_cc` / `C2t_cc`), `@align` & Type Legality
```aion
@epoch(1)
@intent("4-entry shift lookup table")
@provenance(architect,1,aion.init)
@effects(pure)
@fp(strict)
@align(64)
const dsp.lut4:Array<u32,4>=[u32(1),u32(2),u32(4),u32(8)];
```
- **Formatting & `@attr` Order (`RFC-011` §1.1):** Strict UTF-8 (no BOM), LF, zero tabs/CRLF, 1 `@attr`/line in order `@epoch`, `@intent`, `@provenance`, `@effects`, `@deprecated`, `@ext`, `@policy_ext`, `@contract_ext`, `@fp`, `@align`. Zero spaces around `=`, `:`, `,`. Inline `[e0,e1,...]` carries **zero trailing comma**.
- **Inline vs `.aib` Externalization Caps (Reconciled):** Every inline `ConstDecl` text node MUST satisfy **`<= 2048` tokens, `<= 32 KiB`/node, `<= 32 KiB`/line, and `<= 512` lines/node**; any `ByteLit` initializer is additionally capped at **`<= 4096 B` decoded** (and encoded node `<= 2048` tok). Tables fitting `ArrayLen <= 65536` and `sizeof <= 64 MiB` that exceed any inline cap **MUST** externalize to `.aib` via `aib_ref` (§2.3).
- **Mandatory Invariants:** `effects == ["pure"]`; `fp == "strict"`. Duplicate `@attr`/`DUPLICATE_KEY` and reserved-keyword names (`RESERVED_KEYWORD_BINDING`) are rejected.
- **Type Legality (`CONST_ILLEGAL_TYPE`):**
  - **Legal:** `ScalarType`, `NamedType` referencing `Struct`/`Enum`/`NewtypeDecl` composed recursively of legal const types, `ArrayType<T, N>` (`1 <= N <= 65536`, checked `sizeof(ty) <= 64 MiB`), `OptionType<T>`, `ResultType<O, E>`, `ResidencyTag`. (`Array<u8, N>` may initialize from `ByteLit` iff `len(decoded) == N` within the `ByteLit` cap above.)
  - **Forbidden:** `unit`, `Slice`, `SliceMut`, `Handle<T>`, `OpaqueCtx`, `Batch`, `DiskSpan`, `Vec` (ISA-width dependent).
- **Alignment (`@align`, `CONST_ALIGN_INVALID`):** Optional `al` must be a power of 2 in `{1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048, 4096}` (`SPEC-001` §2.2). Effective alignment is `eff_align = max(natural_align(ty), al_attr, contract_ext["aion.abi_min_align"])`. Setting `@align(k) < natural_align(ty)` is a hard error.

### 2.2 Pure Compile-Time Evaluator (`const_eval`), Rounding, DAG Memoization & DoS Caps
- **Closed `const_eval` Subset:** Initializer parses strictly as `pure_expr` (`RFC-011` §1.3) or `aib_ref` (§2.3): **forbids** `return`, `break`, `continue`, `?`, `assert`, `unreachable`, `SetMut`, `ForRange`, `ForLanes`, `while`, `Call` to non-const functions, and `const_slot`. Legal nodes:
  - Leaf atoms: `Lit`, `FpConst`, `ArrayLit`, `StructLit`, `EnumLit`, `OptionLit`, `ResultLit`, `ResidencyLit`, `ByteLit` (capped).
  - `Ref` to another `ConstDecl` (acyclic DAG only), `Field`, `If` (constant `bool` cond), `Match` (exhaustive), immutable `Let`, `<Nt>::wrap` / `.raw()` calls (§3.1), and pure `ScalarAlu` ops.
- **Bit-Exact Determinism (`CONST_EVAL_ERROR`, `SPEC-001` §6 Parity):**
  - **Integer & Shift Rules:** Integer arithmetic defaults to `overflow="trap"`. **`div-by-0` (`div_s`, `div_u`, `rem_s`, `rem_u`) ALWAYS traps regardless of `overflow` (`trap|wrap|sat`).** `INT_MIN / -1` yields `trap` (default), `wrap -> INT_MIN`, or `sat -> INT_MAX`; `INT_MIN % -1` yields `trap`, `wrap|sat -> 0`. Shifts (`shl`, `shr_u`, `shr_s`) with `amt >= W` trap under `overflow="trap"` and mask `amt mod W` under `overflow="wrap"`.
  - **Float Rounding & `FpConst`:** Zero host `libm`, zero target rounding variance, mandatory `:fp :strict` (IEEE-754-2019). Per `SPEC-001` §6, **`fp_to_int_{s,u,sat_s,sat_u}` default to `rounding="rz"`** (`fp_to_int_*` traps NaN/OOB; `*_sat_*` maps NaN->`0`), while rounding-bearing float ops (`fadd`, `fsub`, `fmul`, `fdiv`, `fma`, `fms`, `fnma`, `fnms`, `fp_cast`, `int_to_fp_s`, `int_to_fp_u`) default to `rounding="rn"`; explicit `rounding="rn"|"rz"|"ru"|"rd"` is honored bit-exactly. Non-finite or signed-zero floats (`-0.0`, `±Inf`, `qNaN`, `sNaN`, subnormals) MUST use bitwise `FpConst` (`@fp(f32,0x7fc00000)`).
  - **`f16`/`bf16` & `f*_strict` Transcendence:** `f16`/`bf16` evaluate via exact software IEEE-754 binary16 / bfloat16 conversion/arithmetic (preserving sign, subnormals, `±Inf`, NaN payloads); `f16`/`bf16` transcendence requires explicit `fp_cast` to `f32`. `f*_strict` transcendence (`f32`/`f64` only) uses `aion-core`'s pinned, libm-independent polynomial table (`<= 1 ULP`, host-independent).
- **Cycle Rejection, Memoization & Aggregate DoS Caps (`CONST_CYCLE`, Contract 10):** Direct (`A->A`) and mutual (`A->B->A`) dependency cycles are rejected by DFS/Tarjan SCC prior to evaluation. Evaluation MUST run in **topological memoized order** (each `ConstDecl` evaluated at most once — prevents exponential diamond re-eval). Hard caps: `const_eval` steps `<= 1,048,576`/node, **`<= 16,777,216` steps/module**, materialized `const_eval` allocation **`<= 256 MiB`/module**, transitive `ConstDecl` DAG depth **`<= 64`**, AST nesting depth `<= 64`, `ArrayLen <= 65536`, `sizeof <= 64 MiB`. Bottom-up `sizeof`/`alignof` MUST use **checked/saturating `u64` arithmetic** before any allocation (rejecting exponential aggregates such as `struct S_k { a: S_{k-1}, b: S_{k-1}, }`). Host secrets, credentials, env vars, and absolute paths are forbidden in `.rodata` (`RFC-011` §1.2).

### 2.3 Externalized Large LUTs (`.aib` Sidecar, `aib_ref` & Safe File Open)
- Tables fitting `ArrayLen <= 65536` and `sizeof <= 64 MiB` that exceed any §2.1 inline cap (`> 2048` tok, `> 32 KiB`/node, `> 32 KiB`/line, `> 512` lines/node, or `ByteLit > 4096 B` decoded) **MUST** externalize their canonical `ConstVal` payload into a content-addressed `Tuple-CBOR` (`.aib`) blob (RFC 8949 `canonical=True`, length-first sort, native `bstr` for raw bytes, pinned by `BLAKE3-256`).
- **Normative `aib_ref` Reference:** `C1t_cc`: `const dsp.big_lut:Array<f32,1024>=@aib("luts/big.aib","<64-hex-blake3>");` (`SafeRelPath` + `HexBytes32`). Wire forms (§4): `B2` `["Ab", path, blake3_hex]`, `B2-obj` `{"k":"Ab","p":path,"h":blake3_hex}` (valid solely as `ConstDecl.va` — zero growth to the `28` runtime `expr_tags`). **`0xA1` pins `{"k":"Ab","h":blake3_hex}` only** (excluding mutable path `p` so relocating the sidecar preserves `0xA1`, while any 1-bit payload change invalidates `0xA1`). Loaders MUST verify `BLAKE3-256(aib_bytes) == h` and decoded type/length parity with `ConstDecl.ty`.
- **Safe Open (`RFC-011` §1.2):** `SafeRelPath` + POSIX `openat2(O_NOFOLLOW, RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)` (macOS: `O_NOFOLLOW` + per-component `openat` walk) + `fstat` asserting `S_ISREG(st_mode) && st_nlink == 1` (Windows: `FILE_FLAG_OPEN_REPARSE_POINT` + `GetFileInformationByHandle`). Decode caps: blob `<= 64 MiB`, depth `<= 64`, array `<= 65536`, map `<= 64`, reject indefinite-length items and duplicate keys. Raw CBOR inside `.aion` is prohibited.

### 2.4 Deterministic Projections, Memory Placement, Silicon Lowering & Verification
- **Canonical Symbol Mangling (Injective):** Escape `_` → `__` and `.` → `_` (`a.b_c` → `a_b__c` vs `a_b.c` → `a__b_c`, collision-free): C++23 uses `aion_c_<mangled>` (`ConstDecl`) / `aion_t_<mangled>` (`NewtypeDecl`); Rust uses `AION_C_<MANGLED>` (`ConstDecl`), `AionAlign_<mangled>` (over-aligned wrapper), and `aion_t_<mangled>` (`NewtypeDecl`).
- **Deterministic `FpConst` Emission:** C++23 emits `std::bit_cast<T>(0x...u)` (`uint32_t` for `f32`, `uint64_t` for `f64`, `uint16_t` carrier for `f16`/`bf16`); Rust emits `f32::from_bits(0x..._u32)` / `f64::from_bits(0x..._u64)` (`u16` bit carrier for `f16`/`bf16` until stabilized).

| Target / Tool | Deterministic Lowering & Placement Rule | Constraint / Audit |
| :--- | :--- | :--- |
| **C++23 Projection** | **Always** bare `alignas(eff_align) static constexpr T aion_c_<m>[N] = {...};` (scalars omit `[N]`) in `.rodata`/`.rdata` (`sizeof == N*sizeof(T)`, zero wrapper padding) | Zero `.data`/`.bss`, zero static-init order fiasco, `-std=c++23 -Wall -Wextra -Werror` |
| **Rust Mirror** | If `eff_align > align_of::<T>()`: unique `#[repr(C, align(A))] pub struct AionAlign_<m>(pub T); pub static AION_C_<M>: AionAlign_<m> = ...;`; else bare `pub static AION_C_<M>: T = ...;` | Exact `size_of`/`align_of` `const _` asserts; zero `static mut`; writes fail `E0594` |
| **`x86-avx512`/`avx2`** | `eff_align >= 64 B` (`avx512`) / `>= 32 B` (`avx2`) enables aligned vector loads (`vmovaps`/`vmovdqa64`) | Audited via `llvm-mca -mcpu=znver4` |
| **`cuda-sm120`** | **Per-module cumulative `<= 64 KiB`** `__constant__` budget AND **uniform/warp-broadcast indexing only**; excess budget, `> 64 KiB`, or index-divergent gathers spill to `__ldg` / `const __restrict__` device buffer (up to `64 MiB`) | `nvcc -ccbin /usr/bin/g++-13 -arch=sm_120`; counts against `AION_CUDA_TEST_MEM_CAP_MB=1536` |
| **`slang-spirv`** | **`<= 128 B`** optional push-const (guaranteed min `maxPushConstantsSize`); **`<= 16 KiB`** guaranteed read-only UBO (`<= 64 KiB` device-gated on `maxUniformBufferRange`); **`> UBO limit`** (up to `64 MiB`) read-only SSBO | `spirv-val` + `llvmpipe` (functional-only on WSL2) |
| **`--package=isa-dylibs`** | Per-capsule immutable `.rodata` (no cross-CRT heap alloc, no `AionDropFn`, zero mutable globals) | Contract 11 heap/CRT isolation |
| **`ESBMC` / Tier-2** | Concrete bit-exact arrays/scalars (`--overflow-check`, `prlimit --as=8 GiB`, `300 ms`/node); OOB index fails | Tier-2 (`:fuzz-sanitized`) emits **zero `[[assume]]`**; bounds traps remain active |

---

## 3. `NewtypeDecl` — Zero-Overhead Nominal Unit Newtypes

### 3.1 Canonical Syntax, `::wrap` / `.raw()` & `Call.callee` Domain Amendment
```aion
@epoch(1)
@intent("Distance in meters")
@provenance(architect,1,aion.init)
@effects(pure)
type phys.Meters=f32;
```
- **Universal Wrapping & Unwrapping:** Construct via `phys.Meters::wrap(x)` (requires exact `typeof(x) == base_type`) and unwrap via `m.raw()` (returns exact `base_type`). Both are total, zero-cost identity ops legal inside `pure_expr` (`@requires`, `@ensures`, `@invariant`, `@decreases`, `@oracle`, `@variant`, `ConstDecl`). **Non-canonical `Nt::raw(m)` is banned** at parse time to preserve unique `format(parse(x)) == x`.
- **Zero Expression-Tag Growth (`SPEC-001` §1/§3.1 Delta):** Staying within `RFC-011` §2.3's frozen `28` expr/atom tags, `wrap`/`.raw()` serialize as `Call` nodes by **explicitly amending `Call.callee`'s domain** from `Ident` to **`CalleeIdent := Ident | (Ident "::" ("wrap" | "raw")) | "::raw"`** (`"::raw"` parse-only).
- **Deterministic Parse → IR Resolution:** Pure syntactic `parse(x)` emits `Nt::wrap(e)` directly as `callee: "<Nt>::wrap"`, and emits `e.raw()` (which omits the type syntactically) with sentinel `callee: "::raw"`. `crates/aion-ir` type-checking resolves `typeof(e) == Named(nt_id)` and rewrites `callee` to `"<nt_id>::raw"` (`ret_type: base_type`) **before** `0xA1..0xA3` canonical CBOR hashing. `format` always emits `<e>.raw()`. Both lower statically to zero-frame identity coercions.
- **Formatting & `@attr` Order:** `@epoch`, `@intent`, `@provenance`, `@effects` (`["pure"]`), `@deprecated`, `@ext`, `@policy_ext`, `@contract_ext`. Zero spaces around `=`, trailing `;`.

### 3.2 Base-Type Legality, Cycle Rejection & Stacking Rules
- **Legal Base Types:** `ScalarType`, `NamedType` (`Struct`, `Enum`, another `NewtypeDecl`), `Handle<T>`, `ArrayType<T, N>` (`1 <= N <= 65536`, checked `sizeof <= 64 MiB`), `OptionType<T>`, `ResultType<O, E>`.
- **Forbidden Base Types (`NEWTYPE_ILLEGAL_BASE`):** `unit`, `Slice`, `SliceMut`, `Batch`, `DiskSpan`, `OpaqueCtx`, `Vec` (prevents wrapping borrowed views or ISA-specific register widths).
- **Direct & Mutual Cycle Ban (`NEWTYPE_CYCLE`, `rustc E0072`):** Direct (`type A=A;`), mutual (`type A=B; type B=A;`), and indirect aggregate cycles (`type A=Wrap; struct Wrap{a:A,}`) are hard-rejected by SCC analysis prior to checked/saturating `u64` `sizeof` computation (§2.2; nesting/DAG depth `<= 64`, `sizeof <= 64 MiB`).
- **Distinct Stacking:** `type A=f32; type B=A;` creates **two distinct nominal types**. `B` does NOT implicitly coerce to `A` or `f32`; callers write `B::wrap(A::wrap(x))` and `b.raw().raw()`.

### 3.3 Nominal Isolation, Arithmetic Policy & `Batch<Struct, N>` Striping
- **Strict Nominal Equality (`NEWTYPE_TYPE_MISMATCH`, `rustc E0308`):** Two newtypes over identical base types (e.g., `phys.Meters` and `phys.Seconds` over `f32`) are incompatible across `Let`, `SetMut`, `Call`, `FnNode` params/returns, `Struct` fields, `If`/`Match` arms, `ArrayLit`, `Option`, and `Result`. Zero implicit widening, narrowing, or unwrapping.
- **Explicit Arithmetic (No Hidden Operator Magic):** Because `ScalarAlu` and `SimdLaneOp` operate strictly on `IntType`/`FloatType` (`SPEC-001` §6–§7), unit arithmetic explicitly unwraps and re-wraps: `phys.Meters::wrap(alu::fadd<f32>(a.raw(),b.raw()))`. Refinements (e.g., `d.raw() >= 0.0`) live in `@requires`/`@ensures`; equality uses unwrapped `alu::eq`/`alu::feq` (`:fp :strict`, never cross-unit).
- **`Batch<Struct, N>` `AoSoA` Striping (Contract 3):** Because `NewtypeDecl` forbids `aion.abi_min_align` (§3.4, §5.2), `sizeof(Nt) == sizeof(base_type)` and `alignof(Nt) == alignof(base_type)` hold unconditionally. A `Struct` field wrapping a scalar `NewtypeDecl` stripes identically to its base scalar (`float distance[16]` in `AoSoA-16` / `AVX-512`, `8` lanes `AVX2`, `4` lanes `NEON`/`WASM128`, `32` warp `SoA` GPU, `64` `iree-npu`) with zero lane padding or swizzle cost.

### 3.4 Zero-Overhead Representation, Shadow `rustc` & `AionAbiV1` Cross-DLL ABI (Contract 11)
- **Strict Layout Law:** `sizeof(Nt) == sizeof(base_type)` and `alignof(Nt) == alignof(base_type)`. **`contract_ext["aion.abi_min_align"]` is FORBIDDEN on `NewtypeDecl`** (`EXT_SLOT_FORBIDDEN_FOR_KIND`, §5.2) because over-alignment violates `#[repr(transparent)]` (`rustc E0692`), pads C++23 `struct alignas(64)` to `64 B != 4 B`, alters SysV (`MEMORY`/stack) and Win64 (indirect pointer) passing, and breaks `Batch` zero-padding striping. (Over-aligned types belong on `Struct` or `ConstDecl`.)
- **Shadow `rustc` Mirror:** `#[repr(transparent)] #[derive(Copy, Clone, Debug, PartialEq)] pub struct aion_t_phys_Meters(f32);` with `const fn wrap`/`raw` (`const _` assertions verify exact `size_of`/`align_of` parity; enforces `E0308`, `E0072`, `E0594`).
- **C++23 Internal Projection:** `struct aion_t_phys_Meters { float _raw; static constexpr aion_t_phys_Meters wrap(float v) noexcept { return {v}; } constexpr float raw() const noexcept { return _raw; } };` — **no `alignas(A)`** (`sizeof == sizeof(float)`, `alignof == alignof(float)`, `std::is_trivially_copyable_v` when wrapping POD).
- **`AionAbiV1` Cross-DLL Erasure (SysV / Win64 `__vectorcall` Safety):** At any **`extern "C"` `AionAbiV1` / `ExternCppNode` boundary**, a `NewtypeDecl` is legal **iff** its transitive base type satisfies `AbiType` (`SPEC-001` §4; else `NEWTYPE_NOT_ABI_SAFE`). Because `sizeof`/`alignof` match the base type strictly, the wrapper **erases losslessly to its underlying `AbiType`** (identical `XMM0`/`RDI` register passing and alignment across DLLs), while `aion_capsule_handshake_v1` verifies `0xA1` `contract_hash` (which folds contract-reachable `nt_deps`, §5.1) with **zero runtime tax**.

---

## 4. Wire Codecs (`C1t_cc`, `C2t_cc`, `B2`, `B2-obj`, `.aib`) & `LARK_RFC012`

Exact tag parity with `RFC-011` §2.3 (`node_k = 11`, `expr_tags = 28`, `top_keys = 58` — registering `"md": "max_depth"` in `0xA1`, matching `RFC-013`; **`"Cd"`** and **`"Nt"`** avoid `"Cn"` collision). **`ConstDecl.al` Wire Rule:** `B2` uses fixed arity-5 with `al: jint | null` (`null` = natural align); `B2-obj` and `0xA1` CBOR **omit `al` when absent** (no `null`, matching `SPEC-002` §2.2). **`ConstDecl.va` (`ConstVal`)** strictly uses frozen `RFC-011`/`T27` tags (no bare untyped JSON arrays): `ArrayLit` `["A",T,n,[e0,...]]` / `{"k":"A","t":T,"n":n,"vs":[e0,...]}`, `Lit` `["Lt",t,v]` / `{"k":"Lt","t":t,"v":v}`, `FpConst` `["Fp",t,"0x..."]` / `{"k":"Fp","t":t,"bits":"0x..."}`, or `aib_ref` `["Ab",p,h]` / `{"k":"Ab","p":p,"h":h}` (`ConstDecl.va`-only).

| Kind | `C1t_cc` Surface (`.aion`) | `B2` IPC Tuple (Non-Masked) | `B2-obj` MCP Object (`json_schema`) | `.aib` CBOR |
| :--- | :--- | :--- | :--- | :---: |
| **`ConstDecl`** | `@align(64)? const id:T=e;` | `["Cd",id,al\|null,T,va]` (`+` env) | `{"k":"Cd","i":id,"al"?:jint,"ty":T,"va":va}` (`+` env) | `canonical=True` |
| **`aib_ref`** | `@aib("rel.aib","<hex64>")` | `["Ab",p,h]` (`ConstDecl.va` only) | `{"k":"Ab","p":p,"h":h}` (`ConstDecl.va` only) | `canonical=True` |
| **`NewtypeDecl`** | `type id=T;` | `["Nt",id,T]` (`+` env) | `{"k":"Nt","i":id,"ty":T}` (`+` env) | `canonical=True` |
| **`wrap` / `raw`** | `Nt::wrap(e)` / `x.raw()` | `["C","Nt::wrap",[e],Nt]` / `["C","::raw"\|"Nt::raw",[x],T]` | `Call` (`callee:"Nt::wrap"\|"::raw"\|"Nt::raw"`) | `Call` (IR-resolved) |

- **Empirical Compact Wire Sizes (Live Round-2 Check, Single Canonical Schema):** Minimal body (`dsp.lut4` / `phys.Meters`): `ConstDecl` `C1t_cc=180 B`, `B2=111 B` (`113 B` w/`null`), `B2-obj=219 B`, `CBOR=69 B` (full envelope: `B2-obj=310 B`, `CBOR=196 B`); `aib_ref` decl `B2=130 B`, `B2-obj=185 B`; `NewtypeDecl` `C1t_cc=112 B`, `B2=26 B`, `B2-obj=39 B`, `CBOR=20 B` (full envelope: `B2-obj=118 B`, `CBOR=86 B`).
- **MCP `json_schema` Law (`RFC-011` §2.2):** MCP decoders MUST use **`B2-obj`** with unconstrained `{"type":"string"}` and `additionalProperties: false` (zero `prefixItems`, zero strict `pattern` regexes), keeping `llguidance` on the JSON string-slicing fast path (`<= 100 µs/tok`). `B2` is restricted to internal non-masked IPC. Post-parse `crates/aion-ir` validation enforces `ShortStr <= 160` UTF-8 B, `ident <= 128 B`, `SafeRelPath`, `HexBytes32`, `NsKey`, `aion.*` reservation, `ExtVal` caps (`<= 8` keys/map, `<= 16` elems/arr, depth `<= 4`, no `null`, Ryū finite `jfloat`, `<= 1024 B`/slot, `<= 2048 B` total), duplicate-key rejection, `RESERVED_CONTRACT_KEYS` (68 keys), and `<= 32 KiB`/node & line, `<= 512` lines/node, `<= 2048` tokens.
```lark
const_decl: ("@align(" pow2_align ")\n")? "const " ident ":" type "=" (pure_expr | aib_ref) ";"
aib_ref: "@aib(\"" safe_rel_path "\",\"" hex64 "\")"
newtype_decl: "type " ident "=" type ";"
nt_wrap_expr: ident "::wrap(" pure_expr ")"
nt_raw_expr: postfix_expr ".raw()"
pow2_align: "1" | "2" | "4" | "8" | "16" | "32" | "64" | "128" | "256" | "512" | "1024" | "2048" | "4096"
```

---

## 5. 4-Way Hash Folding, 4-Slot `ext` Legality & Role ACLs

### 5.1 Reachability-Partitioned Dependency Folding (Contract 1 Anti-Spec-Tampering)
- **Self Hashes:**
  - `ConstDecl` (`k:"Cd"`): `0xA1 = BLAKE3-256(0xA1 || cbor_canonical({k, id, lang_epoch, effects, fp, ty, va_norm, al?, contract_ext?, const_deps?, nt_deps?}))` where `va_norm` is `{"k":"Ab","h":blake3_hex}` for `aib_ref` (path excluded) or canonical `ConstVal` CBOR inline; `0xA2 = omitted`; `0xA3 = {}`; `0xA4 = policy_ext?`.
  - `NewtypeDecl` (`k:"Nt"`): `0xA1 = BLAKE3-256(0xA1 || cbor_canonical({k, id, lang_epoch, effects, ty, contract_ext?, const_deps?, nt_deps?}))`; `0xA2 = omitted`; `0xA3 = {}`; `0xA4 = policy_ext?`.
- **Strict Subtree-Reachable Folding (Fixes Contract 1 Drift):** Every referencing node `N` partitions its direct + transitive `ConstDecl`/`NewtypeDecl` dependencies (`[[id, h_0xA1], ...]` sorted by `id`) strictly by AST reachability — **never** folding body/variant-only refs into `N.0xA1`:
  - **`N.0xA1` (`contract_hash`):** deps reachable from `inputs`, `outputs`, `requires`, `ensures`, `Struct.fields`, `Enum.variants`, `Array<T,N>`, `StorageSchema.fields`, `MigrateDecl.{src_ty, dst_ty}`, `ConstDecl.{ty, va}`, `NewtypeDecl.ty`, `contract_ext`.
  - **`N.0xA2` (`oracle_hash`):** deps reachable from `scalar_oracle`.
  - **`N.0xA3` (`body_hash`):** deps reachable from `:body` or `:variants[*].body` (`const_deps`/`nt_deps` inside `0xA3` map).
- **Guarantee:** Adding, removing, or swapping a body/variant-only `ConstDecl` LUT (e.g., `dsp.lut_a -> dsp.lut_b` in an AVX-512 `@variant`) or local `NewtypeDecl` leaves **`N.0xA1` and `N.0xA2` bit-identical** and mutates only `N.0xA3` (invalidating `0xB1`/`0xB2`). Mutating a referenced `ConstDecl`/`NewtypeDecl` itself invalidates every dependent's affected partition (`0xA1`/`0xA2`/`0xA3`) and `0xB1`/`0xB2` receipts.

### 5.2 4-Slot `ext` Legality, `RESERVED_CONTRACT_KEYS` & Role ACLs (`RFC-011` §5.4, §6.2)
| Kind | `@ext` (`adv`) | `@policy_ext` (`0xA4`) | `@body_ext` (`0xA3`) | `@contract_ext` (`0xA1`) | `aion.abi_min_align` | `aion.deterministic_nan` | Write ACL (Create/Mutate) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **`ConstDecl`** | Legal | Legal | **FORBIDDEN** | Legal | Legal | **FORBIDDEN** | `architect`, `human` only (`specialist`/`breaker`/`importer` blocked) |
| **`NewtypeDecl`** | Legal | Legal | **FORBIDDEN** | Legal | **FORBIDDEN** | **FORBIDDEN** | `architect`, `human` only (`specialist`/`breaker`/`importer` blocked) |

- Using `@body_ext`, `aion.deterministic_nan` (either kind), or **`aion.abi_min_align` on `NewtypeDecl`** emits `EXT_SLOT_FORBIDDEN_FOR_KIND`. *(Reconciliation: amends `RFC-011` §5.4 to remove `NewtypeDecl` from `aion.abi_min_align`'s legal kinds; aligns `SPEC-002` §2.2.)* Any dot-segment inside `ext`/`policy_ext`/`body_ext` matching `RFC-011` §6.2's **68-key `RESERVED_CONTRACT_KEYS`** (incl. `align`, `const_val`, `decl_type`, `effects`, `fp`, `inputs`, `outputs`) fails with `EXT_CONTRACT_TAMPER`.

---

## 6. Contract 9 Diagnostics (`<= 250` UTF-8 B, 4-Step Trim)

All **8** `RFC-012`-specific codes follow `SPEC-002` §6's deterministic **4-step UTF-8-byte trim** (initial `node_id <= 32 B`, `suggested_ast_repair_op <= 32 B`, counterexample `<= 2` keys / `<= 24 B` ASCII-safe `encode_bytelit`; fallback drops counterexample → `node_id <= 16 B` → `op <= 16 B` → `node_id <= 8 B` + drop `extra`). Live-verified max **`217 B`** (`/tmp/verify_rfc012.py`):

| Error Code | Trigger Condition | Default Repair Op | Live Size |
| :--- | :--- | :--- | :---: |
| `CONST_ALIGN_INVALID` | `@align(k)` not pow2 in `1..4096` or `< natural_align(ty)` | `set_align_ge_nat` | `206 B` |
| `CONST_CYCLE` | Direct or mutual `ConstDecl` dependency cycle | `break_const_cycle` | `206 B` |
| `CONST_EVAL_ERROR` | Trap overflow, `div-by-0`, non-const op, or step/mem/depth cap breach | `fix_const_expr` | `201 B` |
| `CONST_ILLEGAL_TYPE` | Forbidden type, `sizeof` `u64` overflow, `> 64 MiB`, or bad `.aib` digest/type | `use_array_type` | `199 B` |
| `NEWTYPE_CYCLE` | Direct, mutual, or aggregate cycle (`rustc E0072`) | `break_newtype_cycle` | `198 B` |
| `NEWTYPE_ILLEGAL_BASE` | Forbidden wrapped base or `sizeof` `u64` overflow / `> 64 MiB` | `wrap_pod_or_scalar` | `205 B` |
| `NEWTYPE_NOT_ABI_SAFE` | Non-`AbiType` `NewtypeDecl` crossing `AionAbiV1` / `ExternCppNode` | `use_abitype_base` | `205 B` |
| `NEWTYPE_TYPE_MISMATCH` | Implicit coercion or cross-unit mix (`Meters` vs `Seconds` vs `f32`, `E0308`) | `unwrap_and_wrap` | `217 B` |

*(Reused `RFC-011`/`SPEC-002` codes: `EXT_SLOT_FORBIDDEN_FOR_KIND`, `CONTRACT_HASH_MISMATCH`, `DUPLICATE_ATTR`, `DUPLICATE_KEY`, `RESERVED_KEYWORD_BINDING`, `EXT_CONTRACT_TAMPER`, `BYTELIT_CAP_EXCEEDED`, `DEPRECATED_SYMBOL`.)*

---

## 7. Live Verification Evidence, Open Exit Gates & Child Specs

### 7.1 Container Verification Results (Threadripper 7960X, WSL2 `6.6.87.2 x86_64`)
- **Reachability-Partitioned Hashing (Round-2, `blake3` + `cbor2` `canonical=True`):** Baseline `phys.scale_dist` `0xA1=59cdf6900351`, `0xA2=4de1ee725f60`, `0xA3=e099122c7ada`. Swapping body-only LUT `dsp.lut_a -> dsp.lut_b` + adding local `phys.Temp` left **`0xA1`/`0xA2` bit-identical** and mutated `0xA3` (`51ece4be354e`). Mutating body-only `dsp.lut_a` payload likewise left **`0xA1`/`0xA2` bit-identical** and mutated `0xA3` (`aa685e8af1ae`). Changing `aib_ref` content digest drifted `0xA1` (`906f0e958ac1` → `034badde9432`).
- **Cycle Detection, Mangling & Codecs:** `4/4` cycle checks passed; injective `_`/`__`/`.` mangling round-tripped `6/6` edge IDs; single-schema `Tuple-CBOR`/JSON sizes verified (§4); **`8/8` diagnostics `<= 250 B`** (`max=217 B`).
- **`rustc 1.101.0 --edition=2024 --emit=metadata`:** `pos_fixed` (`rc=0`, `87.97 ms`: unique `AionAlign_dsp_lut4`/`AionAlign_dsp_lut2` wrappers, `aion_t_phys_Meters` `size_of`/`align_of` asserts, `f32::from_bits`, `u16` `f16` carrier); `neg_transparent_align` (`#[repr(transparent, align(64))]` rejected **`E0692`**, `65.36 ms`); R1 suite confirmed `E0308` (unit/raw), `E0072` (cycle), `E0594` (const mut).
- **`clang++ 23.1.8 -std=c++23 -Wall -Wextra -Werror -O2`:** `fixed.cpp` (`rc=0`, `112.43 ms`: bare `alignas(64) static constexpr uint32_t aion_c_dsp_lut4[4]` keeps `sizeof == 16`, unaligned `struct aion_t_phys_Meters` keeps `sizeof == alignof == 4`, `std::bit_cast<float>(0x7fc00000u)` passes, `extern "C" aion_scale_meters_v1` lowers to **`addss %xmm0, %xmm0; ret` (5 B)**). Negative: `struct alignas(64) Bad { float _raw; }` fails `sizeof == sizeof(float)` (`rc=1`).
- **`ESBMC 8.9.0` (`prlimit --as=8589934592 --overflow-check`):** `esbmc_lut_pos` **`VERIFIED` (`472.8 ms`)**; `esbmc_lut_oob_neg` **`FAILED` (`467.7 ms`)**; `esbmc_ovf_neg` **`FAILED` (`537.0 ms`)**.

### 7.2 Open v0.1 Exit Gates, Cross-Doc Amendments & Child Specs
- **Required Cross-Doc Amendments (Upon Human `/approve`):** (1) `RFC-011` §5.4: remove `NewtypeDecl` from `aion.abi_min_align`'s legal kinds; (2) `SPEC-001` §1/§3.1: extend `Call.callee` to `CalleeIdent` (`Ident | Ident "::wrap" | Ident "::raw"`, parse-only `"::raw"`); (3) `SPEC-002` §2.2: include `ConstDecl` in `aion.abi_min_align` (exclude `NewtypeDecl`).
- **Open Exit Gates:** (1) Full-AST `B2-obj` `json_schema` `llguidance` benchmark covering `ConstDecl`/`NewtypeDecl`/`aib_ref` + `11` node kinds (`p99 <= 100 µs/tok`); (2) real `o200k_base`/`cl100k_base`/`Llama-3`/`Qwen` token measurements (no offline weights in container); (3) persistent `.goto` `ESBMC` worker hitting `300 ms`/node (`467–537 ms` cold CLI baseline); (4) `crates/aion-ir` `const_eval` (memoized, `div-by-0`, `rz`/`rn`, `f16`/`bf16`, checked `sizeof`) + Tarjan SCC + `proptest` fuzz suite (`>= 10k` graphs).
- **Deferred Child Specs (Out-of-Scope to Keep RFC-012 Focused):**
  1. `SPEC-AIB-LARGE-LUT` (`pipeline:spec`, `semver:minor` for additive runtime tooling; `semver:major` if post-freeze wire/`0xA1` changes per `SPEC-002` §1): Chunked/compressed `.aib` LUT streaming and async GPU `__constant__`/`__ldg`/SSBO staging for tables `> 64 KiB` (up to `64 MiB`).
  2. `SPEC-SI-DIM-ALGEBRA` (`pipeline:rfc`, `semver:major`, post-`v0.1`): Optional compile-time dimensional-analysis algebra over `NewtypeDecl` (`Meters / Seconds -> Velocity`, exponent vectors) without breaking `lang_epoch = 1`.
