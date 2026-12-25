# RFC-004: Dual C++23/Rust Projections, `#line` Audit Views (`--simd=*`/`--gpu=*`) & One-Way Advisory Diff Re-Ingestion

**Status:** Phase-A Draft (`pipeline:rfc`, `semver:major`, `milestone:v0.1`, Round 2) — requires explicit human `/approve` from `kuncarous` after critic convergence.
**Target Crates:** `crates/aion-codegen-cpu`, `crates/aion-codegen-accel`, `crates/aion-ir`, `crates/aion-mcp`, `crates/aion-verify`.
**Contracts:** Primary owner of **Contract 7** (dual projections & advisory diffs); enforces Contracts 1–6, 8–11. **Upstream:** `RFC-001`, `RFC-002`, `RFC-010`, `RFC-011`, `SPEC-001`, `SPEC-002`, `SPEC-STENCIL-FMT`, `SPEC-ARM64-SVE2`, `SPEC-GPU-HYBRID`, `INFRA-001`, `T07`, `T27`, `T29`. **Downstream:** `RFC-003`, `RFC-005`, `RFC-006`, `RFC-007`.

---

## 1. Scope, Non-Goals & Core Invariants

1. **Single Canonical Truth:** On-disk `C1t_cc` pretty-canonical braced `.aion` (`C2t_cc` compact wire, `B2-obj` MCP `json_schema` + post-parse `aion-ir` validation, `B2` internal non-masked IPC, `Tuple-CBOR` `.aib` binary cache per `RFC-011`) is the sole normative source of truth. Every human or backend view is a **pure, deterministic, read-only function** of `(AST, proof_receipt?, calib_state, proj_opts, surface_profile_ver)`.
2. **Zero-Significant-Whitespace Law (`RFC-010` §1.1, `SPEC-002` §8):** Significant indentation and tabs (`0x09`) are banned across ALL projections (`cpp23`, `rust`, `aion`, `sexpr`). Output uses strict UTF-8 without BOM, LF (`0x0A`) line endings, and balanced `{}`/`[]`/`()`.
3. **Orthogonal Profile Versioning:** Each emitter carries an independent `surface_profile_ver` (`u32`, starting at `1`) decoupled from `lang_epoch`. Formatting upgrades NEVER mutate `0xA1..0xA4` hashes or invalidate `0xB1`/`0xB2` proof receipts.
4. **Determinism & Identity Law:** `project(parse(x), opts) == project(parse(format(parse(x))), opts)`. Identical inputs emit byte-identical output and identical `proj_hash` (`0xD0`, §4.2) across host OSes.
5. **One-Way Advisory Diff Law (Contract 7):** Human edits to generated C++23, Rust, SIMD, GPU, or S-Expr views **never** write back to `.aion` directly. They re-enter strictly as untrusted advisory patches via `ingest_human_diff` (§6), gated by `base_proj_hash`, `.aion.map.json` reverse spans, role ACLs, `0xA1`/`0xA2` anti-spec-tampering, and full verification.
6. **Non-Goals:** Escape analysis / shadow borrow rules (`RFC-002`), proof / effect calculus (`RFC-003`), MCP transport & role auth (`RFC-005`), `libclang` assimilation (`RFC-006`), runtime residency routing & stencil baking (`RFC-007`, `SPEC-STENCIL-FMT`), and semantic AST C++ patch synthesis (deferred to child card `SPEC-DIFF-LIFT`, §8).

---

## 2. Projection CLI, Modes & Read-Only Output Contract

| Flag / Mode | Profile ID | Output Artifact | Primary Consumer | Editable? |
| :--- | :--- | :--- | :--- | :---: |
| `--lang=aion` (default) | `aion-c1t-cc-v1` | `.aion` (`C1t_cc`; `--compact` → `C2t_cc`) | Git, humans, `aion-ir` | **Yes** |
| `--lang=cpp23` | `aion-cpp23-v1` | `.hpp`/`.cpp` (`clang++ 23.1.8`, capsule `-fno-exceptions -fno-rtti`; trampoline TU split §3.2) | Build, `ESBMC`, audit | No (`0444`) |
| `--lang=rust` | `aion-rust-v1` | `.rs` (`rustc 1.101.0`, `edition=2024`; checked/trap lowering §3.3) | Audit, shadow borrow (`RFC-002`) | No (`0444`) |
| `--lang=sexpr` | `aion-sexpr-v1` | `.sexpr` (compact balanced `()`, §7.1) | Debug / visual diff *(never MCP)* | No (`0444`) |
| `--simd=<target>` | `aion-simd-v1` | ISA-specialized C++23 intrinsics view (§5) | Perf audit, `llvm-mca` | No (`0444`) |
| `--gpu=<target>` | `aion-gpu-v1` | CUDA / HIP / Slang HLSL / SPIR-V audit view (§5) | Kernel audit, `nvcc` / `spirv-val` | No (`0444`) |
| `--mode=audit\|build\|shadow\|esbmc` | Modifier | Selects `#line` + banner / release / `--emit=metadata` / `ESBMC` stubs | Compiler / verifier / human | — |

- **Output Path & File Hardening (`RFC-011` §1.2):** Generated views emit exclusively under `target/aion-views/<SafeRelPath>` (never alongside canonical `.aion` sources) with read-only permissions (`0444` POSIX; `FILE_ATTRIBUTE_READONLY` Windows). Opens enforce `SafeRelPath` + `O_NOFOLLOW`/`RESOLVE_BENEATH`/`RESOLVE_NO_SYMLINKS` + post-open `fstat(S_ISREG && st_nlink==1)` (Windows: `FILE_FLAG_OPEN_REPARSE_POINT` + `nNumberOfLinks==1`). Absolute host paths, usernames, env vars, and secrets are **forbidden** inside headers, `#line` directives, and sidecars.
- **Deterministic Read-Only Banner (Line 1, Locked Against Diff Edits):**
  `// @aion-generated READ-ONLY v<surface_profile_ver> mode=<m> node=<id> tier=<t1|t2|none> a1=<16hex> a2=<16hex> a3=<16hex> a4=<16hex> proj=<16hex> smap=<16hex>`
  Each `<16hex>` field is the first 8 bytes (16 lowercase hex) of its 32-byte `BLAKE3-256` digest (`0xA1..0xA4`, `0xD0`, `0xD1`). Every generated `.cpp`/`.rs`/`.cu`/`.slang` file carries this single-line header (`;;` prefix in `.sexpr`). Editing it causes `ingest_human_diff` to reject with `DIFF_TAMPERED_BANNER`.
- **Optional `--with-mca` / `--with-disasm` Footer:** Non-normative profiling commentary appended strictly *after* the closing marker `// @aion-footer-begin` and excluded from `proj_hash` and `.aion.map.json` line indices so toolchain variance never shifts `#line` anchors.
- **Incremental Build Partitioning, Object Cache & `mold` Link Budget (`--mode=build`, `INFRA-001` §3.1/§5.1):** Emit **one TU per node** (or co-located `.aic` capsule) with narrow forward-declared interface headers — **forbidding** umbrella-header / unity-TU cascades (`ModuleMix` emits decl/re-export stubs only; `ExternCppNode` exception trampolines emit into isolated stub TUs per §3.2). Cache compiled `.o`/`.obj` artifacts under `/opt/aion-build/obj/` keyed by `BLAKE3-256(codegen_ast_hash || compiler_version || flags_hash || mode)`, where `codegen_ast_hash` hashes `0xA1`, `0xA3`, `0xA4`, tier receipt (`0xB1`/`0xB2`), `calib_or_zero32`, and target/ISA — **decoupling non-codegen/advisory edits** (`intent`, `provenance`, `ext`, `surface_profile_ver`) and **isolating `audit` vs `build` vs `shadow` vs `esbmc` caches** via `mode`. Re-link cached `.aim` graphs deterministically (sorted by `node_id`, `--build-id=none`, `--sort-common`) with `mold 3.0.0` (`-fuse-ld=/usr/local/bin/mold`; Rust `-C link-arg=-fuse-ld=/usr/local/bin/mold`) within **`<150ms`** on a single-node cached edit.

---

## 3. Dual C++23 & Rust Lowering Matrix (Enforcing `RFC-011`, Contracts 3, 4, 6 & 11)

### 3.1 Top-Level Declarations (11) & Core Constructs (`RFC-011` §2.3)

| AION Construct | C++23 Lowering (`--lang=cpp23`) | Rust Lowering (`--lang=rust`, `RFC-002` Mirror) | Hash / ABI Rule |
| :--- | :--- | :--- | :--- |
| `ModuleMix` | Narrow forward-decl header `#pragma once` + namespace decls (no unity/umbrella cascade) | `pub mod` re-exports | `0xA1`; pure |
| `Struct` | `struct alignas(A) Name { ... };` (+ trailing pad) | `#[repr(C, align(A))] pub struct Name { ... }` | `0xA1` (`padding` `0xA4`) |
| `StorageSchema` | Single-pass in-register SIMD unpack/transpose kernel (`mmap`/`io_uring` → `AoSoA`/DMA ring, 0 bounce buf) + `bounds(lo..hi)`/`transcode` | Wire `[u8; N]` + checked `from_le`/`to_le` + `bounds`/`transcode` | `0xA1` (`bd`/`tc`); Contract 8 |
| `Enum` | `enum class Name : tag_t` (internal payload: `struct { tag_t tag; union {}; }`) | `#[repr(C, tag_t)] pub enum Name { ... }` | `0xA1`; payload-less in `AbiType` |
| `FnNode` | 0-stmt `pure_expr` or single-exit `do { ... } while (false);` + `__exit:` (§3.2) | `pub fn name(...) -> R` (shadow `rustc` checked) | `0xA1..0xA4`; internal ABI |
| `ExternCppNode` | Isolated exception-enabled trampoline TU (`-fexceptions` POSIX / `/EHa` or C `__try`/`__except` Win64) → `AionStatus` + `MXCSR`/`VZEROUPPER` | `audit`/`build`: `unsafe` wrapper; **`shadow`: zero-`unsafe` `ForeignOwned<'lib,T>`** | `0xA1` (`drop_fn`/`rtld` `0xA3`) |
| `MiniModelNode` | IREE C runtime dispatch stub bound to `model_hash` | Safe dispatch shim + tensor shape asserts | `0xA1`; `v0.5` (`T17`) |
| `ConstDecl` | `alignas(A) inline constexpr T kName = ...;` (`.rodata`) | `#[repr(align(A))] pub const NAME: T = ...;` | `0xA1` (folded in `0xA1`/`0xA2`) |
| `NewtypeDecl` | `struct Name { T v; };` (explicit `.raw()`/`wrap()`, no implicit cast) | `#[repr(transparent)] pub struct Name(T);` | `0xA1`; zero-cost (`E0072` cycle ban) |
| `ConstSlotDecl` | Symbolic `ESBMC` var (`slot_type 1..4`, `[min,max]`); stencil imm / `AionCalibTable` | `const_slot` immut ref / `&'static AionCalibTable` | `0xA1`; `SPEC-STENCIL-FMT` |
| `MigrateDecl` | `extern "C" AionStatus aion_migrate_<id>(const S*, uint64_t, D*, uint64_t dst_cap, uint64_t* out_len, AionDropFn* out_drop, void** out_ctx[, E*])` | Safe mirror checking `0xB1`/`0xB2` gate & `from_epoch < epoch` + `ForeignOwned`/cap bounds | `0xA1`+`0xA3`; sized `AbiType` only |
| `Handle<T>` | `struct alignas(8) Handle_T { uint32_t index, generation; };` | `#[repr(C, align(8))] pub struct Handle<T> { ... }` | `8 B`, align `8` |
| `Batch<S, N>` | `struct alignas(W) Tile { T0 f0[L]; ... Tm fm[L]; };` *(SVE2: runtime `V_t`)* | `#[repr(C, align(W))] pub struct Tile { ... }` | `AoSoA-16/8/4/V`, `SoA-32/64` |
| `Let` / `rebind` | `const T x = v;` (`mut`: `T x = v;`); `rebind` → fresh SSA `__rb_<x>_<k>` (`SPEC-DIFF-LIFT`) | `let x: T = v;` (`rebind` → fresh SSA, no shadow) | `0xA3`; `ILLEGAL_REBIND` |
| `SetMut` (`@order`) | Explicit `field_index` (`t.f[i]`) vs `index_field` (`t[i].f`) + bounds check | Checked disjoint `SliceMut` / field write | `0xA3`; `mem.arg_mut` |
| `Match` | **`if`/`else if`/`else` chain** (never C++ `switch`!) | Exhaustive `match` (no catch-all hiding missing arm) | `0xA3`; `RFC-011` §3.1 |
| `ForRange` | Counted loop, checked step/`unroll<=16`, direction-aware `@decreases` | `for` / `while` w/ checked arithmetic | `0xA3`; `unroll <= 16` |
| `ForLanes` | Predicated SIMD lane loop (`tail=mask\|scalar`), zero ctrl flow/nested loops | Disjoint per-lane closure; bans `return`/`break`/`continue`/`?` | `0xA3`; `pure`/disjoint `arg_mut` |
| `while` (bounded) | `1<=@max_iters<=65536` + `@invariant` + `@decreases` + fuel (`<=16,777,216`) | Explicit counter + **always-on `assert!` / trap fuel** *(never `debug_assert!`)* | `0xA3`; no bare `loop` |
| `ByteLit` / `FpConst` | `static constexpr uint8_t[]` / `std::bit_cast<F>(uintN_t{0x...u})` | `b"..."` / `F::from_bits(0x...)` | Exact raw bytes / NaN bits |

### 3.2 Hybrid Explicit `return`, `?`, Cross-DLL Gate ABI & Data-Movement Physics (Contracts 8 & 11)
- **Single-Exit Loop-Flag Threading (`RFC-011` §3.1):** Multi-statement `FnNode` bodies wrap in `do { ... } while (false);`, declare `R __ret{}; bool __ret_init = false, __returning = false;`, check `if (__returning) break;` immediately after every enclosing loop, lower `match` as `if`/`else if`/`else`, and run LIFO init-guarded `AionDropFn` at `__exit:` **only** for initialized frame-owned temporaries / uncommitted error-path allocations (never uninitialized handles or returned callee-allocated buffers).
- **`?` Operator:** Desugars deterministically to exhaustive `Result`/`Option` `match` propagating exact `E` (zero `From`, exceptions, or RTTI). `return`, `break`, `continue`, and `unreachable()` carry bottom type `!`.
- **Internal vs Cross-DLL ABI & Handshake (`AionAbiV1 = 0x00010000u`, `SPEC-001` §10):**
  - **AION-to-AION:** `__vectorcall` (Win64) / `sysv_abi` (Unix), **zero `VZEROUPPER`**, zero mid-loop ISA/vendor branches; capsule TUs compile strictly with `-fno-exceptions -fno-rtti`.
  - **Cross-DLL `Result<T,E>` & `MigrateDecl`:** `Result`/`Option`/`Batch`/`DiskSpan`/`Vec`/`ResidencyTag` are **forbidden** as raw `AbiType` (`SPEC-001` §4). Lower `Result<T,E>` to `extern "C" AionStatus fn(..., T* out_ret[, E* out_err])` (`out_err` omitted when `E` maps losslessly to `AionStatus 0..7`; `out_ret` omitted for `"unit"`). `MigrateDecl` params `S`/`D`/`E` MUST be sized `AbiType` (never raw `Batch`).
  - **Startup Gate Discovery & Handshake:** Every capsule emits `extern "C" AionStatus aion_capsule_handshake_v1(const AionHostCaps*, AionCapsuleDescriptor*)` verifying `contract_hash`, `lang_epoch`, `required_isa_mask`, and `AionCapsuleEntry[]`. Loader projections consume `.aim` `:extern-libs` ordered tier fallback (`tier 0..255`, `path_hint`, `required_symbols`, `abi_fingerprint_blake3`, optional `sha256`/Authenticode, `fallback_target?`) within the `<=2ms` boot gate.
  - **Multi-Version Isolation & Locked `ExternVTable`:** Emit loads via canonical/manifest `SafeRelPath` (`O_NOFOLLOW`/`RESOLVE_BENEATH`, no `PATH` search) using `RTLD_LOCAL | RTLD_NOW` (optional `DLMOPEN_NEWLM` on glibc) on POSIX and `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32` on Windows (exact `LoadIsolation` pairing per `SPEC-001` §10). Bind symbols once into page-aligned, `PROT_READ` / `PAGE_READONLY`-locked `ExternVTable`s keyed by `(lib_id, semver_range, abi_fingerprint_blake3)` (normalized SemVer).
  - **Cross-CRT / Cross-Heap Buffer Contract:** Allocations never cross mismatched CRTs (`ucrtbase`/MT/MD/Debug/Release or glibc/musl). Cross-DLL buffers emit exclusively as (1) **caller-owned** (`:epoch-arena`/`:ring-dma` `(T* ptr, uint64_t cap, uint64_t* out_len)`) or (2) **callee-owned** paired with `AionDropFn(void* ctx, void* ptr, uint64_t size, uint64_t align)` + `OpaqueCtx` bound to the allocating DLL (`ForeignOwned<'lib,T>` in Rust shadow).
  - **Quiescent Unload Race Prevention:** Atomic **Epoch Quiescent Counter** (`fetch_add(1, acq_rel)` before call, `fetch_sub(1, release)` after return; `load(acquire) == 0` to drain per `RFC-002` §6.2) runs strictly in the **host/caller-side dispatch trampoline AFTER callee return** — NEVER inside the callee's `__exit:` epilogue.
- **Segregated `ExternCppNode` Exception/SEH Trampoline TUs:** Because `clang++ 23.1.8` rejects `try`/`catch(...)` under `-fno-exceptions`, and Win64 `/EHsc` `catch(...)` misses SEH, `TrampolineMode="noexcept_catch_status"` (`SPEC-001` §1) **MUST emit into isolated stub TUs** distinct from `-fno-exceptions -fno-rtti` AION capsule TUs: POSIX compiles stub TUs with `-fexceptions -fno-rtti` (`try/catch(...) -> ERR_TRAPPED_EXC`); Win64 compiles with `/EHa` OR a separate C-only `__try`/`__except(EXCEPTION_EXECUTE_HANDLER)` SEH thunk chained with the C++ wrapper. `MXCSR`/denormal guards (`FTZ`/`DAZ` off) and `VZEROUPPER` emit **exclusively** inside these trampoline TUs.
- **Data-Movement Physics Lowering (Contracts 8 & 11):** `StorageSchema` lowers to single-pass in-register SIMD unpack/transpose kernels streaming directly from `mmap`/`io_uring` into aligned `AoSoA` tiles (`AoSoA-16/8/4/V`) or pinned DMA rings (`SoA-32`) with **zero bounce buffers** (fused endian swap, `unpack_fp16`/`unpack_bf16`/`unpack_i16_f32`, and `bounds(lo..hi)` checks inside `ForLanes`). For FFI-bound data, lookahead arena planning emits direct `AoS` allocation OR fuses `AoSoA -> AoS` / `AoSoA-V -> AoS` swizzles into the producer epilogue.

### 3.3 Proof-Gated Tier-1 vs Tier-2 Emission & IEEE-754 Strictness (Contracts 3 & 6)
| Lowering Feature | Tier-1 (`:smt-proved`, Valid `0xB1` Receipt) | Tier-2 (`:fuzz-sanitized`, `0xB2` / Unproved) |
| :--- | :--- | :--- |
| **`[[assume(p)]]` / `__builtin_assume`** | Allowed for proved `@requires`, post-loop `inv && (!cond \|\| broke)`, masked `assert` | **STRICTLY FORBIDDEN globally (`TIER2_ASSUME_LEAK`)** |
| **Bounds / overflow / div-0 / `Handle<T>`** | Elided when proved (symbolic `const_slot` `[min,max]`) | Checked; **no UB** before trap (`overflow=trap`, details below) |
| **`__restrict` / `noexcept`** | Emitted when disjointness & non-trap proved | **FORBIDDEN (`__restrict`, `EXIT_UNPROVED_ASSUME=41`)**; `noexcept` only on isolated `ExternCppNode` trampoline TU |
| **`assert(e)` (in `for_lanes`: masked)** | `[[assume(!active_mask \|\| e)]]` or elided | `if (active_mask && !e) __builtin_trap();` |
| **`unreachable()`** | `__builtin_unreachable()` | `__builtin_trap()` |
| **Bounded `while` fuel** | Proved `entry(@decreases) < @max_iters` (no `--no-unwinding-assertions`) | Runtime fuel guard `<= 16,777,216` steps/call + trap |
| **`storage bounds(lo..hi)` (float)** | `isfinite` + `fle` proved pre-unpack/post-pack | Runtime `isfinite`/`fle` check → `__builtin_trap()` |
| **`:fp :strict` (default)** | `clang++`: `-ffp-contract=off -fno-fast-math -frounding-math`; `nvcc`: `--fmad=false --ftz=false --prec-div=true --prec-sqrt=true` (`BackendFlag` `"-fast-math-off"`, `"-ftz-off"`); `hip-gfx1200`: `-ffp-contract=off -fno-fast-math -fdenormal-fp-math=ieee`; `slang-spirv`: `NoContraction`, `DenormPreserve`, `SignedZeroInfNanPreserve` (`spv1.5`); left-to-right `reduce_*` | Identical strict IEEE-754 across all CPU/GPU targets; zero fast-math/FTZ |
| **`:fp :reassociative`** | Allowed **only** with `0xB1` finite non-NaN proof (`fp_reassoc_max_ulp` bound) | **Rejected at `aion-ir` / forced `:strict` (`max_ulp=0`)** |

- **`ScalarAlu`/`SimdLaneOp` UB-Free Arithmetic & Strict FP Parity (C++23, Rust, `ESBMC`, GPU `:variants`):**
  - **C++23 Tier-2:** Plain signed `+ - * / %`, unguarded shifts (`amt >= W`), and unguarded `fp_to_int*` casts prior to trapping are **strictly forbidden** (prevents `clang++ -O2` UB check elimination). Emit `__builtin_{add,sub,mul}_overflow` (or unsigned/widened arithmetic) + `__builtin_trap()` for `add`/`sub`/`mul`/`neg`/`abs`; guard `b == 0 || (a == INT_MIN && b == -1)` before `div_s`/`rem_s` (`wrap`→`INT_MIN`/`0`, `sat`→`INT_MAX`/`0`); guard `amt >= W` before `shl`/`shr_*` (`wrap`: unsigned op + `amt & (W-1)`); guard `isnan`/`isfinite`/range in float domain before `fp_to_int*` (`*_sat_*`: NaN→`0`, clamp). `SimdLaneOp` enforces identical per-lane checks.
  - **Rust (`rustc 1.101.0 --edition=2024 -C opt-level=2`):** Plain `+ - *` wraps silently under `-C opt-level=2` (`INFRA-001` §7). Emit explicit `checked_*` + trap (abort, never silent wrap) — or compile with `-C overflow-checks=on -C panic=abort` — **plus** explicit traps for `div_s`/`rem_s` (`b==0` or `INT_MIN/-1`), `neg`/`abs` (`INT_MIN`), `shl`/`shr_*` (`amt >= W`; `wrap`: `wrapping_*` mod `W`), `trunc` OOB, and `fp_to_int*` NaN/OOB (`*_sat_*`: NaN→`0`) matching `:scalar-oracle` and `ESBMC --overflow-check`.
  - **Cross-Target IEEE-754 Ops:** `fmin`/`fmax`/`vmin`/`vmax` lower to IEEE-754-2019 **`minimumNumber`/`maximumNumber`** (`-0.0 < +0.0`, non-NaN wins, canonical qNaN if both NaN) — **forbidding** bare Rust `f32::min`/`f32::max` where `-0.0`/NaN differs; use explicit helper matching `:scalar-oracle`. `fma`/`fms`/`fnma`/`fnms` (and `vfma*`) lower to **single-rounding** FMA (`std::fma`/`__builtin_fma*` in C++23, `mul_add` in Rust, `fmaf`/`fma` on GPU — never `a * b + c`). `f16`/`bf16` preserve strict `rn` conversion, subnormals, `-0.0`, and canonical qNaN (`f*_strict` transcendence requires explicit `fp_cast` to `f32` per `SPEC-001` §6).

*(`ESBMC` mode `--mode=esbmc` lowers `Result<T,E>` outputs to `AionStatus` + `T* out_ret` with `__ESBMC_requires(__ESBMC_is_fresh(out_ret, sizeof(T)))`, `__ESBMC_assigns(*out_ret)`, explicit `__ESBMC_ensures(...)`, never `-DNDEBUG`-strippable `assert(...)`, and runs under `prlimit --as=8589934592 --cpu=1 -- timeout -k 0.05s 0.30s esbmc --overflow-check` with **no** `--no-unwinding-assertions`.)*

---

## 4. `#line` Audit Views & `.aion.map.json` Source-Map Sidecar

### 4.1 Language-Specific Source Anchors
- **C++23 / CUDA / HIP / Slang HLSL:** Emit `#line <src_line_1idx> "<safe_rel_path>.aion"` before every declaration, statement, `match` arm, and loop header. Paths MUST be POSIX `SafeRelPath` (no leading `/`, no `..`, no drive letters, no backslashes). Under `--mode=audit`/`build`/`esbmc`, emit `#line` directives cleanly without collapsing adjacent statements; macro expansions are prohibited so line mapping stays 1:1.
- **Rust (`--lang=rust`):** Because `rustc` rejects preprocessor `#line` directives, emit zero-overhead inline comments `/* @aion:<src_line>:<span_id> */` at statement/arm boundaries paired with `.aion.map.json` (ignored by `rustc --emit=metadata --edition=2024 --crate-type=lib --error-format=json -D unsafe_code -D unused_must_use -o "$SHADOW_TMP/shadow.rmeta" -` in `--mode=shadow`; tmpfs `$SHADOW_TMP`, never `-o /dev/null`, per `RFC-002` §5.1).
- **Compiler Diagnostic Reverse Mapping:** All `clang++`, `rustc --error-format=json`, `nvcc`, and `slangc` errors map through `.aion.map.json` back to `(node_id, ast_path, src_line)` inside Contract 9 JSON (`<= 250` UTF-8 B; detailed diagnostic scraper deferred to `SPEC-PROJECTION-DIAG-MAP`, §8).

### 4.2 `.aion.map.json` Sidecar Schema & Domain Tags (`0xD0`, `0xD1`)
Single-line compact canonical sorted-key RFC 8259 JSON (UTF-8, no BOM, LF terminated, `additionalProperties: false`, zero absolute host paths):
```json
{"entries":[{"ast_path":"body.let[0].val","hash_slot":"0xA3","out_col_end":52,"out_col_start":2,"out_line":11,"src_col":3,"src_line":9}],"fmt":"aion-smap-v1","lang_epoch":1,"node_id":"dsp.relu_fma","proj_hash":"<64hex>","projection_mode":"cpp23:audit","source_hashes":{"a1":"<64hex>","a2":"<64hex>","a3":"<64hex>","a4":"<64hex>"},"source_path":"dsp/relu_fma.aion","surface_profile_ver":1}
```
- **Reserved RFC-004 Domain Separators (disjoint from `0xA1..0xA4`, `0xB1..0xB5`, `0xC0..0xC4`; raw 32-byte digests, not hex ASCII):**
  - `proj_hash` = `BLAKE3-256(0xD0 || u32_le(surface_profile_ver) || a1 || a2 || a3 || a4 || receipt_or_zero32 || calib_or_zero32 || canonical_opts_cbor)` *(where `calib_or_zero32` is `0xC3` `table_blake3` when calibrated, else `0^32`)*
  - `sidecar_hash` = `BLAKE3-256(0xD1 || cbor_canonical(sidecar_obj))` *(`sidecar_obj` omits `sidecar_hash` and line-1 banner, eliminating circularity; pinned in banner `smap=` prefix & SQLite cache)*
- **`hash_slot` Closed Set:** `"0xA1" | "0xA2" | "0xA3" | "0xA4" | "adv" | "gen_only"`. Lowering-only lines (banner, `#line`, `__returning`, `__exit:`, `AionDropFn` guards, `MXCSR`/`VZEROUPPER`, `AionCalibTable` boilerplate) MUST tag `"gen_only"`, preventing silent diff inversion (§6).
- **`entries[]` Ordering & Caps:** `src_line`/`out_line`/`src_col` are 1-indexed; `out_col_start`/`out_col_end` are 1-indexed UTF-8 byte columns, half-open `[start, end)`. Sorted strictly ascending by `(out_line, out_col_start)`; non-overlapping spans; `ast_path` uses canonical structural locators (e.g., `body.let[0].val`, `variants[1].body`, `policy.unroll`, `requires[0]`, `storage.fields[0].bd`). Max `65,536` entries, `<= 16 MiB` sidecar size (`SIDECAR_CORRUPT` / `SIDECAR_HASH_MISMATCH` on failure).

---

## 5. Target-Specific Audit Views (`--simd=*`, `--gpu=*`) & WSL2 Silicon Tooling

All 12 `SPEC-001` §9 targets map to deterministic audit views without altering `contract_hash` or `oracle_hash` (new targets extend bits `12..63` per `SPEC-002` §3.1):

| CLI Flag | `isa_mask` Bit | Layout / Lanes | Emitted Audit View | Static / WSL2 Validation Tool & Constraint |
| :--- | :---: | :---: | :--- | :--- |
| `--simd=scalar-ref` | `0` | `AoS` / `1` | Portable C++23 scalar loop | `clang++ 23.1.8` + `:scalar-oracle` parity |
| `--simd=x86-avx2` | `1` | `AoSoA-8` / `8` (`32 B`) | `<immintrin.h>` `__m256*` + scalar tail | `llvm-mca -mcpu=znver4 -iterations=100 -timeline=false` + `libhwloc` |
| `--simd=x86-avx512` | `2` | `AoSoA-16` / `16` (`64 B`) | `__m512*` + `k0..k7` masked tail | `llvm-mca -mcpu=znver4 -iterations=100 -timeline=false` + `libhwloc` |
| `--simd=arm64-neon` | `3` | `AoSoA-4` / `4` (`16 B`) | `<arm_neon.h>` `float32x4_t` | QEMU `aarch64` *(functional-only)* |
| `--simd=arm64-sve2` | `4` | `AoSoA-V` / scalable (`V_t`) | `<arm_sve.h>` `whilelt` (`svadda_f32` `:strict`, `svaddv_f32` `:reassoc`, no `ldff1*` in `SM=1`) | QEMU `aarch64` + `SPEC-ARM64-SVE2` |
| `--simd=wasm128` | `5` | `AoSoA-4` / `4` (`16 B`) | `<wasm_simd128.h>` `v128_t` | Functional scalar-oracle check |
| `--gpu=cuda-sm120` | `6` | `SoA-32` / `32` (`128 B`) | `.cu` (`#line`, `__launch_bounds__`, `--fmad=false --ftz=false --prec-div=true --prec-sqrt=true`) | `nvcc -ccbin /usr/bin/g++-13 -arch=sm_120`, **`AION_CUDA_TEST_MEM_CAP_MB=1536`** |
| `--gpu=hip-gfx1200` | `7` | `SoA-32` / `32` (`128 B`) | `.hip` wave32 kernel (`#line`, `-ffp-contract=off -fdenormal-fp-math=ieee`) | Syntax / ROCm audit (`--offload-arch=gfx1200`) |
| `--gpu=slang-spirv` | `8` | `SoA-32` / `32` (`128 B`) | `.slang` (`-profile spirv_1_5`, `NoContraction`/`DenormPreserve`/`SignedZeroInfNanPreserve`) + `.spv` | **`spirv-val --target-env spv1.5`** *(optional `llvmpipe`)* |
| `--gpu=slang-dxil` | `9` | `SoA-32` / `32` (`128 B`) | `.slang` HLSL + DXIL audit text | Slang `-dxil` validation |
| `--gpu=slang-metal` | `10` | `SoA-32` / `32` (`128 B`) | `.slang` + Metal AIR text | Slang `-metal` validation |
| `--gpu=iree-npu` | `11` | `SoA-64` / `64` (`128 B`) | MLIR / `iree_npu` dispatch stub | `v0.5` (`T17`) |

- **`:fp :strict` Law 2 in GPU/Hybrid Views (`SPEC-GPU-HYBRID` §8.2, `RFC-011` §5.2):** Under `:fp :strict`, chunk-level pre-reduction is **forbidden**. GPU audit views emit flat `out_pin[0..n-1]` stores (tail handled via `tail=mask` / scalar tail) and a host-side single left-to-right fold initialized at `acc = a[0]` (`n==0` identities: `reduce_add -> +0.0f`, `reduce_mul -> 1.0f`, `reduce_min -> +Inf`, `reduce_max -> -Inf`). Chunk-order `partial[0..C-1]` trees render **only** under proved Tier-1 `:fp :reassociative`.
- **Boot Calibration & HVCI Rendering:** `const_slot` sites (`slot_type in {1..4}`, bound byte-for-byte against `AionRelocEntry.(slot_type, flags, min_val, max_val, default_val)`, distinct from pointer slots `{5,6}`, per `SPEC-STENCIL-FMT` §1.5/§3.2) emit explicit audit comments (`/* const_slot hw.gpu_n:u32 [1024..1048576] default=65536 flags=POW2,NON_ZERO */`) plus `AionStencilHeader.header_flags.bit0`: `RODATA_FALLBACK` (`bit0==1` → signed `AionCalibTable` `0xC3`) vs `bit0==0` (`FAIL-CLOSED` under HVCI/MDWE; zero `RWX`).
- **`@route` View (`0xA3`):** Renders pre-split branchless dispatch entry points keyed by `(residency_tag: 2b, sat_bits: 2b)` with closed `sat_pred` (`gpu_queue_saturated | npu_queue_saturated`) and mandatory verified `fallback=target`. Keeps `Policy` at **20 closed keys** (`hybrid.gpu_ratio_pm`/`cpu_simd_ratio_pm` live in `policy_ext`, `0xA4`).

---

## 6. One-Way Advisory Diff Re-Ingestion (`ingest_human_diff`)

```mermaid
flowchart LR
  E["Human Edit on 0444 View"] --> P["Sanitize & Verify base_proj_hash"]
  P --> M["Reverse-Map via .aion.map.json"]
  M --> C{"Classify Hunk hash_slot"}
  C -- "gen_only / low-level asm" --> A["ADVISORY_NOTE_ONLY (guide to .aion ast_path)"]
  C -- "0xA1 / 0xA2 + specialist" --> R["REJECT: CONTRACT/ORACLE_HASH_MISMATCH"]
  C -- "0xA1 / 0xA2 + human/arch" --> Q["Proposed Contract RFC (requires /approve)"]
  C -- "0xA3 / 0xA4 / adv" --> S["Stage Candidate Patch (B2-obj / C1t_cc)"]
  S --> V["aion-ir + shadow rustc + ESBMC/100k Fuzz"]
  V -- "pass" --> OK["APPLIED_CANDIDATE (atomic staging)"]
  V -- "fail" --> R2["REJECT: <=250 B JSON Diag"]
```

### 6.1 MCP Tool / CLI Contract (`ingest_human_diff`)
- **Request Schema (`B2-obj` `json_schema`, `additionalProperties: false`, unconstrained `type: string` + post-parse `aion-ir` gate per `RFC-011` §2.2):** `{base_hashes: {a1: HexBytes32, a2: HexBytes32, a3: HexBytes32, a4: HexBytes32}, base_proj_hash: HexBytes32, intent_note?: ShortStr, node_id: Ident, sidecar_path: SafeRelPath, unified_diff: string}`. **`actor_role` (`"human"|"architect"|"specialist"`) is derived from the authenticated MCP session credential (never trusted from caller JSON);** `breaker` is strictly read-only and rejected immediately.
- **Hard Pre-Checks (All Fail Closed, Zero Side Effects on `.aion`):**
  1. **Staleness Gate:** `base_proj_hash` and `base_hashes` MUST match the live canonical node + sidecar (`STALE_PROJECTION_BASE`).
  2. **Diff & File Bounds (Contract 10):** `unified_diff <= 64 KiB`, `<= 32` hunks, `<= 512` changed lines (`DIFF_CAP_EXCEEDED`). `sidecar_path` (relative to `target/aion-views/`) and `---`/`+++` diff headers enforce `SafeRelPath` (`PROJECTION_PATH_ESCAPE`); sidecar opened via safe-open (§2) and verified against `sidecar_hash` (`0xD1`, `SIDECAR_HASH_MISMATCH`).
  3. **Banner / Anchor Lock:** Any hunk touching line 1 `@aion-generated`, `// @aion-footer-begin`, `#line`, or `/* @aion:... */` anchors fails with `DIFF_TAMPERED_BANNER`.
  4. **Exact Span Mapping:** Every changed line MUST lie inside a mapped `entries[]` span (`DIFF_UNMAPPABLE_HUNK`); fuzzy/heuristic line matching is prohibited.
  5. **Untrusted-Input Sanitization (`RFC-011` §1.2):** Strictly **reject** (never silently strip) raw NUL, C0/C1 (except `\n`), bidi overrides (`U+202A..202E`, `U+2066..2069`), lone surrogates, tabs (`0x09`), and CRLF/CR. Escape counterexamples via ASCII-safe `encode_bytelit`. Never pass raw diff text to shells, compilers, or unvalidated prompts. No secrets or absolute host paths allowed.
- **Classification & Non-Invertible Lowering Rule:**
  - **`gen_only` / Low-Level Artifacts:** Edits to `__returning`, `__exit:`, `AionDropFn` guards, `MXCSR`/`VZEROUPPER`, `AionCalibTable`, raw ZMM/PTX/SPIR-V intrinsics, or unrolled copies are **never** silently inverted. Return `ADVISORY_NOTE_ONLY` with `DIFF_NON_INVERTIBLE_LOWLEVEL` pointing to the canonical `.aion` `ast_path` (e.g., `policy.unroll`, `variants[1].body`).
  - **`0xA1` / `0xA2` Hunks:** Hard-reject `specialist` (`CONTRACT_HASH_MISMATCH` / `ORACLE_HASH_MISMATCH`). For `human`/`architect`, emit a staged contract-change proposal requiring explicit approval before proof invalidation (`0xB1`/`0xB2`).
  - **`0xA3` / `0xA4` / `adv` Hunks:** Allowed only when a deterministic exact-AST lift exists (e.g., scalar literal/policy constant edit; full AST C++ lifting deferred to `SPEC-DIFF-LIFT`); emit `APPLIED_CANDIDATE` into an isolated staging buffer (`O_CREAT|O_EXCL|O_NOFOLLOW` + `fsync` + atomic `rename` on promotion) and gate promotion on `aion-ir`, shadow `rustc` (`prlimit --as=4G`), and Tier-1 `ESBMC` (`prlimit --as=8G / 300 ms`) or Tier-2 `>=100k` fuzz (zero `[[assume]]`/`__restrict`).
- **Response:** `{status: "APPLIED_CANDIDATE"|"ADVISORY_NOTE_ONLY"|"REJECTED", node_id, affected_slots, target_ast_paths, requires_approval, diag?}`. On `REJECTED`, `diag` conforms to the 5-field Contract 9 schema (`<= 250` UTF-8 B, `SPEC-002` §6 4-step trim). Never auto-writes `.aion` on disk without passing the full verification gate.

---

## 7. Compact `S-Expr` Debug View, Contract 9 Diagnostics & Security Bounds

### 7.1 Optional `S-Expr` Debug/Diff Grammar (`--lang=sexpr`, `aion-sexpr-v1`)
Resolves `RFC-001` §9 and `T07`: `-14.9%` bytes vs JSONL, balanced `()`, zero tabs, comments (`;;`) dropped pre-AST. **Prohibited for MCP constrained decoding** (`T07`: `p99=101.12 µs` w/ default JSON slices; `T27`: rejected in favor of `C1t_cc` + `B2-obj`).
```sexpr
;; @aion-generated READ-ONLY v1 mode=sexpr node=dsp.relu_fma ...
(fn dsp.relu_fma ((bias f32) (gain f32) (x f32)) (out f32)
  (epoch 1) (intent "Fused multiply-add with ReLU clamp")
  (provenance architect 1 aion.init) (effects pure) (fp strict)
  (ext (acme.owner "dsp"))
  (let t f32 (alu::fma f32 (x gain bias) (rounding rn))
    (if (alu::flt bool (t (f32 0.0))) (return (f32 0.0)) (return t))))
```
- Maps 1:1 onto all 11 decls / 28 expr+atom kinds using closed head symbols; `ByteLit` uses single-escaped `b"..."` (`RFC-011` §1.2); `FpConst` uses `(fp f32 0x...)`. Formatting drops trailing spaces and normalizes one node form per top-level header.

### 7.2 Contract 9 Diagnostic Codes (`<= 250` UTF-8 B, `SPEC-002` §6 4-Step Trim)
Reuses `CONTRACT_HASH_MISMATCH`, `ORACLE_HASH_MISMATCH`, `UNINITIALIZED_RETURN`, `FOR_LANES_CTRL_FLOW`, `NON_CANONICAL_BYTELIT`, `UNSUPPORTED_LANG_EPOCH`. Adds **10 RFC-004 codes** (canonical sorted-key JSON, `len <= 250` UTF-8 B):

| `error_code` | Trigger | `suggested_ast_repair_op` |
| :--- | :--- | :--- |
| `STALE_PROJECTION_BASE` | `base_proj_hash` or `a1..a4` != live node | `reproject_view_and_rediff` |
| `DIFF_CAP_EXCEEDED` | Diff `> 64 KiB`, `> 32` hunks, or `> 512` lines | `split_diff_by_node` |
| `DIFF_TAMPERED_BANNER` | Edit touches banner, footer, `#line`, or anchor | `revert_generated_markers` |
| `DIFF_UNMAPPABLE_HUNK` | Changed line outside `.aion.map.json` spans | `edit_canonical_aion_src` |
| `DIFF_NON_INVERTIBLE_LOWLEVEL` | Edit touches `gen_only`, asm, or lowering glue | `edit_ast_path_hint` |
| `PROJECTION_PATH_ESCAPE` | Output/sidecar violates `SafeRelPath`/no-symlink | `use_safe_rel_path` |
| `SIDECAR_HASH_MISMATCH` | Sidecar `0xD1` digest or `proj_hash` mismatch | `regenerate_sidecar` |
| `SIDECAR_CORRUPT` | Bad JSON, dup key, overlap, or `> 65,536` entries | `regenerate_sidecar` |
| `UNSUPPORTED_PROJECTION_TARGET` | Unknown `--lang`/`--simd`/`--gpu` flag | `select_valid_target` |
| `TIER2_ASSUME_LEAK` | Tier-2 node emits `[[assume]]`, `__builtin_assume`, or unproved `__restrict` | `replace_assume_with_trap` |

### 7.3 Contract 10 Bounds Summary
| Bound | Cap | Bound | Cap |
| :--- | :---: | :--- | :---: |
| Emitted view file / node | `<= 16 MiB` | `unified_diff` bytes | `<= 64 KiB` |
| `.aion.map.json` size / entries | `<= 16 MiB` / `<= 65,536` | Diff hunks / changed lines | `<= 32` / `<= 512` |
| AST depth / node tokens | `<= 64` / `<= 2048` | Inline `ByteLit` | `<= min(4096 B, 2048 tok)` |
| Diagnostic JSON payload | `<= 250` UTF-8 B | `while` fuel / `ESBMC` | `16,777,216` / `8 GiB, 300 ms` |

---

## 8. Verification Plan, Exit Gates & Deferred Child Cards

1. **Dual-Projection Equivalence (`v0.1`):** `10,000` `proptest` ASTs verify `project(parse(x))` determinism, identical `proj_hash` (`0xD0`), exact execution parity across `clang++ 23.1.8`, `rustc 1.101.0`, and `ESBMC --overflow-check` (incl. `overflow=trap`, `div_s`/`rem_s` `INT_MIN/-1`, `shl`/`shr_*` `amt>=W`, `fp_to_int*`, `minimumNumber`/`maximumNumber` `fmin`/`fmax`, single-rounding `fma`/`mul_add`, and `f16`/`bf16`), zero Tier-2 `[[assume]]` leaks (`TIER2_ASSUME_LEAK` static scan), and balanced-delimiter / zero-tab compliance.
2. **`#line` & Sidecar Round-Trip (`v0.1`/`v0.2`):** Inject faults across `FnNode`, `Match`, `ForLanes`, `while`, `storage bounds`, and `const_slot`; assert `clang++`, `rustc`, `nvcc`, and `slangc` errors reverse-map cleanly via `.aion.map.json` to exact `(node_id, ast_path, src_line, hash_slot)` within `<= 250` UTF-8 B.
3. **Adversarial `ingest_human_diff` Suite (`v0.1`/`v0.2`):** Test stale `proj_hash`, banner/`#line` tamper, `specialist` `0xA1`/`0xA2` escalation, `breaker` write attempt, `__exit:`/ZMM intrinsic edits (`ADVISORY_NOTE_ONLY`), `../`/symlink/hardlink escapes, bidi/CRLF/ANSI injection, and `> 64 KiB` diffs — verifying zero mutations to `.aion` and `<= 250` UTF-8 B JSON on every rejection.
4. **Cross-DLL Unload, Trampoline Split & ABI Check (`v0.3`):** Assert capsule TUs compile strictly `-fno-exceptions -fno-rtti`, `ExternCppNode` trampolines compile in isolated `-fexceptions -fno-rtti` TUs (POSIX) / `/EHa` or C `__try`/`__except` SEH stub (Win64), `aion_capsule_handshake_v1` & `PROT_READ`/`PAGE_READONLY` `ExternVTable` emit per `SPEC-001` §10, `MigrateDecl` enforces sized `AbiType` + `dst_cap`/`out_len`/`AionDropFn`, Epoch Quiescent Counter decrements in the caller trampoline *after* return, and `MXCSR`/`VZEROUPPER` stay isolated to third-party transitions.
5. **WSL2 Target Audit & Incremental Link Gates (`v0.1`/`v0.4`):** Verify `--simd=x86-avx512`/`avx2` via `llvm-mca -mcpu=znver4` + `libhwloc`, `--gpu=slang-spirv` via `spirv-val --target-env spv1.5` (checking `NoContraction`/`DenormPreserve`/`SignedZeroInfNanPreserve`), `--gpu=cuda-sm120` via `nvcc -ccbin /usr/bin/g++-13 -arch=sm_120` under `AION_CUDA_TEST_MEM_CAP_MB=1536`, and `--simd=arm64-neon` under QEMU `aarch64`. Enforce **`<150ms` single-node cached `.aim` `mold 3.0.0` re-link** (`INFRA-001` §5.1), zero recompiles on advisory-only (`intent`/`ext`) edits, and strict `audit`-vs-`build` object-cache isolation (`v0.1.0` exit gate).
6. **Cross-Doc Registration (Upon `/approve`):** Register domain tags `0xD0` (`proj_hash`) and `0xD1` (`sidecar_hash`) in `SPEC-001` §11 / `RFC-011` §6.2 alongside `0xA1..0xA4`, `0xB1..0xB5`, `0xC0..0xC4`.
7. **Deferred Subsystems (Child Cards):**
   - `SPEC-DIFF-LIFT`: Semantic C++23/Rust *expression/statement* patch lifting via AST diffing + `egglog`/oracle equivalence checking (beyond literal/policy lifts).
   - `SPEC-PROJECTION-DIAG-MAP`: Exact `clang++` / `rustc --error-format=json` / `nvcc` / `slangc` diagnostic normalizer consuming `.aion.map.json` into Contract 9 `<= 250` UTF-8 B JSON (feeds `RFC-005`).
