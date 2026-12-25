# SPEC-CPP-SHIM-GEN: C++23→C Shim Codegen Rules, `LP64`/`LLP64`/`ILP32` Type Map & `.import.toml` Schema

**Status:** Phase-A Specification (`#46` / `Task #46`, `pipeline:spec`, `semver:minor`, `milestone:v0.3`, **Round 3**)
**Target Crates:** `crates/aion-codegen-cpu`, `crates/aion-ir`, `crates/aion-runtime`, `crates/aion-verify`, `crates/aion-mcp`.
**Contracts:** Companion spec for **Contract 11** (`RFC-006` §7.3 spawned card); enforces **Contracts 1–11** and **`RFC-011`** (`C1t_cc`, `B2-obj`, `Tuple-CBOR` `.aib`, `ByteLit`, hybrid explicit `return`, `?`, `for_lanes` control-flow ban).
**Upstream / Siblings:** `RFC-002` (§5.2/§6), `RFC-003` (§3.2/§3.4/§4.1), `RFC-004` (§3.1–3.2/§5), `RFC-005` (§2.1/§3.1), `RFC-006` (`T15`, `BRG-01..08`, `0xFE`), `RFC-008` (`T19`, `AionAbiV1`, `0xFC`, §3.1/§5.2–5.3), `RFC-011`, `RFC-012` (§5.2), `SPEC-001` (§4/§10), `SPEC-PROJECTION-DIAG-MAP`, `INFRA-001` (§4/§8), `INFRA-002` (`#42`), `SPEC-ABI-SIGN-TRUST` (`#43`).
**Verifiers:** `/tmp/verify_shim_gen.cpp`, `/tmp/verify_shim_gen_esbmc.c`, `/tmp/verify_shim_gen_shadow.rs`, `/tmp/verify_shim_gen.py`.

> **Executive Summary:** `SPEC-CPP-SHIM-GEN` closes every implementation detail spawned by `RFC-006` §7.3: (1) exact **`LP64`/`LLP64`/`ILP32` `libclang-23.so.23` type-map table** verified across 5 clang target triples; (2) strict closed **`.import.toml` (`schema_version = 1`)** sidecar schema with staged `.import.proposals.aib` (`"Pr"`) constants (`RFC-012` §5.2); (3) **deterministic C++23→C `AionAbiV1` shim synthesis rules** (TU split, `std::span`/`std::expected`/RAII 5-out-param + 4-arg `AionDropFn` wrappers, explicit monomorphization mangling, `MXCSR`/`FPCR`/`VZEROUPPER` exit-path hygiene); (4) **allowed clang attribute/macro catalog**; (5) **Epoch-2 opt-in callback trampoline design** (`AionCbV1`, hard-rejected in `lang_epoch = 1`); and (6) **`SHIM_*` Contract 9 diagnostics (`<= 250` UTF-8 B)** + **`SHIM-01..SHIM-07` conformance checks**.

---

## 1. Scope, Non-Goals, Codec Parity & Determinism

- **In Scope:** C++23→C ABI shim TU codegen (`--emit-c-shim`), `libclang-23.so.23` cross-ABI type map, `.import.toml` schema & validation, allowed attributes/macros, `AionDropFn` 1-arg→4-arg adapter rules, Epoch-2 `AionCbV1` deferred callback contract, `SHIM_*` diagnostics, and `SHIM-01..SHIM-07`.
- **Non-Goals:** Redefining `AionAbiV1` binary headers, `ExternVTable` sealing, or slot-global `epoch_state` ordering (`RFC-008`); the 4-phase `>= 1M`-run assimilation flywheel or `0xFE` receipt (`RFC-006` §5); native Windows/macOS CI (`INFRA-002` `#42`); PKI/revocation (`SPEC-ABI-SIGN-TRUST` `#43`).
- **`RFC-011` Baseline Parity:** Emitted `.aion` declarations use `C1t_cc` (2-space indent, zero tabs/CRLF, universal `::`, explicit `return`, `?`, `break`/`continue` banned in `for_lanes`, trailing `,\n` on multiline `struct`/`storage`/`enum`/`match`/`@policy`(>=2 keys)/`@route`, forbidden on param lists/`@ext`). MCP preview `ingest_cpp_header` uses **`B2-obj`** Draft 2020-12 `json_schema` (sorted property order, unconstrained `type: string`, `additionalProperties: false`, zero `prefixItems`, **`slices=None`**, `p99 <= 100 µs/tok`) + post-parse `aion-ir` validation. `.import.proposals.aib` uses RFC 8949 **`Tuple-CBOR`** (`canonical=True`, blob `<= 64 MiB`, depth `<= 64`, tag **`"Pr"`**, disjoint from `"Ab","As","Br","Cd","Co","Ec","Fl","Fr","Ft","Gs","Mg","Nt","Ro","Rt","Sg","Sp","Tp","Ur","Wh"`). `ByteLit <= min(4096 B, node <= 2048 tok)`.
- **Byte-Deterministic Emitters (`RFC-004` §5):** Pure functions of `(header_bytes, .import.toml, target_abi, clang_ver)`. Canonical sorts: `.import.toml` rules by `(header, symbol)`; monomorphizations by unique `<lib_slug>__<sym>__v1_<mangled_types>`; `Struct` fields in **C ABI declaration/offset order** (never reordered); `Enum` variants by `(numeric_value, name)`; `format(parse(x)) == x`.
- **Zero New Hash Domain Tags:** Reuses `0xA1` (ABI signature/`target_abi`/ownership/widths/`Struct`/`Enum`), `0xA3` (`drop_fn`/`rtld`/shim-opt flags), `0xA4` (`policy`), `0xFC` (`c_sig_hash` / paired `abi_fingerprint_blake3`), and `0xFE` (assimilation receipt). Shim `.o` cache key: `BLAKE3-256(source_hash || compiler_version || flags_hash || mode)` under `/opt/aion-build/obj/`, where `flags_hash` captures per-ISA shim tier flags (`-mavx -DAION_SHIM_EXPECT_AVX=1` / `/arch:AVX /DAION_SHIM_EXPECT_AVX=1` vs baseline SSE2) so AVX+ and SSE2 objects never collide (`clang 23.1.8` uses `--ld-path=/usr/local/bin/mold`; `-fuse-ld=<path>` is deprecated under `-Werror`).

---

## 2. Full `LP64` / `LLP64` / `ILP32` `libclang-23.so.23` Type Map

`aion import-header` runs `libclang-23.so.23` with explicit `--target=<triple>` inside the `RFC-006` §4.1 sandbox (`env -i`, `prlimit --as=4294967296 --cpu=10 --nofile=128 --core=0 --fsize=67108864`, `-nostdinc -nostdinc++ -fsyntax-only -fno-exceptions`). Width/align cells below are **live-probed on this container** (`-std=c23`, §8.2):

| C / C++23 Type | `LP64` Linux `x86_64` `(sz,al)` | `LP64` Darwin `arm64` `(sz,al)` | `LLP64` Win `x64` `(sz,al)` | `ILP32` `i686` `(sz,al)` | `ILP32` `wasm32` `(sz,al)` | Lowered AION `AbiType` / Rule |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| `_Bool` / `bool` | `(1,1)` | `(1,1)` | `(1,1)` | `(1,1)` | `(1,1)` | `bool` (`0` or `1`; reject other bytes in Tier-2) |
| `signed char` / `unsigned char` | `(1,1)` | `(1,1)` | `(1,1)` | `(1,1)` | `(1,1)` | `i8` / `u8` (exact) |
| `char` (unqualified) | `(1,1)` | `(1,1)` | `(1,1)` | `(1,1)` | `(1,1)` | **Fail closed** (`IMP_AMBIGUOUS_ABI_WIDTH`) unless `abi.char_signed` pinned (`i8`/`u8`) |
| `int8_t..int64_t` / `uint8_t..uint64_t` | exact | exact | exact | exact | exact | `i8..i64` / `u8..u64` (preferred wire types) |
| `short` / `unsigned short` | `(2,2)` | `(2,2)` | `(2,2)` | `(2,2)` | `(2,2)` | Pin via `.import.toml` or `--target-abi` → `i16`/`u16` |
| `int` / `unsigned int` | `(4,4)` | `(4,4)` | `(4,4)` | `(4,4)` | `(4,4)` | **Fail closed** unless pinned → `i32`/`u32` |
| **`long` / `unsigned long`** | **`(8,8)`** | **`(8,8)`** | **`(4,4)`** | **`(4,4)`** | **`(4,4)`** | **Fail closed** (`IMP_AMBIGUOUS_ABI_WIDTH`); pin `i64`/`u64` vs `i32`/`u32` |
| **`long long` / `unsigned long long`** | `(8,8)` | `(8,8)` | `(8,8)` | **`(8,4)`** | `(8,8)` | Pin; emit `_Static_assert(alignof(...))` (`i686` is 4 B aligned!) |
| **`size_t` / `ptrdiff_t`** | `(8,8)` | `(8,8)` | `(8,8)` | **`(4,4)`** | **`(4,4)`** | **Fail closed** unless pinned (`u64`/`i64` vs `u32`/`i32`) |
| **`wchar_t`** | **`(4,4)`** | **`(4,4)`** | **`(2,2)`** | **`(4,4)`** | **`(4,4)`** | **Fail closed** unless pinned (`u32` vs `u16`; reject in portable `0xA1`) |
| `float` | `(4,4)` | `(4,4)` | `(4,4)` | `(4,4)` | `(4,4)` | `f32` (IEEE-754 `:fp :strict` default) |
| **`double`** | `(8,8)` | `(8,8)` | `(8,8)` | **`(8,4)`** | `(8,8)` | `f64` (`:fp :strict` default); emit `_Static_assert(alignof(...))` (`i686` is 4 B aligned!) |
| **`_Float16`** | `(2,2)` | `(2,2)` | `(2,2)` | `(2,2)` | `(2,2)` | `f16` (verify hardware/soft-fp parity) |
| **`__bf16`** | `(2,2)` | `(2,2)` | `(2,2)` | `(2,2)` | **Unsupported `(0,1)`** | `bf16` on supported triples; **reject** on `wasm32` (`SHIM_TYPE_MAP_REJECT`) |
| **`long double`** | **`(16,16)`** | **`(8,8)`** | **`(8,8)`** | **`(12,4)`** | **`(16,16)`** | **REJECTED** (`SHIM_TYPE_MAP_REJECT`); x87/quad/double ABI drift |
| **`void*` / `T*` (raw)** | `(8,8)` | `(8,8)` | `(8,8)` | `(4,4)` | `(4,4)` | Bare ptr rejected (`IMP_AMBIGUOUS_OWNERSHIP`); allowed only via `Slice`/`SliceMut`/`OpaqueCtx` |
| `__int128`, `_BitInt(N)`, `_Complex`, `va_list`, fn ptr | varies | varies | varies | varies | varies | **REJECTED** in `lang_epoch = 1` (`IMP_UNSUPPORTED_DECL` / `SHIM_TYPE_MAP_REJECT`) |

- **Aggregate Rules:** POD `struct` preserves exact C ABI declaration/offset order with emitted `_Static_assert(sizeof/alignof/offsetof)` guards in the shim TU; rejects bitfields crossing bytes, flexible array members (`[]`), untagged `union`, and `sizeof > 64 MiB`. Payload-less `enum` requires explicit underlying integer type (`int_type`). Every platform-pinned declaration records `target_abi` (`"lp64"|"llp64"|"ilp32"`) inside `0xA1` and exact lowered C types inside `0xFC` `c_sig_hash`.
- **Pointer-Width `uintptr_t` / `intptr_t`:** Prohibited as raw portable wire scalars; only allowed internally in shim validation guards (`(uintptr_t)ptr <= UINTPTR_MAX - size`).

---

## 3. `.import.toml` Sidecar Schema (`schema_version = 1`)

Strict UTF-8 (no BOM), LF endings, **`<= 1 MiB`**, **`<= 4,096` total rules**, **`additionalProperties = false`** (any unknown key emits `SHIM_TOML_SCHEMA_ERR`). Entries MUST sort deterministically by `(header, symbol)` when formatted by `aion import-header --check-toml`.

| Table / Field | Type | Req | Hash | Validation / Cross-Field Constraint |
| :--- | :--- | :---: | :---: | :--- |
| `schema_version` | `int` | Yes | `0xA1` | Exact `1` |
| `meta.{lib_id, semver, lang_epoch}` | `Ident`, `SemVer`, `int` | Yes | `0xA1` | `lang_epoch == 1` (`>= 2` only for deferred callbacks); matches `.aim` `extern_libs[]` |
| `abi.{target_abi, cxx_std}` | enum | Yes | `0xA1` | `"lp64"\|"llp64"\|"ilp32"`; `"c17"\|"c23"\|"c++20"\|"c++23"` |
| `abi.{char_signed, thread_safe}` | `bool` | Yes | `0xA1` | `thread_safe = true` asserts `Send + Sync` across CCD fibers (`default = false` → `!Sync`) |
| `abi.{mxcsr_guard, vzeroupper}` | `bool` | No | `0xA1` | Default `true`; `mxcsr_guard = false` rejected under `:fp :strict` unless `abi.fp_clean_proof_digest` binds a verified proof/audit digest |
| `abi.fp_clean_proof_digest` | `HexBytes32` | No | `0xA1` | Default omitted; required iff `mxcsr_guard = false` under `:fp :strict`. 64-hex `BLAKE3-256` digest of verified FP-clean audit/contract receipt proving zero `FTZ`/`DAZ`/`FZ`/`RMode` mutation (`RFC-006` §2.1, `RFC-008` §6) — **never** a bare bool |
| `headers.{include_roots, entry_headers}` | `SafeRelPath[]` | Yes | `0xA1` | `O_NOFOLLOW`/`RESOLVE_BENEATH`, `st_nlink == 1`, `<= 4 MiB`/file, `<= 16 MiB`/TU; no `..`/abs |
| `headers.sysroot_sha256` | `HexBytes32` | No | `0xA1` | Required in release builds when `-std=c++20|23` uses a pinned sysroot |
| `[[types]]` `{header, symbol, kind, ...}` | table | No | `0xA1`/`0xA3` | `kind`: `"pod_struct"\|"enum"\|"opaque_raii"`; `destroy_symbol` & `wrap_1arg_drop` (`bool`) hash in `0xA3` |
| `[[functions]]` `{header, symbol, mode, params, ret}` | table | No | `0xA1` | `mode`: `"direct_c"\|"cpp_shim"`; every param pins `{name, c_type, aion_type, role}` (`role ∈ {val, in_borrowed, out_caller_owned, out_callee_owned, opaque_ctx}`) |
| `[[monomorphizations]]` `{header, symbol, type_args, exported_sym}` | table | No | `0xA1` | Explicit closed instantiation list; `exported_sym` must equal `<lib_slug>__<sym>__v1_<mangled>` (dup → `SHIM_MONO_DUPLICATE`) |
| `[[consts]]` `{header, symbol, aion_type, value, staged_proposal}` | table | No | staged | **`staged_proposal` MUST be `true`** (`RFC-012` §5.2): CLI `importer` emits `.import.proposals.aib` `"Pr"` record only; `architect`/`human` promotes to `0xA1` `ConstDecl` |
| `[[callbacks]]` `{header, symbol, ...}` | table | No | `0xA1` | **HARD-REJECTED when `meta.lang_epoch == 1`** (`SHIM_CB_EPOCH1_DENIED`); see §6 |

```toml
schema_version = 1
[meta]
lib_id = "acme.dsp"
semver = ">=1.0.0 <2.0.0"
lang_epoch = 1
[abi]
target_abi = "lp64"
char_signed = true
cxx_std = "c++23"
thread_safe = false
mxcsr_guard = true
vzeroupper = true
[headers]
include_roots = ["vendor/include"]
entry_headers = ["dsp.hpp"]
[[types]]
header = "dsp.hpp"
symbol = "acme_ctx"
kind = "opaque_raii"
destroy_symbol = "acme_ctx_destroy"
wrap_1arg_drop = true
[[functions]]
header = "dsp.hpp"
symbol = "acme_calc"
mode = "cpp_shim"
params = [
  { name = "src", c_type = "std::span<const float>", aion_type = "Slice<f32>", role = "in_borrowed" },
  { name = "dst", c_type = "std::span<float>", aion_type = "SliceMut<f32>", role = "out_caller_owned" },
]
ret = { c_type = "std::expected<int32_t, int32_t>", aion_type = "Result<i32,i32>" }
```

- **Proposal Sidecar (`.import.proposals.aib`):** `Tuple-CBOR` array of 6-element records `["Pr", schema_ver, lib_id, symbol, aion_type, value_or_bstr]`, sorted ascending by `(lib_id, symbol)`. `ByteLit` values stay `<= min(4096 B, node <= 2048 tok)`. Direct writes to canonical `0xA1` `ConstDecl` by `importer` fail `IMP_ROLE_FORBIDDEN`.
- **Cross-Field Rules:** (a) If `mode == "cpp_shim"` and `cxx_std` is C17/C23, reject (`SHIM_TOML_SCHEMA_ERR`); (b) if `params` uses `out_callee_owned`, `destroy_symbol` MUST exist on the referenced `opaque_raii` type; (c) if `drop_fn` matches a 1-arg C `destroy(ctx)`, `wrap_1arg_drop = true` is mandatory (direct 1-arg cast is forbidden); (d) `mxcsr_guard = false` under `:fp :strict` requires a verified `abi.fp_clean_proof_digest` (`HexBytes32` in `0xA1`, never a self-asserted bool); bare `fp_clean_proof = true` fails `SHIM_TOML_SCHEMA_ERR`, and a missing/unverified digest fails closed (or forces `mxcsr_guard = true`).

---

## 4. C++23 → C ABI Shim Codegen Rules & Synthesis Templates

### 4.1 Strict TU-Split Isolation & Tier-2 Discipline (`RFC-004` §3.2, Contract 6/11)
| TU Kind | Compiler Flags | Allowed Contents |
| :--- | :--- | :--- |
| **AION Capsule TU** | `-fno-exceptions -fno-rtti` | Pure AION lowering only; **ZERO STL/vendor headers**, zero `VZEROUPPER`/`MXCSR` churn |
| **C++23 Shim TU (AVX+ caller)** (`<lib>_shim_<sym>_avx.cpp`) | POSIX: `-std=c++23 -fexceptions -fno-rtti -mavx -DAION_SHIM_EXPECT_AVX=1` / Win64: `/std:c++23 /EHs /GR- /arch:AVX /DAION_SHIM_EXPECT_AVX=1` | Paired with AVX/AVX2/AVX-512 capsules (captured in `flags_hash`); guarantees `__AVX__` and `vzeroupper` emission on entry & exit/`catch(...)`, restores `MXCSR`, exports `extern "C"` |
| **C++23 Shim TU (SSE2 / ARM64)** (`<lib>_shim_<sym>.cpp`) | POSIX: `-std=c++23 -fexceptions -fno-rtti` / Win64: `/std:c++23 /EHs /GR-` | Baseline SSE2 x86-64 (omits `-mavx` → `0` `vzeroupper`, preventing `#UD` on SSE2-only CPUs) and ARM64 (`FpcrGuard`, omits `VzGuard`); calls vendor C++23 API, exports `extern "C"` |
| **Win64 C SEH TU** (`<lib>_seh_<sym>.c`) | MSVC `/TC /EHs-c-` (C-only) | Wraps C++ shim entry (**call and drop adapters**) in `__try`/`__except(aion_seh_filter(GetExceptionCode()))`; zero C++ dtors inside `__try`; calls `_resetstkoflw()` on `EXCEPTION_STACK_OVERFLOW` |

- **Per-ISA `VZEROUPPER` Pairing (No Silent Elision):** The `RFC-007` boot silicon gate selects the shim TU matching the caller capsule ISA tier (`-mavx`/`/arch:AVX` for AVX/AVX2/AVX-512 callers, baseline SSE2 otherwise; `flags_hash` keys them apart). AVX+ shim TUs pass `-DAION_SHIM_EXPECT_AVX=1`, triggering a compile-time `#error` if `__AVX__` is unset (closing the silent-elision hazard under default x86-64 flags). `SHIM-03` asserts `vzeroupper` in disassembly (`objdump -d`/`.s`) on entry and normal/`bad_alloc`/`catch(...)` exit paths for AVX+ TUs, and `0` `vzeroupper` for SSE2 baseline TUs. *(Alternate impls may instead call a boot-gate-resolved `__attribute__((target("avx")))` / MSVC AVX helper if a single shim TU is required.)*
- **Proof Gate (`EXIT_UNPROVED_ASSUME = 41`):** Every shim boundary stays **`tier_ceil == Tier-2`** — emitting `[[assume]]`, `__builtin_assume`, MSVC `__assume`, `__builtin_unreachable()`, `__restrict`, or `:fp :reassociative` is strictly forbidden.
- **Deterministic Monomorphization Mangling:** `<lib_slug>__<sym>__v1_<t1>_<t2>` where `<lib_slug>` replaces `.` with `_`, and type tokens use the closed map: scalars (`u8..u64`, `i8..i64`, `f16`, `bf16`, `f32`, `f64`, `bool`), `slc_<T>` (`Slice<T>`), `slcm_<T>` (`SliceMut<T>`), `arr<N>_<T>` (`Array<T,N>`), `st_<ident>`, `en_<ident>`, `ctx_<ident>`. Duplicate mangled keys fail closed (`SHIM_MONO_DUPLICATE`).

### 4.2 Construct Synthesis Matrix & Non-Elidable Guards
| C++23 Construct | Synthesized `extern "C"` Wire Signature (`AionAbiV1`) | Mandatory Non-Elidable Guard & Error Mapping |
| :--- | :--- | :--- |
| `std::span<const T>` / `std::string_view` | `(const T* ptr, uint64_t len)` | If `len > 0 && ptr == NULL` → `ERR_INVALID_ARG (2)`; no retention past return |
| `std::span<T>` (out) | `(T* ptr, uint64_t cap, uint64_t* out_len)` | `out_len != NULL`, `cap > 0 => ptr != NULL`, `*out_len <= cap` → `ERR_OOB (3)` |
| `std::vector<T>` (returned / out) | Copy into caller `(ptr, cap, out_len)` (default) **or** 5-out-param callee-owned | Size `> cap` sets `*out_len = 0` → `ERR_OOB (3)`; `std::bad_alloc`/`std::length_error` → `ERR_OOM (5)` |
| `std::expected<T, E>` | `AionStatus fn(..., T* out_ret[, E* out_err])` | `out_ret != NULL`; omit `out_err` iff `E` maps losslessly to `AionStatus 0..7` |
| `std::optional<T>` | `AionStatus fn(..., uint8_t* has_val, T* out_ret)` | `has_val != NULL && out_ret != NULL`; `*has_val ∈ {0, 1}` |
| Class / RAII (`std::unique_ptr<C>`) | `create(..., void** out_ctx, void** out_ptr, uint64_t* out_size, uint64_t* out_align, AionDropFn* out_drop)` | Guards: all 5 out-ptrs non-null, `*out_ptr != NULL`, `*out_drop == pinned_drop_fn` (`0xA3`), `align != 0 && (align & (align-1)) == 0`, `size <= 64 MiB`, `(uintptr_t)ptr <= UINTPTR_MAX - size`, `((uintptr_t)ptr & (align-1)) == 0` |
| 1-arg C `lib_destroy(void* raw)` | Wrapper `aion_drop_<sym>(void* ctx, void* ptr, uint64_t sz, uint64_t al)` | Asserts `ptr != NULL && ctx == ptr`, `sz >= sizeof(T) && sz <= 64 MiB`, pow2 `align` + alignment check; wraps call in `VzGuard` (`_mm256_zeroupper()` entry/exit) + `MxcsrGuard`/`FpcrGuard` + `catch(...)` (Win64: C `/TC` SEH TU) unless `destroy_symbol` holds a verified pure-C `noexcept` + FP-clean proof digest. Trapped drop faults increment a redacted counter (never `std::terminate()`). Direct 1-arg cast forbidden (`SHIM_DROP_WRAP_FAIL`) |
| Throwing fn / `MXCSR` / `FPCR` | RAII `VzGuard` + `MxcsrGuard` (x86) / `FpcrGuard` (ARM64) + `catch(std::bad_alloc)` / `catch(...)` | Restores saved FP control state on **normal return, `bad_alloc` (`ERR_OOM = 5`), `catch(...)` (`ERR_TRAPPED_EXC = 4`), and Win64 SEH `__except`**. Per-ISA AVX+ shim TU (`-mavx`/`/arch:AVX` + `AION_SHIM_EXPECT_AVX=1`) emits `vzeroupper` at entry and normal/`catch(...)` exit; SSE2 baseline emits `0` `vzeroupper` (no `#UD`). Win64 `/TC` SEH wraps both call and drop adapters |
| Templates / concepts / overloads | Explicit `extern "C"` instantiations listed in `[[monomorphizations]]` | Implicit instantiations & SFINAE/unresolved overloads rejected (`BRG_CPP_SHIM_REQUIRED`) |

```cpp
// Canonical RAII 5-out-param + guarded 4-arg drop wrapper (AVX+ shim TU: -mavx -DAION_SHIM_EXPECT_AVX=1; SSE2 omits both; Win64 wraps both in /TC SEH TU)
#if defined(AION_SHIM_EXPECT_AVX) && !defined(__AVX__)
#  error "AVX+ shim TU requires -mavx / /arch:AVX to emit VZEROUPPER"
#endif
struct VzGuard { VzGuard() noexcept {
#if defined(__AVX__)
  _mm256_zeroupper();
#endif
} ~VzGuard() noexcept {
#if defined(__AVX__)
  _mm256_zeroupper();
#endif
} }; // Per-ISA x86-64 host-transition VZEROUPPER; SSE2 emits 0 (no #UD); ARM64 omits VzGuard & uses FpcrGuard
struct MxcsrGuard { uint32_t s; MxcsrGuard() noexcept : s(_mm_getcsr()) { _mm_setcsr(s & ~0x8040u); } ~MxcsrGuard() noexcept { _mm_setcsr(s); } };
extern "C" void aion_drop_ctx_v1(void* ctx, void* ptr, uint64_t sz, uint64_t al) noexcept {
  if (!ptr || ctx != ptr || sz < sizeof(Ctx) || sz > (64ULL << 20) || !al || (al & (al - 1)) || ((uintptr_t)ptr & (al - 1))) return;
  VzGuard vz; MxcsrGuard g;
  try { vendor_ctx_destroy_1arg(ptr); } catch (...) { g_drop_faults.fetch_add(1, std::memory_order_relaxed); } // Never raw-cast 1-arg destroy fn!
}
extern "C" AionStatus acme__ctx_create__v1(void** oc, void** op, uint64_t* os, uint64_t* oa, AionDropFn* od) noexcept {
  if (!oc || !op || !os || !oa || !od) return ERR_INVALID_ARG;
  VzGuard vz; MxcsrGuard g;
  try { void* r = std::make_unique<Ctx>().release(); *oc = *op = r; *os = sizeof(Ctx); *oa = alignof(Ctx); *od = &aion_drop_ctx_v1; return AION_OK; }
  catch (const std::bad_alloc&) { return ERR_OOM; }
  catch (...) { return ERR_TRAPPED_EXC; }
}
```

- **Shadow-`rustc` Ownership (`RFC-002` §5.2):** Callee-owned returns wrap in `#[must_use] ForeignOwned<'lib, T>` (`Send(T: Send)`, **`!Sync`**, **`!Copy`**) tied to `(drop_fn, ctx_param)` and library lifetime `'lib`; `aion-ir` enforces true-linear exit (bans `let _ =`, `drop()`, `forget()`, and early `return`/`?` before `drop_with(self)`).

---

## 5. Allowed `libclang` Attribute & Macro Catalog (`aion import-header`)

| Category | Exact Allowlist / Policy | Action on Disallowed Input |
| :--- | :--- | :--- |
| **Allowed Attributes** | `nonnull` / `_Nonnull` (length-hint check), `alignas(N)` / `_Alignas(N)` (`pow2`, `N <= 4096`), `nodiscard` / `[[nodiscard]]`, `deprecated("msg")` (maps to `@deprecated` note), `availability(...)` (advisory), `noexcept` / `nothrow`, `aion_annotate("...")` (hint checked against `.import.toml`) | Unknown harmless attrs (`__declspec(dllimport)`, `visibility("default")`) stripped & logged as advisory |
| **Rejected Attributes** | `packed` (unless `StorageSchema` explicit bit offsets), `aligned(>4096)`, `cleanup(...)`, `constructor`/`destructor`, `section(...)`, `weak`, `ifunc`, `alias(...)`, `gnu_inline`, `always_inline` (on wire symbol), `interrupt`, `naked`, `regparm` | Fail closed with `SHIM_BAD_ATTR_MACRO` |
| **Allowed Macros** | Object-like literal `#define` (`int`, `float`, ASCII/byte string literal `<= min(4096 B, 2048 tok)`, zero token pasting) | **Staged only** to `.import.proposals.aib` `"Pr"` (`RFC-012` §5.2); never written as `0xA1` `ConstDecl` |
| **Rejected Macros** | Function-like `#define F(x)`, `##` token paste, `#` stringification, `__VA_ARGS__`, `_Generic`, conditional macro-mutated ABI layouts, expansion depth/count `> 4,096` | Fail closed with `IMP_MACRO_CAP_EXCEEDED` / `SHIM_BAD_ATTR_MACRO` |

- **Parse Caps (`RFC-006` §4.1, Contract 10):** Header `<= 4 MiB`, total TU `<= 16 MiB`, AST nodes `<= 16,384`, nesting depth `<= 64`, macro expansions `<= 4,096`, emitted `.aion` node `<= 2,048` tokens (target `150–400`).

---

## 6. Epoch-2 Opt-In Callback Trampolines (Deferred; Hard-Rejected in `lang_epoch = 1`)

> [!IMPORTANT]
> **In `lang_epoch = 1`, ALL callbacks (`std::function`, C fn pointers, virtual dispatch) are HARD-REJECTED** (`SHIM_CB_EPOCH1_DENIED` / `IMP_UNSUPPORTED_DECL`, `SPEC-001` §4). The contract below freezes the design required for **`lang_epoch = 2`** enablement:

1. **Wire Struct `AionCbV1` (`sizeof = 32`, `alignof = 8`, standard-layout, trivially copyable):**
   `0:8 void* fn_ptr`; `8:8 void* ctx`; `16:8 void* epoch_slot`; `24:4 u32 cb_flags` (`b0=RETAINED`, `b1=THREAD_SAFE`, `2..31=0`); `28:4 u32 reserved` (`== 0`).
2. **`void* ctx` Aliasing, Lifetime & `Send`/`Sync`:** Default `cb_flags = 0` is **non-retained, caller-scoped, `!Sync`** (pointer may not escape the outer `ExternCppNode` call). `RETAINED` (`b0=1`) requires an explicit linear `CbHandle<'lib>` with matching `AionDropFn` and `pending_foreign_drops` accounting (`RFC-008` §5.3 Step C). `THREAD_SAFE` (`b1=1`) requires shadow-`rustc` `Send + Sync` proof on `ctx`'s target type.
3. **`epoch_state` Re-Entrancy Deadlock Guard (`RFC-008` §5.3 Step A):** If a C→AION callback re-enters the **same** `ExternSlot` while `draining == 1`, naive spinning deadlocks because the outer frame holds `active_epochs >= 1`! Epoch-2 maintains a thread-local re-entrancy stack (`(slot_ptr, depth)`, **`depth <= 8`**, else `SHIM_CB_REENTRANCY_CAP`): if the current thread already holds an active bracket for `epoch_slot`, admit bypasses the `draining` spin and increments only the TLS depth counter (never releasing the outer bracket early).
4. **Reverse C→AION Isolation:** Every reverse trampoline compiles `-fno-exceptions` (or catches any fault before crossing back to C/C++), returns `AionStatus` (never unwinds into vendor frames), saves/restores the **caller's** `MXCSR`/`FPCR`, emits `VZEROUPPER` on entry/exit, and forces `tier_ceil == Tier-2` across the callback edge (zero `[[assume]]`/`__restrict`/`:reassociative`).

---

## 7. Diagnostics (`<= 250` UTF-8 B), Role ACLs & `SPEC-PROJECTION-DIAG-MAP`

- **`libclang` Adapter Contract (`SPEC-PROJECTION-DIAG-MAP`):** Capture `<= 64 KiB` stderr/diag, `<= 16 KiB`/line, `<= 16` sorted normalized records, `<= 20 ms`/invocation. Stage 5 strips host absolute prefixes (e.g., `/home/.../`, `C:\...\`) **before** `encode_bytelit`. Raw `libclang` walls, `dlerror()`, `GetLastError()`, and `WinVerifyTrust` HRESULTs never leak.
- **Role ACLs:** `importer` provenance is CLI-only (`aion import-header`); remote MCP `ingest_cpp_header` is read-only (`architect` only, `limit <= 16`, `<= 2,048` tok / `<= 8 KiB`, `B2-obj`). `ConstDecl` (`0xA1`) requires `architect`/`human` promotion from `.import.proposals.aib`.
- **Delta `SHIM_*` Contract 9 Diagnostics** (reuses `RFC-006` §6 `IMP_*`/`BRG_*` + `SPEC-002` §6 5-field sorted JSON, `encode_bytelit <= 24 B`/val, 4-step UTF-8 trim, `repair_op <= 16 B`):

| `error_code` | `clause` | `suggested_ast_repair_op` | Trigger |
| :--- | :---: | :--- | :--- |
| `SHIM_TOML_SCHEMA_ERR` | `0` | `fix_import_toml` | Unknown key, wrong `schema_version`, bad cross-field rule, or `> 1 MiB` / `> 4096` rules |
| `SHIM_MONO_DUPLICATE` | `1` | `dedup_mono_sym` | Duplicate or non-canonical `exported_sym` in `[[monomorphizations]]` |
| `SHIM_DROP_WRAP_FAIL` | `2` | `wrap_4arg_drop` | 1-arg `destroy` cast directly, missing `destroy_symbol`, or bad 4-arg guard |
| `SHIM_TYPE_MAP_REJECT` | `1` | `pin_target_abi` | `long double`, `__int128`, `_BitInt`, `wasm32 __bf16`, or cross-byte bitfield |
| `SHIM_BAD_ATTR_MACRO` | `0` | `drop_macro_attr` | Disallowed Clang attr, function-like macro, `##`, `_Generic`, or `#` stringize |
| `SHIM_CB_EPOCH1_DENIED` | `1` | `defer_epoch2_cb` | `[[callbacks]]`, `std::function`, or fn pointer declared in `lang_epoch = 1` |
| `SHIM_CB_REENTRANCY_CAP` | `5` | `cap_cb_depth` | (Epoch 2) Reverse C→AION callback re-entrancy depth `> 8` |
| `SHIM_SEH_FILTER_FAULT` | `7` | `split_seh_tu` | C++ dtors inside Win64 `__try` or missing `/TC` SEH stub TU split |

---

## 8. Conformance Matrix (`SHIM-01..SHIM-07`), Live Verification & Exit Gates

| Check ID | Assertion | Tooling / WSL2 Constraint | Pass Criterion |
| :--- | :--- | :--- | :--- |
| `SHIM-01` | 5-Triple Type Map | `libclang-23.so.23 --target=*` | Exact `(sz,al)` match across `LP64`/`LLP64`/`ILP32`; unpinned `long`/`size_t`/`wchar_t`/`char` fail closed; `long double`/`wasm32 __bf16` rejected |
| `SHIM-02` | `.import.toml` & `"Pr"` | `tomllib` + `Tuple-CBOR` fuzz | Unknown keys / `> 1 MiB` / unsorted rules / `staged_proposal = false` rejected; `"Pr"` round-trips losslessly |
| `SHIM-03` | Shim Guards & `mold` | `clang++ 23.1.8 --ld-path=mold` + `objdump` + `ESBMC` | `std::span`/`expected`/`unique_ptr` 5-out-param + 4-arg drop; `bad_alloc`→`ERR_OOM`; throw→`ERR_TRAPPED_EXC`; `MXCSR` restored; disasm asserts `vzeroupper` entry+exit/`catch(...)` on AVX+ TU (`-mavx -DAION_SHIM_EXPECT_AVX=1`), `0` on SSE2 TU, `#error` if `EXPECT_AVX` lacks `-mavx`; link `< 150 ms` |
| `SHIM-04` | Linear `ForeignOwned` | `rustc 1.101.0 -D unsafe_code` | `Send`, `!Sync`, `!Copy`, `#[must_use]`, consuming `drop_with(self)`; rejects implicit drop / `let _ =` / early `return`/`?` |
| `SHIM-05` | Attr/Macro Catalog | Adversarial header corpus | Allowed attrs parsed; `packed`/`cleanup`/fn-macro/`##` rejected (`SHIM_BAD_ATTR_MACRO`/`IMP_MACRO_CAP_EXCEEDED`) |
| `SHIM-06` | Callback Epoch Gate | Negative Epoch-1 + mock Epoch-2 TLS | Epoch-1 rejects `[[callbacks]]` (`SHIM_CB_EPOCH1_DENIED`); Epoch-2 `AionCbV1` `32/8` & depth `<= 8` TLS guard |
| `SHIM-07` | Win64/Silicon Parity | `INFRA-002` (`#42`) + WSL2 lane | Win64 `/TC` SEH + `_resetstkoflw()`; `llvm-mca -mcpu=znver4` (`0` internal `VZEROUPPER`); `nvcc -ccbin /usr/bin/g++-13 -arch=sm_120` (`AION_CUDA_TEST_MEM_CAP_MB=1536`); `spirv-val` |

### Live Container Verification (`2026-12-25`)
- **`clang++ 23.1.8` (`-std=c++23 -O2 -Wall -Wextra -Werror -fexceptions -fno-rtti --ld-path=/usr/local/bin/mold`, `/tmp/verify_shim_gen.cpp`):**
  - **AVX+ shim TU (`-mavx -DAION_SHIM_EXPECT_AVX=1`):** `CPP_SHIM_OK drops=2 drop_faults=1 mxcsr_ok=1 cb_sz=32` (`std::span`, `std::expected`, `std::bad_alloc`→`ERR_OOM`, `std::runtime_error`→`ERR_TRAPPED_EXC` with `MXCSR` restored, 1-arg destroy wrapped in 4-arg `AionDropFn` catching fault via `g_drop_faults`, `AionCbV1` `32/8`); pure `mold 3.0.0` link **`89.0 ms` `< 150 ms`**; `objdump -d` / `.s` confirms **`vzeroupper=2`** per exported fn (`aion_drop_demo_v1`, `acme__calc__v1_f32`, `acme__demo_create__v1`): entry before `vstmxcsr` and shared exit block after `vldmxcsr` (reached by normal, `ERR_OOB`, `bad_alloc`, and `catch(...)` paths).
  - **Baseline SSE2 TU (no `-mavx`) & negative guard:** SSE2 runs `CPP_SHIM_OK drops=2 drop_faults=1 mxcsr_ok=1 cb_sz=32` with **`0` `vzeroupper`** (no `#UD` on SSE2-only CPUs); passing `-DAION_SHIM_EXPECT_AVX=1` without `-mavx` fails compile-time (`#error`, `NEGATIVE_GUARD_OK`).
- **`ESBMC 8.9.0` (`Bitwuzla 0.9.0`, `prlimit --as=8589934592 --cpu=5 --overflow-check --unsigned-overflow-check --multi-property`, `/tmp/verify_shim_gen_esbmc.c`):** **`18/18` properties passed (`VERIFICATION SUCCESSFUL`, `0.007s` total, `0.000s`/property)** verifying non-elidable caller/callee output guards.
- **`rustc 1.101.0` (`--edition=2024 -D unsafe_code -D unused_must_use`, `/tmp/verify_shim_gen_shadow.rs`):** **`RUSTC_SHIM_SHADOW_OK`** (`ForeignOwned<'lib, T>` `#[must_use]`, `Send`, `!Sync`, `!Copy`, consuming `drop_with(self)`).
- **`/opt/aion-venv/bin/python3` (`/tmp/verify_shim_gen.py`, `RC=0`, `libclang-23.so.23`, `tomllib`, `blake3 1.0.12`, `cbor2`, `llguidance 1.11.0`):** Exact **5-triple** type probes verified (§2: `aarch64-apple-darwin` `long double (8,8)`, `i686` `long long (8,4)` / `double (8,4)` / `long double (12,4)`, `wasm32` `long double (16,16)` / `__bf16 (0,1)`); `.import.toml` closed-schema validation (rejects bare `fp_clean_proof`, requires 64-hex `abi.fp_clean_proof_digest` when `mxcsr_guard = false`) + `"Pr"` `Tuple-CBOR` = `35 B`, `cache_key=9d63a7ac528d1157`; **`8/8` `SHIM_*` diagnostics `<= 250 B` (`max = 193 B`, all `repair_op <= 16 B`)**; `B2-obj` `LLTokenizer("byte", slices=None)` + `LLMatcher.grammar_from_json_schema(schema)` (`59` tok, sorted keys, `is_accepting() == True`): `compile = 0.42 ms`, `p50 = 2.58 µs`, `p95 = 16.74 µs`, **`p99 = 29.52 µs` `<= 100 µs/tok`**.

### Remaining Exit Gates & Cross-Doc Syncs
- **Macro-Phase B:** Implement `.import.toml` parser, `--emit-c-shim` generator, `.import.proposals.aib` stager, and `SHIM-01..06` in `crates/aion-codegen-cpu`; run native Win64 `/TC` SEH + `LLP64` & Darwin `arm64` gates in `INFRA-002` (`#42`); sync `SHIM_*` codes into `SPEC-PROJECTION-DIAG-MAP` (`libclang` adapter row) and `ingest_cpp_header` into `RFC-005` §3.1 on human `/approve` of `RFC-006`.
