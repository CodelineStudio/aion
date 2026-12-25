# RFC-006: Zero-Tax C/C++23 Bridging, Gate-Level DLL Discovery, Multi-Version Windows/POSIX Cross-DLL ABI & Assimilation

**Status:** Phase-A Normative RFC (`pipeline:rfc`, `semver:major`, `milestone:v0.3`, **Round 3**) — requires explicit human `/approve` from `kuncarous` after critic convergence.
**Target Crates:** `crates/aion-codegen-cpu`, `crates/aion-runtime`, `crates/aion-ir`, `crates/aion-verify`, `crates/aion-mcp`.
**Contracts:** Co-owner of **Contract 11** (with `RFC-008`); enforces **Contracts 1–10**.
**Upstream / Siblings:** `RFC-001`, `RFC-002` (§2.1/§5.2/§6), `RFC-003` (§3.2/§3.4/§4.1–4.3), `RFC-004` (§§1/3.1–3.2/5), `RFC-005` (§2.1/§3.1–3.2), `RFC-008` (`T19`, `AionAbiV1`, `0xFC`, §5.2–5.3, §7, `ABI-01..ABI-08`), `RFC-010` (§2.2), `RFC-011` (`C1t_cc`/`B2-obj`/`.aib`/`ByteLit`), `RFC-012` (§5.2), `RFC-014` (§5.2/§6.3/§7.2), `SPEC-001` §4/§6/§10–11, `SPEC-002` §2.1/§5–6, `SPEC-PROJECTION-DIAG-MAP`, `SPEC-DIFF-LIFT` (`#37`), `SPEC-IDIOM-DB-SCHEMA` (`#40`), `INFRA-001`, `INFRA-002` (`#42`), `SPEC-ABI-SIGN-TRUST` (`#43`).
**Verifier:** `/tmp/verify_rfc006.py` (`libclang-23.1.8.so`, `blake3`, `cbor2`, Contract 9 JSON bounds).

> **Executive Decision:** `RFC-006` completes AION's native C/C++23 interoperability and strangler-fig assimilation stack on top of `RFC-008`'s canonical `AionAbiV1` (`0x0001_0000`) wire contract: (1) **Zero-tax internal bridging** (`__vectorcall`/`sysv_abi`, zero internal `VZEROUPPER`, lookahead `AoS` planning) isolating exception, `MXCSR`/`FPCR`, `VZEROUPPER`, and output-guard cost strictly at third-party `ExternCppNode` transitions; (2) **C++23 → C ABI adapter synthesis** for STL/RAII/`std::span`/`std::expected` APIs compiled outside AION capsule TUs (callbacks hard-rejected in `lang_epoch = 1`); (3) **sandboxed `libclang-23.1.8` header ingestion (`aion import-header`)** with fail-closed ABI-width/ownership inference, staged `ConstDecl` proposals (`RFC-012` §5.2), and CLI-only `importer` writes (bounded read-only MCP `ingest_cpp_header` preview); and (4) a **4-phase assimilation flywheel** gated by **`>= 1,000,000`-run differential fuzzing** under `ffi_quarantine`, signed with disjoint **`0xFE`** `BLAKE3-256` receipts binding `receipt_tag`/`receipt_hash`/`tier_ceil` and live `epoch_state` cutover drain.

---

## 1. Scope, Division of Ownership, Codec Parity & Projection Determinism

- **Division of Ownership with `RFC-008` (`T19`, `spec:green`):**
  - **`RFC-008` is normative source of truth** for `AionAbiV1` binary structs (`AionHostCaps`/`AionCapsuleEntry`/`AionCapsuleDescriptor`/`AionVTableHeader`), paired `0xFC` `abi_fingerprint_blake3`, OS loader isolation (`RTLD_LOCAL|RTLD_NOW`, `dlmopen`, `musl` caveat, `LOAD_LIBRARY_SEARCH_*` + `USER_DIRS`), `ExternVTable` `PROT_READ`/`PAGE_READONLY` sealing, `NODELETE`, and slot-global `epoch_state` quiescent drain.
  - **`RFC-006` owns:** zero-tax C/C++23 bridge semantics, C++23→C shim adapter contracts, sandboxed `libclang-23.1.8` header ingestion (`aion import-header`), fail-closed ABI-width & pointer/ownership inference (`.import.toml`), `importer` CLI vs read-only MCP preview ACLs, 4-phase assimilation (`>= 1M` differential fuzzing), **`0xFE`** assimilation receipts, Contract 9 `IMP_*`/`BRG_*`/`ASSIM_*` diagnostics, and `BRG-01..BRG-08`.
- **Non-Goals:** Re-specifying `AionAbiV1` byte offsets or `epoch_state` ordering (`RFC-008`); human projection diff lifting (`SPEC-DIFF-LIFT` `#37`); detached PKI/CRL/OCSP refresh (`SPEC-ABI-SIGN-TRUST` `#43`); native Windows/macOS CI runners (`INFRA-002` `#42`); Epoch-2 callback trampolines and exhaustive C++23 template/STL codegen recipes (spawned child card **`SPEC-CPP-SHIM-GEN`**, §7.3).
- **`RFC-011` Codec & MCP Fast-Path Parity:** Canonical `.aion` files emit `C1t_cc` (2-space indent, zero tabs/CRLF, universal `::`, explicit `return`, `?`, `break`/`continue` banned in `for_lanes`, trailing `,\n` on multiline `struct`/`storage`/`enum`/`match`/`@policy`(>=2 keys)/`@route`, **forbidden** on parameter lists/`@ext`). Atomic nodes target `150–400` BPE tokens (hard cap `<= 2048`). MCP preview tools use **`B2-obj`** Draft 2020-12 `json_schema` (unconstrained `type: string`, `additionalProperties: false`, zero `prefixItems`, **`slices=None`**, `p99 <= 100 µs/tok`) + post-parse `aion-ir` validation; internal IPC uses `B2`; caches use `Tuple-CBOR` (`.aib`, `<= 64 MiB`, depth `<= 64`); `ByteLit <= min(4096 B, node <= 2048 tok)`. Imported `ExternCppNode` uses canonical `B2`/`B2-obj` compact keys `k:"Ext"`, `li` (`lib_id`), `df` (`drop_fn`), and `mx` (`mxcsr_guard`) per `T27` / updated `RFC-008` §1.
- **Emitter Determinism & Canonical Ordering (`RFC-004` §§1/3.2/5):** All three `RFC-006` emitters (`aion import-header` → `.aion`/`.aim`/`.aib`, `--emit-c-shim` → C++23→C shim TUs, and MCP `ingest_cpp_header` → `B2-obj`) are pure, byte-deterministic functions of `(header_bytes, .import.toml, target_abi, surface_profile_ver)`. `format(parse(x)) == x` holds for all emitted `C1t_cc` (asserted in `BRG-04`), and downstream projections preserve `RFC-004` §§1/3.2/5 determinism across `--lang=cpp23|rust`, `--simd=*`, and `--gpu=*` (identical `0xA1..0xA4` and `0xD0` digests across hosts). Canonical sort orders:
  - Top-level declarations / `ingest_cpp_header` candidates: UTF-8 lexicographic by `node_id`.
  - `Struct` fields: **C ABI declaration/offset order** (never reordered); `Enum` variants: `(numeric_value, name)`.
  - `.aim` `extern_libs[]`: `(lib_id, tier, normalized_semver)`; `required_symbols[]`: sorted unique UTF-8.
  - `.import.toml` rules: `(header_rel_path, symbol)`; `--emit-c-shim` monomorphizations: sorted unique instantiation key (`<sym>__v1_<mangled_types>`).

---

## 2. Zero-Tax C/C++23 Bridging, Shim Synthesis & Incremental Build Budget

### 2.1 Zero-Tax Internal Path vs Bounded Third-Party Transition Cost
| Call Boundary | Calling Conv & FP State | Memory / Layout Strategy | Exception & Proof Discipline |
| :--- | :--- | :--- | :--- |
| **AION ↔ AION** (same/paired ISA capsule) | `__vectorcall` (Win64) / `sysv_abi` (Unix); **0 `VZEROUPPER`**; **0 `MXCSR`/`FPCR` save** | Direct register SROA; `AoSoA-16`/`8`/`4` preserved; `:epoch-arena` bump pointer | `-fno-exceptions -fno-rtti`; **`tier_ceil == Tier-1`** (`0xB1` valid, all transitive callees Tier-1) unlocks `[[assume]]`, `__restrict`, and `:fp :reassociative` (iff finite non-NaN proved, `RFC-003` §3.4/§4.2/§4.3) |
| **AION → C (`ExternCppNode`)** | `extern "C"`; `MXCSR`/`FPCR` save/restore + `VZEROUPPER` strictly here (`mxcsr_guard`, `vzeroupper` in `0xA1`) | Lookahead **`FfiEscape`** (`RFC-002` §2.1): allocate `AoS` directly in caller `:epoch-arena`, or fuse `AoSoA`→`AoS` swizzle into producer epilogue | Isolated stub TU (`RFC-004` §3.2); **`tier_ceil == Tier-2`**; zero `[[assume]]`/`__restrict`/`:reassociative` (`EXIT_UNPROVED_ASSUME = 41`) |
| **AION → C++23** (via C shim TU) | `extern "C"` shim compiled *outside* AION capsule TU; pins single vendor CRT | Same caller-owned `(ptr, cap, out_len)` or callee-owned 5-out-param + `AionDropFn` (§2.2) | POSIX `-fexceptions -fno-rtti` `catch(...)` / Win64 C-only `__try`/`__except` → `AionStatus`; FP state restored on **all** exit paths |

- **Transitive `tier_ceil` Law (`RFC-003` §3.4/§4.3):** A node holding a `0xB1` self-proof that calls any transitive Tier-2 callee (including any `ExternCppNode` or reachable legacy Tier-2 `fallback_target`, §5 Phase 3) remains **`tier_ceil == Tier-2`** — zero `[[assume]]`, `__builtin_assume`, `__restrict`, or `:fp :reassociative` (`EXIT_UNPROVED_ASSUME = 41`).
- **`mxcsr_guard(false)` Soundness (`RFC-008` §6):** Legal under `:fp :strict` callers **only** if the callee carries a verified contract/audit proving no FP control mutation (`FTZ`/`DAZ`/`FZ`/`RMode`); otherwise `aion-ir` forces `mxcsr_guard(true)` or rejects the `:fp :strict` call.
- **CCD Fiber `Send`/`Sync` Rules:** Concurrent calls from `hwloc`-pinned CCD fibers into an `ExternCppNode` are permitted **only** when `.import.toml` explicitly pins `thread_safe = true` (asserting `Send + Sync` per `RFC-002` §5.2); default is **`!Sync`** (single-fiber affinity or caller-serialized mutex held *outside* `ExternSlot.epoch_state`). `OpaqueCtx` / `ForeignOwned<'lib, T>` inherits `RFC-002` §5.2 (`Send(T: Send)`, **`!Sync`**, `!Copy`).
- **Canonical `C1t_cc` Example (Imported C Library Kernel, `RFC-011` §1.1 Compliant):**
```aion
@epoch(1)
@intent("Decompress LZ4 block into caller epoch arena via AionAbiV1")
@provenance(importer,1,aion.import_header)
@effects(ffi.external,mem.arg_mut)
@policy(
  arena="epoch-arena",
  pad_bytes=64,
)
@fp(strict)
extern "AionAbiV1" lib("lz4.core",">=1.10.0 <2.0.0") sym("lz4_dec_safe")
  trampoline(noexcept_catch_status) rtld(local_now)
  mxcsr_guard(true) vzeroupper(true)
  fn lz4.decompress_safe(src:Slice<u8>,dst:SliceMut<u8>)->out:i32;
```
*(Zero trailing comma on parameter list; multiline `@policy` keys sorted UTF-8 with trailing `,\n`; `drop_fn`/`rtld` hash in `0xA3`, ABI signature/guards in `0xA1`, `policy` in `0xA4`.)*

### 2.2 C++23 → C ABI Adapter Synthesis Rules (No Raw C++ on Wire)
Direct invocation of mangled C++23 symbols, STL containers, or virtual methods across `.dll`/`.so`/`.dylib` is **prohibited** (`ABI_FORBIDDEN_TYPE`). When `aion import-header` detects a C++23 API, it emits `BRG_CPP_SHIM_REQUIRED` or — with `--emit-c-shim` — generates an **external C++23 shim stub TU** (linked into the vendor library or a dedicated adapter `.so`/`.dll`, **never** an AION capsule TU) applying:

| C++23 Construct | Synthesized `extern "C"` Wire Signature (`AionAbiV1`) | Lifetime, Guard & Error Rule |
| :--- | :--- | :--- |
| `std::span<const T>` / `std::string_view` | `(const T* ptr, uint64_t len)` (`Slice<AbiType>`) | Borrowed read-only; no retention past return |
| `std::span<T>` / `std::vector<T>&` (out) | `(T* ptr, uint64_t cap, uint64_t* out_len)` (`SliceMut<AbiType>`) | Non-elidable `out_len != NULL && *out_len <= cap` guard → `ERR_OOB (3)` |
| `std::expected<T, E>` / `std::optional<T>` | `AionStatus fn(..., T* out_ret[, E* out_err])` / `uint8_t* has_val` | Zero raw `Result`/`Option` across DLL (`SPEC-001` §4) |
| Class / RAII object (`std::unique_ptr<C>`) | `AionStatus create(..., OpaqueCtx* out_ctx, void** out_ptr, uint64_t* out_size, uint64_t* out_align, AionDropFn* out_drop)` + `destroy(ctx, ptr, size, align)` | Aligns **`RFC-008` §5.2** non-elidable guards (`ptr != NULL`, `drop_fn != NULL`, `*out_drop == pinned_drop_fn` in `0xA3`, `align != 0 && (align & (align-1)) == 0`, `size <= AION_MAX_EXT_LIB_BYTES`, `(uintptr_t)ptr <= UINTPTR_MAX - size`, `((uintptr_t)ptr & (align-1)) == 0`). Shadow-`rustc` wraps as `#[must_use] ForeignOwned<'lib, T>` (`Send(T: Send), !Sync, !Copy`, static `(drop_fn, ctx_param)` paired to `'lib`; true-linear exit check bans `let _ =`, `drop()`, `forget()`, implicit drop, and early `return`/`?` per `RFC-002` §5.2). Same CRT heap; `FFI_CROSS_CRT_FREE` on mismatch |
| Throwing fn / Win64 fault | `noexcept` `catch(...)` (POSIX) / C `__try`/`__except` (Win64) | Returns `ERR_TRAPPED_EXC (4)`; `_resetstkoflw()` on stack overflow; FP state restored before return |
| Templates / Concepts / Overloads | Explicit monomorphized `extern "C"` instantiations (`__v1_f32`) | Declared in `.import.toml`; implicit instantiations rejected |
| `std::function` / virtual callbacks | **HARD-REJECTED in `lang_epoch = 1`** | `IMP_UNSUPPORTED_DECL` / `BRG_CPP_SHIM_REQUIRED` (`SPEC-001` §4 bans fn pointers/closures/raw `void*`). Deferred to **Epoch 2 / `SPEC-CPP-SHIM-GEN`** (must define `void* ctx` aliasing/lifetime/non-retention/`Send+Sync`, `epoch_state` re-entrancy deadlock guard per `RFC-008` §5.3 Step A, and reverse C→AION `noexcept`/`MXCSR`/`FPCR`/`VZEROUPPER` isolation) |

### 2.3 Incremental Build Isolation, `BLAKE3` Object Caching & `<150ms` `mold` Re-Link
- **One-TU-per-Node/Shim Isolation (`RFC-004` §3.1, `RFC-008` §8, `RFC-014` §7.2):** Each `--emit-c-shim` adapter stub, `ExternCppNode` trampoline stub TU, and assimilated native candidate compiles as an independent TU. **Zero STL/vendor headers** enter AION capsule TUs, and unrelated node edits trigger **zero `libclang` re-parses**.
- **Content-Addressed Object Cache:** Compiled `.o`/`.obj` artifacts cache under `/opt/aion-build/obj/` keyed by `BLAKE3-256(codegen_ast_hash || compiler_version || flags_hash || mode)` (`RFC-004` §3.1; external C++23 shim TUs use `source_hash` of the preprocessed shim + pinned header digest in place of `codegen_ast_hash`). Advisory-only edits (`intent`, `provenance`, `@ext`, `@deprecated`) trigger **0** recompiles and **0** re-links.
- **Re-Link Budget:** Single-node cached `.aim` capsule re-links use `mold 3.0.0` (`-fuse-ld=/usr/local/bin/mold`; deterministic `--build-id=none --sort-common`) within **`< 150 ms`** (`INFRA-001` §5.1, validated in `BRG-03`/`BRG-07`).

---

## 3. Gate-Level DLL Discovery & Multi-Version Windows/POSIX ABI Summary (Contract 11)

This table summarizes the binding Contract 11 guarantees normatively specified in **`RFC-008` §§2–5** and **`SPEC-ABI-SIGN-TRUST` (`#43`)**:

| Pillar | Normative Contract (`RFC-008` Ref) | Key Bounds & Platform Caveats |
| :--- | :--- | :--- |
| **Boot-Gate Discovery** | `.aim` `extern_libs[]` ascending `tier` fallback (`§2.1`) | **`<= 2 ms`** gate (cached); `<= 256` libs; `<= 4096` symbols/lib; `SafeRelPath` only |
| **TOCTOU & Signing** | Handle-scoped `SHA-256` + `memfd_create` / OS anchor (`§2.2`, `#43`) | **`AION_MAX_EXT_LIB_BYTES = 64 MiB`**; `st_nlink == 1`, uid match; `WinVerifyTrust` (`WTD_REVOKE_NONE\|CACHE_ONLY`) / `SecStaticCodeCheckValidity` |
| **Wire ABI & `0xFC`** | `#[repr(C)]` `AionAbiV1` (`0x0001_0000`), `AionStatus 0..7`, `aion_capsule_handshake_v1` (`§3.1–3.4`) | `AionHostCaps` `32/8`, `Entry` `32/8`, `Descriptor` `64/8`, `VTableHdr` `64/8`; paired `0xFC` blocks swapped-sig collisions; `prev_contract_hash` + `0xB3` cross-epoch check |
| **Multi-Version Isolation** | Per-handle `dlsym`/`GetProcAddress` → sealed `ExternVTable` (`§4.1–4.2`) | Key `(lib_id, semver, 0xFC)`; `PROT_READ`/`PAGE_READONLY`; POSIX `RTLD_LOCAL\|RTLD_NOW`, glibc `dlmopen(LM_ID_NEWLM)` (`fallback_local_now` opt-in in `0xA3`), **musl no `dlmopen`**; Win `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR\|SYSTEM32` (`+USER_DIRS` for `AddDllDirectory` cookies); `\KnownDlls\` OS caveat |
| **Cross-CRT & Unload** | Caller-owned or 5-out-param + `AionDropFn(ctx,ptr,size,align)` + slot-global `epoch_state` (`§5.1–5.3`) | Admit CAS *strictly before* `slot_ptr` load; dec *strictly after* callee return; `pending_foreign_drops`; `AION_DRAIN_TIMEOUT_MS = 5000`; `aion_capsule_teardown_v1` post-drain; `DF_1_NODELETE`/`STB_GNU_UNIQUE` → `NODELETE` |
| **Rollback Discipline** | `:epoch-arena` watermark vs `:ring-dma` slot state (`§5.2`) | `:epoch-arena` rolls back only with 0 escaped allocs; `:ring-dma` transitions `CpuWrite -> Free` (no bump cursor) |

---

## 4. Sandboxed `libclang-23.1.8` Header Ingestion (`aion import-header`)

### 4.1 Subprocess Isolation & Static DoS Caps (Contract 10)
`aion import-header` links `libclang-23.1.8.so` (`clang 23.1.8`, verified §7.2) inside a **disposable worker subprocess** — never inside the `aion-mcp` server process:
- **OS Sandbox:** `env -i` scrubbed env; `prlimit --as=4294967296 --cpu=10 --nofile=128 --core=0 --fsize=67108864` (`4 GiB` AS, `10s` CPU, `64 MiB` out); optional `seccomp`/landlock read-only mount on explicit `--include-root <dir>` entries only.
- **Compiler Flags:** `-nostdinc -nostdinc++ -fsyntax-only -fparse-all-comments -fno-exceptions` (`-std=c17` or `-std=c++23` with explicit pinned sysroot if requested). Bans `-include`, PCH loading, clang plugins, `-Xclang`, and arbitrary `../` or absolute `#include` paths outside `--include-root` (`IMP_UNSAFE_INCLUDE_PATH`). Every opened header enforces `SafeRelPath` + `O_NOFOLLOW`/`RESOLVE_BENEATH` + `fstat(S_ISREG && st_nlink == 1)`.
- **Hard Parse Caps:** Header file `<= 4 MiB` (total TU `<= 16 MiB`), AST nodes `<= 16,384`, nesting depth `<= 64`, preprocessor macro expansions `<= 4,096` (`IMP_MACRO_CAP_EXCEEDED`), emitted `.aion` nodes `<= 2,048` tokens each (target `150–400`).

### 4.2 Deterministic C/C++23 → AION Mapping & Fail-Closed Rejections
| C / C++23 Header Declaration | Lowered AION Node / Type | Rule / Rejection |
| :--- | :--- | :--- |
| Fixed-width scalars (`uint8_t`..`int64_t`, `float`, `double`, `_Bool`, `_Float16`) | `u8..i64`, `f32`, `f64`, `bool`, `f16` | Exact fixed width; `0xA1` identical across OSes |
| Platform-varying C widths (`int`, `long`, `unsigned long`, `size_t`, `ptrdiff_t`) | Pinned `i32`/`i64`/`u32`/`u64` | **FAIL CLOSED** (`IMP_AMBIGUOUS_ABI_WIDTH`) unless explicitly pinned in `.import.toml` **or** via explicit `--target-abi=lp64\|llp64\|ilp32` recorded in the contract/config (prevents silent Linux `LP64` vs Win `LLP64` `0xA1` drift, Contract 3) |
| `struct` (POD, explicit fields, no padding tricks) | `Struct` (`align(N)`, `0xA1`) | Emits `#[repr(C)]` layout in C ABI declaration/offset order; rejects bitfields crossing bytes, flexible array members (`[]`), untagged `union` (`IMP_UNSUPPORTED_DECL`) |
| `enum` (explicit underlying int, payload-less) | `Enum` (`tag_type`) | Sorted `(numeric_value, name)`; rejects unspecified signedness ambiguity without explicit underlying type |
| `static const` / literal `#define` | **Staged proposal** (`.import.proposals.aib`) → `ConstDecl` (`0xA1`) / `ByteLit` | **`RFC-012` §5.2 ACL compliance:** `importer` **never** writes canonical `0xA1` `ConstDecl` directly — outputs staged proposals requiring **`architect`/`human` approval**. Pure int/float/bytes only (`ByteLit <= min(4096 B, 2048 tok)`); function-like macros rejected |
| Variadic `...`, `longjmp`, raw `void*` (non-`OpaqueCtx`), fn ptrs, `std::function`, STL/RTTI | **REJECTED** | Emits `IMP_UNSUPPORTED_DECL` or `BRG_CPP_SHIM_REQUIRED` (zero silent `unsafe`!) |

### 4.3 Pointer & Ownership Inference Matrix (Fail-Closed Default)
C headers lack aliasing/lifetime annotations, so `aion import-header` classifies every pointer parameter deterministically — **ambiguous pointers FAIL CLOSED** (`IMP_AMBIGUOUS_OWNERSHIP`):

| Detected Pattern (Signature / Clang Attr) | Inferred AION Type & `AbiType` | Sidecar Required? |
| :--- | :--- | :---: |
| `const T* p, uint64_t n` (or `nonnull` + length hint) | `Slice<T>` → `(const T*, u64)` | Recommended (auto-flagged `inferred`) |
| `T* p, uint64_t cap, uint64_t* out_len` | `SliceMut<T>` → `(T*, u64, u64*)` | Recommended (non-elidable `out_len != NULL && *out_len <= cap`) |
| Paired `lib_create(...)` + `lib_destroy(OpaqueCtx)` | `OpaqueCtx` + **exact 4-arg `AionDropFn`** `void (*)(void* ctx, void* ptr, uint64_t size, uint64_t align)` (`RFC-008` §3.1, `RFC-002` §6) | **Yes** — if C header exposes 1-arg `lib_destroy(ctx)`, `aion import-header` **must** emit an external C shim wrapper `aion_drop_lib(ctx, ptr, sz, al)` (asserting `ctx == ptr`, non-null, valid size/align) via `--emit-c-shim`; direct 1-arg cast is **forbidden** (ABI/CFI/UBSan UB) |
| Bare `T* p`, `T** out`, unannotated `char*`, `void*` | **FAIL CLOSED** (`IMP_AMBIGUOUS_OWNERSHIP`) | **Mandatory** `.import.toml` annotation by `architect` |

### 4.4 CLI-Only `importer` Author Tag vs Bounded Read-Only MCP `ingest_cpp_header`
Per **`RFC-005` §2.1**, the `"importer"` provenance tag (`SPEC-001` §2.1) is **strictly scoped to local CLI `aion import-header`** — never remote MCP mutations:
- **CLI `aion import-header`:** Reads verified `--include-root` headers + optional `.import.toml`, runs sandboxed `libclang`, and writes canonical `C1t_cc` `ExternCppNode`/`Struct`/`Enum` files + `.aim` `extern_libs[]` stubs (marked `provenance: {author: "importer"}`) + `.aib` cache. Constant literals stage separately to `.import.proposals.aib` for `architect`/`human` promotion (`RFC-012` §5.2).
- **MCP `ingest_cpp_header` (requires sync into `RFC-005` §3.1's closed 11-tool catalog on `/approve`):** **Read-only preview/staging tool** (`architect` session only; `specialist`/`breaker` fail `IMP_ROLE_FORBIDDEN`). Request `{header_rel_path, target_abi?, limit<=16, cursor?}` (`default limit=8`, `additionalProperties: false`). Returns deterministically sorted `B2-obj` candidates (`slices=None`, Draft 2020-12 `json_schema`, unconstrained `type: string` + post-parse `aion-ir` gate), ambiguity summaries, `truncated: bool`, `next_cursor?`, and `total_count`, capped at **`<= 2,048` BPE tokens (`<= 8 KiB` UTF-8) per response** (matching `RFC-005` §4 `query_idioms` compactness) without mutating disk.

---

## 5. Strangler-Fig Assimilation Flywheel (`>= 1M` Differential Fuzzing, `v0.3`)

AION incrementally replaces wrapped C/C++23 libraries (e.g., `lz4`/`zstd`-class modules, `ROADMAP.md` v0.3.0) with verified, ISA-specialized native AION capsules without big-bang rewrites:

```mermaid
flowchart LR
    P0["Phase 0: Wrap\nlibclang -> ExternCppNode\nAionAbiV1 + ffi_quarantine"] --> P1["Phase 1: Shadow 1M Diff\nNative AION vs C ref\nASan/UBSan + repro_blake3"]
    P1 -- "0 faults & diff OK\n(>=1,000,000 runs)" --> P2["Phase 2: Verify & Sign\nESBMC 0xB1 or 0xB2\n+ 0xFE AssimReceipt"]
    P2 --> P3["Phase 3: Cutover & Drain\nSwap ExternVTable slot\nRFC-008 epoch_state drain"]
    P1 -- "mismatch / ULP fail" --> R["Contract 9 JSON <=250 B\nASSIM_DIFF_MISMATCH"]
```

| Phase | Gate Requirement | Failure Behavior |
| :--- | :--- | :--- |
| **0. Wrap** | `ExternCppNode` passes `ABI-01..ABI-08`; `tier_ceil == Tier-2`; `ffi_quarantine` active (`ASan`+`UBSan`+`CANARY_GUARD`+`POISON`+`4 KiB` `PROT_NONE`, RSS `<= 2 GiB`, no `RLIMIT_AS`). | Reject load (`EXT_LIB_LOAD_FAILED`) |
| **1. Shadow Differential** | Run **`>= 1,000,000` differential fuzz iterations** (`ROADMAP.md` v0.3.0, upgrading Contract 6's `>= 100k` baseline) comparing native candidate against wrapped C binary using deterministic `AION_WAVE_SEED` + edge corpora: empty, max-cap, unaligned, `-0.0`, `+0.0`, subnormals, `±Inf`, `qNaN`/`sNaN`, `INT_MIN`, `INT_MAX`, `u64::MAX`, `div`/`rem` by `0`/`-1`, shift `>= W`, truncated streams. **`:fp :strict` parity (`RFC-003` §4.1, `SPEC-001` §6):** core IEEE-754 ops bit-exact `0 ULP` with `sNaN` quieted and produced NaNs canonicalized (`0x7fc00000` `f32` / `0x7ff8000000000000` `f64`) at comparison boundaries; the 9 `*_strict` transcendentals (`fexp_strict`, `fexp2_strict`, `flog_strict`, `flog2_strict`, `fsin_strict`, `fcos_strict`, `ftan_strict`, `fpow_strict`, `fatan2_strict`) bounded at **`<= 1 ULP`**. **`overflow=trap` parity (`RFC-003` §3.2):** `ESBMC --overflow-check --unsigned-overflow-check` + explicit `div`/`rem`/shift traps, C++23 `__builtin_*_overflow`, Rust `.checked_*`, GPU widened/carry-check. Declared `max_ulp > 0` allowed **only** under `tier_ceil == Tier-1` `:fp :reassociative`. | Save minimal sanitized `repro_<blake3>` (`encode_bytelit`); emit `ASSIM_DIFF_MISMATCH` / `ASSIM_QUARANTINE_FAULT` |
| **2. Verify & Receipt** | Native candidate passes shadow `rustc` + `ESBMC` (`0xB1`, `prlimit 8 GiB/300 ms`) or Tier-2 oracle fuzz (`0xB2`, zero `[[assume]]`). **Reject `max_ulp > 0` or `:fp :reassociative` under Tier-2 `0xB2` or `tier_ceil != 1` with `FP_REASSOC_UNPROVED`.** Emit **`0xFE`** `assimilate_receipt_hash` binding `receipt_tag`, `receipt_hash`, and `tier_ceil`. Optionally promote verified pure kernels to `SPEC-IDIOM-DB-SCHEMA` (`#40`, `0xF5`). | Emit `ASSIM_RUNS_INSUFFICIENT` (`< 1M` runs) or `FP_REASSOC_UNPROVED` |
| **3. Cutover & Drain** | Publish native capsule into `ExternVTable` slot via `RFC-008` §5.3 exclusive `epoch_state` drain (`AION_DRAIN_TIMEOUT_MS = 5000`). **While legacy Tier-2 `.so`/`.dll` remains reachable as `fallback_target` during canary epochs, the slot and every caller of that slot MUST remain `tier_ceil == Tier-2` (zero `[[assume]]`/`__restrict`/`:reassociative`, `EXIT_UNPROVED_ASSUME = 41`).** Promote callers to `tier_ceil == Tier-1` and unload legacy binary *only after* `fallback_target` is cleared, `active_epochs == 0 && pending_foreign_drops == 0`, and `TSan` is clean. | Retain old slot on timeout (`DLL_QUIESCENT_TIMEOUT`) |

- **Disjoint `0xFE` Assimilation Receipt Hash (`BLAKE3-256`):**
  `BLAKE3-256(0xFE || cbor_canonical({"a1":contract_hash,"a2":oracle_hash,"a3":body_hash,"abi_fp":abi_fingerprint_0xfc,"fuzz_runs":u64,"lang_epoch":u32,"max_ulp":u32,"receipt_hash":bytes32,"receipt_tag":u8,"ref_lib_sha256":bytes32,"seed":str,"tier_ceil":u8,"verifier_version":str}))`
  *(Verification law: `receipt_tag ∈ {0xB1, 0xB2}`, `tier_ceil ∈ {1, 2}`, `receipt_hash` matches live proof receipt; `max_ulp > 0` or `:fp :reassociative` requires `receipt_tag == 0xB1 && tier_ceil == 1` with finite non-NaN proof, else `FP_REASSOC_UNPROVED`. Disjoint from `0xA1..0xA4`, `0xB1..0xB5`, `0xC0..0xC4`, `0xD0..0xD3`, `0xE0..0xE7`, `0xF0..0xF2`, `0xF4..0xF7`, `0xF8..0xFB`, `0xFC`, `0xFD`; `0xFF` reserved.)*

---

## 6. Security Bounds, Role ACLs, Error Normalization & Contract 9 Diagnostics (`<= 250` UTF-8 B)

- **Hash Partitions & Role ACLs:**
  - `0xA1`: `ExternCppNode.{abi, lib_id, semver, symbol, inputs, outputs, trampoline, mxcsr_guard, vzeroupper, target_abi?, contract_ext?}`, `.import.toml` ownership/width/thread-safety pins, `Struct`/`Enum` (`architect` / CLI `importer` only). **`ConstDecl` (`0xA1`) strictly follows `RFC-012` §5.2: `architect`/`human` only (`specialist`/`breaker`/`importer` blocked);** CLI `importer` emits staged proposals only.
  - `0xA3`: `ExternCppNode.{drop_fn, rtld, body_ext?}`, `.aim` `fallback_local_now`, native candidate body (`specialist` allowed; `breaker` RO). `0xA4`: `policy`/`policy_ext?`. `0xFC`: paired `abi_fingerprint_blake3`. **`0xFE`**: assimilation receipt (§5).
- **Toolchain & `libclang` Diagnostic Normalization (`RFC-008` §7, `SPEC-PROJECTION-DIAG-MAP`):** Failures from `clang++`, `rustc` (NDJSON `byte_start`), `nvcc`, `slangc`, `spirv-val`, `ESBMC`, `llvm-mca`, `mold`, and `libFuzzer`/`ASan`/`UBSan` route through `RFC-008` §7's 6-stage `SPEC-PROJECTION-DIAG-MAP` pipeline (Stage 2 strip-only → adapter → `.aion.map.json` dual-index lookup → Stage 5 host-path/address/HRESULT redaction + `encode_bytelit` → Stage 6 `<= 250 B` Contract 9 JSON). On `/approve`, sync a **`libclang` adapter row** into `SPEC-PROJECTION-DIAG-MAP` with pre-parse caps: stderr/diag capture `<= 64 KiB`, `<= 16 KiB`/line, `<= 16` normalized records sorted deterministically, `<= 20 ms`/invocation. Raw `libclang` diagnostics, host include paths, `dlerror()`, `GetLastError()`, and `WinVerifyTrust` HRESULTs never leak. For **`IMP_UNSAFE_INCLUDE_PATH`**, Stage 5 strips all host absolute prefixes (e.g., `/home/.../`, `C:\...\`) *before* `encode_bytelit` populates `minimal_counterexample_inputs`.
- **Worked Contract 9 Diagnostic (`187` UTF-8 B `<= 250 B`, live-verified in `/tmp/verify_rfc006.py`):**
```json
{"error_code":"ASSIM_DIFF_MISMATCH","minimal_counterexample_inputs":{"run":4182,"ulp":3},"node_id":"lz4.decompress_safe","suggested_ast_repair_op":"fix_aion_body","violated_clause_idx":4}
```
- All diagnostics follow `SPEC-002` §6's 5-field sorted RFC 8259 JSON, `encode_bytelit` sanitization (`<= 24` UTF-8 B/val), 4-step UTF-8 trim, and enum-closed `suggested_ast_repair_op <= 16` UTF-8 B (reuses `FP_REASSOC_UNPROVED` from `RFC-003` §6.2 and `EXIT_UNPROVED_ASSUME = 41` / `UNPROVED_ASSUME_FORBIDDEN` from `RFC-008` §7):

| `error_code` | `clause` | `suggested_ast_repair_op` | Trigger |
| :--- | :---: | :--- | :--- |
| `IMP_PARSE_ERROR` | `0` | `fix_hdr_include` | Sandboxed `libclang` syntax/parse failure or missing pinned header |
| `IMP_MACRO_CAP_EXCEEDED` | `0` | `trim_hdr_macros` | Macro expansion `> 4096`, AST nodes `> 16384`, or depth `> 64` |
| `IMP_UNSUPPORTED_DECL` | `1` | `wrap_c_shim` | Bitfield, flexible array, untagged union, varargs, fn ptr, callback, or STL on wire |
| `IMP_AMBIGUOUS_ABI_WIDTH` | `1` | `pin_target_abi` | Unpinned `int`/`long`/`size_t`/`ptrdiff_t` without `.import.toml` or `--target-abi` |
| `IMP_AMBIGUOUS_OWNERSHIP` | `2` | `add_import_toml` | Unannotated raw `T*`/`T**`/`void*` pointer without sidecar rule |
| `IMP_UNSAFE_INCLUDE_PATH` | `0` | `fix_rel_path` | Symlink, hardlink, `..` traversal, or include outside `--include-root` (host prefix stripped) |
| `IMP_ROLE_FORBIDDEN` | `3` | `use_cli_import` | Remote MCP `importer` write, non-`architect` preview, or direct `importer` `ConstDecl` write |
| `BRG_CPP_SHIM_REQUIRED` | `1` | `emit_c_adapter` | Mangled C++23/overload/RAII/template/callback API without `extern "C"` shim |
| `ASSIM_DIFF_MISMATCH` | `4` | `fix_aion_body` | Differential fuzz output diverged from reference C binary |
| `ASSIM_RUNS_INSUFFICIENT` | `4` | `run_1m_fuzz` | Assimilation receipt attempted with `< 1,000,000` completed runs |
| `ASSIM_QUARANTINE_FAULT` | `5` | `fix_ffi_bounds` | `ASan`/`UBSan`/canary/guard-page fault inside `ffi_quarantine` |

---

## 7. Conformance Matrix (`BRG-01..BRG-08`), Live Verification & Child Cards

### 7.1 Conformance & Assimilation Matrix (`INFRA-001` §8 + `RFC-008` `ABI-01..08`)
| Check ID | Assertion | Tooling / WSL2 Constraint | Pass Criterion |
| :--- | :--- | :--- | :--- |
| `BRG-01` | Gate, Wire & Multi-Version | Delegates to `RFC-008` `ABI-01..ABI-08` | `<= 2ms` boot gate, `0xFC` paired, `PROT_READ` vtables, `TSan` clean drain |
| `BRG-02` | Internal Zero-Tax Fast Path | `llvm-mca -mcpu=znver4` + disasm audit | **0** `VZEROUPPER` & **0** `MXCSR` churn on internal `__vectorcall`/`sysv_abi` calls |
| `BRG-03` | C++23 → C Shim, Build Cache & `mold` | `clang++ 23.1.8` TU-split + `/opt/aion-build/obj/` | External shim wraps STL/`std::expected`/`unique_ptr` (5-out-param + `AionDropFn` guard); throw → `ERR_TRAPPED_EXC`, FP restored; callbacks rejected in Epoch 1; `BLAKE3` cache hits & `< 150ms` `mold 3.0.0` re-link |
| `BRG-04` | Sandboxed `libclang` & Determinism | `libclang-23.1.8.so`, `prlimit 4G/10s`, `env -i` | `../`/symlink/`>4096` macros/AST cap & unpinned `long`/`size_t` (`IMP_AMBIGUOUS_ABI_WIDTH`) rejected; `format(parse(x)) == x`; canonical sort order across emitters; host prefix stripped on `IMP_UNSAFE_INCLUDE_PATH` |
| `BRG-05` | Ownership, 4-Arg Drop & `ConstDecl` ACL | Negative header corpus + `.import.toml` | Bare `T*`/`void*` emits `IMP_AMBIGUOUS_OWNERSHIP`; 1-arg `lib_destroy` wrapped in 4-arg shim; `ForeignOwned` linear checks pass; constants staged as proposals (`RFC-012` §5.2) |
| `BRG-06` | `importer` CLI vs MCP ACL & Budget | `aion-mcp` `B2-obj` `json_schema` test | Remote MCP cannot write `importer` nodes (`IMP_ROLE_FORBIDDEN`); preview `limit<=16`, `<=2048 tok`/`<=8 KiB`, `p99 <= 100 µs/tok` |
| `BRG-07` | `1M` Assimilation, `0xFE` & Canary Pin | `lz4`-class module + `ffi_quarantine` (RSS `<=2 GiB`) | `>= 1,000,000` runs (incl. NaN canon, `<=1 ULP` `*_strict`, `overflow=trap`), 0 faults, `0xFE` binds `receipt_tag`/`receipt_hash`/`tier_ceil`, Tier-2 `max_ulp>0` → `FP_REASSOC_UNPROVED`, reachable `fallback_target` pins callers to Tier-2 (`EXIT=41`), `<150ms` `mold` re-link |
| `BRG-08` | Cross-Target Silicon Parity | `nvcc -ccbin /usr/bin/g++-13 -arch=sm_120`, `slangc`, `spirv-val` | `AION_CUDA_TEST_MEM_CAP_MB=1536`, **`--fmad=false --ftz=false --prec-div=true --prec-sqrt=true`**, Slang `SPIR-V` **`NoContraction`/`DenormPreserve`/`SignedZeroInfNanPreserve`**, `llvm-mca -mcpu=znver4` |

### 7.2 Live Container Verification (`2026-12-25`) & Remaining Exit Gates
- **Verified Live (`/tmp/verify_rfc006.py`, `/opt/aion-venv/bin/python3`):**
  - **`libclang-23.1.8.so` (`Ubuntu clang version 23.1.8`):** Loaded via `ctypes`, parsed unsaved virtual C header (`-std=c17 -nostdinc -fsyntax-only`, zero host headers) extracting `CXCursor_StructDecl("AionSample")` and `CXCursor_FunctionDecl("lz4_dec_safe")`.
  - **`0xFE` `BLAKE3-256` + `cbor2` canonical receipt:** Deterministic 64-hex digest (`6a2adb718edc8472...`) binding `receipt_tag`, `receipt_hash`, and `tier_ceil`; distinct digests confirmed on `receipt_tag`, `tier_ceil`, and `receipt_hash` mutations; `max_ulp > 0` under `0xB2` or `tier_ceil == 2` rejected with `FP_REASSOC_UNPROVED`.
  - **Contract 9 Diagnostics:** **`11/11`** codes valid sorted compact JSON, **`max = 207 UTF-8 B <= 250 B`**, all `suggested_ast_repair_op <= 16 UTF-8 B` (worked `ASSIM_DIFF_MISMATCH` = `187 B`).
- **Remaining v0.3 Exit Gates (Macro-Phase B) & Required Cross-Doc Syncs on `/approve`:** (1) Implement `aion import-header` worker, `.import.toml` parser, and `.import.proposals.aib` staging in `crates/aion-codegen-cpu`; (2) sync read-only `ingest_cpp_header` into `RFC-005` §3.1's tool catalog (`crates/aion-mcp`); (3) sync `libclang` adapter row into `SPEC-PROJECTION-DIAG-MAP`; (4) execute `lz4`/`zstd`-class `>= 1,000,000`-run differential assimilation harness; (5) run native Windows/macOS cross-DLL/CRT/SEH/Authenticode gates in `INFRA-002` (`#42`) and detached signing policy in `SPEC-ABI-SIGN-TRUST` (`#43`).

### 7.3 Open Questions & Spawned Child Cards
- **Open for `kuncarous` `/approve`:** (1) Confirm `0xFE` reservation for `assimilate_receipt_hash` (`0xFF` reserved); (2) confirm Epoch-2 deferral of opt-in callbacks to `SPEC-CPP-SHIM-GEN` (hard-rejected in `lang_epoch = 1` per `SPEC-001` §4); (3) confirm whether `aion import-header` should allow C23 `typeof`/`_BitInt` in `v0.3` or defer to Epoch 2; (4) confirm adding `ingest_cpp_header` as tool #12 in `RFC-005` §3.1.
- **Spawned Child Card (`spawn_child_cards`):** **`SPEC-CPP-SHIM-GEN`** — Detailed C++23→C ABI adapter codegen rules (STL/template monomorphization, `std::expected`/`std::span`/RAII 5-out-param + 4-arg `AionDropFn` wrapper templates, `libclang` full `LP64`/`LLP64`/`ILP32` type-map table, Epoch-2 opt-in callback trampolines w/ `epoch_state` re-entrancy & reverse `MXCSR`/`FPCR`/`VZEROUPPER` isolation, and allowed clang attribute/macro catalog). *(Native Windows/macOS CI and detached PKI signing are already covered by `spec:green` specs `#42 INFRA-002` and `#43 SPEC-ABI-SIGN-TRUST`.)*
