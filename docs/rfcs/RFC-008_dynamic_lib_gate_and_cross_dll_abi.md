# RFC-008: Gate-Level Dynamic Library Discovery, Cross-DLL `AionAbiV1` Wire Contract & Windows/POSIX Multi-Version/CRT Isolation

**Status:** Phase-A Normative RFC (`pipeline:rfc`, `semver:major`, `milestone:v0.3`, Round 2) — requires explicit human `/approve` from `kuncarous` after critic convergence.
**Target Crates:** `crates/aion-runtime`, `crates/aion-ir`, `crates/aion-codegen-cpu`, `crates/aion-codegen-accel`, `crates/aion-verify`, `crates/aion-mcp`.
**Contracts:** Primary owner of **Contract 11**; enforces Contracts 1–10. **Upstream:** `RFC-001`, `RFC-002` (§6/§7.3), `RFC-003` (§3.4/§4.2–4.3), `RFC-004` (§3.2/§5), `RFC-005` (§3.2), `RFC-010` (§2.2), `RFC-011` (`C1t_cc`/`B2-obj`/`.aib`/`ByteLit`), `RFC-014` (§3.3/§6.3/§7.5), `SPEC-001` §4/§10–11, `SPEC-002` §5–§6, `SPEC-STENCIL-FMT` §4, `SPEC-PROJECTION-DIAG-MAP`, `INFRA-001` §4/§8. **Siblings:** `RFC-006` (`T15`), `RFC-007` (`T16`), `RFC-009` (`T20`).

> **Executive Decision:** `RFC-008` defines the canonical wire, loader, isolation, and lifetime contract for every `.dll`/`.so`/`.dylib` crossing AION boundaries: (1) **`<=2ms` boot-gate discovery** over `.aim` `extern_libs[]` with ordered tier fallback, DoS caps, and TOCTOU-safe digest/Authenticode verification; (2) **exact `#[repr(C)]` `AionAbiV1` (`0x0001_0000`) structs**, collision-free paired `0xFC` `abi_fingerprint_blake3`, and cross-epoch `prev_contract_hash` handshake; (3) **anti-hijack OS loading** (`RTLD_LOCAL|RTLD_NOW`, `dlmopen(LM_ID_NEWLM)`, musl caveat, `LOAD_LIBRARY_SEARCH_*`) into `PROT_READ`/`PAGE_READONLY` `ExternVTable`s; (4) **cross-CRT buffer safety** with non-elidable callee-output guards + slot-global **Epoch Quiescent Counter** (acquired strictly *before* `slot_ptr` load, decremented post-return); and (5) **Tier-2 opaque-FFI UB bans (`EXIT_UNPROVED_ASSUME=41`)**, `noexcept`/Win64-SEH, `MXCSR`/`FPCR`, `VZEROUPPER`, strict IEEE-754 GPU flags, and `SPEC-PROJECTION-DIAG-MAP` Contract 9 diagnostics (`<=250` UTF-8 B).

---

## 1. Scope, Non-Goals, `RFC-011` Codec Parity & Projection Determinism

- **In Scope:** `.aim` `extern_libs[]` discovery/fallback, `sha256`/Authenticode/Mach-O signing policy (`RFC-001` §9), `AionAbiV1` layouts & handshake, `ExternVTable` sealing, POSIX/musl/macOS/Windows isolation, CRT heap isolation, slot-global quiescent teardown, boundary trampolines, Tier-2 opaque-FFI guards, lookahead `AoS` planning, `0xFC` hashing, projection determinism, Contract 9 JSON diagnostics (`<=250` UTF-8 B), and `ABI-01..ABI-08`.
- **Non-Goals:** `libclang` header assimilation (`RFC-006`/`T15`); residency/Roofline routing (`RFC-007`/`T16`); Copy-and-Patch relocation wire layout (`SPEC-STENCIL-FMT`); CCD work-stealing (`RFC-009`/`T20`); detached PKI/CRL/OCSP authority protocols (`SPEC-ABI-SIGN-TRUST`).
- **`RFC-011` Codec, Token Target & `B2-obj` Fast Path:** `.aion` uses `C1t_cc` (2-space indent, zero tabs/CRLF, universal `::`, explicit `return`, trailing `,\n` on multiline `struct`/`storage`/`enum`/`match`/`@policy`(>=2 keys)/`@route`, **forbidden** in parameter lists/call args/`@ext` per `RFC-011` §1.1 `TRAILING_COMMA_MISMATCH`). Atomic `.ain`/`.aion` nodes target **`150–400` BPE tokens** (hard ceiling `<=2048` tok, `SPEC-001` §11). MCP uses `B2-obj` Draft 2020-12 `json_schema` (unconstrained `type: string`, `additionalProperties: false`, zero `prefixItems`, **`slices=None`** for `p99 <= 100 µs/tok` fast path — `slices=[]` regresses p95 to `529.6 µs/tok`, `RFC-011` §2.2 / `RFC-005` §3.2) + post-parse `aion-ir` validation; internal IPC uses `B2`; caches use `Tuple-CBOR` (`.aib`, `<=64 MiB`, depth `<=64`, zero indefinite lengths/dup keys); `ByteLit <= min(4096 B, node<=2048 tok)`.
- **`B2-obj` Compact-Key Mapping (`research/03` `T27` §5.3 / `RFC-011` §2.3 / `RFC-010` §2.2 Sync):** `ExternCppNode` uses `k:"Ext"` (`i`:`id`, `ab`:`abi`, `li`:`lib_id`, `sv`:`semver`, `sy`:`symbol`, `tr`:`trampoline`, `df`:`drop_fn?`, `rt`:`rtld`, `mx`:`mxcsr_guard`, `vz`:`vzeroupper`, `in`:`inputs`, `out`:`outputs`, `e`:`effects`, `f`:`fp`, `po`:`policy`, `cx`:`contract_ext?`, `bx`:`body_ext?`, `px`:`policy_ext?`, `x`:`ext?`); `.aim` `extern_libs[]` retains canonical sorted JSON keys under `additionalProperties: false` (`abi_fingerprint_blake3`, `authenticode_required`, `fallback_local_now`, `fallback_target`, `lib_id`, `load_isolation`, `path_hint`, `required_symbols`, `rtld_flags`, `semver`, `sha256`, `tier`). *(Sibling check: `RFC-006`/`T15`, `RFC-007`/`T16`, and `RFC-009`/`T20` are all present in `docs/rfcs/`.)*
- **Projection Determinism & Canonical Ordering (`RFC-004` §1/§3.2/§5):** **`format(parse(x)) == x`** holds across `.aion` (`C1t_cc`), `.aim`, `B2`/`B2-obj`, and `.aib` (`Tuple-CBOR`). Canonical sorts: `extern_libs[]` by `(lib_id, tier, normalized_semver)`; `required_symbols[]` unique UTF-8 bytes; `rtld_flags[]` sorted closed tuple (§4.1); `AionCapsuleDescriptor.entries[]` unique UTF-8 `name` (§3.2); `0xFC` `entries` paired by UTF-8 `sym` (§3.4). Views **`--lang=cpp23|rust`**, **`--simd=*`**, and **`--gpu=*`** deterministically emit `AionAbiV1` structs, `AionDropFn`, caller-trampoline Epoch Quiescent decrement post-return, `MXCSR`/`FPCR`/`VZEROUPPER` isolation, and **`RFC-004` §3.2's TU split** (`-fno-exceptions -fno-rtti` capsule TUs vs `-fexceptions -fno-rtti` POSIX / `/EHa` or C `__try`/`__except` Win64 SEH trampoline stub TUs).

```aion
@epoch(1)
@intent("Invoke versioned C vendor DSP kernel over isolated AionAbiV1")
@provenance(architect,1,aion.init)
@effects(ffi.external,mem.arg_mut)
@policy(
  arena="epoch-arena",
  pad_bytes=64,
)
@fp(strict)
extern "AionAbiV1" lib("acme.dsp_fir",">=2.1.0 <3.0.0") sym("acme_fir_f32_v2")
  trampoline(noexcept_catch_status) drop(ctx,"acme_fir_drop_v2") rtld(local_now)
  mxcsr_guard(true) vzeroupper(true)
  fn dsp.vendor_fir_v2(ctx:OpaqueCtx,coeffs:Slice<f32>,out_buf:SliceMut<f32>)->out:i32;
```
*(Canonical `C1t_cc` matching `RFC-010` §2.2 row 6 — zero parameter trailing comma per `RFC-011` §1.1. `drop_fn`/`rtld` hash in `0xA3`; `abi`/`lib_id`/`semver`/`symbol`/`trampoline`/`mxcsr_guard`/`vzeroupper`/sig hash in `0xA1`; `policy` in `0xA4`.)*

---

## 2. Boot-Gate Discovery, `.aim` `extern_libs[]` & Integrity Policy

### 2.1 `.aim` Manifest Discovery, DoS Caps & Ordered Tier Fallback (`<= 2ms` Gate)
At startup (Contract 7 `<=2ms` boot gate, hardware-signature cached), `aion-runtime` scans `AionManifest.extern_libs[]` (`SPEC-001` §10, **`<= 256` entries**, sorted strictly by `(lib_id, tier, normalized_semver)`):

| Field | Domain (`SPEC-001` §1/§10) | Req | Discovery / Validation Rule |
| :--- | :--- | :---: | :--- |
| `lib_id` | `Ident` (`<=128 B`) | Yes | Logical library group key for tier fallback |
| `semver` | `SemVer` (normalized) | Yes | `^1.2.3`→`>=1.2.3 <2.0.0`; `~1.2.3`→`>=1.2.3 <1.3.0`; strip `+build` |
| `tier` | `jint` (`0..255`) | Yes | Ascending priority (`0` highest, e.g., GPU → AVX-512 → AVX2 → scalar) |
| `path_hint` | `SafeRelPath` (`<=256 B`) | Yes | Relative to manifest dir handle; no `.`/`..`, leading `/`, `\`, NUL, or `PATH` |
| `required_symbols` | `CSymbol[]` (`<=4096`) | Yes | Sorted unique; resolved per-handle via `dlsym`/`GetProcAddress` |
| `abi_fingerprint_blake3` | `HexBytes32` | Yes | Disjoint paired `0xFC` digest binding wire signature & ABI contract (§3.4) |
| `rtld_flags` | `RtldFlag[]` | Yes | Exact closed sorted tuple matching `load_isolation` (§4.1); empty/mixed-OS rejected |
| `load_isolation` | `LoadIsolation` | Yes | `"local_now" \| "dlmopen_ns" \| "win_restricted_search" \| "win_restricted_search_user_dirs"` |
| `sha256` | `HexBytes32` | Cond | Mandatory in release/signed policy; optional in dev builds |
| `authenticode_required` | `jbool` | No | Default `false`; mandatory `true` under HVCI/WDAC signed-only profiles |
| `fallback_local_now` | `jbool` | No | Default `false`; opt-in `dlmopen` exhaustion fallback to `RTLD_LOCAL\|RTLD_NOW` (`0xA3` loader opt; excluded from `0xFC`). *Cross-doc sync: add to `SPEC-001` §10, `RFC-010` §2.2, `RFC-011` `B2-obj` schema.* |
| `fallback_target` | `VariantTarget` | No | Portable AION fallback if all tiers of `lib_id` fail gate |

**Tier Selection:** Group by `lib_id`; walk ascending `tier` (`0..255`): (1) open via `SafeRelPath` + verify size/uid/integrity (§2.2); (2) load under `load_isolation` (§4.1); (3) resolve all `required_symbols` per-handle; (4) for AION capsules, run `aion_capsule_handshake_v1` (§3.2). First passing tier binds into an immutable `ExternVTable`. If all tiers fail and `fallback_target` is unset, boot fails closed (`EXT_LIB_LOAD_FAILED`).

### 2.2 TOCTOU-Safe `sha256`, Size/UID Caps, Authenticode & Hardened Runtime
**Hard Size Cap:** **`AION_MAX_EXT_LIB_BYTES = 64 MiB`** (`67,108,864 B`, matching `.aib`/`sizeof` caps). Reject oversized binaries *before* copying/allocating into tmpfs-backed `memfd` (prevents RAM-exhaustion DoS).
- **POSIX (`Linux`/`BSD`):** Open `path_hint` relative to verified manifest dir fd with `openat2(O_NOFOLLOW, RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)` (macOS: per-component `openat` + `O_NOFOLLOW`). Assert `fstat`: `S_ISREG(st_mode) && st_nlink == 1 && (st_mode & 0o022) == 0 && (st_uid == geteuid() || st_uid == 0)` (`RFC-014` §7.5 `SafeRelPath` uid match) **and** `0 < st_size <= 64 MiB`. Stream-hash `SHA-256` over the **open fd** (never pathname!). Copy verified bytes (`<= 64 MiB`) into a sealed `memfd_create(MFD_CLOEXEC|MFD_ALLOW_SEALING)` (`F_ADD_SEALS: F_SEAL_WRITE|F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_SEAL`, loaded via `/proc/self/fd/<fd>` when exec allowed) or re-verify `(st_dev, st_ino, st_size, st_mtime_ns)` post-`dlopen` and fail closed on mismatch.
- **macOS (Hardened Runtime):** Same fd/uid/size/`SHA-256` checks plus offline `SecStaticCodeCheckValidity` against designated requirement (zero network fetch during `<=2ms` boot).
- **Windows (Win64/ARM64):** Open with `CreateFileW` + `FILE_FLAG_OPEN_REPARSE_POINT`; verify `GetFileInformationByHandle` (`nNumberOfLinks == 1`, non-reparse) and `GetFileSizeEx <= 64 MiB`; hash `SHA-256` over handle. If `authenticode_required == true`, call `WinVerifyTrust` (`WINTRUST_ACTION_GENERIC_VERIFY_V2`, `WTD_REVOKE_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL`) with signer-pin match; pass canonical `GetFinalPathNameByHandleW` to `LoadLibraryExW`. Revocation/CRL/OCSP rotation lives in `SPEC-ABI-SIGN-TRUST`.

---

## 3. Strict `#[repr(C)]` `AionAbiV1` Wire Contract (`0x0001_0000`)

### 3.1 Binary Wire Structs (Zero Implicit Padding, Little-Endian)
All structs compile identically on LP64 and LLP64 with `offsetof` and `_Static_assert` checks:

| Struct | `sizeof`/`alignof` | Exact Field Layout (`offset: size type name`) | Key Invariants |
| :--- | :---: | :--- | :--- |
| `AionHostCaps` | `32` / `8` | `0:4 u32 abi_version`; `4:4 u32 lang_epoch`; `8:4 u32 numa_nodes`; `12:4 u32 flags`; `16:8 u64 isa_mask`; `24:8 u64 cuda_mem_cap_mb` | `abi_version == 0x0001_0000`; `flags`: `b0=HAS_HUGEPAGES`, `b1=HAS_HWLOC`, `b2=HAS_CUDA`, `b3=HAS_VULKAN`, `b4=HAS_RECORD_TAPE`, **`(flags & ~0x1Fu) == 0`**; test `cuda_mem_cap_mb <= 1536` |
| `AionCapsuleEntry` | `32` / `8` | `0:8 const char* name`; `8:8 u64 symbol_hash_blake3_lo64`; `16:8 void* fn_ptr`; `24:4 u32 flags`; `28:4 u32 reserved` | `flags`: `b0=IS_MIGRATE`, `b1=IS_SIMD_INTERNAL`, **`(flags & ~0x3u) == 0`**; `reserved == 0`; `fn_ptr != NULL` |
| `AionCapsuleDescriptor` | `64` / `8` | `0:4 u32 abi_version`; `4:4 u32 lang_epoch`; `8:32 u8 contract_hash[32]`; `40:8 u64 required_isa_mask`; `48:8 u64 entry_count`; `56:8 const AionCapsuleEntry* entries` | `entry_count <= 4096`; `entries != NULL` iff `entry_count > 0`; `entries[]` sorted unique by UTF-8 `name` |
| `AionVTableHeader` | `64` / `8` | `0:8 u8 magic[8]`; `8:4 u32 abi_version`; `12:4 u32 entry_count`; `16:32 u8 abi_fingerprint[32]`; `48:8 u64 lib_id_hash_lo64`; `56:4 u32 flags`; `60:4 u32 reserved` | `magic == "AIONVT1\0"`; **`entry_count <= 4096`**; `flags`: `b0=SEALED_RO`, `b1=IS_DLMOPEN`, `b2=NODELETE`, `b3..31=0`; `reserved == 0` |

**Closed `AionStatus` (`i32`, `SPEC-001` §10):** `0=OK`, `1=ERR_BAD_ABI`, `2=ERR_INVALID_ARG`, `3=ERR_OOB`, `4=ERR_TRAPPED_EXC`, `5=ERR_OOM`, `6=ERR_MISSING_SYM`, `7=ERR_EPOCH_MISMATCH`.
```c
typedef void (*AionDropFn)(void* ctx, void* ptr, uint64_t size, uint64_t align);
typedef AionStatus (*AionHandshakeFn)(const AionHostCaps* host, AionCapsuleDescriptor* out_desc);
typedef void (*AionTeardownFn)(void); /* Optional; executes strictly inside owning DLL post-drain */
```

### 3.2 Handshake Protocol (`aion_capsule_handshake_v1`, Aligned w/ `SPEC-002` §5)
Resolved **per-handle** via `dlsym`/`GetProcAddress` (never `RTLD_DEFAULT`; likewise `aion_stencil_dir_v1` per `SPEC-STENCIL-FMT` §4). Gate rejects unless **ALL** pass:
1. `host != NULL && out_desc != NULL`, `out_desc->abi_version == 0x0001_0000`, `(host->flags & ~0x1Fu) == 0` (else `ERR_BAD_ABI = 1`).
2. **Epoch & `min_reader_epoch` (`SPEC-002` §5):** Require `1 <= manifest.lang_epoch <= host->lang_epoch`, `1 <= entry.lang_epoch <= manifest.lang_epoch`, `entry.lang_epoch <= entry.min_reader_epoch <= host->lang_epoch`, and `out_desc->lang_epoch == entry.lang_epoch`. If `entry.lang_epoch < manifest.lang_epoch`: reject `epoch_skew_policy == "strict_same_epoch"` and **require** both `entry.prev_contract_hash` and a verifiable `0xB3` `upgrade_chain_hash` (hop count `== manifest.lang_epoch - entry.lang_epoch`). Any violation returns `ERR_EPOCH_MISMATCH = 7`.
3. **Cross-Epoch `contract_hash` Check (`SPEC-002` §5.7):** Define `expected_0xA1 = (entry.lang_epoch < manifest.lang_epoch) ? entry.prev_contract_hash : entry.contract_hash` (an Epoch-1 capsule reports its own Epoch-1 digest!). Assert `ct_eq_32(out_desc->contract_hash, expected_0xA1)` (else `ERR_BAD_ABI = 1`).
4. `(out_desc->required_isa_mask & host->isa_mask) == out_desc->required_isa_mask` (else fall back to lower tier).
5. `entry_count <= 4096`, `entries != NULL` iff `entry_count > 0`, and for every entry: `reserved == 0`, `(entry.flags & ~0x3u) == 0`, `entry.fn_ptr != NULL`, `entry.name != NULL`, **`n = strnlen(entry.name, 256)` with `1 <= n <= 255`** (valid UTF-8 `CSymbol`, NUL-terminated before hashing to prevent OOB reads), strictly ascending UTF-8 `name` order (no duplicates), and `symbol_hash_blake3_lo64 == u64_le(BLAKE3-256(entry.name[0..n])[0..8])` (else `ERR_MISSING_SYM = 6` / `ERR_INVALID_ARG = 2`).

### 3.3 `AbiType` Lowering Rules & Calling Conventions
- **Legal Raw `AbiType` (`SPEC-001` §4):** Fixed scalars (`u8..u64`, `i8..i64`, `f16`, `bf16`, `f32`, `f64`, `bool`), `unit` (return only), `OpaqueCtx` (`drop_fn.ctx_param` only), `Handle<T>` (`8 B`, align `8`), POD `Struct` (recursive `AbiType`, explicit `align`), payload-less `Enum` (`#[repr(C)] tag_type`), `Array<AbiType, N>`, `Slice<AbiType>` → `(const T* ptr, uint64_t len)`, `SliceMut<AbiType>` → `(T* ptr, uint64_t cap, uint64_t* out_len)`.
- **Lowered Composite Signatures (Never Raw):** `Result<T, E>` → `AionStatus fn(..., T* out_ret[, E* out_err])` (`out_err` omitted when `E` maps losslessly to `AionStatus 0..7`). `Option<T>` → `AionStatus fn(..., uint8_t* has_val, T* out_ret)`. `MigrateDecl` lowers to caller-owned `aion_migrate_*(const Src*, u64, Dst*, u64 out_cap, u64* out_len, i32* out_err)` or callee-alloc `aion_migrate_*_alloc(..., Dst** out_ptr, u64* out_size, u64* out_align, u64* out_len, AionDropFn*, void**, i32*)` (`RFC-014` §5.2).
- **Strictly Forbidden (`ABI_FORBIDDEN_TYPE`):** C++ STL (`std::string`, `std::vector`, `std::span`, `std::unique_ptr`), Rust `repr(Rust)`/`String`/`Vec`/`&str`/`Box`, RTTI (`typeid`, `dynamic_cast`), C++/SEH exceptions, payload-carrying `Enum`, raw `Result`/`Option`/`Batch`/`DiskSpan`/`Vec`/`ResidencyTag`, and raw `void*` outside `OpaqueCtx`.
- **Calling Conventions (Contract 7):** Internal AION-to-AION SIMD capsules preserve `__vectorcall` (Win64) / `sysv_abi` (Unix) with **zero `VZEROUPPER`**; `aion_capsule_handshake_v1`, `aion_capsule_teardown_v1`, `AionDropFn`, and every `ExternCppNode`/`ExternVTable` boundary use strict `extern "C"`.

### 3.4 Disjoint `0xFC` Domain Tag & Paired `abi_fingerprint_blake3`
Disjoint from `0xA1..0xA4` (`SPEC-001`), `0xB1..0xB5` (`SPEC-002`), `0xC0..0xC4` (`SPEC-STENCIL-FMT`), `0xD0..0xD3` (`RFC-004`/`SPEC-DIFF-LIFT`), `0xE0..0xE3` (`SPEC-HYBRID-REPLAY-TAPE`), `0xF0..0xF2` (`SPEC-FLIGHT-RECORDER`), `0xF4..0xF6` (`RFC-005`), and reserved `0xF8..0xFB` (`SPEC-EFFECT-CAP-TAPE`), Contract 11 defines:
- **`0xFC` (`abi_fingerprint_blake3`):**
  `BLAKE3-256(0xFC || cbor_canonical({"abi_version":0x00010000,"entries":[[sym,sig_hash],...],"lib_id":id,"semver":norm_semver}))`
  where `entries` **pairs** each exported symbol directly with its signature digest and is sorted **strictly by UTF-8 `sym`** (eliminating independent-array permutation collisions where swapping two symbols' signatures would yield the same digest!).
- **`sig_hash` Definition:** For AION capsule symbols, `sig_hash` is the symbol's `0xA1` `contract_hash`. For C/`ExternCppNode` symbols, `sig_hash = c_sig_hash = BLAKE3-256(0xFC || cbor_canonical({"calling_conv":cc,"mxcsr_guard":mg,"params":lowered_abi_params,"ret":lowered_abi_ret,"trampoline":tr,"vzeroupper":vz}))` — covering exact parameter/return C lowering, calling convention (`"c"`), `trampoline_mode`, `mxcsr_guard`, and `vzeroupper`.

---

## 4. OS Isolation, Multi-Version Coexistence & `ExternVTable`

### 4.1 Platform Loader Matrix & `dlmopen` / `musl` / Windows Rules
| Platform | `load_isolation` == `rtld_flags` | Exact OS Call & Search Semantics | Multi-Version Caveat / Fallback Policy |
| :--- | :--- | :--- | :--- |
| **Linux (glibc)** | `"local_now"` == `["RTLD_LOCAL","RTLD_NOW"]` | `dlopen(verified_path, RTLD_LOCAL \| RTLD_NOW)` | Eager reloc binding; isolates global symbol table |
| **Linux (glibc)** | `"dlmopen_ns"` == `["DLMOPEN_NEWLM","RTLD_LOCAL","RTLD_NOW"]` | `dlmopen(LM_ID_NEWLM, verified_path, RTLD_LOCAL \| RTLD_NOW)` (`LM_ID_NEWLM = -1` 1st arg — **never** OR'd into mode bits!) | Fixed `DL_NNS` (`~16`), static TLS (`DTV`) exhaustion, duplicate `libpthread`/`libstdc++` init. Exhaustion fails closed (`DLMOPEN_NS_EXHAUSTED`) unless `fallback_local_now: true` (§2.1) warns + falls back to `RTLD_LOCAL\|RTLD_NOW` |
| **Linux (musl)** | `"local_now"` only | `dlopen(verified_path, RTLD_LOCAL \| RTLD_NOW)` | **No `dlmopen`; shared scope.** Same-symbol multi-version libs on musl MUST use versioned prefixes, ELF symbol versioning, or worker processes |
| **macOS / BSD** | `"local_now"` only | `dlopen(verified_path, RTLD_LOCAL \| RTLD_NOW)` + `SecStaticCodeCheckValidity` (macOS) | No `dlmopen`; `@rpath`-free canonical path; `16 KiB` Apple Silicon page alignment |
| **Windows (default)** | `"win_restricted_search"` == `["WIN_SEARCH_DLL_LOAD_DIR","WIN_SEARCH_SYSTEM32"]` | `LoadLibraryExW(final_path, NULL, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR \| LOAD_LIBRARY_SEARCH_SYSTEM32)` | Blocks `PATH`/CWD search (note: `\KnownDlls\` is an OS-protected precedence list that still overrides listed system DLLs, not a hijack blocked by these flags). Requires fully-qualified path |
| **Windows (dep dirs)** | `"win_restricted_search_user_dirs"` == `["WIN_SEARCH_DLL_LOAD_DIR","WIN_SEARCH_SYSTEM32","WIN_SEARCH_USER_DIRS"]` | Same + `LOAD_LIBRARY_SEARCH_USER_DIRS` with scoped `AddDllDirectory`/`RemoveDllDirectory` cookies | **Mandatory** when sibling dep dirs are added (`AddDllDirectory` is silently ignored without `LOAD_LIBRARY_SEARCH_USER_DIRS`); never mutate process `PATH`. *Sync `SPEC-001` §10 / `RFC-010` §2.2.* |

*(Mixed-OS flag sets, empty `rtld_flags: []`, or unpaired flags hard-fail pre-load per `SPEC-001` §10.)*

### 4.2 Page-Aligned Immutable `ExternVTable`
- **Key:** `(lib_id, normalized_semver_range, abi_fingerprint_blake3)`.
- **Construction & Sealing:** Allocate OS-page-aligned `RW` (no `EXEC`) memory (`4K`/`16K`/`64K`), write `AionVTableHeader` (`magic="AIONVT1\0"`, `entry_count <= 4096`), bind every `required_symbols` pointer **once** via per-handle `dlsym`/`GetProcAddress` (reject `NULL` → `ERR_MISSING_SYM = 6`). Seal via `mprotect(vt, len, PROT_READ)` / `VirtualProtect(vt, len, PAGE_READONLY, &old)`, verify return value, then publish via `atomic_store_explicit(&slot_ptr, vt, memory_order_release)` on the slot's **RW atomic indirection pointer** (never mutate sealed `PROT_READ` pages). Two builds of the same vendor library (`v1.2.0` and `v2.1.0` exporting `acme_fir`) reside in disjoint `ExternVTable`s with zero symbol collisions and independent CRT/drop bindings.

---

## 5. Cross-CRT Safety, Untrusted Output Guards & Quiescent Drain

### 5.1 Windows CRT & POSIX Allocator Matrix
| Scenario | Risk | Mandatory `AionAbiV1` Rule |
| :--- | :--- | :--- |
| Win64 `/MT` vs `/MD`, `Debug` vs `Release` | Separate `ucrtbase`/private heaps; cross-free corrupts heap / traps `_CrtIsValidHeapPointer` | Never free across DLL boundaries; use caller-owned buffer or allocating-DLL `AionDropFn` |
| POSIX `glibc` vs `musl` / `mimalloc`/`jemalloc` | Mismatched `malloc` metadata; silent corruption / UAF | Same dual protocol; `AionDropFn` runs strictly inside allocating `.so` |
| Static `libstdc++` / duplicate `dlmopen` globals | Distinct heap/typeinfo/mutex singletons per namespace | Zero C++ STL, RTTI, or global mutexes across `AionAbiV1` |

### 5.2 Two Permitted Buffer Protocols & Non-Elidable Output Guards (`RFC-002` §6)
1. **Caller-Owned (Default):** `(ptr, cap, out_len)` from caller's `:epoch-arena` or `:ring-dma` (shadow-`rustc` `&'a mut [T]`). Callee writes `<= cap`, sets `*out_len`, never retains `ptr`, never invokes `AionDropFn`. **Non-elidable trampoline guard:** check `out_len != NULL` and **`if (*out_len > cap) return ERR_OOB;`** before trusting written count. **Error rollback:** `:epoch-arena` rolls back **only** to a saved checkpoint watermark with **zero interleaved escaped allocations**; `:ring-dma` has **no bump cursor** — on error, transition slot state (`CpuWrite -> Free` per `SPEC-RING-DMA-ABI`, never unsubmitted overwrite).
2. **Callee-Owned (Explicit Drop):** Returns `(ptr, size, align, AionDropFn, ctx)`. **Non-elidable trampoline guards** validate untrusted callee outputs before constructing `ForeignOwned<'lib, T>`: `ptr != NULL`, `drop_fn != NULL`, **`align != 0 && (align & (align - 1)) == 0`**, checked `u64` bounds (`size <= AION_MAX_EXT_LIB_BYTES` and `(uintptr_t)ptr <= UINTPTR_MAX - size` and `((uintptr_t)ptr & (align - 1)) == 0`), failing closed with `ERR_INVALID_ARG`/`ERR_OOB` on violation. Shadow-`rustc` wraps valid returns as `#[must_use] ForeignOwned<'lib, T>` (`Send(T:Send)`, `!Sync`, `!Copy`; linear exit check bans `let _ =`, `drop()`, `forget()`, and early `return`/`?`). Free **solely** via `(*drop_fn)(ctx, ptr, size, align)` inside the allocating DLL (`FFI_CROSS_CRT_FREE` on mismatch).

### 5.3 Slot-Global Epoch Quiescent Counter & Safe Unload Ordering (`RFC-014` §6.3)
Each immortal `ExternSlot` owns **`_Atomic(const ExternVTable*) slot_ptr`**, **`_Atomic(uint64_t) epoch_state = (draining:1 << 63) | active_epochs:63`**, **`_Atomic(uint64_t) pending_foreign_drops`**, and a loader mutex (if a per-vtable counter is ever used instead of slot-global, `v_old->draining` stays permanently `1` with RCU/hazard reclamation of `v_old`'s control block). Bounded drain timeout: **`AION_DRAIN_TIMEOUT_MS = 5000`**.
1. **Caller-Trampoline Bracket (Mandatory Ordering):**
   - **Step A (Admit FIRST):** Loop `s = atomic_load_explicit(&epoch_state, acquire)`: if `s >> 63 != 0`, wait/fail closed (never spin if caller **already** holds an outer `active_epochs` count on this slot — **re-entrant deadlock banned**). Else `atomic_compare_exchange_weak_explicit(&epoch_state, &s, s + 1, memory_order_acq_rel, memory_order_acquire)`.
   - **Step B (Load `slot_ptr` STRICTLY AFTER Admit):** `const ExternVTable* vt = atomic_load_explicit(&slot_ptr, memory_order_acquire);`. **Never** cache `&ExternVTable` across brackets.
   - **Step C (`pending_foreign_drops` Handoff):** For callee-owned returns, increment `atomic_fetch_add_explicit(&pending_foreign_drops, 1, memory_order_acq_rel)` strictly **inside** the active bracket *before* Step D; decrement `atomic_fetch_sub_explicit(&pending_foreign_drops, 1, memory_order_release)` strictly **after** `(*drop_fn)(ctx, ptr, size, align)` returns.
   - **Step D (Post-Return Release):** Strictly **AFTER the callee returns** (never inside the callee's `__exit:`), execute `atomic_fetch_sub_explicit(&epoch_state, 1, memory_order_release)`.
2. **Exclusive Drain Barrier:** Acquire the slot's loader mutex (or exclusive `CAS(draining: 0 -> 1, acq_rel)` — bare `fetch_or` is **not** exclusive!). Spin/wait up to `AION_DRAIN_TIMEOUT_MS` until `(atomic_load(&epoch_state, acquire) & ~(1ULL << 63)) == 0`, `atomic_load(&pending_foreign_drops, acquire) == 0`, `pending_workers == 0`, and `cuda_ops_in_flight == 0` (all GPU events non-`cudaErrorNotReady`). On timeout: `atomic_fetch_and_explicit(&epoch_state, ~(1ULL << 63), memory_order_release)`, release mutex, retain `v_old`, emit `DLL_QUIESCENT_TIMEOUT`.
3. **Swap, Release Ordering & Teardown:** Publish `atomic_store_explicit(&slot_ptr, v_new_or_tombstone, memory_order_release)` while `draining == 1`, then clear `draining` via **`atomic_fetch_and_explicit(&epoch_state, ~(1ULL << 63), memory_order_release)`** — paired with Step A's `acq_rel` + Step B's `acquire`, any caller admitted *after* `draining` clears is guaranteed to observe `v_new`/tombstone, never `v_old`. If `draining = 0` is cleared before teardown, `v_old->aion_capsule_teardown_v1()` MUST touch **strictly `v_old`-private state** (otherwise hold `draining = 1` until teardown + unmap complete). Only **after** `aion_capsule_teardown_v1()` returns may the host call `dlclose`/`FreeLibrary` (skipped when `NODELETE` is set).
4. **`DF_1_NODELETE` / `STB_GNU_UNIQUE`:** On glibc/musl, `STB_GNU_UNIQUE`, `thread_local` destructors, or `DF_1_NODELETE` prevent OS unmap on `dlclose`. Loader inspects `DT_FLAGS_1` and sets `AionVTableHeader.flags |= NODELETE`, running `aion_capsule_teardown_v1()` without assuming unmap.

---

## 6. Tier-2 Proof Gate, Boundary Hygiene, Lookahead `AoS` & FFI Quarantine

- **Opaque-FFI `tier_ceil` & Zero-`[[assume]]` Gate (Contract 6, `RFC-003` §3.4/§4.3):** Every **`ExternCppNode.tier_ceil == Tier-2`** (ESBMC cannot inspect closed foreign binaries), transitively forcing callers to `tier_ceil = min(self_tier, min c.tier_ceil)` (`PROOF_TRANSITIVE_TIER2`). Emitting `[[assume]]`, `__builtin_assume`, `__builtin_unreachable()`, or `__restrict` on Tier-2 / FFI boundaries fails the build with **`EXIT_UNPROVED_ASSUME = 41`**.
- **C++ Exceptions & Win64 SEH Trampolines (`RFC-004` §3.2 TU Split):** Capsule TUs compile strictly `-fno-exceptions -fno-rtti`. Every `ExternCppNode` runs in an isolated POD C wrapper stub TU: POSIX (`-fexceptions -fno-rtti`) wraps `extern "C" AionStatus aion_tramp_*(...) noexcept` catching `catch (...)` → `ERR_TRAPPED_EXC (4)`; Windows MSVC (`/EHsc` `catch(...)` misses `ACCESS_VIOLATION`, `INT_DIVIDE_BY_ZERO`, `STACK_OVERFLOW`) emits a separate C-only SEH frame **`__try { ... } __except(aion_seh_filter(GetExceptionCode())) { return ERR_TRAPPED_EXC; }`** (zero C++ dtors inside `__try`; call `_resetstkoflw()` on `EXCEPTION_STACK_OVERFLOW`).
- **x86 `MXCSR`, ARM64 `FPCR` & `VZEROUPPER` Hygiene:** Save/restore **`MXCSR`** (`FTZ=0, DAZ=0`, rounding mode) on x86-64 and **`FPCR`** (`FZ=0, FZ16=0`, `RMode`) on ARM64 (Apple Silicon/Win64/Linux ARM64), and emit `VZEROUPPER` (x86-64) **strictly** at `ExternCppNode`/`ExternVTable` and GPU/NPU driver transitions (`mxcsr_guard`/`vzeroupper` pinned in `0xA1`). **Abnormal-exit restoration:** Saved `MXCSR`/`FPCR` MUST be restored on **every** exit path — normal return, C++ `catch(...)`, and Win64 SEH `__except` before returning `ERR_TRAPPED_EXC`. **`mxcsr_guard(false)` soundness:** Legal for callers under `:fp :strict` **only** if the callee is contracted/verified not to mutate FP control state; otherwise `aion-ir` rejects `:fp :strict` calls or forces `mxcsr_guard(true)`. Zero `VZEROUPPER`/FP-state churn inside AION-to-AION capsules.
- **Lookahead Arena `AoS` Planning (`RFC-002` §2.1 `FfiEscape`):** Allocate `AoS` directly in caller `:epoch-arena` for buffers crossing `ExternCppNode`, or fuse `AoSoA`→`AoS` swizzles into the producer epilogue.
- **FFI Quarantine & `TSan` (Contracts 10 & 11):** `:effects [ffi.external]` nodes run under `INFRA-001` §4 `ffi_quarantine` (`ASan` + `UBSan` + `CANARY_GUARD` `bit1` + `POISON` `bit2` with `4 KiB` `PROT_NONE` slab-edge guards, clearing `HUGEPAGES_2M`). Omit `RLIMIT_AS` (`ASan` maps ~16–20 TiB virtual shadow); bound RAM via cgroup `memory.max` + RSS watchdog (`2 GiB`) + `ASAN_OPTIONS=detect_leaks=1:halt_on_error=1:quarantine_size_mb=64:hard_rss_limit_mb=2048`. Concurrent `ExternVTable` publish, `epoch_state` drain, and `AionDropFn` require **`TSan`** (`0` races).
- **Zero `RWX` & Redaction:** Never map `RWX` pages. Raw `dlerror()`, `GetLastError()`, `WinVerifyTrust` HRESULTs, and host paths never appear in logs or MCP outputs.

---

## 7. Hash Partitions, Role ACLs & Contract 9 Diagnostics (`<= 250` UTF-8 B)

- **Hash Partitions & Role ACLs:** `0xA1`: `ExternCppNode.{abi, lib_id, semver, symbol, inputs, outputs, trampoline, mxcsr_guard, vzeroupper, contract_ext?}`, `.aim` ABI fields (`Architect` only). `0xA3`: `ExternCppNode.{drop_fn, rtld, body_ext?}`, `.aim` `fallback_local_now` (`Silicon Specialist` allowed; `breaker` RO). `0xA4`: `ExternCppNode.{policy, policy_ext?}`. **`0xFC`**: paired `abi_fingerprint_blake3` (§3.4). `adv`: `intent`, `provenance`, `ext`.
- **Mandatory 5-Field Contract 9 Envelope (`SPEC-002` §6, `RFC-005`):** Canonical sorted-key single-line RFC 8259 JSON strictly **`<= 250` UTF-8 B**: **`{error_code, minimal_counterexample_inputs, node_id, suggested_ast_repair_op, violated_clause_idx}`**. Counterexamples cap at max 2 keys / `24 B` string values sanitized via `RFC-011` §1.2 `encode_bytelit`. `SPEC-002` §6 4-step trim applies deterministically; `suggested_ast_repair_op <= 16` UTF-8 B so step-4 trim never truncates opcodes.
- **Worked Example (`207` UTF-8 B `<= 250 B`):**
```json
{"error_code":"EXT_LIB_DIGEST_MISMATCH","minimal_counterexample_inputs":{"got":"deadbeef","lib":"acme.dsp_fir"},"node_id":"dsp.vendor_fir_v2","suggested_ast_repair_op":"repin_sha256","violated_clause_idx":1}
```
- **Toolchain & OS Diagnostic Normalization (`SPEC-PROJECTION-DIAG-MAP`):** Failures from `clang++`, `rustc` (NDJSON `byte_start`, exempt from `16 KiB` line cap), `nvcc`, `slangc`, `spirv-val`, `ESBMC`, `llvm-mca`, `ASan`/`UBSan`/libFuzzer (`ffi_quarantine`), and OS loaders (`dlerror()`/`GetLastError()`/`WinVerifyTrust`) route through `SPEC-PROJECTION-DIAG-MAP`'s 6-stage pipeline: Stage 2 strip-only (preserving `#line`/JSON anchors) → Stage 3 adapter → Stage 4 verified `.aion.map.json` dual-index lookup (`I_out`/`I_src`; isolated trampoline stub TUs carry their own sidecar flagging `extern_trampoline` in `ast_path`) → Stage 5 host-path/address/HRESULT redaction + `encode_bytelit` → Stage 6 `<=250 B` Contract 9 JSON.

| `error_code` | `AionStatus` | `clause` | `suggested_ast_repair_op` | Trigger |
| :--- | :---: | :---: | :--- | :--- |
| `ABI_FORBIDDEN_TYPE` | `ERR_BAD_ABI (1)` | `0` | `lower_c_abi_ptr` | Non-C type (`Result`/`Batch`/STL/RTTI/`repr(Rust)`) on wire |
| `ABI_HANDSHAKE_MISMATCH` | `ERR_BAD_ABI (1)` | `1` | `rebuild_abi_v1` | Bad `abi_version`, `0xA1`, unknown flag bits, bad `strnlen`, `reserved != 0` |
| `ERR_EPOCH_MISMATCH` | `ERR_EPOCH_MISMATCH (7)` | `2` | `rechain_0xb3` | Epoch `0`, `> host`, `min_reader_epoch`, or missing `0xB3` chain |
| `EXT_LIB_LOAD_FAILED` | `ERR_MISSING_SYM (6)` | `3` | `fix_extern_lib` | Missing sym, bad `rtld_flags`, `entry_count>4096`, or all tiers failed |
| `EXT_LIB_DIGEST_MISMATCH` | `ERR_BAD_ABI (1)` | `1` | `repin_sha256` | `sha256`, Authenticode, `st_uid`, size `>64 MiB`, or TOCTOU check failed |
| `DLMOPEN_NS_EXHAUSTED` | `ERR_OOM (5)` | `4` | `opt_local_now` | glibc `LM_ID_NEWLM` pool exhausted without `fallback_local_now: true` |
| `FFI_CROSS_CRT_FREE` | `ERR_INVALID_ARG (2)` | `5` | `use_aion_drop_fn` | Cross-heap free, `ForeignOwned` escape, or callee ptr/align/bounds trap |
| `DLL_QUIESCENT_TIMEOUT` | `ERR_INVALID_ARG (2)` | `6` | `drain_epoch_ctr` | `epoch_state`/drop/GPU drain exceeded `5000 ms` (`draining` reset) |
| `FFI_TRAPPED_EXCEPTION` | `ERR_TRAPPED_EXC (4)` | `7` | `check_extern_err` | C++ `catch(...)` or Win64 SEH `__except` fault (FP state restored) |
| `UNPROVED_ASSUME_FORBIDDEN` | `ERR_BAD_ABI (1)` | `8` | `drop_tier2_assm` | `[[assume]]`/`__builtin_assume`/`__restrict` on Tier-2 (`EXIT=41`) |

---

## 8. Conformance Matrix (`ABI-01..ABI-08`), WSL2 Constraints & Child Cards

Ties into `INFRA-001` §8 (`dll_gate_conformance`, `mold 3.0.0` `<150ms` link, `clang++ 23.1.8`, `rustc 1.101.0`, `prlimit`):

| Check ID | Assertion | Tooling / Container Constraint | Pass Criterion |
| :--- | :--- | :--- | :--- |
| `ABI-01` | Boot-Gate Tier Discovery | Zen 4 `hwloc`-pinned harness | `.aim` `extern_libs[]` (`<=256`) ordered fallback selects best ISA/GPU lib in `<= 2ms` |
| `ABI-02` | Anti-Hijack Loading | Linux `dlopen`/`dlmopen`; static Win flag audit | `RTLD_LOCAL\|RTLD_NOW`, `LM_ID_NEWLM` 1st arg, exact `WIN_SEARCH_*` (incl. `USER_DIRS` opt-in); `PATH` ignored |
| `ABI-03` | Multi-Version & `0xFC` Pair | Two `.so` builds w/ same syms + swapped-sig test | Disjoint `PROT_READ` `ExternVTable`s; swapped symbol signatures produce distinct `0xFC` digests |
| `ABI-04` | `AionAbiV1` Handshake | `offsetof`/`_Static_assert` + negative suite | Exact `32`/`32`/`64`/`64` B; rejects bad `abi_version`, cross-epoch `prev_contract_hash`, flag bits, `strnlen>255`, `reserved` |
| `ABI-05` | Cross-CRT & Quiescent Drain | Dual allocators + `TSan` preemptive swap stress | Admit-before-`slot_ptr` verified; `pending_foreign_drops` gap-free; `0` races; `dlclose` blocked until drain==`0` |
| `ABI-06` | Hygiene, Tier-2 & Quarantine | `ffi_quarantine` (`ASan`/`UBSan`, RSS `<=2 GiB`) | C++ throw → `ERR_TRAPPED_EXC`; `MXCSR`/`FPCR` restored on throw; `0` Tier-2 `[[assume]]` (`EXIT=41`); `:ring-dma`/guard traps pass |
| `ABI-07` | `dlmopen`, musl & `NODELETE` | glibc NS exhaustion + `DF_1_NODELETE` `.so` | `DLMOPEN_NS_EXHAUSTED` w/o `fallback_local_now`; musl prefix gate; `NODELETE` flagged safely |
| `ABI-08` | Digest, `memfd` & Strict GPU | `memfd` `<=64 MiB` + `nvcc`/`spirv-val`/`llvm-mca` | Tampered `sha256`/uid/hardlink/`>64 MiB` rejected; `cuda-sm120` (`AION_CUDA_TEST_MEM_CAP_MB=1536`, **`nvcc -ccbin /usr/bin/g++-13 -arch=sm_120 -std=c++20 -O3 --fmad=false --ftz=false --prec-div=true --prec-sqrt=true`**), `slang-spirv` (`NoContraction`/`DenormPreserve`/`SignedZeroInfNanPreserve`), `spirv-val`, `llvm-mca -mcpu=znver4` pass; `0` internal `VZEROUPPER` |

### Open Questions & Spawned Child Cards
- **Open for `kuncarous` `/approve`:** (1) Confirm default `dlmopen` exhaustion behavior (fail closed `DLMOPEN_NS_EXHAUSTED` vs implicit fallback) and `fallback_local_now` sync into `SPEC-001` §10 / `RFC-010` §2.2 / `RFC-011` `B2-obj`; (2) confirm whether `v0.3` runs `memfd_create` copy-before-`dlopen` unconditionally on Linux or only when `sha256` is pinned; (3) confirm `AION_DRAIN_TIMEOUT_MS = 5000` default.
- **Native Non-Linux Verification & Deferred Specs (`spawn_child_cards`):**
  1. **`INFRA-002` (Windows Cross-DLL, CRT `/MT`-vs-`/MD`, SEH & `WinVerifyTrust` CI Runner):** Native `LoadLibraryExW` (incl. `LOAD_LIBRARY_SEARCH_USER_DIRS` + `AddDllDirectory`), `ucrtbase` heap isolation, MSVC `__try`/`__except` (`_resetstkoflw` + `MXCSR`/`FPCR` restore), `FreeLibrary`, Authenticode, and macOS `SecStaticCodeCheckValidity` / ARM64 `FPCR` / `16 KiB` pages outside Linux WSL2.
  2. **`SPEC-ABI-SIGN-TRUST` (Detached Signature, PKI Pinning & Revocation Policy):** Certificate-chain pinning, CRL/OCSP offline cache refresh, Linux ELF detached signature/dm-verity policy, and key-rotation epoch transitions.
