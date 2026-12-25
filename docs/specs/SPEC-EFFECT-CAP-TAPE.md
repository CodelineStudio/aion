# SPEC-EFFECT-CAP-TAPE: General External-Effect Capability VTables & `.ect` Replay-Tape Format

**Status:** Phase-A Specification (`#41` / `Task #41`, Round 3, `pipeline:spec`, `semver:minor`, `milestone:v0.2`)
**Target Crates:** `crates/aion-runtime`, `crates/aion-ir`, `crates/aion-verify`, `crates/aion-mcp`, `crates/aion-codegen-cpu`, `crates/aion-codegen-accel`.
**Contracts:** Primary ABI/wire owner for **Contract 5** (external-effect capability routing & replay); enforces **Contracts 1, 2, 3, 4, 6, 7, 8, 9, 10, 11** and `RFC-011` (`C1t_cc`, `B2-obj` MCP `json_schema`, `Tuple-CBOR` `.aib`, `ByteLit`, hybrid explicit `return`/`?`, `for_lanes` control-flow ban).
**Upstream / Siblings:** `RFC-003` (§2.3, §6.4 spawned this card), `RFC-002` (§5 shadow-`rustc`), `RFC-008` (`0xFC` `abi_fingerprint_blake3`), `RFC-011`, `RFC-014`, `INFRA-001`, `SPEC-001` §10, `SPEC-HYBRID-REPLAY-TAPE` (`#34`, `.art`), `SPEC-FLIGHT-RECORDER` (`#35`, `.afr`).
**Verifiers:** `/tmp/verify_ect_abi.cpp`, `/tmp/verify_ect_esbmc.c`, `/tmp/verify_ect_shadow.rs`, `/tmp/verify_ect_py.py`.

---

## 1. Purpose, Scope & Non-Goals

`SPEC-EFFECT-CAP-TAPE` specifies AION's **plain-C external-effect capability vtables (`AionCapCtxV1`)** and deterministic, content-addressed **general external-effect replay-tape format (`.ect`, magic `"AIONECT1"`)** covering the four external effects in Contract 5: **`io.fs`**, **`io.net`**, **`clock.read`**, and **`ffi.external`**.

1. **Zero Ambient OS/FFI Access (Contract 5):** External-effect nodes cannot issue ambient syscalls or unguarded C++ calls; emitters thread an explicit `const AionCapCtxV1* cap` initialized once at boot and page-locked **`PROT_READ` / `PAGE_READONLY`**.
2. **Disjoint `BLAKE3-256` Domain Tags (`0xF8..0xFB`):** Chains header, rolling call records, footer, and optional `.aib` `Tuple-CBOR` summary sidecars with zero collision against `0xA1..0xA4`, `0xB1..0xB5`, `0xC0..0xC4`, `0xD0..0xD3`, `0xE0..0xE3`, `0xF0..0xF2`, `0xF4..0xF6`, or `0xFC`. Zero `CRC32` appears in `.ect` (Contract 1).
3. **Fail-Closed Deterministic Replay:** Under `--replay-tape`, live OS/network/clock/FFI callbacks are bypassed; every call MUST match `(epoch_seq, call_ordinal, effect_tag, op_id, arg_digest_blake3)` verbatim or abort with zero partial state commit.
4. **Non-Goals:** Hybrid CPU+GPU chunk-partition replay tapes (`.art`, `0xE0..0xE3` -> `SPEC-HYBRID-REPLAY-TAPE` `#34`), 8 B lock-free trap/fuel telemetry (`.afr`, `0xF0..0xF2` -> `SPEC-FLIGHT-RECORDER` `#35`), `:ring-dma` slot control headers (`SPEC-RING-DMA-ABI` `#33`), and `libclang` C++ assimilation (`RFC-006`).

---

## 2. Static Capability Struct (`AionCapCtxV1`) & Page-Locked Sub-VTables

All structs are little-endian `#[repr(C)]`, zero C++ STL, zero `repr(Rust)`, zero RTTI, and zero C++/SEH exceptions across any `.dll`/`.so`/`.dylib` boundary (Contract 11). `abi_version` MUST equal `0x0001_0000` (`AionAbiV1`, `SPEC-001` §10).

### 2.1 `AionCapCtxV1` (`64 B`, `align(64)`) & `AionVTableHdrV1` (`64 B`, `align(64)`)

| Struct | Off | Size | Field | Type | Normative Law |
| :--- | :---: | :---: | :--- | :--- | :--- |
| `AionCapCtxV1` | `0` | `4` | `abi_version` | `u32` | Exact `0x0001_0000` (`AionAbiV1`) |
| (`64 B`/`64`) | `4` | `4` | `lang_epoch` | `u32` | `>= 1` (matches capsule `:lang-epoch`) |
| | `8` | `4` | `cap_flags` | `u32` | `b0=RECORD_TAPE`, `b1=REPLAY_TAPE`, `b2=LOCKED_RO`, `b3=REDACT_SECRETS`, `4..31=0`; `b0 && b1` forbidden |
| | `12` | `4` | `effect_mask` | `u32` | `b0=io.fs`, `b1=io.net`, `b2=clock.read`, `b3=ffi.external`, `4..31=0` |
| | `16` | `32` | `fs, net, clock, ffi` | `4× *const` | Non-null iff matching `effect_mask` bit == `1`; else `NULL` (`CAPABILITY_MISSING`) |
| | `48` | `8` | `tape_ctx` | `*mut void` | Non-null iff `b0 \|\| b1`; opaque `EctWriter`/`EctReader` context |
| | `56` | `8` | `reserved` | `u64` | MUST be `0` |
| `AionVTableHdrV1` | `0` | `4` | `abi_version` | `u32` | Exact `0x0001_0000` |
| (`64 B`/`64`) | `4` | `4` | `effect_tag` | `u32` | Closed enum: `1=io.fs`, `2=io.net`, `3=clock.read`, `4=ffi.external` |
| | `8` | `32` | `abi_fingerprint` | `[u8; 32]` | `0xFC` paired signature digest (`RFC-008` §3.4) |
| | `40` | `8` | `ctx` | `*mut void` | Opaque provider context (passed to every callback) |
| | `48` | `8` | `drop_fn` | `AionDropFn` | Allocating-DLL `void(*)(void*, void*, u64, u64)` (`NULL` iff caller-owned) |
| | `56` | `4` | `op_count` | `u32` | Exact closed op count (`fs=5`, `net=4`, `clock=1`, `ffi=1`) |
| | `60` | `4` | `reserved` | `u32` | MUST be `0` |

### 2.2 Sub-VTables (`128 B`, `align(64)` Each) & Closed `op_id` Table

Each sub-vtable sits on an OS-page-aligned slab sealed **`PROT_READ` / `PAGE_READONLY`** via `aion_cap_lock_ro_v1` **before** `cap_flags.b2 (LOCKED_RO)` is set (calling into an unlocked vtable fails with `ECT_VTABLE_UNLOCKED`). All callbacks return `AionStatus` (`0..=7`, `SPEC-001` §10) and take **caller-owned `(ptr, cap, out_len)`** buffers (`:epoch-arena`/`:ring-dma`) except `ffi.invoke`, which may optionally return a DLL-allocated buffer via its explicit 5-tuple `(out_alloc_ptr, out_alloc_size, out_alloc_align, out_alloc_drop, out_alloc_ctx)`.

| Sub-VTable | `effect_tag` | Closed `op_id` Callbacks (`extern "C"`, starting at offset `64`) | Trailing Pad |
| :--- | :---: | :--- | :---: |
| `AionFsCapV1` | `1` (`io.fs`) | `1=open_rel(ctx, rel, mode, out_h)`, `2=read(ctx, h, dst, cap, out_len)`, `3=write(ctx, h, src, len, out_w)`, `4=stat_size(ctx, h, out_sz)`, `5=close(ctx, h)` | `uint64_t[3]` (`0`) |
| `AionNetCapV1` | `2` (`io.net`) | `1=connect_rel(ctx, ep_tag, proto, out_h)`, `2=send(ctx, h, src, len, out_s)`, `3=recv(ctx, h, dst, cap, out_len)`, `4=close(ctx, h)` | `uint64_t[4]` (`0`) |
| `AionClockCapV1` | `3` (`clock.read`) | `1=monotonic_ns(ctx, out_ns)` | `uint64_t[7]` (`0`) |
| `AionFfiCapV1` | `4` (`ffi.external`) | `1=invoke(ctx, sym_hash_lo64, in_ptr, in_len, out_ptr, out_cap, out_len, out_alloc_ptr, out_alloc_size, out_alloc_align, out_alloc_drop, out_alloc_ctx)` | `uint64_t[7]` (`0`) |

- **`AionFfiCapV1.invoke` Exact Output Parameters & Exclusivity:** Trailing out-params are `uint8_t** out_alloc_ptr`, `uint64_t* out_alloc_size`, `uint64_t* out_alloc_align`, `AionDropFn* out_alloc_drop`, `void** out_alloc_ctx` (struct size remains `128 B`, `align(64)`). All 5 MUST be either **all `NULL`** (caller-owned only) or **all non-`NULL`** (partial set -> `ERR_INVALID_ARG`); caller pre-zeroes `*out_len = 0` and all `*out_alloc_* = NULL/0`.
  - **Caller-owned (`rec_flags.b1=1`):** Callee writes `<= out_cap` to `out_ptr`, sets `*out_len <= out_cap` (non-elidable guard: `out_len != NULL && *out_len <= out_cap`, else `ERR_OOB`), and leaves all `*out_alloc_*` strictly `NULL`/`0`.
  - **DLL-allocated (`rec_flags.b1=0`):** Permitted iff all 5 `out_alloc_*` are non-`NULL` and return is `AION_OK`. Callee leaves `*out_len == 0` (non-zero `*out_len` alongside non-`NULL` `*out_alloc_ptr` -> `ERR_INVALID_ARG`). Non-elidable trampoline guards verify `*out_alloc_ptr != NULL`, `*out_alloc_drop != NULL`, `*out_alloc_align != 0 && (al & (al - 1)) == 0`, `*out_alloc_size <= max_payload_bytes`, `(uintptr_t)p <= UINTPTR_MAX - sz`, and `((uintptr_t)p & (al - 1)) == 0` (else fail closed `ERR_INVALID_ARG`/`ERR_OOB`, construct no `ForeignOwned<'lib, T>`, and never invoke `drop_fn` with unvalidated metadata). Free solely via `(*out_alloc_drop)(*out_alloc_ctx, *out_alloc_ptr, *out_alloc_size, *out_alloc_align)`. On non-`AION_OK`, callee frees any partial internal allocation before return.
- **Contract 11 Isolation & Hygiene:** Third-party providers load via `RTLD_LOCAL | RTLD_NOW` (optional `dlmopen(LM_ID_NEWLM, path, RTLD_LOCAL | RTLD_NOW)` on glibc) or Windows `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32`. Every external boundary wraps C++ `noexcept`/`catch(...)` and Win64 SEH (`__try`/`__except`) -> `AionStatus::ERR_TRAPPED_EXC` (`4`), saves/normalizes (`FTZ=0, DAZ=0`)/restores `MXCSR` (`FPCR` on ARM64), and emits `VZEROUPPER` strictly at third-party/driver transitions (zero penalty inside AION-to-AION capsules). Internal SIMD capsule calls preserve Win64 `__vectorcall` / Unix `sysv_abi`.
- **Cross-CRT Safety, Epoch Quiescent Counter & Foreign-Drop Pin (`RFC-008` §5.3):** Allocations **never** cross mismatched CRT heaps (`free()` across DLLs forbidden). Each provider slot owns `_Atomic(uint64_t) epoch_state = (draining:1 << 63) | active_epochs:63` and `_Atomic(uint64_t) pending_foreign_drops`:
  - **Step A (Admit):** `CAS(epoch_state, s -> s + 1, acq_rel, acquire)` while `(s >> 63) == 0` (never spin if caller already holds an outer epoch count on this slot). **Step B (Load & Invoke):** Acquire-load `slot_ptr` strictly *after* Step A, then call callee.
  - **Step C (Pin or Copy-and-Drop BEFORE Step D):** For any validated DLL-allocated return (`ffi.invoke` `out_alloc_*` or `aion_ect_{writer,reader}_open_v1` `(out_ctx, out_drop)`), strictly **inside** the active bracket before Step D: (i) if retained as `ForeignOwned<'lib, T>`, execute `atomic_fetch_add_explicit(&pending_foreign_drops, 1, acq_rel)`, and decrement `pending_foreign_drops` (`release`) strictly **after** `(*out_alloc_drop)(*out_alloc_ctx, *out_alloc_ptr, *out_alloc_size, *out_alloc_align)` (or `(*out_drop)(ctx, ctx, 0, 0)`) returns; OR (ii) copy `*out_alloc_ptr[0..*out_alloc_size]` into caller-owned `(out_ptr, out_cap, out_len)` (`ERR_OOB` if `*out_alloc_size > out_cap`) and invoke `(*out_alloc_drop)(...)` inline **before** Step D.
  - **Step D (Post-Return Release):** Execute `atomic_fetch_sub_explicit(&epoch_state, 1, release)` strictly after callee return and Step C. `aion_capsule_teardown_v1()` and `dlclose`/`FreeLibrary` (skipped under `NODELETE`) MUST block until **both** `(epoch_state & ~(1ULL << 63)) == 0` **AND** `pending_foreign_drops == 0` (`AION_DRAIN_TIMEOUT_MS = 5000`; on timeout retain `v_old`, clear `draining`, emit `DLL_QUIESCENT_TIMEOUT`).
- **Opaque `Tier-2` Floor (`RFC-003` §3.4):** Because `ffi.external` targets closed foreign binaries, `ExternCppNode` remains pinned to **`tier_ceil = Tier-2`** (zero `[[assume]]`/`__restrict`, `EXIT_UNPROVED_ASSUME=41`); `ffi_quarantine` runs under `ASan`/`UBSan` + `PROT_NONE` guard pages (RSS `<= 2 GiB`).

---

## 3. Binary Wire Format (`.ect`, Little-Endian, Zero Implicit Padding)

Every `.ect` file is a contiguous byte sequence verified against `fstat.st_size`:
`[AionEctHeaderV1: 256 B] [RecFrame_0 ... RecFrame_{R-1}] [AionEctFooterV1: 64 B]`, where each `RecFrame_i` is `[AionEctRecHeaderV1: 80 B] [payload_bytes: payload_len B] [zero_pad: (8 - (payload_len & 7)) & 7 B]`. All integer fields are unsigned little-endian; all `reserved` and `zero_pad` bytes MUST be `0` on write and rejected if non-zero on read (`ECT_NONZERO_PAD`).

```mermaid
flowchart LR
    H["HeaderV1 (256 B)\n0xF8 header_blake3"] --> F0["RecFrame 0\nHdr(80 B) + Payload + Pad8\n0xF9/0x01 chain"]
    F0 --> FN["RecFrame R-1\nHdr(80 B) + Payload + Pad8\n0xF9/0x01 chain"]
    FN --> T["FooterV1 (64 B)\n0xFA tape_blake3"]
    T -. "optional index" .-> S[".aib Tuple-CBOR\n0xFB tag \"Ec\""]
```

### 3.1 `AionEctHeaderV1` (`256 B`, `#[repr(C, align(64))]`)

| Off | Size | Field | Type | Normative Law / Validation |
| :---: | :---: | :--- | :--- | :--- |
| `0` | `8` | `magic` | `[u8; 8]` | Exact ASCII `"AIONECT1"` (`ECT_BAD_MAGIC`) |
| `8` | `4` | `fmt_version` | `u32` | Exact `0x0001_0000` (`ECT_BAD_VERSION`) |
| `12` | `4` | `abi_version` | `u32` | Exact `AionAbiV1` `0x0001_0000` (`ECT_BAD_VERSION`) |
| `16` | `4` | `lang_epoch` | `u32` | `>= 1` (matches active capsule `:lang-epoch`) |
| `20` | `4` | `header_flags` | `u32` | `b0=REDACT_PATHS`, `b1=HAS_FS`, `b2=HAS_NET`, `b3=HAS_CLOCK`, `b4=HAS_FFI`, `b5=ALLOW_PARTIAL_REPLAY`, `b6=SYNTHETIC_TEST`, `7..31=0` |
| `24` | `4` | `effect_mask` | `u32` | Exact `(header_flags >> 1) & 0x0F`; `4..31=0` |
| `28` | `4` | `max_payload_bytes` | `u32` | `0..=16,777,216` (`16 MiB`; `ECT_CAP_EXCEEDED`) |
| `32` | `32` | `reserved0 + reserved1` | `u64 + [u8; 24]` | MUST be all `0` |
| `64` | `32` | `contract_hash` | `[u8; 32]` | Target node `0xA1` digest |
| `96` | `32` | `body_hash` | `[u8; 32]` | Target node `0xA3` digest |
| `128` | `32` | `cap_vtable_b3` | `[u8; 32]` | Composite `0xFC` digest over enabled sub-vtable fingerprints (§4.1; `RFC-008` §3.4) |
| `160` | `64` | `reserved2` | `[u8; 64]` | MUST be all `0` |
| `224` | `32` | `header_blake3` | `[u8; 32]` | `BLAKE3-256(0xF8 \|\| hdr[0..224])` (constant-time `ct_eq_32`) |

### 3.2 `AionEctRecHeaderV1` (`80 B`, `#[repr(C, align(16))]`) & Padding Rule

| Off | Size | Field | Type | Normative Law / Validation |
| :---: | :---: | :--- | :--- | :--- |
| `0` | `8` | `epoch_seq` | `u64` | `>= 1`; non-decreasing (`epoch_seq_i >= epoch_seq_{i-1}`) |
| `8` | `8` | `call_ordinal` | `u64` | `0` for record `0` or new `epoch_seq`; else `prev_ord < UINT64_MAX && ord == prev_ord + 1` (`ECT_BAD_ORDINAL`) |
| `16` | `1` | `effect_tag` | `u8` | Closed `1..=4`; `(effect_mask & (1 << (tag - 1))) != 0` (`ECT_EFFECT_NOT_ENABLED`) |
| `17` | `1` | `rec_flags` | `u8` | `b0=REDACTED_ARG` (post-redaction hash, §4.2), `b1=CALLER_BUF` (`1`=caller-owned, `0`=DLL-alloc/no-out), `b2=TRAPPED_EXC`, `b3=ERR_PAYLOAD`, `4..7=0` |
| `18` | `2` | `op_id` | `u16` | Closed per-effect enum (§2.2: `fs 1..=5`, `net 1..=4`, `clock 1`, `ffi 1`) |
| `20` | `4` | `status_code` | `u32` | Closed `AionStatus` `0..=7` (`SPEC-001` §10) |
| `24` | `4` | `payload_len` | `u32` | `<= max_payload_bytes`; for `clock.read` (`tag==3`), MUST equal `8` |
| `28` | `4` | `reserved` | `u32` | MUST be `0` |
| `32` | `32` | `arg_digest_b3` | `[u8; 32]` | `BLAKE3-256(0xF9 \|\| 0x02 \|\| u8(effect_tag) \|\| u16_le(op_id) \|\| canon_arg_bytes)` (§4.2) |
| `64` | `8` | `sym_or_handle_tag` | `u64` | Logical monotonic handle ID (`fs`/`net`), `symbol_hash_blake3_lo64` (`ffi`), or `0` (`clock`) |
| `72` | `8` | `clock_ns_hint` | `u64` | Mirrors LE `u64` monotonic ns payload iff `effect_tag == 3`; else MUST be `0` |

- **8-Byte Alignment Pad:** `pad = (8 - (payload_len & 7)) & 7` zero bytes immediately follow `payload_bytes`. Any non-zero pad byte fails with `ECT_NONZERO_PAD`. The `0xF9\x01` rolling hash covers exact `rec_hdr_le[0..80] || payload_bytes[0..payload_len]`.

### 3.3 `AionEctFooterV1` (`64 B`, `#[repr(C, align(64))]`)

| Off | Size | Field | Type | Normative Law / Validation |
| :---: | :---: | :--- | :--- | :--- |
| `0` | `8` | `magic` | `[u8; 8]` | Exact ASCII `"AIONECTE"` (`ECT_BAD_MAGIC`) |
| `8` | `8` | `record_count` | `u64` | Exact record count `R` (`<= 4,194,304`, `ECT_CAP_EXCEEDED`) |
| `16` | `8` | `epoch_count` | `u64` | Distinct `epoch_seq` count (`0` iff `record_count == 0`) |
| `24` | `8` | `file_size_bytes` | `u64` | Exact byte length (`== fstat.st_size`, `<= 512 MiB`) |
| `32` | `32` | `tape_blake3` | `[u8; 32]` | `BLAKE3-256(0xFA \|\| hdr_b3 \|\| last_rec_h \|\| u64_le(R) \|\| u64_le(E) \|\| u64_le(file_size))` |

*(For `record_count == 0`, `last_rec_hash = header_blake3` and `file_size_bytes == 320`.)*

---

## 4. `BLAKE3-256` Domain Tags (`0xF8..0xFB`), `.aib` Sidecar & `RFC-011` Harmony

| Tag | Artifact | Exact Binary Input Preimage (Raw Little-Endian Bytes) |
| :---: | :--- | :--- |
| **`0xF8`** | `AionEctHeaderV1.header_blake3` | `0xF8 \|\| hdr[0..224]` |
| **`0xF9`** | `0x01` Rolling `rec_hash_i` | `0xF9 \|\| 0x01 \|\| prev_hash[32] \|\| rec_hdr_le[0..80] \|\| payload[0..payload_len]` (`prev_0 = hdr_b3`) |
| **`0xF9`** | `0x02` `arg_digest_b3` | `0xF9 \|\| 0x02 \|\| u8(effect_tag) \|\| u16_le(op_id) \|\| canon_arg_bytes` (§4.2) |
| **`0xFA`** | `AionEctFooterV1.tape_blake3` | `0xFA \|\| hdr_b3[32] \|\| last_rec_hash[32] \|\| u64_le(R) \|\| u64_le(E) \|\| u64_le(file_size)` |
| **`0xFB`** | Optional `.aib` summary sidecar | `0xFB \|\| cbor_canonical(["Ec", fmt_ver, lang_epoch, effect_mask, R, E, file_bytes, hdr_b3, tape_b3, [ok, err]])` |

### 4.1 Normative `cap_vtable_b3` (`0xFC`) Composite Preimage (`RFC-008` §3.4)

`cap_vtable_b3 = BLAKE3-256(0xFC || cbor_canonical({"abi_version": 0x00010000, "entries": entries, "lib_id": "aion.cap", "semver": "1.0.0"}))` using RFC 8949 §4.2.1 canonical CBOR (length-first map key order: `"lib_id"`, `"semver"`, `"entries"`, `"abi_version"`). For each bit `b` set in `header.effect_mask` (`0..=3`), `entries` includes `[sym, bstr32(sub_vtable.hdr.abi_fingerprint)]` where `sym` maps `1 -> "io.fs"`, `2 -> "io.net"`, `3 -> "clock.read"`, `4 -> "ffi.external"`. Disabled sub-vtables are omitted (`entries = []` iff `effect_mask == 0`). `entries` MUST be sorted in **ascending UTF-8 byte order of `sym`** (`"clock.read" < "ffi.external" < "io.fs" < "io.net"`), matching `RFC-008` §1/§3.4 verbatim. Under `--replay-tape`, `ct_eq_32(header.cap_vtable_b3, computed)` MUST hold or abort with `ECT_HASH_MISMATCH`.

### 4.2 Normative `canon_arg_bytes` Encoding (All 11 Closed `op_id`s) & Redaction Law

All integers are unsigned little-endian at **exact C ABI widths** (no truncation). Byte/UTF-8 slices are strictly length-prefixed with no trailing NUL terminator (`lp32(b) = u32_le(len(b)) || b`; `lp64(b) = u64_le(len(b)) || b`). `handle` is always the **logical monotonic handle ID** (`1, 2, ...`, matching `sym_or_handle_tag`), never a raw OS fd/socket. `src`/`in_bytes` MUST satisfy `len <= max_payload_bytes` prior to hashing (else `ECT_CAP_EXCEEDED`).

| Effect (`tag`) | `op_id` | Callback | Exact `canon_arg_bytes` Preimage |
| :--- | :---: | :--- | :--- |
| `io.fs` (`1`) | `1` | `open_rel` | `lp32(safe_rel_utf8) \|\| u32_le(mode)` |
| `io.fs` (`1`) | `2` | `read` | `u64_le(handle) \|\| u64_le(cap)` |
| `io.fs` (`1`) | `3` | `write` | `u64_le(handle) \|\| lp64(src_bytes)` |
| `io.fs` (`1`) | `4` | `stat_size` | `u64_le(handle)` |
| `io.fs` (`1`) | `5` | `close` | `u64_le(handle)` |
| `io.net` (`2`) | `1` | `connect_rel` | `lp32(ep_tag_utf8) \|\| u32_le(proto)` |
| `io.net` (`2`) | `2` | `send` | `u64_le(handle) \|\| lp64(src_bytes)` |
| `io.net` (`2`) | `3` | `recv` | `u64_le(handle) \|\| u64_le(cap)` |
| `io.net` (`2`) | `4` | `close` | `u64_le(handle)` |
| `clock.read` (`3`) | `1` | `monotonic_ns` | `""` (0 bytes) |
| `ffi.external` (`4`) | `1` | `invoke` | `u64_le(sym_hash_lo64) \|\| lp64(in_bytes) \|\| u64_le(out_cap) \|\| u8(alloc_mode)` (`0`=caller-only, `1`=DLL-alloc permitted) |

- **Post-Redaction Hashing Rule (`rec_flags.b0 = REDACTED_ARG`):** `arg_digest_b3` is **always hashed POST-redaction** (never over raw host prefixes or secrets, ensuring both Contract 10 zero-leakage and cross-host replay determinism). Under `header_flags.b0 (REDACT_PATHS)`, `fs.open_rel.rel` is normalized to POSIX-separator `SafeRelPath` (root prefix stripped, no leading `/`, no trailing NUL) before hashing; under `cap_flags.b3 (REDACT_SECRETS)`, any redacted byte/UTF-8 argument (`ep_tag`, `src_bytes`, `in_bytes`, or a secret `rel`) is replaced verbatim with the 10-byte UTF-8 marker `"<REDACTED>"` (length-prefixed with its exact `u32_le(10)` or `u64_le(10)` width) prior to hashing, setting `rec_flags.b0 = 1`. Scalar fields (`mode`, `proto`, `handle`, `cap`, `sym_hash_lo64`, `alloc_mode`) are never redacted. Replayers apply the identical transformation before `ct_eq_32`.

- **Codec Alignment (`RFC-011`):** Canonical `.aion` (`C1t_cc`) NEVER embeds raw `.ect` or CBOR payloads. Optional CI index sidecars use RFC 8949 deterministic **`Tuple-CBOR` (`.aib`)** (`canonical=True`, native `bstr`, no indefinite lengths/dup keys, blob `<= 64 MiB`, depth `<= 64`). Tag **`"Ec"`** is disjoint from `"Tp"`, `"Ft"`, `"Rt"`, `"Fr"`, `"Fl"`, `"Co"`, `"Cd"`, `"Nt"`, `"Gs"`, `"Mg"`, `"Ab"`, and `"Ro"`.
- **MCP `B2-obj` `json_schema` (Contract 2):** Any MCP tool configuring/inspecting effect tapes MUST use **`B2-obj` relaxed-string `json_schema`** (`additionalProperties: false`, zero `prefixItems`, unconstrained `{"type":"string"}` + post-parse `aion-ir` validation, `p99 <= 100 µs/tok`). Diagnostics redact bytes using canonical **`ByteLit`** escaping (`RFC-011` §1.2).

---

## 5. Recording/Replay Semantics, `AionAbiV1` Streaming API & Shadow-`rustc` Mirror

```c
extern "C" AionStatus aion_cap_lock_ro_v1(AionCapCtxV1* cap);
extern "C" AionStatus aion_ect_writer_open_v1(const char* rel_path, const AionEctHeaderV1* hdr, void** out_ctx, AionDropFn* out_drop);
extern "C" AionStatus aion_ect_writer_append_v1(void* ctx, const AionEctRecHeaderV1* rec, const uint8_t* payload);
extern "C" AionStatus aion_ect_writer_close_v1(void* ctx, AionEctFooterV1* out_footer);
extern "C" AionStatus aion_ect_reader_open_v1(const char* rel_path, const AionHostCaps* caps, AionEctHeaderV1* out_hdr, void** out_ctx, AionDropFn* out_drop);
extern "C" AionStatus aion_ect_reader_next_v1(void* ctx, AionEctRecHeaderV1* out_rec, uint8_t* out_payload, uint32_t out_cap);
extern "C" AionStatus aion_ect_reader_close_v1(void* ctx, AionEctFooterV1* out_footer);
```

- **Ownership & Error-Path Cleanup (Contract 11):** `payload`/`out_payload` are **caller-owned** (`out_cap < rec.payload_len` returns `ERR_OOB` without advancing cursor). On `open_v1` error, `*out_ctx = NULL`, `*out_drop = NULL`, and internal state is freed by the DLL. `close_v1` finalizes I/O (writer: writes `0xFA` footer, `fsync`, atomic `rename` or unlinks staging temp; reader: verifies `0xFA` footer) and marks `ctx` closed **without freeing `ctx`**. After a successful `open_v1`, `pending_foreign_drops` pins the provider slot (§2.2 Step C) until the caller invokes `(*out_drop)(ctx, ctx, 0, 0)` **exactly once** and that call returns.
- **`--record-tape` Law:** Sets `AionHostCaps.flags |= HAS_RECORD_TAPE (1 << 4)` and `cap_flags |= RECORD_TAPE`. Every external callback interposes through the recorder, writes a staging temp file (`O_CREAT|O_EXCL|O_NOFOLLOW`), assigns logical monotonic handle IDs (`1, 2, ...` — never raw OS fds/sockets/pointers), strips absolute host path prefixes (`b0=REDACT_PATHS`), hashes post-redaction `canon_arg_bytes` (§4.2) and `cap_vtable_b3` (§4.1), and commits on `close_v1`.
- **`--replay-tape` Fail-Closed Law:** Pre-flight checks `0xF8`, `0xFA`, `file_size == fstat.st_size`, matching `contract_hash`/`body_hash`/`cap_vtable_b3` (§4.1)/`lang_epoch`, and `effect_mask` compatibility. Disables live OS/network/clock/FFI callbacks; satisfies outputs strictly from `payload_bytes` (for `ffi.invoke`, copying to caller `out_ptr` or using a host-owned replay allocator + `AionDropFn` when `alloc_mode == 1 && out_cap < payload_len`). Each call MUST match `(epoch_seq, call_ordinal, effect_tag, op_id, arg_digest_b3)` verbatim; any mismatch, missing/extra record (unless `ALLOW_PARTIAL_REPLAY`), non-zero pad, or rolling `0xF9` failure aborts immediately (`EFFECT_TAPE_MISMATCH` / `ECT_HASH_MISMATCH`) with **zero partial state commit**.
- **Shadow-`rustc` Mirror (`RFC-002` §5.2, `RFC-008` §5.2, `-D unsafe_code -D unused_must_use`):** `CapCtx<'e>`, `EctWriter<'e>`, and `EctReader<'e>` are `#[must_use]`, `Send`, `!Sync`, `!Copy`, non-escaping handles bound to epoch `'e` (`EctWriter<'e>` and `EctReader<'e>` require explicit consuming `close(self)` on every exit path). `ForeignOwned<'lib, T>` is `#[must_use]`, `Send` (`T: Send`), `!Sync`, `!Copy`, binds `(drop_fn, ctx)` and DLL-allocated buffers/contexts to library lifetime `'lib`, and is consumed solely via `drop_with(self, drop_fn, ctx)` (blocking cross-CRT free, mismatched `(drop_fn, ctx)`, or escape past `dlclose`/`FreeLibrary`). All linear handles (`EctWriter`, `EctReader`, `ForeignOwned`) are linear-exit checked: `aion-ir` + shadow lowering ban implicit drop, `let _ =`, `drop()`, `forget()`, and early `return`/`?` while live.

---

## 6. Hard DoS Caps, `SafeRelPath` & Zero-Secret Law (Contract 10)

| Cap / Security Control | Normative Limit / Requirement | Error Code |
| :--- | :--- | :--- |
| Max `.ect` file size | `536,870,912 B` (`512 MiB`); checked pre-alloc and post-`fstat` | `ECT_CAP_EXCEEDED` |
| Max records / single payload | `4,194,304` records; `16,777,216 B` (`16 MiB`) payload | `ECT_CAP_EXCEEDED` |
| Alignment pad & reserved | `pad = (8 - (payload_len & 7)) & 7`, strictly `0`; `reserved == 0` | `ECT_NONZERO_PAD` |
| POSIX safe open | `openat2(O_NOFOLLOW, RESOLVE_BENEATH \| RESOLVE_NO_SYMLINKS)` (macOS: component `openat` + `O_NOFOLLOW`); `fstat`: `S_ISREG && st_nlink == 1`, `0600`/`0700`, uid match | `ECT_PATH_UNSAFE` |
| Windows safe open | `CreateFileW` + `FILE_FLAG_OPEN_REPARSE_POINT` relative to verified dir handle; `GetFileInformationByHandle`: non-reparse, `nNumberOfLinks == 1` | `ECT_PATH_UNSAFE` |
| Zero-secret & redaction | Credentials, env vars, raw OS fds/sockets, memory addresses, and host absolute paths are **forbidden** in `.ect`, `.aib`, and `<= 250 B` diagnostics | `ECT_PATH_UNSAFE` |

---

## 7. Contract 9 Diagnostics (`10` Codes, `<= 250` UTF-8 B, 4-Step Trim)

All 10 codes emit the sorted 5-key compact JSON envelope (`error_code`, `minimal_counterexample_inputs`, `node_id`, `suggested_ast_repair_op`, `violated_clause_idx`), `encode_bytelit`-escaped (`<= 24` UTF-8 B/val), `SPEC-002` §6 4-step UTF-8 trim, and enum-closed **`suggested_ast_repair_op <= 16` UTF-8 B**:

| `error_code` | `clause` | `suggested_ast_repair_op` | Trigger Condition |
| :--- | :---: | :--- | :--- |
| `EFFECT_TAPE_MISMATCH` | `3` | `rerecord_ect` | `--replay-tape` `(epoch, ord, tag, op, arg_b3)` mismatch (`RFC-003` §6.2) |
| `ECT_BAD_MAGIC` | `0` | `check_ect_hdr` | Missing/invalid `"AIONECT1"` or `"AIONECTE"` |
| `ECT_BAD_VERSION` | `0` | `rebuild_ect_v1` | `fmt_version` or `abi_version` != `0x0001_0000` |
| `ECT_HASH_MISMATCH` | `1` | `rerecord_ect` | `0xF8`, `0xF9`, `0xFA`, or `0xFB` `ct_eq_32` failure / truncation |
| `ECT_CAP_EXCEEDED` | `0` | `split_ect_run` | File `>512 MiB`, `R>4M`, or `payload>16 MiB` |
| `ECT_BAD_ORDINAL` | `1` | `fix_ect_ord` | `epoch_seq==0`, regression, gap, or `prev_ord == UINT64_MAX` |
| `ECT_EFFECT_NOT_ENABLED` | `2` | `widen_fx_mask` | Record `effect_tag` bit unset in `header.effect_mask` |
| `ECT_NONZERO_PAD` | `1` | `zero_pad_bytes` | Non-zero `align8` trailing pad or `reserved` byte |
| `ECT_VTABLE_UNLOCKED` | `0` | `lock_vt_ro` | Call dispatched without `cap_flags.LOCKED_RO` (`PROT_READ`) |
| `ECT_PATH_UNSAFE` | `0` | `use_safe_relpath` | Symlink, hardlink, `..` traversal, bad mode, or secret/host path |

---

## 8. Live Verification Evidence, WSL2 Constraints & Remaining Exit Gates

- **Live Container Verifications (`2026-12-25`, Round 3):**
  - **`clang++ 23.1.8 -std=c++23 -O2 -Wall -Wextra -Werror` (`/tmp/verify_ect_abi.cpp`):** `ECT_ABI_OK hdr=256 rec=80 ftr=64 vt=64 sub=128 ctx=64 drops=1`; all `offsetof`/`sizeof`/`alignof`/`is_standard_layout_v`/`is_trivially_copyable_v` checks, `mprotect(PROT_READ)` `AionClockCapV1` + `AionFfiCapV1` invocations (both caller-owned and DLL-allocated 5-tuple `out_alloc_*` paths), non-elidable alloc guards, and `pending_foreign_drops` pin across Step D passed.
  - **`rustc 1.101.0 --edition=2024 --crate-type=lib --emit=metadata -D unsafe_code -D unused_must_use` (`/tmp/verify_ect_shadow.rs`):** **`RUSTC_SHADOW_OK`** (`0` `unsafe`; `CapCtx<'e>`, `EctWriter<'e>`, `EctReader<'e>`, and `ForeignOwned<'lib, T>` verified `Send` (`T: Send`), `!Sync` (`PhantomData<core::cell::Cell<()>>`), and `!Copy` via `verify_bounds`, including consuming `EctWriter`/`EctReader::close(self)` and `ForeignOwned::drop_with(self, drop_fn, ctx)` with `core::ptr::fn_addr_eq`; negative compile-fail checks rejected `Sync` (`E0277`), `Copy` (`E0277`), and `_not_sync` removal (`E0283`)).
  - **`ESBMC 8.9.0` (`bitwuzla 0.9.0`, `prlimit --as=8589934592 --cpu=5 --nofile=128 --core=0 --fsize=67108864 --overflow-check --unsigned-overflow-check --multi-property`, `/tmp/verify_ect_esbmc.c`):** Caught and closed a real `prev_ord == UINT64_MAX` wrap bug; after guarding `prev_ord < UINT64_MAX`, **`27/27` properties passed (`VERIFICATION SUCCESSFUL`, total solver `0.062s`, avg `0.002s/property`, BMC `0.079s`, GOTO `0.437s`)**.
  - **`/opt/aion-venv/bin/python3` (`blake3`, `cbor2`, `llguidance`, `/tmp/verify_ect_py.py`):** Verified all `11/11` closed `op_id` `canon_arg_bytes` preimages + post-redaction `"<REDACTED>"` determinism + RFC 8949 §4.2.1 `0xFC` `cap_vtable_b3` key ordering & sensitivity (`3/3` distinct digests); 5-record multi-effect `.ect` (`744 B`, `hdr_b3=843596161256`, `cap_vt_b3=3b1fcd11a647`, `tape_b3=8487c0bba82c`) + `Tuple-CBOR` `"Ec"` `.aib` sidecar (`87 B`, `sidecar_b3=0fb46e9aa0f6`); **`8/8` negative tamper checks** failed closed (`bad_magic`, `trunc`, `nonzero_pad`, `payload_flip`, `hdr_flip`, `bad_version`, `cap_vt_mismatch`, `arg_digest` `out_cap` mismatch); **`1,000` records (`144,320 B`) encoded & `0xF9`-chained in `1.96 ms`**; **`10/10` Contract 9 diagnostics `<= 250 B` (`max=183 B`, all `repair_op <= 16 B`)**; `B2-obj` `json_schema` byte-by-byte `LLTokenizer("byte")` (`81` tok): **`p50=1.55 µs`, `p95=8.02 µs`, `p99=67.69 µs`**.
- **WSL2 Silicon Constraints:** Host validation enforces `AION_CUDA_TEST_MEM_CAP_MB=1536`, `nvcc -ccbin /usr/bin/g++-13 -arch=sm_120`, `llvm-mca -mcpu=znver4`, and `spirv-val --target-env spv1.5`. External-effect capture runs host-side only (zero VRAM overhead; GPU partition replay stays in `.art` `#34`).
- **Remaining Exit Gates (Macro-Phase B):** (1) Implement `aion-runtime` `AionCapCtxV1` + POSIX/Windows `SafeRelPath` `.ect` writer/reader and `ffi_quarantine` (`v0.2`); (2) integrate real `o200k_base`/`cl100k_base`/`Llama-3` `B2-obj` MCP latency gate (`p99 <= 100 µs/tok`); (3) register `0xF8..0xFB` as finalized (from reserved) in `docs/00_MASTER_CONTRACTS.md` and `RFC-003` §6.4.
