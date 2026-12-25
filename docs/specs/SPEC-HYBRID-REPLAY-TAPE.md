# SPEC-HYBRID-REPLAY-TAPE: Binary Hybrid Replay-Tape (`.art`) Format & Fuzz Runner

**Status:** Phase-A Specification (`#34` / `Task #34`, `pipeline:spec`, `semver:minor`, `milestone:v0.1`, governs `v0.4` hybrid execution)
**Target Crates:** `crates/aion-runtime`, `crates/aion-verify`, `crates/aion-ir`, `crates/aion-mcp`, `crates/aion-codegen-cpu`, `crates/aion-codegen-accel`.
**Governance:** Enforces Master Contracts `1–11` and `RFC-011` (`C1t_cc`, `B2-obj` MCP `json_schema`, `Tuple-CBOR` `.aib`, `ByteLit`, hybrid explicit `return`/`?`, `for_lanes` control-flow ban, Contract 11 cross-DLL isolation).
**Upstream / Siblings:** `SPEC-GPU-HYBRID` (`docs/brainstorms/04_gpu_hybrid_work_split.md`, spawned this card), `INFRA-001` (`docs/specs/INFRA-001_wave_conformance_runner.md`), `SPEC-STENCIL-FMT` (`docs/specs/SPEC-STENCIL-FMT.md`), `RFC-011`, `RFC-014`, `SPEC-RING-DMA-ABI` (`#33`), `SPEC-FLIGHT-RECORDER` (`#35`).
**Verifiers:** `/tmp/verify_hybrid_replay_tape.cpp`, `/tmp/verify_hybrid_replay_tape.py`, `/tmp/verify_tape_partition_esbmc.c`.

---

## 1. Purpose, Scope & Non-Goals

`SPEC-HYBRID-REPLAY-TAPE` defines the deterministic, content-addressed **binary replay-tape format (`.art`, magic `"AIONTAPE"`)** and **CI differential fuzz + sanitizer runner** for overlapping CPU `AVX-512` + CUDA `sm_120` execution (`SPEC-GPU-HYBRID`). It locks:

1. Exact little-endian `#[repr(C)]` plain-ABI records for `(epoch_seq, residency_tag, sat_bits, split_gpu_permille, chunk_ranges)` with zero padding drift.
2. Disjoint **`BLAKE3-256`** domain tags **`0xE0..0xE3`** chaining header, per-epoch frames, footer, and optional `.aib` `Tuple-CBOR` summary sidecars.
3. `--record-tape` and `--replay-partition=fixed` runtime laws disabling live clock/EMA drift (Contract 5).
4. Cross-DLL `AionAbiV1` streaming API, shadow-`rustc` SPSC mirrors, `SafeRelPath` hardened I/O, and zero-secret rules (Contracts 4, 10, 11).
5. The `aion-wave` CI fuzz + sanitizer lane (`TSan`, `ASan`/`UBSan`, `compute-sanitizer`, `nvcc sm_120`, `llvm-mca -mcpu=znver4`, `spirv-val`, `ESBMC`).

**Non-Goals:** General external-effect capture (`io.fs`/`io.net`/`clock.read`/`ffi.external` -> `RFC-003`), `:ring-dma` slot control headers (`SPEC-RING-DMA-ABI` `#33`), 8 B lock-free trap/fuel telemetry (`SPEC-FLIGHT-RECORDER` `#35`), or EMA/Schmitt formulas (`SPEC-GPU-HYBRID` §3.2/§7).

---

## 2. Binary Wire Layout (`.art`, Little-Endian, Zero Implicit Padding)

Every `.art` file is a strict contiguous byte sequence verified end-to-end against `fstat.st_size`:
`[AionTapeHeaderV1: 320 B] [EpochFrame_0 ... EpochFrame_{K-1}] [AionTapeFooterV1: 64 B]`, where each `EpochFrame_i` is `[AionTapeEpochRecV1: 64 B][AionTapeRangeV1 * range_count: range_count * 16 B]`. All integer fields are unsigned **little-endian**; reserved bytes MUST be `0` on write and rejected if non-zero on read. No `CRC32` appears anywhere in `.art` (Contract 1).

```mermaid
flowchart LR
    H["HeaderV1 (320 B)\n0xE0 header_blake3"] --> F0["EpochFrame 0\nRec (64 B) + Ranges (16*R B)\n0xE1 chain"]
    F0 --> FN["EpochFrame K-1\nRec (64 B) + Ranges (16*R B)\n0xE1 chain"]
    FN --> T["FooterV1 (64 B)\n0xE2 tape_blake3"]
    T -. "optional index" .-> S[".aib Tuple-CBOR\n0xE3 sidecar summary"]
```

### 2.1 `AionTapeHeaderV1` (`320 B`, `#[repr(C, align(64))]`)

| Offset | Size | Field | Type | Normative Law / Validation |
| :---: | :---: | :--- | :--- | :--- |
| `0` | `8` | `magic` | `[u8; 8]` | Exact ASCII `"AIONTAPE"` (`TAPE_BAD_MAGIC`) |
| `8` | `4` | `fmt_version` | `u32` | Exact `0x0001_0000` (`TAPE_BAD_VERSION`) |
| `12` | `4` | `abi_version` | `u32` | Exact `AionAbiV1` `0x0001_0000` (`TAPE_BAD_VERSION`) |
| `16` | `4` | `lang_epoch` | `u32` | `>= 1` (matches active capsule `:lang-epoch`) |
| `20` | `4` | `header_flags` | `u32` | `b0=FP_STRICT`, `b1=HAS_HW_CALIB`, `b2=STRICT_HW_MATCH`, `b3=HAS_CUDA_SM120`, `b4=HAS_PARTIALS_LOGGED`, `b5=SYNTHETIC_FUZZ`, `b6=HAS_POLICY_HASH`, `7..31=0`; **`b0==1 && b4==1` FORBIDDEN** (`TAPE_FP_MODE_MISMATCH`) |
| `24` | `4` | `fp_reassoc_max_ulp` | `u32` | If `b0==1`: MUST be `0` (`b4==0`); if `b0==0`: `0..=16` **AND** target capsule MUST hold valid Tier-1 `0xB1` receipt (`TAPE_FP_MODE_MISMATCH`) |
| `28` | `4` | `ring_depth` | `u32` | `>= 3` (`SPEC-GPU-HYBRID` §1) |
| `32` | `8` | `base_seed` | `u64` | Deterministic replay/fuzz seed |
| `40` | `4` | `max_ranges_per_epoch` | `u32` | `1..=65536` (`TAPE_CAP_EXCEEDED`) |
| `44` | `4` | `cuda_mem_cap_mb` | `u32` | `0` if `b3==0`, else `1..=1536` (`TAPE_CUDA_CAP_EXCEEDED`) |
| `48` | `16` | `reserved0` | `[u8; 16]` | MUST be all `0` |
| `64` | `32` | `contract_hash` | `[u8; 32]` | Target node `0xA1` digest |
| `96` | `32` | `oracle_hash` | `[u8; 32]` | Target node `0xA2` digest (or `0^32` if none) |
| `128` | `32` | `body_hash` | `[u8; 32]` | Target node `0xA3` digest |
| `160` | `32` | `policy_hash` | `[u8; 32]` | Target node `0xA4` digest (or `0^32` iff `b6==0`) |
| `192` | `32` | `hw_sig` | `[u8; 32]` | Boot hardware signature (or `0^32` iff `b5==1`) |
| `224` | `32` | `calib_blake3` | `[u8; 32]` | `0xC3` `AionCalibTable` digest iff `b1==1`, else `0^32` |
| `256` | `32` | `reserved1` | `[u8; 32]` | MUST be all `0` |
| `288` | `32` | `header_blake3` | `[u8; 32]` | `BLAKE3-256(0xE0 \|\| hdr[0..288])` (constant-time `ct_eq_32`) |

- **Proof-Gated `:fp` & Law 2 Header Law (Contracts 3 & 6, `SPEC-GPU-HYBRID` §8 Law 2):** Combining `b0==1 && b4==1` (`FP_STRICT` with `HAS_PARTIALS_LOGGED`) is **always rejected** (`TAPE_FP_MODE_MISMATCH`) because chunk pre-reduction is forbidden under `:fp :strict`. Whenever `b0==0` (`:fp :reassociative`, `fp_reassoc_max_ulp in 0..=16`), the 320 B wire layout is unchanged, and validators MUST verify a matching Tier-1 `:smt-proved` receipt `BLAKE3-256(0xB1 \|\| contract_hash \|\| body_hash \|\| u32_le(fp_reassoc_max_ulp) \|\| verifier_version)` in the target capsule's receipt store (`SPEC-001` §11); Tier-2 (`0xB2`/unproved) nodes MUST reject `b0==0` (`TAPE_FP_MODE_MISMATCH`).

### 2.2 `AionTapeEpochRecV1` (`64 B`, `#[repr(C, align(64))]`)

| Offset | Size | Field | Type | Normative Law / Validation |
| :---: | :---: | :--- | :--- | :--- |
| `0` | `8` | `epoch_seq` | `u64` | `>= 1`; strictly increasing (`epoch_seq_i > epoch_seq_{i-1}`) |
| `8` | `4` | `total_chunks` | `u32` | `0..=2_147_483_647` (`<= 2^31 - 1`) |
| `12` | `4` | `chunk_elems` | `u32` | `0` iff `total_chunks==0`; else `>0` and `% lcm(16,32) == 0` |
| `16` | `4` | `split_gpu_permille` | `u32` | `0..=1000` (active `:gpu-ratio` replayed verbatim) |
| `20` | `4` | `gpu_init_chunks` | `u32` | `0 <= gpu_init_chunks <= total_chunks` |
| `24` | `4` | `range_count` | `u32` | `<= max_ranges_per_epoch`; `0` iff `total_chunks==0` |
| `28` | `4` | `route_meta` | `u32` | `b0..1=residency_tag` (`0=ColdDisk,1=HostAoSoA,2=UnifiedShared,3=DeviceVRAM`), `b2=gpu_sat`, `b3=npu_sat`, `b4=CPU_ONLY`, `b5=GPU_SLAB_SOA32`, `b6=GPU_FAULT_RECOVERY`, `b7=SAT_FLIPPED`, `b8=REPLAY_STRICT_NO_REROUTE`, `b9..15=0`, `b16..23=slot_idx` (`epoch_seq % ring_depth` if `<=256`, else `0`), `b24..31=0` |
| `32` | `8` | `in_chunk_bytes` | `u64` | `0` iff `total_chunks==0`; else `>0`, `%4096==0`, `<=128 MiB` |
| `40` | `8` | `out_chunk_bytes` | `u64` | `0` iff `total_chunks==0`; else `>0`, `%4096==0`, `<=128 MiB` |
| `48` | `8` | `output_digest_lo64` | `u64` | Optional LE `[0..8]` of `BLAKE3(output_bytes)` (`0` if unlogged) |
| `56` | `4` | `status_code` | `u32` | Closed `AionStatus` `0..=7` (`SPEC-001` §10) |
| `60` | `4` | `reserved` | `u32` | MUST be `0` |

### 2.3 `AionTapeRangeV1` (`16 B`, `#[repr(C, align(16))]`) & Exact Cover Law

| Offset | Size | Field | Type | Normative Law / Validation |
| :---: | :---: | :--- | :--- | :--- |
| `0` | `4` | `chunk_start` | `u32` | Inclusive start; sorted ascending (`r[0].start==0`, `r[i].start==r[i-1].end`) |
| `4` | `4` | `chunk_end` | `u32` | Exclusive end (`start < end <= total_chunks`; `r[R-1].end==total_chunks`) |
| `8` | `4` | `owner_id` | `u32` | `0=GPU_SM120`, `1=CPU_AVX512_FALLBACK`, `0x10000..=0x1FFFF=CCD_WORKER_(id&0xFFFF)`, `0x20000=NPU_IREE` |
| `12` | `4` | `range_flags` | `u32` | `b0=SOA32_SLAB`, `b1=POISONED_RETRY`, `b2=TAIL_MASKED`, `b3=PARTIAL_LOGGED` (requires `header_flags.b4==1` and `b0==0`), `4..31=0` |

- **Disjoint, Gap-Free Invariant (`ESBMC`-proved):** Ranges MUST be canonicalized ascending by `chunk_start` before hashing/writing. On `GPU_FAULT_RECOVERY` epochs (`route_meta.b6==1`), `[0, gpu_init_chunks)` retains the original planned slab count in the epoch header while the tape records the **effective winning CPU fallback range** with `owner_id=1` and `range_flags.b1=1` (`POISONED_RETRY`), preserving a strict gap-free cover of `[0, total_chunks)`.

### 2.4 `AionTapeFooterV1` (`64 B`, `#[repr(C, align(64))]`)

| Offset | Size | Field | Type | Normative Law / Validation |
| :---: | :---: | :--- | :--- | :--- |
| `0` | `8` | `magic` | `[u8; 8]` | Exact ASCII `"AIONTEND"` (`TAPE_BAD_MAGIC`) |
| `8` | `8` | `epoch_count` | `u64` | Exact count `K` (`<= 1,048,576`, `TAPE_CAP_EXCEEDED`) |
| `16` | `8` | `total_range_count` | `u64` | Exact sum of `range_count` (`<= 16,777,216`) |
| `24` | `8` | `file_size_bytes` | `u64` | Exact byte length (`== fstat.st_size`, `<= 256 MiB`) |
| `32` | `32` | `tape_blake3` | `[u8; 32]` | `BLAKE3-256(0xE2 \|\| header_blake3 \|\| last_frame_hash \|\| u64_le(K) \|\| u64_le(total_ranges) \|\| u64_le(file_size))` |

*(If `epoch_count == 0`, `last_frame_hash = header_blake3` and `file_size_bytes == 384`.)*

---

## 3. `BLAKE3-256` Domain Tags (`0xE0..0xE3`), `.aib` Sidecar & MCP `B2-obj`

Disjoint from `0xA1..0xA4` (split AST), `0xB1..0xB5` (receipts), `0xC0..0xC4` (`SPEC-STENCIL-FMT`), and `0xD0..0xD1` (`RFC-004`):

| Tag | Artifact | Exact Input Preimage (Raw Binary Bytes, LE Integers) |
| :---: | :--- | :--- |
| `0xE0` | `AionTapeHeaderV1.header_blake3` | `0xE0 \|\| hdr[0..288]` |
| `0xE1` | Rolling `frame_hash_i` | `0xE1 \|\| prev_hash[32] \|\| rec_le[0..64] \|\| ranges_le[0..R*16]` (`prev_hash_0 = header_blake3`) |
| `0xE2` | `AionTapeFooterV1.tape_blake3` | `0xE2 \|\| header_blake3[32] \|\| last_frame_hash[32] \|\| u64_le(K) \|\| u64_le(total_R) \|\| u64_le(file_bytes)` |
| `0xE3` | Optional `.aib` summary sidecar | `0xE3 \|\| cbor_canonical(["Tp", fmt_ver, lang_epoch, base_seed, K, total_R, file_bytes, hdr_b3, tape_b3, [status_ok, status_err]])` |

- **Codec Alignment (`RFC-011`):** Canonical `.aion` (`C1t_cc`) NEVER embeds raw `.art` or CBOR payloads. Optional CI index sidecars use RFC 8949 deterministic **`Tuple-CBOR` (`.aib`)** (`canonical=True`, native `bstr` for `hdr_b3`/`tape_b3`, no indefinite lengths/duplicate keys, blob `<= 64 MiB`, depth `<= 64`). Tag **`"Tp"`** avoids collision with the canonical `Tuple-CBOR` expression tag **`"Rt"`** (`return e;`, `RFC-011` §3 / `RFC-013` §5.2), matching how `RFC-011`/`RFC-013` separate `"Co"` vs `"Cn"` and `"ro"` vs `"rt"`. Any MCP tool configuring or querying replay runs MUST use **`B2-obj` relaxed-string `json_schema`** (`additionalProperties: false`, zero `prefixItems`, unconstrained `{"type":"string"}` + post-parse `aion-ir` validation per Contract 2 / `RFC-011` §2.2). Any redacted bytes in Contract 9 diagnostics follow the canonical **`ByteLit`** escape matrix (`RFC-011` §1.2).

---

## 4. Runtime Integration: `--record-tape` & `--replay-partition=fixed`

1. **Recording (`--record-tape=<safe_rel.art>`):** Sets `AionHostCaps.flags |= HAS_RECORD_TAPE (1 << 4)` (`SPEC-001` §10). Opening validates header invariants (§2.1): rejects `b0==1 && b4==1`, requires a matching Tier-1 `0xB1` receipt whenever `b0==0` (Contracts 3 & 6), and forbids `range_flags.b3==1` when `b0==1` (`TAPE_FP_MODE_MISMATCH`). At the end of `Stage N-2` (after `pending_workers == 0 && ev_gpu_done == cudaSuccess` or `POISONED` CPU fallback completes), the single owning thread sorts claimed `AionTapeRangeV1` tuples ascending by `chunk_start`, validates the exact cover, updates the `0xE1` rolling hash, and appends the frame. **Live write uses a staging temp file** (`O_CREAT|O_EXCL|O_NOFOLLOW`) finalized with Footer `0xE2`, `fsync`, and atomic `rename` on clean close.
2. **Fixed Replay (`--replay-partition=fixed --replay-tape=<safe_rel.art>`):**
   - **Pre-Flight Gate:** Verify `0xE0`, `0xE2`, `file_size == fstat.st_size`, `contract_hash`/`body_hash` match target capsule, `lang_epoch` compatibility, **reject `header_flags.b0==1 && header_flags.b4==1`** (Law 2; also reject any `range_flags.b3==1` when `b0==1`), **require a matching Tier-1 `:smt-proved` `0xB1` receipt** (`BLAKE3-256(0xB1 || contract_hash || body_hash || u32_le(fp_reassoc_max_ulp) || verifier_version)`) on the target capsule **whenever `b0==0`** (forbidding `:reassociative` on Tier-2 `0xB2`/unproved nodes per Contracts 3 & 6), verify `header_flags.FP_STRICT` & `fp_reassoc_max_ulp` match (**never silently downgrade `:strict` to `:reassociative`**; `TAPE_FP_MODE_MISMATCH`), and `cuda_mem_cap_mb <= 1536`. On `hw_sig` mismatch: warn when `STRICT_HW_MATCH==0`, fail closed when `STRICT_HW_MATCH==1` (`TAPE_HW_SIG_MISMATCH`).
   - **Deterministic Execution (Contract 5):** Disables EMA adaptation, live clock feedback, and dynamic Schmitt saturation flipping. Replays recorded `split_gpu_permille`, `gpu_init_chunks`, `residency_tag`, `sat_bits`, and exact `chunk_ranges` verbatim. On `GPU_FAULT_RECOVERY` (`b6==1`), dispatches `POISONED_RETRY` ranges directly on `x86-avx512` without re-injecting CUDA faults.
   - **`:fp :strict` Law 2 Parity:** Under `b0=FP_STRICT`, chunk-level pre-reduction stays **forbidden**; `Stage N-2` executes the identical left-to-right scalar fold over `a[0..n-1]` initialized at `acc = a[0]` (`n==0` identities: `+0.0f`/`1.0f`/`+Inf`/`-Inf`). When `output_digest_lo64 != 0`, assert equality after epoch completion (mismatch triggers Contract 9 diagnostic + reproducer save).
   - **Mid-Stream Tamper/Truncation:** Any `0xE1`/`0xE2` mismatch or short read aborts playback immediately (`TAPE_HASH_MISMATCH`) with zero partial output committed.

---

## 5. Cross-DLL `AionAbiV1`, Shadow-`rustc` Mirror & `SafeRelPath` I/O

### 5.1 Plain-C Capsule API (`Contract 11`, Zero STL / Exceptions / `repr(Rust)`)
```c
extern "C" AionStatus aion_tape_writer_open_v1(const char* rel_path, const AionTapeHeaderV1* hdr, void** out_ctx, AionDropFn* out_drop);
extern "C" AionStatus aion_tape_writer_append_v1(void* ctx, const AionTapeEpochRecV1* rec, const AionTapeRangeV1* ranges_sorted);
extern "C" AionStatus aion_tape_writer_close_v1(void* ctx, AionTapeFooterV1* out_footer);
extern "C" AionStatus aion_tape_reader_open_v1(const char* rel_path, const AionHostCaps* caps, AionTapeHeaderV1* out_hdr, void** out_ctx, AionDropFn* out_drop);
extern "C" AionStatus aion_tape_reader_next_v1(void* ctx, AionTapeEpochRecV1* out_rec, AionTapeRangeV1* out_ranges, uint32_t out_cap, uint32_t* out_count);
extern "C" AionStatus aion_tape_reader_close_v1(void* ctx, AionTapeFooterV1* out_footer);
```
- **Ownership, `close_v1` & Error-Path Cleanup Laws:** `ranges_sorted`/`out_ranges` are **caller-owned** `(ptr, cap, out_count)` buffers (`aion_tape_reader_next_v1` returns `ERR_OOB` without advancing the cursor if `out_cap < rec.range_count`). For DLL-allocated `ctx` (zero cross-CRT heap mixing):
  - **`open_v1`:** On `AION_OK`, populates non-null `*out_ctx` and `*out_drop`. On any error, sets `*out_ctx = NULL`, `*out_drop = NULL`, and releases any partial state inside the DLL before returning (**caller MUST NOT call `out_drop`**).
  - **`close_v1`:** Finalizes I/O (writer: writes `0xE2` footer, `fsync`, atomic `rename` on success or unlinks staging temp file on failure; reader: checks `0xE2` footer and closes descriptor) and marks `ctx` closed **without freeing `ctx`**. Subsequent `append_v1`/`next_v1`/`close_v1` calls return `ERR_INVALID_ARG`.
  - **Single `(*out_drop)` Call:** After a successful `open_v1`, caller MUST invoke `(*out_drop)(ctx, ctx, 0, 0)` **exactly once** to free `ctx` on the allocating DLL's CRT heap — including after failed `append_v1`/`next_v1`/`close_v1` calls, and never twice. The DLL ignores `size=0, align=0`, reads its own layout from `ctx`'s internal header, and treats `ptr==NULL` as a safe no-op.
- **Trampolines & Shadow-`rustc` Mirror (`Contract 4`):** Third-party boundaries wrap C++ `noexcept`/`catch(...)` and Win64 SEH `__try`/`__except` -> `AionStatus::ERR_TRAPPED_EXC`, preserve `MXCSR FTZ=0, DAZ=0`, and emit `VZEROUPPER` strictly at third-party/driver transitions. The atomic **Epoch Quiescent Counter** (`RFC-014` §6.3) increments before entry and decrements in the **caller-side trampoline AFTER return**. `TapeWriter<'ep>` and `TapeReader<'ep>` are `Send`, `!Sync`, `!Copy`, non-escaping true-linear handles (`ForeignOwned<'lib, _>` binding `(ctx, drop_fn)`, verified via `rustc --emit=metadata --edition=2024 -D unsafe_code`) enforcing `close_v1` followed by one `(*out_drop)(ctx, ctx, 0, 0)` on every exit; `append` takes immutable `&[AionTapeRangeV1]` strictly **after** `ClaimGuard<'ep, T, P>` drops and `pending_workers == 0`.

### 5.2 Hard Static DoS Caps, `SafeRelPath` & Zero-Secret Law (`Contract 10`)

| Cap / Control | Hard Limit / Rule | Error Code |
| :--- | :--- | :--- |
| Max `.art` file size | `268,435,456 B` (`256 MiB`); checked pre-alloc and post-`fstat` | `TAPE_CAP_EXCEEDED` |
| Max epochs / tape | `1,048,576` (`K`) | `TAPE_CAP_EXCEEDED` |
| Max ranges / epoch / total | `65,536` per epoch; `16,777,216` total | `TAPE_CAP_EXCEEDED` |
| Max single frame payload | `64 + 65536 * 16 = 1,048,640 B` (`~1 MiB`, checked `u64` math) | `TAPE_CAP_EXCEEDED` |
| Max `in`/`out_chunk_bytes` | `0` (if `total_chunks==0`) or `>0 && %4096==0 && <=128 MiB` | `TAPE_BAD_STRIDE` |
| POSIX safe open | `openat2(O_NOFOLLOW, RESOLVE_BENEATH \| RESOLVE_NO_SYMLINKS)` (macOS: component walk + `O_NOFOLLOW`); `fstat`: `S_ISREG && st_nlink == 1`, mode `0700`/`0600`, uid match; `io_uring` -> `pread`/`pwrite` | `TAPE_PATH_UNSAFE` |
| Windows safe open | `CreateFileW` + `FILE_FLAG_OPEN_REPARSE_POINT` relative to verified dir handle; `GetFileInformationByHandle`: non-reparse, `nNumberOfLinks == 1`; IOCP fallback | `TAPE_PATH_UNSAFE` |
| Zero secret leaks | Raw input/output payloads, credentials, env vars, and host absolute paths are **forbidden** in `.art`, `.aib`, and `<= 250 B` diagnostics | `TAPE_PATH_UNSAFE` |

*(No AST/kernel emitted for replay fuzz harnesses may violate `RFC-011` caps: AST depth `<=64`, tokens `<=2048`, `unroll<=16`, hybrid explicit `return`, `?`/`break`/`continue` banned inside `for_lanes`.)*

---

## 6. CI Differential Fuzz & Sanitizer Runner (`aion-wave` Lane)

All lanes execute under `INFRA-001` §3.2 scrubbed `env -i` (`SOURCE_DATE_EPOCH=1704067200`, `TZ=UTC`, `LC_ALL=C.UTF-8`, `AION_CUDA_TEST_MEM_CAP_MB=1536`, deterministic `AION_WAVE_SEED`).

| Lane | Exact Command / Tooling Constraints | Resource Cap | Pass Gate |
| :--- | :--- | :--- | :--- |
| **`replay_unit_abi`** | `clang++ 23.1.8 -std=c++23 -O2 -Wall -Wextra -Werror` | `compile_link` (`prlimit --as=8G`) | `sizeof`/`alignof`/`offsetof` + `is_standard_layout_v`/`is_trivially_copyable_v` exact |
| **`replay_tsan`** | `clang++ 23.1.8 -std=c++23 -O2 -fsanitize=thread -Wall -Wextra -Werror` | `prlimit --cpu=30`, RSS `4 GiB` | `0` TSan races across dual-cursor + SPSC writer; `owner_hits[c]==1` |
| **`replay_asan_fuzz`** | `libFuzzer` + `ASan`/`UBSan` (`>=100,000` cases vs `:scalar-oracle`, **zero `[[assume]]`**) | `fuzz_tier2` (no `--as`, `hard_rss_limit_mb=4096`) | `0` ULP `:strict` (incl. `-0.0f`, subnormals, `±Inf`, `NaN`); replays `.art` bit-identical |
| **`replay_cuda_sm120`** | `nvcc -ccbin /usr/bin/g++-13 -arch=sm_120 -std=c++20 -O3 --fmad=false --ftz=false --prec-div=true --prec-sqrt=true` + `compute-sanitizer --tool memcheck\|racecheck\|initcheck` | `AION_CUDA_TEST_MEM_CAP_MB=1536`, `.gpu_sm120.lock` | `0` sanitizer errors; VRAM leak `<= 1 MiB`; exit `32` if cap exceeded |
| **`replay_znver4_mca`** | `llvm-mca -mcpu=znver4 -iterations=100 -timeline=false` | `compile_link` | Zero spill loops in CPU transcoder / replay-hook hot path |
| **`replay_spirv_static`** | `slangc` + `spirv-val --target-env spv1.5` (`NoContraction`/`DenormPreserve`) | `compile_link` | Valid SPIR-V static gate (no WSL2 hardware Vulkan claim) |
| **`replay_esbmc`** | `prlimit --as=8589934592 --cpu=1 --nofile=128 --core=0 --fsize=67108864 -- esbmc --output-goto <cap.goto> (cached) && esbmc --binary <cap.goto> --bitwuzla --floatbv --overflow-check --unsigned-overflow-check` | `8 GiB` AS, `300 ms`/node | `0` overflows/OOB; gap-free exact cover proved |

- **Mandatory Fuzz Vector Matrix (`SPEC-GPU-HYBRID` §8 Law 3):** `N ∈ {0, 1, 7, 15, 16, 17, 31, 32, 33, 63, 64, 65, 1023, 1024, 1025, 65536}`, `split_gpu_permille ∈ {0, 1, 500, 999, 1000}`, forced saturation flips, `GPU_FAULT_RECOVERY` retries, `±0.0f`, min/max subnormals, `±Inf`, and canonicalized quiet `NaN`s. Any failure shrinks deterministically and persists `receipts/repro_<blake3>.art` + `<= 250 B` JSON diagnostic.
- **Zero Tier-2 `[[assume]]` Gate (Contract 6):** Static scan rejects any Tier-2 (`:fuzz-sanitized`) replay/parser/kernel emission containing `[[assume`, `__builtin_assume`, or `__restrict` (`EXIT_UNPROVED_ASSUME = 41`).

---

## 7. Contract 9 Diagnostics (`12` Codes, `<= 250` UTF-8 B)

Envelope uses the 5 closed keys (`error_code`, `minimal_counterexample_inputs`, `node_id`, `suggested_ast_repair_op`, `violated_clause_idx`), sorted compact JSON, `encode_bytelit` sanitization (values `<= 24` UTF-8 B, zero host paths/raw driver walls), `SPEC-002` §6 4-step UTF-8-byte trimming (`node_id[:8]` at step 4), and enum-closed **`suggested_ast_repair_op <= 16` UTF-8 B**:

| `error_code` | `clause` | `suggested_ast_repair_op` (`<=16 B`) | Trigger Condition |
| :--- | :---: | :--- | :--- |
| `TAPE_BAD_MAGIC` | `0` | `check_tape_hdr` | Missing/invalid `"AIONTAPE"` or `"AIONTEND"` |
| `TAPE_BAD_VERSION` | `0` | `rebuild_tape_v1` | `fmt_version` or `abi_version` != `0x0001_0000` |
| `TAPE_HASH_MISMATCH` | `1` | `rerecord_tape` | `0xE0`, `0xE1`, `0xE2`, or `0xE3` `ct_eq_32` failure / truncation |
| `TAPE_CAP_EXCEEDED` | `0` | `split_tape_run` | File `>256 MiB`, `K>1M`, `R>65536`, total `>16M`, or `reserved!=0` |
| `TAPE_BAD_EPOCH_SEQ` | `1` | `sort_epoch_seq` | `epoch_seq==0` or non-increasing across frames |
| `TAPE_BAD_PARTITION` | `2` | `fix_chunk_range` | Gap, overlap, unsorted `chunk_start`, or `end>total_chunks` |
| `TAPE_BAD_OWNER_TAG` | `2` | `fix_owner_id` | Invalid `owner_id` or unknown `range_flags` bit |
| `TAPE_BAD_STRIDE` | `1` | `align_4096_bytes` | Non-zero stride `%4096!=0`, `>128 MiB`, or bad `chunk_elems` |
| `TAPE_FP_MODE_MISMATCH` | `0` | `match_fp_strict` | `FP_STRICT`/ULP mismatch, `b0==1 && (b4==1 \|\| rng.b3==1)`, or `b0==0` without valid Tier-1 `0xB1` receipt |
| `TAPE_HW_SIG_MISMATCH` | `0` | `rebind_hw_sig` | `STRICT_HW_MATCH==1` and `hw_sig` differs |
| `TAPE_CUDA_CAP_EXCEEDED` | `0` | `cap_cuda_1536` | `cuda_mem_cap_mb > 1536` or `b3==0 && cap!=0` |
| `TAPE_PATH_UNSAFE` | `0` | `use_safe_relpath` | Symlink, hardlink, `..` traversal, bad mode, or secret path |

---

## 8. Live Verification Evidence & Remaining Exit Gates

- **Live Container Verifications (`2026-12-25`, `/tmp/verify_hybrid_replay_tape.{cpp,py}`, `/tmp/verify_tape_partition_esbmc.c`):**
  - **`clang++ 23.1.8 -std=c++23 -O2 -Wall -Wextra -Werror`:** `ABI_OK hdr=320 rec=64 rng=16 ftr=64`; all `offsetof`/`sizeof`/`alignof`/`std::is_standard_layout_v`/`std::is_trivially_copyable_v` assertions and partition negative tests (`gap`, `overlap`, `bad_owner`, `bad_flags`, `N=0` non-empty) passed.
  - **`/opt/aion-venv/bin/python3` (`blake3`, `cbor2`):** 2-epoch `.art` (`header_flags=0x69`, `cuda_mem_cap_mb=1536`, `560 B`, `hdr_b3=4d6c47aa7d43`, `tape_b3=ef8f0b849161`) + canonical `Tuple-CBOR` `.aib` summary (tag `"Tp"`, `91 B`, `sidecar_b3=16a23bbb0d52`) + FP-mode/Law-2/`0xB1` receipt gate checks; **`12/12`** Contract 9 diagnostics verified `<= 250 B` (**`max=228 B`**, step-4 **`161 B`**, all `repair_op <= 16 B`); **`1,000` epochs encoded & `0xE1`-hashed in `1.10 ms`**.
  - **`ESBMC 8.9.0` (`prlimit --as=8589934592 --cpu=1 --nofile=128 --core=0 --fsize=67108864 --overflow-check --unwind 5`):** `validate_partition` proved **`21/21` properties passed (`VERIFICATION SUCCESSFUL`)**, asserting `contiguous_no_gap_overlap` and `exact_chunk_cover`.
- **Remaining Exit Gates (Macro-Phase B):** (1) Implement `aion-runtime` writer/reader + `SafeRelPath` POSIX/Windows backend (`v0.4`); (2) integrate `replay_tsan` + `replay_cuda_sm120` (`compute-sanitizer`, `1536 MiB` cap) + `>=100k` `libFuzzer` corpus in `aion-wave` (`v0.4`); (3) verify persistent `ESBMC` `.goto` worker `<= 300 ms`/node (`v0.2`); (4) register `0xE0..0xE3` in `docs/00_MASTER_CONTRACTS.md` index alongside `RFC-003` general capability replay (`v0.2`).
