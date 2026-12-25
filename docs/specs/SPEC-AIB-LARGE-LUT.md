# SPEC-AIB-LARGE-LUT: Externalized `Tuple-CBOR` LUT References, Streaming & GPU Staging

**Status:** Phase-A Specification (`Task #39`, `pipeline:spec`, `semver:minor`, `milestone:v0.4`)
**Target Crates:** `crates/aion-ir`, `crates/aion-runtime`, `crates/aion-codegen-cpu`, `crates/aion-codegen-accel`, `crates/aion-verify`, `crates/aion-mcp`
**Contracts:** Enforces Contracts **1** (`0xA1..0xA4`), **2** (`B2-obj` MCP), **3** (`:fp :strict`, `AoSoA`), **4** (`:ring-dma`, shadow `rustc`), **5** (`pure`), **6** (Tier-1/2 proofs), **7** (read-only capsules), **8** (`AION_CUDA_TEST_MEM_CAP_MB=1536`), **9** (`<= 250` B JSON), **10** (DoS bounds & safe open), **11** (`AionAbiV1` cross-DLL/CRT).
**Upstream / Siblings:** `RFC-011` (`C1t_cc`/`B2-obj`/`.aib`/`ByteLit`), `RFC-012` (`ConstDecl`/`aib_ref`), `SPEC-RING-DMA-ABI` (`#33`), `SPEC-GPU-HYBRID` (`#23`), `SPEC-001` §4/§10, `SPEC-002` §1/§2.2/§6.
**Verifiers:** `/tmp/verify_aib_lut_abi.cpp` (`clang++ 23.1.8`), inline Python `cbor2`/`blake3` benchmarks (§8.1).

---

## 1. Scope, Wire Boundary & Non-Goals

`RFC-012` §2.3 introduces `aib_ref` (`@aib(path, blake3_hex)`) for `ConstDecl` tables exceeding inline caps (`> 2048` tokens, `> 32 KiB`/node, `> 32 KiB`/line, `> 512` lines/node, or `ByteLit > 4096 B` decoded) up to **`64 MiB`** (`67,108,864 B`). This spec defines the binary sidecar container (`AIBL` v1 alongside flat canonical `Tuple-CBOR`), bounded-RAM streaming verification, cross-platform safe open, immutable caching, and async GPU staging (`__constant__` / `__ldg` / UBO / SSBO) over `:ring-dma`.

1. **Additive `semver:minor` Boundary (`SPEC-002` §1):** Keeps `RFC-011` §2.3's frozen `11` node `k`, `28` expr tags, and `58` top-level keys (`"md":"max_depth"` per `RFC-013`) unchanged. `aib_ref` (`["Ab",p,h]` / `{"k":"Ab","p":p,"h":h}`) remains valid solely as `ConstDecl.va`. Any post-freeze change to `0xA1` pinning or `aib_ref` wire shape requires `semver:major` + human `/approve`.
2. **Unified File-Addressed Digest Law:** For **both** flat `Tuple-CBOR` (Mode 0) and chunked `AIBL` v1 (Mode 1), `aib_ref.h` **ALWAYS equals `BLAKE3-256(entire_aib_file_bytes)`**, keeping content-addressed storage and `RFC-012` §2.3 verification uniform.
3. **Hard Ceilings (Contracts 8, 10):** Strict total file size `<= 64 MiB` (`67,108,864 B`, **including** header, directory, and alignment gap) so the `fstat` pre-DOM gate is absolute; `ArrayLen <= 65536` per array dimension (`Struct`/nested arrays up to `64 MiB`), `chunk_bytes_raw` pow2 in `4 KiB .. 1 MiB` (default `256 KiB`), `compression_ratio <= 16:1`, streaming host scratch `<= 2 × chunk_bytes_raw` (`512 KiB` default).
4. **Non-Goals:** Mutable globals (permanently banned), `> 64 MiB` cold datasets (`ColdDisk` `DiskSpan` transcoders / `RFC-007`), boot-time `const_slot` patching (`RFC-014`), and `MiniModelNode` quantized weights (IREE).

---

## 2. `aib_ref` Wire Forms, `0xA1` Pinning & Cross-Platform Safe Open

| Surface | Canonical `aib_ref` Representation | Notes |
| :--- | :--- | :--- |
| **`C1t_cc` / `C2t_cc` (`.aion`)** | `const dsp.big_lut:Array<f32,16384>=@aib("luts/big.aib","<64-hex>");` | `SafeRelPath` + `HexBytes32` (`RFC-011` §1.1) |
| **`B2` (internal IPC)** | `["Ab","luts/big.aib","<64-hex>"]` | Non-masked IPC only (`RFC-012` §4) |
| **`B2-obj` (MCP `json_schema`)** | `{"k":"Ab","p":"luts/big.aib","h":"<64-hex>"}` | Unconstrained `type: string` + `aion-ir` post-parse check |
| **`0xA1` CBOR hash input** | `{"k":"Ab","h":"<64-hex>"}` | **Excludes `p`**; relocating sidecar preserves `0xA1` |

- **Reachability-Partitioned Hashing (`RFC-012` §5.1):** A 1-bit flip in the `.aib` file changes `BLAKE3-256(file_bytes) != h`, failing verification closed (`AIB_DIGEST_MISMATCH`). Updating `h` invalidates `ConstDecl.0xA1` and only those caller partitions (`0xA1`/`0xA2`/`0xA3`) that transitively reference the `ConstDecl`, plus dependent `0xB1`/`0xB2` receipts. Body-only LUT swaps preserve caller `0xA1` and `0xA2` bit-identically.
- **Cross-Platform Safe File Open (`RFC-011` §1.2, `AIB_UNSAFE_PATH`):**
  - Validate `p` matches `SafeRelPath` (`\A(?!\.{1,2}(?:/|\Z))[A-Za-z0-9._-]+(/(?!\.{1,2}(?:/|\Z))[A-Za-z0-9._-]+)*\Z`, `1..256` UTF-8 B, POSIX `/`, no leading `/`, `\`, NUL, or `.`/`..` segments).
  - **POSIX / Linux:** `openat2(dirfd, p, {flags: O_RDONLY|O_NOFOLLOW|O_CLOEXEC, resolve: RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS})` (macOS: `O_NOFOLLOW` + per-component `openat` walk) + post-open `fstat` asserting **`S_ISREG(st_mode) && st_nlink == 1`**, file mode `<= 0600` (dir `0700`) owned by uid.
  - **Windows:** `CreateFileW` with `GENERIC_READ`, `FILE_SHARE_READ`, `FILE_FLAG_OPEN_REPARSE_POINT` + `GetFileInformationByHandle` asserting regular non-reparse file and `nNumberOfLinks == 1`.
  - **Pre-DOM Size Gate:** Reject `st_size == 0` or `st_size > 67_108_864` (`64 MiB`) **before** allocating any read buffer or creating an `mmap` mapping.
- **Secret-Leak Ban:** Credentials, env vars, tokens, and host absolute paths are **forbidden** inside `.aib` payloads, headers, `aib_ref.p`, and Contract 9 counterexamples. Raw CBOR inside `.aion` source files is prohibited.

---

## 3. Dual `.aib` Container Formats: Flat `Tuple-CBOR` & Chunked `AIBL` v1

Mode detection is unambiguous in `O(1)` before parsing:
- **Mode 1 (`AIBL` v1):** `file_len >= 128 && file[0..8] == b"AIONLUT1"` (byte `0` is `0x41`, a 1-byte CBOR `bstr` header — never a valid `ConstVal` wrapper; live-verified vs `Tuple-CBOR` `["b", h'..']` starting `0x82` and `{"k":"AL",..}` starting `0xa3`).
- **Mode 0 (Flat Canonical `Tuple-CBOR`):** All other `.aib` files. Recommended for LUTs `<= 1 MiB` (or non-streaming decode). Decoded strictly as RFC 8949 `canonical=True` (length-first map sort, native `bstr`, **no** indefinite-length items, **no** duplicate keys, depth `<= 64`, array `<= 65536`, map `<= 64`).

### 3.1 `AionAibLutHdrV1` (`128 B`, `#[repr(C, align(64))]`, Little-Endian, Zero Padding)

| Offset | Size | Field | Type | Invariant |
| :---: | :---: | :--- | :--- | :--- |
| `0` | `8` | `magic` | `[u8; 8]` | Exact bytes `b"AIONLUT1"` |
| `8` | `4` | `header_ver` | `u32` | Exact `1` |
| `12` | `4` | `codec` | `u32` | `0=RAW_LE_POD`, `1=TUPLE_CBOR_CHUNK`, `2=LZ4_RAW_LE_POD` |
| `16` | `4` | `elem_type_id` | `u32` | `1..13` scalars (`u8..u64,i8..i64,f16,bf16,f32,f64,bool`), `14=Struct/POD` |
| `20` | `4` | `elem_size_bytes` | `u32` | `1..=67_108_864`; MUST equal `sizeof(ConstDecl.ty.elem)` (or `sizeof(ty)` if non-`Array`) |
| `24` | `4` | `elem_align_bytes` | `u32` | pow2 in `1..=4096`; MUST match `eff_align` (`RFC-012` §2.1) |
| `28` | `4` | `flags` | `u32` | `b0=FP_STRICT` (req `1`), `b1=HAS_MERKLE_DIR` (req `1`), `b2=ALLOW_MMAP_RO`, `b3=GPU_PREFER_LDG`, `b4=GPU_PREFER_SSBO`, `5..31=0` |
| `32` | `8` | `elem_count` | `u64` | `1..=65536` for `Array<T,N>`, else `1`; checked `elem_count * elem_size_bytes == total_bytes_raw` |
| `40` | `4` | `chunk_count` | `u32` | `1..=16384` |
| `44` | `4` | `chunk_bytes_raw` | `u32` | pow2 in `4096..=1_048_576` (default `262144` = `256 KiB`) |
| `48` | `8` | `total_bytes_raw` | `u64` | `1..=67_108_864` (`<= 64 MiB` uncompressed; `data_offset + total_bytes_stored <= 64 MiB`) |
| `56` | `8` | `total_bytes_stored` | `u64` | Exact `file_len - data_offset` (`<= 67_108_864`) |
| `64` | `32` | `payload_blake3` | `[u8; 32]` | `BLAKE3-256(raw_c0)` if `chunk_count==1 && codec==0`, else `BLAKE3-256(h_raw_0 \|\| .. \|\| h_raw_{C-1})` |
| `96` | `8` | `dir_offset` | `u64` | Exact `128` (`sizeof(AionAibLutHdrV1)`) |
| `104` | `8` | `data_offset` | `u64` | `align_up(128 + 64 * chunk_count, 4096)` if `b2=1`, else `128 + 64 * chunk_count`; gap bytes MUST be `0` |
| `112` | `8` | `type_hash_prefix` | `u64` | First 8 B (LE) of `BLAKE3-256(0xA1 \|\| cbor_canonical(ConstDecl.ty))` |
| `120` | `8` | `reserved` | `[u8; 8]` | MUST be `[0; 8]` |

### 3.2 `AionAibChunkEntryV1` (`64 B`, `#[repr(C, align(64))]`, Little-Endian, Zero Padding)

| Offset | Size | Field | Type | Invariant |
| :---: | :---: | :--- | :--- | :--- |
| `0` | `8` | `raw_offset` | `u64` | Exact `i * chunk_bytes_raw` (checked `u64` mul) |
| `8` | `8` | `stored_offset` | `u64` | Relative to `data_offset`; monotonic, contiguous, non-overlapping (`prev_off + prev_len`) |
| `16` | `4` | `raw_len` | `u32` | `1..=chunk_bytes_raw`; last chunk `total_bytes_raw - raw_offset` |
| `20` | `4` | `stored_len` | `u32` | `== raw_len` (`codec=0`), `1..=raw_len` (`codec=2`), `<= chunk_bytes_raw + 4096` (`codec=1`) |
| `24` | `4` | `chunk_flags` | `u32` | `b0=COMPRESSED` (`codec=2` only, `stored_len < raw_len`), `b1=CBOR_BSTR` (`codec=1`), `2..31=0` |
| `28` | `4` | `reserved` | `u32` | MUST be `0` |
| `32` | `32` | `chunk_blake3` | `[u8; 32]` | `BLAKE3-256` over **stored** chunk bytes at `[data_offset + stored_offset, +stored_len)` |

- **Compression & Anti-Zip-Bomb Policy (`codec=2`, `AIB_ZIP_BOMB_RATIO`):** Deterministic LZ4 block framing per chunk only (no external dictionaries, no multi-frame trailers). If compression does not shrink a chunk (`compressed_len >= raw_len`), writers **MUST** store it uncompressed (`chunk_flags.b0 = 0`, `stored_len == raw_len`). Readers verify **`raw_len <= 16 × stored_len`** when `b0 == 1`, verify **`chunk_blake3` BEFORE decompressing**, cap output strictly at `raw_len`, and require exact `decompressed_len == raw_len`.
- **`RAW_LE_POD` IEEE-754 Parity:** Floating-point elements (`f16`, `bf16`, `f32`, `f64`) encode exact little-endian IEEE-754 bit patterns (`-0.0`, subnormals, `±Inf`, NaN payloads preserved verbatim; zero host `libm`/rounding variance). `bool` bytes MUST be `0x00` or `0x01` only (`AIB_TYPE_LEN_MISMATCH` otherwise).

---

## 4. Bounded-RAM Streaming Decode, Verification & Residency FSM

```mermaid
stateDiagram-v2
    [*] --> UNLOADED
    UNLOADED --> OPENING: SafeRelPath + openat2/REPARSE + fstat <= 64 MiB
    OPENING --> VERIFYING: hdr/dir/gap/type_hash_prefix valid
    VERIFYING --> STAGING: chunk_blake3 OK -> (LZ4/CBOR cap) -> raw_hash -> dst
    STAGING --> READY: full_file_blake3 == aib_ref.h && payload_blake3 OK -> seal RO
    OPENING --> FAULTED: unsafe path / bad hdr / > 64 MiB
    VERIFYING --> FAULTED: chunk hash / zip-bomb / CBOR cap / type mismatch
    STAGING --> FAULTED: full-file mismatch / CUDA OOM / reset
    FAULTED --> UNLOADED: discard scratch/staging; release handle
    READY --> UNLOADED: ref_count==0 && quiescent drain -> evict/munmap/free
```

1. **Sequential Verify-Before-Expose Pipeline:** Stream chunks `0..chunk_count-1`, updating a single incremental `BLAKE3-256` hasher over every file byte (`header + dir + zero_gap + stored_chunks`). For each chunk: (a) read `stored_len` bytes into `scratch_in`; (b) verify `BLAKE3-256(scratch_in) == entry.chunk_blake3`; (c) decode (`RAW_LE_POD` zero-copy, `LZ4` capped to `raw_len`, or `TUPLE_CBOR_CHUNK` with depth `<= 64`, array `<= 65536`, map `<= 64`, no dup keys/indefinite items) into `scratch_out`; (d) validate `bool` `0/1` and `h_raw_i = BLAKE3-256(raw_bytes)`; (e) copy/DMA to destination staging buffer.
2. **Hard Host Scratch Bound:** Non-`mmap` streaming allocates at most **`2 × chunk_bytes_raw`** (`512 KiB` default, `<= 2 MiB` max) of temporary scratch RAM. Final `READY` publication occurs **only** after `full_file_blake3 == aib_ref.h` AND `merkle(h_raw_0..C-1) == hdr.payload_blake3` (eliminating TOCTOU/partial-data exposure).
3. **I/O Backends & Read-Only `mmap`:** Linux prefers `io_uring` (`IORING_OP_READ` fixed buffers, fallback `pread`); Windows uses IOCP overlapped reads (fallback `ReadFile`). `mmap(PROT_READ, MAP_PRIVATE)` is allowed **only** for `codec == 0` (`RAW_LE_POD`) when `flags.b2 == 1`, `data_offset % 4096 == 0`, and `elem_align_bytes <= 4096`; callers must handle truncated-file `fstat` re-check (no unverified mutable file mappings).
4. **Immutable Cache & Deduplication:** `READY` LUTs live inside a process-level read-only cache keyed by `(aib_ref.h, elem_type_id, elem_align_bytes)`. CPU slabs lock `PROT_READ` (`PAGE_READONLY` on Windows).
5. **Verification Semantics (Contract 6):** `ESBMC` (`prlimit --as=8589934592`, `300 ms`/node, `--overflow-check`) treats `ConstDecl` `.aib` payloads as concrete immutable constants and verifies `checked_mul(elem_count, elem_size_bytes)` and `dir_offset + chunk_count * 64`. **Tier-2 (`:fuzz-sanitized`) emits zero `[[assume]]`** — runtime LUT index checks (`idx < elem_count`) trap via `__builtin_trap()`.

---

## 5. Silicon Placement & Async GPU Staging over `:ring-dma`

Reconciles `RFC-012` §2.4 with `SPEC-RING-DMA-ABI` §4.2 & `SPEC-GPU-HYBRID` (zero `cudaHostAlloc`, zero `cudaHostAllocWriteCombined`, strict `AION_CUDA_TEST_MEM_CAP_MB=1536` coexistence):

| Target / Tier | Size & Access Criteria | Placement & Staging Mechanism | Verification / Constraint |
| :--- | :--- | :--- | :--- |
| **`HOST_RO` (`0`)** (`x86-avx512`/`avx2`) | Any `<= 64 MiB` | `PROT_READ` page-aligned slab (`eff_align >= 64 B` AVX-512 / `>= 32 B` AVX2 for `vmovaps`/`vmovdqa64`) | `llvm-mca -mcpu=znver4`; `mmap` RO or streamed |
| **`CUDA_CONST` (`1`)** (`cuda-sm120` Tier A) | Module cumulative **`<= 64 KiB`** AND uniform/warp-broadcast | `__constant__` symbol; `cudaMemcpyToSymbolAsync` on dedicated staging stream, fenced before launch | Excess or divergent gather **spills to Tier B** |
| **`CUDA_LDG` (`2`)** (`cuda-sm120` Tier B) | **`> 64 KiB .. 64 MiB`** OR divergent gather | `aion_cuda_alloc()` RO buffer (`const __restrict__` + `__ldg`, `128 B` `SoA-32`); chunked async H2D via `:ring-dma` | `nvcc -ccbin /usr/bin/g++-13 -arch=sm_120 --fmad=false --ftz=false`; cap `1536 MiB` |
| **`VK_PUSH` (`3`)** (`slang-spirv`) | `<= 128 B` | Push constants (guaranteed `maxPushConstantsSize`) | `spirv-val` (`llvmpipe` WSL2) |
| **`VK_UBO` (`4`)** (`slang-spirv`) | `<= 16 KiB` (gated `<= 64 KiB`) | Immutable read-only UBO (`maxUniformBufferRange`) | `spirv-val` (`llvmpipe` WSL2) |
| **`VK_SSBO` (`5`)** (`slang-spirv`) | `> UBO limit .. 64 MiB` | Immutable `STORAGE_BUFFER \| TRANSFER_DST`; timeline semaphore `timeline_val = epoch_seq` | `spirv-val` (`llvmpipe` WSL2) |

1. **Async `:ring-dma` Staging Protocol (`CUDA_LDG` / `VK_SSBO`):**
   - Stream verified raw chunks (default `256 KiB .. 4 MiB` windows, `% 4096 == 0`, `<= 128 MiB`) directly into OS-allocated pinned `in_pin[slot]` (`posix_memalign`/`mmap` + `cudaHostRegister` or `VirtualAlloc` + `VirtualLock`, **NEVER `cudaHostAlloc`** per `SPEC-RING-DMA-ABI` §4.1).
   - Queue `cudaMemcpyAsync(dev_ptr + raw_offset, in_pin_ptr, raw_len, H2D, staging_stream)` under `AionCudaCtxGuard` admission (`SPEC-RING-DMA-ABI` §5 step 1), recording `AionDmaFenceV1` (`sync_kind = 1`, `cudaEventDisableTiming`, `cudaStreamNonBlocking`). Do **NOT** flip `AionLutStagingDescV1.state` from `STAGING` (`3`) to `READY` (`4`) until both `full_file_blake3 == aib_ref.h` AND final H2D fence retires.
2. **VRAM Budget Guard & LRU Eviction (`AIB_VRAM_CAP_EXCEEDED`):**
   - Before `aion_cuda_alloc(byte_len)`, check `g->live_vram_bytes + byte_len <= AION_CUDA_TEST_MEM_CAP_MB * 1 MiB` (`1,610,612,736 B` on WSL2). On pressure, LRU-evict `EVICTABLE` (`flags.b1=1`) LUTs strictly when **`ref_count == 0`**, `active_epochs == 0`, and `pending_workers == 0` (via `AionCudaCtxGuard` admission, skipping `cudaFree` if `g->reset_epoch != desc->reset_epoch`). If budget remains insufficient, fail closed with `ERR_OOM` (`5`) or route via `@route` `fallback=x86-avx512`.
3. **Post-`cudaDeviceReset()` Recovery:** After a sticky CUDA fault advances `g->reset_epoch`, stale `dev_ptr` handles (`desc->reset_epoch != g->reset_epoch`) are dropped without `cudaFree` and re-staged lazily from intact `HOST_RO` / `.aib` file (or bypassed to `x86-avx512`).

---

## 6. `AionAbiV1` Cross-DLL Streaming API (Contract 11)

### 6.1 `AionLutStagingDescV1` (`64 B`, `#[repr(C, align(64))]`, Zero Padding)

| Offset | Size | Field | Type | Atomic / Invariant |
| :---: | :---: | :--- | :--- | :--- |
| `0` | `8` | `host_ptr` | `u64` | `PROT_READ` / `PAGE_READONLY` host slab or `0` if device-only |
| `8` | `8` | `dev_ptr` | `u64` | Immutable device buffer (`CUDA`/`Vulkan`) or `0` if host-only |
| `16` | `8` | `byte_len` | `u64` | `1..=67_108_864` (`total_bytes_raw`) |
| `24` | `8` | `elem_count` | `u64` | `1..=65536` (`Array<T,N>`) or `1` |
| `32` | `4` | `tier` | `u32` | `0=HOST_RO, 1=CUDA_CONST, 2=CUDA_LDG, 3=VK_PUSH, 4=VK_UBO, 5=VK_SSBO` |
| `36` | `4` | `state` | `u32` | `atomic_ref`: `0=UNLOADED, 1=OPENING, 2=VERIFYING, 3=STAGING, 4=READY, 5=FAULTED` |
| `40` | `4` | `ref_count` | `u32` | `atomic_ref`: pinned users; eviction/close requires `0` + quiescent |
| `44` | `4` | `reset_epoch` | `u32` | `atomic_ref`: `AionCudaCtxGuard.reset_epoch` snapshot at GPU upload |
| `48` | `4` | `elem_align` | `u32` | pow2 in `1..=4096` |
| `52` | `4` | `flags` | `u32` | `b0=FP_STRICT, b1=EVICTABLE, b2=DIVERGENT_GATHER, 3..31=0` |
| `56` | `8` | `reserved` | `[u8; 8]` | MUST be `[0; 8]` |

### 6.2 `extern "C"` Entry Points (`abi_version = 0x0001_0000`)

```c
AionStatus aion_lut_open_v1(const AionHostCaps* caps, const char* rel_path,
    const uint8_t expected_blake3[32], uint64_t expected_type_prefix,
    uint32_t target_tier, AionRingDesc* dma_ring,
    AionLutStagingDescV1** out_desc, void** out_ctx, AionDropFn* out_drop);
AionStatus aion_lut_stage_next_v1(AionLutStagingDescV1* desc, void* ctx,
    uint32_t* out_done, AionDmaFenceV1* out_fence);
AionStatus aion_lut_seal_v1(AionLutStagingDescV1* desc, void* ctx,
    const AionDmaFenceV1* final_fence);
AionStatus aion_lut_evict_v1(AionLutStagingDescV1* desc, void* ctx);
AionStatus aion_lut_close_v1(AionLutStagingDescV1* desc, void* ctx);
```

- **Contract 11 Ownership & Boundary Hygiene:** Zero STL, RTTI, or C++/SEH exceptions cross the boundary (`noexcept`/`catch(...)` -> fixed 8 `AionStatus` codes `0..7`). `aion_lut_open_v1` sets all three `(out_desc, out_ctx, out_drop)` or zeroes all three on error; `aion_lut_close_v1` releases memory inside the allocating DLL/CRT and suppresses duplicate `(*out_drop)` calls (exact `SPEC-RING-DMA-ABI` §7.1 rule). Caller-side dispatch trampolines decrement `active_epochs` **after** callee return (never in callee `__exit:`). `MXCSR`/`FTZ`/`DAZ` stay disabled (`:fp :strict`) and `VZEROUPPER` runs only at external transitions.
- **`AionStatus` Mapping:** `0=AION_OK`, `1=ERR_BAD_ABI` (bad magic/`header_ver`/non-zero `reserved`), `2=ERR_INVALID_ARG` (`SafeRelPath`, `elem_type_id`/`elem_count` mismatch, bad `target_tier`), `3=ERR_OOB` (`> 64 MiB`, `compression_ratio > 16`, CBOR caps, non-monotonic offsets), `4=ERR_TRAPPED_EXC` (digest/chunk-hash mismatch, `bool != 0/1`, trapped exception), `5=ERR_OOM` (`AIB_VRAM_CAP_EXCEEDED`, scratch alloc fail), `6=ERR_MISSING_SYM` (missing `io_uring`/CUDA/Vulkan ext without fallback), `7=ERR_EPOCH_MISMATCH` (`ref_count > 0` during evict/close or stale `reset_epoch`).

---

## 7. Contract 9 Diagnostics (`<= 250` UTF-8 B) & `RFC-011` Harmony

All **8** `AIB_*` error codes emit canonical sorted-key JSON (`SPEC-002` §6 4-step UTF-8 trim, `encode_bytelit` counterexample sanitization, zero raw paths or compiler walls; live-verified max **`198 B`**):

| `error_code` | Trigger Condition | Default `suggested_ast_repair_op` | Live B |
| :--- | :--- | :--- | :---: |
| `AIB_UNSAFE_PATH` | Fails `SafeRelPath`, symlink/reparse, `st_nlink != 1`, bad mode | `use_safe_rel_path` | `183 B` |
| `AIB_BAD_MAGIC_OR_HDR` | `header_ver != 1`, unknown codec/flags, non-zero `reserved`/gap | `rebuild_aibl_v1` | `171 B` |
| `AIB_DIGEST_MISMATCH` | Full-file `BLAKE3-256 != aib_ref.h` or `payload_blake3` fail | `repin_aib_blake3` | `193 B` |
| `AIB_CHUNK_HASH_FAIL` | `BLAKE3-256(stored_chunk) != entry.chunk_blake3` (pre-decode) | `rewrite_corrupt_chunk` | `178 B` |
| `AIB_ZIP_BOMB_RATIO` | `raw_len > 16 × stored_len` or LZ4 output length mismatch | `store_uncompressed_chunk` | `190 B` |
| `AIB_CBOR_CAP_EXCEEDED` | Depth `> 64`, arr `> 65536`, map `> 64`, dup key, indefinite item | `flatten_cbor_payload` | `189 B` |
| `AIB_VRAM_CAP_EXCEEDED` | `live_vram + lut_bytes > 1536 MiB` after LRU eviction | `evict_or_cpu_fallback` | `198 B` |
| `AIB_TYPE_LEN_MISMATCH` | `type_hash_prefix`, `elem_type_id`, `elem_count`, or `bool` invalid | `match_const_decl_ty` | `191 B` |

Canonical `C1t_cc` usage (`@route` + `@aib` fallback; `B2-obj` MCP keeps `p`/`h` unconstrained `type: string` with post-parse `aion-ir` validation per `RFC-011` §2.2):
```aion
@epoch(1)
@intent("16384-entry f32 lookup table staged from AIBL v1")
@provenance(architect,1,aion.init)
@effects(pure)
@fp(strict)
@align(64)
const dsp.big_lut:Array<f32,16384>=@aib("luts/dsp_big.aib","0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
```

---

## 8. Live Verification Evidence & Remaining `v0.4` Exit Gates

### 8.1 Container Verification Results (2026-12-25)
- **ABI Layout (`clang++ 23.1.8 -std=c++23 -Wall -Wextra -Werror`, `/tmp/verify_aib_lut_abi.cpp`):** `ABI_OK` — exact `sizeof`/`alignof`/`offsetof` verified for `AionAibLutHdrV1` (`128/64 B`), `AionAibChunkEntryV1` (`64/64 B`), `AionLutStagingDescV1` (`64/64 B`), zero implicit padding, `std::atomic_ref<uint32_t>::is_always_lock_free`.
- **Live `Tuple-CBOR` vs `RAW_LE_POD` & Chunked `BLAKE3-256` (`/opt/aion-venv/bin/python3`, `Python 3.12.3`, `cbor2 6.3.0`, `blake3 1.0.12`):**
  - `256 KiB` `f32` LUT (`65,536` elements = `ArrayLen` max): `RAW_LE_POD = 262,144 B` (`BLAKE3 = 0.051 ms`); `Tuple-CBOR` `["b", h'...'] = 262,152 B` (`+8 B`, decode `0.435 ms`); typed CBOR array `{'k':'AL','t':'f32','vs':[...]} = 313,364 B` (`+19.5%`, enc `2.55 ms`, dec `3.05 ms`).
  - `4 MiB` (`16 × 256 KiB`) chunked `BLAKE3-256` + Merkle root + full-file digest: **`1.33 ms`** total (`~3.0 GiB/s` combined; `merkle_hex=3b143bda7a47`, `full_hex=913cb88f0c85`).
  - Unambiguous Mode 0/1 byte-0 discrimination verified: `b"AIONLUT1"[0] = 0x41` vs `cbor_bstr[0] = 0x82` vs `cbor_array[0] = 0xa3`.
- **Contract 9 Diagnostics:** **`8/8`** exact sorted-key canonical JSON payloads verified `<= 250` UTF-8 B (`171..198 B`, max `198 B`).

### 8.2 Open `v0.4` Exit Gates (No New Child Cards Required)
1. **Runtime Implementation (`crates/aion-runtime` & `crates/aion-ir`):** Safe `openat2`/reparse loader, `AIBL` v1 deterministic encoder/decoder, LZ4 block codec (`lz4`/`zstd` wheels absent in offline venv), `io_uring`/IOCP streaming, read-only LRU cache, and `ForeignOwned` bindings.
2. **CUDA `sm_120` Staging Gate:** `nvcc -ccbin /usr/bin/g++-13 -arch=sm_120 --fmad=false --ftz=false` async multi-chunk H2D staging (`__constant__` spill -> `__ldg`) verified under `AION_CUDA_TEST_MEM_CAP_MB=1536` + post-`cudaDeviceReset()` lazy re-stage + `TSan` eviction tests.
3. **Vulkan `slang-spirv` & `ESBMC` Gates:** `spirv-val` validation of read-only UBO/SSBO shaders (`llvmpipe` functional-only on WSL2); `ESBMC` (`prlimit --as=8589934592`, `--overflow-check`) proofs of header/dir/offset checked math; `>= 100k` fuzz vectors including corrupt chunks, zip bombs, bad `bool` bytes, and truncated files.
