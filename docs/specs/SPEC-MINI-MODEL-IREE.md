# SPEC-MINI-MODEL-IREE: Chunked Model Manifest, Exact `QuantKind` Oracles & HAL Isolation

**Status:** Phase-A Specification (`#49` / `Task #49`, Round 3, `pipeline:spec`, `semver:minor`, `milestone:v0.5`)
**Target Crates:** `crates/aion-codegen-accel`, `crates/aion-runtime`, `crates/aion-ir`, `crates/aion-verify`, `crates/aion-mcp`.
**Contracts:** Companion `MiniModelNode` spec spawned from `T17` §7; enforces **Contracts 1–11**, `RFC-011` (`C1t_cc`, `B2-obj` MCP `json_schema`, `Tuple-CBOR` `.aib`, `ByteLit`, hybrid explicit `return`/`?`, `break`/`continue` banned in `for_lanes`), and WSL2 constraints (`AION_CUDA_TEST_MEM_CAP_MB=1536`, `llvm-mca -mcpu=znver4`, `spirv-val`, `nvcc -ccbin /usr/bin/g++-13 -arch=sm_120 --fmad=false --ftz=false --prec-div=true --prec-sqrt=true`).
**Upstream / Siblings:** `T17` (`docs/brainstorms/02_evergreen_epochs_iree_hotswap.md`), `RFC-002` (§5.2), `RFC-003` (§3.2/§3.4/§4.2–4.3), `RFC-007`, `RFC-008` (`AionAbiV1`, `0xFC`, §4–5/§7/`ABI-08`), `RFC-010`, `RFC-011`, `SPEC-001` (§1–2/§8–11), `SPEC-002` (§6), `SPEC-RING-DMA-ABI` (`#33`, §5/§7.1), `SPEC-PROJECTION-DIAG-MAP` (`#38`), `SPEC-AIB-LARGE-LUT` (`#39`), `SPEC-SLANG-CAPSULE-ABI` (`#44`), `SPEC-FLIGHT-RECORDER` (`#35`), `SPEC-HYBRID-REPLAY-TAPE` (`#34`), `INFRA-002` (`#42`).
**Verifiers:** `/tmp/verify_mm_abi.cpp`, `/tmp/verify_mm_tsan.cpp`, `/tmp/verify_mm_shadow.rs`, `/tmp/verify_mm_esbmc.c`, `/tmp/verify_mm_py.py`, `/tmp/mm_smoke.mlir`.

---

## 1. Scope, Disjoint Tags, `> 64 MiB` Chunked Architecture & Non-Goals

`SPEC-MINI-MODEL-IREE` defines AION's normative wire manifest (`.amf`) for **multi-file chunked `MiniModelNode` artifacts (`> 64 MiB` aggregate, `<= 64 MiB` per chunk file)**, **exact-rounded `QuantKind` reference oracles (`max_ulp == 0` under `:fp :strict` / `Tier-2`)**, **`tier_ceil = Tier-2` enforcement**, and **Contract 11 runtime isolation** around `libiree_runtime` and hardware HAL drivers (`iree_cpu_llvm`, `iree_vulkan_spirv`, `iree_cuda_sm120`, `iree_metal`, `iree_npu`).

1. **Zero Embedded Weights & Distinction from `SPEC-AIB-LARGE-LUT`:** Raw `.vmfb` bytecode and weight blobs **never** inline into `.aion` (`ByteLit <= min(4096 B, 2048 tok)`). Unlike `SPEC-AIB-LARGE-LUT` (`AIBL` v1, single `<= 64 MiB` immutable `ConstDecl` `.aib` file), `.amf` pins a directory of `1..=1024` chunk files (each `<= 64 MiB`, aggregate `<= 4 GiB`), preserving `SafeRelPath` pre-DOM caps while enabling large quantized models.
2. **Disjoint `BLAKE3-256` Domain Tags (`0xCB..0xCD`):** Adjacent to `SPEC-BOOT-PROBE-CALIB` (`0xCA`); strictly disjoint from `0xA1..0xA4`, `0xB1..0xB5`, `0xC0..0xC9`, `0xD0..0xD3`, `0xE0..0xE7`, `0xF0..0xF2`, `0xF4..0xFE`. Zero `CRC32` appears anywhere in model artifacts (Contract 1).
3. **Disjoint `Tuple-CBOR` Tag (`"Mm"`):** Disjoint from `"Ab"`, `"As"`, `"Bp"`, `"Br"`, `"Cd"`, `"Cn"`, `"Co"`, `"Ec"`, `"Fl"`, `"Fr"`, `"Ft"`, `"Gs"`, `"Mg"`, `"Nt"`, `"Pr"`, `"Ro"`, `"Rt"`, `"Sf"`, `"Sg"`, `"Sl"`, `"Sp"`, `"Tp"`, `"Ur"`, `"Wh"`.
4. **Non-Goals:** Training/fine-tuning graphs, dynamic mutable weight updates, relaxing `fp_reassoc_max_ulp` on Tier-2 `:fp :strict` nodes (deferred to spawned `semver:major` RFC `RFC-QUANT-TOL-ULP` if ever required, §4.2), live capsule state migration (`SPEC-LIVE-SWAP-SHADOW` `#50`), and `egglog` graph fusion (`SPEC-EGGLOG-RULESET` `#48`).

```mermaid
flowchart LR
  AMF[".amf Manifest (192 + 128*C B)\n0xCB -> 0xA1 acyclic DAG"] --> CH["Chunk Files (1..1024, <=64 MiB each)\nSafeRelPath + openat2 / REPARSE"]
  CH --> V["Verify-Before-Expose\n0xCC -> (LZ4 <=16:1) -> raw_b3 -> memfd seal"]
  V --> HAL["Contract 11 HAL Gate (.aim extern_libs)\nRTLD_LOCAL|NOW -> ExternVTable RO"]
  HAL --> Q["VRAM Cap <= 1536 MiB\nAionCudaCtxGuard + reg_mu + tier_ceil=2"]
  Q --> INF["Caller Trampoline (AionModelSlotV1)\nseq_cst epoch_state + Exact QuantKind"]
```

---

## 2. Exact `#[repr(C)]` Binary Wire Formats (Little-Endian, Zero Padding)

All structures are `std::is_standard_layout_v`, `std::is_trivially_copyable_v`, little-endian, `align(64)`, with zero implicit padding. All `reserved*` bytes and undefined flag bits MUST equal `0` on write and fail closed (`MM_BAD_MANIFEST`) on read.

### 2.1 Chunked Model Manifest Header — `AionModelManifestHdrV1` (`192 B`, `align(64)`)

| Off | Size | Field | Type | Invariant |
| :---: | :---: | :--- | :--- | :--- |
| `0` | `8` | `magic` | `[u8; 8]` | Exact ASCII `b"AIONMM1\0"` (`'A' = 0x41`, disjoint from `Tuple-CBOR` `"Mm"`) |
| `8` | `4` | `fmt_ver` | `u32` | Exact `1` |
| `12` | `4` | `abi_ver` | `u32` | Exact `0x0001_0000` (`AionAbiV1`, `SPEC-001` §10) |
| `16` | `4` | `lang_epoch` | `u32` | `>= 1` (`1` under `RFC-011` Option A) |
| `20` | `4` | `quant_kind` | `u32` | `0=none(f32), 1=fp16, 2=bf16, 3=int8_sym, 4=int8_asym, 5=int4_group` |
| `24` | `4` | `runtime_kind` | `u32` | `0=iree_cpu_llvm, 1=iree_vulkan_spirv, 2=iree_cuda_sm120, 3=iree_metal, 4=iree_npu` |
| `28` | `4` | `tier_ceil` | `u32` | Default **`2` (`Tier-2`)**; `1` permitted **only** if `max_macs <= 64`, `effects == ["pure"]`, white-box IR/source (not black-box `.vmfb`), and valid `0xB1` proof (§4.2) |
| `32` | `4` | `manifest_flags` | `u32` | `b0=FP_STRICT` (req `1` if `tier_ceil==2`; clearing to `0` requires `tier_ceil==1` + `ESBMC --floatbv` finite non-NaN proof & `u32_le(fp_reassoc_max_ulp)` in `0xB1`, §4.2), `b1=HAS_VMFB`, `b2=HAS_PARAMS`, `b3=ALLOW_MEMFD_SEAL_RO`, `b4=CUDA_CAP_ENFORCED`, `b5=HAS_SCALAR_ORACLE`, `b6=PIN_ABI_0XFC`, `7..31=0` |
| `36` | `4` | `chunk_count` | `u32` | `1..=1024`; exact `.amf` size = `192 + 128 * chunk_count` (`320..=131,264 B`) |
| `40` | `4` | `max_chunk_bytes` | `u32` | `1..=67_108_864` (`64 MiB` hard per-chunk ceiling; default `16 MiB` or `32 MiB`) |
| `44` | `4` | `group_size` | `u32` | `0` if `quant_kind != 5`; pow2 in `16..=4096` (default `32`/`128`) for `int4_group` |
| `48` | `8` | `total_bytes_raw` | `u64` | Checked sum of `chunks[].raw_len`; `1..=4_294_967_296` (`<= 4 GiB` aggregate) |
| `56` | `8` | `total_bytes_stored` | `u64` | Checked sum of `chunks[].stored_len`; `1..=4_294_967_296` |
| `64` | `8` | `vram_req_bytes` | `u64` | Worst-case weights + activation working set; gated vs `cuda_mem_cap_mb * 1 MiB` |
| `72` | `8` | `max_macs` | `u64` | Total multiply-accumulates per call (`<= 64` required for `tier_ceil == 1`) |
| `80` | `8` | `dir_offset` | `u64` | Exact `192` (`sizeof(AionModelManifestHdrV1)`) |
| `88` | `8` | `reserved0` | `u64` | MUST be `0` |
| `96` | `32` | `contract_hash` | `[u8; 32]` | Enclosing `MiniModelNode` `0xA1` digest (`SPEC-001` §2.2/§11); **excluded from `0xCB` preimage** |
| `128` | `32` | `hal_abi_fp_0xfc` | `[u8; 32]` | `RFC-008` `0xFC` digest of `libiree_runtime` + HAL driver iff `b6==1`; else `0^32` |
| `160` | `32` | `model_hash` | `[u8; 32]` | `0xCB` over `hdr[0..96] \|\| hdr[128..160] \|\| chunks_le` (**acyclic**; pinned by `0xA1`) |

### 2.2 Per-Chunk Entry — `AionModelChunkEntryV1` (`128 B`, `align(64)`)

Immediately follows header at `offset = 192 + i * 128`, sorted strictly ascending with `chunk_idx == i`.

| Off | Size | Field | Type | Invariant |
| :---: | :---: | :--- | :--- | :--- |
| `0` | `4` | `chunk_idx` | `u32` | Exact `0..chunk_count-1` |
| `4` | `4` | `chunk_kind` | `u32` | `1=VMFB_BYTECODE, 2=WEIGHTS_RAW_LE, 3=QUANT_SCALES, 4=QUANT_ZEROS, 5=CONFIG_META` |
| `8` | `4` | `codec` | `u32` | `0=RAW_LE, 1=TUPLE_CBOR, 2=LZ4_BLOCK` |
| `12` | `4` | `chunk_flags` | `u32` | `b0=COMPRESSED` (req `1` iff `codec==2`, `0` iff `codec∈{0,1}`), `b1=MEMFD_RO_OK` (`codec==0 && 4K`), `b2=PRELOAD`, `b3=PIN_DEVICE_RO`, `4..31=0` |
| `16` | `8` | `logical_offset` | `u64` | Non-overlapping offset within each `chunk_kind` logical stream |
| `24` | `8` | `raw_len` | `u64` | `1..=max_chunk_bytes` (`<= 64 MiB` uncompressed per chunk) |
| `32` | `8` | `stored_len` | `u64` | `codec∈{0,1}`: `b0==0 && stored_len==raw_len`; `codec==2`: `b0==1 && 1<=stored_len<raw_len && raw_len<=16*stored_len` |
| `40` | `8` | `path_hash_b3_lo64` | `u64` | Low 64 bits of `BLAKE3-256(safe_rel_path_utf8)`; relative paths stored in `.aib` `"Mm"` |
| `48` | `32` | `chunk_blake3` | `[u8; 32]` | `0xCC` digest over stored bytes (**verified before decompression/decode**) |
| `80` | `32` | `raw_blake3` | `[u8; 32]` | `BLAKE3-256(raw_bytes)` (equals stored digest for `codec∈{0,1}`; verified pre-bind) |
| `112` | `16` | `reserved` | `[u8; 16]` | MUST be `[0; 16]` |

### 2.3 Cross-DLL Live Session Handle & Immortal Slot (`64 B` each, `align(64)`)

Per `RFC-008` §5.3, drain/quiescence state lives strictly on an **immortal** `AionModelSlotV1` (never inside the freed `desc`), eliminating `infer`-vs-`close` UAF races:

| Struct | Off:Size | Field | Type | Atomic / Invariant |
| :--- | :---: | :--- | :--- | :--- |
| **`AionModelHandleDescV1`** | `0:8`, `8:8` | `session_ptr`, `param_provider_ptr` | `u64` | Opaque IREE handles inside provider DLL (zero IREE/STL headers exposed) |
| *(heap/alloc-DLL owned)* | `16:8`, `24:8` | `live_vram_bytes`, `max_macs` | `u64` | Charged vs `AionCudaCtxGuard.live_vram_bytes` & cap; `max_macs` vs `tier_ceil` |
| *(freed only post-drain)* | `32:8`, `40:8` | `drop_fn_ptr`, `drop_ctx_ptr` | `u64` | Mirrors `*out_drop`, `*out_ctx` (`SPEC-RING-DMA-ABI` §7.1) |
| | `48:4`, `52:4`, `56:4`, `60:4` | `runtime_kind`, `quant_kind`, `tier_ceil`, `reset_epoch` | `u32` | `runtime_kind 0..4`, `quant_kind 0..5`, `tier_ceil 1\|2`; `reset_epoch` `atomic_ref` |
| **`AionModelSlotV1`** | `0:8` | `desc_ptr` | `u64` | `atomic_ref`: `const AionModelHandleDescV1*` (loaded **strictly after** admit) |
| *(immortal slot-global)* | `8:8` | `epoch_state` | `u64` | `atomic_ref`: packed **`(draining:1 << 63) \| active_epochs:63`** (`RFC-008` §5.3) |
| | `16:8` | `pending_foreign_drops` | `u64` | `atomic_ref`: callee-owned output drop counter (must hit `0` before unload) |
| | `24:4`, `28:4` | `cuda_ops_in_flight`, `reset_epoch` | `u32` | `atomic_ref`: mirrors `SPEC-RING-DMA-ABI` §5 step 1 admission & epoch snapshot |
| | `32:4`, `36:4`, `40:24` | `state`, `flags`, `reserved[3]` | `u32`, `u64[3]` | `state` `atomic_ref`: `0=UNLOADED,1=LOADING,2=READY,3=FAULTED`; `flags`: `b0=NODELETE`; `reserved==0` |

---

## 3. `BLAKE3-256` Preimages (`0xCB..0xCD`), `.aib` `"Mm"` & Safe Chunk Streaming

| Tag | Artifact / Field | Exact Canonical Preimage (Raw Little-Endian Bytes) |
| :---: | :--- | :--- |
| **`0xCB`** | `model_hash` (`hdr[160..192]`) | `0xCB \|\| hdr[0..96] \|\| hdr[128..160] \|\| chunks_le[0..chunk_count*128]` (**excludes `hdr[96..128]`**) |
| **`0xCC`** | `chunk_blake3` (`entry[48..80]`) | `0xCC \|\| u32_le(chunk_idx) \|\| u32_le(chunk_kind) \|\| stored_bytes` |
| **`0xCD`** | `.aib` `"Mm"` sidecar | `0xCD \|\| cbor_canonical(["Mm", fmt_ver, lang_epoch, quant_kind, runtime_kind, tier_ceil, total_raw, total_stored, chunk_count, model_hash, hal_abi_fp_0xfc, rel_paths[]])` |

- **Acyclic Commit DAG (`chunks -> 0xCC/raw_b3 -> 0xCB -> 0xA1`):** `0xCB` commits strictly to manifest metadata (`hdr[0..96]`), `hal_abi_fp_0xfc` (`hdr[128..160]`), and sorted `chunks_le`; enclosing `MiniModelNode` `0xA1` (`contract_hash`) hashes `model_hash` (`SPEC-001` §2.2, `RFC-010` §2.1). On load, **after** verifying `0xCB == hdr[160..192]`, perform the separate post-commit binding check `ct_eq_32(hdr[96..128], enclosing_0xA1)` (mismatch -> `MM_DIGEST_MISMATCH`).
- **Cross-Platform Safe File Open (`RFC-011` §1.2, `MM_UNSAFE_PATH`):** Every `.amf`, `.aib` `"Mm"`, and chunk file MUST validate `SPEC-001`'s exact `SafeRelPath` regex `^(?!\.{1,2}(?:/|$))[A-Za-z0-9._-]+(/(?!\.{1,2}(?:/|$))[A-Za-z0-9._-]+)*$` (anchored `\A..\Z` in Rust/Python; `1..256` UTF-8 B, POSIX `/`, zero `.`/`..`/leading `/`/`\`/NUL). **POSIX:** `openat2(O_RDONLY|O_NOFOLLOW|O_CLOEXEC, RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)` (macOS: `O_NOFOLLOW` + per-component `openat` walk) + `fstat` asserting `S_ISREG(st_mode) && st_nlink == 1`, file mode `<= 0600` (dir `0700`) owned by uid. **Windows:** `CreateFileW` (`FILE_FLAG_OPEN_REPARSE_POINT`) + `GetFileInformationByHandle` (`nNumberOfLinks == 1`, non-reparse). Pre-DOM gate asserts **exact `.amf` size `st_size == 192 + 128 * chunk_count`** (`320..=131,264 B`, rejecting trailing bytes) and chunk size **`1 <= st_size <= max_chunk_bytes <= 67_108_864`** before allocating buffers.
- **Sequential Verify-Before-Expose Pipeline (Zero `mmap` TOCTOU / `SIGBUS`):** For each chunk `0..C-1`: (1) read stored bytes into bounded host scratch — **`<= max_chunk_bytes` (`<= 64 MiB`) in-place for `codec == 0`**, and **`<= 2 × max_chunk_bytes` (`<= 128 MiB`, streamed decode via `256 KiB` LZ4 windows) for `codec ∈ {1, 2}`**; (2) constant-time verify **`0xCC` `chunk_blake3` BEFORE decompressing**; (3) reject `codec == 2 && b0 == 0` (`MM_BAD_MANIFEST`), `codec == 2 && raw_len > 16 × stored_len` (`MM_ZIP_BOMB_RATIO`), `codec ∈ {0, 1} && (b0 != 0 || stored_len != raw_len)`, and `codec == 1` CBOR exceeding depth `<= 64` / array `<= 65536` / map `<= 64` / dup keys / indefinite lengths; (4) verify `raw_blake3`; (5) expose read-only to IREE parameter index from the verified immutable buffer — **direct `mmap` of a mutable source fd is forbidden** (`MAP_PRIVATE` does not prevent external writes or `SIGBUS` on truncation). On Linux, zero-share read-only mapping (`PROT_READ, MAP_PRIVATE`) is permitted **solely** over a sealed **`memfd_create(MFD_CLOEXEC|MFD_ALLOW_SEALING)`** copy sealed with `F_ADD_SEALS(F_SEAL_WRITE|F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_SEAL)` (Windows: copy to `VirtualAlloc` then `PAGE_READONLY`). **Zero secret/host-path rule:** `.amf`, `"Mm"`, and Contract 9 counterexamples forbid credentials, env vars, and absolute host paths.

---

## 4. Exact-Rounded `QuantKind` Oracles & `tier_ceil = Tier-2` Law

### 4.1 Closed `QuantKind` Exact Reference Specifications (`:fp :strict`, `max_ulp == 0`)

Every `MiniModelNode` with `quant != "none"` or non-empty `variants` **MUST** supply a pure `:fp :strict` `scalar_oracle` (`SPEC-001` §2.2/§11). Differential fuzz (`0xB2`, **`>= 100k` vectors** incl. `-0.0`, `qNaN`, `sNaN`, subnormals, `±Inf`, ties, odd tails, and saturation edges) checks exact bit parity:

| `QuantKind` (`id`) | Wire Layout | Exact Reference Oracle Semantics (`max_ulp == 0`, `fp_reassoc_max_ulp == 0`) | Ingress / Edge Rule |
| :--- | :--- | :--- | :--- |
| **`none`** (`0`, `f32`) | `4 B`/wt LE | IEEE-754 binary32 RNE (`FTZ=0, DAZ=0`); `sNaN`/`qNaN -> 0x7FC0_0000` at ABI boundary; 9 `*_strict` transcendentals `<= 1 ULP` (`SPEC-001` §6) | Preserve `-0.0` & subnormals |
| **`fp16`** (`1`) | `2 B`/wt LE | IEEE-754 binary16 RNE (`f32 -> f16 -> f32`); preserves `2^-24` subnormal, `-0.0`, overflow -> `±Inf`, `NaN -> 0x7FC0_0000` | Explicit `unpack_fp16` / `pack_fp16` |
| **`bf16`** (`2`) | `2 B`/wt LE | Brain-float16 RNE (bias `0x7FFF + ((b >> 16) & 1)`); ties-to-even (`0x3F808000 -> 0x3F800000`, `0x3F818000 -> 0x3F820000`); `NaN -> 0x7FC0_0000` | Explicit `unpack_bf16` / `pack_bf16` |
| **`int8_sym`** (`3`) | `1 B`/wt `i8` | `q = clamp(RNE(x / s), -128, 127)`; `dequant = f32(i32(q)) * s` (`zp == 0`; `QUANT_ZEROS` omitted) | Reject `scale <= 0`/non-finite |
| **`int8_asym`** (`4`) | `1 B`/wt `i8`; `zp`: `i8` | `q = clamp(i32(RNE(x / s)) + i32(zp), -128, 127)`; **`dequant = f32(i32(q) - i32(zp)) * s`** (widened `i32` in `[-255, +255]`; `zp ∈ [-128, 127]`) | Reject bad `scale` or OOB `zp` |
| **`int4_group`** (`5`) | 2×`i4`/B LE; `zp`: `i8`/grp | Low-nibble-first: even `i=2b -> byte&0x0F`, odd `i=2b+1 -> (byte>>4)&0x0F`; sext `q_nib=(nib&8)?(i32(nib)-16):i32(nib)` (`[-8, 7]`); `g=floor(i/group_size)` (`pow2 16..=4096`); **`dequant = f32(i32(q_nib) - i32(zp[g])) * s[g]`** (widened `i32` in `[-15, +15]`; `zp[g] ∈ [-8, 7]`) | Odd `N`: final high nibble MUST be `0x0` (`MM_BAD_MANIFEST`) |

- **Forward Quantization `NaN`/`±Inf`/Overflow Rules (`int8_*`/`int4_group`):** Evaluated **before** `RNE`/int cast: `NaN` (quiet or signaling) rejects with `MM_QUANT_SCALE_INVALID` (`ERR_TRAPPED_EXC` `4`); `+Inf` saturates to max (`+127`/`+7`); `-Inf` saturates to min (`-128`/`-8`); `±0.0` maps to `RNE(0) = 0` (`clamp(0 + i32(zp), lo, hi)` for asym/group); finite `x / s` overflowing `[lo, hi]` (or `[-256, 256]` pre-`zp`) clamps in the **floating-point domain before** integer conversion.
- **Zero Unvalidated Scales & `0xB2` Parity:** `QUANT_SCALES` MUST satisfy `isfinite(s) && s > 0.0f` pre-bind (`MM_QUANT_SCALE_INVALID`). Under `@fp(strict)` or `Tier-2`, `fp_reassoc_max_ulp` and `VariantEntry.max_ulp` MUST both equal `0` (`FP_REASSOC_UNPROVED`); mismatches emit `MM_ORACLE_PARITY_FAIL` and persist `receipts/repro_<blake3>.aib`.

### 4.2 Mandatory `tier_ceil = Tier-2` & Deferred `quant_tol_ulp` (`semver:major`)

1. **Default `tier_ceil = Tier-2` (Contracts 3 & 6, `RFC-003` §3.4/§4.3):** Because compiled IREE `.vmfb` graphs are black-box external artifacts, `MiniModelNode` defaults to **`tier_ceil = 2`**, **transitively capping all callers to `Tier-2`**, forcing `:fp :strict`, and forbidding `[[assume]]`, `__builtin_assume`, `__builtin_unreachable()`, and `__restrict` (`EXIT_UNPROVED_ASSUME=41`).
2. **Tier-1 Opt-In Ceiling (`RFC-003` §3.2/§4.2):** `tier_ceil = 1` (unlocking `[[assume]]`/`__restrict` and permitting `b0=0`) is accepted **only** when `max_macs <= 64`, `effects == ["pure"]`, and a direct white-box `ESBMC` compositional proof produces a valid `0xB1` receipt under `prlimit --as=8 GiB`, `300 ms`/node, **`--bitwuzla`**, **`--floatbv`**, **`--overflow-check`**, **`--unsigned-overflow-check`**, zero `--no-unwinding-assertions`, and explicit traps for `div_s`/`rem_s` (`b == 0`, `INT_MIN / -1`, `INT_MIN % -1`), `div_u`/`rem_u` (`b == 0`), and shift `amt >= W`. **(a)** A black-box `.vmfb` binary alone **cannot** satisfy a direct `ESBMC` proof (it remains pinned to `tier_ceil = 2`). **(b)** Clearing `b0=FP_STRICT` (`:fp :reassociative`) additionally requires `ESBMC --floatbv` proving all inputs, intermediates, and outputs are finite and non-NaN, with `u32_le(fp_reassoc_max_ulp)` cryptographically bound in `0xB1` (`RFC-003` §4.2).
3. **No Silent ULP Relaxation (`spawn_child_cards`):** This `semver:minor` spec **never** relaxes `fp_reassoc_max_ulp` or `VariantEntry.max_ulp`. If future Tensor Core / NPU backends (`iree_cuda_sm120`, `iree_npu`) cannot achieve `0` ULP vs an exact `fp16`/`bf16`-rounded oracle, a separate **`semver:major` RFC (`RFC-QUANT-TOL-ULP`)** MUST propose a distinct `0xA1`/`0xB2`-bound `quant_tol_ulp` field for explicit human `/approve` from `kuncarous`.

---

## 5. `MiniModelRuntime` Matrix, Contract 11 HAL Isolation & WSL2 Caps

| `MiniModelRuntime` (`id`) | `isa_mask` / Layout | WSL2 Validation Strategy | Key Caveat / Isolation |
| :--- | :--- | :--- | :--- |
| **`iree_cpu_llvm`** (`0`) | `AVX-512`/`AVX2` (`AoSoA-16`/`8`) | `iree-compile --iree-llvmcpu-target-cpu=znver4` + `llvm-mca -mcpu=znver4` | `VZEROUPPER` strictly at HAL entry |
| **`iree_vulkan_spirv`** (`1`) | `bit 8` (`SoA-32`, `128 B`) | `iree-compile --iree-hal-target-device=vulkan` + `NoContraction`/`DenormPreserve`/`SignedZeroInfNanPreserve` + `spirv-val --target-env spv1.5` (`llvmpipe`) | Functional parity only on WSL2 |
| **`iree_cuda_sm120`** (`2`) | `bit 6` (`SoA-32`, `128 B`) | `nvcc -ccbin /usr/bin/g++-13 -arch=sm_120 -std=c++20 -O3 --fmad=false --ftz=false --prec-div=true --prec-sqrt=true` | **Hard cap `1536 MiB` (`CUDA_MEM_CAP`)** |
| **`iree_metal`** (`3`) | `bit 10` (`SoA-32`, `128 B`) | Deferred to native macOS CI (`INFRA-002` `#42`) | Zero runtime claim on Linux WSL2 |
| **`iree_npu`** (`4`) | `bit 11` (`SoA-64`, `128 B`) | CPU fallback equivalence until NPU CI exists | Marked `:calibration :unprobed` |

- **Contract 11 Third-Party HAL Isolation (`.aim extern_libs[]`):** `libiree_runtime` and Vulkan/CUDA HAL drivers load **once at boot (`<= 2 ms` gate)** via canonical `SafeRelPath` + `RTLD_LOCAL|RTLD_NOW` (POSIX; optional `dlmopen` namespace) and `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR|LOAD_LIBRARY_SEARCH_SYSTEM32` (Windows), validating `hal_abi_fp_0xfc` (`RFC-008` `0xFC`) and binding every symbol into a `PROT_READ` / `PAGE_READONLY` `ExternVTable`. Inspect `DT_FLAGS_1` (`DF_1_NODELETE` / `STB_GNU_UNIQUE`) and set `slot->flags |= NODELETE`. Zero C++ STL, RTTI, IREE headers, or exceptions cross the boundary (`noexcept`/`catch(...)`/Win64 SEH -> `AionStatus 0..7`).
- **Boundary Hygiene & Cross-CRT Safety:** Normalize `MXCSR` (`FTZ=0, DAZ=0`) / `FPCR` (restored on abnormal exit too) and emit `VZEROUPPER` strictly at HAL transitions. Tensor I/O uses caller-owned `:epoch-arena`/`:ring-dma` (`ptr, cap, out_len`; zero `cudaHostAlloc` per `SPEC-RING-DMA-ABI` §4.1); session/provider allocations pair with allocating-DLL `AionDropFn`.
- **`AionCudaCtxGuard` Admission, `reg_mu`, VRAM Cap & Reset Recovery (`SPEC-RING-DMA-ABI` §5/§7.1):**
  1. **Step 1 Admission (every CUDA bind/enqueue/query/free):** Fast-reject if `g->gpu_fault_latched.load(acquire) != 0 || g->resetting.load(acquire) != 0`. Otherwise execute `g->cuda_ops_in_flight.fetch_add(1, seq_cst)` and `slot->cuda_ops_in_flight.fetch_add(1, acq_rel)`, then **re-check** `g->gpu_fault_latched.load(seq_cst) != 0 || g->resetting.load(seq_cst) != 0 || g->reset_epoch.load(acquire) != expected_epoch` (`slot->reset_epoch` / `desc->reset_epoch`); if tripped, decrement both (`release`) and abort without calling CUDA. Decrement `slot->cuda_ops_in_flight` then `g->cuda_ops_in_flight` (`release`) immediately post-call.
  2. **`reg_mu` Liveness:** `aion_mm_open_v1` stamps `slot->reset_epoch` & `desc->reset_epoch` from `g->reset_epoch.load(acquire)` pre-bind, then registers `slot` under `reg_mu` (**exclusive**). `aion_mm_close_v1` sets `draining = 1` then unregisters `slot` under `reg_mu` (**exclusive**). `:ring-dma` reset holds `reg_mu` (**shared**) while poisoning active model slots (`state = FAULTED`) and draining `g->cuda_ops_in_flight == 0`. Workers and Admission never acquire `reg_mu`.
  3. **VRAM Cap & Admission-Bracketed Decrement:** Reserve `req_vram` inside step 1 Admission (`g->reset_epoch == expected_epoch`) via CAS loop enforcing overflow-free `req_vram <= cap_bytes && live_vram <= cap_bytes - req_vram` (`cap_bytes = AION_CUDA_TEST_MEM_CAP_MB * 1 MiB = 1,610,612,736 B` on WSL2). **On BOTH `aion_mm_close_v1` AND any `aion_mm_open_v1` failure after reservation**, execute any `cudaFree` **and** the `g->live_vram_bytes` decrement (saturating CAS `cur >= amt ? cur - amt : 0` as defense-in-depth) **strictly inside the same §5 step 1 `g->cuda_ops_in_flight` Admission bracket** before releasing `g->cuda_ops_in_flight` (so a concurrent `:ring-dma` reset cannot drain to `0`, zero `g->live_vram_bytes`, and bump `g->reset_epoch` between check and decrement, preventing `u64` underflow to `~UINT64_MAX`). If step 1 Admission rejects (`gpu_fault_latched != 0`, `resetting != 0`, or `reset_epoch != expected_epoch`), follow the `SPEC-RING-DMA-ABI` §7.1 post-reset loop: wait for `g->resetting == 0`, run/join reset if `gpu_fault_latched != 0 && g->reset_epoch == expected_epoch`, and skip both `cudaFree` and `g->live_vram_bytes` decrement once `g->reset_epoch != expected_epoch`. On sticky CUDA fault, skip `cudaFree`, emit `SPEC-FLIGHT-RECORDER` `GPU_FAULT_RESET` (`kind=7`), and re-stage or `@route` to `iree_cpu_llvm`.
- **Effects, Replay & Quarantine:** Inference declares `@effects(device.dispatch)` (**zero** runtime `io.fs`). Dispatches support `.art` replay (`SPEC-HYBRID-REPLAY-TAPE`) and `MEM_CAP_HIT` (`kind=11`). Test HAL shims under `4 KiB` `PROT_NONE`/`PAGE_NOACCESS` guard pages + `ASan`/`UBSan` (`hard_rss_limit_mb=2048`, **no `RLIMIT_AS`**) + `TSan` (`0` races).

---

## 6. `AionAbiV1` C Surface, Shadow-`rustc` Mirror & `RFC-011` Surface

```c
AionStatus aion_mm_open_v1(const AionHostCaps* caps, const char* amf_rel,
    const uint8_t expected_model_b3[32], const uint8_t* hal_abi_fp_opt,
    AionModelSlotV1** out_slot, void** out_ctx, AionDropFn* out_drop);
AionStatus aion_mm_infer_v1(AionModelSlotV1* slot, void* ctx,
    const AionDmaExtent* in_ext, AionDmaExtent* out_ext, AionDmaFenceV1* out_fence);
AionStatus aion_mm_close_v1(AionModelSlotV1* slot, void* ctx);
```

- **Slot-Global Dekker/`seq_cst` Trampoline (`RFC-008` §5.3):** `aion_mm_open_v1` populates all three `(out_slot, out_ctx, out_drop)` or zeroes all three on error (releasing any reserved `g->live_vram_bytes`). **Caller-side dispatch trampolines** enforce: **(A) Admit first:** loop `s = epoch_state.load(acquire)`; if `s >> 63 != 0`, return `ERR_EPOCH_MISMATCH` (no re-entrant spin if caller holds an outer epoch), else `CAS(epoch_state, &s, s + 1, seq_cst, acquire)`; **(B) Load `desc_ptr` strictly after admit:** `desc = desc_ptr.load(acquire); if (!desc || state.load(acquire) != READY)` -> dec + return `ERR_EPOCH_MISMATCH`; **(C) `pending_foreign_drops`:** for callee-owned returns, `fetch_add(1, acq_rel)` inside the active bracket and `fetch_sub(1, release)` strictly after `(*drop_fn)` returns; **(D) Post-return release:** strictly **after** callee returns (never inside `__exit:`), `epoch_state.fetch_sub(1, release)`.
- **Exclusive Drain, Timeout & `DF_1_NODELETE`:** `aion_mm_close_v1` validates `slot != NULL`, **acquires `loader_mu` first**, **then** loads `desc = slot->desc_ptr.load(acquire)` (if `!desc || state.load(acquire) == UNLOADED`, unlock `loader_mu` and return `ERR_INVALID_ARG` — zero UAF on concurrent `close`/double-close), **then** verifies `ctx == (void*)(uintptr_t)desc->drop_ctx_ptr` (mismatch -> unlock `loader_mu`, return `ERR_INVALID_ARG`). Still under `loader_mu`, it sets `draining` via **`CAS(draining: 0 -> 1, seq_cst)`** (never bare `fetch_or`), unregisters `slot` under `reg_mu` (exclusive), and waits up to **`AION_DRAIN_TIMEOUT_MS = 5000 ms`** until `(epoch_state & ~(1ULL<<63)) == 0 && pending_foreign_drops == 0 && cuda_ops_in_flight == 0`. On timeout: clear `draining` (`fetch_and(~(1ULL<<63), release)`), unlock `loader_mu`, retain `desc`/DLL, emit **`DLL_QUIESCENT_TIMEOUT`** (`ERR_INVALID_ARG` / `2`, `violated_clause_idx = 6`, `RFC-008` §7). On quiescence: run the `SPEC-RING-DMA-ABI` §7.1 post-reset loop (`resetting == 0`; execute `cudaFree` and the `g->live_vram_bytes` decrement strictly **inside the same §5 step 1 Admission bracket**, or if Admission rejects, join reset when `gpu_fault_latched != 0 && g->reset_epoch == desc->reset_epoch` and skip both once `g->reset_epoch != desc->reset_epoch`), exchange `desc_ptr = 0`, set `state = UNLOADED`, free `session_ptr`/`param_provider_ptr`/`desc` inside the allocating DLL, suppress duplicate `(*out_drop)`, clear `draining`, unlock `loader_mu`, and skip `dlclose`/`FreeLibrary` when `slot->flags & NODELETE` (`DF_1_NODELETE`/`STB_GNU_UNIQUE`).
- **`AionStatus` Mapping (`0..7`):** `0=AION_OK`, `1=ERR_BAD_ABI` (`MM_BAD_MANIFEST`, bad `magic`/reserved/`hal_abi_fp`), `2=ERR_INVALID_ARG` (`MM_UNSAFE_PATH`, null out-ptrs, `MM_TIER1_FORBIDDEN`, `DLL_QUIESCENT_TIMEOUT` [`clause=6`, `RFC-008` §7]), `3=ERR_OOB` (`MM_CHUNK_TOO_LARGE`, `MM_ZIP_BOMB_RATIO`, `total > 4 GiB`), `4=ERR_TRAPPED_EXC` (`MM_DIGEST_MISMATCH`, `MM_QUANT_SCALE_INVALID`, `MM_ORACLE_PARITY_FAIL`, trapped HAL exc), `5=ERR_OOM` (`MM_VRAM_CAP_EXCEEDED`), `6=ERR_MISSING_SYM` (`MM_HAL_ISOLATION_FAIL` / missing backend), `7=ERR_EPOCH_MISMATCH` (`lang_epoch` mismatch, stale `reset_epoch`, `DRAINING`).
- **Shadow-`rustc` Mirror (`#![forbid(unsafe_code)]`, `#![deny(unused_must_use)]`):** Both `#[must_use] VerifiedModel<'lib>` and **`#[must_use] ForeignOwnedModel<'lib>`** (`Send`, `!Sync`, `!Copy`) enforce linear consumption (`RFC-008` §5.2 bans `let _ =`, `core::mem::drop()`, `core::mem::forget()`, and early `return`/`?` without `close_session(self)`), preventing silent session/VRAM/`epoch_state` leaks.
- **Canonical `C1t_cc` & `B2-obj` MCP Harmony (`RFC-011`):** MCP uses **`B2-obj` Draft 2020-12 `json_schema`** (`additionalProperties: false`, zero `prefixItems`, unconstrained `{"type":"string"}` + post-parse `aion-ir` validation, `p99 <= 100 µs/tok`). Canonical `.aion` uses `C1t_cc` (mandatory pure `:fp :strict` `@oracle` when `quant != "none"`):
```aion
@epoch(1)
@intent("Denoise 64-sample frame with pinned fp16 IREE kernel")
@provenance(architect,1,aion.init)
@effects(device.dispatch)
@policy(
  cuda_mem_cap_mb=1536,
  residency_hint="DeviceVRAM",
)
@fp(strict)
@oracle{dsp.denoise_fp16_ref(inp)}
model dsp.denoise_m hash("bfcee1f2cfec0000000000000000000000000000000000000000000000000000") quant(fp16) runtime(iree_cuda_sm120)
  (inp:Slice<f32>)->out:Slice<f32>;
```
*(In `MiniModelNode`, `scalar_oracle`/`variants` use `::` paths, mandatory `,\n` on multiline `@policy`/`@route`; `return`/`break`/`continue`/`?` are banned inside `@oracle` and `for_lanes`.)*

---

## 7. Contract 9 Diagnostics (`10` `MM_*` Codes, `<= 250` UTF-8 B, 4-Step Trim)

All `MM_*` codes emit canonical sorted 5-key compact JSON (`SPEC-002` §6 4-step UTF-8 trim, `encode_bytelit` counterexample escaping, `repair_op <= 16` UTF-8 B; zero raw IREE/C++ error walls or host paths; live max **`187 B`**). Drain timeout reuses `RFC-008` §7's `DLL_QUIESCENT_TIMEOUT` (**`ERR_INVALID_ARG` / `2`, `violated_clause_idx = 6`, `suggested_ast_repair_op = "drain_epoch_ctr"`**).

- **Toolchain & IREE Normalization (`SPEC-PROJECTION-DIAG-MAP` `#38`):** Backend/verifier failures from `clang++`, `rustc`, `ESBMC`, `slangc`/`spirv-val`, `nvcc`, `llvm-mca`, and `ASan`/`UBSan`/`libFuzzer` route through `SPEC-PROJECTION-DIAG-MAP`'s 6-stage `.aion.map.json` normalizer (Stage 2 strip-only → tool adapter → `I_out`/`I_src` lookup → Stage 5 redact + `encode_bytelit` → Stage 6 `<= 250 B` Contract 9 JSON). Because `SPEC-PROJECTION-DIAG-MAP`'s 8 built-in adapters exclude **`iree-compile`** and **`libiree_runtime` (`iree_status_t`)**, raw IREE MLIR/C++ diagnostics MUST pass a dedicated strip/redact/bound gate before emission: cap raw capture (`<= 2 MiB` total / `<= 16 KiB` line), strip ANSI/OSC/CRLF/control/bidi bytes, extract only the status code token or top diagnostic class (dropping MLIR IR dumps, C++ template walls, and stack frames), redact absolute POSIX/Windows paths, `file://` URIs, `0x[0-9a-fA-F]{12,16}` addresses, env vars, and secrets, map to the appropriate `MM_*` code (defaulting unmapped compile/runtime faults to `MM_HAL_ISOLATION_FAIL`), escape counterexample values via `RFC-011` §1.2 `encode_bytelit` (`<= 24 B`/val, max 2 keys), and enforce `SPEC-002` §6's 4-step UTF-8 trim to `<= 250` UTF-8 B.

| `error_code` | `clause` | `suggested_ast_repair_op` | Trigger Condition |
| :--- | :---: | :--- | :--- |
| `MM_BAD_MANIFEST` | `0` | `fix_amf_hdr` | Bad `magic`/`fmt_ver`/`abi_ver`/reserved/flags, `st_size != 192+128*C`, `codec==2 && b0==0`, odd `i4` pad != `0`, or non-monotonic `chunk_idx` |
| `MM_DIGEST_MISMATCH` | `1` | `repin_model_b3` | `0xCB` `model_hash`, post-commit `hdr[96..128] != 0xA1`, `0xCC` `chunk_blake3`, or `raw_blake3` mismatch |
| `MM_CHUNK_TOO_LARGE` | `0` | `split_chunk_64m` | Single chunk `> 64 MiB`, `chunk_count > 1024`, or `total > 4 GiB` |
| `MM_ZIP_BOMB_RATIO` | `1` | `store_raw_chunk` | `codec==2 && raw_len > 16 × stored_len`, or LZ4/CBOR decode cap fail |
| `MM_UNSAFE_PATH` | `0` | `use_safe_relpath` | Fails `SafeRelPath`, symlink/reparse, `st_nlink != 1`, or bad file mode |
| `MM_QUANT_SCALE_INVALID` | `2` | `fix_quant_scale` | `scale <= 0`, `NaN`/`±Inf`, `NaN` quant input, invalid `group_size`, or OOB `zp` |
| `MM_ORACLE_PARITY_FAIL` | `2` | `match_quant_ref` | Differential fuzz vs exact `QuantKind` oracle exceeds `max_ulp == 0` |
| `MM_TIER1_FORBIDDEN` | `3` | `pin_tier_ceil_2` | Requests `tier_ceil == 1` with `max_macs > 64` or missing `0xB1` proof |
| `MM_VRAM_CAP_EXCEEDED` | `4` | `evict_or_cpu` | `live_vram + req_vram > cuda_mem_cap_mb * 1 MiB` (`1536 MiB` WSL2) |
| `MM_HAL_ISOLATION_FAIL` | `5` | `use_rtld_local` | Missing `RTLD_LOCAL`/`LOAD_LIBRARY_SEARCH_*`, bad `0xFC`, or missing HAL sym |

---

## 8. Live Verification Evidence (`2026-12-25`, Round 2 Baseline) & Remaining `v0.5` Exit Gates

### 8.1 Real Container Measurements
- **ABI Layout (`clang++ 23.1.8 -std=c++23 -O2 -Wall -Wextra -Werror`, `/tmp/verify_mm_abi.cpp`):** `MM_ABI_OK hdr=192 chunk=128 handle=64 slot=64`; all `offsetof`, `is_standard_layout_v`, `is_trivially_copyable_v`, and `std::atomic_ref<uint32_t|uint64_t>::is_always_lock_free` passed.
- **Slot Drain `TSan` (`clang++ 23.1.8 -std=c++23 -O2 -fsanitize=thread`, `/tmp/verify_mm_tsan.cpp`):** `MM_TSAN_OK sum=2505000`; `500` cycles (`10,000` concurrent `seq_cst` admit-before-`desc_ptr` reads vs `CAS(DRAIN_BIT)` close/delete), **`0` data races**.
- **Shadow `rustc` (`rustc 1.101.0 --edition=2024 --emit=metadata -D unsafe_code -D unused_must_use`, `/tmp/verify_mm_shadow.rs`):** `MM_RUSTC_SHADOW_OK` (`0` `unsafe`; both `VerifiedModel<'lib>` & `ForeignOwnedModel<'lib>` `#[must_use]`, `Send`, `!Sync`, `!Copy`) and negative leak test **`MM_RUSTC_MUST_USE_REJECT_OK`**.
- **`ESBMC 8.9.0` (`Bitwuzla 0.9.0`, `prlimit --as=8589934592 --cpu=5 --nofile=128 --core=0 --fsize=67108864 --overflow-check --unsigned-overflow-check --multi-property`, `/tmp/verify_mm_esbmc.c`):** **`44/44` properties passed (`VERIFICATION SUCCESSFUL`, total `0.022s`, avg `0.000s/property`)** covering directory bounds, exact `.amf` `st_size`, `codec`/`b0` pairing, `16:1` anti-zip-bomb math, overflow-free `1536 MiB` VRAM admit/release, packed `u64` `epoch_state`, `tier_ceil = 2` forcing, and widened `i32` subtraction for `int8_asym`/`int4_group`.
- **Python Micro-Benchmarks (`/opt/aion-venv/bin/python3`, `blake3 1.0.12`, `cbor2 6.3.0`, `llguidance 1.11.0`, `/tmp/verify_mm_py.py`):**
  - Exact `QuantKind` oracles (`f32`, `fp16` incl. `2^-24` subnormal & overflow, `bf16` RNE ties, `int8_sym`, `int8_asym` widened `±255`, `int4_group` low-nibble-first/sext/widened `±15`/odd-tail pad): all passed; **`bad_scale_rejects=4/4`**, **`nan_rejects=3/3`**, **`odd_pad_rejected=True`**, `SafeRelPath` regex verified.
  - `3`-chunk acyclic manifest (`4 KiB` mock `.vmfb` + `2 × 4 MiB` shards = `8,392,704 B`, `amf_bytes=576 B`): `0xCB -> 0xA1` + post-commit check **`13.37 ms`** (`model_hash=bfcee1f2cfec`, `contract_hash=0b076574796b`); `Tuple-CBOR` `"Mm"` sidecar **`153 B`** (`sidecar_b3=803029779622`).
  - Contract 9 diagnostics: **`10/10` passed (`max=187 B <= 250 B`, all `repair_op <= 16 B`)**.
  - `B2-obj` `json_schema` `LLTokenizer("byte")` (`198` tok, `enable_ff_tokens=False`): **`compile=0.46 ms`, `p50=1.77 µs`, `p95=11.16 µs`, `p99=31.87 µs`**.
- **Live `IREE 3.15.0` Smoke Test (`/opt/aion-venv/bin/iree-compile` & `iree-run-module`, `/tmp/mm_smoke.mlir`):** `f32` `vec_fma` (`llvm-cpu`, `znver4`, `compile=721 ms`, `vmfb=9,752 B`, `run=91 ms`, exact `64xf32=7`); `f16` `vec_fma_f16` (`vmfb=9,812 B`, exact `64xf16=7`); `vulkan` (`rdna4`, `vmfb=7,832 B`, runtime Vulkan unavailable on WSL2 `llvmpipe`).

### 8.2 Remaining `v0.5` Exit Gates & Spawned Child Card
1. **Runtime Implementation (`crates/aion-codegen-accel` & `crates/aion-runtime`):** `.amf` safe loader (`memfd_create` seal), acyclic `0xCB -> 0xA1` verifier, LZ4 block decode, `ExternVTable` `libiree_runtime` plugin loader (`DF_1_NODELETE`), `AionModelSlotV1` trampoline (`AION_DRAIN_TIMEOUT_MS=5000`), and `AionCudaCtxGuard` `reg_mu` + `1536 MiB` VRAM accounting/reset recovery.
2. **Differential Fuzz & GPU/Shader CI:** `>= 100k` oracle fuzz vectors (`fp16`/`bf16`/`int8`/`int4_group`) across `iree_cpu_llvm` and `iree_cuda_sm120` (`AION_CUDA_TEST_MEM_CAP_MB=1536`); `spirv-val` on extracted SPIR-V; full `TSan` `infer` + `close` + `reset` stress; `ASan`/`UBSan` FFI quarantine (`hard_rss_limit_mb=2048`).
3. **Real Tokenizer & Registry Sync:** Real `o200k_base`/`cl100k_base`/`Llama-3`/`Qwen` `B2-obj` MCP latency gate (`p99 <= 100 µs/tok`); register `0xCB..0xCD`, `"Mm"`, and `MM_*` codes in `docs/00_MASTER_CONTRACTS.md` upon `/approve`.
4. **Spawned Child Card (If Needed):** **`RFC-QUANT-TOL-ULP`** (`docs/rfcs/RFC-015_quant_tol_ulp_contract.md`, `pipeline:rfc`, `semver:major`) — separate `0xA1`/`0xB2`-bound `quant_tol_ulp` field for explicit human `/approve` from `kuncarous` if future Tensor Core / NPU backends cannot hit `0` ULP vs exact-rounded `fp16`/`bf16` oracles.
