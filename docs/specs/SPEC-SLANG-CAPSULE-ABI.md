# SPEC-SLANG-CAPSULE-ABI: Slang Cross-Vendor GPU Descriptor-Set ABI & Strict-IEEE SPIR-V Harness

**Status:** Phase-A Specification — Round 3 (`#44` / `Task #44`, `pipeline:spec`, `semver:minor`, `milestone:v0.4`)
**Target Crates:** `crates/aion-codegen-accel`, `crates/aion-runtime`, `crates/aion-ir`, `crates/aion-verify`, `crates/aion-mcp`.
**Contracts:** Companion Slang/SPIR-V/DXIL/Metal ABI spec spawned from `RFC-007` §8; enforces **Contracts 1–11**, `RFC-011` (`C1t_cc`, `B2-obj` MCP `json_schema`, `Tuple-CBOR` `.aib`, `ByteLit`, hybrid explicit `return`/`?`, `break`/`continue` banned in `for_lanes`), and WSL2 constraints (`AION_CUDA_TEST_MEM_CAP_MB=1536`, `llvm-mca -mcpu=znver4`, `spirv-val`, `nvcc -ccbin /usr/bin/g++-13 -arch=sm_120`).
**Upstream / Siblings:** `RFC-003` (`0xB1`/`0xB2`, §4.2, §5.1), `RFC-007` (`0xC5`/`0xC6`), `RFC-008` (`AionStatus`, §5 drain), `SPEC-RING-DMA-ABI` (`#33`, `VK_TIMELINE`), `SPEC-GPU-HYBRID` (`#23`, Law 2), `SPEC-STENCIL-FMT` (`0xC0..0xC4`, `STN-U05`), `SPEC-AIB-LARGE-LUT` (`#39`), `SPEC-PROJECTION-DIAG-MAP` (`#38`), `INFRA-001` §4 (`prlimit`/ASan), `INFRA-002` (`#42`, Win/macOS CI).
**Verifiers:** `/tmp/verify_slang_abi.cpp`, `/tmp/verify_slang_shadow.rs`, `/tmp/verify_slang_harness.py` (Round 1 baselines; Round 3 updates listed in §8).

---

## 1. Scope, Core Finding, Disjoint Tags & Architecture

`SPEC-SLANG-CAPSULE-ABI` locks AION's cross-vendor Slang GPU capsule ABI (`slang-spirv`, `slang-dxil`, `slang-metal`, `SPEC-001` §9 `isa_mask` bits `8..10`) across three fixed descriptor sets (+ canonical `PUSH_CONST` sentinel `(3,0)`), a `32 B` push-constant header (`+ 0..96 B` extra immediates), strict-IEEE SPIR-V/MSL enforcement, and a deterministic, sandboxed `slangc` + binary audit + `spirv-val` conformance harness.

> [!IMPORTANT]
> **Empirical Slang `2026.24.2` Strict-IEEE Gaps:** Compiling with `-fp-mode precise -denorm-mode-fp{W} preserve` emits `OpCapability DenormPreserve`, `OpExtension "SPV_KHR_float_controls"`, `OpExecutionMode DenormPreserve <W>`, and `OpDecorate %id NoContraction` on scalar `OpFMul`/`OpFAdd`, **but (1) omits `SignedZeroInfNanPreserve` (`4466`/`4461`) and `RoundingModeRTE` (`4467`/`4462`), (2) omits `NoContraction` on `OpDot` (`148`) and `OpFRem` (`140`), and (3) emits raw `a * b + c` in `-target metal` with no contraction pragma**. AION therefore mandates a **deterministic Emit -> `OpTypeFloat`-Verified Masked Patch/Audit -> `spirv-val` / MSL-flag gate** before sealing any `:fp :strict` capsule.

1. **Disjoint `BLAKE3-256` Domain Tags (`0xC7..0xC9`):** Adjacent to `SPEC-STENCIL-FMT` (`0xC0..0xC4`) and `RFC-007` (`0xC5..0xC6`); disjoint from `0xA1..0xA4`, `0xB1..0xB5`, `0xD0..0xD3`, `0xE0..0xE7`, and `0xF0..0xFF`. Zero `CRC32` appears in capsule artifacts (Contract 1).
2. **Disjoint `Tuple-CBOR` Tag (`"Sl"`):** Disjoint from `"Ab"`, `"As"`, `"Br"`, `"Cd"`, `"Co"`, `"Ec"`, `"Fl"`, `"Fr"`, `"Ft"`, `"Gs"`, `"Mg"`, `"Nt"`, `"Ro"`, `"Rt"`, `"Sf"`, `"Sg"`, `"Sp"`, `"Tp"`, `"Ur"`, `"Wh"`.
3. **Non-Goals:** CUDA `sm_120` kernel ABI (`RFC-007`), `:ring-dma` slot control headers (`SPEC-RING-DMA-ABI`), dual-cursor stealing / Schmitt hysteresis (`SPEC-GPU-HYBRID`), graphics/raytracing pipelines, and `llvmpipe` timing calibration (functional parity only).

```mermaid
flowchart LR
  AST["C1t_cc AST (@fp strict)\nslang-spirv | dxil | metal"] --> SC["prlimit slangc 2026.24.2\n-fp-mode precise + denorm preserve"]
  SC --> PA["Binary SPIR-V Post-Pass\nOpTypeFloat(22) subset check + masked SZINP/RTE"]
  PA --> AU["Bounded Word-Stream Auditor\nwc/id_bound/UTF-8 | NoContraction | No FTZ/RTZ"]
  AU --> SV["prlimit spirv-val v2026.5\nspv1.5 + vulkan1.2 --scalar-block-layout"]
  SV --> SE["Seal 0xC7 / 0xC8 / 0xC9 (.aib 'Sl')\nVerifiedSpv<'m> -> Pipeline RO"]
  SE --> RT["VkTimeline (sync_kind=2)\nMSL (-fno-fast-math -ffp-contract=off) / DXIL"]
```

---

## 2. Cross-Vendor Descriptor-Set, Push-Constant & Buffer ABI

### 2.1 Three Fixed Descriptor Sets + `PUSH_CONST` Canonical Sentinel
All storage buffers use `SoA-32` layout (`128 B` base alignment, `-fvk-use-scalar-layout` / `VK_EXT_scalar_block_layout`). Maximum **`8` bindings per set** (`<= 32` total). `set_index` and `binding_index` in `AionSlangBindingV1` are **always canonical logical** across all backends (never overwritten by backend register-space collapse).

| Canonical `(set, binding)` | Name | `res_kind` / Slang Resource Type | Access / Purpose |
| :---: | :--- | :--- | :--- |
| **`(0, 0)`** (`space0`) | `in_buf` | `1` / `StructuredBuffer<T>` | `NonWritable` hot input stream (`in_pin[slot]` / `dev_in[slot]`, `<= 128 MiB`) |
| **`(0, 1)`** (`space0`) | `out_buf` | `2` / `RWStructuredBuffer<T>` | Hot flat output stream (`out_pin[slot]` / `dev_out[slot]`, `<= 128 MiB`) |
| **`(0, 2)`** (`space0`) | `aux_buf` | `1` / `StructuredBuffer<T>` | Optional `NonWritable` secondary stream (`flags.b3=HAS_AUX_BUF`) |
| **`(0, 3)`** (`space0`) | `err_buf` | `2` / `RWStructuredBuffer<uint>` | Optional `16 B` atomic-latched trap sink `[trapped, code, first_tid, ovf_kind]` (`flags.b2`, §5.2; **no stripping** when `flags.b6=1`) |
| **`(0, 4..7)`** (`space0`) | `extra_k` | `1\|2` / `(RW)StructuredBuffer<T>` | Optional extra kernel SSBOs (ascending binding order, zero gaps) |
| **`(1, 0)`** (`space1`) | `const_slots` | `3` / `ConstantBuffer<AionSlangConstBlock>` | Sealed RO `const_slot` scalars baked at `<= 2 ms` boot gate (`0xA1`) |
| **`(1, 1)`** (`space1`) | `lut_buf` | `1` / `StructuredBuffer<T>` | Optional `NonWritable` `ConstDecl` / `.aib` LUT (`SPEC-AIB-LARGE-LUT`, `<= 64 MiB`) |
| **`(2, 0)`** (`space2`) | `fr_buf` | `2` / `RWStructuredBuffer<uint64_t>` | Optional telemetry sink (`SPEC-FLIGHT-RECORDER`, `v0.5`; omitted if unused) |
| **`(3, 0)`** *(sentinel)* | `pc` | `4` / `ConstantBuffer<AionGpuPushV1>` | Push/root constant block (`32..=128 B`; unique key disjoint from sets `0..=2`) |

### 2.2 Cross-Backend Slot Mapping Rules & Boot-Gate Capability Probe
| Target (`isa_mask`) | Binding Syntax | Constant / Push-Constant Slot | Reflected Output & Host Lookup Key |
| :--- | :--- | :--- | :--- |
| **`slang-spirv`** (`bit 8`) | `[[vk::binding(b, s)]]` | `[[vk::push_constant]]` (`32..=128 B`) | Exact `(DescriptorSet=s, Binding=b)`; scalar layout (`--scalar-block-layout`). Host binds by **`(set_index, target_slot)`** (`target_space == set_index`; `0xFF` for `PUSH_CONST`). |
| **`slang-dxil`** (`bit 9`) | `-parameter-blocks-use-register-spaces` / explicit `: register(..., spaceS)` (or default collapsed `space0`) | `cbuffer pc_0 : register(b1)` (NOT `b0`!) | Live `-target hlsl -profile cs_6_6` without explicit spaces collapsed `space1->space0`: `const_slots_0: b0`, `pc_0: b1`, `in_buf_0: t0`, `aux_buf_0: t1`, `lut_buf_0: t2`, `out_buf_0: u0` (`err_buf` stripped). Canonical `(set_index, binding_index)` stays **disjoint logical**; store reflected `spaceS` in `target_space` and **bind DX12 strictly by `(target_space, reg_class(res_kind), target_slot)`** (`1->'t'`, `2->'u'`, `3\|4->'b'`). Binary DXIL requires `dxc` (`INFRA-002` `#42`). |
| **`slang-metal`** (`bit 10`) | Sparse `[[buffer(slot)]]` | `[[buffer(push_slot)]]` (e.g. `[[buffer(6)]]`) | Live `-target metal` leaves a **gap at `[[buffer(3)]]`** when `err_buf` is unused (`0,1,2,4,5,6`). Host binds strictly by reflected **`target_slot`** (`target_space == 0xFF`); compile MSL with **`-fno-fast-math -ffp-contract=off`** (§5.2). |

- **Natural/Scalar Alignment Law & Boot-Gate Feature/Float-Control Probe:** `u64` fields inside `AionGpuPushV1` MUST sit at 8-byte-aligned offsets (offset `0`). At the boot gate, every Vulkan host driver probes **both** (only after §5.2 proves `used_fp_widths(spv) ⊆ hdr.fp_width_mask`):
  1. `VkPhysicalDeviceVulkan12Features`: `scalarBlockLayout` (when `strict_flags.b4 == 1`), `shaderInt64` (when 64-bit integer ops are present), `shaderFloat16` (when `fp_width_mask.b0 == 1`), and `shaderFloat64` (when `fp_width_mask.b2 == 1`).
  2. `VkPhysicalDeviceFloatControlsProperties`: for **each width `W` set in `hdr.fp_width_mask`** (`{16 if b0, 32 if b1, 64 if b2}`), probe `shaderDenormPreserveFloat{W}`, `shaderSignedZeroInfNanPreserveFloat{W}`, and `shaderRoundingModeRTEFloat{W}`. Do **not** demand FP16/FP64 float-control bits for F32-only kernels (`fp_width_mask == 0x2`) — valid **solely** because `audit_strict_ieee_spv` fails closed if any `OpTypeFloat` width is absent from `hdr.fp_width_mask`.
  Absent required features/properties fall back cleanly to `x86-avx512`/`scalar-ref` (`CAPSULE_ISA_UNAVAILABLE`).

---

## 3. Exact `#[repr(C)]` Binary Wire Formats (Little-Endian, Zero Padding)

All wire structures are `std::is_standard_layout_v`, `std::is_trivially_copyable_v`, unsigned little-endian, with zero implicit padding. All `reserved` fields and undefined flag bits MUST equal `0`.

### 3.1 Push-Constant Header — `AionGpuPushV1` (`32 B`, `align(8)`)
Leaves `96 B` headroom inside Vulkan's guaranteed `128 B` minimum `maxPushConstantsSize` for trailing kernel scalar immediates (`extra_push[0..extra_push_bytes]`, checking `extra_push_bytes <= 96` before `push_const_bytes = 32 + extra_push_bytes <= 128`).

| Off | Size | Field | Type | Invariant |
| :---: | :---: | :--- | :--- | :--- |
| `0` | `8` | `epoch_seq` | `u64` | Monotonic active epoch (`>= 1`; matches `AionRingSlotHdr.epoch_seq`) |
| `8` | `4` | `elem_count` | `u32` | Logical element count (`<= total_chunks * chunk_elems`) |
| `12` | `4` | `flags` | `u32` | `b0=FP_STRICT, b1=GPU_SLAB_SOA32, b2=HAS_ERR_BUF, b3=HAS_AUX_BUF, b4=HAS_LUT_BUF, b5=RECORD_TAPE, b6=HAS_INT_TRAP, 7..31=0`; **invariant: `b6 => b2`** |
| `16` | `4` | `chunk_elems` | `u32` | Multiple of `lcm(16, 32) = 32` (`SPEC-RING-DMA-ABI` §2.2) |
| `20` | `4` | `stride_bytes` | `u32` | Element byte stride (`> 0`, matches `SoA-32` / scalar layout) |
| `24` | `4` | `wrap_gen_lo` | `u32` | Low 32 bits of `epoch_seq / ring_depth` (`N=3` modulo-3 wrap guard) |
| `28` | `4` | `reserved` | `u32` | MUST be `0` |

### 3.2 Reflected Binding Entry — `AionSlangBindingV1` (`32 B`, `align(8)`)
Sorted strictly ascending by **canonical logical `(set_index, binding_index)`** (strictly unique pairs across **all** backends, driving deterministic `0xC8`/`0xC9`). DX12/HLSL reflection additionally enforces uniqueness of `(target_space, reg_class(res_kind), target_slot)` where `reg_class: {1->'t', 2->'u', 3|4->'b'}`.

| Off | Size | Field | Type | Invariant |
| :---: | :---: | :--- | :--- | :--- |
| `0` | `2` | `set_index` | `u16` | Canonical logical set (`0..=2`), or **`3` exclusively for `res_kind == 4` (`PUSH_CONST`)**; never collapsed |
| `2` | `2` | `binding_index` | `u16` | Canonical logical binding within set (`0..=31`; MUST be `0` when `set_index == 3`) |
| `4` | `2` | `res_kind` | `u16` | `1=RO_SSBO, 2=RW_SSBO, 3=UNIFORM_CB, 4=PUSH_CONST` (`4 <=> set_index==3 && binding_index==0`) |
| `6` | `1` | `access_flags` | `u8` | `b0=READ, b1=WRITE, b2=NON_WRITABLE, b3=IMMUTABLE_LUT, b4=ERR_SINK, b5=OPTIONAL, 6..7=0` |
| `7` | `1` | `target_space` | `u8` | Reflected HLSL/DXIL `spaceS` (`0..=3`); `set_index` on Vulkan descriptors; `0xFF` on Metal or Vulkan `PUSH_CONST` |
| `8` | `4` | `elem_stride_bytes` | `u32` | Element stride in bytes (`0` for untyped/push constants) |
| `12` | `4` | `target_slot` | `u32` | Reflected backend slot (Vulkan `binding`, Metal `[[buffer(N)]]`, DX12 register index) |
| `16` | `8` | `max_bytes` | `u64` | Hard buffer ceiling (`<= 128 MiB` DMA; `<= 64 MiB` LUT; `16 B` `err_buf`; `32..=128 B` `PUSH_CONST`) |
| `24` | `8` | `name_hash_b3_lo64` | `u64` | Low 64 bits of `BLAKE3-256(name_utf8)` |

### 3.3 Capsule Header — `AionSlangCapsuleHdrV1` (`192 B`, `align(64)`)
| Off | Size | Field | Type | Invariant |
| :---: | :---: | :--- | :--- | :--- |
| `0` | `8` | `magic` | `[u8; 8]` | Exact ASCII `"AIONSLG1"` |
| `8` | `4` | `abi_version` | `u32` | Exact `0x0001_0000` (`AionAbiV1`, `SPEC-001` §10) |
| `12` | `4` | `lang_epoch` | `u32` | `>= 1` (`1` under `RFC-011` Option A) |
| `16` | `4` | `target_kind` | `u32` | `1=SPIRV_1_5, 2=DXIL_6_6, 3=METAL_3, 4=HLSL_6_6` |
| `20` | `4` | `fp_mode` | `u32` | `0=STRICT` (default), `1=REASSOCIATIVE` (Tier-1 `0xB1` + finite/non-NaN proved only) |
| `24` | `4` | `fp_width_mask` | `u32` | `b0=F16, b1=F32, b2=F64, 3..31=0`; MUST satisfy **`used_fp_widths(spv) ⊆ masked(fp_width_mask)`** (and `!= 0` iff float types/ops exist); drives masked patch/audit/probe |
| `28` | `4` | `strict_flags` | `u32` | `b0=DENORM_PRESERVE, b1=SIGNED_ZERO_INF_NAN, b2=ROUNDING_RTE, b3=NO_CONTRACTION, b4=SCALAR_LAYOUT, b5=INT_TRAP_BUF, b6=TIMELINE_SYNC, 7..31=0` |
| `32` | `12` | `workgroup_xyz` | `[u32; 3]` | Default `[32, 1, 1]`; `wx * wy * wz <= 1024` |
| `44` | `4` | `push_const_bytes` | `u32` | `32 <= push_const_bytes <= 128`, multiple of `4` |
| `48` | `4` | `binding_count` | `u32` | `<= 32` |
| `52` | `4` | `fp_reassoc_max_ulp` | `u32` | MUST be `0` when `fp_mode == 0`; when `fp_mode == 1`, bound by transitive Tier-1 `0xB1` receipt over `u32_le(fp_reassoc_max_ulp)` |
| `56` | `8` | `entry_name_hash_lo64` | `u64` | Low 64 bits of `BLAKE3-256(entry_name_utf8)` |
| `64` | `32` | `contract_hash` | `[u8; 32]` | Node `0xA1` digest (`SPEC-001` §11) |
| `96` | `32` | `body_hash` | `[u8; 32]` | Node `0xA3` digest |
| `128` | `32` | `spv_blake3` | `[u8; 32]` | `0xC7` digest over sealed shader binary |
| `160` | `32` | `abi_digest_b3` | `[u8; 32]` | `0xC8` digest over `hdr[0..160]` (covers `fp_reassoc_max_ulp`) + sorted `bindings_le` |

---

## 4. `BLAKE3-256` Domain Tags (`0xC7..0xC9`), `.aib` `"Sl"` & `RFC-011` Harmony

| Tag | Artifact / Field | Exact Canonical Preimage (Little-Endian) |
| :---: | :--- | :--- |
| **`0xC7`** | `spv_blake3` | `0xC7 \|\| u32_le(target_kind) \|\| u32_le(fp_mode) \|\| u32_le(strict_flags) \|\| artifact_bytes` |
| **`0xC8`** | `abi_digest_b3` | `0xC8 \|\| hdr[0..160] \|\| bindings_sorted_le` (non-circular: excludes offset `160..192`; includes `target_space` byte) |
| **`0xC9`** | Optional `.aib` `"Sl"` sidecar | `0xC9 \|\| cbor_canonical(["Sl", fmt_ver, lang_epoch, target_kind, fp_mode, fp_width_mask, strict_flags, [wx,wy,wz], push_bytes, fp_reassoc_max_ulp, contract_hash, body_hash, spv_b3, abi_b3, bindings[]])` |

- **`RFC-011` Codec Harmony:** Canonical `.aion` (`C1t_cc`, 2-space indent, zero tabs/CRLF, universal `::`, explicit `return`, `?`, `break`/`continue` banned in `for_lanes`) NEVER embeds raw `.spv`/`.dxil`/`.metal` blobs. Reflection sidecars use RFC 8949 deterministic `Tuple-CBOR` (`.aib`, `canonical=True`, native `bstr`, `<= 64 MiB`, depth `<= 64`, no indefinite lengths/duplicate keys). MCP tools configuring/inspecting Slang capsules MUST use **`B2-obj` relaxed-string `json_schema`** (`additionalProperties: false`, zero `prefixItems`, unconstrained `{"type":"string"}` + post-parse `aion-ir` validation, `p99 <= 100 µs/tok`). `ByteLit <= min(4096 B, node <= 2048 tok)`.

---

## 5. Strict-IEEE SPIR-V / MSL Decoration Law & Sandboxed Validation Harness

### 5.1 Canonical `slangc` Command Line & Subprocess `prlimit` Isolation
```bash
env -i PATH=/opt/slang/bin:/usr/bin prlimit --as=4294967296 --cpu=5 --nofile=128 --core=0 --fsize=134217728 \
  -- timeout -k 0.5s 5.0s slangc <src.slang> -target spirv -profile spirv_1_5 -entry <ep> \
  -fp-mode precise -denorm-mode-fp32 preserve [-denorm-mode-fp16 preserve] [-denorm-mode-fp64 preserve] \
  -fvk-use-scalar-layout -fvk-use-entrypoint-name -reflection-json <ep>.reflect.json -o <ep>.raw.spv
```
*(Emit `-denorm-mode-fp{W} preserve` matching `hdr.fp_width_mask`. Omit `-stage compute` when source declares `[shader("compute")]` to avoid `warning[E00030]`. For `slang-hlsl`/`slang-dxil`: add **`-parameter-blocks-use-register-spaces`** or explicit `: register(..., spaceS)` with `-target hlsl|dxil -profile cs_6_6 -fp-mode precise -reflection-json <ep>.reflect.json` under the same `prlimit` (`4 GiB` AS / `5 s` wall / `128 MiB` fsize for `slangc`/`dxc`/`metal`; `2 GiB` AS / `2 s` wall / `64 MiB` fsize for `spirv-val`). For `slang-metal`: `-target metal -fp-mode precise`, then compile MSL with `metal -fno-fast-math -ffp-contract=off`. Parse `<ep>.reflect.json` via `SafeRelPath` (`O_NOFOLLOW|RESOLVE_BENEATH` / `FILE_FLAG_OPEN_REPARSE_POINT`) capped at **`<= 4 MiB`**, nesting depth **`<= 64`**, array len `<= 1024`, strict UTF-8, and strict duplicate-key rejection.)*

### 5.2 Binary SPIR-V Post-Pass, `OpTypeFloat` Audit & Fail-Closed Word-Stream Bounds (`spirv.h`)
All `OpExecutionMode` injections in `patch_strict_ieee_spv` are **masked strictly to widths set in `hdr.fp_width_mask`** (`{16 if b0, 32 if b1, 64 if b2}` — **never** unconditionally `{16,32,64}`), gated by scanning every `OpTypeFloat (22)` in the module.

- **Fail-Closed Native Word-Stream Parser Bounds (Contract 10, fixing Round 1 `/tmp/verify_slang_harness.py` gaps):**
  1. Require `20 <= len <= 16 MiB`, `(len & 3) == 0`, magic `0x07230203`, and **`1 <= id_bound (words[3]) <= 1,048,576`** (reject any result/type ID `>= id_bound`).
  2. Enforce **per-opcode minimum word-count (`wc`) checks before indexing any `w[k]`**: `OpExtension (10): wc >= 2`, `OpEntryPoint (15): wc >= 4`, `OpExecutionMode (16): wc >= 4` (float-control modes), `OpCapability (17): wc >= 2`, `OpTypeFloat (22): wc >= 3`, `OpDecorate (71): wc >= 3` (`wc >= 4` for `Binding`/`DescriptorSet`), `OpMemberDecorate (72): wc >= 4`, `OpGroupDecorate (74): wc >= 2`, `OpDecorateId (332): wc >= 3`, audited FP ops `wc >= 3` (`w[2]` result ID). Any short instruction fails closed with `SLANG_COMPILE_ERR`.
  3. **Strict `OpExtension` UTF-8 decode:** Require an explicit `\0` byte inside `w[1..wc]` with zero-only trailing pad bytes; invalid UTF-8 or unterminated strings return `SLANG_COMPILE_ERR` (never unhandled `UnicodeDecodeError`/panic).

| Requirement (`fp_mode == 0`, `:strict`) | Exact SPIR-V Opcode / Enum ID (`spirv.h`) | Source / Action |
| :--- | :--- | :--- |
| **`OpTypeFloat` width coverage** | Scan **every `OpTypeFloat (22)`** (`wc >= 3`, width `W = w[2]`) | Reject `W ∉ {16,32,64}` or `W ∉ masked(fp_width_mask)` (`SLANG_DENORM_MISSING` / `SLANG_SZINP_MISSING`); `fp_width_mask != 0` iff float types/ops exist |
| Denormal preservation (masked `W`) | `OpCapability DenormPreserve (4464)` + `OpExtension "SPV_KHR_float_controls"` + `OpExecutionMode DenormPreserve (4459) <W>` | Native `slangc` (audited) |
| Signed-zero / `±Inf` / `NaN` preserve (masked `W`) | `OpCapability SignedZeroInfNanPreserve (4466)` + `OpExecutionMode SignedZeroInfNanPreserve (4461) <W>` | **AION post-pass** (audited) |
| Round-to-nearest-even (masked `W`) | `OpCapability RoundingModeRTE (4467)` + `OpExecutionMode RoundingModeRTE (4462) <W>` | **AION post-pass** (cap **explicitly audited**) |
| Reject conflicting FTZ / RTZ modes | Ban `OpCapability DenormFlushToZero (4465)`, `OpExecutionMode DenormFlushToZero (4460)`, `OpCapability RoundingModeRTZ (4468)`, `OpExecutionMode RoundingModeRTZ (4463)` | Auditor fail-closed (`SLANG_DENORM_MISSING` / `SLANG_SZINP_MISSING`) |
| No implicit FMA contraction (full op table) | `OpDecorate %id NoContraction (42)` on **every**: scalar `OpFNegate (127)`, `OpFAdd (129)`, `OpFSub (131)`, `OpFMul (133)`, `OpFDiv (136)`, **`OpFRem (140)`**, **`OpFMod (141)`**; vector/matrix **`OpVectorTimesScalar (142)`**, **`OpMatrixTimesScalar (143)`**, **`OpVectorTimesMatrix (144)`**, **`OpMatrixTimesVector (145)`**, **`OpMatrixTimesMatrix (146)`**, **`OpOuterProduct (147)`**, **`OpDot (148)`** | Native `slangc` + post-pass/audit (`SLANG_NOCONTRACT_MISS`) |
| Zero fast-math modes (all decorate ops) | Reject **any** `FPFastMathMode (40)` under `OpDecorate (71)`, `OpMemberDecorate (72)`, `OpGroupDecorate (74)`, or `OpDecorateId (332)` | Auditor fail-closed (`SLANG_FAST_MATH_BAN`) |
| Binding uniqueness, cap & `err_buf` | Unique `(DescriptorSet (34), Binding (33))`, `set <= 2`, `binding < 32` (`(3,0)` reserved for `PUSH_CONST`); if `flags.b6 == 1`, `(0, 3)` `err_buf` MUST remain present | Auditor fail-closed (`SLANG_BINDING_CONFLICT`) |

- **`OpDot`/`OpFRem` Gap Note:** Live `slangc 2026.24.2` emits `OpDot (148)` and `OpFRem (140)` **without** `NoContraction (42)` under `-fp-mode precise`. Either the AION post-pass injects `OpDecorate %id NoContraction (42)` (verified accepted by `spirv-val` for `spv1.5`/`vulkan1.2`) or the emitter lowers to scalarized `mul`/`add` ops; missing decoration fails closed with `SLANG_NOCONTRACT_MISS`.
- **Metal (`slang-metal`) Strict-IEEE Contraction Guard:** Live `slangc 2026.24.2 -target metal -fp-mode precise` emits raw `a * b + c` with **no** contraction/precise pragma, and MSL defaults to contracting into FMA. For `:strict`, `slang-metal` capsules MUST: (1) compile generated `.metal` with mandatory flags **`-fno-fast-math -ffp-contract=off`**; (2) run a source post-check rejecting `#pragma clang fp contract(fast)` or fast-math overrides (`SLANG_FAST_MATH_BAN` / `SLANG_NOCONTRACT_MISS`); and (3) enforce those flags before sealing `metallib` or binding the compute pipeline.
- **Canonical `qNaN`, `GLSL.std.450` `FMin`/`FMax` vs `NMin`/`NMax`, `Fma`, Law 2 & `overflow=trap`:**
  - **Canonical `qNaN`:** `SignedZeroInfNanPreserve` preserves `NaN` payloads intra-kernel; at canonical ABI/oracle boundaries, normalize any `isNaN(x)` to positive quiet NaN (`f16: 0x7E00`, `f32: 0x7FC0_0000`, `f64: 0x7FF8_0000_0000_0000`) for cross-vendor bit-exact parity.
  - **`FMin`/`FMax` vs `NMin`/`NMax`:** `GLSL.std.450` `FMin (37)`/`FMax (40)` yield **undefined** results if either operand is `NaN`; under `:strict`, **ban `FMin`/`FMax`** unless operands are Tier-1 proven non-`NaN` and emit **`NMin (79)`/`NMax (80)`** (IEEE `minNum`/`maxNum`) or explicit `isnan`-guarded select matching AST signed-zero rules. `Fma (50)` is allowed **solely** for explicit AST `alu::fma`/`simd::vfma`.
  - **Law 2 & Tier-1 `:reassociative`:** Under `:fp :strict` (`SPEC-GPU-HYBRID` §8), chunk pre-reduction is forbidden; write flat outputs to `out_buf[0..n-1]` and run one left-to-right host fold from `acc = a[0]`. `:fp :reassociative` (`fp_mode == 1`) requires transitive **`tier_ceil == Tier-1`** + `0xB1` receipt bound to `contract_hash`/`body_hash`/`u32_le(fp_reassoc_max_ulp)`/`verifier_version` + RFC-003 §4.2 proved finiteness/non-`NaN` flag; wave/CLI gate exits **`EXIT_UNPROVED_ASSUME=41`** on refusal (Contracts 3 & 6).
  - **Atomic `err_buf` First-Trap Latch (`overflow=trap`):** Integer `+ - * / %` and shifts default to `overflow=trap` (`RFC-013` §4). (1) Host MUST **zero-initialize** all `16 B` of `err_buf` before every dispatch with `flags.b2 == 1`. (2) On trap, execute **`InterlockedCompareExchange(err_buf[0], 0u, 1u, prev)`** (SPIR-V **`OpAtomicCompareExchange (230)`**, device scope); **only** the winning thread (`prev == 0u`) writes `err_buf[1..3] = [code, tid, ovf_kind]`. (3) Host reads `err_buf[0..3]` only after `VK_TIMELINE` fence retirement + `SHADER_WRITE -> HOST_READ` barrier, propagating `ERR_TRAPPED_EXC (4)`. (4) Enforce **`flags.b6 => flags.b2`** and **forbid dead-binding stripping of `err_buf`** across all backends when `HAS_INT_TRAP == 1`.
- **`spirv-val` Gate:** Validate every sealed binary under `prlimit` (`2 GiB` AS / `2 s` wall) with **both** `spirv-val --target-env spv1.5 --scalar-block-layout` and `spirv-val --target-env vulkan1.2 --scalar-block-layout` (plus baseline without `--scalar-block-layout` when `SCALAR_LAYOUT == 0`).

---

## 6. Sync, Cross-DLL `AionAbiV1`, FFI Quarantine, `TSan` & Hard Bounds

- **Timeline Sync (`SPEC-RING-DMA-ABI` `#33`):** Uses `sync_kind = 2` (`VK_TIMELINE`), `timeline_val = epoch_seq`, `wrap_gen = epoch_seq / ring_depth` (`N=3` modulo-3; **never** `seq & (N-1)`).
- **Contract 11 Cross-DLL Isolation:** Loader opens Vulkan/Slang shims via `RTLD_LOCAL|RTLD_NOW` / `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR|LOAD_LIBRARY_SEARCH_SYSTEM32`, binds into RO `ExternVTable`, preserves `MXCSR FTZ=0,DAZ=0` + `VZEROUPPER` (and ARM64 `FPCR`) strictly at driver/FFI transitions, runs inside `noexcept`/`catch(...) -> AionStatus` (Win64 SEH `__try`/`__except`), pairs heap allocations with allocating-DLL `AionDropFn`, and decrements `active_epochs` in the **caller trampoline after return** (`RFC-008` §5). All three functions below return closed **`AionStatus` `0..7`** (`0=OK, 1=ERR_BAD_ABI, 2=ERR_INVALID_ARG, 3=ERR_OOB, 4=ERR_TRAPPED_EXC, 5=ERR_OOM, 6=ERR_MISSING_SYM, 7=ERR_EPOCH_MISMATCH`) — **never** raw process exit code `41` (which the CLI/wave gate emits upon `FP_REASSOC_UNPROVED`/`UNPROVED_ASSUME_FORBIDDEN`).
```c
extern "C" AionStatus aion_slang_verify_spv_v1(const AionSlangCapsuleHdrV1* hdr,
    const uint8_t* spv, uint64_t len, uint32_t tier_ceil,
    const uint8_t* verifier_version, uint32_t verifier_ver_len,
    const uint8_t* tier1_receipt_b1, uint32_t receipt_len,
    const uint8_t expected_b3[32]);
extern "C" AionStatus aion_slang_reflect_bind_v1(const AionSlangCapsuleHdrV1* hdr,
    const AionSlangBindingV1* binds, uint32_t count, const AionHostCaps* caps);
extern "C" AionStatus aion_slang_dispatch_v1(void* vk_ctx, const AionSlangCapsuleHdrV1* hdr,
    const AionGpuPushV1* push, const uint8_t* extra_push, uint32_t extra_push_bytes,
    const AionDmaExtent* exts, uint32_t ext_count, AionDmaFenceV1* out_fence);
```
  - `aion_slang_verify_spv_v1`: rejects `hdr == NULL || spv == NULL || expected_b3 == NULL` (`ERR_INVALID_ARG`), rejects unknown bits in `hdr->fp_width_mask` (`3..31`), scans **all `OpTypeFloat (22)`** instructions requiring `used_fp_widths(spv) ⊆ masked(hdr->fp_width_mask)` and `W ∈ {16,32,64}` (`fp_width_mask != 0` iff float types/ops exist), and recomputes **`0xC7` = `BLAKE3(0xC7 || u32_le(hdr->target_kind) || u32_le(hdr->fp_mode) || u32_le(hdr->strict_flags) || spv[0..len])`**, constant-time matching **both** `hdr->spv_blake3` and `expected_b3` (else `ERR_BAD_ABI`). When `hdr->fp_mode == 0`, requires `hdr->fp_reassoc_max_ulp == 0`, `tier1_receipt_b1 == NULL`, `receipt_len == 0`. When `hdr->fp_mode == 1`, requires: (1) live transitive `tier_ceil == 1` (`Tier-1`); (2) `verifier_version != NULL && 1 <= verifier_ver_len <= 64`; (3) `tier1_receipt_b1 != NULL && 0 < receipt_len <= 65536` (`64 KiB` cap); (4) canonical `.aib` `"B1"` receipt whose key equals **`BLAKE3(0xB1 || hdr->contract_hash || hdr->body_hash || u32_le(hdr->fp_reassoc_max_ulp) || verifier_version[0..verifier_ver_len])`** (`RFC-003` §5.1); (5) receipt `tier_ceil == 1`; and (6) receipt `flags` bit asserting **`RFC-003` §4.2 proved finiteness & non-`NaN`**. Failure returns **`ERR_BAD_ABI (1)`** (CLI/wave gate maps to **`EXIT_UNPROVED_ASSUME=41`**).
  - `aion_slang_reflect_bind_v1`: rejects `hdr == NULL || caps == NULL`, `(binds != NULL) <=> (count > 0)`, `count <= 32`, `count == hdr->binding_count` (`ERR_INVALID_ARG`); verifies strictly ascending unique canonical `(set_index, binding_index)` (`(3,0) <=> res_kind==4`), DX12/HLSL unique `(target_space, reg_class(res_kind), target_slot)`, and `VkPhysicalDeviceFloatControlsProperties` over `hdr->fp_width_mask`.
  - `aion_slang_dispatch_v1`: rejects `vk_ctx == NULL || hdr == NULL || push == NULL || out_fence == NULL`, `ext_count > 32`, `(exts != NULL) != (ext_count > 0)`, `(extra_push != NULL) != (extra_push_bytes > 0)` (`ERR_INVALID_ARG`). Checks **`extra_push_bytes <= 96`** and `(extra_push_bytes & 3) == 0` **before** computing `32 + extra_push_bytes == hdr->push_const_bytes` (prevents `u32` wraparound; else `SLANG_PUSH_CONST_OVR` / `ERR_INVALID_ARG`). Validates `flags.b6 => flags.b2` + active zero-init `err_buf`, `push->reserved == 0`, and `push->epoch_seq >= 1`.
- **FFI Quarantine, Guard-Page Canaries & `TSan` (Contracts 10 & 11):** Run `:effects [ffi.external]` / `device.dispatch` shims (`aion_slang_*_v1`, Vulkan/DX12/Metal drivers) and untrusted `.spv`/`.aib`/`.reflect.json` parser fuzzers under **`4 KiB` `PROT_NONE` (POSIX) / `PAGE_NOACCESS` (Windows) guard-page arena canaries** + **`ASan`/`UBSan` quarantine** (`ASAN_OPTIONS=detect_leaks=1:halt_on_error=1:quarantine_size_mb=64:hard_rss_limit_mb=2048` for FFI, `4096` for fuzzing; **omit `RLIMIT_AS` under ASan** due to `~16–20 TiB` virtual shadow, enforcing physical RAM via cgroup `memory.max` + RSS watchdog per `INFRA-001` §4). Require **`TSan`** (`0` data races) across concurrent multi-threaded `aion_slang_dispatch_v1`, `active_epochs` hot-swap drain vs `dlclose`/`FreeLibrary`, atomic `err_buf` CAS latching, `VK_TIMELINE` ring-DMA handoffs, and optional `fr_buf`/CCD fiber retirement.
- **Shadow-`rustc` Mirror (`#![forbid(unsafe_code)]`, `#![deny(unused_must_use)]`):** `#[must_use] VerifiedSpv<'m>` (`Send`, `!Sync` via `PhantomData<Cell<()>>`, `!Copy`) constructs solely after magic/size/`OpTypeFloat`/strict-IEEE/`spirv-val`/`0xC7` (and `0xB1` + finite/non-`NaN` if `fp_mode == 1`) verification and is consumed once by `bind_pipeline(self)` before dispatch.
- **Hard Contract 10 & `ESBMC` Solver Bounds:**
  - **Wire/Parser Bounds:** `spv_bytes <= 16 MiB` (`% 4 == 0`, `>= 20 B`), `id_bound <= 1,048,576`, `reflect.json <= 4 MiB` (depth `<= 64`, array `<= 1024`), `receipt_len <= 64 KiB`, `verifier_ver_len <= 64`, `binding_count <= 32`, `ext_count <= 32`, `set_index <= 3` (`3` = `PUSH_CONST`), `push_const_bytes <= 128` (`extra_push_bytes <= 96`), `workgroup_invocations <= 1024`, `lut_buf <= 64 MiB`.
  - **AST/Lowering & Solver `prlimit` (`SPEC-STENCIL-FMT` `STN-U05`):** AST depth `<= 64`, single-node tokens `<= 2048`, loop unroll `<= 16` for shader lowering. Tier-1 `ESBMC` (`0xB1`) runs under `env -i prlimit --as=8589934592 --cpu=1 --nofile=128 --core=0 --fsize=67108864 -- timeout -k 0.05s 0.30s esbmc --unwind 16 --overflow-check --unsigned-overflow-check --bitwuzla --floatbv` (**no** `--no-unwinding-assertions`). WSL2 caps stay active: `AION_CUDA_TEST_MEM_CAP_MB=1536`, `nvcc -ccbin /usr/bin/g++-13 -arch=sm_120`, `llvm-mca -mcpu=znver4`.

---

## 7. Contract 9 Diagnostics (`8` Codes, `<= 250` UTF-8 B, 4-Step Trim)

All `slangc`/`spirv-val`/auditor failures route through `SPEC-PROJECTION-DIAG-MAP` (zero raw walls or host paths; `encode_bytelit` `<= 24 B`/val, max `2` keys; `repair_op <= 16 B`; `SPEC-002` §6 4-step UTF-8 trim):

| `error_code` | `clause` | `suggested_ast_repair_op` | Trigger |
| :--- | :---: | :--- | :--- |
| `SLANG_COMPILE_ERR` | `0` | `fix_slang_src` | `slangc` failure/timeout, bad magic/size/`% 4 != 0`, `id_bound > 1,048,576`, short `wc`, bad `OpExtension` UTF-8, `0xC7` mismatch, or `reflect.json` cap |
| `SPIRV_VAL_FAILED` | `1` | `fix_spv_contract` | `spirv-val --target-env spv1.5\|vulkan1.2` failure or timeout |
| `SLANG_DENORM_MISSING` | `2` | `add_denorm_pres` | Missing `DenormPreserve (4464/4459)` / `SPV_KHR_float_controls`, forbidden `FTZ (4465/4460)`, or `OpTypeFloat` width `∉ masked(fp_width_mask)` / `{16,32,64}` |
| `SLANG_SZINP_MISSING` | `2` | `inject_szinp` | Missing `SZINP (4466/4461)` / `RoundingModeRTE (4467/4462)`, forbidden `RTZ (4468/4463)`, or `OpTypeFloat` width `∉ masked(fp_width_mask)` |
| `SLANG_NOCONTRACT_MISS` | `3` | `set_fp_precise` | Audited float op (`OpFMul`..`OpDot`/`OpFRem`/`OpFMod`) missing `NoContraction (42)` or missing MSL `-ffp-contract=off` |
| `SLANG_FAST_MATH_BAN` | `3` | `ban_fast_math` | `FPFastMathMode (40)` under `OpDecorate`/`OpMemberDecorate`/`OpGroupDecorate`/`OpDecorateId`, or MSL fast-math pragma |
| `SLANG_BINDING_CONFLICT` | `4` | `dedup_binding` | Duplicate canonical `(set, binding)`, invalid `(3,0) <-> res_kind==4`, duplicate DX12 `(target_space, reg_class, target_slot)`, `set > 3`, `binding >= 32`, or `flags.b6 == 1` missing `err_buf` / `flags.b2 == 0` |
| `SLANG_PUSH_CONST_OVR` | `4` | `shrink_push_cb` | `extra_push_bytes > 96`, `push_const_bytes > 128`, `32 + extra_push_bytes != push_const_bytes`, bad alignment, or misaligned `u64` |

---

## 8. Live Verification Evidence (`2026-12-25`) & Exit Gates

- **`slangc 2026.24.2` + `spirv-val v2026.5` (Round 1 baseline `/tmp/verify_slang_harness.py`):** Multi-set shader (`Set 0` `in/out/aux/err` + `Set 1` `const_slots/lut` + `32 B` `AionGpuPushV1`) compiled in **`266.86 ms`** (`0` warnings, `raw_spv=2276 B`). Round 1 post-pass injected `SZINP`/`RTE` unconditionally for `{16,32,64}` in **`130.1 µs`** (`patched_spv=2388 B`, `+112 B`), skipped `CAP_ROUNDING_RTE (4467)`/`OpTypeFloat` checks, and left `w[1..3]`/`cstr_from_words` unguarded — **superseded by Round 3 `OpTypeFloat`-subset + masked audit + fail-closed `wc`/`id_bound`/UTF-8 rules** (§5.2). `spirv-val` passed `spv1.5` and `vulkan1.2` `--scalar-block-layout` (avg **`3.83 ms`**); `6/6` Round 1 negative tamper checks caught.
- **Round 2 Live Re-Verification (`slangc 2026.24.2`, `spirv-dis`, `spirv-val v2026.5`):**
  - **`dot(a, a) + fmod(a.x, 3.0)` `NoContraction` gap:** `slangc -fp-mode precise -denorm-mode-fp32 preserve` emitted `OpDot (%30)` and `OpFRem (%32)` **without** `NoContraction` (only `OpFAdd (%34)` was decorated). Patching `OpDecorate %30/%32 NoContraction (42)` passed `spirv-val` (`spv1.5`, `vulkan1.2`, `exit 0`).
  - **`spirv.h` opcode verification:** Confirmed `OpExtension = 10`, `OpEntryPoint = 15`, `OpExecutionMode = 16`, `OpCapability = 17`, `OpTypeFloat = 22`, `OpDecorate = 71`, `OpMemberDecorate = 72`, `OpGroupDecorate = 74`, `OpDecorateId = 332`, `OpFRem = 140`, `OpFMod = 141`, `OpVectorTimesScalar = 142`, `OpMatrixTimesScalar = 143`, `OpVectorTimesMatrix = 144`, `OpMatrixTimesVector = 145`, `OpMatrixTimesMatrix = 146`, `OpOuterProduct = 147`, `OpDot = 148`, `OpAtomicCompareExchange = 230`, `GLSLstd450FMin = 37`/`FMax = 40`/`Fma = 50`/`NMin = 79`/`NMax = 80`.
  - **HLSL output (`/tmp/aion_h_test_check.hlsl`, `-target hlsl -profile cs_6_6 -fp-mode precise`):** emitted `const_slots_0: b0` (space0 collapsed from `space1`), `pc_0: b1`, `in_buf_0: t0`, `aux_buf_0: t1`, `lut_buf_0: t2` (space0 collapsed), `out_buf_0: u0` (`err_buf` stripped) — **motivating Round 3's canonical `(set_index, binding_index)` + `(3,0)` `PUSH_CONST` + separate `target_space` + `(target_space, reg_class, target_slot)` DX12 lookup** (§2.2, §3.2). `dxil` failed (`E00100`: `dxcompiler` absent on Linux WSL2 -> `INFRA-002` `#42`).
  - **Metal output (`-target metal -fp-mode precise`):** emitted sparse `in_buf_1 [[buffer(0)]]`, `out_buf_1 [[buffer(1)]]`, `aux_buf_1 [[buffer(2)]]`, **gap at `[[buffer(3)]]`**, `const_slots_1 [[buffer(4)]]`, `lut_buf_1 [[buffer(5)]]`, `pc_1 [[buffer(6)]]`, and raw `in_buf_0[i_0] * aux_buf_0[i_0] + lut_buf_0[...]` with **no** contraction pragma.
  - **Vulkan ICD probe:** `llvmpipe (LLVM 20.1.2, 256 bits)`, `apiVersion=1.4.318`, `PHYSICAL_DEVICE_TYPE_CPU` (functional parity only).
- **`BLAKE3-256`, `.aib` `"Sl"`, Diagnostics, ABI & `rustc`:** Round 1 baselines: `spv_b3=3570906caf59`, `abi_b3=817ba7165561`, `sl_b3=f117265b5c26` (`sl_cbor=223 B`, round-trip exact); `8/8` Contract 9 diagnostics `<= 250 B` (`max=198 B`); `B2-obj` `LLTokenizer("byte")` (`83` tok): `compile=0.51 ms`, `p50=1.68 µs`, `p95=12.85 µs`, `p99=32.74 µs`; `clang++ 23.1.8` `SLANG_ABI_OK push=32 bind=32 hdr=192` (Round 3 keeps `bind=32` by splitting `offset 6: u8 access_flags`, `offset 7: u8 target_space`, `hdr=192` `align(64)`); `rustc 1.101.0` `RUSTC_SLANG_SHADOW_OK` (`VerifiedSpv<'m>` `Send`, `!Sync`, `!Copy`).
- **Remaining Exit Gates:** (1) Implement `aion-codegen-accel` `OpTypeFloat`-subset + masked post-pass/full-opcode/fail-closed word-stream auditor + Metal `-fno-fast-math -ffp-contract=off` gate + `aion-runtime` `VkPhysicalDeviceFloatControlsProperties` probe, atomic `err_buf` CAS latch, overflow-safe `extra_push_bytes`, DX12 `(target_space, reg_class, target_slot)` lookup, and exact `0xC7`/`0xB1`/finite-non-`NaN` receipt gate (updating `/tmp/verify_slang_harness.py` & `/tmp/verify_slang_abi.cpp` to Round 3); (2) run `prlimit` `ESBMC` (`8 GiB` / `300 ms`, `--unwind 16`) + `slangc`/`spirv-val` isolation negative tests; (3) run **`>= 1M` `.spv`/`.aib`/`.reflect.json` parser fuzz** + FFI quarantine under **`4 KiB` `PROT_NONE`/`PAGE_NOACCESS` canaries + `ASan`/`UBSan` (no `RLIMIT_AS`, `hard_rss_limit_mb=2048/4096`)** and **`TSan` concurrency suite** (`0` races across multi-threaded dispatch, `active_epochs` drain vs `dlclose`/`FreeLibrary`, `err_buf` CAS, `VK_TIMELINE` ring-DMA, and `fr_buf`/CCD fiber retirement); (4) run `>= 100k` differential oracle fuzz on `llvmpipe` + hardware Vulkan GPU CI + native `dxc`/`metallib` CI (`INFRA-002` `#42`) + real `o200k_base`/`Llama-3`/`Qwen` `B2-obj` MCP latency gate (`p99 <= 100 µs/tok`); (5) register `0xC7..0xC9`, `"Sl"`, and `SLANG_*`/`SPIRV_VAL_FAILED` codes in `docs/00_MASTER_CONTRACTS.md` upon `/approve`.
