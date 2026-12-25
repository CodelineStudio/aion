# RFC-007: Boot Silicon Gate, Copy-and-Patch Immediates, `:storage-layout` SIMD Transcoders & Slang/CUDA `sm_120` Capsules

**Status:** Phase-A Normative RFC (`T16`, `pipeline:rfc`, `semver:major`, `milestone:v0.4`) — requires explicit human `/approve` from `kuncarous` after critic convergence.
**Target Crates:** `crates/aion-runtime`, `crates/aion-codegen-cpu`, `crates/aion-codegen-accel`, `crates/aion-ir`, `crates/aion-verify`, `crates/aion-mcp`.
**Contracts:** Primary owner of **Contracts 7 & 8**; enforces Contracts 1–6, 9–11.
**Upstream / Siblings:** `T09`, `RFC-001`, `RFC-002`, `RFC-003`, `RFC-004`, `RFC-005`, `RFC-006`, `RFC-008`, `RFC-009`, `RFC-011`, `RFC-013`, `RFC-014`, `SPEC-001`, `SPEC-002`, `SPEC-STENCIL-FMT` (`#21`), `SPEC-ARM64-SVE2` (`#22`), `SPEC-GPU-HYBRID` (`#23`), `SPEC-RING-DMA-ABI` (`#33`), `SPEC-HYBRID-REPLAY-TAPE` (`#34`), `SPEC-PROJECTION-DIAG-MAP`, `INFRA-001`.

> **Executive Decision:** `RFC-007` locks AION's whole-path silicon execution model into four non-negotiable rules: (1) **single `<= 2 ms` boot silicon gate** choosing one optimal capsule (`--package=isa-dylibs` or page-segregated `--package=fat-static`) with **zero mid-loop ISA/vendor branches** and **zero intra-AION `VZEROUPPER`**, preserving `__vectorcall`/`sysv_abi` internally and Contract 11 isolation externally; (2) **Copy-and-Patch stencil baking** (`SPEC-STENCIL-FMT` `0xC0..0xC4`, `0xC5` `hw_sig`, `0xC6` capsule bundle) with verify-before-patch W^X `RW -> RX` sealing and HVCI/MDWE read-only `AionCalibTable` fallback (`bit0=1` vs fail-closed `bit0=0`); (3) **single-pass in-register `:storage-layout` SIMD transcoders** streaming `mmap`/`io_uring`/IOCP directly into `AoSoA` tiles or OS-pinned `:ring-dma` slabs with proof-gated ingress bounds checks; and (4) **Roofline + residency-aware 16-slot branchless routing** across Zen 4 `AVX-512` (`llvm-mca -mcpu=znver4`), Slang `SPIR-V` (`spirv-val --target-env spv1.5`), and native CUDA `sm_120` (`nvcc -ccbin /usr/bin/g++-13 -arch=sm_120`, `AION_CUDA_TEST_MEM_CAP_MB=1536`) enforcing `:fp :strict` Law 2.

---

## 1. Scope, Non-Goals, `RFC-011` Parity & Architecture

- **In Scope:** `--package=isa-dylibs|fat-static` whole-path capsule packaging, `<= 2 ms` boot silicon gate & `0xC5` micro-probe calibration, Copy-and-Patch lifecycle & HVCI fallback orchestration, `:storage-layout` SIMD transcoder lowering, Roofline + 16-slot residency routing, multi-algorithm `:variants` (Zen 4 `AVX-512`, `AVX2`, `ARM64 NEON`/`SVE2`, `wasm128`, Slang `SPIR-V`/`DXIL`/`Metal`, CUDA `sm_120`), WSL2 memory caps, Contract 9 diagnostics (`<= 250` UTF-8 B), and `v0.4.0` exit gates.
- **Non-Goals:** Relocation entry byte offsets (`SPEC-STENCIL-FMT` `#21`); `AionRingDesc`/`AionRingSlotHdr` wire layouts (`SPEC-RING-DMA-ABI` `#33`); dual-cursor hysteresis & `.art` framing (`SPEC-GPU-HYBRID` `#23`, `SPEC-HYBRID-REPLAY-TAPE` `#34`); third-party DLL `ExternVTable` wire structs (`RFC-008`); CCD work-stealing scheduler (`RFC-009`); Slang descriptor-set ABI (`SPEC-SLANG-CAPSULE-ABI`, spawned §8); synthetic micro-probe kernels (`SPEC-BOOT-PROBE-CALIB`, spawned §8).
- **`RFC-011` Codec Parity & Token Budget:** Canonical source uses **`C1t_cc`** pretty-canonical braced `.aion` (2-space indent, zero tabs/CRLF, universal `::`, explicit `return`, `?`, `break`/`continue` banned inside `for_lanes`, trailing `,\n` on multiline `struct`/`storage`/`enum`/`match`/`@policy`(>=2 keys)/`@route`, forbidden in params/call args/`@ext`). Atomic nodes target **`150–400` BPE tokens** (`<= 2048` hard cap). MCP uses **`B2-obj`** Draft 2020-12 `json_schema` (unconstrained `type: string`, `additionalProperties: false`, zero `prefixItems`, **`slices=None`** for `p99 <= 100 µs/tok`) + post-parse `aion-ir` validation; internal IPC uses `B2`; binary caches use **`Tuple-CBOR` (`.aib`, `<= 64 MiB`, depth `<= 64`)**; `ByteLit <= min(4096 B, node <= 2048 tok)`.

```mermaid
flowchart LR
  B["Boot Gate (<=2ms)\n0xC5 hw_sig + .aim extern_libs"] --> C{"Cache hit?\n0xC2 / 0xC4 MAC"}
  C -- Yes --> P["Load bounded const_slot[]\n(ASLR ptrs zeroed)"]
  C -- No --> M["Tier-1 Cold Probe (<=1.8ms)\nZen4 SIMD + sm_120 + HugePages"]
  M --> P
  P --> S{"W^X / HVCI\nallowed?"}
  S -- Yes --> RX["Verify 0xC0/0xC1 -> Patch RW\nicache flush -> Seal RX + RO"]
  S -- No --> RO{"bit0 == 1?"}
  RO -- Yes --> CT["Verify 0xC3 -> Seal RO\nAionCalibTable"]
  RO -- No --> FC["Fail Closed\nSTENCIL_WX_DENIED_FALLBACK"]
  RX --> D["Branchless 16-Slot Dispatch\n(residency:2b, sat:2b)"]
  CT --> D
  D --> T["ColdDisk SIMD Transcode ->\nAoSoA / OS-Pinned :ring-dma"]
  T --> K["Whole-Path Capsule\n0 mid-loop ISA br | 0 VZEROUPPER"]
```

---

## 2. Whole-Path Silicon Capsules, Packaging & Contract 11 Boundaries

### 2.1 Packaging Modes & `BLAKE3-256` Domain Tags (`0xC5`, `0xC6`)
A silicon capsule compiles an entire hot call-graph slice under one target ISA (`SPEC-001` §9 `isa_mask` bit) so callee-to-callee transitions never mix vector widths or trigger mid-loop `CPUID` branches. Disjoint from `0xA1..0xA4`, `0xB1..0xB5`, `0xC0..0xC4` (`SPEC-STENCIL-FMT`), `0xD0..0xD3`, `0xE0..0xE7`, and `0xF0..0xFD`, `RFC-007` adds:
- **`0xC5` (`hw_sig`):** `BLAKE3-256(0xC5 || cbor_canonical({cpuid_or_midr, cache_l1d_l2_l3, num_ccds, isa_mask, gpu_pci_id, sm_cap, driver_ver, lang_epoch, stencil_fmt_ver}))`.
- **`0xC6` (`capsule_bundle_blake3`):** `BLAKE3-256(0xC6 || u32_le(lang_epoch) || u8(package_mode) || cbor_canonical(slices_sorted_by_isa_mask))`.
- **Canonical `.aim` Ordering:** `capsules[]` sorts by `(id, isa_mask)` (`SPEC-002` §5); `extern_libs[]` sorts by `(lib_id, tier, normalized_semver)` (`RFC-008` §1). Both modes retain one TU per node/capsule (no unity cascades) with `.aion.stencil`/`.aion.reloc` `NO_MERGE` and `aion_stencil_dir_v1` export retention for `<150ms` `mold 3.0.0` incremental re-links (§7).

| Packaging Mode | Layout & Boot Selection | OS Page Granularity | Pros / Trade-Off |
| :--- | :--- | :--- | :--- |
| **`--package=isa-dylibs`** *(dev / plugin / hot-swap)* | One `.so`/`.dll`/`.dylib` per target slice referenced by `.aim` `capsules[]`; boot gate loads optimal matching slice via `SafeRelPath` + `O_NOFOLLOW`/`RESOLVE_BENEATH` | `4 KiB` Linux/Win64, `16 KiB` Apple Silicon, `64 KiB` Win-ARM64 | Smallest resident text; clean per-capsule hot-swap & `dlclose` unit |
| **`--package=fat-static`** *(single-binary release)* | One binary with **page-segregated** ISA sections (`.aion.isa.<target>`); boot gate resolves `slot_ptr` to the winning slice — **cold slices are never faulted into RAM or i-cache** | Aligned strictly to OS page size; `[PROT_NONE]` optional guard gaps | Zero external files; reproducible single `0xC6` digest; larger disk image |

### 2.2 Internal Calling Convention vs. Contract 11 External Boundary
| Boundary | ABI / Calling Convention | `VZEROUPPER` & `MXCSR`/`FPCR` | Security & Lifetime Rules |
| :--- | :--- | :--- | :--- |
| **AION → AION capsule** (intra- or cross-capsule) | `__vectorcall` (Win64) / `sysv_abi` (Unix); capsule TUs built `-fno-exceptions -fno-rtti` | **Zero `VZEROUPPER`**; `MXCSR` `FTZ=0, DAZ=0` invariant maintained throughout | `aion_capsule_handshake_v1` checks `contract_hash`, `lang_epoch`, `isa_mask`, `0xB3` chain (`RFC-008`) |
| **Third-party `ExternCppNode`** (`ffi.external`) | `AionAbiV1` (`0x0001_0000`) sized C ABI only; zero STL/RTTI/exceptions/sizeless ACLE; **`tier_ceil = Tier-2`** | Save/restore **`MXCSR` (`FTZ=0, DAZ=0`)** / `FPCR` + emit **`VZEROUPPER`** **strictly here** | `RTLD_LOCAL \| RTLD_NOW` (`dlmopen(LM_ID_NEWLM)` opt) / `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR \| LOAD_LIBRARY_SEARCH_SYSTEM32` (opt `LOAD_LIBRARY_SEARCH_USER_DIRS`); `ExternVTable` sealed RO keyed by `(lib_id, semver_range, abi_fingerprint_blake3)`; `PINNED_FFI` (`RFC-009` §1); `noexcept`/`catch(...)` + Win64 SEH -> `AionStatus`; caller-owned or allocating-DLL `AionDropFn` (zero cross-CRT `free()`); tested under `ffi_quarantine` (`RFC-008` §6) |
| **GPU / NPU driver calls** (`CUDA`, `Vulkan`, `IREE`) | `AionAbiV1` shim -> driver stream API | Save/restore **`MXCSR` (`FTZ=0, DAZ=0`)** + **`VZEROUPPER`** at driver transition (`RFC-009` §1) | `AionCudaCtxGuard` singleton `cuda_ops_in_flight` + ring-local `ring_cuda_ops_in_flight` (`SPEC-RING-DMA-ABI` §2.4/§5); caller-owned or `AionDropFn` in allocating DLL |

- **Lookahead Arena `FfiEscape` Planning (Contract 11, `RFC-002` §2.1, `RFC-006` §2, `RFC-008` §6):** Buffers escaping into `ExternCppNode` allocate **`AoS` directly** inside the caller `:epoch-arena` (avoiding redundant `AoSoA->AoS` copies) or fuse `AoSoA->AoS` swizzles into the producer epilogue.

---

## 3. `<= 2 ms` Boot Silicon Gate & Copy-and-Patch Immediates (Contract 7)

### 3.1 Two-Tier Boot Micro-Probe & Platform Calibration Rules
1. **Tier 0 — Signature Cache (`< 50 µs`):** Compute `0xC5` `hw_sig` and `0xC2` cache key (`SPEC-STENCIL-FMT` §5). On cache hit (`fstat`: `S_ISREG`, `st_nlink==1`, mode `0600`, exact length, `0xC4` MAC `ct_eq_32`, **ASLR pointer slots `{5,6}` MUST be `0`**), skip probing and patch immediately.
2. **Tier 1 — Cold Probe (`<= 1.8 ms`):** Runs only on first boot or `0xC5` hardware/driver change (exact synthetic kernels in child card `SPEC-BOOT-PROBE-CALIB`):
   - *CPU SIMD (`~300 µs`):* `100 µs` spin warmup (defeats base-clock ramp) + median-of-5 L1d/L2/DRAM FMA bursts pinned via `libhwloc` to fit `(L_cpu_wake, c_cpu_elem)` and confirm `x86-avx512` vs `x86-avx2`.
   - *GPU CUDA `sm_120` (`~900 µs`):* One dummy warm launch (exits idle `P8` clock state) + CUDA event-timed null/SAXPY + pinned H2D burst strictly under **`AION_CUDA_TEST_MEM_CAP_MB=1536`** to fit `(L_gpu_launch, b_tx, c_gpu_elem)`.
   - *Host Memory / Gate (`~200 µs`):* Detect `2 MiB` HugePages (`MAP_HUGETLB` / `HAS_HUGEPAGES`), `RLIMIT_MEMLOCK` budget, and `.aim` `extern_libs[]` discovery (`RFC-008` §2).
3. **Platform Degradation Laws:** (a) **WSL2 jitter:** median-of-5 + outlier clamp. (b) **Headless / absent CUDA / over-budget probe:** mark GPU route slots as CPU fallback (`calibration="static-default"`), cache for process lifetime, emit non-fatal diagnostic. (c) **QEMU `aarch64` / `llvmpipe`:** NEVER calibrate timing constants; mark `:calibration :unprobed` and run functional parity only (`T09` §3.3, `SPEC-ARM64-SVE2` §1).

### 3.2 Copy-and-Patch Stencil Baking, `NO_PROLOGUE` & HVCI Fallback
No LLVM/Cranelift JIT links into `aion-runtime`. Every `ConstSlotDecl` (`k:"Gs"`, `slot_type in {1..4}`) and boot-resolved target pointer (`slot_type in {5,6}`) binds to `SPEC-STENCIL-FMT`'s exact binary format (`AionRelocDir` `64 B`, `AionStencilHeader` `192 B`, `AionRelocEntry` `64 B`, `AionCalibTable` `64+8N B`):
- **Baked Parameters:** `l3_bytes` / cache tiles (`tile_m, tile_n, tile_k`), `gpu_crossover_n`, `min_gpu_chunks`, `gpu_sat_limit`, `arena_huge_base`, power-of-2 byte capacity (distinct from **`ring_depth ∈ {2, 3, 4}`**: bitmask `seq & (N-1)` legal **only** for `N ∈ {2, 4}`; default 3-stage `N=3` **MUST** compute `slot_idx = uint32_t(seq % 3)` / `wrap_gen = seq / 3`, NEVER `seq & (N-1)`, `SPEC-RING-DMA-ABI` §1/§3.1), `prefetch_bytes`, and direct sibling capsule pointers (`rel32_call` / `BL_REL26` / `ADRP_ADD_21` / `LDR_LIT_19` computed in **`i128`** signed arithmetic).
- **Symbolic `ESBMC`, `NO_PROLOGUE` Masking & Transitive `tier_ceil` (`RFC-003` §3.4/§4.3, `RFC-014` §2.2, `SPEC-STENCIL-FMT` §1.5):** `ESBMC` quantifies every scalar `const_slot` **symbolically over `[min_val, max_val]`** (never folded to `default_val`). At the `0xA1` build gate, `aionc`/`aion-verify` **MUST bind every emitted scalar `AionRelocEntry` `(slot_type, flags, min_val, max_val, default_val)` byte-for-byte against `0xA1` `ConstSlotDecl` bounds** (forbidding emitter drift past the proved range) and assert `(entry.flags & ~0x40) == src_flags` (`bit6=NO_PROLOGUE` `1` for kinds `1..=8`, `0` for `kind=9` `RODATA_CONST_SLOT`). Every capsule and `@route` arm obeys **`tier_ceil = min(self_tier, min_{c ∈ callees} c.tier_ceil)`** (never `self_tier` alone; mutual SCCs use conservative least fixed point; `ExternCppNode` and unverified `MiniModelNode` are pinned to `Tier-2`). ANY `[[assume]]`, `__builtin_assume`, `__builtin_unreachable()`, `__restrict`, or bounds/`Handle<T>`/`packed_cursor` elision emitted at `tier_ceil == Tier-2` fails the build with **`EXIT_UNPROVED_ASSUME=41`** (`UNPROVED_ASSUME_FORBIDDEN`).
- **Verify-Before-Patch & W^X Sealing:** Copy template bytes + entries to private `RW` staging (never `RWX`), verify `0xC0`/`0xC1` via `ct_eq_32`, patch via unaligned LE `memcpy`, execute `icache` flush (`__builtin___clear_cache` / `FlushInstructionCache`; ARMv8-A **`dc cvau -> dsb ish -> ic ivau -> dsb ish -> isb`**), seal **`[PROT_NONE][RX][RO][PROT_NONE]`** (`PAGE_NOACCESS` / `PAGE_EXECUTE_READ` / `PAGE_READONLY`), then `release`-store the **RW atomic indirection pointer** `slot_ptr` to the sealed RO dispatch table. Resolve `aion_stencil_dir_v1` **per handle** (`dlsym(handle, ...)` / `GetProcAddress(hmod, ...)`, never `RTLD_DEFAULT`). Cache-hit gate target: `<= 50 µs`; full verify+patch+seal: `<= 250 µs` (`SPEC-STENCIL-FMT` `STN-P01`).
- **Boot-Gate `<= 2 ms` Allocation & `AionHostCaps` Flags (`SPEC-001` §10):** Populate `AionHostCaps.flags` (`bit0=HAS_HUGEPAGES`, `bit1=HAS_HWLOC`, `bit2=HAS_CUDA`, `bit3=HAS_VULKAN`, `bit4=HAS_RECORD_TAPE`, `5..31=0`) once before calling `aion_capsule_handshake_v1`. Cold budget: CPU probe `~300 µs` + CUDA probe `~900 µs` + HugePage/`.aim` `extern_libs[]` discovery `~200 µs` + verify/patch/seal `<= 250 µs` + margin `~350 µs` (`<= 2.0 ms`).
- **HVCI / WDAC / ACG / `PR_SET_MDWE` / Apple Hardened-Runtime Fallback:** When dynamic RX sealing is prohibited or `AION_STENCIL_MODE=rodata`: if `header_flags & RODATA_FALLBACK (bit0) == 1`, verify `0xC3`, populate OS-page-aligned `AionCalibTable`, seal `PROT_READ` / `PAGE_READONLY`, and bind `.aion.cptr`/`.aioncp` (zero `PROT_EXEC` allocs); if **`bit0 == 0`**, **FAIL CLOSED** (`STENCIL_WX_DENIED_FALLBACK`).

### 3.3 Normative `C1t_cc` End-to-End Capsule Example (`@gate`, `storage`, `@route`, `:variants`)
```aion
@epoch(1)
@intent("Boot-calibrated GPU crossover threshold")
@provenance(architect,1,aion.init)
@effects(pure)
@gate(l3_bytes,gpu_crossover_n,arena_huge_base)
const_slot hw.gpu_n:u32 flags(NON_ZERO,POW2)=probe(gpu_crossover_n,u32(65536),u32(1024)..u32(1048576));

@epoch(1)
storage io.frame_v2 endian(le) runtime(FrameTile){
  sample:f16 @bits(0,16) bounds(f16(-1.0)..f16(1.0)) transcode(unpack_fp16_to_f32,pack_f32_to_fp16,rounding=rn),
}

@epoch(1)
@intent("Residency-routed strict FMA capsule")
@provenance(architect,1,aion.init)
@effects(device.dispatch,io.fs)
@policy(
  cuda_mem_cap_mb=1536,
  gpu_sat_limit=8,
  hybrid_split=true,
)
@route(
  ColdDisk=>io.unpack_and_fma(fallback=scalar-ref),
  HostAoSoA=>dsp.avx512(fallback=scalar-ref),
  UnifiedShared=>dsp.npu(on=npu_queue_saturated,fallback=scalar-ref),
  DeviceVRAM=>dsp.sm120(on=gpu_queue_saturated,fallback=scalar-ref),
)
@policy_ext{hybrid.cpu_simd_ratio_pm=250,hybrid.gpu_ratio_pm=750}
@fp(strict)
@oracle{alu::fma<f32>(x,gain,bias)}
@variant(scalar-ref,AoS,0,1){alu::fma<f32>(x,gain,bias)}
@variant(x86-avx512,AoSoA-16,0,16){simd::vfma<f32,16>(x,gain,bias)}
@variant(cuda-sm120,SoA-32,0,32){simd::vfma<f32,32>(x,gain,bias)}
@variant(slang-spirv,SoA-32,0,32){simd::vfma<f32,32>(x,gain,bias)}
fn dsp.route_fma(bias:f32,gain:f32,x:f32)->out:f32{
  return alu::fma<f32>(x,gain,bias);
}
```

---

## 4. `:storage-layout` Single-Pass In-Register SIMD Transcoders (Contract 8)

Separates **bytes-at-rest** (`StorageSchema`: `endian(le|be)`, non-overlapping `@bits(off, width)`, packed `f16`/`bf16`/`i16`/`u8`, ordered `bounds(lo..hi)`, `transcode(unpack[, pack][, rounding=rn|rz])`) from **runtime layout** (`AoSoA-16`/`8`/`4`/`V` on CPU, `SoA-32`/`64` on GPU/NPU). **`AoSoA-V` disk dumps are strictly forbidden** (`LAYOUT_NON_PORTABLE_AOSOAV`).

- **Zero-Bounce DMA & HugePage Conflict Law:** `unpack` streams `mmap` / `io_uring` (POSIX, `pread` fallback) or IOCP (Windows) straight through vector registers into aligned `AoSoA` tiles or OS-pinned `:ring-dma` `in_pin[slot]` (`posix_memalign`/`mmap` + `cudaHostRegister`, `align >= 4096 B`, chunk bytes `% 4096 == 0`, `<= 128 MiB`; **`cudaHostAlloc`/`WriteCombined` BANNED**, `SPEC-RING-DMA-ABI` §1). `flags.b5` (`GPU_SLAB_SOA32`) records whether the GPU slab holds `SoA-32` or `AoSoA-16` for `POISONED` CPU fallback. **HugePage fallback (`SPEC-RING-DMA-ABI` §4.1):** `4 KiB` `PROT_NONE` guards cannot sit inside `2 MiB` `MAP_HUGETLB` slabs; whenever `CANARY_GUARD` (`b2`), `POISON` (`b3`), or `ffi_quarantine` is active, clear `OS_MMAP_HUGETLB` and fall back to `4 KiB` pages.
- **Proof-Gated Disk-Ingress Validation (Zero Unproved UB):** Untrusted disk bytes may hold arbitrary bit patterns (`qNaN`, `sNaN`, `±Inf`, OOB integers). **`tier_ceil == Tier-1`** MUST emit a dominating runtime `ordered_bounds` check (`isfinite(lo) && isfinite(hi) && fle(lo,hi) && isfinite(x) && fle(lo,x) && fle(x,hi)` for floats; signed/unsigned `le` for ints; **accepting `-0.0`, `+0.0`, and all subnormals with `FTZ=0, DAZ=0`**) and may emit `[[assume(ordered_bounds(...))]]` **only downstream of that check** (or when wire bitwidth implies the bound). **`tier_ceil == Tier-2`** emits `__builtin_trap()` only (zero `[[assume]]`/`__builtin_assume`/`__builtin_unreachable()`/`__restrict`, **`EXIT_UNPROVED_ASSUME=41`**).
- **Shadow `rustc` Fidelity & Effect Gate (`RFC-002` §5.1, `RFC-009` §1, `RFC-014` §1/§4):** `effects(unpack|pack) ⊆ {"pure", "mem.arg_mut"}`. All disk opens enforce `SafeRelPath` + `O_NOFOLLOW`/`RESOLVE_BENEATH` + `fstat(S_ISREG && st_nlink==1)`. Lowered nodes pass **`rustc --emit=metadata --edition=2024 --error-format=json -D unsafe_code -D unused_must_use`** enforcing: (a) **true-linear exits** banning implicit drop, `let _ =`, `drop()`, `forget()`, and early `return`/`?` while `RingSlot<'r,T>`, `DmaFence<'r>`, `Linear<T>`, or `ForeignOwned<'lib,T>` is live; (b) `EpochArena<'e>` (`Send, !Sync, !Copy`) / `EpochTail<'a>` non-escape across `:epoch-arena` resets and `ClaimGuard<'ep,T,P>` drop strictly **before** `pending_workers.fetch_sub(1, acq_rel)` (`SPEC-GPU-HYBRID` §4.2); (c) `assert_send_sync<F: Send + Sync>(&f)` on parallel CCD fibers/`@route` plus `PINNED_FFI` affinity on `ExternCppNode`; and (d) cross-DLL `ForeignOwned<'lib,T>` (`!Sync, !Copy`) tied to `(drop_fn, ctx)` and library lifetime `'lib` with mutually-exclusive teardown vs `aion_ring_destroy_v1` (`SPEC-RING-DMA-ABI` §7.1).

| Target ISA | Unpack / Endian / Transpose Idiom | Target Runtime Layout |
| :--- | :--- | :--- |
| **`x86-avx512`** (`znver4`) | `vpermb`/`vbmi2` bitfield/byte gather + `vcvtph2ps` (`rn`/`rz`) + `k0..k7` masked tail | `AoSoA-16` (`64 B`) or `SoA-32` (`128 B`) |
| **`x86-avx2`** | `vpshufb` byte-swap + `vcvtph2ps` + `AoS->AoSoA-8` register transpose | `AoSoA-8` (`32 B`) |
| **`arm64-neon`** | `ld4`/`st4` de-interleave + `rev16`/`rev32` + `fcvtl` | `AoSoA-4` (`16 B`) |
| **`arm64-sve2`** | `ld1b`/`ld1h` + `revb`/`revh` + `fcvt` + `whilelo` (zero peel/tail; `VL`-stamped arena) | `AoSoA-V` (`V_t = svcntb()/w_max`) |
| **`cuda-sm120`** | Coalesced 128b vectorized load + warp `__half2float` / `__byte_perm` into `SoA-32` | `SoA-32` (`128 B`, `DeviceVRAM`) |

---

## 5. Residency-Aware Heterogeneous Routing & Crossover Model (Contract 8)

1. **Compile-Time Roofline Filter:** Compute static arithmetic intensity `AI = ops / bytes_moved`. Kernels whose `AI` falls below the machine ridge point on tiny batches (`N < min_gpu_chunks`, default `16`, or `c_cpu_elem <= c_gpu_elem + b_tx(res)`) prune GPU/NPU arms at compile time with zero runtime overhead.
2. **Crossover Cost Model (Probed via §3.1):**
   ```text
   T_cpu(N)      = L_cpu_wake + N * c_cpu_elem
   T_gpu(N, res) = L_gpu_launch + L_tx(res) + N * (c_gpu_elem + b_tx(res))
   N*(res)       = (L_gpu_launch + L_tx(res) - L_cpu_wake) / (c_cpu_elem - c_gpu_elem - b_tx(res))  [denom > 0]
   ```
   | `ResidencyTag` (2b) | Transfer Term | Dominant Bottleneck | Default Strategy |
   | :--- | :--- | :--- | :--- |
   | `00` `ColdDisk` | `mmap`/`io_uring` + fused SIMD unpack | NVMe / page-cache latency | Unpack straight into `AoSoA` or `:ring-dma` `in_pin` |
   | `01` `HostAoSoA` | PCIe/WSL2 H2D (+ D2H) + `AoSoA<->SoA` | Transfer `b_tx` & launch `L_gpu` | Stay on `x86-avx512` until `N >= N*(HostAoSoA)`; optional hybrid split |
   | `10` `UnifiedShared` | Coherent/managed page faults | Fault / interconnect latency | CPU for irregular access; GPU/NPU for dense streaming |
   | `11` `DeviceVRAM` | `~0` (already `SoA-32` resident) | `L_gpu_launch` only | Low `N*(DeviceVRAM)`; keep chained kernels on GPU |

3. **16-Slot Branchless Dispatch, `@route` Gates & Hysteresis:** `@route` lowers to `FnNode.ro` (`0xA3`, `RFC-014` §3.1, arms sorted ascending by `rs`: `ColdDisk < DeviceVRAM < HostAoSoA < UnifiedShared`) backed by a sealed RO 16-entry table indexed **`(residency_tag: 2b << 2) | (sat_word & 3)`** (`bit0=gpu_queue_saturated`, `bit1=npu_queue_saturated`; collapses to `T09`'s 8-slot table when `npu_sat == 0`). **Soundness gates (`RFC-014` §3.2):** Tier-1 `:smt-proved` callers route **only** to callees with valid `0xB1` (Tier-2 requires `>= 100k` `0xB2`), enforcing transitive `tier_ceil` (`EXIT_UNPROVED_ASSUME=41` on any unproved optimization across arms), `effects(callee) ⊆ effects(caller)`, and matching signature, refinement, and `:scalar-oracle` **excluding `id`**. `sat_word` uses `SPEC-GPU-HYBRID` §7's Schmitt+dwell FSM (`high_wm = gpu_sat_limit`, `low_wm = max(1, (high_wm * sat_low_pm)/1000)`, `dwell_epochs = 4`), cutting `[7,8,...]` oscillation from `11`/`12` flips to `3`/`2`.
4. **Hybrid Split & Deterministic Replay:** Large `HostAoSoA` batches (`hybrid_split=true`) run the 3-stage `:ring-dma` pipeline (`N=3`, modulo-3 indexing) with `packed_cursor` (`SPEC-GPU-HYBRID` §4.2; elision gated on `tier_ceil == Tier-1`, `EXIT_UNPROVED_ASSUME=41`) tuned by **6 `policy_ext` (`0xA4`) keys**: `hybrid.gpu_ratio_pm`, `hybrid.cpu_simd_ratio_pm` (`sum==1000`), `hybrid.sat_low_pm` (`100..=900`, def `625`), `hybrid.sat_dwell_epochs` (`0..=64`, def `4`), `hybrid.chunk_kb` (`4..=4096` pow2, def `64`), `hybrid.ratio_mode` (`"static"|"ema"`). Under `--record-tape` / `--replay-partition=fixed` (`.art` `0xE0..0xE3`, `SPEC-HYBRID-REPLAY-TAPE` `#34`), live clock/EMA drift is disabled and logged splits replay verbatim.

---

## 6. Multi-Algorithm `:variants`, Zen 4 `AVX-512`, Slang `SPIR-V` & CUDA `sm_120`

### 6.1 Closed 12-Target Variant Matrix (`SPEC-001` §9), Contract 1 ACLs & WSL2 Constraints
All `:variants` (sorted by `(target, entry_symbol?)`) share immutable `0xA1` `contract_hash` and `0xA2` `oracle_hash` (mutations alter `0xA3` only, Contract 1). **0xA4 ULP-Bypass Closure & Role ACLs (`RFC-003` §5.1, `SPEC-001` §8/§11):** Mutating `:policy` (`0xA4`) can never alter `0xA1`/`0xA2` and cannot silently enable `:fp :reassociative` — `Policy.fp_reassoc_max_ulp` is cryptographically bound inside `0xB1` (`u32_le(fp_reassoc_max_ulp)`) and forced to `0` alongside `VariantEntry.max_ulp` under `:strict` or Tier-2. `Architect` owns `0xA1`/`0xA2`/`@contract_ext`; `Silicon Specialist` mutates only `0xA3`/`0xA4` (blocked from altering `ConstSlotDecl`, `StorageSchema.{bd,tc,rm}`, `fp`, `mxcsr_guard`, `vzeroupper`, or `oracle_hash`); `Adversarial Breaker` is read-only. Future targets claim append-only `isa_mask` bits `12..63` (`semver:minor`, zero rewrite of `lang_epoch=1` nodes).

| Target | `isa_mask` | Layout / Lanes | Required Strict-IEEE Flags & Verification Tool |
| :--- | :---: | :---: | :--- |
| `scalar-ref` | `bit 0` | `AoS` / `1` | `clang++ 23.1.8 -ffp-contract=off -frounding-math`; `rustc 1.101.0`; mandatory fallback |
| `x86-avx2` / `x86-avx512` | `1` / `2` | `AoSoA-8`/`16` | `-ffp-contract=off -frounding-math`, `MXCSR FTZ=0,DAZ=0`; **`llvm-mca -mcpu=znver4 -iterations=100`** + `libhwloc` |
| `arm64-neon` / `arm64-sve2` | `3` / `4` | `AoSoA-4`/`V` | `aarch64-linux-gnu-g++`/`clang -ffp-contract=off -frounding-math`, **`FPCR FZ=0, FZ16=0`**; QEMU `aarch64` (`sve-default-vector-length=*`, functional only) |
| `wasm128` | `5` | `AoSoA-4` / `4` | Portable SIMD128 (`-ffp-contract=off`, **relaxed-SIMD disabled**, canonical NaN); `:scalar-oracle` parity |
| **`cuda-sm120`** | `6` | `SoA-32` / `128 B` | **`nvcc -ccbin /usr/bin/g++-13 -arch=sm_120 -std=c++20 -O3 --fmad=false --ftz=false --prec-div=true --prec-sqrt=true`** + `compute-sanitizer`; **`AION_CUDA_TEST_MEM_CAP_MB=1536`** |
| `hip-gfx1200` | `7` | `SoA-32` / `128 B` | `-ffp-contract=off -fdenormal-fp-math=ieee --offload-arch=gfx1200` |
| **`slang-spirv`** | `8` | `SoA-32` / `128 B` | `slangc -target spirv -profile spirv_1_5` (`NoContraction`, `DenormPreserve`, `SignedZeroInfNanPreserve`) -> **`spirv-val --target-env spv1.5`** *(optional `llvmpipe`)* |
| `slang-dxil` / `slang-metal` | `9` / `10` | `SoA-32` / `128 B` | Slang `-dxil` / `-metal` with strict-IEEE flags (no fast-math contraction, denormals preserved, canonical NaN) |
| `iree-npu` | `11` | `SoA-64` / `128 B` | IREE runtime dispatch (`v0.5` `T17`) |

- **Integer `overflow=trap` Parity (`RFC-003` §3.2, `RFC-013` §4):** Infix `+ - * / %` and shifts on all `IntType`s default to **`overflow=trap`** (`div_s`/`rem_s`: `b==0`, `INT_MIN / -1`, **`INT_MIN % -1`**; `div_u`/`rem_u`: `b==0`; shift **`amt >= W`**; `wrap`/`sat` via `alu::*` only): **ESBMC 8.9.0:** `--overflow-check` + mandatory **`--unsigned-overflow-check`** + explicit `div_s`/`rem_s`/`div_u`/`rem_u`/shift trap asserts; **C++23:** `__builtin_{add,sub,mul}_overflow` + `__builtin_trap()` + explicit `div`/`rem`/`shift` traps (no signed UB); **Rust (debug AND release):** `.checked_{add,sub,mul,div,rem,shl,shr}` -> panic/`abort()`; **GPU `:variants` (`cuda-sm120`, `slang-spirv`, `hip-gfx1200`):** widened/carry-check + explicit `div`/`rem`/`shift` trap/abort (zero silent wrap).
- **Zen 4 `AVX-512` (`znver4`) Trade-Off:** Double-pumped 256b issue still beats `AVX2` on compute-dense loops via `32` `zmm` regs (fewer spills), halved fetch/decode/retire pressure, and branchless `k0..k7` masked tails with minimal frequency downclocking. Compare `AVX-512` vs `AVX2` exclusively via `llvm-mca -mcpu=znver4` + `libhwloc`-pinned single-CCD wall-clock runs (never unpinned across CCDs).
- **Slang `SPIR-V` Capsule Rules:** Emits cross-vendor Vulkan/DXIL/Metal kernels from one AST lowering; WSL2 validates statically with `spirv-val --target-env spv1.5` (and optional `llvmpipe` functional checks — **never** timing calibration on `llvmpipe`). Exact descriptor-set binding ABI is spawned to `SPEC-SLANG-CAPSULE-ABI` (§8).
- **CUDA `sm_120` Coexistence & Race-Free Reset Barrier (`SPEC-RING-DMA-ABI` §2.4/§5/§7.1):** Enforce 3-layer `AION_CUDA_TEST_MEM_CAP_MB=1536` (`1,610,612,736 B`: `256 MiB` reserve + `3×128 MiB` `dev_in` + `3×128 MiB` `dev_out` + `256 MiB` scratch + `256 MiB` burst; pinned host `<= 784 MiB`). Route `cudaMalloc*`/`cuMemCreate` through `aion_cuda_alloc()` (exit `32` above cap); skip GPU (`r_gpu_pm=0`) if `cudaMemGetInfo` sees `free < 1024 MiB`. Sticky errors run **`SPEC-RING-DMA-ABI` §5 step 2** via process singleton `g = aion_cuda_ctx_guard_v1()`: latch `g->gpu_fault_latched.store(1, seq_cst)` -> win exclusive `g->resetting.compare_exchange_strong(0, 1, seq_cst)` -> acquire `aion-runtime` internal **`reg_mu` (shared)** guarding active rings against concurrent `aion_ring_destroy_v1` -> poison active slots -> drain **both** singleton **`g->cuda_ops_in_flight.load(seq_cst) == 0`** and every ring's `pending_workers.load(acquire) == 0 && desc->ring_cuda_ops_in_flight.load(acquire) == 0` -> call `cudaDeviceReset()` once -> zero invalidated `ev_*_handle` via **`atomic_ref<uint64_t>::store(0, release)`** (zero TSan races) + `g->live_vram_bytes.store(0, release)` -> bump `g->reset_epoch.fetch_add(1, acq_rel)` (leaving `slot.reset_epoch` stale so post-reset destroy **skips** `cudaEventDestroy`/`cudaHostUnregister`) -> clear `g->resetting`, release `reg_mu`, and re-run affected slots on `x86-avx512` from intact OS-pinned `in_pin[slot]`.
- **`:fp :strict` Law 2 & Proof Gate (Contracts 3 & 6):** Default `:fp :strict` (`max_ulp == fp_reassoc_max_ulp == 0`) enforces bit-exact `0` ULP parity across `-0.0`, subnormals, and NaN — **normalizing produced NaNs to canonical `qNaN` (`0x7fc00000` `f32` / `0x7ff8000000000000` `f64`) and quieting `sNaN` at cross-ISA/oracle comparison boundaries** (exact bits preserved for `bitcast`/`FpConst`/`PatLit`), with `SPEC-001` §6's **`<= 1 ULP`** exception for the 9 libm-independent `*_strict` transcendentals (`fexp_strict`, `fexp2_strict`, `flog_strict`, `flog2_strict`, `fsin_strict`, `fcos_strict`, `ftan_strict`, `fpow_strict`, `fatan2_strict`, `RFC-003` §4.1). **Chunk-level pre-reduction is forbidden under `:fp :strict`:** chunks store flat outputs to `out_pin[0..n-1]`, and `Stage N-2` runs a single left-to-right fold from **`acc = a[0]`** (`n==0`: `+0.0f` add, `1.0f` mul, `+Inf` min, `-Inf` max). `:fp :reassociative` (FMA contraction, tree reductions, `partial[0..C-1]`, `max_ulp <= fp_reassoc_max_ulp` bound in **`0xB1` `u32_le(fp_reassoc_max_ulp)`**) requires **transitive `tier_ceil == Tier-1`** (`0xB1` + `ESBMC --floatbv` finite non-NaN proof; else forced `:strict`/`0`, `EXIT_UNPROVED_ASSUME=41`). Every `:variant` MUST pass **`>= 100,000`** differential fuzz runs vs `:scalar-oracle` (normals, subnormals, `±0`, `±Inf`, `qNaN`/`sNaN`, unaligned ptrs, odd tails `{0,1,7,15,16,17,31,33}`).

---

## 7. Projections, Bounds, Security & Contract 9 Diagnostics

- **Projections, Round-Trip Idempotency & Incremental Build (`RFC-004` §3.1/§4.1/§5, `RFC-014` §7.1/§7.2, `INFRA-001` §5.1):** `--lang=cpp23|rust` (`rustc` emits `/* @aion:<src_line>:<span_id> */` rather than `#line`), `--simd=<target>`, and `--gpu=<target>` emit read-only (`0444`) audit views with `const_slot` comments, `AionStencilHeader.bit0` mode, and `SafeRelPath` paths (zero host secrets/abs paths). **`format(parse(x)) == x`** holds across `.aion` (`C1t_cc`), `B2`/`B2-obj`, and `.aib` (`Tuple-CBOR` RFC 8949 deterministic encoding), with canonical sort keys: `@route` arms (`rs` asc: `ColdDisk < DeviceVRAM < HostAoSoA < UnifiedShared`), `variants[]` (`(target, entry_symbol?)`, `SPEC-001` §2.2), `.aim` `extern_libs[]` (`(lib_id, tier, normalized_semver)`, `RFC-008` §1), and `capsules[]` (`(id, isa_mask)`, `SPEC-002` §5). Build partitioning uses **one TU per node/capsule** (no umbrella unity cascades; `ExternCppNode` `-fexceptions` / `/EHa` or `__try`/`__except` trampolines in isolated stub TUs), `/opt/aion-build/obj/` caching keyed by **`BLAKE3-256(codegen_ast_hash || compiler_version || flags_hash || mode)`** (`audit`/`build`/`shadow`/`esbmc` isolated), **zero recompiles on advisory-only edits**, `.aion.stencil`/`.aion.reloc` `NO_MERGE` + `aion_stencil_dir_v1` export retention, and **`<150ms` cached `mold 3.0.0` incremental re-link**.
- **Contract 10 Hard Bounds, `ffi_quarantine` & Contract 11 Unload Drain:** AST depth `<= 64`, node tokens `<= 2048`, pre-DOM line `<= 32 KiB`, `unroll <= 16`, `header_count`/`reloc_count`/`slot_count <= 4096`, `total_relocs <= 65536`, `code_size <= 16 MiB` (`sum <= 64 MiB`), cache file `<= 1 MiB`, `in`/`out` DMA chunks `% 4096 == 0` & `<= 128 MiB`, `tiles <= 65536`, `ESBMC` under OS `prlimit` (`8 GiB` AS, `300 ms`/node). `ExternCppNode` (`ffi.external`) tests run under **`ffi_quarantine`** (`RFC-008` §6, `INFRA-001` §4: `ASan`/`UBSan` + `CANARY_GUARD` + `POISON` + `4 KiB` `PROT_NONE` slab-edge guards, `2 GiB` RSS cap / `hard_rss_limit_mb=2048`, no `RLIMIT_AS`). Slot-global `epoch_state` (`RFC-008` §5.3) CAS-admits (`draining==0`) strictly **before** `slot_ptr` load, increments `pending_foreign_drops` inside the active bracket (decrements post-`AionDropFn`), and decrements `epoch_state` in the **caller trampoline strictly after callee return** (never inside callee `__exit:`). `dlclose`/`FreeLibrary` waits for **`(epoch_state & ~(1ULL << 63)) == 0 && pending_foreign_drops == 0 && pending_workers == 0 && g->cuda_ops_in_flight == 0 && g->resetting == 0`** (singleton `g = aion_cuda_ctx_guard_v1()`) plus ring-local **`desc->ring_cuda_ops_in_flight == 0`** (`SPEC-RING-DMA-ABI` §2.4/§5/§7.1).
- **Epoch Evolution (`SPEC-002`):** `lang_epoch=1` nodes inherit new `isa_mask` bits (`12..63`) zero-rewrite (`0xA1`/`0xA2` invariant; `0xB1`/`0xB2` re-fuzz). Cross-epoch capsules verify `prev_contract_hash` + `0xB3` chain against `0xB5` `ruleset_hash` (`ERR_EPOCH_MISMATCH = 7`).
- **Contract 9 JSON Diagnostics (`<= 250` UTF-8 B, `SPEC-PROJECTION-DIAG-MAP`):** ALL failures across §§3–6 and `SIL-01..SIL-11` — from `clang++`, `rustc`, `ESBMC`, `nvcc`, `slangc`, `spirv-val`, `llvm-mca`, `libFuzzer`/`ASan`/`UBSan`/`compute-sanitizer`, `dlerror()`, and Win64 `GetLastError()` — normalize through **`SPEC-PROJECTION-DIAG-MAP`** (Stage 2 strip-only -> Stage 4 `.aion.map.json` reverse lookup -> Stage 5 host-path/secret redaction + `encode_bytelit` -> Step-4 fallback if parse/redaction fails; zero raw error walls). `minimal_counterexample_inputs` allows **max `2` keys** with `encode_bytelit`-escaped string values **`<= 24` UTF-8 B** each; `SPEC-002` §6 4-step UTF-8-byte-safe trim (1: clear counterexample to `{}`, 2: `node_id <= 16 B`, 3: `repair_op <= 16 B`, 4: `node_id <= 8 B` + drop optional keys; `assert!(len <= 250)`):

| `error_code` | Trigger | `suggested_ast_repair_op` |
| :--- | :--- | :--- |
| `STENCIL_WX_DENIED_FALLBACK` | HVCI/MDWE blocked `RW->RX` (`bit0==0` fatal) | `set_rodata_bit0` |
| `STENCIL_DIGEST_MISMATCH` | `0xC0`/`0xC1`/`0xC3`/`0xC4` `BLAKE3` failure | `re_emit_stencil` |
| `CAPSULE_ISA_UNAVAILABLE` | No matching slice in `.aim` & no `scalar-ref` | `add_scalar_fb` |
| `HYB_CUDA_CAP_EXCEEDED` | Alloc `> AION_CUDA_TEST_MEM_CAP_MB` (`1536`, exit `32`) | `tile_dma_batch` |
| `HYB_CUDA_FAULT` | Sticky CUDA error; context reset + CPU fallback | `reset_cpu_fb` |
| `LAYOUT_NON_PORTABLE_AOSOAV` | `AoSoA-V` persisted to disk or crossed `AionAbiV1` | `use_storage_lay` |
| `VARIANT_ORACLE_DIVERGENCE` | `>= 100k` diff fuzz exceeded `:max-ulp` | `fix_strict_fp` |
| `ROUTE_EFFECT_ESCALATION` | `@route` callee effects exceed caller | `widen_route_eff` |

Example (`207` UTF-8 B):
```json
{"error_code":"VARIANT_ORACLE_DIVERGENCE","minimal_counterexample_inputs":{"got":"0x00000000","oracle":"0x80000000"},"node_id":"dsp.dot_f32","suggested_ast_repair_op":"fix_strict_fp","violated_clause_idx":0}
```

---

## 8. Conformance Matrix (`v0.4.0` Exit Gate), Open Decisions & Child Cards

| ID | Verification Focus | Tool / Lane (`INFRA-001`) | Pass Criterion |
| :--- | :--- | :--- | :--- |
| `SIL-01` | Boot gate latency & `0xC5`/`0xC2`/`0xC4` cache | Zen 4 `hwloc`-pinned harness | Cache hit `<= 50 µs`; verify+patch+seal `<= 250 µs`; cold probe `<= 2 ms`; ASLR `{5,6}` zeroed |
| `SIL-02` | `fat-static` page segregation & `isa-dylibs` load | `readelf -S` / `mincore` + `SafeRelPath` | Cold ISA slices never faulted in; `O_NOFOLLOW`/hardlink rejects pass; `0xC6` digest matches |
| `SIL-03` | Copy-and-Patch W^X, `i128` PC-rel & HVCI fallback | `SPEC-STENCIL-FMT` `STN-U02..N06`, `PR_SET_MDWE` | Zero `RWX`; `bit0=1` RO fallback passes; `bit0=0` fails closed; `NO_PROLOGUE` masking exact |
| `SIL-04` | `:storage-layout` SIMD transcoder, bounds & `tier_ceil` | `ESBMC 8.9.0` (`--unsigned-overflow-check`, `prlimit` `8 GiB`/`300 ms`) + `ASan`/`UBSan` | Dominating `ordered_bounds` accepts `-0.0`/subnormals, traps `qNaN`/`sNaN`/`±Inf`; `AionRelocEntry` matches `0xA1` byte-for-byte; `MAP_HUGETLB->4 KiB` fallback; `EXIT_UNPROVED_ASSUME=41` |
| `SIL-05` | Zen 4 `AVX-512` vs `AVX2` pipeline & CCD pinning | `llvm-mca -mcpu=znver4 -iterations=100` + `libhwloc` | Deterministic port/RThroughput report; 0 mid-loop ISA branches; 0 intra-AION `VZEROUPPER` |
| `SIL-06` | Slang `SPIR-V` static & optional functional gate | `slangc -profile spirv_1_5` + `spirv-val --target-env spv1.5` | Clean validation w/ strict FP flags; optional `llvmpipe` parity; no timing on `llvmpipe` |
| `SIL-07` | Native RTX 5090 `sm_120`, `1536 MiB` cap & reset barrier | `nvcc -ccbin /usr/bin/g++-13 -arch=sm_120` + `compute-sanitizer` + **`TSan`** | 0 race/mem/initcheck errs; `>1536 MiB` exits `32`; `free<1 GiB` CPU fallback; **`TSan`-clean concurrent reset vs `create`/admit/`destroy`** (`reg_mu`, `slot.reset_epoch`, `atomic_ref` zeroing) |
| `SIL-08` | Residency routing, hysteresis & `.art` replay | `TSan` + `SPEC-GPU-HYBRID` `HYB-01/04/05` | `11/12 -> 3/2` flips; `owner_hits[c]==1`; `--replay-partition=fixed` deterministic; `ClaimGuard` drops pre-`pending_workers` dec |
| `SIL-09` | Multi-variant `>=100k` diff fuzz & `overflow=trap` | `libFuzzer` + `ASan`/`UBSan` (no `RLIMIT_AS`) + QEMU `aarch64` | Canonical `qNaN`/`sNaN` quieted, `0` ULP core / `<=1 ULP` 9 `*_strict`; `fp_reassoc_max_ulp` bound in `0xB1`; C++/Rust/GPU `overflow=trap` parity |
| `SIL-10` | Contract 11 hygiene, `ffi_quarantine` & unload drain | `objdump` + `ffi_quarantine` (`ASan`/`UBSan`, guards, RSS `<=2 GiB`) + `TSan` | `FTZ=0,DAZ=0`/`VZEROUPPER` external only; `PINNED_FFI`; CAS-admit pre-`slot_ptr`; `pending_foreign_drops==0` before `dlclose`; allocating-DLL `AionDropFn` |
| `SIL-11` | Incremental `BLAKE3` cache & `mold 3.0.0` link budget | `/opt/aion-build/obj/` + `mold 3.0.0` (`INFRA-001` §5.1) | `<150ms` single-node cached re-link; 0 advisory recompiles; `audit`/`build`/`shadow`/`esbmc` isolated; `NO_MERGE` + `aion_stencil_dir_v1` retained |

- **Open Decisions (For Human `/approve` / `lang_epoch=2`):**
  1. **`policy_ext` Promotion:** Should the 6 `hybrid.*` keys (`SPEC-GPU-HYBRID` §3.1) promote into closed `Policy` in `lang_epoch=2` (`semver:major`, `R_promote` + human `/approve`)?
  2. **Async Drift Recalibration:** Should runtime telemetry exceeding `>25%` sustained drift trigger an out-of-band cold re-probe swapping a fresh RX capsule via quiescent drain (`v0.5`)?
- **Existing Referenced Follow-Ups (Do Not Re-Spawn):** `INFRA-004` (live Win64 HVCI & Apple hardened-runtime CI), `INFRA-005` (`QEMU >= 9` `SME2` & ARM64 silicon calibration), `RFC-015a`/`RFC-015b` (`arm64-sme2` target & streaming bans).
- **Cross-Doc Registration (Upon `/approve`):** Register `0xC5` (`hw_sig`) and `0xC6` (`capsule_bundle_blake3`) in `SPEC-001` §11 / `00_MASTER_CONTRACTS.md` Contract 1 alongside `0xC0..0xC4`.
- **Spawned Child Cards:**
  1. **`SPEC-SLANG-CAPSULE-ABI`** (`docs/specs/SPEC-SLANG-CAPSULE-ABI.md`, `pipeline:spec`, `semver:minor`): Exact Slang-to-SPIR-V/DXIL/Metal descriptor-set/buffer binding layout, strict-IEEE decoration emission (`NoContraction`, `DenormPreserve`, `SignedZeroInfNanPreserve`), and `slangc` + `spirv-val` conformance harness.
  2. **`SPEC-BOOT-PROBE-CALIB`** (`docs/specs/SPEC-BOOT-PROBE-CALIB.md`, `pipeline:spec`, `semver:minor`): Exact synthetic micro-probe kernels, WSL2 jitter-resistant median/warmup math, `0xC5` `hw_sig` binary field layout, and `<= 2 ms` cold-boot latency budget breakdown across Zen 4, RTX 5090 `sm_120`, and headless CI.
