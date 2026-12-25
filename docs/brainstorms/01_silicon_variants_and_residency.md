# T09 Brainstorm: Multi-Algorithm `:variants`, Copy-and-Patch Stencils & Residency Crossover Calibration

**Status:** Phase-A Brainstorm (`pipeline:brainstorm`, `semver:minor`, `milestone:v0.4`)
**Target Contracts:** Contract 1 (4-way `BLAKE3` hashes), Contract 3 (`AoSoA` striping & `:fp` determinism), Contract 4 (`:auto` arenas & `:policy`), Contract 6 (Tiered proofs & 100k oracle fuzz), Contract 7 (whole-path capsules & Copy-and-Patch), Contract 8 (`:storage-layout` transcoders & residency routing), Contract 10 (bounds), Contract 11 (boot DLL gate & cross-DLL ABI)
**Downstream Consumers:** `RFC-007` (`T16`, silicon capsules & heterogeneous routing), `RFC-008` (`T19`, dynamic lib gate & cross-DLL ABI), `RFC-009` (`T20`, CCD fibers), `T04` (`v0.4.0` exit gate)

---

## 1. Problem Statement & Core Thesis

Hand-maintained `#ifdef` dispatch and mid-loop `if (has_avx512)` guards create three structural costs: (1) instruction-cache bloat and branch misprediction on hot paths, (2) `VZEROUPPER`/ABI transition stalls across mixed-width call chains, and (3) uncalibrated static crossover constants that misroute workloads between CPU SIMD and GPU across different interconnects, driver stacks, and buffer residencies.

**AION's Thesis:** Separate **what** a node computes (`:scalar-oracle`, locked by `oracle_hash`) from **how** each silicon class implements it (`:variants`), **when** hardware features are chosen (once inside the `<=2ms` boot gate), and **which** micro-architectural constants are baked into code (Copy-and-Patch stencils locked W^X before execution). Combined with residency-aware pre-split entry points, hot loops execute zero ISA branches, zero residency branches, and zero unguarded cross-ABI stalls.

---

## 2. Multi-Algorithm `:variants` Taxonomy (Contracts 1, 3, 6)

A `:variant` is NOT merely a compiler auto-vectorization flag; it is an independently authored or synthesized algorithm tailored to the target's register file, lane geometry, and memory hierarchy, all bound to one immutable `contract_hash` and `oracle_hash`:

| Variant Class | Target Silicon | Tile / Layout | Typical Algorithm Difference |
| :--- | :--- | :--- | :--- |
| `scalar_oracle` | Portable C++23 / Rust | `AoS` / scalar | Reference loop; `:fp :strict`; defines `oracle_hash` |
| `zen4_avx512` | AMD Zen 4 (`znver4`) | `16` lanes / `64B` `AoSoA` | `zmm` double-pumped 256b issue, opmask tails, `vbmi2`/`vnni`/`bf16` |
| `x86_avx2` | x86-64 fallback | `8` lanes / `32B` `AoSoA` | `ymm` unmasked main loop + scalar/masked tail |
| `arm64_neon` | `aarch64` NEON | `4` lanes / `16B` `AoSoA` | `32×128b` regs, `fmla`, pairwise reductions, `ld4`/`st4` |
| `wasm128` / `highway` | Portable SIMD | `4–16` lanes | Static-dispatch fallback when no native variant matches |
| `slang_spirv` | Vulkan / DXIL / Metal | Warp-coalesced `SoA` | Cross-vendor GPU kernel; static check via `spirv-val` |
| `cuda_sm120` | RTX 5090 (`sm_120`) | `32`-thread warp `SoA` | Native Blackwell kernel (`nvcc -ccbin /usr/bin/g++-13 -arch=sm_120`) |

### Equivalence & Proof Rules
1. **Bit-Exact Default (`:fp :strict`):** Integer kernels and default floating-point kernels MUST match `:scalar-oracle` bit-for-bit across `NaN`, `-0.0`, subnormals, and rounding modes.
2. **Relaxed Fast Math (`:fp :reassociative`):** FMA contraction, tree reductions, and reciprocal approximations are permitted ONLY for Tier-1 `:smt-proved` nodes with proved finiteness and non-NaN inputs (Contract 6).
3. **ULP Budget Declaration:** Variant metadata may declare `:max-ulp` when `:fp :reassociative` is active; otherwise `:max-ulp 0`.
4. **Differential Fuzz Gate:** Every `:variant` must pass `>=100,000` differential edge-case fuzz runs against `:scalar-oracle` (normals, subnormals, `±0`, `±Inf`, signaling/quiet `NaN`, misaligned lengths, odd tails `N ∈ {0, 1, 7, 15, 16, 17, 31, 33}`).
5. **Anti-Spec-Tampering:** Mutating `:variants` or `:policy` updates only `body_hash` / `policy_hash`; `contract_hash` and `oracle_hash` MUST remain byte-identical (Contract 1).

### Packaging Options for Multi-Variant Capsules

| Packaging Mode | Boot Action | Pros | Cons |
| :--- | :--- | :--- | :--- |
| `--package=isa-dylibs` (recommended dev/plugin) | Boot gate loads optimal `.so`/`.dll` + `ExternVTable` | Smallest resident text; clean hot-swap unit | Extra `.aim` deployment artifacts |
| `--package=fat-static` (recommended single-binary) | Boot gate activates one page-segregated slice; cold slices never fault in | Zero external files; reproducible static hash | Larger on-disk binary |

---

## 3. Target Silicon Trade-Offs (Host Testbed & Portability)

Host testbed verified in this environment: **AMD Ryzen Threadripper 7960X (Zen 4, 24C/48T)** with `avx512{f,dq,bw,vl,cd,ifma,vbmi,vbmi2,vnni,bf16,bitalg,vpopcntdq}`, `vaes`, `vpclmulqdq`, `gfni`; **NVIDIA GeForce RTX 5090 (`sm_120`, 32,607 MiB VRAM)**; WSL2 Linux.

### 3.1 Zen 4 AVX-512 (`znver4`)
- **Double-pumped datapath:** Zen 4 executes 512-bit ops across two 256-bit cycles internally, yet **still wins** over AVX2 on dense kernels because (a) `32` `zmm` regs double live working state vs `16` `ymm` regs (fewer spills), (b) fetch/decode/retire pressure halves for the same element count, (c) `k0..k7` opmasks remove tail branches, and (d) Zen 4 lacks the severe AVX-512 frequency downclocking penalty seen on older server cores.
- **When AVX2 ties or wins:** Small unrolled reductions dominated by cross-lane shuffles, or memory-bandwidth-saturated streaming loops where DRAM/CCD fabric caps both widths identically.
- **Required profiling:** Use `llvm-mca -mcpu=znver4` for deterministic `IPC`, `uOps`, port pressure, and `RThroughput`, paired with `libhwloc`-pinned CCD wall-clock batch runs (do not compare unpinned runs across CCDs).

### 3.2 RTX 5090 CUDA `sm_120` vs. Slang `SPIR-V`
- **Native CUDA `sm_120`:** Primary WSL2 execution and throughput target (`nvcc -ccbin /usr/bin/g++-13 -arch=sm_120`). Exposes Blackwell warp scheduling, async copy / TMA staging patterns, shared-memory reductions, and `f16`/`bf16` throughput.
- **Slang `SPIR-V`:** Cross-vendor portability layer targeting Vulkan/DXIL/Metal from one AST lowering. Under WSL2, validate statically with `spirv-val` (and optional `llvmpipe` functional checks); do NOT calibrate crossover timings on `llvmpipe`.
- **WSL2 Coexistence Cap:** All RTX 5090 tests MUST enforce `AION_CUDA_TEST_MEM_CAP_MB=1536` via allocator wrapper so host desktop/workloads remain undisturbed.
- **Layout Conversion Tax:** CPU uses `AoSoA` (`16`-lane `64B` tiles); GPU prefers warp-coalesced `SoA`. Either keep `DeviceVRAM`-resident data natively in `SoA` or fuse transpose/pack into the `:ring-dma` staging kernel.

### 3.3 ARM64 NEON (`aarch64`)
- **Geometry:** `4`-lane `16B` `AoSoA` tiles (`Batch<T, N>` automatically re-stripes with zero AST change). `32` `128-bit` vector registers permit aggressive unrolling (`<= 16`, Contract 10) without spilling.
- **Verification vs Calibration Split:** QEMU `aarch64` validates **functional equivalence** (bit-exact / ULP vs `:scalar-oracle`) in CI, NEVER latency constants. Crossover calibration for ARM64 runs only on real silicon (or falls back to conservative static defaults marked `:calibration :unprobed`).

---

## 4. Copy-and-Patch Boot Stencils (Contract 7)

Instead of shipping a heavy JIT compiler in the runtime, AION compiles each hot capsule with **relocatable hole descriptors** and patches calibrated machine immediates once at boot inside the `<=2ms` gate.

```mermaid
flowchart LR
    A["Boot Gate (<=2ms)"] --> B{"Cache hit? BLAKE3(hw_sig, epoch, stencil_ver)"}
    B -- Yes --> C["Load calibrated constants"]
    B -- No --> D["Run micro-probe suite"]
    D --> C
    C --> E["Stage RW page (PROT_READ|PROT_WRITE)"]
    E --> F["Patch imm32/imm64/rel32/ADRP stencils + flush icache"]
    F --> G["Lock RX (PROT_READ|PROT_EXEC / PAGE_EXECUTE_READ)"]
    G --> H["Lock ExternVTable RO (PROT_READ / PAGE_READONLY)"]
```

### 4.1 What Gets Patched
1. **Cache Blocking Tiles:** `L1d` / `L2` / `L3` tile extents (`tile_m`, `tile_n`, `tile_k`) derived from detected cache geometry and `hwloc` CCD topology.
2. **Residency Crossover Thresholds:** `N_host_to_cuda`, `N_pinned_dma_min`, `N_hybrid_split`, and `Q_gpu_sat_limit`.
3. **Arena & Ring Masks:** Power-of-2 ring wrap masks, `64B`/`128B` padding strides, and HugePage (`2MB`) alignment masks.
4. **Direct Capsule Targets:** Resolved sibling AION capsule entry pointers (eliminating indirect table jumps inside hot call chains).
5. **Prefetch & Tail Constants:** Software prefetch distance (bytes ahead) and masked-tail vector counts.

### 4.2 Relocation Classes & Security Lifecycle
- **x86-64:** `imm32`, `imm64`, `rel32_call` (±2 GiB guaranteed inside capsule arena), `rip_disp32`.
- **ARM64:** `movz_movk_64`, `adrp_add_21`, `bl_rel26` + mandatory `__builtin___clear_cache(start, end)` after patching.
- **W^X Enforcement:** Staging pages start `PROT_READ | PROT_WRITE` (`PAGE_READWRITE`), NEVER simultaneously `W` and `X`. After patching and optional `BLAKE3` receipt verification, `mprotect`/`VirtualProtect` locks code to `PROT_READ | PROT_EXEC` (`PAGE_EXECUTE_READ`) and metadata/vtables to `PROT_READ` (`PAGE_READONLY`).
- **Contract 11 Boundary:** Third-party `.dll`/`.so` symbols are discovered via `.aim` `:extern-libs` (`RTLD_LOCAL | RTLD_NOW` on POSIX; `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32` on Windows) and stored in `PROT_READ`-locked `ExternVTable`s keyed by `(lib_id, semver_range, abi_fingerprint_blake3)`. AION-to-AION capsules preserve `__vectorcall`/`sysv_abi` with zero `VZEROUPPER`; `MXCSR` normalization, `VZEROUPPER`, and `noexcept`/`catch(...)` → `AionStatus` trampolines execute strictly at third-party boundaries.

### 4.3 Bounds & Safety Guardrails
- Patched constants are validated against per-stencil `[min, max]` invariants (e.g., `1 <= tile_size <= max_arena_bytes`, `unroll <= 16`, power-of-2 ring masks) before `mprotect`.
- A corrupted or mismatched disk cache entry invalidates cleanly (re-probes or falls back to safe compiled-in defaults) and emits a structured `<=250`-token diagnostic (Contract 9).

---

## 5. Residency-Aware Routing & Crossover Calibration (Contract 8)

Compile-time Roofline filtering eliminates obviously suboptimal backends (e.g., sending a `16`-element dot product to CUDA), while runtime dispatch selects among **pre-split branchless entry points** keyed by `(residency_tag, gpu_queue_state)`.

### 5.1 Residency States & Cost Model

```text
T_cpu(N)           = L_cpu_wake + N * c_cpu_elem
T_gpu(N, res)      = L_gpu_launch + T_transfer(N, res) + N * c_gpu_elem
Crossover N*(res)  = (L_gpu_launch + L_tx(res) - L_cpu_wake) / (c_cpu_elem - c_gpu_elem - b_tx(res))
```
*(Defined where denominator `> 0`; if `c_cpu_elem <= c_gpu_elem + b_tx(res)`, the workload stays CPU-resident for all `N`.)*

| Residency Tag | Transfer Cost `T_transfer(N)` | Dominant Bottleneck | Preferred Path Strategy |
| :--- | :--- | :--- | :--- |
| `ColdDisk` | `mmap`/`io_uring` read + single-pass SIMD unpack | NVMe/page-cache latency | Fuse unpack directly into `AoSoA` tile or pinned `:ring-dma` |
| `HostAoSoA` | `H2D` (+ optional `D2H`) over PCIe/WSL2 + `AoSoA↔SoA` | Transfer bandwidth `b_tx` & launch `L_gpu` | Stay on Zen 4 `AVX-512` until `N >= N*(HostAoSoA)` (large) |
| `UnifiedShared` | Coherent/managed page migration faults | Fault/interconnect latency | Route to CPU for irregular access; GPU only for dense streaming |
| `DeviceVRAM` | `~0` (already resident in `SoA`) | Launch latency `L_gpu_launch` only | Low `N*(DeviceVRAM)`; keep chained kernels on GPU |

### 5.2 Branchless Entry-Point Matrix & Queue Backpressure
- Each dispatchable capsule exposes a flat table of pre-compiled, W^X-locked entry points indexed by `residency_tag (2b) | queue_saturated (1b)` — **8 slots max**, resolved in a single indirect call before entering the loop.
- `gpu_queue_saturated()` reads a single lock-free atomic in-flight counter (or CUDA event ring cursor) updated on async enqueue/completion. When saturated (`in_flight >= Q_gpu_sat_limit`), the entry point transparently selects the Zen 4 `AVX-512` / `ARM64 NEON` capsule without stalling the caller thread.
- `:storage-layout` transcoders eliminate intermediate staging buffers: bytes-at-rest (endianness, packed offsets, `fp16`/`i16` with `ESBMC`-verified truncation bounds) unpack straight in registers into `AoSoA` tiles or page-locked fenced `:ring-dma` rings.

### 5.3 Fitting the Boot Micro-Probe Inside `<= 2ms`
1. **Tier 0 — Signature Cache (`< 50µs`):** Hash `(CPUID/MIDR, cache_sizes, num_ccds, gpu_pci_id, sm_cap, driver_ver, aion_epoch, stencil_ver)` with `BLAKE3-256`. On hit, skip probing and patch immediately.
2. **Tier 1 — Cold Probe (`<= 1.8ms`):** On first boot or hardware/driver change, run three tiny geometrically spaced synthetic probes:
   - *CPU SIMD probe (`~300µs`):* L1d-resident vs L2/DRAM FMA stream to fit `(L_cpu_wake, c_cpu_elem)` and confirm Zen 4 `AVX-512` beats `AVX2`.
   - *GPU launch + pinned H2D probe (`~900µs`):* Tiny CUDA event-timed null/saxpy kernel under `AION_CUDA_TEST_MEM_CAP_MB=1536` to estimate `(L_gpu_launch, b_tx, c_gpu_elem)`.
   - *Disk/Arena check (`~200µs`):* Verify `2MB` HugePage availability and ring-buffer page-lock budget.
3. **Graceful Degradation:** If GPU initialization exceeds the budget or CUDA context is absent (headless/CI), mark GPU entry points as fallback-to-CPU, cache the result for this process, and emit a non-fatal diagnostic.

---

## 6. Calibration Pitfalls & Mitigations

| Failure Mode | Root Cause | Mitigation |
| :--- | :--- | :--- |
| **WSL2 timing jitter** | Hyper-V scheduling + virtualized clocks | Use median of 5 short bursts, pin worker via `libhwloc`, clamp outlier spikes |
| **Cold CPU frequency ramp** | First probe runs at base clock | Short `100µs` spin warmup before timed micro-probe window |
| **GPU power-state lag** | RTX 5090 idle clocks (`P8`) skew first launch | One dummy warm launch before timing; re-probe lazily if `v0.5` telemetry detects sustained skew |
| **QEMU ARM64 fake perf** | Binary translation distorts SIMD ratios | Gate NEON calibration off QEMU; run functional equivalence only, use `:calibration :unprobed` defaults |
| **Stencil cache poisoning** | Stale or tampered on-disk calibration file | Key by `BLAKE3` hw/driver signature + validate `[min, max]` stencil bounds before `mprotect` |
| **Cross-DLL ABI/CRT leak** | Routing hits third-party DLL with mismatched CRT or live AVX state | Strictly enforce Contract 11: `AionDropFn`/caller-arena, `VZEROUPPER`/`MXCSR` guards at boundary only |
| **VRAM OOM on host RTX 5090** | Uncapped staging rings in tests | Enforce `AION_CUDA_TEST_MEM_CAP_MB=1536` hard ceiling in allocator |

---

## 7. Key Decisions & Open Questions for `RFC-007` / `RFC-008`

### Decisions Proposed
1. **Default Packaging:** Support both `--package=isa-dylibs` (dev/hot-swap) and `--package=fat-static` (single-binary release) behind one `.aim` manifest.
2. **Primary Calibration Targets:** Real hardware calibration on Zen 4 `AVX-512` and RTX 5090 `sm_120`; `spirv-val` static check for Slang `SPIR-V`; QEMU functional-only for `ARM64 NEON`.
3. **Copy-and-Patch First:** No LLVM/Cranelift JIT linked into `aion-runtime`; use static pre-compiled templates + bounded relocation patching + W^X lock.
4. **Residency Matrix:** Pre-split 8-slot `(residency_tag, queue_saturated)` branchless dispatch table.

### Open Questions (for RFC Convergence)
- **Q1 (Hybrid Split):** When `N` is very large and `HostAoSoA`-resident, should `v0.4` implement dual CPU+GPU work splitting or defer hybrid execution to `v0.5`?
- **Q2 (Async Re-Calibration):** Should runtime telemetry be allowed to schedule an out-of-band calibration update that atomically swaps a `PROT_READ|PROT_EXEC` capsule copy (via Contract 10 epoch-quiescent drain) when sustained drift >25%?
- **Q3 (Windows Stencil Signing):** Under Windows HVCI / Code Integrity policies that restrict arbitrary `PAGE_EXECUTE_READ` runtime patching, should AION fall back to read-only `ConstantTable` + `fat-static` pre-specialized variants?
- **Q4 (ARM64 SVE/SVE2):** Should `Batch<T, N>` keep NEON `4`-lane `AoSoA` fixed for `v0.4`, spawning SVE scalable-vector work as a separate child card?

### Spawned Child Card Candidates
- **`SPEC-STENCIL-FMT`:** Exact binary wire format, alignment rules, and fuzz harness for Copy-and-Patch relocation descriptors (`x86_64` + `aarch64` + Windows HVCI fallback).
- **`SPEC-ARM64-SVE2`:** Scalable-vector `SVE2`/`SME2` backend design and `AoSoA` runtime-length tile trade-offs.
- **`SPEC-GPU-HYBRID`:** Overlapping CPU `AVX-512` + GPU `sm_120` dynamic work partitioning over `:ring-dma` with deterministic replay guarantees.
