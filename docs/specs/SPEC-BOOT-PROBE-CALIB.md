# SPEC-BOOT-PROBE-CALIB: Boot Micro-Probe Kernels, WSL2 Calibration Math & `0xC5` `hw_sig` Layout

**Status:** Phase-A Specification (`#45` / `Task #45`, Round 3, `pipeline:spec`, `semver:minor`, `milestone:v0.4`)
**Target Crates:** `crates/aion-runtime`, `crates/aion-ir`, `crates/aion-verify`, `crates/aion-codegen-cpu`, `crates/aion-codegen-accel`.
**Contracts:** Companion boot-calibration spec spawned from `RFC-007` §8; enforces **Contracts 1–11**, `RFC-011` (`C1t_cc`, `B2-obj` MCP `json_schema`, `Tuple-CBOR` `.aib`, `ByteLit`, hybrid explicit `return`, `?`, `break`/`continue` banned in `for_lanes`, Contract 11 cross-DLL isolation), and WSL2 constraints (`AION_CUDA_TEST_MEM_CAP_MB=1536`, `llvm-mca -mcpu=znver4`, `spirv-val`, `nvcc -ccbin /usr/bin/g++-13 -arch=sm_120`).
**Upstream / Siblings:** `RFC-007` (`0xC5`/`0xC6`), `RFC-008` (`ExternVTable`, drain), `RFC-009` (`libhwloc` CCD pinning), `RFC-014` (`ConstSlotDecl`, `@route`), `SPEC-STENCIL-FMT` (`0xC0..0xC4`), `SPEC-SLANG-CAPSULE-ABI` (`0xC7..0xC9`), `SPEC-GPU-HYBRID` (`#23`), `SPEC-RING-DMA-ABI` (`#33`), `SPEC-HYBRID-REPLAY-TAPE` (`#34`, `hw_sig`).
**Verifiers:** `/tmp/bench_boot_probe.cpp`, `/tmp/bench_boot_probe.cu`, `/tmp/verify_boot_probe_math.c`, `/tmp/verify_boot_probe.py`.

---

## 1. Scope, Empirical Findings & Disjoint Tags

`SPEC-BOOT-PROBE-CALIB` defines AION's exact **`0xC5` `hw_sig` binary field layout** and non-bijective 9-key `RFC-007` §2.1 CBOR projection, the **synthetic CPU/GPU/memory micro-probe kernels**, **WSL2 jitter-resistant saturating median/MAD/2-spike warmup & overflow-free crossover math**, and the **`<= 2 ms` boot-gate latency budget** across Zen 4, RTX 5090 `sm_120`, and headless/emulated CI.

> [!IMPORTANT]
> **Two Empirical Cold-Boot Latency Findings (Threadripper 7960X + RTX 5090 WSL2):**
> 1. Full `hwloc_topology_load()` takes **`16.62 ms`** (`8.3×` over the `2 ms` budget); cold-boot MUST use **`CPUID`/sysfs fast-path (`182.7 µs`)** on Linux (or cached `0xC5` topology), deferring full `libhwloc` discovery out of the critical path or to cache miss/async CCD init.
> 2. First-touch CUDA allocation (`5.87 ms`) + idle `P8` warmup launch (`41.54 ms`) totals **`47.41 ms`** cold; the `<= 2 ms` budget governs **Tier-0 cache hits (`<= 50 µs`)** and **steady-state / pre-initialized context cold probes (`~1.48 ms`)**, while OS/CUDA driver first-touch initializes asynchronously or runs once during daemon startup (never silently blocking strict `<= 2 ms` callers).

1. **`BLAKE3-256` Domain Tags:** Reuses **`0xC5`** (`hw_sig`, owned by `RFC-007` §2.1) and **`0xC2`/`0xC4`** (`SPEC-STENCIL-FMT` §5). Allocates one disjoint tag **`0xCA`** for the optional `.aib` `"Bp"` calibration-profile sidecar (disjoint from `0xC0..0xC9`, `0xA1..0xA4`, `0xB1..0xB5`, `0xD0..0xD3`, `0xE0..0xE7`). Zero `CRC32` (Contract 1).
2. **Disjoint `Tuple-CBOR` Tag:** `"Bp"` (checked unused against `"Ab","As","Br","Cd","Cn","Co","Ec","Fl","Fr","Ft","Gs","Mg","Nt","Ro","Rt","Sf","Sg","Sl","Sp","Tp","Ur","Wh"`).
3. **Non-Goals:** Copy-and-Patch relocation encoding (`SPEC-STENCIL-FMT`), `:ring-dma` dual-cursor internals (`SPEC-RING-DMA-ABI`), Slang descriptor ABI (`SPEC-SLANG-CAPSULE-ABI`), and `.art` replay tape framing (`SPEC-HYBRID-REPLAY-TAPE`).

```mermaid
flowchart LR
  S["Start Boot Gate"] --> H["Fast Topology + CPUID/PCI\nBuild AionHwSigPayloadV1 (192B)"]
  H --> C5["Compute 0xC5 hw_sig\n(canonical CBOR map)"]
  C5 --> T0{"0xC2/0xC4 Cache Hit?\n(S_ISREG, nlink=1, ptrs=0)"}
  T0 -- Yes --> SEAL["Verify & Bake Stencils\n(<= 50us hit / <= 250us seal)"]
  T0 -- No --> ENV{"QEMU / llvmpipe /\nno CUDA?"}
  ENV -- Emulated --> UN["calib_state=UNPROBED\nstatic defaults (no timing)"]
  ENV -- Real HW --> WU["100us CPU spin + GPU P8 warm\n5x median/MAD bursts"]
  WU --> FIT["ESBMC-proved crossover_clamp\n+ POW2/bounds/CUDA cap"]
  FIT --> WR["Atomic O_CREAT|O_EXCL\n0xC4 MAC cache write (0600)"]
  WR --> SEAL
  UN --> SEAL
```

---

## 2. Exact `#[repr(C, align(64))]` Layouts, `0xC5` Projection & Sidecar Hash

All structs are little-endian, `#[repr(C, align(64))]` / `alignas(64)`, zero implicit padding, `reserved` bytes MUST equal `0`, statically asserted via `_Static_assert` / `offset_of!`.

### 2.1 `AionHwSigPayloadV1` (`192 B`, `align(64)`) — Source of `0xC5` `hw_sig`
| Off | Size | Field | Type | Invariant / `0xC5` CBOR Key |
| :---: | :---: | :--- | :--- | :--- |
| `0` | `8` | `magic` | `[u8; 8]` | Exact `"AIONHW1\0"` (excluded from CBOR; wire header only) |
| `8` | `4` | `fmt_version` | `u32` | Exact `0x0001_0000` |
| `12` | `4` | `abi_version` | `u32` | Exact `0x0001_0000` (`AionAbiV1`) |
| `16` | `4` | `lang_epoch` | `u32` | `>= 1` -> `"lang_epoch"` |
| `20` | `4` | `stencil_fmt_ver` | `u32` | `0x0001_0000` -> `"stencil_fmt_ver"` |
| `24` | `2` | `arch` | `u16` | `1=x86_64`, `2=aarch64` |
| `26` | `2` | `os_abi` | `u16` | `1=elf`, `2=pe_coff`, `3=macho` |
| `28` | `2` | `num_ccds` | `u16` | L3 CCD domains (`>= 1`) -> `"num_ccds"` |
| `30` | `2` | `numa_nodes` | `u16` | NUMA nodes (`>= 1`) |
| `32` | `8` | `cpuid_or_midr` | `u64` | Zero-extended x86 `CPUID.1.EAX` (high 32b `0`) or ARM64 `MIDR_EL1` -> `"cpuid_or_midr"` |
| `40` | `8` | `isa_mask` | `u64` | `AionHostCaps.isa_mask` subset -> `"isa_mask"` |
| `48` | `4` | `l1d_bytes` | `u32` | Per-core L1d -> `"cache_l1d_l2_l3"[0]` |
| `52` | `4` | `l2_bytes` | `u32` | Per-core L2 -> `"cache_l1d_l2_l3"[1]` |
| `56` | `4` | `l3_bytes` | `u32` | Per-CCD L3 -> `"cache_l1d_l2_l3"[2]` |
| `60` | `4` | `cache_line_bytes` | `u32` | `64` or `128` |
| `64` | `4` | `gpu_pci_domain` | `u32` | PCI domain (`0` if headless) -> `"gpu_pci_id"` |
| `68` | `2` | `gpu_pci_bus` | `u16` | PCI bus (`0` if none) -> `"gpu_pci_id"` |
| `70` | `1` | `gpu_pci_dev` | `u8` | PCI device (`0` if none) -> `"gpu_pci_id"` |
| `71` | `1` | `gpu_pci_fn` | `u8` | PCI function (`0` if none) -> `"gpu_pci_id"` |
| `72` | `4` | `gpu_sm_cap` | `u32` | `major*100 + minor` (`1200`=`sm_120`, `0` if none) -> `"sm_cap"` |
| `76` | `4` | `gpu_driver_ver` | `u32` | CUDA/ICD driver version (`13050`, `0` if none) -> `"driver_ver"` |
| `80` | `4` | `gpu_vram_mb` | `u32` | Reported total VRAM MiB (capped externally at `1536` for tests) |
| `84` | `4` | `flags` | `u32` | `b0=HEADLESS, b1=WSL2, b2=QEMU, b3=LLVMPIPE, b4=HUGEPAGES, b5=HWLOC, 6..31=0` |
| `88` | `16` | `vendor_id` | `[u8; 16]` | Zero-padded ASCII (`"AuthenticAMD"`, `"GenuineIntel"`) |
| `104` | `16` | `gpu_vendor_uuid` | `[u8; 16]` | GPU UUID or zero |
| `120` | `72` | `reserved` | `[u8; 72]` | MUST be `[0; 72]` |

- **Exact `0xC5` Preimage (Non-Bijective `RFC-007` §2.1 9-Key Projection):**
  `hw_sig = BLAKE3-256(0xC5 || cbor_canonical({"cache_l1d_l2_l3":[l1d,l2,l3], "cpuid_or_midr":u64, "driver_ver":u32, "gpu_pci_id":"%04x:%02x:%02x.%x", "isa_mask":u64, "lang_epoch":u32, "num_ccds":u16, "sm_cap":u32, "stencil_fmt_ver":u32}))` (RFC 8949 deterministic canonical CBOR; **no** hostnames, PIDs, user paths, or ASLR pointers — deterministic and privacy-safe).
  **Non-Hashed Struct Fields & Live Re-Check Rule:** To preserve byte-for-byte `0xC5` compatibility with `RFC-007` §2.1, **10 fields** are excluded from `0xC5` (`fmt_version`, `abi_version`, `arch`, `os_abi`, `numa_nodes`, `cache_line_bytes`, `gpu_vram_mb`, `flags`, `vendor_id`, `gpu_vendor_uuid`, plus `magic` wire header and `reserved`). Toggling these does **not** flip `0xC5`; therefore: (1) `fmt_version` is bound separately in **`0xC2`** and **`0xCA`**; (2) `abi_version`, `arch`, and `os_abi` are enforced at `aion_capsule_handshake_v1` / loader validation; (3) `flags` (`HEADLESS`/`WSL2`/`QEMU`/`LLVMPIPE`/`HUGEPAGES`/`HWLOC`), live `free_vram` (`cudaMemGetInfo` vs `1024 MiB`), `numa_nodes`, and `cache_line_bytes` MUST be **live-rechecked on every boot** even on a `0xC2` cache hit; (4) `vendor_id` and `gpu_vendor_uuid` are diagnostic metadata (optional UUID check under `STRICT_HW_MATCH=1` replay).
- **`0xCA` `.aib` `"Bp"` Sidecar:** `BLAKE3-256(0xCA || cbor_canonical(["Bp", fmt_ver, lang_epoch, hw_sig[32], l_cpu_wake_ns, c_cpu_elem_ps, l_gpu_launch_ns, c_gpu_elem_ps, b_tx_h2d_fs_per_b, l3_stream_bw_mbps, l3_bytes_probed, gpu_crossover_n, min_gpu_chunks, gpu_sat_limit, arena_huge_base_kb, prefetch_bytes, calib_state, probe_flags]))`.

### 2.2 `AionProbeMetricsV1` (`128 B`, `align(64)`) & `AionBootTimingV1` (`64 B`, `align(64)`)
| Struct / Off | Size | Field | Type | Notes |
| :--- | :---: | :--- | :--- | :--- |
| **`Metrics`** `0..48` | `48` | `l_cpu_wake_ns`, `c_cpu_elem_ps`, `l_gpu_launch_ns`, `c_gpu_elem_ps`, `b_tx_h2d_fs_per_b`, `l3_stream_bw_mbps` | `6×u64` | Integer fitted params; `b_tx_h2d_fs_per_b = 1e6 / GB/s` (**`fs/B`** = `1000 × ps/B`, avoids truncating `28.66 ps/B`); `l3_stream_bw_mbps` is `4 MiB` L3-resident BW (not DRAM) |
| **`Metrics`** `48..72` | `24` | `l3_bytes_probed`, `gpu_crossover_n`, `min_gpu_chunks`, `gpu_sat_limit`, `arena_huge_base_kb`, `prefetch_bytes` | `6×u32` | Baked `const_slot` outputs clamped to `0xA1` `[min, max]` |
| **`Metrics`** `72..88` | `16` | `calib_state`, `probe_flags`, `mad_cpu_ns`, `mad_gpu_ns` | `4×u32` | `calib_state`: `0=UNPROBED, 1=STATIC_DEFAULT, 2=PROBED_LIVE, 3=CACHE_HIT`; `flags`: `b0=AVX512_WIN, b1=CUDA_OK, b2=WSL2_JITTER_CLAMP, b3=HUGEPAGES_OK` |
| **`Metrics`** `88..128` | `40` | `reserved` | `[u8; 40]` | MUST be `[0; 40]` |
| **`Timing`** `0..32` | `32` | `cache_probe_us`, `hwloc_probe_us`, `cpu_probe_us`, `gpu_probe_us`, `mem_gate_us`, `stencil_seal_us`, `total_boot_us`, `status` | `8×u32` | Per-phase telemetry (`status` = `AionStatus` `0..7`) |
| **`Timing`** `32..64` | `32` | `reserved` | `[u8; 32]` | MUST be `[0; 32]` |

---

## 3. Synthetic Micro-Probe Kernels

All probe kernels are pure, stateless, side-effect-free, compiled with strict IEEE flags (`-ffp-contract=off -frounding-math`, `MXCSR FTZ=0, DAZ=0`; `--fmad=false --ftz=false --prec-div=true --prec-sqrt=true` on CUDA) and **zero heap churn** inside timed loops.

| Probe | Target & Buffer | Kernel Spec | Output Fitted |
| :--- | :--- | :--- | :--- |
| **`P-TOPO`** | Host CPU / Cache | Linux: `CPUID` leaf `0`/`1`/`0xB`/`0x8000001D` + `/sys/devices/system/cpu/cpu0/cache/index{0..3}/size` (Windows: `GetLogicalProcessorInformationEx`; macOS: `sysctlbyname`). Cache `libhwloc` CCD map in `0xC5` store; skip `hwloc_topology_load()` on hot boot. | `cpuid_or_midr`, `l1d/l2/l3`, `num_ccds`, `isa_mask` |
| **`P-CPU-L1`** | Zen 4 / AVX-512 vs AVX2 | Pinned single-core (`sched_setaffinity` / `SetThreadAffinityMask`). `16 KiB` (`4096 f32`, `64 B` aligned) × `8` inner passes, dual-accumulator unrolled FMA (`acc0 = fmadd(acc0, mul, v0); acc1 = fmadd(acc1, add, v1)`). Compare `x86-avx512` (step `32`) vs `x86-avx2` (step `16`). | `c_cpu_l1_ps`, `AVX512_WIN` (`t_512 < t_256 * 0.95`) |
| **`P-CPU-L3`** | L3-Resident Stream BW | Same dual-accumulator AVX-512 loop over `4 MiB` (`1M f32`, `64 B` aligned, warmed once pre-timing). **L3-resident** on CPUs with per-CCD `L3 > 4 MiB` (e.g., Zen 4 `32 MiB/CCD`); true DRAM BW (`> 2× L3` / non-temporal streaming) exceeds `<= 2 ms` and runs **out-of-band** (async daemon / cache-miss refresh). | `c_cpu_l3_ps`, `l3_stream_bw_mbps` |
| **`P-GPU-CUDA`** | RTX 5090 `sm_120` | Strictly gated by `cudaMemGetInfo` (`free >= 1024 MiB`) and **`AION_CUDA_TEST_MEM_CAP_MB=1536`** (allocates only **`4 MiB` pinned + `2×4 MiB` VRAM = `12 MiB`**, `< 0.8%` of cap). Pre-initialized context runs 1× warmup launch + 5× `cudaEventElapsedTime` triplets: `null_kernel<<<1,32>>>`, `cudaMemcpyAsync` `4 MiB` H2D, `saxpy_kernel<<<4096,256>>>` (`y[i] = fmaf(a,x[i],b)`). `1 GB/s = 1 B/ns = 1e-3 B/ps = 1e-6 B/fs`, so `b_tx_h2d_fs_per_b = 1e6 / h2d_gbps`. | `l_gpu_launch_ns`, `b_tx_h2d_fs_per_b`, `c_gpu_ps` |
| **`P-MEM-GATE`** | OS Memory / `.aim` | Probe `HugePages_Total` / `MAP_HUGETLB` (`2 MiB`), `RLIMIT_MEMLOCK`, and `.aim` `extern_libs[]` presence (`SafeRelPath`, `O_NOFOLLOW`, `fstat` `S_ISREG && st_nlink==1`). | `arena_huge_base_kb`, `HUGEPAGES_OK` |

- **Roofline Pruning Check (`RTX 5090` Example, Unit-Checked):** Since `1 GB/s = 1 B/ns = 1e-3 B/ps`, `34.90 GB/s` yields **`b_tx = 28,656 fs/B = 28.66 ps/B = 0.02866 ns/B`**. On elementwise `saxpy` (`AI = 0.5 FLOP/B`, `4 B/elem`), `b_tx(HostAoSoA) = 28.66 ps/B × 4 B = 114.62 ps/elem = 0.1146 ns/elem` dominates `c_gpu = 44.74 ps/elem`, giving total GPU slope **`159.36 ps/elem`** vs **`36.13 ps/elem`** CPU L3-stream (`4.4×` slower per elem) — keeping low-AI `HostAoSoA` work on Zen 4 `AVX-512` unless resident in `DeviceVRAM` (`b_tx ≈ 0`) or fused with high-AI compute. *(Live WSL2 Round 2 run showed `21.32 GB/s` H2D -> `46,898 fs/B = 46.90 ps/B`, total slope `236.11 ps/elem`.)*
- **Probe Cleanup:** Free `4 MiB` probe buffers before sealing application arenas (`cudaFree` + `cudaFreeHost` / `cudaHostUnregister`); probe code itself runs via `aion_cuda_alloc()` wrapper respecting `AION_CUDA_TEST_MEM_CAP_MB=1536` (`exit 32` on overflow).

---

## 4. WSL2 Jitter-Resistant Warmup, Median/MAD & Crossover Math

### 4.1 Warmup & Outlier-Clamped Median-of-5 Protocol
1. **CPU Spin Warmup (`100 µs`):** Busy-spin `volatile uint64_t` until `steady_clock >= 100,000 ns` to leave low-power idle states before timing.
2. **GPU `P8` Warmup:** One dummy `null_kernel + 4 MiB H2D + saxpy_kernel` stream sync exits idle `P8` clock state prior to event timing.
3. **Median-of-5 + Saturating MAD / 2-Spike Clamp (WSL2 vCPU Preemption Defense):** Sort `5` samples ascending via a loop-free 9-comparator network: `med = s[2]`, `MAD = median5(|s[i] - med|)` (using overflow-free `abs_diff`). All fence arithmetic uses **saturating `u64`** (`sat_sub`, `sat_add`, `sat_mul`) to eliminate unsigned underflow/overflow (e.g., `[100,100,200,1000,1000]` -> `lo_f = sat_sub(200, 300) = 0`):
   - **High-Jitter & 2-Spike Detection:** Set `probe_flags.b2 = WSL2_JITTER_CLAMP` if `med == 0`, OR `sat_mul(MAD, 4) > med` (`> 25%` relative dispersion), OR **`k_out >= 2`** where `k_out` counts samples with `s[i] > sat_add(med, med)` or `sat_add(s[i], s[i]) < med` (catches `2+` preemption spikes even when `MAD == 0`, e.g., `[100,100,100,1000,1000]` and `[100,100,100,1000,1200]`, while leaving a single spike `[100,100,100,100,1000]` unflagged with `med = 100` unaffected).
   - **Inlier Fence:** `[lo_f, hi_f]` = `[sat_sub(med, sat_mul(MAD,3)), sat_add(med, sat_mul(MAD,3))]` if `MAD > 0`, else `[med / 2, sat_add(med, med)]`. Keep inliers; if `< 3` remain, fall back to conservative `STATIC_DEFAULT` values.
   - **Hysteresis on `AVX512_WIN`:** Require `med(avx512) * 100 < med(avx2) * 95` (`>= 5%` win) to prefer `x86-avx512` over `x86-avx2` (prevents flip-flopping on narrow margins).

### 4.2 Integer-Safe, `ESBMC`-Verified Crossover & `POW2` Clamping (`--unwind 1`)
Floating-point division can introduce `NaN`/`Inf` into `const_slot` parameters. Production boot math uses **checked `u64` integer arithmetic** (femtoseconds/byte for `b_tx_fs_per_b`, picoseconds/elem for slopes, nanoseconds for latencies), matching `RFC-007` §5, with a **loop-free O(1) bit-smear** `round_up_pow2_u32` (`ESBMC --unwind 1 <= 16`):

```c
// Full guards verified in /tmp/verify_boot_probe_math.c (ESBMC --unwind 1, 0/65 failed):
if (elem_bytes == 0u || elem_bytes > 4096u) return hi;
if (lo == 0u || lo > hi || hi > (1u << 30)) return hi;
if (flag_pow2 && (!is_pow2_u32(lo) || !is_pow2_u32(hi))) return hi;
if (b_tx_fs_per_b > 1000000000ULL || c_gpu_ps > 1000000000ULL) return hi;
if (l_gpu_ns > 1000000000ULL || l_tx_ns > 1000000000ULL || l_cpu_ns > 1000000000ULL) return hi;
uint64_t tx_term_fs = b_tx_fs_per_b * (uint64_t)elem_bytes; // <= 4.096e12 (safe u64)
uint64_t tx_term_ps = (tx_term_fs + 999ULL) / 1000ULL;       // ceil fs->ps (no trunc loss)
uint64_t gpu_slope  = c_gpu_ps + tx_term_ps;                 // <= 5.096e9  (safe u64)
if (c_cpu_ps <= gpu_slope) return hi;                        // CPU faster/tied -> stay CPU
uint64_t denom = c_cpu_ps - gpu_slope;                       // > 0 guaranteed
uint64_t gpu_lat = l_gpu_ns + l_tx_ns;                       // <= 2e9      (safe u64)
if (gpu_lat <= l_cpu_ns) return lo;                          // GPU lat <= CPU -> lo
uint64_t n_star = ((gpu_lat - l_cpu_ns) * 1000ULL) / denom;  // exact integer floor
if (n_star >= (uint64_t)hi) return hi;
if (n_star <= (uint64_t)lo) return lo;
return flag_pow2 ? round_up_pow2_u32((uint32_t)n_star, lo, hi) : (uint32_t)n_star;
```
*(O(1) bit-smear: `x = v - 1u; x |= x>>1; x |= x>>2; x |= x>>4; x |= x>>8; x |= x>>16; p = (x==0xFFFFFFFFu) ? hi : x+1u; clamp(p, lo, hi)`.)*

- **Rounding & Clamping:** `gpu_crossover_n` rounds up to next `POW2` within `0xA1` `ConstSlotDecl` `[min_val, max_val]` when `FLAG_POW2` is set; `arena_huge_base_kb` aligns to `2048` KiB when `HUGEPAGES_OK` is set (else `4` KiB); `prefetch_bytes` clamps to `[cache_line_bytes, 2048]`. Out-of-range fits clamp and emit non-fatal `BOOT_CALIB_CLAMPED` (never panic or emit unproved `[[assume]]` on Tier-2).
- **Zero Drift Under `--replay-partition=fixed`:** `SPEC-HYBRID-REPLAY-TAPE` (`.art` `0xE0..0xE3`) records `hw_sig`; replay disables live probe drift and validates `STRICT_HW_MATCH` (`TAPE_HW_SIG_MISMATCH`).

---

## 5. `<= 2 ms` Boot-Gate Budget Breakdown

| Phase | Cache Hit (Tier-0) | Cold Probe (Steady-State Ctx) | Cold Driver Init (1st Ever) | Headless / QEMU / `llvmpipe` |
| :--- | :---: | :---: | :---: | :---: |
| **`0xC5` Fast Topo (`CPUID`/sysfs)** | `<= 20 µs` (`CPUID`) | **`183 µs`** *(measured)* | `183 µs` *(full `hwloc`: `16.6 ms`!)* | `<= 185 µs` |
| **`0xC2`/`0xC4` Cache Read + `fstat`** | **`<= 30 µs`** | `<= 20 µs` (miss) | `<= 20 µs` | `<= 20 µs` |
| **`P-CPU` (100 µs warm + 5× L1/DRAM)** | `0` (skipped) | **`~365 µs`** *(`100+265`)* | `~365 µs` | `0` (`UNPROBED` on QEMU) |
| **`P-GPU` (`sm_120`, 5× event triplets)** | `0` (skipped) | **`~930 µs`** *(5×`185 µs`)* | `~47.4 ms` *(alloc+P8 warm)* | `0` (`STATIC_DEFAULT` / CPU) |
| **`P-MEM` + `.aim` `extern_libs[]`** | `<= 50 µs` | `<= 150 µs` | `<= 150 µs` | `<= 100 µs` |
| **Stencil Verify + Patch + Seal RX** | **`<= 150 µs`** | **`<= 250 µs`** | `<= 250 µs` | `<= 250 µs` |
| **Cache Write (`O_CREAT\|O_EXCL`+`fsync`)** | `0` | *async / post-gate* | *async / post-gate* | `0` (no fake timing cached) |
| **Total Critical Path** | **`<= 250 µs`** *(hit `<50 µs`)* | **`~1.89 ms <= 2.0 ms`** | *Out-of-band / daemon warm* | **`<= 555 µs`** |

- **Enforcement Rules:** (1) On **QEMU `aarch64` / `llvmpipe`**, NEVER run timing probes or cache synthetic timing; set `calib_state = UNPROBED` and emit `BOOT_PROBE_UNPROBED`. (2) On **headless / no CUDA / `free_vram < 1024 MiB`**, skip GPU probe, force `r_gpu_pm = 0` (`STATIC_DEFAULT`), emit `BOOT_PROBE_CUDA_SKIP`. (3) **Hard `2.0 ms` Watchdog:** If a cold probe overruns `2000 µs`, abort remaining bursts, fall back to `STATIC_DEFAULT`, and emit `BOOT_BUDGET_EXCEEDED`. (4) **`hwloc` Rule:** Full `hwloc_topology_load()` (`16.62 ms` measured) MUST NOT execute on the `<= 2 ms` critical path; resolve L3 CCD topology via `CPUID`/sysfs or load `libhwloc` lazily for thread pinning post-gate (`RFC-009` §1).

---

## 6. Cache Security, `const_slot` Output Contract & `RFC-011` Harmony

- **Cache Binding (`SPEC-STENCIL-FMT` §5):** Lookup key `0xC2 = BLAKE3-256(0xC2 || hw_sig[32] || u32_le(lang_epoch) || u32_le(fmt_version) || stencil_blake3[32])`; MAC `0xC4` covers `cache_key_0xC2 || fmt_version || slot_count || slots_le`. Exact file size `<= 1 MiB` (`slot_count <= 4096`).
- **Safe File Open (`SafeRelPath`, Contract 10):** POSIX `openat2(O_NOFOLLOW, RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` (macOS: per-component `openat` + `O_NOFOLLOW`), `fstat`: `S_ISREG && st_nlink == 1`, mode `0600` (dir `0700`), uid match. Windows: `CreateFileW` + `FILE_FLAG_OPEN_REPARSE_POINT` + `nNumberOfLinks == 1`. Temp writes use `O_CREAT | O_EXCL | O_NOFOLLOW` + `fsync` + atomic `rename`.
- **ASLR & Privacy Law:** `slot_type in {5, 6}` (`capsule_fn_ptr`, `data_ptr`) MUST be zeroed (`0`) on cache store and rejected if non-zero on load. Zero secrets, env vars, hostnames, or host paths in `AionHwSigPayloadV1`, `.aib`, or cache files.
- **Closed `probe_key` Binding (`RFC-014` §2.2):** Emits values strictly for `l3_bytes`, `gpu_crossover_n`, `arena_huge_base`, `ring_cap`, `prefetch_bytes`, `min_gpu_chunks`, and `gpu_sat_limit`. Unknown keys fail closed (`CONST_SLOT_BOUNDS`). Values are bound against `0xA1` `ConstSlotDecl` `[min_val, max_val]` and `SPEC-STENCIL-FMT` `NO_PROLOGUE` masking (`(entry.flags & ~0x40) == src_flags`).
- **`RFC-011` & Contract 11 Harmony:** Canonical `.aion` (`C1t_cc`, 2-space indent, zero tabs/CRLF, universal `::`, explicit `return`, `?`, `break`/`continue` banned in `for_lanes`) defines `const_slot` declarations; MCP inspection/config uses **`B2-obj` relaxed-string `json_schema`** (`additionalProperties: false`, zero `prefixItems`, unconstrained `{"type":"string"}`, `p99 <= 100 µs/tok`); binary profile sidecars use **`Tuple-CBOR` (`.aib`, `"Bp"`, `<= 64 MiB`, depth `<= 64`)**; `ByteLit <= min(4096 B, node <= 2048 tok)`. CUDA/NVML/`libhwloc` shims load via Contract 11 (`RTLD_LOCAL|RTLD_NOW` / `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR|LOAD_LIBRARY_SEARCH_SYSTEM32`), RO `ExternVTable`, `MXCSR FTZ=0,DAZ=0` + `VZEROUPPER` strictly at driver boundaries, `AionDropFn` in allocating DLL, and caller-trampoline epoch decrement.

---

## 7. Contract 9 Diagnostics (`6` Codes, `<= 250` UTF-8 B) & Shadow-`rustc` Bounds

| `error_code` | `clause` | `suggested_ast_repair_op` (`<=16 B`) | Trigger |
| :--- | :---: | :--- | :--- |
| `BOOT_HW_SIG_MISMATCH` | `0` | `reprobe_hw_sig` | Cached `0xC5` differs from live `AionHwSigPayloadV1` |
| `BOOT_BUDGET_EXCEEDED` | `0` | `use_static_def` | Cold probe exceeded `2000 µs` watchdog |
| `BOOT_PROBE_CUDA_SKIP` | `1` | `fallback_cpu` | Missing CUDA, headless, or `free_vram < 1024 MiB` |
| `BOOT_PROBE_UNPROBED` | `1` | `mark_unprobed` | Emulated QEMU / `llvmpipe` (timing disabled) |
| `BOOT_CALIB_CLAMPED` | `2` | `clamp_slot_bnd` | Fitted value clamped to `0xA1` `[min_val, max_val]` |
| `BOOT_CACHE_REJECTED` | `3` | `delete_reprobe` | `0xC4` MAC failure, symlink/hardlink, `>1 MiB`, or non-zero `{5,6}` |

*(All normalized to single-line sorted-key JSON `<= 250` UTF-8 B with `SPEC-002` §6 4-step UTF-8 trim, `encode_bytelit` redaction `<= 24 B`/val, max `2` keys, zero raw `dlerror()`/`GetLastError()`/CUDA strings.)*

- **Shadow-`rustc` & Contract 10 Bounds:** `CalibReport` is immutable `Copy`/non-aliased (`&T`), consumed once to seal `AionCalibTable` or patch private `RW -> RX` staging pages (`#![forbid(unsafe_code)]`). Hard bounds: `slot_count <= 4096`, `cache_bytes <= 1 MiB`, `probe_bytes <= 16 MiB` (`<< 1536 MiB` CUDA cap), `mad_samples == 5`.
- **Isolated `ESBMC` Solver Bounds (Contract 6, `8 GiB` / `300 ms` per node):** Linux `prlimit --cpu=1` alone permits up to `1000 ms` CPU time and unbounded wall-clock stalls on I/O; every normative `ESBMC` run MUST enforce `env -i` isolation plus a hard `300 ms` wall-clock cap (per-node `crossover_clamp.goto` measured `239 ms` wall-clock `<= 300 ms`; combined multi-node checks such as the `0.397 s` two-node run exceed `300 ms` combined and MUST be split per-node):
  ```bash
  env -i PATH=/usr/bin:/bin prlimit --as=8589934592 --cpu=1 --nofile=128 --core=0 --fsize=67108864 \
    -- timeout -k 0.05s 0.30s esbmc --unwind 1 --overflow-check --unsigned-overflow-check --bitwuzla
  ```
- **FFI Quarantine, Guard-Page Canaries & `TSan` Concurrency (Contracts 10 & 11, matching `RFC-008` §6 / `SPEC-SLANG-CAPSULE-ABI` §6):**
  - **(a) Guard-Page Canaries + `ASan`/`UBSan` `ffi_quarantine`:** Execute CUDA/NVML/`libhwloc` shims and untrusted `0xC2`/`0xC4` cache (`<= 1 MiB`) and `"Bp"` `.aib` sidecar parsers under **`4 KiB` `PROT_NONE` (POSIX) / `PAGE_NOACCESS` (Windows) guard-page arena canaries** (`CANARY_GUARD` + `POISON`, clearing `HUGEPAGES_2M`) with **`ASan`/`UBSan` quarantine** (`ASAN_OPTIONS=detect_leaks=1:halt_on_error=1:quarantine_size_mb=64:hard_rss_limit_mb=2048`; **omit `RLIMIT_AS` under ASan** due to `~16–20 TiB` virtual shadow, bounding physical RAM via cgroup `memory.max` + RSS watchdog / `hard_rss_limit_mb=2048`).
  - **(b) `TSan` Concurrency (`0` data races):** Require **`TSan`** clean execution (`0` data races) across: (1) concurrent boot-gate calls, (2) async `O_CREAT|O_EXCL` cache writes, (3) lazy `libhwloc` / out-of-band DRAM BW probe publication, (4) async CUDA context pre-warm / `aion_cuda_ctx_guard_v1` handoff, and (5) Contract 11 `epoch_state` drain vs `dlclose`/`FreeLibrary` (blocking unload until `(epoch_state & ~(1ULL << 63)) == 0 && pending_foreign_drops == 0 && g->cuda_ops_in_flight == 0 && g->resetting == 0`).

---

## 8. Live Measurements (`2026-12-25`), Conformance Matrix & Exit Gates

| Tool / Probe | Measured Result (Threadripper 7960X + RTX 5090 `sm_120` WSL2) |
| :--- | :--- |
| **Struct `_Static_assert`** (`clang++ 23.1.8`) | `AionHwSigPayloadV1=192 B`, `AionProbeMetricsV1=128 B`, `AionBootTimingV1=64 B` (all `align(64)`) |
| **`P-TOPO`** (`hwloc 2.10.0` vs sysfs) | `AuthenticAMD` `cpuid_sig=0x00a10f81`, `L1d=32K`, `L2=1M`, `L3=32M×4`, `1 NUMA`; **`hwloc_load=16.6–31.0 ms`** vs **`sysfs=182.65 µs` (`>= 91×` faster)** |
| **`P-CPU`** (`taskset -c 0`, `-ffp-contract=off`) | R2 live: `warmup=100.03 µs`; **`avx512_l1=962 ns`** (`MAD=1 ns`), `avx2_l1=1,742 ns` (`1.81×` AVX-512 win); `avx512_l3=34,334 ns` (`122.16 GB/s`, **L3-resident**); 5× total **`182.77 µs`** (`c_l1=29.36 ps`, `c_l3=32.74 ps`). *(R1 ref: `1,182 ns` / `110.70 GB/s` / `c_l3=36.13 ps` / `265.05 µs`)* |
| **`llvm-mca -mcpu=znver4 -iterations=100`** | 4-insn dual-ZMM FMA block: `Instructions=400`, `Total Cycles=411`, `IPC=0.97`, `Block RThroughput=2.0` |
| **`P-GPU`** (`nvcc -ccbin /usr/bin/g++-13 -arch=sm_120`) | RTX 5090 `sm=120`, `pci=0000:81:00`, `drv=13050`, `vram=32579 MiB` (`free=29175 MiB`); R2 live: `alloc=6.31 ms`, `P8_warm=2.38 ms`, **`null=10.18 µs`** (wall `75.69 µs`), **`h2d_4m=196.70 µs` (`21.32 GB/s`, `b_tx=46,897.9 fs/B = 46.90 ps/B`, `tx_4b=187.59 ps/elem`)**, **`saxpy_1m=50.88 µs` (`c_gpu=48.52 ps`, `gpu_slope_4b=236.11 ps/elem`)**. *(R1 ref: `h2d_4m=120.19 µs`, `34.90 GB/s`, `28,656 fs/B = 28.66 ps/B`, `c_gpu=44.74 ps`, `gpu_slope_4b=159.36 ps/elem`)* |
| **`0xC5` / `0xCA` (`cbor2`/`blake3`)** | `0xC5=81be56174821` (`153 B` CBOR, all **9/9** RFC-007 keys verified to flip); `0xCA` `"Bp"`=`72e7afae4ca0` (`82 B` CBOR, round-trip exact); `sat_jitter_med5` 5/5 spike/underflow vectors pass |
| **`ESBMC 8.9.0` (`Bitwuzla 0.9.0`, `--unwind 1`)** | Combined `/tmp/verify_boot_probe_math.c` (`crossover_clamp` + loop-free `jitter_clamp_med5`, symbolic `lo`/`hi`/`flag_pow2`, `--overflow-check --unsigned-overflow-check --multi-property`, `prlimit 8G`): **`0/65 failed, 65 passed`** (`VERIFICATION SUCCESSFUL`, solver `0.397 s` — **exceeds `300 ms` combined; split per-node under `-- timeout -k 0.05s 0.30s`**); per-node `crossover_clamp.goto` **`0/20 failed`**, **`239 ms` wall-clock (`<= 300 ms` pass!)** |
| **`llguidance 1.11.0` (`B2-obj`, byte tok)** | `173 tok`: `compile=0.69 ms`, **`p50=1.52 µs`, `p95=15.34 µs`, `p99=49.34 µs`** (`<= 100 µs/tok` pass) |
| **Contract 9 Diagnostics** | **`6/6` codes `<= 250` UTF-8 B** (`max=209 B`, all `repair_op <= 16 B`) |

| Suite ID | Verification Focus | Pass Criterion |
| :--- | :--- | :--- |
| `BP-01` | `AionHwSigPayloadV1` / `Metrics` / `Timing` layout & `0xC5` projection | Exact `192`/`128`/`64 B`, `align(64)`, 0 pad, `reserved==0`; `0xC5` flips on all **9 RFC-007 §2.1 CBOR keys**; 10 non-hashed fields (`flags`, `gpu_vram_mb`, `fmt_version`, etc.) validated via live re-check / `0xC2` / handshake |
| `BP-02` | Cache hit + `0xC2`/`0xC4` + `SafeRelPath` security | Hit `< 50 µs`; reject symlink, hardlink (`nlink>1`), `>1 MiB`, bad MAC, non-zero `{5,6}` |
| `BP-03` | WSL2 jitter clamp & `AVX512_WIN` hysteresis | 1× `10×` spike -> median unaffected & flag `0`; `2+` high/low spikes (even when `MAD==0`) set `WSL2_JITTER_CLAMP`; zero `u64` underflow (`[100,100,200,1000,1000]`) |
| `BP-04` | Crossover math `ESBMC` (`--unwind 1`) + Tier-2 zero-`[[assume]]` | `0` overflows across full `u64` domain; symbolic `lo`/`hi`/`flag_pow2` bounded & `POW2`; per-node `env -i prlimit ... -- timeout -k 0.05s 0.30s` `<= 300 ms` (`crossover_clamp.goto`: `239 ms`; combined `0.397 s` split per-node) |
| `BP-05` | Cold-boot `<= 2 ms` watchdog & `hwloc` off-critical-path | Steady-state cold probe `<= 2.0 ms`; overrun triggers `BOOT_BUDGET_EXCEEDED` -> `STATIC_DEFAULT` |
| `BP-06` | `AION_CUDA_TEST_MEM_CAP_MB=1536` & headless fallback | Probe alloc `<= 12 MiB`; `free < 1024 MiB` skips GPU (`BOOT_PROBE_CUDA_SKIP`, `r_gpu_pm=0`) |
| `BP-07` | Emulated QEMU / `llvmpipe` guard | Never caches timing; emits `BOOT_PROBE_UNPROBED`, `calib_state=UNPROBED` |
| `BP-08` | Windows/macOS cross-platform topology (`INFRA-002`) | `GetLogicalProcessorInformationEx` / `sysctlbyname` parity; `FILE_FLAG_OPEN_REPARSE_POINT` |
| `BP-09` | FFI quarantine, guard-page canaries & `TSan` concurrency | CUDA/NVML/`libhwloc` shims + `0xC2`/`0xC4` (`<=1 MiB`) & `"Bp"` `.aib` parsers pass under `4 KiB` `PROT_NONE`/`PAGE_NOACCESS` canaries + `ASan`/`UBSan` `ffi_quarantine` (no `RLIMIT_AS`, `hard_rss_limit_mb=2048`); `TSan` reports `0` races across concurrent boot-gate calls, async `O_CREAT\|O_EXCL` cache writes, lazy `libhwloc`/DRAM probe publication, async CUDA pre-warm/`aion_cuda_ctx_guard_v1` handoff, and Contract 11 `epoch_state` drain vs `dlclose`/`FreeLibrary` |

- **Remaining Exit Gates:** (1) Implement `crates/aion-runtime` fast `CPUID`/sysfs `P-TOPO`, async CUDA context pre-warm, `P-CPU`/`P-GPU` kernels, `0xC5`/`0xCA` writer, and `2.0 ms` watchdog; (2) real `o200k_base`/`Llama-3`/`Qwen` `B2-obj` MCP latency check (`p99 <= 100 µs/tok`); (3) persistent `.goto` `ESBMC` worker under `env -i prlimit --as=8589934592 --cpu=1 --nofile=128 --core=0 --fsize=67108864 -- timeout -k 0.05s 0.30s` (`<= 300 ms`/node, splitting combined runs); (4) run **`BP-09`** `ffi_quarantine` (`4 KiB` `PROT_NONE`/`PAGE_NOACCESS` canaries + `ASan`/`UBSan`, no `RLIMIT_AS`, `hard_rss_limit_mb=2048`) + **`TSan`** concurrency suite (`0` races); (5) Win64/macOS CI runs (`INFRA-002` `#42` / `INFRA-004`); (6) register **`0xCA`** and **`"Bp"`** in `docs/00_MASTER_CONTRACTS.md` / `SPEC-001` upon `/approve`.
