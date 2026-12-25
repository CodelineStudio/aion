# SPEC-GPU-HYBRID: Overlapping CPU `AVX-512` + CUDA `sm_120` Work Partitioning over `:ring-dma`

**Status:** Phase-A Specification (`Task #23`, `pipeline:spec`, `semver:minor`, `milestone:v0.4`, Round 3)
**Governance:** `Contract 1` (`0xA1..0xA4`, 4-slot ext), `Contract 3` (`AoSoA-16`/`SoA-32` & `:fp :strict`), `Contract 4` (`:ring-dma` & shadow `rustc`), `Contract 5` (`device.dispatch` & `--record-tape`), `Contract 6` (Tier-1/2 proofs, `prlimit`, `>=100k` fuzz), `Contract 7` (`@gate`/`const_slot` & W^X/HVCI), `Contract 8` (`:storage-layout`, `@route`, `AION_CUDA_TEST_MEM_CAP_MB=1536`), `Contract 9` (`<=250` B JSON), `Contract 10` (static bounds & drain), `Contract 11` (`AionAbiV1`, `MXCSR`/`VZEROUPPER`, `SafeRelPath`).
**Upstream / Siblings:** `T09` (`docs/brainstorms/01_silicon_variants_and_residency.md`), `SPEC-001` (`docs/specs/SPEC-001_complete_ast_nodes_and_op_catalog.md`), `SPEC-002` (`docs/specs/SPEC-002_syntax_extensibility_and_epoch_evolution.md`), `INFRA-001` (`docs/specs/INFRA-001_wave_conformance_runner.md`), `SPEC-STENCIL-FMT` (`docs/specs/SPEC-STENCIL-FMT.md`), `SPEC-ARM64-SVE2` (`docs/brainstorms/03_arm64_sve2_backend.md`), `T29` (`docs/research/04_syntax_safety_and_missing_constructs.md`), `RFC-013`.
**Verifiers:** `/tmp/verify_hybrid.cpp` (`TSan`), `/tmp/verify_hybrid_spec.py` (schema/Contract 9 JSON/doc bounds), `/tmp/verify_hyb_nvcc.cu` (`nvcc sm_120`).

---

## 1. Scope, Core Thesis & Design Invariants

`T09` picks a single backend (`x86-avx512` **or** `cuda-sm120`) per call. On large `HostAoSoA`/`ColdDisk` batches (`N >> N*(HostAoSoA)`), pure-GPU dispatch idles `24` Zen 4 cores (`48` threads) during PCIe H2D/D2H transfers and kernel execution, while pure-CPU dispatch leaves the RTX 5090 (`sm_120`) idle.

**AION's Thesis:** Overlap staging, CUDA `sm_120`, and Zen 4 `AVX-512` CCD workers across a **3-stage OS-pinned `:ring-dma` pipeline** governed by (1) a single-word **packed dual-cursor `[lo, hi)` atomic partitioner** (zero double-processing, zero `TSan` races), (2) **`cudaEvent` + monotonic `host_epoch` fences** with a context-quiescent `cudaDeviceReset()` barrier, (3) **Schmitt+dwell hysteresis** over `T29`'s `(residency_tag: 2b, sat_bits: 2b)` table, and (4) **`AION_CUDA_TEST_MEM_CAP_MB=1536`** coexistence alongside `muse-glimmer-vision`.

| Hard Invariant | Value / Rule | Contract |
| :--- | :--- | :---: |
| Ring depth `RING_STAGES` | `3` slots minimum (modulo-3 indexed for exact 3-stage; pow2 mask for `>=4`) | 4, 8 |
| VRAM test coexistence cap | `AION_CUDA_TEST_MEM_CAP_MB=1536` (`1,610,612,736 B` hard ceiling, incl. reserve) | 8 |
| Pinned host DMA cap | `AION_RING_PINNED_CAP_MB=784` (`768 MiB` payload + `16 MiB` control; `RLIMIT_MEMLOCK`) | 4, 10 |
| Slot header & DMA boundary | `align(128)` plain-ABI headers; `in_pin`/`out_pin` `>= 4096 B`; in & out chunk bytes `% 4096 == 0` | 4, 8, 11 |
| Floating-point default | `:fp :strict` (`:max-ulp 0`, no chunk pre-reduction); `:reassociative` Tier-1 `:smt-proved` only | 3, 6 |
| Unload / free safety | `active_epochs==0`, `pending_workers==0`, `cuda_ops_in_flight==0`, non-`NotReady` or reset | 10, 11 |

---

## 2. 3-Stage Page-Locked Pinned `:ring-dma` Pipeline

Three concurrent batches (`Epoch k`, `k-1`, `k-2`) occupy disjoint slots `slot = epoch % 3`. No stage mutates a slot outside its owned state token, hiding NVMe/PCIe latency behind compute.

```mermaid
flowchart LR
    subgraph S0["Stage N (Slot k % 3): Disk / Host Prep"]
        D["io_uring/mmap + :storage-layout unpack"] --> P0["OS-Pinned In (AoSoA-16 / SoA-32)"]
    end
    subgraph S1["Stage N-1 (Slot (k-1) % 3): CUDA sm_120"]
        H2D["h2d_stream: H2D [0, gpu_hi)"] --> K["compute_stream: sm_120 kernel"]
        K --> D2H["d2h_stream: D2H [0, gpu_hi)"]
    end
    subgraph S2["Stage N-2 (Slot (k-2) % 3): x86-avx512 CCD"]
        CPU["claim_high() workers [hi, total)"] --> M["Epilogue fold (:strict a[0..n-1] / :reassoc partial[])"]
    end
    P0 -- "ev_h2d_ready + epoch_seq" --> H2D
    D2H -- "ev_gpu_done (non-blocking poll)" --> M
    M -- "slot_state = FREE (release)" --> D
```

### 2.1 Stage Ownership, Pinned Lifecycle & Tiling Guards

| Stage | Slot Index | Active Engine | Streams / Threads | Input Access | Output Access |
| :--- | :---: | :--- | :--- | :--- | :--- |
| **`Stage N`** | `k % 3` | Host I/O + SIMD transcoder | `io_uring` / host feeder | `ColdDisk` / `HostAoSoA` | Writes `in_pin[slot]` (excl.); records per-slab layout tag |
| **`Stage N-1`** | `(k-1) % 3` | RTX 5090 `cuda-sm120` | `h2d_stream`, `compute_stream`, `d2h_stream` | Reads `in_pin[slot]` `[0, gpu_hi)` | Writes `dev_out[slot]` -> D2H `out_pin[slot]` `[0, gpu_hi)` |
| **`Stage N-2`** | `(k-2) % 3` | Zen 4 `x86-avx512` CCDs | `hwloc`-pinned CCD pool (`RFC-009`) | Reads `in_pin[slot]` `[cpu_lo, total)` | Writes `out_pin[slot]` `[cpu_lo, total)` + epilogue |

- **Co-Execution:** Once `gpu_init_chunks` is claimed, H2D/kernel/D2H queued, and `epoch_seq` published, `Stage N-2` workers drain `[gpu_hi, total)` into disjoint `out_pin` pages while `Stage N-1` runs `[0, gpu_hi)`. `Stage N` never overwrites `in_pin` until `Stage N-2` releases the slot.
- **OS-Allocated Pinned Lifecycle (Reset-Safe):** Allocate `in_pin[slot]`/`out_pin[slot]` via **`posix_memalign`/`mmap` (`align >= 4096 B`) + `cudaHostRegister(..., cudaHostRegisterDefault)`** — **NOT** `cudaHostAlloc` (bound to the primary CUDA context, invalidated by `cudaDeviceReset()` before §5 step (4) re-reads `in_pin[slot]` or calls `cudaFreeHost`, risking `cudaErrorInvalidValue`/leaks/UB). Never pass `cudaHostAllocWriteCombined` (uncached CPU reads collapse >10x). On teardown after reset, skip `cudaHostUnregister` (context destroyed) and always release via OS `free`/`munmap` inside the allocating DLL/CRT. Opt into `MAP_HUGETLB` (`2 MiB`) only when `policy.hugepages_2mb == true && (AionHostCaps.flags & HAS_HUGEPAGES)`.
- **Oversized Batch Tiling & Zero-Progress Guards:** Reject `in_chunk_bytes == 0`, `out_chunk_bytes == 0`, or `max_cb = max(in_chunk_bytes, out_chunk_bytes) > 128 MiB` (`HYB_BAD_POLICY` — prevents div-by-zero and `sub_chunks == 0` infinite loops). Check `total_chunks * max_cb` with `u64` checked multiply (`__builtin_mul_overflow`). If exceeding `128 MiB`, tile into chunk-aligned sub-batches using `sub_chunks = floor(128 MiB / max_cb) >= 1`, bounded by `tiles = ceil(total_chunks / sub_chunks) <= MAX_TILES` (`65536`). If `total_chunks == 0`, skip CUDA/CCD dispatch, emit empty output, publish `epoch_seq`, return to `FREE`.
- **Fused Layout Transcoding (`Contract 8`):** `:storage-layout` transcoders unpack bytes-at-rest (`fp16`/`i16`, endianness, `ESBMC`-verified truncation bounds) directly into `in_pin` as `AoSoA-16` (`64B`-aligned) or `SoA-32` (`128B`-aligned) for `[0, gpu_hi)`, stamping `slab_layout_tag` in `flags` (`bit5: 0=AoSoA-16, 1=SoA-32`) so `POISONED` CPU fallback reads the actual slab format. Zero bounce buffers.

### 2.2 Ring Slot Control Header — `AionRingSlotHdr` (`128 B`, `#[repr(C, align(128))]`)

Contract 11 forbids C++ STL types (`std::atomic<*>`) across `.dll`/`.so` ABI boundaries. All fields are **plain fixed-width scalars** accessed atomically via C++20/23 `std::atomic_ref`, C11 `_Atomic`, or Rust `AtomicU64`/`AtomicU32` (`static_assert` on `sizeof == 128`, `alignof == 128`, `is_always_lock_free`, and `offsetof` for **every** field). Probe events (`ev_probe_start`/`ev_probe_end`, `cudaEventDefault`) live outside this struct.

| Offset | Size | Field | Wire Type | Atomic Access / Invariant |
| :---: | :---: | :--- | :--- | :--- |
| `0` | `8` | `epoch_seq` | `u64` | `atomic_ref`: monotonic per epoch (`0`=unused); `release` publish strictly **last** (§4.2) |
| `8` | `8` | `packed_cursor` | `u64` | `atomic_ref`: `(hi: u32 << 32) \| (lo: u32)`; `0 <= lo <= hi <= total_chunks` |
| `16` | `4` | `slot_state` | `u32` | `atomic_ref`: `0=FREE, 1=STAGING, 2=GPU_QUEUED, 3=HYBRID_ACTIVE, 4=REDUCE, 5=POISONED` |
| `20` | `4` | `total_chunks` | `u32` | `0..=2_147_483_647` (`<= 2^31`); fixed for slot epoch |
| `24` | `4` | `chunk_elems` | `u32` | Multiple of `lcm(16, 32) = 32`; `in_chunk_bytes` & `out_chunk_bytes` both `>0` and `%4096==0` |
| `28` | `4` | `gpu_init_chunks` | `u32` | Single contiguous GPU slab claimed before H2D (no secondary stealing) |
| `32` | `4` | `split_gpu_permille` | `u32` | Active `:gpu-ratio` (`0..=1000`); recorded for `--record-tape` |
| `36` | `4` | `flags` | `u32` | `b0=SAT_SNAP, b1=CPU_ONLY, b2=STRICT_FP, b3=PARTIALS_VALID, b4=GPU_TIMED_OUT, b5=GPU_SLAB_SOA32, 6..31=0` |
| `40` | `8` | `in_pin_bytes` | `u64` | Valid bytes in `in_pin[slot]` (`<= 128 MiB`; oversized tiled) |
| `48` | `8` | `out_pin_bytes` | `u64` | Valid bytes in `out_pin[slot]` (`<= 128 MiB`; base `align >= 4096 B`) |
| `56` | `8` | `ev_h2d_handle` | `u64` | `cudaEvent_t` (`cudaEventDisableTiming`; `h2d -> compute`; zeroed on reset) |
| `64` | `8` | `ev_gpu_done_handle` | `u64` | `cudaEvent_t` (`cudaEventDisableTiming`; `d2h -> Stage N-2`; zeroed on reset) |
| `72` | `8` | `ev_d2h_start_handle` | `u64` | `cudaEvent_t` (`cudaEventDisableTiming`; `compute -> d2h`; zeroed on reset) |
| `80` | `4` | `gpu_ns_last` | `u32` | Sample from `ev_probe_start`/`ev_probe_end` (every 8th epoch; `0` if off/faulted) |
| `84` | `4` | `cpu_ns_last` | `u32` | Host `Stage N-2` wall-time sample (ns, capped `u32`) |
| `88` | `4` | `pending_workers` | `u32` | `atomic_ref`: active CCD workers; MUST be `0` before `REDUCE` or `POISONED` fallback |
| `92` | `4` | `gpu_fault_latched` | `u32` | `atomic_ref`: `0\|1`; latched context-wide across all 3 slots on sticky CUDA error |
| `96` | `4` | `draining` | `u32` | `atomic_ref`: `0\|1`; set across all slots during unload / `dlclose` |
| `100` | `28` | `reserved` | `[u8; 28]` | MUST be zero; pads struct to exact `128 B` cache-pair boundary |

---

## 3. Policy, Split Calibration, `@gate` & `@route` Integration

### 3.1 `policy_ext` Schema Reconciliation (`SPEC-001` §8, `SPEC-002` §2.1–2.2, `T29`)
`Policy` enforces `additionalProperties: false` with zero extension slots. Hybrid keys live strictly inside the **top-level `.ain` node `policy_ext` map** (sibling of `policy`, `0xA4`-hashed, preserve-and-ignore on older loaders) matching closed `NsKey` `\A[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*\Z` (`3..64` UTF-8 B; colons rejected; `aion.*` and 50 `RESERVED_CONTRACT_KEYS` segments banned; `157 B` canonical JSON, `<= 1024 B` slot / `<= 2048 B` aggregate across 4 slots):

| Conceptual Key | Top-Level `policy_ext` Key | Type & Domain | Default | Meaning |
| :--- | :--- | :--- | :---: | :--- |
| `:gpu-ratio` | `"hybrid.gpu_ratio_pm"` | `jint` (`0..=1000`) | `1000 - cpu` or probed | Initial GPU permille (`0`=CPU-only, `1000`=GPU-only) |
| `:cpu-simd-ratio` | `"hybrid.cpu_simd_ratio_pm"` | `jint` (`0..=1000`) | `1000 - gpu` or probed | `gpu_ratio_pm + cpu_simd_ratio_pm == 1000` |
| Hysteresis low wm | `"hybrid.sat_low_pm"` | `jint` (`100..=900`) | `625` | `low_wm = max(1, (gpu_sat_limit * sat_low_pm) / 1000)` |
| Dwell cooldown | `"hybrid.sat_dwell_epochs"` | `jint` (`0..=64`) | `4` | Minimum epochs before saturation state flips again |
| Chunk granularity | `"hybrid.chunk_kb"` | `jint` (`4..=4096`, pow2) | `64` | Logical chunk bytes (`>= 4 KiB` DMA page alignment) |
| Auto-tune mode | `"hybrid.ratio_mode"` | `"static" \| "ema"` | `"ema"` | `"static"` locks ratio; `"ema"` adapts between epochs |

*Default Symmetry:* If only `gpu_ratio_pm` is set, `cpu_simd_ratio_pm = 1000 - gpu_ratio_pm`; if only `cpu_simd_ratio_pm` is set, `gpu_ratio_pm = 1000 - cpu_simd_ratio_pm`; if neither is set, probe via §3.2. `T29`'s `split_cpu_pct = 25` maps identically to `gpu_ratio_pm: 750, cpu_simd_ratio_pm: 250`.
*Validation Rule:* Reject `Policy.policy_ext`, invalid `NsKey`, sum `!= 1000`, non-pow2 `chunk_kb`, **`in_chunk_bytes == 0 || in_chunk_bytes % 4096 != 0`**, **`out_chunk_bytes == 0 || out_chunk_bytes % 4096 != 0`**, `max_cb > 128 MiB`, or `hybrid_split && cuda_mem_cap_mb == 0`. Contract 9 canonical JSON (`<= 250 B`; example **`225 B`**):
```json
{"error_code":"HYB_BAD_POLICY","minimal_counterexample_inputs":{"hybrid.cpu_simd_ratio_pm":300,"hybrid.gpu_ratio_pm":800},"node_id":"dsp.batch_norm","suggested_ast_repair_op":"set_policy_ext_sum_1000","violated_clause_idx":0}
```

### 3.2 Closed-Form Initial Split & Bounded EMA Adaptation
```text
c_gpu_eff = c_gpu_elem + b_tx(residency)
r_gpu*    = clamp((N * c_cpu_elem + L_cpu_wake - L_gpu_launch - L_tx) / (N * (c_cpu_elem + c_gpu_eff)), 0, 1)
gpu_init  = uint32_t((uint64_t(total_chunks) * uint64_t(r_gpu_pm)) / 1000ULL)  // u64 prevents overflow (>4.29M chunks)
```
- **Collapses:** If `total_chunks == 0`, skip CUDA/CCD. If `total_chunks < min_gpu_chunks` (default `16`), `gpu_queue_saturated()`, or `gpu_fault_latched == 1`, force `r_gpu_pm = 0` (`x86-avx512`). If `DeviceVRAM` and `c_gpu_eff << c_cpu_elem`, set `r_gpu_pm = 1000`.
- **Probe Events:** Fast-path events use `cudaEventDisableTiming`; `T_gpu_slot` is sampled **only** every 8th epoch via context-level `ev_probe_start`/`ev_probe_end` (`cudaEventDefault`) under the `cuda_ops_in_flight` guard (§5); skipped when `gpu_fault_latched == 1`.
- **EMA Guards (`ratio_mode == "ema"`):** If `gpu_fault_latched == 1`, force `r_new = 0`. Skip update (retain `r_old`) if **`gpu_chunks == 0 || cpu_chunks == 0`** (single-engine epoch guard), `T_gpu_slot == 0 || T_cpu_slot == 0`, or `rate_gpu + rate_cpu <= 0`. Else `s_gpu = rate_gpu / (rate_gpu + rate_cpu)`, `r_new = clamp(0.75 * r_old + 0.25 * s_gpu, 0.05, 0.95)`, capped `±100 pm/epoch`, applied at `Stage N` start. Under `HAS_RECORD_TAPE`, live clock feedback is disabled and logged `split_gpu_permille` replays verbatim (Contract 5).

### 3.3 Boot `@gate`/`const_slot`, W^X/HVCI & `@route` Syntax (`Contracts 7, 8`)
**Zero mid-loop ISA/vendor branches** are permitted inside `FnNode` loops. All boot-calibrated hybrid thresholds bind to immutable `const_slot` scalars (`u32|u64|i32|i64`, explicit `[min, max]` hashed in `0xA1`, banned from `scalar_oracle`/`@requires`/`@ensures`/`Array` lengths, never bypassing `cuda_mem_cap_mb <= 1536`). `ESBMC` quantifies every `const_slot` **symbolically over `[min, max]`**. Patched Copy-and-Patch stencils lock `PROT_READ|PROT_EXEC` (`PAGE_EXECUTE_READ`) + `__builtin___clear_cache` / `FlushInstructionCache`; under HVCI/W^X denial, lower transparently to `PROT_READ`/`PAGE_READONLY` `ConstantTable` + `fat-static` slices:

```aion
@epoch(1)
@gate(min_gpu_chunks,gpu_crossover_n,gpu_sat_limit)
const_slot hw.min_gpu_chunks:u32=probe(min_gpu_chunks,u32(16),u32(1)..u32(256));
const_slot hw.gpu_n:u32=probe(gpu_crossover_n,u32(65536),u32(1024)..u32(1048576));
const_slot hw.gpu_sat:u32=probe(gpu_sat_limit,u32(8),u32(1)..u32(64));

@route(
  ColdDisk=>io.unpack_and_fma(fallback=x86-avx512),
  HostAoSoA=>dsp.avx512(fallback=x86-avx512),
  UnifiedShared=>dsp.npu(on=npu_queue_saturated,fallback=x86-avx512),
  DeviceVRAM=>dsp.sm120(on=gpu_queue_saturated,fallback=x86-avx512),
)
@oracle{alu::fma<f32>(x,gain,bias)}
@variant(x86-avx512,AoSoA-16,0,16){simd::vfma<f32,16>(x,gain,bias)}
@variant(cuda-sm120,SoA-32,0,32){simd::vfma<f32,32>(x,gain,bias)}
@variant(iree-npu,SoA-64,0,64){simd::vfma<f32,64>(x,gain,bias)}
```
Uses `SPEC-001` §9's closed hyphenated targets (`x86-avx512`, `cuda-sm120`, `slang-spirv`, `iree-npu`). `effects(route_target) subset_eq effects(caller)`. `slang-spirv` is deferred to `T09`/`INFRA-001` §6.3 (static `spirv-val --target-env spv1.5`; no WSL2 Vulkan execution claim).

---

## 4. Atomic Work-Stealing Chunk Boundaries & `TSan` Race Freedom

### 4.1 Why Two Separate Atomics Are Unsound
Separate `atomic<u32> gpu_lo` and `atomic<u32> cpu_hi` suffer a **crossing race**: when `10` chunks remain, GPU `fetch_add(16)` and CPU `fetch_sub(4)` double-process overlapping ranges, violating `SliceMut` disjointness (C++23 / shadow `rustc` UB).

### 4.2 Packed `u64` Dual-Cursor Directly in `AionRingSlotHdr::packed_cursor`
Both cursors pack in `hdr.packed_cursor` (`lo` `[0..31]`, `hi` `[32..63]`, `0 <= lo <= hi <= total_chunks <= 2^31`) accessed via `std::atomic_ref<uint64_t>` (matching Rust `AtomicU64`; zero separate stack cursor):

```cpp
static constexpr uint64_t pack_cursor(uint32_t lo, uint32_t hi) noexcept { return (uint64_t(hi) << 32) | lo; }
// reset(total): exclusive to Stage N while slot_state == STAGING (before epoch_seq publish).
static bool cursor_claim_low(AionRingSlotHdr& h, uint32_t want, uint32_t& s, uint32_t& e) noexcept { // GPU feeder ONLY
    std::atomic_ref<uint64_t> ref(h.packed_cursor);
    uint64_t cur = ref.load(std::memory_order_acquire);
    for (;;) {
        uint32_t lo = uint32_t(cur), hi = uint32_t(cur >> 32);
        if (want == 0 || lo >= hi) return false;
        uint32_t take = (want < (hi - lo)) ? want : (hi - lo);
        if (ref.compare_exchange_weak(cur, pack_cursor(lo + take, hi),
                std::memory_order_acq_rel, std::memory_order_acquire)) { s = lo; e = lo + take; return true; }
    }
}
static bool cursor_claim_high(AionRingSlotHdr& h, uint32_t want, uint32_t& s, uint32_t& e) noexcept { // CCD workers
    std::atomic_ref<uint64_t> ref(h.packed_cursor);
    uint64_t cur = ref.load(std::memory_order_acquire);
    for (;;) {
        uint32_t lo = uint32_t(cur), hi = uint32_t(cur >> 32);
        if (want == 0 || lo >= hi) return false;
        uint32_t take = (want < (hi - lo)) ? want : (hi - lo);
        if (ref.compare_exchange_weak(cur, pack_cursor(lo, hi - take),
                std::memory_order_acq_rel, std::memory_order_acquire)) { s = hi - take; e = hi; return true; }
    }
}
```

- **Disjoint Proof & Single GPU Slab:** Every `true` return satisfies `want >= 1`, `lo < hi`, `take >= 1`, strictly shrinking `hi - lo` — pairwise disjoint, gap-free, ABA-free. GPU calls `claim_low(gpu_init_chunks)` **once** before enqueueing H2D/kernel/D2H (no secondary GPU stealing in v0.4). Both `in_pin`/`out_pin` bases (`>= 4096 B`) and chunk strides (`% 4096 == 0`) eliminate false sharing across `64 B` cache lines, `128 B` GPU L2 sectors, and `4 KiB` DMA pages.
- **SIMT Uniformity & Tier-2 Soundness (`SPEC-001` / `RFC-013`):** Chunk kernels on `cuda-sm120` MUST remain single-exit / uniform (no divergent `return`/`break` inside `ForLanes`). Tier-2 nodes emit **zero** unproved `[[assume]]` hints for `packed_cursor` bounds.
- **Shadow `rustc` Borrow Mirror (`Contract 4`):** `HybridSplitter<I, T, P>` exposes `in_pin` strictly as immutable **`&'ep [I]`** and yields disjoint `ClaimGuard<'ep, T, P>` carrying `&'ep mut [T]` (`out_pin[s..e)`) and `&'ep mut [P]` (`partial[s..e)` for `:reassociative`). **`pending_workers.fetch_sub(1, acq_rel)` executes strictly AFTER `ClaimGuard` drops** (incl. early exit/unwind), so `REDUCE` never sees `pending_workers == 0` while a mutable slice guard is live.
- **Happens-Before Chain (`TSan`-Verified):** `Stage N` writes `in_pin` -> `cursor_reset(total)` -> `pending_workers.store(N)` -> `cursor_claim_low(gpu_init_chunks)` -> CUDA H2D/kernel/D2H enqueue + `cudaEventRecord(ev_gpu_done)` -> **`epoch_seq.store(k, release)`** -> worker `epoch_seq.load(acquire)` -> worker `cursor_claim_high` -> writes disjoint `out_pin[s..e)` (+ `partial[s..e)`) -> **drops `ClaimGuard`** -> `pending_workers.fetch_sub(1, acq_rel)` -> epilogue observes `pending_workers == 0` (`acquire`) **AND** `cudaEventQuery(ev_gpu_done) == cudaSuccess` -> reads complete `out_pin` (and `partial[0..C)` if `:reassociative`). Verified via `/tmp/verify_hybrid.cpp` (`clang++ -std=c++23 -O2 -fsanitize=thread -Wall -Wextra -Werror`, persistent 4-worker CCD pool + GPU feeder, `64` epochs x `4097` odd-tail chunks): `owner_hits[c] == 1`, zero TSan reports.

---

## 5. `cudaEvent`, `cudaDeviceReset()` Barrier & Cross-DLL Hygiene

```mermaid
stateDiagram-v2
    [*] --> FREE
    FREE --> STAGING: Stage N acquires slot (epoch k)
    STAGING --> FREE: total_chunks == 0
    STAGING --> GPU_QUEUED: r_gpu>0; claim_low + H2D/K/D2H + ev_gpu_done + epoch_seq(rel)
    STAGING --> HYBRID_ACTIVE: r_gpu == 0 (CPU-only bypass)
    GPU_QUEUED --> HYBRID_ACTIVE: Wake CCD pool [hi, total)
    HYBRID_ACTIVE --> REDUCE: pending_workers==0 AND ev_gpu_done==cudaSuccess
    REDUCE --> FREE: epilogue fold done; host_epoch(rel); release slot
    GPU_QUEUED --> POISONED: Sticky CUDA error / watchdog timeout
    HYBRID_ACTIVE --> POISONED: Sticky CUDA error / watchdog timeout
    POISONED --> FREE: pending_workers==0 + quiescent barrier + cudaDeviceReset() + CPU fallback
```

- **Zero Host Blocking & Quiescent CUDA Barrier:** Hot path never calls `cudaDeviceSynchronize()`; polls `cudaEventQuery(ev_gpu_done)` non-blockingly on `cudaStreamNonBlocking` streams (`cudaStreamWaitEvent` cross-stream). Every CUDA API call (`Stage N` enqueue, `ev_probe_*` `cudaEventElapsedTime`, §6.2 `cudaMemGetInfo`, event queries) acquires a context-wide **`cuda_ops_in_flight`** (`AtomicU32`) counter; new entries check `gpu_fault_latched == 0 && !resetting`.
- **Sticky Faults & `cudaDeviceReset()` Recovery (Primary-Context Wide):** Sticky errors (`cudaErrorIllegalAddress`, `cudaErrorLaunchTimeout`) poison the entire primary CUDA context (affecting **all capsules sharing it**). Recovery executes: (1) set `gpu_fault_latched = 1` across **all 3 slots** & context `resetting = 1`, emit Contract 9 JSON (`227 B`):
  `{"error_code":"HYB_CUDA_FAULT","minimal_counterexample_inputs":{"cuda_err":"cudaErrorIllegalAddress","epoch":42,"slot":1},"node_id":"dsp.batch_norm","suggested_ast_repair_op":"device_reset_cpu_fallback","violated_clause_idx":2}`
  (2) transition all in-flight GPU slots to `POISONED`, drain `pending_workers == 0` AND **`cuda_ops_in_flight == 0`** (preventing races with `Stage N`, `ev_probe_*`, or `cudaMemGetInfo`); (3) call **`cudaDeviceReset()`**, **zero all invalidated handles** (`h2d_stream`, `compute_stream`, `d2h_stream`, `ev_h2d_handle`, `ev_gpu_done_handle`, `ev_d2h_start_handle`, `ev_probe_start`, `ev_probe_end`; recreate only on explicit re-init), and reset `aion_cuda_alloc`'s **`live_vram_bytes = 0`**; (4) re-run each affected slot from its intact OS-pinned `in_pin[slot]` (reading `flags.GPU_SLAB_SOA32` to select `SoA-32` vs `AoSoA-16` unpack) on `x86-avx512`, scrub buffers if sensitive, release to `FREE`.
- **Watchdog & `dlclose` Drain (`Contracts 10, 11`):** Exceeding `latency_budget_us * 4` sets `GPU_TIMED_OUT` -> `POISONED`; slot stays quarantined until `cudaEventQuery != cudaErrorNotReady` or `cudaDeviceReset()` completes. Unload sets `draining = 1`, drains `active_epochs == 0`, `pending_workers == 0`, `cuda_ops_in_flight == 0`, and non-`NotReady` events (calling `cudaDeviceReset()` if sticky error, never blocking on `cudaSuccess`).
- **Cross-DLL / Driver Hygiene (`Contract 11`):** `MXCSR` **`FTZ`/`DAZ` MUST stay disabled** (saved/restored) across CUDA-driver / `ExternCppNode` transitions so Zen 4 subnormals never silently flush. **`VZEROUPPER`** emits **strictly** at third-party/driver boundaries (**zero** inside AION-to-AION capsules). Wrap third-party/driver transitions in `noexcept`/`catch(...) -> AionStatus` trampolines (`RTLD_LOCAL | RTLD_NOW` / `LOAD_LIBRARY_SEARCH_*`). Run `AionDropFn(ctx, ptr, size, align)` and OS `free`/`munmap` strictly inside the allocating DLL/CRT heap.

---

## 6. RTX 5090 `AION_CUDA_TEST_MEM_CAP_MB=1536` Coexistence Cap (`muse-glimmer-vision`)

On the shared RTX 5090 (`32,607 MiB`, `sm_120`, WSL2), AION enforces **`1536 MiB` (`1,610,612,736 B`)** max VRAM (`~31,071 MiB` untouched):
- **VRAM Breakdown (`1536 MiB`):** `256 MiB` reserve (context/cubins) + `3×128 MiB` `dev_in[0..2]` (`384 MiB`) + `3×128 MiB` `dev_out[0..2]` (`384 MiB`) + `256 MiB` shared scratch + `256 MiB` burst headroom.
- **Host Pinned Breakdown (`784 MiB`):** `3×128 MiB` `in_pin[0..2]` (`384 MiB`) + `3×128 MiB` `out_pin[0..2]` (`384 MiB`) + `16 MiB` headers/partials (`RLIMIT_MEMLOCK`).
- **3-Layer Enforcement:** (1) Refuse CUDA unless `AION_CUDA_TEST_MEM_CAP_MB in 1..=1536` (else CPU fallback or exit `32`). (2) Route `cudaMalloc`, `cudaMallocManaged`, `cudaMallocAsync`, `cudaMallocPitch`, `cudaMalloc3D`, and `cuMemCreate` through `aion_cuda_alloc()`, returning `ERR_OOM` (`5` / exit `32`) before touching driver; zero `live_vram_bytes` on `cudaDeviceReset()`. (3) Once per epoch under `cuda_ops_in_flight` (skipped if `gpu_fault_latched == 1`), if `cudaMemGetInfo` reports `free < 1024 MiB`, force `r_gpu_pm = 0` without freeing resident buffers.

---

## 7. Saturation Hysteresis & `T29` 16-Slot Dispatch Table

A Schmitt-trigger dual-threshold FSM + dwell cooldown packed into one `alignas(128)` `AtomicU64` (`sat_word`: `sat_bits: u8, dwell_rem: u8, in_flight: u16, flags: u32`) replaces oscillation-prone single-threshold checks (`high_wm = gpu_sat_limit = 8`, `low_wm = max(1, (8*625)/1000) = 5`, `dwell_epochs = 4`).
- **States:** `NORMAL` -> `SATURATED` when `in_flight >= high_wm` or `ema_gpu_us > budget_us` (sets `dwell_rem = 4`, forces `r_gpu_pm = 0`); `DWELL_HOLD` ignores crossings while `dwell_rem > 0`; `RECOVER` when `dwell_rem == 0`, `in_flight <= low_wm`, and `ema_gpu_us <= 0.8 * budget_us` (ramps `<= +100 pm/epoch`).
- **Verified Suppression (`/tmp/verify_hybrid.cpp`):** On `[7,8,7,8,7,8,7,8,6,5,6,5,6,8,5,5,4,8,8]`, single-threshold flips **`11`** (from `NORMAL`) / **`12`** (from `SATURATED`) vs Schmitt+dwell **`3`** / **`2`**.
- **Branchless Dispatch Index (`T29` §4.2 reconciling `T09` §5.2):** `slot_idx = (residency_tag << 2) | (sat_word.load(acquire) & 3)` — **`(residency_tag: 2b, sat_bits: 2b)`** (`16` slots; `bit0 = gpu_queue_saturated`, `bit1 = npu_queue_saturated` for `iree-npu`). Reduces to `T09` §5.2's 8-slot `(residency_tag: 2b, gpu_sat: 1b)` table when `npu_sat == 0`.

---

## 8. Deterministic Equivalence vs `:scalar-oracle` (`Contracts 3, 5, 6`)

1. **Law 1 — Pointwise / Map (`:fp :strict`, `:max-ulp 0`):** `x86-avx512` and `cuda-sm120` (compiled with `INFRA-001` §6.2: `nvcc -ccbin /usr/bin/g++-13 -arch=sm_120 -std=c++20 -O3 --fmad=false --ftz=false --prec-div=true --prec-sqrt=true`, matching `"-ftz-off"`) MUST match `:scalar-oracle` bit-for-bit across normals, subnormals, `±0.0`, `±Inf`, and canonicalized quiet `NaN`s (`SPEC-001` §7).
2. **Law 2 — Reductions & Non-Associativity Guard:**
   - **`:fp :strict` (NO Chunk Pre-Reduction):** Pre-reducing chunks into `partial[c]` creates a 2-level tree that violates IEEE-754 non-associativity and `0 ULP` parity even with `acc = partial[0]`. Under `:fp :strict`, chunk-level pre-reduction is **FORBIDDEN**: GPU/CPU chunks write mapped elements to `out_pin[0..n-1]` (or bypass GPU reduction), and `Stage N-2` runs a strict left-to-right scalar fold directly over `a[0..n-1]`, initialized at **`acc = a[0]`** (preserving `-0.0f` across **all** IEEE-754 rounding modes, matching `SPEC-ARM64-SVE2` §3.3). Empty `n == 0` identities: **`reduce_add -> +0.0f`**, **`reduce_mul -> 1.0f`**, **`min -> +Inf`**, **`max -> -Inf`**.
   - **Tier-1 `:smt-proved` `:fp :reassociative`:** Chunks write logical-ID-indexed `partial[c]`; `Stage N-2` folds `partial[0..C-1]` strictly ascending `c = 0..C-1`, within `VariantEntry.max_ulp <= Policy.fp_reassoc_max_ulp`.
3. **Law 3 — Replay & `>=100k` Fuzz:** `--record-tape` logs `(epoch_seq, residency_tag, sat_bits, split_gpu_permille, chunk_elems, total_chunks)` (`--replay-partition=fixed`). Fuzz gate runs `>= 100,000` cases over `N ∈ {0,1,7,15,16,17,31,32,33,63,64,65,1023,1024,1025,65536}`, `gpu_ratio_pm ∈ {0,1,500,999,1000}`, forced saturation flips, `±0.0`, subnormals, `±Inf`, and `NaN`s.

---

## 9. Security, DoS Isolation & `SPEC-002` Epoch Evolution

- **Contract 10 DoS & OS Isolation (`SPEC-001` §11, `INFRA-001` §4):** Enforce AST `depth <= 64`, node `tokens <= 2048`, pre-DOM JSONL line `<= 32 KiB`, `ForLanes`/`ForRange` `unroll <= 16`, checked `u64` tiling `tiles <= 65536`, and `ESBMC` under OS `prlimit` (`8 GiB` AS, `300ms`/node wall-clock; timeout demotes to Tier-2 with zero `[[assume]]`).
- **Path Hardening & Zero Secret Leaks:** `ColdDisk` `io_uring`/`mmap` inputs, capsule `.so` loads (`dlclose`), `--record-tape`, and `receipts/*.b3c` enforce **`SafeRelPath` + `O_NOFOLLOW`/`RESOLVE_BENEATH`** (no symlinks/hardlinks). Zero secret payloads may enter `--record-tape`, `<= 250 B` diagnostics, or calibration caches; zero/scrub reused ring slots when handling sensitive batches.
- **`SPEC-002` Epoch Evolution & 4-Slot Envelope:** `lang_epoch = 1` runs with zero-rewrite compatibility; future hardware targets (`12 <= isa_mask bit <= 63`, `semver:minor`) inherit automatically (`0xA1`/`0xA2` invariant, `0xB1`/`0xB2` re-fuzz). All 4 top-level slots enforce `<= 1024 B`/slot & `<= 2048 B` aggregate (`ext`=`adv`, `policy_ext`=`0xA4` forbidden from altering `max_ulp`/`fp_reassoc_max_ulp`, `body_ext`=`0xA3` requiring matching `<ns>.fallback:"ignore_hint"`, `contract_ext`=`0xA1` fail-closed).
- **Lifecycle & Cross-Epoch Linking:** `@deprecated`/`@migrate`/`AutoUpgrade` follow `>= 2` minor releases **AND** `>= 1` full `:lang-epoch` grace, `R_promote` + chained `0xB3` receipt, `semver:major` + human `/approve` (`kuncarous`) for `lang_epoch = 2` `Policy` promotion, and permanent tombstone non-reuse. `.aim` / `aion_capsule_handshake_v1` verify `prev_contract_hash` and `upgrade_chain_hash` (`0xB3` chain checked against `0xB5` `ruleset_hash`), failing closed with `ERR_EPOCH_MISMATCH (7)` / `EPOCH_SKEW_REJECTED`.

---

## 10. Conformance Matrix, Open Questions & Child Cards

| ID | Test Focus | Tool / Lane | Pass Criterion |
| :--- | :--- | :--- | :--- |
| `HYB-01` | Cursor race freedom, persistent pool, `want==0`, `u64` math | `clang++ -std=c++23 -fsanitize=thread` (`/tmp/verify_hybrid.cpp`) | `owner_hits[c]==1`; plain ABI `offsetof` asserts; 0 TSan warnings |
| `HYB-02` | CUDA `sm_120` race, uniformity & strict FP flags | `nvcc -ccbin /usr/bin/g++-13 -arch=sm_120 -std=c++20 -O3 --fmad=false --ftz=false --prec-div=true --prec-sqrt=true` + `compute-sanitizer` | 0 racecheck/memcheck/initcheck errors; no divergent exits |
| `HYB-03` | `1536 MiB` VRAM cap + `muse-glimmer-vision` guard | `INFRA-001` `cuda-sm120` (`aion_cuda_alloc`) | `>1536 MiB` exits `32`; `free<1 GiB` drops to CPU; fault skips probe |
| `HYB-04` | Schmitt+dwell hysteresis & 2b/2b dispatch index | `/tmp/verify_hybrid.cpp` FSM harness | `11`/`12` single-threshold -> `3`/`2` Schmitt+dwell flips |
| `HYB-05` | Quiescent `cudaDeviceReset()`, OS-pin survival & `dlclose` | `ASan` + `TSan` + fault-injection | `cuda_ops_in_flight==0`; handles zeroed; `live_vram_bytes==0`; no leak |
| `HYB-06` | Bit-exact `:scalar-oracle` (`:strict` no pre-reduction) | `>=100k` fuzz (`0..1000` pm) + `n==0` ops | `0` ULP `:strict` (preserves `-0.0f`); `<=max_ulp` Tier-1 |
| `HYB-07` | `RLIMIT_MEMLOCK`, `SafeRelPath` & zero secret leak | Restricted `ulimit -l` + symlink harness | Graceful CPU fallback; rejects symlinks/hardlinks; scrubbed slots |
| `HYB-08` | `policy_ext`, strides, `const_slot` & Contract 9 JSON | `/tmp/verify_hybrid_spec.py` + `aionc` + `ESBMC` (`prlimit`) | Rejects `Policy.policy_ext`, `:`, sum `!=1000`, `in/out-stride %4096!=0`, `max_cb>128MiB` |
| `HYB-09` | Zen 4 `x86-avx512` worker & transcoder pipeline gate | `llvm-mca -mcpu=znver4 -iterations=100` (`INFRA-001` §5.2) | Deterministic port/throughput gate; `spirv-val` deferred to `T09`/`INFRA-001` §6.3 |
| `HYB-10` | `MXCSR` `FTZ`/`DAZ`, `VZEROUPPER` & cross-CRT hygiene | Objdump + subnormal driver-transition test | `FTZ`/`DAZ` stay `0`; `VZEROUPPER` at driver boundary only (`0` intra-AION) |

- **Open for `RFC-007` (`T16`):** Should all 6 keys (`hybrid.gpu_ratio_pm`, `hybrid.cpu_simd_ratio_pm`, `hybrid.sat_low_pm`, `hybrid.sat_dwell_epochs`, `hybrid.chunk_kb`, `hybrid.ratio_mode`) promote from top-level `policy_ext` into closed `Policy` in `lang_epoch = 2` (unifying `T29`'s `split_cpu_pct`)? Promotion is **`semver:major`** requiring `R_promote` + human `/approve` (`kuncarous`).
- **Open for `RFC-009` (`T20`):** Exact fiber yield hook when `cudaEventQuery` returns `cudaErrorNotReady` across pinned Zen 4 CCD pools.
- **Child Card — `SPEC-RING-DMA-ABI` (`docs/specs/SPEC-RING-DMA-ABI.md`, `pipeline:spec`, `semver:minor`):** Exact `#[repr(C, align(128))]` plain-ABI wire layout, `posix_memalign`/`mmap` + `cudaHostRegister` lifecycle, `io_uring` transcoder handoff, and `AionAbiV1` error codes.
- **Child Card — `SPEC-HYBRID-REPLAY-TAPE` (`docs/specs/SPEC-HYBRID-REPLAY-TAPE.md`, `pipeline:spec`, `semver:minor`):** Binary replay-tape schema for `(epoch_seq, residency_tag, sat_bits, split_gpu_permille, chunk_ranges)` + CI fuzz runner (`TSan` + `compute-sanitizer`).
