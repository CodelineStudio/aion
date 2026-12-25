# SPEC-RING-DMA-ABI: `:ring-dma` Binary ABI, OS-Pinned Lifecycle, Sync Fences & Transcoder Handoff

**Status:** Phase-A Specification (`Task #33`, `pipeline:spec`, `semver:minor`, `milestone:v0.1`)
**Target Crates:** `crates/aion-runtime`, `crates/aion-codegen-accel`, `crates/aion-codegen-cpu`, `crates/aion-ir`, `crates/aion-verify`
**Contracts:** Primary ABI spec for **Contract 4** (`:ring-dma`), **Contract 8** (transcoders & `AION_CUDA_TEST_MEM_CAP_MB=1536`), and **Contract 11** (`AionAbiV1` cross-DLL/cross-CRT isolation); enforces Contracts 1, 2, 3, 5, 6, 9, 10.
**Upstream / Siblings:** `RFC-002` (`docs/rfcs/RFC-002_memory_model_and_shadow_borrow.md`), `RFC-011` (`docs/rfcs/RFC-011_c1t_cc_codec_and_safety_syntax.md`), `SPEC-GPU-HYBRID` (`docs/brainstorms/04_gpu_hybrid_work_split.md`), `SPEC-001` §4/§8/§10, `SPEC-002` §6, `INFRA-001` §4/§6, `RFC-014`.

---

## 1. Scope, Invariants & Cross-Doc Reconciliation

`SPEC-RING-DMA-ABI` defines the exact, language-neutral `#[repr(C)]` binary wire ABI for AION's page-locked, fenced N-stage `:ring-dma` transport shared across `aion-runtime`, CPU `AVX-512` CCD workers, CUDA `sm_120`, Vulkan `SPIR-V` (`slang-spirv`), `io_uring`/IOCP disk transcoders, and `ExternCppNode` cross-DLL boundaries.

1. **Plain-ABI Only (Contract 11):** Zero C++ STL types (`std::atomic<*>`), zero Rust `repr(Rust)` layouts, zero RTTI, and zero C++/SEH exceptions may cross any `.dll`/`.so`/`.dylib` boundary. Every atomic field is a plain fixed-width integer accessed via C++20/23 `std::atomic_ref`, C11 `_Atomic`, or Rust `AtomicU32`/`AtomicU64`.
2. **Little-Endian, Explicit Padding, Cache-Pair Aligned:** Control structs use `#[repr(C, align(128))]` (`AionRingDesc`, `AionRingSlotHdr`), `align(64)` (`AionDmaExtent`, `AionCudaCtxGuard`), and `align(32)` (`AionDmaFenceV1`). Every `reserved` byte MUST equal `0`; zero implicit padding.
3. **Hard Geometry & Memory Caps (Contracts 8, 10):** Ring depth `N ∈ {2, 3, 4}` only. Payload alignment `>= 4096 B`; chunk sizes `> 0`, `% 4096 == 0`, `<= 128 MiB`. WSL2 RTX 5090 tests enforce `AION_CUDA_TEST_MEM_CAP_MB=1536` (`1,610,612,736 B`) and `AION_RING_PINNED_CAP_MB=784`.
4. **Reset-Safe OS Pinning:** Reconciles `RFC-002` §3.2 (`cudaHostAlloc`) with `SPEC-GPU-HYBRID` §2.1: **`cudaHostAlloc` and `cudaHostAllocWriteCombined` are BANNED** for `:ring-dma` payload rings (see §4.1).
5. **Fixed `AionStatus` & Contract 9 Diagnostics:** All C ABI entry points return strictly `SPEC-001` §10's 8 `AionStatus` codes (`0..7`). Structured errors emit canonical sorted-key JSON `<= 250` UTF-8 B.
6. **Non-Goals:** Dual-cursor work-stealing & Schmitt hysteresis (`SPEC-GPU-HYBRID`), 8 B flight-recorder ring format (`SPEC-FLIGHT-RECORDER` `#35`), CCD work-stealing deque scheduler (`RFC-009`), and binary stencil relocations (`SPEC-STENCIL-FMT`).

---

## 2. Plain-ABI Wire Layouts (`#[repr(C)]`, Zero Implicit Padding)

A ring control slab occupies `128 * (1 + N)` contiguous `128 B`-aligned bytes: one `AionRingDesc` at offset `0`, followed immediately by `N` `AionRingSlotHdr` entries at offsets `128 * (1 + slot_idx)` (`384 B` for `N=2`, `512 B` for `N=3`, `640 B` for `N=4`). Every build asserts `sizeof`, `alignof`, `offsetof` of every field, and `std::atomic_ref<uint32_t|uint64_t>::is_always_lock_free`.

### 2.1 Ring Control Descriptor — `AionRingDesc` (`128 B`, `#[repr(C, align(128))]` / `alignas(128)`)

| Offset | Size | Field | Wire Type | Atomic / Invariant |
| :---: | :---: | :--- | :--- | :--- |
| `0` | `8` | `magic` | `[u8; 8]` | Exact bytes `b"AIONRG1\0"` |
| `8` | `4` | `abi_version` | `u32` | `0x0001_0000` (`AionAbiV1`, `SPEC-001` §10) |
| `12` | `4` | `lang_epoch` | `u32` | `>= 1` (`1` under `RFC-011` Option A) |
| `16` | `4` | `ring_depth` | `u32` | `2`, `3`, or `4` only (`N=3` uses `seq % 3`; `2,4` use `seq & (N-1)`) |
| `20` | `4` | `slot_stride_bytes` | `u32` | Exact `128` (control header stride in bytes) |
| `24` | `4` | `sync_kind` | `u32` | `0=HOST_ATOMIC, 1=CUDA_EVENT, 2=VK_TIMELINE, 3=IO_URING_CQE` |
| `28` | `4` | `alloc_kind` | `u32` | `0=OS_MEMALIGN, 1=OS_MMAP, 2=OS_MMAP_HUGETLB, 3=WIN_VIRTUAL_ALLOC` |
| `32` | `4` | `ring_flags` | `u32` | `b0=PINNED_REG, b1=CUDA_CAP, b2=CANARY_GUARD, b3=POISON, b4=FP_STRICT, b5=RECORD_TAPE, b6=HAS_IO_URING, b7=HAS_IOCP, 8..31=0` |
| `36` | `4` | `dma_align_bytes` | `u32` | `>= 4096` (`2097152` only if `b2=0 && b3=0 && HAS_HUGEPAGES`) |
| `40` | `8` | `producer_seq` | `u64` | `atomic_ref`: next publish seq (`>= 1`; `UINT64_MAX` rejected); `release` |
| `48` | `8` | `consumer_seq` | `u64` | `atomic_ref`: next retire seq (`<= producer_seq`); `acquire` |
| `56` | `8` | `wrap_gen` | `u64` | `atomic_ref`: `producer_seq / ring_depth` (explicit `N=3` wrap/ABA guard) |
| `64` | `8` | `slot_in_cap` | `u64` | Per-slot `in_pin[i]` bytes (`> 0`, `% 4096 == 0`, `<= 128 MiB`) |
| `72` | `8` | `slot_out_cap` | `u64` | Per-slot `out_pin[i]` bytes (`> 0`, `% 4096 == 0`, `<= 128 MiB`) |
| `80` | `8` | `total_pinned_bytes` | `u64` | Checked `N*(slot_in_cap+slot_out_cap)+ctrl <= 784 MiB` (`RLIMIT_MEMLOCK`) |
| `88` | `8` | `vram_cap_bytes` | `u64` | `<= AION_CUDA_TEST_MEM_CAP_MB * 1 MiB` (`1,610,612,736 B` WSL2) |
| `96` | `4` | `active_epochs` | `u32` | `atomic_ref`: caller-trampoline Epoch Quiescent Counter (dec **after** return) |
| `100` | `4` | `ring_cuda_ops_in_flight` | `u32` | `atomic_ref`: **ring-local** in-flight CUDA ops for per-ring `destroy` (NOT context-wide; see `AionCudaCtxGuard`, §2.4 & §5) |
| `104` | `4` | `draining` | `u32` | `atomic_ref`: `0\|1`; blocks new acquires during hot-swap / `dlclose` |
| `108` | `4` | `numa_node` | `u32` | `0..63` or `0xFFFF_FFFF` (unset; requires `hwloc_pin == "numa"`) |
| `112` | `8` | `drop_fn_ptr` | `u64` | `AionDropFn` in allocating DLL/CRT heap (`0` if caller-owned; mirrors `*out_drop`) |
| `120` | `8` | `drop_ctx_ptr` | `u64` | Opaque `void*` context paired with `drop_fn_ptr` (`0` if caller-owned/stateless; mirrors `*out_ctx`) |

### 2.2 Per-Slot Control Header — `AionRingSlotHdr` (`128 B`, `#[repr(C, align(128))]`)

Offsets `0..99` are byte-for-byte identical to `SPEC-GPU-HYBRID` §2.2; offset `100` carves `u32 reset_epoch` from the trailing `28 B` reserved pad (`reserved[24]` remains zero, total size `128 B`):

| Offset | Size | Field | Wire Type | Atomic / Invariant |
| :---: | :---: | :--- | :--- | :--- |
| `0` | `8` | `epoch_seq` | `u64` | `atomic_ref`: monotonic (`0`=unused sentinel); `release` publish strictly **last** |
| `8` | `8` | `packed_cursor` | `u64` | `atomic_ref`: `(hi: u32 << 32) \| (lo: u32)`; `0 <= lo <= hi <= total_chunks` |
| `16` | `4` | `slot_state` | `u32` | `atomic_ref`: `0=FREE, 1=STAGING, 2=GPU_QUEUED, 3=HYBRID_ACTIVE, 4=REDUCE, 5=POISONED` |
| `20` | `4` | `total_chunks` | `u32` | `0..=2_147_483_647` (`<= 2^31`); fixed for active epoch |
| `24` | `4` | `chunk_elems` | `u32` | Multiple of `lcm(16, 32) = 32`; in/out chunk bytes `> 0` and `% 4096 == 0` |
| `28` | `4` | `gpu_init_chunks` | `u32` | Single contiguous GPU slab claimed before H2D enqueue |
| `32` | `4` | `split_gpu_permille` | `u32` | Active GPU ratio (`0..=1000`); recorded for `--record-tape` |
| `36` | `4` | `flags` | `u32` | `b0=SAT_SNAP, b1=CPU_ONLY, b2=STRICT_FP, b3=PARTIALS_VALID, b4=GPU_TIMED_OUT, b5=GPU_SLAB_SOA32, 6..31=0` |
| `40` | `8` | `in_pin_bytes` | `u64` | Valid bytes in `in_pin[slot]` (`<= slot_in_cap <= 128 MiB`) |
| `48` | `8` | `out_pin_bytes` | `u64` | Valid bytes in `out_pin[slot]` (`<= slot_out_cap <= 128 MiB`) |
| `56` | `8` | `ev_h2d_handle` | `u64` | `atomic_ref`: backend handle (§5: `cudaEvent_t`, `VkSemaphore`, or `io_uring` token / `0`; zeroed `release` on reset) |
| `64` | `8` | `ev_gpu_done_handle` | `u64` | `atomic_ref`: primary completion handle (§5: `cudaEvent_t`, `VkSemaphore`, or `user_data=epoch_seq`; zeroed `release` on reset) |
| `72` | `8` | `ev_d2h_start_handle` | `u64` | `atomic_ref`: secondary handle (`compute->d2h` event/semaphore, or `0`; zeroed `release` on reset) |
| `80` | `4` | `gpu_ns_last` | `u32` | Sample from external `ev_probe_start`/`end` (every 8th epoch; `0` if off/fault) |
| `84` | `4` | `cpu_ns_last` | `u32` | Host `Stage N-2` wall-time sample (ns, capped `u32`) |
| `88` | `4` | `pending_workers` | `u32` | `atomic_ref`: active CCD workers; MUST be `0` before `REDUCE` or fallback |
| `92` | `4` | `gpu_fault_latched` | `u32` | `atomic_ref`: `0\|1`; latched across all slots on sticky CUDA/IO fault |
| `96` | `4` | `draining` | `u32` | `atomic_ref`: `0\|1`; mirrored during unload / `dlclose` / `FreeLibrary` |
| `100` | `4` | `reset_epoch` | `u32` | `atomic_ref`: snapshot of `g->reset_epoch` at slot CUDA bind/init (`release`); unchanged on reset |
| `104` | `24` | `reserved` | `[u8; 24]` | MUST be `[0; 24]` |

### 2.3 Cross-DLL Extent & Fence Handles — `AionDmaExtent` (`64 B`) & `AionDmaFenceV1` (`32 B`)

| Struct (Align/Size) | Off | Size | Field | Type | Invariant |
| :--- | :---: | :---: | :--- | :--- | :--- |
| `AionDmaExtent` (`64`/`64`) | `0` | `8` | `host_ptr` | `u64` | `in_pin`/`out_pin` base (`align >= 4096 B`) |
| | `8` | `8` | `dev_ptr` | `u64` | CUDA device buffer or `0` if host-only |
| | `16` | `8` | `cap_bytes` | `u64` | `> 0`, `% 4096 == 0`, `<= 128 MiB` |
| | `24` | `8` | `valid_bytes` | `u64` | `<= cap_bytes` |
| | `32` | `8` | `epoch_seq` | `u64` | Must match owning `AionRingSlotHdr.epoch_seq` |
| | `40` | `8` | `wrap_gen` | `u64` | `epoch_seq / ring_depth` (ABA guard) |
| | `48` | `4` | `slot_idx` | `u32` | `epoch_seq % ring_depth` (`< ring_depth`) |
| | `52` | `4` | `layout_kind` | `u32` | `0=AoS, 1=AoSoA-4, 2=AoSoA-8, 3=AoSoA-16, 4=SoA-32, 5=SoA-64` |
| | `56` | `4` | `extent_flags` | `u32` | `b0=READ_ONLY, b1=GPU_SLAB_SOA32, b2=CANARY_CHECKED, b3=STRICT_FP, 4..31=0` |
| | `60` | `4` | `reserved` | `u32` | MUST be `0` |
| `AionDmaFenceV1` (`32`/`32`) | `0` | `4` | `sync_kind` | `u32` | Matches `AionRingDesc.sync_kind` (`0..3`) |
| | `4` | `4` | `slot_idx` | `u32` | `< ring_depth` |
| | `8` | `8` | `handle` | `u64` | `cudaEvent_t`, `VkSemaphore`, or `0` (`HOST_ATOMIC`/`IO_URING_CQE`) |
| | `16` | `8` | `timeline_val` | `u64` | Monotonic `epoch_seq` (`>= 1`) |
| | `24` | `8` | `wrap_gen` | `u64` | `epoch_seq / ring_depth` (`N=3` wrap guard) |

### 2.4 Process/Context-Singleton CUDA Guard — `AionCudaCtxGuard` (`64 B`, `#[repr(C, align(64))]`)

Because `cudaDeviceReset()` destroys the entire primary CUDA context shared across **all** `:ring-dma` instances and capsules in the process (`SPEC-GPU-HYBRID` §5), `AionRingDesc.ring_cuda_ops_in_flight` (offset `100`) is **strictly ring-local**. Process-wide reset coordination uses a **single exported instance** retrieved via `aion_cuda_ctx_guard_v1()` from `aion-runtime` (never duplicated as a per-DLL `static`), paired with a **host-internal** active-ring registry (`reg_mu` RW-lock + active `AionRingDesc*` set, private to `aion-runtime` — zero STL/lock types in wire ABI, Contract 11) that protects ring/slot liveness against concurrent `aion_ring_destroy_v1`:

| Offset | Size | Field | Wire Type | Atomic / Invariant |
| :---: | :---: | :--- | :--- | :--- |
| `0` | `4` | `magic` | `[u8; 4]` | Exact bytes `b"CDG1"` |
| `4` | `4` | `abi_version` | `u32` | `0x0001_0000` (`AionAbiV1`, `SPEC-001` §10) |
| `8` | `4` | `cuda_ops_in_flight` | `u32` | `atomic_ref`: **context-wide** active CUDA calls across all rings/capsules |
| `12` | `4` | `gpu_fault_latched` | `u32` | `atomic_ref`: `0\|1`; sticky primary-context fault poison flag |
| `16` | `4` | `resetting` | `u32` | `atomic_ref`: `0\|1`; exclusive entry gate during `cudaDeviceReset()` |
| `20` | `4` | `reset_epoch` | `u32` | `atomic_ref`: increments after each `cudaDeviceReset()` (invalidates old handles) |
| `24` | `8` | `live_vram_bytes` | `u64` | `atomic_ref`: tracked `aion_cuda_alloc()` total; zeroed on reset |
| `32` | `32` | `reserved` | `[u8; 32]` | MUST be `[0; 32]` |

---

## 3. Ring Indexing, `N=3` Wrap Counter & Ownership State Machine

### 3.1 Exact Indexing Rule (`N ∈ {2, 3, 4}`, Zero Non-Power-of-2 Bitmask)

Active epochs start at `seq = 1` (`epoch_seq == 0` is reserved as the unused/never-published sentinel inside `AionRingSlotHdr`). Checked publish rejects `seq == UINT64_MAX` with `ERR_OOB` (`3`).

- **`N ∈ {2, 4}`:** `slot_idx = uint32_t(seq & (N - 1))`; `wrap_gen = seq / N`.
- **`N = 3` (non-power-of-2):** **`slot_idx = uint32_t(seq % 3)`**; **`wrap_gen = seq / 3`** — **NEVER** `seq & (N - 1)`.
- **Identity (all `N ∈ {2, 3, 4}`, verified `seq = 1..1000` in `clang++ 23`):** `seq == wrap_gen * N + slot_idx`. Reusing `slot_idx` strictly occurs at `prev_seq + N` with `wrap_gen == prev_wrap_gen + 1`, and ONLY after fence `(prev_seq, prev_wrap_gen)` retires.

### 3.2 Unified 6-State Slot FSM, Memory Ordering & Linear Tokens

| `slot_state` | `SPEC-GPU-HYBRID` | `RFC-002` §3.2 | Shadow `rustc` Token | Ordering & Permitted Transition |
| :---: | :--- | :--- | :--- | :--- |
| `0` | `FREE` | `Free` | `FreeToken<'r>` | `acquire` retire check (`seq - N`) -> `1` (`STAGING`) |
| `1` | `STAGING` | `CpuWrite` | `#[must_use] RingSlot<'r, T>` | Exclusive CPU/transcoder write -> `2` (GPU) or `3` (CPU bypass) |
| `2` | `GPU_QUEUED` | `Submitted` | `#[must_use] DmaFence<'r>` | Enqueue DMA + `epoch_seq.store(seq, release)` -> `3` or `5` |
| `3` | `HYBRID_ACTIVE` | `InFlight` | `#[must_use] DmaFence<'r>` | Disjoint GPU/CCD; non-blocking poll -> `4` or `5` |
| `4` | `REDUCE` | `FencedComplete` | `CompleteToken<'r>` | `pending_workers==0 && fence_done` -> epilogue -> `0` (`release`) |
| `5` | `POISONED` | *(faulted)* | `PoisonToken<'r>` | Sticky error -> drain + reset + CPU fallback -> `0` (`release`) |

- **Memory Ordering:** Every ownership handoff uses `release` store on publication and `acquire` load on acquisition (`seq_cst` unnecessary; verified race-free under `TSan`). Attempting `acquire` while `seq - N` is unretired returns `RING_SLOT_STILL_IN_FLIGHT` immediately (non-blocking backpressure; never overwrites in-flight DMA buffers).
- **True-Linear Enforcement (`RFC-002` §5.1):** `aion-ir` and shadow `rustc` (`-D unsafe_code -D unused_must_use`) ban implicit drop, `let _ = ...`, `drop()`, `forget()`, and early `return`/`?` while any `RingSlot<'r, T>` or `DmaFence<'r>` is live (`LINEAR_USE_AFTER_MOVE` / `RING_SLOT_STILL_IN_FLIGHT`).

---

## 4. OS-Pinned Memory Lifecycle, HugePages & WSL2 Sizing Caps

### 4.1 Reset-Safe Allocation & Pinning (Authoritative Resolution vs `RFC-002`)

| Platform | Backing Allocation (`align >= 4096 B`) | DMA Registration | Teardown Order |
| :--- | :--- | :--- | :--- |
| **Linux / POSIX** | `posix_memalign` / `mmap(MAP_ANONYMOUS\|MAP_PRIVATE)` + `mlock` | `cudaHostRegister(ptr, sz, cudaHostRegisterDefault)` | If `!reset`: `cudaHostUnregister`; always `munlock` + `free`/`munmap` in allocating DLL |
| **Linux HugePages** | `mmap(..., MAP_HUGETLB)` (`2 MiB`) *(gated below)* | Same (`cudaHostRegisterDefault`) | Same; **MUST** fall back to `4 KiB` if `CANARY_GUARD`/`POISON`/`ffi_quarantine` active |
| **Windows** | `VirtualAlloc(..., MEM_COMMIT\|MEM_RESERVE, PAGE_READWRITE)` + `VirtualLock` | `cudaHostRegister` (if CUDA) | `cudaHostUnregister` (if `!reset`), `VirtualUnlock`, `VirtualFree` in allocating DLL |

- **Banned APIs:** **`cudaHostAlloc`** is **prohibited** for `:ring-dma` payloads because `cudaDeviceReset()` destroys the primary CUDA context and invalidates `cudaHostAlloc` pointers before CPU fallback can re-read `in_pin[slot]` (`SPEC-GPU-HYBRID` §2.1). **`cudaHostAllocWriteCombined`** is **prohibited** (uncached CPU reads collapse >10×).
- **HugePage Conflict Law (`RFC-002` §3.1):** `4 KiB` `PROT_NONE` (`PAGE_NOACCESS`) guard pages cannot sit inside `2 MiB` hugepages. Whenever `ring_flags` sets `CANARY_GUARD` (`b2`), `POISON` (`b3`), or `ffi_quarantine` is active, clear `OS_MMAP_HUGETLB`, enforce `dma_align_bytes = 4096`, and bracket slabs with `4 KiB` `PROT_NONE` pages.
- **FP Strict Law 2 (Staging + GPU):** Under `:fp :strict` (`ring_flags.b4 = 1`), staging `fp16`/`bf16` unpack-pack transcodes and GPU kernels preserve IEEE-754 canonical `NaN`, `-0.0`, subnormals (zero `FTZ`/`DAZ`), explicit rounding (`rn`/`rz`), and `--fmad=false`. Chunk pre-reduction inside `:ring-dma` is forbidden — emit `out_pin[0..n-1]` and run one left-to-right host fold.

### 4.2 WSL2 RTX 5090 Coexistence & Pinned Budgets (Contracts 8, 10)

| Budget Pool | Ceiling | Allocation Breakdown (3-Stage Default `N=3`) | Enforcement |
| :--- | :---: | :--- | :--- |
| **VRAM (`AION_CUDA_TEST_MEM_CAP_MB`)** | `1536 MiB` (`1,610,612,736 B`) | `256` reserve + `3×128` `dev_in` + `3×128` `dev_out` + `256` scratch + `256` burst | `aion_cuda_alloc()` wrapper; `POLICY_CUDA_CAP_EXCEEDED` / `ERR_OOM` (`5`) |
| **Host Pinned (`AION_RING_PINNED_CAP_MB`)** | `784 MiB` (`822,083,584 B`) | `3×128` `in_pin` (`384`) + `3×128` `out_pin` (`384`) + `16` headers/partials | Checked against `RLIMIT_MEMLOCK` at `aion_ring_create_v1` |
| **Per-Chunk Tiling** | `<= 128 MiB` | `in_chunk_bytes` & `out_chunk_bytes` `> 0`, `% 4096 == 0`; `tiles <= 65536` | Checked `u64` mul/add; `total_chunks == 0` skips dispatch cleanly |

---

## 5. Cross-Backend Synchronization ABI (`CUDA`, `Vulkan`, `io_uring`, Host)

| `sync_kind` | `ev_h2d_handle` | `ev_gpu_done_handle` | `ev_d2h_start_handle` | Poll / Retire Semantics |
| :---: | :--- | :--- | :--- | :--- |
| `0` (`HOST_ATOMIC`) | `0` | `0` | `0` | Pure `epoch_seq` (`release`/`acquire`) + `slot_state` |
| `1` (`CUDA_EVENT`) | `cudaEvent_t` (`h2d->k`) | `cudaEvent_t` (`d2h->host`) | `cudaEvent_t` (`k->d2h`) | `cudaEventDisableTiming`, `cudaStreamNonBlocking`; non-blocking `cudaEventQuery` |
| `2` (`VK_TIMELINE`) | `VkSemaphore` or `0` | `VkSemaphore` (timeline) | `VkSemaphore` or `0` | `VK_SEMAPHORE_TYPE_TIMELINE`; signal/wait value = `epoch_seq` (`u64`) |
| `3` (`IO_URING_CQE`) | `ring_id` / `0` | `user_data` (= `epoch_seq`) | `0` | Fixed-buffer SQE/CQE peek; `cqe.user_data == epoch_seq` matches wrap |

- **CUDA Entry Gate & Context-Wide Reset Barrier:** Hot path never calls `cudaDeviceSynchronize()`. All rings and capsules share the singleton `g = aion_cuda_ctx_guard_v1()` (§2.4):
  1. **Admission (every CUDA API call — enqueue, query, `ev_probe_*`, `cudaMemGetInfo`, `aion_cuda_alloc`, `cudaHostRegister`/`Unregister`, `cudaEventDestroy`):** Fast-reject to CPU fallback (or teardown re-check in §7.1) if `g->gpu_fault_latched.load(acquire) != 0 || g->resetting.load(acquire) != 0`. Otherwise execute `g->cuda_ops_in_flight.fetch_add(1, seq_cst)` (and `desc->ring_cuda_ops_in_flight.fetch_add(1, acq_rel)` when ring-scoped), then **re-check** `g->gpu_fault_latched.load(seq_cst) != 0 || g->resetting.load(seq_cst) != 0 || g->reset_epoch.load(acquire) != expected_epoch` (where `expected_epoch = slot.reset_epoch.load(acquire)` from `AionRingSlotHdr` offset `100` for every ring/slot/handle op — zero side-car or ABI drift — or caller's last-seen `g->reset_epoch` for non-ring calls); if tripped, decrement both counters (`release`) and abort without calling CUDA. Decrement `ring_cuda_ops_in_flight` then `g->cuda_ops_in_flight` (`release`) immediately after the CUDA call returns.
  2. **Reset (sticky error such as `cudaErrorIllegalAddress`/`cudaErrorLaunchTimeout`, or watchdog `4 × latency_budget_us`):** Latch `g->gpu_fault_latched.store(1, seq_cst)` and win exclusive entry via `g->resetting.compare_exchange_strong(0, 1, seq_cst)` (losers fall back to CPU without calling reset). Acquire `aion-runtime`'s internal active-ring registry lock **`reg_mu` (shared)** and hold it across all ring/slot accesses below so concurrent `aion_ring_destroy_v1` cannot unmap or free any observed `desc`/slot (lock order: never held by workers or step 1 Admission). Poison all registered active slots (`slot.gpu_fault_latched.store(1, release)`), drain **`g->cuda_ops_in_flight.load(seq_cst) == 0`** across **all** rings/capsules plus every registered ring's `pending_workers.load(acquire) == 0 && desc->ring_cuda_ops_in_flight.load(acquire) == 0`, call `cudaDeviceReset()` once, zero invalidated `ev_h2d_handle`/`ev_gpu_done_handle`/`ev_d2h_start_handle` via **`atomic_ref<uint64_t>::store(0, release)`** (never plain non-atomic writes) plus external `ev_probe_start`/`end` and `g->live_vram_bytes.store(0, release)`, leave each `slot.reset_epoch` untouched (marking old registrations stale), advance `g->reset_epoch.fetch_add(1, acq_rel)`, clear `g->resetting.store(0, release)` (`gpu_fault_latched` stays `1` until explicit re-init, which re-stamps `slot.reset_epoch`), release `reg_mu`, and re-run affected slots on `x86-avx512` from intact OS-pinned `in_pin[slot]` (honoring `flags.b5 GPU_SLAB_SOA32`).
  3. **Post-Reset Handle Safety:** Never call `cudaEventDestroy`/`cudaHostUnregister` blindly, and never unmap/free CUDA-registered host buffers while `g->resetting.load(acquire) == 1` or while `g->gpu_fault_latched.load(acquire) == 1 && g->reset_epoch.load(acquire) == slot.reset_epoch.load(acquire)`. Once `g->resetting.load(acquire) == 0`, if `g->reset_epoch.load(acquire) != slot.reset_epoch.load(acquire)`, skip destroyed CUDA calls and proceed directly to `munlock`/`VirtualUnlock` + OS free; otherwise invoke CUDA teardown only through step 1 Admission.
- **Vulkan Timeline Semaphores:** Monotonic `timeline_val = epoch_seq` eliminates binary semaphore reset races across `N=3` wrap-arounds. Shaders validate statically via `spirv-val` (`llvmpipe` functional-only on WSL2).

---

## 6. `io_uring` / `mmap` Zero-Bounce `:storage-layout` Transcoder Handoff

1. **Cross-Platform Safe Open (`RFC-011` §1.2):** Source/cache paths enforce `SafeRelPath`. **POSIX:** `openat2(O_NOFOLLOW, RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` (macOS: `O_NOFOLLOW` + component walk) + `fstat` asserting **`S_ISREG(st_mode) && st_nlink == 1`**. **Windows:** `FILE_FLAG_OPEN_REPARSE_POINT` + `GetFileInformationByHandle` (`nNumberOfLinks == 1`, non-reparse).
2. **Async I/O & Fallbacks:** Linux uses `io_uring` with `IORING_REGISTER_BUFFERS` over `in_pin[0..N-1]` (`user_data = epoch_seq`); unavailable `io_uring` degrades cleanly to `pread`/`pwrite`. Windows uses IOCP overlapped reads over `VirtualLock`ed `in_pin`.
3. **Single-Pass Unpack (Contract 8):** `:storage-layout` unpack kernels (`effects ⊆ {"pure", "mem.arg_mut"}`, verified by `0xB1` or `>= 100k` `0xB2`) decode bytes-at-rest (`fp16`/`i16`, endianness, ordered `bounds(lo..hi)` checking `isfinite` on floats with Tier-2 `__builtin_trap()` and zero `[[assume]]`) directly into `in_pin[slot]` as `AoSoA-16` (`64 B`) or `SoA-32` (`128 B`), stamping `flags.b5` (`GPU_SLAB_SOA32`) and returning `AionDmaExtent` with zero bounce buffers.

---

## 7. `AionAbiV1` Cross-DLL Entry Points, Error Mapping & Contract 9 Diagnostics

### 7.1 `extern "C"` C ABI Surface (`abi_version = 0x0001_0000`)

```c
typedef void (*AionDropFn)(void* ctx, void* ptr, uint64_t size, uint64_t align);
AionCudaCtxGuard* aion_cuda_ctx_guard_v1(void);
AionStatus aion_ring_create_v1(const AionHostCaps* caps, uint32_t depth, uint64_t in_cap,
    uint64_t out_cap, uint32_t sync_kind, uint32_t flags,
    AionRingDesc** out_desc, void** out_ctx, AionDropFn* out_drop);
AionStatus aion_ring_acquire_slot_v1(AionRingDesc* desc, AionDmaExtent* out_in, AionDmaExtent* out_out);
AionStatus aion_ring_submit_v1(AionRingDesc* desc, const AionDmaExtent* in_ext, uint32_t layout_kind,
    AionDmaFenceV1* out_fence);
AionStatus aion_ring_poll_v1(AionRingDesc* desc, const AionDmaFenceV1* fence, uint32_t* out_ready);
AionStatus aion_ring_release_slot_v1(AionRingDesc* desc, const AionDmaFenceV1* fence);
AionStatus aion_ring_destroy_v1(AionRingDesc* desc, void* ctx);
```

- **Cross-CRT `ctx` / `AionDropFn` Ownership (Contract 11, matches `SPEC-HYBRID-REPLAY-TAPE` §5.1):** `out_desc`, `out_ctx`, and `out_drop` are all mandatory (null out-ptr -> `ERR_INVALID_ARG`). On `AION_OK`, `aion_ring_create_v1` sets `*out_desc`, `*out_ctx` (opaque allocator context or `NULL` if stateless), and `*out_drop`, mirroring `desc->drop_fn_ptr = (uint64_t)(uintptr_t)*out_drop` and `desc->drop_ctx_ptr = (uint64_t)(uintptr_t)*out_ctx`; on error it zeroes all three. Shadow-`rustc` `ForeignOwned<'lib, AionRingDesc>` binds `(*out_desc, *out_ctx, *out_drop)` to library lifetime `'lib` (`RFC-002` §5.2).
  - **Mutually Exclusive Teardown (Zero Double-Free):** `aion_ring_destroy_v1(desc, ctx)` is the standard teardown path: it verifies `ctx == (void*)(uintptr_t)desc->drop_ctx_ptr` (mismatch -> `ERR_INVALID_ARG`), drains the ring below, unregisters/unlocks/frees OS-pinned payloads in the allocating DLL/CRT, and releases the control slab (`128 * (1 + ring_depth)`, `align = 128`) internally via `drop_fn(ctx, desc, ctrl_size, 128)` when `drop_fn_ptr != 0`. Once `aion_ring_destroy_v1` returns `AION_OK`, `ForeignOwned` MUST suppress calling `*out_drop` on `desc`. Direct `(*out_drop)(ctx, ptr, size, align)` is reserved for detached callee-owned buffers returned across the DLL boundary (or emergency slab release strictly after external quiescence and payload teardown — **never** paired with `aion_ring_destroy_v1` on the same `desc`). Caller-owned buffers remain `(ptr, cap, out_len)`.
- **Trampoline, Registry Liveness & Quiescent Drain Hygiene:** The **caller-side dispatch trampoline** executes `active_epochs.fetch_add(1, acq_rel)` **before** entering a capsule and `fetch_sub(1, release)` **after** return — never inside callee `__exit:`.
  - **`create` registration:** `aion_ring_create_v1` initializes `desc` and all `N` slots (stamping each `slot.reset_epoch.store(g->reset_epoch.load(acquire), release)` before any CUDA bind), then inserts `desc` into `aion-runtime`'s active-ring registry under **`reg_mu` (exclusive)** only after full initialization.
  - **`destroy` vs. reset serialization (zero UAF / zero TSan race):** `aion_ring_destroy_v1` sets `draining = 1` (mirrored to slots), **acquires `reg_mu` (exclusive) to unregister `desc`**, and immediately unlocks `reg_mu` (so any resetter holding `reg_mu` finishes touching `desc` before unregistration returns, and future resetters never see `desc`). Outside `reg_mu`, `destroy` waits for `desc->active_epochs.load(acquire) == 0 && desc->ring_cuda_ops_in_flight.load(acquire) == 0 && pending_workers.load(acquire) == 0` plus all fences retired (or invalidated by reset), then loops: (i) wait until `g->resetting.load(acquire) == 0`; (ii) if `g->gpu_fault_latched.load(acquire) != 0 && g->reset_epoch.load(acquire) == slot.reset_epoch.load(acquire)`, run or join §5 step 2's reset barrier and re-wait for `g->resetting.load(acquire) == 0`; (iii) re-check `g->reset_epoch.load(acquire) != slot.reset_epoch.load(acquire)` per slot — if changed, skip `cudaEventDestroy`/`cudaHostUnregister`, else invoke them via §5 step 1 Admission (looping back to (i) if Admission rejects due to a concurrent fault/reset). **Only after** `g->resetting == 0` and CUDA handle teardown/skip completes may `destroy` execute `munlock`/`VirtualUnlock`, free OS-pinned payloads, and call `drop_fn(ctx, desc, ctrl_size, 128)`.
  - **Deadlock freedom:** Normal workers and §5 step 1 Admission never acquire `reg_mu`; callers must never call `aion_ring_destroy_v1` inside an active epoch or with live linear tokens / `cuda_ops_in_flight` on `desc`. `MXCSR` `FTZ`/`DAZ` stay disabled and `VZEROUPPER` emits strictly at external/driver transitions inside `noexcept`/`catch(...) -> AionStatus` trampolines.

### 7.2 Fixed 8 `AionStatus` Mapping & Contract 9 JSON (`<= 250` UTF-8 B)

| `AionStatus` | Value | `:ring-dma` Trigger Conditions |
| :--- | :---: | :--- |
| `AION_OK` | `0` | Success (`poll` writes `*out_ready = 0` or `1`) |
| `ERR_BAD_ABI` | `1` | Bad `magic`/`abi_version`, `ring_depth ∉ {2,3,4}`, bad `sync_kind`/non-zero `reserved`, misaligned ptr |
| `ERR_INVALID_ARG` | `2` | `chunk_bytes == 0` or `% 4096 != 0`, `numa_node` w/o `hwloc_pin="numa"`, mismatched `wrap_gen`/`slot_idx` |
| `ERR_OOB` | `3` | `valid_bytes > cap_bytes`, `total_chunks > 2^31`, `producer_seq == UINT64_MAX`, `tiles > 65536` |
| `ERR_TRAPPED_EXC` | `4` | `RING_SLOT_STILL_IN_FLIGHT`, sticky CUDA fault (`POISONED`), trapped C++/SEH exception, `storage bounds` trap |
| `ERR_OOM` | `5` | `POLICY_CUDA_CAP_EXCEEDED` (`> 1536 MiB`), pinned cap (`> 784 MiB`), `RLIMIT_MEMLOCK` failure |
| `ERR_MISSING_SYM` | `6` | Missing `cudaHostRegister`, `io_uring`, or Vulkan timeline extension when no fallback requested |
| `ERR_EPOCH_MISMATCH` | `7` | `desc.lang_epoch` mismatch, stale `epoch_seq` on `release`, or `draining == 1` during hot-swap |

Verified canonical Contract 9 examples (sorted keys, exact 5 fields, `<= 250` UTF-8 B):
```json
{"error_code":"RING_SLOT_STILL_IN_FLIGHT","minimal_counterexample_inputs":{"seq":7,"slot":1},"node_id":"dma.stage_tx","suggested_ast_repair_op":"wait_dma_fence","violated_clause_idx":1}
{"error_code":"POLICY_CUDA_CAP_EXCEEDED","minimal_counterexample_inputs":{"cap_mb":1536,"req_mb":1792},"node_id":"dma.ring_alloc","suggested_ast_repair_op":"reduce_slot_cap_or_tile","violated_clause_idx":2}
{"error_code":"FFI_CROSS_CRT_FREE","minimal_counterexample_inputs":{"drop_fn":0,"owner":"callee"},"node_id":"ext.dma_recv","suggested_ast_repair_op":"pass_caller_owned_buf","violated_clause_idx":3}
{"error_code":"ERR_BAD_ABI","minimal_counterexample_inputs":{"align":64,"ring_depth":5},"node_id":"dma.ring_init","suggested_ast_repair_op":"set_depth_2_3_or_4","violated_clause_idx":0}
```
*(Exact lengths: `185 B`, `206 B`, `197 B`, `185 B`; `encode_bytelit` sanitized; zero raw compiler walls or host paths.)*

---

## 8. `RFC-011` Harmony, Security Bounds & Verification Gates

### 8.1 Canonical `C1t_cc` Example & Codec Alignment (`RFC-011`)

```aion
@epoch(1)
@intent("Select N=3 ring slot using modulo indexing")
@provenance(architect,1,aion.init)
@effects(arena.alloc,device.dispatch)
@policy(
  align_bytes=128,
  arena="ring-dma",
  cuda_mem_cap_mb=1536,
  gpu_sat_limit=8,
)
@fp(strict)
fn dma.slot_for(seq:u64)->slot:u32{
  return alu::trunc<u32>(alu::rem_u<u64>(seq,u64(3)))[overflow=trap];
}
```
- **Codec & Hash Alignment:** `.aion` uses `C1t_cc` (2-space indent, zero tabs/CRLF, trailing `,\n` on multiline `@policy`, universal `::`, explicit `return`, `break`/`continue`/`?` banned in `for_lanes`). MCP uses `B2-obj` Draft 2020-12 `json_schema` (unconstrained `type: string`, `additionalProperties: false`) + post-parse `aion-ir` validation (`p99 <= 100 µs/tok`). `.aib` `Tuple-CBOR` caches open safely (§6.1); `ByteLit <= min(4096 B, 2048 tok)`. Ring policy keys hash in `0xA4` (`policy_ext` for `hybrid.*`); `@route`/body in `0xA3`; `ConstSlotDecl`/storage `{bd,tc}` in `0xA1`.

### 8.2 Verification Matrix & Container Silicon Constraints

| Verification Gate | Tooling / Container Constraint | Pass Threshold |
| :--- | :--- | :--- |
| Plain-ABI Layout & Atomics | `clang++ 23 -std=c++23 -Wall -Wextra -Werror` (`static_assert`) | Exact `128/128/64/32/64 B`, all `offsetof` exact, `0` padding, lock-free `atomic_ref` |
| `N ∈ {2,3,4}` Wrap & `TSan` | `clang++ -fsanitize=thread` across `1000+` epochs (`seq % 3`, `wrap_gen`) | `0` data races, `seq == wrap*N+slot`, `0` overwrites before fence retirement; `destroy` vs `reset` (`reg_mu` + `slot.reset_epoch` + atomic `ev_*_handle`) race-free |
| `ESBMC` Compositional Proofs | `prlimit --as=8589934592 --cpu=1`, `300 ms`/node, `--overflow-check` | Proves `seq % 3 < 3`, checked `u64` pinned/VRAM math, no `UINT64_MAX` wrap; Tier-2 zero `[[assume]]` |
| Shadow `rustc` Linear Check | `rustc 1.101.0 --emit=metadata -D unsafe_code -D unused_must_use` | `0` `unsafe`; rejects implicit drop/`let _ =`/early `return` of `RingSlot`/`DmaFence` |
| CPU Transcoder Profile | `llvm-mca -mcpu=znver4` | Deterministic IPC; zero cache-line false sharing on `128 B` slot stride |
| CUDA `sm_120` Coexistence | `nvcc -ccbin /usr/bin/g++-13 -arch=sm_120 --fmad=false --ftz=false` | `AION_CUDA_TEST_MEM_CAP_MB=1536` enforced; reset-safe `cudaHostRegister`; `0` sticky leaks |
| Vulkan Static Validation | `slangc` -> `spirv-val` (`llvmpipe` functional-only) | `0` `spirv-val` errors on timeline-fenced `SoA-32` kernels |
| Cross-CRT / FFI Quarantine | `ffi_quarantine` (`ASan`/`UBSan`, `4 KiB` `PROT_NONE`, RSS `<= 2 GiB`) | `0` cross-CRT frees, `0` canary violations, clean `active_epochs` quiescent unload |
| Differential Oracle Fuzz | `>= 100k` vectors (`NaN`, `-0.0`, subnormals, `fp16`/`bf16`, odd tails) | Bit-exact vs `:scalar-oracle` under `:fp :strict` (`0 ULP`) |

### 8.3 Companion Cards & Status
- **Verified locally (2026-12-25):** All 5 ABI structs (`128/128/64/32/64 B`), every field `offsetof` (incl. `AionRingSlotHdr.reset_epoch` at `100`, `reserved[24]` at `104`), `std::atomic_ref<u32|u64>::is_always_lock_free`, `reg_mu` + `AionCudaCtxGuard` `seq_cst` `resetting` barrier (`TSan`, 100 iterations of concurrent `create`/admit/`destroy` vs `reset` with `atomic_ref` `ev_*_handle`), `N ∈ {2,3,4}` `wrap_gen` math (`seq=1..1000`), exact `1536 MiB`/`784 MiB` breakdowns, and all 4 Contract 9 JSON lengths (`<= 206 B <= 250 B`) passed under `clang++ 23.1.8` and Python 3.
- **Linked Companion Specs (no new child cards required):** `SPEC-GPU-HYBRID` (`#23`, dual-cursor stealing & Schmitt hysteresis), `SPEC-FLIGHT-RECORDER` (`#35`, 8 B telemetry ring), `RFC-009` (`T20`, CCD fiber work-stealing).
