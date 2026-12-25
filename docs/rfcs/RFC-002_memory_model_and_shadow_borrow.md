# RFC-002: `:auto` Epoch/Ring-DMA Arenas, Generational Handles, `:policy` Overrides & `rustc` Shadow Borrow Semantics

**Status:** Phase-A Draft (`pipeline:rfc`, `semver:major`, `milestone:v0.2`, Round 2) — requires explicit human `/approve` from `kuncarous` after critic convergence.
**Target Crates:** `crates/aion-runtime`, `crates/aion-verify`, `crates/aion-ir`, `crates/aion-codegen-cpu`, `crates/aion-codegen-accel`, `crates/aion-mcp`.
**Contracts:** Primary owner of **Contract 4**; enforces Contracts 1, 2, 3, 5, 6, 8, 9, 10, 11. **Upstream:** `RFC-001`, `RFC-010`, `RFC-011`, `SPEC-001`, `SPEC-002`, `INFRA-001`, `T09`. **Siblings:** `SPEC-RING-DMA-ABI` (`#33`), `SPEC-GPU-HYBRID` (`#23`), `RFC-003` (`T12`), `RFC-006` (`T15`), `RFC-009` (`T20`).

---

## 1. Scope, Non-Goals & Core Invariants

1. **Zero-annotation default memory:** Developers and LLMs write no lifetime annotations. `:auto` escape analysis deterministically assigns allocations to `:stack-local`, `:epoch-arena`, `:ring-dma`, or `:slab-generational` (Contract 4).
2. **Checked `:policy` & DoS bounds (Contracts 1 & 10):** All 20 closed `SPEC-001` §8 `@policy` keys (`0xA4` `policy_hash`) remain verified and **cannot** bypass borrow, guard-page, or Tier-2 trap safety. All canonical digests (`0xA1..0xA4`, `0xB1`) use **`BLAKE3-256`** (`CRC32` is strictly limited to static compiler opcode tables). Static bounds enforce AST nesting depth `<= 64`, single-node token budget `<= 2048` (target `150–400` BPE tokens), and `unroll <= 16`.
3. **Shadow `rustc` borrow soundness:** Every modified node (`<= 2048` tokens bounding untrusted stdin) lowers to an in-memory Rust `2024` mirror compiled with `rustc --emit=metadata` (`~30–50ms` median, `1500ms` cap, `4 GiB` `RLIMIT_AS` per `INFRA-001` §4) enforcing disjoint `SliceMut`, non-escape, linear uniqueness, `ForeignOwned` lifetime pairing, and `Send`/`Sync` CCD fiber safety.
4. **Cross-DLL / Cross-CRT isolation:** Enforces Contract 11 buffer ownership (`(ptr, cap, out_len)` or paired `AionDropFn`), caller-trampoline Epoch Quiescent Counter acquire/release drain **after** callee return, and FFI canary/guard-page quarantine.
5. **Non-Goals:** Effect lattice/`--record-tape` and `ESBMC` proof calculus (`RFC-003`), `libclang` assimilation (`RFC-006`), CCD work-stealing scheduler (`RFC-009`), 8B lock-free flight recorder format (`ROADMAP.md` / `aion-runtime` spec), and binary Ring-DMA descriptor/semaphore ABI (`SPEC-RING-DMA-ABI` `#33`).

---

## 2. `:auto` Escape Analysis & 5-Mode Region Classification

`aion-ir` runs a deterministic, intra-capsule + SCC-bounded escape analysis assigning every allocation site a lattice rank:
`NoEscape` < `EpochEscape` < `DmaEscape` < `PersistentEscape` < `FfiEscape`.

| `ArenaMode` (`SPEC-001` §1) | Backing Store | Free / Reset Discipline | Alignment / Cap | Required `:effects` | Cross-DLL / Wire Rule | Primary Hazard Mitigated |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `"stack-local"` | Thread stack frame | Lexical scope pop | Natural / `<= stack_cap_bytes` | `pure` | Value copy or caller ptr | Stack overflow (`STACK_CAP_EXCEEDED`) |
| `"epoch-arena"` | 1-per-worker-thread bump slab | O(1) epoch reset (`cursor=0`) | `16..4096 B` / `2MB` opt | `arena.alloc` | Caller-owned `(ptr,cap,out_len)` | Use-after-reset / fragmentation |
| `"ring-dma"` | Page-locked N-stage ring | Fence-retired slot recycle | `64..128 B` (`SoA-32` GPU) | `arena.alloc`, `device.dispatch` | Staging handle only; non-`AbiType` | CPU write-before-DMA-complete |
| `"slab-generational"` | Fixed-stride slot pool | Explicit `free` + quarantine FIFO | Slot align / `u32` idx | `arena.alloc` (+ `mem.arg_mut`) | `Handle<T>` (`8 B`, align `8`) | ABA / dangling pointer |
| `"auto"` | Escape-resolved (above 4) | Derived from resolved mode | Derived + `align_bytes` | Derived from resolved mode | Derived from resolved mode | Missing/wrong lifetime annotation |

### 2.1 Deterministic `:auto` Resolution Priority Rules
1. **Explicit override:** If `@policy(arena=M)` with `M != "auto"`, bind `M`; reject if `M` violates escape rank (e.g., `DmaEscape` forced to `"stack-local"` -> `ARENA_LIFETIME_ESCAPE`) or missing `effects`.
2. **FFI lookahead (`FfiEscape`):** Buffers crossing `ExternCppNode` stay `AoS` directly in caller `"epoch-arena"` (avoiding redundant `AoSoA`->`AoS` transpose, Contract 11) or fuse swizzle into the epilogue.
3. **Device / disk streaming (`DmaEscape`):** Buffers passed to `device.dispatch` (`cuda-sm120`, `slang-spirv`, `iree-npu`) or `ColdDisk` transcoders select `"ring-dma"` (capped by `cuda_mem_cap_mb`).
4. **Cross-epoch retention (`PersistentEscape`):** Values stored beyond one epoch or needing per-item delete select `"slab-generational"` and MUST be referenced via `Handle<T>` (raw pointers forbidden).
5. **Frame-local (`NoEscape`):** Constant-sized locals with cumulative frame bytes `<= stack_cap_bytes` (default `65536`, max `1048576`) select `"stack-local"`; larger or runtime-sized temporaries spill to `"epoch-arena"`.
6. **Epoch-bounded (`EpochEscape`):** Everything returned within the active epoch scope selects `"epoch-arena"`. Unknown dynamic retention across unknown callees fails closed with `ARENA_LIFETIME_ESCAPE`.

### 2.2 Canonical `C1t_cc` Example (`RFC-010`/`RFC-011` Compliant)
```aion
@epoch(1)
@intent("Update particle positions inside thread-local epoch arena")
@provenance(specialist,1,aion.opt)
@effects(arena.alloc,mem.arg_mut)
@policy(
  align_bytes=64,
  arena="epoch-arena",
  hugepages_2mb=true,
  hwloc_pin="ccd",
  linear_mode="fine-grained-linear",
  pad_bytes=64,
  prefetch_dist=256,
  stack_cap_bytes=32768,
  unroll=4,
)
@fp(strict)
fn physics.step(dt:f32,n:u32,pos:SliceMut<f32>)->out:u32{
  let scratch:SliceMut<f32>=arena.alloc_f32(n);
  for(i in u32(0)..n unroll(4)){
    let sv:Slice<f32>=slice(pos,i,u32(1),mut=false):f32;
    let x:f32=simd::extract_lane<f32,1>(simd::load_unaligned<f32,1>(sv))[imm=[0]];
    scratch[i]=alu::fma<f32>(x,dt,x)[rounding=rn];
    pos[i]=scratch[i];
  }
  return n;
}
```
*(`arena.alloc_f32` denotes an `:epoch-arena` intrinsic returning an epoch-scoped `SliceMut<f32>`; scalar reads use `slice` + `simd::load_unaligned<f32,1>` + `extract_lane` because `RFC-010` §2.2 EBNF allows `[index]` only on `SetMut` LHS, never RHS. Mutating `@policy` alters **only** `0xA4` (`policy_hash`), never `0xA1`/`0xA2` (Contract 1). `linear_mode` re-triggers shadow `rustc`; `fp_reassoc_max_ulp` invalidates Tier-1 `0xB1` (`SPEC-001` §11). Multiline `@policy` (`>= 2` keys) enforces UTF-8 sorted keys and trailing `,\n` (`RFC-011` §1.1).)*

---

## 3. Arena Backing Mechanics

### 3.1 `:epoch-arena` (Thread-Owned Bump Allocation, Canaries & Reset)
```c
typedef struct AionEpochArena {
  uint8_t* base;       /* Page- or 2MB-HugePage-aligned backing */
  uint64_t cursor;     /* Non-atomic bump offset: STRICTLY 1 arena per worker thread */
  uint64_t cap;        /* Usable bytes (excludes PROT_NONE guards) */
  uint64_t high_water; /* Telemetry peak for boot calibration */
  uint64_t epoch_id;   /* Monotonic generation bumped on reset */
  uint32_t align_mask; /* Default 63 (64B); validated nonzero pow2 - 1 */
  uint16_t numa_node;  /* Assigned libhwloc node (0..63) */
  uint16_t flags;      /* bit0=HUGEPAGES_2M, bit1=CANARY_GUARD, bit2=POISON */
} AionEpochArena;
```
- **Ownership & threading:** `cursor` is non-atomic `uint64_t`. An `AionEpochArena` is strictly **1 arena per worker thread** (never shared across concurrent CCD fibers without explicit synchronization or per-fiber sub-arenas).
- **Checked `u64` bump arithmetic (cross-backend parity):** Validate `align != 0 && (align & (align - 1)) == 0` (`align_mask = align - 1`). Compute `bytes = checked_mul_u64(count, sizeof(T))` **before** `aligned = checked_add_u64(cursor, align - 1) & ~(uint64_t)align_mask` and `next = checked_add_u64(aligned, bytes)`. Any overflow or `next > cap` returns `AionStatus::ERR_OOM` (`5`) in checked paths or traps on Tier-2 (never wraps silently across C++23, Rust, or `ESBMC`).
- **Reset, `CANARY_GUARD` (`bit1`) & `POISON` (`bit2`):** Reset (`cursor = 0; epoch_id += 1;`) runs only after the Epoch Quiescent Counter reaches `0` with `acquire` ordering (§6.2).
  - `flags & bit1 (CANARY_GUARD)`: emits inline head/tail guard canaries around every allocation (verified on `ExternCppNode` return and epoch reset) and/or dedicated `PROT_NONE`-bracketed allocations per FFI buffer, catching **intra-arena overflows** between adjacent allocations sharing an `:epoch-arena`.
  - `flags & bit2 (POISON)`: poisons released spans with `0xDE`, fills new allocations with `0xFE`, and brackets arena slab edges with `PROT_NONE` (`PAGE_NOACCESS`) guard pages.
  - **HugePage conflict rule:** `4 KiB` `PROT_NONE` guards cannot sit inside a `2 MiB` `MAP_HUGETLB` mapping. Whenever `bit1`, `bit2`, or `ffi_quarantine` is active, clear `bit0` (`HUGEPAGES_2M`) and fall back to `4 KiB` pages.
- **No per-object `free()`:** Individual deallocations are no-ops. Uncommitted non-arena temporaries on error paths still emit LIFO init-guarded `AionDropFn` at `__exit:` per `RFC-011` §3.1.
- **Stack spill:** Function frames exceeding `stack_cap_bytes` (`0..1048576`, default `65536`) spill deterministically to `"epoch-arena"` or emit `STACK_CAP_EXCEEDED` if `arena="stack-local"` is forced.

### 3.2 `:ring-dma` (Page-Locked Fenced N-Stage Rings; Wire ABI in `#33`)
- **Geometry & indexing (no non-power-of-2 bitmask):** Supported ring depths `N in {2, 3, 4}`. Power-of-2 depths (`N in {2, 4}`) index via `slot_idx = seq & (N - 1)`. **`N = 3` (non-power-of-2, aligning with `SPEC-GPU-HYBRID` `#23` and `SPEC-RING-DMA-ABI` `#33`) MUST use `slot_idx = seq % N` paired with an explicit monotonic wrap/generation counter** — never `seq & (N - 1)`. Slot alignment is `64 B` (CPU) or `128 B` (GPU coalesced `SoA-32`). Pinned host memory uses **`posix_memalign`/`mmap` + `mlock` + `cudaHostRegister`** on Linux (Windows: `VirtualAlloc` + `VirtualLock` + `cudaHostRegister` when CUDA is enabled). **`cudaHostAlloc` and `cudaHostAllocWriteCombined` are BANNED** for `:ring-dma` payloads for `cudaDeviceReset()` safety (matching `SPEC-RING-DMA-ABI`, `RFC-007`, `brainstorms/04`, and `SPEC-AIB-LARGE-LUT`).
- **CUDA coexistence cap (Contract 8 / WSL2):** Total host-pinned + device-allocated ring bytes on RTX 5090 (`sm_120`) tests MUST enforce `cuda_mem_cap_mb <= 1536` (`AION_CUDA_TEST_MEM_CAP_MB=1536`). Exceeding cap rejects at allocation with `POLICY_CUDA_CAP_EXCEEDED` (`AionStatus::ERR_OOM = 5`).
- **Slot Ownership State Machine & Memory Ordering:** `Free` -> `CpuWrite` -> `Submitted` -> `InFlight` (DMA/GPU) -> `FencedComplete` -> `Free`.
  - Every state transition publishes slot writes via `atomic` **`release`** store and acquires ownership via **`acquire`** load (`seq_cst` unnecessary; aligns with `SPEC-GPU-HYBRID` `#23` and verified under `TSan`).
  - CPU may acquire a slot only when the prior fence at `seq - N` has retired; non-blocking check returns backpressure (`RING_SLOT_STILL_IN_FLIGHT`), never overwrites in-flight data.
  - `gpu_queue_saturated()` reads the atomic Schmitt+dwell saturation word (`acquire`) against `Policy.gpu_sat_limit` (`1..1024`, default `8`), steering `@route` (`RFC-011` §5.2) to `fallback=scalar-ref` / CPU AVX-512.
- **Layout & IEEE-754 `:fp :strict` Law 2 (Staging + GPU):** CPU `AoSoA-16`/`8`/`4` transcodes into GPU `SoA-32` inside staging. Under `:fp :strict`, **both** `:ring-dma` staging/`fp16`/`bf16` unpack-pack transcodes and GPU `:variants` (`cuda-sm120`, `slang-spirv`) MUST preserve IEEE-754 semantics: canonical `NaN` propagation, `-0.0` sign bit, subnormals (no `FTZ`/`DAZ`), explicit rounding (`rn`/`rz`), `--fmad=false`, and zero fast-math. Chunk pre-reduction in DMA rings is forbidden — write mapped `out_pin[0..n-1]` and run a single left-to-right fold on host (`RFC-011` §5.2).
- **Companion wire spec:** Exact `#[repr(C, align(128))]` descriptor layouts, Vulkan timeline semaphore / `cudaEvent_t` bindings, and cache-line padding live in `SPEC-RING-DMA-ABI` (`#33`).

### 3.3 `:slab-generational` & `Handle<T>` (`8 B`, Alignment `8`)
- **Wire layout (`SPEC-001` §4, Contracts 3 & 11):**
  `#[repr(C)] struct Handle<T> { uint32_t index; uint32_t generation; };` (`sizeof == 8`, `alignof == 8`, zero raw pointer bits, legal `AbiType` across `AionAbiV1`). Static type parameter `T` exists only in `aion-ir` and shadow `rustc`.
- **Generation, immediate `free()` bump & ABA law:** `generation == 0` is permanently reserved as `INVALID`. Allocated slots start at `generation = 1`. **`slab.free(h)` MUST validate `h` identically to lookup** (`h.generation == 0 || h.index >= slab->cap || slab->gen[h.index] != h.generation` -> reject `HandleErr::Oob`/`Stale` without touching the free-list or quarantine ring) **and immediately increment `slab->gen[h.index] += 1` on `free()`** (or clear a live bit; never defer until reuse!). Thus freed slots sitting in quarantine (`K >= 64`) or free-list immediately fail lookup with zero UAF window. When `slab->gen[idx] == UINT32_MAX`, the slot is **permanently retired** (never pushed back to free-list; emits `HANDLE_GEN_EXHAUSTED`).
- **Lookup contract & `AionStatus` mapping:**
  ```c
  if (h.generation == 0 || h.index >= slab->cap || slab->gen[h.index] != h.generation)
    return Err(h.index >= slab->cap ? HandleErr::Oob : HandleErr::Stale);
  ```
  `HandleErr::Stale` -> `ERR_INVALID_ARG` (`2`); `HandleErr::Oob` -> `ERR_OOB` (`3`), preserving `SPEC-001` §10's 8 fixed `AionStatus` codes.
- **Tier-1 vs Tier-2 elision rule:** Tier-2 (`:fuzz-sanitized`) keeps all runtime checks active (zero `[[assume]]`, `__builtin_assume`, or `__restrict`). Tier-1 `ESBMC` (`RFC-003`) may elide a `Handle<T>` lookup check **only** when **both** hold: (1) `ESBMC` proves initial validity (`h.generation != 0 && h.index < slab->cap && slab->gen[h.index] == h.generation`) **or** a dominating checked lookup succeeds, **and** (2) the region is proved free of `slab.free`/`slab.reset` on that slab.
- **Bounded Quarantine FIFO:** Released slot indices wait in a FIFO quarantine ring of depth `K` (`K = 0` release default, `K >= 64` in `ASan`/`ffi_quarantine` builds, hard-capped at `K <= K_max = 4096` slots to prevent DoS memory retention).

---

## 4. `@policy` Overrides (`0xA4`), `hwloc`, HugePages & Safety Precedence

All keys below come verbatim from `SPEC-001` §8's **20 closed `Policy` keys** (remaining 6: `calibration`, `fp_reassoc_max_ulp`, `inline_hint`, `tile_k`, `tile_m`, `tile_n` per `SPEC-001` §8, `SPEC-STENCIL-FMT`, `RFC-003`). Vendor extensions live in `policy_ext` (`0xA4`, preserve-and-ignore).

| Key (`0xA4`) | Domain / Default | Runtime / Memory Effect | Fallback & Cross-Field Law |
| :--- | :--- | :--- | :--- |
| `arena` | `ArenaMode` / `"auto"` | Overrides §2.1 region binding | Fails closed if incompatible with escape rank or `:effects` |
| `hugepages_2mb` | `jbool` / `false` | `MAP_HUGETLB` / `MEM_LARGE_PAGES` backing | Clears to `4 KiB` pages if `CANARY_GUARD`/`POISON`/`ffi_quarantine` active; checks `AionHostCaps.flags bit0` |
| `hwloc_pin` | `none\|thread\|core\|ccd\|numa` / `"none"` | Pins worker + local arena via `libhwloc` | Requires `bit1=HAS_HWLOC`; else degrades to `"none"` with telemetry |
| `numa_node` | `0..63` / unset | Binds slab/arena to specific NUMA node | **Forbidden** unless `hwloc_pin == "numa"` (`POLICY_NUMA_SCOPE_MISMATCH`) |
| `align_bytes` | `16\|32\|64\|128\|4096` / ISA | Minimum tile/arena/slot alignment | Must be `>=` ISA `LayoutKind` align (`AoSoA-16`=`64B`, `SoA-32`=`128B`) |
| `pad_bytes` | `0\|64\|128` / `0` | Inter-thread false-sharing padding | Effective pad = `max(Struct.padding, Policy.pad_bytes)` |
| `prefetch_dist` | `0..4096` B / `0` | Software lookahead (`prefetch_t0..w`) | Pure hint (no effect); `0` disables prefetch |
| `stack_cap_bytes` | `0..1048576` / `65536` | Stack-to-epoch spill threshold | `STACK_CAP_EXCEEDED` if `"stack-local"` forced past cap |
| `unroll` | `1..16` / `1` | Loop unroll factor | Hard Contract 10 cap (`> 16` rejected); `ForRange.unroll` overrides |
| `linear_mode` | `default\|fine-grained-linear` / `"default"` | Enables non-`Copy` linear shadow tokens | Re-runs shadow `rustc`; never weakens aliasing checks |
| `cuda_mem_cap_mb` | `1..32607` / `1536` | Hard ceiling for `:ring-dma` + VRAM | Host RTX 5090 tests enforce `<= 1536`; `hybrid_split=true` rejects `0` |
| `gpu_sat_limit` | `1..1024` / `8` | `gpu_queue_saturated()` depth | Prevents host starvation & DMA ring exhaustion |
| `residency_hint` | `ResidencyTag` / unset | Static Roofline pre-split entry bias | Overridden by runtime residency tag (`RFC-007` / `RFC-011` §5.2) |
| `hybrid_split` | `jbool` / `false` | Enables CPU+GPU `HostAoSoA` split | Ratios live in `policy_ext` `hybrid.*` (`sum==1000`, `RFC-011` §5.2) |

**Inviolable Policy Law:** No `@policy` key or `policy_ext` value may disable shadow `rustc` borrow checking, `Handle<T>` generation validation in Tier-2, `PROT_NONE`/`CANARY_GUARD` FFI guards, AST depth `<= 64` / node `<= 2048` tok / `unroll <= 16` / `cuda_mem_cap_mb` caps, or inject unproved `[[assume]]`, `__builtin_assume`, `__restrict`, or bounds-check elision into Tier-2 nodes.

---

## 5. In-Memory `rustc` Shadow Borrow Verification

### 5.1 Execution Sandbox, Scratch Path & Determinism (`INFRA-001` §4)
Every modified node (`<= 2048` tokens, AST depth `<= 64`) or capsule SCC emits a deterministic Rust `2024` shadow module fed over stdin (`-`) with an **out-of-band span map** (byte/line table mapping generated lines to `.aion` nodes via `rustc --error-format=json` `spans[]`; Rust rejects C `#line` directives!). Runner invokes:
```text
rustc --emit=metadata --edition=2024 --crate-type=lib --error-format=json \
  -D unsafe_code -D unused_must_use -o "$SHADOW_TMP/shadow.rmeta" -
```
- **Scratch-dir fix:** `-o /dev/null` fails on Linux/WSL2 `rustc 1.101.0` (`Permission denied` creating `/dev/rmeta*`). `$SHADOW_TMP` is a runner-owned tmpfs dir inside `INFRA-001` §3.1's `tmp/` sandbox (`--fsize=64 MiB`, wiped per run).
- **Resource envelope:** `prlimit --as=4294967296` (`4 GiB`), `2s` CPU / `1500ms` wall cap (`~30–50ms` median), `64 MiB` output, `256` fds, zero `unsafe` blocks, zero suppressed `#[must_use]`.
- **Pass rule & Tier-1/Tier-2 boundary:** `exit == 0` is **mandatory** before codegen (`clang++ 23` / `nvcc` / `Slang`). Shadow `rustc` proves **aliasing, lifetime non-escape, linear move, and `Send`/`Sync` safety** — it does **NOT** prove spatial bounds/indexing or integer overflow safety. Consequently, `__restrict`, `[[assume]]`, `__builtin_assume`, and bounds-check elision are **strictly restricted to Tier-1 (`:smt-proved`)** nodes holding a valid `0xB1` receipt (Contract 6, `INFRA-001` §9 `EXIT_UNPROVED_ASSUME=41`). **Tier-2 (`:fuzz-sanitized`)** nodes MUST keep runtime bounds/`Handle<T>`/`__builtin_trap()` checks active and MUST NEVER emit `[[assume]]`, `__builtin_assume`, or `__restrict`.
- **True-linear token enforcement (closing Rust's affine gap):** `-D unused_must_use` catches ignored return values, but Rust remains **affine** (`let _ = fence;`, `drop(tok)`, `forget(tok)`, and early `return`/`?` per `RFC-011` §3.1 silently discard un-waited `DmaFence<'r>`, un-submitted `RingSlot<'r, T>`, `Linear<T>`, or `ForeignOwned<'lib, T>`). `aion-ir` + shadow AST lowering MUST explicitly ban implicit drop, `let _ = ...`, `drop()`/`forget()`, and early `return`/`?` while any linear token is live; every control-flow exit must invoke its explicit consuming transition (`submit`/`wait`/`drop_with`) or fail with `LINEAR_USE_AFTER_MOVE` / `RING_SLOT_STILL_IN_FLIGHT`.

### 5.2 AION -> Rust Shadow Mirror Lowering & `Send`/`Sync` Marker Contracts
| AION Construct | Rust Shadow Mirror Type / Exact Signature (`-D unsafe_code`) | `Send`/`Sync` & Copy | Safety Property Proved |
| :--- | :--- | :--- | :--- |
| `:epoch-arena` | `EpochArena<'e>` (`PhantomData<fn(&'e ())->&'e ()>` + `Cell<()>`): `with_epoch<R>(impl for<'e> FnOnce(&mut EpochArena<'e>)->R)->R`; `alloc_mut<'a>(&'a mut self, n)->&'a mut [T]`; `reset(&mut self)` (or affine `reset(self)->EpochArena<'e2>`). Multi-alloc: `begin_batch<'a>(&'a mut self, n)->EpochTail<'a>` + `tail.take_mut<T>(k)->(&'a mut [T], EpochTail<'a>)` (`split_at_mut`, no `reset` on `EpochTail`). | `Send`, **`!Sync`**, `!Copy` | Any live `&'a mut [T]` / `EpochTail<'a>` blocks `reset(&mut self)` (`E0499`/`E0502`); disjoint multi-allocs without `unsafe` or single-alloc aliasing |
| `Slice<T>`/`SliceMut<T>` | `&'r [T]` / `&'r mut [T]` (`split_at_mut` / `chunks_exact_mut`) | inherits `T` | Zero overlapping mutable aliases (`E0499`/`E0502`) |
| `ForLanes` body | Closure over per-lane disjoint `&mut [T]`; no cross-lane mut ref | closure bounds | Prevents cross-lane mutable aliasing (`RFC-011` §4.2, `E0499`) |
| `:ring-dma` slot | `#[must_use] RingSlot<'r, T>` -> `submit(self)->DmaFence<'r>`; `#[must_use] DmaFence<'r>` -> `wait(self)->FreeToken<'r>` | `Send` (`T: Send`), **`!Sync`**, **`!Copy`** | Affine move + linear exit check blocks write-after-submit, double-submit, or drop-while-`InFlight` (`E0382`) |
| `Slab<T>` + `Handle<T>` | `Handle<T>(u32, u32, PhantomData<fn()->T>)`; `slab.get(&self, h)->Result<&T, HandleErr>`; `slab.free(&mut self, h)` | `Handle`: `Copy+Send+Sync`; `Slab<T>`: `Send(T:Send)+Sync(T:Sync)` | `&T` cannot survive `slab.free()` (`E0502`/`E0505`); cross-`T` confusion blocked |
| `:fine-grained-linear` | `#[must_use] Linear<T>(T)` (private field, no `Clone`) | `Send(T:Send)`, `Sync(T:Sync)`, **`!Copy`** | Single-owner move, zero duplicate mutable handle (`E0382`) |
| Cross-DLL `AionDropFn` | `#[must_use] ForeignOwned<'lib, T>` tied to `(drop_fn, ctx_param)` & lib lifetime `'lib`; consumed only by `drop_with(self, drop_fn, ctx)` | `Send(T:Send)`, **`!Sync`**, **`!Copy`** | Prevents double-free, use-after-drop, mismatched `(drop_fn, ctx)`, or escape past `dlclose`/`FreeLibrary` (`FFI_CROSS_CRT_FREE`) |
| Caller-owned FFI buf | Borrowed `(&'a mut [T], cap: usize, out_len: &'a mut usize)` | inherits `'a` | Callee cannot retain/free buffer past return (`E0521`/`E0597`) |
| Parallel CCD fiber | `fn assert_send_sync<F: Send + Sync>(_: &F) {}` | `Send + Sync` | Data-race freedom across `hwloc`-pinned CCD fibers (`E0277`) |
| `ConstSlot`/`Newtype` | `const` immut ref; `#[repr(transparent)] struct`; fresh SSA `let` | inherits inner | Blocks mut/cycles/uninit (`E0384`, `E0308`, `E0072`, `E0381`) |

### 5.3 Contract 9 Diagnostic Normalization (`<= 250` UTF-8 B)
Full 5-field schema: `{error_code, node_id, violated_clause_idx, minimal_counterexample_inputs, suggested_ast_repair_op}` (`node_id <= 32 B`, `suggested_ast_repair_op <= 32 B`, max 2 counterexample keys / `<= 24 B` vals; 4-step UTF-8 trim to `node_id[:8]` + drop `extra` per `SPEC-002` §6 / `RFC-011` §6.3, `encode_bytelit` sanitized):
```json
{"error_code":"ARENA_LIFETIME_ESCAPE","minimal_counterexample_inputs":{"handle":"idx=3,gen=0","op":"reset_live"},"node_id":"physics.step#a1b2","suggested_ast_repair_op":"promote_to_slab_gen","violated_clause_idx":2}
```
| `rustc` Code | Registered AION `error_code` | `suggested_ast_repair_op` (`<= 32 B`) |
| :--- | :--- | :--- |
| `E0499` / `E0502` | `SLICE_MUT_ALIAS` | `split_disjoint_slices` |
| `E0505` / `E0597` / `E0515` | `ARENA_LIFETIME_ESCAPE` | `promote_to_slab_gen` / `copy_out_value` |
| `E0382` | `LINEAR_USE_AFTER_MOVE` / `RING_SLOT_STILL_IN_FLIGHT` | `wait_dma_fence` / `consume_linear_token` |
| `E0277` | `SEND_SYNC_VIOLATION` | `isolate_per_thread_arena` |
| `E0384` / `E0381` | `CONST_SLOT_MUT_OR_POW2` / `UNINITIALIZED_RETURN` (`RFC-011` §6.3) | `remove_mutation` / `add_return_in_branch` |
| `E0308` / `E0072` | `TYPE_MISMATCH` / `RECURSIVE_NEWTYPE` (§7.2) | `explicit_wrap_or_raw` / `break_newtype_cycle` |
| **Catch-all** (`E0503`,`E0506`,`E0507`,`E0521`,`E0621`,`E0373`,ICE,timeout) | `ARENA_LIFETIME_ESCAPE` / `SLICE_MUT_ALIAS` / `SEND_SYNC_VIOLATION` (timeout -> `LINEAR_USE_AFTER_MOVE` w/ `clause=255`) | `inspect_shadow_span` *(never leaks raw `rustc` JSON)* |

*Non-`rustc` failures in §7.3 (`clang++`/`ASan`/`UBSan` `ffi_quarantine` canary traps, `ESBMC`, `slangc`/`spirv-val`, `nvcc`, `libFuzzer`) normalize strictly via `INFRA-001` §10 into the same 5-field `<= 250` UTF-8 B schema (zero raw compiler walls or host paths).*

---

## 6. Cross-DLL / Cross-CRT Heap Safety & FFI Quarantine (Contracts 10 & 11)

1. **Two Permitted Cross-DLL Buffer Forms (Zero Mismatched CRT `free()`):**
   - **Caller-owned (default):** `(ptr, cap, out_len)` allocated from caller's `:epoch-arena` or `:ring-dma` (shadow-borrowed `&'a mut [T]`). Callee writes up to `cap`, sets `*out_len`, never retains or frees `ptr`.
   - **Callee-owned (explicit drop):** MUST return alongside `AionDropFn = void (*)(void* ctx, void* ptr, u64 size, u64 align)` bound to the allocating DLL's CRT heap (`ucrtbase`/MT/MD/Debug/Release on Windows; glibc/musl on POSIX). Shadow `ForeignOwned<'lib, T>` binds `(drop_fn, ctx_param)` and library lifetime `'lib`; mixing alloc/free across heaps triggers `FFI_CROSS_CRT_FREE`. `drop_fn` lives in `ExternCppNode` (`0xA3`).
   - **Wire exclusions (`RFC-011` §3.1.4):** Zero `Result`/`Option`/`Batch`/`DiskSpan`/`Vec`/`ResidencyTag`, C++ STL, Rust `repr(Rust)`, RTTI, or exceptions across `.dll`/`.so`/`.dylib`.
2. **Caller-Trampoline Epoch Quiescent Counter (Acquire/Release Unload Barrier):**
   - The **host/caller-side dispatch trampoline** executes `counter.fetch_add(1, acq_rel)` **before** invoking the capsule and `counter.fetch_sub(1, release)` **after** the callee returns — **never** inside callee `__exit:` (`RFC-011` §3.1.4).
   - The unloader / epoch-resetter MUST observe `counter.load(acquire) == 0` (or issue `atomic_thread_fence(acquire)` after relaxed poll) so all prior capsule writes and `AionDropFn` releases happen-before `cursor = 0`, hot-swap, `dlclose`, or `FreeLibrary`. Unload also requires zero pending `ForeignOwned<'lib, T>` / `AionDropFn` allocations and all capsule-owned `:ring-dma` fences retired. `ExternVTable` stays `PROT_READ`/`PAGE_READONLY` locked.
3. **FFI Loading & Quarantine Lane (`INFRA-001` §4†):**
   - Third-party libs load via manifest `SafeRelPath` with `RTLD_LOCAL | RTLD_NOW` (optional `DLMOPEN_NEWLM`) on POSIX and `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32` on Windows, isolating `MXCSR`/denormals/`VZEROUPPER` and `noexcept`/`catch(...)`->`AionStatus` strictly at `ExternCppNode` transitions.
   - `:effects [ffi.external]` nodes execute in `ffi_quarantine` under `ASan` + `UBSan` + `CANARY_GUARD` (`bit1`, catching intra-arena overflows) + `POISON` (`bit2`, slab-edge `PROT_NONE`, forcing `4 KiB` pages rather than `2 MiB` hugepages). **Linux ASan note:** `ASan` reserves `~16–20 TiB` virtual shadow space, so `RLIMIT_AS` is omitted; physical RAM is enforced via cgroup `memory.max` + RSS watchdog (`2 GiB`) + `ASAN_OPTIONS=hard_rss_limit_mb=2048`.

---

## 7. `RFC-011` Harmony, Diagnostics & `v0.2` Verification Gates

### 7.1 Codec, Token Budgets, Round-Trip & Deterministic Projection (`RFC-011`)
- **On-disk source & token budgets:** `C1t_cc` braced `.aion` (`@policy` multiline sorted with trailing `,\n`, zero tabs/CRLF, 2-space indent, explicit `return`, universal `::`). **Contract 1/10 budgets:** `.ain` atomic node target `150–400` BPE tokens, hard single-node cap `<= 2048` tokens (general + shadow-mirror stdin), AST depth `<= 64`, `ByteLit <= min(4096 B, 2048 tok)`.
- **MCP wire & `llguidance` budget:** `B2-obj` Draft 2020-12 `json_schema` (unconstrained `type: string` + `additionalProperties: false`, zero `prefixItems`), **Contract 2 masking latency `<= 100 us/token`**, plus post-parse `aion-ir` validation of all 20 closed `Policy` keys, `POLICY_NUMA_SCOPE_MISMATCH`, `ArenaMode`, and `RESERVED_CONTRACT_KEYS` (`68` keys). Internal IPC uses `B2`; `.aib` `Tuple-CBOR` caches open via `O_NOFOLLOW | RESOLVE_BENEATH` + `fstat` (`S_ISREG && st_nlink == 1`, `0600`) on POSIX / `FILE_FLAG_OPEN_REPARSE_POINT` on Windows.
- **Round-trip & projection determinism:** `format(parse(x)) == x` MUST hold across `C1t_cc` `.aion`, `B2-obj`/`B2` JSONL, and `.aib` `Tuple-CBOR` for `@policy`, `ArenaMode`, `Handle<T>`, and `AionEpochArena` metadata. Read-only projections (`--lang=cpp23|rust`, `--simd=*`, `--gpu=*`) MUST lower arenas and `@policy` overrides (`align_bytes`, `pad_bytes`, `hugepages_2mb`, `prefetch_dist`, `unroll`) deterministically with identical `0xA1..0xA4` hashes (Contract 7).

### 7.2 Registered `RFC-002` Contract 9 Diagnostic Codes (`12` Codes, `<= 250` UTF-8 B)
`ARENA_LIFETIME_ESCAPE`, `SLICE_MUT_ALIAS`, `LINEAR_USE_AFTER_MOVE`, `RING_SLOT_STILL_IN_FLIGHT`, `HANDLE_GEN_EXHAUSTED`, `POLICY_NUMA_SCOPE_MISMATCH`, `POLICY_CUDA_CAP_EXCEEDED`, `FFI_CROSS_CRT_FREE`, `SEND_SYNC_VIOLATION`, `STACK_CAP_EXCEEDED`, `TYPE_MISMATCH`, `RECURSIVE_NEWTYPE`. *(Companion `CONST_SLOT_MUT_OR_POW2` and `UNINITIALIZED_RETURN` are registered in `RFC-011` §6.3.)*

### 7.3 `v0.2` Verification Matrix & WSL2 Silicon Constraints
| Verification Gate | Tooling / Container Constraint | Pass Threshold |
| :--- | :--- | :--- |
| Seeded Memory-Bug Suite | `shadow_rustc` (`prlimit --as=4G`) + `ESBMC` (`prlimit --as=8589934592` / `300ms`) | `200+` alias, escape, linear-drop, `ForeignOwned`, handle-ABA, quarantine-UAF, ring-race, stack-cap, `Send`/`Sync` bugs caught (`<= 250` B JSON) |
| Shadow Latency & Sandbox | `rustc 1.101.0 -D unsafe_code -D unused_must_use -o $SHADOW_TMP/shadow.rmeta -` | Median `<= 50 ms`, hard cap `1500 ms`, `0` `unsafe`, `0` raw `rustc` leaks, out-of-band span map |
| Tier-2 Zero-`[[assume]]` | Codegen AST/C++23 audit on `:fuzz-sanitized` (`INFRA-001` §9) | `0` unproved `[[assume]]`, `__builtin_assume`, or `__restrict` (`EXIT_UNPROVED_ASSUME=41`); checks active |
| `TSan` Concurrency Stress | `clang++ -fsanitize=thread` on `:ring-dma`, `:epoch-arena`, `:slab-generational`, Quiescent Counter | `0` data races across `N in {2,3,4}` rings (`seq % 3`), immediate `free()` gen bump, & `acquire` unload drain |
| Cross-Backend FP/Arith Parity | `:scalar-oracle` vs `ESBMC`, C++23 (`-ffp-contract=off -frounding-math`), Rust, `cuda-sm120` (`--fmad=false`), `slang-spirv` | `>= 100k` edge vectors (`NaN`, `-0.0`, subnormals, `±Inf`, `fp16`/`bf16` staging, checked `u64` bump overflow) bit-exact under `:fp :strict` |
| `B2-obj` `llguidance` & Round-Trip | Draft 2020-12 `json_schema` (all 20 `Policy`/`ArenaMode`/`linear_mode` keys) + `C1t_cc`/`B2`/`B2-obj`/`.aib` | `p99 <= 100 us/token` (open per `RFC-011` §7.2); `format(parse(x)) == x` & deterministic projections |
| CPU Arena / Cache Profile | `llvm-mca -mcpu=znver4` + `libhwloc`-pinned CCD runs | Deterministic IPC/port stats; zero false-sharing regression on `pad_bytes=64` |
| GPU Ring-DMA (CUDA `sm_120`) | `nvcc -ccbin /usr/bin/g++-13 -arch=sm_120 --fmad=false` | `AION_CUDA_TEST_MEM_CAP_MB=1536` enforced; zero overwrite before fence; `N=3` wrap-safe |
| Vulkan Shader Static Check | Slang `SPIR-V` + `spirv-val` (`llvmpipe` functional) | `0` `spirv-val` errors on `SoA-32` ring staging kernels |
| Cross-CRT / FFI Quarantine | `ffi_quarantine` (`ASan`/`UBSan` + `bit1` canaries + `4 KiB` `PROT_NONE`) | `0` cross-CRT `free()`, `0` intra-arena canary violations, RSS `<= 2 GiB`, clean quiescent unload |

### 7.4 Open Questions & Deferred Companion Specs
- **Companion `#33` (`SPEC-RING-DMA-ABI`):** Exact `#[repr(C, align(128))]` ring descriptors, cache-line offsets, `N=3` wrap counter layout, `cudaEvent_t`/Vulkan timeline semaphore sync ABI, and WSL2 `cudaHostRegister` sizing limits.
- **Deferred to `RFC-003` (`T12`) & `RFC-009` (`T20`):** Tier-1 `ESBMC` initial-validity proofs for eliding `Handle<T>` checks inside mutation-free regions (`RFC-003`), and `hwloc`-pinned CCD work-stealing deque lowering (`RFC-009`).
- **Open for `kuncarous` `/approve`:** (1) Confirm `:slab-generational` default quarantine FIFO depth (`K = 0` release / `K >= 64` sanitizer / `K_max = 4096`); (2) confirm optional `HANDLE_GEN_EXHAUSTED` epoch compaction hook in `v0.5`.
