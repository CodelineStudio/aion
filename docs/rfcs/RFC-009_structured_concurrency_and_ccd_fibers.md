# RFC-009: Deterministic Structured Concurrency, `hwloc` CCD Work-Stealing Fibers & `Send`/`Sync` Shadow Verification

**Status:** Phase-A Specification (`T20`, Round 2, `pipeline:rfc`, `semver:major`, `milestone:v0.2`) — requires explicit human `/approve` from `kuncarous` after critic convergence.
**Target Crates:** `crates/aion-runtime`, `crates/aion-verify`, `crates/aion-ir`, `crates/aion-codegen-cpu`, `crates/aion-codegen-accel`, `crates/aion-mcp`.
**Contracts:** Primary concurrency & scheduler spec for **Contract 4**; enforces Contracts 1, 2, 3, 5, 6, 7, 8, 9, 10, 11.
**Upstream:** `RFC-001`, `RFC-002`, `RFC-003`, `RFC-004`, `RFC-005`, `RFC-010`, `RFC-011`, `RFC-013`, `RFC-014`, `SPEC-001`, `SPEC-002`, `INFRA-001`, `SPEC-ARM64-SVE2` (`#22`), `SPEC-GPU-HYBRID` (`#23`), `SPEC-RING-DMA-ABI` (`#33`), `SPEC-FLIGHT-RECORDER` (`#35`).

> **Executive Decision:** AION v0.2 permits **structured fork-join concurrency only** — zero detached tasks, zero raw OS thread creation inside `.aion`, and zero ambient mutexes. Parallelism runs on `libhwloc`-pinned CCD Chase-Lev work-stealing deques with caller-runs backpressure (zero hot-path allocation), thread-affine worker `:epoch-arena` isolation (`!Send + !Sync`), deterministic `a[0]`-initialized left-to-right ordered reductions under `:fp :strict`, and `rustc 1.101.0` shadow `Send`/`Sync`/linear-join verification (`-D unsafe_code -D unused_must_use`). All scheduler descriptors use plain `#[repr(C)]` `AionAbiV1` structs with packed `epoch_state` CAS admission, `pending_workers` + `AionCudaCtxGuard` quiescent teardown, and mutually-exclusive `AionDropFn` ownership matching `RFC-014` §6.3, `SPEC-RING-DMA-ABI` §2.4/§5/§7.1, and `SPEC-FLIGHT-RECORDER` §5.

---

## 1. Scope, Non-Goals & Core Invariants

1. **Strict Structured Lifetime:** Every forked fiber/task is lexically owned by a `Scope<'s>` on a single owning thread and **MUST** join (or cooperatively cancel and join) before `Scope<'s>` exits. Detached tasks, escaping scope references, and cross-thread `TaskHandle` moves are forbidden (`SCHED_SCOPE_ESCAPE`, `SCHED_TASK_ORPHANED`).
2. **Zero New Top-Level AST Kind:** Concurrency lowers existing `ForRange`, `@route`, and parallel capsule entry points through the runtime `aion_sched_*_v1` ABI, preserving `RFC-011`'s **11 top-level node kinds**, **57+1 keys**, and **20 closed `Policy` keys** (`SPEC-001` §8). Scheduler tuning lives in `policy_ext` (`0xA4`).
3. **Bit-Exact Determinism Under `:fp :strict` (Contract 3):** Parallel execution with `W = 1..256` workers MUST match single-worker (`W = 1`) `:scalar-oracle` output bit-for-bit on `:fp :strict` nodes (canonicalizing NaNs only at cross-ISA oracle boundaries per `RFC-003` §4.1). Associative tree reductions and FMA contraction are permitted **exclusively** when **both** hold (`RFC-003` §3.4/§4.2): **(a)** transitive `tier_ceil == Tier-1` with a valid `0xB1` receipt binding `u32_le(fp_reassoc_max_ulp)` (never `self_tier` alone), **and (b)** `ESBMC --floatbv` proves finiteness and non-NaN across all inputs, intermediates, and outputs.
4. **Zero Ambient Locks / Atomics in Pure `FnNode`s:** User-authored mutexes, condition variables, and raw atomics are excluded from pure `FnNode`s (`RFC-011`/`T29`). Inter-worker coordination lives exclusively in `aion-runtime`'s verified Chase-Lev deques, disjoint `SliceMut` tiling, per-scope `remaining_tasks`, and `AionRingSlotHdr.pending_workers`.
5. **Cross-DLL / Architecture Hygiene (Contract 11):** Fibers entering `ExternCppNode` or `ForeignOwned::drop_with` (`ffi.external`) pin to their current OS worker thread until return (`PINNED_FFI`). `MXCSR` (`FTZ=0, DAZ=0`) save/normalize/restore and `VZEROUPPER` execute at **both** `ExternCppNode` **and** external GPU/NPU driver transitions (`CUDA`/`Vulkan`/`IREE`; skipped between pure AION-to-AION fibers, `RFC-014` §6.2). ARM64 SVE2/SME clears `ZA`/`SM` (`PSTATE.SM == 0 && PSTATE.ZA == 0`) before any fiber yield or migration (`SPEC-ARM64-SVE2` §5).
6. **Non-Goals:** Async/await event loops, unbounded green-thread pools, lock-based STM, replacing `RFC-002` arena mechanics, `:ring-dma` descriptor ABI (`#33`), dual-cursor GPU split heuristics (`#23`), or 8 B flight-recorder ring layout (`#35`).

---

## 2. Structured Concurrency Model, Effects & Determinism

```mermaid
flowchart LR
    E["Scope Entry\n(CAS epoch_state++, scope cancel=0)"] --> P["Partition Disjoint Chunks\n(align >= max(64, pad_bytes))"]
    P --> F["Fork Tasks onto CCD Deques\n(worker-affine WorkerArena<'e>)"]
    F --> S["Chase-Lev Steal:\nLocal -> Intra-CCD -> NUMA"]
    S --> J["Work-Helping Join\n(per-scope remaining_tasks == 0)"]
    J --> R["Ordered a[0]-Init Left-to-Right Fold\n(0..K-1, :fp :strict)"]
    R --> X["Scope Exit\n(LIFO drops, epoch_state--)"]
```

### 2.1 Four Closed Structured Runtime Primitives
| Primitive | Semantics | Backpressure / Bound | Contract Law |
| :--- | :--- | :--- | :--- |
| `scope.fork_join` | Bounded fan-out over `K` tasks sharing immutable refs or disjoint mutable slices; joining thread executes **work-helping join** (pops/steals for its own `scope_id`) | `K <= max_scope_tasks (65536)`; `depth <= 16` | Every `TaskHandle` joined on owning thread before exit (deadlock-free at `W=1` & nested scopes) |
| `scope.par_chunks` | Deterministic tiling of `SliceMut<T>` aligned to `max(64, Struct.padding, Policy.pad_bytes)` with checked `u64` / `div_s` / `rem_s` / shift bounds (`RFC-003` §3.2) | Chunk bytes >= `64 B` (zero false sharing) | Pairwise disjoint (`E0499`/`E0502` proved) |
| `scope.reduce_ordered` | Each task writes its partial result to `result_ptr[task_ordinal]`; host folds **`a[0]`-initialized** left-to-right `(((a[0] op a[1]) op a[2]) ... op a[K-1])` (`K==0`: `+0.0f` add, `1.0f` mul; preserves `reduce_add([-0.0f]) == -0.0f`, `SPEC-ARM64-SVE2` §3.3 & `RFC-014` §3.2) | Single-threaded host fold after `remaining_tasks == 0` | Bit-exact vs `W=1`; tree needs transitive `tier_ceil==Tier-1` + `0xB1` + `--floatbv` finite/non-NaN |
| `scope.cancel_cooperative` | Monotonic per-scope `AionTaskDesc.cancel_ptr@56` (`0->1`, `release`) polled at explicit safepoints; distinct from global teardown `AionSchedDesc.cancel_flag` so inner early-return never cancels outer scopes | Never async-kills or unwinds live fiber | Early `return`/`?` sets inner flag, joins all live inner handles, then LIFO-drops |

### 2.2 Effect Lattice Rules Inside Concurrent Tasks (Contract 5, `RFC-003` §2)
| Closed Effect | Concurrent Fiber Rule | Required Guard / Proof |
| :--- | :--- | :--- |
| `"pure"` | Unrestricted across all CCD/NUMA workers | Zero shared mutable state |
| `"mem.arg_mut"` | Disjoint `SliceMut` chunks only (or `result_ptr[task_ordinal]`) | Shadow `rustc` `split_chunks_mut` (`SLICE_MUT_ALIAS`) |
| `"arena.alloc"` | Executing worker's affine `WorkerArena<'e>` only (`1` per worker; non-atomic cursor) | **`!Send + !Sync + !Copy`**; passed per-task frame, never captured into `FnOnce + Send` (`SEND_SYNC_VIOLATION`) |
| `"state.ephemeral"` | Worker-private scratch only; never shared across siblings | Reset on epoch boundary; banned in shared closures |
| `"device.dispatch"` | Host-enqueued via `:ring-dma` (`#33`); never inside `for_lanes` | `MXCSR`/`VZEROUPPER` at driver boundary; `pending_workers == 0` before `REDUCE` / fallback |
| `"io.fs"`, `"io.net"`, `"clock.read"` | Allowed iff `CapCtx<'e>` field is marked `cap_sync` or single-worker pinned | `--record-tape` indexes by `(epoch_seq, task_ordinal, call_ord)` |
| `"ffi.external"` | Sets `AionTaskDesc.flags.b0` (`PINNED_FFI`); applies to `ExternCppNode` **and** `ForeignOwned::drop_with` | `noexcept`/`catch(...)` + MSVC Win64 SEH (`__try`/`__except` -> `ERR_TRAPPED_EXC`), `MXCSR`/`VZEROUPPER`, `ffi_quarantine` |

- **`for_lanes` Boundary (`RFC-011`):** `for_lanes` remains strictly intra-fiber SIMD. Forking fibers, `return`/`break`/`continue`/`?`, `io.*`, `clock.read`, `device.dispatch`, or cross-lane mutable aliasing inside `for_lanes` is hard-rejected.
- **Replay Determinism Law:** Under `--record-tape` / `--replay-tape` (`RFC-003` §2.3) or `REPLAY_SERIAL` (`mode_flags.b4`), execution keys all external-effect ordinals by `(epoch_seq, task_ordinal, call_ordinal)` — **never** by arrival or steal order — guaranteeing replay parity across differing core counts and CCD layouts.

---

## 3. `hwloc` Topology Discovery, Pinning & Plain-ABI Structs

### 3.1 Boot-Time `libhwloc` Discovery, Loader Isolation & Domain Tag `0xF7`
- **Discovery Gate & Anti-Hijack Loading (Contract 11):** Inside the `<= 2 ms` boot probe (Contract 7), `aion-runtime` probes `libhwloc` (`2.10+`, `AionHostCaps.flags.bit1 = HAS_HWLOC`), mapping logical PUs -> physical cores -> L3 CCD domains -> NUMA nodes (WSL2 reference: Threadripper `7960X`, `24C/48T`, `4` CCDs × `32 MiB` L3 = `128 MiB`, `1` NUMA node, `libhwloc-dev 2.10.0`). `libhwloc` is either **system-linked** into `aion-runtime` or loaded dynamically via `.aim` `extern_libs[]` under Contract 11 isolation: `SafeRelPath`, `dlopen(path, RTLD_LOCAL | RTLD_NOW)` (optional `dlmopen(LM_ID_NEWLM, path, RTLD_LOCAL | RTLD_NOW)`) on POSIX, or fully-qualified `LoadLibraryExW(path, NULL, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32)` on Windows (`dlsym`/`GetProcAddress` per handle; never `RTLD_DEFAULT`).
- **Topology Cache Fingerprint (`0xF7`):** Optional boot topology cache hashes `BLAKE3-256(0xF7 || cbor_canonical([hwloc_ver, numa_n, ccd_n, core_n, pu_n, l3_bytes, pu_mask_le]))` — disjoint from `0xA*..0xF6` and `0xF8..0xFB` (`SPEC-EFFECT-CAP-TAPE`), zero `CRC32` (Contract 1). Cache opens via `SafeRelPath` (`O_NOFOLLOW | RESOLVE_BENEATH`, `0600`, `S_ISREG && st_nlink == 1`; Windows `FILE_FLAG_OPEN_REPARSE_POINT`).
- **Graceful Fallback:** When `HAS_HWLOC == 0`, `ccd_count = 1`, `numa_count = 1`, `hwloc_pin` degrades to `"none"`, emitting `SCHED_PIN_UNAVAILABLE` warning telemetry (`BOOT_GATE_EVENT` `kind=12` in `#35`) rather than crashing.

| `HwlocScope` (`SPEC-001` §1) | Pinning Target | Default Work-Stealing Domain | Cross-Field Law (`SPEC-001` §8) |
| :--- | :--- | :--- | :--- |
| `"none"` (`0`) | OS default scheduler | All workers (flat pool) | `numa_node` forbidden |
| `"thread"` (`1`) | 1 hardware thread (SMT PU) | Same CCD first, then NUMA | `numa_node` forbidden |
| `"core"` (`2`) | 1 physical core (no SMT sibling contention) | Same CCD first, then NUMA | `numa_node` forbidden |
| `"ccd"` (`3`) | Shared L3 cache complex (Zen 4 `32 MiB`) | Intra-CCD siblings first | Recommended default for SIMD capsules |
| `"numa"` (`4`) | Specific NUMA node (`0..63`) | Node-local CCDs; cross-NUMA disabled | `numa_node` **required** (`0..numa_count-1`) |

### 3.2 `#[repr(C, align(128))] AionSchedDesc` (`128 B`, Verified Zero-Pad ABI)
All fields are plain fixed-width integers accessed strictly via C++23 `std::atomic_ref`, C11 `_Atomic`, or Rust `AtomicU32`/`AtomicU64` (`is_always_lock_free` verified; zero `std::atomic<*>` across `.dll`/`.so`, Contract 11). Waiter futex words (`park_epoch`, `parked_count`) and per-scope `remaining_tasks` reside in `aion-runtime`'s **host-private** control block outside this `128 B` wire struct.

| Line | Off | Size | Field | Type | Atomic / Invariant |
| :---: | :---: | :---: | :--- | :--- | :--- |
| `0` | `0` | `8` | `magic` | `[u8; 8]` | Exact bytes `b"AIONSCH\0"` |
| `0` | `8` | `4` | `abi_version` | `u32` | Exact `0x0001_0000` (`AionAbiV1`) |
| `0` | `12` | `4` | `lang_epoch` | `u32` | `>= 1` (`1` under `RFC-011` Option A) |
| `0` | `16` | `4` | `worker_count` | `u32` | `1..256` (Contract 10 cap) |
| `0` | `20` | `4` | `ccd_count` | `u32` | `1..32` |
| `0` | `24` | `4` | `numa_count` | `u32` | `1..64` |
| `0` | `28` | `4` | `deque_cap` | `u32` | Power-of-2 in `64..4096` (`mask = deque_cap - 1`) |
| `0` | `32` | `4` | `mode_flags` | `u32` | `b0=HAS_HWLOC, b1=CROSS_CCD, b2=CROSS_NUMA, b3=PAR_STRICT, b4=REPLAY_SERIAL, 5..31=0` |
| `0` | `36` | `4` | `hwloc_scope` | `u32` | `0=none, 1=thread, 2=core, 3=ccd, 4=numa` |
| `0` | `40` | `8` | `epoch_state` | `u64` | `atomic_ref`: `(draining:1 << 63) \| active_epochs:63` (`RFC-014` §6.3) |
| `0` | `48` | `8` | `drop_fn_ptr` | `u64` | `AionDropFn` tied to allocating DLL/CRT (`0` if caller-owned) |
| `0` | `56` | `8` | `drop_ctx_ptr` | `u64` | Opaque `void*` paired with `drop_fn_ptr` |
| `1` | `64` | `4` | `pending_workers` | `u32` | `atomic_ref`: whole-scheduler tasks in flight (`0` before destroy/reduce) |
| `1` | `68` | `4` | `cancel_flag` | `u32` | `atomic_ref`: `b0=USER_CANCEL`, `b1=TEARDOWN_CANCEL`, `2..31=0` |
| `1` | `72` | `8` | `active_scope_gen` | `u64` | `atomic_ref`: monotonic scope sequence |
| `1` | `80` | `8` | `steal_ok` | `u64` | `atomic_ref`: successful remote steals |
| `1` | `88` | `8` | `steal_fail` | `u64` | `atomic_ref`: aborted CAS / empty steal attempts |
| `1` | `96` | `8` | `numa_steal_count` | `u64` | `atomic_ref`: cross-NUMA steal telemetry |
| `1` | `104` | `8` | `inline_fallbacks` | `u64` | `atomic_ref`: caller-runs events on full deque |
| `1` | `112` | `16` | `reserved` | `[u8; 16]` | MUST be `[0; 16]` |

### 3.3 `#[repr(C, align(64))] AionTaskDesc` (`64 B`), Mode Laws & Hygiene
`AionTaskDesc { void* fn_ptr@0; void* ctx_ptr@8; void* result_ptr@16; u64 arena_slice_len@24; u64 scope_id@32; u32 task_ordinal@40; u32 worker_pin_hint@44; u32 flags@48; u32 reserved@52; u64 cancel_ptr@56; }` (`flags`: `b0=PINNED_FFI`, `b1=PURE`, `b2=REASSOC_OK`, `b3=HAS_SVE_ZA`, `4..31=0`; `worker_pin_hint = 0xFFFF_FFFF` for any CCD worker; `reserved == 0`; `cancel_ptr@56` points to the **per-scope** cooperative cancel word, distinct from `AionSchedDesc.cancel_flag`).
- **Hard Flag / Contract Rejection Laws (Contract 3 & 6):**
  - `AionTaskDesc.flags.b2` (`REASSOC_OK = 1`) is **hard-rejected** (`FP_REASSOC_UNPROVED` / `SCHED_REDUCE_NONDET`) unless the task node has transitive `tier_ceil == Tier-1`, a valid `0xB1` receipt binding `u32_le(fp_reassoc_max_ulp)`, `0xA1` `@fp(reassociative)`, and `ESBMC --floatbv` finiteness/non-NaN proof.
  - Runtime `AionSchedDesc.mode_flags.b3` (`PAR_STRICT = 0`) can **never** override an `0xA1` `@fp(strict)` node contract (`SCHED_REDUCE_NONDET`, forcing left-to-right ordered `a[0]`-init fold).
- **Hard Static & Contract 10 DoS Bounds:** `worker_count <= 256`, `ccd_count <= 32`, `numa_count <= 64`, `deque_cap <= 4096`, `max_scope_depth <= 16`, `max_scope_tasks <= 65536`; `AST depth <= 64`, single-node token budget **`<= 2048`**, `loop unroll <= 16`, `JSONL line <= 32 KiB`, `ByteLit <= min(4096 B, 2048 tok)`. Fiber stacks honor `Policy.stack_cap_bytes` (`0..1048576`, default `65536`) bracketed by a bottom `PROT_NONE` (`PAGE_NOACCESS`) guard page (forcing `4 KiB` pages rather than `2 MiB` hugepages, matching `RFC-002` §3.1).
- **Worker Startup FP State & Yield / Migration Hygiene (Contract 11):**
  - **Worker Thread Startup:** Every newly spawned OS worker thread **MUST** initialize **x86-64 `MXCSR` (`FTZ=0, DAZ=0, RNE`)** or **ARM64 `FPCR` (`FZ=0, FZ16=0`, round-to-nearest-even)** before executing any task (matching `:fp :strict` subnormal/rounding parity).
  - **x86-64 Transitions:** Pure AION-to-AION fibers skip `VZEROUPPER`. **Both** `ExternCppNode` (incl. `ForeignOwned::drop_with`) **and** external GPU/NPU driver transitions (`CUDA`/`Vulkan`/`IREE`) save/normalize (`FTZ=0, DAZ=0`)/restore `MXCSR` and emit `VZEROUPPER` (`RFC-014` §6.2, `SPEC-RING-DMA-ABI` §7.1); `ExternCppNode` / `drop_with` also wrap `noexcept`/`catch(...)` **and** MSVC Win64 SEH (`__try`/`__except` -> `AionStatus::ERR_TRAPPED_EXC`) and pin `PINNED_FFI`.
  - **ARM64 SVE2/SME (`#22`):** Before yielding or migrating any fiber with `flags.b3` (`HAS_SVE_ZA`), execute `smstop za; smstop sm` (`PSTATE.SM == 0 && PSTATE.ZA == 0`) so worst-case `64 KiB` `ZA` lazy-save never overflows `stack_cap_bytes`. On resume, assert `svcntb() == arena.vl_bytes`.

---

## 4. Chase-Lev Work-Stealing Deques & NUMA-Tiered Steal Protocol

Each worker owns one fixed-size circular Chase-Lev deque (`deque_cap` power-of-2 in `64..4096`) aligned to `128 B`: `top` (`u64`) and `bottom` (`u64`) sit on **separate `64 B` cache lines** to isolate thief CAS traffic from owner push/pop. Buffer slots are `AionTaskDesc*` accessed **exclusively** via `std::atomic_ref<uintptr_t>` (zero non-atomic UB or `TSan` race).

### 4.1 Exact Memory Ordering, `pending_workers` Timing & Wake Barrier
- **`pending_workers` & Per-Scope Counter Timing:** Increment **both** `AionSchedDesc.pending_workers` (`acq_rel`) and the owning scope's private `remaining_tasks` (`acq_rel`) **strictly BEFORE** `push(t)` / submit (or hybrid CPU chunk dispatch), and `release`-decrement **strictly AFTER** task completion **and** the `result_ptr[task_ordinal]` write — preventing premature `pending_workers == 0` or `remaining_tasks == 0` observations during steal handoff.

| Operation | Caller | Exact Sequence (C++23 `std::atomic_ref` / Rust `AtomicU64`) | Overflow / Race Guarantee |
| :--- | :--- | :--- | :--- |
| **`push(t)`** | Owner only | `b = bot.load(relaxed)`; `tp = top.load(acquire)`; if `b == UINT64_MAX \|\| (b - tp) >= cap` -> **`inline_fallbacks++`; run `t` inline**; else `buf[b & mask].store(t, relaxed)`; `bot.store(b + 1, release)`; **`fence(seq_cst)`**; if `(pw = parked_count.load(acquire)) > 0` -> `park_epoch.fetch_add(1, release); futex_wake(min(pw, (b + 1) - tp))` | Zero heap resize; Dekker `seq_cst` barrier closes lost-wakeup; `min(pw, depth)` stops sibling starvation |
| **`pop()`** | Owner only | `b = bot.load(relaxed)`; if `b == 0` return `EMPTY`; `b -= 1`; `bot.store(b, relaxed)`; **`fence(seq_cst)`**; `tp = top.load(relaxed)`; if `tp > b` -> `bot.store(b + 1, relaxed)`, return `EMPTY`; `x = buf[b & mask].load(relaxed)`; if `tp < b` return `x`; `ok = top.CAS(tp, tp + 1, seq_cst, relaxed)`; `bot.store(b + 1, relaxed)`; return `ok ? x : EMPTY` | `b == 0` guard prevents `u64` underflow; `seq_cst` fence prevents dual owner/thief grab |
| **`steal()`** | Thieves | `tp = top.load(acquire)`; **`fence(seq_cst)`**; `b = bot.load(acquire)`; if `tp >= b` return `EMPTY`; `x = buf[tp & mask].load(acquire)`; if `top.CAS(tp, tp + 1, seq_cst, relaxed)` return `x`; else return `ABORT` | **Never dereference `x` before `CAS` succeeds:** preempted thief reading overwritten slot fails `CAS` and discards `x`; `tasks[]` stays pinned until `remaining_tasks == 0` |

### 4.2 Locality-Tiered Steal Order, Futex Parking & Hybrid GPU Handoff
1. **Tier 0 — Local LIFO:** Owner pops its own deque (`L1d`/`L2` cache hot).
2. **Tier 1 — Intra-CCD Siblings (FIFO):** Victim selected via deterministic `xorshift64` seeded by `(worker_id, epoch_seq)` among peers sharing the same L3 CCD (`32 MiB` on Zen 4).
3. **Tier 2 — Same-NUMA Cross-CCD (FIFO):** Entered only after `sched.steal_ccd_rounds` (default `2`) empty Tier-1 sweeps AND `mode_flags.b1` (`CROSS_CCD`) is set.
4. **Tier 3 — Cross-NUMA (FIFO):** Disabled when `hwloc_scope == "numa"` unless `mode_flags.b2` (`CROSS_NUMA`) is explicitly set; requires `sched.steal_numa_rounds` (default `4`) empty sweeps and increments `numa_steal_count`.
5. **Backoff & Dekker-Ordered Futex Parking:** Empty sweeps execute `pause` (x86) / `isb` (ARM64) with bounded exponential backoff (`1..backoff_max_us`, default `64 µs`). To park on host-private **`park_epoch: AtomicU32`** + **`parked_count: AtomicU32`** with zero lost wakeups: (i) record `seq = park_epoch.load(relaxed)`; (ii) `parked_count.fetch_add(1, seq_cst)` (full barrier); (iii) **re-check** all eligible victims (`top < bot`) AND `(epoch_state.load(acquire) >> 63) == 0`; (iv) if still empty and not draining, call `FUTEX_WAIT(&park_epoch, seq)` / `WaitOnAddress(&park_epoch, &seq, 4, INFINITE)`; (v) on wake/abort execute `parked_count.fetch_sub(1, release)`. Teardown sets `epoch_state.fetch_or(1ULL << 63, seq_cst)`, bumps `park_epoch.fetch_add(1, release)`, and issues `FUTEX_WAKE(INT_MAX)` / `WakeByAddressAll`.
6. **Hybrid GPU+CPU Integration (`#23`, `#33`):** CCD workers stealing CPU partitions `[cpu_lo, total)` execute `MXCSR`/`VZEROUPPER` hygiene at CUDA/driver boundaries and `release`-decrement `AionRingSlotHdr.pending_workers` (offset `88`) strictly after completing their chunk and result write. Host executes `REDUCE` (or fault fallback) strictly after `pending_workers.load(acquire) == 0`.

---

## 5. `Send`/`Sync` Shadow `rustc` Mirror & Linear-Join Semantics

Extends `RFC-002` §5.1–§5.2 using identical invocation (`rustc 1.101.0 --edition=2024 --crate-type=lib --emit=metadata --error-format=json -D unsafe_code -D unused_must_use -o "$SHADOW_TMP/shadow.rmeta" -`, `prlimit --as=4294967296`, `1500 ms` cap, out-of-band span map).

| AION Concurrency Construct | Rust Shadow Mirror Type (`-D unsafe_code`) | Traits (`Send`/`Sync`/`Copy`) | Soundness Property Proved |
| :--- | :--- | :--- | :--- |
| `Scope<'s>` | `Scope<'s>` (`PhantomData<Rc<&'s mut ()>>`) | **`!Send`, `!Sync`, `!Copy`** | Owner-pinned; prevents escaping `'s` or cross-thread detaching |
| `TaskHandle<'s, R>` | `#[must_use] TaskHandle<'s, R: Send>` (`PhantomData<Rc<&'s mut ()>>`, `PhantomData<R>`) | **`!Send`, `!Sync`, `!Copy`** | Linear & owner-pinned; sibling closures cannot steal `h1` to deadlock or break creation-order join (`R: Send` transfers result) |
| `WorkerArena<'e>` | `WorkerArena<'e>` (`PhantomData<Rc<&'e mut ()>>`, `PhantomData<Cell<()>>`): `alloc_mut<'a>(&'a mut self, n)->&'a mut [T]`; `begin_batch<'a>(&'a mut self, n)->EpochTail<'a>` + `take_mut<T>(k)->(&'a mut [T], EpochTail<'a>)`; `reset(&mut self)` | **`!Send`, `!Sync`, `!Copy`** | Strictly thread-affine (1 per worker); preserves NUMA/CCD locality & SVE2 `arena.vl_bytes`. Live `&'a mut [T]`/`EpochTail<'a>` blocks `reset(&mut self)` (`E0499`/`E0502`); task frame carved via `arena_slice_len@24` restores on return |
| `par_chunks` slice | `chunks_exact_mut` -> `&'s mut [T]` (`T: Send`) | `Send` (`T: Send`) | Pairwise non-overlapping `SliceMut` (`E0499`/`E0502` -> `SLICE_MUT_ALIAS`) |
| `CancelToken<'s>` | `#[derive(Clone, Copy)] CancelToken<'s>(&'s AtomicBool)` | `Copy + Send + Sync` | Read-only acquire poll of per-scope `cancel_ptr@56` |
| `CapCtx<'e>` (`RFC-003`) | `CapCtx<'e>` (`Sync` iff all external caps `cap_sync`) | Conditional `Sync` | Non-`Sync` capability forces single-worker pin (`E0277`) |
| `ForeignOwned<'lib, T>` | `#[must_use] ForeignOwned<'lib, T>` (`RFC-002` §5.2); consumed only via `drop_with(self, drop_fn, ctx)` (`ffi.external` + `PINNED_FFI` + SEH/MXCSR trampoline) | `Send(T:Send)`, **`!Sync`**, **`!Copy`** | Blocks concurrent `AionDropFn` or escape past `dlclose`; host trampoline keeps `'lib` epoch pinned until `pending_workers == 0` and all captured drops finish |
| Parallel fiber closure | `F: FnOnce(&mut WorkerArena<'_>, CancelToken<'s>) -> R + Send + 's` | `Send + 's` (`assert_send`/`assert_send_sync`) | Executing worker supplies its own `&mut WorkerArena`; data-race freedom across steals (`E0277`) |

- **True-Linear Early Exit & Drop Law (closing Rust's affine gap, `RFC-002` §5.1):** `aion-ir` bans `let _ = handle;`, `drop(handle)`, `forget(handle)`, and raw early `return`/`?` while any `TaskHandle<'s, R>` or `ForeignOwned<'lib, T>` is live (`SCHED_TASK_ORPHANED`). A lowered early `return`/`?` inside a `scope` MUST (1) set that scope's `cancel_ptr@56 = 1` (never outer scopes or global `cancel_flag`), (2) `join` every live `TaskHandle` in creation order (work-helping), (3) run LIFO init-guarded drops (`RFC-011` §3.1; `ForeignOwned::drop_with` under `PINNED_FFI` + SEH/MXCSR trampoline), and (4) only then return.
- **False-Sharing Audit:** `aion-ir` flags `SCHED_FALSE_SHARING_RISK` when two distinct workers' hot mutable struct fields share a `64 B` cache line (remediated by `pad_bytes=64` or `128`).
- **Tier-1 vs Tier-2 Boundary:** Shadow `rustc` proves aliasing, lifetime non-escape, linear join, and `Send`/`Sync` — **never** bounds or arithmetic overflow. Tier-2 nodes (`tier_ceil == Tier-2`, `:fuzz-sanitized`) retain `__builtin_trap()` guards and emit **zero** `[[assume]]`, `__builtin_assume`, **`__builtin_unreachable()`**, or `__restrict` (`EXIT_UNPROVED_ASSUME=41`, Contract 6, `RFC-003` §4.3).

---

## 6. `AionAbiV1` Surface, Quiescent Teardown & Contract 9 Diagnostics

```c
typedef void (*AionTaskFn)(AionTaskDesc* task);
AionStatus aion_sched_init_v1(const AionHostCaps* caps, uint32_t worker_count,
    uint32_t deque_cap, uint32_t hwloc_scope, uint32_t numa_node, uint32_t mode_flags,
    AionSchedDesc** out_desc, void** out_ctx, AionDropFn* out_drop);
AionStatus aion_sched_scope_run_v1(AionSchedDesc* desc, AionTaskDesc* tasks,
    uint64_t task_count, uint64_t max_cancel_wait_ms);
AionStatus aion_sched_worker_id_v1(const AionSchedDesc* desc, uint32_t* out_worker_id);
AionStatus aion_sched_cancel_v1(AionSchedDesc* desc);
AionStatus aion_sched_destroy_v1(AionSchedDesc* desc, void* ctx, uint64_t timeout_ms);
```

- **Cross-CRT Ownership & Mutually-Exclusive Teardown (`SPEC-RING-DMA-ABI` §7.1, `SPEC-FLIGHT-RECORDER` §5, Contract 11):** `out_desc`, `out_ctx`, and `out_drop` are mandatory (null -> `ERR_INVALID_ARG`); on **any** init error, **all three out-ptrs are zeroed**. On `AION_OK`, `drop_fn_ptr`/`drop_ctx_ptr` mirror `*out_drop`/`*out_ctx`. `aion_sched_destroy_v1(desc, ctx, timeout_ms)` verifies `ctx == (void*)(uintptr_t)desc->drop_ctx_ptr` (mismatch -> `ERR_INVALID_ARG`), drains below, joins OS worker threads, and releases each allocating-DLL slab via `drop_fn(ctx, ptr, exact_size, exact_align)` (`desc` + deques `align=128`; worker arena/stack slabs at their allocated `(size, align)` — never mismatched CRT `free()`). Once `aion_sched_destroy_v1` returns `AION_OK`, `ForeignOwned` **MUST suppress** calling `*out_drop` on `desc` (zero cross-CRT double-free).
- **Quiescent Drain Protocol (`RFC-014` §6.3, `SPEC-RING-DMA-ABI` §2.4 & §5):** Host dispatch trampolines admit scopes/capsules using a **CAS loop** on `epoch_state` rejecting bit 63 `draining == 1` with `ERR_EPOCH_MISMATCH` (`7`) **before** incrementing `active_epochs` (never an unconditional `fetch_add` that leaks `+1` on reject; equivalent `seq_cst` increment-then-recheck must execute `fetch_sub(1, release)` on rejection) and execute `fetch_sub(1, release)` strictly **after** callee return (never inside callee `__exit:`). Every DLL `'lib` captured by a fiber keeps its own host-trampoline epoch counter pinned until `pending_workers == 0` and all captured `ForeignOwned` drops complete. `aion_sched_destroy_v1` acquires `reg_mu` as needed for attached rings, executes `epoch_state.fetch_or(1ULL << 63, seq_cst)`, sets `TEARDOWN_CANCEL` (`cancel_flag.fetch_or(2u, release)` — never clobbering `b0=USER_CANCEL`), bumps `park_epoch` and wakes all parked workers, and waits until **`(epoch_state & ~(1ULL << 63)) == 0 && pending_workers == 0 && g->cuda_ops_in_flight == 0 && g->resetting == 0`** (where `g = aion_cuda_ctx_guard_v1()` process singleton, plus per-ring `ring_cuda_ops_in_flight == 0` for attached rings). **On timeout:** atomically clear `draining` via **`epoch_state.fetch_and(~(1ULL << 63), release)`** and clear only `TEARDOWN_CANCEL` via **`cancel_flag.fetch_and(~2u, release)`** (so a surviving scheduler is never poisoned), returning `ERR_TRAPPED_EXC` (`4`, diag `SCHED_QUIESCE_TIMEOUT`) **without freeing** workers or arenas.
- **Flight Recorder Integration (`#35`):** Emits `HOT_SWAP_DRAIN` (`kind=10`), `MEM_CAP_HIT` (`kind=11`), `BOOT_GATE_EVENT` (`kind=12`), and `LINEAR_ERR` (`kind=14`) stamped with `thread_tag = worker_id` (`ts_delta12 = 0` when `RECORD_CLOCK == 0`).
- **Error-Wall Normalization & 4-Step Trim (`INFRA-001` §10, `RFC-005` §5.1, `SPEC-002` §6):** **Every** scheduler verification-gate failure — shadow `rustc`, **`clang++` (`TSan`), `ESBMC`, `slangc`/`spirv-val`, `nvcc`, and `libFuzzer`** — MUST normalize to compact sorted-key **`<= 250`-UTF-8-byte/token Contract 9 JSON** via a catch-all mapping with **zero raw compiler/tool stderr leakage** or host paths. While `len(raw_utf8) > 250`: **(1)** clear `minimal_counterexample_inputs` to `{}`; **(2)** char-boundary-safe truncate `node_id <= 16 B`; **(3)** truncate `suggested_ast_repair_op <= 16 B`; **(4)** truncate `node_id <= 8 B` and drop all optional keys (`assert!(len <= 250)`).
- **Registered `RFC-009` Diagnostics (`8` new + `6` reused from `RFC-002`, `<= 250` UTF-8 B, exact 5-field schema):**
  - *Reused:* `SEND_SYNC_VIOLATION`, `SLICE_MUT_ALIAS`, `LINEAR_USE_AFTER_MOVE`, `ARENA_LIFETIME_ESCAPE`, `POLICY_NUMA_SCOPE_MISMATCH`, `STACK_CAP_EXCEEDED`.
  - *New:* `SCHED_BAD_ABI`, `SCHED_CAP_EXCEEDED`, `SCHED_SCOPE_ESCAPE`, `SCHED_TASK_ORPHANED`, `SCHED_QUIESCE_TIMEOUT`, `SCHED_PIN_UNAVAILABLE`, `SCHED_FALSE_SHARING_RISK`, `SCHED_REDUCE_NONDET`.

```json
{"error_code":"SCHED_BAD_ABI","minimal_counterexample_inputs":{"deque_cap":100,"w":2},"node_id":"sched.init","suggested_ast_repair_op":"set_pow2_deque","violated_clause_idx":0}
{"error_code":"SCHED_CAP_EXCEEDED","minimal_counterexample_inputs":{"max":256,"req":512},"node_id":"sched.init","suggested_ast_repair_op":"clamp_worker_cap","violated_clause_idx":0}
{"error_code":"SCHED_SCOPE_ESCAPE","minimal_counterexample_inputs":{"scope":7,"task":3},"node_id":"sim.step#a1b2","suggested_ast_repair_op":"copy_out_or_slab","violated_clause_idx":1}
{"error_code":"SCHED_TASK_ORPHANED","minimal_counterexample_inputs":{"live":2,"op":"ret"},"node_id":"sim.step#a1b2","suggested_ast_repair_op":"join_before_exit","violated_clause_idx":1}
{"error_code":"SCHED_QUIESCE_TIMEOUT","minimal_counterexample_inputs":{"ms":1000,"pend":3},"node_id":"sched.destroy","suggested_ast_repair_op":"check_stalled_ffi","violated_clause_idx":2}
{"error_code":"SCHED_PIN_UNAVAILABLE","minimal_counterexample_inputs":{"node":4,"nodes":1},"node_id":"sched.init","suggested_ast_repair_op":"fallback_ccd_scope","violated_clause_idx":0}
{"error_code":"SCHED_FALSE_SHARING_RISK","minimal_counterexample_inputs":{"line":64,"off":32},"node_id":"sim.state#c3d4","suggested_ast_repair_op":"set_pad_bytes_64","violated_clause_idx":0}
{"error_code":"SCHED_REDUCE_NONDET","minimal_counterexample_inputs":{"fp":"strict","op":"tree"},"node_id":"sim.sum#e5f6","suggested_ast_repair_op":"use_ordered_fold","violated_clause_idx":1}
```
*(Verified lengths: `176, 181, 183, 185, 187, 185, 190, 190 B`; sorted compact keys, `repair_op <= 18 B` / trim cap `16 B`, zero raw compiler walls or host paths.)*

---

## 7. `RFC-011` Harmony, Projections, `v0.2` Verification Gates & Open Decisions

- **Codec, `policy_ext`, Round-Trip & Projection Determinism (`RFC-011`, `RFC-002` §7.1, Contracts 1/2/7/10):** Canonical `.aion` stays `C1t_cc` (2-space indent, zero tabs/CRLF, trailing `,\n` on multiline `@policy`, universal `::`, explicit `return`, `break`/`continue`/`?` banned in `for_lanes`). MCP uses `B2-obj` relaxed-string `json_schema` (`additionalProperties: false`, `p99 <= 100 µs/tok`) + post-parse `aion-ir` checks. `.aib` `Tuple-CBOR` caches open via `SafeRelPath`; `ByteLit <= min(4096 B, 2048 tok)`. Closed `Policy` stays **20 keys**; optional scheduler overrides live in **`policy_ext` (`0xA4`)**: `"sched.cross_ccd_steal"` (`jbool`), `"sched.steal_ccd_rounds"` (`1..16`), `"sched.steal_numa_rounds"` (`1..16`), `"sched.backoff_max_us"` (`1..1000`). Topology cache uses domain tag **`0xF7`**. **`format(parse(x)) == x` round-trip idempotence** MUST hold across `C1t_cc` `.aion`, `B2-obj`/`B2` JSONL, and `.aib` `Tuple-CBOR` (including `policy_ext` `sched.*` overrides and `0xF7` topology cache CBOR records). Deterministic, `#line`-annotated read-only human projections (`--lang=cpp23|rust`, `--simd=*`, `--gpu=*`) MUST lower `scope.fork_join`, `scope.par_chunks`, `scope.reduce_ordered`, `scope.cancel_cooperative`, and `sched.*` overrides with unchanged `0xA1..0xA4` hashes (`project(parse(x), opts) == project(parse(format(parse(x))), opts)`).
- **Pre-Verified Check Artifacts:** Plain-ABI `AionSchedDesc` (`128/128`, all `offsetof` exact), `AionTaskDesc` (`64/64`), and `atomic_ref<u32|u64|i64>::is_always_lock_free` passed `clang++ 23.1.8 -std=c++23 -Wall -Wextra -Werror`. Positive & negative `Send`/`Sync`/`Copy` marker proofs (`Scope` `!Send+!Sync+!Copy`, `TaskHandle` `!Send+!Sync+!Copy`, `WorkerArena` `!Send+!Sync+!Copy`, `CancelToken` `Copy+Send+Sync`) and `WorkerArena` `alloc_mut`/`begin_batch`/`take_mut`/`reset` borrow-blocking passed `rustc 1.101.0 --edition=2024 -D unsafe_code -D unused_must_use`.

| Verification Gate | Exact Tooling / Container Constraint | Pass Threshold |
| :--- | :--- | :--- |
| Chase-Lev & Drain `TSan` | `clang++ 23.1.8 -std=c++23 -O2 -fsanitize=thread` (`24` workers, `cap=64`, `1M` tasks + concurrent `destroy`/timeout/futex-park stress) | `0` data races, `0` dropped/duplicate tasks, `0` lost wakeups, `0` deref-before-CAS |
| `ESBMC` Deque, Index & FP | `env -i PATH=... TMPDIR=... TZ=UTC LC_ALL=C.UTF-8 SOURCE_DATE_EPOCH=1704067200 prlimit --as=8589934592 --cpu=1 --nofile=128 --core=0 --fsize=67108864 -- timeout -k 0.05s 0.30s esbmc --binary <cap.goto> --bitwuzla --floatbv --overflow-check --unsigned-overflow-check` | `0` `u64` wrap/underflow (`b==0`, `UINT64_MAX`, `b-tp==cap`); checked `div_s`/`rem_s` (`INT_MIN % -1`)/shift (`amt>=W`) trap parity (`RFC-003` §3.2) for `par_chunks` & `result_ptr[task_ordinal]`; finite non-NaN for `REASSOC_OK` |
| Shadow `Send`/`Sync` Suite | `rustc 1.101.0 --edition=2024 -D unsafe_code -D unused_must_use` (`$SHADOW_TMP`, `--as=4 GiB`, `1500 ms`) | `100%` catch of moved `WorkerArena`/`TaskHandle`, shared `&WorkerArena`, escaped `Scope`, orphaned linear token, non-`Sync` `CapCtx` |
| `:fp :strict` Parity | `W=1` vs `W=48` on Threadripper `7960X` (`NaN`, `-0.0`, subnormals, `±Inf`, `K==0`, `[-0.0f]`) | Bit-exact `memcmp == 0` across `100k` shuffled steal orders (`reduce_add([-0.0f]) == -0.0f`) |
| `llvm-mca` + `libhwloc` | `llvm-mca -mcpu=znver4` + `libhwloc 2.10` CCD-pinned batch run | Zero false-sharing regression on `pad_bytes=64`; Tier-1 intra-CCD steal >= `90%` |
| Tier-2 Zero-`[[assume]]` | `INFRA-001` §9 codegen audit on `:fuzz-sanitized` | `0` unproved `[[assume]]`/`__builtin_assume`/`__builtin_unreachable()`/`__restrict` (`EXIT_UNPROVED_ASSUME=41`) |
| Hybrid GPU+CPU (`sm_120`) | `nvcc -ccbin /usr/bin/g++-13 -arch=sm_120 --fmad=false --ftz=false --prec-div=true --prec-sqrt=true` (`AION_CUDA_TEST_MEM_CAP_MB=1536`) | `pending_workers == 0` & `AionCudaCtxGuard` checked before `REDUCE`; `0` overwritten ring slots |
| Vulkan / ARM64 / FFI | `spirv-val` (`llvmpipe`); QEMU `aarch64` (`smstop za`/`smstop sm`, `FPCR FZ=0,FZ16=0`); `ffi_quarantine` (`ASan`/`UBSan` + `CANARY_GUARD` + `PROT_NONE` slab-edge guards, `--as=unlimited`, `2 GiB` RSS watchdog / `hard_rss_limit_mb=2048`, `5s` CPU / `10s` wall / `--nofile=64 --core=0 --fsize=16 MiB`, `INFRA-001` §4†) | `0` `spirv-val` errs; `PSTATE.SM==0 && ZA==0` on yield; `PINNED_FFI`, SEH/`catch(...)`, `MXCSR`/`VZEROUPPER` & `ForeignOwned::drop_with` hygiene verified |

- **Open Decisions for `kuncarous` `/approve`:** (1) Register domain tag `0xF7` (topology cache) and the 8 `SCHED_*` diagnostic codes in `docs/00_MASTER_CONTRACTS.md` Contract 1/9; (2) confirm default `deque_cap = 1024` (vs `4096`) and `sched.cross_ccd_steal = true` under `hwloc_scope = "ccd"`; (3) confirm `SCHED_FALSE_SHARING_RISK` as hard error in `audit`/`build` vs warning in exploratory mode.
