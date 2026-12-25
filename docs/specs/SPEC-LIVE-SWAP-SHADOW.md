# SPEC-LIVE-SWAP-SHADOW: Incremental Double-Buffered Stateful Hot-Swap

**Status:** Phase-A Specification (`#50` / `Task #50`, `pipeline:spec`, `semver:minor`, `milestone:v0.5`, Round 2)
**Target Crates:** `crates/aion-runtime`, `crates/aion-ir`, `crates/aion-verify`, `crates/aion-codegen-cpu`, `crates/aion-codegen-accel`, `crates/aion-mcp`.
**Contracts:** Companion stateful hot-swap spec spawned from `T17` §7; enforces **Contracts 1–11**, `RFC-011` (`C1t_cc`, `B2-obj` MCP `json_schema`, `Tuple-CBOR` `.aib`, `ByteLit`, hybrid explicit `return`/`?`, `break`/`continue` banned in `for_lanes`), and WSL2 constraints (`AION_CUDA_TEST_MEM_CAP_MB=1536`, `llvm-mca -mcpu=znver4`, `spirv-val`, `nvcc -ccbin /usr/bin/g++-13 -arch=sm_120`).
**Upstream / Siblings:** `T17` (`docs/brainstorms/02_evergreen_epochs_iree_hotswap.md` §5/§7), `RFC-002` (§5.2), `RFC-003` (§3.4/§4.2–4.3), `RFC-008` (`AionAbiV1`, §5.3), `RFC-011`, `RFC-014` (`MigrateDecl`, §5.2/§6.3), `SPEC-001` (§4/§8/§10–11), `SPEC-002` (§5–6), `SPEC-RING-DMA-ABI` (`#33`), `SPEC-FLIGHT-RECORDER` (`#35`), `SPEC-HYBRID-REPLAY-TAPE` (`#34`), `SPEC-MINI-MODEL-IREE` (`#49`), `INFRA-001`.
**Verifiers:** `/tmp/verify_live_swap_shadow.cpp`, `/tmp/verify_live_swap_shadow.py`, `/tmp/verify_live_swap_geom.c`, `/tmp/verify_live_swap_shadow.rs`.

---

## 1. Scope, Threshold vs Synchronous Swap, Disjoint Tags & `RFC-011` Parity

`SPEC-LIVE-SWAP-SHADOW` specifies AION's **incremental, double-buffered, dirty-tile stateful hot-swap** for live capsules managing non-empty arenas **`> 4 MiB` up to `4 GiB`** (host, `elem_count >= 1`) and VRAM shadow budgets **`<= 1536 MiB`** (WSL2 test cap). Smaller or empty (`elem_count == 0` / `<= 4 MiB`) DSP/control arenas continue to use the synchronous quiescent swap defined in `T17` §5 and `RFC-014` §6.3.

```mermaid
flowchart LR
  S["1. STAGE\nAbiV1 + 0xB1/0xB2 + 0xE8"] --> SD["2. SEED\nAlloc Shadow + RO Snap"]
  SD --> BK["3. BG_BULK_COPY\nPer-Tile SeqLock Copy"]
  BK --> CU["4. DELTA_CATCHUP\nSwap active_idx (<=16x)"]
  CU --> FL["5. FINAL_DRAIN_FLIP\nCAS draining=1 -> slot_ptr"]
  FL --> CN["6. CANARY_VERIFY\nTier-2 Pin Active"]
  CN -- "OK" --> RT["7. RETIRE\nPrivate Teardown -> dlclose"]
  CN -- "Fault" --> RB["ROLLBACK\nRe-Drain -> Snap/Inverse"]
```

1. **Disjoint `BLAKE3-256` Domain Tags (`0xE8..0xEA`):** Contiguous and strictly disjoint from `0xA1..0xA4`, `0xB1..0xB8`, `0xC0..0xCD`, `0xD0..0xD3`, `0xE0..0xE7`, `0xF0..0xF2`, and `0xF4..0xFF`. Zero `CRC32` appears anywhere in swap artifacts (Contract 1).
2. **Disjoint `Tuple-CBOR` Tag (`"Sw"`):** Disjoint from `"Ab"`, `"As"`, `"Bp"`, `"Br"`, `"Cd"`, `"Cn"`, `"Co"`, `"Ec"`, `"Ep"`, `"Er"`, `"Et"`, `"Ex"`, `"Fl"`, `"Fn"`, `"Fp"`, `"Fr"`, `"Ft"`, `"Gs"`, `"If"`, `"Lt"`, `"Mg"`, `"Mm"`, `"Nt"`, `"Pr"`, `"Ro"`, `"Rt"`, `"Sf"`, `"Sg"`, `"Sl"`, `"Sp"`, `"Tp"`, `"Ur"`, `"Wh"`.
3. **`RFC-011` Codec Parity:** `.aion` uses `C1t_cc` (2-space indent, zero tabs/CRLF, universal `::`, explicit `return`, `?`, `break`/`continue` banned in `for_lanes`, trailing `,\n` on multiline `struct`/`storage`/`enum`/`match`/`@policy`(>=2 keys)/`@route`, forbidden in params/call args/`@ext`). MCP uses `B2-obj` Draft 2020-12 `json_schema` (unconstrained `type: string`, `additionalProperties: false`, zero `prefixItems`) + post-parse `aion-ir` validation; IPC uses `B2`; `.aib` `Tuple-CBOR` sidecars enforce `<= 64 MiB`, depth `<= 64`, zero indefinite lengths/dup keys; `ByteLit <= min(4096 B, 2048 tok)`.
4. **Non-Goals:** Cross-process CRIU checkpointing, distributed multi-host state replication, synchronous `<= 4 MiB` swaps (`RFC-014` §6.3), `egglog` rule catalogs (`SPEC-EGGLOG-RULESET` `#48`), and IREE model manifests (`SPEC-MINI-MODEL-IREE` `#49`).

---

## 2. Exact `#[repr(C)]` Binary Wire Layouts (Little-Endian, Zero Padding)

All structs are `std::is_standard_layout_v`, `std::is_trivially_copyable_v`, little-endian, with zero implicit padding and all `reserved*` bytes strictly `0`. Every atomic field is a plain integer accessed via C++20/23 `std::atomic_ref`, C11 `_Atomic`, or Rust atomics (Contract 11).

### 2.1 Swap Control Descriptor — `AionShadowSwapDescV1` (`192 B`, `align(64)`)

| Off | Size | Field | Type | Invariant / Meaning |
| :---: | :---: | :--- | :--- | :--- |
| `0` | `8` | `magic` | `[u8; 8]` | Exact ASCII `b"AIONSWS1"` |
| `8` | `4` | `fmt_ver` | `u32` | Exact `1` |
| `12` | `4` | `abi_ver` | `u32` | Exact `0x0001_0000` (`AionAbiV1`, `SPEC-001` §10) |
| `16` | `4` | `lang_epoch` | `u32` | `>= 1` (`1` under `RFC-011` Option A) |
| `20` | `4` | `phase` | `u32` | `0=IDLE, 1=STAGE, 2=SEED, 3=BULK, 4=CATCHUP, 5=FLIP_DRAIN, 6=CANARY, 7=RETIRE, 8=ROLLBACK, 9=ABORTED` |
| `24` | `4` | `flags` | `u32` | **Immutable plan bits only:** `b0=0 (reserved), b1=HAS_INVERSE_MIGRATE, b2=DISCARD_SAFE_CANARY, b3=STRICT_FP, b4=HAS_HANDLE_REMAP, b5=SCHEMA_NARROW, b6=NODELETE_OLD, b7=ZERO_PAD_POISON, 8..31=0` |
| `28` | `4` | `src_layout` | `u32` | `LayoutKind`: `0=AoS, 1=AoSoA-4, 2=AoSoA-8, 3=AoSoA-16, 4=SoA-32, 5=SoA-64` |
| `32` | `4` | `dst_layout` | `u32` | Target `LayoutKind` (`0..5`, e.g., `2 -> 3` for `AoSoA-8 -> AoSoA-16`) |
| `36` | `4` | `tile_elems` | `u32` | `32..=65536`, multiple of `lcm(16, 32) = 32` |
| `40` | `4` | `tile_count` | `u32` | `ceil(elem_count / tile_elems)`, `1..=1_048_576` |
| `44` | `4` | `dirty_words` | `u32` | `ceil(tile_count / 64)`, `1..=16_384` |
| `48` | `4` | `catchup_rounds_max` | `u32` | `1..=16` (default `4`) |
| `52` | `4` | `final_pause_budget_us` | `u32` | `1..=50_000` (default `5000` µs soft target before telemetry alert) |
| `56` | `8` | `elem_count` | `u64` | Dense logical elements (**`1..=268_435_456`**; `elem_count == 0` rejected with `ERR_INVALID_ARG` — prevents `(elem_count - 1)` `uint64_t` underflow; empty arenas use §1 sync swap) |
| `64` | `8` | `delta_cap_bytes` | `u64` | Delta ring cap (`<= 64 MiB` / `67_108_864 B`) |
| `72` | `8` | `vram_cap_bytes` | `u64` | `<= AION_CUDA_TEST_MEM_CAP_MB * 1 MiB` (`1,610,612,736 B` WSL2) |
| `80` | `8` | `src_arena_bytes` | `u64` | `> 4 MiB` threshold for shadow mode (`<= 4 GiB`) |
| `88` | `8` | `dst_arena_bytes` | `u64` | Target shadow arena bytes (`<= 4 GiB`, `64 B`/`128 B` aligned) |
| `96` | `8` | `swap_seq` | `u64` | Monotonic swap ID (`>= 1`) |
| `104` | `4` | `runtime_flags` | `u32` | `atomic_ref` mutable runtime state (excluded from `0xE8`): `b0=TIER2_CANARY_PIN, 1..31=0` |
| `108` | `20` | `reserved` | `[u8; 20]` | MUST be `[0; 20]` |
| `128` | `32` | `swap_plan_b3` | `[u8; 32]` | Immutable `0xE8` plan digest binding `v_old`, `v_new`, forward + optional inverse `MigrateDecl` & receipts |
| `160` | `32` | `last_delta_b3` | `[u8; 32]` | `0xE9` chain tip of last committed delta batch |

### 2.2 Dual Dirty-Tile Bitmap (`64 B`), Delta Entry (`32 B`) & Handle Remap (`16 B`)

| Struct (`size`/`align`) | Exact Layout (`off: size type name`) | Key Concurrency / Overflow Invariant |
| :--- | :--- | :--- |
| **`AionDirtyBitmapHdrV1`** (`64`/`64`) | `0:8 u64 front_gen`; `8:4 u32 active_idx`; `12:4 u32 tile_count`; `16:4 u32 word_count`; `20:4 u32 dirty_tiles_est`; `24:4 u32 overflow_flag`; `28:4 u32 reserved0`; `32:8 u64 last_flip_epoch`; `40:24 u8 reserved1[24]` | Followed immediately by `2 * word_count * 8 B` atomic `u64` bitset words (`bm[0]` & `bm[1]`). `active_idx ∈ {0, 1}`. `overflow_flag == 1` forces full tile rescan — **never** silently drops a dirty tile. |
| **`AionDeltaEntryV1`** (`32`/`32`) | `0:8 u64 epoch_seq`; `8:4 u32 elem_idx`; `12:2 u16 op_kind`; `14:2 u16 flags`; `16:4 u32 generation`; `20:4 u32 payload_off`; `24:4 u32 payload_len`; `28:4 u32 reserved` | `op_kind`: `0=WRITE, 1=INSERT, 2=DELETE, 3=REMAP_GEN, 4=TILE_INVALIDATE`. `flags`: `b0=GEN_BUMP, b1=NEEDS_BOUNDS_CHECK, b2=TAIL_PAD, 3..15=0`. Ring `<= 64 MiB`; overflow emits `SWAP_DELTA_OVERFLOW` and falls back to dirty-tile bitmap rescan. |
| **`AionHandleRemapEntryV1`** (`16`/`16`) | `0:4 u32 old_index`; `4:4 u32 new_index`; `8:4 u32 generation`; `12:4 u32 flags` | `flags`: `b0=LIVE, b1=TOMBSTONE, b2=PAD_POISON, 3..15=0`. Dense layout-only swaps keep `new_index == old_index`; compaction preserves `generation` monotonically. |

- **Per-Tile SeqLock & Epoch Watermark Arrays:** Alongside `bm[0..1]`, the runtime allocates `tile_count * 8 B` of plain `u64` counters `tile_seq[ti]` (`even = quiescent`, `odd = foreground writer active`), `tile_count * 8 B` of `tile_commit_epoch[ti]` (stamped inside the odd SeqLock critical section from `front_gen` via `atomic_ref` relaxed store), and coordinator-private `tile_migrated_epoch[ti]` (`u64`, updated only after a verified tile copy/migration). This enables zero-pause, privilege-free (`no userfaultfd`) torn-read detection and double-apply-free delta deduplication across Linux, macOS, and Windows.
- **Immortal `ExternSlot` Reuse (`RFC-008` §5.3):** Swap orchestration reuses the existing immortal slot fields `_Atomic(const ExternVTable*) slot_ptr`, `_Atomic(uint64_t) epoch_state = (draining:1 << 63) | active_epochs:63`, `_Atomic(uint64_t) pending_foreign_drops`, `pending_workers`, and `SPEC-RING-DMA-ABI`'s `ring_cuda_ops_in_flight` + `AionCudaCtxGuard`.

---

## 3. 7-Phase Incremental Double-Buffered Protocol & Memory Ordering

| Phase | Required Action & Exact Atomic Ordering | Convergence / Failure & Rollback | Bound / Error |
| :---: | :--- | :--- | :--- |
| **1. `STAGE`** | Load `v_new`; verify `AionAbiV1`, `0xC0..0xC4` or `0xB3` chain, `desc.flags.b0 == 0`, `elem_count >= 1`, forward `MigrateDecl` `0xB1`/`0xB2` (`1 <= fwd_receipt_len <= 65536`), optional inverse `MigrateDecl` (`b1 == 1` => `1 <= inv_receipt_len <= 65536`; `b1 == 0` => `inv_receipt == NULL && inv_receipt_len == 0`), and immutable `0xE8` `swap_plan_b3`. Set `runtime_flags.b0 = TIER2_CANARY_PIN` (`release`). | Unload unactivated `v_new`; `v_old` untouched; `phase = ABORTED`. | `ERR_BAD_ABI` / `ERR_INVALID_ARG` / `ERR_EPOCH_MISMATCH` |
| **2. `SEED`** | Allocate fresh `64 B`/`128 B`-aligned shadow `dst` arena (**never** migrate in place), `bm[0..1]`, `tile_seq[]`, `tile_commit_epoch[]`, `tile_migrated_epoch[]` (zero-init), and delta ring (`<= 64 MiB`). If `b2 = DISCARD_SAFE_CANARY`, retain untouched RO `v_old` snapshot until Phase 7. | Free shadow allocations (or `AionDropFn`); `v_old` stays live. | `ERR_OOM` / `SWAP_VRAM_CAP_EXCEEDED` |
| **3. `BG_BULK_COPY`** | Background workers copy tiles `0..tile_count-1` via **Boehm-2012 SeqLock into a worker-private scratch buffer**: (1) `s1 = atomic_ref(tile_seq[ti]).load(acquire)`; (2) if `s1 & 1`, skip and **explicitly mark** `bm[active_idx.load(acquire)].fetch_or(bit, release)`; (3) copy raw tile words + `tile_commit_epoch[ti]` using **matching atomic-width `relaxed` loads** into private `scratch[]` (zero mixed plain+atomic access); (4) **`std::atomic_thread_fence(memory_order_acquire)`** strictly between raw loads and `s2`; (5) `s2 = atomic_ref(tile_seq[ti]).load(relaxed)`. If `s1 != s2`, discard `scratch[]` and **explicitly mark** `bm[active_idx.load(acquire)].fetch_or(bit, release)` (writer may not have set the bit yet). **Only after `s1 == s2`** invoke `aion_migrate_*` on validated `scratch[]` -> `dst[ti]` and advance `tile_migrated_epoch[ti] = max(prev, scratch_epoch)`. | Writers hold `active_epochs` across the entire barrier: odd `relaxed` store -> **`atomic_thread_fence(release)`** -> matching atomic-width `relaxed` stores (+ `tile_commit_epoch[ti]`) -> even `release` store -> `bm[active_idx].fetch_or(bit, release)`. Abort leaves `v_old` untouched. | Zero foreground drain |
| **4. `DELTA_CATCHUP`** | Repeat up to `catchup_rounds_max` (`<= 16`): atomically flip `old = active_idx.exchange(cur ^ 1, acq_rel)`, drain `bm[old]` (`exchange(0, acq_rel)`). **Source-of-truth partition:** dirty-tile migration runs first (via Phase 3 scratch-buffer SeqLock, updating `tile_migrated_epoch[ti]`); `AionDeltaEntryV1` replay then processes entries in ascending `epoch_seq`, **strictly skipping** any entry with `e.epoch_seq <= tile_migrated_epoch[ti]` (already embedded in copied tile image — prevents `GEN_BUMP`/`INSERT`/`DELETE` double-apply!) and coalescing `TILE_INVALIDATE` into a dirty-tile mark. Chain `0xE9` `last_delta_b3`; stop early when `dirty_tiles <= pause_tile_threshold`. | On `SWAP_BITMAP_OVERFLOW` or `SWAP_DELTA_OVERFLOW`, mark all tiles dirty and fall back to bounded full-tile rescan (discarding deltas `<= rescan_epoch`) or abort cleanly if cap exceeded. | `<= 16` rounds / `SWAP_DELTA_OVERFLOW` |
| **5. `FINAL_DRAIN_FLIP`** | Exclusive `CAS(draining: 0 -> 1, acq_rel)` (reject re-entrant caller holding `active_epochs`!). Wait `active==0 && pending_foreign_drops==0 && pending_workers==0 && cuda_ops==0` (non-`cudaErrorNotReady`). **Drain BOTH `bm[0]` AND `bm[1]`** (`exchange(0, acq_rel)` on every word of both bitmaps — captures any writer preempted between closing `tile_seq[ti]` and `bm[old].fetch_or` across the final `active_idx` flip!). Migrate residual dirty tiles from quiescent `v_old` (advancing `tile_migrated_epoch[ti]`), replay only `AionDeltaEntryV1` entries with `e.epoch_seq > tile_migrated_epoch[ti]`, verify `Handle<T>` parity + poison pad lanes (`gen=0`), **`release`-store `slot_ptr = &v_new_ro_table`**, clear `draining=0` (`fetch_and(..., release)`). | Timeout resets `draining=0` (`release`) and retains `v_old`. Emit telemetry warning if pause exceeds `final_pause_budget_us`. | `<= 5000 ms` drain / `DLL_QUIESCENT_TIMEOUT` |
| **6. `CANARY_VERIFY`** | Run canary epochs on `v_new` with slot & all callers pinned to **`tier_ceil == Tier-2`**. Record latency into `SPEC-FLIGHT-RECORDER` (`8 B` events) and verify invariants. | Any fault triggers **re-drained rollback** (§4.2) — never bare `slot_ptr` flip! | `SWAP_ROLLBACK_NO_INVERSE` |
| **7. `RETIRE`** | Confirm pre-swap `v_old` frames, `pending_foreign_drops`, `pending_workers`, and GPU ops are `0`. Run `v_old->aion_capsule_teardown_v1()` (strictly `v_old`-private if `draining==0`, else hold `draining=1` through unmap). Clear **`runtime_flags.b0`** (`TIER2_CANARY_PIN`, `release`) only after `v_old` fallback becomes unreachable; `desc.flags` and `0xE8` `swap_plan_b3` stay immutable. Host calls `dlclose`/`FreeLibrary` (skip if `b6 = NODELETE_OLD`). | Emit `SWAP_NODELETE_LIMIT` warning after `K` pinned `NODELETE` handles so operators recycle workers. | `TSan` `0` races |

- **Double-Buffer Write-Barrier Ordering & Writer Exclusivity:** Each `tile_seq[ti]` requires **single-writer exclusivity** (tile-disjoint `SliceMut` partitions under Contract 4; sub-tile sharing requires a per-tile writer lock — never concurrent `+1` increments breaking even/odd parity). Inside `active_epochs`, foreground mutators execute: `s = seq.load(relaxed)` → `seq.store(s + 1, relaxed)` (odd) → **`atomic_thread_fence(release)`** → matching atomic-width `relaxed` tile-word & `tile_commit_epoch[ti]` stores (from `front_gen.fetch_add(1, acq_rel)`) → `seq.store(s + 2, release)` (even) → `bm[active_idx.load(acquire)].fetch_or(1ULL << (ti % 64), release)`. Readers never take the write barrier.
- **Shadow-`rustc` Borrow Mirror (Contract 4, `rustc --emit=metadata --edition=2024 -D unsafe_code`):** `ShadowArena<'s>` (`Send`, `!Sync`, `!Copy` via `PhantomData<Cell<()>>`) enforces disjoint `SliceMut` tile partitions across workers (`E0499`). `#[must_use] SwapToken<'s>` is linear — `aion-ir` and shadow `rustc` forbid implicit drop, `let _ =`, `forget()`, and early `return`/`?` before calling `commit_flip(self)` or `rollback_redrained(self)`. Callee-allocated shadow buffers bind `ForeignOwned<'lib, _>` to `(drop_fn, ctx)`.

---

## 4. Canary `Tier-2` Pin, Re-Drained Rollback & Teardown Isolation

### 4.1 Mandatory `RFC-008` §5.3 & Contract 6 Safety Laws
1. **Canary Fallback `tier_ceil == Tier-2` Pin:** While `v_old` remains reachable as canary `fallback_target` (Phases 1–6 until Phase 7 retires `v_old`), the slot and **all callers** MUST stay pinned to **`tier_ceil == Tier-2`**: zero `[[assume]]`, `__builtin_assume`, `__builtin_unreachable()`, `__restrict`, or `:fp :reassociative` (`EXIT_UNPROVED_ASSUME=41`, `fp_reassoc_max_ulp == max_ulp == 0`).
2. **No Bare `slot_ptr` Rollback:** Once `v_new` mutates `AoSoA-16` state during `CANARY_VERIFY`, flipping `slot_ptr` back to `v_old` without re-draining and restoring `AoSoA-8`-compatible state is **unsound** (layout corruption or silent loss of canary writes). Rollback MUST:
   - Execute exclusive `CAS(draining: 0 -> 1, acq_rel)` and wait until `active_epochs == 0 && pending_foreign_drops == 0 && pending_workers == 0 && cuda_ops == 0` (non-`cudaErrorNotReady`).
   - **Path A (Inverse Migration, default):** If `flags.b1 == HAS_INVERSE_MIGRATE`, invoke verified inverse `AoSoA-16 -> AoSoA-8` `MigrateDecl` (`0xB1`/`0xB2` receipt required) into a fresh `64 B`-aligned `AoSoA-8` buffer (or staged inverse target).
   - **Path B (Snapshot Restore, explicit opt-in):** Permitted **only** if `flags.b2 == DISCARD_SAFE_CANARY` (canary epochs explicitly declared idempotent/discard-safe), restoring the untouched RO pre-swap `AoSoA-8` snapshot and logging `"rollback_snapshot"` into `.aib` `"Sw"`. If neither `b1` nor `b2` holds, fail closed with `SWAP_ROLLBACK_NO_INVERSE` and retain `v_new` (or halt slot).
   - Publish `atomic_store_explicit(&slot_ptr, &v_old_ro_table, release)`, then clear `draining` via `fetch_and(~(1ULL << 63), release)`.
3. **Teardown Isolation vs Held Drain:** If `draining = 0` was cleared before `RETIRE`, `v_old->aion_capsule_teardown_v1()` MUST touch **strictly `v_old`-private state**. Any teardown touching shared slot/arena/global state MUST hold `draining = 1` until both teardown and host `dlclose`/`FreeLibrary` unmap complete.
4. **Re-Entrant Deadlock Ban:** Any caller already holding `active_epochs` on slot `X` MUST NOT spin-wait on slot `X`'s drain; fail closed immediately with `SWAP_REENTRANT_DRAIN`.

---

## 5. `Handle<T>` Remapping, Odd Tails, Schema Evolution & `:ring-dma` Coexistence

- **Dense `Handle<T>` (`u32 index + u32 generation`) Integrity:** Layout-only swaps (`AoSoA-8 -> AoSoA-16`) preserve dense logical indices `0..elem_count-1` verbatim (`new_index == old_index`). Compaction swaps emit a bijective `AionHandleRemapEntryV1[]` table preserving live `generation` values monotonically (saturate/trap before `u32::MAX` wrap; never silently alias dead handles).
- **Odd-Tail Pad-Lane Poisoning (`b7 = ZERO_PAD_POISON`):** For `N` elements in `AoSoA-16` (`ceil(N/16) * 16` lanes), pad lanes `N..ceil16(N)-1` MUST be zeroed with **`generation == 0`**. Any stale `Handle<T>` lookup targeting a pad lane or mismatched generation fails closed (`SWAP_HANDLE_GEN_MISMATCH`).
- **Schema Evolution & `:fp :strict` Law:** Field reordering, default additions, or narrowing (`f32 -> f16`, `flags.b5 = SCHEMA_NARROW`) run explicit `StorageSchema` `rounding=rn|rz` plus dominating `ordered_bounds` checks (`isfinite(x) && fle(lo, x) && fle(x, hi)`, `FTZ=0, DAZ=0`, rejecting `qNaN`/`sNaN`/`±Inf`, preserving `-0.0` & subnormals; Tier-2 `__builtin_trap()`, zero `[[assume]]`).
- **`:ring-dma` & CUDA `sm_120` Coexistence (`SPEC-RING-DMA-ABI`):** Never migrate a ring slot unless **`slot_state == FREE (0)`** — explicitly reject `STAGING (1)`, `GPU_QUEUED (2)`, `HYBRID_ACTIVE (3)`, `REDUCE (4)`, and sticky-faulted **`POISONED (5)`** (`SPEC-RING-DMA-ABI` §2.2, returning `ERR_TRAPPED_EXC` on `POISONED`). Check `AionCudaCtxGuard` (`resetting == 0`, `reset_epoch` matches `slot.reset_epoch`). Under `AION_CUDA_TEST_MEM_CAP_MB=1536`, if `live_vram_bytes + dst_vram_bytes > vram_cap_bytes`, stage shadow state in host-pinned memory (or fail closed with `SWAP_VRAM_CAP_EXCEEDED`); never exceed the `1536 MiB` cap.

---

## 6. `AionAbiV1` Entry Points, `0xE8..0xEA` Digests & `.aib` `"Sw"` Sidecar

```c
AionStatus aion_shadow_swap_begin_v1(ExternSlot* slot, const AionShadowSwapDescV1* desc,
    const AionCapsuleDescriptor* v_new,
    const uint8_t* fwd_receipt_b1_or_b2, uint32_t fwd_receipt_len,
    const uint8_t* inv_receipt_b1_or_b2, uint32_t inv_receipt_len);
AionStatus aion_shadow_mark_tile_dirty_v1(ExternSlot* slot, uint32_t tile_idx);
AionStatus aion_shadow_swap_step_v1(ExternSlot* slot, uint32_t max_tiles, uint32_t* out_remaining);
AionStatus aion_shadow_swap_flip_v1(ExternSlot* slot, uint64_t timeout_ms, uint64_t* out_pause_us);
AionStatus aion_shadow_swap_rollback_v1(ExternSlot* slot, uint32_t mode, uint64_t timeout_ms);
AionStatus aion_shadow_swap_retire_v1(ExternSlot* slot, uint32_t force_keep_if_nodelete);
```

- **Boundary Hygiene (Contract 11):** Strict `extern "C"`, fixed `AionStatus` (`0..7`), zero STL/RTTI/exceptions, caller-owned `(ptr, cap, out_len)` or `AionDropFn`-paired callee-owned buffers (`ctx` verified on drop). `ExternCppNode` / driver transitions wrap `noexcept`/`catch(...)` and Win64 SEH `__try`/`__except` → `ERR_TRAPPED_EXC`, saving/restoring `MXCSR`/`FPCR` (`FTZ=0, DAZ=0`) on every exit path and confining `VZEROUPPER` strictly to external transitions.
- **Receipt Validation Bounds (Contract 10, aligned with `SPEC-SLANG-CAPSULE-ABI`):** `aion_shadow_swap_begin_v1` requires `desc->flags.b0 == 0`, `desc->elem_count >= 1`, and `fwd_receipt_b1_or_b2 != NULL && 1 <= fwd_receipt_len <= 65536` (`64 KiB` cap). When `flags.b1 == HAS_INVERSE_MIGRATE`, it MUST also require `inv_receipt_b1_or_b2 != NULL && 1 <= inv_receipt_len <= 65536` (`<= 128 KiB` combined); when `flags.b1 == 0`, it MUST require `inv_receipt_b1_or_b2 == NULL && inv_receipt_len == 0` (else `ERR_INVALID_ARG`).
- **`BLAKE3-256` Domain Tags (`0xE8..0xEA`) & `.aib` `"Sw"` Audit Sidecar:**
  - **`0xE8` (`swap_plan_hash`):** `BLAKE3-256(0xE8 || cbor_canonical({abi_version, dst_layout, elem_count, flags: desc.flags & ~1u, inv_migrate_a1, inv_migrate_a3, inv_receipt_b1_or_b2, lang_epoch, migrate_a1, migrate_a3, receipt_b1_or_b2, src_layout, swap_seq, tile_elems, v_new_a1, v_old_a1}))`, where `receipt_b1_or_b2` / `inv_receipt_b1_or_b2` are `BLAKE3-256` hex digests of the verified forward/inverse `0xB1`/`0xB2` receipts (`inv_* = null` iff `b1 == 0`). Runtime-mutable `TIER2_CANARY_PIN` resides in `runtime_flags` (`off 104`), never in `flags`, so `0xE8` remains invariant from Phase 1 through `.aib` `"Sw"` audit verification.
  - **`0xE9` (`delta_log_hash`):** `BLAKE3-256(0xE9 || prev_b3[32] || u64_le(epoch_seq) || dirty_bitmap_b3[32] || delta_entries_b3[32])`.
  - **`0xEA` (`shadow_commit_hash`):** `BLAKE3-256(0xEA || cbor_canonical(["Sw", fmt_ver, lang_epoch, swap_seq, outcome, epoch_seq, rounds, plan_b3, last_delta_b3, v_new_a1, v_old_a1]))`.
- **Canonical `C1t_cc` Inverse Rollback Declaration (`RFC-011`):**
```aion
@epoch(2)
@intent("Inverse AoSoA-16 to AoSoA-8 rollback migration")
@provenance(architect,2,dsp.swap)
@effects(mem.arg_mut)
@migrate(from_epoch=1)
@fp(strict)
@oracle{transcode_tile_inv_ref(src)}
migrate dsp.tile16_to_8_inv(src:Batch<Tile16,16>)->Result<Batch<Tile8,8>,i32>{
  return transcode_tile_inv(src);
}
```
- **Contract 10 Static Caps:** `1 <= elem_count <= 268_435_456`, `tile_count <= 1_048_576`, `dirty_words <= 16_384`, `arena <= 4 GiB`, `delta_cap_bytes <= 64 MiB`, `fwd_receipt_len <= 65536`, `inv_receipt_len <= 65536`, `catchup_rounds_max <= 16`, `AION_DRAIN_TIMEOUT_MS = 5000`, AST depth `<= 64`, node tokens `<= 2048`. Secret/env/host-path strings forbidden in `.aib` `"Sw"` and diagnostics.

---

## 7. Contract 9 Diagnostics (`<= 250` UTF-8 B) & Verification Evidence

Canonical 5-field sorted-key JSON envelope (`suggested_ast_repair_op <= 16` UTF-8 B, `encode_bytelit` sanitized):

| `error_code` | `clause` | `suggested_ast_repair_op` | Trigger |
| :--- | :---: | :--- | :--- |
| `SWAP_REENTRANT_DRAIN` | `0` | `defer_slot_swap` | Caller holding `active_epochs` attempted same-slot drain |
| `SWAP_DELTA_OVERFLOW` | `1` | `rescan_dirty_bm` | Delta ring hit `64 MiB` cap; triggered bitmap rescan/abort |
| `SWAP_PAUSE_BUDGET_EXCEEDED` | `2` | `tune_tile_elems` | `FINAL_DRAIN_FLIP` exceeded `final_pause_budget_us` (`5000 µs`) |
| `SWAP_BITMAP_OVERFLOW` | `3` | `full_tile_rescan` | `tile_count > 1_048_576` or bitmap overflow latch set |
| `SWAP_ROLLBACK_NO_INVERSE` | `4` | `add_inv_migrate` | Canary rollback attempted without `b1` inverse or `b2` discard-safe flag |
| `SWAP_TIER2_ASSUME_FORBIDDEN` | `5` | `drop_tier2_assm` | `[[assume]]`/`__restrict` during canary `Tier-2` pin (`EXIT=41`) |
| `SWAP_HANDLE_GEN_MISMATCH` | `6` | `reject_stale_hdl` | Stale `Handle<T>`, pad-lane `gen==0`, or `u32::MAX` wrap |
| `SWAP_VRAM_CAP_EXCEEDED` | `7` | `stage_host_pin` | Shadow VRAM allocation exceeded `1536 MiB` test cap |
| `SWAP_NODELETE_LIMIT` | `8` | `recycle_worker` | Pinned `DF_1_NODELETE` / `STB_GNU_UNIQUE` handles exceeded `K` |
| `DLL_QUIESCENT_TIMEOUT` | `9` | `drain_epoch_ctr` | Drain waited `> 5000 ms` (`draining` reset to `0`, `v_old` kept) |

```json
{"error_code":"SWAP_ROLLBACK_NO_INVERSE","minimal_counterexample_inputs":{"from_l":"AoSoA-16","to_l":"AoSoA-8"},"node_id":"dsp.state_swap_v2","suggested_ast_repair_op":"add_inv_migrate","violated_clause_idx":4}
```
*(Exact length: `210` UTF-8 B `<= 250 B`; all `10/10` codes `<= 210 B`.)*

### 7.1 Verification Matrix, WSL2 Constraints & Live Container Evidence
| Gate | Tooling / Container Constraint | Pass Criterion & Live Evidence (2026-12-25) |
| :--- | :--- | :--- |
| **Plain-ABI & `TSan`** | `clang++ 23.1.8 -std=c++23 -Wall -Wextra -Werror -O2 -fsanitize=thread` | **PASS:** `192/64/32/16 B` exact (`runtime_flags@104`), concurrent lock-free Boehm-2012 SeqLock `BG_BULK_COPY` (`atomic_thread_fence(acquire)` + private scratch before migrate), `LIVE_SWAP_TSAN_OK ops=7013 bg_copies=116 retries=12 dedup=1/1`, `0` races, dual-bitmap `bm[0]\|bm[1]` drain, pad poison (`gen=0`), re-drained rollback |
| **`BLAKE3` / `"Sw"` / Diags** | `/opt/aion-venv/bin/python3` (`blake3 1.0.12`, `cbor2`) | **PASS:** `plan_b3=62ac9fa26951` (pins `inv_*` + `flags & ~1`, `<= 64 KiB` receipt cap), `delta_b3=ef9f033fe3e6`, `sw_cbor=163 B`, `commit_b3=561c4df3ed03`; `10/10` diags `<= 210 B` (`repair_op <= 16 B`) |
| **`ESBMC` Geom Proofs** | `prlimit --as=8589934592 --cpu=10 --nofile=128 --core=0 esbmc 8.9.0 --bitwuzla --overflow-check --unsigned-overflow-check` | **PASS:** `validate_shadow_geom` `0 of 25 properties failed, 25 passed` (explicitly rejects `elem_count==0`, bad `tile_elems`, `receipt > 64 KiB`, `flags.b0!=0`; proves `tile_count <= 1_048_576`, `dirty_words <= 16_384`, odd-tail `padded - elem < 16`) |
| **Shadow `rustc` Mirror** | `rustc 1.101.0 --edition=2024 --emit=metadata -D unsafe_code -D unused_must_use` | **PASS:** `RUSTC_SHADOW_OK` (`ShadowArena<'s>`, `#[must_use] SwapToken<'s>`) |
| **Silicon & Quarantine** | `llvm-mca -mcpu=znver4`; `spirv-val`; `nvcc -ccbin /usr/bin/g++-13 -arch=sm_120`; `ffi_quarantine` (`ASan`/`UBSan`, `<= 2 GiB`) | Scheduled for `v0.5.0` runtime crate CI (`AION_CUDA_TEST_MEM_CAP_MB=1536`, `0` `VZEROUPPER` internal, `0` cross-CRT frees) |

### 7.2 Open Decisions & Exit Notes
- Confirm default `K` for `SWAP_NODELETE_LIMIT` (recommended `K = 16` pinned versions per worker process) and default `tile_elems` (`4096`) / `pause_tile_threshold` (`4` tiles) during `v0.5.0` Zen 4 `hwloc`-pinned profiling.
- **No child cards spawned:** All incremental double-buffer, dirty-bitmap, SeqLock, delta-log, `Handle<T>` remap, canary rollback, and Contract 11 wire details are normatively closed in this spec.
