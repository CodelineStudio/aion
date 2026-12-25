# SPEC-FLIGHT-RECORDER: 8-Byte Lock-Free Flight Recorder ABI, Memory Ordering & TSan Gate

**Status:** Phase-A Specification (`Task #35`, `pipeline:spec`, `semver:minor`, `milestone:v0.1`)
**Target Crates:** `crates/aion-runtime`, `crates/aion-verify`, `crates/aion-ir`, `crates/aion-mcp`, `crates/aion-codegen-cpu`, `crates/aion-codegen-accel`
**Contracts:** Primary telemetry ABI for **Contract 4** (lock-free memory & shadow `rustc`), **Contract 5** (zero implicit `clock.read`), **Contract 9** (`<= 250 B` diagnostics), **Contract 10** (bounded memory/fuel/safe I/O), and **Contract 11** (`AionAbiV1` cross-DLL/cross-CRT isolation); enforces Contracts 1, 2, 3, 6, 7, 8.
**Upstream / Siblings:** `ROADMAP.md`, `00_VISION_AND_COMPARISON.md`, `RFC-002` (§5.1), `RFC-011` (`C1t_cc`/`B2-obj`/`.aib`/`ByteLit`), `RFC-013` (trap/fuel telemetry), `RFC-014` (`TSan` drain), `INFRA-001` (`aion-wave`), `SPEC-001` §10, `SPEC-RING-DMA-ABI` (`#33`), `SPEC-HYBRID-REPLAY-TAPE` (`#34`).
**Verifiers:** `/tmp/verify_fr_abi.cpp`, `/tmp/verify_fr_mpsc_res.cpp`, `/tmp/verify_fr_esbmc.c`, `/tmp/fr_mca.cpp`, `/tmp/verify_fr_shadow.rs`.

---

## 1. Scope, Invariants & Non-Goals

`SPEC-FLIGHT-RECORDER` defines AION's zero-allocation, zero-lock, **8-byte atomic entry** flight recorder ring (in-memory telemetry + `.afr` binary snapshot dump format) for runtime traps, fuel exhaustion, epoch lifecycle, `:ring-dma` backpressure, CUDA fault/reset, hot-swap drain, and Contract 11 FFI boundary events.

1. **Plain-ABI Only (Contract 11):** Zero C++ STL (`std::atomic<*>`), zero Rust `repr(Rust)` layouts, zero RTTI, and zero C++/SEH exceptions may cross any `.dll`/`.so`/`.dylib` boundary. Every atomic field is a plain fixed-width integer accessed via C++23 `std::atomic_ref`, C11 `_Atomic`, or Rust `AtomicU32`/`AtomicU64`.
2. **8-Byte Single-Instruction Entries & Cache Isolation:** Each entry is one little-endian `u64` (`8 B`, `8` entries per `64 B` cache line, `16` per `128 B` cache pair). Control header `AionFrRingDesc` uses `#[repr(C, align(128))]` separating cold lifecycle metadata (line 0) from hot producer atomics (line 1). All `reserved` bytes MUST be `0`.
3. **Wait-Free / Lock-Free Overwrite-Oldest Hot Path:** Hot-path recording allocates zero heap memory, acquires zero mutexes, performs zero syscalls/formatting, and never blocks or spins. Full rings overwrite the oldest slot deterministically unless `FREEZE_ON_TRAP` (`mode_flags.b3`) latches `frozen == 1` on the first trap.
4. **Zero-Secret & Deterministic Clock Law (Contracts 5, 10):** Entries hold NO pointers, strings, payloads, credentials, or host paths — only 16-bit `node_tag` hashes and compact `u24` codes. When `RECORD_CLOCK` (`mode_flags.b2`) is `0` (default / pure / `--replay-partition=fixed`), `ts_delta12` MUST equal `0` (zero `clock.read` effect).
5. **Hard Static Bounds (Contract 10):** Power-of-2 `capacity ∈ [64, 1_048_576]` (`2^6..2^20`; `512 B .. 8 MiB` per ring; default `4096` = `32 KiB`, L1d-resident on Zen 4), `max_rings <= 1024`, aggregate process flight-recorder slab memory `<= 64 MiB`.
6. **Non-Goals:** Full external-effect capture (`RFC-003`), `:ring-dma` slot control headers (`SPEC-RING-DMA-ABI` `#33`), hybrid chunk-partition replay tapes (`SPEC-HYBRID-REPLAY-TAPE` `#34`), and symbol-table UI decoders.

---

## 2. Exact `#[repr(C)]` Wire Layouts (Little-Endian, Zero Implicit Padding)

Every build asserts `sizeof`, `alignof`, `offsetof` of every field, `is_standard_layout_v`, `is_trivially_copyable_v`, and `std::atomic_ref<uint32_t|uint64_t>::is_always_lock_free`.

### 2.1 8-Byte Telemetry Entry — `AionFrEntryV1` (`u64`, `8 B`, `align(8)`)

`entry == 0` is strictly reserved as the never-written `EMPTY` sentinel. Bit sum: `4 + 3 + 1 + 16 + 24 + 12 + 4 = 64 bits`.

| Bits | Width | Field | Invariant / Meaning |
| :---: | :---: | :--- | :--- |
| `0..3` | `4` | `event_kind` | Closed enum `0..15` (table below); `15` reserved (rejected/ignored by v1 decoders) |
| `4..6` | `3` | `status_code` | Exact `AionStatus` code `0..7` (`SPEC-001` §10: `0=AION_OK .. 7=ERR_EPOCH_MISMATCH`) |
| `7` | `1` | `is_tier2` | `0 = Tier-1 (:smt-proved)`, `1 = Tier-2 (:fuzz-sanitized / unproved / fallback)` |
| `8..23` | `16` | `node_tag` | Low 16 bits of `BLAKE3-256(node_id)` (`0` for runtime-internal events; zero strings/paths) |
| `24..47` | `24` | `payload24` | Event-specific unsigned `u24` (`0..16,777,215`; exact match for `RFC-013` fuel cap `2^24`) |
| `48..59` | `12` | `ts_delta12` | Saturated relative µs delta (`0..4095`, `0xFFF` = `>= 4095 µs`); **`0` iff `RECORD_CLOCK==0`** |
| `60..63` | `4` | `lap4` | `(seq >> log2_cap) & 0xF` wrap-generation nibble matching ring lap mod `16` |

| `kind` | Name | Trap? | `payload24` Encoding (`bits 24..47`) |
| :---: | :--- | :---: | :--- |
| `0` | `EMPTY` | — | Never written (`entry == 0` sentinel) |
| `1` | `EPOCH_ENTER` | No | `epoch_seq & 0x00FF_FFFF` |
| `2` | `EPOCH_EXIT` | No | `epoch_seq & 0x00FF_FFFF` |
| `3` | `TRAP_ARITH_OVF` | **Yes** | `(clause_idx:8 << 16) \| site_id:16` (`div-by-0`, `INT_MIN/-1`, `INT_MIN%-1`) |
| `4` | `TRAP_FUEL_CAP` | **Yes** | Exact steps used `min(fuel, 0x00FF_FFFF)` (`RFC-013` cap `16,777,216`) |
| `5` | `TRAP_BOUNDS_OOB` | **Yes** | `(clause_idx:8 << 16) \| site_id:16` (`storage bounds`, `SliceView`, Tier-2 `assert`) |
| `6` | `RING_BACKPRESSURE` | No | `(slot_idx:4 << 20) \| wrap_gen_lo20:20` (`SPEC-RING-DMA-ABI`) |
| `7` | `GPU_FAULT_RESET` | **Yes** | `(reset_epoch:8 << 16) \| cuda_err_lo16:16` (`SPEC-RING-DMA-ABI` §5) |
| `8` | `GPU_SAT_FLIP` | No | `(res_tag:2 << 22) \| (sat_bits:2 << 20) \| (gpu_pm:10 << 10) \| in_flight:10` |
| `9` | `FFI_TRAP` | **Yes** | `(lib_tag8:8 << 16) \| trap_code:16` (`noexcept`/`catch(...)`/SEH -> `ERR_TRAPPED_EXC`) |
| `10` | `HOT_SWAP_DRAIN` | No | `(phase:2 << 22) \| (from_epoch:6 << 16) \| active_lo16:16` (`RFC-014`) |
| `11` | `MEM_CAP_HIT` | No | `(pool:4 << 20) \| size_lo20:20` (`0=VRAM_MB, 1=PIN_MB, 2=ARENA_KB, 3=STACK_KB`) |
| `12` | `BOOT_GATE_EVENT` | No | `(mode:4 << 20) \| stencil_id_lo20:20` (`RX`, HVCI `RODATA`, cache hit/miss) |
| `13` | `TAPE_EVENT` | No | `(sub_kind:4 << 20) \| epoch_lo20:20` (`SPEC-HYBRID-REPLAY-TAPE`) |
| `14` | `LINEAR_ERR` | **Yes** | `(clause_idx:8 << 16) \| site_id:16` (`unreachable()` / linear violation trap) |
| `15` | `RESERVED` | — | Reserved; rejected/ignored by v1 decoders |

### 2.2 Ring Control Descriptor — `AionFrRingDesc` (`128 B`, `#[repr(C, align(128))]`)

A ring slab occupies `128 + capacity * 8` contiguous `128 B`-aligned bytes: `AionFrRingDesc` at offset `0`, followed immediately by `capacity` `u64` entries starting at offset `128`.

| Line | Off | Size | Field | Type | Atomic / Invariant |
| :---: | :---: | :---: | :--- | :--- | :--- |
| `0` | `0` | `8` | `magic` | `[u8; 8]` | Exact bytes `b"AIONFR1\0"` |
| `0` | `8` | `4` | `abi_version` | `u32` | `0x0001_0000` (`AionAbiV1`, `SPEC-001` §10) |
| `0` | `12` | `4` | `lang_epoch` | `u32` | `>= 1` (`1` under `RFC-011` Option A) |
| `0` | `16` | `4` | `capacity` | `u32` | `2^k` in `[64, 1_048_576]` (default `4096`) |
| `0` | `20` | `4` | `mask` | `u32` | Exact `capacity - 1` (`(capacity & mask) == 0`) |
| `0` | `24` | `4` | `log2_cap` | `u32` | Exact `6..=20` (`(1u32 << log2_cap) == capacity`) |
| `0` | `28` | `4` | `mode_flags` | `u32` | `b0=MPSC, b1=FAST_RELAXED, b2=RECORD_CLOCK, b3=FREEZE_ON_TRAP, b4=POISON_ON_FREE, 5..31=0` |
| `0` | `32` | `4` | `thread_tag` | `u32` | CCD/worker ID or `0` |
| `0` | `36` | `4` | `active_epochs` | `u32` | `atomic_ref`: caller-trampoline Epoch Quiescent Counter (dec **after** return) |
| `0` | `40` | `4` | `draining` | `u32` | `atomic_ref`: `0\|1`; blocks new records/snapshots during unload |
| `0` | `44` | `4` | `frozen` | `u32` | `atomic_ref`: `0\|1`; latched on first trap if `FREEZE_ON_TRAP` (`b3=1`) |
| `0` | `48` | `8` | `drop_fn_ptr` | `u64` | `AionDropFn` in allocating DLL/CRT (`0` if caller-owned; mirrors `*out_drop`) |
| `0` | `56` | `8` | `drop_ctx_ptr` | `u64` | Opaque `void*` context paired with `drop_fn_ptr` (mirrors `*out_ctx`) |
| `1` | `64` | `8` | `reserve_seq` | `u64` | `atomic_ref`: claimed slot seq (updated **before** slot store in strict/MPSC) |
| `1` | `72` | `8` | `commit_seq` | `u64` | `atomic_ref`: published/completed monotonic seq (updated **after** slot store) |
| `1` | `80` | `8` | `dropped_overwrites` | `u64` | `atomic_ref`: lazily updated wrap count (`max(0, end - cap)`) on snapshot/dump |
| `1` | `88` | `8` | `trap_count` | `u64` | `atomic_ref`: monotonic count of trap entries (`kind ∈ {3,4,5,7,9,14}`) |
| `1` | `96` | `8` | `last_ts_us` | `u64` | `atomic_ref`: writer-local monotonic µs (`0` when `RECORD_CLOCK==0`) |
| `1` | `104` | `24` | `reserved` | `[u8; 24]` | MUST be `[0; 24]` |

*(Line 0 is cold during hot recording; line 1 isolates hot producer atomics from immutable/lifecycle fields to eliminate false sharing.)*

### 2.3 Binary Snapshot Dump Format (`.afr`) — Header (`128 B`) + Entries + Footer (`64 B`)

Contiguous little-endian byte stream verified against `fstat.st_size == 128 + entry_count * 8 + 64`:

| Struct (`align`/`size`) | Off | Size | Field | Type | Invariant |
| :--- | :---: | :---: | :--- | :--- | :--- |
| `AionFrDumpHeaderV1` (`64`/`128`) | `0` | `8` | `magic` | `[u8; 8]` | Exact bytes `b"AIONFRD\0"` |
| | `8` | `4` | `fmt_version` | `u32` | Exact `0x0001_0000` |
| | `12` | `4` | `abi_version` | `u32` | Exact `0x0001_0000` (`AionAbiV1`) |
| | `16` | `4` | `lang_epoch` | `u32` | `>= 1` |
| | `20` | `4` | `mode_flags` | `u32` | Mirrors `AionFrRingDesc.mode_flags` |
| | `24` | `4` | `capacity` | `u32` | `2^k` in `[64, 1_048_576]` |
| | `28` | `4` | `thread_tag` | `u32` | Mirrors `AionFrRingDesc.thread_tag` |
| | `32` | `8` | `start_seq` | `u64` | Oldest sequence included in snapshot |
| | `40` | `8` | `end_seq` | `u64` | Exclusive upper sequence (`end_seq >= start_seq`) |
| | `48` | `8` | `entry_count` | `u64` | Number of valid `u64` entries emitted (`<= end_seq - start_seq <= capacity`) |
| | `56` | `8` | `dropped_during_snap` | `u64` | Entries discarded due to concurrent overwrite or `lap4` mismatch |
| | `64` | `8` | `total_overwrites` | `u64` | Historical entries overwritten before `start_seq` |
| | `72` | `8` | `trap_count` | `u64` | Snapshot of `AionFrRingDesc.trap_count` |
| | `80` | `16` | `reserved` | `[u8; 16]` | MUST be `[0; 16]` |
| | `96` | `32` | `header_blake3` | `[u8; 32]` | `BLAKE3-256(0xF0 \|\| hdr[0..96])` (`ct_eq_32`) |
| `entries` (`8`/`8*K`) | `128` | `8*K` | `entries_le` | `[u64; K]` | `K = entry_count` chronological LE `AionFrEntryV1` words |
| `AionFrDumpFooterV1` (`64`/`64`) | `0` | `8` | `magic` | `[u8; 8]` | Exact bytes `b"AIONFRE\0"` |
| | `8` | `8` | `entry_count` | `u64` | MUST equal header `entry_count` |
| | `16` | `8` | `file_size_bytes` | `u64` | Exact `128 + entry_count * 8 + 64` (`<= 8,388,800 B`) |
| | `24` | `8` | `reserved` | `u64` | MUST be `0` |
| | `32` | `32` | `dump_blake3` | `[u8; 32]` | `BLAKE3-256(0xF1 \|\| header_blake3 \|\| entries_le \|\| footer[0..32])` |

---

## 3. Lock-Free Memory Ordering, Topologies & Snapshot Consistency

All slot accesses — writer **and** reader — go exclusively through `std::atomic_ref<uint64_t>` (`C++23`) / `_Atomic` (`C11`) / `AtomicU64` (`Rust`). Non-atomic reads/writes of ring slots are strictly forbidden (prevents UB and `TSan` data races during concurrent wrap-around).

```mermaid
flowchart LR
    W1["1. reserve_seq.store(s+1)\n(or fetch_add in MPSC)"] --> F["2. atomic_thread_fence(seq_cst)\n(strict SPSC default)"]
    F --> W2["3. slots[s & mask].store(word)"]
    W2 --> W3["4. commit_seq.store(s+1, release)"]
    W3 -. "acquire" .-> R1["Snapshot: end1 = commit/reserve"]
    R1 --> R2["load slots[s & mask] + seq_cst fence\n+ re-read r2 = reserve_seq"]
    R2 --> R3{"raced OR lap4 != exp\nOR w == 0?"}
    R3 -- Yes --> D["dropped_during_snap++"]
    R3 -- No --> K["out[kept++] = w"]
```

| Mode (`mode_flags`) | Topology | Writer Sequence | Reader Bound & Consistency Guarantee |
| :--- | :---: | :--- | :--- |
| **`0x00` (Default)** | Per-thread `SPSC` (`strict`) | `s = com.load(relaxed)`; `res.store(s+1, relaxed)`; **`fence(seq_cst)`**; `slots[s&mask].store(w, relaxed)`; `com.store(s+1, release)` | `end1 = com.load(acquire)`; per slot: `w = slots.load(relaxed)`; **`fence(seq_cst)`**; `r2 = res.load(relaxed)`. **Exact undetected-overwrite freedom** in C++23 abstract machine (x86-64 & ARM64). |
| **`b1=1` (`FAST_RELAXED`)** | Per-thread `SPSC` (`fast`) | `s = com.load(relaxed)`; `slots[s&mask].store(w, release)`; `com.store(s+1, release)` *(zero `mfence`/`lock`)* | `end1 = com.load(acquire)`; `w = slots.load(acquire)` + `lap4` check. **Single `movq`/`stlr` store**; best-effort telemetry (1-in-`16×cap` lap alias theoretically possible during extreme reader stall). |
| **`b0=1` (`MPSC`)** | Shared multi-writer | `s = res.fetch_add(1, acq_rel)`; `slots[s&mask].store(w, release)`; `com.fetch_add(1, release)` | **`end1 = res.load(acquire)`** (NOT `com`, so a stalled early writer cannot hide later slots!). Per slot: `w = slots.load(acquire)`; `r2 = res.load(acquire)`. Drops in-flight `w==0`, wrong `lap4`, or raced slots cleanly. |

- **Overflow-Free Race Predicate (`ESBMC`/C++ verified):** Slot `s` is flagged as potentially overwritten iff **`(r2 > s) && ((r2 - 1 - s) >= capacity)`** (avoids `s + capacity` wraparound near `UINT64_MAX`), OR `w == 0`, OR `fr_lap(w) != ((s >> log2_cap) & 0xF)`.
- **Sequence Exhaustion & `FREEZE_ON_TRAP`:** When `commit_seq == UINT64_MAX` (or `reserve_seq == UINT64_MAX` in `MPSC`), `aion_fr_record_v1` sets `frozen.store(1, release)` and returns `ERR_OOB` (`3`) — sequence counters never wrap to `0`. If `mode_flags.b3` (`FREEZE_ON_TRAP`) is set, recording any trap `kind ∈ {3,4,5,7,9,14}` latches `frozen.store(1, release)` so subsequent noise cannot overwrite the causal failure window (`FR_FROZEN_RING`).
- **Deterministic Replay & `MPSC` Clock Rule:** When `RECORD_CLOCK == 0`, writers emit `ts_delta12 = 0` without calling any clock API (Contract 5). In `MPSC` mode, `ts_delta12` is unordered across writers and informational only.
- **Registry Note:** Per-thread `SPSC` rings register in `aion-runtime`'s private `reg_mu`-guarded ring registry (matching `SPEC-RING-DMA-ABI` §2.4; zero lock/STL types in wire ABI, Contract 11) for whole-process crash dump aggregation.

---

## 4. `BLAKE3-256` Domain Tags (`0xF0..0xF2`), `.aib` Sidecar & Safe Dump I/O

Disjoint from `0xA1..0xA4` (AST), `0xB1..0xB5` (receipts), `0xC0..0xC4` (stencils), `0xD0..0xD1` (projections), and `0xE0..0xE3` (`.art` replay tape). Zero `CRC32` (Contract 1).

| Tag | Artifact | Exact Input Preimage (Raw Little-Endian Bytes) |
| :---: | :--- | :--- |
| `0xF0` | `AionFrDumpHeaderV1.header_blake3` | `0xF0 \|\| hdr[0..96]` |
| `0xF1` | `AionFrDumpFooterV1.dump_blake3` | `0xF1 \|\| header_blake3[32] \|\| entries_le[0..K*8] \|\| footer[0..32]` |
| `0xF2` | Optional `.aib` summary sidecar | `0xF2 \|\| cbor_canonical(["Ft", fmt_ver, lang_epoch, thread_tag, K, dropped_snap, total_ovf, trap_cnt, hdr_b3, dump_b3])` |

- **CBOR Tag Separation (`RFC-011`):** Optional `.aib` `Tuple-CBOR` summaries (`canonical=True`, blob `<= 64 MiB`, depth `<= 64`, no indefinite lengths/dup keys) use tag **`"Ft"`** — disjoint from `"Tp"` (replay tape), `"Rt"` (`return`), `"Fr"` (`ForRange`), and `"Fl"` (`ForLanes`).
- **Safe File Open (`RFC-011` §1.2, Contract 10):** `aion_fr_dump_file_v1` requires `SafeRelPath`, opens a staging temp file via **`O_CREAT|O_EXCL|O_NOFOLLOW`** (`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS` on Linux; `FILE_FLAG_OPEN_REPARSE_POINT` on Windows), asserts `S_ISREG && st_nlink == 1` (`0600`), writes header + entries + footer, calls `fsync`, and atomically `rename`s on success (unlinking staging file on failure). Max `.afr` file size: `8,388,800 B` (`128 + 8 MiB + 64`).

---

## 5. `AionAbiV1` Cross-DLL Surface, Quiescent Teardown & Shadow `rustc` Mirror

```c
typedef void (*AionDropFn)(void* ctx, void* ptr, uint64_t size, uint64_t align);
AionStatus aion_fr_create_v1(const AionHostCaps* caps, uint32_t capacity, uint32_t mode_flags,
    uint32_t thread_tag, AionFrRingDesc** out_desc, void** out_ctx, AionDropFn* out_drop);
AionStatus aion_fr_record_v1(AionFrRingDesc* desc, uint8_t event_kind, uint8_t status_code,
    uint8_t is_tier2, uint16_t node_tag, uint32_t payload24, uint16_t ts_delta12);
AionStatus aion_fr_snapshot_v1(const AionFrRingDesc* desc, AionFrDumpHeaderV1* out_hdr,
    uint64_t* out_entries, uint64_t out_cap, uint64_t* out_count);
AionStatus aion_fr_dump_file_v1(const AionFrRingDesc* desc, const char* safe_rel_path,
    AionFrDumpFooterV1* out_footer);
AionStatus aion_fr_freeze_v1(AionFrRingDesc* desc, uint32_t freeze);
AionStatus aion_fr_destroy_v1(AionFrRingDesc* desc, void* ctx);
```

- **Cross-CRT Ownership & Mutually Exclusive Teardown (Contract 11):** `out_desc`, `out_ctx`, and `out_drop` are mandatory (null -> `ERR_INVALID_ARG`); on error all three are zeroed. On `AION_OK`, `drop_fn_ptr`/`drop_ctx_ptr` mirror `*out_drop`/`*out_ctx`. `aion_fr_destroy_v1(desc, ctx)` verifies `ctx == drop_ctx_ptr`, sets `draining = 1`, unregisters `desc` under `reg_mu` (exclusive), waits for `active_epochs.load(acquire) == 0`, poisons the slab with `0xDE` if `POISON_ON_FREE`, and frees `128 + capacity * 8` bytes (`align = 128`) internally via `drop_fn` — **suppressing** any separate `(*out_drop)` call from `ForeignOwned` (zero double-free). `out_entries` in `aion_fr_snapshot_v1` is **caller-owned** `(ptr, out_cap, out_count)`.
- **Caller-Side Trampoline Hygiene:** Host dispatch trampolines execute `active_epochs.fetch_add(1, acq_rel)` **before** entering a capsule and `fetch_sub(1, release)` **after** return (never inside callee `__exit:`). `noexcept`/`catch(...)` -> `AionStatus` wraps all external boundaries; `VZEROUPPER`/`MXCSR` run strictly at third-party transitions (zero penalty inside AION-to-AION capsules).
- **Shadow `rustc` Mirror (`RFC-002` §5.1, `-D unsafe_code -D unused_must_use`):** `#[must_use] FrWriter<'r>` is `Send`, `!Sync`, `!Copy` in `SPSC` mode (single producer); `FrShared<'r>` implements `Send + Sync` (checked via `assert_send_sync`) solely for `MPSC` (`mode_flags.b0 == 1`) and snapshot readers. `ForeignOwned<'lib, AionFrRingDesc>` binds teardown to library lifetime `'lib` and bans implicit drop, `let _ = ...`, `drop()`, `forget()`, and early `return`/`?` while live (`LINEAR_USE_AFTER_MOVE`).

---

## 6. `RFC-011` Harmony, Tier-2 Hook Safety & Contract 9 Diagnostics

- **Runtime Hook Rules (`RFC-011`, Contracts 3 & 6):** Emitted trap hooks (`TRAP_ARITH_OVF`, `TRAP_FUEL_CAP`, `TRAP_BOUNDS_OOB`, `LINEAR_ERR`) execute on **cold trap edges** immediately before `__builtin_trap()`, emitting **zero `[[assume]]`** on Tier-2 nodes. Inside `for_lanes` (`tail=mask`), trap hooks MUST be predicated on `active_mask` (inactive lanes never emit spurious traps). Canonical `.aion` (`C1t_cc`) never embeds raw `.afr`/CBOR; MCP tools querying/dumping rings use **`B2-obj` relaxed-string `json_schema`** (`additionalProperties: false`, unconstrained `type: string` + post-parse `aion-ir` check, `p99 <= 100 µs/tok`).
- **Fixed `AionStatus` (`0..7`):** `0=AION_OK` (record/snap/dump ok; `frozen` drop on non-trap when frozen returns `ERR_TRAPPED_EXC` or `AION_OK` per policy), `1=ERR_BAD_ABI` (bad `magic`/non-pow2 `cap`/non-zero `reserved`/bad `mode_flags`), `2=ERR_INVALID_ARG` (null out-ptr, `ctx` mismatch, `kind==0\|15`, `status>7`, `RECORD_CLOCK==0 && ts_delta!=0`), `3=ERR_OOB` (`seq==UINT64_MAX`, `out_cap==0`), `4=ERR_TRAPPED_EXC` (ring `frozen`, trapped FFI exc), `5=ERR_OOM` (`max_rings>1024`, process cap `>64 MiB`), `6=ERR_MISSING_SYM`, `7=ERR_EPOCH_MISMATCH` (`lang_epoch` mismatch, `draining==1`).

Canonical Contract 9 JSON diagnostics (sorted compact keys, exact 5 fields, `encode_bytelit` sanitized, `<= 181 B <= 250 B`, `repair_op <= 16 B`):
```json
{"error_code":"FR_BAD_ABI","minimal_counterexample_inputs":{"align":64,"cap":4097},"node_id":"fr.ring_init","suggested_ast_repair_op":"set_pow2_cap","violated_clause_idx":0}
{"error_code":"FR_CAP_EXCEEDED","minimal_counterexample_inputs":{"cap_mb":64,"req_mb":96},"node_id":"fr.ring_init","suggested_ast_repair_op":"reduce_fr_cap","violated_clause_idx":0}
{"error_code":"FR_SNAPSHOT_RACED","minimal_counterexample_inputs":{"cap":64,"dropped":7},"node_id":"fr.snap_read","suggested_ast_repair_op":"grow_or_freeze","violated_clause_idx":1}
{"error_code":"FR_HASH_MISMATCH","minimal_counterexample_inputs":{"len":216,"tag":"0xf1"},"node_id":"fr.dump_load","suggested_ast_repair_op":"redump_afr","violated_clause_idx":1}
{"error_code":"FR_PATH_UNSAFE","minimal_counterexample_inputs":{"path":"../x.afr"},"node_id":"fr.dump_file","suggested_ast_repair_op":"use_safe_relpath","violated_clause_idx":0}
{"error_code":"FR_FROZEN_RING","minimal_counterexample_inputs":{"frozen":1,"kind":4},"node_id":"fr.record_tx","suggested_ast_repair_op":"unfreeze_or_new","violated_clause_idx":2}
```
*(Exact lengths: `173 B`, `181 B`, `181 B`, `178 B`, `177 B`, `178 B`; zero raw C++ walls or host paths.)*

---

## 7. `TSan` Gate, Silicon Constraints & Live Verification Evidence

| Verification Gate | Exact Container Tooling / Constraint | Measured / Pass Threshold |
| :--- | :--- | :--- |
| Plain-ABI & Lock-Free | `clang++ 23.1.8 -std=c++23 -O2 -Wall -Wextra -Werror` | `Desc(128/128)`, `DumpHdr(128/64)`, `DumpFtr(64/64)`, all `offsetof` exact, `atomic_ref<u32\|u64>::is_always_lock_free` |
| **`SPSC` Strict `TSan`** | `clang++ 23.1.8 -std=c++23 -O2 -fsanitize=thread -Wall -Wextra -Werror` | `50,000` wraps (`cap=64`), **`32,229` concurrent snapshots**, `dropped=10,394`, **`0` bad payloads, `0` TSan races**; quiesced tail exact `64/64` |
| **`MPSC` `res`-Bounded `TSan`** | `clang++ 23.1.8 -std=c++23 -O2 -fsanitize=thread` (4 writers × `10,000` + reader) | **`27,775` valid reads**, `dropped=11,201`, **`0` bad payloads, `0` TSan races**, `active_epochs==0`; `UINT64_MAX` race math passed |
| `llvm-mca` Zen 4 Profile | `llvm-mca -mcpu=znver4 -iterations=100 -timeline=false` | **Strict (`lock orl`):** `13` insns/`13` uOps, `IPC 3.37`, `RThroughput 3.7` *(hw store-buffer drain outside model)*; **Fast (`release`):** `12` insns/`12` uOps, `IPC 4.65`, `RThroughput 2.3` |
| `ESBMC` Pack & Bounds | `prlimit --as=8589934592 --cpu=1 --nofile=128 --core=0 --fsize=67108864 -- esbmc --overflow-check --unsigned-overflow-check` | **`27/27` properties passed (`VERIFICATION SUCCESSFUL`)**: bitfield bijection, `cap & mask == 0`, `idx < cap`, `slab <= 8,388,736 B`, `dump <= 8,388,800 B` |
| Shadow `rustc` Mirror | `rustc 1.101.0 --edition=2024 --emit=metadata -D unsafe_code -D unused_must_use` | **`RUSTC_SHADOW_OK`**: `0` `unsafe`; `FrWriter` `!Sync`, `FrShared` `Send+Sync` |
| `.afr` / `0xF0..0xF2` / JSON | `/opt/aion-venv/bin/python3` (`blake3`, `cbor2`) | `216 B` 3-entry `.afr` (`hdr_b3=23a5a7c87b26`, `dump_b3=a4fea22cd6b2`), `83 B` `"Ft"` `.aib` (`sidecar_b3=b2ff2d26c815`), **`6/6` diags `<= 181 B`** |
| GPU / Shader Notes | `nvcc -ccbin /usr/bin/g++-13 -arch=sm_120` (`AION_CUDA_TEST_MEM_CAP_MB=1536`); `spirv-val` | Device faults record host-side via `GPU_FAULT_RESET` (`kind=7`, `SPEC-RING-DMA-ABI` §5); zero VRAM added by flight recorder |

- **Remaining Exit Gates (Macro-Phase B):** (1) Implement `aion-runtime` C++23/Rust ring, `reg_mu` crash-dump aggregator, and `SafeRelPath` `.afr` writer (`v0.1`/`v0.2`); (2) integrate `fr_tsan` (`SPSC` strict/fast + `MPSC` + `destroy` quiesce) into `aion-wave` (`INFRA-001`); (3) register `0xF0..0xF2` in `docs/00_MASTER_CONTRACTS.md` domain-tag table alongside `0xE0..0xE3`; (4) verify Windows `FILE_FLAG_OPEN_REPARSE_POINT` and ARM64 `stlr`/`dmb ish` hardware barrier latency on CI agents.
- **Linked Companion Specs (no new child cards required):** `SPEC-RING-DMA-ABI` (`#33`), `SPEC-HYBRID-REPLAY-TAPE` (`#34`), `RFC-009` (`T20`, CCD workers), `RFC-013` (`#31`, fuel/trap emitters).
