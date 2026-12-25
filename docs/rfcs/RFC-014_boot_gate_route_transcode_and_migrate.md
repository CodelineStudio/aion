# RFC-014: Boot-Gate (`const_slot`), `@route`, `storage transcode`, `migrate` & Contract 11 Lifecycle

**Status:** Phase-A Normative RFC (`pipeline:rfc`, `semver:major`, `milestone:v0.1`, Round 2) — requires explicit human `/approve` from `kuncarous` after critic convergence.
**Target Crates:** `crates/aion-ir`, `crates/aion-mcp`, `crates/aion-verify`, `crates/aion-runtime`, `crates/aion-codegen-cpu`, `crates/aion-codegen-accel`.
**Contracts:** Enforces Contracts 1–11 (explicitly including 4, 6, 7, 8, 9, 10, 11). **Upstream:** `RFC-002` (shadow `rustc`), `RFC-004` (incremental build), `RFC-011` (`C1t_cc`/`B2-obj`/`.aib`/`ByteLit`, Option A `lang_epoch=1`), `RFC-012` (`ConstDecl`/`NewtypeDecl`/dep folding), `SPEC-001`, `SPEC-002`, `SPEC-STENCIL-FMT`, `SPEC-GPU-HYBRID`, `INFRA-001`, `T09`, `T29`.
**Verifiers:** `/tmp/verify_rfc014.py`, `/tmp/verify_rfc014_bounds.c` (`ESBMC 8.9.0`, `Bitwuzla 0.9.0`, `cbor2 6.3.0`, `blake3 1.0.12`, `llguidance 1.11.0`).

> **Executive Decision:** This `semver:major` RFC consolidates the **startup-to-teardown execution lifecycle** introduced in `RFC-011`: (1) boot-time `@gate` / **`ConstSlotDecl` (`k:"Gs"`)** bound to `SPEC-STENCIL-FMT` `AionRelocEntry` (emitter-synthesized `NO_PROLOGUE`), symbolic `ESBMC` quantification, W^X `RW->RX` sealing, and HVCI fail-closed/RO fallback; (2) **`@route` (`0xA3` `"ro"`)** residency-aware branchless dispatch keeping `Policy` at **20 closed keys** and `SPEC-GPU-HYBRID` §8 Law 2; (3) **`StorageSchema` bidirectional `transcode` & ingress-validated ordered `bounds(lo..hi)`**; (4) **`@deprecated`**, **`AutoUpgrade`**, and **`MigrateDecl` (`k:"Mg"`)** with `0xA2` `scalar_oracle`, `fp`, dep folding, dual caller/callee `AionAbiV1` signatures, and **11 top-level kinds**; and (5) **Contract 11 cross-DLL `AionAbiV1` lifecycle**, **Contract 4 shadow-`rustc` mirrors**, and **atomic packed-counter quiescent hot-swap** with host-side `dlclose`/`FreeLibrary`.

---

## 1. Scope, Shadow-Rust Fidelity (Contract 4) & DoS Caps (Contract 10)

- **In Scope:** `C1t_cc`/`C2t_cc`, `B2` (IPC), `B2-obj` (MCP `json_schema` + post-parse `aion-ir` gate), `Tuple-CBOR` (`.aib`), `0xA1..0xA4`/`0xB1..0xB3`/`adv` hashes, W^X/HVCI boot-gate, `@route` + WSL2 matrix, `StorageSchema` `bounds`/`transcode`, `@deprecated`/`MigrateDecl`, `AutoUpgrade`, Contract 4 shadow lowering, Contract 10 static/solver bounds & sanitizers, Contract 11 cross-DLL lifecycle, Role ACLs, and Contract 9 diagnostics (`<=250` UTF-8 B).
- **Non-Goals:** `.rodata` tables & newtypes (`RFC-012`); hybrid `return`/`?`/`break`/`continue`/`while`/`rebind` (`RFC-013`); binary relocation wire offsets (`SPEC-STENCIL-FMT`); `:ring-dma` dual-cursor internals (`SPEC-GPU-HYBRID`); CCD fiber scheduler (`RFC-009`).

```mermaid
flowchart LR
    B["Boot Gate (<=2ms)\nExternLibs + @gate const_slot"] --> S{"W^X / HVCI\nallowed?"}
    S -- Yes --> RX["0xC0/0xC1 -> RW->RX\ndsb ish + ic ivau + dsb ish + isb"]
    S -- No --> RO{"bit0 == 1?"}
    RO -- Yes --> CT["0xC3 -> PROT_READ\nAionCalibTable"]
    RO -- No --> FC["FAIL CLOSED\nSTENCIL_WX_DENIED_FALLBACK"]
    RX --> R["@route Dispatch\n(residency:2b, sat:2b)"]
    CT --> R
    R --> T["Ingress Bounds Check ->\nStorageSchema transcode"]
    T --> D["Caller Trampoline\nEpoch++ -> AionAbiV1 -> Epoch--"]
    D --> M["MigrateDecl / Hot-Swap\nTeardown -> Host dlclose"]
```

- **Contract 4 Shadow-`rustc` Mirrors (`RFC-002` §5.2, `rustc --emit=metadata --edition=2024 -D unsafe_code`):**
  1. `ConstSlotDecl`: lowered to immutable `&T` / `Copy` scalar const refs (zero `&mut`, zero aliasing mutation).
  2. `@route`: lowered with disjoint `SliceMut` borrows and `assert_send_sync<F: Send + Sync>(&f)` across `hwloc`-pinned CCD fibers (`E0277` blocks data races).
  3. `StorageSchema` zero-bounce DMA (`mmap`/`io_uring` -> `:ring-dma` `in_pin`): `#[must_use] RingSlot<'r, T>` -> `submit(self)->DmaFence<'r>` -> `wait(self)->FreeToken<'r>` (linear exit check bans `let _ =`, `drop()`, `forget()`, or early `return`/`?` while live).
  4. Cross-DLL `AionDropFn`: `#[must_use] ForeignOwned<'lib, T>` bound to `(drop_fn, ctx_param)` and library lifetime `'lib`, consumed only by `drop_with(self, drop_fn, ctx)` (blocks cross-CRT free and escape past `dlclose`/`FreeLibrary`).
  5. `MigrateDecl` / hot-swap: `EpochArena<'e>` (`Send`, `!Sync`, `!Copy`) / quiescent-drain lifetime non-escape — no `&'a mut [T]` or `EpochTail<'a>` may survive `reset(&mut self)` or `v_old` unload.
- **Contract 10 Untrusted-Input & Solver DoS Caps (`INFRA-001` §4):**
  - Static caps on `C1t_cc`/`B2-obj`/`.aib`/`StorageSchema`/`MigrateDecl`/`const_slot`: AST nesting depth **`<= 64`**, single-node tokens **`<= 2048`**, per-node & per-line **`<= 32 KiB`**, **`<= 512` lines/node**, loop unroll **`<= 16`**, boot-gate cache `slot_count <= 4096`.
  - Solver isolation: `esbmc_node` runs under **`prlimit --as=8589934592 --cpu=1 --nofile=128 --core=0 --fsize=67108864 -- timeout -k 0.05s 0.30s`** (`8 GiB`, `300ms`/node wall-clock; timeout demotes to Tier-2 with zero `[[assume]]`); `shadow_rustc` runs under **`prlimit --as=4294967296 --cpu=2 --nofile=256 --core=0 --fsize=67108864`** (`1500ms` cap).

---

## 2. Startup `@gate` & `ConstSlotDecl` (`k:"Gs"`, Contract 7)

### 2.1 Canonical Syntax, Typed Wire Encoding & `ConstDecl` Boundary
```aion
@epoch(1)
@intent("Boot-calibrated GPU crossover threshold")
@provenance(architect,1,aion.init)
@effects(pure)
@gate(l3_bytes,gpu_crossover_n,arena_huge_base)
const_slot hw.gpu_n:u32 flags(NON_ZERO,POW2)=probe(gpu_crossover_n,u32(65536),u32(1024)..u32(1048576));
```
- **Canonical Wire (`0xA1`, Exact Keys & Lossless Typed `Lit`):** `B2` / `B2-obj` BOTH carry `"lang_epoch":1` and `"e":["pure"]` (long form `"effects"` maps identically to `"e"` prior to `0xA1` CBOR hashing). `gd`/`gl`/`gh` use **typed decimal-string `Lit` objects** `{"k":"Lit","t":"u32"|"u64"|"i32"|"i64","v":"<decimal>"}` so `u64`/`i64` values `> 2^53` never lose precision in JSON parsers:
  - `{"k":"Gs","lang_epoch":1,"i":"hw.gpu_n","ty":"u32","gk":"gpu_crossover_n","gf":["NON_ZERO","POW2"],"gd":{"k":"Lit","t":"u32","v":"65536"},"gl":{"k":"Lit","t":"u32","v":"1024"},"gh":{"k":"Lit","t":"u32","v":"1048576"},"e":["pure"]}` (`additionalProperties:false`).
- **Canonical `flags(...)` Sort Order:** **Alphabetical** (`flags(NON_ZERO,POW2)` — reconciles `RFC-011` §5.1 L199, §8). `@attr` order follows `RFC-011` §1.1. `e` MUST equal `["pure"]`; strictly immutable (`E0384`/`CONST_SLOT_MUT_OR_POW2`).
- **Forbidden Contexts:** `const_slot` MUST NOT appear in `@oracle`, `@requires`, `@ensures`, `@invariant`, `@decreases`, `@max_iters`, `ConstDecl` initializers, or `Array<T,N>` lengths. Cannot bypass `cuda_mem_cap_mb <= 1536`.

### 2.2 Closed `probe_key`, `flags` Matrix & `NO_PROLOGUE` Binding (`SPEC-STENCIL-FMT`)
- **Closed `probe_key` Enum:** Core `l3_bytes | gpu_crossover_n | arena_huge_base | ring_cap | prefetch_bytes`; `SPEC-GPU-HYBRID` §3.3 extends manifest profiles with `min_gpu_chunks | gpu_sat_limit` (`semver:minor`). Unknown keys fail closed (`CONST_SLOT_BOUNDS`).
- **`slot_type` Separation (`SPEC-STENCIL-FMT` §2.3/§3.2):** Scalar `ConstSlotDecl` emits `slot_type in {1..4}` (`u32`, `u64`, `i32`, `i64`), strictly disjoint from boot-resolved pointer slots `{5=capsule_fn_ptr, 6=data_ptr}` (disk bounds `0`).
- **`flags` Bitmask & Biconditional:** `POW2` (`b0`), `SIGNED` (`b1`), `NON_ZERO` (`b2`), `ALIGN_64B` (`b3`), `ALIGN_2M` (`b4`), `CUDA_MEM_CAP` (`b5`, `u32`/`u64`, `max <= 1536`), `NO_PROLOGUE` (`b6`). **`SIGNED <=> (slot_type in {3,4})`**; forbids `SIGNED + {POW2, ALIGN_64B, ALIGN_2M, CUDA_MEM_CAP}` and pointer `{5,6} + {POW2, CUDA_MEM_CAP, SIGNED}`.
- **`NO_PROLOGUE` Synthesis Rule (Closes `0x45 != 0x05` Drift):** `NO_PROLOGUE` (`b6`) is **emitter-synthesized** (`1` for code-patching relocation kinds `1..=8`, `0` for `kind=9` `RODATA_CONST_SLOT` on `bit0=1` `AionCalibTable`), NOT written in source `flags(...)`. At the `0xA1` build gate, `aionc`/`aion-verify` assert `(entry.flags & ~0x40) == src_flags` (plus `b6==1` for `kinds 1..=8`, `b6==0` for `kind=9`), and bind `(slot_type, min_val, max_val, default_val)` byte-for-byte.

### 2.3 Symbolic `ESBMC`, Tier-2 Ban, W^X Sealing, HVCI & Boot Cache
1. **Symbolic Proof & Tier-2 Ban (`Contract 6`):** `ESBMC` quantifies every scalar `const_slot` **symbolically over `[min_val, max_val]`** (never constant-folded to `default_val`). **Global Tier-2 (`:fuzz-sanitized`) Rule:** `[[assume]]`, `__builtin_assume`, and `__restrict` are **STRICTLY FORBIDDEN** on `const_slot` `[min_val, max_val]`/`flags` (and across ALL RFC-014 constructs, matching `RFC-011` §3.2).
2. **Verify-Before-Patch & Zero `RWX` (`SPEC-STENCIL-FMT` §5–§6):** Copy `.aion.stencil`/`.aionst` + `AionRelocEntry[]` to private staging `RW`; verify `0xC0`/`0xC1` via `ct_eq_32` before patching (`memcpy` LE, `i128` PC-rel deltas). Seal `[PROT_NONE][RX code][RO meta][PROT_NONE]` (`PAGE_NOACCESS`/`PAGE_EXECUTE_READ`/`PAGE_READONLY`). Flush icache: `__builtin___clear_cache` / `FlushInstructionCache` (ARMv8-A mandatory sequence: **`dc cvau` -> `dsb ish` -> `ic ivau` -> `dsb ish` -> `isb`** per `CTR_EL0` and `SPEC-STENCIL-FMT` §6). Then update the **RW atomic indirection pointer** (`release` store) to the sealed `PROT_READ` dispatch table (§6.3).
3. **HVCI / MDWE / Apple Hardened-Runtime Fallback:** On `ProhibitDynamicCode`, `HVCI_KMCI`/`UMCI`, `PR_SET_MDWE`, `execmem=0`, `EACCES`/`EPERM`, `ERROR_DYNAMIC_CODE_BLOCKED (1655)`, or `AION_STENCIL_MODE=rodata`: if `bit0 (RODATA_FALLBACK) == 1`, verify `0xC3`, populate OS-page-aligned `AionCalibTable`, seal `PROT_READ`/`PAGE_READONLY`, bind pointer slot in `.aion.cptr`/`.aioncp` (zero `PROT_EXEC` allocs); if **`bit0 == 0`**, **FAIL CLOSED** (`STENCIL_WX_DENIED_FALLBACK`).
4. **Boot-Gate Disk Cache (`<= 1 MiB`, `slot_count <= 4096`):** `cache_key_0xC2[32] || fmt_version(u32_le) || slot_count(u32_le) || slots_le[N*8] || mac_0xC4[32]` (`N <= 4096`). Open via `SafeRelPath` (§7.5), mode `0700`/`0600`, `fstat` `S_ISREG && st_nlink == 1`, exact `st_size`, atomic `O_CREAT|O_EXCL|O_NOFOLLOW` + `fsync` + `rename`. **ASLR Rule:** `slot_type in {5,6}` zeroed on store, rejected if non-zero on load.

---

## 3. Residency-Aware `@route`, `Policy` (20 Keys) & WSL2 Target Matrix

### 3.1 Canonical `@route` Syntax (`0xA3` `"ro"` — Closes `0xA4` Downgrade Gap)
```aion
@epoch(1)
@effects(device.dispatch,io.fs)
@policy(
  cuda_mem_cap_mb=1536,
  gpu_sat_limit=8,
  hybrid_split=true,
)
@policy_ext{hybrid.cpu_simd_ratio_pm=250,hybrid.gpu_ratio_pm=750}
@route(
  ColdDisk=>io.unpack_and_fma(fallback=scalar-ref),
  HostAoSoA=>dsp.avx512(fallback=scalar-ref),
  UnifiedShared=>dsp.npu(on=npu_queue_saturated,fallback=scalar-ref),
  DeviceVRAM=>dsp.sm120(on=gpu_queue_saturated,fallback=scalar-ref),
)
@oracle{alu::fma<f32>(x,gain,bias)}
@variant(scalar-ref,AoS,0,1){alu::fma<f32>(x,gain,bias)}
@variant(x86-avx512,AoSoA-16,0,16){simd::vfma<f32,16>(x,gain,bias)}
@variant(cuda-sm120,SoA-32,0,32){simd::vfma<f32,32>(x,gain,bias)}
@variant(iree-npu,SoA-64,0,64){simd::vfma<f32,64>(x,gain,bias)}
fn dsp.route_fma(x:f32,gain:f32,bias:f32)->out:f32{
  return alu::fma<f32>(x,gain,bias);
}
```
- **Enclosing Field & `B2-obj -> B2` Normalization (`0xA3`):** On `FnNode`, field **`"ro"`** holds `B2-obj` `{"k":"Ro","arms":[{"rs":r,"cl":c,"on":o,"fb":f},...]}` (no top-level `"k"` collision with `FnNode`). Before `0xA3` hashing, `aion-ir` normalizes deterministically to `B2` `"ro": [[r, c, o|null, f], ...]` sorted ascending by `rs` (`"ColdDisk" < "DeviceVRAM" < "HostAoSoA" < "UnifiedShared"`). Mutating any arm flips **`0xA3`**, leaving `0xA1` unchanged while invalidating `0xB1`/`0xB2`. Multiline `@route(...)` enforces trailing `,\n` (`TRAILING_COMMA_MISMATCH`).
- **Pre-Split Table:** Indexed branchlessly by `(residency_tag: 2b, sat_bits: 2b)` (16 slots). `DeviceVRAM` checks `gpu_queue_saturated` first; `UnifiedShared` checks `npu_queue_saturated` first (Schmitt + dwell hysteresis, `SPEC-GPU-HYBRID` §3.1).

### 3.2 Closed Soundness, `Policy` (20 Keys) & `SPEC-GPU-HYBRID` §8 Law 2
1. **Receipt Tier Gate:** Tier-1 `:smt-proved` caller routes only to callees with valid `0xB1` (Tier-2 requires `>=100k` `0xB2`, Contract 6).
2. **Equivalence Excluding `id`:** `effects(callee) subset_eq effects(caller)` (`ROUTE_EFFECT_ESCALATION`) and matching signature, refinement, and `:scalar-oracle` excluding `id` (`ColdDisk` uses explicit `DiskSpan` transcode adapter).
3. **Closed `on=` & `fallback=`:** `sat_pred` closed to `gpu_queue_saturated | npu_queue_saturated`; `fallback` matches a verified `@variant` with portable `scalar-ref` fallback (`INVALID_ROUTE_SPEC`). `hybrid_split=true` rejects `cuda_mem_cap_mb == 0`.
4. **`Policy` (20 Closed Keys, `SPEC-001` §8):** Split ratios use `policy_ext` (`0xA4`): `hybrid.gpu_ratio_pm`, `hybrid.cpu_simd_ratio_pm` (`0..=1000`, `sum==1000`), `hybrid.sat_low_pm` (`100..=900`, def `625`), `hybrid.sat_dwell_epochs` (`0..=64`, def `4`), `hybrid.chunk_kb` (`4..=4096` pow2, def `64`), `hybrid.ratio_mode` (`"static"|"ema"`).
5. **`:fp :strict` Law 2:** Chunk-level pre-reduction is **FORBIDDEN** under `:fp :strict`; chunks write mapped outputs to `out_pin[0..n-1]` (tail `N % lcm(16,32)` masked/scalar) and `Stage N-2` runs a single left-to-right scalar fold from `acc = a[0]` (`n==0` identities: `+0.0f`/`1.0f`/`+Inf`/`-Inf`). Chunk partials require Tier-1 `:smt-proved` `:fp :reassociative`.

### 3.3 WSL2 Silicon Verification Matrix & Strict-IEEE Flags (`12 <= isa_mask <= 63`)
| Target(s) | `isa_mask` | Layout | Required Flags & Container / Host Tool | Hard Cap / Caveat |
| :--- | :---: | :---: | :--- | :--- |
| `scalar-ref` | `bit 0` | `AoS` (`1`) | `clang++ 23.1.8 -ffp-contract=off -frounding-math` + `FTZ=0,DAZ=0`; `rustc 1.101.0` | Mandatory portable fallback |
| `x86-avx2`/`avx512` | `1`/`2` | `AoSoA-8`/`16` | `-ffp-contract=off -frounding-math`, `MXCSR FTZ=0,DAZ=0`; `llvm-mca -mcpu=znver4` + `libhwloc` | Zero `VZEROUPPER` internal |
| `arm64-neon`/`sve2` | `3`/`4` | `AoSoA-4`/`V` | `aarch64-linux-gnu-g++ -ffp-contract=off`; QEMU `aarch64` (`SPEC-ARM64-SVE2`) | Functional-only (no timing) |
| `cuda-sm120` | `6` | `SoA-32` (`128B`) | `nvcc -ccbin /usr/bin/g++-13 -arch=sm_120 -std=c++20 -O3 --fmad=false --ftz=false --prec-div=true --prec-sqrt=true` | `AION_CUDA_TEST_MEM_CAP_MB=1536` |
| `slang-spirv` | `8` | `SoA-32` (`128B`) | `spirv-val --target-env spv1.5` (`NoContraction`/`DenormPreserve`/`SignedZeroInfNanPreserve`) + `llvmpipe` | Static/functional; no hw Vulkan |
| Future targets | `12..63` | Per RFC | Auto `0xB2 >=100k` fuzz + dual-grammar reload | `semver:minor`, `0xA1`/`0xA2` unchanged |

---

## 4. `StorageSchema` Wire Layout & Bidirectional `transcode` (Contract 8)

```aion
@epoch(1)
storage io.frame_v2 endian(le) runtime(FrameTile){
  sample:f16 @bits(0,16) bounds(f16(-1.0)..f16(1.0)) transcode(unpack_fp16_to_f32,pack_f32_to_fp16,rounding=rn),
}
```
- **Schema Delta (`0xA1`, Supersedes `"tb"`):** Per-field adds `"bd":[lo,hi]`, `"tc":[unpack_id, pack_id|null]`, and `"rm":"rn"|"rz"` (default `"rn"`, IEEE-754 ties-to-even; `"rz"` truncate toward zero for `pack`). Bounds use **typed `FpConst`/`Lit` wire encodings** (`{"k":"Fp","t":"f16","b":"0x8000"}` preserves `-0.0` vs `+0.0` `0x0000`, `f16`/`bf16`/`f32`/`f64`; integers use typed `Lit` decimal strings). Sorted non-overlapping `@bits(off, width)` (`1 <= width <= bitwidth(wire_type)`), trailing `,\n`, closed `endian` (`le | be`).
- **Ordered `bounds(lo..hi)` & Subnormal Preservation:**
  - **`FloatType` (`f16`, `bf16`, `f32`, `f64`):** `isfinite(lo) && isfinite(hi) && fle(lo, hi) && isfinite(x) && fle(lo, x) && fle(x, hi)`. Rejects `qNaN` (e.g. `f16 0x7e00`), `sNaN` (`0x7c01`), `±Inf` (`STORAGE_BOUNDS_NAN`); accepts `-0.0`, `+0.0`, **all subnormals (`FTZ=0, DAZ=0` mandatory)**, and closed endpoints `[lo, hi]`.
  - **`IntType`:** Signed `le_s(lo, x) && le_s(x, hi)` or unsigned `le_u(lo, x) && le_u(x, hi)` with `lo <= hi`.
- **Proof-Gated Disk-Ingress Validation (Zero Unproved UB):** Untrusted bytes-at-rest (`mmap`/`io_uring`/`pread`/`IOCP`) may hold ANY bit pattern. **Tier-1 MUST emit a dominating runtime `ordered_bounds` validation check at disk ingress** and may emit `[[assume(ordered_bounds(x,lo,hi))]]` **ONLY downstream of that check** (or when wire bitwidth mathematically implies the bound, e.g., full-range unsigned `u8` in `0..255`). **Tier-2 (`:fuzz-sanitized`):** runtime `__builtin_trap()`, **zero `[[assume]]`, `__builtin_assume`, or `__restrict`**.
- **Single-Pass Zero-Bounce DMA:** `unpack` reads `mmap`/`io_uring` (POSIX, `pread` fallback) or IOCP (Windows) directly into `AoSoA-16`/`SoA-32` tiles in pinned `:ring-dma` `in_pin` (`slab_layout_tag` `b5`), governed by `RingSlot<'r, T>` -> `DmaFence<'r>` (§1). `effects(unpack)`/`effects(pack)` MUST be `["pure"]` or `["mem.arg_mut"]`; `unpack` requires `0xB1` or `>=100k` `0xB2`; `pack` preserves declared `bounds` under `rn`/`rz`.

---

## 5. `@deprecated`, `AutoUpgrade` & `MigrateDecl` (`k:"Mg"`)

### 5.1 `@deprecated` & `tombstones.rs` Lifecycle (`SPEC-002` §3.2)
- `@deprecated(since=2,min_removal_epoch=3,replace_with="dsp.tile16",rule_id="R_tile16",msg="use tile16")` hashes to **`adv` (`None`)** — zero `0xA1..0xA4` drift, zero recompiles (§7.2). Grace period: **`>= 2` minor releases AND `>= 1` full `:lang-epoch`**, single source of truth `crates/aion-ir/src/tombstones.rs`. Retired IDs, `CRC32` slots, `isa_mask` bits, CBOR tags, and `AionStatus` codes are never reused.

### 5.2 `MigrateDecl` (`k:"Mg"`), `0xA2` Oracle, `fp`, Dep Folding & Dual `AionAbiV1` Signatures
```aion
@epoch(2)
@intent("Migrate Tile8 AoSoA-8 state batch to Tile16 AoSoA-16")
@provenance(architect,2,dsp.migrate)
@effects(mem.arg_mut)
@fp(strict)
@deprecated(since=2,min_removal_epoch=3,replace_with="dsp.tile16",rule_id="R_tile16",msg="use tile16")
@migrate(from_epoch=1)
@ext{acme.owner="dsp"}
@policy_ext{acme.hint=1}
@oracle{transcode_tile_ref(src)}
migrate dsp.tile8_to_16(src:Batch<Tile8,8>)->Result<Batch<Tile16,16>,i32>{
  return transcode_tile(src);
}
```
- **Wire & Split Hashes (Contracts 1, 2, 3, 6):** `B2`/`B2-obj` carry `k:"Mg"`, `lang_epoch`, `i`, `fe` (`from_epoch`), `st` (`src_ty`), `dt` (`dst_ty`), `e` (`effects`), `f` (`"strict"|"reassociative"`), `in`, `out`, **`so` (`scalar_oracle`)**, `b` (`body`), `bx` (`body_ext`), and `RFC-012` §5.1 reachability-partitioned **`const_deps`/`nt_deps`** (`[[id, h_0xA1], ...]` sorted by `id`).
  - **`0xA1`:** `{lang_epoch, k, i, fe, st, dt, e, f, in, out, contract_ext?, const_deps?, nt_deps?}`. **`0xA2`:** `{so, const_deps?, nt_deps?}`. **`0xA3`:** `{b, bx, const_deps?, nt_deps?}`. **`0xA4`:** `policy_ext`. **`adv`:** `ext`, `@deprecated`.
  - **Receipts:** `0xB1 = BLAKE3-256(0xB1 || 0xA1 || 0xA3 || u32_le(fp_reassoc_max_ulp) || ver)` (Tier-1); `0xB2 = BLAKE3-256(0xB2 || 0xA1 || 0xA2 || 0xA3 || ver)` (Tier-2, `>=100k` fuzz; **zero `[[assume]]`, `__builtin_assume`, `__restrict`**).
- **Activation Gate:** Requires (1) `1 <= from_epoch < @epoch(N)` (`MIGRATE_INVALID_EPOCH`); (2) valid `0xB1` OR `0xB2` receipt (`MIGRATE_RECEIPT_MISSING`); (3) `effects` in `["pure"]`, `["mem.arg_mut"]`, or `["mem.arg_mut","arena.alloc"]` (no `io.*`, `clock.read`, `ffi.external`); (4) quiescent drain (§6.3).
- **Dual `AionAbiV1` Lowering (No Raw `Batch` per `SPEC-001` §4; Mutually Exclusive Ownership):** Physical layout is explicit: `src` = packed `AoSoA-8` (`32B`-aligned `Tile8`), `dst` = packed `AoSoA-16` (`64B`-aligned `Tile16`), counts in **elements**.
  - **Caller-owned (default `:epoch-arena`):** `extern "C" AionStatus aion_migrate_tile8_to_16(const Tile8* src, uint64_t src_elems, Tile16* out_ptr, uint64_t out_cap, uint64_t* out_len, int32_t* out_err)` — checks `out_cap >= required_elems` (`ERR_OOB` on short cap); on non-`AION_OK`, **caller rolls back its own arena cursor** (NEVER calls `AionDropFn` on caller memory!).
  - **Callee-allocated:** `extern "C" AionStatus aion_migrate_tile8_to_16_alloc(const Tile8* src, uint64_t src_elems, Tile16** out_ptr, uint64_t* out_size, uint64_t* out_align, uint64_t* out_len, AionDropFn* out_drop_fn, void** out_drop_ctx, int32_t* out_err)` — callee frees uncommitted temps via its own `AionDropFn` on `Err`, and on `AION_OK` transfers `ForeignOwned<'lib, _>` freed solely by `(*out_drop_fn)(*out_drop_ctx, *out_ptr, *out_size, *out_align)` inside the allocating DLL.

### 5.3 4-Slot `ext` Legality Across All 11 Top-Level Kinds (`SPEC-002` §2.1)
| Slot | Hash | Legal Top-Level Kinds (`7 -> 11`) | Write ACL | Unknown-Key Behavior |
| :--- | :---: | :--- | :--- | :--- |
| `@ext` | `adv` | **All 11** (`ModuleMix`, `Struct`, `StorageSchema`, `Enum`, `FnNode`, `ExternCppNode`, `MiniModelNode`, `ConstDecl`, `NewtypeDecl`, `ConstSlotDecl`, `MigrateDecl`) | `human`/`arch`/`spec`/`imp` (`breaker` RO) | Preserve & ignore |
| `@policy_ext` | `0xA4` | **All 11** (never alters `fp_reassoc_max_ulp`/`max_ulp`) | Same as `@ext` | Preserve & ignore |
| `@body_ext` | `0xA3` | **4 callable kinds only:** `FnNode`, `ExternCppNode`, `MiniModelNode`, **`MigrateDecl`** | Same as `@ext` | Fail closed unless `<ns>.fallback:"ignore_hint"` |
| `@contract_ext` | `0xA1` | **All 11** (`aion.deterministic_nan`: `Fn`/`Model`/`Migrate`; `aion.abi_min_align`: `Struct`/`Fn`/`Extern`/`Const`/`Migrate` — excl. `Newtype` per `RFC-012`) | **`human` (`/approve`), `architect` only** | Fail closed |

- **Epoch Evolution:** `v0.1` uses **Option A** (pre-freeze `lang_epoch=1`). Post-freeze uses **Option B**: bump `lang_epoch`, run pure/total/idempotent `AutoUpgrade` (`R1..R6`), emit `0xB3` chained receipts against `0xB5` `ruleset_hash`, link via `prev_contract_hash` + `upgrade_chain_hash` (`ERR_EPOCH_MISMATCH = 7`).

---

## 6. Contract 11 Cross-DLL Lifecycle, Quarantine & Hot-Swap Drain

### 6.1 Boot-Gate Discovery, `dlmopen` API & Immutable `ExternVTable`
- **Manifest (`.aim` `extern_libs`, `<=2ms`):** Sorted by `(lib_id, tier, semver)`, validating normalized `semver`, `required_symbols`, optional `sha256`, and `authenticode_required`.
- **Anti-Hijack Loading (`SPEC-001` §10 symbolic tokens -> exact OS calls):**
  - POSIX: `dlopen(path, RTLD_LOCAL | RTLD_NOW)`; optional isolated namespace (manifest `"DLMOPEN_NEWLM"`) calls **`dlmopen(LM_ID_NEWLM, path, RTLD_LOCAL | RTLD_NOW)`** (`LM_ID_NEWLM = -1` is the first `Lmid_t` arg in `/usr/include/dlfcn.h`, **never** OR'd into mode bits!).
  - Windows: `LoadLibraryExW(qualified_path, NULL, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32)` — requires a **fully-qualified path** resolved from a verified `SafeRelPath` dir handle (`ERROR_INVALID_PARAMETER` otherwise; never raw absolute paths in `.aim`).
  - Resolve symbols per-handle via `dlsym(handle, sym)` / `GetProcAddress(hmod, sym)` — never `RTLD_DEFAULT`.
- **Immutable `ExternVTable`:** Page-aligned `PROT_READ`/`PAGE_READONLY` table keyed by `(lib_id, semver_range, abi_fingerprint_blake3)`.

### 6.2 Strict `AionAbiV1` (`0x0001_0000`), Win64 SEH, Driver Hygiene & Sanitizers
- **Zero Non-C Wire Types:** STL, `repr(Rust)`, RTTI, exceptions, `Result`/`Option`/`Batch`/`DiskSpan`/`Vec`/`ResidencyTag` forbidden across `.dll`/`.so`/`.dylib` (`ABI_FORBIDDEN_TYPE`). `Result<T,E>` lowers to `AionStatus fn(..., T* out_ret[, E* out_err])` (`AionStatus` `0..7`). Handshake: `aion_capsule_handshake_v1(const AionHostCaps*, AionCapsuleDescriptor*)`.
- **Caller-Trampoline Epoch Decrement:** The atomic packed Epoch Quiescent Counter (§6.3) increments **before** entering the callee and decrements in the **host/caller-side trampoline strictly AFTER the callee returns** — never inside the callee's `__exit:`.
- **Exceptions, Win64 SEH & Driver Hygiene:** All `ExternCppNode` transitions wrap C++ `noexcept`/`catch(...) -> AionStatus::ERR_TRAPPED_EXC` **AND** MSVC Win64 SEH **`__try`/`__except` -> `AionStatus::ERR_TRAPPED_EXC`** (`/EHsc` `catch(...)` misses `ACCESS_VIOLATION`/`INT_DIVIDE_BY_ZERO`). Save/restore `MXCSR` (`FTZ=0, DAZ=0`) and isolate `VZEROUPPER` at **both** `ExternCppNode` **and** CUDA/Vulkan/NPU driver boundaries (`SPEC-GPU-HYBRID` §5; zero `VZEROUPPER` inside AION-to-AION capsules). Cross-CRT heaps never mix; FFI data arenas emit `AoS`.
- **FFI Quarantine & `TSan` (Contract 10):** `:effects [ffi.external]` calls (`ExternCppNode`/`ExternVTable`) test under **guard-page arena canaries + `ASan`/`UBSan` quarantine** (`INFRA-001` §4 `ffi_quarantine`, RSS cap `2 GiB`), separate from stencil `[PROT_NONE][RX][RO][PROT_NONE]` code framing. Concurrent hot-swap/epoch-drain, `:ring-dma`, CCD fiber, and flight-recorder paths require **`TSan`** verification.

### 6.3 Live Stateful Hot-Swap & Atomic Drain Sequence
State packs into **`_Atomic(uint64_t) epoch_state = (draining:1 << 63) | active_epochs:63`**. Live dispatch reads an **RW atomic indirection pointer** `_Atomic(const AionDispatchTable*) slot_ptr` pointing to an immutable sealed `PROT_READ`/`PAGE_READONLY` table (never writes directly into `PROT_READ` pages).
1. Load & handshake `v_new`; verify `0xC0..0xC4` or `0xB3` chain and `MigrateDecl` `0xB1`/`0xB2` receipt.
2. Admission uses a CAS loop rejecting new entries while `draining == 1` (or `seq_cst` increment-then-recheck). Set `draining = 1` atomically (`fetch_or(1ULL<<63)`); wait until **`(epoch_state & ~(1ULL<<63)) == 0 && pending_workers == 0 && cuda_ops_in_flight == 0`** and all GPU events return **non-`cudaErrorNotReady`** (`SPEC-GPU-HYBRID` §5). On timeout: **reset `draining = 0`** (`release`) and abort with `DLL_QUIESCENT_TIMEOUT` without unloading `v_old`.
3. Execute `aion_migrate_*` using caller-owned destination arena (or callee-alloc variant, §5.2). On non-`AION_OK`: roll back caller arena cursor (or invoke callee `AionDropFn`), **reset `draining = 0`**, and abort keeping `v_old`.
4. Atomically `release`-store `slot_ptr = &v_new_ro_table`, clear `draining = 0`, and drain any remaining `v_old` caller frames to `0`. Invoke `v_old`'s **teardown export** (runs `munmap`/`VirtualFree` + `AionDropFn` **inside `v_old`**, then returns cleanly). Only **after** teardown returns and all counters are `0` does the **host loader** invoke `dlclose`/`FreeLibrary`.

---

## 7. Grammar, `B2-obj`, `.aib`, Incremental Build, Diagnostics & Safe Open

### 7.1 Normative Lark Grammar, `B2-obj` Schema, `.aib` & Projection Determinism
```lark
gate_decl: "const_slot " ident ":" ("u32"|"u64"|"i32"|"i64") " flags(" flag_list ")" "=" "probe(" probe_key "," typed_lit "," typed_lit ".." typed_lit ")" ";"
route_attr: "@route(\n" ("  " res_tag "=>" ident "(" ("on=" sat_pred ",")? "fallback=" target "),\n")+ ")"
storage_fext: "bounds(" typed_lit ".." typed_lit ")" (" transcode(" ident ("," ident)? (",rounding=" ("rn"|"rz"))? ")")?
migrate_decl: "@migrate(from_epoch=" INT ")\n" "migrate " ident "(" param_list ")->" type "{\n" stmt+ "}"
```
- **`B2-obj` Relaxed-String `json_schema`:** `additionalProperties:false`, zero `prefixItems`, unconstrained `{"type":"string"}` for idents/symbols/typed `Lit`/`FpConst` strings (key order matches `properties` for `llguidance` fast path; all regex/sort/cap checks run post-parse in `aion-ir`). `FnNode.ro` holds `{"k":"Ro","arms":[...]}` normalized to sorted `B2` tuples before `0xA3`.
- **`.aib` `Tuple-CBOR` (RFC 8949 `canonical=True`):** Native `bstr` for `ByteLit`, tagged arrays `["Gs",epoch,id,ty,gk,gf,gd,gl,gh,e]`, `["Ro",[[rs,cl,on,fb],...]]`, `["Sf",n,t,off,w,bd,tc,rm]`, `["Mg",epoch,id,fe,st,dt,e,f,in,out,so,b,bx,const_deps,nt_deps]`. Rejects indefinite lengths/dup keys; blob `<=64 MiB`, depth `<=64`.
- **Round-Trip & Projection Determinism:** `format(parse(x)) == x` holds across `C1t_cc`, `B2`/`B2-obj`, and `.aib` (with alphabetical `flags`, sorted `ro` arms, typed `Lit`/`FpConst`). `--lang=cpp23|rust` and `--simd=*`/`--gpu=*` projections lower `const_slot`, `@route`, and `transcode` deterministically with identical `0xA1..0xA4` hashes.

### 7.2 Incremental `BLAKE3` Object Cache & `<150ms` `mold 3.0.0` Re-Link (`RFC-004` §3.1)
- One TU per node/capsule (`ConstSlotDecl` stencils, `@route` stubs, `StorageSchema` transcoders, `MigrateDecl` capsules, and isolated `ExternCppNode` SEH/`noexcept` trampoline stub TUs). Cache key: `BLAKE3-256(codegen_ast_hash || compiler_version || flags_hash || mode)` under `/opt/aion-build/obj/`.
- Advisory `@deprecated` (`adv`) edits trigger **zero** recompiles. `.aion.stencil`/`.aion.reloc` `NO_MERGE` + `aion_stencil_dir_v1` export retention preserve **`<150ms` cached `mold 3.0.0` incremental capsule re-link** (`INFRA-001` §5.1).

### 7.3 Hash Deltas, `RESERVED_CONTRACT_KEYS` (`50 + 18 = 68`) & Role ACLs
- **`0xA1`:** `ConstSlotDecl.{lang_epoch,ty,gk,gf,gd,gl,gh,e}`, `StorageSchema.fields[].{bd,tc,rm}`, `MigrateDecl.{lang_epoch,fe,st,dt,e,f,in,out,const_deps?,nt_deps?}`. **`0xA2`:** `MigrateDecl.{so,const_deps?,nt_deps?}`. **`0xA3`:** `FnNode.ro`, `MigrateDecl.{b,bx,const_deps?,nt_deps?}`. **`0xA4`:** 20-key `Policy` + `policy_ext`. **`adv`:** `@deprecated`, `@ext`.
- **`RESERVED_CONTRACT_KEYS` (`68`):** Appends `{bounds, const_val, decl_type, decreases, deprecated, dst_ty, from_epoch, gate_default, gate_flags, gate_key, gate_max, gate_min, invariant, max_depth, max_iters, route, src_ty, transcode}` to `SPEC-002`'s 50 keys (`EXT_CONTRACT_TAMPER` on any dot-segment match).
- **Role ACLs:** `Architect` owns `0xA1`/`@contract_ext`; `Silicon Specialist` mutates only `:body`/`:variants`/`:policy`/`@route` (`0xA3`/`0xA4`); `Adversarial Breaker` is read-only. Secrets, env vars, and host paths are forbidden in all artifacts and counterexamples.

### 7.4 Contract 9 Diagnostics (`<= 250` UTF-8 B, Zero Error-Wall Leakage)
- **Toolchain/OS Error Normalization:** Raw `dlerror()`, `GetLastError()`, `nvcc`, `spirv-val`, `llvm-mca`, `ESBMC` counterexamples, and `libFuzzer` diffs are **never leaked** verbatim. Runtime/tooling maps them into the 5-key JSON envelope (`error_code`, `node_id`, `violated_clause_idx`, `minimal_counterexample_inputs`, `suggested_ast_repair_op`), stripping host paths/C++ walls, `encode_bytelit`-redacting values (`<= 24` UTF-8 B), and applying **UTF-8 byte-safe** `SPEC-002` §6 4-step trimming. **`suggested_ast_repair_op` is enum-closed at `<= 16` UTF-8 B** so step-4 truncation never corrupts opcodes:

| `error_code` | `clause` | `suggested_ast_repair_op` (`<=16 B`) | Loader / Source Reconciliation |
| :--- | :---: | :--- | :--- |
| `CONST_SLOT_BOUNDS` | `0` | `clamp_slot_bnd` | Reconciles `SPEC-STENCIL-FMT` `STENCIL_VALUE_OUT_OF_BOUNDS` |
| `CONST_SLOT_MUT_OR_POW2` | `1` | `fix_slot_flags` | Reconciles `SPEC-STENCIL-FMT` `STENCIL_NON_POW2` |
| `STENCIL_WX_DENIED_FALLBACK` | `0` | `set_rodata_bit0` | HVCI/MDWE denial w/ `bit0==0` |
| `ROUTE_EFFECT_ESCALATION` | `2` | `widen_route_eff` | Callee effects exceed caller |
| `INVALID_ROUTE_SPEC` | `3` | `fix_route_arm` | Bad `on=`/`fallback=` or `libFuzzer` `@route` diff |
| `HYB_BAD_POLICY` | `0` | `fix_hyb_ratio` | `hybrid.*` ratio/cap violation |
| `STORAGE_BOUNDS_NAN` | `0` | `reject_nan_wire` | Disk-ingress `NaN`/`±Inf`/OOB or `transcode` diff |
| `MIGRATE_INVALID_EPOCH` | `0` | `set_fe_lt_epoch` | `!(1 <= fe < epoch)` |
| `MIGRATE_RECEIPT_MISSING` | `1` | `verify_b1_or_b2` | Missing `0xB1`/`0xB2` receipt |
| `ERR_EPOCH_MISMATCH` | `7` | `rechain_0xb3` | Cross-epoch skew or `0xB3` forgery |
| `EXT_CONTRACT_TAMPER` | `0` | `drop_shadow_key` | Dot-segment in `RESERVED_CONTRACT_KEYS` |
| `EXT_SLOT_FORBIDDEN_FOR_KIND` | `0` | `drop_ext_slot` | Illegal `ext` slot for top-level kind |
| `DLL_QUIESCENT_TIMEOUT` | `0` | `drain_epoch_ctr` | `dlerror()`/`GetLastError()`/GPU drain timeout |
| `ABI_FORBIDDEN_TYPE` | `0` | `lower_c_abi_ptr` | Non-C ABI type or `nvcc`/`spirv-val`/`llvm-mca` ABI reject |

### 7.5 Cross-Platform Safe File Open (`SafeRelPath`)
| Platform | Symlink / Traversal Guard | Post-Open Handle Check | Async I/O / Fallback |
| :--- | :--- | :--- | :--- |
| **Linux / POSIX** | `openat2(O_NOFOLLOW, RESOLVE_BENEATH \| RESOLVE_NO_SYMLINKS)` (macOS: per-component `openat` + `O_NOFOLLOW`) | `fstat`: `S_ISREG(st_mode) && st_nlink == 1`, mode `0700`/`0600`, uid match | `io_uring` -> `pread`/`pwrite` |
| **Windows** | `CreateFileW` + `FILE_FLAG_OPEN_REPARSE_POINT`, relative to verified dir handle | `GetFileInformationByHandle`: non-reparse, `nNumberOfLinks == 1` | IOCP |

---

## 8. Live Verification Evidence, Cross-Doc Notes & Exit Gates

- **Live Container Evidence (`/tmp/verify_rfc014.py` invoking `/tmp/verify_rfc014_bounds.c`; `cbor2 6.3.0`, `blake3 1.0.12`, `llguidance 1.11.0`, `ESBMC 8.9.0` / `Bitwuzla 0.9.0`, `prlimit --as=8589934592 --cpu=1 --nofile=128 --core=0 --fsize=67108864`):**
  - **Hashes & Receipts:** `gs_a1=6c4750e2c2a9` (flips on `gh`); **genuine pre/post `@route` edit:** `fn_a1=a91814aaf175` invariant while `fn_a3_pre=6af72a904914` -> `fn_a3_post=f98bc6ff2918`; `mg_a1=4d09da68992e` (flips on `fe`/`f`/`const_deps`), `mg_a2=08f3b89d90aa` (flips on `so`), `mg_a3=a844982a9790` (flips on `bx`); `mg_b1=ec257f406f5a`, `mg_b2=b77fc5016cbf`.
  - **Round-Trip, Typed Wire & `NO_PROLOGUE`:** `6/6` JSON + canonical CBOR pass; `u64 > 2^53` decimal string preserved; `f16 -0.0` (`0x8000`) != `+0.0` (`0x0000`); `entry.flags & ~0x40 == src_flags` (`0x45`/`0x05`).
  - **Diagnostics & Keys:** **`14/14`** codes `<= 250` UTF-8 B (`max=208 B`, multi-byte UTF-8 step-4 `168 B`, **`repair_op_truncated=0`**); `RESERVED_CONTRACT_KEYS` = **`50 + 18 = 68`**.
  - **`llguidance 1.11.0` (`B2-obj`, mixed-ASCII 128K vocab, byte-by-byte tokenizer):** `compile_med=0.90ms`, **`p50=10.59 µs`, `p95=19.32 µs`, `p99=29.85 µs`** (`Gs=230B/230tok`, `Ro=320B/320tok`, `Sf=171B/171tok`, `Mg=244B/244tok`).
  - **`ESBMC` (`--overflow-check`; cold CLI `ms` vs `300ms` persistent `.goto` exit gate):** `rfc014_const_slot_sym.c` `VERIFIED` (`asserts=1`, `props=1/1`, `vccs=1`, `637ms`); `rfc014_storage_ingress_dom.c` `VERIFIED` (`asserts=1`, `props=21/21`, `vccs=21`, `596ms`); `rfc014_migrate_abi.c` (`--enforce-contract --function aion_migrate_tile8_to_16`, `Tile16` + `out_cap`/`out_len`) `VERIFIED` (`asserts=0`, `props=37/37`, `vccs=86`, `470ms`); `verify_rfc014_bounds.c` (`f16`/`bf16`/`f32`/`f64` `qNaN`/`sNaN`/`±Inf`/`-0.0`/min-subnormal/endpoints) `VERIFIED` (`asserts=28`, `props=48/48`, `vccs=102`, `575ms`).
- **Cross-Doc Reconciliation Notes (Sync on `/approve`):** (1) `RFC-011` §5.1 L199: sort `flags(POW2,NON_ZERO)` -> `flags(NON_ZERO,POW2)`; (2) `RFC-011` §5.4: remove `NewtypeDecl` from `aion.abi_min_align` (`RFC-012`); (3) `SPEC-001` §10: clarify `"DLMOPEN_NEWLM"` is a manifest token lowering to `dlmopen(LM_ID_NEWLM, path, RTLD_LOCAL | RTLD_NOW)`; (4) `SPEC-STENCIL-FMT`: record emitter-synthesized `NO_PROLOGUE` masking rule.
- **Unclosed Exit Gates:** (1) Full `aion-runtime` boot-gate `<=2ms` + HVCI/MDWE CI (`v0.4`); (2) real `o200k_base`/`Llama-3`/`Qwen` `B2-obj` `p99<=100 µs/tok` & target `~150–400` BPE token check (`v0.1`); (3) persistent `.goto` `ESBMC` worker `<=300ms`/node (`v0.2`); (4) multi-version Win64/POSIX DLL coexistence, `TSan` drain & `1M` differential fuzz (`v0.3`); (5) live `8->16` hot-swap + `<150ms` `mold` re-link benchmark (`v0.5`).
