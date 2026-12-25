# SPEC-ARM64-SVE2: Scalable-Vector ARM64 SVE2/SME2 Backend & `AoSoA-V` Tile Strategy

**Status:** Phase-A Specification (`Task #22`, `pipeline:spec`, `semver:minor`, `milestone:v0.4`)
**Governance:** `Contract 1` (`0xA1..0xA4`, 4-slot ext envelope), `Contract 3` (`Batch<Struct, N>` & `:fp :strict`), `Contract 4` (`:epoch-arena`/`:ring-dma`), `Contract 6` (Tier-1/2 proofs, `prlimit`, `>=100k` fuzz), `Contract 7` (boot gate & Copy-and-Patch W^X), `Contract 8` (`:storage-layout` transcoders), `Contract 9` (`<=250` B JSON diagnostics), `Contract 10` (`depth <= 64`, `tokens <= 2048`, `unroll <= 16`, line `<= 32 KiB`), `Contract 11` (`AionAbiV1`, `RTLD_LOCAL | RTLD_NOW`, `SafeRelPath` + `O_NOFOLLOW`/`RESOLVE_BENEATH`).
**Upstream / Siblings:** `T09` (`docs/brainstorms/01_silicon_variants_and_residency.md`), `SPEC-001` (`docs/specs/SPEC-001_complete_ast_nodes_and_op_catalog.md`), `SPEC-002` (`docs/specs/SPEC-002_syntax_extensibility_and_epoch_evolution.md`), `INFRA-001` (`docs/specs/INFRA-001_wave_conformance_runner.md`), `SPEC-STENCIL-FMT` (`docs/specs/SPEC-STENCIL-FMT.md`), `RFC-009` (CCD fibers).

---

## 1. Scope, Core Thesis & ARM64 Scalable-Vector Landscape

Fixed-width `ARM64 NEON` (`AoSoA-4`, `16B`) caps vector utilization at `128` bits across servers and accelerators implementing ARMv9 `SVE2` (`128..2048` bits) and `SME2` streaming matrix extensions. Conversely, compiling separate fixed-width capsules for every possible vector length (`16` legal SVE widths in `128`-bit increments, including **non-powers-of-two** `384`, `640`, `768`, `896`, `1152`, `1920` bits) bloats `.aim` payloads and breaks binary portability across cloud/edge silicon.

**AION's Thesis:** Lower `Batch<Struct, N>` + `ForLanes` (`lanes: "scalable"`) to a **single Vector-Length Agnostic (VLA) `arm64-sve2` capsule** (`AoSoA-V`, `isa_mask` `bit 4`, `0x0010`) using hardware predicates (`p0..p7`) with **zero peel loop and zero scalar tail**. Isolate `SME2` streaming/matrix execution (`PSTATE.SM` / `PSTATE.ZA`) inside tightly guarded `__arm_locally_streaming` kernels that never leak streaming state or sizeless ACLE types across `AionAbiV1` boundaries.

| Target Microarchitecture | Base SVE/SVE2 `VL` | SME / Streaming `SVL` | Cache Line | AION Strategy & Calibration Status |
| :--- | :---: | :---: | :---: | :--- |
| AWS Graviton3 / Neoverse V1 | `256` b (`32` B) | none | `64` B | Single `arm64-sve2` binary (`:calibration :unprobed`) |
| Neoverse N2 / V2 / Graviton4 | `128` b (`16` B) | none | `64` B | Dual-issue SVE2 (`AoSoA-V` matches `16B` stride; `:unprobed`) |
| Fujitsu A64FX | `512` b (`64` B) | none | `256` B | Full 16-`f32` lanes, zero recompile (`:unprobed`) |
| Custom HPC / Research Cores | `384`/`640`/`768`..`2048` b | optional | `64`–`128` B | Non-pow2 `VL` safe; zero `x & (V-1)` masks (`:unprobed`) |
| Apple M4 / ARMv9.2+ SME2 | `128` b (or NEON-only) | `512` b (`64` B) | `128` B | `SME`/`SME2` streaming `ZA` outer-product path (`RFC-015a`/`RFC-015b`) |

*Constraint:* Latency constants for ARM64 are NEVER calibrated on QEMU (`T09`); unprobed builds ship conservative static defaults marked `:calibration :unprobed`.

---

## 2. Runtime `VL` Discovery (`cntb`/`svcntw`), `SVL` & Stencil Integration

### 2.1 Valid Hardware Vector Lengths & Element Counts
SVE defines `VL = 128 * k` bits for `k ∈ {1..16}` (`16` legal widths, **NOT** restricted to powers of two). At runtime, code queries live width directly from architectural instructions — never from compile-time `sizeof(svfloat32_t)` (which is ill-formed in C/C++ ACLE):

| `VL` (bits) | `cntb` / `svcntb()` (B) | `svcnth()` (`f16`/`u16`) | `svcntw()` (`f32`/`u32`) | `svcntd()` (`f64`/`u64`) | QEMU 8.2.2 Flag (`-cpu max,`) |
| :---: | :---: | :---: | :---: | :---: | :--- |
| `128` | `16` | `8` | `4` | `2` | `sve-default-vector-length=16` |
| `256` | `32` | `16` | `8` | `4` | `sve-default-vector-length=32` |
| `384`\* | `48` | `24` | `12` | `6` | `sve-default-vector-length=48` |
| `512` | `64` | `32` | `16` | `8` | `sve-default-vector-length=64` (default) |
| `640`\* | `80` | `40` | `20` | `10` | `sve-default-vector-length=80` |
| `768`\* | `96` | `48` | `24` | `12` | `sve-default-vector-length=96` |
| `1024` | `128` | `64` | `32` | `16` | `sve-default-vector-length=128` |
| `2048` | `256` | `128` | `64` | `32` | `sve-default-vector-length=256` |

*\*Non-power-of-two widths (all `16` multiples from `16` to `256` bytes in `16`-byte steps are legal in ARM SVE).*

### 2.2 Boot-Gate Discovery & `VL` vs `SVL` Invariants
1. **Capability Probing (inside `<=2ms` boot gate, Contract 7):** Read `getauxval(AT_HWCAP)` (`HWCAP_SVE`, bit `22`) and `getauxval(AT_HWCAP2)` (`HWCAP2_SVE2`, bit `1`; `HWCAP2_SME`, bit `23`; `HWCAP2_SME_FA64`, bit `30`; `HWCAP2_SME2`, bit `37`; `HWCAP2_LUT`, bit `49` in Linux `uapi/asm/hwcap.h`, `#ifndef`-guarded because older sysroots stop at bit `47` `HWCAP2_LSE128`). On macOS/iOS, query `sysctlbyname("hw.optional.arm.FEAT_*")`; on Windows ARM64, query `IsProcessorFeaturePresent`.
2. **OS-Assigned `VL` / `SVL` Capture:** Read `prctl(PR_SVE_GET_VL) & PR_SVE_VL_LEN_MASK` (normal SVE `vl_bytes`) and, when `HWCAP2_SME == 1`, `prctl(PR_SME_GET_VL) & PR_SME_VL_LEN_MASK` (streaming `svl_bytes`, matching `rdsvl`). AION **never** mutates process `VL` via `PR_SVE_SET_VL` (avoiding silent corruption of sibling threads or third-party libs).
3. **`VL` Stability Rule:** On asymmetric/big.LITTLE SoCs or post-`fork` environments, a thread may observe a different `VL` if migrated without `hwloc` pinning (`RFC-009`). Every `:epoch-arena` holding `AoSoA-V` tiles stamps `arena.vl_bytes` at allocation; capsule entry asserts `svcntb() == arena.vl_bytes` (elided only inside a single pinned CCD epoch).
4. **Copy-and-Patch Stencil Compatibility (`SPEC-STENCIL-FMT`):** AION `aarch64` stencils use `ARM64_MOVZ_MOVK_64` (`kind=5`), `ARM64_ADRP_ADD_21` (`kind=6`), `ARM64_BL_REL26` (`kind=7`), and `ARM64_LDR_LIT_19` (`kind=8`), followed by `dc cvau; dsb ish; ic ivau; dsb ish; isb` (`__builtin___clear_cache`). Stencil `const_slot`s patch **byte-budget** cache tiles (`L1d`/`L2` bytes), prefetch byte offsets, and `N_sme_crossover` — **never** fixed lane counts (`4`/`8`/`16`) or assumed `VL == SVL`.

---

## 3. Predicate Registers (`p0..p7`, `p8..p15`, `PN0..PN15`) & Zero-Peel Tail Handling

### 3.1 Predicate Register Partition & Hardware Roles

| Register Bank | Width | ACLE Type | Hardware Role & Codegen Discipline |
| :--- | :---: | :---: | :--- |
| `p0..p7` | `VL/8` bits | `svbool_t` | **Governing predicates** (3-bit field in `ld1*`/`st1*`/`fmad`/`add`). `p0` = active loop mask; `p1` = `ptrue` / outer mask; `p2..p7` = branchless nested `If` / `select_mask` predicates |
| `p8..p15` | `VL/8` bits | `svbool_t` | **Non-governing predicates**: loop-carried flags, `mov`/`and`/`orr` storage, spilled `p0..p7` masks (zero stack traffic) |
| `FFR` | `VL/8` bits | implicit | First-Fault Register for speculative `ldff1*` scans (`setffr`/`rdffr`/`brkpa`). **Illegal (`SIGILL`) inside SME `SM=1`** |
| `PN0..PN15` (`SME2`) | `SVL/8` bits | `svcount_t` | **Predicate-as-counter** (`svwhilelt_c32`) governing 2- or 4-vector group loads (`ld1w {z0.s-z3.s}, pn0/z, [base, idx]`) without burning 4 `p0..p7` regs |

### 3.2 Zero-Peel, Zero-Scalar-Tail `ForLanes` Lowering
`ForLanes` with `lanes: "scalable"` and `tail: "mask"` (the `SPEC-001` default for `arm64-sve2`) emits **one unified loop** handling `N == 0`, `N < V`, non-multiples of `V`, and arbitrary pointer alignment with **zero peel loop** and **zero scalar epilogue**:

```c
// Lowered from FnNode { fp: "strict", body: ForLanes(lanes: "scalable", tail: "mask") }
void aion_vec_fma_sve(const float *a, const float *b, const float *c, float *out, uint64_t n) {
    uint64_t i = 0;
    svbool_t pg = svwhilelt_b32(i, n);              // whilelo p2.s, xzr, x4
    while (svptest_any(svptrue_b32(), pg)) {        // skips loop cleanly when n == 0
        svfloat32_t va = svld1_f32(pg, a + i);      // ld1w {z0.s}, p0/z, [x0, x5, lsl #2]
        svfloat32_t vb = svld1_f32(pg, b + i);      // ld1w {z1.s}, p0/z, [x1, x5, lsl #2]
        svfloat32_t vc = svld1_f32(pg, c + i);      // ld1w {z2.s}, p0/z, [x2, x5, lsl #2]
        svst1_f32(pg, out + i, svmla_f32_x(pg, vc, va, vb)); // fmad z0.s, p0/m, z1.s, z2.s
        i += svcntw();                              // incw x5
        pg = svwhilelt_b32(i, n);                   // whilelo p0.s, x5, x4  (unsigned, sets Z/N flags)
    }
}
```

Verified directly via `aarch64-linux-gnu-gcc 13.3.0 -O2 -march=armv9-a+sve2` (`15` instructions total for the entire kernel, zero scalar fallback path, zero peel loop).

### 3.3 Subtle Edge Cases & `SPEC-001` `SimdLaneOp` Lowering Laws
1. **Unsigned `whilelo` Wraparound Safety:** Because `whilelo` compares `(i + lane_idx) < n` in `u64` unsigned arithmetic and `incw` increments by `svcntw()`, `i` near `UINT64_MAX` is guarded by checking `n <= UINT64_MAX - svcntb()` (guaranteed for all addressable `Slice<T>` allocations, enforced by `aionc` bounds check / Tier-1 proof).
2. **Inactive-Lane Predication Parity (`SPEC-001` §7):** Merge masks emit `_m` (`fadd z0.s, p/m, z0.s, z1.s`, preserving `args[0]`); `load_maskz` emits `_z` (zeroing inactive lanes in `ld1w {z0.s}, p/z, [base, idx]`, avoiding false dependencies); unmasked pure ALU inside a predicated `ForLanes` emits `_x` (`svmla_f32_x`) where safe for finite Tier-1 ops, or `_m`/`_z` when trapping/NaN-preserving parity matters.
3. **Strict Ordered vs Reassociative Reductions (`Contract 3` / `Contract 6`):**
   - `:fp :strict` (`reduce_add`): **MUST** lower in non-streaming mode (`SM=0`) to **`fadda`** (`svadda_f32`, strict left-to-right sequential accumulate matching `SPEC-001` §7 `(((v0 + v1) + v2) + v_{L-1})`). Never emit `faddv` under `:strict`! **IEEE-754 `-0.0` parity:** initializing `float acc = 0.0f;` violates `SPEC-001` §7 because `(+0.0f) + (-0.0f) == +0.0f` under RNE (`reduce_add([-0.0f])` would return `+0.0f`, live-verified `0x00000000` vs `0x80000000`). Initialize **`acc = a[0]`** and loop from `i = 1` (explicitly returning `+0.0f` when `n == 0`); this holds across all IEEE-754 rounding modes (whereas `-0.0f` identity holds only under RNE).
   - `:fp :reassociative` (Tier-1 `:smt-proved` finite non-NaN only): lowers to **`faddv`** (`svaddv_f32`, tree reduction; live `objdump` confirmed: `faddv s0, p0, z0.s`).
   - **`reduce_mul` (no `fmulv`/`fmula` in ARM SVE/SVE2/SME):** `:fp :strict` routes to `SM=0`, initializing `acc = a[0]` (`1.0f` if `n == 0`), spilling each predicated vector load to a `<=256` B stack buffer (`f32`: `tmp[64]`, `svcntw() <= 64`, `64*4 = 256 B`; **`f64`: `tmp[32]`, `svcntd() <= 32`, `32*8 = 256 B`**), and multiplying `acc *= tmp[k]` left-to-right for `k < svcntp_b32(ptrue, pg)` (or `svcntp_b64`). **Contiguous-prefix invariant (UB / stack-leak guard):** `svst1_*` + `k < svcntp_*` is safe **ONLY** when `pg` is a contiguous prefix mask (strictly `svwhilelt_*`). Sparse predicate masks skip inactive lanes in `svst1_*`, causing `k < popcnt` to read **uninitialized stack bytes** — sparse masks MUST lower via **`svcompact`** into a dense prefix `0..popcnt-1` before `svst1_*`, or via an explicit per-lane `svptest` walk (zero-init alone is insufficient without lane filtering). Tier-1 `:reassociative` uses vector `svmul_f32_m` (init `1.0f`) plus an epilogue scalar/pairwise fold.

```c
// :fp :strict (SM=0) -> fadda s0, p0, s0, z1.s      | // Tier-1 :reassociative -> faddv s0, p0, z0.s
float reduce_add_strict(const float *a, uint64_t n) | // svfloat32_t vacc = svdup_f32(0.0f);
{   if (n == 0) return 0.0f;  float acc = a[0];     // for (uint64_t i = 0; ; i += svcntw()) {
    for (uint64_t i = 1; i < n; i += svcntw()) {    //     svbool_t pg = svwhilelt_b32(i, n);
        svbool_t pg = svwhilelt_b32(i, n);          //     if (!svptest_any(svptrue_b32(), pg)) break;
        acc = svadda_f32(pg, acc, svld1_f32(pg,a+i));//     vacc = svadd_f32_m(pg, vacc, svld1_f32(pg, a+i));
    }   return acc; }                               // }  return svaddv_f32(svptrue_b32(), vacc);
```
4. **`u64` Mask-Conversion Overflow Hazard (`SPEC-001` §7):** `mask_from_bits` and `mask_to_bits` return/consume a `64`-bit scalar (`u64`). On `arm64-sve2`, `svcntw() <= 64` even at `VL = 2048b`, so `f32`/`i32`/`f64`/`i64` fit in `u64`. However, for `u8`/`i8` (`svcntb() = 128` at `1024b`, `256` at `2048b`) and `u16`/`i16` (`svcnth() = 128` at `2048b`), a `u64` **truncates active lanes silently**. Rule: `aionc` MUST reject `mask_from_bits`/`mask_to_bits` on `lanes == "scalable"` unless `bitwidth(lane_type) >= 32` (or `VL <= 512b` proof is attached; see `RFC-015b`).
5. **Speculative First-Faulting (`ldff1*`):** Permitted ONLY for read-only early-exit scans (e.g., byte search, delimited parsing) outside SME streaming mode, always preceded by `setffr` and checked via `rdffr` + `brkb`/`brkpa` before committing side effects. `ldff1*` scans MUST NOT leak secret-dependent fault/timing state across untrusted buffers. Never emit `ldff1*` (or `ldnf1*`) in `PSTATE.SM == 1`; ARM SVE defines no first-faulting stores.
6. **SVE2 Bit-Manip & Widening Advantages:** `dot_i8_i32` maps to `sdot` (4-way `i8->i32`); `dot_bf16_f32` to `bfdot`/`bfmmla` (`+bf16`); `conflict_detect` to **`histcnt`** (`FEAT_SVE2`, valid in `SM=0` only; other SVE2 match/conflict ops are `histseg`, `match`, `nmatch`, `whilerw`, `whilewr`); `bswap*` to `revb`/`revh`/`revw` for `:storage-layout` single-pass unpackers (`Contract 8`).

---

## 4. `AoSoA-V` Runtime-Stride Tile Layout vs Fixed `AoSoA-4` (`NEON`)

### 4.1 Tile Geometry & Mixed-Width Structs
For `Batch<Struct, N>`, `AoSoA-V` replaces the fixed compile-time inner tile width (`4` for `NEON`, `8` for `AVX2`, `16` for `AVX-512`) with a runtime tile stride **`V_t`** determined once from `svcntb()`:

```text
Fixed AoSoA-4 (NEON, 16B):   [ x0 x1 x2 x3 | y0 y1 y2 y3 | z0 z1 z2 z3 ] [ x4 x5 x6 x7 | y4..z7 ]
Runtime AoSoA-V (SVE2, V_t): [ x0..x_{V-1} | y0..y_{V-1} | z0..z_{V-1} ] [ x_V..x_{2V-1} | y_V..z_{2V-1} ]
                              <-- V_t elems per field; tile_bytes = align_up(V_t * sum(sizeof(f_i)), svcntb()) -->
```

**Mixed-Width Struct Stride & Intra-Tile Ordering Law:** If a `Struct` mixes widths (e.g. `Particle { f32 x, y; u16 flags; u8 tag; }`, `11B` payload; or unsorted `{ u8 tag; f64 x; }`, `9B` payload), `svcntw() != svcnth() != svcntb()`. AION defines **Uniform-Lane Tile Mode (default)**:
- Let `w_max = max(sizeof(field_i))` (capped at `8B` for scalar fields; `Array<T, K>` uses `sizeof(T)` across `K` contiguous stripes). Set **`V_t = svcntb() / w_max`** (every field holds exactly `V_t` elements, matching one `ForLanes` counter and `whilelo` predicate).
- **Mandatory Intra-Tile Field Sorting:** Sort fields **descending by `alignof`/`sizeof`** (tie-broken by source field name/index; `StorageSchema` unaffected). Without sorting, `{u8 tag; f64 x;}` at `VL=128b` (`V_t=2`) places `x` at byte offset **`2`** (misaligned for `f64`). Descending order guarantees every preceding stripe has size `V_t * s_prev` with `s_prev >= alignof(f_cur)`, yielding **zero intra-tile padding** across all 16 SVE widths (source-order mode, if opted in, MUST insert per-field `offset = align_up(offset, alignof(f_i))`).
- **Tile-Start Alignment Law (`svcntb()`):** Align the arena base pointer via `align_up_ptr(raw, svcntb())` (note: `posix_memalign` requires powers of two, so non-pow2 `svcntb() ∈ {48, 80, 96..}` rounds base manually) — **the raw arena buffer MUST be over-allocated by `svcntb() - 1` bytes** so alignment rounding cannot overrun! Set **`tile_bytes = align_up(V_t * sum(sizeof(f_i)), svcntb())`** so **every** tile start satisfies `ptr % svcntb() == 0` (matching §4.2). Optional `:compact` mode rounds only to `w_max`.
- **Concrete Tile Math (default `svcntb()`-aligned):** `Particle` (`11B`, `w_max=4B`, `x@0, y@4V_t, flags@8V_t, tag@10V_t`): `VL=128b` (`V_t=4`) → `44B` payload / **`48B`** tile; `VL=384b` (`V_t=12`) → `132B` / **`144B`**; `VL=512b` (`V_t=16`) → `176B` / **`192B`**; `VL=2048b` (`V_t=64`) → `704B` / **`768B`**. Sorted `{u8 tag; f64 x;}` (`{f64 x; u8 tag;}`, `w_max=8B`, `x@0, tag@8V_t`): `VL=128b` (`V_t=2`) → `18B` / **`32B`**; `VL=384b` (`V_t=6`) → `54B` / **`96B`**; `VL=640b` (`V_t=10`) → `90B` / **`160B`**.
- **No Power-of-Two Assumption & Overflow Safety:** Tile count is **`num_tiles = (N + V_t - 1) / V_t`** (runtime `udiv` or hoisted reciprocal multiply; check `N <= UINT64_MAX - (V_t - 1)`). **MUST check `num_tiles * tile_bytes` for `u64` overflow** (`__builtin_mul_overflow` / checked mul, enforcing `SPEC-001` §11 `<= 64 MiB` aggregate object cap). **FORBIDDEN:** `N & (V_t - 1)` or `N >> log2(V_t)` — both miscompute silently on `384`/`640`/`768`-bit SVE cores!

### 4.2 Side-by-Side Comparison: `AoSoA-4` (`NEON`) vs `AoSoA-V` (`SVE2`)

| Dimension | `AoSoA-4` (`arm64-neon`) | `AoSoA-V` (`arm64-sve2`) |
| :--- | :--- | :--- |
| Inner tile width `V_t` | Fixed `4` (`16` B for `f32`) | Runtime `svcntb() / w_max` (`4..64` for `f32`; `16..256` B) |
| Non-pow2 `VL` (`384`/`640`b) | N/A | Native (`V_t = 12, 20, 24`; division/increment, no bitmask) |
| Tail handling | Scalar loop or masked 4-lane peel | Single `whilelo` loop (`0` peel, `0` scalar tail) |
| Disk persistence (`ColdDisk`) | Allowed only via `:storage-layout` | **STRICTLY FORBIDDEN** (VL-dependent RAM format only) |
| Cross-DLL `AionAbiV1` | Allowed only as `AoS` `AbiType` | **STRICTLY FORBIDDEN** (epilogue swizzles to `AoS`) |
| `SVL` streaming compatibility | Incompatible (`16` B fixed) | Re-stride required if `vl_bytes != svl_bytes` (§6) |
| Struct padding / `align` | Fixed `16` B natural | Descending `alignof`/`sizeof` fields; `tile_bytes = align_up(..., svcntb())` (tile starts `% svcntb() == 0`) |
| Register pressure (`32` regs) | `32×128b = 512B` live state | `32×VL` live state (`2 KiB` at `512b`, `8 KiB` at `2048b`) |
| Dual-ISA coexistence | Standalone NEON `.so` slice | Separate SVE2 `.so` slice; never share raw `AoSoA-V` ptrs |

### 4.3 Hard Persistence & `ColdDisk` Transcoder Law (`Contract 8`)
`AoSoA-V` buffers are **strictly ephemeral host-RAM working sets** owned by `:epoch-arena` or `:ring-dma` (`arena.vl_bytes` stamped at allocation).
- `ColdDisk` ALWAYS stores bytes-at-rest via `StorageSchema` (`:storage-layout`: explicit `endian`, packed bit offsets, `fp16`/`i16` truncation bounds verified by `ESBMC`).
- Single-pass SVE2 unpack kernels stream `mmap`/`io_uring` bytes straight through registers (`ld1b`/`ld1h` + `revb`/`revh` + `scvtf`/`fcvt`) into `AoSoA-V` tiles at `svcntw()` cadence.
- Checkpointing, IPC, RPC, or DMA to a different-VL node MUST emit `StorageSchema` or `AoS` — raw `AoSoA-V` dumps are rejected by `aionc` with `LAYOUT_NON_PORTABLE_AOSOAV`.

---

## 5. `AionAbiV1` / ACLE Compatibility & Zero Sizeless-Type Leakage

**HARD LAW (`Contract 11`):** Sizeless ACLE types (`svbool_t`, `svcount_t`, `svint*_t`, `svuint*_t`, `svfloat*_t`, `svbfloat16_t`, tuple types `svfloat32x2_t..4_t`, `__SV*`), `Vec<T, "scalable">`, `Batch<Struct, N>` in `AoSoA-V`, and `SVE`/`SME` register-state assumptions **MUST NEVER cross any `AionAbiV1` `.so`/`.dll`/`.dylib` boundary, `ExternCppNode` signature, or public C++/Rust header struct.**

### 5.1 Why Sizeless Types Cannot Cross DLLs
1. **Incomplete ABI Types:** Under ARM ACLE, sizeless SVE/SME types have no compile-time `sizeof` or `alignof`; embedding them inside `#[repr(C)]` structs, `std::vector`, heap allocations, or `AionDropFn` payloads is a compile error (or non-portable layout UB).
2. **`VariantPCS` PLT Corruption:** AAPCS64 SVE calls use **`STO_AARCH64_VARIANT_PCS`**, expanding caller/callee-saved sets to `z8..z23`/`p4..p15`. Traditional lazy PLT resolver stubs (`ld.so` lazy binding) clobber SVE registers unless **`RTLD_NOW`** is active (already mandated by `Contract 11`!).
3. **Heterogeneous `VL` & Mode Mismatch:** Caller and callee DLLs may be loaded into processes or threads with different active `VL`, `SVL`, or `PSTATE.SM`. Only sized `AbiType` pointers + explicit lengths are sound across module boundaries.

### 5.2 Boundary Enforcement Matrix

| Call Boundary | Permitted Types | Vector PCS / Mode | Binding & Hygiene |
| :--- | :--- | :--- | :--- |
| Intra-capsule (AION → AION helper, same `.so`) | `sv*`, `svbool_t`, `Vec<T,"scalable">`, `AoSoA-V` ref | AAPCS64 SVE PCS (`z0..z7`, `p0..p3`) | Static direct `bl` / inlined; zero `VZEROUPPER` analogue needed |
| Cross-capsule `AionAbiV1` (`.so`/`.dll`) | `AbiType` ONLY (`Scalar`, POD `Struct`, `Handle<T>`, `(const T*, u64)`, `(T*, u64, u64*)`) | Base AAPCS64 (`SM=0`, `ZA=0`) | `SafeRelPath` + `O_NOFOLLOW`/`RESOLVE_BENEATH` + `RTLD_LOCAL \| RTLD_NOW`; `aion_capsule_handshake_v1` checks `isa_mask` `bit 4`/`12` & cross-epoch `0xB3`; fuse `AoSoA-V → AoS` in epilogue |
| Third-party `ExternCppNode` (`ffi.external`) | `AbiType` ONLY; zero STL/RTTI/exceptions | Base AAPCS64 (`SM=0`, `ZA=0`) | `noexcept`/`catch(...) → AionStatus`, `FPCR`/denormal guard (ARM analogue of `MXCSR`), `AionDropFn` in allocating DLL |

### 5.3 Safe `AionAbiV1` Wrapper, Dual Projections & Compile-Time Rejection

```c
// Public AionAbiV1 boundary: sized AbiType ONLY (no [VARIANT_PCS] in readelf -Ws!)
extern "C" AionStatus aion_fma_entry_v1(
    const float *a, const float *b, const float *c, float *out, uint64_t cap, uint64_t *out_len) noexcept {
    if (!a || !b || !c || !out || !out_len) return AION_ERR_INVALID_ARG;
    try { aion_vec_fma_sve(a, b, c, out, cap); *out_len = cap; return AION_OK; } // internal SVE2 PCS
    catch (...) { return AION_ERR_TRAPPED_EXC; }
}
```

- **Live ELF Audit Proof (`aarch64-linux-gnu-readelf -Ws`):** Exported `aion_vec_fma_sve` carries **no** `[VARIANT_PCS]` tag, while internal `svfloat32_t internal_sve_helper(svbool_t, svfloat32_t)` is emitted with `[VARIANT_PCS]` (`STO_AARCH64_VARIANT_PCS`). Exported `AionAbiV1` symbols MUST reject `[VARIANT_PCS]` in CI (`SVE-U05`).
- **C++23 projection (`--lang=cpp23`):** Emits `#include <arm_sve.h>` (and `<arm_sme.h>` when gated) solely inside anonymous/internal capsule namespaces guarded by `#if defined(__ARM_FEATURE_SVE2)`. Exported `extern "C"` wrappers accept sized `AionAbiV1` args and query `svcntw()` internally.
- **Rust projection (`--lang=rust`):** Because Rust's `std::arch::aarch64` SVE intrinsics are not yet universally stabilized across `rustc` toolchains, `--lang=rust` projects SVE2/SME2 capsules via a safe `extern "C"` shim compiled by `clang`/`gcc` (keeping `AoSoA-V` private) or falls back to `arm64-neon`/`scalar-ref` for pure-Rust builds.
- **Loader Hardening & Zero Secret Leaks (`SPEC-001` §10–§11, `INFRA-001` §4):** `RTLD_LOCAL | RTLD_NOW` + `BIND_NOW` alone do **not** block symlink/hardlink hijacking. Every dual-ISA `arm64-neon`/`arm64-sve2`/`arm64-sme2` `.so` capsule load (and `receipts/*.b3c`) MUST enforce `SafeRelPath` + `O_NOFOLLOW`/`RESOLVE_BENEATH` (rejecting symlinks/hardlinks). Zero secret payloads may enter the calibration cache or `<=250 B` JSON diagnostics; `ldff1*` read-only scans must not leak secret-dependent fault/timing state across untrusted buffers.
- **Static Guardrail (`Contract 9`):** Any AST exporting a sizeless `Vec<T, "scalable">`, `AoSoA-V` `Batch`, or `sv*` type in `ExternCppNode`, `AionManifest.entry_nodes`, or `Struct.fields` fails closed with canonical sorted-key JSON (`191` B, `<=250` B):
  `{"error_code":"ABI_SIZELESS_ESCAPE","minimal_counterexample_inputs":{"type":"Vec<f32,scalable>"},"node_id":"mod.api_fn","suggested_ast_repair_op":"lower_to_aos_slice","violated_clause_idx":0}`

---

## 6. `SME2` Streaming Mode (`PSTATE.SM` / `PSTATE.ZA`) Transition Guards

```mermaid
flowchart LR
    N["Normal Mode\n(SM=0, ZA=0, VL=cntb)"] -- "smstart sm\n(zeros Z/P/FFR!)" --> S["Streaming Mode\n(SM=1, ZA=0, SVL=rdsvl)"]
    S -- "smstart za\n(alloc/enable ZA tile)" --> Z["Streaming + ZA\n(SM=1, ZA=1, SVL=rdsvl)"]
    Z -- "smstop za\n(release ZA)" --> S
    S -- "smstop sm\n(zeros Z/P/FFR!)" --> N
```

### 6.1 The Four Non-Negotiable SME2 Hazards & Exact Guards
1. **Hazard 1 — `VL != SVL` Silent Stride Corruption:** Entering `SM=1` switches the hardware register width from `cntb` (`VL`, e.g. `128`b on Apple M4 / Neoverse) to `rdsvl` (`SVL`, e.g. `512`b). **Guard:** Capsule entry keeps `vl_bytes` and `svl_bytes` in distinct metadata slots. Passing an `AoSoA-V(VL)` tile directly into a `SM=1` loop is forbidden unless `arena.vl_bytes == host.svl_bytes` OR the kernel reads contiguous `AoS`/`SoA` buffers sized by `svcntsw()` (streaming width).
2. **Hazard 2 — Destructive `smstart`/`smstop` Clobber & Cost:** Both `smstart sm` and `smstop sm` **architecturally zero `Z0..Z31`, `P0..P15`, and `FFR`** and save/restore callee-saved `d8..d15` on the stack (as verified in our `clang 23.1.8` `sm_add1` disassembly!). **Guard:** Never toggle `smstart`/`smstop` inside an inner loop. Annotate SME2 capsules with `__arm_locally_streaming` (`smstart sm` in prologue, `smstop sm` in epilogue) and route through the boot-gate crossover `N >= N_sme_crossover` (`:calibration :unprobed`).
3. **Hazard 3 — Illegal Instructions (`SIGILL`) Inside `PSTATE.SM == 1`:** Non-streaming SVE/SVE2 and NEON instructions trap with `SIGILL` in streaming mode unless optional **`FEAT_SME_FA64`** (`HWCAP2_SME_FA64`, bit `30`; absent on Apple M4 / base SME) is implemented and enabled: **forbidden ops** include `ldff1*`/`ldnf1*`/`rdffr`/`setffr` (first-/non-faulting loads; no `stff1*` exists in ARM SVE), gather/scatter (`ld1*`/`st1*` with vector index offsets), **`fadda`** (ordered FP reduction), `fexpa`/`ftmad`, **`histcnt`**/`conflict_detect`, and all NEON `v*` encodings. **Guard:** `aionc` enforces a static AST legality pass rejecting those `SimdLaneOp`s inside any `streaming` capsule (`SME_ILLEGAL_STREAMING_OP`).
4. **Hazard 4 — `ZA` Lazy-Save (`TPIDR2_EL0`), Stack Cap (`64 KiB`!), Unwind & Fiber Migration:** Under AAPCS64 SME ABI, a caller holding live `ZA` registers exposes a lazy-save record via `TPIDR2_EL0`. At worst-case **`SVL = 2048b` (`256 B`), the `ZA` tile footprint is `256 * 256 = 64 KiB` (`65,536 B`)** — equal to `SPEC-001` §8's default **`Policy.stack_cap_bytes = 65536`**! `Policy.stack_cap_bytes` MUST therefore enforce arena spill / `PROT_NONE` guard-page protection before `ZA` lazy-save spills blow the thread stack. **Guard:** AION capsules own `ZA` privately via `__arm_new("za")` / `__arm_locally_streaming` and **MUST** execute `smstop za` and `smstop sm` on **every** exit path before: (a) returning across `AionAbiV1`, (b) calling `ExternCppNode` (`noexcept`/`catch(...)` trampoline), (c) unwinding or `longjmp`, or (d) yielding/migrating an `RFC-009` CCD fiber. `PSTATE.SM == 0 && PSTATE.ZA == 0` is a mandatory invariant at every AION boundary!

### 6.2 `SME` `SM=1` Streaming Op Legality Matrix & `SME2` High-Value Lowerings

| `SPEC-001` §7 `SimdLaneOp` Class | In `PSTATE.SM == 1` | Hardware Reason / Lowering Rule |
| :--- | :---: | :--- |
| Contiguous `load`/`store`/`load_mask*`/`store_mask` | Legal | Predicated by `SVL` (`rdsvl`); multi-vector `PN0..PN15` on `SME2` |
| `vadd`/`vsub`/`vmul`/`vfma`/`vabs`/`vcmp_*` | Legal | Execute at streaming `SVL` width (`z0..z31`) |
| `reduce_add` (`:strict`, `fadda`) | **Illegal (`SIGILL`)** | Non-streaming (`CheckNonStreamingSVEEnabled()`) unless `FEAT_SME_FA64`; `clang 23.1.8` rejects `svadda_f32` in `__arm_locally_streaming` even with `+sme-fa64` → route to **`SM=0` epilogue/helper** |
| `reduce_add` (`:reassociative`, `faddv`) | Legal\* | `clang 23.1.8` accepts `svaddv_f32` in `__arm_locally_streaming` & QEMU `8.2.2` passes; Arm ARM uses `CheckSVEEnabled()` (vs `CheckNonStreamingSVEEnabled()` on `fadda`) — confirm on silicon (`INFRA-005`) |
| `reduce_mul` (no `fmulv`/`fmula`) | `SM=0` epilogue | No hardware FP mul-reduce in SVE/SVE2/SME; `:strict` routes to `SM=0` scalar fold; `:reassociative` keeps `svmul_f32_m` vector accumulator in `SM=1` and folds in epilogue |
| `ldff1*`/`ldnf1*`/`rdffr`/`setffr` | **Illegal (`SIGILL`)** | Non-streaming fault model (no `stff1*` exists in ARM SVE); banned by `aionc` in `SM=1` |
| `gather`/`scatter`/`gather_mask`/`scatter_mask` | **Illegal (`SIGILL`)** | Vector-index memory ops illegal in streaming mode |
| `conflict_detect` (`histcnt`) / `fexpa` / `ftmad` / NEON `v*` | **Illegal (`SIGILL`)** | Non-streaming SVE/NEON encodings (`clang 23.1.8` rejects `svhistcnt_u32_z` in `SM=1`); use `SM=0` fallback |
| `dot_*` / `fmopa` / `bfmopa` / `smopa` | Legal (`ZA=1`) | Outer-product `SVL/4 x SVL/4` tiles in `ZA` (`MiniModelNode` GEMM) |
| `svclamp` / `svpsel` / `luti2` / `luti4` | Legal (`SME2`+`LUT`+`ZT0`) | `luti2`/`luti4` require **`FEAT_SME2` + `FEAT_LUT` (`HWCAP2_LUT`, bit `49`) + `ZT0`** (512-bit table reg) for `int4`/`int8` dequant (`T17`) |

---

## 7. `qemu-aarch64` Testing & Verification Strategy (x86-64 Container)

### 7.1 Live-Verified Container Toolchain Inventory (Probed 2026-12-25)

| Tool / Runtime | Installed Version | Verified Capability / Exact Limitation |
| :--- | :--- | :--- |
| `qemu-aarch64` | `8.2.2` | `HWCAP=0xeffffffb`, `HWCAP2=0x18007fc77fff` → **`SVE=1`, `SVE2=1`, `SME=1`, `SME2=0`** (`max-arm-cpu.sme2` absent) |
| `aarch64-linux-gnu-gcc` | `13.3.0` | `-O2 -march=armv9-a+sve2 -static` PASS; **rejects `+sme` & `+sme2`** (requires GCC 14+) |
| `clang` | `23.1.8` | `--target=aarch64-linux-gnu -march=armv9.2-a+sve2+sme2` + `#include <arm_sme.h>` PASS; links `SME1` via GCC `-static` & runs in QEMU (`smstart sm`/`smstop sm` + `faddv` PASS; rejects `svadda_f32` & `svhistcnt_u32_z` in `SM=1` with `error: builtin can only be called from a non-streaming function`, even with `+sme-fa64`) |
| Disasm / Static | `objdump`, `llvm-objdump`, `llvm-mca` | Installed for opcode, `STO_AARCH64_VARIANT_PCS`, and static scheduling checks |

*QEMU Flag Gotcha (Live-Verified):* `-cpu max,sve-max-vq=8` stayed at `512` bits under QEMU `8.2.2` user-mode; multi-VL tests **MUST** use **`-cpu max,sve-default-vector-length=<bytes>`** (verified PASS across `16, 32, 48, 64, 80, 96, 128, 256` bytes = `128..2048` bits, including non-powers-of-two, on zero-peel FMA, strict `fadda`, and mixed-width `AoSoA-V` `Particle` round-trips across all 7 tails `{0, 1, V-1, V, V+1, 2V-1, 3V+7}`).

### 7.2 Conformance, Negative & Differential Fuzz Matrix (`INFRA-001`)

| Suite ID | Target / Execution Mode | Exact Pass Criterion |
| :--- | :--- | :--- |
| `SVE-U01` | Multi-VL sweep (`VL ∈ {128, 256, 384, 512, 640, 768, 1024, 2048}` b) | Same static binary passes zero-peel tails `N ∈ {0, 1, V-1, V, V+1, 2V-1, 3V+7}` with `0` peel loops |
| `SVE-U02` | Mixed-width `AoSoA-V` (`{f32, f32, u16, u8}` & **`{u8 tag; f64 x;}`**) | `StorageSchema` → `AoSoA-V` → `AoS` bit-exact; descending sort prevents `f64` misalignment on odd-`k` non-pow2 `VL`s (`128b`, `384b`, `640b`); every tile `% svcntb() == 0`; zero `x & (V-1)` ops |
| `SVE-U03` | Reduction determinism (`:strict` vs Tier-1 `:reassociative`) | `objdump` confirms `fadda` (`a[0]`-init, `n==0 -> +0.0f`) preserves `reduce_add([-0.0f]) == -0.0f` vs `:scalar-oracle`; `faddv` under Tier-1 only; `reduce_mul` uses `SM=0` scalar fold (`:strict`) |
| `SVE-U04` | `SME1` streaming kernel (`clang 23.1.8` + `qemu-aarch64 -cpu max`) | `__arm_locally_streaming` emits `smstart sm`/`smstop sm`; passes `N=0..3*SVL+7`; zero `SIGILL` ops inside |
| `SVE-U05` | `AionAbiV1` boundary & `readelf -s` / `-d` audit | `DT_NEEDED`/`BIND_NOW` set; zero `STO_AARCH64_VARIANT_PCS` on exported `AionAbiV1` symbols; zero sizeless types |
| `SVE-U06` | Stencil patch (`SPEC-STENCIL-FMT` `STN-U03` reuse) | `MOVZ_MOVK_64`, `ADRP_ADD_21`, `BL_REL26`, `LDR_LIT_19` + `icache` flush match `:scalar-oracle` |
| `SVE-N01` | Negative ABI, loader & layout gates (`aionc`) | Rejects sizeless `AionAbiV1` escape (`ABI_SIZELESS_ESCAPE`), `AoSoA-V` disk persist (`LAYOUT_NON_PORTABLE_AOSOAV`), symlink/hardlink `.so` capsules (`SafeRelPath`/`O_NOFOLLOW`/`RESOLVE_BENEATH`), and secret leakage into diagnostics/cache |
| `SVE-N02` | Negative scalable mask & streaming checks | Rejects `mask_from_bits`/`mask_to_bits` on `u8`/`i8` (`VL>512b`) and **`u16`/`i16` (`VL>1024b`)**; rejects **`fadda`**, **`reduce_mul` (`:strict`)**, **`histcnt`**, `ldff1*`/`ldnf1*`, gather/scatter in `SM=1` when `FEAT_SME_FA64` absent |
| `SVE-N03` | `VL` mismatch & `SME` exit-state guards | Rejects `arena.vl_bytes != svcntb()`; verifies `PSTATE.SM == 0 && PSTATE.ZA == 0` after error/trampoline return |
| `SVE-F01` | Differential fuzz + `ESBMC` proof gate (`Contract 6`) | `>=100,000` runs (`NaN`, `-0.0`, subnormals, odd tails, unaligned ptrs) across `VL=128, 384, 512, 2048`; `ESBMC` under hard OS `prlimit` (`8 GiB` AS, `300ms`/node wall-clock, `esbmc_node` profile per `INFRA-001` §4; timeout demotes to Tier-2 with zero `[[assume]]`) |

*Contract 10 DoS Caps (`SPEC-001` §11, `INFRA-001` §4):* All SVE2/SME2 ASTs enforce `depth <= 64`, node `tokens <= 2048`, pre-DOM JSONL line `<= 32 KiB`, `ForLanes`/`ForRange` `unroll <= 16`, and explicit scalable/SVE2 loop-bound caps (`n <= UINT64_MAX - svcntb()` + static iteration/step bound for `ESBMC`).
*Strict Performance Disclaimer (`T09`):* QEMU binary translation distorts instruction fusion, cache misses, and `smstart`/`smstop` latency. Use QEMU strictly for **functional, ABI, and multi-VL correctness**; use `llvm-mca -mtriple=aarch64-linux-gnu -mcpu=neoverse-v2` only for static throughput estimates, and defer latency/crossover calibration to real silicon (`INFRA-005`).

---

## 8. Epoch Evolution (`SPEC-002`), Decisions & Spawned Child Cards

### 8.1 Upgradability, 4-Slot Extension Staging & Cross-Epoch Linking
- **Zero-Rewrite Inheritance (`lang_epoch = 1`):** Existing `lang_epoch = 1` `.ain` nodes remain valid and automatically inherit `arm64-sve2` (`bit 4`) and post-`RFC-015a` `arm64-sme2` (`bit 12`) via `0xA3` `VariantEntry` lowering **without altering `0xA1` `contract_hash` or `0xA2` `oracle_hash`**. Because `0xB1`/`0xB2` bind `0xA3`, they are invalidated and require `>=100k` fuzz per `SPEC-002` §1/§3.1 (`12 <= isa_mask bit <= 63` is `semver:minor`, `lang_epoch` unchanged).
- **4-Slot Envelope & Pre-`RFC-015` Staging (`v0.1`–`v0.4` freeze):** While `lang_epoch = 1` is frozen (`SPEC-002` §1), pre-`RFC-015` `streaming_mode`/`za_state` hints stage safely in `body_ext` (`0xA3`, callable nodes only, carrying matching `"<ns>.fallback":"ignore_hint"` where `<ns>` matches the outer key prefix, e.g. `"acme.streaming_mode":{"acme.fallback":"ignore_hint"}`) or `policy_ext` (`0xA4`, preserve-and-ignore, never altering ULP cap). The closed 4-slot envelope (`ext`=`adv`, `policy_ext`=`0xA4`, `body_ext`=`0xA3`, `contract_ext`=`0xA1`) enforces `RESERVED_CONTRACT_KEYS`, `<=1024 B`/slot (`<=2048 B` total), and `additionalProperties: false` on nested objects.
- **Cross-Epoch `.aim` / `aion_capsule_handshake_v1` Linking (`SPEC-002` §5):** Dual-ISA NEON/SVE2/SME2 `.so` slices carry `lang_epoch` and `contract_hash`; whenever `capsule.lang_epoch < manifest.lang_epoch`, `.aim` `capsules[]` **MUST** supply `prev_contract_hash` and `upgrade_chain_hash` (full `0xB3` hop chain verified against embedded `0xB5` `ruleset_hash`, opened via `SafeRelPath` + `O_NOFOLLOW`/`RESOLVE_BENEATH`). Mismatches/forged chains fail with `ERR_EPOCH_MISMATCH (7)`; `capsule > manifest` or `strict_same_epoch` skew fails with `EPOCH_SKEW_REJECTED`.
- **Lifecycle, `AutoUpgrade` & `@migrate` (`SPEC-002` §3.2/§4):** Breaking changes transition `active -> deprecated` (grace **`>= 2` minor releases AND `>= 1` full `:lang-epoch`**, emitting `DEPRECATED_SYMBOL` + `@migrate`/`AutoUpgrade` rewrite with chained `0xB3` receipt) `-> tombstoned` (`TOMBSTONED_SYMBOL`; retired IDs/`isa_mask` bits never reused).

### 8.2 Decisions & Pitfall Mitigations
| Decision / Pitfall | Architectural Resolution |
| :--- | :--- |
| **VLA single binary vs per-VL builds** | One `arm64-sve2` capsule covers all `16` SVE widths (`128..2048` b); cache blocking uses runtime byte budgets |
| **Power-of-two `VL` assumption bug** | Ban `x & (V-1)`; test `384`/`640`/`768`-bit SVE in CI via `sve-default-vector-length={48,80,96}` |
| **Sizeless ACLE types in DLLs** | Banned by `AionAbiV1` (`AbiType` only); `SafeRelPath` + `O_NOFOLLOW`/`RESOLVE_BENEATH` + `RTLD_LOCAL \| RTLD_NOW` |
| **`VL != SVL` & `smstart` zeroing** | Track `vl_bytes` and `svl_bytes` independently; encapsulate `smstart`/`smstop` via `__arm_locally_streaming` |
| **QEMU `8.2.2` lacks `SME2`** | `SME1` streaming runs live today via `clang 23.1.8` + QEMU `8.2.2`; `SME2` execution deferred to QEMU 9.x+ / silicon |
| **`GCC 13.3.0` lacks `+sme`/`+sme2`** | Use `clang 23.1.8` for `SME`/`SME2` emission until container upgrades to `aarch64-linux-gnu-gcc 14+` |
| **`SPEC-001` missing `arm64-sme2` target** | Keep `arm64-sve2` (`bit 4`) unchanged; split into `RFC-015a` (`minor`, `bit 12`) & `RFC-015b` (`major`, breaking bans) |

### 8.3 Spawned Child Cards
1. **`RFC-015a` (`docs/rfcs/RFC-015a_arm64_sme2_variant_target.md`, `pipeline:rfc`, `semver:minor`, `lang_epoch = 1`):** Additive, non-breaking `SPEC-001` update (Critic + backend gate, zero epoch bump per `SPEC-002` §1): append-only `isa_mask` `bit 12` (`"arm64-sme2"`, `0x1000`), `BackendFlag` `"-march=armv9.2-a+sve2+sme"` / `"-march=armv9.2-a+sve2+sme2"`, capability probing for `HWCAP2_SME_FA64` (`bit 30`) and `FEAT_LUT` (`HWCAP2_LUT`, `bit 49`) alongside `HWCAP2_SME2` (`bit 37`), and optional `Policy` `streaming_mode`/`za_state` metadata (default-absent preserves semantics; staged in `body_ext`/`policy_ext` during `v0.1`–`v0.4` freeze).
2. **`RFC-015b` (`docs/rfcs/RFC-015b_scalable_mask_and_sme_bans.md`, `pipeline:rfc`, `semver:major`, `lang_epoch` bump):** Breaking restriction pass (post-`v0.4` freeze): `SimdLaneOp` scalable `mask_from_bits`/`mask_to_bits` width rejection (`bitwidth >= 32` when `lanes=="scalable"`, covering `u8`/`i8` `VL>512b` and `u16`/`i16` `VL>1024b`) and static `SM=1` bans on `fadda`, `reduce_mul` `:strict`, `histcnt`, `ldff1*`/`ldnf1*`, and gather/scatter without `FEAT_SME_FA64`. Requires `AutoUpgrade` (`@migrate`, `0xB3` chained receipt), `deprecated` grace (`>= 2` minor releases **AND** `>= 1` full `:lang-epoch`), and **human `/approve` (`kuncarous`)**.
3. **`INFRA-005` (`docs/specs/INFRA-005_arm64_sve2_sme2_ci_and_hw_calib.md`, `pipeline:infra`, `semver:minor`):** Provision `QEMU >= 9.x` (for `FEAT_SME2` / `FEAT_LUT` functional emulation), `aarch64-linux-gnu-gcc 14+` (or full `clang`+`lld`+`sysroot` cross-toolchain), and real silicon calibration runners (Neoverse V2/N2, Graviton4, Apple M4 SME2) to replace `:calibration :unprobed` defaults, confirm `FADDV` streaming legality on real SME hardware, and measure `smstart`/`smstop` `N_sme_crossover` thresholds.
