# SPEC-STENCIL-FMT: Copy-and-Patch Binary Relocation Descriptor Format & HVCI Fallback

**Status:** Phase-A Specification (`Task #21`, Round 3, `pipeline:spec`, `semver:minor`, `milestone:v0.4`)
**Governance:** `Contract 1` (`BLAKE3-256` `0xC0..0xC4`), `Contract 6` (symbolic `ESBMC` & 100k differential fuzz), `Contract 7` (Copy-and-Patch boot gate, W^X), `Contract 9` (canonical sorted-key JSON `<=250` UTF-8 B), `Contract 10` (static bounds, cache safety, epoch-quiescent unload), `Contract 11` (`AionAbiV1`, per-handle `RTLD_LOCAL`, allocating-DLL free, `ExternVTable` RO sealing).
**Upstream / Siblings:** `T09` (`docs/brainstorms/01_silicon_variants_and_residency.md`), `SPEC-001` (`docs/specs/SPEC-001_complete_ast_nodes_and_op_catalog.md`), `SPEC-002` §6 (`docs/specs/SPEC-002_syntax_extensibility_and_epoch_evolution.md`), `docs/research/04_syntax_safety_and_missing_constructs.md` §3.2/§4.1, `INFRA-001` §4 (`prlimit`/ASan) & §8 (`ABI-01..ABI-06`).

---

## 1. Scope, Core Thesis & Non-Negotiable Invariants

AION eliminates runtime JIT compilers by emitting pre-compiled machine-code **stencils** alongside compact binary relocation descriptors describing boot-calibrated holes (`const_slot` cache tiles, GPU crossover `N`, ring/arena masks, prefetch distances, and direct sibling capsule targets). Inside the `<=2ms` boot gate (Contract 7), the loader either patches a private `RW` copy and seals it `RX` after `BLAKE3-256` verification, or — under Windows HVCI / WDAC / ACG, Apple hardened runtime, Linux `PR_SET_MDWE`/SELinux `execmem=0`, or `AION_STENCIL_MODE=rodata` — activates the **zero-dynamic-code-patching read-only fallback** backed by a `PROT_READ` / `PAGE_READONLY` `AionCalibTable`.

1. **Zero `RWX` Ever:** No page may hold write and execute permissions simultaneously (`PROT_WRITE|PROT_EXEC` and `PAGE_EXECUTE_READWRITE` are strictly forbidden).
2. **Verify-Before-Patch (TOCTOU-Safe):** Unpatched template bytes and `AionRelocEntry[]` MUST be copied into a private buffer and `BLAKE3-256`-verified against `header.stencil_blake3` (`0xC1`), and any `.rodata` default `AionCalibTable` verified against `header.default_calib_blake3` (`0xC3`), **before** patching or fallback use.
3. **Little-Endian Canonical Wire Format:** All binary directory, header, entry, and calibration-table fields are little-endian with **explicit `align(64)`** and **zero implicit padding**; all `reserved` bytes MUST equal `0`.
4. **Hard Static Bounds (Contract 10):** `header_count <= 4096`, `reloc_count <= 4096`, `total_relocs <= 65536`, `slot_count <= 4096`, `code_size in 1..=16 MiB`, aggregate `sum(code_size) <= 64 MiB`, `rodata_table_size <= 32_832 B` (`64 + 4096 * 8`; cache store `<= 1 MiB`), `unroll <= 16`, `cuda_mem_cap_mb <= 1536`.
5. **Symbolic Proof Continuity & Build-Gate Binding (Contract 6):** `ESBMC` quantifies every scalar `const_slot` symbolically over `[min_val, max_val]`. At build/proof-gate time, `aionc` and the verifier MUST bind every emitted scalar `AionRelocEntry` `(slot_type, flags, min_val, max_val, default_val)` byte-for-byte against the `0xA1` `ConstSlotDecl` bounds used by `ESBMC` to produce `0xB1` (preventing emitter drift from widening `[min_val, max_val]` past the proved range); patching any value within verified descriptor bounds preserves Tier-1 `0xB1` receipts.
6. **Unwind & Internal ABI Preservation:** Patching NEVER alters stack-frame prologues, epilogues, or `.eh_frame`/`.pdata`. Patched stencils are **internal AION-to-AION code** (`__vectorcall` Win64 / `sysv_abi` Unix, **zero `VZEROUPPER`**); `MXCSR` and `VZEROUPPER` normalization occurs strictly at `ExternCppNode` third-party trampolines (Contract 11).
7. **Normalized Diagnostics (Contract 9 / `SPEC-002` §6):** All errors emit canonical sorted-key single-line JSON `<= 250` UTF-8 bytes (guaranteeing `<= 250` tokens under byte-fallback tokenizers).

---

## 2. Exact `#[repr(C, align(64))]` Binary Wire Layouts

Every top-level descriptor struct below uses **explicit** `#[repr(C, align(64))]` (Rust) / `typedef struct { _Alignas(64) <first_field>; ... }` (C23) with `sizeof` an exact multiple of `64`, zero implicit padding, and `64B` section/wrapper alignment. Byte offsets and sizes are asserted statically via `core::mem::offset_of!` and `_Static_assert`.

### 2.1 Directory Header — `AionRelocDir` (`64` bytes, `#[repr(C, align(64))]` / `_Alignas(64)`)

Placed at byte offset `0` of `.aion.reloc` (ELF) / `.aionrl` (PE/COFF) / `__AION,__reloc` (Mach-O), exported as `aion_stencil_dir_v1`.

| Offset | Size | Field | Type | Invariant |
| :---: | :---: | :--- | :--- | :--- |
| `0` | `8` | `magic` | `[u8; 8]` | Exact bytes `b"AIONRD1\0"` |
| `8` | `4` | `fmt_version` | `u32` | `0x0001_0000` (major `1`, minor `0`) |
| `12` | `4` | `abi_version` | `u32` | `0x0001_0000` (`AionAbiV1`, `SPEC-001` §10) |
| `16` | `4` | `header_count` | `u32` | `1..=4096`; sorted strictly ascending by `stencil_id` |
| `20` | `4` | `total_relocs` | `u32` | `0..=65536`; exact sum of `header.reloc_count` |
| `24` | `4` | `hdr_table_off` | `u32` | Exact `64` (`64B`-aligned; zero slack gap after `AionRelocDir`) |
| `28` | `4` | `entry_table_off` | `u32` | Exact `checked_add(hdr_table_off, checked_mul(header_count, 192))` (`64B`-aligned); `checked_add(entry_table_off, checked_mul(total_relocs, 64)) == section_len` (zero gap/trailing bytes) |
| `32` | `32` | `dir_blake3` | `[u8; 32]` | `BLAKE3-256(0xC0 \|\| dir[0..32] \|\| headers_le[0..header_count*192])` |

### 2.2 Per-Stencil Descriptor — `AionStencilHeader` (`192` bytes, `#[repr(C, align(64))]` / `_Alignas(64)`)

| Offset | Size | Field | Type | Invariant |
| :---: | :---: | :--- | :--- | :--- |
| `0` | `8` | `magic` | `[u8; 8]` | Exact bytes `b"AIONSF1\0"` |
| `8` | `4` | `fmt_version` | `u32` | `0x0001_0000` |
| `12` | `4` | `abi_version` | `u32` | `0x0001_0000` (`AionAbiV1`) |
| `16` | `4` | `lang_epoch` | `u32` | `>= 1` and `<= loader_epoch`; must equal owning `AionCapsuleDescriptor.lang_epoch` (cross-epoch links follow `SPEC-002` §5) |
| `20` | `2` | `arch` | `u16` | `1 = x86_64`, `2 = aarch64` (others rejected) |
| `22` | `2` | `os_abi` | `u16` | `1 = elf`, `2 = pe_coff`, `3 = macho` (orthogonal to `arch`) |
| `24` | `4` | `header_flags` | `u32` | `bit0=RODATA_FALLBACK`, `bit1=PIC_SAFE`, `bit2=FORCE_HVCI_RO`, `bit3=PAGE_ALIGN_4K`, `4..31=0` |
| `28` | `4` | `stencil_id` | `u32` | Unique within directory; non-zero |
| `32` | `4` | `code_offset` | `u32` | Byte offset in `.aion.stencil`/`.aionst`; `>= 16B` aligned (`64B` preferred); slices disjoint across headers |
| `36` | `4` | `code_size` | `u32` | `1..=16_777_216` (`16 MiB`); `checked_add(code_offset, code_size) <= stencil_section_len`; `checked_sum(code_size) <= stencil_section_len && <= 67_108_864` (`64 MiB`) |
| `40` | `4` | `reloc_offset` | `u32` | `64B`-aligned offset from `entry_table_off`; slices disjoint, zero-gap across headers (§3.2) |
| `44` | `4` | `reloc_count` | `u32` | `0..=4096`; `checked_add(reloc_offset, checked_mul(reloc_count, 64)) <= checked_mul(total_relocs, 64)` |
| `48` | `4` | `rodata_table_offset` | `u32` | Byte offset in `.rodata`/`.rdata` to `AionCalibTable` (`64B`-aligned, disjoint across headers if `bit0=1`; `0` iff `bit0=0`) |
| `52` | `4` | `rodata_table_size` | `u32` | If `bit0=1`: `64 + slot_count * 8` (`64..=32_832`, `(size-64)%8==0`, `slot_count <= 4096`, `checked_add(off, size) <= rodata_section_len`, `checked_sum <= 16 MiB`); `0` iff `bit0=0` |
| `56` | `8` | `required_isa_mask` | `u64` | Subset of `AionHostCaps.isa_mask` (`SPEC-001` §9) |
| `64` | `32` | `stencil_blake3` | `[u8; 32]` | `BLAKE3-256(0xC1 \|\| fmt_le \|\| id_le \|\| size_le \|\| code \|\| cnt_le \|\| entries_le)` |
| `96` | `32` | `contract_hash` | `[u8; 32]` | Exact `0xA1` digest matching `AionCapsuleDescriptor.contract_hash` |
| `128` | `32` | `default_calib_blake3` | `[u8; 32]` | Pins `.rodata` default `AionCalibTable` `0xC3` digest when `bit0=1` (all `0` iff `bit0=0`) |
| `160` | `32` | `reserved` | `[u8; 32]` | MUST be `[0; 32]` (explicit padding to `64B` stride) |

### 2.3 Relocation Entry — `AionRelocEntry` (`64` bytes, `#[repr(C, align(64))]` / `_Alignas(64)`)

```rust
#[repr(C, align(64))]
pub struct AionRelocEntry {
    pub code_offset: u32,    //  0..4   byte offset from stencil code base (0 for kind=9)
    pub stencil_id: u32,     //  4..8   must equal owning AionStencilHeader.stencil_id
    pub rodata_offset: u32,  //  8..12  64 + target_slot * 8 when bit0=1; 0 when bit0=0
    pub addend: i32,         // 12..16  0 (kinds 1,2,5..9), -4 (kind 4), -8..=-4 (kind 3)
    pub target_slot: u16,    // 16..18  slot index (< slot_count if bit0=1; < 4096 if bit0=0)
    pub kind: u8,            // 18..19  AionRelocKind (1..=9; 0 and >=10 rejected)
    pub flags: u8,           // 19..20  AION_RELOC_FLAG_* bitmask (see §3.2)
    pub patch_len: u8,       // 20..21  bytes touched inside template (0, 4, 8, or 16)
    pub align_req: u8,       // 21..22  required code_offset alignment (1, 4, or 8)
    pub bit_offset: u8,      // 22..23  LSB shift of primary immediate field (0 or 5)
    pub bit_width: u8,       // 23..24  logical patched width (0, 19, 26, 32, 33, or 64)
    pub bit_mask: u64,       // 24..32  LE mask of mutable instruction bits (see §3.1)
    pub min_val: u64,        // 32..40  scalar 1..=4 lower bound (i64 if SIGNED); 0 for ptr 5,6
    pub max_val: u64,        // 40..48  scalar 1..=4 upper bound (i64 if SIGNED); 0 for ptr 5,6
    pub default_val: u64,    // 48..56  scalar 1..=4 fallback (min<=def<=max); 0 for ptr 5,6
    pub slot_type: u8,       // 56..57  1=u32, 2=u64, 3=i32, 4=i64, 5=capsule_fn_ptr, 6=data_ptr
    pub reserved0: [u8; 3],  // 57..60  MUST be [0, 0, 0]
    pub reserved1: u32,      // 60..64  MUST be 0
}
```

### 2.4 Read-Only Calibration Struct — `AionCalibTable` (`64`B `#[repr(C, align(64))]` header + `[u64; slot_count]`)

| Offset | Size | Field | Type | Invariant |
| :---: | :---: | :--- | :--- | :--- |
| `0` | `8` | `magic` | `[u8; 8]` | Exact bytes `b"AIONCT1\0"` |
| `8` | `4` | `fmt_version` | `u32` | `0x0001_0000` |
| `12` | `4` | `stencil_id` | `u32` | Matches owning `AionStencilHeader.stencil_id` |
| `16` | `4` | `slot_count` | `u32` | `0..=4096`; `slots[i]` resides at byte offset `64 + i * 8` |
| `20` | `4` | `flags` | `u32` | `bit0=DEFAULT_RODATA`, `bit1=PROBED_LIVE`, `bit2=CACHE_HIT`, `bit3=SEALED_RO`, `4..31=0` |
| `24` | `8` | `reserved` | `u64` | MUST be `0` |
| `32` | `32` | `table_blake3` | `[u8; 32]` | `BLAKE3-256(0xC3 \|\| table[0..32] \|\| slots_le[0..slot_count*8])` |
| `64` | `8*N` | `slots` | `[u64; N]` | Little-endian values (`rodata_offset == 64 + target_slot * 8`) |

---

## 3. Relocation Kinds, Compatibility Matrix & Validation Rules

### 3.1 Closed `AionRelocKind` & `(kind, slot_type)` Compatibility Matrix

For single-unit code-patching kinds (`1..=4`, `6..=8`), unpatched bits selected by `bit_mask` MUST equal `0` (`(orig & bit_mask) == 0`); writing computes `(orig & !bit_mask) | (encoded & bit_mask)` via unaligned LE `memcpy`, never raw pointer casts. **`ARM64_MOVZ_MOVK_64` (`kind=5`, `patch_len=16`) MUST NOT use the single `u64` rule** — it iterates per-`u32` word `k in 0..4`, asserting `(w[k] & 0x001F_FFE0) == 0` AND template opcode `hw == k` (`(w[k] >> 21) & 3 == k`; `MOVZ` for `k=0`, `MOVK` for `k=1..3`), then writes `(w[k] & !0x001F_FFE0) | (((val >> (16*k)) & 0xFFFF) << 5)`. All PC-rel deltas compute in **`i128` signed arithmetic** (preventing wrap between high canonical kernel/user targets and low `patch_va`, or vice versa). Addends MUST equal `0` for kinds `1,2,5,6,7,8,9`, `-4` for kind `4`, and `-8..=-4` for kind `3` (`-4` std, `-5` `imm8`, `-6` `imm16`, `-8` `imm32`).

| ID | Name | Arch | `patch_len` / `align` | `off`/`width` | `bit_mask` (`u64`) | Allowed `slot_type` | Exact Patch Formula (`i128` Deltas) & Range |
| :---: | :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| `1` | `X86_IMM32` | `x86_64` | `4` / `1` | `0` / `32` | `0x0000_0000_FFFF_FFFF` | `u32, i32` | LE 32-bit imm at `code_offset`; preserves opcode/ModRM (`addend=0`) |
| `2` | `X86_IMM64` | `x86_64` | `8` / `1` | `0` / `64` | `0xFFFF_FFFF_FFFF_FFFF` | `u64, i64, fn, data` | LE 64-bit imm (`movabs r64, imm64`; `addend=0`) |
| `3` | `X86_RIP_REL32` | `x86_64` | `4` / `1` | `0` / `32` | `0x0000_0000_FFFF_FFFF` | `fn, data` | `d = (t as i128) + (add as i128) - (p as i128)`; `d in [i32::MIN, i32::MAX]`, `add in -8..=-4` |
| `4` | `X86_REL32_CALL` | `x86_64` | `4` / `1` | `0` / `32` | `0x0000_0000_FFFF_FFFF` | `fn` | Same `i128` `S+A-P` (`add=-4`) for `E8`/`E9`/`0F 8x`; `±2 GiB` |
| `5` | `ARM64_MOVZ_MOVK_64` | `aarch64` | `16` / `4` | `5` / `64` | `0x0000_0000_001F_FFE0` | `u64, i64, fn, data` | Per-`u32` `w[k]` (`k=0..4`), assert `hw==k`, `MOVZ`/`MOVK`, `addend=0` |
| `6` | `ARM64_ADRP_ADD_21` | `aarch64` | `8` / `4` | `0` / `33` | `0x003F_FC00_60FF_FFE0` | `fn, data` | `pg = ((t as i128 & !0xFFF) - (pc as i128 & !0xFFF)) >> 12` in `[-2^20, 2^20-1]`; `p21 = (pg as u32) & 0x1F_FFFF`; lo32 `ADRP`: `((p21 & 3) << 29) \| (((p21 >> 2) & 0x7FFFF) << 5)`; hi32 `ADD`: `(t & 0xFFF) << 10`; `addend=0` |
| `7` | `ARM64_BL_REL26` | `aarch64` | `4` / `4` | `0` / `26` | `0x0000_0000_03FF_FFFF` | `fn` | `d = ((t as i128) - (pc as i128)) >> 2`; `(t-pc)&3==0`; `d in [-2^25, 2^25-1]` (`±128 MiB`), `add=0` |
| `8` | `ARM64_LDR_LIT_19` | `aarch64` | `4` / `4` | `5` / `19` | `0x0000_0000_00FF_FFE0` | `fn, data` | `d = ((t as i128) - (pc as i128)) >> 2`; `(t-pc)&3==0`; `d in [-2^18, 2^18-1]` (`±1 MiB`), `add=0` |
| `9` | `RODATA_CONST_SLOT` | Any | `0` / `1` | `0` / `0` | `0x0000_0000_0000_0000` | All (`1..=6`) | Zero code mutation; `code_offset==0`, `addend==0`; **`bit0=1` `AionCalibTable` only** (reject if `bit0=0`) |

*(Table legend: `fn = capsule_fn_ptr (5)`, `data = data_ptr (6)`. Any `(kind, slot_type)` pair outside this closed matrix — e.g. `X86_IMM32` + `data_ptr`/`u64`/`i64` or non-pointer scalar on PC-rel kinds `3,4,6,7,8` — MUST be rejected.)*

### 3.2 Entry Flags, Ordering, Slot Bounds & ASLR Semantics

- **`flags` (`u8`):** `bit0=POW2` (`v > 0 && (v & (v-1)) == 0`), `bit1=SIGNED` (reinterpret scalar bounds as `i64`), `bit2=NON_ZERO`, `bit3=ALIGN_64B` (`v % 64 == 0`), `bit4=ALIGN_2M` (`v % 2_097_152 == 0`), `bit5=CUDA_MEM_CAP` (`v <= 1536` MiB), `bit6=NO_PROLOGUE` (MUST be `1` for kinds `1..=8`), `bit7=0` (reserved). **Biconditional & Forbidden Combos:** **`(flags & FLAG_SIGNED != 0) <=> (slot_type in {3, 4})`** is mandatory (blocks `i64::MIN`/`i32::MIN` `POW2`, negative `ALIGN_64B`/`ALIGN_2M`, signed `u32`/`u64`, and ambiguous `i32`/`i64` bounds). `FLAG_SIGNED` combined with `POW2`, `ALIGN_64B`, `ALIGN_2M`, or `CUDA_MEM_CAP` is strictly rejected. On pointer slots `{5, 6}`, `FLAG_POW2` and `FLAG_CUDA_MEM_CAP` are strictly forbidden (and `FLAG_SIGNED` by biconditional). `CUDA_MEM_CAP` requires `slot_type in {1, 2}` and `max_val <= 1536`.
- **Sort, Consistency & Code Non-Overlap:** Entries within each stencil MUST be sorted strictly ascending by **`(code_offset, kind, target_slot)`** (permitting `>=2` `RODATA_CONST_SLOT` entries at `code_offset=0`). Multiple entries sharing the same `target_slot` MUST carry identical `(min_val, max_val, default_val, flags, slot_type)`. Enforce `code_offset % align_req == 0`, `checked_add(code_offset, patch_len) <= code_size`, and `prev.code_offset + prev.patch_len <= curr.code_offset` across consecutive `patch_len > 0` entries.
- **`target_slot`, `rodata_offset` & Disjoint Section Slices:** If `header_flags & RODATA_FALLBACK (bit0) == 1`: derive `slot_count = (rodata_table_size - 64) / 8` (`<= 4096`, `rodata_table_size in 64..=32_832`, `(size - 64) % 8 == 0`, matching `AionCalibTable.slot_count`); enforce `target_slot < slot_count`, `rodata_offset == 64 + target_slot * 8`, and `checked_add(rodata_offset, 8) <= rodata_table_size`. If `bit0 == 0`: **reject `kind=9` (`RODATA_CONST_SLOT`)**, enforce `rodata_offset == 0`, and enforce `target_slot < 4096` (bounded against runtime `slots.len() <= 4096` at patch time). Across all `AionStencilHeader`s, `[reloc_offset, reloc_offset + reloc_count * 64)` slices MUST be **disjoint, zero-gap**, summing to `total_relocs * 64` with `entry_table_off + total_relocs * 64 == section_len`; **`[code_offset, code_offset + code_size)`** slices (and `[rodata_table_offset, rodata_table_offset + rodata_table_size)` for `bit0=1`) MUST be **disjoint, non-overlapping** with `checked_sum(code_size) <= stencil_section_len && <= 64 MiB` (prevents `64 GiB` aliasing amplification DoS).
- **Scalar Bounds vs ASLR Pointer Semantics:** Static `min_val <= default_val <= max_val` applies **exclusively to scalar `slot_type`s `1..=4`** (`u32`: `max_val <= u32::MAX`; `i32`: `[min_val, max_val] ⊆ [i32::MIN, i32::MAX]`). For ASLR-randomized `capsule_fn_ptr (5)` and `data_ptr (6)` (including PC-rel kinds `3,4,6,7,8`), disk bounds MUST be `min_val == max_val == default_val == 0`; at boot, runtime validates pointer alignment, residency inside an active AION-owned `RX`/`RO` mapping, and `i128` PC-rel displacement limits (Contract 11).

---

## 4. ELF, PE/COFF & Mach-O Section Placement & Contract 11 Rules

PE/COFF limits short section names (`IMAGE_SECTION_HEADER.Name[8]`) to **8 ASCII bytes**. All platforms keep stencil templates **non-writable** and relocation descriptors **read-only** on disk.

| Artifact | ELF (Linux/POSIX) | PE/COFF (Win64/ARM64) | Mach-O (macOS/iOS) | Flags / Protection | Alignment |
| :--- | :--- | :--- | :--- | :--- | :---: |
| Unpatched template code | `.aion.stencil` | `.aionst` (`7`B) | `__AION,__stencil` | `ALLOC \| EXEC \| READ` (**NO** `WRITE`) | `4K` (`16K` Apple / `64K` Win-ARM64) |
| Directory & reloc entries | `.aion.reloc` | `.aionrl` (`7`B) | `__AION,__reloc` | `ALLOC \| READ` (**NO** `WRITE`, **NO** `EXEC`, no merge) | `64`B |
| Default `AionCalibTable` | `.rodata` | `.rdata` | `__TEXT,__const` | `ALLOC \| READ` (signed, immutable) | `64`B |
| RO-fallback pointer page | `.aion.cptr` | `.aioncp` (`7`B) | `__DATA_CONST,__aioncp`\* | Starts **`RW` (NO `EXEC`)**; boot-sealed `PROT_READ` / `PAGE_READONLY` | OS page (`4K`/`16K`/`64K`) |
| Signed fallback entry fn | `.text` | `.text` | `__TEXT,__text` | Normal code-signed `.text` (never patched) | `16`B / `64`B |

*\*Mach-O note:* `dyld` seals `__DATA_CONST` read-only after rebase/bind before user init. Static `.rodata` pointers live in `__DATA_CONST,__aioncp`; runtime-rebound HVCI table pointers use a dedicated anonymous `mmap` page that starts `RW` (no `EXEC`) and seals `PROT_READ` (§7.2).

- **Linker & Unwind Rules:** `.aion.reloc` suppresses `SHF_MERGE`/`SHF_STRINGS` and dead-strip (`/OPT:REF` kept via `aion_stencil_dir_v1` export + `__attribute__((used))` / `/INCLUDE:aion_stencil_dir_v1`). `NO_PROLOGUE` keeps `.eh_frame`/`.pdata`/`.xdata` valid; dynamic `RX` arenas register frames only for non-leaf kernels (`__register_frame` / `RtlAddFunctionTable`).
- **Contract 11 Multi-Version & CRT Isolation:** For `RTLD_LOCAL` multi-version capsule DLLs, loaders MUST resolve the directory **per-handle** via `dlsym(handle, "aion_stencil_dir_v1")` (POSIX) / `GetProcAddress(hmod, "aion_stencil_dir_v1")` (Windows) — **never** `RTLD_DEFAULT`. Every `munmap`/`VirtualFree` and `AionDropFn` MUST execute **exclusively inside the allocating DLL** after draining the atomic Epoch Quiescent Counter to `0`.

---

## 5. `BLAKE3-256` Domain Tags, Verification Pipeline & Disk Cache Safety

Domain tags are disjoint from `SPEC-001` (`0xA1..0xA4`, `0xB1..0xB2`); `CRC32` is prohibited (Contract 1):

| Tag | Consumer | Exact Preimage |
| :---: | :--- | :--- |
| `0xC0` | `AionRelocDir.dir_blake3` | `0xC0 \|\| dir[0..32] \|\| headers_le[0..header_count*192]` |
| `0xC1` | `AionStencilHeader.stencil_blake3` | `0xC1 \|\| u32_le(fmt_version) \|\| u32_le(stencil_id) \|\| u32_le(code_size) \|\| code[0..code_size] \|\| u32_le(reloc_count) \|\| entries_le[0..reloc_count*64]` |
| `0xC2` | Calibration cache **lookup key** | `0xC2 \|\| hw_sig[32] \|\| u32_le(lang_epoch) \|\| u32_le(fmt_version) \|\| stencil_blake3[32]` *(excludes `slots_le`)* |
| `0xC3` | `AionCalibTable.table_blake3` | `0xC3 \|\| table[0..32] \|\| slots_le[0..slot_count*8]` *(pinned by `header.default_calib_blake3`)* |
| `0xC4` | Calibration cache **entry MAC** | `0xC4 \|\| cache_key_0xC2[32] \|\| u32_le(fmt_version) \|\| u32_le(slot_count) \|\| slots_le[0..slot_count*8]` *(authenticates full header + payload)* |

### Mandatory Pre-Patch Pipeline (Fail-Closed)
1. **Directory Validation:** Check `magic`, `fmt_version` (`0x0001_0000`), `abi_version`, caps, `checked_add`/`checked_mul` bounds (`hdr_table_off == 64`, exact `entry_table_off`, zero slack/gap/trailing bytes), disjoint `code_offset`/`reloc_offset`/`rodata_table_offset` slices (`sum(code_size) <= 64 MiB`), and `ct_eq_32` of `0xC0` `dir_blake3`.
2. **Header, Epoch & Default Table Checks:** Verify `header.lang_epoch == descriptor.lang_epoch` (`1..=loader_epoch`), `header.contract_hash == descriptor.contract_hash`, `arch`, `os_abi`, `(required_isa_mask & host_caps.isa_mask) == required_isa_mask`, and zeroed `reserved`. Defer cross-epoch `capsule.lang_epoch < manifest.lang_epoch` checks to `SPEC-002` §5 (`prev_contract_hash` + verifiable `0xB3` chain under `require_receipt`); fail closed only on epoch `0`, `> loader_epoch`, `capsule > manifest`, or `strict_same_epoch`. When `bit0=1`, verify `rodata_table_size in 64..=32_832`, `(size-64)%8==0`, recompute `0xC3` over the `.rodata` `AionCalibTable`, `ct_eq_32` against `header.default_calib_blake3`, and assert `slots[i] == entry.default_val` (scalar `1..=4`; `0` for ptr `5,6`). When `bit0=0`, assert zero `rodata_table_offset`/`size`/`default_calib_blake3`.
3. **TOCTOU-Safe Private Snapshot:** Copy `code[0..code_size]` and `entries[0..reloc_count]` into private `RW` staging memory. Recompute `0xC1` `BLAKE3-256` **over those private copies** and `ct_eq_32` against `header.stencil_blake3` **before mutating a byte**.
4. **Entry, Matrix & Value Validation:** Enforce §3.1–§3.2 `(kind, slot_type)` matrix, addend, `hw==k`, `bit6==1` (`NO_PROLOGUE`), sort/dup-`target_slot` consistency, `target_slot` bounds (`< slot_count` if `bit0=1`; `< 4096` and `< runtime slots.len()` + reject `kind=9` if `bit0=0`), `rodata_offset`, `FLAG_SIGNED` biconditional, forbidden ptr flags, `CUDA_MEM_CAP <= 1536`, scalar bounds (matching `0xA1` `ConstSlotDecl` at build gate), and `i128` PC-rel ranges. On failure, zero staging memory, free, and emit canonical sorted-key JSON `<= 250` UTF-8 bytes (§8).
5. **Post-Patch Attestation & Cache Safety (Contract 10 / `T29` §3.2):** Record `post_patch_blake3` in boot telemetry only (never persist patched pages). Cache file wire layout (all LE, zero padding): `cache_key_0xC2[32] || fmt_version(u32_le) || slot_count(u32_le) || slots_le[slot_count*8] || mac_0xC4[32]` — exact length `32 + 4 + 4 + slot_count * 8 + 32` (`<= 1 MiB` total cache cap). Open via `SafeRelPath` (`SPEC-001`) + `O_NOFOLLOW` / `RESOLVE_BENEATH`, verify `fstat(fd)` (`S_ISREG`, `st_nlink == 1`, exact `st_size`, mode `0600`), write temp files with `O_CREAT|O_EXCL|O_NOFOLLOW` (`0600`) + `fsync` + atomic `rename`, check `fmt_version`/`slot_count`, and verify `0xC4` MAC via `ct_eq_32`. **ASLR Pointer Rule:** `slot_type in {5, 6}` MUST be zeroed (`0`) on cache store (reject non-zero on load) and re-resolved at boot — never persist host ASLR addresses or secrets.

### Evolution, Compatibility & 4-Slot Extension Boundary
`fmt_version` major mismatches (`fmt_version >> 16 != 1`) fail closed with `STENCIL_BAD_VERSION`; `v0.x` enforces strict exact match (`0x0001_0000`) until a minor extension contract defines optional fields. `AionRelocKind (1..=9)`, `slot_type (1..=6)`, `arch`, `os_abi`, and `0xC0..0xC4` are **append-only and never reused** (`SPEC-002` §3.2 / `tombstones.rs`), allowing future ISA bits `12..63` and hardware targets to inherit cleanly without breaking older binaries. `AutoUpgrade` never mutates binary stencils in place: it lifts `.ain` source (incl. `@deprecated`/`@migrate`) and `aionc` re-emits new stencils under the bumped `lang_epoch`, while older-epoch capsules link via `SPEC-002` §5 `0xB3` chains. Advisory `ext` and `policy_ext` are **excluded** from binary stencil descriptors (zero `0xC1`/`0xC2` churn); `contract_ext` is pinned via `0xA1` `contract_hash`.

---

## 6. W^X Lifecycle, Sealing, `icache` Flush & Teardown

```mermaid
flowchart LR
    A["Verify 0xC0 / 0xC1 / 0xC3\n(private snapshot)"] --> B{"HVCI / MDWE /\nRO mode?"}
    B -- Yes --> R["Populate AionCalibTable\nSeal PROT_READ / PAGE_READONLY"]
    B -- No --> C["Alloc RW arena\n(arch disp hint)"]
    C --> D["Patch holes (LE memcpy)\n+ release fence"]
    D --> E["icache flush +\nSeal RX (mprotect / VirtualProtect)"]
    E -- Denied --> R
    E -- OK --> F["Publish entry ptr in RO\ndispatch table + guard pages"]
    R --> F
```

| Stage | POSIX (Linux / BSD / macOS) | Windows (Win64 / ARM64) | Hard Invariant |
| :--- | :--- | :--- | :--- |
| **Guard Framing** | `[PROT_NONE][RX code][RO meta][PROT_NONE]` | `[PAGE_NOACCESS][RX code][RO meta][PAGE_NOACCESS]` | Rounded to OS page size (`4K`, `16K` Apple Silicon, `64K` Win-ARM64); 1-byte OOB faults |
| **Stage Alloc** | `mmap(hint, len, PROT_READ\|PROT_WRITE, MAP_PRIVATE\|MAP_ANONYMOUS, -1, 0)` | `VirtualAlloc2` (`MEM_ADDRESS_REQUIREMENTS`) or `VirtualAlloc(hint, len, MEM_RESERVE\|MEM_COMMIT, PAGE_READWRITE)` | Hints: **`±2 GiB`** x86-64 `rel32`/`RIP_REL32`, **`±4 GiB`** `ADRP`, **`±128 MiB`** ARM64 `BL_REL26`, **`±1 MiB`** ARM64 `LDR_LIT_19` (`STENCIL_REL32_OOR` -> §7.2) |
| **`icache` Flush** | `__builtin___clear_cache(code, code + len)` (ARM64: `dc cvau` → `dsb ish` → `ic ivau` → `dsb ish` → `isb` via `CTR_EL0`) | `FlushInstructionCache(GetCurrentProcess(), code, len)` | Mandatory before any core fetches patched bytes; x86-64 still runs barrier + OS API |
| **RX / RO Seal** | `mprotect(code, len, PROT_READ\|PROT_EXEC)`; `mprotect(meta, mlen, PROT_READ)` | `VirtualProtect(code, len, PAGE_EXECUTE_READ, &old)`; `VirtualProtect(meta, mlen, PAGE_READONLY, &old)` | Return checked; `EACCES`/`EPERM`/`ERROR_ACCESS_DENIED`/`ERROR_DYNAMIC_CODE_BLOCKED` triggers §7 |
| **Publish** | `atomic_store_explicit(&slot, entry, memory_order_release)` | Same release store before locking dispatch page RO | Zero thread observes un-flushed or writable code |
| **Teardown** | Drain **Epoch Quiescent Counter** to `0`, then `munmap` in **allocating DLL** | Drain Epoch Quiescent Counter to `0`, then `VirtualFree` in **allocating DLL** | Never unmap while active or from another CRT/DLL |

*Note:* On macOS ARM64 where `sys_icache_invalidate` requires a non-writable mapping, either flush after flipping to RX or (default for notarized hardened-runtime builds) take §7 directly.

---

## 7. Windows HVCI, Apple Hardened-Runtime & W^X Read-Only Fallback

### 7.1 Boot-Time Detection Triggers (Probed Once in `<=2ms` Gate)
| Platform / Policy | Detection Signal | Action |
| :--- | :--- | :--- |
| **Windows HVCI / WDAC / ACG** | `GetProcessMitigationPolicy(ProcessDynamicCodePolicy).ProhibitDynamicCode == 1`, `NtQuerySystemInformation(SystemCodeIntegrityInformation)` (`HVCI_KMCI = 0x400`, `UMCI = 0x002`), or `VirtualProtect` returns `ERROR_ACCESS_DENIED (5)` / `ERROR_DYNAMIC_CODE_BLOCKED (1655)` | Switch capsule group to §7.2; emit `STENCIL_WX_DENIED_FALLBACK` |
| **Apple Hardened Runtime / iOS** | Missing `allow-unsigned-executable-memory` / `allow-jit`, or `mprotect(PROT_READ\|PROT_EXEC)` returns `EACCES`/`EPERM` | Switch to §7.2; zero `MAP_JIT` requested by default |
| **Linux W^X / SELinux / `PR_SET_MDWE`** | `mprotect(PROT_READ\|PROT_EXEC)` returns `EACCES`/`EPERM` (SELinux `execmem=0`, PaX `MPROTECT`, kernel ≥6.3 `PR_SET_MDWE`) | Switch to §7.2 |
| **Explicit Override / CI** | `AION_STENCIL_MODE=rodata` or `header_flags & FORCE_HVCI_RO` | Skip `RW->RX` allocation; run §7.2 directly |

### 7.2 Zero-Dynamic-Code-Page-Patching Mechanism
1. **Dual Signed Emission:** For every `RODATA_FALLBACK` (`bit0=1`) stencil, `aionc` emits (a) the template in `.aion.stencil`/`.aionst` and (b) a signed fallback entry function in `.text` loading calibrated values **once** from `const AionCalibTable* __restrict calib` in the prologue (zero per-iteration loads).
2. **Sealed Pointer Binding:** Validate probed/cached slots against `[min_val, max_val]`, write an OS-page-aligned `AionCalibTable` (recomputed `0xC3` `table_blake3`), seal it `PROT_READ` / `PAGE_READONLY`, and store its address into the `.aion.cptr`/`.aioncp` slot (initially `RW`, no `EXEC`; anonymous `RW`-until-sealed page on Mach-O) before sealing that pointer page `PROT_READ` / `PAGE_READONLY`. Zero `PROT_EXEC` allocations, zero `VirtualProtect(PAGE_EXECUTE_READ)`, zero `FlushInstructionCache`.
3. **Zero-Allocation Baseline & `bit0=0` Fail-Closed Rule:** If `bit0 == 0` (`rodata_table_size == 0`), **fail closed** under HVCI/MDWE/RO fallback and refuse execution — **never** dereference `rodata_table_offset`. Only when `bit0 == 1` (and verified via `0xC3` / `header.default_calib_blake3`) may the pointer slot retain the signed `.rodata`/`.rdata` default `AionCalibTable` if anonymous `RW` allocation fails.
4. **Optional `fat-static` & Cost Model:** `--package=fat-static` may ship signed `.text` slices per cache tier selected by the same RO dispatch table (`0–2%` overhead vs patched immediates; bit-exact `:fp :strict` or within `:max-ulp`).

---

## 8. Error Codes & Contract 9 Diagnostics (`<=250` UTF-8 Bytes)

| Code | Name | Severity | `suggested_ast_repair_op` | Action |
| :---: | :--- | :---: | :--- | :--- |
| `0` | `STENCIL_OK` | OK | `none` | Patched & RX-sealed (or explicit `rodata` mode) |
| `1` | `STENCIL_BAD_MAGIC` | Fatal | `re_emit_stencil` | Fail closed to `ERR_BAD_ABI` on dir/header/table magic failure (never read untrusted `.rodata`) |
| `2` | `STENCIL_BAD_VERSION` | Fatal | `rebuild_target_epoch` | Reject incompatible `fmt_version` / `lang_epoch` (`0`, `>loader`, `strict_same_epoch`; `ERR_EPOCH_MISMATCH`) |
| `3` | `STENCIL_BAD_ARCH` | Fatal | `rebuild_target_arch` | Reject mismatched `arch` / `os_abi` / `required_isa_mask` |
| `4` | `STENCIL_DIGEST_MISMATCH` | Fatal/FB | `re_emit_stencil` | `0xC0`/`0xC1`/`0xC3`/`0xC4` `BLAKE3` mismatch; zero buffer, quarantine |
| `5` | `STENCIL_RELOC_OOB` | Fatal | `clamp_reloc_offsets` | `code_offset`/`target_slot`/`rodata_offset` OOB, `kind=9` w/ `bit0=0`, or trailing/slack bytes |
| `6` | `STENCIL_RELOC_OVERLAP` | Fatal | `sort_dedupe_relocs` | Unsorted `(code_offset, kind, target_slot)`, dup-`target_slot` metadata mismatch, overlapping code/`reloc`/`rodata` slices, or gap |
| `7` | `STENCIL_ALIGN_FAULT` | Fatal | `align_stencil_fields` | `code_offset % align_req != 0`, unaligned header/table, or non-zero `reserved*`/unused flag bits |
| `8` | `STENCIL_VALUE_OUT_OF_BOUNDS` | Fallback | `clamp_slot_bounds` | Scalar OOB, invalid `(kind, slot_type)` matrix, bad `addend`, `bit6==0` (`NO_PROLOGUE`), non-zero disk ptr bounds, or `0xA1` drift |
| `9` | `STENCIL_NON_POW2` | Fallback | `fix_slot_flags` | `FLAG_POW2` violated, illegal `FLAG_SIGNED` biconditional/combo, or `POW2`/`CUDA_MEM_CAP` on ptr `{5,6}` |
| `10` | `STENCIL_CAP_EXCEEDED` | Fatal | `split_stencil_unit` | `header_count`/`reloc_count`/`code_size`/total code `>64 MiB`/`cuda_mem_cap_mb>1536`/cache cap |
| `11` | `STENCIL_REL32_OOR` | Fallback | `use_rodata_fallback` | `i128` `rel32`/`BL`/`ADRP`/`LDR_LIT_19` delta OOR; switch capsule to §7.2 |
| `12` | `STENCIL_WX_DENIED_FALLBACK` | Info/Fatal | `use_rodata_fallback` | HVCI/MDWE blocked `RW->RX`; §7.2 active if `bit0=1`, **fail closed** if `bit0=0` |
| `13` | `STENCIL_ICACHE_FAULT` | Fallback | `use_rodata_fallback` | `FlushInstructionCache` returned `0`; discard arena, switch to §7.2 |

Diagnostics emit single-line **canonical sorted-key JSON `<= 250` UTF-8 bytes** (matching `SPEC-002` §6 4-step trim and unconditional `len(raw) <= 250` assertion; example below is `233` UTF-8 bytes):

```json
{"error_code":"STENCIL_DIGEST_MISMATCH","minimal_counterexample_inputs":{"actual":"7e1189c04ab26d35","expected":"c1a94e02d8b73f51"},"node_id":"stencil.dsp_fma#0007","suggested_ast_repair_op":"re_emit_stencil","violated_clause_idx":3}
```

---

## 9. Unit, Negative, HVCI-Simulation & Adversarial Fuzz Test Plan

| Suite ID | Test Case | Target / Environment | Pass Criterion |
| :--- | :--- | :--- | :--- |
| `STN-U01` | ABI Layout Asserts | Rust `const` + C23 `_Static_assert` | Exact `sizeof`/`alignof`/`offsetof` for `Dir(64)`, `Header(192)`, `Entry(64)`, `CalibTable(64+8N)`, `align(64)`, zero padding, orthogonal `arch`/`os_abi` |
| `STN-U02` | x86-64 Patch & `i128` | Linux `x86_64` + `llvm-objdump` | Bit-exact `IMM32`, `IMM64`, `RIP_REL32` (`addend=-4,-5,-6,-8`), `REL32_CALL`; `i128` boundary test (high canonical target vs low `patch_va` and vice versa) |
| `STN-U03` | ARM64 Patch & `i128` | Cross-asm + QEMU `aarch64` | Per-word `MOVZ_MOVK_64` (`hw==k`), `ADRP_ADD_21` (`i128` high/low boundary), `BL_REL26`, `LDR_LIT_19` (`addend=0`); parity vs `:scalar-oracle` |
| `STN-U04` | Section Flag Audit | `readelf -S` / `dumpbin /HEADERS` | `.aion.stencil`/`.aionst` no `W`; `.aion.reloc`/`.aionrl` no `W`/`X`; `.aion.cptr`/`.aioncp` starts `RW` no `EXEC`; PE names `<= 8`B |
| `STN-U05` | Symbolic `ESBMC` | `prlimit --as=8589934592 --cpu=1 --nofile=128 --core=0 --fsize=67108864 -- timeout -k 0.05s 0.30s esbmc --output-goto <cap.goto> (cached) && esbmc --binary <cap.goto> --bitwuzla --floatbv --overflow-check --unsigned-overflow-check --unwind 33` | **No** `--no-unwinding-assertions`; `300ms` wall cap; scalar `const_slot` over `[min, max]` preserves `0xB1`; build gate rejects emitter drift vs `0xA1` `ConstSlotDecl` |
| `STN-U06` | Multi-`RODATA` Slots | Unit harness | `>= 2` `RODATA_CONST_SLOT` entries at `code_offset=0` sorted by `target_slot`; consistent `(min,max,default,flags,slot_type)` accepted; drift rejected |
| `STN-N01` | Tamper & TOCTOU | Linux `ASan`/`UBSan` (RSS cap, no `--as=8G`) | 1-bit flip in code, entry, `reserved*`, `dir_blake3`, or `.rodata` `AionCalibTable` (`0xC3`/`default_calib_blake3`/`default_val`) -> `STENCIL_DIGEST_MISMATCH`; corrupt dir/header magic -> `ERR_BAD_ABI` |
| `STN-N02` | Bounds, Matrix, Flags & Aliases | Unit harness | Rejects `target_slot >= slot_count` (`bit0=1`), `bit0=0` w/ `kind=9` or `target_slot>=4096`/`rodata_offset!=0` (valid `1..=8` pass), overlapping `reloc_offset`/`code_offset`/`rodata_table_offset` slices, `sum(code_size)>64 MiB`, dir slack gaps/trailing bytes, bad `(kind, slot_type)` matrix, `hw!=k`, `slot_type in {3,4}` w/ `FLAG_SIGNED=0`+`POW2`(`i64::MIN`/`i32::MIN`) or `ALIGN_64B`/`ALIGN_2M`, `slot_type in {1,2}` w/ `FLAG_SIGNED=1`, ptr `{5,6}` w/ `POW2`/`CUDA_MEM_CAP`, `max_val > 1536` |
| `STN-N03` | Value, ASLR, Epoch & PC-Rel | Unit harness | Rejects scalar OOB, non-`POW2`, non-zero disk ptr bounds (kinds `3..8`), `rel32` `> ±2 GiB`, `BL` `> ±128 MiB`, `LDR_LIT_19` `> ±1 MiB` OOR, missing `NO_PROLOGUE`, epoch `0`/`>loader`/`strict_same_epoch`; accepts `SPEC-002` §5 `require_receipt` cross-epoch `0xB3` link |
| `STN-N04` | HVCI / `MDWE` & Pages | `PR_SET_MDWE`, mock `EACCES`, `rodata` | Zero `PROT_EXEC` allocs; `bit0=0` fails closed (no `rodata_table_offset` deref); `16 KiB`/`64 KiB` OS page sealing; write to sealed table traps |
| `STN-N05` | Quiesce & `RTLD_LOCAL` | Multi-thread (`TSan`) | 1-byte OOB faults; two versioned DLLs both exporting `aion_stencil_dir_v1` resolved per-handle (`dlsym(h,...)`), zero collision, allocating-DLL-only `munmap`/`AionDropFn` |
| `STN-N06` | Cache Security | Unit harness | Symlink (`O_NOFOLLOW`/`RESOLVE_BENEATH`), hardlink (`st_nlink>1`), `fstat(fd)` mismatch, `>1 MiB` file, tampered `fmt_version`/`slot_count` header bytes, non-zero ptr slots `{5,6}`, and `0xC4` MAC mismatch rejected; zero secret/ASLR leaks |
| `STN-F01` | Descriptor Parser Fuzz | `cargo-fuzz`/`libFuzzer` + `ASan`/`UBSan` (no `RLIMIT_AS`!) | `ASAN_OPTIONS=hard_rss_limit_mb=4096` + cgroup `memory.max` / RSS watchdog (`INFRA-001` §4); `>=1,000,000` runs; zero panics/UB/overflow |
| `STN-F02` | Differential Path Fuzz | Patched vs `.rodata` vs `:scalar-oracle` | `>=100,000` edge vectors (`NaN`, `-0.0`, subnormals, tails `0,1,7,15,16,17,31,33`); bit-exact / `<= max_ulp` |
| `STN-P01` | Boot-Gate Latency | Host Zen 4 (`hwloc`-pinned) | Cache hit `<50µs`; verify + patch + `mprotect` + seal `<=250µs` (inside Contract 7 `<=2ms` gate) |

*Platform CI Note:* Native Windows HVCI/WDAC/ACG (`VirtualProtect(PAGE_EXECUTE_READ)` + `FlushInstructionCache`) and Apple Silicon hardened-runtime (`entitlements` / `sys_icache_invalidate` / `16 KiB` pages) live runs are tracked via spawned follow-up card `INFRA-004`.
