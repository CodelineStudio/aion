# SPEC-001: Exhaustive Catalog of AION AST Nodes, Atoms, Types, Patterns, Opcodes, Policy, Variants & Contract 11 Manifests

**Status:** Phase-A Normative Spec (`pipeline:rfc`, `semver:major`, `milestone:v0.1`, Round 3) | **Crate:** `crates/aion-ir` | **Epoch:** `lang_epoch = 1`
**Contracts:** Enforces Contracts 1–11 | **Upstream:** `RFC-001`, `T07`, `T09` | **Human Surface:** `RFC-010` | **Verifier:** `/tmp/verify_spec001.py`

> **RFC-011 Baseline Note (`lang_epoch = 1`):** This table captures the pre-`RFC-011` `JSONL-Lark` baseline (`7` decls, `11` expr + `10` atoms, `50` reserved keys). Under `RFC-011`, the normative surface expands to `C1t_cc` braced `.aion` + `B2-obj` (MCP `json_schema`) + `Tuple-CBOR` (`.aib`) + `ByteLit`, **11 top-level kinds** (`+ConstDecl`, `NewtypeDecl`, `ConstSlotDecl`, `MigrateDecl`), **28 expr/atom tags**, **68 `RESERVED_CONTRACT_KEYS`**, and **`top_keys=58`** (with `RFC-013` `"md": "max_depth"` in `0xA1`).

## 1. Wire Conventions, Whitespace/Escape Laws & Closed Lexical Domains
**Canonical Wire Law (`.ain`, `.aic`, `.aim`):** Strict **UTF-8 without BOM** (reject `0xEF 0xBB 0xBF`, invalid/overlong sequences, and raw surrogate bytes `0xED 0xA0..0xBF 0x80..0xBF`). **Zero-indentation & whitespace law:** Single-line canonical JSONL records MUST use compact separators `(",",":")`, `ensure_ascii=False`, recursively sorted keys (UTF-8 code-point order), zero inter-token spaces, zero tabs (`0x09`), zero leading/trailing whitespace, zero comments, zero blank lines, and zero CRLF (`0x0D 0x0A`). Human projections (`AION-Braced`, `S-Expr`, `C++23`, `Rust`) follow `RFC-010`'s zero-significant-indentation / no-tab law. **EOF law:** `.ain` has exactly `1` line terminated by a single LF (`0x0A`); `.aic`/`.aim` have `>= 1` lines, each terminated by a single LF (`0x0A`), mandatory single trailing LF at EOF. **Escape law (RFC 8259 minimal):** Emit printable UTF-8 raw; escape only `"`, `\`, and required controls (`\b\f\n\r\t` or lowercase `\u00xx`); **forbid** `\/`, redundant `\u0041`, uppercase hex `\u000A`, lone UTF-16 surrogates `\uD800..\uDFFF`, DEL `0x7F`, C1 controls `0x80..0x9F`, and bidi overrides (`U+202A..U+202E`, `U+2066..U+2069`). **Global NUL ban:** Raw `0x00` bytes and `\u0000` escapes are prohibited in ALL string fields. **Global closed-object law:** `additionalProperties: false` is mandatory on every AST, Type, Pattern, Policy, VariantEntry, Envelope, and `.aim` object; extensions live exclusively inside bounded `contract_ext`, `policy_ext`, and `ext` slots. **Pre-DOM DoS gate:** Streaming readers enforce `JSONL line <= 32 KiB` *before* DOM allocation. **Internal hashing:** RFC 8949 deterministic CBOR (`cbor2.dumps(obj, canonical=True)`, encoded length-first then byte order) + `BLAKE3-256` (64 lowercase hex); `CRC32` is limited to static compiler opcode tables (Contract 1). JSONL uses unprefixed `snake_case` keys (`:lang-epoch` -> `"lang_epoch"`).
**Legend:** **Hash:** `0xA1`=`contract_hash`, `0xA2`=`oracle_hash`, `0xA3`=`body_hash`, `0xA4`=`policy_hash`, `adv`=advisory (excluded from all 4 hashes), `inh`=enclosing partition. **Meta-schema types** (`jint`, `jfloat`, `jbool`, `jstr`) denote JSON wire types, distinct from AION `Type` (§4).

| Domain | Exact Closed Definition / Regex | Constraint |
| :--- | :--- | :--- |
| `Ident` | `^[a-zA-Z_][a-zA-Z0-9_]*(\.[a-zA-Z_][a-zA-Z0-9_]*)*$` | `1..128` UTF-8 B; no leading/trailing/double dots |
| `CSymbol` | `^[a-zA-Z_][a-zA-Z0-9_]*$` | `1..128` UTF-8 B; unmangled C ABI symbol name |
| `NsKey` | `^[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$` | `3..64` UTF-8 B; namespaced key for `*_ext`/`ext` |
| `SafeRelPath` | `^(?!\.{1,2}(?:/\|$))[A-Za-z0-9._-]+(/(?!\.{1,2}(?:/\|$))[A-Za-z0-9._-]+)*$` | `1..256` UTF-8 B; POSIX only; no `.`/`..` segments, leading `/`, `\`, NUL (allows `foo..bar`); loader `O_NOFOLLOW` |
| `ShortStr` | UTF-8 excluding `0x00..0x1F`, `0x7F`, `0x80..0x9F`, surrogates, bidi | `0..160` **UTF-8 bytes** (NOT code points; check byte len!) |
| `PosInt` / `ArrayLen` | `PosInt`: `jint` `1..4294967295` (`u32`) / `ArrayLen`: `jint` `1..65536` | No leading `+` or zero; no `-0` |
| `HexBytes32` | `^[0-9a-f]{64}$` | Exact 32-byte `BLAKE3-256` or `SHA-256` digest |
| `HexBits` | `^0x[0-9a-f]+$` | Exact width: `f16`/`bf16`=4, `f32`=8, `f64`=16 lowercase hex |
| `SemVer` | `P:=(0\|[1-9]\d*\|\d*[a-zA-Z-][0-9A-Za-z-]*)`; `V:=(0\|[1-9]\d*)\.(0\|[1-9]\d*)\.(0\|[1-9]\d*)(-P(\.P)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?`; `^V$` or `^(>=\|<=\|>\|<\|=\|\^\|~)V( (>=\|<=\|>\|<)V)?$` | Strict SemVer 2.0 (no leading zeros in core or numeric pre-release); contradictory ranges rejected |
| `FpMode` | `"strict" \| "reassociative"` | Default `"strict"`; `"reassociative"` requires Tier-1 finite non-NaN proof |
| `Effect` (9) | `"arena.alloc"`, `"clock.read"`, `"device.dispatch"`, `"ffi.external"`, `"io.fs"`, `"io.net"`, `"mem.arg_mut"`, `"pure"`, `"state.ephemeral"` | Sorted, deduplicated; `"pure"` exclusive of all others |
| `OverflowMode` | `"trap" \| "wrap" \| "sat"` | Default `"trap"`; signed UB overflow forbidden |
| `RoundMode` | `"rn" \| "rz" \| "ru" \| "rd"` | IEEE-754 ties-to-even (`rn`), zero (`rz`), +inf (`ru`), -inf (`rd`) |
| `ProvenanceAuthor` | `"human" \| "architect" \| "specialist" \| "breaker" \| "importer"` | Inside `provenance.author` |
| `ResidencyTag` (4) | `"ColdDisk" \| "HostAoSoA" \| "UnifiedShared" \| "DeviceVRAM"` | Matches Contract 8 2-bit dispatch slot |
| `TailMode` | `"scalar" \| "mask"` | Default `"mask"` (AVX-512/SVE2) or `"scalar"` (AVX2/NEON) |
| `Endian` | `"le" \| "be"` | Bytes-at-rest order in `StorageSchema` |
| `AbiVersion` | `"AionAbiV1"` (`u32` wire `0x00010000`) | Sole cross-DLL ABI in `lang_epoch = 1` (Contract 11) |
| `PackageMode` | `"isa-dylibs" \| "fat-static"` | Boot packaging mode in `.aim` manifest |
| `TrampolineMode` | `"noexcept_catch_status"` | Catches C++ exceptions/SEH -> `AionStatus` |
| `RtldFlag` (6) | `"RTLD_LOCAL" \| "RTLD_NOW" \| "DLMOPEN_NEWLM" \| "WIN_SEARCH_DLL_LOAD_DIR" \| "WIN_SEARCH_SYSTEM32" \| "WIN_SEARCH_USER_DIRS"` | Contract 11 isolation; paired with `LoadIsolation` (§10) |
| `LoadIsolation` | `"local_now" \| "dlmopen_ns" \| "win_restricted_search" \| "win_restricted_search_user_dirs"` | Loader namespace isolation mode (§10) |
| `QuantKind` (6) | `"none" \| "fp16" \| "bf16" \| "int8_sym" \| "int8_asym" \| "int4_group"` | `MiniModelNode` weight quantization |
| `MiniModelRuntime` | `"iree_cpu_llvm" \| "iree_vulkan_spirv" \| "iree_cuda_sm120" \| "iree_metal" \| "iree_npu"` | IREE backend for `MiniModelNode` |
| `LayoutKind` (7) | `"AoS" \| "AoSoA-4" \| "AoSoA-8" \| "AoSoA-16" \| "AoSoA-V" \| "SoA-32" \| "SoA-64"` | Physical data striping (`AoSoA-V` = SVE2 runtime VL) |
| `BackendFlag` (12) | `"--offload-arch=gfx1200"`, `"-arch=sm_120"`, `"-dxil"`, `"-fast-math-off"`, `"-ftz-off"`, `"-iree-llvm"`, `"-march=armv9-a+sve2"`, `"-mavx2"`, `"-mcpu=znver4"`, `"-metal"`, `"-msimd128"`, `"-spirv"` | Sorted, unique closed set in `VariantEntry.backend_flags` |
| `ArenaMode` (5) | `"auto" \| "epoch-arena" \| "ring-dma" \| "slab-generational" \| "stack-local"` | Contract 4 memory region mode |
| `HwlocScope` (5) | `"none" \| "thread" \| "core" \| "ccd" \| "numa"` | CCD/NUMA pinning scope (`RFC-009`) |
| `LinearMode` | `"default" \| "fine-grained-linear"` | Sub-structural aliasing mode (Contract 4) |
| `CalibrationState` | `"probed" \| "unprobed" \| "static-default"` | Stencil timing provenance (`T09`) |
| `InlineHint` | `"auto" \| "always" \| "never"` | Cross-capsule inline policy |

## 2. Top-Level Envelope & All 7 Declaration Primitives
### 2.1 Mandatory Envelope & Namespaced Extension Slots (Every Top-Level `.ain` Node)
| Field | Type | Req | Hash | Semantic Constraint |
| :--- | :--- | :---: | :---: | :--- |
| `lang_epoch` | `PosInt` | Yes | `0xA1` | Must equal `1` in v0.1–v0.4; `0` or `> current` fails closed (`UNSUPPORTED_LANG_EPOCH`) |
| `k` / `id` | `TopNodeKind` / `Ident` | Yes | `0xA1` | One of 7 primitives in §2.2 / module-unique node ID |
| `intent` | `ShortStr` | Yes | `adv` | Semantic summary (`<= 160` UTF-8 B); edits never invalidate proofs |
| `provenance` | `{author: ProvenanceAuthor, epoch: PosInt, tool: Ident}` | Yes | `adv` | All 3 keys required; MCP audit origin |
| `effects` | `Effect[]` | Yes | `0xA1` | Sorted unique; `effects(callee) subset_eq effects(caller)`; non-callables MUST be `["pure"]` |
| `latency_budget_us` | `PosInt` | No | `0xA4` | Optional real-time SLA hint (`> 0` us) |
| `contract_ext` | `map<NsKey, ExtVal>` | No | `0xA1` | Required extension slot (`<= 8` keys, depth `<= 4`, `<= 2048 B`); **unknown fails closed** |
| `policy_ext` | `map<NsKey, ExtVal>` | No | `0xA4` | Optional policy slot (same bounds); **preserve-and-ignore** if unknown; round-trip lossless |
| `ext` | `map<NsKey, ExtVal>` | No | `adv` | Advisory slot (same bounds); excluded from all 4 hashes; **preserve-and-ignore** |

`ExtVal := jnum | jbool | ShortStr | ExtVal[] | map<NsKey, ExtVal>` (no `null`, no NUL, no NaN/Inf, sorted keys).

### 2.2 The 7 Top-Level Declaration Primitives (Closed)
| `k` | Field | Type | Req | Hash | Semantic Constraint |
| :--- | :--- | :--- | :---: | :---: | :--- |
| `ModuleMix` | `imports`, `exports`, `nodes` | `Ident[]` (each) | Yes | `0xA1` | Sorted unique module IDs, exported IDs, and member capsule IDs; `effects == ["pure"]` |
| `ModuleMix` | `aim_ref` | `HexBytes32` | No | `0xA1` | Optional pinned `.aim` manifest digest |
| `Struct` | `fields` | `{name: Ident, type: Type}[]` | Yes | `0xA1` | Non-empty ordered, unique names; no `unit`, no direct/mutual unsized cycle (incl. `Array<A,1>`); `<= 64 MiB` |
| `Struct` | `align` | `jint` (pow2 `1..4096`) | Yes | `0xA1` | Must satisfy `align >= max(alignof(field.type))` |
| `Struct` | `runtime_layout` / `padding` | `LayoutKind` / `0\|64\|128` | No | `0xA1`/`0xA4` | `runtime_layout` defaults `"AoS"` (`0xA1`); trailing `padding` in `0xA4` (see §8 precedence) |
| `StorageSchema` | `endian` | `Endian` | Yes | `0xA1` | Wire byte order (`"le"` or `"be"`); `effects == ["pure"]` |
| `StorageSchema` | `fields` | `{bit_offset: jint, bit_width: jint, name: Ident, wire_type: ScalarType}[]` | Yes | `0xA1` | Sorted non-overlapping `bit_offset`; `1 <= bit_width <= bitwidth(wire_type)`; `bit_offset + bit_width <= u32::MAX` |
| `StorageSchema` | `runtime_struct` / `trunc_bounds` | `Ident` / `{field: Ident, max: Lit, min: Lit}[]` | No | `0xA1` | Target `Struct`; `trunc_bounds` sorted by `field`, `min`/`max` typed to `wire_type` (`min <= max`, covers `u64`/floats) |
| `Enum` | `tag_type` | `IntType` | Yes | `0xA1` | Explicit integer discriminant width (`u8..u64`, `i8..i64`); `effects == ["pure"]` |
| `Enum` | `variants` | `{name: Ident, payload?: Type, tag: jint}[]` | Yes | `0xA1` | Non-empty; unique `name`/tag fitting `tag_type`; no direct/mutual unsized cycle via `payload`; `<= 64 MiB` |
| `Enum` | `exhaustive` | `jbool` | No | `0xA1` | Default `true`; when `false`, `Match` MUST include `PatWild` or `PatBind` arm |
| `FnNode` | `fp` | `FpMode` | Yes | `0xA1` | `"reassociative"` requires Tier-1 `:smt-proved` finite non-NaN proof; Tier-2 forces `"strict"` |
| `FnNode` | `inputs` / `outputs` | `{name: Ident, type: Type}[]` | Yes | `0xA1` | Unique names (no input named `"result"`); **`outputs` len == `1`** in `lang_epoch = 1` (use `Struct`/`SliceMut`); `SliceMut` disjoint |
| `FnNode` | `requires` / `ensures` | `Expr[]` | No | `0xA1` | Pure (`["pure"]`) `bool` exprs; `ensures` references `result` or `outputs[0].name` |
| `FnNode` | `scalar_oracle` | `Expr` | Cond | `0xA2` | **Mandatory** if `variants` non-empty; MUST be `:fp :strict` and `effects == ["pure"]` |
| `FnNode` | `body` / `variants` | `Expr` / `VariantEntry[]` | Yes / No | `0xA3` | Active impl; `variants` sorted by `(target, entry_symbol?)` (`>=100k` fuzz vs `scalar_oracle`) |
| `FnNode` | `policy` | `Policy` | No | `0xA4` | Memory, SIMD, residency, and dispatch overrides (§8) |
| `ExternCppNode` | `abi`, `lib_id`, `semver`, `symbol` | `AbiVersion`, `Ident`, `SemVer`, `CSymbol` | Yes | `0xA1` | Contract 11: `"AionAbiV1"`, matches `.aim` `extern_libs[]`, unmangled C symbol |
| `ExternCppNode` | `inputs` / `outputs` | `{name: Ident, type: AbiType}[]` | Yes | `0xA1` | `AbiType` subset only (§4); `outputs` len == `1`; zero STL/RTTI/exceptions |
| `ExternCppNode` | `trampoline` / `mxcsr_guard` / `vzeroupper` | `TrampolineMode` / `jbool` / `jbool` | Yes / No / No | `0xA1` | `"noexcept_catch_status"`, `"ffi.external"` req; guards default `true` in `0xA1` (Architect-only to alter!) |
| `ExternCppNode` | `drop_fn` / `rtld` | `{ctx_param: Ident, symbol: CSymbol}` / `RtldFlag[]` | No | `0xA3` | `ctx_param` MUST match `OpaqueCtx` input; `rtld` defaults paired POSIX/Win flags and is subset of `.aim` `rtld_flags` |
| `ExternCppNode` | `policy` | `Policy` | No | `0xA4` | Arena/FFI-lookahead `AoS` placement hints |
| `MiniModelNode` | `fp`, `model_hash`, `quant`, `runtime` | `FpMode`, `HexBytes32`, `QuantKind`, `MiniModelRuntime` | Yes | `0xA1` | Explicit `fp` mode, pinned weight digest, quantization, IREE backend (`T17`, v0.5) |
| `MiniModelNode` | `inputs` / `outputs` | `{name: Ident, type: Type}[]` | Yes | `0xA1` | Tensor-backed `Slice`/`Array`/`Batch` shapes; `outputs` len == `1` |
| `MiniModelNode` | `requires` / `ensures` | `Expr[]` | No | `0xA1` | Pure `bool` shape/finiteness pre- and postconditions |
| `MiniModelNode` | `scalar_oracle` | `Expr` | Cond | `0xA2` | Mandatory when `variants` present or `quant != "none"`; pure `:strict` |
| `MiniModelNode` | `variants` / `policy` | `VariantEntry[]` / `Policy` | No | `0xA3`/`0xA4` | Backend artifacts bound to `model_hash`; batch/VRAM policy overrides |

## 3. All 11 Statement/Expression Primitives & 10 Leaf Atoms
### 3.1 Statement & Expression Primitives (11, Closed; Total Primitives = 7 + 11 = 18)
Evaluation is strictly left-to-right; sequencing uses nested `Let` (`in` yields result). Hash is `inh`. Combined `Expr`+`Type`+`Pattern` nesting depth `<= 64` (Contract 10).

| `k` | Required Fields (Name: Type) | Optional Fields | Hash | Semantic Constraint |
| :--- | :--- | :--- | :---: | :--- |
| `Let` | `in: Expr`, `name: Ident`, `type: Type`, `val: Expr` | `mut: jbool` (`false`) | `inh` | Lexical binding scoped to `in`; `typeof(val) == type` |
| `SetMut` | `in: Expr`, `target: Ident`, `val: Expr` | `field: Ident`, `index: Expr`, `order: "field_index"\|"index_field"` | `inh` | `order` **req** iff both `field` & `index` set; `SliceMut` needs `index`; no nested paths; non-local needs `"mem.arg_mut"` |
| `If` | `cond: Expr`, `then: Expr` | `else: Expr` | `inh` | `cond: "bool"`; `typeof(then) == typeof(else)`; omitted `else` requires `then: "unit"` |
| `Match` | `arms: {body: Expr, pat: Pattern}[]`, `scrutinee: Expr` | — | `inh` | Non-empty exhaustive match (§5); identical arm result types |
| `ForRange` | `body: Expr`, `end: Expr`, `start: Expr`, `var: Ident` | `step: Expr` (`1`), `unroll: jint` | `inh` | Shared `IntType`; `step == 0` traps; `step < 0` counts down; final `var + step` forbids `overflow=wrap` (`RFC-013`); `1 <= unroll <= 16`; yields `"unit"` |
| `ForLanes` | `body: Expr`, `lanes: TileLanes`, `tile: Expr`, `var: Ident` | `mask_var: Ident`, `tail: TailMode` (`"mask"`) | `inh` | `var` binds current `L`-lane chunk/tile (elem type of `tile`); `mask_var` binds `Vec<bool,L>` tail mask if `tail=="mask"`; yields `"unit"` |
| `Call` | `args: Expr[]`, `callee: CalleeIdent` | `ret_type: Type` | `inh` | Static direct call to top-level callable; `CalleeIdent := Ident \| (Ident "::" ("wrap"\|"raw")) \| "::raw"` (`"::raw"` parse-only, `RFC-012`); exact arity/types; no fn pointers |
| `Field` | `base: Expr`, `name: Ident` | — | `inh` | Static projection on `Struct`/`StorageSchema`/`Batch` tile; forbidden on `Handle<T>` |
| `SliceView` | `base: Expr`, `len: Expr`, `mut: jbool`, `offset: Expr` | `elem_type: Type` | `inh` | Base: `Slice`/`SliceMut`/`Array`; `offset`/`len`: `u32\|u64`; `u64` `offset+len` checked; `mut:true` needs `SliceMut`/mut `Array`; `elem_type == T` |
| `ScalarAlu` | `args: Expr[]`, `op: ScalarAluOp`, `type: Type` | `overflow: OverflowMode` (`"trap"`), `rounding: RoundMode` | `inh` | Closed 104-op table (§6); zero implicit casts |
| `SimdLaneOp` | `args: Expr[]`, `lane_type: ScalarType`, `lanes: TileLanes`, `op: SimdLaneOpKind` | `dst_type: ScalarType`, `imm: jint[]`, `mask: Expr`, `overflow: OverflowMode`, `rounding: RoundMode` | `inh` | Closed 105-op table (§7); lane width check enforced; `dst_type` **req iff `op=="vbitcast"`** (`bitwidth(dst_type)==bitwidth(lane_type)`) |

### 3.2 All 10 Leaf Atoms (Closed; Terminal Nodes, Not Counted in 18 Primitives; Keys Shown Sorted)
| `k` | Required Fields (Name: Type) | Optional Fields | Hash | Semantic Constraint |
| :--- | :--- | :--- | :---: | :--- |
| `ArrayLit` | `elems: Expr[]`, `t: ArrayType` | — | `inh` | `len(elems) == t.len`; every elem strictly typed `t.elem` |
| `EnumLit` | `t: NamedType`, `variant: Ident` | `payload: Expr` | `inh` | `variant` on `Enum` `t`; `payload` required iff variant defines payload |
| `FpConst` | `bits: HexBits`, `t: FloatType` | — | `inh` | Bit-exact IEEE-754 constant (`-0.0`, `±Inf`, qNaN, sNaN, subnormals) |
| `Lit` | `t: ScalarType`, `v: jint \| jfloat \| jbool` | — | `inh` | Strict `t`/`v` match; `IntType` arbitrary-precision (`>2^53`); `FloatType` Ryū shortest (must contain `.` or `e`, lowercase `e`, no `-0.0`/`NaN`/`±Inf`/overflow) |
| `OptionLit` | `t: OptionType` | `val: Expr` | `inh` | `val` present iff `Some(val)` (`typeof(val)==t.elem`); omitted = `None` |
| `Ref` | `n: Ident` | — | `inh` | Reference to param, `Let`, `ForRange`, `ForLanes`, or `PatBind` in scope |
| `ResidencyLit` | `tag: ResidencyTag` | — | `inh` | Constant value of type `"ResidencyTag"` |
| `ResultLit` | `is_ok: jbool`, `t: ResultType`, `val: Expr` | — | `inh` | `typeof(val) == t.ok` (`is_ok:true`) or `t.err` (`is_ok:false`) |
| `StructLit` | `fields: {name: Ident, val: Expr}[]`, `t: NamedType` | — | `inh` | Exact `Struct` field order; every field present once (no defaults) |
| `Unit` | *(none beyond `"k": "Unit"`)* | — | `inh` | Sole value of type `"unit"` |

## 4. Complete Recursive `Type` Grammar (All Keys in Sorted Code-Point Order)
```text
ScalarType    := "u8" | "u16" | "u32" | "u64" | "i8" | "i16" | "i32" | "i64" | "f16" | "bf16" | "f32" | "f64" | "bool"
IntType       := "u8" | "u16" | "u32" | "u64" | "i8" | "i16" | "i32" | "i64"
FloatType     := "f16" | "bf16" | "f32" | "f64"
UnitType      := "unit"                                                         # zero-sized; see legality rule below
ResidencyType := "ResidencyTag"                                                 # 4-tag Contract 8 dispatch enum
OpaqueCtxType := "OpaqueCtx"                                                    # #[repr(C)] opaque void* (AbiType drop_fn ctx only)
NamedType     := {"id": Ident, "k": "Named"}                                    # Struct, Enum, or StorageSchema ref
HandleType    := {"elem": Type, "k": "Handle"}                                  # #[repr(C, align(8))] {u32 index; u32 generation;} (8B, align 8)
SliceType     := {"elem": Type, "k": "Slice"}                                   # immutable {ptr, len}; non-aliasing
SliceMutTy    := {"elem": Type, "k": "SliceMut"}                                # mutable {ptr, len}; disjointness-proved
ArrayType     := {"elem": Type, "k": "Array", "len": ArrayLen}                  # fixed compile-time len 1..65536; sizeof <= 64 MiB
BatchType     := {"elem": NamedType, "k": "Batch", "len": PosInt | Ident}       # Struct-only (scalar/Array fields); Ident = in-scope IntType
VecType       := {"elem": ScalarType, "k": "Vec", "lanes": TileLanes}           # ISA vector register value
ResultType    := {"err": Type, "k": "Result", "ok": Type}                       # explicit tagged error union
OptionType    := {"elem": Type, "k": "Option"}                                  # explicit nullable value (no NULL ptrs)
DiskSpanTy    := {"k": "DiskSpan", "len": PosInt | Ident, "schema": NamedType}  # StorageSchema span; Ident = in-scope IntType (as BatchType.len)
Type          := ScalarType | UnitType | ResidencyType | OpaqueCtxType | NamedType | HandleType | SliceType | SliceMutTy | ArrayType | BatchType | VecType | ResultType | OptionType | DiskSpanTy
LaneCount     := 1 | 2 | 4 | 8 | 16 | 32 | 64
TileLanes     := LaneCount | "scalable"                                         # "scalable" = arm64-sve2 runtime VL ("AoSoA-V")
Ident         := <§1 Ident>   PosInt := <§1 PosInt>   ArrayLen := <§1 ArrayLen>   NumericType := IntType | FloatType
```
- **Bitwidth vs Sizeof (`bool`):** `bitwidth("bool") = 1` (in `Vec<bool,L>` opmasks and `StorageSchema` bitfields); `sizeof("bool") = 1 B`, `alignof("bool") = 1` (in `Struct`, `Slice`, `Array`, `AbiType`).
- **`UnitType` Legality:** Legal ONLY as `outputs[0].type`, `Call.ret_type`, `Let.type`, `Enum.variants[].payload`, `Option<unit>`, `Result<unit,E>`, `Result<T,unit>`. **Forbidden** in `Struct.fields`, `Slice<unit>`, `SliceMut<unit>`, `Handle<unit>`, `Array<unit,N>`, `Batch`, `Vec`.
- **Forbidden (`aion-ir` hard error):** `Tuple` (**FORBIDDEN in `lang_epoch = 1`**), `usize`, `isize`, `int`, `float`, `char`, unbounded `string`, raw `*T`/`void*` (except `OpaqueCtx` on `ExternCppNode`), `dyn`, closures/fn pointers, untagged `union`, lifetime `'a`, variadics, C++ STL, RTTI, exceptions.
- **`AbiType` Subset (§4, Contract 11):** `ScalarType`, `UnitType` (return only), `OpaqueCtxType` (`drop_fn.ctx_param` only), `HandleType`, POD `Struct`-ref `NamedType` (recursive `AbiType`, explicit `align`), **payload-less `Enum` (`#[repr(C)]` `tag_type`)**, `ArrayType<AbiType>`, `SliceType<AbiType>` -> `(const T* ptr, u64 len)`, `SliceMutTy<AbiType>` -> `(T* ptr, u64 cap, u64* out_len)`. Callee-allocated returns require `drop_fn`. Forbidden: `Result`, `Option`, payload-carrying `Enum`, `Batch`, `DiskSpan`, `Vec`, `ResidencyTag`.
- **`Batch<Struct, N>` Striping:** `x86-avx512`=`16`L/`64B` (`AoSoA-16`), `x86-avx2`=`8`L/`32B` (`AoSoA-8`), `arm64-neon`/`wasm128`=`4`L/`16B` (`AoSoA-4`), `arm64-sve2`=`"scalable"`/`16B+` (`AoSoA-V`), GPU=`32`L/`128B` (`SoA-32`), `iree-npu`=`64`L/`128B` (`SoA-64`), scalar/FFI=`1`L (`AoS`).

## 5. Complete `Match` Pattern Kinds (10, Closed; Keys Sorted Code-Point Order)
Discriminated by `"pk"`. Guards forbidden (use `If` in `arm.body`). Exhaustiveness, reachability, and duplicate-binding checks mandatory.

| `pk` | Fields (Name: Type, Sorted) | Scrutinee Type | Binding / Exhaustiveness Rule |
| :--- | :--- | :--- | :--- |
| `PatBind` | `name: Ident` | Any | Irrefutable; binds scrutinee to `name` in arm body |
| `PatEnum` | `enum_id: Ident`, `payload?: Pattern`, `variant: Ident` | `Enum` `enum_id` | `payload` req iff variant carries payload; cover all variants (or wildcard if `exhaustive:false`) |
| `PatLit` | `val: Lit \| FpConst` | Matching `ScalarType` | Exact value (`FpConst` bitwise equality incl. `-0.0`, NaN bits); finite set for `bool` |
| `PatOption` | `inner?: Pattern`, `is_some: jbool` | `Option<T>` | `inner` req iff `is_some: true`; cover both `true` and `false` |
| `PatOr` | `alts: Pattern[]` (`len >= 2`) | Any matching `alts` | All alternatives bind identical names and types |
| `PatRange` | `hi: Lit`, `inclusive: jbool`, `lo: Lit` | Matching `IntType` | `lo <= hi` (`<` if `!inclusive`); closed range coverage |
| `PatResidency` | `tag: ResidencyTag` | `ResidencyTag` | Covers all 4 tags (`ColdDisk`, `HostAoSoA`, `UnifiedShared`, `DeviceVRAM`) |
| `PatResult` | `inner: Pattern`, `is_ok: jbool` | `Result<T, E>` | Matches `T` (`true`) or `E` (`false`); cover both |
| `PatStruct` | `fields: {name: Ident, pat: Pattern}[]`, `struct_id: Ident` | `Struct` `struct_id` | Every field once in declared order (`PatWild` to ignore) |
| `PatWild` | *(none beyond `"pk"`)* | Any | Wildcard; binds nothing; satisfies exhaustiveness |

## 6. Complete Closed `ScalarAlu` Opcode Table (104 Opcodes)
Fields: `op`, `type` (return `R`), `args`, opt `overflow`, opt `rounding`. Zero implicit casts. `f16`/`bf16` transcendence requires explicit `fp_cast` to `f32`; `f*_strict` targets `<= 1 ULP` libm-independent polynomial table in `aion-core`.

| Category (Count) | Exact Opcodes (Closed Enumeration) | Arity | Signature (`args -> R`) | `overflow` / `rounding` | Semantics & Edge Rules |
| :--- | :--- | :---: | :--- | :---: | :--- |
| Int arith (7) | `add`, `sub`, `mul`, `div_s`, `div_u`, `rem_s`, `rem_u` | 2 | `(I, I) -> I` | `trap\|wrap\|sat` | div-by-0 traps; `INT_MIN/-1`: `trap`, `wrap->INT_MIN`, `sat->INT_MAX`; `INT_MIN%-1`: `trap`, `wrap/sat->0` |
| Int unary (2) | `neg`, `abs` | 1 | `(I_s) -> I_s` | `trap\|wrap\|sat` | Signed ints; `INT_MIN` obeys `overflow` |
| Int minmax (4) | `min_s`, `min_u`, `max_s`, `max_u` | 2 | `(I, I) -> I` | n/a | Exact signed/unsigned selection |
| Sat binary (6) | `add_sat_s`, `add_sat_u`, `sub_sat_s`, `sub_sat_u`, `mul_sat_s`, `mul_sat_u` | 2 | `(I, I) -> I` | omit or `sat` | `trap`/`wrap` **rejected**; clamps to `[MIN, MAX]` |
| Sat clamp (2) | `clamp_s`, `clamp_u` | 3 | `(I, I, I) -> I` | omit or `sat` | `(x, lo, hi)`; `trap`/`wrap` **rejected**; traps if `lo > hi` |
| Float arith (4) | `fadd`, `fsub`, `fmul`, `fdiv` | 2 | `(F, F) -> F` | n/a / `RoundMode` | Default `:fp :strict` IEEE-754-2019 parity |
| Float unary (7) | `fneg`, `fabs`, `fsqrt`, `fround_even`, `ffloor`, `fceil`, `ftrunc` | 1 | `(F) -> F` | n/a | Exact IEEE-754 rounding, `-0.0`, and `NaN` |
| Float mm/sign (3) | `fmin`, `fmax`, `fcopysign` | 2 | `(F, F) -> F` | n/a | `minimumNumber`/`maximumNumber`; `fcopysign(mag, sign)` |
| Float clamp (1) | `fclamp` | 3 | `(F, F, F) -> F` | n/a | `(x, lo, hi)`; traps if `lo > hi` (unless Tier-1); NaN propagates |
| FMA (4) | `fma`, `fms`, `fnma`, `fnms` | 3 | `(F, F, F) -> F` | n/a / `RoundMode` | Single-rounding `±a*b ± c` (parity with `SimdLaneOp`) |
| Float class (3) | `is_nan`, `is_inf`, `is_finite` | 1 | `(F) -> bool` | n/a | Quiet bit-exact IEEE-754 predicate |
| Transcend (9) | `fexp_strict`, `fexp2_strict`, `flog_strict`, `flog2_strict`, `fsin_strict`, `fcos_strict`, `ftan_strict`, `fpow_strict`, `fatan2_strict` | 1 (`fpow_strict`, `fatan2_strict`: 2) | `(F)->F` / `(F,F)->F` | n/a | `f32`/`f64` only; deterministic cross-compiler poly (`<= 1 ULP`) |
| Bitwise (4) | `band`, `bor`, `bxor`, `bnot` | 2 (`bnot`: 1) | `(I, I)->I` / `(I)->I` | n/a | Width-preserving integer bitwise ops |
| Shift/rot (5) | `shl`, `shr_u`, `shr_s`, `rotl`, `rotr` | 2 | `(I, u32) -> I` | `trap\|wrap` | `shr_u` zero-fill, `shr_s` sign-fill (any `I`); amt `>= W` traps/`wrap` mod `W` |
| Int cmp (10) | `eq`, `ne`, `lt_s`, `lt_u`, `le_s`, `le_u`, `gt_s`, `gt_u`, `ge_s`, `ge_u` | 2 | `(I, I) -> bool` | n/a | `eq`/`ne` also accept `bool` and `Handle<T>` (`index`+`generation`) |
| Float cmp (7) | `feq`, `fne`, `flt`, `fle`, `fgt`, `fge`, `fordered` | 2 | `(F, F) -> bool` | n/a | Quiet IEEE-754 (`fne` true on NaN); `fordered` = `!is_nan(a) && !is_nan(b)` |
| Int cast (3) | `zext`, `sext`, `trunc` | 1 | `(I_src) -> I_dst` | `trunc`: `trap\|wrap\|sat` | `zext`/`sext` widen (infallible, omit `overflow`); `trunc` narrows |
| FP/Int wide (3) | `fp_cast`, `int_to_fp_s`, `int_to_fp_u` | 1 | `(F\|I) -> F` | n/a / `RoundMode` | Default `rn`; no `overflow` field |
| FP->Int cast (4) | `fp_to_int_s`, `fp_to_int_u`, `fp_to_int_sat_s`, `fp_to_int_sat_u` | 1 | `(F) -> I` | `trap\|sat` / `RoundMode` | Default `rz`; `fp_to_int_*` traps NaN/OOB; `*_sat_*` maps NaN->`0` |
| Bitcast (1) | `bitcast` | 1 | `(T_a) -> T_b` | n/a | Scalar only; `bitwidth(T_a) == bitwidth(T_b)` |
| Bit-manip (5) | `popcnt`, `clz`, `ctz`, `bitrev`, `bextr` | 1 (`bextr`: 3) | `(I)->I` / `(I,u32,u32)->I` | n/a | `clz(0)=ctz(0)=W`; `bextr(x,s,l)`: `s>=W -> 0`, `s+l>W` zero-pads hi |
| Endian-swap (5) | `bswap16`, `bswap32`, `bswap64`, `to_le`, `to_be` | 1 | `(I_w) -> I_w` | n/a | `bswapN` requires exact width `N`; `to_le`/`to_be` host-aware |
| Select/bool (5) | `select`, `lnot`, `land`, `lor`, `lxor` | 3 / 1 / 2 | `(bool,T,T)->T` / bool | n/a | `select`/`lxor` eager; `land`/`lor` short-circuit left-to-right `bool` |

## 7. Complete Closed `SimdLaneOp` Opcode Table (105 Opcodes)
Requires `lane_type: ScalarType`, `lanes: TileLanes`, `args`. **Width invariant:** Data (`lane_type != "bool"`): `lanes * bitwidth(lane_type) in {64,128,256,512,1024}` OR `lanes == 32` (GPU warp) OR (`lanes == 4 && lane_type == "u8"`) OR `lanes == 1` (scalar fallback) OR `lanes == "scalable"` (SVE2). Opmasks (`lane_type == "bool"`): `lanes in {1,2,4,8,16,32,64,"scalable"}`. **Inactive lanes:** optional `mask` preserves `args[0]` (merge semantics) unless op specifies `pass_thru`/zeroing. **Mem rule:** `load*`/`gather*`/`prefetch*` check `slice.len >= L` (traps unless Tier-1) and accept `SliceMut<T>` coerced read-only to `Slice<T>`; `store*`/`scatter*` require `"mem.arg_mut"`.

| Category (Count) | Exact Opcodes (Closed Enumeration) | Arity | Signature (`lane_type=T, lanes=L`) | `mask` / `imm` / Semantics |
| :--- | :--- | :---: | :--- | :--- |
| Load (3) | `load`, `load_unaligned`, `load_stream` | 1 | `(Slice<T>) -> Vec<T,L>` | `load`/`load_stream` req `align >= sizeof(Vec<T,L>)` |
| Store (3) | `store`, `store_unaligned`, `store_stream` | 2 | `(SliceMut<T>, Vec<T,L>) -> unit` | Non-temporal `store_stream`; req `"mem.arg_mut"` |
| Gather/scat (4) | `gather`, `scatter`, `gather_mask`, `scatter_mask` | 2/3/3/3 | `gather[_mask](s,idx[,pass])`; `scatter[_mask](s,idx,v)` | Bounds checked; `scatter*` duplicate idx = **highest active lane wins** |
| Masked mem (4) | `load_mask`, `load_maskz`, `store_mask`, `select_mask` | 2/1/2/2 | `(s,pass)`, `(s)`, `(s,v)`, `(a,b)` | **`mask: Vec<bool,L>` req**; `select_mask`=`mask?a:b`; `store_mask` req `"mem.arg_mut"` |
| Broadcast (5) | `splat`, `iota`, `set_zero`, `extract_lane`, `insert_lane` | 1/0/0/1/2 | `T->Vec` / `->Vec` / `Vec->T` / `(Vec,T)->Vec` | `imm:[idx]` req on `extract_lane`/`insert_lane` (`0 <= idx < L`) |
| Shuffle/perm (8) | `shuffle`, `permute`, `permute2`, `blend`, `reverse`, `interleave_lo`, `interleave_hi`, `rotate_lanes` | 1 or 2 | `reverse`/`permute`/`rotate_lanes`:1; others:2 | `imm` req: `shuffle`/`permute` len `L` (`0..L-1`); `permute2` len `L` (`0..2L-1`); `blend` len `L` (elems in `{0,1}`); `rotate_lanes` `[k]` left |
| Lane ALU (10) | `vadd`, `vsub`, `vmul`, `vdiv`, `vmin`, `vmax`, `vabs`, `vneg`, `vsqrt`, `vclamp` | 1/2/3 | `vabs`/`vneg`/`vsqrt`:1; `vclamp`:3; rest:2 | Matches `ScalarAlu` signed/unsigned/NaN rules; opt merge `mask` |
| Lane float (5) | `vfabs`, `vround_even`, `vfloor`, `vceil`, `vtrunc` | 1 | `(Vec<F,L>) -> Vec<F,L>` | IEEE-754 lane-exact unary float ops; opt merge `mask` |
| Lane bitwise (4) | `vand`, `vor`, `vxor`, `vnot` | 2 (`vnot`:1) | `(Vec<I,L>[, Vec<I,L>]) -> Vec<I,L>` | Opt merge `mask`; bit-exact across ISAs |
| Lane shift (3) | `vshl`, `vshr_u`, `vshr_s` | 2 | `(Vec<I,L>, Vec<u32,L> \| u32) -> Vec<I,L>` | Opt merge `mask`; per-lane bounds match `ScalarAlu` |
| Lane cmp (6) | `vcmp_eq`, `vcmp_ne`, `vcmp_lt`, `vcmp_le`, `vcmp_gt`, `vcmp_ge` | 2 | `(Vec<T,L>, Vec<T,L>) -> Vec<bool,L>` | Opmask output; quiet IEEE-754 on `FloatType` |
| FMA (4) | `vfma`, `vfms`, `vfnma`, `vfnms` | 3 | `(Vec<F,L>, Vec<F,L>, Vec<F,L>) -> Vec<F,L>` | Single-rounding `±a*b ± c`; opt merge `mask`/`rounding` |
| Hadd/dot (5) | `hadd`, `hsub`, `dot_i8_i32`, `dot_bf16_f32`, `dot_f16_f32` | 2 / 3 | `hadd`/`hsub`: pairwise `[a0±a1,a2±a3,b0±b1]` | `dot_*`: `lane_type`=acc; `i8_i32` (`4L` signed `i8`), `bf16`/`f16_f32` (`2L`) |
| Reduce (7) | `reduce_add`, `reduce_mul`, `reduce_min`, `reduce_max`, `reduce_and`, `reduce_or`, `reduce_xor` | 1 | `(Vec<T,L>) -> T` | `:strict` = **left-to-right** `(((v0 op v1) op v2) op v_{L-1})`; tree needs Tier-1 `:reassociative` |
| Pack/unpack (13) | `unpack_fp16`, `pack_fp16`, `unpack_bf16`, `pack_bf16`, `unpack_i16_f32`, `pack_f32_i16_sat`, `widen_u8_u16`, `narrow_u16_u8_sat`, `widen_i16_i32`, `widen_f32_f64`, `vcast_i32_f32`, `vcast_f32_i32_sat`, `vbitcast` | 1 | `lane_type=T_s` -> `Vec<T_d,L>` | Pairs: `f16<->f32`, `bf16<->f32`, `i16<->f32`, `u8<->u16`, `i16->i32`, `f32->f64`, `i32<->f32`, `vbitcast` (`dst_type: T_d` req iff `vbitcast`, `bitwidth(T_d)==bitwidth(T_s)`); opt `rounding` |
| Mask ops (13) | `mask_from_bits`, `mask_to_bits`, `mask_and`, `mask_or`, `mask_xor`, `mask_not`, `mask_andnot`, `mask_popcnt`, `mask_any`, `mask_all`, `mask_first_set`, `mask_compress`, `mask_expand` | 0/1/2 | `from_bits`:0 (`imm:[u64] <2^L`); `to_bits->u64`; `popcnt`/`first_set->u32`; `any`/`all->bool`; `not`:1; bin:2 | `first_set(0)=L`; `mask_compress`/`mask_expand` req `mask` (inactive zeroed on `expand` unless `pass_thru`) |
| Prefetch (5) | `prefetch_t0`, `prefetch_t1`, `prefetch_t2`, `prefetch_nta`, `prefetch_w` | 1 | `(Slice<T>) -> unit` | Opt `imm:[byte_offset]`; pure hint (no effect) |
| Conflict/bit (3) | `conflict_detect`, `lzcnt_lanes`, `popcnt_lanes` | 1 | `(Vec<I,L>) -> Vec<I,L>` | `conflict_detect` -> `VPCONFLICT`; `I in {u32, u64}` |

## 8. Complete `Policy` Schema (`0xA4` `policy_hash`, 20 Closed Keys + `policy_ext`)
All keys optional; unknown keys rejected (vendor extensions use `policy_ext`, §2.1). **Precedence & Cross-Field Rules:** effective padding = `max(Struct.padding, Policy.pad_bytes)`; `ForRange.unroll` overrides `Policy.unroll` (both `<= 16`); `VariantEntry.calibration` overrides `Policy.calibration`; `numa_node` **forbidden** if `hwloc_pin != "numa"`; `VariantEntry.max_ulp <= Policy.fp_reassoc_max_ulp` (both `0` under `:strict` or Tier-2); mutating `fp_reassoc_max_ulp` invalidates Tier-1 receipt (`0xB1`, §11).

| Key | Type | Allowed Domain / Range | Default | Enforcement |
| :--- | :--- | :--- | :---: | :--- |
| `align_bytes` | `jint` | `16 \| 32 \| 64 \| 128 \| 4096` | ISA | Minimum tile/buffer alignment |
| `arena` | `ArenaMode` | §1 closed enum | `"auto"` | Contract 4 escape-analysis override |
| `calibration` | `CalibrationState` | §1 closed enum | `"static-default"` | Marks stencil timing trust (`T09`) |
| `cuda_mem_cap_mb` | `jint` | `1..32607` (`<= 1536` test cap) | `1536` | Contract 8 host RTX 5090 ceiling |
| `fp_reassoc_max_ulp` | `jint` | `0..16` | `0` | Bound in `0xB1` receipt; must be `0` if `fp=="strict"` or Tier-2 |
| `gpu_sat_limit` | `jint` | `1..1024` | `8` | `gpu_queue_saturated()` in-flight threshold |
| `hugepages_2mb` | `jbool` | `true \| false` | `false` | `MAP_HUGETLB` / large-page arena backing |
| `hwloc_pin` | `HwlocScope` | §1 closed enum | `"none"` | CCD/NUMA pinning scope (`RFC-009`) |
| `hybrid_split` | `jbool` | `true \| false` | `false` | CPU+GPU split when `HostAoSoA`-resident |
| `inline_hint` | `InlineHint` | §1 closed enum | `"auto"` | Cross-capsule inline bias |
| `linear_mode` | `LinearMode` | §1 closed enum | `"default"` | `"fine-grained-linear"` shadow `rustc` check |
| `numa_node` | `jint` | `0..63` | unset | **Allowed only when `hwloc_pin == "numa"`** |
| `pad_bytes` | `jint` | `0 \| 64 \| 128` | `0` | False-sharing padding (`max` with `Struct.padding`) |
| `prefetch_dist` | `jint` | `0..4096` (bytes) | `0` | Software prefetch lookahead distance |
| `residency_hint` | `ResidencyTag` | §1 closed enum | unset | Static Roofline pre-split entry hint |
| `stack_cap_bytes` | `jint` | `0..1048576` | `65536` | Max frame stack before arena spill |
| `tile_k` / `tile_m` / `tile_n` | `PosInt` | `1..4096` (each) | probed | Copy-and-Patch reduction/outer/inner tile bounds |
| `unroll` | `jint` | `1..16` | `1` | Hard Contract 10 cap (`> 16` rejected) |

## 9. Hardware `Variant` Target Enum (12 Targets) & `VariantEntry`
| `target` (Closed) | `isa_mask` Bit (`u64`) | Default `tile_lanes` / Align | `LayoutKind` | Backend / Verification Notes |
| :--- | :---: | :---: | :---: | :--- |
| `"scalar-ref"` | `bit 0` (`0x0001`) | `1` / natural | `"AoS"` | Portable fallback (distinct from `scalar_oracle`) |
| `"x86-avx2"` | `bit 1` (`0x0002`) | `8` / `32B` | `"AoSoA-8"` | x86-64 YMM baseline; `llvm-mca` profiled |
| `"x86-avx512"` | `bit 2` (`0x0004`) | `16` / `64B` | `"AoSoA-16"` | Zen 4 `znver4` ZMM + `k0..k7` |
| `"arm64-neon"` | `bit 3` (`0x0008`) | `4` / `16B` | `"AoSoA-4"` | `aarch64` NEON; QEMU functional-only |
| `"arm64-sve2"` | `bit 4` (`0x0010`) | `"scalable"` / `16B+` | `"AoSoA-V"` | Scalable predicated vectors (`SPEC-ARM64-SVE2`) |
| `"wasm128"` | `bit 5` (`0x0020`) | `4` / `16B` | `"AoSoA-4"` | Portable WebAssembly SIMD128 fallback |
| `"cuda-sm120"` | `bit 6` (`0x0040`) | `32` warp / `128B` | `"SoA-32"` | RTX 5090 Blackwell (`sm_120`); `1536 MB` cap |
| `"hip-gfx1200"` | `bit 7` (`0x0080`) | `32` wave / `128B` | `"SoA-32"` | AMD RDNA 4 (`gfx1200`) wave32 kernel |
| `"slang-spirv"` | `bit 8` (`0x0100`) | `32` / `128B` | `"SoA-32"` | Cross-vendor Vulkan SPIR-V (`spirv-val`) |
| `"slang-dxil"` | `bit 9` (`0x0200`) | `32` / `128B` | `"SoA-32"` | DirectX 12 HLSL/DXIL via Slang |
| `"slang-metal"` | `bit 10` (`0x0400`) | `32` / `128B` | `"SoA-32"` | Apple Metal AIR via Slang |
| `"iree-npu"` | `bit 11` (`0x0800`) | `64` / `128B` | `"SoA-64"` | IREE NPU / accelerator dispatch (`T17`, v0.5) |

**`VariantEntry` (`0xA3`):** `target: VariantTarget` (req, sorted by `(target, entry_symbol?)`), `body: Expr` (req), `max_ulp: jint` `0..16` (req; `<= fp_reassoc_max_ulp`, `0` under `:strict`), `tile_lanes: TileLanes` (req; `"scalable"` iff `layout=="AoSoA-V"`), `layout: LayoutKind` (req), `calibration: CalibrationState` (opt), `entry_symbol: CSymbol` (opt), `backend_flags: BackendFlag[]` (opt, sorted unique, §1).

## 10. Contract 11 `.aim` Manifest Schema & `AionAbiV1` Boundary Structs
| Record | Field | Type | Req | Constraint |
| :--- | :--- | :--- | :---: | :--- |
| `AionManifest` | `kind` / `lang_epoch` / `module_id` | `"AionManifest"` / `PosInt` / `Ident` | Yes | Header discriminator; `lang_epoch == 1`; unique root ID |
| `AionManifest` | `package_mode` / `entry_nodes` | `PackageMode` / `Ident[]` | Yes | `"isa-dylibs" \| "fat-static"`; sorted exported node IDs |
| `AionManifest` | `capsules` | `{contract_hash: HexBytes32, id: Ident, isa_mask: u64, lang_epoch: PosInt, path: SafeRelPath, prev_contract_hash?: HexBytes32}[]` | Yes | **Sorted by `(id, isa_mask)`**; `u64` matches `AionHostCaps`; `O_NOFOLLOW` no-symlink/hardlink load |
| `AionManifest` | `extern_libs` | `ExternLibEntry[]` | Yes | Sorted by `(lib_id, tier, semver)`; `<= 2ms` boot gate |
| `AionDep` | `dep_id`, `kind`, `manifest_hash`, `min_lang_epoch?`, `semver` | `Ident`, `"AionDep"`, `HexBytes32`, `PosInt`, `SemVer` | Yes | Sorted by `(dep_id, manifest_hash)` |

- **`ExternLibEntry`:** `lib_id: Ident`, `semver: SemVer` (normalized for `ExternVTable`: `^1.0.0`->`>=1.0.0 <2.0.0`, `~1.2.3`->`>=1.2.3 <1.3.0`, strip `+build`), `tier: jint` (`0..255`), `path_hint: SafeRelPath` (no `PATH`, `O_NOFOLLOW`, `RESOLVE_BENEATH`), `required_symbols: CSymbol[]` (sorted unique), `abi_fingerprint_blake3: HexBytes32`, `rtld_flags: RtldFlag[]` (sorted exact pair), `load_isolation: LoadIsolation`, `sha256?: HexBytes32`, `authenticode_required?: jbool` (`false`), `fallback_local_now?: jbool` (`false`, `0xA3` opt-in `dlmopen` exhaustion fallback, excluded from `0xFC`, `RFC-008`), `fallback_target?: VariantTarget`. **Exact pairing:** `"local_now"`==`["RTLD_LOCAL","RTLD_NOW"]`; `"dlmopen_ns"`==`["DLMOPEN_NEWLM","RTLD_LOCAL","RTLD_NOW"]`; `"win_restricted_search"`==`["WIN_SEARCH_DLL_LOAD_DIR","WIN_SEARCH_SYSTEM32"]`; `"win_restricted_search_user_dirs"`==`["WIN_SEARCH_DLL_LOAD_DIR","WIN_SEARCH_SYSTEM32","WIN_SEARCH_USER_DIRS"]`. Empty `[]`, unpaired, or mixed-OS flags rejected!
- **`AionAbiV1` (`abi_version = 0x00010000u`):** `AionHostCaps { u32 abi_version, lang_epoch, numa_nodes, flags; u64 isa_mask, cuda_mem_cap_mb; }` (`flags`: `bit0=HAS_HUGEPAGES`, `bit1=HAS_HWLOC`, `bit2=HAS_CUDA`, `bit3=HAS_VULKAN`, `bit4=HAS_RECORD_TAPE`, `5..31=0`). `AionCapsuleEntry { const char* name; u64 symbol_hash_blake3_lo64; void* fn_ptr; u32 flags, reserved; }`. `AionCapsuleDescriptor { u32 abi_version, lang_epoch; u8 contract_hash[32]; u64 required_isa_mask, entry_count; const AionCapsuleEntry* entries; }`. Handshake: `extern "C" AionStatus aion_capsule_handshake_v1(const AionHostCaps*, AionCapsuleDescriptor*);`. Trampoline returns `AionStatus` (`0=OK`, `1=ERR_BAD_ABI`, `2=ERR_INVALID_ARG`, `3=ERR_OOB`, `4=ERR_TRAPPED_EXC`, `5=ERR_OOM`, `6=ERR_MISSING_SYM`, `7=ERR_EPOCH_MISMATCH`) writing `outputs[0]` via trailing `T* out_ret` (omitted for `"unit"`). `AionDropFn = void (*)(void* ctx, void* ptr, u64 size, u64 align)`.

## 11. Hashing, Epoch Evolution, Reconciliation, Security Bounds & Live Verification
- **4-Way Split Hashes (Contract 1):** `BLAKE3-256(tag || cbor_canonical(map))` over `0xA1` (`contract_hash`, incl. `contract_ext`), `0xA2` (`oracle_hash`), `0xA3` (`body_hash`: `{"body": expr, "variants"?: VariantEntry[]}`, `ExternCppNode.{drop_fn, rtld}`), `0xA4` (`policy_hash`, incl. `policy_ext`). Absent keys omitted. **Receipts:** Tier-1 `BLAKE3-256(0xB1 || contract_hash || body_hash || u32_le(fp_reassoc_max_ulp) || verifier_version)` (closes `0xA4` ULP bypass); Tier-2 `BLAKE3-256(0xB2 || contract_hash || oracle_hash || body_hash || verifier_version)`. Anti-spec-tampering rejects `0xA1`/`0xA2` mutations by `Silicon Specialist`.
- **Epoch Evolution, Deprecation & SemVer:** `AutoUpgrade(k -> k+1)` applies **only** to known older epochs (`1 <= k < current`); chained step-wise, total, deterministic, pure, idempotent; invalidates receipts on `contract_hash`/`body_hash` drift; cross-epoch linking upgrades older capsules or matches `prev_contract_hash`, failing closed (`ERR_EPOCH_MISMATCH = 7`) otherwise. **Unknown/future epochs (`0` or `> current`)** emit Contract 9 JSON (`<= 250` tok): `{error_code:"UNSUPPORTED_LANG_EPOCH", node_id, violated_clause_idx, minimal_counterexample_inputs, suggested_ast_repair_op, found_epoch, supported_epoch_range}`. **Lifecycle:** `active` -> `deprecated(since_epoch, replacement)` (`>= 2` minor / `>= 1` epoch grace) -> `tombstoned(epoch)` (`TOMBSTONED_SYMBOL`); retired IDs/opcodes/tags/`isa_mask` bits **never reused**. **SemVer:** `patch`=doc/`adv`/bugfix; `minor`=additive opt fields/ops/`policy_ext`/deprecations (`lang_epoch` same); `major`=breaking schema/hash/ABI/tombstone (`lang_epoch` bumped + `AutoUpgrade`).
- **Cross-Doc Reconciliation (Authoritative for v0.1):** vs `RFC-001`: adds `Let.in`, `SetMut.{in,field,order}`, `SimdLaneOp.{imm,overflow,rounding}`, 10 leaf atoms, `MiniModelNode.{fp,variants}`, `0xA3` array vs map, full `0xA1` fields (`imports/exports/nodes/aim_ref/runtime_struct/exhaustive/runtime/mxcsr_guard/vzeroupper/contract_ext`), `extern_libs.{abi_fingerprint_blake3,load_isolation,fallback_target}`, `Handle<T>` align `8`; resolves `RFC-001 §3.1 vs §7` (future epochs fail closed) and `§9` (`mxcsr_guard`/`vzeroupper` in `0xA1`). vs `00_MASTER_CONTRACTS` Contract 6: mandates `0xB1`/`0xB2` domain tags.
- **Security Bounds (Contract 10):** Combined `Expr`+`Type`+`Pattern` nesting `<= 64`; node tokens `<= 2048` (target `150..400`; split oversized `FnNode`s into helpers); `unroll <= 16`; `id <= 128 B`; `intent <= 160 B` (UTF-8); pre-DOM JSONL line `<= 32 KiB`; aggregate `sizeof <= 64 MiB`; recursion depth `<= 32`; loader `O_NOFOLLOW`.
- **Live Verification (`llguidance 1.11.0` + `/tmp/verify_spec001.py`):** Draft 2020-12 JSON Schema fails `llguidance 1.11.0` on `uniqueItems` (`Unimplemented keys: ["uniqueItems"]`, `0.15 ms`) and overlapping recursive `oneOf`. Canonical sorted-key **`JSONL-Lark`** (`/tmp/bench_spec001_llg.py`) over ALL closed enums (104 `ScalarAlu`, 105 `SimdLaneOp`, 20 `Policy`, 12 `VariantTarget`, 12 `BackendFlag`, 7 `LayoutKind`, 9 `Effect`, bounded `*_ext`/`ext`) compiles at `128,256` vocab (`slices=None`) in **`~3.0–3.8 ms`**, masking at **`p50=11.9–13.3 us/tok`, `p95=27.6–36.8 us/tok`, `p99=48.4–95.7 us/tok`** (`<= 100 us/tok` Contract 2 pass). **RFC-010 (`T24`) hand-off:** that benchmark covers a `FnNode`-only subset (9/21 `expr` kinds, 10/14 `ty` kinds, non-recursive `ext_val`, `short_str` banning `\` escapes and not excluding C1/bidi, unsorted `pol_kv`/`ns_key`, unvalidated `fp_const` width); full-AST Lark compilation/latency across all 7 top-level nodes and 10 patterns MUST be verified in `RFC-010` (`T24`). `/tmp/verify_spec001.py` verifies markdown counts, strict JSONL/UTF-8/escape/dup-key/Ryū checks, `vbitcast.dst_type`/`blend.imm`/`SafeRelPath`/`SemVer`, mutual-recursion/64 MiB/overflow/pairing/`ext` invariants, `0xA1..0xA4`/`0xB1`/`0xB2` hashes, and 51 negative rejections.
