# RFC-001: Canonical ~18-Primitive AST, `.ain`/`.aic`/`.aim` Containers & 4-Way Split `BLAKE3` Hashing

> [!IMPORTANT]
> **Superseded Primary Wire Format (`RFC-011`):** `RFC-011` supersedes the verbose JSONL primary on-disk format described in this initial Phase-A draft with **`C1t_cc` pretty-canonical braced `.aion`** on disk, **`B2-obj`** for MCP `json_schema` payloads (+ post-parse `aion-ir` validation), **`Tuple-CBOR` (`.aib`)** binary caches, and **`ByteLit`** raw byte literals — expanding the schema to **11 top-level kinds**, **28 expr/atom tags**, and **68 `RESERVED_CONTRACT_KEYS`** (`top_keys=58` per `RFC-013`). Retain this RFC for foundational 4-way split hashing and container invariants.

**Status:** Phase-A Draft (`pipeline:rfc`, `semver:major`, `milestone:v0.1`) — requires human `/approve` from `kuncarous` after critic convergence.
**Target Crate:** `crates/aion-ir` (shared schema consumed by `aion-verify`, `aion-codegen-cpu`, `aion-codegen-accel`, `aion-runtime`, `aion-mcp`).
**Contracts:** Enforces Contracts 1, 2, 3, 5, 10, and 11 (`.aim` manifest). **Upstream:** `T07` (`docs/research/01_token_density_and_llguidance.md`).

---

## 1. Scope & Design Goals

1. **Zero-sugar canonical IR:** Every AION module serializes to a single deterministic, sorted-key UTF-8 JSONL representation across `.ain`, `.aic`, and `.aim`, with exact round-trip idempotency (`format(parse(x)) == x`).
2. **LLM-native efficiency:** Hold `.ain` nodes in the `150–400` BPE token band (`<= 2048` hard cap, Contract 10) and `llguidance` masking latency `<= 100 µs/token` at `128K` vocab (Contract 2).
3. **Cryptographic anti-spec-tampering:** Split every node's identity into 4 independent `BLAKE3-256` digests computed over RFC 8949 canonical CBOR (`-25%` bytes vs JSONL per `T07`).
4. **Hardware & ABI honesty:** Encode fixed-width types, `AoSoA` striping, IEEE-754 float determinism, closed `:effects`, and Contract 11 cross-DLL metadata directly in the canonical AST.

**Non-Goals:** Ownership/borrow mirror rules (`RFC-002`), proof/effect calculus (`RFC-003`), human C++23/Rust/S-Expr projections (`RFC-004`), MCP role protocols (`RFC-005`), full `libclang`/FFI assimilation (`RFC-006`), runtime residency routing (`RFC-007`), and `:lang-epoch` `AutoUpgrade`/`egglog` rewrites (`T17`, v0.5).

---

## 2. Container Formats & On-Disk Wire Layout

All text containers use **UTF-8 without BOM**, **LF (`0x0A`) line endings**, **no trailing whitespace**, **RFC 8259 strict JSON** (duplicate keys rejected; bare `NaN`/`Infinity` prohibited), and **recursively lexicographically sorted object keys** (code-point order).

| Ext | Name | Cardinality | Record Ordering | Target / Cap | Primary Role |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `.ain` | Atomic Node | Exactly `1` top-level JSON line | Single record | `150–400` tok (cap `2048`) | Unit of MCP mutation, hashing, and proof caching |
| `.aic` | Co-located Capsule | `>= 1` JSONL records | Sorted by ascending `id` | Unbounded (each line `<= 2048` tok) | Hot-path locality grouping (shared arena/cache line) |
| `.aim` | Composition Manifest | `1` manifest header + `>= 0` dep lines | Canonical sorted keys | Metadata-only | Unity-build graph, dylib packaging, `:extern-libs` |

- **`.aim` Manifest Fields (Contract 11):** `kind: "AionManifest"`, `lang_epoch` (`>= 1`), `module_id`, `package_mode` (`"isa-dylibs" | "fat-static"`), `capsules` (list of `{id, path, contract_hash, isa_mask}`), `entry_nodes`, and `extern_libs` (ordered tier-fallback array: `{lib_id, semver, tier, path_hint, required_symbols, sha256?, authenticode_required?, rtld_flags}`).
- **Internal Binary Cache & IPC:** `crates/aion-ir` stores parsed ASTs in a **SQLite WAL** cache keyed by `(contract_hash, oracle_hash, body_hash, policy_hash)` with **RFC 8949 canonical CBOR** blobs (`634.7 B` mean vs `845.8 B` JSONL in `T07`). Base64-CBOR is **forbidden** on LLM-facing wire paths (`+105.1%` token penalty, `0%` fast-forward).
- **Canonical Numeric Encoding:** Integers serialize as minimal base-10 tokens (no leading `+` or zeros). Finite floats serialize via shortest round-trip IEEE-754 decimal; non-finite constants use tagged objects `{"k":"FpConst","t":"f32","bits":"0x7fc00000"}` so JSON remains RFC 8259 strict and bit-exact (`-0.0`, quiet/signaling `NaN`).

---

## 3. Canonical ~18-Primitive AST Schema

Every AST object carries a closed discriminator key `"k"`. JSONL uses **exact unprefixed snake_case keys** matching the canonical spec tags (`:intent` → `"intent"`, `:lang-epoch` → `"lang_epoch"`).

### 3.1 Top-Level Node Envelope & Inline Metadata

Every top-level `.ain` node (7 declaration kinds below) MUST include:

| Key | Type | Required | Contract / Notes |
| :--- | :--- | :---: | :--- |
| `lang_epoch` | `u32` (`>= 1`) | Yes | Schema version; unknown/future epoch fails closed with `UNSUPPORTED_LANG_EPOCH` |
| `k` | `NodeKind` | Yes | One of the 7 top-level primitives below |
| `id` | `Ident` | Yes | `[a-zA-Z_][a-zA-Z0-9_.]*`, `<= 128` bytes, module-unique |
| `intent` | `string` | Yes | Concise semantic summary (`<= 160` UTF-8 bytes) |
| `provenance` | `{author, tool, epoch}` | Yes | Origin tag (`"human" | "architect" | "specialist" | "breaker" | "importer"`) |
| `effects` | `Effect[]` | Yes | Sorted, deduplicated subset of the closed 9-effect lattice (§4.3) |
| `latency_budget_us` | `u32` | No | Optional real-time SLA hint (`> 0`) |

### 3.2 Top-Level Declaration Primitives (7)

| Primitive (`k`) | Required Domain Keys | Optional Keys | Semantics |
| :--- | :--- | :--- | :--- |
| `ModuleMix` | `imports`, `exports`, `nodes` | `aim_ref` | Aggregates declarations & re-exports within a capsule namespace |
| `Struct` | `fields: [{name, type}]`, `align` | `runtime_layout`, `padding` | POD/value aggregate; explicit field order & power-of-2 alignment |
| `StorageSchema` | `endian`, `fields: [{name, wire_type, bit_offset, bit_width}]` | `runtime_struct`, `trunc_bounds` | Bytes-at-rest layout decoupled from `AoSoA` runtime (Contract 8) |
| `Enum` | `tag_type`, `variants: [{name, tag, payload?}]` | `exhaustive` | Closed tagged union with explicit integer discriminant width |
| `FnNode` | `fp`, `inputs`, `outputs`, `body` | `requires`, `ensures`, `scalar_oracle`, `variants`, `policy` | Pure/effectful kernel or function; `scalar_oracle` **mandatory** if `variants` present |
| `ExternCppNode` | `abi`, `lib_id`, `semver`, `symbol`, `inputs`, `outputs`, `trampoline` | `drop_fn`, `rtld`, `mxcsr_guard`, `vzeroupper`, `policy` | Contract 11 `AionAbiV1` cross-DLL boundary (`effects` MUST include `"ffi.external"`) |
| `MiniModelNode` | `model_hash`, `inputs`, `outputs`, `quant`, `runtime` | `requires`, `ensures`, `scalar_oracle`, `policy` | Embedded IREE micro-kernel declaration (`T17`, v0.5) |

### 3.3 Statement & Expression Primitives (11)

All expressions evaluate deterministically left-to-right; side effects require the enclosing node's `effects` set to dominate.

| Primitive (`k`) | Required Keys | Optional Keys | Semantics |
| :--- | :--- | :--- | :--- |
| `Let` | `name`, `type`, `val` | `mut` (`false` default) | Immutable (or scoped-mutable) lexical binding |
| `SetMut` | `target`, `val` | `index` | Writes a mutable local, struct field, or `SliceMut` slot |
| `If` | `cond`, `then` | `else` | Total conditional branch (`bool` condition only; no truthiness) |
| `Match` | `scrutinee`, `arms: [{pat, body}]` | — | Exhaustive match over `Enum`, `ResidencyTag`, or closed integers |
| `ForRange` | `var`, `start`, `end`, `body` | `step` (`1`), `unroll` (`<= 16`) | Counted loop; signed/unsigned overflow forbidden |
| `ForLanes` | `tile`, `lanes`, `body` | `tail` (`"scalar" | "mask"`) | ISA-width SIMD loop over `Batch<Struct, N>` tiles |
| `Call` | `callee`, `args` | `ret_type` | Direct call (`callee` is `FnNode`/`ExternCppNode`/`MiniModelNode` `id`) |
| `Field` | `base`, `name` | — | Static field projection on `Struct`, `StorageSchema`, or `Tile` |
| `SliceView` | `base`, `offset`, `len`, `mut` | `elem_type` | Bounds-checked view producing `Slice<T>` or `SliceMut<T>` |
| `ScalarAlu` | `op`, `type`, `args` | `overflow` (`"trap" | "wrap" | "sat"`) | Explicit-width unary/binary/ternary ALU (`add`, `fma`, `lt`, `band`, etc.) |
| `SimdLaneOp` | `op`, `lane_type`, `lanes`, `args` | `mask` | Portable lane op (`load`, `store`, `fma`, `shuffle`, `unpack_fp16`, `reduce_add`) |

Total canonical primitives: **7 + 11 = 18**. Literal constants (`u*`/`i*`/`f*`/`bool`/`FpConst`) and identifier refs (`{"k":"Ref","n":"x"}`) are leaf atoms, not compound primitives.

---

## 4. Type System, `AoSoA` Striping, Float Semantics & Effects

### 4.1 Explicit Scalars, Handles & Views (Contract 3)

- **Scalars:** `u8`, `u16`, `u32`, `u64`, `i8`, `i16`, `i32`, `i64`, `f16`, `bf16`, `f32`, `f64`, `bool`.
- **No implicit conversions:** Zero implicit integer widening, narrowing, or signed/unsigned mixing. Conversions use explicit `ScalarAlu` cast ops (`zext`, `sext`, `trunc`, `fp_cast`, `bitcast`).
- **No UB signed overflow:** Default `overflow` is `"trap"` (elided only under Tier-1 `:smt-proved` proof per Contract 6). `"wrap"` and `"sat"` are explicit, deterministic across C++23 and Rust.
- **Generational Handles:** `Handle<T>` lowers to `#[repr(C)] struct { u32 index; u32 generation; }` (`8 B`, aligned `8`) for `:slab-generational` arenas (`RFC-002`).
- **Views & Arrays:** `Slice<T>`, `SliceMut<T>`, `Array<T, N>`, and `Batch<Struct, N>` (`N` power of 2 or runtime tile count with explicit tail policy).
- **Cross-DLL Wire Restriction:** `ExternCppNode` inputs/outputs allow only `#[repr(C)]` scalars, `Handle<T>`, fixed `Struct`s (`align` explicit), and `(ptr, cap, out_len)` buffer triples (zero C++ STL, Rust `repr(Rust)`, RTTI, or exceptions; Contract 11).

### 4.2 `Batch<Struct, N>` Deterministic `AoSoA` Striping

For a `Struct` with scalar fields $f_0 \dots f_{m-1}$, `Batch<Struct, N>` lowers deterministically into contiguous tiles of `L` lanes per field array (`struct Tile { T_0 f0[L]; ... T_{m-1} f_{m-1}[L]; }`):

| Target ISA / Backend | Lane Width `L` | Tile Alignment | Layout Mode | Contract 3 / 8 Notes |
| :--- | :---: | :---: | :--- | :--- |
| x86-64 `AVX-512` (`znver4`) | `16` | `64 B` | `AoSoA-16` | Matches 512-bit ZMM cache-line width |
| x86-64 `AVX2` | `8` | `32 B` | `AoSoA-8` | Matches 256-bit YMM register width |
| ARM64 `NEON` / `WASM128` | `4` | `16 B` | `AoSoA-4` | Matches 128-bit vector width |
| GPU (`SPIR-V` / CUDA `sm_120`) | `32` (warp) | `128 B` | Coalesced `SoA` | Avoids bank conflicts; `AION_CUDA_TEST_MEM_CAP_MB=1536` |
| Scalar fallback / FFI-bound | `1` | Natural | `AoS` | Lookahead planner avoids unneeded swizzle (Contract 11) |

### 4.3 Floating-Point Determinism & Closed `:effects` Lattice

- **`:fp` modes (Contract 3):**
  - `"strict"` (**default**): IEEE-754-2019 parity across C++23 and Rust on `NaN`, `-0.0`, subnormals, rounding (`roundTiesToEven`), and evaluation order.
  - `"reassociative"`: Permits FMA contraction and tree reductions **only** inside Tier-1 `:smt-proved` nodes with proved finiteness and non-NaN inputs (Contract 6). Unproved `"reassociative"` is a hard `aion-ir` validation error.
- **Closed `:effects` Lattice (Contract 5):**
  `pure` ⊂ `{mem.arg_mut, state.ephemeral, arena.alloc, device.dispatch, io.fs, io.net, clock.read, ffi.external}`.
  The set MUST be sorted lexicographically and deduplicated; `["pure"]` cannot coexist with any other effect. Callers MUST satisfy `effects(callee) ⊆ effects(caller)`. Detailed capability structs and `--record-tape` replay live in `RFC-003`.
- **Refinements (`requires`, `ensures`):** Pure (`effects == ["pure"]`) AST expressions referencing only `inputs` (and `result` inside `ensures`). Lowered to `__ESBMC_requires`/`__ESBMC_ensures` (Tier 1) and oracle assertions (Tier 2).

---

## 5. 4-Way Split `BLAKE3-256` Hashing & Anti-Spec-Tampering Law

Every top-level node's cryptographic identity consists of **four independent 32-byte `BLAKE3-256` digests** (rendered as 64 lowercase hex chars in manifests/caches). `BLAKE3-256` is mandatory everywhere; `CRC32` is strictly limited to static compiler opcode tables (Contract 1).

### 5.1 Canonical CBOR Normalization (RFC 8949 §4.2)

Before hashing, each partition map is encoded as **RFC 8949 Deterministic CBOR**:
1. Definite-length headers only (no indefinite arrays/maps/strings).
2. Shortest possible encoding for integers and length prefixes.
3. Map keys sorted by **encoded byte length first, then lexicographical byte order** (`cbor2.dumps(..., canonical=True)` / Rust deterministic serializer).
4. Floats canonicalized to shortest IEEE-754 representation (`FpConst` tagged objects keep raw bit pattern intact).
5. Prefix every digest input with a **1-byte domain separator** (`0xA1..0xA4`) to prevent cross-channel hash collisions:

`digest = BLAKE3-256( tag_byte || cbor_canonical(partition_map) )`

### 5.2 Partition Map Table

| Hash Field | Tag | Included AST Fields (all absent keys omitted, not `null`) | Excluded Fields |
| :--- | :---: | :--- | :--- |
| `contract_hash` | `0xA1` | `lang_epoch`, `k`, `id`, `inputs`, `outputs`, `requires`, `ensures`, `effects`, `fp`, `abi`, `lib_id`, `semver`, `symbol`, `trampoline`, `mxcsr_guard`, `vzeroupper`, `fields`, `align`, `endian`, `tag_type`, `variants` (for `Enum`), `runtime_layout`, `trunc_bounds`, `model_hash`, `quant` | `body`, `variants` (for `FnNode`), `scalar_oracle`, `policy`, `intent`, `provenance`, cached hashes |
| `oracle_hash` | `0xA2` | `{"scalar_oracle": node.scalar_oracle}` (or `{}` when absent; mandatory whenever `FnNode.variants` is non-empty) | Everything else |
| `body_hash` | `0xA3` | `{"body": node.body}` or `{"variants": sorted_map}` (plus `drop_fn`, `rtld` on `ExternCppNode` if behavior-affecting) | `contract` & `oracle` fields, `policy` |
| `policy_hash` | `0xA4` | `{"latency_budget_us"?, "padding"?, "policy"?}` (arena/ring/slab mode, `2MB` HugePages, `hwloc` pinning, prefetch, unroll `<=16`, residency/dispatch overrides) | `contract`, `oracle`, `body` |

> **Advisory Metadata:** `intent` and `provenance` are tracked in the `.ain` audit log and JSONL diff stream, NOT inside `contract_hash` or `oracle_hash`, so clarifying doc text never invalidates `ESBMC` proof receipts. Proof receipts bind strictly to `BLAKE3-256(0xB1 || contract_hash || body_hash || u32_le(fp_reassoc_max_ulp) || verifier_version)` (Contract 6).

### 5.3 Anti-Spec-Tampering Law (Contract 1)

For any proposed patch `node → node'` in role `Silicon Specialist`:
- `contract_hash(node') == contract_hash(node)` **AND** `oracle_hash(node') == oracle_hash(node)`.
- Any mismatch causes `aion-mcp` and `preflight_patch.py` to **reject the patch immediately** with a `<= 250`-token JSON diagnostic (`error_code: "CONTRACT_HASH_MISMATCH" | "ORACLE_HASH_MISMATCH"`, Contract 9).
- In `T07` Python benchmarks (`cbor2` + `blake3`), computing all 4 split hashes takes `24.67 µs` `p50` / `47.12 µs` `p95` (`BLAKE3` itself: `~1.56 µs`); native Rust `crates/aion-ir` targets `< 5 µs/node`.

---

## 6. Formatting Idempotency & `llguidance` Grammar

### 6.1 Round-Trip & Canonicalization Laws

- `format(parse(x)) == x` holds for every valid `.ain`, `.aic`, and `.aim` record (`T07`: `6/6` JSONL and `6/6` CBOR idempotent).
- `parse()` rejects unknown keys, unsorted keys (in strict mode; `--canon` re-orders on import), duplicate keys, non-LF endings, trailing garbage, and non-normalized `effects` arrays.

### 6.2 Role-Scoped `JSONL-Lark` Grammar Profile (Grounded in `T07`)

Production `aion-mcp` compiles canonical `JSONL-Lark` grammars with **fixed top-level key order** and **closed enums** for `NodeKind`, `Effect`, `FpMode`, `ScalarType`, `OverflowMode`, `ResidencyTag`, and `AbiVersion`:

```lark
start: fn_node | struct_node | storage_node | enum_node | extern_node | model_node | module_node
fn_node: "{\"body\":" expr ",\"effects\":" effects opt_ensures ",\"fp\":" fp_mode ",\"id\":" ident
         ",\"inputs\":" params ",\"intent\":" short_str ",\"k\":\"FnNode\",\"lang_epoch\":" pos_int
         opt_latency ",\"outputs\":" params opt_policy ",\"provenance\":" prov opt_requires
         opt_oracle opt_variants "}"
fp_mode: "\"strict\"" | "\"reassociative\""
effect: "\"arena.alloc\"" | "\"clock.read\"" | "\"device.dispatch\"" | "\"ffi.external\""
      | "\"io.fs\"" | "\"io.net\"" | "\"mem.arg_mut\"" | "\"pure\"" | "\"state.ephemeral\""
```

*Normative `llguidance` requirements from `T07` (`vocab_size = 128,256`, `16,032 B` bitmask):*
1. **MUST enable default `slices` optimization** (`slices=None`; never `slices=[]`): delivers **`18.1x` `p95` speedup** on `JSONL-Lark` (`433.31 → 23.89 µs/token`, **`p99 = 35.70 µs/token`**, comfortably passing Contract 2's `<= 100 µs/token`).
2. **MUST compile and cache grammars once per MCP role** at startup (`~0.99–1.29 ms` amortized to `0 µs`).
3. **Key-order fast-forward:** Fixed sorted key literals yield **`7.8%–8.0%`** deterministic fast-forward token skipping (`compute_ff_tokens`).
4. **Closed-domain enums:** Avoid unbounded `str` regexes wherever a closed domain exists to prevent open-quote lexer scans.
5. **S-Expr projection:** Deferred to `RFC-004` strictly as an optional human-debug/diff view (`-14.9%` bytes, but `p99 = 101.12 µs` with default JSON slices).

---

## 7. Security Bounds & `:lang-epoch` Compatibility (Contract 10)

| Bound | Limit | Enforcement Point |
| :--- | :---: | :--- |
| AST nesting depth | `<= 64` | `aion-ir` streaming parser & `llguidance` recursion guard |
| Single-node token budget | `<= 2048` (target `150–400`) | `aion-ir` validator & `aion-mcp` preflight |
| Loop `unroll` factor | `<= 16` | `ForRange` schema check |
| `id` length / `intent` length | `<= 128 B` / `<= 160 B` | Parser & grammar bounds |
| JSONL single-line byte cap | `<= 32 KiB` | Streaming reader before DOM allocation |
| Recursion / expansion depth | `<= 32` | Call-graph & constant-eval validator |

- **`:lang-epoch` Policy:** Epoch `1` is frozen for `v0.1`–`v0.4`. Adding optional keys in minor releases keeps `lang_epoch = 1`; breaking schema/hash changes bump `lang_epoch` and require `AutoUpgrade` migrators (`T17`, v0.5). Unknown epochs fail closed with `UNSUPPORTED_LANG_EPOCH`.

---

## 8. Verification Plan & v0.1 Exit Gates

1. **Canonical Round-Trip Fuzz (`proptest`):** `10,000` generated ASTs verify `format(parse(x)) == x`, CBOR determinism (`cbor_canonical(decode(b)) == b`), and identical execution results across `clang++ 23` and `rustc`.
2. **RFC 8949 & `BLAKE3` Vectors:** Frozen golden test vectors in `crates/aion-ir/tests/` validate exact key-sorting (length-first CBOR order vs code-point JSONL order), domain separators `0xA1..0xA4`, and `FpConst` bit preservation (`-0.0`, `NaN`).
3. **Anti-Spec-Tampering Gate:** Automated mutation suite asserts every `:body`, `:variants`, or `:policy` edit keeps `contract_hash`/`oracle_hash` unchanged, while any `:requires`, `:ensures`, `:effects`, or `:scalar-oracle` edit **must** flip the corresponding digest.
4. **Live Tokenizer Gate:** Re-run `T07`'s `llguidance` harness against production tokenizers (`o200k_base` / `Llama-3` / `Qwen`) and Rust `llguidance` bindings in `crates/aion-mcp`, verifying `< 400`-token mean `.ain` and `<= 100 µs/token` `p99`.
5. **Security Bounds Tests:** Negative fixtures exceeding nesting `64`, `2048` tokens, `unroll > 16`, duplicate keys, bare `NaN`, and unknown `lang_epoch` all return structured `<= 250`-token JSON errors (Contract 9).

---

## 9. Open Questions & Deferred Subsystems

- **Deferred to `T17` (v0.5):** Exact `MiniModelNode` weight-binding metadata schema and `:lang-epoch` `AutoUpgrade` / `egglog` rewrite rules.
- **Deferred to `RFC-004`:** S-Expr debug/diff projection grammar and `#line` source-map encoding.
- **Deferred to `RFC-006` / `RFC-008`:** Detailed `.aim` `:extern-libs` Authenticode verification policy across Windows/POSIX and `dlmopen` namespace fallback rules.
- **Resolved (`contract_hash` `0xA1`):** `ExternCppNode` flags `mxcsr_guard` and `vzeroupper` belong in `contract_hash` (`0xA1`), matching `SPEC-001`, `SPEC-002`, `RFC-003`, `RFC-006`, `RFC-008`, and `RFC-010`, because FPU/denormal and AVX transition guarantees are caller-visible contract obligations.
