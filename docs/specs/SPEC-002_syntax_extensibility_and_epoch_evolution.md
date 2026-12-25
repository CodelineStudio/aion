# SPEC-002: Syntax Extensibility, Namespaced Extension Envelopes, `:lang-epoch` Evolution & `AutoUpgrade` Protocol

**Status:** Phase-A Normative Spec (`pipeline:rfc`, `semver:major`, `milestone:v0.1`, Round 3) | **Crate:** `crates/aion-ir`, `crates/aion-mcp`, `crates/aion-runtime` | **Epoch:** `lang_epoch = 1` (`AutoUpgrade` demonstrated `1->2` normative, `1->2->3` multi-hop chain)
**Contracts:** Enforces Contracts 1, 2, 3, 5, 6, 7, 9, 10, 11 | **Upstream:** `RFC-001`, `SPEC-001`, `T07` | **Human Surface:** `RFC-004`, `RFC-010` | **Verifier:** `/tmp/verify_spec002.py`

> **RFC-011 Baseline Note (`lang_epoch = 1`):** This spec captures the pre-`RFC-011` baseline (`7` decls, `3` `body_ext`-legal kinds, `50` reserved keys). Under `RFC-011`, the normative surface uses `C1t_cc` braced `.aion` + `B2-obj` (MCP `json_schema`) + `Tuple-CBOR` (`.aib`) + `ByteLit`, **11 top-level kinds** (`+ConstDecl`, `NewtypeDecl`, `ConstSlotDecl`, `MigrateDecl`), **28 expr/atom tags**, **68 `RESERVED_CONTRACT_KEYS`**, and **4 `body_ext`-legal kinds** (`FnNode`, `ExternCppNode`, `MiniModelNode`, `MigrateDecl`).

## 1. SemVer Compatibility Matrix for Syntax, AST & Grammar Changes
Every change to canonical JSONL schema, RFC 8949 CBOR partition maps, `llguidance` grammars, or `AionAbiV1` carries an explicit `semver:patch | minor | major` tag. Unclassified changes fail CI preflight.

| Change Class | SemVer | `lang_epoch` | `AutoUpgrade` | Hash Partition Impact | Proof Receipt (`0xB1`/`0xB2`) | Approval Gate |
| :--- | :---: | :---: | :---: | :--- | :--- | :--- |
| Spec prose, examples, non-normative comments | `patch` | Unchanged | None | None | Retained | Critic pass |
| Advisory `ext` key add/edit/remove (`adv`) | `patch` | Unchanged | None | None (`0xA1..0xA4` invariant) | Retained | Allowed role (§2.1) |
| Instance `policy_ext` edit under existing slot | `patch` | Unchanged | None | `0xA4` only | Retained (`0xB1` ignores `0xA4`) | `human`/`architect`/`specialist`/`importer` |
| `intent`/`provenance` edit; `SurfaceProfile` sugar | `patch` | Unchanged | None | None (`0xA1..0xA4` invariant) | Retained | Auto (`ingest_human_diff`) |
| Parser/formatter bugfix matching existing spec | `patch` | Unchanged | None | None on valid inputs | Retained | Critic pass |
| New optional `Policy` key (preserve default absent) | `minor` | Unchanged | None | `0xA4` only when set | Invalidated iff `fp_reassoc_max_ulp` changes | Critic pass |
| Register well-known `policy_ext` key (ignore-safe) | `minor` | Unchanged | None | `0xA4` only when set | Retained (`fp_reassoc_max_ulp` bound) | Critic pass |
| New `body_ext` key **with** safe fallback (§2.1) | `minor` | Unchanged | None | `0xA3` only when set | Invalidated (`0xB1` & `0xB2` bind `0xA3`) | Critic pass |
| New additive `ScalarAlu`/`SimdLaneOp` opcode* | `minor` | Unchanged | None | `0xA3` only on users | Invalidated on users | Critic + `oracle` lowering |
| New `VariantTarget` (`12 <= isa_mask bit <= 63`) / `BackendFlag` | `minor` | Unchanged | None | `0xA3` only on users | **`0xB1` invalidated** (`0xA3`) + `0xB2` `>=100k` fuzz | Critic + backend gate |
| Deprecation notice (`active -> deprecated`) | `minor` | Unchanged | Optional warn | None | Retained | Critic pass |
| New `contract_ext` key (fails closed on old parsers) | `major` | Bump `N->N+1` | Required or gate | `0xA1` on opting-in nodes | Invalidated on opting-in nodes | Human `/approve` (`kuncarous`) |
| New `body_ext` key **without** safe fallback | `major` | Bump `N->N+1` | Required | `0xA3` on users | Invalidated (`0xB1`/`0xB2`) | Human `/approve` (`kuncarous`) |
| New `Type`, `Effect`, top/expr primitive, **Leaf Atom**, or **`Match` Pattern (`pk`)** | `major` | Bump `N->N+1` | Required if breaking | `0xA1`/`0xA3` per node | Invalidated on affected nodes | Human `/approve` (`kuncarous`) |
| New `ResidencyTag`, `LayoutKind`, `QuantKind`, `MiniModelRuntime`, `ArenaMode`, `AionStatus`, or **extension slot** | `major` | Bump `N->N+1` | Required | Affected partition | Invalidated | Human `/approve` (`kuncarous`) |
| Mandatory field add/rename, tightened default, or **default overflow/rounding/tail change** | `major` | Bump `N->N+1` | Required (`R_k` total) | Affected partition | Invalidated on hash drift | Human `/approve` (`kuncarous`) |
| Promote `aion.*` staging ext to core (`R_promote`) | `major` | Bump `N->N+1` | Required (`R_promote`) | `0xA1`/`0xA3`/`0xA4` | Invalidated | Human `/approve` (`kuncarous`) |
| Opcode/field/type removal or tombstone enforcement | `major` | Bump `N->N+1` | Required (or reject) | Affected partition | Invalidated | Human `/approve` (`kuncarous`) |
| Moving any field across `0xA1..0xA4`/`adv` | `major` | Bump `N->N+1` | Required + `0xB3` | Partition hash changes | Invalidated | Human `/approve` (`kuncarous`) |
| `AionAbiV1` break (handshake, `FnNode`/`Struct` capsule ABI, `ExternCppNode.abi`, `AionStatus`) | `major` | Bump `N->N+1` | Required (`AbiV2` gate) | `0xA1` (`abi` field) | Invalidated | Human `/approve` (`kuncarous`) |
| Breaking `llguidance` grammar wire syntax change | `major` | Bump `N->N+1` | Required + hot-reload | Follows AST change | Follows AST change | Human `/approve` (`kuncarous`) |

*\*Additive minor opcodes are backward-compatible for old nodes but fail closed on older closed-enum parsers/grammars until grammar hot-reload (§7).*
**Freeze Rule:** `lang_epoch = 1` remains frozen for `v0.1`–`v0.4` (`SPEC-001` §11). All `semver:major` RFCs hard-stop for human `/approve` from `kuncarous`. Any optional key altering semantics when omitted is strictly `semver:major`. (Note: `SPEC-002` adding `body_ext` is reconciled directly into the `v0.1` baseline in §9.)

## 2. Namespaced Extension Envelopes, Wire Laws & Security Bounds
### 2.1 Four-Slot Extension Envelope (**Top-Level `.ain` Nodes Only**)
**ONLY top-level `.ain` nodes** carry extension slots. Nested `Expr`, `Type`, `Pattern`, `Policy`, `VariantEntry`, and `.aim` objects enforce `additionalProperties: false` with zero extension slots (preventing `adv` `ext` from leaking into `0xA1`/`0xA3`/`0xA4` hashes; `policy_ext` is a top-level sibling of `policy`).

| Slot | Hash | Node-Kind Legality | Write ACL (`ProvenanceAuthor`) | Unknown-Key Behavior | Receipt Impact | Purpose |
| :--- | :---: | :--- | :--- | :--- | :--- | :--- |
| `ext` | `adv` | All 7 top-level kinds | `human`, `architect`, `specialist`, `importer` (`breaker`: RO) | **Preserve-and-ignore** | **None** | Tickets, owners, docs, IDE bookmarks |
| `policy_ext` | `0xA4` | All 7 top-level kinds | `human`, `architect`, `specialist`, `importer` (`breaker`: RO) | **Preserve-and-ignore** | **None** (never alters ULP cap) | Scheduler hints, autotuner telemetry |
| `body_ext` | `0xA3` | `FnNode`, `ExternCppNode`, `MiniModelNode` only* | `human`, `architect`, `specialist`, `importer` (`breaker`: RO) | Fail closed (`UNKNOWN_BODY_EXT`) unless fallback | Invalidates `0xB1`/`0xB2` | Target lowering hints, soname/PTX metadata |
| `contract_ext` | `0xA1` | All 7 top-level kinds | **`human` (`/approve`), `architect` only** | **Fail closed** (`UNKNOWN_CONTRACT_EXT`) | Invalidates `0xB1`/`0xB2` | Soundness/ABI staging extensions |

*\*`body_ext` is forbidden (`EXT_SLOT_FORBIDDEN_FOR_KIND`) on body-less kinds (`ModuleMix`, `Struct`, `StorageSchema`, `Enum`), whose `0xA3` hashes `{}`. Unknown `body_ext` keys `<ns>.<rest>` are accepted **only** if registered in the fallback table OR if the value object explicitly carries `"<ns>.fallback":"ignore_hint"` **where `<ns>` MUST equal the outer key's first dot-separated namespace prefix** (e.g., `"vendor.opt":{"vendor.fallback":"ignore_hint"}`; mismatched prefixes like `"acme.fallback"` on `"vendor.opt"` fail closed with `UNKNOWN_BODY_EXT`). `breaker` is **strictly read-only** on all target `.ain` nodes (writes test harnesses only). `policy_ext` and `ext` MUST NEVER alter `fp_reassoc_max_ulp`, `max_ulp`, rounding, or finiteness.*

### 2.2 Canonical Wire, Numeric, Escape, `NsKey` & `ExtVal` Laws
- **Global Canonical Wire Law (`.ain`/`.aic`/`.aim` + §4.2 step 4g):** Strict **UTF-8 without BOM** (reject `0xEF 0xBB 0xBF`, invalid/overlong/CESU-8 surrogate bytes `0xED 0xA0..0xBF`); compact separators `(",",":")`, `ensure_ascii=False`, zero inter-token spaces, zero tabs (`0x09`), zero CRLF, single trailing LF (`0x0A`) at EOF. **Duplicate keys rejected globally (`DUPLICATE_KEY`).** JSONL keys sort in **UTF-8 code-point order**; RFC 8949 canonical CBOR sorts **encoded byte length first, then byte order**.
- **Global Escape & Char Law (RFC 8259 minimal):** Printable UTF-8 emitted raw; forbid `\/`, redundant `\u0041`, uppercase hex `\u000A`, raw `0x00`/`\u0000`, C0/C1 controls (`0x00..0x1F`, `0x7F..0x9F`, incl. `\b\f\n\r\t` inside `ShortStr`/`ext` strings), lone UTF-16 surrogates (`\uD800..\uDFFF`), and bidi overrides (`U+202A..U+202E`, `U+2066..U+2069`).
- **Numeric Law (`jint` / `jfloat`):** `ExtVal := jint | jfloat | jbool | ShortStr | ExtVal[] | map<NsKey, ExtVal>` (no dangling `jnum`, no `null`). `jint`: minimal base-10, no leading `+`/zeros, no `-0`, arbitrary precision (`> 2^53` exact). `jfloat`: Ryū shortest round-trip IEEE-754 decimal with `.` or lowercase `e`; **forbid** `-0.0`, `NaN`, `±Infinity`, overflow (`1e999`), leading `+`/zeros. Expressions use `{"k":"FpConst","t":"f32","bits":"0x..."}` for `-0.0`/`NaN`/`±Inf`/subnormals.
- **Regex & `NsKey` Ownership:** All regex validators MUST anchor with `\A...\Z` (or `fullmatch`), never Python `$` (which matches before trailing `\n`). `NsKey := \A[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*\Z` (`3..64` UTF-8 B). **`aion.*` is reserved** for core RFC staging keys; non-RFC writes to `aion.*` in `ext`/`policy_ext`/`body_ext` fail closed (`EXT_RESERVED_NAMESPACE`). Undeclared prefixes (e.g., `human.*`) are disallowed in normative schemas.
- **Well-Known `aion.*` Staging Keys:** `aion.deterministic_nan` (`jbool`, legal **only** on `FnNode` and `MiniModelNode` — matching Epoch-2 `nan_mode` in §4.4; rejected early on all other kinds with `EXT_SLOT_FORBIDDEN_FOR_KIND`; Epoch 2 promotion `R4`, §4.4); `aion.abi_min_align` (`jint` power of 2 in `{1..4096}`, legal on `Struct`/`FnNode`/`ExternCppNode`/`ConstDecl`/`MigrateDecl`, explicitly **forbidden** on `NewtypeDecl` per `RFC-012` & `RFC-014`; effective align = `max(Struct.align, Policy.align_bytes, aion.abi_min_align)`, remains optional `contract_ext` in Epoch 2).
- **`ExtVal` & `ShortStr` Bounds:** `ShortStr`: `0..160` **UTF-8 bytes** (not code points). Map: `<= 8` keys per slot and per nested map. Array: `<= 16` elements per `ExtVal[]`. Depth: slot value root map/array = **depth `1`**, max **`<= 4`**. Slot bytes: **`<= 1024 B`** canonical JSON of **slot value only** (excl. `"slot":`). Aggregate across all 4 slots: **`<= 2048 B`** (~`981` tok at `T07`'s `2.087 B/tok`, tightened from Round 1's `6144 B` so extensions cannot exceed Contract 10's `<= 2048`-token node ceiling; node-level `<= 2048` tok is also checked independently!).

### 2.3 Anti-Spec-Tampering & `RESERVED_CONTRACT_KEYS` (Contract 1)
1. **Hash Isolation:** `ext` leaves `0xA1..0xA4` and `0xB1`/`0xB2` bit-identical; `policy_ext` alters only `0xA4` (`0xB1`/`0xB2` retained); `body_ext` alters only `0xA3` (invalidating `0xB1`/`0xB2`); `contract_ext` alters only `0xA1` (invalidating `0xB1`/`0xB2`, blocked for `specialist`/`importer` with `CONTRACT_HASH_MISMATCH`).
2. **All-Segment Shadow Ban (50 Keys):** Inside `ext`, `policy_ext`, and `body_ext` at any depth, **no key nor ANY dot-separated segment** (blocks `acme.effects.override`, `acme.fp.mode`) may match `RESERVED_CONTRACT_KEYS` (`SPEC-001` §2.2/§11 + `RFC-001` §5.2): `{abi, aim_ref, align, body_ext, body_hash, contract_ext, contract_hash, drop_fn, effects, endian, ensures, exhaustive, exports, ext, fields, fp, fp_reassoc_max_ulp, id, imports, inputs, k, lang_epoch, latency_budget_us, lib_id, max_ulp, model_hash, mxcsr_guard, nan_mode, nodes, oracle_hash, outputs, padding, policy, policy_ext, policy_hash, quant, requires, rtld, runtime, runtime_layout, runtime_struct, scalar_oracle, semver, symbol, tag_type, trampoline, trunc_bounds, unroll, variants, vzeroupper}`. Violation: `EXT_CONTRACT_TAMPER`.

### 2.4 Extension Promotion Path & Mandatory Contract 10 / Soundness Bounds
- **Promotion (`Staging -> Core`):** Requires (1) RFC specifying typing, hash partition, and `llguidance` rule; (2) deterministic `AutoUpgrade` rule (`R_promote`) moving the key from `*_ext` to core and deleting empty map; (3) byte-exact preservation of unrelated vendor keys; and (4) `deprecated` grace period spanning **`>= 2` minor releases AND `>= 1` full `:lang-epoch`** (§3.2).
- **Restated Contract 10 / Soundness Bounds:** `id <= 128 B`; `intent <= 160 B` (`ShortStr`); `unroll <= 16`; combined `Expr+Type+Pattern` depth `<= 64`; node tokens `<= 2048` (target `150..400`); pre-DOM JSONL line `<= 32 KiB`; `sizeof <= 64 MiB`; recursion depth `<= 32`; `.aim` `capsules[].path` obeys `SafeRelPath` + `O_NOFOLLOW` / `RESOLVE_BENEATH` (no symlinks/hardlinks). **FP Soundness (Contract 3/6):** `:fp :reassociative` is permitted **ONLY** on Tier-1 `:smt-proved` nodes with proved finiteness and non-NaN inputs; Tier-2 forces `"strict"` (`fp_reassoc_max_ulp = max_ulp = 0`).

## 3. Safe Evolution Axes & Deprecation / Tombstone Lifecycle
### 3.1 Five-Axis Extension Protocol (`Epoch N -> N+1`)

| Evolution Axis | SemVer / Epoch | Mandatory Invariants | Lowering & Verification Obligation | Static Table / ID Policy |
| :--- | :--- | :--- | :--- | :--- |
| **New Primitive** (top/expr `k`, Leaf Atom, `Pattern`) | `major` / bump `N+1` | `additionalProperties: false`; combined depth `<= 64`; exact hash tag | Dual C++23 & Rust `#line` emitters + `llguidance` rule + `AutoUpgrade` if breaking/replacing | Never reuse retired `k`/`pk` |
| **New Opcode** (`ScalarAlu`/`SimdLaneOp`) | `minor` (add) / `major` (break) | Width, `overflow`, `rounding`, lane check, zero implicit casts | `:fp :strict` `scalar_oracle` + `clang++ 23`/`rustc` parity + `>=100k` SIMD fuzz | Append-only; `CRC32` slot never reused |
| **New `Type`** (e.g. `f8_e4m3`, `Tuple`) | `major` / bump `N+1` | `sizeof`, `alignof`, `bitwidth`, `UnitType`/`AbiType` legality, `<= 64 MiB` | Exhaustive `Match` + canonical CBOR + `ESBMC`/shadow `rustc` mirror | Existing tags/`Handle<T>` `8B` frozen |
| **New `Variant` Backend** | `minor` / same | Free `u64` `isa_mask` bit **`12 <= bit <= 63`** (`0..11` frozen), `LayoutKind`, sorted flags | Mandatory `scalar_oracle`; `>=100k` fuzz; host caps (`1536 MB` CUDA) | `isa_mask` bits write-once forever |
| **New `Effect`** (closed lattice) | `major` / bump `N+1` | Monotonic lattice; `"pure"` exclusive; `effects(callee) subset_eq effects(caller)` | Capability struct + `--record-tape` replay + `RFC-003` proof | Existing 9 effects immutable |

### 3.2 Deprecation & Tombstone Lifecycle (Single Source of Truth)
A single canonical registry (`crates/aion-ir/src/tombstones.rs`, mirrored to JSON) drives parser, `llguidance`, and `AutoUpgrade` tables identically:
1. **`active`:** Accepted by parser, grammar, emitters, and target schema.
2. **`deprecated(since_epoch, min_removal_epoch, replacement, rule_id)`:** **Still accepted by parser and `llguidance` grammar** during grace (**BOTH `>= 2` minor releases AND `>= 1` full `:lang-epoch`**), emits advisory `DEPRECATED_SYMBOL` (`<= 250 B`), and auto-rewrites to `replacement` via `AutoUpgrade`.
3. **`tombstoned(epoch)`:** Rejected unconditionally by parser, `llguidance`, and `AutoUpgrade` with `TOMBSTONED_SYMBOL`. Retired names, `CRC32` slots, `isa_mask` bits, CBOR tags, and `AionStatus` integers are **never reused**.

## 4. `:lang-epoch` `AutoUpgrade` Protocol & Multi-Hop `0xB3` Chaining
### 4.1 Pure Deterministic Lift Contract
Applies **strictly** to known older epochs (`1 <= k < current_epoch`). Unknown epochs (`0`, non-int, or `> current_epoch`) fail closed (`UNSUPPORTED_LANG_EPOCH`). Each hop is **total** (barring tombstones), **pure** (zero I/O/clock/RNG/env), **deterministic** (bit-exact JSONL/rules/`0xB3`), **extension-preserving**, and **semantics-preserving** (`clang++ 23`, `rustc`, `:scalar-oracle`).

### 4.2 Chained Single-Hop Algorithm (`upgrade_to_epoch`)
```text
upgrade_to_epoch(node, target_epoch, ref_tok):
  1. Envelope Gate: verify is_int(node.lang_epoch) && !is_bool && 1 <= node.lang_epoch <= target_epoch <= CURRENT_EPOCH;
     else UNSUPPORTED_LANG_EPOCH.
  2. Pre-Flight: pre-DOM <= 32 KiB, parse_strict_jsonl_bytes, validate_extensions(node), depth <= 64.
  3. Identity Short-Circuit: if node.lang_epoch == target_epoch, return (copy(node), [], [], []).
  4. Chained Loop (hops <= 32, prev_receipt = 0x00*32): while cur.lang_epoch < target_epoch:
     a. old_h = split_hashes(cur)  (captures 0xA1, 0xA2, 0xA3).
     b. Init seen_states = { BLAKE3-256(0xB4 || cbor_canonical(cur)) }.
        Traverse expressions by node kind: FnNode/MiniModelNode -> body (if present), scalar_oracle,
        requires[*], ensures[*], variants[*].body; Enum.variants has NO .body (skip); other kinds lift envelope only.
     c. Apply bottom-up rewrite batch (mutually exclusive order: R3 -> R2 -> R1); if iterative fixed-point
        passes are used, record BLAKE3-256(0xB4 || cbor_canonical(cur)) after each batch and abort on repeat
        with AUTOUPGRADE_CYCLE_DETECTED (catches A->B->A oscillation). Reject tombstones (TOMBSTONED_SYMBOL);
        abort with AUTOUPGRADE_BOUND_EXCEEDED if steps > 256.
     d. Execute registered *_ext promotion rules (contract_ext, policy_ext, body_ext; delete empty map).
     e. Set cur.lang_epoch += 1.
     f. Re-serialize canon_json(cur) + LF, strict re-parse, re-validate target-epoch AST schema & extensions.
     g. Enforce post-upgrade bounds: depth <= 64, canonical bytes <= 32 KiB, AND tokens <= 2048 under pinned
        reference tokenizer (aion-ref-tiktoken-v1 / cl100k_base SHA-256); rollback atomically on failure.
     h. new_h = split_hashes(cur). Emit raw-binary chained 0xB3 receipt (32B digests, NOT hex ASCII):
        r = BLAKE3-256(0xB3 || u32_le(k) || u32_le(k+1) || prev_receipt || old_0xA1 || new_0xA1
                       || old_0xA2 || new_0xA2 || old_0xA3 || new_0xA3 || ruleset_hash)
        where ruleset_hash = BLAKE3-256(0xB5 || cbor_canonical(full_rule_defs)). Append to receipt_chain;
        set prev_receipt = r.
  5. Return (cur, all_applied_rules, receipt_chain, warnings). Existing 0xB1 invalidated on 0xA1/0xA3/ulp drift;
     0xB2 invalidated on 0xA1/0xA2/0xA3 drift.
```

### 4.3 Idempotence, Commutativity & Bounds Laws
- **Idempotence:** `upgrade(upgrade(x, T), T) == upgrade(x, T)` across AST, canonical JSONL bytes, and `0xA1..0xA4` (second call returns `[]`, `[]`).
- **Formatting Commutativity (well-typed):** `format(upgrade(parse(x), T)) == format(parse(format(upgrade(parse(x), T))))` and `upgrade(parse(format(parse(x))), T) == upgrade(parse(x), T)`.
- **Bounds:** Depth `<= 64`, steps/hop `<= 256`, hops `<= 32`, bytes `<= 32 KiB`, tokens `<= 2048` (pinned tokenizer). Atomic rollback on violation.

### 4.4 Normative Epoch `1 -> 2` Rewrite Ruleset & Delta Schemas
`ruleset_hash = BLAKE3-256(0xB5 || cbor_canonical(rule_defs))` (`2acc237ed1425dcd` in `/tmp/verify_spec002.py`):

| Rule ID | Trigger (Epoch 1) | Deterministic Rewrite (Epoch 2) | Hash Impact |
| :--- | :--- | :--- | :--- |
| `R1_forlanes_tail_explicit` | `ForLanes` missing `tail` | Set `"tail":"mask"` (portable Epoch-2 default matching `SPEC-001` §3.1; AVX2/NEON backend variants may override `"scalar"`) | `0xA3` (`0xA1`/`0xA2` if nested) |
| `R2_scalar_alu_rounding_explicit` | `ScalarAlu` or `SimdLaneOp` missing `rounding` | **`"rn"`** for `{fadd, fsub, fmul, fdiv, fma, fms, fnma, fnms, fp_cast, int_to_fp_s, int_to_fp_u}` + SIMD `{vfma, vfms, vfnma, vfnms, pack_fp16, pack_bf16, vcast_i32_f32}`; **`"rz"`** for `{fp_to_int_s, fp_to_int_u, fp_to_int_sat_s, fp_to_int_sat_u}` + SIMD float->int `{pack_f32_i16_sat, vcast_f32_i32_sat}` (scalar-oracle parity) | **`0xA1`/`0xA2`/`0xA3`** |
| `R3_fround_even_to_fround` | `ScalarAlu` `"op":"fround_even"` (`deprecated`, `min_removal_epoch=3`) | Rewrite to `"op":"fround","rounding":"rn"` (emit `DEPRECATED_SYMBOL`) | **`0xA1`/`0xA2`/`0xA3`** |
| `R4_promote_deterministic_nan` | `contract_ext["aion.deterministic_nan"]` | `true` -> `"nan_mode":"canonical"`; `false` -> `"nan_mode":"ieee_propagate"`; delete key/empty map; **non-bool -> `EXT_INVALID_VALUE`** | `0xA1` |
| `R5_epoch_bump_1_to_2` | `"lang_epoch":1` | Set `"lang_epoch":2`; emit chained `0xB3` receipt | `0xA1` |

- **Epoch-2 `fround` opcode delta:** `ScalarAlu` `(F) -> F`, mandatory `rounding: RoundMode` (default `"rn"`), exact IEEE-754 `-0.0`/NaN/subnormal semantics; `rn` matches `SimdLaneOp.vround_even`. **Synthetic test tombstone:** `fadd_legacy_v0` (NOT in `SPEC-001` §6's 104-op table) aborts with `TOMBSTONED_SYMBOL`.
- **Epoch-2 `nan_mode` schema (`0xA1`):** Closed enum `"canonical" | "ieee_propagate"` (default `"ieee_propagate"` when absent), legal **only** on `FnNode` and `MiniModelNode` (forbidden on `ModuleMix`/`Struct`/`StorageSchema`/`Enum`/`ExternCppNode`); Epoch-1 nodes use `aion.deterministic_nan`.

### 4.5 Valid Worked Epoch `1 -> 2` `.ain` Transformation (`ForLanes` over `Batch<dsp.Sample, 8> -> unit`)
`dsp.Sample` is a `Struct` `{x: f32, y: f32}` (`align: 64`); `ForLanes` binds `lane`, mutates `lane.y` via `SetMut`, and returns `Unit`:
```json
{"body":{"body":{"field":"y","in":{"k":"Unit"},"k":"SetMut","target":"lane","val":{"args":[{"base":{"k":"Ref","n":"lane"},"k":"Field","name":"x"},{"args":[{"base":{"k":"Ref","n":"lane"},"k":"Field","name":"y"}],"k":"ScalarAlu","op":"fround_even","type":"f32"}],"k":"ScalarAlu","op":"fadd","type":"f32"}},"k":"ForLanes","lanes":8,"tile":{"k":"Ref","n":"dst"},"var":"lane"},"body_ext":{"acme.unroll_hint":{"acme.factor":4}},"contract_ext":{"aion.deterministic_nan":true},"effects":["mem.arg_mut"],"ext":{"acme.jira_ticket":"AION-1042","acme.owner":"perf_team"},"fp":"strict","id":"dsp.fma_round_v1","inputs":[{"name":"dst","type":{"elem":{"id":"dsp.Sample","k":"Named"},"k":"Batch","len":8}}],"intent":"Round lane.y and add lane.x across 8 lanes","k":"FnNode","lang_epoch":1,"outputs":[{"name":"out","type":"unit"}],"policy":{"unroll":4},"policy_ext":{"acme.cache_line_pad":64},"provenance":{"author":"architect","epoch":1,"tool":"aion.init"}}
```
After `auto_upgrade(node, 2)` (`R3` -> `R2` -> `R1` -> `R4` -> `R5`; `0xA1`: `6a1f62a1f895 -> 03d5d7ef8bf1`, `0xA2`: `9c5b9bfe03ae` unchanged, `0xA3`: `44b36eb86081 -> 04fcf8bddfd5`, `0xA4`: `98e90eecfde4` unchanged, `0xB3`: `06d94d9682087fef`):
```json
{"body":{"body":{"field":"y","in":{"k":"Unit"},"k":"SetMut","target":"lane","val":{"args":[{"base":{"k":"Ref","n":"lane"},"k":"Field","name":"x"},{"args":[{"base":{"k":"Ref","n":"lane"},"k":"Field","name":"y"}],"k":"ScalarAlu","op":"fround","rounding":"rn","type":"f32"}],"k":"ScalarAlu","op":"fadd","rounding":"rn","type":"f32"}},"k":"ForLanes","lanes":8,"tail":"mask","tile":{"k":"Ref","n":"dst"},"var":"lane"},"body_ext":{"acme.unroll_hint":{"acme.factor":4}},"effects":["mem.arg_mut"],"ext":{"acme.jira_ticket":"AION-1042","acme.owner":"perf_team"},"fp":"strict","id":"dsp.fma_round_v1","inputs":[{"name":"dst","type":{"elem":{"id":"dsp.Sample","k":"Named"},"k":"Batch","len":8}}],"intent":"Round lane.y and add lane.x across 8 lanes","k":"FnNode","lang_epoch":2,"nan_mode":"canonical","outputs":[{"name":"out","type":"unit"}],"policy":{"unroll":4},"policy_ext":{"acme.cache_line_pad":64},"provenance":{"author":"architect","epoch":1,"tool":"aion.init"}}
```

## 5. Cross-Epoch Linking in `.aim` Manifests & `AionAbiV1` Handshake
- **`.aim` `capsules[]` Extension Fields (sorted by `(id, isa_mask)`):** `lang_epoch` (`PosInt`, req); `contract_hash` (`HexBytes32`, req, target `0xA1`); `prev_contract_hash` (`HexBytes32`, **MANDATORY** iff `capsule.lang_epoch < manifest.lang_epoch`); `upgrade_chain_hash` (`HexBytes32`, **MANDATORY** iff `capsule.lang_epoch < manifest.lang_epoch`, final chained `0xB3` digest); `min_reader_epoch` (`PosInt`, opt, default `capsule.lang_epoch`); `epoch_skew_policy` (`"require_receipt" | "strict_same_epoch"`, opt, default `"require_receipt"`).
- **Receipt Trust Store:** Full hop-receipt chains (`receipts/*.b3c` loaded via `SafeRelPath` + `O_NOFOLLOW` / `RESOLVE_BENEATH`, or SQLite WAL store) are recomputed end-to-end against the loader's trusted embedded `ruleset_hash` (`0xB5`) registry — a bare digest without its verifiable chain fails closed.
- **Mandatory Link Verification Steps (All Fail Closed):**
  1. `manifest.lang_epoch == 0` or `> loader_epoch`, or `capsule.lang_epoch == 0` or `> loader_epoch` -> `UNSUPPORTED_LANG_EPOCH`.
  2. `min_reader_epoch < capsule.lang_epoch` or `loader_epoch < min_reader_epoch` -> `MIN_READER_EPOCH_VIOLATION`.
  3. `capsule.lang_epoch > manifest.lang_epoch` -> `EPOCH_SKEW_REJECTED`.
  4. `capsule.path` MUST match `SafeRelPath` and open with `O_NOFOLLOW` / `RESOLVE_BENEATH`.
  5. `AionAbiV1` (`0x00010000`) mismatch -> `ERR_BAD_ABI (1)`.
  6. If `capsule.lang_epoch == manifest.lang_epoch`: `descriptor.lang_epoch == entry.lang_epoch && descriptor.contract_hash == entry.contract_hash` (else `ERR_EPOCH_MISMATCH = 7`).
  7. If `capsule.lang_epoch < manifest.lang_epoch`: reject if `epoch_skew_policy == "strict_same_epoch"` (`EPOCH_SKEW_REJECTED`); **require** both `prev_contract_hash` and `upgrade_chain_hash` (else `ERR_EPOCH_MISMATCH = 7`); verify `descriptor.lang_epoch == entry.lang_epoch && descriptor.contract_hash == entry.prev_contract_hash` (an Epoch-1 binary reports its own Epoch-1 digest!); verify every hop of the `0xB3` chain from `prev_contract_hash` (`capsule.lang_epoch`) through `contract_hash` (`manifest.lang_epoch`) ending in `upgrade_chain_hash` (length == `manifest.lang_epoch - capsule.lang_epoch`). Enforce `effects(callee) subset_eq effects(caller)` (Contract 5).
- **Minimal Mixed-Epoch `.aim` Pattern (`3` + `1 -> 3` multi-hop; sorted `'S' < 'f'` in UTF-8 code-point order):**
```json
{"capsules":[{"contract_hash":"<h_st_e3>","id":"dsp.Sample","isa_mask":1,"lang_epoch":3,"path":"cap/sample_e3.so"},{"contract_hash":"<h_fn_e3>","epoch_skew_policy":"require_receipt","id":"dsp.fma_round_v1","isa_mask":2,"lang_epoch":1,"min_reader_epoch":1,"path":"cap/fma_round_e1.so","prev_contract_hash":"<h_fn_e1>","upgrade_chain_hash":"<chain_r23_0xb3>"}],"entry_nodes":["dsp.Sample","dsp.fma_round_v1"],"extern_libs":[],"kind":"AionManifest","lang_epoch":3,"module_id":"demo.multihop","package_mode":"isa-dylibs"}
```

## 6. Fail-Closed Diagnostics (`<= 250` UTF-8 Bytes => `<= 250` Tokens Always)
Every diagnostic emits single-line canonical JSON conforming to Contract 9. Because byte-fallback tokenizers emit up to `1 tok/B`, **the hard serialized ceiling is `<= 250` UTF-8 bytes** (guaranteed `<= 250` tokens under every tokenizer). **Deterministic truncation & fallback order** (enforced by an unconditional `len(raw) <= 250` assertion in `SpecError`): initial bounds cap `node_id <= 32 B` (`..`), `suggested_ast_repair_op <= 32 B` (`replace_with_<repl>` capped at `19 B`), `counterexample` max 2 keys / string values `<= 24 B`, `extra` string values `<= 24 B`, non-int `found_epoch` rendered `"<non_int>"`; if still `> 250 B`: **(1)** clear `minimal_counterexample_inputs` to `{}`, **(2)** shrink `node_id` to `<= 16 B`, **(3)** shrink `suggested_ast_repair_op` to `<= 16 B`, **(4)** shrink `node_id` to `<= 8 B` and drop optional `extra` keys.

```json
{"error_code":"UNSUPPORTED_LANG_EPOCH","found_epoch":99,"minimal_counterexample_inputs":{"found_epoch":99},"node_id":"dsp.fma_round_v1","suggested_ast_repair_op":"upgrade_compiler_or_migrate","supported_epoch_range":[1,2],"violated_clause_idx":0}
```

| `error_code` | Trigger Condition | `suggested_ast_repair_op` | Action |
| :--- | :--- | :--- | :--- |
| `UNSUPPORTED_LANG_EPOCH` | `epoch == 0`, non-int, or `> supported` | `upgrade_compiler_or_migrate` | Reject parse/link/load |
| `EXT_CONTRACT_TAMPER` | Any dot-segment in `ext`/`policy_ext`/`body_ext` in `RESERVED_CONTRACT_KEYS` | `remove_shadow_key` | Reject before hashing |
| `EXT_RESERVED_NAMESPACE` | Non-RFC `aion.*` key in `ext`/`policy_ext`/`body_ext` | `use_vendor_ns` | Reject parse |
| `EXT_SLOT_FORBIDDEN_FOR_KIND` | `body_ext` on body-less kind or `nan_mode` on non-callable | `remove_body_ext` | Reject parse |
| `UNKNOWN_CONTRACT_EXT` / `UNKNOWN_BODY_EXT` | Unknown `contract_ext` key / `body_ext` key lacking fallback | `upgrade_epoch_or_rm` / `declare_fallback_or_rm` | Fail closed |
| `EXT_BAD_NS_KEY` / `EXT_NOT_OBJECT` | Key fails `\A...\Z` `NsKey` / `>64 B`; slot not JSON object | `use_reverse_domain_key` / `use_object` | Reject parse |
| `EXT_KEY_CAP_EXCEEDED` / `EXT_DEPTH_EXCEEDED` | `>8` keys/map; depth `>4` (root=1) | `prune_ext_keys` / `flatten_ext` | Reject parse |
| `EXT_BYTE_CAP_EXCEEDED` / `EXT_TOTAL_BYTE_CAP_EXCEEDED` | Slot value `>1024 B`; sum across 4 slots `>2048 B` | `shrink_ext_slot` / `prune_ext_slots` | Reject parse |
| `EXT_INVALID_VALUE` | `null`, `NaN`/`Inf`/`-0.0`, NUL, C0/C1/bidi/surrogate, `>160 B`, arr `>16`, bad `nan_mode`/align | `sanitize_string` / `omit_null_key` | Reject parse |
| `AUTOUPGRADE_CYCLE_DETECTED` | Repeating `0xB4` full-node state digest across rewrite batches | `break_rewrite_cycle` | Abort lift, keep input |
| `AUTOUPGRADE_BOUND_EXCEEDED` | Steps `>256`, hops `>32`, or post-upgrade tokens `>2048` | `split_node` | Abort lift, keep input |
| `AST_DEPTH_EXCEEDED` / `NODE_BYTES_EXCEEDED` | Combined depth `>64`; pre/post-upgrade line `>32 KiB` | `split_node` | Reject/rollback |
| `NON_CANONICAL_WIRE` / `DUPLICATE_KEY` / `NON_FINITE_FLOAT` | BOM, bad UTF-8/escape, ws/CRLF, unsorted, bad `id`/path, dup key, `NaN`/`Inf` | `reformat_canonical` / `dedupe_keys` / `use_fp_const` | Reject pre-DOM/parse |
| `CONTRACT_HASH_MISMATCH` / `ORACLE_HASH_MISMATCH` | Unauthorized role mutates `0xA1`/`0xA2` (or `breaker` mutates any) | `revert_contract_fields` / `revert_oracle_field` | Reject MCP patch |
| `DEPRECATED_SYMBOL` | Advisory warning on deprecated op/key during grace | `replace_with_<repl>` | Warn & auto-rewrite |
| `TOMBSTONED_SYMBOL` | Retired/tombstoned op, primitive, or key | `replace_with_<repl>` | Reject parse & lift |
| `ERR_EPOCH_MISMATCH` / `EPOCH_SKEW_REJECTED` | Missing/forged `prev_contract_hash`/`0xB3` (`7`); `strict_same_epoch` or cap > man | `recompute_upgrade_receipt` / `rebuild_target_epoch` | Block `.aim` link |
| `MIN_READER_EPOCH_VIOLATION` / `ERR_BAD_ABI` | `min_reader_epoch` violated; ABI != `0x00010000` (`1`) | `upgrade_loader` / `rebuild_abi_v1` | Block `.aim` link |
| `GRAMMAR_HASH_MISMATCH` | Session `grammar_hash` != active role `BLAKE3(grammar_bytes)` | `reload_grammar_bundle` | Reject MCP gen |
| `GRAMMAR_RETIRE_TIMEOUT` | Quiescent drain exceeds `30 s` timeout during §7 hot-reload | `cancel_stalled_session` | Cancel / rollback bundle |

## 7. `llguidance` Grammar Versioning, Caching & Hot-Reload
Cache key: **`(lang_epoch, role, grammar_hash, tokenizer_vocab_hash, llg_version, slices_config)`**, where `grammar_hash = BLAKE3-256(grammar_bytes)`.
- **Quoted-Regex Fast Path & Mixed-ASCII Scan Limitation (`slices=None`):** Regex string terminals MUST include enclosing quotes inside the regex token (`ident: /"[a-z][a-z0-9_]{0,31}"/`, `ns_key`, `short_str`) so `llguidance`'s JSON prefix handling activates. However, **quoting alone does NOT guarantee `<= 100 us/tok` under `slices=None` on real LLM vocabs**: `/tmp/verify_spec002.py`'s synthetic tokenizer pads `127,972/128,256` tokens (`+1` EOS = `127,973` non-seed/byte tokens) with `~z0000..~z1f3e3` (0% matching `[a-z]`/`[a-z0-9_]`; limitation shared with `bench_spec001_llg.py`), artificially hiding regex-scan cost. Re-benchmarking the **exact same quoted-regex** `GRAMMAR_EPOCH_1`/`GRAMMAR_EPOCH_2` on a mixed 128K ASCII vocab (25% `tok*`, 25% `Tok*`, 25% ` word*`, 25% `_*:` — closer to `o200k`/`Llama-3`) spikes `p95`/`p99` to **`376–429 us/tok`** (`3.8–4.3x` over Contract 2's `<= 100 us/tok` ceiling; see §9). **Required Real Mitigation & Gate (`RFC-010`/`T24` & `crates/aion-mcp`):** production gating MUST benchmark on real tokenizers (`o200k_base`, `Llama-3`, `Qwen`) measuring `p95`/`p99` on realistic ASCII vocabs and adopt closed-domain `ns_key` / precomputed token-set filtering or Rust `llguidance` acceleration before claiming Contract 2 compliance. Lark enforces structural syntax (`NsKey`, quoted escapes, closed enums, deprecated grace ops); `aion-ir` enforces strict key sort order, uniqueness, all-segment `RESERVED_CONTRACT_KEYS`, `aion.*` ban, C1/bidi exclusions, and UTF-8 byte caps post-parse.
- **Zero-Downtime Four-Phase Swap:** (1) Stage `(N+1, role)` + verify digest; (2) Precompile (`slices=None`) + canary gate asserting `0` syntax errors, `ff_ratio >= 0.06`, and `p95`/`p99 <= 100 us/tok` (Contract 2, measured on the target production tokenizer in `RFC-010`/`T24` & `crates/aion-mcp`); (3) Atomic `ArcSwap` pointer flip; (4) Quiescent drain with **`30 s` timeout** (`GRAMMAR_RETIRE_TIMEOUT` cooperative cancel for stalled sessions), retaining the **immutable `(grammar_bytes, grammar_hash, metadata)` bundle** in SQLite WAL for rollback (never raw stateful `LLMatcher` instances).

## 8. Decoupled Human Surface Projections (`.aion`, `S-Expr`, `C++23`, `Rust`)
- **Zero-Indentation & Balanced-Delimiter Law:** Significant whitespace, indentation sensitivity, and tabs (`0x09`) are **BANNED** across ALL human surface projections (`AION-Braced`, `S-Expr`, `C++23`, `Rust`). Every scope/body MUST use **strict balanced delimiters (`{}`, `[]`, `()`)** — newline/EOF-delimited scopes are forbidden.
- **Zero-AST-Churn & Orthogonal Versioning:** Each renderer/parser carries `surface_profile_ver` independent of `lang_epoch`; `parse_v1(render_v1(ast)) == parse_v2(render_v2(ast)) == ast` with bit-identical `0xA1..0xA4` and `0xB1`/`0xB2`. Projections are read-only `#line`-annotated views; edits re-enter solely via `ingest_human_diff` (Contract 7).
- **Comments & Precedence Law:** Line/block comments (`//`, `/* */`) and trailing commas are **ALWAYS deterministically dropped** pre-AST (zero `human.*` routing, zero hash drift, guaranteed `format(parse(x)) == x`). Mixed infix expressions obey the closed precedence table below (mixed bitwise/shift ops require explicit `()`):
  1. `()`, `.field`, `call()` (left) -> 2. unary `-`, `!` (right) -> 3. `*`, `/`, `%` (left) -> 4. `+`, `-` (left) -> 5. `< <= > >= == !=` (non-assoc) -> 6. `&&` (left) -> 7. `||` (left).

| Surface Construct | Example (`aion-braced-v2` / `v1` / `S-Expr`) | Exact Canonical AST Desugaring |
| :--- | :--- | :--- |
| Expression body arrow | `fn f() => { a + fround(b) }` / `{ return fadd(a, fround(b)); }` | `{"args":[{"k":"Ref","n":"a"},{"args":[{"k":"Ref","n":"b"}],"k":"ScalarAlu","op":"fround","rounding":"rn","type":"f32"}],"k":"ScalarAlu","op":"fadd","rounding":"rn","type":"f32"}` |
| Let binding (balanced) | `let x: f32 = e1 in { e2 }` / `(let [x f32 e1] e2)` | `{"in":e2,"k":"Let","name":"x","type":"f32","val":e1}` |
| Comments / trailing comma | `// note` / `[a, b,]` | **Dropped unconditionally** pre-AST (zero `ext` churn) |
| Arithmetic precedence | `a * b + c` (level 3 over level 4; `:fp :strict`) | `fadd(fmul(a, b), c)` (never auto-FMA without Tier-1 `:reassociative`) |
| `C++23` / `Rust` emission | `[[assume(pred)]]` (Tier-1) / `__builtin_trap()` (Tier-2) | Derived strictly from `0xA1` + `0xB1`/`0xB2`; zero AST mutation |

## 9. Cross-Doc Reconciliation & Live Verification Results
- **Cross-Doc Reconciliation (Authoritative for `v0.1`):**
  - vs `SPEC-001` §1/§2.1/§8: Expands closed envelope from 3 to **4 top-level slots** (adds `body_ext` in `0xA3` for callable nodes; `policy_ext` is top-level sibling of `policy`). Tightens ext caps `2048/6144 B` -> `1024/2048 B` for Contract 10 `<= 2048` tok parity.
  - vs `SPEC-001` §10/§11: Adds `upgrade_chain_hash`, `min_reader_epoch`, `epoch_skew_policy` to `.aim` `capsules[]`; adds `0xB3` (chained receipt), `0xB4` (cycle state), `0xB5` (ruleset defs), `nan_mode` (`0xA1`), and Epoch-2 `fround`.
  - vs `RFC-001` §1/§3.1/§5.2/§7: Places `mxcsr_guard`/`vzeroupper` in **`0xA1`** (not `0xA3`); adds `u32_le(fp_reassoc_max_ulp)` to `0xB1`; adds all 4 ext slots; confirms `SPEC-002` (`T26`) owns `AutoUpgrade` (`T17` consumes it for v0.5); unknown/future epochs fail closed.
  - vs `RFC-004` / `RFC-010`: Locks zero-indentation, balanced delimiters, comment-drop, and closed precedence table.
- **Live Verification (`/tmp/verify_spec002.py`, `cbor2 6.3.0`, `blake3 1.0.12`, `llguidance 1.11.0`):**
  1. **Hash isolation & wire:** Verified `ext`=`adv` invariance, `policy_ext`=`0xA4`, `body_ext`=`0xA3` (`0xB1`/`0xB2` invalidated), `contract_ext`=`0xA1`; strict UTF-8/BOM/CRLF/dup-key/`NaN`/`-0.0`/escape/`32 KiB`/`\A..\Z` checks.
  2. **Security, bounds & ACLs:** Rejected all 50-key mid-segment shadows, `aion.*` squatting, `body_ext` on `Struct` / lacking fallback / mismatched `<ns>.fallback` prefix (accepts matching `"vendor.opt":{"vendor.fallback":"ignore_hint"}`), `aion.deterministic_nan` on `Struct`/`ExternCppNode`, `policy_ext`/`body_ext` `EXT_INVALID_VALUE` and `EXT_DEPTH_EXCEEDED`, `1024 B`/`2048 B` caps, `arr > 16`, `ShortStr > 160 UTF-8 B`, `NaN`/`Inf`/`-0.0`/NUL/bidi/surrogate, non-pow2 align, and `specialist`/`importer`/`breaker` ACL violations.
  3. **`AutoUpgrade` & multi-hop `.aim`:** Valid `ForLanes` `Batch<dsp.Sample, 8> -> unit` lifted `R3->R2->R1->R4->R5` (idempotent, vendor ext preserved); verified `R2` `fp_to_int_s`/`pack_f32_i16_sat`/`vcast_f32_i32_sat`=`"rz"` and `fp_cast`/`vcast_i32_f32`/`vfma`=`"rn"`, `R4` `true`/`false`/non-bool, `AUTOUPGRADE_CYCLE_DETECTED`, `AUTOUPGRADE_BOUND_EXCEEDED` (`>256` steps & `>2048` tok), `TOMBSTONED_SYMBOL`, `1->2->3` chained `0xB3`, and all `.aim` bypass rejections (unsorted `capsules`, unsorted `entry_nodes`, `missing prev`, `strict_same_epoch`, `min_reader_epoch`, `cap>man`, `man>loader`, `../escape.so`).
  4. **128K `llguidance` benchmark (`n_vocab=128,256`, `slices=None`, targeted Epoch-1/2 `FnNode`+`ext` subset — full 7-node/10-pattern AST & prod-vocab gate remain `RFC-010`/`T24`):**
     - **Synthetic `~z0000..~z1f3e3` filler (`127,972` filler + `1` EOS, shared w/ `bench_spec001_llg.py`; `warmup=5, iters=30`, GC-isolated):** Epoch-1 (`54c207712a45`) `compile=0.94–1.38ms`, `p50=20.4–21.3us`, `p95=42.9–55.0us`, `p99=56.4–97.3us`, `ff=45.3%`; Epoch-2 (`87ae04142f12`) `compile=0.78–0.86ms`, `p50=19.5–20.7us`, `p95=44.7–51.7us`, `p99=52.1–89.0us`, `ff=49.4%` (accepts deprecated `fround_even`, `n=60`); `0.0ms` cache hit; `GRAMMAR_HASH_MISMATCH`.
     - **Realistic mixed-ASCII diagnostic (`25% tok*`, `25% Tok*`, `25% ' word*'`, `25% '_*:'`; `warmup=2, iters=10`):** **FAILS `<= 100 us/tok`** — Epoch-1 `p50=153.8–156.1us`, `p95=376.0–382.0us`, `p99=396.1–418.5us` (CPU-noise run: `p95=565.0us, p99=825.6us`), `ff=45.3%`; Epoch-2 `p50=28.2–29.1us`, `p95=376.6–401.5us`, `p99=384.4–429.2us` (CPU-noise run: `p95=474.7us, p99=670.9us`), `ff=49.4%` (`3.8–4.3x` ceiling; confirms §7's `RFC-010`/`T24` real-tokenizer mitigation is mandatory).
  5. **Diagnostics & surface parity:** Worst-case `128 B` `node_id` `UNSUPPORTED_LANG_EPOCH` = **`246 B <= 250 B`** and `EXT_SLOT_FORBIDDEN_FOR_KIND` + `extra` (`found_epoch: "<non_int>"`, `supported_epoch_range: [1, 99]`) + `32 B` `suggested_ast_repair_op` <= `250 B` (enforced by 4-step trim + `SpecError` assert); balanced-delimiter/comment-drop parity confirmed. **Total: 62 negative cases rejected, 0 failures.**
