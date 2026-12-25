# SPEC-EGGLOG-RULESET: Relational E-Graph Schema & Verified Modernization Rules

**Status:** Phase-A Normative Specification (`Task #48`, `pipeline:spec`, `semver:minor`, `milestone:v0.5`)
**Target Crates:** `crates/aion-verify` (primary), `crates/aion-ir`, `crates/aion-mcp` (zero runtime footprint in `crates/aion-runtime`).
**Contracts:** Enforces Contracts **1–11** (primary focus: **1**, **2**, **3**, **4**, **5**, **6**, **8**, **9**, **10**, **11**).
**Upstream / Siblings:** `T17` (`docs/brainstorms/02_evergreen_epochs_iree_hotswap.md` §3/§7 spawned this card), `RFC-002`, `RFC-003` (`0xB1`/`0xB2`, §3.4/§4.1–4.3), `RFC-005`, `RFC-008`, `RFC-011` (`C1t_cc`/`B2-obj`/`.aib`/`ByteLit`), `RFC-013`, `RFC-014`, `SPEC-001`, `SPEC-002` (`AutoUpgrade`, `0xB3..0xB5`), `SPEC-GPU-HYBRID` (Law 2), `SPEC-IDIOM-DB-SCHEMA` (`#40`, `0xF5`/`0xFD`), `INFRA-001`.
**Verifier:** `/tmp/verify_spec_egglog.py` (`cbor2 6.3.0`, `blake3 1.0.12`, `llguidance 1.11.0`, `ESBMC 8.9.0` / `bitwuzla 0.9.0`, `clang 23.1.8`).

---

## 1. Scope, `semver:minor` Boundary & Disjoint Domain Tags (`0xB6..0xB8`)

This specification defines AION's optional, **build/CI/MCP-time** `egglog` (Datalog + equality saturation) relational modernizer. It turns the exploratory design in `T17` §3 into a deterministic, soundness-guarded e-graph schema, rewrite catalog, cost extractor, sandboxed runner, proof-trace bundle format, and untrusted-output re-verification gate.

```mermaid
flowchart LR
  IN["C1t_cc (.aion) / B2-obj (MCP)\nPost-Parse aion-ir Gate"] --> AU["AutoUpgrade (SPEC-002)\nPure R1..R5 -> 0xB3"]
  AU --> GR["Read-Only Guard Relations\n(fp, tier_ceil, finite, eff, alias)"]
  GR --> EG["egglog Sandbox (prlimit 4G/500ms)\n<=16 iters | <=65,536 e-nodes"]
  EG -- "Class P (0xA1/0xA2)" --> EP["0xB8 'Ep' Proposal\nArchitect PR Only"]
  EG -- "Timeout / Cap" --> KEEP["Keep Original AST\nEGGLOG_SAT_LIMIT_EXCEEDED"]
  EG -- "Class S/R (0xA3 only)" --> EX["Deterministic Extractor\n(cost, nodes, blake3_32B)"]
  EX --> RV["Untrusted Output Gate\nshadow rustc + 0xB1 / 0xB2"]
  RV --> OUT["Modernized AST + 0xB7 'Et'\n(Zero runtime egglog link)"]
```

1. **Strict Separation from `AutoUpgrade` (`SPEC-002`):** `AutoUpgrade` (`R1..R5`, `0xB3..0xB5`) performs mandatory, total, 1:1 schema lifts between `:lang-epoch` versions. `egglog` performs **optional** structural/inter-procedural modernization strictly within `:body` / `:variants` (`0xA3`). Any rule that would alter `0xA1` (`contract_hash`), `0xA2` (`oracle_hash`), or `0xA4` (`policy_hash`) is forbidden from mutating the AST and may emit only an advisory **`0xB8` `"Ep"`** proposal for `Architect` review.
2. **Disjoint `BLAKE3-256` Domain Tags (`0xB6..0xB8`):** Adjacent to `0xB1..0xB5` (`RFC-003` + `SPEC-002`); zero collision with `0xA1..0xA4`, `0xC0..0xCA`, `0xD0..0xD3`, `0xE0..0xE7`, or `0xF0..0xFF`. Zero `CRC32` appears in rulesets, traces, or proposals (Contract 1). Free `.aib` `Tuple-CBOR` tags: **`"Er"`**, **`"Et"`**, **`"Ep"`**.
   - **`0xB6` (`egglog_ruleset_hash` — canonical ruleset; supersedes `SPEC-DIFF-LIFT` `0xD3`):** Pins canonical sorted rule catalog (`"Er"`).
   - **`0xB7` (`egglog_trace_hash`):** Pins extracted rewrite provenance, input/output `0xA3`, guards, and step root (`"Et"`).
   - **`0xB8` (`egglog_proposal_hash`):** Pins advisory `0xA1`/`0xA2` `Architect` PR proposals (`"Ep"`).
3. **`RFC-011` Codec & Safety Parity:** Primary source remains `C1t_cc` (2-space indent, zero tabs/CRLF, universal `::`, explicit `return`, `?`, `break`/`continue` banned in `for_lanes`, trailing `,\n` on multiline `struct`/`storage`/`enum`/`match`/`@policy`(>=2 keys)/`@route`, forbidden in params/call args/`@ext`). MCP uses `B2-obj` Draft 2020-12 `json_schema` (unconstrained `{"type":"string"}`, `additionalProperties: false`, zero `prefixItems`) + post-parse `aion-ir` validation; internal IPC uses `B2`; binary bundles use `Tuple-CBOR` (`.aib`, `<= 64 MiB`, depth `<= 64`, no indefinite lengths/dup keys); `ByteLit <= min(4096 B, node<=2048 tok)`.
4. **Zero Runtime Footprint & Contract 11 Hygiene:** `egglog` and all Datalog tables live strictly inside `crates/aion-verify` (build/CI/MCP time). Zero e-graph runtime ships inside AION `.so`/`.dll`/`.dylib` capsules. If `egglog` is invoked as an external native library rather than an isolated child binary, it MUST obey Contract 11 (`RTLD_LOCAL | RTLD_NOW` / `LOAD_LIBRARY_SEARCH_*`, `PROT_READ` `ExternVTable`, `noexcept`/SEH trampoline, zero cross-CRT `free()`).
5. **Non-Goals:** Replacing `ESBMC` or `libFuzzer`, modifying `SPEC-001`'s frozen `11` node `k` / `28` expr tags / `58` top-level keys (`RFC-013`) / `20` `Policy` keys, optimizing opaque `ExternCppNode` or unverified `MiniModelNode` bodies, or mutating `0xA1`/`0xA2` without human/`Architect` approval.

---

## 2. Relational E-Graph Schema (`egglog` Sorts, Terms & Guard Relations)

### 2.1 Core Sorts & AST Constructors
| Sort | Exact Domain / Encoding | AST Mapping (`RFC-011` / `SPEC-001`) |
| :--- | :--- | :--- |
| `Expr` | E-class term sort | All `11` expr primitives + `10` leaf atoms + `Rt`/`Br`/`Co`/`Wh`/`As`/`Ur` |
| `Type` | `Scalar \| Unit \| Array \| Batch \| Vec \| Slice \| SliceMut \| Named \| Handle \| Result \| Option \| DiskSpan \| Residency \| OpaqueCtx` | Recursive `Type` grammar (`depth <= 64`) |
| `FpMode` | `Strict \| Reassoc` | `FnNode.fp` (`0xA1`, default `Strict`) |
| `Tier` | `T1 \| T2` | Transitive `tier_ceil` (`RFC-003` §3.4) |
| `EffMask` | `i64` bitmask (`0..=255`) | Closed 9-effect lattice (`SPEC-IDIOM-DB-SCHEMA` §2.3; `pure = 0`) |
| `OvMode` / `RoundMode` | `Trap \| Wrap \| Sat` / `Rn \| Rz \| Ru \| Rd` | Exact `ScalarAlu`/`SimdLaneOp` modes (zero implicit defaults dropped) |
| `Layout` | `AoS \| AoSoA4 \| AoSoA8 \| AoSoA16 \| AoSoAV \| SoA32 \| SoA64` | Closed 7 `LayoutKind` striping formats |
| `SymSlot` | `(slot_id, min_val, max_val, flags)` | Symbolic `ConstSlotDecl` (`RFC-014` §2; never folded to `default_val`) |

### 2.2 Read-Only Base Guard Relations (Stratified Soundness Law)
Before iteration `0`, `aion-ir` and `aion-verify` populate the following **input-only base relations**. **Rewrite rules are syntactically forbidden from inserting, deleting, or weakening any base guard relation** (preventing self-certifying unsoundness):

| Relation | Populated Exclusively By | Soundness Guarantee Enforced |
| :--- | :--- | :--- |
| `(HasFpMode e mode)` | `aion-ir` (`0xA1`) | Monotonic: any `Strict` subexpr pins enclosing context to `Strict` (Contract 3) |
| `(HasTierCeil e tier)` | `aion-verify` live receipts | `ExternCppNode` & unverified `MiniModelNode` pinned to `T2` (`RFC-003` §3.4) |
| `(FiniteNonNan e)` | `ESBMC 8.9.0` (`0xB1` `--floatbv`) | Asserts proved finiteness & non-`NaN` on inputs, intermediates, and outputs |
| `(HasEff e mask)` | `aion-ir` effect checker | Closed 9-effect bitmask; candidate rule requires `new_mask & ~old_mask == 0` |
| `(NoTrap e)` | `aion-ir` / `ESBMC 8.9.0` | True iff `e` cannot trigger `OvMode::Trap`, `div_s`/`rem_s` trap, shift `>= W`, bounds trap, `assert`, or `unreachable` |
| `(ImmutBinding v)` | `aion-ir` dataflow | True iff `v` is immutable and never a `SetMut` target across scope (checked for both `x` and `y` in `EG-03`) |
| `(DisjointSlice a b)` | Shadow `rustc` (`E0499`) | Proves pairwise zero mutable aliasing between distinct slices only; does **not** exclude intra-slice deps or scalar `SetMut` (Contract 4) |
| `(NoLoopCarried e)` | `aion-ir` dependence pass | Zero intra-slice loop-carried deps (e.g., `a[i] = a[i-1] + 1`) and zero mutable scalar `SetMut` accumulators (`:fp :strict` Law 2) |
| `(InternalLayoutOrGS e)` | `aion-ir` layout check | Loop owns internal `AoSoA-16`/`SoA-32` buffer or lowers via explicit gather/scatter; never alters an `0xA1` public param `AoS` layout |
| `(NoCtrlFlow e)` | `aion-ir` AST walk | Zero `return`/`break`/`continue`/`?` and zero nested loops (`RFC-011` §3.1) |
| `(NanBitsObserved e)` | `aion-ir` dataflow | True if raw `bitcast`/`PatLit(FpConst)` observes `NaN` payload bits |
| `(SymConstSlot e lo hi f)` | `aion-ir` (`ConstSlotDecl`) | Keeps `const_slot` symbolic over `[lo, hi]`; blocks folding & spec-hoisting |
| `(InPureSpec e)` | `aion-ir` context tag | Blocks introducing `Rt`/`Br`/`Co`/`?`/`As`/`Ur`/`const_slot` in `pure_expr` |
| `(DomIngressBounds e lo hi)` | `aion-ir` CFG dominator | Ensures `StorageSchema` `ordered_bounds` stays dominating at disk ingress |
| `(Depth e d)` / `(Unroll e u)` | Extractor annotation | Enforces `d <= 64` and `u <= 16` (Contract 10) |

---

## 3. Verified Modernization Rewrite Catalog (`EG-01` .. `EG-16`)

### 3.1 Class S (Always-Safe under `:fp :strict` & Tier-2, `0xA3` Only)
| Rule ID | Pattern -> Rewrite | Required Read-Only Guards | `0xB6` Mask | Exact Semantic Law |
| :--- | :--- | :--- | :---: | :--- |
| **`EG-01`** | `add(x,0)->x`, `sub(x,0)->x`, `mul(x,1)->x`, `bor(x,0)->x`, `bxor(x,0)->x`; `band(x,0)->0` | `Matching IntType`; `band(x,0)->0` requires `HasEff(x) == 0 && NoTrap(x)` | `0x010008` | Exact on all `IntType`/`OvMode`; dropping `x` never drops effects or traps (`OvMode::Trap`, `div_s`/`rem_s`, shift `>= W`, bounds, `assert`, `unreachable`) |
| **`EG-02`** | `mul<I>(x, 1<<k)[wrap] -> shl<I>(x, k)[wrap]` | `OvMode == Wrap`, `0 <= k < W` | `0x000001` | Modular `2^W` equivalence; **banned** on `Trap`/`Sat` (§8) |
| **`EG-03`** | `Let(x, T, Ref(y), body) -> body[x := y]` *(capture-avoiding)* | `ImmutBinding(x) && ImmutBinding(y)` (neither `x` nor `y` is a `SetMut` target in `body`); no inner `Let`/`rebind` shadows `y` over free `x` | `0x080002` | Blocks `let x=y; y=2; return x;` miscompile and variable capture (`RFC-011` §4.2 forbids silent shadowing) |
| **`EG-04`** | Hoist loop-invariant `const_slot` read/mask out of loop | `SymConstSlot`, `!InPureSpec` | `0x008004` | Keeps `[min, max]` symbolic; never folds to `default_val` |
| **`EG-05`** | `alu::select(true, a, b) -> a` / `false -> b` | `HasEff(dropped) == 0 && NoTrap(dropped)` | `0x010008` | `alu::select` is eager/branchless (`RFC-011` §4.2); never drops trapping pure ops (unlike lazy `If` branches) |
| **`EG-06`** | `alu::fneg<F>(alu::fneg<F>(x)) -> x` | `!NanBitsObserved(e)` | `0x000010` | Bit-exact non-`NaN` (`±0.0`, subnormal, `±Inf`) & canon `qNaN` (§8) |
| **`EG-07`** | `unpack -> pure_map_loop -> pack` -> single-pass SIMD transcoder | `HasEff ⊆ {pure, mem.arg_mut}`, `DisjointSlice`, `DomIngressBounds` | `0x003020` | `FTZ=0, DAZ=0`, exact `rounding=rn\|rz`; ingress check preserved |
| **`EG-08`** | Fixed `ForRange` `AoS` -> `ForLanes` (`AoSoA-16`/`SoA-32`, `tail=mask`; predicate `assert(e)` on `active_mask`) | `NoCtrlFlow`, `DisjointSlice`, `NoLoopCarried`, `HasEff ⊆ {pure, mem.arg_mut}`, `Unroll <= 16`, `active_mask` assert, `InternalLayoutOrGS` | `0x363040` | Zero `break`/`continue`/`?` (`RFC-011` §3.1); no intra-slice deps (`a[i]=a[i-1]+1`) or scalar `SetMut` accumulators (`:fp :strict` Law 2); `assert` masked per `RFC-011` §3.2 (Tier-2 `if (active_mask && !e) __builtin_trap()`); `0xA1` `AoS` param layout preserved |
| **`EG-09`** | `AoSoA -> AoS` copy before `ExternCppNode` -> direct `AoS` lookahead arena | `FfiEscape`, ABI unchanged | `0x000080` | Preserves `MXCSR`/`VZEROUPPER` strictly at foreign transition |
| **`EG-10`** | Deprecated helper idiom -> modern capsule `Call` | `eff(new) ⊆ eff(old)`, eq `0xA2`, `tier(new) <= tier(old)` | `0x006100` | Never silently demotes Tier-1 caller to Tier-2 (`T1 < T2`) |
| **`EG-11`** | `lnot(lnot(b))->b`, `land(true,b)->b`, `lor(false,b)->b` | `Type == bool` | `0x000000` | Total boolean identities; preserves short-circuit evaluation (`land`/`lor`) with zero operand drops |

### 3.2 Class R (Gated to `Reassoc && T1 && FiniteNonNan`, `0xA3` Only)
Syntactically **unfireable** whenever `HasFpMode(Strict)`, `HasTierCeil(T2)`, or `!FiniteNonNan` (Contracts 3 & 6). Output still requires fresh `0xB1` binding `u32_le(fp_reassoc_max_ulp)` (`VariantEntry.max_ulp <= Policy.fp_reassoc_max_ulp`).

| Rule ID | Pattern -> Rewrite | Required Read-Only Guards | `0xB6` Mask | Hash / Proof Gate |
| :--- | :--- | :--- | :---: | :--- |
| **`EG-12`** | `fadd(fmul(a,b), c) -> fma(a,b,c)` (and `fms`/`fnma`/`fnms`; SIMD `v*`) | `Reassoc && T1 && FiniteNonNan` | `0x000E00` | `0xA3`; fresh `0xB1` (`max_ulp`) |
| **`EG-13`** | `fadd(a,b)->fadd(b,a)`; `fadd(fadd(a,b),c)->fadd(a,fadd(b,c))` | `Reassoc && T1 && FiniteNonNan` | `0x000E00` | `0xA3`; enables `SPEC-GPU-HYBRID` Law 2 |
| **`EG-14`** | `fdiv(x, c) -> fmul(x, fdiv(1.0, c))` | `Reassoc && T1 && FiniteNonNan && c != 0` | `0x400E00` | `0xA3`; proved finite reciprocal |
| **`EG-15`** | Linear `reduce_add` / `ForRange` fold -> balanced tree reduction | `Reassoc && T1 && FiniteNonNan` | `0x000E00` | `0xA3`; banned under `:fp :strict` Law 2 |

### 3.3 Class P (Proposal-Only) & Hard-Banned Forbidden Rules
- **`EG-16` (`contract_idiom_proposal`, Class P):** Detects deprecated multi-node idioms whose replacement changes `0xA1` (`inputs`, `outputs`, `effects`, `requires`, `ensures`, `fp`) or `0xA2` (`scalar_oracle`). **NEVER** mutates the node; emits canonical **`0xB8` `"Ep"`** advisory PR proposal for `Architect` review.
- **Hard-Banned Rules (Rejected at Ruleset Load `0xB6`):**
  1. `fdiv(x, x) -> 1.0` (fails on `0/0`, `±Inf/±Inf`, `NaN`).
  2. `fmul(x, 0.0) -> 0.0` (fails on `-0.0`, `±Inf`, `NaN`).
  3. `fadd(x, +0.0) -> x` (fails at `x = -0.0`: `-0.0 + +0.0 == +0.0`, proved §8).
  4. `fadd(fmul(a,b), c) -> fma(a,b,c)` without `Reassoc && T1 && FiniteNonNan` (fails at `1±2^-23`, proved §8).
  5. `mul(x, 1<<k) -> shl(x, k)` under `OvMode ∈ {Trap, Sat}` (drops trap/clamp, proved §8).
  6. `fneg(fneg(x)) -> x` when `NanBitsObserved` is true (drops raw `NaN` payload bits, proved §8).
  7. Any rule folding `const_slot` to `default_val`, dropping/sinking `storage bounds`, emitting `[[assume]]`/`__restrict`, or editing `0xA1`/`0xA2` directly.

---

## 4. Deterministic Cost Model & Total-Order Extractor

1. **Pre-Extraction Hard Filter:** Discard any candidate e-node tree violating `depth <= 64`, `unroll <= 16`, `node_tokens <= 2048` (target `150–400` `C1t_cc` tokens), `effects(new) ⊆ effects(caller)`, `NoTrap` on dropped subexprs (`EG-01`/`EG-05`), `ImmutBinding`/`NoShadow` (`EG-03`), `NoCtrlFlow` / `DisjointSlice` / `NoLoopCarried` / `active_mask` assert / `InternalLayoutOrGS` on `ForLanes` (`EG-08`), `DomIngressBounds`, or bit-exact `0xA1`/`0xA2` invariance.
2. **Strict Total-Order Key (Zero Host Float Drift):**
   `extract_key(cand) := (latency_cost_u64, ast_nodes_u32, BLAKE3-256(0xB7 || cbor_canonical(cand)))`
   All weights are deterministic `u64` integers (zero floating-point cost arithmetic). The 32-byte `BLAKE3` tie-breaker guarantees bit-identical winners independent of rule insertion or hash-map iteration order.
3. **Baseline Target Integer Cost Weights (`u64` per node; refined per `VariantTarget`):**

| Target Class | `Lit`/`Ref` | `add`/`shl`/`fneg`/`lnot` | `mul` | `fadd`/`fmul`/`fma` | `fdiv` | `ForRange` | `ForLanes` | `Transcode` (fused/unfused) | `Copy` (`AoSoA->AoS`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `scalar-ref` | `1` | `1` | `3` | `4` / `4` / `5` | `14` | `40` | `40` | `12` / `30` | `0` |
| `x86-avx2`/`avx512` | `1` | `1` | `3` | `4` / `4` / `4` | `14` | `40` | `10` | `6` / `28` | `8` |
| `arm64-neon`/`sve2` | `1` | `1` | `3` | `4` / `4` / `4` | `14` | `40` | `12` | `8` / `28` | `8` |
| `cuda-sm120`/`slang-spirv` | `1` | `1` | `2` | `2` / `2` / `2` | `10` | `48` | `6` | `4` / `32` | `16` |

*(Target-profile lookup keys match `SPEC-001` §9's closed 12 `VariantTarget` enum; `wasm128`, `hip-gfx1200`, `slang-dxil`, `slang-metal`, and `iree-npu` inherit their matching CPU/GPU baseline table unless overridden by a `semver:minor` profile.)*

4. **Acyclic DAG Extraction:** Bottom-up fixed-point cost relaxation bounded to `<= 65,536` e-nodes with explicit `depth <= 64` tracking breaks cyclic e-classes deterministically (`EGGLOG_EXTRACT_DEPTH_CAP` on overflow, preserving the original AST).

---

## 5. Bounded Saturation Sandbox & Untrusted Output Re-Verification

### 5.1 `prlimit` Sandbox & Hard Contract 10 Caps
```text
env -i PATH=/usr/local/bin:/usr/bin:/bin TMPDIR=<scratch> TZ=UTC LC_ALL=C.UTF-8 SOURCE_DATE_EPOCH=1704067200 \
  prlimit --as=4294967296 --cpu=1 --nofile=128 --core=0 --fsize=67108864 -- \
  timeout -k 0.05s 0.50s /usr/local/bin/egglog-runner --ruleset <er.aib> --input <node.aib> --target <target>
```
- **Hard Caps:** iterations **`<= 16`**, e-nodes **`<= 65,536`**, rule firings **`<= 262,144`**, wall-clock **`<= 500 ms`**, input AST **`<= 32 KiB` / `<= 512` lines / `<= 2048` tok**, `.aib` bundle **`<= 64 MiB` / depth `<= 64`**.
- **Fail-Safe Behavior:** On timeout, OOM (`prlimit`), cap hit, or cycle/depth overflow, **retain the original AST bit-identically** (`old_0xA3 == new_0xA3`), exit `0` with no partial write, and emit advisory Contract 9 JSON (`EGGLOG_SAT_LIMIT_EXCEEDED`, `<= 250` UTF-8 B).

### 5.2 Mandatory Untrusted Output Gate (Contracts 4, 6 & 8)
An `egglog`-rewritten AST carries **ZERO trust** until **every** gate below passes in sequence:
1. **`aion-ir` Strict Gate:** Canonical `C1t_cc`/`B2-obj` round-trip (`format(parse(x)) == x`), `depth <= 64`, `tokens <= 2048`, `unroll <= 16`, bit-exact `0xA1` & `0xA2` invariance, `effects(new) ⊆ effects(caller)`.
2. **Shadow `rustc` Mirror (`RFC-002`):** `rustc --emit=metadata --edition=2024 -D unsafe_code` (`prlimit --as=4294967296 --cpu=2`, `<= 1500 ms`) confirming disjoint `SliceMut`, arena lifetime non-escape, and `Send`/`Sync`.
3. **Fresh Proof Receipt (`RFC-003`):** Tier-1 **`0xB1`** (`ESBMC 8.9.0` + `bitwuzla 0.9.0`, Stage B `prlimit 8 GiB / 300 ms`) **OR** Tier-2 **`0xB2`** (`libFuzzer` + `ASan`/`UBSan` + `:scalar-oracle`, `>= 100k` runs, `<= 250 ms`, **no `RLIMIT_AS`**, `hard_rss_limit_mb=4096`, **zero `[[assume]]`, `EXIT_UNPROVED_ASSUME=41`**). Prior receipts from before rewriting are unconditionally invalidated on `0xA3` change.
4. **WSL2 Target Gates (When Emitting `:variants`):** `x86-avx512`/`avx2` via `llvm-mca -mcpu=znver4` + `libhwloc`; `cuda-sm120` via `nvcc -ccbin /usr/bin/g++-13 -arch=sm_120` (**`AION_CUDA_TEST_MEM_CAP_MB=1536`**); `slang-spirv` via `spirv-val` (+ optional `llvmpipe`); `arm64-neon` via QEMU `aarch64` (functional-only).

---

## 6. `.aib` `Tuple-CBOR` Bundles (`0xB6..0xB8`), `B2-obj` MCP & Safe File Open

### 6.1 Normative `Tuple-CBOR` Wire Schemas (RFC 8949 `canonical=True`)
Reject indefinite-length items, duplicate map keys, non-canonical integers, blob `> 64 MiB`, and nesting depth `> 64`. All `BLAKE3` digests are raw 32-byte `bstr`.

| Tag / Bundle | Exact `Tuple-CBOR` Schema | Domain Hash Preimage |
| :--- | :--- | :--- |
| **`0xB6` `"Er"`** (Ruleset) | `["Er", fmt_ver(u32), lang_epoch(u32), [[rule_id, class("S"\|"R"\|"P"), hash_part, guards_mask(u32), cost_hint(u32)], ...]]` *(sorted by `rule_id`)* | `BLAKE3-256(0xB6 \|\| cbor(er))` |
| **`0xB7` `"Et"`** (Trace) | `["Et", fmt_ver, lang_epoch, node_id, ruleset_b3, a1, a2, old_a3, new_a3, fp_mode(0\|1), tier_ceil(1\|2), iters(u32), enodes(u32), applied_rules[], trace_root_b3]` | `BLAKE3-256(0xB7 \|\| cbor(et))` |
| **`0xB8` `"Ep"`** (Proposal) | `["Ep", fmt_ver, lang_epoch, node_id, ruleset_b3, old_a1, prop_a1, old_a2, prop_a2, reason_code, suggested_aion_bstr]` | `BLAKE3-256(0xB8 \|\| cbor(ep))` |

- **`guards_mask` (`u32`, `b0..b22`):** `b0=OV_WRAP`, `b1=IMMUT_LET`, `b2=SYM_CONST_SLOT`, `b3=PURE_DROPPED`, `b4=NON_NAN_BITS`, `b5=DOM_BOUNDS`, `b6=NO_CTRL_FLOW`, `b7=FFI_ESCAPE`, `b8=TIER_LE`, `b9=FP_REASSOC`, `b10=TIER_1`, `b11=FINITE_NON_NAN`, `b12=DISJOINT_SLICE`, `b13=EFF_SUBSET`, `b14=EQ_A2`, `b15=NOT_IN_PURE_SPEC`, `b16=NO_TRAP`, `b17=NO_LOOP_CARRIED`, `b18=UNROLL_LE_16`, `b19=IMMUT_SRC_Y`, `b20=MASKED_ASSERT`, `b21=LAYOUT_OWNED_OR_GS`, `b22=NON_ZERO_DIV`. (`Class R` rules require `(mask & 0x000E00) == 0x000E00`; every `EG-01..EG-16` entry in `0xB6` MUST carry the exact mask shown in §3.1/§3.2; `EG-11` total `bool` & `EG-16` proposal-only carry `0x000000`.)
- **Cross-Platform Safe Open (`SafeRelPath`, `RFC-011` §1.2):** `.aib` bundles MUST pass `SafeRelPath` (`1..256` B, no `.`/`..`/leading `/`/`\`) and open via **Linux/POSIX** `openat2(O_NOFOLLOW | O_CLOEXEC, RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` + `fstat(S_ISREG && st_nlink == 1, mode <= 0600)` or **Windows** `CreateFileW(FILE_FLAG_OPEN_REPARSE_POINT)` + `GetFileInformationByHandle(nNumberOfLinks == 1)`. Secrets, env vars, and host absolute paths are prohibited in all bundles and traces.
- **Idiom DB Linkage (`SPEC-IDIOM-DB-SCHEMA`):** Rewritten nodes that pass `0xB1`/`0xB2` re-ingest under fresh `(lang_epoch, 0xA1..0xA3, 0xB1/0xB2, 0xF5)`, recording `0xB7` as optional sidecar provenance. Epoch-1 idioms remain `stale_epoch` until re-verified.

### 6.2 `B2-obj` MCP Tool Contract (`modernize_node`) & Role ACLs
- **Tool:** `modernize_node` (read-only preview by default; `apply=true` restricted to `Silicon Specialist` for `0xA3`-only `Class S`/`R` outputs passing §5.2). `Adversarial Breaker` is strictly read-only. `Class P` `"Ep"` proposals route exclusively to `Architect`.
- **MCP `json_schema` (Draft 2020-12 Fast Path, `RFC-011` §2.2):** Closed `object` with `additionalProperties: false`, zero `prefixItems`, unconstrained `{"type":"string"}` for `k`, `node_id`, `ruleset_b3`, `status`, `applied_rules[]`, `old_a3`, `new_a3`, `trace_b3`; regex/hex/epoch/ACL checks run post-parse in `aion-ir`.

---

## 7. Contract 9 Diagnostics (`10` Closed Codes, `<= 250` UTF-8 B)

All diagnostics emit single-line canonical JSON (`{error_code, node_id, violated_clause_idx, minimal_counterexample_inputs, suggested_ast_repair_op}`), `encode_bytelit`-redacting counterexample values (`<= 24` UTF-8 B) with `SPEC-002` §6 4-step UTF-8 byte-safe trimming. Every `suggested_ast_repair_op` is enum-closed at **`<= 16` UTF-8 B**:

| `error_code` | `clause` | `suggested_ast_repair_op` (`<=16 B`) | Trigger & Action |
| :--- | :---: | :--- | :--- |
| `EGGLOG_SAT_LIMIT_EXCEEDED` | `0` | `keep_orig_ast` | `>16` iters, `>65,536` e-nodes, `>262,144` firings, or `>500 ms`; keep original AST |
| `EGGLOG_FP_STRICT_BLOCKED` | `1` | `keep_fp_strict` | `Class R` rule attempted under `:fp :strict`; blocked |
| `EGGLOG_TIER2_REASSOC_BLOCKED` | `2` | `force_tier2_t` | `Class R` rule attempted on `tier_ceil == T2` or missing `FiniteNonNan`; blocked |
| `EGGLOG_CONTRACT_MUTATION_DENIED` | `0` | `emit_ep_prop` | Rule attempted to alter `0xA1`/`0xA2`; emit `0xB8` `"Ep"` instead |
| `EGGLOG_EFFECT_ESCALATION` | `3` | `drop_rule_eff` | Candidate `effects` exceed caller; reject candidate |
| `EGGLOG_FOR_LANES_CTRL_FLOW` | `4` | `skip_vec_lift` | `EG-08` target contains `return`/`break`/`continue`/`?` or nested loop |
| `EGGLOG_BOUNDS_DROP_DENIED` | `5` | `keep_ingress` | `EG-07` moved/dropped dominating `DomIngressBounds` check |
| `EGGLOG_CONST_SLOT_FOLDED` | `6` | `keep_sym_slot` | Attempted constant-fold of `SymConstSlot` to `default_val` |
| `EGGLOG_EXTRACT_DEPTH_CAP` | `7` | `lower_depth_64` | Extracted AST exceeds `depth <= 64` or `tokens <= 2048` |
| `EGGLOG_TRACE_HASH_MISMATCH` | `8` | `recompute_0xb7` | `0xB6`/`0xB7`/`0xB8` digest or canonical CBOR check failed |

---

## 8. Live Verification Evidence & Remaining `v0.5.0` Exit Gates

### 8.1 Measured Container Evidence (`/tmp/verify_spec_egglog.py`)
| Verification Check | Tool / Constraint | Measured Result |
| :--- | :--- | :--- |
| **`0xB6` `"Er"` Ruleset Bundle** (`16` rules, `b0..b22`) | `cbor2 6.3.0` (`canonical=True`), `blake3 1.0.12` | `300 B`, `0xB6=46026278a318`; clearing `NO_TRAP`/`IMMUT_SRC_Y`/`NO_LOOP_CARRIED` flips digest |
| **`0xB7` `"Et"` Trace / `0xB8` `"Ep"` Proposal** | `cbor2 6.3.0`, `blake3 1.0.12` | `Et=237 B` (`505408588b25`), `Ep=260 B` (`937a6f39f618`); 3 distinct digests |
| **Guard-Checked EqSat & Total-Order Extract** | Python prototype (forward vs reversed order) | `EG-01`/`EG-05` reject trapping or impure drops; `EG-03` rejects mutable/shadowed `y`; `EG-08` rejects missing `NoCtrlFlow`/`DisjointSlice`/`NoLoopCarried`/`EffSubset`/`MaskedAssert`/`InternalLayoutOrGS`; `EG-12` blocked on `Strict`/`T2`/`!finite`, fires only `Reassoc+T1+finite` (`pool=2`); `EG-02` `wrap` only; `EG-06` blocked on `NanBitsObserved`; tie-break order-independent |
| **Contract 9 Diagnostics (`10/10`)** | Canonical UTF-8 JSON bytes | Max **`218 B <= 250 B`**; all `repair_op <= 16 B` |
| **`B2-obj` MCP `modernize_node` `json_schema`** | `llguidance 1.11.0`, `LLTokenizer("byte")` (`389` tok) | `compile=0.45 ms`, **`p50=0.57 µs`, `p95=3.93 µs`, `p99=8.30 µs`** (`<=100 µs/tok`) |
| **`ESBMC` `EG-02` `wrap` (positive)** | `ESBMC 8.9.0` / `bitwuzla`, `prlimit 8 GiB`, `--overflow-check` | **`VERIFIED`** (`439.1 ms` cold CLI) — `x*4u == x<<2u` |
| **`ESBMC` `EG-02` `uov` (negative)** | `--overflow-check --unsigned-overflow-check` | **`FAILED`** (`435.6 ms`) — `arithmetic overflow on mul` |
| **`ESBMC` `EG-06` non-`NaN` (positive)** | `--floatbv`, `!isnan(x)` | **`VERIFIED`** (`515.0 ms`) — bit-exact incl. `±0.0`, subnormals, `±Inf` |
| **`ESBMC` `EG-06` raw `NaN` payload (negative)** | `--floatbv`, unrestricted `float` | **`FAILED`** (`459.8 ms`) — proves `!NanBitsObserved` guard mandatory |
| **`ESBMC` Forbidden `fadd(x,+0.0)->x`** | `--floatbv`, `x = -0.0f` | **`FAILED`** (`438.8 ms`) — `-0.0 + +0.0 == +0.0` |
| **`ESBMC` `EG-12` `fmaf != a*b+c` witness** | `--floatbv`, `a=1+2^-23, b=1-2^-23, c=-1` | **`FAILED`** (`504.3 ms`); `clang`: `fmaf=-1.421e-14` vs `0.0` (`eq=0`) |

*(Note: `ESBMC` wall times above are cold CLI single-file runs including Clang/GOTO frontend `~403–541 ms`; Stage B `.goto` solving sits within Contract 6's `300 ms` budget per `RFC-003` §3.2. `llguidance` `LLTokenizer("byte")` is a smoke measurement; real 128K BPE gating remains an open exit gate below.)*

### 8.2 Remaining `v0.5.0` Exit Gates & Cross-Doc Notes
- **Cross-Doc Registration (Upon `/approve`):** Register **`0xB6..0xB8`** and `Tuple-CBOR` tags **`"Er"`**, **`"Et"`**, **`"Ep"`** in `docs/00_MASTER_CONTRACTS.md` / `SPEC-001` §11 (`SPEC-IDIOM-DB-SCHEMA` already reserves `0xF5`/`0xFD`).
- **Open Implementation Gates (`Macro-Phase B`):** (1) Integrate Rust `egglog` crate inside `crates/aion-verify` (`egglog` binary absent in Phase-A container) with `EG-01..EG-16` & `0xB6..0xB8` emitter; (2) 25+ seeded loops/fusions benchmark under `prlimit 4 GiB / 500 ms` confirming `0` `:fp :strict` unsound rewrites & `0` Tier-2 `[[assume]]`; (3) persistent `.goto` `ESBMC` worker (`<= 300 ms`/node); (4) real `o200k_base`/`cl100k_base`/`Llama-3`/`Qwen` `B2-obj` `modernize_node` latency check (`p99 <= 100 µs/tok`); (5) `10k`-AST `proptest` determinism check across reversed rule insertion orders.
