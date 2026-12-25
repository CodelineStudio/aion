# RFC-010: Complete Language Syntax, Zero-Significant-Whitespace Law & Machine-Executable Grammar

**Status:** Phase-A Normative Spec (`pipeline:rfc`, `semver:major`, `milestone:v0.1`, Round 2) — requires human `/approve` from `kuncarous`.
**Crates:** `crates/aion-ir` (parser/printer/validator), `crates/aion-mcp` (role `llguidance` masks), `crates/aion-codegen-cpu`/`accel` (`.aion` views).
**Contracts:** 1–3, 5–7, 9–11 | **Unites:** `RFC-001`, `SPEC-001`, `SPEC-002` | **Epoch:** `lang_epoch = 1` | **Verifier:** `/tmp/verify_rfc010.py`

> **Supersession Notice:** `RFC-011` supersedes the primary on-disk format defined here with **`C1t_cc` braced `.aion`** + **`B2-obj`** (MCP `json_schema`) + **`.aib`** (`Tuple-CBOR`) + **`ByteLit`** (**11** top-level kinds, **28** expr/atom tags, **68** `RESERVED_CONTRACT_KEYS`).

## 1. Zero-Significant-Whitespace Lexical Law, Wire Encoding & Fail-Closed Diagnostics
### 1.1 Mathematical Proof & All-Projection Balanced-Delimiter Mandate
Let $L_{\text{ws}}$ encode block nesting via leading space/tab count $c(i)$ (`INDENT`/`DEDENT` stack $S$). Then: (1) **$L_{\text{ws}} \notin \text{CFG}$** — `DEDENT` needs unbounded stack comparison $c(i)<\text{top}(S)$, so any 1-space slip yields a *different valid parse tree* (silent scope hijack). (2) **Non-injective:** `\t` vs $k$ spaces break canonical uniqueness ($\phi(x)=\phi(y)\nRightarrow x=y$) and `BLAKE3` identity. (3) **Masking regression:** arbitrary whitespace counters block static `llguidance` fast-forward. (4) **Balanced-delimiter theorem:** using $D=\{\texttt{\{\}},\texttt{[]},\texttt{()}\}$ with $\delta(s)=\#_{\text{open}}-\#_{\text{close}}$ (outside strings/comments), every scope is strictly context-free ($\delta(\text{EOF})=0$, $\delta(p)\ge 0$) and whitespace-invariant: $\text{parse}(w_0 x_1 w_1\dots x_n w_n)\equiv\text{parse}(x_1\dots x_n)$ for $w_i\in\{\text{' '},\text{'\textbackslash n'}\}^+$.
**Universal Mandate:** Significant whitespace, indentation sensitivity, and tabs (`0x09`) are **banned across ALL human projections** (`.aion` Braced, `S-Expr`, `C++23`, `Rust`, `RFC-004`/`SPEC-002` §8); every scope uses balanced `{}`/`[]`/`()`.

### 1.2 Encoding, Line Ending, Surrogate, Escape, Identifier, Numeric & Comment Laws
| Lexical Rule | Canonical Wire (`.ain` / `.aic` / `.aim`) | Human Braced View (`.aion`, Non-Canonical) |
| :--- | :--- | :--- |
| **Encoding / LF** | Strict UTF-8 (no BOM `0xEFBBBF`, overlongs, raw surrogates `0xED 0xA0..BF`); **LF (`0x0A`) only**; `.ain`=1 line+LF; `.aic` (asc `id`)/`.aim` $\ge 1$ lines+LF | Same UTF-8/surrogate bans; **LF (`0x0A`) only** (CRLF/CR rejected or normalized by `ingest_human_diff`) |
| **Whitespace** | **ZERO** inter-token ws, tabs (`0x09`), blank lines; compact `(",",":")`; `ensure_ascii=False` | Spaces/LF free outside literals; **tabs (`0x09`) banned**; ws never affects scope |
| **Strings / Escapes** | RFC 8259 minimal; `ShortStr` (`0..160` **UTF-8 B**): ONLY `\"`, `\\`. **Ban** `\/`, `\u0041`, uppercase `\u`, raw/esc NUL (`0x00`/`\u0000`), C0/C1 (`0x00..1F`,`0x7F..9F`, incl. `\b\f\n\r\t`), `\uD800..\uDFFF`, bidi (`U+202A..202E`,`U+2066..2069`) | **Identical `ShortStr` law** (no `\n`/`\t` escapes; AION has no non-`ShortStr` string literal type) |
| **IDs / Paths** | `Ident`: `\A[a-zA-Z_][a-zA-Z0-9_]*(\.[a-zA-Z_][a-zA-Z0-9_]*)*\Z` (`1..128` B); `CSymbol`: `\A[a-zA-Z_][a-zA-Z0-9_]*\Z` (`1..128` B); `NsKey`: `\A[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){1,}\Z` (`3..64` B); `SafeRelPath`: POSIX `1..256` B, no `.`/`..` seg, leading `/`, `\`, NUL (`O_NOFOLLOW`, `RESOLVE_BENEATH`, no symlink/hardlink) | Identical regexes; reserved keywords banned as unescaped bindings (§2.2) |
| **Numerics / `FpConst`** | `jint`: minimal base-10, no `+`/leading zero/`-0`, arbitrary precision. `jfloat`: Ryū shortest w/ `.` or lowercase `e`, no `-0.0`/`NaN`/`±Inf`/overflow/`e+`/trail-zero/exp-lead-zero. Special floats: `{"bits":"0x<hex>","k":"FpConst","t":"f16\|bf16\|f32\|f64"}` (`4/4/8/16` lowercase hex) | Same decimal/hex rules; `FpConst` written `@fp(f32, 0x80000000)` (no bare `NaN`/`Inf`) |
| **Comments / Objects** | **ZERO comments**; `additionalProperties:false`; dup keys rejected (`DUPLICATE_KEY`); **JSONL key sort = UTF-8 code-point order**; pre-DOM `<=32 KiB`, depth `<=64`, tokens `<=2048` (target `150..400`) | `//` to LF & **non-nested** `/* */` (unclosed=err), dropped pre-AST; trailing `,` allowed & dropped |

### 1.3 Fail-Closed Diagnostics (`<= 250 B`), Truncation Order & `:reassociative` Gating
Every failure emits canonical Contract 9 JSON **`<= 250` UTF-8 B** (`<= 250` tok under byte-fallback): `{error_code, node_id, violated_clause_idx, minimal_counterexample_inputs, suggested_ast_repair_op}`. `UNSUPPORTED_LANG_EPOCH` (`0`, non-int, `>current`) adds `found_epoch` (`"<non_int>"` if non-int) and `supported_epoch_range:[1,current]`. **4-step deterministic trim** (initial caps: `node_id<=32B`, `repair<=32B`, `counterexample<=2` keys/`24B` vals): **(1)** clear `counterexample={}`; **(2)** `node_id<=16B`; **(3)** `repair<=16B`; **(4)** `node_id<=8B` + drop extra keys (assert `len<=250B`). Key codes: `NON_CANONICAL_WIRE`, `DUPLICATE_KEY`, `NON_FINITE_FLOAT`, `AST_DEPTH_EXCEEDED`, `NODE_BYTES_EXCEEDED`, `NODE_TOKENS_EXCEEDED`, `UNSUPPORTED_LANG_EPOCH`, `EXT_*`, `UNKNOWN_BODY_EXT`/`CONTRACT_EXT`, `DEPRECATED_SYMBOL`, `TOMBSTONED_SYMBOL`, `ERR_EPOCH_MISMATCH(7)`, `EPOCH_SKEW_REJECTED`, `MIN_READER_EPOCH_VIOLATION`, `GRAMMAR_HASH_MISMATCH`, `GRAMMAR_RETIRE_TIMEOUT`.
**`:reassociative` law (Contracts 3/6):** `"strict"|"reassociative"` only on `FnNode`/`MiniModelNode`; strict-only role masks (`scalar_oracle`, Tier-2 `:fuzz-sanitized`) restrict `fp_mode` to `"\"strict\""`. Post-parse `aion-ir` rejects `"fast"`, unproved `"reassociative"` (needs Tier-1 `0xB1` finite non-NaN proof), `scalar_oracle` lacking `:fp :strict` or `effects==["pure"]` (forbids tree `reduce_*`/contraction), and any nonzero `fp_reassoc_max_ulp`/`variants[].max_ulp` under `"strict"` **or Tier-2 `:fuzz-sanitized`**.

## 2. Layered Syntaxes, Hashing Partitions, 4-Slot Ext & Bijective `.aion` Grammar
- **Layer 1 (`.ain`/`.aic`/`.aim`):** Canonical single-line sorted-key RFC 8259 JSONL; sole source of truth & `llguidance` target. **Key-sorting law:** JSONL uses **UTF-8 code-point order**; **RFC 8949 §4.2 canonical CBOR** uses **encoded byte length first, then byte order** (`cbor2.dumps(..., canonical=True)`).
- **Layer 2 (`.aion` Braced / `S-Expr` / `C++23` / `Rust`):** Non-canonical read-only views (zero significant ws, no tabs, balanced `{}`/`[]`/`()`); edits re-enter solely via `ingest_human_diff` (Contract 7).

### 2.1 Hash Partitions (`0xA1..0xA4`), Receipts (`0xB1..0xB5`) & 4-Slot Extension Envelope
| Tag | Encoding | Included Fields / Formula (absent keys omitted; `BLAKE3-256`) | ACL / Mutation / Receipt Rule |
| :---: | :---: | :--- | :--- |
| `0xA1` | **CBOR** | `contract_hash`: `lang_epoch,k,id,inputs,outputs,requires,ensures,effects,fp,abi,lib_id,semver,symbol,trampoline,mxcsr_guard,vzeroupper,fields,align,endian,tag_type,variants(Enum),runtime_layout,runtime_struct,trunc_bounds,exhaustive,model_hash,quant,imports,exports,nodes,aim_ref,runtime,contract_ext` | `contract_ext` (all 7): **`human`/`architect` only**; unknown fails closed (`UNKNOWN_CONTRACT_EXT`); invalidates `0xB1`/`0xB2` |
| `0xA2` | **CBOR** | `oracle_hash`: `{"scalar_oracle":expr}` (or `{}` if absent; mandatory if `variants` non-empty or `quant!="none"`) | `architect` only; immutable for `specialist`/`breaker` |
| `0xA3` | **CBOR** | `body_hash`: `{"body":expr,"variants":VariantEntry[],"body_ext":map}` + `ExternCppNode.{drop_fn,rtld}` | `body_ext`: **callables only** (`EXT_SLOT_FORBIDDEN_FOR_KIND` on non-callables); unknown needs `<ns>.fallback:"ignore_hint"` matching outer `<ns>`; invalidates `0xB1`/`0xB2` |
| `0xA4` | **CBOR** | `policy_hash`: `latency_budget_us,padding,policy,policy_ext` | `policy_ext` (all 7): preserve-and-ignore; **never alters `fp_reassoc_max_ulp`/`max_ulp`/rounding/finiteness** |
| `adv` | — | `intent`, `provenance`, `ext` (all 7 kinds; preserve-and-ignore; excluded from all 4 hashes) | `breaker` is **strictly RO** on all target `.ain` nodes |
| `0xB1` | **Raw bin** | Tier-1 `:smt-proved`: `BLAKE3(0xB1\|\|contract_hash\|\|body_hash\|\|u32_le(fp_reassoc_max_ulp)\|\|verifier_version)` | Closes `0xA4` ULP bypass (reconciles Master Contract 6) |
| `0xB2` | **Raw bin** | Tier-2 `:fuzz-sanitized`: `BLAKE3(0xB2\|\|contract_hash\|\|oracle_hash\|\|body_hash\|\|verifier_version)` | `>=100k` differential fuzz; zero unproved `[[assume]]` |
| `0xB3` | **Raw bin** | Chained upgrade: `BLAKE3(0xB3\|\|u32_le(k)\|\|u32_le(k+1)\|\|prev\|\|old_A1\|\|new_A1\|\|old_A2\|\|new_A2\|\|old_A3\|\|new_A3\|\|B5)` | Verified hop-by-hop in `.aim` cross-epoch link |
| `0xB4`/`0xB5` | **CBOR** | `0xB4`: full-node `AutoUpgrade` cycle-detect state; `0xB5`: canonical `rule_defs` (`ruleset_hash`) | Aborts cycles (`AUTOUPGRADE_CYCLE_DETECTED`) |

**4-Slot Caps (`SPEC-002` §2):** `ExtVal:=jfloat|jint|jbool|ShortStr|ExtVal[]|map<NsKey,ExtVal>` (**no `null`**); `<=8` keys/map, `<=16` elems/arr, depth `<=4` (root=1), `<=1024 B`/slot value, `<=2048 B` aggregate; `aion.*` reserved (`EXT_RESERVED_NAMESPACE`; staging `aion.deterministic_nan` on `FnNode`/`MiniModelNode`, `aion.abi_min_align` on `Struct`/`FnNode`/`ExternCppNode`); **50-key `RESERVED_CONTRACT_KEYS` all-segment shadow ban** in `ext`/`policy_ext`/`body_ext` (`EXT_CONTRACT_TAMPER`): `{abi,aim_ref,align,body_ext,body_hash,contract_ext,contract_hash,drop_fn,effects,endian,ensures,exhaustive,exports,ext,fields,fp,fp_reassoc_max_ulp,id,imports,inputs,k,lang_epoch,latency_budget_us,lib_id,max_ulp,model_hash,mxcsr_guard,nan_mode,nodes,oracle_hash,outputs,padding,policy,policy_ext,policy_hash,quant,requires,rtld,runtime,runtime_layout,runtime_struct,scalar_oracle,semver,symbol,tag_type,trampoline,trunc_bounds,unroll,variants,vzeroupper}`.

### 2.2 Bijective `.aion` Surface (18 Primitives, 10 Atoms, 14 Types, 10 Patterns) & Formal EBNF
**Annotations:** `@epoch(1)` `@intent("...")` `@provenance(author, epoch, "tool")` `@effects(pure | ...)` `@latency(us)` `@requires(e)` `@ensures(e)` `@policy(k=v,)` `@oracle{e}` `@variant(target, layout, max_ulp, lanes, entry="s"?, cal=probed?, flags=["..."]?){e}` `@ext{ns.k=v,}` `@policy_ext{ns.k=v,}` `@body_ext{ns.k=v,}` `@contract_ext{ns.k=v,}` (`@body_ext` callable-only; nested `{}`/`[]`; dup keys rejected).
**Disambiguation Law:** In expression context, `a.b.c` ALWAYS parses as `Field(Field(Ref("a"),"b"),"c")`. Dotted module/node IDs in expression position use `@ref("a.b.c")`; declarations/callees/types take `Ident`; `::` unambiguously splits `Enum::Variant` (`dsp.Mode::Gain(x)` = `Enum:"dsp.Mode"`, `Variant:"Gain"`). **Reserved keywords (banned as unescaped bindings):** `mix struct storage enum fn extern model let mut if else match for for_lanes in step unroll lanes tail slice alu simd lib trampoline drop rtld mxcsr_guard vzeroupper hash quant runtime align layout pad endian bounds exhaustive true false unit Some None Ok Err ResidencyTag OpaqueCtx`.

| # | Primitive (`k`) | Bijective `.aion` Surface (Balanced `{}`/`[]`/`()`, Explicit `;`) | # | Primitive (`k`) | Bijective `.aion` Surface |
| :-: | :--- | :--- | :-: | :--- | :--- |
| 1 | `ModuleMix` | `mix id { imports [a]; exports [b]; nodes [c]; aim_ref "h"?; }` | 10 | `If` | `if (c) { t } else { e }` (omit `else` iff `unit`) |
| 2 | `Struct` | `struct id align(64) layout(AoSoA-8) pad(64)? { f: T, }` | 11 | `Match` | `match (s) { pat => { body }, }` |
| 3 | `StorageSchema` | `storage id endian(le) runtime(S)? { f: f16 @bits(0,16) bounds(f16(-1.0)..f16(1.0))?, }` | 12 | `ForRange` | `for (i in lo..hi step(s)? unroll(4)?) { body }` |
| 4 | `Enum` | `enum id : u8 exhaustive(true)? { Off=0, Gain(f32)=1, }` | 13 | `ForLanes` | `for_lanes (v, mask=m? in tile, lanes=8, tail=mask?) { body }` |
| 5 | `FnNode` | `@fp(strict) fn id(p: T) -> out: R { stmt; tail }` | 14 | `Call` | `callee(a0, a1,)[-> RetT]?` |
| 6 | `ExternCppNode` | `extern "AionAbiV1" lib(id,"^1.2") sym("c") trampoline(noexcept_catch_status) drop(ctx,"d")? rtld(local_now)? mxcsr_guard(true)? vzeroupper(true)? fn id(p: AbiT) -> out: AbiR;` | 15 | `Field` | `base.name` (left-assoc postfix `.`) |
| 7 | `MiniModelNode` | `@fp(strict) model id hash("h") quant(fp16) runtime(iree_cuda_sm120) (p: T) -> out: R;` | 16 | `SliceView` | `slice(base, off, len, mut=true)[: ElemT]?` |
| 8 | `Let` | `let [mut] x: T = val; rest` (`;` mandatory; `in`=block tail) | 17 | `ScalarAlu` | `alu.<op><T>(a0,)[overflow=trap,rounding=rn]?` (sugar: type-directed infix) |
| 9 | `SetMut` | `t[.f][\[i\]][@order(field_index\|index_field)] = val; rest` (`;` req) | 18 | `SimdLaneOp` | `simd.<op><T,L>(a0,)[mask=m,imm=[0],dst=Td,overflow=trap,rounding=rn]?` |

- **Atoms (10):** `unit`, `name`/`@ref("a.b")`, `T(v)` (`f32(1.0)`), `@fp(T,0x<hex>)`, `Array<T,N>[e,]`, `T{f:v,}`, `E::V(p?)`, `Option<T>::Some(v)`/`Option<T>::None`, `Result<O,E>::Ok(v)`/`Result<O,E>::Err(v)`, `ResidencyTag::HostAoSoA`. **Types (14):** `u8..64`,`i8..64`,`f16`,`bf16`,`f32`,`f64`,`bool`,`unit`,`ResidencyTag`,`id`,`Handle<T>`,`Slice<T>`,`SliceMut<T>`,`Array<T,N>`,`Batch<S,N>`,`Vec<S,L>`,`Result<O,E>`,`Option<T>`,`DiskSpan<Sch,N>` (`OpaqueCtx` = `ExternCppNode` `drop_fn.ctx_param` only; `Tuple` banned). **Patterns (10):** `x`, `_`, `T(v)`/`@fp(...)`, `lo..=hi`/`lo..hi`, `p0|p1`, `E::V(p?)`, `Some(p)`/`None`, `Ok(p)`/`Err(p)`, `ResidencyTag::ColdDisk`, `S{f:p,}`.
```ebnf
Decl   := Annot* (MixDecl | StructDecl | StorageDecl | EnumDecl | FnDecl | ExternDecl | ModelDecl)
Block  := "{" Stmt* Expr "}" ;  Stmt := LetStmt | SetMutStmt ;  LetStmt := "let" "mut"? Ident ":" Type "=" Expr ";"
SetMut := Ident ("." Ident ("[" Expr "]" "@order(" ("field_index"|"index_field") ")")? | "[" Expr "]" ("." Ident "@order(" ("field_index"|"index_field") ")")?)? "=" Expr ";"
Expr   := IfE | MatchE | ForE | ForLanesE | LogicOr ;  LogicOr := LogicAnd ("||" LogicAnd)* ;  LogicAnd := Cmp ("&&" Cmp)*
Cmp    := Add (("<"|"<="|">"|">="|"=="|"!=") Add)? ;  Add := Mul (("+"|"-") Mul)* ;  Mul := Unary (("*"|"/"|"%") Unary)*
Unary  := ("-"|"!") Unary | Postfix ;  Postfix := Primary ("." Ident | "(" ArgList? ")")* ;  // infix: type-directed, no auto-FMA; bitwise/shift need () or alu.*
```
*(Precedence: `()`/`.f`/`call()` > unary `-`/`!` > `* / %` > `+ -` > `< <= > >= == !=` > `&&` > `||`. `Primary` = literals, `alu.*`, `simd.*`, `slice(...)`, `@ref("...")`, `Ident`, `Block`, `"(" Expr ")"`.)*

## 3. Complete `llguidance` Lark Grammar (`lang_epoch = 1`: `.ain`, `.aic`, `.aim`)
Covers **all** 7 `.ain` nodes (framed by trailing `"\n"` in `start:`), `.aic` (`aic_file`), `.aim` (`aim_file`: `AionManifest` + `AionDep` w/ `SafeRelPath` & exact `load_isolation`<->`rtld_flags` pairs), 11 stmt/exprs, 10 atoms, 14 `Type`s (`nonunit_ty` bans `unit`/`OpaqueCtx` in `Struct`/`Handle`/`Slice`/`SliceMut`/`Array`; `abi_ty` bans `OpaqueCtx` & nested `Slice<Slice>`), 10 patterns, 20 sorted `Policy` keys (exact `SPEC-001` §8 bounds), `u32::MAX` `pos_int`/`nonneg_int`, exact `effects_pure`/`effects`/`effects_ffi` sorted/unique/`pure`-exclusive CFG, 4 closed `rtld_set` pairs, 104 `ScalarAlu` + 105 `SimdLaneOp` ops, 12 targets/flags, 7 layouts, tightened `jint`/`jfloat`/`semver`, and recursive `ext_map`. **Explicit Post-Parse `aion-ir` Enforcement Checklist** (all checks outside CFG): UTF-8/BOM/CESU-8/CRLF/dup-key; `len(id)<=128B`, `len(csym)<=128B`, `len(intent|ShortStr)<=160` UTF-8 B, `len(ns_key)<=64B`, `len(safe_rel_path)<=256B`, `u64_int<=u64::MAX`; `AST depth<=64`, `tokens<=2048`, `line<=32 KiB`, `sizeof<=64 MiB`, recursion `<=32`; `jfloat` Ryū shortest + finite range (rejects `1e999`, `0.0000001`); `semver` contradictory range check; `ext` sorted/unique `ns_key`, `<=8` keys/map, `<=16` arr elems, depth `<=4`, `<=1024B`/slot, `<=2048B` total, no `null`, `aion.*` reservation, 50-key `RESERVED_CONTRACT_KEYS` ban, matching `<ns>.fallback:"ignore_hint"`, `ext` write ACLs; `Policy.numa_node` iff `hwloc_pin=="numa"`; `fp=="strict"` or Tier-2 => `fp_reassoc_max_ulp==max_ulp==0`; `variants` non-empty (or `quant!="none"`) => pure `:strict` `scalar_oracle`; `SimdLaneOp.vbitcast` `dst_type` iff + `bitwidth` eq; `ScalarAlu` `overflow` banned on float ops; `ForLanes.mask_var` iff `tail=="mask"`; `ModuleMix`/`capsules`/`extern_libs`/`AionDep`/`backend_flags`/`trunc_bounds` sorted unique; `.aic` ascending `id`; `Struct` non-empty/no unsized cycle/field order; `StorageSchema` non-overlapping bits & `trunc_bounds` `wire_type` (`lit_e` cannot encode `-0.0`/`±Inf`/subnormals — `SPEC-001` §2.2 edge); `drop_fn.ctx_param` matches `OpaqueCtx` input; `ExternCppNode` `rtld` subset of `.aim`; Tier-1 `0xB1` proof gate for `:reassociative`; `O_NOFOLLOW`/`RESOLVE_BENEATH`/no-symlink/no-hardlink manifest opens.
```lark
start: ain_node "\n"
ain_node: module_node | struct_node | storage_node | enum_node | fn_node | extern_node | model_node
aic_file: (ain_node "\n")+
aim_file: manifest_node "\n" (dep_node "\n")*
module_node: "{" ("\"aim_ref\":" hex32 ",")? ("\"contract_ext\":" ext_map ",")? "\"effects\":" effects_pure ",\"exports\":" ident_arr (",\"ext\":" ext_map)? ",\"id\":" ident ",\"imports\":" ident_arr ",\"intent\":" short_str ",\"k\":\"ModuleMix\",\"lang_epoch\":1" (",\"latency_budget_us\":" pos_int)? ",\"nodes\":" ident_arr (",\"policy_ext\":" ext_map)? ",\"provenance\":" prov "}"
struct_node: "{" "\"align\":" align_val (",\"contract_ext\":" ext_map)? ",\"effects\":" effects_pure (",\"ext\":" ext_map)? ",\"fields\":[" nu_param ("," nu_param)* "],\"id\":" ident ",\"intent\":" short_str ",\"k\":\"Struct\",\"lang_epoch\":1" (",\"latency_budget_us\":" pos_int)? (",\"padding\":" pad_val)? (",\"policy_ext\":" ext_map)? ",\"provenance\":" prov (",\"runtime_layout\":" layout)? "}"
storage_node: "{" ("\"contract_ext\":" ext_map ",")? "\"effects\":" effects_pure ",\"endian\":" ("\"le\"" | "\"be\"") (",\"ext\":" ext_map)? ",\"fields\":[" s_field ("," s_field)* "],\"id\":" ident ",\"intent\":" short_str ",\"k\":\"StorageSchema\",\"lang_epoch\":1" (",\"latency_budget_us\":" pos_int)? (",\"policy_ext\":" ext_map)? ",\"provenance\":" prov (",\"runtime_struct\":" ident)? (",\"trunc_bounds\":[" (t_bound ("," t_bound)*)? "]")? "}"
enum_node: "{" ("\"contract_ext\":" ext_map ",")? "\"effects\":" effects_pure (",\"exhaustive\":" jbool)? (",\"ext\":" ext_map)? ",\"id\":" ident ",\"intent\":" short_str ",\"k\":\"Enum\",\"lang_epoch\":1" (",\"latency_budget_us\":" pos_int)? (",\"policy_ext\":" ext_map)? ",\"provenance\":" prov ",\"tag_type\":" int_t ",\"variants\":[" e_var ("," e_var)* "]}"
fn_node: "{" "\"body\":" expr (",\"body_ext\":" ext_map)? (",\"contract_ext\":" ext_map)? ",\"effects\":" effects (",\"ensures\":" expr_arr)? (",\"ext\":" ext_map)? ",\"fp\":" fp_mode ",\"id\":" ident ",\"inputs\":" params ",\"intent\":" short_str ",\"k\":\"FnNode\",\"lang_epoch\":1" (",\"latency_budget_us\":" pos_int)? ",\"outputs\":" param_one (",\"policy\":" policy)? (",\"policy_ext\":" ext_map)? ",\"provenance\":" prov (",\"requires\":" expr_arr)? (",\"scalar_oracle\":" expr)? (",\"variants\":" fn_variants)? "}"
extern_node: "{" "\"abi\":\"AionAbiV1\"" (",\"body_ext\":" ext_map)? (",\"contract_ext\":" ext_map)? (",\"drop_fn\":{\"ctx_param\":" ident ",\"symbol\":" csym "}")? ",\"effects\":" effects_ffi (",\"ext\":" ext_map)? ",\"id\":" ident ",\"inputs\":[" (abi_param ("," abi_param)*)? "],\"intent\":" short_str ",\"k\":\"ExternCppNode\",\"lang_epoch\":1" (",\"latency_budget_us\":" pos_int)? ",\"lib_id\":" ident (",\"mxcsr_guard\":" jbool)? ",\"outputs\":[{\"name\":" ident ",\"type\":" ("\"unit\"" | abi_ty) "}]" (",\"policy\":" policy)? (",\"policy_ext\":" ext_map)? ",\"provenance\":" prov (",\"rtld\":" rtld_set)? ",\"semver\":" semver ",\"symbol\":" csym ",\"trampoline\":\"noexcept_catch_status\"" (",\"vzeroupper\":" jbool)? "}"
model_node: "{" ("\"body_ext\":" ext_map ",")? ("\"contract_ext\":" ext_map ",")? "\"effects\":" effects (",\"ensures\":" expr_arr)? (",\"ext\":" ext_map)? ",\"fp\":" fp_mode ",\"id\":" ident ",\"inputs\":" params ",\"intent\":" short_str ",\"k\":\"MiniModelNode\",\"lang_epoch\":1" (",\"latency_budget_us\":" pos_int)? ",\"model_hash\":" hex32 ",\"outputs\":" param_one (",\"policy\":" policy)? (",\"policy_ext\":" ext_map)? ",\"provenance\":" prov ",\"quant\":" ("\"none\"" | "\"fp16\"" | "\"bf16\"" | "\"int8_sym\"" | "\"int8_asym\"" | "\"int4_group\"") (",\"requires\":" expr_arr)? ",\"runtime\":" ("\"iree_cpu_llvm\"" | "\"iree_vulkan_spirv\"" | "\"iree_cuda_sm120\"" | "\"iree_metal\"" | "\"iree_npu\"") (",\"scalar_oracle\":" expr)? (",\"variants\":" fn_variants)? "}"
manifest_node: "{" "\"capsules\":[" (cap_entry ("," cap_entry)*)? "],\"entry_nodes\":" ident_arr ",\"extern_libs\":[" (ext_lib ("," ext_lib)*)? "],\"kind\":\"AionManifest\",\"lang_epoch\":1,\"module_id\":" ident ",\"package_mode\":" ("\"isa-dylibs\"" | "\"fat-static\"") "}"
cap_entry: "{" "\"contract_hash\":" hex32 (",\"epoch_skew_policy\":" ("\"require_receipt\"" | "\"strict_same_epoch\""))? ",\"id\":" ident ",\"isa_mask\":" u64_int ",\"lang_epoch\":" pos_int (",\"min_reader_epoch\":" pos_int)? ",\"path\":" safe_rel_path (",\"prev_contract_hash\":" hex32)? (",\"upgrade_chain_hash\":" hex32)? "}"
ext_lib: "{" "\"abi_fingerprint_blake3\":" hex32 (",\"authenticode_required\":" jbool)? (",\"fallback_local_now\":" jbool)? (",\"fallback_target\":" target)? ",\"lib_id\":" ident "," ("\"load_isolation\":\"local_now\",\"path_hint\":" safe_rel_path ",\"required_symbols\":" csym_arr ",\"rtld_flags\":[\"RTLD_LOCAL\",\"RTLD_NOW\"]" | "\"load_isolation\":\"dlmopen_ns\",\"path_hint\":" safe_rel_path ",\"required_symbols\":" csym_arr ",\"rtld_flags\":[\"DLMOPEN_NEWLM\",\"RTLD_LOCAL\",\"RTLD_NOW\"]" | "\"load_isolation\":\"win_restricted_search\",\"path_hint\":" safe_rel_path ",\"required_symbols\":" csym_arr ",\"rtld_flags\":[\"WIN_SEARCH_DLL_LOAD_DIR\",\"WIN_SEARCH_SYSTEM32\"]" | "\"load_isolation\":\"win_restricted_search_user_dirs\",\"path_hint\":" safe_rel_path ",\"required_symbols\":" csym_arr ",\"rtld_flags\":[\"WIN_SEARCH_DLL_LOAD_DIR\",\"WIN_SEARCH_SYSTEM32\",\"WIN_SEARCH_USER_DIRS\"]") ",\"semver\":" semver (",\"sha256\":" hex32)? ",\"tier\":" tier_v "}"
dep_node: "{" "\"dep_id\":" ident ",\"kind\":\"AionDep\",\"manifest_hash\":" hex32 (",\"min_lang_epoch\":" pos_int)? ",\"semver\":" semver "}"
prov: "{\"author\":" ("\"human\"" | "\"architect\"" | "\"specialist\"" | "\"breaker\"" | "\"importer\"") ",\"epoch\":" pos_int ",\"tool\":" ident "}"
effects_pure: "[\"pure\"]"
effects: "[\"" ("pure\"" | eff_np) "]"
eff_np: "arena.alloc\"" ef1 | "clock.read\"" ef2 | "device.dispatch\"" ef3 | "ffi.external\"" ef4 | "io.fs\"" ef5 | "io.net\"" ef6 | "mem.arg_mut\"" ef7 | "state.ephemeral\""
ef1: (",\"clock.read\"")? ef2
ef2: (",\"device.dispatch\"")? ef3
ef3: (",\"ffi.external\"")? ef4
ef4: (",\"io.fs\"")? ef5
ef5: (",\"io.net\"")? ef6
ef6: (",\"mem.arg_mut\"")? ef7
ef7: (",\"state.ephemeral\"")?
effects_ffi: "[\"" ("arena.alloc\"" ef_f1 | "clock.read\"" ef_f2 | "device.dispatch\"" ef_f3 | "ffi.external\"" ef4) "]"
ef_f1: (",\"clock.read\"")? ef_f2
ef_f2: (",\"device.dispatch\"")? ef_f3
ef_f3: ",\"ffi.external\"" ef4
ident_arr: "[" (ident ("," ident)*)? "]"
csym_arr: "[" (csym ("," csym)*)? "]"
param: "{\"name\":" ident ",\"type\":" ty "}"
nu_param: "{\"name\":" ident ",\"type\":" nonunit_ty "}"
params: "[" (param ("," param)*)? "]"
param_one: "[" param "]"
abi_param: "{\"name\":" ident ",\"type\":" ("\"OpaqueCtx\"" | abi_ty) "}"
s_field: "{\"bit_offset\":" nonneg_int ",\"bit_width\":" pos_int ",\"name\":" ident ",\"wire_type\":" scalar_t "}"
t_bound: "{\"field\":" ident ",\"max\":" lit_e ",\"min\":" lit_e "}"
e_var: "{\"name\":" ident (",\"payload\":" ty)? ",\"tag\":" jint "}"
rtld_set: "[\"RTLD_LOCAL\",\"RTLD_NOW\"]" | "[\"DLMOPEN_NEWLM\",\"RTLD_LOCAL\",\"RTLD_NOW\"]" | "[\"WIN_SEARCH_DLL_LOAD_DIR\",\"WIN_SEARCH_SYSTEM32\"]" | "[\"WIN_SEARCH_DLL_LOAD_DIR\",\"WIN_SEARCH_SYSTEM32\",\"WIN_SEARCH_USER_DIRS\"]"
fn_variants: "[" (fn_var ("," fn_var)*)? "]"
fn_var: "{" ("\"backend_flags\":[" bflag ("," bflag)* "],")? "\"body\":" expr (",\"calibration\":" cal)? (",\"entry_symbol\":" csym)? ",\"layout\":" layout ",\"max_ulp\":" ulp_val ",\"target\":" target ",\"tile_lanes\":" tile_lanes "}"
policy: "{" ("}" | p_seq "}")
p_seq: "\"align_bytes\":" ("16" | "32" | "64" | "128" | "4096") p1 | "\"arena\":" arena_m p2 | "\"calibration\":" cal p3 | "\"cuda_mem_cap_mb\":" cuda_cap p4 | "\"fp_reassoc_max_ulp\":" ulp_val p5 | "\"gpu_sat_limit\":" gpu_sat_v p6 | "\"hugepages_2mb\":" jbool p7 | "\"hwloc_pin\":" hwloc p8 | "\"hybrid_split\":" jbool p9 | "\"inline_hint\":" inline_h p10 | "\"linear_mode\":" lin_m p11 | "\"numa_node\":" numa_v p12 | "\"pad_bytes\":" pad_val p13 | "\"prefetch_dist\":" pref_v p14 | "\"residency_hint\":" res_tag p15 | "\"stack_cap_bytes\":" stack_v p16 | "\"tile_k\":" tile_v p17 | "\"tile_m\":" tile_v p18 | "\"tile_n\":" tile_v p19 | "\"unroll\":" unroll_v
p1: (",\"arena\":" arena_m)? p2
p2: (",\"calibration\":" cal)? p3
p3: (",\"cuda_mem_cap_mb\":" cuda_cap)? p4
p4: (",\"fp_reassoc_max_ulp\":" ulp_val)? p5
p5: (",\"gpu_sat_limit\":" gpu_sat_v)? p6
p6: (",\"hugepages_2mb\":" jbool)? p7
p7: (",\"hwloc_pin\":" hwloc)? p8
p8: (",\"hybrid_split\":" jbool)? p9
p9: (",\"inline_hint\":" inline_h)? p10
p10: (",\"linear_mode\":" lin_m)? p11
p11: (",\"numa_node\":" numa_v)? p12
p12: (",\"pad_bytes\":" pad_val)? p13
p13: (",\"prefetch_dist\":" pref_v)? p14
p14: (",\"residency_hint\":" res_tag)? p15
p15: (",\"stack_cap_bytes\":" stack_v)? p16
p16: (",\"tile_k\":" tile_v)? p17
p17: (",\"tile_m\":" tile_v)? p18
p18: (",\"tile_n\":" tile_v)? p19
p19: (",\"unroll\":" unroll_v)?
expr_arr: "[" (expr ("," expr)*)? "]"
expr: let_e | set_mut | if_e | match_e | for_range | for_lanes | call_e | field_e | slice_view | scalar_alu | simd_op_e | array_lit | enum_lit | fp_const | lit_e | option_lit | ref_e | res_lit | result_lit | struct_lit | unit_e
let_e: "{" "\"in\":" expr ",\"k\":\"Let\"" (",\"mut\":" jbool)? ",\"name\":" ident ",\"type\":" ty ",\"val\":" expr "}"
set_mut: "{" ("\"field\":" ident ",\"in\":" expr ",\"index\":" expr ",\"k\":\"SetMut\",\"order\":" ("\"field_index\"" | "\"index_field\"") | "\"field\":" ident ",\"in\":" expr ",\"k\":\"SetMut\"" | "\"in\":" expr ",\"index\":" expr ",\"k\":\"SetMut\"" | "\"in\":" expr ",\"k\":\"SetMut\"") ",\"target\":" ident ",\"val\":" expr "}"
if_e: "{" "\"cond\":" expr (",\"else\":" expr)? ",\"k\":\"If\",\"then\":" expr "}"
match_e: "{" "\"arms\":[" m_arm ("," m_arm)* "],\"k\":\"Match\",\"scrutinee\":" expr "}"
m_arm: "{\"body\":" expr ",\"pat\":" pat "}"
for_range: "{" "\"body\":" expr ",\"end\":" expr ",\"k\":\"ForRange\",\"start\":" expr (",\"step\":" expr)? (",\"unroll\":" unroll_v)? ",\"var\":" ident "}"
for_lanes: "{" "\"body\":" expr ",\"k\":\"ForLanes\",\"lanes\":" tile_lanes (",\"mask_var\":" ident)? (",\"tail\":" ("\"scalar\"" | "\"mask\""))? ",\"tile\":" expr ",\"var\":" ident "}"
call_e: "{" "\"args\":" expr_arr ",\"callee\":" ident ",\"k\":\"Call\"" (",\"ret_type\":" ty)? "}"
field_e: "{" "\"base\":" expr ",\"k\":\"Field\",\"name\":" ident "}"
slice_view: "{" "\"base\":" expr (",\"elem_type\":" ty)? ",\"k\":\"SliceView\",\"len\":" expr ",\"mut\":" jbool ",\"offset\":" expr "}"
scalar_alu: "{" "\"args\":" expr_arr ",\"k\":\"ScalarAlu\",\"op\":" scalar_op (",\"overflow\":" overflow)? (",\"rounding\":" rounding)? ",\"type\":" ty "}"
simd_op_e: "{" "\"args\":" expr_arr (",\"dst_type\":" scalar_t)? (",\"imm\":" int_arr)? ",\"k\":\"SimdLaneOp\",\"lane_type\":" scalar_t ",\"lanes\":" tile_lanes (",\"mask\":" expr)? ",\"op\":" simd_op (",\"overflow\":" overflow)? (",\"rounding\":" rounding)? "}"
array_lit: "{" "\"elems\":" expr_arr ",\"k\":\"ArrayLit\",\"t\":" array_ty "}"
enum_lit: "{" "\"k\":\"EnumLit\"" (",\"payload\":" expr)? ",\"t\":" named_ty ",\"variant\":" ident "}"
fp_const: "{" "\"bits\":\"0x" (/[0-9a-f]{4}/ "\",\"k\":\"FpConst\",\"t\":\"" ("f16" | "bf16") | /[0-9a-f]{8}/ "\",\"k\":\"FpConst\",\"t\":\"f32" | /[0-9a-f]{16}/ "\",\"k\":\"FpConst\",\"t\":\"f64") "\"}"
lit_e: "{" "\"k\":\"Lit\",\"t\":" ("\"bool\",\"v\":" jbool | int_t ",\"v\":" jint | float_t ",\"v\":" jfloat) "}"
option_lit: "{" "\"k\":\"OptionLit\",\"t\":" option_ty (",\"val\":" expr)? "}"
ref_e: "{" "\"k\":\"Ref\",\"n\":" ident "}"
res_lit: "{" "\"k\":\"ResidencyLit\",\"tag\":" res_tag "}"
result_lit: "{" "\"is_ok\":" jbool ",\"k\":\"ResultLit\",\"t\":" result_ty ",\"val\":" expr "}"
struct_lit: "{" "\"fields\":[{\"name\":" ident ",\"val\":" expr "}" (",{\"name\":" ident ",\"val\":" expr "}")* "],\"k\":\"StructLit\",\"t\":" named_ty "}"
unit_e: "{" "\"k\":\"Unit\"}"
pat: pat_bind | pat_enum | pat_lit | pat_option | pat_or | pat_range | pat_res | pat_result | pat_struct | pat_wild
pat_bind: "{" "\"name\":" ident ",\"pk\":\"PatBind\"}"
pat_enum: "{" "\"enum_id\":" ident (",\"payload\":" pat)? ",\"pk\":\"PatEnum\",\"variant\":" ident "}"
pat_lit: "{" "\"pk\":\"PatLit\",\"val\":" (lit_e | fp_const) "}"
pat_option: "{" ("\"inner\":" pat ",\"is_some\":true" | "\"is_some\":false") ",\"pk\":\"PatOption\"}"
pat_or: "{" "\"alts\":[" pat "," pat ("," pat)* "],\"pk\":\"PatOr\"}"
pat_range: "{" "\"hi\":" lit_e ",\"inclusive\":" jbool ",\"lo\":" lit_e ",\"pk\":\"PatRange\"}"
pat_res: "{" "\"pk\":\"PatResidency\",\"tag\":" res_tag "}"
pat_result: "{" "\"inner\":" pat ",\"is_ok\":" jbool ",\"pk\":\"PatResult\"}"
pat_struct: "{" "\"fields\":[{\"name\":" ident ",\"pat\":" pat "}" (",{\"name\":" ident ",\"pat\":" pat "}")* "],\"pk\":\"PatStruct\",\"struct_id\":" ident "}"
pat_wild: "{" "\"pk\":\"PatWild\"}"
nonunit_ty: scalar_t | "\"ResidencyTag\"" | named_ty | handle_ty | slice_ty | slicemut_ty | array_ty | batch_ty | vec_ty | result_ty | option_ty | diskspan_ty
ty: "\"unit\"" | nonunit_ty
named_ty: "{" "\"id\":" ident ",\"k\":\"Named\"}"
handle_ty: "{" "\"elem\":" nonunit_ty ",\"k\":\"Handle\"}"
slice_ty: "{" "\"elem\":" nonunit_ty ",\"k\":\"Slice\"}"
slicemut_ty: "{" "\"elem\":" nonunit_ty ",\"k\":\"SliceMut\"}"
array_ty: "{" "\"elem\":" nonunit_ty ",\"k\":\"Array\",\"len\":" array_len "}"
batch_ty: "{" "\"elem\":" named_ty ",\"k\":\"Batch\",\"len\":" (pos_int | ident) "}"
vec_ty: "{" "\"elem\":" scalar_t ",\"k\":\"Vec\",\"lanes\":" tile_lanes "}"
result_ty: "{" "\"err\":" ty ",\"k\":\"Result\",\"ok\":" ty "}"
option_ty: "{" "\"elem\":" ty ",\"k\":\"Option\"}"
diskspan_ty: "{" "\"k\":\"DiskSpan\",\"len\":" (pos_int | ident) ",\"schema\":" named_ty "}"
abi_val_ty: scalar_t | named_ty | "{" "\"elem\":" abi_val_ty ",\"k\":\"Array\",\"len\":" array_len "}" | "{" "\"elem\":" abi_val_ty ",\"k\":\"Handle\"}"
abi_ty: abi_val_ty | "{" "\"elem\":" abi_val_ty ",\"k\":\"Slice\"}" | "{" "\"elem\":" abi_val_ty ",\"k\":\"SliceMut\"}"
int_t: "\"u8\"" | "\"u16\"" | "\"u32\"" | "\"u64\"" | "\"i8\"" | "\"i16\"" | "\"i32\"" | "\"i64\""
float_t: "\"f16\"" | "\"bf16\"" | "\"f32\"" | "\"f64\""
scalar_t: int_t | float_t | "\"bool\""
scalar_op: "\"add\"" | "\"sub\"" | "\"mul\"" | "\"div_s\"" | "\"div_u\"" | "\"rem_s\"" | "\"rem_u\"" | "\"neg\"" | "\"abs\"" | "\"min_s\"" | "\"min_u\"" | "\"max_s\"" | "\"max_u\"" | "\"add_sat_s\"" | "\"add_sat_u\"" | "\"sub_sat_s\"" | "\"sub_sat_u\"" | "\"mul_sat_s\"" | "\"mul_sat_u\"" | "\"clamp_s\"" | "\"clamp_u\"" | "\"fadd\"" | "\"fsub\"" | "\"fmul\"" | "\"fdiv\"" | "\"fneg\"" | "\"fabs\"" | "\"fsqrt\"" | "\"fround_even\"" | "\"ffloor\"" | "\"fceil\"" | "\"ftrunc\"" | "\"fmin\"" | "\"fmax\"" | "\"fcopysign\"" | "\"fclamp\"" | "\"fma\"" | "\"fms\"" | "\"fnma\"" | "\"fnms\"" | "\"is_nan\"" | "\"is_inf\"" | "\"is_finite\"" | "\"fexp_strict\"" | "\"fexp2_strict\"" | "\"flog_strict\"" | "\"flog2_strict\"" | "\"fsin_strict\"" | "\"fcos_strict\"" | "\"ftan_strict\"" | "\"fpow_strict\"" | "\"fatan2_strict\"" | "\"band\"" | "\"bor\"" | "\"bxor\"" | "\"bnot\"" | "\"shl\"" | "\"shr_u\"" | "\"shr_s\"" | "\"rotl\"" | "\"rotr\"" | "\"eq\"" | "\"ne\"" | "\"lt_s\"" | "\"lt_u\"" | "\"le_s\"" | "\"le_u\"" | "\"gt_s\"" | "\"gt_u\"" | "\"ge_s\"" | "\"ge_u\"" | "\"feq\"" | "\"fne\"" | "\"flt\"" | "\"fle\"" | "\"fgt\"" | "\"fge\"" | "\"fordered\"" | "\"zext\"" | "\"sext\"" | "\"trunc\"" | "\"fp_cast\"" | "\"int_to_fp_s\"" | "\"int_to_fp_u\"" | "\"fp_to_int_s\"" | "\"fp_to_int_u\"" | "\"fp_to_int_sat_s\"" | "\"fp_to_int_sat_u\"" | "\"bitcast\"" | "\"popcnt\"" | "\"clz\"" | "\"ctz\"" | "\"bitrev\"" | "\"bextr\"" | "\"bswap16\"" | "\"bswap32\"" | "\"bswap64\"" | "\"to_le\"" | "\"to_be\"" | "\"select\"" | "\"lnot\"" | "\"land\"" | "\"lor\"" | "\"lxor\""
simd_op: "\"load\"" | "\"load_unaligned\"" | "\"load_stream\"" | "\"store\"" | "\"store_unaligned\"" | "\"store_stream\"" | "\"gather\"" | "\"scatter\"" | "\"gather_mask\"" | "\"scatter_mask\"" | "\"load_mask\"" | "\"load_maskz\"" | "\"store_mask\"" | "\"select_mask\"" | "\"splat\"" | "\"iota\"" | "\"set_zero\"" | "\"extract_lane\"" | "\"insert_lane\"" | "\"shuffle\"" | "\"permute\"" | "\"permute2\"" | "\"blend\"" | "\"reverse\"" | "\"interleave_lo\"" | "\"interleave_hi\"" | "\"rotate_lanes\"" | "\"vadd\"" | "\"vsub\"" | "\"vmul\"" | "\"vdiv\"" | "\"vmin\"" | "\"vmax\"" | "\"vabs\"" | "\"vneg\"" | "\"vsqrt\"" | "\"vclamp\"" | "\"vfabs\"" | "\"vround_even\"" | "\"vfloor\"" | "\"vceil\"" | "\"vtrunc\"" | "\"vand\"" | "\"vor\"" | "\"vxor\"" | "\"vnot\"" | "\"vshl\"" | "\"vshr_u\"" | "\"vshr_s\"" | "\"vcmp_eq\"" | "\"vcmp_ne\"" | "\"vcmp_lt\"" | "\"vcmp_le\"" | "\"vcmp_gt\"" | "\"vcmp_ge\"" | "\"vfma\"" | "\"vfms\"" | "\"vfnma\"" | "\"vfnms\"" | "\"hadd\"" | "\"hsub\"" | "\"dot_i8_i32\"" | "\"dot_bf16_f32\"" | "\"dot_f16_f32\"" | "\"reduce_add\"" | "\"reduce_mul\"" | "\"reduce_min\"" | "\"reduce_max\"" | "\"reduce_and\"" | "\"reduce_or\"" | "\"reduce_xor\"" | "\"unpack_fp16\"" | "\"pack_fp16\"" | "\"unpack_bf16\"" | "\"pack_bf16\"" | "\"unpack_i16_f32\"" | "\"pack_f32_i16_sat\"" | "\"widen_u8_u16\"" | "\"narrow_u16_u8_sat\"" | "\"widen_i16_i32\"" | "\"widen_f32_f64\"" | "\"vcast_i32_f32\"" | "\"vcast_f32_i32_sat\"" | "\"vbitcast\"" | "\"mask_from_bits\"" | "\"mask_to_bits\"" | "\"mask_and\"" | "\"mask_or\"" | "\"mask_xor\"" | "\"mask_not\"" | "\"mask_andnot\"" | "\"mask_popcnt\"" | "\"mask_any\"" | "\"mask_all\"" | "\"mask_first_set\"" | "\"mask_compress\"" | "\"mask_expand\"" | "\"prefetch_t0\"" | "\"prefetch_t1\"" | "\"prefetch_t2\"" | "\"prefetch_nta\"" | "\"prefetch_w\"" | "\"conflict_detect\"" | "\"lzcnt_lanes\"" | "\"popcnt_lanes\""
fp_mode: "\"strict\"" | "\"reassociative\""
overflow: "\"trap\"" | "\"wrap\"" | "\"sat\""
rounding: "\"rn\"" | "\"rz\"" | "\"ru\"" | "\"rd\""
res_tag: "\"ColdDisk\"" | "\"HostAoSoA\"" | "\"UnifiedShared\"" | "\"DeviceVRAM\""
layout: "\"AoS\"" | "\"AoSoA-4\"" | "\"AoSoA-8\"" | "\"AoSoA-16\"" | "\"AoSoA-V\"" | "\"SoA-32\"" | "\"SoA-64\""
target: "\"scalar-ref\"" | "\"x86-avx2\"" | "\"x86-avx512\"" | "\"arm64-neon\"" | "\"arm64-sve2\"" | "\"wasm128\"" | "\"cuda-sm120\"" | "\"hip-gfx1200\"" | "\"slang-spirv\"" | "\"slang-dxil\"" | "\"slang-metal\"" | "\"iree-npu\""
bflag: "\"--offload-arch=gfx1200\"" | "\"-arch=sm_120\"" | "\"-dxil\"" | "\"-fast-math-off\"" | "\"-ftz-off\"" | "\"-iree-llvm\"" | "\"-march=armv9-a+sve2\"" | "\"-mavx2\"" | "\"-mcpu=znver4\"" | "\"-metal\"" | "\"-msimd128\"" | "\"-spirv\""
tile_lanes: "1" | "2" | "4" | "8" | "16" | "32" | "64" | "\"scalable\""
cal: "\"probed\"" | "\"unprobed\"" | "\"static-default\""
arena_m: "\"auto\"" | "\"epoch-arena\"" | "\"ring-dma\"" | "\"slab-generational\"" | "\"stack-local\""
hwloc: "\"none\"" | "\"thread\"" | "\"core\"" | "\"ccd\"" | "\"numa\""
inline_h: "\"auto\"" | "\"always\"" | "\"never\""
lin_m: "\"default\"" | "\"fine-grained-linear\""
ext_map: "{" (ns_key ":" ext_val ("," ns_key ":" ext_val)*)? "}"
ext_arr: "[" (ext_val ("," ext_val)*)? "]"
ext_val: jfloat | jint | jbool | short_str | ext_arr | ext_map
int_arr: "[" (jint ("," jint)*)? "]"
align_val: "1" | "2" | "4" | "8" | "16" | "32" | "64" | "128" | "256" | "512" | "1024" | "2048" | "4096"
pad_val: "0" | "64" | "128"
tier_v: /([0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])/
ulp_val: /([0-9]|1[0-6])/
unroll_v: /([1-9]|1[0-6])/
numa_v: /([0-9]|[1-5][0-9]|6[0-3])/
gpu_sat_v: /([1-9][0-9]{0,2}|10[01][0-9]|102[0-4])/
pref_v: /(0|[1-9][0-9]{0,2}|[1-3][0-9]{3}|40[0-8][0-9]|409[0-6])/
stack_v: /(0|[1-9][0-9]{0,5}|10[0-3][0-9]{4}|104[0-7][0-9]{3}|1048[0-4][0-9]{2}|10485[0-6][0-9]|104857[0-6])/
tile_v: /([1-9][0-9]{0,2}|[1-3][0-9]{3}|40[0-8][0-9]|409[0-6])/
cuda_cap: /([1-9][0-9]{0,3}|[12][0-9]{4}|3[01][0-9]{3}|32[0-5][0-9]{2}|3260[0-7])/
array_len: /([1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-6])/
u64_int: /(0|[1-9][0-9]{0,19})/
nonneg_int: /(0|[1-9][0-9]{0,8}|[1-3][0-9]{9}|4[01][0-9]{8}|42[0-8][0-9]{7}|429[0-3][0-9]{6}|4294[0-8][0-9]{5}|42949[0-5][0-9]{4}|429496[0-6][0-9]{3}|4294967[01][0-9]{2}|42949672[0-8][0-9]|429496729[0-5])/
pos_int: /([1-9][0-9]{0,8}|[1-3][0-9]{9}|4[01][0-9]{8}|42[0-8][0-9]{7}|429[0-3][0-9]{6}|4294[0-8][0-9]{5}|42949[0-5][0-9]{4}|429496[0-6][0-9]{3}|4294967[01][0-9]{2}|42949672[0-8][0-9]|429496729[0-5])/
jint: /(0|-?[1-9][0-9]*)/
jfloat: /(0\.0|0\.[0-9]*[1-9]|-0\.0*[1-9]([0-9]*[1-9])?|-?[1-9][0-9]*\.(0|[0-9]*[1-9])|-?[1-9][0-9]*(\.[0-9]*[1-9])?e-?[1-9][0-9]*)/
jbool: "true" | "false"
hex32: /"[0-9a-f]{64}"/
ns_key: /"[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*"/
ident: /"[a-zA-Z_][a-zA-Z0-9_]*(\.[a-zA-Z_][a-zA-Z0-9_]*)*"/
csym: /"[a-zA-Z_][a-zA-Z0-9_]*"/
safe_rel_path: /"([A-Za-z0-9_][A-Za-z0-9._-]*|\.\.[A-Za-z0-9._-]+|\.[A-Za-z0-9_-][A-Za-z0-9._-]*)(\/([A-Za-z0-9_][A-Za-z0-9._-]*|\.\.[A-Za-z0-9._-]+|\.[A-Za-z0-9_-][A-Za-z0-9._-]*))*"/
semver: /"((>=|<=|>|<|=|\^|~)?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-(0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9A-Za-z-]*)(\.(0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9A-Za-z-]*))*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?|(>=|<=|>|<)(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-(0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9A-Za-z-]*)(\.(0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9A-Za-z-]*))*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)? (>=|<=|>|<)(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-(0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9A-Za-z-]*)(\.(0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9A-Za-z-]*))*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?)"/
short_str: /"([^\x00-\x1f\x7f-\x9f\u{202a}-\u{202e}\u{2066}-\u{2069}"\\]|\\["\\])*"/
```

## 4. Worked Equivalence (`dsp.relu_fma`) & Normative Silicon Reference Index
**4(a) `.ain`** (`726 B` JSONL, `505 B` CBOR, `495 tok` synth byte-fallback ≈ `348 tok` at `T07`'s `2.087 B/tok`; `0xA1`=`afdbca715e7d8d08`, `0xA2`=`9c5b9bfe03aeb0c4`, `0xA3`=`4e3393cd2492d064`, `0xA4`=`c253a8753412bf2d`):
```json
{"body":{"in":{"cond":{"args":[{"k":"Ref","n":"t"},{"k":"Lit","t":"f32","v":0.0}],"k":"ScalarAlu","op":"flt","type":"bool"},"else":{"k":"Ref","n":"t"},"k":"If","then":{"k":"Lit","t":"f32","v":0.0}},"k":"Let","name":"t","type":"f32","val":{"args":[{"k":"Ref","n":"x"},{"k":"Ref","n":"gain"},{"k":"Ref","n":"bias"}],"k":"ScalarAlu","op":"fma","rounding":"rn","type":"f32"}},"effects":["pure"],"ext":{"acme.owner":"dsp"},"fp":"strict","id":"dsp.relu_fma","inputs":[{"name":"bias","type":"f32"},{"name":"gain","type":"f32"},{"name":"x","type":"f32"}],"intent":"Fused multiply-add with ReLU clamp","k":"FnNode","lang_epoch":1,"outputs":[{"name":"out","type":"f32"}],"provenance":{"author":"architect","epoch":1,"tool":"aion.init"}}
```
**4(b) `.aion` Equivalent** (multi-line & collapsed yield identical stripped token streams, AST & `0xA1..0xA4`):
```aion
@epoch(1) @intent("Fused multiply-add with ReLU clamp") @provenance(architect, 1, "aion.init") @effects(pure) @ext { acme.owner = "dsp", } @fp(strict)
fn dsp.relu_fma(bias: f32, gain: f32, x: f32) -> out: f32 { let t: f32 = alu.fma<f32>(x, gain, bias)[rounding=rn]; if (alu.flt<bool>(t, f32(0.0))) { f32(0.0) } else { t } }
```
**Normative Index (`SPEC-001` §4/§6/§7/§9):** `isa_mask` bits (`0..11`, write-once): `0:scalar-ref(1L/AoS)`, `1:x86-avx2(8L/32B/AoSoA-8)`, `2:x86-avx512(16L/64B/AoSoA-16)`, `3:arm64-neon(4L/16B/AoSoA-4)`, `4:arm64-sve2(scalable/AoSoA-V)`, `5:wasm128(4L/16B/AoSoA-4)`, `6:cuda-sm120(32L/128B/SoA-32)`, `7:hip-gfx1200(32L/128B/SoA-32)`, `8:slang-spirv(32L/SoA-32)`, `9:slang-dxil(32L/SoA-32)`, `10:slang-metal(32L/SoA-32)`, `11:iree-npu(64L/128B/SoA-64)`. `ScalarAlu` (104): int arith(7)/un(2)/mm(4)/sat(6)/clamp(2), float arith(4)/un(7)/mm-sign(3)/clamp(1)/FMA(4)/class(3)/transcend(9), bitwise(4)/shift(5), cmp int(10)/float(7), casts(11), bit-manip(5)/bswap(5)/bool(5). `SimdLaneOp` (105): load(3)/store(3)/gather-scatter(4)/masked(4)/bcast(5)/shuffle(8)/ALU(10)/fp(5)/bit(4)/shift(3)/cmp(6)/FMA(4)/dot(5)/reduce(7)/pack(13)/mask(13)/prefetch(5)/conflict(3).

## 5. Live `llguidance 1.11.0` Verification, Idempotency & Benchmark Report
Extracted verbatim from §3 to `/tmp/aion_epoch1.lark`, verified via `/opt/aion-venv/bin/python3 /tmp/verify_rfc010.py /tmp/aion_epoch1.lark` (`vocab=128,256`, `slices=None`):
| Check Suite | Measured Result | Status |
| :--- | :--- | :---: |
| **Static + compile (`.ain`/`.aic`/`.aim`)** | `160` lines, `21,045 B`, `160` rules, `0` dangling, `104`+`105` ops, `20` sorted `Policy` keys; `.ain` compile `8.68–9.65 ms` | PASS |
| **Valid accepts + `format(parse(x))==x` (13/13)** | `ModuleMix`(`333`), `Struct`(`651`), `StorageSchema`(`272`), `Enum`(`192`), `FnNode`(`1444`<=`2048`!), `FnNode(pats)`(`864`), `FnNode(atoms)`(`794`), `StructLit`(`268`), `ExternCppNode`(`437`), `MiniModelNode`(`340`), `relu_fma`(`495`), `.aic`(`687`), `.aim`(`846`) + `6` SemVer, `11` `jfloat`, `3` `rtld` sets | PASS |
| **Rejects (70 grammar + 23 post-parse + role)** | Trailing LF, `-0`, `-0.0`/`1.00`/`1e+05`/`0e0`/`1e-0`/`1e05`, SemVer `-01`/`-00`/bare/`^`/`=` ranges, `OpaqueCtx` ret/nested, `Slice<Slice>`, `Struct` `unit`, `effects` pure/ffi/sort/dup, `rtld` pairs, `Policy` caps, `u32::MAX`, `SafeRelPath`, `load_isolation` pair, CESU-8, `\uD800`, NUL, C1, bidi, `1e999`, `ext` caps/`null`/`aion.*`/50-key/bad-fb, `depth>64`, `tok>2048`, `32KiB`, `numa_node`, `strict` ULP, `246 B<=250 B` diag | PASS |
| **`.aion` equiv & `0xB1..0xB5` formats** | Multi-line vs collapsed `dsp.relu_fma` identical stripped token stream; `0xA1..0xA4` CBOR + `0xB1..0xB3` raw + `0xB4..0xB5` CBOR digests verified | PASS |
| **Synth-128K `FnNode` (`5w/30i`)** | `n_tok=549`, `ff=64.3%`, `p50=18.06 us`, `p95=56.26 us`, `p99=132.91 us` (`max=3379.26 us`) | DIAG |
| **Synth-128K `relu_fma` (`5w/30i`)** | `n_tok=495`, `ff=54.5%`, `p50=17.80 us`, `p95=48.51 us`, `p99=97.45 us` (`max=1033.60 us`) | PASS |
| **Mixed-ASCII 128K diagnostic (`2w/10i`)** | `n_tok=608`, `ff=70.1%`, `p50=20.17 us`, `p95=219.41 us`, `p99=787.95 us` (`max=4220.23 us`; real `o200k`/`Llama-3`/`Qwen` unavailable offline) | DIAG |

*(Byte-fallback note: synth vocab averages `1.47 B/tok` vs `T07`'s `2.087 B/tok`; `dsp.relu_fma` is `~348 tok` on production BPE. `p99>100 us` under `slices=None` and absent real tokenizers remain explicit `crates/aion-mcp` shipping gates requiring closed-domain prefiltering / Rust `llguidance` acceleration.)*

## 6. Epoch Evolution, `AionAbiV1`, SemVer Matrix, Hot-Reload & Cross-Doc Reconciliation
- **`AutoUpgrade(k->k+1)` (`SPEC-002` §4):** Known older epochs (`1<=k<current`) only; pure, total, deterministic, idempotent, rollback-atomic; bounds `<=32` hops, `<=256` steps/hop, `<=2048` post-upgrade tok; `0xB3` chained receipt, `0xB4` cycle check, `0xB5` ruleset. Epoch `1->2`: `R1` `ForLanes.tail="mask"`, `R2` explicit `rounding` (`rn`/`rz`), `R3` `fround_even->fround`, `R4` `aion.deterministic_nan->nan_mode`, `R5` `lang_epoch=2`.
- **Lifecycle & Cross-Epoch `.aim` Linking (`SPEC-002` §3.2/§5):** `active` -> `deprecated` (`>=2` minor AND `>=1` full epoch grace, `DEPRECATED_SYMBOL`) -> `tombstoned` (`TOMBSTONED_SYMBOL`); IDs/opcodes/`isa_mask`/`AionStatus`/CBOR tags never reused. Cross-epoch `capsules[]`: `prev_contract_hash` & `upgrade_chain_hash` mandatory if `cap.epoch<man.epoch`, `min_reader_epoch`, `epoch_skew_policy`, `ERR_EPOCH_MISMATCH(7)`, `EPOCH_SKEW_REJECTED`, `MIN_READER_EPOCH_VIOLATION`.
- **SemVer Matrix (`SPEC-002` §1) & Hot-Reload (§7):** `patch`=prose/`adv`/`ext`/`policy_ext` edit/bugfix; `minor`=additive opt `Policy`/opcode/`VariantTarget`(`bit 12..63`)/fallback-safe `body_ext`/deprecation; `major`=new primitive/atom/`Type`/`Pattern`/`Effect`/ext-slot, breaking default/ABI/tombstone/`contract_ext` (`lang_epoch++` + `AutoUpgrade`). Grammar cache key: `(lang_epoch, role, grammar_hash, vocab_hash, llg_version, slices_config)`; mismatch=`GRAMMAR_HASH_MISMATCH`; 4-phase `ArcSwap` swap with `30 s` drain (`GRAMMAR_RETIRE_TIMEOUT`).
- **`AionAbiV1` (`0x00010000`, Contract 11):** `AionHostCaps{u32 abi_version,lang_epoch,numa_nodes,flags; u64 isa_mask,cuda_mem_cap_mb}`, `AionCapsuleEntry{const char* name; u64 symbol_hash_blake3_lo64; void* fn_ptr; u32 flags,reserved}`, `AionCapsuleDescriptor{u32 abi_version,lang_epoch; u8 contract_hash[32]; u64 required_isa_mask,entry_count; const AionCapsuleEntry* entries}`, `AionStatus` (`0=OK..7=ERR_EPOCH_MISMATCH`), `AionDropFn(ctx,ptr,size,align)`, `aion_capsule_handshake_v1`.
- **Cross-Doc Reconciliation (Authoritative):** vs `RFC-001` §3/§5.2/§7/§9: moves `mxcsr_guard`/`vzeroupper` to **`0xA1`**, adds `u32_le(fp_reassoc_max_ulp)` to `0xB1`, adds `0xB2..0xB5` & 4 ext slots, fixes lagging AST fields (`outputs` len==1, `MiniModelNode.{fp,variants}`, `Let.in`, `SetMut.{in,field,order}`, `ForLanes.{var,mask_var}`, `ScalarAlu.rounding`, `SimdLaneOp.{dst_type,imm,overflow,rounding}`, `lang_epoch:1`), future epochs fail closed. vs `SPEC-001` §1/§2.1/§10: expands 3->4 ext slots (`body_ext`), tightens `2048/6144B`->`1024/2048B`, bans `\b\f\n\r\t`/`\u00xx` in `ShortStr`/`ext`, forbids `^`/`=` compound SemVer ranges, adds `0xB3..0xB5`. vs `00_MASTER_CONTRACTS` Contract 6: mandates `0xB1`/`0xB2` tags + `u32_le(ulp)`. Deferred: borrow mirror (`RFC-002`), proofs (`RFC-003`), codegen (`RFC-004`), MCP (`RFC-005`), loader (`RFC-006`/`RFC-008`).
