# RFC-011: Unified `C1t_cc` (`.aion`), `B2`/`B2-obj` (MCP `json_schema`), `Tuple-CBOR` (`.aib`), `ByteLit` & `T29` Safety Syntax

**Status:** Phase-A Normative Amendment (`pipeline:rfc`, `semver:major`, `milestone:v0.1`, Round 3) — requires explicit human `/approve` from `kuncarous` after critic convergence.
**Target Crates:** `crates/aion-ir`, `crates/aion-mcp`, `crates/aion-verify`, `crates/aion-runtime`, `crates/aion-codegen-cpu`, `crates/aion-codegen-accel`.
**Contracts:** Amends Contracts 1, 2, 3, 5, 6, 7, 8, 9, 10, 11. **Upstream:** `T07`, `T08`, `T09`, `T17`, `T27`, `T29`, `RFC-001`, `RFC-010`, `SPEC-001`, `SPEC-002`, `SPEC-STENCIL-FMT`, `SPEC-GPU-HYBRID`.
**Verifiers:** `/tmp/research_t27_bench.py`, `/tmp/research_t29_verify.py`, `/tmp/verify_rfc011.py`.

> **Executive Decision:** This `semver:major` amendment unites `T27` and `T29` into one normative baseline: (1) **`C1t_cc`** pretty-canonical braced `.aion` as primary on-disk source (`0/3` & `0/4` sorted non-adjacent git diff3 conflicts, `189.4` clean-BPE `Tok-Code`); (2) **`C2t_cc`** compact wire, **`B2`** internal non-masked IPC (`prefixItems`), **`B2-obj`** as the **sole Contract-2-compliant MCP `json_schema` codec** (unconstrained `type: string` + post-parse `aion-ir` gate), and typed **`Tuple-CBOR` (`.aib`)** caches; (3) **`ByteLit`** leaf atom (`min(4096 B, node<=2048 tok)`); (4) all winning **`T29`** safety, control-flow, declaration, boot-gate, routing, transcoding, and upgrade constructs; and (5) **Option A — Pre-Freeze `lang_epoch = 1` Baseline Redefinition** (§6).

---

## 1. Primary On-Disk Canonical Format: `C1t_cc` Braced `.aion` & `ByteLit`

### 1.1 Lexical, Formatting, Delimiter & Trailing-Comma Laws
- **Encoding & Whitespace:** Strict UTF-8 without BOM (reject `0xEF 0xBB 0xBF`, overlong/CESU-8 surrogates), LF (`0x0A`) endings with single trailing LF at EOF, **zero tabs (`0x09`)**, **zero CRLF**, exact **2-space indentation** inside `{}`/`()` multiline blocks (`C1T_INDENT_MISMATCH`), zero trailing spaces, zero comments in canonical `.aion` (`//`, `/* */` stripped pre-AST; `format(parse(x)) == x`).
- **Line Granularity & Canonical Spacing:** Emit **1 `@attr` per line** (order: `@epoch`, `@intent`, `@provenance`, `@effects`, `@latency`, `@gate`, `@deprecated`, `@migrate`, `@max_iters`, `@invariant`, `@decreases`, `@max_depth`, `@requires`, `@ensures`, `@policy`, `@route`, `@ext`, `@policy_ext`, `@body_ext`, `@contract_ext`, `@fp`, `@align`, `@oracle`, `@variant`) and **1 statement per line**. Inside expressions/headers/attrs, emit **zero spaces** around `=`, `:`, `->`, `=>`, `,` (`let t:f32=alu::fma<f32>(x,gain,bias)[rounding=rn];`); `struct`/`storage`/`enum` field headers keep a single space after keyword and no space before `:` (`sample:f16 @bits(0,16)`). Duplicate `@attr`, duplicate keys, and unsorted `@ext`/`@policy` keys are rejected (`DUPLICATE_ATTR`, `DUPLICATE_KEY`). Every scope/arg/collection uses balanced `{}`, `[]`, `()` — significant indentation is banned.
- **Canonical Trailing-Comma Law (`TRAILING_COMMA_MISMATCH`):**
  - **`C1t_cc` (multiline `.aion`):** **Mandatory `,\n`** after every entry in multiline `struct`, `storage`, `enum`, `match`, **`@policy` (when `>= 2` keys, UTF-8 sorted)**, and **`@route`** (`0/3` orthogonal `T27` conflicts; **`0/4` sorted non-adjacent `T29` conflicts**, live-verified in `/tmp/verify_rfc011.py`). Single-key `@policy(unroll=4)` stays 1-line without trailing comma. Adjacent-line edits conflict under diff3 and require AST-level merge tooling.
  - **`C2t_cc` (single-line wire):** **Forbids** trailing commas in all constructs (`struct`/`storage`/`enum`/`match`/`@policy`/`@route`).
  - **Both modes:** **Forbid** trailing commas in `@ext`/`@policy_ext`/`@body_ext`/`@contract_ext`, ext arrays, parameter lists, call args, and `alu::`/`simd::` brackets.
- **Universal `::` Path Qualifier & Keywords:** `::` uniformly separates namespaces and variants (`alu::fma<f32>`, `simd::vfma<f32,16>`, `dsp.Mode::Gain(x)`, `Meters::wrap(x)`, `Option<T>::Some(v)`, `Result<O,E>::Ok(v)`, `ResidencyTag::HostAoSoA`). In expressions, `a.b` parses as `Field`; dotted IDs use `@ref("a.b")`. Reserved keywords (`mix`, `struct`, `storage`, `enum`, `fn`, `extern`, `model`, `const`, `type`, `const_slot`, `migrate`, `let`, `rebind`, `mut`, `return`, `break`, `continue`, `while`, `assert`, `unreachable`, `if`, `else`, `match`, `for`, `for_lanes`, `in`, `step`, `unroll`, `lanes`, `tail`, `slice`, `alu`, `simd`, `true`, `false`, `unit`, `Some`, `None`, `Ok`, `Err`, `ResidencyTag`, `OpaqueCtx`) are banned as unescaped bindings (`RESERVED_KEYWORD_BINDING`).

### 1.2 Canonical `ByteLit` Escape Matrix, Inline Cap & DoS File Hardening
| Byte Range | `.aion` (`C1t_cc`/`C2t_cc`) | `B2` / `B2-obj` JSON Wire | `.aib` (`Tuple-CBOR`) | Canonical Rule |
| :--- | :---: | :---: | :---: | :--- |
| `0x20..0x21`, `0x23..0x5B`, `0x5D..0x7E` | raw ASCII | raw ASCII in `["b",".."]` | raw byte | Printable raw; `\x41`/`\\x41` **rejected** |
| `0x22` (`"`), `0x5C` (`\`) | `\"`, `\\` | `\\\"`, `\\\\` (JSON-esc) | raw byte | Mandatory short escape |
| `0x0A`, `0x0D`, `0x09` | `\n`, `\r`, `\t` | `\\n`, `\\r`, `\\t` (JSON-esc) | raw byte | Short escape; `\x0a`/`\x0d`/`\x09`/raw `\n` **rejected** |
| `0x00..0x08`, `0x0B..0x0C`, `0x0E..0x1F`, `0x7F..0xFF` | `\xhh` (lower) | `\\xhh` (lower) | raw byte | Lowercase hex; `\xFF`, `\0`, `\b`, `\u0041` **rejected** |

- **Inline `ByteLit` & Pre-DOM Multi-Line Caps:** Effective inline cap is **`min(4096 B decoded, node_tokens <= 2048)`** (4096 B binary expands to `16 KiB` `C2t_cc` / `20 KiB` `B2`, which can exceed 2048 tokens under byte-fallback tokenizers — externalize to `.aib` whenever encoded node exceeds 2048 tokens!). Pre-DOM caps enforce **per-node total `<= 32 KiB` AND per-line `<= 32 KiB` AND `<= 512` lines/node AND `<= 2048` tokens**. Regex anchors MUST use `\A..\Z` (never `$`).
- **Cross-Platform Safe File Open (`.aib`, boot-gate cache, `mmap`/`io_uring`, `migrate` capsules):** `SafeRelPath` + **POSIX/Linux:** `openat2(open_how.flags=O_NOFOLLOW, resolve=RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)` (macOS: `O_NOFOLLOW` + per-component `openat` walk; `io_uring` fallback: `pread`/`pwrite`) + post-open `fstat` asserting **`S_ISREG(st_mode) && st_nlink == 1`** + dir/cache mode `0700`/`0600` owned by uid. **Windows:** `FILE_FLAG_OPEN_REPARSE_POINT` + `GetFileInformationByHandle` (`nNumberOfLinks == 1`, non-reparse regular file) + IOCP fallback.
- **Secret-Leak & Redaction Rule:** Secrets, credentials, env vars, and host absolute paths are **forbidden** in `.aion`, `.aib`, `ConstDecl` `.rodata`, `@ext` slots, boot-gate caches, and Contract 9 `minimal_counterexample_inputs` (restating `SPEC-002` §6's `<= 24` UTF-8 B counterexample cap, ASCII-safe `encode_bytelit` escaping).

### 1.3 Worked Canonical `C1t_cc` Example (`dsp.relu_fma`) & Core `LARK_RFC011` Fragment
```aion
@epoch(1)
@intent("Fused multiply-add with ReLU clamp")
@provenance(architect,1,aion.init)
@effects(pure)
@ext{acme.owner="dsp"}
@fp(strict)
fn dsp.relu_fma(bias:f32,gain:f32,x:f32)->out:f32{
  let t:f32=alu::fma<f32>(x,gain,bias)[rounding=rn];
  if(alu::flt<bool>(t,f32(0.0))){
    return f32(0.0);
  }else{
    return t;
  }
}
```
- `ByteLit` parity: `.aion` `io.write_stdout(b"Hello, world!\n")->i32`; `B2` `["C","io.write_stdout",[["b","Hello, world!\\n"]],"i32"]`; `.aib` CBOR `["b", h'48656c6c6f2c20776f726c64210a']`. `dsp.relu_fma` `B2` (`410 B` w/ `Rt`; `T27` tail-expr baseline: `C2t_cc` `284 B`, `B2` `396 B`, `B2-obj` `584 B`).
```lark
byte_body_c: /([\x20\x21\x23-\x5b\x5d-\x7e]|\\["\\nrt]|\\x(?:0[0-8bcef]|1[0-9a-f]|7f|[89a-f][0-9a-f]))*/
byte_body_j: /([\x20\x21\x23-\x5b\x5d-\x7e]|\\\\\\"|\\\\\\\\|\\\\[nrt]|\\\\x(?:0[0-8bcef]|1[0-9a-f]|7f|[89a-f][0-9a-f]))*/
struct_decl: "struct " ident " align(" align_val ")" (" layout(" layout ")")? (" pad(" pad_val ")")? "{\n" (ws sfield ",\n")+ "}"
storage_decl: "storage " ident " endian(" ("le" | "be") ")" (" runtime(" ident ")")? "{\n" (ws sfield ",\n")+ "}"
sfield: ident ":" scalar_t " @bits(" nonneg_int "," pos_int ")" (" bounds(" lit ".." lit ")")? (" transcode(" ident ("," ident)? ")")?
gate_decl: "const_slot " ident ":" patch_ty " flags(" flag_list ")" "=" "probe(" probe_key "," lit "," lit ".." lit ")" ";"
probe_key: "l3_bytes" | "gpu_crossover_n" | "arena_huge_base" | "ring_cap" | "prefetch_bytes"
policy_attr: "@policy(" pol_kv ")" | "@policy(\n" (ws pol_kv ",\n")+ ")"
stmt_block: "{\n" (ws stmt "\n")+ ws "}"
expr_block: "{" pure_expr "}"
lane_block: "{\n" (ws lane_stmt "\n")+ ws "}"
match_arm: pure_expr | "{\n" ws ret_stmt "\n" ws "}"
route_attr: "@route(\n" (ws route_entry ",\n")+ ")"
route_entry: res_tag "=>" ident "(" ("on=" sat_pred ",")? "fallback=" target ")"
sat_pred: "gpu_queue_saturated" | "npu_queue_saturated"
target: "scalar-ref" | "x86-avx2" | "x86-avx512" | "arm64-neon" | "arm64-sve2" | "wasm128"
      | "cuda-sm120" | "hip-gfx1200" | "slang-spirv" | "slang-dxil" | "slang-metal" | "iree-npu"
eff: "pure" | "mem.arg_mut" | "state.ephemeral" | "arena.alloc" | "device.dispatch" | "io.fs" | "io.net" | "clock.read" | "ffi.external"
```
*(In `pure_expr`, `?`/`return`/`break`/`continue`/`assert`/`unreachable` are grammatically excluded for `@requires`/`@ensures`/`@invariant`/`@decreases`/`@oracle`/`@variant`/`ConstDecl`.)*

---

## 2. Compact Wire Formats, MCP `json_schema` & Typed `Tuple-CBOR` (`.aib`)

### 2.1 Codec Role Architecture & `T27` Round-3 Empirical Basis
| Codec | 10-Core Mean B | `Tok-Code` (`clean_bpe`) | `Tok-Neutral` | Diff3 Merge | `llg` 128K `p95`/`p99` | Normative Role |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **`C1t_cc`** (`.aion`) | `368.0 B` (`-51.4%`) | `189.4` (`-46.0%`) | `347.2` | **`0/3` & `0/4`*** | `548.2`/`738.8 µs` (Lark) | **Primary on-disk source** |
| **`C2t_cc`** (single-line) | `345.8 B` (`-54.4%`) | `173.4` (`-50.5%`) | `326.0` | Conflict (1L) | `488.8`/`679.5 µs` (Lark) | Compact non-masked wire |
| **`B2`** (`Tuple JSONL`) | `424.6 B` (`-44.0%`) | `207.6` (`-40.8%`) | `399.8` | Conflict (1L) | `38.2`/`431.2 µs`** (`p99` FAIL) | **Internal non-masked IPC** *(no MCP)* |
| **`B2-obj`** (compact obj) | `588.5 B` (`-22.3%`) | `308.2` (`-12.1%`) | `563.7` | Conflict (1L) | **`24.2`/`74.3 µs`*** (`json_schema`) | **Sole Contract-2 MCP API codec** |
| **`Tuple-CBOR`** (`.aib`) | **`299.9 B` (`-60.4%`)** | n/a (binary) | n/a (binary) | n/a | n/a | Binary cache, blobs, SQLite WAL |
| `A` (`RFC-010` JSONL) | `757.6 B` (`0.0%`) | `350.5` (`0.0%`) | `705.8` | Conflict (1L) | `420.8`/`542.0 µs` (Lark) | **Superseded** (legacy ingest only) |

*(`*` `T27` `0/3` orthogonal + `RFC-011` R2 `0/4` sorted non-adjacent. `**` `B2` `prefixItems` hits `p99=431.2 µs`, `4.3×` over Contract 2 `<=100 µs/tok`, and OpenAI/Gemini restrict `prefixItems`; demoted to internal non-masked IPC. `***` `T27` §4.3 8-arm `FnNode` relaxed-string `json_schema` subset; `T29` §5.4 extended-node `B2-obj` probe: `p50=13.09`, `p95=46.85`, `p99=82.60 µs`. Ablation `clean_bpe`/`clean_no_chains`/`r2_minus_12_attrs`: `C1t_cc=189.4/274.0/249.1`, `B2=207.6/238.9/217.2`. Real `o200k_base`/`cl100k_base`/`Llama-3`/`Qwen` gating open in §7.2.)*

### 2.2 MCP `json_schema` Decoding Law, Role Locks & Post-Parse `aion-ir` Gate
1. **Why Lark Fails Contract 2 on Mixed-ASCII 128K Vocabs:** All custom Lark grammars (`A`, `B1`, `B2`, `C1t_cc`, `C2t_cc`, `D`, `LARK_T29`, `C_SPEC_CC`, `B2_SPEC`) trigger full regex-trie scans (`slices_applied_sum = 0`), hitting **`p95 = 408.2–585.7 µs/tok`** (`4.1–5.9×` over Contract 2's `<=100 µs/tok`).
2. **Relaxed-String `json_schema` Fast Path:** `llguidance`'s Draft 2020-12 `json_schema` compiler enables JSON string slicing (`slices_applied_sum = 26–101`), yielding **`B2-obj` `p95 = 24.2–46.9 µs`, `p99 = 55.0–82.6 µs`** (`slices=[]` regresses to `p95 = 529.6 µs`; strict `pattern`s regress to `p99 = 416.0–587.9 µs`). **MCP decoders MUST use `B2-obj` with unconstrained `{"type":"string"}` + `additionalProperties: false`** (zero `prefixItems`), enforcing all string/escape/semantic laws post-parse in `aion-ir`.
3. **`Silicon Specialist` Role Locks (Lark Proofs — NOT `json_schema` Fast Path):** `C_SPEC_CC` and `B2_SPEC` restrict edits to the **20 sorted `Policy` keys**, `policy_ext`/`px`, `body_ext`/`bx`, `ext`/`x`, and `@variant`/`vs` (`8/8` tamper attacks blocked: `@requires`/`rq`, `@ensures`/`en`, `@effects`/`e`, `@oracle`/`so`, `@contract_ext`/`cx`, `@fp`/`f`, unsorted & dup `@policy`/`po`). **Lark latencies (fail Contract 2 `p95`/`p99`):** `B2_SPEC` `compile=3.64 ms`, `ff=36.4%`, `p50=14.9 µs`, **`p95=408.2 µs`, `p99=453.1 µs`**, `total=6.86 ms`; `C_SPEC_CC` `compile=3.97 ms`, `ff=25.6%`, `p50=32.2 µs`, **`p95=459.6 µs`, `p99=620.3 µs`**, `total=16.19 ms`. Production Specialist MCP uses `B2-obj` `json_schema` role schemas + `aion-ir` post-parse lock checks.
4. **Mandatory Post-Parse Validation (`crates/aion-ir`):** Every `B2`/`B2-obj` payload enforces: canonical `ByteLit` escapes & `min(4096 B, <=2048 tok)`, `ShortStr <=160` UTF-8 B (no C0/C1/bidi/surrogates), `ident <=128 B`, `NsKey` (`\A..\Z`, `3..64 B`), `aion.*` reservation, **68-key `RESERVED_CONTRACT_KEYS` shadow ban**, **`SPEC-002` §2.2 `ExtVal` caps** (`<=8` keys/map, `<=16` elems/arr, depth `<=4`, no `null`, Ryū finite `jfloat`, canonical JSON slot-value `<=1024 B`/slot & `<=2048 B` total across both `C1t_cc` and `B2`/`B2-obj`), dup-key rejection, `role` ACLs (`breaker` RO; `fp_reassoc_max_ulp == max_ulp == 0` under `:strict`/Tier-2), per-node/per-line `<=32 KiB`, `<=512` lines/node, and `<=2048` tokens.
5. **Dual-Grammar Cache Key & Hot-Reload (`SPEC-002` §7):** Keyed by `(lang_epoch, role, grammar_hash, tokenizer_vocab_hash, llg_version, slices_config)` independently for `.aion` (`C1t_cc`/`C_SPEC_CC` Lark) and MCP (`B2-obj` `json_schema` + `aion-ir`). 4-phase `ArcSwap` swap, `30s` drain (`GRAMMAR_RETIRE_TIMEOUT`).
6. **Typed `Tuple-CBOR` (`.aib`) & Decode DoS Caps:** RFC 8949 deterministic CBOR (`canonical=True`, length-first sort) with native `bstr` for `ByteLit` (`299.9 B` mean, `-60.4%` vs `A`). **Decode caps:** blob `<=64 MiB`, nesting depth `<=64`, pre-alloc array `<=65536` / map `<=64` / bstr `<=64 MiB`, **reject indefinite-length items & duplicate keys**. Embedding raw CBOR inside `.aion` is **prohibited**.

### 2.3 Unified Compact-Key `B2` / `B2-obj` Tag Delta Table (Matches `T27` §3; Verified in `/tmp/verify_rfc011.py`)
Base `T27` §5.3 maps stay frozen (`7` node `k`, `22` expr/atom tags, `10` `Pattern` tags, `10` `Type` tags; **top-level `"tb"`/`trunc_bounds` is superseded by per-field `"bd"`**). `RFC-011` R2 adds disjoint tags totaling **`11` node `k`, `28` expr/atom tags, `58` top-level keys** *(registering `"md": "max_depth"` in `0xA1`, matching `RFC-013`)*, standardizing `B2-obj` on `T27` §3's compact-key schema (`"k"`, `"n"`, `"t"`, `"v"`, `"c"`, `"e"`, `"o"`, `"a"`, `"rn"`):

| Construct | `C1t_cc` Surface | `B2` Tag / Wire Shape | `B2-obj` Compact-Key Object (`T27` §3 Style) | Hash |
| :--- | :--- | :--- | :--- | :---: |
| `return` / `?` | `return e;` / `e?` | `"Rt"` / (`"X"`+`"Rt"`) | `{"k":"Rt","v":e}` / (`"X"`+`"Rt"`) | `0xA3` |
| `break` / `continue` | `break;` / `continue;` | `"Br"` / **`"Co"`** *(not `"Cn"`)* | `{"k":"Br"}` / `{"k":"Co"}` | `0xA3` |
| Bounded `while` | `@max_iters` `@invariant` `@decreases` `while` | `"Wh"` | `{"k":"Wh","mi":N,"iv":inv,"dc":dec,"c":cond,"b":body}` | `0xA3` |
| `assert` / `unreachable` | `assert(e);` / `unreachable();` | `"As"` / `"Ur"` | `{"k":"As","e":e}` / `{"k":"Ur"}` | `0xA3` |
| `ConstDecl` | `@align(64)? const id:T=e;` | Top `k:"Cd"` + `al`,`ty`,`va` | `{"k":"Cd","i":id,"al":a,"ty":T,"va":e}` | **`0xA1`** |
| `NewtypeDecl` | `type id=T;` (`.raw()`/`::wrap`) | Top `k:"Nt"` + `ty` | `{"k":"Nt","i":id,"ty":T}` | `0xA1` |
| `rebind` | `rebind x:T=expr;` | Fresh SSA `"L"` | `{"k":"L","n":x',"t":T,"v":e,"in":rest}` | `0xA3` |
| `ConstSlotDecl` | `const_slot id:T flags(..) = probe(..);` | Top `k:"Gs"` + `ty`,`gk`,`gf`,`gd`,`gl`,`gh` | `{"k":"Gs","i":id,"ty":T,"gk":k,"gf":[..],"gd":d,"gl":l,"gh":h}` | `0xA1` |
| `@route` | `@route(\n  Res=>f(on=?,fallback=t),\n)` | Top **`"ro"`**: `[[res,cl,on\|null,fb],..]` | `{"k":"Ro","arms":[{"rs":r,"cl":c,"on":o,"fb":f}]}` | **`0xA3`** |
| `storage` `bounds`/`transcode` | `f:f16 @bits(0,16) bounds(..) transcode(u[,p])` | `s_field`: `"bd":[lo,hi]`, `"tc":[u,p\|null]` | `{"bd":[lo,hi],"tc":[u,p\|null]}` *(no `"tb"`)* | `0xA1` |
| `@deprecated` / `MigrateDecl` | `@deprecated(..)` / `@migrate(from_epoch=k) migrate` | Top `"dep"` / Top `k:"Mg"` + `fe`,`st`,`dt`,`e`,`in`,`out`,`b`,`bx` | `{"k":"Mg","i":id,"fe":k,"st":S,"dt":D,"e":[..],"in":[..],"out":[..],"b":b,"bx":{..}}` | `None` / `0xA1`+`0xA3` |

*(Namespace separation: expr `"b"`=`ByteLit` vs top `"b"`=`body`; `"ro"`=`route` vs `"rt"`=`rtld`; `"Co"`=`Continue` & `"Cd"`=`ConstDecl` avoid `"Cn"`. `Policy` stays at **20 closed keys**; hybrid split uses `policy_ext` `"hybrid.gpu_ratio_pm"`/`"hybrid.cpu_simd_ratio_pm"`, `SPEC-GPU-HYBRID` §3.1.)*

---

## 3. Control Flow, Hybrid `return`, `?` & Inductive Loop Proofs (`T29`)

### 3.1 Hybrid Explicit `return` Law, Loop-Exit Threading & Contract 11 `__exit:`
1. **Multi-Statement `FnNode` Bodies:** Any block with `>= 1` statement **MUST** exit via explicit `return expr;` (`stmt_block` forbids tail exprs). Empty `{}`, mixed `stmt + tail_expr`, and missing `;` are syntax errors.
2. **Pure 1-Expression Blocks (Tail Legal & Restricted):** Allowed **only** in `@oracle{expr}`, `@variant(..){expr}`, single-expr `match` arm `pat=>expr,`, value `if(c){e1}else{e2}`, and 0-stmt `fn f(x:T)->out:T{expr}`. All pure spec contexts (`@requires`/`@ensures`/`@invariant`/`@decreases`/`@oracle`/`@variant`) and `ConstDecl` initializers parse as `pure_expr`: **`return`/`break`/`continue`/`?`/`assert`/`unreachable` are FORBIDDEN**, and **`:fp :strict` is mandatory**.
3. **C++23/ESBMC Single-Exit Lowering (Loop-Flag Threading + `if/else` `match`):** Raw `goto __exit;` past an initialized var fails C++23. Bare `break;` inside `for`/`while` or C++ `switch` exits only the inner scope — **emitters MUST:** (a) wrap function bodies in `do { ... } while (false);`; (b) thread **`bool __returning = false;`** checked immediately after every enclosing loop (`if (__returning) break;`); (c) lower `match` via **`if`/`else if`/`else`** (never C++ `switch`); (d) run **LIFO init-guarded `AionDropFn`** at `__exit:` strictly for initialized frame-owned temporaries / uncommitted error-path allocations (never uninitialized handles, double-free, or returned callee-allocated buffers); and (e) emit explicit **`__ESBMC_ensures(...)`** (never `-DNDEBUG`-strippable `assert(...)`). For ESBMC 8.9.0 `--enforce-contract`, lower `Result<T,E>` as scalar `int32_t` `AionStatus` + `T* out_ret` with `__ESBMC_requires(__ESBMC_is_fresh(out_ret, sizeof(T)))` and `__ESBMC_assigns(*out_ret)` (live-verified `VERIFIED(461ms)`). `aion-ir` enforces definite return (`UNINITIALIZED_RETURN`, `rustc E0381`).
```cpp
ResI32 nested_loop_match(int32_t n, int32_t a) {
  ResI32 __ret{}; bool __ret_init = false, __returning = false;
  bool __tmp_init = false; /* LIFO init-guard for frame-owned temp */
  do {
    for (int32_t i = 0; i < n; i++) {
      ResI32 __t = check_pos(a - i);
      if (!__t.is_ok) { __ret = __t; __ret_init = true; __returning = true; break; }
      if ((__t.ok & 1) == 0) { /* if/else match, NOT C++ switch */ }
      else { __ret = {true, __t.ok, 0}; __ret_init = true; __returning = true; break; }
    }
    if (__returning) break;
    __ret = {true, 0, 0}; __ret_init = true;
  } while (false);
__exit:
  if (__tmp_init) { drop_fn(ctx, tmp_ptr, sz, al); } /* uncommitted frame temps ONLY */
  __ESBMC_assert(__ret_init, "definite_return");
  return __ret; /* Caller trampoline decrements Epoch Quiescent Counter AFTER return */
}
```
4. **Contract 11 Trampoline Unload Safety & `AionAbiV1` `Result`/`Option` Lowering:** To eliminate the `dlclose`/`FreeLibrary` unmap-while-executing race, the atomic **Epoch Quiescent Counter** MUST be decremented in the **host/caller-side dispatch trampoline AFTER the callee returns** — **never** inside the callee's own `__exit:` epilogue. Third-party libs load via `RTLD_LOCAL|RTLD_NOW` / `fallback_local_now`, `win_restricted_search_user_dirs` / `WIN_SEARCH_USER_DIRS` / `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR|LOAD_LIBRARY_SEARCH_SYSTEM32` + `ExternVTable`. `MXCSR`/`VZEROUPPER`/`noexcept`→`AionStatus` run only at `ExternCppNode` transitions. Per `SPEC-001` §4, **`Result`/`Option`/`Batch`/`DiskSpan`/`Vec`/`ResidencyTag` are forbidden as raw `AbiType`**: cross-DLL `Result<T,E>` lowers to `extern "C" AionStatus fn(..., T* out_ret[, E* out_err])` (`out_err` omitted when `E` maps losslessly to the 8 fixed `AionStatus` codes).
5. **Deterministic `?` Desugaring & Bottom Type `!`:** `let va:i32=check_pos(a)?;` desugars in `C1t_cc` to canonical multiline `match` with universal `::` and `,\n`:
```aion
let va:i32=match(check_pos(a)){
  Result<i32,i32>::Ok(v)=>v,
  Result<i32,i32>::Err(e)=>{
    return Result<i32,i32>::Err(e);
  },
};
```
*(Exact `E` match; zero `From`, exceptions, or RTTI. `C2t_cc` drops `,\n`.)* **`return`, `break`, `continue`, and `unreachable()` have bottom type `!`** (so `if(c){return a;}else{return b;}` satisfies `typeof(then)==typeof(else)`). Inside `for_lanes`, `return`/`break`/`continue`/`?` are hard-banned (`FOR_LANES_CTRL_FLOW`).

### 3.2 Normative Control-Flow, Proof & Global Tier-2 Zero-`[[assume]]` Table
> **Global Tier-2 Rule (`:fuzz-sanitized`):** Emitting `[[assume(...)]]` on Tier-2 nodes is **STRICTLY FORBIDDEN across ALL constructs** (`assert`, `unreachable`, `@requires`, `@invariant`, `@decreases`, post-loop `inv && (!cond || broke)`, `const_slot` `[min,max]`, `storage bounds`). **Proof Resource Cap:** `ESBMC` runs under **`prlimit --as=8589934592` (`8 GiB`)** and **`300 ms`/node** wall-clock; exceeding `300 ms` demotes to **Tier-2 (`:fuzz-sanitized`, zero `[[assume]]`)** unless pre-approved offline as an async batch `0xB1` proof.

| Construct | Verdict | Normative Soundness Rule | Tier-1 (`ESBMC`) / Tier-2 Lowering |
| :--- | :---: | :--- | :--- |
| **`?` / `try`** | **ADOPT** | `Result<T,E>`/`Option<T>`, exact `E` match; banned in `for_lanes` & `pure_expr`. | Single-exit `__returning` + `break`; zero exceptions. |
| **`break;` / `continue;`** | **ADOPT** | Loops only (`BREAK_OUTSIDE_LOOP`); no labels; banned in `for_lanes`. **Assert `@invariant` at every `continue` back-edge (`while` & `ForRange`) AND every `break` exit site** (`@decreases` exempt on `break` only). `while` `continue` requires explicit `@decreases` update (`CONTINUE_STALLS_VARIANT`). | `break` sets `broke=true`; post-loop assumes **`inv && (!cond \|\| broke)`** (Tier-1 only; zero `[[assume]]` Tier-2). |
| **Bounded `while`** | **ADOPT** | Bare `while`/`loop` banned. Requires `@max_iters(N)` (`1<=N<=65536`; no `const_slot`) AND `@decreases(e)`. **Unbounded inductive proofs MUST also prove strict `entry(@decreases) < @max_iters`** (or `entry(@decreases) <= @max_iters && ((@decreases == 0) => !cond)` with no `break` at `0`, or track `iter < @max_iters` in `@invariant` + exit check) so `iters <= @max_iters` holds without `--unwind (N+1)` even when `break` exits exempt `@decreases`. | **`--no-unwinding-assertions` FORBIDDEN** in Tier-1. Tier-2 traps + **runtime fuel guard (`<=16,777,216` steps/call)** against nested $2^{32}$ loops. |
| **`@invariant(e)`** | **ADOPT** | Pure `bool` (`pure_expr`, `:fp :strict`), loop-visible bindings only. | Base + `havoc` step + `continue`/`break` + post-exit `inv && (!cond \|\| broke)`. |
| **`@decreases(e)`** | **ADOPT** | Mandatory on `while`. Optional on `ForRange`; **default is direction-aware** (`hi-i` for `step>0`, `i-hi` for `step<0`, `SPEC-001` §3.1) using **widened/overflow-checked subtraction**. Pure `IntType`, `entry>=0`, no `wrap`, `prev>next>=0`. | Verified with **`--overflow-check`**; guarantees termination. |
| **`assert(e);`** | **ADOPT** | Pure `bool`. **Inside `for_lanes` (`tail=mask`), MUST predicate on `active_mask`.** | **Tier-1:** `[[assume(!active_mask \|\| e)]]` (or elided). **Tier-2:** `if (active_mask && !e) __builtin_trap();` |
| **`unreachable();`** | **ADOPT** | Dead-branch marker; bottom type `!`. | Tier-1: `__builtin_unreachable()`. Tier-2: `__builtin_trap()`. |
| **`defer`** | **REJECT** | Replaced by `:epoch-arena`, `:slab-generational`, LIFO `AionDropFn` at `__exit:`. | Zero hidden unwinding edges. |

---

## 4. Missing Declarations, Type Safety, Hygiene & DoS Bounds (`T29`)

### 4.1 `ConstDecl`, `NewtypeDecl` & Multi-Return Rule
1. **`ConstDecl`:** `@align(64)? const dsp.lut4:Array<u32,4>=[u32(1),u32(2),u32(4),u32(8)];` (`ArrayLen <= 65536`, `sizeof <= 64 MiB`, `pure_expr`, `:fp :strict`, `.rodata` only). **Fixed hash partition: `0xA1`**, transitively folded into caller `0xA1` and **`0xA2` (`oracle_hash`)**.
2. **`NewtypeDecl`:** `type phys.Meters=f32;` (`#[repr(transparent)]`, zero overhead, POD if wrapping `AbiType`). Zero implicit coercion (`rustc E0308`); recursive cycles (`type A=B; type B=A;`) **hard-rejected** (`rustc E0072`). Unwrap via `.raw()`, re-wrap via `Meters::wrap(x)`.
3. **Multiple Returns:** Keep `outputs` length `== 1` (`Tuple` banned). Return named `Struct` (`struct DivRem { q:i32, r:i32, }`); internal SROA, cross-DLL `T* out_ret`.

### 4.2 Hygiene, Arithmetic Safety, Blind Spots & Contract 10 Caps
| Safety Topic | Normative Law |
| :--- | :--- |
| **Shadowing & `rebind`** | Silent shadowing banned (`SHADOWED_BINDING`). `rebind x:T=expr;` lowers to fresh SSA `Let` and is **banned** on input params, `result`, `outputs[0].name`, `ConstDecl`, `const_slot`, `ForRange` index, `ForLanes` `var`/`mask_var`, or vars in `@invariant`/`@decreases`/`@ensures` (`ILLEGAL_REBIND`). |
| **Definite Assignment** | `let [mut] x:T=expr;` requires initializer; partial-`if` uninitialized returns rejected (`UNINITIALIZED_RETURN`, `rustc E0381`). |
| **Arithmetic & Booleans** | Infix `+ - * / %` defaults to **`overflow=trap`** (`div-by-0`, `INT_MIN/-1` checked via `--overflow-check`). `wrap`/`sat` via `alu::*` only. `&&`/`\|\|` short-circuit `bool` only; `alu::select`/`simd::select_mask` eager branchless. Zero implicit coercions. |
| **Recursion, Fuel & Caps** | Helpers require `@max_depth(N)` (`N <= 32`). AST depth `<= 64`, node tokens `<= 2048`, per-node & per-line `<= 32 KiB`, `<= 512` lines/node, `unroll <= 16`, `ArrayLen <= 65536`, `sizeof <= 64 MiB`, `ShortStr <= 160` UTF-8 B, inline `ByteLit <= min(4096 B, 2048 tok)`. Nested `while` runtime fuel `<= 16,777,216` steps/call. `ESBMC` `prlimit --as=8 GiB`, `300 ms`/node (timeout -> Tier-2). |
| **`Match`, `FpConst` & Paths** | Exhaustive `Match`; bitwise float patterns `@fp(f32,0x7fc00000)` only. Zero `NULL` outside `OpaqueCtx`. Safe open (§1.2) mandatory for `.aib`, boot-gate cache, `mmap`/`io_uring`, `migrate` capsules. |
| **`for_lanes` & Atomics** | Requires **`effects(callee) subset_eq {"pure"}`** (or strictly disjoint per-lane `{"mem.arg_mut"}`): bans `io.*`, `device.dispatch`, `arena.alloc`, `clock.read`, `ffi.external`, `state.ephemeral`, nested **`for`/`while`/`for_lanes`**, `return`/`break`/`continue`/`?`, and cross-lane mutable aliasing (`rustc E0499`). Masked `assert` (§3.2). Atomics/MMIO excluded (`ExternCppNode`/`RFC-009`). |

---

## 5. Boot-Gate, `@route`, `storage transcode` & Upgradability (`T29`)

### 5.1 Startup `@gate` & `const_slot` (`SPEC-STENCIL-FMT`, Contract 7 & `T09`)
```aion
@epoch(1)
@gate(l3_bytes,gpu_crossover_n,arena_huge_base)
const_slot hw.gpu_n:u32 flags(NON_ZERO,POW2)=probe(gpu_crossover_n,u32(65536),u32(1024)..u32(1048576));
```
- **Flags, Types & Closed Probe Enum:** Explicit `min..max` + alphabetically sorted `flags(...)` (`POW2`, `SIGNED`, `NON_ZERO`, `ALIGN_64B`, `ALIGN_2M`, `CUDA_MEM_CAP`; **`NO_PROLOGUE` (`b6`) is emitter-synthesized — NOT a source flag**, asserted via `(entry.flags & ~0x40) == src_flags`, matching `RFC-014` §2.2) hashed in **`0xA1`** and bound byte-for-byte against `AionRelocEntry.(slot_type, flags, min_val, max_val, default_val)` (`SPEC-STENCIL-FMT` §1.5). Scalar `const_slot` uses `slot_type in {1..4}` (`u32|u64|i32|i64`, strictly distinct from boot-resolved pointer slots `capsule_fn_ptr`/`data_ptr` `{5,6}`, which forbid `POW2`/`CUDA_MEM_CAP`/`SIGNED`). `probe(key, ...)` accepts **closed manifest allowlist** keys only. Strictly immutable (`E0384`/`CONST_SLOT_MUT_OR_POW2`); forbidden inside `scalar_oracle`, `@requires`, `@ensures`, `@max_iters`, and `Array` lengths. Cannot bypass `cuda_mem_cap_mb <= 1536`.
- **Symbolic Proof, W^X Sealing & HVCI Fail-Closed:** `ESBMC` quantifies `const_slot` **symbolically over `[min, max]`** (default-folding invalidates `0xB1`). Stencil patching enforces **zero `RWX`**: copy/verify `BLAKE3` (`0xC1`), patch private `RW`, seal **`PROT_READ|PROT_EXEC` (`PAGE_EXECUTE_READ`)**, and invoke `FlushInstructionCache` / `__builtin___clear_cache`. Under HVCI/MDWE/W^X denial: if **`RODATA_FALLBACK` (`bit0 == 1`)**, switch to signed **`PROT_READ`/`PAGE_READONLY` `AionCalibTable`** (`0xC3`); if **`bit0 == 0`**, **FAIL CLOSED** (zero `PROT_EXEC` alloc, never dereference `rodata_table_offset`).

### 5.2 Hyphenated `@route`, `Policy` (20 Keys), Law 2 Reductions & WSL2 Matrix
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
- **Rules (`0xA3`-Bound; Closes `0xA4` Downgrade Gap):** `@route` lives in **`0xA3` (`body_hash`)**, invalidated/checked by `0xB1`/`0xB2`. (a) **Receipt Tier:** Tier-1 callers route only to callees holding valid Tier-1 `0xB1` receipts (Tier-2 requires `>=100k` `0xB2`, Contract 6). (b) **Equivalence Excluding `id`:** Check `effects(callee) subset_eq effects(caller)` (`ROUTE_EFFECT_ESCALATION`) and matching signature/refinement/oracle **excluding node `id`** (`ColdDisk` uses explicit `DiskSpan` transcode adapter). (c) **Closed `on=` & Fallback:** `sat_pred` is closed `gpu_queue_saturated | npu_queue_saturated` (`(residency_tag: 2b, sat_bits: 2b)`; precedence: `DeviceVRAM` checks `gpu_sat` first, `UnifiedShared` checks `npu_sat` first). `fallback=target` MUST match a verified `@variant(target,...)`, with portable `scalar-ref` fallback (`INVALID_ROUTE_SPEC`). `hybrid_split=true` rejects `cuda_mem_cap_mb == 0`.
- **Reconciled `Policy` (20 Keys) & `SPEC-GPU-HYBRID` §8 Law 2:** Keeps `Policy` at **20 closed keys** (`SPEC-001` §8); split ratio uses `policy_ext` `hybrid.gpu_ratio_pm`/`hybrid.cpu_simd_ratio_pm` (`0..=1000`, `sum==1000`; `Policy` promotion deferred to `semver:major` `RFC-007`). **`:fp :strict` Law 2:** chunk-level pre-reduction is **FORBIDDEN** under `:fp :strict` — chunks write mapped outputs to `out_pin[0..n-1]` (tail `N % lcm(16,32)` via `tail=mask`/scalar tail) and `Stage N-2` runs a single left-to-right scalar fold initialized at `acc = a[0]` (`n==0` identities: `+0.0f`/`1.0f`/`+Inf`/`-Inf`). Chunk-order `partial[0..C-1]` reductions are allowed **only** for Tier-1 `:smt-proved` `:fp :reassociative`.
- **WSL2 Matrix:** `x86-avx512`/`avx2` → `llvm-mca -mcpu=znver4` + `libhwloc`; `cuda-sm120` → `nvcc -ccbin /usr/bin/g++-13 -arch=sm_120` (`AION_CUDA_TEST_MEM_CAP_MB=1536`); `slang-spirv` → `spirv-val` + `llvmpipe`; `arm64-neon` → QEMU `aarch64` (functional-only). New targets inherit via **`12 <= isa_mask bit <= 63`** (`SPEC-002` §3.1, `semver:minor`, unchanged `0xA1`/`0xA2`, automatic `0xB2 >=100k` fuzz + dual-grammar hot-reload).

### 5.3 `storage` Disk Layout + Bidirectional `transcode` (Contract 8)
```aion
@epoch(1)
storage io.frame_v2 endian(le) runtime(FrameTile){
  sample:f16 @bits(0,16) bounds(f16(-1.0)..f16(1.0)) transcode(unpack_fp16_to_f32,pack_f32_to_fp16),
}
```
- Sorted non-overlapping `@bits(off, width)`, `1 <= width <= bitwidth(wire_type)`. **`bounds(lo..hi)` checks wire values pre-unpack / post-pack** (replaces top-level `"tb"`): **`FloatType`** emits `isfinite(lo) && isfinite(hi) && fle(lo,hi) && isfinite(x) && fle(lo,x) && fle(x,hi)` (rejecting `qNaN`/`sNaN`/`±Inf`, accepting `-0.0`=`+0.0` & endpoints, `FpConst` bitwise; Tier-2 `__builtin_trap()`, zero `[[assume]]`); **`IntType`** emits `le_s`/`le_u`. `effects(unpack/pack)` must be `["pure"]` (or in-place dst `["mem.arg_mut"]`). `unpack` requires `:smt-proved` or `>=100k` oracle receipts; optional inverse `pack` encodes bidirectional `transcode`.

### 5.4 `@deprecated`, `AutoUpgrade`, Cross-DLL `migrate` & 4-Slot `ext` Legality
```aion
@epoch(2)
@deprecated(since=2,min_removal_epoch=3,replace_with="dsp.tile16",rule_id="R_tile16",msg="use tile16")
@migrate(from_epoch=1)
@ext{acme.owner="dsp"}
@policy_ext{acme.hint=1}
migrate dsp.tile8_to_16(src:Batch<Tile8,8>)->Result<Batch<Tile16,16>,i32>{
  return transcode_tile(src);
}
```
- **`@deprecated`:** `semver:minor`, hash `None`, grace **`>= 2` minor AND `>= 1` epoch**, registered in `crates/aion-ir/src/tombstones.rs`.
- **`migrate` Receipt Gate & `AionAbiV1` Signature:** Live hot-swap capsule activation requires `1 <= from_epoch < @epoch(N)` (`MIGRATE_INVALID_EPOCH`), **valid `0xB1` or `0xB2` receipt** on the `MigrateDecl`, effects `["pure"]` or `["mem.arg_mut","arena.alloc"]`, and caller-trampoline quiescent drain. Across `--package=isa-dylibs`, `dsp.tile8_to_16` lowers to `extern "C" AionStatus aion_migrate_tile8_to_16(const Tile8* src, uint64_t len, Tile16* out_ret, int32_t* out_err)` (`AionDropFn` frees uncommitted `out_ret` on `Err`, transfers ownership on `AION_OK`).
- **4-Slot `ext` Legality Across All 11 Kinds (`SPEC-002` §2.1 Update):** **`@ext` (`adv`), `@policy_ext` (`0xA4`), `@contract_ext` (`0xA1`) are legal on ALL 11 top-level kinds** (`7 -> 11`). `MigrateDecl` is the **4th `@body_ext`-legal callable kind** (`0xA3`, `<ns>.fallback:"ignore_hint"`). `aion.deterministic_nan` is legal on `FnNode`/`MiniModelNode`/`MigrateDecl` only; `aion.abi_min_align` on `Struct`/`FnNode`/`ExternCppNode`/`ConstDecl`/`MigrateDecl` (**forbidden on `NewtypeDecl`**, matching `RFC-012` & `RFC-014`).

---

## 6. Epoch Decision, Hash Partition Deltas & Contract 9 Diagnostics

### 6.1 Option A: Pre-Freeze `lang_epoch = 1` Redefinition (Adopted for `v0.1`)
| Option | Scope & Cost | Verdict |
| :--- | :--- | :---: |
| **Option A: Pre-Freeze `lang_epoch = 1`** | Zero released `.ain` artifacts exist. Redefines `v0.1` Epoch 1 directly to `C1t_cc` + `B2-obj` MCP + `B2` IPC + `.aib` + `ByteLit` + `T29` constructs. | **ADOPTED (`v0.1`)** |
| **Option B: Epoch `2` Bump + `AutoUpgrade`** | Used *after* Epoch 1 freezes (or if external legacy corpora exist); arms `R1..R5` + `R6_codec_safety_lift`. | **Post-Freeze Fallback** |

- All Option A structural changes stay `semver:major` requiring human `/approve` (`kuncarous`). Post-freeze breaking changes MUST bump `lang_epoch` with chained `0xB3` / `0xB5` receipts.

### 6.2 Hash Partition Deltas (`0xA1..0xA4`) & `RESERVED_CONTRACT_KEYS` (`50 -> 68`)
- **`0xA1`:** Adds `ConstDecl.{al,ty,va}` (folded into caller `0xA1`/`0xA2`), `NewtypeDecl.ty`, `ConstSlotDecl.{ty,gk,gf,gd,gl,gh}`, `StorageSchema.fields[].{bd,tc}` (supersedes `"tb"`), `MigrateDecl.{fe,st,dt}`.
- **`0xA3`:** Adds `Rt`, `Br`, `Co`, `Wh`, `As`, `Ur`, **`RouteSpec` (`ro`)**, `MigrateDecl.{b,bx}`. **`0xA4`:** Unchanged 20-key `Policy` + `policy_ext` (`hybrid.*`). **`adv` (`None`):** `@deprecated`.
- **`RESERVED_CONTRACT_KEYS` (`50 + 18 = 68`):** Appends `{bounds, const_val, decl_type, decreases, deprecated, dst_ty, from_epoch, gate_default, gate_flags, gate_key, gate_max, gate_min, invariant, max_depth, max_iters, route, src_ty, transcode}` (`EXT_CONTRACT_TAMPER`).

### 6.3 Contract 9 Diagnostics (`21` Codes, `<= 250` UTF-8 B, 4-Step Trim)
All **21** RFC-011 codes pass **`<= 250` UTF-8 B** (live max **`243 B`**, full `SPEC-002` §6 **4-step UTF-8-byte trim**, step-4 `node_id[:8]` + drop `extra`, `encode_bytelit` sanitization in `/tmp/verify_rfc011.py`): `UNCLOSED_BLOCK_COMMENT`, `BANNED_TAB_OR_CRLF`, `NON_CANONICAL_BYTELIT`, `BYTELIT_CAP_EXCEEDED`, `DUPLICATE_ATTR`, `SHADOWED_BINDING`, `BREAK_OUTSIDE_LOOP`, `CONTINUE_STALLS_VARIANT`, `MAX_ITERS_CAP_EXCEEDED`, `FOR_LANES_CTRL_FLOW`, `CONST_SLOT_BOUNDS`, `UNINITIALIZED_RETURN`, `ROUTE_EFFECT_ESCALATION`, `STORAGE_BOUNDS_NAN`, `MIGRATE_INVALID_EPOCH`, **`C1T_INDENT_MISMATCH`**, **`TRAILING_COMMA_MISMATCH`**, **`RESERVED_KEYWORD_BINDING`**, **`ILLEGAL_REBIND`**, **`CONST_SLOT_MUT_OR_POW2`**, **`INVALID_ROUTE_SPEC`**.

---

## 7. `semver:major` Migration Checklist & Live Verification Plan

### 7.1 Normative Cross-Doc Migration Checklist (Upon Human `/approve`)
| Target Document / Crate | Required `semver:major` Amendments |
| :--- | :--- |
| `docs/00_MASTER_CONTRACTS.md` | **C1:** `.aion`/`C1t_cc`, `.aib`, `0xA1` `ConstDecl`/`ConstSlotDecl`. **C2:** `11`/`28`, **`B2-obj` sole MCP codec** (`B2` IPC). **C6:** symbolic `const_slot`, `entry(@decreases)<@max_iters`, no `--no-unwinding-assertions`, Tier-2 zero-`[[assume]]`. **C8:** `0xA3` `@route`, closed `on=`, `SPEC-GPU-HYBRID` Law 2, ordered `bounds`. **C9:** 21 codes `<=250 B`. **C10:** multi-line `32 KiB`/512L, `.aib` CBOR caps, `fstat`/`st_nlink==1`, fuel cap, `prlimit 8G/300ms`. **C11:** caller-trampoline Epoch Quiescent dec, `AionAbiV1` `Result`/`MigrateDecl`. |
| `RFC-001` / `RFC-010` | Supersede JSONL-primary `.ain` with `C1t_cc`/`C2t_cc`/`B2-obj`/`.aib`; add `pure_expr`, `ByteLit`, `T29` decls/exprs, `transcode(u[,p])`, `flags(..)`, `,\n` on `@policy`/`@route`; move `mxcsr_guard`/`vzeroupper` into `0xA1`. |
| `SPEC-001` / `SPEC-002` | `SPEC-001`: `7->11` decls, `22->28` expr+atoms, replace `"tb"` with per-field `"bd"`/`"tc"`, keep `20` `Policy` keys, `0xA3` `@route`. `SPEC-002`: `RESERVED_CONTRACT_KEYS` `50->68`, `7->11` kinds for `ext`/`policy_ext`/`contract_ext`, `MigrateDecl` 4th `@body_ext`, `12<=isa_mask<=63` inheritance, Option A vs B, `tombstones.rs`. |
| `docs/_LANG_INDEX.md` & `crates/*` | Implement codecs/caps in `aion-ir`, `B2-obj` `json_schema` + post-parse validator in `aion-mcp`, persistent `.goto` `ESBMC` worker in `aion-verify`, `PROT_READ\|PROT_EXEC` + `AionCalibTable` + `bit0==0` fail-closed + caller-trampoline quiescent drain in `aion-runtime`. |

### 7.2 Live Verification Evidence & Remaining v0.1 Exit Gates
- **Verified Live:**
  - `T27` (`/tmp/research_t27_bench.py`): `12/12` round-trip bijection; `24/24` strict rejects; `9/9`+`30/30` `ByteLit`; `0/3` `C1t_cc` diff3; `8/8` `C_SPEC_CC`/`B2_SPEC` **Lark** role locks (`p95`/`p99` = `459.6/620.3` & `408.2/453.1 µs` — NOT `json_schema`); `B2-obj` `json_schema` 8-arm `p95=24.2–31.6`, `p99=55.0–74.3 µs`.
  - `T29` (`/tmp/research_t29_verify.py`): `clang++ 23.1.8`; `ESBMC 8.9.0` (`bitwuzla`, `--overflow-check` on `single_exit`/`inductive`/`while_cont`/`overflow`/`div0`/`INT_MIN`/`buggy_*`/`const_slot`/`contract_single_exit`; **WITHOUT `--overflow-check` on** `while_max_iters_exhaust_neg` (`--unwind 17`), `for_lanes_masked_pos`/`unmasked_neg` (`--unwind 9`), `storage_bounds_nan_pos`/`buggy` (`[]`); note `inductive_loop_unbounded_n` (`n<=1e6`, `int64_t`) did not assert `@max_iters<=65536` or `--unwind`, and `storage_bounds_nan_pos.c` tested `float` `qNaN`/`0.5f` only); `rustc 1.101.0`; `LARK_T29` `12/12`+`16/16`; `B2-obj` `p95=46.85/p99=82.60 µs`.
  - `RFC-011` R3 (`/tmp/verify_rfc011.py`): `top_keys=58` *(updated from `57` to register `"md": "max_depth"` in `0xA1`, matching `RFC-013`)*, `node_k=11`, `expr_tags=28`, `pat=10`, `ty=10`, `policy=20`; `ByteLit` + `Tuple-CBOR` `24 B`; `diags=21/21` (`max=243 B`, step-4 `160 B`); `RESERVED_CONTRACT_KEYS=50+18=68`; **sorted** diff3 `0/4`; **7 `ESBMC` tests (`prlimit --as=8G`, `--overflow-check`):** `nested_ret_loop_match` (`525ms`), `bounds_f16_ext` (`636ms`), `contract_assigns_res` (`454ms`, `__ESBMC_is_fresh`+`__ESBMC_assigns`), `inv_at_cont_and_break` (`539ms`, strict `<`), `while_true_break_at_zero_neg` (`FAILED 521ms`, rejects `d_entry==max_iters`), `while_true_break_at_zero_strict_pos` (`565ms`), `const_slot_pow2_mask` (`543ms`); `rustc` shadow `E0072`/`E0384`; `MigrateDecl` receipt gate + HVCI `bit0==0` fail-closed.
- **Unclosed v0.1 Exit Gates:** (1) Real `o200k_base`/`cl100k_base`/`Llama-3`/`Qwen` tokenizer benchmarks; (2) full-AST `11`-node/`28`-expr/`20`-`Policy` `B2-obj` `json_schema` benchmark (`p99<=100 µs/tok`); (3) persistent `.goto` `ESBMC` worker meeting `300 ms`/node (tracking `5.26 s` inductive baseline); (4) `10k`-AST `proptest` fuzz, `AutoUpgrade` `R1..R5`, AST 3-way merge, live LLM edit-accuracy study.

### 7.3 Threats to Validity & Companion RFC Split
- Synthetic `Tok-Code` depends on bare-word BPE merges; offline container lacks native Vulkan (`llvmpipe`) and ARM64 (`QEMU`); CUDA enforces `AION_CUDA_TEST_MEM_CAP_MB=1536`. Companion child RFCs: **`RFC-012`** (`ConstDecl`/`NewtypeDecl`), **`RFC-013`** (Hybrid `return`, `?`, loop proofs, `rebind`), **`RFC-014`** (`@gate`/`const_slot`, `@route`, `storage transcode`, `@deprecated`/`migrate`).
