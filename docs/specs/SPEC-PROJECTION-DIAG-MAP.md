# SPEC-PROJECTION-DIAG-MAP: Compiler Diagnostic Normalizer via `.aion.map.json`

**Status:** Phase-A Draft (`pipeline:spec`, `semver:minor`, `milestone:v0.1`)
**Target Crates:** `crates/aion-mcp`, `crates/aion-verify`, `crates/aion-ir`, `crates/aion-codegen-cpu`, `crates/aion-codegen-accel`
**Contracts:** Primary implementer of **Contract 9** (`<= 250`-token JSON diagnostics); enforces Contracts 1–8, 10, 11. **Upstream:** `RFC-004` (§4, §7.2), `RFC-002` (§5.3), `RFC-011` (§1.2, §2.2, §3, §6.3), `SPEC-002` (§6), `INFRA-001` (§4, §6, §10). **Feeds:** `RFC-005` (MCP error surface).

---

## 1. Scope, Non-Goals & Core Invariants

1. **Deterministic Normalization Law:** Every diagnostic emitted by `clang++`, `rustc`, `nvcc`, `slangc`, `spirv-val`, `esbmc`, `llvm-mca`, `mold`, `ASan`/`UBSan`/`libFuzzer`, or CUDA runtime guards normalizes into Contract 9 single-line canonical sorted-key RFC 8259 JSON strictly **`<= 250` UTF-8 bytes** (guaranteeing `<= 250` tokens even under byte-fallback tokenizers).
2. **Zero Raw Wall Law (Contract 9):** Raw C++ template backtraces, `rustc` multiline `rendered` prose, `nvcc` source snippets, `esbmc` full counterexample traces, absolute host paths, usernames, env vars, and secrets MUST **never** pass through to MCP callers or `.aion` logs.
3. **Strict Map Integrity:** Reverse lookup consumes **only** verified `aion-smap-v1` (`.aion.map.json`) sidecars opened via safe-open (§3.1) and authenticated against `0xD0`/`0xD1` (`RFC-004` §4.2). Fuzzy line matching or unverified `#line` trusts are **prohibited**.
4. **Total, Bounded & Pure:** Given `(tool_id, exit_code, raw_bytes, sidecar?, base_hashes)`, `normalize()` is pure, deterministic, terminates within `<= 20 ms`/invocation, enforces strict pre-parse memory/byte caps (Contract 10), and emits sorted output.
5. **Non-Goals:** Replacing `aion-ir` parse/type diagnostics (`SPEC-002` §6, `RFC-011` §6.3), advisory patch synthesis (`SPEC-DIFF-LIFT`), or full IDE/LSP SARIF export.

---

## 2. Normalization Pipeline Architecture

```mermaid
flowchart LR
  S["Raw Tool stderr/stdout + exit_code"] --> B["Stage 1: Safe Capture & Mode-Specific Caps"]
  B --> R["Stage 2: Strip ANSI/OSC, CRLF & Control/Bidi Only"]
  R --> P["Stage 3: Tool Adapter (8 Parsers / Stream JSON)"]
  P --> M["Stage 4: Dual-Index .aion.map.json Lookup"]
  M --> C["Stage 5: Redact, encode_bytelit, Collapse & Sort"]
  C --> E["Stage 6: Contract 9 JSON + 4-Step Trim <=250B"]
```

- **Fail-Closed Fallback:** If Stage 1–4 fails (truncated stream, oversized/malformed record, corrupt/missing sidecar, unknown tool output, ICE, timeout), Stage 6 still emits a valid `<= 250` UTF-8 B Contract 9 JSON record — **never** panicking or dumping raw bytes.
- **Pre-Parse vs. Post-Parse Sanitization Ordering:** Stage 2 strips **only** ANSI/OSC escapes, CRLF, and raw control/bidi bytes — it MUST **never** run `encode_bytelit` (escaping `"`/`\` breaks every `rustc` NDJSON object) or host-path redaction (which breaks §3.2 item 3 `source_path` checks and eats `(10` out of `nvcc`'s `a.cu(10):` line anchor). Full `RFC-011` §1.2 `encode_bytelit` escaping and path/secret redaction run **post-parse in Stage 5** on extracted fields/messages only.
- **MCP Framing (`RFC-011` §2.2):** Responses travel inside `B2-obj` Draft 2020-12 `json_schema` envelopes (`additionalProperties: false`, unconstrained `type: string` + post-parse `aion-ir` checks). Normalizer strings are re-validated post-parse for canonical UTF-8, `ByteLit` escaping, and byte ceilings.
- **Batch Cap & Ordering:** Each tool invocation emits at most **`K_max = 16`** normalized diagnostics sorted deterministically by `(severity_rank, primary_flag, src_line, ast_path, error_code)`, where `severity_rank`: `0=fatal/ice/oom/tier2_assume_leak`, `1=error/trap/violation`, `2=warning`. Any excess records collapse into a single summary note count (`omitted_count` in optional `extra` only if budget permits).

---

## 3. Sidecar Loading, Integrity Verification & Dual-Index Lookup

### 3.1 Safe-Open & `aion-smap-v1` Pre-Flight (`RFC-004` §4.2, `RFC-011` §1.2)
1. **Path & OS Open Hardening:** `sidecar_path` MUST be POSIX `SafeRelPath` under `target/aion-views/` (no leading `/`, no `..`, no `\`, no drive prefix).
   - **POSIX/Linux:** `openat2(O_NOFOLLOW, RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` (macOS: `O_NOFOLLOW` + per-component `openat`) + post-open `fstat` asserting `S_ISREG(st_mode) && st_nlink == 1`.
   - **Windows:** `FILE_FLAG_OPEN_REPARSE_POINT` + `GetFileInformationByHandle` asserting non-reparse regular file and `nNumberOfLinks == 1`.
2. **Caps & Schema Verification:** Reject sidecars `> 16 MiB`, `> 65,536` `entries[]`, BOM, CRLF, tabs (`0x09`), duplicate JSON keys, non-`aion-smap-v1` `fmt`, unknown fields (`additionalProperties: false`), unsorted or overlapping `(out_line, out_col_start)`, invalid `hash_slot`, or any absolute host path in `source_path`. Violations emit `SIDECAR_CORRUPT`.
3. **Cryptographic Pinning:** Recompute `proj_hash` (`0xD0`) and `sidecar_hash` (`0xD1` over `BLAKE3-256(0xD1 || cbor_canonical(sidecar_obj))` excluding `sidecar_hash` and line-1 banner) and compare against the live node's `a1..a4` + banner `proj=`/`smap=` prefixes. Mismatch emits `SIDECAR_HASH_MISMATCH` (`RFC-004` §7.2); normalizer **still** reports `node_id` and error class without trusting stale line numbers (`ast_path` forced to `"$unmapped"`).

### 3.2 Dual-Index Reverse Lookup (`O(log N)`)
Compiler tools split into two coordinate modes: **raw-output coordinates** (generated file `out_line` + `out_col`) vs **`#line`-remapped coordinates** (`source_path` + `src_line` + generated-line `out_col`). Building **two** sorted indices from `entries[]` avoids mis-attribution:

| Index | Key Tuple | Used By | Column Semantics |
| :--- | :--- | :--- | :--- |
| **Primary (`I_out`)** | `(out_line, out_col_start)` | `rustc --error-format=json`, `clang++` (unmapped/SARIF), `llvm-mca` | 1-indexed **UTF-8 byte column**, half-open `[start, end)` |
| **Secondary (`I_src`)** | `(src_line, out_col_start)` | `clang++` plain `#line`, `nvcc` `#line`, `slangc` `#line`, `esbmc` `#line` | `src_line` from `#line`; `out_col` = generated-line UTF-8 byte col |

- **Exact Lookup & Deterministic Tie-Break:**
  1. **Coordinate + Column Match:** Binary search `I_out` (or `I_src`) for `entry.start <= col < entry.end`. If multiple entries share `(line, col)`, pick the **deepest** (longest) `ast_path` (breaking ties by lexicographically smallest `ast_path`).
  2. **Line-Only Fallback (`nvcc`, `spirv-val`, missing col):** Select the unique entry on `line` if count `== 1`; else prefer the first non-`gen_only` entry on `line` with `hash_slot` in `{"0xA3","0xA1","0xA2","0xA4","adv"}`, setting `approx_col = true` internally (mapped to `ast_path` parent stmt, never inventing a fake column).
  3. **`#line` Path Verification:** When a tool reports `<path>:<line>` or `<path>(<line>)`, the raw `<path>` (prior to Stage 5 host-path redaction) MUST equal `sidecar.source_path` (after POSIX `/` normalization). Any other path (e.g., system header `<immintrin.h>`, isolated `ExternCppNode` trampoline stub TU, or `aion_abi_v1.h`) routes to **§3.3 Attribution Rules**, never indexing the wrong node's `entries[]`.
  4. **`gen_only` Span Match:** If the matched entry has `hash_slot == "gen_only"` (e.g., `__returning`, `__exit:`, `AionDropFn` guard, `MXCSR`/`VZEROUPPER`, `AionCalibTable` boilerplate, banner/`#line`), emit `DIAG_GEN_ONLY_FAULT` with `violated_clause_idx: 0` and parent `node_id` so the AI agent knows the bug is in codegen lowering rather than user `.aion` source.

### 3.3 UTF-8 Byte Column Conversion & Multi-TU Attribution
- **Byte-Column Law:** `aion-smap-v1` defines `out_col_start`/`out_col_end` as 1-indexed **UTF-8 byte offsets**.
  - Verified on this container (`clang++ 23.1.8`): plain diagnostic on `int f(int x) { /* é */ return y; }` reports col **`32`** (UTF-8 byte col, **not** char col `31`).
  - Verified on this container (`rustc 1.101.0`): JSON `spans[0]` exposes both 1-indexed char cols (`column_start`/`column_end`) **and** 0-indexed file UTF-8 byte offsets (`byte_start`/`byte_end`). Adapters MUST compute `out_byte_col = span.byte_start - line_start_byte[span.line_start] + 1` from the generated `.rs` line-offset table (never using `column_start` directly).
- **Trampoline / Cross-DLL TU Attribution (Contract 11):** Per `RFC-004` §3.2, `ExternCppNode` exception/SEH trampolines (`-fexceptions -fno-rtti` POSIX, `/EHa` or C `__try`/`__except` Win64) compile in isolated stub TUs separate from `-fno-exceptions -fno-rtti` capsule TUs. Diagnostics in a trampoline stub TU match that stub's own `.aion.map.json` sidecar (mapping back to the `ExternCppNode` `node_id`, flagging `extern_trampoline` in `ast_path`), preventing `MXCSR`/`VZEROUPPER`/`catch(...)` errors from blaming caller capsules.

---

## 4. Tool-Specific Diagnostic Adapters (Container-Verified Formats)

Exact stderr/stdout formats below were probed directly against the container toolchain (`clang++ 23.1.8`, `rustc 1.101.0`, `nvcc 13.0.88`, `slangc`, `spirv-val`, `esbmc 8.9.0`):

| Tool & Mandatory Flags | Verified Raw Format Shape | Lookup Index | Extraction & Special Rules |
| :--- | :--- | :---: | :--- |
| **`clang++ 23.1.8`** (`-fno-color-diagnostics -fno-caret-diagnostics -fno-diagnostics-fixit-info`) | `<src>:<line>:<col>: <level>: <msg> [-Wflag]` (+ `note: candidate...`) | **`I_src`** (`#line`) | **Preferred over SARIF:** SARIF emits `-Wsarif-format-unstable`, `columnKind: unicodeCodePoints`, and raw `file:///tmp/...` URIs. Plain mode preserves `#line` & UTF-8 byte col. Collapse `note:`/`in instantiation of` chains (§5.2). |
| **`rustc 1.101.0`** (`--error-format=json --emit=metadata --edition=2024`) | NDJSON `{"$message_type":"diagnostic","code":{"code":"E0425"},"level":"error","message":"...","spans":[...]}` (single line `~1.7–2.1 KiB` trivial; complex `E0277`/`E0308`/`E0597` `> 16 KiB`) | **`I_out`** (no `#line`) | **Exempt from `16 KiB` line truncation (§5.1).** Parse raw Stage-2-stripped NDJSON with a depth-bounded (`<= 32`) streaming JSON parser (`<= 256 KiB`/record) skipping `code.explanation` and `rendered` in-stream. Ignore `"aborting due to N previous error"` summary (`code: null`, `spans: []`). Prefer `spans[]` entry with `is_primary == true`. Map `byte_start`→UTF-8 byte col (§3.3). Enforce `RFC-002` §5.3 mapping table; apply `encode_bytelit`/redaction in Stage 5. |
| **`nvcc 13.0.88`** (`-ccbin /usr/bin/g++-13 -arch=sm_120`, `AION_CUDA_TEST_MEM_CAP_MB=1536`) | `<src>(<line>): <level>: <msg>` + caret + `1 error detected in the compilation of "<host_path>".` | **`I_src`** (`#line`) | Parse `<src>(<line>):` **before** Stage 5 Windows/POSIX path redaction (prevents `[A-Za-z]:\\...` from eating `(10` out of `a.cu(10):` / `C:\...\a.cu(10):`). Line-only (no col); drop caret line and redact the trailing `"compilation of \"...\""` host path in Stage 5. Map `ptxas`/`CUDA` OOM/cap aborts to `EXIT_CUDA_MEM_CAP` / `POLICY_CUDA_CAP_EXCEEDED`. |
| **`slangc`** (`-target spirv -profile spirv_1_5`) | `error[E30015]: <msg>\n  --> <src>:<line>:<col>` + `\|` snippet + `note: ...` | **`I_src`** (`#line`) | Note `#line` applies to the line *after* the directive (e.g., line 9 above `[shader]` puts `void main` at line 10). Preserve `E#####` code; drop snippet/`did you mean` walls; redact host paths. |
| **`spirv-val`** (`--target-env spv1.5`) | `error: line <N>: <msg>` (e.g., `error: line 0: Invalid SPIR-V header.`) | Fallback / `OpLine` | Line `0` or missing `OpLine` maps to module `node_id` (`ast_path: "$module"`, `hash_slot: "gen_only"`). If `.spv` emits `OpLine` referencing `source_path`, look up `I_src` by `src_line`. |
| **`esbmc 8.9.0`** (`prlimit --as=8589934592 --cpu=1 -- timeout -k 0.05s 0.30s`) | `State K file <src> line <L> column <C> function <fn> ...` / `Violated property:\n  file <src> line <L> column <C> function <fn>` / `VERIFICATION FAILED` | **`I_src`** (`#line`) | On `VERIFICATION FAILED`, extract `Violated property` `(src, L, C)` and up to **2 scalar counterexample assignments** (`<= 24 B` each post-`encode_bytelit` in Stage 5) from final `State` matching node inputs. Exit `124`/timeout → demote Tier-2 (`ESBMC_TIMEOUT_DEMOTED`, Contract 6); `prlimit` AS kill → `DIAG_TOOL_RESOURCE_LIMIT`. |
| **`llvm-mca` / `mold 3.0.0`** (`-mcpu=znver4`, `-fuse-ld=/usr/local/bin/mold`) | `mold: error: undefined symbol: <sym>` / `llvm-mca: error: ...` | Symbol table / `$module` | Demangle/strip C++ ABI noise; map unresolved symbol prefix to `node_id` + `DIAG_LINK_ERROR`. Strip `/opt/aion-build/...` paths. |
| **`ASan`/`UBSan`/`libFuzzer` / CUDA RT** | `ERROR: AddressSanitizer:` / `runtime error:` / `EXIT_CUDA_MEM_CAP (32)` | Symbol / `#line` / `$root` | Keep only sanitizer error class + top in-capsule frame (via sidecar/symbol map). Redact stack addresses (`0x7f...`), PIDs, and shadow dumps. |

### 4.1 `rustc` Shadow Error Code Mapping (`RFC-002` §5.3 Reuse)
`rustc` JSON codes route directly through the frozen `RFC-002` §5.3 table: `E0499`/`E0502`→`SLICE_MUT_ALIAS`; `E0505`/`E0597`/`E0515`→`ARENA_LIFETIME_ESCAPE`; `E0382`→`LINEAR_USE_AFTER_MOVE` (or `RING_SLOT_STILL_IN_FLIGHT`); `E0277`→`SEND_SYNC_VIOLATION`; `E0384`→`CONST_SLOT_MUT_OR_POW2`; `E0381`→`UNINITIALIZED_RETURN`; `E0308`→`TYPE_MISMATCH`; `E0072`→`RECURSIVE_NEWTYPE`; `E0425`/other→`DIAG_SHADOW_INTERNAL` (or `RFC-002` catch-all, **never** leaking raw `rustc` JSON or `explanation`).

### 4.2 `ESBMC` Violated Clause Index Resolution
To populate `violated_clause_idx` (`u8`, `0..255`) deterministically:
- `0`: `@requires[0]` / general body assertion (`default`).
- `i`: matched against `ast_path` index (`requires[i]`, `ensures[i]`, `invariant[i]`, `decreases[i]`, `storage.fields[i].bd`).
- `255`: timeout, OOM, or `prlimit` abort (distinguishes resource abort from semantic falsification).
- On Tier-1 timeout (`300 ms`), the normalizer records `ESBMC_TIMEOUT_DEMOTED` and **never** emits `[[assume]]` on the fallback Tier-2 build (Contract 6, `RFC-011` §3.2).

---

## 5. Pre-Parse Caps, Template Collapsing & Sanitization

### 5.1 Pre-Parse Hard Bounds & Injection Defense (Contract 10, `RFC-011` §1.2)
| Resource | Hard Cap | Enforcement Behavior on Exceed |
| :--- | :---: | :--- |
| Raw tool `stderr` + `stdout` capture | `<= 2 MiB` | Truncate tail after reading first `2 MiB` (keep head error + `VERIFICATION FAILED` / `Violated property` ring buffer of last `64 KiB` for `esbmc`/`ASan`) |
| Single raw line length (text / regex tools) | `<= 16 KiB` | Truncate line mid-stream before regex matching (blocks ReDoS; all regexes anchored `\A..\Z` without nested quantifiers). **Exempts `rustc` NDJSON** (see row below). |
| Single `rustc` NDJSON record | `<= 256 KiB` raw (`<= 64 KiB` retained) | **Exempt from `16 KiB` line truncation:** trivial `E0425` is `~1.7–2.1 KiB` on one line and complex `E0277`/`E0308`/`E0597` routinely exceed `16 KiB`. Parse via a depth-bounded (`<= 32`) streaming JSON parser that **skips `code.explanation` and `rendered` in-stream** without buffering them; exceeding `256 KiB` raw / `64 KiB` retained or invalid JSON emits `DIAG_PARSE_FALLBACK` and skips to the next `\n`. |
| Diagnostics processed / returned | `<= 256` parsed / `<= 16` returned | Deterministic priority sort + drop excess (`DIAG_BATCH_TRUNCATED` summary if needed) |
| `rustc` JSON nesting depth | `<= 32` | Abort record parse (counted even inside skipped fields) and skip to next `\n` → `DIAG_PARSE_FALLBACK` (prevents stack overflow on crafted JSON) |
| Normalization wall-clock | `<= 20 ms` | Watchdog fallback emits `DIAG_NORMALIZER_TIMEOUT` |

- **Two-Phase Sanitization (Syntax-Preserving Stage 2 → Escaping/Redaction Stage 5):**
  1. **Stage 2 (Pre-Parse — Strip Only):** Before Stage 3 parsing, strip ANSI CSI (`\x1b\[[0-?]*[ -/]*[@-~]`) and OSC (`\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)`) sequences, normalize `\r\n`→`\n` (and lone `\r`→`\n`), and remove raw NUL, C0/C1 controls (`0x00..0x1F`, `0x7F..0x9F` except `\n` and `\t`), lone UTF-16 surrogates, and Unicode bidi overrides (`U+202A..202E`, `U+2066..2069`). Stage 2 **MUST NOT** run `encode_bytelit` (escaping `"`→`\"` and `\`→`\\` invalidates every `rustc` NDJSON object and causes 100% `DIAG_PARSE_FALLBACK`) and **MUST NOT** run path redaction (which breaks §3.2 item 3 `source_path` matching and eats `(10` out of `nvcc`'s `a.cu(10):` anchor). Valid JSON escape sequences (`\"`, `\\`, `\n`, `\t`, `\uXXXX`) pass untouched into Stage 3.
  2. **Stage 5 (Post-Parse — Redact & `encode_bytelit`):** *After* Stage 3 extracts structured fields/coordinate anchors and Stage 4 completes `sidecar.source_path` verification (§3.2 item 3) and dual-index lookup, run template/note collapsing (§5.2), path/URI/pointer/secret redaction (§5.2 item 4), and full `RFC-011` §1.2 `encode_bytelit` escaping (printable ASCII raw, `\n`/`\r`/`\t`/`\"`/`\\`, lowercase `\xhh`) **only** on extracted diagnostic fields, messages, and counterexample values. Raw tool text and unredacted anchors are **never** emitted, passed to shells, or re-interpreted as format strings.

### 5.2 C++ Template-Wall & Note Collapsing
1. **Drop Secondary Expansion Frames:** Discard lines matching `in instantiation of`, `in expansion of macro`, `while substituting`, `candidate template ignored`, `required from here`, and `note: candidate function not viable` *after* recording `root_cause_count` (bounded `u16`).
2. **Collapse Template Signatures:** Replace balanced `<...>` spans longer than `24` bytes (depth `<= 64`) with `<...>` (e.g., `Batch<Struct<...>>`), preventing 4 KB `std::tuple`/`__m512` names from saturating the `250 B` budget.
3. **Deduplicate Identical Root Causes:** Group diagnostics sharing `(node_id, error_code, violated_clause_idx, src_line)` so one bad `AoSoA` field type yields 1 crisp diagnostic instead of 16 unrolled lane copies.
4. **Secret & Absolute Host-Path Redaction (Stage 5 Post-Parse Only, `RFC-011` §1.2):** Applied **only** to extracted diagnostic fields/messages *after* Stage 3 coordinate parsing and Stage 4 `sidecar.source_path` verification (§3.2 item 3), so `nvcc` anchors like `a.cu(10):` / `C:\...\a.cu(10):` parse intact before redaction. Redact ALL occurrences of:
   - POSIX absolute paths (`/(tmp|home|workspace|opt|usr|var|root|etc|mnt)/[^\s"':,;)]+` → `<path>`; plus redact any remaining leading `/` path token),
   - Windows drive/UNC paths (`[A-Za-z]:\\[^\s"':,;)]+`, `\\\\[^\s"']+` → `<path>`),
   - `file://...` URIs (`file://[^\s"']+` → `<uri>`),
   - Pointer addresses (`0x[0-9a-fA-F]{12,16}` → `<addr>`),
   - Known secret patterns (`(TOKEN|KEY|SECRET|PASS|AUTH|AWS_)[A-Z0-9_]*=[^\s]+` → `<redacted>`).
   *(Preserves intentional hex bit constants like `f32` `0x80000000` / `0x7fc00000`, which are 8 hex digits, strictly below the 12-digit pointer redaction threshold!)*

---

## 6. Contract 9 Output Schema, 4-Step Trim & Diagnostic Codes

### 6.1 Canonical Single-Line JSON Record (`<= 250` UTF-8 Bytes)
Single-line compact sorted-key RFC 8259 JSON (`ensure_ascii=False`, separators `(",",":")`, no trailing whitespace, LF terminator). **Mandatory 5 Contract 9 fields** plus optional bounded keys (only when bytes allow):
```json
{"error_code":"DIAG_COMPILE_ERROR","minimal_counterexample_inputs":{"col":"32","line":"9"},"node_id":"dsp.relu_fma","suggested_ast_repair_op":"fix_undef_ident","violated_clause_idx":0}
```
- **Optional Bounded Extension Keys (dropped in Step 4 if `> 250 B`):** `ast_path` (`<= 40 B`), `hash_slot` (`"0xA1"|"0xA2"|"0xA3"|"0xA4"|"adv"|"gen_only"`), `src_line` (`u32`), `tool` (`"clang"|"rustc"|"nvcc"|"slang"|"spirv"|"esbmc"|"mca"|"mold"|"san"|"cuda"`), `omitted_count` (`u16`).
- **Deterministic 4-Step UTF-8-Byte Trim (`SPEC-002` §6, `RFC-011` §6.3):**
  Initial bounds: `node_id <= 32 B` (`..`), `suggested_ast_repair_op <= 32 B`, `minimal_counterexample_inputs` max `2` keys with ASCII-safe `encode_bytelit` string values `<= 24 B`. While `len(json_utf8_bytes) > 250`:
  1. **Step 1:** Clear `minimal_counterexample_inputs` to `{}`.
  2. **Step 2:** Shrink `node_id` to `<= 16 B` (cut on UTF-8 char boundary).
  3. **Step 3:** Shrink `suggested_ast_repair_op` to `<= 16 B`.
  4. **Step 4:** Shrink `node_id` to `<= 8 B` and **drop ALL optional keys** (`ast_path`, `hash_slot`, `src_line`, `tool`, `omitted_count`).
  - Post-condition assertion: `assert!(out.len() <= 250)` (unconditional; worst-case Step-4 payload with `32 B` `error_code`, `8 B` `node_id`, `16 B` `repair_op`, and `violated_clause_idx: 255` is exact **`176 B`** unescaped ASCII, well under `250 B`).

### 6.2 New Diagnostic Codes (`10` Codes, Disjoint from `RFC-004`/`RFC-011`/`RFC-002`/`SPEC-002`)
Reuses `SIDECAR_CORRUPT`, `SIDECAR_HASH_MISMATCH`, `TIER2_ASSUME_LEAK`, `CONTRACT_HASH_MISMATCH`, `ORACLE_HASH_MISMATCH`, `UNINITIALIZED_RETURN`, `FOR_LANES_CTRL_FLOW`, `CONST_SLOT_MUT_OR_POW2`, `POLICY_CUDA_CAP_EXCEEDED`, `SLICE_MUT_ALIAS`, `ARENA_LIFETIME_ESCAPE`, `LINEAR_USE_AFTER_MOVE`, `SEND_SYNC_VIOLATION`, `TYPE_MISMATCH`, `RECURSIVE_NEWTYPE`. Adds **10 normalizer codes**:

| `error_code` | Trigger Condition | `suggested_ast_repair_op` |
| :--- | :--- | :--- |
| `DIAG_COMPILE_ERROR` | Generic mapped `clang++`/`nvcc`/`slangc` error | `inspect_mapped_span` / `fix_<tag>` |
| `DIAG_GEN_ONLY_FAULT` | Mapped span has `hash_slot == "gen_only"` (lowering bug) | `report_codegen_bug` |
| `DIAG_UNMAPPED_SPAN` | Valid sidecar, but error line/path outside `entries[]` | `check_extern_or_header` |
| `DIAG_SHADOW_INTERNAL` | Unclassified `rustc` shadow error or ICE | `inspect_shadow_span` |
| `DIAG_SPIRV_INVALID` | `spirv-val --target-env spv1.5` failure | `fix_shader_contract` |
| `DIAG_LINK_ERROR` | `mold 3.0.0` undefined/duplicate symbol or ABI mismatch | `verify_aim_exports` |
| `DIAG_TOOL_RESOURCE_LIMIT` | Tool killed by `prlimit` (`--as`/`--cpu`) or watchdog | `simplify_node_or_split` |
| `ESBMC_TIMEOUT_DEMOTED` | `ESBMC` exceeded `300 ms` (`exit 124`) → Tier-2 fallback | `add_loop_inv_or_fuzz` |
| `DIAG_PARSE_FALLBACK` | Unrecognized tool output / JSON depth `> 32` | `check_toolchain_ver` |
| `DIAG_NORMALIZER_TIMEOUT` | Normalizer exceeded `20 ms` budget | `truncate_tool_stderr` |

*(Code length max: `24 B`, well within worst-case Step-4 budget!)*

---

## 7. `RFC-011`, Contract 1–11 & WSL2 Silicon Harmony

- **Canonical Source & Codec Alignment (`RFC-011`):** Errors originating from `C1t_cc` braced `.aion` syntax (missing `;`, bad 2-space indent, trailing comma mismatch, banned `break`/`continue`/`?` in `for_lanes`, illegal `rebind`) are caught pre-emission by `aion-ir` using `RFC-011` §6.3's 21 codes — this normalizer handles **post-emission** backend/verifier failures without duplicating parser codes. Cached diagnostic summaries in `.aib` `Tuple-CBOR` store raw `bstr` payloads strictly bounded under `RFC-011` §2.2.6 (RFC 8949 canonical, no indefinite-length items, `<= 64 MiB` blob cap, depth `<= 64`).
- **Contract 6 (`Tier-2` Zero-`[[assume]]`) & `EXIT_UNPROVED_ASSUME`:** If the static emitted-view scanner or `clang++`/`ESBMC` flags an unproved `[[assume]]`, `__builtin_assume`, or `__restrict` on a Tier-2 node, the normalizer promotes it to priority `0` `TIER2_ASSUME_LEAK` (`RFC-004` §7.2) with `suggested_ast_repair_op: "replace_assume_with_trap"`.
- **Contract 11 (Cross-DLL / Trampoline Isolation):** Errors inside isolated `ExternCppNode` trampoline stub TUs (`-fexceptions`/`/EHa`/SEH) preserve the stub TU's `ExternCppNode` identity without exposing C++ ABI mangling or host CRT paths. Runtime `AionStatus` trap codes (`0..7`) map cleanly without leaking exceptions across `.so`/`.dll`.
- **WSL2 Constraints (`INFRA-001`):** `nvcc` adapter enforces `-ccbin /usr/bin/g++-13 -arch=sm_120` and `AION_CUDA_TEST_MEM_CAP_MB=1536` (`EXIT_CUDA_MEM_CAP = 32` → `POLICY_CUDA_CAP_EXCEEDED`); `llvm-mca` targets `-mcpu=znver4`; `spirv-val` targets `spv1.5` (no native Vulkan required); `esbmc` enforces `prlimit --as=8589934592` and `300 ms` wall-clock.

---

## 8. Verification Plan, Adversarial Suite & Exit Gates

1. **Multi-Tool Golden Corpus (`v0.1`):** Replay captured real outputs from all 8 container tools (`clang++ 23.1.8` incl. UTF-8 multi-byte comment line `/* é */` asserting col `32` byte-offset match, `rustc 1.101.0` JSON incl. non-ASCII `byte_start`→byte-col conversion **and** complex `> 16 KiB` `E0277`/`E0308`/`E0597`/`E0499` NDJSON records up to `256 KiB` asserting in-stream skipping of `code.explanation`/`rendered` and exact `RFC-002` §5.3 mapping with zero spurious `DIAG_PARSE_FALLBACK`, `nvcc 13.0.88` incl. `a.cu(10):` and `C:\work\a.cu(10):` asserting line `10` parses before Stage 5 redaction, `slangc` `#line` offset `+1`, `spirv-val --target-env spv1.5`, `esbmc 8.9.0` `Violated property` + counterexample extraction, `mold 3.0.0`, `ASan`/`UBSan`). Assert exact `(node_id, ast_path, hash_slot, violated_clause_idx)` mapping and `<= 250` UTF-8 B.
2. **Template-Wall & Redaction Fuzz (`v0.1`):** Feed `10,000` synthetic adversarial inputs: `4 MiB` nested C++ STL template errors, `100 KiB` single lines (text/regex ReDoS test capped at `16 KiB`), `> 256 KiB` oversized `rustc` NDJSON records (asserting streaming discard → `DIAG_PARSE_FALLBACK`), `depth=64` nested `rustc` JSON (including inside skipped `code.explanation`/`rendered`), ANSI/OSC/bidi/CRLF/NUL injection inside JSON strings and raw stderr, `nvcc` `/tmp/...` and `C:\...` anchor paths, `file:///...` URIs, `0x7fff12345678` pointers, `AWS_SECRET=...` strings, and 8-digit IEEE hex constants (`0x80000000` preserved!). Assert zero leaks, zero crashes, `<= 20 ms`, and `<= 250` UTF-8 B.
3. **Sidecar & Boundary Attacks (`v0.1`/`v0.2`):** Test `../` path escape, symlinks, hardlinks (`st_nlink == 2`), `> 16 MiB` / `> 65,536` entries, stale `0xD0`/`0xD1` hashes, overlapping `(out_line, out_col_start)`, duplicate JSON keys, `gen_only` `__exit:` faults, and isolated `ExternCppNode` trampoline stub TUs — verifying fail-closed behavior and `<= 250` UTF-8 B output on every case.
4. **4-Step Trim Proof (`v0.1`):** Property test worst-case `128 B` UTF-8 multi-byte `node_id` + `32 B` `repair_op` + `2×24 B` counterexamples + all optional keys, verifying valid UTF-8 char-boundary truncation, valid canonical RFC 8259 JSON, and strict `len(raw_bytes) <= 250`.
5. **Cross-Doc Hook:** Register the 10 `DIAG_*` / `ESBMC_TIMEOUT_DEMOTED` codes in `RFC-005` diagnostic catalog upon human `/approve` of `RFC-004`/`RFC-005`.
