# RFC-005: Role-Separated MCP Protocol (`Architect`/`Specialist`/`Breaker`), Verified Idiom DB & `<=250`-Token JSON Repair Schema

**Status:** Phase-A Draft (`pipeline:rfc`, `semver:minor`, `milestone:v0.1`, Round 2) — requires human `/approve` from `kuncarous` after critic convergence.
**Target Crates:** `crates/aion-mcp` (primary), `crates/aion-ir`, `crates/aion-verify`, `crates/aion-runtime`.
**Contracts:** Primary owner of **Contract 9** (role-separated MCP & `<=250`-token JSON diagnostics); enforces Contracts 1–8, 10, 11.
**Upstream:** `RFC-001`, `RFC-002` (§5.1, §5.3), `RFC-003` (§3.2, §3.4, §4.1–4.3), `RFC-004` (§3.1–3.2, §6.1, §7.2), `RFC-011` (`C1t_cc`, `B2-obj`, `.aib`, `ByteLit`, §3.1.4), `RFC-013` (§2.4, §3.1–3.2, §4, §7.1), `RFC-014` (§5.1), `SPEC-001`, `SPEC-002` (§2.1–2.2, §3.2, §6, §7), `SPEC-PROJECTION-DIAG-MAP`, `INFRA-001` (§3.2, §4, §5.1).

---

## 1. Scope, Non-Goals & Core Invariants

1. **Cryptographic Role Isolation (Contract 9):** `aion-mcp` separates specification ownership (`architect`), implementation tuning (`specialist`), and adversarial testing (`breaker`), binding `actor_role` strictly to authenticated session grants — **never** caller JSON.
2. **Unified `RFC-011` Codec Baseline (Contracts 1 & 2):** On-disk canonical source is `C1t_cc` pretty-canonical braced `.aion`. MCP tool payloads MUST use **`B2-obj`** (Draft 2020-12 `json_schema`, `additionalProperties: false`, unconstrained `{"type":"string"}`, zero `prefixItems`) + mandatory post-parse `aion-ir` validation (`p99 <= 100 µs/tok`). `B2` (`prefixItems`) stays internal non-masked IPC only; typed `Tuple-CBOR` (`.aib`) stores binary caches and idiom blobs.
3. **Anti-Spec-Tampering Law (Contract 1):** `specialist` patches MUST preserve `0xA1` (`contract_hash`) and `0xA2` (`oracle_hash`) bit-identically and never weaken `:fp :strict` or Tier-2 proof gates.
4. **Zero-Wall Repair Diagnostics (Contract 9):** Every compiler, verifier, fuzzer, shader, codec, or ACL failure returns compact canonical sorted-key RFC 8259 JSON strictly **`<= 250` UTF-8 bytes** (guarantees `<= 250` tokens even under byte-fallback tokenizers). Raw C++ template backtraces, `rustc` `rendered` prose, host paths, env vars, and secrets are prohibited.
5. **Grounded Verified Idioms:** Reusable patterns live in a local SQLite WAL + `.aib` Verified Idiom DB gated on valid `0xB1`/`0xB2` receipts and automatic `breaker`-triggered quarantine.
6. **Non-Goals:** AST syntax/codec definitions (`RFC-011`), borrow-mirror rules (`RFC-002`), proof/effect calculus (`RFC-003`), projection emitters (`RFC-004`), `libclang` assimilation (`RFC-006`), runtime residency routing (`RFC-007`), compiler stderr regex/NDJSON scrapers (`SPEC-PROJECTION-DIAG-MAP`), and semantic C++ patch synthesis (`SPEC-DIFF-LIFT`).

---

## 2. Transport, Cryptographic Role Separation & Session Auth

```mermaid
flowchart LR
  H["human / CI"] -- "issues grant (0xF6)" --> A["architect"]
  H -- "issues grant (0xF6)" --> S["specialist"]
  H -- "issues grant (0xF6)" --> B["breaker"]
  A -- "0xA1 / 0xA2 / decls" --> G["aion-mcp Gate + aion-ir"]
  S -- "0xA3 / 0xA4 / adv (B2-obj)" --> G
  B -- "counterexample / fuzz (RO AST)" --> G
  G -- "shadow rustc + ESBMC / 100k fuzz" --> V["Verified Commit + 0xF4 Audit"]
  G -- "on fail: <=250 B JSON" --> R["Bounded Repair Loop (<=8)"]
```

### 2.1 Local-Only Transport Hardening
- **Allowed Transports:** MCP (JSON-RPC 2.0) over **(a)** `stdio` pipes (default agent subprocess), **(b)** Unix Domain Socket (`0700` dir, `0600` socket, `SO_PEERCRED` asserting `peer_uid == server_uid`), or **(c)** Windows Named Pipe (DACL restricted to current-user SID, `PIPE_REJECT_REMOTE_CLIENTS`). Unauthenticated TCP/HTTP listeners are **prohibited**.
- **JSON-RPC Error Binding & Cancellation:** Failed `tools/call` invocations return `isError: true` with `content: [{"type":"text","text":"<contract-9-json-<=250B>"}]` (raw stack traces / host paths forbidden in JSON-RPC `error.message`). `notifications/cancelled` cooperatively aborts active `ESBMC`/fuzz subprocesses via process-group `SIGTERM`→`SIGKILL` (`<= 100 ms`).
- **Single-Role Session Law:** One MCP connection holds exactly **one** role (`architect | specialist | breaker | human`). Switching roles requires opening a distinct session with its own grant (`MCP_ROLE_FORBIDDEN` on cross-role tool call). The offline `importer` author tag (`SPEC-001` §2.1) is scoped strictly to `RFC-006` CLI assimilation, never remote MCP writes.

### 2.2 Session Grants (`AionRoleGrantV1`, Domain Tag `0xF6`)
- **`actor_role` Is Server-Derived:** Callers **never** pass `role` inside tool arguments; unknown/spoofed `role` fields fail `additionalProperties: false`.
- **Canonical Claims:** `{session_id, role, allowed_node_prefixes[], lang_epoch, issued_at_s, expires_at_s, nonce_b64url, mac_blake3}` where:
  `mac_blake3 = BLAKE3-256-keyed(server_secret_32B, 0xF6 || cbor_canonical(claims_without_mac))` *(or Ed25519 signature over `0xF6 || cbor_canonical(...)` for multi-process hosts)*.
- **Validation & Revocation:** Constant-time `ct_eq_32` MAC check; default TTL `<= 3600 s` (`max 86400 s`); **fail-closed `nonce_b64url` replay store** (hard cap `65,536` unexpired entries per process — **never** LRU-evicts an unexpired nonce; rejects new grants with `MCP_RATE_LIMITED` if unexpired slots are full; requires monotonic per-session sequence IDs `session_seq` and a shared `0600` SQLite WAL store for cross-process replay defense in multi-process Ed25519 mode); **bounded `revoked_sessions` table** (hard cap `16,384` entries, pruned only after grant expiry, fail-closed on new grant issuance if full); `lang_epoch` exact match; prefix-scoped `allowed_node_prefixes` (`SafeRelPath`-style dotted namespaces, no `*` root wildcard for `specialist` unless explicitly granted). Missing, expired, revoked, or replayed grants emit `MCP_AUTH_INVALID` / `MCP_ROLE_FORBIDDEN` and never leak `server_secret_32B`.

### 2.3 Role-to-Partition ACL Matrix (`RFC-011`, `SPEC-002` §2.1)
| Target Slot / Operation | Hash | `architect` | `specialist` | `breaker` | `human` |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `requires`, `ensures`, `effects`, `fp`, `inputs`/`outputs`, `md` | `0xA1` | **RW** | RO (`CONTRACT_HASH_MISMATCH`) | RO | **RW** (`/approve`) |
| `ConstDecl`, `NewtypeDecl`, `ConstSlotDecl`, `StorageSchema` `bd`/`tc` | `0xA1` | **RW** | RO | RO | **RW** |
| `@contract_ext` (all 11 top-level kinds) | `0xA1` | **RW** | RO | RO | **RW** |
| `scalar_oracle` | `0xA2` | **RW** | RO (`ORACLE_HASH_MISMATCH`) | RO | **RW** (`/approve`) |
| `body`, `variants`, `@route`, `MigrateDecl.{b,bx}` | `0xA3` | **RW** | **RW** | RO | **RW** |
| `@body_ext` (`Fn`/`ExternCpp`/`MiniModel`/`MigrateDecl`) | `0xA3` | **RW** | **RW** (`<ns>.fallback`) | RO | **RW** |
| `policy` (20 closed keys), `@policy_ext` (`hybrid.*`) | `0xA4` | **RW** | **RW** *(no Tier-2 `:reassoc`)* | RO | **RW** |
| `@ext` (all 11 kinds), `@deprecated` (`"dep"`) | `adv` | **RW** | **RW** | RO | **RW** |
| Submit counterexample / trigger bounded fuzz / quarantine idiom | — | RO | RO | **RW** (isolated) | **RW** |
| Promote `verified_tier1` idiom / approve `0xA1`/`0xA2` diff | — | Propose | Deny | Deny | **Approve** |

- **Role-Lock Grammar Truth (`RFC-011` §2.2):** Custom Lark role-lock grammars (`C_SPEC_CC`, `B2_SPEC`) block `8/8` tamper attacks but hit `p95=408.2–459.6 µs/tok` on mixed-ASCII `128K` vocabs (failing Contract 2). Production `specialist` MCP **MUST** decode with `B2-obj` `json_schema` role-restricted schemas (omitting `rq`/`en`/`e`/`f`/`so`/`cx`/`in`/`out`/`md` keys under `additionalProperties: false`) **plus** post-parse `aion-ir` cryptographic lock checks asserting `0xA1(n') == 0xA1(n)` AND `0xA2(n') == 0xA2(n)`.
- **Additional `specialist` Hard Blocks:** Cannot modify `ConstDecl`, `NewtypeDecl`, `const_slot`, `ExternCppNode` `AionAbiV1` signature, or raise `fp_reassoc_max_ulp`/`max_ulp > 0` under `:fp :strict` or Tier-2. Cannot write `aion.*` keys or shadow any of the **68 `RESERVED_CONTRACT_KEYS`** (`EXT_CONTRACT_TAMPER`).

---

## 3. MCP Tool Surface, `B2-obj` Decoding & Atomic Commit Protocol

### 3.1 Tool Catalog (`12` Tools, Closed `B2-obj` `json_schema` Envelopes)
| Tool | Allowed Roles | Request Core Fields (`additionalProperties: false`) | Effect / Gate |
| :--- | :--- | :--- | :--- |
| `get_node` | All | `{node_id, format:"c1t_cc"\|"b2_obj", include_receipts?:bool}` | RO; returns `a1..a4` + AST + tier |
| `list_nodes` | All | `{prefix?, kind?, tier?, limit<=64, cursor?}` | RO; deterministic sorted pagination |
| `query_idioms` | All | `{tags?, effect_ceiling?, fp_mode?, isa_bit?, query?, limit<=8}` | RO; verified non-quarantined only (§4) |
| `project_view` | All | `{node_id, lang, simd?, gpu?, mode}` | RO; emits `0444` view + `proj_hash` (`0xD0`) |
| `propose_contract` | `arch`, `human` | `{expected_hashes?, node_b2_obj, intent_note?}` | Writes `0xA1`/`0xA2` (epoch/diff checks) |
| `patch_impl` | `spec`, `arch`, `human` | `{expected_hashes, node_id, patch_b2_obj, idempotency_key?}` | **Primary tuning tool** (`0xA3`/`0xA4`/`adv`) |
| `verify_node` | All | `{node_id, target_tier:"tier1"\|"tier2", run_diff_fuzz?:bool}` | Updates `0xB1`/`0xB2` cache only (never AST); **rejects `target_tier:"tier2"` for `:fp :reassociative` / `fp_reassoc_max_ulp > 0` / `max_ulp > 0` (`FP_REASSOC_UNPROVED`)**; runs `ffi_quarantine` if `:effects [ffi.external]` |
| `submit_counterexample` | `breaker`, `human` | `{node_id, inputs_b2_obj, claimed_clause_idx, expected_err?}` | Replays in `fuzz_tier2` (or `ffi_quarantine` if `:effects [ffi.external]`); quarantines idiom **only** on exact `(0xA1, 0xA2, 0xA3)` reproduction (§4) |
| `run_fuzz_campaign` | `breaker`, `human` | `{node_id, seed?, runs<=100000, budget_ms<=250}` | Bounded `libFuzzer`+`ASan`/`UBSan` under `fuzz_tier2` (or `ffi_quarantine` if `:effects [ffi.external]`) |
| `approve_idiom` | `human` (`arch` prop.) | `{node_id, idiom_id, tags[], isa_mask}` | Inserts `0xF5` record w/ valid `0xB1`/`0xB2` |
| `ingest_human_diff` | `spec`, `arch`, `human` | Exact `RFC-004` §6.1 schema (`base_proj_hash`, `sidecar_path`, `unified_diff`) | One-way advisory re-ingestion |
| `ingest_cpp_header` | `arch` | `{header_rel_path, target_abi?, limit<=16, cursor?}` | Bounded RO preview (`B2-obj`, `<=2048` tok / `<=8 KiB`, no disk mutation; `RFC-006` §4.4, `SPEC-CPP-SHIM-GEN`, `ROADMAP.md`) |

- **Optimistic Concurrency & Idempotency:** Every mutating tool (`patch_impl`, `propose_contract`) carries `expected_hashes: {a1, a2, a3, a4}` (required on `patch_impl`); mismatch emits `MCP_PRECONDITION_FAILED` without mutating disk. Optional `idempotency_key` (`<= 64 B` ASCII) deduplicates retried requests against an in-memory/SQLite TTL ring (`MCP_IDEMPOTENCY_CONFLICT` if same key arrives with a different payload digest).
- **Minimal `patch_impl` Wire Example (`B2-obj` `specialist` Scope, Zero Contract Keys):**
  ```json
  {"expected_hashes":{"a1":"<64hex>","a2":"<64hex>","a3":"<64hex>","a4":"<64hex>"},"node_id":"dsp.relu_fma","patch_b2_obj":{"b":{"k":"Rt","v":{"k":"r","n":"x"}},"po":{"unroll":4}}}
  ```
  *(`patch_b2_obj` schema allows strictly `b`, `bx`, `dep`, `po`, `px`, `ro`, `vs`, `x` with `additionalProperties: false`, matching §2.3's `adv` RW ACL for `@deprecated` mapped to `"dep"` per `RFC-011` §2.3; post-parse `aion-ir` validates `RFC-014` §5.1 / `SPEC-002` §3.2 grace/tombstone fields: `since`, `min_removal_epoch`, `replace_with`, `rule_id`, `msg`, `>= 2` minor releases AND `>= 1` full `:lang-epoch`, single source `crates/aion-ir/src/tombstones.rs`. Contract keys `rq`/`en`/`e`/`f`/`so`/`cx`/`in`/`out`/`md` are rejected both at schema decode AND post-parse via `0xA1`/`0xA2` digest verification.)*

### 3.2 `llguidance` `B2-obj` Fast Path & Post-Parse `aion-ir` Gate (`RFC-011` §2.2, `SPEC-002` §7)
- **Dual-Grammar Cache Key:** `(lang_epoch, role, grammar_hash, tokenizer_vocab_hash, llg_version, slices_config)` cached independently for MCP `B2-obj` `json_schema` and `.aion` `C1t_cc` Lark.
- **Relaxed-String Fast Path:** `llguidance` Draft 2020-12 `json_schema` MUST run with `slices=None` and unconstrained `{"type":"string"}` (`T27`/`T29` mixed-ASCII `128K` subsets: `p95=24.2–46.9 µs`, `p99=55.0–82.6 µs`; `slices=[]` regresses to `p95=529.6 µs`, strict `pattern`s to `p99=416–588 µs`).
- **Mandatory Post-Parse Validation (`crates/aion-ir`):** Every `B2-obj` payload enforces: **AST nesting depth `<= 64`**, **loop unroll `<= 16`** (`ForRange.unroll`/`Policy.unroll`), recursion `@max_depth <= 32`, canonical `ByteLit` escapes & `min(4096 B, <=2048 tok)`, `ShortStr <=160` UTF-8 B (zero C0/C1/bidi/surrogates), `ident <=128 B`, `NsKey` (`\A..\Z`, `3..64 B`), `aion.*` reservation, **68-key `RESERVED_CONTRACT_KEYS` shadow ban**, `ExtVal` caps (`<=8` keys/map, `<=16` elems/arr, depth `<=4`, no `null`, Ryū finite `jfloat`, `<=1024 B`/slot, `<=2048 B` total), duplicate-key rejection, `<=32 KiB`/node & `/line`, `<=512` lines/node, and `<=2048` tokens.
- **4-Phase Hot-Reload:** (1) Stage `(N+1, role)` + verify `grammar_hash`; (2) precompile + canary (`0` errors, `ff_ratio >= 0.06`, `p99 <= 100 µs/tok` on target tokenizer); (3) atomic `ArcSwap` flip; (4) `30 s` quiescent drain (`GRAMMAR_RETIRE_TIMEOUT`).

### 3.3 Atomic Stage-Verify-Commit Pipeline (`patch_impl` / `propose_contract`)
All verification/fuzz subprocesses run under `env -i` deterministic scrubbing (`INFRA-001` §3.2 allowlist: `PATH`, `CARGO_HOME`, `RUSTUP_HOME`, `HOME`, `TMPDIR`, `TZ=UTC`, `LC_ALL=C.UTF-8`, `SOURCE_DATE_EPOCH=1704067200`, `AION_CUDA_TEST_MEM_CAP_MB=1536`, `AION_WAVE_SEED`, lane `ASAN_OPTIONS`/`UBSAN_OPTIONS`), `setsid`, and `/usr/bin/prlimit` (`--core=0`, explicit `--nofile`/`--fsize`).
1. **Stage:** Materialize candidate `.aion` in private temp dir (`O_CREAT|O_EXCL|O_NOFOLLOW`, `0600`). Reject paths violating `SafeRelPath` (`PROJECTION_PATH_ESCAPE`).
2. **Parse & ACL:** `aion-ir` validates codec/AST caps (`depth <= 64`, `unroll <= 16`)/`dep` tombstone rules/68-key ban; role gate enforces `0xA1`/`0xA2` invariance for `specialist` and `expected_hashes` match. **On `adv`-only edits (`@ext`/`@intent`/`@provenance`/`@deprecated`), skip Steps 3–4 and jump straight to Step 5** (zero `codegen_ast_hash` change, zero recompile/re-verify).
3. **Shadow Borrow & True-Linear Check (`RFC-002` §5.1, `RFC-013` §2.4):** Compile in-memory Rust mirror via:
   `prlimit --as=4294967296 --cpu=2 --nofile=256 --core=0 --fsize=67108864 -- rustc --emit=metadata --edition=2024 --crate-type=lib --error-format=json -D unsafe_code -D unused_must_use -o "$SHADOW_TMP/shadow.rmeta" -`
   (tmpfs `$SHADOW_TMP`, never `-o /dev/null`). Because Rust NLL is affine rather than true-linear, `aion-ir` **MUST** also run its true-linear CFG exit checker, banning `let _ = ...`, `drop()`, `forget()`, implicit drop, and early `return`/`?`/`break`/`continue`/`unreachable()` while live `#[must_use]` `RingSlot<'r, T>`, `DmaFence<'r>`, `Linear<T>`, or cross-DLL `ForeignOwned<'lib, T>` (`AionDropFn`) tokens remain unconsumed (`LINEAR_USE_AFTER_MOVE`, `RING_SLOT_STILL_IN_FLIGHT`, `FFI_CROSS_CRT_FREE`).
4. **Tiered Proof / Fuzz & `tier_ceil` Gate (Contracts 3, 6 & 10; `RFC-003` §3.2/§3.4/§4.3, `RFC-013` §3.1/§4/§7.1):**
   - **Tier-1 (`ESBMC 8.9.0` via persistent `.goto` worker):** Run via `crates/aion-verify`'s persistent `.goto` worker (amortizing the `403–541 ms` cold Clang/GOTO frontend so the `300 ms` limit bounds **symex+solve only**; never invoke cold `timeout 0.30s esbmc` directly):
     `prlimit --as=8589934592 --cpu=1 --nofile=128 --core=0 --fsize=67108864 -- timeout -k 0.05s 0.30s /usr/local/bin/esbmc --bitwuzla --floatbv --overflow-check --unsigned-overflow-check --unwind 16 --function <harness> --enforce-contract <fn>`
     (`--no-unwinding-assertions` **STRICTLY FORBIDDEN**; loop bound `entry(@decreases) < @max_iters` per `RFC-013` §3.2; `--bitwuzla` mandatory default solver; `--floatbv` + `--unsigned-overflow-check` mandatory for `RFC-013` §4 IEEE-754 `NaN`/`-0.0`/subnormal/`±Inf` and `overflow=trap` unsigned-wrap parity).
   - **Tier-2 Fallback & `:fp :reassociative` Fail-Closed Rule:** Solver `TIMEOUT > 300 ms` / `UNKNOWN` demotes to Tier-2 (`>= 100,000` `libFuzzer`+`ASan`/`UBSan` runs vs `:scalar-oracle`, `<= 250 ms`) **EXCEPT** nodes declaring `:fp :reassociative`, `fp_reassoc_max_ulp > 0`, or `max_ulp > 0` **MUST fail closed** (`FP_REASSOC_UNPROVED`; Contracts 3 & 6 forbid `:reassociative` outside Tier-1 `:smt-proved`). Tier-2 `fuzz_tier2` omits small `--as` (`RLIMIT_AS`) because Linux `ASan` reserves `~16–20 TiB` virtual shadow space, enforcing physical RAM via cgroup `memory.max` + RSS watchdog + `ASAN_OPTIONS=detect_leaks=1:halt_on_error=1:hard_rss_limit_mb=4096` (`--nofile=64 --core=0 --fsize=32 MiB`). Nodes with `:effects [ffi.external]` execute under `INFRA-001` §4 `ffi_quarantine` (guard-page `PROT_NONE`/`PAGE_NOACCESS` arena canaries + `ASan`/`UBSan`, `--as=unlimited`, cgroup `memory.max`, `hard_rss_limit_mb=2048`, `5s` CPU / `10s` wall / `--nofile=64 --core=0 --fsize=16 MiB`). Multi-algorithm `:variants` require `>= 100k` differential oracle passes.
   - **Transitive `tier_ceil` Enforcement on Commit:** Recompute `tier_ceil = min(self_tier, min_{c ∈ callees} c.tier_ceil)` across affected callers before clearing `patch_impl`. Whenever `tier_ceil == Tier-2`, retain `__builtin_trap()` guards and emit **zero** `[[assume]]`, `__builtin_assume`, `__builtin_unreachable()`, `__restrict`, `noexcept` UB assumptions, or bounds/`Handle<T>`-check elision (`EXIT_UNPROVED_ASSUME=41`, `UNPROVED_ASSUME_FORBIDDEN`).
5. **Commit, Incremental Cache & Rollback:** On pass, `fsync` temp file, atomic `rename` over canonical `.aion`, update SQLite WAL cache, and append `0xF4` audit entry (§6). Preserve node-level object caching under `/opt/aion-build/obj/` keyed by `BLAKE3-256(codegen_ast_hash || compiler_version || flags_hash || mode)` (`RFC-004` §3.1; strict `audit`/`build`/`shadow`/`esbmc` mode isolation) and re-link cached single-node `.aim` capsules with `mold 3.0.0` (`-fuse-ld=/usr/local/bin/mold`; Rust `-C link-arg=-fuse-ld=/usr/local/bin/mold`) within **`< 150 ms`** (`INFRA-001` §5.1, `ROADMAP.md` `v0.1.0` exit gate). On any failure, unlink temp file with zero mutation to `.aion` and return `<= 250 B` Contract 9 JSON (§5).

| Mutated Partition | Receipts Invalidated | Steps 3–4 & Build Cache Effect |
| :--- | :--- | :--- |
| **`adv`** (`@ext`/`@intent`/`@provenance`/`@deprecated`) | None | **Fast path:** skip Steps 3–4, `0` recompile, `0` re-link |
| **`0xA4`** (`policy`, `policy_ext`) | `0xB1` **iff** `fp_reassoc_max_ulp` changed | Re-verify iff `0xB1` invalidated; cached TU re-link if codegen flags shift |
| **`0xA3`** (`body`, `variants`, `@route`, `body_ext`) | `0xB1` + `0xB2` + callers' `tier_ceil` | Run Steps 3–4; recompile single node TU + `<150 ms` `mold` re-link |
| **`0xA1` / `0xA2`** (`contract` / `oracle`) | `0xA1`: `0xB1`/`0xB2` + callers; `0xA2`: `0xB2` + `:variants` fuzz | Run Steps 3–4 (`0xA2`: fuzz gate); recompile affected TUs + `mold` re-link |

---

## 4. Verified Idiom DB (`crates/aion-mcp`, SQLite WAL + `.aib`)

The Idiom DB prevents LLMs from reinventing fragile SIMD/loop/ABI boilerplate by indexing **only proved or oracle-fuzzed patterns**.

- **Storage & OS Hardening:** Local SQLite WAL (`PRAGMA journal_mode=WAL; synchronous=FULL; foreign_keys=ON; busy_timeout=5000`; `0700` dir, `0600` file, excluded from canonical `.aion` git tree, opened via `SafeRelPath` + POSIX `openat2(O_NOFOLLOW, RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)` + `fstat(S_ISREG && st_nlink==1)`; Windows `FILE_FLAG_OPEN_REPARSE_POINT` + `nNumberOfLinks==1`). Zero external network/vector-DB dependencies; ranking uses deterministic SQLite FTS5 + structured filters (`tags`, `effect_ceiling`, `fp_mode`, `isa_bit`, `tier`). Full AST templates store canonical `Tuple-CBOR` (`.aib`, `RFC-011` §2.2.6 caps: `<=64 MiB`, depth `<=64`, no indefinite items/dup keys).
- **Content-Addressed Record (`0xF5`):**
  `idiom_hash = BLAKE3-256(0xF5 || cbor_canonical({idiom_id, lang_epoch, tags, effect_ceiling, fp_mode, isa_mask, a1, a2, a3, receipt_tag, receipt_hash}))`
- **Minimum Record Fields:** `idiom_id` (`Ident`), `idiom_hash`, `lang_epoch`, `tags[]` (`<= 8` closed/NsKey tags, e.g. `simd.unpack_fp16`, `loop.while_inv`, `abi.trampoline_v1`), `effect_ceiling`, `fp_mode` (`strict|reassociative`), `isa_mask` (`u64`), `tier` (`"tier1"|"tier2"`), `receipt_tag` (`"0xB1"|"0xB2"`), `receipt_hash`, `aib_path`, `verifier_ver`, `quarantined` (`bool`), `quarantine_ce_hash?`, `uses_ok` / `uses_total` (`u32`).
- **Admission & Anti-Poisoning Law:**
  1. **Insert Gate:** Unverified, Tier-0, or `:fp :reassociative`-without-`0xB1` patterns are **hard-rejected** (`IDIOM_UNVERIFIED_REJECT`). `abi.*` patterns (e.g., `abi.trampoline_v1`, `ExternCppNode` templates) **MUST** additionally pass Contract 7 & 11 purity checks: `aion_capsule_handshake_v1`, locked `ExternVTable`, caller-owned/`AionDropFn` cross-CRT safety, `noexcept`/SEH trampoline -> `AionStatus`, and `MXCSR`/`VZEROUPPER` isolation strictly at third-party boundaries. `verified_tier1` promotion requires `human` approval (or CI gate signing) plus re-verified `0xB1` receipt matching `(a1, a3, fp_reassoc_max_ulp, verifier_ver)`.
  2. **Epoch & Verifier Check:** Queries skip records whose `lang_epoch != active_epoch` (marked `stale_epoch`) unless caller sets `allow_stale: true` (returns read-only reference tagged `needs_upgrade`).
  3. **`breaker` Quarantine:** `aion-mcp` atomically sets `quarantined = 1` + `quarantine_ce_hash` and logs a `0xF4` event **only** when `submit_counterexample` reproduces a real contract/oracle/UB failure **directly against the idiom's exact `(0xA1, 0xA2, 0xA3)` template/digests** (failures on mutated `0xA3` derivatives log an advisory link only and never poison a valid `verified_tier1` idiom). Quarantined entries are immediately excluded from default `query_idioms` results (`IDIOM_QUARANTINED` on direct fetch); un-quarantine requires a fresh `0xB1`/`0xB2` receipt + `human` sign-off.
- **Bounded Query Budget:** `limit <= 8` (`default 4`); total serialized response **`<= 2048` BPE tokens** (`<= 8 KiB` UTF-8). Excludes raw `ESBMC` traces, secrets, and host paths. Full SQLite DDL, eviction LRU, and scoring weights are split to child card `SPEC-IDIOM-DB-SCHEMA` (§7).

---

## 5. `<= 250`-Token JSON Diagnostic & Repair Schema (Contract 9)

### 5.1 Canonical Envelope & 4-Step UTF-8-Byte Trim
Every error from `aion-mcp`, `aion-ir`, `aion-verify`, `aion-runtime`, or `SPEC-PROJECTION-DIAG-MAP` serializes as **single-line compact sorted-key RFC 8259 JSON** (`ensure_ascii=False`, separators `(",",":")`, LF terminated, **strictly `<= 250` UTF-8 bytes**):
```json
{"error_code":"CONTRACT_HASH_MISMATCH","minimal_counterexample_inputs":{"field":"requires[0]","role":"specialist"},"node_id":"dsp.relu_fma","suggested_ast_repair_op":"revert_contract_fields","violated_clause_idx":0}
```
*(Exact size: **`215` UTF-8 bytes**, canonical sorted-key JSON verified live; `<= 215` tokens worst-case.)*

- **Mandatory 5 Contract 9 Keys:** `error_code` (`[A-Z0-9_]+`, `<= 32 B`), `minimal_counterexample_inputs` (max `2` keys, values sanitized via `RFC-011` §1.2 `encode_bytelit` and `<= 24` UTF-8 B each; zero secrets/paths), `node_id` (`<= 32 B` initial), `suggested_ast_repair_op` (`<= 32 B` initial; all new §5.2 codes are **`<= 16 B`** so Step 3/4 never chops them mid-word), `violated_clause_idx` (`u8`, `0..255`; `255` = resource/timeout abort).
- **Optional Bounded Keys (`SPEC-PROJECTION-DIAG-MAP` §6.1, dropped in Step 4):** `ast_path` (`<= 40 B`), `hash_slot`, `src_line`, `tool`, `omitted_count`.
- **Deterministic 4-Step Trim (`SPEC-002` §6, `RFC-011` §6.3):** While `len(raw_utf8) > 250`: **(1)** clear `minimal_counterexample_inputs` to `{}`; **(2)** truncate `node_id` to `<= 16 B` (char-boundary safe); **(3)** truncate `suggested_ast_repair_op` to `<= 16 B`; **(4)** truncate `node_id` to `<= 8 B` and drop ALL optional keys. Unconditional post-condition: `assert!(raw_utf8.len() <= 250)`. Worst-case Step-4 payload with `32 B` code, `8 B` `node_id`, `16 B` repair op, `violated_clause_idx: 255` = **`176 B`**.
- **Batch Cap & Stall-Aware Repair Loop:** Tool failures emit at most **`K_max = 16`** sorted diagnostics (`severity_rank`, `primary_flag`, `src_line`, `ast_path`, `error_code`). Automated repair loops cap at **`max_repair_iters = 8`** attempts per `(node_id, base_0xA1)` AND abort early on **`2` consecutive identical `(error_code, violated_clause_idx, node_0xA3)` digests** (anti-thrash stall guard), escalating to `architect`/`human` with the last `<= 250 B` diagnostic and `0xF4` `seq` ID.

### 5.2 Registered New Error Codes (`10` Codes, Disjoint from Upstream Catalogs)
Upstream catalogs remain authoritative without duplication: `SPEC-002` §6 (`UNSUPPORTED_LANG_EPOCH`, `EXT_*`, `CONTRACT_HASH_MISMATCH`, `ORACLE_HASH_MISMATCH`, `GRAMMAR_*`), `RFC-002` §5.3 (borrow/alias), `RFC-004` §7.2 (`STALE_PROJECTION_BASE`, `SIDECAR_*`, `TIER2_ASSUME_LEAK`), `RFC-011` §6.3 (`21` syntax/safety codes), `SPEC-PROJECTION-DIAG-MAP` §6.2 (`10` `DIAG_*`/`ESBMC_TIMEOUT_DEMOTED` codes), `SPEC-STENCIL-FMT`, `SPEC-HYBRID-REPLAY-TAPE`, `SPEC-FLIGHT-RECORDER`, `SPEC-AIB-LARGE-LUT`, `SPEC-DIFF-LIFT`. `RFC-005` adds **10 MCP/Idiom codes** (all `suggested_ast_repair_op <= 16 B`):

| `error_code` | Trigger Condition | `suggested_ast_repair_op` |
| :--- | :--- | :--- |
| `MCP_AUTH_INVALID` | Missing, expired, revoked, or bad-MAC `AionRoleGrantV1` | `refresh_grant` |
| `MCP_ROLE_FORBIDDEN` | Session role lacks ACL for tool/partition | `switch_role` |
| `MCP_PRECONDITION_FAILED` | `expected_hashes` != live node `0xA1..0xA4` | `refetch_hashes` |
| `MCP_SCHEMA_INVALID` | `B2-obj` failed `json_schema` or post-parse gate | `fix_b2_obj` |
| `MCP_PAYLOAD_TOO_LARGE` | Request `> 128 KiB`, node `> 32 KiB` / `> 2048` tok | `split_node` |
| `MCP_RATE_LIMITED` | Session QPS, concurrency, or `max_repair_iters`/stall hit | `backoff_escalate` |
| `MCP_IDEMPOTENCY_CONFLICT` | Reused `idempotency_key` w/ different payload digest | `new_idem_key` |
| `IDIOM_UNVERIFIED_REJECT` | Insert lacks valid `0xB1`/`0xB2` receipt or Tier-1 sig | `verify_idiom` |
| `IDIOM_QUARANTINED` | Direct fetch of `breaker`-quarantined idiom | `query_idiom_db` |
| `IDIOM_NOT_FOUND` | Unknown `idiom_id` or `stale_epoch` mismatch | `query_idiom_db` |

---

## 6. Domain Tags (`0xF4..0xF6`), Audit Log & Contract 10/11 / WSL2 Bounds

### 6.1 Disjoint `BLAKE3-256` Domain Tags
*(Disjoint from `0xA1..0xA4`, `0xB1..0xB5`, `0xC0..0xC4`, `0xD0..0xD3`, `0xE0..0xE3`, `0xF0..0xF2`.)*

| Tag | Name | Exact Preimage (`cbor_canonical` = RFC 8949 deterministic) |
| :---: | :--- | :--- |
| **`0xF4`** | `audit_entry_hash` | `0xF4 \|\| prev_entry_hash[32] \|\| cbor_canonical({seq, ts_s, session_id, role, tool, node_id, outcome, diag_code?, before_a1_a4?, after_a1_a4?})` |
| **`0xF5`** | `idiom_record_hash` | `0xF5 \|\| cbor_canonical({idiom_id, lang_epoch, tags, effect_ceiling, fp_mode, isa_mask, a1, a2, a3, receipt_tag, receipt_hash})` |
| **`0xF6`** | `session_grant_mac` | `0xF6 \|\| cbor_canonical({session_id, role, allowed_node_prefixes, lang_epoch, issued_at_s, expires_at_s, nonce_b64url})` *(keyed BLAKE3 / Ed25519)* |

- **Append-Only Audit Log (`0xF4`):** Stored in `0600` SQLite WAL / NDJSON (`prev_entry_hash_0 = 0^32`). Records **zero** secrets, raw prompts, raw compiler stderr, or absolute host paths. Tampering any historical row breaks the rolling `0xF4` chain verified by `aion-wave` / audit CLI.

### 6.2 Security, Contract 10/11 & WSL2 Silicon Bounds
| Bound / Policy | Normative Cap / Setting |
| :--- | :--- |
| JSON-RPC request / `breaker` CE payload | `<= 128 KiB` / `<= 16 KiB` (depth `<= 64`, dup keys rejected) |
| Single AST node / `ByteLit` inline | `<= 32 KiB` & `<= 512` lines & `<= 2048` tok; `min(4096 B, <= 2048 tok)` |
| AST nesting / loop unroll / `@max_depth` | Depth `<= 64` / unroll `<= 16` (`ForRange.unroll`/`Policy.unroll`, `ESBMC --unwind 16`) / recursion `<= 32` |
| `query_idioms` response / `.aib` blob | `<= 8` items & `<= 2048` tok / `<= 64 MiB`, depth `<= 64`, definite-length |
| Diagnostic JSON / batch / repair loop | `<= 250` UTF-8 B / `K_max = 16` / `max_repair_iters = 8` |
| Concurrency / locks / `idempotency_key` | `<= 4` verify jobs/session; global `min(nproc, 16)` CPU slots, `1` GPU lock (`/opt/aion-build/.gpu_sm120.lock`), `1` `mold` queue/`.aim`; `300 s` dedup TTL |
| Build cache & `mold 3.0.0` re-link | `/opt/aion-build/obj/` keyed by `BLAKE3(codegen_ast_hash \|\| ver \|\| flags \|\| mode)` (`audit`/`build`/`shadow`/`esbmc` isolated); `< 150 ms` cached `.aim` re-link (`adv` = `0` rebuild) |
| Subprocess isolation (`INFRA-001` §3.2/§4) | `env -i` scrub + `setsid` + `--core=0`; `rustc`: `--as=4 GiB`, `--nofile=256`, `--fsize=64 MiB`, `-D unsafe_code -D unused_must_use` + true-linear exit check |
| `ESBMC` / Tier-2 / `ffi_quarantine` | `ESBMC` (persistent `.goto`): `--as=8 GiB`, `--nofile=128`, `--fsize=64 MiB`, `300 ms` symex+solve, `--bitwuzla --floatbv --overflow-check --unsigned-overflow-check --unwind 16` (no `--no-unwinding-assertions`); `fuzz_tier2`: `--as=unlimited`, cgroup `memory.max` + `ASAN_OPTIONS=hard_rss_limit_mb=4096`, `>=100k`, `<=250 ms`, `--nofile=64`, `--fsize=32 MiB`; `ffi_quarantine` (`:effects [ffi.external]`): `PROT_NONE` guard canaries + `ASan`/`UBSan`, `--as=unlimited`, `hard_rss_limit_mb=2048`, `5s` CPU / `10s` wall, `--nofile=64`, `--fsize=16 MiB` |
| `tier_ceil` UB / `:reassoc` gate (C3/C6) | Transitive `tier_ceil == Tier-2`: **zero** `[[assume]]`/`__builtin_assume`/`__builtin_unreachable()`/`__restrict`/`noexcept` UB/bounds-check elision (`EXIT_UNPROVED_ASSUME=41`), `__builtin_trap()` active; `:fp :reassociative` fails closed (`FP_REASSOC_UNPROVED`) |
| Capsule & Cross-DLL `ExternCppNode` (C7/C11) | `aion_capsule_handshake_v1` boot discovery (`<=2 ms`); `AionAbiV1` only (zero STL/`Result`/`Option`/exceptions); `RTLD_LOCAL\|RTLD_NOW` / `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR\|LOAD_LIBRARY_SEARCH_SYSTEM32`; `PROT_READ`/`PAGE_READONLY` `ExternVTable` keyed by `(lib_id, semver_range, abi_fingerprint_blake3)`; caller-owned `(ptr, cap, out_len)` or `AionDropFn` (zero cross-CRT `free()`), caller-trampoline Epoch Quiescent decrement; isolated `noexcept`/SEH trampoline (`catch(...) -> AionStatus`); `MXCSR`/denormal + `VZEROUPPER` strictly at third-party boundaries (`__vectorcall`/`sysv_abi`, zero mid-loop ISA branches or `VZEROUPPER` inside AION-to-AION capsules; `RFC-004` §3.2, `RFC-011` §3.1.4) |
| WSL2 backend checks (`RFC-011` §5.2) | `AION_CUDA_TEST_MEM_CAP_MB=1536`, `nvcc -ccbin /usr/bin/g++-13 -arch=sm_120`, `llvm-mca -mcpu=znver4`, `spirv-val --target-env spv1.5` |

---

## 7. Verification Plan, Exit Gates & Child Cards

1. **Role-Isolation & Auth Attack Suite (`v0.1`):** Test forged `role` field in JSON, expired/replayed/bad-MAC `0xF6` grant, cross-prefix write, `specialist` mutation of `0xA1`/`0xA2`/`ConstDecl`/`const_slot`/`fp_reassoc_max_ulp`, `aion.*` & 68-key shadow injection, `breaker` write attempts, and `UDS`/`Named Pipe` wrong-UID reject — assert 100% rejection, zero disk mutation, and `<= 250 B` JSON.
2. **Idiom DB Poisoning & Quarantine Tests (`v0.1`/`v0.2`):** Verify unverified insert rejection (`IDIOM_UNVERIFIED_REJECT`), `breaker` counterexample quarantine removing poisoned idiom from `query_idioms`, `stale_epoch` filtering, `.aib` decode-cap rejections (`>64 MiB`/indefinite/depth `>64`), and `0xF5` hash determinism.
3. **`<= 250 B` Diagnostic Fuzz & Real Tokenizer Gate (`v0.1`):** Property-test all `10` new `MCP_*`/`IDIOM_*` codes + upstream catalogs with `128 B` multi-byte UTF-8 `node_id`s, `4 MiB` C++ walls, bidi/ANSI/NUL payloads, verifying `len(raw_utf8) <= 250` and zero leaks. Benchmark full-AST (`11` decl / `28` expr / `20` `Policy`) role-scoped **`B2-obj` `json_schema`** on real `o200k_base`, `cl100k_base`, `Llama-3`, and `Qwen` weights asserting `p99 <= 100 µs/tok` and `0.0%` bypass of post-parse `aion-ir` gates.
4. **Audit Chain & Concurrency (`v0.1`/`v0.2`):** Verify `0xF4` rolling-chain tamper detection, `expected_hashes` lost-update rejection, `idempotency_key` dedup vs conflict, `30 s` grammar hot-reload drain (`GRAMMAR_RETIRE_TIMEOUT`), and `SPEC-PROJECTION-DIAG-MAP` end-to-end integration.
5. **Pre-Implementation Verification (`docs/rfcs/RFC-005_mcp_roles_and_diagnostics.md`):** Example JSON (`215 B` w/o LF), all `10` new codes (`repair_op <= 16 B`, max Step-4 `165 B` w/o LF; worst-case `32 B` code `176 B` <= `250 B`), zero tag collisions (`0xF4..0xF6`), and zero code-name collisions verified via `/opt/aion-venv/bin/python3` against the active `docs/` tree.
6. **Deferred Child Card (`spawn_child_cards`):**
   - `SPEC-IDIOM-DB-SCHEMA`: Detailed SQLite WAL/FTS5 DDL, deterministic ranking weights, `lru`/size eviction caps, and multi-target `.aib` idiom index migration rules (`pipeline:spec`, `semver:minor`, `v0.2`).
