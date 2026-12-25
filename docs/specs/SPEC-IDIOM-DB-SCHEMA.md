# SPEC-IDIOM-DB-SCHEMA: SQLite WAL/FTS5 DDL, Ranking Weights & LRU Eviction for Verified Idiom DB

**Status:** Phase-A Specification (`Task #40`, `pipeline:spec`, `semver:minor`, `milestone:v0.2`)
**Target Crates:** `crates/aion-mcp` (primary), `crates/aion-ir`, `crates/aion-verify`, `crates/aion-runtime`
**Contracts:** Enforces Contracts **1** (`0xF5`/`0xFD` `BLAKE3-256`), **2** (`B2-obj` MCP, `.aib` `Tuple-CBOR`), **3** (`:fp :strict`/`:reassociative`), **5** (closed `:effects` lattice), **6** (Tier-1/2 receipts, zero Tier-2 `[[assume]]`), **7** (read-only capsules), **8** (`isa_mask`, WSL2 caps), **9** (`<= 250` B JSON), **10** (DoS bounds & safe open), **11** (`abi.*` & `libsqlite3` isolation).
**Upstream / Siblings:** `RFC-005` §4/§6/§7 (`0xF4..0xF6`, `query_idioms`, `approve_idiom`, `submit_counterexample`), `RFC-008` (`0xFC` `abi_fingerprint_blake3`), `RFC-011` (`C1t_cc`/`B2-obj`/`.aib`/`ByteLit`), `SPEC-001` §1/§9/§11, `SPEC-002` §3.1/§6, `SPEC-AIB-LARGE-LUT` (`#39`).
**Verifier:** Inline Python `sqlite3` (`3.45.1`, FTS5) + `cbor2` + `blake3` suite (§7.1).

---

## 1. Scope, Storage Topology & Hardening Baseline

This spec closes the `RFC-005` §7.6 child card by defining the normative SQLite WAL/FTS5 schema, closed bit encodings, deterministic ranking weights, crash-safe LRU eviction, and multi-target `.aib` index snapshot/migration rules for the local Verified Idiom DB.

1. **Additive `semver:minor` Boundary (`SPEC-002` §1):** Preserves `RFC-005`'s `0xF5` `idiom_record_hash` preimage, `query_idioms`/`approve_idiom` envelopes, and `RFC-011`'s frozen `11` node `k` / `28` expr tags / `58` top-level keys (`RFC-013`) unchanged. Adds disjoint domain tag **`0xFD`** (`idiom_index_hash`, §5.1) — clear of `0xA1..0xFB` and `RFC-008`'s `0xFC`.
2. **On-Disk Layout (Excluded from Canonical `.aion` Git Tree):**
   - `<idiom_root>/` (`0700`, uid-owned): contains `idioms.sqlite` (`0600`), `-wal`/`-shm` (`0600`), and `idioms/<idiom_id>.aib` (`0600`, canonical `Tuple-CBOR` per `RFC-011` §2.2.6, or `AIBL` v1 for large LUTs per `#39` — always `<= 64 MiB`).
   - **Zero External Services:** No network sockets, vector DBs, or remote embedding models.
3. **Cross-Platform Safe Open (Contract 10, `RFC-011` §1.2):** Every DB, sidecar, and `.aib` open validates `SafeRelPath` (`\A(?!\.{1,2}(?:/|\Z))[A-Za-z0-9._-]+(/(?!\.{1,2}(?:/|\Z))[A-Za-z0-9._-]+)*\Z`, `1..256` UTF-8 B) and opens via **POSIX/Linux** `openat2(O_NOFOLLOW|O_CLOEXEC, RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)` (macOS: `O_NOFOLLOW` + per-component `openat`) + `fstat(S_ISREG && st_nlink == 1)` (mode `<= 0600`), or **Windows** `CreateFileW` (`FILE_FLAG_OPEN_REPARSE_POINT`) + `GetFileInformationByHandle` (regular non-reparse, `nNumberOfLinks == 1`).
4. **Contract 11 `libsqlite3` Boundary Hygiene:** `crates/aion-mcp` prefers statically bundled `sqlite3` (C ABI compiled `-fno-exceptions`). If dynamically linked, load exclusively via `RTLD_LOCAL|RTLD_NOW` / `LOAD_LIBRARY_SEARCH_SYSTEM32` into a `PROT_READ` `ExternVTable` (`noexcept` -> `AionStatus`).
5. **Non-Goals:** Storing raw `ESBMC` traces, secrets, host absolute paths, mutable AST nodes, or Tier-0/unverified scratch drafts; replacing `0xF4` audit logging; cross-host distributed replication.

---

## 2. Mandatory SQLite `PRAGMA`s, Canonical DDL & Bit Encodings

### 2.1 Connection-Time Hardening `PRAGMA` Profile
Applied on **every** reader/writer connection open before any query executes (reject open with `IDIOM_DB_SCHEMA_MISMATCH` if `journal_mode != 'wal'` or `user_version` unsupported):

| `PRAGMA` | Mandatory Value | Rationale |
| :--- | :--- | :--- |
| `journal_mode` / `synchronous` | `WAL` / `FULL` | Crash-safe concurrent reads + durable `0xF5`/quarantine commits |
| `foreign_keys` / `trusted_schema` | `ON` / `OFF` | Referential integrity; blocks untrusted SQL functions/triggers |
| `busy_timeout` / `secure_delete` | `5000` / `ON` | Bounded contention wait (`5 s`); zeroes deleted/evicted pages |
| `temp_store` / `mmap_size` | `MEMORY` / `0` | Avoids `/tmp` temp leaks & truncated-file `SIGBUS` mappings |
| `cache_size` / `auto_vacuum` | `-16384` / `INCREMENTAL` | Caps page cache at `16 MiB`; bounds disk bloat post-eviction |
| `user_version` | `1` | Schema epoch version checked on open (§5.2) |

### 2.2 Schema DDL (`user_version = 1`, Verified on SQLite `3.45.1` + FTS5)

```sql
CREATE TABLE idioms (
  idiom_pk        INTEGER PRIMARY KEY AUTOINCREMENT,
  idiom_id        TEXT    NOT NULL UNIQUE CHECK (length(CAST(idiom_id AS BLOB)) BETWEEN 1 AND 128),
  idiom_hash      BLOB    NOT NULL UNIQUE CHECK (length(idiom_hash) = 32),   -- 0xF5 BLAKE3-256
  lang_epoch      INTEGER NOT NULL CHECK (lang_epoch >= 1),
  effect_mask     INTEGER NOT NULL CHECK (effect_mask BETWEEN 0 AND 255),    -- §2.3 closed u16
  fp_mode         INTEGER NOT NULL CHECK (fp_mode IN (0, 1)),                -- 0=strict, 1=reassoc
  fp_reassoc_ulp  INTEGER NOT NULL CHECK (fp_reassoc_ulp BETWEEN 0 AND 16),
  isa_mask        INTEGER NOT NULL,                                          -- u64 LE bitcast (§2.3)
  tier            INTEGER NOT NULL CHECK (tier IN (1, 2)),                   -- 1=tier1, 2=tier2
  receipt_tag     INTEGER NOT NULL CHECK (receipt_tag IN (1, 2)),            -- 1=0xB1, 2=0xB2
  receipt_hash    BLOB    NOT NULL CHECK (length(receipt_hash) = 32),
  a1_hash         BLOB    NOT NULL CHECK (length(a1_hash) = 32),
  a2_hash         BLOB    NOT NULL CHECK (length(a2_hash) = 32),
  a3_hash         BLOB    NOT NULL CHECK (length(a3_hash) = 32),
  aib_path        TEXT    NOT NULL UNIQUE CHECK (length(CAST(aib_path AS BLOB)) BETWEEN 5 AND 256),
  aib_blake3      BLOB    NOT NULL CHECK (length(aib_blake3) = 32),          -- BLAKE3(file_bytes)
  aib_bytes       INTEGER NOT NULL CHECK (aib_bytes BETWEEN 1 AND 67108864), -- <= 64 MiB
  verifier_ver    TEXT    NOT NULL CHECK (length(CAST(verifier_ver AS BLOB)) BETWEEN 1 AND 64),
  summary         TEXT    NOT NULL DEFAULT '' CHECK (length(CAST(summary AS BLOB)) <= 160),
  tags_csv        TEXT    NOT NULL CHECK (length(CAST(tags_csv AS BLOB)) BETWEEN 1 AND 520),
  quarantined     INTEGER NOT NULL DEFAULT 0 CHECK (quarantined IN (0, 1)),
  quarantine_ce   BLOB    CHECK (quarantine_ce IS NULL OR length(quarantine_ce) = 32),
  pinned          INTEGER NOT NULL DEFAULT 0 CHECK (pinned IN (0, 1)),
  uses_ok         INTEGER NOT NULL DEFAULT 0 CHECK (uses_ok >= 0),
  uses_total      INTEGER NOT NULL DEFAULT 0 CHECK (uses_total >= uses_ok),
  created_at_s    INTEGER NOT NULL CHECK (created_at_s >= 0),
  last_access_s   INTEGER NOT NULL CHECK (last_access_s >= created_at_s),
  CHECK (tier = receipt_tag),
  CHECK (fp_mode = 0 OR (tier = 1 AND receipt_tag = 1)),                     -- Contracts 3 & 6
  CHECK (fp_mode = 1 OR fp_reassoc_ulp = 0),
  CHECK (quarantined = 0 OR quarantine_ce IS NOT NULL),
  CHECK (quarantined = 1 OR quarantine_ce IS NULL)
);
CREATE TABLE idiom_tags (
  idiom_pk INTEGER NOT NULL REFERENCES idioms(idiom_pk) ON DELETE CASCADE,
  tag      TEXT    NOT NULL CHECK (length(CAST(tag AS BLOB)) BETWEEN 3 AND 64),
  PRIMARY KEY (tag, idiom_pk)
) WITHOUT ROWID;
CREATE TABLE idiom_ce_links (
  link_pk    INTEGER PRIMARY KEY AUTOINCREMENT,
  idiom_pk   INTEGER NOT NULL REFERENCES idioms(idiom_pk) ON DELETE CASCADE,
  ce_hash    BLOB    NOT NULL CHECK (length(ce_hash) = 32),
  derived_a3 BLOB    NOT NULL CHECK (length(derived_a3) = 32),
  is_exact   INTEGER NOT NULL CHECK (is_exact IN (0, 1)),                    -- 1=quarantine, 0=advisory
  recorded_s INTEGER NOT NULL CHECK (recorded_s >= 0),
  UNIQUE (idiom_pk, ce_hash)
);
CREATE TABLE idiom_gc_queue (
  aib_path    TEXT    PRIMARY KEY CHECK (length(CAST(aib_path AS BLOB)) BETWEEN 5 AND 256),
  aib_blake3  BLOB    NOT NULL CHECK (length(aib_blake3) = 32),
  queued_at_s INTEGER NOT NULL CHECK (queued_at_s >= 0)
) WITHOUT ROWID;
CREATE TABLE idiom_migrations (
  mig_pk       INTEGER PRIMARY KEY AUTOINCREMENT,
  from_ver     INTEGER NOT NULL CHECK (from_ver >= 0),
  to_ver       INTEGER NOT NULL CHECK (to_ver > from_ver),
  index_blake3 BLOB    NOT NULL CHECK (length(index_blake3) = 32),           -- 0xFD snapshot
  applied_at_s INTEGER NOT NULL CHECK (applied_at_s >= 0)
);
CREATE TABLE idiom_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;

CREATE INDEX idx_idioms_filter ON idioms (quarantined, lang_epoch, tier, fp_mode, effect_mask);
CREATE INDEX idx_idioms_lru    ON idioms (pinned, quarantined, last_access_s, tier DESC, uses_ok, aib_bytes DESC);
CREATE INDEX idx_idioms_hashes ON idioms (a1_hash, a2_hash, a3_hash);

CREATE VIRTUAL TABLE idioms_fts USING fts5(
  idiom_id, tags_csv, summary, verifier_ver,
  content='idioms', content_rowid='idiom_pk',
  tokenize='unicode61 tokenchars ''._-'''
);
```

- **FTS5 External-Content Sync Triggers:** Mandatory `idioms_ai` (`AFTER INSERT`), `idioms_ad` (`AFTER DELETE` emitting `'delete'`), and `idioms_au` (`AFTER UPDATE OF idiom_id, tags_csv, summary, verifier_ver` emitting `'delete'` then re-insert). `tokenchars '._-'` preserves dotted/hyphenated tokens (`simd.unpack_fp16`, `x86-avx512`, `esbmc-8.9.0`) as atomic search terms.
- **Tag Cap Enforcement:** `aion-mcp` inserts `1..=8` sorted unique tags per idiom into `idiom_tags` (`NsKey` regex `\A[a-z][a-z0-9_]*\.[a-z0-9_.-]+\Z`, `3..64 B`) and sets `tags_csv = join(tags, ",")` (`<= 520 B`). `idiom_meta` pins `schema_ver`, `active_lang_epoch`, `last_gc_s`, and `last_index_0xfd`.

### 2.3 Closed Bit Encodings (`effect_mask` & `isa_mask`)

| `effect_mask` Bit | Mask | `SPEC-001` §1 Effect | `isa_mask` (`u64` -> SQLite `i64`) |
| :---: | :---: | :--- | :--- |
| *(none)* | `0x00` | `"pure"` (empty side-effect set) | Two's-complement bitcast `u64 <-> i64` preserves all `64` bits (incl. bit `63`, never JSON float above `2^53`; `B2-obj` encodes `u64` as decimal string when `>= 2^53`). |
| `b0..b3` | `0x01..0x08` | `arena.alloc`, `clock.read`, `device.dispatch`, `ffi.external` | Bits `0..11` frozen (`SPEC-001` §9: `scalar-ref`..`iree-npu`). |
| `b4..b7` | `0x10..0x80` | `io.fs`, `io.net`, `mem.arg_mut`, `state.ephemeral` | Bits `12..63` additive (`SPEC-002` §3.1, write-once forever). |

- **Exact Subset Filter Law (Contract 5):** Caller supplies `caller_eff_mask` (`0..255`). Eligible idioms satisfy `(i.effect_mask & (~caller_eff_mask & 255)) = 0` — `"pure"` (`0x00`) satisfies every caller without special cases.
- **Target Match Law:** Optional `isa_bit` (`0..63`) tests `(i.isa_mask & (1 << isa_bit)) != 0` using the bound `i64` bitcast.

---

## 3. Safe FTS5 Query Sanitizer & Deterministic Ranking Weights

### 3.1 Injection-Safe FTS5 Query Construction (`IDIOM_QUERY_INVALID`)
Untrusted caller strings **never** pass raw into FTS5 `MATCH` (blocks `NEAR`, `*`, `NOT`, column filters, unmatched quotes, and SQL syntax errors). Parameterized bindings (`?` / `:name`) are mandatory for every SQL value:
1. Require `len(raw_utf8) <= 256` and `limit in 1..=8` (default `4`).
2. Extract identifier tokens matching `[A-Za-z0-9._-]+`; reject if count `> 16` or any token `> 64 B` (`IDIOM_QUERY_INVALID`). If `query` is omitted/empty, skip `idioms_fts` (`fts_pts = 0`).
3. Quote each token literally (`"term"`) and join with `OR` (`match_mode="any"`, default) or `AND` (`match_mode="all"`).

### 3.2 Exact Fixed-Point Ranking Formula (`0..10000` Basis Points)

| Signal | Max `bps` | Weight | Exact Formula (Integer Arithmetic After `bm25` Quantization) |
| :--- | :---: | :---: | :--- |
| **FTS5 Lexical Match** | `3500` | `35%` | `fts_pts = CAST(ROUND(MIN(1000.0, MAX(0.0, (-bm25(idioms_fts, 4.0, 2.0, 1.5, 1.0)) * 200.0))) AS INTEGER)`; term `= (fts_pts * 35) / 10` *(column weights: `id=4.0, tags=2.0, summary=1.5, verifier=1.0`)* |
| **Verification Tier** | `2500` | `25%` | `2500` if `tier == 1` (`0xB1` `:smt-proved`), else `800` (`tier == 2`, `0xB2` `>= 100k` fuzz) |
| **Target ISA Match** | `1500` | `15%` | `1500` if `isa_bit_mask != 0 && (i.isa_mask & isa_bit_mask) != 0`, else `0` |
| **Smoothed Success** | `1500` | `15%` | `((i.uses_ok + 1) * 1500) / (i.uses_total + 2)` *(Laplace-smoothed; `0/0 -> 750`)* |
| **Epoch Freshness** | `500` | `5%` | `500` if `i.lang_epoch == active_epoch`, else `0` (`allow_stale: true` read-only ref) |
| **Recency** | `500` | `5%` | `500` if `age <= 86400 s` (`1 d`); `250` if `age <= 604800 s` (`7 d`); else `0` |

- **Total Order & Tie-Breakers:** `ORDER BY score_bps DESC, i.tier ASC, i.uses_ok DESC, i.idiom_hash ASC LIMIT :limit` (guarantees identical ordering for identical DB state and `now_s`).
- **Small-Corpus FTS5 Note:** SQLite's `bm25()` yields negative IDF (so `-bm25 < 0`, clamped to `fts_pts = 0`) whenever a query term matches `> 50%` of indexed rows; ranking degrades smoothly to `tier + isa + success + epoch + recency`.
- **Bounded Response Budget (`RFC-005` §4):** Default `limit = 4`, max `8`; serialized JSON strictly `<= 8192` UTF-8 B (`<= 2048` BPE tokens). Live worst-case 8-item payload (`160 B` summary, hex digests, `u64` string `isa`) measures **`4,483 B`**. Excludes raw `ESBMC` traces, secrets, and host absolute paths.
- **Read-Path Access Touch:** `last_access_s` updates are **deferred** via bounded in-memory batching (`<= 60 s` flush, `BEGIN IMMEDIATE`) so read-heavy `query_idioms` calls do not serialize on the WAL write lock.

---

## 4. Admission, Quarantine, Hard Caps & Crash-Safe LRU Eviction

### 4.1 Admission, Verification & Quarantine Rules (`RFC-005` §4)
1. **Insert Gate (`approve_idiom`):** Reject unverified/Tier-0 rows and any `fp_mode=1` (`:reassociative`) lacking `tier=1 && receipt_tag=1` (`IDIOM_UNVERIFIED_REJECT`). Recompute `0xF5` `idiom_hash` and `.aib` `BLAKE3-256` before insert (`IDIOM_HASH_MISMATCH` on drift).
   - **`abi.*` Purity Gate (Contracts 7 & 11):** Any idiom tagged `abi.*` must pass `aion_capsule_handshake_v1`, `PROT_READ` `ExternVTable`, caller-owned/`AionDropFn` safety (zero cross-CRT `free`), caller-trampoline Epoch Quiescent decrement, `noexcept`/SEH -> `AionStatus`, and boundary-only `MXCSR`/`VZEROUPPER`.
   - **`.aib` Decode Caps (`RFC-011` §2.2.6):** File `<= 64 MiB`, depth `<= 64`, array `<= 65536`, map `<= 64`, definite-length RFC 8949 canonical CBOR only, zero duplicate keys, zero raw CBOR embedded in `.aion`.
2. **Quarantine Law (`submit_counterexample`):** Insert every counterexample into `idiom_ce_links`. Set `idioms.quarantined = 1` + `quarantine_ce = ce_hash` (and emit `0xF4` audit entry) **iff `is_exact == 1`** (reproduced against exact `(a1_hash, a2_hash, a3_hash)`). Failures on mutated `0xA3` derivatives log `is_exact = 0` advisory links only and never poison a valid `tier1` idiom. Default `query_idioms` filters `quarantined = 0`; direct fetch returns `IDIOM_QUARANTINED`. Un-quarantine requires a fresh `0xB1`/`0xB2` receipt + `human` sign-off.
3. **Quarantined Tombstone Protection:** Quarantined rows are **excluded from LRU eviction** so poisoned `idiom_hash` digests cannot silently disappear and be re-admitted; they are bounded separately by `max_quarantined_rows = 4,096` (oldest `is_exact` entry replaced only on explicit `human` prune).

### 4.2 Hard Storage Caps & Deterministic LRU Eviction (`IDIOM_CAP_EXCEEDED`)

| Resource | Hard Default Cap | Configurable Range | Eviction / Failure Action |
| :--- | :---: | :---: | :--- |
| Live `idioms` rows (`quarantined=0`) | `50,000` | `1,000..=200,000` | LRU evict to `<= 90%` high-water mark (`45,000`) |
| Quarantined rows (`quarantined=1`) | `4,096` | `256..=16,384` | Refuse auto-evict; emit `IDIOM_CAP_EXCEEDED` |
| `.aib` blob pool total bytes | `512 MiB` | `64 MiB..=2 GiB` | LRU evict to `<= 90%` (`460 MiB`); reject single `> 64 MiB` |
| Single `idioms.sqlite` file | `256 MiB` | `32 MiB..=1 GiB` | `wal_checkpoint(TRUNCATE)` + `PRAGMA incremental_vacuum(1024)` |
| WAL file (`-wal`) soft/hard cap | `16 MiB` / `64 MiB` | Fixed | Passive checkpoint at `16 MiB`; `TRUNCATE` at `64 MiB` |
| `idiom_ce_links` rows per idiom | `64` | `8..=256` | Prune oldest `is_exact = 0` advisory link on insert |

- **Eviction Order & Atomic Transaction (`BEGIN IMMEDIATE`):**
  1. Select victims with `WHERE pinned = 0 AND quarantined = 0 ORDER BY last_access_s ASC, tier DESC, uses_ok ASC, aib_bytes DESC, idiom_hash ASC LIMIT :batch` (evicts coldest, lowest-tier, least-successful, largest `.aib` first; `idiom_hash ASC` breaks ties deterministically).
  2. In the **same transaction**, `INSERT OR IGNORE INTO idiom_gc_queue(aib_path, aib_blake3, queued_at_s)` for each victim, then `DELETE FROM idioms WHERE idiom_pk IN (...)` (cascades `idiom_tags`/`idiom_ce_links`; `idioms_ad` updates FTS5).
  3. **Post-`COMMIT` Crash-Safe Unlink:** Sweep `idiom_gc_queue` via `SafeRelPath` open -> verify `BLAKE3` matches (guards against racing replacement) -> `unlink` -> delete queue row. Orphans surviving a crash are reclaimed on next startup sweep.
  4. **Fail-Closed Gate:** If `pinned = 1` or `quarantined = 1` rows prevent dropping below cap after eviction exhausts candidates, abort the new insert with **`IDIOM_CAP_EXCEEDED`** (zero corruption to existing rows).

---

## 5. Multi-Target `.aib` Index Snapshot (`0xFD`) & Migration Rules

### 5.1 Disjoint `0xFD` Index Snapshot & `0xF5` Record Identity
- **`0xF5` (`idiom_record_hash`, unchanged from `RFC-005` §4/§6):**
  `BLAKE3-256(0xF5 || cbor_canonical({idiom_id, lang_epoch, tags, effect_ceiling, fp_mode, isa_mask, a1, a2, a3, receipt_tag, receipt_hash}))`
- **`0xFD` (`idiom_index_hash`, new portable snapshot digest; disjoint from `0xA1..0xFC`):**
  `BLAKE3-256(0xFD || cbor_canonical({"entries":[[idiom_id, idiom_hash, lang_epoch, aib_blake3, aib_bytes], ...], "fmt":"idiom_index_v1", "lang_epoch":E, "schema_ver":V}))`
  *(Entries sorted ascending by UTF-8 `idiom_id`; excludes `quarantined=1`, `last_access_s`, `uses_ok`, `uses_total`, and host paths so reproducible multi-target builds share bit-identical `0xFD` digests.)*

### 5.2 Forward Schema Migrations, `lang_epoch` Evolution & Multi-Target `isa_mask`
1. **SQLite `user_version` Migrations (`v -> v+1`):** Run only inside an exclusive startup transaction after writing a verified `0xFD` snapshot + `0600` backup copy (`idioms.sqlite.bak.<v>`). Record `(from_ver, to_ver, index_blake3, applied_at_s)` in `idiom_migrations`, run `INSERT INTO idioms_fts(idioms_fts) VALUES('integrity-check')` and `PRAGMA integrity_check(1)`. On any mismatch or unknown future `user_version > max_supported`, **fail closed** with `IDIOM_DB_SCHEMA_MISMATCH` without touching the DB.
2. **`:lang-epoch` Filtering & `AutoUpgrade`:** Queries default to `lang_epoch = active_epoch`; older rows are marked `stale_epoch` and excluded unless `allow_stale: true` (returns read-only reference tagged `needs_upgrade`, never auto-admitted as verified). After `AutoUpgrade(k -> k+1)` (`SPEC-002` §5, `0xB3` chain), upgraded idioms enter as **new rows** carrying fresh `(lang_epoch=k+1, 0xA1..0xA3, 0xB1/0xB2, 0xF5)` — historical `k` rows remain untouched until LRU eviction or explicit prune.
3. **Multi-Target `.aib` & `isa_mask` Evolution (`SPEC-002` §3.1):**
   - Adding a new hardware backend allocates an unused write-once bit in `12 <= bit <= 63` (no SQLite DDL change, `user_version` stays `1`).
   - Re-targeting an existing idiom (e.g., adding `arm64-sve2` `bit 4` or `cuda-sm120` `bit 6` variant) updates `a3_hash`, requires a fresh `0xB1` or `>= 100k` `0xB2` oracle receipt, recomputes `0xF5`, and updates `idiom_index_hash` (`0xFD`). Existing rows keep serving prior targets without downtime.
   - WSL2 target validation rules apply per `RFC-011` §5.2: `x86-avx512`/`avx2` (`llvm-mca -mcpu=znver4`), `cuda-sm120` (`nvcc -ccbin /usr/bin/g++-13 -arch=sm_120`, `AION_CUDA_TEST_MEM_CAP_MB=1536`), `slang-spirv` (`spirv-val`, `llvmpipe`), `arm64-neon` (QEMU functional-only).

---

## 6. Contract 9 Diagnostics (`<= 250` UTF-8 B) & MCP `B2-obj` Integration

All `query_idioms` / `approve_idiom` payloads use `RFC-011` §2.2 **`B2-obj` `json_schema`** (`additionalProperties: false`, unconstrained `{"type":"string"}`, zero `prefixItems`) + post-parse `aion-ir` checks. Errors emit compact sorted-key JSON (`SPEC-002` §6 4-step UTF-8 trim, `encode_bytelit` sanitization, `suggested_ast_repair_op <= 16 B`, zero host paths):

| `error_code` | Source | Trigger Condition | `suggested_ast_repair_op` | Live B |
| :--- | :---: | :--- | :--- | :---: |
| `IDIOM_UNVERIFIED_REJECT` | `RFC-005` | Missing `0xB1`/`0xB2`, Tier-2 `:reassociative`, or `abi.*` purity fail | `verify_idiom` | `196 B` |
| `IDIOM_QUARANTINED` | `RFC-005` | Direct fetch of `breaker`-quarantined (`is_exact=1`) idiom | `query_idiom_db` | `184 B` |
| `IDIOM_NOT_FOUND` | `RFC-005` | Unknown `idiom_id` or `stale_epoch` mismatch (`allow_stale=false`) | `query_idiom_db` | `183 B` |
| `IDIOM_DB_SCHEMA_MISMATCH` | **New** | `journal_mode != 'wal'`, bad/future `user_version`, integrity fail | `migrate_idiom_db` | `196 B` |
| `IDIOM_CAP_EXCEEDED` | **New** | Row/pool/quarantine cap full after exhausting LRU victims | `evict_or_prune` | `196 B` |
| `IDIOM_HASH_MISMATCH` | **New** | Recomputed `0xF5`, `.aib` `BLAKE3-256`, or `0xFD` digest mismatch | `recompute_0xf5` | `201 B` |
| `IDIOM_QUERY_INVALID` | **New** | `query > 256 B`, `> 16` terms, `limit > 8`, bad `effect_mask`/FTS op | `sanitize_query` | `200 B` |

---

## 7. Live Verification Evidence & Remaining `v0.2` Exit Gates

### 7.1 Container Verification Results (2026-12-25)
Verified via `/opt/aion-venv/bin/python3` (`sqlite3 3.45.1` + FTS5, `cbor2`, `blake3`):
- **DDL, Constraints & Bit Encodings:** `WAL`/`user_version=1`/`CHECK` gates verified — `fp_mode=1` on `tier=2` rejected with `IntegrityError`; `u64` bit `63` `isa_mask` round-tripped & matched via bitwise `&`; closed `effect_mask` subset check excluded `ffi.external`/`device.dispatch`/`mem.arg_mut` for `pure` (`0x00`) callers.
- **Selective Ranking & Integrity:** On a `2,000`-row corpus, selective query `'"simd.unpack_fp16" OR "unpack"'` with `isa_bit=63` ranked `bench.kernel_0042` #1 (`score_bps=9400`, `fts_pts=1000`); `idioms_fts` `'integrity-check'` passed after `INSERT`, `UPDATE`, and `DELETE` eviction; `quarantined=1` rows were excluded from both `query_idioms` and LRU eviction.
- **Micro-Benchmarks (`2,000` rows, `temp_store=MEMORY`, `mmap_size=0`, `synchronous=FULL`):**
  - `1,000` indexed + FTS5 inserts (`BEGIN IMMEDIATE`): **`28.69 ms`**.
  - `200` broad ranked queries (`1,000` matching rows/query): `p50 = 0.575 ms`, `p95 = 0.613 ms`, **`p99 = 0.648 ms`**.
  - `200` selective ranked queries: `p50 = 0.032 ms`, `p95 = 0.059 ms`, **`p99 = 0.064 ms`**.
  - Bulk LRU eviction (`500` rows) + `wal_checkpoint(TRUNCATE)`: **`6.37 ms`**, `db_bytes = 1,560,576 B` (`~1.49 MiB` for `1,500` rows), `wal_bytes = 0 B`.
- **Digests & Budgets:** `0xFD` canonical CBOR snapshot (`4` rows, `416 B`, `h_0xFD=e3f539dd02e1`); worst-case `8`-item JSON response **`4,483 B`** (`<= 8,192 B` cap); **`7/7`** Contract 9 diagnostics verified `<= 250` UTF-8 B (`183..201 B`, max `201 B`).

### 7.2 Open `v0.2` Exit Gates (No New Child Cards Required)
1. **Runtime Implementation (`crates/aion-mcp`):** Bundled `sqlite3` driver (or `RTLD_LOCAL` `ExternVTable`), `openat2`/reparse loader, deferred `last_access_s` batch flusher, `idiom_gc_queue` startup crash-recovery sweep, and `0xFD` export/import CLI.
2. **Adversarial & Concurrency Suite:** Multi-reader/single-writer `TSan` stress tests, FTS5 injection fuzz (`NEAR`/`*`/NUL/bidi/overlong), `512 MiB` pool-cap enforcement, `pinned=1`/`quarantined=1` exhaustion (`IDIOM_CAP_EXCEEDED`), and `is_exact=0` vs `is_exact=1` quarantine isolation tests.
3. **Migration & Backend Gates:** `user_version` `1 -> 2` rollback fault-injection test; `ESBMC` (`prlimit --as=8589934592`, `300 ms`) & `>= 100k` fuzz validation for admitted idiom templates (zero Tier-2 `[[assume]]`); `o200k_base`/`cl100k_base`/`Llama-3`/`Qwen` `B2-obj` `p99 <= 100 µs/tok` gate for `query_idioms`/`approve_idiom`; WSL2 checks (`llvm-mca -mcpu=znver4`, `nvcc -ccbin /usr/bin/g++-13 -arch=sm_120`, `AION_CUDA_TEST_MEM_CAP_MB=1536`, `spirv-val`).
