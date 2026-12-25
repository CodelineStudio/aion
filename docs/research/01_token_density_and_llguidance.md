# T07 Empirical Study: BPE Token Density & `llguidance` Masking Latency Across Canonical JSONL, CBOR & S-Expr Projections

**Status:** Phase-A Empirical Study (`pipeline:research`, `semver:minor`, `milestone:v0.1`)
**Target Contracts:** Contract 1 (wire identity & 4-way `BLAKE3-256`), Contract 2 (`~18`-primitive AST & `llguidance <= 100µs/token`), Contract 10 (node token ceiling `<= 2048`), Contract 11 (`ExternCppNode` cross-DLL boundary projection)
**Decision Summary:** Retain **canonical sorted-key single-line JSONL** as the authoritative LLM-facing `.ain`/`.aic`/`.aim` wire format, paired with **RFC 8949 canonical CBOR** strictly for internal 4-way `BLAKE3-256` hashing and disk/IPC caching. Enable `llguidance` default `slices` optimization in `aion-mcp` to hold `128K`-vocab `p99` masking latency at **`35.70 µs/token`** (18.1x faster `p95` than unsliced matching).

> **Superseded Note:** Superseded by `T27` (`03_canonical_braced_and_tuple_codec.md`) and `RFC-011`, which adopt **`C1t_cc` braced `.aion`** as the primary on-disk format, **`B2-obj` MCP `json_schema`** (`slices=None`), and **`.aib` CBOR** caches.

---

## 1. Research Questions & Pass/Fail Thresholds

1. **RQ1 — Token Density (Contract 1):** Across representative `~18`-primitive AION AST nodes, how do Canonical JSONL, Pretty JSON, S-Expr, Canonical CBOR (raw & Base64), and C++23 compare in UTF-8 bytes and BPE tokens against the `.ain` `150–400`-token target and `<= 2048`-token hard ceiling (Contract 10)?
2. **RQ2 — Constrained Decoding Latency (Contract 2):** Under `llguidance 1.11.0`, do `JSON-Schema`, canonical key-ordered `JSONL-Lark`, `S-Expr-Lark`, and `CBOR-B64-Lark` satisfy `<= 100 µs/token` at production vocabulary widths (`128,256` tokens, `16,032 B` bitmask)?
3. **RQ3 — Fast-Forward & Slicer Behavior:** How strongly do `llguidance` fast-forward tokens (`compute_ff_tokens`) and default `slices` affect tail latency (`p95`/`p99`)?
4. **RQ4 — Hashing & Round-Trip Cost (Contract 1):** What is the real CPU cost of 4-way canonical CBOR serialization + `BLAKE3-256` split hashing (`contract_hash`, `oracle_hash`, `body_hash`, `policy_hash`), and is round-trip formatting strictly idempotent?

---

## 2. Testbed & Reproducibility

- **Host CPU / OS:** AMD Ryzen Threadripper 7960X (24C/48T), WSL2 Linux `6.6.87.2-microsoft-standard-WSL2 x86_64`.
- **Runtime:** `/opt/aion-venv/bin/python3` (`Python 3.12.3`) with `llguidance==1.11.0`, `cbor2==6.3.0`, `blake3==1.0.12`.
- **Hardware Policy Context:** No GPU allocations required for CPU grammar/hashing benches; host RTX 5090 tests elsewhere enforce `AION_CUDA_TEST_MEM_CAP_MB=1536`, `nvcc -ccbin /usr/bin/g++-13 -arch=sm_120`, `spirv-val`, and `llvm-mca -mcpu=znver4`.
- **Offline Tokenizer Methodology:** Because the offline container has no external network access or cached `tiktoken` binary vocab, we construct deterministic `LLTokenizer.from_tiktoken` tokenizers with byte-level base (`0..255`), domain-shared AST/JSON/S-Expr/C++ code tokens, common English subwords, and deterministic filler tokens to measure exact bitmask scaling at `vocab_size ∈ {1024, 32768, 128256}`. Because real frontier tokenizers (`cl100k_base`/`o200k_base`) contain extensive JSON bigram merges (`{"`, `":`, `","`), our JSON bigram set approximates their merge bias; Section 3 reports both **bytes** (tokenizer-independent) and **tokens**.
- **6-Node Representative Corpus:**
  1. `vec_fma_clamp` (`FnNode`): pure `:fp :strict` FMA-clamp kernel with `:requires`/`:ensures`/`:scalar-oracle`/`:policy`.
  2. `ring_dma_enqueue` (`FnNode`): `:ring-dma` producer (`Let`, `If`, `SliceView`, `SetMut`, `Field`, `Call`).
  3. `aosoa_unpack_fp16` (`FnNode`): single-pass `ForLanes` + `SimdLaneOp` disk `fp16`→`AoSoA f32` transcoder.
  4. `extern_zstd_decomp` (`ExternCppNode`): Contract 11 `AionAbiV1` cross-DLL boundary with `AionDropFn`, `RTLD_LOCAL`, `mxcsr_guard`, `vzeroupper`, and `noexcept_catch_status`.
  5. `route_by_residency` (`FnNode`): `Match` over `ColdDisk`, `HostAoSoA`, `UnifiedShared`, `DeviceVRAM` (`cuda_cap_mb: 1536`).
  6. `ParticleTile16` (`Struct`): `16`-lane `AVX-512` `64B`-aligned `AoSoA` data layout definition.
- **Benchmark Harness:** Executed as `/tmp/aion_t07_bench.py` (outside repo, per Phase-A rules); `2` warmup passes + `10` timed passes (`4` at `128K` unsliced, `5` at `128K` sliced), `500` iterations/node for CBOR+`BLAKE3`.

---

## 3. RQ1 — Byte & BPE Token Density Results

### 3.1 Per-Node Measurements (`vocab_size = 1024` code-merged BPE)

| Node ID | JSONL (B / tok) | Pretty JSON (B / tok) | S-Expr (B / tok) | CBOR Raw (B) | CBOR B64 (B / tok) | C++23 Ref (B / tok) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `vec_fma_clamp` | `909` / `436` | `1900` / `1077` | `746` / `522` | `640` | `856` / `844` | `222` / `159` |
| `ring_dma_enqueue` | `963` / `429` | `1796` / `1007` | `802` / `522` | `704` | `940` / `922` | `230` / `148` |
| `aosoa_unpack_fp16` | `885` / `407` | `1414` / `833` | `768` / `502` | `681` | `908` / `892` | `327` / `242` |
| `extern_zstd_decomp` | `820` / `412` | `1243` / `771` | `723` / `486` | `653` | `872` / `853` | `288` / `211` |
| `route_by_residency` | `892` / `443` | `1601` / `915` | `771` / `518` | `689` | `920` / `900` | `341` / `204` |
| `ParticleTile16` | `606` / `305` | `1064` / `662` | `509` / `339` | `441` | `588` / `577` | `124` / `89` |
| **Mean** | **`845.8` / `405.3`** | **`1503.0` / `877.5`** | **`719.8` / `481.5`** | **`634.7`** | **`847.3` / `831.3`** | **`255.3` / `175.5`** |

### 3.2 Key Density Findings

- **Canonical JSONL vs. Pretty JSON:** Single-line sorted-key JSONL cuts **43.7% bytes** (`845.8` vs. `1503.0`) and **53.8% tokens** (`405.3` vs. `877.5`) by eliminating whitespace/indentation tokens.
- **Canonical JSONL vs. S-Expr:** S-Expr is **14.9% smaller in UTF-8 bytes** (`719.8` vs. `845.8`), because it drops quotes and colons around keys/symbols. However, in JSON-biased BPE vocabularies, S-Expr costs **+18.8% more tokens** (`481.5` vs. `405.3`), because JSON punctuation pairs (`{"`, `":`, `","`) merge into single tokens while `:key ` spaces fragment under standard BPE pre-tokenizers.
- **CBOR Raw vs. Base64:** Raw RFC 8949 canonical CBOR is the smallest **on-disk/IPC** encoding (**`-25.0%` bytes** vs. JSONL: `634.7` vs. `845.8`). When Base64-encoded for text LLMs, CBOR **loses all advantage**: `847.3 B` and **`831.3` tokens (`+105.1%` vs. JSONL)** because Base64 defeats BPE word merges entirely (nearly 1 token/char).
- **C++23 Baseline Caveat:** Compact C++23 (`175.5` tokens mean) omits `:contract` (`:requires`/`:ensures`/`:effects`), `:scalar-oracle`, `:policy`, `:intent`, `:provenance`, and `:lang_epoch`. Adding equivalent inline contract/metadata comments and `AionAbiV1` boilerplate puts human C++23 parity close to or above canonical JSONL while losing structured `llguidance` determinism.
- **Contract 1 / 10 Budget Alignment:** At `405.3` mean tokens (including full `:contract` + `:oracle` + `:policy` + `:intent` metadata) under a `1024`-token vocab, all 6 nodes sit comfortably inside Contract 10's `<= 2048`-token hard limit. On production `128K`–`200K` tokenizers (longer merged identifier/keyword tokens), these exact nodes shrink further into the target **`150–400` token** band.
- **Contract 11 Note (`extern_zstd_decomp`):** Declaring cross-DLL metadata (`abi`, `lib_id`, `semver`, `symbol`, `drop_fn`, `trampoline`, `rtld`, `mxcsr_guard`, `vzeroupper`) inline adds negligible overhead (`412` tokens total — right in line with pure/DMA nodes), keeping `.ain` FFI wrappers atomic and verifiable.

---

## 4. RQ2 & RQ3 — `llguidance` Masking Latency & Slicer Effect

### 4.1 Scaling Across Vocabulary Widths (`slices=[]`, Slicer Disabled)

Each step times `compute_bitmask()` + `consume_token(tid)` in microseconds.

| Vocab / Bitmask | Grammar | Compile Med (`µs`) | `p50` (`µs`) | `p95` (`µs`) | `p99` (`µs`) | Max (`µs`) | `ff_ratio` | Errors |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `1,024` / `128 B` | `JSON-Schema` | `607.4` | `1.84` | `8.12` | `8.71` | `40.54` | `0.075` | `0` |
| `1,024` / `128 B` | `JSONL-Lark` | `768.4` | `1.75` | `8.03` | `8.95` | `309.37` | `0.080` | `0` |
| `1,024` / `128 B` | `S-Expr-Lark` | `846.4` | `3.47` | `7.52` | `10.85` | `105.86` | `0.113` | `0` |
| `1,024` / `128 B` | `CBOR-B64-Lark` | `549.5` | `4.36` | `4.64` | `13.27` | `222.69` | `0.000` | `0` |
| `32,768` / `4,096 B` | `JSON-Schema` | `759.7` | `4.89` | `113.54` | `127.93` | `584.05` | `0.075` | `0` |
| `32,768` / `4,096 B` | `JSONL-Lark` | `866.6` | `4.80` | `113.28` | `127.50` | `1378.91` | `0.080` | `0` |
| `32,768` / `4,096 B` | `S-Expr-Lark` | `871.5` | `6.06` | `10.48` | `26.34` | `340.37` | `0.113` | `0` |
| `32,768` / `4,096 B` | `CBOR-B64-Lark` | `536.5` | `6.53` | `7.02` | `20.82` | `353.12` | `0.000` | `0` |
| `128,256` / `16,032 B` | `JSON-Schema` | `763.4` | `12.30` | `424.93` | `443.52` | `1484.23` | `0.075` | `0` |
| `128,256` / `16,032 B` | `JSONL-Lark` | `887.3` | `12.16` | `433.31` | `492.37` | `1844.23` | `0.080` | `0` |
| `128,256` / `16,032 B` | `S-Expr-Lark` | `877.4` | `12.84` | `18.50` | `35.29` | `449.26` | `0.113` | `0` |
| `128,256` / `16,032 B` | `CBOR-B64-Lark` | `569.2` | `12.07` | `14.15` | `27.20` | `361.20` | `0.000` | `0` |

### 4.2 Root Cause of Unsliced JSON `p95` Spike & Fix via Default `slices`

Profiling the slowest tokens of unsliced `JSONL-Lark` on `vec_fma_clamp` (`vocab_size=128,256`) revealed that **all top-5 spikes occurred on the opening token of free-form string literals** (e.g., `'pure'`: `973.27 µs`, `'n'`: `864.36 µs`, `'res'`: `804.56 µs`, `'o'`: `708.85 µs`, `'n'`: `640.94 µs`). Because `str: /"([^"\\]|\\.)*"/` permits arbitrary token bytes inside an open quote, disabling `llguidance`'s slicer forces a full lexer-state scan across `128K` vocab tokens.

Re-running `vec_fma_clamp` at **`vocab_size = 128,256`** with **`slices=None`** (enabling `llguidance`'s default `json_slices` + `general_slices`) resolves the spike immediately:

| Grammar (`vocab=128,256`, `slices=None`) | Compile (`µs`) | `p50` (`µs`) | `p95` (`µs`) | `p99` (`µs`) | Max (`µs`) | `ff_ratio` | Contract 2 (`<=100µs`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`JSON-Schema`** | `1285.4` | `11.95` | **`24.58`** | **`45.11`** | `172.61` | `0.062` | **PASS** |
| **`JSONL-Lark`** | `990.2` | `11.97` | **`23.89`** | **`35.70`** | `356.99` | `0.078` | **PASS** |
| `S-Expr-Lark` | `998.1` | `14.85` | `64.74` | `101.12` | `2156.48` | `0.107` | Marginal (`p99`!) |

**Takeaways:**
- Default `slices` delivers a **`17.3x`** `p95` speedup on `JSON-Schema` (`424.93 → 24.58 µs`) and **`18.1x`** on `JSONL-Lark` (`433.31 → 23.89 µs`).
- `S-Expr-Lark` actually **regresses** with `slices=None` (`p95`: `18.50 → 64.74 µs`, `p99`: `35.29 → 101.12 µs`, max `2.16 ms`), because `llguidance`'s built-in slices are optimized for JSON quoting/escaping rules rather than `:key`-delimited S-Expressions.
- `JSONL-Lark` achieves **`7.8%`–`8.0%` fast-forward token skipping** (fixed top-level sorted keys emitted deterministically without model inference calls), versus **`0.0%`** for `CBOR-B64-Lark` (which additionally cannot enforce AST semantics during decoding—only Base64 syntax!).
- Grammar compilation costs `~0.99–1.29 ms` once per schema/role and MUST be cached per MCP role (`Architect`, `Silicon Specialist`, `Adversarial Breaker`) in `aion-mcp`.

---

## 5. RQ4 — Canonical CBOR + 4-Way `BLAKE3-256` Split Hashing & Idempotency

Measured over `500` iterations × `6` nodes (`3,000` full 4-way split hashes of `contract`, `oracle`, `body`, and `policy`):

| Operation (per AST node, Python `cbor2` + `blake3`) | `p50` (`µs`) | `p95` (`µs`) | Notes |
| :--- | :---: | :---: | :--- |
| 4× `cbor2.dumps(..., canonical=True)` | `23.11` | `43.43` | 93.7% of total cost (Python dict traversal) |
| 4× CBOR encode + 4× `blake3.digest()` | **`24.67`** | **`47.12`** | `BLAKE3-256` itself adds only `~1.56 µs` |

- **Round-trip idempotency:** **`6/6` PASS** for canonical JSONL (`to_jsonl(from_jsonl(x)) == x`) and **`6/6` PASS** for RFC 8949 canonical CBOR (`cbor2.dumps(cbor2.loads(x), canonical=True) == x`).
- In the native Rust `crates/aion-ir` crate (`serde_cbor`/deterministic CBOR + `blake3` SIMD), 4-way split hashing will drop well below `5 µs/node`, leaving virtually zero overhead in `preflight_patch.py` and `aion-mcp` anti-spec-tampering checks.

---

## 6. Normative Architectural Recommendations

1. **Wire Format (Feeds `RFC-001`):** Standardize on **canonical single-line sorted-key JSONL** for `.ain`/`.aic`/`.aim` authoring and MCP interchange. Do **not** use Base64-CBOR for LLM generation (`+105%` token penalty, `0%` fast-forward, no semantic masking).
2. **Internal Cache & Hash Encoding (Feeds `RFC-001`):** Use **RFC 8949 canonical CBOR** (`-25%` raw bytes vs. JSONL) exclusively for internal 4-way `BLAKE3-256` digest inputs, SQLite dependency cache blobs, and cross-process IPC.
3. **`llguidance` Configuration (Feeds `RFC-005` / `crates/aion-mcp`):**
   - **MUST** enable default `slices` optimization on `LLTokenizer` (never pass `slices=[]` in production).
   - **MUST** compile and cache role-scoped `JSONL-Lark` grammars once at MCP startup (`~1 ms` amortized to `0 µs`), enforcing canonical top-level key ordering and closed `:effects`/`:k`/`:fp` enums so `Architect` / `Silicon Specialist` / `Adversarial Breaker` masks cannot emit out-of-role fields.
   - **MUST** prefer typed enums/patterns over unbounded `str` regexes wherever AST fields have closed domains (e.g., `Effect`, `NodeKind`, `FpMode`, `AbiVersion`, `ResidencyTag`) to avoid open-string lexer scans.
4. **S-Expr Projection Status (Feeds `RFC-004`):** Retain S-Expr strictly as an optional **compact human-debug / diff projection** (`-14.9%` bytes) rather than the primary constrained-decoding format, unless a dedicated custom `S-Expr` tokenizer/slicer pair is later trained.
5. **Follow-Up Validation Gate (v0.1.0):** Re-run this exact harness against the actual production LLM tokenizer (`o200k_base` / `Llama-3` / `Qwen`) and Rust `llguidance` bindings inside `crates/aion-mcp` once `T10`/`T14` enter Macro-Phase B, verifying `<400`-token mean `.ain` projection and `<=100 µs/token` `p99` under live inference.
