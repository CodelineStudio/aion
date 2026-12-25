# AION Master Contracts (Foundational Invariants)

**Status:** Phase-A Skeleton (Converged alongside `RFC-001`..`RFC-007` and `INFRA-001`)
**Governance:** `semver:major` — Breaking changes to any contract below require explicit human `/approve` from `kuncarous`.

This document defines the 11 non-negotiable architectural invariants that every RFC, critic review, and implementation crate must satisfy.

---

## Contract 1: Content-Addressed Wire Identity & 4-Way Split Hashing (`RFC-001`, `RFC-011`)
- **Active `RFC-011` Baseline:** Pretty-canonical braced `.aion` (`C1t_cc`) is the primary on-disk format across `.ain` (1 atomic node, target `150–400` BPE tokens), `.aic` (co-located capsule), and `.aim` (composition/unity-build/dylib manifest), superseding the legacy verbose JSONL primary format. MCP tool payloads use **`B2-obj`** (Draft 2020-12 `json_schema` + post-parse string/validation checks), internal IPC uses **`B2`** (`prefixItems`), binary caches use RFC 8949 **`Tuple-CBOR` (`.aib`)**, and raw binary literals use **`ByteLit`** (`<= min(4096 B, 2048 tok)`).
- Every node carries an explicit `:lang-epoch` integer (`>= 1`) and 4 independent `BLAKE3-256` digests computed over normalized canonical CBOR (RFC 8949 deterministic encoding):
  1. `contract_hash`: Normalized `:inputs`, `:outputs`, `:requires`, `:ensures`, `:effects`, ABI layout rules.
  2. `oracle_hash`: Normalized `:scalar-oracle` AST (mandatory whenever `:variants` exist).
  3. `body_hash`: Active implementation AST or map of `:variants`.
  4. `policy_hash`: Memory, SIMD tiling, prefetch, residency, and dispatch overrides.
- **Anti-Spec-Tampering Law:** Any mutation to `:body`, `:variants`, or `:policy` MUST NOT alter `contract_hash` or `oracle_hash`. `preflight_patch.py` and `aion-mcp` enforce this cryptographically.
- `BLAKE3-256` is mandatory everywhere; `CRC32` is strictly limited to static compiler opcode tables.

## Contract 2: Sugar-Free Canonical AST & `llguidance` Grammar (`RFC-001`, `RFC-011`, `RFC-013`, `T07`)
- Baseline schema (`RFC-011`, updated by `RFC-013`): **11 top-level declaration kinds**, **28 expression/atom tags**, **68 `RESERVED_CONTRACT_KEYS`**, and **`top_keys=58`** (superseding the initial ~18-primitive draft).
- Inline metadata on every top-level node: `:intent`, `:provenance`, `:effects`, optional `:latency-budget-us`.
- Canonical grammar MUST compile to a deterministic `llguidance` `B2-obj` `json_schema` (plus post-parse `aion-ir` string/key checks) / CFG mask with `<= 100µs/token` masking overhead and idempotent round-trip formatting (`format(parse(x)) == x`).

## Contract 3: Type System, Refinements, Float Determinism & `AoSoA` Striping (`RFC-001`, `RFC-003`)
- Fixed-width explicit scalar primitives (`u8..u64`, `i8..i64`, `f16`, `bf16`, `f32`, `f64`, `bool`, `Handle<T>`). No implicit integer widening or UB signed overflow.
- `Batch<Struct, N>` lowers deterministically to ISA-matched `AoSoA` tiles (`16` lanes/`64B` AVX-512, `8` lanes/`32B` AVX2, `4` lanes/`16B` NEON, warp-coalesced `SoA` on GPU).
- Floating-point semantics default to IEEE-754 `:fp :strict` (parity on `NaN`, `-0.0`, subnormals, rounding). `:fp :reassociative` (FMA/tree reductions) is permitted ONLY inside Tier-1 `:smt-proved` nodes with proved finiteness and non-NaN inputs.

## Contract 4: `:auto` Arena/Ring Memory, `:policy` Control & Shadow `rustc` Borrow (`RFC-002`)
- Lifetime-annotation-free `:auto` defaults map via escape analysis to `:epoch-arena` (bump reset per epoch), `:ring-dma` (page-locked fenced N-stage rings), and `:slab-generational` (`u32 index + u32 generation` handles).
- AI `:policy` overrides (`2MB` HugePages, `hwloc` CCD/NUMA pinning, `64B`/`128B` padding, prefetch distance, unroll `<=16`, `:fine-grained-linear`) remain fully checked.
- Every modified node projects an in-memory Rust mirror compiled with `rustc --emit=metadata` (~30–50ms) enforcing disjoint `SliceMut` aliasing, arena/DMA lifetime non-escape, and `Send`/`Sync` data-race freedom across parallel CCD fibers.

## Contract 5: Closed Algebraic `:effects` & Deterministic Replay (`RFC-003`)
- Closed effect lattice: `pure`, `mem.arg_mut`, `state.ephemeral`, `arena.alloc`, `device.dispatch`, `io.fs`, `io.net`, `clock.read`, `ffi.external`.
- No caller may invoke a callee whose effects exceed the caller's declared effect set.
- External effects (`io.*`, `clock.read`, `ffi.external`) route exclusively through static capability structs supporting `--record-tape` deterministic epoch replay.

## Contract 6: Tiered Verification Calculus & Proof-Gated `[[assume]]` (`RFC-003`, `T08`)
- **Tier 1 (`:smt-proved`):** Two-stage `ESBMC` compositional contract check (`__ESBMC_requires`/`__ESBMC_ensures`/`__ESBMC_assigns`): Stage A builds/caches `--output-goto <capsule.goto>` outside the `300 ms` cap; Stage B runs `--binary <capsule.goto> --bitwuzla --floatbv --overflow-check --unsigned-overflow-check` under hard OS `prlimit` (`8 GiB` AS, `300 ms`/node symex+solve wall-clock). Receipt keyed by `BLAKE3-256(0xB1 || contract_hash || body_hash || u32_le(fp_reassoc_max_ulp) || verifier_version)`. Unlocks `[[assume(...)]]`, `__restrict`, `noexcept`, bounds-check elision, and proved `:fp :reassociative`.
- **Tier 2 (`:fuzz-sanitized`):** Automatic fallback if `ESBMC` exceeds 300ms: in-memory `libFuzzer` + `ASan`/`UBSan` + `:scalar-oracle` (`>=100k` runs, `<=250ms`), receipt keyed by `BLAKE3-256(0xB2 || contract_hash || oracle_hash || body_hash || verifier_version)` (`0xB2`). **HARD LAW:** Tier-2 nodes MUST NEVER emit unproved `[[assume]]` UB; lightweight `__builtin_trap()` guards remain active.
- Multi-algorithm `:variants` MUST pass `>=100,000` differential edge-case fuzz batches against `:scalar-oracle` (bit-exact or within declared ULP tolerance).

## Contract 7: Whole-Path Silicon Capsules, Copy-and-Patch & Dual Projections (`RFC-004`, `RFC-007`)
- Hardware gating happens **once at boot** (`--package=isa-dylibs` or page-segregated `--package=fat-static`). Zero mid-loop ISA/vendor branches and zero `VZEROUPPER` stalls inside AION-to-AION capsules.
- Preserve `__vectorcall` (Win64) and `sysv_abi` (Unix) across internal SIMD capsule calls.
- Boot micro-probe (`<=2ms`, hardware-signature cached) bakes calibrated constants (cache tiles, GPU crossover `N`, arena masks, resolved function targets) via Copy-and-Patch stencils before locking pages `PROT_READ | PROT_EXEC` (`PAGE_EXECUTE_READ` on Windows).
- Human projections (`--lang=cpp23|rust`, `--simd=*`, `--gpu=*`) are deterministic, read-only, `#line`-annotated; human edits re-enter solely as advisory diffs via `ingest_human_diff`.

## Contract 8: `:storage-layout` Disk Transcoders & Residency-Aware Routing (`RFC-007`)
- Separate bytes-at-rest (`:storage-layout`: endianness, packed offsets, bitfields, `fp16`/`i16`, `ESBMC`-verified truncation bounds) from `:runtime-layout` (`AoSoA`).
- Synthesize single-pass in-register SIMD unpack/transpose kernels from `mmap`/`io_uring` straight into `AoSoA` tiles or pinned DMA rings.
- Combine compile-time Roofline filtering, runtime residency tags (`ColdDisk`, `HostAoSoA`, `UnifiedShared`, `DeviceVRAM`), and live `gpu_queue_saturated()` checks across pre-split branchless entry points. Enforce `AION_CUDA_TEST_MEM_CAP_MB=1536` on host RTX 5090 tests.

## Contract 9: Role-Separated MCP & `<=250`-Token JSON Diagnostics (`RFC-005`)
- MCP enforces cryptographic role isolation: `Architect` owns contracts/oracles, `Silicon Specialist` mutates only `:body`/`:variants`/`:policy`, `Adversarial Breaker` generates counterexamples/fuzzers.
- All compiler/verifier/fuzzer/shader errors normalize into structured JSON `<=250` tokens: `{error_code, node_id, violated_clause_idx, minimal_counterexample_inputs, suggested_ast_repair_op}`. Raw C++ template error walls are prohibited.

## Contract 10: Parser, Solver, Memory & FFI Security Bounds (`INFRA-001`, `RFC-006`)
- Hard static bounds: AST nesting depth `<= 64`, single-node token budget `<= 2048` (target `.ain <= 400`), loop unroll factor `<= 16`, recursion/expansion depth bounded.
- Every `:effects [ffi.external]` node is tested under guard-page arena canaries + `ASan`/`UBSan` quarantine; live hot-swap capsules drain active epoch counters before unloading.

## Contract 11: Dynamic Library Gate-Level Discovery & Cross-DLL Multi-Version ABI (`RFC-006`, `RFC-007`)
- **Startup Gate Discovery:** At boot (within the `<=2ms` gate), the loader discovers both optimal ISA AION capsules and available third-party shared libraries via a declarative `.aim` `:extern-libs` capability manifest (ordered tier fallback: e.g., GPU/AVX-512/AVX2/scalar vendor libs), validating ABI version ranges, required symbols, and optional SHA-256/Authenticode digests.
- **Secure Isolation & Zero Global Symbol Collisions:** Load third-party libraries by canonical/manifest path with `RTLD_LOCAL | RTLD_NOW` (POSIX; optional `dlmopen` namespace isolation on glibc, with opt-in `.aim` `fallback_local_now` when `LM_ID_NEWLM` pools exhaust per `RFC-008`) and `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32` (Windows — blocking `PATH` hijacking), plus `win_restricted_search_user_dirs` / `WIN_SEARCH_USER_DIRS` (`LOAD_LIBRARY_SEARCH_USER_DIRS` with scoped `AddDllDirectory`/`RemoveDllDirectory` cookies when sibling dep dirs are required, per `RFC-008`). Bind every resolved symbol ONCE into a page-aligned, `PROT_READ` / `PAGE_READONLY`-locked `ExternVTable` keyed by `(lib_id, semver_range, abi_fingerprint_blake3)` so multiple versions of the same DLL coexist safely in one process.
- **Strict `#[repr(C)]` Capsule Wire ABI (`AionAbiV1`):** Zero C++ STL types, zero Rust `repr(Rust)` layouts, zero RTTI, and zero C++/SEH exceptions may cross any `.dll`/`.so`/`.dylib` boundary. Every AION capsule exports `aion_capsule_handshake_v1(const AionHostCaps*, AionCapsuleDescriptor*)` verifying `contract_hash`, `lang_epoch`, and ISA mask at gate load time.
- **Cross-CRT / Cross-Heap Safety (Windows & POSIX):** Allocations NEVER cross mismatched CRT heaps (`ucrtbase`/MT/MD/Debug/Release). Cross-DLL buffers MUST be either caller-owned (`:epoch-arena`/`:ring-dma` `(ptr, cap, out_len)`) or paired with an explicit `AionDropFn(ctx, ptr, size, align)` tied to the allocating DLL and tracked by an atomic **Epoch Quiescent Counter** before `FreeLibrary`/`dlclose`.
- **Boundary Hygiene:** Every third-party C++ boundary runs inside a `noexcept` / `catch(...)` -> `AionStatus` trampoline and normalizes `MXCSR`/denormal flags and `VZEROUPPER` strictly at third-party transitions (zero penalty inside AION-to-AION capsules). Lookahead arena planning allocates `AoS` directly for FFI-bound data or fuses `AoSoA`→`AoS` swizzles into the epilogue.
