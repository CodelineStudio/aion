# INFRA-002: Windows/macOS Cross-DLL, CRT, SEH & Authenticode CI Runner

**Status:** `spec:green` | **Milestone:** `v0.3.0` (scales through `v1.0.0`) | **SemVer:** `minor`
**Governs:** `crates/aion-runtime`, `crates/aion-codegen-cpu`, `crates/aion-mcp`, native Windows/macOS CI orchestration
**Enforces:** Master Contracts `1, 2, 4, 6, 7, 9, 10, 11` (WSL2 companion enforces Contract `8`)
**Upstream:** `INFRA-001`, `RFC-002` (§6), `RFC-004` (§3.2), `RFC-008`, `RFC-011`, `RFC-014`, `SPEC-001` (§4/§10), `SPEC-002` (§5–§6), `SPEC-STENCIL-FMT` (§6–§9), `SPEC-PROJECTION-DIAG-MAP`, `#43` (`SPEC-ABI-SIGN-TRUST`)

---

## 1. Purpose, Scope, Non-Goals & Baseline Parity

`INFRA-002` specifies **`aion-ci-native`**, the deterministic, resource-bounded CI conformance runner executing Contract 11 cross-DLL, CRT-heap, SEH/exception, signing, W^X/HVCI, and page-alignment gates on **native Windows (`x86_64`, `aarch64`)** and **macOS (`arm64` Apple Silicon)** agents. It complements Linux WSL2 `aion-wave` (`INFRA-001`), which cannot execute `LoadLibraryExW`, `ucrtbase` `/MT`-vs-`/MD`, Win64 SEH, `WinVerifyTrust`, `SecStaticCodeCheckValidity`, or Apple Silicon `16 KiB` pages.

- **In Scope:** (1) 4×4 MSVC CRT heap matrix + `clang-cl`/MSVC cross-builds; (2) `LoadLibraryExW` anti-hijack & `AddDllDirectory` isolation; (3) `AionAbiV1` (`0x0001_0000`) LLP64/LP64 wire, `0xFC` pairing & multi-version `ExternVTable` sealing; (4) Win64 SEH `__try`/`__except`, `_resetstkoflw()`, C++ `catch(...)`, `MXCSR`/`FPCR`/`VZEROUPPER` hygiene; (5) slot-global quiescent drain & `FreeLibrary`/`dlclose`; (6) offline `WinVerifyTrust` & `SecStaticCodeCheckValidity`; (7) Windows HVCI/ACG & macOS Hardened Runtime W^X fallbacks; (8) Contract 9 normalized diagnostics (`<= 250` UTF-8 B).
- **Non-Goals:** Replacing `INFRA-001` Linux/WSL2 lanes (`llvm-mca -mcpu=znver4`, `spirv-val`, `nvcc -ccbin /usr/bin/g++-13 -arch=sm_120`, `AION_CUDA_TEST_MEM_CAP_MB=1536`); PKI trust-anchor distribution, CRL/OCSP cache refresh, or signing-key rotation (`#43 SPEC-ABI-SIGN-TRUST`); 72h fuzzing (`INFRA-003`).
- **`RFC-011` Baseline Parity:** Fixtures use `C1t_cc` pretty-canonical braced `.aion` (2-space indent, zero tabs/CRLF, universal `::`, hybrid explicit `return`, `?`, `break`/`continue` banned in `for_lanes`), MCP validation uses `B2-obj` Draft 2020-12 `json_schema` (unconstrained `type: string`, `additionalProperties: false`, zero `prefixItems`, `slices=None`) + post-parse `aion-ir` checks, caches use `Tuple-CBOR` (`.aib`, `<= 64 MiB`, depth `<= 64`), and binary atoms respect `ByteLit <= min(4096 B, node <= 2048 tok)`.

---

## 2. Native Runner Fleet, Pinned Toolchains & Ephemeral Isolation

### 2.1 Runner Matrix & Required Pinned Tools
| Runner Label | OS / Arch | Pinned Toolchain & Verification Utilities | Notes |
| :--- | :--- | :--- | :--- |
| `win11-x64-msvc` | Windows 11 `x86_64` | MSVC `cl.exe`/`link.exe` (`v19.4x`), Windows SDK (`dumpbin.exe`, `signtool.exe`, `wintrust.lib`), `clang-cl` (`LLVM 23.1.8`), `rustc 1.101.0`, `gflags`/AppVerifier | Primary CRT, SEH, `WinVerifyTrust`, ACG/HVCI lane |
| `win11-arm64-msvc` | Windows 11 `arm64` | MSVC ARM64 cross/native (`v19.4x`), Windows SDK, `rustc 1.101.0` (`aarch64-pc-windows-msvc`), `signtool.exe` | ARM64 Windows `FPCR`, `LoadLibraryExW`, SEH |
| `macos-arm64-xcode` | macOS 15 `arm64` | Xcode Clang (pinned SDK), `rustc 1.101.0` (`aarch64-apple-darwin`), `codesign`, `security`, `otool`, `lipo`, `TSan`/`ASan`/`UBSan` | `16 KiB` pages, `FPCR`, Hardened Runtime |

Missing any required pinned tool fails closed (`EXIT_TOOLCHAIN_MISSING = 20`). Optional WSL2 parity cross-checks remain gated inside `INFRA-001` (`nvcc -ccbin /usr/bin/g++-13 -arch=sm_120`, `AION_CUDA_TEST_MEM_CAP_MB=1536`, `llvm-mca -mcpu=znver4`, `spirv-val`).

### 2.2 Workspace Layout, Headless Safety & Environment Scrub
- **Short Isolated Paths:** Windows uses `C:\aion\w\<run_id>\` (`obj\`, `bin\`, `pki\`, `receipts\`, `tmp\`) to stay well below `MAX_PATH=260` and avoid spaces/quoting hazards; macOS uses a case-sensitive APFS clone volume `/opt/aion/w/<run_id>/` (`0700` dirs, `0600` files, owned by the ephemeral runner UID). `tmp\` and `pki\` are wiped unconditionally in Stage `4` (even on crash).
- **Scrubbed Process Environment:**
  - **Windows:** `CreateProcessW` builds an explicit allowlisted environment block (`SystemRoot`, `TEMP`/`TMP`→run `tmp\`, `CARGO_HOME`, `RUSTUP_HOME`, `TZ=UTC`, `LC_ALL=C.UTF-8`, `SOURCE_DATE_EPOCH=1704067200`, `AION_WAVE_SEED`, lane sanitizer vars). Ambient user/system `PATH` is stripped to `%SystemRoot%\System32` only (never containing workspace build dirs) to prevent accidental DLL masking.
  - **macOS:** `env -i` preserves only `PATH=/usr/bin:/bin`, `HOME`/`TMPDIR`→run `tmp/`, `CARGO_HOME`, `RUSTUP_HOME`, `TZ=UTC`, `LC_ALL=C.UTF-8`, `SOURCE_DATE_EPOCH=1704067200`, `AION_WAVE_SEED`, and lane sanitizer vars (zero `DYLD_*` ambient injection).
- **Headless Dialog Suppression (Windows):** Test harnesses MUST call `SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX)` and route `_CrtSetReportMode(_CRT_WARN|_CRT_ERROR|_CRT_ASSERT, _CRTDBG_MODE_FILE)` + `_CrtSetReportFile(..., _CRTDBG_FILE_STDERR)` so Debug CRT (`/MTd`/`/MDd`) faults fail deterministically instead of hanging on modal GUI dialogs.

---

## 3. DAG Stages & OS Resource-Cap Envelopes

### 3.1 Ordered Execution Stages
| Stage | Name | Parallelism | Gate Condition |
| :---: | :--- | :--- | :--- |
| `0` | Pre-Flight & Bounds | Serial (`<= 1s`) | Toolchain pins, `RFC-011` syntax/`B2-obj`/`.aib` caps, `AION_MAX_EXT_LIB_BYTES = 64 MiB`, `SafeRelPath` |
| `1` | Cross-Matrix Build | Bounded (`min(cpu, 8)`) | CRT 4×4 matrix, `clang-cl`↔MSVC pair, TU-split stubs, versioned `.dll`/`.dylib`, ephemeral test signing |
| `2` | Isolation & Trust | Parallel | `WIN-02`/`WIN-03`/`WIN-07`, `MAC-01`/`MAC-02`/`MAC-03`, Tier-2 `[[assume]]` / `__assume` scan |
| `3` | CRT, SEH, Drain & W^X | Serialized for PageHeap/AppVerifier/`TSan` (macOS) | `WIN-01`/`WIN-04`/`WIN-05`/`WIN-06`/`WIN-08`, `MAC-04`/`MAC-05`/`MAC-06` |
| `4` | Receipt & Wipe | Serial | Normalized Contract 9 JSONL receipts, zero secret audit, wipe `tmp\`/`pki\` |

### 3.2 Windows Job Objects & macOS `setrlimit` Profiles
Windows has no POSIX `prlimit`; `aion-ci-native` wraps every child process inside a **Windows Job Object** (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, `JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION`, `JOB_OBJECT_LIMIT_ACTIVE_PROCESS=32`) plus an external wall-clock watchdog (`TerminateJobObject` on timeout). macOS uses `setsid` + `setrlimit` + `SIGTERM` → `50ms` → `SIGKILL`.

| Profile | Windows Job (`ProcessMem` / `JobTime`) | macOS `setrlimit` (`--data` / `--cpu`) | Wall Cap | Notes |
| :--- | :---: | :---: | :---: | :--- |
| `compile_sign` | `8 GiB` / `60s` | `8 GiB` / `60s` | `90s` | MSVC/Xcode/`rustc`/`signtool`/`codesign` |
| `dll_gate_std` | `2 GiB` / `10s` | `2 GiB` / `10s` | `15s` | Loader, handshake, `0xFC`, `FPCR`/`MXCSR`, W^X |
| `crt_pageheap` | `4 GiB` / `30s` | `4 GiB` / `30s` | `45s` | PageHeap/`gflags` (Win) or `MallocGuardEdges` (macOS) |
| `tsan_drain` | `N/A` *(no Win `TSan`)*‡ | *RSS cap `4 GiB`*† / `30s` | `60s` | macOS `TSan` `slot_ptr`/`epoch_state`/unload stress (`MAC-06`); Win uses `crt_pageheap` / `asan_quarantine` |
| `asan_quarantine` | *RSS cap `2 GiB`*† / `15s` | *RSS cap `2 GiB`*† / `15s` | `20s` | `ASAN_OPTIONS=detect_leaks=0:halt_on_error=1:quarantine_size_mb=64:hard_rss_limit_mb=2048` |

†*Sanitizer virtual-shadow caveat:* `ASan` (Windows/macOS) and `TSan` (macOS/Linux only) reserve multi-TiB virtual address space on 64-bit targets, so strict `RLIMIT_AS` fails at startup. Enforce physical memory via runner RSS polling (`GetProcessMemoryInfo` / `proc_pid_rusage`) + `ASAN_OPTIONS=hard_rss_limit_mb=...` (`detect_leaks=0` on Windows/macOS where LSan is unsupported; leak checks use CRT debug heap snapshots on Win Debug and `leaks --atExit` on macOS).
‡*No Windows `TSan` support:* Upstream LLVM/Clang does not support `-fsanitize=thread` on Windows MSVC / `clang-cl` targets. Data-race checking for `epoch_state`/`slot_ptr`/`pending_foreign_drops` is enforced by Linux (`INFRA-001` `ABI-05`) and macOS (`MAC-06`) `TSan` (plus optional `loom`/Miri on portable Rust slot logic), paired with Windows-native stress + PageHeap/AppVerifier/`ASan` (`WIN-06`).

---

## 4. Windows Cross-DLL, CRT, SEH & Authenticode Matrix (`WIN-01..WIN-08`)

Every wave touching `aion-runtime`, `ExternCppNode`, or stencil loading MUST satisfy `WIN-01..WIN-08` (PR runs fast subset; Nightly/Release runs full 4×4 + PageHeap):

| ID | Verification Domain | Exact Procedure & Negative Assertions | Pass Criterion |
| :--- | :--- | :--- | :--- |
| **`WIN-01`** | **4×4 CRT Heap Matrix & `clang-cl` Pair** | Build host × callee across `/MT`, `/MD`, `/MTd`, `/MDd` (16 pairs) + `clang-cl` host ↔ MSVC `/MT` callee (incl. lowered `Result<T,E>` → `AionStatus + T* out_ret[, E* out_err]` & `Option<T>` → `has_val + out_ret`). Test (a) caller-owned `(ptr, cap, out_len)` w/ `:epoch-arena` watermark rollback & `:ring-dma` `CpuWrite -> Free` (no bump cursor), (b) callee-owned `AionDropFn(ctx, ptr, size, align)` (`ForeignOwned<'lib, T>`), (c) negative untrusted-output traps (`*out_len > cap`, `ptr==NULL`, `drop_fn==NULL`, non-pow2 `align`, `size > 64 MiB`, `ptr+size` overflow), (d) deliberate cross-CRT `free()` probe under PageHeap/AppVerifier. | 16/16 + `clang-cl` valid pairs pass; 0 Debug CRT asserts; negative output traps return `ERR_OOB`/`ERR_INVALID_ARG`; deliberate cross-CRT free caught as `FFI_CROSS_CRT_FREE` |
| **`WIN-02`** | **Anti-Hijack `LoadLibraryExW`** | Open via `CreateFileW(FILE_FLAG_OPEN_REPARSE_POINT)` → `GetFileInformationByHandle` (`nNumberOfLinks == 1`, non-reparse) → `GetFileSizeEx <= 64 MiB` → handle-scoped `SHA-256` → `GetFinalPathNameByHandleW`. Plant decoy DLLs of identical filename in CWD and poisoned `PATH`. Test default `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR \| LOAD_LIBRARY_SEARCH_SYSTEM32` AND sibling-dep mode `+ LOAD_LIBRARY_SEARCH_USER_DIRS` with scoped `AddDllDirectory`/`RemoveDllDirectory` cookies. Negative: reparse symlink, hardlink (`nNumberOfLinks > 1`), `> 64 MiB`, and `AddDllDirectory` *without* `USER_DIRS`. | Decoys never loaded; cookie-scoped sibling loads pass; `AddDllDirectory` w/o `USER_DIRS` fails closed; symlink/hardlink/`>64 MiB` rejected (*note:* OS `\KnownDlls\` precedence still overrides listed system DLLs) |
| **`WIN-03`** | **Multi-Version `ExternVTable` & `0xFC`** | Load `acme_dsp_v1.dll` and `acme_dsp_v2.dll` exporting identical symbol `acme_fir_f32` via per-handle `GetProcAddress`. Key `ExternVTable` by `(lib_id, normalized_semver, abi_fingerprint_blake3)`. Negative: swapped-signature pair test for `0xFC`; deliberate write to sealed `PAGE_READONLY` vtable page. | Both versions coexist with zero collision; swapped signatures emit distinct `0xFC` digests; `AIONVT1\0` magic & `entry_count <= 4096`; write raises `ACCESS_VIOLATION` |
| **`WIN-04`** | **`AionAbiV1` LLP64 & `__vectorcall`** | `_Static_assert` wire layouts under LLP64 (`AionHostCaps` `32/8`, `AionCapsuleEntry` `32/8`, `AionCapsuleDescriptor` `64/8`, `AionVTableHeader` `64/8`). Negative handshake suite: bad `abi_version`, unknown `flags` bits, `reserved != 0`, `strnlen > 255`, unsorted/dup `entries[]`, cross-epoch `prev_contract_hash` / missing `0xB3`. Inspect disassembly (`dumpbin /DISASM`) of internal AION-to-AION SIMD calls vs `extern "C"` boundary stubs. | Exact offsets/sizes on `x64` & `arm64`; all negative handshakes return exact `AionStatus` (`1`/`2`/`6`/`7`); `__vectorcall` preserved w/ **0** internal `VZEROUPPER`; strict `extern "C"` on boundary |
| **`WIN-05`** | **TU-Split SEH, `_resetstkoflw()` & `MXCSR`** | Compile capsule TUs `/EHs-c- /GR-`. Split stub TUs per `RFC-004` §3.2: (a) C++ `catch(...)` TU (`/EHs`), (b) C-only SEH TU (`/TC`, `__try`/`__except(aion_seh_filter(GetExceptionCode()))`, zero C++ dtors in `__try`), (c) negative proof that `/EHsc` misses `ACCESS_VIOLATION` / `INT_DIVIDE_BY_ZERO`. Fault matrix: C++ throw, `ACCESS_VIOLATION`, `INT_DIVIDE_BY_ZERO`, `EXCEPTION_STACK_OVERFLOW` (with `_resetstkoflw()` recovery). Inside callee, clobber `MXCSR` (`FTZ=1, DAZ=1, RMode=RZ`) on Win64 (`FPCR` on Win-ARM64) before normal return *and* before faulting. | All faults return `ERR_TRAPPED_EXC (4)`; process stays healthy after stack-overflow recovery; `MXCSR`/`FPCR` **byte-identical** post-call across normal, C++ throw, and SEH exit paths; `mxcsr_guard(false)` rejected under `:fp :strict` w/o contract |
| **`WIN-06`** | **Quiescent Drain & `FreeLibrary`** | Concurrent reader stress (8 threads) + hot-swap using slot-global `epoch_state = (draining:1<<63)\|active_epochs:63` (`admit` CAS → `acquire` `slot_ptr` → `pending_foreign_drops` handoff → post-return dec; exclusive `CAS(0->1)` drain, `pending_workers == 0`, `cuda_ops_in_flight == 0`, `AION_DRAIN_TIMEOUT_MS=5000`). Test `MigrateDecl` caller-owned vs `_alloc` variants, forced timeout (verify `draining` resets to `0` and `v_old` stays live), teardown-private-state rule if `draining` clears early, and re-entrant caller deadlock guard. | 0 UAF/heap faults under Windows-native stress + PageHeap/AppVerifier/`ASan` (no Win `TSan`; `epoch_state`/`slot_ptr`/`pending_foreign_drops` races covered by Linux `INFRA-001` `ABI-05` & macOS `MAC-06` `TSan`, plus optional `loom`/Miri on portable Rust slot logic); `FreeLibrary` runs strictly *after* `aion_capsule_teardown_v1()` returns and all counters reach `0`; timeout yields `DLL_QUIESCENT_TIMEOUT` |
| **`WIN-07`** | **Offline `WinVerifyTrust` (Authenticode)** | Ephemeral run-local test root CA (generated in `pki\`, trusted strictly in disposable VM user store, deleted in Stage `4`; **zero private keys in repo/logs**). Sign via `signtool sign /fd SHA256`. Verify boot-gate calls `WinVerifyTrust(WINTRUST_ACTION_GENERIC_VERIFY_V2)` with **`WTD_REVOKE_NONE \| WTD_CACHE_ONLY_URL_RETRIEVAL`**, **`WTD_STATEACTION_VERIFY` → mandatory `WTD_STATEACTION_CLOSE`**, and signer thumbprint pin. Negative: unsigned w/ `authenticode_required: true`, 1-bit flipped signed DLL, valid-CA wrong-signer DLL. | Pinned signed DLL loads in `<= 2ms` (cached, zero outbound network packets, zero handle leak); unsigned, tampered, and wrong-signer DLLs fail closed with `EXT_LIB_DIGEST_MISMATCH` |
| **`WIN-08`** | **HVCI/ACG W^X & PE Section Audit** | Launch test harness with `SetProcessMitigationPolicy(ProcessDynamicCodePolicy, ProhibitDynamicCode=1)` (and separate `AION_STENCIL_MODE=rodata` run). Verify `bit0=1` (`RODATA_FALLBACK`) uses `PAGE_READONLY` `AionCalibTable` (`0xC3`) with zero `PAGE_EXECUTE_READ` allocs; `bit0=0` fails closed. Inject `FlushInstructionCache == 0` mock fault (`STENCIL_ICACHE_FAULT`). Audit PE via `dumpbin /HEADERS` (assert `GetSystemInfo().dwPageSize` sealing on `x64` & `arm64`). | Zero `IMAGE_SCN_MEM_WRITE \| IMAGE_SCN_MEM_EXECUTE` sections; PE section names `<= 8 B` (`.aionst` no `W`, `.aionrl` no `W`/`X`, `.aioncp` `RW`→`RO` no `X`); `bit0=0` fails closed (`STENCIL_WX_DENIED_FALLBACK`); `bit0=1` matches `:scalar-oracle` |

---

## 5. macOS Hardened Runtime, ARM64 `FPCR` & `16 KiB` Page Matrix (`MAC-01..MAC-06`)

| ID | Verification Domain | Exact Procedure & Negative Assertions | Pass Criterion |
| :--- | :--- | :--- | :--- |
| **`MAC-01`** | **Safe Open & `SecStaticCodeCheckValidity`** | Per-component `openat` + `O_NOFOLLOW` + `fstat(S_ISREG && st_nlink==1 && (st_mode&0o022)==0 && (st_uid==geteuid() \|\| st_uid==0))` + `<= 64 MiB` + fd-scoped `SHA-256`. Run offline `SecStaticCodeCreateWithPath` + `SecStaticCodeCheckValidity` (`kSecCSNoNetworkAccess`) against designated requirement. Negative: symlink, hardlink, group/world-writable, tampered byte, wrong Team ID / ad-hoc when signed policy enabled. | Valid signed `.dylib` passes offline in `<= 2ms`; all negative fixtures reject with `EXT_LIB_DIGEST_MISMATCH` |
| **`MAC-02`** | **`RTLD_LOCAL`, `@rpath` & `NODELETE`** | Load canonical path via `dlopen(path, RTLD_LOCAL \| RTLD_NOW)` with `otool -L` gate banning unresolved `@rpath`/`@loader_path` outside bundle. Per-handle `dlsym` for `v1`/`v2` `.dylib` coexistence (distinct `ExternVTable`, `0xFC` paired). Document & test dyld constraint: **no `dlmopen` on macOS** (same-symbol multi-version isolation uses versioned symbol prefixes or worker processes); ObjC class / TLV `.dylib` pins unload safely like `NODELETE`. | Zero cross-handle symbol collision; `DYLD_LIBRARY_PATH` ignored; `NODELETE`-pinned `.dylib` runs `aion_capsule_teardown_v1()` without assuming unmap |
| **`MAC-03`** | **`16 KiB` Page Sealing & Layout** | Assert `sysconf(_SC_PAGESIZE) == 16384` on Apple Silicon (`4096` if x86_64). Align & seal `ExternVTable` and `AionCalibTable` via `mprotect(..., PROT_READ)`. Run `_Static_assert` LP64 `AionAbiV1` (`32`/`32`/`64`/`64` B) and attempt write into sealed page. | Page-size multiples exact; write raises `SIGBUS`/`SIGSEGV`; zero `PROT_WRITE \| PROT_EXEC` mappings |
| **`MAC-04`** | **ARM64 `FPCR` & Subnormal Hygiene** | Mock third-party `.dylib` sets `FPCR` (`FZ=1, FZ16=1, RMode=RZ`) and returns normally *or* throws C++ exception through POSIX `-fexceptions -fno-rtti` trampoline stub. Feed subnormals across `f16`/`f32`/`f64`. | `FPCR` restored bit-exact on both normal return and `catch(...)` → `ERR_TRAPPED_EXC (4)`; `:fp :strict` subnormals preserved |
| **`MAC-05`** | **Hardened Runtime W^X & `icache`** | Sign helper binary with `--options runtime` and **no** `allow-unsigned-executable-memory` / `allow-jit` (zero `MAP_JIT`). Verify `bit0=1` takes `0xC3` `AionCalibTable` (`PROT_READ`), `bit0=0` fails closed. In separate JIT-allowed test target, verify ARMv8-A `dc cvau -> dsb ish -> ic ivau -> dsb ish -> isb` / post-RX `sys_icache_invalidate`. | Zero `MAP_JIT` calls; `bit0=0` emits `STENCIL_WX_DENIED_FALLBACK`; `bit0=1` and dynamic-RX runs match `:scalar-oracle` |
| **`MAC-06`** | **Cross-Allocator & `TSan` Drain** | Allocate callee-owned buffers via separate `malloc` zone / `mimalloc` `.dylib`, free solely via `AionDropFn`. Run 8-thread hot-swap drain stress under `TSan` + `ASan`/`UBSan` quarantine (`asan_quarantine` / `tsan_drain` profiles). | `0` `TSan` data races; `0` `ASan`/`UBSan` faults; `pending_foreign_drops` blocks `dlclose` until `0`; `leaks --atExit` clean |

---

## 6. Proof-Gate Scan, `RFC-011` Fixtures & Normalized Diagnostics

- **Tier-2 Opaque-FFI Proof Gate (Contract 6):** Stage `2` scans all emitted C++23/`clang-cl`/MSVC stub TUs and fails immediately (`EXIT_UNPROVED_ASSUME = 41`) if any Tier-2 (`:fuzz-sanitized`) or `ExternCppNode` boundary emits `[[assume`, `__builtin_assume`, MSVC `__assume(`, `__builtin_unreachable`, or `__restrict` without a valid Tier-1 receipt (`BLAKE3-256(0xB1 || contract_hash || body_hash || u32_le(fp_reassoc_max_ulp) || verifier_version)`).
- **Zero-Secret Signing Hygiene (`RFC-011` §1.2):** Ephemeral CA private keys live strictly inside run-local `pki\` (`0600` / restricted ACL), are deleted in Stage `4`, and are never logged, uploaded as CI artifacts, or embedded in `.aion`/`.aib`/`ConstDecl` fixtures.
- **Contract 9 Normalization (`SPEC-PROJECTION-DIAG-MAP`):** Raw MSVC (`C:\aion\...`, `GetLastError()`, `WinVerifyTrust` HRESULTs, SEH codes), `clang-cl`, `dumpbin`, `signtool`, `codesign`, `otool`, and `dlerror()` output passes through the 6-stage pipeline: Stage 2 strip-only (ANSI/CRLF/bidi) → Stage 3 tool adapter → Stage 4 `.aion.map.json` dual-index lookup (trampoline stub TUs carry sidecars tagging `extern_trampoline`) → Stage 5 host-path/address/HRESULT redaction + `RFC-011` §1.2 `encode_bytelit` → Stage 6 canonical sorted-key 5-field JSON strictly **`<= 250` UTF-8 B** (`repair_op <= 16 B`).

Example normalized Windows Authenticode rejection (`210` UTF-8 B `<= 250 B`):
```json
{"error_code":"EXT_LIB_DIGEST_MISMATCH","minimal_counterexample_inputs":{"check":"winverify","lib":"acme.dsp_fir"},"node_id":"dsp.vendor_fir_v2","suggested_ast_repair_op":"repin_sha256","violated_clause_idx":1}
```

---

## 7. Exit Codes, Receipts, CLI Contract & Trigger Policy

### 7.1 Exit Codes & Native Receipt Subcodes
`aion-ci-native` reuses `INFRA-001` §10.3 exit codes verbatim (`0=EXIT_OK`, `10=EXIT_LANE_FAILED`, `11=EXIT_RESOURCE_LIMIT`, `20=EXIT_TOOLCHAIN_MISSING`, `32=EXIT_CUDA_MEM_CAP`, `33=EXIT_CUDA_LEAK`, `41=EXIT_UNPROVED_ASSUME`, `42=EXIT_SPEC_TAMPER`, `43=EXIT_ABI_CONTRACT_FAIL`) and appends a structured `subcode` field in JSONL receipts (`receipts/native_<run_id>.jsonl`):

| Exit Code | Native `subcode` Examples | Trigger |
| :---: | :--- | :--- |
| `43` | `WIN_CRT_CROSS_FREE`, `WIN_HIJACK_BLOCKED_FAIL`, `WIN_SEH_FP_CLOBBER`, `WIN_SIGN_REJECT`, `WIN_HVCI_RO_FAIL` | Windows Contract 11 / `WIN-01..08` violation |
| `43` | `MAC_TEAM_ID_MISMATCH`, `MAC_DYLD_RPATH_LEAK`, `MAC_FPCR_CLOBBER`, `MAC_PAGE_ALIGN_FAULT`, `MAC_HARDENED_WX_FAIL` | macOS Contract 11 / `MAC-01..06` violation |
| `11` | `WIN_JOB_MEM_LIMIT`, `WIN_JOB_TIME_LIMIT`, `MAC_RSS_WATCHDOG_KILL` | Job Object / `setrlimit` / RSS watchdog termination |
| `41` | `WIN_TIER2_MSVC_ASSUME_LEAK` | Emitted `[[assume]]`/`__assume`/`__restrict` on Tier-2/FFI |

Each sorted-key JSONL receipt record logs: `run_id`, `platform`, `check_id`, `crt_pair`, `node_id`, `contract_hash`, `body_hash`, `abi_fingerprint_blake3`, `tool_version`, `profile`, `seed`, `wall_ms`, `peak_rss_kb`, `status` (`pass|fail|skipped`), optional `subcode`, and optional `<= 250 B` `diagnostic`. For checks with an AST body, `body_hash` is the 64-hex `BLAKE3` digest of the canonical CBOR AST body (matching `INFRA-001` §10.2); for body-less checks (e.g., loader, PE, or Authenticode gates), `body_hash` is the `BLAKE3` digest of the fixture artifact bytes, or the deterministic 32-byte zero sentinel (`0` repeated 64 times) when no fixture body exists. No host absolute paths, user names, cert private keys, or raw HRESULTs appear.

### 7.2 CLI Invocation & CI Schedule
```bash
aion-ci-native run \
  --run-id <id> \
  --platform win-x64 \
  --manifest C:\aion\w\<id>\manifest.json \
  --worktree C:\aion\w\<id>\src \
  --crt-matrix all \
  --ephemeral-ca \
  --seed 0xA10N0042 \
  --checks WIN-01,WIN-02,WIN-03,WIN-04,WIN-05,WIN-06,WIN-07,WIN-08
```

- **PR Gate (fast, `<= 8 min`):** `win11-x64-msvc` (`--crt-matrix mt_md_pair`, `WIN-01..05`, `WIN-07`, `WIN-08`) + `macos-arm64-xcode` (`MAC-01..05`), triggered on changes to `crates/aion-runtime`, `crates/aion-codegen-cpu`, `crates/aion-mcp`, or `.aim` ABI manifests.
- **Nightly / Release Gate:** Full 16-pair 4×4 CRT matrix + PageHeap/AppVerifier + `win11-arm64-msvc` + Windows-native drain stress (`WIN-06`, PageHeap/AppVerifier/`ASan`; optional `loom`/Miri on portable Rust slot logic) + macOS `TSan` drain (`MAC-06`, paired with Linux `INFRA-001` `ABI-05` `TSan`) + `--recheck-receipt <path>` keyed by `BLAKE3(contract_hash || body_hash || abi_fingerprint_blake3 || tool_version)` (validated directly from §7.1 receipt fields).

---

## 8. Cross-Spec Reconciliation & Open Questions

- **Reconciled Sibling Refs:**
  - **`#43` (`SPEC-ABI-SIGN-TRUST`):** Owns PKI root-pinning policy, CRL/OCSP offline cache refresh, Linux ELF detached signatures, and key-rotation epoch rules; `WIN-07` / `MAC-01` here test only offline enforcement (`WTD_REVOKE_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL`, `SecStaticCodeCheckValidity`).
  - **`SPEC-STENCIL-FMT` `INFRA-004` note:** `WIN-08` and `MAC-05` cover process-level ACG (`ProhibitDynamicCode`), `AION_STENCIL_MODE=rodata`, and macOS Hardened Runtime W^X checks. Dedicated Hyper-V kernel-mode HVCI/WDAC-enforced VM images and Apple cloud notarization submission remain optional follow-up infrastructure (`INFRA-004`) if separated from `aion-ci-native`.
- **Open Questions for `kuncarous`:**
  1. Should `release` tags sign artifacts via hardware/HSM-backed CI credentials (`#43`) while keeping `--ephemeral-ca` strictly for PR/Nightly runs?
  2. When `win11-arm64-msvc` hardware runners become available, should they block PRs or remain Nightly/Release-only?
  3. Confirm whether `Application Verifier` full PageHeap runs on Nightly only (to avoid PR latency blow-up) or on a dedicated CRT-diff trigger.
