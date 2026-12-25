#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Macro-Phase B Wave 5 `run_workflow`: Finish all 5 recommended gaps in parallel.
  - Author A (`crates/aion-ir` + `crates/aion-verify`):
      * `decode_b2_obj` exact bijection inverse of `encode_b2_obj`
      * Multi-file `.ain`/`.aim` manifest loader (`crates/aion-ir/src/mix.rs`)
      * `Struct`/`Enum` support in `fuzz.rs` + `bounds.rs` static slice-bounds proof check
  - Author B (`crates/aion-runtime` + `crates/aion-codegen-cpu`):
      * 64B-aligned `:epoch-arena` bump allocator (`aion_epoch_arena.{h,c}` + safe Rust `EpochArena`)
      * `clang -Xclang -ast-dump=json` C header importer (`header_import.rs` -> `import_c_header`)
  - Author C (`crates/aion-mcp` + `examples/mix_demo/` + `CHANGELOG.md` + `docs/ROADMAP.md`):
      * CLI: `aion decode-b2`, `aion build-mix`, `aion import-header`
      * MCP tool: `aion_decode_b2`
      * Multi-file example `examples/mix_demo/{codec.aim,crc32c_byte.ain,crc32c.ain}`
      * Sync `CHANGELOG.md` and `docs/ROADMAP.md` (<= 300 lines) with shipped reality
"""

import json
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(WORKSPACES[0]) if WORKSPACES else Path("/workspace/aion")
PIPELINE_DIR = REPO_ROOT / "tools" / "pipeline"
if str(PIPELINE_DIR) not in sys.path:
    sys.path.insert(0, str(PIPELINE_DIR))

from preflight_patch import check_patch_file  # noqa: E402

WORKTREES_ROOT = Path("/opt/aion-worktrees")
BUILD_ROOT = Path("/opt/aion-build")
PATCH_DIR = Path("/tmp/aion_wave_patches")

AUTHOR_SCHEMA = {
    "type": "object",
    "properties": {
        "files_written": {"type": "array", "items": {"type": "string"}},
        "summary_bullets": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["files_written", "summary_bullets"],
}

CRITIC_SCHEMA = {
    "type": "object",
    "properties": {
        "verdict": {"type": "string", "enum": ["PASS", "FAIL"]},
        "confidence": {"type": "number"},
        "blocking_findings": {"type": "array", "items": {"type": "string"}},
        "notes": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["verdict", "confidence", "blocking_findings"],
}

SHARED_WAVE5_API = r"""
EXACT SHARED RUST 2024 API CONTRACT FOR WAVE 5 (ALL 3 AUTHORS MUST MATCH 100% VERBATIM!):

=== `crates/aion-ir` additions ===
1. Re-exported at crate root (`pub use hash::decode_b2_obj;`):
   pub fn decode_b2_obj(val: &serde_json::Value) -> Result<TopNode, AionDiagnostic>;
   // Exact bijection inverse of `encode_b2_obj(node: &TopNode) -> serde_json::Value`!

2. New module `crates/aion-ir/src/mix.rs`, re-exported at crate root:
   #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
   pub struct MixManifest {
       pub lang_epoch: u32,
       pub name: String,
       pub nodes: Vec<String>, // safe relative `.ain` paths inside manifest directory
       pub tags: Vec<String>,
   }
   pub fn load_mix_manifest(path: &std::path::Path) -> Result<(MixManifest, Vec<TopNode>), AionDiagnostic>;
   // Rejects `..` segments, absolute paths, symlinks (`symlink_metadata`), duplicate node IDs, and effect violations.

=== `crates/aion-verify` additions ===
1. `crates/aion-verify/src/fuzz.rs`: Supports `Struct` and `Enum` (incl. `ab.State` with `Idle`, `Running(u32)`, `Fault(i32)`)!
2. `crates/aion-verify/src/bounds.rs`:
   pub fn has_proved_static_slice_bounds(node: &FnNode) -> bool;
   // Sound conservative static check confirming all IndexGet/SetMut[index]/vload/vstore accesses
   // inside `node.body` are provably within slice bounds via `@requires` or loop guards.

=== `crates/aion-runtime` additions ===
1. C17 header/source: `c/aion_epoch_arena.h`, `c/aion_epoch_arena.c`
   (functions: `aion_arena_init`, `aion_arena_alloc`, `aion_arena_reset`, `aion_arena_used`, `aion_arena_capacity`, `aion_arena_destroy`)
2. Safe Rust wrapper in `crates/aion-runtime/src/lib.rs`:
   pub struct EpochArena { ... } // 64-byte aligned bump allocator, zero `unsafe`!
   impl EpochArena {
       pub fn new(capacity: usize) -> Result<Self, String>;
       pub fn alloc_slice_offset(&mut self, size: usize, align: usize) -> Result<usize, String>;
       pub fn reset(&mut self);
       pub fn used(&self) -> usize;
       pub fn capacity(&self) -> usize;
   }
   pub fn epoch_arena_h_source() -> &'static str;
   pub fn epoch_arena_c_source() -> &'static str;

=== `crates/aion-codegen-cpu` additions ===
1. New module `crates/aion-codegen-cpu/src/header_import.rs`, re-exported at crate root:
   pub fn import_c_header(header_path: &Path, lib_id: &str, semver: &str) -> Result<Vec<TopNode>, AionDiagnostic>;
   pub fn parse_clang_ast_json(json_text: &str, header_filter: &str, lib_id: &str, semver: &str) -> Result<Vec<TopNode>, AionDiagnostic>;
"""


def run_cmd(cmd, cwd=None, env=None, check=True):
    return subprocess.run(cmd, cwd=cwd, env=env, text=True, capture_output=True, check=check)


def create_worktree(name):
    wt = WORKTREES_ROOT / name
    branch = f"feat/{name}"
    if wt.exists():
        run_cmd(["git", "worktree", "remove", "--force", str(wt)], cwd=REPO_ROOT, check=False)
    run_cmd(["git", "branch", "-D", branch], cwd=REPO_ROOT, check=False)
    WORKTREES_ROOT.mkdir(parents=True, exist_ok=True)
    run_cmd(["git", "worktree", "add", "-b", branch, str(wt), "HEAD"], cwd=REPO_ROOT)
    return wt, branch


def export_patch(wt, name):
    PATCH_DIR.mkdir(parents=True, exist_ok=True)
    run_cmd(["git", "add", "-A"], cwd=wt)
    diff = run_cmd(["git", "diff", "--cached", "--binary", "HEAD"], cwd=wt)
    patch_path = PATCH_DIR / f"{name}.patch"
    patch_path.write_text(diff.stdout, encoding="utf-8")
    return patch_path, len(diff.stdout)


def commit_worktree(wt, msg):
    run_cmd(["git", "add", "-A"], cwd=wt)
    st = run_cmd(["git", "status", "--porcelain"], cwd=wt).stdout.strip()
    if not st:
        raise RuntimeError(f"Worktree {wt} produced zero changes!")
    run_cmd(["git", "commit", "-m", msg], cwd=wt)
    return run_cmd(["git", "rev-parse", "HEAD"], cwd=wt).stdout.strip()


def cleanup_worktree(wt):
    run_cmd(["git", "worktree", "remove", "--force", str(wt)], cwd=REPO_ROOT, check=False)


phase("1. Setup Isolated Wave-5 Worktrees")
wt_a, br_a = create_worktree("wave5_ir_verify")
wt_b, br_b = create_worktree("wave5_arena_ffi")
wt_c, br_c = create_worktree("wave5_mcp_docs")
log(f"Created worktrees: {wt_a} ({br_a}), {wt_b} ({br_b}), {wt_c} ({br_c})")

AUTHOR_A_PROMPT = f"""You are **Author A (Wave 5 `aion-ir` + `aion-verify`)** working ONLY inside `{wt_a}`.

HARD RULES:
- Edit/create ONLY files inside `{wt_a}/crates/aion-ir/` and `{wt_a}/crates/aion-verify/`.
- **FORBIDDEN:** Do NOT run `cargo build`, `cargo test`, `cargo check`, `rustc`, `clang++`, `esbmc`, `nvcc`, or `slangc` inside the worktree!
- Every source file starts with `// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception`.
- Zero `unsafe` in `aion-ir`, zero symlinks/hardlinks, zero warnings, zero secrets.
- Match `SHARED_WAVE5_API` verbatim!

{SHARED_WAVE5_API}

SPECIFIC DELIVERABLES:
1. `{wt_a}/crates/aion-ir/src/hash.rs` (+ `lib.rs` re-export):
   - Read `encode_b2_obj` and ALL its helpers carefully so `decode_b2_obj(val: &serde_json::Value) -> Result<TopNode, AionDiagnostic>` is the **100% EXACT bijection inverse**!
   - Handle ALL 4 `TopNode` variants (`Fn`, `Ext`, `St`, `En`), ALL `Type` variants (incl. `Vec`), ALL `ScalarLit` variants (use `as_u64()` for unsigned tags so `u64::MAX` round-trips!), ALL `Pattern` variants, and ALL 24 `Expr` variants (disambiguate `"Sv"` between `SliceView` and `SimdLaneOp` cleanly by keys!).
   - Reject unknown `"k"` tags, malformed types, or missing fields with clean `AionDiagnostic`.
   - Unit test in `crates/aion-ir/src/lib.rs`: round-trip `decode_b2_obj(&encode_b2_obj(n)) == n` for `hello_world`, `Struct`/`Enum`/`Match`/`ForRange`/`While`/`Assert`/`Unreachable`/`SetMut`/`IndexGet`, `u64::MAX`, AND `Vec<f32,16>`/`SimdLaneOp`!
2. `{wt_a}/crates/aion-ir/src/mix.rs` (+ `mod mix; pub use mix::*;` in `lib.rs`):
   - Implement `MixManifest` and `load_mix_manifest(path: &Path) -> Result<(MixManifest, Vec<TopNode>), AionDiagnostic>`.
   - Enforce safe relative path checks (no leading `/`, no `..`, no `\`, no NUL, `symlink_metadata` rejects symlinks for both manifest and `.ain` files!), parse each `.ain`, reject duplicate top-level node IDs across the mix, and call `verify_effect_lattice`.
   - Unit test in `mix.rs` using `std::env::temp_dir()` creating a real `.aim` + 2 `.ain` files (and verifying `..` traversal rejection!).
3. `{wt_a}/crates/aion-verify/src/fuzz.rs` + `crates/aion-verify/src/bounds.rs` (+ `mod bounds;` in `lib.rs`):
   - Extend `fuzz.rs` to support **`Struct` and `Enum` types** in signatures, locals, and return values (emit deterministic `xorshift64` filling over struct fields and enum variants/payloads so `ab.state_step` gets a real `fuzz_passed_100000` receipt!). Remember to collect referenced `StructDecl`/`EnumDecl` into the emitted C++23 fuzz file!
   - Implement `crates/aion-verify/src/bounds.rs` with `pub fn has_proved_static_slice_bounds(node: &FnNode) -> bool`: conservative sound check that returns `true` iff the node has slice indexing/vload/vstore AND every access is provably within bounds (e.g., `for i in 0..n` with `@requires(n <= slice.len)` or `for i in 0..div_u(n, L)` with `base = i * L` and `@requires(n <= slice.len)`). Append `";static_bounds_proved"` to receipt notes in `lib.rs` when `true`!
   - Add unit tests for `bounds.rs` (positive & negative cases) and `fuzz.rs` `Struct`/`Enum` codegen.

Read existing files in `{wt_a}/crates/aion-ir/src/` and `{wt_a}/crates/aion-verify/src/` first. Call `finish` when done."""

AUTHOR_B_PROMPT = f"""You are **Author B (Wave 5 `aion-runtime` `:epoch-arena` + `aion-codegen-cpu` `libclang` C header importer)** working ONLY inside `{wt_b}`.

HARD RULES:
- Edit/create ONLY files inside `{wt_b}/crates/aion-runtime/` and `{wt_b}/crates/aion-codegen-cpu/`.
- **FORBIDDEN:** Do NOT run `cargo build`, `cargo test`, `cargo check`, `rustc`, `clang++`, `esbmc`, `nvcc`, or `slangc` inside the worktree!
- Every source file starts with `// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception`.
- Zero `unsafe` in Rust code (`EpochArena` uses safe `Vec<u8>`!), zero symlinks/hardlinks, zero warnings, zero secrets.
- Match `SHARED_WAVE5_API` verbatim!

{SHARED_WAVE5_API}

SPECIFIC DELIVERABLES:
1. `{wt_b}/crates/aion-runtime/c/aion_epoch_arena.h` & `c/aion_epoch_arena.c`:
   - Clean C17 64-byte aligned bump arena (`AionEpochArena`), overflow-safe alignment rounding (`size_t`), `aion_arena_init`, `aion_arena_alloc`, `aion_arena_reset` (O(1) bulk reset), `aion_arena_used`, `aion_arena_capacity`, `aion_arena_destroy`.
2. `{wt_b}/crates/aion-runtime/src/lib.rs`:
   - Add safe Rust `EpochArena` struct (`new`, `alloc_slice_offset`, `reset`, `used`, `capacity`, power-of-2 alignment validation, overflow-checked math, zero `unsafe`!) + `epoch_arena_h_source()` + `epoch_arena_c_source()`.
   - Update `abi_sources_are_embedded_and_well_formed` test and add `epoch_arena_align_reset_and_oom` test!
3. `{wt_b}/crates/aion-codegen-cpu/src/header_import.rs` (+ `mod header_import; pub use header_import::*;` in `lib.rs`):
   - `parse_clang_ast_json(json_text, header_filter, lib_id, semver) -> Result<Vec<TopNode>, AionDiagnostic>`:
     * Parses `clang -Xclang -ast-dump=json -fsyntax-only` JSON output, extracting `FunctionDecl` nodes whose `loc.file` (or inherited last seen `loc.file`!) matches `header_filter` (by suffix/filename).
     * Maps C types (`void`, `bool`/`_Bool`, `int8_t`/`signed char`, `uint8_t`/`unsigned char`, `int16_t`/`short`, `uint16_t`/`unsigned short`, `int32_t`/`int`, `uint32_t`/`unsigned int`, `int64_t`/`long`/`long long`, `uint64_t`/`unsigned long`/`unsigned long long`, `float`, `double`, `const T*` -> `Slice<T>`, `T*` -> `SliceMut<T>`) cleanly into `ExternCppNode` stubs (`abi: "AionAbiV1"`, `effects: ["ffi.external"]`, `trampoline: "noexcept_catch_status"`, `mxcsr_guard: true`, `vzeroupper: true`, safe provenance `author: "importer"`).
     * Skips variadic or unsupported-type C functions cleanly without crashing.
   - `import_c_header(header_path: &Path, lib_id: &str, semver: &str) -> Result<Vec<TopNode>, AionDiagnostic>`:
     * Invokes `clang -Xclang -ast-dump=json -fsyntax-only <header_path>` and delegates to `parse_clang_ast_json`.
   - Add unit tests in `header_import.rs` testing real Clang AST JSON parsing (scalar + pointer + `const` pointer + variadic skip + non-header decl filtering!).

Read existing files in `{wt_b}/crates/aion-runtime/` and `{wt_b}/crates/aion-codegen-cpu/src/` first. Call `finish` when done."""

AUTHOR_C_PROMPT = f"""You are **Author C (Wave 5 `aion-mcp` CLI/MCP + `examples/mix_demo/` + `CHANGELOG.md` + `docs/ROADMAP.md`)** working ONLY inside `{wt_c}`.

HARD RULES:
- Edit/create ONLY files inside `{wt_c}/crates/aion-mcp/`, `{wt_c}/examples/mix_demo/`, `{wt_c}/CHANGELOG.md`, and `{wt_c}/docs/ROADMAP.md`.
- **FORBIDDEN:** Do NOT run `cargo build`, `cargo test`, `cargo check`, `rustc`, `clang++`, `esbmc`, `nvcc`, or `slangc` inside the worktree!
- Keep `docs/ROADMAP.md <= 300` lines!
- Every Rust file starts with `// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception`.
- Zero symlinks/hardlinks, zero warnings, zero secrets.
- Match `SHARED_WAVE5_API` verbatim!

{SHARED_WAVE5_API}

SPECIFIC DELIVERABLES:
1. `{wt_c}/crates/aion-mcp/src/mcp.rs`:
   - Add MCP tool `aion_decode_b2` (accepts `node` JSON object, runs `validate_b2_obj` -> `aion_ir::decode_b2_obj` -> `aion_ir::format_aion_node`, returning canonical `.aion` text!).
   - Add a unit test for `aion_decode_b2` via `tools/call`!
2. `{wt_c}/crates/aion-mcp/src/main.rs`:
   - Preserve ALL existing subcommands verbatim (`fmt`, `hash`, `b2`, `validate-b2`, `schema`, `mcp`, `probe`, `build-capsule`, `spirv-check`, `view`, `gpu-check`, `verify`, `build`, `--version`, `--help`)!
   - Add **`decode-b2 <file.jsonl>`**: reads JSONL, validates each line via `mcp::validate_b2_obj`, decodes via `aion_ir::decode_b2_obj`, prints canonical `format_aion_module(&nodes)`.
   - Add **`build-mix <file.aim> -o <exe> [--verify]`**: calls `aion_ir::load_mix_manifest`, optionally runs `aion_verify::verify_module`, builds via `aion_codegen_cpu::build_native_executable_with_options`.
   - Add **`import-header <foo.h> --lib=<id> --semver="^1.0.0"`**: calls `aion_codegen_cpu::import_c_header` and prints canonical `format_aion_module(&nodes)`.
3. `{wt_c}/examples/mix_demo/`:
   - `crc32c_byte.ain`: canonical single-node `codec.crc32c_byte` from `examples/crc32c_codec.aion`.
   - `crc32c.ain`: canonical single-node `codec.crc32c` calling `codec.crc32c_byte`.
   - `codec.aim`: valid JSON `MixManifest`:
     `{{"lang_epoch":1,"name":"demo.crc32c_mix","nodes":["crc32c_byte.ain","crc32c.ain"],"tags":["codec","crc32c"]}}`
4. `{wt_c}/CHANGELOG.md` and `{wt_c}/docs/ROADMAP.md`:
   - Update both accurately to reflect everything shipped through Waves 1–5 (`038e9e9` + Wave 5: `C1t_cc`, `B2-obj` + `decode-b2` + `llguidance 1.11.0`, `.ain`/`.aim` mix loader, shadow `rustc`, live `ESBMC 8.9.0`, `ASan`/`UBSan` fuzz incl. `Slice<u8>`/`Struct`/`Enum`, `:epoch-arena`, `libclang` `import-header`, `AVX-512` `180.0 ns` vs C++23 `194.4 ns`, `Slang`/`SPIR-V`, RTX 5090 `cuda-sm120`, `109 µs` boot probe, `isa-dylibs` `55–67 ms` `mold`, `crc32c_codec` `1M` diff fuzz, 24-trial blind A/B benchmark). Keep `docs/ROADMAP.md <= 300` lines!

Read `{wt_c}/crates/aion-mcp/src/main.rs`, `{wt_c}/examples/crc32c_codec.aion`, `{wt_c}/CHANGELOG.md`, and `{wt_c}/docs/ROADMAP.md` first. Call `finish` when done."""

phase("2. Parallel Worktree Authoring (3 Isolated Authors)")
res_a, res_b, res_c = await parallel(
    [
        ("Author A: decode_b2 + mix + enum fuzz + bounds", AUTHOR_A_PROMPT),
        ("Author B: epoch-arena + header importer", AUTHOR_B_PROMPT),
        ("Author C: cli + mix_demo + docs", AUTHOR_C_PROMPT),
    ],
    lambda item: agent(item[1], schema=AUTHOR_SCHEMA, role=item[0], model="inherit"),
)
log("Author A:", json.dumps(res_a))
log("Author B:", json.dumps(res_b))
log("Author C:", json.dumps(res_c))

phase("3. Export Patches & Stateless Preflight Checks")
p_a, len_a = export_patch(wt_a, "wave5_ir_verify")
p_b, len_b = export_patch(wt_b, "wave5_arena_ffi")
p_c, len_c = export_patch(wt_c, "wave5_mcp_docs")
log(f"Patches: ir_verify={len_a}B, arena_ffi={len_b}B, mcp_docs={len_c}B")

for label, ppath, wt in [
    ("wave5_ir_verify", p_a, wt_a),
    ("wave5_arena_ffi", p_b, wt_b),
    ("wave5_mcp_docs", p_c, wt_c),
]:
    pf = check_patch_file(ppath, wt, phase="phase_b", allow_contract_change=False)
    log(f"Preflight {label}: {json.dumps(pf)}")
    if not pf.get("ok", True):
        raise RuntimeError(f"Preflight failed for {label}: {pf}")

phase("4. Parallel Read-Only Post-Impl Diff Critics")
CRITIC_TMPL = """You are a **Post-Impl Diff Critic** auditing patch `{patch}` for Wave 5 (`{scope}`).
Read `{patch}` directly. DO NOT edit any files or run builds!
Check strictly for:
1. API compatibility with `SHARED_WAVE5_API` (`decode_b2_obj`, `MixManifest`, `load_mix_manifest`, `has_proved_static_slice_bounds`, `EpochArena`, `import_c_header`, `parse_clang_ast_json`).
2. Soundness & security: NO `unsafe` in Rust (`aion-ir`, `EpochArena`, `header_import`, `shadow_rustc`), safe path traversal + symlink rejection in `load_mix_manifest`, overflow-safe `EpochArena` alignment/size math, `u64::MAX` handling in `decode_b2_obj`, `docs/ROADMAP.md <= 300` lines, zero symlinks/secrets.
3. Likely Rust 2024 compile errors, missing imports, non-exhaustive matches, or broken Wave 1–4 tests.

Return JSON matching `CRITIC_SCHEMA`. Put ONLY genuine bugs/compile-breakers in `blocking_findings`. Always call `finish`."""

c_a, c_b, c_c = await parallel(
    [
        ("Critic: wave5_ir_verify", p_a, "crates/aion-ir + crates/aion-verify"),
        ("Critic: wave5_arena_ffi", p_b, "crates/aion-runtime + crates/aion-codegen-cpu"),
        ("Critic: wave5_mcp_docs", p_c, "crates/aion-mcp + examples/mix_demo + docs"),
    ],
    lambda item: agent(
        CRITIC_TMPL.format(patch=item[1], scope=item[2]),
        schema=CRITIC_SCHEMA,
        role=item[0],
        type_name="research",
        model="inherit",
    ),
)
log("Critic A:", json.dumps(c_a))
log("Critic B:", json.dumps(c_b))
log("Critic C:", json.dumps(c_c))

phase("5. Commit & Sequential --no-ff Merge onto main")
sha_a = commit_worktree(wt_a, "feat(ir,verify): Wave 5 decode_b2_obj, .ain/.aim mix loader, struct/enum fuzz & bounds check")
sha_b = commit_worktree(wt_b, "feat(runtime,codegen): Wave 5 :epoch-arena allocator & clang AST JSON header importer")
sha_c = commit_worktree(wt_c, "feat(mcp,docs): Wave 5 decode-b2/build-mix/import-header CLI, mix_demo & synced roadmap")
log(f"Committed worktrees: {sha_a[:7]}, {sha_b[:7]}, {sha_c[:7]}")

for br, msg in [
    (br_a, "merge(wave5): decode_b2_obj, .ain/.aim mix loader, enum/struct fuzz & static bounds"),
    (br_b, "merge(wave5): :epoch-arena bump allocator & libclang header importer"),
    (br_c, "merge(wave5): decode-b2/build-mix/import-header CLI, mix_demo & docs"),
]:
    r = run_cmd(["git", "merge", "--no-ff", "-m", msg, br], cwd=REPO_ROOT, check=False)
    if r.returncode != 0:
        raise RuntimeError(f"Merge failed for {br}: {r.stdout}\n{r.stderr}")
    log(f"Merged {br}: {r.stdout.strip().splitlines()[-1] if r.stdout.strip() else 'ok'}")

for wt in (wt_a, wt_b, wt_c):
    cleanup_worktree(wt)

main_sha = run_cmd(["git", "rev-parse", "--short", "HEAD"], cwd=REPO_ROOT).stdout.strip()
log(f"Main now at {main_sha}; worktrees removed cleanly.")

phase("6. Single Coordinated Wave Build & End-to-End Smoke Tests")
env = os.environ.copy()
env["CARGO_TARGET_DIR"] = str(BUILD_ROOT / "cargo")
env["SCCACHE_DIR"] = "/opt/sccache"
env["RUSTC_WRAPPER"] = "/usr/local/cargo/bin/sccache"
env["CCACHE_DIR"] = "/opt/ccache"

aion_bin = str(BUILD_ROOT / "cargo" / "debug" / "aion")
cmds = [
    ("cargo_test", ["cargo", "test", "--workspace"]),
    ("build_aion", ["cargo", "build", "--bin", "aion"]),
    ("verify_state_step", [aion_bin, "verify", "/tmp/state_step_smoke.aion", "--no-cache", "--esbmc-timeout-ms=5000", "--json"]),
    ("import_std_io_h", [aion_bin, "import-header", "crates/aion-runtime/c/aion_std_io.h", "--lib=aion_std_io", "--semver=^1.0.0"]),
]
steps = []
all_ok = True
for sname, cmd in cmds:
    p = subprocess.run(cmd, cwd=str(REPO_ROOT), env=env, capture_output=True, text=True, shell=False)
    steps.append({"step": sname, "rc": p.returncode, "stdout": p.stdout[:2500], "stderr": p.stderr[-2500:]})
    log(f"[{sname}] rc={p.returncode}")
    if p.returncode != 0:
        all_ok = False
        break

print(json.dumps({
    "ok": all_ok,
    "main_sha": main_sha,
    "critic_verdicts": {"ir_verify": c_a["verdict"], "arena_ffi": c_b["verdict"], "mcp_docs": c_c["verdict"]},
    "blocking": {"ir_verify": c_a["blocking_findings"], "arena_ffi": c_b["blocking_findings"], "mcp_docs": c_c["blocking_findings"]},
    "steps": steps,
}, indent=2))
