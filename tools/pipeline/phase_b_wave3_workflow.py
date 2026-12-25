#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Macro-Phase B Wave 3 `run_workflow`:
  - Author A (`crates/aion-ir` + `crates/aion-verify`):
      * Add `Type::Vec { elem, lanes }` & `Expr::SimdLaneOp` (`Vec<f32,16>`, `simd::vfma<f32,16>(...)`)
      * Tighter `ESBMC` counterexample extraction + zero warnings
      * Real ASan/UBSan slice-bounded Tier-2 fuzzing (`vec.dot_f32`, `array.clamp_scale`)
  - Author B (`crates/aion-codegen-cpu` + `crates/aion-codegen-accel` + `crates/aion-runtime`):
      * Real Zen 4 AVX-512 (`_mm512_*`) intrinsics + portable fallback for `Vec`/`SimdLaneOp`
      * Zero-unsafe Rust 2024 lowering for `Vec`/`SimdLaneOp`
      * Real RTX 5090 `cuda-sm120` (`nvcc -ccbin /usr/bin/g++-13 -arch=sm_120 --fmad=false`) backend
        enforcing `CUDA_TEST_MEM_CAP_MB = 1536` + Slang/SPIR-V emitter & `spirv-val` check
  - Author C (`crates/aion-mcp` + `examples/wave3_simd_gpu.aion`):
      * `llguidance`-compatible `B2-obj` JSON Schema + validator
      * Role-isolated MCP JSON-RPC 2.0 stdio server (`aion mcp`) enforcing `verify_specialist_lock`
      * CLI: `aion schema`, `aion mcp`, `aion view --lang=cuda|slang`, `aion gpu-check`
      * `examples/wave3_simd_gpu.aion` (scalar + AVX-512 16-lane dot + clamp_scale + safe_inc)

Discipline:
  - 3 parallel authors in isolated ext4 worktrees (`/opt/aion-worktrees/wave3_*`)
  - ZERO builds (`cargo`, `clang++`, `rustc`, `esbmc`, `nvcc`, `slangc`) inside worktrees!
  - Stateless `preflight_patch.py` + parallel read-only Post-Impl Diff Critics
  - Sequential `--no-ff` merges onto `main`
  - ONE coordinated wave build, unit tests, live ESBMC/fuzz verify, and RTX 5090 `sm_120` check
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

SHARED_WAVE3_API = r"""
EXACT SHARED RUST 2024 API CONTRACT FOR WAVE 3 (ALL 3 AUTHORS MUST MATCH 100% VERBATIM!):

=== `crates/aion-ir` additions (keep ALL Wave 1 & Wave 2 types/methods/tests intact!) ===
Add variant to `Type`:
    Vec { elem: Box<Type>, lanes: u32 },
  // Canonical syntax: `Vec<f32,16>` (lanes MUST be in {1,2,4,8,16,32,64}; elem scalar).

Add variant to `Expr`:
    SimdLaneOp {
        op: String,
        elem_type: Type,
        lanes: u32,
        args: Vec<Expr>,
        rounding: Option<String>,
        overflow: Option<String>,
    },
  // Canonical syntax: `simd::<op><elem_type,lanes>(args...)[rounding=rn]` (optional `[overflow=...]`).
  // Supported ops: vsplat(1), vload(2: slice, idx), vstore(3: slice_mut, idx, vec),
  //   vadd(2), vsub(2), vmul(2), vfma(3), vmin(2), vmax(2), vabs(1), vsqrt(1),
  //   vreduce_add(1), vreduce_max(1), vreduce_min(1).
  // B2-obj tag: "Sv". Hash in 0xA3.
  // NOTE: `vload(slice, idx)` takes a `Slice<T>`/`SliceMut<T>` and integer element offset `idx`, returning `Vec<T, L>`.
  // NOTE: `vstore(slice_mut, idx, vec)` stores `Vec<T, L>` at element offset `idx`, returning `unit` (requires `mem.arg_mut` if targeting a param!).

=== `crates/aion-codegen-accel` public API ===
pub const CUDA_TEST_MEM_CAP_MB: u32 = 1536;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccelDiagnostic {
    pub error_code: String,
    pub node_id: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpuCheckReport {
    pub ok: bool,
    pub backend: String,            // "cuda-sm120"
    pub mem_cap_mb: u32,
    pub kernels_checked: Vec<String>,
    pub detail: String,
}

pub fn emit_cuda(nodes: &[TopNode], source_name: &str) -> Result<String, AionDiagnostic>;
pub fn emit_slang(nodes: &[TopNode], source_name: &str) -> Result<String, AionDiagnostic>;
pub fn validate_slang_spirv(nodes: &[TopNode], source_name: &str, work_dir: &Path) -> Result<String, String>;
pub fn run_cuda_sm120_check(
    nodes: &[TopNode],
    source_name: &str,
    work_dir: &Path,
    mem_cap_mb: u32,
) -> Result<GpuCheckReport, String>;

=== `crates/aion-mcp` additions ===
- `src/mcp.rs`: `b2_obj_json_schema() -> serde_json::Value`, `validate_b2_obj(val: &serde_json::Value) -> Result<(), String>`, `run_stdio_mcp_server() -> Result<(), String>`
- CLI subcommands (preserve ALL Wave 1 & Wave 2 commands!):
  * `aion schema` -> prints `B2-obj` JSON Schema
  * `aion mcp` -> runs JSON-RPC 2.0 MCP server on stdin/stdout
  * `aion view <file.aion> --lang=cpp23|rust|cuda|slang [--tier=1|2]`
  * `aion gpu-check <file.aion> [--mem-cap-mb=1536]`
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


def main():
    pass


phase("1. Setup Isolated Wave-3 Worktrees")
wt_a, br_a = create_worktree("wave3_ir_verify")
wt_b, br_b = create_worktree("wave3_simd_gpu")
wt_c, br_c = create_worktree("wave3_mcp_examples")
log(f"Created worktrees: {wt_a} ({br_a}), {wt_b} ({br_b}), {wt_c} ({br_c})")

AUTHOR_A_PROMPT = f"""You are **Author A (Wave 3 `aion-ir` + `aion-verify`)** working ONLY inside isolated ext4 worktree `{wt_a}`.

HARD RULES:
- Edit/create ONLY files inside `{wt_a}/crates/aion-ir/` and `{wt_a}/crates/aion-verify/`.
- **FORBIDDEN:** Do NOT run `cargo build`, `cargo test`, `cargo check`, `rustc`, `clang++`, `esbmc`, `nvcc`, or `slangc` inside the worktree!
- Every source file starts with `// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception`.
- Zero `unsafe` in `aion-ir`, zero symlinks/hardlinks, zero secrets.
- Write warning-free, idiomatic Rust 2024 code matching `SHARED_WAVE3_API` verbatim.

{SHARED_WAVE3_API}

SPECIFIC DELIVERABLES:
1. `{wt_a}/crates/aion-ir/src/`:
   - `lib.rs`: Add `Type::Vec {{ elem: Box<Type>, lanes: u32 }}` and `Expr::SimdLaneOp {{ op, elem_type, lanes, args, rounding, overflow }}`. Add unit tests for `Vec<f32,16>` and `simd::vfma<f32,16>(...)[rounding=rn]` parse/format idempotency, lane-count rejection (e.g. `lanes=3`), and `B2-obj` `"Sv"` tag! Preserve ALL existing Wave 1 & Wave 2 tests & `wave1_policy_hash_preserved`.
   - `parser.rs`: Parse `Vec<T, L>` (validate `L` in `1|2|4|8|16|32|64` and `T` scalar) and `simd::<op><T, L>(args...)[rounding=..][overflow=..]` (validate op name & arity; enforce `mem.arg_mut` if `vstore` writes to a param/param-derived slice!). Ensure `stmt_definitely_returns` / `definitely_returns` / `collect_callees` / `validate_fn` / `shadows` / `expr_has_wrap` handle `Expr::SimdLaneOp` cleanly.
   - `format.rs`: Canonical idempotent formatting for `Type::Vec` (`Vec<f32,16>`) and `Expr::SimdLaneOp` (`simd::vfma<f32,16>(a,b,c)[rounding=rn]`).
   - `hash.rs`: Canonical CBOR encoding of `Type::Vec` and `Expr::SimdLaneOp` (`0xA3`), `B2-obj` tag `"Sv"`, and `collect_callees` traversal over `SimdLaneOp.args`.
2. `{wt_a}/crates/aion-verify/src/`:
   - `lib.rs`: Fix the `unused_assignments` warning on `passed` (`crates/aion-verify/src/lib.rs:116`).
   - `esbmc.rs`:
     * Handle `Type::Vec` and `Expr::SimdLaneOp` in exhaustive matches (returning `None` / unsupported for fallback to Tier-2!).
     * Tighten `extract_counterexample` to skip `"Symex completed"`, `"Caching time"`, `"Checking"`, `"Parsing"` lines and instead extract the actual violated assertion/property and variable assignment (e.g. `arithmetic overflow on add` + `x=2147483647`). Keep the JSON capped `<= 250 B`!
   - `fuzz.rs`:
     * Handle `Type::Vec` and `Expr::SimdLaneOp` cleanly (either emit portable C++23 `AionVec<T,L>` struct helper inside fuzz harness OR skip gracefully with clear note).
     * **UPGRADE `fuzz.rs` for `Slice<f32>` / `SliceMut<f32>` / `Slice<u32>` / `SliceMut<u32>`** (plus scalar params like `n:u32`, `scale:f32`, `hi:f32`)! Generate real `std::vector` backing buffers across lengths `[0, 1, 7, 15, 16, 17, 64, 256]` (and clamp/pick `n` in `0..=len` for valid runs + adversarial `NaN`/`Inf`/`-0.0`/subnormal/random fills), running ASan+UBSan (with `ASAN_OPTIONS=detect_leaks=0`) across `min(cfg.fuzz_runs, 10_000)` slice iterations so `vec.dot_f32` and `array.clamp_scale` earn **real `fuzz_passed_*` Tier-2 receipts** instead of `skipped_unsupported_fuzz_sig`!
   - `shadow_rustc.rs`: Handle `Type::Vec` (`[T; L]`) and `Expr::SimdLaneOp` cleanly in exhaustive matches (zero `unsafe`!).

Read existing files under `{wt_a}/crates/aion-ir/src/` and `{wt_a}/crates/aion-verify/src/` before editing. Call `finish` when done."""

AUTHOR_B_PROMPT = f"""You are **Author B (Wave 3 `aion-codegen-cpu` + `aion-runtime` + `aion-codegen-accel`)** working ONLY inside isolated ext4 worktree `{wt_b}`.

HARD RULES:
- Edit/create ONLY files inside `{wt_b}/crates/aion-codegen-cpu/`, `{wt_b}/crates/aion-runtime/`, and `{wt_b}/crates/aion-codegen-accel/`.
- **FORBIDDEN:** Do NOT run `cargo build`, `cargo test`, `cargo check`, `rustc`, `clang++`, `esbmc`, `nvcc`, or `slangc` inside the worktree!
- Every source file starts with `// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception`.
- Zero `unsafe` in emitted Rust 2024 code (`rust_emit.rs`), zero symlinks/hardlinks, zero secrets.
- Match `SHARED_WAVE3_API` verbatim.

{SHARED_WAVE3_API}

SPECIFIC DELIVERABLES:
1. `{wt_b}/crates/aion-runtime/c/aion_rt_helpers.hpp`:
   - Add portable `template <typename T, std::size_t L> struct AionVec {{ alignas(64) T v[L]; }};` (or alignas `sizeof(T)*L <= 64 ? ...`) and inline branchless helpers (`vsplat`, `vload`, `vstore`, `vadd`, `vsub`, `vmul`, `vfma`, `vmin`, `vmax`, `vabs`, `vsqrt`, `vreduce_add`, `vreduce_max`, `vreduce_min`).
   - Provide **real Zen 4 `AVX-512` (`_mm512_*`) specializations** for `float`, `L == 16` guarded by `#if defined(__AVX512F__)` (`#include <immintrin.h>` inside the `#if`), using `_mm512_set1_ps`, `_mm512_loadu_ps`, `_mm512_storeu_ps`, `_mm512_add_ps`, `_mm512_sub_ps`, `_mm512_mul_ps`, `_mm512_fmadd_ps`, `_mm512_min_ps`, `_mm512_max_ps`, `_mm512_sqrt_ps`, `_mm512_reduce_add_ps`, `_mm512_reduce_max_ps`, `_mm512_reduce_min_ps`, with clean scalar fallback when `!defined(__AVX512F__)` or other types/widths!
   - Zero `VZEROUPPER` inside loops; bounds-check `vload<CheckBounds>` / `vstore<CheckBounds>` (`idx + L <= base.len` without overflow!) on Tier-2 and elide on Tier-1!
2. `{wt_b}/crates/aion-codegen-cpu/src/`:
   - Update `lib.rs`, `cpp.rs`, and `rust_emit.rs` to handle `Type::Vec {{ elem, lanes }}` and `Expr::SimdLaneOp` exhaustively (remember `contains_slice_or_helpers` / `needs_helpers` MUST return `true` when `Type::Vec` or `Expr::SimdLaneOp` is present so `#include "aion_rt_helpers.hpp"` is emitted!).
   - In `rust_emit.rs`: emit clean, zero-`unsafe` `[T; L]` array/helper ops for all `simd::*` ops (use exact `mul_add` for `vfma`).
   - Ensure `cpp.rs` `emit_cpp23` and `emit_cpp23_with_options` still omit `aion_rt_helpers.hpp` on pure-ALU modules!
   - Add unit tests verifying AVX-512/AionVec C++23 emission, Tier-1 vs Tier-2 `vload<false>`/`vload<true>`, and zero-`unsafe` Rust `Vec<f32,16>` emission.
3. `{wt_b}/crates/aion-codegen-accel/src/`:
   - `lib.rs`: Export `CUDA_TEST_MEM_CAP_MB`, `AccelDiagnostic`, `GpuCheckReport`, `emit_cuda`, `emit_slang`, `validate_slang_spirv`, `run_cuda_sm120_check`.
   - `cuda.rs`:
     * Deterministic CUDA C++ (`.cu`) emitter covering `FnNode` scalar/slice kernels (`vec.dot_f32`, `array.clamp_scale`, and general pure/slice kernels; gracefully returns `Err(AionDiagnostic)` for unsupported constructs like `ExternCpp` or `Match` if needed).
     * Uses `__restrict__` pointers, strict IEEE-754 `fmaf`/`__fdiv_rn` (`--fmad=false` at `nvcc` compile time when `fp == "strict"`), and safe bounds checks (`i < n && i < len`).
     * `run_cuda_sm120_check(nodes, source_name, work_dir, mem_cap_mb)`:
       - Enforces `let cap_mb = mem_cap_mb.min(CUDA_TEST_MEM_CAP_MB);` (NEVER exceeds `1536 MB`!).
       - Generates a self-contained `.cu` test harness in `work_dir` that checks `cudaMemGetInfo`, allocates small `N=4096` buffers (well under `cap_mb` — explicitly asserting total bytes <= `cap_mb * 1024 * 1024`), runs CPU reference + RTX 5090 `sm_120` kernel for `vec.dot_f32` and/or `array.clamp_scale` (if present in `nodes`), checks ULP/max-abs-error equivalence (`<= 1e-4` for parallel dot reduction, exact/1e-6 for clamp_scale!), and prints JSON status.
       - Compiles with `nvcc -ccbin /usr/bin/g++-13 -arch=sm_120 --fmad=false -O3 <harness.cu> -o <bin>` and runs it!
   - `slang.rs`: Deterministic Slang compute-shader emitter for slice kernels (`array.clamp_scale` / generic `ForRange` `SliceMut` maps) + `validate_slang_spirv` invoking `slangc -target spirv` + `spirv-val` (gracefully reports missing tool if absent).
   - Add unit tests for `emit_cuda` (`--fmad=false`, `__global__`, bounds check), `CUDA_TEST_MEM_CAP_MB == 1536`, and `emit_slang`.

Read existing files under `{wt_b}/crates/aion-runtime/c/`, `{wt_b}/crates/aion-codegen-cpu/src/`, and `{wt_b}/crates/aion-codegen-accel/src/` before editing. Call `finish` when done."""

AUTHOR_C_PROMPT = f"""You are **Author C (Wave 3 `aion-mcp` + `examples/wave3_simd_gpu.aion`)** working ONLY inside isolated ext4 worktree `{wt_c}`.

HARD RULES:
- Edit/create ONLY files inside `{wt_c}/crates/aion-mcp/` and `{wt_c}/examples/wave3_simd_gpu.aion`.
- **FORBIDDEN:** Do NOT run `cargo build`, `cargo test`, `cargo check`, `rustc`, `clang++`, `esbmc`, `nvcc`, or `slangc` inside the worktree!
- Every source file starts with `// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception`.
- Zero symlinks/hardlinks, zero secrets.
- Do NOT add external crates to `Cargo.toml` — use only existing workspace deps (`aion-ir`, `aion-verify`, `aion-codegen-cpu`, `aion-codegen-accel`, `aion-runtime`, `blake3`, `serde`, `serde_json`).
- Match `SHARED_WAVE3_API` verbatim.

{SHARED_WAVE3_API}

SPECIFIC DELIVERABLES:
1. `{wt_c}/crates/aion-mcp/src/mcp.rs`:
   - `b2_obj_json_schema() -> serde_json::Value`: Strict `llguidance`-compatible Draft 2020-12 JSON Schema for `B2-obj` covering top-level tags (`Fn`, `Ext`, `St`, `En`) and expression tags (`L`, `I`, `Rt`, `Br`, `Co`, `Wh`, `Fr`, `As`, `Ur`, `X`, `Sm`, `Ig`, `Fd`, `Sl`, `El`, `Sv`, etc.) with `additionalProperties: false`.
   - `validate_b2_obj(val: &serde_json::Value) -> Result<(), String>`: Strict runtime validator rejecting missing `"k"`, unknown top-level/expr tags, unknown properties, and `null` on optional fields.
   - `run_stdio_mcp_server() -> Result<(), String>`: Line-delimited JSON-RPC 2.0 MCP server on stdin/stdout handling `initialize`, `notifications/initialized`, `tools/list`, and `tools/call` for:
     * `aion_schema`: returns `b2_obj_json_schema()`
     * `aion_parse_and_hash`: parses `.aion` text, returns canonical `fmt` + 4-way `BLAKE3-256` hashes
     * `aion_verify_node`: runs `aion_verify::verify_module` (`work_dir = /opt/aion-build/verify`), returns JSON report
     * `aion_apply_specialist_edit`: takes `old_aion`, `new_aion`, `role` (`"architect"|"specialist"|"breaker"`); when `role == "specialist"`, enforces `aion_ir::verify_specialist_lock(&old_nodes, &new_nodes)` and REJECTS any mutation to `contract_hash` or `oracle_hash` with a Contract 9 `<= 250 B` diagnostic!
     * `aion_emit_view`: takes `aion`, `lang` (`"cpp23"|"rust|cuda|slang"`), `tier` (`1|2`, default `2`), returns projected source.
   - Add unit tests in `mcp.rs` covering `b2_obj_json_schema`, `validate_b2_obj` (valid + unknown-key rejection + null rejection), `aion_apply_specialist_edit` rejecting contract tampering while accepting body changes, and JSON-RPC `initialize`/`tools/list` handling!
2. `{wt_c}/crates/aion-mcp/src/main.rs`:
   - Keep ALL existing subcommands (`fmt`, `hash`, `b2`, `view`, `verify`, `build`, `--version`, `--help`) working verbatim!
   - Add `schema` -> prints pretty `b2_obj_json_schema()`.
   - Add `mcp` -> runs `mcp::run_stdio_mcp_server()`.
   - Extend `view` to accept `--lang=cpp23|rust|cuda|slang` (`cuda` -> `aion_codegen_accel::emit_cuda`, `slang` -> `aion_codegen_accel::emit_slang`).
   - Add `gpu-check <file.aion> [--mem-cap-mb=1536]` -> calls `aion_codegen_accel::run_cuda_sm120_check` and prints JSON report!
3. `{wt_c}/examples/wave3_simd_gpu.aion`:
   Canonical `C1t_cc` module containing:
   - `math.safe_inc` (identical to Wave 2 — ESBMC Tier-1 proved!)
   - `vec.dot_f32(a:Slice<f32>,b:Slice<f32>,n:u32)->out:f32` (scalar reference, exact Wave 2 syntax!)
   - `vec.dot_f32_avx512(a:Slice<f32>,b:Slice<f32>,n:u32)->out:f32` (uses explicit `Vec<f32,16>` + `simd::vsplat<f32,16>` + `for i:u32 in u32(0)..n_vec` with `simd::vload<f32,16>` + `simd::vfma<f32,16>` + `simd::vreduce_add<f32,16>` + scalar tail loop for remainder `n_vec*16..n`! Double-check exact integer math: `let n_vec:u32=alu::div_u<u32>(n,u32(16));` and `let base:u32=alu::mul<u32>(i,u32(16))[overflow=trap];`!)
   - `array.clamp_scale(dst:SliceMut<f32>,n:u32,scale:f32,hi:f32)->out:u32` (exact Wave 2 syntax!)
   Double-check EVERY syntax token matches Wave 2 + Wave 3 grammar (`for i:u32 in ...`, `a[i]:f32`, `set acc=...;`, zero tabs/CRLF, single trailing LF!).

Read `{wt_c}/crates/aion-mcp/src/main.rs` and `{wt_c}/examples/wave2_kernels.aion` before editing. Call `finish` when done."""

phase("2. Parallel Worktree Authoring (3 Isolated Authors — Zero Worktree Builds)")
res_a, res_b, res_c = await parallel(
    [
        ("Author A: ir + verify", AUTHOR_A_PROMPT),
        ("Author B: avx512 + cuda sm_120", AUTHOR_B_PROMPT),
        ("Author C: mcp + wave3 example", AUTHOR_C_PROMPT),
    ],
    lambda item: agent(item[1], schema=AUTHOR_SCHEMA, role=item[0], model="inherit"),
)
log("Author A:", json.dumps(res_a))
log("Author B:", json.dumps(res_b))
log("Author C:", json.dumps(res_c))

phase("3. Export Patches & Stateless Preflight Checks")
p_a, len_a = export_patch(wt_a, "wave3_ir_verify")
p_b, len_b = export_patch(wt_b, "wave3_simd_gpu")
p_c, len_c = export_patch(wt_c, "wave3_mcp_examples")
log(f"Patches: ir_verify={len_a}B, simd_gpu={len_b}B, mcp_examples={len_c}B")

for label, ppath, wt in [
    ("wave3_ir_verify", p_a, wt_a),
    ("wave3_simd_gpu", p_b, wt_b),
    ("wave3_mcp_examples", p_c, wt_c),
]:
    pf = check_patch_file(ppath, wt, phase="phase_b", allow_contract_change=False)
    log(f"Preflight {label}: {json.dumps(pf)}")
    if not pf.get("ok", True):
        raise RuntimeError(f"Preflight failed for {label}: {pf}")

phase("4. Parallel Read-Only Post-Impl Diff Critics")
CRITIC_TMPL = """You are a **Post-Impl Diff Critic** auditing patch `{patch}` for Wave 3 (`{scope}`).
Read `{patch}` directly. DO NOT edit any files or run builds!
Check strictly for:
1. API compatibility with `SHARED_WAVE3_API` (`Type::Vec`, `Expr::SimdLaneOp`, `emit_cuda`, `emit_slang`, `run_cuda_sm120_check`, `b2_obj_json_schema`, `validate_b2_obj`, `run_stdio_mcp_server`).
2. Soundness invariants: ZERO `unsafe` in `aion-ir` or emitted Rust (`rust_emit.rs` / `shadow_rustc.rs`); ZERO `[[assume]]` in Tier-2; `CUDA_TEST_MEM_CAP_MB == 1536` strictly enforced; `--fmad=false` for strict FP; overflow-safe `vload`/`vstore` bounds check (`idx <= base.len && L <= base.len - idx`); `verify_specialist_lock` enforced for `specialist` role; zero symlinks/secrets.
3. Likely Rust 2024 compile errors, missing imports, non-exhaustive matches, or broken Wave 1/Wave 2 tests.

Return JSON matching `CRITIC_SCHEMA`. Put ONLY genuine bugs/compile-breakers in `blocking_findings`. Always call `finish`."""

c_a, c_b, c_c = await parallel(
    [
        ("Critic: wave3_ir_verify", p_a, "crates/aion-ir + crates/aion-verify"),
        ("Critic: wave3_simd_gpu", p_b, "crates/aion-codegen-cpu + aion-runtime + aion-codegen-accel"),
        ("Critic: wave3_mcp_examples", p_c, "crates/aion-mcp + examples/wave3_simd_gpu.aion"),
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
sha_a = commit_worktree(wt_a, "feat(aion-ir,aion-verify): Wave 3 Vec/SimdLaneOp, slice fuzzing & tighter ESBMC cex")
sha_b = commit_worktree(wt_b, "feat(codegen,accel): Wave 3 Zen 4 AVX-512 intrinsics, CUDA sm_120 & Slang backends")
sha_c = commit_worktree(wt_c, "feat(aion-mcp): Wave 3 B2-obj JSON Schema, role-isolated MCP server & wave3 example")
log(f"Committed worktrees: {sha_a[:7]}, {sha_b[:7]}, {sha_c[:7]}")

for br, msg in [
    (br_a, "merge(wave3): crates/aion-ir + crates/aion-verify (Vec/SimdLaneOp, slice fuzz, cex)"),
    (br_b, "merge(wave3): avx512 intrinsics + cuda sm_120 + slang backends"),
    (br_c, "merge(wave3): aion-mcp B2-obj schema + role-isolated server + wave3 example"),
]:
    r = run_cmd(["git", "merge", "--no-ff", "-m", msg, br], cwd=REPO_ROOT, check=False)
    if r.returncode != 0:
        raise RuntimeError(f"Merge failed for {br}: {r.stdout}\n{r.stderr}")
    log(f"Merged {br}: {r.stdout.strip().splitlines()[-1] if r.stdout.strip() else 'ok'}")

for wt in (wt_a, wt_b, wt_c):
    cleanup_worktree(wt)

main_sha = run_cmd(["git", "rev-parse", "--short", "HEAD"], cwd=REPO_ROOT).stdout.strip()
log(f"Main now at {main_sha}; worktrees removed cleanly.")

phase("6. Single Coordinated Wave Build, Tests, Verify & RTX 5090 sm_120 Check")
env = os.environ.copy()
env["CARGO_TARGET_DIR"] = str(BUILD_ROOT / "cargo")
env["SCCACHE_DIR"] = "/opt/sccache"
env["RUSTC_WRAPPER"] = "/usr/local/cargo/bin/sccache"
env["CCACHE_DIR"] = "/opt/ccache"
env["AION_CUDA_TEST_MEM_CAP_MB"] = "1536"

aion_bin = str(BUILD_ROOT / "cargo" / "debug" / "aion")
cmds = [
    ("cargo_test", ["cargo", "test", "--workspace"]),
    ("build_aion", ["cargo", "build", "--bin", "aion"]),
    ("w3_fmt", [aion_bin, "fmt", "examples/wave3_simd_gpu.aion"]),
    ("w3_schema", [aion_bin, "schema"]),
    ("w3_verify", [aion_bin, "verify", "examples/wave3_simd_gpu.aion", "--no-cache", "--esbmc-timeout-ms=8000", "--json"]),
    ("w3_gpu_check", [aion_bin, "gpu-check", "examples/wave3_simd_gpu.aion", "--mem-cap-mb=1536"]),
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
    "critic_verdicts": {"ir_verify": c_a["verdict"], "simd_gpu": c_b["verdict"], "mcp_examples": c_c["verdict"]},
    "blocking": {"ir_verify": c_a["blocking_findings"], "simd_gpu": c_b["blocking_findings"], "mcp_examples": c_c["blocking_findings"]},
    "steps": steps,
}, indent=2))
