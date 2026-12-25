#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Macro-Phase B Wave 17 `run_workflow` — Vikunja Cards #117-#120:
  - Author A (`crates/aion-codegen-cpu/src/cpp.rs`):
      * #117: Automatic strict-safe elementwise `f32` loop vectorization hint & dominating
        bounds-check hoisting (`#pragma clang loop vectorize(enable)`).
  - Author B (`crates/aion-codegen-accel/src/roofline.rs` + `lib.rs` + `crates/aion-mcp/src/main.rs`):
      * #118: Deterministic static arithmetic-intensity + residency-aware Roofline router
        wired to `aion route <file.aion> [--bytes=N] [--residency=host|vram|cold] [--gpu-saturated]`.
  - Author C (`tools/benchmarks/archive_roundtrip_app_check.py` + docs):
      * #119: Real compress -> decompress -> AION CRC32C integrity tool composing multi-file
        AION capsule + `aion_cpp_io.hpp` + `libzstd 1.5.5` on `docs/ROADMAP.md` & `CHANGELOG.md`.
      * #120: Sync `CHANGELOG.md`, `docs/ROADMAP.md`, `docs/BENCHMARKS_V1_PREVIEW.md` through Wave 16 (`6f850fc`).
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


def run_cmd(cmd, cwd=None, check=True):
    return subprocess.run(cmd, cwd=cwd, text=True, capture_output=True, check=check)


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


phase("1. Setup Isolated Wave-17 Worktrees")
wt_a, br_a = create_worktree("wave17_auto_elem_simd")
wt_b, br_b = create_worktree("wave17_roofline_cli")
wt_c, br_c = create_worktree("wave17_archive_docs")
log(f"Created worktrees: {wt_a}, {wt_b}, {wt_c}")

AUTHOR_A_PROMPT = f"""You are **Author A (Wave 17 `#117`: Automatic strict-safe elementwise `f32` loop vectorization in `cpp.rs`)** working ONLY inside `{wt_a}`.

HARD RULES:
- Edit ONLY `{wt_a}/crates/aion-codegen-cpu/src/cpp.rs`.
- FORBIDDEN: Do NOT run `cargo`, `rustc`, `clang++`, `esbmc`, `nvcc`, or `slangc` inside the worktree!
- Zero `unsafe`, zero warnings under strict `-std=c++23 -O3 -march=znver4 -Wall -Wextra -Werror`, zero symlinks/secrets.

SPECIFIC DELIVERABLES in `{wt_a}/crates/aion-codegen-cpu/src/cpp.rs`:
1. Read `emit_for_range_stmt` (where `match_byte_copy_loop` and `match_f32_dot_product_loop` live) first!
2. Implement `match_elementwise_f32_loop` + `emit_elementwise_f32_loop` for pure-scalar `ForRange` loops (unsigned loop var, omitted/literal-1 step) matching:
   - Single statement `set dst[var] = <rhs>;` where:
     * `dst` is `SliceMut<f32>`.
     * `<rhs>` is a **pure, side-effect-free `f32` expression** built strictly from:
       - `Expr::FloatLit` / `Expr::Ref` (immutable `f32` scalars != `dst` and != `var`),
       - `Expr::IndexGet` on `Slice<f32>` or `SliceMut<f32>` indexed **literally** by `Expr::Ref(var)` (NO aliasing write to another index of `dst` — and if any input slice IS `dst`, the access is strictly `dst[var]` which has zero loop-carried dependency!),
       - `Expr::ScalarAlu` with `ty == Type::F32` and elementwise ops `add | sub | mul | div | min | max | fma | abs | sqrt | neg` (no `trap_*` / no side effects / no calls!).
   - Because elementwise ops perform **ZERO cross-lane reassociation**, this transformation is **100% IEEE-754 exact even under `@fp(strict)` and Tier-2!**
3. Emit dominating single-entry null & bounds check before the loop:
   - For every distinct slice referenced (`dst` + every input slice `s_k`), check `s_k.ptr == nullptr || static_cast<std::size_t>(en) > s_k.len` -> `__builtin_trap()`.
   - Inside the loop body, emit **direct unchecked `s_k.ptr[i]`** (zero per-element bounds trap!) AND emit `#if defined(__clang__)\n#pragma clang loop vectorize(enable)\n#endif` right above `for (std::size_t i = st; i < en; ++i)`.
   - Use **runtime non-overlap check** or safe fallback? Wait — if an input slice `src != dst` might alias `dst` at a shifted offset from an unsafe C++ caller, check `uintptr_t` disjointness OR `#pragma clang loop vectorize(enable)` without `restrict`/`ivdep` (Clang automatically inserts its own runtime alias check before entering the vector loop — 100% sound!).
   - Ensure unique `__aion_ew_*_{{cid}}` temporaries so nested loops never shadow!
4. Add unit test `auto_vectorizes_strict_elementwise_f32_loop` verifying:
   - Pure scalar `saxpy` (`set out[i] = alu::add<f32>(alu::mul<f32>(a, x[i]), y[i]);`) AND in-place `clamp_scale` (`set x[i] = ...`) emit `#pragma clang loop vectorize(enable)` + single dominating bounds check + direct `.ptr[` loads/stores (NO `index_get`/`index_set` inside the hot loop!) even under `@fp(strict)`!
   - Non-elementwise index (`x[i + 1]`) falls back to normal scalar emission!

Call `finish` when done."""

AUTHOR_B_PROMPT = f"""You are **Author B (Wave 17 `#118`: Deterministic Roofline CPU/GPU dispatch analyzer — `aion route`)** working ONLY inside `{wt_b}`.

HARD RULES:
- Create/edit ONLY:
  * `{wt_b}/crates/aion-codegen-accel/src/roofline.rs` (new)
  * `{wt_b}/crates/aion-codegen-accel/src/lib.rs` (add `pub mod roofline;` and re-export)
  * `{wt_b}/crates/aion-mcp/src/main.rs` (wire `aion route` CLI subcommand + `print_usage` + arg parser unit test)
- FORBIDDEN: Do NOT run `cargo`, `rustc`, `clang++`, `esbmc`, `nvcc`, or `slangc` inside the worktree!
- Zero `unsafe`, zero warnings, zero new Cargo dependencies, zero symlinks/secrets.

SPECIFIC DELIVERABLES:
1. `{wt_b}/crates/aion-codegen-accel/src/roofline.rs`:
   - `#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)] pub enum Residency {{ Host, Vram, Cold }}`
   - `#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)] pub enum RouteTarget {{ Scalar, CpuAvx512, CudaSm120, SlangSpirv }}`
   - `#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)] pub struct RouteDecision`:
     `node_id`, `flops_per_elem` (`f64`), `bytes_per_elem` (`f64`), `arithmetic_intensity` (`f64`), `has_simd_or_loops` (`bool`), `has_extern_ffi` (`bool`), `working_set_bytes` (`u64`), `residency` (`Residency`), `gpu_saturated` (`bool`), `recommended` (`RouteTarget`), `crossover_bytes` (`u64`), `rationale` (`String`).
   - Walk `FnNode` AST recursively to count FP/int ops (`flops_per_elem`) and slice `IndexGet`/`SetMut`/`vload`/`vstore` element bytes (`bytes_per_elem`), detect `has_extern_ffi` (`Call` to `ExternCppNode` or `effects` containing `"ffi.external"`).
   - Deterministic routing rules (honest hardware model for Threadripper 7960X Zen 4 AVX-512 vs RTX 5090 `sm_120`):
     * If `has_extern_ffi` -> `Scalar` (never offload host FFI to GPU!).
     * If `gpu_saturated` -> `CpuAvx512` (when loops/SIMD present) else `Scalar`.
     * If `residency == Vram && has_simd_or_loops` -> `CudaSm120`.
     * If `working_set_bytes >= crossover_bytes` (e.g., `262_144` bytes when `arithmetic_intensity >= 0.5`, else `4_194_304` bytes for memory-bound!) AND `has_simd_or_loops` -> `CudaSm120` (unless `residency == Cold`, noting DMA overlap).
     * Else if `has_simd_or_loops` -> `CpuAvx512` (otherwise `Scalar`).
   - `pub fn route_module(nodes: &[TopNode], working_set_bytes: u64, residency: Residency, gpu_saturated: bool) -> Vec<RouteDecision>`.
   - Unit tests covering FFI pinned to `Scalar`, small array -> `CpuAvx512`, large VRAM compute kernel -> `CudaSm120`, and `gpu_saturated` fallback!
2. `{wt_b}/crates/aion-mcp/src/main.rs`:
   - Add `aion route <file.aion> [--bytes=<N>] [--residency=host|vram|cold] [--gpu-saturated]` printing pretty JSON array of `RouteDecision`s.
   - Update `print_usage()` + add `parses_route_args_and_flags` unit test!

Read `{wt_b}/crates/aion-codegen-accel/src/lib.rs` and `crates/aion-mcp/src/main.rs` first. Call `finish` when done."""

AUTHOR_C_PROMPT = f"""You are **Author C (Wave 17 `#119` + `#120`: Archive Zstd+CRC32C+C++ IO check & Wave 16 docs sync)** working ONLY inside `{wt_c}`.

HARD RULES:
- Create/edit ONLY:
  * `{wt_c}/tools/benchmarks/archive_roundtrip_app_check.py` (new)
  * `{wt_c}/CHANGELOG.md`
  * `{wt_c}/docs/ROADMAP.md`
  * `{wt_c}/docs/BENCHMARKS_V1_PREVIEW.md`
- FORBIDDEN: Do NOT run `cargo`, `rustc`, `clang++`, `esbmc`, `nvcc`, or `slangc` inside the worktree! (You may check Python syntax with `python3 -m py_compile` only!)
- Always use `shell=False` in Python. Keep `docs/ROADMAP.md <= 120` lines and `docs/BENCHMARKS_V1_PREVIEW.md <= 180` lines!

SPECIFIC DELIVERABLES:
1. `{wt_c}/tools/benchmarks/archive_roundtrip_app_check.py` (`#119`):
   - Reuse `aion build-mix examples/file_checksum_app/app.aim --lib --out-dir=/tmp/aion_archive_cap` (building our multi-file AION CRC32C `.so` capsule!).
   - Compile a strict C++23 host tool (`-std=c++23 -O2 -Wall -Wextra -Werror -I crates/aion-runtime/c -lzstd -ldl`) that:
     * Reads real repo files (`docs/ROADMAP.md` and `CHANGELOG.md`) via inherited C++23 `aion_io::read_file_bytes` (`crates/aion-runtime/c/aion_cpp_io.hpp`),
     * Calls `dlopen`ed `aion_cap_codec__crc32c` for pre-compression CRC32C,
     * Compresses via `libzstd 1.5.5` (`ZSTD_compress`, `ZSTD_compressBound`, `ZSTD_isError`),
     * Decompresses via `ZSTD_decompress`,
     * Calls `aion_cap_codec__crc32c` for post-decompression CRC32C + `memcmp` exact match,
     * **IMPORTANT:** Call `dlclose(lib)` **strictly AFTER** `std::printf` finishes printing `isa_name`! (No use-after-`dlclose`!)
   - Cross-checks both files against Python reference CRC32C and prints clean JSON summary (`overall_ok`, `files`, `zstd_version`, `mix_lib_ms`).
2. `{wt_c}/CHANGELOG.md`, `{wt_c}/docs/ROADMAP.md`, `{wt_c}/docs/BENCHMARKS_V1_PREVIEW.md` (`#120`):
   - Sync concisely through Wave 16 (`6f850fc`): **20.91×** auto Tier-1 `@fp(reassociative)` AVX-512 dot product (`3,865.4 -> 184.9 ns`, `abs_err 7.63e-05`), real multi-file C++ IO checksum app (`0xa4bc7b44`, warm `2.767 ms`), live `aion mcp` JSON-RPC 2.0 (`8` tools) + synthetic subword `llguidance` (`153` vs `269` tokens, `4.119 µs/token`), **`102 / 102` tests PASS**, zero warnings.

Read `tools/benchmarks/file_checksum_app_check.py`, `CHANGELOG.md`, `docs/ROADMAP.md`, and `docs/BENCHMARKS_V1_PREVIEW.md` first! Call `finish` when done."""

phase("2. Parallel Worktree Authoring (3 Isolated Authors)")
res_a, res_b, res_c = await parallel(
    [
        ("Author A: auto strict elementwise f32 SIMD", AUTHOR_A_PROMPT),
        ("Author B: Roofline aion route analyzer", AUTHOR_B_PROMPT),
        ("Author C: Zstd+CRC32C+IO archive app + docs", AUTHOR_C_PROMPT),
    ],
    lambda item: agent(item[1], schema=AUTHOR_SCHEMA, role=item[0], model="inherit"),
)
log("Author A:", json.dumps(res_a))
log("Author B:", json.dumps(res_b))
log("Author C:", json.dumps(res_c))

phase("3. Export Patches & Stateless Preflight")
p_a, len_a = export_patch(wt_a, "wave17_auto_elem_simd")
p_b, len_b = export_patch(wt_b, "wave17_roofline_cli")
p_c, len_c = export_patch(wt_c, "wave17_archive_docs")
log(f"Patches: auto_elem={len_a}B, roofline={len_b}B, archive_docs={len_c}B")

for label, ppath, wt in [
    ("wave17_auto_elem_simd", p_a, wt_a),
    ("wave17_roofline_cli", p_b, wt_b),
    ("wave17_archive_docs", p_c, wt_c),
]:
    pf = check_patch_file(ppath, wt, phase="phase_b", allow_contract_change=False)
    log(f"Preflight {label}: {json.dumps(pf)}")
    if not pf.get("ok", True):
        raise RuntimeError(f"Preflight failed for {label}: {pf}")

phase("4. Parallel Read-Only Post-Impl Diff Critics")
CRITIC_TMPL = """You are a **Post-Impl Diff Critic** auditing patch `{patch}` for Wave 17 (`{scope}`).
Read `{patch}` directly. DO NOT edit any files or run builds!
Check strictly for:
1. Soundness & safety:
   - In `cpp.rs`, `match_elementwise_f32_loop` only matches pure side-effect-free elementwise ops (no traps/calls/shifted indices!), checks ALL distinct slice pointers/lengths before entering the loop with `.ptr[i]`, and never emits `ivdep`/`restrict` assumptions that could break shifted aliasing.
   - `roofline.rs` is deterministic, pins `ffi.external` to `Scalar`, respects `gpu_saturated`.
   - `archive_roundtrip_app_check.py` calls `dlclose` strictly AFTER `printf`, uses `shell=False`, verifies `ZSTD_isError` and exact `memcmp` + CRC32C match.
   - Zero symlinks/secrets.
2. Likely Rust 2024 / C++23 `-Werror` / Python bugs.

Return JSON matching `CRITIC_SCHEMA`. Always call `finish`."""

c_a, c_b, c_c = await parallel(
    [
        ("Critic: wave17_auto_elem_simd", p_a, "cpp.rs elementwise f32 auto-SIMD"),
        ("Critic: wave17_roofline_cli", p_b, "roofline.rs + aion route CLI"),
        ("Critic: wave17_archive_docs", p_c, "archive_roundtrip_app_check.py + docs"),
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

phase("5. Commit & Sequential --no-ff Merge onto main (Critic-Gated)")
items = [
    ("auto_elem_simd", wt_a, br_a, c_a, "perf(codegen): Wave 17 auto strict-safe elementwise f32 loop vectorization (#117)", "merge(wave17): auto elementwise f32 SIMD"),
    ("roofline_cli", wt_b, br_b, c_b, "feat(accel,mcp): Wave 17 deterministic Roofline router & aion route CLI (#118)", "merge(wave17): Roofline router & aion route CLI"),
    ("archive_docs", wt_c, br_c, c_c, "feat(bench,docs): Wave 17 Zstd+CRC32C+C++ IO archive app & Wave 16 docs (#119,#120)", "merge(wave17): archive roundtrip app & docs"),
]
merged = []
held_back = []
for key, wt, br, critic, cmsg, mmsg in items:
    if critic["verdict"] != "PASS" or critic["blocking_findings"]:
        log(f"HELD BACK {key}: verdict={critic['verdict']} blocking={critic['blocking_findings']}")
        held_back.append({"key": key, "branch": br, "worktree": str(wt), "blocking": critic["blocking_findings"]})
        continue
    sha = commit_worktree(wt, cmsg)
    log(f"Committed {key}: {sha[:7]}")
    r = run_cmd(["git", "merge", "--no-ff", "-m", mmsg, br], cwd=REPO_ROOT, check=False)
    if r.returncode != 0:
        raise RuntimeError(f"Merge failed for {br}: {r.stdout}\n{r.stderr}")
    log(f"Merged {br}: {r.stdout.strip().splitlines()[-1] if r.stdout.strip() else 'ok'}")
    cleanup_worktree(wt)
    merged.append(key)

main_sha = run_cmd(["git", "rev-parse", "--short", "HEAD"], cwd=REPO_ROOT).stdout.strip()

phase("6. Coordinated Wave Build & Live Verification")
env = os.environ.copy()
env["CARGO_TARGET_DIR"] = str(BUILD_ROOT / "cargo")
env["SCCACHE_DIR"] = "/opt/sccache"
env["RUSTC_WRAPPER"] = "/usr/local/cargo/bin/sccache"
env["CCACHE_DIR"] = "/opt/ccache"

aion_bin = str(BUILD_ROOT / "cargo" / "debug" / "aion")
cmds = [
    ("cargo_test", ["cargo", "test", "--workspace"]),
    ("build_aion", ["cargo", "build", "--bin", "aion"]),
]
if "roofline_cli" in merged:
    cmds.append(("aion_route_host", [aion_bin, "route", "examples/wave3_simd_gpu.aion", "--bytes=4194304"]))
    cmds.append(("aion_route_sat", [aion_bin, "route", "examples/wave3_simd_gpu.aion", "--bytes=4194304", "--gpu-saturated"]))
if "archive_docs" in merged:
    cmds.append(("archive_app", ["/opt/aion-venv/bin/python", "tools/benchmarks/archive_roundtrip_app_check.py"]))

steps = []
all_ok = len(held_back) == 0
for sname, cmd in cmds:
    p = subprocess.run(cmd, cwd=str(REPO_ROOT), env=env, capture_output=True, text=True, shell=False)
    steps.append({"step": sname, "rc": p.returncode, "stdout": p.stdout[:3500], "stderr": p.stderr[-2500:]})
    log(f"[{sname}] rc={p.returncode}")
    if p.returncode != 0:
        all_ok = False

print(json.dumps({
    "ok": all_ok,
    "main_sha": main_sha,
    "merged": merged,
    "held_back": held_back,
    "critic_verdicts": {"auto_elem_simd": c_a["verdict"], "roofline_cli": c_b["verdict"], "archive_docs": c_c["verdict"]},
    "blocking": {"auto_elem_simd": c_a["blocking_findings"], "roofline_cli": c_b["blocking_findings"], "archive_docs": c_c["blocking_findings"]},
    "steps": steps,
}, indent=2))
