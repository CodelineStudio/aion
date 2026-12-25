#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Macro-Phase B Wave 11 `run_workflow` — Vikunja Cards #86-#89:
  - Author A (`tools/benchmarks/dual_compiler_proptest.py`):
      * #86 (`v0.1` exit gate): 10,000 generated valid AION ASTs verifying
        `format(parse(x)) == x` & `B2-obj` round-trip bijection, plus batched
        dual-compiler execution equivalence (`clang++ 23 -Werror` vs `rustc 2024 -D unsafe_code`).
  - Author B (`tools/benchmarks/seeded_bug_audit.py`):
      * #87 (`v0.2` exit gate): 200+ seeded negative bug cases across parser, AST caps,
        effects, contract lock, `mix.rs`, `validate-b2`, plus live `ESBMC 8.9.0` overflow catch.
  - Author C (`tools/benchmarks/gpu_matrix_check.py`, `CHANGELOG.md`, `docs/ROADMAP.md`):
      * #88 (`v0.4` exit gate): live `aion spirv-check` (`slangc` -> `spirv-val`) and
        RTX 5090 `sm_120` `aion gpu-check` (strictly capped at `AION_CUDA_TEST_MEM_CAP_MB=1536`).
      * #89: sync `CHANGELOG.md` & `docs/ROADMAP.md` through Wave 10 (`cfb1d37`).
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


phase("1. Setup Isolated Wave-11 Worktrees")
wt_a, br_a = create_worktree("wave11_dual_proptest")
wt_b, br_b = create_worktree("wave11_seeded_bugs")
wt_c, br_c = create_worktree("wave11_gpu_and_docs")
log(f"Created worktrees: {wt_a}, {wt_b}, {wt_c}")

AUTHOR_A_PROMPT = f"""You are **Author A (Wave 11 `#86`: `v0.1` exit-gate 10k AST & dual-compiler C++23/Rust equivalence)** working ONLY inside `{wt_a}`.

HARD RULES:
- Create ONLY `{wt_a}/tools/benchmarks/dual_compiler_proptest.py`.
- FORBIDDEN: Do NOT run `cargo`, `rustc`, `clang++`, `esbmc`, `nvcc`, or `slangc` inside the worktree! (You may check Python syntax with `python3 -m py_compile` only!)
- Always use `shell=False` list-form `subprocess.run`. Zero symlinks, zero secrets.

SPECIFIC DELIVERABLES in `{wt_a}/tools/benchmarks/dual_compiler_proptest.py`:
- Inspect `{wt_a}/crates/aion-mcp/src/main.rs` (read-only) to confirm exact CLI subcommands (`fmt`, `validate-b2`, `decode-b2`, `view --lang=cpp23`, `view --lang=rust`, `check` if present, etc.) and whether batch mode is fast.
- **Part 1 (10,000 AST structural/codec equivalence):**
  * Generate **10,000** deterministic pseudo-random valid `fn` ASTs (`seed=20261225`) in canonical `C1t_cc` covering `i32`/`u32`/`u64`/`bool` params, `alu::add`/`sub`/`mul` (`[overflow=wrap]` & `[overflow=trap]`), `and`/`or`/`xor`/`shl`/`shr_u`/`shr_s` (masked shifts `< width`!), comparisons (`eq`/`ne`/`lt_u`/`gt_u`/`lt_s`/`ge_s`), `if`/`else`, `let`, nested expressions up to depth 5, and `ForRange` bounded loops.
  * **Performance note:** Spawning 10,000 separate CLI processes takes too long! Instead, emit **100 multi-function `.aion` files of 100 functions each** (total = **10,000 functions**!), OR 50 files × 200 functions! Check `parser.rs` for any per-file node cap first (e.g., max functions or tokens per file) so zero artificial caps trip!
  * Run `aion fmt` (verifying **exact idempotence**: `fmt(fmt(x)) == fmt(x)`!) AND `aion validate-b2` (verifying **100% pass**) across all 10,000 generated functions!
- **Part 2 (dual-compiler C++23 vs Rust 2024 execution equivalence):**
  * Take a batch of **120** diverse deterministic functions (packed in one `.aion` module with unique names `pt.fn_000` .. `pt.fn_119`, using `overflow=wrap` / masked shifts / safe divisions so NO input triggers trap!)!
  * Emit both C++23 (`aion view --lang=cpp23`) and Rust 2024 (`aion view --lang=rust`).
  * Compile C++23 under `clang++ -std=c++23 -O2 -Wall -Wextra -Werror -I crates/aion-runtime/c` and Rust under `rustc --edition=2024 -O -D unsafe_code -D warnings`!
  * Execute all 120 functions on **64 edge-case input vectors each** (`0, 1, -1, 7, 15, 31, 32, 63, 1000, i32::MAX, i32::MIN, u32::MAX`, etc. = **7,680 differential evaluations**!) and assert **100% bit-exact output equality** between C++23 and Rust 2024!
- Print clean JSON summary with `ast_total: 10000`, `fmt_ok`, `b2_validate_ok`, `dual_funcs`, `dual_evals`, `dual_mismatches`, `elapsed_s`, `overall_ok`.

Call `finish` when done."""

AUTHOR_B_PROMPT = f"""You are **Author B (Wave 11 `#87`: `v0.2` exit-gate 200+ seeded bug audit)** working ONLY inside `{wt_b}`.

HARD RULES:
- Create ONLY `{wt_b}/tools/benchmarks/seeded_bug_audit.py`.
- FORBIDDEN: Do NOT run `cargo`, `rustc`, `clang++`, `esbmc`, `nvcc`, or `slangc` inside the worktree! (You may check Python syntax with `python3 -m py_compile` only!)
- Always use `shell=False` list-form `subprocess.run`. Zero symlinks, zero secrets.

SPECIFIC DELIVERABLES in `{wt_b}/tools/benchmarks/seeded_bug_audit.py`:
- Inspect `{wt_b}/crates/aion-mcp/src/main.rs` and `{wt_b}/crates/aion-ir/src/parser.rs` (read-only) to confirm exact CLI subcommands (`check`, `fmt`, `validate-b2`, `decode-b2`, `build-mix`, `verify`, etc.) and diagnostic JSON output format!
- Seed **>= 210 distinct, realistic negative bug cases** grouped by category (expecting non-zero exit code + structured JSON diagnostic on every single one!):
  1. `whitespace_bom_crlf` (~25 cases: tabs, CRLF, UTF-8 BOM, missing trailing newline / double blank / control chars)
  2. `duplicate_and_naming` (~25 cases: duplicate node IDs, shadowed vars, `__` reserved idents, invalid epoch, malformed paths)
  3. `ast_depth_and_limits` (~25 cases: nesting depth > 64, oversized byte literal, empty body, invalid SIMD lanes like `3, 5, 7, 128`, invalid SIMD op)
  4. `effect_lattice_escapes` (~35 cases: `@effects(pure)` calling `io.fs`/`ffi.external`/`mem.arg_mut`/mutating slice, missing capability, undeclared effect call chain)
  5. `b2_schema_and_contract_tamper` (~60 cases: malformed `B2-obj` JSONL records, missing required fields, wrong tags, bad types, unknown keys via `validate-b2` / `decode-b2`)
  6. `mix_manifest_security` (~25 cases: `..` traversal, absolute path, backslash path, duplicate node, unknown JSON field in `.aim` via `build-mix`)
  7. `loop_safety_caps` (~20 cases: `While` missing `@max_iters`, `@max_iters(999999)`, `While` missing `@decreases`)
  8. `live_esbmc_overflow` (at least 1–2 real live `aion verify` cases verifying `ESBMC 8.9.0` catches signed overflow / postcondition violation, bounded with short timeout!)
- Measure and report per-category `{{"total", "caught", "missed", "sample_error_code", "max_diag_bytes"}}` plus overall `total_cases`, `total_caught`, `catch_rate`, `max_diag_bytes`, `missed_cases`, `overall_ok` (true iff `total_cases >= 200` and `total_caught == total_cases`!). Be 100% honest — if any seeded bug slips through, report it in `missed_cases`!

Call `finish` when done."""

AUTHOR_C_PROMPT = f"""You are **Author C (Wave 11 `#88` + `#89`: `v0.4` GPU matrix check + Wave 10 docs sync)** working ONLY inside `{wt_c}`.

HARD RULES:
- Create/edit ONLY:
  * `{wt_c}/tools/benchmarks/gpu_matrix_check.py` (new)
  * `{wt_c}/CHANGELOG.md`
  * `{wt_c}/docs/ROADMAP.md`
- FORBIDDEN: Do NOT run `cargo`, `rustc`, `clang++`, `esbmc`, `nvcc`, or `slangc` inside the worktree! (You may check Python syntax with `python3 -m py_compile` only!)
- Keep `docs/ROADMAP.md <= 120` lines. Zero symlinks, zero secrets.

SPECIFIC DELIVERABLES:
1. `{wt_c}/tools/benchmarks/gpu_matrix_check.py` (`#88`):
   - Inspect `{wt_c}/crates/aion-mcp/src/main.rs` (read-only) for exact `spirv-check` and `gpu-check` CLI flags!
   - Always pass `AION_CUDA_TEST_MEM_CAP_MB=1536` in `env` for `gpu-check` (mandatory WSL2 RTX 5090 coexistence rule!).
   - Runs `aion spirv-check examples/wave3_simd_gpu.aion` (`slangc` -> `spirv-val`) and `aion gpu-check examples/wave3_simd_gpu.aion` (native RTX 5090 `sm_120`).
   - Parses JSON outputs cleanly and reports `overall_ok`, `spirv_ok`, `spirv_bytes`, `cuda_ok`, `cuda_mem_cap_mb`, `dot_abs_err`, `clamp_max_err`, `raw_errors`.
2. `{wt_c}/CHANGELOG.md` & `{wt_c}/docs/ROADMAP.md` (`#89`):
   - Sync both concisely through Wave 10 (`cfb1d37`): `header_import.rs` `void*`/`const void*` (`libzstd` **19/66** incl. `ZSTD_compress`/`ZSTD_decompress`), C17 Copy-and-Patch RW→RX stencil baker (**6/6** thresholds on x86-64, zero RWX), zero-`unsafe` Rust `AoSoA8↔AoSoA16` live hot-swap migration & `EpochSwapController`, **`83/83` tests PASS**, zero warnings. Keep `docs/ROADMAP.md <= 120` lines.

Call `finish` when done."""

phase("2. Parallel Worktree Authoring (3 Isolated Authors)")
res_a, res_b, res_c = await parallel(
    [
        ("Author A: 10k AST + dual C++23/Rust proptest", AUTHOR_A_PROMPT),
        ("Author B: 200+ seeded bug audit", AUTHOR_B_PROMPT),
        ("Author C: GPU matrix check + Wave 10 docs", AUTHOR_C_PROMPT),
    ],
    lambda item: agent(item[1], schema=AUTHOR_SCHEMA, role=item[0], model="inherit"),
)
log("Author A:", json.dumps(res_a))
log("Author B:", json.dumps(res_b))
log("Author C:", json.dumps(res_c))

phase("3. Export Patches & Stateless Preflight")
p_a, len_a = export_patch(wt_a, "wave11_dual_proptest")
p_b, len_b = export_patch(wt_b, "wave11_seeded_bugs")
p_c, len_c = export_patch(wt_c, "wave11_gpu_and_docs")
log(f"Patches: dual_proptest={len_a}B, seeded_bugs={len_b}B, gpu_and_docs={len_c}B")

for label, ppath, wt in [
    ("wave11_dual_proptest", p_a, wt_a),
    ("wave11_seeded_bugs", p_b, wt_b),
    ("wave11_gpu_and_docs", p_c, wt_c),
]:
    pf = check_patch_file(ppath, wt, phase="phase_b", allow_contract_change=False)
    log(f"Preflight {label}: {json.dumps(pf)}")
    if not pf.get("ok", True):
        raise RuntimeError(f"Preflight failed for {label}: {pf}")

phase("4. Parallel Read-Only Post-Impl Diff Critics")
CRITIC_TMPL = """You are a **Post-Impl Diff Critic** auditing patch `{patch}` for Wave 11 (`{scope}`).
Read `{patch}` directly. DO NOT edit any files or run builds!
Check strictly for:
1. Honesty & soundness: all scripts use `shell=False`, never fake PASS counts, report missed bugs / errors verbatim; `gpu_matrix_check.py` strictly sets `AION_CUDA_TEST_MEM_CAP_MB=1536`; `dual_compiler_proptest.py` compiles C++23 with `-Werror` and Rust with `-D unsafe_code -D warnings`; zero symlinks/secrets.
2. Python syntax bugs, undefined names, or CLI flag mismatches.

Return JSON matching `CRITIC_SCHEMA`. Always call `finish`."""

c_a, c_b, c_c = await parallel(
    [
        ("Critic: wave11_dual_proptest", p_a, "tools/benchmarks/dual_compiler_proptest.py"),
        ("Critic: wave11_seeded_bugs", p_b, "tools/benchmarks/seeded_bug_audit.py"),
        ("Critic: wave11_gpu_and_docs", p_c, "gpu_matrix_check.py + CHANGELOG + ROADMAP"),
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
    ("dual_proptest", wt_a, br_a, c_a, "test(bench): Wave 11 10k AST & dual C++23/Rust equivalence audit (#86)", "merge(wave11): 10k AST & dual-compiler proptest"),
    ("seeded_bugs", wt_b, br_b, c_b, "test(bench): Wave 11 200+ seeded bug negative-gate audit (#87)", "merge(wave11): 200+ seeded bug audit"),
    ("gpu_and_docs", wt_c, br_c, c_c, "test(bench,docs): Wave 11 GPU matrix check (CUDA sm_120 + Slang) & docs sync (#88,#89)", "merge(wave11): GPU matrix check & Wave 10 docs sync"),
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

phase("6. Execute Wave 11 Exit-Gate Audits")
env = os.environ.copy()
env["CARGO_TARGET_DIR"] = str(BUILD_ROOT / "cargo")
env["AION_CUDA_TEST_MEM_CAP_MB"] = "1536"

cmds = []
if "dual_proptest" in merged:
    cmds.append(("dual_proptest", ["/opt/aion-venv/bin/python", "tools/benchmarks/dual_compiler_proptest.py"]))
if "seeded_bugs" in merged:
    cmds.append(("seeded_bugs", ["/opt/aion-venv/bin/python", "tools/benchmarks/seeded_bug_audit.py"]))
if "gpu_and_docs" in merged:
    cmds.append(("gpu_matrix", ["/opt/aion-venv/bin/python", "tools/benchmarks/gpu_matrix_check.py"]))

steps = []
all_ok = len(held_back) == 0
for sname, cmd in cmds:
    p = subprocess.run(cmd, cwd=str(REPO_ROOT), env=env, capture_output=True, text=True, shell=False)
    steps.append({"step": sname, "rc": p.returncode, "stdout": p.stdout[:4000], "stderr": p.stderr[-2000:]})
    log(f"[{sname}] rc={p.returncode}")
    if p.returncode != 0:
        all_ok = False

print(json.dumps({
    "ok": all_ok,
    "main_sha": main_sha,
    "merged": merged,
    "held_back": held_back,
    "critic_verdicts": {"dual_proptest": c_a["verdict"], "seeded_bugs": c_b["verdict"], "gpu_and_docs": c_c["verdict"]},
    "blocking": {"dual_proptest": c_a["blocking_findings"], "seeded_bugs": c_b["blocking_findings"], "gpu_and_docs": c_c["blocking_findings"]},
    "steps": steps,
}, indent=2))
