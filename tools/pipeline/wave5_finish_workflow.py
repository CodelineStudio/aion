#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Finish Wave 5 from the 3 already-completed worktrees:
preflight -> 3 parallel read-only Post-Impl Diff Critics -> commit & --no-ff merge -> wave build & smoke tests.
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

wt_a, br_a, p_a = WORKTREES_ROOT / "wave5_ir_verify", "feat/wave5_ir_verify", PATCH_DIR / "wave5_ir_verify.patch"
wt_b, br_b, p_b = WORKTREES_ROOT / "wave5_arena_ffi", "feat/wave5_arena_ffi", PATCH_DIR / "wave5_arena_ffi.patch"
wt_c, br_c, p_c = WORKTREES_ROOT / "wave5_mcp_docs", "feat/wave5_mcp_docs", PATCH_DIR / "wave5_mcp_docs.patch"

phase("1. Stateless Preflight (with C1t_cc .ain + JSON .aim support)")
for label, ppath, wt in [
    ("wave5_ir_verify", p_a, wt_a),
    ("wave5_arena_ffi", p_b, wt_b),
    ("wave5_mcp_docs", p_c, wt_c),
]:
    pf = check_patch_file(ppath, wt, phase="phase_b", allow_contract_change=False)
    log(f"Preflight {label}: {json.dumps(pf)}")
    if not pf.get("ok", True):
        raise RuntimeError(f"Preflight failed for {label}: {pf}")

phase("2. Parallel Read-Only Post-Impl Diff Critics")
CRITIC_TMPL = """You are a **Post-Impl Diff Critic** auditing patch `{patch}` for Wave 5 (`{scope}`).
Read `{patch}` directly. DO NOT edit any files or run builds!
Check strictly for:
1. API compatibility (`decode_b2_obj`, `MixManifest`, `load_mix_manifest`, `has_proved_static_slice_bounds`, `EpochArena`, `import_c_header`, `parse_clang_ast_json`).
2. Soundness & security: NO `unsafe` in Rust (`aion-ir`, `EpochArena`, `header_import`, `shadow_rustc`), safe path traversal + symlink rejection in `load_mix_manifest`, overflow-safe `EpochArena` alignment/size math, `u64::MAX` handling in `decode_b2_obj`, `docs/ROADMAP.md <= 300` lines, zero symlinks/secrets.
3. Likely Rust 2024 compile errors, missing imports, non-exhaustive matches, or broken Wave 1-4 tests.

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

phase("3. Commit & Sequential --no-ff Merge onto main")
def commit_wt(wt, msg):
    run_cmd(["git", "add", "-A"], cwd=wt)
    run_cmd(["git", "commit", "-m", msg], cwd=wt)
    return run_cmd(["git", "rev-parse", "HEAD"], cwd=wt).stdout.strip()

sha_a = commit_wt(wt_a, "feat(ir,verify): Wave 5 decode_b2_obj, .ain/.aim mix loader, struct/enum fuzz & bounds check")
sha_b = commit_wt(wt_b, "feat(runtime,codegen): Wave 5 :epoch-arena allocator & clang AST JSON header importer")
sha_c = commit_wt(wt_c, "feat(mcp,docs): Wave 5 decode-b2/build-mix/import-header CLI, mix_demo & synced roadmap")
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
    run_cmd(["git", "worktree", "remove", "--force", str(wt)], cwd=REPO_ROOT, check=False)

main_sha = run_cmd(["git", "rev-parse", "--short", "HEAD"], cwd=REPO_ROOT).stdout.strip()

phase("4. Single Coordinated Wave Build & Live Smoke Tests")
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
