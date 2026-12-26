#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Macro-Phase B Wave 19 `run_workflow` — Vikunja Cards #127-#129:
  - Author A (`crates/aion-codegen-cpu/src/cpp.rs`):
      * #127: Auto associative integer reduction loop lowering (`sum[wrap]`, `xor`, `and`, `or`,
        `min`/`max`) in `cpp.rs` with single dominating null+bounds check & `#pragma clang loop vectorize(enable)`.
  - Author B (`crates/aion-codegen-cpu/src/rust_emit.rs`):
      * #128: Safe zero-`unsafe` Rust elementwise `f32` & integer (`u8`/`u32`/`i32`) loop
        slice-hoisting (`&a[st..en]` / `&mut dst[st..en]`) for LLVM auto-vectorization parity!
  - Author C (`crates/aion-mcp/src/main.rs` + docs):
      * #129: Add `--route` to `aion run` & sync `CHANGELOG.md`, `ROADMAP.md`, `BENCHMARKS_V1_PREVIEW.md` through Wave 18 (`6fd7f8c`).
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


phase("1. Setup Isolated Wave-19 Worktrees")
wt_a, br_a = create_worktree("wave19_auto_int_reduce")
wt_b, br_b = create_worktree("wave19_rust_elem_hoist")
wt_c, br_c = create_worktree("wave19_run_route_docs")
log(f"Created worktrees: {wt_a}, {wt_b}, {wt_c}")

AUTHOR_A_PROMPT = f"""You are **Author A (Wave 19 `#127`: Auto associative integer reduction loop lowering in `cpp.rs`)** working ONLY inside `{wt_a}`.

HARD RULES:
- Edit ONLY `{wt_a}/crates/aion-codegen-cpu/src/cpp.rs`.
- FORBIDDEN: Do NOT run `cargo`, `rustc`, `clang++`, `esbmc`, `nvcc`, or `slangc` inside the worktree!
- Zero `unsafe`, zero warnings under strict `-std=c++23 -O3 -march=znver4 -Wall -Wextra -Werror`, zero symlinks/secrets.

SPECIFIC DELIVERABLES in `{wt_a}/crates/aion-codegen-cpu/src/cpp.rs`:
1. Read `emit_for_range_stmt` and `match_elementwise_int_loop` first!
2. Implement `match_int_reduction_loop` + `emit_int_reduction_loop` for pure-scalar unsigned-counter `ForRange` loops (omitted/literal-1 step) matching:
   - Single statement `set acc = alu::<op><T>(acc, src[var]:T)[...];` (or commuted `alu::<op><T>(src[var]:T, acc)`!), where:
     * `T` is `u8 | u32 | i32 | u64`.
     * `src` is `Slice<T>` or `SliceMut<T>`, indexed literally by `Expr::Ref(var)`.
     * `acc` is a mutable scalar variable of type `T` (`!= var`, `!= src`).
     * `<op>` is one of the strictly associative & commutative integer ops:
       - `add` **strictly** with `overflow.as_deref() == Some("wrap")` (accumulate in unsigned `U` to guarantee zero signed overflow UB, then `static_cast<T>` back into `acc`!)
       - `xor | and | or` (`overflow: None`)
       - `min_u | max_u` (`T` unsigned, `overflow: None`)
       - `min_s | max_s` (`T` signed `i32`, `overflow: None`)
   - Note: reject `overflow=trap`, `overflow=sat`, `sub`, `div`, `rem`, shifted indices!
   - Emit unique `__aion_red_*_{{cid}}` temporaries, `if (st < en)` guard, single dominating null + length bounds check (`src.ptr == nullptr || en_sz > src.len -> __builtin_trap()`), local register accumulator `acc_loc = acc` (or unsigned mirror for wrapping `add`), `#if defined(__clang__)\n#pragma clang loop vectorize(enable)\n#endif`, direct `src.ptr[i]`, write back `acc = static_cast<T>(acc_loc);`!
   - Also check `std::min` / `std::max` header `<algorithm>` is included when `min_*`/`max_*` is used (or emit ternary `(x < y ? x : y)` — zero extra header needed and always warning-free!).
3. Add unit test `auto_vectorizes_int_reduction_loop` verifying `u32` wrapping sum, `i32` wrapping sum (unsigned accumulator cast!), `u32` xor fold, `u32` `max_u` fold, and rejection of `overflow=trap` / `overflow=sat` / `sub`!

Call `finish` when done."""

AUTHOR_B_PROMPT = f"""You are **Author B (Wave 19 `#128`: Safe zero-`unsafe` Rust elementwise loop slice-hoisting in `rust_emit.rs`)** working ONLY inside `{wt_b}`.

HARD RULES:
- Edit ONLY `{wt_b}/crates/aion-codegen-cpu/src/rust_emit.rs`.
- FORBIDDEN: Do NOT run `cargo`, `rustc`, `clang++`, `esbmc`, `nvcc`, or `slangc` inside the worktree!
- Zero `unsafe`, zero warnings under `rustc --edition=2024 -O -D unsafe_code -D warnings`, zero symlinks/secrets.

SPECIFIC DELIVERABLES in `{wt_b}/crates/aion-codegen-cpu/src/rust_emit.rs`:
1. Read `emit_for_range_stmt` / `emit_byte_copy_loop` in `rust_emit.rs` (just updated in Wave 15!) first!
2. Match pure elementwise `set dst[var] = <rhs>;` loops (unsigned loop var, omitted/literal-1 step) where:
   - `dst` is `SliceMut<T>` with `T` in `f32 | u8 | u32 | i32`.
   - `<rhs>` is pure side-effect-free: matching literal, immutable non-`dst`/non-`var` scalar ref, `IndexGet` on `Slice<T>`/`SliceMut<T>` literally indexed by `Expr::Ref(var)`, and safe elementwise `ScalarAlu` ops:
     * for `f32`: `add | sub | mul | div | min | max | fma | abs | sqrt | neg` (`overflow: None`)
     * for `u8|u32|i32`: `add|sub|mul` (`overflow=wrap` -> `.wrapping_add/sub/mul`!), `and|or|xor` (`overflow: None`), `shl|shr_u` (`overflow: None`, constant shift `< bit_width(T)` -> `.wrapping_shl/shr`).
3. **Careful with Rust borrow checker for in-place `dst[var]` reads vs distinct input slices!**
   - Distinct input slices (`src_k != dst`): hoist `let __aion_ew_s{{k}}_{{cid}} = &src_k[st..en];` (one single bounds check per slice!).
   - Wait — if `src_k` is an immutable/mutable slice param, taking `&src_k[st..en]` while taking `&mut dst[st..en]` is **100% borrow-checker clean** when `src_k != dst`!
   - When an input slice **IS** `dst` (in-place `set dst[i] = ... dst[i] ...;`!), simply bind `let __aion_ew_dst_{{cid}} = &mut dst[st..en];` and read `__aion_ew_dst_{{cid}}[i]` directly inside the loop (zero overlapping `&` and `&mut` borrows!).
   - Emit `for __aion_ew_i_{{cid}} in 0..__aion_ew_n_{{cid}}` (using exact length `__aion_ew_n = en - st`, single hoisted subslice check per slice, **zero `unsafe`**!).
   - Double-check duplicate distinct input slice refs don't bind the same name twice (deduplicate by slice var name!).
   - Use `let __aion_ew_cur = __aion_ew_dst[i];` before writing if `dst` is also read in `<rhs>` (avoiding any simultaneous borrow issue when assigning `__aion_ew_dst[i] = ...`).
4. Add unit test `rust_hoists_elementwise_f32_and_int_loops` verifying hoisted `&x[st..en]` / `&mut out[st..en]`, in-place `dst[i]` read+write without dual-borrow conflict, `u32` wrapping ops, zero `unsafe`, and non-hoisting of `overflow=trap` / shifted index `x[i + 1]`!

Call `finish` when done."""

AUTHOR_C_PROMPT = f"""You are **Author C (Wave 19 `#129`: Add `--route` to `aion run` & sync docs through Wave 18)** working ONLY inside `{wt_c}`.

HARD RULES:
- Edit ONLY:
  * `{wt_c}/crates/aion-mcp/src/main.rs`
  * `{wt_c}/CHANGELOG.md`
  * `{wt_c}/docs/ROADMAP.md`
  * `{wt_c}/docs/BENCHMARKS_V1_PREVIEW.md`
- FORBIDDEN: Do NOT run `cargo`, `rustc`, `clang++`, `esbmc`, `nvcc`, or `slangc` inside the worktree!
- Zero `unsafe`, zero warnings. Keep `docs/ROADMAP.md <= 120` lines and `docs/BENCHMARKS_V1_PREVIEW.md <= 180` lines!

SPECIFIC DELIVERABLES:
1. `{wt_c}/crates/aion-mcp/src/main.rs`:
   - Add optional `--route` flag to `aion run <file.aion> [--trace] [--route] [--march=<cpu>]`:
     * When `--route` is set, call `aion_codegen_accel::route_module(&nodes, 1_048_576, aion_codegen_accel::Residency::Host, false)` and print compact JSON `{{ "route": [...] }}` to stderr right before running (keeping stdout clean!).
   - Update `print_usage()` + existing `parse_run_args` unit test to cover `--route`.
2. `{wt_c}/CHANGELOG.md`, `{wt_c}/docs/ROADMAP.md`, `{wt_c}/docs/BENCHMARKS_V1_PREVIEW.md`:
   - Sync concisely through Wave 18 (`6fd7f8c`): **`125.2 GB/s` (`bit_exact=true`)** auto elementwise `u32` SIMD, zero-`unsafe` triple-buffered `ring_dma.rs`, `aion_route_module` MCP tool (**9** tools), post-auto-opt regression gates (**`10,000/10,000` + `7,680/7,680`**, **`223/223` JSON `≤ 248 B`**), **`117 / 117` tests PASS**, zero warnings.

Read `parse_run_args` / `run` handling in `crates/aion-mcp/src/main.rs`, `CHANGELOG.md`, `docs/ROADMAP.md`, and `docs/BENCHMARKS_V1_PREVIEW.md` first! Call `finish` when done."""

phase("2. Parallel Worktree Authoring (3 Isolated Authors)")
res_a, res_b, res_c = await parallel(
    [
        ("Author A: auto int reduction SIMD", AUTHOR_A_PROMPT),
        ("Author B: rust_emit elementwise hoist", AUTHOR_B_PROMPT),
        ("Author C: aion run --route + Wave 18 docs", AUTHOR_C_PROMPT),
    ],
    lambda item: agent(item[1], schema=AUTHOR_SCHEMA, role=item[0], model="inherit"),
)
log("Author A:", json.dumps(res_a))
log("Author B:", json.dumps(res_b))
log("Author C:", json.dumps(res_c))

phase("3. Export Patches & Stateless Preflight")
p_a, len_a = export_patch(wt_a, "wave19_auto_int_reduce")
p_b, len_b = export_patch(wt_b, "wave19_rust_elem_hoist")
p_c, len_c = export_patch(wt_c, "wave19_run_route_docs")
log(f"Patches: int_reduce={len_a}B, rust_hoist={len_b}B, run_route_docs={len_c}B")

for label, ppath, wt in [
    ("wave19_auto_int_reduce", p_a, wt_a),
    ("wave19_rust_elem_hoist", p_b, wt_b),
    ("wave19_run_route_docs", p_c, wt_c),
]:
    pf = check_patch_file(ppath, wt, phase="phase_b", allow_contract_change=False)
    log(f"Preflight {label}: {json.dumps(pf)}")
    if not pf.get("ok", True):
        raise RuntimeError(f"Preflight failed for {label}: {pf}")

phase("4. Parallel Read-Only Post-Impl Diff Critics")
CRITIC_TMPL = """You are a **Post-Impl Diff Critic** auditing patch `{patch}` for Wave 19 (`{scope}`).
Read `{patch}` directly. DO NOT edit any files or run builds!
Check strictly for:
1. Soundness & safety:
   - In `cpp.rs`, `match_int_reduction_loop` strictly allows `add` with `overflow=wrap` (accumulated in unsigned `U` for zero signed overflow UB!), `xor|and|or`, `min_u|max_u` (unsigned), `min_s|max_s` (signed), rejects `trap`/`sat`/`sub`/`div`/`rem`, and emits dominating null+bounds check before `.ptr[i]`.
   - In `rust_emit.rs`, elementwise hoisting is zero-`unsafe`, handles in-place `dst[i]` without conflicting `&`/`&mut` borrows, rejects `overflow=trap`/`sat` and shifted indices.
   - `aion run --route` keeps stdout clean (prints JSON to stderr).
   - Zero symlinks/secrets.
2. Likely Rust 2024 / C++23 `-Werror` bugs or borrow-checker errors.

Return JSON matching `CRITIC_SCHEMA`. Always call `finish`."""

c_a, c_b, c_c = await parallel(
    [
        ("Critic: wave19_auto_int_reduce", p_a, "cpp.rs auto int reduction SIMD"),
        ("Critic: wave19_rust_elem_hoist", p_b, "rust_emit.rs elementwise hoist"),
        ("Critic: wave19_run_route_docs", p_c, "main.rs --route + docs"),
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
    ("auto_int_reduce", wt_a, br_a, c_a, "perf(codegen): Wave 19 auto associative integer reduction SIMD in cpp.rs (#127)", "merge(wave19): auto int reduction SIMD"),
    ("rust_elem_hoist", wt_b, br_b, c_b, "perf(codegen): Wave 19 safe Rust elementwise slice-hoisting (#128)", "merge(wave19): Rust elementwise slice-hoisting"),
    ("run_route_docs", wt_c, br_c, c_c, "feat(mcp,docs): Wave 19 add --route to aion run & Wave 18 docs (#129)", "merge(wave19): aion run --route & Wave 18 docs"),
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

phase("6. Coordinated Wave Build & Live Checks")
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
if "run_route_docs" in merged:
    cmds.append(("aion_run_trace_route", [aion_bin, "run", "examples/hello_world.aion", "--trace", "--route"]))

steps = []
all_ok = len(held_back) == 0
for sname, cmd in cmds:
    p = subprocess.run(cmd, cwd=str(REPO_ROOT), env=env, capture_output=True, text=True, shell=False)
    steps.append({"step": sname, "rc": p.returncode, "stdout": p.stdout[:3000], "stderr": p.stderr[-2500:]})
    log(f"[{sname}] rc={p.returncode}")
    if p.returncode != 0:
        all_ok = False

print(json.dumps({
    "ok": all_ok,
    "main_sha": main_sha,
    "merged": merged,
    "held_back": held_back,
    "critic_verdicts": {"auto_int_reduce": c_a["verdict"], "rust_elem_hoist": c_b["verdict"], "run_route_docs": c_c["verdict"]},
    "blocking": {"auto_int_reduce": c_a["blocking_findings"], "rust_elem_hoist": c_b["blocking_findings"], "run_route_docs": c_c["blocking_findings"]},
    "steps": steps,
}, indent=2))
