#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Macro-Phase B Wave 14 `run_workflow` — Vikunja Cards #101-#105:
  Strategic Pivot: Compiler Automation + Inherited C/C++ Stdlib/IO + End-to-End CLI Wiring!
  - Author A (`crates/aion-codegen-cpu/src/cpp.rs` + `crates/aion-verify/src/bounds.rs`):
      * #102: Automatic scalar byte-copy loop -> bulk `std::memmove` / guarded non-overlap lowering
        in `cpp.rs` (ZERO hand-written SIMD needed in `.aion`!).
      * #103: Propagate dominating `if (len > (cap - op)) { return ...; }` guards in `bounds.rs`.
  - Author B (`crates/aion-codegen-cpu/src/header_import.rs` + `crates/aion-runtime/c/aion_cpp_io.hpp` + `crates/aion-mcp/src/main.rs`):
      * #101: Wire `aion upgrade` (`aion_ir::upgrade`) and `aion run [--trace]` (linking
        `aion_hwloc_probe`, `aion_stencil_baker`, `aion_flight_recorder`, `aion_ffi_guard`, `aion_epoch_arena`).
      * #104: Add `--effect=<cap>` to `aion import-header` & reusable `aion_cpp_io.hpp` C/C++ IO bridge.
  - Author C (`examples/lz4_scalar_clean.aion`):
      * #105: Pure ZERO-SIMD scalar LZ4 block decoder proving compiler auto-vectorization!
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


phase("1. Setup Isolated Wave-14 Worktrees")
wt_a, br_a = create_worktree("wave14_auto_opt")
wt_b, br_b = create_worktree("wave14_cli_runtime_io")
wt_c, br_c = create_worktree("wave14_auto_lz4_proof")
log(f"Created worktrees: {wt_a}, {wt_b}, {wt_c}")

AUTHOR_A_PROMPT = f"""You are **Author A (Wave 14 `#102` + `#103`: Automatic Compiler Copy-Loop Vectorizer + Guarded Loop Bounds Proof)** working ONLY inside `{wt_a}`.

HARD RULES:
- Edit ONLY `{wt_a}/crates/aion-codegen-cpu/src/cpp.rs` and `{wt_a}/crates/aion-verify/src/bounds.rs` (plus unit tests inside those two files).
- FORBIDDEN: Do NOT run `cargo`, `rustc`, `clang++`, `esbmc`, `nvcc`, or `slangc` inside the worktree!
- Zero `unsafe` in Rust, zero warnings, zero symlinks/secrets.

SPECIFIC DELIVERABLES:
1. `{wt_a}/crates/aion-codegen-cpu/src/cpp.rs` (`#102` — Automatic scalar byte-copy loop -> bulk `std::memmove`):
   - Read lines 1405–1470 (`Expr::ForRange` emission) and `emit_cpp23_with_options` header include logic first!
   - Write a clean, conservative matcher `match_byte_copy_loop(var, start, end, step, body, env)` that matches BOTH canonical pure-scalar forms:
     * Form 1: `let tmp: u8 = src[src_idx]: u8; set dst[dst_idx] = tmp;` (where `src_idx` is `var`, OR `alu::add(base_s, var)` / `alu::add(var, base_s)` with `var` not referenced inside `base_s`, and `dst_idx` is `var`, OR `alu::add(base_d, var)` / `alu::add(var, base_d)` with `var` not referenced inside `base_d`).
     * Form 2: `set dst[dst_idx] = src[src_idx]: u8;` (direct form).
     * Requires: `step` is literal `1` (or `None`), `src` has type `Slice<u8>` or `SliceMut<u8>`, `dst` has type `SliceMut<u8>`, and `src_base`/`dst_base` are pure side-effect-free `Var`/`IntLit` expressions (NOT mutating `src`/`dst`/`var`!).
   - **CRITICAL SOUNDNESS FOR `std::memmove` vs OVERLAPPING FORWARD RLE (`LZ4`!):**
     * Compute `const std::size_t __aion_cp_s = static_cast<std::size_t>(<start>); const std::size_t __aion_cp_e = static_cast<std::size_t>(<end>);` (using unique counter/depth suffix so nested loops never shadow!).
     * Guard `if (__aion_cp_s < __aion_cp_e)` — note `0`-iteration loops are exact no-ops!
     * Compute `__aion_cp_n = __aion_cp_e - __aion_cp_s`, `__aion_cp_sb = static_cast<std::size_t>(<src_base>) + __aion_cp_s`, `__aion_cp_db = static_cast<std::size_t>(<dst_base>) + __aion_cp_s` (using checked subtraction/overflow trap when adding `base + start`!).
     * Perform exact single-entry bounds check (matching `AionSliceU8`/`AionSliceMutU8` `.ptr`/`.len` fields):
       `if (src.ptr == nullptr || dst.ptr == nullptr || __aion_cp_sb > src.len || __aion_cp_n > src.len - __aion_cp_sb || __aion_cp_db > dst.len || __aion_cp_n > dst.len - __aion_cp_db) {{ __builtin_trap(); }}`
     * **When `src_name != dst_name`:** check runtime non-overlap OR `std::memmove(dst.ptr + __aion_cp_db, src.ptr + __aion_cp_sb, __aion_cp_n);` (actually, **even safer if two slices alias via C++ caller**: `std::memmove` handles arbitrary overlap for non-RLE, and for `src_name == dst_name` (self-copy RLE like LZ4 matches!), emit:
       ```cpp
       if (__aion_cp_db <= __aion_cp_sb || (__aion_cp_db - __aion_cp_sb) >= __aion_cp_n) {{
           std::memmove(dst.ptr + __aion_cp_db, src.ptr + __aion_cp_sb, __aion_cp_n);
       }} else {{
           for (std::size_t __aion_cp_i = 0; __aion_cp_i < __aion_cp_n; ++__aion_cp_i) {{
               dst.ptr[__aion_cp_db + __aion_cp_i] = src.ptr[__aion_cp_sb + __aion_cp_i];
           }}
       }}
       ```
       Wait: check overflow on `base + start`! Guard `if (__aion_cp_base_s > src.len - __aion_cp_s)` (or compute in `std::size_t` after checking `__aion_cp_s <= src.len` and `__aion_cp_base_s <= src.len - __aion_cp_s`) so even hostile huge `u64` inputs trap cleanly with ZERO UB under `UBSan`!
     * **Check `#include <cstring>`:** verify `emit_cpp23_with_options` includes `<cstring>` whenever a module emits `std::memmove` (or already includes it when `aion_rt_helpers.hpp` is included — check `pure_alu_module_omits_helpers_header` stays untouched!).
     * **Check `-Wparentheses-equality` & `-Wall -Wextra -Werror`:** zero unused vars, zero signed/unsigned compare warnings!
   - Add unit test `auto_vectorizes_scalar_byte_copy_and_rle_loops` verifying BOTH cross-slice copy (`src` -> `dst`) AND self-slice copy (`dst` -> `dst`) emit `std::memmove` automatically from pure scalar AION (zero `simd::vload`!) and handle overlap safely!
2. `{wt_a}/crates/aion-verify/src/bounds.rs` (`#103`):
   - Inspect `bounds.rs` to see how early-return `if (cond) {{ return ...; }}` guards are propagated!
   - Ensure dominating early-return guards of the shape `if (alu::gt_u(len, alu::sub(cap, op))) {{ return ...; }}` (plus `cap <= slice.len`!) propagate `op + len <= cap <= slice.len` into the fallthrough environment so pure scalar `for i in 0..len {{ dst[op+i] = src[ip+i]; }}` loops are proved bounds-safe without redundant per-byte checks!
   - Keep `bounds.rs` strictly conservative (never falsely prove an unsafe access!). Add a unit test verifying BOTH a valid guarded copy loop (`true`) and an unguarded/off-by-1 copy loop (`false`)!

Call `finish` when done."""

AUTHOR_B_PROMPT = f"""You are **Author B (Wave 14 `#101` + `#104`: Wire `aion upgrade`, `aion run [--trace]`, `--effect=<cap>` on `import-header`, & `aion_cpp_io.hpp`)** working ONLY inside `{wt_b}`.

HARD RULES:
- Edit/create ONLY:
  * `{wt_b}/crates/aion-codegen-cpu/src/header_import.rs`
  * `{wt_b}/crates/aion-codegen-cpu/src/lib.rs` (only if re-exporting `import_c_header_with_effects`)
  * `{wt_b}/crates/aion-runtime/c/aion_cpp_io.hpp` (new)
  * `{wt_b}/crates/aion-mcp/src/main.rs`
- FORBIDDEN: Do NOT run `cargo`, `rustc`, `clang++`, `esbmc`, `nvcc`, or `slangc` inside the worktree!
- Every new file starts with `// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception`.
- Zero `unsafe` in Rust, zero warnings, zero RWX literals, zero symlinks/secrets.

SPECIFIC DELIVERABLES:
1. `{wt_b}/crates/aion-codegen-cpu/src/header_import.rs` (+ `lib.rs` re-export if needed, `#104`):
   - Add `pub fn import_c_header_with_effects(header_path: &Path, lib_id: &str, semver: &str, effects: &[String]) -> Result<Vec<TopNode>, AionDiagnostic>` (and validate non-empty allowed effects; empty slice defaults to `["ffi.external"]`).
   - Keep existing `import_c_header(header_path, lib_id, semver)` calling `import_c_header_with_effects(..., &[])` for 100% compatibility!
   - Add unit test checking custom `["io.fs"]` effect propagates cleanly onto emitted `ExternCppNode`s!
2. `{wt_b}/crates/aion-runtime/c/aion_cpp_io.hpp` (`#104`):
   - Clean C++23 header (`#pragma once`, `std::filesystem`, `<fstream>`, `<vector>`, `<string>`) providing tiny reusable OS IO helpers for AION programs inheriting C++ stdlib/IO:
     * `aion_io::file_exists(const char* path) -> bool`
     * `aion_io::file_size(const char* path) -> std::int64_t` (`-1` on error, no exceptions thrown!)
     * `aion_io::read_file_bytes(const char* path, std::vector<std::uint8_t>& out) -> bool`
     * `aion_io::write_file_bytes(const char* path, const std::uint8_t* data, std::size_t len) -> bool`
   - Zero exceptions leaked (`std::error_code`), strict `-std=c++23 -Wall -Wextra -Werror` clean!
3. `{wt_b}/crates/aion-mcp/src/main.rs` (`#101` + `#104`):
   - Wire **`--effect=<cap>`** (repeatable!) into `parse_import_header_args` and `import-header` subcommand!
   - Add **`aion upgrade <file.aion> --to-epoch=<N> [--receipt]`**:
     * Calls `aion_ir::upgrade::auto_upgrade_module(&nodes, target_epoch)`.
     * Prints upgraded `format_aion_module(&upgraded)` (or JSON `{{ "receipts": [...], "module": ... }}` when `--receipt` is passed!).
   - Add **`aion run <file.aion> [--trace] [--march=<m>]`**:
     * Emits C++23 via `aion_codegen_cpu::emit_cpp23_with_options`, generates a tiny runtime bootstrap `main` in `/opt/aion-build/run/` that:
       1. Calls `aion_probe_hwloc_topology(&topo)` (`crates/aion-runtime/c/aion_hwloc_probe.c`),
       2. Bakes a calibrated threshold stencil via `aion_stencil_bake_ge_threshold(&st, 4096)` (`aion_stencil_baker.c`, strict RW→RX, zero RWX!), executes `aion_stencil_exec`, frees it,
       3. Initializes an `AionFlightRing` (`aion_flight_recorder.c`, 64 atomic slots, zero heap!), records entry/exit around `aion_fn_demo__hello_world()` (or the module's zero-arg `main`/first zero-arg `fn` returning `i32`/`u32`/`Unit`),
       4. Initializes/resets a 64B-aligned `AionEpochArena` (`aion_epoch_arena.c`),
       5. When `--trace` is passed, prints a concise JSON runtime trace (`hwloc_cores`, `hwloc_l3_domains`, `stencil_jit`, `flight_records`, `arena_used`, `exit_code`) to stderr (keeping stdout clean for program output!).
     * Compiles with `clang++ -std=c++23 -O2 -Wall -Wextra -Werror -I crates/aion-runtime/c` + C17 runtime objects (`aion_hwloc_probe.c`, `aion_stencil_baker.c`, `aion_flight_recorder.c`, `aion_epoch_arena.c`, `aion_ffi_guard.c`, `aion_std_io.c` — compile `.c` files with `clang -std=c17 -O2 -Wall -Wextra -Werror` and link them cleanly with `-ldl`!), executes it, and returns its exit code!
   - Update `print_usage()` to list `run` and `upgrade` and `--effect=<cap>`.
   - Note: read `crates/aion-runtime/c/aion_std_io.h`, `aion_hwloc_probe.h`, `aion_stencil_baker.h`, `aion_flight_recorder.h`, `aion_epoch_arena.h`, and `aion_ffi_guard.h` first so every single struct/function signature matches 100%!

Call `finish` when done."""

AUTHOR_C_PROMPT = f"""You are **Author C (Wave 14 `#105`: Pure ZERO-SIMD scalar `examples/lz4_scalar_clean.aion`)** working ONLY inside `{wt_c}`.

HARD RULES:
- Create ONLY `{wt_c}/examples/lz4_scalar_clean.aion`.
- FORBIDDEN: Do NOT run `cargo`, `rustc`, `clang++`, `esbmc`, `nvcc`, or `slangc` inside the worktree!
- Zero tabs, zero CRLF, single trailing LF. Canonical `C1t_cc` attribute order (`@epoch`, `@intent`, `@provenance`, `@effects`, `@fp`).
- **CRITICAL:** **ZERO `simd::` calls, ZERO `Vec<` types!** Write clean, pure, readable scalar `for` loops!

SPECIFIC DELIVERABLES in `{wt_c}/examples/lz4_scalar_clean.aion`:
- Read `{wt_c}/examples/lz4_decode.aion` first to preserve exact LZ4 block semantics (including `src_len == 0` returning `i32(-1)`, all bounds/overflow checks, `lz4.decompress_block` function signature!).
- Replace the hand-written 16B/8B/4B SIMD literal copy and match copy blocks with **just two crisp 4-line scalar loops**:
  1. Literal copy:
     ```aion
     for lk:u32 in u32(0)..lit_len{{
       let lit_src_idx:u32=alu::add<u32>(ip,lk)[overflow=trap];
       let lit_dst_idx:u32=alu::add<u32>(op,lk)[overflow=trap];
       let lit_b:u8=src[lit_src_idx]:u8;
       set dst[lit_dst_idx]=lit_b;
     }}
     ```
  2. Match copy:
     ```aion
     let match_pos:u32=alu::sub<u32>(op,offset)[overflow=trap];
     for mk:u32 in u32(0)..match_len{{
       let match_src_idx:u32=alu::add<u32>(match_pos,mk)[overflow=trap];
       let match_dst_idx:u32=alu::add<u32>(op,mk)[overflow=trap];
       let match_b:u8=dst[match_src_idx]:u8;
       set dst[match_dst_idx]=match_b;
     }}
     ```
- Confirm balanced braces/parens, zero shadowed variables, zero `simd::` / `Vec<` anywhere in the file!

Call `finish` when done."""

phase("2. Parallel Worktree Authoring (3 Isolated Authors)")
res_a, res_b, res_c = await parallel(
    [
        ("Author A: auto copy-loop vectorizer + bounds", AUTHOR_A_PROMPT),
        ("Author B: aion run, upgrade, --effect, cpp_io", AUTHOR_B_PROMPT),
        ("Author C: pure scalar lz4_scalar_clean.aion", AUTHOR_C_PROMPT),
    ],
    lambda item: agent(item[1], schema=AUTHOR_SCHEMA, role=item[0], model="inherit"),
)
log("Author A:", json.dumps(res_a))
log("Author B:", json.dumps(res_b))
log("Author C:", json.dumps(res_c))

phase("3. Export Patches & Stateless Preflight")
p_a, len_a = export_patch(wt_a, "wave14_auto_opt")
p_b, len_b = export_patch(wt_b, "wave14_cli_runtime_io")
p_c, len_c = export_patch(wt_c, "wave14_auto_lz4_proof")
log(f"Patches: auto_opt={len_a}B, cli_runtime_io={len_b}B, auto_lz4_proof={len_c}B")

for label, ppath, wt in [
    ("wave14_auto_opt", p_a, wt_a),
    ("wave14_cli_runtime_io", p_b, wt_b),
    ("wave14_auto_lz4_proof", p_c, wt_c),
]:
    pf = check_patch_file(ppath, wt, phase="phase_b", allow_contract_change=False)
    log(f"Preflight {label}: {json.dumps(pf)}")
    if not pf.get("ok", True):
        raise RuntimeError(f"Preflight failed for {label}: {pf}")

phase("4. Parallel Read-Only Post-Impl Diff Critics")
CRITIC_TMPL = """You are a **Post-Impl Diff Critic** auditing patch `{patch}` for Wave 14 (`{scope}`).
Read `{patch}` directly. DO NOT edit any files or run builds!
Check strictly for:
1. Soundness & safety:
   - In `cpp.rs`, the auto byte-copy loop lowering checks exact bounds BEFORE `std::memmove`, avoids overflow on `base + start`, and **MUST** guard self-copy (`src == dst`) with `dst_base <= src_base || (dst_base - src_base) >= len` so overlapping RLE loops (like LZ4!) NEVER corrupt output!
   - In `bounds.rs`, guard propagation stays strictly sound (never elides checks on unguarded/off-by-1 accesses!).
   - In `main.rs`, `aion run` uses `shell=False`, zero RWX, proper cleanup of stencil/arena, and matches exact C runtime header signatures!
   - In `lz4_scalar_clean.aion`, zero `simd::` / zero `Vec<` and exact `src_len==0` -> `-1` parity!
2. Likely Rust 2024 / C17 / C++23 `-Werror` bugs or test mismatches.

Return JSON matching `CRITIC_SCHEMA`. Always call `finish`."""

c_a, c_b, c_c = await parallel(
    [
        ("Critic: wave14_auto_opt", p_a, "cpp.rs auto copy-loop + bounds.rs"),
        ("Critic: wave14_cli_runtime_io", p_b, "header_import + aion_cpp_io + main.rs"),
        ("Critic: wave14_auto_lz4_proof", p_c, "examples/lz4_scalar_clean.aion"),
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
    ("auto_opt", wt_a, br_a, c_a, "perf(codegen,verify): Wave 14 auto byte-copy std::memmove lowering & guarded loop bounds (#102,#103)", "merge(wave14): auto copy-loop vectorizer & loop bounds proof"),
    ("cli_runtime_io", wt_b, br_b, c_b, "feat(mcp,runtime,codegen): Wave 14 wire aion run/upgrade, --effect & aion_cpp_io.hpp (#101,#104)", "merge(wave14): aion run/upgrade CLI & C++ IO bridge"),
    ("auto_lz4_proof", wt_c, br_c, c_c, "test(examples): Wave 14 pure zero-SIMD scalar lz4_scalar_clean.aion (#105)", "merge(wave14): pure scalar lz4_scalar_clean.aion"),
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

phase("6. Coordinated Wave Build & Live Automation Proofs")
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
if "cli_runtime_io" in merged:
    cmds.append(("aion_run_trace", [aion_bin, "run", "examples/hello_world.aion", "--trace"]))
    cmds.append(("aion_upgrade_e2", [aion_bin, "upgrade", "examples/hello_world.aion", "--to-epoch=2", "--receipt"]))
if "auto_opt" in merged and "auto_lz4_proof" in merged:
    cmds.append(("lz4_scalar_auto_corpus", ["/opt/aion-venv/bin/python", "tools/benchmarks/lz4_corpus_bench.py", "--example", "examples/lz4_scalar_clean.aion"]))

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
    "critic_verdicts": {"auto_opt": c_a["verdict"], "cli_runtime_io": c_b["verdict"], "auto_lz4_proof": c_c["verdict"]},
    "blocking": {"auto_opt": c_a["blocking_findings"], "cli_runtime_io": c_b["blocking_findings"], "auto_lz4_proof": c_c["blocking_findings"]},
    "steps": steps,
}, indent=2))
