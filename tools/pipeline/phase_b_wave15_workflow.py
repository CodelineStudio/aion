#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Macro-Phase B Wave 15 `run_workflow` — Vikunja Cards #107-#110:
  - Author A (`crates/aion-runtime/c/aion_rt_helpers.hpp` + `crates/aion-codegen-cpu/src/cpp.rs`):
      * #107: Inline `aion_rt::fast_copy_bytes` (fixed-size 16/8/4/2/1 `std::memcpy` for `n <= 64`,
        `std::memmove` for `n > 64`) + automatic `std::memset` when self-slice `offset == 1`!
  - Author B (`crates/aion-codegen-cpu/src/rust_emit.rs`):
      * #108: Mirror auto byte-copy loop lowering in safe zero-`unsafe` Rust 2024
        (`copy_from_slice` / `copy_within` / `fill` for `offset == 1` / overlap fallback).
  - Author C (`crates/aion-mcp/src/main.rs` + `CHANGELOG.md` + `docs/ROADMAP.md` + `docs/BENCHMARKS_V1_PREVIEW.md`):
      * #109: Wire `aion minimodel-compile <input.mlir> [--out=<model.vmfb>]` via `IREE 3.15.0`.
      * #110: Sync docs through Wave 14 (`060adb9` pure zero-SIMD scalar LZ4 automation win!).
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


phase("1. Setup Isolated Wave-15 Worktrees")
wt_a, br_a = create_worktree("wave15_inline_copy_opt")
wt_b, br_b = create_worktree("wave15_rust_auto_copy")
wt_c, br_c = create_worktree("wave15_minimodel_docs")
log(f"Created worktrees: {wt_a}, {wt_b}, {wt_c}")

AUTHOR_A_PROMPT = f"""You are **Author A (Wave 15 `#107`: Inline `aion_rt::fast_copy_bytes` + auto `std::memset(offset==1)` in `cpp.rs`)** working ONLY inside `{wt_a}`.

HARD RULES:
- Edit ONLY `{wt_a}/crates/aion-runtime/c/aion_rt_helpers.hpp` and `{wt_a}/crates/aion-codegen-cpu/src/cpp.rs`.
- FORBIDDEN: Do NOT run `cargo`, `rustc`, `clang++`, `esbmc`, `nvcc`, or `slangc` inside the worktree!
- Zero `unsafe` in Rust, zero pointer-comparison UB, zero warnings under strict `-std=c++23 -O3 -march=znver4 -Wall -Wextra -Werror`, zero symlinks/secrets.

SPECIFIC DELIVERABLES:
1. `{wt_a}/crates/aion-runtime/c/aion_rt_helpers.hpp`:
   - Add `inline void fast_copy_bytes(std::uint8_t* dst, const std::uint8_t* src, std::size_t n) noexcept` inside `namespace aion_rt` (verify `#include <cstring>` and `#include <cstdint>` are present!):
     * Fast check: `if (n == 0u) return;`
     * If `n > 64u`, call `std::memmove(dst, src, n); return;` (preserves 48+ GB/s throughput on large incompressible blocks!).
     * Overlap check using `std::uintptr_t` (NO cross-object pointer `<` UB!):
       ```cpp
       const std::uintptr_t da = reinterpret_cast<std::uintptr_t>(dst);
       const std::uintptr_t sa = reinterpret_cast<std::uintptr_t>(src);
       const std::uintptr_t dist = (da >= sa) ? (da - sa) : (sa - da);
       if (dist < n) {{
           std::memmove(dst, src, n);
           return;
       }}
       ```
     * Guaranteed non-overlapping && `1 <= n <= 64`:
       - `while (n >= 16u) {{ std::memcpy(dst, src, 16u); dst += 16u; src += 16u; n -= 16u; }}`
       - `if (n >= 8u) {{ std::memcpy(dst, src, 8u); dst += 8u; src += 8u; n -= 8u; }}`
       - `if (n >= 4u) {{ std::memcpy(dst, src, 4u); dst += 4u; src += 4u; n -= 4u; }}`
       - `if (n >= 2u) {{ std::memcpy(dst, src, 2u); dst += 2u; src += 2u; n -= 2u; }}`
       - `if (n == 1u) {{ *dst = *src; }}`
     * Note: even better, zero-branch head+tail? For `16 <= n <= 64` or `8 <= n < 16` or `4 <= n < 8`, head+tail overlapping-source `std::memcpy` (`buf1 = src[0..8]; buf2 = src[n-8..n]; write`) works cleanly because `dst` and `src` are disjoint! Pick whichever is cleanest and `-Werror` warning-free! (Head+tail on `8..16` and `4..7` is just 2 `movq`/`mov` instructions with ZERO branches!)
2. `{wt_a}/crates/aion-codegen-cpu/src/cpp.rs`:
   - Read `emit_byte_copy_loop` (around line 1842–1960) first!
   - Replace `std::memmove(dst.ptr + db, src.ptr + sb, n);` with `aion_rt::fast_copy_bytes(dst.ptr + db, src.ptr + sb, n);` (keeping the exact bounds checks and non-overlap guard intact!).
   - In the self-slice overlapping `else` branch (`db > sb && db - sb < n`), add:
     ```cpp
     if (({{db_v}} - {{sb_v}}) == 1u) {{
         std::memset({{dst_cpp}}.ptr + {{db_v}}, {{dst_cpp}}.ptr[{{sb_v}}], {{n_v}});
     }} else {{
         for (std::size_t __aion_cp_i_... = 0; ...) {{ ... }}
     }}
     ```
   - Ensure `#include <cstring>` is still emitted whenever `std::memset` / `fast_copy_bytes` is used (and verify `pure_alu_module_omits_helpers_header` stays untouched!).
   - Update `auto_vectorizes_scalar_byte_copy_and_rle_loops` test assertion from `std::memmove` to `aion_rt::fast_copy_bytes` and assert `std::memset` appears on self-slice copies!

Call `finish` when done."""

AUTHOR_B_PROMPT = f"""You are **Author B (Wave 15 `#108`: Auto byte-copy loop lowering in safe zero-`unsafe` Rust 2024 backend)** working ONLY inside `{wt_b}`.

HARD RULES:
- Edit ONLY `{wt_b}/crates/aion-codegen-cpu/src/rust_emit.rs`.
- FORBIDDEN: Do NOT run `cargo`, `rustc`, `clang++`, `esbmc`, `nvcc`, or `slangc` inside the worktree!
- Zero `unsafe`, zero warnings under `rustc --edition=2024 -O -D unsafe_code -D warnings`, zero symlinks/secrets.

SPECIFIC DELIVERABLES in `{wt_b}/crates/aion-codegen-cpu/src/rust_emit.rs`:
1. Read `match_byte_copy_loop` in `{wt_b}/crates/aion-codegen-cpu/src/cpp.rs` (read-only!) AND `Expr::ForRange` in `rust_emit.rs` so both backends enforce the **exact same soundness rules**:
   - Form 1 (`let tmp: u8 = src[idx]: u8; set dst[idx] = tmp;`) & Form 2 (`set dst[idx] = src[idx]: u8;`), plus up to 2 peeled immutable `alu::add` index `let`s where **EVERY** peeled `let` MUST be referenced by `src_idx_raw` or `dst_idx_raw` (never drop an unused trap!).
   - Strict `matches!(overflow.as_deref(), None | Some("trap"))` (NEVER match `overflow=wrap` or `overflow=sat`!).
   - `step` omitted or literal `1`; unsigned loop var; `u8` slices (`Slice<u8>`/`SliceMut<u8>`).
2. Emit clean, safe, zero-`unsafe` Rust 2024 bulk copy:
   - Compute `st`, `en`; guard `if st < en`; checked `usize` arithmetic for `n = en - st`, `sb = base_s + st`, `db = base_d + st` (using `.checked_add` / `.expect` matching `rust_emit.rs` conventions!).
   - Cross-slice (`src_name != dst_name`):
     `dst[db..db + n].copy_from_slice(&src[sb..sb + n]);`
     (Rust borrow checker loves this because `src` and `dst` are distinct slice params — wait: double-check overflow on `db + n` using `checked_add`!)
   - Self-slice (`src_name == dst_name`):
     ```rust
     if db <= sb || (db - sb) >= n {{
         dst.copy_within(sb..sb + n, db);
     }} else if (db - sb) == 1 {{
         let __aion_fill = dst[sb];
         dst[db..db + n].fill(__aion_fill);
     }} else {{
         for __aion_cp_i in 0..n {{
             dst[db + __aion_cp_i] = dst[sb + __aion_cp_i];
         }}
     }}
     ```
   - Make sure ALL temporaries use unique numeric suffixes (`__aion_cp_*_{{cid}}`) so nested loops never shadow!
3. Add unit test `rust_auto_vectorizes_scalar_byte_copy_and_rle_loops` in `rust_emit.rs` checking cross-slice `copy_from_slice`, self-slice `copy_within` + `fill`, and non-vectorization of `overflow=sat` / unused peeled `let`!

Call `finish` when done."""

AUTHOR_C_PROMPT = f"""You are **Author C (Wave 15 `#109` + `#110`: `aion minimodel-compile` CLI via `IREE 3.15.0` & Wave 14 docs sync)** working ONLY inside `{wt_c}`.

HARD RULES:
- Edit ONLY:
  * `{wt_c}/crates/aion-mcp/src/main.rs`
  * `{wt_c}/CHANGELOG.md`
  * `{wt_c}/docs/ROADMAP.md`
  * `{wt_c}/docs/BENCHMARKS_V1_PREVIEW.md`
- FORBIDDEN: Do NOT run `cargo`, `rustc`, `clang++`, `esbmc`, `nvcc`, or `slangc` inside the worktree!
- Zero `unsafe`, zero warnings, zero hardcoded tokens/secrets. Keep `docs/ROADMAP.md <= 120` lines and `docs/BENCHMARKS_V1_PREVIEW.md <= 180` lines!

SPECIFIC DELIVERABLES:
1. `{wt_c}/crates/aion-mcp/src/main.rs` (`#109`):
   - Add `minimodel-compile <input.mlir> [--out=<model.vmfb>] [--backend=llvm-cpu]`:
     * Rejects non-existent input file cleanly.
     * Defaults `--out` to `/opt/aion-build/minimodels/<stem>.vmfb` (creating parent dirs).
     * Invokes `/opt/aion-venv/bin/python` with a clean `-c` snippet calling `iree.compiler.tools.compile_file(in_path, output_file=out_path, target_backends=[backend])` (**strictly `Command::new(...)` list args, zero shell!** Passing paths via argv `sys.argv[1..]` so paths with quotes/spaces never inject!).
     * Reads the output `.vmfb`, computes `blake3::hash(&bytes).to_hex()`, measures `compile_ms`, and prints JSON receipt:
       `{{"ok":true,"input":"...","vmfb_path":"...","vmfb_bytes":N,"blake3":"...","compile_ms":...,"target_backend":"llvm-cpu"}}`.
     * Check `aion-mcp/Cargo.toml` first to confirm `blake3` is already a dependency (if not, check `aion_ir` or add zero-new-dep helper — do NOT edit `Cargo.toml`!).
   - Update `print_usage()` to list `minimodel-compile`.
   - Add unit test verifying `parse_minimodel_compile_args` handles defaults, `--out=`, `--backend=`, and rejects missing file arg!
2. `{wt_c}/CHANGELOG.md`, `{wt_c}/docs/ROADMAP.md`, `{wt_c}/docs/BENCHMARKS_V1_PREVIEW.md` (`#110`):
   - Concisely record Wave 14 (`060adb9`): pure zero-SIMD `examples/lz4_scalar_clean.aion` beating hand-written SIMD on all 4 realistic 64 KiB payloads (`repetitive_log` **`4,927.6 MB/s`**, `json_text` **`2,709.5 MB/s`**, `mixed_telemetry` **`3,021.0 MB/s`**, `incompressible` **`48,217.1 MB/s`** = **`79.1%`** of `liblz4`!), `aion run --trace`, `aion upgrade`, `--effect` + `aion_cpp_io.hpp`, **`99/99` tests PASS**, zero warnings.

Read those 4 files (and `crates/aion-mcp/Cargo.toml`) first. Call `finish` when done."""

phase("2. Parallel Worktree Authoring (3 Isolated Authors)")
res_a, res_b, res_c = await parallel(
    [
        ("Author A: inline fast_copy_bytes + memset", AUTHOR_A_PROMPT),
        ("Author B: rust_emit auto copy_from_slice", AUTHOR_B_PROMPT),
        ("Author C: minimodel-compile + Wave 14 docs", AUTHOR_C_PROMPT),
    ],
    lambda item: agent(item[1], schema=AUTHOR_SCHEMA, role=item[0], model="inherit"),
)
log("Author A:", json.dumps(res_a))
log("Author B:", json.dumps(res_b))
log("Author C:", json.dumps(res_c))

phase("3. Export Patches & Stateless Preflight")
p_a, len_a = export_patch(wt_a, "wave15_inline_copy_opt")
p_b, len_b = export_patch(wt_b, "wave15_rust_auto_copy")
p_c, len_c = export_patch(wt_c, "wave15_minimodel_docs")
log(f"Patches: inline_copy={len_a}B, rust_copy={len_b}B, minimodel_docs={len_c}B")

for label, ppath, wt in [
    ("wave15_inline_copy_opt", p_a, wt_a),
    ("wave15_rust_auto_copy", p_b, wt_b),
    ("wave15_minimodel_docs", p_c, wt_c),
]:
    pf = check_patch_file(ppath, wt, phase="phase_b", allow_contract_change=False)
    log(f"Preflight {label}: {json.dumps(pf)}")
    if not pf.get("ok", True):
        raise RuntimeError(f"Preflight failed for {label}: {pf}")

phase("4. Parallel Read-Only Post-Impl Diff Critics")
CRITIC_TMPL = """You are a **Post-Impl Diff Critic** auditing patch `{patch}` for Wave 15 (`{scope}`).
Read `{patch}` directly. DO NOT edit any files or run builds!
Check strictly for:
1. Soundness & safety:
   - `fast_copy_bytes` uses `std::uintptr_t` overlap check (zero cross-object pointer `<` UB!) and only runs non-overlapping `memcpy` when `dist >= n && n <= 64`, falling back to `std::memmove` otherwise; `std::memset` only triggers when `db > sb && db - sb == 1`.
   - `rust_emit.rs` auto copy-loop rejects `overflow=wrap`, `overflow=sat`, and unused peeled `idx_lets`, uses zero `unsafe`, and guards self-slice overlap safely (`db <= sb || db - sb >= n`).
   - `minimodel-compile` passes paths via `sys.argv` (zero injection, zero shell!).
   - Zero symlinks/secrets.
2. Likely C++23 `-Werror` or Rust 2024 compile errors / test mismatches.

Return JSON matching `CRITIC_SCHEMA`. Always call `finish`."""

c_a, c_b, c_c = await parallel(
    [
        ("Critic: wave15_inline_copy_opt", p_a, "aion_rt_helpers.hpp + cpp.rs"),
        ("Critic: wave15_rust_auto_copy", p_b, "crates/aion-codegen-cpu/src/rust_emit.rs"),
        ("Critic: wave15_minimodel_docs", p_c, "main.rs minimodel-compile + docs"),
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
    ("inline_copy_opt", wt_a, br_a, c_a, "perf(codegen,runtime): Wave 15 inline fast_copy_bytes & auto memset(offset==1) (#107)", "merge(wave15): inline fast_copy_bytes & memset"),
    ("rust_auto_copy", wt_b, br_b, c_b, "perf(codegen): Wave 15 auto copy_from_slice/copy_within in rust_emit.rs (#108)", "merge(wave15): rust_emit auto copy-loop"),
    ("minimodel_docs", wt_c, br_c, c_c, "feat(mcp,docs): Wave 15 aion minimodel-compile via IREE 3.15.0 & Wave 14 docs (#109,#110)", "merge(wave15): minimodel-compile CLI & Wave 14 docs"),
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

phase("6. Coordinated Wave Build & Live Automation Benchmarks")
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
if "inline_copy_opt" in merged:
    cmds.append(("lz4_scalar_auto_corpus", ["/opt/aion-venv/bin/python", "tools/benchmarks/lz4_corpus_bench.py", "--example", "examples/lz4_scalar_clean.aion"]))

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
    "critic_verdicts": {"inline_copy_opt": c_a["verdict"], "rust_auto_copy": c_b["verdict"], "minimodel_docs": c_c["verdict"]},
    "blocking": {"inline_copy_opt": c_a["blocking_findings"], "rust_auto_copy": c_b["blocking_findings"], "minimodel_docs": c_c["blocking_findings"]},
    "steps": steps,
}, indent=2))
