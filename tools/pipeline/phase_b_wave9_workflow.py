#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Macro-Phase B Wave 9 `run_workflow` — Vikunja Cards #76-#79:
  - Author A (`crates/aion-runtime/c/aion_rt_helpers.hpp` + `examples/lz4_decode.aion`):
      * #76: `std::memcpy` specialization for `vload`/`vstore` (all overloads, incl. `u8`),
        fix `lz4_decode.aion` `src_len==0` returning `-1` (matching `liblz4`),
        and add 8-byte `simd::vload<u8,8>` / `simd::vstore<u8,8>` fast path for 8..15B copies
        (plus 4-byte `simd::vload<u8,4>` / `simd::vstore<u8,4>` if legal in `aion-ir` — verify first!).
  - Author B (`tools/benchmarks/silicon_matrix_check.py`):
      * #77: Pass `-ffp-contract=off` to BOTH host `clang++` and ARM64 `aarch64-linux-gnu-g++`
        for 0-ULP `@fp(strict)` parity across ISAs, and extract the real `lz4.decompress_block`
        assembly body (no 1-line tail-call stub) for `llvm-mca -mcpu=znver4`.
  - Author C (`tools/benchmarks/zstd_import_check.py` + `tools/benchmarks/iree_minimodel_check.py`):
      * #78: Live `aion import-header /usr/include/zstd.h --lib=zstd --semver=^1.5.5`
        verification + `libzstd.so.1.5.5` round-trip check.
      * #79: End-to-end `iree.compiler` + `iree.runtime` mini-model compile & execute smoke test.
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


phase("1. Setup Isolated Wave-9 Worktrees")
wt_a, br_a = create_worktree("wave9_lz4_v2")
wt_b, br_b = create_worktree("wave9_fp_matrix")
wt_c, br_c = create_worktree("wave9_zstd_iree")
log(f"Created worktrees: {wt_a}, {wt_b}, {wt_c}")

AUTHOR_A_PROMPT = f"""You are **Author A (Wave 9 `#76`: `std::memcpy` in `vload`/`vstore`, LZ4 `src_len==0` parity & 8B/4B fast copy)** working ONLY inside `{wt_a}`.

HARD RULES:
- Edit ONLY `{wt_a}/crates/aion-runtime/c/aion_rt_helpers.hpp` and `{wt_a}/examples/lz4_decode.aion`.
- FORBIDDEN: Do NOT run `cargo`, `rustc`, `clang++`, `esbmc`, `nvcc`, or `slangc` inside the worktree!
- Zero tabs, zero CRLF, single trailing LF on `.aion`. Must compile cleanly under strict `-std=c++23 -O3 -march=znver4 -Wall -Wextra -Werror` AND `rustc --edition=2024 -O -D unsafe_code -D warnings`!

SPECIFIC DELIVERABLES:
1. `{wt_a}/crates/aion-runtime/c/aion_rt_helpers.hpp`:
   - Inspect lines 505–675 (`vload` and `vstore` overloads) and verify `#include <cstring>` is included.
   - For ALL 5 `vload` overloads (`AionSlice<T>`, `AionSliceMut<T>`, `std::array<T,N>`, `AionSliceU8`, `AionSliceMutU8`) and ALL 3 `vstore` overloads (`AionSliceMut<T>`, `std::array<T,N>`, `AionSliceMutU8`), replace the scalar byte-by-byte fallback loop with:
     `if constexpr (std::is_trivially_copyable_v<T>) {{ std::memcpy(out.v, base.ptr + idx, L * sizeof(T)); }}` (or `base.data() + idx` for `std::array`, and `std::memcpy(base.ptr + idx, val.v, L * sizeof(T));` in `vstore`), keeping the `else` scalar loop for non-trivial types and keeping the existing AVX-512 `float, 16` path intact!
   - **Check `L * sizeof(T)` overflow:** `L` is `std::size_t` compile-time constant and `sizeof(T)` is tiny; bounds check `idx > base.len || L > base.len - idx` runs right before it when `CheckBounds` is true!
2. `{wt_a}/examples/lz4_decode.aion`:
   - Fix `src_len == 0` parity: return `i32(-1)` instead of `i32(0)` when `src_len == 0` (matching `liblz4.so.1.9.4` `LZ4_decompress_safe`!).
   - Inspect `{wt_a}/crates/aion-ir/src/parser.rs` (read-only!) to verify which `Vec<u8, L>` lane counts are valid (e.g., `4`, `8`, `16`!).
   - In literal copy: after the 16-byte SIMD loop (`lit_chunks`), if remaining `lit_rem >= 8` (when `L=8` is valid!), copy one 8-byte chunk via `simd::vload<u8,8>`/`simd::vstore<u8,8>` (and if `rem >= 4` and `L=4` is valid, copy one 4-byte chunk!), then copy the remaining `0..3` (or `0..7`) bytes scalar! That eliminates byte-by-byte loops on real-world JSON/log/telemetry literals!
   - In match copy:
     * When `offset >= 16`: keep the 16-byte SIMD loop, then add the exact same 8-byte (and optional 4-byte, **strictly guarded** by `offset >= 8` / `offset >= 4`!) tail fast path before the final scalar byte tail!
     * `else if offset >= 8` (if `L=8` valid): run an 8-byte `simd::vload<u8,8>`/`simd::vstore<u8,8>` loop + scalar tail!
     * `else`: exact byte-by-byte overlapping RLE copy!
   - Double-check NO shadowed variable names, canonical `C1t_cc` formatting (match `aion fmt` attribute order: `@epoch`, `@intent`, `@provenance`, `@effects`, `@fp`), zero tabs/CRLF!

Read `{wt_a}/crates/aion-runtime/c/aion_rt_helpers.hpp`, `{wt_a}/examples/lz4_decode.aion`, and check valid `Vec` lane counts in `{wt_a}/crates/aion-ir/` first. Call `finish` when done."""

AUTHOR_B_PROMPT = f"""You are **Author B (Wave 9 `#77`: Lock `@fp(strict)` ARM64/x86-64 parity via `-ffp-contract=off` & fix `llvm-mca` LZ4 body extraction)** working ONLY inside `{wt_b}`.

HARD RULES:
- Edit ONLY `{wt_b}/tools/benchmarks/silicon_matrix_check.py`.
- FORBIDDEN: Do NOT run `cargo`, `rustc`, `clang++`, `esbmc`, `nvcc`, or `slangc` inside the worktree! (You may run `python3 -m py_compile` only.)
- Zero symlinks, zero secrets.

SPECIFIC DELIVERABLES in `{wt_b}/tools/benchmarks/silicon_matrix_check.py`:
1. Pass `"-ffp-contract=off"` to BOTH `host_cmd` (`clang++`) and `arm_cmd` (`aarch64-linux-gnu-g++`) in `run_arm64_qemu_part(...)` so `@fp(strict)` prohibits fused multiply-add contraction differences between GCC ARM64 (`-O2` defaults to `-ffp-contract=fast`) and host Clang x86-64! Keep `f32_ulp_diff` strict and report `ffp_contract: "off"` in output JSON.
2. Fix `llvm-mca` LZ4 extraction so `mca_lz4_decompress_block` is NOT a 1-line tail-call stub (`jmp aion_fn_lz4__decompress_block`):
   - Inspect how `mca_lz4_decompress_block` and `aion_fn_lz4__decompress_block` are compiled in `run_llvm_mca_part(...)`.
   - Extract the actual `aion_fn_lz4__decompress_block` symbol (compiling the emitted LZ4 `.cpp` directly with `-S -O3 -march=znver4 -masm=intel -fno-exceptions` and making the wrapper non-inlined OR giving `aion_fn_lz4__decompress_block` a thin `extern "C"` wrapper marked `__attribute__((flatten))` or simply compiling an exported copy that isn't marked `inline` / directly extracting the non-empty symbol matching `lz4__decompress_block`!). Verify that `asm_lines > 5` is asserted cleanly (or flagged as error if a 1-line `jmp` stub is extracted!).

Read `{wt_b}/tools/benchmarks/silicon_matrix_check.py` first before editing. Call `finish` when done."""

AUTHOR_C_PROMPT = f"""You are **Author C (Wave 9 `#78` + `#79`: `libzstd 1.5.5` interop check & live `iree.compiler` + `iree.runtime` mini-model smoke test)** working ONLY inside `{wt_c}`.

HARD RULES:
- Create ONLY:
  * `{wt_c}/tools/benchmarks/zstd_import_check.py`
  * `{wt_c}/tools/benchmarks/iree_minimodel_check.py`
- FORBIDDEN: Do NOT run `cargo`, `rustc`, `clang++`, `esbmc`, `nvcc`, or `slangc` inside the worktree! (You may check Python syntax with `python3 -m py_compile` and inspect `iree.compiler` / `iree.runtime` Python signatures via `python3 -c`!)
- Zero symlinks, zero secrets, always use `shell=False` list-form `subprocess.run`.

SPECIFIC DELIVERABLES:
1. `{wt_c}/tools/benchmarks/zstd_import_check.py` (`#78`):
   - Runs `aion import-header /usr/include/zstd.h --lib=zstd --semver=^1.5.5` (locating `aion` binary via `--aion-bin` defaulting to `/opt/aion-build/cargo/debug/aion`).
   - Checks return code, reports imported `ExternCppNode` count, skipped count, sample imported function names (`ZSTD_versionNumber`, `ZSTD_compress`, `ZSTD_decompress`, `ZSTD_compressBound`, `ZSTD_isError`), and verifies the emitted `.aion` file passes `aion fmt` cleanly (if parseable — report honestly!).
   - Also compiles & runs a tiny temporary C17 test linking `-lzstd` to verify live `libzstd.so.1.5.5` `ZSTD_compress` / `ZSTD_decompress` bit-exact round-trip on a 4096-byte structured payload and checks `ZSTD_versionNumber() == 10505` (or reports actual version!).
   - Prints clean JSON summary.
2. `{wt_c}/tools/benchmarks/iree_minimodel_check.py` (`#79`):
   - Inspect installed `/opt/aion-venv/bin/python` `iree.compiler` and `iree.runtime` APIs FIRST (`python3 -c "import iree.compiler.tools, iree.runtime; print(dir(...))"`).
   - Compiles a tiny valid MLIR `func.func` (e.g., `y = 2.0 * x + 1.0` elementwise or `tensor<4xf32>` linear kernel using `arith.mulf`/`arith.addf` or `linalg.generic` — prefer pure `arith`/`func` MLIR so it compiles super fast with zero external deps!) via `iree.compiler.tools.compile_str(..., target_backends=["llvm-cpu"])` to a VMFB binary (measure `compile_ms` and `vmfb_bytes`).
   - Loads and executes the VMFB using `iree.runtime` (`Config("local-task")` or `load_vm_flatbuffer` — check actual API!) on a `numpy` (or `float32` buffer) input, verifies **100% exact numeric output** (`max_abs_err == 0.0`!), measures `exec_median_us`, and prints clean JSON summary!
   - Keep `iree_minimodel_check.py` strictly self-contained and clean.

Call `finish` when done."""

phase("2. Parallel Worktree Authoring (3 Isolated Authors)")
res_a, res_b, res_c = await parallel(
    [
        ("Author A: vload memcpy + LZ4 v2 fast path", AUTHOR_A_PROMPT),
        ("Author B: fp-contract=off + llvm-mca LZ4 body", AUTHOR_B_PROMPT),
        ("Author C: zstd import + IREE mini-model smoke", AUTHOR_C_PROMPT),
    ],
    lambda item: agent(item[1], schema=AUTHOR_SCHEMA, role=item[0], model="inherit"),
)
log("Author A:", json.dumps(res_a))
log("Author B:", json.dumps(res_b))
log("Author C:", json.dumps(res_c))

phase("3. Export Patches & Stateless Preflight")
p_a, len_a = export_patch(wt_a, "wave9_lz4_v2")
p_b, len_b = export_patch(wt_b, "wave9_fp_matrix")
p_c, len_c = export_patch(wt_c, "wave9_zstd_iree")
log(f"Patches: lz4_v2={len_a}B, fp_matrix={len_b}B, zstd_iree={len_c}B")

for label, ppath, wt in [
    ("wave9_lz4_v2", p_a, wt_a),
    ("wave9_fp_matrix", p_b, wt_b),
    ("wave9_zstd_iree", p_c, wt_c),
]:
    pf = check_patch_file(ppath, wt, phase="phase_b", allow_contract_change=False)
    log(f"Preflight {label}: {json.dumps(pf)}")
    if not pf.get("ok", True):
        raise RuntimeError(f"Preflight failed for {label}: {pf}")

phase("4. Parallel Read-Only Post-Impl Diff Critics")
CRITIC_TMPL = """You are a **Post-Impl Diff Critic** auditing patch `{patch}` for Wave 9 (`{scope}`).
Read `{patch}` directly. DO NOT edit any files or run builds!
Check strictly for:
1. Soundness & safety: `std::memcpy` in `vload`/`vstore` happens strictly AFTER bounds checks (`CheckBounds`) and guards `std::is_trivially_copyable_v<T>`; LZ4 `vload<u8,8>`/`vload<u8,4>` match copies are strictly guarded by `offset >= 8` / `offset >= 4` and remaining-length checks (zero overlap corruption, zero OOB!); `src_len == 0` returns `-1`; `-ffp-contract=off` applied to BOTH host and ARM64 compilers; Python scripts use `shell=False` and check errors honestly.
2. Likely C++23 `-Werror`, Rust `unsafe_code`, AION `C1t_cc` syntax, or Python bugs.

Return JSON matching `CRITIC_SCHEMA`. Always call `finish`."""

c_a, c_b, c_c = await parallel(
    [
        ("Critic: wave9_lz4_v2", p_a, "aion_rt_helpers.hpp + lz4_decode.aion"),
        ("Critic: wave9_fp_matrix", p_b, "tools/benchmarks/silicon_matrix_check.py"),
        ("Critic: wave9_zstd_iree", p_c, "tools/benchmarks/zstd_import_check.py + iree_minimodel_check.py"),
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
    ("lz4_v2", wt_a, br_a, c_a, "perf(runtime,examples): Wave 9 memcpy vload/vstore & LZ4 src_len==0 + 8B/4B fast path (#76)", "merge(wave9): memcpy vload/vstore & LZ4 v2 fast path"),
    ("fp_matrix", wt_b, br_b, c_b, "fix(bench): Wave 9 -ffp-contract=off cross-ISA parity & real llvm-mca LZ4 body (#77)", "merge(wave9): -ffp-contract=off parity & llvm-mca LZ4 body"),
    ("zstd_iree", wt_c, br_c, c_c, "feat(bench): Wave 9 libzstd 1.5.5 import check & IREE mini-model smoke test (#78,#79)", "merge(wave9): libzstd import & IREE mini-model smoke test"),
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

cmds = [
    ("cargo_test", ["cargo", "test", "--workspace"]),
]
if "lz4_v2" in merged:
    cmds.append(("lz4_corpus", ["/opt/aion-venv/bin/python", "tools/benchmarks/lz4_corpus_bench.py"]))
if "fp_matrix" in merged:
    cmds.append(("silicon_matrix", ["/opt/aion-venv/bin/python", "tools/benchmarks/silicon_matrix_check.py"]))
if "zstd_iree" in merged:
    cmds.append(("zstd_import", ["/opt/aion-venv/bin/python", "tools/benchmarks/zstd_import_check.py"]))
    cmds.append(("iree_minimodel", ["/opt/aion-venv/bin/python", "tools/benchmarks/iree_minimodel_check.py"]))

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
    "critic_verdicts": {"lz4_v2": c_a["verdict"], "fp_matrix": c_b["verdict"], "zstd_iree": c_c["verdict"]},
    "blocking": {"lz4_v2": c_a["blocking_findings"], "fp_matrix": c_b["blocking_findings"], "zstd_iree": c_c["blocking_findings"]},
    "steps": steps,
}, indent=2))
