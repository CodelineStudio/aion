#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Macro-Phase B Wave 16 `run_workflow` — Vikunja Cards #112-#115:
  - Author A (`crates/aion-codegen-cpu/src/cpp.rs`):
      * #112: Automatic `@fp(reassociative)` + `Tier1SmtProved` scalar `f32` dot-product loop
        -> 16-lane SIMD `aion_rt::vload` + `aion_rt::vfma` + `aion_rt::vreduce_add` + scalar tail!
        (Preserves exact scalar IEEE-754 order under `@fp(strict)` and Tier-2!)
  - Author B (`examples/file_checksum_app/` + `tools/benchmarks/file_checksum_app_check.py`):
      * #113: Real multi-file `.aim` + `.ain` AION app combining pure AION CRC32C nodes with
        inherited C++23 `aion_cpp_io.hpp` (`@effects(ffi.external,io.fs)`), verified live vs Python!
  - Author C (`tools/benchmarks/llguidance_bpe_bench.py`, `CHANGELOG.md`, `docs/ROADMAP.md`, `docs/BENCHMARKS_V1_PREVIEW.md`):
      * #114: Live `aion mcp` JSON-RPC 2.0 round-trip + `llguidance 1.11.0` realistic multi-char
        JSON/B2-obj subword tokenizer (explicitly labeled synthetic subword vocab!).
      * #115: Sync docs through Wave 15 (`3f4b6bb`).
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


phase("1. Setup Isolated Wave-16 Worktrees")
wt_a, br_a = create_worktree("wave16_auto_fp_simd")
wt_b, br_b = create_worktree("wave16_multifile_app")
wt_c, br_c = create_worktree("wave16_mcp_llg_docs")
log(f"Created worktrees: {wt_a}, {wt_b}, {wt_c}")

AUTHOR_A_PROMPT = f"""You are **Author A (Wave 16 `#112`: Automatic Tier-1 `@fp(reassociative)` `f32` dot-product SIMD lowering in `cpp.rs`)** working ONLY inside `{wt_a}`.

HARD RULES:
- Edit ONLY `{wt_a}/crates/aion-codegen-cpu/src/cpp.rs`.
- FORBIDDEN: Do NOT run `cargo`, `rustc`, `clang++`, `esbmc`, `nvcc`, or `slangc` inside the worktree!
- Zero `unsafe`, zero warnings, zero symlinks/secrets.

SPECIFIC DELIVERABLES in `{wt_a}/crates/aion-codegen-cpu/src/cpp.rs`:
1. Read `CppCtx`, `emit_fn`, `Expr::ForRange` (where `match_byte_copy_loop` is called), and `aion_rt::{{vsplat, vload, vfma, vreduce_add}}` signatures in `crates/aion-runtime/c/aion_rt_helpers.hpp` (read-only!) first!
2. Track `current_fn_fp: &'a str` on `CppCtx` (set in `emit_fn`, restored cleanly via save/restore around `emit_fn` — or pass `fn_fp: &str`).
3. **Strict soundness gate:** Trigger automatic 16-lane `f32` dot-product lowering **ONLY** when:
   - `tier == CodegenTier::Tier1SmtProved && fn_fp == "reassociative"`!
   - NEVER reassociate under `@fp(strict)` OR `Tier2FuzzSanitized`!
4. Match canonical pure-scalar `f32` dot-product `ForRange` loops:
   - `step` omitted or literal `1`; unsigned integer loop var (`u32`/`u64`/`usize`).
   - Body is `set acc = alu::fadd<f32>(acc, alu::fmul<f32>(a[var]:f32, b[var]:f32));` (also tolerate `alu::fadd(alu::fmul(...), acc)` and `alu::fma(a[var], b[var], acc)` and optional single immutable `let p:f32 = alu::fmul<f32>(a[var]:f32, b[var]:f32);` — **check** `acc` is `f32`, `a`/`b` are `Slice<f32>` or `SliceMut<f32>`, `a != b` or same slice both work!).
   - Also check `acc` is NOT modified or read anywhere else inside the loop body, and the `IndexGet` indices are literally `Expr::Ref(var)`.
5. Emit clean, bounds-checked, warning-free 16-lane SIMD C++23 (`aion_rt::vsplat<float, 16>(0.0f)`, `aion_rt::vload<true, 16>`, `aion_rt::vfma`, `aion_rt::vreduce_add`, plus exact scalar tail!):
   - Guard `if (st < en)`:
     * Single entry bounds check: `if (a.ptr == nullptr || b.ptr == nullptr || static_cast<std::size_t>(en) > a.len || static_cast<std::size_t>(en) > b.len) {{ __builtin_trap(); }}`
     * Note: once that check runs, `i + 16 <= en <= a.len` is mathematically guaranteed inside the vector loop, so use `aion_rt::vload<false, 16>(a, i)` (zero redundant traps in the hot loop — **only** after the explicit dominating check!).
     * Vector loop: `std::size_t i = st; for (; en - i >= 16u; i += 16u) {{ vacc = aion_rt::vfma(aion_rt::vload<false, 16>(a, i), aion_rt::vload<false, 16>(b, i), vacc); }}`
     * Reduce & add to `acc`: `acc = acc + aion_rt::vreduce_add(vacc);`
     * Scalar tail: `for (; i < en; ++i) {{ acc = acc + a.ptr[i] * b.ptr[i]; }}`
   - Ensure `ctx.needs_helpers = true` and unique `__aion_dot_*_{{cid}}` temporaries so nested loops never shadow!
6. Add unit test `auto_vectorizes_tier1_reassociative_f32_dot_product` verifying:
   - Tier-1 `@fp(reassociative)` emits `aion_rt::vfma` + `aion_rt::vreduce_add` + `aion_rt::vload<false, 16>` automatically from pure scalar AION (zero manual `simd::`!).
   - Tier-1 `@fp(strict)` keeps exact scalar loop (NO `vreduce_add`!).
   - Tier-2 `@fp(reassociative)` keeps exact scalar loop (NO `vreduce_add`!).

Call `finish` when done."""

AUTHOR_B_PROMPT = f"""You are **Author B (Wave 16 `#113`: Real multi-file AION app using inherited C++ IO — `examples/file_checksum_app/`)** working ONLY inside `{wt_b}`.

HARD RULES:
- Create ONLY:
  * `{wt_b}/examples/file_checksum_app/app.aim`
  * `{wt_b}/examples/file_checksum_app/crc32c_byte.ain`
  * `{wt_b}/examples/file_checksum_app/crc32c.ain`
  * `{wt_b}/tools/benchmarks/file_checksum_app_check.py`
- FORBIDDEN: Do NOT run `cargo`, `rustc`, `clang++`, `esbmc`, `nvcc`, or `slangc` inside the worktree! (You may check Python syntax with `python3 -m py_compile` only!)
- Zero tabs, zero CRLF, single trailing LF on `.ain` files! Always use `shell=False` in Python.

SPECIFIC DELIVERABLES:
1. Read `{wt_b}/examples/mix_demo/codec.aim`, `crc32c_byte.ain`, and `crc32c.ain` first to reuse exact canonical multi-file `.aim`/`.ain` conventions!
2. `{wt_b}/examples/file_checksum_app/`:
   - Reuse the proven pure AION CRC32C Castagnoli logic (`crc32c_byte.ain` + `crc32c.ain` — zero hand-written SIMD!) plus `app.aim` listing both nodes.
   - Verify all node IDs are unique, `@effects(pure)`, canonical `C1t_cc` format.
3. `{wt_b}/tools/benchmarks/file_checksum_app_check.py`:
   - Compiles the multi-file mix via `aion build-mix examples/file_checksum_app/app.aim --lib --out-dir=/tmp/aion_fcs_cap` (proving multi-file `.aim` -> `.so` build via `mold`!).
   - Compiles a tiny C++23 host shim linking `crates/aion-runtime/c/aion_cpp_io.hpp` (using `aion_io::read_file_bytes`, inherited C++23 `std::filesystem` IO — zero reinvented AION stdlib!) and calling the compiled `aion_fn_codec__crc32c` from the generated capsule/emitted C++23 (check `build-mix --lib` output JSON structure to see exact `.so` path and exported symbol — inspect `build_mix_lib` in `crates/aion-mcp/src/main.rs` read-only first!).
   - Computes Castagnoli CRC32C on `/workspace/aion/docs/ROADMAP.md` (a real repo file!) AND on `"123456789"` (asserting exact RFC 3720 **`0xe3069283`**!), cross-checking against an independent Python reference CRC32C implementation (`bit_exact: true`)!
   - Prints clean JSON summary (`overall_ok`, `file_bytes`, `aion_crc32c`, `py_crc32c`, `rfc3720_ok`, `mix_lib_ms`, `so_bytes`).

Call `finish` when done."""

AUTHOR_C_PROMPT = f"""You are **Author C (Wave 16 `#114` + `#115`: Live `aion mcp` JSON-RPC + multi-char subword `llguidance` bench & Wave 15 docs sync)** working ONLY inside `{wt_c}`.

HARD RULES:
- Create/edit ONLY:
  * `{wt_c}/tools/benchmarks/llguidance_bpe_bench.py` (new)
  * `{wt_c}/CHANGELOG.md`
  * `{wt_c}/docs/ROADMAP.md`
  * `{wt_c}/docs/BENCHMARKS_V1_PREVIEW.md`
- FORBIDDEN: Do NOT run `cargo`, `rustc`, `clang++`, `esbmc`, `nvcc`, or `slangc` inside the worktree! (You may run `python3 -m py_compile` and inspect `llguidance` Python API!)
- Zero symlinks, zero secrets. Keep `docs/ROADMAP.md <= 120` lines and `docs/BENCHMARKS_V1_PREVIEW.md <= 180` lines!

SPECIFIC DELIVERABLES:
1. `{wt_c}/tools/benchmarks/llguidance_bpe_bench.py` (`#114`):
   - **Part 1 (live `aion mcp` JSON-RPC 2.0 stdio round-trip):**
     * Spawn `aion mcp` via `subprocess.Popen` (`shell=False`), send newline-delimited JSON-RPC 2.0 requests:
       1. `initialize`
       2. `tools/list` (record tool count & names)
       3. `tools/call` `aion_query_idioms` (`query: "lz4"`)
       4. `tools/call` `aion_validate_b2` on a real `B2-obj` node from `examples/hello_world.aion`
       5. `tools/call` `aion_decode_b2` on that same node
     * Measure per-call round-trip latency in ms and verify exact success on all 5 calls! Cleanly close stdin and reap child process.
   - **Part 2 (multi-character JSON/AST subword `llguidance 1.11.0` benchmark):**
     * Explicitly label tokenizer `"synthetic-json-subword"` (NEVER claim it is `cl100k_base` / `o200k_base`!).
     * Build a realistic multi-char token table merging common JSON/B2-obj chunks (`"{{\""`, `"\":\"`, `"\",\"`, `"\":["`, `"]}}"`, `"Fn"`, `"alu"`, `"add"`, `"u32"`, `"i32"`, `"pure"`, `"strict"`, etc.) on top of all 256 raw byte tokens + EOS (so every UTF-8 byte sequence tokenizes cleanly with fewer tokens than byte-level!).
     * Step `LLMatcher` using `aion schema --llg` (`coerce_one_of=False`), measuring `token_count`, `byte_level_token_count`, `subword_compression_ratio`, `mask_mean_us`, `mask_p99_us`, `llg_accepted`, `decode_b2_ok`!
   - Print clean JSON summary with `overall_ok`.
2. `{wt_c}/CHANGELOG.md`, `{wt_c}/docs/ROADMAP.md`, `{wt_c}/docs/BENCHMARKS_V1_PREVIEW.md` (`#115`):
   - Sync concisely through Wave 15 (`3f4b6bb`): Rust `copy_from_slice`/`copy_within`/`.fill()` auto-lowering, `aion minimodel-compile` (`IREE 3.15.0`, `402.5 ms` → `9,037 B` VMFB + `blake3`), honest `fast_copy_bytes` revert to `std::memmove` + `std::memset(offset==1)` (`4,876.9`/`2,544.3`/`2,993.8`/`48,789.9 MB/s` = `83.2%` of `liblz4`!), **`101 / 101` tests PASS**, zero warnings.

Read `tools/benchmarks/llguidance_b2_bench.py`, `crates/aion-mcp/src/mcp.rs` (for exact JSON-RPC request shapes), `CHANGELOG.md`, `docs/ROADMAP.md`, and `docs/BENCHMARKS_V1_PREVIEW.md` first! Call `finish` when done."""

phase("2. Parallel Worktree Authoring (3 Isolated Authors)")
res_a, res_b, res_c = await parallel(
    [
        ("Author A: auto @fp(reassociative) dot SIMD", AUTHOR_A_PROMPT),
        ("Author B: multi-file C++ IO checksum app", AUTHOR_B_PROMPT),
        ("Author C: live MCP + subword llg + docs", AUTHOR_C_PROMPT),
    ],
    lambda item: agent(item[1], schema=AUTHOR_SCHEMA, role=item[0], model="inherit"),
)
log("Author A:", json.dumps(res_a))
log("Author B:", json.dumps(res_b))
log("Author C:", json.dumps(res_c))

phase("3. Export Patches & Stateless Preflight")
p_a, len_a = export_patch(wt_a, "wave16_auto_fp_simd")
p_b, len_b = export_patch(wt_b, "wave16_multifile_app")
p_c, len_c = export_patch(wt_c, "wave16_mcp_llg_docs")
log(f"Patches: auto_fp_simd={len_a}B, multifile_app={len_b}B, mcp_llg_docs={len_c}B")

for label, ppath, wt in [
    ("wave16_auto_fp_simd", p_a, wt_a),
    ("wave16_multifile_app", p_b, wt_b),
    ("wave16_mcp_llg_docs", p_c, wt_c),
]:
    pf = check_patch_file(ppath, wt, phase="phase_b", allow_contract_change=False)
    log(f"Preflight {label}: {json.dumps(pf)}")
    if not pf.get("ok", True):
        raise RuntimeError(f"Preflight failed for {label}: {pf}")

phase("4. Parallel Read-Only Post-Impl Diff Critics")
CRITIC_TMPL = """You are a **Post-Impl Diff Critic** auditing patch `{patch}` for Wave 16 (`{scope}`).
Read `{patch}` directly. DO NOT edit any files or run builds!
Check strictly for:
1. Soundness & honesty:
   - In `cpp.rs`, automatic `f32` dot-product SIMD (`vfma`/`vreduce_add`) MUST ONLY fire when `tier == CodegenTier::Tier1SmtProved && fn_fp == "reassociative"` (NEVER under `@fp(strict)` or Tier-2!), and MUST verify `a.ptr != nullptr && b.ptr != nullptr && en <= a.len && en <= b.len` before using `vload<false, 16>`.
   - Multi-file app uses `shell=False` and real Castagnoli CRC32C parity check against RFC 3720 `0xe3069283`.
   - `llguidance_bpe_bench.py` honestly labels its synthetic subword vocab (never fakes `cl100k_base`!), uses `shell=False`, and reaps child process cleanly.
   - Zero symlinks/secrets.
2. Likely Rust 2024 / C++23 `-Werror` / Python syntax bugs.

Return JSON matching `CRITIC_SCHEMA`. Always call `finish`."""

c_a, c_b, c_c = await parallel(
    [
        ("Critic: wave16_auto_fp_simd", p_a, "cpp.rs auto f32 dot SIMD"),
        ("Critic: wave16_multifile_app", p_b, "examples/file_checksum_app + check script"),
        ("Critic: wave16_mcp_llg_docs", p_c, "llguidance_bpe_bench.py + docs"),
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
    ("auto_fp_simd", wt_a, br_a, c_a, "perf(codegen): Wave 16 auto Tier-1 @fp(reassociative) f32 dot SIMD lowering (#112)", "merge(wave16): auto @fp(reassociative) dot SIMD"),
    ("multifile_app", wt_b, br_b, c_b, "feat(examples,bench): Wave 16 multi-file C++ IO checksum app (#113)", "merge(wave16): multi-file C++ IO checksum app"),
    ("mcp_llg_docs", wt_c, br_c, c_c, "test(bench,docs): Wave 16 live aion mcp + subword llg bench & Wave 15 docs (#114,#115)", "merge(wave16): live MCP + subword llg bench & docs"),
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
    ("build_aion", ["cargo", "build", "--bin", "aion"]),
]
if "multifile_app" in merged:
    cmds.append(("file_checksum_app", ["/opt/aion-venv/bin/python", "tools/benchmarks/file_checksum_app_check.py"]))
if "mcp_llg_docs" in merged:
    cmds.append(("llg_bpe_mcp", ["/opt/aion-venv/bin/python", "tools/benchmarks/llguidance_bpe_bench.py"]))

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
    "critic_verdicts": {"auto_fp_simd": c_a["verdict"], "multifile_app": c_b["verdict"], "mcp_llg_docs": c_c["verdict"]},
    "blocking": {"auto_fp_simd": c_a["blocking_findings"], "multifile_app": c_b["blocking_findings"], "mcp_llg_docs": c_c["blocking_findings"]},
    "steps": steps,
}, indent=2))
