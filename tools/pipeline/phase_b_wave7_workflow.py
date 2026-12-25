#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Macro-Phase B Wave 7 `run_workflow` — Vikunja Cards #64-#68:
  - Author A (`crates/aion-codegen-cpu` + `crates/aion-runtime`):
      * #65: Fix C++23 -Wparentheses-equality in `cpp.rs` so `lz4_decode.aion` compiles
        under strict `clang++ -std=c++23 -Wall -Wextra -Werror` without `-Wno-*`.
      * #66: 8-byte lock-free binary Flight Recorder (`aion_flight_recorder.{h,c}` + safe
        Rust `FlightRecord` / `FlightRecorder` ring buffer in `aion-runtime/src/lib.rs`).
  - Author B (`crates/aion-mcp` + `tools/benchmarks/llguidance_b2_bench.py`):
      * #67: Verified Idiom DB store (`crates/aion-mcp/src/idioms.rs`), `aion idioms` CLI,
        `aion_query_idioms` MCP tool, seeded with verified AVX-512/CRC32C/LZ4 metrics.
      * #68: `llguidance`-native `anyOf` schema (`b2_obj_llg_schema()` + `aion schema --llg`),
        verified strictly with `LLMatcher.validate_grammar` (no `coerce_one_of` needed!).
  - Author C (`examples/lz4_decode.aion`):
      * #64: SIMD 16-byte bulk copy fast paths (`simd::vload<u8,16>` / `simd::vstore<u8,16>`)
        for literal copies and non-overlapping (`offset >= 16`) match copies, keeping strict
        bounds checks and byte-by-byte fallback for overlapping / tail bytes!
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


phase("1. Setup Isolated Wave-7 Worktrees")
wt_a, br_a = create_worktree("wave7_cpp_fr")
wt_b, br_b = create_worktree("wave7_idioms_llg")
wt_c, br_c = create_worktree("wave7_lz4_simd")
log(f"Created worktrees: {wt_a}, {wt_b}, {wt_c}")

AUTHOR_A_PROMPT = f"""You are **Author A (Wave 7 `#65` + `#66`: `-Wparentheses-equality` fix in `cpp.rs` + 8-byte Flight Recorder in `aion-runtime`)** working ONLY inside `{wt_a}`.

HARD RULES:
- Edit/create ONLY files inside `{wt_a}/crates/aion-codegen-cpu/src/cpp.rs` and `{wt_a}/crates/aion-runtime/`.
- FORBIDDEN: Do NOT run `cargo`, `rustc`, `clang++`, `esbmc`, `nvcc`, or `slangc` inside the worktree!
- Every source file starts with `// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception`.
- Zero `unsafe` in Rust code, zero warnings, zero symlinks/secrets.

SPECIFIC DELIVERABLES:
1. `{wt_a}/crates/aion-codegen-cpu/src/cpp.rs` (`#65`):
   - Inspect how `if (` and `while (` conditions are formatted AND how `emit_scalar_alu` emits `eq`/`ne`/`lt_*`/`le_*`/`gt_*`/`ge_*`/`flt`/`fle`/`fgt`/`fge` comparisons (`((a) == (b))`).
   - Add a tiny safe helper `strip_outer_parens(s: &str) -> &str` (checking balanced paren depth so `(a) == (b)` is NOT mis-stripped!) and apply it at `if (...)` / `while (...)` condition sites so Clang NEVER emits `-Wparentheses-equality` on `if (((lit_len) == (UINT32_C(15))))`!
2. `{wt_a}/crates/aion-runtime/c/aion_flight_recorder.h` & `c/aion_flight_recorder.c` (`#66`):
   - Exact 8-byte packed `AionFlightRecord`: `uint32_t node_hash; uint16_t cycle_delta; uint16_t status;` (`_Static_assert(sizeof(AionFlightRecord) == 8, ...)`).
   - Lock-free single-producer ring buffer (`AionFlightRing`, power-of-2 capacity, `stdatomic.h` relaxed/release write index, zero heap allocations in hot path!).
   - Functions: `aion_fr_init`, `aion_fr_record`, `aion_fr_count`, `aion_fr_read_latest`.
3. `{wt_a}/crates/aion-runtime/src/lib.rs`:
   - Safe Rust `FlightRecord` (8 bytes, `#[repr(C)]`, `to_bytes`/`from_bytes` LE), safe `FlightRecorder` ring buffer (power-of-2 capacity, `record`, `len`, `latest`), plus `flight_recorder_h_source()` & `flight_recorder_c_source()`.
   - Unit test verifying `size_of::<FlightRecord>() == 8`, wrap-around ring order, and embedded C header/source sanity!

Read existing files in `{wt_a}/crates/aion-runtime/` and `{wt_a}/crates/aion-codegen-cpu/src/cpp.rs` first. Call `finish` when done."""

AUTHOR_B_PROMPT = f"""You are **Author B (Wave 7 `#67` + `#68`: Verified Idiom DB + `llguidance`-native `anyOf` schema)** working ONLY inside `{wt_b}`.

HARD RULES:
- Edit/create ONLY files inside `{wt_b}/crates/aion-mcp/` and `{wt_b}/tools/benchmarks/llguidance_b2_bench.py`.
- FORBIDDEN: Do NOT run `cargo`, `rustc`, `clang++`, `esbmc`, `nvcc`, or `slangc` inside the worktree!
- Every Rust file starts with `// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception`.
- Zero `unsafe`, zero warnings, zero symlinks/secrets.

SPECIFIC DELIVERABLES:
1. `{wt_b}/crates/aion-mcp/src/idioms.rs` (`#67`):
   - `#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)] pub struct IdiomEntry`:
     `id`, `intent_sig`, `ast_pattern`, `target_silicon`, `metric_name`, `metric_value` (`f64`), `unit`, `verified_tier`.
   - `pub fn builtin_verified_idioms() -> Vec<IdiomEntry>`: seeded with our REAL verified measurements:
     * `vec.dot_f32_avx512` (`znver4-avx512`, `180.0`, `ns`, `N=4096 median-of-9`, `Tier2FuzzSanitized`)
     * `crc32c.byte_tableless` (`znver4`, `550.2`, `MB/s`, `Tier2FuzzSanitized`)
     * `lz4.decompress_block_safe` (`znver4`, `1666.1`, `MB/s`, `Tier2FuzzSanitized`)
     * `math.safe_inc_bounded` (`esbmc-8.9.0`, `541.0`, `ms`, `Tier1SmtProved`)
   - `pub fn query_idioms(query: &str, silicon: Option<&str>, extra_path: Option<&Path>) -> Vec<IdiomEntry>` (case-insensitive substring match over `intent_sig`, `id`, `ast_pattern`, plus optional JSONL store file!).
   - `pub fn append_idiom(path: &Path, entry: &IdiomEntry) -> Result<(), String>`.
   - Unit tests verifying query ranking/filtering and JSONL append+read round-trip.
2. `{wt_b}/crates/aion-mcp/src/mcp.rs` + `src/main.rs` (`#67` + `#68`):
   - Add `pub fn b2_obj_llg_schema() -> Value`: recursively transforms `b2_obj_json_schema()`'s `"oneOf"` keys into `"anyOf"` so `llguidance 1.11.0` validates strictly WITHOUT `coerce_one_of=True`!
   - Support `aion schema --llg` in `main.rs` (keeping plain `aion schema` Draft 2020-12 `oneOf` intact!).
   - Add `aion idioms [--query=<q>] [--silicon=<s>]` CLI subcommand and `aion_query_idioms` MCP tool in `mcp.rs`.
   - Add unit test asserting `b2_obj_llg_schema()` contains zero `"oneOf"` keys recursively and still contains `"anyOf"`.
3. `{wt_b}/tools/benchmarks/llguidance_b2_bench.py`:
   - Also test `aion schema --llg` strictly (without `coerce_one_of=True`!) and report `llg_native_schema_valid` & `llg_native_compile_ms` alongside existing fields!

Read `{wt_b}/crates/aion-mcp/src/mcp.rs`, `{wt_b}/crates/aion-mcp/src/main.rs`, and `{wt_b}/tools/benchmarks/llguidance_b2_bench.py` first. Call `finish` when done."""

AUTHOR_C_PROMPT = f"""You are **Author C (Wave 7 `#64`: SIMD 16-byte bulk copy fast paths in `examples/lz4_decode.aion`)** working ONLY inside `{wt_c}`.

HARD RULES:
- Edit ONLY `{wt_c}/examples/lz4_decode.aion`.
- FORBIDDEN: Do NOT run `cargo`, `rustc`, `clang++`, `esbmc`, `nvcc`, or `slangc` inside the worktree!
- Zero tabs, zero CRLF, single trailing LF.
- Preserve **100% exact LZ4 block semantics** (must pass `1,000,000` valid + `100,000` garbage ASan/UBSan differential fuzz runs against `liblz4.so.1.9.4`!).

SPECIFIC DELIVERABLES in `{wt_c}/examples/lz4_decode.aion`:
1. Literal copy fast path:
   - Compute `let lit_chunks:u32=alu::div_u<u32>(lit_len,u32(16));`
   - Compute `let lit_vec_bytes:u32=alu::mul<u32>(lit_chunks,u32(16))[overflow=trap];`
   - For `li:u32 in u32(0)..lit_chunks`:
     * `let li_off:u32=alu::mul<u32>(li,u32(16))[overflow=trap];` (remember `cpp.rs` proves `li * 16` overflow-free when `lit_chunks = div_u(lit_len, 16)`!)
     * `let lsrc:u32=alu::add<u32>(ip,li_off)[overflow=trap];`
     * `let ldst:u32=alu::add<u32>(op,li_off)[overflow=trap];`
     * `let lvec:Vec<u8,16>=simd::vload<u8,16>(src,lsrc);`
     * `simd::vstore<u8,16>(dst,ldst,lvec);`
   - Scalar tail loop `for lk:u32 in lit_vec_bytes..lit_len` copying remaining `0..15` bytes!
2. Non-overlapping match copy fast path:
   - **CRITICAL SOUNDNESS RULE:** ONLY use 16-byte `simd::vload<u8,16>` / `simd::vstore<u8,16>` when `offset >= 16`! (When `offset < 16`, overlapping RLE bytes depend on previously written bytes within the same 16-byte window!)
   - When `alu::ge_u<bool>(offset, u32(16))`:
     * `let m_chunks:u32=alu::div_u<u32>(match_len,u32(16));`
     * `let m_vec_bytes:u32=alu::mul<u32>(m_chunks,u32(16))[overflow=trap];`
     * Loop `mi:u32 in u32(0)..m_chunks` doing `simd::vload<u8,16>(dst, match_pos + mi*16)` -> `simd::vstore<u8,16>(dst, op + mi*16, mvec)`!
       - **WAIT — check Rust borrow checker (`shadow_rustc`)!** Remember `vstore` evaluates `idx` and `val` (`vload`) BEFORE taking `&mut *dst` (we fixed that in Wave 3!), so `let mvec:Vec<u8,16>=simd::vload<u8,16>(dst, msrc); simd::vstore<u8,16>(dst, mdst, mvec);` is 100% borrow-checker clean!
     * Tail loop `for mk_t:u32 in m_vec_bytes..match_len` copying remaining `0..15` bytes!
   - `else` (`offset < 16`): keep the exact byte-by-byte overlapping copy loop!
3. Double-check NO shadowed variable names, NO `__*` idents, and canonical `C1t_cc` formatting!

Read `{wt_c}/examples/lz4_decode.aion` first before editing. Call `finish` when done."""

phase("2. Parallel Worktree Authoring (3 Isolated Authors)")
res_a, res_b, res_c = await parallel(
    [
        ("Author A: cpp paren fix + flight recorder", AUTHOR_A_PROMPT),
        ("Author B: idiom db + llg anyOf schema", AUTHOR_B_PROMPT),
        ("Author C: lz4_decode SIMD 16B fast path", AUTHOR_C_PROMPT),
    ],
    lambda item: agent(item[1], schema=AUTHOR_SCHEMA, role=item[0], model="inherit"),
)
log("Author A:", json.dumps(res_a))
log("Author B:", json.dumps(res_b))
log("Author C:", json.dumps(res_c))

phase("3. Export Patches & Stateless Preflight")
p_a, len_a = export_patch(wt_a, "wave7_cpp_fr")
p_b, len_b = export_patch(wt_b, "wave7_idioms_llg")
p_c, len_c = export_patch(wt_c, "wave7_lz4_simd")
log(f"Patches: cpp_fr={len_a}B, idioms_llg={len_b}B, lz4_simd={len_c}B")

for label, ppath, wt in [
    ("wave7_cpp_fr", p_a, wt_a),
    ("wave7_idioms_llg", p_b, wt_b),
    ("wave7_lz4_simd", p_c, wt_c),
]:
    pf = check_patch_file(ppath, wt, phase="phase_b", allow_contract_change=False)
    log(f"Preflight {label}: {json.dumps(pf)}")
    if not pf.get("ok", True):
        raise RuntimeError(f"Preflight failed for {label}: {pf}")

phase("4. Parallel Read-Only Post-Impl Diff Critics")
CRITIC_TMPL = """You are a **Post-Impl Diff Critic** auditing patch `{patch}` for Wave 7 (`{scope}`).
Read `{patch}` directly. DO NOT edit any files or run builds!
Check strictly for:
1. Soundness: `strip_outer_parens` checks balanced paren depth (never corrupts `(a) == (b)`); `AionFlightRecord` is exactly 8 bytes; LZ4 SIMD match copy is strictly gated on `offset >= 16` with full bounds checks; `b2_obj_llg_schema` eliminates all `oneOf` keys recursively; zero `unsafe` in Rust, zero symlinks/secrets.
2. Likely Rust 2024 compile errors or AION `C1t_cc` syntax errors.

Return JSON matching `CRITIC_SCHEMA`. Always call `finish`."""

c_a, c_b, c_c = await parallel(
    [
        ("Critic: wave7_cpp_fr", p_a, "crates/aion-codegen-cpu + crates/aion-runtime"),
        ("Critic: wave7_idioms_llg", p_b, "crates/aion-mcp + tools/benchmarks"),
        ("Critic: wave7_lz4_simd", p_c, "examples/lz4_decode.aion"),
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
    ("cpp_fr", wt_a, br_a, c_a, "feat(codegen,runtime): Wave 7 -Wparentheses-equality fix & 8B lock-free Flight Recorder (#65,#66)", "merge(wave7): -Wparentheses-equality fix & 8B Flight Recorder"),
    ("idioms_llg", wt_b, br_b, c_b, "feat(mcp): Wave 7 Verified Idiom DB & llguidance-native anyOf schema (#67,#68)", "merge(wave7): Verified Idiom DB & llguidance-native anyOf schema"),
    ("lz4_simd", wt_c, br_c, c_c, "perf(examples): Wave 7 SIMD 16B bulk copy fast path in lz4_decode.aion (#64)", "merge(wave7): SIMD 16B bulk copy in lz4_decode.aion"),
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
if "idioms_llg" in merged:
    cmds.append(("idioms_cli", [aion_bin, "idioms"]))
    cmds.append(("llguidance_bench", ["/opt/aion-venv/bin/python", "tools/benchmarks/llguidance_b2_bench.py"]))
if "lz4_simd" in merged:
    cmds.append(("lz4_fmt", [aion_bin, "fmt", "examples/lz4_decode.aion"]))
steps = []
all_ok = len(held_back) == 0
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
    "merged": merged,
    "held_back": held_back,
    "critic_verdicts": {"cpp_fr": c_a["verdict"], "idioms_llg": c_b["verdict"], "lz4_simd": c_c["verdict"]},
    "blocking": {"cpp_fr": c_a["blocking_findings"], "idioms_llg": c_b["blocking_findings"], "lz4_simd": c_c["blocking_findings"]},
    "steps": steps,
}, indent=2))
