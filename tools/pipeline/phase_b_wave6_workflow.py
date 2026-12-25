#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Macro-Phase B Wave 6 `run_workflow` — Vikunja Cards #58-#62:
  - Author A (`crates/aion-codegen-cpu`):
      * #62: C `char`/`const char*`/`size_t`/`ptrdiff_t` support in `header_import.rs`
        so `aion import-header /usr/include/lz4.h` produces real stubs (`LZ4_compressBound`, etc.)
      * #59: `CodegenOptions.bounds_proved_nodes: BTreeSet<String>` — sound `index_get<false>` /
        `vload<false>` / `vstore<false>` elision ONLY when node is in `bounds_proved_nodes`
        (even if `tier == Tier1SmtProved`, keep bounds checks ON unless statically proved!).
  - Author B (`crates/aion-verify` + `crates/aion-mcp`):
      * #59: Add `bounds_proved: bool` to `NodeReceipt` in `aion-verify/src/lib.rs`, feed into
        `aion build --verify` -> `CodegenOptions.bounds_proved_nodes`!
      * #60: Add `--lib` mode to `aion build-mix <file.aim> --lib --out-dir=<dir>` building
        shared capsule `.so` with `mold` + BLAKE3 incremental cache in `/opt/aion-build/mix_cache/`!
  - Author C (`examples/lz4_decode.aion` + `tools/benchmarks/llguidance_b2_bench.py`):
      * #58: Real native AION **LZ4 block decoder** (`examples/lz4_decode.aion`) implementing
        the full LZ4 block format (token literal length, extended length bytes, literal copy,
        LE16 offset, match length + extended bytes, overlapping byte-by-byte RLE match copy,
        strict bounds checking -> returns written bytes or negative error code!).
      * #61: Live `llguidance 1.11.0` + `B2-obj` + `validate-b2` + `decode-b2` round-trip &
        masking-latency benchmark script (`tools/benchmarks/llguidance_b2_bench.py`).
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

SHARED_WAVE6_API = r"""
EXACT SHARED RUST 2024 API CONTRACT FOR WAVE 6 (ALL 3 AUTHORS MATCH 100% VERBATIM!):

1. `crates/aion-codegen-cpu`:
   Add field to `CodegenOptions`:
     pub bounds_proved_nodes: std::collections::BTreeSet<String>,
   (Default: empty `BTreeSet::new()`.)
   Soundness rule in `cpp.rs`:
   - `let check_bounds = !(tier == CodegenTier::Tier1SmtProved || ctx.opts.bounds_proved_nodes.contains(fn_id));`
   - Wait — EVEN STRICTER! A node gets `index_get<false>` / `index_set<false>` / `vload<false>` / `vstore<false>`
     ONLY when `ctx.opts.bounds_proved_nodes.contains(fn_id)`! (Tier-1 alone without `bounds_proved_nodes`
     MUST keep bounds checks ON! Update existing unit test `tier1_vs_tier2_assume_and_trap_discipline` accordingly!)

2. `crates/aion-verify`:
   Add field to `NodeReceipt`:
     #[serde(default)]
     pub bounds_proved: bool,
   Set `bounds_proved = bounds::has_proved_static_slice_bounds(f)` for every `TopNode::Fn(f)`
   (both fresh and cached receipts!).

3. `crates/aion-mcp`:
   - In `aion build --verify` (and `build-mix --verify`): populate `opts.bounds_proved_nodes`
     from `receipt.bounds_proved == true`!
   - Add `aion build-mix <file.aim> --lib [--out-dir=<dir>] [--verify]` producing a `.so` capsule
     using `aion_codegen_cpu::build_isa_dylibs` (skipping re-link if `BLAKE3` cache matches in
     `/opt/aion-build/mix_cache/<name>.hash`!).
"""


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


phase("1. Setup Isolated Wave-6 Worktrees")
wt_a, br_a = create_worktree("wave6_bounds_ffi")
wt_b, br_b = create_worktree("wave6_verify_mix")
wt_c, br_c = create_worktree("wave6_lz4_llg")
log(f"Created worktrees: {wt_a}, {wt_b}, {wt_c}")

AUTHOR_A_PROMPT = f"""You are **Author A (Wave 6 `#59` + `#62`: sound bounds elision in `aion-codegen-cpu` + `char`/`size_t` C header importer)** working ONLY inside `{wt_a}`.

HARD RULES:
- Edit/create ONLY files inside `{wt_a}/crates/aion-codegen-cpu/`.
- FORBIDDEN: Do NOT run `cargo`, `rustc`, `clang++`, `esbmc`, `nvcc`, or `slangc` inside the worktree!
- Every Rust file starts with `// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception`.
- Zero `unsafe`, zero warnings, zero symlinks/secrets.

{SHARED_WAVE6_API}

SPECIFIC DELIVERABLES:
1. `{wt_a}/crates/aion-codegen-cpu/src/lib.rs`:
   - Add `pub bounds_proved_nodes: std::collections::BTreeSet<String>` to `CodegenOptions` (default empty!).
   - Update `tier1_vs_tier2_assume_and_trap_discipline` test so it verifies:
     * Tier-1 WITHOUT `bounds_proved_nodes` STILL emits `index_get<true>` (safe by default!)
     * Tier-1 WITH `fn_id` in `bounds_proved_nodes` emits `index_get<false>`!
   - Also check `build_native_executable_with_options` and `build_isa_dylibs` stay compatible.
2. `{wt_a}/crates/aion-codegen-cpu/src/cpp.rs`:
   - Gate ALL `index_get<false>` / `index_set<false>` / `vload<false>` / `vstore<false>` strictly on `ctx.opts.bounds_proved_nodes.contains(fn_id)`!
3. `{wt_a}/crates/aion-codegen-cpu/src/header_import.rs`:
   - Map `char` / `signed char` -> `Type::I8`, `unsigned char` -> `Type::U8`, `size_t` -> `Type::U64`, `ptrdiff_t` / `ssize_t` -> `Type::I64`, `const char *` -> `Slice<u8>` (idiomatic C byte buffers like `LZ4_decompress_safe(const char* src, char* dst, int, int)`!), `char *` -> `SliceMut<u8>`.
   - Handle `qualType` with `restrict` / `__restrict` / `const` qualifiers cleanly (strip qualifiers before matching base type).
   - Add unit test verifying `LZ4_versionNumber(void)`, `LZ4_compressBound(int)`, and `LZ4_decompress_safe(const char*, char*, int, int)` parse into clean `ExternCppNode` stubs!

Read existing files in `{wt_a}/crates/aion-codegen-cpu/src/` first. Call `finish` when done."""

AUTHOR_B_PROMPT = f"""You are **Author B (Wave 6 `#59` + `#60`: `bounds_proved` receipts in `aion-verify` + `build-mix --lib` incremental cache in `aion-mcp`)** working ONLY inside `{wt_b}`.

HARD RULES:
- Edit/create ONLY files inside `{wt_b}/crates/aion-verify/` and `{wt_b}/crates/aion-mcp/`.
- FORBIDDEN: Do NOT run `cargo`, `rustc`, `clang++`, `esbmc`, `nvcc`, or `slangc` inside the worktree!
- Every Rust file starts with `// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception`.
- Zero `unsafe`, zero warnings, zero symlinks/secrets.

{SHARED_WAVE6_API}

SPECIFIC DELIVERABLES:
1. `{wt_b}/crates/aion-verify/src/lib.rs`:
   - Add `#[serde(default)] pub bounds_proved: bool` to `NodeReceipt`.
   - Set `bounds_proved = bounds::has_proved_static_slice_bounds(f)` on every `TopNode::Fn(f)` (including `NonFn` -> `false`, cached receipts preserve `bounds_proved`).
   - Bump `VERIFIER_VERSION` or cache-key prefix cleanly if needed (keep existing `cache_key_deterministic_and_ignores_intent` test passing!).
2. `{wt_b}/crates/aion-mcp/src/main.rs`:
   - In `build --verify` and `build-mix --verify`: populate `opts.bounds_proved_nodes` with every `receipt.node_id` where `receipt.bounds_proved` is `true`!
   - Also pass `bounds_proved_nodes: BTreeSet::new()` everywhere `CodegenOptions {{ ... }}` is constructed without `..CodegenOptions::default()`.
   - Upgrade `build-mix` to support `--lib` and `--out-dir=<dir>` (default `/opt/aion-build/mix_out`):
     * Computes `BLAKE3` digest over sorted `(node_id, contract_hash, body_hash, policy_hash)` + `"lib-v1"`.
     * If `/opt/aion-build/mix_cache/<mix_name>.hash` matches AND `capsule_manifest.json` exists in `out_dir`, prints cached manifest JSON with `"cache_hit": true` (sub-millisecond incremental skip!).
     * Otherwise calls `aion_codegen_cpu::build_isa_dylibs(...)`, saves the hash file atomically, and prints manifest JSON with `"cache_hit": false`!

Read `{wt_b}/crates/aion-verify/src/lib.rs` and `{wt_b}/crates/aion-mcp/src/main.rs` first. Call `finish` when done."""

AUTHOR_C_PROMPT = f"""You are **Author C (Wave 6 `#58` + `#61`: pure native AION LZ4 block decoder + live `llguidance 1.11.0` B2-obj benchmark)** working ONLY inside `{wt_c}`.

HARD RULES:
- Edit/create ONLY `{wt_c}/examples/lz4_decode.aion` and `{wt_c}/tools/benchmarks/llguidance_b2_bench.py`.
- FORBIDDEN: Do NOT run `cargo`, `rustc`, `clang++`, `esbmc`, `nvcc`, or `slangc` inside the worktree!
- Zero tabs, zero CRLF, single trailing LF on `.aion`.
- Double-check EVERY token of `examples/lz4_decode.aion` against AION `C1t_cc` grammar (`crates/aion-ir/src/parser.rs`)!

SPECIFIC DELIVERABLES:
1. `{wt_c}/examples/lz4_decode.aion`:
   Pure native AION **LZ4 block decompressor**:
   ```
   @epoch(1)
   @intent("Decompress a raw LZ4 block into dst with strict bounds checks")
   @provenance(human,1,aion.lz4)
   @effects(mem.arg_mut)
   @fp(strict)
   fn lz4.decompress_block(src:Slice<u8>,dst:SliceMut<u8>,src_len:u32,dst_cap:u32)->out:i32
   ```
   Exact LZ4 block format rules (check every edge case so 1M differential fuzz runs vs `liblz4.so.1.9.4` `LZ4_decompress_safe` pass 100%!!):
   - Use bounded `while` loops (`@max_iters(65536)` + `@decreases(...)` — remember `aion-ir` requires `@max_iters` and `@decreases` on every `while` loop, and NO `overflow=wrap` in `@decreases`, NO shadowing, NO `__*` user idents!).
   - Return `-1` on any malformed/truncated/overflow input; NEVER read past `src_len` (or `src.len`) or write past `dst_cap` (or `dst.len`).
   - Check `src_len as u64 > src.len` or `dst_cap as u64 > dst.len` -> return `-1`.
   - Outer loop: `while(ip < src_len)`:
     1. Read `token = src[ip]:u8`, `ip += 1`.
     2. `lit_len = token >> 4`. If `lit_len == 15`: loop reading byte `s = src[ip]:u8`, `ip += 1`, add `s` (check overflow & `ip < src_len`!), stop when `s != 255`.
     3. Bounds check: `lit_len <= src_len - ip` AND `lit_len <= dst_cap - op` (else return `-1`).
     4. Copy `lit_len` bytes `dst[op + k] = src[ip + k]`; `ip += lit_len`; `op += lit_len`.
     5. **LZ4 end-of-block rule:** if `ip == src_len`, `return cast<i32>(op);`!
     6. Read 16-bit LE `offset`: need `src_len - ip >= 2`; `lo = src[ip]`, `hi = src[ip+1]`, `offset = lo | (hi << 8)`, `ip += 2`.
     7. Validate `offset != 0` AND `offset <= op` (else return `-1`).
     8. `match_len = (token & 15) + 4`. If `(token & 15) == 15`: loop reading `s = src[ip]:u8`, `ip += 1`, add `s` (check overflow & `ip < src_len`!), stop when `s != 255`.
     9. Bounds check: `match_len <= dst_cap - op` (else return `-1`).
     10. **Byte-by-byte match copy** (`match_pos = op - offset`, read `dst[match_pos + k]:u8` and write `dst[op + k]` — handles overlapping RLE runs like `offset == 1` identically to `LZ4_decompress_safe`!!). `op += match_len`.
   - After loop exits (`src_len == 0` -> returns `0`).
   - NOTE: Remember `while` condition cannot contain `?`, and `for` loop does NOT accept parens (`for k:u32 in u32(0)..n{{`). Remember `set x = val;`, `src[i]:u8`, `dst[i]:u8`, and `alu::cast<T>(x)`. Remember `i32(-1)` is valid; check `alu::sub<u32>(...)` never underflows!
   - Also check `MAX_ITERS_CAP` = `65536`: for outer loop + extended-length loops, `@max_iters(65536)` + `@decreases(alu::sub<u32>(src_len, ip))` (check `ip <= src_len`!). **CRITICAL:** For any inner `while` loop that breaks when `s != 255`, add `@decreases(alu::sub<u32>(src_len, ip))` AND always ensure `ip` strictly increases before `continue` (no `continue` needed!).
   - Also remember `aion-ir` requires `@max_iters(65536)` on `while`, and `examples/lz4_decode.aion` must pass `aion fmt` + `clang++ -std=c++23 -Wall -Wextra -Werror`!

2. `{wt_c}/tools/benchmarks/llguidance_b2_bench.py`:
   Clean Python script (run under `/opt/aion-venv/bin/python`) that:
   - Exports `aion schema` JSON.
   - Compiles the schema via `llguidance.grammar_from("json_schema", ...)` and times compilation (`ms`).
   - Encodes `examples/hello_world.aion`, `examples/wave3_simd_gpu.aion`, `examples/crc32c_codec.aion`, and `examples/lz4_decode.aion` via `aion b2`.
   - Runs `validate-b2` + `decode-b2` -> verifies exact byte-for-byte `fmt` bijection on every example!
   - Measures **byte & JSON size** of `B2-obj` vs `C1t_cc` per file.
   - Prints a crisp JSON report (with `schema_compile_ms`, `all_bijections_ok`, per-file sizes, and compression ratio).

Read `{wt_c}/examples/crc32c_codec.aion` first to match exact `C1t_cc` conventions. Call `finish` when done."""

phase("2. Parallel Worktree Authoring (3 Isolated Authors)")
res_a, res_b, res_c = await parallel(
    [
        ("Author A: bounds elision + lz4 header_import", AUTHOR_A_PROMPT),
        ("Author B: bounds receipts + build-mix --lib", AUTHOR_B_PROMPT),
        ("Author C: lz4_decode.aion + llguidance bench", AUTHOR_C_PROMPT),
    ],
    lambda item: agent(item[1], schema=AUTHOR_SCHEMA, role=item[0], model="inherit"),
)
log("Author A:", json.dumps(res_a))
log("Author B:", json.dumps(res_b))
log("Author C:", json.dumps(res_c))

phase("3. Export Patches & Stateless Preflight")
p_a, len_a = export_patch(wt_a, "wave6_bounds_ffi")
p_b, len_b = export_patch(wt_b, "wave6_verify_mix")
p_c, len_c = export_patch(wt_c, "wave6_lz4_llg")
log(f"Patches: bounds_ffi={len_a}B, verify_mix={len_b}B, lz4_llg={len_c}B")

for label, ppath, wt in [
    ("wave6_bounds_ffi", p_a, wt_a),
    ("wave6_verify_mix", p_b, wt_b),
    ("wave6_lz4_llg", p_c, wt_c),
]:
    pf = check_patch_file(ppath, wt, phase="phase_b", allow_contract_change=False)
    log(f"Preflight {label}: {json.dumps(pf)}")
    if not pf.get("ok", True):
        raise RuntimeError(f"Preflight failed for {label}: {pf}")

phase("4. Parallel Read-Only Post-Impl Diff Critics")
CRITIC_TMPL = """You are a **Post-Impl Diff Critic** auditing patch `{patch}` for Wave 6 (`{scope}`).
Read `{patch}` directly. DO NOT edit any files or run builds!
Check strictly for:
1. API compatibility (`bounds_proved_nodes`, `bounds_proved`, `build-mix --lib`, `char`/`size_t` in `header_import.rs`).
2. Soundness: `index_get<false>`/`vload<false>`/`vstore<false>` ONLY emitted when `ctx.opts.bounds_proved_nodes.contains(fn_id)` (NEVER on Tier-1 alone!); LZ4 block decoder strict bounds checks (zero overflow/OOB, overlapping byte-by-byte match copy, end-of-block return after literal copy); zero `unsafe`, zero symlinks/secrets.
3. Likely Rust 2024 compile errors or AION `C1t_cc` syntax errors.

Return JSON matching `CRITIC_SCHEMA`. Always call `finish`."""

c_a, c_b, c_c = await parallel(
    [
        ("Critic: wave6_bounds_ffi", p_a, "crates/aion-codegen-cpu"),
        ("Critic: wave6_verify_mix", p_b, "crates/aion-verify + crates/aion-mcp"),
        ("Critic: wave6_lz4_llg", p_c, "examples/lz4_decode.aion + tools/benchmarks/llguidance_b2_bench.py"),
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
sha_a = commit_worktree(wt_a, "feat(codegen): Wave 6 sound bounds_proved_nodes gating & C char/size_t header import (#59,#62)")
sha_b = commit_worktree(wt_b, "feat(verify,mcp): Wave 6 bounds_proved receipts & build-mix --lib BLAKE3 cache (#59,#60)")
sha_c = commit_worktree(wt_c, "feat(examples,bench): Wave 6 pure AION LZ4 block decoder & llguidance B2-obj harness (#58,#61)")
log(f"Committed worktrees: {sha_a[:7]}, {sha_b[:7]}, {sha_c[:7]}")

for br, msg in [
    (br_a, "merge(wave6): bounds_proved_nodes gating & C char/size_t header import"),
    (br_b, "merge(wave6): bounds_proved receipts & build-mix --lib BLAKE3 cache"),
    (br_c, "merge(wave6): pure AION LZ4 block decoder & llguidance B2-obj harness"),
]:
    r = run_cmd(["git", "merge", "--no-ff", "-m", msg, br], cwd=REPO_ROOT, check=False)
    if r.returncode != 0:
        raise RuntimeError(f"Merge failed for {br}: {r.stdout}\n{r.stderr}")
    log(f"Merged {br}: {r.stdout.strip().splitlines()[-1] if r.stdout.strip() else 'ok'}")

for wt in (wt_a, wt_b, wt_c):
    cleanup_worktree(wt)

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
    ("import_lz4_h", [aion_bin, "import-header", "/usr/include/lz4.h", "--lib=lz4", "--semver=^1.9.4"]),
    ("build_mix_lib_cold", [aion_bin, "build-mix", "examples/mix_demo/codec.aim", "--lib", "--out-dir=/opt/aion-build/mix_out"]),
    ("build_mix_lib_warm", [aion_bin, "build-mix", "examples/mix_demo/codec.aim", "--lib", "--out-dir=/opt/aion-build/mix_out"]),
    ("lz4_fmt", [aion_bin, "fmt", "examples/lz4_decode.aion"]),
    ("llguidance_bench", ["/opt/aion-venv/bin/python", "tools/benchmarks/llguidance_b2_bench.py"]),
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
    "critic_verdicts": {"bounds_ffi": c_a["verdict"], "verify_mix": c_b["verdict"], "lz4_llg": c_c["verdict"]},
    "blocking": {"bounds_ffi": c_a["blocking_findings"], "verify_mix": c_b["blocking_findings"], "lz4_llg": c_c["blocking_findings"]},
    "steps": steps,
}, indent=2))
