#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Macro-Phase B Wave 8 `run_workflow` — Vikunja Cards #70-#74:
  - Author A (`crates/aion-runtime/`):
      * #71: Dynamic `libhwloc.so.15` CCD/L3 cache topology probe (`aion_hwloc_probe.{h,c}`)
        plus pure zero-`unsafe` Linux sysfs cache topology reader in `aion-runtime/src/lib.rs`.
  - Author B (`crates/aion-ir/src/mix.rs`, `crates/aion-mcp/src/idioms.rs`, `examples/wave3_simd_gpu.aion`, `CHANGELOG.md`, `docs/ROADMAP.md`):
      * #73: `mix.rs` `O_NOFOLLOW` + `#[serde(deny_unknown_fields)]`, `wave3_simd_gpu.aion` `fmt` drift fix,
        and `CHANGELOG.md` + `docs/ROADMAP.md` sync (<= 300 lines).
      * #70 (seed): add verified `lz4.decompress_block_simd16` entry in `idioms.rs`.
  - Author C (`tools/benchmarks/`):
      * #70: `tools/benchmarks/lz4_corpus_bench.py` (4 real payload classes vs `liblz4.so.1.9.4`).
      * #72: `tools/benchmarks/silicon_matrix_check.py` (`llvm-mca -mcpu=znver4` + `qemu-aarch64` cross-ISA check).
      * #74: extend `tools/benchmarks/llguidance_b2_bench.py` with live token-by-token `LLMatcher` mask latency.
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


phase("1. Setup Isolated Wave-8 Worktrees")
wt_a, br_a = create_worktree("wave8_runtime_hwloc")
wt_b, br_b = create_worktree("wave8_ir_docs")
wt_c, br_c = create_worktree("wave8_benchmarks")
log(f"Created worktrees: {wt_a}, {wt_b}, {wt_c}")

AUTHOR_A_PROMPT = f"""You are **Author A (Wave 8 `#71`: Dynamic `libhwloc.so.15` CCD/L3 topology probe + pure Rust sysfs cache topology)** working ONLY inside `{wt_a}`.

HARD RULES:
- Edit/create ONLY files inside `{wt_a}/crates/aion-runtime/`.
- FORBIDDEN: Do NOT run `cargo`, `rustc`, `clang++`, `esbmc`, `nvcc`, or `slangc` inside the worktree!
- Every source file starts with `// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception`.
- Zero `unsafe` in Rust code, zero warnings, zero symlinks/secrets, zero new Cargo dependencies.

SPECIFIC DELIVERABLES:
1. `{wt_a}/crates/aion-runtime/c/aion_hwloc_probe.h` & `{wt_a}/crates/aion-runtime/c/aion_hwloc_probe.c`:
   - Struct `AionCacheTopology` (`uint32_t physical_cores; uint32_t l3_domains; uint64_t l1d_bytes; uint64_t l2_bytes; uint64_t l3_bytes; uint32_t hwloc_available;`).
   - Function `int32_t aion_probe_hwloc_topology(AionCacheTopology* out);`
   - Must load `libhwloc.so.15` dynamically via `dlopen("libhwloc.so.15", RTLD_LAZY | RTLD_LOCAL)` and `dlsym` (`hwloc_topology_init`, `hwloc_topology_load`, `hwloc_topology_destroy`, `hwloc_get_nbobjs_by_type`, `hwloc_get_obj_by_type` if needed — note: keep exact ABI safe by NOT dereferencing opaque `hwloc_obj_t` internals without `#include <hwloc.h>`! Better: use `dlopen` purely with `hwloc_get_nbobjs_by_type` using enum values verified from `/usr/include/hwloc.h`, OR `#include <hwloc.h>` for the struct layout check only and never link `-lhwloc`! Even simpler and 100% ABI-safe: query `core_count` and `l3_domains` from `hwloc` via `hwloc_get_nbobjs_by_type` if `libhwloc.so.15` is available, reading `/usr/include/hwloc.h` first to get exact `hwloc_obj_type_t` integer values, and read cache sizes cleanly from `/sys/devices/system/cpu/cpu0/cache/index*/` as fallback!).
   - Graceful fallback returning `0` with `hwloc_available = 0` if `libhwloc.so.15` cannot be loaded. Always `dlclose` and `hwloc_topology_destroy`!
   - Must compile cleanly under strict `clang -std=c17 -O2 -Wall -Wextra -Werror` and `clang++ -std=c++23 -O2 -Wall -Wextra -Werror -x c++` (wrap with `extern "C"`).
2. `{wt_a}/crates/aion-runtime/src/lib.rs`:
   - Add `#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)] pub struct CacheTopology`: `physical_cores: u32`, `l3_cache_domains: u32`, `l1d_bytes: u64`, `l2_bytes: u64`, `l3_bytes: u64`.
   - Implement zero-`unsafe` `pub fn probe_cache_topology() -> CacheTopology` reading Linux `/sys/devices/system/cpu/cpu*/topology/core_id` + `physical_package_id`, `cache/index*/shared_cpu_list` (deduping unique L3 domains!), and `level`/`type`/`size` (parsing `K`/`M`/`G` suffixes safely!). Graceful `Default` fallback on non-Linux or unreadable sysfs.
   - Add `pub topology: CacheTopology` field to `SiliconProfile` (note: do NOT fold mutable sysfs details incorrectly into `hw_sig`? Actually including `l3_cache_domains` and `l3_bytes` in `sig_input` is great and deterministic!).
   - Add `pub fn hwloc_probe_h_source() -> &'static str` and `pub fn hwloc_probe_c_source() -> &'static str` using `include_str!`.
   - Add unit test checking `probe_cache_topology()` returns sane values, size-suffix parser handles `32K`/`1M`/`32768K`, and embedded C sources contain SPDX + `aion_probe_hwloc_topology` + `dlopen`.

Read `{wt_a}/crates/aion-runtime/src/lib.rs` and `/usr/include/hwloc.h` around `hwloc_obj_type_t` first. Call `finish` when done."""

AUTHOR_B_PROMPT = f"""You are **Author B (Wave 8 `#73` + `#70` Idiom DB entry: `mix.rs` hardening, `wave3_simd_gpu.aion` fmt fix, docs sync & LZ4 SIMD idiom)** working ONLY inside `{wt_b}`.

HARD RULES:
- Edit ONLY:
  * `{wt_b}/crates/aion-ir/src/mix.rs`
  * `{wt_b}/crates/aion-mcp/src/idioms.rs`
  * `{wt_b}/examples/wave3_simd_gpu.aion`
  * `{wt_b}/CHANGELOG.md`
  * `{wt_b}/docs/ROADMAP.md`
- FORBIDDEN: Do NOT run `cargo`, `rustc`, `clang++`, `esbmc`, `nvcc`, or `slangc` inside the worktree!
- Zero `unsafe` in Rust, zero warnings, zero symlinks/secrets. Keep `docs/ROADMAP.md` `<= 300` lines!

SPECIFIC DELIVERABLES:
1. `{wt_b}/crates/aion-ir/src/mix.rs`:
   - Add `#[serde(deny_unknown_fields)]` on `MixManifest`.
   - Harden file reads against TOCTOU symlink swaps: add a helper `read_regular_file_no_follow(path: &Path) -> std::io::Result<String>` that uses `std::os::unix::fs::OpenOptionsExt::custom_flags` with `O_NOFOLLOW` on Linux (`0o400000` on `x86_64`, check `/usr/aarch64-linux-gnu/include/bits/fcntl-linux.h` for `aarch64` exact constant!), plus checks `file.metadata()?.is_file()` after open (verifying regular file, not FIFO/device/dir!). Also add a small unit test asserting unknown JSON fields in `.aim` manifest are rejected!
2. `{wt_b}/crates/aion-mcp/src/idioms.rs`:
   - Add verified entry `lz4.decompress_block_simd16` alongside existing `lz4.decompress_block_safe` (do NOT break existing tests asserting `lz4.decompress_block_safe` or count — check `idioms.rs` tests first and update counts cleanly if needed!):
     * `id`: `"lz4.decompress_block_simd16"`
     * `target_silicon`: `"znver4"`
     * `metric_name`: `"throughput"`
     * `metric_value`: `12639.9`
     * `unit`: `"MB/s"`
     * `verified_tier`: `"Tier2FuzzSanitized"`
     * `intent_sig`: `"Decompress raw LZ4 block with 16B SIMD bulk copy fast path (offset>=16 guard, compressible big_clen=338 block)"`
3. `{wt_b}/examples/wave3_simd_gpu.aion`:
   - Move `@fp(strict)` above `@requires(...)` on `math.safe_inc` so `aion fmt` is 100% idempotent (`fmt_clean: true`!). Keep zero tabs, zero CRLF, single trailing LF.
4. `{wt_b}/CHANGELOG.md` & `{wt_b}/docs/ROADMAP.md`:
   - Sync both cleanly through Wave 7 (`c0bcff7`): LZ4 SIMD `12,639.9 MB/s` (`92.7%` of `liblz4`, `1M` valid + `100k` garbage diff fuzz), strict `-Werror` (fixed `-Wparentheses-equality`), TSan-verified 8B Flight Recorder, Verified Idiom DB, `aion schema --llg` (`1.298 ms` native `anyOf`), Wave 6 `bounds_proved` + `build-mix --lib` + `header_import.rs`. Keep `docs/ROADMAP.md` concise (`<= 120` lines).

Read those 5 files first before editing. Call `finish` when done."""

AUTHOR_C_PROMPT = f"""You are **Author C (Wave 8 `#70`, `#72`, `#74`: Realistic LZ4 corpus bench, `llvm-mca`/ARM64 matrix checker, live `llguidance` mask latency bench)** working ONLY inside `{wt_c}`.

HARD RULES:
- Edit/create ONLY files inside `{wt_c}/tools/benchmarks/`:
  * `{wt_c}/tools/benchmarks/lz4_corpus_bench.py` (new)
  * `{wt_c}/tools/benchmarks/silicon_matrix_check.py` (new)
  * `{wt_c}/tools/benchmarks/llguidance_b2_bench.py` (edit)
- FORBIDDEN: Do NOT run `cargo`, `rustc`, `clang++`, `esbmc`, `nvcc`, or `slangc` inside the worktree! (You may check Python syntax with `python3 -m py_compile` only!)
- Zero hardcoded tokens/secrets, zero symlinks.

SPECIFIC DELIVERABLES:
1. `{wt_c}/tools/benchmarks/lz4_corpus_bench.py`:
   - Generates a temporary C++23 driver compiling `aion view examples/lz4_decode.aion --lang=cpp23` under strict `clang++ -std=c++23 -O3 -march=znver4 -Wall -Wextra -Werror -I crates/aion-runtime/c -llz4`.
   - Benchmarks **4 realistic payload classes** (64 KiB each, compressed with `LZ4_compress_default`, measuring median-of-7 or >=50ms throughput loop + `asm volatile` sink preventing dead-code elimination!):
     1. `repetitive_log` (structured timestamped log lines)
     2. `json_text` (varied JSON records with realistic keys/strings/numbers)
     3. `mixed_telemetry` (binary/struct-like bursts with partial repeats)
     4. `incompressible` (xorshift64 high-entropy bytes, mostly literal copy!)
   - Verifies **100% bit-exact output** on every payload class AND explicitly checks/reports `src_len == 0` parity (`aion_empty_ret` vs `liblz4_empty_ret`) honestly without hiding differences!
   - Prints clean JSON summary (ratio per class, MB/s, compressed size, parity OK).
2. `{wt_c}/tools/benchmarks/silicon_matrix_check.py`:
   - Part 1 (`llvm-mca -mcpu=znver4`): emits `examples/wave3_simd_gpu.aion` & `examples/lz4_decode.aion` C++23 via `aion view`, compiles to assembly (`-S -O3 -march=znver4 -masm=intel -fno-exceptions`), extracts the core function body between `# @aion` or function symbol labels cleanly, runs `llvm-mca -mcpu=znver4 -iterations=100` (check stdout parses `Total uOps`, `IPC`, `Block RThroughput`).
   - Part 2 (`aarch64-linux-gnu-g++` + `qemu-aarch64`): compiles a small C++23 portable driver wrapping `aion view examples/wave3_simd_gpu.aion --lang=cpp23` (testing `vec.dot_f32` and `array.clamp_scale` and `math.safe_inc`!) with `aarch64-linux-gnu-g++ -std=c++23 -O2 -static -I crates/aion-runtime/c` (or non-static with `qemu-aarch64 -L /usr/aarch64-linux-gnu` if static libstdc++ missing — handle cleanly!), runs under `qemu-aarch64`, and verifies bit-exact numerical parity vs host x86_64!
   - Prints clean JSON summary.
3. `{wt_c}/tools/benchmarks/llguidance_b2_bench.py`:
   - Preserve ALL existing JSON output keys intact!
   - Add a **live token-by-token `LLMatcher` mask benchmark** using `aion schema --llg` with `JsonCompiler(coerce_one_of=False)`:
     * Serialize one real `B2-obj` node JSON line (from `examples/hello_world.aion` or `examples/crc32c_codec.aion`) into UTF-8 bytes or byte-tokenizer (check `llguidance.TokenizerWrapper` / `llguidance.JsonCompiler` API via `python3 -c "import llguidance, inspect; ..."` without invoking any forbidden compilers!).
     * Step `LLMatcher` token-by-token (`compute_bitmask` / `consume_token`) across the valid JSON tokens, measuring `mask_mean_us`, `mask_p99_us`, `tokens_checked`, `llg_matcher_accepted`, and verifying `aion decode-b2` round-trips cleanly!
     * Handle API differences defensively with clear error reporting so nothing silently fakes `True`.

Read `{wt_c}/tools/benchmarks/llguidance_b2_bench.py` first before editing. Call `finish` when done."""

phase("2. Parallel Worktree Authoring (3 Isolated Authors)")
res_a, res_b, res_c = await parallel(
    [
        ("Author A: hwloc + sysfs cache topology", AUTHOR_A_PROMPT),
        ("Author B: mix.rs hardening, docs & idiom", AUTHOR_B_PROMPT),
        ("Author C: LZ4 corpus, llvm-mca/ARM64, llg mask", AUTHOR_C_PROMPT),
    ],
    lambda item: agent(item[1], schema=AUTHOR_SCHEMA, role=item[0], model="inherit"),
)
log("Author A:", json.dumps(res_a))
log("Author B:", json.dumps(res_b))
log("Author C:", json.dumps(res_c))

phase("3. Export Patches & Stateless Preflight")
p_a, len_a = export_patch(wt_a, "wave8_runtime_hwloc")
p_b, len_b = export_patch(wt_b, "wave8_ir_docs")
p_c, len_c = export_patch(wt_c, "wave8_benchmarks")
log(f"Patches: runtime_hwloc={len_a}B, ir_docs={len_b}B, benchmarks={len_c}B")

for label, ppath, wt in [
    ("wave8_runtime_hwloc", p_a, wt_a),
    ("wave8_ir_docs", p_b, wt_b),
    ("wave8_benchmarks", p_c, wt_c),
]:
    pf = check_patch_file(ppath, wt, phase="phase_b", allow_contract_change=False)
    log(f"Preflight {label}: {json.dumps(pf)}")
    if not pf.get("ok", True):
        raise RuntimeError(f"Preflight failed for {label}: {pf}")

phase("4. Parallel Read-Only Post-Impl Diff Critics")
CRITIC_TMPL = """You are a **Post-Impl Diff Critic** auditing patch `{patch}` for Wave 8 (`{scope}`).
Read `{patch}` directly. DO NOT edit any files or run builds!
Check strictly for:
1. Soundness & security: `dlopen` properly cleaned up with zero hard-link assumptions & graceful fallback; `O_NOFOLLOW` constants match Linux ABI + `file.metadata()?.is_file()` checked after open; `#[serde(deny_unknown_fields)]` on `MixManifest`; zero `unsafe` in Rust, zero symlinks/secrets; benchmark scripts use `shell=False` / safe subprocess args and measure honestly without dead-code elimination.
2. Likely Rust 2024 compile errors, C17/C++23 warnings under `-Werror`, or Python syntax bugs.

Return JSON matching `CRITIC_SCHEMA`. Always call `finish`."""

c_a, c_b, c_c = await parallel(
    [
        ("Critic: wave8_runtime_hwloc", p_a, "crates/aion-runtime"),
        ("Critic: wave8_ir_docs", p_b, "crates/aion-ir + idioms + wave3 + docs"),
        ("Critic: wave8_benchmarks", p_c, "tools/benchmarks"),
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
    ("runtime_hwloc", wt_a, br_a, c_a, "feat(runtime): Wave 8 dynamic libhwloc probe & sysfs cache topology (#71)", "merge(wave8): libhwloc probe & sysfs cache topology"),
    ("ir_docs", wt_b, br_b, c_b, "feat(ir,mcp,docs): Wave 8 mix.rs O_NOFOLLOW, LZ4 SIMD idiom, wave3 fmt & docs sync (#70,#73)", "merge(wave8): mix.rs hardening, LZ4 SIMD idiom & docs sync"),
    ("benchmarks", wt_c, br_c, c_c, "feat(bench): Wave 8 LZ4 corpus, llvm-mca/ARM64 matrix & live llguidance mask (#70,#72,#74)", "merge(wave8): LZ4 corpus, llvm-mca/ARM64 & llguidance mask"),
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
    ("aion_probe", [aion_bin, "probe"]),
]
if "runtime_hwloc" in merged:
    cmds.append(("hwloc_c17", ["clang", "-std=c17", "-O2", "-Wall", "-Wextra", "-Werror", "-I", "crates/aion-runtime/c", "-c", "crates/aion-runtime/c/aion_hwloc_probe.c", "-o", "/tmp/aion_hwloc_probe_c.o"]))
    cmds.append(("hwloc_cpp23", ["clang++", "-std=c++23", "-O2", "-Wall", "-Wextra", "-Werror", "-I", "crates/aion-runtime/c", "-x", "c++", "-c", "crates/aion-runtime/c/aion_hwloc_probe.c", "-o", "/tmp/aion_hwloc_probe_cpp.o"]))
if "benchmarks" in merged:
    cmds.append(("lz4_corpus", ["/opt/aion-venv/bin/python", "tools/benchmarks/lz4_corpus_bench.py"]))
    cmds.append(("silicon_matrix", ["/opt/aion-venv/bin/python", "tools/benchmarks/silicon_matrix_check.py"]))
    cmds.append(("llguidance_bench", ["/opt/aion-venv/bin/python", "tools/benchmarks/llguidance_b2_bench.py"]))

steps = []
all_ok = len(held_back) == 0
for sname, cmd in cmds:
    p = subprocess.run(cmd, cwd=str(REPO_ROOT), env=env, capture_output=True, text=True, shell=False)
    steps.append({"step": sname, "rc": p.returncode, "stdout": p.stdout[:3000], "stderr": p.stderr[-2500:]})
    log(f"[{sname}] rc={p.returncode}")
    if p.returncode != 0:
        all_ok = False
        break

print(json.dumps({
    "ok": all_ok,
    "main_sha": main_sha,
    "merged": merged,
    "held_back": held_back,
    "critic_verdicts": {"runtime_hwloc": c_a["verdict"], "ir_docs": c_b["verdict"], "benchmarks": c_c["verdict"]},
    "blocking": {"runtime_hwloc": c_a["blocking_findings"], "ir_docs": c_b["blocking_findings"], "benchmarks": c_c["blocking_findings"]},
    "steps": steps,
}, indent=2))
