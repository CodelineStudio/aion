#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Macro-Phase B Wave 20 `run_workflow` — Vikunja Cards #131-#134:
  - Author A (`examples/csv_stats.aion` + `tools/benchmarks/realworld_3way_bench.py`):
      * #131: Real-world 5-task head-to-head benchmark (AION vs idiomatic C++23 vs safe Rust 2024):
        `saxpy`, `dot_f32` (@fp(reassociative)), `sum_u32`, `hash_mix`, and branching `csv_stats`!
  - Author B (`crates/aion-runtime/`):
      * #132: `:slab-generational` 64-bit handle pool (`src/slab.rs` + `c/aion_slab_gen.{h,c}`)
        completing Pillar 3 memory model trio!
      * #133: Explicit opt-in C17 pthread `aion_parallel_for` (`c/aion_par_for.{h,c}` — zero implicit threading!).
  - Author C (`CHANGELOG.md`, `docs/ROADMAP.md`, `docs/BENCHMARKS_V1_PREVIEW.md`):
      * #134: Sync docs through Wave 19 (`4c91b0a`) + record explicit no-implicit-threading architectural law.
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


phase("1. Setup Isolated Wave-20 Worktrees")
wt_a, br_a = create_worktree("wave20_3way_bench")
wt_b, br_b = create_worktree("wave20_slab_parfor")
wt_c, br_c = create_worktree("wave20_docs_w19")
log(f"Created worktrees: {wt_a}, {wt_b}, {wt_c}")

AUTHOR_A_PROMPT = f"""You are **Author A (Wave 20 `#131`: Real-world 3-way benchmark — AION vs idiomatic C++23 vs safe Rust 2024)** working ONLY inside `{wt_a}`.

HARD RULES:
- Create ONLY:
  * `{wt_a}/examples/csv_stats.aion`
  * `{wt_a}/tools/benchmarks/realworld_3way_bench.py`
- FORBIDDEN: Do NOT run `cargo`, `rustc`, `clang++`, `esbmc`, `nvcc`, or `slangc` inside the worktree! (You may check Python syntax with `python3 -m py_compile` only!)
- Zero tabs, zero CRLF, single trailing LF on `.aion`. Always use `shell=False` in Python.

SPECIFIC DELIVERABLES:
1. `{wt_a}/examples/csv_stats.aion`:
   - Pure canonical scalar AION (ZERO manual SIMD!) containing:
     * `struct CsvStats` (`count: u64`, `sum: u64`, `min_val: u64`, `max_val: u64`) OR simply 4-output / `out: SliceMut<u64>` (`out[0]=count`, `out[1]=sum`, `out[2]=min_val`, `out[3]=max_val`) — actually **`out: SliceMut<u64>` (len >= 4)** keeps C++23 & Rust calling conventions super simple and clean!
     * `fn csv.scan_u64_fields(data: Slice<u8>, n: u32, out: SliceMut<u64>) -> rc: u32`:
       - Checks `u64(n) <= data.len` and `out.len >= u64(4)` (returns `u32(0)` on invalid!).
       - Scans `i` from `0..n` parsing unsigned ASCII decimal integer fields separated by `,`, `\n`, `\r`, or space (`44, 10, 13, 32`)!
       - Accumulates `count`, wrapping `sum`, `min_val` (initialized to `UINT64_MAX`), and `max_val` (initialized to `0`), flushing final active token after the loop!
       - Writes `out[0..4]` and returns `u32(count)` (cast wrapping).
       - Double-check canonical `C1t_cc` syntax (read `examples/lz4_scalar_clean.aion` & `examples/crc32c_codec.aion` first to match exact syntax: `if(...){{...}}else{{...}}`, no `else if`, exact `alu::add<u64>`, `alu::mul<u64>`, `alu::ge_u<bool>`, `alu::le_u<bool>`, `alu::and<bool>`, `alu::or<bool>` — **no `&&`/`||` tokens** unless parser accepts them!).
2. `{wt_a}/tools/benchmarks/realworld_3way_bench.py`:
   - Benchmarks **ALL 5 REAL TASKS** head-to-head across **3 implementations**:
     1. **AION** (clean pure-scalar `.aion` compiled via `aion view --lang=cpp23 --tier=1` with `clang++ -std=c++23 -O3 -march=znver4 -Wall -Wextra -Werror` — note `--tier=1` unlocks `dot_f32` auto-AVX-512 cleanly, AND print honestly that it uses Tier-1 preview!)
     2. **Idiomatic hand-written C++23** (`clang++ -std=c++23 -O3 -march=znver4 -Wall -Wextra -Werror`)
     3. **Idiomatic safe Rust 2024** (`rustc --edition=2024 -O -C target-cpu=native -D unsafe_code -D warnings`)
   - Tasks:
     * `saxpy` (`f32`, `N=65536`, strict!)
     * `dot_f32` (`f32`, `N=4096`, reassociative / fast FMA allowed!)
     * `sum_u32` (`u32`, `N=65536`, wrapping sum!)
     * `hash_mix` (`u32`, `N=65536`, `(a[i]+k) ^ (b[i]<<3)`)
     * `csv_stats` (branching byte-level CSV unsigned-int parser, **1 MiB** deterministic multi-row CSV generated in-memory — note `n=1_048_576`!)
   - Verifies **exact parity** (bit-exact on ints & `saxpy` & `csv_stats`, `abs_err < 1e-3` on `dot_f32`!) across ALL 3 languages!
   - Measures median-of-9 wall-clock nanoseconds per call (with `asm volatile` / `black_box` preventing DCE!) and outputs clean JSON table (`task`, `aion_ns`, `cpp23_ns`, `rust_ns`, `aion_vs_cpp23`, `aion_vs_rust`, `parity_ok`, `overall_ok`).

Call `finish` when done."""

AUTHOR_B_PROMPT = f"""You are **Author B (Wave 20 `#132` + `#133`: `:slab-generational` 64-bit handle pool + explicit opt-in C17 `aion_parallel_for`)** working ONLY inside `{wt_b}`.

HARD RULES:
- Edit/create ONLY files inside `{wt_b}/crates/aion-runtime/`.
- FORBIDDEN: Do NOT run `cargo`, `rustc`, `clang++`, `esbmc`, `nvcc`, or `slangc` inside the worktree!
- Every new file starts with `// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception`.
- Zero `unsafe` in Rust, zero warnings under strict C17/C++23 `-Werror`, zero new Cargo dependencies, zero symlinks/secrets.

SPECIFIC DELIVERABLES:
1. `{wt_b}/crates/aion-runtime/src/slab.rs` (`#132`):
   - `#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)] pub struct GenHandle {{ pub index: u32, pub generation: u32 }}` with `to_u64(self) -> u64` and `from_u64(u64) -> Self`.
   - `pub struct SlabGen<T>`: free-list recycling pool storing `slots: Vec<Slot<T>>` (`value: Option<T>`, `generation: u32`), `free_list: Vec<u32>`, `len: usize`.
   - Methods: `new()`, `with_capacity(cap)`, `insert(&mut self, value: T) -> Result<GenHandle, &'static str>`, `get(&self, h: GenHandle) -> Option<&T>`, `get_mut(&mut self, h: GenHandle) -> Option<&mut T>`, `remove(&mut self, h: GenHandle) -> Option<T>`, `len(&self) -> usize`, `is_empty(&self) -> bool`, `capacity(&self) -> usize`.
   - **Critical ABA / exhaustion safety:** on `remove`, increment `generation` with `checked_add(1)`; if generation reaches `u32::MAX` (retired slot!), **do NOT push back onto `free_list`** so an exhausted slot can NEVER wrap and cause ABA aliasing!
   - Unit tests: insert/get/remove, stale handle rejected after remove AND after slot reuse (ABA!), `to_u64`/`from_u64` bijection, out-of-range index rejected, multi-cycle stress test!
2. `{wt_b}/crates/aion-runtime/c/aion_slab_gen.h` & `c/aion_slab_gen.c` (`#132`):
   - Matching C17/C++23 `extern "C"` fixed-capacity caller-owned generational slab header (`AionGenHandle`, `AionSlabHeader`, `aion_slab_init`, `aion_slab_alloc`, `aion_slab_free`, `aion_slab_is_valid`), zero heap allocations, ABA-safe retired generation guard (`generation == UINT32_MAX` retired!).
3. `{wt_b}/crates/aion-runtime/c/aion_par_for.h` & `c/aion_par_for.c` (`#133` — **EXPLICIT opt-in only, zero implicit threading!**):
   - `typedef void (*AionParForFn)(size_t start, size_t end, size_t worker_id, void* ctx);`
   - `int32_t aion_parallel_for(size_t count, size_t num_threads, AionParForFn fn, void* ctx);`
     * Cleanly runs inline on caller thread when `num_threads <= 1 || count < 2` (zero thread spawn overhead!).
     * Otherwise clamps `workers = min(num_threads, count, 64)`, splits `[0, count)` into contiguous disjoint chunks `[start, end)` (zero shared writes, zero races!), spawns `workers - 1` `pthread_t` threads + runs final chunk on caller thread, joins ALL spawned threads before returning!
     * Returns `0` on success, `-1` on invalid args or `pthread_create` failure (still joining any already-started threads cleanly!).
4. `{wt_b}/crates/aion-runtime/src/lib.rs`:
   - Add `pub mod slab;`, expose `slab_gen_h_source()`, `slab_gen_c_source()`, `par_for_h_source()`, `par_for_c_source()` + unit test checking SPDX & API symbols!

Read `{wt_b}/crates/aion-runtime/src/lib.rs` first. Call `finish` when done."""

AUTHOR_C_PROMPT = f"""You are **Author C (Wave 20 `#134`: Sync docs through Wave 19 & record explicit no-implicit-threading law)** working ONLY inside `{wt_c}`.

HARD RULES:
- Edit ONLY:
  * `{wt_c}/CHANGELOG.md`
  * `{wt_c}/docs/ROADMAP.md`
  * `{wt_c}/docs/BENCHMARKS_V1_PREVIEW.md`
- FORBIDDEN: Do NOT run `cargo`, `rustc`, `clang++`, `esbmc`, `nvcc`, or `slangc` inside the worktree!
- Keep `docs/ROADMAP.md <= 120` lines and `docs/BENCHMARKS_V1_PREVIEW.md <= 180` lines!

SPECIFIC DELIVERABLES:
- Sync all 3 docs concisely through Wave 19 (`4c91b0a`):
  * **`147.5 GB/s` (`1,777.1 ns`, `bit_exact=true`)** auto `u32` wrapping sum reduction SIMD (`cpp.rs`).
  * Safe zero-`unsafe` Rust elementwise loop slice-hoisting (`f32 | u8 | u32 | i32`, `rust_emit.rs`).
  * `aion run --route` printing Roofline JSON to stderr (`examples/hello_world.aion --trace --route`).
  * **`119 / 119` workspace tests PASS**, `0` warnings.
  * **Explicit Concurrency Law** in `docs/ROADMAP.md` (and bullet in `CHANGELOG.md`): ordinary scalar loops remain **strictly single-threaded by default** (no implicit OS thread spawning); multi-core parallelism is **explicit opt-in** (`aion_parallel_for`).

Read those 3 docs first. Call `finish` when done."""

phase("2. Parallel Worktree Authoring (3 Isolated Authors)")
res_a, res_b, res_c = await parallel(
    [
        ("Author A: csv_stats + 3-way real-world bench", AUTHOR_A_PROMPT),
        ("Author B: slab-generational + explicit par_for", AUTHOR_B_PROMPT),
        ("Author C: Wave 19 docs + concurrency law", AUTHOR_C_PROMPT),
    ],
    lambda item: agent(item[1], schema=AUTHOR_SCHEMA, role=item[0], model="inherit"),
)
log("Author A:", json.dumps(res_a))
log("Author B:", json.dumps(res_b))
log("Author C:", json.dumps(res_c))

phase("3. Export Patches & Stateless Preflight")
p_a, len_a = export_patch(wt_a, "wave20_3way_bench")
p_b, len_b = export_patch(wt_b, "wave20_slab_parfor")
p_c, len_c = export_patch(wt_c, "wave20_docs_w19")
log(f"Patches: 3way_bench={len_a}B, slab_parfor={len_b}B, docs_w19={len_c}B")

for label, ppath, wt in [
    ("wave20_3way_bench", p_a, wt_a),
    ("wave20_slab_parfor", p_b, wt_b),
    ("wave20_docs_w19", p_c, wt_c),
]:
    pf = check_patch_file(ppath, wt, phase="phase_b", allow_contract_change=False)
    log(f"Preflight {label}: {json.dumps(pf)}")
    if not pf.get("ok", True):
        raise RuntimeError(f"Preflight failed for {label}: {pf}")

phase("4. Parallel Read-Only Post-Impl Diff Critics")
CRITIC_TMPL = """You are a **Post-Impl Diff Critic** auditing patch `{patch}` for Wave 20 (`{scope}`).
Read `{patch}` directly. DO NOT edit any files or run builds!
Check strictly for:
1. Soundness & safety:
   - `slab.rs` & `aion_slab_gen.c` retire slots when `generation == u32::MAX` (never wrap & cause ABA!), reject stale handles.
   - `aion_par_for.c` assigns strictly disjoint `[start, end)` chunks, joins ALL spawned threads even on partial `pthread_create` failure, zero implicit threading.
   - `realworld_3way_bench.py` uses `shell=False`, verifies exact parity across AION/C++23/Rust, and honestly discloses `--tier=1` preview if used.
   - Zero `unsafe` in Rust, zero symlinks/secrets.
2. Likely Rust 2024 / C17 / C++23 `-Werror` / AION `C1t_cc` syntax / Python bugs.

Return JSON matching `CRITIC_SCHEMA`. Always call `finish`."""

c_a, c_b, c_c = await parallel(
    [
        ("Critic: wave20_3way_bench", p_a, "csv_stats.aion + realworld_3way_bench.py"),
        ("Critic: wave20_slab_parfor", p_b, "slab.rs + aion_slab_gen + aion_par_for"),
        ("Critic: wave20_docs_w19", p_c, "CHANGELOG + ROADMAP + BENCHMARKS"),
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
    ("3way_bench", wt_a, br_a, c_a, "feat(examples,bench): Wave 20 csv_stats.aion & 3-way AION vs C++23 vs Rust bench (#131)", "merge(wave20): csv_stats & 3-way benchmark"),
    ("slab_parfor", wt_b, br_b, c_b, "feat(runtime): Wave 20 :slab-generational pool & explicit opt-in aion_parallel_for (#132,#133)", "merge(wave20): slab-generational & explicit par_for"),
    ("docs_w19", wt_c, br_c, c_c, "docs: Wave 20 sync Wave 19 results & explicit concurrency law (#134)", "merge(wave20): Wave 19 docs & concurrency law"),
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

cmds = [("cargo_test", ["cargo", "test", "--workspace"])]
if "slab_parfor" in merged:
    cmds.append(("slab_c17", ["clang", "-std=c17", "-O2", "-Wall", "-Wextra", "-Werror", "-I", "crates/aion-runtime/c", "-c", "crates/aion-runtime/c/aion_slab_gen.c", "-o", "/tmp/aion_slab_c.o"]))
    cmds.append(("slab_cpp23", ["clang++", "-std=c++23", "-O2", "-Wall", "-Wextra", "-Werror", "-I", "crates/aion-runtime/c", "-x", "c++", "-c", "crates/aion-runtime/c/aion_slab_gen.c", "-o", "/tmp/aion_slab_cpp.o"]))
    cmds.append(("parfor_c17", ["clang", "-std=c17", "-O2", "-pthread", "-Wall", "-Wextra", "-Werror", "-I", "crates/aion-runtime/c", "-c", "crates/aion-runtime/c/aion_par_for.c", "-o", "/tmp/aion_parfor_c.o"]))
    cmds.append(("parfor_cpp23", ["clang++", "-std=c++23", "-O2", "-pthread", "-Wall", "-Wextra", "-Werror", "-I", "crates/aion-runtime/c", "-x", "c++", "-c", "crates/aion-runtime/c/aion_par_for.c", "-o", "/tmp/aion_parfor_cpp.o"]))
if "3way_bench" in merged:
    cmds.append(("realworld_3way", ["/opt/aion-venv/bin/python", "tools/benchmarks/realworld_3way_bench.py"]))

steps = []
all_ok = len(held_back) == 0
for sname, cmd in cmds:
    p = subprocess.run(cmd, cwd=str(REPO_ROOT), env=env, capture_output=True, text=True, shell=False)
    steps.append({"step": sname, "rc": p.returncode, "stdout": p.stdout[:4000], "stderr": p.stderr[-2500:]})
    log(f"[{sname}] rc={p.returncode}")
    if p.returncode != 0:
        all_ok = False

print(json.dumps({
    "ok": all_ok,
    "main_sha": main_sha,
    "merged": merged,
    "held_back": held_back,
    "critic_verdicts": {"3way_bench": c_a["verdict"], "slab_parfor": c_b["verdict"], "docs_w19": c_c["verdict"]},
    "blocking": {"3way_bench": c_a["blocking_findings"], "slab_parfor": c_b["blocking_findings"], "docs_w19": c_c["blocking_findings"]},
    "steps": steps,
}, indent=2))
