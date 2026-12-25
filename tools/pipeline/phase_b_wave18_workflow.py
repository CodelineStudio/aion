#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Macro-Phase B Wave 18 `run_workflow` — Vikunja Cards #122-#125:
  - Author A (`crates/aion-codegen-cpu/src/cpp.rs`):
      * #122: Auto elementwise integer loop SIMD lowering (`u8`/`u32`/`i32` wrapping/bitwise/shift)
        with single dominating null+bounds check & `#pragma clang loop vectorize(enable)`.
  - Author B (`crates/aion-runtime/src/ring_dma.rs` + `crates/aion-runtime/src/lib.rs`):
      * #123: Zero-`unsafe` triple-buffered `:ring-dma` async staging state machine.
  - Author C (`crates/aion-mcp/src/mcp.rs` + docs):
      * #124: Expose `aion_route_module` in `aion mcp` (Roofline CPU/GPU placement) & sync docs through Wave 17 (`a37ca3f`).
  - Phase 6 (`#125`): Post-auto-opt regression run of `dual_compiler_proptest.py` (10k+7,680)
    & `seeded_bug_audit.py` (223/223, <=250B JSON)!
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


phase("1. Setup Isolated Wave-18 Worktrees")
wt_a, br_a = create_worktree("wave18_auto_int_simd")
wt_b, br_b = create_worktree("wave18_ring_dma")
wt_c, br_c = create_worktree("wave18_mcp_route_docs")
log(f"Created worktrees: {wt_a}, {wt_b}, {wt_c}")

AUTHOR_A_PROMPT = f"""You are **Author A (Wave 18 `#122`: Auto elementwise integer loop SIMD lowering in `cpp.rs`)** working ONLY inside `{wt_a}`.

HARD RULES:
- Edit ONLY `{wt_a}/crates/aion-codegen-cpu/src/cpp.rs`.
- FORBIDDEN: Do NOT run `cargo`, `rustc`, `clang++`, `esbmc`, `nvcc`, or `slangc` inside the worktree!
- Zero `unsafe`, zero warnings under strict `-std=c++23 -O3 -march=znver4 -Wall -Wextra -Werror`, zero symlinks/secrets.

SPECIFIC DELIVERABLES in `{wt_a}/crates/aion-codegen-cpu/src/cpp.rs`:
1. Read `match_elementwise_f32_loop` / `emit_elementwise_f32_loop` (just added in Wave 17!) and `emit_for_range_stmt` first!
2. Implement `match_elementwise_int_loop` + `emit_elementwise_int_loop` for pure-scalar `ForRange` loops (unsigned loop var, omitted/literal-1 step) matching:
   - Single statement `set dst[var] = <rhs>;` where:
     * `dst` is `SliceMut<T>` with `T` in `u8 | u32 | i32`.
     * `<rhs>` is a **pure, UB-free elementwise expression of type `T`** built strictly from:
       - matching integer literal (`U8`, `U32`, `I32`),
       - immutable scalar `Expr::Ref` of type `T` (`!= dst`, `!= var`, not in `ctx.mut_vars`),
       - `Expr::IndexGet` on `Slice<T>` or `SliceMut<T>` indexed literally by `Expr::Ref(var)`,
       - `Expr::ScalarAlu` with `ty == T`:
         * `add | sub | mul` **strictly** with `overflow.as_deref() == Some("wrap")` (emitted via **unsigned** `static_cast<U>(...)` to guarantee **zero signed overflow UB** under `UBSan` and match `cpp.rs`/`rust_emit.rs` exact wrapping semantics!),
         * `and | or | xor` (`overflow: None`, exact bitwise),
         * `shl | shr_u` (`overflow: None`) **strictly** when shift amount is a constant literal `< bit_width(T)` (zero shift UB!).
   - Reject `overflow=trap`, `overflow=sat`, variable shifts, `div`/`rem`, `cast`, calls, or shifted indices (`x[i + 1]`).
3. Emit:
   - Unique `__aion_ewi_*_{{cid}}` temporaries so nested loops never shadow.
   - Single deduplicated dominating null + length bounds check (`s_k.ptr == nullptr || en_sz > s_k.len -> __builtin_trap()`) across `dst` and every input slice.
   - `#if defined(__clang__)\n#pragma clang loop vectorize(enable)\n#endif` right above `for (std::size_t i = st; i < en; ++i)` (NO `restrict`/`ivdep` assumptions!).
   - Direct unchecked `s_k.ptr[i]` loads/stores inside the loop with exact unsigned-wrapped C++23 ops!
4. Add unit test `auto_vectorizes_elementwise_int_loop` covering:
   - `u32` wrapping add/xor/shift (`set out[i] = alu::xor<u32>(alu::add<u32>(a[i], k)[overflow=wrap], alu::shl<u32>(b[i], u32(3)));`)
   - `i32` wrapping add (verifies `uint32_t` unsigned wrapping cast!)
   - `u8` bitwise xor mask
   - Rejects `overflow=trap`, rejects `overflow=sat`, rejects variable shift amount!

Call `finish` when done."""

AUTHOR_B_PROMPT = f"""You are **Author B (Wave 18 `#123`: Zero-`unsafe` triple-buffered `:ring-dma` staging state machine)** working ONLY inside `{wt_b}`.

HARD RULES:
- Create/edit ONLY:
  * `{wt_b}/crates/aion-runtime/src/ring_dma.rs` (new)
  * `{wt_b}/crates/aion-runtime/src/lib.rs` (add `pub mod ring_dma;`)
- FORBIDDEN: Do NOT run `cargo`, `rustc`, `clang++`, `esbmc`, `nvcc`, or `slangc` inside the worktree!
- Zero `unsafe`, zero warnings, zero new Cargo dependencies, zero symlinks/secrets. Every new file starts with `// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception`.

SPECIFIC DELIVERABLES in `{wt_b}/crates/aion-runtime/src/ring_dma.rs`:
- `#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)] pub enum RingStage {{ Free, DiskDmaFilling, AccelInFlight, CpuReady }}`
- `pub struct RingSlot`: `pub id: usize`, `pub epoch: u64`, `pub len: usize`, `pub stage: RingStage`, `pub data: Vec<u8>`.
- `pub struct RingDma<const STAGES: usize>` (validate `STAGES == 3` or `STAGES >= 2` cleanly via `new(slot_capacity: usize) -> Result<Self, &'static str>`, rejecting `STAGES < 2` or `slot_capacity == 0`!).
- Explicit fenced pipeline transitions enforcing **zero overwrite** and **strict FIFO epoch order**:
  * `acquire_for_disk(&mut self, epoch: u64) -> Result<usize, &'static str>` (`Free` -> `DiskDmaFilling`; returns `Err("ring_backpressure")` if no `Free` slot!)
  * `submit_disk_done(&mut self, slot_id: usize, len: usize) -> Result<(), &'static str>` (`DiskDmaFilling` -> `AccelInFlight`, rejects `len > slot_capacity`)
  * `submit_accel_done(&mut self, slot_id: usize) -> Result<(), &'static str>` (`AccelInFlight` -> `CpuReady`)
  * `acquire_for_cpu(&self) -> Option<(usize, u64)>` (returns oldest `CpuReady` slot by epoch!)
  * `release_cpu(&mut self, slot_id: usize) -> Result<(), &'static str>` (`CpuReady` -> `Free`, clears `len = 0`)
  * `stage_of(&self, slot_id: usize) -> Option<RingStage>`, `slot_mut(&mut self, slot_id: usize) -> Option<&mut RingSlot>`, `slot(&self, slot_id: usize) -> Option<&RingSlot>`.
  * `pending_stages(&self) -> (usize, usize, usize, usize)` counting `(free, disk, accel, cpu)`.
- Thorough unit tests covering full 3-stage pipeline `Stage N` Disk -> `Stage N-1` GPU -> `Stage N-2` CPU, backpressure when all 3 slots busy, invalid transition rejections, oversized `len` rejection, FIFO epoch ordering, and multi-wrap data integrity!

Read `{wt_b}/crates/aion-runtime/src/lib.rs` first. Call `finish` when done."""

AUTHOR_C_PROMPT = f"""You are **Author C (Wave 18 `#124`: Expose `aion_route_module` in `aion mcp` & sync docs through Wave 17)** working ONLY inside `{wt_c}`.

HARD RULES:
- Edit ONLY:
  * `{wt_c}/crates/aion-mcp/src/mcp.rs`
  * `{wt_c}/crates/aion-mcp/Cargo.toml` (ONLY check first — `aion-codegen-accel` is likely already a dep!)
  * `{wt_c}/CHANGELOG.md`
  * `{wt_c}/docs/ROADMAP.md`
  * `{wt_c}/docs/BENCHMARKS_V1_PREVIEW.md`
- FORBIDDEN: Do NOT run `cargo`, `rustc`, `clang++`, `esbmc`, `nvcc`, or `slangc` inside the worktree!
- Zero `unsafe`, zero warnings. Keep `docs/ROADMAP.md <= 120` lines and `docs/BENCHMARKS_V1_PREVIEW.md <= 180` lines!

SPECIFIC DELIVERABLES:
1. `{wt_c}/crates/aion-mcp/src/mcp.rs`:
   - Read how `aion_query_idioms` and `aion_emit_view` are registered and handled in `mcp.rs`.
   - Register new MCP tool **`aion_route_module`** with input schema:
     `source` (required string, AION `C1t_cc` source), optional `working_set_bytes` (integer, default `1048576`), optional `residency` (`"host" | "vram" | "cold"`, default `"host"`), optional `gpu_saturated` (boolean, default `false`).
   - Parse `source` via `parse_aion_module`, run `aion_codegen_accel::route_module(&nodes, working_set_bytes, residency, gpu_saturated)`, return JSON `{{ "ok": true, "decisions": [...] }}`!
   - Update `jsonrpc_initialize_tools_list_and_call` (or add a dedicated unit test `mcp_routes_module_via_roofline`) verifying `aion_route_module` appears in `tools/list` and returns `CudaSm120` for large host compute vs `CpuAvx512` when `gpu_saturated: true`! (Note: check if any existing test asserts exact tool count `8` -> update to `9` cleanly!)
2. `{wt_c}/CHANGELOG.md`, `{wt_c}/docs/ROADMAP.md`, `{wt_c}/docs/BENCHMARKS_V1_PREVIEW.md`:
   - Sync concisely through Wave 17 (`a37ca3f`): **`121.8 GB/s` (`max_err=0.0`)** strict elementwise `saxpy` auto-SIMD, `aion route` Roofline CLI, real Zstd+CRC32C+C++ IO archive app (`0xde6fdadb` / `0x6c922d1e` / `0xe3069283`), **`108 / 108` tests PASS**, zero warnings.

Read `crates/aion-mcp/src/mcp.rs` (tools list & call dispatch) and `crates/aion-mcp/Cargo.toml` first! Call `finish` when done."""

phase("2. Parallel Worktree Authoring (3 Isolated Authors)")
res_a, res_b, res_c = await parallel(
    [
        ("Author A: auto elementwise int SIMD", AUTHOR_A_PROMPT),
        ("Author B: triple-buffered ring_dma.rs", AUTHOR_B_PROMPT),
        ("Author C: MCP aion_route_module + docs", AUTHOR_C_PROMPT),
    ],
    lambda item: agent(item[1], schema=AUTHOR_SCHEMA, role=item[0], model="inherit"),
)
log("Author A:", json.dumps(res_a))
log("Author B:", json.dumps(res_b))
log("Author C:", json.dumps(res_c))

phase("3. Export Patches & Stateless Preflight")
p_a, len_a = export_patch(wt_a, "wave18_auto_int_simd")
p_b, len_b = export_patch(wt_b, "wave18_ring_dma")
p_c, len_c = export_patch(wt_c, "wave18_mcp_route_docs")
log(f"Patches: auto_int={len_a}B, ring_dma={len_b}B, mcp_route_docs={len_c}B")

for label, ppath, wt in [
    ("wave18_auto_int_simd", p_a, wt_a),
    ("wave18_ring_dma", p_b, wt_b),
    ("wave18_mcp_route_docs", p_c, wt_c),
]:
    pf = check_patch_file(ppath, wt, phase="phase_b", allow_contract_change=False)
    log(f"Preflight {label}: {json.dumps(pf)}")
    if not pf.get("ok", True):
        raise RuntimeError(f"Preflight failed for {label}: {pf}")

phase("4. Parallel Read-Only Post-Impl Diff Critics")
CRITIC_TMPL = """You are a **Post-Impl Diff Critic** auditing patch `{patch}` for Wave 18 (`{scope}`).
Read `{patch}` directly. DO NOT edit any files or run builds!
Check strictly for:
1. Soundness & safety:
   - In `cpp.rs`, `match_elementwise_int_loop` strictly allows `overflow=wrap` for `add|sub|mul` (cast to unsigned to avoid signed overflow UB!), constant shift `< bit_width(T)` for `shl|shr_u`, rejects `trap`/`sat`/variable shifts/`div`/`rem`, and emits dominating null+bounds check before `.ptr[i]` with zero `restrict`/`ivdep`.
   - `ring_dma.rs` is zero-`unsafe`, enforces strict FIFO epoch ordering and zero-overwrite state transitions (`Free -> DiskDmaFilling -> AccelInFlight -> CpuReady -> Free`).
   - `mcp.rs` `aion_route_module` validates inputs cleanly (zero panics on bad JSON/invalid residency string).
   - Zero symlinks/secrets.
2. Likely Rust 2024 / C++23 `-Werror` bugs or existing test count mismatches.

Return JSON matching `CRITIC_SCHEMA`. Always call `finish`."""

c_a, c_b, c_c = await parallel(
    [
        ("Critic: wave18_auto_int_simd", p_a, "cpp.rs elementwise int auto-SIMD"),
        ("Critic: wave18_ring_dma", p_b, "crates/aion-runtime/src/ring_dma.rs"),
        ("Critic: wave18_mcp_route_docs", p_c, "mcp.rs aion_route_module + docs"),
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
    ("auto_int_simd", wt_a, br_a, c_a, "perf(codegen): Wave 18 auto elementwise integer loop SIMD lowering (#122)", "merge(wave18): auto elementwise int SIMD"),
    ("ring_dma", wt_b, br_b, c_b, "feat(runtime): Wave 18 triple-buffered :ring-dma staging state machine (#123)", "merge(wave18): triple-buffered ring_dma"),
    ("mcp_route_docs", wt_c, br_c, c_c, "feat(mcp,docs): Wave 18 expose aion_route_module MCP tool & Wave 17 docs (#124)", "merge(wave18): MCP aion_route_module & docs"),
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

phase("6. Coordinated Wave Build & Post-Auto-Opt Regression Gates (#125)")
env = os.environ.copy()
env["CARGO_TARGET_DIR"] = str(BUILD_ROOT / "cargo")
env["SCCACHE_DIR"] = "/opt/sccache"
env["RUSTC_WRAPPER"] = "/usr/local/cargo/bin/sccache"
env["CCACHE_DIR"] = "/opt/ccache"

cmds = [
    ("cargo_test", ["cargo", "test", "--workspace"]),
    ("build_aion", ["cargo", "build", "--bin", "aion"]),
    ("dual_proptest", ["/opt/aion-venv/bin/python", "tools/benchmarks/dual_compiler_proptest.py"]),
    ("seeded_bugs", ["/opt/aion-venv/bin/python", "tools/benchmarks/seeded_bug_audit.py"]),
]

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
    "critic_verdicts": {"auto_int_simd": c_a["verdict"], "ring_dma": c_b["verdict"], "mcp_route_docs": c_c["verdict"]},
    "blocking": {"auto_int_simd": c_a["blocking_findings"], "ring_dma": c_b["blocking_findings"], "mcp_route_docs": c_c["blocking_findings"]},
    "steps": steps,
}, indent=2))
