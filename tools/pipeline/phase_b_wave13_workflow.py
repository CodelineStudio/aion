#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Macro-Phase B Wave 13 `run_workflow` — Vikunja Cards #95-#98:
  - Author A (`crates/aion-runtime/`):
      * #95 (`v0.3`): C17 boot `PROT_READ` FFI dispatch table & `PROT_NONE` guard-page canary buffer (`aion_ffi_guard.{h,c}`).
      * #96 (`v0.4`): Zero-`unsafe` Rust single-pass IEEE-754 binary16 `fp16` LE -> `AoSoAState<16>` transcoder (`transcode.rs`).
  - Author B (`crates/aion-ir/`):
      * #97 (`v0.5`): Additive Evergreen `:lang-epoch` `AutoUpgrade` (Epoch 1 -> Epoch 2) + `UpgradeReceipt` (`upgrade.rs`).
  - Author C (`docs/BENCHMARKS_V1_PREVIEW.md`):
      * #98 (`v1.0`): Concise, honest consolidated benchmark report (<= 200 lines).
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


phase("1. Setup Isolated Wave-13 Worktrees")
wt_a, br_a = create_worktree("wave13_runtime_ffi_transcode")
wt_b, br_b = create_worktree("wave13_ir_upgrade")
wt_c, br_c = create_worktree("wave13_bench_report")
log(f"Created worktrees: {wt_a}, {wt_b}, {wt_c}")

AUTHOR_A_PROMPT = f"""You are **Author A (Wave 13 `#95` + `#96`: C17 `PROT_READ` FFI dispatch table & guard-page canary + zero-`unsafe` `fp16` -> `AoSoAState<16>` transcoder)** working ONLY inside `{wt_a}`.

HARD RULES:
- Edit/create ONLY files inside `{wt_a}/crates/aion-runtime/`.
- FORBIDDEN: Do NOT run `cargo`, `rustc`, `clang++`, `esbmc`, `nvcc`, or `slangc` inside the worktree!
- Every source file starts with `// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception`.
- Zero `unsafe` in Rust, zero RWX literals in C, zero warnings, zero new Cargo dependencies, zero symlinks/secrets.

SPECIFIC DELIVERABLES:
1. `{wt_a}/crates/aion-runtime/c/aion_ffi_guard.h` & `{wt_a}/crates/aion-runtime/c/aion_ffi_guard.c` (`#95`):
   - `AionFfiDispatchEntry`: `const char* symbol; void* fn_ptr; uint32_t abi_version; uint32_t flags;`.
   - `AionFfiDispatchTable`: `AionFfiDispatchEntry* entries; size_t count; size_t page_size; int32_t locked_read_only;`.
   - `int32_t aion_ffi_table_create_locked(AionFfiDispatchTable* out, const AionFfiDispatchEntry* entries, size_t count);` — allocates page-aligned RW page via `mmap(PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS)` (rejecting `count == 0` or integer overflow), copies entries, locks `mprotect(..., PROT_READ)`! Never RWX or writable after lock!
   - `void* aion_ffi_table_lookup(const AionFfiDispatchTable* tbl, const char* symbol);`
   - `void aion_ffi_table_free(AionFfiDispatchTable* tbl);`
   - `AionGuardBuffer`: `void* mapping; size_t total_size; uint8_t* user_ptr; size_t user_size; size_t page_size;`
   - `int32_t aion_guard_buffer_alloc(AionGuardBuffer* out, size_t user_size);` — allocates `[PROT_NONE guard page][RW payload pages][PROT_NONE guard page]` (`mmap` + `mprotect`), right-aligning `user_ptr` against the trailing guard page so even a 1-byte overflow immediately faults (`SIGSEGV`)!
   - `void aion_guard_buffer_free(AionGuardBuffer* buf);`
   - Must compile cleanly under strict `clang -std=c17 -O2 -Wall -Wextra -Werror` and `clang++ -std=c++23 -O2 -Wall -Wextra -Werror -x c++` (with `#define _DEFAULT_SOURCE` before includes on Linux + `extern "C"`).
2. `{wt_a}/crates/aion-runtime/src/transcode.rs` (`#96`):
   - Zero-`unsafe` IEEE-754 binary16 -> binary32 exact converter `pub fn f16_bits_to_f32(bits: u16) -> f32`:
     * Handle `±0.0` (preserving sign bit `-0.0`!), subnormals (`exp == 0 && mant != 0`), normals (`1..=30`), `±inf` (`exp == 31 && mant == 0`), and `NaN` (`exp == 31 && mant != 0`, preserving sign + quiet bit!).
   - `pub fn transcode_packed_f16_to_aosoa16(x_le: &[u8], y_le: &[u8], ids_le: &[u8]) -> Result<AoSoAState<16>, &'static str>`:
     * Validates `x_le.len() == y_le.len()`, even byte lengths, `ids_le.len() == count * 4` (zero panics / integer overflow!).
     * Single-pass decodes little-endian `(f16, f16, u32)` directly into `AoSoAState<16>` tiles!
   - Unit tests verifying `0.0`, `-0.0`, `1.0`, `-1.0`, `65504.0` (max normal), smallest positive subnormal (`0x0001` = `2^-24`), `±inf`, `NaN`, mismatched buffer rejection, and lengths `0, 1, 15, 16, 17, 33`!
3. `{wt_a}/crates/aion-runtime/src/lib.rs`:
   - Add `pub mod transcode;` and `ffi_guard_h_source()` / `ffi_guard_c_source()` + unit test checking SPDX, `PROT_NONE`, `PROT_READ`, zero RWX literals!

Read `{wt_a}/crates/aion-runtime/src/lib.rs` and `{wt_a}/crates/aion-runtime/src/hotswap.rs` first. Call `finish` when done."""

AUTHOR_B_PROMPT = f"""You are **Author B (Wave 13 `#97`: Additive Evergreen `:lang-epoch` `AutoUpgrade` Epoch 1 -> Epoch 2)** working ONLY inside `{wt_b}`.

HARD RULES:
- Edit/create ONLY `{wt_b}/crates/aion-ir/src/upgrade.rs` and `{wt_b}/crates/aion-ir/src/lib.rs` (one line `pub mod upgrade;`).
- FORBIDDEN: Do NOT run `cargo`, `rustc`, `clang++`, `esbmc`, `nvcc`, or `slangc` inside the worktree!
- Zero `unsafe`, zero warnings, zero changes to existing `hash.rs` or `parser.rs` (Epoch 1 wire format & `policy_hash` MUST remain 100% untouched!).

SPECIFIC DELIVERABLES in `{wt_b}/crates/aion-ir/src/upgrade.rs`:
- Read `{wt_b}/crates/aion-ir/src/lib.rs` (top ~250 lines) to inspect exact `TopNode` variants and `FnNode`/`StructDecl`/`EnumDecl`/`ExternCppNode` fields (`lang_epoch`, `id`, etc.).
- Define `#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)] pub struct UpgradeReceipt`: `node_id: String`, `from_epoch: u32`, `to_epoch: u32`, `contract_hash_before: String`, `contract_hash_after: String`, `oracle_hash_before: String`, `oracle_hash_after: String`, `rules_applied: Vec<String>`.
- Define `pub fn auto_upgrade_node(node: &TopNode, target_epoch: u32) -> Result<(TopNode, UpgradeReceipt), &'static str>`:
  * Rejects downgrades (`target_epoch < current_epoch`) and `target_epoch == 0`.
  * Idempotent when `target_epoch == current_epoch` (`rules_applied` empty!).
  * When upgrading `1 -> 2` (or any `from < target`): updates `lang_epoch = target_epoch`, records `"epoch_bump"` (and ensures contract/oracle hashes remain strictly verified — note: check whether `compute_node_hashes` includes `lang_epoch` in `contract_hash`! If it DOES, report that honestly in `UpgradeReceipt` and document it; if it does NOT, assert `contract_hash_before == contract_hash_after`!).
- Define `pub fn auto_upgrade_module(nodes: &[TopNode], target_epoch: u32) -> Result<(Vec<TopNode>, Vec<UpgradeReceipt>), &'static str>`.
- Add unit tests verifying Epoch 1 -> Epoch 2 upgrade, idempotent 2 -> 2 no-op, downgrade rejection (`2 -> 1`), `target_epoch == 0` rejection, and `format_aion_module` round-trip of upgraded nodes!

Call `finish` when done."""

AUTHOR_C_PROMPT = f"""You are **Author C (Wave 13 `#98`: Consolidated, honest `docs/BENCHMARKS_V1_PREVIEW.md`)** working ONLY inside `{wt_c}`.

HARD RULES:
- Create ONLY `{wt_c}/docs/BENCHMARKS_V1_PREVIEW.md`.
- FORBIDDEN: Do NOT run `cargo`, `rustc`, `clang++`, `esbmc`, `nvcc`, or `slangc` inside the worktree!
- Keep `docs/BENCHMARKS_V1_PREVIEW.md` **`<= 180` lines**, crisp, honest, ZERO fluff, exact measured numbers copied faithfully from `docs/ROADMAP.md` and `CHANGELOG.md` (do NOT invent a single number!).

SPECIFIC DELIVERABLES in `{wt_c}/docs/BENCHMARKS_V1_PREVIEW.md`:
1. Hardware & toolchain environment (Threadripper 7960X 24c/48t 4-CCD Zen 4 `AVX-512`, RTX 5090 `sm_120` capped at `1536 MB`, WSL2 `6.6.x`, `clang++` C++23, `rustc` 2024, `ESBMC 8.9.0`, `slangc`/`spirv-val`, `qemu-aarch64`, `llguidance 1.11.0`, `IREE 3.15.0`).
2. Clean tables for ALL verified empirical results:
   - Microkernels & codecs (`vec.dot_f32_avx512`, `crc32c_codec.aion`, `lz4_decode.aion` v2 across 4-payload 64 KiB corpus + `big_clen=338` + `ASan`/`UBSan` `10.1×` speedup).
   - Verification, security & exit gates (`v0.1`: `10,000/10,000` ASTs + `7,680/7,680` dual-compiler C++23/Rust; `v0.2`: `223/223` seeded bugs, `223` JSON diags, `max 248 B`; `TSan` Flight Recorder; `Copy-and-Patch` RW→RX `6/6`; `ARM64 QEMU` `0-ULP`).
   - AI ergonomics, GPU, interop & neuro-symbolic (`llguidance 1.11.0` `2.442 µs/token`, `C1t_cc` `2.43×` smaller than `B2-obj`, `Slang`/`SPIR-V` `1,568 B`, RTX 5090 `cuda-sm120` `0.0` err, `libzstd 1.5.5` `19/66`, `IREE 3.15.0` `27.7 µs`).
3. Exact reproduction commands pointing to `tools/benchmarks/*.py`.
4. Explicit **"Honest Gaps & Caveats"** section (realistic LZ4 JSON/log is `27.5–29.1%` of hand-tuned C `liblz4`, not `93%`; `llguidance` measured byte-level 256+EOS vocab, not 128k BPE; `IREE` tested tiny `tensor<4xf32>` kernel; 72h fuzz audit and Blood/Rattle head-to-head still remain for `v1.0.0`).

Read `{wt_c}/docs/ROADMAP.md` and `{wt_c}/CHANGELOG.md` first. Call `finish` when done."""

phase("2. Parallel Worktree Authoring (3 Isolated Authors)")
res_a, res_b, res_c = await parallel(
    [
        ("Author A: FFI guard vtable + fp16 transcoder", AUTHOR_A_PROMPT),
        ("Author B: Epoch 1->2 AutoUpgrade", AUTHOR_B_PROMPT),
        ("Author C: BENCHMARKS_V1_PREVIEW.md", AUTHOR_C_PROMPT),
    ],
    lambda item: agent(item[1], schema=AUTHOR_SCHEMA, role=item[0], model="inherit"),
)
log("Author A:", json.dumps(res_a))
log("Author B:", json.dumps(res_b))
log("Author C:", json.dumps(res_c))

phase("3. Export Patches & Stateless Preflight")
p_a, len_a = export_patch(wt_a, "wave13_runtime_ffi_transcode")
p_b, len_b = export_patch(wt_b, "wave13_ir_upgrade")
p_c, len_c = export_patch(wt_c, "wave13_bench_report")
log(f"Patches: ffi_transcode={len_a}B, ir_upgrade={len_b}B, bench_report={len_c}B")

for label, ppath, wt in [
    ("wave13_runtime_ffi_transcode", p_a, wt_a),
    ("wave13_ir_upgrade", p_b, wt_b),
    ("wave13_bench_report", p_c, wt_c),
]:
    pf = check_patch_file(ppath, wt, phase="phase_b", allow_contract_change=False)
    log(f"Preflight {label}: {json.dumps(pf)}")
    if not pf.get("ok", True):
        raise RuntimeError(f"Preflight failed for {label}: {pf}")

phase("4. Parallel Read-Only Post-Impl Diff Critics")
CRITIC_TMPL = """You are a **Post-Impl Diff Critic** auditing patch `{patch}` for Wave 13 (`{scope}`).
Read `{patch}` directly. DO NOT edit any files or run builds!
Check strictly for:
1. Soundness & security: `aion_ffi_guard.c` uses `mmap` RW -> `mprotect` `PROT_READ` (zero RWX, zero post-lock mutability!), checks `count == 0` / overflow, places `PROT_NONE` guard pages on both sides of `user_ptr`; `transcode.rs` handles `fp16` subnormals/`-0.0`/`inf`/`NaN` exact with zero `unsafe`; `upgrade.rs` does not touch `hash.rs`/`parser.rs`; `BENCHMARKS_V1_PREVIEW.md` <= 180 lines with zero invented numbers; zero symlinks/secrets.
2. Likely Rust 2024 / C17 / C++23 `-Werror` bugs.

Return JSON matching `CRITIC_SCHEMA`. Always call `finish`."""

c_a, c_b, c_c = await parallel(
    [
        ("Critic: wave13_runtime_ffi_transcode", p_a, "aion_ffi_guard + transcode.rs"),
        ("Critic: wave13_ir_upgrade", p_b, "crates/aion-ir/src/upgrade.rs"),
        ("Critic: wave13_bench_report", p_c, "docs/BENCHMARKS_V1_PREVIEW.md"),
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
    ("ffi_transcode", wt_a, br_a, c_a, "feat(runtime): Wave 13 PROT_READ FFI table, guard pages & fp16->AoSoA16 transcoder (#95,#96)", "merge(wave13): FFI guard table & fp16 transcoder"),
    ("ir_upgrade", wt_b, br_b, c_b, "feat(ir): Wave 13 additive Epoch AutoUpgrade & UpgradeReceipt (#97)", "merge(wave13): Evergreen Epoch AutoUpgrade"),
    ("bench_report", wt_c, br_c, c_c, "docs(benchmarks): Wave 13 add honest BENCHMARKS_V1_PREVIEW.md (#98)", "merge(wave13): consolidated v1 benchmark report"),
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

phase("6. Coordinated Wave Build & Verification")
env = os.environ.copy()
env["CARGO_TARGET_DIR"] = str(BUILD_ROOT / "cargo")
env["SCCACHE_DIR"] = "/opt/sccache"
env["RUSTC_WRAPPER"] = "/usr/local/cargo/bin/sccache"
env["CCACHE_DIR"] = "/opt/ccache"

cmds = [("cargo_test", ["cargo", "test", "--workspace"])]
if "ffi_transcode" in merged:
    cmds.append(("ffi_c17", ["clang", "-std=c17", "-O2", "-Wall", "-Wextra", "-Werror", "-I", "crates/aion-runtime/c", "-c", "crates/aion-runtime/c/aion_ffi_guard.c", "-o", "/tmp/aion_ffi_guard_c.o"]))
    cmds.append(("ffi_cpp23", ["clang++", "-std=c++23", "-O2", "-Wall", "-Wextra", "-Werror", "-I", "crates/aion-runtime/c", "-x", "c++", "-c", "crates/aion-runtime/c/aion_ffi_guard.c", "-o", "/tmp/aion_ffi_guard_cpp.o"]))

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
    "critic_verdicts": {"ffi_transcode": c_a["verdict"], "ir_upgrade": c_b["verdict"], "bench_report": c_c["verdict"]},
    "blocking": {"ffi_transcode": c_a["blocking_findings"], "ir_upgrade": c_b["blocking_findings"], "bench_report": c_c["blocking_findings"]},
    "steps": steps,
}, indent=2))
