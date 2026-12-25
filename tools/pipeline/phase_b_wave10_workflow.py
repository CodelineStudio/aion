#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Macro-Phase B Wave 10 `run_workflow` — Vikunja Cards #81-#84:
  - Author A (`crates/aion-codegen-cpu/src/header_import.rs`):
      * #81: Map `void *` -> `SliceMut<u8>` and `const void *` -> `Slice<u8>` so
        `aion import-header /usr/include/zstd.h` imports `ZSTD_compress` & `ZSTD_decompress`!
  - Author B (`crates/aion-runtime/`):
      * #82: C17 Copy-and-Patch immediate stencil baker (`aion_stencil_baker.{h,c}`, mmap RW->RX, zero RWX).
      * #83: Zero-`unsafe` Rust stateful `AoSoA8` <-> `AoSoA16` live capsule hot-swap migration
        & epoch-quiescent drain controller (`crates/aion-runtime/src/hotswap.rs`).
  - Author C (`CHANGELOG.md`, `docs/ROADMAP.md`, `crates/aion-mcp/src/idioms.rs`):
      * #84: Sync docs & Verified Idiom DB through Wave 9 (`9d8f5e7`).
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


phase("1. Setup Isolated Wave-10 Worktrees")
wt_a, br_a = create_worktree("wave10_zstd_voidptr")
wt_b, br_b = create_worktree("wave10_runtime_v04_v05")
wt_c, br_c = create_worktree("wave10_docs_idioms")
log(f"Created worktrees: {wt_a}, {wt_b}, {wt_c}")

AUTHOR_A_PROMPT = f"""You are **Author A (Wave 10 `#81`: `void *` / `const void *` buffer mapping in `header_import.rs`)** working ONLY inside `{wt_a}`.

HARD RULES:
- Edit ONLY `{wt_a}/crates/aion-codegen-cpu/src/header_import.rs`.
- FORBIDDEN: Do NOT run `cargo`, `rustc`, `clang++`, `esbmc`, `nvcc`, or `slangc` inside the worktree!
- Zero `unsafe`, zero warnings, zero symlinks/secrets.

SPECIFIC DELIVERABLES in `{wt_a}/crates/aion-codegen-cpu/src/header_import.rs`:
1. Read `header_import.rs` completely first to see how `const char *` / `char *` / `restrict` / pointer types are currently mapped to `Slice<u8>` / `SliceMut<u8>` and how return types vs parameter types are handled!
2. Map **parameter** types `void *` -> `SliceMut<u8>` and `const void *` -> `Slice<u8>` (stripping `restrict`/`__restrict`/`__restrict__` as existing code does, and **still skipping** `void *` / `const void *` **return types** and `void **` double pointers — safety first!).
   - Also check whether `ZSTD_compress` / `ZSTD_decompress` in `/usr/include/zstd.h` use `void *`, `const void *`, `size_t`, `int` — ensure no other blocker in `header_import.rs` rejects them!
3. Add a focused unit test `imports_zstd_style_void_buffer_params` verifying:
   - `ZSTD_compress(void *, size_t, const void *, size_t, int) -> size_t` imports cleanly with `SliceMut<u8>` and `Slice<u8>`!
   - `ZSTD_decompress(void *, size_t, const void *, size_t) -> size_t` imports cleanly!
   - `void *` return type and `void **` parameter are STILL safely skipped!

Call `finish` when done."""

AUTHOR_B_PROMPT = f"""You are **Author B (Wave 10 `#82` + `#83`: Copy-and-Patch RW->RX stencil baker & `AoSoA8`->`AoSoA16` live hot-swap)** working ONLY inside `{wt_b}`.

HARD RULES:
- Edit/create ONLY files inside `{wt_b}/crates/aion-runtime/`.
- FORBIDDEN: Do NOT run `cargo`, `rustc`, `clang++`, `esbmc`, `nvcc`, or `slangc` inside the worktree!
- Every source file starts with `// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception`.
- Zero `unsafe` in Rust, zero RWX mappings (`PROT_READ|PROT_WRITE` -> patch -> `PROT_READ|PROT_EXEC` only!), zero warnings, zero new Cargo dependencies, zero symlinks/secrets.

SPECIFIC DELIVERABLES:
1. `{wt_b}/crates/aion-runtime/c/aion_stencil_baker.h` & `{wt_b}/crates/aion-runtime/c/aion_stencil_baker.c` (`#82`):
   - Struct `AionBakedStencil`: `void* code_page; size_t page_size; uint64_t threshold; int32_t is_jit_x86_64;`.
   - `int32_t aion_stencil_bake_ge_threshold(AionBakedStencil* out, uint64_t threshold);`
     * On `__linux__ && __x86_64__`:
       - Get `page_size` via `sysconf(_SC_PAGESIZE)` (validate `>= 64`).
       - Allocate RW page via `mmap(NULL, page_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0)`. Never use `PROT_READ | PROT_WRITE | PROT_EXEC`!
       - Emit exact 20-byte position-independent SysV x86-64 stencil (`uint64_t fn(uint64_t x)` returning `1` iff `x >= threshold`, `0` otherwise):
         * `48 B8 <8-byte LE threshold>` (`movabs rax, imm64`, offset 2..10!)
         * `48 39 C7` (`cmp rdi, rax` — wait! Check operand order carefully!! `cmp rdi, rax` = `48 39 C7` computes `rdi - rax`! Let's double-check ModRM byte: `mod=11`, `reg=rax(0)`, `rm=rdi(7)` -> `0b11_000_111 = 0xC7`! YES! And `0F 93 C0` is `setae al` (unsigned `>=`! `mod=11, reg=0, rm=al(0) -> 0xC0`)! And `0F B6 C0` is `movzx eax, al` (zero-extends 32-bit -> 64-bit `rax`)! And `C3` is `ret`! Total: `10 + 3 + 3 + 3 + 1 = 20 bytes`!)
       - Patch `threshold` little-endian into offset `2..10` via `memcpy`.
       - Call `mprotect(page, page_size, PROT_READ | PROT_EXEC)`! If `mprotect` fails, `munmap` and return `-1`!
     * Fallback on non-Linux/non-x86_64: set `code_page = NULL`, `is_jit_x86_64 = 0`, store `threshold`.
   - `uint64_t aion_stencil_exec(const AionBakedStencil* s, uint64_t x);` (executes JIT page via `memcpy` function-pointer cast when `is_jit_x86_64 != 0 && code_page != NULL`, else returns `(x >= s->threshold) ? 1u : 0u`).
   - `void aion_stencil_free(AionBakedStencil* s);` (`munmap` if mapped, zero fields).
   - Must compile cleanly under strict `clang -std=c17 -O2 -Wall -Wextra -Werror` and `clang++ -std=c++23 -O2 -Wall -Wextra -Werror -x c++` (wrap header with `extern "C"`). Include `#define _DEFAULT_SOURCE` or `<unistd.h>` / `<sys/mman.h>` cleanly with `#if defined(__linux__) && defined(__x86_64__)`!
2. `{wt_b}/crates/aion-runtime/src/hotswap.rs` (`#83`):
   - Zero-`unsafe` Rust `AoSoAState<const L: usize>` storing `pub tiles: Vec<AoSoATile<L>>`, `pub len: usize`, where `#[repr(C)] pub struct AoSoATile<const L: usize> {{ pub x: [f32; L], pub y: [f32; L], pub id: [u32; L] }}`.
   - Methods: `from_slice(&[(f32, f32, u32)]) -> Self`, `to_vec(&self) -> Vec<(f32, f32, u32)>`, `len(&self) -> usize`, `is_empty(&self) -> bool`.
   - `pub fn migrate_state_8_to_16(old: &AoSoAState<8>) -> AoSoAState<16>` and `pub fn migrate_state_16_to_8(old: &AoSoAState<16>) -> AoSoAState<8>` preserving every `(x.to_bits(), y.to_bits(), id)` bit-exact!
   - `pub struct EpochSwapController` (`active_epoch: u64`, `in_flight: u64`, `pending_epoch: Option<u64>`) with `enter_epoch(&mut self) -> u64`, `leave_epoch(&mut self, epoch: u64) -> Result<(), &'static str>`, `request_swap(&mut self, next_epoch: u64) -> Result<(), &'static str>`, `try_commit_swap(&mut self) -> bool` (returns `true` and flips `active_epoch` ONLY when `in_flight == 0`!), `active_epoch(&self) -> u64`, `in_flight(&self) -> u64`.
   - Thorough unit tests: non-aligned lengths `0, 1, 7, 8, 9, 15, 16, 37`, `-0.0` / `NaN` bit patterns (`to_bits()`), and full epoch drain sequencing (`try_commit_swap` stays `false` until last reader leaves!).
3. `{wt_b}/crates/aion-runtime/src/lib.rs`:
   - Add `pub mod hotswap;`.
   - Add `pub fn stencil_baker_h_source() -> &'static str` and `pub fn stencil_baker_c_source() -> &'static str` + unit test checking SPDX, zero `PROT_WRITE | PROT_EXEC` RWX literal, and `mprotect` presence!

Read `{wt_b}/crates/aion-runtime/src/lib.rs` first. Call `finish` when done."""

AUTHOR_C_PROMPT = f"""You are **Author C (Wave 10 `#84`: Sync `CHANGELOG.md`, `docs/ROADMAP.md` & `crates/aion-mcp/src/idioms.rs` through Wave 9)** working ONLY inside `{wt_c}`.

HARD RULES:
- Edit ONLY:
  * `{wt_c}/CHANGELOG.md`
  * `{wt_c}/docs/ROADMAP.md`
  * `{wt_c}/crates/aion-mcp/src/idioms.rs`
- FORBIDDEN: Do NOT run `cargo`, `rustc`, `clang++`, `esbmc`, `nvcc`, or `slangc` inside the worktree!
- Keep `docs/ROADMAP.md <= 120` lines. Zero `unsafe`, zero warnings.

SPECIFIC DELIVERABLES:
1. `{wt_c}/crates/aion-mcp/src/idioms.rs`:
   - Add verified entries for Wave 9 empirical measurements (and update existing unit test counts cleanly!):
     * `lz4.decompress_block_simd_v2_json` (`znver4`, `2480.5`, `MB/s`, `Tier2FuzzSanitized`, `64 KiB json_text corpus median-of-7, memcpy vload/vstore + 8B/4B paths`)
     * `iree.linear_scale_4xf32` (`llvm-cpu-local-task`, `27.708`, `us`, `Tier2FuzzSanitized`, `IREE 3.15.0 VMFB 10501B, max_abs_err=0.0`)
2. `{wt_c}/CHANGELOG.md` & `{wt_c}/docs/ROADMAP.md`:
   - Concisely add Wave 8 (`a30fdf8`) and Wave 9 (`9d8f5e7`) results:
     * Wave 8: `libhwloc.so.15` + Rust sysfs (`24c / 4 CCDs / 32K L1d / 1M L2 / 32M L3`), `mix.rs` `O_NOFOLLOW` + `deny_unknown_fields`, `wave3_simd_gpu.aion` `fmt_clean` (`4/4`), `llguidance 1.11.0` live `LLMatcher` **`2.442 µs/token`** (`p99 13.841 µs`), realistic 4-payload LZ4 corpus baseline.
     * Wave 9: `std::memcpy` `vload`/`vstore` + `src_len==0` (`-1`) + 8B/4B LZ4 fast path (`repetitive_log` **`4,005.5 MB/s`**, `json_text` **`2,480.5 MB/s`**, `mixed_telemetry` **`2,511.1 MB/s`**, `incompressible` **`18,193.2 MB/s`**, ASan/UBSan **`7,808.8 MB/s`** = **`10.1×`** speedup, `big_clen=338` **`12,622.7 MB/s`** = `93.1%` of `liblz4`); `-ffp-contract=off` ARM64 QEMU **0-ULP bit-exact** parity; `llvm-mca` real 614-line LZ4 body (`IPC 2.18`); `libzstd 1.5.5` import (`12/66`, live round-trip); `IREE 3.15.0` mini-model (`257.2 ms` compile, `27.7 µs` exec, `max_abs_err 0.0`).

Read those 3 files first. Call `finish` when done."""

phase("2. Parallel Worktree Authoring (3 Isolated Authors)")
res_a, res_b, res_c = await parallel(
    [
        ("Author A: header_import void* support", AUTHOR_A_PROMPT),
        ("Author B: Copy-and-Patch + AoSoA hotswap", AUTHOR_B_PROMPT),
        ("Author C: Wave 9 docs & idioms sync", AUTHOR_C_PROMPT),
    ],
    lambda item: agent(item[1], schema=AUTHOR_SCHEMA, role=item[0], model="inherit"),
)
log("Author A:", json.dumps(res_a))
log("Author B:", json.dumps(res_b))
log("Author C:", json.dumps(res_c))

phase("3. Export Patches & Stateless Preflight")
p_a, len_a = export_patch(wt_a, "wave10_zstd_voidptr")
p_b, len_b = export_patch(wt_b, "wave10_runtime_v04_v05")
p_c, len_c = export_patch(wt_c, "wave10_docs_idioms")
log(f"Patches: zstd_voidptr={len_a}B, runtime_v04_v05={len_b}B, docs_idioms={len_c}B")

for label, ppath, wt in [
    ("wave10_zstd_voidptr", p_a, wt_a),
    ("wave10_runtime_v04_v05", p_b, wt_b),
    ("wave10_docs_idioms", p_c, wt_c),
]:
    pf = check_patch_file(ppath, wt, phase="phase_b", allow_contract_change=False)
    log(f"Preflight {label}: {json.dumps(pf)}")
    if not pf.get("ok", True):
        raise RuntimeError(f"Preflight failed for {label}: {pf}")

phase("4. Parallel Read-Only Post-Impl Diff Critics")
CRITIC_TMPL = """You are a **Post-Impl Diff Critic** auditing patch `{patch}` for Wave 10 (`{scope}`).
Read `{patch}` directly. DO NOT edit any files or run builds!
Check strictly for:
1. Soundness & security: `header_import.rs` maps `void *`/`const void *` ONLY for parameter types (NOT return types or `void **`!); `aion_stencil_baker.c` strictly uses RW -> `mprotect` RX (ZERO `PROT_WRITE | PROT_EXEC` RWX!), verifies `mmap`/`mprotect` errors cleanly, and x86-64 opcodes match `movabs rax, imm64; cmp rdi, rax; setae al; movzx eax, al; ret` (`48 B8 <imm64> 48 39 C7 0F 93 C0 0F B6 C0 C3`); `hotswap.rs` is zero-`unsafe` and preserves bit patterns (`to_bits()`) + epoch drain semantics; zero symlinks/secrets.
2. Likely Rust 2024 compile errors, C17/C++23 `-Werror` issues, or test mismatches.

Return JSON matching `CRITIC_SCHEMA`. Always call `finish`."""

c_a, c_b, c_c = await parallel(
    [
        ("Critic: wave10_zstd_voidptr", p_a, "crates/aion-codegen-cpu/src/header_import.rs"),
        ("Critic: wave10_runtime_v04_v05", p_b, "crates/aion-runtime (stencil baker + hotswap)"),
        ("Critic: wave10_docs_idioms", p_c, "CHANGELOG + ROADMAP + idioms.rs"),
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
    ("zstd_voidptr", wt_a, br_a, c_a, "feat(codegen): Wave 10 map void*/const void* params in header_import.rs (#81)", "merge(wave10): void*/const void* header_import support"),
    ("runtime_v04_v05", wt_b, br_b, c_b, "feat(runtime): Wave 10 Copy-and-Patch RW->RX baker & AoSoA 8->16 hot-swap (#82,#83)", "merge(wave10): Copy-and-Patch baker & AoSoA hot-swap"),
    ("docs_idioms", wt_c, br_c, c_c, "docs(roadmap,idioms): Wave 10 sync through Wave 9 empirical results (#84)", "merge(wave10): Wave 9 docs & idioms sync"),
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
if "zstd_voidptr" in merged:
    cmds.append(("zstd_import", ["/opt/aion-venv/bin/python", "tools/benchmarks/zstd_import_check.py"]))
if "runtime_v04_v05" in merged:
    cmds.append(("stencil_c17", ["clang", "-std=c17", "-O2", "-Wall", "-Wextra", "-Werror", "-I", "crates/aion-runtime/c", "-c", "crates/aion-runtime/c/aion_stencil_baker.c", "-o", "/tmp/aion_stencil_c.o"]))
    cmds.append(("stencil_cpp23", ["clang++", "-std=c++23", "-O2", "-Wall", "-Wextra", "-Werror", "-I", "crates/aion-runtime/c", "-x", "c++", "-c", "crates/aion-runtime/c/aion_stencil_baker.c", "-o", "/tmp/aion_stencil_cpp.o"]))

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
    "critic_verdicts": {"zstd_voidptr": c_a["verdict"], "runtime_v04_v05": c_b["verdict"], "docs_idioms": c_c["verdict"]},
    "blocking": {"zstd_voidptr": c_a["blocking_findings"], "runtime_v04_v05": c_b["blocking_findings"], "docs_idioms": c_c["blocking_findings"]},
    "steps": steps,
}, indent=2))
