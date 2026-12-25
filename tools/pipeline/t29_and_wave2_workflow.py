#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Autonomous Phase-A Wave 2 `run_workflow` script:
  1. T29 (#29): Deep Syntax Safety, Control Flow (`return`/`break`/`continue`/`?`),
     Loop Invariants, `const`/Newtypes, Boot `@gate`, CPU/GPU/NPU `@route`/`@variant`,
     Copy-and-Patch `const_slot`, Disk Transcoders & Upgradability Research (up to 5 rounds,
     4-specialist critics, live `llguidance` + `rustc` + `ESBMC` tests).
  2. Unblocked child specs dynamically from Vikunja: #21 (`SPEC-STENCIL-FMT`),
     #22 (`SPEC-ARM64-SVE2`), #23 (`SPEC-GPU-HYBRID`) (adaptive 1x->4x critic loop).
  3. T28 (#28 / `RFC-011`, `semver:major`): Converge unified `C1t_cc` + `B2`/`B2-obj` +
     `Tuple-CBOR` + `ByteLit` + T29 safety constructs amendment, halting cleanly at
     `ai:ready-for-review` for human `/approve` from `kuncarous`.

Uses `model="inherit"` everywhere, dynamic Vikunja querying, automatic child-card spawning
for genuine newly discovered gaps, and deterministic 0-token Python commits.
"""

import difflib
import json
import sys
from pathlib import Path

REPO_ROOT = Path(WORKSPACES[0]) if WORKSPACES else Path("/workspace/aion")
PIPELINE_DIR = REPO_ROOT / "tools" / "pipeline"
if str(PIPELINE_DIR) not in sys.path:
    sys.path.insert(0, str(PIPELINE_DIR))

from aion_loop import (  # noqa: E402
    commit_phase_a_synthesis,
    compute_queues,
    extract_doc_path,
    extract_task_key,
    fetch_aion_tasks,
    hydrate_spec_context,
    load_manifest,
    spawn_child_card,
    sync_lang_index,
)
from vikunja_client import VikunjaClient, VikunjaError  # noqa: E402

MAX_ROUNDS = int(args.get("max_rounds", 5))
CONFIDENCE_FLOOR = float(args.get("confidence_floor", 0.90))
MAX_SECONDS = int(args.get("max_seconds", 3600))
ALLOW_GIT_PUSH = bool(args.get("allow_git_push", False))

AUTHOR_SCHEMA = {
    "type": "object",
    "properties": {
        "doc_path": {"type": "string"},
        "line_count": {"type": "integer"},
        "summary_bullets": {"type": "array", "items": {"type": "string"}},
        "live_checks_run": {"type": "array", "items": {"type": "string"}},
        "spawn_child_cards": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "title": {"type": "string"},
                    "doc_path": {"type": "string"},
                    "pipeline": {"type": "string"},
                    "semver": {"type": "string"},
                    "summary": {"type": "string"},
                    "blocking_task_id": {"type": ["integer", "null"]},
                },
                "required": ["title", "doc_path", "summary"],
            },
        },
    },
    "required": ["doc_path", "line_count", "summary_bullets", "live_checks_run"],
}

CRITIC_SCHEMA = {
    "type": "object",
    "properties": {
        "verdict": {"type": "string", "enum": ["PASS", "FAIL"]},
        "confidence": {"type": "number"},
        "escalate_to_4x": {"type": "boolean"},
        "blocking_findings": {"type": "array", "items": {"type": "string"}},
        "missing_cases": {"type": "array", "items": {"type": "string"}},
        "non_blocking_notes": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["verdict", "confidence", "blocking_findings"],
}

FOUR_CRITICS = {
    "Soundness, Control Flow & Proofs": (
        "CRITIC 1 — Language Soundness, Control-Flow Safety & Verification Calculus:\n"
        "1. Audit `return` vs tail expression, early exits, `?` propagation, `break`/`continue`, and `while`/loop termination: "
        "verify single-exit lowering for `ESBMC` (`__ESBMC_ensures`), shadow `rustc` borrow/drop order, SIMT/GPU uniformity "
        "(no `return`/`break` divergence inside `ForLanes`), and ZERO unproved `[[assume]]` on Tier-2 nodes.\n"
        "2. Verify shadowing, uninitialized bindings, implicit casts, signed overflow, NaN/`-0.0`, and effect escalation "
        "cannot silently bypass contracts or `contract_hash`/`oracle_hash`.\n"
        "3. Verify live evidence (`ESBMC`/`rustc`/`llguidance`) matches claims verbatim."
    ),
    "AI Ergonomics, Readability & Diagnostics": (
        "CRITIC 2 — AI-First Ergonomics, Readability & Token/Diagnostic Discipline:\n"
        "1. Verify every construct genuinely helps AI agents write FEWER bugs and recover faster (e.g., guard clauses vs "
        "8-level nested `if/else`, explicit `return` clarity, unambiguous delimiters, zero significant whitespace/tabs).\n"
        "2. Verify compact `<=250 B` Contract 9 JSON repair diagnostics and exact idempotency `format(parse(x)) == x`.\n"
        "3. Verify `C1t_cc` pretty-canonical git-merge properties and `B2`/`B2-obj` JSON-Schema codec parity."
    ),
    "Silicon Gating, Routing & Cross-DLL ABI": (
        "CRITIC 3 — Hardware Gating, CPU/GPU/NPU Routing, Disk Transcoders & Cross-DLL ABI:\n"
        "1. Verify zero mid-loop ISA/vendor branches inside whole-path capsules, explicit `@gate` / Copy-and-Patch `const_slot` "
        "immutability (`PROT_READ|PROT_EXEC` / HVCI fallback), and clean CPU/GPU/NPU `@route` + `@variant` + `@oracle` syntax.\n"
        "2. Verify WSL2 silicon realism (`llvm-mca -mcpu=znver4`, `spirv-val`, `nvcc -ccbin /usr/bin/g++-13 -arch=sm_120`, "
        "`AION_CUDA_TEST_MEM_CAP_MB=1536`, no native Vulkan claim).\n"
        "3. Verify Contract 11 cross-DLL isolation (`AionAbiV1`, `AionDropFn`, CRT safety, `MXCSR`/`VZEROUPPER`)."
    ),
    "Security, Evolution, DoS & DAG Decomposition": (
        "CRITIC 4 — Security Bounds, Epoch Upgradability & Decomposition:\n"
        "1. Verify DoS caps (`depth<=64`, `tokens<=2048`, `line<=32KiB`, `unroll<=16`, loop-bound caps, `prlimit 8GiB/300ms`, "
        "no symlinks/hardlinks, no secret leaks).\n"
        "2. Verify clean `@epoch` / `@deprecated` / `@migrate` / `AutoUpgrade` / 4-slot `ext` rules so old code stays compatible "
        "and automatically inherits new hardware targets.\n"
        "3. Verify doc stays strictly `<= 300` lines and spawns child tasks rather than bloating or hand-waving subsystems."
    ),
}
COMBINED_4X = "\n\n".join(FOUR_CRITICS.values())


def _round_diff(doc_rel: str, prev_text: str) -> tuple[str, str]:
    p = REPO_ROOT / doc_rel
    cur = p.read_text(encoding="utf-8") if p.is_file() else ""
    if not prev_text:
        return cur[:20000], cur
    diff = "".join(
        difflib.unified_diff(
            prev_text.splitlines(keepends=True),
            cur.splitlines(keepends=True),
            fromfile=f"a/{doc_rel}",
            tofile=f"b/{doc_rel}",
            n=2,
        )
    )
    return (diff[:20000] if diff.strip() else "(no textual changes)"), cur


async def converge_card(client, manifest, task_id: int, extra_brief: str, force_4x: bool = True, max_rounds: int = 5) -> dict:
    tasks = fetch_aion_tasks(client, manifest)
    task = tasks[task_id]
    key = extract_task_key(task["title"]) or f"#{task_id}"
    doc_rel = extract_doc_path(task, manifest)
    if not doc_rel:
        raise RuntimeError(f"Task #{task_id} has no canonical docs/*.md path")

    try:
        client.move_task_to_bucket(
            int(manifest["project_id"]),
            int(manifest["kanban_view_id"]),
            task_id,
            int(manifest["buckets"]["Spec Loop (Critic)"]),
        )
    except VikunjaError:
        pass

    ctx_bundle = hydrate_spec_context(client, manifest, task_id, tasks)
    phase(f"{key} (#{task_id}) Author Round 1")
    author_res = await agent(
        f"You are AION's Principal Language Architect authoring {key} (Task #{task_id}).\n"
        f"Task: {task['title']}\n"
        f"Target canonical file: `{REPO_ROOT / doc_rel}`\n"
        f"Context bundle: `{ctx_bundle}`\n\n"
        f"{extra_brief}\n\n"
        f"HARD RULES:\n"
        f"- Modify ONLY `{doc_rel}` inside `{REPO_ROOT}`. Put temporary scripts in `/tmp`.\n"
        f"- Keep `{doc_rel}` strictly `<= 300` lines (target 240–292 dense, complete lines; zero `TBD`/`...` placeholders).\n"
        f"- Do NOT commit to git (Python commits after critics PASS).\n"
        f"- Emit genuinely needed follow-up gaps in `spawn_child_cards` (with concise `pipeline`, `semver`, `doc_path`).\n"
        f"- ALWAYS call your `finish` tool with the required JSON result.",
        schema=AUTHOR_SCHEMA,
        role=f"Author {key}",
        type_name="self",
        model="inherit",
    )
    log(f"[{key}] Draft: {author_res.get('line_count')} lines, checks={len(author_res.get('live_checks_run', []))}")

    critics = {}
    use_4x = force_4x
    passed = False
    final_conf = 0.0
    prev_text = ""

    def _spawn(four: bool):
        if four:
            for cname, chk in FOUR_CRITICS.items():
                if cname not in critics:
                    critics[cname] = agent(
                        f"You are AION Specialist Critic ({cname}). Read `{REPO_ROOT / doc_rel}` and `{ctx_bundle}`.\n\n"
                        f"{chk}\n\n"
                        f"Return PASS ONLY if zero blocking issues remain and confidence >= {CONFIDENCE_FLOOR}. Always call `finish`.",
                        schema=CRITIC_SCHEMA,
                        role=f"Critic {key}: {cname}",
                        type_name="research",
                        model="inherit",
                    )
        else:
            critics["Combined 4x"] = agent(
                f"You are AION Adaptive Leaf Critic carrying ALL 4 checklists verbatim. Read `{REPO_ROOT / doc_rel}` and `{ctx_bundle}`.\n\n"
                f"{COMBINED_4X}\n\n"
                f"Set `escalate_to_4x: true` if multi-domain soundness/ABI risk warrants the 4-specialist panel. "
                f"Return PASS ONLY if zero blocking issues remain and confidence >= {CONFIDENCE_FLOOR}. Always call `finish`.",
                schema=CRITIC_SCHEMA,
                role=f"Leaf Critic {key}",
                type_name="research",
                model="inherit",
            )

    try:
        _spawn(use_4x)
        for rnd in range(1, max_rounds + 1):
            phase(f"{key} Critic Round {rnd}/{max_rounds}")
            if rnd == 1:
                p_doc = REPO_ROOT / doc_rel
                prev_text = p_doc.read_text(encoding="utf-8") if p_doc.is_file() else ""
                turn_msg = f"Perform Round 1 exhaustive review of `{REPO_ROOT / doc_rel}`."
            else:
                diff_txt, prev_text = _round_diff(doc_rel, prev_text)
                turn_msg = (
                    f"Round {rnd} revision diff for `{doc_rel}`:\n```diff\n{diff_txt}\n```\n"
                    f"Verify ALL prior blocking findings & missing cases are resolved with zero regressions."
                )

            items = list(critics.items())
            results = await parallel(items, lambda it: it[1](turn_msg, CRITIC_SCHEMA))
            blockers = []
            min_conf = 1.0
            escalate = False
            for (cname, _), res in zip(items, results):
                v = res.get("verdict", "FAIL")
                conf = float(res.get("confidence", 0.0))
                min_conf = min(min_conf, conf)
                if res.get("escalate_to_4x"):
                    escalate = True
                bf = res.get("blocking_findings") or []
                mc = res.get("missing_cases") or []
                log(f"[{key}] R{rnd} {cname}: {v} (conf={conf:.2f}, blockers={len(bf)}, missing={len(mc)})")
                if v != "PASS" or conf < CONFIDENCE_FLOOR:
                    for x in bf:
                        blockers.append(f"[{cname}] {x}")
                    for x in mc:
                        blockers.append(f"[{cname} MISSING] {x}")
                    if not bf and not mc:
                        blockers.append(f"[{cname}] {v} (conf={conf:.2f})")

            if (not use_4x) and (blockers or escalate):
                log(f"[{key}] Escalating from 1x leaf critic to 4-specialist stateful panel.")
                for h in list(critics.values()):
                    del h
                critics.clear()
                use_4x = True
                _spawn(True)

            if not blockers:
                passed = True
                final_conf = min_conf
                break

            if rnd < max_rounds:
                phase(f"{key} Revise Round {rnd + 1}")
                author_res = await agent(
                    f"Revise `{REPO_ROOT / doc_rel}` for {key} (Round {rnd} -> {rnd + 1}) resolving EVERY item below.\n"
                    f"Issues:\n" + "\n".join(f"- {b}" for b in blockers) + "\n\n"
                    f"Re-run any live checks in `/tmp` if claims/code changed. Keep `{doc_rel}` <= 300 lines. "
                    f"Do NOT commit to git. Always call `finish`.",
                    schema=AUTHOR_SCHEMA,
                    role=f"Reviser {key} R{rnd + 1}",
                    type_name="self",
                    model="inherit",
                )
    finally:
        for cname in list(critics.keys()):
            h = critics.pop(cname)
            del h

    # Spawn genuine follow-up cards discovered by the author
    spawned_ids = []
    for sc in author_res.get("spawn_child_cards") or []:
        pipe = sc.get("pipeline", "pipeline:research")
        if not pipe.startswith("pipeline:"):
            pipe = f"pipeline:{pipe}"
        sv = sc.get("semver", "semver:minor")
        if not sv.startswith("semver:"):
            sv = f"semver:{sv}"
        cid = spawn_child_card(
            client,
            manifest,
            parent_task_id=task_id,
            blocking_task_id=sc.get("blocking_task_id"),
            title=sc["title"],
            doc_path=sc["doc_path"],
            summary_html=sc["summary"],
            pipeline_label=pipe,
            semver_label=sv,
            extra_labels=["milestone:v0.1", "area:syntax", "area:runtime"],
        )
        spawned_ids.append(cid)
        log(f"[{key}] Spawned child card #{cid}: {sc['title']}")

    if not passed:
        return {"key": key, "task_id": task_id, "converged": False, "spawned_ids": spawned_ids}

    synth = commit_phase_a_synthesis(
        client,
        manifest,
        task_id,
        bullet_summary=author_res.get("summary_bullets") or [f"Converged {doc_rel}"],
        spawned_ids=spawned_ids,
        critic_confidence=final_conf,
        allow_git_push=ALLOW_GIT_PUSH,
    )
    synth["converged"] = True
    synth["line_count"] = author_res.get("line_count")
    synth["spawned_ids"] = spawned_ids
    return synth


T29_BRIEF = """
Perform an EXHAUSTIVE, AI-FIRST SAFETY & COMPLETENESS AUDIT of the entire AION language syntax (`C1t_cc` braced `.aion` + `B2`/`B2-obj` MCP codec) covering EVERY question the user asked plus every hidden blind spot:

1. **Explicit `return` vs Implicit Tail Expression (User's direct question!):**
   - Analyze deeply: implicit tail expressions alone vs explicit `return` vs hybrid (tail allowed for pure 1-expr blocks + explicit `return` for early exits/guard clauses inside `FnNode`!).
   - Compare on: LLM bug rate (accidentally returning `unit` / wrong branch value), `ESBMC` single-exit CFG lowering (`__ESBMC_ensures` proof placement!), shadow `rustc` drop/borrow order across `:epoch-arena`/`:ring-dma`, token count, readability, and **SIMT/GPU prohibition** (early `return` inside `ForLanes` MUST be forbidden or lane-masked!).
   - Make an unambiguous normative verdict with exact grammar + semantics!
2. **Complete Control Flow & Error Propagation:**
   - `?` / `try` early-exit sugar for `Result<T, E>` & `Option<T>` (desugars deterministically to `Match` + `return Err(e)`!).
   - `break` / `continue` inside `ForRange` (strictly forbidden or masked inside `ForLanes`!).
   - Bounded `while` / `loop` vs `ForRange` only: decide cleanly — if allowed, require mandatory `@max_iters(N)` / `@decreases(expr)` for guaranteed termination & `ESBMC` bounded unrolling!
   - `@invariant(expr)` & `@decreases(expr)` loop annotations for `ESBMC` inductive proofs.
   - `assert(expr)` / `unreachable()` semantics (Tier-1 proved elision vs Tier-2 `__builtin_trap()`).
3. **Missing Declarations & Type-Safety Constructs:**
   - Module-level **`const`** / lookup tables (SIMD shuffle masks, physics constants, CRC tables — currently missing!).
   - **Newtypes / units** (`type Meters = f32;`) preventing unit-confusion bugs with zero runtime cost.
   - **Multiple return values** (`outputs` len == 1 vs named `Struct` vs tuple).
   - **Variable shadowing law** (forbid silent shadowing vs explicit `rebind`), **uninitialized variables** (MUST be forbidden — definite assignment law!).
   - **Checked/wrapping/saturating arithmetic** syntax (`a + b` defaults to trap; explicit `alu::add_wrap`, `alu::add_sat`).
   - **Short-circuit (`&&`, `||`) vs eager bitwise/branchless `select`**.
4. **First-Class Boot-Gate, CPU/GPU/NPU Routing, Disk Transcoding & Upgradability Syntax:**
   - **Startup `@gate` & `const_slot`** syntax (Copy-and-Patch immediate hardware constants calibrated at boot — L3 size, GPU crossover `N`, HugePage arena base — sealed `PROT_READ|PROT_EXEC` with HVCI fallback).
   - **Explicit CPU/GPU/NPU `@route` + `@variant` + `@oracle` + `:policy` split ratios** (branchless pre-split pipeline entries, `ColdDisk`/`HostAoSoA`/`UnifiedShared`/`DeviceVRAM` residency tags, `gpu_queue_saturated()` spillback, `AION_CUDA_TEST_MEM_CAP_MB=1536`).
   - **`storage` disk layout + zero-copy `transcode`** syntax (`fp16`/`i16`/endianness/bitfields -> ISA `AoSoA` tiles or pinned DMA rings).
   - **Upgradability & Evergreen Evolution syntax:** `@epoch`, `@deprecated(since, replace_with, msg)`, `@migrate(from_epoch)` (stateful hot-swap `AoSoA 8->16` migrator!), and 4-slot `ext` rules.
5. **LIVE Verification in `/tmp/research_t29_verify.py`:**
   - Test at least (a) `ESBMC` (`prlimit --as=8589934592`, `300ms` timeout) verifying single-exit normalized `return` + `Result` `?` + `@invariant` loop check vs multi-return naive C++, (b) `rustc --emit=metadata` shadow borrow check on early `return` with `:epoch-arena` slice lifetime, and (c) `llguidance 1.11.0` compiling a grammar snippet with `return`/`?`/`break`/`const`/`@route`/`@gate`/`@invariant` with ZERO ambiguity!
6. Emit `spawn_child_cards` for any newly discovered subsystem that deserves its own focused RFC/spec (e.g., `const` tables, unit newtypes, `@migrate` syntax).
"""

STENCIL_BRIEF = """
Specify the complete Copy-and-Patch binary relocation descriptor format & HVCI/W^X fallback for AION (`SPEC-STENCIL-FMT`).
Read `docs/brainstorms/01_silicon_variants_and_residency.md` and `docs/00_MASTER_CONTRACTS.md` (Contracts 7, 10, 11).
Cover: exact `#[repr(C)]` `AionRelocEntry` layout (`imm32`/`imm64`/`rip_rel32` masks, offset bounds, alignment), ELF/PE section placement (`.aion.stencil`, `.aion.reloc`), `BLAKE3` stencil digest verification BEFORE patching, `mprotect(PROT_READ|PROT_EXEC)` / `VirtualProtect(PAGE_EXECUTE_READ)` sealing, `icache` flush (`__builtin___clear_cache` / `FlushInstructionCache`), **Windows HVCI / Apple hardened-runtime read-only fallback** (`.rodata` calibrated struct pointer with zero dynamic code-page patching!), and unit/fuzz test plan.
"""

SVE2_BRIEF = """
Brainstorm & specify the scalable-vector ARM64 SVE2/SME2 backend & `AoSoA-V` tile strategy (`SPEC-ARM64-SVE2`).
Read `docs/brainstorms/01_silicon_variants_and_residency.md` and `docs/specs/SPEC-001_complete_ast_nodes_and_op_catalog.md`.
Cover: runtime `VL` (`128..2048`-bit via `cntb`/`svcntw`), predicate-register (`p0..p7`) tail handling with zero peel loop, `AoSoA-V` runtime-stride tile layout vs fixed `AoSoA-4` (`NEON`), ABI/ACLS compatibility (`svfloat32_t` sizeless types NEVER crossing `AionAbiV1` DLL boundaries!), `qemu-aarch64` testing strategy in this x86-64 container, SME2 streaming mode transition guards, and spawn follow-up RFC card if needed.
"""

HYBRID_BRIEF = """
Brainstorm & specify overlapping CPU `AVX-512` + CUDA `sm_120` work partitioning over `Ring-DMA` (`SPEC-GPU-HYBRID`).
Read `docs/brainstorms/01_silicon_variants_and_residency.md` and `docs/00_MASTER_CONTRACTS.md` (Contracts 4, 8, 11).
Cover: 3-stage page-locked pinned `:ring-dma` pipeline (`Stage N` Disk/Host → `Stage N-1` CUDA `sm_120` → `Stage N-2` Zen 4 `AVX-512` CCD workers), dynamic split ratio (`:gpu-ratio` / `:cpu-simd-ratio`), atomic work-stealing chunk boundaries (zero double-processing, zero overlap races under `TSan`), `cudaEvent` + host epoch fence synchronization, **`AION_CUDA_TEST_MEM_CAP_MB=1536` coexistence cap** for RTX 5090 alongside `muse-glimmer-vision`, `gpu_queue_saturated()` hysteresis preventing frame oscillation, and deterministic equivalence against `:scalar-oracle`.
"""

RFC011_BRIEF = """
Draft formal `semver:major` amendment `RFC-011` uniting `T27` (`docs/research/03_canonical_braced_and_tuple_codec.md`) and `T29` (`docs/research/04_syntax_safety_and_missing_constructs.md`)!
Read BOTH `T27` and `T29` docs carefully before writing.
Specify normatively:
1. Primary on-disk canonical format: `C1t_cc` pretty-canonical braced `.aion` (explicit attrs, 1 attr/line, 1 stmt/line, mandatory `,\n` on multiline `struct`/`storage`/`enum`/`match`, zero tabs, balanced `{}[]()`, universal `::`, `ByteLit`).
2. Compact wire/MCP formats: `C2t_cc`, `B2`/`B2-obj` `json_schema` (post-parse canonical string validation in `aion-ir`), and typed `Tuple-CBOR` (`.aib`).
3. Every winning safety/control-flow/routing/gate/upgrade construct adopted from `T29` (explicit `return` vs tail law, `?`, `break`/`continue`, `@invariant`/`@decreases`, `const`, newtypes, shadowing/uninit bans, `@route`/`@gate`/`const_slot`/`@migrate`).
4. Explicit Epoch decision (pre-freeze Epoch 1 redefinition vs Epoch 2 bump + `AutoUpgrade`), `semver:major` migration checklist across `00_MASTER_CONTRACTS`, `RFC-001`, `RFC-010`, `SPEC-001`, `SPEC-002`, and live verification plan.
"""


async def main_workflow(scope):
    phase("Init Autonomous Wave 2")
    manifest = load_manifest()
    client = VikunjaClient()
    tasks = fetch_aion_tasks(client, manifest)
    sync_lang_index(tasks, manifest)
    out = {"results": [], "tokens_used": {}}

    # 1. Run T29 first (blocks #28)
    out["results"].append(
        await converge_card(client, manifest, 29, T29_BRIEF, force_4x=True, max_rounds=MAX_ROUNDS)
    )

    # 2. Run #21, #22, #23 sequentially (max_parallel_design=1 keeps API quotas happy!)
    for tid, brief in [
        (21, STENCIL_BRIEF),
        (22, SVE2_BRIEF),
        (23, HYBRID_BRIEF),
    ]:
        tasks = fetch_aion_tasks(client, manifest)
        if "spec:green" not in {l["title"] for l in (tasks.get(tid, {}).get("labels") or [])}:
            out["results"].append(
                await converge_card(client, manifest, tid, brief, force_4x=False, max_rounds=4)
            )

    # 3. Check if #28 (RFC-011, semver:major) is now unblocked -> converge & HARD-STOP for /approve!
    tasks = fetch_aion_tasks(client, manifest)
    q = compute_queues(client, manifest, tasks)
    if any(c["id"] == 28 for c in q["phase_a_ready"]):
        out["results"].append(
            await converge_card(client, manifest, 28, RFC011_BRIEF, force_4x=True, max_rounds=MAX_ROUNDS)
        )

    # 4. Final index sync & queue report
    tasks = fetch_aion_tasks(client, manifest)
    sync_lang_index(tasks, manifest)
    out["final_queues"] = {
        "spec_green_ids": compute_queues(client, manifest, tasks)["spec_green_ids"],
        "awaiting_human": [
            (c["key"], c["id"]) for c in compute_queues(client, manifest, tasks)["phase_a_awaiting_human"]
        ],
        "phase_a_ready": [
            (c["key"], c["id"]) for c in compute_queues(client, manifest, tasks)["phase_a_ready"]
        ],
    }
    out["tokens_used"] = tokens_used(scope)
    return out


try:
    result = await with_budget(main_workflow, max_seconds=MAX_SECONDS, max_agents=48)
except BudgetExceeded as exc:
    log("Budget exceeded:", exc)
    result = {"budget_exceeded": str(exc)}

print(json.dumps(result, indent=2))
