#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Native Antigravity `run_workflow` script for Project AION.

Executes the complete Two-Macro-Phase Autonomous Workflow (SPEC_CONVERGENCE ->
BOTTOM_UP_IMPLEMENTATION) using `model="inherit"` everywhere and all 6 proven
anti-429 token optimizations:
  1. Stateful critic handles across R1 -> R2+ rounds (compact git diff follow-ups, `del` in finally).
  2. `type_name="research"` for strictly read-only local-file critics.
  3. Pre-hydrated spec context bundles (`/tmp/aion_spec_ctx/task_<id>.md`).
  4. Deterministic 0-token Python Phase-A commit synthesis + raw-HTML Vikunja updates.
  5. Adaptive leaf critic fan-out (1 combined critic on narrow single-domain cards, escalating to 4x).
  6. Conservative concurrency (`max_parallel_design=1`, `max_parallel_authors=2`) & `with_budget`.

Args (JSON object passed via `run_workflow(..., Args={...})`):
  - mode: "auto" | "phase_a" | "phase_b" (default: "phase_a")
  - task_keys: optional list of keys like ["T07", "T08", "T09", "T18"]
  - max_cards: max cards to process in this workflow invocation (default: 4)
  - max_rounds: max author->critic revision rounds per card (default: 3)
  - max_parallel_design: concurrent Phase-A cards (default: 1)
  - max_parallel_authors: concurrent Phase-B worktree authors (default: 2)
  - reviser_model: model tier for reviser agents (default: "inherit")
  - allow_git_push: bool (default: False)
  - max_seconds: wall-clock budget for the workflow run (default: 2400)
"""

import difflib
import json
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(WORKSPACES[0]) if WORKSPACES else Path("/workspace/aion")
PIPELINE_DIR = REPO_ROOT / "tools" / "pipeline"
if str(PIPELINE_DIR) not in sys.path:
    sys.path.insert(0, str(PIPELINE_DIR))

from aion_loop import (  # noqa: E402
    BARRIER_PATH,
    WAVE_PATCHES_DIR,
    WORKTREES_ROOT,
    commit_phase_a_synthesis,
    compute_queues,
    extract_doc_path,
    extract_task_key,
    fetch_aion_tasks,
    has_human_approval,
    hydrate_spec_context,
    load_manifest,
    run_coordinated_wave_build,
    spawn_child_card,
    sync_lang_index,
    task_label_titles,
    write_phase_a_barrier,
)
from preflight_patch import check_patch_file  # noqa: E402
from vikunja_client import VikunjaClient, VikunjaError  # noqa: E402

# ---------------------------------------------------------------------------
# Configuration (inherited model everywhere; never hardcode "flash")
# ---------------------------------------------------------------------------
MODE = args.get("mode", "phase_a")
TASK_KEYS_FILTER = set(args.get("task_keys") or [])
MAX_CARDS = int(args.get("max_cards", 4))
MAX_ROUNDS = int(args.get("max_rounds", 3))
MAX_PARALLEL_DESIGN = int(args.get("max_parallel_design", 1))
MAX_PARALLEL_AUTHORS = int(args.get("max_parallel_authors", 2))
REVISER_MODEL = args.get("reviser_model", "inherit")
ALLOW_GIT_PUSH = bool(args.get("allow_git_push", False))
CONFIDENCE_FLOOR = float(args.get("confidence_floor", 0.85))
MAX_SECONDS = int(args.get("max_seconds", 2400))

# ---------------------------------------------------------------------------
# Schemas
# ---------------------------------------------------------------------------
AUTHOR_SCHEMA = {
    "type": "object",
    "properties": {
        "doc_path": {"type": "string"},
        "summary_bullets": {"type": "array", "items": {"type": "string"}},
        "empirical_commands_run": {"type": "array", "items": {"type": "string"}},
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
                },
                "required": ["title", "doc_path", "summary"],
            },
        },
    },
    "required": ["doc_path", "summary_bullets"],
}

CRITIC_SCHEMA = {
    "type": "object",
    "properties": {
        "verdict": {"type": "string", "enum": ["PASS", "FAIL"]},
        "confidence": {"type": "number"},
        "escalate_to_4x": {"type": "boolean"},
        "blocking_findings": {"type": "array", "items": {"type": "string"}},
        "non_blocking_notes": {"type": "array", "items": {"type": "string"}},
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
                },
                "required": ["title", "doc_path", "summary"],
            },
        },
    },
    "required": ["verdict", "confidence", "blocking_findings"],
}

BARRIER_AUDIT_SCHEMA = {
    "type": "object",
    "properties": {
        "passed": {"type": "boolean"},
        "contradictions": {"type": "array", "items": {"type": "string"}},
        "summary": {"type": "string"},
    },
    "required": ["passed", "contradictions", "summary"],
}

# ---------------------------------------------------------------------------
# The 4 Domain-Specialized AION Critic Checklists
# ---------------------------------------------------------------------------
CRITIC_CHECKLISTS = {
    "Soundness & Verification": (
        "CRITIC 1 — Language Soundness, Ownership, Effects & Verification Calculus:\n"
        "1. Proof-gated UB audit: Reject ANY path where Tier-2 `:fuzz-sanitized` emits `[[assume]]` or unproved UB.\n"
        "2. Shadow-Rust fidelity: Verify `rustc --emit=metadata` shadow borrow preserves aliasing/mutability/lifetime "
        "invariants across `:epoch-arena` resets, `:ring-dma` stage handoffs, `Send`/`Sync` fibers, and cross-DLL `AionDropFn`.\n"
        "3. Float & bit-width parity: Verify IEEE-754 `NaN`/`-0.0`/subnormal rules (unless `:fp :reassociative` is proved finite) "
        "and integer overflow traps match across `:scalar-oracle`, `ESBMC`, C++23, Rust, and GPU `:variants`.\n"
        "4. Contract immutability: Verify `:body`, `:variants`, and `:policy` mutations can NEVER alter `contract_hash` or `oracle_hash`."
    ),
    "AI Ergonomics & Diagnostics": (
        "CRITIC 2 — AI-Agent Ergonomics, Token Density & Machine-Repairable Diagnostics:\n"
        "1. Grammar & token compactness: Verify atomic `.ain` projections stay compact (~150-400 BPE tokens) and compile "
        "to a deterministic `llguidance` CFG/JSON-schema mask (<=100us/token).\n"
        "2. Zero C++ error wall leakage: Verify all `clang++`, `rustc`, `ESBMC`, `slangc`, and fuzzer failures normalize "
        "to `<=250`-token JSON `{error_code, node_id, violated_clause_idx, minimal_counterexample_inputs, suggested_ast_repair_op}`.\n"
        "3. Projection determinism: Verify scalar views (`--lang=cpp23|rust`), explicit SIMD/GPU views (`--simd=*`/`--gpu=*`), "
        "and canonical JSONL/CBOR serialization are strictly idempotent (`format(parse(x)) == x`)."
    ),
    "Compiler, Silicon & Cross-DLL ABI": (
        "CRITIC 3 — Compiler Architecture, Silicon Codegen, Disk Layouts & C/C++ Cross-DLL Interop:\n"
        "1. Whole-path capsule purity: Verify zero mid-loop ISA/vendor branches, preserved Win64 `__vectorcall` / Unix `sysv_abi`, "
        "and zero `VZEROUPPER` stalls inside AION-to-AION capsules.\n"
        "2. Data-movement physics: Verify single-pass in-register `:storage-layout` SIMD transcoders, zero-copy lookahead FFI buffers, "
        "and `AION_CUDA_TEST_MEM_CAP_MB=1536` + WSL2 `spirv-val`/`llvm-mca -mcpu=znver4` realism.\n"
        "3. Dynamic library gate & Windows/POSIX multi-version ABI (Contract 11): Verify startup gate library discovery, "
        "`LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR`/`RTLD_LOCAL` multi-version isolation, `PROT_READ` vtables, zero cross-CRT `free()` UB "
        "(caller-arena or `AionDropFn`), `noexcept` SEH/EH trampolines, `MXCSR` hygiene, and epoch-quiescent unload.\n"
        "4. Incremental build budget: Preserve node-level `BLAKE3` caching and `<150ms` `mold` capsule re-linking."
    ),
    "Safety, Solver DoS & Decomposition": (
        "CRITIC 4 — Memory/Input Safety, Solver DoS Resilience & DAG Decomposition:\n"
        "1. Untrusted input & DoS caps: Enforce AST depth <=64, node token cap <=2048, loop unroll <=16, `prlimit` (`8GiB`/`300ms`) "
        "solver isolation, and bounded `CRC32` strictly for static opcode tables (`BLAKE3` everywhere else).\n"
        "2. FFI quarantine & concurrency safety: Verify guard-page arena canaries + `ASan`/`UBSan` around `:effects [ffi.external]` "
        "and race-free flight-recorder/`ring-dma`/CCD fiber structures under `TSan`.\n"
        "3. DAG decomposition & doc bounds: Reject specs exceeding 300 lines (or `_LANG_INDEX.md` >180) or sneaking underspecified "
        "subsystems inline — emit `spawn_child_cards` instead."
    ),
}

COMBINED_CHECKLIST = "\n\n".join(CRITIC_CHECKLISTS.values())


def _round_diff(doc_rel: str, prev_text: str) -> tuple[str, str]:
    p = REPO_ROOT / doc_rel
    cur_text = p.read_text(encoding="utf-8") if p.is_file() else ""
    if not prev_text:
        return cur_text[:18000], cur_text
    diff = "".join(
        difflib.unified_diff(
            prev_text.splitlines(keepends=True),
            cur_text.splitlines(keepends=True),
            fromfile=f"a/{doc_rel}",
            tofile=f"b/{doc_rel}",
            n=2,
        )
    )
    return (diff[:18000] if diff.strip() else "(no textual changes)"), cur_text


async def converge_phase_a_card(client: VikunjaClient, manifest: dict, card: dict) -> dict:
    """Run Macro-Phase A spec authoring + stateful critic loop + 0-token Python commit."""
    tid = int(card["id"])
    key = card["key"]
    doc_rel = card["doc"]
    labels = set(card["labels"])
    is_major_or_rfc = card["semver_major"] or ("pipeline:rfc" in labels)

    # Fast path: human already posted /approve on an awaiting semver:major card
    if card.get("human_approved_ready_to_promote"):
        log(f"[{key}] Human /approve detected from kuncarous — promoting directly to Spec Green.")
        return commit_phase_a_synthesis(
            client,
            manifest,
            tid,
            bullet_summary=["Human /approve verified from kuncarous; promoted to Spec Green (Barrier)."],
            critic_confidence=1.0,
            allow_git_push=ALLOW_GIT_PUSH,
        )

    if not doc_rel:
        raise RuntimeError(f"Task #{tid} ({key}) has no canonical docs/*.md path defined.")

    # Move card into Spec Loop (Critic)
    try:
        client.move_task_to_bucket(
            int(manifest["project_id"]),
            int(manifest["kanban_view_id"]),
            tid,
            int(manifest["buckets"]["Spec Loop (Critic)"]),
        )
    except VikunjaError:
        pass

    ctx_bundle = hydrate_spec_context(client, manifest, tid)
    log(f"[{key}] Hydrated context bundle: {ctx_bundle} ({ctx_bundle.stat().st_size} bytes)")

    # Round 1 authoring (type_name="self" so it can run empirical container tools for research & write the doc)
    author_prompt = (
        f"You are the Lead Specification Author for Project AION ({key} / Task #{tid}).\n"
        f"Task: {card['title']}\n"
        f"Canonical target file to write/update: `{REPO_ROOT / doc_rel}`\n"
        f"Pre-hydrated context bundle to read FIRST: `{ctx_bundle}`\n\n"
        f"HARD RULES:\n"
        f"- Macro-Phase A ONLY: modify ONLY `{doc_rel}` (and `docs/00_MASTER_CONTRACTS.md` only if strictly refining an invariant). "
        f"Do NOT write any runtime crate code, Cargo.toml, or commit to git (Python commits after critics pass).\n"
        f"- Keep `{doc_rel}` crisp, rigorous, engineering-grade, and `<= 285` lines (strictly `<= 300` lines; zero giant code walls).\n"
        f"- For `pipeline:research` tasks (`T07`, `T08`): ACTUALLY RUN real micro-benchmarks in `/opt/aion-venv/bin/python3` "
        f"(`llguidance`, `cbor2`, `blake3`) or `esbmc` + `prlimit` in `/tmp` and record real measured numbers from this container!\n"
        f"- Enforce all 11 Master Contracts AND the approved `RFC-011` (`docs/rfcs/RFC-011_c1t_cc_codec_and_safety_syntax.md`) baseline "
        f"(`C1t_cc` pretty-canonical braced `.aion`, `B2-obj` MCP `json_schema` + post-parse string check, `Tuple-CBOR` `.aib`, `ByteLit`, "
        f"hybrid explicit `return`, `?`, `break`/`continue` banned in `for_lanes`, Contract 11 cross-DLL isolation) "
        f"and WSL2 silicon constraints (`AION_CUDA_TEST_MEM_CAP_MB=1536`, `llvm-mca -mcpu=znver4`, `spirv-val`, `nvcc -ccbin /usr/bin/g++-13 -arch=sm_120`).\n"
        f"- If an underspecified subsystem would bloat the doc past 300 lines, emit it in `spawn_child_cards` instead of inline hacking.\n"
        f"- When done, ALWAYS call your `finish` tool with the required JSON result.\n"
    )
    author_res = await agent(
        author_prompt,
        schema=AUTHOR_SCHEMA,
        role=f"Author {key}",
        type_name="self",
        model="inherit",
    )
    log(f"[{key}] Initial draft authored: {author_res.get('doc_path')} ({len(author_res.get('summary_bullets', []))} bullets)")

    # Instantiate stateful critic handles ONCE per card (type_name="research" strips MCP schemas!)
    use_4x = is_major_or_rfc
    critics: dict[str, object] = {}
    spawned_ids: list[int] = []
    final_confidence = 0.0
    passed = False

    try:
        def _spawn_critics(four_panel: bool) -> None:
            if four_panel:
                for cname, checklist in CRITIC_CHECKLISTS.items():
                    if cname not in critics:
                        critics[cname] = agent(
                            f"You are AION Specialist Critic ({cname}). Read `{ctx_bundle}` and `{REPO_ROOT / doc_rel}`.\n"
                            f"Apply this checklist strictly:\n{checklist}\n"
                            f"Return PASS only if zero blocking issues remain and confidence >= {CONFIDENCE_FLOOR}. Always call your `finish` tool.",
                            schema=CRITIC_SCHEMA,
                            role=f"Critic {key}: {cname}",
                            type_name="research",
                            model="inherit",
                        )
            else:
                critics["Combined 4x Checklist"] = agent(
                    f"You are AION Adaptive Leaf Critic carrying ALL 4 checklists verbatim. Read `{ctx_bundle}` and `{REPO_ROOT / doc_rel}`.\n"
                    f"{COMBINED_CHECKLIST}\n"
                    f"Set `escalate_to_4x: true` if multi-domain soundness/ABI risk requires the full 4-specialist panel.\n"
                    f"Return PASS only if zero blocking issues remain and confidence >= {CONFIDENCE_FLOOR}. Always call your `finish` tool.",
                    schema=CRITIC_SCHEMA,
                    role=f"Leaf Critic {key}",
                    type_name="research",
                    model="inherit",
                )

        _spawn_critics(use_4x)
        prev_doc_text = ""

        for rnd in range(1, MAX_ROUNDS + 1):
            phase(f"{key} Critic Round {rnd}")
            if rnd == 1:
                p_doc = REPO_ROOT / doc_rel
                prev_doc_text = p_doc.read_text(encoding="utf-8") if p_doc.is_file() else ""
                turn_msg = (
                    f"Review `{REPO_ROOT / doc_rel}` against `{ctx_bundle}` and your checklist. "
                    f"Verify line count <= 300, zero contradictions with `00_MASTER_CONTRACTS.md`, and real measurements if research."
                )
            else:
                diff_txt, prev_doc_text = _round_diff(doc_rel, prev_doc_text)
                turn_msg = (
                    f"Round {rnd} revision diff for `{doc_rel}`:\n```diff\n{diff_txt}\n```\n"
                    f"Verify all previous blocking findings are resolved with zero new regressions."
                )

            critic_items = list(critics.items())
            results = await parallel(critic_items, lambda item: item[1](turn_msg, CRITIC_SCHEMA))

            # Collect findings, confidence, escalation, and child cards
            all_blockers: list[str] = []
            min_conf = 1.0
            escalate = False
            for (cname, _), res in zip(critic_items, results):
                verdict = res.get("verdict", "FAIL")
                conf = float(res.get("confidence", 0.0))
                min_conf = min(min_conf, conf)
                if res.get("escalate_to_4x"):
                    escalate = True
                log(f"[{key}] R{rnd} {cname}: {verdict} (conf={conf:.2f}, blockers={len(res.get('blocking_findings', []))})")
                if verdict != "PASS" or conf < CONFIDENCE_FLOOR:
                    for b in res.get("blocking_findings") or [f"{cname} returned {verdict} (conf={conf:.2f})"]:
                        all_blockers.append(f"[{cname}] {b}")
                for sc in res.get("spawn_child_cards") or []:
                    cid = spawn_child_card(
                        client,
                        manifest,
                        parent_task_id=tid,
                        blocking_task_id=tid,
                        title=sc["title"],
                        doc_path=sc["doc_path"],
                        summary_html=sc["summary"],
                        pipeline_label=sc.get("pipeline", "pipeline:rfc"),
                        semver_label=sc.get("semver", "semver:minor"),
                    )
                    spawned_ids.append(cid)
                    log(f"[{key}] Spawned child card #{cid}: {sc['title']}")

            # Adaptive escalation from 1-critic to 4-specialist panel on R1 fail or escalate_to_4x
            if (not use_4x) and (all_blockers or escalate):
                log(f"[{key}] Escalating from 1 combined leaf critic to 4-specialist stateful panel.")
                for handle in list(critics.values()):
                    del handle
                critics.clear()
                use_4x = True
                _spawn_critics(True)

            if not all_blockers:
                passed = True
                final_confidence = min_conf
                break

            if rnd < MAX_ROUNDS:
                reviser_prompt = (
                    f"Revise `{REPO_ROOT / doc_rel}` for {key} (Round {rnd} -> {rnd + 1}) to resolve EVERY blocking finding below.\n"
                    f"Blocking findings:\n" + "\n".join(f"- {b}" for b in all_blockers) + "\n\n"
                    f"Keep `{doc_rel}` <= 300 lines, preserve all 11 Master Contracts, and do NOT run git commit."
                )
                author_res = await agent(
                    reviser_prompt,
                    schema=AUTHOR_SCHEMA,
                    role=f"Reviser {key} R{rnd + 1}",
                    type_name="self",
                    model=REVISER_MODEL,
                )
    finally:
        # Always release stateful critic handles
        for cname in list(critics.keys()):
            h = critics.pop(cname)
            del h

    # Also spawn any child cards requested by author
    for sc in author_res.get("spawn_child_cards") or []:
        cid = spawn_child_card(
            client,
            manifest,
            parent_task_id=tid,
            blocking_task_id=None,
            title=sc["title"],
            doc_path=sc["doc_path"],
            summary_html=sc["summary"],
            pipeline_label=sc.get("pipeline", "pipeline:rfc"),
            semver_label=sc.get("semver", "semver:minor"),
        )
        spawned_ids.append(cid)

    if not passed:
        log(f"[{key}] FAILED to converge within {MAX_ROUNDS} rounds; leaving in Spec Loop for follow-up.")
        return {"task_id": tid, "key": key, "converged": False, "spawned_ids": spawned_ids}

    # Deterministic 0-token Python Phase-A commit synthesis & Vikunja transition
    synth = commit_phase_a_synthesis(
        client,
        manifest,
        tid,
        bullet_summary=author_res.get("summary_bullets") or [f"Converged {doc_rel}"],
        spawned_ids=spawned_ids,
        critic_confidence=final_confidence,
        allow_git_push=ALLOW_GIT_PUSH,
    )
    synth["converged"] = True
    synth["spawned_ids"] = spawned_ids
    log(f"[{key}] Synthesized cleanly: {json.dumps(synth)}")
    return synth


async def run_phase_b_wave(client: VikunjaClient, manifest: dict, ready_cards: list[dict]) -> dict:
    """Macro-Phase B: isolated ext4 worktrees -> preflight -> diff critics -> merge -> single wave build."""
    WAVE_PATCHES_DIR.mkdir(parents=True, exist_ok=True)
    WORKTREES_ROOT.mkdir(parents=True, exist_ok=True)
    batch = ready_cards[:MAX_PARALLEL_AUTHORS]

    async def _author_leaf(card: dict) -> dict:
        tid = int(card["id"])
        key = card["key"]
        wt = WORKTREES_ROOT / f"task_{tid}"
        patch_path = WAVE_PATCHES_DIR / f"task_{tid}.patch"
        if wt.exists():
            subprocess.run(["git", "-C", str(REPO_ROOT), "worktree", "remove", "--force", str(wt)], shell=False)
        subprocess.run(
            ["git", "-C", str(REPO_ROOT), "worktree", "add", "--detach", str(wt), "HEAD"],
            check=True,
            shell=False,
        )
        try:
            res = await agent(
                f"Implement leaf task {key} (#{tid}: {card['title']}) strictly inside worktree `{wt}`.\n"
                f"HARD RULES:\n"
                f"- NEVER run `cargo build`, `cargo test`, `cmake`, `esbmc`, `nvcc`, or background servers inside `{wt}`!\n"
                f"- NEVER create symlinks or hardlinks.\n"
                f"- NEVER modify locked `contract_hash` or `oracle_hash` on existing `.ain`/`.aic` nodes.\n"
                f"- Include `// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception` in every new source file.\n"
                f"- Return concise summary bullets of implemented files.",
                schema=AUTHOR_SCHEMA,
                role=f"Impl Author {key}",
                type_name="self",
                model="inherit",
            )
            # Include newly created files via intent-to-add before exporting binary patch
            subprocess.run(["git", "-C", str(wt), "add", "-N", "."], check=True, shell=False)
            diff_proc = subprocess.run(
                ["git", "-C", str(wt), "diff", "--binary", "HEAD"],
                capture_output=True,
                check=True,
                shell=False,
            )
            patch_path.write_bytes(diff_proc.stdout)
            pf = check_patch_file(
                patch_path,
                wt,
                phase="phase_b",
                allow_contract_change=("pipeline:rfc" in set(card["labels"])),
            )
            return {"card": card, "patch": str(patch_path), "preflight": pf, "summary": res}
        finally:
            subprocess.run(["git", "-C", str(REPO_ROOT), "worktree", "remove", "--force", str(wt)], shell=False)

    authored = await parallel(batch, _author_leaf)
    preflight_ok = [a for a in authored if a["preflight"]["ok"]]
    if not preflight_ok:
        return {"ok": False, "authored": authored}

    # Parallel read-only Post-Impl Diff Critics before merging
    phase("Post-Impl Diff Critics")
    diff_reviews = await parallel(
        preflight_ok,
        lambda item: agent(
            f"Read-only Post-Impl Diff Critic for {item['card']['key']} (#{item['card']['id']}).\n"
            f"Inspect patch `{item['patch']}` against `{REPO_ROOT / 'docs/00_MASTER_CONTRACTS.md'}` and ALL 4 checklists:\n"
            f"{COMBINED_CHECKLIST}\n"
            f"Return PASS only if sound, contract-intact, safe, and confidence >= {CONFIDENCE_FLOOR}.",
            schema=CRITIC_SCHEMA,
            role=f"Diff Critic {item['card']['key']}",
            type_name="research",
            model="inherit",
        ),
    )
    passed_patches = [
        item
        for item, rev in zip(preflight_ok, diff_reviews)
        if rev.get("verdict") == "PASS" and float(rev.get("confidence", 0.0)) >= CONFIDENCE_FLOOR
    ]
    if not passed_patches:
        return {"ok": False, "authored": authored, "diff_reviews": diff_reviews}

    # Merge sequentially & run ONE coordinated wave build in /opt/aion-build
    merged = []
    for item in passed_patches:
        card = item["card"]
        tid = int(card["id"])
        key = card["key"]
        branch = f"feat/{tid}-{key.lower()}"
        subprocess.run(["git", "-C", str(REPO_ROOT), "checkout", "-b", branch], check=True, shell=False)
        subprocess.run(["git", "-C", str(REPO_ROOT), "apply", "--3way", item["patch"]], check=True, shell=False)
        subprocess.run(["git", "-C", str(REPO_ROOT), "add", "-A"], check=True, shell=False)
        subprocess.run(["git", "-C", str(REPO_ROOT), "commit", "-m", f"feat({key.lower()}): implement task #{tid}"], check=True, shell=False)
        subprocess.run(["git", "-C", str(REPO_ROOT), "checkout", "main"], check=True, shell=False)
        subprocess.run(["git", "-C", str(REPO_ROOT), "merge", "--no-ff", branch, "-m", f"merge({key.lower()}): wave merge #{tid}"], check=True, shell=False)
        sha = subprocess.run(["git", "-C", str(REPO_ROOT), "rev-parse", "--short", "HEAD"], capture_output=True, text=True, check=True, shell=False).stdout.strip()
        merged.append({"task_id": tid, "key": key, "sha": sha})

    wave_res = run_coordinated_wave_build()
    if wave_res["ok"]:
        lmap = manifest["labels"]
        for m in merged:
            tid = m["task_id"]
            if "ai:needs-final-review" in lmap:
                try:
                    client.add_label_to_task(tid, int(lmap["ai:needs-final-review"]))
                except VikunjaError:
                    pass
            client.add_comment(
                tid,
                f'<div data-aion-bot="1">'
                f"<h3>Human Review Summary — {m['key']}</h3>"
                f"<ul><li><strong>Commit:</strong> <code>{m['sha']}</code></li>"
                f"<li><strong>Rollback:</strong> <code>git revert -m 1 {m['sha']}</code></li>"
                f"<li><strong>Coordinated Wave Build:</strong> PASS</li></ul></div>",
            )
    return {"ok": wave_res["ok"], "merged": merged, "wave_build": wave_res}


async def main_workflow(scope):
    phase("Init & Queue Discovery")
    manifest = load_manifest()
    client = VikunjaClient()
    tasks = fetch_aion_tasks(client, manifest)
    sync_lang_index(tasks, manifest)
    queues = compute_queues(client, manifest, tasks)
    log(
        f"Project AION (#{manifest['project_id']}): "
        f"phase_a_ready={len(queues['phase_a_ready'])}, "
        f"awaiting_human={len(queues['phase_a_awaiting_human'])}, "
        f"phase_a_blocked={len(queues['phase_a_blocked'])}, "
        f"spec_green={len(queues['spec_green_ids'])}, "
        f"barrier={queues['phase_a_barrier_passed']}"
    )

    outcomes = {"mode": MODE, "phase_a_results": [], "barrier_audit": None, "phase_b_result": None}

    if MODE in ("auto", "phase_a"):
        attempted_ids: set[int] = set()
        while len(outcomes["phase_a_results"]) < MAX_CARDS:
            tasks = fetch_aion_tasks(client, manifest)
            queues = compute_queues(client, manifest, tasks)
            candidates = [c for c in queues["phase_a_ready"] if int(c["id"]) not in attempted_ids]
            if TASK_KEYS_FILTER:
                candidates = [c for c in candidates if c["key"] in TASK_KEYS_FILTER]
            remaining_slots = MAX_CARDS - len(outcomes["phase_a_results"])
            selected = candidates[:remaining_slots]
            if not selected:
                break
            log(f"Wave Phase-A selected {len(selected)} card(s): {[c['key'] for c in selected]}")
            for c in selected:
                attempted_ids.add(int(c["id"]))

            if MAX_PARALLEL_DESIGN <= 1:
                wave_res = await pipeline(
                    selected, lambda c: converge_phase_a_card(client, manifest, c)
                )
                outcomes["phase_a_results"].extend(wave_res)
            else:
                for i in range(0, len(selected), MAX_PARALLEL_DESIGN):
                    chunk = selected[i : i + MAX_PARALLEL_DESIGN]
                    chunk_res = await parallel(chunk, lambda c: converge_phase_a_card(client, manifest, c))
                    outcomes["phase_a_results"].extend(chunk_res)

        # Check whether ALL non-epic cards are now spec:green for Global Cross-DAG Consistency Barrier
        refreshed_tasks = fetch_aion_tasks(client, manifest)
        refreshed_q = compute_queues(client, manifest, refreshed_tasks)
        if (
            not refreshed_q["phase_a_ready"]
            and not refreshed_q["phase_a_awaiting_human"]
            and not refreshed_q["phase_a_blocked"]
            and not refreshed_q["phase_a_barrier_passed"]
        ):
            phase("Global Cross-DAG Consistency Barrier")
            audit = await agent(
                f"Perform a whole-tree consistency audit across `{REPO_ROOT / 'docs'}` (`_LANG_INDEX.md`, "
                f"`00_MASTER_CONTRACTS.md`, all RFCs, research studies, and `INFRA-001`). "
                f"Verify zero contradictions in AST primitives, 4-way BLAKE3 hashing, memory/ownership, "
                f"Tier-1/Tier-2 verification, cross-DLL AionAbiV1/CRT isolation, and WSL2 silicon rules.",
                schema=BARRIER_AUDIT_SCHEMA,
                role="Cross-DAG Barrier Auditor",
                type_name="research",
                model="inherit",
            )
            outcomes["barrier_audit"] = audit
            if audit.get("passed"):
                write_phase_a_barrier(refreshed_tasks, audit.get("summary", "Passed"))
                log("Global Cross-DAG Consistency Barrier PASSED — Phase B unlocked!")

    if MODE in ("auto", "phase_b"):
        refreshed_tasks = fetch_aion_tasks(client, manifest)
        refreshed_q = compute_queues(client, manifest, refreshed_tasks)
        if refreshed_q["phase_a_barrier_passed"] and refreshed_q["phase_b_ready"]:
            phase("Macro-Phase B Leaf Implementation Wave")
            outcomes["phase_b_result"] = await run_phase_b_wave(client, manifest, refreshed_q["phase_b_ready"])
        elif MODE == "phase_b":
            log("Phase B blocked: Global Cross-DAG Consistency Barrier not yet green or no ready leaf cards.")

    outcomes["tokens_used"] = tokens_used(scope)
    log("Workflow complete. Total tokens:", outcomes["tokens_used"].get("total_tokens", 0))
    return outcomes


try:
    result = await with_budget(main_workflow, max_seconds=MAX_SECONDS, max_agents=90)
except BudgetExceeded as exc:
    log("Workflow stopped cleanly by budget:", exc)
    result = {"budget_exceeded": str(exc)}

print(json.dumps(result, indent=2))
