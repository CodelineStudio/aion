#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Deep multi-round `run_workflow` loop for AION's complete language syntax suite:
  - T24: docs/rfcs/RFC-010_complete_language_syntax_and_grammar.md
  - T25: docs/specs/SPEC-001_complete_ast_nodes_and_op_catalog.md
  - T26: docs/specs/SPEC-002_syntax_extensibility_and_epoch_evolution.md

Uses `model="inherit"` everywhere, stateful `type_name="research"` 4-specialist
critics across up to 5 rounds, live `llguidance 1.11.0` grammar compilation &
round-trip tests in `/tmp`, and a final cross-document consistency audit.
"""

import difflib
import json
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(WORKSPACES[0]) if WORKSPACES else Path("/workspace/aion")
PIPELINE_DIR = REPO_ROOT / "tools" / "pipeline"
if str(PIPELINE_DIR) not in sys.path:
    sys.path.insert(0, str(PIPELINE_DIR))

from aion_loop import (  # noqa: E402
    commit_phase_a_synthesis,
    compute_queues,
    fetch_aion_tasks,
    hydrate_spec_context,
    load_manifest,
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
        "live_tests_run": {"type": "array", "items": {"type": "string"}},
        "remaining_gaps": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["doc_path", "line_count", "summary_bullets", "live_tests_run"],
}

CRITIC_SCHEMA = {
    "type": "object",
    "properties": {
        "verdict": {"type": "string", "enum": ["PASS", "FAIL"]},
        "confidence": {"type": "number"},
        "blocking_findings": {"type": "array", "items": {"type": "string"}},
        "missing_cases": {"type": "array", "items": {"type": "string"}},
        "non_blocking_notes": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["verdict", "confidence", "blocking_findings"],
}

AUDIT_SCHEMA = {
    "type": "object",
    "properties": {
        "passed": {"type": "boolean"},
        "contradictions": {"type": "array", "items": {"type": "string"}},
        "missing_cross_refs": {"type": "array", "items": {"type": "string"}},
        "live_grammar_check": {"type": "string"},
        "summary": {"type": "string"},
    },
    "required": ["passed", "contradictions", "live_grammar_check", "summary"],
}

SYNTAX_CRITICS = {
    "Formal Grammar & Whitespace Law": (
        "CRITIC 1 — Formal Grammar, Ambiguity & Zero-Indentation Law:\n"
        "1. Verify ZERO significant whitespace/indentation/tab rules anywhere — canonical JSONL AND every human "
        "surface projection (`AION-Braced`, `S-Expr`, C++23, Rust) MUST delimit scopes strictly via explicit balanced "
        "delimiters (`{}`, `[]`, `()`).\n"
        "2. Verify ZERO dangling productions, ZERO `...` / `etc.` / `TBD` placeholders in grammar blocks, and strict "
        "LL(1)/context-free unambiguous rules (including `If`/`Match` nesting, precedence-free explicit AST calls, "
        "string escapes, Unicode/UTF-8 rules, numeric/FpConst encoding, and EOF/newline termination).\n"
        "3. Verify live `llguidance 1.11.0` compilation results are real, exact, and pass `<= 100 us/token` with slices enabled."
    ),
    "Completeness & Semantics Parity": (
        "CRITIC 2 — Exhaustive Primitive, Type, Opcode & Contract Completeness:\n"
        "1. Verify ALL 7 top-level nodes (`ModuleMix`, `Struct`, `StorageSchema`, `Enum`, `FnNode`, `ExternCppNode`, "
        "`MiniModelNode`), ALL 11 stmt/expr primitives (`Let`, `SetMut`, `If`, `Match`, `ForRange`, `ForLanes`, `Call`, "
        "`Field`, `SliceView`, `ScalarAlu`, `SimdLaneOp`), and ALL leaf atoms (`Lit`, `FpConst`, `Ref`, `Unit`) have exact "
        "required/optional field schemas, arities, and types.\n"
        "2. Verify complete closed tables for `ScalarAlu` (arithmetic, bitwise, shifts, comparisons, casts, math/rounding), "
        "`SimdLaneOp`, `Match` patterns, `Type` grammar (scalars, Handle, Slice, SliceMut, Array, Batch, Result, Option, Vec), "
        "`Policy`, `Variants` hardware tags, and Contract 11 `ExternCppNode`/`AionAbiV1` fields.\n"
        "3. Verify exact consistency with `RFC-001` (4-way BLAKE3 hash partitions `0xA1..0xA4`, JSONL vs CBOR sorting)."
    ),
    "Extensibility & Epoch Evolution": (
        "CRITIC 3 — Extensibility, Upgradability & AI-Agent Ergonomics:\n"
        "1. Verify clean extension slots (`ext` / `contract_ext` / `policy_ext`) that allow future domains/hardware targets "
        "to extend AION WITHOUT breaking existing parsers, hashes, or `llguidance` masks.\n"
        "2. Verify deterministic `AutoUpgrade(epoch_k -> epoch_k+1)` semantics, deprecation/tombstone rules, cross-epoch "
        "linking via `contract_hash`, unknown-epoch fail-closed diagnostics (`<=250` tokens), and `semver:patch|minor|major` "
        "classification rules.\n"
        "3. Verify `.ain` token density stays compact (`150-400` target, `<=2048` hard cap) and formatting is strictly idempotent "
        "(`format(parse(x)) == x`)."
    ),
    "Security, DoS Bounds & Soundness": (
        "CRITIC 4 — Parser Security, Soundness & Document Bounds:\n"
        "1. Verify hard bounds: AST depth `<=64`, node tokens `<=2048`, line bytes `<=32KiB`, unroll `<=16`, id `<=128B`, "
        "intent `<=160B`, duplicate-key/lone-surrogate/bare-NaN/null-byte rejection, no-symlink rule, and strict UTF-8.\n"
        "2. Verify `:fp :reassociative` is strictly forbidden outside Tier-1 `:smt-proved` proved-finite nodes, and `ext` "
        "extensions CANNOT smuggle unhashed spec-tampering fields into `body`/`policy`.\n"
        "3. Verify doc line count is strictly `<= 300` lines and contains zero contradictions with `00_MASTER_CONTRACTS.md`."
    ),
}

DOCS_PLAN = [
    (
        "T25",
        "docs/specs/SPEC-001_complete_ast_nodes_and_op_catalog.md",
        (
            "Write the EXHAUSTIVE, CLOSED, ZERO-GAP catalog of every AION AST node, leaf atom, type expression, "
            "match pattern, `ScalarAlu` opcode, `SimdLaneOp` opcode, `Policy` knob, `Variant` target, and "
            "Contract 11 `ExternCppNode` / `MiniModelNode` / `.aim` manifest field.\n"
            "REQUIREMENTS:\n"
            "- ZERO `...`, `etc.`, or omitted cases! Every single primitive (7 top-level + 11 stmt/expr = 18) and "
            "leaf atom (`Lit`, `FpConst`, `Ref`, `Unit`, `ArrayLit`, `StructLit`, `EnumLit`) must have exact field names, "
            "types, required/optional flags, hash partition (`0xA1`..`0xA4` or advisory), and semantic constraints.\n"
            "- Include COMPLETE closed opcode tables for `ScalarAlu` (integer/float/bitwise/shift/cmp/cast/saturating/fma/"
            "transcendental-strict/bit-count/endian-swap) and `SimdLaneOp` (load/store/masked/broadcast/shuffle/permute/"
            "fma/hadd/reduce/unpack_fp16/pack_fp16/mask_ops/prefetch/conflict_detect) with exact arity & type signatures.\n"
            "- Include complete recursive `Type` grammar (all 13 scalars, `bool`, `Handle<T>`, `Slice<T>`, `SliceMut<T>`, "
            "`Array<T,N>`, `Batch<Struct,N>`, `Vec<T,N>`, `Result<T,E>`, `Option<T>`, `DiskSpan<Schema,N>`, `Tuple`? — "
            "explicitly decide & forbid ambiguous ones!), complete `Match` pattern kinds, complete `Policy` schema, "
            "and complete hardware `Variant` target enum (x86-avx512/avx2, arm64-neon/sve2, wasm128, cuda-sm120, "
            "hip-gfx1200, slang-spirv/dxil/metal, iree-npu).\n"
            "- Include a LIVE Python verification step in `/tmp/verify_spec001.py` asserting all enum names, JSON schemas, "
            "and canonical RFC 8949 CBOR + BLAKE3-256 4-way split hashing across sample nodes of every kind.\n"
            "- Keep strictly `<= 300` lines (aim for 260-292 dense, structured Markdown lines)."
        ),
    ),
    (
        "T26",
        "docs/specs/SPEC-002_syntax_extensibility_and_epoch_evolution.md",
        (
            "Write the COMPLETE syntax extensibility, forward-compatibility, and `:lang-epoch` evolution specification.\n"
            "REQUIREMENTS:\n"
            "- Define the exact `semver:patch` / `semver:minor` / `semver:major` compatibility matrix for syntax & AST changes.\n"
            "- Define the namespaced extension envelope (`ext` for advisory/tooling metadata, `policy_ext` inside `0xA4`, "
            "`body_ext` inside `0xA3`, `contract_ext` inside `0xA1` — strictly enforcing anti-spec-tampering: vendor/tool "
            "extensions use `vendor.feature` reverse-domain keys, length-bounded, cannot smuggle contract mutations!).\n"
            "- Define how to add a NEW primitive (Epoch N -> N+1), NEW opcode, NEW `Type`, NEW `Variant` backend, or NEW "
            "`Effect` safely (including `AutoUpgrade` pure deterministic AST rewrite rules, exact step-by-step lift algorithm, "
            "idempotence law `upgrade(upgrade(x)) == upgrade(x)`, cycle/depth bounds, and tombstone/deprecation window).\n"
            "- Define cross-epoch linking inside `.aim` manifests (linking Epoch 1 + Epoch 2 nodes via stable `contract_hash`), "
            "unknown-epoch fail-closed `<=250`-token JSON diagnostics, and `llguidance` grammar versioning / hot-reload "
            "(role grammar hash `BLAKE3(grammar_bytes)`, cached compile, zero-downtime epoch swap).\n"
            "- Define how human-readable surface projections (`.aion` braced syntax, optional `S-Expr`, `C++23`, `Rust`) "
            "stay decoupled from the canonical epoch so syntax sugar can evolve freely with zero AST churn.\n"
            "- Run a LIVE Python prototype in `/tmp/verify_spec002.py` testing deterministic `AutoUpgrade(epoch=1 -> epoch=2)` "
            "on real sample JSONL nodes, idempotence, hash invariance when adding `ext`, and contract-tamper rejection.\n"
            "- Keep strictly `<= 300` lines (aim for 240-285 crisp lines)."
        ),
    ),
    (
        "T24",
        "docs/rfcs/RFC-010_complete_language_syntax_and_grammar.md",
        (
            "Write the COMPLETE, AUTHORITATIVE, ZERO-GAP AION Language Syntax Specification uniting `RFC-001`, `SPEC-001`, "
            "and `SPEC-002`.\n"
            "FIRST READ `docs/rfcs/RFC-001_canonical_ast_and_containers.md`, "
            "`docs/specs/SPEC-001_complete_ast_nodes_and_op_catalog.md`, and "
            "`docs/specs/SPEC-002_syntax_extensibility_and_epoch_evolution.md`.\n"
            "REQUIREMENTS:\n"
            "1. Explicit **Zero-Significant-Whitespace Lexical Law**: prove mathematically why spaces/tabs MUST NEVER "
            "define scope (eliminates indentation-drift LLM bugs, tab/space mismatches, diff corruption, stateful "
            "`INDENT`/`DEDENT` lexers, and `llguidance` slicer regressions). Every scope uses explicit balanced delimiters "
            "(`{}` / `[]` / `()`). Define exact UTF-8, BOM rejection, LF-only, surrogate rejection, string escaping, "
            "identifier regex, numeric/FpConst encoding, and comment rules (canonical JSONL allows NO comments; optional "
            "human-readable braced view uses `//` and `/* */` nested or non-nested explicitly!).\n"
            "2. **Two Cleanly Layered Syntaxes (Canonical vs Human Projection):**\n"
            "   - **Canonical Wire Syntax (`.ain`/`.aic`/`.aim`):** Deterministic sorted-key single-line JSONL (RFC 8259 strict, "
            "no whitespace between tokens, exact key order matching `llguidance` fast-forward).\n"
            "   - **Canonical Human Read/Advisory View (`.aion` Braced Surface — non-canonical, zero significant whitespace!):** "
            "Complete unambiguous C/Rust-like braced syntax using `{ ... }`, `[ ... ]`, `( ... )`, `;` statement terminators, "
            "explicit `let`/`mut`/`fn`/`struct`/`storage`/`enum`/`extern`/`model`/`mix` keywords, explicit `@intent`/`@effects`/"
            "`@requires`/`@ensures`/`@policy`/`@oracle`/`@variant` attributes, mapping 1-to-1 bijectively to the 18 AST primitives "
            "so humans can read/diff AION cleanly without indentation sensitivity! Note: humans never edit `.ain` directly — "
            "edits enter as advisory diffs (`ingest_human_diff`).\n"
            "3. **COMPLETE, SELF-CONTAINED, MACHINE-EXECUTABLE `llguidance` Lark Grammar** in a ```lark fenced block covering "
            "EVERY rule from `start` down to terminals with ZERO `...` or dangling nonterminals (referencing `SPEC-001` only for "
            "optional semantic arity notes, NOT missing grammar rules!).\n"
            "4. **LIVE `llguidance 1.11.0` VERIFICATION:** Extract your exact ```lark block to `/tmp/aion_epoch1.lark`, compile it "
            "with `/opt/aion-venv/bin/python3` (`llguidance.LLTokenizer` at `vocab_size = 128256`, default `slices=None`), "
            "verify ALL 7 node kinds + nested `If`/`Match`/`ForRange`/`ForLanes`/`Call`/`SliceView`/`ScalarAlu`/`SimdLaneOp`/"
            "`FpConst`/`ext` sample nodes parse cleanly with `0` errors, verify invalid inputs (significant-space block, "
            "duplicate/unsorted keys, bare `NaN`, unclosed `{`, unknown op, `reassociative` syntax rules) are REJECTED, "
            "verify `p95`/`p99` masking latency `<= 100 us/token`, and report the exact measured numbers in RFC-010!\n"
            "5. Include 1 complete worked example showing the SAME node in (a) Canonical JSONL `.ain` and (b) Braced `.aion` "
            "human view (proving formatting freedom / zero-whitespace-scope equivalence).\n"
            "6. Keep strictly `<= 300` lines (aim for 260-298 razor-sharp lines)."
        ),
    ),
]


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


async def converge_syntax_doc(client: VikunjaClient, manifest: dict, tasks: dict, key: str, doc_rel: str, spec_brief: str) -> dict:
    tid = next(i for i, t in tasks.items() if t["title"].startswith(f"[{key}]"))
    try:
        client.move_task_to_bucket(
            int(manifest["project_id"]),
            int(manifest["kanban_view_id"]),
            tid,
            int(manifest["buckets"]["Spec Loop (Critic)"]),
        )
    except VikunjaError:
        pass

    ctx_bundle = hydrate_spec_context(client, manifest, tid, tasks)
    phase(f"{key} Author Round 1")
    author_res = await agent(
        f"You are AION's Chief Language Syntax Architect working on {key} (Task #{tid}).\n"
        f"Target canonical file: `{REPO_ROOT / doc_rel}`\n"
        f"Context bundle: `{ctx_bundle}`\n\n"
        f"{spec_brief}\n\n"
        f"HARD RULES:\n"
        f"- Modify ONLY `{doc_rel}` inside `{REPO_ROOT}`. Put temporary test scripts in `/tmp`.\n"
        f"- Do NOT commit to git (Python commits after all 4 critics PASS).\n"
        f"- Do NOT leave ANY `...`, `TBD`, `etc.`, or placeholder rules.\n"
        f"- Keep `{doc_rel}` strictly `<= 300` lines.\n"
        f"- ALWAYS call your `finish` tool with the required JSON result.",
        schema=AUTHOR_SCHEMA,
        role=f"Syntax Author {key}",
        type_name="self",
        model="inherit",
    )
    log(f"[{key}] Draft written: {author_res.get('line_count')} lines, tests={len(author_res.get('live_tests_run', []))}")

    # Instantiate stateful 4-specialist critic panel ONCE for the card
    critics = {}
    passed = False
    final_conf = 0.0
    prev_text = ""

    try:
        for cname, checklist in SYNTAX_CRITICS.items():
            critics[cname] = agent(
                f"You are AION Deep Syntax Critic ({cname}). Read `{REPO_ROOT / doc_rel}` and verify against "
                f"`{REPO_ROOT / 'docs/00_MASTER_CONTRACTS.md'}` and `{REPO_ROOT / 'docs/rfcs/RFC-001_canonical_ast_and_containers.md'}`.\n\n"
                f"{checklist}\n\n"
                f"Be RUTHLESS: catch EVERY ambiguity, missing opcode, missing edge case, dangling grammar rule, "
                f"inconsistency across docs, or line-count violation (>300 lines). "
                f"Return PASS ONLY when zero blocking issues remain and confidence >= {CONFIDENCE_FLOOR}. "
                f"Always call your `finish` tool.",
                schema=CRITIC_SCHEMA,
                role=f"Critic {key}: {cname}",
                type_name="research",
                model="inherit",
            )

        for rnd in range(1, MAX_ROUNDS + 1):
            phase(f"{key} Critic Round {rnd}/{MAX_ROUNDS}")
            if rnd == 1:
                p_doc = REPO_ROOT / doc_rel
                prev_text = p_doc.read_text(encoding="utf-8") if p_doc.is_file() else ""
                turn_msg = (
                    f"Perform Round 1 exhaustive review of `{REPO_ROOT / doc_rel}`. "
                    f"Check EVERY rule, table row, edge case, line count (<=300), and cross-doc parity."
                )
            else:
                diff_txt, prev_text = _round_diff(doc_rel, prev_text)
                turn_msg = (
                    f"Round {rnd} revision diff for `{doc_rel}`:\n```diff\n{diff_txt}\n```\n"
                    f"Verify ALL prior blocking findings and missing cases are completely resolved with zero regressions."
                )

            items = list(critics.items())
            results = await parallel(items, lambda it: it[1](turn_msg, CRITIC_SCHEMA))
            blockers = []
            min_conf = 1.0
            for (cname, _), res in zip(items, results):
                verdict = res.get("verdict", "FAIL")
                conf = float(res.get("confidence", 0.0))
                min_conf = min(min_conf, conf)
                bf = res.get("blocking_findings") or []
                mc = res.get("missing_cases") or []
                log(f"[{key}] R{rnd} {cname}: {verdict} (conf={conf:.2f}, blockers={len(bf)}, missing={len(mc)})")
                if verdict != "PASS" or conf < CONFIDENCE_FLOOR:
                    for x in bf:
                        blockers.append(f"[{cname}] {x}")
                    for x in mc:
                        blockers.append(f"[{cname} MISSING] {x}")
                    if not bf and not mc:
                        blockers.append(f"[{cname}] returned {verdict} (conf={conf:.2f})")

            if not blockers:
                passed = True
                final_conf = min_conf
                break

            if rnd < MAX_ROUNDS:
                phase(f"{key} Revise Round {rnd + 1}")
                author_res = await agent(
                    f"Revise `{REPO_ROOT / doc_rel}` for {key} (Round {rnd} -> {rnd + 1}) to fix EVERY single issue below.\n"
                    f"Issues:\n" + "\n".join(f"- {b}" for b in blockers) + "\n\n"
                    f"Re-run any live Python/`llguidance` verification script in `/tmp` if grammar or tables changed. "
                    f"Keep `{doc_rel}` strictly `<= 300` lines. Do NOT run git commit. Always call `finish`.",
                    schema=AUTHOR_SCHEMA,
                    role=f"Syntax Reviser {key} R{rnd + 1}",
                    type_name="self",
                    model="inherit",
                )
    finally:
        for cname in list(critics.keys()):
            h = critics.pop(cname)
            del h

    if not passed:
        log(f"[{key}] Did NOT converge within {MAX_ROUNDS} rounds.")
        return {"key": key, "task_id": tid, "doc": doc_rel, "converged": False}

    synth = commit_phase_a_synthesis(
        client,
        manifest,
        tid,
        bullet_summary=author_res.get("summary_bullets") or [f"Deep-converged {doc_rel}"],
        critic_confidence=final_conf,
        allow_git_push=ALLOW_GIT_PUSH,
    )
    synth["converged"] = True
    synth["line_count"] = author_res.get("line_count")
    log(f"[{key}] Converged cleanly: {json.dumps(synth)}")
    return synth


async def main_workflow(scope):
    phase("Init Syntax Suite")
    manifest = load_manifest()
    client = VikunjaClient()
    tasks = fetch_aion_tasks(client, manifest)
    sync_lang_index(tasks, manifest)

    results = []
    for key, doc_rel, brief in DOCS_PLAN:
        tasks = fetch_aion_tasks(client, manifest)
        res = await converge_syntax_doc(client, manifest, tasks, key, doc_rel, brief)
        results.append(res)

    phase("Cross-Document Syntax & Live Grammar Audit")
    audit = await agent(
        "Perform a final end-to-end consistency & live execution audit across:\n"
        f"- `{REPO_ROOT / 'docs/rfcs/RFC-001_canonical_ast_and_containers.md'}`\n"
        f"- `{REPO_ROOT / 'docs/rfcs/RFC-010_complete_language_syntax_and_grammar.md'}`\n"
        f"- `{REPO_ROOT / 'docs/specs/SPEC-001_complete_ast_nodes_and_op_catalog.md'}`\n"
        f"- `{REPO_ROOT / 'docs/specs/SPEC-002_syntax_extensibility_and_epoch_evolution.md'}`\n"
        f"- `{REPO_ROOT / 'docs/00_MASTER_CONTRACTS.md'}`\n\n"
        "Tasks:\n"
        "1. Verify line counts of all 4 syntax docs (`<= 300` each).\n"
        "2. Extract the ```lark grammar from `RFC-010`, compile it LIVE with `/opt/aion-venv/bin/python3` (`llguidance 1.11.0`, "
        "`vocab_size=128256`, default `slices=None`), verify it accepts valid nodes for ALL 7 declarations + 11 exprs/stmts "
        "and rejects invalid/whitespace-scoped/duplicate-key/bare-NaN inputs, and report exact pass/fail & latency.\n"
        "3. Verify zero contradictions in field names, opcode names, `BLAKE3` partition tags (`0xA1..0xA4`), `ext` envelopes, "
        "zero-indentation rules, and `:lang-epoch` upgrade laws.\n"
        "Always call your `finish` tool.",
        schema=AUDIT_SCHEMA,
        role="Cross-Syntax Grammar Auditor",
        type_name="self",
        model="inherit",
    )
    log("Cross-syntax audit:", json.dumps(audit, indent=2))
    out = {
        "results": results,
        "audit": audit,
        "tokens_used": tokens_used(scope),
    }
    return out


try:
    result = await with_budget(main_workflow, max_seconds=MAX_SECONDS, max_agents=45)
except BudgetExceeded as exc:
    log("Budget exceeded:", exc)
    result = {"budget_exceeded": str(exc)}

print(json.dumps(result, indent=2))
