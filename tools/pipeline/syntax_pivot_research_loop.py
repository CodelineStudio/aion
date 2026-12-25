#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Deep iterative `run_workflow` research loop for T27:
Evaluating Option C (Canonical Braced `.aion` + `ByteLit`) as AION's primary
AI-native source format paired with Option B (`Tuple JSONL`) as lossless
JSON-Schema transport codec (plus internal RFC 8949 CBOR `.aib` cache).

Uses `model="inherit"` everywhere, live empirical benchmarks in `/tmp`,
stateful 4-specialist `type_name="research"` critics across up to 5 rounds,
and deterministic 0-token Python Phase-A commit synthesis to `spec:green`.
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
    fetch_aion_tasks,
    hydrate_spec_context,
    load_manifest,
    spawn_child_card,
    sync_lang_index,
)
from vikunja_client import VikunjaClient, VikunjaError  # noqa: E402

TASK_KEY = "T27"
DOC_REL = "docs/research/03_canonical_braced_and_tuple_codec.md"
MAX_ROUNDS = int(args.get("max_rounds", 5))
CONFIDENCE_FLOOR = float(args.get("confidence_floor", 0.90))
MAX_SECONDS = int(args.get("max_seconds", 3600))
ALLOW_GIT_PUSH = bool(args.get("allow_git_push", False))

AUTHOR_SCHEMA = {
    "type": "object",
    "properties": {
        "doc_path": {"type": "string"},
        "line_count": {"type": "integer"},
        "winning_design_summary": {"type": "string"},
        "summary_bullets": {"type": "array", "items": {"type": "string"}},
        "live_benchmarks_run": {"type": "array", "items": {"type": "string"}},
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
    "required": ["doc_path", "line_count", "winning_design_summary", "summary_bullets", "live_benchmarks_run"],
}

CRITIC_SCHEMA = {
    "type": "object",
    "properties": {
        "verdict": {"type": "string", "enum": ["PASS", "FAIL"]},
        "confidence": {"type": "number"},
        "blocking_findings": {"type": "array", "items": {"type": "string"}},
        "research_gaps": {"type": "array", "items": {"type": "string"}},
        "non_blocking_notes": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["verdict", "confidence", "blocking_findings"],
}

RESEARCH_CRITICS = {
    "Tokenizer & Empirical Rigor": (
        "CRITIC 1 — Empirical Benchmark Rigor, Tokenizer Bias & Reproducibility:\n"
        "1. Verify the study runs REAL live scripts in `/opt/aion-venv/bin/python3` (`llguidance 1.11.0`, `cbor2`, `blake3`) "
        "on a DIVERSE 10-node corpus (covering Hello World + `ExternCppNode`, pure math, DMA ring, SIMD unpack, `Match` residency, "
        "`Struct`, `StorageSchema`, `Enum`, `MiniModelNode`, `ModuleMix`).\n"
        "2. Verify tokenizer bias is honestly controlled: compare BOTH UTF-8 bytes (tokenizer-independent) AND at least TWO "
        "different 128K BPE tokenizers (e.g., code-biased Rust/C/JSON + neutral/mixed ASCII) so Option C isn't flattered unfairly.\n"
        "3. Verify warmup/iteration counts, `p50`/`p95`/`p99`/`max`, `ff_ratio`, and compile times are actually measured, not guessed."
    ),
    "Grammar, Ambiguity & Whitespace Law": (
        "CRITIC 2 — Formal Grammar, Ambiguity, Escaping & Zero-Significant-Whitespace:\n"
        "1. Verify ZERO significant whitespace/indentation/tab rules in BOTH Option C (Canonical Braced `.aion`) and Option B (`Tuple JSONL`).\n"
        "2. Verify `ByteLit` escaping rules (`b\"...\"`, `\\xNN`, `\\\"`, `\\\\`, `\\n`, `\\r`, `\\t`, `\\0`, raw UTF-8 vs ASCII-only, "
        "empty `b\"\"`, large binary blobs) are unambiguous, safe against NUL/bidi/surrogate injection, and round-trip identically.\n"
        "3. Verify Option C <-> AST <-> Option B <-> RFC 8949 CBOR bijection is ACTUALLY PROTOTYPED & TESTED in Python (`10/10` nodes "
        "round-trip identically AND produce identical 4-way `BLAKE3-256` `0xA1..0xA4` digests!).\n"
        "4. Check for subtle parsing ambiguities in Option C (e.g., `a.b.c` Field vs dotted NodeId, `Enum::Var` vs `StructLit`, "
        "generic `Array<u8,13>` vs `<` comparison, trailing commas, inline comments in canonical vs non-canonical mode)."
    ),
    "AI-Agent Fluency & Workflow Ergonomics": (
        "CRITIC 3 — AI-First Design, Explicit vs Shorthand Attributes, Diffs & Role Locking:\n"
        "1. Deeply evaluate explicit (`@epoch(1) @intent(...) @effects(pure)`) vs shorthand (`@1 @i(...) @e(pure)`) attributes "
        "and pretty canonical (1 stmt/line, zero tabs, balanced `{}`) vs minified canonical on disk (token cost, Git diffability, "
        "merge-conflict rate, LLM edit accuracy, and `BLAKE3` formatting-invariance).\n"
        "2. Verify role-scoped `llguidance` anti-spec-tampering grammar locks work cleanly in Option C (can `Silicon Specialist` "
        "physically be masked out of editing `@requires`/`@ensures`/`@effects`/`@oracle` just as cleanly as in JSONL?).\n"
        "3. Evaluate whether Option B (`Tuple JSONL`) cleanly supports strict JSON-Schema-only external APIs without needing Lark CFG, "
        "and verify if any third hybrid idea beats both (e.g., `.aion` with embedded CBOR binary section `.aib` or S-Expr bodies)."
    ),
    "Security, Evolution & Recommendation Clarity": (
        "CRITIC 4 — Security Bounds, Extensibility, Doc Caps & Actionable Next Steps:\n"
        "1. Verify DoS bounds (`depth<=64`, `tokens<=2048`, `line/node<=32KiB`, `ext` caps, 50-key `RESERVED_CONTRACT_KEYS` shadow ban) "
        "and `<=250`-byte Contract 9 JSON repair diagnostics carry over cleanly to Option C + Option B.\n"
        "2. Verify `ext`/`policy_ext`/`body_ext`/`contract_ext` and `:lang-epoch` `AutoUpgrade` remain seamless in Option C.\n"
        "3. Verify doc stays strictly `<= 300` lines, does NOT modify `RFC-001`/`RFC-010`/`SPEC-001` silently (it's a research card!), "
        "and emits a concrete `spawn_child_cards` proposal for the `semver:major` RFC pivot card if Option C + B wins."
    ),
}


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


async def main_workflow(scope):
    phase("Init T27 Deep Research")
    manifest = load_manifest()
    client = VikunjaClient()
    tasks = fetch_aion_tasks(client, manifest)
    tid = next(i for i, t in tasks.items() if t["title"].startswith(f"[{TASK_KEY}]"))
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

    phase("T27 Author Round 1 (Live Prototype + Benchmarks)")
    author_prompt = (
        f"You are AION's Principal AI-Language Researcher executing {TASK_KEY} (Task #{tid}).\n"
        f"Target canonical doc: `{REPO_ROOT / DOC_REL}`\n"
        f"Context bundle: `{ctx_bundle}`\n"
        f"Also read `docs/rfcs/RFC-010_complete_language_syntax_and_grammar.md`, "
        f"`docs/specs/SPEC-001_complete_ast_nodes_and_op_catalog.md`, and "
        f"`docs/research/01_token_density_and_llguidance.md` for baseline comparison.\n\n"
        f"MISSION: Remember — AION is built **FOR AI FIRST** (zero human-typing compromises, zero significant spaces/tabs!). "
        f"Deeply research, prototype, and benchmark **Option C (Canonical Braced `.aion` + `ByteLit`)** as the primary "
        f"on-disk/MCP source format paired with **Option B (`Tuple JSONL`)** as lossless JSON-Schema transport codec "
        f"(and RFC 8949 CBOR `.aib`/SQLite internal cache), comparing honestly against **Option A (Verbose JSONL)** and "
        f"**Option D (S-Expr)** — plus testing any better hybrid ideas you discover!\n\n"
        f"MANDATORY LIVE EXPERIMENTS (write script in `/tmp/research_t27_bench.py`, run with `/opt/aion-venv/bin/python3`):\n"
        f"1. **10-Node Diverse Corpus:** `demo.hello_world`, `demo.main`, `io.write_stdout` (`ExternCppNode`), "
        f"`dsp.relu_fma`, `ring_dma_enqueue`, `aosoa_unpack_fp16` (`ForLanes` + `SimdLaneOp`), `route_by_residency` (`Match`), "
        f"`ParticleTile16` (`Struct`), `DiskFrameV2` (`StorageSchema`), `MiniModelNode` (plus `Enum` & `ModuleMix` if helpful!).\n"
        f"2. **Compare 6+ Representations:** `A` (Verbose JSONL), `B1` (`Tuple JSONL` explicit keys + `ByteLit`), "
        f"`B2` (`Tuple JSONL` compact keys + `ByteLit`), `C1` (Braced `.aion` explicit attrs + pretty), "
        f"`C2` (Braced `.aion` explicit attrs + minified), `C3` (Braced `.aion` shorthand attrs `@1/@i/@e` + minified), "
        f"`D` (S-Expr + `ByteLit`), `CBOR` (raw RFC 8949 canonical bytes). Report bytes AND tokens under **TWO** distinct "
        f"128K BPE tokenizers (code-biased Rust/C/JSON + neutral/mixed ASCII).\n"
        f"3. **Live `llguidance 1.11.0` Masking Benchmarks (`vocab=128,256`, `slices=None`):** compile time, `p50`, `p95`, `p99`, "
        f"`max`, `ff_ratio`, and total CPU ms per node for BOTH Option C (Braced `.aion` Lark) and Option B (`Tuple JSONL` Lark) "
        f"— PLUS test **role-scoped `Silicon Specialist` grammar locking** on Option C (masking out `@requires`/`@ensures`/`@effects`/`@oracle`)!\n"
        f"4. **Live Bijection & Hash-Parity Prototype:** Implement real working `parse_aion -> AST -> to_aion / to_tuple_json / to_cbor` "
        f"for the tested corpus, assert **100% lossless round-trip** (`format(parse(x)) == x`, `decode_b(encode_b(ast)) == ast`), "
        f"assert **formatting invariance** (pretty vs collapsed `.aion` -> identical AST & identical 4-way `BLAKE3-256` `0xA1..0xA4` digests!), "
        f"and test `ByteLit` escaping edge cases (`b\"\"`, `b\"Hello, world!\"`, `\\x00`, `\\xFF`, `\\\"`, `\\\\`, `\\n`, UTF-8 rejection or rules).\n"
        f"5. **Clear Final Architecture Recommendation:** Pick the exact winning spec for `AION Epoch 1` (explicit vs shorthand attrs, "
        f"pretty vs minified on disk, `ByteLit` exact syntax & escape law, JSON-Schema Option B codec rules, `.aib` CBOR cache, "
        f"and how to handle comments/diffs/extensions/DoS caps). Emit a `spawn_child_cards` entry proposing the `semver:major` RFC pivot card "
        f"if Option C + Option B wins — do NOT edit `RFC-001`/`RFC-010`/`SPEC-001` directly.\n\n"
        f"HARD RULES:\n"
        f"- Modify ONLY `{DOC_REL}` inside `{REPO_ROOT}`. Keep scripts in `/tmp`.\n"
        f"- Keep `{DOC_REL}` dense, crystal-clear, citation-exact, and strictly `<= 300` lines (target 245–292 lines).\n"
        f"- Do NOT commit to git (Python handles commit after critics PASS).\n"
        f"- ALWAYS call your `finish` tool with the required JSON result."
    )
    author_res = await agent(
        author_prompt,
        schema=AUTHOR_SCHEMA,
        role=f"Research Author {TASK_KEY}",
        type_name="self",
        model="inherit",
    )
    log(f"[{TASK_KEY}] Draft written: {author_res.get('line_count')} lines, benches={len(author_res.get('live_benchmarks_run', []))}")

    critics = {}
    passed = False
    final_conf = 0.0
    prev_text = ""

    try:
        for cname, checklist in RESEARCH_CRITICS.items():
            critics[cname] = agent(
                f"You are AION Research Critic ({cname}). Audit `{REPO_ROOT / DOC_REL}` deeply.\n\n"
                f"{checklist}\n\n"
                f"Check every number, claim, benchmark flaw, grammar ambiguity, escaping edge case, and line count (<=300). "
                f"Demand concrete fixes & re-runs whenever evidence is weak or incomplete. "
                f"Return PASS ONLY if zero blocking issues remain and confidence >= {CONFIDENCE_FLOOR}. "
                f"Always call your `finish` tool.",
                schema=CRITIC_SCHEMA,
                role=f"Critic {TASK_KEY}: {cname}",
                type_name="research",
                model="inherit",
            )

        for rnd in range(1, MAX_ROUNDS + 1):
            phase(f"{TASK_KEY} Critic Round {rnd}/{MAX_ROUNDS}")
            if rnd == 1:
                p_doc = REPO_ROOT / DOC_REL
                prev_text = p_doc.read_text(encoding="utf-8") if p_doc.is_file() else ""
                turn_msg = f"Perform Round 1 thorough audit of `{REPO_ROOT / DOC_REL}`."
            else:
                diff_txt, prev_text = _round_diff(DOC_REL, prev_text)
                turn_msg = (
                    f"Round {rnd} revision diff for `{DOC_REL}`:\n```diff\n{diff_txt}\n```\n"
                    f"Verify all prior blocking findings & research gaps are genuinely resolved with live evidence."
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
                rg = res.get("research_gaps") or []
                log(f"[{TASK_KEY}] R{rnd} {cname}: {verdict} (conf={conf:.2f}, blockers={len(bf)}, gaps={len(rg)})")
                if verdict != "PASS" or conf < CONFIDENCE_FLOOR:
                    for x in bf:
                        blockers.append(f"[{cname}] {x}")
                    for x in rg:
                        blockers.append(f"[{cname} GAP] {x}")
                    if not bf and not rg:
                        blockers.append(f"[{cname}] returned {verdict} (conf={conf:.2f})")

            if not blockers:
                passed = True
                final_conf = min_conf
                break

            if rnd < MAX_ROUNDS:
                phase(f"{TASK_KEY} Revise Round {rnd + 1}")
                author_res = await agent(
                    f"Revise `{REPO_ROOT / DOC_REL}` for {TASK_KEY} (Round {rnd} -> {rnd + 1}) fixing EVERY issue below.\n"
                    f"Issues:\n" + "\n".join(f"- {b}" for b in blockers) + "\n\n"
                    f"Update and re-run `/tmp/research_t27_bench.py` as needed so EVERY number in the doc is freshly verified live. "
                    f"Keep `{DOC_REL}` strictly `<= 300` lines. Do NOT commit to git. Always call `finish`.",
                    schema=AUTHOR_SCHEMA,
                    role=f"Research Reviser {TASK_KEY} R{rnd + 1}",
                    type_name="self",
                    model="inherit",
                )
    finally:
        for cname in list(critics.keys()):
            h = critics.pop(cname)
            del h

    # Spawn any proposed follow-up RFC pivot cards cleanly
    spawned_ids = []
    for sc in author_res.get("spawn_child_cards") or []:
        cid = spawn_child_card(
            client,
            manifest,
            parent_task_id=tid,
            blocking_task_id=13,
            title=sc["title"],
            doc_path=sc["doc_path"],
            summary_html=sc["summary"],
            pipeline_label=sc.get("pipeline", "pipeline:rfc"),
            semver_label=sc.get("semver", "semver:major"),
            extra_labels=["milestone:v0.1", "area:syntax", "area:ir", "area:ai-ergonomics"],
        )
        spawned_ids.append(cid)
        log(f"[{TASK_KEY}] Spawned follow-up card #{cid}: {sc['title']}")

    if not passed:
        return {"key": TASK_KEY, "task_id": tid, "converged": False, "spawned_ids": spawned_ids}

    synth = commit_phase_a_synthesis(
        client,
        manifest,
        tid,
        bullet_summary=author_res.get("summary_bullets") or [f"Converged {DOC_REL}"],
        spawned_ids=spawned_ids,
        critic_confidence=final_conf,
        allow_git_push=ALLOW_GIT_PUSH,
    )
    synth["converged"] = True
    synth["winning_design_summary"] = author_res.get("winning_design_summary")
    synth["line_count"] = author_res.get("line_count")
    synth["spawned_ids"] = spawned_ids
    return synth


try:
    result = await with_budget(main_workflow, max_seconds=MAX_SECONDS, max_agents=40)
except BudgetExceeded as exc:
    log("Budget exceeded:", exc)
    result = {"budget_exceeded": str(exc)}

print(json.dumps(result, indent=2))
