#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Surgical parallel reconciliation workflow to close all 16 Global Cross-DAG
Consistency Barrier contradictions, re-audit all 46 docs, write
`docs/.phase_a_barrier_passed.json`, and unlock Macro-Phase B implementation.
"""

import json
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(WORKSPACES[0]) if WORKSPACES else Path("/workspace/aion")
PIPELINE_DIR = REPO_ROOT / "tools" / "pipeline"
if str(PIPELINE_DIR) not in sys.path:
    sys.path.insert(0, str(PIPELINE_DIR))

from aion_loop import (  # noqa: E402
    fetch_aion_tasks,
    load_manifest,
    sync_lang_index,
    write_phase_a_barrier,
)
from preflight_patch import check_patch_file  # noqa: E402
from vikunja_client import VikunjaClient  # noqa: E402

FIX_SCHEMA = {
    "type": "object",
    "properties": {
        "files_edited": {"type": "array", "items": {"type": "string"}},
        "fixes_applied": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["files_edited", "fixes_applied"],
}

AUDIT_SCHEMA = {
    "type": "object",
    "properties": {
        "passed": {"type": "boolean"},
        "contradictions": {"type": "array", "items": {"type": "string"}},
        "summary": {"type": "string"},
    },
    "required": ["passed", "contradictions", "summary"],
}

BATCHES = [
    (
        "Batch A: Core Governance & RFC-001/002/005",
        (
            "Fix these exact contradictions strictly inside your assigned files (DO NOT touch any other file, keep every doc <= 300 lines, DO NOT commit):\n"
            "Assigned files: `docs/00_MASTER_CONTRACTS.md`, `docs/rfcs/RFC-001_canonical_ast_and_containers.md`, "
            "`docs/rfcs/RFC-002_memory_model_and_shadow_borrow.md`, `docs/rfcs/RFC-005_mcp_roles_and_diagnostics.md`.\n\n"
            "1. `docs/00_MASTER_CONTRACTS.md`:\n"
            "   - Contract 1/2: Update baseline note to `RFC-011` (`C1t_cc` pretty-canonical braced `.aion` primary on disk, `B2-obj` MCP `json_schema` + post-parse string check, `B2` internal IPC, `Tuple-CBOR` `.aib` cache, `ByteLit`, 11 top-level kinds, 28 expr/atom tags, 68 `RESERVED_CONTRACT_KEYS`, `top_keys=58` per `RFC-013`).\n"
            "   - Contract 6: Update Tier-1 receipt formula to `BLAKE3-256(0xB1 || contract_hash || body_hash || u32_le(fp_reassoc_max_ulp) || verifier_version)` and Tier-2 `0xB2`; update `ESBMC` to two-stage (`--output-goto` cached outside cap; `--binary <capsule.goto> --bitwuzla --floatbv --overflow-check --unsigned-overflow-check`, `300 ms` symex+solve).\n"
            "   - Contract 11: Add `win_restricted_search_user_dirs` / `WIN_SEARCH_USER_DIRS` and `.aim` `fallback_local_now` (matching `RFC-008`).\n"
            "2. `docs/rfcs/RFC-001_canonical_ast_and_containers.md`:\n"
            "   - Add a clear top note that `RFC-011` supersedes the verbose JSONL primary format with `C1t_cc` braced `.aion` + `B2-obj` + `.aib` + `ByteLit` (11 top-level kinds, 28 expr/atom tags, 68 `RESERVED_CONTRACT_KEYS`).\n"
            "   - Line ~45: Unknown/future `:lang-epoch` **fails closed with `UNSUPPORTED_LANG_EPOCH`** (do NOT say it invokes `AutoUpgrade`!).\n"
            "   - Line ~144 & ~219: Move `mxcsr_guard` and `vzeroupper` into **`contract_hash` (`0xA1`)** (matching `SPEC-001`, `SPEC-002`, `RFC-003`, `RFC-006`, `RFC-008`, `RFC-010`).\n"
            "   - Line ~147: Update Tier-1 receipt key to `BLAKE3-256(0xB1 || contract_hash || body_hash || u32_le(fp_reassoc_max_ulp) || verifier_version)`.\n"
            "3. `docs/rfcs/RFC-002_memory_model_and_shadow_borrow.md`:\n"
            "   - Line ~98: Replace `mlock + cudaHostAlloc` with **`posix_memalign`/`mmap` + `mlock` + `cudaHostRegister`** (explicitly noting `cudaHostAlloc`/`cudaHostAllocWriteCombined` are BANNED for `cudaDeviceReset()` safety, matching `SPEC-RING-DMA-ABI`, `RFC-007`, `brainstorms/04`, `SPEC-AIB-LARGE-LUT`).\n"
            "4. `docs/rfcs/RFC-005_mcp_roles_and_diagnostics.md`:\n"
            "   - Add **`ingest_cpp_header`** (bounded read-only preview per `RFC-006` / `SPEC-CPP-SHIM-GEN` / `ROADMAP.md`) to the closed tool catalog (updating the count 11 -> 12 cleanly across the doc!).\n"
            "Always call `finish`."
        ),
    ),
    (
        "Batch B: RFC-008, RFC-010, RFC-011, RFC-012, RFC-013",
        (
            "Fix these exact contradictions strictly inside your assigned files (DO NOT touch any other file, keep every doc <= 300 lines, DO NOT commit):\n"
            "Assigned files: `docs/rfcs/RFC-008_dynamic_lib_gate_and_cross_dll_abi.md`, `docs/rfcs/RFC-010_complete_language_syntax_and_grammar.md`, "
            "`docs/rfcs/RFC-011_c1t_cc_codec_and_safety_syntax.md`, `docs/rfcs/RFC-012_const_tables_and_unit_newtypes.md`, "
            "`docs/rfcs/RFC-013_control_flow_return_try_and_loop_proofs.md`.\n\n"
            "1. `docs/rfcs/RFC-008_dynamic_lib_gate_and_cross_dll_abi.md`:\n"
            "   - Line ~16: Align `ExternCppNode` compact `B2`/`B2-obj` keys with canonical `research/03` (`T27`) table: **`k:\"Ext\"`, `li` (`lib_id`), `df` (`drop_fn`), `mx` (`mxcsr_guard`)** (replace `k:\"Ex\"`, `lb`, `dp`, `mg`). Also note any sibling reference check inside `RFC-008`.\n"
            "2. `docs/rfcs/RFC-010_complete_language_syntax_and_grammar.md`:\n"
            "   - Add explicit top note that `RFC-011` supersedes primary on-disk format with `C1t_cc` braced `.aion` + `B2-obj` + `.aib` + `ByteLit` (11 top-level kinds, 28 expr/atom tags, 68 `RESERVED_CONTRACT_KEYS`).\n"
            "   - Lines ~83, ~103: Add `win_restricted_search_user_dirs`, `WIN_SEARCH_USER_DIRS`, and `.aim` `fallback_local_now` matching `RFC-008`.\n"
            "3. `docs/rfcs/RFC-011_c1t_cc_codec_and_safety_syntax.md`:\n"
            "   - Lines ~199, ~201: Use sorted `flags(NON_ZERO,POW2)` and clarify `NO_PROLOGUE` is **emitter-synthesized** (not a source flag), matching `RFC-014`.\n"
            "   - Line ~255: **Forbid `aion.abi_min_align` on `NewtypeDecl`** (matching `RFC-012` & `RFC-014`).\n"
            "   - Line ~293: Update `top_keys = 57` -> **`top_keys = 58`** (registering `\"md\": \"max_depth\"` in `0xA1`, matching `RFC-013`).\n"
            "4. `docs/rfcs/RFC-012_const_tables_and_unit_newtypes.md`:\n"
            "   - Line ~114: Update `top_keys = 57` -> **`top_keys = 58`** (registering `\"md\": \"max_depth\"`, matching `RFC-013`).\n"
            "5. `docs/rfcs/RFC-013_control_flow_return_try_and_loop_proofs.md`:\n"
            "   - Line ~205: Fix stale claim that `RFC-005` is not yet authored (`docs/rfcs/RFC-005_mcp_roles_and_diagnostics.md` IS authored and `spec:green`!).\n"
            "Always call `finish`."
        ),
    ),
    (
        "Batch C: SPEC-001, SPEC-002, INFRA-001, INFRA-002",
        (
            "Fix these exact contradictions strictly inside your assigned files (DO NOT touch any other file, keep every doc <= 300 lines, DO NOT commit):\n"
            "Assigned files: `docs/specs/SPEC-001_complete_ast_nodes_and_op_catalog.md`, `docs/specs/SPEC-002_syntax_extensibility_and_epoch_evolution.md`, "
            "`docs/specs/INFRA-001_wave_conformance_runner.md`, `docs/specs/INFRA-002_windows_macos_cross_dll_ci.md`.\n\n"
            "1. `docs/specs/SPEC-001_complete_ast_nodes_and_op_catalog.md`:\n"
            "   - Add explicit top note referencing `RFC-011` (`C1t_cc` braced `.aion` + `B2-obj` + `.aib` + `ByteLit`, 11 top-level kinds, 28 expr/atom tags, 68 `RESERVED_CONTRACT_KEYS`, `top_keys=58`).\n"
            "   - Lines ~38-39, ~272: Add `LoadIsolation = \"win_restricted_search_user_dirs\"`, `RtldFlag = \"WIN_SEARCH_USER_DIRS\"`, and `.aim` `fallback_local_now` (matching `RFC-008`).\n"
            "   - Line ~101: Clarify `ForRange` `var + step` forbids `overflow=wrap` (matching `RFC-013`).\n"
            "   - Line ~103: Expand `Call.callee` to `CalleeIdent := Ident | (Ident \"::\" (\"wrap\"|\"raw\")) | \"::raw\"` (matching `RFC-012`).\n"
            "2. `docs/specs/SPEC-002_syntax_extensibility_and_epoch_evolution.md`:\n"
            "   - Add explicit top note referencing `RFC-011` (`C1t_cc` braced `.aion` + `B2-obj` + `.aib` + `ByteLit`, 11 top-level kinds, 28 expr/atom tags, 68 `RESERVED_CONTRACT_KEYS`, 4 `body_ext`-legal kinds).\n"
            "   - Line ~54: Update `aion.abi_min_align` allowed kinds to include `ConstDecl`/`MigrateDecl` (and explicitly forbid on `NewtypeDecl`, matching `RFC-012` & `RFC-014`).\n"
            "3. `docs/specs/INFRA-001_wave_conformance_runner.md`:\n"
            "   - Line ~3: Update status from `Draft (spec:review)` to `spec:green`.\n"
            "   - Lines ~88, ~104: Update `ESBMC` command to two-stage (`--output-goto` cached outside cap; `--binary <capsule.goto> --bitwuzla --floatbv --overflow-check --unsigned-overflow-check`, `300 ms` symex+solve; `--unwind 33` allowed for small constant loops).\n"
            "   - Lines ~180, ~236: Update Tier-1 receipt key to `BLAKE3-256(0xB1 || contract_hash || body_hash || u32_le(fp_reassoc_max_ulp) || verifier_version)`.\n"
            "4. `docs/specs/INFRA-002_windows_macos_cross_dll_ci.md`:\n"
            "   - Line ~3: Update status from `Draft (spec:review)` to `spec:green`.\n"
            "   - Line ~99: Update Tier-1 receipt key to `BLAKE3-256(0xB1 || contract_hash || body_hash || u32_le(fp_reassoc_max_ulp) || verifier_version)`.\n"
            "Always call `finish`."
        ),
    ),
    (
        "Batch D: RFC-006 ref, research/01..04, brainstorms/02",
        (
            "Fix these exact contradictions strictly inside your assigned files (DO NOT touch any other file, keep every doc <= 300 lines, DO NOT commit):\n"
            "Assigned files: `docs/rfcs/RFC-006_cpp_bridge_and_assimilation.md`, `docs/research/01_token_density_and_llguidance.md`, "
            "`docs/research/02_esbmc_compositional_benchmarks.md`, `docs/research/04_syntax_safety_and_missing_constructs.md`, "
            "`docs/brainstorms/02_evergreen_epochs_iree_hotswap.md`.\n\n"
            "1. `docs/rfcs/RFC-006_cpp_bridge_and_assimilation.md`:\n"
            "   - Line ~19 (or wherever `B2`/`B2-obj` `ExternCppNode` compact keys are cited): ensure canonical `k:\"Ext\"`, `li`, `df`, `mx` (matching `T27` / updated `RFC-008`).\n"
            "2. `docs/research/01_token_density_and_llguidance.md`:\n"
            "   - Line ~5: Add concise superseded note pointing to `T27` (`03_canonical_braced_and_tuple_codec.md`) and `RFC-011` (`C1t_cc` braced `.aion` primary on disk + `B2-obj` MCP `json_schema` + `.aib` CBOR cache).\n"
            "3. `docs/research/02_esbmc_compositional_benchmarks.md`:\n"
            "   - Line ~32: Remove `struct_size` claim on `AionHostCaps` (32-byte `AionHostCaps` has NO `struct_size` field per `SPEC-001`/`RFC-008`/`RFC-003`).\n"
            "   - Line ~134: Update Tier-1 receipt key to `BLAKE3-256(0xB1 || contract_hash || body_hash || u32_le(fp_reassoc_max_ulp) || verifier_version)`.\n"
            "4. `docs/research/04_syntax_safety_and_missing_constructs.md`:\n"
            "   - Lines ~36, ~40: Update atomic Epoch Quiescent Counter decrement from callee `__exit:` to **caller-side trampoline strictly AFTER callee return** (preventing unload-while-executing races, matching `RFC-002/004/008/009/011/013/014`).\n"
            "   - Lines ~97, ~115: Replace `split_cpu_pct` inside `@policy(...)` with `policy_ext` **`hybrid.gpu_ratio_pm` / `hybrid.cpu_simd_ratio_pm`** (keeping `Policy` closed at 20 keys).\n"
            "   - Line ~219: Move `@route` (`\"ro\"`) from `0xA4` to **`0xA3` (`body_hash`)** (matching `RFC-011` & `RFC-014`).\n"
            "5. `docs/brainstorms/02_evergreen_epochs_iree_hotswap.md`:\n"
            "   - Lines ~28, ~177: Remove collision claiming `0xFE`/`0xFF` for `egglog`/`MiniModelNode` (keep `0xFE` strictly for `RFC-006` `assimilate_receipt_hash` and `0xFF` reserved; cite `SPEC-EGGLOG-RULESET`'s **`0xB6..0xB8`** and `SPEC-MINI-MODEL-IREE`'s **`0xCB..0xCD`**!).\n"
            "Always call `finish`."
        ),
    ),
]


async def main_workflow(scope):
    phase("Parallel Surgical Reconciliation (4 Disjoint Batches)")
    fix_results = await parallel(
        BATCHES,
        lambda item: agent(
            item[1],
            schema=FIX_SCHEMA,
            role=item[0],
            type_name="self",
            model="inherit",
        ),
    )
    log("Reconciliation edits completed:", json.dumps(fix_results, indent=2))

    # Preflight check strictly docs/*.md
    pf = check_patch_file(None, REPO_ROOT, phase="phase_a", allow_contract_change=True)
    if not pf["ok"]:
        raise RuntimeError(f"Preflight failed after reconciliation: {pf['errors']}")

    # Re-run Global Cross-DAG Consistency Barrier Auditor
    phase("Global Cross-DAG Consistency Barrier (Re-Audit)")
    audit = await agent(
        f"Re-audit ALL markdown files under `{REPO_ROOT / 'docs'}` (`_LANG_INDEX.md`, `00_MASTER_CONTRACTS.md`, "
        f"`ROADMAP.md`, all `RFC-*.md`, `SPEC-*.md`, `INFRA-*.md`, `research/*.md`, `brainstorms/*.md`).\n"
        f"Verify ALL 16 previously reported contradictions are RESOLVED and check for any new contradictions in:\n"
        f"- `:ring-dma` (`cudaHostAlloc` banned vs `cudaHostRegister`),\n"
        f"- `0xA1..0xA4`, `0xB1` (`0xB1||contract||body||u32_le(ulp)||ver`), `0xB6..0xB8`, `0xCB..0xCD`, `0xFE`/`0xFF`, `@route`=`0xA3`, `mxcsr_guard`/`vzeroupper`=`0xA1`,\n"
        f"- `RFC-011` baseline (`C1t_cc` + `B2-obj` + `.aib` + `ByteLit`, 11 kinds, 28 expr/atom tags, 68 reserved keys, `top_keys=58`),\n"
        f"- `B2-obj` `ExternCppNode` compact keys (`k:\"Ext\"`, `li`, `df`, `mx`),\n"
        f"- `Call.callee`, `aion.abi_min_align` (banned on `NewtypeDecl`), `flags(NON_ZERO,POW2)`, `hybrid.gpu_ratio_pm`, `ForRange` no-wrap, future epochs fail-closed,\n"
        f"- Two-stage `ESBMC` (`--output-goto` + `--binary --bitwuzla --floatbv --overflow-check --unsigned-overflow-check`),\n"
        f"- 32B `AionHostCaps` (no `struct_size`), caller-side quiescent decrement, `WIN_SEARCH_USER_DIRS`/`fallback_local_now`,\n"
        f"- `ingest_cpp_header` in `RFC-005`, `RFC-005` existence note in `RFC-013`, and `INFRA-001`/`INFRA-002` `spec:green` headers.\n"
        f"Also verify every doc is `<= 300` lines (`_LANG_INDEX.md <= 180`). Always call `finish`.",
        schema=AUDIT_SCHEMA,
        role="Cross-DAG Barrier Re-Auditor",
        type_name="research",
        model="inherit",
    )
    log("Re-audit result:", json.dumps(audit, indent=2))

    # Commit reconciled docs cleanly & write docs/.phase_a_barrier_passed.json if passed
    manifest = load_manifest()
    client = VikunjaClient()
    tasks = fetch_aion_tasks(client, manifest)
    sync_lang_index(tasks, manifest)

    barrier_written = False
    if audit.get("passed"):
        write_phase_a_barrier(tasks, audit.get("summary", "Passed all cross-DAG checks"))
        barrier_written = True

    subprocess.run(["git", "-C", str(REPO_ROOT), "add", "docs/"], check=True, shell=False)
    st = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "diff", "--cached", "--name-only"],
        capture_output=True,
        text=True,
        check=True,
        shell=False,
    )
    commit_sha = ""
    if st.stdout.strip():
        msg = (
            "docs(barrier): reconcile all 16 cross-DAG contradictions and sign Phase-A barrier"
            if barrier_written
            else "docs(reconcile): fix cross-DAG contradictions (follow-up audit pending)"
        )
        subprocess.run(["git", "-C", str(REPO_ROOT), "commit", "-m", msg], check=True, shell=False)
        commit_sha = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "rev-parse", "--short", "HEAD"],
            capture_output=True,
            text=True,
            check=True,
            shell=False,
        ).stdout.strip()

    return {
        "fix_results": fix_results,
        "audit": audit,
        "barrier_passed": barrier_written,
        "commit_sha": commit_sha,
        "tokens_used": tokens_used(scope),
    }


try:
    result = await with_budget(main_workflow, max_seconds=2400, max_agents=12)
except BudgetExceeded as exc:
    log("Budget exceeded:", exc)
    result = {"budget_exceeded": str(exc)}

print(json.dumps(result, indent=2))
