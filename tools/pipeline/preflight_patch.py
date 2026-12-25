#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Stateless preflight & anti-spec-tampering gate for Project AION.

Enforces:
  1. Zero symlinks, hardlinks, or junctions.
  2. Strict path boundaries (docs/*.md only in Phase A; never .agents/state/ or secrets).
  3. Secret hygiene (no bearer tokens, private keys, or Vikunja tk_ credentials).
  4. Cryptographic contract_hash & oracle_hash tamper gate on .ain/.aic JSONL files
     (leaf implementation tasks are structurally blocked from mutating locked hashes).
  5. Tree-first documentation line caps (_LANG_INDEX.md <= 180 lines; non-leaf/index <= 300).
  6. Fast stateless syntax-only checks (py_compile, JSON/JSONL schema, optional rustc/clang syntax).
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import py_compile
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent.parent

SECRET_PATTERNS = [
    re.compile(r"\btk_[A-Za-z0-9_\-]{20,}\b"),
    re.compile(r"Authorization:\s*Bearer\s+[A-Za-z0-9_\-\.]{16,}", re.IGNORECASE),
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
]

FORBIDDEN_PATH_PREFIXES = (
    ".agents/state/",
    ".git/",
)

INDEX_MAX_LINES = 180
DOC_MAX_LINES = 300
STRICT_300_DOCS = {
    "docs/00_VISION_AND_COMPARISON.md",
    "docs/ROADMAP.md",
    "docs/00_MASTER_CONTRACTS.md",
}


def _canonical_blake3(obj: Any) -> str:
    """Compute BLAKE3-256 over canonical CBOR (or canonical sorted JSON fallback)."""
    try:
        import blake3  # type: ignore
        import cbor2  # type: ignore

        raw = cbor2.dumps(obj, canonical=True)
        return blake3.blake3(raw).hexdigest()
    except ImportError:
        raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
        try:
            import blake3  # type: ignore

            return blake3.blake3(raw).hexdigest()
        except ImportError:
            return "sha256:" + hashlib.sha256(raw).hexdigest()


def extract_node_hashes(jsonl_text: str, rel_path: str) -> tuple[dict[str, dict[str, str]], list[str]]:
    """Parse canonical JSONL .ain/.aic records and compute 4-way split hashes."""
    errors: list[str] = []
    nodes: dict[str, dict[str, str]] = {}
    for lineno, line in enumerate(jsonl_text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(";;") or stripped.startswith("#"):
            continue
        try:
            rec = json.loads(stripped)
        except json.JSONDecodeError as exc:
            errors.append(f"{rel_path}:{lineno}: invalid JSONL record: {exc}")
            continue
        if not isinstance(rec, dict):
            errors.append(f"{rel_path}:{lineno}: AST record must be a JSON object")
            continue
        node_id = str(rec.get("id") or rec.get("node_id") or f"line_{lineno}")
        contract_obj = rec.get("contract")
        oracle_obj = rec.get("scalar_oracle") if "scalar_oracle" in rec else rec.get("scalar-oracle")
        body_obj = rec.get("variants") if "variants" in rec else rec.get("body")
        policy_obj = rec.get("policy")

        computed_contract = _canonical_blake3(contract_obj) if contract_obj is not None else ""
        computed_oracle = _canonical_blake3(oracle_obj) if oracle_obj is not None else ""
        computed_body = _canonical_blake3(body_obj) if body_obj is not None else ""
        computed_policy = _canonical_blake3(policy_obj) if policy_obj is not None else ""

        # Enforce mandatory :scalar-oracle whenever :variants is non-empty
        if isinstance(rec.get("variants"), dict) and rec["variants"] and oracle_obj is None:
            errors.append(f"{rel_path}:{lineno} ({node_id}): non-empty variants requires mandatory scalar_oracle")

        # Enforce AST depth bound (<= 64)
        def _depth(x: Any, d: int = 0) -> int:
            if d > 65:
                return d
            if isinstance(x, dict):
                return max((_depth(v, d + 1) for v in x.values()), default=d)
            if isinstance(x, list):
                return max((_depth(v, d + 1) for v in x), default=d)
            return d

        if _depth(rec) > 64:
            errors.append(f"{rel_path}:{lineno} ({node_id}): AST nesting depth exceeds hard cap (64)")

        # Check declared vs computed hashes if present
        declared_contract = rec.get("contract_hash")
        if declared_contract and computed_contract and not computed_contract.startswith("sha256:"):
            if declared_contract != computed_contract:
                errors.append(
                    f"{rel_path}:{lineno} ({node_id}): contract_hash mismatch "
                    f"(declared={declared_contract[:12]}.. computed={computed_contract[:12]}..)"
                )

        nodes[node_id] = {
            "contract_hash": declared_contract or computed_contract,
            "oracle_hash": rec.get("oracle_hash") or computed_oracle,
            "body_hash": rec.get("body_hash") or computed_body,
            "policy_hash": rec.get("policy_hash") or computed_policy,
        }
    return nodes, errors


def check_patch_file(
    patch_path: Path | None,
    repo_root: Path,
    phase: str,
    allow_contract_change: bool,
) -> dict[str, Any]:
    errors: list[str] = []
    warnings: list[str] = []
    touched_files: list[str] = []

    if patch_path is not None:
        raw = patch_path.read_text(encoding="utf-8", errors="replace")
        # 1. Secret scan on patch
        for pat in SECRET_PATTERNS:
            if pat.search(raw):
                errors.append(f"Secret pattern detected in patch ({pat.pattern}); aborting immediately.")
        # 2. Symlink mode scan in git diff headers
        if re.search(r"^(?:new|old) file mode 120000$", raw, re.MULTILINE):
            errors.append("Symlink entry (mode 120000) detected in patch — symlinks are forbidden.")
        # 3. Extract touched paths
        for m in re.finditer(r"^\+\+\+ b/(.+)$", raw, re.MULTILINE):
            p = m.group(1).strip()
            if p != "/dev/null":
                touched_files.append(p)
    else:
        # Inspect working tree via git status --porcelain -uall
        proc = subprocess.run(
            ["git", "-C", str(repo_root), "status", "--porcelain", "-uall"],
            capture_output=True,
            text=True,
            check=True,
            shell=False,
        )
        for line in proc.stdout.splitlines():
            if not line.strip():
                continue
            path_part = line[3:].strip()
            if " -> " in path_part:
                path_part = path_part.split(" -> ", 1)[1].strip()
            touched_files.append(path_part)

    touched_files = sorted(set(touched_files))

    for rel in touched_files:
        # Path traversal / forbidden prefixes
        if rel.startswith("/") or ".." in Path(rel).parts:
            errors.append(f"Unsafe path outside workspace: {rel}")
            continue
        if any(rel.startswith(pref) for pref in FORBIDDEN_PATH_PREFIXES):
            errors.append(f"Forbidden state/git path modified: {rel}")
            continue
        if phase == "phase_a":
            if not (rel.startswith("docs/") and rel.endswith(".md")) and rel != "CHANGELOG.md":
                errors.append(f"Phase A allows docs/*.md (or CHANGELOG.md) only; disallowed file: {rel}")

        abs_path = repo_root / rel
        if abs_path.is_symlink():
            errors.append(f"Symlink forbidden on disk: {rel}")
            continue
        if abs_path.is_file():
            st = abs_path.stat()
            if st.st_nlink > 1:
                errors.append(f"Hardlink (nlink={st.st_nlink}) forbidden: {rel}")
            text = abs_path.read_text(encoding="utf-8", errors="replace")
            for pat in SECRET_PATTERNS:
                if pat.search(text):
                    errors.append(f"Secret pattern detected in {rel}")

            # Doc line caps
            line_count = len(text.splitlines())
            if rel == "docs/_LANG_INDEX.md" and line_count > INDEX_MAX_LINES:
                errors.append(f"docs/_LANG_INDEX.md has {line_count} lines (hard cap: {INDEX_MAX_LINES})")
            elif rel in STRICT_300_DOCS and line_count > DOC_MAX_LINES:
                errors.append(f"{rel} has {line_count} lines (hard cap: {DOC_MAX_LINES})")
            elif rel.startswith("docs/") and rel.endswith(".md") and line_count > DOC_MAX_LINES:
                warnings.append(
                    f"{rel} has {line_count} lines (> {DOC_MAX_LINES}); consider spawning child cards if non-leaf."
                )

            # Fast stateless syntax checks
            if rel.endswith(("_workflow.py", "_deep_loop.py", "_research_loop.py")):
                try:
                    compile(text, str(abs_path), "exec", flags=ast.PyCF_ALLOW_TOP_LEVEL_AWAIT)
                except SyntaxError as exc:
                    errors.append(f"Workflow Python syntax error in {rel}:{exc.lineno}: {exc.msg}")
            elif rel.endswith(".py"):
                try:
                    py_compile.compile(str(abs_path), doraise=True)
                except py_compile.PyCompileError as exc:
                    errors.append(f"Python syntax error in {rel}: {exc.msg}")
            elif rel.endswith(".json"):
                try:
                    json.loads(text)
                except json.JSONDecodeError as exc:
                    errors.append(f"Invalid JSON in {rel}: {exc}")
            elif rel.endswith(".aim"):
                try:
                    manifest_obj = json.loads(text)
                    if not isinstance(manifest_obj, dict):
                        errors.append(f"Invalid .aim manifest in {rel}: expected JSON object")
                except json.JSONDecodeError as exc:
                    errors.append(f"Invalid .aim JSON in {rel}: {exc}")
            elif rel.endswith((".ain", ".aic")):
                stripped_head = text.lstrip()
                if stripped_head.startswith("@"):
                    # Canonical C1t_cc braced format (RFC-011): enforce hygiene; AST/hash checks run in wave build.
                    if "\t" in text or "\r" in text:
                        errors.append(f"Invalid whitespace (tab/CR) in C1t_cc file {rel}")
                    if text.startswith("\ufeff"):
                        errors.append(f"Invalid UTF-8 BOM in C1t_cc file {rel}")
                    continue
                new_nodes, parse_errs = extract_node_hashes(text, rel)
                errors.extend(parse_errs)
                if not allow_contract_change:
                    # Compare against HEAD version to enforce cryptographic contract/oracle lock
                    head_proc = subprocess.run(
                        ["git", "-C", str(repo_root), "show", f"HEAD:{rel}"],
                        capture_output=True,
                        text=True,
                        shell=False,
                    )
                    if head_proc.returncode == 0:
                        old_nodes, _ = extract_node_hashes(head_proc.stdout, rel)
                        for nid, old_h in old_nodes.items():
                            if nid not in new_nodes:
                                errors.append(
                                    f"CONTRACT TAMPER BLOCKED: node {nid} removed from {rel} without RFC approval"
                                )
                                continue
                            new_h = new_nodes[nid]
                            if old_h["contract_hash"] and new_h["contract_hash"] != old_h["contract_hash"]:
                                errors.append(
                                    f"CONTRACT TAMPER BLOCKED: {rel} node {nid} altered contract_hash "
                                    f"({old_h['contract_hash'][:12]} -> {new_h['contract_hash'][:12]})"
                                )
                            if old_h["oracle_hash"] and new_h["oracle_hash"] != old_h["oracle_hash"]:
                                errors.append(
                                    f"ORACLE TAMPER BLOCKED: {rel} node {nid} altered oracle_hash "
                                    f"({old_h['oracle_hash'][:12]} -> {new_h['oracle_hash'][:12]})"
                                )

    return {
        "ok": len(errors) == 0,
        "phase": phase,
        "allow_contract_change": allow_contract_change,
        "touched_files": touched_files,
        "errors": errors,
        "warnings": warnings,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="AION stateless preflight & anti-tamper validator")
    parser.add_argument("--repo", type=Path, default=REPO_ROOT, help="Repository or worktree path")
    parser.add_argument("--patch", type=Path, default=None, help="Optional git diff patch file to inspect")
    parser.add_argument("--phase", choices=["phase_a", "phase_b", "any"], default="any")
    parser.add_argument(
        "--allow-contract-change",
        action="store_true",
        help="Allow contract_hash/oracle_hash changes (ONLY for human-approved RFC/Architect tasks)",
    )
    args = parser.parse_args()
    result = check_patch_file(args.patch, args.repo.resolve(), args.phase, args.allow_contract_change)
    print(json.dumps(result, indent=2))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
