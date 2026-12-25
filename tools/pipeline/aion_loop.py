#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Project AION Two-Macro-Phase Autonomous Loop Engine & CLI.

Provides:
  - Strict Vikunja isolation (project_id == manifest.project_id AND label workflow:aion)
  - Ready queue resolution for Macro-Phase A (Spec Convergence) & Macro-Phase B (Leaf Impl)
  - Hard-stop check for human `/approve` from `kuncarous` on `semver:major` & `pipeline:meta`
  - Pre-hydrated spec context bundler (`/tmp/aion_spec_ctx`)
  - Atomic `docs/_LANG_INDEX.md` generator (`tempfile.mkstemp` + `os.replace`)
  - Deterministic 0-token Python Phase-A commit synthesis (`shell=False`, `fcntl.flock`, `docs/*.md` check)
  - Dynamic DAG child-card spawner (`subtask` + `blocking` relations)
  - Global Cross-DAG Consistency Barrier (`docs/.phase_a_barrier_passed.json`)
  - Coordinated Phase-B wave verifier (`/opt/aion-build`, `prlimit`, `AION_CUDA_TEST_MEM_CAP_MB=1536`)
"""

from __future__ import annotations

import argparse
import contextlib
import datetime
import fcntl
import hashlib
import html
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Iterator

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent.parent
sys.path.insert(0, str(SCRIPT_DIR))

from preflight_patch import SECRET_PATTERNS, check_patch_file
from vikunja_client import VikunjaClient, VikunjaError

MANIFEST_PATH = REPO_ROOT / ".agents" / "state" / "vikunja_manifest.json"
LEASE_PATH = REPO_ROOT / ".agents" / "state" / "active_task.json"
BARRIER_PATH = REPO_ROOT / "docs" / ".phase_a_barrier_passed.json"
INDEX_PATH = REPO_ROOT / "docs" / "_LANG_INDEX.md"
MASTER_CONTRACTS_PATH = REPO_ROOT / "docs" / "00_MASTER_CONTRACTS.md"

WORKTREES_ROOT = Path("/opt/aion-worktrees")
BUILD_ROOT = Path("/opt/aion-build")
WAVE_PATCHES_DIR = Path("/tmp/aion_wave_patches")
SPEC_CTX_DIR = Path("/tmp/aion_spec_ctx")

HUMAN_APPROVER_USERNAME = "kuncarous"
HARD_STOP_LABELS = {"semver:major", "pipeline:meta"}
PHASE_A_PIPELINES = {"pipeline:brainstorm", "pipeline:research", "pipeline:rfc", "pipeline:infra", "pipeline:meta"}
SOLVER_PRLIMIT_BYTES = 8_589_934_592  # 8 GiB
SOLVER_TIMEOUT_MS = 300
CUDA_TEST_MEM_CAP_MB = 1536


def load_manifest() -> dict[str, Any]:
    if not MANIFEST_PATH.is_file():
        raise FileNotFoundError(
            f"Vikunja manifest not found at {MANIFEST_PATH}. Run bootstrap_vikunja.py first."
        )
    return json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))


def atomic_write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=".tmp_", suffix=path.suffix)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        os.replace(tmp_name, path)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


@contextlib.contextmanager
def repo_lease(task_id: int | str, operation: str) -> Iterator[None]:
    """Exclusive fcntl.flock lease on .agents/state/active_task.json."""
    LEASE_PATH.parent.mkdir(parents=True, exist_ok=True)
    with open(LEASE_PATH, "a+", encoding="utf-8") as fh:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        try:
            fh.seek(0)
            fh.truncate()
            json.dump(
                {
                    "task_id": task_id,
                    "operation": operation,
                    "pid": os.getpid(),
                    "acquired_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                },
                fh,
                indent=2,
            )
            fh.flush()
            yield
        finally:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


def task_label_titles(task: dict[str, Any]) -> set[str]:
    return {str(l.get("title", "")) for l in (task.get("labels") or [])}


def extract_task_key(title: str) -> str:
    m = re.match(r"^\[(T\d+)\]", title.strip())
    return m.group(1) if m else ""


def extract_doc_path(task: dict[str, Any], manifest: dict[str, Any]) -> str | None:
    key = extract_task_key(task.get("title", ""))
    seed = (manifest.get("seed_tasks") or {}).get(key)
    if seed and seed.get("doc"):
        return str(seed["doc"])
    desc = task.get("description") or ""
    m = re.search(r"<code>(docs/[^<]+\.md)</code>", desc)
    if m:
        return m.group(1)
    m2 = re.search(r"(docs/[A-Za-z0-9_./-]+\.md)", desc)
    return m2.group(1) if m2 else None


def fetch_aion_tasks(client: VikunjaClient, manifest: dict[str, Any]) -> dict[int, dict[str, Any]]:
    """Fetch ALL tasks strictly filtered by BOTH project_id AND workflow:aion."""
    pid = int(manifest["project_id"])
    raw_tasks = client.list_project_tasks(pid)
    tasks: dict[int, dict[str, Any]] = {}
    for t in raw_tasks:
        tid = int(t["id"])
        full = client.get_task(tid)
        if int(full.get("project_id", -1)) != pid:
            continue
        labels = task_label_titles(full)
        if manifest.get("isolation_label", "workflow:aion") not in labels:
            continue
        tasks[tid] = full
    return tasks


BOT_COMMENT_MARKERS = (
    "data-aion-bot",
    "Phase-A Critic Convergence",
    "Human Review Summary",
    "HARD-STOP: Critics converged",
    "awaiting explicit human",
)


def has_human_approval(client: VikunjaClient, task_id: int) -> bool:
    """Return True iff `kuncarous` posted a standalone human `/approve` command.

    Strictly ignores bot-authored comments (since the REST API token may be scoped
    to the same user account) and rejects `/approve` mentioned inline in prose.
    """
    comments = client.list_comments(task_id)
    for c in comments:
        author = (c.get("author") or {}).get("username", "")
        if author != HUMAN_APPROVER_USERNAME:
            continue
        raw_body = str(c.get("comment") or "")
        if any(marker in raw_body for marker in BOT_COMMENT_MARKERS):
            continue
        plain = html.unescape(re.sub(r"<[^>]+>", "\n", raw_body))
        for line in plain.splitlines():
            stripped = line.strip()
            if re.match(r"^/approve(?:\s|$)", stripped):
                return True
    return False


def is_upstream_spec_satisfied(upstream: dict[str, Any]) -> bool:
    labels = task_label_titles(upstream)
    return bool(upstream.get("done")) or ("spec:green" in labels)


def is_upstream_impl_satisfied(upstream: dict[str, Any]) -> bool:
    labels = task_label_titles(upstream)
    return bool(upstream.get("done")) or ("ai:needs-final-review" in labels)


def compute_queues(
    client: VikunjaClient,
    manifest: dict[str, Any],
    tasks: dict[int, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    tasks = tasks if tasks is not None else fetch_aion_tasks(client, manifest)
    phase_a_ready: list[dict[str, Any]] = []
    phase_a_awaiting_human: list[dict[str, Any]] = []
    phase_a_blocked: list[dict[str, Any]] = []
    spec_green_ids: list[int] = []
    phase_b_ready: list[dict[str, Any]] = []
    epics: list[dict[str, Any]] = []

    for tid in sorted(tasks.keys()):
        t = tasks[tid]
        labels = task_label_titles(t)
        key = extract_task_key(t.get("title", "")) or f"#{tid}"
        doc = extract_doc_path(t, manifest)
        blocked_by = [int(x["id"]) for x in (t.get("related_tasks") or {}).get("blocked", [])]
        blocked_by = [b for b in blocked_by if b in tasks]

        summary = {
            "id": tid,
            "key": key,
            "title": t["title"],
            "doc": doc,
            "labels": sorted(labels),
            "semver_major": bool(labels & HARD_STOP_LABELS),
            "blocked_by": blocked_by,
        }

        if "pipeline:epic" in labels:
            epics.append(summary)
            continue

        if "spec:green" in labels or t.get("done"):
            spec_green_ids.append(tid)
            if not t.get("done") and "ai:needs-final-review" not in labels:
                # Candidate for Macro-Phase B if it is an implementation card (not pure research/brainstorm)
                if not (labels & {"pipeline:research", "pipeline:brainstorm"}):
                    if all(is_upstream_impl_satisfied(tasks[b]) for b in blocked_by):
                        phase_b_ready.append(summary)
            continue

        # Not yet spec:green -> belongs in Macro-Phase A
        unsatisfied = [b for b in blocked_by if not is_upstream_spec_satisfied(tasks[b])]
        if unsatisfied:
            summary["unsatisfied_blockers"] = unsatisfied
            phase_a_blocked.append(summary)
        elif "ai:ready-for-review" in labels and summary["semver_major"]:
            # Critics already passed; check if kuncarous posted /approve
            if has_human_approval(client, tid):
                summary["human_approved_ready_to_promote"] = True
                phase_a_ready.append(summary)
            else:
                phase_a_awaiting_human.append(summary)
        else:
            phase_a_ready.append(summary)

    barrier_valid = check_phase_a_barrier(tasks, manifest)
    return {
        "project_id": manifest["project_id"],
        "total_aion_tasks": len(tasks),
        "epics_count": len(epics),
        "spec_green_ids": sorted(spec_green_ids),
        "phase_a_ready": phase_a_ready,
        "phase_a_awaiting_human": phase_a_awaiting_human,
        "phase_a_blocked": phase_a_blocked,
        "phase_a_barrier_passed": barrier_valid,
        "phase_b_ready": phase_b_ready if barrier_valid else [],
    }


def check_phase_a_barrier(tasks: dict[int, dict[str, Any]], manifest: dict[str, Any]) -> bool:
    """Verify docs/.phase_a_barrier_passed.json matches EVERY active non-epic card's spec:green state."""
    if not BARRIER_PATH.is_file():
        return False
    try:
        marker = json.loads(BARRIER_PATH.read_text(encoding="utf-8"))
    except Exception:
        return False
    active_non_epic = sorted(
        tid for tid, t in tasks.items() if "pipeline:epic" not in task_label_titles(t)
    )
    all_green = all(
        ("spec:green" in task_label_titles(tasks[tid]) or tasks[tid].get("done"))
        for tid in active_non_epic
    )
    if not all_green:
        return False
    return sorted(marker.get("spec_green_task_ids", [])) == active_non_epic


def write_phase_a_barrier(tasks: dict[int, dict[str, Any]], audit_summary: str) -> dict[str, Any]:
    active_non_epic = sorted(
        tid for tid, t in tasks.items() if "pipeline:epic" not in task_label_titles(t)
    )
    doc_hashes: dict[str, str] = {}
    for md in sorted((REPO_ROOT / "docs").rglob("*.md")):
        rel = md.relative_to(REPO_ROOT).as_posix()
        doc_hashes[rel] = hashlib.sha256(md.read_bytes()).hexdigest()
    payload = {
        "schema_version": 1,
        "passed_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "spec_green_task_ids": active_non_epic,
        "doc_sha256": doc_hashes,
        "audit_summary": audit_summary[:1000],
    }
    atomic_write_text(BARRIER_PATH, json.dumps(payload, indent=2, sort_keys=True) + "\n")
    return payload


def sync_lang_index(tasks: dict[int, dict[str, Any]], manifest: dict[str, Any]) -> Path:
    """Atomically regenerate docs/_LANG_INDEX.md strictly <= 180 lines."""
    lines = [
        "# AION Language Specification Index (`_LANG_INDEX`)",
        "",
        "> Auto-synced atomic index (`<= 180` lines). Canonical specs live exclusively in `/workspace/aion/docs/`.",
        "",
        "## Core Governance & Vision",
        "| Doc | Purpose | SemVer |",
        "| :--- | :--- | :--- |",
        "| `docs/00_VISION_AND_COMPARISON.md` | Paradigm shift, 7 pillars, Blood/Rattle/C++/Rust matrix | minor |",
        "| `docs/ROADMAP.md` | `v0.1`..`v1.0` milestones, crate map, exit gates, WSL2 caps | minor |",
        "| `docs/00_MASTER_CONTRACTS.md` | 11 foundational invariants (AST, memory, proofs, cross-DLL ABI) | major |",
        "",
        "## Active Phase-A Specifications & Studies",
        "| Ref | ID | Doc | Pipeline | SemVer | Status |",
        "| :--- | :---: | :--- | :--- | :--- | :--- |",
    ]
    for tid in sorted(tasks.keys()):
        t = tasks[tid]
        labels = task_label_titles(t)
        if "pipeline:epic" in labels:
            continue
        key = extract_task_key(t["title"]) or f"#{tid}"
        doc = extract_doc_path(t, manifest) or "(unassigned)"
        pipe = next((l.split(":", 1)[1] for l in sorted(labels) if l.startswith("pipeline:")), "spec")
        sv = next((l.split(":", 1)[1] for l in sorted(labels) if l.startswith("semver:")), "minor")
        if t.get("done"):
            status = "Done"
        elif "spec:green" in labels:
            status = "spec:green"
        elif "ai:ready-for-review" in labels:
            status = "awaiting:/approve"
        elif "ai:proposal" in labels or "ai:investigating" in labels:
            status = "in-critic"
        else:
            status = "pending"
        lines.append(f"| `{key}` | {tid} | `{doc}` | {pipe} | {sv} | {status} |")

    lines.append("")
    lines.append("## Milestone Epics")
    for tid in sorted(tasks.keys()):
        t = tasks[tid]
        labels = task_label_titles(t)
        if "pipeline:epic" not in labels:
            continue
        key = extract_task_key(t["title"]) or f"#{tid}"
        lines.append(f"- `{key}` (#{tid}): {t['title'].replace(f'[{key}] ', '')}")

    if len(lines) > 178:
        lines = lines[:177] + ["<!-- Truncated to enforce <=180-line index invariant -->"]
    atomic_write_text(INDEX_PATH, "\n".join(lines) + "\n")
    return INDEX_PATH


def hydrate_spec_context(
    client: VikunjaClient,
    manifest: dict[str, Any],
    task_id: int,
    tasks: dict[int, dict[str, Any]] | None = None,
) -> Path:
    """Create minimal pre-hydrated context bundle in /tmp/aion_spec_ctx/task_<id>.md."""
    SPEC_CTX_DIR.mkdir(parents=True, exist_ok=True)
    tasks = tasks if tasks is not None else fetch_aion_tasks(client, manifest)
    task = tasks[task_id]
    key = extract_task_key(task["title"]) or f"#{task_id}"
    doc_rel = extract_doc_path(task, manifest)
    blocked_ids = [
        int(x["id"])
        for x in (task.get("related_tasks") or {}).get("blocked", [])
        if int(x["id"]) in tasks
    ]

    parts: list[str] = [
        f"# Pre-Hydrated Context Bundle — {key} (Task #{task_id})",
        f"- **Title:** {task['title']}",
        f"- **Target Canonical Doc:** `{doc_rel or 'TBD'}`",
        f"- **Labels:** `{', '.join(sorted(task_label_titles(task)))}`",
        "",
        "## 1. Index (`docs/_LANG_INDEX.md`)",
        INDEX_PATH.read_text(encoding="utf-8") if INDEX_PATH.is_file() else "(missing)",
        "",
        "## 2. Master Contracts (`docs/00_MASTER_CONTRACTS.md`)",
        MASTER_CONTRACTS_PATH.read_text(encoding="utf-8") if MASTER_CONTRACTS_PATH.is_file() else "(missing)",
        "",
    ]

    if blocked_ids:
        parts.append("## 3. Exact Upstream Blocking Specs (Compact References — Read Sections On Demand)")
        for bid in blocked_ids:
            up = tasks[bid]
            up_doc = extract_doc_path(up, manifest)
            if up_doc and (REPO_ROOT / up_doc).is_file():
                lines = (REPO_ROOT / up_doc).read_text(encoding="utf-8").splitlines()
                excerpt = "\n".join(lines[:32])
                parts.append(f"### Upstream #{bid}: {up['title']} (`{up_doc}`, {len(lines)} lines)")
                parts.append(excerpt)
                if len(lines) > 32:
                    parts.append(f"*(Truncated; use `read_file` on `{REPO_ROOT / up_doc}` only for sections you directly depend on.)*")
            else:
                parts.append(f"### Upstream #{bid}: {up['title']} (`{up_doc}` — not yet on disk)")
            parts.append("")

    if doc_rel and (REPO_ROOT / doc_rel).is_file():
        parts.append(f"## 4. Current Target Document (`{doc_rel}`)")
        parts.append((REPO_ROOT / doc_rel).read_text(encoding="utf-8"))

    out_path = SPEC_CTX_DIR / f"task_{task_id}.md"
    atomic_write_text(out_path, "\n".join(parts) + "\n")
    return out_path


def spawn_child_card(
    client: VikunjaClient,
    manifest: dict[str, Any],
    parent_task_id: int,
    blocking_task_id: int | None,
    title: str,
    doc_path: str,
    summary_html: str,
    pipeline_label: str = "pipeline:rfc",
    semver_label: str = "semver:minor",
    extra_labels: list[str] | None = None,
) -> int:
    """Spawn a new workflow:aion child card with title dedup + subtask + optional blocking links."""
    pid = int(manifest["project_id"])
    view_id = int(manifest["kanban_view_id"])
    buckets = manifest["buckets"]
    labels_map = manifest["labels"]
    target_bucket = buckets["Intake / Brainstorm"] if pipeline_label == "pipeline:brainstorm" else buckets["Research & RFC"]

    # Deduplicate against existing project tasks (normalized title or exact doc path)
    norm_title = re.sub(r"\s+", " ", title.strip()).lower()
    existing_tasks = client.list_project_tasks(pid)
    for t in existing_tasks:
        t_norm = re.sub(r"\s+", " ", str(t.get("title", "")).strip()).lower()
        if t_norm == norm_title:
            return int(t["id"])

    desc = (
        f"<h3>Spawned Child Card</h3>"
        f"<p>{summary_html}</p>"
        f"<ul><li><strong>Canonical Doc:</strong> <code>{html.escape(doc_path)}</code></li>"
        f"<li><strong>Spawned From Parent Task:</strong> #{parent_task_id}</li></ul>"
    )
    created = client.create_task(pid, title, desc, bucket_id=target_bucket, priority=3)
    new_id = int(created["id"])
    try:
        client.move_task_to_bucket(pid, view_id, new_id, target_bucket)
    except VikunjaError:
        pass

    want_labels = ["workflow:aion", pipeline_label, semver_label] + (extra_labels or [])
    for lbl in want_labels:
        if lbl in labels_map:
            try:
                client.add_label_to_task(new_id, int(labels_map[lbl]))
            except VikunjaError:
                pass

    try:
        client.add_relation(parent_task_id, new_id, "subtask")
    except VikunjaError:
        pass
    if blocking_task_id is not None:
        try:
            client.add_relation(new_id, blocking_task_id, "blocking")
        except VikunjaError:
            pass
    return new_id


def commit_phase_a_synthesis(
    client: VikunjaClient,
    manifest: dict[str, Any],
    task_id: int,
    bullet_summary: list[str],
    spawned_ids: list[int] | None = None,
    critic_confidence: float = 0.90,
    allow_git_push: bool = False,
) -> dict[str, Any]:
    """Deterministic 0-token Python Phase A commit + Vikunja state transition.

    Enforces:
      - fcntl.flock lease
      - Strict `docs/*.md` (and CHANGELOG.md) only check via `git status --porcelain -uall`
      - Preflight validation (`preflight_patch.py`)
      - Hard-stop on `semver:major` / `pipeline:meta` unless `kuncarous` has posted `/approve`
      - Raw-HTML Vikunja comment `<= 30` lines
    """
    spawned_ids = spawned_ids or []
    tasks = fetch_aion_tasks(client, manifest)
    task = tasks[task_id]
    labels = task_label_titles(task)
    key = extract_task_key(task["title"]) or f"#{task_id}"
    doc_rel = extract_doc_path(task, manifest) or "docs/"
    needs_human = bool(labels & HARD_STOP_LABELS)
    human_approved = has_human_approval(client, task_id) if needs_human else True

    with repo_lease(task_id, "phase_a_commit"):
        # Regenerate _LANG_INDEX.md atomically before committing
        sync_lang_index(tasks, manifest)

        # Preflight strict Phase A check ONLY on this card's own doc + _LANG_INDEX.md
        # (prevents parallel Phase-A sibling drafts from blocking or being swept into this commit)
        target_paths = [p for p in [doc_rel, "docs/_LANG_INDEX.md"] if p and (REPO_ROOT / p).is_file()]
        pf_st = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "status", "--porcelain", "-uall"],
            capture_output=True,
            text=True,
            check=True,
            shell=False,
        )
        for ln in pf_st.stdout.splitlines():
            if not ln.strip():
                continue
            p = ln[3:].strip().split(" -> ")[-1]
            if not (p.startswith("docs/") and p.endswith(".md")) and p != "CHANGELOG.md":
                raise RuntimeError(f"Refusing Phase A commit: non-doc file dirty: {p}")

        # Validate line caps, hardlink/symlink ban & secret hygiene strictly on our target doc and index
        for rel in target_paths:
            abs_p = REPO_ROOT / rel
            if abs_p.is_symlink():
                raise RuntimeError(f"Symlink forbidden: {rel}")
            if abs_p.stat().st_nlink > 1:
                raise RuntimeError(f"Hardlink forbidden: {rel}")
            txt = abs_p.read_text(encoding="utf-8")
            for pat in SECRET_PATTERNS:
                if pat.search(txt):
                    raise RuntimeError(f"Secret pattern detected in {rel}")
            if rel == "docs/_LANG_INDEX.md" and len(txt.splitlines()) > 180:
                raise RuntimeError("docs/_LANG_INDEX.md exceeds 180 lines")
            if len(txt.splitlines()) > 300:
                raise RuntimeError(f"{rel} exceeds 300-line cap")

        if target_paths:
            subprocess.run(
                ["git", "-C", str(REPO_ROOT), "add", "--", *target_paths],
                check=True,
                shell=False,
            )
            staged = subprocess.run(
                ["git", "-C", str(REPO_ROOT), "diff", "--cached", "--name-only"],
                capture_output=True,
                text=True,
                check=True,
                shell=False,
            )
            if staged.stdout.strip():
                msg = f"docs({key.lower()}): converge {Path(doc_rel).name} (critic conf={critic_confidence:.2f})"
                subprocess.run(
                    ["git", "-C", str(REPO_ROOT), "commit", "-m", msg],
                    check=True,
                    shell=False,
                )
        sha_proc = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "rev-parse", "--short", "HEAD"],
            capture_output=True,
            text=True,
            check=True,
            shell=False,
        )
        commit_sha = sha_proc.stdout.strip()
        if allow_git_push:
            subprocess.run(["git", "-C", str(REPO_ROOT), "push", "origin", "main"], check=True, shell=False)

    # Update Vikunja bucket & labels
    pid = int(manifest["project_id"])
    view_id = int(manifest["kanban_view_id"])
    buckets = manifest["buckets"]
    lmap = manifest["labels"]

    if needs_human and not human_approved:
        target_bucket = buckets["Spec Loop (Critic)"]
        add_lbls = ["ai:ready-for-review"]
        status_banner = "HARD-STOP: Critics converged (awaiting explicit human <code>/approve</code> from <code>kuncarous</code> for <code>semver:major</code>)."
    else:
        target_bucket = buckets["Spec Green (Barrier)"]
        add_lbls = ["spec:green"]
        status_banner = "Promoted to <code>Spec Green (Barrier)</code> with label <code>spec:green</code>."

    try:
        client.move_task_to_bucket(pid, view_id, task_id, target_bucket)
    except VikunjaError:
        pass
    for lbl in add_lbls:
        if lbl in lmap:
            try:
                client.add_label_to_task(task_id, int(lmap[lbl]))
            except VikunjaError:
                pass

    # Refresh index after label update
    updated_tasks = fetch_aion_tasks(client, manifest)
    with repo_lease(task_id, "sync_index_post_transition"):
        sync_lang_index(updated_tasks, manifest)
        st2 = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "status", "--porcelain", "docs/_LANG_INDEX.md"],
            capture_output=True,
            text=True,
            check=True,
            shell=False,
        )
        if st2.stdout.strip():
            subprocess.run(["git", "-C", str(REPO_ROOT), "add", "docs/_LANG_INDEX.md"], check=True, shell=False)
            subprocess.run(
                ["git", "-C", str(REPO_ROOT), "commit", "-m", f"docs(index): update status for {key}"],
                check=True,
                shell=False,
            )

    # Concise <= 30-line raw HTML comment
    bullets_html = "".join(f"<li>{html.escape(b[:240])}</li>" for b in bullet_summary[:8])
    spawned_str = ", ".join(f"#{sid}" for sid in spawned_ids) if spawned_ids else "none"
    comment_html = (
        f'<div data-aion-bot="1">'
        f"<h3>Phase-A Critic Convergence — {html.escape(key)}</h3>"
        f"<p>{status_banner}</p>"
        f"<ul>"
        f"<li><strong>Canonical Doc:</strong> <code>{html.escape(doc_rel)}</code></li>"
        f"<li><strong>Git Commit:</strong> <code>{html.escape(commit_sha)}</code></li>"
        f"<li><strong>Critic Confidence:</strong> <code>{critic_confidence:.2f}</code></li>"
        f"<li><strong>Spawned Task IDs:</strong> <code>{html.escape(spawned_str)}</code></li>"
        f"{bullets_html}"
        f"</ul></div>"
    )
    client.add_comment(task_id, comment_html)

    return {
        "task_id": task_id,
        "key": key,
        "doc": doc_rel,
        "commit_sha": commit_sha,
        "promoted_spec_green": not (needs_human and not human_approved),
        "awaiting_human_approval": needs_human and not human_approved,
    }


def run_coordinated_wave_build() -> dict[str, Any]:
    """Run ONE coordinated Phase-B verification pass in /opt/aion-build."""
    BUILD_ROOT.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["CARGO_TARGET_DIR"] = str(BUILD_ROOT / "cargo")
    env["SCCACHE_DIR"] = "/opt/sccache"
    env["RUSTC_WRAPPER"] = "/usr/local/cargo/bin/sccache"
    env["CCACHE_DIR"] = "/opt/ccache"
    env["AION_CUDA_TEST_MEM_CAP_MB"] = str(CUDA_TEST_MEM_CAP_MB)
    env["CUDAHOSTCXX"] = "/usr/bin/g++-13"

    steps: list[dict[str, Any]] = []
    cargo_toml = REPO_ROOT / "Cargo.toml"
    if cargo_toml.is_file():
        for name, cmd in [
            ("cargo_test", ["cargo", "test", "--workspace", "--all-targets"]),
            ("cargo_clippy", ["cargo", "clippy", "--workspace", "--all-targets", "--", "-D", "warnings"]),
        ]:
            proc = subprocess.run(cmd, cwd=str(REPO_ROOT), env=env, capture_output=True, text=True, shell=False)
            steps.append(
                {
                    "step": name,
                    "rc": proc.returncode,
                    "stdout_tail": proc.stdout[-1500:],
                    "stderr_tail": proc.stderr[-1500:],
                }
            )
            if proc.returncode != 0:
                return {"ok": False, "steps": steps}
    else:
        steps.append({"step": "cargo_workspace", "rc": 0, "note": "No Cargo.toml yet (Phase A only)"})
    return {"ok": True, "steps": steps}


def main() -> int:
    parser = argparse.ArgumentParser(description="Project AION Autonomous Loop CLI & Helpers")
    parser.add_argument("--status", action="store_true", help="Print live Vikunja DAG queue status")
    parser.add_argument("--dry-run", action="store_true", help="Dry-run scheduler & print next actions")
    parser.add_argument("--sync-index", action="store_true", help="Regenerate docs/_LANG_INDEX.md atomically")
    parser.add_argument("--hydrate", type=int, default=None, help="Hydrate /tmp/aion_spec_ctx/task_<id>.md")
    parser.add_argument("--wave-build", action="store_true", help="Run coordinated Phase-B wave build")
    args = parser.parse_args()

    manifest = load_manifest()
    client = VikunjaClient()
    tasks = fetch_aion_tasks(client, manifest)

    if args.sync_index:
        p = sync_lang_index(tasks, manifest)
        print(json.dumps({"synced_index": str(p), "lines": len(p.read_text().splitlines())}, indent=2))
        return 0

    if args.hydrate is not None:
        p = hydrate_spec_context(client, manifest, args.hydrate, tasks)
        print(json.dumps({"hydrated_bundle": str(p), "bytes": p.stat().st_size}, indent=2))
        return 0

    if args.wave_build:
        res = run_coordinated_wave_build()
        print(json.dumps(res, indent=2))
        return 0 if res["ok"] else 1

    queues = compute_queues(client, manifest, tasks)
    if args.dry_run:
        queues["dry_run_next_phase_a"] = [
            {"id": c["id"], "key": c["key"], "doc": c["doc"], "semver_major": c["semver_major"]}
            for c in queues["phase_a_ready"][:4]
        ]
    print(json.dumps(queues, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
