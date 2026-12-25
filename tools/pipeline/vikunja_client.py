#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Minimal, secret-safe Vikunja REST v1 client for Project AION."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

DEFAULT_VIKUNJA_URL = "http://aion-vikunja:3456"
DEFAULT_PUBLIC_URL = "http://aion-vikunja:33100"
DEFAULT_TOKEN_PATH = Path("/home/dev/.config/vikunja/token")


class VikunjaError(RuntimeError):
    """Secret-safe Vikunja API error (never contains auth tokens)."""

    def __init__(self, method: str, endpoint: str, status: int, detail: str) -> None:
        super().__init__(f"Vikunja {method} {endpoint} failed ({status}): {detail[:400]}")
        self.method = method
        self.endpoint = endpoint
        self.status = status
        self.detail = detail[:400]


def _load_token(token_path: Path | None = None) -> str:
    path = token_path or Path(os.environ.get("VIKUNJA_TOKEN_PATH", str(DEFAULT_TOKEN_PATH)))
    if not path.is_file():
        raise FileNotFoundError(f"Vikunja token file missing at {path}")
    token = path.read_text(encoding="utf-8").strip()
    if not token:
        raise ValueError(f"Vikunja token file is empty at {path}")
    return token


class VikunjaClient:
    """Thin urllib-based Vikunja API v1 client with strict secret hygiene."""

    def __init__(
        self,
        base_url: str | None = None,
        public_url: str | None = None,
        token_path: Path | None = None,
        timeout: float = 15.0,
    ) -> None:
        raw_base = (base_url or os.environ.get("VIKUNJA_URL") or DEFAULT_VIKUNJA_URL).rstrip("/")
        self.api_base = raw_base if raw_base.endswith("/api/v1") else f"{raw_base}/api/v1"
        self.public_base = (
            public_url or os.environ.get("VIKUNJA_PUBLIC_URL") or DEFAULT_PUBLIC_URL
        ).rstrip("/")
        self._token = _load_token(token_path)
        self.timeout = timeout

    def _request(
        self,
        method: str,
        endpoint: str,
        payload: dict[str, Any] | None = None,
        params: dict[str, Any] | None = None,
    ) -> Any:
        ep = endpoint if endpoint.startswith("/") else f"/{endpoint}"
        url = f"{self.api_base}{ep}"
        if params:
            url = f"{url}?{urllib.parse.urlencode(params)}"
        data = None
        headers = {
            "Authorization": f"Bearer {self._token}",
            "Accept": "application/json",
        }
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers, method=method.upper())
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw.strip() else None
        except urllib.error.HTTPError as exc:
            body = ""
            try:
                body = exc.read().decode("utf-8", errors="replace")
            except Exception:
                body = str(exc.reason)
            # Strip token defensively if ever reflected
            if self._token and self._token in body:
                body = body.replace(self._token, "[REDACTED]")
            raise VikunjaError(method, ep, exc.code, body) from None
        except urllib.error.URLError as exc:
            raise VikunjaError(method, ep, 0, str(exc.reason)) from None

    def get(self, endpoint: str, params: dict[str, Any] | None = None) -> Any:
        return self._request("GET", endpoint, params=params)

    def put(self, endpoint: str, payload: dict[str, Any] | None = None) -> Any:
        return self._request("PUT", endpoint, payload=payload)

    def post(self, endpoint: str, payload: dict[str, Any] | None = None) -> Any:
        return self._request("POST", endpoint, payload=payload)

    def delete(self, endpoint: str) -> Any:
        return self._request("DELETE", endpoint)

    def paginate(self, endpoint: str, params: dict[str, Any] | None = None, per_page: int = 100) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        page = 1
        while True:
            q = dict(params or {})
            q["page"] = page
            q["per_page"] = per_page
            batch = self.get(endpoint, params=q) or []
            if not isinstance(batch, list) or not batch:
                break
            results.extend(batch)
            if len(batch) < per_page:
                break
            page += 1
        return results

    # --- Projects & Kanban Buckets ---

    def list_projects(self) -> list[dict[str, Any]]:
        return self.paginate("/projects")

    def create_project(self, title: str, identifier: str, description: str = "") -> dict[str, Any]:
        return self.put(
            "/projects",
            {"title": title, "identifier": identifier, "description": description},
        )

    def get_project_views(self, project_id: int) -> list[dict[str, Any]]:
        return self.get(f"/projects/{project_id}/views") or []

    def list_buckets(self, project_id: int, view_id: int) -> list[dict[str, Any]]:
        return self.get(f"/projects/{project_id}/views/{view_id}/buckets") or []

    def create_bucket(self, project_id: int, view_id: int, title: str, position: float) -> dict[str, Any]:
        return self.put(
            f"/projects/{project_id}/views/{view_id}/buckets",
            {"title": title, "position": position},
        )

    def update_bucket(self, project_id: int, view_id: int, bucket_id: int, title: str, position: float) -> dict[str, Any]:
        return self.post(
            f"/projects/{project_id}/views/{view_id}/buckets/{bucket_id}",
            {"title": title, "position": position},
        )

    def delete_bucket(self, project_id: int, view_id: int, bucket_id: int) -> Any:
        return self.delete(f"/projects/{project_id}/views/{view_id}/buckets/{bucket_id}")

    # --- Labels ---

    def list_labels(self) -> list[dict[str, Any]]:
        return self.paginate("/labels")

    def create_label(self, title: str, hex_color: str) -> dict[str, Any]:
        return self.put("/labels", {"title": title, "hex_color": hex_color.lstrip("#")})

    # --- Tasks, Relations & Comments ---

    def list_project_tasks(self, project_id: int) -> list[dict[str, Any]]:
        return self.paginate(f"/projects/{project_id}/tasks")

    def get_task(self, task_id: int) -> dict[str, Any]:
        return self.get(f"/tasks/{task_id}")

    def create_task(
        self,
        project_id: int,
        title: str,
        description: str,
        bucket_id: int | None = None,
        priority: int = 3,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "title": title,
            "description": description,
            "priority": priority,
        }
        if bucket_id is not None:
            payload["bucket_id"] = bucket_id
        return self.put(f"/projects/{project_id}/tasks", payload)

    def update_task(self, task_id: int, fields: dict[str, Any]) -> dict[str, Any]:
        current = self.get_task(task_id)
        merged = {
            "title": current["title"],
            "description": current.get("description", ""),
            "done": current.get("done", False),
            "priority": current.get("priority", 0),
            "bucket_id": current.get("bucket_id", 0),
            "project_id": current["project_id"],
        }
        merged.update(fields)
        return self.post(f"/tasks/{task_id}", merged)

    def move_task_to_bucket(self, project_id: int, view_id: int, task_id: int, bucket_id: int) -> Any:
        return self.post(
            f"/projects/{project_id}/views/{view_id}/buckets/{bucket_id}/tasks",
            {"task_id": task_id, "bucket_id": bucket_id, "project_view_id": view_id},
        )

    def add_label_to_task(self, task_id: int, label_id: int) -> Any:
        return self.put(f"/tasks/{task_id}/labels", {"label_id": label_id})

    def remove_label_from_task(self, task_id: int, label_id: int) -> Any:
        return self.delete(f"/tasks/{task_id}/labels/{label_id}")

    def add_relation(self, task_id: int, other_task_id: int, relation_kind: str) -> Any:
        return self.put(
            f"/tasks/{task_id}/relations",
            {"other_task_id": other_task_id, "relation_kind": relation_kind},
        )

    def list_comments(self, task_id: int) -> list[dict[str, Any]]:
        return self.paginate(f"/tasks/{task_id}/comments")

    def add_comment(self, task_id: int, html_comment: str) -> dict[str, Any]:
        return self.put(f"/tasks/{task_id}/comments", {"comment": html_comment})

    def attachment_url(self, task_id: int, attachment_id: int) -> str:
        return f"{self.public_base}/api/v1/tasks/{task_id}/attachments/{attachment_id}"
