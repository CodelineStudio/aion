#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Wave 11 #88: v0.4 GPU matrix check (Slang/SPIR-V validation + CUDA sm_120 check)."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from typing import Any


REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_AION_BIN = "/opt/aion-build/cargo/debug/aion"
DEFAULT_MODULE = REPO_ROOT / "examples" / "wave3_simd_gpu.aion"
CUDA_MEM_CAP_MB = 1536
DEFAULT_TIMEOUT_S = 180

SPIRV_SUMMARY_RE = re.compile(
    r"slang\s+spirv\s+validated:\s+entry=(?P<entry>\S+)\s+bytes=(?P<bytes>\d+)"
)


def find_aion_bin(explicit: str | None) -> str | None:
    candidate = explicit or DEFAULT_AION_BIN
    path = Path(candidate)
    if path.is_file() and not path.is_symlink():
        return str(path)
    resolved = shutil.which(candidate)
    if resolved is not None:
        return resolved
    return None


def _clamp_mem_cap_mb(value: int) -> int:
    if value <= 0:
        raise ValueError("--mem-cap-mb must be > 0")
    return min(value, CUDA_MEM_CAP_MB)


def _as_optional_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    return None


def _as_optional_float(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    return None


def _parse_spirv_output(
    stdout: str,
    stderr: str,
    returncode: int,
    raw_errors: list[str],
) -> tuple[bool, int | None, str | None]:
    if returncode != 0:
        detail = stderr.strip() or stdout.strip() or f"exit code {returncode}"
        raw_errors.append(f"spirv-check failed (rc={returncode}): {detail}")
        return False, None, None

    text = stdout.strip()
    if not text:
        raw_errors.append("spirv-check succeeded with empty stdout")
        return False, None, None

    if text.startswith("{"):
        try:
            payload = json.loads(text)
        except json.JSONDecodeError as exc:
            raw_errors.append(f"spirv-check invalid JSON output: {exc}")
            return False, None, None
        if not isinstance(payload, dict):
            raw_errors.append("spirv-check JSON output is not an object")
            return False, None, None
        spirv_bytes = _as_optional_int(
            payload.get("spirv_bytes", payload.get("bytes"))
        )
        entry_raw = payload.get("entry")
        entry = entry_raw if isinstance(entry_raw, str) else None
        ok = bool(payload.get("ok", True)) and spirv_bytes is not None and spirv_bytes > 0
        if not ok:
            raw_errors.append(f"spirv-check JSON reported failure or missing bytes: {text}")
        return ok, spirv_bytes, entry

    match = SPIRV_SUMMARY_RE.search(text)
    if match is None:
        raw_errors.append(f"spirv-check unrecognized stdout format: {text}")
        return False, None, None

    spirv_bytes = int(match.group("bytes"))
    entry = match.group("entry")
    if spirv_bytes <= 0:
        raw_errors.append(f"spirv-check reported non-positive SPIR-V size: {spirv_bytes}")
        return False, spirv_bytes, entry
    return True, spirv_bytes, entry


def _parse_cuda_output(
    stdout: str,
    stderr: str,
    returncode: int,
    raw_errors: list[str],
) -> dict[str, Any]:
    parsed: dict[str, Any] = {
        "cuda_ok": False,
        "cuda_mem_cap_mb": None,
        "cuda_backend": None,
        "cuda_free_mb": None,
        "cuda_total_mb": None,
        "cuda_alloc_bytes": None,
        "dot_abs_err": None,
        "clamp_max_err": None,
        "cuda_kernels_checked": [],
    }

    if returncode != 0:
        detail = stderr.strip() or stdout.strip() or f"exit code {returncode}"
        raw_errors.append(f"gpu-check failed (rc={returncode}): {detail}")
        # Attempt to salvage structured JSON fields if present on stdout.
        if not stdout.strip().startswith("{"):
            return parsed

    text = stdout.strip()
    if not text:
        if returncode == 0:
            raw_errors.append("gpu-check succeeded with empty stdout")
        return parsed

    try:
        outer = json.loads(text)
    except json.JSONDecodeError as exc:
        raw_errors.append(f"gpu-check invalid JSON output: {exc}")
        return parsed

    if not isinstance(outer, dict):
        raw_errors.append("gpu-check JSON output is not an object")
        return parsed

    inner: dict[str, Any] = {}
    raw_detail = outer.get("detail")
    if isinstance(raw_detail, str) and raw_detail.strip().startswith("{"):
        try:
            detail_obj = json.loads(raw_detail)
            if isinstance(detail_obj, dict):
                inner = detail_obj
            else:
                raw_errors.append("gpu-check detail JSON is not an object")
        except json.JSONDecodeError as exc:
            raw_errors.append(f"gpu-check invalid detail JSON: {exc}")
    elif isinstance(raw_detail, dict):
        inner = raw_detail

    outer_ok = bool(outer.get("ok", False))
    inner_ok = bool(inner.get("ok", True)) if inner else True
    mem_cap_mb = _as_optional_int(outer.get("mem_cap_mb", inner.get("mem_cap_mb")))
    backend_raw = outer.get("backend", inner.get("backend"))
    backend = backend_raw if isinstance(backend_raw, str) else None
    free_mb = _as_optional_int(inner.get("free_mb", outer.get("free_mb")))
    total_mb = _as_optional_int(inner.get("total_mb", outer.get("total_mb")))
    alloc_bytes = _as_optional_int(inner.get("alloc_bytes", outer.get("alloc_bytes")))
    dot_abs_err = _as_optional_float(inner.get("dot_abs_err", outer.get("dot_abs_err")))
    clamp_max_err = _as_optional_float(
        inner.get("clamp_max_err", outer.get("clamp_max_err"))
    )
    kernels_raw = outer.get("kernels_checked", inner.get("kernels_checked"))
    kernels_checked = (
        [str(item) for item in kernels_raw] if isinstance(kernels_raw, list) else []
    )

    cap_ok = mem_cap_mb is not None and 0 < mem_cap_mb <= CUDA_MEM_CAP_MB
    if mem_cap_mb is not None and mem_cap_mb > CUDA_MEM_CAP_MB:
        raw_errors.append(
            f"gpu-check exceeded WSL2 coexistence cap: mem_cap_mb={mem_cap_mb} > {CUDA_MEM_CAP_MB}"
        )

    cuda_ok = returncode == 0 and outer_ok and inner_ok and cap_ok
    if returncode == 0 and not cuda_ok:
        raw_errors.append(
            f"gpu-check reported failure: outer_ok={outer_ok} inner_ok={inner_ok} mem_cap_mb={mem_cap_mb}"
        )

    parsed.update(
        {
            "cuda_ok": cuda_ok,
            "cuda_mem_cap_mb": mem_cap_mb,
            "cuda_backend": backend,
            "cuda_free_mb": free_mb,
            "cuda_total_mb": total_mb,
            "cuda_alloc_bytes": alloc_bytes,
            "dot_abs_err": dot_abs_err,
            "clamp_max_err": clamp_max_err,
            "cuda_kernels_checked": kernels_checked,
        }
    )
    return parsed


def _run_subprocess(
    cmd: list[str],
    *,
    env: dict[str, str],
    timeout_s: int,
    label: str,
    raw_errors: list[str],
) -> tuple[int, str, str] | None:
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired:
        raw_errors.append(f"{label} timed out after {timeout_s}s")
        return None
    except OSError as exc:
        raw_errors.append(f"{label} failed to launch: {exc}")
        return None


def run_gpu_matrix_check(
    *,
    aion_bin: str | None,
    module_path: Path,
    mem_cap_mb: int = CUDA_MEM_CAP_MB,
    timeout_s: int = DEFAULT_TIMEOUT_S,
) -> dict[str, Any]:
    raw_errors: list[str] = []
    report: dict[str, Any] = {
        "check": "gpu_matrix_check",
        "overall_ok": False,
        "module": str(module_path),
        "spirv_ok": False,
        "spirv_bytes": None,
        "spirv_entry": None,
        "cuda_ok": False,
        "cuda_mem_cap_mb": None,
        "cuda_backend": None,
        "cuda_free_mb": None,
        "cuda_total_mb": None,
        "cuda_alloc_bytes": None,
        "dot_abs_err": None,
        "clamp_max_err": None,
        "cuda_kernels_checked": [],
        "raw_errors": raw_errors,
    }

    capped_mb = _clamp_mem_cap_mb(mem_cap_mb)
    resolved_bin = find_aion_bin(aion_bin)
    if resolved_bin is None:
        raw_errors.append(
            f"aion binary not found (tried '{aion_bin or DEFAULT_AION_BIN}')"
        )
        return report

    if not module_path.is_file() or module_path.is_symlink():
        raw_errors.append(f"module file not found or is symlink: {module_path}")
        return report

    base_env = os.environ.copy()

    # 1. Static Slang -> SPIR-V validation (slangc + spirv-val)
    spirv_res = _run_subprocess(
        [resolved_bin, "spirv-check", str(module_path)],
        env=base_env,
        timeout_s=timeout_s,
        label="spirv-check",
        raw_errors=raw_errors,
    )
    if spirv_res is not None:
        rc, out, err = spirv_res
        spirv_ok, spirv_bytes, spirv_entry = _parse_spirv_output(
            out, err, rc, raw_errors
        )
        report["spirv_ok"] = spirv_ok
        report["spirv_bytes"] = spirv_bytes
        report["spirv_entry"] = spirv_entry

    # 2. Native RTX 5090 (sm_120) CUDA check with mandatory WSL2 coexistence cap.
    cuda_env = base_env.copy()
    cuda_env["AION_CUDA_TEST_MEM_CAP_MB"] = str(CUDA_MEM_CAP_MB)
    cuda_res = _run_subprocess(
        [
            resolved_bin,
            "gpu-check",
            str(module_path),
            f"--mem-cap-mb={capped_mb}",
        ],
        env=cuda_env,
        timeout_s=timeout_s,
        label="gpu-check",
        raw_errors=raw_errors,
    )
    if cuda_res is not None:
        rc, out, err = cuda_res
        cuda_fields = _parse_cuda_output(out, err, rc, raw_errors)
        report.update(cuda_fields)

    report["overall_ok"] = bool(report["spirv_ok"] and report["cuda_ok"])
    return report


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Run AION v0.4 GPU matrix check: Slang/SPIR-V validation "
            "(slangc -> spirv-val) and CUDA sm_120 check (<=1536 MiB cap)."
        )
    )
    parser.add_argument(
        "--aion-bin",
        default=None,
        help=f"Path to aion binary (default: {DEFAULT_AION_BIN} or PATH lookup)",
    )
    parser.add_argument(
        "--module",
        type=Path,
        default=DEFAULT_MODULE,
        help=f"Path to .aion module (default: {DEFAULT_MODULE})",
    )
    parser.add_argument(
        "--mem-cap-mb",
        type=int,
        default=CUDA_MEM_CAP_MB,
        help=f"CUDA memory cap in MiB, clamped to <={CUDA_MEM_CAP_MB} (default: {CUDA_MEM_CAP_MB})",
    )
    parser.add_argument(
        "--timeout-s",
        type=int,
        default=DEFAULT_TIMEOUT_S,
        help=f"Per-command timeout in seconds (default: {DEFAULT_TIMEOUT_S})",
    )
    args = parser.parse_args()

    if args.timeout_s <= 0:
        print(
            json.dumps(
                {
                    "check": "gpu_matrix_check",
                    "overall_ok": False,
                    "raw_errors": ["--timeout-s must be > 0"],
                },
                indent=2,
            )
        )
        return 1

    try:
        report = run_gpu_matrix_check(
            aion_bin=args.aion_bin,
            module_path=args.module,
            mem_cap_mb=args.mem_cap_mb,
            timeout_s=args.timeout_s,
        )
    except ValueError as exc:
        print(
            json.dumps(
                {
                    "check": "gpu_matrix_check",
                    "overall_ok": False,
                    "raw_errors": [str(exc)],
                },
                indent=2,
            )
        )
        return 1

    print(json.dumps(report, indent=2))
    return 0 if report["overall_ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
