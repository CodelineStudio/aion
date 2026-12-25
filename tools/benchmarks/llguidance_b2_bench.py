#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Live llguidance 1.11.0 B2-obj JSON Schema compilation & bijection benchmark."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

import llguidance

DEFAULT_EXAMPLES = (
    "examples/hello_world.aion",
    "examples/wave3_simd_gpu.aion",
    "examples/crc32c_codec.aion",
    "examples/lz4_decode.aion",
)


def find_aion_bin(explicit: str | None) -> str:
    if explicit:
        return explicit
    env_bin = os.environ.get("AION_BIN")
    if env_bin and Path(env_bin).is_file():
        return env_bin
    on_path = shutil.which("aion")
    if on_path:
        return on_path
    for candidate in (
        "/opt/aion-build/cargo/release/aion",
        "/opt/aion-build/cargo/debug/aion",
    ):
        if Path(candidate).is_file():
            return candidate
    raise FileNotFoundError(
        "could not locate aion binary; pass --aion-bin or set AION_BIN"
    )


def run_aion(aion_bin: str, args: list[str]) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [aion_bin, *args],
        capture_output=True,
        check=False,
    )


def check_cmd(aion_bin: str, args: list[str]) -> bytes:
    proc = run_aion(aion_bin, args)
    if proc.returncode != 0:
        stderr = proc.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(
            f"command failed ({proc.returncode}): {aion_bin} {' '.join(args)}: {stderr}"
        )
    return proc.stdout


def count_json_key(obj: object, target: str) -> int:
    if isinstance(obj, dict):
        here = 1 if target in obj else 0
        return here + sum(count_json_key(v, target) for v in obj.values())
    if isinstance(obj, list):
        return sum(count_json_key(item, target) for item in obj)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Benchmark llguidance B2-obj schema compilation and C1t_cc bijection."
    )
    parser.add_argument("--aion-bin", default=None, help="Path to pre-built aion CLI binary")
    parser.add_argument(
        "--repo-root",
        default=None,
        help="Path to AION repo/worktree root (defaults to script's ../../)",
    )
    args = parser.parse_args()

    repo_root = (
        Path(args.repo_root).resolve()
        if args.repo_root
        else Path(__file__).resolve().parents[2]
    )
    aion_bin = find_aion_bin(args.aion_bin)

    # 1. Export B2-obj JSON Schema.
    schema_bytes = check_cmd(aion_bin, ["schema"])
    schema_text = schema_bytes.decode("utf-8")
    schema_obj = json.loads(schema_text)
    one_of_defs = sorted(
        name
        for name, defn in schema_obj.get("$defs", {}).items()
        if isinstance(defn, dict) and "oneOf" in defn
    )

    # 2. Wrap schema via llguidance.grammar_from("json_schema", ...) and validate raw schema.
    t_wrap = time.perf_counter()
    wrapped_grammar = llguidance.grammar_from("json_schema", schema_text)
    schema_wrap_ms = (time.perf_counter() - t_wrap) * 1000.0
    validate_fn = getattr(llguidance.LLMatcher, "validate_grammar", None)
    raw_grammar_valid = True
    raw_grammar_error = ""
    if callable(validate_fn):
        try:
            raw_err = validate_fn(wrapped_grammar)
            if raw_err:
                raw_grammar_valid = False
                raw_grammar_error = str(raw_err)
        except Exception as exc:  # pragma: no cover - version-dependent API
            raw_grammar_valid = False
            raw_grammar_error = f"{type(exc).__name__}: {exc}"

    # 3. Compile schema via llguidance.JsonCompiler(coerce_one_of=True) and validate.
    grammar_valid = True
    grammar_error = ""
    t_comp = time.perf_counter()
    compiler = llguidance.JsonCompiler(coerce_one_of=True)
    compiled_grammar = compiler.compile(schema_text)
    schema_compile_ms = (time.perf_counter() - t_comp) * 1000.0
    compiled_grammar_bytes = len(compiled_grammar.encode("utf-8"))

    t_val = time.perf_counter()
    if callable(validate_fn):
        try:
            err = validate_fn(compiled_grammar)
            if err:
                grammar_valid = False
                grammar_error = str(err)
        except Exception as exc:  # pragma: no cover - version-dependent API
            grammar_valid = False
            grammar_error = f"{type(exc).__name__}: {exc}"
    grammar_validate_ms = (time.perf_counter() - t_val) * 1000.0

    # 3b. Export and strictly compile native llguidance `anyOf` schema WITHOUT coerce_one_of=True.
    llg_native_schema_valid = False
    llg_native_compile_ms = 0.0
    llg_native_error = ""
    llg_native_schema_bytes = 0
    llg_native_one_of_count = 0
    llg_native_any_of_count = 0
    try:
        llg_schema_bytes = check_cmd(aion_bin, ["schema", "--llg"])
        llg_native_schema_bytes = len(llg_schema_bytes)
        llg_schema_text = llg_schema_bytes.decode("utf-8")
        llg_schema_obj = json.loads(llg_schema_text)
        llg_native_one_of_count = count_json_key(llg_schema_obj, "oneOf")
        llg_native_any_of_count = count_json_key(llg_schema_obj, "anyOf")

        t_native = time.perf_counter()
        native_compiler = llguidance.JsonCompiler(coerce_one_of=False)
        native_compiled = native_compiler.compile(llg_schema_text)
        llg_native_compile_ms = (time.perf_counter() - t_native) * 1000.0

        native_valid = llg_native_one_of_count == 0 and llg_native_any_of_count > 0
        if not native_valid:
            llg_native_error = (
                f"expected zero oneOf and >0 anyOf keys "
                f"(oneOf={llg_native_one_of_count}, anyOf={llg_native_any_of_count})"
            )
        elif callable(validate_fn):
            native_err = validate_fn(native_compiled)
            if native_err:
                native_valid = False
                llg_native_error = str(native_err)
        llg_native_schema_valid = native_valid
    except Exception as exc:  # pragma: no cover - version-dependent API
        llg_native_schema_valid = False
        llg_native_error = f"{type(exc).__name__}: {exc}"

    # 4. Encode, validate-b2, decode-b2, and check exact byte-for-byte fmt bijection.
    file_reports: list[dict[str, object]] = []
    all_bijections_ok = True
    total_c1t_bytes = 0
    total_b2_jsonl_bytes = 0
    total_b2_json_bytes = 0
    total_nodes = 0

    with tempfile.TemporaryDirectory(prefix="aion_b2_bench_") as tmp_dir:
        tmp_path = Path(tmp_dir)
        for rel_path in DEFAULT_EXAMPLES:
            src_path = repo_root / rel_path
            raw_bytes = src_path.read_bytes()
            c1t_fmt_bytes = check_cmd(aion_bin, ["fmt", str(src_path)])
            b2_jsonl_bytes = check_cmd(aion_bin, ["b2", str(src_path)])

            jsonl_file = tmp_path / (src_path.stem + ".b2.jsonl")
            jsonl_file.write_bytes(b2_jsonl_bytes)

            val_out = check_cmd(aion_bin, ["validate-b2", str(jsonl_file)])
            val_json = json.loads(val_out.decode("utf-8"))
            validate_ok = bool(val_json.get("ok", False))
            validated_nodes = int(val_json.get("validated_nodes", 0))

            decoded_bytes = check_cmd(aion_bin, ["decode-b2", str(jsonl_file)])
            bijection_ok = decoded_bytes == c1t_fmt_bytes
            fmt_clean = raw_bytes == c1t_fmt_bytes
            if not (validate_ok and bijection_ok):
                all_bijections_ok = False

            non_empty_lines = [
                line for line in b2_jsonl_bytes.splitlines() if line.strip()
            ]
            # Validate every line parses as strict JSON.
            for line in non_empty_lines:
                json.loads(line.decode("utf-8"))
            b2_json_only_bytes = sum(len(line) for line in non_empty_lines)

            c1t_size = len(c1t_fmt_bytes)
            b2_size = len(b2_jsonl_bytes)
            ratio = round(b2_size / c1t_size, 4) if c1t_size else 0.0
            compression_ratio = round(c1t_size / b2_size, 4) if b2_size else 0.0

            total_c1t_bytes += c1t_size
            total_b2_jsonl_bytes += b2_size
            total_b2_json_bytes += b2_json_only_bytes
            total_nodes += len(non_empty_lines)

            file_reports.append(
                {
                    "file": rel_path,
                    "nodes": len(non_empty_lines),
                    "validated_nodes": validated_nodes,
                    "validate_ok": validate_ok,
                    "fmt_clean": fmt_clean,
                    "bijection_ok": bijection_ok,
                    "c1t_cc_raw_bytes": len(raw_bytes),
                    "c1t_cc_bytes": c1t_size,
                    "b2_jsonl_bytes": b2_size,
                    "b2_json_bytes": b2_json_only_bytes,
                    "b2_to_c1t_ratio": ratio,
                    "compression_ratio": compression_ratio,
                }
            )

    report = {
        "llguidance_version": llguidance.__version__,
        "aion_bin": aion_bin,
        "schema_bytes": len(schema_bytes),
        "schema_one_of_defs": one_of_defs,
        "schema_wrap_ms": round(schema_wrap_ms, 3),
        "raw_grammar_valid": raw_grammar_valid,
        "raw_grammar_error": raw_grammar_error,
        "schema_compile_ms": round(schema_compile_ms, 3),
        "grammar_validate_ms": round(grammar_validate_ms, 3),
        "compiled_grammar_bytes": compiled_grammar_bytes,
        "grammar_valid": grammar_valid,
        "grammar_error": grammar_error,
        "llg_native_schema_bytes": llg_native_schema_bytes,
        "llg_native_one_of_count": llg_native_one_of_count,
        "llg_native_any_of_count": llg_native_any_of_count,
        "llg_native_schema_valid": llg_native_schema_valid,
        "llg_native_compile_ms": round(llg_native_compile_ms, 3),
        "llg_native_error": llg_native_error,
        "all_bijections_ok": all_bijections_ok,
        "totals": {
            "files": len(file_reports),
            "nodes": total_nodes,
            "c1t_cc_bytes": total_c1t_bytes,
            "b2_jsonl_bytes": total_b2_jsonl_bytes,
            "b2_json_bytes": total_b2_json_bytes,
            "b2_to_c1t_ratio": (
                round(total_b2_jsonl_bytes / total_c1t_bytes, 4)
                if total_c1t_bytes
                else 0.0
            ),
            "compression_ratio": (
                round(total_c1t_bytes / total_b2_jsonl_bytes, 4)
                if total_b2_jsonl_bytes
                else 0.0
            ),
        },
        "files": file_reports,
    }
    print(json.dumps(report, indent=2))
    return 0 if (grammar_valid and llg_native_schema_valid and all_bijections_ok) else 1


if __name__ == "__main__":
    sys.exit(main())
