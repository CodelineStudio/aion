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


class _ByteLevelGTok:
    """Minimal 256-byte + EOS tokenizer compatible with llguidance.TokenizerWrapper."""

    def __init__(self) -> None:
        self.tokens = [bytes([i]) for i in range(256)] + [b"<|eos|>"]
        self.eos_token_id = 256
        self.bos_token_id = None
        self.special_token_ids = [256]

    def __call__(self, data: bytes | str) -> list[int]:
        if isinstance(data, str):
            data = data.encode("utf-8")
        return list(data)


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = int(round((pct / 100.0) * (len(ordered) - 1)))
    idx = max(0, min(idx, len(ordered) - 1))
    return ordered[idx]


def run_live_matcher_bench(
    aion_bin: str,
    repo_root: Path,
    tmp_path: Path,
) -> dict[str, object]:
    """Step LLMatcher token-by-token over one real B2-obj JSONL node."""
    sample_rel = "examples/hello_world.aion"
    result: dict[str, object] = {
        "llg_matcher_source": f"{sample_rel}#node0",
        "llg_matcher_tokenizer": "byte-level-256+eos",
        "llg_matcher_separators": [",", ":"],
        "llg_matcher_vocab_size": 0,
        "tokens_checked": 0,
        "mask_mean_us": 0.0,
        "mask_p99_us": 0.0,
        "llg_matcher_accepted": False,
        "llg_matcher_eos_allowed": False,
        "llg_matcher_decode_b2_ok": False,
        "llg_matcher_error": "",
    }
    try:
        tok_wrapper_cls = getattr(llguidance, "TokenizerWrapper", None)
        ll_tok_cls = getattr(llguidance, "LLTokenizer", None)
        matcher_cls = getattr(llguidance, "LLMatcher", None)
        if not (callable(tok_wrapper_cls) and callable(ll_tok_cls) and callable(matcher_cls)):
            missing = [
                name
                for name, obj in (
                    ("TokenizerWrapper", tok_wrapper_cls),
                    ("LLTokenizer", ll_tok_cls),
                    ("LLMatcher", matcher_cls),
                )
                if not callable(obj)
            ]
            result["llg_matcher_error"] = f"missing llguidance API symbols: {', '.join(missing)}"
            return result

        # Export native anyOf schema and compile with coerce_one_of=False + canonical compact JSON separators.
        llg_schema_text = check_cmd(aion_bin, ["schema", "--llg"]).decode("utf-8")
        try:
            matcher_compiler = llguidance.JsonCompiler(
                separators=(",", ":"),
                whitespace_flexible=False,
                coerce_one_of=False,
            )
        except TypeError:
            # Older llguidance fallback if separators/whitespace_flexible kwargs differ.
            matcher_compiler = llguidance.JsonCompiler(coerce_one_of=False)
        compiled_matcher_grammar = matcher_compiler.compile(llg_schema_text)

        # Select one real B2-obj node line from examples/hello_world.aion (fallback crc32c_codec.aion).
        src_path = repo_root / sample_rel
        if not src_path.is_file():
            sample_rel = "examples/crc32c_codec.aion"
            src_path = repo_root / sample_rel
            result["llg_matcher_source"] = f"{sample_rel}#node0"

        b2_lines = [
            ln for ln in check_cmd(aion_bin, ["b2", str(src_path)]).decode("utf-8").splitlines() if ln.strip()
        ]
        if not b2_lines:
            result["llg_matcher_error"] = f"no B2-obj nodes emitted for {sample_rel}"
            return result
        node_line = b2_lines[0]
        # Confirm strict JSON validity before feeding UTF-8 bytes into matcher.
        json.loads(node_line)

        ll_tok = ll_tok_cls(tok_wrapper_cls(_ByteLevelGTok()), slices=[])
        result["llg_matcher_vocab_size"] = int(ll_tok.vocab_size)
        matcher = matcher_cls(ll_tok, compiled_matcher_grammar, log_level=0)
        if matcher.is_error():
            result["llg_matcher_error"] = f"matcher init error: {matcher.get_error()}"
            return result

        compute_bitmask = getattr(matcher, "compute_bitmask", None)
        consume_token = getattr(matcher, "consume_token", None)
        if not (callable(compute_bitmask) and callable(consume_token)):
            result["llg_matcher_error"] = "LLMatcher missing compute_bitmask/consume_token methods"
            return result

        tokens = list(node_line.encode("utf-8"))
        latencies_us: list[float] = []
        all_ok = True
        for idx, tok in enumerate(tokens):
            t0 = time.perf_counter_ns()
            mask = compute_bitmask()
            latencies_us.append((time.perf_counter_ns() - t0) / 1000.0)
            byte_idx = tok >> 3
            bit_idx = tok & 7
            if byte_idx >= len(mask) or not (mask[byte_idx] & (1 << bit_idx)):
                all_ok = False
                err_msg = matcher.get_error()
                result["llg_matcher_error"] = (
                    f"token {idx} (byte=0x{tok:02x}) disallowed by bitmask"
                    + (f": {err_msg}" if err_msg else "")
                )
                break
            if not consume_token(tok):
                all_ok = False
                result["llg_matcher_error"] = (
                    f"consume_token failed at index {idx} (byte=0x{tok:02x}): {matcher.get_error()}"
                )
                break

        result["tokens_checked"] = len(latencies_us)
        if latencies_us:
            result["mask_mean_us"] = round(sum(latencies_us) / len(latencies_us), 3)
            result["mask_p99_us"] = round(percentile(latencies_us, 99.0), 3)

        eos_allowed = False
        is_accepting = bool(matcher.is_accepting())
        is_error = bool(matcher.is_error())
        if all_ok and is_accepting and not is_error:
            eos_id = int(ll_tok.eos_token)
            end_mask = compute_bitmask()
            eos_byte_idx = eos_id >> 3
            eos_bit_idx = eos_id & 7
            eos_allowed = eos_byte_idx < len(end_mask) and bool(
                end_mask[eos_byte_idx] & (1 << eos_bit_idx)
            )
        result["llg_matcher_eos_allowed"] = eos_allowed
        result["llg_matcher_accepted"] = bool(all_ok and is_accepting and not is_error)
        if not result["llg_matcher_accepted"] and not result["llg_matcher_error"]:
            result["llg_matcher_error"] = (
                f"matcher did not accept (is_accepting={is_accepting}, is_error={is_error}, "
                f"err={matcher.get_error()!r})"
            )

        # Verify the accepted B2-obj JSONL node round-trips cleanly via `aion decode-b2`.
        single_node_file = tmp_path / "matcher_single_node.b2.jsonl"
        single_node_file.write_text(node_line + "\n", encoding="utf-8")
        decoded_node = check_cmd(aion_bin, ["decode-b2", str(single_node_file)])
        decoded_aion_file = tmp_path / "matcher_single_node.aion"
        decoded_aion_file.write_bytes(decoded_node)
        reencoded = [
            ln
            for ln in check_cmd(aion_bin, ["b2", str(decoded_aion_file)]).decode("utf-8").splitlines()
            if ln.strip()
        ]
        result["llg_matcher_decode_b2_ok"] = (len(reencoded) == 1 and reencoded[0] == node_line)
        if not result["llg_matcher_decode_b2_ok"] and not result["llg_matcher_error"]:
            result["llg_matcher_error"] = "decode-b2 round-trip did not match original B2-obj line"
    except Exception as exc:  # pragma: no cover - version-dependent API
        result["llg_matcher_accepted"] = False
        result["llg_matcher_error"] = f"{type(exc).__name__}: {exc}"
    return result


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
        matcher_report = run_live_matcher_bench(aion_bin, repo_root, tmp_path)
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
        "mask_mean_us": matcher_report["mask_mean_us"],
        "mask_p99_us": matcher_report["mask_p99_us"],
        "tokens_checked": matcher_report["tokens_checked"],
        "llg_matcher_accepted": matcher_report["llg_matcher_accepted"],
        "llg_matcher_source": matcher_report["llg_matcher_source"],
        "llg_matcher_tokenizer": matcher_report["llg_matcher_tokenizer"],
        "llg_matcher_separators": matcher_report["llg_matcher_separators"],
        "llg_matcher_vocab_size": matcher_report["llg_matcher_vocab_size"],
        "llg_matcher_eos_allowed": matcher_report["llg_matcher_eos_allowed"],
        "llg_matcher_decode_b2_ok": matcher_report["llg_matcher_decode_b2_ok"],
        "llg_matcher_error": matcher_report["llg_matcher_error"],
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
    return (
        0
        if (
            grammar_valid
            and llg_native_schema_valid
            and all_bijections_ok
            and bool(matcher_report["llg_matcher_accepted"])
            and bool(matcher_report["llg_matcher_decode_b2_ok"])
        )
        else 1
    )


if __name__ == "__main__":
    sys.exit(main())
