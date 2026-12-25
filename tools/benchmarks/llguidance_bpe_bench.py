#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Live `aion mcp` JSON-RPC 2.0 round-trip and synthetic multi-char JSON/AST subword
`llguidance 1.11.0` benchmark.

NOTE: Part 2 uses a synthetic JSON/B2-obj subword vocabulary explicitly labeled
`"synthetic-json-subword"` built on top of all 256 raw byte tokens + EOS. It is
NOT a pretrained LLM tokenizer (such as `cl100k_base` or `o200k_base`).
"""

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

SUBWORD_CHUNKS: tuple[str, ...] = (
    # JSON / B2-obj structural chunks
    '{"',
    '":"',
    '","',
    '":[',
    '"]}',
    '"],',
    '":{',
    '":',
    ',"',
    '[{',
    '}]',
    '}}',
    ']}',
    '[]',
    '{}',
    '",',
    # B2-obj AST tags
    "Fn",
    "Ext",
    "St",
    "En",
    "Bl",
    "Lt",
    "Ar",
    "Sv",
    "Al",
    "If",
    "Rt",
    "Sq",
    "Sl",
    "Fd",
    "El",
    "Ig",
    "Sm",
    "Fr",
    "Wh",
    "Br",
    "Co",
    "As",
    "Ur",
    # Common AION ops, types, effects, and metadata tokens
    "alu",
    "add",
    "sub",
    "mul",
    "div",
    "and",
    "or",
    "xor",
    "shl",
    "shr",
    "eq",
    "ne",
    "lt",
    "le",
    "gt",
    "ge",
    "u8",
    "u16",
    "u32",
    "u64",
    "i8",
    "i16",
    "i32",
    "i64",
    "f32",
    "f64",
    "bool",
    "pure",
    "strict",
    "fast",
    "trap",
    "wrap",
    "sat",
    "Slice",
    "SliceMut",
    "Array",
    "Vec",
    "simd",
    "vload",
    "vstore",
    "vadd",
    "vmul",
    "vfma",
    "human",
    "architect",
    "specialist",
    "breaker",
    "aion",
    "init",
    "demo",
    "ffi",
    "external",
    "true",
    "false",
    "null",
    "pr",
    "ef",
    "fp",
    "ps",
    "in",
    "out",
    "msg",
    "view",
    "rc",
    "main",
    "hello",
    "world",
    "Return",
    "bytes",
    "UTF-8",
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


def check_cmd(aion_bin: str, args: list[str]) -> bytes:
    proc = subprocess.run(
        [aion_bin, *args],
        capture_output=True,
        check=False,
        shell=False,
    )
    if proc.returncode != 0:
        stderr = proc.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(
            f"command failed ({proc.returncode}): {aion_bin} {' '.join(args)}: {stderr}"
        )
    return proc.stdout


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = int(round((pct / 100.0) * (len(ordered) - 1)))
    idx = max(0, min(idx, len(ordered) - 1))
    return ordered[idx]


class _SyntheticJsonSubwordGTok:
    """Synthetic multi-character JSON/B2-obj subword tokenizer over 256 raw bytes + EOS."""

    def __init__(self, chunks: tuple[str, ...] = SUBWORD_CHUNKS) -> None:
        tokens: list[bytes] = [bytes([i]) for i in range(256)]
        seen: set[bytes] = set(tokens)
        merges: dict[bytes, int] = {}
        max_len = 1

        for chunk in chunks:
            raw = chunk.encode("utf-8")
            if len(raw) >= 2 and raw not in seen:
                tok_id = len(tokens)
                tokens.append(raw)
                seen.add(raw)
                merges[raw] = tok_id
                if len(raw) > max_len:
                    max_len = len(raw)

        self.eos_token_id = len(tokens)
        tokens.append(b"<|eos|>")
        self.tokens = tokens
        self.bos_token_id = None
        self.special_token_ids = [self.eos_token_id]
        self._merges = merges
        self._max_len = max_len
        self.merge_count = len(merges)

    def __call__(self, data: bytes | str) -> list[int]:
        if isinstance(data, str):
            data = data.encode("utf-8")
        out: list[int] = []
        n = len(data)
        i = 0
        merges = self._merges
        max_len = self._max_len
        while i < n:
            end_max = min(n, i + max_len)
            matched_id = -1
            matched_len = 1
            for length in range(end_max - i, 1, -1):
                tok_id = merges.get(data[i : i + length])
                if tok_id is not None:
                    matched_id = tok_id
                    matched_len = length
                    break
            if matched_id >= 0:
                out.append(matched_id)
                i += matched_len
            else:
                out.append(data[i])
                i += 1
        return out


def _mcp_rpc(
    proc: subprocess.Popen[str],
    req_id: int,
    method: str,
    params: dict[str, object] | None = None,
) -> tuple[dict[str, object], float]:
    assert proc.stdin is not None and proc.stdout is not None
    payload: dict[str, object] = {
        "jsonrpc": "2.0",
        "id": req_id,
        "method": method,
    }
    if params is not None:
        payload["params"] = params
    line = json.dumps(payload, separators=(",", ":")) + "\n"
    t0 = time.perf_counter_ns()
    proc.stdin.write(line)
    proc.stdin.flush()
    resp_line = proc.stdout.readline()
    latency_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
    if not resp_line:
        raise RuntimeError(f"aion mcp closed stdout before replying to {method}")
    resp = json.loads(resp_line)
    if not isinstance(resp, dict):
        raise RuntimeError(f"unexpected non-object response for {method}: {resp!r}")
    return resp, latency_ms


def _extract_tool_text(resp: dict[str, object]) -> tuple[bool, str]:
    result = resp.get("result")
    if not isinstance(result, dict):
        return False, f"missing result: {resp!r}"
    is_error = bool(result.get("isError", True))
    content = result.get("content")
    if not isinstance(content, list) or not content:
        return False, f"missing content list: {result!r}"
    first = content[0]
    if not isinstance(first, dict) or not isinstance(first.get("text"), str):
        return False, f"invalid content[0]: {first!r}"
    return (not is_error), first["text"]


def run_mcp_roundtrip_bench(
    aion_bin: str,
    node_obj: dict[str, object],
    expected_decoded_text: str,
) -> dict[str, object]:
    """Spawn `aion mcp` over stdio and run 5 JSON-RPC 2.0 round-trip calls."""
    calls: dict[str, dict[str, object]] = {}
    result: dict[str, object] = {
        "ok": False,
        "tool_count": 0,
        "tool_names": [],
        "lz4_idiom_count": 0,
        "validate_b2_ok": False,
        "decode_b2_ok": False,
        "child_exit_code": None,
        "calls": calls,
        "error": "",
    }

    proc = subprocess.Popen(
        [aion_bin, "mcp"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        bufsize=1,
        shell=False,
    )
    try:
        # 1. initialize
        init_resp, init_ms = _mcp_rpc(
            proc,
            1,
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "llguidance_bpe_bench", "version": "1.0.0"},
            },
        )
        init_res = init_resp.get("result")
        init_ok = (
            "error" not in init_resp
            and init_resp.get("id") == 1
            and isinstance(init_res, dict)
            and isinstance(init_res.get("serverInfo"), dict)
            and init_res["serverInfo"].get("name") == "aion-mcp"
        )
        calls["initialize"] = {"ok": init_ok, "latency_ms": round(init_ms, 3)}

        # 2. tools/list
        list_resp, list_ms = _mcp_rpc(proc, 2, "tools/list")
        list_res = list_resp.get("result")
        tools_raw = list_res.get("tools") if isinstance(list_res, dict) else None
        tool_names = (
            [t["name"] for t in tools_raw if isinstance(t, dict) and isinstance(t.get("name"), str)]
            if isinstance(tools_raw, list)
            else []
        )
        required_tools = {"aion_query_idioms", "aion_validate_b2", "aion_decode_b2"}
        list_ok = (
            "error" not in list_resp
            and list_resp.get("id") == 2
            and required_tools.issubset(tool_names)
        )
        result["tool_count"] = len(tool_names)
        result["tool_names"] = tool_names
        calls["tools/list"] = {"ok": list_ok, "latency_ms": round(list_ms, 3)}

        # 3. tools/call aion_query_idioms (query: "lz4")
        idioms_resp, idioms_ms = _mcp_rpc(
            proc,
            3,
            "tools/call",
            {"name": "aion_query_idioms", "arguments": {"query": "lz4"}},
        )
        idioms_call_ok, idioms_text = _extract_tool_text(idioms_resp)
        idioms_count = 0
        idioms_ok = False
        if "error" not in idioms_resp and idioms_resp.get("id") == 3 and idioms_call_ok:
            idioms_parsed = json.loads(idioms_text)
            if isinstance(idioms_parsed, list) and len(idioms_parsed) > 0:
                idioms_count = len(idioms_parsed)
                idioms_ok = True
        result["lz4_idiom_count"] = idioms_count
        calls["aion_query_idioms"] = {"ok": idioms_ok, "latency_ms": round(idioms_ms, 3)}

        # 4. tools/call aion_validate_b2
        val_resp, val_ms = _mcp_rpc(
            proc,
            4,
            "tools/call",
            {"name": "aion_validate_b2", "arguments": {"node": node_obj}},
        )
        val_call_ok, val_text = _extract_tool_text(val_resp)
        val_ok = False
        if "error" not in val_resp and val_resp.get("id") == 4 and val_call_ok:
            val_parsed = json.loads(val_text)
            val_ok = isinstance(val_parsed, dict) and bool(val_parsed.get("ok") is True)
        result["validate_b2_ok"] = val_ok
        calls["aion_validate_b2"] = {"ok": val_ok, "latency_ms": round(val_ms, 3)}

        # 5. tools/call aion_decode_b2
        dec_resp, dec_ms = _mcp_rpc(
            proc,
            5,
            "tools/call",
            {"name": "aion_decode_b2", "arguments": {"node": node_obj}},
        )
        dec_call_ok, dec_text = _extract_tool_text(dec_resp)
        dec_ok = (
            "error" not in dec_resp
            and dec_resp.get("id") == 5
            and dec_call_ok
            and dec_text == expected_decoded_text
        )
        result["decode_b2_ok"] = dec_ok
        calls["aion_decode_b2"] = {"ok": dec_ok, "latency_ms": round(dec_ms, 3)}

        result["ok"] = all(bool(entry["ok"]) for entry in calls.values()) and len(calls) == 5
    except Exception as exc:
        result["ok"] = False
        result["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        if proc.stdin is not None and not proc.stdin.closed:
            proc.stdin.close()
        try:
            exit_code = proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            exit_code = proc.wait(timeout=5.0)
        stderr_out = ""
        if proc.stderr is not None:
            stderr_out = proc.stderr.read().strip()
            proc.stderr.close()
        if proc.stdout is not None:
            proc.stdout.close()
        result["child_exit_code"] = exit_code
        if exit_code != 0 and not result["error"]:
            result["ok"] = False
            result["error"] = f"aion mcp exited with {exit_code}: {stderr_out}"

    return result


def run_subword_llguidance_bench(
    aion_bin: str,
    node_line: str,
    source_label: str,
    tmp_path: Path,
) -> dict[str, object]:
    """Step LLMatcher over one real B2-obj node using synthetic-json-subword tokens."""
    result: dict[str, object] = {
        "tokenizer": "synthetic-json-subword",
        "source": source_label,
        "vocab_size": 0,
        "subword_merge_count": 0,
        "token_count": 0,
        "byte_level_token_count": len(node_line.encode("utf-8")),
        "subword_compression_ratio": 0.0,
        "roundtrip_bytes_ok": False,
        "mask_mean_us": 0.0,
        "mask_p99_us": 0.0,
        "llg_accepted": False,
        "eos_allowed": False,
        "decode_b2_ok": False,
        "error": "",
    }
    try:
        llg_schema_text = check_cmd(aion_bin, ["schema", "--llg"]).decode("utf-8")
        try:
            compiler = llguidance.JsonCompiler(
                separators=(",", ":"),
                whitespace_flexible=False,
                coerce_one_of=False,
            )
        except TypeError:
            compiler = llguidance.JsonCompiler(coerce_one_of=False)
        compiled_grammar = compiler.compile(llg_schema_text)

        gtok = _SyntheticJsonSubwordGTok()
        ll_tok = llguidance.LLTokenizer(llguidance.TokenizerWrapper(gtok), slices=[])
        result["vocab_size"] = int(ll_tok.vocab_size)
        result["subword_merge_count"] = gtok.merge_count

        node_bytes = node_line.encode("utf-8")
        tokens = gtok(node_bytes)
        decoded_bytes = ll_tok.decode_bytes(tokens)
        result["roundtrip_bytes_ok"] = decoded_bytes == node_bytes
        result["token_count"] = len(tokens)
        byte_count = len(node_bytes)
        result["subword_compression_ratio"] = (
            round(byte_count / len(tokens), 4) if tokens else 0.0
        )

        if not result["roundtrip_bytes_ok"]:
            result["error"] = "synthetic-json-subword encode/decode byte mismatch"
            return result
        if len(tokens) >= byte_count:
            result["error"] = (
                f"expected fewer subword tokens than bytes ({len(tokens)} >= {byte_count})"
            )
            return result

        matcher = llguidance.LLMatcher(ll_tok, compiled_grammar, log_level=0)
        if matcher.is_error():
            result["error"] = f"matcher init error: {matcher.get_error()}"
            return result

        latencies_us: list[float] = []
        all_ok = True
        for idx, tok in enumerate(tokens):
            t0 = time.perf_counter_ns()
            mask = matcher.compute_bitmask()
            latencies_us.append((time.perf_counter_ns() - t0) / 1000.0)
            byte_idx = tok >> 3
            bit_idx = tok & 7
            if byte_idx >= len(mask) or not (mask[byte_idx] & (1 << bit_idx)):
                all_ok = False
                err_msg = matcher.get_error()
                result["error"] = (
                    f"token {idx} (id={tok}, bytes={gtok.tokens[tok]!r}) disallowed by bitmask"
                    + (f": {err_msg}" if err_msg else "")
                )
                break
            if not matcher.consume_token(tok):
                all_ok = False
                result["error"] = (
                    f"consume_token failed at index {idx} (id={tok}): {matcher.get_error()}"
                )
                break

        if latencies_us:
            result["mask_mean_us"] = round(sum(latencies_us) / len(latencies_us), 3)
            result["mask_p99_us"] = round(percentile(latencies_us, 99.0), 3)

        is_accepting = bool(matcher.is_accepting())
        is_error = bool(matcher.is_error())
        eos_allowed = False
        if all_ok and is_accepting and not is_error:
            eos_id = int(ll_tok.eos_token)
            end_mask = matcher.compute_bitmask()
            eos_byte_idx = eos_id >> 3
            eos_bit_idx = eos_id & 7
            eos_allowed = eos_byte_idx < len(end_mask) and bool(
                end_mask[eos_byte_idx] & (1 << eos_bit_idx)
            )
        result["eos_allowed"] = eos_allowed
        result["llg_accepted"] = bool(all_ok and is_accepting and not is_error and eos_allowed)
        if not result["llg_accepted"] and not result["error"]:
            result["error"] = (
                f"matcher did not accept with EOS (is_accepting={is_accepting}, "
                f"is_error={is_error}, eos_allowed={eos_allowed}, err={matcher.get_error()!r})"
            )

        single_node_file = tmp_path / "subword_single_node.b2.jsonl"
        single_node_file.write_text(node_line + "\n", encoding="utf-8")
        decoded_node = check_cmd(aion_bin, ["decode-b2", str(single_node_file)])
        decoded_aion_file = tmp_path / "subword_single_node.aion"
        decoded_aion_file.write_bytes(decoded_node)
        reencoded = [
            ln
            for ln in check_cmd(aion_bin, ["b2", str(decoded_aion_file)]).decode("utf-8").splitlines()
            if ln.strip()
        ]
        result["decode_b2_ok"] = len(reencoded) == 1 and reencoded[0] == node_line
        if not result["decode_b2_ok"] and not result["error"]:
            result["error"] = "decode-b2 round-trip did not match original B2-obj line"
    except Exception as exc:
        result["llg_accepted"] = False
        result["error"] = f"{type(exc).__name__}: {exc}"
    return result


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Benchmark live `aion mcp` JSON-RPC 2.0 round-trip and synthetic "
            "multi-character JSON/AST subword `llguidance` matching."
        )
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

    sample_rel = "examples/hello_world.aion"
    src_path = repo_root / sample_rel
    b2_lines = [
        ln
        for ln in check_cmd(aion_bin, ["b2", str(src_path)]).decode("utf-8").splitlines()
        if ln.strip()
    ]
    if not b2_lines:
        raise RuntimeError(f"no B2-obj nodes emitted for {sample_rel}")
    node_line = b2_lines[0]
    node_obj = json.loads(node_line)
    if not isinstance(node_obj, dict):
        raise RuntimeError(f"expected JSON object for {sample_rel}#node0")

    with tempfile.TemporaryDirectory(prefix="aion_bpe_bench_") as tmp_dir:
        tmp_path = Path(tmp_dir)
        single_node_file = tmp_path / "mcp_node0.b2.jsonl"
        single_node_file.write_text(node_line + "\n", encoding="utf-8")
        expected_decoded_text = check_cmd(
            aion_bin, ["decode-b2", str(single_node_file)]
        ).decode("utf-8")

        mcp_report = run_mcp_roundtrip_bench(aion_bin, node_obj, expected_decoded_text)
        subword_report = run_subword_llguidance_bench(
            aion_bin, node_line, f"{sample_rel}#node0", tmp_path
        )

    overall_ok = bool(
        mcp_report["ok"]
        and subword_report["llg_accepted"]
        and subword_report["decode_b2_ok"]
    )
    report = {
        "llguidance_version": llguidance.__version__,
        "aion_bin": aion_bin,
        "tokenizer": "synthetic-json-subword",
        "token_count": subword_report["token_count"],
        "byte_level_token_count": subword_report["byte_level_token_count"],
        "subword_compression_ratio": subword_report["subword_compression_ratio"],
        "mask_mean_us": subword_report["mask_mean_us"],
        "mask_p99_us": subword_report["mask_p99_us"],
        "llg_accepted": subword_report["llg_accepted"],
        "decode_b2_ok": subword_report["decode_b2_ok"],
        "mcp_roundtrip": mcp_report,
        "subword_llguidance": subword_report,
        "overall_ok": overall_ok,
    }
    print(json.dumps(report, indent=2))
    return 0 if overall_ok else 1


if __name__ == "__main__":
    sys.exit(main())
