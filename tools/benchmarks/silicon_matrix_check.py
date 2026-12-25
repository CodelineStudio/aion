#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Wave 8 #72 silicon matrix check: llvm-mca (znver4) & ARM64/QEMU numerical parity."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile


WAVE3_MCA_WRAPPER_CPP = r"""// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "wave3_simd_gpu_aion.hpp"

extern "C" std::int32_t mca_math_safe_inc(std::int32_t x) noexcept {
    return aion_fn_math__safe_inc(x);
}

extern "C" float mca_vec_dot_f32(
    aion_rt::AionSlice<float> a,
    aion_rt::AionSlice<float> b,
    std::uint32_t n) noexcept {
    return aion_fn_vec__dot_f32(a, b, n);
}

extern "C" float mca_vec_dot_f32_avx512(
    aion_rt::AionSlice<float> a,
    aion_rt::AionSlice<float> b,
    std::uint32_t n) noexcept {
    return aion_fn_vec__dot_f32_avx512(a, b, n);
}

extern "C" std::uint32_t mca_array_clamp_scale(
    aion_rt::AionSliceMut<float> dst,
    std::uint32_t n,
    float scale,
    float hi) noexcept {
    return aion_fn_array__clamp_scale(dst, n, scale, hi);
}
"""

LZ4_MCA_WRAPPER_CPP = r"""// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "lz4_decode_aion.hpp"

extern "C" __attribute__((flatten)) std::int32_t mca_lz4_decompress_block(
    AionSliceU8 src,
    AionSliceMutU8 dst,
    std::uint32_t src_len,
    std::uint32_t dst_cap) noexcept {
    return aion_fn_lz4__decompress_block(src, dst, src_len, dst_cap);
}
"""

ARM64_PARITY_DRIVER_CPP = r"""// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <vector>

#include "wave3_simd_gpu_aion.hpp"

namespace {

std::uint32_t f32_bits(float x) noexcept {
    return std::bit_cast<std::uint32_t>(x);
}

void print_hex_u32(std::uint32_t v) {
    std::cout << "0x" << std::hex << std::setw(8) << std::setfill('0') << v << std::dec;
}

}  // namespace

int main() {
    // 1. math.safe_inc
    constexpr std::array<std::int32_t, 6> kSafeIncInputs = {0, 1, 42, 511, 998, 999};
    for (const std::int32_t x : kSafeIncInputs) {
        const std::int32_t y = aion_fn_math__safe_inc(x);
        std::cout << "SAFE_INC\t" << x << "\t" << y << "\n";
    }

    // 2. vec.dot_f32 (and informational vec.dot_f32_avx512)
    constexpr std::size_t kMaxN = 257;
    std::vector<float> a(kMaxN);
    std::vector<float> b(kMaxN);
    for (std::size_t i = 0; i < kMaxN; ++i) {
        const float fi = static_cast<float>(static_cast<std::int32_t>(i % 29) - 14);
        const float fj = static_cast<float>(static_cast<std::int32_t>((i * 7) % 23) - 11);
        a[i] = fi * (1.0f / 7.0f) + static_cast<float>(i & 3U) * 0.125f;
        b[i] = fj * (1.0f / 11.0f) - static_cast<float>((i + 1U) & 3U) * 0.25f;
    }

    constexpr std::array<std::uint32_t, 7> kDotSizes = {0, 1, 15, 16, 17, 64, 257};
    for (const std::uint32_t n : kDotSizes) {
        const aion_rt::AionSlice<float> sa{a.data(), static_cast<std::size_t>(n)};
        const aion_rt::AionSlice<float> sb{b.data(), static_cast<std::size_t>(n)};
        const float dot_scalar = aion_fn_vec__dot_f32(sa, sb, n);
        std::cout << "DOT_F32\t" << n << "\t";
        print_hex_u32(f32_bits(dot_scalar));
        std::cout << "\n";

        const float dot_simd = aion_fn_vec__dot_f32_avx512(sa, sb, n);
        std::cout << "DOT_F32_SIMD\t" << n << "\t";
        print_hex_u32(f32_bits(dot_simd));
        std::cout << "\n";
    }

    // 3. array.clamp_scale
    constexpr std::size_t kClampN = 64;
    std::vector<float> dst(kClampN);
    for (std::size_t i = 0; i < kClampN; ++i) {
        if (i == 0) {
            dst[i] = -0.0f;
        } else if (i == 1) {
            dst[i] = 0.0f;
        } else if (i == 2) {
            dst[i] = 4.0f;  // 4.0 * 1.375 == 5.5 (exact hi boundary)
        } else {
            const std::int32_t s = static_cast<std::int32_t>((i * 5) % 41) - 18;
            dst[i] = static_cast<float>(s) * 0.5f;
        }
    }
    const std::uint32_t ret_n = aion_fn_array__clamp_scale(
        aion_rt::AionSliceMut<float>{dst.data(), dst.size()},
        static_cast<std::uint32_t>(dst.size()),
        1.375f,
        5.5f);
    std::cout << "CLAMP_RET\t" << ret_n << "\n";
    for (std::size_t i = 0; i < kClampN; ++i) {
        std::cout << "CLAMP\t" << i << "\t";
        print_hex_u32(f32_bits(dst[i]));
        std::cout << "\n";
    }
    return 0;
}
"""

MCA_TARGETS = (
    ("wave3_simd_gpu", "examples/wave3_simd_gpu.aion", "wave3_simd_gpu_aion.hpp", WAVE3_MCA_WRAPPER_CPP, (
        "mca_math_safe_inc",
        "mca_vec_dot_f32",
        "mca_vec_dot_f32_avx512",
        "mca_array_clamp_scale",
    )),
    ("lz4_decode", "examples/lz4_decode.aion", "lz4_decode_aion.hpp", LZ4_MCA_WRAPPER_CPP, (
        "mca_lz4_decompress_block",
    )),
)

MCA_FALLBACK_SUBSTRS = {
    "mca_lz4_decompress_block": "lz4__decompress_block",
}

MCA_MIN_ASM_LINES = {
    "mca_lz4_decompress_block": 6,  # Reject 1-line jmp stubs; require > 5 instructions/lines.
}

TAIL_JMP_RE = re.compile(r"^\s*jmp\s+([A-Za-z0-9_.$]+)(?:@PLT)?\s*$", re.IGNORECASE)

SKIP_ASM_PREFIXES = (
    ".cfi_",
    ".loc",
    ".file",
    ".p2align",
    ".align",
    ".type",
    ".globl",
    ".size",
    ".section",
    ".text",
    ".addrsig",
    ".ident",
    ".build_attributes",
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


def run_cmd(cmd: list[str]) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(cmd, capture_output=True, check=False)


def check_cmd(cmd: list[str]) -> subprocess.CompletedProcess[bytes]:
    proc = run_cmd(cmd)
    if proc.returncode != 0:
        stderr = proc.stderr.decode("utf-8", errors="replace").strip()
        stdout = proc.stdout.decode("utf-8", errors="replace").strip()
        raise RuntimeError(
            f"command failed ({proc.returncode}): {' '.join(cmd)}: {stderr or stdout}"
        )
    return proc


def _extract_raw_function_body(asm_text: str, symbol: str) -> list[str]:
    """Extract cleaned instruction lines for a single assembly symbol label."""
    lines = asm_text.splitlines()
    start_idx: int | None = None
    label_re = re.compile(rf"^{re.escape(symbol)}:\s*(?:#.*)?$")
    aion_marker_re = re.compile(r"^\s*#\s*@aion\b")
    for idx, line in enumerate(lines):
        if label_re.match(line):
            start_idx = idx + 1
            break
    if start_idx is None:
        raise ValueError(f"function symbol label not found in assembly: {symbol}")

    body: list[str] = []
    # If explicit `# @aion` markers exist inside this function, keep only the region between them.
    raw_func: list[str] = []
    for line in lines[start_idx:]:
        stripped = line.strip()
        if stripped.startswith(".Lfunc_end") or stripped.startswith(".size\t") or stripped.startswith(".size "):
            break
        raw_func.append(line)

    marker_indices = [i for i, ln in enumerate(raw_func) if aion_marker_re.match(ln)]
    if len(marker_indices) >= 2:
        raw_func = raw_func[marker_indices[0] + 1 : marker_indices[1]]

    for line in raw_func:
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("#"):
            continue
        if any(stripped.startswith(prefix) for prefix in SKIP_ASM_PREFIXES):
            continue
        # Remove trailing inline comments that may clutter llvm-mca input.
        cleaned = line.split("#", 1)[0].rstrip()
        if not cleaned.strip():
            continue
        body.append(cleaned)

    if not body:
        raise ValueError(f"extracted empty assembly body for symbol: {symbol}")
    return body


def _is_tail_jmp_stub(body: list[str]) -> str | None:
    if len(body) != 1:
        return None
    m = TAIL_JMP_RE.match(body[0])
    return m.group(1) if m else None


def _find_matching_non_stub_symbol(
    asm_text: str,
    substr: str,
    exclude: set[str],
) -> tuple[str, list[str]] | None:
    label_re = re.compile(
        rf"^([A-Za-z0-9_.$]*{re.escape(substr)}[A-Za-z0-9_.$]*):\s*(?:#.*)?$"
    )
    for line in asm_text.splitlines():
        m = label_re.match(line)
        if not m:
            continue
        cand = m.group(1)
        if cand in exclude:
            continue
        try:
            cand_body = _extract_raw_function_body(asm_text, cand)
        except ValueError:
            continue
        if _is_tail_jmp_stub(cand_body) is None:
            return cand, cand_body
    return None


def extract_function_asm_resolved(
    asm_text: str,
    symbol: str,
    fallback_substr: str | None = None,
    max_hops: int = 4,
) -> tuple[str, str]:
    """Extract a function body cleanly, following 1-line tail-call jmp stubs."""
    current = symbol
    visited: set[str] = set()
    body: list[str] = []

    for _ in range(max_hops + 1):
        visited.add(current)
        body = _extract_raw_function_body(asm_text, current)
        target = _is_tail_jmp_stub(body)
        if target is None:
            break
        if target not in visited:
            try:
                _extract_raw_function_body(asm_text, target)
                current = target
                continue
            except ValueError:
                pass
        if fallback_substr:
            found = _find_matching_non_stub_symbol(asm_text, fallback_substr, visited)
            if found is not None:
                current, body = found
                break
        raise ValueError(
            f"extracted 1-line tail-call stub for symbol '{symbol}' (jmp {target})"
        )
    else:
        raise ValueError(
            f"exceeded tail-call resolution hops ({max_hops}) for symbol: {symbol}"
        )

    if _is_tail_jmp_stub(body) is not None:
        raise ValueError(f"resolved symbol '{current}' for '{symbol}' is still a 1-line jmp stub")

    return "\t.intel_syntax noprefix\n" + "\n".join(body) + "\n", current


def extract_function_asm(asm_text: str, symbol: str) -> str:
    """Extract a function body cleanly from Intel-syntax clang assembly."""
    snippet, _ = extract_function_asm_resolved(asm_text, symbol)
    return snippet


def parse_mca_stdout(stdout_text: str) -> dict[str, int | float | None]:
    def grab_int(pattern: str) -> int | None:
        m = re.search(pattern, stdout_text)
        return int(m.group(1)) if m else None

    def grab_float(pattern: str) -> float | None:
        m = re.search(pattern, stdout_text)
        return float(m.group(1)) if m else None

    return {
        "iterations": grab_int(r"Iterations:\s+(\d+)"),
        "instructions": grab_int(r"Instructions:\s+(\d+)"),
        "total_cycles": grab_int(r"Total Cycles:\s+(\d+)"),
        "total_uops": grab_int(r"Total uOps:\s+(\d+)"),
        "uops_per_cycle": grab_float(r"uOps Per Cycle:\s+([0-9.]+)"),
        "ipc": grab_float(r"IPC:\s+([0-9.]+)"),
        "block_rthroughput": grab_float(r"Block RThroughput:\s+([0-9.]+)"),
    }


def run_llvm_mca_part(
    aion_bin: str,
    repo_root: Path,
    tmp_path: Path,
    cxx: str,
    march: str,
    mca_bin: str,
    iterations: int,
) -> dict[str, object]:
    runtime_inc = repo_root / "crates" / "aion-runtime" / "c"
    results: list[dict[str, object]] = []
    all_ok = True

    for unit_name, rel_src, hpp_name, wrapper_cpp, symbols in MCA_TARGETS:
        src_path = repo_root / rel_src
        view_proc = check_cmd([aion_bin, "view", str(src_path), "--lang=cpp23"])
        hpp_path = tmp_path / hpp_name
        hpp_path.write_bytes(view_proc.stdout)

        wrapper_path = tmp_path / f"{unit_name}_mca_wrapper.cpp"
        asm_path = tmp_path / f"{unit_name}.s"
        wrapper_path.write_text(wrapper_cpp, encoding="utf-8")

        asm_cmd = [
            cxx,
            "-std=c++23",
            "-S",
            "-O3",
            f"-march={march}",
            "-masm=intel",
            "-fno-exceptions",
            f"-I{tmp_path}",
            f"-I{runtime_inc}",
            str(wrapper_path),
            "-o",
            str(asm_path),
        ]
        check_cmd(asm_cmd)
        asm_text = asm_path.read_text(encoding="utf-8", errors="replace")

        for sym in symbols:
            entry: dict[str, object] = {
                "unit": unit_name,
                "source": rel_src,
                "symbol": sym,
                "resolved_symbol": sym,
                "ok": False,
                "error": "",
                "warnings": "",
                "asm_lines": 0,
                "metrics": {},
            }
            try:
                snippet, resolved_sym = extract_function_asm_resolved(
                    asm_text,
                    sym,
                    fallback_substr=MCA_FALLBACK_SUBSTRS.get(sym),
                )
                entry["resolved_symbol"] = resolved_sym
                snippet_path = tmp_path / f"{sym}.s"
                snippet_path.write_text(snippet, encoding="utf-8")
                asm_lines = len(snippet.splitlines()) - 1
                entry["asm_lines"] = asm_lines
                min_lines = MCA_MIN_ASM_LINES.get(sym, 1)
                if asm_lines < min_lines:
                    raise ValueError(
                        f"extracted assembly for '{sym}' (resolved '{resolved_sym}') is too short: "
                        f"{asm_lines} lines (expected >= {min_lines})"
                    )

                mca_cmd = [
                    mca_bin,
                    "-mtriple=x86_64-unknown-linux-gnu",
                    f"-mcpu={march}",
                    f"-iterations={iterations}",
                    str(snippet_path),
                ]
                proc = run_cmd(mca_cmd)
                stdout_text = proc.stdout.decode("utf-8", errors="replace")
                stderr_text = proc.stderr.decode("utf-8", errors="replace").strip()
                if stderr_text:
                    entry["warnings"] = stderr_text
                if proc.returncode != 0:
                    entry["error"] = stderr_text or f"llvm-mca exited with {proc.returncode}"
                    all_ok = False
                else:
                    metrics = parse_mca_stdout(stdout_text)
                    entry["metrics"] = metrics
                    required_ok = (
                        metrics["total_uops"] is not None
                        and metrics["ipc"] is not None
                        and metrics["block_rthroughput"] is not None
                    )
                    entry["ok"] = required_ok
                    if not required_ok:
                        entry["error"] = "failed to parse Total uOps / IPC / Block RThroughput from llvm-mca stdout"
                        all_ok = False
            except Exception as exc:
                entry["error"] = f"{type(exc).__name__}: {exc}"
                all_ok = False
            results.append(entry)

    return {
        "mcpu": march,
        "iterations": iterations,
        "all_ok": all_ok,
        "functions": results,
    }


def parse_parity_output(text: str) -> dict[str, dict[str, str]]:
    parsed: dict[str, dict[str, str]] = {
        "safe_inc": {},
        "dot_f32": {},
        "dot_f32_simd": {},
        "clamp_ret": {},
        "clamp": {},
    }
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split("\t")
        tag = parts[0]
        if tag == "SAFE_INC" and len(parts) == 3:
            parsed["safe_inc"][parts[1]] = parts[2]
        elif tag == "DOT_F32" and len(parts) == 3:
            parsed["dot_f32"][parts[1]] = parts[2]
        elif tag == "DOT_F32_SIMD" and len(parts) == 3:
            parsed["dot_f32_simd"][parts[1]] = parts[2]
        elif tag == "CLAMP_RET" and len(parts) == 2:
            parsed["clamp_ret"]["ret"] = parts[1]
        elif tag == "CLAMP" and len(parts) == 3:
            parsed["clamp"][parts[1]] = parts[2]
    return parsed


def f32_ulp_diff(hex_a: str, hex_b: str) -> int:
    def to_ordered(bits: int) -> int:
        # Maps -0.0 (0x80000000) and +0.0 (0x00000000) both to 0, negatives < 0, positives > 0.
        return (0x80000000 - bits) if (bits & 0x80000000) else bits

    a = int(hex_a, 16)
    b = int(hex_b, 16)
    return abs(to_ordered(a) - to_ordered(b))


def compare_section(host: dict[str, str], arm: dict[str, str]) -> tuple[bool, int, list[dict[str, object]]]:
    mismatches: list[dict[str, object]] = []
    keys = sorted(set(host.keys()) | set(arm.keys()))
    for k in keys:
        hv = host.get(k)
        av = arm.get(k)
        if hv != av:
            mismatches.append({"key": k, "host": hv, "arm64": av})
    return (len(keys) > 0 and len(mismatches) == 0), len(keys), mismatches


def run_arm64_qemu_part(
    aion_bin: str,
    repo_root: Path,
    tmp_path: Path,
    host_cxx: str,
    arm_cxx: str,
    qemu_bin: str,
    arm_sysroot: str,
) -> dict[str, object]:
    runtime_inc = repo_root / "crates" / "aion-runtime" / "c"
    hpp_path = tmp_path / "wave3_simd_gpu_aion.hpp"
    if not hpp_path.is_file():
        view_proc = check_cmd([aion_bin, "view", str(repo_root / "examples/wave3_simd_gpu.aion"), "--lang=cpp23"])
        hpp_path.write_bytes(view_proc.stdout)

    driver_cpp = tmp_path / "arm64_parity_driver.cpp"
    driver_cpp.write_text(ARM64_PARITY_DRIVER_CPP, encoding="utf-8")

    host_bin = tmp_path / "wave3_host"
    arm_bin = tmp_path / "wave3_arm64"

    # Compile & run host x86_64 reference.
    host_cmd = [
        host_cxx,
        "-std=c++23",
        "-O2",
        "-ffp-contract=off",
        f"-I{tmp_path}",
        f"-I{runtime_inc}",
        str(driver_cpp),
        "-o",
        str(host_bin),
        "-lm",
    ]
    check_cmd(host_cmd)
    host_out = check_cmd([str(host_bin)]).stdout.decode("utf-8")

    # Compile ARM64 binary: prefer -static, fall back cleanly to dynamic + qemu -L sysroot.
    arm_base = [
        arm_cxx,
        "-std=c++23",
        "-O2",
        "-ffp-contract=off",
    ]
    static_cmd = [
        *arm_base,
        "-static",
        f"-I{tmp_path}",
        f"-I{runtime_inc}",
        str(driver_cpp),
        "-o",
        str(arm_bin),
        "-lm",
    ]
    link_mode = "static"
    static_fallback_reason = ""
    static_proc = run_cmd(static_cmd)
    qemu_cmd = [qemu_bin, str(arm_bin)]
    if static_proc.returncode != 0:
        static_fallback_reason = static_proc.stderr.decode("utf-8", errors="replace").strip()
        link_mode = "dynamic"
        dyn_cmd = [
            *arm_base,
            f"-I{tmp_path}",
            f"-I{runtime_inc}",
            str(driver_cpp),
            "-o",
            str(arm_bin),
            "-lm",
        ]
        check_cmd(dyn_cmd)
        qemu_cmd = [qemu_bin, "-L", arm_sysroot, str(arm_bin)]

    arm_out = check_cmd(qemu_cmd).stdout.decode("utf-8")

    host_data = parse_parity_output(host_out)
    arm_data = parse_parity_output(arm_out)

    safe_inc_ok, safe_inc_count, safe_inc_mm = compare_section(host_data["safe_inc"], arm_data["safe_inc"])
    dot_ok, dot_count, dot_mm = compare_section(host_data["dot_f32"], arm_data["dot_f32"])
    clamp_ret_ok, _, clamp_ret_mm = compare_section(host_data["clamp_ret"], arm_data["clamp_ret"])
    clamp_ok, clamp_count, clamp_mm = compare_section(host_data["clamp"], arm_data["clamp"])

    # Informational check for vec.dot_f32_avx512 (tree reduction on AVX-512 vs sequential fallback on ARM64).
    simd_ok, simd_count, simd_mm = compare_section(host_data["dot_f32_simd"], arm_data["dot_f32_simd"])
    simd_max_ulp = 0
    for mm in simd_mm:
        hv = mm.get("host")
        av = mm.get("arm64")
        if isinstance(hv, str) and isinstance(av, str):
            simd_max_ulp = max(simd_max_ulp, f32_ulp_diff(hv, av))

    parity_ok = safe_inc_ok and dot_ok and clamp_ret_ok and clamp_ok

    return {
        "host_cxx": host_cxx,
        "arm_cxx": arm_cxx,
        "qemu_bin": qemu_bin,
        "ffp_contract": "off",
        "link_mode": link_mode,
        "static_fallback_reason": static_fallback_reason,
        "qemu_cmd": qemu_cmd,
        "parity_ok": parity_ok,
        "checks": {
            "math.safe_inc": {
                "count": safe_inc_count,
                "bit_exact": safe_inc_ok,
                "mismatches": safe_inc_mm,
            },
            "vec.dot_f32": {
                "count": dot_count,
                "bit_exact": dot_ok,
                "mismatches": dot_mm,
            },
            "array.clamp_scale": {
                "count": clamp_count,
                "return_exact": clamp_ret_ok,
                "return_mismatches": clamp_ret_mm,
                "bit_exact": clamp_ok and clamp_ret_ok,
                "mismatches": clamp_mm,
            },
        },
        "informational": {
            "vec.dot_f32_avx512": {
                "count": simd_count,
                "bit_exact": simd_ok,
                "max_ulp_diff": simd_max_ulp,
                "mismatches": simd_mm,
            },
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run llvm-mca (znver4) analysis and ARM64/QEMU bit-exact parity checks."
    )
    parser.add_argument("--aion-bin", default=None, help="Path to pre-built aion CLI binary")
    parser.add_argument(
        "--repo-root",
        default=None,
        help="Path to AION repo/worktree root (defaults to script's ../../)",
    )
    parser.add_argument("--cxx", default="clang++", help="Host C++23 compiler (default: clang++)")
    parser.add_argument("--march", default="znver4", help="Target CPU for asm & llvm-mca (default: znver4)")
    parser.add_argument("--mca-bin", default="llvm-mca", help="llvm-mca binary (default: llvm-mca)")
    parser.add_argument("--iterations", type=int, default=100, help="llvm-mca iterations (default: 100)")
    parser.add_argument(
        "--arm-cxx",
        default="aarch64-linux-gnu-g++",
        help="ARM64 cross compiler (default: aarch64-linux-gnu-g++)",
    )
    parser.add_argument("--qemu-bin", default="qemu-aarch64", help="QEMU user emulator (default: qemu-aarch64)")
    parser.add_argument(
        "--arm-sysroot",
        default="/usr/aarch64-linux-gnu",
        help="Sysroot for dynamic qemu-aarch64 fallback (default: /usr/aarch64-linux-gnu)",
    )
    parser.add_argument("--skip-mca", action="store_true", help="Skip Part 1 (llvm-mca)")
    parser.add_argument("--skip-arm64", action="store_true", help="Skip Part 2 (ARM64/QEMU parity)")
    args = parser.parse_args()

    repo_root = (
        Path(args.repo_root).resolve()
        if args.repo_root
        else Path(__file__).resolve().parents[2]
    )
    aion_bin = find_aion_bin(args.aion_bin)

    mca_report: dict[str, object] | None = None
    arm64_report: dict[str, object] | None = None
    mca_ok = True
    arm64_ok = True

    with tempfile.TemporaryDirectory(prefix="aion_silicon_matrix_") as tmp_dir:
        tmp_path = Path(tmp_dir)
        if not args.skip_mca:
            mca_report = run_llvm_mca_part(
                aion_bin=aion_bin,
                repo_root=repo_root,
                tmp_path=tmp_path,
                cxx=args.cxx,
                march=args.march,
                mca_bin=args.mca_bin,
                iterations=args.iterations,
            )
            mca_ok = bool(mca_report.get("all_ok", False))
        if not args.skip_arm64:
            arm64_report = run_arm64_qemu_part(
                aion_bin=aion_bin,
                repo_root=repo_root,
                tmp_path=tmp_path,
                host_cxx=args.cxx,
                arm_cxx=args.arm_cxx,
                qemu_bin=args.qemu_bin,
                arm_sysroot=args.arm_sysroot,
            )
            arm64_ok = bool(arm64_report.get("parity_ok", False))

    report = {
        "benchmark": "silicon_matrix_check",
        "aion_bin": aion_bin,
        "overall_ok": mca_ok and arm64_ok,
        "llvm_mca": mca_report,
        "arm64_qemu": arm64_report,
    }
    print(json.dumps(report, indent=2))
    return 0 if (mca_ok and arm64_ok) else 1


if __name__ == "__main__":
    sys.exit(main())
