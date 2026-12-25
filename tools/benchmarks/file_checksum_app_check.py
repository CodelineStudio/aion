#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Wave 16 #113: multi-file AION CRC32C capsule check using inherited C++23 IO."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any


REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_AION_BIN = "/opt/aion-build/cargo/debug/aion"
DEFAULT_MIX_REL = "examples/file_checksum_app/app.aim"
DEFAULT_OUT_DIR = "/tmp/aion_fcs_cap"
DEFAULT_TARGET_FILE = "/workspace/aion/docs/ROADMAP.md"
EXPECTED_ABI_VERSION = 0x00010000
CRC32C_EXPORT_SYM = "aion_cap_codec__crc32c"
CRC32C_POLY_REFLECTED = 0x82F63B78
RFC3720_VECTOR = b"123456789"
RFC3720_EXPECTED = 0xE3069283

CPP23_HOST_SHIM = r"""// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <dlfcn.h>
#include <limits>
#include <vector>

#include "aion_cpp_io.hpp"

namespace {

using AbiVersionFn = std::uint32_t (*)();
using IsaNameFn = const char* (*)();
using Crc32cCapFn = std::uint32_t (*)(const std::uint8_t*, std::uint64_t, std::uint32_t);

template <typename FnPtr>
bool load_sym(void* lib, const char* name, FnPtr& out) noexcept {
    static_assert(sizeof(FnPtr) == sizeof(void*));
    dlerror();
    void* sym = dlsym(lib, name);
    const char* err = dlerror();
    if (err != nullptr || sym == nullptr) {
        std::fprintf(stderr, "dlsym(%s) failed: %s\n", name, err != nullptr ? err : "null symbol");
        return false;
    }
    std::memcpy(&out, &sym, sizeof(out));
    return true;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc != 3) {
        std::fprintf(stderr, "usage: %s <file_path> <capsule_so_path>\n", argc > 0 ? argv[0] : "host");
        return 2;
    }
    const char* file_path = argv[1];
    const char* so_path = argv[2];

    void* lib = dlopen(so_path, RTLD_LOCAL | RTLD_NOW);
    if (lib == nullptr) {
        const char* err = dlerror();
        std::fprintf(stderr, "dlopen(%s) failed: %s\n", so_path, err != nullptr ? err : "unknown");
        return 3;
    }

    AbiVersionFn abi_version_fn = nullptr;
    IsaNameFn isa_name_fn = nullptr;
    Crc32cCapFn crc32c_fn = nullptr;
    if (!load_sym(lib, "aion_capsule_abi_version", abi_version_fn) ||
        !load_sym(lib, "aion_capsule_isa_name", isa_name_fn) ||
        !load_sym(lib, "aion_cap_codec__crc32c", crc32c_fn)) {
        dlclose(lib);
        return 4;
    }

    const std::uint32_t abi_ver = abi_version_fn();
    const char* isa_name = isa_name_fn();

    const std::uint8_t rfc_vec[] = {'1', '2', '3', '4', '5', '6', '7', '8', '9'};
    const std::uint64_t rfc_len = static_cast<std::uint64_t>(sizeof(rfc_vec));
    const std::uint32_t rfc_crc = crc32c_fn(rfc_vec, rfc_len, static_cast<std::uint32_t>(rfc_len));

    std::vector<std::uint8_t> file_bytes;
    if (!aion_io::read_file_bytes(file_path, file_bytes)) {
        std::fprintf(stderr, "aion_io::read_file_bytes(%s) failed\n", file_path);
        dlclose(lib);
        return 5;
    }
    if (file_bytes.size() > static_cast<std::size_t>(std::numeric_limits<std::uint32_t>::max())) {
        std::fprintf(stderr, "file too large for u32 length: %zu bytes\n", file_bytes.size());
        dlclose(lib);
        return 6;
    }

    const std::uint8_t* ptr = file_bytes.empty() ? nullptr : file_bytes.data();
    const std::uint64_t len64 = static_cast<std::uint64_t>(file_bytes.size());
    const std::uint32_t len32 = static_cast<std::uint32_t>(file_bytes.size());
    const std::uint32_t file_crc = crc32c_fn(ptr, len64, len32);

    dlclose(lib);

    std::printf(
        "{\"abi_version\":\"0x%08x\",\"isa\":\"%s\",\"file_bytes\":%zu,"
        "\"file_crc32c\":\"0x%08x\",\"rfc3720_crc32c\":\"0x%08x\"}\n",
        abi_ver,
        isa_name != nullptr ? isa_name : "unknown",
        file_bytes.size(),
        file_crc,
        rfc_crc);
    return 0;
}
"""


def py_crc32c(data: bytes) -> int:
    """Independent Castagnoli CRC32C reference implementation (RFC 3720)."""
    crc = 0xFFFFFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ CRC32C_POLY_REFLECTED
            else:
                crc >>= 1
    return (crc ^ 0xFFFFFFFF) & 0xFFFFFFFF


def find_aion_bin(explicit: str | None) -> str:
    if explicit:
        candidate = Path(explicit)
        if candidate.is_file():
            return str(candidate)
        found = shutil.which(explicit)
        if found:
            return found
        raise FileNotFoundError(f"aion binary not found: {explicit}")
    default_path = Path(DEFAULT_AION_BIN)
    if default_path.is_file():
        return str(default_path)
    found = shutil.which("aion")
    if found:
        return found
    raise FileNotFoundError(f"aion binary not found (tried {DEFAULT_AION_BIN} and PATH)")


def detect_cpu_flags() -> set[str]:
    cpuinfo = Path("/proc/cpuinfo")
    if not cpuinfo.is_file():
        return set()
    try:
        for line in cpuinfo.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("flags"):
                parts = line.split(":", 1)
                if len(parts) == 2:
                    return set(parts[1].strip().split())
    except OSError:
        return set()
    return set()


def select_target(targets: list[dict[str, Any]], requested_isa: str) -> dict[str, Any]:
    if not targets:
        raise RuntimeError("capsule manifest contains no targets")
    by_isa = {str(t.get("isa", "")): t for t in targets}
    if requested_isa != "auto":
        if requested_isa not in by_isa:
            raise RuntimeError(
                f"requested ISA '{requested_isa}' not in manifest targets {sorted(by_isa)}"
            )
        return by_isa[requested_isa]
    flags = detect_cpu_flags()
    if "avx512f" in flags and "avx512" in by_isa:
        return by_isa["avx512"]
    if "avx2" in flags and "avx2" in by_isa:
        return by_isa["avx2"]
    if "scalar" in by_isa:
        return by_isa["scalar"]
    return targets[0]


def run_checked(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    label: str,
) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd is not None else None,
        shell=False,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        raise RuntimeError(f"{label} failed (exit {proc.returncode}): {detail}")
    return proc


def run_check(
    *,
    aion_bin: str | None,
    mix_path: Path,
    out_dir: Path,
    target_file: Path,
    requested_isa: str,
) -> dict[str, Any]:
    resolved_aion = find_aion_bin(aion_bin)
    if not mix_path.is_file():
        raise FileNotFoundError(f"mix manifest not found: {mix_path}")
    if not target_file.is_file():
        raise FileNotFoundError(f"target file not found: {target_file}")

    clangxx = shutil.which("clang++")
    if clangxx is None:
        raise FileNotFoundError("clang++ not found in PATH")

    runtime_c_dir = REPO_ROOT / "crates" / "aion-runtime" / "c"
    io_header = runtime_c_dir / "aion_cpp_io.hpp"
    if not io_header.is_file():
        raise FileNotFoundError(f"missing inherited IO header: {io_header}")

    try:
        mix_arg = str(mix_path.resolve().relative_to(REPO_ROOT.resolve()))
    except ValueError:
        mix_arg = str(mix_path.resolve())

    t_mix_start = time.perf_counter_ns()
    mix_proc = run_checked(
        [resolved_aion, "build-mix", mix_arg, "--lib", f"--out-dir={out_dir}"],
        cwd=REPO_ROOT,
        label="aion build-mix --lib",
    )
    mix_lib_ms = (time.perf_counter_ns() - t_mix_start) / 1e6

    manifest = json.loads(mix_proc.stdout)
    exported_fns = manifest.get("exported_fns", [])
    if CRC32C_EXPORT_SYM not in exported_fns:
        raise RuntimeError(
            f"expected symbol '{CRC32C_EXPORT_SYM}' not found in exported_fns: {exported_fns}"
        )

    selected = select_target(list(manifest.get("targets", [])), requested_isa)
    so_path = Path(str(selected["so_path"]))
    if not so_path.is_file():
        raise FileNotFoundError(f"capsule shared library missing: {so_path}")
    so_bytes = so_path.stat().st_size

    with tempfile.TemporaryDirectory(prefix="aion_fcs_shim_") as tmp:
        tmp_dir = Path(tmp)
        shim_cpp = tmp_dir / "host_shim.cpp"
        shim_bin = tmp_dir / "host_shim"
        shim_cpp.write_text(CPP23_HOST_SHIM, encoding="utf-8", newline="\n")

        t_shim_start = time.perf_counter_ns()
        run_checked(
            [
                clangxx,
                "-std=c++23",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Wpedantic",
                "-Werror",
                "-I",
                str(runtime_c_dir),
                str(shim_cpp),
                "-ldl",
                "-o",
                str(shim_bin),
            ],
            label="clang++ host_shim",
        )
        shim_compile_ms = (time.perf_counter_ns() - t_shim_start) / 1e6

        host_proc = run_checked(
            [str(shim_bin), str(target_file), str(so_path)],
            label="host_shim",
        )

    host_out = json.loads(host_proc.stdout)
    file_data = target_file.read_bytes()
    py_file_crc = py_crc32c(file_data)
    py_rfc_crc = py_crc32c(RFC3720_VECTOR)

    aion_crc_val = int(str(host_out["file_crc32c"]), 16)
    rfc_aion_val = int(str(host_out["rfc3720_crc32c"]), 16)
    abi_ver_val = int(str(host_out["abi_version"]), 16)

    bit_exact = aion_crc_val == py_file_crc
    rfc3720_ok = rfc_aion_val == RFC3720_EXPECTED and py_rfc_crc == RFC3720_EXPECTED
    abi_ok = abi_ver_val == EXPECTED_ABI_VERSION
    file_bytes_ok = int(host_out["file_bytes"]) == len(file_data)
    overall_ok = bool(bit_exact and rfc3720_ok and abi_ok and file_bytes_ok and so_bytes > 0)

    return {
        "check": "file_checksum_app_check",
        "overall_ok": overall_ok,
        "mix_path": mix_arg,
        "out_dir": str(out_dir),
        "file_path": str(target_file),
        "file_bytes": len(file_data),
        "isa": str(host_out["isa"]),
        "march": str(selected.get("march", "")),
        "so_path": str(so_path),
        "so_bytes": so_bytes,
        "exported_symbol": CRC32C_EXPORT_SYM,
        "abi_version": str(host_out["abi_version"]),
        "cache_hit": bool(manifest.get("cache_hit", False)),
        "mix_lib_ms": round(mix_lib_ms, 3),
        "shim_compile_ms": round(shim_compile_ms, 3),
        "aion_crc32c": f"0x{aion_crc_val:08x}",
        "py_crc32c": f"0x{py_file_crc:08x}",
        "bit_exact": bit_exact,
        "rfc3720_expected": f"0x{RFC3720_EXPECTED:08x}",
        "rfc3720_aion": f"0x{rfc_aion_val:08x}",
        "rfc3720_py": f"0x{py_rfc_crc:08x}",
        "rfc3720_ok": rfc3720_ok,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Build multi-file AION CRC32C capsule and verify via C++23 inherited IO."
    )
    parser.add_argument(
        "--aion-bin",
        default=None,
        help=f"Path to aion binary (default: {DEFAULT_AION_BIN} or PATH)",
    )
    parser.add_argument(
        "--mix",
        default=str(REPO_ROOT / DEFAULT_MIX_REL),
        help=f"Path to .aim mix manifest (default: {DEFAULT_MIX_REL})",
    )
    parser.add_argument(
        "--out-dir",
        default=DEFAULT_OUT_DIR,
        help=f"Capsule output directory (default: {DEFAULT_OUT_DIR})",
    )
    parser.add_argument(
        "--file",
        default=DEFAULT_TARGET_FILE,
        help=f"Input file to checksum (default: {DEFAULT_TARGET_FILE})",
    )
    parser.add_argument(
        "--isa",
        choices=["auto", "avx512", "avx2", "scalar"],
        default="auto",
        help="Capsule ISA slice to load (default: auto)",
    )
    args = parser.parse_args()

    try:
        report = run_check(
            aion_bin=args.aion_bin,
            mix_path=Path(args.mix),
            out_dir=Path(args.out_dir),
            target_file=Path(args.file),
            requested_isa=args.isa,
        )
    except Exception as exc:
        print(
            json.dumps(
                {
                    "check": "file_checksum_app_check",
                    "overall_ok": False,
                    "error": str(exc),
                },
                indent=2,
            )
        )
        return 1

    print(json.dumps(report, indent=2))
    return 0 if report["overall_ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
