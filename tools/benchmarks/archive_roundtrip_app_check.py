#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Wave 17 #119: Zstd + AION CRC32C capsule + inherited C++23 IO round-trip check."""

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
DEFAULT_OUT_DIR = "/tmp/aion_archive_cap"
DEFAULT_FILES = ("docs/ROADMAP.md", "CHANGELOG.md")
DEFAULT_COMPRESSION_LEVEL = 3
EXPECTED_ABI_VERSION = 0x00010000
EXPECTED_ZSTD_VERSION = 10505
CRC32C_EXPORT_SYM = "aion_cap_codec__crc32c"
CRC32C_POLY_REFLECTED = 0x82F63B78
RFC3720_VECTOR = b"123456789"
RFC3720_EXPECTED = 0xE3069283

CPP23_HOST_SHIM = r"""// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <limits>
#include <vector>
#include <zstd.h>

#include "aion_cpp_io.hpp"

namespace {

using AbiVersionFn = std::uint32_t (*)();
using IsaNameFn = const char* (*)();
using Crc32cCapFn = std::uint32_t (*)(const std::uint8_t*, std::uint64_t, std::uint32_t);

struct FileRoundtripResult {
    const char* path;
    std::size_t bytes;
    std::size_t compress_bound;
    std::size_t compressed_bytes;
    std::size_t decompressed_bytes;
    std::uint32_t pre_crc32c;
    std::uint32_t post_crc32c;
    bool zstd_is_error_ok;
    bool memcmp_ok;
};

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

void print_json_string(const char* s) noexcept {
    std::fputc('"', stdout);
    if (s != nullptr) {
        for (const unsigned char* p = reinterpret_cast<const unsigned char*>(s); *p != '\0'; ++p) {
            const unsigned char ch = *p;
            switch (ch) {
                case '"':
                    std::fputs("\\\"", stdout);
                    break;
                case '\\':
                    std::fputs("\\\\", stdout);
                    break;
                case '\b':
                    std::fputs("\\b", stdout);
                    break;
                case '\f':
                    std::fputs("\\f", stdout);
                    break;
                case '\n':
                    std::fputs("\\n", stdout);
                    break;
                case '\r':
                    std::fputs("\\r", stdout);
                    break;
                case '\t':
                    std::fputs("\\t", stdout);
                    break;
                default:
                    if (ch < 0x20u) {
                        std::fprintf(stdout, "\\u%04x", static_cast<unsigned>(ch));
                    } else {
                        std::fputc(static_cast<int>(ch), stdout);
                    }
                    break;
            }
        }
    }
    std::fputc('"', stdout);
}

bool parse_compression_level(const char* text, int& out_level) noexcept {
    if (text == nullptr || text[0] == '\0') {
        return false;
    }
    errno = 0;
    char* end = nullptr;
    const long parsed = std::strtol(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0' || parsed < 1L || parsed > 22L) {
        return false;
    }
    out_level = static_cast<int>(parsed);
    return true;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 4) {
        std::fprintf(
            stderr,
            "usage: %s <capsule_so_path> <compression_level> <file_path>...\n",
            argc > 0 ? argv[0] : "archive_host_shim");
        return 2;
    }

    const char* so_path = argv[1];
    int compression_level = 3;
    if (!parse_compression_level(argv[2], compression_level)) {
        std::fprintf(stderr, "invalid compression level (expected 1..22): %s\n", argv[2]);
        return 2;
    }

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
    const unsigned zstd_ver_num = ZSTD_versionNumber();
    const char* zstd_ver_str = ZSTD_versionString();

    const std::uint8_t rfc_vec[] = {'1', '2', '3', '4', '5', '6', '7', '8', '9'};
    const std::uint64_t rfc_len = static_cast<std::uint64_t>(sizeof(rfc_vec));
    const std::uint32_t rfc_crc = crc32c_fn(rfc_vec, rfc_len, static_cast<std::uint32_t>(rfc_len));

    const std::size_t max_u32 = static_cast<std::size_t>(std::numeric_limits<std::uint32_t>::max());
    std::vector<FileRoundtripResult> results;
    results.reserve(static_cast<std::size_t>(argc - 3));

    for (int arg_i = 3; arg_i < argc; ++arg_i) {
        const char* file_path = argv[arg_i];
        std::vector<std::uint8_t> src;
        if (!aion_io::read_file_bytes(file_path, src)) {
            std::fprintf(stderr, "aion_io::read_file_bytes(%s) failed\n", file_path);
            dlclose(lib);
            return 5;
        }
        if (src.size() > max_u32) {
            std::fprintf(stderr, "file too large for u32 length: %s (%zu bytes)\n", file_path, src.size());
            dlclose(lib);
            return 6;
        }

        const std::size_t src_len = src.size();
        const std::uint8_t* src_crc_ptr = src.empty() ? nullptr : src.data();
        const std::uint32_t pre_crc = crc32c_fn(
            src_crc_ptr,
            static_cast<std::uint64_t>(src_len),
            static_cast<std::uint32_t>(src_len));

        const std::size_t bound = ZSTD_compressBound(src_len);
        std::vector<std::uint8_t> compressed(bound > 0u ? bound : 1u, 0u);
        std::uint8_t empty_byte = 0u;
        const void* src_zstd_ptr = src.empty()
                                       ? static_cast<const void*>(&empty_byte)
                                       : static_cast<const void*>(src.data());

        const std::size_t csize = ZSTD_compress(
            compressed.data(),
            bound,
            src_zstd_ptr,
            src_len,
            compression_level);
        if (ZSTD_isError(csize) != 0u) {
            std::fprintf(
                stderr,
                "ZSTD_compress(%s) failed: %s\n",
                file_path,
                ZSTD_getErrorName(csize));
            dlclose(lib);
            return 7;
        }

        std::vector<std::uint8_t> decoded(src_len > 0u ? src_len : 1u, 0u);
        const std::size_t dsize = ZSTD_decompress(
            decoded.data(),
            src_len,
            compressed.data(),
            csize);
        if (ZSTD_isError(dsize) != 0u) {
            std::fprintf(
                stderr,
                "ZSTD_decompress(%s) failed: %s\n",
                file_path,
                ZSTD_getErrorName(dsize));
            dlclose(lib);
            return 8;
        }
        if (dsize > max_u32) {
            std::fprintf(
                stderr,
                "decompressed output too large for u32 length: %s (%zu bytes)\n",
                file_path,
                dsize);
            dlclose(lib);
            return 9;
        }

        const bool len_ok = (dsize == src_len);
        const bool mem_ok = len_ok && (src_len == 0u || std::memcmp(src.data(), decoded.data(), src_len) == 0);
        const std::uint8_t* dec_crc_ptr = (dsize == 0u) ? nullptr : decoded.data();
        const std::uint32_t post_crc = crc32c_fn(
            dec_crc_ptr,
            static_cast<std::uint64_t>(dsize),
            static_cast<std::uint32_t>(dsize));

        results.push_back(FileRoundtripResult{
            file_path,
            src_len,
            bound,
            csize,
            dsize,
            pre_crc,
            post_crc,
            (ZSTD_isError(csize) == 0u && ZSTD_isError(dsize) == 0u),
            mem_ok,
        });
    }

    std::printf("{\"abi_version\":\"0x%08x\",\"isa\":", static_cast<unsigned>(abi_ver));
    print_json_string(isa_name != nullptr ? isa_name : "unknown");
    std::printf(",\"zstd_version_number\":%u,\"zstd_version\":", zstd_ver_num);
    print_json_string(zstd_ver_str != nullptr ? zstd_ver_str : "");
    std::printf(",\"rfc3720_crc32c\":\"0x%08x\",\"files\":[", static_cast<unsigned>(rfc_crc));

    for (std::size_t i = 0; i < results.size(); ++i) {
        const FileRoundtripResult& r = results[i];
        if (i > 0u) {
            std::fputc(',', stdout);
        }
        std::fputs("{\"path\":", stdout);
        print_json_string(r.path);
        std::printf(
            ",\"bytes\":%zu,\"compress_bound\":%zu,\"compressed_bytes\":%zu,"
            "\"decompressed_bytes\":%zu,\"pre_crc32c\":\"0x%08x\","
            "\"post_crc32c\":\"0x%08x\",\"zstd_is_error_ok\":%s,\"memcmp_ok\":%s}",
            r.bytes,
            r.compress_bound,
            r.compressed_bytes,
            r.decompressed_bytes,
            static_cast<unsigned>(r.pre_crc32c),
            static_cast<unsigned>(r.post_crc32c),
            r.zstd_is_error_ok ? "true" : "false",
            r.memcmp_ok ? "true" : "false");
    }
    std::fputs("]}\n", stdout);
    std::fflush(stdout);

    // Keep the capsule mapped until after printing `isa_name` (avoid use-after-dlclose).
    dlclose(lib);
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


def resolve_input_file(raw_path: str) -> Path:
    candidate = Path(raw_path)
    if candidate.is_absolute():
        return candidate
    return REPO_ROOT / candidate


def display_path(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(REPO_ROOT.resolve()))
    except ValueError:
        return str(path.resolve())


def run_check(
    *,
    aion_bin: str | None,
    mix_path: Path,
    out_dir: Path,
    target_files: list[Path],
    requested_isa: str,
    compression_level: int,
) -> dict[str, Any]:
    if not (1 <= compression_level <= 22):
        raise ValueError(f"compression level must be in 1..22, got {compression_level}")
    if not target_files:
        raise ValueError("at least one input file is required")

    resolved_aion = find_aion_bin(aion_bin)
    if not mix_path.is_file():
        raise FileNotFoundError(f"mix manifest not found: {mix_path}")
    for target_file in target_files:
        if not target_file.is_file():
            raise FileNotFoundError(f"target file not found: {target_file}")

    clangxx = shutil.which("clang++")
    if clangxx is None:
        raise FileNotFoundError("clang++ not found in PATH")

    runtime_c_dir = REPO_ROOT / "crates" / "aion-runtime" / "c"
    io_header = runtime_c_dir / "aion_cpp_io.hpp"
    if not io_header.is_file():
        raise FileNotFoundError(f"missing inherited IO header: {io_header}")

    mix_arg = display_path(mix_path)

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

    with tempfile.TemporaryDirectory(prefix="aion_archive_shim_") as tmp:
        tmp_dir = Path(tmp)
        shim_cpp = tmp_dir / "archive_host_shim.cpp"
        shim_bin = tmp_dir / "archive_host_shim"
        shim_cpp.write_text(CPP23_HOST_SHIM, encoding="utf-8", newline="\n")

        t_shim_start = time.perf_counter_ns()
        run_checked(
            [
                clangxx,
                "-std=c++23",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-I",
                str(runtime_c_dir),
                str(shim_cpp),
                "-o",
                str(shim_bin),
                "-lzstd",
                "-ldl",
            ],
            label="clang++ archive_host_shim",
        )
        shim_compile_ms = (time.perf_counter_ns() - t_shim_start) / 1e6

        host_proc = run_checked(
            [
                str(shim_bin),
                str(so_path),
                str(compression_level),
                *[str(p) for p in target_files],
            ],
            label="archive_host_shim",
        )

    host_out = json.loads(host_proc.stdout)
    abi_ver_val = int(str(host_out["abi_version"]), 16)
    abi_ok = abi_ver_val == EXPECTED_ABI_VERSION

    zstd_version_number = int(host_out["zstd_version_number"])
    zstd_version = str(host_out["zstd_version"])
    zstd_version_ok = zstd_version_number == EXPECTED_ZSTD_VERSION

    rfc_aion_val = int(str(host_out["rfc3720_crc32c"]), 16)
    py_rfc_crc = py_crc32c(RFC3720_VECTOR)
    rfc3720_ok = rfc_aion_val == RFC3720_EXPECTED and py_rfc_crc == RFC3720_EXPECTED

    host_files = list(host_out.get("files", []))
    if len(host_files) != len(target_files):
        raise RuntimeError(
            f"host shim returned {len(host_files)} file entries, expected {len(target_files)}"
        )

    file_reports: list[dict[str, Any]] = []
    all_files_ok = True
    for target_file, entry in zip(target_files, host_files):
        data = target_file.read_bytes()
        py_crc = py_crc32c(data)
        pre_crc = int(str(entry["pre_crc32c"]), 16)
        post_crc = int(str(entry["post_crc32c"]), 16)
        n_bytes = int(entry["bytes"])
        compressed_bytes = int(entry["compressed_bytes"])
        decompressed_bytes = int(entry["decompressed_bytes"])
        zstd_is_error_ok = bool(entry["zstd_is_error_ok"])
        memcmp_ok = bool(entry["memcmp_ok"])

        bytes_ok = n_bytes == len(data) and decompressed_bytes == len(data)
        crc_roundtrip_ok = pre_crc == post_crc
        py_match = pre_crc == py_crc and post_crc == py_crc
        file_ok = bool(bytes_ok and zstd_is_error_ok and memcmp_ok and crc_roundtrip_ok and py_match)
        if not file_ok:
            all_files_ok = False

        ratio = round(float(n_bytes) / float(compressed_bytes), 4) if compressed_bytes > 0 else None
        file_reports.append(
            {
                "path": display_path(target_file),
                "bytes": n_bytes,
                "compress_bound": int(entry["compress_bound"]),
                "compressed_bytes": compressed_bytes,
                "decompressed_bytes": decompressed_bytes,
                "compression_ratio": ratio,
                "pre_crc32c": f"0x{pre_crc:08x}",
                "post_crc32c": f"0x{post_crc:08x}",
                "py_crc32c": f"0x{py_crc:08x}",
                "zstd_is_error_ok": zstd_is_error_ok,
                "memcmp_ok": memcmp_ok,
                "crc_roundtrip_ok": crc_roundtrip_ok,
                "py_match": py_match,
                "ok": file_ok,
            }
        )

    overall_ok = bool(all_files_ok and rfc3720_ok and abi_ok and zstd_version_ok and so_bytes > 0)

    return {
        "check": "archive_roundtrip_app_check",
        "overall_ok": overall_ok,
        "mix_path": mix_arg,
        "out_dir": str(out_dir),
        "isa": str(host_out["isa"]),
        "march": str(selected.get("march", "")),
        "so_path": str(so_path),
        "so_bytes": so_bytes,
        "exported_symbol": CRC32C_EXPORT_SYM,
        "abi_version": str(host_out["abi_version"]),
        "abi_ok": abi_ok,
        "cache_hit": bool(manifest.get("cache_hit", False)),
        "zstd_version": zstd_version,
        "zstd_version_number": zstd_version_number,
        "zstd_version_ok": zstd_version_ok,
        "compression_level": compression_level,
        "mix_lib_ms": round(mix_lib_ms, 3),
        "shim_compile_ms": round(shim_compile_ms, 3),
        "rfc3720_expected": f"0x{RFC3720_EXPECTED:08x}",
        "rfc3720_aion": f"0x{rfc_aion_val:08x}",
        "rfc3720_py": f"0x{py_rfc_crc:08x}",
        "rfc3720_ok": rfc3720_ok,
        "files": file_reports,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verify Zstd + AION CRC32C capsule + inherited C++23 IO round-trip."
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
        "--files",
        nargs="+",
        default=list(DEFAULT_FILES),
        help=f"Input files to round-trip (default: {' '.join(DEFAULT_FILES)})",
    )
    parser.add_argument(
        "--isa",
        choices=["auto", "avx512", "avx2", "scalar"],
        default="auto",
        help="Capsule ISA slice to load (default: auto)",
    )
    parser.add_argument(
        "--level",
        type=int,
        default=DEFAULT_COMPRESSION_LEVEL,
        help=f"Zstd compression level 1..22 (default: {DEFAULT_COMPRESSION_LEVEL})",
    )
    args = parser.parse_args()

    try:
        report = run_check(
            aion_bin=args.aion_bin,
            mix_path=Path(args.mix),
            out_dir=Path(args.out_dir),
            target_files=[resolve_input_file(p) for p in args.files],
            requested_isa=args.isa,
            compression_level=args.level,
        )
    except Exception as exc:
        print(
            json.dumps(
                {
                    "check": "archive_roundtrip_app_check",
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
