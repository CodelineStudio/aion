#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Wave 9 #78: libzstd 1.5.5 header import check and live C17 round-trip smoke test."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Any


DEFAULT_AION_BIN = "/opt/aion-build/cargo/debug/aion"
DEFAULT_HEADER = "/usr/include/zstd.h"
DEFAULT_LIB_ID = "zstd"
DEFAULT_SEMVER = "^1.5.5"
EXPECTED_ZSTD_VERSION = 10505
SAMPLE_SYMBOLS = (
    "ZSTD_versionNumber",
    "ZSTD_compress",
    "ZSTD_decompress",
    "ZSTD_compressBound",
    "ZSTD_isError",
)

EXTERN_SYM_RE = re.compile(
    r'^extern\s+"[^"]+"\s+lib\([^)]+\)\s+sym\("([^"]+)"\)',
    re.MULTILINE,
)

C17_ROUNDTRIP_SOURCE = r"""/* SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zstd.h>

#define PAYLOAD_LEN 4096U

int main(void) {
    unsigned ver = ZSTD_versionNumber();
    const char *ver_str = ZSTD_versionString();

    uint8_t src[PAYLOAD_LEN];
    for (size_t i = 0; i < PAYLOAD_LEN; ++i) {
        /* Structured, compressible yet non-trivial deterministic payload. */
        uint32_t sector = (uint32_t)(i / 64U);
        uint32_t offset = (uint32_t)(i % 64U);
        if (offset < 8U) {
            src[i] = (uint8_t)((0xA5U + sector) & 0xFFU);
        } else if (offset < 48U) {
            src[i] = (uint8_t)('A' + ((offset - 8U) % 26U));
        } else {
            src[i] = (uint8_t)((sector * 31U + offset * 7U) & 0xFFU);
        }
    }

    size_t bound = ZSTD_compressBound(PAYLOAD_LEN);
    uint8_t *compressed = (uint8_t *)malloc(bound);
    uint8_t *decoded = (uint8_t *)malloc(PAYLOAD_LEN);
    if (!compressed || !decoded) {
        free(compressed);
        free(decoded);
        fprintf(stderr, "allocation failed\n");
        return 2;
    }

    size_t csize = ZSTD_compress(compressed, bound, src, PAYLOAD_LEN, 3);
    if (ZSTD_isError(csize)) {
        fprintf(stderr, "ZSTD_compress failed: %s\n", ZSTD_getErrorName(csize));
        free(compressed);
        free(decoded);
        return 3;
    }

    size_t dsize = ZSTD_decompress(decoded, PAYLOAD_LEN, compressed, csize);
    if (ZSTD_isError(dsize)) {
        fprintf(stderr, "ZSTD_decompress failed: %s\n", ZSTD_getErrorName(dsize));
        free(compressed);
        free(decoded);
        return 4;
    }

    int len_ok = (dsize == PAYLOAD_LEN);
    int mem_ok = (len_ok && memcmp(src, decoded, PAYLOAD_LEN) == 0);
    int error_flag_ok = (ZSTD_isError(csize) == 0U && ZSTD_isError(dsize) == 0U);

    printf(
        "{\"version_number\": %u, \"version_string\": \"%s\", "
        "\"payload_bytes\": %u, \"compress_bound\": %zu, "
        "\"compressed_bytes\": %zu, \"decompressed_bytes\": %zu, "
        "\"is_error_ok\": %s, \"bit_exact\": %s}\n",
        ver,
        ver_str ? ver_str : "",
        PAYLOAD_LEN,
        bound,
        csize,
        dsize,
        error_flag_ok ? "true" : "false",
        mem_ok ? "true" : "false"
    );

    free(compressed);
    free(decoded);
    return (len_ok && mem_ok && error_flag_ok) ? 0 : 5;
}
"""


def find_aion_bin(explicit: str | None) -> str:
    candidate = explicit or DEFAULT_AION_BIN
    path = Path(candidate)
    if path.is_file():
        return str(path)
    resolved = shutil.which(candidate)
    if resolved:
        return resolved
    return candidate


def _extract_loc_file(decl: dict[str, Any]) -> str | None:
    loc = decl.get("loc")
    if not isinstance(loc, dict):
        return None
    for key in ("file",):
        val = loc.get(key)
        if isinstance(val, str):
            return val
    for nested_key in ("expansionLoc", "spellingLoc"):
        nested = loc.get(nested_key)
        if isinstance(nested, dict):
            val = nested.get("file")
            if isinstance(val, str):
                return val
    return None


def _file_matches_filter(file_path: str, header_filter: str) -> bool:
    if not header_filter:
        return False
    file_norm = file_path.replace("\\", "/")
    filter_norm = header_filter.replace("\\", "/")
    if file_norm == filter_norm:
        return True
    if file_norm.endswith(filter_norm):
        prefix = file_norm[: -len(filter_norm)]
        if not prefix or prefix.endswith("/"):
            return True
    filter_base = filter_norm.rsplit("/", 1)[-1]
    file_base = file_norm.rsplit("/", 1)[-1]
    if "/" not in filter_norm:
        return file_base == filter_base
    if "/" not in file_norm or file_norm.startswith("./"):
        return file_base == filter_base
    return False


def audit_header_decls(header_path: str) -> dict[str, Any]:
    """Count non-static, non-implicit FunctionDecl entries via clang AST JSON."""
    clang = shutil.which("clang")
    if not clang:
        return {"available": False, "error": "clang not found on PATH"}

    proc = subprocess.run(
        [clang, "-Xclang", "-ast-dump=json", "-fsyntax-only", header_path],
        capture_output=True,
        text=True,
        shell=False,
        check=False,
    )
    if proc.returncode != 0:
        return {
            "available": False,
            "error": f"clang exited {proc.returncode}",
            "stderr": proc.stderr.strip()[:500],
        }

    try:
        root = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return {"available": False, "error": f"invalid AST JSON: {exc}"}

    current_file: str | None = None
    decls_by_name: dict[str, str] = {}

    def walk(nodes: list[Any]) -> None:
        nonlocal current_file
        for decl in nodes:
            if not isinstance(decl, dict):
                continue
            loc_file = _extract_loc_file(decl)
            if loc_file:
                current_file = loc_file
            kind = decl.get("kind")
            if kind == "LinkageSpecDecl":
                inner = decl.get("inner")
                if isinstance(inner, list):
                    walk(inner)
                continue
            if kind != "FunctionDecl" or not current_file:
                continue
            if not _file_matches_filter(current_file, header_path):
                continue
            if decl.get("isImplicit", False):
                continue
            if decl.get("storageClass") == "static":
                continue
            name = decl.get("name")
            if not isinstance(name, str) or not name or name in decls_by_name:
                continue
            ty = decl.get("type")
            qual = ty.get("qualType", "") if isinstance(ty, dict) else ""
            decls_by_name[name] = qual

    inner = root.get("inner")
    if isinstance(inner, list):
        walk(inner)

    return {
        "available": True,
        "total_function_decls": len(decls_by_name),
        "signatures": decls_by_name,
    }


def _classify_skip_reason(signature: str | None) -> str:
    if signature is None:
        return "not_found_in_header_decls"
    if "..." in signature:
        return "variadic_unsupported"
    if "void *" in signature or "void*" in signature:
        return "void_pointer_unsupported"
    if "*" in signature:
        return "pointer_or_opaque_type_unsupported"
    return "unsupported_type_or_signature"


def run_import_check(
    aion_bin: str,
    header_path: str,
    lib_id: str,
    semver: str,
    tmp_path: Path,
) -> dict[str, Any]:
    cmd = [
        aion_bin,
        "import-header",
        header_path,
        f"--lib={lib_id}",
        f"--semver={semver}",
    ]
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        shell=False,
        check=False,
    )
    aion_source = proc.stdout
    imported_symbols = EXTERN_SYM_RE.findall(aion_source)
    imported_set = set(imported_symbols)

    ast_audit = audit_header_decls(header_path)
    total_decls: int | None = None
    skipped_count: int | None = None
    signatures: dict[str, str] = {}
    if ast_audit.get("available"):
        total_decls = int(ast_audit["total_function_decls"])
        skipped_count = total_decls - len(imported_symbols)
        signatures = ast_audit["signatures"]

    sample_status: dict[str, dict[str, Any]] = {}
    for sym in SAMPLE_SYMBOLS:
        is_imported = sym in imported_set
        sig = signatures.get(sym)
        entry: dict[str, Any] = {
            "imported": is_imported,
            "c_signature": sig,
        }
        if not is_imported:
            entry["skip_reason"] = _classify_skip_reason(sig)
        sample_status[sym] = entry

    fmt_result: dict[str, Any] = {
        "attempted": False,
        "returncode": None,
        "idempotent": None,
        "stderr": "",
    }
    if proc.returncode == 0 and aion_source.strip():
        emitted_path = tmp_path / f"{lib_id}_imported.aion"
        emitted_path.write_text(aion_source, encoding="utf-8")
        fmt_proc = subprocess.run(
            [aion_bin, "fmt", str(emitted_path)],
            capture_output=True,
            text=True,
            shell=False,
            check=False,
        )
        fmt_result = {
            "attempted": True,
            "returncode": fmt_proc.returncode,
            "idempotent": (fmt_proc.returncode == 0 and fmt_proc.stdout == aion_source),
            "stderr": fmt_proc.stderr.strip()[:500],
        }

    return {
        "command": cmd,
        "returncode": proc.returncode,
        "stderr": proc.stderr.strip()[:1000],
        "emitted_bytes": len(aion_source.encode("utf-8")),
        "imported_extern_count": len(imported_symbols),
        "total_header_function_decls": total_decls,
        "skipped_count": skipped_count,
        "ast_audit_error": None if ast_audit.get("available") else ast_audit.get("error"),
        "imported_symbols": imported_symbols,
        "sample_symbols": sample_status,
        "aion_fmt": fmt_result,
        "ok": proc.returncode == 0 and fmt_result["returncode"] == 0,
    }


def _select_c_compiler(requested: str | None) -> str | None:
    if requested:
        return shutil.which(requested) or (requested if Path(requested).is_file() else None)
    for name in ("gcc", "cc"):
        found = shutil.which(name)
        if found:
            return found
    return None


def run_live_c17_roundtrip(cc_bin: str, tmp_path: Path) -> dict[str, Any]:
    src_path = tmp_path / "zstd_roundtrip.c"
    exe_path = tmp_path / "zstd_roundtrip"
    src_path.write_text(C17_ROUNDTRIP_SOURCE, encoding="utf-8")

    compile_cmd = [
        cc_bin,
        "-std=c17",
        "-O2",
        "-Wall",
        "-Wextra",
        "-Werror",
        str(src_path),
        "-o",
        str(exe_path),
        "-lzstd",
    ]
    comp = subprocess.run(
        compile_cmd,
        capture_output=True,
        text=True,
        shell=False,
        check=False,
    )
    if comp.returncode != 0:
        return {
            "ok": False,
            "cc": cc_bin,
            "compile_cmd": compile_cmd,
            "compile_returncode": comp.returncode,
            "compile_stderr": comp.stderr.strip()[:1000],
        }

    run_proc = subprocess.run(
        [str(exe_path)],
        capture_output=True,
        text=True,
        shell=False,
        check=False,
    )
    payload: dict[str, Any] | None = None
    parse_error: str | None = None
    if run_proc.stdout.strip():
        try:
            payload = json.loads(run_proc.stdout.strip())
        except json.JSONDecodeError as exc:
            parse_error = str(exc)

    version_matches = (
        payload is not None and payload.get("version_number") == EXPECTED_ZSTD_VERSION
    )
    bit_exact = payload is not None and bool(payload.get("bit_exact", False))
    compression_ratio: float | None = None
    if payload and payload.get("compressed_bytes"):
        compression_ratio = round(
            float(payload["payload_bytes"]) / float(payload["compressed_bytes"]), 4
        )

    return {
        "ok": run_proc.returncode == 0 and bit_exact,
        "cc": cc_bin,
        "compile_returncode": comp.returncode,
        "run_returncode": run_proc.returncode,
        "run_stderr": run_proc.stderr.strip()[:1000],
        "expected_version_number": EXPECTED_ZSTD_VERSION,
        "version_matches_expected": version_matches,
        "compression_ratio": compression_ratio,
        "result": payload,
        "parse_error": parse_error,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verify AION zstd.h header import and live libzstd C17 round-trip."
    )
    parser.add_argument(
        "--aion-bin",
        default=DEFAULT_AION_BIN,
        help=f"Path to aion CLI binary (default: {DEFAULT_AION_BIN})",
    )
    parser.add_argument(
        "--header",
        default=DEFAULT_HEADER,
        help=f"Path to zstd header (default: {DEFAULT_HEADER})",
    )
    parser.add_argument(
        "--lib",
        default=DEFAULT_LIB_ID,
        help=f"Library ID for import-header (default: {DEFAULT_LIB_ID})",
    )
    parser.add_argument(
        "--semver",
        default=DEFAULT_SEMVER,
        help=f"Semver range for import-header (default: {DEFAULT_SEMVER})",
    )
    parser.add_argument(
        "--cc",
        default=None,
        help="C17 compiler for libzstd link test (default: auto-detect gcc, then cc)",
    )
    args = parser.parse_args()

    aion_bin = find_aion_bin(args.aion_bin)
    cc_bin = _select_c_compiler(args.cc)

    with tempfile.TemporaryDirectory(prefix="aion_zstd_check_") as tmp_dir:
        tmp_path = Path(tmp_dir)
        import_report = run_import_check(
            aion_bin=aion_bin,
            header_path=args.header,
            lib_id=args.lib,
            semver=args.semver,
            tmp_path=tmp_path,
        )
        if cc_bin is None:
            roundtrip_report: dict[str, Any] = {
                "ok": False,
                "error": "no C compiler found (tried gcc, cc)",
            }
        else:
            roundtrip_report = run_live_c17_roundtrip(cc_bin=cc_bin, tmp_path=tmp_path)

    overall_ok = bool(import_report.get("ok")) and bool(roundtrip_report.get("ok"))
    report = {
        "check": "zstd_import_check",
        "aion_bin": aion_bin,
        "header": args.header,
        "lib": args.lib,
        "semver": args.semver,
        "overall_ok": overall_ok,
        "import_header": import_report,
        "live_c17_roundtrip": roundtrip_report,
    }
    print(json.dumps(report, indent=2))
    return 0 if overall_ok else 1


if __name__ == "__main__":
    sys.exit(main())
