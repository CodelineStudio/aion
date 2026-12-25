#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Wave 9 #79: live iree.compiler + iree.runtime mini-model compile & execute smoke test."""

from __future__ import annotations

import argparse
import importlib.metadata
import json
import statistics
import sys
import time
from typing import Any


MINIMODEL_MLIR = """module {
  func.func @linear_scale(%x: tensor<4xf32>) -> tensor<4xf32> {
    %c2 = arith.constant dense<2.0> : tensor<4xf32>
    %c1 = arith.constant dense<1.0> : tensor<4xf32>
    %mul = arith.mulf %x, %c2 : tensor<4xf32>
    %add = arith.addf %mul, %c1 : tensor<4xf32>
    return %add : tensor<4xf32>
  }
}
"""

DEFAULT_INPUT = [1.0, -2.5, 3.25, 4.0]
DEFAULT_TARGET_BACKEND = "llvm-cpu"
DEFAULT_DRIVER = "local-task"
DEFAULT_CPU_TARGET = "host"


def _pkg_version(dist_name: str) -> str | None:
    try:
        return importlib.metadata.version(dist_name)
    except importlib.metadata.PackageNotFoundError:
        return None


def run_minimodel_check(
    *,
    target_backend: str,
    driver: str,
    cpu_target: str,
    warmup_iters: int,
    bench_iters: int,
) -> dict[str, Any]:
    import iree.compiler.tools as iree_compiler_tools
    import iree.runtime as iree_runtime
    import numpy as np

    extra_args: list[str] = []
    if target_backend == "llvm-cpu" and cpu_target:
        extra_args.append(f"--iree-llvmcpu-target-cpu={cpu_target}")

    t_compile_start = time.perf_counter_ns()
    vmfb = iree_compiler_tools.compile_str(
        MINIMODEL_MLIR,
        target_backends=[target_backend],
        extra_args=extra_args,
    )
    t_compile_end = time.perf_counter_ns()
    compile_ms = (t_compile_end - t_compile_start) / 1e6
    vmfb_bytes = len(vmfb)

    t_load_start = time.perf_counter_ns()
    config = iree_runtime.Config(driver)
    ctx = iree_runtime.SystemContext(config=config)
    vm_module = iree_runtime.VmModule.copy_buffer(config.vm_instance, vmfb)
    ctx.add_vm_module(vm_module)
    linear_scale = ctx.modules.module.linear_scale
    t_load_end = time.perf_counter_ns()
    load_ms = (t_load_end - t_load_start) / 1e6

    x = np.asarray(DEFAULT_INPUT, dtype=np.float32)
    expected = (np.float32(2.0) * x) + np.float32(1.0)

    for _ in range(max(0, warmup_iters)):
        _ = linear_scale(x)

    exec_times_us: list[float] = []
    last_out = None
    for _ in range(max(1, bench_iters)):
        t0 = time.perf_counter_ns()
        last_out = linear_scale(x)
        t1 = time.perf_counter_ns()
        exec_times_us.append((t1 - t0) / 1e3)

    actual = np.asarray(last_out, dtype=np.float32)
    abs_err = np.abs(actual - expected)
    max_abs_err = float(np.max(abs_err))
    bit_exact = bool(np.array_equal(actual.view(np.uint32), expected.view(np.uint32)))

    sorted_us = sorted(exec_times_us)
    p95_idx = min(len(sorted_us) - 1, int(0.95 * (len(sorted_us) - 1)))

    ok = (
        vmfb_bytes > 0
        and actual.shape == expected.shape
        and max_abs_err == 0.0
        and bit_exact
    )

    return {
        "check": "iree_minimodel_check",
        "overall_ok": ok,
        "python": sys.executable,
        "versions": {
            "iree_base_compiler": _pkg_version("iree-base-compiler"),
            "iree_base_runtime": _pkg_version("iree-base-runtime"),
            "numpy": np.__version__,
        },
        "target_backend": target_backend,
        "driver": driver,
        "cpu_target": cpu_target if target_backend == "llvm-cpu" else None,
        "kernel": "linear_scale(x) = 2.0 * x + 1.0 on tensor<4xf32>",
        "compile_ms": round(compile_ms, 3),
        "load_ms": round(load_ms, 3),
        "vmfb_bytes": vmfb_bytes,
        "warmup_iters": warmup_iters,
        "bench_iters": bench_iters,
        "exec_median_us": round(float(statistics.median(sorted_us)), 3),
        "exec_min_us": round(float(sorted_us[0]), 3),
        "exec_p95_us": round(float(sorted_us[p95_idx]), 3),
        "input": [float(v) for v in x.tolist()],
        "expected": [float(v) for v in expected.tolist()],
        "actual": [float(v) for v in actual.tolist()],
        "max_abs_err": max_abs_err,
        "bit_exact": bit_exact,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Compile and execute a tiny arith/func MLIR kernel via IREE."
    )
    parser.add_argument(
        "--target-backend",
        default=DEFAULT_TARGET_BACKEND,
        help=f"IREE compiler target backend (default: {DEFAULT_TARGET_BACKEND})",
    )
    parser.add_argument(
        "--driver",
        default=DEFAULT_DRIVER,
        help=f"IREE runtime driver (default: {DEFAULT_DRIVER})",
    )
    parser.add_argument(
        "--cpu-target",
        default=DEFAULT_CPU_TARGET,
        help=f"llvm-cpu target CPU flag (default: {DEFAULT_CPU_TARGET})",
    )
    parser.add_argument(
        "--warmup",
        type=int,
        default=5,
        help="Warmup iterations before timing (default: 5)",
    )
    parser.add_argument(
        "--iters",
        type=int,
        default=50,
        help="Measured execution iterations (default: 50)",
    )
    args = parser.parse_args()

    report = run_minimodel_check(
        target_backend=args.target_backend,
        driver=args.driver,
        cpu_target=args.cpu_target,
        warmup_iters=args.warmup,
        bench_iters=args.iters,
    )
    print(json.dumps(report, indent=2))
    return 0 if report["overall_ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
