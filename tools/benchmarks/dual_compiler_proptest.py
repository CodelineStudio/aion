#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Wave 11 #86: v0.1 exit-gate 10k AST & dual-compiler C++23/Rust 2024 equivalence.

Part 1 (10,000 AST structural/codec equivalence):
  - Deterministically generates 10,000 valid canonical `C1t_cc` `fn` ASTs (seed=20261225),
    batched into 100 multi-function `.aion` modules of 100 functions each.
  - Verifies `aion fmt` exact idempotence (`fmt(fmt(x)) == fmt(x)`) across all 10,000 ASTs.
  - Verifies `aion b2` -> `aion validate-b2` passes 100% across all 10,000 ASTs (and also
    runs `aion decode-b2` as an informational codec round-trip check).

Part 2 (dual-compiler C++23 vs Rust 2024 execution equivalence):
  - Packs 120 diverse trap-free deterministic functions (`pt.fn_000` .. `pt.fn_119`) into a
    single `.aion` module using wrapping arithmetic, masked shifts, and safe divisions.
  - Emits C++23 via `aion view --lang=cpp23` and Rust 2024 via `aion view --lang=rust`.
  - Compiles C++23 with `clang++ -std=c++23 -O2 -Wall -Wextra -Werror -I crates/aion-runtime/c`
    and Rust with `rustc --edition=2024 -O -D unsafe_code -D warnings`.
  - Executes all 120 functions on 64 edge-case input vectors each (7,680 evaluations) and
    asserts 100% bit-exact output equality between C++23 and Rust 2024.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import random
import shutil
import subprocess
import sys
import tempfile
import time


DEFAULT_SEED = 20261225
DEFAULT_AST_TOTAL = 10_000
DEFAULT_CHUNK_SIZE = 100
DEFAULT_DUAL_FUNCS = 120
DEFAULT_DUAL_VECTORS = 64
MAX_EXPR_DEPTH = 5

INT_TYPES = ("i32", "u32", "u64")
ALL_TYPES = ("i32", "u32", "u64", "bool")
ARITH_OPS = ("add", "sub", "mul")
BIT_OPS = ("and", "or", "xor")
SAFE_SIGNED_DIVS = (2, 3, 5, 7, 11, 13)
CMP_UNSIGNED_OPS = ("eq", "ne", "lt_u", "gt_u")
CMP_SIGNED_OPS = ("eq", "ne", "lt_s", "ge_s")

TYPE_WIDTH = {
    "i32": 32,
    "u32": 32,
    "u64": 64,
}

I32_MIN = -(1 << 31)
I32_MAX = (1 << 31) - 1
U32_MAX = (1 << 32) - 1
U64_MAX = (1 << 64) - 1

CPP_TYPE_MAP = {
    "i32": "std::int32_t",
    "u32": "std::uint32_t",
    "u64": "std::uint64_t",
    "bool": "bool",
}

RS_TYPE_MAP = {
    "i32": "i32",
    "u32": "u32",
    "u64": "u64",
    "bool": "bool",
}


@dataclass(frozen=True)
class FnSpec:
    fn_id: str
    params: tuple[tuple[str, str], ...]
    ret_type: str
    source: str

    @property
    def mangled_name(self) -> str:
        return "aion_fn_" + self.fn_id.replace(".", "__")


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
    return subprocess.run(cmd, capture_output=True, check=False, shell=False)


def check_cmd(cmd: list[str]) -> subprocess.CompletedProcess[bytes]:
    proc = run_cmd(cmd)
    if proc.returncode != 0:
        stderr = proc.stderr.decode("utf-8", errors="replace").strip()
        stdout = proc.stdout.decode("utf-8", errors="replace").strip()
        raise RuntimeError(
            f"command failed ({proc.returncode}): {' '.join(cmd)}: {stderr or stdout}"
        )
    return proc


def fmt_scalar_lit(ty: str, rng: random.Random) -> str:
    if ty == "bool":
        return "true" if rng.random() < 0.5 else "false"
    if ty == "i32":
        edge = rng.choice(
            (0, 1, -1, 2, 3, 5, 7, 15, 31, 1000, -1000, I32_MAX, I32_MIN, None)
        )
        val = edge if edge is not None else rng.randint(-100_000, 100_000)
        return f"i32({val})"
    if ty == "u32":
        edge = rng.choice(
            (0, 1, 2, 3, 7, 15, 31, 1000, U32_MAX, 0x80000000, None)
        )
        val = edge if edge is not None else rng.randint(0, 200_000)
        return f"u32({val})"
    if ty == "u64":
        edge = rng.choice(
            (0, 1, 2, 3, 7, 15, 31, 63, 1000, U64_MAX, 0x8000000000000000, None)
        )
        val = edge if edge is not None else rng.randint(0, 1_000_000)
        return f"u64({val})"
    raise ValueError(f"unsupported type: {ty}")


def fmt_small_int_lit(ty: str, val: int) -> str:
    return f"{ty}({val})"


def fmt_wrap_fn(
    fn_id: str,
    intent: str,
    params: list[tuple[str, str]],
    ret_type: str,
    body_lines: list[str],
) -> FnSpec:
    param_sig = ",".join(f"{name}:{ty}" for name, ty in params)
    lines = [
        "@epoch(1)",
        f'@intent("{intent}")',
        "@provenance(proptest,1,dual_compiler_proptest)",
        "@effects(pure)",
        "@fp(strict)",
        f"fn {fn_id}({param_sig})->out:{ret_type}{{",
        *body_lines,
        "}",
        "",
    ]
    return FnSpec(
        fn_id=fn_id,
        params=tuple(params),
        ret_type=ret_type,
        source="\n".join(lines),
    )


class AstGenerator:
    """Deterministic generator of canonical C1t_cc ASTs."""

    def __init__(self, rng: random.Random, *, trap_free: bool) -> None:
        self.rng = rng
        self.trap_free = trap_free
        self._var_counter = 0

    def _fresh_var(self, prefix: str = "v") -> str:
        name = f"{prefix}{self._var_counter}"
        self._var_counter += 1
        return name

    def _pick_overflow(self) -> str:
        if self.trap_free:
            return "wrap"
        return "wrap" if self.rng.random() < 0.6 else "trap"

    def _pick_var(self, env: dict[str, list[str]], ty: str) -> str | None:
        cands = env.get(ty)
        if not cands:
            return None
        return self.rng.choice(cands)

    def _gen_shift_amt(
        self,
        ty: str,
        env: dict[str, list[str]],
        depth: int,
    ) -> str:
        mask = TYPE_WIDTH[ty] - 1
        # Mask shift count strictly into [0, width - 1] for both wrap and trap modes.
        if depth <= 1 or self.rng.random() < 0.35:
            return fmt_small_int_lit(ty, self.rng.randint(0, mask))
        raw = self._gen_expr(ty, env, depth - 1)
        return f"alu::and<{ty}>({raw},{fmt_small_int_lit(ty, mask)})"

    def _gen_cmp(self, env: dict[str, list[str]], depth: int) -> str:
        cmp_ty = self.rng.choice(ALL_TYPES)
        if cmp_ty == "bool":
            op = self.rng.choice(("eq", "ne"))
        elif cmp_ty == "i32":
            op = self.rng.choice(CMP_SIGNED_OPS)
        else:
            op = self.rng.choice(CMP_UNSIGNED_OPS)
        lhs = self._gen_expr(cmp_ty, env, depth - 1)
        rhs = self._gen_expr(cmp_ty, env, depth - 1)
        return f"alu::{op}<bool>({lhs},{rhs})"

    def _gen_expr(
        self,
        ty: str,
        env: dict[str, list[str]],
        depth: int,
    ) -> str:
        if depth <= 0:
            v = self._pick_var(env, ty)
            if v is not None and self.rng.random() < 0.72:
                return v
            return fmt_scalar_lit(ty, self.rng)

        if ty == "bool":
            kind = self.rng.choices(
                ("cmp", "bit", "if", "let", "leaf"),
                weights=(48, 22, 12, 8, 10),
                k=1,
            )[0]
            if kind == "leaf":
                return self._gen_expr(ty, env, 0)
            if kind == "cmp":
                return self._gen_cmp(env, depth)
            if kind == "bit":
                op = self.rng.choice(BIT_OPS)
                lhs = self._gen_expr("bool", env, depth - 1)
                rhs = self._gen_expr("bool", env, depth - 1)
                return f"alu::{op}<bool>({lhs},{rhs})"
            if kind == "if":
                cond = self._gen_expr("bool", env, depth - 1)
                t_br = self._gen_expr("bool", env, depth - 1)
                e_br = self._gen_expr("bool", env, depth - 1)
                return f"if({cond}){{\n{t_br}\n}}else{{\n{e_br}\n}}"
            bind_ty = self.rng.choice(ALL_TYPES)
            bind_val = self._gen_expr(bind_ty, env, depth - 1)
            bind_name = self._fresh_var("lv")
            env_child = {k: list(v) for k, v in env.items()}
            env_child.setdefault(bind_ty, []).append(bind_name)
            # Keep the outer scope untouched so no sibling branch can shadow this name.
            body = self._gen_expr("bool", env_child, depth - 1)
            return f"{{\nlet {bind_name}:{bind_ty}={bind_val};\n{body}\n}}"

        # Integer types: i32, u32, u64.
        weights = (34, 18, 18, 10, 8, 6, 6)
        kind = self.rng.choices(
            ("arith", "bit", "shift", "divrem", "if", "let", "leaf"),
            weights=weights,
            k=1,
        )[0]
        if kind == "leaf":
            return self._gen_expr(ty, env, 0)
        if kind == "arith":
            op = self.rng.choice(ARITH_OPS)
            ov = self._pick_overflow()
            lhs = self._gen_expr(ty, env, depth - 1)
            rhs = self._gen_expr(ty, env, depth - 1)
            return f"alu::{op}<{ty}>({lhs},{rhs})[overflow={ov}]"
        if kind == "bit":
            op = self.rng.choice(BIT_OPS)
            lhs = self._gen_expr(ty, env, depth - 1)
            rhs = self._gen_expr(ty, env, depth - 1)
            return f"alu::{op}<{ty}>({lhs},{rhs})"
        if kind == "shift":
            if ty == "i32":
                op = self.rng.choice(("shl", "shr_s"))
            else:
                op = self.rng.choice(("shl", "shr_u"))
            ov = self._pick_overflow()
            lhs = self._gen_expr(ty, env, depth - 1)
            amt = self._gen_shift_amt(ty, env, depth - 1)
            return f"alu::{op}<{ty}>({lhs},{amt})[overflow={ov}]"
        if kind == "divrem":
            lhs = self._gen_expr(ty, env, depth - 1)
            if ty == "i32":
                op = self.rng.choice(("div_s", "rem_s"))
                d = self.rng.choice(SAFE_SIGNED_DIVS)
                rhs = fmt_small_int_lit("i32", d)
            else:
                op = self.rng.choice(("div_u", "rem_u"))
                raw = self._gen_expr(ty, env, depth - 1)
                rhs = f"alu::or<{ty}>({raw},{fmt_small_int_lit(ty, 1)})"
            return f"alu::{op}<{ty}>({lhs},{rhs})"
        if kind == "if":
            cond = self._gen_expr("bool", env, depth - 1)
            t_br = self._gen_expr(ty, env, depth - 1)
            e_br = self._gen_expr(ty, env, depth - 1)
            return f"if({cond}){{\n{t_br}\n}}else{{\n{e_br}\n}}"

        bind_ty = self.rng.choice(ALL_TYPES)
        bind_val = self._gen_expr(bind_ty, env, depth - 1)
        bind_name = self._fresh_var("lv")
        env_child = {k: list(v) for k, v in env.items()}
        env_child.setdefault(bind_ty, []).append(bind_name)
        body = self._gen_expr(ty, env_child, depth - 1)
        return f"{{\nlet {bind_name}:{bind_ty}={bind_val};\n{body}\n}}"

    def generate_fn(
        self,
        fn_id: str,
        *,
        params: list[tuple[str, str]] | None = None,
        ret_type: str | None = None,
        force_depth: int | None = None,
        force_loop: bool = False,
        force_if: bool = False,
    ) -> FnSpec:
        self._var_counter = 0
        if params is None:
            n_params = self.rng.randint(1, 4)
            names = ("a", "b", "c", "d")[:n_params]
            params = [(n, self.rng.choice(ALL_TYPES)) for n in names]
        if ret_type is None:
            ret_type = self.rng.choice(ALL_TYPES)

        env: dict[str, list[str]] = {ty: [] for ty in ALL_TYPES}
        for name, ty in params:
            env[ty].append(name)

        expr_depth = force_depth if force_depth is not None else self.rng.randint(1, MAX_EXPR_DEPTH)
        body_lines: list[str] = []

        # Emit 0..2 top-level let bindings.
        n_lets = self.rng.randint(0, 2)
        for _ in range(n_lets):
            lty = self.rng.choice(ALL_TYPES)
            lname = self._fresh_var("t")
            lexpr = self._gen_expr(lty, env, min(expr_depth, 3))
            body_lines.append(f"  let {lname}:{lty}={lexpr};")
            env[lty].append(lname)

        use_loop = force_loop or (ret_type in INT_TYPES and self.rng.random() < 0.25)
        use_if = (not use_loop) and (force_if or self.rng.random() < 0.40)

        if use_loop and ret_type in INT_TYPES:
            acc_name = self._fresh_var("acc")
            init_expr = self._gen_expr(ret_type, env, min(expr_depth, 2))
            body_lines.append(f"  let mut {acc_name}:{ret_type}={init_expr};")

            idx_name = self._fresh_var("i")
            bound = self.rng.randint(1, 8)
            loop_env = {k: list(v) for k, v in env.items()}
            loop_env[ret_type].append(acc_name)
            loop_env[ret_type].append(idx_name)

            ov = self._pick_overflow()
            body_lines.append(
                f"  for {idx_name}:{ret_type} in {ret_type}(0)..{ret_type}({bound}){{"
            )
            if self.rng.random() < 0.45:
                cond = self._gen_expr("bool", loop_env, min(expr_depth, 2))
                rhs_a = self._gen_expr(ret_type, loop_env, min(expr_depth, 2))
                rhs_b = self._gen_expr(ret_type, loop_env, min(expr_depth, 2))
                op_a = self.rng.choice(ARITH_OPS)
                op_b = self.rng.choice(ARITH_OPS)
                body_lines.append(f"    if({cond}){{")
                body_lines.append(
                    f"      set {acc_name}=alu::{op_a}<{ret_type}>({acc_name},{rhs_a})[overflow={ov}];"
                )
                body_lines.append("    }else{")
                body_lines.append(
                    f"      set {acc_name}=alu::{op_b}<{ret_type}>({acc_name},{rhs_b})[overflow={ov}];"
                )
                body_lines.append("    }")
            else:
                step_op = self.rng.choice(("add", "sub", "mul", "xor"))
                rhs = self._gen_expr(ret_type, loop_env, min(expr_depth, 2))
                if step_op in ARITH_OPS:
                    body_lines.append(
                        f"    set {acc_name}=alu::{step_op}<{ret_type}>({acc_name},{rhs})[overflow={ov}];"
                    )
                else:
                    body_lines.append(
                        f"    set {acc_name}=alu::{step_op}<{ret_type}>({acc_name},{rhs});"
                    )
            body_lines.append("  }")
            body_lines.append(f"  return {acc_name};")
        elif use_if:
            cond = self._gen_expr("bool", env, min(expr_depth, 3))
            then_expr = self._gen_expr(ret_type, env, expr_depth)
            else_expr = self._gen_expr(ret_type, env, expr_depth)
            body_lines.append(f"  if({cond}){{")
            body_lines.append(f"    return {then_expr};")
            body_lines.append("  }else{")
            body_lines.append(f"    return {else_expr};")
            body_lines.append("  }")
        else:
            ret_expr = self._gen_expr(ret_type, env, expr_depth)
            body_lines.append(f"  return {ret_expr};")

        intent = f"proptest {fn_id}"
        return fmt_wrap_fn(fn_id, intent, params, ret_type, body_lines)


def build_targeted_dual_fns() -> list[FnSpec]:
    """24 targeted functions exercising every operator, edge literal, shift, loop, and branch."""
    specs: list[FnSpec] = []
    idx = 0

    def add(params: list[tuple[str, str]], ret_type: str, body: list[str], note: str) -> None:
        nonlocal idx
        specs.append(
            fmt_wrap_fn(f"pt.fn_{idx:03d}", f"targeted {note}", params, ret_type, body)
        )
        idx += 1

    # 1..3: i32 wrapping add/sub/mul
    add([("a", "i32"), ("b", "i32")], "i32", ["  return alu::add<i32>(a,b)[overflow=wrap];"], "i32 add wrap")
    add([("a", "i32"), ("b", "i32")], "i32", ["  return alu::sub<i32>(a,b)[overflow=wrap];"], "i32 sub wrap")
    add([("a", "i32"), ("b", "i32")], "i32", ["  return alu::mul<i32>(a,b)[overflow=wrap];"], "i32 mul wrap")
    # 4..6: u32 wrapping add/sub/mul
    add([("a", "u32"), ("b", "u32")], "u32", ["  return alu::add<u32>(a,b)[overflow=wrap];"], "u32 add wrap")
    add([("a", "u32"), ("b", "u32")], "u32", ["  return alu::sub<u32>(a,b)[overflow=wrap];"], "u32 sub wrap")
    add([("a", "u32"), ("b", "u32")], "u32", ["  return alu::mul<u32>(a,b)[overflow=wrap];"], "u32 mul wrap")
    # 7..9: u64 wrapping add/sub/mul
    add([("a", "u64"), ("b", "u64")], "u64", ["  return alu::add<u64>(a,b)[overflow=wrap];"], "u64 add wrap")
    add([("a", "u64"), ("b", "u64")], "u64", ["  return alu::sub<u64>(a,b)[overflow=wrap];"], "u64 sub wrap")
    add([("a", "u64"), ("b", "u64")], "u64", ["  return alu::mul<u64>(a,b)[overflow=wrap];"], "u64 mul wrap")
    # 10..13: shifts (masked < width)
    add([("a", "i32"), ("b", "i32")], "i32", ["  return alu::shl<i32>(a,alu::and<i32>(b,i32(31)))[overflow=wrap];"], "i32 shl")
    add([("a", "i32"), ("b", "i32")], "i32", ["  return alu::shr_s<i32>(a,alu::and<i32>(b,i32(31)))[overflow=wrap];"], "i32 shr_s")
    add([("a", "u32"), ("b", "u32")], "u32", ["  return alu::shr_u<u32>(a,alu::and<u32>(b,u32(31)))[overflow=wrap];"], "u32 shr_u")
    add([("a", "u64"), ("b", "u64")], "u64", ["  return alu::shr_u<u64>(a,alu::and<u64>(b,u64(63)))[overflow=wrap];"], "u64 shr_u")
    # 14..17: safe div/rem
    add([("a", "i32")], "i32", ["  return alu::div_s<i32>(a,i32(3));"], "i32 div_s")
    add([("a", "i32")], "i32", ["  return alu::rem_s<i32>(a,i32(7));"], "i32 rem_s")
    add([("a", "u32"), ("b", "u32")], "u32", ["  return alu::div_u<u32>(a,alu::or<u32>(b,u32(1)));"], "u32 div_u")
    add([("a", "u64"), ("b", "u64")], "u64", ["  return alu::rem_u<u64>(a,alu::or<u64>(b,u64(1)));"], "u64 rem_u")
    # 18..20: comparisons & bool ops
    add([("a", "u32"), ("b", "u32"), ("c", "i32"), ("d", "i32")], "bool", [
        "  let p:bool=alu::and<bool>(alu::lt_u<bool>(a,b),alu::lt_s<bool>(c,d));",
        "  let q:bool=alu::or<bool>(alu::gt_u<bool>(a,b),alu::ge_s<bool>(c,d));",
        "  return alu::xor<bool>(p,q);",
    ], "bool cmp combo")
    add([("a", "i32"), ("b", "i32")], "bool", ["  return alu::eq<bool>(a,b);"], "i32 eq")
    add([("a", "u64"), ("b", "u64")], "bool", ["  return alu::ne<bool>(a,b);"], "u64 ne")
    # 21: nested if/else depth 5
    add([("a", "i32"), ("b", "u32"), ("c", "bool")], "u32", [
        "  if(c){",
        "    return if(alu::lt_s<bool>(a,i32(0))){",
        "      alu::add<u32>(alu::xor<u32>(b,u32(31)),u32(7))[overflow=wrap]",
        "    }else{",
        "      alu::sub<u32>(alu::shl<u32>(b,u32(3))[overflow=wrap],u32(1))[overflow=wrap]",
        "    };",
        "  }else{",
        "    return alu::shr_u<u32>(alu::mul<u32>(b,u32(13))[overflow=wrap],alu::and<u32>(b,u32(15)))[overflow=wrap];",
        "  }",
    ], "nested if/else")
    # 22..24: bounded ForRange loops in i32, u32, u64
    add([("a", "i32"), ("b", "i32")], "i32", [
        "  let mut acc:i32=a;",
        "  for i0:i32 in i32(0)..i32(6){",
        "    if(alu::ge_s<bool>(alu::xor<i32>(acc,b),i32(0))){",
        "      set acc=alu::add<i32>(acc,alu::add<i32>(i0,b)[overflow=wrap])[overflow=wrap];",
        "    }else{",
        "      set acc=alu::sub<i32>(acc,alu::xor<i32>(i0,i32(7)))[overflow=wrap];",
        "    }",
        "  }",
        "  return acc;",
    ], "for range i32")
    add([("a", "u32"), ("b", "u32")], "u32", [
        "  let mut acc:u32=a;",
        "  for i0:u32 in u32(0)..u32(8){",
        "    set acc=alu::xor<u32>(alu::mul<u32>(acc,u32(16777619))[overflow=wrap],alu::add<u32>(b,i0)[overflow=wrap]);",
        "  }",
        "  return acc;",
    ], "for range u32")
    add([("a", "u64"), ("b", "u64")], "u64", [
        "  let mut acc:u64=a;",
        "  for i0:u64 in u64(0)..u64(5){",
        "    let sh:u64=alu::and<u64>(alu::add<u64>(b,i0)[overflow=wrap],u64(63));",
        "    set acc=alu::add<u64>(acc,alu::xor<u64>(alu::shl<u64>(b,sh)[overflow=wrap],i0))[overflow=wrap];",
        "  }",
        "  return acc;",
    ], "for range u64")
    return specs


def build_dual_fns(seed: int, count: int) -> list[FnSpec]:
    targeted = build_targeted_dual_fns()
    if count <= len(targeted):
        return targeted[:count]
    specs = list(targeted)
    rng = random.Random(seed + 1000)
    gen = AstGenerator(rng, trap_free=True)
    for i in range(len(targeted), count):
        force_depth = 5 if i % 8 == 0 else None
        force_loop = i % 5 == 0
        force_if = (not force_loop) and (i % 3 == 0)
        specs.append(
            gen.generate_fn(
                f"pt.fn_{i:03d}",
                force_depth=force_depth,
                force_loop=force_loop,
                force_if=force_if,
            )
        )
    return specs


def build_edge_vectors(seed: int, count: int) -> list[tuple[int, int, int, bool]]:
    """Build 64 (i32, u32, u64, bool) edge-case input vectors."""
    i32_edges = [
        0, 1, -1, 2, -2, 7, 15, 31, 32, 63, 64, 127, -128, 255, 1000, -1000,
        I32_MAX, I32_MIN, I32_MAX - 1, I32_MIN + 1,
        0x55555555, -0x55555555, 0x00ff00ff, -0x00ff00ff,
        13, -13, 1234567, -1234567, 65535, -65536, 0x12345678, -0x12345678,
    ]
    u32_edges = [
        0, 1, 2, 3, 7, 15, 31, 32, 33, 63, 64, 65, 127, 128, 255, 256,
        1000, 65535, 65536, 0x7fffffff, 0x80000000, 0x80000001,
        U32_MAX - 1, U32_MAX, 0x55555555, 0xaaaaaaaa, 0xdeadbeef, 0xcafebabe,
        0x01020304, 0xfedcba98, 0x0000ffff, 0xffff0000,
    ]
    u64_edges = [
        0, 1, 2, 3, 7, 15, 31, 32, 33, 63, 64, 65, 127, 255, 1000, 65535,
        0x7fffffff, 0x80000000, U32_MAX, U32_MAX + 1,
        0x7fffffffffffffff, 0x8000000000000000, 0x8000000000000001,
        U64_MAX - 1, U64_MAX, 0x5555555555555555, 0xaaaaaaaaaaaaaaaa,
        0x0123456789abcdef, 0xfedcba9876543210, 0xdeadbeefcafebabe,
        0x00000000ffffffff, 0xffffffff00000000,
    ]
    vectors: list[tuple[int, int, int, bool]] = []
    for i in range(min(count, 32)):
        vectors.append((i32_edges[i], u32_edges[i], u64_edges[i], (i & 1) == 1))

    rng = random.Random(seed + 2000)
    while len(vectors) < count:
        if len(vectors) < count - 8:
            # Mix edges across coordinates to hit cross-boundary pairs.
            iv = rng.choice(i32_edges)
            uv = rng.choice(u32_edges)
            qv = rng.choice(u64_edges)
        else:
            iv = rng.randint(I32_MIN, I32_MAX)
            uv = rng.randint(0, U32_MAX)
            qv = rng.randint(0, U64_MAX)
        bv = rng.random() < 0.5
        vectors.append((iv, uv, qv, bv))
    return vectors[:count]


def cpp_i32_lit(v: int) -> str:
    if v == I32_MIN:
        return "(-INT32_C(2147483647) - 1)"
    if v < 0:
        return f"-INT32_C({-v})"
    return f"INT32_C({v})"


def build_cpp_harness(
    hpp_name: str,
    fns: list[FnSpec],
    vectors: list[tuple[int, int, int, bool]],
) -> str:
    lines = [
        "// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception",
        "#include <array>",
        "#include <cstddef>",
        "#include <cstdint>",
        "#include <cstdio>",
        "#include <type_traits>",
        f'#include "{hpp_name}"',
        "",
        "struct Vec {",
        "    std::int32_t i;",
        "    std::uint32_t u;",
        "    std::uint64_t q;",
        "    bool b;",
        "};",
        "",
        "namespace {",
        "template <typename T>",
        "std::uint64_t to_bits_u64(T v) noexcept {",
        "    if constexpr (std::is_same_v<T, bool>) {",
        "        return v ? UINT64_C(1) : UINT64_C(0);",
        "    } else if constexpr (std::is_same_v<T, std::int32_t>) {",
        "        return static_cast<std::uint64_t>(static_cast<std::uint32_t>(v));",
        "    } else {",
        "        return static_cast<std::uint64_t>(v);",
        "    }",
        "}",
        "}  // namespace",
        "",
        "int main() {",
        f"    static constexpr std::array<Vec, {len(vectors)}> kVecs = {{{{",
    ]
    for iv, uv, qv, bv in vectors:
        b_lit = "true" if bv else "false"
        lines.append(
            f"        Vec{{{cpp_i32_lit(iv)}, UINT32_C({uv}), UINT64_C({qv}), {b_lit}}},"
        )
    lines.extend([
        "    }};",
        "    for (std::size_t vi = 0; vi < kVecs.size(); ++vi) {",
        "        const Vec& v = kVecs[vi];",
    ])

    field_for_type = {"i32": "v.i", "u32": "v.u", "u64": "v.q", "bool": "v.b"}
    for fi, spec in enumerate(fns):
        args: list[str] = []
        for pi, (_, pty) in enumerate(spec.params):
            if pi == 0:
                args.append(field_for_type[pty])
            else:
                # Rotate vector index per parameter position to exercise diverse multi-arg pairs.
                args.append(f"kVecs[(vi + {pi * 7 + 1}) % kVecs.size()].{field_for_type[pty][2:]}")
        call = f"{spec.mangled_name}({', '.join(args)})"
        lines.append(
            f'        std::printf("{fi}\\t%zu\\t%016llx\\n", vi, static_cast<unsigned long long>(to_bits_u64({call})));'
        )
    lines.extend([
        "    }",
        "    return 0;",
        "}",
        "",
    ])
    return "\n".join(lines)


def build_rust_harness(
    fns: list[FnSpec],
    vectors: list[tuple[int, int, int, bool]],
) -> str:
    lines = [
        "// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception",
        "mod aion_gen;",
        "",
        "#[derive(Clone, Copy)]",
        "struct VecIn {",
        "    i: i32,",
        "    u: u32,",
        "    q: u64,",
        "    b: bool,",
        "}",
        "",
        "trait ToBitsU64 {",
        "    fn to_bits_u64(self) -> u64;",
        "}",
        "",
        "impl ToBitsU64 for bool {",
        "    fn to_bits_u64(self) -> u64 { if self { 1u64 } else { 0u64 } }",
        "}",
        "impl ToBitsU64 for i32 {",
        "    fn to_bits_u64(self) -> u64 { (self as u32) as u64 }",
        "}",
        "impl ToBitsU64 for u32 {",
        "    fn to_bits_u64(self) -> u64 { self as u64 }",
        "}",
        "impl ToBitsU64 for u64 {",
        "    fn to_bits_u64(self) -> u64 { self }",
        "}",
        "",
        "fn main() {",
        f"    let vecs: [VecIn; {len(vectors)}] = [",
    ]
    for iv, uv, qv, bv in vectors:
        i_lit = "i32::MIN" if iv == I32_MIN else f"{iv}i32"
        b_lit = "true" if bv else "false"
        lines.append(
            f"        VecIn {{ i: {i_lit}, u: {uv}u32, q: {qv}u64, b: {b_lit} }},"
        )
    lines.extend([
        "    ];",
        "    for (vi, v) in vecs.iter().enumerate() {",
    ])

    field_for_type = {"i32": "i", "u32": "u", "u64": "q", "bool": "b"}
    for fi, spec in enumerate(fns):
        args: list[str] = []
        for pi, (_, pty) in enumerate(spec.params):
            fld = field_for_type[pty]
            if pi == 0:
                args.append(f"v.{fld}")
            else:
                args.append(f"vecs[(vi + {pi * 7 + 1}) % vecs.len()].{fld}")
        call = f"aion_gen::{spec.mangled_name}({', '.join(args)})"
        lines.append(
            f'        println!("{fi}\\t{{vi}}\\t{{:016x}}", ({call}).to_bits_u64());'
        )
    lines.extend([
        "    }",
        "}",
        "",
    ])
    return "\n".join(lines)


def parse_eval_output(stdout: bytes) -> dict[tuple[int, int], str]:
    table: dict[tuple[int, int], str] = {}
    for raw in stdout.decode("utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line:
            continue
        parts = line.split("\t")
        if len(parts) != 3:
            raise ValueError(f"malformed evaluation output line: {line!r}")
        fi = int(parts[0])
        vi = int(parts[1])
        table[(fi, vi)] = parts[2]
    return table


def run_part1(
    aion_bin: str,
    tmp_path: Path,
    seed: int,
    ast_total: int,
    chunk_size: int,
) -> dict[str, object]:
    t0 = time.monotonic()
    rng = random.Random(seed)
    gen = AstGenerator(rng, trap_free=False)

    part1_dir = tmp_path / "part1"
    part1_dir.mkdir(parents=True, exist_ok=True)

    fmt_ok = 0
    b2_validate_ok = 0
    b2_decode_ok = 0
    fmt_failures: list[str] = []
    b2_failures: list[str] = []
    b2_decode_errors: list[str] = []

    chunks = (ast_total + chunk_size - 1) // chunk_size
    produced = 0
    for ci in range(chunks):
        batch_count = min(chunk_size, ast_total - produced)
        if batch_count <= 0:
            break
        batch_fns = [
            gen.generate_fn(f"p{ci:03d}.fn_{j:04d}") for j in range(batch_count)
        ]
        produced += batch_count

        src_path = part1_dir / f"chunk_{ci:03d}.aion"
        fmt1_path = part1_dir / f"chunk_{ci:03d}.fmt1.aion"
        b2_path = part1_dir / f"chunk_{ci:03d}.jsonl"
        src_path.write_text("\n".join(fn.source for fn in batch_fns), encoding="utf-8")

        # 1. `aion fmt` idempotence: fmt(fmt(x)) == fmt(x).
        fmt1_proc = run_cmd([aion_bin, "fmt", str(src_path)])
        if fmt1_proc.returncode != 0:
            err = fmt1_proc.stderr.decode("utf-8", errors="replace").strip()
            fmt_failures.append(f"chunk_{ci:03d} fmt1 failed: {err}")
            continue
        fmt1_path.write_bytes(fmt1_proc.stdout)

        fmt2_proc = run_cmd([aion_bin, "fmt", str(fmt1_path)])
        if fmt2_proc.returncode != 0:
            err = fmt2_proc.stderr.decode("utf-8", errors="replace").strip()
            fmt_failures.append(f"chunk_{ci:03d} fmt2 failed: {err}")
        elif fmt1_proc.stdout != fmt2_proc.stdout:
            fmt_failures.append(f"chunk_{ci:03d} fmt not idempotent")
        else:
            fmt_ok += batch_count

        # 2. `aion b2` -> `aion validate-b2`.
        b2_proc = run_cmd([aion_bin, "b2", str(fmt1_path)])
        if b2_proc.returncode != 0:
            err = b2_proc.stderr.decode("utf-8", errors="replace").strip()
            b2_failures.append(f"chunk_{ci:03d} b2 failed: {err}")
            continue
        b2_path.write_bytes(b2_proc.stdout)

        val_proc = run_cmd([aion_bin, "validate-b2", str(b2_path)])
        if val_proc.returncode != 0:
            err = val_proc.stderr.decode("utf-8", errors="replace").strip()
            b2_failures.append(f"chunk_{ci:03d} validate-b2 failed: {err}")
        else:
            try:
                val_json = json.loads(val_proc.stdout.decode("utf-8"))
                n_val = int(val_json.get("validated_nodes", 0))
                if val_json.get("ok") is True and n_val == batch_count:
                    b2_validate_ok += batch_count
                else:
                    b2_failures.append(
                        f"chunk_{ci:03d} validate-b2 unexpected response: {val_json}"
                    )
            except Exception as exc:
                b2_failures.append(f"chunk_{ci:03d} validate-b2 bad JSON: {exc}")

        # 3. Informational `aion decode-b2` codec round-trip check.
        dec_proc = run_cmd([aion_bin, "decode-b2", str(b2_path)])
        if dec_proc.returncode != 0:
            err = dec_proc.stderr.decode("utf-8", errors="replace").strip()
            b2_decode_errors.append(f"chunk_{ci:03d} decode-b2 failed: {err}")
        elif dec_proc.stdout != fmt1_proc.stdout:
            b2_decode_errors.append(f"chunk_{ci:03d} decode-b2 mismatch vs fmt1")
        else:
            b2_decode_ok += batch_count

    return {
        "ast_total": produced,
        "chunks": chunks,
        "chunk_size": chunk_size,
        "fmt_ok": fmt_ok,
        "b2_validate_ok": b2_validate_ok,
        "b2_decode_ok": b2_decode_ok,
        "fmt_failures": fmt_failures[:10],
        "b2_failures": b2_failures[:10],
        "b2_decode_errors": b2_decode_errors[:10],
        "part1_elapsed_s": round(time.monotonic() - t0, 3),
    }


def run_part2(
    aion_bin: str,
    repo_root: Path,
    tmp_path: Path,
    cxx: str,
    rustc: str,
    seed: int,
    dual_funcs: int,
    dual_vectors: int,
) -> dict[str, object]:
    t0 = time.monotonic()
    part2_dir = tmp_path / "part2"
    part2_dir.mkdir(parents=True, exist_ok=True)
    runtime_inc = repo_root / "crates" / "aion-runtime" / "c"

    fns = build_dual_fns(seed, dual_funcs)
    vectors = build_edge_vectors(seed, dual_vectors)

    mod_path = part2_dir / "pt_dual.aion"
    mod_path.write_text("\n".join(fn.source for fn in fns), encoding="utf-8")

    # Emit C++23 and Rust 2024 views.
    cpp_view = check_cmd([aion_bin, "view", str(mod_path), "--lang=cpp23"])
    rs_view = check_cmd([aion_bin, "view", str(mod_path), "--lang=rust"])

    hpp_path = part2_dir / "pt_dual.hpp"
    hpp_path.write_bytes(cpp_view.stdout)
    rs_gen_path = part2_dir / "aion_gen.rs"
    rs_gen_path.write_bytes(rs_view.stdout)

    cpp_harness = part2_dir / "harness.cpp"
    cpp_harness.write_text(build_cpp_harness("pt_dual.hpp", fns, vectors), encoding="utf-8")
    rs_harness = part2_dir / "harness.rs"
    rs_harness.write_text(build_rust_harness(fns, vectors), encoding="utf-8")

    cpp_bin = part2_dir / "harness_cpp"
    rs_bin = part2_dir / "harness_rs"

    # Compile C++23 under strict warning flags.
    check_cmd([
        cxx,
        "-std=c++23",
        "-O2",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-Wno-tautological-compare",
        "-I",
        str(runtime_inc),
        "-I",
        str(part2_dir),
        str(cpp_harness),
        "-o",
        str(cpp_bin),
    ])

    # Compile Rust 2024 with unsafe forbidden and warnings denied.
    check_cmd([
        rustc,
        "--edition=2024",
        "-O",
        "-D",
        "unsafe_code",
        "-D",
        "warnings",
        "-A",
        "unused_comparisons",
        str(rs_harness),
        "-o",
        str(rs_bin),
    ])

    cpp_out = check_cmd([str(cpp_bin)]).stdout
    rs_out = check_cmd([str(rs_bin)]).stdout

    cpp_map = parse_eval_output(cpp_out)
    rs_map = parse_eval_output(rs_out)

    expected = len(fns) * len(vectors)
    mismatches: list[dict[str, object]] = []
    keys = sorted(set(cpp_map.keys()) | set(rs_map.keys()))
    for fi, vi in keys:
        cv = cpp_map.get((fi, vi))
        rv = rs_map.get((fi, vi))
        if cv != rv:
            mismatches.append({
                "fn_id": fns[fi].fn_id if 0 <= fi < len(fns) else str(fi),
                "fn_idx": fi,
                "vec_idx": vi,
                "cpp23": cv,
                "rust2024": rv,
            })

    evals = len(keys) if len(keys) == expected else min(len(cpp_map), len(rs_map))
    missing = max(0, expected - len(keys))

    return {
        "dual_funcs": len(fns),
        "dual_vectors": len(vectors),
        "dual_evals": evals,
        "dual_expected_evals": expected,
        "dual_mismatches": len(mismatches) + missing,
        "dual_mismatch_samples": mismatches[:10],
        "part2_elapsed_s": round(time.monotonic() - t0, 3),
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Wave 11 #86: 10k AST structural/codec & C++23 vs Rust 2024 equivalence gate."
    )
    parser.add_argument("--aion-bin", default=None, help="Path to pre-built aion CLI binary")
    parser.add_argument(
        "--repo-root",
        default=None,
        help="Path to AION repo/worktree root (defaults to script's ../../)",
    )
    parser.add_argument("--cxx", default="clang++", help="C++23 compiler (default: clang++)")
    parser.add_argument("--rustc", default="rustc", help="Rust compiler (default: rustc)")
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED, help="PRNG seed")
    parser.add_argument(
        "--ast-total",
        type=int,
        default=DEFAULT_AST_TOTAL,
        help="Total ASTs for Part 1 (default: 10000)",
    )
    parser.add_argument(
        "--chunk-size",
        type=int,
        default=DEFAULT_CHUNK_SIZE,
        help="Functions per .aion batch file in Part 1 (default: 100)",
    )
    parser.add_argument(
        "--dual-funcs",
        type=int,
        default=DEFAULT_DUAL_FUNCS,
        help="Number of differential functions in Part 2 (default: 120)",
    )
    parser.add_argument(
        "--dual-vectors",
        type=int,
        default=DEFAULT_DUAL_VECTORS,
        help="Number of edge-case input vectors per function in Part 2 (default: 64)",
    )
    args = parser.parse_args()

    repo_root = (
        Path(args.repo_root).resolve()
        if args.repo_root
        else Path(__file__).resolve().parents[2]
    )
    aion_bin = find_aion_bin(args.aion_bin)

    t_start = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="aion_dual_proptest_") as tmp_dir:
        tmp_path = Path(tmp_dir)
        p1 = run_part1(
            aion_bin=aion_bin,
            tmp_path=tmp_path,
            seed=args.seed,
            ast_total=args.ast_total,
            chunk_size=args.chunk_size,
        )
        p2 = run_part2(
            aion_bin=aion_bin,
            repo_root=repo_root,
            tmp_path=tmp_path,
            cxx=args.cxx,
            rustc=args.rustc,
            seed=args.seed,
            dual_funcs=args.dual_funcs,
            dual_vectors=args.dual_vectors,
        )

    elapsed_s = round(time.monotonic() - t_start, 3)
    overall_ok = (
        p1["fmt_ok"] == p1["ast_total"]
        and p1["b2_validate_ok"] == p1["ast_total"]
        and p2["dual_funcs"] == args.dual_funcs
        and p2["dual_evals"] == p2["dual_expected_evals"]
        and p2["dual_mismatches"] == 0
    )

    summary = {
        "benchmark": "dual_compiler_proptest",
        "seed": args.seed,
        "aion_bin": aion_bin,
        "ast_total": p1["ast_total"],
        "chunks": p1["chunks"],
        "chunk_size": p1["chunk_size"],
        "fmt_ok": p1["fmt_ok"],
        "b2_validate_ok": p1["b2_validate_ok"],
        "b2_decode_ok": p1["b2_decode_ok"],
        "fmt_failures": p1["fmt_failures"],
        "b2_failures": p1["b2_failures"],
        "b2_decode_errors": p1["b2_decode_errors"],
        "dual_funcs": p2["dual_funcs"],
        "dual_vectors": p2["dual_vectors"],
        "dual_evals": p2["dual_evals"],
        "dual_mismatches": p2["dual_mismatches"],
        "dual_mismatch_samples": p2["dual_mismatch_samples"],
        "part1_elapsed_s": p1["part1_elapsed_s"],
        "part2_elapsed_s": p2["part2_elapsed_s"],
        "elapsed_s": elapsed_s,
        "overall_ok": overall_ok,
    }
    print(json.dumps(summary, indent=2))
    return 0 if overall_ok else 1


if __name__ == "__main__":
    sys.exit(main())
