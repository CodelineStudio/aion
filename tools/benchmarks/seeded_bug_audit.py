#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Wave 11 #87: v0.2 exit-gate 200+ seeded negative bug audit.

Seeds 223 distinct, realistic negative bug cases across 8 categories targeting
the real `aion` CLI subcommands confirmed from `crates/aion-mcp/src/main.rs`:
  - `aion fmt <file.aion>` (lexing, parsing, AST limits, naming, loop caps)
  - `aion build-mix <file.aim> -o <unused_out>` (manifest security & effect lattice)
  - `aion validate-b2 <file.jsonl>` (strict B2-obj schema validation)
  - `aion decode-b2 <file.jsonl>` (validate-b2 + decode_b2_obj JSON diagnostics)
  - `aion verify <file.aion> --esbmc-timeout-ms=N --no-fuzz --no-shadow --no-cache --json`
    (live ESBMC 8.9.0 signed overflow & postcondition violation checks)

Notes on exact CLI diagnostic contracts verified in `crates/aion-mcp/src/main.rs`
and `crates/aion-ir/src/parser.rs`:
  - There is no `aion check` subcommand; `aion fmt` invokes `parse_aion_module`
    and emits capped `AionDiagnostic` JSON (`<= 250` bytes) on stderr.
  - `aion build-mix` invokes `load_mix_manifest` (manifest checks +
    `parse_aion_module` + `verify_effect_lattice`) and emits capped
    `AionDiagnostic` JSON (`<= 250` bytes) on stderr before any codegen runs.
  - `aion validate-b2` emits plain-text `line <N>: invalid JSON: ...` or
    `line <N>: invalid B2-obj: ...` on stderr (not JSON).
  - `aion decode-b2` emits plain-text `line <N>: invalid B2-obj: ...` when
    rejected by `mcp::validate_b2_obj`, or `line <N>: <AionDiagnostic JSON>`
    when rejected by `aion_ir::decode_b2_obj`.
  - `aion verify --json` emits a JSON `ModuleVerifyReport` on stdout with
    `passed`, `receipts`, and `diagnostics` (each an `AionDiagnostic`).
  - `C1t_cc` is a zero-significant-whitespace lexer skipping ASCII space `' '`
    and LF `'\\n'`, so missing trailing newlines and double blank lines are
    intentionally normalized by `aion fmt` rather than rejected; the
    `whitespace_bom_crlf` category therefore tests tabs, CRLF/CR, UTF-8 BOM,
    ASCII control chars, and raw control chars inside string/byte literals.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any

LINE_PREFIX_RE = re.compile(r"^line \d+:\s*")


@dataclass(frozen=True)
class SeededCase:
    case_id: str
    category: str
    subcommand: str  # "fmt" | "build-mix" | "validate-b2" | "decode-b2" | "verify"
    files: dict[str, bytes]
    entry: str
    description: str


def _aion_fn(
    node_id: str = "audit.f",
    *,
    epoch: str = "1",
    intent: str = "Seeded negative test",
    provenance: str = "human,1,aion.audit",
    effects: str = "pure",
    fp: str = "strict",
    extra_attrs: str = "",
    params: str = "x:i32",
    ret: str = "out:i32",
    body: str = "  return x;\n",
) -> str:
    return (
        f"@epoch({epoch})\n"
        f'@intent("{intent}")\n'
        f"@provenance({provenance})\n"
        f"@effects({effects})\n"
        f"@fp({fp})\n"
        f"{extra_attrs}"
        f"fn {node_id}({params})->{ret}{{\n"
        f"{body}"
        f"}}\n"
    )


def _utf8(text: str) -> bytes:
    return text.encode("utf-8")


def _base_b2_fn() -> dict[str, Any]:
    return {
        "k": "Fn",
        "e": 1,
        "i": "audit.b2_fn",
        "in": "identity",
        "pr": {"a": "human", "e": 1, "t": "aion.audit"},
        "ef": ["pure"],
        "fp": "strict",
        "ps": [{"n": "x", "t": "i32"}],
        "o": {"n": "out", "t": "i32"},
        "b": {"k": "Rt", "v": {"k": "R", "n": "x"}},
    }


def _base_b2_ext() -> dict[str, Any]:
    return {
        "k": "Ext",
        "e": 1,
        "i": "io.ping",
        "in": "ping",
        "pr": {"a": "architect", "e": 1, "t": "aion.audit"},
        "ef": ["ffi.external"],
        "ab": "AionAbiV1",
        "li": "aion_std_io",
        "sv": "^1.0.0",
        "sy": "aion_ping",
        "tr": "noexcept_catch_status",
        "df": None,
        "mx": True,
        "vz": True,
        "ps": [{"n": "x", "t": "i32"}],
        "o": {"n": "rc", "t": "i32"},
    }


def _base_b2_st() -> dict[str, Any]:
    return {
        "k": "St",
        "e": 1,
        "i": "audit.Pair",
        "in": "pair",
        "pr": {"a": "human", "e": 1, "t": "aion.audit"},
        "ef": ["pure"],
        "al": 8,
        "fs": [{"n": "x", "t": "i32"}, {"n": "y", "t": "i32"}],
    }


def _base_b2_en() -> dict[str, Any]:
    return {
        "k": "En",
        "e": 1,
        "i": "audit.State",
        "in": "state",
        "pr": {"a": "human", "e": 1, "t": "aion.audit"},
        "ef": ["pure"],
        "tt": "u8",
        "ex": True,
        "vs": [{"n": "Idle", "tg": 0}, {"n": "Run", "tg": 1, "pl": "u32"}],
    }


def _build_whitespace_bom_crlf() -> list[SeededCase]:
    base = _aion_fn("ws.sample")
    cases: list[SeededCase] = []

    def add(cid: str, raw: bytes, desc: str) -> None:
        cases.append(
            SeededCase(
                case_id=cid,
                category="whitespace_bom_crlf",
                subcommand="fmt",
                files={"case.aion": raw},
                entry="case.aion",
                description=desc,
            )
        )

    # Tabs (6)
    add("ws_tab_body_indent", _utf8(base.replace("  return", "\treturn")), "tab leading indent")
    add("ws_tab_after_attr", _utf8(base.replace("@epoch(1)\n", "@epoch(1)\t\n")), "tab after attribute")
    add("ws_tab_in_params", _utf8(base.replace("x:i32", "x:\ti32")), "tab inside param list")
    add("ws_tab_trailing_eof", _utf8(base + "\t"), "tab at EOF")
    add("ws_tab_in_comment", _utf8("// comment\twith tab\n" + base), "tab inside comment")
    add("ws_tab_between_tokens", _utf8(base.replace("return x;", "return\tx;")), "tab between return and ident")

    # CRLF and lone CR (5)
    add("ws_crlf_all", _utf8(base.replace("\n", "\r\n")), "full CRLF line endings")
    add("ws_crlf_first_line", _utf8(base.replace("\n", "\r\n", 1)), "CRLF on first line only")
    add("ws_crlf_last_line", _utf8(base[:-1] + "\r\n"), "CRLF on final line only")
    add("ws_cr_lone_line_end", _utf8(base.replace("@epoch(1)\n", "@epoch(1)\r\n").replace("\r\n", "\r")), "lone CR line ending")
    add("ws_cr_mid_body", _utf8(base.replace("return x;", "return\rx;")), "lone CR inside body")

    # UTF-8 BOM (3)
    add("ws_bom_leading", b"\xef\xbb\xbf" + _utf8(base), "leading UTF-8 BOM")
    add("ws_bom_double", b"\xef\xbb\xbf\xef\xbb\xbf" + _utf8(base), "double leading UTF-8 BOM")
    add("ws_bom_mid_file", _utf8(base.replace("fn ws.sample", "\ufefffn ws.sample")), "mid-file UTF-8 BOM")

    # ASCII control chars (8)
    for label, byte in (
        ("nul", b"\x00"),
        ("soh", b"\x01"),
        ("bel", b"\x07"),
        ("bs", b"\x08"),
        ("vt", b"\x0b"),
        ("ff", b"\x0c"),
        ("esc", b"\x1b"),
        ("del", b"\x7f"),
    ):
        add(f"ws_ctrl_{label}", _utf8(base) + byte + b"\n", f"control byte 0x{byte[0]:02x} ({label})")

    # Raw control chars inside string / byte literals (3)
    add("ws_str_raw_lf", _utf8(_aion_fn("ws.s1", intent="line1\nline2")), "raw LF inside string literal")
    add("ws_str_raw_tab", _utf8(_aion_fn("ws.s2", intent="col1\tcol2")), "raw TAB inside string literal")
    add(
        "ws_bytelit_raw_lf",
        _utf8(_aion_fn("ws.b1", params="", ret="o:Array<u8,3>", body='  b"a\nb"\n')),
        "raw LF inside byte literal",
    )

    return cases


def _build_duplicate_and_naming() -> list[SeededCase]:
    cases: list[SeededCase] = []

    def add(cid: str, src: str, desc: str) -> None:
        cases.append(
            SeededCase(
                case_id=cid,
                category="duplicate_and_naming",
                subcommand="fmt",
                files={"case.aion": _utf8(src)},
                entry="case.aion",
                description=desc,
            )
        )

    # Duplicate top-level node IDs (4)
    add("dup_fn_fn", _aion_fn("dup.same") + _aion_fn("dup.same"), "duplicate fn node ID")
    st_decl = (
        '@epoch(1)\n@intent("s")\n@provenance(human,1,aion.audit)\n@effects(pure)\n'
        "struct dup.St align(8){\n  x:i32,\n}\n"
    )
    add("dup_struct_struct", st_decl + st_decl, "duplicate struct node ID")
    en_decl = (
        '@epoch(1)\n@intent("e")\n@provenance(human,1,aion.audit)\n@effects(pure)\n'
        "enum dup.En:u8{\n  A=0,\n}\n"
    )
    add("dup_enum_enum", en_decl + en_decl, "duplicate enum node ID")
    ext_decl = (
        '@epoch(1)\n@intent("x")\n@provenance(architect,1,aion.audit)\n@effects(ffi.external)\n'
        'extern "AionAbiV1" lib(aion_std_io,"^1.0.0") sym("p") trampoline(noexcept_catch_status) '
        "fn dup.mix(x:i32)->rc:i32;\n"
    )
    add("dup_fn_extern", _aion_fn("dup.mix") + ext_decl, "duplicate ID across fn and extern")

    # Shadowed bindings (5)
    add("shadow_dup_param", _aion_fn("sh.p", params="x:i32,x:i32"), "duplicate parameter name")
    add(
        "shadow_let_param",
        _aion_fn("sh.lp", body="  let x:i32=i32(1);\n  return x;\n"),
        "let shadows parameter",
    )
    add(
        "shadow_let_let",
        _aion_fn("sh.ll", body="  let y:i32=i32(1);\n  let y:i32=i32(2);\n  return y;\n"),
        "let shadows outer let",
    )
    add(
        "shadow_for_var",
        _aion_fn(
            "sh.fv",
            params="i:u32",
            ret="o:u32",
            body="  for i:u32 in u32(0)..u32(4){\n  }\n  return i;\n",
        ),
        "for variable shadows parameter",
    )
    add(
        "shadow_match_bind",
        _aion_fn("sh.mb", body="  match(x){\n    x=>x,\n  }\n"),
        "match pattern binding shadows parameter",
    )

    # Reserved __ identifiers (7)
    add("res_param", _aion_fn("rs.p", params="__p:i32", body="  return __p;\n"), "reserved __ param")
    add("res_output", _aion_fn("rs.o", ret="__out:i32"), "reserved __ output name")
    add("res_let", _aion_fn("rs.l", body="  let __tmp:i32=x;\n  return __tmp;\n"), "reserved __ let binding")
    add(
        "res_for_var",
        _aion_fn(
            "rs.f",
            params="n:u32",
            ret="o:u32",
            body="  for __i:u32 in u32(0)..n{\n  }\n  return n;\n",
        ),
        "reserved __ for variable",
    )
    add(
        "res_match_bind",
        _aion_fn("rs.m", body="  match(x){\n    __m=>__m,\n  }\n"),
        "reserved __ match binding",
    )
    add(
        "res_struct_field",
        '@epoch(1)\n@intent("s")\n@provenance(human,1,aion.audit)\n@effects(pure)\n'
        "struct rs.St align(8){\n  __f:i32,\n}\n",
        "reserved __ struct field",
    )
    add(
        "res_enum_variant",
        '@epoch(1)\n@intent("e")\n@provenance(human,1,aion.audit)\n@effects(pure)\n'
        "enum rs.En:u8{\n  __V=0,\n}\n",
        "reserved __ enum variant",
    )

    # Duplicate attrs/fields/variants/tags (4)
    add("dup_attr_epoch", _aion_fn("da.ep", extra_attrs="@epoch(1)\n"), "duplicate @epoch")
    add("dup_attr_effects", _aion_fn("da.ef", extra_attrs="@effects(pure)\n"), "duplicate @effects")
    add(
        "dup_struct_field",
        '@epoch(1)\n@intent("s")\n@provenance(human,1,aion.audit)\n@effects(pure)\n'
        "struct da.St align(8){\n  x:i32,\n  x:i32,\n}\n",
        "duplicate struct field",
    )
    add(
        "dup_enum_tag",
        '@epoch(1)\n@intent("e")\n@provenance(human,1,aion.audit)\n@effects(pure)\n'
        "enum da.En:u8{\n  A=0,\n  B=0,\n}\n",
        "duplicate enum discriminant tag",
    )

    # Invalid epoch (3)
    add("epoch_zero", _aion_fn("ep.zero", epoch="0"), "@epoch(0) rejected")
    add("epoch_negative", _aion_fn("ep.neg", epoch="-1"), "@epoch(-1) rejected")
    add("epoch_string", _aion_fn("ep.str", epoch='"1"'), '@epoch("1") rejected')

    # Malformed node paths / identifiers (3)
    add("path_trailing_dot", _aion_fn("bad."), "trailing dot in fn ID")
    add("path_double_dot", _aion_fn("bad..name"), "double dot in fn ID")
    add("path_hyphen_ident", _aion_fn("bad-name"), "hyphen in fn ID")

    return cases


def _build_ast_depth_and_limits() -> list[SeededCase]:
    cases: list[SeededCase] = []

    def add(cid: str, src: str, desc: str) -> None:
        cases.append(
            SeededCase(
                case_id=cid,
                category="ast_depth_and_limits",
                subcommand="fmt",
                files={"case.aion": _utf8(src)},
                entry="case.aion",
                description=desc,
            )
        )

    # Nesting depth > MAX_AST_DEPTH (64) (5)
    add(
        "depth_parens_70",
        _aion_fn("lim.p70", params="", ret="o:u32", body=f"  {'(' * 70}u32(1){')' * 70}\n"),
        "parentheses nesting depth 70 > 64",
    )
    add(
        "depth_blocks_70",
        _aion_fn("lim.b70", params="", ret="o:u32", body=f"  {'{' * 70}u32(1){'}' * 70}\n"),
        "block nesting depth 70 > 64",
    )
    nested_if = ("if(true){" * 40) + "u32(1)" + ("}else{u32(0)}" * 40)
    add("depth_if_40", _aion_fn("lim.if40", params="", ret="o:u32", body=f"  {nested_if}\n"), "nested if depth > 64")
    nested_arr = ("Array<" * 68) + "u8" + (",1>" * 68)
    add(
        "depth_array_type_68",
        _aion_fn("lim.ar68", params=f"a:{nested_arr}", ret="o:u32", body="  return u32(0);\n"),
        "nested Array type depth 68 > 64",
    )
    nested_slice = ("Slice<" * 68) + "u8" + (">" * 68)
    add(
        "depth_slice_type_68",
        _aion_fn("lim.sl68", params=f"s:{nested_slice}", ret="o:u32", body="  return u32(0);\n"),
        "nested Slice type depth 68 > 64",
    )

    # @max_depth bounds (3)
    add("maxdepth_0", _aion_fn("lim.md0", extra_attrs="@max_depth(0)\n"), "@max_depth(0)")
    add("maxdepth_33", _aion_fn("lim.md33", extra_attrs="@max_depth(33)\n"), "@max_depth(33) > 32")
    add("maxdepth_999", _aion_fn("lim.md999", extra_attrs="@max_depth(999)\n"), "@max_depth(999) > 32")

    # Byte literal length & canonical escape limits (4)
    add(
        "bytelit_4097",
        _aion_fn("lim.bl4097", params="", ret="o:Array<u8,1>", body=f'  b"{"a" * 4097}"\n'),
        "byte literal 4097 > 4096 bytes",
    )
    add(
        "bytelit_5000",
        _aion_fn("lim.bl5000", params="", ret="o:Array<u8,1>", body=f'  b"{"z" * 5000}"\n'),
        "byte literal 5000 > 4096 bytes",
    )
    add(
        "bytelit_hex_4097",
        _aion_fn("lim.blh4097", params="", ret="o:Array<u8,1>", body=f'  b"{"\\x00" * 4097}"\n'),
        "hex-escaped byte literal 4097 > 4096 decoded bytes",
    )
    add(
        "bytelit_noncanonical_hex",
        _aion_fn("lim.blnc", params="", ret="o:Array<u8,1>", body='  b"\\x41"\n'),
        "non-canonical \\x41 byte escape",
    )

    # Empty constructs (5)
    add("empty_fn_body", _aion_fn("lim.eb", params="", ret="o:u32", body=""), "empty non-unit function body")
    add(
        "empty_struct",
        '@epoch(1)\n@intent("s")\n@provenance(human,1,aion.audit)\n@effects(pure)\n'
        "struct lim.ES align(8){\n}\n",
        "empty struct declaration",
    )
    add(
        "empty_enum",
        '@epoch(1)\n@intent("e")\n@provenance(human,1,aion.audit)\n@effects(pure)\n'
        "enum lim.EE:u8{\n}\n",
        "empty enum declaration",
    )
    add("empty_match", _aion_fn("lim.em", body="  match(x){\n  }\n"), "empty match expression")
    add("empty_effects", _aion_fn("lim.ef", effects=""), "empty @effects()")

    # Invalid SIMD lane counts (6)
    for lanes in (0, 3, 5, 7, 128):
        add(
            f"simd_vec_lanes_{lanes}",
            _aion_fn(f"lim.vl{lanes}", params=f"v:Vec<f32,{lanes}>", ret="o:u32", body="  return u32(0);\n"),
            f"invalid Vec lane count {lanes}",
        )
    add(
        "simd_op_lanes_3",
        _aion_fn("lim.ol3", params="", ret="o:u32", body="  let v:Vec<f32,4>=simd::vsplat<f32,3>(f32(0.0));\n  return u32(0);\n"),
        "invalid simd::vsplat lane count 3",
    )

    # Invalid SIMD op & arity (5)
    add(
        "simd_op_vdiv",
        _aion_fn("lim.vdiv", params="a:Vec<f32,4>,b:Vec<f32,4>", ret="o:Vec<f32,4>", body="  simd::vdiv<f32,4>(a,b)\n"),
        "unknown SIMD op vdiv",
    )
    add(
        "simd_op_vshuffle",
        _aion_fn("lim.vshuf", params="a:Vec<f32,4>,b:Vec<f32,4>", ret="o:Vec<f32,4>", body="  simd::vshuffle<f32,4>(a,b)\n"),
        "unknown SIMD op vshuffle",
    )
    add(
        "simd_op_vsin",
        _aion_fn("lim.vsin", params="a:Vec<f32,4>", ret="o:Vec<f32,4>", body="  simd::vsin<f32,4>(a)\n"),
        "unknown SIMD op vsin",
    )
    add(
        "simd_arity_vsplat_2",
        _aion_fn("lim.asplat", params="a:f32,b:f32", ret="o:Vec<f32,4>", body="  simd::vsplat<f32,4>(a,b)\n"),
        "simd::vsplat arity mismatch (2 instead of 1)",
    )
    add(
        "simd_arity_vadd_1",
        _aion_fn("lim.aadd", params="a:Vec<f32,4>", ret="o:Vec<f32,4>", body="  simd::vadd<f32,4>(a)\n"),
        "simd::vadd arity mismatch (1 instead of 2)",
    )

    return cases


def _mix_files(name: str, nodes_map: dict[str, str], tags: list[str] | None = None) -> dict[str, bytes]:
    manifest = {
        "lang_epoch": 1,
        "name": name,
        "nodes": list(nodes_map.keys()),
        "tags": tags or ["audit"],
    }
    files = {"case.aim": _utf8(json.dumps(manifest, separators=(",", ":")))}
    for fname, content in nodes_map.items():
        files[fname] = _utf8(content)
    return files


def _build_effect_lattice_escapes() -> list[SeededCase]:
    cases: list[SeededCase] = []

    def add_mix(cid: str, nodes_map: dict[str, str], desc: str) -> None:
        cases.append(
            SeededCase(
                case_id=cid,
                category="effect_lattice_escapes",
                subcommand="build-mix",
                files=_mix_files(cid, nodes_map),
                entry="case.aim",
                description=desc,
            )
        )

    ext_ffi = (
        '@epoch(1)\n@intent("ext")\n@provenance(architect,1,aion.audit)\n@effects(ffi.external)\n'
        'extern "AionAbiV1" lib(aion_std_io,"^1.0.0") sym("p") trampoline(noexcept_catch_status) '
        "fn io.ext_call(x:i32)->rc:i32;\n"
    )

    # 1. @effects(pure) calling single-effect callees (8)
    add_mix(
        "eff_pure_calls_ffi",
        {"mod.ain": ext_ffi + _aion_fn("eff.c_ffi", effects="pure", body="  return io.ext_call(x);\n")},
        "pure calling ffi.external extern",
    )
    for eff in (
        "io.fs",
        "io.net",
        "clock.read",
        "device.dispatch",
        "arena.alloc",
        "state.ephemeral",
        "mem.arg_mut",
    ):
        tag = eff.replace(".", "_")
        callee = _aion_fn(f"cal.{tag}", effects=eff)
        caller = _aion_fn(f"eff.pure_{tag}", effects="pure", body=f"  return cal.{tag}(x);\n")
        add_mix(f"eff_pure_calls_{tag}", {"mod.ain": callee + caller}, f"pure calling {eff}")

    # 2. @effects(pure) calling multi-effect callees (3)
    for label, effs in (
        ("fs_net", "io.fs,io.net"),
        ("clock_state", "clock.read,state.ephemeral"),
        ("arena_device", "arena.alloc,device.dispatch"),
    ):
        callee = _aion_fn(f"cal.{label}", effects=effs)
        caller = _aion_fn(f"eff.pure_{label}", effects="pure", body=f"  return cal.{label}(x);\n")
        add_mix(f"eff_pure_multi_{label}", {"mod.ain": callee + caller}, f"pure calling ({effs})")

    # 3. Partial caller effect set missing one callee effect (4)
    for label, caller_eff, callee_eff in (
        ("fs_missing_net", "io.fs", "io.fs,io.net"),
        ("clock_missing_ffi", "clock.read", "clock.read,ffi.external"),
        ("arena_missing_fs", "arena.alloc", "arena.alloc,io.fs"),
        ("mut_missing_device", "mem.arg_mut", "mem.arg_mut,device.dispatch"),
    ):
        callee = _aion_fn(f"cal.{label}", effects=callee_eff)
        caller = _aion_fn(f"eff.{label}", effects=caller_eff, body=f"  return cal.{label}(x);\n")
        add_mix(
            f"eff_partial_{label}",
            {"mod.ain": callee + caller},
            f"caller ({caller_eff}) missing effect from callee ({callee_eff})",
        )

    # 4. Undeclared effect call in non-body / control-flow sites (6)
    fs_helper = _aion_fn("io.touch", effects="io.fs")
    add_mix(
        "eff_in_requires",
        {"mod.ain": fs_helper + _aion_fn("eff.req", extra_attrs="@requires(alu::eq<bool>(io.touch(x),i32(0)))\n")},
        "effectful call inside @requires",
    )
    add_mix(
        "eff_in_ensures",
        {"mod.ain": fs_helper + _aion_fn("eff.ens", extra_attrs="@ensures(alu::eq<bool>(io.touch(out),i32(0)))\n")},
        "effectful call inside @ensures",
    )
    add_mix(
        "eff_in_oracle",
        {"mod.ain": fs_helper + _aion_fn("eff.orc", extra_attrs="@oracle{io.touch(x)}\n")},
        "effectful call inside @oracle",
    )
    add_mix(
        "eff_in_if_branch",
        {
            "mod.ain": fs_helper
            + _aion_fn(
                "eff.ifb",
                params="b:bool,x:i32",
                body="  if(b){\n    return io.touch(x);\n  }else{\n    return x;\n  }\n",
            )
        },
        "effectful call inside if branch",
    )
    add_mix(
        "eff_in_let_val",
        {"mod.ain": fs_helper + _aion_fn("eff.letv", body="  let y:i32=io.touch(x);\n  return y;\n")},
        "effectful call inside let initializer",
    )
    add_mix(
        "eff_in_match_arm",
        {
            "mod.ain": fs_helper
            + _aion_fn(
                "eff.mtch",
                params="b:bool,x:i32",
                body="  match(b){\n    true=>io.touch(x),\n    false=>x,\n  }\n",
            )
        },
        "effectful call inside match arm",
    )

    # 5. Cross-file & call-chain escapes (4)
    add_mix(
        "eff_xfile_pure_to_ffi",
        {
            "ext.ain": ext_ffi,
            "caller.ain": _aion_fn("eff.xf_ffi", effects="pure", body="  return io.ext_call(x);\n"),
        },
        "cross-file pure calling ffi.external",
    )
    add_mix(
        "eff_xfile_pure_to_fs",
        {
            "io.ain": fs_helper,
            "caller.ain": _aion_fn("eff.xf_fs", effects="pure", body="  return io.touch(x);\n"),
        },
        "cross-file pure calling io.fs",
    )
    add_mix(
        "eff_chain_pure_fs_fs",
        {
            "leaf.ain": _aion_fn("ch.leaf_fs", effects="io.fs"),
            "mid.ain": _aion_fn("ch.mid_fs", effects="io.fs", body="  return ch.leaf_fs(x);\n"),
            "top.ain": _aion_fn("ch.top_pure", effects="pure", body="  return ch.mid_fs(x);\n"),
        },
        "3-node call chain pure -> io.fs -> io.fs",
    )
    add_mix(
        "eff_chain_pure_mut_mut",
        {
            "leaf.ain": _aion_fn("ch.leaf_m", effects="mem.arg_mut"),
            "mid.ain": _aion_fn("ch.mid_m", effects="mem.arg_mut", body="  return ch.leaf_m(x);\n"),
            "top.ain": _aion_fn("ch.top_pm", effects="pure", body="  return ch.mid_m(x);\n"),
        },
        "3-node call chain pure -> mem.arg_mut -> mem.arg_mut",
    )

    # 6. Direct slice mutation / vstore without mem.arg_mut (5)
    add_mix(
        "eff_mut_slice_pure",
        {
            "mod.ain": _aion_fn(
                "eff.ms_p",
                effects="pure",
                params="s:SliceMut<u32>",
                ret="o:u32",
                body="  set s[u32(0)]=u32(1);\n  return u32(0);\n",
            )
        },
        "mutating SliceMut param with @effects(pure)",
    )
    add_mix(
        "eff_mut_derived_slice_pure",
        {
            "mod.ain": _aion_fn(
                "eff.mds_p",
                effects="pure",
                params="s:SliceMut<u32>",
                ret="o:u32",
                body=(
                    "  let sub:SliceMut<u32>=slice(s,u32(0),u32(4),mut=true):u32;\n"
                    "  set sub[u32(0)]=u32(1);\n"
                    "  return u32(0);\n"
                ),
            )
        },
        "mutating derived subslice of param with @effects(pure)",
    )
    add_mix(
        "eff_mut_slice_wrong_effect",
        {
            "mod.ain": _aion_fn(
                "eff.ms_fs",
                effects="io.fs",
                params="s:SliceMut<u32>",
                ret="o:u32",
                body="  set s[u32(0)]=u32(1);\n  return u32(0);\n",
            )
        },
        "mutating SliceMut param with io.fs instead of mem.arg_mut",
    )
    add_mix(
        "eff_vstore_slice_pure",
        {
            "mod.ain": _aion_fn(
                "eff.vs_p",
                effects="pure",
                params="s:SliceMut<f32>,v:Vec<f32,4>",
                ret="o:u32",
                body="  simd::vstore<f32,4>(s,u32(0),v);\n  return u32(0);\n",
            )
        },
        "simd::vstore into SliceMut param without mem.arg_mut",
    )
    add_mix(
        "eff_vstore_derived_pure",
        {
            "mod.ain": _aion_fn(
                "eff.vds_p",
                effects="pure",
                params="s:SliceMut<f32>,v:Vec<f32,4>",
                ret="o:u32",
                body=(
                    "  let sub:SliceMut<f32>=slice(s,u32(0),u32(4),mut=true):f32;\n"
                    "  simd::vstore<f32,4>(sub,u32(0),v);\n"
                    "  return u32(0);\n"
                ),
            )
        },
        "simd::vstore into derived subslice without mem.arg_mut",
    )

    # 7. Extern missing ffi.external (2)
    add_mix(
        "eff_extern_pure",
        {"mod.ain": ext_ffi.replace("@effects(ffi.external)", "@effects(pure)")},
        "extern declared with @effects(pure)",
    )
    add_mix(
        "eff_extern_io_fs",
        {"mod.ain": ext_ffi.replace("@effects(ffi.external)", "@effects(io.fs)")},
        "extern declared with @effects(io.fs) missing ffi.external",
    )

    # 8. Invalid / unknown effect declarations (3)
    add_mix(
        "eff_pure_combined",
        {"mod.ain": _aion_fn("eff.comb", effects="pure,io.fs")},
        "pure combined with io.fs",
    )
    add_mix(
        "eff_unknown_name",
        {"mod.ain": _aion_fn("eff.unk", effects="io.bogus")},
        "unknown effect io.bogus",
    )
    add_mix(
        "eff_struct_non_pure",
        {
            "mod.ain": (
                '@epoch(1)\n@intent("s")\n@provenance(human,1,aion.audit)\n@effects(io.fs)\n'
                "struct eff.BadSt align(8){\n  x:i32,\n}\n"
            )
        },
        "struct declared with non-pure effect",
    )

    return cases


def _build_b2_schema_and_contract_tamper() -> list[SeededCase]:
    cases: list[SeededCase] = []

    def add_raw(cid: str, raw: str, desc: str, cmd: str = "validate-b2") -> None:
        cases.append(
            SeededCase(
                case_id=cid,
                category="b2_schema_and_contract_tamper",
                subcommand=cmd,
                files={"case.b2.jsonl": _utf8(raw + "\n")},
                entry="case.b2.jsonl",
                description=desc,
            )
        )

    def add_obj(cid: str, obj: Any, desc: str, cmd: str = "validate-b2") -> None:
        add_raw(cid, json.dumps(obj, separators=(",", ":")), desc, cmd=cmd)

    # Raw malformed JSONL (5)
    add_raw("b2_raw_truncated", "{", "truncated JSON object")
    add_raw("b2_raw_array", "[]", "top-level JSON array")
    add_raw("b2_raw_string", '"hello"', "top-level JSON string")
    add_raw("b2_raw_number", "42", "top-level JSON number")
    add_raw("b2_raw_trailing_comma", '{"k":"Fn",}', "trailing comma in JSON")

    # Missing required Fn fields (10)
    for key in ("k", "e", "i", "in", "pr", "ef", "fp", "ps", "o", "b"):
        obj = _base_b2_fn()
        del obj[key]
        add_obj(f"b2_fn_missing_{key}", obj, f"Fn missing required key '{key}'")

    # Missing required Ext / St / En fields (8)
    for key in ("li", "df", "mx", "vz"):
        obj = _base_b2_ext()
        del obj[key]
        add_obj(f"b2_ext_missing_{key}", obj, f"Ext missing required key '{key}'")
    for key in ("al", "fs"):
        obj = _base_b2_st()
        del obj[key]
        add_obj(f"b2_st_missing_{key}", obj, f"St missing required key '{key}'")
    for key in ("tt", "vs"):
        obj = _base_b2_en()
        del obj[key]
        add_obj(f"b2_en_missing_{key}", obj, f"En missing required key '{key}'")

    # Unknown / wrong tags (7)
    for cid, tag in (("b2_top_tag_bogus", "Bogus"), ("b2_top_tag_module", "Module")):
        obj = _base_b2_fn()
        obj["k"] = tag
        add_obj(cid, obj, f"unknown top-level tag '{tag}'")
    for cid, expr in (
        ("b2_expr_tag_unknown", {"k": "NoSuchExpr"}),
        ("b2_expr_tag_add", {"k": "Add"}),
        ("b2_pat_tag_unknown", {"k": "X", "s": {"k": "R", "n": "x"}, "as": [{"p": {"k": "Wild"}, "b": {"k": "R", "n": "x"}}]}),
        ("b2_scalar_tag_f128", {"k": "Lt", "l": {"t": "f128", "b": 0}}),
        ("b2_scalar_tag_char", {"k": "Lt", "l": {"t": "char", "v": 65}}),
    ):
        obj = _base_b2_fn()
        obj["b"] = expr
        add_obj(cid, obj, f"unknown nested tag in {cid}")

    # Bad field types & contract tampering (12)
    def mut_fn(cid: str, fn: Any, desc: str) -> None:
        obj = _base_b2_fn()
        fn(obj)
        add_obj(cid, obj, desc)

    mut_fn("b2_type_fn_e_str", lambda o: o.__setitem__("e", "1"), "Fn.e is string")
    mut_fn("b2_type_fn_e_neg", lambda o: o.__setitem__("e", -1), "Fn.e is negative")
    mut_fn("b2_type_fn_ef_str", lambda o: o.__setitem__("ef", "pure"), "Fn.ef is string")
    mut_fn("b2_type_fn_ef_int_item", lambda o: o.__setitem__("ef", [123]), "Fn.ef item is int")
    mut_fn("b2_type_fn_pr_incomplete", lambda o: o.__setitem__("pr", {"a": "h", "e": 1}), "Fn.pr missing t")
    mut_fn("b2_type_fn_ps_missing_t", lambda o: o.__setitem__("ps", [{"n": "x"}]), "Fn.ps param missing t")
    mut_fn("b2_type_fn_o_n_int", lambda o: o.__setitem__("o", {"n": 1, "t": "i32"}), "Fn.o.n is int")
    mut_fn("b2_type_bl_overflow", lambda o: o.__setitem__("b", {"k": "Bl", "v": [256]}), "ByteLit element 256 > 255")

    ext_df_true = _base_b2_ext()
    ext_df_true["df"] = True
    add_obj("b2_type_ext_df_true", ext_df_true, "Ext.df must be null")
    ext_mx_str = _base_b2_ext()
    ext_mx_str["mx"] = "true"
    add_obj("b2_type_ext_mx_str", ext_mx_str, "Ext.mx must be bool")
    st_al_neg = _base_b2_st()
    st_al_neg["al"] = -4
    add_obj("b2_type_st_al_neg", st_al_neg, "St.al negative")
    en_ex_int = _base_b2_en()
    en_ex_int["ex"] = 1
    add_obj("b2_type_en_ex_int", en_ex_int, "En.ex must be bool")

    # Unknown extra keys & null optionals (10)
    mut_fn("b2_extra_fn_key", lambda o: o.__setitem__("extra", 1), "Fn unknown key")
    mut_fn("b2_extra_fn_hash_tamper", lambda o: o.__setitem__("contract_hash", "deadbeef"), "Fn injected contract_hash")
    mut_fn("b2_null_fn_md", lambda o: o.__setitem__("md", None), "Fn.md null forbidden")
    mut_fn("b2_null_fn_req", lambda o: o.__setitem__("req", None), "Fn.req null forbidden")
    mut_fn("b2_extra_pr_key", lambda o: o["pr"].__setitem__("extra", "x"), "pr unknown key")
    mut_fn("b2_extra_param_key", lambda o: o["o"].__setitem__("extra", 1), "param unknown key")
    mut_fn("b2_extra_rt_key", lambda o: o["b"].__setitem__("extra", 1), "Rt expr unknown key")

    ext_extra = _base_b2_ext()
    ext_extra["extra"] = True
    add_obj("b2_extra_ext_key", ext_extra, "Ext unknown key")
    st_extra = _base_b2_st()
    st_extra["extra"] = 0
    add_obj("b2_extra_st_key", st_extra, "St unknown key")
    en_extra = _base_b2_en()
    en_extra["extra"] = []
    add_obj("b2_extra_en_key", en_extra, "En unknown key")

    # decode-b2 checks: validate_b2_obj rejections (5) + decode_b2_obj JSON diagnostic rejections (5)
    for cid, expr, desc in (
        ("b2_dec_simd_bad_op", {"k": "Sv", "op": "vdiv", "t": "f32", "l": 4, "as": []}, "decode-b2 unknown SIMD op"),
        ("b2_dec_simd_lanes_3", {"k": "Sv", "op": "vsplat", "t": "f32", "l": 3, "as": []}, "decode-b2 SIMD lanes=3"),
        ("b2_dec_simd_lanes_128", {"k": "Sv", "op": "vsplat", "t": "f32", "l": 128, "as": []}, "decode-b2 SIMD lanes=128"),
        (
            "b2_dec_while_mi_0",
            {"k": "Wh", "mi": 0, "dc": {"k": "R", "n": "x"}, "c": {"k": "Lt", "l": {"t": "bool", "v": False}}, "b": {"k": "U"}},
            "decode-b2 While mi=0",
        ),
        (
            "b2_dec_for_un_0",
            {
                "k": "Fr",
                "vr": "i",
                "t": "u32",
                "st": {"k": "Lt", "l": {"t": "u32", "v": 0}},
                "en": {"k": "Lt", "l": {"t": "u32", "v": 4}},
                "un": 0,
                "b": {"k": "U"},
            },
            "decode-b2 For unroll=0",
        ),
    ):
        obj = _base_b2_fn()
        obj["b"] = expr
        add_obj(cid, obj, desc, cmd="decode-b2")

    # These 5 pass mcp::validate_b2_obj and trigger structured AionDiagnostic JSON inside decode_b2_obj!
    for cid, mutate, desc in (
        ("b2_dec_bad_array_len", lambda o: o["o"].__setitem__("t", "Array<u8,abc>"), "decode-b2 non-numeric Array length"),
        ("b2_dec_bad_vec_lanes", lambda o: o["o"].__setitem__("t", "Vec<f32,>"), "decode-b2 empty Vec lanes"),
        ("b2_dec_bad_type_dotdot", lambda o: o["o"].__setitem__("t", "a..b"), "decode-b2 malformed type ident '..'"),
        ("b2_dec_u8_range", lambda o: o.__setitem__("b", {"k": "Lt", "l": {"t": "u8", "v": 999}}), "decode-b2 u8 out of range"),
        (
            "b2_dec_f32_bits_range",
            lambda o: o.__setitem__("b", {"k": "Lt", "l": {"t": "f32", "b": 5000000000}}),
            "decode-b2 f32 bits > u32::MAX",
        ),
    ):
        obj = _base_b2_fn()
        mutate(obj)
        add_obj(cid, obj, desc, cmd="decode-b2")

    return cases


def _build_mix_manifest_security() -> list[SeededCase]:
    cases: list[SeededCase] = []
    valid_ain = _utf8(_aion_fn("mix.ok"))

    def add_manifest(cid: str, raw_manifest: str, extra_files: dict[str, bytes] | None, desc: str) -> None:
        files = {"case.aim": _utf8(raw_manifest)}
        if extra_files:
            files.update(extra_files)
        cases.append(
            SeededCase(
                case_id=cid,
                category="mix_manifest_security",
                subcommand="build-mix",
                files=files,
                entry="case.aim",
                description=desc,
            )
        )

    def add_bad_path(cid: str, rel_path: str, desc: str) -> None:
        manifest = {"lang_epoch": 1, "name": cid, "nodes": [rel_path], "tags": ["sec"]}
        add_manifest(cid, json.dumps(manifest), None, desc)

    # Traversal paths (6)
    for cid, p in (
        ("mix_trav_parent", "../escape.ain"),
        ("mix_trav_sub_parent", "sub/../a.ain"),
        ("mix_trav_etc_passwd", "a/../../etc/passwd.ain"),
        ("mix_trav_bare_dotdot", ".."),
        ("mix_trav_deep_parent", "a/b/../c.ain"),
        ("mix_trav_dot_parent", "./../a.ain"),
    ):
        add_bad_path(cid, p, f"traversal path rejected: {p!r}")

    # Absolute paths (4)
    for cid, p in (
        ("mix_abs_etc", "/etc/passwd.ain"),
        ("mix_abs_tmp", "/tmp/a.ain"),
        ("mix_abs_opt", "/opt/aion/a.ain"),
        ("mix_abs_root", "/"),
    ):
        add_bad_path(cid, p, f"absolute path rejected: {p!r}")

    # Backslash & malformed paths (5)
    for cid, p in (
        ("mix_bs_sub", "sub\\a.ain"),
        ("mix_bs_parent", "..\\a.ain"),
        ("mix_path_empty", ""),
        ("mix_path_dot_prefix", "./a.ain"),
        ("mix_path_double_slash", "a//b.ain"),
    ):
        add_bad_path(cid, p, f"malformed path rejected: {p!r}")

    # Invalid extension (2)
    add_bad_path("mix_ext_aion", "a.aion", "disallowed .aion extension in manifest")
    add_bad_path("mix_ext_rs", "a.rs", "disallowed .rs extension in manifest")

    # Duplicate node IDs (2)
    dup_two = {"lang_epoch": 1, "name": "mix_dup_two", "nodes": ["a.ain", "b.ain"], "tags": []}
    add_manifest("mix_dup_two_files", json.dumps(dup_two), {"a.ain": valid_ain, "b.ain": valid_ain}, "duplicate node ID across files")
    dup_same = {"lang_epoch": 1, "name": "mix_dup_same", "nodes": ["a.ain", "a.ain"], "tags": []}
    add_manifest("mix_dup_same_file", json.dumps(dup_same), {"a.ain": valid_ain}, "duplicate file entry causing duplicate node ID")

    # Unknown JSON fields, malformed JSON, invalid epoch/name (6)
    add_manifest(
        "mix_unknown_field_unexpected",
        '{"lang_epoch":1,"name":"x","nodes":[],"tags":[],"unexpected":true}',
        None,
        "unknown field 'unexpected'",
    )
    add_manifest(
        "mix_unknown_field_proto",
        '{"lang_epoch":1,"name":"x","nodes":[],"tags":[],"__proto__":{}}',
        None,
        "unknown field '__proto__'",
    )
    add_manifest(
        "mix_missing_nodes_key",
        '{"lang_epoch":1,"name":"x","tags":[]}',
        None,
        "missing required 'nodes' key",
    )
    add_manifest("mix_malformed_json", "{bad json", None, "malformed .aim JSON")
    add_manifest(
        "mix_epoch_zero",
        '{"lang_epoch":0,"name":"x","nodes":[],"tags":[]}',
        None,
        "lang_epoch 0 != 1",
    )
    add_manifest(
        "mix_epoch_two",
        '{"lang_epoch":2,"name":"x","nodes":[],"tags":[]}',
        None,
        "lang_epoch 2 != 1",
    )

    return cases


def _build_loop_safety_caps() -> list[SeededCase]:
    cases: list[SeededCase] = []

    def add(cid: str, body: str, desc: str) -> None:
        src = _aion_fn(cid.replace("_", "."), params="x:u32", ret="o:u32", body=body)
        cases.append(
            SeededCase(
                case_id=cid,
                category="loop_safety_caps",
                subcommand="fmt",
                files={"case.aion": _utf8(src)},
                entry="case.aion",
                description=desc,
            )
        )

    # While missing @max_iters (4)
    add("lp_wh_bare", "  while(alu::gt_u<bool>(x,u32(0))){\n    break;\n  }\n  return x;\n", "bare while without attrs")
    add(
        "lp_wh_only_dec",
        "  @decreases(x)\n  while(alu::gt_u<bool>(x,u32(0))){\n    break;\n  }\n  return x;\n",
        "while with @decreases only",
    )
    add(
        "lp_wh_only_inv",
        "  @invariant(alu::ge_u<bool>(x,u32(0)))\n  while(alu::gt_u<bool>(x,u32(0))){\n    break;\n  }\n  return x;\n",
        "while with @invariant only",
    )
    add(
        "lp_wh_inv_dec_no_max",
        (
            "  @invariant(alu::ge_u<bool>(x,u32(0)))\n"
            "  @decreases(x)\n"
            "  while(alu::gt_u<bool>(x,u32(0))){\n    break;\n  }\n  return x;\n"
        ),
        "while with @invariant and @decreases but missing @max_iters",
    )

    # While @max_iters out of bounds (5)
    for n in (0, 65537, 100000, 999999, 4294967295):
        add(
            f"lp_wh_max_{n}",
            f"  @max_iters({n})\n  @decreases(x)\n  while(alu::gt_u<bool>(x,u32(0))){{\n    break;\n  }}\n  return x;\n",
            f"while @max_iters({n}) out of 1..=65536",
        )

    # While missing @decreases (4)
    add(
        "lp_wh_no_dec_10",
        "  @max_iters(10)\n  while(alu::gt_u<bool>(x,u32(0))){\n    break;\n  }\n  return x;\n",
        "while @max_iters(10) missing @decreases",
    )
    add(
        "lp_wh_no_dec_with_inv",
        (
            "  @max_iters(10)\n"
            "  @invariant(alu::ge_u<bool>(x,u32(0)))\n"
            "  while(alu::gt_u<bool>(x,u32(0))){\n    break;\n  }\n  return x;\n"
        ),
        "while @max_iters(10)+@invariant missing @decreases",
    )
    add(
        "lp_wh_no_dec_1",
        "  @max_iters(1)\n  while(alu::gt_u<bool>(x,u32(0))){\n    break;\n  }\n  return x;\n",
        "while @max_iters(1) missing @decreases",
    )
    add(
        "lp_wh_nested_no_dec",
        (
            "  @max_iters(4)\n"
            "  @decreases(x)\n"
            "  while(alu::gt_u<bool>(x,u32(0))){\n"
            "    @max_iters(4)\n"
            "    while(alu::gt_u<bool>(x,u32(1))){\n      break;\n    }\n"
            "    break;\n"
            "  }\n  return x;\n"
        ),
        "nested while missing @decreases",
    )

    # For loop safety caps & attrs (5)
    for u in (0, 17, 64):
        add(
            f"lp_for_unroll_{u}",
            f"  for i:u32 in u32(0)..x @unroll({u}){{\n  }}\n  return x;\n",
            f"for @unroll({u}) out of 1..=16",
        )
    add(
        "lp_for_step_wrap",
        "  for i:u32 in u32(0)..x step alu::add<u32>(u32(1),u32(0))[overflow=wrap]{\n  }\n  return x;\n",
        "for step with overflow=wrap",
    )
    add(
        "lp_for_unknown_attr",
        "  for i:u32 in u32(0)..x @bogus(1){\n  }\n  return x;\n",
        "for loop unknown attribute @bogus",
    )

    # Break / continue outside loop (2)
    add("lp_break_outside", "  break;\n", "break outside loop")
    add("lp_continue_outside", "  continue;\n", "continue outside loop")

    return cases


def _build_live_esbmc_overflow() -> list[SeededCase]:
    signed_overflow = _aion_fn(
        "audit.esbmc_signed_overflow",
        intent="Seeded signed i32 overflow bug for ESBMC 8.9.0",
        params="x:i32",
        ret="out:i32",
        body="  alu::add<i32>(x,i32(1))[overflow=trap]\n",
    )
    postcond_violation = _aion_fn(
        "audit.esbmc_postcond_fail",
        intent="Seeded postcondition violation bug for ESBMC 8.9.0",
        extra_attrs=(
            "@requires(alu::and<bool>(alu::ge_s<bool>(x,i32(0)),alu::lt_s<bool>(x,i32(1000))))\n"
            "@ensures(alu::gt_s<bool>(out,alu::add<i32>(x,i32(1))[overflow=trap]))\n"
        ),
        params="x:i32",
        ret="out:i32",
        body="  alu::add<i32>(x,i32(1))[overflow=trap]\n",
    )
    return [
        SeededCase(
            case_id="esbmc_signed_i32_overflow",
            category="live_esbmc_overflow",
            subcommand="verify",
            files={"case.aion": _utf8(signed_overflow)},
            entry="case.aion",
            description="unbounded i32 + 1 signed overflow caught by ESBMC 8.9.0",
        ),
        SeededCase(
            case_id="esbmc_postcondition_violation",
            category="live_esbmc_overflow",
            subcommand="verify",
            files={"case.aion": _utf8(postcond_violation)},
            entry="case.aion",
            description="false @ensures(out > x + 1) caught by ESBMC 8.9.0",
        ),
    ]


def build_all_cases() -> list[SeededCase]:
    all_cases = [
        *_build_whitespace_bom_crlf(),
        *_build_duplicate_and_naming(),
        *_build_ast_depth_and_limits(),
        *_build_effect_lattice_escapes(),
        *_build_b2_schema_and_contract_tamper(),
        *_build_mix_manifest_security(),
        *_build_loop_safety_caps(),
        *_build_live_esbmc_overflow(),
    ]
    seen: set[str] = set()
    for c in all_cases:
        if c.case_id in seen:
            raise ValueError(f"duplicate seeded case_id: {c.case_id}")
        seen.add(c.case_id)
    return all_cases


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


def _try_parse_diag_json(text: str) -> tuple[bool, str]:
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return False, ""
    if isinstance(parsed, dict):
        code = parsed.get("error_code")
        if isinstance(code, str) and code:
            return True, code
    return False, ""


def _classify_b2_text_error(text: str) -> str:
    lower = text.lower()
    if "invalid json" in lower:
        return "B2_INVALID_JSON"
    if "unknown property" in lower:
        return "B2_UNKNOWN_KEY"
    if "missing required" in lower:
        return "B2_MISSING_FIELD"
    if "unknown top-level tag" in lower:
        return "B2_UNKNOWN_TOP_TAG"
    if "unknown expression tag" in lower:
        return "B2_UNKNOWN_EXPR_TAG"
    if "unknown pattern tag" in lower:
        return "B2_UNKNOWN_PAT_TAG"
    if "unknown scalar literal type" in lower:
        return "B2_UNKNOWN_SCALAR_TAG"
    if "unknown simd op" in lower:
        return "B2_UNKNOWN_SIMD_OP"
    if "invalid simd lane count" in lower:
        return "B2_INVALID_SIMD_LANES"
    if "must not be null" in lower:
        return "B2_NULL_OPTIONAL"
    if "must be null" in lower:
        return "B2_EXPECTED_NULL"
    if "must be" in lower:
        return "B2_TYPE_MISMATCH"
    return "B2_VALIDATION_ERROR"


def _evaluate_outcome(
    case: SeededCase,
    returncode: int,
    stdout_bytes: bytes,
    stderr_bytes: bytes,
) -> tuple[bool, bool, str, int, str]:
    """Return (caught, is_json_diag, error_code, diag_bytes, reason)."""
    if returncode == 0:
        return False, False, "", 0, "unexpected exit code 0 (bug slipped through)"

    stderr_text = stderr_bytes.decode("utf-8", errors="replace").strip()
    stdout_text = stdout_bytes.decode("utf-8", errors="replace").strip()

    if case.subcommand in ("fmt", "build-mix"):
        diag_bytes = len(stderr_text.encode("utf-8"))
        ok, code = _try_parse_diag_json(stderr_text)
        if ok:
            return True, True, code, diag_bytes, ""
        return False, False, "", diag_bytes, f"expected AionDiagnostic JSON on stderr, got: {stderr_text[:160]}"

    if case.subcommand == "verify":
        diag_bytes = len(stdout_text.encode("utf-8"))
        try:
            report = json.loads(stdout_text)
        except json.JSONDecodeError:
            # Fallback if parser rejected file before verify_module ran.
            s_bytes = len(stderr_text.encode("utf-8"))
            ok, code = _try_parse_diag_json(stderr_text)
            if ok:
                return True, True, code, s_bytes, ""
            return False, False, "", max(diag_bytes, s_bytes), f"expected verify JSON report, got stdout={stdout_text[:120]!r} stderr={stderr_text[:120]!r}"
        if isinstance(report, dict) and report.get("passed") is False:
            diags = report.get("diagnostics")
            if isinstance(diags, list) and diags and isinstance(diags[0], dict):
                code = diags[0].get("error_code")
                if isinstance(code, str) and code:
                    first_diag_bytes = len(json.dumps(diags[0], separators=(",", ":")).encode("utf-8"))
                    return True, True, code, first_diag_bytes, ""
        return False, False, "", diag_bytes, f"verify report missing failed diagnostic: {stdout_text[:160]}"

    # validate-b2 / decode-b2: strip leading `line N: ` prefix emitted by main.rs.
    diag_bytes = len(stderr_text.encode("utf-8"))
    if not stderr_text:
        return False, False, "", 0, "empty stderr on non-zero exit"
    stripped = LINE_PREFIX_RE.sub("", stderr_text, count=1)
    ok, code = _try_parse_diag_json(stripped)
    if ok:
        return True, True, code, len(stripped.encode("utf-8")), ""
    if "invalid b2-obj:" in stderr_text.lower() or "invalid json:" in stderr_text.lower():
        return True, False, _classify_b2_text_error(stripped), diag_bytes, ""
    return False, False, "", diag_bytes, f"unrecognized diagnostic format: {stderr_text[:160]}"


def _run_case(
    aion_bin: str,
    case: SeededCase,
    work_root: Path,
    esbmc_timeout_ms: int,
    proc_timeout_s: int,
) -> dict[str, Any]:
    case_dir = work_root / case.case_id
    case_dir.mkdir(parents=True, exist_ok=True)
    for rel, content in case.files.items():
        target = case_dir / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)

    entry_path = str(case_dir / case.entry)
    if case.subcommand == "fmt":
        cmd = [aion_bin, "fmt", entry_path]
    elif case.subcommand == "validate-b2":
        cmd = [aion_bin, "validate-b2", entry_path]
    elif case.subcommand == "decode-b2":
        cmd = [aion_bin, "decode-b2", entry_path]
    elif case.subcommand == "build-mix":
        cmd = [aion_bin, "build-mix", entry_path, "-o", str(case_dir / "unused_out")]
    elif case.subcommand == "verify":
        cmd = [
            aion_bin,
            "verify",
            entry_path,
            f"--esbmc-timeout-ms={esbmc_timeout_ms}",
            "--no-fuzz",
            "--no-shadow",
            "--no-cache",
            "--json",
        ]
    else:
        raise ValueError(f"unsupported subcommand: {case.subcommand}")

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            check=False,
            shell=False,
            timeout=proc_timeout_s,
        )
    except subprocess.TimeoutExpired:
        return {
            "case_id": case.case_id,
            "category": case.category,
            "subcommand": case.subcommand,
            "description": case.description,
            "caught": False,
            "json_diag": False,
            "error_code": "TIMEOUT",
            "diag_bytes": 0,
            "returncode": -1,
            "reason": f"subprocess timed out after {proc_timeout_s}s",
        }

    caught, is_json, code, diag_bytes, reason = _evaluate_outcome(
        case, proc.returncode, proc.stdout, proc.stderr
    )
    return {
        "case_id": case.case_id,
        "category": case.category,
        "subcommand": case.subcommand,
        "description": case.description,
        "caught": caught,
        "json_diag": is_json,
        "error_code": code,
        "diag_bytes": diag_bytes,
        "returncode": proc.returncode,
        "reason": reason,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run the Aion v0.2 exit-gate 200+ seeded negative bug audit."
    )
    parser.add_argument("--aion-bin", default=None, help="Path to pre-built aion CLI binary")
    parser.add_argument(
        "--esbmc-timeout-ms",
        type=int,
        default=5000,
        help="Per-node ESBMC timeout in ms for live_esbmc_overflow cases",
    )
    parser.add_argument(
        "--proc-timeout-s",
        type=int,
        default=15,
        help="Hard subprocess timeout in seconds per case",
    )
    parser.add_argument(
        "--category",
        default=None,
        help="Run only a single named category",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="Optional path to write the JSON audit report",
    )
    parser.add_argument(
        "--list-only",
        action="store_true",
        help="Print category counts and exit without executing aion",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Log missed cases to stderr",
    )
    args = parser.parse_args()

    cases = build_all_cases()
    if args.category:
        cases = [c for c in cases if c.category == args.category]
        if not cases:
            print(f"unknown category: {args.category}", file=sys.stderr)
            return 2

    if args.list_only:
        counts: dict[str, int] = {}
        for c in cases:
            counts[c.category] = counts.get(c.category, 0) + 1
        print(json.dumps({"total_cases": len(cases), "categories": counts}, indent=2))
        return 0

    aion_bin = find_aion_bin(args.aion_bin)
    t0 = time.monotonic()

    categories: dict[str, dict[str, Any]] = {}
    missed_cases: list[dict[str, Any]] = []
    total_caught = 0
    overall_max_diag_bytes = 0
    total_json_diags = 0
    total_text_diags = 0

    with tempfile.TemporaryDirectory(prefix="aion_seeded_bug_audit_") as tmp_dir:
        work_root = Path(tmp_dir)
        for case in cases:
            res = _run_case(
                aion_bin,
                case,
                work_root,
                esbmc_timeout_ms=args.esbmc_timeout_ms,
                proc_timeout_s=args.proc_timeout_s,
            )
            cat = categories.setdefault(
                case.category,
                {
                    "total": 0,
                    "caught": 0,
                    "missed": 0,
                    "sample_error_code": "",
                    "max_diag_bytes": 0,
                    "json_diag_count": 0,
                    "text_diag_count": 0,
                },
            )
            cat["total"] += 1
            if res["diag_bytes"] > cat["max_diag_bytes"]:
                cat["max_diag_bytes"] = res["diag_bytes"]
            if res["diag_bytes"] > overall_max_diag_bytes:
                overall_max_diag_bytes = res["diag_bytes"]

            if res["caught"]:
                cat["caught"] += 1
                total_caught += 1
                if not cat["sample_error_code"] and res["error_code"]:
                    cat["sample_error_code"] = res["error_code"]
                if res["json_diag"]:
                    cat["json_diag_count"] += 1
                    total_json_diags += 1
                else:
                    cat["text_diag_count"] += 1
                    total_text_diags += 1
            else:
                cat["missed"] += 1
                missed_cases.append(
                    {
                        "case_id": res["case_id"],
                        "category": res["category"],
                        "subcommand": res["subcommand"],
                        "description": res["description"],
                        "returncode": res["returncode"],
                        "reason": res["reason"],
                    }
                )
                if args.verbose:
                    print(
                        f"MISS [{res['category']}] {res['case_id']}: {res['reason']}",
                        file=sys.stderr,
                    )

    total_cases = len(cases)
    catch_rate = round(total_caught / total_cases, 6) if total_cases else 0.0
    overall_ok = (total_cases >= 200) and (total_caught == total_cases)
    elapsed_ms = int(round((time.monotonic() - t0) * 1000.0))

    report = {
        "aion_bin": aion_bin,
        "elapsed_ms": elapsed_ms,
        "categories": categories,
        "total_cases": total_cases,
        "total_caught": total_caught,
        "catch_rate": catch_rate,
        "max_diag_bytes": overall_max_diag_bytes,
        "json_diag_count": total_json_diags,
        "text_diag_count": total_text_diags,
        "missed_cases": missed_cases,
        "overall_ok": overall_ok,
    }

    rendered = json.dumps(report, indent=2)
    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0 if overall_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
