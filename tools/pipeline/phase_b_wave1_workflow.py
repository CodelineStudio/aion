#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Macro-Phase B Wave 1 `run_workflow`:
Build the `v0.1` vertical slice (6-crate Rust 2024 workspace, `aion-ir` `C1t_cc`
parser/formatter + 4-way `BLAKE3-256` `0xA1..0xA4` over RFC 8949 canonical CBOR +
`B2-obj` codec, `aion-codegen-cpu` C++23 `#line` emitter + `clang++ 23` + `mold`,
`aion-runtime` `AionAbiV1` stdout C shim, `aion` CLI, and `examples/hello_world.aion`).

Enforces strict Phase-B discipline:
  - Parallel authors in isolated ext4 worktrees (`/opt/aion-worktrees/wave1_*`)
  - ZERO builds (`cargo`, `clang++`, `cmake`, `esbmc`, `nvcc`) inside worktrees!
  - Stateless `preflight_patch.py` + parallel read-only Post-Impl Diff Critics
  - Sequential `--no-ff` merges onto `main`
  - ONE coordinated wave build & execution test in `/opt/aion-build`
"""

import json
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(WORKSPACES[0]) if WORKSPACES else Path("/workspace/aion")
PIPELINE_DIR = REPO_ROOT / "tools" / "pipeline"
if str(PIPELINE_DIR) not in sys.path:
    sys.path.insert(0, str(PIPELINE_DIR))

from preflight_patch import check_patch_file  # noqa: E402

WORKTREES_ROOT = Path("/opt/aion-worktrees")
BUILD_ROOT = Path("/opt/aion-build")
PATCH_DIR = Path("/tmp/aion_wave_patches")

AUTHOR_SCHEMA = {
    "type": "object",
    "properties": {
        "files_written": {"type": "array", "items": {"type": "string"}},
        "summary_bullets": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["files_written", "summary_bullets"],
}

CRITIC_SCHEMA = {
    "type": "object",
    "properties": {
        "verdict": {"type": "string", "enum": ["PASS", "FAIL"]},
        "confidence": {"type": "number"},
        "blocking_findings": {"type": "array", "items": {"type": "string"}},
        "notes": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["verdict", "confidence", "blocking_findings"],
}

# Exact shared Rust API contract between Author A (aion-ir) and Author B (codegen + runtime + cli)
SHARED_API = r"""
EXACT PUBLIC API OF `crates/aion-ir` (BOTH authors MUST adhere to these exact types & signatures!):

```rust
pub const LANG_EPOCH: u32 = 1;
pub const MAX_AST_DEPTH: usize = 64;
pub const MAX_BYTE_LIT_LEN: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AionDiagnostic {
    pub error_code: String,
    pub node_id: String,
    pub violated_clause_idx: i32,
    pub minimal_counterexample_inputs: serde_json::Value,
    pub suggested_ast_repair_op: String,
}
impl AionDiagnostic {
    pub fn to_json_capped(&self) -> String; // <= 250 UTF-8 bytes!
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeHashes {
    pub contract_hash: String, // 64 lowercase hex BLAKE3(0xA1 || canonical_cbor)
    pub oracle_hash: String,   // 64 lowercase hex BLAKE3(0xA2 || canonical_cbor)
    pub body_hash: String,     // 64 lowercase hex BLAKE3(0xA3 || canonical_cbor)
    pub policy_hash: String,   // 64 lowercase hex BLAKE3(0xA4 || canonical_cbor)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Param { pub name: String, pub ty: Type }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provenance { pub author: String, pub epoch: u32, pub tool: String }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Type {
    U8, U16, U32, U64,
    I8, I16, I32, I64,
    F16, Bf16, F32, F64,
    Bool, Unit,
    Named(String),
    Array { elem: Box<Type>, len: u32 },
    Slice { elem: Box<Type> },
    SliceMut { elem: Box<Type> },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScalarLit {
    U8(u8), U16(u16), U32(u32), U64(u64),
    I8(i8), I16(i16), I32(i32), I64(i64),
    F32Bits(u32), F64Bits(u64),
    Bool(bool),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Expr {
    Unit,
    Ref(String),
    Lit(ScalarLit),
    ByteLit(Vec<u8>),
    ArrayLit { elem: Type, len: u32, elems: Vec<Expr> },
    Call { callee: String, args: Vec<Expr>, ret_type: Option<Type> },
    SliceView { base: Box<Expr>, offset: Box<Expr>, len: Box<Expr>, is_mut: bool, elem_type: Option<Type> },
    ScalarAlu { op: String, ty: Type, args: Vec<Expr>, overflow: Option<String>, rounding: Option<String> },
    If { cond: Box<Expr>, then_branch: Box<Expr>, else_branch: Option<Box<Expr>> },
    Let { name: String, is_mut: bool, ty: Type, val: Box<Expr>, body: Box<Expr> },
    Return(Box<Expr>),
    Seq { stmts: Vec<Expr>, tail: Option<Box<Expr>> },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FnNode {
    pub lang_epoch: u32,
    pub id: String,
    pub intent: String,
    pub provenance: Provenance,
    pub effects: Vec<String>, // sorted, unique, "pure" exclusive
    pub fp: String,           // "strict" | "reassociative"
    pub inputs: Vec<Param>,
    pub output: Param,
    pub body: Expr,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternCppNode {
    pub lang_epoch: u32,
    pub id: String,
    pub intent: String,
    pub provenance: Provenance,
    pub effects: Vec<String>, // must contain "ffi.external"
    pub abi: String,          // "AionAbiV1"
    pub lib_id: String,
    pub semver: String,
    pub symbol: String,
    pub trampoline: String,   // "noexcept_catch_status"
    pub mxcsr_guard: bool,
    pub vzeroupper: bool,
    pub inputs: Vec<Param>,
    pub output: Param,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TopNode {
    Fn(FnNode),
    ExternCpp(ExternCppNode),
}
impl TopNode {
    pub fn id(&self) -> &str;
    pub fn effects(&self) -> &[String];
}

pub fn parse_aion_module(src: &str) -> Result<Vec<TopNode>, AionDiagnostic>;
pub fn format_aion_node(node: &TopNode) -> String;     // C1t_cc canonical pretty-printed, trailing LF
pub fn format_aion_module(nodes: &[TopNode]) -> String; // nodes joined with "\n", trailing LF
pub fn compute_node_hashes(node: &TopNode) -> NodeHashes; // RFC 8949 canonical CBOR + BLAKE3-256 (0xA1..0xA4)
pub fn encode_b2_obj(node: &TopNode) -> serde_json::Value; // B2-obj compact JSON object (k:"Fn" / "Ext", li/df/mx)
pub fn verify_effect_lattice(nodes: &[TopNode]) -> Result<(), AionDiagnostic>; // caller effects >= callee effects
pub fn verify_specialist_lock(before: &TopNode, after: &TopNode) -> Result<(), AionDiagnostic>; // locks 0xA1 & 0xA2
```

Notice: `aion-ir` uses pure Rust + `blake3` + `serde` + `serde_json` (implement a clean, exact ~120-line RFC 8949 §4.2 deterministic CBOR encoder in `crates/aion-ir/src/cbor.rs` with zero extra crate deps!).
`C1t_cc` syntax supported in `parse_aion_module` (zero significant whitespace, NO tabs `\t`, NO CRLF `\r\n`, balanced `{}`/`[]`/`()`):
```aion
@epoch(1)
@intent("Return Hello, world! as 13 UTF-8 bytes")
@provenance(human,1,aion.init)
@effects(pure)
@fp(strict)
fn demo.hello_world()->out:Array<u8,13>{
  b"Hello, world!\n"
}

@epoch(1)
@intent("Write UTF-8 byte slice to stdout via C ABI")
@provenance(architect,1,aion.init)
@effects(ffi.external)
extern "AionAbiV1" lib(aion_std_io,"^1.0.0") sym("aion_write_stdout") trampoline(noexcept_catch_status) fn io.write_stdout(msg:Slice<u8>)->rc:i32;

@epoch(1)
@intent("Print Hello, world! via explicit ffi.external")
@provenance(human,1,aion.init)
@effects(ffi.external)
@fp(strict)
fn demo.main()->rc:i32{
  let msg:Array<u8,14>=demo.hello_world();
  let view:Slice<u8>=slice(msg,u32(0),u32(14),mut=false):u8;
  return io.write_stdout(view);
}
```
Notice how clean!
- Allow optional whitespace/newlines between tokens (zero significant whitespace!), ban tabs `\t` and CRLF `\r\n`, ban BOM.
- Allow `//` line comments in non-canonical input (stripped by lexer) and emit zero comments in `format_aion_node`.
- `ByteLit`: `b"..."` supporting `\"`, `\\`, `\n`, `\r`, `\t`, `\xhh` (lowercase hex); reject `\x0a`, `\x0d`, `\x09`, `\x41`, raw newline, and >4096 decoded bytes.
- Support `let [mut] x:T=expr;`, `return expr;`, `if(cond){...}else{...}`, `slice(base,offset,len,mut=false|true)[:T]`, `callee(args...)`, `alu::op<T>(args...)[rounding=rn,overflow=trap]`, `Array<T,N>[e,...]`, `u8(72)`, `u32(14)`, `f32(0.0)`, `true`, `false`, `unit`, identifiers (dotted `demo.hello_world`), and `b"..."`.
- Check `format_aion_module(&parse_aion_module(src).unwrap())` round-trips idempotently (`format(parse(x)) == x`)!
- Check `extern` defaults: `mxcsr_guard: true`, `vzeroupper: true`, both hashed in `0xA1` (`contract_hash`).
- Keep code crystal clear, well-tested, zero `unsafe` in `aion-ir`!
"""


def _export_and_remove(wt: Path, patch_path: Path) -> dict:
    subprocess.run(["git", "-C", str(wt), "add", "-N", "."], check=True, shell=False)
    diff = subprocess.run(
        ["git", "-C", str(wt), "diff", "--binary", "HEAD"],
        capture_output=True,
        check=True,
        shell=False,
    ).stdout
    patch_path.write_bytes(diff)
    pf = check_patch_file(patch_path, wt, phase="phase_b", allow_contract_change=False)
    return pf


async def main_workflow(scope):
    WORKTREES_ROOT.mkdir(parents=True, exist_ok=True)
    BUILD_ROOT.mkdir(parents=True, exist_ok=True)
    PATCH_DIR.mkdir(parents=True, exist_ok=True)

    authors = [
        (
            "wave1_ir",
            PATCH_DIR / "wave1_ir.patch",
            "Author A (aion-ir)",
            lambda wt: (
                f"You are Author A implementing `crates/aion-ir` strictly inside worktree `{wt}`.\n"
                f"OWN ONLY: `{wt}/crates/aion-ir/src/**` (do NOT edit any other crate or `docs/`!).\n"
                f"HARD RULES:\n"
                f"- NEVER run `cargo build`, `cargo test`, `rustc`, `clang++`, or any build tool inside `{wt}`!\n"
                f"- Include `// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception` at top of every `.rs` file.\n"
                f"- Zero `unsafe`, zero symlinks, zero hardlinks, zero external crates beyond `blake3`, `serde`, `serde_json`.\n"
                f"- Carefully double-check ALL Rust 2024 syntax, borrows, lifetimes, imports, and `#[cfg(test)]` tests mentally so it compiles cleanly on the FIRST wave build!\n\n"
                f"Modules to write:\n"
                f"- `crates/aion-ir/src/lib.rs` (exports public API below)\n"
                f"- `crates/aion-ir/src/cbor.rs` (exact RFC 8949 §4.2 deterministic CBOR encoder: definite headers, shortest ints, map keys sorted by encoded byte length then lexicographical bytes)\n"
                f"- `crates/aion-ir/src/parser.rs` (zero-significant-whitespace lexer/parser for `C1t_cc` `.aion`, banning tabs/CRLF/BOM, enforcing `ByteLit` canonical escapes & `MAX_AST_DEPTH=64`)\n"
                f"- `crates/aion-ir/src/format.rs` (`C1t_cc` canonical formatter with 1 attr/line, 1 stmt/line, 2-space indent, zero tabs, LF ending, idempotent `format(parse(x)) == x`)\n"
                f"- `crates/aion-ir/src/hash.rs` (4-way `BLAKE3-256` split hashing `0xA1..0xA4`, `encode_b2_obj` using `k:\"Fn\"`/`\"Ext\"`, `li`, `mx`, `verify_effect_lattice`, `verify_specialist_lock`)\n"
                f"- Comprehensive `#[cfg(test)]` tests inside `lib.rs` covering: Hello World parse+format idempotency, tab/CRLF rejection, `ByteLit` escape rejections, `0xA1..0xA4` stability when `intent` changes, anti-spec-tampering rejection when `effects`/`inputs`/`mxcsr_guard` changes, effect-lattice rejection when `pure` calls `ffi.external`, `B2-obj` compact keys, and `AionDiagnostic::to_json_capped` <= 250 bytes.\n\n"
                f"{SHARED_API}\n"
                f"Always call your `finish` tool."
            ),
        ),
        (
            "wave1_codegen",
            PATCH_DIR / "wave1_codegen.patch",
            "Author B (codegen + runtime + cli)",
            lambda wt: (
                f"You are Author B implementing `crates/aion-codegen-cpu`, `crates/aion-runtime`, `crates/aion-mcp/src/main.rs`, and `examples/hello_world.aion` strictly inside worktree `{wt}`.\n"
                f"OWN ONLY: `{wt}/crates/aion-codegen-cpu/src/**`, `{wt}/crates/aion-runtime/src/**`, `{wt}/crates/aion-runtime/c/**`, `{wt}/crates/aion-mcp/src/**`, `{wt}/examples/**` (do NOT touch `crates/aion-ir` or `docs/`!).\n"
                f"HARD RULES:\n"
                f"- NEVER run `cargo build`, `cargo test`, `rustc`, `clang++`, or any build tool inside `{wt}`!\n"
                f"- Include `// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception` at top of every `.rs`, `.c`, `.h` file.\n"
                f"- Zero symlinks, zero hardlinks, zero external crates beyond `aion-ir`, `blake3`, `serde`, `serde_json`.\n"
                f"- Carefully double-check ALL Rust 2024 & C23/C++23 syntax, headers, types, and imports mentally so it compiles cleanly with `-Wall -Wextra -Werror` on the FIRST wave build!\n\n"
                f"Deliverables:\n"
                f"1. `crates/aion-runtime/c/aion_std_io.h` & `aion_std_io.c`: clean `extern \"C\"` `AionAbiV1` header defining `AionSliceU8 {{ const uint8_t* ptr; size_t len; }}` and `int32_t aion_write_stdout(AionSliceU8 msg)` writing to `STDOUT_FILENO` via `fwrite(..., stdout)` + `fflush(stdout)` returning `0` on success or `-1` on error (zero STL, zero exceptions).\n"
                f"2. `crates/aion-runtime/src/lib.rs`: exports `pub const AION_ABI_V1_VERSION: u32 = 0x0001_0000;`, `pub fn runtime_c_source() -> &'static str` (using `include_str!(\"../c/aion_std_io.c\")`), and `pub fn runtime_h_source() -> &'static str` (`include_str!(\"../c/aion_std_io.h\")`).\n"
                f"3. `crates/aion-codegen-cpu/src/lib.rs`:\n"
                f"   - `pub fn emit_cpp23(nodes: &[TopNode], source_name: &str) -> Result<String, AionDiagnostic>`:\n"
                f"     - Generates clean, readable, `#line`-annotated C++23 (`<array>`, `<cstdint>`, `<cstddef>`, `<cmath>`, `<algorithm>`, `\"aion_std_io.h\"`).\n"
                f"     - Maps dotted IDs `demo.hello_world` -> deterministic valid C++ identifier `aion_fn_demo__hello_world`.\n"
                f"     - Emits `extern \"C\"` decls for `ExternCppNode` (matching `symbol`), wraps calls in `noexcept` call site (note: emit `noexcept` safely on C++ wrapper functions).\n"
                f"     - Emits `ByteLit` -> `std::array<std::uint8_t, N>{{...}}`, `ArrayLit`, `SliceView` -> `AionSliceU8{{base.data() + off, len}}` (or `base.ptr + off`), `Let`, `If`, `Call`, `ScalarAlu` (basic `add`, `sub`, `mul`, `fma`, `flt`, `fle`, `fgt`, `fge`, `eq`, `ne`, `lt_s`, `lt_u`), `Return` lowered via **single-exit `do {{ ... break; }} while (false);`**, and a `int main()` shim calling `aion_fn_demo__main()` if a `demo.main` node exists.\n"
                f"     - Note: in C++23, `return` inside `do {{ ... }} while (false);` sets `__ret` and executes `break;`, returning `__ret` at the single exit point (never use `goto` past initialization!).\n"
                f"   - `pub fn build_native_executable(nodes: &[TopNode], source_name: &str, out_exe: &std::path::Path, work_dir: &std::path::Path) -> Result<std::path::PathBuf, String>`:\n"
                f"     - Writes `aion_std_io.h`, `aion_std_io.c`, and `generated.cpp` into `work_dir`.\n"
                f"     - Compiles `aion_std_io.c` with `clang -std=c17 -O2 -c`, `generated.cpp` with `clang++ -std=c++23 -O2 -c`, and links with `clang++ -fuse-ld=mold -o <out_exe>` (`shell=False` / `std::process::Command::arg`, checked exit codes!).\n"
                f"   - `#[cfg(test)]` unit test verifying `emit_cpp23` contains `#line`, `aion_write_stdout`, `std::array<std::uint8_t, 14>`, and `do {{` single-exit pattern.\n"
                f"4. `crates/aion-mcp/src/main.rs`: clean CLI with zero extra crates:\n"
                f"   - `aion fmt <file.aion>` (parses + prints canonical `C1t_cc`)\n"
                f"   - `aion hash <file.aion>` (prints JSON array of `{{id, contract_hash, oracle_hash, body_hash, policy_hash}}`)\n"
                f"   - `aion b2 <file.aion>` (prints `B2-obj` compact JSON lines)\n"
                f"   - `aion view <file.aion> --lang=cpp23` (prints `#line`-annotated C++23)\n"
                f"   - `aion build <file.aion> -o <exe>` (runs `verify_effect_lattice`, emits C++23, compiles & links via `clang++ 23` + `mold` in `/opt/aion-build/gen`)\n"
                f"5. `examples/hello_world.aion`: clean `C1t_cc` 3-node Hello World (`demo.hello_world` returning `b\"Hello, world!\\n\"` as `Array<u8,14>`, `io.write_stdout` `ExternCppNode`, `demo.main` calling both with explicit `effects(ffi.external)`).\n\n"
                f"{SHARED_API}\n"
                f"Always call your `finish` tool."
            ),
        ),
    ]

    async def _run_author(item):
        name, patch_path, role, prompt_fn = item
        wt = WORKTREES_ROOT / name
        if wt.exists():
            subprocess.run(["git", "-C", str(REPO_ROOT), "worktree", "remove", "--force", str(wt)], shell=False)
        subprocess.run(["git", "-C", str(REPO_ROOT), "worktree", "add", "--detach", str(wt), "HEAD"], check=True, shell=False)
        try:
            res = await agent(prompt_fn(wt), schema=AUTHOR_SCHEMA, role=role, type_name="self", model="inherit")
            pf = _export_and_remove(wt, patch_path)
            return {"name": name, "patch": str(patch_path), "preflight": pf, "summary": res}
        finally:
            subprocess.run(["git", "-C", str(REPO_ROOT), "worktree", "remove", "--force", str(wt)], shell=False)

    phase("Parallel Worktree Authors (aion-ir + codegen/runtime/cli)")
    authored = await parallel(authors, _run_author)
    for a in authored:
        log(f"[{a['name']}] preflight ok={a['preflight']['ok']} files={a['preflight']['touched_files']} errs={a['preflight']['errors']}")
        if not a["preflight"]["ok"]:
            return {"ok": False, "stage": "preflight", "authored": authored}

    phase("Parallel Read-Only Post-Impl Diff Critics")
    reviews = await parallel(
        authored,
        lambda a: agent(
            f"Read-only Post-Impl Diff Critic for `{a['name']}`.\n"
            f"Inspect patch `{a['patch']}` against the shared `aion-ir` API contract, Rust 2024 rules, C++23 `-Wall -Wextra -Werror`, "
            f"`RFC-011` (`C1t_cc`, `ByteLit`, `0xA1..0xA4`, `B2-obj`, single-exit `do/break`, zero `unsafe` in `aion-ir`, zero `goto` past init, "
            f"no symlinks/hardlinks, SPDX headers, Contract 9 `<=250 B` diags, Contract 11 `AionAbiV1` clean C header).\n"
            f"Check for compile errors, borrow issues, missing imports, or type mismatches between Author A & Author B!\n"
            f"Return PASS if sound and ready to wave-build (confidence >= 0.85). Always call `finish`.",
            schema=CRITIC_SCHEMA,
            role=f"Diff Critic {a['name']}",
            type_name="research",
            model="inherit",
        ),
    )
    for a, r in zip(authored, reviews):
        log(f"[Critic {a['name']}] {r['verdict']} (conf={r['confidence']:.2f}, blockers={len(r['blocking_findings'])})")

    phase("Sequential --no-ff Merges")
    merged = []
    for a in authored:
        branch = f"feat/{a['name']}"
        subprocess.run(["git", "-C", str(REPO_ROOT), "branch", "-D", branch], capture_output=True, shell=False)
        subprocess.run(["git", "-C", str(REPO_ROOT), "checkout", "-b", branch], check=True, shell=False)
        subprocess.run(["git", "-C", str(REPO_ROOT), "apply", "--3way", a["patch"]], check=True, shell=False)
        subprocess.run(["git", "-C", str(REPO_ROOT), "add", "-A"], check=True, shell=False)
        subprocess.run(["git", "-C", str(REPO_ROOT), "commit", "-m", f"feat(wave1): implement {a['name']}"], check=True, shell=False)
        subprocess.run(["git", "-C", str(REPO_ROOT), "checkout", "main"], check=True, shell=False)
        subprocess.run(["git", "-C", str(REPO_ROOT), "merge", "--no-ff", branch, "-m", f"merge(wave1): integrate {a['name']}"], check=True, shell=False)
        sha = subprocess.run(["git", "-C", str(REPO_ROOT), "rev-parse", "--short", "HEAD"], capture_output=True, text=True, check=True, shell=False).stdout.strip()
        merged.append({"name": a["name"], "sha": sha})

    phase("Single Coordinated Wave Build & Native Hello World Execution")
    env = os.environ.copy()
    env["CARGO_TARGET_DIR"] = str(BUILD_ROOT / "cargo")
    env["SCCACHE_DIR"] = "/opt/sccache"
    env["RUSTC_WRAPPER"] = "/usr/local/cargo/bin/sccache"
    env["CCACHE_DIR"] = "/opt/ccache"
    env["AION_CUDA_TEST_MEM_CAP_MB"] = "1536"

    steps = []
    exe_out = BUILD_ROOT / "hello_world"
    cmds = [
        ("cargo_test", ["cargo", "test", "--workspace"]),
        ("aion_fmt", ["cargo", "run", "--bin", "aion", "--", "fmt", "examples/hello_world.aion"]),
        ("aion_hash", ["cargo", "run", "--bin", "aion", "--", "hash", "examples/hello_world.aion"]),
        ("aion_b2", ["cargo", "run", "--bin", "aion", "--", "b2", "examples/hello_world.aion"]),
        ("aion_view_cpp23", ["cargo", "run", "--bin", "aion", "--", "view", "examples/hello_world.aion", "--lang=cpp23"]),
        ("aion_build_hello", ["cargo", "run", "--bin", "aion", "--", "build", "examples/hello_world.aion", "-o", str(exe_out)]),
        ("run_hello_world", [str(exe_out)]),
    ]
    all_ok = True
    for sname, cmd in cmds:
        p = subprocess.run(cmd, cwd=str(REPO_ROOT), env=env, capture_output=True, text=True, shell=False)
        steps.append({"step": sname, "rc": p.returncode, "stdout": p.stdout[:2500], "stderr": p.stderr[-2000:]})
        log(f"[{sname}] rc={p.returncode}")
        if p.returncode != 0:
            all_ok = False
            break

    return {
        "ok": all_ok,
        "merged": merged,
        "reviews": reviews,
        "steps": steps,
        "tokens_used": tokens_used(scope),
    }


try:
    result = await with_budget(main_workflow, max_seconds=1800, max_agents=10)
except BudgetExceeded as exc:
    log("Budget exceeded:", exc)
    result = {"budget_exceeded": str(exc)}

print(json.dumps(result, indent=2))
