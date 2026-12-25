#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Macro-Phase B Wave 2 `run_workflow`:
Expand the AION vertical slice with:
  - Author A (`crates/aion-ir`): Struct, Enum, Match, ForRange, bounded While,
    Break, Continue, Assert, Unreachable, SetMut, IndexGet, FnNode contracts
    (@requires/@ensures/@oracle/@max_depth), expanded ScalarAlu, CFG definite
    return & hygiene checks, 4-way BLAKE3 hashing updates.
  - Author B (`crates/aion-codegen-cpu` + `crates/aion-runtime`): Tier-gated
    C++23 emission (aion_rt_helpers.hpp split, clean casts, overflow=trap,
    negative INT*_C fix, __returning flag, ExternCpp guards, Contract 9 stderr
    normalizer) + Dual Rust 2024 backend (`emit_rust`).
  - Author C (`crates/aion-verify` + `crates/aion-mcp`): Shadow rustc ownership
    checker, compositional ESBMC 8.9.0 verifier (`--bitwuzla --floatbv
    --overflow-check --unsigned-overflow-check`), Tier-2 ASan/UBSan 100k fuzz
    fallback, BLAKE3 receipt cache, transitive `tier_ceil`, CLI `verify`/
    `view --lang=rust`/`build --verify --opt --march`, and
    `examples/wave2_kernels.aion`.

Discipline:
  - 3 parallel authors in isolated ext4 worktrees (`/opt/aion-worktrees/wave2_*`)
  - ZERO builds (`cargo`, `clang++`, `rustc`, `esbmc`, `nvcc`) inside worktrees!
  - Stateless `preflight_patch.py` + parallel read-only Post-Impl Diff Critics
  - Sequential `--no-ff` merges onto `main`
  - ONE coordinated wave build, unit test, live verify & benchmark pass in `/opt/aion-build`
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

SHARED_WAVE2_API = r"""
EXACT SHARED RUST 2024 API CONTRACT FOR WAVE 2 (ALL 3 AUTHORS MUST MATCH 100% VERBATIM!):

=== `crates/aion-ir` (keep ALL existing Wave 1 exports & backward-compat!) ===
Constants:
  pub const LANG_EPOCH: u32 = 1;
  pub const MAX_AST_DEPTH: usize = 64;
  pub const MAX_BYTE_LIT_LEN: usize = 4096;
  pub const MAX_ITERS_CAP: u32 = 65_536;
  pub const MAX_UNROLL_CAP: u32 = 16;
  pub const MAX_DEPTH_CAP: u32 = 32;
  pub const WHILE_FUEL_CAP: u32 = 16_777_216;

Existing `AionDiagnostic`, `NodeHashes`, `Param`, `Provenance`, `Type`, `ScalarLit` stay unchanged
(you may add `#[derive(...)]` or helper methods, do NOT remove/rename existing fields or variants).

New types in `crates/aion-ir` (re-exported at crate root `pub use ...`):
```rust
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Pattern {
    Wild,
    Bind(String),
    Lit(ScalarLit),
    Enum { enum_id: String, variant: String, payload: Option<Box<Pattern>> },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatchArm {
    pub pat: Pattern,
    pub body: Expr,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructDecl {
    pub lang_epoch: u32,
    pub id: String,
    pub intent: String,
    pub provenance: Provenance,
    pub effects: Vec<String>, // always ["pure"]
    pub align: u32,           // power of 2 in 1..=4096
    pub fields: Vec<Param>,   // non-empty, unique names
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnumVariant {
    pub name: String,
    pub tag: i64,
    pub payload: Option<Type>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnumDecl {
    pub lang_epoch: u32,
    pub id: String,
    pub intent: String,
    pub provenance: Provenance,
    pub effects: Vec<String>, // always ["pure"]
    pub tag_type: Type,       // IntType only
    pub exhaustive: bool,     // default true
    pub variants: Vec<EnumVariant>,
}
```

New variants added to `Expr` (keep ALL 10 existing Wave 1 variants verbatim!):
```rust
    StructLit { struct_id: String, fields: Vec<(String, Expr)> },
    Field { base: Box<Expr>, name: String },
    EnumLit { enum_id: String, variant: String, payload: Option<Box<Expr>> },
    Match { scrutinee: Box<Expr>, arms: Vec<MatchArm> },
    IndexGet { base: Box<Expr>, index: Box<Expr>, elem_type: Type },
    SetMut {
        target: String,
        field: Option<String>,
        index: Option<Box<Expr>>,
        val: Box<Expr>,
        body: Box<Expr>,
    },
    ForRange {
        var: String,
        ty: Type,
        start: Box<Expr>,
        end: Box<Expr>,
        step: Option<Box<Expr>>,
        unroll: Option<u32>,
        invariant: Option<Box<Expr>>,
        decreases: Option<Box<Expr>>,
        body: Box<Expr>,
    },
    While {
        max_iters: u32,
        invariant: Option<Box<Expr>>,
        decreases: Box<Expr>,
        cond: Box<Expr>,
        body: Box<Expr>,
    },
    Break,
    Continue,
    Assert(Box<Expr>),
    Unreachable,
```
(Note on `SetMut`: `body` is the continuation expression, matching `Let`'s scoping style; inside a `Seq`, parser may use `Expr::Unit` as `body` or nest into the remaining statements — emitters MUST handle BOTH cleanly!)

New fields on `FnNode` (keep all existing fields with exact names!):
```rust
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FnNode {
    pub lang_epoch: u32,
    pub id: String,
    pub intent: String,
    pub provenance: Provenance,
    pub effects: Vec<String>,
    pub fp: String,
    pub max_depth: Option<u32>,          // @max_depth(1..=32), hashed in 0xA1 as "md" when Some
    pub inputs: Vec<Param>,
    pub output: Param,
    pub requires: Vec<Expr>,             // @requires(expr), hashed in 0xA1 when non-empty
    pub ensures: Vec<Expr>,              // @ensures(expr), hashed in 0xA1 when non-empty
    pub scalar_oracle: Option<Expr>,     // @oracle{expr}, hashed in 0xA2 when Some
    pub body: Expr,
}
```
(CRITICAL: Preserve exact Wave 1 `demo.hello_world` `policy_hash` (`0xA4`) = `c253a8753412bf2db76d99a23fa45d39ca94d3d3f0432aadf7fd896c61ea8975` and `contract_hash`/`oracle_hash`/`body_hash` when `max_depth=None`, `requires=[]`, `ensures=[]`, `scalar_oracle=None`! Do NOT include empty optional fields in CBOR maps!)

New variants on `TopNode` (keep `Fn` and `ExternCpp` verbatim!):
```rust
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TopNode {
    Fn(FnNode),
    ExternCpp(ExternCppNode),
    Struct(StructDecl),
    Enum(EnumDecl),
}
```
`TopNode::id(&self)` and `TopNode::effects(&self)` cover all 4 variants.

Also keep `parse_aion_module`, `format_aion_module`, `format_aion_node`, `compute_node_hashes`, `encode_b2_obj`, `verify_effect_lattice`, `verify_specialist_lock`.

=== `crates/aion-codegen-cpu` ===
```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CodegenTier {
    Tier1SmtProved,     // allows [[assume]], __builtin_unreachable, __restrict, reassociative FMA
    Tier2FuzzSanitized, // ZERO [[assume]], keeps __builtin_trap(), bounds checks, __fuel guard
}

#[derive(Debug, Clone)]
pub struct CodegenOptions {
    pub opt_level: String,             // "O2" or "O3" (default "O2")
    pub march: Option<String>,         // e.g. Some("znver4")
    pub default_tier: CodegenTier,     // default Tier2FuzzSanitized
    pub node_tiers: std::collections::BTreeMap<String, CodegenTier>,
}
impl Default for CodegenOptions { ... }

// Keep existing Wave 1 signatures intact (delegating to *_with_options with defaults):
pub fn emit_cpp23(nodes: &[TopNode], source_name: &str) -> Result<String, AionDiagnostic>;
pub fn build_native_executable(nodes: &[TopNode], source_name: &str, out_exe: &Path, work_dir: &Path) -> Result<PathBuf, String>;

// New Wave 2 signatures:
pub fn emit_cpp23_with_options(nodes: &[TopNode], source_name: &str, opts: &CodegenOptions) -> Result<String, AionDiagnostic>;
pub fn emit_rust(nodes: &[TopNode], source_name: &str, opts: &CodegenOptions) -> Result<String, AionDiagnostic>;
pub fn build_native_executable_with_options(nodes: &[TopNode], source_name: &str, out_exe: &Path, work_dir: &Path, opts: &CodegenOptions) -> Result<PathBuf, String>;
```

=== `crates/aion-verify` (depends ONLY on `aion-ir`, `blake3`, `serde`, `serde_json`!) ===
```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum VerificationTier {
    Tier2FuzzSanitized = 0, // min/safer tier
    Tier1SmtProved = 1,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeReceipt {
    pub node_id: String,
    pub cache_key: String,           // BLAKE3(contract_hash || body_hash || VERIFIER_VERSION)
    pub self_tier: VerificationTier,
    pub tier_ceil: VerificationTier, // min(self_tier, min(callee.tier_ceil))
    pub backend: String,             // "esbmc" | "fuzz_asan" | "skipped_non_fn"
    pub elapsed_ms: u64,
    pub notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleVerifyReport {
    pub passed: bool,
    pub receipts: Vec<NodeReceipt>,
    pub diagnostics: Vec<AionDiagnostic>,
}

#[derive(Debug, Clone)]
pub struct VerifyConfig {
    pub work_dir: std::path::PathBuf,       // e.g. /opt/aion-build/verify
    pub cache_dir: Option<std::path::PathBuf>, // e.g. Some(/opt/aion-build/verify_cache)
    pub esbmc_timeout_ms: u64,              // default 300 (CLI allows overriding for cold runs)
    pub fuzz_runs: u32,                     // default 100_000
    pub run_fuzz_fallback: bool,            // default true
    pub run_shadow_rustc: bool,             // default true
    pub run_esbmc: bool,                    // default true
}
impl Default for VerifyConfig { ... }

pub fn verify_module(nodes: &[TopNode], cfg: &VerifyConfig) -> ModuleVerifyReport;
pub fn verify_shadow_rustc(nodes: &[TopNode], cfg: &VerifyConfig) -> Result<(), Vec<AionDiagnostic>>;
pub fn verify_esbmc_node(node: &FnNode, all_nodes: &[TopNode], cfg: &VerifyConfig) -> Result<VerificationTier, Option<AionDiagnostic>>;
// Returns Ok(Tier1SmtProved) on proof, Err(None) on timeout/unknown/unsupported (needs Tier-2 fallback),
// Err(Some(diag)) on real counterexample/contract failure!
pub fn verify_tier2_fuzz_node(node: &FnNode, all_nodes: &[TopNode], cfg: &VerifyConfig) -> Result<(), AionDiagnostic>;
```
"""

C1T_CC_WAVE2_SYNTAX = r"""
CANONICAL `C1t_cc` SURFACE SYNTAX FOR NEW WAVE 2 CONSTRUCTS (idempotent `format(parse(x)) == x`, zero tabs/CRLF):

1. StructDecl:
@epoch(1)
@intent("...")
@provenance(human,1,tool)
@effects(pure)
struct pkg.Vec2 align(8) {
  x: f32,
  y: f32,
}
(Canonical spacing: `struct <id> align(<N>){\n  <f>:<T>,\n}\n` — let formatter be canonical & clean, accept optional whitespace between tokens in parser!)

2. EnumDecl:
@epoch(1)
@intent("...")
@provenance(human,1,tool)
@effects(pure)
enum pkg.State:u8{
  Idle=0,
  Running(u32)=1,
}
(Optional `exhaustive(false)` attribute before `enum` if non-exhaustive.)

3. FnNode optional contract attributes (appear after `@fp(...)`, before `fn ...`):
@max_depth(8)
@requires(alu::ge_s<bool>(x,i32(0)))
@ensures(alu::eq<bool>(out,alu::add<i32>(x,i32(1))[overflow=trap]))
@oracle{alu::add<i32>(x,i32(1))[overflow=trap]}

4. Expressions & statements:
- StructLit: `pkg.Vec2{x:f32(1.0),y:f32(2.0)}`
- Field: `p.x` (postfix `.ident` on any expr)
- EnumLit: `pkg.State::Idle` or `pkg.State::Running(u32(7))`
- IndexGet: `s[i]:f32` (explicit element type suffix `:T` matches `slice(...):T` style and avoids full type inference!)
- Match:
```
match(expr){
  pkg.State::Idle=>{
    return i32(0);
  },
  pkg.State::Running(v)=>v,
  _=>{
    return i32(1);
  },
}
```
  (Patterns: `_`, `x` (bind), `i32(0)`/`u32(1)`/`true`/`false` (lit), `EnumId::Var` or `EnumId::Var(pat)`.)
- SetMut:
  `set x = val;`
  `set p.x = val;`
  `set s[i] = val;`
- ForRange:
```
for i:u32 in u32(0)..n step u32(1) @unroll(4) @invariant(cond) @decreases(dec){
  ...
}
```
  (`step`, `@unroll`, `@invariant`, `@decreases` all optional; `step` forbids `overflow=wrap`!)
- Bounded While:
```
@max_iters(1024)
@invariant(cond)
@decreases(dec)
while(cond){
  ...
}
```
  (`@max_iters` required `1..=65536`, `@decreases` required, `@invariant` optional.)
- `break;`, `continue;`, `assert(expr);`, `unreachable();`
- ScalarAlu ops (existing 12 + new):
  `add`, `sub`, `mul`, `fma`, `div_s`, `div_u`, `rem_s`, `rem_u`,
  `and`, `or`, `xor`, `shl`, `shr_u`, `shr_s`, `neg`, `not`,
  `min`, `max`, `abs`, `sqrt`, `select`, `cast`,
  `eq`, `ne`, `lt_s`, `lt_u`, `le_s`, `le_u`, `gt_s`, `gt_u`, `ge_s`, `ge_u`,
  `flt`, `fle`, `fgt`, `fge`
- SliceView length/indexing: keep existing `slice(base, offset, len, mut=false|true):T`!
- Note on `slice_len` or passing `n:u32` / `n:u64`: `Call` or `Slice` `.len` -> allow `s.len` as `Field { base: s, name: "len" }`! Both emitters emit `s.len` (C++23) and `s.len() as u64` (Rust) cleanly.
- IMPORTANT: Wave 1 tests (`examples/hello_world.aion` and `bench.aion`) MUST parse, format idempotently, hash identically, and run unchanged!
"""


def run_cmd(cmd, cwd=None, env=None, check=True):
    return subprocess.run(cmd, cwd=cwd, env=env, text=True, capture_output=True, check=check)


def create_worktree(name):
    wt = WORKTREES_ROOT / name
    branch = f"feat/{name}"
    if wt.exists():
        run_cmd(["git", "worktree", "remove", "--force", str(wt)], cwd=REPO_ROOT, check=False)
    run_cmd(["git", "branch", "-D", branch], cwd=REPO_ROOT, check=False)
    WORKTREES_ROOT.mkdir(parents=True, exist_ok=True)
    run_cmd(["git", "worktree", "add", "-b", branch, str(wt), "HEAD"], cwd=REPO_ROOT)
    return wt, branch


def export_patch(wt, name):
    PATCH_DIR.mkdir(parents=True, exist_ok=True)
    run_cmd(["git", "add", "-A"], cwd=wt)
    # Double-check zero symlinks in staged diff
    diff = run_cmd(["git", "diff", "--cached", "--binary", "HEAD"], cwd=wt)
    patch_path = PATCH_DIR / f"{name}.patch"
    patch_path.write_text(diff.stdout, encoding="utf-8")
    return patch_path, len(diff.stdout)


def commit_worktree(wt, msg):
    run_cmd(["git", "add", "-A"], cwd=wt)
    st = run_cmd(["git", "status", "--porcelain"], cwd=wt).stdout.strip()
    if not st:
        raise RuntimeError(f"Worktree {wt} produced zero changes!")
    run_cmd(["git", "commit", "-m", msg], cwd=wt)
    return run_cmd(["git", "rev-parse", "HEAD"], cwd=wt).stdout.strip()


def cleanup_worktree(wt):
    run_cmd(["git", "worktree", "remove", "--force", str(wt)], cwd=REPO_ROOT, check=False)


phase("1. Setup Isolated Wave-2 Worktrees")
wt_a, br_a = create_worktree("wave2_ir")
wt_b, br_b = create_worktree("wave2_codegen")
wt_c, br_c = create_worktree("wave2_verify")
log(f"Created worktrees: {wt_a} ({br_a}), {wt_b} ({br_b}), {wt_c} ({br_c})")

AUTHOR_A_PROMPT = f"""You are **Author A (Wave 2 `aion-ir`)** working ONLY inside isolated ext4 worktree `{wt_a}`.

HARD RULES:
- Edit/create ONLY files inside `{wt_a}/crates/aion-ir/`.
- **FORBIDDEN:** Do NOT run `cargo build`, `cargo test`, `cargo check`, `rustc`, `clang++`, `esbmc`, or `nvcc` inside the worktree! (Zero builds in worktrees; wave coordinator compiles everything once after merge.)
- Every source file starts with `// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception`.
- Zero `unsafe`, zero symlinks/hardlinks, zero secrets.
- Write clean, warning-free, idiomatic Rust 2024 code (double-check all imports, lifetimes, trait derives, exhaustive matches, types by careful self-review since you won't run cargo).

{SHARED_WAVE2_API}

{C1T_CC_WAVE2_SYNTAX}

SPECIFIC DELIVERABLES in `{wt_a}/crates/aion-ir/`:
1. `src/lib.rs`: Add constants, `Pattern`, `MatchArm`, `StructDecl`, `EnumVariant`, `EnumDecl`, new `Expr` variants, new `FnNode` fields (`max_depth`, `requires`, `ensures`, `scalar_oracle`), new `TopNode` variants (`Struct`, `Enum`). Preserve ALL existing tests (update `FnNode` struct literals in existing unit tests for the new fields!). Add unit tests for:
   - Struct/Enum/Match/ForRange/While/Break/Continue/Assert/Unreachable/SetMut/IndexGet round-trip `format(parse(x)) == x`
   - `MAX_ITERS_CAP_EXCEEDED`, `MAX_DEPTH_EXCEEDED`, `BREAK_OUTSIDE_LOOP`, `UNINITIALIZED_RETURN`, `SHADOWED_BINDING`, `RESERVED_KEYWORD_BINDING`, `MEM_ARG_MUT_MISSING`, `ForRange` `overflow=wrap` rejection
   - `0xA1`/`0xA2`/`0xA3` hash separation (changing `requires` changes `contract_hash` not `body_hash`; changing `scalar_oracle` changes `oracle_hash` not `contract_hash`; changing `body` changes `body_hash` not `contract_hash`/`oracle_hash`).
2. `src/parser.rs`: Parse all new top-level decls (`struct`, `enum`), `FnNode` attrs (`@max_depth`, `@requires`, `@ensures`, `@oracle`), new exprs/stmts (`StructLit`, `Field` incl. `.len`, `EnumLit`, `Match`, `IndexGet` `s[i]:T`, `SetMut` `set ... = ...;`, `ForRange`, bounded `While`, `break;`, `continue;`, `assert(...);`, `unreachable();`), and expanded `ScalarAlu` ops. Keep iterative `(` unwrapping so `rejects_excessive_ast_depth` stays stack-safe! Validate:
   - `MAX_ITERS_CAP` (1..=65536), `MAX_UNROLL_CAP` (1..=16), `MAX_DEPTH_CAP` (1..=32)
   - `BREAK_OUTSIDE_LOOP` / `CONTINUE_OUTSIDE_LOOP`
   - `RESERVED_KEYWORD_BINDING` (reject user idents starting with `__`)
   - `SHADOWED_BINDING` (reject shadowing live local/param in same fn)
   - `UNINITIALIZED_RETURN` (basic forward definite-return lattice over `FnNode` body)
   - `MEM_ARG_MUT_MISSING` (when `SetMut` targets a param/slice without `mem.arg_mut` effect)
   - Reject `overflow=wrap` inside `ForRange` step
   - Match exhaustiveness check (require `_` or `PatBind` or covering all variants of known `EnumDecl`!).
   - NOTE: For `SetMut`, inside a block `set x = v; rest...` should nest cleanly into `Expr::SetMut {{ ..., body: Box::new(rest) }}` just like `Let`.
3. `src/format.rs`: Canonical idempotent formatter for every new decl, attr, expr, and pattern (zero tabs/CRLF, deterministic 2-space indent, single trailing LF). Preserve EXACT Wave 1 formatting of `examples/hello_world.aion` and `bench.aion`!
4. `src/hash.rs`: Update `compute_node_hashes`, `encode_b2_obj`, `verify_effect_lattice`, and `verify_specialist_lock`:
   - `Struct`/`Enum` hash in `0xA1` (empty `0xA2`/`0xA3`/`0xA4` maps, same pattern as `ExternCpp`!).
   - `FnNode`: include `"md"` (when `max_depth.is_some()`), `"req"` (when `!requires.is_empty()`), `"ens"` (when `!ensures.is_empty()`) in `0xA1`; include `scalar_oracle` in `0xA2` (when `Some`); encode all new `Expr` variants cleanly in `0xA3`. **DO NOT change Wave 1 CBOR output when those optional fields are empty/None!**
   - `encode_b2_obj`: support `Struct` (`"k":"St"`), `Enum` (`"k":"En"`), and new `Expr` tags (`"Rt"`, `"Br"`, `"Co"`, `"Wh"`, `"Fr"`, `"As"`, `"Ur"`, `"X"`, `"Sm"`, `"Ig"`, `"Fd"`, `"Sl"`, `"El"`).
   - Keep `verify_effect_lattice` handling all 4 `TopNode` variants and walking all new `Expr` variants (`Call` inside loops/match/assert/setmut/etc.).

Read the existing files under `{wt_a}/crates/aion-ir/src/` first before editing. Call `finish` when done."""

AUTHOR_B_PROMPT = f"""You are **Author B (Wave 2 `aion-codegen-cpu` + `aion-runtime`)** working ONLY inside isolated ext4 worktree `{wt_b}`.

HARD RULES:
- Edit/create ONLY files inside `{wt_b}/crates/aion-codegen-cpu/` and `{wt_b}/crates/aion-runtime/`.
- **FORBIDDEN:** Do NOT run `cargo build`, `cargo test`, `cargo check`, `rustc`, `clang++`, `esbmc`, or `nvcc` inside the worktree!
- Every source file starts with `// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception`.
- Zero symlinks/hardlinks, zero secrets.
- Write clean, warning-free, idiomatic Rust 2024 code (assume `aion-ir` exposes the exact Wave 2 API below).

{SHARED_WAVE2_API}

SPECIFIC DELIVERABLES:
1. `{wt_b}/crates/aion-runtime/c/aion_rt_helpers.hpp`: Extract the `aion_rt` slice helpers (`AionSlice<T>`, `AionSliceMut<T>`, `slice_const*`, `slice_mut*`, `index_get`/`index_set` with Tier-1/Tier-2 bounds checking, `trap_add`/`trap_sub`/`trap_mul`/`trap_div_s`/`trap_rem_s`/`trap_div_u`/`trap_rem_u`, `mxcsr_guard` & `vzeroupper_guard` inline helpers) cleanly into this header!
2. `{wt_b}/crates/aion-codegen-cpu/src/lib.rs` (may split into `cpp.rs` + `rust_emit.rs` + `lib.rs` for clarity):
   - Export `CodegenTier`, `CodegenOptions`, `emit_cpp23`, `emit_cpp23_with_options`, `emit_rust`, `build_native_executable`, `build_native_executable_with_options`.
   - **Clean C++23 emission:**
     - Only `#include "aion_rt_helpers.hpp"` (and write it into `work_dir` alongside `aion_std_io.{{h,c}}`) when needed, OR keep header tiny — even better: emit a clean `#include "aion_rt_helpers.hpp"` only if the module uses slices/index/trap/extern guards, eliminating 110 lines of inline template clutter on pure-ALU modules!
     - Eliminate redundant `static_cast<T>(static_cast<T>(x))` and `u32 < u32` -> `u64` widening.
     - Fix negative `INT32_C`/`INT64_C` literals (`i32::MIN` -> `(-INT32_C(2147483647) - 1)`, other negatives -> `-INT32_C(abs)`).
     - Emit `Struct`, `Enum` (tagged `struct` with `tag` enum + `union`/fields payload), `StructLit`, `Field` (incl. `.len`), `EnumLit`, `Match` via `if`/`else if`/`else` (**NEVER C++ `switch`** so `break` cannot be hijacked!).
     - Thread `bool __returning = false;` through `ForRange` and `While`; emit `if (__returning) break;` immediately after every loop!
     - Emit `ForRange` (with optional `#pragma clang loop unroll_count(N)`), bounded `While` (Tier-2 includes `uint32_t __fuel = 16777216u; if (__fuel == 0u) __builtin_trap(); --__fuel;`), `Break`, `Continue`, `SetMut`, `IndexGet`.
     - Emit **all** expanded `ScalarAlu` ops cleanly (`div_s`, `div_u`, `rem_s`, `rem_u`, `and`, `or`, `xor`, `shl`, `shr_u`, `shr_s`, `neg`, `not`, `min`, `max`, `abs`, `sqrt`, `select`, `cast`, `eq`, `ne`, `lt_s`, `lt_u`, `le_s`, `le_u`, `gt_s`, `gt_u`, `ge_s`, `ge_u`, `flt`, `fle`, `fgt`, `fge`, `add`, `sub`, `mul`, `fma`). Default `overflow=trap` lowers via `__builtin_{{add,sub,mul}}_overflow` + `__builtin_trap()` and explicit `b==0 || (a==MIN && b==-1)` trap for `div_s`/`rem_s`!
     - **Tier gating:**
       - `Tier1SmtProved`: emit `[[assume(...)]]` for `Assert` and `@requires`, `__builtin_unreachable()` for `Unreachable`, `__restrict` on disjoint `SliceMut` params, and skip redundant bounds checks on `IndexGet`/`SetMut` when safe; pass `-ffp-contract=fast` only when node `fp == "reassociative"` else `-ffp-contract=off`.
       - `Tier2FuzzSanitized`: **ZERO `[[assume]]`**, emit `if (!(cond)) __builtin_trap();` for `Assert`, `__builtin_trap()` for `Unreachable`, runtime bounds checks on `IndexGet`/`SetMut`, and `__fuel` guard in `While`!
     - `ExternCppNode`: wrap calls with `try {{ ... }} catch (...) {{ ... }}` (only when compiling with C++ exceptions? Actually under `-fno-exceptions` or default: use `#if defined(__cpp_exceptions)` guard so it compiles cleanly under BOTH flags!) plus `mxcsr_guard` / `vzeroupper_guard` calls when enabled on `ExternCppNode`.
     - Respect `CodegenOptions.opt_level` (`-O2` / `-O3`) and `CodegenOptions.march` (`-march=<m>`).
     - Normalize `clang`/`clang++` stderr failures into valid Contract 9 `AionDiagnostic::to_json_capped()` JSON (`<= 250 B`)!
   - **Dual Rust 2024 backend (`emit_rust`):**
     - Emit clean, warning-free (`#[allow(dead_code, unused_variables, unused_parens, non_camel_case_types, non_snake_case)]`) Rust 2024 source covering ALL 4 `TopNode` variants and ALL Wave 2 `Expr` variants (`'__exit: {{ ... break '__exit val; }}` single-exit, `wrapping_*` / `checked_*`, `mul_add`, slices `&[T]` / `&mut [T]`, `.len() as u64`, structs, tagged enums, `match`, `for`/`while` with `__fuel`, `debug_assert!`/panic or `unreachable_unchecked` ONLY on Tier-1).
     - Emit `// @node <id>` comments above every top-level item.
   - Add unit tests in `aion-codegen-cpu` covering Tier-1 vs Tier-2 `[[assume]]`/`__builtin_trap()` discipline, negative `INT32_MIN` literal formatting, `match` lowering without `switch`, `emit_rust` output sanity, and `aion_rt_helpers.hpp` omission on pure-ALU modules!

Read `{wt_b}/crates/aion-codegen-cpu/src/lib.rs` and `{wt_b}/crates/aion-runtime/c/` first before editing. Call `finish` when done."""

AUTHOR_C_PROMPT = f"""You are **Author C (Wave 2 `aion-verify` + `aion-mcp` + `examples/wave2_kernels.aion`)** working ONLY inside isolated ext4 worktree `{wt_c}`.

HARD RULES:
- Edit/create ONLY files inside `{wt_c}/crates/aion-verify/`, `{wt_c}/crates/aion-mcp/`, and `{wt_c}/examples/wave2_kernels.aion`.
- **FORBIDDEN:** Do NOT run `cargo build`, `cargo test`, `cargo check`, `rustc`, `clang++`, `esbmc`, or `nvcc` inside the worktree!
- Every source file starts with `// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception`.
- Zero symlinks/hardlinks, zero secrets.
- Write clean, warning-free, idiomatic Rust 2024 code (assume `aion-ir` and `aion-codegen-cpu` expose the exact Wave 2 API below).
- NOTE: `aion-verify/Cargo.toml` depends ONLY on `aion-ir`, `blake3`, `serde`, `serde_json` — do NOT add a dependency on `aion-codegen-cpu`!

{SHARED_WAVE2_API}

SPECIFIC DELIVERABLES:
1. `{wt_c}/crates/aion-verify/src/`:
   - `lib.rs`: Public API (`VerificationTier`, `NodeReceipt`, `ModuleVerifyReport`, `VerifyConfig`, `verify_module`, `verify_shadow_rustc`, `verify_esbmc_node`, `verify_tier2_fuzz_node`).
     - Compute `cache_key = BLAKE3("aion-verify-v2:" || contract_hash || body_hash || VERIFIER_VERSION)`. Persist JSON receipts in `cfg.cache_dir` when set (safe atomic write: tmp + rename).
     - Compute transitive **`tier_ceil = min(self_tier, min(callee.tier_ceil))`** over static `Call` edges (handles cycles conservatively as `Tier2FuzzSanitized`!).
   - `shadow_rustc.rs`: Self-contained Rust 2024 shadow projector covering all 4 `TopNode` variants and all Wave 2 `Expr` variants (`'__exit: {{ ... }}`, disjoint `&mut [T]` borrows, `E0381`/`E0499`/`E0502`/`E0382`). Invokes:
     `prlimit --as=4294967296 rustc --edition=2024 --emit=metadata --crate-type=lib --error-format=json -D unsafe_code -D unused_must_use -o <work_dir>/shadow.rmeta -`
     Parses JSON stderr lines into Contract 9 `AionDiagnostic` (`<= 250 B`).
   - `esbmc.rs`: Emits standalone C17 verification file for a single `FnNode` (plus referenced `Struct`/`Enum`/pure callees):
     - **CRITICAL ESBMC 8.9.0 rule:** Place `__ESBMC_requires(...)`, `__ESBMC_ensures(...)`, and `__ESBMC_assigns(...)` **AT THE TOP OF THE FUNCTION BODY** (NOT between `)` and `{{`!).
     - Use symbolic `nondet_int()`, `nondet_uint()`, `nondet_float()`, etc. inside `void __aion_harness_<id>(void)` calling the target function (`--function __aion_harness_<id>`) — or `--enforce-contract <fn>` when `@requires`/`@ensures` exist! (Keep the generated C super clean: pure scalar/pointer/struct functions with `__ESBMC_assume(req)` + target call + `__ESBMC_assert(ens, "ensures")` inside `__aion_harness_<id>` works reliably in ESBMC 8.9.0 for ALL contract shapes including `out` referencing the return value without tricky `--enforce-contract` return-var syntax!)
     - Invoke with `prlimit --as=8589934592 timeout --kill-after=1 <timeout_secs> esbmc --bitwuzla --floatbv --overflow-check --unsigned-overflow-check --quiet --function __aion_harness_<id> <file.c>`.
     - Interpret exit 0 + `VERIFICATION SUCCESSFUL` -> `Ok(VerificationTier::Tier1SmtProved)`.
     - Interpret `VERIFICATION FAILED` -> `Err(Some(AionDiagnostic))` with extracted minimal counterexample if available.
     - Interpret timeout (`124`/`137`) / solver error / unsupported constructs (slices/extern/loops without full bound) -> `Err(None)` so `verify_module` automatically triggers Tier-2 fuzz fallback!
     - Note: if a `FnNode` has `Slice`/`SliceMut`/`ffi.external`/`While`/`ForRange` with dynamic bounds, return `Err(None)` cleanly (pragmatic fallback to Tier-2) rather than emitting bogus C that errors out.
   - `fuzz.rs`: Tier-2 differential / sanitizer harness generator + runner:
     - Emits standalone C++23 file in `<work_dir>/fuzz_<sanitized>.cpp` compiled with `clang++ -std=c++23 -O2 -fsanitize=address,undefined -fno-sanitize-recover=all -ffp-contract=off` (falls back cleanly without ASan if sandbox blocks LSAN, using `ASAN_OPTIONS=detect_leaks=0`).
     - Runs deterministic `xorshift64` PRNG across `cfg.fuzz_runs` (default `100_000`) inputs **plus** adversarial edge seeds (`0`, `1`, `-1`, `INT32_MIN`, `INT32_MAX`, `UINT32_MAX`, `-0.0f`, `INFINITY`, `-INFINITY`, `NAN`, `1e-38f`, `FLT_MAX`).
     - If `node.scalar_oracle` is present, differentially checks `body == oracle` (bitwise `memcmp` or strict NaN-aware equality).
     - Any non-zero exit / UBSan / ASan failure maps to `Err(AionDiagnostic)` with error code `"TIER2_FUZZ_FAILURE"`.
     - If a `FnNode` has `ffi.external` or complex `Slice` parameters, run a minimal structural/skip check cleanly (note `"skipped_unsupported_fuzz_sig"` in receipt) so it doesn't fail builds unfairly.
   - Add unit tests in `aion-verify` for `tier_ceil` transitive propagation (including cycle handling and Tier-2 contagion!), `cache_key` determinism, ESBMC C harness emission (verifying contracts are inside function body), and shadow Rust emission.

2. `{wt_c}/crates/aion-mcp/src/main.rs`:
   - Keep ALL existing subcommands (`fmt`, `hash`, `b2`, `view`, `build`, `--version`, `--help`) working verbatim!
   - Upgrade `view`: support `--lang=cpp23|rust` and optional `--tier=1|2` (default `2`).
   - Add `verify`: `aion verify <file.aion> [--esbmc-timeout-ms=N] [--no-fuzz] [--no-esbmc] [--no-shadow] [--json]` — runs `aion_verify::verify_module`, prints human summary or JSON report, returns non-zero exit code if `!report.passed`.
   - Upgrade `build`: support `--verify`, `--opt=O2|O3`, `--march=<cpu>`, `--esbmc-timeout-ms=N` — when `--verify` is passed, runs `verify_module` first, maps `receipt.tier_ceil` into `CodegenOptions.node_tiers`, fails cleanly if verification fails, then compiles with `build_native_executable_with_options`!

3. `{wt_c}/examples/wave2_kernels.aion`:
   A clean canonical `C1t_cc` example containing:
   - `math.safe_inc(x:i32)->out:i32` with `@requires(alu::and<bool>(alu::ge_s<bool>(x,i32(0)),alu::lt_s<bool>(x,i32(1000))))`, `@ensures(alu::eq<bool>(out,alu::add<i32>(x,i32(1))[overflow=trap]))`, `@fp(strict)` (provable Tier-1 by ESBMC!)
   - `dsp.step_filter` (exact same 4-stage `f32` `fma` + ReLU + clamp kernel as Wave 1 bench!)
   - `rng.next_mix` (exact same wrapping `u32` LCG kernel as Wave 1 bench!)
   - `vec.dot_f32(a:Slice<f32>,b:Slice<f32>,n:u32)->out:f32` (`ForRange` + `IndexGet` + `fma` accumulation + `SetMut` on local `mut acc:f32`)
   - `array.clamp_scale(dst:SliceMut<f32>,n:u32,scale:f32,hi:f32)->out:u32` (`@effects(mem.arg_mut)`, `ForRange` + `IndexGet` + `SetMut` on `dst[i]`)
   Double-check EVERY syntax token matches the exact `C1T_CC_WAVE2_SYNTAX` above!

Read `{wt_c}/crates/aion-verify/src/lib.rs` and `{wt_c}/crates/aion-mcp/src/main.rs` first before editing. Call `finish` when done."""

phase("2. Parallel Worktree Authoring (3 Isolated Authors — Zero Worktree Builds)")
res_a, res_b, res_c = await parallel(
    [
        ("Author A: aion-ir", AUTHOR_A_PROMPT),
        ("Author B: codegen-cpu + runtime", AUTHOR_B_PROMPT),
        ("Author C: aion-verify + cli + examples", AUTHOR_C_PROMPT),
    ],
    lambda item: agent(item[1], schema=AUTHOR_SCHEMA, role=item[0], model="inherit"),
)
log("Author A:", json.dumps(res_a))
log("Author B:", json.dumps(res_b))
log("Author C:", json.dumps(res_c))

phase("3. Export Patches & Stateless Preflight Checks")
p_a, len_a = export_patch(wt_a, "wave2_ir")
p_b, len_b = export_patch(wt_b, "wave2_codegen")
p_c, len_c = export_patch(wt_c, "wave2_verify")
log(f"Patches: ir={len_a}B, codegen={len_b}B, verify={len_c}B")

for label, ppath, wt in [("wave2_ir", p_a, wt_a), ("wave2_codegen", p_b, wt_b), ("wave2_verify", p_c, wt_c)]:
    pf = check_patch_file(ppath, wt, phase="phase_b", allow_contract_change=False)
    log(f"Preflight {label}: {json.dumps(pf)}")
    if not pf.get("ok", True):
        raise RuntimeError(f"Preflight failed for {label}: {pf}")

phase("4. Parallel Read-Only Post-Impl Diff Critics (Research Agents)")
CRITIC_TMPL = """You are a **Post-Impl Diff Critic** auditing patch `{patch}` for Wave 2 (`{scope}`).
Read the patch file `{patch}` directly (it contains the complete diff). DO NOT edit any files or run builds!
Check strictly for:
1. API compatibility with `SHARED_WAVE2_API` (`aion-ir` structs/variants/fn signatures, `aion-codegen-cpu` `CodegenTier`/`CodegenOptions`/`emit_rust`, `aion-verify` `VerificationTier`/`verify_module`).
2. Soundness invariants: ZERO `[[assume]]` or `__builtin_unreachable()` in Tier-2; `overflow=trap` avoids C++ UB; `match` uses `if`/`else` (never C++ `switch`); `ForRange` forbids `overflow=wrap`; ESBMC contracts placed inside function body; zero `unsafe` in `aion-ir` or emitted shadow Rust.
3. Likely Rust 2024 compile errors (missing imports, wrong field names, type mismatches, non-exhaustive matches, borrow errors, broken existing Wave 1 tests).
4. Zero symlinks/secrets/hardcoded tokens.

Return JSON matching `CRITIC_SCHEMA`. Put ONLY genuine bugs/compile-breakers in `blocking_findings`. Always call `finish`."""

c_a, c_b, c_c = await parallel(
    [
        ("Critic: wave2_ir", p_a, "crates/aion-ir"),
        ("Critic: wave2_codegen", p_b, "crates/aion-codegen-cpu + crates/aion-runtime"),
        ("Critic: wave2_verify", p_c, "crates/aion-verify + crates/aion-mcp + examples"),
    ],
    lambda item: agent(
        CRITIC_TMPL.format(patch=item[1], scope=item[2]),
        schema=CRITIC_SCHEMA,
        role=item[0],
        type_name="research",
        model="inherit",
    ),
)
log("Critic A:", json.dumps(c_a))
log("Critic B:", json.dumps(c_b))
log("Critic C:", json.dumps(c_c))

phase("5. Commit & Sequential --no-ff Merge onto main")
sha_a = commit_worktree(wt_a, "feat(aion-ir): Wave 2 Struct, Enum, Match, loops, contracts & hygiene checks")
sha_b = commit_worktree(wt_b, "feat(aion-codegen-cpu): Wave 2 tier-gated C++23, runtime header split & dual Rust backend")
sha_c = commit_worktree(wt_c, "feat(aion-verify,aion-mcp): Wave 2 shadow rustc, ESBMC, Tier-2 fuzz, CLI & examples")
log(f"Committed worktrees: {sha_a[:7]}, {sha_b[:7]}, {sha_c[:7]}")

for br, msg in [
    (br_a, "merge(wave2): crates/aion-ir (structs, enums, match, loops, contracts)"),
    (br_b, "merge(wave2): crates/aion-codegen-cpu + aion-runtime (dual C++23/Rust, tier gating)"),
    (br_c, "merge(wave2): crates/aion-verify + aion-mcp + examples/wave2_kernels.aion"),
]:
    r = run_cmd(["git", "merge", "--no-ff", "-m", msg, br], cwd=REPO_ROOT, check=False)
    if r.returncode != 0:
        raise RuntimeError(f"Merge failed for {br}: {r.stdout}\n{r.stderr}")
    log(f"Merged {br}: {r.stdout.strip().splitlines()[-1] if r.stdout.strip() else 'ok'}")

for wt in (wt_a, wt_b, wt_c):
    cleanup_worktree(wt)

main_sha = run_cmd(["git", "rev-parse", "--short", "HEAD"], cwd=REPO_ROOT).stdout.strip()
log(f"Main now at {main_sha}; worktrees removed cleanly.")

phase("6. Single Coordinated Wave Build, Tests & Live Verification")
env = os.environ.copy()
env["CARGO_TARGET_DIR"] = str(BUILD_ROOT / "cargo")
env["SCCACHE_DIR"] = "/opt/sccache"
env["RUSTC_WRAPPER"] = "/usr/local/cargo/bin/sccache"
env["CCACHE_DIR"] = "/opt/ccache"
env["AION_CUDA_TEST_MEM_CAP_MB"] = "1536"

steps = []
hello_out = BUILD_ROOT / "hello_world_w2"
cmds = [
    ("cargo_test", ["cargo", "test", "--workspace"]),
    ("hello_fmt", ["cargo", "run", "--bin", "aion", "--", "fmt", "examples/hello_world.aion"]),
    ("hello_hash", ["cargo", "run", "--bin", "aion", "--", "hash", "examples/hello_world.aion"]),
    ("hello_build", ["cargo", "run", "--bin", "aion", "--", "build", "examples/hello_world.aion", "-o", str(hello_out)]),
    ("hello_run", [str(hello_out)]),
    ("w2_fmt", ["cargo", "run", "--bin", "aion", "--", "fmt", "examples/wave2_kernels.aion"]),
    ("w2_view_cpp23", ["cargo", "run", "--bin", "aion", "--", "view", "examples/wave2_kernels.aion", "--lang=cpp23", "--tier=2"]),
    ("w2_view_rust", ["cargo", "run", "--bin", "aion", "--", "view", "examples/wave2_kernels.aion", "--lang=rust", "--tier=2"]),
    ("w2_verify", ["cargo", "run", "--bin", "aion", "--", "verify", "examples/wave2_kernels.aion", "--esbmc-timeout-ms=5000", "--json"]),
]
all_ok = True
for sname, cmd in cmds:
    p = subprocess.run(cmd, cwd=str(REPO_ROOT), env=env, capture_output=True, text=True, shell=False)
    steps.append({"step": sname, "rc": p.returncode, "stdout": p.stdout[:2500], "stderr": p.stderr[-2500:]})
    log(f"[{sname}] rc={p.returncode}")
    if p.returncode != 0:
        all_ok = False
        break

print(json.dumps({
    "ok": all_ok,
    "main_sha": main_sha,
    "critic_verdicts": {"ir": c_a["verdict"], "codegen": c_b["verdict"], "verify": c_c["verdict"]},
    "blocking": {"ir": c_a["blocking_findings"], "codegen": c_b["blocking_findings"], "verify": c_c["blocking_findings"]},
    "steps": steps,
}, indent=2))
