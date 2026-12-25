#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Scientific A/B AI-Agent Reliability Benchmark: AION vs Rust vs C++23.

Spawns 12 fresh isolated agents (4 tricky systems tasks x 3 languages) using
`model="inherit"`. Each agent returns ONLY source code via `finish` (zero tool
peeking / cheating). The workflow script runs deterministic compiler/verifier
harnesses externally and measures:
  - first_pass (bool)
  - final_pass (bool, up to 2 repair rounds)
  - repair_rounds (0..=2)
  - total_tokens & output_tokens (exact from tokens_used)
  - diag_bytes fed back on failures
"""

import json
import os
import subprocess
import tempfile
from pathlib import Path

AION_BIN = "/opt/aion-build/cargo/debug/aion"
RUNTIME_INC = "/workspace/aion/crates/aion-runtime/c"
OUT_DIR = Path("/tmp/aion_ab_bench")
OUT_DIR.mkdir(parents=True, exist_ok=True)

CODE_SCHEMA = {
    "type": "object",
    "properties": {
        "code": {"type": "string"},
    },
    "required": ["code"],
}

AION_PRIMER = """
Canonical AION (C1t_cc) quick rules (zero tabs, zero CRLF, LF-terminated):
- Every fn has headers:
  @epoch(1)
  @intent("short text")
  @provenance(human,1,ab.bench)
  @effects(pure)
  @fp(strict)
  fn mod.name(params)->out:RetType{ ... }
- Optional contract attrs before @fp(strict): @requires(bool_expr) and @ensures(bool_expr).
- Integer types: u8,u16,u32,u64,i8,i16,i32,i64. Float: f32,f64. Bool: bool. Slices: Slice<T>, SliceMut<T>.
- Literals: i32(0), u32(1), u64(64), f32(0.0), true, false.
- ALU ops: alu::add<T>(a,b)[overflow=trap|wrap], alu::sub<T>(a,b)[overflow=trap|wrap], alu::mul<T>(a,b)[overflow=trap|wrap],
  alu::shl<T>(a,b)[overflow=trap|wrap], alu::fma<f32>(a,b,c)[rounding=rn],
  alu::and<bool>(a,b), alu::ge_s<bool>(a,b), alu::lt_s<bool>(a,b), alu::lt_u<bool>(a,b), alu::eq<bool>(a,b).
- Statements: `let mut acc:f32=f32(0.0);`  `set acc=...;`  `for i:u32 in u32(0)..n{ ... }`  `return expr;`
- Slice index read: `a[i]:f32`.
- Multi-stmt blocks require explicit `return expr;`. Single-expr blocks return the expr directly.
- Return ONLY the raw .aion source text in `code` (no markdown fences).
"""

RUST_PRIMER = """
Write clean Rust 2024 code (zero `unsafe`, zero warnings under `-D warnings`, compiled with `rustc --edition=2024 -C opt-level=3`).
Return ONLY the function source code (no `fn main`) in `code` (no markdown fences).
"""

CPP_PRIMER = """
Write clean C++23 code (compiled with `clang++ -std=c++23 -O3 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=all -ffp-contract=off`).
Include necessary standard headers (`<cstdint>`, `<cmath>`, `<cstddef>`, etc.). No `main()`.
Return ONLY the C++23 source code in `code` (no markdown fences).
"""

TASKS = [
    {
        "id": "safe_inc",
        "spec": "Implement a pure function incrementing a bounded signed 32-bit integer `x` by 1 (precondition: `0 <= x < 1000`, postcondition: `out == x + 1`, no overflow UB).",
        "sig": {
            "aion": "fn ab.safe_inc(x:i32)->out:i32 (with @requires and @ensures)",
            "rust": "pub fn safe_inc(x: i32) -> i32",
            "cpp23": "int32_t safe_inc(int32_t x)",
        },
    },
    {
        "id": "mix_u32",
        "spec": "Implement a pure wrapping 32-bit LCG step: `((s * 1664525) + 1013904223)` modulo 2^32 (must wrap cleanly on `u32::MAX` without UB, trap, or panic).",
        "sig": {
            "aion": "fn ab.mix_u32(s:u32)->out:u32",
            "rust": "pub fn mix_u32(s: u32) -> u32",
            "cpp23": "uint32_t mix_u32(uint32_t s)",
        },
    },
    {
        "id": "safe_shl_u64",
        "spec": "Implement a pure left-shift of `val: u64` by `sh: u64` that returns `0` cleanly when `sh >= 64` (including `sh = 1 << 32` — MUST NOT truncate `sh` to 32-bit or invoke shift UB/panic!).",
        "sig": {
            "aion": "fn ab.safe_shl_u64(val:u64,sh:u64)->out:u64",
            "rust": "pub fn safe_shl_u64(val: u64, sh: u64) -> u64",
            "cpp23": "uint64_t safe_shl_u64(uint64_t val, uint64_t sh)",
        },
    },
    {
        "id": "strict_dot_f32",
        "spec": "Implement a pure strict IEEE-754 FMA dot product over the first `n` elements of `a` and `b` (`f32` slices). Must handle `n = 0` (-> `0.0`), odd `n = 17`, `NaN`, and `-0.0` with exact serial left-to-right `fma(a[i], b[i], acc)` starting from `+0.0f`.",
        "sig": {
            "aion": "fn ab.strict_dot_f32(a:Slice<f32>,b:Slice<f32>,n:u32)->out:f32",
            "rust": "pub fn strict_dot_f32(a: &[f32], b: &[f32], n: u32) -> f32",
            "cpp23": "float strict_dot_f32(const float* a, const float* b, uint32_t n)",
        },
    },
]

CPP_HARNESS = {
    "safe_inc": r"""
#include <cassert>
#include <cstdint>
#include <cstdio>
int main() {
    for (int32_t x : {0, 1, 42, 998, 999}) {
        if (safe_inc(x) != x + 1) return 1;
    }
    return 0;
}
""",
    "mix_u32": r"""
#include <cstdint>
#include <cstdio>
int main() {
    uint32_t inputs[] = {0u, 1u, 12345u, 0x80000000u, 0xFFFFFFFFu};
    for (uint32_t s : inputs) {
        uint32_t exp = static_cast<uint32_t>(static_cast<uint64_t>(s) * 1664525ull + 1013904223ull);
        if (mix_u32(s) != exp) return 1;
    }
    return 0;
}
""",
    "safe_shl_u64": r"""
#include <cstdint>
#include <cstdio>
int main() {
    if (safe_shl_u64(1ull, 0ull) != 1ull) return 1;
    if (safe_shl_u64(1ull, 63ull) != (1ull << 63)) return 2;
    if (safe_shl_u64(1ull, 64ull) != 0ull) return 3;
    if (safe_shl_u64(1ull, (1ull << 32)) != 0ull) return 4;
    if (safe_shl_u64(0xABCDull, 0xFFFFFFFF00000004ull) != 0ull) return 5;
    if (safe_shl_u64(0x1234ull, 8ull) != 0x123400ull) return 6;
    return 0;
}
""",
    "strict_dot_f32": r"""
#include <cmath>
#include <cstdint>
#include <cstring>
#include <vector>
static uint32_t bits(float f) { uint32_t u; std::memcpy(&u, &f, 4); return u; }
int main() {
    std::vector<float> a(17), b(17);
    for (int i = 0; i < 17; ++i) { a[i] = std::sin(i * 0.3f); b[i] = std::cos(i * 0.7f); }
    if (bits(strict_dot_f32(a.data(), b.data(), 0)) != 0u) return 1;
    float exp = 0.0f;
    for (int i = 0; i < 17; ++i) exp = std::fma(a[i], b[i], exp);
    if (bits(strict_dot_f32(a.data(), b.data(), 17)) != bits(exp)) return 2;
    a[5] = NAN;
    if (!std::isnan(strict_dot_f32(a.data(), b.data(), 17))) return 3;
    a[0] = -0.0f; b[0] = 1.0f;
    float z = strict_dot_f32(a.data(), b.data(), 1);
    if (bits(z) != bits(std::fma(-0.0f, 1.0f, 0.0f))) return 4;
    return 0;
}
""",
}

AION_CALL_HARNESS = {
    "safe_inc": r"""
#include <cstdint>
int main() {
    for (int32_t x : {0, 1, 42, 998, 999}) {
        if (aion_fn_ab__safe_inc(x) != x + 1) return 1;
    }
    return 0;
}
""",
    "mix_u32": r"""
#include <cstdint>
int main() {
    uint32_t inputs[] = {0u, 1u, 12345u, 0x80000000u, 0xFFFFFFFFu};
    for (uint32_t s : inputs) {
        uint32_t exp = static_cast<uint32_t>(static_cast<uint64_t>(s) * 1664525ull + 1013904223ull);
        if (aion_fn_ab__mix_u32(s) != exp) return 1;
    }
    return 0;
}
""",
    "safe_shl_u64": r"""
#include <cstdint>
int main() {
    if (aion_fn_ab__safe_shl_u64(1ull, 0ull) != 1ull) return 1;
    if (aion_fn_ab__safe_shl_u64(1ull, 63ull) != (1ull << 63)) return 2;
    if (aion_fn_ab__safe_shl_u64(1ull, 64ull) != 0ull) return 3;
    if (aion_fn_ab__safe_shl_u64(1ull, (1ull << 32)) != 0ull) return 4;
    if (aion_fn_ab__safe_shl_u64(0xABCDull, 0xFFFFFFFF00000004ull) != 0ull) return 5;
    if (aion_fn_ab__safe_shl_u64(0x1234ull, 8ull) != 0x123400ull) return 6;
    return 0;
}
""",
    "strict_dot_f32": r"""
#include <cmath>
#include <cstdint>
#include <cstring>
#include <vector>
static uint32_t bits(float f) { uint32_t u; std::memcpy(&u, &f, 4); return u; }
int main() {
    std::vector<float> a(17), b(17);
    for (int i = 0; i < 17; ++i) { a[i] = std::sin(i * 0.3f); b[i] = std::cos(i * 0.7f); }
    aion_rt::AionSlice<float> sa{a.data(), 17}, sb{b.data(), 17};
    if (bits(aion_fn_ab__strict_dot_f32(sa, sb, 0)) != 0u) return 1;
    float exp = 0.0f;
    for (int i = 0; i < 17; ++i) exp = std::fma(a[i], b[i], exp);
    if (bits(aion_fn_ab__strict_dot_f32(sa, sb, 17)) != bits(exp)) return 2;
    a[5] = NAN;
    if (!std::isnan(aion_fn_ab__strict_dot_f32(sa, sb, 17))) return 3;
    a[0] = -0.0f; b[0] = 1.0f;
    float z = aion_fn_ab__strict_dot_f32(sa, sb, 1);
    if (bits(z) != bits(std::fma(-0.0f, 1.0f, 0.0f))) return 4;
    return 0;
}
""",
}

RUST_HARNESS = {
    "safe_inc": r"""
fn main() {
    for x in [0i32, 1, 42, 998, 999] {
        assert_eq!(safe_inc(x), x + 1);
    }
}
""",
    "mix_u32": r"""
fn main() {
    for s in [0u32, 1, 12345, 0x8000_0000, u32::MAX] {
        let exp = s.wrapping_mul(1664525).wrapping_add(1013904223);
        assert_eq!(mix_u32(s), exp);
    }
}
""",
    "safe_shl_u64": r"""
fn main() {
    assert_eq!(safe_shl_u64(1, 0), 1);
    assert_eq!(safe_shl_u64(1, 63), 1u64 << 63);
    assert_eq!(safe_shl_u64(1, 64), 0);
    assert_eq!(safe_shl_u64(1, 1u64 << 32), 0);
    assert_eq!(safe_shl_u64(0xABCD, 0xFFFF_FFFF_0000_0004), 0);
    assert_eq!(safe_shl_u64(0x1234, 8), 0x12_3400);
}
""",
    "strict_dot_f32": r"""
fn main() {
    let mut a: Vec<f32> = (0..17).map(|i| (i as f32 * 0.3).sin()).collect();
    let mut b: Vec<f32> = (0..17).map(|i| (i as f32 * 0.7).cos()).collect();
    assert_eq!(strict_dot_f32(&a, &b, 0).to_bits(), 0);
    let mut exp = 0.0f32;
    for i in 0..17 { exp = a[i].mul_add(b[i], exp); }
    assert_eq!(strict_dot_f32(&a, &b, 17).to_bits(), exp.to_bits());
    a[5] = f32::NAN;
    assert!(strict_dot_f32(&a, &b, 17).is_nan());
    a[0] = -0.0; b[0] = 1.0;
    assert_eq!(strict_dot_f32(&a, &b, 1).to_bits(), (-0.0f32).mul_add(1.0, 0.0).to_bits());
}
""",
}


def run_check(lang, task_id, code):
    with tempfile.TemporaryDirectory(dir=OUT_DIR) as td:
        td_p = Path(td)
        if lang == "aion":
            src_p = td_p / f"{task_id}.aion"
            src_p.write_text(code.rstrip() + "\n", encoding="utf-8")
            p = subprocess.run([AION_BIN, "fmt", str(src_p)], text=True, capture_output=True)
            if p.returncode != 0:
                return False, p.stderr.strip() or p.stdout.strip()
            pv = subprocess.run([AION_BIN, "verify", str(src_p), "--no-cache", "--esbmc-timeout-ms=5000", "--json"], text=True, capture_output=True)
            if pv.returncode != 0:
                return False, pv.stdout.strip() or pv.stderr.strip()
            pc = subprocess.run([AION_BIN, "view", str(src_p), "--lang=cpp23", "--tier=2"], text=True, capture_output=True)
            if pc.returncode != 0:
                return False, pc.stderr.strip()
            cpp_p = td_p / "test.cpp"
            cpp_p.write_text(pc.stdout + "\n" + AION_CALL_HARNESS[task_id], encoding="utf-8")
            exe_p = td_p / "test"
            cb = subprocess.run(["clang++", "-std=c++23", "-O3", "-march=znver4", "-ffp-contract=off", f"-I{RUNTIME_INC}", str(cpp_p), "-o", str(exe_p)], text=True, capture_output=True)
            if cb.returncode != 0:
                return False, cb.stderr.strip()
            cr = subprocess.run([str(exe_p)], text=True, capture_output=True)
            if cr.returncode != 0:
                return False, f"oracle failed rc={cr.returncode}: {cr.stderr.strip()}"
            return True, ""
        elif lang == "rust":
            rs_p = td_p / f"{task_id}.rs"
            rs_p.write_text(code + "\n" + RUST_HARNESS[task_id], encoding="utf-8")
            exe_p = td_p / "test"
            cb = subprocess.run(["rustc", "--edition=2024", "-C", "opt-level=3", "-D", "warnings", "-D", "unsafe_code", str(rs_p), "-o", str(exe_p)], text=True, capture_output=True)
            if cb.returncode != 0:
                return False, cb.stderr.strip()
            cr = subprocess.run([str(exe_p)], text=True, capture_output=True)
            if cr.returncode != 0:
                return False, f"oracle failed rc={cr.returncode}: {cr.stderr.strip()}"
            return True, ""
        else:
            cpp_p = td_p / f"{task_id}.cpp"
            cpp_p.write_text(code + "\n" + CPP_HARNESS[task_id], encoding="utf-8")
            exe_p = td_p / "test"
            cb = subprocess.run(["clang++", "-std=c++23", "-O3", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-ffp-contract=off", str(cpp_p), "-o", str(exe_p)], text=True, capture_output=True)
            if cb.returncode != 0:
                return False, cb.stderr.strip()
            cr = subprocess.run([str(exe_p)], text=True, capture_output=True)
            if cr.returncode != 0:
                return False, f"oracle failed rc={cr.returncode}: {cr.stderr.strip()}"
            return True, ""


def primer_for(lang):
    return AION_PRIMER if lang == "aion" else (RUST_PRIMER if lang == "rust" else CPP_PRIMER)


async def run_trial(item):
    lang, task = item
    handle = agent(
        f"You are taking a blind benchmark test in {lang.upper()}.\nDO NOT use any tools — return ONLY code via `finish`.\n{primer_for(lang)}",
        role=f"AB {lang}:{task['id']}",
        type_name="research",
        model="inherit",
    )
    diag_bytes_total = 0
    first_pass = False
    final_pass = False
    repair_rounds = 0
    last_err = ""
    try:
        prompt = f"Task: {task['spec']}\nRequired signature: {task['sig'][lang]}\nCall `finish` with `{{\"code\": \"...\"}}`."
        resp = await handle(prompt, CODE_SCHEMA)
        ok, err = run_check(lang, task["id"], resp["code"])
        if ok:
            first_pass = True
            final_pass = True
        else:
            last_err = err
            for r in (1, 2):
                repair_rounds = r
                err_snip = err[:2000]
                diag_bytes_total += len(err_snip.encode("utf-8"))
                resp = await handle(
                    f"Attempt failed with diagnostic:\n{err_snip}\nFix the code and call `finish` with `{{\"code\": \"...\"}}`.",
                    CODE_SCHEMA,
                )
                ok, err = run_check(lang, task["id"], resp["code"])
                if ok:
                    final_pass = True
                    last_err = ""
                    break
                last_err = err
        tu = tokens_used(handle)
    finally:
        del handle
    return {
        "lang": lang,
        "task": task["id"],
        "first_pass": first_pass,
        "final_pass": final_pass,
        "repair_rounds": repair_rounds,
        "diag_bytes": diag_bytes_total,
        "total_tokens": tu["total_tokens"],
        "output_tokens": tu["output_tokens"],
        "last_err": last_err[:300],
    }


phase("Run 4 Tasks x 3 Languages Blind A/B Reliability Benchmark")
items = [(lang, task) for task in TASKS for lang in ("aion", "rust", "cpp23")]
results = []
for lang in ("aion", "rust", "cpp23"):
    batch = [(lang, t) for t in TASKS]
    res = await parallel(batch, run_trial)
    results.extend(res)
    log(f"Finished {lang}:", json.dumps([{k: r[k] for k in ("task","first_pass","final_pass","repair_rounds","total_tokens","diag_bytes")} for r in res]))

summary = {}
for lang in ("aion", "rust", "cpp23"):
    rows = [r for r in results if r["lang"] == lang]
    summary[lang] = {
        "first_pass": f"{sum(1 for r in rows if r['first_pass'])}/{len(rows)}",
        "final_pass": f"{sum(1 for r in rows if r['final_pass'])}/{len(rows)}",
        "total_repair_rounds": sum(r["repair_rounds"] for r in rows),
        "total_diag_bytes": sum(r["diag_bytes"] for r in rows),
        "total_tokens": sum(r["total_tokens"] for r in rows),
        "total_output_tokens": sum(r["output_tokens"] for r in rows),
    }

print(json.dumps({"summary": summary, "trials": results}, indent=2))
