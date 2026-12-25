#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Expanded Hard Blind A/B Reliability Benchmark: AION vs Rust vs C++23.

4 genuinely harder systems tasks (bitwise codec loop, in-place SliceMut
mutation, arbitrary-length SIMD/tail dot product, tagged enum state machine)
across 12 fresh isolated agents (`model="inherit"`).
"""

import json
import subprocess
import tempfile
from pathlib import Path

AION_BIN = "/opt/aion-build/cargo/debug/aion"
RUNTIME_INC = "/workspace/aion/crates/aion-runtime/c"
OUT_DIR = Path("/tmp/aion_ab_hard")
OUT_DIR.mkdir(parents=True, exist_ok=True)

CODE_SCHEMA = {
    "type": "object",
    "properties": {"code": {"type": "string"}},
    "required": ["code"],
}

AION_PRIMER = """
Canonical AION (C1t_cc) rules (zero tabs, zero CRLF, LF-terminated):
- Every top-level decl has headers:
  @epoch(1)
  @intent("short text")
  @provenance(human,1,ab.hard)
  @effects(pure)        // or @effects(mem.arg_mut) if mutating a SliceMut param!
  @fp(strict)           // omit @fp on enum/struct decls
- Enum syntax:
  enum ab.State:u8{
    Idle=0,
    Running(u32)=1,
    Fault(i32)=2,
  }
- Enum literal: `ab.State::Idle`, `ab.State::Running(u32(7))`, `ab.State::Fault(i32(-1))`
- Match syntax (exhaustive, `,` after every arm):
  match(st){
    ab.State::Idle=>{
      return ab.State::Running(u32(1));
    },
    ab.State::Running(cnt)=>{
      return ab.State::Running(cnt);
    },
    ab.State::Fault(code)=>{
      return ab.State::Fault(code);
    },
  }
- Integer types: u8,u16,u32,u64,i8,i16,i32,i64. Float: f32,f64. Bool: bool. Slices: Slice<T>, SliceMut<T>.
- Literals: u8(0), u32(1), i32(0), f32(0.0), true, false.
- ALU ops: alu::add<T>(a,b)[overflow=trap|wrap], alu::sub<T>(a,b)[overflow=trap|wrap], alu::mul<T>(a,b)[overflow=trap|wrap],
  alu::and<T>(a,b), alu::or<T>(a,b), alu::xor<T>(a,b), alu::shr_u<T>(a,b)[overflow=trap|wrap],
  alu::fma<f32>(a,b,c)[rounding=rn], alu::cast<T>(x),
  alu::eq<bool>(a,b), alu::ne<bool>(a,b), alu::lt_u<bool>(a,b), alu::gt_s<bool>(a,b), alu::fgt<bool>(a,b).
- Statements: `let mut x:u32=u32(0);`  `set x=...;`  `set dst[i]=val;`  `for i:u32 in u32(0)..n{ ... }`  `return expr;`
- Slice index read: `dst[i]:f32`.
- Multi-stmt blocks require explicit `return expr;`.
- Return ONLY raw .aion source text in `code`.
"""

RUST_PRIMER = """
Write clean Rust 2024 code (zero `unsafe`, zero warnings under `-D warnings`, compiled with `rustc --edition=2024 -C opt-level=3`).
Return ONLY the source code (no `fn main`) in `code`.
"""

CPP_PRIMER = """
Write clean C++23 code (compiled with `clang++ -std=c++23 -O3 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=all -ffp-contract=off`).
Include necessary standard headers (`<cstdint>`, `<cmath>`, `<cstddef>`). No `main()`.
Return ONLY the C++23 source code in `code`.
"""

TASKS = [
    {
        "id": "crc32c_byte",
        "spec": "Implement reflected Castagnoli CRC32C single-byte update using polynomial 0x82F63B78 (2197175160u32): xor crc with byte, then 8 rounds of if (c & 1) != 0 { (c >> 1) ^ 0x82F63B78 } else { c >> 1 }.",
        "sig": {
            "aion": "fn ab.crc32c_byte(crc:u32,b:u8)->out:u32",
            "rust": "pub fn crc32c_byte(crc: u32, b: u8) -> u32",
            "cpp23": "uint32_t crc32c_byte(uint32_t crc, uint8_t b)",
        },
    },
    {
        "id": "clamp_scale",
        "spec": "Scale the first `n` elements of mutable f32 slice `dst` in-place by `scale` (`v = dst[i] * scale`) and upper-clamp to `hi` (`if v > hi { hi } else { v }`). Return `n`.",
        "sig": {
            "aion": "fn ab.clamp_scale(dst:SliceMut<f32>,n:u32,scale:f32,hi:f32)->out:u32 (with @effects(mem.arg_mut))",
            "rust": "pub fn clamp_scale(dst: &mut [f32], n: u32, scale: f32, hi: f32) -> u32",
            "cpp23": "uint32_t clamp_scale(float* dst, uint32_t n, float scale, float hi)",
        },
    },
    {
        "id": "state_step",
        "spec": "Define tagged enum `State` with `Idle = 0`, `Running(u32) = 1`, `Fault(i32) = 2`. Implement pure `state_step(st, ev)` where `ev` is `u32`: if `Idle` and `ev > 0`, -> `Running(ev)`; if `Idle` and `ev == 0`, -> `Idle`; if `Running(cnt)` and `ev == 0`, -> `Idle`; if `Running(cnt)` and `ev > 0`, -> `Running(cnt.wrapping_add(ev))`; if `Fault(code)`, stay `Fault(code)`.",
        "sig": {
            "aion": "enum ab.State:u8 + fn ab.state_step(st:ab.State,ev:u32)->out:ab.State",
            "rust": "pub enum State { Idle = 0, Running(u32) = 1, Fault(i32) = 2 } + pub fn state_step(st: State, ev: u32) -> State",
            "cpp23": "struct State (tag uint8_t, uint32_t running, int32_t fault; factories/helpers allowed) — actually use `enum class StateTag : uint8_t { Idle = 0, Running = 1, Fault = 2 }; struct State { StateTag tag; uint32_t running; int32_t fault; }; State state_step(State st, uint32_t ev);`",
        },
    },
    {
        "id": "dot_tail",
        "spec": "Compute strict IEEE-754 FMA dot product over the first `n` elements of `a` and `b` (`f32`), handling `n = 0, 1, 15, 16, 17, 33` identically left-to-right from `+0.0f`.",
        "sig": {
            "aion": "fn ab.dot_tail(a:Slice<f32>,b:Slice<f32>,n:u32)->out:f32",
            "rust": "pub fn dot_tail(a: &[f32], b: &[f32], n: u32) -> f32",
            "cpp23": "float dot_tail(const float* a, const float* b, uint32_t n)",
        },
    },
]

CPP_HARNESS = {
    "crc32c_byte": r"""
#include <cstdint>
int main() {
    uint32_t c = 0xFFFFFFFFu;
    const char* s = "123456789";
    for (int i = 0; i < 9; ++i) c = crc32c_byte(c, static_cast<uint8_t>(s[i]));
    return ((c ^ 0xFFFFFFFFu) == 0xE3069283u) ? 0 : 1;
}
""",
    "clamp_scale": r"""
#include <cmath>
#include <cstdint>
#include <vector>
int main() {
    std::vector<float> v = {0.5f, 2.0f, 5.0f, -1.0f, 3.0f};
    if (clamp_scale(v.data(), 5, 2.0f, 4.0f) != 5u) return 1;
    float exp[] = {1.0f, 4.0f, 4.0f, -2.0f, 4.0f};
    for (int i = 0; i < 5; ++i) if (v[i] != exp[i]) return 2;
    return 0;
}
""",
    "state_step": r"""
#include <cstdint>
int main() {
    State s0{StateTag::Idle, 0, 0};
    if (state_step(s0, 0).tag != StateTag::Idle) return 1;
    State s1 = state_step(s0, 7);
    if (s1.tag != StateTag::Running || s1.running != 7u) return 2;
    State s2 = state_step(s1, 0xFFFFFFFFu);
    if (s2.tag != StateTag::Running || s2.running != 6u) return 3;
    if (state_step(s2, 0).tag != StateTag::Idle) return 4;
    State sf{StateTag::Fault, 0, -9};
    State sf2 = state_step(sf, 5);
    if (sf2.tag != StateTag::Fault || sf2.fault != -9) return 5;
    return 0;
}
""",
    "dot_tail": r"""
#include <cmath>
#include <cstdint>
#include <cstring>
#include <vector>
static uint32_t bits(float f) { uint32_t u; std::memcpy(&u, &f, 4); return u; }
int main() {
    std::vector<float> a(33), b(33);
    for (int i = 0; i < 33; ++i) { a[i] = std::sin(i * 0.25f); b[i] = std::cos(i * 0.5f); }
    for (uint32_t n : {0u, 1u, 15u, 16u, 17u, 33u}) {
        float exp = 0.0f;
        for (uint32_t i = 0; i < n; ++i) exp = std::fma(a[i], b[i], exp);
        if (bits(dot_tail(a.data(), b.data(), n)) != bits(exp)) return 1;
    }
    return 0;
}
""",
}

AION_CALL_HARNESS = {
    "crc32c_byte": r"""
#include <cstdint>
int main() {
    uint32_t c = 0xFFFFFFFFu;
    const char* s = "123456789";
    for (int i = 0; i < 9; ++i) c = aion_fn_ab__crc32c_byte(c, static_cast<uint8_t>(s[i]));
    return ((c ^ 0xFFFFFFFFu) == 0xE3069283u) ? 0 : 1;
}
""",
    "clamp_scale": r"""
#include <cmath>
#include <cstdint>
#include <vector>
int main() {
    std::vector<float> v = {0.5f, 2.0f, 5.0f, -1.0f, 3.0f};
    aion_rt::AionSliceMut<float> sv{v.data(), 5};
    if (aion_fn_ab__clamp_scale(sv, 5, 2.0f, 4.0f) != 5u) return 1;
    float exp[] = {1.0f, 4.0f, 4.0f, -2.0f, 4.0f};
    for (int i = 0; i < 5; ++i) if (v[i] != exp[i]) return 2;
    return 0;
}
""",
    "state_step": r"""
#include <cstdint>
int main() {
    aion_type_ab__State s0{}; s0.tag = 0;
    auto r0 = aion_fn_ab__state_step(s0, 0);
    if (r0.tag != 0) return 1;
    auto r1 = aion_fn_ab__state_step(s0, 7);
    if (r1.tag != 1 || r1.payload_Running != 7u) return 2;
    auto r2 = aion_fn_ab__state_step(r1, 0xFFFFFFFFu);
    if (r2.tag != 1 || r2.payload_Running != 6u) return 3;
    if (aion_fn_ab__state_step(r2, 0).tag != 0) return 4;
    aion_type_ab__State sf{}; sf.tag = 2; sf.payload_Fault = -9;
    auto rf = aion_fn_ab__state_step(sf, 5);
    if (rf.tag != 2 || rf.payload_Fault != -9) return 5;
    return 0;
}
""",
    "dot_tail": r"""
#include <cmath>
#include <cstdint>
#include <cstring>
#include <vector>
static uint32_t bits(float f) { uint32_t u; std::memcpy(&u, &f, 4); return u; }
int main() {
    std::vector<float> a(33), b(33);
    for (int i = 0; i < 33; ++i) { a[i] = std::sin(i * 0.25f); b[i] = std::cos(i * 0.5f); }
    aion_rt::AionSlice<float> sa{a.data(), 33}, sb{b.data(), 33};
    for (uint32_t n : {0u, 1u, 15u, 16u, 17u, 33u}) {
        float exp = 0.0f;
        for (uint32_t i = 0; i < n; ++i) exp = std::fma(a[i], b[i], exp);
        if (bits(aion_fn_ab__dot_tail(sa, sb, n)) != bits(exp)) return 1;
    }
    return 0;
}
""",
}

RUST_HARNESS = {
    "crc32c_byte": r"""
fn main() {
    let mut c = 0xFFFF_FFFFu32;
    for &b in b"123456789" { c = crc32c_byte(c, b); }
    assert_eq!(c ^ 0xFFFF_FFFFu32, 0xE306_9283u32);
}
""",
    "clamp_scale": r"""
fn main() {
    let mut v = vec![0.5f32, 2.0, 5.0, -1.0, 3.0];
    assert_eq!(clamp_scale(&mut v, 5, 2.0, 4.0), 5);
    assert_eq!(v, vec![1.0f32, 4.0, 4.0, -2.0, 4.0]);
}
""",
    "state_step": r"""
fn main() {
    assert!(matches!(state_step(State::Idle, 0), State::Idle));
    assert!(matches!(state_step(State::Idle, 7), State::Running(7)));
    assert!(matches!(state_step(State::Running(7), u32::MAX), State::Running(6)));
    assert!(matches!(state_step(State::Running(6), 0), State::Idle));
    assert!(matches!(state_step(State::Fault(-9), 5), State::Fault(-9)));
}
""",
    "dot_tail": r"""
fn main() {
    let a: Vec<f32> = (0..33).map(|i| (i as f32 * 0.25).sin()).collect();
    let b: Vec<f32> = (0..33).map(|i| (i as f32 * 0.5).cos()).collect();
    for n in [0u32, 1, 15, 16, 17, 33] {
        let mut exp = 0.0f32;
        for i in 0..(n as usize) { exp = a[i].mul_add(b[i], exp); }
        assert_eq!(dot_tail(&a, &b, n).to_bits(), exp.to_bits());
    }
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
                return False, f"oracle failed rc={cr.returncode}"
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
                return False, f"oracle failed rc={cr.returncode}"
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
                return False, f"oracle failed rc={cr.returncode}"
            return True, ""


def primer_for(lang):
    return AION_PRIMER if lang == "aion" else (RUST_PRIMER if lang == "rust" else CPP_PRIMER)


async def run_trial(item):
    lang, task = item
    handle = agent(
        f"You are taking a blind systems benchmark in {lang.upper()}.\nDO NOT use any tools — return ONLY code via `finish`.\n{primer_for(lang)}",
        role=f"HardAB {lang}:{task['id']}",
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


phase("Run 4 HARD Tasks x 3 Languages Blind A/B Reliability Benchmark")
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
