#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Realistic 4-class LZ4 corpus throughput & bit-exact parity benchmark (Wave 8 #70)."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


DRIVER_CPP = r"""// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <string>
#include <vector>

#include <lz4.h>

#include "lz4_decode_aion.hpp"

namespace {

constexpr std::size_t kGuardBytes = 64;

inline void do_not_optimize_i32(std::int32_t val) noexcept {
    __asm__ __volatile__("" : "+r"(val) : : "memory");
}

inline void do_not_optimize_ptr(const void* ptr) noexcept {
    __asm__ __volatile__("" : : "r"(ptr) : "memory");
}

inline std::uint64_t xorshift64(std::uint64_t& state) noexcept {
    std::uint64_t x = state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    state = x;
    return x;
}

std::vector<std::uint8_t> gen_repetitive_log(std::size_t target_bytes) {
    static constexpr const char* kLevels[] = {"INFO", "INFO", "WARN", "DEBUG", "ERROR"};
    static constexpr const char* kServices[] = {"scheduler", "verifier", "codegen", "gateway", "storage"};
    static constexpr const char* kMsgs[] = {
        "batch commit completed cleanly",
        "slice bounds proof verified",
        "epoch arena recycled",
        "frame crc32c validated",
        "worker queue drained",
    };

    std::vector<std::uint8_t> out;
    out.reserve(target_bytes);
    std::size_t seq = 0;
    while (out.size() < target_bytes) {
        const std::size_t sec = seq % 60;
        const std::size_t min = (seq / 60) % 60;
        const std::size_t ms = (seq * 37) % 1000;
        const std::size_t worker = seq % 16;
        const std::size_t latency_int = (seq * 13) % 25;
        const std::size_t latency_frac = (seq * 29) % 100;
        const char* status = (seq % 17 == 0) ? "503" : "200";
        std::string line = "2026-12-25T22:";
        line += (min < 10 ? "0" : "") + std::to_string(min) + ":";
        line += (sec < 10 ? "0" : "") + std::to_string(sec) + ".";
        if (ms < 10) {
            line += "00";
        } else if (ms < 100) {
            line += "0";
        }
        line += std::to_string(ms);
        line += "Z level=";
        line += kLevels[seq % 5];
        line += " svc=";
        line += kServices[seq % 5];
        line += " worker=";
        line += (worker < 10 ? "0" : "") + std::to_string(worker);
        line += " req=";
        line += std::to_string(10000 + (seq % 90000));
        line += " latency_ms=";
        line += std::to_string(latency_int) + ".";
        line += (latency_frac < 10 ? "0" : "") + std::to_string(latency_frac);
        line += " status=";
        line += status;
        line += " msg=\"";
        line += kMsgs[seq % 5];
        line += "\"\n";
        for (const char ch : line) {
            if (out.size() == target_bytes) {
                break;
            }
            out.push_back(static_cast<std::uint8_t>(ch));
        }
        ++seq;
    }
    return out;
}

std::vector<std::uint8_t> gen_json_text(std::size_t target_bytes) {
    static constexpr const char* kRegions[] = {"us-east-1", "us-west-2", "eu-central-1", "ap-northeast-1"};
    static constexpr const char* kTiers[] = {"free", "pro", "enterprise", "internal"};
    static constexpr const char* kTags[] = {"simd", "lz4", "verified", "ffi", "codec", "arena", "strict", "fp"};

    std::uint64_t rng = 0x517CC1B727220A95ULL;
    std::vector<std::uint8_t> out;
    out.reserve(target_bytes);
    std::size_t id = 1;
    while (out.size() < target_bytes) {
        const std::uint64_t r1 = xorshift64(rng);
        const std::uint64_t r2 = xorshift64(rng);
        const std::uint64_t r3 = xorshift64(rng);
        const bool active = (r1 & 1ULL) != 0ULL;
        const std::uint64_t score_int = r1 % 1000ULL;
        const std::uint64_t score_frac = (r1 >> 12) % 1000ULL;
        std::string rec = "{\"id\":" + std::to_string(id);
        rec += ",\"user\":\"user_" + std::to_string(r2 % 4096ULL) + "\"";
        rec += ",\"region\":\"" + std::string(kRegions[r2 % 4ULL]) + "\"";
        rec += ",\"tier\":\"" + std::string(kTiers[(r2 >> 4) % 4ULL]) + "\"";
        rec += ",\"active\":" + std::string(active ? "true" : "false");
        rec += ",\"score\":" + std::to_string(score_int) + ".";
        if (score_frac < 10ULL) {
            rec += "00";
        } else if (score_frac < 100ULL) {
            rec += "0";
        }
        rec += std::to_string(score_frac);
        rec += ",\"tags\":[\"" + std::string(kTags[r3 % 8ULL]) + "\",\""
             + std::string(kTags[(r3 >> 3) % 8ULL]) + "\"]";
        rec += ",\"payload\":\"";
        static constexpr const char kHex[] = "0123456789abcdef";
        for (std::size_t j = 0; j < 24; ++j) {
            const std::uint64_t nib = (xorshift64(rng) >> (j & 15U)) & 0xFULL;
            rec.push_back(kHex[nib]);
        }
        rec += "\"}\n";
        for (const char ch : rec) {
            if (out.size() == target_bytes) {
                break;
            }
            out.push_back(static_cast<std::uint8_t>(ch));
        }
        ++id;
    }
    return out;
}

std::vector<std::uint8_t> gen_mixed_telemetry(std::size_t target_bytes) {
    // 64-byte binary struct-like frames: header + repeated calibration table + noisy sensor burst.
    static constexpr std::array<std::uint8_t, 24> kCalibrationBlock = {
        0x00, 0x00, 0x80, 0x3F, 0x00, 0x00, 0x00, 0x40,
        0xCD, 0xCC, 0x4C, 0x3E, 0x9A, 0x99, 0x99, 0x3E,
        0x10, 0x27, 0x00, 0x00, 0xA5, 0x5A, 0x01, 0x02,
    };
    std::uint64_t rng = 0xD1B54A32D192ED03ULL;
    std::vector<std::uint8_t> out;
    out.reserve(target_bytes);
    std::uint32_t seq = 0;
    std::uint64_t ts = 1798238400000ULL;
    while (out.size() < target_bytes) {
        std::array<std::uint8_t, 64> frame{};
        frame[0] = 0xA1;
        frame[1] = 0x0F;
        frame[2] = static_cast<std::uint8_t>((seq & 3U) == 0U ? 0x01U : 0x02U);
        frame[3] = 0x01;
        std::memcpy(frame.data() + 4, &seq, sizeof(seq));
        std::memcpy(frame.data() + 8, &ts, sizeof(ts));
        frame[16] = static_cast<std::uint8_t>(seq % 8U);
        frame[17] = 0x04;
        std::memcpy(frame.data() + 18, kCalibrationBlock.data(), kCalibrationBlock.size());
        // Variable binary payload with partial burst repetition.
        const bool repeat_burst = (seq % 5U) == 0U;
        for (std::size_t i = 42; i < 64; ++i) {
            if (repeat_burst) {
                frame[i] = static_cast<std::uint8_t>((i * 7U + (seq & 3U)) & 0xFFU);
            } else {
                frame[i] = static_cast<std::uint8_t>(xorshift64(rng) & 0xFFU);
            }
        }
        for (std::size_t i = 0; i < frame.size() && out.size() < target_bytes; ++i) {
            out.push_back(frame[i]);
        }
        ++seq;
        ts += 250ULL;
    }
    return out;
}

std::vector<std::uint8_t> gen_incompressible(std::size_t target_bytes) {
    std::uint64_t rng = 0x9E3779B97F4A7C15ULL;
    std::vector<std::uint8_t> out(target_bytes);
    for (std::size_t i = 0; i < target_bytes; ++i) {
        out[i] = static_cast<std::uint8_t>((xorshift64(rng) >> 24) & 0xFFU);
    }
    return out;
}

struct BenchStats {
    double median_mb_s = 0.0;
    double min_mb_s = 0.0;
    double max_mb_s = 0.0;
};

template <typename Fn>
BenchStats run_bench(
    Fn&& fn,
    const std::uint8_t* dst_ptr,
    std::size_t raw_size,
    std::size_t trials,
    std::size_t min_trial_ms) {
    for (std::size_t w = 0; w < 8; ++w) {
        const std::int32_t r = fn();
        do_not_optimize_i32(r);
        do_not_optimize_ptr(dst_ptr);
    }

    const std::uint64_t target_ns = static_cast<std::uint64_t>(min_trial_ms) * 1000000ULL;
    std::size_t batch_iters = 1;
    {
        const auto t0 = std::chrono::steady_clock::now();
        const std::int32_t r = fn();
        do_not_optimize_i32(r);
        do_not_optimize_ptr(dst_ptr);
        const auto t1 = std::chrono::steady_clock::now();
        const double single_ns = std::max(
            1.0,
            static_cast<double>(
                std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count()));
        const double est = static_cast<double>(target_ns) / single_ns;
        batch_iters = static_cast<std::size_t>(std::max(1.0, std::min(est, 1000000.0)));
    }

    std::vector<double> samples;
    samples.reserve(trials);
    for (std::size_t t = 0; t < trials; ++t) {
        std::size_t total_iters = 0;
        std::uint64_t elapsed_ns = 0;
        const auto t0 = std::chrono::steady_clock::now();
        do {
            for (std::size_t i = 0; i < batch_iters; ++i) {
                const std::int32_t r = fn();
                do_not_optimize_i32(r);
                do_not_optimize_ptr(dst_ptr);
            }
            total_iters += batch_iters;
            const auto t1 = std::chrono::steady_clock::now();
            elapsed_ns = static_cast<std::uint64_t>(
                std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count());
        } while (elapsed_ns < target_ns);
        if (elapsed_ns == 0ULL) {
            elapsed_ns = 1ULL;
        }
        const double total_bytes = static_cast<double>(raw_size) * static_cast<double>(total_iters);
        const double seconds = static_cast<double>(elapsed_ns) * 1e-9;
        samples.push_back((total_bytes / 1e6) / seconds);
    }

    std::sort(samples.begin(), samples.end());
    BenchStats st{};
    st.min_mb_s = samples.front();
    st.max_mb_s = samples.back();
    const std::size_t mid = samples.size() / 2;
    if ((samples.size() & 1U) == 1U) {
        st.median_mb_s = samples[mid];
    } else {
        st.median_mb_s = 0.5 * (samples[mid - 1] + samples[mid]);
    }
    return st;
}

bool guards_intact(const std::vector<std::uint8_t>& buf, std::size_t raw_size) noexcept {
    for (std::size_t i = 0; i < kGuardBytes; ++i) {
        if (buf[raw_size + i] != 0xCCU) {
            return false;
        }
    }
    return true;
}

struct PayloadCase {
    const char* name;
    std::vector<std::uint8_t> raw;
};

}  // namespace

int main(int argc, char** argv) {
    std::size_t payload_bytes = 65536;
    std::size_t trials = 7;
    std::size_t min_trial_ms = 50;
    if (argc >= 2) {
        payload_bytes = static_cast<std::size_t>(std::stoull(argv[1]));
    }
    if (argc >= 3) {
        trials = static_cast<std::size_t>(std::stoull(argv[2]));
    }
    if (argc >= 4) {
        min_trial_ms = static_cast<std::size_t>(std::stoull(argv[3]));
    }
    if (payload_bytes == 0 || payload_bytes > 0x3FFFFFFFU || trials == 0) {
        std::cerr << "invalid benchmark parameters\n";
        return 2;
    }

    std::cout << "META\tlz4_version\t" << LZ4_versionString() << "\n";

    // Explicit src_len == 0 parity check (reported honestly without masking differences).
    const std::array<std::uint8_t, 1> empty_src{0};
    std::array<std::uint8_t, 64> empty_dst_aion{};
    std::array<std::uint8_t, 64> empty_dst_lz4{};
    empty_dst_aion.fill(0xAAU);
    empty_dst_lz4.fill(0x55U);
    const std::int32_t aion_empty_ret = aion_fn_lz4__decompress_block(
        AionSliceU8{empty_src.data(), 0},
        AionSliceMutU8{empty_dst_aion.data(), empty_dst_aion.size()},
        0U,
        static_cast<std::uint32_t>(empty_dst_aion.size()));
    const int liblz4_empty_ret = LZ4_decompress_safe(
        reinterpret_cast<const char*>(empty_src.data()),
        reinterpret_cast<char*>(empty_dst_lz4.data()),
        0,
        static_cast<int>(empty_dst_lz4.size()));
    std::cout << "EMPTY\t" << aion_empty_ret << "\t" << liblz4_empty_ret << "\n";

    const std::array<PayloadCase, 4> cases = {{
        {"repetitive_log", gen_repetitive_log(payload_bytes)},
        {"json_text", gen_json_text(payload_bytes)},
        {"mixed_telemetry", gen_mixed_telemetry(payload_bytes)},
        {"incompressible", gen_incompressible(payload_bytes)},
    }};

    std::cout << std::fixed << std::setprecision(3);
    for (const auto& tc : cases) {
        const std::size_t raw_size = tc.raw.size();
        const int max_comp = LZ4_compressBound(static_cast<int>(raw_size));
        std::vector<std::uint8_t> comp(static_cast<std::size_t>(max_comp));
        const int comp_size = LZ4_compress_default(
            reinterpret_cast<const char*>(tc.raw.data()),
            reinterpret_cast<char*>(comp.data()),
            static_cast<int>(raw_size),
            max_comp);
        if (comp_size <= 0) {
            std::cerr << "LZ4_compress_default failed for " << tc.name << "\n";
            return 3;
        }
        comp.resize(static_cast<std::size_t>(comp_size));

        std::vector<std::uint8_t> dst_aion(raw_size + kGuardBytes, 0xCCU);
        std::vector<std::uint8_t> dst_lz4(raw_size + kGuardBytes, 0xCCU);
        std::fill_n(dst_aion.data(), raw_size, static_cast<std::uint8_t>(0xAAU));
        std::fill_n(dst_lz4.data(), raw_size, static_cast<std::uint8_t>(0x55U));

        const AionSliceU8 src_slice{comp.data(), comp.size()};
        const AionSliceMutU8 dst_slice{dst_aion.data(), raw_size};
        const std::uint32_t comp_u32 = static_cast<std::uint32_t>(comp.size());
        const std::uint32_t raw_u32 = static_cast<std::uint32_t>(raw_size);

        const std::int32_t aion_ret = aion_fn_lz4__decompress_block(src_slice, dst_slice, comp_u32, raw_u32);
        const int lz4_ret = LZ4_decompress_safe(
            reinterpret_cast<const char*>(comp.data()),
            reinterpret_cast<char*>(dst_lz4.data()),
            static_cast<int>(comp.size()),
            static_cast<int>(raw_size));

        const bool aion_guard_ok = guards_intact(dst_aion, raw_size);
        const bool lz4_guard_ok = guards_intact(dst_lz4, raw_size);
        const bool aion_exact =
            (aion_ret == static_cast<std::int32_t>(raw_size)) &&
            (std::memcmp(dst_aion.data(), tc.raw.data(), raw_size) == 0);
        const bool lz4_exact =
            (lz4_ret == static_cast<int>(raw_size)) &&
            (std::memcmp(dst_lz4.data(), tc.raw.data(), raw_size) == 0);

        const BenchStats aion_stats = run_bench(
            [&]() noexcept -> std::int32_t {
                return aion_fn_lz4__decompress_block(src_slice, dst_slice, comp_u32, raw_u32);
            },
            dst_aion.data(),
            raw_size,
            trials,
            min_trial_ms);

        const BenchStats lz4_stats = run_bench(
            [&]() noexcept -> std::int32_t {
                return static_cast<std::int32_t>(LZ4_decompress_safe(
                    reinterpret_cast<const char*>(comp.data()),
                    reinterpret_cast<char*>(dst_lz4.data()),
                    static_cast<int>(comp.size()),
                    static_cast<int>(raw_size)));
            },
            dst_lz4.data(),
            raw_size,
            trials,
            min_trial_ms);

        std::cout << "CLASS\t" << tc.name
                  << "\t" << raw_size
                  << "\t" << comp.size()
                  << "\t" << aion_ret
                  << "\t" << lz4_ret
                  << "\t" << (aion_exact ? 1 : 0)
                  << "\t" << (lz4_exact ? 1 : 0)
                  << "\t" << (aion_guard_ok ? 1 : 0)
                  << "\t" << (lz4_guard_ok ? 1 : 0)
                  << "\t" << aion_stats.median_mb_s
                  << "\t" << aion_stats.min_mb_s
                  << "\t" << aion_stats.max_mb_s
                  << "\t" << lz4_stats.median_mb_s
                  << "\t" << lz4_stats.min_mb_s
                  << "\t" << lz4_stats.max_mb_s
                  << "\n";
    }
    return 0;
}
"""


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


def run_cmd(cmd: list[str], *, cwd: Path | None = None) -> subprocess.CompletedProcess[bytes]:
    proc = subprocess.run(cmd, cwd=cwd, capture_output=True, check=False)
    if proc.returncode != 0:
        stderr = proc.stderr.decode("utf-8", errors="replace").strip()
        stdout = proc.stdout.decode("utf-8", errors="replace").strip()
        detail = stderr or stdout
        raise RuntimeError(f"command failed ({proc.returncode}): {' '.join(cmd)}: {detail}")
    return proc


def parse_driver_output(stdout_text: str) -> tuple[dict[str, str], dict[str, object], list[dict[str, object]]]:
    meta: dict[str, str] = {}
    empty_info: dict[str, object] = {}
    classes: list[dict[str, object]] = []
    for raw_line in stdout_text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split("\t")
        tag = parts[0]
        if tag == "META" and len(parts) == 3:
            meta[parts[1]] = parts[2]
        elif tag == "EMPTY" and len(parts) == 3:
            aion_empty_ret = int(parts[1])
            liblz4_empty_ret = int(parts[2])
            parity_ok = aion_empty_ret == liblz4_empty_ret
            note = (
                "exact return-code match on src_len == 0"
                if parity_ok
                else (
                    f"src_len == 0 mismatch: aion returned {aion_empty_ret}, "
                    f"liblz4 returned {liblz4_empty_ret}"
                )
            )
            empty_info = {
                "src_len": 0,
                "aion_empty_ret": aion_empty_ret,
                "liblz4_empty_ret": liblz4_empty_ret,
                "parity_ok": parity_ok,
                "note": note,
            }
        elif tag == "CLASS" and len(parts) == 16:
            name = parts[1]
            raw_bytes = int(parts[2])
            comp_bytes = int(parts[3])
            aion_ret = int(parts[4])
            lz4_ret = int(parts[5])
            aion_exact = parts[6] == "1"
            lz4_exact = parts[7] == "1"
            aion_guard_ok = parts[8] == "1"
            lz4_guard_ok = parts[9] == "1"
            aion_med = float(parts[10])
            aion_min = float(parts[11])
            aion_max = float(parts[12])
            lz4_med = float(parts[13])
            lz4_min = float(parts[14])
            lz4_max = float(parts[15])
            parity_ok = aion_exact and lz4_exact and aion_guard_ok and lz4_guard_ok
            classes.append(
                {
                    "payload_class": name,
                    "raw_bytes": raw_bytes,
                    "compressed_bytes": comp_bytes,
                    "compression_ratio": round(raw_bytes / comp_bytes, 4) if comp_bytes else 0.0,
                    "compressed_to_raw_ratio": round(comp_bytes / raw_bytes, 4) if raw_bytes else 0.0,
                    "aion_ret": aion_ret,
                    "liblz4_ret": lz4_ret,
                    "aion_bit_exact": aion_exact,
                    "liblz4_bit_exact": lz4_exact,
                    "aion_guard_ok": aion_guard_ok,
                    "liblz4_guard_ok": lz4_guard_ok,
                    "parity_ok": parity_ok,
                    "aion_mb_s": round(aion_med, 3),
                    "aion_min_mb_s": round(aion_min, 3),
                    "aion_max_mb_s": round(aion_max, 3),
                    "liblz4_mb_s": round(lz4_med, 3),
                    "liblz4_min_mb_s": round(lz4_min, 3),
                    "liblz4_max_mb_s": round(lz4_max, 3),
                    "aion_to_liblz4_ratio": round(aion_med / lz4_med, 4) if lz4_med > 0.0 else 0.0,
                }
            )
    return meta, empty_info, classes


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Benchmark AION lz4.decompress_block vs liblz4 on 4 realistic 64 KiB payload classes."
    )
    parser.add_argument("--aion-bin", default=None, help="Path to pre-built aion CLI binary")
    parser.add_argument(
        "--repo-root",
        default=None,
        help="Path to AION repo/worktree root (defaults to script's ../../)",
    )
    parser.add_argument("--cxx", default="clang++", help="C++23 compiler (default: clang++)")
    parser.add_argument("--march", default="znver4", help="Target -march flag (default: znver4)")
    parser.add_argument(
        "--payload-bytes",
        type=int,
        default=65536,
        help="Uncompressed payload size per class in bytes (default: 65536)",
    )
    parser.add_argument(
        "--trials",
        type=int,
        default=7,
        help="Number of timed trials per class for median throughput (default: 7)",
    )
    parser.add_argument(
        "--min-trial-ms",
        type=int,
        default=50,
        help="Minimum duration per trial in milliseconds (default: 50)",
    )
    parser.add_argument(
        "--strict-empty-parity",
        action="store_true",
        help="Exit non-zero if src_len == 0 return code differs between AION and liblz4",
    )
    parser.add_argument(
        "--example",
        default="examples/lz4_decode.aion",
        help="Relative or absolute path to LZ4 .aion example (default: examples/lz4_decode.aion)",
    )
    args = parser.parse_args()

    repo_root = (
        Path(args.repo_root).resolve()
        if args.repo_root
        else Path(__file__).resolve().parents[2]
    )
    aion_bin = find_aion_bin(args.aion_bin)
    lz4_aion = Path(args.example)
    if not lz4_aion.is_absolute():
        lz4_aion = repo_root / lz4_aion
    runtime_inc = repo_root / "crates" / "aion-runtime" / "c"
    if not lz4_aion.is_file():
        raise FileNotFoundError(f"missing example file: {lz4_aion}")
    if not runtime_inc.is_dir():
        raise FileNotFoundError(f"missing runtime include dir: {runtime_inc}")

    cxx_flags = [
        "-std=c++23",
        "-O3",
        f"-march={args.march}",
        "-Wall",
        "-Wextra",
        "-Werror",
    ]

    with tempfile.TemporaryDirectory(prefix="aion_lz4_corpus_") as tmp_dir:
        tmp_path = Path(tmp_dir)
        emitted_hpp = tmp_path / "lz4_decode_aion.hpp"
        driver_cpp = tmp_path / "lz4_corpus_driver.cpp"
        driver_bin = tmp_path / "lz4_corpus_driver"

        view_proc = run_cmd([aion_bin, "view", str(lz4_aion), "--lang=cpp23"])
        emitted_hpp.write_bytes(view_proc.stdout)
        driver_cpp.write_text(DRIVER_CPP, encoding="utf-8")

        compile_cmd = [
            args.cxx,
            *cxx_flags,
            f"-I{tmp_path}",
            f"-I{runtime_inc}",
            str(driver_cpp),
            "-o",
            str(driver_bin),
            "-llz4",
        ]
        run_cmd(compile_cmd)

        bench_proc = run_cmd(
            [
                str(driver_bin),
                str(args.payload_bytes),
                str(args.trials),
                str(args.min_trial_ms),
            ]
        )
        stdout_text = bench_proc.stdout.decode("utf-8")

    meta, empty_info, classes = parse_driver_output(stdout_text)
    all_payloads_parity_ok = len(classes) == 4 and all(bool(c["parity_ok"]) for c in classes)
    empty_parity_ok = bool(empty_info.get("parity_ok", False))
    overall_parity_ok = all_payloads_parity_ok and empty_parity_ok

    report = {
        "benchmark": "lz4_corpus_bench",
        "aion_bin": aion_bin,
        "example": args.example,
        "cxx": args.cxx,
        "cxx_flags": cxx_flags + ["-llz4"],
        "liblz4_version": meta.get("lz4_version", "unknown"),
        "payload_bytes": args.payload_bytes,
        "trials": args.trials,
        "min_trial_ms": args.min_trial_ms,
        "throughput_unit": "MB/s (1e6 bytes/s)",
        "all_payloads_parity_ok": all_payloads_parity_ok,
        "empty_input_parity": empty_info,
        "overall_parity_ok": overall_parity_ok,
        "payload_classes": classes,
    }
    print(json.dumps(report, indent=2))
    if not all_payloads_parity_ok:
        return 1
    if args.strict_empty_parity and not empty_parity_ok:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
