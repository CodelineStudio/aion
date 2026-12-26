#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Wave 20 #131: Real-world 3-way benchmark (AION vs idiomatic C++23 vs safe Rust 2024)."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import statistics
import struct
import subprocess
import sys
import tempfile


AION_STRICT_KERNELS = """@epoch(1)
@intent("Strict IEEE-754 f32 SAXPY: out[i] = a * x[i] + y[i]")
@provenance(human,1,aion.bench)
@effects(mem.arg_mut)
@fp(strict)
fn bench.saxpy(out:SliceMut<f32>,x:Slice<f32>,y:Slice<f32>,a:f32,n:u32)->u:unit{
  for i:u32 in u32(0)..n{
    set out[i]=alu::add<f32>(alu::mul<f32>(a,x[i]:f32)[rounding=rn],y[i]:f32)[rounding=rn];
  }
}

@epoch(1)
@intent("Wrapping u32 reduction sum over src[0..n]")
@provenance(human,1,aion.bench)
@effects(pure)
@fp(strict)
fn bench.sum_u32(src:Slice<u32>,n:u32)->out:u32{
  let mut acc:u32=u32(0);
  for i:u32 in u32(0)..n{
    set acc=alu::add<u32>(acc,src[i]:u32)[overflow=wrap];
  }
  return acc;
}

@epoch(1)
@intent("Elementwise wrapping u32 hash mix: out[i] = (a[i] + k) ^ (b[i] << 3)")
@provenance(human,1,aion.bench)
@effects(mem.arg_mut)
@fp(strict)
fn bench.hash_mix(out:SliceMut<u32>,a:Slice<u32>,b:Slice<u32>,k:u32,n:u32)->u:unit{
  for i:u32 in u32(0)..n{
    set out[i]=alu::xor<u32>(alu::add<u32>(a[i]:u32,k)[overflow=wrap],alu::shl<u32>(b[i]:u32,u32(3)));
  }
}
"""

AION_DOT_KERNEL = """@epoch(1)
@intent("Reassociative f32 dot product over a[0..n] and b[0..n]")
@provenance(human,1,aion.bench)
@effects(pure)
@fp(reassociative)
fn bench.dot_f32(a:Slice<f32>,b:Slice<f32>,n:u32)->out:f32{
  let mut acc:f32=f32(0.0);
  for i:u32 in u32(0)..n{
    let ai:f32=a[i]:f32;
    let bi:f32=b[i]:f32;
    set acc=alu::fma<f32>(ai,bi,acc)[rounding=rn];
  }
  return acc;
}
"""

AION_STRICT_WRAPPER_CPP = r"""// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include <cstddef>
#include <cstdint>
#include "aion_numeric_strict.hpp"

extern "C" {

void aion_wrap_saxpy(
    float* out_ptr,
    const float* x_ptr,
    const float* y_ptr,
    float a,
    std::uint32_t n) noexcept {
    aion_fn_bench__saxpy(
        aion_rt::AionSliceMut<float>{out_ptr, static_cast<std::size_t>(n)},
        aion_rt::AionSlice<float>{x_ptr, static_cast<std::size_t>(n)},
        aion_rt::AionSlice<float>{y_ptr, static_cast<std::size_t>(n)},
        a,
        n);
}

std::uint32_t aion_wrap_sum_u32(const std::uint32_t* src_ptr, std::uint32_t n) noexcept {
    return aion_fn_bench__sum_u32(
        aion_rt::AionSlice<std::uint32_t>{src_ptr, static_cast<std::size_t>(n)},
        n);
}

void aion_wrap_hash_mix(
    std::uint32_t* out_ptr,
    const std::uint32_t* a_ptr,
    const std::uint32_t* b_ptr,
    std::uint32_t k,
    std::uint32_t n) noexcept {
    aion_fn_bench__hash_mix(
        aion_rt::AionSliceMut<std::uint32_t>{out_ptr, static_cast<std::size_t>(n)},
        aion_rt::AionSlice<std::uint32_t>{a_ptr, static_cast<std::size_t>(n)},
        aion_rt::AionSlice<std::uint32_t>{b_ptr, static_cast<std::size_t>(n)},
        k,
        n);
}

}  // extern "C"
"""

AION_DOT_WRAPPER_CPP = r"""// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include <cstddef>
#include <cstdint>
#include "aion_dot_reassoc.hpp"

extern "C" float aion_wrap_dot_f32(
    const float* a_ptr,
    const float* b_ptr,
    std::uint32_t n) noexcept {
    return aion_fn_bench__dot_f32(
        aion_rt::AionSlice<float>{a_ptr, static_cast<std::size_t>(n)},
        aion_rt::AionSlice<float>{b_ptr, static_cast<std::size_t>(n)},
        n);
}
"""

AION_CSV_WRAPPER_CPP = r"""// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include <cstddef>
#include <cstdint>
#include "aion_csv_stats.hpp"

extern "C" std::uint32_t aion_wrap_csv_stats(
    const std::uint8_t* data_ptr,
    std::size_t data_len,
    std::uint32_t n,
    std::uint64_t* out_ptr,
    std::size_t out_len) noexcept {
    return aion_fn_csv__scan_u64_fields(
        AionSliceU8{data_ptr, data_len},
        n,
        aion_rt::AionSliceMut<std::uint64_t>{out_ptr, out_len});
}
"""

CPP_DRIVER = r"""// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include <algorithm>
#include <array>
#include <bit>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <limits>
#include <string>
#include <vector>

extern "C" {
void aion_wrap_saxpy(float* out_ptr, const float* x_ptr, const float* y_ptr, float a, std::uint32_t n) noexcept;
float aion_wrap_dot_f32(const float* a_ptr, const float* b_ptr, std::uint32_t n) noexcept;
std::uint32_t aion_wrap_sum_u32(const std::uint32_t* src_ptr, std::uint32_t n) noexcept;
void aion_wrap_hash_mix(std::uint32_t* out_ptr, const std::uint32_t* a_ptr, const std::uint32_t* b_ptr, std::uint32_t k, std::uint32_t n) noexcept;
std::uint32_t aion_wrap_csv_stats(const std::uint8_t* data_ptr, std::size_t data_len, std::uint32_t n, std::uint64_t* out_ptr, std::size_t out_len) noexcept;
}

namespace {

inline std::uint64_t xorshift64(std::uint64_t& state) noexcept {
    std::uint64_t x = state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    state = x;
    return x;
}

inline void black_box_u32(std::uint32_t v) noexcept {
    __asm__ __volatile__("" : "+r"(v) : : "memory");
}

inline void black_box_f32(float v) noexcept {
    std::uint32_t bits = std::bit_cast<std::uint32_t>(v);
    __asm__ __volatile__("" : "+r"(bits) : : "memory");
}

inline void black_box_ptr(const void* p) noexcept {
    __asm__ __volatile__("" : : "r"(p) : "memory");
}

inline void clobber_mem() noexcept {
    __asm__ __volatile__("" : : : "memory");
}

inline std::uint64_t fnv1a_u32_slice(const std::uint32_t* data, std::size_t n) noexcept {
    std::uint64_t h = UINT64_C(14695981039346656037);
    for (std::size_t i = 0; i < n; ++i) {
        h ^= static_cast<std::uint64_t>(data[i]);
        h *= UINT64_C(1099511628211);
    }
    return h;
}

inline std::uint64_t fnv1a_f32_slice(const float* data, std::size_t n) noexcept {
    std::uint64_t h = UINT64_C(14695981039346656037);
    for (std::size_t i = 0; i < n; ++i) {
        h ^= static_cast<std::uint64_t>(std::bit_cast<std::uint32_t>(data[i]));
        h *= UINT64_C(1099511628211);
    }
    return h;
}

inline std::uint64_t fnv1a_bytes(const std::uint8_t* data, std::size_t n) noexcept {
    std::uint64_t h = UINT64_C(14695981039346656037);
    for (std::size_t i = 0; i < n; ++i) {
        h ^= static_cast<std::uint64_t>(data[i]);
        h *= UINT64_C(1099511628211);
    }
    return h;
}

std::vector<std::uint8_t> gen_csv_1mib(std::size_t target_bytes) {
    std::uint64_t rng = UINT64_C(0xD6E8FEB86659FD93);
    std::vector<std::uint8_t> out;
    out.reserve(target_bytes);
    std::size_t col = 0;
    while (out.size() < target_bytes) {
        const std::uint64_t r = xorshift64(rng);
        const std::uint32_t digits = static_cast<std::uint32_t>((r % 12ULL) + 1ULL);
        std::uint64_t mod = 1ULL;
        for (std::uint32_t d = 0; d < digits; ++d) {
            mod *= 10ULL;
        }
        const std::uint64_t val = (r >> 8) % mod;
        const std::string num = std::to_string(val);
        for (const char ch : num) {
            if (out.size() == target_bytes) {
                break;
            }
            out.push_back(static_cast<std::uint8_t>(ch));
        }
        if (out.size() == target_bytes) {
            break;
        }
        ++col;
        if (col == 8) {
            col = 0;
            if ((r & 1ULL) == 0ULL) {
                out.push_back(static_cast<std::uint8_t>('\r'));
                if (out.size() == target_bytes) {
                    break;
                }
            }
            out.push_back(static_cast<std::uint8_t>('\n'));
        } else {
            out.push_back(static_cast<std::uint8_t>(','));
            if (((r >> 4) & 3ULL) == 0ULL && out.size() < target_bytes) {
                out.push_back(static_cast<std::uint8_t>(' '));
            }
        }
    }
    return out;
}

// --- Idiomatic hand-written C++23 baselines ---

__attribute__((noinline)) void cpp23_saxpy(
    float* __restrict out,
    const float* __restrict x,
    const float* __restrict y,
    float a,
    std::uint32_t n) noexcept {
#if defined(__clang__)
#pragma clang fp contract(off)
#endif
    for (std::size_t i = 0; i < static_cast<std::size_t>(n); ++i) {
        out[i] = (a * x[i]) + y[i];
    }
}

__attribute__((noinline)) float cpp23_dot_f32(
    const float* __restrict a,
    const float* __restrict b,
    std::uint32_t n) noexcept {
#if defined(__clang__)
#pragma clang fp contract(fast)
#endif
    const std::size_t len = static_cast<std::size_t>(n);
    std::array<float, 8> acc{};
    std::size_t i = 0;
    for (; i + 8 <= len; i += 8) {
        for (std::size_t lane = 0; lane < 8; ++lane) {
            acc[lane] = std::fma(a[i + lane], b[i + lane], acc[lane]);
        }
    }
    float tail = 0.0f;
    for (; i < len; ++i) {
        tail = std::fma(a[i], b[i], tail);
    }
    return ((acc[0] + acc[1]) + (acc[2] + acc[3])) +
           ((acc[4] + acc[5]) + (acc[6] + acc[7])) + tail;
}

__attribute__((noinline)) std::uint32_t cpp23_sum_u32(
    const std::uint32_t* __restrict src,
    std::uint32_t n) noexcept {
    std::uint32_t acc = 0U;
    for (std::size_t i = 0; i < static_cast<std::size_t>(n); ++i) {
        acc += src[i];
    }
    return acc;
}

__attribute__((noinline)) void cpp23_hash_mix(
    std::uint32_t* __restrict out,
    const std::uint32_t* __restrict a,
    const std::uint32_t* __restrict b,
    std::uint32_t k,
    std::uint32_t n) noexcept {
    for (std::size_t i = 0; i < static_cast<std::size_t>(n); ++i) {
        out[i] = (a[i] + k) ^ (b[i] << 3U);
    }
}

__attribute__((noinline)) std::uint32_t cpp23_csv_stats(
    const std::uint8_t* data,
    std::size_t data_len,
    std::uint32_t n,
    std::uint64_t* out,
    std::size_t out_len) noexcept {
    if (static_cast<std::uint64_t>(n) > data_len || out_len < 4U) {
        return 0U;
    }
    std::uint64_t cur = 0ULL;
    bool in_num = false;
    std::uint64_t count = 0ULL;
    std::uint64_t sum = 0ULL;
    std::uint64_t min_val = std::numeric_limits<std::uint64_t>::max();
    std::uint64_t max_val = 0ULL;
    for (std::size_t i = 0; i < static_cast<std::size_t>(n); ++i) {
        const std::uint8_t b = data[i];
        if (b >= 48U && b <= 57U) {
            cur = cur * 10ULL + static_cast<std::uint64_t>(b - 48U);
            in_num = true;
        } else if ((b == 44U || b == 10U || b == 13U || b == 32U) && in_num) {
            ++count;
            sum += cur;
            if (cur < min_val) {
                min_val = cur;
            }
            if (cur > max_val) {
                max_val = cur;
            }
            cur = 0ULL;
            in_num = false;
        }
    }
    if (in_num) {
        ++count;
        sum += cur;
        if (cur < min_val) {
            min_val = cur;
        }
        if (cur > max_val) {
            max_val = cur;
        }
    }
    out[0] = count;
    out[1] = sum;
    out[2] = min_val;
    out[3] = max_val;
    return static_cast<std::uint32_t>(count);
}

template <typename Fn>
double median_of_samples(int samples, int iters, Fn&& fn) {
    // Warmup
    for (int w = 0; w < std::max(2, iters / 10); ++w) {
        fn();
    }
    std::vector<double> ns_per_call;
    ns_per_call.reserve(static_cast<std::size_t>(samples));
    for (int s = 0; s < samples; ++s) {
        clobber_mem();
        const auto t0 = std::chrono::steady_clock::now();
        for (int i = 0; i < iters; ++i) {
            fn();
        }
        const auto t1 = std::chrono::steady_clock::now();
        clobber_mem();
        const double elapsed_ns =
            static_cast<double>(std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count());
        ns_per_call.push_back(elapsed_ns / static_cast<double>(iters));
    }
    std::sort(ns_per_call.begin(), ns_per_call.end());
    return ns_per_call[ns_per_call.size() / 2U];
}

void print_hex_u64(std::uint64_t v) {
    std::cout << "0x" << std::hex << std::setw(16) << std::setfill('0') << v << std::dec;
}

void print_hex_u32(std::uint32_t v) {
    std::cout << "0x" << std::hex << std::setw(8) << std::setfill('0') << v << std::dec;
}

bool check_csv_edge_cases() {
    struct Case {
        const char* text;
        std::uint64_t count;
        std::uint64_t sum;
        std::uint64_t min_val;
        std::uint64_t max_val;
        std::uint32_t rc;
    };
    constexpr std::uint64_t kMax = std::numeric_limits<std::uint64_t>::max();
    constexpr std::array<Case, 4> kCases = {{
        {"", 0ULL, 0ULL, kMax, 0ULL, 0U},
        {"42", 1ULL, 42ULL, 42ULL, 42ULL, 1U},
        {"1, 2\r\n3\n4 5", 5ULL, 15ULL, 1ULL, 5ULL, 5U},
        {"18446744073709551615,2", 2ULL, 1ULL, 2ULL, kMax, 2U},
    }};
    for (const auto& c : kCases) {
        const auto* ptr = reinterpret_cast<const std::uint8_t*>(c.text);
        const std::size_t len = std::strlen(c.text);
        std::array<std::uint64_t, 4> out_aion{};
        std::array<std::uint64_t, 4> out_cpp{};
        const std::uint32_t rc_aion = aion_wrap_csv_stats(ptr, len, static_cast<std::uint32_t>(len), out_aion.data(), out_aion.size());
        const std::uint32_t rc_cpp = cpp23_csv_stats(ptr, len, static_cast<std::uint32_t>(len), out_cpp.data(), out_cpp.size());
        if (rc_aion != c.rc || rc_cpp != c.rc) {
            return false;
        }
        const std::array<std::uint64_t, 4> exp = {c.count, c.sum, c.min_val, c.max_val};
        if (out_aion != exp || out_cpp != exp) {
            return false;
        }
    }
    const std::uint8_t dummy[2] = {static_cast<std::uint8_t>('1'), static_cast<std::uint8_t>('2')};
    std::array<std::uint64_t, 4> out{};
    if (aion_wrap_csv_stats(dummy, 2U, 3U, out.data(), out.size()) != 0U) {
        return false;
    }
    if (aion_wrap_csv_stats(dummy, 2U, 2U, out.data(), 3U) != 0U) {
        return false;
    }
    if (cpp23_csv_stats(dummy, 2U, 3U, out.data(), out.size()) != 0U) {
        return false;
    }
    if (cpp23_csv_stats(dummy, 2U, 2U, out.data(), 3U) != 0U) {
        return false;
    }
    return true;
}

}  // namespace

int main(int argc, char** argv) {
    int samples = 9;
    int iters_scale = 1;
    if (argc >= 2) {
        samples = std::max(1, std::atoi(argv[1]));
    }
    if (argc >= 3) {
        iters_scale = std::max(1, std::atoi(argv[2]));
    }

    constexpr std::uint32_t kSaxpyN = 65536U;
    constexpr std::uint32_t kDotN = 4096U;
    constexpr std::uint32_t kSumN = 65536U;
    constexpr std::uint32_t kMixN = 65536U;
    constexpr std::uint32_t kCsvN = 1048576U;
    constexpr float kSaxpyA = 1.375f;
    constexpr std::uint32_t kMixK = UINT32_C(0xA5A55A5A);

    std::uint64_t rng = UINT64_C(0x9E3779B97F4A7C15);

    // 1. SAXPY data
    std::vector<float> sx(kSaxpyN), sy(kSaxpyN), sout_aion(kSaxpyN), sout_cpp(kSaxpyN);
    for (std::uint32_t i = 0; i < kSaxpyN; ++i) {
        const std::uint64_t r = xorshift64(rng);
        sx[i] = static_cast<float>(static_cast<std::int32_t>(r & 0x3FFULL) - 512) * 0.03125f;
        sy[i] = static_cast<float>(static_cast<std::int32_t>((r >> 10) & 0x3FFULL) - 512) * 0.015625f;
    }

    // 2. dot_f32 data
    std::vector<float> da(kDotN), db(kDotN);
    for (std::uint32_t i = 0; i < kDotN; ++i) {
        const std::uint64_t r = xorshift64(rng);
        da[i] = static_cast<float>(static_cast<std::int32_t>(r & 0x1FFULL) - 256) * (1.0f / 256.0f);
        db[i] = static_cast<float>(static_cast<std::int32_t>((r >> 9) & 0x1FFULL) - 256) * (1.0f / 256.0f);
    }

    // 3. sum_u32 data
    std::vector<std::uint32_t> u_src(kSumN);
    for (std::uint32_t i = 0; i < kSumN; ++i) {
        const std::uint64_t r = xorshift64(rng);
        u_src[i] = static_cast<std::uint32_t>(r ^ (r >> 32));
    }

    // 4. hash_mix data
    std::vector<std::uint32_t> ma(kMixN), mb(kMixN), mout_aion(kMixN), mout_cpp(kMixN);
    for (std::uint32_t i = 0; i < kMixN; ++i) {
        ma[i] = static_cast<std::uint32_t>(xorshift64(rng));
        mb[i] = static_cast<std::uint32_t>(xorshift64(rng));
    }

    // 5. csv_stats 1 MiB data
    const std::vector<std::uint8_t> csv_buf = gen_csv_1mib(kCsvN);
    const std::uint64_t csv_input_hash = fnv1a_bytes(csv_buf.data(), csv_buf.size());
    std::array<std::uint64_t, 4> csv_out_aion{};
    std::array<std::uint64_t, 4> csv_out_cpp{};

    // Parity verification runs
    aion_wrap_saxpy(sout_aion.data(), sx.data(), sy.data(), kSaxpyA, kSaxpyN);
    cpp23_saxpy(sout_cpp.data(), sx.data(), sy.data(), kSaxpyA, kSaxpyN);
    bool saxpy_pair_ok = true;
    for (std::uint32_t i = 0; i < kSaxpyN; ++i) {
        if (std::bit_cast<std::uint32_t>(sout_aion[i]) != std::bit_cast<std::uint32_t>(sout_cpp[i])) {
            saxpy_pair_ok = false;
            break;
        }
    }
    const std::uint64_t saxpy_hash_aion = fnv1a_f32_slice(sout_aion.data(), kSaxpyN);
    const std::uint64_t saxpy_hash_cpp = fnv1a_f32_slice(sout_cpp.data(), kSaxpyN);

    const float dot_aion = aion_wrap_dot_f32(da.data(), db.data(), kDotN);
    const float dot_cpp = cpp23_dot_f32(da.data(), db.data(), kDotN);

    const std::uint32_t sum_aion = aion_wrap_sum_u32(u_src.data(), kSumN);
    const std::uint32_t sum_cpp = cpp23_sum_u32(u_src.data(), kSumN);

    aion_wrap_hash_mix(mout_aion.data(), ma.data(), mb.data(), kMixK, kMixN);
    cpp23_hash_mix(mout_cpp.data(), ma.data(), mb.data(), kMixK, kMixN);
    bool mix_pair_ok = (mout_aion == mout_cpp);
    const std::uint64_t mix_hash_aion = fnv1a_u32_slice(mout_aion.data(), kMixN);
    const std::uint64_t mix_hash_cpp = fnv1a_u32_slice(mout_cpp.data(), kMixN);

    const std::uint32_t csv_rc_aion = aion_wrap_csv_stats(csv_buf.data(), csv_buf.size(), kCsvN, csv_out_aion.data(), csv_out_aion.size());
    const std::uint32_t csv_rc_cpp = cpp23_csv_stats(csv_buf.data(), csv_buf.size(), kCsvN, csv_out_cpp.data(), csv_out_cpp.size());
    const bool csv_edges_ok = check_csv_edge_cases();

    // Benchmarks (median-of-samples)
    const int saxpy_iters = 200 * iters_scale;
    const int dot_iters = 2000 * iters_scale;
    const int sum_iters = 500 * iters_scale;
    const int mix_iters = 200 * iters_scale;
    const int csv_iters = 20 * iters_scale;

    const double saxpy_aion_ns = median_of_samples(samples, saxpy_iters, [&]() {
        aion_wrap_saxpy(sout_aion.data(), sx.data(), sy.data(), kSaxpyA, kSaxpyN);
        black_box_ptr(sout_aion.data());
    });
    const double saxpy_cpp_ns = median_of_samples(samples, saxpy_iters, [&]() {
        cpp23_saxpy(sout_cpp.data(), sx.data(), sy.data(), kSaxpyA, kSaxpyN);
        black_box_ptr(sout_cpp.data());
    });

    const double dot_aion_ns = median_of_samples(samples, dot_iters, [&]() {
        black_box_f32(aion_wrap_dot_f32(da.data(), db.data(), kDotN));
    });
    const double dot_cpp_ns = median_of_samples(samples, dot_iters, [&]() {
        black_box_f32(cpp23_dot_f32(da.data(), db.data(), kDotN));
    });

    const double sum_aion_ns = median_of_samples(samples, sum_iters, [&]() {
        black_box_u32(aion_wrap_sum_u32(u_src.data(), kSumN));
    });
    const double sum_cpp_ns = median_of_samples(samples, sum_iters, [&]() {
        black_box_u32(cpp23_sum_u32(u_src.data(), kSumN));
    });

    const double mix_aion_ns = median_of_samples(samples, mix_iters, [&]() {
        aion_wrap_hash_mix(mout_aion.data(), ma.data(), mb.data(), kMixK, kMixN);
        black_box_ptr(mout_aion.data());
    });
    const double mix_cpp_ns = median_of_samples(samples, mix_iters, [&]() {
        cpp23_hash_mix(mout_cpp.data(), ma.data(), mb.data(), kMixK, kMixN);
        black_box_ptr(mout_cpp.data());
    });

    const double csv_aion_ns = median_of_samples(samples, csv_iters, [&]() {
        const std::uint32_t rc = aion_wrap_csv_stats(csv_buf.data(), csv_buf.size(), kCsvN, csv_out_aion.data(), csv_out_aion.size());
        black_box_u32(rc);
        black_box_ptr(csv_out_aion.data());
    });
    const double csv_cpp_ns = median_of_samples(samples, csv_iters, [&]() {
        const std::uint32_t rc = cpp23_csv_stats(csv_buf.data(), csv_buf.size(), kCsvN, csv_out_cpp.data(), csv_out_cpp.size());
        black_box_u32(rc);
        black_box_ptr(csv_out_cpp.data());
    });

    std::cout << std::fixed << std::setprecision(2);
    std::cout << "CSV_INPUT_HASH\t";
    print_hex_u64(csv_input_hash);
    std::cout << "\n";
    std::cout << "CSV_EDGES_OK\t" << (csv_edges_ok ? 1 : 0) << "\n";

    std::cout << "TASK\tsaxpy\t" << saxpy_aion_ns << "\t" << saxpy_cpp_ns
              << "\t" << (saxpy_pair_ok ? 1 : 0) << "\t";
    print_hex_u64(saxpy_hash_aion);
    std::cout << "\t";
    print_hex_u64(saxpy_hash_cpp);
    std::cout << "\n";

    std::cout << "TASK\tdot_f32\t" << dot_aion_ns << "\t" << dot_cpp_ns << "\t";
    print_hex_u32(std::bit_cast<std::uint32_t>(dot_aion));
    std::cout << "\t";
    print_hex_u32(std::bit_cast<std::uint32_t>(dot_cpp));
    std::cout << "\n";

    std::cout << "TASK\tsum_u32\t" << sum_aion_ns << "\t" << sum_cpp_ns << "\t";
    print_hex_u32(sum_aion);
    std::cout << "\t";
    print_hex_u32(sum_cpp);
    std::cout << "\n";

    std::cout << "TASK\thash_mix\t" << mix_aion_ns << "\t" << mix_cpp_ns
              << "\t" << (mix_pair_ok ? 1 : 0) << "\t";
    print_hex_u64(mix_hash_aion);
    std::cout << "\t";
    print_hex_u64(mix_hash_cpp);
    std::cout << "\n";

    std::cout << "TASK\tcsv_stats\t" << csv_aion_ns << "\t" << csv_cpp_ns
              << "\t" << csv_rc_aion << "\t" << csv_out_aion[0] << "\t" << csv_out_aion[1]
              << "\t" << csv_out_aion[2] << "\t" << csv_out_aion[3]
              << "\t" << csv_rc_cpp << "\t" << csv_out_cpp[0] << "\t" << csv_out_cpp[1]
              << "\t" << csv_out_cpp[2] << "\t" << csv_out_cpp[3] << "\n";

    return 0;
}
"""

RUST_DRIVER = r"""// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#![forbid(unsafe_code)]

use std::env;
use std::hint::black_box;
use std::time::Instant;

#[inline]
fn xorshift64(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

#[inline]
fn fnv1a_u32_slice(data: &[u32]) -> u64 {
    let mut h: u64 = 14695981039346656037;
    for &w in data {
        h ^= u64::from(w);
        h = h.wrapping_mul(1099511628211);
    }
    h
}

#[inline]
fn fnv1a_f32_slice(data: &[f32]) -> u64 {
    let mut h: u64 = 14695981039346656037;
    for &f in data {
        h ^= u64::from(f.to_bits());
        h = h.wrapping_mul(1099511628211);
    }
    h
}

#[inline]
fn fnv1a_bytes(data: &[u8]) -> u64 {
    let mut h: u64 = 14695981039346656037;
    for &b in data {
        h ^= u64::from(b);
        h = h.wrapping_mul(1099511628211);
    }
    h
}

fn gen_csv_1mib(target_bytes: usize) -> Vec<u8> {
    let mut rng: u64 = 0xD6E8FEB86659FD93;
    let mut out = Vec::with_capacity(target_bytes);
    let mut col: usize = 0;
    while out.len() < target_bytes {
        let r = xorshift64(&mut rng);
        let digits = (r % 12) + 1;
        let mut modulo: u64 = 1;
        for _ in 0..digits {
            modulo *= 10;
        }
        let val = (r >> 8) % modulo;
        let s = val.to_string();
        for b in s.bytes() {
            if out.len() == target_bytes {
                break;
            }
            out.push(b);
        }
        if out.len() == target_bytes {
            break;
        }
        col += 1;
        if col == 8 {
            col = 0;
            if (r & 1) == 0 {
                out.push(b'\r');
                if out.len() == target_bytes {
                    break;
                }
            }
            out.push(b'\n');
        } else {
            out.push(b',');
            if ((r >> 4) & 3) == 0 && out.len() < target_bytes {
                out.push(b' ');
            }
        }
    }
    out
}

#[inline(never)]
fn rust_saxpy(out: &mut [f32], x: &[f32], y: &[f32], a: f32) {
    for ((o, &xi), &yi) in out.iter_mut().zip(x.iter()).zip(y.iter()) {
        *o = a * xi + yi;
    }
}

#[inline(never)]
fn rust_dot_f32(a: &[f32], b: &[f32]) -> f32 {
    let mut acc = [0.0f32; 8];
    let mut ac = a.chunks_exact(8);
    let mut bc = b.chunks_exact(8);
    for (ax, bx) in ac.by_ref().zip(bc.by_ref()) {
        for lane in 0..8 {
            acc[lane] = ax[lane].mul_add(bx[lane], acc[lane]);
        }
    }
    let mut tail = 0.0f32;
    for (&x, &y) in ac.remainder().iter().zip(bc.remainder().iter()) {
        tail = x.mul_add(y, tail);
    }
    ((acc[0] + acc[1]) + (acc[2] + acc[3])) + ((acc[4] + acc[5]) + (acc[6] + acc[7])) + tail
}

#[inline(never)]
fn rust_sum_u32(src: &[u32]) -> u32 {
    src.iter().copied().fold(0u32, u32::wrapping_add)
}

#[inline(never)]
fn rust_hash_mix(out: &mut [u32], a: &[u32], b: &[u32], k: u32) {
    for ((o, &ai), &bi) in out.iter_mut().zip(a.iter()).zip(b.iter()) {
        *o = ai.wrapping_add(k) ^ (bi << 3);
    }
}

#[inline(never)]
fn rust_csv_stats(data: &[u8], out: &mut [u64; 4]) -> u32 {
    let mut cur: u64 = 0;
    let mut in_num = false;
    let mut count: u64 = 0;
    let mut sum: u64 = 0;
    let mut min_val: u64 = u64::MAX;
    let mut max_val: u64 = 0;
    for &b in data {
        if (b'0'..=b'9').contains(&b) {
            cur = cur.wrapping_mul(10).wrapping_add(u64::from(b - b'0'));
            in_num = true;
        } else if matches!(b, b',' | b'\n' | b'\r' | b' ') && in_num {
            count = count.wrapping_add(1);
            sum = sum.wrapping_add(cur);
            if cur < min_val {
                min_val = cur;
            }
            if cur > max_val {
                max_val = cur;
            }
            cur = 0;
            in_num = false;
        }
    }
    if in_num {
        count = count.wrapping_add(1);
        sum = sum.wrapping_add(cur);
        if cur < min_val {
            min_val = cur;
        }
        if cur > max_val {
            max_val = cur;
        }
    }
    out[0] = count;
    out[1] = sum;
    out[2] = min_val;
    out[3] = max_val;
    count as u32
}

fn median_of_samples<F: FnMut()>(samples: usize, iters: usize, mut f: F) -> f64 {
    let warmup = (iters / 10).max(2);
    for _ in 0..warmup {
        f();
    }
    let mut vals = Vec::with_capacity(samples);
    for _ in 0..samples {
        let t0 = Instant::now();
        for _ in 0..iters {
            f();
        }
        let elapsed_ns = t0.elapsed().as_nanos() as f64;
        vals.push(elapsed_ns / (iters as f64));
    }
    vals.sort_by(|a, b| a.total_cmp(b));
    vals[vals.len() / 2]
}

fn check_csv_edge_cases() -> bool {
    let cases: &[(&[u8], [u64; 4], u32)] = &[
        (b"", [0, 0, u64::MAX, 0], 0),
        (b"42", [1, 42, 42, 42], 1),
        (b"1, 2\r\n3\n4 5", [5, 15, 1, 5], 5),
        (b"18446744073709551615,2", [2, 1, 2, u64::MAX], 2),
    ];
    for &(input, expected, exp_rc) in cases {
        let mut out = [0u64; 4];
        let rc = rust_csv_stats(input, &mut out);
        if rc != exp_rc || out != expected {
            return false;
        }
    }
    true
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let samples: usize = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(9).max(1);
    let iters_scale: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(1).max(1);

    const SAXPY_N: usize = 65536;
    const DOT_N: usize = 4096;
    const SUM_N: usize = 65536;
    const MIX_N: usize = 65536;
    const CSV_N: usize = 1048576;
    const SAXPY_A: f32 = 1.375f32;
    const MIX_K: u32 = 0xA5A55A5A;

    let mut rng: u64 = 0x9E3779B97F4A7C15;

    let mut sx = vec![0.0f32; SAXPY_N];
    let mut sy = vec![0.0f32; SAXPY_N];
    let mut sout = vec![0.0f32; SAXPY_N];
    for i in 0..SAXPY_N {
        let r = xorshift64(&mut rng);
        sx[i] = ((r & 0x3FF) as i32 - 512) as f32 * 0.03125f32;
        sy[i] = (((r >> 10) & 0x3FF) as i32 - 512) as f32 * 0.015625f32;
    }

    let mut da = vec![0.0f32; DOT_N];
    let mut db = vec![0.0f32; DOT_N];
    for i in 0..DOT_N {
        let r = xorshift64(&mut rng);
        da[i] = ((r & 0x1FF) as i32 - 256) as f32 * (1.0f32 / 256.0f32);
        db[i] = (((r >> 9) & 0x1FF) as i32 - 256) as f32 * (1.0f32 / 256.0f32);
    }

    let mut u_src = vec![0u32; SUM_N];
    for w in &mut u_src {
        let r = xorshift64(&mut rng);
        *w = (r ^ (r >> 32)) as u32;
    }

    let mut ma = vec![0u32; MIX_N];
    let mut mb = vec![0u32; MIX_N];
    let mut mout = vec![0u32; MIX_N];
    for i in 0..MIX_N {
        ma[i] = xorshift64(&mut rng) as u32;
        mb[i] = xorshift64(&mut rng) as u32;
    }

    let csv_buf = gen_csv_1mib(CSV_N);
    let csv_input_hash = fnv1a_bytes(&csv_buf);
    let mut csv_out = [0u64; 4];

    // Parity values
    rust_saxpy(&mut sout, &sx, &sy, SAXPY_A);
    let saxpy_hash = fnv1a_f32_slice(&sout);

    let dot_val = rust_dot_f32(&da, &db);
    let sum_val = rust_sum_u32(&u_src);

    rust_hash_mix(&mut mout, &ma, &mb, MIX_K);
    let mix_hash = fnv1a_u32_slice(&mout);

    let csv_rc = rust_csv_stats(&csv_buf, &mut csv_out);
    let csv_edges_ok = check_csv_edge_cases();

    // Benchmarks (median-of-samples)
    let saxpy_iters = 200 * iters_scale;
    let dot_iters = 2000 * iters_scale;
    let sum_iters = 500 * iters_scale;
    let mix_iters = 200 * iters_scale;
    let csv_iters = 20 * iters_scale;

    let saxpy_ns = median_of_samples(samples, saxpy_iters, || {
        rust_saxpy(black_box(&mut sout), black_box(&sx), black_box(&sy), black_box(SAXPY_A));
        black_box(&sout);
    });
    let dot_ns = median_of_samples(samples, dot_iters, || {
        black_box(rust_dot_f32(black_box(&da), black_box(&db)));
    });
    let sum_ns = median_of_samples(samples, sum_iters, || {
        black_box(rust_sum_u32(black_box(&u_src)));
    });
    let mix_ns = median_of_samples(samples, mix_iters, || {
        rust_hash_mix(black_box(&mut mout), black_box(&ma), black_box(&mb), black_box(MIX_K));
        black_box(&mout);
    });
    let csv_ns = median_of_samples(samples, csv_iters, || {
        let rc = rust_csv_stats(black_box(&csv_buf), black_box(&mut csv_out));
        black_box(rc);
        black_box(&csv_out);
    });

    println!("CSV_INPUT_HASH\t0x{csv_input_hash:016x}");
    println!("CSV_EDGES_OK\t{}", if csv_edges_ok { 1 } else { 0 });
    println!("TASK\tsaxpy\t{saxpy_ns:.2}\t0x{saxpy_hash:016x}");
    println!("TASK\tdot_f32\t{dot_ns:.2}\t0x{:08x}", dot_val.to_bits());
    println!("TASK\tsum_u32\t{sum_ns:.2}\t0x{sum_val:08x}");
    println!("TASK\thash_mix\t{mix_ns:.2}\t0x{mix_hash:016x}");
    println!(
        "TASK\tcsv_stats\t{csv_ns:.2}\t{csv_rc}\t{}\t{}\t{}\t{}",
        csv_out[0], csv_out[1], csv_out[2], csv_out[3]
    );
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


def run_cmd(cmd: list[str]) -> subprocess.CompletedProcess[bytes]:
    proc = subprocess.run(cmd, capture_output=True, check=False, shell=False)
    if proc.returncode != 0:
        stderr = proc.stderr.decode("utf-8", errors="replace").strip()
        stdout = proc.stdout.decode("utf-8", errors="replace").strip()
        raise RuntimeError(
            f"command failed ({proc.returncode}): {' '.join(cmd)}: {stderr or stdout}"
        )
    return proc


def hex_u32_to_f32(tok: str) -> float:
    raw = bytes.fromhex(tok.removeprefix("0x").zfill(8))
    return float(struct.unpack(">f", raw)[0])


def parse_cpp_output(text: str) -> tuple[str, bool, dict[str, dict[str, object]]]:
    csv_hash = ""
    csv_edges_ok = False
    tasks: dict[str, dict[str, object]] = {}
    for line in text.splitlines():
        parts = line.split("\t")
        if not parts:
            continue
        if parts[0] == "CSV_INPUT_HASH" and len(parts) == 2:
            csv_hash = parts[1]
        elif parts[0] == "CSV_EDGES_OK" and len(parts) == 2:
            csv_edges_ok = parts[1] == "1"
        elif parts[0] == "TASK" and len(parts) >= 4:
            name = parts[1]
            aion_ns = float(parts[2])
            cpp_ns = float(parts[3])
            if name in ("saxpy", "hash_mix"):
                tasks[name] = {
                    "aion_ns": aion_ns,
                    "cpp23_ns": cpp_ns,
                    "pair_ok": parts[4] == "1",
                    "aion_hash": parts[5],
                    "cpp_hash": parts[6],
                }
            elif name == "dot_f32":
                tasks[name] = {
                    "aion_ns": aion_ns,
                    "cpp23_ns": cpp_ns,
                    "aion_bits": parts[4],
                    "cpp_bits": parts[5],
                }
            elif name == "sum_u32":
                tasks[name] = {
                    "aion_ns": aion_ns,
                    "cpp23_ns": cpp_ns,
                    "aion_val": parts[4],
                    "cpp_val": parts[5],
                }
            elif name == "csv_stats":
                tasks[name] = {
                    "aion_ns": aion_ns,
                    "cpp23_ns": cpp_ns,
                    "aion_tuple": [int(x) for x in parts[4:9]],
                    "cpp_tuple": [int(x) for x in parts[9:14]],
                }
    return csv_hash, csv_edges_ok, tasks


def parse_rust_output(text: str) -> tuple[str, bool, dict[str, dict[str, object]]]:
    csv_hash = ""
    csv_edges_ok = False
    tasks: dict[str, dict[str, object]] = {}
    for line in text.splitlines():
        parts = line.split("\t")
        if not parts:
            continue
        if parts[0] == "CSV_INPUT_HASH" and len(parts) == 2:
            csv_hash = parts[1]
        elif parts[0] == "CSV_EDGES_OK" and len(parts) == 2:
            csv_edges_ok = parts[1] == "1"
        elif parts[0] == "TASK" and len(parts) >= 3:
            name = parts[1]
            rust_ns = float(parts[2])
            if name in ("saxpy", "hash_mix"):
                tasks[name] = {"rust_ns": rust_ns, "rust_hash": parts[3]}
            elif name == "dot_f32":
                tasks[name] = {"rust_ns": rust_ns, "rust_bits": parts[3]}
            elif name == "sum_u32":
                tasks[name] = {"rust_ns": rust_ns, "rust_val": parts[3]}
            elif name == "csv_stats":
                tasks[name] = {
                    "rust_ns": rust_ns,
                    "rust_tuple": [int(x) for x in parts[3:8]],
                }
    return csv_hash, csv_edges_ok, tasks


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Real-world 3-way benchmark: AION vs idiomatic C++23 vs safe Rust 2024."
    )
    parser.add_argument("--aion-bin", default=None, help="Path to aion binary.")
    parser.add_argument("--cxx", default="clang++", help="C++23 compiler (default: clang++).")
    parser.add_argument("--rustc", default="rustc", help="Rust compiler (default: rustc).")
    parser.add_argument("--march", default="znver4", help="Target -march for clang++ (default: znver4).")
    parser.add_argument(
        "--rust-target-cpu",
        default="native",
        help="Target CPU for rustc -C target-cpu=... (default: native).",
    )
    parser.add_argument("--samples", type=int, default=9, help="Timing samples per task (default: 9).")
    parser.add_argument(
        "--iters-scale",
        type=int,
        default=1,
        help="Multiplier for per-sample iteration count (default: 1).",
    )
    parser.add_argument(
        "--csv-example",
        default="examples/csv_stats.aion",
        help="Path to csv_stats.aion relative to repo root.",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    repo_root = Path(__file__).resolve().parents[2]
    aion_bin = find_aion_bin(args.aion_bin)
    runtime_inc = repo_root / "crates" / "aion-runtime" / "c"
    csv_aion = Path(args.csv_example)
    if not csv_aion.is_absolute():
        csv_aion = repo_root / csv_aion

    if not runtime_inc.is_dir():
        raise FileNotFoundError(f"missing runtime include dir: {runtime_inc}")
    if not csv_aion.is_file():
        raise FileNotFoundError(f"missing csv_stats example: {csv_aion}")

    aion_tier_note = (
        "AION emission uses --tier=1 preview (bypasses proof verification; unlocks "
        "auto-AVX-512 dot_f32). Use `aion build --verify` for sound Tier-1 emission."
    )
    print(f"note: {aion_tier_note}", file=sys.stderr)

    cxx_flags = [
        "-std=c++23",
        "-O3",
        f"-march={args.march}",
        "-Wall",
        "-Wextra",
        "-Werror",
    ]
    rust_flags = [
        "--edition=2024",
        "-O",
        "-C",
        f"target-cpu={args.rust_target_cpu}",
        "-D",
        "unsafe_code",
        "-D",
        "warnings",
    ]

    with tempfile.TemporaryDirectory(prefix="aion_3way_bench_") as tmp_dir:
        tmp = Path(tmp_dir)

        strict_aion = tmp / "numeric_strict.aion"
        dot_aion = tmp / "dot_reassoc.aion"
        strict_aion.write_text(AION_STRICT_KERNELS, encoding="utf-8")
        dot_aion.write_text(AION_DOT_KERNEL, encoding="utf-8")

        strict_hpp = tmp / "aion_numeric_strict.hpp"
        dot_hpp = tmp / "aion_dot_reassoc.hpp"
        csv_hpp = tmp / "aion_csv_stats.hpp"

        strict_hpp.write_bytes(
            run_cmd([aion_bin, "view", str(strict_aion), "--lang=cpp23", "--tier=1"]).stdout
        )
        dot_hpp.write_bytes(
            run_cmd([aion_bin, "view", str(dot_aion), "--lang=cpp23", "--tier=1"]).stdout
        )
        csv_hpp.write_bytes(
            run_cmd([aion_bin, "view", str(csv_aion), "--lang=cpp23", "--tier=1"]).stdout
        )

        strict_wrap = tmp / "wrap_strict.cpp"
        dot_wrap = tmp / "wrap_dot.cpp"
        csv_wrap = tmp / "wrap_csv.cpp"
        cpp_driver = tmp / "driver.cpp"
        rust_driver = tmp / "driver.rs"

        strict_wrap.write_text(AION_STRICT_WRAPPER_CPP, encoding="utf-8")
        dot_wrap.write_text(AION_DOT_WRAPPER_CPP, encoding="utf-8")
        csv_wrap.write_text(AION_CSV_WRAPPER_CPP, encoding="utf-8")
        cpp_driver.write_text(CPP_DRIVER, encoding="utf-8")
        rust_driver.write_text(RUST_DRIVER, encoding="utf-8")

        strict_obj = tmp / "wrap_strict.o"
        dot_obj = tmp / "wrap_dot.o"
        csv_obj = tmp / "wrap_csv.o"
        cpp_bin = tmp / "cpp_bench"
        rust_bin = tmp / "rust_bench"

        run_cmd(
            [
                args.cxx,
                *cxx_flags,
                "-ffp-contract=off",
                f"-I{tmp}",
                f"-I{runtime_inc}",
                "-c",
                str(strict_wrap),
                "-o",
                str(strict_obj),
            ]
        )
        run_cmd(
            [
                args.cxx,
                *cxx_flags,
                "-ffp-contract=fast",
                f"-I{tmp}",
                f"-I{runtime_inc}",
                "-c",
                str(dot_wrap),
                "-o",
                str(dot_obj),
            ]
        )
        run_cmd(
            [
                args.cxx,
                *cxx_flags,
                "-ffp-contract=off",
                f"-I{tmp}",
                f"-I{runtime_inc}",
                "-c",
                str(csv_wrap),
                "-o",
                str(csv_obj),
            ]
        )
        run_cmd(
            [
                args.cxx,
                *cxx_flags,
                str(cpp_driver),
                str(strict_obj),
                str(dot_obj),
                str(csv_obj),
                "-o",
                str(cpp_bin),
            ]
        )
        run_cmd([args.rustc, *rust_flags, str(rust_driver), "-o", str(rust_bin)])

        cpp_stdout = run_cmd([str(cpp_bin), str(args.samples), str(args.iters_scale)]).stdout.decode(
            "utf-8"
        )
        rust_stdout = run_cmd(
            [str(rust_bin), str(args.samples), str(args.iters_scale)]
        ).stdout.decode("utf-8")

    cpp_csv_hash, cpp_csv_edges_ok, cpp_tasks = parse_cpp_output(cpp_stdout)
    rust_csv_hash, rust_csv_edges_ok, rust_tasks = parse_rust_output(rust_stdout)

    csv_input_match = bool(cpp_csv_hash) and (cpp_csv_hash == rust_csv_hash)
    task_order = ("saxpy", "dot_f32", "sum_u32", "hash_mix", "csv_stats")
    rows: list[dict[str, object]] = []
    overall_ok = csv_input_match and cpp_csv_edges_ok and rust_csv_edges_ok

    for name in task_order:
        ct = cpp_tasks[name]
        rt = rust_tasks[name]
        aion_ns = float(ct["aion_ns"])
        cpp_ns = float(ct["cpp23_ns"])
        rust_ns = float(rt["rust_ns"])

        detail: dict[str, object] = {}
        if name in ("saxpy", "hash_mix"):
            parity_ok = (
                bool(ct["pair_ok"])
                and ct["aion_hash"] == ct["cpp_hash"]
                and ct["aion_hash"] == rt["rust_hash"]
            )
            detail = {
                "aion_hash": ct["aion_hash"],
                "cpp23_hash": ct["cpp_hash"],
                "rust_hash": rt["rust_hash"],
            }
        elif name == "dot_f32":
            fa = hex_u32_to_f32(str(ct["aion_bits"]))
            fc = hex_u32_to_f32(str(ct["cpp_bits"]))
            fr = hex_u32_to_f32(str(rt["rust_bits"]))
            err_ac = abs(fa - fc)
            err_ar = abs(fa - fr)
            err_cr = abs(fc - fr)
            max_err = max(err_ac, err_ar, err_cr)
            parity_ok = max_err < 1e-3
            detail = {
                "aion_bits": ct["aion_bits"],
                "cpp23_bits": ct["cpp_bits"],
                "rust_bits": rt["rust_bits"],
                "max_abs_err": round(max_err, 9),
            }
        elif name == "sum_u32":
            parity_ok = ct["aion_val"] == ct["cpp_val"] and ct["aion_val"] == rt["rust_val"]
            detail = {
                "aion_val": ct["aion_val"],
                "cpp23_val": ct["cpp_val"],
                "rust_val": rt["rust_val"],
            }
        else:
            parity_ok = (
                csv_input_match
                and cpp_csv_edges_ok
                and rust_csv_edges_ok
                and ct["aion_tuple"] == ct["cpp_tuple"]
                and ct["aion_tuple"] == rt["rust_tuple"]
            )
            detail = {
                "csv_input_hash": cpp_csv_hash,
                "aion_stats": ct["aion_tuple"],
                "cpp23_stats": ct["cpp_tuple"],
                "rust_stats": rt["rust_tuple"],
                "edge_cases_ok": cpp_csv_edges_ok and rust_csv_edges_ok,
            }

        row_ok = parity_ok and aion_ns > 0.0 and cpp_ns > 0.0 and rust_ns > 0.0
        overall_ok = overall_ok and row_ok
        rows.append(
            {
                "task": name,
                "aion_ns": round(aion_ns, 2),
                "cpp23_ns": round(cpp_ns, 2),
                "rust_ns": round(rust_ns, 2),
                "aion_vs_cpp23": round(aion_ns / cpp_ns, 4) if cpp_ns > 0.0 else None,
                "aion_vs_rust": round(aion_ns / rust_ns, 4) if rust_ns > 0.0 else None,
                "parity_ok": parity_ok,
                "overall_ok": row_ok,
                "detail": detail,
            }
        )

    aion_cpp_ratios = [float(r["aion_vs_cpp23"]) for r in rows if r["aion_vs_cpp23"] is not None]
    aion_rust_ratios = [float(r["aion_vs_rust"]) for r in rows if r["aion_vs_rust"] is not None]

    report = {
        "benchmark": "realworld_3way_bench",
        "aion_bin": aion_bin,
        "aion_tier": 1,
        "aion_tier_note": aion_tier_note,
        "ratio_convention": "aion_ns / baseline_ns (< 1.0 means AION faster)",
        "cxx": args.cxx,
        "cxx_flags": cxx_flags,
        "rustc": args.rustc,
        "rust_flags": rust_flags,
        "samples": args.samples,
        "iters_scale": args.iters_scale,
        "csv_input_match": csv_input_match,
        "csv_edge_cases_ok": cpp_csv_edges_ok and rust_csv_edges_ok,
        "median_aion_vs_cpp23": round(statistics.median(aion_cpp_ratios), 4),
        "median_aion_vs_rust": round(statistics.median(aion_rust_ratios), 4),
        "overall_ok": overall_ok,
        "tasks": rows,
    }
    print(json.dumps(report, indent=2))
    return 0 if overall_ok else 1


if __name__ == "__main__":
    sys.exit(main())
