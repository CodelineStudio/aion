// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#ifndef AION_RT_HELPERS_HPP
#define AION_RT_HELPERS_HPP

#include <algorithm>
#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <type_traits>

#if defined(__AVX512F__)
#include <immintrin.h>
#endif

#include "aion_std_io.h"

namespace aion_rt {

template <typename T>
struct AionSlice {
    const T* ptr;
    std::size_t len;
};

template <typename T>
struct AionSliceMut {
    T* ptr;
    std::size_t len;
};

// --- u8 slice view helpers (AionAbiV1 layout) ---

template <std::size_t N>
[[nodiscard]] constexpr AionSliceU8 slice_const_u8(
    const std::array<std::uint8_t, N>& base,
    std::size_t offset,
    std::size_t len) noexcept {
    if (offset > N || len > N - offset) {
        return AionSliceU8{nullptr, 0};
    }
    return AionSliceU8{base.data() + offset, len};
}

[[nodiscard]] constexpr AionSliceU8 slice_const_u8(
    AionSliceU8 base,
    std::size_t offset,
    std::size_t len) noexcept {
    if (offset > base.len || len > base.len - offset) {
        return AionSliceU8{nullptr, 0};
    }
    return AionSliceU8{offset == 0 ? base.ptr : base.ptr + offset, len};
}

[[nodiscard]] constexpr AionSliceU8 slice_const_u8(
    AionSliceMutU8 base,
    std::size_t offset,
    std::size_t len) noexcept {
    if (offset > base.len || len > base.len - offset) {
        return AionSliceU8{nullptr, 0};
    }
    return AionSliceU8{offset == 0 ? base.ptr : base.ptr + offset, len};
}

template <std::size_t N>
[[nodiscard]] constexpr AionSliceMutU8 slice_mut_u8(
    std::array<std::uint8_t, N>& base,
    std::size_t offset,
    std::size_t len) noexcept {
    if (offset > N || len > N - offset) {
        return AionSliceMutU8{nullptr, 0};
    }
    return AionSliceMutU8{base.data() + offset, len};
}

[[nodiscard]] constexpr AionSliceMutU8 slice_mut_u8(
    AionSliceMutU8 base,
    std::size_t offset,
    std::size_t len) noexcept {
    if (offset > base.len || len > base.len - offset) {
        return AionSliceMutU8{nullptr, 0};
    }
    return AionSliceMutU8{offset == 0 ? base.ptr : base.ptr + offset, len};
}

// --- generic slice view helpers ---

template <typename T, std::size_t N>
[[nodiscard]] constexpr AionSlice<T> slice_const(
    const std::array<T, N>& base,
    std::size_t offset,
    std::size_t len) noexcept {
    if (offset > N || len > N - offset) {
        return AionSlice<T>{nullptr, 0};
    }
    return AionSlice<T>{base.data() + offset, len};
}

template <typename T>
[[nodiscard]] constexpr AionSlice<T> slice_const(
    AionSlice<T> base,
    std::size_t offset,
    std::size_t len) noexcept {
    if (offset > base.len || len > base.len - offset) {
        return AionSlice<T>{nullptr, 0};
    }
    return AionSlice<T>{offset == 0 ? base.ptr : base.ptr + offset, len};
}

template <typename T>
[[nodiscard]] constexpr AionSlice<T> slice_const(
    AionSliceMut<T> base,
    std::size_t offset,
    std::size_t len) noexcept {
    if (offset > base.len || len > base.len - offset) {
        return AionSlice<T>{nullptr, 0};
    }
    return AionSlice<T>{offset == 0 ? base.ptr : base.ptr + offset, len};
}

template <typename T, std::size_t N>
[[nodiscard]] constexpr AionSliceMut<T> slice_mut(
    std::array<T, N>& base,
    std::size_t offset,
    std::size_t len) noexcept {
    if (offset > N || len > N - offset) {
        return AionSliceMut<T>{nullptr, 0};
    }
    return AionSliceMut<T>{base.data() + offset, len};
}

template <typename T>
[[nodiscard]] constexpr AionSliceMut<T> slice_mut(
    AionSliceMut<T> base,
    std::size_t offset,
    std::size_t len) noexcept {
    if (offset > base.len || len > base.len - offset) {
        return AionSliceMut<T>{nullptr, 0};
    }
    return AionSliceMut<T>{offset == 0 ? base.ptr : base.ptr + offset, len};
}

// --- Tier-gated bounds-checked indexing ---

template <bool CheckBounds = true, typename T, std::size_t N>
[[nodiscard]] inline T index_get(
    const std::array<T, N>& base,
    std::size_t idx) noexcept {
    if constexpr (CheckBounds) {
        if (idx >= N) {
            __builtin_trap();
        }
    }
    return base[idx];
}

template <bool CheckBounds = true, typename T>
[[nodiscard]] inline T index_get(
    AionSlice<T> base,
    std::size_t idx) noexcept {
    if constexpr (CheckBounds) {
        if (base.ptr == nullptr || idx >= base.len) {
            __builtin_trap();
        }
    }
    return base.ptr[idx];
}

template <bool CheckBounds = true, typename T>
[[nodiscard]] inline T index_get(
    AionSliceMut<T> base,
    std::size_t idx) noexcept {
    if constexpr (CheckBounds) {
        if (base.ptr == nullptr || idx >= base.len) {
            __builtin_trap();
        }
    }
    return base.ptr[idx];
}

template <bool CheckBounds = true>
[[nodiscard]] inline std::uint8_t index_get(
    AionSliceU8 base,
    std::size_t idx) noexcept {
    if constexpr (CheckBounds) {
        if (base.ptr == nullptr || idx >= base.len) {
            __builtin_trap();
        }
    }
    return base.ptr[idx];
}

template <bool CheckBounds = true>
[[nodiscard]] inline std::uint8_t index_get(
    AionSliceMutU8 base,
    std::size_t idx) noexcept {
    if constexpr (CheckBounds) {
        if (base.ptr == nullptr || idx >= base.len) {
            __builtin_trap();
        }
    }
    return base.ptr[idx];
}

template <bool CheckBounds = true, typename T, std::size_t N>
inline void index_set(
    std::array<T, N>& base,
    std::size_t idx,
    std::type_identity_t<T> val) noexcept {
    if constexpr (CheckBounds) {
        if (idx >= N) {
            __builtin_trap();
        }
    }
    base[idx] = val;
}

template <bool CheckBounds = true, typename T>
inline void index_set(
    AionSliceMut<T> base,
    std::size_t idx,
    std::type_identity_t<T> val) noexcept {
    if constexpr (CheckBounds) {
        if (base.ptr == nullptr || idx >= base.len) {
            __builtin_trap();
        }
    }
    base.ptr[idx] = val;
}

template <bool CheckBounds = true>
inline void index_set(
    AionSliceMutU8 base,
    std::size_t idx,
    std::uint8_t val) noexcept {
    if constexpr (CheckBounds) {
        if (base.ptr == nullptr || idx >= base.len) {
            __builtin_trap();
        }
    }
    base.ptr[idx] = val;
}

// --- Trapping integer arithmetic (overflow/UB-free) ---

template <typename T>
    requires std::is_integral_v<T> && (!std::is_same_v<T, bool>)
[[nodiscard]] inline T trap_add(T a, T b) noexcept {
    T out{};
    if (__builtin_add_overflow(a, b, &out)) {
        __builtin_trap();
    }
    return out;
}

template <typename T>
    requires std::is_integral_v<T> && (!std::is_same_v<T, bool>)
[[nodiscard]] inline T trap_sub(T a, T b) noexcept {
    T out{};
    if (__builtin_sub_overflow(a, b, &out)) {
        __builtin_trap();
    }
    return out;
}

template <typename T>
    requires std::is_integral_v<T> && (!std::is_same_v<T, bool>)
[[nodiscard]] inline T trap_mul(T a, T b) noexcept {
    T out{};
    if (__builtin_mul_overflow(a, b, &out)) {
        __builtin_trap();
    }
    return out;
}

template <typename T>
    requires std::is_signed_v<T> && std::is_integral_v<T>
[[nodiscard]] inline T trap_div_s(T a, T b) noexcept {
    if (b == static_cast<T>(0) ||
        (a == std::numeric_limits<T>::min() && b == static_cast<T>(-1))) {
        __builtin_trap();
    }
    return static_cast<T>(a / b);
}

template <typename T>
    requires std::is_signed_v<T> && std::is_integral_v<T>
[[nodiscard]] inline T trap_rem_s(T a, T b) noexcept {
    if (b == static_cast<T>(0) ||
        (a == std::numeric_limits<T>::min() && b == static_cast<T>(-1))) {
        __builtin_trap();
    }
    return static_cast<T>(a % b);
}

template <typename T>
    requires std::is_unsigned_v<T> && std::is_integral_v<T> && (!std::is_same_v<T, bool>)
[[nodiscard]] inline T trap_div_u(T a, T b) noexcept {
    if (b == static_cast<T>(0)) {
        __builtin_trap();
    }
    return static_cast<T>(a / b);
}

template <typename T>
    requires std::is_unsigned_v<T> && std::is_integral_v<T> && (!std::is_same_v<T, bool>)
[[nodiscard]] inline T trap_rem_u(T a, T b) noexcept {
    if (b == static_cast<T>(0)) {
        __builtin_trap();
    }
    return static_cast<T>(a % b);
}

template <typename T, typename ShiftT>
    requires std::is_integral_v<T> && (!std::is_same_v<T, bool>) && std::is_integral_v<ShiftT> && (!std::is_same_v<ShiftT, bool>)
[[nodiscard]] inline T trap_shl(T a, ShiftT shift) noexcept {
    constexpr std::uint64_t kBits = static_cast<std::uint64_t>(sizeof(T) * 8U);
    if constexpr (std::is_signed_v<ShiftT>) {
        if (shift < static_cast<ShiftT>(0)) {
            __builtin_trap();
        }
    }
    const auto u_shift = static_cast<std::uint64_t>(shift);
    if (u_shift >= kBits) {
        __builtin_trap();
    }
    using U = std::make_unsigned_t<T>;
    return static_cast<T>(static_cast<U>(a) << static_cast<std::uint32_t>(u_shift));
}

template <typename T, typename ShiftT>
    requires std::is_integral_v<T> && (!std::is_same_v<T, bool>) && std::is_integral_v<ShiftT> && (!std::is_same_v<ShiftT, bool>)
[[nodiscard]] inline T trap_shr_u(T a, ShiftT shift) noexcept {
    constexpr std::uint64_t kBits = static_cast<std::uint64_t>(sizeof(T) * 8U);
    if constexpr (std::is_signed_v<ShiftT>) {
        if (shift < static_cast<ShiftT>(0)) {
            __builtin_trap();
        }
    }
    const auto u_shift = static_cast<std::uint64_t>(shift);
    if (u_shift >= kBits) {
        __builtin_trap();
    }
    using U = std::make_unsigned_t<T>;
    return static_cast<T>(static_cast<U>(a) >> static_cast<std::uint32_t>(u_shift));
}

template <typename T, typename ShiftT>
    requires std::is_integral_v<T> && (!std::is_same_v<T, bool>) && std::is_integral_v<ShiftT> && (!std::is_same_v<ShiftT, bool>)
[[nodiscard]] inline T trap_shr_s(T a, ShiftT shift) noexcept {
    constexpr std::uint64_t kBits = static_cast<std::uint64_t>(sizeof(T) * 8U);
    if constexpr (std::is_signed_v<ShiftT>) {
        if (shift < static_cast<ShiftT>(0)) {
            __builtin_trap();
        }
    }
    const auto u_shift = static_cast<std::uint64_t>(shift);
    if (u_shift >= kBits) {
        __builtin_trap();
    }
    using S = std::make_signed_t<T>;
    return static_cast<T>(static_cast<S>(a) >> static_cast<std::uint32_t>(u_shift));
}

template <typename T>
    requires std::is_signed_v<T> && std::is_integral_v<T>
[[nodiscard]] inline T trap_abs(T a) noexcept {
    if (a == std::numeric_limits<T>::min()) {
        __builtin_trap();
    }
    return a < static_cast<T>(0) ? static_cast<T>(-a) : a;
}

// --- Portable & AVX-512 SIMD lane helpers (zero VZEROUPPER inside loops) ---

constexpr std::size_t aion_vec_align(std::size_t bytes) noexcept {
    return bytes >= 64 ? 64
         : bytes >= 32 ? 32
         : bytes >= 16 ? 16
         : bytes >= 8  ? 8
         : bytes >= 4  ? 4
         : bytes >= 2  ? 2
                       : 1;
}

template <typename T, std::size_t L>
struct AionVec {
    static_assert(L > 0, "AionVec lanes must be > 0");
    alignas(aion_vec_align(sizeof(T) * L)) T v[L];
};

namespace detail {

template <typename T>
inline constexpr bool is_std_fp_v = std::is_same_v<T, float> || std::is_same_v<T, double>;

template <typename T>
[[nodiscard]] inline T lane_add(T a, T b) noexcept {
    if constexpr (is_std_fp_v<T>) {
        return a + b;
    } else if constexpr (std::is_integral_v<T> && !std::is_same_v<T, bool>) {
        using U = std::make_unsigned_t<T>;
        return static_cast<T>(static_cast<U>(a) + static_cast<U>(b));
    } else {
        return static_cast<T>(static_cast<float>(a) + static_cast<float>(b));
    }
}

template <typename T>
[[nodiscard]] inline T lane_sub(T a, T b) noexcept {
    if constexpr (is_std_fp_v<T>) {
        return a - b;
    } else if constexpr (std::is_integral_v<T> && !std::is_same_v<T, bool>) {
        using U = std::make_unsigned_t<T>;
        return static_cast<T>(static_cast<U>(a) - static_cast<U>(b));
    } else {
        return static_cast<T>(static_cast<float>(a) - static_cast<float>(b));
    }
}

template <typename T>
[[nodiscard]] inline T lane_mul(T a, T b) noexcept {
    if constexpr (is_std_fp_v<T>) {
        return a * b;
    } else if constexpr (std::is_integral_v<T> && !std::is_same_v<T, bool>) {
        using U = std::make_unsigned_t<T>;
        return static_cast<T>(static_cast<U>(a) * static_cast<U>(b));
    } else {
        return static_cast<T>(static_cast<float>(a) * static_cast<float>(b));
    }
}

template <typename T>
[[nodiscard]] inline T lane_fma(T a, T b, T c) noexcept {
    if constexpr (is_std_fp_v<T>) {
        return std::fma(a, b, c);
    } else if constexpr (std::is_integral_v<T> && !std::is_same_v<T, bool>) {
        using U = std::make_unsigned_t<T>;
        return static_cast<T>(static_cast<U>(a) * static_cast<U>(b) + static_cast<U>(c));
    } else {
        return static_cast<T>(
            std::fma(static_cast<float>(a), static_cast<float>(b), static_cast<float>(c)));
    }
}

template <typename T>
[[nodiscard]] inline T lane_min(T a, T b) noexcept {
    if constexpr (is_std_fp_v<T>) {
        return std::fmin(a, b);
    } else if constexpr (std::is_integral_v<T> && !std::is_same_v<T, bool>) {
        return std::min(a, b);
    } else {
        return static_cast<T>(std::fmin(static_cast<float>(a), static_cast<float>(b)));
    }
}

template <typename T>
[[nodiscard]] inline T lane_max(T a, T b) noexcept {
    if constexpr (is_std_fp_v<T>) {
        return std::fmax(a, b);
    } else if constexpr (std::is_integral_v<T> && !std::is_same_v<T, bool>) {
        return std::max(a, b);
    } else {
        return static_cast<T>(std::fmax(static_cast<float>(a), static_cast<float>(b)));
    }
}

template <typename T>
[[nodiscard]] inline T lane_abs(T a) noexcept {
    if constexpr (is_std_fp_v<T>) {
        return std::fabs(a);
    } else if constexpr (std::is_signed_v<T> && std::is_integral_v<T>) {
        using U = std::make_unsigned_t<T>;
        const U ua = static_cast<U>(a);
        return a < static_cast<T>(0) ? static_cast<T>(static_cast<U>(0) - ua) : a;
    } else if constexpr (std::is_unsigned_v<T> && std::is_integral_v<T>) {
        return a;
    } else {
        return static_cast<T>(std::fabs(static_cast<float>(a)));
    }
}

template <typename T>
[[nodiscard]] inline T lane_sqrt(T a) noexcept {
    if constexpr (is_std_fp_v<T>) {
        return std::sqrt(a);
    } else {
        return static_cast<T>(std::sqrt(static_cast<float>(a)));
    }
}

}  // namespace detail

template <typename T, std::size_t L>
[[nodiscard]] inline AionVec<T, L> vsplat(T x) noexcept {
    AionVec<T, L> out{};
#if defined(__AVX512F__)
    if constexpr (std::is_same_v<T, float> && L == 16) {
        _mm512_storeu_ps(out.v, _mm512_set1_ps(x));
        return out;
    }
#endif
    for (std::size_t i = 0; i < L; ++i) {
        out.v[i] = x;
    }
    return out;
}

template <bool CheckBounds = true, std::size_t L, typename T>
[[nodiscard]] inline AionVec<T, L> vload(
    AionSlice<T> base,
    std::size_t idx) noexcept {
    if constexpr (CheckBounds) {
        if (base.ptr == nullptr || idx > base.len || L > base.len - idx) {
            __builtin_trap();
        }
    }
    AionVec<T, L> out{};
#if defined(__AVX512F__)
    if constexpr (std::is_same_v<T, float> && L == 16) {
        _mm512_storeu_ps(out.v, _mm512_loadu_ps(base.ptr + idx));
        return out;
    }
#endif
    if constexpr (std::is_trivially_copyable_v<T>) {
        std::memcpy(out.v, base.ptr + idx, L * sizeof(T));
    } else {
        for (std::size_t i = 0; i < L; ++i) {
            out.v[i] = base.ptr[idx + i];
        }
    }
    return out;
}

template <bool CheckBounds = true, std::size_t L, typename T>
[[nodiscard]] inline AionVec<T, L> vload(
    AionSliceMut<T> base,
    std::size_t idx) noexcept {
    if constexpr (CheckBounds) {
        if (base.ptr == nullptr || idx > base.len || L > base.len - idx) {
            __builtin_trap();
        }
    }
    AionVec<T, L> out{};
#if defined(__AVX512F__)
    if constexpr (std::is_same_v<T, float> && L == 16) {
        _mm512_storeu_ps(out.v, _mm512_loadu_ps(base.ptr + idx));
        return out;
    }
#endif
    if constexpr (std::is_trivially_copyable_v<T>) {
        std::memcpy(out.v, base.ptr + idx, L * sizeof(T));
    } else {
        for (std::size_t i = 0; i < L; ++i) {
            out.v[i] = base.ptr[idx + i];
        }
    }
    return out;
}

template <bool CheckBounds = true, std::size_t L, typename T, std::size_t N>
[[nodiscard]] inline AionVec<T, L> vload(
    const std::array<T, N>& base,
    std::size_t idx) noexcept {
    if constexpr (CheckBounds) {
        if (idx > N || L > N - idx) {
            __builtin_trap();
        }
    }
    AionVec<T, L> out{};
#if defined(__AVX512F__)
    if constexpr (std::is_same_v<T, float> && L == 16) {
        _mm512_storeu_ps(out.v, _mm512_loadu_ps(base.data() + idx));
        return out;
    }
#endif
    if constexpr (std::is_trivially_copyable_v<T>) {
        std::memcpy(out.v, base.data() + idx, L * sizeof(T));
    } else {
        for (std::size_t i = 0; i < L; ++i) {
            out.v[i] = base[idx + i];
        }
    }
    return out;
}

template <bool CheckBounds = true, std::size_t L>
[[nodiscard]] inline AionVec<std::uint8_t, L> vload(
    AionSliceU8 base,
    std::size_t idx) noexcept {
    if constexpr (CheckBounds) {
        if (base.ptr == nullptr || idx > base.len || L > base.len - idx) {
            __builtin_trap();
        }
    }
    AionVec<std::uint8_t, L> out{};
    std::memcpy(out.v, base.ptr + idx, L);
    return out;
}

template <bool CheckBounds = true, std::size_t L>
[[nodiscard]] inline AionVec<std::uint8_t, L> vload(
    AionSliceMutU8 base,
    std::size_t idx) noexcept {
    if constexpr (CheckBounds) {
        if (base.ptr == nullptr || idx > base.len || L > base.len - idx) {
            __builtin_trap();
        }
    }
    AionVec<std::uint8_t, L> out{};
    std::memcpy(out.v, base.ptr + idx, L);
    return out;
}

template <bool CheckBounds = true, typename T, std::size_t L>
inline void vstore(
    AionSliceMut<T> base,
    std::size_t idx,
    const AionVec<T, L>& val) noexcept {
    if constexpr (CheckBounds) {
        if (base.ptr == nullptr || idx > base.len || L > base.len - idx) {
            __builtin_trap();
        }
    }
#if defined(__AVX512F__)
    if constexpr (std::is_same_v<T, float> && L == 16) {
        _mm512_storeu_ps(base.ptr + idx, _mm512_loadu_ps(val.v));
        return;
    }
#endif
    if constexpr (std::is_trivially_copyable_v<T>) {
        std::memcpy(base.ptr + idx, val.v, L * sizeof(T));
    } else {
        for (std::size_t i = 0; i < L; ++i) {
            base.ptr[idx + i] = val.v[i];
        }
    }
}

template <bool CheckBounds = true, typename T, std::size_t N, std::size_t L>
inline void vstore(
    std::array<T, N>& base,
    std::size_t idx,
    const AionVec<T, L>& val) noexcept {
    if constexpr (CheckBounds) {
        if (idx > N || L > N - idx) {
            __builtin_trap();
        }
    }
#if defined(__AVX512F__)
    if constexpr (std::is_same_v<T, float> && L == 16) {
        _mm512_storeu_ps(base.data() + idx, _mm512_loadu_ps(val.v));
        return;
    }
#endif
    if constexpr (std::is_trivially_copyable_v<T>) {
        std::memcpy(base.data() + idx, val.v, L * sizeof(T));
    } else {
        for (std::size_t i = 0; i < L; ++i) {
            base[idx + i] = val.v[i];
        }
    }
}

template <bool CheckBounds = true, std::size_t L>
inline void vstore(
    AionSliceMutU8 base,
    std::size_t idx,
    const AionVec<std::uint8_t, L>& val) noexcept {
    if constexpr (CheckBounds) {
        if (base.ptr == nullptr || idx > base.len || L > base.len - idx) {
            __builtin_trap();
        }
    }
    std::memcpy(base.ptr + idx, val.v, L);
}

template <typename T, std::size_t L>
[[nodiscard]] inline AionVec<T, L> vadd(
    const AionVec<T, L>& a,
    const AionVec<T, L>& b) noexcept {
    AionVec<T, L> out{};
#if defined(__AVX512F__)
    if constexpr (std::is_same_v<T, float> && L == 16) {
        _mm512_storeu_ps(out.v, _mm512_add_ps(_mm512_loadu_ps(a.v), _mm512_loadu_ps(b.v)));
        return out;
    }
#endif
    for (std::size_t i = 0; i < L; ++i) {
        out.v[i] = detail::lane_add(a.v[i], b.v[i]);
    }
    return out;
}

template <typename T, std::size_t L>
[[nodiscard]] inline AionVec<T, L> vsub(
    const AionVec<T, L>& a,
    const AionVec<T, L>& b) noexcept {
    AionVec<T, L> out{};
#if defined(__AVX512F__)
    if constexpr (std::is_same_v<T, float> && L == 16) {
        _mm512_storeu_ps(out.v, _mm512_sub_ps(_mm512_loadu_ps(a.v), _mm512_loadu_ps(b.v)));
        return out;
    }
#endif
    for (std::size_t i = 0; i < L; ++i) {
        out.v[i] = detail::lane_sub(a.v[i], b.v[i]);
    }
    return out;
}

template <typename T, std::size_t L>
[[nodiscard]] inline AionVec<T, L> vmul(
    const AionVec<T, L>& a,
    const AionVec<T, L>& b) noexcept {
    AionVec<T, L> out{};
#if defined(__AVX512F__)
    if constexpr (std::is_same_v<T, float> && L == 16) {
        _mm512_storeu_ps(out.v, _mm512_mul_ps(_mm512_loadu_ps(a.v), _mm512_loadu_ps(b.v)));
        return out;
    }
#endif
    for (std::size_t i = 0; i < L; ++i) {
        out.v[i] = detail::lane_mul(a.v[i], b.v[i]);
    }
    return out;
}

template <typename T, std::size_t L>
[[nodiscard]] inline AionVec<T, L> vfma(
    const AionVec<T, L>& a,
    const AionVec<T, L>& b,
    const AionVec<T, L>& c) noexcept {
    AionVec<T, L> out{};
#if defined(__AVX512F__)
    if constexpr (std::is_same_v<T, float> && L == 16) {
        _mm512_storeu_ps(
            out.v,
            _mm512_fmadd_ps(_mm512_loadu_ps(a.v), _mm512_loadu_ps(b.v), _mm512_loadu_ps(c.v)));
        return out;
    }
#endif
    for (std::size_t i = 0; i < L; ++i) {
        out.v[i] = detail::lane_fma(a.v[i], b.v[i], c.v[i]);
    }
    return out;
}

template <typename T, std::size_t L>
[[nodiscard]] inline AionVec<T, L> vmin(
    const AionVec<T, L>& a,
    const AionVec<T, L>& b) noexcept {
    AionVec<T, L> out{};
#if defined(__AVX512F__)
    if constexpr (std::is_same_v<T, float> && L == 16) {
        _mm512_storeu_ps(out.v, _mm512_min_ps(_mm512_loadu_ps(a.v), _mm512_loadu_ps(b.v)));
        return out;
    }
#endif
    for (std::size_t i = 0; i < L; ++i) {
        out.v[i] = detail::lane_min(a.v[i], b.v[i]);
    }
    return out;
}

template <typename T, std::size_t L>
[[nodiscard]] inline AionVec<T, L> vmax(
    const AionVec<T, L>& a,
    const AionVec<T, L>& b) noexcept {
    AionVec<T, L> out{};
#if defined(__AVX512F__)
    if constexpr (std::is_same_v<T, float> && L == 16) {
        _mm512_storeu_ps(out.v, _mm512_max_ps(_mm512_loadu_ps(a.v), _mm512_loadu_ps(b.v)));
        return out;
    }
#endif
    for (std::size_t i = 0; i < L; ++i) {
        out.v[i] = detail::lane_max(a.v[i], b.v[i]);
    }
    return out;
}

template <typename T, std::size_t L>
[[nodiscard]] inline AionVec<T, L> vabs(const AionVec<T, L>& a) noexcept {
    AionVec<T, L> out{};
#if defined(__AVX512F__)
    if constexpr (std::is_same_v<T, float> && L == 16) {
        const __m512i mask = _mm512_set1_epi32(0x7FFFFFFF);
        const __m512 v = _mm512_loadu_ps(a.v);
        _mm512_storeu_ps(out.v, _mm512_castsi512_ps(_mm512_and_si512(_mm512_castps_si512(v), mask)));
        return out;
    }
#endif
    for (std::size_t i = 0; i < L; ++i) {
        out.v[i] = detail::lane_abs(a.v[i]);
    }
    return out;
}

template <typename T, std::size_t L>
[[nodiscard]] inline AionVec<T, L> vsqrt(const AionVec<T, L>& a) noexcept {
    AionVec<T, L> out{};
#if defined(__AVX512F__)
    if constexpr (std::is_same_v<T, float> && L == 16) {
        _mm512_storeu_ps(out.v, _mm512_sqrt_ps(_mm512_loadu_ps(a.v)));
        return out;
    }
#endif
    for (std::size_t i = 0; i < L; ++i) {
        out.v[i] = detail::lane_sqrt(a.v[i]);
    }
    return out;
}

template <typename T, std::size_t L>
[[nodiscard]] inline T vreduce_add(const AionVec<T, L>& a) noexcept {
#if defined(__AVX512F__)
    if constexpr (std::is_same_v<T, float> && L == 16) {
        return _mm512_reduce_add_ps(_mm512_loadu_ps(a.v));
    }
#endif
    T acc = a.v[0];
    for (std::size_t i = 1; i < L; ++i) {
        acc = detail::lane_add(acc, a.v[i]);
    }
    return acc;
}

template <typename T, std::size_t L>
[[nodiscard]] inline T vreduce_max(const AionVec<T, L>& a) noexcept {
#if defined(__AVX512F__)
    if constexpr (std::is_same_v<T, float> && L == 16) {
        return _mm512_reduce_max_ps(_mm512_loadu_ps(a.v));
    }
#endif
    T acc = a.v[0];
    for (std::size_t i = 1; i < L; ++i) {
        acc = detail::lane_max(acc, a.v[i]);
    }
    return acc;
}

template <typename T, std::size_t L>
[[nodiscard]] inline T vreduce_min(const AionVec<T, L>& a) noexcept {
#if defined(__AVX512F__)
    if constexpr (std::is_same_v<T, float> && L == 16) {
        return _mm512_reduce_min_ps(_mm512_loadu_ps(a.v));
    }
#endif
    T acc = a.v[0];
    for (std::size_t i = 1; i < L; ++i) {
        acc = detail::lane_min(acc, a.v[i]);
    }
    return acc;
}

// --- Fast inline byte copy (zero cross-object pointer UB, memmove for >64B or overlap) ---

inline void fast_copy_bytes(
    std::uint8_t* dst,
    const std::uint8_t* src,
    std::size_t n) noexcept {
    if (n == 0u) {
        return;
    }
    if (n > 64u) {
        std::memmove(dst, src, n);
        return;
    }
    const std::uintptr_t da = reinterpret_cast<std::uintptr_t>(dst);
    const std::uintptr_t sa = reinterpret_cast<std::uintptr_t>(src);
    const std::uintptr_t dist = (da >= sa) ? (da - sa) : (sa - da);
    if (dist < n) {
        std::memmove(dst, src, n);
        return;
    }
    // Guaranteed non-overlapping and 1 <= n <= 64.
    if (n >= 16u) {
        const std::uint8_t* const src_tail = src + (n - 16u);
        std::uint8_t* const dst_tail = dst + (n - 16u);
        while (n > 16u) {
            std::memcpy(dst, src, 16u);
            dst += 16u;
            src += 16u;
            n -= 16u;
        }
        std::memcpy(dst_tail, src_tail, 16u);
        return;
    }
    if (n >= 8u) {
        std::uint64_t head{};
        std::uint64_t tail{};
        std::memcpy(&head, src, 8u);
        std::memcpy(&tail, src + (n - 8u), 8u);
        std::memcpy(dst, &head, 8u);
        std::memcpy(dst + (n - 8u), &tail, 8u);
        return;
    }
    if (n >= 4u) {
        std::uint32_t head{};
        std::uint32_t tail{};
        std::memcpy(&head, src, 4u);
        std::memcpy(&tail, src + (n - 4u), 4u);
        std::memcpy(dst, &head, 4u);
        std::memcpy(dst + (n - 4u), &tail, 4u);
        return;
    }
    if (n >= 2u) {
        std::uint16_t head{};
        std::uint16_t tail{};
        std::memcpy(&head, src, 2u);
        std::memcpy(&tail, src + (n - 2u), 2u);
        std::memcpy(dst, &head, 2u);
        std::memcpy(dst + (n - 2u), &tail, 2u);
        return;
    }
    *dst = *src;
}

// --- FFI boundary guards (MXCSR & AVX vzeroupper) ---

struct mxcsr_guard {
#if (defined(__x86_64__) || defined(_M_X64)) && defined(__SSE__)
    std::uint32_t saved_{};

    mxcsr_guard() noexcept {
        __asm__ __volatile__("stmxcsr %0" : "=m"(saved_));
    }

    ~mxcsr_guard() noexcept {
        __asm__ __volatile__("ldmxcsr %0" : : "m"(saved_));
    }
#else
    mxcsr_guard() noexcept = default;
    ~mxcsr_guard() noexcept = default;
#endif
    mxcsr_guard(const mxcsr_guard&) = delete;
    mxcsr_guard& operator=(const mxcsr_guard&) = delete;
    mxcsr_guard(mxcsr_guard&&) = delete;
    mxcsr_guard& operator=(mxcsr_guard&&) = delete;
};

struct vzeroupper_guard {
    vzeroupper_guard() noexcept = default;

    ~vzeroupper_guard() noexcept {
#if (defined(__x86_64__) || defined(_M_X64)) && defined(__AVX__)
        __builtin_ia32_vzeroupper();
#endif
    }

    vzeroupper_guard(const vzeroupper_guard&) = delete;
    vzeroupper_guard& operator=(const vzeroupper_guard&) = delete;
    vzeroupper_guard(vzeroupper_guard&&) = delete;
    vzeroupper_guard& operator=(vzeroupper_guard&&) = delete;
};

}  // namespace aion_rt

#endif  // AION_RT_HELPERS_HPP
