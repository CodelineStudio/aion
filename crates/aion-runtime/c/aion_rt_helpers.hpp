// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#ifndef AION_RT_HELPERS_HPP
#define AION_RT_HELPERS_HPP

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <type_traits>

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
