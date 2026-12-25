// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <limits>
#include <string>
#include <system_error>
#include <vector>

namespace aion_io {

// Return true if `path` names an existing filesystem entry. Never throws.
inline bool file_exists(const char* path) noexcept {
    if (path == nullptr || path[0] == '\0') {
        return false;
    }
#if defined(__cpp_exceptions)
    try {
#endif
        std::error_code ec;
        const bool exists = std::filesystem::exists(std::filesystem::path(path), ec);
        return !ec && exists;
#if defined(__cpp_exceptions)
    } catch (...) {
        return false;
    }
#endif
}

// Return the size in bytes of regular file `path`, or -1 on error. Never throws.
inline std::int64_t file_size(const char* path) noexcept {
    if (path == nullptr || path[0] == '\0') {
        return -1;
    }
#if defined(__cpp_exceptions)
    try {
#endif
        std::error_code ec;
        const std::filesystem::path fs_path(path);
        if (!std::filesystem::is_regular_file(fs_path, ec) || ec) {
            return -1;
        }
        const std::uintmax_t sz = std::filesystem::file_size(fs_path, ec);
        if (ec || sz > static_cast<std::uintmax_t>(std::numeric_limits<std::int64_t>::max())) {
            return -1;
        }
        return static_cast<std::int64_t>(sz);
#if defined(__cpp_exceptions)
    } catch (...) {
        return -1;
    }
#endif
}

// Read the entire regular file at `path` into `out`. Clears `out` on error. Never throws.
inline bool read_file_bytes(const char* path, std::vector<std::uint8_t>& out) noexcept {
    out.clear();
    if (path == nullptr || path[0] == '\0') {
        return false;
    }
#if defined(__cpp_exceptions)
    try {
#endif
        const std::int64_t sz = file_size(path);
        if (sz < 0) {
            return false;
        }
        const std::uint64_t usz = static_cast<std::uint64_t>(sz);
        if (usz > static_cast<std::uint64_t>(out.max_size()) ||
            usz > static_cast<std::uint64_t>(std::numeric_limits<std::streamsize>::max())) {
            return false;
        }
        std::ifstream ifs(path, std::ios::binary);
        if (!ifs.is_open()) {
            return false;
        }
        if (usz == 0u) {
            return true;
        }
        out.resize(static_cast<std::size_t>(usz));
        ifs.read(reinterpret_cast<char*>(out.data()), static_cast<std::streamsize>(usz));
        if (!ifs || ifs.gcount() != static_cast<std::streamsize>(usz)) {
            out.clear();
            return false;
        }
        return true;
#if defined(__cpp_exceptions)
    } catch (...) {
        out.clear();
        return false;
    }
#endif
}

// Write `len` bytes from `data` to `path` (truncating any existing file). Never throws.
inline bool write_file_bytes(const char* path, const std::uint8_t* data, std::size_t len) noexcept {
    if (path == nullptr || path[0] == '\0') {
        return false;
    }
    if (len > 0u && data == nullptr) {
        return false;
    }
    if (len > static_cast<std::size_t>(std::numeric_limits<std::streamsize>::max())) {
        return false;
    }
#if defined(__cpp_exceptions)
    try {
#endif
        std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
        if (!ofs.is_open()) {
            return false;
        }
        if (len > 0u) {
            ofs.write(reinterpret_cast<const char*>(data), static_cast<std::streamsize>(len));
        }
        ofs.flush();
        return static_cast<bool>(ofs);
#if defined(__cpp_exceptions)
    } catch (...) {
        return false;
    }
#endif
}

}  // namespace aion_io
