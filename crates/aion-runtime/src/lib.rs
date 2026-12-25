// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//! `aion-runtime`: Boot silicon/DLL gate, arenas, `AionAbiV1` shims & flight recorder.

/// Packed `AionAbiV1` ABI version (`major << 16 | minor`).
pub const AION_ABI_V1_VERSION: u32 = 0x0001_0000;

/// Embedded C17 source for the `AionAbiV1` stdout runtime shim.
pub fn runtime_c_source() -> &'static str {
    include_str!("../c/aion_std_io.c")
}

/// Embedded C/C++ header for the `AionAbiV1` stdout runtime shim.
pub fn runtime_h_source() -> &'static str {
    include_str!("../c/aion_std_io.h")
}

/// Embedded C++23 header for `aion_rt` slice, bounds, trap, and FFI guard helpers.
pub fn runtime_helpers_hpp_source() -> &'static str {
    include_str!("../c/aion_rt_helpers.hpp")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abi_sources_are_embedded_and_well_formed() {
        assert_eq!(AION_ABI_V1_VERSION, 0x0001_0000);
        let h = runtime_h_source();
        let c = runtime_c_source();
        let hpp = runtime_helpers_hpp_source();
        assert!(h.contains("AionSliceU8"));
        assert!(h.contains("AionSliceMutU8"));
        assert!(h.contains("aion_write_stdout"));
        assert!(c.contains("aion_write_stdout"));
        assert!(c.contains("fwrite"));
        assert!(c.contains("fflush"));
        assert!(hpp.contains("namespace aion_rt"));
        assert!(hpp.contains("index_get"));
        assert!(hpp.contains("index_set"));
        assert!(hpp.contains("trap_add"));
        assert!(hpp.contains("mxcsr_guard"));
        assert!(hpp.contains("vzeroupper_guard"));
    }
}
