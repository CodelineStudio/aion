// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//! `aion-runtime`: Boot silicon/DLL gate, arenas, `AionAbiV1` shims & flight recorder.

use std::time::Instant;

use serde::{Deserialize, Serialize};

/// Packed `AionAbiV1` ABI version (`major << 16 | minor`).
pub const AION_ABI_V1_VERSION: u32 = 0x0001_0000;

/// Selected branchless whole-path silicon execution target chosen once at boot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AionPath {
    Scalar,
    Avx2,
    Avx512,
    CudaSm120,
}

/// Hardware capability snapshot captured by the startup silicon probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiliconProfile {
    pub logical_cores: u32,
    pub has_avx2: bool,
    pub has_fma: bool,
    pub has_bmi2: bool,
    pub has_avx512f: bool,
    pub has_avx512bw: bool,
    pub has_avx512dq: bool,
    pub has_avx512vl: bool,
    pub has_avx512vnni: bool,
    pub has_avx512bf16: bool,
    pub has_cuda_device: bool,
    pub selected_cpu_path: AionPath,
    pub preferred_accel_path: Option<AionPath>,
    pub hw_sig: String,
    pub probe_us: u64,
}

/// Probe host CPU SIMD extensions (incl. OS XSAVE state) and CUDA availability in `< 1 ms`.
pub fn probe_silicon() -> SiliconProfile {
    let t0 = Instant::now();
    let logical_cores = std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(1);

    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    let (
        has_avx2,
        has_fma,
        has_bmi2,
        has_avx512f,
        has_avx512bw,
        has_avx512dq,
        has_avx512vl,
        has_avx512vnni,
        has_avx512bf16,
    ) = (
        std::arch::is_x86_feature_detected!("avx2"),
        std::arch::is_x86_feature_detected!("fma"),
        std::arch::is_x86_feature_detected!("bmi2"),
        std::arch::is_x86_feature_detected!("avx512f"),
        std::arch::is_x86_feature_detected!("avx512bw"),
        std::arch::is_x86_feature_detected!("avx512dq"),
        std::arch::is_x86_feature_detected!("avx512vl"),
        std::arch::is_x86_feature_detected!("avx512vnni"),
        std::arch::is_x86_feature_detected!("avx512bf16"),
    );

    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    let (
        has_avx2,
        has_fma,
        has_bmi2,
        has_avx512f,
        has_avx512bw,
        has_avx512dq,
        has_avx512vl,
        has_avx512vnni,
        has_avx512bf16,
    ) = (false, false, false, false, false, false, false, false, false);

    let has_cuda_device = std::path::Path::new("/dev/dxg").exists()
        || std::path::Path::new("/dev/nvidia0").exists();

    let selected_cpu_path = if has_avx512f && has_avx512bw && has_avx512dq && has_avx512vl {
        AionPath::Avx512
    } else if has_avx2 && has_fma {
        AionPath::Avx2
    } else {
        AionPath::Scalar
    };
    let preferred_accel_path = if has_cuda_device {
        Some(AionPath::CudaSm120)
    } else {
        None
    };

    let sig_input = format!(
        "aion-hw-v1:{logical_cores}:{has_avx2}:{has_fma}:{has_bmi2}:{has_avx512f}:{has_avx512bw}:{has_avx512dq}:{has_avx512vl}:{has_avx512vnni}:{has_avx512bf16}:{has_cuda_device}"
    );
    let hw_sig = blake3::hash(sig_input.as_bytes()).to_hex().to_string();
    let probe_us = t0.elapsed().as_micros() as u64;

    SiliconProfile {
        logical_cores,
        has_avx2,
        has_fma,
        has_bmi2,
        has_avx512f,
        has_avx512bw,
        has_avx512dq,
        has_avx512vl,
        has_avx512vnni,
        has_avx512bf16,
        has_cuda_device,
        selected_cpu_path,
        preferred_accel_path,
        hw_sig,
        probe_us,
    }
}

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

/// Embedded C17 header for the boot silicon micro-probe.
pub fn silicon_probe_h_source() -> &'static str {
    include_str!("../c/aion_silicon_probe.h")
}

/// Embedded C17 source for the boot silicon micro-probe (`CPUID` + `XSAVE` + `dlopen` CUDA).
pub fn silicon_probe_c_source() -> &'static str {
    include_str!("../c/aion_silicon_probe.c")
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
        let ph = silicon_probe_h_source();
        let pc = silicon_probe_c_source();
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
        assert!(ph.contains("aion_probe_silicon"));
        assert!(pc.contains("libcuda.so.1"));
    }

    #[test]
    fn silicon_probe_returns_deterministic_sig() {
        let p1 = probe_silicon();
        let p2 = probe_silicon();
        assert!(p1.logical_cores >= 1);
        assert_eq!(p1.hw_sig.len(), 64);
        assert_eq!(p1.hw_sig, p2.hw_sig);
        assert_eq!(p1.selected_cpu_path, p2.selected_cpu_path);
    }
}
