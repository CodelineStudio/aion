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

/// Embedded C17 header for the 64-byte aligned epoch bump arena.
pub fn epoch_arena_h_source() -> &'static str {
    include_str!("../c/aion_epoch_arena.h")
}

/// Embedded C17 source for the 64-byte aligned epoch bump arena.
pub fn epoch_arena_c_source() -> &'static str {
    include_str!("../c/aion_epoch_arena.c")
}

/// Safe 64-byte aligned bump allocator backed by `Vec<u8>` with O(1) bulk reset.
#[derive(Debug, Clone)]
pub struct EpochArena {
    buf: Vec<u8>,
    offset: usize,
}

impl EpochArena {
    /// Create a new epoch arena with the given byte `capacity`.
    pub fn new(capacity: usize) -> Result<Self, String> {
        let mut buf = Vec::new();
        if capacity > 0 {
            buf.try_reserve_exact(capacity)
                .map_err(|e| format!("epoch arena allocation failed: {e}"))?;
            buf.resize(capacity, 0u8);
        }
        Ok(Self { buf, offset: 0 })
    }

    /// Reserve `size` bytes aligned to `align` (non-zero power of two) and return the offset.
    pub fn alloc_slice_offset(&mut self, size: usize, align: usize) -> Result<usize, String> {
        if !align.is_power_of_two() {
            return Err(format!(
                "alignment must be a non-zero power of two, got {align}"
            ));
        }
        let mask = align - 1;
        let aligned = self
            .offset
            .checked_add(mask)
            .map(|v| v & !mask)
            .ok_or_else(|| "epoch arena offset overflow during alignment".to_owned())?;
        let next = aligned
            .checked_add(size)
            .ok_or_else(|| "epoch arena offset overflow during allocation".to_owned())?;
        if next > self.buf.len() {
            return Err(format!(
                "epoch arena OOM: need {size} bytes at align {align} (used {}, capacity {})",
                self.offset,
                self.buf.len()
            ));
        }
        self.offset = next;
        Ok(aligned)
    }

    /// O(1) bulk reset of the arena offset to zero without freeing backing storage.
    pub fn reset(&mut self) {
        self.offset = 0;
    }

    /// Number of bytes currently consumed in the arena (including alignment padding).
    pub fn used(&self) -> usize {
        self.offset
    }

    /// Total byte capacity of the arena.
    pub fn capacity(&self) -> usize {
        self.buf.len()
    }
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
        let ah = epoch_arena_h_source();
        let ac = epoch_arena_c_source();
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
        assert!(ah.contains("AionEpochArena"));
        assert!(ah.contains("aion_arena_init"));
        assert!(ah.contains("aion_arena_alloc"));
        assert!(ah.contains("aion_arena_reset"));
        assert!(ah.contains("aion_arena_used"));
        assert!(ah.contains("aion_arena_capacity"));
        assert!(ah.contains("aion_arena_destroy"));
        assert!(ac.contains("aligned_alloc"));
        assert!(ac.contains("aion_arena_init"));
        assert!(ac.contains("aion_arena_alloc"));
        assert!(ac.contains("aion_arena_reset"));
        assert!(ac.contains("aion_arena_used"));
        assert!(ac.contains("aion_arena_capacity"));
        assert!(ac.contains("aion_arena_destroy"));
    }

    #[test]
    fn epoch_arena_align_reset_and_oom() {
        let mut arena = EpochArena::new(256).expect("arena init succeeds");
        assert_eq!(arena.used(), 0);
        assert_eq!(arena.capacity(), 256);

        // Reject invalid (non-power-of-two) alignments without advancing offset.
        assert!(arena.alloc_slice_offset(8, 0).is_err());
        assert!(arena.alloc_slice_offset(8, 3).is_err());
        assert!(arena.alloc_slice_offset(8, 6).is_err());
        assert_eq!(arena.used(), 0);

        // Allocate with varying alignments (1, 64, 16).
        assert_eq!(arena.alloc_slice_offset(5, 1).unwrap(), 0);
        assert_eq!(arena.used(), 5);
        assert_eq!(arena.alloc_slice_offset(12, 64).unwrap(), 64);
        assert_eq!(arena.used(), 76);
        assert_eq!(arena.alloc_slice_offset(16, 16).unwrap(), 80);
        assert_eq!(arena.used(), 96);

        // Overflow must fail cleanly without mutating offset.
        assert!(arena.alloc_slice_offset(usize::MAX, 64).is_err());
        assert_eq!(arena.used(), 96);

        // Fill remaining bytes exactly, then verify OOM leaves offset unchanged.
        assert_eq!(arena.alloc_slice_offset(160, 1).unwrap(), 96);
        assert_eq!(arena.used(), 256);
        assert!(arena.alloc_slice_offset(1, 1).is_err());
        assert_eq!(arena.used(), 256);

        // O(1) bulk reset restores offset to 0 and preserves capacity.
        arena.reset();
        assert_eq!(arena.used(), 0);
        assert_eq!(arena.capacity(), 256);
        assert_eq!(arena.alloc_slice_offset(32, 64).unwrap(), 0);
        assert_eq!(arena.used(), 32);

        // Oversized arena creation fails safely.
        assert!(EpochArena::new(usize::MAX).is_err());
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
