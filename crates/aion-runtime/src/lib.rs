// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//! `aion-runtime`: Boot silicon/DLL gate, arenas, `AionAbiV1` shims & flight recorder.

pub mod hotswap;
pub mod ring_dma;
pub mod slab;
pub mod transcode;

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

/// Cache hierarchy and CCD/L3 domain topology discovered from sysfs.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CacheTopology {
    pub physical_cores: u32,
    pub l3_cache_domains: u32,
    pub l1d_bytes: u64,
    pub l2_bytes: u64,
    pub l3_bytes: u64,
}

#[cfg(any(target_os = "linux", test))]
fn parse_cache_size_bytes(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let s = s
        .strip_suffix('B')
        .or_else(|| s.strip_suffix('b'))
        .unwrap_or(s);
    let (num_str, mult): (&str, u64) = match s.as_bytes().last().copied() {
        Some(b'K' | b'k') => (&s[..s.len() - 1], 1024),
        Some(b'M' | b'm') => (&s[..s.len() - 1], 1024 * 1024),
        Some(b'G' | b'g') => (&s[..s.len() - 1], 1024 * 1024 * 1024),
        _ => (s, 1),
    };
    let num = num_str.trim().parse::<u64>().ok()?;
    num.checked_mul(mult)
}

#[cfg(target_os = "linux")]
fn read_sysfs_trimmed(path: &std::path::Path) -> Option<String> {
    std::fs::read_to_string(path).ok().map(|s| s.trim().to_owned())
}

#[cfg(target_os = "linux")]
fn parse_indexed_dir_name(name: &str, prefix: &str) -> Option<u32> {
    let rest = name.strip_prefix(prefix)?;
    if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    rest.parse::<u32>().ok()
}

#[cfg(target_os = "linux")]
fn probe_cache_topology_sysfs(cpu_root: &std::path::Path) -> CacheTopology {
    use std::collections::BTreeSet;
    use std::fs;
    use std::path::PathBuf;

    let Ok(entries) = fs::read_dir(cpu_root) else {
        return CacheTopology::default();
    };
    let mut cpus: Vec<(u32, PathBuf)> = entries
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let name = entry.file_name();
            let idx = parse_indexed_dir_name(name.to_str()?, "cpu")?;
            Some((idx, entry.path()))
        })
        .collect();
    cpus.sort_unstable_by_key(|(idx, _)| *idx);

    let mut physical_cores_set: BTreeSet<(u32, u32)> = BTreeSet::new();
    let mut l3_domains_set: BTreeSet<String> = BTreeSet::new();
    let mut l1d_bytes = 0u64;
    let mut l2_bytes = 0u64;
    let mut l3_bytes = 0u64;

    for (_, cpu_path) in &cpus {
        let topo_dir = cpu_path.join("topology");
        if let Some(core_id) =
            read_sysfs_trimmed(&topo_dir.join("core_id")).and_then(|s| s.parse::<u32>().ok())
        {
            let pkg_id = read_sysfs_trimmed(&topo_dir.join("physical_package_id"))
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(0);
            physical_cores_set.insert((pkg_id, core_id));
        }

        let cache_dir = cpu_path.join("cache");
        let Ok(cache_entries) = fs::read_dir(&cache_dir) else {
            continue;
        };
        let mut index_paths: Vec<(u32, PathBuf)> = cache_entries
            .filter_map(Result::ok)
            .filter_map(|entry| {
                let name = entry.file_name();
                let idx = parse_indexed_dir_name(name.to_str()?, "index")?;
                Some((idx, entry.path()))
            })
            .collect();
        index_paths.sort_unstable_by_key(|(idx, _)| *idx);

        for (_, idx_path) in index_paths {
            let Some(level) =
                read_sysfs_trimmed(&idx_path.join("level")).and_then(|s| s.parse::<u32>().ok())
            else {
                continue;
            };
            let Some(cache_type) = read_sysfs_trimmed(&idx_path.join("type")) else {
                continue;
            };
            let is_data_or_unified = cache_type == "Data" || cache_type == "Unified";
            let size_bytes = read_sysfs_trimmed(&idx_path.join("size"))
                .and_then(|s| parse_cache_size_bytes(&s))
                .unwrap_or(0);

            match level {
                1 if cache_type == "Data" && l1d_bytes == 0 && size_bytes > 0 => {
                    l1d_bytes = size_bytes;
                }
                2 if is_data_or_unified && l2_bytes == 0 && size_bytes > 0 => {
                    l2_bytes = size_bytes;
                }
                3 if is_data_or_unified => {
                    if l3_bytes == 0 && size_bytes > 0 {
                        l3_bytes = size_bytes;
                    }
                    if let Some(shared) = read_sysfs_trimmed(&idx_path.join("shared_cpu_list")) {
                        if !shared.is_empty() {
                            l3_domains_set.insert(shared);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    CacheTopology {
        physical_cores: u32::try_from(physical_cores_set.len()).unwrap_or(u32::MAX),
        l3_cache_domains: u32::try_from(l3_domains_set.len()).unwrap_or(u32::MAX),
        l1d_bytes,
        l2_bytes,
        l3_bytes,
    }
}

/// Probe host physical core count, unique L3 cache domains, and cache sizes from sysfs.
///
/// Returns [`CacheTopology::default()`] on non-Linux hosts or when sysfs is unreadable.
pub fn probe_cache_topology() -> CacheTopology {
    #[cfg(target_os = "linux")]
    {
        probe_cache_topology_sysfs(std::path::Path::new("/sys/devices/system/cpu"))
    }
    #[cfg(not(target_os = "linux"))]
    {
        CacheTopology::default()
    }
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
    pub topology: CacheTopology,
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

    let topology = probe_cache_topology();

    let sig_input = format!(
        "aion-hw-v1:{logical_cores}:{has_avx2}:{has_fma}:{has_bmi2}:{has_avx512f}:{has_avx512bw}:{has_avx512dq}:{has_avx512vl}:{has_avx512vnni}:{has_avx512bf16}:{has_cuda_device}:{}:{}",
        topology.l3_cache_domains, topology.l3_bytes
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
        topology,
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

/// Embedded C17 header for the 8-byte lock-free flight recorder ring buffer.
pub fn flight_recorder_h_source() -> &'static str {
    include_str!("../c/aion_flight_recorder.h")
}

/// Embedded C17 source for the 8-byte lock-free flight recorder ring buffer.
pub fn flight_recorder_c_source() -> &'static str {
    include_str!("../c/aion_flight_recorder.c")
}

/// Embedded C17 header for the dynamic `libhwloc.so.15` cache/CCD topology probe.
pub fn hwloc_probe_h_source() -> &'static str {
    include_str!("../c/aion_hwloc_probe.h")
}

/// Embedded C17 source for the dynamic `libhwloc.so.15` cache/CCD topology probe.
pub fn hwloc_probe_c_source() -> &'static str {
    include_str!("../c/aion_hwloc_probe.c")
}

/// Embedded C17 header for the copy-and-patch RW->RX stencil baker.
pub fn stencil_baker_h_source() -> &'static str {
    include_str!("../c/aion_stencil_baker.h")
}

/// Embedded C17 source for the copy-and-patch RW->RX stencil baker.
pub fn stencil_baker_c_source() -> &'static str {
    include_str!("../c/aion_stencil_baker.c")
}

/// Embedded C17 header for the `PROT_READ` FFI dispatch table and guard-page canary buffers.
pub fn ffi_guard_h_source() -> &'static str {
    include_str!("../c/aion_ffi_guard.h")
}

/// Embedded C17 source for the `PROT_READ` FFI dispatch table and guard-page canary buffers.
pub fn ffi_guard_c_source() -> &'static str {
    include_str!("../c/aion_ffi_guard.c")
}

/// Embedded C17 header for the fixed-capacity caller-owned generational slab allocator.
pub fn slab_gen_h_source() -> &'static str {
    include_str!("../c/aion_slab_gen.h")
}

/// Embedded C17 source for the fixed-capacity caller-owned generational slab allocator.
pub fn slab_gen_c_source() -> &'static str {
    include_str!("../c/aion_slab_gen.c")
}

/// Embedded C17 header for explicit opt-in `aion_parallel_for`.
pub fn par_for_h_source() -> &'static str {
    include_str!("../c/aion_par_for.h")
}

/// Embedded C17 source for explicit opt-in `aion_parallel_for`.
pub fn par_for_c_source() -> &'static str {
    include_str!("../c/aion_par_for.c")
}

/// Fixed 8-byte execution telemetry record stored in the flight-recorder ring buffer.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FlightRecord {
    pub node_hash: u32,
    pub cycle_delta: u16,
    pub status: u16,
}

impl FlightRecord {
    /// Encoded size of a [`FlightRecord`] in bytes.
    pub const BYTE_SIZE: usize = 8;

    /// Encode this record as 8 little-endian bytes (`node_hash`, `cycle_delta`, `status`).
    pub fn to_bytes(self) -> [u8; 8] {
        let nh = self.node_hash.to_le_bytes();
        let cd = self.cycle_delta.to_le_bytes();
        let st = self.status.to_le_bytes();
        [nh[0], nh[1], nh[2], nh[3], cd[0], cd[1], st[0], st[1]]
    }

    /// Decode a record from 8 little-endian bytes (`node_hash`, `cycle_delta`, `status`).
    pub fn from_bytes(bytes: [u8; 8]) -> Self {
        let node_hash = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let cycle_delta = u16::from_le_bytes([bytes[4], bytes[5]]);
        let status = u16::from_le_bytes([bytes[6], bytes[7]]);
        Self {
            node_hash,
            cycle_delta,
            status,
        }
    }
}

/// Safe power-of-two ring buffer recording the most recent [`FlightRecord`] entries.
#[derive(Debug, Clone)]
pub struct FlightRecorder {
    buf: Vec<FlightRecord>,
    mask: usize,
    write_idx: u64,
}

impl FlightRecorder {
    /// Create a new flight recorder with a non-zero power-of-two `capacity`.
    pub fn new(capacity: usize) -> Result<Self, String> {
        if !capacity.is_power_of_two() {
            return Err(format!(
                "flight recorder capacity must be a non-zero power of two, got {capacity}"
            ));
        }
        let mut buf = Vec::new();
        buf.try_reserve_exact(capacity)
            .map_err(|e| format!("flight recorder allocation failed: {e}"))?;
        buf.resize(capacity, FlightRecord::default());
        Ok(Self {
            buf,
            mask: capacity - 1,
            write_idx: 0,
        })
    }

    /// Append a record to the ring buffer, overwriting the oldest entry when full.
    pub fn record(&mut self, rec: FlightRecord) {
        let slot = (self.write_idx as usize) & self.mask;
        self.buf[slot] = rec;
        self.write_idx = self.write_idx.wrapping_add(1);
    }

    /// Number of valid records currently stored in the ring buffer (`<= capacity`).
    pub fn len(&self) -> usize {
        let cap = self.buf.len() as u64;
        self.write_idx.min(cap) as usize
    }

    /// Returns `true` when no records have been written.
    pub fn is_empty(&self) -> bool {
        self.write_idx == 0
    }

    /// Total slot capacity of the ring buffer.
    pub fn capacity(&self) -> usize {
        self.buf.len()
    }

    /// Return up to `max_count` most recent records in chronological (oldest-to-newest) order.
    pub fn latest(&self, max_count: usize) -> Vec<FlightRecord> {
        let avail = self.len() as u64;
        let count = avail.min(max_count as u64) as usize;
        let start = self.write_idx.wrapping_sub(count as u64);
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let slot = (start.wrapping_add(i as u64) as usize) & self.mask;
            out.push(self.buf[slot]);
        }
        out
    }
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
    fn flight_recorder_layout_ring_order_and_c_sources() {
        assert_eq!(std::mem::size_of::<FlightRecord>(), 8);
        assert_eq!(FlightRecord::BYTE_SIZE, 8);
        assert_eq!(std::mem::align_of::<FlightRecord>(), 4);

        let rec = FlightRecord {
            node_hash: 0x1234_5678,
            cycle_delta: 0x9ABC,
            status: 0xDEF0,
        };
        let bytes = rec.to_bytes();
        assert_eq!(
            bytes,
            [0x78, 0x56, 0x34, 0x12, 0xBC, 0x9A, 0xF0, 0xDE]
        );
        assert_eq!(FlightRecord::from_bytes(bytes), rec);

        // Reject invalid (non-power-of-two) and oversized capacities.
        assert!(FlightRecorder::new(0).is_err());
        assert!(FlightRecorder::new(3).is_err());
        assert!(FlightRecorder::new(6).is_err());
        assert!(FlightRecorder::new(1usize << 62).is_err());

        let mut fr = FlightRecorder::new(4).expect("flight recorder init succeeds");
        assert_eq!(fr.capacity(), 4);
        assert_eq!(fr.len(), 0);
        assert!(fr.is_empty());
        assert!(fr.latest(4).is_empty());

        let mk = |n: u32| FlightRecord {
            node_hash: n,
            cycle_delta: n as u16,
            status: (n as u16).wrapping_mul(10),
        };

        // Pre-wrap order and clamping.
        fr.record(mk(1));
        fr.record(mk(2));
        assert_eq!(fr.len(), 2);
        assert!(!fr.is_empty());
        assert_eq!(fr.latest(0), vec![]);
        assert_eq!(fr.latest(1), vec![mk(2)]);
        assert_eq!(fr.latest(4), vec![mk(1), mk(2)]);

        // Fill and wrap past capacity, verifying oldest-to-newest order.
        fr.record(mk(3));
        fr.record(mk(4));
        fr.record(mk(5));
        fr.record(mk(6));
        assert_eq!(fr.len(), 4);
        assert_eq!(fr.capacity(), 4);
        assert_eq!(fr.latest(2), vec![mk(5), mk(6)]);
        assert_eq!(fr.latest(4), vec![mk(3), mk(4), mk(5), mk(6)]);
        assert_eq!(fr.latest(10), vec![mk(3), mk(4), mk(5), mk(6)]);

        // Embedded C header/source sanity checks.
        let fh = flight_recorder_h_source();
        let fc = flight_recorder_c_source();
        assert!(fh.starts_with("// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception"));
        assert!(fc.starts_with("// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception"));
        assert!(fh.contains("AionFlightRecord"));
        assert!(fh.contains("AionFlightRing"));
        assert!(fh.contains("_Static_assert(sizeof(AionFlightRecord) == 8"));
        assert!(fh.contains("aion_fr_init"));
        assert!(fh.contains("aion_fr_record"));
        assert!(fh.contains("aion_fr_count"));
        assert!(fh.contains("aion_fr_read_latest"));
        assert!(fc.contains("<stdatomic.h>"));
        assert!(fc.contains("memory_order_relaxed"));
        assert!(fc.contains("memory_order_release"));
        assert!(fc.contains("memory_order_acquire"));
        assert!(fc.contains("aion_fr_init"));
        assert!(fc.contains("aion_fr_record"));
        assert!(fc.contains("aion_fr_count"));
        assert!(fc.contains("aion_fr_read_latest"));
        assert!(!fc.contains("malloc("));
        assert!(!fc.contains("calloc("));
        assert!(!fc.contains("realloc("));
        assert!(!fc.contains("aligned_alloc("));
        assert!(!fc.contains("free("));
    }

    #[test]
    fn silicon_probe_returns_deterministic_sig() {
        let p1 = probe_silicon();
        let p2 = probe_silicon();
        assert!(p1.logical_cores >= 1);
        assert_eq!(p1.hw_sig.len(), 64);
        assert_eq!(p1.hw_sig, p2.hw_sig);
        assert_eq!(p1.selected_cpu_path, p2.selected_cpu_path);
        assert_eq!(p1.topology, p2.topology);
    }

    #[test]
    fn cache_topology_and_hwloc_sources_are_valid() {
        assert_eq!(parse_cache_size_bytes("32K"), Some(32 * 1024));
        assert_eq!(parse_cache_size_bytes("32k\n"), Some(32 * 1024));
        assert_eq!(parse_cache_size_bytes("64KB"), Some(64 * 1024));
        assert_eq!(parse_cache_size_bytes("1M"), Some(1024 * 1024));
        assert_eq!(parse_cache_size_bytes("32768K"), Some(32 * 1024 * 1024));
        assert_eq!(parse_cache_size_bytes("2G"), Some(2 * 1024 * 1024 * 1024));
        assert_eq!(parse_cache_size_bytes("4096"), Some(4096));
        assert_eq!(parse_cache_size_bytes("4096B"), Some(4096));
        assert_eq!(parse_cache_size_bytes(""), None);
        assert_eq!(parse_cache_size_bytes("K"), None);
        assert_eq!(parse_cache_size_bytes("B"), None);
        assert_eq!(parse_cache_size_bytes("16T"), None);
        assert_eq!(parse_cache_size_bytes("999999999999999999G"), None);

        let t1 = probe_cache_topology();
        let t2 = probe_cache_topology();
        assert_eq!(t1, t2);
        if cfg!(target_os = "linux") {
            assert!(t1.physical_cores >= 1);
            if t1.l3_cache_domains > 0 {
                assert!(t1.l3_bytes > 0);
            }
        }

        let hh = hwloc_probe_h_source();
        let hc = hwloc_probe_c_source();
        assert!(hh.starts_with("// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception"));
        assert!(hc.starts_with("// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception"));
        assert!(hh.contains("AionCacheTopology"));
        assert!(hh.contains("aion_probe_hwloc_topology"));
        assert!(hh.contains("extern \"C\""));
        assert!(hc.contains("aion_probe_hwloc_topology"));
        assert!(hc.contains("dlopen"));
        assert!(hc.contains("libhwloc.so.15"));
        assert!(hc.contains("hwloc_topology_init"));
        assert!(hc.contains("hwloc_topology_load"));
        assert!(hc.contains("hwloc_topology_destroy"));
        assert!(hc.contains("hwloc_get_type_depth"));
        assert!(hc.contains("hwloc_get_nbobjs_by_depth"));
        assert!(hc.contains("dlclose"));
    }

    #[test]
    fn stencil_baker_sources_are_spdx_wx_safe_and_complete() {
        let sh = stencil_baker_h_source();
        let sc = stencil_baker_c_source();
        assert!(sh.starts_with("// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception"));
        assert!(sc.starts_with("// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception"));

        assert!(sh.contains("extern \"C\""));
        assert!(sh.contains("AionBakedStencil"));
        assert!(sh.contains("aion_stencil_bake_ge_threshold"));
        assert!(sh.contains("aion_stencil_exec"));
        assert!(sh.contains("aion_stencil_free"));

        // Strictly forbid RWX mappings anywhere in the embedded header or source.
        let rwx_patterns = [
            "PROT_WRITE | PROT_EXEC",
            "PROT_EXEC | PROT_WRITE",
            "PROT_WRITE|PROT_EXEC",
            "PROT_EXEC|PROT_WRITE",
        ];
        for pat in &rwx_patterns {
            assert!(
                !sh.contains(pat),
                "stencil baker header contains forbidden RWX literal: {pat}"
            );
            assert!(
                !sc.contains(pat),
                "stencil baker source contains forbidden RWX literal: {pat}"
            );
        }

        assert!(sc.contains("mmap"));
        assert!(sc.contains("PROT_READ | PROT_WRITE"));
        assert!(sc.contains("mprotect"));
        assert!(sc.contains("PROT_READ | PROT_EXEC"));
        assert!(sc.contains("munmap"));
        assert!(sc.contains("aion_stencil_bake_ge_threshold"));
        assert!(sc.contains("aion_stencil_exec"));
        assert!(sc.contains("aion_stencil_free"));
    }

    #[test]
    fn ffi_guard_sources_are_spdx_wx_safe_and_complete() {
        let gh = ffi_guard_h_source();
        let gc = ffi_guard_c_source();
        assert!(gh.starts_with("// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception"));
        assert!(gc.starts_with("// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception"));

        assert!(gh.contains("extern \"C\""));
        assert!(gh.contains("AionFfiDispatchEntry"));
        assert!(gh.contains("AionFfiDispatchTable"));
        assert!(gh.contains("AionGuardBuffer"));
        assert!(gh.contains("aion_ffi_table_create_locked"));
        assert!(gh.contains("aion_ffi_table_lookup"));
        assert!(gh.contains("aion_ffi_table_free"));
        assert!(gh.contains("aion_guard_buffer_alloc"));
        assert!(gh.contains("aion_guard_buffer_free"));

        // Strictly forbid RWX or executable mappings anywhere in the header or source.
        let forbidden = [
            "PROT_WRITE | PROT_EXEC",
            "PROT_EXEC | PROT_WRITE",
            "PROT_WRITE|PROT_EXEC",
            "PROT_EXEC|PROT_WRITE",
            "PROT_EXEC",
        ];
        for pat in &forbidden {
            assert!(
                !gh.contains(pat),
                "ffi guard header contains forbidden mapping literal: {pat}"
            );
            assert!(
                !gc.contains(pat),
                "ffi guard source contains forbidden mapping literal: {pat}"
            );
        }

        assert!(gc.contains("_DEFAULT_SOURCE"));
        assert!(gc.contains("mmap"));
        assert!(gc.contains("mprotect"));
        assert!(gc.contains("munmap"));
        assert!(gc.contains("PROT_NONE"));
        assert!(gc.contains("PROT_READ"));
        assert!(gc.contains("PROT_READ | PROT_WRITE"));
        assert!(gc.contains("MAP_PRIVATE | MAP_ANONYMOUS"));
        assert!(gc.contains("aion_ffi_table_create_locked"));
        assert!(gc.contains("aion_ffi_table_lookup"));
        assert!(gc.contains("aion_ffi_table_free"));
        assert!(gc.contains("aion_guard_buffer_alloc"));
        assert!(gc.contains("aion_guard_buffer_free"));
    }

    #[test]
    fn slab_gen_and_par_for_sources_are_spdx_and_complete() {
        let sh = slab_gen_h_source();
        let sc = slab_gen_c_source();
        let ph = par_for_h_source();
        let pc = par_for_c_source();

        assert!(sh.starts_with("// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception"));
        assert!(sc.starts_with("// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception"));
        assert!(ph.starts_with("// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception"));
        assert!(pc.starts_with("// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception"));

        assert!(sh.contains("extern \"C\""));
        assert!(sh.contains("AionGenHandle"));
        assert!(sh.contains("AionSlabHeader"));
        assert!(sh.contains("UINT32_MAX"));
        assert!(sh.contains("aion_slab_init"));
        assert!(sh.contains("aion_slab_alloc"));
        assert!(sh.contains("aion_slab_free"));
        assert!(sh.contains("aion_slab_is_valid"));

        assert!(sc.contains("aion_slab_init"));
        assert!(sc.contains("aion_slab_alloc"));
        assert!(sc.contains("aion_slab_free"));
        assert!(sc.contains("aion_slab_is_valid"));
        assert!(sc.contains("AION_SLAB_GEN_RETIRED"));
        assert!(!sc.contains("<stdlib.h>"));
        assert!(!sc.contains("malloc("));
        assert!(!sc.contains("calloc("));
        assert!(!sc.contains("realloc("));
        assert!(!sc.contains("aligned_alloc("));
        assert!(!sc.contains(" free("));

        assert!(ph.contains("extern \"C\""));
        assert!(ph.contains("AionParForFn"));
        assert!(ph.contains("aion_parallel_for"));
        assert!(ph.contains("64"));

        assert!(pc.contains("aion_parallel_for"));
        assert!(pc.contains("pthread_create"));
        assert!(pc.contains("pthread_join"));
        assert!(pc.contains("AION_PAR_FOR_MAX_WORKERS"));
        assert!(!pc.contains("malloc("));
        assert!(!pc.contains("calloc("));
        assert!(!pc.contains("realloc("));
        assert!(!pc.contains("aligned_alloc("));
    }
}
