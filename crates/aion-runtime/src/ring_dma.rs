// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//! Zero-`unsafe` triple-buffered (`:ring-dma`) staging state machine.
//!
//! Enforces explicit fenced transitions across `Free -> DiskDmaFilling -> AccelInFlight ->
//! CpuReady -> Free`, preventing in-flight overwrites via backpressure and draining ready
//! slots in strict FIFO epoch order.

use serde::{Deserialize, Serialize};

/// Lifecycle stage of a single slot in the [`RingDma`] staging ring.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RingStage {
    /// Slot is idle and eligible for acquisition by the disk DMA producer.
    Free,
    /// Slot is reserved for disk DMA fill; payload length has not yet been committed.
    DiskDmaFilling,
    /// Disk DMA completed and the slot is owned by the accelerator stage.
    AccelInFlight,
    /// Accelerator work completed and the slot is ready for FIFO CPU consumption.
    CpuReady,
}

/// Owned staging buffer and metadata for one slot of a [`RingDma`] ring.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RingSlot {
    pub id: usize,
    pub epoch: u64,
    pub len: usize,
    pub stage: RingStage,
    pub data: Vec<u8>,
}

/// Fixed-depth staging ring supporting fenced `Disk -> Accel -> CPU` pipelining.
///
/// The ring enforces zero overwrite (a slot can only be re-acquired after `release_cpu`)
/// and surfaces `CpuReady` slots oldest-first by `epoch`.
#[derive(Debug, Clone)]
pub struct RingDma<const STAGES: usize> {
    slots: [RingSlot; STAGES],
    slot_capacity: usize,
    next_alloc: usize,
}

impl<const STAGES: usize> RingDma<STAGES> {
    /// Construct a new staging ring with `STAGES` slots, each sized to `slot_capacity` bytes.
    ///
    /// Rejects `STAGES < 2` or `slot_capacity == 0`, as well as allocation failures.
    pub fn new(slot_capacity: usize) -> Result<Self, &'static str> {
        if STAGES < 2 {
            return Err("ring_stages_lt_2");
        }
        if slot_capacity == 0 {
            return Err("ring_slot_capacity_zero");
        }

        let mut slots_vec = Vec::new();
        slots_vec
            .try_reserve_exact(STAGES)
            .map_err(|_| "ring_alloc_failed")?;
        for id in 0..STAGES {
            let mut data = Vec::new();
            data.try_reserve_exact(slot_capacity)
                .map_err(|_| "ring_alloc_failed")?;
            data.resize(slot_capacity, 0u8);
            slots_vec.push(RingSlot {
                id,
                epoch: 0,
                len: 0,
                stage: RingStage::Free,
                data,
            });
        }

        let slots: [RingSlot; STAGES] = slots_vec
            .try_into()
            .map_err(|_| "ring_stage_count_mismatch")?;

        Ok(Self {
            slots,
            slot_capacity,
            next_alloc: 0,
        })
    }

    /// Reserve the next `Free` slot for disk DMA filling under `epoch`.
    ///
    /// Transitions `Free -> DiskDmaFilling` and advances the round-robin cursor.
    /// Returns `Err("ring_backpressure")` without modifying any slot if all slots are busy.
    pub fn acquire_for_disk(&mut self, epoch: u64) -> Result<usize, &'static str> {
        for offset in 0..STAGES {
            let idx = (self.next_alloc + offset) % STAGES;
            if self.slots[idx].stage == RingStage::Free {
                let id = self.slots[idx].id;
                self.slots[idx].epoch = epoch;
                self.slots[idx].len = 0;
                self.slots[idx].stage = RingStage::DiskDmaFilling;
                self.next_alloc = (idx + 1) % STAGES;
                return Ok(id);
            }
        }
        Err("ring_backpressure")
    }

    /// Commit `len` valid bytes written during disk DMA and hand the slot to the accelerator.
    ///
    /// Transitions `DiskDmaFilling -> AccelInFlight`. Rejects invalid slot IDs, wrong stages,
    /// and `len > slot_capacity` without mutating state.
    pub fn submit_disk_done(&mut self, slot_id: usize, len: usize) -> Result<(), &'static str> {
        let slot = self.slots.get_mut(slot_id).ok_or("ring_invalid_slot")?;
        if slot.stage != RingStage::DiskDmaFilling {
            return Err("ring_invalid_stage");
        }
        if len > self.slot_capacity {
            return Err("ring_len_exceeds_capacity");
        }
        slot.len = len;
        slot.stage = RingStage::AccelInFlight;
        Ok(())
    }

    /// Mark accelerator processing complete for `slot_id`, making it visible to the CPU.
    ///
    /// Transitions `AccelInFlight -> CpuReady`.
    pub fn submit_accel_done(&mut self, slot_id: usize) -> Result<(), &'static str> {
        let slot = self.slots.get_mut(slot_id).ok_or("ring_invalid_slot")?;
        if slot.stage != RingStage::AccelInFlight {
            return Err("ring_invalid_stage");
        }
        slot.stage = RingStage::CpuReady;
        Ok(())
    }

    /// Return `(slot_id, epoch)` for the oldest `CpuReady` slot by `epoch` (tie-broken by `id`).
    pub fn acquire_for_cpu(&self) -> Option<(usize, u64)> {
        self.slots
            .iter()
            .filter(|slot| slot.stage == RingStage::CpuReady)
            .min_by_key(|slot| (slot.epoch, slot.id))
            .map(|slot| (slot.id, slot.epoch))
    }

    /// Release a consumed `CpuReady` slot back to the ring for reuse.
    ///
    /// Transitions `CpuReady -> Free` and clears `len = 0`.
    pub fn release_cpu(&mut self, slot_id: usize) -> Result<(), &'static str> {
        let slot = self.slots.get_mut(slot_id).ok_or("ring_invalid_slot")?;
        if slot.stage != RingStage::CpuReady {
            return Err("ring_invalid_stage");
        }
        slot.len = 0;
        slot.stage = RingStage::Free;
        Ok(())
    }

    /// Return the current [`RingStage`] of `slot_id`, or `None` if out of bounds.
    pub fn stage_of(&self, slot_id: usize) -> Option<RingStage> {
        self.slots.get(slot_id).map(|slot| slot.stage)
    }

    /// Borrow `slot_id` immutably, or `None` if out of bounds.
    pub fn slot(&self, slot_id: usize) -> Option<&RingSlot> {
        self.slots.get(slot_id)
    }

    /// Borrow `slot_id` mutably, or `None` if out of bounds.
    ///
    /// Callers should write payload bytes into `slot.data` while the slot is in
    /// [`RingStage::DiskDmaFilling`] and perform lifecycle changes via the transition methods.
    pub fn slot_mut(&mut self, slot_id: usize) -> Option<&mut RingSlot> {
        self.slots.get_mut(slot_id)
    }

    /// Count slots currently in each stage: `(free, disk, accel, cpu)`.
    pub fn pending_stages(&self) -> (usize, usize, usize, usize) {
        let mut free = 0usize;
        let mut disk = 0usize;
        let mut accel = 0usize;
        let mut cpu = 0usize;
        for slot in &self.slots {
            match slot.stage {
                RingStage::Free => free += 1,
                RingStage::DiskDmaFilling => disk += 1,
                RingStage::AccelInFlight => accel += 1,
                RingStage::CpuReady => cpu += 1,
            }
        }
        (free, disk, accel, cpu)
    }

    /// Configured per-slot byte capacity.
    pub fn slot_capacity(&self) -> usize {
        self.slot_capacity
    }

    /// Compile-time number of staging slots in this ring.
    pub const fn stages(&self) -> usize {
        STAGES
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fill_pattern(epoch: u64, len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| ((epoch.wrapping_mul(37)).wrapping_add(i as u64) & 0xFF) as u8)
            .collect()
    }

    fn write_slot(ring: &mut RingDma<3>, slot_id: usize, payload: &[u8]) {
        let slot = ring.slot_mut(slot_id).expect("valid slot id");
        slot.data[..payload.len()].copy_from_slice(payload);
    }

    #[test]
    fn new_validates_stages_and_capacity() {
        assert!(RingDma::<0>::new(64).is_err());
        assert!(RingDma::<1>::new(64).is_err());
        assert!(RingDma::<3>::new(0).is_err());

        let ring2 = RingDma::<2>::new(16).expect("double-buffered ring valid");
        assert_eq!(ring2.stages(), 2);
        assert_eq!(ring2.slot_capacity(), 16);
        assert_eq!(ring2.pending_stages(), (2, 0, 0, 0));

        let mut ring3 = RingDma::<3>::new(64).expect("triple-buffered ring valid");
        assert_eq!(ring3.stages(), 3);
        assert_eq!(ring3.slot_capacity(), 64);
        assert_eq!(ring3.pending_stages(), (3, 0, 0, 0));
        assert_eq!(ring3.acquire_for_cpu(), None);
        for id in 0..3 {
            assert_eq!(ring3.stage_of(id), Some(RingStage::Free));
            let s = ring3.slot(id).expect("slot exists");
            assert_eq!(s.id, id);
            assert_eq!(s.len, 0);
            assert_eq!(s.data.len(), 64);
        }
        assert_eq!(ring3.stage_of(3), None);
        assert!(ring3.slot(3).is_none());
        assert!(ring3.slot_mut(3).is_none());
    }

    #[test]
    fn full_three_stage_pipeline_overlap() {
        const CAP: usize = 32;
        let mut ring = RingDma::<3>::new(CAP).expect("init succeeds");

        // Prime the 3-stage pipeline:
        // epoch 0 -> CpuReady (Stage N-2)
        // epoch 1 -> AccelInFlight (Stage N-1)
        // epoch 2 -> DiskDmaFilling (Stage N)
        let mut s_cpu = ring.acquire_for_disk(0).expect("slot for epoch 0");
        let p0 = fill_pattern(0, 12);
        write_slot(&mut ring, s_cpu, &p0);
        ring.submit_disk_done(s_cpu, p0.len()).expect("disk done 0");
        ring.submit_accel_done(s_cpu).expect("accel done 0");

        let mut s_gpu = ring.acquire_for_disk(1).expect("slot for epoch 1");
        let p1 = fill_pattern(1, 20);
        write_slot(&mut ring, s_gpu, &p1);
        ring.submit_disk_done(s_gpu, p1.len()).expect("disk done 1");

        let mut s_disk = ring.acquire_for_disk(2).expect("slot for epoch 2");
        let p2 = fill_pattern(2, CAP);
        write_slot(&mut ring, s_disk, &p2);

        assert_ne!(s_cpu, s_gpu);
        assert_ne!(s_gpu, s_disk);
        assert_ne!(s_cpu, s_disk);
        assert_eq!(ring.pending_stages(), (0, 1, 1, 1));
        assert_eq!(ring.stage_of(s_cpu), Some(RingStage::CpuReady));
        assert_eq!(ring.stage_of(s_gpu), Some(RingStage::AccelInFlight));
        assert_eq!(ring.stage_of(s_disk), Some(RingStage::DiskDmaFilling));

        // Steady-state overlapped stepping across epochs 3..12.
        for epoch in 3u64..12 {
            assert_eq!(ring.acquire_for_disk(epoch), Err("ring_backpressure"));

            // Drain Stage N-2 (CPU).
            let cpu_epoch = epoch - 3;
            assert_eq!(ring.acquire_for_cpu(), Some((s_cpu, cpu_epoch)));
            let expected_len = ((cpu_epoch as usize * 8) % CAP) + 12;
            let expected = if cpu_epoch <= 2 {
                match cpu_epoch {
                    0 => p0.clone(),
                    1 => p1.clone(),
                    _ => p2.clone(),
                }
            } else {
                fill_pattern(cpu_epoch, expected_len.min(CAP))
            };
            {
                let slot = ring.slot(s_cpu).expect("cpu slot exists");
                assert_eq!(slot.epoch, cpu_epoch);
                assert_eq!(slot.len, expected.len());
                assert_eq!(&slot.data[..slot.len], expected.as_slice());
            }
            ring.release_cpu(s_cpu).expect("release cpu");
            assert_eq!(ring.stage_of(s_cpu), Some(RingStage::Free));
            assert_eq!(ring.slot(s_cpu).expect("slot exists").len, 0);

            // Advance Stage N-1 (GPU -> CPU) and Stage N (Disk -> GPU).
            ring.submit_accel_done(s_gpu).expect("accel done");
            let disk_epoch = epoch - 1;
            let disk_len = if disk_epoch == 2 {
                p2.len()
            } else {
                (((disk_epoch as usize * 8) % CAP) + 12).min(CAP)
            };
            ring.submit_disk_done(s_disk, disk_len).expect("disk done");

            // Refill Stage N using the freshly freed slot.
            let s_new = ring.acquire_for_disk(epoch).expect("reacquire freed slot");
            assert_eq!(s_new, s_cpu);
            let new_len = (((epoch as usize * 8) % CAP) + 12).min(CAP);
            let payload = fill_pattern(epoch, new_len);
            write_slot(&mut ring, s_new, &payload);

            s_cpu = s_gpu;
            s_gpu = s_disk;
            s_disk = s_new;
            assert_eq!(ring.pending_stages(), (0, 1, 1, 1));
        }

        // Drain the final 3 in-flight epochs (9, 10, 11).
        ring.submit_accel_done(s_gpu).expect("accel done 10");
        let len11 = (((11usize * 8) % CAP) + 12).min(CAP);
        ring.submit_disk_done(s_disk, len11).expect("disk done 11");
        ring.submit_accel_done(s_disk).expect("accel done 11");
        assert_eq!(ring.pending_stages(), (0, 0, 0, 3));

        for expected_epoch in [9u64, 10, 11] {
            let (id, got_epoch) = ring.acquire_for_cpu().expect("ready slot");
            assert_eq!(got_epoch, expected_epoch);
            let expected_len = (((expected_epoch as usize * 8) % CAP) + 12).min(CAP);
            let expected = fill_pattern(expected_epoch, expected_len);
            let slot = ring.slot(id).expect("slot exists");
            assert_eq!(slot.len, expected.len());
            assert_eq!(&slot.data[..slot.len], expected.as_slice());
            ring.release_cpu(id).expect("release cpu");
        }
        assert_eq!(ring.acquire_for_cpu(), None);
        assert_eq!(ring.pending_stages(), (3, 0, 0, 0));
    }

    #[test]
    fn backpressure_and_no_overwrite_when_all_slots_busy() {
        let mut ring = RingDma::<3>::new(16).expect("init succeeds");
        let s0 = ring.acquire_for_disk(100).expect("s0");
        let s1 = ring.acquire_for_disk(101).expect("s1");
        let s2 = ring.acquire_for_disk(102).expect("s2");

        let p0 = fill_pattern(100, 16);
        let p1 = fill_pattern(101, 10);
        let p2 = fill_pattern(102, 6);
        write_slot(&mut ring, s0, &p0);
        write_slot(&mut ring, s1, &p1);
        write_slot(&mut ring, s2, &p2);

        ring.submit_disk_done(s0, p0.len()).expect("disk done s0");
        ring.submit_accel_done(s0).expect("accel done s0");
        ring.submit_disk_done(s1, p1.len()).expect("disk done s1");

        // All three slots occupied across the three active stages -> backpressure.
        assert_eq!(ring.pending_stages(), (0, 1, 1, 1));
        assert_eq!(ring.acquire_for_disk(999), Err("ring_backpressure"));

        // Ensure no active slot metadata or payload was overwritten.
        assert_eq!(ring.slot(s0).expect("s0").epoch, 100);
        assert_eq!(ring.slot(s0).expect("s0").stage, RingStage::CpuReady);
        assert_eq!(&ring.slot(s0).expect("s0").data[..p0.len()], p0.as_slice());
        assert_eq!(ring.slot(s1).expect("s1").epoch, 101);
        assert_eq!(ring.slot(s1).expect("s1").stage, RingStage::AccelInFlight);
        assert_eq!(&ring.slot(s1).expect("s1").data[..p1.len()], p1.as_slice());
        assert_eq!(ring.slot(s2).expect("s2").epoch, 102);
        assert_eq!(ring.slot(s2).expect("s2").stage, RingStage::DiskDmaFilling);
        assert_eq!(&ring.slot(s2).expect("s2").data[..p2.len()], p2.as_slice());
    }

    #[test]
    fn invalid_transitions_and_bounds_rejected() {
        let mut ring = RingDma::<3>::new(8).expect("init succeeds");

        // Out-of-bounds slot IDs.
        assert!(ring.submit_disk_done(3, 0).is_err());
        assert!(ring.submit_accel_done(3).is_err());
        assert!(ring.release_cpu(3).is_err());

        // Free stage rejects all downstream transitions.
        assert!(ring.submit_disk_done(0, 4).is_err());
        assert!(ring.submit_accel_done(0).is_err());
        assert!(ring.release_cpu(0).is_err());
        assert_eq!(ring.stage_of(0), Some(RingStage::Free));

        // DiskDmaFilling rejects accel_done and release_cpu.
        let s = ring.acquire_for_disk(1).expect("acquire");
        assert!(ring.submit_accel_done(s).is_err());
        assert!(ring.release_cpu(s).is_err());
        assert_eq!(ring.acquire_for_cpu(), None);
        assert_eq!(ring.stage_of(s), Some(RingStage::DiskDmaFilling));

        // AccelInFlight rejects disk_done and release_cpu.
        ring.submit_disk_done(s, 4).expect("disk done");
        assert!(ring.submit_disk_done(s, 4).is_err());
        assert!(ring.release_cpu(s).is_err());
        assert_eq!(ring.acquire_for_cpu(), None);
        assert_eq!(ring.stage_of(s), Some(RingStage::AccelInFlight));

        // CpuReady rejects disk_done and accel_done.
        ring.submit_accel_done(s).expect("accel done");
        assert!(ring.submit_disk_done(s, 4).is_err());
        assert!(ring.submit_accel_done(s).is_err());
        assert_eq!(ring.stage_of(s), Some(RingStage::CpuReady));

        // Double release is rejected.
        ring.release_cpu(s).expect("first release");
        assert!(ring.release_cpu(s).is_err());
        assert_eq!(ring.stage_of(s), Some(RingStage::Free));
    }

    #[test]
    fn oversized_len_rejected_without_state_change() {
        let mut ring = RingDma::<3>::new(16).expect("init succeeds");
        let s = ring.acquire_for_disk(7).expect("acquire");

        assert!(ring.submit_disk_done(s, 17).is_err());
        assert_eq!(ring.stage_of(s), Some(RingStage::DiskDmaFilling));
        assert_eq!(ring.slot(s).expect("slot").len, 0);

        assert!(ring.submit_disk_done(s, usize::MAX).is_err());
        assert_eq!(ring.stage_of(s), Some(RingStage::DiskDmaFilling));
        assert_eq!(ring.slot(s).expect("slot").len, 0);

        // Exact capacity boundary succeeds.
        ring.submit_disk_done(s, 16).expect("exact cap accepted");
        assert_eq!(ring.stage_of(s), Some(RingStage::AccelInFlight));
        assert_eq!(ring.slot(s).expect("slot").len, 16);

        // Zero-length commit also succeeds.
        let s2 = ring.acquire_for_disk(8).expect("acquire 2");
        ring.submit_disk_done(s2, 0).expect("zero len accepted");
        assert_eq!(ring.stage_of(s2), Some(RingStage::AccelInFlight));
        assert_eq!(ring.slot(s2).expect("slot").len, 0);
    }

    #[test]
    fn fifo_epoch_ordering_even_when_completed_out_of_order() {
        let mut ring = RingDma::<3>::new(8).expect("init succeeds");
        let s0 = ring.acquire_for_disk(30).expect("s0");
        let s1 = ring.acquire_for_disk(10).expect("s1");
        let s2 = ring.acquire_for_disk(20).expect("s2");

        // Finish out of epoch order: 30, then 20, then 10.
        for s in [s0, s2, s1] {
            ring.submit_disk_done(s, 4).expect("disk done");
            ring.submit_accel_done(s).expect("accel done");
        }

        assert_eq!(ring.acquire_for_cpu(), Some((s1, 10)));
        ring.release_cpu(s1).expect("release s1");
        assert_eq!(ring.acquire_for_cpu(), Some((s2, 20)));
        ring.release_cpu(s2).expect("release s2");
        assert_eq!(ring.acquire_for_cpu(), Some((s0, 30)));
        ring.release_cpu(s0).expect("release s0");
        assert_eq!(ring.acquire_for_cpu(), None);

        // Equal-epoch tie breaks deterministically on lowest slot ID.
        let a = ring.acquire_for_disk(50).expect("a");
        let b = ring.acquire_for_disk(50).expect("b");
        for s in [a, b] {
            ring.submit_disk_done(s, 2).expect("disk done");
            ring.submit_accel_done(s).expect("accel done");
        }
        let expected_first = a.min(b);
        assert_eq!(ring.acquire_for_cpu(), Some((expected_first, 50)));
    }

    #[test]
    fn multi_wrap_data_integrity() {
        const CAP: usize = 64;
        let mut ring = RingDma::<3>::new(CAP).expect("init succeeds");
        let mut visits = [0usize; 3];

        for epoch in 0u64..100 {
            let slot_id = ring.acquire_for_disk(epoch).expect("slot available");
            visits[slot_id] += 1;

            let len = ((epoch as usize) % CAP) + 1;
            let payload = fill_pattern(epoch, len);
            write_slot(&mut ring, slot_id, &payload);

            ring.submit_disk_done(slot_id, len).expect("disk done");
            ring.submit_accel_done(slot_id).expect("accel done");

            let (cpu_id, cpu_epoch) = ring.acquire_for_cpu().expect("cpu ready");
            assert_eq!(cpu_id, slot_id);
            assert_eq!(cpu_epoch, epoch);
            {
                let slot = ring.slot(cpu_id).expect("slot exists");
                assert_eq!(slot.len, len);
                assert_eq!(&slot.data[..slot.len], payload.as_slice());
            }
            ring.release_cpu(cpu_id).expect("release cpu");
            assert_eq!(ring.slot(cpu_id).expect("slot exists").len, 0);
            assert_eq!(ring.stage_of(cpu_id), Some(RingStage::Free));
        }

        // Round-robin cycling visits all 3 slots evenly across 100 wraps (34 + 33 + 33).
        assert_eq!(visits, [34, 33, 33]);
        assert_eq!(ring.pending_stages(), (3, 0, 0, 0));
    }
}
