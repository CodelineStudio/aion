// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//! Safe `AoSoA8` <-> `AoSoA16` state migration and epoch-drained live hot-swap controller.

/// Fixed-width `AoSoA` tile storing `L` elements in structure-of-arrays layout.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AoSoATile<const L: usize> {
    pub x: [f32; L],
    pub y: [f32; L],
    pub id: [u32; L],
}

impl<const L: usize> AoSoATile<L> {
    /// Construct a zero-initialized tile.
    pub const fn zeroed() -> Self {
        Self {
            x: [0.0; L],
            y: [0.0; L],
            id: [0; L],
        }
    }
}

impl<const L: usize> Default for AoSoATile<L> {
    fn default() -> Self {
        Self::zeroed()
    }
}

/// Contiguous collection of `AoSoATile<L>` blocks tracking the exact logical element count.
#[derive(Debug, Clone, PartialEq)]
pub struct AoSoAState<const L: usize> {
    pub tiles: Vec<AoSoATile<L>>,
    pub len: usize,
}

impl<const L: usize> AoSoAState<L> {
    /// Pack `(x, y, id)` tuples into `AoSoATile<L>` tiles, preserving float bit patterns.
    pub fn from_slice(items: &[(f32, f32, u32)]) -> Self {
        assert!(L > 0, "AoSoA lane width L must be non-zero");
        let tile_count = if items.is_empty() {
            0
        } else {
            (items.len() - 1) / L + 1
        };
        let mut tiles = Vec::with_capacity(tile_count);
        for chunk in items.chunks(L) {
            let mut tile = AoSoATile::<L>::zeroed();
            for (lane, &(x, y, id)) in chunk.iter().enumerate() {
                tile.x[lane] = f32::from_bits(x.to_bits());
                tile.y[lane] = f32::from_bits(y.to_bits());
                tile.id[lane] = id;
            }
            tiles.push(tile);
        }
        Self {
            tiles,
            len: items.len(),
        }
    }

    /// Unpack up to `self.len` elements in logical order, preserving float bit patterns.
    pub fn to_vec(&self) -> Vec<(f32, f32, u32)> {
        assert!(L > 0, "AoSoA lane width L must be non-zero");
        let available = self.tiles.len().saturating_mul(L);
        let mut remaining = self.len.min(available);
        let mut out = Vec::with_capacity(remaining);
        for tile in &self.tiles {
            let take = remaining.min(L);
            for lane in 0..take {
                out.push((
                    f32::from_bits(tile.x[lane].to_bits()),
                    f32::from_bits(tile.y[lane].to_bits()),
                    tile.id[lane],
                ));
            }
            remaining -= take;
            if remaining == 0 {
                break;
            }
        }
        out
    }

    /// Logical number of stored elements.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when no logical elements are stored.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

fn migrate_state<const FROM: usize, const TO: usize>(old: &AoSoAState<FROM>) -> AoSoAState<TO> {
    assert!(FROM > 0 && TO > 0, "AoSoA lane width must be non-zero");
    let available = old.tiles.len().saturating_mul(FROM);
    let count = old.len.min(available);
    let dst_tile_count = if count == 0 {
        0
    } else {
        (count - 1) / TO + 1
    };

    let mut tiles = Vec::with_capacity(dst_tile_count);
    let mut dst_tile = AoSoATile::<TO>::zeroed();
    let mut dst_lane = 0usize;
    let mut written = 0usize;

    'outer: for src_tile in &old.tiles {
        for src_lane in 0..FROM {
            if written == count {
                break 'outer;
            }
            dst_tile.x[dst_lane] = f32::from_bits(src_tile.x[src_lane].to_bits());
            dst_tile.y[dst_lane] = f32::from_bits(src_tile.y[src_lane].to_bits());
            dst_tile.id[dst_lane] = src_tile.id[src_lane];
            dst_lane += 1;
            written += 1;
            if dst_lane == TO {
                tiles.push(dst_tile);
                dst_tile = AoSoATile::<TO>::zeroed();
                dst_lane = 0;
            }
        }
    }
    if dst_lane > 0 {
        tiles.push(dst_tile);
    }

    AoSoAState {
        tiles,
        len: written,
    }
}

/// Migrate an `AoSoAState<8>` into an `AoSoAState<16>`, preserving all element bits exactly.
pub fn migrate_state_8_to_16(old: &AoSoAState<8>) -> AoSoAState<16> {
    migrate_state::<8, 16>(old)
}

/// Migrate an `AoSoAState<16>` into an `AoSoAState<8>`, preserving all element bits exactly.
pub fn migrate_state_16_to_8(old: &AoSoAState<16>) -> AoSoAState<8> {
    migrate_state::<16, 8>(old)
}

/// Single-threaded epoch-draining controller coordinating safe live hot-swaps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochSwapController {
    active_epoch: u64,
    in_flight: u64,
    pending_epoch: Option<u64>,
}

impl Default for EpochSwapController {
    fn default() -> Self {
        Self::new(0)
    }
}

impl EpochSwapController {
    /// Create a controller starting at `initial_epoch` with zero in-flight readers.
    pub const fn new(initial_epoch: u64) -> Self {
        Self {
            active_epoch: initial_epoch,
            in_flight: 0,
            pending_epoch: None,
        }
    }

    /// Enter the currently active epoch and return its epoch number.
    pub fn enter_epoch(&mut self) -> u64 {
        self.in_flight = self
            .in_flight
            .checked_add(1)
            .expect("epoch in_flight reader count overflow");
        self.active_epoch
    }

    /// Leave a previously entered `epoch`.
    pub fn leave_epoch(&mut self, epoch: u64) -> Result<(), &'static str> {
        if self.in_flight == 0 {
            return Err("no in-flight readers to leave epoch");
        }
        if epoch != self.active_epoch {
            return Err("epoch mismatch on leave_epoch");
        }
        self.in_flight -= 1;
        Ok(())
    }

    /// Request a swap to `next_epoch` once all active readers have drained.
    pub fn request_swap(&mut self, next_epoch: u64) -> Result<(), &'static str> {
        if next_epoch <= self.active_epoch {
            return Err("next_epoch must be strictly greater than active_epoch");
        }
        if self.pending_epoch.is_some() {
            return Err("epoch swap is already pending");
        }
        self.pending_epoch = Some(next_epoch);
        Ok(())
    }

    /// Commit a pending swap and flip `active_epoch` only when `in_flight == 0`.
    pub fn try_commit_swap(&mut self) -> bool {
        if self.in_flight != 0 {
            return false;
        }
        if let Some(next_epoch) = self.pending_epoch.take() {
            self.active_epoch = next_epoch;
            true
        } else {
            false
        }
    }

    /// Return the currently active epoch.
    pub fn active_epoch(&self) -> u64 {
        self.active_epoch
    }

    /// Return the number of in-flight readers holding the active epoch.
    pub fn in_flight(&self) -> u64 {
        self.in_flight
    }

    /// Return the pending target epoch, if a swap has been requested.
    pub fn pending_epoch(&self) -> Option<u64> {
        self.pending_epoch
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_items_bit_exact(actual: &[(f32, f32, u32)], expected: &[(f32, f32, u32)]) {
        assert_eq!(actual.len(), expected.len());
        for (idx, (&(ax, ay, aid), &(ex, ey, eid))) in
            actual.iter().zip(expected.iter()).enumerate()
        {
            assert_eq!(
                ax.to_bits(),
                ex.to_bits(),
                "x bit mismatch at index {idx}: actual=0x{:08x}, expected=0x{:08x}",
                ax.to_bits(),
                ex.to_bits()
            );
            assert_eq!(
                ay.to_bits(),
                ey.to_bits(),
                "y bit mismatch at index {idx}: actual=0x{:08x}, expected=0x{:08x}",
                ay.to_bits(),
                ey.to_bits()
            );
            assert_eq!(aid, eid, "id mismatch at index {idx}");
        }
    }

    fn expected_tiles(len: usize, width: usize) -> usize {
        if len == 0 {
            0
        } else {
            (len - 1) / width + 1
        }
    }

    #[test]
    fn migrate_roundtrip_non_aligned_lengths() {
        for &len in &[0usize, 1, 7, 8, 9, 15, 16, 37] {
            let input: Vec<(f32, f32, u32)> = (0..len)
                .map(|i| {
                    let x = (i as f32) * 1.25 - 7.5;
                    let y = -((i as f32) * 0.5 + 0.125);
                    let id = 1000 + (i as u32) * 7;
                    (x, y, id)
                })
                .collect();

            let s8 = AoSoAState::<8>::from_slice(&input);
            assert_eq!(s8.len(), len);
            assert_eq!(s8.is_empty(), len == 0);
            assert_eq!(s8.tiles.len(), expected_tiles(len, 8));
            assert_items_bit_exact(&s8.to_vec(), &input);

            let s16 = migrate_state_8_to_16(&s8);
            assert_eq!(s16.len(), len);
            assert_eq!(s16.is_empty(), len == 0);
            assert_eq!(s16.tiles.len(), expected_tiles(len, 16));
            assert_items_bit_exact(&s16.to_vec(), &input);

            let back8 = migrate_state_16_to_8(&s16);
            assert_eq!(back8.len(), len);
            assert_eq!(back8.is_empty(), len == 0);
            assert_eq!(back8.tiles.len(), expected_tiles(len, 8));
            assert_items_bit_exact(&back8.to_vec(), &input);
        }
    }

    #[test]
    fn migrate_preserves_signed_zero_nan_and_special_bit_patterns() {
        let bit_patterns: &[(u32, u32, u32)] = &[
            (0x0000_0000, 0x8000_0000, 1), // +0.0, -0.0
            (0x8000_0000, 0x0000_0000, 2), // -0.0, +0.0
            (0x7FC0_0000, 0x7FC1_2345, 3), // canonical qNaN, payload qNaN
            (0xFFC0_BEEF, 0x7F80_0001, 4), // negative NaN payload, signaling NaN bits
            (0x7F80_0000, 0xFF80_0000, 5), // +inf, -inf
            (0x0000_0001, 0x8000_0001, 6), // +subnormal, -subnormal
            (f32::MAX.to_bits(), f32::MIN.to_bits(), 7),
            (0x3F80_0000, 0xBF80_0000, 8), // +1.0, -1.0
            (0x7FDE_AD01, 0xFFCA_FE02, 9), // crosses AoSoA8 tile boundary
        ];

        let input: Vec<(f32, f32, u32)> = bit_patterns
            .iter()
            .map(|&(xb, yb, id)| (f32::from_bits(xb), f32::from_bits(yb), id))
            .collect();

        let s8 = AoSoAState::<8>::from_slice(&input);
        let s16 = migrate_state_8_to_16(&s8);
        let back8 = migrate_state_16_to_8(&s16);

        assert_items_bit_exact(&s8.to_vec(), &input);
        assert_items_bit_exact(&s16.to_vec(), &input);
        assert_items_bit_exact(&back8.to_vec(), &input);
    }

    #[test]
    fn epoch_swap_controller_drains_before_committing() {
        let mut ctrl = EpochSwapController::new(0);
        assert_eq!(ctrl.active_epoch(), 0);
        assert_eq!(ctrl.in_flight(), 0);
        assert_eq!(ctrl.pending_epoch(), None);
        assert!(!ctrl.try_commit_swap());
        assert!(ctrl.request_swap(0).is_err());
        assert!(ctrl.leave_epoch(0).is_err());

        let r1 = ctrl.enter_epoch();
        let r2 = ctrl.enter_epoch();
        assert_eq!(r1, 0);
        assert_eq!(r2, 0);
        assert_eq!(ctrl.in_flight(), 2);

        assert!(ctrl.request_swap(1).is_ok());
        assert_eq!(ctrl.pending_epoch(), Some(1));
        assert!(ctrl.request_swap(2).is_err());

        // Cannot commit while any reader remains in flight.
        assert!(!ctrl.try_commit_swap());
        assert_eq!(ctrl.active_epoch(), 0);

        // Wrong epoch token must fail without decrementing in_flight.
        assert!(ctrl.leave_epoch(1).is_err());
        assert_eq!(ctrl.in_flight(), 2);

        // One reader leaves; still blocked by the remaining reader.
        assert!(ctrl.leave_epoch(r1).is_ok());
        assert_eq!(ctrl.in_flight(), 1);
        assert!(!ctrl.try_commit_swap());
        assert_eq!(ctrl.active_epoch(), 0);

        // Last reader leaves; commit now flips active_epoch atomically.
        assert!(ctrl.leave_epoch(r2).is_ok());
        assert_eq!(ctrl.in_flight(), 0);
        assert!(ctrl.leave_epoch(r2).is_err());
        assert!(ctrl.try_commit_swap());
        assert_eq!(ctrl.active_epoch(), 1);
        assert_eq!(ctrl.pending_epoch(), None);
        assert!(!ctrl.try_commit_swap());

        // Readers entering after commit observe the new epoch.
        let r3 = ctrl.enter_epoch();
        assert_eq!(r3, 1);
        assert!(ctrl.leave_epoch(r3).is_ok());
        assert_eq!(ctrl.in_flight(), 0);

        // Idle swap commits immediately.
        assert!(ctrl.request_swap(5).is_ok());
        assert!(ctrl.try_commit_swap());
        assert_eq!(ctrl.active_epoch(), 5);
    }
}
