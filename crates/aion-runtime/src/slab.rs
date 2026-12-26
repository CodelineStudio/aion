// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//! Generational slab allocator (`:slab-generational`) with 64-bit packed handles
//! and permanent slot retirement to prevent ABA aliasing on `u32` generation exhaustion.

use serde::{Deserialize, Serialize};

/// Packed 64-bit generational handle (`(generation << 32) | index`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct GenHandle {
    pub index: u32,
    pub generation: u32,
}

impl GenHandle {
    /// Pack `(index, generation)` into a single 64-bit value.
    #[inline]
    pub fn to_u64(self) -> u64 {
        (u64::from(self.generation) << 32) | u64::from(self.index)
    }

    /// Unpack a 64-bit value back into `(index, generation)`.
    #[inline]
    pub fn from_u64(raw: u64) -> Self {
        Self {
            index: (raw & 0xFFFF_FFFF) as u32,
            generation: (raw >> 32) as u32,
        }
    }
}

#[derive(Debug)]
struct Slot<T> {
    value: Option<T>,
    generation: u32,
}

/// Safe generational free-list slab pool with ABA-safe permanent slot retirement.
///
/// Each slot starts at generation `0`. On `remove`, the slot generation is incremented
/// with `checked_add(1)`. Once a slot's generation reaches `u32::MAX`, the slot is
/// permanently retired and never pushed back onto `free_list`, preventing wrap-around
/// ABA aliasing.
#[derive(Debug)]
pub struct SlabGen<T> {
    slots: Vec<Slot<T>>,
    free_list: Vec<u32>,
    len: usize,
}

impl<T> Default for SlabGen<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> SlabGen<T> {
    /// Create an empty generational slab without pre-allocating.
    pub fn new() -> Self {
        Self {
            slots: Vec::new(),
            free_list: Vec::new(),
            len: 0,
        }
    }

    /// Create an empty generational slab pre-allocated for at least `cap` slots.
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            slots: Vec::with_capacity(cap),
            free_list: Vec::new(),
            len: 0,
        }
    }

    /// Insert `value` into a recycled non-retired slot or append a new slot.
    pub fn insert(&mut self, value: T) -> Result<GenHandle, &'static str> {
        while let Some(index) = self.free_list.pop() {
            if let Some(slot) = self.slots.get_mut(index as usize) {
                if slot.generation == u32::MAX || slot.value.is_some() {
                    continue;
                }
                let generation = slot.generation;
                slot.value = Some(value);
                self.len += 1;
                return Ok(GenHandle { index, generation });
            }
        }

        let index = u32::try_from(self.slots.len())
            .map_err(|_| "slab index space exhausted (u32::MAX)")?;
        self.slots.push(Slot {
            value: Some(value),
            generation: 0,
        });
        self.len += 1;
        Ok(GenHandle {
            index,
            generation: 0,
        })
    }

    /// Borrow the value referenced by `h`, returning `None` for stale, retired,
    /// or out-of-range handles.
    pub fn get(&self, h: GenHandle) -> Option<&T> {
        if h.generation == u32::MAX {
            return None;
        }
        let slot = self.slots.get(h.index as usize)?;
        if slot.generation != h.generation {
            return None;
        }
        slot.value.as_ref()
    }

    /// Mutably borrow the value referenced by `h`, returning `None` for stale,
    /// retired, or out-of-range handles.
    pub fn get_mut(&mut self, h: GenHandle) -> Option<&mut T> {
        if h.generation == u32::MAX {
            return None;
        }
        let slot = self.slots.get_mut(h.index as usize)?;
        if slot.generation != h.generation {
            return None;
        }
        slot.value.as_mut()
    }

    /// Remove and return the value referenced by `h`.
    ///
    /// Increments the slot's generation via `checked_add(1)`. If the generation
    /// reaches `u32::MAX`, the slot is permanently retired and is not pushed back
    /// onto `free_list`.
    pub fn remove(&mut self, h: GenHandle) -> Option<T> {
        if h.generation == u32::MAX {
            return None;
        }
        let slot = self.slots.get_mut(h.index as usize)?;
        if slot.generation != h.generation || slot.value.is_none() {
            return None;
        }
        let value = slot.value.take()?;
        self.len -= 1;
        match slot.generation.checked_add(1) {
            Some(next_gen) if next_gen < u32::MAX => {
                slot.generation = next_gen;
                self.free_list.push(h.index);
            }
            _ => {
                slot.generation = u32::MAX;
            }
        }
        Some(value)
    }

    /// Number of currently live entries in the slab.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when the slab contains no live entries.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Current backing slot capacity of the slab.
    pub fn capacity(&self) -> usize {
        self.slots.capacity()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gen_handle_u64_bijection() {
        let cases = [
            GenHandle {
                index: 0,
                generation: 0,
            },
            GenHandle {
                index: 1,
                generation: 0,
            },
            GenHandle {
                index: 0,
                generation: 1,
            },
            GenHandle {
                index: 0x1234_5678,
                generation: 0x9ABC_DEF0,
            },
            GenHandle {
                index: u32::MAX,
                generation: 0,
            },
            GenHandle {
                index: 0,
                generation: u32::MAX,
            },
            GenHandle {
                index: u32::MAX,
                generation: u32::MAX,
            },
        ];

        for h in cases {
            let packed = h.to_u64();
            assert_eq!(packed, (u64::from(h.generation) << 32) | u64::from(h.index));
            assert_eq!(GenHandle::from_u64(packed), h);
        }
    }

    #[test]
    fn insert_get_mut_remove_and_capacity() {
        let mut slab: SlabGen<i32> = SlabGen::with_capacity(8);
        assert!(slab.is_empty());
        assert_eq!(slab.len(), 0);
        assert!(slab.capacity() >= 8);

        let h0 = slab.insert(10).expect("insert 10");
        let h1 = slab.insert(20).expect("insert 20");
        assert_eq!(slab.len(), 2);
        assert!(!slab.is_empty());
        assert_eq!(slab.get(h0), Some(&10));
        assert_eq!(slab.get(h1), Some(&20));

        *slab.get_mut(h0).expect("get_mut h0") = 42;
        assert_eq!(slab.get(h0), Some(&42));

        assert_eq!(slab.remove(h0), Some(42));
        assert_eq!(slab.len(), 1);
        assert_eq!(slab.get(h0), None);
        assert_eq!(slab.get_mut(h0), None);
        assert_eq!(slab.remove(h0), None);

        assert_eq!(slab.remove(h1), Some(20));
        assert!(slab.is_empty());
        assert_eq!(slab.len(), 0);

        let def: SlabGen<u64> = SlabGen::default();
        assert!(def.is_empty());
        assert_eq!(def.len(), 0);
        assert_eq!(def.capacity(), 0);
    }

    #[test]
    fn stale_handle_rejected_after_remove_and_reuse_aba() {
        let mut slab = SlabGen::new();
        let h_old = slab.insert("alpha").expect("insert alpha");
        assert_eq!(h_old.index, 0);
        assert_eq!(h_old.generation, 0);

        assert_eq!(slab.remove(h_old), Some("alpha"));
        assert_eq!(slab.get(h_old), None);
        assert_eq!(slab.get_mut(h_old), None);
        assert_eq!(slab.remove(h_old), None);

        // Reuse the same slot index; generation must advance so h_old stays invalid.
        let h_new = slab.insert("beta").expect("insert beta");
        assert_eq!(h_new.index, h_old.index);
        assert_eq!(h_new.generation, h_old.generation + 1);
        assert_ne!(h_new, h_old);

        assert_eq!(slab.get(h_old), None);
        assert_eq!(slab.get_mut(h_old), None);
        assert_eq!(slab.remove(h_old), None);
        assert_eq!(slab.get(h_new), Some(&"beta"));
        assert_eq!(slab.len(), 1);

        // Repeat reuse cycle to confirm monotonic generation increments.
        assert_eq!(slab.remove(h_new), Some("beta"));
        let h_third = slab.insert("gamma").expect("insert gamma");
        assert_eq!(h_third.index, 0);
        assert_eq!(h_third.generation, 2);
        assert_eq!(slab.get(h_old), None);
        assert_eq!(slab.get(h_new), None);
        assert_eq!(slab.get(h_third), Some(&"gamma"));
    }

    #[test]
    fn out_of_range_index_rejected() {
        let mut slab = SlabGen::new();
        let oob_empty = GenHandle {
            index: 0,
            generation: 0,
        };
        assert_eq!(slab.get(oob_empty), None);
        assert_eq!(slab.get_mut(oob_empty), None);
        assert_eq!(slab.remove(oob_empty), None);

        let _h = slab.insert(99u32).expect("insert 99");
        let oob = GenHandle {
            index: 1,
            generation: 0,
        };
        let far_oob = GenHandle {
            index: u32::MAX,
            generation: 0,
        };
        assert_eq!(slab.get(oob), None);
        assert_eq!(slab.get_mut(oob), None);
        assert_eq!(slab.remove(oob), None);
        assert_eq!(slab.get(far_oob), None);
        assert_eq!(slab.get_mut(far_oob), None);
        assert_eq!(slab.remove(far_oob), None);
    }

    #[test]
    fn exhausted_slot_retires_permanently_without_aba() {
        let mut slab = SlabGen::new();
        let h0 = slab.insert(123u64).expect("insert initial");
        assert_eq!(h0.index, 0);

        // Fast-forward generation to the final usable generation before u32::MAX.
        slab.slots[0].generation = u32::MAX - 1;
        let h_last = GenHandle {
            index: 0,
            generation: u32::MAX - 1,
        };
        assert_eq!(slab.get(h_last), Some(&123u64));

        // Removing at u32::MAX - 1 must advance to u32::MAX and NOT recycle slot 0.
        assert_eq!(slab.remove(h_last), Some(123u64));
        assert_eq!(slab.slots[0].generation, u32::MAX);
        assert!(slab.free_list.is_empty());
        assert!(slab.is_empty());

        let h_retired = GenHandle {
            index: 0,
            generation: u32::MAX,
        };
        assert_eq!(slab.get(h_last), None);
        assert_eq!(slab.get(h_retired), None);
        assert_eq!(slab.get_mut(h_retired), None);
        assert_eq!(slab.remove(h_retired), None);

        // Next insert must allocate a fresh slot index rather than reusing retired slot 0.
        let h_fresh = slab.insert(456u64).expect("insert fresh");
        assert_eq!(h_fresh.index, 1);
        assert_eq!(h_fresh.generation, 0);
        assert_eq!(slab.get(h_fresh), Some(&456u64));
        assert_eq!(slab.get(h_retired), None);
        assert_eq!(slab.get(h0), None);
    }

    #[test]
    fn multi_cycle_stress_no_aliasing() {
        let mut slab = SlabGen::with_capacity(64);
        let mut live: Vec<(GenHandle, u64)> = Vec::new();
        let mut retired_handles: Vec<GenHandle> = Vec::new();
        let mut next_val = 1u64;

        for cycle in 0..200u64 {
            // Insert a batch of values.
            for _ in 0..16 {
                let h = slab.insert(next_val).expect("stress insert");
                live.push((h, next_val));
                next_val += 1;
            }

            // Remove roughly half of the live entries using a deterministic stride.
            let mut remaining = Vec::with_capacity(live.len());
            for (idx, (h, expected)) in live.into_iter().enumerate() {
                if (idx as u64 + cycle) % 2 == 0 {
                    assert_eq!(slab.remove(h), Some(expected));
                    retired_handles.push(h);
                } else {
                    remaining.push((h, expected));
                }
            }
            live = remaining;

            assert_eq!(slab.len(), live.len());
            for &(h, expected) in &live {
                assert_eq!(slab.get(h), Some(&expected));
                let packed = GenHandle::from_u64(h.to_u64());
                assert_eq!(packed, h);
            }
            // Spot-check recent retired handles stay dead even after slot reuse.
            let check_start = retired_handles.len().saturating_sub(64);
            for &stale in &retired_handles[check_start..] {
                assert_eq!(slab.get(stale), None);
                assert_eq!(slab.remove(stale), None);
            }
        }

        for (h, expected) in live {
            assert_eq!(slab.remove(h), Some(expected));
        }
        assert!(slab.is_empty());
        assert_eq!(slab.len(), 0);
    }
}
