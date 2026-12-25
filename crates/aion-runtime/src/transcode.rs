// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//! Zero-`unsafe` IEEE-754 binary16 -> binary32 transcoder into `AoSoAState<16>` tiles.

use crate::hotswap::{AoSoAState, AoSoATile};

/// Convert IEEE-754 binary16 bit pattern to an exact binary32 `f32` without `unsafe`.
///
/// Preserves signed zeros (`+0.0` / `-0.0`), normal values, all subnormals, infinities,
/// and NaN sign while ensuring the quiet NaN bit is set.
pub fn f16_bits_to_f32(bits: u16) -> f32 {
    let sign = u32::from(bits & 0x8000) << 16;
    let exp = u32::from((bits >> 10) & 0x001F);
    let mant = u32::from(bits & 0x03FF);

    let out_bits = match exp {
        0 => {
            if mant == 0 {
                // Signed zero (+0.0 / -0.0).
                sign
            } else {
                // Subnormal: value = (-1)^s * mant * 2^-24.
                let mut m = mant;
                let mut e: u32 = 113; // 127 - 14
                while (m & 0x0400) == 0 {
                    m <<= 1;
                    e -= 1;
                }
                m &= 0x03FF;
                sign | (e << 23) | (m << 13)
            }
        }
        1..=30 => {
            // Normal: re-bias exponent from 15 to 127 (+112).
            let out_exp = exp + 112;
            sign | (out_exp << 23) | (mant << 13)
        }
        _ => {
            if mant == 0 {
                // Signed infinity.
                sign | 0x7F80_0000
            } else {
                // NaN: preserve sign, force quiet bit, preserve payload in upper bits.
                sign | 0x7FC0_0000 | (mant << 13)
            }
        }
    };

    f32::from_bits(out_bits)
}

/// Transcode packed little-endian `(f16, f16, u32)` streams directly into `AoSoAState<16>` tiles.
///
/// Validates that `x_le.len() == y_le.len()`, both are even, and `ids_le.len() == count * 4`
/// using checked arithmetic so malformed inputs return `Err` without panicking.
pub fn transcode_packed_f16_to_aosoa16(
    x_le: &[u8],
    y_le: &[u8],
    ids_le: &[u8],
) -> Result<AoSoAState<16>, &'static str> {
    if x_le.len() != y_le.len() {
        return Err("x_le and y_le byte lengths must match");
    }
    if x_le.len() % 2 != 0 {
        return Err("x_le and y_le byte lengths must be even");
    }
    let count = x_le.len() / 2;
    let expected_ids_len = count
        .checked_mul(4)
        .ok_or("element count overflow computing ids_le byte length")?;
    if ids_le.len() != expected_ids_len {
        return Err("ids_le byte length must equal element count * 4");
    }

    let tile_count = if count == 0 {
        0
    } else {
        (count - 1) / 16 + 1
    };
    let mut tiles = Vec::with_capacity(tile_count);
    let mut tile = AoSoATile::<16>::zeroed();
    let mut lane = 0usize;

    for ((xb, yb), idb) in x_le
        .chunks_exact(2)
        .zip(y_le.chunks_exact(2))
        .zip(ids_le.chunks_exact(4))
    {
        let x_bits = u16::from_le_bytes([xb[0], xb[1]]);
        let y_bits = u16::from_le_bytes([yb[0], yb[1]]);
        let id = u32::from_le_bytes([idb[0], idb[1], idb[2], idb[3]]);

        tile.x[lane] = f16_bits_to_f32(x_bits);
        tile.y[lane] = f16_bits_to_f32(y_bits);
        tile.id[lane] = id;
        lane += 1;

        if lane == 16 {
            tiles.push(tile);
            tile = AoSoATile::<16>::zeroed();
            lane = 0;
        }
    }

    if lane > 0 {
        tiles.push(tile);
    }

    Ok(AoSoAState { tiles, len: count })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn expected_tiles(len: usize) -> usize {
        if len == 0 {
            0
        } else {
            (len - 1) / 16 + 1
        }
    }

    #[test]
    fn f16_to_f32_special_and_boundary_values() {
        // +0.0 and -0.0 preserve sign bit exactly.
        assert_eq!(f16_bits_to_f32(0x0000).to_bits(), 0x0000_0000);
        assert_eq!(f16_bits_to_f32(0x8000).to_bits(), 0x8000_0000);

        // +1.0 and -1.0.
        assert_eq!(f16_bits_to_f32(0x3C00).to_bits(), 1.0_f32.to_bits());
        assert_eq!(f16_bits_to_f32(0xBC00).to_bits(), (-1.0_f32).to_bits());

        // Max normal (65504.0).
        assert_eq!(f16_bits_to_f32(0x7BFF).to_bits(), 65504.0_f32.to_bits());
        assert_eq!(f16_bits_to_f32(0xFBFF).to_bits(), (-65504.0_f32).to_bits());

        // Smallest positive/negative subnormal (0x0001 = 2^-24).
        let min_sub = f16_bits_to_f32(0x0001);
        assert_eq!(min_sub.to_bits(), 0x3380_0000);
        assert_eq!(min_sub, 2.0_f32.powi(-24));
        assert_eq!(f16_bits_to_f32(0x8001).to_bits(), 0xB380_0000);

        // Largest subnormal (1023 * 2^-24) and smallest normal (2^-14).
        assert_eq!(f16_bits_to_f32(0x03FF), 1023.0_f32 * 2.0_f32.powi(-24));
        assert_eq!(f16_bits_to_f32(0x0400), 2.0_f32.powi(-14));

        // +inf and -inf.
        assert_eq!(f16_bits_to_f32(0x7C00).to_bits(), f32::INFINITY.to_bits());
        assert_eq!(
            f16_bits_to_f32(0xFC00).to_bits(),
            f32::NEG_INFINITY.to_bits()
        );

        // NaNs preserve sign bit, force quiet bit (bit 22), and keep payload bits.
        let pos_qnan = f16_bits_to_f32(0x7E00);
        assert!(pos_qnan.is_nan());
        assert_eq!(pos_qnan.to_bits(), 0x7FC0_0000);

        let neg_qnan = f16_bits_to_f32(0xFE00);
        assert!(neg_qnan.is_nan());
        assert_eq!(neg_qnan.to_bits(), 0xFFC0_0000);

        let pos_snan = f16_bits_to_f32(0x7C01);
        assert!(pos_snan.is_nan());
        assert_eq!(pos_snan.to_bits() & 0x8000_0000, 0);
        assert_ne!(pos_snan.to_bits() & 0x0040_0000, 0);
        assert_eq!(pos_snan.to_bits(), 0x7FC0_2000);

        let neg_snan = f16_bits_to_f32(0xFC01);
        assert!(neg_snan.is_nan());
        assert_ne!(neg_snan.to_bits() & 0x8000_0000, 0);
        assert_ne!(neg_snan.to_bits() & 0x0040_0000, 0);
        assert_eq!(neg_snan.to_bits(), 0xFFC0_2000);
    }

    #[test]
    fn transcode_rejects_mismatched_and_unaligned_buffers() {
        assert!(transcode_packed_f16_to_aosoa16(&[0, 0], &[], &[0, 0, 0, 0]).is_err());
        assert!(transcode_packed_f16_to_aosoa16(&[0], &[0], &[]).is_err());
        assert!(transcode_packed_f16_to_aosoa16(&[0, 0, 0], &[0, 0, 0], &[0; 4]).is_err());
        assert!(transcode_packed_f16_to_aosoa16(&[0, 0], &[0, 0], &[0; 3]).is_err());
        assert!(transcode_packed_f16_to_aosoa16(&[0, 0], &[0, 0], &[0; 5]).is_err());
        assert!(transcode_packed_f16_to_aosoa16(&[0; 4], &[0; 4], &[0; 4]).is_err());
    }

    #[test]
    fn transcode_packed_lengths_zero_through_thirty_three() {
        let palette: &[u16] = &[
            0x0000, // +0.0
            0x8000, // -0.0
            0x3C00, // +1.0
            0xBC00, // -1.0
            0x7BFF, // 65504.0
            0x0001, // 2^-24 subnormal
            0x7C00, // +inf
            0xFC00, // -inf
            0x7E00, // +qNaN
            0xFC01, // -sNaN -> quieted
        ];

        for &len in &[0usize, 1, 15, 16, 17, 33] {
            let mut x_le = Vec::with_capacity(len * 2);
            let mut y_le = Vec::with_capacity(len * 2);
            let mut ids_le = Vec::with_capacity(len * 4);
            let mut expected = Vec::with_capacity(len);

            for i in 0..len {
                let xb = palette[i % palette.len()];
                let yb = palette[(i * 3 + 1) % palette.len()];
                let id = 0x1000_0000u32 + (i as u32) * 17;

                x_le.extend_from_slice(&xb.to_le_bytes());
                y_le.extend_from_slice(&yb.to_le_bytes());
                ids_le.extend_from_slice(&id.to_le_bytes());
                expected.push((f16_bits_to_f32(xb), f16_bits_to_f32(yb), id));
            }

            let state = transcode_packed_f16_to_aosoa16(&x_le, &y_le, &ids_le)
                .expect("valid packed buffers transcode cleanly");

            assert_eq!(state.len(), len);
            assert_eq!(state.is_empty(), len == 0);
            assert_eq!(state.tiles.len(), expected_tiles(len));

            let unpacked = state.to_vec();
            assert_eq!(unpacked.len(), len);
            for (idx, (&(ax, ay, aid), &(ex, ey, eid))) in
                unpacked.iter().zip(expected.iter()).enumerate()
            {
                assert_eq!(ax.to_bits(), ex.to_bits(), "x mismatch at len={len}, idx={idx}");
                assert_eq!(ay.to_bits(), ey.to_bits(), "y mismatch at len={len}, idx={idx}");
                assert_eq!(aid, eid, "id mismatch at len={len}, idx={idx}");
            }

            // Unused tail lanes in the final partial tile remain zeroed.
            let tail = len % 16;
            if tail != 0 {
                let last = state.tiles.last().expect("partial tile present");
                for lane in tail..16 {
                    assert_eq!(last.x[lane].to_bits(), 0);
                    assert_eq!(last.y[lane].to_bits(), 0);
                    assert_eq!(last.id[lane], 0);
                }
            }
        }
    }
}
