// SPDX-License-Identifier: GPL-2.0-only
//! Synthetic companion record with no physical RF authority.

use wireless_ath12k::regulatory_policy::wave7::COMPANION_RECORD_BYTES;

pub const KEY: [u8; 16] = [b'W', b'7', 1, 1, 0, 1, 2, 3, 4, 5, 0, 2, 3, 4, 5, 6];
pub const MASKS: [u32; 2] = [3, 3];

pub fn record() -> [u8; COMPANION_RECORD_BYTES] {
    let mut bytes = [0; COMPANION_RECORD_BYTES];
    bytes[..12].copy_from_slice(b"W7RF\x03\x02\x24\x01PL\x53\x00");
    bytes[12..28].copy_from_slice(&KEY);
    for (out, value) in bytes[28..44]
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip([1400_i32, 2300, 46, 0])
    {
        out.copy_from_slice(&value.to_le_bytes());
    }
    bytes[44..76].fill(42);
    for (out, mask) in bytes[76..].as_chunks_mut::<4>().0.iter_mut().zip(MASKS) {
        out.copy_from_slice(&mask.to_le_bytes());
    }
    bytes
}

pub fn he80_record() -> [u8; COMPANION_RECORD_BYTES] {
    let mut bytes = record();
    bytes[4..6].copy_from_slice(&[4, 3]);
    bytes
}
