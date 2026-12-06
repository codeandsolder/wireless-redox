// SPDX-License-Identifier: GPL-2.0-only
//! Feedback tone counts from the on-air control, independent of payload size.
//!
//! VHT: IEEE 802.11ac-2013 8-53d and MU-exclusive report tables.
//! HE: IEEE 802.11ax-2021 tables 9-91c/d/e; corroborating numeric tables
//! US20220322348A1 [0261]-[0263]. Boundary entries below are zero-based
//! ordinals in the ordered feedback tone plan, not physical FFT bin indices.
//! HE puncturing removes the indicated 242-tone RUs and the central 26-tone
//! RU if either adjacent 242-tone RU is removed (US20220416971A1).
//! EHT: IEEE 802.11be partial BW feedback rules; corroborating tables
//! US20240106613A1 / US20230397179A1. The EHT tone plan differs from HE,
//! in particular Ng=16 over a complete 80 MHz subblock has 66 entries.

use super::{Coverage, Feedback, Profile};

const HE20_4: ([u8; 9], [u8; 9]) = (
    [0, 7, 14, 20, 27, 36, 42, 49, 56],
    [7, 14, 21, 27, 36, 43, 49, 56, 63],
);
const HE20_16: ([u8; 9], [u8; 9]) = (
    [0, 2, 4, 5, 7, 11, 13, 15, 16],
    [3, 4, 6, 8, 12, 14, 15, 17, 19],
);
const HE40_4: ([u8; 18], [u8; 18]) = (
    [
        0, 6, 13, 20, 27, 33, 40, 47, 53, 61, 67, 74, 81, 87, 94, 101, 108, 114,
    ],
    [
        7, 13, 20, 27, 34, 40, 47, 54, 60, 68, 74, 81, 88, 94, 101, 108, 115, 121,
    ],
);
const HE40_16: ([u8; 18], [u8; 18]) = (
    [
        0, 1, 3, 5, 6, 8, 10, 11, 13, 16, 17, 19, 21, 22, 24, 26, 27, 29,
    ],
    [
        2, 4, 5, 7, 9, 10, 12, 14, 15, 18, 20, 21, 23, 25, 26, 28, 30, 31,
    ],
);
const HE80_4: ([u8; 37], [u8; 37]) = (
    [
        0, 6, 13, 20, 27, 33, 40, 47, 53, 60, 67, 74, 80, 87, 94, 100, 107, 114, 121, 128, 135,
        142, 148, 155, 162, 168, 175, 182, 189, 195, 202, 209, 215, 222, 229, 236, 242,
    ],
    [
        7, 13, 20, 27, 34, 40, 47, 54, 60, 67, 74, 81, 87, 94, 101, 107, 114, 121, 128, 135, 142,
        149, 155, 162, 169, 175, 182, 189, 196, 202, 209, 216, 222, 229, 236, 243, 249,
    ],
);
const HE80_16: ([u8; 37], [u8; 37]) = (
    [
        0, 1, 3, 5, 6, 8, 10, 11, 13, 15, 16, 18, 20, 21, 23, 25, 26, 28, 30, 32, 34, 36, 37, 39,
        41, 42, 44, 46, 48, 49, 51, 53, 54, 56, 58, 59, 61,
    ],
    [
        2, 4, 5, 7, 9, 10, 12, 14, 15, 17, 19, 21, 22, 24, 26, 27, 29, 31, 33, 35, 37, 38, 40, 42,
        43, 45, 47, 48, 50, 52, 53, 55, 57, 58, 60, 62, 63,
    ],
);

struct HePlan {
    starts: &'static [u8],
    ends: &'static [u8],
    // Exclusive upper bound of consecutive 242-tone/center partitions.
    partitions: &'static [u8],
    masks: &'static [u8],
}

impl HePlan {
    const fn new<const N: usize>(
        table: &'static ([u8; N], [u8; N]),
        partitions: &'static [u8],
        masks: &'static [u8],
    ) -> Self {
        Self {
            starts: &table.0,
            ends: &table.1,
            partitions,
            masks,
        }
    }

    fn count(&self, first: usize, last: usize, disallowed: u8, cqi: bool) -> usize {
        let (start, end, partitions) = if cqi {
            let partitions: &[u8] = match self.starts.len() {
                9 => &[9],
                18 => &[9, 18],
                _ => &[9, 18, 19, 28, 37],
            };
            (first, last + 1, partitions)
        } else {
            (
                usize::from(self.starts[first]),
                usize::from(self.ends[last]) + 1,
                self.partitions,
            )
        };
        let mut previous = 0;
        let mut count = 0;
        for (&bound, &mask) in partitions.iter().zip(self.masks) {
            let bound = usize::from(bound);
            if disallowed & mask == 0 {
                count += end.min(bound).saturating_sub(start.max(previous));
            }
            previous = bound;
        }
        count
    }
}

fn he_count(profile: Profile, start: u8, end: u8, disallowed: u8) -> usize {
    let cqi = profile.feedback() == Feedback::Cqi;
    let ng16 = profile.grouping() == 16;
    let plan = match (profile.width_mhz(), ng16) {
        (20, false) => HePlan::new(&HE20_4, &[64], &[1]),
        (20, true) => HePlan::new(&HE20_16, &[20], &[1]),
        (40, false) => HePlan::new(&HE40_4, &[61, 122], &[1, 2]),
        (40, true) => HePlan::new(&HE40_16, &[16, 32], &[1, 2]),
        (_, false) => HePlan::new(&HE80_4, &[61, 121, 129, 189, 250], &[1, 2, 6, 4, 8]),
        (_, true) => HePlan::new(&HE80_16, &[16, 31, 33, 48, 64], &[1, 2, 6, 4, 8]),
    };
    let n = plan.starts.len();
    let mut count = 0;
    for block in 0..(if profile.width_mhz() == 160 { 2 } else { 1 }) {
        let base = block * n;
        let first = usize::from(start).max(base);
        let last = usize::from(end).min(base + n - 1);
        if first <= last {
            count += plan.count(first - base, last - base, disallowed >> (4 * block), cqi);
        }
    }
    count
}

fn eht_count(profile: Profile, partial: u16) -> usize {
    let bitmap = partial >> 1;
    let wide = profile.width_mhz() == 320;
    if profile.feedback() == Feedback::Cqi {
        return usize::from(bitmap.count_ones().to_le_bytes()[0]) * if wide { 18 } else { 9 };
    }
    let ng16 = profile.grouping() == 16;
    if profile.width_mhz() == 20 {
        return if ng16 { 20 } else { 64 };
    }
    let per_20 = if ng16 { 16 } else { 61 };
    let per_80 = if ng16 { 66 } else { 250 };
    let block_width = if wide { 2 } else { 4 };
    let mask = (1_u16 << block_width) - 1;
    let mut total = 0;
    for block in 0..usize::from(profile.width_mhz().div_ceil(80)) {
        let bits = (bitmap >> (block * block_width)) & mask;
        if bits == mask {
            total += per_80;
        } else {
            let selected = usize::from(bits.count_ones().to_le_bytes()[0]);
            total += selected * per_20 * if wide { 2 } else { 1 };
        }
    }
    total
}

pub(super) fn counts(profile: Profile) -> (usize, usize) {
    if profile.coverage() == Coverage::Vht {
        let width = usize::from(profile.width_mhz().trailing_zeros().to_le_bytes()[0] - 2);
        let group = usize::from(profile.grouping() / 2);
        let matrices = [[52, 30, 16], [108, 58, 30], [234, 122, 62], [468, 244, 124]][width][group];
        let delta = if profile.feedback() == Feedback::Mu {
            [[30, 16, 10], [58, 30, 16], [122, 62, 32], [244, 124, 64]][width][group]
        } else {
            0
        };
        return (matrices, delta);
    }
    let count = match profile.coverage() {
        Coverage::He {
            start,
            end,
            disallowed,
        } => he_count(profile, start, end, disallowed.unwrap_or_default()),
        Coverage::Eht(partial) => eht_count(profile, partial),
        Coverage::Vht => 0,
    };
    match profile.feedback() {
        Feedback::Su => (count, 0),
        Feedback::Mu => (count, count),
        Feedback::Cqi => (0, count),
    }
}
