// SPDX-License-Identifier: GPL-2.0-only
//! Physical RU placement in the hierarchical 26-tone resource grid.
//!
//! An 80 MHz block has 37 small-RU positions, including the central RU.
//! The existing PHY/signaling owner qualifies the complete advertised
//! allocation tuple (including EHT MRU restrictions); this module checks
//! size, ordinal, occupancy, overlap and puncturing independently.

use super::{Error, Result};
use wireless_ieee80211::phy::{Allocation, Bandwidth, Ru, valid_puncturing};

/// Individual RU component, in increasing frequency order within its size.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BasicRu {
    /// 26 tones.
    R26,
    /// 52 tones.
    R52,
    /// 106 tones.
    R106,
    /// 242 tones.
    R242,
    /// 484 tones.
    R484,
    /// 996 tones.
    R996,
}

impl BasicRu {
    const fn index(self) -> usize {
        match self {
            Self::R26 => 0,
            Self::R52 => 1,
            Self::R106 => 2,
            Self::R242 => 3,
            Self::R484 => 4,
            Self::R996 => 5,
        }
    }

    /// Nominal physical tones, including pilots.
    #[must_use = "use the physical occupied tone count"]
    pub const fn tones(self) -> u16 {
        match self {
            Self::R26 => 26,
            Self::R52 => 52,
            Self::R106 => 106,
            Self::R242 => 242,
            Self::R484 => 484,
            Self::R996 => 996,
        }
    }
}

/// A physical RU position; ordinal is zero based over the complete channel.
/// Noncontiguous 80+80 uses its independently qualified frequency order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Part {
    /// Size of this actual component.
    pub size: BasicRu,
    /// Frequency-ordered index among components of this size.
    pub ordinal: u8,
}

/// Exact occupied resource positions, in up to four 80 MHz blocks.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Footprint {
    blocks: [u64; 4],
}

impl Footprint {
    /// Canonical occupied 26-tone positions for measurement-key separation.
    #[must_use = "retain the original resource geometry"]
    pub const fn resource_key(self) -> [u64; 4] {
        self.blocks
    }

    const fn small_mask(width: Bandwidth, block: u32) -> u64 {
        match width.subchannels().saturating_sub(block * 4) {
            0 => 0,
            1 => (1 << 9) - 1,
            2 => (1 << 18) - 1,
            _ => (1 << 37) - 1,
        }
    }

    fn from_part(width: Bandwidth, part: Part) -> Result<Self> {
        let n20 = width.subchannels();
        let wide = n20 >= 4;
        let ordinal = u32::from(part.ordinal);
        let (block, start, count) = match part.size {
            BasicRu::R26 if wide && ordinal < n20 / 4 * 37 => (ordinal / 37, ordinal % 37, 1),
            BasicRu::R26 if !wide && ordinal < n20 * 9 => (0, ordinal, 1),
            BasicRu::R52 | BasicRu::R106 | BasicRu::R242 => {
                let per20 = match part.size {
                    BasicRu::R52 => 4,
                    BasicRu::R106 => 2,
                    _ => 1,
                };
                let sub = ordinal / per20;
                if sub >= n20 {
                    return Err(Error::Geometry);
                }
                let index = ordinal % per20;
                let local = sub % 4;
                let offset = local * 9 + u32::from(wide && local >= 2);
                let (within, count) = match part.size {
                    BasicRu::R52 => (index * 2 + u32::from(index >= 2), 2),
                    BasicRu::R106 => (index * 5, 4),
                    _ => (0, 9),
                };
                (sub / 4, offset + within, count)
            }
            BasicRu::R484 if ordinal < n20 / 2 => {
                (ordinal / 2, (ordinal % 2) * (18 + u32::from(wide)), 18)
            }
            BasicRu::R996 if wide && ordinal < n20 / 4 => (ordinal, 0, 37),
            _ => return Err(Error::Geometry),
        };
        let mut result = Self::default();
        let bits = ((1_u64 << count) - 1) << start;
        if bits & !Self::small_mask(width, block) != 0 {
            return Err(Error::Geometry);
        }
        *result
            .blocks
            .get_mut(block as usize)
            .ok_or(Error::Geometry)? = bits;
        Ok(result)
    }

    fn full(width: Bandwidth, punctured: u16) -> Self {
        let mut result = Self::default();
        for index in 0..width.subchannels() {
            if punctured & (1 << index) == 0 {
                let local = index % 4;
                let wide = width.subchannels() >= 4;
                result.blocks[(index / 4) as usize] |=
                    0x1ff << (local * 9 + u32::from(wide && local >= 2));
            }
        }
        if width.subchannels() >= 4 {
            for block in 0..width.subchannels() / 4 {
                if punctured & (0b0110 << (block * 4)) == 0 {
                    result.blocks[block as usize] |= 1 << 18;
                }
            }
        }
        result
    }

    pub(super) fn overlaps(self, other: Self) -> bool {
        self.blocks
            .iter()
            .zip(other.blocks)
            .any(|(a, b)| a & b != 0)
    }

    fn subset(self, other: Self) -> bool {
        self.blocks
            .iter()
            .zip(other.blocks)
            .all(|(a, b)| a & !b == 0)
    }

    fn union(&mut self, other: Self) {
        for (a, b) in self.blocks.iter_mut().zip(other.blocks) {
            *a |= b;
        }
    }

    /// Actual 20 MHz footprint; the central RU occupies both adjacent blocks.
    #[must_use = "check the occupied subchannels"]
    pub fn subchannels(self, width: Bandwidth) -> u16 {
        let mut mask = 0;
        for index in 0..width.subchannels() {
            let local = index % 4;
            let block = self.blocks[(index / 4) as usize];
            let offset = local * 9 + u32::from(width.subchannels() >= 4 && local >= 2);
            if block & (0x1ff << offset) != 0
                || (width.subchannels() >= 4 && matches!(local, 1 | 2) && block & (1 << 18) != 0)
            {
                mask |= 1 << index;
            }
        }
        mask
    }

    pub(super) fn he_covered(self, width: Bandwidth, start: u8, end: u8, disallowed: u8) -> bool {
        let count = match width {
            Bandwidth::M20 => 9,
            Bandwidth::M40 => 18,
            Bandwidth::M80 | Bandwidth::M160 | Bandwidth::M80Plus80 => 37,
            Bandwidth::M320 => return false,
        };
        self.blocks.iter().enumerate().all(|(block, bits)| {
            (0..count).all(|index| {
                let ordinal = block * count + index;
                bits & (1 << index) == 0
                    || (usize::from(start)..=usize::from(end)).contains(&ordinal)
            })
        }) && self.subchannels(width) & u16::from(disallowed) == 0
    }

    pub(super) fn eht_covered(self, width: Bandwidth, bitmap: u16) -> bool {
        let occupied = self.subchannels(width);
        let available = if width == Bandwidth::M320 {
            let mut expanded = 0;
            for index in 0..8 {
                if bitmap & (1 << index) != 0 {
                    expanded |= 3 << (index * 2);
                }
            }
            expanded
        } else {
            bitmap
        };
        occupied & !available == 0
    }
}

/// Explicit allocation chosen by the qualified PHY/signaling owner.
///
/// RU/MRU component ordering and legality of the signaled tuple are part of
/// that owner's layout generation, not derived solely from data-tone count.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Placement<'a> {
    /// Entire actual PPDU channel, including its qualified puncture mask.
    Full,
    /// Individual physical components of a standard RU/MRU shape.
    Ru {
        /// Standard shape.
        shape: Ru,
        /// Actual individual placements.
        parts: &'a [Part],
    },
}

/// Channel geometry, independent of regulatory permission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Channel {
    /// Actual PPDU channel width.
    pub width: Bandwidth,
    /// Primary 20 MHz index in frequency order.
    pub primary: u32,
    /// Punctured 20 MHz blocks.
    pub punctured: u16,
}

impl Channel {
    /// Reject illegal operating-channel puncturing and primary geometry.
    /// # Errors
    /// Invalid primary or puncture mask.
    pub fn validate(self) -> Result<()> {
        if !valid_puncturing(self.width, self.primary, self.punctured) {
            return Err(Error::Geometry);
        }
        Ok(())
    }

    /// Calculate the exact resource footprint and check all constituent RUs.
    /// # Errors
    /// Wrong shape, out-of-range ordinal, overlapping constituents, or puncture.
    pub fn footprint(self, placement: Placement<'_>) -> Result<Footprint> {
        self.validate()?;
        let active = Footprint::full(self.width, self.punctured);
        let Placement::Ru { shape, parts } = placement else {
            let mut full = active;
            // Punctured full-band allocations use whole active 20/40 MHz
            // resources in a partially occupied 80 MHz block. A separately
            // allocated central RU is not implicit in that full-band shape.
            for block in 0..self.width.subchannels() / 4 {
                if self.punctured & (0xf << (block * 4)) != 0 {
                    full.blocks[block as usize] &= !(1 << 18);
                }
            }
            return Ok(full);
        };
        if parts.is_empty() || parts.len() > 4 {
            return Err(Error::Geometry);
        }
        let mut counts = [0_u8; 6];
        let mut result = Footprint::default();
        for part in parts {
            let mask = Footprint::from_part(self.width, *part)?;
            if result.overlaps(mask) || !mask.subset(active) {
                return Err(Error::Geometry);
            }
            counts[part.size.index()] += 1;
            result.union(mask);
        }
        if counts != shape_counts(shape) {
            return Err(Error::Geometry);
        }
        // Small MRUs must be within one 242-tone resource, not simply two
        // unrelated small RUs. Large MRUs must fit the specified aligned
        // containing bandwidth; exact signaled tuple legality is upstream.
        let min = shape.minimum_bandwidth().subchannels();
        if parts.len() > 1 && min < self.width.subchannels() {
            let used = result.subchannels(self.width);
            let low = used.trailing_zeros();
            let high = u16::BITS - 1 - used.leading_zeros();
            if low / min != high / min {
                return Err(Error::Geometry);
            }
        }
        Ok(result)
    }

    pub(super) const fn width_mhz(self) -> u32 {
        self.width.subchannels() * 20
    }

    pub(super) fn matches_allocation(
        self,
        placement: Placement<'_>,
        allocation: Allocation,
    ) -> bool {
        match (placement, allocation) {
            (Placement::Full, Allocation::Full(width)) => {
                self.punctured == 0 && width == self.width
            }
            (
                Placement::Full,
                Allocation::Punctured {
                    bandwidth,
                    primary,
                    mask,
                },
            ) => bandwidth == self.width && primary == self.primary && mask == self.punctured,
            (Placement::Ru { shape, .. }, Allocation::Ru(ru)) => shape == ru,
            _ => false,
        }
    }
}

const fn shape_counts(ru: Ru) -> [u8; 6] {
    match ru {
        Ru::R26 => [1, 0, 0, 0, 0, 0],
        Ru::R52 => [0, 1, 0, 0, 0, 0],
        Ru::R106 => [0, 0, 1, 0, 0, 0],
        Ru::R242 => [0, 0, 0, 1, 0, 0],
        Ru::R484 => [0, 0, 0, 0, 1, 0],
        Ru::R996 => [0, 0, 0, 0, 0, 1],
        Ru::Two996 => [0, 0, 0, 0, 0, 2],
        Ru::R52Plus26 => [1, 1, 0, 0, 0, 0],
        Ru::R106Plus26 => [1, 0, 1, 0, 0, 0],
        Ru::R484Plus242 => [0, 0, 0, 1, 1, 0],
        Ru::R996Plus484 => [0, 0, 0, 0, 1, 1],
        Ru::R996Plus484Plus242 => [0, 0, 0, 1, 1, 1],
        Ru::Two996Plus484 => [0, 0, 0, 0, 1, 2],
        Ru::Three996 => [0, 0, 0, 0, 0, 3],
        Ru::Three996Plus484 => [0, 0, 0, 0, 1, 3],
        Ru::Four996 => [0, 0, 0, 0, 0, 4],
    }
}
