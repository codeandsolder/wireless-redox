// SPDX-License-Identifier: GPL-2.0-only
//! Nominal OFDM allocations and shared EHT channel puncturing.
use super::Error;

/// Nominal PPDU bandwidth. Noncontiguous 80+80 is explicit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Bandwidth {
    /// 20 MHz.
    M20,
    /// 40 MHz.
    M40,
    /// 80 MHz.
    M80,
    /// 160 MHz.
    M160,
    /// Noncontiguous 80+80 MHz (VHT/HE).
    M80Plus80,
    /// 320 MHz.
    M320,
}

impl Bandwidth {
    /// Number of nominal 20 MHz subchannels.
    #[must_use = "use the nominal subchannel count"]
    pub const fn subchannels(self) -> u32 {
        match self {
            Self::M20 => 1,
            Self::M40 => 2,
            Self::M80 => 4,
            Self::M160 | Self::M80Plus80 => 8,
            Self::M320 => 16,
        }
    }
}

/// Exact Linux EHT operating-channel puncturing table.
///
/// The bitmap's least significant bit is the lowest 20 MHz; the primary must remain active.
/// A valid operating mask alone is not proof of actual PPDU allocation.
#[must_use = "reject invalid puncturing masks"]
pub fn valid_puncturing(width: Bandwidth, primary: u32, mask: u16) -> bool {
    if primary >= width.subchannels() {
        return false;
    }
    if mask == 0 {
        return true;
    }
    if mask & (1 << primary) != 0 {
        return false;
    }
    match width {
        Bandwidth::M80 => [0x8, 0x4, 0x2, 0x1].contains(&mask),
        Bandwidth::M160 => [
            0x80, 0x40, 0x20, 0x10, 0x8, 0x4, 0x2, 0x1, 0xc0, 0x30, 0xc, 0x3,
        ]
        .contains(&mask),
        Bandwidth::M320 => [
            0xc000, 0x3000, 0xc00, 0x300, 0xc0, 0x30, 0xc, 0x3, 0xf000, 0xf00, 0xf0, 0xf, 0xfc00,
            0xf300, 0xf0c0, 0xf030, 0xf00c, 0xf003, 0xc00f, 0x300f, 0xc0f, 0x30f, 0xcf, 0x3f,
        ]
        .contains(&mask),
        _ => false,
    }
}

/// Standard RU/MRU size. These describe data-tone counts, not a tone index
/// or user-specific RU placement in a PPDU.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ru {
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
    /// 2 × 996 tones.
    Two996,
    /// 52 + 26 tones.
    R52Plus26,
    /// 106 + 26 tones.
    R106Plus26,
    /// 484 + 242 tones.
    R484Plus242,
    /// 996 + 484 tones.
    R996Plus484,
    /// 996 + 484 + 242 tones.
    R996Plus484Plus242,
    /// 2 × 996 + 484 tones.
    Two996Plus484,
    /// 3 × 996 tones.
    Three996,
    /// 3 × 996 + 484 tones.
    Three996Plus484,
    /// 4 × 996 tones.
    Four996,
}

impl Ru {
    /// Actual data subcarriers, excluding pilots.
    #[must_use = "use data tones rather than nominal RU tones"]
    pub const fn data_tones(self) -> u16 {
        match self {
            Self::R26 => 24,
            Self::R52 => 48,
            Self::R106 => 102,
            Self::R242 => 234,
            Self::R484 => 468,
            Self::R996 => 980,
            Self::Two996 => 1960,
            Self::R52Plus26 => 72,
            Self::R106Plus26 => 126,
            Self::R484Plus242 => 702,
            Self::R996Plus484 => 1448,
            Self::R996Plus484Plus242 => 1682,
            Self::Two996Plus484 => 2428,
            Self::Three996 => 2940,
            Self::Three996Plus484 => 3408,
            Self::Four996 => 3920,
        }
    }

    /// Smallest nominal contiguous channel that can contain this size.
    /// Actual RU indices, alignment and placement require separate evidence.
    #[must_use = "qualify the actual resource placement separately"]
    pub const fn minimum_bandwidth(self) -> Bandwidth {
        match self {
            Self::R26
            | Self::R52
            | Self::R106
            | Self::R242
            | Self::R52Plus26
            | Self::R106Plus26 => Bandwidth::M20,
            Self::R484 => Bandwidth::M40,
            Self::R996 | Self::R484Plus242 => Bandwidth::M80,
            Self::Two996 | Self::R996Plus484 | Self::R996Plus484Plus242 => Bandwidth::M160,
            _ => Bandwidth::M320,
        }
    }

    const fn he(self) -> bool {
        matches!(
            self,
            Self::R26
                | Self::R52
                | Self::R106
                | Self::R242
                | Self::R484
                | Self::R996
                | Self::Two996
        )
    }
}

/// Nominal full bandwidth or actual reported user allocation.
///
/// A punctured full-band PPDU uses its exact constituent 80/40/20 MHz resource tones;
/// it does not scale the rate by a percentage of the nominal bandwidth.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Allocation {
    /// Unpunctured full-band allocation.
    Full(Bandwidth),
    /// Qualified RU/MRU size reported by the PHY.
    Ru(Ru),
    /// EHT full-band allocation with actual PPDU puncture mask.
    Punctured {
        /// Nominal width.
        bandwidth: Bandwidth,
        /// Primary 20 MHz index.
        primary: u32,
        /// Actual punctured subchannels.
        mask: u16,
    },
}

impl Allocation {
    /// Validate family and obtain data tones. Does not grant regulatory
    /// permission or verify per-user RU allocation indices.
    ///
    /// # Errors
    /// Invalid or unsupported allocation for this family.
    pub fn tones(self, eht: bool) -> Result<u16, Error> {
        match self {
            Self::Full(width) => match width {
                Bandwidth::M20 => Ok(234),
                Bandwidth::M40 => Ok(468),
                Bandwidth::M80 => Ok(980),
                Bandwidth::M160 => Ok(1960),
                Bandwidth::M80Plus80 if !eht => Ok(1960),
                Bandwidth::M320 if eht => Ok(3920),
                _ => Err(Error::Invalid),
            },
            Self::Ru(ru) if eht || ru.he() => Ok(ru.data_tones()),
            Self::Punctured {
                bandwidth,
                primary,
                mask,
            } if eht && mask != 0 && valid_puncturing(bandwidth, primary, mask) => {
                // For the accepted operating mask set, every partially
                // occupied 80 MHz block consists of a 40 and/or 20 MHz RU.
                let mut tones = 0;
                for block in 0..bandwidth.subchannels() / 4 {
                    let removed = ((mask >> (block * 4)) & 0xf).count_ones();
                    tones += match removed {
                        0 => 980,
                        1 => 702,
                        2 => 468,
                        3 => 234,
                        _ => 0,
                    };
                }
                Ok(tones)
            }
            _ => Err(Error::Invalid),
        }
    }
}
