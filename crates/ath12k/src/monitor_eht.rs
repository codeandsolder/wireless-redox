// SPDX-License-Identifier: GPL-2.0-only
//! Wave 7 EHT-SIG aggregation and checked PHY metadata.
//!
//! The HAL emits a sequence of generic EHT-SIG TLVs, with a documented
//! 128-byte aggregate limit. Only the original common/user structure prefix
//! is interpreted; trailing bytes remain available for hardware qualification.

use crate::monitor_telemetry::{Ru, UserPhy};

/// `HAL_PHYRX_GENERIC_EHT_SIG`.
pub const TAG: u16 = 471;
/// `HAL_RX_MON_MAX_AGGR_SIZE`.
pub const MAX_BYTES: usize = 128;

/// A complete aggregate, retaining the exact original payload.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Aggregate {
    bytes: [u8; MAX_BYTES],
    length: u8,
}

impl Default for Aggregate {
    fn default() -> Self {
        Self {
            bytes: [0; MAX_BYTES],
            length: 0,
        }
    }
}

/// Aggregate or wire structure failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Aggregate exceeded the original hardware bound.
    Overflow,
    /// The selected original layout was truncated.
    Length,
}

impl Aggregate {
    /// Append the physical bytes of one TLV, excluding alignment padding.
    /// # Errors
    /// The aggregate exceeds its hardware-defined capacity.
    pub fn append(&mut self, bytes: &[u8]) -> Result<(), Error> {
        let start = usize::from(self.length);
        let end = start.checked_add(bytes.len()).ok_or(Error::Overflow)?;
        let target = self.bytes.get_mut(start..end).ok_or(Error::Overflow)?;
        target.copy_from_slice(bytes);
        self.length = u8::try_from(end).map_err(|_| Error::Overflow)?;
        Ok(())
    }

    /// Retain the original bytes, including any undocumented suffix.
    #[must_use = "preserve original HAL evidence"]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.length)]
    }

    /// Decode the fixed HAL prefix selected by the original U-SIG.
    /// Unsupported PHY versions, bandwidths and TB combinations have no
    /// on-air EHT-SIG interpretation. No extra user words are invented.
    /// # Errors
    /// The selected original layout is incomplete.
    pub fn decode(&self, usig: [u32; 2]) -> Result<Option<Signal>, Error> {
        let Some(format) = Format::from_usig(usig) else {
            return Ok(None);
        };
        let bytes = self.bytes();
        let signal = match format {
            Format::Sounding => Signal::sounding(word(bytes, 0)?),
            Format::Single | Format::MuMimo => {
                let common = word(bytes, 0)?;
                let user = word(bytes, 4)?;
                Signal::non_ofdma(format, common, user)
            }
            Format::Ofdma { bandwidth } => {
                let first = wide(bytes, 0)?;
                let second = wide(bytes, 8)?;
                let user = word(bytes, 16)?;
                Signal::ofdma(bandwidth, first, second, user)
            }
        };
        Ok(Some(signal))
    }
}

fn word(bytes: &[u8], offset: usize) -> Result<u32, Error> {
    let value = bytes
        .get(offset..)
        .and_then(<[u8]>::first_chunk::<4>)
        .ok_or(Error::Length)?;
    Ok(u32::from_le_bytes(*value))
}

fn wide(bytes: &[u8], offset: usize) -> Result<u64, Error> {
    let value = bytes
        .get(offset..)
        .and_then(<[u8]>::first_chunk::<8>)
        .ok_or(Error::Length)?;
    Ok(u64::from_le_bytes(*value))
}

/// Format established by the actual U-SIG PPDU type/compression mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Format {
    /// EHT sounding NDP.
    Sounding,
    /// Compressed single-user data.
    Single,
    /// Downlink non-OFDMA multi-user MIMO.
    MuMimo,
    /// Downlink OFDMA, including OFDMA with MU-MIMO.
    Ofdma {
        /// U-SIG bandwidth code, including both 320 MHz placements.
        bandwidth: u32,
    },
}

impl Format {
    /// Interpret only version-zero documented EHT combinations.
    #[must_use = "select the original wire layout before decoding"]
    pub const fn from_usig([common, specific]: [u32; 2]) -> Option<Self> {
        let bandwidth = (common >> 3) & 7;
        if common & 7 != 0 || bandwidth > 5 {
            return None;
        }
        let ul = common & (1 << 6) != 0;
        match (ul, specific & 3) {
            (false, 0) => Some(Self::Ofdma { bandwidth }),
            (_, 1) if specific & 0xfe00 == 0 => Some(Self::Sounding),
            (_, 1) => Some(Self::Single),
            (false, 2) => Some(Self::MuMimo),
            _ => None,
        }
    }
}

/// One original EHT-SIG user field. The caller must establish which
/// captured MPDU this describes before marking `DATA_FOR_USER`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SignalUser {
    /// Original HAL word, including its CRC and reserved fields.
    pub raw: u32,
    /// Non-MU-MIMO or MU-MIMO user layout.
    pub mu_mimo: bool,
}

impl SignalUser {
    /// Radiotap user word, without a synthetic capture association.
    #[must_use = "only mark the selected user with independent evidence"]
    pub const fn radiotap(self) -> u32 {
        let raw = self.raw;
        let base = 7 | ((raw & 0x7ff) << 8) | (((raw >> 11) & 15) << 20);
        if self.mu_mimo {
            // The HAL spatial-coding field is seven bits, radiotap six.
            // If the high bit is set, do not claim a lossless configuration.
            let spatial = (raw >> 16) & 0x7f;
            let coding = ((raw >> 15) & 1) << 19;
            if spatial <= 0x3f {
                base | coding | 0x40 | (spatial << 24)
            } else {
                base | coding
            }
        } else {
            base | 0x30
                | (((raw >> 21) & 1) << 19)
                | (((raw >> 16) & 15) << 24)
                | (((raw >> 20) & 1) << 29)
        }
    }

    /// Check independently decoded per-user PHY facts before associating
    /// the original SIG user with a captured MPDU.
    #[must_use = "do not correlate disagreeing PHY and SIG records"]
    const fn agrees(self, phy: UserPhy) -> bool {
        let mcs = (self.raw >> 11) & 15;
        let ldpc = (self.raw >> if self.mu_mimo { 15 } else { 21 }) & 1 != 0;
        mcs == phy.mcs
            && ldpc == phy.coding.ldpc
            && (self.mu_mimo || ((self.raw >> 16) & 15) + 1 == phy.nss)
    }
}

/// Common fields of one original EHT-SIG prefix. A report can retain
/// separate common values for different hardware user indices.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Common {
    /// Actual selected PPDU format.
    pub format: Format,
    /// Common known flags.
    pub known: u32,
    /// Original radiotap common data words.
    pub data: [u32; 9],
}

impl Common {
    /// Retain the common fields that are known and equal in both records.
    /// Never OR differing allocations, spatial reuse or coding fields.
    #[must_use = "preserve only consensus common metadata"]
    pub fn intersection(self, other: Self) -> Self {
        let mut result = Self {
            format: self.format,
            known: 0,
            data: [0; 9],
        };
        if self.format != other.format {
            return result;
        }
        for (known, word, mask) in [
            (2, 0, 0x78),
            (4, 0, 0x180),
            (0x10, 0, 0x3800),
            (0x20, 0, 0x4000),
            (0x40, 0, 0x18000),
            (0x80, 0, 0x20000),
            (0x100, 0, 0x003c_0000),
            (0x200, 0, 0xc0000),
            (0x2000, 0, 0x03c0_0000),
            (0x20000, 7, 0xf000),
            (0x40000, 7, 0x10000),
            (0x80000, 7, 0xe0000),
        ] {
            let value = self.data[word] & mask;
            if self.known & other.known & known != 0 && value == other.data[word] & mask {
                result.known |= known;
                result.data[word] |= value;
            }
        }
        let ltf = self.data[0] & 0x600;
        if ltf == other.data[0] & 0x600 {
            result.data[0] |= ltf;
        }
        // Each allocation is nine bits plus a known flag.
        for (word, shift) in [
            (1, 13),
            (2, 10),
            (3, 0),
            (3, 20),
            (4, 10),
            (5, 0),
            (5, 20),
            (6, 10),
        ] {
            let mask = 1023 << shift;
            let value = self.data[word] & mask;
            if value & (512 << shift) != 0 && value == other.data[word] & mask {
                result.data[word] |= value;
            }
        }
        result
    }
}

/// Decoded original EHT-SIG prefix in radiotap representation.
/// Fields that are absent from the hardware structure are not marked known.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Signal {
    /// Common prefix.
    pub common: Common,
    /// Original user word, absent for sounding. OFDMA user layout is
    /// selected only with the independent per-user reception record.
    pub user_word: Option<u32>,
}

/// Complete original run and its validity-qualified interpretation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Record {
    /// Original unmodified aggregate.
    pub raw: Aggregate,
    /// Decoded prefix, if a supported U-SIG selected its layout.
    pub signal: Option<Signal>,
}

impl Signal {
    /// Select and validate the captured user's on-air EHT-SIG layout.
    /// OFDMA alone does not distinguish an exclusive RU from a shared
    /// MU-MIMO RU. The original HAL reception code distinguishes them.
    #[must_use = "use only a corroborated captured user"]
    pub fn user_for_phy(self, phy: UserPhy) -> Option<SignalUser> {
        if phy.packet_type != 6 {
            return None;
        }
        let mu_mimo = match (self.common.format, phy.reception) {
            (Format::Single, 0) | (Format::Ofdma { .. }, 2) => false,
            (Format::MuMimo, 1) | (Format::Ofdma { .. }, 3) => true,
            _ => return None,
        };
        let user = SignalUser {
            raw: self.user_word?,
            mu_mimo,
        };
        user.agrees(phy).then_some(user)
    }

    const fn new(format: Format) -> Self {
        Self {
            common: Common {
                format,
                known: 0,
                data: [0; 9],
            },
            user_word: None,
        }
    }

    const fn spatial_ltf(&mut self, raw: u32) {
        self.common.known |= 6;
        self.common.data[0] |= (raw & 15) << 3;
        // EHT MU/NDP GI+LTF encoding: 2x/0.8, 2x/1.6,
        // 4x/0.8, 4x/3.2. Radiotap size codes are 2 and 3.
        let (gi, ltf_size) = match (raw >> 4) & 3 {
            0 => (0, 2),
            1 => (1, 2),
            2 => (0, 3),
            _ => (2, 3),
        };
        self.common.data[0] |= (gi << 7) | (ltf_size << 9);
        let ltf = (raw >> 6) & 7;
        if ltf <= 4 {
            self.common.known |= 0x10;
            self.common.data[0] |= ltf << 11;
        }
    }

    const fn sounding(raw: u32) -> Self {
        let mut signal = Self::new(Format::Sounding);
        signal.spatial_ltf(raw);
        // Pinned HAL NDP NSS [10:7] overlaps LTF [8:6]. The
        // on-air NDP common field places NSS at [12:9], beamformed
        // at 13, disregard at [15:14] and CRC at [19:16].
        // Retain the raw aggregate for physical hardware qualification;
        // do not claim tail bits not exposed by the original HAL.
        signal.common.known |= 0x0006_2200;
        signal.common.data[0] |= ((raw >> 16) & 15) << 22 | ((raw >> 14) & 3) << 18;
        signal.common.data[7] = ((raw >> 9) & 15) << 12 | ((raw >> 13) & 1) << 16;
        signal
    }

    const fn overflow(&mut self, raw: u32) {
        self.spatial_ltf(raw);
        self.common.known |= 0x1e0;
        self.common.data[0] |= ((raw >> 9) & 0xff) << 14;
    }

    const fn non_ofdma(format: Format, common: u32, user: u32) -> Self {
        let mut signal = Self::new(format);
        signal.overflow(common);
        signal.common.known |= 0x80000;
        signal.common.data[7] = ((common >> 17) & 7) << 17;
        signal.user_word = Some(user);
        signal
    }

    fn ofdma(bandwidth: u32, first: u64, second: u64, user: u32) -> Self {
        let mut signal = Self::new(Format::Ofdma { bandwidth });
        // The first four bytes share the U-SIG overflow layout.
        let [a, b, c, d, ..] = first.to_le_bytes();
        signal.overflow(u32::from_le_bytes([a, b, c, d]));
        // Original HAL fields contain content-channel 1 allocations only.
        // Each entry occupies nine bits plus its adjacent known flag.
        let positions = [
            (1, 13),
            (2, 10),
            (3, 0),
            (3, 20),
            (4, 10),
            (5, 0),
            (5, 20),
            (6, 10),
        ];
        let count = match bandwidth {
            0 | 1 => 1,
            2 => 2,
            3 => 4,
            _ => 8,
        };
        for (i, (word, shift)) in positions.into_iter().take(count).enumerate() {
            let allocation = if i < 2 {
                (first >> (17 + 9 * i)) & 511
            } else {
                (second >> (9 * (i - 2))) & 511
            };
            let [a, b, ..] = allocation.to_le_bytes();
            signal.common.data[word] |= (u32::from(u16::from_le_bytes([a, b])) | 512) << shift;
        }
        signal.user_word = Some(user);
        signal
    }
}

/// Qualified radiotap size and optional index of one captured user's RU/MRU.
/// These are not the common PPDU bandwidth.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Allocation {
    /// Radiotap RU/MRU size code.
    pub size: u32,
    /// Zero-based index in the complete PPDU bandwidth, if known.
    pub index: Option<u32>,
}

// Each single-segment allocation has a distinct number of positions per
// 80 MHz; the start index is local to that segment. Do not sum enum codes
// to infer MRUs: unrelated combinations can have the same sum.
const fn single(kind: u32) -> Option<(u32, u32, u32)> {
    // (radiotap size, positions per 80 MHz, minimum 20 MHz subchannels)
    Some(match kind {
        0 => (0, 37, 1),
        1 => (1, 16, 1),
        2 => (8, 12, 1),
        3 => (2, 8, 1),
        4 => (9, 8, 1),
        5 => (3, 4, 1),
        6 => (4, 2, 2),
        7 => (10, 4, 4),
        8 => (5, 1, 4),
        _ => return None,
    })
}

fn single_allocation(ru: Ru, segment: usize, subchannels: u32) -> Option<Allocation> {
    let (size, per80, minimum) = single(ru.kind)?;
    if subchannels < minimum {
        return None;
    }
    let segment = u32::try_from(segment).ok()?;
    let positions = if subchannels >= 4 {
        per80
    } else {
        match ru.kind {
            0 => 9 * subchannels,
            6 => 1,
            _ => per80 * subchannels / 4,
        }
    };
    (ru.start < positions).then_some(Allocation {
        size,
        index: Some(segment * per80 + ru.start),
    })
}

fn multi_allocation(ru: &[Ru], first: usize, count: usize) -> Option<Allocation> {
    let occupied = ru.get(first..first + count)?;
    // The original HAL defines these 28 index patterns explicitly.
    let repeated = match count {
        2 => 8,
        3 => 9,
        4 => 10,
        _ => return None,
    };
    if occupied.iter().filter(|r| r.kind == 6).count() == 1
        && occupied
            .iter()
            .all(|r| (r.kind == repeated && r.start == 0) || (r.kind == 6 && r.start <= 1))
    {
        let half = occupied.iter().position(|r| r.kind == 6)?;
        if count == 2 && !first.is_multiple_of(2) {
            return None;
        }
        let group = match count {
            2 => first / 2 * 4,
            3 => first * 6,
            _ => 0,
        };
        return Some(Allocation {
            size: match count {
                2 => 11,
                3 => 13,
                _ => 15,
            },
            index: Some(u32::try_from(group + 2 * half).ok()? + 1 - occupied[half].start),
        });
    }
    // A 996 + (484+242) MRU uses two 80 MHz segments. The
    // original HAL does not provide an unambiguous index table for it.
    if count == 2
        && first.is_multiple_of(2)
        && occupied.iter().any(|r| r.kind == 8 && r.start == 0)
        && occupied.iter().any(|r| r.kind == 7 && r.start < 4)
    {
        return Some(Allocation {
            size: 12,
            index: None,
        });
    }
    // Wide allocations may have repeated wide-type codes. Retain the
    // size of a coherent pattern without guessing a punctured index.
    let kind = match count {
        2 => 9,
        3 => 10,
        4 => 11,
        _ => return None,
    };
    if ru
        .iter()
        .filter(|r| r.kind != 15)
        .all(|r| r.kind == kind && r.start == 0)
    {
        return Some(Allocation {
            size: match count {
                2 => 6,
                3 => 14,
                _ => 7,
            },
            index: match count {
                2 if first.is_multiple_of(2) && occupied.iter().all(|r| r.kind == kind) => {
                    Some(u32::try_from(first / 2).ok()?)
                }
                4 => Some(0),
                _ => None,
            },
        });
    }
    None
}

fn wide_allocation(ru: Ru, segment: usize, segments: usize) -> Option<Allocation> {
    let (size, width) = match ru.kind {
        9 => (6, 2),
        10 => (14, 3),
        11 => (7, 4),
        _ => return None,
    };
    if segments < width || ru.start != 0 {
        return None;
    }
    // A single wide code establishes size, but does not prove which
    // other segments participate in a punctured MRU.
    let index = match width {
        2 if segments == 2 => Some(0),
        2 if segment.is_multiple_of(2) && segment + width <= segments => {
            Some(u32::try_from(segment / 2).ok()?)
        }
        4 => Some(0),
        _ => None,
    };
    Some(Allocation { size, index })
}

impl Allocation {
    /// Decode the actual HAL per-80 MHz layout for an OFDMA user.
    /// Invalid or undocumented combinations retain raw telemetry only.
    #[must_use = "do not use a different user's RU metadata"]
    pub fn from_phy(phy: UserPhy) -> Option<Self> {
        if !matches!(phy.reception, 2 | 3 | 5 | 6) {
            return None;
        }
        // User bandwidth codes 0..4 are 20/40/80/160/320.
        let subchannels = 1_u32.checked_shl(phy.bandwidth)?;
        if subchannels > 16 {
            return None;
        }
        let segments = usize::try_from(subchannels.div_ceil(4)).ok()?;
        let ru = &phy.ru;
        if ru[segments..].iter().any(|r| r.kind != 15) {
            return None;
        }
        let first = ru.iter().position(|r| r.kind != 15)?;
        let count = ru.iter().filter(|r| r.kind != 15).count();
        if count == 1 {
            return single_allocation(ru[first], first, subchannels.min(4))
                .or_else(|| wide_allocation(ru[first], first, segments));
        }
        multi_allocation(ru, first, count)
    }
}
