// SPDX-License-Identifier: GPL-2.0-only
//! Request 52 / TLV 193 calibration latency records from the four known
//! Wave 7 firmware producers. This is not the legacy host tag 168 layout.

pub mod comparison;

use super::{Context, word};
use crate::diagnostic_catalog::Profile;

/// Firmware request selector (read-only statistics).
pub const STATS_TYPE: u8 = 52;
/// Producer TLV tag.
pub const STATS_TAG: u16 = 193;
/// Exact size, including the four-byte TLV header.
pub const TLV_BYTES: usize = 1820;
/// Number of calibration groups.
pub const GROUPS: usize = 4;
/// Maximum number of emitted rows per group.
pub const ROW_CAPACITY: usize = 8;
const NAME_BYTES: usize = 32;
const ROW_BYTES: usize = 52;
const COUNTS_OFFSET: usize = 12;
const NAMES_OFFSET: usize = 28;
const ROWS_OFFSET: usize = 156;

/// Failure to decode an independently collected, image-qualified TLV.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Capture context identifies a different physical chip.
    WrongChip,
    /// Header or total length disagrees with the known producer.
    Length,
    /// Different TLV format.
    Tag,
    /// Count exceeds the group's physical capacity.
    Count,
    /// A populated group's name does not match the producer's name.
    Name,
    /// Calibration type is outside the producer's range or out of order.
    CalibrationType,
}

/// Exact group identities verified in all four firmware images.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GroupKind {
    /// Cold boot calibration.
    ColdBoot,
    /// Full channel switch.
    FullChannelSwitch,
    /// Scan channel switch.
    ScanChannelSwitch,
    /// DPD split calibration.
    DpdSplit,
}

const KINDS: [GroupKind; GROUPS] = [
    GroupKind::ColdBoot,
    GroupKind::FullChannelSwitch,
    GroupKind::ScanChannelSwitch,
    GroupKind::DpdSplit,
];

impl GroupKind {
    const fn name(self) -> &'static [u8] {
        match self {
            Self::ColdBoot => b"COLD_BOOT_CAL",
            Self::FullChannelSwitch => b"FULL_CHAN_SWITCH",
            Self::ScanChannelSwitch => b"SCAN_CHAN_SWITCH",
            Self::DpdSplit => b"DPD_SPLIT_CAL",
        }
    }
}

/// Named operation in the exact firmware's `CAL_STATS` type printer.
///
/// The four known producer images share this index namespace: the timing
/// accumulator and the independently printed state-machine statistics use
/// the same original calibration type byte. Some otherwise valid indices
/// route to the printer's generic `INVALID_CAL_ID` case; those remain raw
/// indices rather than being rejected or guessed to be unsupported.
/// The names identify the operation category, not execution or success.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation {
    /// Analog-to-digital converter.
    Adc,
    /// Digital-to-analog converter.
    Dac,
    /// Noise floor.
    NoiseFloor,
    /// Receive DC offset.
    Rxdco,
    /// Combined TX LO, TX IQ and RX IQ calibration.
    CombinedIq,
    /// Memoryless digital predistortion.
    DpdMemoryless,
    /// Digital predistortion with memory.
    DpdMemory,
    /// Implicit beamforming.
    Ibf,
    /// Original `PDET_AND_PAL` category.
    PdetAndPal,
    /// Original `RXDCO_IQ` category.
    RxdcoIq,
    /// Original `RXDCO_DTIM` category.
    RxdcoDtim,
    /// Bandwidth filter.
    BwFilter,
    /// Power amplifier droop.
    PaDroop,
    /// Receive spur.
    RxSpur,
}

impl Operation {
    /// Resolve only explicitly named indices in the four verified catalogs.
    /// No label is assigned to unnamed or out-of-range values.
    #[must_use = "retain the original index when its name is unknown"]
    pub const fn from_index(index: u32) -> Option<Self> {
        Some(match index {
            0 => Self::Adc,
            1 => Self::Dac,
            3 => Self::NoiseFloor,
            4 => Self::Rxdco,
            5 => Self::CombinedIq,
            13 => Self::DpdMemoryless,
            14 => Self::DpdMemory,
            15 => Self::Ibf,
            16 => Self::PdetAndPal,
            17 => Self::RxdcoIq,
            18 => Self::RxdcoDtim,
            21 => Self::BwFilter,
            23 => Self::PaDroop,
            25 => Self::RxSpur,
            _ => return None,
        })
    }

    /// The original firmware diagnostic label, excluding the format string.
    #[must_use = "preserve the qualified firmware label"]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Adc => "ADC",
            Self::Dac => "DAC",
            Self::NoiseFloor => "NOISE_FLOOR",
            Self::Rxdco => "RXDCO",
            Self::CombinedIq => "COMB_TXLO_TXIQ_RXIQ",
            Self::DpdMemoryless => "DPD_MEMORYLESS",
            Self::DpdMemory => "DPD_MEMORY",
            Self::Ibf => "IBF",
            Self::PdetAndPal => "PDET_AND_PAL",
            Self::RxdcoIq => "RXDCO_IQ",
            Self::RxdcoDtim => "RXDCO_DTIM",
            Self::BwFilter => "BWFILTER",
            Self::PaDroop => "PADROOP",
            Self::RxSpur => "RXSPUR",
        }
    }
}

/// One calibration type's accumulated producer counters.
///
/// Interval units are microseconds in all four exact producer images: the
/// accumulator and the explicitly microsecond-labelled calibration diagnostic
/// subtract readings from the same timer helper. These are original 32-bit
/// firmware values; clock accuracy and counter lifetime are not independently
/// qualified. Count is incremented before the operation, not exclusively on
/// completion. Missing rows must not be interpreted as zero.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Row {
    /// Raw calibration type index, in 0..=25.
    pub calibration_type: u32,
    /// Number of invocations.
    pub count: u32,
    /// Minimum recorded interval in microseconds. The initializer uses
    /// the all-ones sentinel before any recorded completion.
    pub min_us: u32,
    /// Maximum recorded interval in microseconds.
    pub max_us: u32,
    /// Last recorded interval in microseconds, or the low timer word
    /// sampled at the beginning of an in-progress operation. The producer
    /// does not include an independent in-progress indicator.
    pub last_us: u32,
    /// Accumulated recorded microseconds (original 32-bit counter).
    pub total_us: u32,
    /// Histogram interval in microseconds.
    pub histogram_interval_us: u32,
    /// Counts below interval, below twice interval, and at/above twice interval.
    pub histogram: [u32; 3],
    /// Last page-fault statistic.
    pub fault_last: u32,
    /// Accumulated page-fault statistic.
    pub fault_total: u32,
    /// Maximum page-fault statistic.
    pub fault_max: u32,
}

impl Row {
    /// Named category of this original type, if the firmware labels it.
    #[must_use = "keep the raw type index even when its label is absent"]
    pub const fn operation(self) -> Option<Operation> {
        Operation::from_index(self.calibration_type)
    }

    const fn decode(bytes: &[u8; ROW_BYTES]) -> Self {
        Self {
            count: word(bytes, 0),
            min_us: word(bytes, 4),
            max_us: word(bytes, 8),
            last_us: word(bytes, 12),
            total_us: word(bytes, 16),
            histogram_interval_us: word(bytes, 20),
            histogram: [word(bytes, 24), word(bytes, 28), word(bytes, 32)],
            fault_last: word(bytes, 36),
            fault_total: word(bytes, 40),
            fault_max: word(bytes, 44),
            calibration_type: word(bytes, 48),
        }
    }
}

/// A populated or empty group, borrowing only its emitted rows.
#[derive(Clone, Copy, Debug)]
pub struct Group<'a> {
    /// Group identity from its fixed producer index.
    pub kind: GroupKind,
    rows: &'a [u8],
}

impl<'a> Group<'a> {
    /// Iterate over emitted calibration types, in increasing type order.
    pub fn rows(self) -> impl ExactSizeIterator<Item = Row> + 'a {
        self.rows.as_chunks::<ROW_BYTES>().0.iter().map(Row::decode)
    }
}

/// Image-qualified, capture-owned, borrowed calibration latency snapshot.
#[derive(Clone, Copy, Debug)]
pub struct Report<'a> {
    /// Exact firmware catalog of the producer.
    pub profile: Profile,
    /// Independently supplied collection context.
    pub context: Context,
    bytes: &'a [u8],
}

impl<'a> Report<'a> {
    /// Decode exactly one complete TLV, never a partial transport fragment.
    ///
    /// The caller owns transport correlation and identifies the image and
    /// collection context. Reserved bytes and inactive slots remain raw.
    /// No atomicity, calibration success, cache hit or independent clock accuracy is inferred.
    ///
    /// # Errors
    /// Rejects different chips, tags, lengths and inconsistent active groups.
    pub fn decode(profile: Profile, context: Context, bytes: &'a [u8]) -> Result<Self, Error> {
        if profile.chip() != context.chip {
            return Err(Error::WrongChip);
        }
        if bytes.len() != TLV_BYTES {
            return Err(Error::Length);
        }
        let header = word(bytes, 0);
        if header & 0xfff != u32::from(STATS_TAG) {
            return Err(Error::Tag);
        }
        if (header >> 12) & 0xfff != 1816 {
            return Err(Error::Length);
        }
        for (index, kind) in KINDS.into_iter().enumerate() {
            let count = word(bytes, COUNTS_OFFSET + index * 4);
            let count = usize::try_from(count).map_err(|_| Error::Count)?;
            if count > ROW_CAPACITY {
                return Err(Error::Count);
            }
            if count != 0 {
                let name = &bytes[NAMES_OFFSET + index * NAME_BYTES..][..NAME_BYTES];
                if !name.starts_with(kind.name()) || name[kind.name().len()] != 0 {
                    return Err(Error::Name);
                }
            }
            let mut previous = None;
            let group = Self::group(bytes, index, kind, count);
            for row in group.rows() {
                if row.calibration_type > 25
                    || previous.is_some_and(|last| last >= row.calibration_type)
                {
                    return Err(Error::CalibrationType);
                }
                previous = Some(row.calibration_type);
            }
        }
        Ok(Self {
            profile,
            context,
            bytes,
        })
    }

    fn group(bytes: &'a [u8], index: usize, kind: GroupKind, count: usize) -> Group<'a> {
        let start = ROWS_OFFSET + index * ROW_CAPACITY * ROW_BYTES;
        Group {
            kind,
            rows: &bytes[start..start + count * ROW_BYTES],
        }
    }

    /// Access original bytes including unqualified words, padding and slots.
    #[must_use = "preserve raw capture evidence"]
    pub const fn raw(self) -> &'a [u8] {
        self.bytes
    }

    /// Iterate all four groups; empty groups contain no emitted rows.
    pub fn groups(self) -> impl ExactSizeIterator<Item = Group<'a>> {
        KINDS.into_iter().enumerate().map(move |(index, kind)| {
            let count = word(self.bytes, COUNTS_OFFSET + index * 4) as usize;
            Self::group(self.bytes, index, kind, count)
        })
    }
}
