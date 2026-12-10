// SPDX-License-Identifier: GPL-2.0-only
//! Read-only Wave 7 raw BDF and calibration provenance.
//!
//! The recovered PD2 format describes packed sections, not advertised RF
//! capabilities. Validation of the outer format is not authentication,
//! successful firmware application, or physical calibration qualification.

use core::{fmt, num::NonZeroU16};
use wireless_ieee80211::channel::Band;

use crate::ce_hw::Chip;

/// Maximum length of a raw image containing all three band sections.
pub const MAX_BYTES: usize = 0x2ec00;

const COMMON_BYTES: usize = 0xa000;
const BAND_BYTES: [usize; 3] = [0x5800, 0xe800, 0x10c00];
const BAND_MASK: usize = 0x192;
const CAL_VERSION: usize = 0x159;

/// Structural rejection of a raw Wave 7 board image or calibration pair.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// The input is shorter than its fixed header.
    Truncated,
    /// The band section mask is empty or contains unqualified bits.
    BandMask,
    /// Actual and mask-derived extents disagree.
    Length,
    /// The XOR of all little-endian halfwords is not 0xffff.
    Checksum,
    /// The board and calibration do not describe the same section geometry.
    BandMismatch,
}

/// Decoded board metadata, as read by stock firmware's BDF version report.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Metadata {
    /// Board format version, from offset 0x15d.
    pub format_version: u16,
    /// Reference design identifier, from offset 0x3e.
    pub reference_design: u8,
    /// Customer identifier, from offset 0x3f.
    pub customer: u8,
    /// Project identifier, from offset 0x40.
    pub project: u16,
    /// Board data revision, from offset 0x11.
    pub revision: u8,
    /// Stored software calibration version, if nonzero.
    ///
    /// Not the active firmware's reported version or a measured coefficient.
    pub calibration_version: Option<NonZeroU16>,
}

const fn half(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

const fn word(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

const fn band_index(band: Band) -> Option<usize> {
    match band {
        Band::Ghz2 => Some(0),
        Band::Ghz5 => Some(1),
        Band::Ghz6 => Some(2),
        _ => None,
    }
}

/// A checked immutable extent within the original raw file.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Section<'a> {
    offset: usize,
    bytes: &'a [u8],
}

impl fmt::Debug for Section<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Section")
            .field("offset", &self.offset)
            .field("length", &self.bytes.len())
            .finish()
    }
}

impl<'a> Section<'a> {
    /// Byte offset in the original file.
    #[must_use = "retain section location for provenance"]
    pub const fn offset(self) -> usize {
        self.offset
    }

    /// Borrow the validated section without copying.
    #[must_use = "use the exact original bytes"]
    pub const fn bytes(self) -> &'a [u8] {
        self.bytes
    }
}

/// A structurally validated raw BDF/calibration file.
///
/// Equality compares the complete original bytes, not just the weak
/// firmware XOR checksum or a header identifier.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Image<'a> {
    bytes: &'a [u8],
    mask: u8,
    metadata: Metadata,
}

impl fmt::Debug for Image<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Image")
            .field("header_length", &self.header_length())
            .field("length", &self.bytes.len())
            .field("band_mask", &self.mask)
            .field("metadata", &self.metadata)
            .finish()
    }
}

impl<'a> Image<'a> {
    /// Validate the complete raw file, not a prefix or a container.
    ///
    /// # Errors
    /// Missing header, unknown section bits, incorrect extent or checksum.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        let mask = *bytes.get(BAND_MASK).ok_or(Error::Truncated)?;
        if !(1..=7).contains(&mask) {
            return Err(Error::BandMask);
        }
        let length = BAND_BYTES
            .into_iter()
            .enumerate()
            .filter(|(index, _)| mask & (1 << index) != 0)
            .fold(COMMON_BYTES, |length, (_, size)| length + size);
        // The firmware computes the packed extent from the mask, both
        // for its checksum and its section pointers. The original 6 GHz
        // Wave 7 donor pair carries the preceding 5 GHz header length.
        // Preserve that word as evidence, never use it to clip the file.
        if bytes.len() != length {
            return Err(Error::Length);
        }
        let checksum = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .fold(0, |sum, &pair| sum ^ u16::from_le_bytes(pair));
        if checksum != u16::MAX {
            return Err(Error::Checksum);
        }
        let metadata = Metadata {
            format_version: half(bytes, 0x15d),
            reference_design: bytes[0x3e],
            customer: bytes[0x3f],
            project: half(bytes, 0x40),
            revision: bytes[0x11],
            calibration_version: NonZeroU16::new(half(bytes, CAL_VERSION)),
        };
        Ok(Self {
            bytes,
            mask,
            metadata,
        })
    }

    /// Borrow the complete original validated image.
    #[must_use = "preserve exact content identity"]
    pub const fn bytes(self) -> &'a [u8] {
        self.bytes
    }

    /// Raw header word at offset 8. This can describe a preceding
    /// template layout; it does not bound the firmware's packed image.
    #[must_use = "retain the original header word separately from the checked extent"]
    pub const fn header_length(self) -> u32 {
        word(self.bytes, 8)
    }

    /// Raw section-presence mask, not a radio capability bitmap.
    #[must_use = "distinguish format layout from RF support"]
    pub const fn band_mask(self) -> u8 {
        self.mask
    }

    /// Read-only metadata as stored in the artifact.
    #[must_use = "retain original board metadata"]
    pub const fn metadata(self) -> Metadata {
        self.metadata
    }

    /// The common section.
    #[must_use = "retain the original common-section extent"]
    pub fn common(self) -> Section<'a> {
        Section {
            offset: 0,
            bytes: &self.bytes[..COMMON_BYTES],
        }
    }

    /// A band section, or absence if the format has no such section.
    #[must_use = "absence is not a zero-filled calibration"]
    pub fn band(self, band: Band) -> Option<Section<'a>> {
        let index = band_index(band)?;
        if self.mask & (1 << index) == 0 {
            return None;
        }
        let offset = BAND_BYTES[..index]
            .iter()
            .enumerate()
            .filter(|(bit, _)| self.mask & (1 << bit) != 0)
            .fold(COMMON_BYTES, |offset, (_, size)| offset + size);
        Some(Section {
            offset,
            bytes: &self.bytes[offset..offset + BAND_BYTES[index]],
        })
    }
}

/// Exact boot-selected board/caldata provenance, retaining both borrowed blobs.
///
/// No equality shortcut based on checksum, version, chip, or band mask.
/// The boot owner may assign a fresh incarnation identifier to this exact
/// pair for consumers needing a compact calibration key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Profile<'a> {
    chip: Chip,
    board: Image<'a>,
    calibration: Option<Image<'a>>,
}

impl<'a> Profile<'a> {
    /// Bind validated artifacts to the physical chip selected by the boot owner.
    ///
    /// # Errors
    /// Present calibration has different packed section geometry.
    pub const fn new(
        chip: Chip,
        board: Image<'a>,
        calibration: Option<Image<'a>>,
    ) -> Result<Self, Error> {
        if let Some(calibration) = calibration
            && board.mask != calibration.mask
        {
            return Err(Error::BandMismatch);
        }
        Ok(Self {
            chip,
            board,
            calibration,
        })
    }

    /// Physical chip identity supplied by the existing boot owner.
    #[must_use = "do not infer the physical chip from the section mask"]
    pub const fn chip(self) -> Chip {
        self.chip
    }

    /// The selected original board template.
    #[must_use = "retain the template identity separately"]
    pub const fn board(self) -> Image<'a> {
        self.board
    }

    /// The original calibration artifact, when supplied.
    #[must_use = "distinguish a missing calibration from a present blob"]
    pub const fn calibration(self) -> Option<Image<'a>> {
        self.calibration
    }

    /// Report the statically recovered stock selective merge policy.
    ///
    /// A missing or zero-version calibration does not enter the merge.
    /// This does not claim that firmware actually executed the merge.
    #[must_use = "never infer applied calibration from a static policy"]
    pub fn merge_policy(self) -> Option<MergePolicy<'a>> {
        let calibration = self.calibration?;
        calibration.metadata.calibration_version?;
        Some(MergePolicy {
            board: self.board,
            calibration,
            skip: word(calibration.bytes, 0x185) & word(calibration.bytes, 0x189),
        })
    }
}

/// Source selected by the statically recovered firmware merge policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Source {
    /// Retain the original board template.
    Board,
    /// Select bytes from the calibration artifact.
    Calibration,
}

/// Meaning of a known merge range; common metadata offsets remain opaque.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Region {
    /// Common metadata range copied by firmware before selective regions.
    CommonMetadata,
    /// Crystal trim region.
    Crystal,
    /// Transmit power control region.
    TxPower,
    /// Receive gain region.
    RxGain,
    /// Angle-of-arrival region.
    AngleOfArrival,
}

/// Read-only candidate provenance for a single qualified merge range.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MergeRange<'a> {
    /// Region meaning.
    pub region: Region,
    /// Firmware-selected source, not a live application receipt.
    pub source: Source,
    /// Exact selected original-file extent.
    pub section: Section<'a>,
}

/// Static selective merge evidence (stock PD2 d024d0e0).
///
/// Only known ranges are exposed. This is intentionally not an image
/// merger or a way to program raw coefficients.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MergePolicy<'a> {
    board: Image<'a>,
    calibration: Image<'a>,
    skip: u32,
}

const COMMON_METADATA: [(usize, usize); 13] = [
    (0x16, 0x24),
    (0x3a, 4),
    (0x3f, 1),
    (0x11, 1),
    (0x42, 1),
    (0x164, 0x14),
    (0x180, 1),
    (0x159, 2),
    (0x190, 1),
    (0x191, 1),
    (0x18d, 2),
    (0x185, 4),
    (0x189, 4),
];

#[derive(Clone, Copy)]
struct BandRegion {
    offset: usize,
    length: usize,
    skip: u32,
}

const BAND_REGIONS: [[BandRegion; 3]; 3] = [
    [
        BandRegion {
            offset: 0x290,
            length: 0x1170,
            skip: 0x82,
        },
        BandRegion {
            offset: 0x1acc,
            length: 0xf0,
            skip: 0x2000,
        },
        BandRegion {
            offset: 0x3104,
            length: 0x190,
            skip: 0x0200_0000,
        },
    ],
    [
        BandRegion {
            offset: 0x632,
            length: 0x2a00,
            skip: 0x41,
        },
        BandRegion {
            offset: 0x43e2,
            length: 0x168,
            skip: 0x1000,
        },
        BandRegion {
            offset: 0x9bae,
            length: 0x4b0,
            skip: 0x0100_0000,
        },
    ],
    [
        BandRegion {
            offset: 0x5e6,
            length: 0x4544,
            skip: 0x104,
        },
        BandRegion {
            offset: 0x5f1e,
            length: 0x168,
            skip: 0x4000,
        },
        BandRegion {
            offset: 0xc65e,
            length: 0x578,
            skip: 0x0400_0000,
        },
    ],
];

impl<'a> MergePolicy<'a> {
    /// Whether either nonzero calibration reference word differs from the template.
    #[must_use = "preserve the firmware reference-mismatch evidence"]
    pub fn reference_mismatch(self) -> bool {
        [0x3a, 0x3c].into_iter().any(|offset| {
            let reference = half(self.calibration.bytes, offset);
            reference != 0 && reference != half(self.board.bytes, offset)
        })
    }

    fn range(self, region: Region, offset: usize, length: usize, skip: u32) -> MergeRange<'a> {
        let (source, image) = if self.skip & skip == 0 {
            (Source::Calibration, self.calibration)
        } else {
            (Source::Board, self.board)
        };
        MergeRange {
            region,
            source,
            section: Section {
                offset,
                bytes: &image.bytes[offset..offset + length],
            },
        }
    }

    /// Thirteen common metadata ranges in the firmware table order.
    #[must_use = "retain per-range provenance rather than copying the whole image"]
    pub fn common_metadata(self) -> impl Iterator<Item = MergeRange<'a>> {
        COMMON_METADATA
            .into_iter()
            .map(move |(offset, length)| self.range(Region::CommonMetadata, offset, length, 0))
    }

    /// Crystal trim region, conditionally selected by bit 31.
    #[must_use = "distinguish template from calibration trim values"]
    pub fn crystal(self) -> MergeRange<'a> {
        self.range(Region::Crystal, 0x66bc, 0xe8, 0x8000_0000)
    }

    /// Known per-band merge ranges in TPC, RX gain, angle-of-arrival order.
    #[must_use = "absent bands do not contain calibration regions"]
    pub fn band(self, band: Band) -> Option<[MergeRange<'a>; 3]> {
        let base = self.board.band(band)?.offset;
        let index = band_index(band)?;
        Some(core::array::from_fn(|i| {
            let rule = BAND_REGIONS[index][i];
            let region = [Region::TxPower, Region::RxGain, Region::AngleOfArrival][i];
            self.range(region, base + rule.offset, rule.length, rule.skip)
        }))
    }
}
