// SPDX-License-Identifier: GPL-2.0-only
//! Borrowed Gen3 spectral DMA report framing from the original Wave7 host.
//!
//! The OEM consumer selects a layout before reading a DMA report. Do not
//! infer the layout by trying both decoders, from the report's length, or
//! from a nominal channel width. Neither layout qualifies physical gain,
//! phase, clock rate, or calibrated bin power.

use super::Error;
use crate::ce_hw::Chip;

/// Independently selected original hardware report layout.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Layout {
    /// OEM format zero: 24-byte summary, 16-byte FFT body overhead.
    Compact,
    /// OEM format one: 40-byte summary, 24-byte FFT body overhead.
    Extended,
}

impl Layout {
    const fn summary_extent(self) -> usize {
        match self {
            Self::Compact => 24,
            Self::Extended => 40,
        }
    }

    const fn fft_overhead(self) -> usize {
        match self {
            Self::Compact => 16,
            Self::Extended => 24,
        }
    }

    const fn detector_limit(self) -> u8 {
        match self {
            Self::Compact => 3,
            Self::Extended => 2,
        }
    }
}

fn word(bytes: &[u8], offset: usize) -> Result<u32, Error> {
    let source = bytes.get(offset..offset + 4).ok_or(Error::Geometry)?;
    let raw = <[u8; 4]>::try_from(source).map_err(|_| Error::Geometry)?;
    Ok(u32::from_le_bytes(raw))
}

fn header(bytes: &[u8], tag: u8) -> Result<usize, Error> {
    let [low, high, actual, signature] = word(bytes, 4)?.to_le_bytes();
    if actual != tag || signature != 0xfa {
        return Err(Error::Wire);
    }
    Ok(usize::from(u16::from_le_bytes([low, high])) * 4)
}

/// Original spectral summary report. Raw header includes the length field
/// even on hardware that underreports summary length.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Summary<'a> {
    /// Original summary timestamp, not a host or cross-radio timestamp.
    pub timestamp: u32,
    /// Original hardware detector number.
    pub detector: u8,
    /// Original gain-change flag, at the selected layout's exact position.
    pub gain_change: bool,
    /// Entire fixed physical summary, including reserved and extension bytes.
    pub raw: &'a [u8],
}

/// Original search FFT header fields, retaining the hardware representation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Search<'a> {
    /// Original FFT timestamp.
    pub timestamp: u32,
    /// Original hardware detector number.
    pub detector: u8,
    /// FFT count field.
    pub fft_count: u8,
    /// Raw radar-check field, 12 or 14 bits according to layout.
    pub radar_check: u16,
    /// Signed 11-bit peak index.
    pub peak_index: i16,
    /// Original chain selector.
    pub chain: u8,
    /// Raw nine-bit base power field.
    pub base_power: u16,
    /// Raw eight-bit total gain field.
    pub total_gain: u8,
    /// Raw strong-bin count field.
    pub strong_bins: u8,
    /// Signed ten-bit peak magnitude code.
    pub peak_magnitude: i16,
    /// Raw average power field.
    pub average_power: u8,
    /// Raw relative power field.
    pub relative_power: u8,
    /// Complete original 24-byte search header.
    pub raw: &'a [u8],
}

const fn signed(raw: u16, bits: u32) -> i16 {
    // All callers pass a width <= 16 and a masked field of that width.
    let shift = 16 - bits;
    i16::from_ne_bytes((raw << shift).to_ne_bytes()) >> shift
}

/// Structurally decoded summary and search report. Borrows the CPU-visible
/// original mapping; no allocation, scaling, sample copying or DMA ownership
/// transition is performed by this parser.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Report<'a> {
    /// Selected original format.
    pub layout: Layout,
    /// Summary preceding this FFT.
    pub summary: Summary<'a>,
    /// Search FFT header.
    pub search: Search<'a>,
    /// Raw bin-area bytes, using the original host's layout-dependent
    /// length subtraction and common offset 24. Per-mode bin stride,
    /// in-band selection and physical scaling are separate qualifications.
    pub bin_area: &'a [u8],
    /// Remaining bytes inside the declared search TLV (eight bytes on
    /// the extended layout); no semantic assumptions.
    pub search_extension: &'a [u8],
    /// Remaining bytes of the original DMA extent, not part of this pair.
    /// This can include untouched mapping padding.
    pub remainder: &'a [u8],
}

impl<'a> Report<'a> {
    /// Parse the first summary/search pair in the original bounded buffer.
    ///
    /// The caller must have already admitted the exact DBR release and
    /// synchronized its mapping for CPU access. The summary physical stride
    /// is fixed by the selected format rather than the unreliable advertised
    /// summary length. The search length is in dwords, excluding its first
    /// eight bytes. No unqualified format guessing or bin normalization.
    ///
    /// # Errors
    /// Truncated physical header or declared search extent, wrong signature,
    /// wrong report ordering, invalid or mismatched detector, or an extent
    /// inconsistent with the selected layout.
    pub fn parse(layout: Layout, bytes: &'a [u8]) -> Result<Self, Error> {
        let (summary, rest) = bytes
            .split_at_checked(layout.summary_extent())
            .ok_or(Error::Geometry)?;
        // The OEM advances by fixed stride even when the summary declares
        // fewer words. Preserve this word and reject only an extent that
        // would run into the following search report.
        if header(summary, 2)? > summary.len() - 8 {
            return Err(Error::Geometry);
        }
        let info = word(summary, 8)?;
        let detector = ((info >> 29) & 3) as u8;
        if detector >= layout.detector_limit() {
            return Err(Error::Wire);
        }
        let summary = Summary {
            timestamp: word(summary, 0)?,
            detector,
            gain_change: match layout {
                Layout::Compact => word(summary, 16)? & (1 << 30) != 0,
                Layout::Extended => word(summary, 20)? & (1 << 16) != 0,
            },
            raw: summary,
        };
        let fft_body = header(rest, 3)?;
        let bin_len = fft_body
            .checked_sub(layout.fft_overhead())
            .ok_or(Error::Geometry)?;
        let (fft, remainder) = rest.split_at_checked(8 + fft_body).ok_or(Error::Geometry)?;
        let (raw, payload) = fft.split_at_checked(24).ok_or(Error::Geometry)?;
        let (bin_area, search_extension) =
            payload.split_at_checked(bin_len).ok_or(Error::Geometry)?;
        let info0 = word(raw, 8)?;
        let info1 = word(raw, 12)?;
        let info2 = word(raw, 16)?;
        if info0 & 3 != u32::from(detector) {
            return Err(Error::Wire);
        }
        let (radar_check, peak_index, chain, base_power, total_gain) = match layout {
            Layout::Compact => (
                (info0 >> 5) & 0xfff,
                (info0 >> 17) & 0x7ff,
                (info0 >> 28) & 7,
                info1 & 0x1ff,
                (info1 >> 9) & 0xff,
            ),
            Layout::Extended => (
                (info0 >> 5) & 0x3fff,
                (info0 >> 19) & 0x7ff,
                info1 & 7,
                (info1 >> 3) & 0x1ff,
                (info1 >> 12) & 0xff,
            ),
        };
        let search = Search {
            timestamp: word(raw, 0)?,
            detector,
            fft_count: ((info0 >> 2) & 7) as u8,
            radar_check: u16::try_from(radar_check).map_err(|_| Error::Wire)?,
            peak_index: signed(u16::try_from(peak_index).map_err(|_| Error::Wire)?, 11),
            chain: u8::try_from(chain).map_err(|_| Error::Wire)?,
            base_power: u16::try_from(base_power).map_err(|_| Error::Wire)?,
            total_gain: u8::try_from(total_gain).map_err(|_| Error::Wire)?,
            strong_bins: info2.to_le_bytes()[0],
            peak_magnitude: signed(((info2 >> 8) & 0x3ff) as u16, 10),
            average_power: ((info2 >> 18) & 0x7f) as u8,
            relative_power: (info2 >> 25) as u8,
            raw,
        };
        Ok(Self {
            layout,
            summary,
            search,
            bin_area,
            search_extension,
            remainder,
        })
    }
}

/// Original Wave7 static format selection. OEM target-type 35 (QCA5332)
/// and 39 (QCN6432) select the same extended report framing and dword
/// bin storage, but distinct detector-to-scan-mode tables.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Wave7Report<'a> {
    chip: Chip,
    report: Report<'a>,
}

impl<'a> Wave7Report<'a> {
    /// Decode the original chip-selected extended report.
    ///
    /// The chip must come from the physical boot owner, not the sample.
    /// No live feature/service admission follows from this static format.
    ///
    /// # Errors
    /// Malformed or truncated original report.
    pub fn parse(chip: Chip, bytes: &'a [u8]) -> Result<Self, Error> {
        let layout = match chip {
            Chip::Ipq5332 | Chip::Qcn6432 => Layout::Extended,
        };
        Ok(Self {
            chip,
            report: Report::parse(layout, bytes)?,
        })
    }

    /// Original physical format selector.
    #[must_use = "retain physical provenance"]
    pub const fn chip(self) -> Chip {
        self.chip
    }

    /// Original decoded headers and exact borrowed extents.
    #[must_use = "retain the original report metadata"]
    pub const fn report(self) -> Report<'a> {
        self.report
    }

    /// Raw detector bin dwords before report-mode selection, signed
    /// conversion, clamping, gain correction or physical interpretation.
    #[must_use = "retain raw bin codes, not inferred power"]
    pub fn bin_words(self) -> impl ExactSizeIterator<Item = u32> + 'a {
        // The wire length and layout subtraction are both in whole dwords.
        self.report
            .bin_area
            .as_chunks::<4>()
            .0
            .iter()
            .map(|&word| u32::from_le_bytes(word))
    }
}
