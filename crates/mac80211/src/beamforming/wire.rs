// SPDX-License-Identifier: GPL-2.0-only
//! MIMO control bit fields: IEEE 802.11ac-2013 8-53c, HE 9.4.1.65,
//! EHT 802.11be-2024 9.4.1.72. No vendor metadata is accepted as MIMO control.

use super::{Error, MAX_SEGMENT_BYTES, Result, SEGMENTS};

/// On-air compressed feedback family, qualified by the action-frame owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Format {
    /// VHT compressed beamforming.
    Vht,
    /// HE compressed beamforming/CQI.
    He,
    /// EHT compressed beamforming/CQI.
    Eht,
}

/// Feedback interpretation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Feedback {
    /// Single-user compressed matrix.
    Su,
    /// Multi-user compressed matrix and exclusive differential SNR.
    Mu,
    /// Per-resource-unit quality report, not a steering matrix.
    Cqi,
}

/// Frequency coverage represented by the original on-air control.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Coverage {
    /// Entire VHT channel (160 and 80+80 are not distinguished by control).
    Vht,
    /// Inclusive HE 26-tone RU indices.
    He {
        /// First RU index.
        start: u8,
        /// Last RU index.
        end: u8,
        /// Optional disallowed 20 MHz subchannel bitmap.
        disallowed: Option<u8>,
    },
    /// EHT partial bandwidth bitmap and resolution bit.
    Eht(u16),
}

/// Invariant fields shared by all segments of a report.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Profile {
    format: Format,
    feedback: Feedback,
    columns: u8,
    rows: u8,
    width: u8,
    grouping: u8,
    codebook: bool,
    coverage: Coverage,
    dialog: u8,
}

/// Parameters negotiated before any sounding request is submitted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProfileSpec {
    /// On-air feedback family.
    pub format: Format,
    /// Feedback interpretation.
    pub feedback: Feedback,
    /// Number of reported spatial streams.
    pub columns: u8,
    /// Matrix rows; zero for CQI.
    pub rows: u8,
    /// Nominal channel bandwidth in MHz.
    pub width_mhz: u16,
    /// Grouping factor; zero for CQI.
    pub grouping: u8,
    /// Select the larger angle codebook; false for CQI.
    pub fine_codebook: bool,
    /// Requested feedback frequency coverage.
    pub coverage: Coverage,
    /// Six-bit on-air dialog token.
    pub dialog: u8,
}

impl Profile {
    /// Qualify a negotiated profile independently of received data.
    ///
    /// # Errors
    /// Unsupported dimensions, bandwidth, grouping or coverage.
    pub fn new(spec: ProfileSpec) -> Result<Self> {
        let width = match spec.width_mhz {
            20 => 0,
            40 => 1,
            80 => 2,
            160 => 3,
            320 => 4,
            _ => return Err(Error::Invalid),
        };
        let group = match (spec.format, spec.feedback, spec.grouping) {
            (_, Feedback::Cqi, 0) if spec.rows == 0 && !spec.fine_codebook => 0,
            (Format::Vht, Feedback::Su | Feedback::Mu, 1)
            | (Format::He | Format::Eht, Feedback::Su | Feedback::Mu, 4) => 0,
            (Format::Vht, Feedback::Su | Feedback::Mu, 2)
            | (Format::He | Format::Eht, Feedback::Su | Feedback::Mu, 16) => 1,
            (Format::Vht, Feedback::Su | Feedback::Mu, 4) => 2,
            _ => return Err(Error::Invalid),
        };
        Fields {
            columns: spec.columns,
            rows: spec.rows,
            width,
            group,
            codebook: spec.fine_codebook,
            feedback: match spec.feedback {
                Feedback::Su => 0,
                Feedback::Mu => 1,
                Feedback::Cqi => 2,
            },
            coverage: spec.coverage,
            dialog: spec.dialog,
        }
        .profile(spec.format)
    }

    /// On-air control family.
    #[must_use = "select the qualified on-air format"]
    pub const fn format(self) -> Format {
        self.format
    }
    /// Feedback type.
    #[must_use = "select the qualified feedback type"]
    pub const fn feedback(self) -> Feedback {
        self.feedback
    }
    /// Number of reported spatial streams/matrix columns.
    #[must_use = "respect the reported spatial stream count"]
    pub const fn columns(self) -> u8 {
        self.columns
    }
    /// Matrix rows; CQI has no matrix and returns zero.
    #[must_use = "respect the reported matrix dimensions"]
    pub const fn rows(self) -> u8 {
        self.rows
    }
    /// Nominal width in MHz. VHT 160 may be noncontiguous.
    #[must_use = "use the qualified channel width"]
    pub const fn width_mhz(self) -> u16 {
        20_u16 << self.width
    }
    /// Grouping factor; CQI has no compressed matrix grouping.
    #[must_use = "use the reported subcarrier grouping"]
    pub const fn grouping(self) -> u8 {
        self.grouping
    }
    /// Exact requested frequency coverage, not an RF-admission decision.
    #[must_use = "respect the requested frequency coverage"]
    pub const fn coverage(self) -> Coverage {
        self.coverage
    }
    /// Six-bit on-air token; not a lifetime or transport transaction ID.
    #[must_use = "match the on-air dialog token"]
    pub const fn dialog(self) -> u8 {
        self.dialog
    }

    /// Whether two reports describe the same measurement except for dialog token.
    #[must_use = "validate measurement compatibility"]
    pub fn same_measurement(self, other: Self) -> bool {
        Self {
            dialog: other.dialog,
            ..self
        } == other
    }

    /// Quantization bit widths for phi and psi, absent for CQI.
    #[must_use = "use the correct angle quantization"]
    pub const fn angle_widths(self) -> Option<(u8, u8)> {
        match (self.feedback, self.codebook) {
            (Feedback::Su, false) => Some((4, 2)),
            (Feedback::Su, true) => Some((6, 4)),
            (Feedback::Mu, false) => Some((7, 5)),
            (Feedback::Mu, true) => Some((9, 7)),
            (Feedback::Cqi, _) => None,
        }
    }

    /// Number of phi (and separately psi) angles per subcarrier matrix.
    #[must_use = "respect the encoded matrix dimensions"]
    pub const fn pairs(self) -> usize {
        let mut col = 0;
        let mut count = 0;
        while col < self.columns && col < self.rows {
            count += (self.rows - col - 1) as usize;
            col += 1;
        }
        count
    }
}

/// Decoded MIMO control plus segment identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Control {
    /// Fields that must remain invariant across segments.
    pub(super) profile: Profile,
    /// Number of segments after this segment (0 identifies the last).
    pub(super) remaining: u8,
    /// This segment begins the logical report.
    pub(super) first: bool,
}

/// An on-air response either carries a report segment or explicitly reports
/// no feedback. The latter has reserved profile fields, including its token.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Frame<'a> {
    /// A feedback segment; the payload is borrowed directly from the frame.
    Segment {
        /// Checked control and segmentation identity.
        control: Control,
        /// Original report fragment.
        payload: &'a [u8],
    },
    /// No feedback report. Associate only through independent transaction evidence.
    Empty,
}

const fn field(raw: u64, shift: u32, mask: u8) -> u8 {
    // All callers select at most eight bits.
    (raw >> shift).to_le_bytes()[0] & mask
}

#[derive(Clone, Copy)]
struct Fields {
    columns: u8,
    rows: u8,
    width: u8,
    group: u8,
    codebook: bool,
    feedback: u8,
    coverage: Coverage,
    dialog: u8,
}

impl Fields {
    fn parse(format: Format, raw: u64, disallowed: Option<u8>) -> Self {
        let f = |shift, mask| field(raw, shift, mask);
        match format {
            Format::Vht => Self {
                columns: f(0, 7) + 1,
                rows: f(3, 7) + 1,
                width: f(6, 3),
                group: f(8, 3),
                codebook: f(10, 1) != 0,
                feedback: f(11, 1),
                coverage: Coverage::Vht,
                dialog: f(18, 63),
            },
            Format::He => Self {
                columns: f(0, 7) + 1,
                rows: f(3, 7) + 1,
                width: f(6, 3),
                group: f(8, 1),
                codebook: f(9, 1) != 0,
                feedback: f(10, 3),
                coverage: Coverage::He {
                    start: f(16, 127),
                    end: f(23, 127),
                    disallowed,
                },
                dialog: f(30, 63),
            },
            Format::Eht => Self {
                columns: f(0, 15) + 1,
                rows: f(4, 15) + 1,
                width: f(8, 7),
                group: f(11, 1),
                codebook: f(36, 1) != 0,
                feedback: f(12, 3),
                coverage: Coverage::Eht(u16::from(f(21, 255)) | (u16::from(f(29, 1)) << 8)),
                dialog: f(30, 63),
            },
        }
    }

    fn profile(self, format: Format) -> Result<Profile> {
        let feedback = match self.feedback {
            0 => Feedback::Su,
            1 => Feedback::Mu,
            2 => Feedback::Cqi,
            _ => return Err(Error::Invalid),
        };
        let matrix = feedback != Feedback::Cqi;
        if self.columns == 0
            || self.columns > 8
            || self.width > 4
            || (format != Format::Eht && self.width > 3)
            || self.dialog > 63
            || (format == Format::Vht && !matrix)
            || !matches!(
                (format, self.coverage),
                (Format::Vht, Coverage::Vht)
                    | (Format::He, Coverage::He { .. })
                    | (Format::Eht, Coverage::Eht(_))
            )
            || (matrix && (self.rows > 8 || self.columns > self.rows))
            || (matrix && format != Format::Vht && self.rows < 2)
        {
            return Err(Error::Invalid);
        }
        let grouping = match (format, feedback) {
            (_, Feedback::Cqi) => 0,
            (Format::Vht, _) if self.group <= 2 => 1 << self.group,
            (Format::Vht, _) => return Err(Error::Invalid),
            (_, _) => 4 << (2 * self.group),
        };
        if format != Format::Vht && feedback == Feedback::Mu && grouping == 16 && !self.codebook {
            return Err(Error::Invalid);
        }
        self.validate_coverage()?;
        Ok(Profile {
            format,
            feedback,
            columns: self.columns,
            rows: if matrix { self.rows } else { 0 },
            width: self.width,
            grouping,
            codebook: matrix && self.codebook,
            coverage: self.coverage,
            dialog: self.dialog,
        })
    }

    fn validate_coverage(self) -> Result<()> {
        match self.coverage {
            Coverage::Vht => {}
            Coverage::He {
                start,
                end,
                disallowed,
            } => {
                let max = [8, 17, 36, 73][usize::from(self.width)];
                let allowed = (1_u16 << (1_u16 << self.width)) - 1;
                if start > end
                    || end > max
                    || disallowed.is_some_and(|bitmap| {
                        u16::from(bitmap) & !allowed != 0 || u16::from(bitmap) == allowed
                    })
                {
                    return Err(Error::Invalid);
                }
            }
            Coverage::Eht(partial) => {
                let resolution = partial & 1;
                let bitmap = partial >> 1;
                let count = 1_u16 << self.width.min(3);
                if resolution != u16::from(self.width == 4)
                    || bitmap == 0
                    || bitmap >= 1_u16 << count
                {
                    return Err(Error::Invalid);
                }
            }
        }
        Ok(())
    }
}

impl Control {
    /// Construct a qualified segment identity.
    ///
    /// # Errors
    /// Reserved segmentation or a segmented CQI report.
    pub fn new(profile: Profile, remaining: u8, first: bool) -> Result<Self> {
        if remaining > 7
            || (remaining == 7 && !first)
            || (profile.feedback == Feedback::Cqi && (first || remaining != 0))
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            profile,
            remaining,
            first,
        })
    }
    /// Report profile.
    #[must_use = "use the qualified feedback profile"]
    pub const fn profile(self) -> Profile {
        self.profile
    }
    /// Number of remaining segments.
    #[must_use = "track the remaining segment count"]
    pub const fn remaining(self) -> u8 {
        self.remaining
    }
    /// Whether this is the first report segment.
    #[must_use = "respect segment ordering"]
    pub const fn first(self) -> bool {
        self.first
    }

    /// Decode exactly the MIMO control prefix and return the untouched report.
    ///
    /// Reserved receive bits do not become semantic fields; a no-report
    /// response does not provide even a qualified dialog token.
    ///
    /// # Errors
    /// Invalid format, reserved dimensions, coverage or truncated control.
    pub fn decode(format: Format, bytes: &[u8]) -> Result<Frame<'_>> {
        let len = if format == Format::Vht { 3 } else { 5 };
        let (header, payload) = bytes.split_at_checked(len).ok_or(Error::Length)?;
        let mut raw = [0; 8];
        raw[..len].copy_from_slice(header);
        let raw = u64::from_le_bytes(raw);
        let shift = if format == Format::Eht { 17 } else { 12 };
        let remaining = field(raw, shift, 7);
        let first = field(raw, shift + 3, 1) != 0;
        if remaining == 7 && !first {
            return if payload.is_empty() {
                Ok(Frame::Empty)
            } else {
                Err(Error::Length)
            };
        }
        let (disallowed, payload) = if format == Format::He && field(raw, 36, 1) != 0 {
            let (extension, rest) = payload.split_at_checked(2).ok_or(Error::Length)?;
            (Some(extension[0]), rest)
        } else {
            (None, payload)
        };
        let profile = Fields::parse(format, raw, disallowed).profile(format)?;
        if profile.feedback == Feedback::Cqi && (first || remaining != 0) {
            return Err(Error::Invalid);
        }
        if payload.is_empty() || payload.len() > MAX_SEGMENT_BYTES {
            return Err(Error::Length);
        }
        Ok(Frame::Segment {
            control: Self::new(profile, remaining, first)?,
            payload,
        })
    }
}

/// Validated report dimensions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Geometry {
    profile: Profile,
    matrices: usize,
    snr_tones: usize,
    matrix_bits: usize,
    len: usize,
}

impl Geometry {
    /// Derive exact logical report geometry from the original MIMO control.
    ///
    /// # Errors
    /// Empty coverage or report exceeds the protocol segment bound.
    pub fn from_control(profile: Profile) -> Result<Self> {
        let (matrices, snr_tones) = super::geometry::counts(profile);
        let max_tones = usize::from(profile.width_mhz()) * 13;
        if matrices > max_tones || snr_tones > max_tones {
            return Err(Error::Invalid);
        }
        let columns = usize::from(profile.columns);
        let (matrix_bits, len) = if let Some((phi, psi)) = profile.angle_widths() {
            if matrices == 0 || (profile.feedback == Feedback::Mu) != (snr_tones != 0) {
                return Err(Error::Invalid);
            }
            let bits = matrices * profile.pairs() * usize::from(phi + psi);
            let len = columns + bits.div_ceil(8) + (snr_tones * columns * 4).div_ceil(8);
            (bits, len)
        } else {
            if matrices != 0 || snr_tones == 0 {
                return Err(Error::Invalid);
            }
            (0, (snr_tones * columns * 6).div_ceil(8))
        };
        if len == 0 || len > MAX_SEGMENT_BYTES * SEGMENTS {
            return Err(Error::Length);
        }
        Ok(Self {
            profile,
            matrices,
            snr_tones,
            matrix_bits,
            len,
        })
    }

    /// Original qualified control profile.
    #[must_use = "use the qualified feedback profile"]
    pub const fn profile(self) -> Profile {
        self.profile
    }
    /// Exact logical report byte length, excluding MIMO control.
    #[must_use = "validate the logical report length"]
    pub const fn len(self) -> usize {
        self.len
    }
    /// Whether this layout has no data (always false for valid geometry).
    #[must_use = "inspect the report length"]
    pub const fn is_empty(self) -> bool {
        self.len == 0
    }
    /// Number of matrix subcarriers.
    #[must_use = "bound matrix indexing"]
    pub const fn matrices(self) -> usize {
        self.matrices
    }
    /// Number of differential-SNR tones or CQI resource units.
    #[must_use = "bound SNR tone indexing"]
    pub const fn snr_tones(self) -> usize {
        self.snr_tones
    }
}

/// A quantized angle's semantic type.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AngleKind {
    /// Phase angle.
    Phi,
    /// Givens rotation angle.
    Psi,
}

/// One raw quantized matrix angle, with one-based matrix indices.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Angle {
    /// Phase or rotation.
    pub kind: AngleKind,
    /// Matrix row.
    pub row: u8,
    /// Matrix column.
    pub column: u8,
    /// Quantized unsigned value, not radians or raw channel phase.
    pub value: u16,
}

/// A complete borrowed logical report. Segment descriptors are copied; data
/// owners are not copied or reallocated. Bit fields may cross segment boundaries.
#[derive(Clone, Copy, Debug)]
pub struct Report<'a> {
    geometry: Geometry,
    segments: [&'a [u8]; SEGMENTS],
}

impl<'a> Report<'a> {
    /// Validate total length and segment bounds before exposing any field.
    ///
    /// # Errors
    /// Truncated, oversized or noncanonical segment descriptor array.
    pub fn new(geometry: Geometry, segments: [&'a [u8]; SEGMENTS]) -> Result<Self> {
        let mut len = 0;
        let mut ended = false;
        for segment in segments {
            if segment.is_empty() {
                ended = true;
                continue;
            }
            if ended || segment.len() > MAX_SEGMENT_BYTES {
                return Err(Error::Length);
            }
            len += segment.len();
        }
        if len != geometry.len {
            return Err(Error::Length);
        }
        Ok(Self { geometry, segments })
    }

    /// Qualified report geometry.
    #[must_use = "respect the qualified report geometry"]
    pub const fn geometry(self) -> Geometry {
        self.geometry
    }

    fn byte(self, mut index: usize) -> Option<u8> {
        for segment in self.segments {
            if let Some(value) = segment.get(index) {
                return Some(*value);
            }
            index -= segment.len();
        }
        None
    }

    fn bits(self, start: usize, width: u8) -> Option<u16> {
        let index = start / 8;
        let shift = start % 8;
        let low = self.byte(index)?;
        let high = if shift + usize::from(width) > 8 {
            self.byte(index + 1)?
        } else {
            0
        };
        Some((u16::from_le_bytes([low, high]) >> shift) & ((1 << width) - 1))
    }

    /// Average SNR in quarter-dB units (raw signed octet plus 88).
    /// Values -40 and 215 are saturation limits, not exact estimates.
    #[must_use = "use the reported SNR evidence"]
    pub fn average_snr_qdb(self, stream: usize) -> Option<i16> {
        let p = self.geometry.profile;
        if stream >= usize::from(p.columns) || p.feedback == Feedback::Cqi {
            return None;
        }
        Some(i16::from(i8::from_ne_bytes([self.byte(stream)?])) + 88)
    }

    /// Decode one matrix angle by transmission-order ordinal within a matrix.
    #[must_use = "use the decoded matrix angle"]
    pub fn angle(self, matrix: usize, mut ordinal: usize) -> Option<Angle> {
        let p = self.geometry.profile;
        let (phi, psi) = p.angle_widths()?;
        if matrix >= self.geometry.matrices || ordinal >= 2 * p.pairs() {
            return None;
        }
        let mut bit = usize::from(p.columns) * 8 + matrix * p.pairs() * usize::from(phi + psi);
        for col in 1..=p.columns.min(p.rows - 1) {
            let count = usize::from(p.rows - col);
            for (kind, width, start_row) in
                [(AngleKind::Phi, phi, col), (AngleKind::Psi, psi, col + 1)]
            {
                if ordinal < count {
                    return Some(Angle {
                        kind,
                        row: start_row + u8::try_from(ordinal).ok()?,
                        column: col,
                        value: self.bits(bit + ordinal * usize::from(width), width)?,
                    });
                }
                ordinal -= count;
                bit += count * usize::from(width);
            }
        }
        None
    }

    /// Raw four-bit MU differential SNR code; interpretation is relative to
    /// the average SNR of the corresponding stream.
    #[must_use = "use the reported differential SNR code"]
    pub fn delta_snr(self, tone: usize, stream: usize) -> Option<u8> {
        let p = self.geometry.profile;
        let columns = usize::from(p.columns);
        if p.feedback != Feedback::Mu || tone >= self.geometry.snr_tones || stream >= columns {
            return None;
        }
        let bit =
            (columns + self.geometry.matrix_bits.div_ceil(8)) * 8 + (tone * columns + stream) * 4;
        u8::try_from(self.bits(bit, 4)?).ok()
    }

    /// Signed differential SNR in dB. The endpoint codes represent the
    /// quantizer limits, not necessarily the exact physical difference.
    #[must_use = "use the decoded differential SNR"]
    pub fn delta_snr_db(self, tone: usize, stream: usize) -> Option<i8> {
        let code = self.delta_snr(tone, stream)?;
        Some(i8::from_ne_bytes([code << 4]) >> 4)
    }

    /// Raw six-bit CQI SNR code for a resource unit and spatial stream.
    #[must_use = "use the reported CQI code"]
    pub fn cqi(self, ru: usize, stream: usize) -> Option<u8> {
        let p = self.geometry.profile;
        let columns = usize::from(p.columns);
        if p.feedback != Feedback::Cqi || ru >= self.geometry.snr_tones || stream >= columns {
            return None;
        }
        u8::try_from(self.bits((ru * columns + stream) * 6, 6)?).ok()
    }

    /// Quantized CQI SNR in dB, with endpoint saturation at -10 and 53.
    /// The six-bit two's-complement code is offset by 22 dB.
    #[must_use = "use the decoded CQI SNR"]
    pub fn cqi_snr_db(self, ru: usize, stream: usize) -> Option<i8> {
        let code = self.cqi(ru, stream)?;
        Some((i8::from_ne_bytes([code << 2]) >> 2) + 22)
    }
}
