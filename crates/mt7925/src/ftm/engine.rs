// SPDX-License-Identifier: GPL-2.0-only
//! Recovered TOAE PHY engine register geometry and preparation arithmetic.
//!
//! The August 2026 image programs two independently addressed banks and
//! loads an indexed coefficient RAM before measuring. These are native
//! transaction primitives, not an MCU exclusion or RF admission mechanism.
//! See docs/qualification/features/219-mt7925-engine.md.

mod coefficients;
mod preparation;
mod transaction;

pub use transaction::{
    CoefficientIo, CoefficientProgram, CoefficientSequence, EngineFailure, EngineFault,
    EngineHistory, EngineIo, EngineMeasurement, EngineOwner, EngineProgress, EngineTransaction,
    ReportInput, ReportIo, ReportMeasurement, ReportProgress, ReportTransaction, RetiredReport,
    RetirementError, SelectorReadback, measure,
};

pub use preparation::{PassConfig, Preparation};

use coefficients::{COARSE_DELTA, FILTER_MAP, FINAL_FILTER, FINE_DELTA};

use super::{PhyTimingInput, TimingInput};

/// Logical receive bank and physical PHY bank are independent selectors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Banks {
    logical: u8,
    physical: u8,
}

impl Banks {
    /// Address only the two recovered logical and physical bank domains.
    #[must_use = "retain both independently supplied bank indices"]
    pub const fn new(logical: u8, physical: u8) -> Option<Self> {
        if logical < 2 && physical < 2 {
            Some(Self { logical, physical })
        } else {
            None
        }
    }

    /// Logical bank from the report's metadata.
    #[must_use = "do not substitute the physical bank"]
    pub const fn logical(self) -> u8 {
        self.logical
    }

    /// Physical PHY bank from the caller's device context.
    #[must_use = "do not substitute the logical bank"]
    pub const fn physical(self) -> u8 {
        self.physical
    }

    /// Logical RX register, with the original 64 KiB bank stride.
    #[must_use = "use the physical MMIO address, not a BAR offset"]
    pub const fn logical_register(self, band_zero: u32) -> u32 {
        band_zero + (self.logical as u32) * 0x1_0000
    }

    /// Physical PHY register, with the original 1 MiB bank stride.
    #[must_use = "use the physical MMIO address, not a BAR offset"]
    pub const fn phy_register(self, band_zero: u32) -> u32 {
        band_zero + (self.physical as u32) * 0x10_0000
    }

    /// Original seven latched words and width configuration, e00ac9a0,
    /// e00ac97c and e00ac98e. These use the logical receive bank.
    #[must_use = "capture both complete observations before latch retirement"]
    pub const fn timing_ports(self) -> [u32; 8] {
        [
            self.logical_register(0x8308_0cb0),
            self.logical_register(0x8308_0cb4),
            self.logical_register(0x8308_0cb8),
            self.logical_register(0x8308_0cbc),
            self.logical_register(0x8308_0cc0),
            self.logical_register(0x8308_0cc4),
            self.logical_register(0x8308_0cc8),
            self.logical_register(0x8308_1000),
        ]
    }

    /// Original front-end gain, retained gain and flag words, e00ac736,
    /// e00ac8b8 and e00ac8ca. Unlike the latched words, these helpers
    /// use the physical-bank argument even for addresses in 8308xxxx.
    #[must_use = "retain independent front-end and latch provenance"]
    pub const fn front_end_ports(self) -> [u32; 3] {
        [
            self.phy_register(0x8308_0c40),
            self.phy_register(0x8308_0ce8),
            self.phy_register(0x8308_0cc8),
        ]
    }

    /// Indexed coefficient/sample selector and data port, e00ac346/e00ac748.
    #[must_use = "retain selector and data registers in the same physical bank"]
    pub const fn indexed_ports(self) -> [u32; 2] {
        [
            self.phy_register(0x830a_5e64),
            self.phy_register(0x830a_5e68),
        ]
    }

    /// Stage-control register, e00ac4c4/e00ac524/e00ac622.
    #[must_use = "use the owning physical bank"]
    pub const fn stage_control(self) -> u32 {
        self.phy_register(0x830a_5e60)
    }

    /// Fine-engine availability word. Bit 27 is the recovered fine-path gate.
    #[must_use = "availability is not a hardware ownership receipt"]
    pub const fn availability(self) -> u32 {
        self.phy_register(0x830a_5e88)
    }

    /// Firmware's busy-poll address. The original routines poll band zero,
    /// even when the control write uses a different physical bank.
    pub const BUSY_STATUS: u32 = 0x830a_5e88;

    /// Original initial-power and gain registers.
    #[must_use = "capture both values before the stage modifies initial power"]
    pub const fn strength_ports(self) -> [u32; 2] {
        [
            self.phy_register(0x830a_5e6c),
            self.phy_register(0x830a_5e18),
        ]
    }

    /// First register of the sixteen-word packed residual-power bank.
    #[must_use = "read the bank before stage cleanup"]
    pub const fn residual_base(self) -> u32 {
        self.phy_register(0x830a_5e9c)
    }

    /// Gate transformations of e00ac8dc with clock-safe ordering.
    ///
    /// Hardware controls show that logical +4 bit 1 set while +8 bit 1
    /// is clear stops the TX timing counter. Enable +8 first and
    /// disable +4 first, preserving both original masks and values.
    /// The caller must own both banks and verify each logical write
    /// before advancing to the next. This function performs no MMIO.
    #[must_use = "preserve unrelated register bits and gate ordering"]
    pub const fn enable(self, enabled: bool) -> [RegisterChange; 4] {
        let logical = if enabled { 0x2000_0002 } else { 0 };
        let physical = if enabled { 0xc } else { 0 };
        let a = RegisterChange::new(self.logical_register(0x8308_0004), 0x2000_0002, logical);
        let b = RegisterChange::new(self.logical_register(0x8308_0008), 0x2000_0002, logical);
        let (first, second) = if enabled { (b, a) } else { (a, b) };
        [
            first,
            second,
            RegisterChange::new(self.phy_register(0x830a_3050), 0xc, physical),
            RegisterChange::new(self.phy_register(0x830a_3054), 0xc, physical),
        ]
    }

    /// Exact mode-select write from e00ac810, not a generic bandwidth enum.
    /// Preserve high receive-control bits: the original C.LUI is signed.
    #[must_use = "apply only in the recovered engine transaction"]
    pub const fn receive_mode(self, mode: u8) -> Option<RegisterChange> {
        if mode > 4 {
            return None;
        }
        Some(RegisterChange::new(
            self.logical_register(0x8308_0ca4),
            !0xfffe_3fff,
            (mode as u32) << 14,
        ))
    }
}

/// One original firmware register transformation, without executing the write.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RegisterChange {
    address: u32,
    mask: u32,
    value: u32,
}

impl RegisterChange {
    const fn new(address: u32, mask: u32, value: u32) -> Self {
        Self {
            address,
            mask,
            value,
        }
    }

    /// Physical MMIO address.
    #[must_use = "translate through the device's register owner"]
    pub const fn address(self) -> u32 {
        self.address
    }

    /// Bits overwritten by the firmware expression.
    #[must_use = "preserve unrelated writable fields"]
    pub const fn mask(self) -> u32 {
        self.mask
    }

    /// Original value of the overwritten bits.
    #[must_use = "use this value with the recovered mask"]
    pub const fn value(self) -> u32 {
        self.value
    }

    /// Calculate the exact bus write for an observed register value.
    #[must_use = "this is a write value, not predicted readback of RO bits"]
    pub const fn apply(self, previous: u32) -> u32 {
        (previous & !self.mask) | self.value
    }
}

/// Raw inputs extracted by the ordinary non-alternate firmware parser.
///
/// The report and PHY words must come from the same still-latched
/// transaction. Decoding cannot prove this, nor establish RF admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EngineInput {
    /// Logical and physical bank indices.
    pub banks: Banks,
    /// Raw request nibble from TMR header, before special-case override.
    pub request: u8,
    /// ROM 845626 returns zero on the target image.
    pub mode: u8,
    /// PHY configuration bits 27:24.
    pub width: u8,
    /// PHY configuration bits 23:20.
    pub primary: u8,
    /// PHY word zero bits 29:27.
    pub signal_class: u8,
    /// PHY word one low eighteen bits.
    pub noise_signal: u32,
    /// Count of stream groups (word six bits 8:6 plus one).
    pub groups: u8,
    /// Count of set path bits in word six bits 13:10.
    pub chains: u8,
    /// Recovered workspace +0x16c, zero replaced by one.
    pub paths: u8,
    /// Timing-engine front-end field from 83080c40 bits 29:24.
    pub gain_class: u8,
    /// Original retained low 21 bits of 83080ce8.
    pub retained_gain: u32,
    /// Original bit 25 of 83080cc8.
    pub retained_flag: bool,
}

impl EngineInput {
    /// Decode the ordinary input geometry; alternate timestamp format
    /// is handled separately. No mode or bank is inferred from frequency.
    ///
    /// The physical bank is supplied by the device owner; the August
    /// CPU-report entry calls the parser with zero. The retained flag
    /// and PHY word six must agree when their original register addresses
    /// alias. Ordinary fine preparation excludes the special report
    /// dispatch and the alternate timestamp format. This decoder does not
    /// establish the physical ready/ownership gates or admit another bank.
    #[must_use = "keep raw decoder output separate from engine ownership"]
    pub const fn decode(
        report: TimingInput,
        phy: PhyTimingInput,
        physical: u8,
        gain_class_word: u32,
        retained_gain_word: u32,
        retained_flag_word: u32,
    ) -> Option<Self> {
        // e0060c8c first checks the report class. Class five uses the
        // separate e00607a4 readiness path; class eight is exempt from
        // flag nine, while all other ordinary classes require it.
        let class = (report.metadata >> 6) & 0xf;
        if class == 5 || (class != 8 && report.flags & (1 << 9) == 0) {
            return None;
        }
        // e0061302 takes special preparation on flag ten unless the
        // class is thirteen. e0061404 bypasses the fine engine for that
        // preparation; ordinary PHY format alone is not sufficient.
        if (class != 13 && report.flags & (1 << 10) != 0) || phy.alternate_format() {
            return None;
        }
        let Some(banks) = Banks::new((report.metadata >> 14) as u8, physical) else {
            return None;
        };
        if banks.timing_ports()[6] == banks.front_end_ports()[2]
            && phy.words[6] != retained_flag_word
        {
            return None;
        }
        let groups = ((phy.words[6] >> 6) & 7) as u8 + 1;
        let chains = ((phy.words[6] >> 10) & 0xf).count_ones().to_le_bytes()[0];
        let product = groups * chains;
        Some(Self {
            banks,
            request: (report.header & 0xf) as u8,
            mode: 0,
            width: phy.width_shift(),
            primary: ((phy.width_config >> 20) & 0xf) as u8,
            signal_class: ((phy.words[0] >> 27) & 7) as u8,
            noise_signal: phy.words[1] & 0x3_ffff,
            groups,
            chains,
            paths: if product == 0 { 1 } else { product },
            gain_class: ((gain_class_word >> 24) & 0x3f) as u8,
            retained_gain: retained_gain_word & 0x1f_ffff,
            retained_flag: retained_flag_word & (1 << 25) != 0,
        })
    }

    /// Original subchannel remapping table (DLM 022272cc).
    #[must_use = "reject an input outside the recovered coefficient table"]
    pub fn filter_index(self) -> Option<u8> {
        filter_index(self.width, self.primary)
    }

    /// Original front-end lookup table (DLM 0222e0bc).
    #[must_use = "do not guess a gain class for an unknown table index"]
    pub fn gain_compensation_class(self) -> Option<u8> {
        [0, 1, 2, 1, 3, 4, 1, 1]
            .get(usize::from(self.gain_class))
            .copied()
    }
}

/// Map raw width and primary field through the captured DLM table.
#[must_use = "do not index the table beyond its recovered extent"]
pub fn filter_index(width: u8, primary: u8) -> Option<u8> {
    if width > 4 || primary > 15 {
        return None;
    }
    FILTER_MAP
        .get(usize::from(width) * 16 + usize::from(primary))
        .copied()
}

/// One original coefficient RAM command. Index is the row start for the
/// auto-incremented first five blocks, and an explicit index for the filter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Coefficient {
    /// Original low thirteen bits of the signed coefficient.
    pub value: u16,
    /// Original index argument (not the expanded iteration counter).
    pub index: u16,
}

impl Coefficient {
    /// Exact indexed-port write: data bits 31:17, index bits 16:5,
    /// Bit 4 requests indexed selection, bits 3:1 select coefficient
    /// access. Preserve bit 0 as in e00ac346; the following set/clear
    /// operations read the port again rather than replaying this word.
    #[must_use = "retain the original index/command geometry and strobe"]
    pub const fn selector_word(self, previous: u32) -> u32 {
        ((self.value as u32) << 17) | ((self.index as u32) << 5) | 0x14 | (previous & 1)
    }
}

/// The two complete images produced by the recovered coefficient generator.
/// The five differential rows are invariant; only the sign of the final
/// 224 coefficients changes with the filter geometry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CoefficientImage {
    /// Original final filter.
    Normal,
    /// Negated final filter.
    Inverted,
}

/// Allocation-free expansion of the original 1,344 coefficient writes.
///
/// Data tables contain the compressed differential representation; this
/// iterator preserves the firmware's signed halfword wrap at each step.
#[derive(Clone, Debug)]
pub struct CoefficientUpload {
    position: usize,
    accumulator: i16,
    previous: i16,
    invert_filter: bool,
}

impl CoefficientUpload {
    /// Identify the complete coefficient RAM image, independent of iterator position.
    #[must_use = "Select the complete coefficient RAM image before programming it"]
    pub const fn image(&self) -> CoefficientImage {
        if self.invert_filter {
            CoefficientImage::Inverted
        } else {
            CoefficientImage::Normal
        }
    }

    fn final_coefficient(&self, index: usize) -> Option<Coefficient> {
        let coefficient = *FINAL_FILTER.get(index)?;
        let value = if self.invert_filter {
            coefficient.wrapping_neg()
        } else {
            coefficient
        };
        Some(Coefficient {
            value: value.cast_unsigned() & 0x1fff,
            index: u16::try_from(index + 224).ok()?,
        })
    }

    // Reissue an original nonzero explicit-index filter entry, not an
    // auto-incremented differential row. This distinguishes the final
    // selector from an ordinary complete upload without changing the image.
    pub(crate) fn marker(&self) -> Option<Coefficient> {
        self.final_coefficient(0)
    }

    /// Total number of indexed writes, each followed by a set/clear pulse.
    pub const COUNT: usize = 1_344;

    /// Prepare a complete upload from the original width/primary lookup.
    #[must_use = "stream the complete coefficient sequence in order"]
    pub fn new(width: u8, primary: u8) -> Option<Self> {
        let mapped = filter_index(width, primary)?;
        Some(Self {
            position: 0,
            accumulator: 0,
            previous: 0,
            invert_filter: width != 0 && mapped >= (1 << (width - 1)),
        })
    }
}

impl Iterator for CoefficientUpload {
    type Item = Coefficient;

    fn next(&mut self) -> Option<Self::Item> {
        let position = self.position;
        if position >= Self::COUNT {
            return None;
        }
        self.position += 1;
        if position >= 1_120 {
            return self.final_coefficient(position - 1_120);
        }
        let row = position / 224;
        let step = position % 224;
        match step {
            0 => self.accumulator = *[1024, 592, 787, 0x363e, 0x1735].get(row)?,
            1 => {
                self.previous = self.accumulator;
                self.accumulator = 0;
            }
            _ => {
                let (base, delta) = if step < 34 {
                    (176, *COARSE_DELTA.get(row * 32 + step - 2)?)
                } else {
                    let byte = *FINE_DELTA.get(row * 95 + (step - 34) / 2)?;
                    (4, if step % 2 == 0 { byte & 0xf } else { byte >> 4 })
                };
                self.previous = self
                    .previous
                    .wrapping_sub(base)
                    .wrapping_add(i16::from(delta));
                self.accumulator = self.accumulator.wrapping_sub(self.previous);
            }
        }
        Some(Coefficient {
            value: self.accumulator.cast_unsigned() & 0x1fff,
            index: u16::try_from(row * 224).ok()?,
        })
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = Self::COUNT - self.position;
        (remaining, Some(remaining))
    }
}

impl ExactSizeIterator for CoefficientUpload {}
impl core::iter::FusedIterator for CoefficientUpload {}

/// Indexed read command from e0061d58/e00ac346. Each completed stage
/// rereads the full prefix, five words for each of up to sixteen candidates.
#[must_use = "read the corresponding data port while the engine is active"]
pub const fn candidate_selector(candidate: u8, word: u8, previous: u32) -> Option<u32> {
    if candidate >= 16 || word >= 5 {
        return None;
    }
    Some(((candidate as u32 * 5 + word as u32) << 5) | 0x1a | (previous & 1))
}

/// State and FFT input shift programming for one refinement stage.
/// Algorithm zero is the physically observed ordinary firmware path;
/// algorithm one additionally uses eight or sixteen packed bank words.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StageConfig {
    /// Engine state number from the original 32-entry table.
    pub state: u8,
    /// Refinement index, zero through fifteen.
    pub stage: u8,
    /// Original low/high FFT shift words, before trigger.
    pub fft: [u32; 2],
}

impl StageConfig {
    /// Original e0061c48 state and FFT input configuration. Previous
    /// residual words are raw nineteen-bit fields, not scaled strengths.
    #[must_use = "use the prior stage's freshly captured residual bank"]
    pub fn new(algorithm: u8, stage: u8, initial: u32, previous: [u32; 16]) -> Option<Self> {
        if algorithm > 1 || stage >= 16 {
            return None;
        }
        let engine_state = match (algorithm, stage) {
            (0, 15) => 2,
            (0 | 1, 0) | (0, _) => 1,
            (1, 1) => 8,
            _ => 16,
        };
        let low_limit = initial.wrapping_mul(3) >> 2;
        let high_limit = initial.wrapping_mul(15) >> 4;
        let shift = |word: u32| {
            let word = word & 0x7_ffff;
            if word < low_limit {
                2_u32
            } else if word < high_limit {
                3
            } else {
                4
            }
        };
        let fft = if stage == 0 {
            [2, 0]
        } else if algorithm == 0 {
            [shift(previous[0]), 0]
        } else {
            let pack = |words: &[u32]| {
                words
                    .iter()
                    .enumerate()
                    .fold(0, |acc, (i, &word)| acc | (shift(word) << (i * 4)))
            };
            [
                pack(&previous[..8]),
                if stage == 1 { 0 } else { pack(&previous[8..]) },
            ]
        };
        Some(Self {
            state: engine_state,
            stage,
            fft,
        })
    }

    /// Exact original state/iteration write expression from e00ac622.
    #[must_use = "preserve the distinction between write value and hardware readback"]
    pub const fn state_word(self, previous: u32) -> u32 {
        (((previous & 0xffff_f07f) | ((self.state as u32) << 7)) & !0x78)
            | ((self.stage as u32) << 3)
    }
}
