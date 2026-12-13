// SPDX-License-Identifier: GPL-2.0-only
//! Explicit path-specific group-delay calibration; no vendor board constants.

use core::num::{NonZeroU8, NonZeroU32, NonZeroU64};

use crate::clock_correlation::{Direction, Radio};

use super::{Bounds, ClosedInterval, Error, Result};

/// Actual physical bandwidth, rather than a vendor bandwidth selector.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Width {
    /// 5 MHz.
    Mhz5,
    /// 10 MHz.
    Mhz10,
    /// 20 MHz.
    Mhz20,
    /// 40 MHz.
    Mhz40,
    /// 80 MHz.
    Mhz80,
    /// 160 MHz.
    Mhz160,
    /// 320 MHz.
    Mhz320,
}

impl Width {
    const fn khz(self) -> u32 {
        match self {
            Self::Mhz5 => 5_000,
            Self::Mhz10 => 10_000,
            Self::Mhz20 => 20_000,
            Self::Mhz40 => 40_000,
            Self::Mhz80 => 80_000,
            Self::Mhz160 => 160_000,
            Self::Mhz320 => 320_000,
        }
    }
}

/// A contiguous physical segment; 80+80 paths must identify their actual
/// ranging segment rather than treating two separated 80 MHz blocks as 160 MHz.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChannelPath {
    /// Configured segment centre in kHz.
    pub center_khz: NonZeroU32,
    /// Primary channel centre in kHz.
    pub primary_khz: NonZeroU32,
    /// Configured segment width.
    pub configured: Width,
    /// Dynamic bandwidth centre in kHz.
    pub dynamic_center_khz: NonZeroU32,
    /// Dynamic bandwidth selected for the exchange.
    pub dynamic: Width,
    /// Packet centre in kHz.
    pub packet_center_khz: NonZeroU32,
    /// Actual packet bandwidth.
    pub packet: Width,
}

impl ChannelPath {
    const fn contains(
        outer_center: NonZeroU32,
        outer: Width,
        inner_center: NonZeroU32,
        inner: Width,
    ) -> bool {
        let outer_width = outer.khz();
        let inner_width = inner.khz();
        if inner_width > outer_width {
            return false;
        }
        let offset = outer_center.get().abs_diff(inner_center.get());
        offset <= (outer_width - inner_width) / 2
    }

    /// Check nested contiguous segment geometry. This is not a regulatory
    /// authorization or a claim that a particular chipset supports the mode.
    /// # Errors
    /// A primary, dynamic or packet segment lies outside its parent.
    pub const fn validate(self) -> Result<()> {
        let primary = match self.configured {
            Width::Mhz5 | Width::Mhz10 => self.configured,
            _ => Width::Mhz20,
        };
        if !Self::contains(self.center_khz, self.configured, self.primary_khz, primary)
            || !Self::contains(
                self.center_khz,
                self.configured,
                self.dynamic_center_khz,
                self.dynamic,
            )
            || !Self::contains(
                self.dynamic_center_khz,
                self.dynamic,
                self.packet_center_khz,
                self.packet,
            )
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}

/// Qualified ranging transmission mode, including secure sounding state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    /// Legacy cooperative FTM.
    Ftm,
    /// Non-trigger-based 802.11az.
    NonTriggerBased {
        /// Secure sounding was actually negotiated and used.
        secure: bool,
    },
    /// Trigger-based 802.11az.
    TriggerBased {
        /// Secure sounding was actually negotiated and used.
        secure: bool,
    },
}

/// Observed physical preamble family.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Preamble {
    /// Legacy OFDM.
    Legacy,
    /// HT.
    Ht,
    /// VHT.
    Vht,
    /// HE.
    He,
    /// EHT.
    Eht,
    /// DMG.
    Dmg,
}

/// Physical training-field format, not a firmware selector.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LtfFormat {
    /// Legacy, HT or VHT training field.
    Legacy,
    /// HE/EHT 1x training field.
    OneX,
    /// HE/EHT 2x training field.
    TwoX,
    /// HE/EHT 4x training field.
    FourX,
}

/// Qualified training-field configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ltf {
    /// Actual physical format.
    pub format: LtfFormat,
    /// Actual repetition count, not the encoded wire value.
    pub repetitions: NonZeroU8,
}

/// Distinct calibrated correction contributions, in physical ps. Raw
/// firmware coefficient units must be decoded by the qualified adapter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Stage {
    /// Base path delay.
    Base,
    /// Frequency-dependent adjustment.
    Frequency,
    /// Primary channel or primary bandwidth adjustment.
    PrimaryBandwidth,
    /// Dynamic bandwidth adjustment.
    DynamicBandwidth,
    /// Packet bandwidth adjustment.
    PacketBandwidth,
    /// Chain-dependent adjustment.
    Chain,
    /// IQ processing adjustment.
    Iq,
    /// LPC processing adjustment.
    Lpc,
    /// Remaining qualified PHY processing stage.
    Processing,
    /// TX group delay.
    TxGroup,
    /// RX GIM delay.
    RxGim,
    /// Band-specific independent path offset.
    BandOffset,
    /// Temperature-dependent correction.
    Temperature,
    /// Preamble/LTF-dependent correction.
    Ltf,
}

impl Stage {
    const fn bit(self) -> u16 {
        1 << (self as u8)
    }
}

/// Exact set of required independently qualified correction components.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Stages(u16);

impl Stages {
    /// Specify every required stage, including base. Duplicate stages are
    /// rejected, preventing accidental double application.
    /// # Errors
    /// Missing base or duplicate stage.
    pub fn new(stages: &[Stage]) -> Result<Self> {
        let mut bits = 0;
        for stage in stages {
            let bit = stage.bit();
            if bits & bit != 0 {
                return Err(Error::Calibration);
            }
            bits |= bit;
        }
        if bits & Stage::Base.bit() == 0 {
            return Err(Error::Calibration);
        }
        Ok(Self(bits))
    }

    /// Whether a stage belongs to this explicitly required set.
    #[must_use = "check the required correction stage"]
    pub const fn contains(self, stage: Stage) -> bool {
        self.0 & stage.bit() != 0
    }
}

/// Exact applicability of a calibration; no cross-device or cross-context
/// reuse is implicit. Generation changes after recalibration or reset.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CalibrationKey {
    /// Device and physical radio incarnation.
    pub radio: Radio,
    /// Board/caldata identity (not a globally shared vendor coefficient table).
    pub board: NonZeroU64,
    /// Physical PHY/path incarnation within this radio.
    pub phy: NonZeroU64,
    /// Calibration generation within this board and device incarnation.
    pub generation: NonZeroU64,
    /// Physical TX or RX direction.
    pub direction: Direction,
    /// Observed active physical chain mask.
    pub chains: NonZeroU64,
    /// Channel and bandwidth context.
    pub channel: ChannelPath,
    /// Actual preamble family.
    pub preamble: Preamble,
    /// Actual training-field configuration, when established.
    pub ltf: Option<Ltf>,
    /// Measurement mode and security provenance.
    pub mode: Mode,
    /// Measured temperature in millidegrees Celsius, if available.
    pub temperature_mc: Option<i32>,
    /// Required calibrated contributions for this path.
    pub stages: Stages,
}

impl CalibrationKey {
    /// Check path geometry and consistency of required temperature evidence.
    /// # Errors
    /// Invalid channel geometry or missing required temperature/LTF evidence.
    pub fn validate(self) -> Result<()> {
        self.channel.validate()?;
        if (self.stages.contains(Stage::Temperature) && self.temperature_mc.is_none())
            || (self.stages.contains(Stage::Ltf) && self.ltf.is_none())
        {
            return Err(Error::Calibration);
        }
        Ok(())
    }
}

/// Signed additive correction and its uncertainty; a positive measured
/// hardware delay normally becomes a negative timestamp correction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Contribution {
    /// Exact correction stage.
    pub stage: Stage,
    /// Additive signed correction bounds in ps.
    pub correction_ps: Bounds,
}

impl Contribution {
    /// Convert qualified signed high-level 100-ps additive correction bounds.
    /// Raw PHY coefficient encodings must be decoded separately.
    /// # Errors
    /// Reversed bounds or conversion overflow.
    pub fn from_100ps(stage: Stage, lower_units: i64, upper_units: i64) -> Result<Self> {
        Ok(Self {
            stage,
            correction_ps: Bounds::from_wide(
                i128::from(lower_units) * 100,
                i128::from(upper_units) * 100,
            )?,
        })
    }
}

/// Borrowed complete calibration and its conservative signed sum.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Calibration<'a> {
    key: CalibrationKey,
    contributions: &'a [Contribution],
    total_ps: Bounds,
}

impl<'a> Calibration<'a> {
    /// Validate exact required stage coverage and sum corrections with their
    /// full uncertainty, without assuming independent errors.
    /// # Errors
    /// Invalid key, duplicate/missing/unexpected stages or arithmetic overflow.
    pub fn new(key: CalibrationKey, contributions: &'a [Contribution]) -> Result<Self> {
        key.validate()?;
        let mut seen = 0;
        let mut total = ClosedInterval::point(0_i128);
        for contribution in contributions {
            let bit = contribution.stage.bit();
            if seen & bit != 0 || !key.stages.contains(contribution.stage) {
                return Err(Error::Calibration);
            }
            seen |= bit;
            total = total
                .add(contribution.correction_ps.0.widen())
                .ok_or(Error::Overflow)?;
        }
        if seen != key.stages.0 {
            return Err(Error::Calibration);
        }
        Ok(Self {
            key,
            contributions,
            total_ps: Bounds::narrow(total)?,
        })
    }

    /// Exact calibrated physical context.
    #[must_use = "retain the exact calibration context"]
    pub const fn key(self) -> CalibrationKey {
        self.key
    }

    /// Original individual correction evidence.
    #[must_use = "retain individual calibrated contributions"]
    pub const fn contributions(self) -> &'a [Contribution] {
        self.contributions
    }

    /// Sum of additive correction intervals.
    #[must_use = "retain the full calibrated correction interval"]
    pub const fn total_ps(self) -> Bounds {
        self.total_ps
    }
}
