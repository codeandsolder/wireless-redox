// SPDX-License-Identifier: GPL-2.0-only
//! Read-only crystal trim evidence for Wave 7 IPQ5332 and QCN6432.
//!
//! The four recovered firmware images establish stored BDF offsets, distinct
//! PHY readback layouts and a nominal lookup table. They do not establish a
//! physical frequency response, clock sharing or settling time. The
//! diagnostic submodule describes a recovered host command and log format,
//! without authorizing live access or promoting logs to verified readback.

pub mod diagnostic;

use core::num::NonZeroU64;
use wireless_mac80211::telemetry::{Clock, Stamp};

use crate::{ce_hw::Chip, transport::Radio};

/// Invalid or stale oscillator evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Common board data does not contain both complete capacitor fields.
    Truncated,
    /// Configured half-ppm limit is outside the documented lookup domain.
    Limit,
    /// Observation belongs to another device, PHY, collector or chip.
    Scope,
    /// Observation uses a different clock incarnation or tick rate.
    Clock,
    /// Observation is repeated, out of order or half-range ambiguous.
    Order,
    /// Trim generation exhausted; start a fresh collector incarnation.
    Exhausted,
}

/// Original capacitor codes. Neither code is a frequency measurement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Codes {
    /// Input capacitor code.
    pub input: u16,
    /// Output capacitor code.
    pub output: u16,
}

/// Origin of the captured board bytes, independent of physical readback.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BoardSource {
    /// Original board template.
    Template,
    /// Device-specific factory calibration image.
    FactoryCalibration,
    /// Captured firmware in-memory board data, not proof of persistence.
    FirmwareMemory,
}

/// Stored board metadata with identity assigned by the board-data owner.
/// Raw codes are preserved even when outside the physical readback width.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BoardTrim {
    /// Exact board-content incarnation, not just a firmware board selector.
    pub board: NonZeroU64,
    /// Actual source of these bytes.
    pub source: BoardSource,
    /// Stored capacitor fields, not effective hardware values.
    pub codes: Codes,
}

impl BoardTrim {
    /// Decode from the beginning of a validated BDF common section.
    /// The caller's board-data owner validates length, checksum, selection
    /// and provenance before this projection; do not pass an arbitrary band
    /// section or a container header. No full BDF parser is duplicated here.
    ///
    /// # Errors
    /// The supplied section is too short for both complete fields.
    pub fn from_common(
        board: NonZeroU64,
        source: BoardSource,
        common: &[u8],
    ) -> Result<Self, Error> {
        let [a, b, c, d] = *common
            .get(0x66c4..0x66c8)
            .and_then(<[u8]>::first_chunk::<4>)
            .ok_or(Error::Truncated)?;
        Ok(Self {
            board,
            source,
            codes: Codes {
                input: u16::from_le_bytes([a, b]),
                output: u16::from_le_bytes([c, d]),
            },
        })
    }
}

/// Decoded offline PHY readback word.
///
/// Its producer must independently
/// establish the actual chip and that the capture represents a readback.
/// This type never authorizes reading or writing a hardware register.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Readback {
    chip: Chip,
    raw: u32,
}

impl Readback {
    /// Interpret an already captured word using its actual radio profile.
    #[must_use = "retain the original radio-specific readback"]
    pub const fn decode(chip: Chip, raw: u32) -> Self {
        Self { chip, raw }
    }

    /// Selected hardware layout.
    #[must_use = "retain the chip-specific readback provenance"]
    pub const fn chip(self) -> Chip {
        self.chip
    }

    /// Original captured register value, including unrelated bits.
    #[must_use = "preserve raw evidence for offline analysis"]
    pub const fn raw(self) -> u32 {
        self.raw
    }

    /// Decode the independently recovered PD1 or PD2 fields.
    #[must_use = "use the actual decoded capacitor codes"]
    pub const fn codes(self) -> Codes {
        // Both extracted values fit u16 by construction.
        match self.chip {
            Chip::Ipq5332 => Codes {
                input: ((self.raw >> 22) & 0x3ff) as u16,
                output: ((self.raw >> 13) & 0x1ff) as u16,
            },
            Chip::Qcn6432 => Codes {
                input: ((self.raw >> 20) & 0x3ff) as u16,
                output: ((self.raw >> 10) & 0x3ff) as u16,
            },
        }
    }
}

const LUT: [u8; 21] = [
    0, 3, 6, 9, 12, 15, 19, 22, 25, 28, 32, 35, 38, 41, 44, 47, 51, 54, 57, 61, 64,
];

/// Validated nominal request magnitude limit in half-ppm units.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limit(u16);

impl Limit {
    /// Static initializer observed in stock PD2, not a live configuration.
    pub const STOCK_PD2_INITIAL: Self = Self(8);
    /// Maximum magnitude represented by the recovered table.
    pub const TABLE_MAX: Self = Self(20);

    /// Reject out-of-range configuration rather than reproducing the
    /// firmware debug handler's modulo-21 aliasing.
    ///
    /// # Errors
    /// Value is outside 0..=20 half-ppm units.
    pub const fn new(half_ppm: u16) -> Result<Self, Error> {
        if half_ppm > Self::TABLE_MAX.0 {
            return Err(Error::Limit);
        }
        Ok(Self(half_ppm))
    }

    /// Configured nominal magnitude in half-ppm units.
    #[must_use = "retain the qualified configuration value"]
    pub const fn half_ppm(self) -> u16 {
        self.0
    }

    /// Magnitude selected by the firmware's saturating LUT before nonlinear
    /// capacitor boundary handling. The request's sign is not a measured
    /// physical frequency direction.
    #[must_use = "retain the nominal lookup magnitude, not an applied correction"]
    pub const fn model(self, requested_half_ppm: i16) -> Nominal {
        let magnitude = requested_half_ppm.unsigned_abs();
        let limit = self.0;
        let bounded = if magnitude > limit { limit } else { magnitude };
        Nominal {
            request_half_ppm: requested_half_ppm,
            steps: LUT[bounded as usize],
        }
    }
}

/// Nominal lookup result, not a live adjustment or a measured ratio.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Nominal {
    request_half_ppm: i16,
    steps: u8,
}

impl Nominal {
    /// Original signed request; sign has firmware request semantics only.
    #[must_use = "retain the original request provenance"]
    pub const fn request_half_ppm(self) -> i16 {
        self.request_half_ppm
    }

    /// Lookup magnitude in nominal code steps.
    #[must_use = "this is a lookup result, not an applied step count"]
    pub const fn steps(self) -> u8 {
        self.steps
    }

    /// Nominal magnitude in quarter-ppb units (625 per step).
    /// Do not use this as a measured clock-rate correction or uncertainty.
    #[must_use = "retain the exact nominal model units"]
    pub const fn nominal_quarter_ppb(self) -> u32 {
        self.steps as u32 * 625
    }
}

/// Original physical PHY and observation-stream incarnation.
/// The collector identity must be fresh when an owner is recreated, including
/// after a reset, so equal serials cannot alias older observations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    /// Exact boot-qualified radio.
    pub radio: Radio,
    /// Physical PHY incarnation assigned by its device owner.
    pub phy: NonZeroU64,
    /// Unique readback collector incarnation.
    pub collector: NonZeroU64,
    /// Actual hardware layout.
    pub chip: Chip,
}

/// Separate trim observation epoch, not a WLAN counter clock identity.
/// No measured frequency, cross-radio sharing or clock coupling is implied.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Epoch {
    scope: Scope,
    serial: NonZeroU64,
}

impl Epoch {
    /// Exact producer incarnation.
    #[must_use = "compare epochs only for the same producer"]
    pub const fn scope(self) -> Scope {
        self.scope
    }

    /// Monotonically increasing serial within the collector.
    #[must_use = "retain the observed trim epoch"]
    pub const fn serial(self) -> NonZeroU64 {
        self.serial
    }
}

/// One original readback observation at a qualified observation timestamp.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Observation {
    /// Collector, physical radio and PHY identity.
    pub scope: Scope,
    /// Original capture timestamp; not the moment of a physical transition.
    pub stamp: Stamp,
    /// Actual captured readback word.
    pub readback: Readback,
}

/// Accepted observation with its distinct trim epoch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Sample {
    epoch: Epoch,
    stamp: Stamp,
    readback: Readback,
}

impl Sample {
    /// Exact observation epoch.
    #[must_use = "invalidate dependent evidence at epoch boundaries"]
    pub const fn epoch(self) -> Epoch {
        self.epoch
    }

    /// Original timestamp.
    #[must_use = "retain the observation time, not an assumed change time"]
    pub const fn stamp(self) -> Stamp {
        self.stamp
    }

    /// Original readback.
    #[must_use = "retain actual observed codes and raw evidence"]
    pub const fn readback(self) -> Readback {
        self.readback
    }
}

/// Comparison of accepted discrete observations. Equal codes at two
/// observations never establish that the intervening interval was stable.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Update {
    /// First observation, including the first after a capture discontinuity.
    First(Sample),
    /// Observed equal codes; unrelated register bits may have changed.
    Equal {
        /// Earlier sample.
        previous: Sample,
        /// Later sample.
        current: Sample,
    },
    /// Code change observed between these two timestamps, exact time unknown.
    Changed {
        /// Last old observed value.
        previous: Sample,
        /// First new observed value and new epoch.
        current: Sample,
    },
}

/// Reason that readback continuity can no longer be trusted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Loss {
    /// Missing capture, dropped event or unknown interval.
    CaptureGap,
    /// Channel or calibration transition without qualified trim continuity.
    Reconfiguration,
    /// Firmware recovery or other discontinuity.
    Recovery,
}

/// Explicit capture discontinuity, even when subsequent codes are equal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Gap {
    /// Last observation, if present.
    pub previous: Option<Sample>,
    /// New epoch; old dependent evidence cannot assume continuity.
    pub epoch: Epoch,
    /// Original observed gap timestamp.
    pub stamp: Stamp,
    /// Actual cause reported by the producer.
    pub reason: Loss,
}

/// Serialized per-PHY readback tracker.
///
/// The adapter supplies the actual
/// capture stream and timestamp identity. This is not a trim controller or
/// a calibrated clock mapping, and makes no live access to firmware.
#[derive(Debug)]
pub struct Tracker {
    epoch: Epoch,
    clock: Clock,
    last_stamp: Option<Stamp>,
    last: Option<Sample>,
}

impl Tracker {
    /// Start a fresh collector with no evidence of the effective trim.
    #[must_use = "retain one serialized owner per observation stream"]
    pub const fn new(scope: Scope, clock: Clock) -> Self {
        Self {
            epoch: Epoch {
                scope,
                serial: NonZeroU64::MIN,
            },
            clock,
            last_stamp: None,
            last: None,
        }
    }

    /// Most recent accepted observation, absent after a discontinuity.
    /// It is not a claim that the value is still applied.
    #[must_use = "check whether the stream has any current evidence"]
    pub const fn last(&self) -> Option<Sample> {
        self.last
    }

    /// Current trim epoch, even when no readback is available.
    #[must_use = "retain the discontinuity identity"]
    pub const fn epoch(&self) -> Epoch {
        self.epoch
    }

    fn validate(&self, scope: Scope, stamp: Stamp, allow_equal: bool) -> Result<(), Error> {
        if scope != self.epoch.scope {
            return Err(Error::Scope);
        }
        if stamp.clock != self.clock {
            return Err(Error::Clock);
        }
        if let Some(previous) = self.last_stamp {
            let ticks = stamp.ticks.wrapping_sub(previous.ticks);
            if (!allow_equal && ticks == 0) || ticks >= 1_u64 << 63 {
                return Err(Error::Order);
            }
        }
        Ok(())
    }

    const fn next_epoch(&self) -> Result<Epoch, Error> {
        let Some(serial) = self.epoch.serial.checked_add(1) else {
            return Err(Error::Exhausted);
        };
        Ok(Epoch {
            serial,
            ..self.epoch
        })
    }

    /// Accept an actual readback; reject stale, unrelated or ambiguous input
    /// without changing state. Advance the separate trim epoch only on an
    /// observed code change or explicit loss, never based on nominal LUT.
    ///
    /// # Errors
    /// Wrong scope, chip or clock, invalid ordering or exhausted epoch.
    pub fn observe(&mut self, observation: Observation) -> Result<Update, Error> {
        self.validate(observation.scope, observation.stamp, false)?;
        if observation.readback.chip() != observation.scope.chip {
            return Err(Error::Scope);
        }
        let previous = self.last;
        let changed =
            previous.is_some_and(|sample| sample.readback.codes() != observation.readback.codes());
        let epoch = if changed {
            self.next_epoch()?
        } else {
            self.epoch
        };
        let current = Sample {
            epoch,
            stamp: observation.stamp,
            readback: observation.readback,
        };
        self.epoch = epoch;
        self.last_stamp = Some(current.stamp);
        self.last = Some(current);
        Ok(match previous {
            None => Update::First(current),
            Some(previous) if changed => Update::Changed { previous, current },
            Some(previous) => Update::Equal { previous, current },
        })
    }

    /// Explicitly invalidate the observed trim epoch at a discontinuity.
    /// No later observation can revalidate the earlier epoch merely by
    /// reporting equal codes. A different boot/collector needs a new tracker.
    ///
    /// # Errors
    /// Wrong scope or clock, invalid ordering or exhausted epoch.
    pub fn lose(&mut self, scope: Scope, stamp: Stamp, reason: Loss) -> Result<Gap, Error> {
        self.validate(scope, stamp, true)?;
        let epoch = self.next_epoch()?;
        let previous = self.last.take();
        self.epoch = epoch;
        self.last_stamp = Some(stamp);
        Ok(Gap {
            previous,
            epoch,
            stamp,
            reason,
        })
    }
}
