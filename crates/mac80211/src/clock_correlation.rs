// SPDX-License-Identifier: GPL-2.0-only
//! Qualified, uncertainty-aware correlation of independent wireless clocks.
//!
//! Extends the telemetry Clock/Stamp model without changing its wire format.
//! Every mapping is between explicit clock incarnations; neither TSF nor a
//! firmware global counter is implicitly a host PHC or disciplined PTP time.

mod counter;
mod estimator;
mod math;

use crate::telemetry::{Clock, Stamp};
use core::num::NonZeroU64;
pub use counter::Counter;
pub use estimator::{Estimator, Limits, Mapping, Slot, Workspace};
use math::{HALF, relative_ns, relative_ticks};

/// Clock correlation or extension failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Invalid interval, counter width, or oscillator configuration.
    Invalid,
    /// Wrong or reused clock incarnation, including a different tick rate.
    Clock,
    /// A modular delta or output interval cannot be uniquely resolved.
    Ambiguous,
    /// A source sample arrived behind the current monotonic window.
    OutOfOrder,
    /// Too few qualified samples or insufficient time baseline.
    InsufficientEvidence,
    /// Declared uncertainty/outlier limits do not admit the fitted bounds.
    Inconsistent,
    /// Caller-provided bounded sample or fitting storage is insufficient.
    Capacity,
    /// The requested interval exceeds the mapping's explicit validity.
    OutsideValidity,
    /// Arithmetic or timestamp conversion is not representable.
    Overflow,
}

/// Checked clock operation.
pub type Result<T> = core::result::Result<T, Error>;

/// Exact physical radio incarnation and its owning device epoch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Radio {
    /// Device incarnation.
    pub device: NonZeroU64,
    /// Physical radio incarnation.
    pub radio: NonZeroU64,
}

/// Semantic kind of the qualified counter, not a claim about accuracy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Class {
    /// Radio or link timing synchronization function.
    Tsf {
        /// Original radio incarnation.
        radio: Radio,
        /// Optional exact link incarnation if the TSF is link-local.
        link: Option<NonZeroU64>,
    },
    /// Firmware global WLAN counter within this exact device.
    WlanGlobal(NonZeroU64),
    /// Independent device-wide hardware counter, not implicitly TSF,
    /// firmware global WLAN time, or any particular transmitting radio.
    DeviceCounter {
        /// Device incarnation.
        device: NonZeroU64,
        /// Original hardware counter identity.
        counter: NonZeroU64,
    },
    /// Independent packet hardware counter, not implicitly TSF.
    PacketCounter {
        /// Original radio incarnation.
        radio: Radio,
        /// Original counter identity, distinct from a queue/descriptor ID.
        counter: NonZeroU64,
    },
    /// Host monotonic time for the specified host incarnation.
    HostMonotonic(NonZeroU64),
    /// Actual host PTP hardware clock and its exact incarnation.
    HostPhc {
        /// Host incarnation.
        host: NonZeroU64,
        /// PHC incarnation.
        phc: NonZeroU64,
    },
    /// Host disciplined PTP time in an explicitly qualified timescale.
    HostPtp {
        /// Host incarnation.
        host: NonZeroU64,
        /// Timescale incarnation (including discontinuities/steps).
        timescale: NonZeroU64,
    },
}

/// Explicit semantic qualification of an existing telemetry clock.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Domain {
    /// Original epoch-qualified tick identity and frequency.
    pub clock: Clock,
    /// Qualified counter kind.
    pub class: Class,
}

/// Directed mapping between two different clock incarnations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Pair {
    source: Domain,
    target: Domain,
}

impl Pair {
    /// Construct a directed pair; equal domain IDs may never be reused to
    /// represent a different clock, rate, or semantic qualification.
    /// # Errors
    /// Source and target have the same incarnation ID.
    pub fn new(source: Domain, target: Domain) -> Result<Self> {
        if source.clock.domain == target.clock.domain {
            return Err(Error::Clock);
        }
        Ok(Self { source, target })
    }

    /// Exact source clock.
    #[must_use = "retain source identity when translating timestamps"]
    pub const fn source(self) -> Domain {
        self.source
    }

    /// Exact target clock.
    #[must_use = "retain target identity when translating timestamps"]
    pub const fn target(self) -> Domain {
        self.target
    }
}

/// Inclusive signed interval, used for nanoseconds relative to an explicit
/// anchor or for the dimensionless oscillator rate in parts per billion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Interval {
    lo: i128,
    hi: i128,
}

impl Interval {
    /// The exact zero interval.
    pub const ZERO: Self = Self { lo: 0, hi: 0 };

    /// Checked inclusive bounds.
    /// # Errors
    /// Reversed bounds.
    pub const fn new(lo: i128, hi: i128) -> Result<Self> {
        if lo > hi {
            return Err(Error::Invalid);
        }
        Ok(Self { lo, hi })
    }

    /// Inclusive lower bound.
    #[must_use = "retain the lower uncertainty bound"]
    pub const fn lower(self) -> i128 {
        self.lo
    }

    /// Inclusive upper bound.
    #[must_use = "retain the upper uncertainty bound"]
    pub const fn upper(self) -> i128 {
        self.hi
    }

    /// Whether this interval contains the exact signed value.
    #[must_use = "test the qualified uncertainty coverage"]
    pub const fn contains(self, value: i128) -> bool {
        value >= self.lo && value <= self.hi
    }

    /// Width of the inclusive bounds, in the same units.
    #[must_use = "measure the uncertainty width"]
    pub const fn width(self) -> u128 {
        self.hi.abs_diff(self.lo)
    }

    pub(super) fn add(self, other: Self) -> Result<Self> {
        Self::new(
            self.lo.checked_add(other.lo).ok_or(Error::Overflow)?,
            self.hi.checked_add(other.hi).ok_or(Error::Overflow)?,
        )
    }

    pub(super) fn sub(self, other: Self) -> Result<Self> {
        Self::new(
            self.lo.checked_sub(other.hi).ok_or(Error::Overflow)?,
            self.hi.checked_sub(other.lo).ok_or(Error::Overflow)?,
        )
    }

    pub(super) fn expand(self, amount: i128) -> Result<Self> {
        Self::new(
            self.lo.checked_sub(amount).ok_or(Error::Overflow)?,
            self.hi.checked_add(amount).ok_or(Error::Overflow)?,
        )
    }
}

/// Interval-valued timestamp in exactly one clock. Nanosecond bounds are
/// relative to the explicit anchor, never a global or Unix epoch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CrossTime {
    anchor: Stamp,
    ns: Interval,
}

impl CrossTime {
    /// Retain explicit anchor and inclusive nanosecond bounds.
    #[must_use = "retain the interval and original clock identity"]
    pub const fn new(anchor: Stamp, ns: Interval) -> Self {
        Self { anchor, ns }
    }

    /// Exact original tick observation, before measurement uncertainty.
    #[must_use = "retain the original tick observation"]
    pub const fn point(stamp: Stamp) -> Self {
        Self::new(stamp, Interval::ZERO)
    }

    /// Apply a signed compensation and symmetric measurement error bound,
    /// in nanoseconds relative to the original sample.
    #[must_use = "retain both compensation and measurement uncertainty"]
    pub fn around(stamp: Stamp, compensation_ns: i64, uncertainty_ns: u64) -> Self {
        let correction = i128::from(compensation_ns);
        let uncertainty = i128::from(uncertainty_ns);
        Self::new(
            stamp,
            Interval {
                lo: correction - uncertainty,
                hi: correction + uncertainty,
            },
        )
    }

    /// Original target-domain anchor.
    #[must_use = "retain the target clock and reference ticks"]
    pub const fn anchor(self) -> Stamp {
        self.anchor
    }

    /// Inclusive nanosecond bounds relative to the anchor.
    #[must_use = "use the full uncertainty interval rather than only its midpoint"]
    pub const fn ns(self) -> Interval {
        self.ns
    }

    /// Express the same interval relative to another stamp of this exact
    /// clock using outward-rounded rational tick conversion.
    /// # Errors
    /// Foreign clock, ambiguous modular delta or overflow.
    pub fn relative_to(self, anchor: Stamp) -> Result<Interval> {
        self.tick_bounds()?;
        let ns = relative_ns(self.anchor, anchor)?.add(self.ns)?;
        Self::new(anchor, ns).tick_bounds()?;
        Ok(ns)
    }

    /// Outward-rounded earliest/latest target stamps. The returned pair is
    /// ordered relative to the anchor; numerical u64 order may wrap.
    /// # Errors
    /// Overflow or an endpoint/interval at least half a u64 period away.
    pub fn tick_bounds(self) -> Result<[Stamp; 2]> {
        let ticks = relative_ticks(self.ns, self.anchor.clock.hz.get())?;
        let half = i128::from(HALF);
        if ticks.lo <= -half || ticks.hi >= half || ticks.width() >= u128::from(HALF) {
            return Err(Error::Ambiguous);
        }
        let lo = i64::try_from(ticks.lo).map_err(|_| Error::Overflow)?;
        let hi = i64::try_from(ticks.hi).map_err(|_| Error::Overflow)?;
        Ok([
            Stamp {
                ticks: self.anchor.ticks.wrapping_add_signed(lo),
                ..self.anchor
            },
            Stamp {
                ticks: self.anchor.ticks.wrapping_add_signed(hi),
                ..self.anchor
            },
        ])
    }
}

/// One simultaneous clock observation with explicit source and target
/// measurement intervals. No assumption of exact simultaneity is made.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Sample {
    /// Source measurement interval.
    pub source: CrossTime,
    /// Target measurement interval, including known compensation.
    pub target: CrossTime,
}

impl Sample {
    /// Original paired tick samples; the uncertainty bounds their relative
    /// measurement error, and signed compensation adjusts the target.
    #[must_use = "retain the compensated paired sample"]
    pub fn point(source: Stamp, target: Stamp, compensation_ns: i64, uncertainty_ns: u64) -> Self {
        Self {
            source: CrossTime::point(source),
            target: CrossTime::around(target, compensation_ns, uncertainty_ns),
        }
    }

    /// Source sampled between two target reads. Preserve the entire bracket
    /// instead of treating its midpoint as exact.
    /// # Errors
    /// Target epoch mismatch, reversed or ambiguous bracket, overflow.
    pub fn bracket(
        source: Stamp,
        before: Stamp,
        after: Stamp,
        compensation_ns: i64,
        uncertainty_ns: u64,
    ) -> Result<Self> {
        let delta = math::delta_ticks(after, before)?;
        if delta < 0 {
            return Err(Error::OutOfOrder);
        }
        let elapsed = relative_ns(after, before)?;
        let target = CrossTime::around(before, compensation_ns, uncertainty_ns);
        Ok(Self {
            source: CrossTime::point(source),
            target: CrossTime::new(before, target.ns.add(Interval::new(0, elapsed.hi)?)?),
        })
    }
}

/// Original packet timestamp direction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Direction {
    /// Transmit hardware event.
    Tx,
    /// Receive hardware event.
    Rx,
}

/// Qualified reference point of a packet hardware timestamp.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Boundary {
    /// Reference point not yet established by firmware or measurement.
    Unknown,
    /// Start of a PHY frame.
    PhyStart,
    /// End of a PHY frame.
    PhyEnd,
    /// Start of a MAC frame.
    MacStart,
    /// End of a MAC frame.
    MacEnd,
}

/// Raw packet hardware timestamp; not a host software completion timestamp
/// or an implicitly synchronized PTP measurement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PacketTimestamp {
    radio: Radio,
    direction: Direction,
    boundary: Boundary,
    domain: Domain,
    time: CrossTime,
}

impl PacketTimestamp {
    /// Validate the raw hardware clock and radio scope.
    /// # Errors
    /// Foreign clock/radio, or a host clock used as raw packet hardware evidence.
    pub fn new(
        radio: Radio,
        direction: Direction,
        boundary: Boundary,
        domain: Domain,
        time: CrossTime,
    ) -> Result<Self> {
        let local = match domain.class {
            Class::Tsf { radio: owner, .. } | Class::PacketCounter { radio: owner, .. } => {
                owner == radio
            }
            Class::WlanGlobal(device) | Class::DeviceCounter { device, .. } => {
                device == radio.device
            }
            Class::HostMonotonic(_) | Class::HostPhc { .. } | Class::HostPtp { .. } => false,
        };
        if !local || time.anchor.clock != domain.clock {
            return Err(Error::Clock);
        }
        time.tick_bounds()?;
        Ok(Self {
            radio,
            direction,
            boundary,
            domain,
            time,
        })
    }

    /// Original physical radio and device incarnation.
    #[must_use = "retain packet provenance"]
    pub const fn radio(self) -> Radio {
        self.radio
    }

    /// Original transmit or receive direction.
    #[must_use = "retain the hardware event direction"]
    pub const fn direction(self) -> Direction {
        self.direction
    }

    /// Original qualified packet reference point.
    #[must_use = "retain the packet timestamp reference point"]
    pub const fn boundary(self) -> Boundary {
        self.boundary
    }

    /// Original semantic hardware clock.
    #[must_use = "retain the hardware counter identity"]
    pub const fn domain(self) -> Domain {
        self.domain
    }

    /// Original timestamp interval.
    #[must_use = "retain timestamp uncertainty"]
    pub const fn time(self) -> CrossTime {
        self.time
    }
}
