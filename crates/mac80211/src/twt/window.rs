// SPDX-License-Identifier: GPL-2.0-only
//! Wrap-safe TSF window geometry, independent of firmware or host ownership.

use super::{Error, Result};
use crate::telemetry::Stamp;
use core::num::NonZeroU64;

const HALF: u64 = 1 << 63;

/// TWT wire times and intervals are expressed in TSF microseconds.
pub const TSF_HZ: u64 = 1_000_000;

pub(super) fn delta(a: Stamp, b: Stamp) -> Result<i64> {
    if a.clock != b.clock {
        return Err(Error::Clock);
    }
    let raw = a.ticks.wrapping_sub(b.ticks);
    if raw == HALF {
        return Err(Error::Ambiguous);
    }
    Ok(i64::from_ne_bytes(raw.to_ne_bytes()))
}

pub(super) const fn shifted(anchor: Stamp, offset: i64) -> Stamp {
    Stamp {
        ticks: anchor.ticks.wrapping_add_signed(offset),
        ..anchor
    }
}

/// Conservative clock observation interval. Endpoints are ordered in the
/// same epoch and can straddle raw u64 rollover.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TimeRange {
    earliest: Stamp,
    latest: Stamp,
}

impl TimeRange {
    /// Create an interval, e.g. from outward-rounded clock correlation
    /// bounds. Never use an unrelated host timestamp as a TSF sample.
    /// # Errors
    /// Different epochs or negative/ambiguous interval.
    pub fn new(earliest: Stamp, latest: Stamp) -> Result<Self> {
        if delta(latest, earliest)? < 0 {
            return Err(Error::Invalid);
        }
        Ok(Self { earliest, latest })
    }

    /// Exact timestamp observation.
    #[must_use = "retain the timestamp's clock identity"]
    pub const fn point(stamp: Stamp) -> Self {
        Self {
            earliest: stamp,
            latest: stamp,
        }
    }

    /// Earliest possible time.
    #[must_use = "retain the full uncertainty bound"]
    pub const fn earliest(self) -> Stamp {
        self.earliest
    }

    /// Latest possible time.
    #[must_use = "retain the full uncertainty bound"]
    pub const fn latest(self) -> Stamp {
        self.latest
    }

    fn relative(self, anchor: Stamp) -> Result<(i64, i64)> {
        let lo = delta(self.earliest, anchor)?;
        let hi = lo
            .checked_add(delta(self.latest, self.earliest)?)
            .ok_or(Error::Ambiguous)?;
        Ok((lo, hi))
    }
}

/// Whether future periods are established implicitly by negotiation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Recurrence {
    /// Repeat at the negotiated interval.
    Implicit,
    /// Only the specified service period is known; future periods require
    /// additional qualified schedule information.
    Explicit,
}

/// Qualified schedule in exactly one TSF clock incarnation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Schedule {
    start: Stamp,
    interval: NonZeroU64,
    duration: NonZeroU64,
    recurrence: Recurrence,
}

impl Schedule {
    /// Construct a bounded negotiated schedule.
    /// # Errors
    /// Non-TSF tick rate, interval outside the unambiguous half-range,
    /// or duration exceeding the interval.
    pub const fn new(
        start: Stamp,
        interval_us: NonZeroU64,
        duration_us: NonZeroU64,
        recurrence: Recurrence,
    ) -> Result<Self> {
        if start.clock.hz.get() != TSF_HZ {
            return Err(Error::Clock);
        }
        if interval_us.get() >= HALF || duration_us.get() > interval_us.get() {
            return Err(Error::Invalid);
        }
        Ok(Self {
            start,
            interval: interval_us,
            duration: duration_us,
            recurrence,
        })
    }

    /// Original negotiated start time.
    #[must_use = "retain the exact negotiated clock and target time"]
    pub const fn start(self) -> Stamp {
        self.start
    }

    /// Nominal negotiated wake interval in microseconds.
    #[must_use = "retain the negotiated interval"]
    pub const fn interval_us(self) -> NonZeroU64 {
        self.interval
    }

    /// Nominal negotiated service duration in microseconds.
    #[must_use = "retain the negotiated service duration"]
    pub const fn duration_us(self) -> NonZeroU64 {
        self.duration
    }

    /// Whether further periods follow implicitly.
    #[must_use = "do not invent recurrence for explicit agreements"]
    pub const fn recurrence(self) -> Recurrence {
        self.recurrence
    }

    /// Replace the target time using the same clock epoch.
    /// # Errors
    /// Different clock incarnation or rate.
    pub fn retime(self, start: Stamp) -> Result<Self> {
        if start.clock != self.start.clock {
            return Err(Error::Clock);
        }
        Ok(Self { start, ..self })
    }

    /// Classify the entire observation interval relative to one schedule.
    ///
    /// The caller must qualify times within half a u64 period of the start
    /// anchor. This is only a prediction of negotiated windows.
    /// # Errors
    /// Foreign/ambiguous clock coordinates or unrepresentable next window.
    pub fn position(self, time: TimeRange) -> Result<Position> {
        let (lo, hi) = time.relative(self.start)?;
        if hi < 0 {
            return Ok(Position::Outside {
                next: Some(self.start),
            });
        }
        if lo < 0 {
            return Ok(Position::Uncertain);
        }
        let lo = u64::try_from(lo).map_err(|_| Error::Ambiguous)?;
        let hi = u64::try_from(hi).map_err(|_| Error::Ambiguous)?;
        let interval = self.interval.get();
        let duration = self.duration.get();
        let start = match self.recurrence {
            Recurrence::Implicit => lo - lo % interval,
            Recurrence::Explicit => 0,
        };
        let end = start + duration;
        if lo < end && hi < end {
            let start = i64::try_from(start).map_err(|_| Error::Ambiguous)?;
            let end = i64::try_from(end).map_err(|_| Error::Ambiguous)?;
            return Ok(Position::Inside(Window {
                start: shifted(self.start, start),
                end: shifted(self.start, end),
                remaining_us: u64::try_from(end).map_err(|_| Error::Ambiguous)? - hi,
            }));
        }
        if lo < end {
            return Ok(Position::Uncertain);
        }
        if self.recurrence == Recurrence::Explicit {
            return Ok(Position::Outside { next: None });
        }
        let next = start + interval;
        if hi >= next {
            return Ok(Position::Uncertain);
        }
        let next = i64::try_from(next).map_err(|_| Error::Ambiguous)?;
        Ok(Position::Outside {
            next: Some(shifted(self.start, next)),
        })
    }
}

/// One predicted service window, half-open in exact TSF coordinates.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Window {
    /// Inclusive start.
    pub start: Stamp,
    /// Exclusive end.
    pub end: Stamp,
    /// Guaranteed time before the end, using the latest observation bound.
    pub remaining_us: u64,
}

/// Relationship of the complete clock interval to negotiated windows.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Position {
    /// Entire observation interval lies within one service window.
    Inside(Window),
    /// Entire observation interval is outside all service windows.
    Outside {
        /// Next qualified start, absent after an explicit period ends.
        next: Option<Stamp>,
    },
    /// Observation straddles a boundary or different windows.
    Uncertain,
}
