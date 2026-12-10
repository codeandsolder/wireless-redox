// SPDX-License-Identifier: GPL-2.0-only
//! Bounded rolling evidence, with independently paired denominators.

use super::{Error, Identity, Key, Sample, Source, Window};
use crate::{
    telemetry::{Clock, Stamp},
    wide_math,
};
use core::num::{NonZeroU64, NonZeroU128};

/// Inclusive arithmetic bounds on an observed ratio, not statistical confidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Metric {
    /// Lower bound, rounded downward.
    pub lower: u64,
    /// Upper bound, rounded upward.
    pub upper: u64,
    /// Number of windows with both numerator and denominator known.
    pub windows: usize,
    /// Actual denominator lower bound (attempts or nanoseconds).
    pub denominator: u64,
}

#[derive(Clone, Copy, Debug, Default)]
struct Pair {
    numerator: u64,
    lower: u64,
    upper: u64,
    windows: usize,
}

impl Pair {
    fn add(&mut self, n: u64, lower: u64, upper: u64) -> Result<(), Error> {
        if lower == 0 {
            return Ok(());
        }
        self.numerator = self.numerator.checked_add(n).ok_or(Error::Overflow)?;
        self.lower = self.lower.checked_add(lower).ok_or(Error::Overflow)?;
        self.upper = self.upper.checked_add(upper).ok_or(Error::Overflow)?;
        self.windows += 1;
        Ok(())
    }

    fn count(&mut self, n: Option<u64>, d: Option<u64>) -> Result<(), Error> {
        if let Some((n, d)) = n.zip(d) {
            self.add(n, d, d)?;
        }
        Ok(())
    }

    fn metric(self, factor: u64) -> Result<Option<Metric>, Error> {
        let Some(lower) = NonZeroU128::new(u128::from(self.lower)) else {
            return Ok(None);
        };
        let upper = NonZeroU128::new(u128::from(self.upper)).ok_or(Error::Invalid)?;
        let scaled = u128::from(self.numerator) * u128::from(factor);
        Ok(Some(Metric {
            lower: u64::try_from(wide_math::div(scaled, upper)).map_err(|_| Error::Overflow)?,
            upper: u64::try_from(wide_math::ceil(scaled, lower)).map_err(|_| Error::Overflow)?,
            windows: self.windows,
            denominator: self.lower,
        }))
    }
}

/// Fresh evidence for one exact rate and size stratum.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Estimate {
    /// Total retained fresh windows.
    pub windows: usize,
    /// Age of newest retained window, in nanoseconds.
    pub age_ns: u64,
    /// Actual data MPDU failed-attempt ratio, parts per thousand.
    pub per: Option<Metric>,
    /// Actual data MPDU retry ratio, parts per thousand.
    pub retry: Option<Metric>,
    /// Unique acknowledged bytes / attempted bytes, parts per thousand.
    pub payload_efficiency: Option<Metric>,
    /// Measured acknowledged payload per attributed airtime, bits per second.
    pub airtime_bps: Option<Metric>,
    /// Inferred acknowledged payload per attributed airtime, separately.
    pub inferred_airtime_bps: Option<Metric>,
    /// Measured exclusive backlogged service, bits per second.
    pub service_bps: Option<Metric>,
}

#[derive(Default)]
pub(super) struct Accumulator {
    windows: usize,
    age_ns: u64,
    per: Pair,
    retry: Pair,
    payload: Pair,
    air: Pair,
    inferred_air: Pair,
    service: Pair,
}

impl Accumulator {
    pub(super) fn add(&mut self, sample: &Sample, age: u64) -> Result<(), Error> {
        self.age_ns = if self.windows == 0 {
            age
        } else {
            self.age_ns.min(age)
        };
        self.windows += 1;
        let counts = sample.counts;
        self.per.count(counts.failed_attempts, counts.attempts)?;
        self.retry.count(counts.retries, counts.attempts)?;
        self.payload
            .count(counts.delivered_bytes, counts.attempted_bytes)?;
        if let Some((bytes, duration)) = counts.delivered_bytes.zip(sample.airtime) {
            let (lo, hi, measured) = duration.bounds();
            let pair = if measured {
                &mut self.air
            } else {
                &mut self.inferred_air
            };
            pair.add(bytes, lo, hi)?;
        }
        if let Some((bytes, duration)) = counts.delivered_bytes.zip(sample.service) {
            let (lo, hi, measured) = duration.bounds();
            if measured {
                self.service.add(bytes, lo, hi)?;
            }
        }
        Ok(())
    }

    pub(super) fn finish(self) -> Result<Estimate, Error> {
        if self.windows == 0 {
            return Err(Error::Unmeasured);
        }
        Ok(Estimate {
            windows: self.windows,
            age_ns: self.age_ns,
            per: self.per.metric(1000)?,
            retry: self.retry.metric(1000)?,
            payload_efficiency: self.payload.metric(1000)?,
            airtime_bps: self.air.metric(8_000_000_000)?,
            inferred_airtime_bps: self.inferred_air.metric(8_000_000_000)?,
            service_bps: self.service.metric(8_000_000_000)?,
        })
    }
}

/// One caller-owned ring slot.
#[derive(Clone, Copy, Debug, Default)]
pub struct Slot {
    entry: Option<Entry>,
}

#[derive(Clone, Copy, Debug)]
struct Entry {
    end: Stamp,
    sample: Sample,
}

/// Fixed-capacity history for one canonical producer and exact peer context.
///
/// Old observations are evicted in arrival order. Only complete paired
/// denominators within the selected age limit contribute to each metric.
/// A new identity requires a new history; no counters survive retunes,
/// reassociation, chain changes or producer reset.
#[derive(Debug)]
pub struct History<'a> {
    identity: Identity,
    source: Source,
    clock: Clock,
    slots: &'a mut [Slot],
    next: usize,
    last: Option<(NonZeroU64, Stamp)>,
}

impl<'a> History<'a> {
    /// Initialize caller-provided storage, discarding previous observations.
    ///
    /// # Errors
    /// Empty storage or incomplete peer/link identity.
    pub fn new(
        identity: Identity,
        source: Source,
        clock: Clock,
        slots: &'a mut [Slot],
    ) -> Result<Self, Error> {
        if slots.is_empty() || !identity.valid() {
            return Err(Error::Invalid);
        }
        slots.fill(Slot::default());
        Ok(Self {
            identity,
            source,
            clock,
            slots,
            next: 0,
            last: None,
        })
    }

    /// The original exact identity.
    #[must_use = "compare against the current owner context"]
    pub const fn identity(&self) -> Identity {
        self.identity
    }

    /// The canonical accounting source.
    #[must_use = "use the same source when comparing measurements"]
    pub const fn source(&self) -> Source {
        self.source
    }

    /// Transactionally ingest a complete nonoverlapping measurement window.
    ///
    /// The original producer guarantees disjoint payload/attempt accounting.
    /// No packet and aggregate counter streams are ever combined here.
    ///
    /// # Errors
    /// Stale identity or sequence, overlapping or ambiguous clock interval,
    /// duplicate strata, invalid counters or a window larger than storage.
    pub fn ingest(&mut self, window: Window<'_>) -> Result<(), Error> {
        if window.identity != self.identity || window.source != self.source {
            return Err(Error::Stale);
        }
        if window.start.clock != self.clock || window.end.clock != self.clock {
            return Err(Error::Clock);
        }
        let duration = window.end.elapsed_ns(window.start).ok_or(Error::Clock)?;
        if duration == 0 || window.samples.is_empty() {
            return Err(Error::Invalid);
        }
        if let Some((last, end)) = self.last {
            if window.sequence <= last {
                return Err(Error::Stale);
            }
            window.start.elapsed_ns(end).ok_or(Error::Stale)?;
        }
        if window.samples.len() > self.slots.len() {
            return Err(Error::Full);
        }
        for (index, sample) in window.samples.iter().enumerate() {
            sample.validate()?;
            if window.samples[..index]
                .iter()
                .any(|other| other.key == sample.key)
            {
                return Err(Error::Invalid);
            }
            if sample.service.is_some_and(|d| d.bounds().0 > duration) {
                return Err(Error::Invalid);
            }
        }
        for sample in window.samples {
            self.slots[self.next].entry = Some(Entry {
                end: window.end,
                sample: *sample,
            });
            self.next = (self.next + 1) % self.slots.len();
        }
        self.last = Some((window.sequence, window.end));
        Ok(())
    }

    /// Estimate using fresh retained windows for exactly this rate/size key.
    ///
    /// # Errors
    /// Foreign clock, future observation, arithmetic overflow or no evidence.
    pub fn estimate(&self, key: Key, now: Stamp, max_age_ns: u64) -> Result<Estimate, Error> {
        self.accumulate(key, now, max_age_ns, false)
    }

    pub(super) fn baseline(
        &self,
        key: Key,
        now: Stamp,
        max_age_ns: u64,
    ) -> Result<Estimate, Error> {
        self.accumulate(key, now, max_age_ns, true)
    }

    /// Retained raw evidence, with original independent counts and timestamps.
    ///
    /// The iterator is in storage order, not chronological order.
    pub fn samples(&self) -> impl Iterator<Item = (Stamp, &Sample)> {
        self.slots
            .iter()
            .filter_map(|slot| slot.entry.as_ref().map(|e| (e.end, &e.sample)))
    }

    fn accumulate(
        &self,
        key: Key,
        now: Stamp,
        max_age_ns: u64,
        exact: bool,
    ) -> Result<Estimate, Error> {
        if now.clock != self.clock {
            return Err(Error::Clock);
        }
        if let Some((_, end)) = self.last {
            now.elapsed_ns(end).ok_or(Error::Clock)?;
        }
        let mut acc = Accumulator::default();
        for entry in self.slots.iter().filter_map(|slot| slot.entry.as_ref()) {
            if entry.sample.key == key && (!exact || entry.sample.comparison_qualified()) {
                let age = now.elapsed_ns(entry.end).ok_or(Error::Clock)?;
                if age <= max_age_ns {
                    acc.add(&entry.sample, age)?;
                }
            }
        }
        acc.finish()
    }
}
