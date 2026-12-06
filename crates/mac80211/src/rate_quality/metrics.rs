// SPDX-License-Identifier: GPL-2.0-only
//! Independent measured and inferred rate statistics with exact denominators.

use super::{Error, Window};
use crate::{telemetry::Stamp, wide_math};
use core::num::{NonZeroU64, NonZeroU128};

/// Exact count with its own denominator; unknown is not a zero count.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Fraction {
    /// Count of matching outcomes.
    pub count: u64,
    /// Count of eligible observations.
    pub total: NonZeroU64,
}

impl Fraction {
    /// Return the fraction in parts per thousand, rounded down.
    #[must_use = "retain the qualified rate-quality result"]
    pub fn permille(self) -> Option<u16> {
        if !self.valid() {
            return None;
        }
        u16::try_from(wide_math::div(
            u128::from(self.count) * 1000,
            NonZeroU128::from(self.total),
        ))
        .ok()
    }

    const fn valid(self) -> bool {
        self.count <= self.total.get()
    }

    fn add(self, other: Self) -> Option<Self> {
        Some(Self {
            count: self.count.checked_add(other.count)?,
            total: NonZeroU64::new(self.total.get().checked_add(other.total.get())?)?,
        })
    }
}

/// Paired quantities from exactly the same qualified observation intervals.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ByteAirtime {
    /// Original acknowledged payload bytes.
    pub delivered_bytes: u64,
    /// Actual or inferred airtime, according to the containing metric.
    pub airtime_ns: u64,
}

impl ByteAirtime {
    /// Payload bits per second of RF airtime, not wall-clock throughput.
    #[must_use = "retain the qualified rate-quality result"]
    pub fn bps(self) -> Option<u64> {
        let duration = NonZeroU64::new(self.airtime_ns)?;
        u64::try_from(wide_math::div(
            u128::from(self.delivered_bytes) * 8_000_000_000,
            NonZeroU128::from(duration),
        ))
        .ok()
    }

    fn add(self, other: Self) -> Option<Self> {
        Some(Self {
            delivered_bytes: self.delivered_bytes.checked_add(other.delivered_bytes)?,
            airtime_ns: self.airtime_ns.checked_add(other.airtime_ns)?,
        })
    }
}

/// Independently qualified measurements. A retry-incidence denominator is
/// original eligible MPDUs, not the number of transmissions.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Counts {
    /// Acknowledged MPDU attempts / actual MPDU attempts.
    pub success: Option<Fraction>,
    /// Estimated rate-chain attempts; never pooled into measured success.
    pub inferred_success: Option<Fraction>,
    /// Original MPDUs retried / eligible original MPDUs.
    pub retry: Option<Fraction>,
    /// Original MPDUs with RTS failure / eligible originals.
    pub rts_failure: Option<Fraction>,
    /// Original MPDUs with ACK failure / eligible originals.
    pub ack_failure: Option<Fraction>,
    /// Original MPDUs with BA failure / eligible originals.
    pub ba_failure: Option<Fraction>,
    /// Filtered original MPDUs (not RF failure).
    pub filtered: Option<u64>,
    /// Aborted original MPDUs (not RF failure).
    pub aborted: Option<u64>,
    /// Actual repeated MPDU transmission attempts.
    pub retry_attempts: Option<u64>,
    /// Actual attempted payload bytes including retries.
    pub attempted_bytes: Option<u64>,
    /// Actual payload bytes sent in repeated attempts.
    pub retry_bytes: Option<u64>,
    /// Actual delivered original payload bytes, never estimated from counts.
    pub delivered_bytes: Option<u64>,
    /// Actual measured airtime, including retries, in nanoseconds.
    pub airtime_ns: Option<u64>,
    /// Inferred airtime (not mixed with measured airtime).
    pub estimated_airtime_ns: Option<u64>,
}

impl Counts {
    pub(super) fn valid(self) -> bool {
        [
            self.success,
            self.inferred_success,
            self.retry,
            self.rts_failure,
            self.ack_failure,
            self.ba_failure,
        ]
        .into_iter()
        .flatten()
        .all(Fraction::valid)
            && !matches!((self.attempted_bytes, self.delivered_bytes), (Some(a), Some(d)) if d > a)
            && !matches!((self.attempted_bytes, self.retry_bytes), (Some(a), Some(r)) if r > a)
            && !matches!((self.success, self.retry_attempts), (Some(a), Some(r)) if r > a.total.get())
    }

    fn paired(self, airtime_ns: Option<u64>) -> Option<ByteAirtime> {
        Some(ByteAirtime {
            delivered_bytes: self.delivered_bytes?,
            airtime_ns: airtime_ns?,
        })
    }
}

/// One metric and exact interval coverage, all in the series clock.
/// Gaps and windows lacking this particular metric do not add coverage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Metric<T> {
    /// Independently pooled value.
    pub value: T,
    /// First contributing tick, not the series opening time.
    pub first_tick: u64,
    /// Last contributing tick, not the series closing time.
    pub last_tick: u64,
    /// Sum of contributing observation intervals in nanoseconds.
    pub coverage_ns: u64,
    /// Worst qualified timing uncertainty. Unknown remains unknown.
    pub uncertainty_ns: Option<u64>,
}

impl<T: Copy> Metric<T> {
    fn fresh(&self, now: Stamp, horizon: NonZeroU64) -> bool {
        now.elapsed_ns(Stamp {
            ticks: self.first_tick,
            ..now
        })
        .is_some_and(|age| age <= horizon.get())
            && now
                .elapsed_ns(Stamp {
                    ticks: self.last_tick,
                    ..now
                })
                .is_some()
    }

    fn update(
        previous: Option<Self>,
        value: Option<T>,
        window: &Window,
        duration: NonZeroU64,
        now: Stamp,
        horizon: NonZeroU64,
        add: impl FnOnce(T, T) -> Option<T>,
    ) -> Result<Option<Self>, Error> {
        let previous = previous.filter(|m| m.fresh(now, horizon));
        let Some(value) = value else {
            return Ok(previous);
        };
        let latest = Self {
            value,
            first_tick: window.start.ticks,
            last_tick: window.end.ticks,
            coverage_ns: duration.get(),
            uncertainty_ns: window.uncertainty_ns,
        };
        let Some(previous) = previous else {
            return Ok(Some(latest));
        };
        Ok(Some(Self {
            value: add(previous.value, value).ok_or(Error::Overflow)?,
            first_tick: previous.first_tick,
            coverage_ns: previous
                .coverage_ns
                .checked_add(duration.get())
                .ok_or(Error::Overflow)?,
            uncertainty_ns: previous
                .uncertainty_ns
                .zip(latest.uncertainty_ns)
                .map(|(a, b)| a.max(b)),
            ..latest
        }))
    }
}

/// Independently aged metrics. The paired efficiency fields pool only
/// simultaneous numerator and denominator evidence, not independent sums.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Metrics {
    /// Actual MPDU success ratio.
    pub success: Option<Metric<Fraction>>,
    /// Inferred MPDU success ratio.
    pub inferred_success: Option<Metric<Fraction>>,
    /// Actual original MPDU retry incidence.
    pub retry: Option<Metric<Fraction>>,
    /// RTS failure incidence.
    pub rts_failure: Option<Metric<Fraction>>,
    /// ACK failure incidence.
    pub ack_failure: Option<Metric<Fraction>>,
    /// BA failure incidence.
    pub ba_failure: Option<Metric<Fraction>>,
    /// Filtered MPDUs.
    pub filtered: Option<Metric<u64>>,
    /// Aborted MPDUs.
    pub aborted: Option<Metric<u64>>,
    /// Repeated MPDU transmission attempts.
    pub retry_attempts: Option<Metric<u64>>,
    /// Attempted payload bytes.
    pub attempted_bytes: Option<Metric<u64>>,
    /// Retried payload bytes.
    pub retry_bytes: Option<Metric<u64>>,
    /// Delivered original payload bytes.
    pub delivered_bytes: Option<Metric<u64>>,
    /// Actual measured airtime.
    pub airtime_ns: Option<Metric<u64>>,
    /// Inferred airtime.
    pub estimated_airtime_ns: Option<Metric<u64>>,
    /// Delivered bytes and actual airtime over the same intervals.
    pub measured_efficiency: Option<Metric<ByteAirtime>>,
    /// Delivered bytes and inferred airtime over the same intervals.
    pub estimated_efficiency: Option<Metric<ByteAirtime>>,
}

impl Metrics {
    pub(super) fn observe(
        &mut self,
        window: &Window,
        duration: NonZeroU64,
        now: Stamp,
        horizon: NonZeroU64,
    ) -> Result<(), Error> {
        // Compute all fields before mutation so overflow cannot leave a
        // partially observed interval.
        let counts = window.counts;
        macro_rules! field {
            ($name:ident, $add:path) => {
                Metric::update(
                    self.$name,
                    counts.$name,
                    window,
                    duration,
                    now,
                    horizon,
                    $add,
                )?
            };
        }
        *self = Self {
            success: field!(success, Fraction::add),
            inferred_success: field!(inferred_success, Fraction::add),
            retry: field!(retry, Fraction::add),
            rts_failure: field!(rts_failure, Fraction::add),
            ack_failure: field!(ack_failure, Fraction::add),
            ba_failure: field!(ba_failure, Fraction::add),
            filtered: field!(filtered, u64::checked_add),
            aborted: field!(aborted, u64::checked_add),
            retry_attempts: field!(retry_attempts, u64::checked_add),
            attempted_bytes: field!(attempted_bytes, u64::checked_add),
            retry_bytes: field!(retry_bytes, u64::checked_add),
            delivered_bytes: field!(delivered_bytes, u64::checked_add),
            airtime_ns: field!(airtime_ns, u64::checked_add),
            estimated_airtime_ns: field!(estimated_airtime_ns, u64::checked_add),
            measured_efficiency: Metric::update(
                self.measured_efficiency,
                counts.paired(counts.airtime_ns),
                window,
                duration,
                now,
                horizon,
                ByteAirtime::add,
            )?,
            estimated_efficiency: Metric::update(
                self.estimated_efficiency,
                counts.paired(counts.estimated_airtime_ns),
                window,
                duration,
                now,
                horizon,
                ByteAirtime::add,
            )?,
        };
        Ok(())
    }

    pub(super) fn expire(&mut self, now: Stamp, horizon: NonZeroU64) {
        macro_rules! expire {
            ($($name:ident),+ $(,)?) => {
                $(self.$name = self.$name.filter(|m| m.fresh(now, horizon));)+
            };
        }
        expire!(
            success,
            inferred_success,
            retry,
            rts_failure,
            ack_failure,
            ba_failure,
            filtered,
            aborted,
            retry_attempts,
            attempted_bytes,
            retry_bytes,
            delivered_bytes,
            airtime_ns,
            estimated_airtime_ns,
            measured_efficiency,
            estimated_efficiency
        );
    }
}
