// SPDX-License-Identifier: GPL-2.0-only
//! Bounded robust affine envelopes, not an unqualified point regression.

use super::{
    CrossTime, Error, Interval, Pair, Result, Sample,
    math::{PPB, delta_ticks, inverse_ppb, product_ppb, slope_between, wander},
};
use crate::telemetry::Stamp;

/// Caller-qualified oscillator and observation limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    /// Maximum absolute affine rate error in parts per billion.
    pub drift_ppb: u32,
    /// Maximum additional residual rate from the source anchor, in ppb.
    pub wander_ppb: u32,
    /// Maximum number of arbitrarily corrupted samples in the window.
    pub outliers: usize,
    /// Minimum baseline between samples after trimming outliers.
    pub min_span_ns: u64,
    /// Maximum extension before and after the trimmed sample window.
    pub extrapolation_ns: u64,
}

#[derive(Clone, Copy, Debug)]
struct Point {
    x: Interval,
    y: Interval,
    delta: i64,
}

/// Caller-owned sample slot.
#[derive(Clone, Copy, Debug)]
pub struct Slot(Option<Point>);

impl Slot {
    /// Empty sample storage.
    pub const EMPTY: Self = Self(None);
}

/// Caller-owned fitting scratch for one pairwise constraint.
#[derive(Clone, Copy, Debug)]
pub struct Workspace {
    lo: i128,
    hi: i128,
}

impl Workspace {
    /// Unused workspace entry.
    pub const EMPTY: Self = Self { lo: 0, hi: 0 };
}

fn pairs(n: usize) -> Result<usize> {
    let other = n.saturating_sub(1);
    let (a, b) = if n % 2 == 0 {
        (n / 2, other)
    } else {
        (n, other / 2)
    };
    a.checked_mul(b).ok_or(Error::Capacity)
}

fn envelope(work: &mut [Workspace], budget: usize) -> Result<Interval> {
    if work.len() <= budget {
        return Err(Error::InsufficientEvidence);
    }
    let rank = work.len() - 1 - budget;
    let lo = work.select_nth_unstable_by_key(rank, |v| v.lo).1.lo;
    let hi = work.select_nth_unstable_by_key(budget, |v| v.hi).1.hi;
    Interval::new(lo, hi).map_err(|_| Error::Inconsistent)
}

/// Sliding-window estimator with externally allocated sample and fit storage.
///
/// Coverage assumes at most the configured number of gross outliers, correct
/// sample uncertainty, and an affine clock relation with the stated residual
/// wander bound. The residual is bounded by the stated ppb times the absolute
/// source time from the supplied anchor. All stamps must refer to times
/// within half a counter period of their respective anchors. The result is
/// a conservative outer envelope of admissible parameters, not proof that
/// the observations have a common inlier model. A caller must qualify the
/// resulting width for its intended use. No global time is inferred.
#[derive(Debug)]
pub struct Estimator<S> {
    pair: Pair,
    source: Stamp,
    target: Stamp,
    limits: Limits,
    slots: S,
    next: usize,
    len: usize,
}

impl<S: AsRef<[Slot]> + AsMut<[Slot]>> Estimator<S> {
    /// Initialize an empty estimator for exact clock incarnations and anchors.
    ///
    /// # Errors
    /// Invalid oscillator limits, wrong anchors or insufficient sample slots.
    pub fn new(
        pair: Pair,
        source: Stamp,
        target: Stamp,
        limits: Limits,
        mut slots: S,
    ) -> Result<Self> {
        if source.clock != pair.source.clock || target.clock != pair.target.clock {
            return Err(Error::Clock);
        }
        if i128::from(limits.drift_ppb) + i128::from(limits.wander_ppb) >= PPB {
            return Err(Error::Invalid);
        }
        let needed = limits
            .outliers
            .checked_mul(2)
            .and_then(|n| n.checked_add(2))
            .ok_or(Error::Capacity)?;
        if slots.as_ref().len() < needed {
            return Err(Error::Capacity);
        }
        slots.as_mut().fill(Slot::EMPTY);
        Ok(Self {
            pair,
            source,
            target,
            limits,
            slots,
            next: 0,
            len: 0,
        })
    }

    /// Maximum fitting scratch required for the supplied sample capacity.
    ///
    /// The pairwise constraint workspace grows quadratically with capacity;
    /// fitting selects two order statistics without sorting the workspace.
    ///
    /// # Errors
    /// Scratch size cannot be represented.
    pub fn required_workspace(capacity: usize) -> Result<usize> {
        Ok(pairs(capacity)?.max(capacity))
    }

    /// Number of retained observations.
    #[must_use = "inspect the current fitting window"]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether there are no retained observations.
    #[must_use = "inspect the current fitting window"]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn point(&self, rank: usize) -> Result<Point> {
        let cap = self.slots.as_ref().len();
        let head = if self.next >= self.len {
            self.next - self.len
        } else {
            cap - (self.len - self.next)
        };
        if rank >= self.len {
            return Err(Error::Invalid);
        }
        let index = if rank >= cap - head {
            rank - (cap - head)
        } else {
            head + rank
        };
        self.slots.as_ref()[index].0.ok_or(Error::Invalid)
    }

    /// Admit a paired observation, evicting the oldest when full.
    ///
    /// # Errors
    /// Wrong epoch, ambiguous interval, out-of-order source sample or overflow.
    /// No state is changed on rejection.
    pub fn push(&mut self, sample: Sample) -> Result<()> {
        let delta = delta_ticks(sample.source.anchor(), self.source)?;
        if self.len != 0 && delta < self.point(self.len - 1)?.delta {
            return Err(Error::OutOfOrder);
        }
        let x = sample.source.relative_to(self.source)?;
        let y = sample.target.relative_to(self.target)?;
        CrossTime::new(self.source, x).tick_bounds()?;
        CrossTime::new(self.target, y).tick_bounds()?;
        let y = y.expand(wander(x, self.limits.wander_ppb)?)?;
        let cap = self.slots.as_ref().len();
        self.slots.as_mut()[self.next] = Slot(Some(Point { x, y, delta }));
        self.next = (self.next + 1) % cap;
        self.len = (self.len + 1).min(cap);
        Ok(())
    }

    /// Produce a robust, outward-rounded parameter and validity envelope.
    ///
    /// # Errors
    /// Insufficient independent samples or baseline, insufficient scratch,
    /// incompatible parameter bounds or checked arithmetic failure.
    pub fn fit(&self, scratch: &mut [Workspace]) -> Result<Mapping> {
        let n = self.len;
        let f = self.limits.outliers;
        if n < 2 * f + 2 {
            return Err(Error::InsufficientEvidence);
        }
        let first = self.point(f)?.x;
        let last = self.point(n - 1 - f)?.x;
        let span = last
            .lower()
            .checked_sub(first.upper())
            .ok_or(Error::Overflow)?;
        if span <= 0 || span < i128::from(self.limits.min_span_ns) {
            return Err(Error::InsufficientEvidence);
        }
        if scratch.len() < Self::required_workspace(n)? {
            return Err(Error::Capacity);
        }
        let slope = self.fit_slope(scratch)?;
        let offset = self.fit_offset(slope, scratch)?;
        let extra = i128::from(self.limits.extrapolation_ns);
        let validity = Interval::new(first.lower(), last.upper())?.expand(extra)?;
        CrossTime::new(self.source, validity).tick_bounds()?;
        Ok(Mapping {
            pair: self.pair,
            source: self.source,
            target: self.target,
            drift: slope.sub(Interval::point(PPB))?,
            offset,
            validity,
            wander_ppb: self.limits.wander_ppb,
            sample_count: n,
            outliers: f,
        })
    }

    fn fit_slope(&self, scratch: &mut [Workspace]) -> Result<Interval> {
        let drift = i128::from(self.limits.drift_ppb);
        let prior = Interval::new(PPB - drift, PPB + drift)?;
        let mut count = 0;
        for i in 0..self.len {
            let a = self.point(i)?;
            for j in i + 1..self.len {
                let b = self.point(j)?;
                let (lo, hi) = slope_between(b.x.sub(a.x)?, b.y.sub(a.y)?, prior)?;
                scratch[count] = Workspace { lo, hi };
                count += 1;
            }
        }
        // Every pair of inliers is a valid constraint. Any pair touching an
        // outlier may be arbitrary; trim the maximum possible such pairs.
        let budget = count - pairs(self.len - self.limits.outliers)?;
        envelope(&mut scratch[..count], budget)
    }

    fn fit_offset(&self, slope: Interval, scratch: &mut [Workspace]) -> Result<Interval> {
        for (i, dst) in scratch[..self.len].iter_mut().enumerate() {
            let p = self.point(i)?;
            let bound = p.y.sub(product_ppb(p.x, slope)?)?;
            *dst = Workspace {
                lo: bound.lower(),
                hi: bound.upper(),
            };
        }
        envelope(&mut scratch[..self.len], self.limits.outliers)
    }

    /// Return the original allocation for reuse after an explicit epoch change.
    #[must_use = "retain caller-owned sample storage"]
    pub fn into_storage(self) -> S {
        self.slots
    }
}

/// Immutable clock-correlation envelope in the given anchor coordinates.
///
/// Copies retain their original epoch and validity. A caller must discard
/// mappings after an actual clock step, reset or other loss of qualification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Mapping {
    pair: Pair,
    source: Stamp,
    target: Stamp,
    drift: Interval,
    offset: Interval,
    validity: Interval,
    wander_ppb: u32,
    sample_count: usize,
    outliers: usize,
}

impl Mapping {
    /// Original directed clock pair.
    #[must_use = "retain the explicit clock pair"]
    pub const fn pair(self) -> Pair {
        self.pair
    }

    /// Source anchor for offset and validity coordinates.
    #[must_use = "retain source coordinates"]
    pub const fn source_anchor(self) -> Stamp {
        self.source
    }

    /// Target anchor for offset and projected time coordinates.
    #[must_use = "retain target coordinates"]
    pub const fn target_anchor(self) -> Stamp {
        self.target
    }

    /// Qualified affine drift range in ppb, relative to nominal tick rates.
    #[must_use = "use the full drift uncertainty"]
    pub const fn drift_ppb(self) -> Interval {
        self.drift
    }

    /// Signed offset in target nanoseconds at the source anchor.
    #[must_use = "retain the full offset uncertainty"]
    pub const fn offset_ns(self) -> Interval {
        self.offset
    }

    /// Inclusive validity interval in source nanoseconds relative to its anchor.
    #[must_use = "respect the qualified observation horizon"]
    pub const fn validity_ns(self) -> Interval {
        self.validity
    }

    /// Number of observations used by the envelope.
    #[must_use = "retain observation provenance"]
    pub const fn sample_count(self) -> usize {
        self.sample_count
    }

    /// Configured gross-outlier budget, not a measured outlier count.
    #[must_use = "retain the estimator's coverage assumptions"]
    pub const fn outlier_budget(self) -> usize {
        self.outliers
    }

    fn effective_slope(self) -> Result<Interval> {
        let wander = i128::from(self.wander_ppb);
        self.drift.add(Interval::new(PPB - wander, PPB + wander)?)
    }

    const fn check_validity(self, x: Interval) -> Result<()> {
        if x.lower() < self.validity.lower() || x.upper() > self.validity.upper() {
            return Err(Error::OutsideValidity);
        }
        Ok(())
    }

    /// Project a point or an interval, retaining all uncertainty.
    ///
    /// # Errors
    /// Wrong clock, ambiguous modular coordinate, validity violation or overflow.
    pub fn project(self, time: CrossTime) -> Result<CrossTime> {
        let x = time.relative_to(self.source)?;
        self.check_validity(x)?;
        let result = CrossTime::new(
            self.target,
            product_ppb(x, self.effective_slope()?)?.add(self.offset)?,
        );
        result.tick_bounds()?;
        Ok(result)
    }

    /// Project an explicitly qualified packet hardware timestamp.
    ///
    /// # Errors
    /// Different semantic source domain, or any interval projection failure.
    pub fn project_packet(self, packet: super::PacketTimestamp) -> Result<CrossTime> {
        if packet.domain() != self.pair.source {
            return Err(Error::Clock);
        }
        self.project(packet.time())
    }

    /// Project the target interval back into the qualified source clock.
    ///
    /// # Errors
    /// Wrong clock, ambiguous modular coordinate, validity violation or overflow.
    pub fn project_back(self, time: CrossTime) -> Result<CrossTime> {
        let y = time.relative_to(self.target)?;
        let x = inverse_ppb(y.sub(self.offset)?, self.effective_slope()?)?;
        self.check_validity(x)?;
        let result = CrossTime::new(self.source, x);
        result.tick_bounds()?;
        Ok(result)
    }
}
