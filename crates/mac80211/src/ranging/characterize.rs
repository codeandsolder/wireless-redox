// SPDX-License-Identifier: GPL-2.0-only
//! Bounded reference-path characterization.
//!
//! Empirical dispersion and a conservative error envelope are not
//! statistical confidence probabilities.

use core::num::{NonZeroU64, NonZeroUsize};

use super::{Bounds, Error, Measurement, Result, Timestamp};

/// One qualified exchange on an independently characterized reference path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReferenceObservation<'a> {
    /// Qualified exchange and its original uncertainty.
    pub measured: &'a Measurement<'a>,
    /// Original reference-path incarnation.
    pub reference: NonZeroU64,
    /// Independently established reference RTT bounds in ps.
    pub reference_rtt_ps: Bounds,
}

impl ReferenceObservation<'_> {
    fn residual(self) -> Result<Bounds> {
        if self.reference_rtt_ps.lower() < 0 {
            return Err(Error::Invalid);
        }
        self.measured.rtt_ps().sub(self.reference_rtt_ps)
    }
}

/// Caller-provided scratch entry; no allocations or quadratic duplicate scan.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReferenceScratch {
    identity: (u64, u64),
    residual: Bounds,
    deviation: u64,
}

impl ReferenceScratch {
    /// Initial storage value; overwritten by each characterization.
    pub const EMPTY: Self = Self {
        identity: (0, 0),
        residual: Bounds::point(0),
        deviation: 0,
    };
}

/// Robust empirical summary with explicit residual dispersion and rejection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Characterization {
    /// Median of residual midpoints, in ps.
    pub median_bias_ps: i64,
    /// Median absolute deviation of all residual midpoints, in ps.
    pub median_absolute_deviation_ps: u64,
    /// Number of accepted observations.
    pub inliers: usize,
    /// Number rejected by the caller's explicit residual gate.
    pub outliers: usize,
    /// Envelope of all accepted residual uncertainty intervals.
    pub observed_bias_ps: Bounds,
    /// Additional shared systematic error, not reduced by sample count.
    pub systematic_ps: Bounds,
    /// Full empirical bias envelope plus the shared systematic interval.
    pub bias_ps: Bounds,
}

pub(super) fn central<T: Copy, S>(
    values: &[S],
    field: impl Fn(&S) -> T,
    midpoint: impl Fn(T, T) -> T,
) -> Result<T> {
    let high = field(
        values
            .get(values.len() / 2)
            .ok_or(Error::InsufficientEvidence)?,
    );
    if values.len().is_multiple_of(2) {
        let low = field(
            values
                .get(values.len() / 2 - 1)
                .ok_or(Error::InsufficientEvidence)?,
        );
        Ok(midpoint(low, high))
    } else {
        Ok(high)
    }
}

// Shared exact median/MAD primitive. The input is left sorted by absolute
// deviation, so both characterization and runtime gates consume a prefix.
pub(super) fn median_mad<S>(
    work: &mut [S],
    value: impl Fn(&S) -> i64 + Copy,
    deviation: impl Fn(&S) -> u64 + Copy,
    set_deviation: impl Fn(&mut S, u64),
) -> Result<(i64, u64)> {
    work.sort_unstable_by_key(value);
    let center = central(work, value, i64::midpoint)?;
    for item in work.iter_mut() {
        let distance = value(item).abs_diff(center);
        set_deviation(item, distance);
    }
    work.sort_unstable_by_key(deviation);
    Ok((center, central(work, deviation, u64::midpoint)?))
}

/// Characterize repeated exchanges with the same exact path calibration.
///
/// Uses caller-provided temporary storage. Known reference RTTs may differ
/// across paths. No extrapolation to other calibration generations, environments
/// or peer configurations.
///
/// The residual gate applies to midpoint deviation from the median;
/// accepted samples retain their complete bounds. At least a strict
/// majority must survive. Systematic errors are added once without
/// averaging them away. The returned envelope describes the observed
/// inliers, not a guaranteed bound on future multipath.
///
/// # Errors
/// Insufficient storage/inliers, repeated exchange identity, mismatched
/// calibration/peer, invalid reference or arithmetic overflow.
pub fn characterize(
    observations: &[ReferenceObservation<'_>],
    scratch: &mut [ReferenceScratch],
    minimum_inliers: NonZeroUsize,
    max_deviation_ps: u64,
    systematic_ps: Bounds,
) -> Result<Characterization> {
    let first = observations.first().ok_or(Error::InsufficientEvidence)?;
    let first_id = first.measured.exchange().id();
    let keys = (*first.measured.exchange().timestamps()).map(Timestamp::key);
    let counters = first
        .measured
        .exchange()
        .timestamps()
        .map(|timestamp| timestamp.observation().counter);
    let work = scratch
        .get_mut(..observations.len())
        .ok_or(Error::InsufficientEvidence)?;
    if observations.len() < minimum_inliers.get() {
        return Err(Error::InsufficientEvidence);
    }
    for (obs, dst) in observations.iter().zip(work.iter_mut()) {
        let exchange = obs.measured.exchange();
        let id = exchange.id();
        if id.scope != first_id.scope
            || exchange.peer_radio() != first.measured.exchange().peer_radio()
            || id.channel_generation != first_id.channel_generation
            || (*exchange.timestamps()).map(Timestamp::key) != keys
            || exchange
                .timestamps()
                .map(|timestamp| timestamp.observation().counter)
                != counters
        {
            return Err(Error::Identity);
        }
        *dst = ReferenceScratch {
            identity: (id.session.get(), id.measurement.get()),
            residual: obs.residual()?,
            deviation: 0,
        };
    }
    work.sort_unstable_by_key(|sample| sample.identity);
    if work
        .windows(2)
        .any(|pair| matches!(pair, [a, b] if a.identity == b.identity))
    {
        return Err(Error::Identity);
    }
    let (center, mad) = median_mad(
        work,
        |sample| sample.residual.midpoint(),
        |sample| sample.deviation,
        |sample, deviation| sample.deviation = deviation,
    )?;
    let mut lo = i64::MAX;
    let mut hi = i64::MIN;
    let mut count = 0;
    for item in work
        .iter()
        .take_while(|item| item.deviation <= max_deviation_ps)
    {
        count += 1;
        lo = lo.min(item.residual.lower());
        hi = hi.max(item.residual.upper());
    }
    if count < minimum_inliers.get() || count <= observations.len() / 2 {
        return Err(Error::InsufficientEvidence);
    }
    let observed_bias_ps = Bounds::new(lo, hi)?;
    Ok(Characterization {
        median_bias_ps: center,
        median_absolute_deviation_ps: mad,
        inliers: count,
        outliers: observations.len() - count,
        observed_bias_ps,
        systematic_ps,
        bias_ps: observed_bias_ps.add(systematic_ps)?,
    })
}
