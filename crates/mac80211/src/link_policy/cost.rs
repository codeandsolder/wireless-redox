// SPDX-License-Identifier: GPL-2.0-only
//! Explicit units and qualified evidence for advisory link scoring.

use super::{Error, Link, Result, Snapshot};
use crate::{
    telemetry::{Scope, Stamp},
    tx_scheduler::Ac,
};
use core::num::{NonZeroU32, NonZeroU64};

/// Measured service characteristics from original terminal observations.
///
/// Rates are acknowledged payload under qualified backlog,
/// never negotiated PHY rate or DMA completion counts. None is unknown.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Metrics {
    /// Actual backlogged acknowledged payload rate; zero means no progress.
    pub goodput_bps: Option<u64>,
    /// Measured p99 end-to-end software queue-to-terminal delay.
    pub p99_delay_us: Option<u64>,
    /// Actual unpublished software queue bytes ahead of the head.
    pub queued_bytes: Option<u64>,
    /// Actual/estimated pending airtime from existing AQL owner.
    pub pending_us: Option<u64>,
    /// Retry incidence in parts per thousand, with explicit denominator.
    pub retry_permille: Option<u16>,
    /// Qualified RF busy fraction, not station counts or WSI topology load.
    pub busy_permille: Option<u16>,
    /// Qualified incremental active power in milliwatts.
    pub power_mw: Option<u32>,
}

impl Metrics {
    const fn valid(self) -> bool {
        !matches!(self.retry_permille, Some(n) if n > 1000)
            && !matches!(self.busy_permille, Some(n) if n > 1000)
    }
}

/// One complete qualified measurement window.
///
/// May contain only a subset of metrics. Link-level AC evidence may omit
/// peer; peer-specific
/// evidence must identify the exact associated peer. The producer owns
/// aggregation, correlation and the independent actual RF admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Observation {
    /// Original device/radio/interface/link/peer measurement scope.
    pub scope: Scope,
    /// Original classified AC, including WMM downgrade.
    pub ac: Ac,
    /// Beginning of the qualified measurement.
    pub start: Stamp,
    /// End of the qualified measurement.
    pub end: Stamp,
    /// Qualified metrics for this window.
    pub metrics: Metrics,
}

/// Explicit estimate used only when measurement is absent or stale.
///
/// The caller sets these conservative values for its hardware and workload;
/// they are not reported as measured performance or guaranteed capacity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Fallback {
    /// Conservative estimated backlogged payload rate.
    pub goodput_bps: NonZeroU64,
    /// Estimated tail delay.
    pub p99_delay_us: u64,
    /// Estimated software queue depth.
    pub queued_bytes: u64,
    /// Estimated outstanding airtime.
    pub pending_us: u64,
    /// Estimated retry incidence.
    pub retry_permille: u16,
    /// Estimated RF occupancy.
    pub busy_permille: u16,
    /// Estimated incremental power.
    pub power_mw: u32,
}

/// Tradeoffs in equivalent microseconds of score. Completion-time
/// estimates remain separate from preference penalties.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Weights {
    /// Penalty at 100% retry incidence (not added to predicted delay).
    pub retry_us: u32,
    /// Score microseconds per queued KiB ahead (not additional delay).
    pub queue_us_per_kib: u32,
    /// Penalty at 100% measured busy fraction.
    pub busy_us: u32,
    /// Score microseconds per estimated microjoule of incremental energy.
    pub energy_us_per_uj: u32,
    /// Penalty for each missing/stale metric.
    pub unknown_us: u32,
}

/// Caller-qualified policy parameters, with no universal firmware timing
/// constants. Time bounds are in nanoseconds; costs in microseconds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Maximum age of complete measurement.
    pub max_age_ns: NonZeroU64,
    /// Minimum duration of qualified measurement.
    pub min_window_ns: NonZeroU64,
    /// Minimum actual dwell before optional switching.
    pub min_dwell_ns: u64,
    /// Score improvement required to change an eligible current selection.
    pub hysteresis_us: u64,
    /// Continuous eligible backlog wait triggering resident fairness.
    pub starvation_ns: NonZeroU64,
    /// Explicit unmeasured estimates.
    pub fallback: Fallback,
    /// Relative selection penalties.
    pub weights: Weights,
}

impl Policy {
    pub(super) const fn validate(&self) -> Result<()> {
        if self.fallback.retry_permille > 1000 || self.fallback.busy_permille > 1000 {
            Err(Error::Invalid)
        } else {
            Ok(())
        }
    }
}

/// Scored advisory estimate with independently visible completion and
/// preference costs. Saturation denotes no finite representable estimate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Estimate {
    /// Completion-time estimate, including any activation cost.
    pub completion_us: u64,
    /// Score after optional retry, occupancy, energy and uncertainty penalties.
    pub score_us: u64,
    /// Number of seven metrics filled from configured fallback (not evidence).
    pub fallback_fields: u8,
    /// End of the fresh qualified observation, if one was used.
    pub observed_at: Option<Stamp>,
}

fn qualified(snapshot: &Snapshot<'_>, link: &Link, policy: &Policy) -> Result<Option<Observation>> {
    let Some(observation) = link.observation else {
        return Ok(None);
    };
    let scope = observation.scope;
    if scope.device != snapshot.mld.device
        || scope.radio != link.radio
        || scope.interface != Some(snapshot.mld.interface)
        || scope.link != Some(link.id.lifetime)
        || scope.peer.is_some_and(|peer| peer != snapshot.mld.peer)
        || observation.ac != snapshot.priority.ac
        || snapshot
            .now
            .elapsed_ns(observation.end)
            .is_none_or(|age| age > policy.max_age_ns.get())
        || observation
            .end
            .elapsed_ns(observation.start)
            .is_none_or(|duration| duration < policy.min_window_ns.get())
    {
        return Ok(None);
    }
    if !observation.metrics.valid() {
        return Err(Error::Invalid);
    }
    Ok(Some(observation))
}

fn energy_score(power_mw: u32, duration_us: u64, weight: u32) -> u64 {
    if power_mw == 0 || weight == 0 {
        return 0;
    }
    // mW * us / 1000 gives microjoules. Split duration to preserve
    // representable quotients even when the intermediate product is wide.
    let power = u64::from(power_mw);
    let whole = (duration_us / 1000).saturating_mul(power);
    let fraction = (duration_us % 1000 * power).div_ceil(1000);
    whole
        .saturating_add(fraction)
        .saturating_mul(u64::from(weight))
}

pub(super) fn estimate(
    snapshot: &Snapshot<'_>,
    link: &Link,
    policy: &Policy,
    bytes: NonZeroU32,
    transition_us: u64,
) -> Result<Estimate> {
    let observed = qualified(snapshot, link, policy)?;
    let metrics = observed.map_or_else(Metrics::default, |o| o.metrics);
    let fallback = policy.fallback;
    let rate = metrics
        .goodput_bps
        .unwrap_or_else(|| fallback.goodput_bps.get());
    let pending = metrics.pending_us.unwrap_or(fallback.pending_us);
    let delay = metrics.p99_delay_us.unwrap_or(fallback.p99_delay_us);
    // u32 payload bytes * 8e6 fits u64. Zero measured goodput is not
    // replaced with an optimistic unknown rate.
    let service = if rate == 0 {
        u64::MAX
    } else {
        (u64::from(bytes.get()) * 8_000_000).div_ceil(rate)
    };
    // Tail delay already includes the queue, so don't add it again.
    let completion = pending
        .saturating_add(service)
        .max(delay)
        .saturating_add(transition_us);
    let missing = u8::from(metrics.goodput_bps.is_none())
        + u8::from(metrics.queued_bytes.is_none())
        + u8::from(metrics.pending_us.is_none())
        + u8::from(metrics.p99_delay_us.is_none())
        + u8::from(metrics.retry_permille.is_none())
        + u8::from(metrics.busy_permille.is_none())
        + u8::from(metrics.power_mw.is_none());
    let weights = policy.weights;
    let retry = u64::from(metrics.retry_permille.unwrap_or(fallback.retry_permille))
        * u64::from(weights.retry_us)
        / 1000;
    let busy = u64::from(metrics.busy_permille.unwrap_or(fallback.busy_permille))
        * u64::from(weights.busy_us)
        / 1000;
    let queue = metrics
        .queued_bytes
        .unwrap_or(fallback.queued_bytes)
        .div_ceil(1024)
        .saturating_mul(u64::from(weights.queue_us_per_kib));
    let energy = energy_score(
        metrics.power_mw.unwrap_or(fallback.power_mw),
        completion,
        weights.energy_us_per_uj,
    );
    let score = completion
        .saturating_add(retry)
        .saturating_add(busy)
        .saturating_add(queue)
        .saturating_add(energy)
        .saturating_add(u64::from(missing) * u64::from(weights.unknown_us));
    Ok(Estimate {
        completion_us: completion,
        score_us: score,
        fallback_fields: missing,
        observed_at: observed.map(|o| o.end),
    })
}
