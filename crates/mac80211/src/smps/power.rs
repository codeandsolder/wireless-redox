// SPDX-License-Identifier: GPL-2.0-only
//! Measured-only local operating-mode power advice.
//!
//! The existing operating-mode authority owns all transitions. The
//! measurement producer qualifies comparable RF, workload and power domains,
//! and verifies the exact settled point throughout each measurement window.

use core::num::{NonZeroU32, NonZeroU64};

use crate::{link_policy::Metrics, telemetry::Stamp, tx_scheduler::Ac};

use super::{Authority, Change, Context, Demand, Error, Mode, Result, Versioned};

/// Exact settled measurement coordinates minted by the original authority.
///
/// Opaque generations prevent a return to the same mode from making a
/// pre-transition measurement current again.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Point {
    pub(super) incarnation: NonZeroU64,
    pub(super) context: Context,
    pub(super) revision: u64,
    pub(super) advertised: Versioned<Mode>,
    pub(super) applied: Versioned<Demand>,
    pub(super) peer: Versioned<Mode>,
}

impl Point {
    /// Actual advertised local mode.
    #[must_use = "identify the measured mode"]
    pub const fn mode(self) -> Mode {
        self.advertised.value
    }

    /// Actual applied local demand.
    #[must_use = "identify the measured physical demand"]
    pub const fn demand(self) -> Demand {
        self.applied.value
    }

    fn comparable(self, current: Self) -> bool {
        self.incarnation == current.incarnation
            && self.context == current.context
            && self.peer == current.peer
    }
}

/// Qualified lower and upper incremental-power bounds, in milliwatts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Power {
    /// Lower bound.
    pub lower_mw: u32,
    /// Upper bound.
    pub upper_mw: u32,
}

impl Power {
    const fn valid(self) -> bool {
        self.lower_mw <= self.upper_mw
    }
}

/// Actual complete measurement, not a prediction.
///
/// The producer checks the exact point throughout the window and obtains
/// comparable RF conditions, traffic mix, measurement boundary and actual
/// physical power. The workload epoch must change when any of those cease
/// to be comparable, including changes to sibling resource use.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Observation {
    /// Original settled measurement point.
    pub point: Point,
    /// Comparable workload, RF and power-measurement domain.
    pub workload: NonZeroU64,
    /// Beginning of the complete qualified window.
    pub start: Stamp,
    /// End of the complete qualified window.
    pub end: Stamp,
    /// Qualified comparable incremental power bounds.
    pub power: Power,
    /// Actual backlogged goodput and end-to-end delay, in native AC order.
    pub metrics: [Metrics; 4],
}

/// Service bounds that a candidate must satisfy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Service {
    /// Minimum measured acknowledged payload bit rate.
    pub min_goodput_bps: NonZeroU64,
    /// Maximum measured p99 queue-to-terminal delay, in microseconds.
    pub max_p99_delay_us: NonZeroU64,
}

/// Caller-qualified decision limits. No hardware-dependent default.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Maximum age since a complete measurement ended.
    pub max_age_ns: NonZeroU64,
    /// Minimum complete observation duration.
    pub min_window_ns: NonZeroU64,
    /// Minimum confirmed dwell at the current settled point.
    pub min_dwell_ns: NonZeroU64,
    /// Minimum measured saving, including desired hysteresis.
    pub min_saving_mw: NonZeroU32,
    /// Additional measured service bounds in native AC order.
    /// None means no additional bound for that AC; actual service admission
    /// is still required from the original scheduler/service owner.
    pub service: [Option<Service>; 4],
}

/// Candidate backed by a previously observed actual operating point.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Candidate {
    /// Existing authority operation to reach the measured point.
    pub change: Change,
    /// Historical measurement of the actual target mode and demand.
    pub observed: Observation,
}

/// Advisory choice, never a transition or TX grant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Choice {
    /// Original candidate index.
    pub index: usize,
    /// Guaranteed difference between the supplied measurement bounds,
    /// in milliwatts (not a future performance guarantee).
    pub saved_mw: u32,
}

impl Policy {
    fn qualified(self, observation: &Observation, now: Stamp) -> bool {
        observation.power.valid()
            && now
                .elapsed_ns(observation.end)
                .is_some_and(|age| age <= self.max_age_ns.get())
            && observation
                .end
                .elapsed_ns(observation.start)
                .is_some_and(|duration| duration >= self.min_window_ns.get())
            && Ac::ALL.into_iter().all(|ac| {
                self.service[ac.index()].is_none_or(|bound| {
                    let metrics = observation.metrics[ac.index()];
                    metrics
                        .goodput_bps
                        .is_some_and(|rate| rate >= bound.min_goodput_bps.get())
                        && metrics
                            .p99_delay_us
                            .is_some_and(|delay| delay <= bound.max_p99_delay_us.get())
                })
            })
    }

    /// Choose the largest demonstrated saving among qualified candidates.
    ///
    /// The current point must match the entire baseline window. Historical
    /// alternatives must predate it, use the same owner, peer revision,
    /// context and comparable workload, and satisfy the same live transition
    /// checks as begin. No state is changed. Re-evaluate under serialization
    /// immediately before passing the chosen change to `Authority::begin`.
    ///
    /// # Errors
    /// Invalid current authority/context or incompatible baseline clock.
    pub fn choose(
        &self,
        authority: &Authority,
        context: Context,
        now: Stamp,
        workload: NonZeroU64,
        baseline: &Observation,
        candidates: &[Candidate],
    ) -> Result<Option<Choice>> {
        let current = authority.power_point(context)?;
        if baseline.point != current || baseline.workload != workload {
            return Ok(None);
        }
        if now.elapsed_ns(baseline.start).ok_or(Error::Clock)? < self.min_dwell_ns.get()
            || !self.qualified(baseline, now)
        {
            return Ok(None);
        }
        let mut best: Option<Choice> = None;
        for (index, candidate) in candidates.iter().enumerate() {
            let Ok((mode, demand)) = authority.power_target(candidate.change, context) else {
                continue;
            };
            let observed = &candidate.observed;
            if !observed.point.comparable(current)
                || observed.point.revision >= current.revision
                || observed.workload != baseline.workload
                || observed.point.mode() != mode
                || observed.point.demand() != demand
                || (mode == current.mode() && demand == current.demand())
                || baseline.start.elapsed_ns(observed.end).is_none()
                || !self.qualified(observed, now)
            {
                continue;
            }
            let saved_mw = baseline
                .power
                .lower_mw
                .saturating_sub(observed.power.upper_mw);
            if saved_mw >= self.min_saving_mw.get()
                && best.is_none_or(|choice| saved_mw > choice.saved_mw)
            {
                best = Some(Choice { index, saved_mw });
            }
        }
        Ok(best)
    }
}
