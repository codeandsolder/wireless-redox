// SPDX-License-Identifier: GPL-2.0-only
//! Optional measured-only power recommendations for an otherwise admissible
//! local transition. No measurement, service, packet or RF owner is allocated.

use core::num::{NonZeroU32, NonZeroU64};

use crate::{link_policy::Metrics, telemetry::Stamp, tx_scheduler::Ac};

use super::{Authority, Chains, Constraints, Error, Identity, Mode, Request};

/// Actual comparable link observation, never inferred from chain count.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Observation {
    /// Exact link and transition owner epoch.
    pub identity: Identity,
    /// Original qualified RF/shared-chain/service constraint revision.
    pub constraints: NonZeroU64,
    /// Measurement owner's comparable workload and RF-condition epoch.
    pub workload: NonZeroU64,
    /// Mode actually advertised throughout the observation.
    pub mode: Mode,
    /// Physical chain configuration actually applied throughout the window.
    pub chains: Chains,
    /// Beginning of the complete observation.
    pub start: Stamp,
    /// End of the complete observation.
    pub end: Stamp,
    /// Actual incremental link power, in milliwatts. Not summed per AC.
    pub power_mw: u32,
    /// Backlogged goodput and end-to-end delay, in native AC order.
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
    /// Minimum dwell after any actual change.
    pub min_dwell_ns: NonZeroU64,
    /// Minimum measured saving, including the desired hysteresis.
    pub min_saving_mw: NonZeroU32,
    /// Bounds for every applicable AC, in native queue order. None indicates
    /// that no additional measured bound is required for that AC. The
    /// actual service owner must still approve the proposed transition.
    pub service: [Option<Service>; 4],
}

/// A candidate with an actual previously measured configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Candidate {
    /// Exact transaction to reach the measured mode and physical state.
    pub request: Request,
    /// Complete comparable observation of the proposed configuration.
    pub observed: Observation,
}

/// Advisory choice. Requalify all current gates before beginning the work.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Choice {
    /// Candidate index in the caller's original slice.
    pub index: usize,
    /// Original comparable measured power difference, in milliwatts.
    pub saved_mw: u32,
}

impl Policy {
    fn qualified(self, constraints: Constraints, observation: &Observation, now: Stamp) -> bool {
        observation.identity == constraints.identity
            && observation.constraints == constraints.revision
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
    /// Measurements must represent actual configurations under comparable
    /// conditions; unknown, stale and incomplete evidence never implies a
    /// saving. Existing service recovery remains with the service owner.
    ///
    /// # Errors
    /// Closed, busy, stale or blocked transition owner, or invalid clock.
    pub fn choose(
        &self,
        authority: &Authority,
        constraints: Constraints,
        now: Stamp,
        baseline: &Observation,
        candidates: &[Candidate],
    ) -> Result<Option<Choice>, Error> {
        authority.admit_advice(constraints)?;
        let current = authority.snapshot();
        if now.elapsed_ns(authority.changed()).ok_or(Error::Time)? < self.min_dwell_ns.get()
            || baseline.mode != current.advertised
            || baseline.chains != current.applied
            || baseline.start.elapsed_ns(authority.changed()).is_none()
            || !self.qualified(constraints, baseline, now)
        {
            return Ok(None);
        }
        let mut best: Option<Choice> = None;
        for (index, candidate) in candidates.iter().enumerate() {
            let Ok(mode) = authority.qualify_request(candidate.request) else {
                continue;
            };
            let observed = &candidate.observed;
            if observed.workload != baseline.workload
                || observed.mode != mode
                || observed.chains != candidate.request.target
                || (mode == current.advertised && observed.chains == current.applied)
                || !self.qualified(constraints, observed, now)
            {
                continue;
            }
            let saved_mw = baseline.power_mw.saturating_sub(observed.power_mw);
            if saved_mw >= self.min_saving_mw.get()
                && best.is_none_or(|choice| saved_mw > choice.saved_mw)
            {
                best = Some(Choice { index, saved_mw });
            }
        }
        Ok(best)
    }
}
