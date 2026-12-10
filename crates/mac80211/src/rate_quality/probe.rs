// SPDX-License-Identifier: GPL-2.0-only
//! Bounded trials; actual scheduling and completion remain with TX owners.

use super::estimator::Accumulator;
use super::{Error, Estimate, History, Identity, Key, Sample, SizeClass, Source, Window};
use crate::telemetry::Stamp;
use core::num::NonZeroU64;

/// Exclusive qualified controller for the current peer context.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Control {
    /// Firmware controls rates; the host observes only.
    Firmware,
    /// The existing device owner qualifies exclusive host probing.
    Host,
}

/// Candidate relation; independent limits for same and alternate NSS.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProbeClass {
    /// Candidate uses the same spatial-stream count.
    SameNss,
    /// Candidate changes spatial-stream count.
    AlternateNss,
}

/// Maximum physical reservation, including all actual retry work.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Budget {
    /// Original MSDU count.
    pub msdus: NonZeroU64,
    /// Attempted payload bytes, including retries.
    pub bytes: NonZeroU64,
    /// Upper bound of rate-attributed airtime, in ns.
    pub airtime_ns: NonZeroU64,
}

/// Policy qualified by the current hardware owner, not vendor defaults.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProbeLimits {
    /// Independent same-NSS reservation cap.
    pub same: Budget,
    /// Independent alternate-NSS reservation cap.
    pub alternate: Budget,
    /// Minimum paired measured windows in baseline.
    pub min_windows: usize,
    /// Minimum actual data attempts in a comparison.
    pub min_attempts: NonZeroU64,
    /// Maximum allowed PER (permille).
    pub max_per: u16,
    /// Required relative improvement (permille).
    pub gain: u16,
    /// Maximum sample age in nanoseconds.
    pub max_age_ns: u64,
    /// Maximum duration of one trial in nanoseconds.
    pub max_trial_ns: NonZeroU64,
    /// Minimum interval after retirement in nanoseconds.
    pub cooldown_ns: u64,
}

/// Exact candidate qualified by the original owner for this generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Candidate {
    /// Exact peer and channel/chain/sounding generations.
    pub identity: Identity,
    /// Qualified candidate rate and payload size.
    pub key: Key,
}

/// Reserved probe plan; not a packet or RF permission.
///
/// The existing TX owner must enforce the budget across all physical
/// attempts, retain the receipt until terminal evidence, and fence work
/// on context changes or expiry before retiring this reservation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Trial {
    /// Probe owner incarnation.
    pub owner: NonZeroU64,
    /// Nonreused serial.
    pub serial: NonZeroU64,
    /// Qualified candidate.
    pub candidate: Candidate,
    /// Original canonical accounting source.
    pub source: Source,
    /// Original reference rate and size.
    pub reference: Key,
    /// Same or alternate NSS.
    pub class: ProbeClass,
    /// Maximum reserved physical work.
    pub budget: Budget,
    /// Beginning of the reservation.
    pub start: Stamp,
    /// Maximum elapsed duration (ns).
    pub duration_ns: NonZeroU64,
}

/// Advisory trial decision; no state is applied to the physical owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    /// Measured trial lower bound exceeded baseline upper bound and PER bound.
    Prefer,
    /// No qualified improvement; retain reference.
    Retain,
    /// Incomplete, stale, expired or mismatched completion evidence.
    Unmeasured,
}

#[derive(Clone, Copy, Debug)]
struct Active {
    trial: Trial,
    baseline: Estimate,
    limits: ProbeLimits,
}

/// At most one outstanding probe reservation for this exact peer owner.
#[derive(Debug)]
pub struct Probe {
    owner: NonZeroU64,
    serial: u64,
    active: Option<Active>,
    retired: Option<Stamp>,
}

impl Probe {
    /// Construct with a fresh original owner incarnation.
    #[must_use = "retain probe state until actual terminal retirement"]
    pub const fn new(owner: NonZeroU64) -> Self {
        Self {
            owner,
            serial: 0,
            active: None,
            retired: None,
        }
    }

    /// Reserve one bounded candidate experiment.
    ///
    /// # Errors
    /// Firmware ownership, conflicting context, incomplete rates, cooldown,
    /// outstanding reservation, or inadequate paired baseline evidence.
    pub fn begin(
        &mut self,
        history: &History<'_>,
        control: Control,
        reference: Key,
        candidate: Candidate,
        now: Stamp,
        limits: &ProbeLimits,
    ) -> Result<Trial, Error> {
        if control != Control::Host {
            return Err(Error::Unqualified);
        }
        if self.active.is_some() {
            return Err(Error::Busy);
        }
        if limits.min_windows == 0 || limits.max_per > 1000 {
            return Err(Error::Invalid);
        }
        if candidate.identity != history.identity() {
            return Err(Error::Stale);
        }
        if reference == candidate.key
            || reference.size != candidate.key.size
            || reference.size == SizeClass::Mixed
            || !reference.rate.probe_eligible()
            || !candidate.key.rate.probe_eligible()
        {
            return Err(Error::Unqualified);
        }
        if let Some(last) = self.retired
            && now.elapsed_ns(last).ok_or(Error::Clock)? < limits.cooldown_ns
        {
            return Err(Error::Busy);
        }
        let baseline = history.baseline(reference, now, limits.max_age_ns)?;
        let air = baseline.airtime_bps.ok_or(Error::Unmeasured)?;
        let per = baseline.per.ok_or(Error::Unmeasured)?;
        if air.windows < limits.min_windows
            || per.windows < limits.min_windows
            || per.denominator < limits.min_attempts.get()
        {
            return Err(Error::Unmeasured);
        }
        let class = if reference.rate.streams() == candidate.key.rate.streams() {
            ProbeClass::SameNss
        } else {
            ProbeClass::AlternateNss
        };
        let budget = match class {
            ProbeClass::SameNss => limits.same,
            ProbeClass::AlternateNss => limits.alternate,
        };
        let serial = NonZeroU64::new(self.serial.checked_add(1).ok_or(Error::Overflow)?)
            .ok_or(Error::Overflow)?;
        let trial = Trial {
            owner: self.owner,
            serial,
            candidate,
            source: history.source(),
            reference,
            class,
            budget,
            start: now,
            duration_ns: limits.max_trial_ns,
        };
        self.serial = serial.get();
        self.active = Some(Active {
            trial,
            baseline,
            limits: *limits,
        });
        Ok(trial)
    }

    /// Whether a reserved trial may still be published in this exact context.
    #[must_use = "revalidate context and expiry before physical publication"]
    pub fn live(&self, trial: &Trial, identity: Identity, control: Control, now: Stamp) -> bool {
        control == Control::Host
            && self.active.is_some_and(|a| a.trial == *trial)
            && identity == trial.candidate.identity
            && now
                .elapsed_ns(trial.start)
                .is_some_and(|ns| ns < trial.duration_ns.get())
    }

    /// Retire after the original TX owner proves all reserved work terminal.
    ///
    /// The window contains only actual trial-attributed observations, never
    /// background traffic. An absent report means fenced or unmeasured work.
    /// Mismatched receipt or clock does not retire an outstanding reservation.
    ///
    /// # Errors
    /// Stale receipt or invalid retirement clock.
    pub fn complete(
        &mut self,
        trial: &Trial,
        current: Identity,
        control: Control,
        now: Stamp,
        report: Option<Window<'_>>,
    ) -> Result<Decision, Error> {
        let active = self.active.ok_or(Error::Stale)?;
        if active.trial != *trial {
            return Err(Error::Stale);
        }
        now.elapsed_ns(trial.start).ok_or(Error::Clock)?;
        self.active = None;
        self.retired = Some(now);
        if current != trial.candidate.identity || control != Control::Host {
            return Ok(Decision::Unmeasured);
        }
        let Some(report) = report else {
            return Ok(Decision::Unmeasured);
        };
        Ok(Self::evaluate(&active, now, report, &active.limits).unwrap_or(Decision::Unmeasured))
    }

    fn evaluate(
        active: &Active,
        now: Stamp,
        window: Window<'_>,
        limits: &ProbeLimits,
    ) -> Result<Decision, Error> {
        let trial = active.trial;
        if window.identity != trial.candidate.identity
            || window.source != trial.source
            || window.samples.len() != 1
            || window.start.elapsed_ns(trial.start).is_none()
            || window.end.elapsed_ns(window.start).is_none_or(|ns| ns == 0)
            || window
                .end
                .elapsed_ns(trial.start)
                .is_none_or(|ns| ns > trial.duration_ns.get())
            || now
                .elapsed_ns(window.end)
                .is_none_or(|ns| ns > limits.max_age_ns)
        {
            return Err(Error::Stale);
        }
        let sample: &Sample = &window.samples[0];
        sample.validate()?;
        if sample.key != trial.candidate.key || !sample.comparison_qualified() {
            return Err(Error::Unqualified);
        }
        let counts = sample.counts;
        let (_, upper, measured) = sample.airtime.ok_or(Error::Unmeasured)?.bounds();
        if !measured
            || upper > trial.budget.airtime_ns.get()
            || counts
                .msdus
                .is_none_or(|n| n == 0 || n > trial.budget.msdus.get())
            || counts
                .attempted_bytes
                .is_none_or(|n| n > trial.budget.bytes.get())
        {
            return Err(Error::Unqualified);
        }
        let mut acc = Accumulator::default();
        acc.add(sample, 0)?;
        let estimate = acc.finish()?;
        let per = estimate.per.ok_or(Error::Unmeasured)?;
        let air = estimate.airtime_bps.ok_or(Error::Unmeasured)?;
        let baseline = active.baseline.airtime_bps.ok_or(Error::Unmeasured)?;
        if per.denominator < limits.min_attempts.get() {
            return Err(Error::Unmeasured);
        }
        let gain = u128::from(baseline.upper) * (1000 + u128::from(limits.gain));
        Ok(
            if per.upper <= u64::from(limits.max_per) && u128::from(air.lower) * 1000 > gain {
                Decision::Prefer
            } else {
                Decision::Retain
            },
        )
    }
}
