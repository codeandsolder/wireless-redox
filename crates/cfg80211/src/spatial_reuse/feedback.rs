// SPDX-License-Identifier: GPL-2.0-only
//! Bounded trial/rollback advice from qualified common-window observations.
//! Actual programming, power fencing and confirmation belong to existing owners.
use super::{Budget, Error, Group, Identity, Offset, Plan, Setting};
use core::num::{NonZeroU8, NonZeroU32, NonZeroU64};
use wireless_mac80211::telemetry::Stamp;

/// Which owner may actually change the physical threshold/power combination.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransitionOwner {
    /// Host owns the paired hardware change; automatic firmware changes disabled.
    Host,
    /// Firmware owns it, or exclusive host control is not established.
    Device,
}

/// Actual enforced power limits, not merely requested register values.
/// Per-class limits remain active for the whole corresponding SR TXOP.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AppliedPower {
    /// One limit for all transmissions.
    Common(i32),
    /// Independently enforced ordinary and SR TXOP limits.
    PerClass {
        /// Ordinary conducted ceiling.
        ordinary_mbm: i32,
        /// Non-SRG SR TXOP ceiling, absent if that class is disabled.
        non_srg_mbm: Option<i32>,
        /// SRG SR TXOP ceiling, absent if that class is disabled.
        srg_mbm: Option<i32>,
    },
}

impl AppliedPower {
    /// Verify the actual enforced ceilings against the freshly qualified plan.
    #[must_use = "fence or reprogram power when the applied setting no longer fits"]
    pub const fn fits(self, plan: &Plan) -> bool {
        const fn class(actual: Option<i32>, limit: Option<i32>, minimum: i32) -> bool {
            match (actual, limit) {
                (Some(actual), Some(limit)) => actual >= minimum && actual <= limit,
                (None, None) => true,
                _ => false,
            }
        }
        match self {
            Self::Common(actual) => actual >= plan.minimum_mbm && actual <= plan.common_mbm,
            Self::PerClass {
                ordinary_mbm,
                non_srg_mbm,
                srg_mbm,
            } => {
                ordinary_mbm >= plan.minimum_mbm
                    && ordinary_mbm <= plan.ordinary_mbm
                    && class(non_srg_mbm, plan.non_srg_mbm, plan.minimum_mbm)
                    && class(srg_mbm, plan.srg_mbm, plan.minimum_mbm)
            }
        }
    }
}

/// Actual confirmed setting, never an unacknowledged request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Applied {
    /// Exact policy, RF and hardware generations.
    pub identity: Identity,
    /// Unique applied setting incarnation assigned by the real owner.
    pub generation: NonZeroU64,
    /// Actual confirmed threshold pair.
    pub setting: Setting,
    /// Actual confirmed power constraints.
    pub power: AppliedPower,
    /// When both threshold and power programming actually took effect.
    pub since: Stamp,
    /// Actual qualified transition owner.
    pub owner: TransitionOwner,
}

/// Actual telemetry window, with independently measured own and foreign airtime.
///
/// Spatially overlapping transmissions may make the sum exceed the window.
/// All counts must use the same interval and original measurement units.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Measurement {
    /// Exact original confirmed setting.
    pub applied: Applied,
    /// Start of the common measurement window.
    pub start: Stamp,
    /// End of the common measurement window.
    pub end: Stamp,
    /// Total common observation units.
    pub total: NonZeroU32,
    /// Own-BSS occupied units, counted once even for overlapping local PPDUs.
    pub own: u32,
    /// Qualified non-SRG occupied units.
    pub non_srg: u32,
    /// Qualified SRG occupied units.
    pub srg: u32,
    /// Original backlogged payload attempts (including retransmissions).
    pub attempts: u32,
    /// Original retry attempts, subset of attempts.
    pub retries: u32,
    /// Acknowledged unique payload rate while actually backlogged, kbit/s.
    pub goodput_kbps: u32,
    /// Worst qualified per-flow service attainment relative to demand, 0..1000.
    /// Must include foreign-BSS fairness evidence when that is required for
    /// the qualified deployment; lack of evidence cannot be replaced by 1000.
    pub fairness_permille: u16,
    /// All applicable hard latency/service obligations were met.
    pub service_met: bool,
    /// Complete reliable BSS classification in the measured interval,
    /// including no unresolved BSS-color collision.
    pub classified: bool,
    /// Measurement of actual comparable demand and traffic mix is qualified.
    pub comparable: bool,
}

impl Measurement {
    fn valid(&self) -> bool {
        self.own <= self.total.get()
            && self.non_srg <= self.total.get()
            && self.srg <= self.total.get()
            && self.retries <= self.attempts
            && self.fairness_permille <= 1000
            && self.end.elapsed_ns(self.start).is_some_and(|n| n > 0)
            && self.start.elapsed_ns(self.applied.since).is_some()
    }

    fn fraction(&self, count: u32) -> u64 {
        u64::from(count) * 1000 / u64::from(self.total.get())
    }

    fn foreign(&self, group: Group) -> u64 {
        self.fraction(match group {
            Group::NonSrg => self.non_srg,
            Group::Srg => self.srg,
        })
    }

    fn retry(&self) -> Option<u64> {
        (self.attempts != 0)
            .then(|| (u64::from(self.retries) * 1000).div_ceil(u64::from(self.attempts)))
    }
}

/// Comparison point captured before an actual one-step experimental change.
///
/// The existing owner persists it with the corresponding confirmed trial.
/// It must not be reconstructed from unrelated historical telemetry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Trial {
    /// Previous actual setting and matched baseline measurement.
    pub baseline: Measurement,
    /// Exact confirmed applied incarnation of the experimental setting.
    pub experimental: NonZeroU64,
    /// Group changed by the experiment.
    pub group: Group,
}

/// Policy tunables; all decision windows use the original qualified clock.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Feedback {
    /// Maximum age of current evidence in nanoseconds.
    pub max_age_ns: NonZeroU64,
    /// Minimum duration of a complete measurement.
    pub min_window_ns: NonZeroU64,
    /// Minimum dwell after an actual setting change before optional exploration.
    pub dwell_ns: u64,
    /// Minimum interval after an actual rollback before another trial.
    pub rollback_cooldown_ns: u64,
    /// Maximum age of a baseline relative to the trial's application time.
    pub baseline_age_ns: NonZeroU64,
    /// Minimum attempted payload observations.
    pub min_attempts: NonZeroU32,
    /// Maximum step in dB; one class changes per experiment.
    pub step_db: NonZeroU8,
    /// Maximum allowed initial offset when enabling a previously disabled
    /// class, independently of the incremental step bound.
    pub max_initial_offset: Offset,
    /// Minimum own occupied fraction for an exploration, 0..1000.
    pub min_own_permille: u16,
    /// Minimum foreign occupied fraction for that class, 0..1000.
    pub min_foreign_permille: u16,
    /// Maximum retry fraction for optional changes, 0..1000.
    pub retry_limit_permille: u16,
    /// Minimum worst-flow fairness attainment, 0..1000.
    pub fairness_floor_permille: u16,
    /// Maximum matched baseline/experiment airtime drift, 0..1000.
    pub occupancy_drift_permille: u16,
    /// Required relative goodput improvement, in thousandths.
    pub improvement_permille: u16,
}

/// Current read-only snapshot of the actual applied owner and its telemetry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Snapshot<'a> {
    /// Current qualified clock.
    pub now: Stamp,
    /// Exact actual applied setting.
    pub applied: Applied,
    /// Latest complete measurement, if available.
    pub measurement: Option<&'a Measurement>,
    /// Original in-progress trial comparison, if any.
    pub trial: Option<&'a Trial>,
    /// Timestamp of last *actually applied* rollback, if any.
    pub last_rollback: Option<Stamp>,
}

/// Reason to retain the current setting.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Keep {
    /// No complete fresh measurement or sufficient traffic.
    Unmeasured,
    /// Actual dwell or rollback cooldown is not satisfied.
    Dwell,
    /// No admissible next bounded step.
    NoOpportunity,
    /// Experimental setting demonstrated a useful improvement.
    /// The caller can retire this comparison and establish a new baseline.
    Accepted,
}

/// Reason to request a threshold/power change.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Change<'a> {
    /// One bounded exploratory change with original baseline evidence.
    Explore {
        /// Group changed by this experiment.
        group: Group,
        /// Original matched baseline to retain if the experiment is applied.
        baseline: &'a Measurement,
    },
    /// Restore the previous qualified actual configuration.
    Rollback,
    /// Urgent disable/fence of SR because of failed qualification, service
    /// or stale evidence. Device-owned settings still require the existing
    /// owner to fence use if the firmware cannot establish the restriction.
    Disable,
}

/// Advisory choice. Neither variant is a driver acknowledgement or grant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Advice<'a> {
    /// Leave actual ownership and configuration unchanged.
    Keep(Keep),
    /// Host can request an actual paired threshold/power transaction.
    Recommend {
        /// Exact live constraint preview.
        plan: Plan,
        /// Reason for this change.
        change: Change<'a>,
    },
    /// Diagnostic suggestion for the exclusive device owner.
    Observe {
        /// Exact live constraint preview.
        plan: Plan,
        /// Reason for this change.
        change: Change<'a>,
    },
}

impl Feedback {
    fn valid(self) -> bool {
        self.step_db.get() <= 20
            && [
                self.min_own_permille,
                self.min_foreign_permille,
                self.retry_limit_permille,
                self.fairness_floor_permille,
                self.occupancy_drift_permille,
            ]
            .into_iter()
            .all(|n| n <= 1000)
    }

    const fn advice(owner: TransitionOwner, plan: Plan, change: Change<'_>) -> Advice<'_> {
        match owner {
            TransitionOwner::Host => Advice::Recommend { plan, change },
            TransitionOwner::Device => Advice::Observe { plan, change },
        }
    }

    fn change<'a>(
        budget: Budget,
        snapshot: Snapshot<'a>,
        setting: Setting,
        change: Change<'a>,
    ) -> Result<Advice<'a>, Error> {
        Ok(Self::advice(
            snapshot.applied.owner,
            budget.plan(setting)?,
            change,
        ))
    }

    fn disable(budget: Budget, snapshot: Snapshot<'_>) -> Result<Advice<'_>, Error> {
        if snapshot.applied.setting.active() {
            Self::change(budget, snapshot, Setting::OFF, Change::Disable)
        } else {
            Ok(Advice::Keep(Keep::Unmeasured))
        }
    }

    fn healthy(self, measurement: &Measurement) -> bool {
        measurement.service_met
            && measurement.classified
            && measurement.comparable
            && measurement.fairness_permille >= self.fairness_floor_permille
            && measurement
                .retry()
                .is_some_and(|rate| rate <= u64::from(self.retry_limit_permille))
    }

    fn sufficient(self, measurement: &Measurement) -> bool {
        measurement.attempts >= self.min_attempts.get()
            && measurement
                .end
                .elapsed_ns(measurement.start)
                .is_some_and(|duration| duration >= self.min_window_ns.get())
    }

    fn matched(self, previous: &Measurement, current: &Measurement) -> bool {
        let drift = u64::from(self.occupancy_drift_permille);
        // Own airtime can change as a result of a successful trial. Compare
        // the foreign opportunity, rather than disqualifying the desired gain.
        [Group::NonSrg, Group::Srg]
            .into_iter()
            .all(|group| previous.foreign(group).abs_diff(current.foreign(group)) <= drift)
    }

    fn improves(self, previous: &Measurement, current: &Measurement) -> bool {
        u64::from(current.goodput_kbps) * 1000
            > u64::from(previous.goodput_kbps) * (1000 + u64::from(self.improvement_permille))
    }

    fn evaluate_trial<'a>(
        self,
        budget: Budget,
        snapshot: Snapshot<'a>,
        current: &Measurement,
        trial: &Trial,
    ) -> Result<Advice<'a>, Error> {
        let previous = &trial.baseline;
        let old = previous.applied;
        let old_offset = old.setting.get(trial.group).map_or(0, Offset::db);
        let new_offset = snapshot
            .applied
            .setting
            .get(trial.group)
            .map_or(0, Offset::db);
        let max = if old_offset == 0 {
            self.max_initial_offset.db()
        } else {
            old_offset.saturating_add(self.step_db.get())
        };
        if new_offset <= old_offset
            || new_offset > max
            || trial.experimental != snapshot.applied.generation
            || old.generation == trial.experimental
            || old.identity != snapshot.applied.identity
            || old.owner != snapshot.applied.owner
            || !previous.valid()
            || old
                .setting
                .with(trial.group, snapshot.applied.setting.get(trial.group))
                != snapshot.applied.setting
            || snapshot
                .applied
                .since
                .elapsed_ns(previous.end)
                .is_none_or(|age| age > self.baseline_age_ns.get())
        {
            return Err(Error::Stale);
        }
        // A matched experiment can be accepted only if both windows are
        // sufficiently sampled and actual service/fairness remains healthy.
        if budget
            .plan(old.setting)
            .is_ok_and(|plan| old.power.fits(&plan))
            && self.healthy(previous)
            && self.healthy(current)
            && self.sufficient(previous)
            && self.sufficient(current)
            && self.matched(previous, current)
            && self.improves(previous, current)
        {
            return Ok(Advice::Keep(Keep::Accepted));
        }
        let rollback = budget.plan(old.setting).ok();
        Ok(match rollback {
            Some(plan) => Self::advice(snapshot.applied.owner, plan, Change::Rollback),
            None => Self::advice(
                snapshot.applied.owner,
                budget.plan(Setting::OFF)?,
                Change::Disable,
            ),
        })
    }

    fn next(self, budget: Budget, setting: Setting, group: Group) -> Option<Plan> {
        let current = setting.get(group).map_or(0, Offset::db);
        let max = if current == 0 {
            self.max_initial_offset.db()
        } else {
            current.saturating_add(self.step_db.get())
        };
        budget
            .thresholds(group)
            .iter()
            .filter(|offset| offset.db() > current && offset.db() <= max)
            .find_map(|next| budget.plan(setting.with(group, Some(next))).ok())
    }

    /// Choose a bounded trial or rollback using an independently refreshed
    /// live Budget and the original actual applied-state measurement.
    /// All invalid/stale identity errors require the existing owner to fence
    /// the SR producer, not continue applying an old plan.
    /// # Errors
    /// Invalid policy/measurement, stale identity or clock, invalid power cap.
    pub fn advise(self, budget: Budget, snapshot: Snapshot<'_>) -> Result<Advice<'_>, Error> {
        if !self.valid() {
            return Err(Error::Invalid);
        }
        if budget.identity() != snapshot.applied.identity || budget.evaluated_at() != snapshot.now {
            return Err(Error::Stale);
        }
        let dwell = snapshot
            .now
            .elapsed_ns(snapshot.applied.since)
            .ok_or(Error::Stale)?;
        // A narrower live power envelope can invalidate an old threshold.
        if !budget
            .plan(snapshot.applied.setting)
            .is_ok_and(|plan| snapshot.applied.power.fits(&plan))
        {
            return if snapshot.applied.setting.active() {
                Self::disable(budget, snapshot)
            } else {
                Err(Error::Power)
            };
        }
        let grace = self
            .min_window_ns
            .get()
            .saturating_add(self.max_age_ns.get());
        let Some(current) = snapshot.measurement else {
            return if dwell <= grace {
                Ok(Advice::Keep(Keep::Unmeasured))
            } else {
                Self::disable(budget, snapshot)
            };
        };
        if current.applied != snapshot.applied {
            return Err(Error::Stale);
        }
        if !current.valid() {
            return Err(Error::Invalid);
        }
        if snapshot
            .now
            .elapsed_ns(current.end)
            .is_none_or(|age| age > self.max_age_ns.get())
        {
            return Self::disable(budget, snapshot);
        }
        if !current.classified || !current.service_met {
            return Self::disable(budget, snapshot);
        }
        if !self.sufficient(current) {
            // Give the actual trial a chance to acquire a complete window;
            // otherwise do not elevate a setting using insufficient evidence.
            return if dwell <= grace {
                Ok(Advice::Keep(Keep::Unmeasured))
            } else {
                Self::disable(budget, snapshot)
            };
        }
        if let Some(trial) = snapshot.trial {
            return self.evaluate_trial(budget, snapshot, current, trial);
        }
        if !self.healthy(current) {
            return Self::disable(budget, snapshot);
        }
        let cooldown = snapshot
            .last_rollback
            .map(|last| snapshot.now.elapsed_ns(last).ok_or(Error::Stale))
            .transpose()?;
        if dwell < self.dwell_ns || cooldown.is_some_and(|age| age < self.rollback_cooldown_ns) {
            return Ok(Advice::Keep(Keep::Dwell));
        }
        if current.fraction(current.own) < u64::from(self.min_own_permille) {
            return Ok(Advice::Keep(Keep::NoOpportunity));
        }
        let best = [Group::NonSrg, Group::Srg]
            .into_iter()
            .filter(|&group| current.foreign(group) >= u64::from(self.min_foreign_permille))
            .filter_map(|group| {
                self.next(budget, snapshot.applied.setting, group)
                    .map(|plan| (group, plan))
            })
            .max_by_key(|(group, _)| current.foreign(*group));
        Ok(match best {
            Some((group, plan)) => Self::advice(
                snapshot.applied.owner,
                plan,
                Change::Explore {
                    group,
                    baseline: current,
                },
            ),
            None => Advice::Keep(Keep::NoOpportunity),
        })
    }
}
