// SPDX-License-Identifier: GPL-2.0-only
//! Advisory selection of a link for an unpublished logical TX owner.
//!
//! No permission, packet, sequence, BA, key or RF resource is allocated here.
//! The caller serializes the snapshot with the existing owners, consumes
//! qualified directional TTLM and exact inventory/residency evidence, and
//! obtains fresh actual permits before publication or activation. A prepare suggestion
//! is not a TX permit. Never migrate already published traffic.

mod cost;
pub mod scan;

use crate::{
    link_reconfiguration::{Id, LINK_MASK, Mld},
    mlme::topology::LINK_COUNT,
    telemetry::Stamp,
    tid_link::{Direction, Eligibility, Revision},
    tx_scheduler::Priority,
};
use core::num::{NonZeroU32, NonZeroU64};
pub use cost::{Estimate, Fallback, Metrics, Observation, Policy, Weights};

/// Invalid or inconsistent caller evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Invalid geometry, metric, mask or traffic classification.
    Invalid,
    /// Foreign clock, ambiguous modular distance or invalid time ordering.
    Clock,
    /// Snapshot does not identify the original link/association.
    Stale,
}

/// Checked policy computation.
pub type Result<T> = core::result::Result<T, Error>;

/// Exact current link selection, if any, and actual residence start.
/// A recommendation never updates this value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Current {
    /// Exact existing link.
    pub id: Id,
    /// Time of actual selection/residency transition.
    pub since: Stamp,
}

/// Conflicting activity for the proposed operation.
///
/// Derived from qualified hardware/peer STR, NSTR, EMLSR and RF constraints.
/// Bits identify the current association's links. Other interfaces/radios must be accounted
/// for in the caller's admission decision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Conflict {
    /// Actual/reserved TX activity that forbids this operation.
    pub tx: u16,
    /// Actual/reserved RX activity that forbids this operation.
    pub rx: u16,
}

/// Actual activity, including existing reserved or armed work that cannot
/// be displaced. Unknown activity must be represented by occupied masks,
/// not an optimistic empty set.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Activity {
    /// Links with live or reserved TX activity.
    pub tx: u16,
    /// Links with live or reserved RX activity.
    pub rx: u16,
}

impl Conflict {
    const fn clear(self, activity: Activity) -> bool {
        self.tx & activity.tx == 0 && self.rx & activity.rx == 0
    }

    const fn valid(self) -> bool {
        (self.tx | self.rx) & !LINK_MASK == 0
    }
}

/// Qualified ability to use or prepare one exact link.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Admission {
    /// Closed, unqualified, dormant without a viable transition, or blocked
    /// by an existing owner.
    Unavailable,
    /// Actually resident, with current local admission qualified.
    Resident,
    /// The caller qualifies an available prospective activation; actual
    /// completion and fresh residency evidence are still required.
    Prepare {
        /// Measured or conservative bounded switching/settling cost.
        transition_us: NonZeroU32,
    },
}

/// Exact per-link snapshot, not an independently mutable registry entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Link {
    /// Current link incarnation.
    pub id: Id,
    /// Original physical radio incarnation.
    pub radio: NonZeroU64,
    /// Existing local admission.
    pub admission: Admission,
    /// Conflict mask for a new resident TX. None means no qualified
    /// simultaneous activity on any other link.
    pub tx_conflicts: Option<Conflict>,
    /// Conflict mask for a prospective activation. None means all current
    /// activity precludes the transition.
    pub prepare_conflicts: Option<Conflict>,
    /// Latest qualified observation for this link/AC, if any.
    pub observation: Option<Observation>,
    /// Beginning of the current continuously eligible, backlogged interval,
    /// as observed by the existing queue/admission owner.
    pub eligible_since: Option<Stamp>,
    /// Last actual terminal service for this flow/link, not a selection hint.
    pub last_service: Option<Stamp>,
}

/// Snapshot of exact logical TX eligibility.
///
/// Both map and ordering masks refer to this same topology and current
/// classified TID; the caller must
/// not construct them from a different observation or mapping epoch.
#[derive(Clone, Copy, Debug)]
pub struct Snapshot<'a> {
    /// Exact associated MLD.
    pub mld: Mld,
    /// Fresh directional eligibility minted by the existing TTLM owner.
    pub mapping: &'a Eligibility,
    /// Direction relative to AP MLD; not Both for a TX decision.
    pub direction: Direction,
    /// Actual classified TID and AC.
    pub priority: Priority,
    /// Monotonic time in the qualified host clock.
    pub now: Stamp,
    /// Links where the current unpublished head may be staged without
    /// violating logical ordering/BA ownership. Existing owners compute it.
    pub ordering: u16,
    /// Actual activity and armed reservations.
    pub activity: Activity,
    /// Exact current links (including any retained retiring resources).
    /// Use caller-owned scratch/arena storage, not a large kernel stack array.
    pub links: &'a [Option<Link>; LINK_COUNT],
    /// Current committed selection if still retained.
    pub current: Option<Current>,
}

/// Original unpublished logical TX head.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Head {
    /// Payload bytes of the requested unit.
    pub bytes: NonZeroU32,
    /// Optional end-to-end target completion instant. A missed target
    /// remains urgent; it is not permission to violate hard gates.
    pub deadline: Option<Stamp>,
}

/// Why an otherwise usable candidate was preferred.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Preference {
    /// Lowest qualified/estimated score.
    Cost,
    /// Avoid unnecessary changes while meeting the same deadline class.
    Hysteresis,
    /// Prefer a continuously eligible resident link with overdue service.
    Starvation,
}

/// Advisory choice with its exact snapshot coordinates.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Choice {
    /// Exact chosen link, never only its recyclable numeric ID.
    pub id: Id,
    /// Original mapping revision; obtain a fresh actual permit at staging.
    pub mapping: Revision,
    /// Original direction.
    pub direction: Direction,
    /// Original classified priority.
    pub priority: Priority,
    /// Snapshot time.
    pub at: Stamp,
    /// Explicit measured/fallback estimate.
    pub estimate: Estimate,
    /// Why the candidate won.
    pub preference: Preference,
}

/// Output is an advisory result, never a packet reservation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    /// No qualified compatible candidate.
    Hold,
    /// Prefer a currently resident link, then obtain actual TX permits.
    Transmit(Choice),
    /// Request a prospective transition through the existing RF owner.
    /// Do not queue/submit the head on this link until actual readiness.
    Prepare(Choice),
}

#[derive(Clone, Copy)]
struct Ranked {
    choice: Choice,
    resident: bool,
    meets_deadline: bool,
    wait_ns: u64,
}

fn elapsed(now: Stamp, earlier: Stamp) -> Result<u64> {
    now.elapsed_ns(earlier).ok_or(Error::Clock)
}

fn remaining(now: Stamp, deadline: Stamp) -> Result<u64> {
    if now.clock != deadline.clock {
        return Err(Error::Clock);
    }
    deadline.elapsed_ns(now).map_or_else(
        || now.elapsed_ns(deadline).map(|_| 0).ok_or(Error::Clock),
        |ns| Ok(ns / 1000),
    )
}

impl Snapshot<'_> {
    fn validate(&self) -> Result<()> {
        if self.mapping.revision().association() != self.mld.peer {
            return Err(Error::Stale);
        }
        if self.priority.tid.get() != self.mapping.tid()
            || self.direction != self.mapping.direction()
            || self.priority.tid.get() >= 8
            || self.direction == Direction::Both
            || (self.ordering | self.activity.tx | self.activity.rx) & !LINK_MASK != 0
        {
            return Err(Error::Invalid);
        }
        let mut present = 0;
        for (index, link) in self.links.iter().enumerate() {
            if let Some(link) = link {
                if usize::from(link.id.number) != index
                    || link.id.mld != self.mld
                    || self.links[..index]
                        .iter()
                        .flatten()
                        .any(|old| old.id.lifetime == link.id.lifetime)
                {
                    return Err(Error::Stale);
                }
                if link.tx_conflicts.is_some_and(|c| !c.valid())
                    || link.prepare_conflicts.is_some_and(|c| !c.valid())
                {
                    return Err(Error::Invalid);
                }
                let bit = 1 << index;
                if self
                    .mapping
                    .incarnation(link.id.number)
                    .is_some_and(|incarnation| incarnation != link.id.lifetime)
                {
                    return Err(Error::Stale);
                }
                present |= bit;
            }
        }
        if (self.mapping.live() | self.ordering | self.activity.tx | self.activity.rx) & !present
            != 0
        {
            return Err(Error::Stale);
        }
        if let Some(current) = self.current {
            if self
                .links
                .get(usize::from(current.id.number))
                .and_then(Option::as_ref)
                .is_none_or(|link| link.id != current.id)
            {
                return Err(Error::Stale);
            }
            elapsed(self.now, current.since)?;
        }
        Ok(())
    }

    fn rank(
        &self,
        link: &Link,
        policy: &Policy,
        head: Head,
        deadline: Option<u64>,
    ) -> Result<Option<Ranked>> {
        let bit = 1 << link.id.number;
        if self.ordering & bit == 0 {
            return Ok(None);
        }
        let (resident, transition_us, conflicts) = match link.admission {
            Admission::Resident if self.mapping.resident() & bit != 0 => (
                true,
                0,
                link.tx_conflicts.unwrap_or(Conflict {
                    tx: LINK_MASK & !bit,
                    rx: LINK_MASK & !bit,
                }),
            ),
            Admission::Prepare { transition_us } if self.mapping.live() & bit != 0 => (
                false,
                u64::from(transition_us.get()),
                link.prepare_conflicts.unwrap_or(Conflict {
                    tx: LINK_MASK,
                    rx: LINK_MASK,
                }),
            ),
            _ => return Ok(None),
        };
        if !conflicts.clear(self.activity) {
            return Ok(None);
        }
        let estimate = cost::estimate(self, link, policy, head.bytes, transition_us)?;
        // Only actual continuously eligible resident service is subject to
        // starvation preference. Never force speculative activation.
        let wait_ns = if resident && estimate.completion_us != u64::MAX {
            link.eligible_since
                .and_then(|since| self.now.elapsed_ns(since))
                .map_or(0, |age| {
                    link.last_service.map_or(age, |last| {
                        self.now
                            .elapsed_ns(last)
                            .map_or(0, |last_age| age.min(last_age))
                    })
                })
        } else {
            0
        };
        Ok(Some(Ranked {
            resident,
            meets_deadline: deadline.is_none_or(|left| estimate.completion_us <= left),
            wait_ns,
            choice: Choice {
                id: link.id,
                mapping: self.mapping.revision(),
                direction: self.direction,
                priority: self.priority,
                at: self.now,
                estimate,
                preference: Preference::Cost,
            },
        }))
    }
}

fn better(a: &Ranked, b: &Ranked, policy: &Policy) -> bool {
    if a.meets_deadline != b.meets_deadline {
        return a.meets_deadline;
    }
    let a_completion = a.choice.estimate.completion_us;
    let b_completion = b.choice.estimate.completion_us;
    if (a_completion == u64::MAX) != (b_completion == u64::MAX) {
        return a_completion != u64::MAX;
    }
    if !a.meets_deadline && a_completion != b_completion {
        return a_completion < b_completion;
    }
    let overdue_a = a.wait_ns >= policy.starvation_ns.get();
    let overdue_b = b.wait_ns >= policy.starvation_ns.get();
    if overdue_a != overdue_b {
        return overdue_a;
    }
    if overdue_a && a.wait_ns != b.wait_ns {
        return a.wait_ns > b.wait_ns;
    }
    (a.choice.estimate.score_us, !a.resident, a.choice.id.number)
        < (b.choice.estimate.score_us, !b.resident, b.choice.id.number)
}

/// Select one eligible exact link for an unpublished head.
///
/// Deadline feasibility precedes fairness and score. Existing committed residency
/// may be retained by hysteresis, but never over a hard gate, deadline
/// class change or another resident's overdue service. The caller must
/// refresh the complete snapshot for each subsequent selection.
///
/// # Errors
/// Invalid or inconsistent exact topology, clock, policy or observation.
pub fn select(snapshot: &Snapshot<'_>, policy: &Policy, head: Head) -> Result<Decision> {
    snapshot.validate()?;
    policy.validate()?;
    let deadline = head
        .deadline
        .map(|at| remaining(snapshot.now, at))
        .transpose()?;
    let mut best: Option<Ranked> = None;
    let mut current: Option<Ranked> = None;
    for link in snapshot.links.iter().flatten() {
        let Some(rank) = snapshot.rank(link, policy, head, deadline)? else {
            continue;
        };
        if snapshot.current.is_some_and(|c| c.id == link.id) {
            current = Some(rank);
        }
        if best.as_ref().is_none_or(|old| better(&rank, old, policy)) {
            best = Some(rank);
        }
    }
    let Some(mut best) = best else {
        return Ok(Decision::Hold);
    };
    if best.wait_ns >= policy.starvation_ns.get() {
        best.choice.preference = Preference::Starvation;
    } else if let (Some(old), Some(committed)) = (current, snapshot.current)
        && old.resident
        && old.choice.id != best.choice.id
        && old.meets_deadline == best.meets_deadline
        && (old.choice.estimate.completion_us != u64::MAX
            || best.choice.estimate.completion_us == u64::MAX)
        && (old.meets_deadline
            || old.choice.estimate.completion_us <= best.choice.estimate.completion_us)
        && (elapsed(snapshot.now, committed.since)? < policy.min_dwell_ns
            || old.choice.estimate.score_us
                <= best
                    .choice
                    .estimate
                    .score_us
                    .saturating_add(policy.hysteresis_us))
    {
        best = old;
        best.choice.preference = Preference::Hysteresis;
    }
    Ok(if best.resident {
        Decision::Transmit(best.choice)
    } else {
        Decision::Prepare(best.choice)
    })
}
