// SPDX-License-Identifier: GPL-2.0-only
//! Deadline-aware scan advice, independent of cfg80211 request ownership.
//!
//! An existing RF/scan owner supplies the actual affected paths, prospective
//! permits and worst-case scan/settling extent. No fixed firmware delay.

use super::{Result, elapsed, remaining};
use crate::{service_policy::Flow, telemetry::Stamp};
use core::num::{NonZeroU32, NonZeroU64};

/// Actual qualified continuity for one backlogged flow during this scan.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Continuity {
    /// Service does not use any of the affected RF resources.
    Unaffected,
    /// Existing TTLM, ordering, RF and residency owners qualify another
    /// currently usable path for the unpublished work during the scan.
    Alternate,
    /// No qualified alternate exists; service would be paused.
    Interrupted,
}

/// Maximum additional absence consistent with this flow's service goal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Pause {
    /// No hard delay or service-gap bound (still respect backlogged load).
    BestEffort,
    /// Qualified slack after accounting for queue age and remaining service.
    BoundedUs(u64),
    /// A constrained flow whose current slack is not qualified.
    Unknown,
}

/// Current flow demand, independent of scan ownership.
///
/// Include affected peer/TIDs on other interfaces/radios. Duplicate constraints are harmless:
/// the policy tests each independently and never sums their load.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Demand {
    /// Original logical flow identity.
    pub flow: Flow,
    /// Unpublished software backlog; armed work belongs in the hard gate.
    pub queued_bytes: u64,
    /// Qualified path continuity during the proposed scan.
    pub continuity: Continuity,
    /// Qualified service slack, including known upcoming service obligations.
    /// A bounded/unknown obligation can constrain absence even with no backlog.
    pub pause: Pause,
}

/// Original scan request and one candidate bounded off-channel episode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request {
    /// Existing exact scan request identity, including its incarnation.
    pub id: NonZeroU64,
    /// Actual request arrival.
    pub requested: Stamp,
    /// Latest completion of this episode including return/settling.
    pub deadline: Stamp,
    /// Conservative complete episode duration including switching/settling.
    pub duration_us: NonZeroU32,
    /// Maximum soft deferral for best-effort load.
    pub max_deferral_us: u64,
}

/// Existing physical gate result at the same serialized snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Gate {
    /// Actual prospective RF admission and no conflicting armed work.
    Ready,
    /// Conflicting RF/residency/armed work may clear; do not start now.
    Busy,
    /// Scan episode is unqualified or forbidden; never start.
    Forbidden,
}

/// Why the scan cannot start at the moment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reason {
    /// Qualified current RF constraints block it.
    Radio,
    /// Starting would violate a constrained flow's service slack.
    Service,
    /// Avoid interrupting best-effort backlogged service while slack remains.
    Load,
}

/// Pure scan advice; the existing scan owner still submits the request and
/// owns every actual completion, abort and RF reservation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    /// Start via the existing qualified owner; no completion implied.
    Start {
        /// Best-effort backlog interruption was allowed by exhausted soft slack.
        forced: bool,
    },
    /// Re-evaluate on a fresh snapshot, not after a fixed mandatory timer.
    Defer {
        /// Current impediment.
        reason: Reason,
        /// Latest remaining start slack, in microseconds.
        latest_start_in_us: u64,
    },
    /// Even a start now cannot meet the episode deadline.
    Expired,
    /// No permitted episode under the supplied hard gates and deadline.
    Blocked(Reason),
}

/// Score an off-channel episode with actual current service constraints.
///
/// Soft load deferral is bounded by both scan deadline and request age.
/// No urgent scan can override actual published work or hard service slack.
///
/// # Errors
/// Wrong/ambiguous clock or invalid request ordering.
pub fn advise(request: Request, now: Stamp, gate: Gate, demands: &[Demand]) -> Result<Decision> {
    let age_us = elapsed(now, request.requested)? / 1000;
    // A deadline preceding the request is not a valid episode.
    elapsed(request.deadline, request.requested)?;
    let left = remaining(now, request.deadline)?;
    let duration = u64::from(request.duration_us.get());
    let Some(slack) = left.checked_sub(duration) else {
        return Ok(Decision::Expired);
    };
    if gate == Gate::Forbidden {
        return Ok(Decision::Blocked(Reason::Radio));
    }
    let defer = |reason| {
        if slack == 0 {
            Decision::Blocked(reason)
        } else {
            Decision::Defer {
                reason,
                latest_start_in_us: slack,
            }
        }
    };
    if gate == Gate::Busy {
        return Ok(defer(Reason::Radio));
    }
    let mut soft_load = false;
    for demand in demands {
        if demand.continuity != Continuity::Interrupted {
            continue;
        }
        match demand.pause {
            Pause::Unknown => return Ok(defer(Reason::Service)),
            Pause::BoundedUs(limit) if duration > limit => return Ok(defer(Reason::Service)),
            Pause::BoundedUs(_) => {}
            Pause::BestEffort => soft_load |= demand.queued_bytes != 0,
        }
    }
    if soft_load && age_us < request.max_deferral_us && slack != 0 {
        return Ok(Decision::Defer {
            reason: Reason::Load,
            latest_start_in_us: slack.min(request.max_deferral_us - age_us),
        });
    }
    Ok(Decision::Start { forced: soft_load })
}
