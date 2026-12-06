// SPDX-License-Identifier: GPL-2.0-only
//! Advisory interference-aware bandwidth selection.
//!
//! Score measured clear-spectrum opportunities, not PHY rate or goodput.
//! This control-plane policy never owns a grant or changes firmware state.
//! Actual channel announcement, multi-producer drainage, waveform power,
//! DFS monitoring and retuning remain with the existing RF/MLME owners.

mod observation;

use crate::regulatory::{
    self as rf, Admission, ChannelDef, Context, Operation, Owner, PolicyProvider, Request, Ticket,
};
use core::num::{NonZeroU32, NonZeroU64};
use observation::Survey;
use wireless_mac80211::telemetry::{Scope, Stamp};

pub use observation::{Pattern, Samples};

/// Invalid or stale input, or failure of the original RF authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Malformed observation or incompatible candidate/fallback geometry.
    Invalid,
    /// Foreign or retired measurement, clock or current context.
    Stale,
    /// Actual current RF permission is unavailable.
    Authority(rf::Error),
}

/// Which owner may initiate physical bandwidth changes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Control {
    /// Host owns the transition, with automatic device changes disabled.
    Host,
    /// Firmware owns automatic bandwidth changes or ownership is uncertain.
    Device,
}

/// Original qualified common-window measurement.
#[derive(Clone, Copy, Debug)]
pub struct Observation<'a> {
    /// Original device/radio/link scope, including reset incarnation.
    pub scope: Scope,
    /// Current physical tuning context when the measurement was made.
    pub context: Context,
    /// Exact nominal surveyed geometry, including measured punctured spectrum.
    /// Must be unpunctured; missing measurements are represented by Samples.
    pub survey: ChannelDef,
    /// Beginning of the common measurement window.
    pub start: Stamp,
    /// End of the common measurement window.
    pub end: Stamp,
    /// Total observation units, including periods with no clear spectrum.
    pub total: NonZeroU32,
    /// Common-window clear evidence.
    pub samples: Samples<'a>,
}

/// Existing admitted physical context and actual transition history.
#[derive(Clone, Copy, Debug)]
pub struct Current<'a> {
    /// Exact live grant whose request spans the current physical context.
    pub ticket: Ticket,
    /// Timestamp of the last actually completed bandwidth change.
    pub since: Stamp,
    /// Original dynamic narrower PPDU geometries already qualified for use.
    /// The current nominal geometry is always included automatically.
    pub fallbacks: &'a [ChannelDef],
    /// Exclusive bandwidth transition owner.
    pub control: Control,
}

/// A possible configuration from the actual capability/announcement owner.
///
/// Every candidate and narrower PPDU fallback must already be qualified
/// against negotiated peer capabilities, radio residency and waveform
/// restrictions. The full request is independently checked by RF authority.
#[derive(Clone, Copy, Debug)]
pub struct Candidate<'a> {
    /// Exact prospective RF request, including fresh network and power evidence.
    pub request: Request,
    /// Qualified dynamic narrower PPDUs under this configuration.
    pub fallbacks: &'a [ChannelDef],
    /// Measured or conservatively bounded actual transition downtime.
    pub transition_ms: NonZeroU32,
}

/// Current policy input, consumed under the existing control serialization.
#[derive(Clone, Copy, Debug)]
pub struct Snapshot<'a> {
    /// Actual original scope of the radio/association being evaluated.
    pub scope: Scope,
    /// Current time in the qualified measurement clock.
    pub now: Stamp,
    /// Current monotonic time in the RF authority's milliseconds domain.
    pub rf_now_ms: u64,
    /// Exact current physical configuration.
    pub current: Current<'a>,
    /// Latest qualified measurement, or None when unavailable.
    pub observation: Option<Observation<'a>>,
    /// Already peer/radio/announcement-qualified prospective configurations.
    pub candidates: &'a [Candidate<'a>],
}

/// Policy thresholds; no universal firmware timing constants are assumed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Maximum measurement age in nanoseconds.
    pub max_age_ns: NonZeroU64,
    /// Minimum common measurement duration in nanoseconds.
    pub min_window_ns: NonZeroU64,
    /// Minimum actual dwell between optional changes, in nanoseconds.
    pub min_dwell_ns: u64,
    /// Horizon over which the transition downtime is amortized.
    pub horizon_ms: NonZeroU32,
    /// Required extra opportunity, in thousandths of a MHz.
    pub hysteresis: u32,
}

/// Time-weighted clear-spectrum opportunity, in thousandths of a MHz.
///
/// Bounds are rounded outward and do not predict payload throughput.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Bounds {
    /// Lower bound from qualified common-window evidence.
    pub lower: u32,
    /// Upper bound from the same evidence.
    pub upper: u32,
}

impl Bounds {
    fn discounted(self, horizon: NonZeroU32, downtime: NonZeroU32) -> Self {
        let available = u64::from(horizon.get().saturating_sub(downtime.get()));
        let total = u64::from(horizon.get());
        Self {
            lower: u32::try_from(u64::from(self.lower) * available / total).unwrap_or(u32::MAX),
            upper: u32::try_from((u64::from(self.upper) * available).div_ceil(total))
                .unwrap_or(u32::MAX),
        }
    }
}

/// Why the current geometry remains preferred.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Keep {
    /// No sufficiently fresh complete evidence for the current geometry.
    Unmeasured,
    /// Minimum dwell since the actual last change has not elapsed.
    Dwell,
    /// No qualified alternative demonstrates sufficient improvement.
    NoImprovement,
}

/// Recommendation with exact original context and evidence coordinates.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Choice {
    /// Original measurement and ownership scope.
    pub scope: Scope,
    /// Exact current RF grant; a recommendation cannot outlive this owner.
    pub current_ticket: Ticket,
    /// Original physical context; revalidate before a real transition.
    pub current: Context,
    /// Original qualified prospective request.
    pub request: Request,
    /// Regulatory preview, not a physical grant or a programming permit.
    pub preview: Admission,
    /// Evidence timestamp used for ranking.
    pub observed_at: Stamp,
    /// Baseline clear-spectrum opportunity.
    pub baseline: Bounds,
    /// Candidate opportunity, before transition cost.
    pub opportunity: Bounds,
    /// Candidate opportunity after amortized transition cost.
    pub discounted: Bounds,
}

/// Pure advisory output. No variant permits TX or physical reconfiguration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    /// Keep the current configuration.
    Keep(Keep),
    /// Host may initiate a fresh actual RF/MLME transition.
    Recommend(Choice),
    /// Diagnostic suggestion only; leave firmware as exclusive controller.
    Observe(Choice),
}

// A primary-containing compatible narrower configuration has at most one
// geometry per width; identical occupied masks (e.g. legacy/HT20) collapse.
fn masks(
    survey: &Survey<'_>,
    channel: ChannelDef,
    fallbacks: &[ChannelDef],
) -> Result<Option<([u16; 7], usize)>, Error> {
    let Some(full) = survey.mask(channel) else {
        return Ok(None);
    };
    let mut masks = [0; 7];
    masks[0] = full;
    let mut len = 1;
    for &fallback in fallbacks {
        if fallback.width() >= channel.width() || channel.compatible(fallback) != Some(channel) {
            return Err(Error::Invalid);
        }
        let Some(mask) = survey.mask(fallback) else {
            return Ok(None);
        };
        if mask & !full != 0 {
            return Err(Error::Invalid);
        }
        if !masks[..len].contains(&mask) {
            *masks.get_mut(len).ok_or(Error::Invalid)? = mask;
            len += 1;
        }
    }
    masks[..len].sort_unstable_by_key(|mask| mask.count_ones());
    if masks[..len].windows(2).any(|pair| pair[0] & !pair[1] != 0) {
        return Err(Error::Invalid);
    }
    Ok(Some((masks, len)))
}

fn opportunity(
    survey: &Survey<'_>,
    channel: ChannelDef,
    fallbacks: &[ChannelDef],
) -> Result<Option<Bounds>, Error> {
    Ok(masks(survey, channel, fallbacks)?.map(|(masks, len)| survey.score(&masks[..len])))
}

fn same_role(current: Operation, target: Operation) -> bool {
    match (current, target) {
        (Operation::Initiate(a), Operation::Initiate(b)) => a == b,
        (Operation::Client(a), Operation::Client(b)) => {
            let (a, b) = (a.evidence(), b.evidence());
            a.class == b.class && a.bssid == b.bssid
        }
        _ => false,
    }
}

impl Policy {
    fn fresh(
        self,
        snapshot: &Snapshot<'_>,
        observation: Observation<'_>,
        context: Context,
    ) -> Result<bool, Error> {
        if observation.context != context
            || observation.scope != snapshot.scope
            || observation.survey.primary() != context.channel.primary()
        {
            return Err(Error::Stale);
        }
        let age = snapshot
            .now
            .elapsed_ns(observation.end)
            .ok_or(Error::Stale)?;
        let duration = observation
            .end
            .elapsed_ns(observation.start)
            .ok_or(Error::Stale)?;
        // Pre-transition evidence must not authorize a restoration decision
        // in a new measurement/tuning epoch.
        Ok(age <= self.max_age_ns.get()
            && duration >= self.min_window_ns.get()
            && observation
                .start
                .elapsed_ns(snapshot.current.since)
                .is_some())
    }

    /// Compare qualified candidates with the actual current configuration.
    ///
    /// The policy changes only on a demonstrated improvement: candidate
    /// lower bound after cost exceeds current upper bound plus hysteresis.
    /// Identical scores retain the first supplied candidate. A stale
    /// measurement from another epoch is rejected rather than retagged.
    ///
    /// # Errors
    /// Stale or malformed evidence, invalid fallback or current RF denial.
    pub fn choose<P: PolicyProvider>(
        self,
        authority: &mut Owner<'_, P>,
        snapshot: &Snapshot<'_>,
    ) -> Result<Decision, Error> {
        let current = *authority
            .validate(snapshot.current.ticket, true, snapshot.rf_now_ms)
            .map_err(Error::Authority)?;
        if snapshot.scope.radio != current.context.id.radio()
            || current.request.channel != current.context.channel
        {
            return Err(Error::Stale);
        }
        let dwell = snapshot
            .now
            .elapsed_ns(snapshot.current.since)
            .ok_or(Error::Stale)?;
        let Some(observation) = snapshot.observation else {
            return Ok(Decision::Keep(Keep::Unmeasured));
        };
        if !self.fresh(snapshot, observation, current.context)? {
            return Ok(Decision::Keep(Keep::Unmeasured));
        }
        let survey = Survey::new(observation.survey, observation.total, observation.samples)?;
        let Some(baseline) =
            opportunity(&survey, current.context.channel, snapshot.current.fallbacks)?
        else {
            return Ok(Decision::Keep(Keep::Unmeasured));
        };
        if dwell < self.min_dwell_ns {
            return Ok(Decision::Keep(Keep::Dwell));
        }
        let mut best: Option<Choice> = None;
        for candidate in snapshot.candidates {
            let request = candidate.request;
            if request.channel == current.context.channel
                || request.channel.primary() != current.context.channel.primary()
                || request.phy != current.request.phy
                || !same_role(current.request.operation, request.operation)
            {
                continue;
            }
            let Some(opportunity) = opportunity(&survey, request.channel, candidate.fallbacks)?
            else {
                continue;
            };
            let discounted = opportunity.discounted(self.horizon_ms, candidate.transition_ms);
            if discounted.lower <= baseline.upper.saturating_add(self.hysteresis)
                || best.is_some_and(|best| best.discounted.lower >= discounted.lower)
            {
                continue;
            }
            // No hypothetical grant is allocated; a genuine transaction
            // must still revalidate all producers and original evidence.
            let Ok(preview) = authority.preview_retune(request, snapshot.rf_now_ms) else {
                continue;
            };
            best = Some(Choice {
                scope: snapshot.scope,
                current_ticket: current.ticket,
                current: current.context,
                request,
                preview,
                observed_at: observation.end,
                baseline,
                opportunity,
                discounted,
            });
        }
        Ok(match (snapshot.current.control, best) {
            (_, None) => Decision::Keep(Keep::NoImprovement),
            (Control::Host, Some(choice)) => Decision::Recommend(choice),
            (Control::Device, Some(choice)) => Decision::Observe(choice),
        })
    }
}
