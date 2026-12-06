// SPDX-License-Identifier: GPL-2.0-only
//! Bounded advisory selection of qualified SU, OFDMA and MU-MIMO PPDUs.
//!
//! The existing PHY and runtime owners enumerate actual signaled layouts,
//! qualified encoders, station/TID queues and RF admission. This module checks
//! and compares those candidates; it does not allocate packets, reserve BA/PN,
//! change residency, authorize RF, or program autonomous firmware.

mod cost;
mod evidence;
mod geometry;

use core::num::{NonZeroU16, NonZeroU32, NonZeroU64, NonZeroUsize};

use wireless_ieee80211::{phy, qos::Tid};

use crate::{
    rate_quality::SizeClass,
    service_policy, smps,
    telemetry::{Scope, Stamp},
    tid_link,
    tx_scheduler::{Ac, QueueId},
};

pub use cost::{Cost, DurationBounds, Overhead, Protection, repeated_duration_cost};
pub use evidence::{Quality, RateContext, Sounding, SuccessBounds, expected_rate};
pub use geometry::{BasicRu, Channel, Footprint, Part, Placement};

/// Rejection of an unqualified proposal or invalid snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Invalid or conflicting resource layout.
    Geometry,
    /// Invalid snapshot or ownership identity.
    Stale,
    /// Peer asleep, blocked, unqualified, or lacking actual TX eligibility.
    Admission,
    /// Unsupported mode, format or negotiated capability.
    Capability,
    /// Missing, stale or incompatible rate/sounding/queue evidence.
    Evidence,
    /// No qualified spatial compatibility or insufficient physical chains.
    Spatial,
    /// Per-user or shared RF/PSD power constraint violated.
    Power,
    /// Queue bytes, MPDUs, BA/airtime credit or service window exceeded.
    Queue,
    /// Invalid PHY timing, unqualified common symbols or TXOP exceeded.
    Duration,
    /// Integer arithmetic exceeded its representation.
    Overflow,
    /// Caller-provided workspace or explicit search bound exceeded.
    Capacity,
}

/// Checked planner operation.
pub type Result<T> = core::result::Result<T, Error>;

/// AP-relative traffic direction. The planner is not a second station scheduler.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Direction {
    /// AP transmits data; peer receives.
    Downlink,
    /// Peer transmits data; AP receives (scheduled MU requires a trigger).
    Uplink,
}

/// Actual simultaneous resource organization.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Mode {
    /// One user in the PPDU.
    Su,
    /// Independently occupied RUs (including a one-user scheduled RU).
    Ofdma,
    /// Multiple spatial users sharing one exact resource.
    MuMimo,
    /// Multiple frequency resources, at least one with spatial multiplexing.
    Combined,
}

/// Explicit supported mode set from the existing capability/adapter owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Modes(u8);

impl Modes {
    /// No qualified transmission mode.
    pub const NONE: Self = Self(0);
    /// All four transmission modes, if independently qualified.
    pub const ALL: Self = Self(15);

    /// Add a separately qualified mode.
    #[must_use = "retain the qualified mode set"]
    pub const fn with(self, mode: Mode) -> Self {
        Self(self.0 | (1 << mode as u8))
    }

    /// Whether this exact mode is qualified.
    #[must_use = "do not propose an unsupported transmission mode"]
    pub const fn contains(self, mode: Mode) -> bool {
        self.0 & (1 << mode as u8) != 0
    }
}

/// Who actually controls the physical transmission mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Authority {
    /// Firmware-owned scheduling: predictions are comparison-only.
    Firmware,
    /// Explicitly qualified host-directed scheduling.
    Host {
        /// Hardware supports host control for these exact modes.
        controllable: Modes,
    },
}

/// Generations supplied by the original runtime and physical resource owners.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Identity {
    /// Device/reset incarnation.
    pub device: NonZeroU64,
    /// Physical radio incarnation.
    pub radio: NonZeroU64,
    /// Actual AP interface incarnation.
    pub interface: NonZeroU64,
    /// Channel/residency incarnation.
    pub channel: NonZeroU64,
    /// Applied chain configuration generation.
    pub chains: NonZeroU64,
    /// Qualified PHY allocation/signaling table generation.
    pub geometry: NonZeroU64,
    /// Exact RF/TWT/service/AQL policy snapshot generation.
    pub policy: NonZeroU64,
}

/// Linear power limits, not dBm values that could be incorrectly summed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PowerLimit {
    /// Total conducted/EIRP power, according to the qualified RF owner, in nW.
    pub total_nw: NonZeroU64,
    /// Maximum power in any occupied 20 MHz segment, in nW.
    pub per_20_nw: NonZeroU64,
    /// Maximum power in one occupied spectral bin, in pW, accounting
    /// for PSD and the qualified spectral distribution. For non-OFDM, use
    /// the same independently qualified PSD reference bin, not a fake tone.
    pub per_tone_pw: NonZeroU64,
}

/// Qualified conservative power distribution for one physical user.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Power<'a> {
    /// Linear upper bounds by physical 20 MHz segment, including zero on
    /// unused segments. The slice length equals the actual PPDU width.
    pub per_20_nw: &'a [u64],
    /// Peak power bound in the qualified spectral reference bin, in pW.
    pub peak_tone_pw: NonZeroU64,
}

/// Bounded policy for candidate comparison.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Maximum total candidates to examine.
    pub max_candidates: NonZeroUsize,
    /// Maximum users in a single PPDU.
    pub max_users: NonZeroUsize,
    /// Maximum flow records and portions in a candidate.
    pub max_flows: NonZeroUsize,
    /// Maximum age for independently qualified local queue snapshots.
    pub queue_age_ns: NonZeroU64,
    /// Maximum age for remote buffer status reports.
    pub bsr_age_ns: NonZeroU64,
    /// Maximum age of the oldest contributing rate-quality sample.
    pub rate_age_ns: NonZeroU64,
    /// Minimum observed MPDU attempt count for a measured rate estimate.
    pub min_attempts: NonZeroU64,
    /// Minimum rate evidence coverage, excluding missing windows.
    pub min_rate_coverage_ns: NonZeroU64,
    /// Minimum caller-qualified success-ratio uncertainty (permille).
    pub min_rate_margin: u16,
    /// Maximum sounding or spatial compatibility observation age.
    pub spatial_age_ns: NonZeroU64,
    /// Continuously eligible time without service that constitutes starvation.
    pub starvation_ns: NonZeroU64,
    /// Deadline slack at which a flow becomes urgent.
    pub urgent_ns: u64,
    /// Maximum age for an original service-owner advice window.
    pub service_age_ns: NonZeroU64,
}

/// One coherent advisory planning snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Context {
    /// Exact resource and policy generations.
    pub identity: Identity,
    /// Monotonic decision time.
    pub now: Stamp,
    /// Actual selected channel and puncture geometry.
    pub channel: Channel,
    /// Actual classified access category.
    pub ac: Ac,
    /// AP-relative traffic direction.
    pub direction: Direction,
    /// Hardware-qualified mode envelope.
    pub modes: Modes,
    /// Current physical scheduling authority.
    pub authority: Authority,
    /// Available simultaneous spatial streams per resource (TX or RX).
    pub streams: smps::Streams,
    /// Qualified common PPDU limit, including extension and training.
    pub ppdu_limit_ns: NonZeroU64,
    /// Qualified occupied-medium exchange limit for this TXOP.
    /// The existing EDCA/spatial-reuse owner interprets TXOP=0 and supplies
    /// the actual single-exchange limit rather than a zero-duration budget.
    pub txop_limit_ns: NonZeroU64,
    /// Remaining qualified residency/service window, including access time.
    pub window_ns: NonZeroU64,
    /// Shared local transmitter power envelope for downlink. Uplink uses
    /// each separate peer transmitter's limits; their EIRPs are not summed.
    pub shared_downlink_power: Option<PowerLimit>,
    /// Remaining shared radio AQL budget, from the original owner. None for UL.
    pub shared_downlink_aql: Option<Credit>,
    /// Candidate and evidence policy.
    pub policy: Policy,
}

/// Remaining airtime admission from the original AQL owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Credit {
    /// Maximum additional qualified accounting charge in nanoseconds.
    Limited(u64),
    /// The original AQL owner explicitly imposes no limit in this domain.
    Unlimited,
}

impl Credit {
    /// Check only a prospective charge, never consume or reserve credit.
    #[must_use = "preserve the existing scheduler budget"]
    pub const fn allows(self, charge_ns: u64) -> bool {
        match self {
            Self::Limited(limit) => charge_ns <= limit,
            Self::Unlimited => true,
        }
    }
}

/// Exact original queue evidence; a remote buffer status is not a local TXQ.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QueueSource {
    /// Local original software queue and available AQL credit.
    Local {
        /// Actual queue incarnation.
        id: QueueId,
        /// Available airtime credit as qualified by the current TXQ owner.
        aql: Credit,
    },
    /// Remote qualified buffer status report.
    PeerBsr {
        /// Original report incarnation.
        report: NonZeroU64,
    },
}

/// Actual TTLM eligibility from the existing directional mapping owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mapping<'a> {
    /// Independently qualified legacy (non-MLO) association.
    Legacy,
    /// Exact MLD link and original eligibility receipt.
    MultiLink {
        /// On-air link number.
        number: u8,
        /// Current revision from the original mapping owner.
        revision: tid_link::Revision,
        /// Current mapping and resident link incarnations.
        eligibility: &'a tid_link::Eligibility,
    },
}

/// Peer capability and operating-mode provenance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Peer {
    /// Original device/radio/interface/link/peer incarnation.
    pub scope: Scope,
    /// Association incarnation.
    pub association: NonZeroU64,
    /// Negotiated capability generation.
    pub capability: NonZeroU64,
    /// Exact current operating-mode owner and revision.
    pub selection: smps::Selection,
    /// Existing sounding owner incarnation, when qualified.
    pub sounding_owner: Option<NonZeroU64>,
    /// Modes qualified for this exact peer.
    pub modes: Modes,
    /// Physical subchannels this peer may actually occupy in this layout.
    /// A narrow RU may be valid within a wider AP PPDU.
    pub allowed_subchannels: NonZeroU16,
    /// Individual TX or per-user beam power limits.
    pub power: PowerLimit,
    /// Shared station/AC AQL budget across all selected TIDs. None for UL.
    pub downlink_aql: Option<Credit>,
}

/// Borrowed snapshot from the original scheduler or BSR owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Flow<'a> {
    /// Current peer and mode evidence.
    pub peer: &'a Peer,
    /// Exact classified `QoS` TID.
    pub tid: Tid,
    /// Actual classified AC after WMM admission/downgrade.
    pub ac: Ac,
    /// Queue/BSR snapshot generation, not a recyclable queue index.
    pub revision: NonZeroU64,
    /// Original local or remote queue source.
    pub source: QueueSource,
    /// Time of the actual queue observation.
    pub at: Stamp,
    /// Current directional link mapping.
    pub mapping: Mapping<'a>,
    /// Actual RF/residency/TWT/BA/ordering admission from the original owners.
    pub admission: smps::Admission,
    /// Eligible payload bytes, excluding already owned DMA or firmware data.
    pub available_bytes: u64,
    /// Qualified number of eligible MPDUs, if available.
    pub available_mpdus: Option<u32>,
    /// Earliest continuously eligible instant. Unknown is not treated as old.
    pub eligible_since: Option<Stamp>,
    /// Last actual terminal service, not an earlier recommendation.
    pub last_service: Option<Stamp>,
    /// Optional soft target completion time.
    pub deadline: Option<Stamp>,
    /// Remaining actual TWT/residency window for this flow, with access time.
    pub window_ns: NonZeroU64,
    /// Existing service-owner advice; never creates extra credit.
    pub service: Option<service_policy::Advice>,
}

/// One selected portion of an original queue or remote BSR.
#[derive(Clone, Copy, Debug)]
pub struct Portion<'a> {
    /// Index into the exact supplied flow roster.
    pub flow: usize,
    /// Original acknowledged-payload candidate length.
    pub payload_bytes: NonZeroU32,
    /// Number of original MPDUs selected by the aggregation owner.
    pub mpdus: NonZeroU32,
    /// Actual payload-size class of the selected MPDUs.
    pub size_class: SizeClass,
    /// Qualified local AQL charge for the selected portion (not a second
    /// physical RF occupancy estimate). None is valid only for remote BSR.
    pub aql_charge_ns: Option<NonZeroU64>,
    /// Matching measured rate evidence or an explicitly qualified prior.
    pub quality: Quality<'a>,
}

/// Exact PSDU geometry supplied by the original aggregation owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Psdu {
    /// One MPDU, including all headers, crypto overhead and FCS.
    Single(NonZeroU32),
    /// An actual A-MPDU, including delimiters/alignment from the shared PHY.
    Aggregate {
        /// Exact component geometry.
        aggregate: phy::Aggregate,
        /// Additional final padding/delimiters when actually present.
        final_delimiters: Option<u32>,
    },
}

impl Psdu {
    fn lengths(self) -> Result<(u32, u32)> {
        match self {
            Self::Single(bytes) => Ok((bytes.get(), 1)),
            Self::Aggregate {
                aggregate,
                final_delimiters,
            } if aggregate.mpdus() != 0 => {
                let bytes = match final_delimiters {
                    Some(count) => aggregate.padded(count).map_err(|_| Error::Duration)?,
                    None => aggregate.bytes(),
                };
                Ok((bytes, aggregate.mpdus()))
            }
            Self::Aggregate { .. } => Err(Error::Queue),
        }
    }
}

/// Independently qualified spatial compatibility for an exact set of peers
/// sharing the same frequency resource. SNR alone does not establish this.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SpatialGroup<'a> {
    /// Original qualification receipt.
    pub id: NonZeroU64,
    /// Exact radio/channel/chain/layout/policy generation.
    pub identity: Identity,
    /// Actual signaled layout identity.
    pub layout: NonZeroU64,
    /// Actual covered frequency resource.
    pub footprint: Footprint,
    /// AP-relative direction.
    pub direction: Direction,
    /// Time at which this group was physically qualified.
    pub at: Stamp,
    /// Exact negotiated peers, including original operating-mode revisions.
    pub members: &'a [Peer],
    /// Qualified simultaneous group stream limit.
    pub streams: smps::Streams,
}

/// One user in the proposed simultaneous PPDU.
#[derive(Clone, Copy, Debug)]
pub struct User<'a> {
    /// Current peer.
    pub peer: &'a Peer,
    /// Actual selected allocation shape and frequency placement.
    pub placement: Placement<'a>,
    /// Actual data-rate geometry.
    pub rate: phy::Rate,
    /// Actual coding and final qualified symbol count.
    pub data: phy::DataField,
    /// Actual number of transmitted space-time streams, including STBC.
    pub space_time_streams: smps::Streams,
    /// Exact aggregate geometry, including MPDU overhead.
    pub psdu: Psdu,
    /// Portions supplied by the existing queue/aggregation owner.
    pub portions: &'a [Portion<'a>],
    /// Actual qualified physical power.
    pub power: Power<'a>,
    /// Whether the original transmission uses beamforming.
    pub beamformed: bool,
    /// Fresh local sounding receipt for downlink beamforming.
    pub sounding: Option<Sounding>,
    /// Qualified exact spatial group, required for shared frequency resources.
    pub spatial: Option<&'a SpatialGroup<'a>>,
}

/// A complete prequalified PHY/signaling candidate. No packet is reserved.
#[derive(Clone, Copy, Debug)]
pub struct Candidate<'a> {
    /// Stable nonreused candidate ID for deterministic ties.
    pub id: NonZeroU64,
    /// Original radio and layout generations.
    pub identity: Identity,
    /// Actual qualified signaled allocation tuple, including MRU legality.
    pub layout: NonZeroU64,
    /// Proposed physical organization.
    pub mode: Mode,
    /// Common actual PPDU preamble, training, signaling and extension.
    pub preamble: phy::Preamble,
    /// All simultaneously served users.
    pub users: &'a [User<'a>],
    /// Qualified per-mode access/control/response/sounding costs.
    pub overhead: Overhead,
}

/// Borrowed scratch per user; no large kernel stack arrays or allocation.
#[derive(Clone, Copy, Debug, Default)]
pub struct UserScratch {
    footprint: Footprint,
    streams: u8,
    peak_pw: u64,
    group_count: usize,
}

/// Borrowed scratch per original flow.
#[derive(Clone, Copy, Debug, Default)]
pub struct FlowScratch {
    eligible: bool,
    starved: bool,
    deadline_slack: Option<u64>,
    urgency: u16,
    selected: bool,
    expected_milli_bytes: u64,
}

/// Caller-provided work area, reused for each candidate.
#[derive(Debug)]
pub struct Workspace<'a> {
    /// At least the maximum user count among candidates.
    pub users: &'a mut [UserScratch],
    /// At least the complete flow roster length.
    pub flows: &'a mut [FlowScratch],
}

/// A proposal's permissible consumer, never physical authorization.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Disposition {
    /// Compare to actual firmware choices; must not command hardware.
    Observe,
    /// Existing host owner may revalidate and consider this plan.
    HostProposal,
}

/// Borrowed winning proposal and original snapshot coordinates.
#[derive(Clone, Copy, Debug)]
pub struct Plan<'a> {
    /// Exact resource/policy generation and decision time.
    pub context: &'a Context,
    /// Original candidate (including all selected queue and peer identities).
    pub candidate: &'a Candidate<'a>,
    /// Original flow roster for the selected indices.
    pub flows: &'a [Flow<'a>],
    /// Computed PPDU, exchange and ranking costs.
    pub cost: Cost,
    /// Permissible consumer.
    pub disposition: Disposition,
}

/// Original telemetry correlated by the existing firmware/runtime owner.
///
/// Only compare the same actual layout, selected original payloads and
/// decision epoch. This is not a new telemetry recorder or completion owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Observation {
    /// Original resource and admission identity at transmission.
    pub identity: Identity,
    /// Original qualified proposal matched by the observation producer.
    pub candidate: NonZeroU64,
    /// Actual signaled layout identity.
    pub layout: NonZeroU64,
    /// Actual physical scheduling mode.
    pub mode: Mode,
    /// Actual AP-relative direction.
    pub direction: Direction,
    /// Exact decision clock sample, not the terminal report time.
    pub decision_at: Stamp,
    /// Original observation completion clock sample.
    pub reported_at: Stamp,
    /// Exact original selected payload, excluding retry duplicates.
    pub attempted_payload_bytes: u64,
    /// Independently measured shared PPDU/exchange occupancy, if available.
    /// Do not sum simultaneous per-user airtime counters.
    pub occupied_ns: Option<NonZeroU64>,
    /// Complete measured access plus exchange latency from the decision.
    pub latency_ns: Option<NonZeroU64>,
    /// Original successfully delivered payload, zero only for known failure.
    pub delivered_payload_bytes: Option<u64>,
}

/// Descriptive position of an observation within a predicted interval.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Relative {
    /// Observation falls below the prediction.
    Below,
    /// Observation lies inside the inclusive bounds.
    Within,
    /// Observation exceeds the prediction.
    Above,
}

impl Relative {
    const fn classify(value: u128, lower: u128, upper: u128) -> Self {
        if value < lower {
            Self::Below
        } else if value > upper {
            Self::Above
        } else {
            Self::Within
        }
    }
}

/// Descriptive comparison, not a proof of RF admission or calibration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Comparison {
    /// Measured minus predicted occupied nanoseconds, when qualified.
    pub occupied_error_ns: Option<i128>,
    /// Measured complete latency relative to the predicted bounds.
    pub latency: Option<Relative>,
    /// Measured delivered payload relative to the expected delivery interval.
    /// A single outcome outside an expected interval is not a validation error.
    pub delivery: Option<Relative>,
}

impl Plan<'_> {
    /// Compare original correlated telemetry without creating another owner.
    ///
    /// Unknown physical occupancy, latency or delivery remains unknown.
    /// A different firmware selection can be evaluated as another candidate,
    /// not falsely attributed to this plan.
    ///
    /// # Errors
    /// Different identity, allocation, payload or decision epoch; invalid
    /// time order or contradictory measured duration/delivery evidence.
    pub fn compare(&self, observation: Observation) -> Result<Comparison> {
        if observation.identity != self.context.identity
            || observation.candidate != self.candidate.id
            || observation.layout != self.candidate.layout
            || observation.mode != self.candidate.mode
            || observation.direction != self.context.direction
            || observation.decision_at != self.context.now
            || observation.attempted_payload_bytes != self.cost.payload_bytes
        {
            return Err(Error::Stale);
        }
        let age = observation
            .reported_at
            .elapsed_ns(self.context.now)
            .ok_or(Error::Stale)?;
        if observation
            .occupied_ns
            .is_some_and(|duration| duration.get() > age)
            || observation
                .latency_ns
                .is_some_and(|duration| duration.get() > age)
            || observation
                .occupied_ns
                .zip(observation.latency_ns)
                .is_some_and(|(air, latency)| air > latency)
            || observation
                .delivered_payload_bytes
                .is_some_and(|bytes| bytes > self.cost.payload_bytes)
        {
            return Err(Error::Evidence);
        }
        Ok(Comparison {
            occupied_error_ns: observation
                .occupied_ns
                .map(|duration| i128::from(duration.get()) - i128::from(self.cost.occupied_ns)),
            latency: observation.latency_ns.map(|duration| {
                Relative::classify(
                    u128::from(duration.get()),
                    u128::from(self.cost.latency.lower()),
                    u128::from(self.cost.latency.upper()),
                )
            }),
            delivery: observation.delivered_payload_bytes.map(|bytes| {
                Relative::classify(
                    u128::from(bytes) * 1000,
                    u128::from(self.cost.expected_lower_milli_bytes),
                    u128::from(self.cost.expected_upper_milli_bytes),
                )
            }),
        })
    }
}

/// Result of comparing a complete bounded candidate set.
#[derive(Clone, Copy, Debug)]
pub struct Decision<'a> {
    /// Best qualified candidate, or none if every candidate was rejected.
    pub best: Option<Plan<'a>>,
    /// Best physically host-controllable proposal, if any.
    pub best_host: Option<Plan<'a>>,
    /// Number of rejected candidates.
    pub rejected: usize,
    /// Last rejection in input order for diagnostics.
    pub last_rejection: Option<Error>,
}

fn check_limits(
    ctx: &Context,
    flows: &[Flow<'_>],
    candidates: &[Candidate<'_>],
    ws: &Workspace<'_>,
) -> Result<()> {
    let policy = ctx.policy;
    ctx.channel.validate()?;
    if policy.min_rate_margin > 1000
        || (ctx.direction == Direction::Downlink) != ctx.shared_downlink_power.is_some()
        || (ctx.direction == Direction::Downlink) != ctx.shared_downlink_aql.is_some()
    {
        return Err(Error::Geometry);
    }
    if flows.len() > policy.max_flows.get()
        || candidates.len() > policy.max_candidates.get()
        || ws.flows.len() < flows.len()
        || candidates
            .iter()
            .any(|c| c.users.len() > policy.max_users.get() || c.users.len() > ws.users.len())
    {
        return Err(Error::Capacity);
    }
    Ok(())
}

fn disposition(ctx: &Context, mode: Mode) -> Disposition {
    match ctx.authority {
        Authority::Host { controllable }
            if controllable.contains(mode)
                && !(ctx.direction == Direction::Uplink && mode == Mode::Su) =>
        {
            Disposition::HostProposal
        }
        _ => Disposition::Observe,
    }
}

/// Evaluate and rank the supplied complete physical candidates.
///
/// The caller enumerates independently qualified actual layouts (not arbitrary
/// RU tone counts) under existing ownership. Search is bounded by the policy
/// and caller workspace. Invalid individual candidates are rejected without
/// losing a valid alternative; a malformed roster fails the whole decision.
///
/// # Errors
/// Invalid context or original flow roster, insufficient workspace or
/// candidate count exceeding the explicit bound.
pub fn select<'a>(
    context: &'a Context,
    flows: &'a [Flow<'a>],
    candidates: &'a [Candidate<'a>],
    workspace: &mut Workspace<'_>,
) -> Result<Decision<'a>> {
    check_limits(context, flows, candidates, workspace)?;
    evidence::prepare(context, flows, workspace.flows)?;
    let mut decision = Decision {
        best: None,
        best_host: None,
        rejected: 0,
        last_rejection: None,
    };
    for (index, candidate) in candidates.iter().enumerate() {
        // Candidate IDs may not alias, even for an invalid candidate.
        if candidates[..index]
            .iter()
            .any(|previous| previous.id == candidate.id)
        {
            return Err(Error::Stale);
        }
        match cost::evaluate(context, flows, candidate, workspace) {
            Ok(cost) => {
                let plan = Plan {
                    context,
                    candidate,
                    flows,
                    cost,
                    disposition: disposition(context, candidate.mode),
                };
                if decision.best.is_none_or(|old| cost::prefer(&plan, &old)) {
                    decision.best = Some(plan);
                }
                if plan.disposition == Disposition::HostProposal
                    && decision
                        .best_host
                        .is_none_or(|old| cost::prefer(&plan, &old))
                {
                    decision.best_host = Some(plan);
                }
            }
            Err(error) => {
                decision.rejected += 1;
                decision.last_rejection = Some(error);
            }
        }
    }
    Ok(decision)
}

/// Validate and cost one complete candidate against the same snapshot.
///
/// # Errors
/// Invalid context, roster, candidate, evidence, resource or arithmetic.
pub fn evaluate(
    context: &Context,
    flows: &[Flow<'_>],
    candidate: &Candidate<'_>,
    workspace: &mut Workspace<'_>,
) -> Result<Cost> {
    check_limits(context, flows, core::slice::from_ref(candidate), workspace)?;
    evidence::prepare(context, flows, workspace.flows)?;
    cost::evaluate(context, flows, candidate, workspace)
}
