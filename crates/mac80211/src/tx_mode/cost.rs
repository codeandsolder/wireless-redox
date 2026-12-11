// SPDX-License-Identifier: GPL-2.0-only
//! Common PPDU time, linear power and bounded advisory candidate scoring.

use core::num::NonZeroU64;

use wireless_ieee80211::phy::{self, Rate, Timing};

use crate::rate_quality::{self as rq, SizeClass, Traffic};

use super::{
    Candidate, Context, Direction, Error, Flow, FlowScratch, Footprint, Mode, Placement, Plan,
    PowerLimit, Result, User, UserScratch, Workspace,
    evidence::{self, RateContext},
};

/// Inclusive qualified duration estimate, in nanoseconds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DurationBounds {
    lower: u64,
    upper: u64,
}

impl DurationBounds {
    /// An explicitly qualified exact duration, including a known zero.
    #[must_use = "use the qualified duration rather than an implicit zero"]
    pub const fn point(ns: u64) -> Self {
        Self {
            lower: ns,
            upper: ns,
        }
    }

    /// Construct inclusive bounds.
    /// # Errors
    /// Reversed bounds.
    pub const fn new(lower: u64, upper: u64) -> Result<Self> {
        if lower > upper {
            return Err(Error::Duration);
        }
        Ok(Self { lower, upper })
    }

    /// Earliest qualified duration.
    #[must_use = "retain the lower duration bound"]
    pub const fn lower(self) -> u64 {
        self.lower
    }

    /// Latest qualified duration.
    #[must_use = "retain the upper duration bound"]
    pub const fn upper(self) -> u64 {
        self.upper
    }

    fn add(self, ns: u64) -> Result<Self> {
        Ok(Self {
            lower: self.lower.checked_add(ns).ok_or(Error::Overflow)?,
            upper: self.upper.checked_add(ns).ok_or(Error::Overflow)?,
        })
    }
}

/// Actual protection exchange; a known absence is explicit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Protection {
    /// No protection frame is required for this qualified opportunity.
    None,
    /// Full RTS/CTS exchange and required gaps.
    RtsCts(phy::Exchange),
    /// Another qualified protection mechanism (not dynamic-SMPS RTS).
    Other(phy::Exchange),
}

impl Protection {
    /// Whether a qualified RTS/CTS exchange is included.
    #[must_use = "verify the dynamic-SMPS protection requirement"]
    pub const fn is_rts(self) -> bool {
        matches!(self, Self::RtsCts(exchange) if exchange.ns() != 0)
    }

    const fn ns(self) -> Result<u64> {
        match self {
            Self::None => Ok(0),
            Self::RtsCts(exchange) | Self::Other(exchange) if exchange.ns() != 0 => {
                Ok(exchange.ns())
            }
            _ => Err(Error::Duration),
        }
    }
}

/// Nonoverlapping qualified access and exchange cost components.
///
/// Control frames use the shared PHY exchange arithmetic, not nominal
/// throughput estimates. The caller must not include the same frame/gap twice.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Overhead {
    /// Contention/channel access latency, separate from occupied RF time.
    pub access: DurationBounds,
    /// Actual qualified protection exchange.
    pub protection: Protection,
    /// Actual trigger and gaps (nonzero exactly for trigger-based PPDU).
    pub trigger: phy::Exchange,
    /// Actual response/ACK/BA sequence and gaps; zero only when no response
    /// is independently qualified for this transmission.
    pub response: phy::Exchange,
    /// Sounding exchanges actually consumed in this opportunity.
    pub sounding_now: phy::Exchange,
    /// Separately amortized future sounding overhead, not physical occupancy
    /// of this opportunity. Do not include an exchange already charged above.
    pub amortized_sounding_ns: u64,
}

impl Overhead {
    fn occupied(self, timing: Timing, triggered: bool) -> Result<u64> {
        if triggered != (self.trigger.ns() != 0) {
            return Err(Error::Duration);
        }
        let protection = self.protection.ns()?;
        u64::from(timing.total_ns())
            .checked_add(protection)
            .and_then(|n| n.checked_add(self.trigger.ns()))
            .and_then(|n| n.checked_add(self.response.ns()))
            .and_then(|n| n.checked_add(self.sounding_now.ns()))
            .ok_or(Error::Overflow)
    }
}

/// Explicit cost of one complete qualified opportunity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Cost {
    /// Shared simultaneous PPDU timing, counted once.
    pub ppdu: Timing,
    /// Individual qualified cost components.
    pub overhead: Overhead,
    /// Actual occupied medium time in ns, excluding channel access latency.
    pub occupied_ns: u64,
    /// Complete access plus actual transmission/response latency.
    pub latency: DurationBounds,
    /// Conservative comparison cost including amortized future sounding.
    pub comparison_ns: u64,
    /// Original payload bytes proposed, excluding headers, padding and retries.
    pub payload_bytes: u64,
    /// Lower expected acknowledged payload, in milli-bytes.
    pub expected_lower_milli_bytes: u64,
    /// Upper expected acknowledged payload, in milli-bytes.
    pub expected_upper_milli_bytes: u64,
    /// Original MPDUs proposed.
    pub mpdus: u64,
    /// Sum of independently qualified accounting charges for local TXQs.
    /// This is not the physical PPDU occupancy; absent for UL.
    pub aql_charge_ns: Option<u64>,
    /// Number of simultaneous independent frequency resources.
    pub resources: usize,
    /// Peak concurrent space-time streams on any one resource.
    pub peak_streams: u8,
    /// Total local transmitter power bound in nW for DL; UL transmitters
    /// are independent and are not incorrectly summed as one transmitter.
    pub downlink_power_nw: Option<u64>,
    /// Continuously eligible starved flows served with positive lower estimate.
    pub starved_served: usize,
    /// Urgent deadline flows served (including already overdue flows).
    pub urgent_served: usize,
    /// Eligible flows whose future deadline falls within this opportunity
    /// but is not expected to receive service by then.
    pub deadline_misses: usize,
    /// Sum of fresh service-owner urgency on actually selected flows.
    pub service_urgency: u64,
}

/// Recovered duration-cost shape: n=ceil(P/D), cost=n*(D+H).
///
/// Independent of the one-PPDU evaluator: only use for an externally
/// qualified sequence of equal service windows. It does not assume that a
/// changing MU queue composition can actually repeat an identical PPDU.
///
/// # Errors
/// Integer overflow.
pub fn repeated_duration_cost(
    total_service_ns: u64,
    effective_service_ns: NonZeroU64,
    overhead_ns: u64,
) -> Result<(u64, u64)> {
    let count = total_service_ns.div_ceil(effective_service_ns.get());
    if count == 0 {
        return Ok((0, 0));
    }
    let duration = effective_service_ns
        .get()
        .checked_add(overhead_ns)
        .ok_or(Error::Overflow)?;
    Ok((count, count.checked_mul(duration).ok_or(Error::Overflow)?))
}

#[derive(Default)]
struct PowerTotal {
    per_20: [u64; 16],
    total: u64,
}

fn user_power(
    ctx: &Context,
    user: &User<'_>,
    footprint: Footprint,
    total: &mut PowerTotal,
) -> Result<()> {
    let limit = user.peer.power;
    let power = user.power;
    let occupied = footprint.subchannels(ctx.channel.width);
    if power.per_20_nw.len() != ctx.channel.width.subchannels() as usize
        || power.peak_tone_pw > limit.per_tone_pw
    {
        return Err(Error::Power);
    }
    let mut user_total = 0_u64;
    for (index, value) in power.per_20_nw.iter().copied().enumerate() {
        let active = occupied & (1 << index) != 0;
        if active != (value != 0) || value > limit.per_20_nw.get() {
            return Err(Error::Power);
        }
        user_total = user_total.checked_add(value).ok_or(Error::Overflow)?;
        if let Some(shared) = ctx.shared_downlink_power {
            let accumulated = total.per_20.get_mut(index).ok_or(Error::Power)?;
            *accumulated = accumulated.checked_add(value).ok_or(Error::Overflow)?;
            if *accumulated > shared.per_20_nw.get() {
                return Err(Error::Power);
            }
        }
    }
    if user_total > limit.total_nw.get() {
        return Err(Error::Power);
    }
    if let Some(shared) = ctx.shared_downlink_power {
        total.total = total.total.checked_add(user_total).ok_or(Error::Overflow)?;
        if total.total > shared.total_nw.get() || power.peak_tone_pw > shared.per_tone_pw {
            return Err(Error::Power);
        }
    }
    Ok(())
}

fn same_shape(a: Placement<'_>, b: Placement<'_>) -> bool {
    match (a, b) {
        (Placement::Full, Placement::Full) => true,
        (Placement::Ru { shape: a, .. }, Placement::Ru { shape: b, .. }) => a == b,
        _ => false,
    }
}

fn actual_sts(user: &User<'_>, nss: u8) -> Result<u8> {
    let sts = user.space_time_streams.get();
    let valid = if !user.data.stbc {
        sts == nss
    } else if matches!(user.rate, Rate::Ht { .. }) {
        (nss + 1..=nss.saturating_mul(2).min(4)).contains(&sts)
    } else {
        sts == nss * 2
    };
    if !valid {
        return Err(Error::Geometry);
    }
    Ok(sts)
}

struct Resources {
    groups: usize,
    peak_streams: u8,
    downlink_power_nw: Option<u64>,
}

fn prepare_resources(
    ctx: &Context,
    candidate: &Candidate<'_>,
    scratch: &mut [UserScratch],
) -> Result<Resources> {
    let mut power = PowerTotal::default();
    for (index, user) in candidate.users.iter().enumerate() {
        let footprint = ctx.channel.footprint(user.placement)?;
        let nss = user.rate.spatial_streams().map_err(|_| Error::Geometry)?;
        evidence::peer_user(ctx, candidate, user, footprint, nss)?;
        let sts = actual_sts(user, nss)?;
        if sts > ctx.streams.get() {
            return Err(Error::Spatial);
        }
        if ctx.direction == Direction::Uplink && sts > user.peer.selection.limit.peer_tx_nsts.get()
        {
            return Err(Error::Capability);
        }
        for (previous, previous_scratch) in candidate.users[..index].iter().zip(&scratch[..index]) {
            if previous.peer.scope.peer == user.peer.scope.peer {
                return Err(Error::Stale);
            }
            if previous_scratch.footprint.overlaps(footprint)
                && (previous_scratch.footprint != footprint
                    || !same_shape(previous.placement, user.placement))
            {
                return Err(Error::Geometry);
            }
        }
        user_power(ctx, user, footprint, &mut power)?;
        scratch[index] = UserScratch {
            footprint,
            streams: sts,
            peak_pw: user.power.peak_tone_pw.get(),
            group_count: 1,
        };
    }

    let mut resources = Resources {
        groups: 0,
        peak_streams: 0,
        downlink_power_nw: ctx.shared_downlink_power.map(|_| power.total),
    };
    for index in 0..candidate.users.len() {
        let footprint = scratch[index].footprint;
        if scratch[..index]
            .iter()
            .any(|earlier| earlier.footprint == footprint)
        {
            continue;
        }
        resources.groups += 1;
        let mut count = 0;
        let mut streams = 0_u8;
        let mut peak_pw = 0_u64;
        for member in scratch
            .iter()
            .filter(|member| member.footprint == footprint)
        {
            count += 1;
            streams = streams.checked_add(member.streams).ok_or(Error::Spatial)?;
            if ctx.shared_downlink_power.is_some() {
                peak_pw = peak_pw.checked_add(member.peak_pw).ok_or(Error::Overflow)?;
            }
        }
        if streams > ctx.streams.get() {
            return Err(Error::Spatial);
        }
        if let Some(PowerLimit { per_tone_pw, .. }) = ctx.shared_downlink_power
            && peak_pw > per_tone_pw.get()
        {
            return Err(Error::Power);
        }
        resources.peak_streams = resources.peak_streams.max(streams);
        validate_group(ctx, candidate, scratch, footprint, count, streams)?;
        for member in scratch
            .iter_mut()
            .filter(|member| member.footprint == footprint)
        {
            member.group_count = count;
        }
    }
    validate_mode(candidate, &resources)?;
    Ok(resources)
}

fn validate_mode(candidate: &Candidate<'_>, resources: &Resources) -> Result<()> {
    let count = candidate.users.len();
    let valid_mode = match candidate.mode {
        Mode::Su => count == 1,
        Mode::Ofdma => {
            count == resources.groups
                && candidate
                    .users
                    .iter()
                    .all(|user| matches!(user.placement, Placement::Ru { .. }))
        }
        Mode::MuMimo => count > 1 && resources.groups == 1,
        Mode::Combined => {
            resources.groups > 1
                && count > resources.groups
                && candidate
                    .users
                    .iter()
                    .all(|user| matches!(user.placement, Placement::Ru { .. }))
        }
    };
    if !valid_mode {
        return Err(Error::Geometry);
    }
    let trained = match candidate.preamble.ltf {
        phy::Ltf::None => 1,
        phy::Ltf::Legacy(count) | phy::Ltf::Modern { count, .. } => count,
        phy::Ltf::Ht { data, extension } => {
            if u16::from(resources.peak_streams)
                + u16::from(if extension == 4 { 3 } else { extension })
                > 4
            {
                return Err(Error::Spatial);
            }
            data
        }
    };
    if trained < resources.peak_streams {
        return Err(Error::Spatial);
    }
    Ok(())
}

fn validate_group(
    ctx: &Context,
    candidate: &Candidate<'_>,
    scratch: &[UserScratch],
    footprint: Footprint,
    count: usize,
    streams: u8,
) -> Result<()> {
    let members = candidate
        .users
        .iter()
        .zip(scratch)
        .filter(|(_, s)| s.footprint == footprint);
    let first = members.clone().next().ok_or(Error::Geometry)?.0;
    if count == 1 {
        return if first.spatial.is_none() {
            Ok(())
        } else {
            Err(Error::Spatial)
        };
    }
    let group = first.spatial.ok_or(Error::Spatial)?;
    if group.identity != ctx.identity
        || group.layout != candidate.layout
        || group.footprint != footprint
        || group.direction != ctx.direction
        || group.members.len() != count
        || streams > group.streams.get()
        || ctx
            .now
            .elapsed_ns(group.at)
            .is_none_or(|age| age > ctx.policy.spatial_age_ns.get())
    {
        return Err(Error::Spatial);
    }
    for (user, _) in members {
        if user.spatial != Some(group) || !group.members.contains(user.peer) {
            return Err(Error::Spatial);
        }
    }
    Ok(())
}

// Success is an MPDU-attempt fraction, not a byte-weighted fraction.
// With heterogeneous packet sizes, bound the delivered bytes by both
// the successful and unsuccessful MPDU counts. No independence assumption.
fn payload_bounds(
    portion: &super::Portion<'_>,
    success: super::SuccessBounds,
) -> Result<(u64, u64)> {
    let count = u128::from(portion.mpdus.get());
    let bytes = u128::from(portion.payload_bytes.get());
    let (min, max) = match portion.size_class {
        SizeClass::Range { min, max } => (u128::from(min), u128::from(max)),
        SizeClass::Mixed | SizeClass::Unknown if count == 1 => (bytes, bytes),
        SizeClass::Mixed | SizeClass::Unknown => (0, bytes),
    };
    let total = bytes * 1000;
    let low = u128::from(success.lower());
    let high = u128::from(success.upper());
    let lower = (count * low * min).max(total.saturating_sub(count * (1000 - low) * max));
    let upper = (count * high * max).min(total.saturating_sub(count * (1000 - high) * min));
    Ok((
        u64::try_from(lower).map_err(|_| Error::Overflow)?,
        u64::try_from(upper).map_err(|_| Error::Overflow)?,
    ))
}

#[derive(Clone, Copy, Default)]
struct Delivery {
    bytes: u64,
    mpdus: u64,
    lower: u64,
    upper: u64,
    aql_ns: u64,
}

impl Delivery {
    fn add(&mut self, other: Self) -> Result<()> {
        self.bytes = self.bytes.checked_add(other.bytes).ok_or(Error::Overflow)?;
        self.mpdus = self.mpdus.checked_add(other.mpdus).ok_or(Error::Overflow)?;
        self.lower = self.lower.checked_add(other.lower).ok_or(Error::Overflow)?;
        self.upper = self.upper.checked_add(other.upper).ok_or(Error::Overflow)?;
        self.aql_ns = self
            .aql_ns
            .checked_add(other.aql_ns)
            .ok_or(Error::Overflow)?;
        Ok(())
    }
}

struct Evaluation<'a, 'b> {
    ctx: &'a Context,
    candidate: &'a Candidate<'a>,
    flows: &'a [Flow<'a>],
    flow_state: &'b mut [FlowScratch],
}

impl Evaluation<'_, '_> {
    fn user(&mut self, user: &User<'_>, state: UserScratch) -> Result<(Timing, Delivery)> {
        let ctx = self.ctx;
        let candidate = self.candidate;
        if user.portions.is_empty() || user.portions.len() > ctx.policy.max_flows.get() {
            return Err(Error::Queue);
        }
        let (psdu_bytes, psdu_mpdus) = user.psdu.lengths()?;
        if matches!(user.rate, Rate::Cck(_) | Rate::Ofdm(_))
            && !matches!(user.psdu, super::Psdu::Single(_))
        {
            return Err(Error::Duration);
        }
        if candidate.users.len() > 1 && user.data.qualified_symbols.is_none() {
            return Err(Error::Duration);
        }
        let timing = user
            .rate
            .duration(psdu_bytes, candidate.preamble, user.data)
            .map_err(|_| Error::Duration)?;
        let nss = user.rate.spatial_streams().map_err(|_| Error::Geometry)?;
        let sounding =
            evidence::sounding_valid(ctx, user, state.footprint, nss, state.group_count > 1)?;
        let rate = evidence::expected_rate(ctx, candidate, user)?;
        let physical = RateContext::expected(ctx, candidate, user, state.footprint);
        let mut delivery = Delivery::default();
        for portion in user.portions {
            let flow = self.flows.get(portion.flow).ok_or(Error::Stale)?;
            let slot = self
                .flow_state
                .get_mut(portion.flow)
                .ok_or(Error::Capacity)?;
            evidence::portion_valid(ctx, user, flow, portion, slot)?;
            let expected = rq::Key {
                scope: user.peer.scope,
                traffic: Traffic::Qos(flow.tid),
                direction: match ctx.direction {
                    Direction::Downlink => rq::Direction::Tx,
                    Direction::Uplink => rq::Direction::Rx,
                },
                channel: ctx.identity.channel,
                chains: rq::ChainDomain::Applied(ctx.identity.chains),
                sounding,
                layout: Some(physical),
                rate,
                size_class: portion.size_class,
            };
            let success = evidence::quality(ctx, portion, expected)?;
            let bytes = u64::from(portion.payload_bytes.get());
            let (lower, upper) = payload_bounds(portion, success)?;
            delivery.add(Delivery {
                bytes,
                mpdus: u64::from(portion.mpdus.get()),
                lower,
                upper,
                aql_ns: portion.aql_charge_ns.map_or(0, NonZeroU64::get),
            })?;
            slot.selected = true;
            slot.expected_milli_bytes = lower;
        }
        if delivery.mpdus != u64::from(psdu_mpdus)
            || delivery
                .bytes
                .checked_add(
                    delivery
                        .mpdus
                        .checked_mul(if matches!(user.psdu, super::Psdu::Aggregate { .. }) {
                            8
                        } else {
                            4
                        })
                        .ok_or(Error::Overflow)?,
                )
                .is_none_or(|bytes| bytes > u64::from(psdu_bytes))
        {
            return Err(Error::Queue);
        }
        if user
            .peer
            .downlink_aql
            .is_some_and(|credit| !credit.allows(delivery.aql_ns))
        {
            return Err(Error::Queue);
        }
        Ok((timing, delivery))
    }
}

#[derive(Default)]
struct Fairness {
    starved: usize,
    urgent: usize,
    misses: usize,
    service: u64,
}

fn fairness(
    ctx: &Context,
    flows: &[Flow<'_>],
    scratch: &[FlowScratch],
    latency: u64,
) -> Result<Fairness> {
    let mut rank = Fairness::default();
    for (flow, state) in flows.iter().zip(scratch) {
        if !state.eligible {
            continue;
        }
        if state.selected && latency > flow.window_ns.get() {
            return Err(Error::Queue);
        }
        let served = state.selected && state.expected_milli_bytes != 0;
        if served {
            rank.starved += usize::from(state.starved);
            rank.service = rank
                .service
                .checked_add(u64::from(state.urgency))
                .ok_or(Error::Overflow)?;
        }
        if let Some(slack) = state.deadline_slack {
            let on_time = served && latency <= slack;
            if served && slack <= ctx.policy.urgent_ns && (slack == 0 || on_time) {
                rank.urgent += 1;
            }
            if slack != 0 && slack <= latency && !on_time {
                rank.misses += 1;
            }
        }
    }
    Ok(rank)
}

pub(super) fn evaluate<'a>(
    ctx: &Context,
    flows: &'a [Flow<'a>],
    candidate: &'a Candidate<'a>,
    workspace: &mut Workspace<'_>,
) -> Result<Cost> {
    if candidate.identity != ctx.identity {
        return Err(Error::Stale);
    }
    if !ctx.modes.contains(candidate.mode) || !evidence::format_valid(ctx, candidate) {
        return Err(Error::Capability);
    }
    if candidate.users.is_empty() {
        return Err(Error::Queue);
    }
    let user_state = workspace
        .users
        .get_mut(..candidate.users.len())
        .ok_or(Error::Capacity)?;
    let flow_state = workspace
        .flows
        .get_mut(..flows.len())
        .ok_or(Error::Capacity)?;
    for slot in flow_state.iter_mut() {
        slot.selected = false;
        slot.expected_milli_bytes = 0;
    }
    let resources = prepare_resources(ctx, candidate, user_state)?;
    let mut evaluation = Evaluation {
        ctx,
        candidate,
        flows,
        flow_state,
    };
    let mut ppdu = None;
    let mut delivery = Delivery::default();
    for (user, state) in candidate.users.iter().zip(user_state.iter().copied()) {
        let (timing, sent) = evaluation.user(user, state)?;
        if ppdu.is_some_and(|common| common != timing) {
            // Different per-user minima are not a common actual PPDU length.
            return Err(Error::Duration);
        }
        ppdu = Some(timing);
        delivery.add(sent)?;
    }
    if ctx
        .shared_downlink_aql
        .is_some_and(|credit| !credit.allows(delivery.aql_ns))
    {
        return Err(Error::Queue);
    }
    let ppdu = ppdu.ok_or(Error::Duration)?;
    if u64::from(ppdu.total_ns()) > ctx.ppdu_limit_ns.get() {
        return Err(Error::Duration);
    }
    let triggered = matches!(
        candidate.preamble.format,
        phy::Format::HeTb | phy::Format::EhtTb
    );
    let occupied = candidate.overhead.occupied(ppdu, triggered)?;
    let latency = candidate.overhead.access.add(occupied)?;
    if occupied > ctx.txop_limit_ns.get() || latency.upper() > ctx.window_ns.get() {
        return Err(Error::Duration);
    }
    let comparison_ns = latency
        .upper()
        .checked_add(candidate.overhead.amortized_sounding_ns)
        .ok_or(Error::Overflow)?;
    let rank = fairness(ctx, flows, evaluation.flow_state, latency.upper())?;
    Ok(Cost {
        ppdu,
        overhead: candidate.overhead,
        occupied_ns: occupied,
        latency,
        comparison_ns,
        payload_bytes: delivery.bytes,
        expected_lower_milli_bytes: delivery.lower,
        expected_upper_milli_bytes: delivery.upper,
        mpdus: delivery.mpdus,
        aql_charge_ns: ctx.shared_downlink_aql.map(|_| delivery.aql_ns),
        resources: resources.groups,
        peak_streams: resources.peak_streams,
        downlink_power_nw: resources.downlink_power_nw,
        starved_served: rank.starved,
        urgent_served: rank.urgent,
        deadline_misses: rank.misses,
        service_urgency: rank.service,
    })
}

pub(super) fn prefer(new: &Plan<'_>, old: &Plan<'_>) -> bool {
    let a = new.cost;
    let b = old.cost;
    // Explicit starvation and deadline priority before expected RF efficiency.
    // Products of two u64 quantities fit u128 without kernel division helpers.
    let lower_a = u128::from(a.expected_lower_milli_bytes) * u128::from(b.comparison_ns);
    let lower_b = u128::from(b.expected_lower_milli_bytes) * u128::from(a.comparison_ns);
    let upper_a = u128::from(a.expected_upper_milli_bytes) * u128::from(b.comparison_ns);
    let upper_b = u128::from(b.expected_upper_milli_bytes) * u128::from(a.comparison_ns);
    (
        a.starved_served,
        a.urgent_served,
        core::cmp::Reverse(a.deadline_misses),
        a.service_urgency,
        lower_a,
        upper_a,
        core::cmp::Reverse(a.latency.upper()),
        core::cmp::Reverse(new.candidate.id),
    ) > (
        b.starved_served,
        b.urgent_served,
        core::cmp::Reverse(b.deadline_misses),
        b.service_urgency,
        lower_b,
        upper_b,
        core::cmp::Reverse(b.latency.upper()),
        core::cmp::Reverse(old.candidate.id),
    )
}
