// SPDX-License-Identifier: GPL-2.0-only
//! Rate, queue and sounding provenance checks. Unknown inputs are not zeros.

use core::num::{NonZeroU8, NonZeroU32, NonZeroU64};

use wireless_ieee80211::phy::{self, Allocation, Bandwidth, Rate};

use crate::{
    beamforming::{Coverage, Feedback, Format as SoundFormat, Measurement},
    rate_quality::{self as rq, SizeClass},
    smps::{Admission, Uplink, Width},
    telemetry::{Scope, Stamp},
    tid_link,
};

use super::{
    Candidate, Context, Direction, Error, Flow, FlowScratch, Footprint, Mapping, Mode, Peer,
    Placement, Portion, QueueSource, Result, User,
};

/// Independently qualified success bounds in parts per thousand.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SuccessBounds {
    lower: u16,
    upper: u16,
}

impl SuccessBounds {
    /// Construct explicit bounded success evidence.
    /// # Errors
    /// Reversed bounds or a probability exceeding one.
    pub const fn new(lower: u16, upper: u16) -> Result<Self> {
        if lower > upper || upper > 1000 {
            return Err(Error::Evidence);
        }
        Ok(Self { lower, upper })
    }

    /// Conservative lower estimate, not a statistical guarantee.
    #[must_use = "use the qualified lower delivery estimate"]
    pub const fn lower(self) -> u16 {
        self.lower
    }

    /// Upper estimate.
    #[must_use = "retain both delivery uncertainty bounds"]
    pub const fn upper(self) -> u16 {
        self.upper
    }
}

/// Physical provenance not encoded by a nominal rate index alone.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RateContext {
    /// Actual allocation/signaling table generation.
    pub geometry: NonZeroU64,
    /// Exact signaled layout identity, including spatial grouping.
    pub layout: NonZeroU64,
    /// Physical frequency resource of this user.
    pub footprint: Footprint,
    /// Exact peer association.
    pub association: NonZeroU64,
    /// Actual negotiated capability generation.
    pub capability: NonZeroU64,
    /// Original operating-mode owner incarnation.
    pub mode_owner: NonZeroU64,
    /// Original operating-mode revision.
    pub mode_revision: u64,
}

/// Original rate-quality evidence or an independently qualified prior.
/// A prior is deliberately distinct from measured success counts.
#[derive(Clone, Copy, Debug)]
pub enum Quality<'a> {
    /// Observed actual MPDU-attempt success fraction. Inferred counts and
    /// measured bytes/airtime are not substitutes for this denominator.
    Measured {
        /// Original immutable rate-quality snapshot.
        snapshot: &'a rq::Snapshot,
        /// Original actual physical provenance.
        context: RateContext,
        /// Caller-qualified correlated uncertainty margin in permille.
        margin: u16,
    },
    /// Independent, explicitly bounded policy/adapter estimate.
    Prior {
        /// Exact rate key and classified size domain.
        key: rq::Key,
        /// Actual physical provenance of the qualified estimate.
        context: RateContext,
        /// Original calibration/policy source incarnation.
        source: NonZeroU64,
        /// Original estimate time.
        at: Stamp,
        /// Explicit lower/upper delivery estimates.
        success: SuccessBounds,
    },
}

/// Fresh compressed feedback retained with its original transaction ticket.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Sounding {
    /// Nonreused sounding state incarnation used by rate-quality evidence.
    pub generation: NonZeroU64,
    /// Original completed feedback measurement.
    pub measurement: Measurement,
    /// Independently measured coherence horizon, if available.
    pub coherence_ns: Option<NonZeroU64>,
    /// Independently qualified stream SNR requirement for this rate.
    pub minimum_snr_qdb: i16,
}

fn fresh(now: Stamp, at: Stamp, maximum: NonZeroU64) -> bool {
    now.elapsed_ns(at).is_some_and(|age| age <= maximum.get())
}

fn scope_matches(ctx: &Context, scope: Scope) -> bool {
    scope.device == ctx.identity.device
        && scope.radio == ctx.identity.radio
        && scope.interface == Some(ctx.identity.interface)
        && scope.link.is_some()
        && scope.peer.is_some()
}

pub(super) fn peer_valid(ctx: &Context, peer: &Peer) -> bool {
    scope_matches(ctx, peer.scope)
        && peer.selection.binding.scope == peer.scope
        && peer.selection.binding.channel == ctx.identity.channel
        && u32::from(peer.allowed_subchannels.get()).count_ones()
            <= width_limit(peer.selection.limit.width)
        && u32::from(peer.allowed_subchannels.get())
            & !((1_u32 << ctx.channel.width.subchannels()) - 1)
            == 0
}

const fn width_limit(width: Width) -> u32 {
    match width {
        Width::Mhz20 => 1,
        Width::Mhz40 => 2,
        Width::Mhz80 => 4,
        Width::Mhz160 => 8,
        Width::Mhz320 => 16,
    }
}

fn mapping_valid(ctx: &Context, flow: &Flow<'_>) -> bool {
    match flow.mapping {
        Mapping::Legacy => true,
        Mapping::MultiLink {
            number,
            eligibility,
        } => {
            let direction = match ctx.direction {
                Direction::Downlink => tid_link::Direction::Downlink,
                Direction::Uplink => tid_link::Direction::Uplink,
            };
            number < 15
                && eligibility.direction() == direction
                && eligibility.tid() == flow.tid.get()
                && eligibility.revision().association() == flow.peer.association
                && eligibility.incarnation(number) == flow.peer.scope.link
                && eligibility.resident() & (1 << number) != 0
        }
    }
}

fn deadline_slack(now: Stamp, deadline: Stamp) -> Result<u64> {
    if let Some(slack) = deadline.elapsed_ns(now) {
        Ok(slack)
    } else if now.elapsed_ns(deadline).is_some() {
        Ok(0)
    } else {
        Err(Error::Stale)
    }
}

fn service_urgency(ctx: &Context, flow: &Flow<'_>) -> Result<u16> {
    let Some(service) = flow.service else {
        return Ok(0);
    };
    if service.urgency_permille > 1000 {
        return Err(Error::Evidence);
    }
    // A stale or absent advice window confers no new priority/credit.
    Ok(
        if service
            .window_end
            .is_some_and(|at| fresh(ctx.now, at, ctx.policy.service_age_ns))
        {
            service.urgency_permille
        } else {
            0
        },
    )
}

pub(super) fn prepare(
    ctx: &Context,
    flows: &[Flow<'_>],
    scratch: &mut [FlowScratch],
) -> Result<()> {
    for (index, (flow, dst)) in flows.iter().zip(scratch).enumerate() {
        if !peer_valid(ctx, flow.peer) || flow.ac != ctx.ac {
            return Err(Error::Stale);
        }
        if flows[..index].iter().any(|old| {
            (old.peer.scope == flow.peer.scope && old.tid == flow.tid)
                || matches!((old.source, flow.source),
                    (QueueSource::Local { id: a, .. }, QueueSource::Local { id: b, .. }) if a == b)
        }) {
            return Err(Error::Stale);
        }
        let max_age = match (ctx.direction, flow.source) {
            (Direction::Downlink, QueueSource::Local { .. }) => {
                if flow.available_mpdus.is_none() {
                    return Err(Error::Evidence);
                }
                ctx.policy.queue_age_ns
            }
            (Direction::Uplink, QueueSource::PeerBsr { .. }) => ctx.policy.bsr_age_ns,
            _ => return Err(Error::Stale),
        };
        let queue_fresh = fresh(ctx.now, flow.at, max_age);
        let mut service_age = flow
            .eligible_since
            .map(|at| ctx.now.elapsed_ns(at).ok_or(Error::Stale))
            .transpose()?;
        if let Some(last) = flow.last_service {
            let age = ctx.now.elapsed_ns(last).ok_or(Error::Stale)?;
            service_age = service_age.map(|since| since.min(age));
        }
        let eligible = queue_fresh
            && flow.admission == Admission::Awake
            && mapping_valid(ctx, flow)
            && flow.available_bytes != 0
            && flow.available_mpdus != Some(0)
            && !matches!(flow.source, QueueSource::Local { aql_ns: 0, .. });
        *dst = FlowScratch {
            eligible,
            starved: eligible
                && service_age.is_some_and(|age| age >= ctx.policy.starvation_ns.get()),
            deadline_slack: flow
                .deadline
                .map(|deadline| deadline_slack(ctx.now, deadline))
                .transpose()?,
            urgency: service_urgency(ctx, flow)?,
            ..FlowScratch::default()
        };
    }
    Ok(())
}

pub(super) fn format_valid(ctx: &Context, candidate: &Candidate<'_>) -> bool {
    let format = candidate.preamble.format;
    let trigger = matches!(format, phy::Format::HeTb | phy::Format::EhtTb);
    if ctx.direction == Direction::Downlink && trigger
        || ctx.direction == Direction::Uplink && candidate.mode != Mode::Su && !trigger
    {
        return false;
    }
    match format {
        phy::Format::Cck(_)
        | phy::Format::Legacy
        | phy::Format::HtMixed
        | phy::Format::HtGreenfield
        | phy::Format::HeSu
        | phy::Format::HeErSu => candidate.mode == Mode::Su,
        phy::Format::Vht => matches!(candidate.mode, Mode::Su | Mode::MuMimo),
        phy::Format::HeMu(_) => candidate.mode != Mode::Su,
        phy::Format::EhtMu {
            compressed: true, ..
        } => matches!(candidate.mode, Mode::Su | Mode::MuMimo),
        _ => true,
    }
}

pub(super) fn allocation_valid(ctx: &Context, user: &User<'_>) -> bool {
    match user.rate {
        Rate::Cck(_) | Rate::Ofdm(_) => {
            ctx.channel.width == Bandwidth::M20
                && ctx.channel.punctured == 0
                && matches!(user.placement, Placement::Full)
        }
        Rate::Ht { bandwidth, .. } | Rate::Vht { bandwidth, .. } => ctx
            .channel
            .matches_allocation(user.placement, Allocation::Full(bandwidth)),
        Rate::He { allocation, .. } | Rate::Eht { allocation, .. } => {
            ctx.channel.matches_allocation(user.placement, allocation)
        }
    }
}

pub(super) fn sounding_valid(
    ctx: &Context,
    user: &User<'_>,
    footprint: Footprint,
    streams: u8,
    spatial: bool,
) -> Result<Option<NonZeroU64>> {
    if ctx.direction == Direction::Uplink {
        // AP-side DL sounding is not evidence for a peer's UL transmit path.
        if user.sounding.is_some() {
            return Err(Error::Evidence);
        }
        return Ok(None);
    }
    if spatial && !user.beamformed {
        return Err(Error::Spatial);
    }
    let Some(sounding) = user.sounding else {
        return if user.beamformed {
            Err(Error::Evidence)
        } else {
            Ok(None)
        };
    };
    if !user.beamformed {
        return Err(Error::Evidence);
    }
    let measurement = sounding.measurement;
    let identity = measurement.ticket().identity();
    let peer = user.peer;
    let max_age = sounding
        .coherence_ns
        .map_or(ctx.policy.spatial_age_ns, |value| {
            value.min(ctx.policy.spatial_age_ns)
        });
    let age = ctx
        .now
        .elapsed_ns(measurement.started())
        .ok_or(Error::Evidence)?;
    let profile = measurement.profile();
    let family = match user.rate {
        Rate::Vht { .. } => SoundFormat::Vht,
        Rate::He { .. } => SoundFormat::He,
        Rate::Eht { .. } => SoundFormat::Eht,
        _ => return Err(Error::Evidence),
    };
    if identity.scope != peer.scope
        || identity.association != peer.association
        || identity.channel != ctx.identity.channel
        || identity.capability != peer.capability
        || Some(identity.owner) != peer.sounding_owner
        || age >= max_age.get()
        || profile.format() != family
        || u32::from(profile.width_mhz()) != ctx.channel.width_mhz()
        || (spatial && profile.feedback() != Feedback::Mu)
        || !measurement.supports_streams(
            NonZeroU8::new(streams).ok_or(Error::Geometry)?,
            sounding.minimum_snr_qdb,
        )
    {
        return Err(Error::Evidence);
    }
    let covered = match profile.coverage() {
        Coverage::Vht => true,
        Coverage::He {
            start,
            end,
            disallowed,
        } => footprint.he_covered(
            ctx.channel.width,
            start,
            end,
            disallowed.unwrap_or_default(),
        ),
        Coverage::Eht(bitmap) => footprint.eht_covered(ctx.channel.width, bitmap >> 1),
    };
    if !covered {
        return Err(Error::Evidence);
    }
    Ok(Some(sounding.generation))
}

pub(super) fn peer_user(
    ctx: &Context,
    candidate: &Candidate<'_>,
    user: &User<'_>,
    footprint: Footprint,
    streams: u8,
) -> Result<()> {
    let peer = user.peer;
    if !peer_valid(ctx, peer) {
        return Err(Error::Stale);
    }
    let limit = peer.selection.limit;
    let mode_limit = match ctx.direction {
        Direction::Downlink => limit.streams,
        Direction::Uplink => limit.peer_tx_nsts,
    };
    if !peer.modes.contains(candidate.mode)
        || streams > mode_limit.get()
        || streams > ctx.streams.get()
        || footprint.subchannels(ctx.channel.width) & !peer.allowed_subchannels.get() != 0
        || (ctx.direction == Direction::Downlink
            && matches!(candidate.preamble.format, phy::Format::HeErSu)
            && limit.er_su_disabled)
        || (ctx.direction == Direction::Downlink
            && streams > 1
            && limit.rts_for_multiple
            && !candidate.overhead.protection.is_rts())
        || (ctx.direction == Direction::Uplink
            && candidate.mode != Mode::Su
            && limit.uplink != Uplink::Enabled)
    {
        return Err(Error::Capability);
    }
    if !allocation_valid(ctx, user) {
        return Err(Error::Geometry);
    }
    Ok(())
}

/// Expected exact normalized rate of a proposed PHY user, not evidence that
/// the rate was actually observed. Used to match original quality snapshots.
///
/// # Errors
/// Invalid PHY rate, allocation or unrepresentable normalization.
pub fn expected_rate(
    ctx: &Context,
    candidate: &Candidate<'_>,
    user: &User<'_>,
) -> Result<rq::Rate> {
    let streams = user.rate.spatial_streams().map_err(|_| Error::Geometry)?;
    let (phy, index, gi, allocation, dcm) = match user.rate {
        Rate::Cck(_) | Rate::Ofdm(_) => {
            let phy = if matches!(user.rate, Rate::Cck(_)) {
                rq::Phy::Dsss
            } else {
                rq::Phy::Ofdm
            };
            let kbps = user.rate.kbps().map_err(|_| Error::Geometry)?.round();
            (
                phy,
                rq::Index::Legacy(NonZeroU32::new(kbps / 100).ok_or(Error::Geometry)?),
                None,
                Allocation::Full(Bandwidth::M20),
                false,
            )
        }
        Rate::Ht { mcs, bandwidth, gi } => {
            let index = if mcs < 32 {
                rq::Index::Mcs(mcs % 8)
            } else {
                rq::Index::HtSpecial(mcs)
            };
            (
                rq::Phy::Ht,
                index,
                Some(short_gi(gi)),
                Allocation::Full(bandwidth),
                false,
            )
        }
        Rate::Vht {
            mcs, bandwidth, gi, ..
        } => (
            rq::Phy::Vht,
            rq::Index::Mcs(mcs),
            Some(short_gi(gi)),
            Allocation::Full(bandwidth),
            false,
        ),
        Rate::He {
            mcs,
            allocation,
            gi,
            dcm,
            ..
        } => (
            rq::Phy::He,
            rq::Index::Mcs(mcs),
            Some(long_gi(gi)),
            allocation,
            dcm,
        ),
        Rate::Eht {
            mcs,
            allocation,
            gi,
            ..
        } => (
            rq::Phy::Eht,
            rq::Index::Mcs(mcs),
            Some(long_gi(gi)),
            allocation,
            mcs == 15,
        ),
    };
    let format = match candidate.preamble.format {
        phy::Format::Cck(phy::CckPreamble::Short) => rq::Format::LegacyShort,
        phy::Format::Cck(phy::CckPreamble::Long) | phy::Format::Legacy => rq::Format::LegacyLong,
        phy::Format::HtMixed => rq::Format::HtMixed,
        phy::Format::HtGreenfield => rq::Format::HtGreenfield,
        phy::Format::Vht => rq::Format::Vht,
        phy::Format::HeSu => rq::Format::HeSu,
        phy::Format::HeErSu => rq::Format::HeExtended,
        phy::Format::HeMu(_) => rq::Format::HeMu,
        phy::Format::HeTb => rq::Format::HeTrigger,
        phy::Format::EhtMu { .. } => rq::Format::EhtMu,
        phy::Format::EhtTb => rq::Format::EhtTrigger,
    };
    let mode = match candidate.mode {
        Mode::Su => rq::Mode::Su,
        Mode::Ofdma => rq::Mode::Ofdma,
        Mode::MuMimo => rq::Mode::MuMimo,
        Mode::Combined => rq::Mode::Combined,
    };
    let rate = rq::Rate {
        format: Some(format),
        phy,
        index,
        nss: NonZeroU32::new(u32::from(streams)),
        gi_ns: gi.and_then(NonZeroU32::new),
        width_mhz: NonZeroU32::new(ctx.channel.width_mhz()),
        allocation: Some(allocation),
        mode: Some(mode),
        ldpc: Some(user.data.coding == phy::Coding::Ldpc),
        stbc: Some(user.data.stbc),
        dcm: Some(dcm),
        beamformed: Some(user.beamformed),
    };
    if !rate.valid() {
        return Err(Error::Geometry);
    }
    Ok(rate)
}

const fn short_gi(gi: phy::ShortGi) -> u32 {
    match gi {
        phy::ShortGi::Normal => 800,
        phy::ShortGi::Short => 400,
    }
}

const fn long_gi(gi: phy::Guard) -> u32 {
    match gi {
        phy::Guard::Ns800 => 800,
        phy::Guard::Ns1600 => 1600,
        phy::Guard::Ns3200 => 3200,
    }
}

impl RateContext {
    /// Expected original physical qualification for this proposed user.
    /// This is a matching key, not new measurement evidence.
    #[must_use = "match the actual evidence context"]
    pub const fn expected(
        ctx: &Context,
        candidate: &Candidate<'_>,
        user: &User<'_>,
        footprint: Footprint,
    ) -> Self {
        Self {
            geometry: ctx.identity.geometry,
            layout: candidate.layout,
            footprint,
            association: user.peer.association,
            capability: user.peer.capability,
            mode_owner: user.peer.selection.incarnation,
            mode_revision: user.peer.selection.revision,
        }
    }
}

fn measured(ctx: &Context, snapshot: &rq::Snapshot, margin: u16) -> Result<SuccessBounds> {
    if margin < ctx.policy.min_rate_margin || margin > 1000 {
        return Err(Error::Evidence);
    }
    let metric = snapshot.metrics.success.ok_or(Error::Evidence)?;
    let fraction = metric.value;
    let uncertainty = metric.uncertainty_ns.ok_or(Error::Evidence)?;
    let first = Stamp {
        ticks: metric.first_tick,
        ..snapshot.last_end
    };
    let last = Stamp {
        ticks: metric.last_tick,
        ..snapshot.last_end
    };
    let age = ctx.now.elapsed_ns(first).ok_or(Error::Evidence)?;
    let span = last.elapsed_ns(first).ok_or(Error::Evidence)?;
    if snapshot.last_end.elapsed_ns(last).is_none()
        || ctx.now.elapsed_ns(snapshot.last_end).is_none()
        || age
            .checked_add(uncertainty)
            .is_none_or(|value| value > ctx.policy.rate_age_ns.get())
        || fraction.total < ctx.policy.min_attempts
        || metric.coverage_ns < ctx.policy.min_rate_coverage_ns.get()
        || metric.coverage_ns > span
        || fraction.count > fraction.total.get()
        || snapshot.intervals == 0
    {
        return Err(Error::Evidence);
    }
    let lower = fraction.permille().ok_or(Error::Evidence)?;
    // Upper outward rounding of the exact count ratio, not a float.
    let numerator = u128::from(fraction.count) * 1000;
    let upper = u16::try_from(crate::wide_math::ceil(numerator, fraction.total.into()))
        .map_err(|_| Error::Overflow)?;
    SuccessBounds::new(
        lower.saturating_sub(margin),
        upper.saturating_add(margin).min(1000),
    )
}

pub(super) fn quality(
    ctx: &Context,
    portion: &Portion<'_>,
    expected: rq::Key,
    physical: RateContext,
) -> Result<SuccessBounds> {
    match portion.quality {
        Quality::Measured {
            snapshot,
            context,
            margin,
        } if snapshot.key == expected && context == physical => measured(ctx, snapshot, margin),
        Quality::Prior {
            key,
            context,
            at,
            success,
            ..
        } if key == expected
            && context == physical
            && fresh(ctx.now, at, ctx.policy.rate_age_ns) =>
        {
            Ok(success)
        }
        _ => Err(Error::Evidence),
    }
}

pub(super) fn portion_valid(
    ctx: &Context,
    user: &User<'_>,
    flow: &Flow<'_>,
    portion: &Portion<'_>,
    state: &FlowScratch,
) -> Result<()> {
    if flow.peer != user.peer || state.selected {
        return Err(Error::Stale);
    }
    if !state.eligible {
        let age = match flow.source {
            QueueSource::Local { .. } => ctx.policy.queue_age_ns,
            QueueSource::PeerBsr { .. } => ctx.policy.bsr_age_ns,
        };
        return Err(if fresh(ctx.now, flow.at, age) {
            Error::Admission
        } else {
            Error::Evidence
        });
    }
    let bytes = u64::from(portion.payload_bytes.get());
    let mpdus = portion.mpdus.get();
    if bytes > flow.available_bytes || flow.available_mpdus.is_some_and(|count| mpdus > count) {
        return Err(Error::Queue);
    }
    if let SizeClass::Range { min, max } = portion.size_class
        && (min == 0
            || min > max
            || bytes < u64::from(min) * u64::from(mpdus)
            || bytes > u64::from(max) * u64::from(mpdus))
    {
        return Err(Error::Evidence);
    }
    match (flow.source, portion.aql_charge_ns) {
        (QueueSource::Local { aql_ns, .. }, Some(charge)) if charge.get() <= aql_ns => Ok(()),
        (QueueSource::PeerBsr { .. }, None) => Ok(()),
        _ => Err(Error::Queue),
    }
}
