// SPDX-License-Identifier: GPL-2.0-only
//! Cooperative FTM/802.11az measurement arithmetic.
//!
//! Independent of session, firmware command, DMA and nl80211 ownership.
//! Picoseconds are a reporting unit, not an accuracy claim. Never subtract
//! clocks belonging to two peers.

/// Bounded, caller-owned runtime burst aggregation.
pub mod burst;
mod calibration;
mod characterize;
/// Classic FTM peer-reported feedback, distinct from lab-calibrated ranging.
pub mod peer;
mod robust;

use core::num::{NonZeroU64, NonZeroU128};

use crate::{
    clock_correlation::{Class, Direction, Domain, Radio},
    telemetry::{Scope, Stamp},
    wide_math::{self, interval::ClosedInterval},
};

pub use calibration::{
    Calibration, CalibrationKey, ChannelPath, Contribution, Ltf, LtfFormat, Mode, Preamble, Stage,
    Stages, Width,
};
pub use characterize::{Characterization, ReferenceObservation, ReferenceScratch, characterize};

/// Measurement rejection; a failed sample remains available to its caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Invalid counter, channel geometry or interval.
    Invalid,
    /// Clock, radio, measurement token or generation mismatch.
    Identity,
    /// Missing, unknown or mismatched calibration.
    Calibration,
    /// Counter delta outside its unambiguous forward half-period.
    Ambiguous,
    /// Configured measurement duration exceeded.
    Duration,
    /// Integer arithmetic overflow.
    Overflow,
    /// Too few qualified reference observations or scratch entries.
    InsufficientEvidence,
}

/// Checked measurement result.
pub type Result<T> = core::result::Result<T, Error>;

/// Inclusive signed picosecond bounds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Bounds(ClosedInterval<i64>);

impl Bounds {
    /// Exact point without additional uncertainty.
    #[must_use = "retain the constructed exact uncertainty interval"]
    pub const fn point(value: i64) -> Self {
        Self(ClosedInterval::point(value))
    }

    /// Construct inclusive bounds.
    /// # Errors
    /// Reversed bounds.
    pub const fn new(lo: i64, hi: i64) -> Result<Self> {
        match ClosedInterval::<i64>::new(lo, hi) {
            Some(interval) => Ok(Self(interval)),
            None => Err(Error::Invalid),
        }
    }

    /// Inclusive lower endpoint.
    #[must_use = "use the conservative lower endpoint"]
    pub const fn lower(self) -> i64 {
        self.0.lower()
    }

    /// Inclusive upper endpoint.
    #[must_use = "use the conservative upper endpoint"]
    pub const fn upper(self) -> i64 {
        self.0.upper()
    }

    /// Midpoint, rounded toward zero.
    #[must_use = "retain the computed interval midpoint"]
    pub const fn midpoint(self) -> i64 {
        self.0.midpoint()
    }

    fn from_wide(lo: i128, hi: i128) -> Result<Self> {
        Self::new(
            i64::try_from(lo).map_err(|_| Error::Overflow)?,
            i64::try_from(hi).map_err(|_| Error::Overflow)?,
        )
    }

    fn narrow(interval: ClosedInterval<i128>) -> Result<Self> {
        interval.narrow().map(Self).ok_or(Error::Overflow)
    }

    fn add(self, other: Self) -> Result<Self> {
        self.0.add(other.0).map(Self).ok_or(Error::Overflow)
    }

    fn sub(self, other: Self) -> Result<Self> {
        self.0.sub(other.0).map(Self).ok_or(Error::Overflow)
    }
}

/// Exact hardware counter representation, with an explicit rate error bound.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Counter {
    domain: Domain,
    bits: u8,
    rate_error_ppb: u32,
}

impl Counter {
    /// Declare the source counter width and a qualified fractional rate bound.
    /// A zero rate bound is an explicit assumption of exact rate, not unknown.
    /// # Errors
    /// Nonhardware domain, impossible width or rate uncertainty.
    pub const fn new(domain: Domain, bits: u8, rate_error_ppb: u32) -> Result<Self> {
        if bits == 0 || bits > 64 || rate_error_ppb >= 1_000_000_000 {
            return Err(Error::Invalid);
        }
        match domain.class {
            Class::Tsf { .. }
            | Class::WlanGlobal(_)
            | Class::PacketCounter { .. }
            | Class::DeviceCounter { .. } => {}
            _ => return Err(Error::Invalid),
        }
        Ok(Self {
            domain,
            bits,
            rate_error_ppb,
        })
    }

    /// Original qualified clock domain.
    #[must_use = "retain the original clock incarnation"]
    pub const fn domain(self) -> Domain {
        self.domain
    }

    /// Native counter width.
    #[must_use = "retain the source counter width"]
    pub const fn bits(self) -> u8 {
        self.bits
    }

    const fn mask(self) -> u64 {
        u64::MAX >> (64 - self.bits)
    }

    fn contains(self, stamp: Stamp) -> bool {
        stamp.clock == self.domain.clock && stamp.ticks & !self.mask() == 0
    }

    fn owns(self, radio: Radio) -> bool {
        match self.domain.class {
            Class::Tsf { radio: owner, .. } | Class::PacketCounter { radio: owner, .. } => {
                owner == radio
            }
            Class::WlanGlobal(device) | Class::DeviceCounter { device, .. } => {
                device == radio.device
            }
            _ => false,
        }
    }

    fn elapsed(self, start: Stamp, end: Stamp, max_ps: NonZeroU64) -> Result<Bounds> {
        if !self.contains(start) || !self.contains(end) {
            return Err(Error::Identity);
        }
        counter_duration(
            start.ticks,
            end.ticks,
            self.bits,
            self.domain.clock.hz,
            self.rate_error_ppb,
            max_ps,
        )
    }
}

// One modular, outward-rounded elapsed-duration implementation for both
// physically qualified counters and peer-declared nominal wire units.
// The caller, not this arithmetic, establishes common timebase identity.
fn counter_duration(
    start: u64,
    end: u64,
    bits: u8,
    nominal_hz: NonZeroU64,
    rate_error_ppb: u32,
    max_ps: NonZeroU64,
) -> Result<Bounds> {
    if rate_error_ppb >= 1_000_000_000 {
        return Err(Error::Invalid);
    }
    let ticks = crate::clock_correlation::Counter::raw_forward_delta(start, end, bits).map_err(
        |error| match error {
            crate::clock_correlation::Error::Ambiguous => Error::Ambiguous,
            _ => Error::Invalid,
        },
    )?;
    let half = 1_u64 << (bits - 1);
    // Physical frequency is nominal * (1 +/- ppb / 1e9). Use outward
    // rounding of the rational bounds and no compiler-runtime u128 division.
    let numerator = u128::from(ticks) * 1_000_000_000_000;
    let rate = u128::from(nominal_hz.get());
    let error = u128::from(rate_error_ppb);
    let low_div = NonZeroU128::new(rate * (1_000_000_000 + error)).ok_or(Error::Invalid)?;
    let high_div = NonZeroU128::new(rate * (1_000_000_000 - error)).ok_or(Error::Invalid)?;
    let half_numerator = u128::from(half) * 1_000_000_000_000;
    if scaled_duration(half_numerator, low_div, true)
        .is_some_and(|duration| duration <= u128::from(max_ps.get()))
    {
        return Err(Error::Ambiguous);
    }
    let bounds = Bounds::new(
        i64::try_from(scaled_duration(numerator, low_div, false).ok_or(Error::Overflow)?)
            .map_err(|_| Error::Overflow)?,
        i64::try_from(scaled_duration(numerator, high_div, true).ok_or(Error::Overflow)?)
            .map_err(|_| Error::Overflow)?,
    )?;
    if u64::try_from(bounds.upper()).map_err(|_| Error::Duration)? > max_ps.get() {
        return Err(Error::Duration);
    }
    Ok(bounds)
}

fn scaled_duration(numerator: u128, divisor: NonZeroU128, ceil: bool) -> Option<u128> {
    let (whole, rem) = wide_math::div_rem(numerator, divisor);
    let (fraction, remainder) = wide_math::div_rem(rem * 1_000_000_000, divisor);
    whole
        .checked_mul(1_000_000_000)?
        .checked_add(fraction)?
        .checked_add(u128::from(ceil && remainder != 0))
}

/// Original logical observation identity from the existing ranging session
/// owner.
///
/// A peer association does not identify a remote physical radio or
/// board. Only a separately qualified calibrated exchange binds that radio.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExchangeId {
    /// Local device/radio/link/peer incarnation.
    pub scope: Scope,
    /// Channel-context incarnation, including retune to the same geometry.
    pub channel_generation: NonZeroU64,
    /// Session incarnation, including reset/abort and dialog-token reuse.
    pub session: NonZeroU64,
    /// Unique exchange within that session.
    pub measurement: NonZeroU64,
}

/// Original firmware timestamp validity indication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Validity {
    /// Validity explicitly established by the source.
    Valid,
    /// Timestamp was absent.
    Missing,
    /// Timestamp was explicitly invalid.
    Invalid,
    /// Source does not establish validity.
    Unknown,
}

/// Timestamp role within the cooperative exchange.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    /// Responder transmits the measurement frame.
    T1,
    /// Initiator receives the measurement frame.
    T2,
    /// Initiator transmits the response frame.
    T3,
    /// Responder receives the response frame.
    T4,
}

impl Role {
    const fn direction(self) -> Direction {
        match self {
            Self::T1 | Self::T3 => Direction::Tx,
            Self::T2 | Self::T4 => Direction::Rx,
        }
    }
}

/// Original sample in its native format, before firmware conversion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RawCounterSample {
    /// Native raw counter definition, which may differ from the report clock.
    pub counter: Counter,
    /// Raw native counter value.
    pub stamp: Stamp,
}

/// Original firmware group-delay correction provenance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReportState {
    /// Group delay has not been applied.
    Raw,
    /// Group delay is already applied; optionally retain the raw counter.
    FirmwareCorrected {
        /// Generation and physical context used by firmware.
        key: CalibrationKey,
        /// Original raw sample, if firmware also exports it.
        original: Option<RawCounterSample>,
    },
    /// Correction state is unknown, not equivalent to raw or calibrated.
    Unknown,
}

/// Fine timestamp correction evidence, independent of group delay.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FineEvidence {
    /// Qualcomm nominal signed descriptor correction, with explicit
    /// additional physical uncertainty for its clock and conversion.
    Qualcomm {
        /// Original signed descriptor code (0x8000 is invalid).
        raw: i16,
        /// Additional symmetric uncertainty in ps.
        uncertainty_ps: u64,
    },
    /// Another adapter's independently qualified coefficient conversion.
    Qualified {
        /// Exact format/calibration incarnation.
        source: NonZeroU64,
        /// Original signed coefficient.
        raw: i64,
        /// Qualified physical correction bounds in ps.
        correction_ps: Bounds,
    },
}

impl FineEvidence {
    /// Outward-rounded correction with its declared uncertainty.
    /// # Errors
    /// Invalid descriptor or unrepresentable bound.
    pub fn bounds(self) -> Result<Bounds> {
        match self {
            Self::Qualcomm {
                raw,
                uncertainty_ps,
            } => {
                if raw == i16::MIN {
                    return Err(Error::Calibration);
                }
                let numerator = i128::from(raw) * -3125;
                let uncertainty = i128::from(uncertainty_ps);
                Bounds::from_wide(
                    wide_math::signed_div(numerator, 32, false).ok_or(Error::Overflow)?
                        - uncertainty,
                    wide_math::signed_div(numerator, 32, true).ok_or(Error::Overflow)?
                        + uncertainty,
                )
            }
            Self::Qualified { correction_ps, .. } => Ok(correction_ps),
        }
    }
}

/// Original fine coefficient and the signed correction already applied.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AppliedFineEvidence {
    /// Original coefficient and qualified correction bounds.
    pub evidence: FineEvidence,
    /// Actual signed correction already applied, in ps.
    pub applied_ps: i64,
}

/// Whether fine correction must be applied to the original report.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FineCorrection {
    /// No fine correction is required by this qualified format.
    NotRequired,
    /// Apply this valid coefficient to the unadjusted report.
    Apply(FineEvidence),
    /// Firmware already applied the fine correction. If available, retain the
    /// original coefficient for diagnostics but never apply it again.
    AlreadyApplied(Option<AppliedFineEvidence>),
    /// The source does not establish the correction state.
    Unknown,
}

impl FineCorrection {
    fn offset(self) -> Result<Bounds> {
        match self {
            Self::NotRequired | Self::AlreadyApplied(None) => Ok(Bounds::point(0)),
            Self::AlreadyApplied(Some(applied)) => applied
                .evidence
                .bounds()?
                .sub(Bounds::point(applied.applied_ps)),
            Self::Apply(evidence) => evidence.bounds(),
            Self::Unknown => Err(Error::Calibration),
        }
    }
}

/// Original timestamp observation, before any host group-delay correction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Observation {
    /// Exact exchange owner.
    pub exchange: ExchangeId,
    /// Original timestamp role, never inferred from array order.
    pub role: Role,
    /// Timestamp counter definition.
    pub counter: Counter,
    /// Original reported ticks (raw or already corrected as marked).
    pub reported: Stamp,
    /// Original validity; zero ticks alone never establish missing/invalid.
    pub validity: Validity,
    /// Signed measurement uncertainty relative to the reported tick, in ps.
    /// Includes correction uncertainty only when not separately represented by
    /// the fine evidence.
    pub uncertainty_ps: Bounds,
    /// Fine timestamp correction provenance.
    pub fine: FineCorrection,
    /// Firmware group-delay correction provenance.
    pub state: ReportState,
}

/// Retained correction evidence. Host contributions are borrowed, not copied.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Applied<'a> {
    /// Firmware applied the calibration recorded in the original report.
    Firmware,
    /// Host applies a qualified set of signed corrections once.
    Host(&'a Calibration<'a>),
}

/// Qualified borrowed timestamp, retaining report and correction provenance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Timestamp<'a> {
    observation: &'a Observation,
    key: &'a CalibrationKey,
    applied: Applied<'a>,
    offset_ps: Bounds,
}

impl<'a> Timestamp<'a> {
    /// Qualify a report against its exact required physical calibration context.
    ///
    /// A host calibration must be provided only for a raw report.
    /// # Errors
    /// Invalid timestamp, unknown/missing/stale calibration, double correction,
    /// foreign counter or unrepresentable signed correction.
    pub fn qualify(
        observation: &'a Observation,
        key: &'a CalibrationKey,
        calibration: Option<&'a Calibration<'a>>,
    ) -> Result<Self> {
        if observation.validity != Validity::Valid {
            return Err(Error::Invalid);
        }
        if observation.role.direction() != key.direction
            || !observation.counter.contains(observation.reported)
            || !observation.counter.owns(key.radio)
        {
            return Err(Error::Identity);
        }
        key.validate()?;
        let fine = observation.fine.offset()?;
        let (applied, group) = match (&observation.state, calibration) {
            (ReportState::Raw, Some(cal)) if cal.key() == *key => {
                (Applied::Host(cal), cal.total_ps())
            }
            (
                ReportState::FirmwareCorrected {
                    key: used,
                    original,
                },
                None,
            ) if used == key => {
                if original.is_some_and(|raw| {
                    !raw.counter.contains(raw.stamp) || !raw.counter.owns(key.radio)
                }) {
                    return Err(Error::Identity);
                }
                (Applied::Firmware, Bounds::point(0))
            }
            _ => return Err(Error::Calibration),
        };
        let uncertainty = observation.uncertainty_ps;
        let offset_ps = Bounds::narrow(
            uncertainty
                .0
                .widen()
                .add(fine.0.widen())
                .and_then(|sum| sum.add(group.0.widen()))
                .ok_or(Error::Overflow)?,
        )?;
        Ok(Self {
            observation,
            key,
            applied,
            offset_ps,
        })
    }

    /// Original report, even when host calibration was applied.
    #[must_use = "retain the original measurement provenance"]
    pub const fn observation(self) -> &'a Observation {
        self.observation
    }

    /// Actual calibration context.
    #[must_use = "retain the exact calibration context"]
    pub const fn key(self) -> &'a CalibrationKey {
        self.key
    }

    /// Original correction provenance.
    #[must_use = "distinguish host and firmware correction provenance"]
    pub const fn applied(self) -> Applied<'a> {
        self.applied
    }

    /// Total signed host adjustment and measurement uncertainty.
    #[must_use = "retain the total signed correction and uncertainty"]
    pub const fn offset_ps(self) -> Bounds {
        self.offset_ps
    }

    fn elapsed(self, end: Self, max_ps: NonZeroU64) -> Result<Bounds> {
        if self.observation.counter != end.observation.counter || self.key.radio != end.key.radio {
            return Err(Error::Identity);
        }
        let raw = self.observation.counter.elapsed(
            self.observation.reported,
            end.observation.reported,
            max_ps,
        )?;
        let delta = Bounds::narrow(
            raw.0
                .widen()
                .add(end.offset_ps.0.widen())
                .and_then(|sum| sum.sub(self.offset_ps.0.widen()))
                .ok_or(Error::Overflow)?,
        )?;
        // Bound both the original duration and its corrected interval.
        if delta.upper() < 0
            || u64::try_from(delta.upper()).map_err(|_| Error::Duration)? > max_ps.get()
        {
            return Err(Error::Duration);
        }
        Ok(delta)
    }
}

fn same_endpoint(start: Timestamp<'_>, end: Timestamp<'_>) -> bool {
    start.key.radio == end.key.radio
        && start.observation.counter == end.observation.counter
        && start.key.generation == end.key.generation
        && start.key.board == end.key.board
}

const fn local_radio(id: ExchangeId) -> Radio {
    Radio {
        device: id.scope.device,
        radio: id.scope.radio,
    }
}

fn local_link(id: ExchangeId, timestamp: Timestamp<'_>) -> bool {
    match timestamp.observation.counter.domain.class {
        Class::Tsf {
            link: Some(link), ..
        } => id.scope.link == Some(link),
        _ => true,
    }
}

fn same_frame(tx: &CalibrationKey, rx: &CalibrationKey) -> bool {
    tx.mode == rx.mode
        && tx.preamble == rx.preamble
        && tx.ltf == rx.ltf
        && tx.channel.packet == rx.channel.packet
        && tx.channel.packet_center_khz == rx.channel.packet_center_khz
}

/// Four timestamp roles of an FTM exchange. T1/T4 use the responder clock;
/// T2/T3 use the initiator clock. Direction is checked at construction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Exchange<'a> {
    id: ExchangeId,
    peer_radio: Radio,
    timestamps: [Timestamp<'a>; 4],
}

impl<'a> Exchange<'a> {
    /// Bind T1 (responder TX), T2 (initiator RX), T3 (initiator TX),
    /// T4 (responder RX), with exact token and endpoint validation.
    /// # Errors
    /// Wrong role, counter identity, exchange, radio scope or frame context.
    pub fn new(
        id: ExchangeId,
        peer_radio: Radio,
        t1: Timestamp<'a>,
        t2: Timestamp<'a>,
        t3: Timestamp<'a>,
        t4: Timestamp<'a>,
    ) -> Result<Self> {
        let local = local_radio(id);
        let endpoints = (t1.key.radio, t2.key.radio);
        let remote = peer_radio;
        if id.scope.peer.is_none()
            || local == remote
            || (endpoints != (local, remote) && endpoints != (remote, local))
            || [t1, t2, t3, t4]
                .iter()
                .any(|t| t.observation.exchange != id)
            || [t1, t2, t3, t4].map(|stamp| stamp.observation.role)
                != [Role::T1, Role::T2, Role::T3, Role::T4]
            || !same_endpoint(t1, t4)
            || !same_endpoint(t2, t3)
            || t1.observation.counter.domain.clock.domain
                == t2.observation.counter.domain.clock.domain
            || t1.key.mode != t3.key.mode
            || !same_frame(t1.key, t2.key)
            || !same_frame(t3.key, t4.key)
        {
            return Err(Error::Identity);
        }
        let local_timestamp = if t1.key.radio == local { t1 } else { t2 };
        if !local_link(id, local_timestamp) {
            return Err(Error::Identity);
        }
        Ok(Self {
            id,
            peer_radio,
            timestamps: [t1, t2, t3, t4],
        })
    }

    /// Original exchange identity.
    #[must_use = "retain the unique exchange identity"]
    pub const fn id(&self) -> ExchangeId {
        self.id
    }

    /// Independently qualified remote physical radio identity.
    #[must_use = "retain the remote physical calibration context"]
    pub const fn peer_radio(&self) -> Radio {
        self.peer_radio
    }

    /// All original qualified reports in T1, T2, T3, T4 order.
    #[must_use = "retain the qualified timestamp quartet"]
    pub const fn timestamps(&self) -> &[Timestamp<'a>; 4] {
        &self.timestamps
    }

    /// Evaluate signed RTT = (T4 - T1) - (T3 - T2) using each endpoint's
    /// own modular clock. Negative RTT remains diagnostic evidence.
    /// # Errors
    /// Ambiguous, overflowing, or excessive duration.
    pub fn measure(&'a self, max_elapsed_ps: NonZeroU64) -> Result<Measurement<'a>> {
        let [t1, t2, t3, t4] = self.timestamps;
        let responder = t1.elapsed(t4, max_elapsed_ps)?;
        let initiator = t2.elapsed(t3, max_elapsed_ps)?;
        Ok(Measurement {
            exchange: self,
            responder,
            initiator,
            rtt_ps: responder.sub(initiator)?,
        })
    }
}

/// Inclusive signed free-space range bounds, in millimetres.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DistanceMm {
    lo: i64,
    hi: i64,
}

impl DistanceMm {
    /// Inclusive lower range bound in mm.
    #[must_use = "use the conservative lower endpoint"]
    pub const fn lower(self) -> i64 {
        self.lo
    }

    /// Inclusive upper range bound in mm.
    #[must_use = "use the conservative upper endpoint"]
    pub const fn upper(self) -> i64 {
        self.hi
    }
}

/// Qualified round-trip measurement including both original durations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Measurement<'a> {
    exchange: &'a Exchange<'a>,
    responder: Bounds,
    initiator: Bounds,
    rtt_ps: Bounds,
}

impl<'a> Measurement<'a> {
    /// Original four timestamps and identity.
    #[must_use = "retain the original exchange provenance"]
    pub const fn exchange(&self) -> &'a Exchange<'a> {
        self.exchange
    }

    /// Responder elapsed duration in ps.
    #[must_use = "retain the responder duration bounds"]
    pub const fn responder_ps(&self) -> Bounds {
        self.responder
    }

    /// Initiator turnaround duration in ps.
    #[must_use = "retain the initiator duration bounds"]
    pub const fn initiator_ps(&self) -> Bounds {
        self.initiator
    }

    /// Signed RTT including propagated bounded uncertainty in ps.
    #[must_use = "retain the signed round-trip time bounds"]
    pub const fn rtt_ps(&self) -> Bounds {
        self.rtt_ps
    }

    /// Convert signed RTT to free-space range bounds, in millimetres.
    ///
    /// Uses the exact SI speed of light and outward rounding. This does not
    /// correct multipath, medium velocity or antenna delay.
    /// # Errors
    /// Arithmetic overflow.
    pub fn distance_mm(&self) -> Result<DistanceMm> {
        distance_mm(self.rtt_ps)
    }
}

fn distance_mm(rtt_ps: Bounds) -> Result<DistanceMm> {
    let scale = 299_792_458;
    let denominator = 2_000_000_000;
    let bounds = Bounds::from_wide(
        wide_math::signed_div(i128::from(rtt_ps.lower()) * scale, denominator, false)
            .ok_or(Error::Overflow)?,
        wide_math::signed_div(i128::from(rtt_ps.upper()) * scale, denominator, true)
            .ok_or(Error::Overflow)?,
    )?;
    Ok(DistanceMm {
        lo: bounds.lower(),
        hi: bounds.upper(),
    })
}

/// Exact nominal stock Qualcomm cycle conversion: floor(cycles * 3125 / 3) ps.
///
/// This is not a claim that another chipset uses this counter or that
/// the actual oscillator is exact. Do not use absolute floors to unwrap.
#[must_use = "use the converted nominal firmware timestamp"]
pub const fn qualcomm_nominal_ps(cycles: u32) -> u64 {
    cycles as u64 * 3125 / 3
}

/// Stock Qualcomm signed fine correction, truncated toward zero as observed
/// in PD2 d007c7bc..d007c7d4. The descriptor sentinel is not a zero correction.
#[must_use = "handle the invalid descriptor sentinel or converted fine correction"]
pub const fn qualcomm_fine_reported_ps(raw: i16) -> Option<i64> {
    if raw == i16::MIN {
        None
    } else {
        Some(raw as i64 * -3125 / 32)
    }
}
