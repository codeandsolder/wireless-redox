// SPDX-License-Identifier: GPL-2.0-only
//! Classic FTM feedback paired with independently calibrated local T2/T3.
//!
//! The existing session owner supplies the exact exchange identity at capture
//! time and fences reuse of on-air tokens. Public action feedback is not
//! authenticated by this module. A finite peer-reported error is a claim,
//! not independent verification of the remote hardware or clock.

use core::num::{NonZeroU8, NonZeroU64};

use wireless_ieee80211::ranging::{FollowUp, Ftm, MaximumError, TICK_PS, TIMESTAMP_BITS};

use super::{
    Bounds, DistanceMm, Error, ExchangeId, Mode, Result, Role, Timestamp, Validity,
    counter_duration, distance_mm, local_link, local_radio, same_endpoint,
};
use crate::{mlme::topology::Address, telemetry::Stamp};

/// Previously observed FTM exchange, awaiting its subsequent feedback.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Expectation {
    /// Original session-owner identity.
    pub id: ExchangeId,
    /// Dialog token of the measurement frame, not the feedback frame.
    pub dialog: NonZeroU8,
    /// Exact local link address.
    pub local: Address,
    /// Exact responder link address.
    pub peer: Address,
    /// BSSID constraint if required by the original session.
    pub bssid: Option<[u8; 6]>,
    /// Original capture time of the measurement frame on a monotonic clock.
    pub started: Stamp,
    /// Maximum age of the exchange, exclusive.
    pub timeout_ns: NonZeroU64,
}

/// Whether the two remote timestamps refer to a common counter incarnation.
/// Continuity relative to a preceding report is a different property.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PairClock {
    /// The session source establishes a common nominal timebase for this pair.
    Common,
    /// The source establishes a discontinuity within this pair.
    Discontinuous,
    /// The source cannot establish a common timebase.
    Unknown,
}

/// Session-owner metadata captured with the original feedback.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Capture {
    /// Identity assigned by the original owner, never reconstructed from MAC
    /// addresses and an eight-bit dialog token after delivery.
    pub id: ExchangeId,
    /// Capture time of this feedback, on the expectation's monotonic clock.
    pub received: Stamp,
    /// Independent T1 and T4 validity supplied by the session source.
    pub validity: [Validity; 2],
    /// Intra-pair timebase continuity evidence.
    pub clock: PairClock,
}

/// One outstanding feedback receipt, owned by the existing ranging session.
/// Not cloneable: a successfully correlated feedback cannot consume it twice.
#[derive(Debug)]
pub struct Pending {
    expected: Expectation,
    consumed: bool,
}

/// Rejection without modifying the original wire report.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CorrelationError {
    /// Incomplete local/peer link ownership or invalid address pairing.
    InvalidExpectation,
    /// Captured or current identity, addresses or follow-up token mismatch.
    Identity,
    /// No feedback for a previous exchange in this action frame.
    Absent,
    /// Wrong monotonic clock or temporally ambiguous observation.
    Time,
    /// Feedback captured or delivered beyond the exchange lifetime.
    Expired,
    /// This receipt has already accepted feedback.
    Duplicate,
}

impl Pending {
    /// Register the expectation without allocating a new session or token.
    /// # Errors
    /// Missing exact link/peer scope or identical local and peer addresses.
    pub fn new(expected: Expectation) -> core::result::Result<Self, CorrelationError> {
        let scope = expected.id.scope;
        if scope.interface.is_none()
            || scope.link.is_none()
            || scope.peer.is_none()
            || expected.local == expected.peer
        {
            return Err(CorrelationError::InvalidExpectation);
        }
        Ok(Self {
            expected,
            consumed: false,
        })
    }

    /// Check original capture identity and live owner identity, not merely
    /// the received addresses. Failed correlation leaves the receipt intact.
    ///
    /// The session owner must fence delayed reports across token reuse:
    /// the classic public action itself carries no authenticated incarnation.
    /// # Errors
    /// Missing, stale, duplicate, foreign or untimely feedback.
    pub fn accept<'a>(
        &mut self,
        live: ExchangeId,
        capture: Capture,
        now: Stamp,
        frame: Ftm<'a>,
    ) -> core::result::Result<Report<'a>, CorrelationError> {
        if self.consumed {
            return Err(CorrelationError::Duplicate);
        }
        let expected = self.expected;
        let addresses = frame.header().addresses;
        if live != expected.id
            || capture.id != expected.id
            || addresses.receiver != expected.local.bytes()
            || addresses.transmitter != expected.peer.bytes()
            || expected
                .bssid
                .is_some_and(|bssid| addresses.bssid != Some(bssid))
        {
            return Err(CorrelationError::Identity);
        }
        let feedback = frame.feedback().ok_or(CorrelationError::Absent)?;
        if feedback.token != expected.dialog {
            return Err(CorrelationError::Identity);
        }
        let age = now
            .elapsed_ns(expected.started)
            .ok_or(CorrelationError::Time)?;
        capture
            .received
            .elapsed_ns(expected.started)
            .ok_or(CorrelationError::Time)?;
        now.elapsed_ns(capture.received)
            .ok_or(CorrelationError::Time)?;
        if age >= expected.timeout_ns.get() {
            return Err(CorrelationError::Expired);
        }
        self.consumed = true;
        Ok(Report {
            expected,
            capture,
            frame,
            feedback,
        })
    }
}

/// Correlated feedback retaining raw wire bytes and all source validity.
/// Even an invalid measurement remains available for diagnosis.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Report<'a> {
    expected: Expectation,
    capture: Capture,
    frame: Ftm<'a>,
    feedback: FollowUp,
}

/// Remote rate evidence, which must be qualified independently of the
/// timestamp error word. RF carrier offset is not a timestamp-clock bound.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeerRate {
    /// No qualified bound; nominal diagnostics only.
    Unknown,
    /// Explicit bound from the named independent source for this exchange.
    Bounded {
        /// Exact exchange for which the source established the bound.
        id: ExchangeId,
        /// Source incarnation.
        source: NonZeroU64,
        /// Maximum absolute fractional frequency error in ppb.
        error_ppb: u32,
    },
}

impl<'a> Report<'a> {
    /// Original expectation and capture provenance.
    #[must_use = "retain the original session identity and validity"]
    pub const fn provenance(self) -> (Expectation, Capture) {
        (self.expected, self.capture)
    }

    /// Original checked wire frame, including error bits and optional IEs.
    #[must_use = "retain the original peer claim"]
    pub const fn frame(self) -> Ftm<'a> {
        self.frame
    }

    /// Evaluate signed RTT with a qualified local pair and peer claims.
    ///
    /// Nominal diagnostics use the standard reporting unit, without claiming
    /// exact remote oscillator frequency. A finite claim-based bound needs
    /// both finite timestamp error words and independent remote rate evidence.
    /// Even this bound is not a lab-calibrated range.
    /// # Errors
    /// Invalid validity/continuity, foreign local pair or rate evidence,
    /// ambiguous wrap, excessive duration, or arithmetic overflow.
    pub fn measure(
        self,
        t2: Timestamp<'a>,
        t3: Timestamp<'a>,
        rate: PeerRate,
        max_ps: NonZeroU64,
    ) -> Result<Measurement<'a>> {
        let id = self.expected.id;
        let local = local_radio(id);
        if self.capture.validity != [Validity::Valid; 2] || self.capture.clock != PairClock::Common
        {
            return Err(Error::Invalid);
        }
        if t2.observation().exchange != id
            || t3.observation().exchange != id
            || t2.observation().role != Role::T2
            || t3.observation().role != Role::T3
            || t2.key().radio != local
            || t3.key().radio != local
            || t2.key().mode != Mode::Ftm
            || t3.key().mode != Mode::Ftm
            || !local_link(id, t2)
            || !local_link(id, t3)
            || !same_endpoint(t2, t3)
        {
            return Err(Error::Identity);
        }
        let hz = NonZeroU64::new(1_000_000_000_000 / u64::from(TICK_PS)).ok_or(Error::Invalid)?;
        let elapsed = |rate_error_ppb| {
            counter_duration(
                self.feedback.tod.ticks(),
                self.feedback.toa.ticks(),
                TIMESTAMP_BITS,
                hz,
                rate_error_ppb,
                max_ps,
            )
        };
        let initiator = t2.elapsed(t3, max_ps)?;
        let nominal = elapsed(0)?;
        let bounded = match rate {
            PeerRate::Unknown => None,
            PeerRate::Bounded {
                id: rate_id,
                error_ppb,
                ..
            } => {
                if rate_id != id {
                    return Err(Error::Identity);
                }
                let duration = elapsed(error_ppb)?;
                match (
                    self.feedback.tod.error().maximum(),
                    self.feedback.toa.error().maximum(),
                ) {
                    (MaximumError::Bounded(tod), MaximumError::Bounded(toa)) => {
                        let error = i64::from(tod.get()) + i64::from(toa.get());
                        let bounds = duration.add(Bounds::new(-error, error)?)?;
                        if bounds.upper() < 0
                            || u64::try_from(bounds.upper()).map_err(|_| Error::Duration)?
                                > max_ps.get()
                        {
                            return Err(Error::Duration);
                        }
                        Some(bounds.sub(initiator)?)
                    }
                    _ => None,
                }
            }
        };
        Ok(Measurement {
            report: self,
            local: [t2, t3],
            rate,
            nominal_rtt: nominal.sub(initiator)?,
            bounded_rtt: bounded,
        })
    }
}

/// Peer-claim-based measurement, deliberately distinct from a calibrated
/// four-timestamp exchange. Bounds do not establish remote antenna delay.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Measurement<'a> {
    report: Report<'a>,
    local: [Timestamp<'a>; 2],
    rate: PeerRate,
    nominal_rtt: Bounds,
    bounded_rtt: Option<Bounds>,
}

impl<'a> Measurement<'a> {
    // Borrow the exact original path evidence rather than copying the
    // large wire report and timestamps into a runtime aggregation record.
    pub(super) const fn burst_context(&self) -> (&Expectation, &[Timestamp<'a>; 2], PeerRate) {
        (&self.report.expected, &self.local, self.rate)
    }

    /// Original feedback, calibrated local observations and rate evidence.
    #[must_use = "retain the evidence and its provenance"]
    pub const fn evidence(self) -> (Report<'a>, [Timestamp<'a>; 2], PeerRate) {
        (self.report, self.local, self.rate)
    }

    /// Signed RTT computed with nominal peer clock units and local bounds.
    /// Not a physical uncertainty bound on RTT.
    #[must_use = "distinguish nominal diagnostics from bounded claims"]
    pub const fn nominal_rtt_ps(self) -> Bounds {
        self.nominal_rtt
    }

    /// Signed RTT bounds conditional on the peer's declared timestamp error
    /// and the separately supplied rate bound. None means unbounded/unknown.
    #[must_use = "retain unknown uncertainty rather than replacing it with zero"]
    pub const fn bounded_rtt_ps(self) -> Option<Bounds> {
        self.bounded_rtt
    }

    /// Convert nominal RTT diagnostics to signed free-space range.
    /// # Errors
    /// Arithmetic overflow.
    pub fn nominal_distance_mm(self) -> Result<DistanceMm> {
        distance_mm(self.nominal_rtt)
    }

    /// Convert finite conditional RTT bounds to signed free-space range.
    /// # Errors
    /// Arithmetic overflow.
    pub fn bounded_distance_mm(self) -> Result<Option<DistanceMm>> {
        self.bounded_rtt.map(distance_mm).transpose()
    }
}
