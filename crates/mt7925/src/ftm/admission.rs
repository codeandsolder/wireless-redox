// SPDX-License-Identifier: GPL-2.0-only
//! Match the two independently delivered RX records within an owned latch.
//!
//! Delivery-time skew is not a hardware timestamp difference. The caller
//! must independently retain the unchanged physical latch, route, device
//! epoch, and frame/session/peer identity until admission completes.

use core::num::{NonZeroU8, NonZeroU64};

use super::{
    TimingInput,
    engine::{EngineHistory, EngineOwner, ReportMeasurement, RetiredReport},
};
use crate::mac_rx::{Metadata, Payload};
use wireless_ieee80211::{channel::Channel, ranging::Ftm};
use wireless_mac80211::ranging::{
    ExchangeId,
    peer::{Capture, CorrelationError, Expectation, Pending, Report},
};
use wireless_mac80211::telemetry::Stamp;

/// The observed hardware report selector precedes its RX-vector sequence.
pub(crate) const fn vector_for_selector(selector: u8) -> Option<NonZeroU8> {
    match selector {
        0 => None,
        255 => Some(NonZeroU8::MIN),
        value => NonZeroU8::new(value + 1),
    }
}

/// A candidate frame/report pair, after independent peer/session filtering.
///
/// Counts retain duplicate evidence instead of silently replacing earlier
/// records for a wrapping vector. All times are from one monotonic domain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Candidate {
    /// RX vector of the frame (zero is not a valid sequence).
    pub vector: u8,
    /// Selector from the timing report.
    pub selector: u8,
    /// Host arrival time of the frame.
    pub frame_ns: u64,
    /// Host arrival time of the report.
    pub report_ns: u64,
    /// Number of eligible frames observed for this vector.
    pub frames: u8,
    /// Number of eligible reports observed for this vector.
    pub reports: u8,
}

/// Bounded admission of a single still-held physical latch.
///
/// Starting a new window requires a new independently verified route/latch
/// ownership interval. A window is not itself an engine-owner receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LatchWindow {
    route_start: u64,
    observation: u64,
    deadline: u64,
}

impl LatchWindow {
    /// Retain the actual route start and first observation of this latch.
    ///
    /// The caller sets its bounded hold policy; overflow or an observation
    /// preceding route establishment cannot produce a window.
    #[must_use = "do not admit a report outside its latch lifetime"]
    pub fn new(route_ns: u64, observed_ns: u64, budget: NonZeroU64) -> Option<Self> {
        if observed_ns < route_ns {
            return None;
        }
        Some(Self {
            route_start: route_ns,
            observation: observed_ns,
            deadline: observed_ns.checked_add(budget.get())?,
        })
    }

    /// Identify exactly one eligible frame/report vector.
    ///
    /// Either host arrival order is valid. Both records must be in the
    /// current route lifetime and available before the latch deadline.
    /// No arbitrary inter-arrival threshold is imposed. Reject multiple
    /// matching vectors and duplicate records rather than guessing which
    /// record produced the held latch. The platform must still verify that
    /// the same latch and route remain owned before any measurement write.
    #[must_use = "reject absent or ambiguous report identity"]
    pub fn select(
        self,
        now_ns: u64,
        candidates: impl IntoIterator<Item = Candidate>,
    ) -> Option<NonZeroU8> {
        if now_ns < self.observation || now_ns >= self.deadline {
            return None;
        }
        let mut selected = None;
        for candidate in candidates {
            let Some(vector) = vector_for_selector(candidate.selector) else {
                continue;
            };
            if vector.get() != candidate.vector
                || candidate.frames == 0
                || candidate.reports == 0
                || !(self.route_start..=now_ns).contains(&candidate.frame_ns)
                || !(self.route_start..=now_ns).contains(&candidate.report_ns)
            {
                continue;
            }
            if candidate.frames != 1 || candidate.reports != 1 || selected.is_some() {
                return None;
            }
            selected = Some(vector);
        }
        selected
    }
}

/// Validate a pair of full PHY reads bracketed by the active RMAC latch.
///
/// A status read only after the PHY registers can associate an older
/// counter with a newly asserted report. A consistent bracket excludes
/// that observed race and detects changing timing words during capture.
/// This is a snapshot-coherence check, not a proof of report identity:
/// the caller must separately own the route and match the RX records.
#[must_use = "do not admit a torn or unasserted timing snapshot"]
pub fn coherent_phy_snapshot(
    before: u32,
    first: super::PhyTimingInput,
    second: super::PhyTimingInput,
    after: u32,
) -> Option<super::PhyTimingInput> {
    const LATCH: u32 = 0xf000_0000;
    (before & LATCH == LATCH && after & LATCH == LATCH && first == second).then_some(first)
}

/// Admission of a coherent ordinary PHY snapshot failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OrdinarySnapshotError {
    /// Latch not held throughout the reads, or changing register words.
    Incoherent,
    /// This input uses a different, unqualified timing-counter format.
    AlternateFormat,
    /// A newly held latch retained the previous retired coarse counter.
    StaleCoarse,
}

/// Check the ordinary snapshot against the previous exactly retired report.
///
/// Supply the previous PHY observation only for consecutive latches in
/// the same verified counter domain and a bounded exchange (shorter than
/// one full coarse-counter period). The physical owner must have observed
/// the previous ready bit clear before admitting the next assertion.
/// A different coarse counter is not by itself proof of fresh identity.
/// Compare all 43 counter bits, not the low register or unrelated high
/// flags. A zero value and a genuine counter wrap are valid.
///
/// # Errors
/// Torn/unheld snapshot, alternate counter format, or repeated coarse.
pub fn checked_ordinary_snapshot(
    before: u32,
    first: super::PhyTimingInput,
    second: super::PhyTimingInput,
    after: u32,
    previous: Option<super::PhyTimingInput>,
) -> Result<super::PhyTimingInput, OrdinarySnapshotError> {
    let phy = coherent_phy_snapshot(before, first, second, after)
        .ok_or(OrdinarySnapshotError::Incoherent)?;
    if phy.alternate_format() || previous.is_some_and(super::PhyTimingInput::alternate_format) {
        return Err(OrdinarySnapshotError::AlternateFormat);
    }
    if previous.is_some_and(|prior| prior.coarse() == phy.coarse()) {
        return Err(OrdinarySnapshotError::StaleCoarse);
    }
    Ok(phy)
}

/// Failure to attribute an original report to a logical FTM exchange.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BindingError {
    /// Invalid or monitor-only receive descriptor, or wrong channel.
    Receive,
    /// Report vector, address, dialog, or exact session identity mismatch.
    Identity,
    /// Incomplete local/peer link ownership.
    Scope,
}

pub(super) fn valid_receive(rx: &Metadata, channel: Channel) -> bool {
    !rx.fcs_error()
        && !rx.security.icv_error
        && !rx.security.tkip_mic_error
        && rx.unicast()
        && matches!(rx.payload, Payload::Native { .. })
        && rx.channel == channel
}

/// Feedback could not be accepted by the original exchange owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FeedbackError {
    /// Invalid or monitor-only receive descriptor, or wrong channel.
    Receive,
    /// Shared MAC feedback correlation rejected the original frame.
    Correlation(CorrelationError),
}

#[derive(Debug)]
enum FeedbackState<'a> {
    Awaiting(Pending),
    Correlated(Report<'a>),
}

/// Single original feedback owner, independent of physical latch timing.
///
/// Retains the shared MAC correlation result without duplicating token,
/// age or session checks. The caller retains the original frame bytes
/// for the lifetime of a correlated report. No timing report of the
/// feedback frame itself is required.
#[derive(Debug)]
pub struct Feedback<'a> {
    channel: Channel,
    state: FeedbackState<'a>,
}

impl<'a> Feedback<'a> {
    /// Accept a native FTM feedback frame for the original exchange.
    ///
    /// The frame is the normalized payload of this original descriptor.
    /// The caller must retain its capture identity and frame ownership.
    ///
    /// # Errors
    /// Invalid RX, foreign/stale/duplicate feedback or absent follow-up.
    pub fn accept(
        &mut self,
        live: ExchangeId,
        capture: Capture,
        now: Stamp,
        rx: &Metadata,
        frame: Ftm<'a>,
    ) -> Result<(), FeedbackError> {
        let FeedbackState::Awaiting(pending) = &mut self.state else {
            return Err(FeedbackError::Correlation(CorrelationError::Duplicate));
        };
        if !valid_receive(rx, self.channel) {
            return Err(FeedbackError::Receive);
        }
        let report = pending
            .accept(live, capture, now, frame)
            .map_err(FeedbackError::Correlation)?;
        self.state = FeedbackState::Correlated(report);
        Ok(())
    }

    /// The shared correlated report, if accepted.
    ///
    /// Available through the attributed measurement only after physical
    /// retirement. Still not calibrated or independently validated.
    #[must_use = "Inspect the correlated feedback before using it as measurement evidence"]
    pub const fn report(&self) -> Option<Report<'a>> {
        match self.state {
            FeedbackState::Awaiting(_) => None,
            FeedbackState::Correlated(report) => Some(report),
        }
    }
}

/// Original session binding retained from admission until physical retirement.
///
/// The MAC owner supplies the exact expectation at capture time and fences
/// token reuse. `LatchWindow` admission must already establish a unique pair.
#[derive(Debug)]
pub struct FrameBinding<'a> {
    owner: EngineOwner,
    exchange: ExchangeId,
    report: TimingInput,
    feedback: Feedback<'a>,
}

impl<'a> FrameBinding<'a> {
    /// Bind the independently identified original receive frame and TMR.
    ///
    /// Frame must be the normalized native payload of this descriptor.
    /// Channel is the actual owner-selected channel in the expected
    /// generation. No physical ownership or calibration is inferred.
    ///
    /// # Errors
    /// Invalid descriptor, frame/report mismatch or incomplete scope.
    pub fn new(
        owner: EngineOwner,
        expected: Expectation,
        channel: Channel,
        rx: &Metadata,
        frame: Ftm<'_>,
        report: TimingInput,
    ) -> Result<Self, BindingError> {
        if !valid_receive(rx, channel) {
            return Err(BindingError::Receive);
        }
        let addresses = frame.header().addresses;
        if report.rx_vector_candidate().map(NonZeroU8::get) != Some(rx.rx_vector_sequence())
            || frame.dialog() != Some(expected.dialog)
            || report.address != expected.peer.bytes()
            || addresses.transmitter != expected.peer.bytes()
            || addresses.receiver != expected.local.bytes()
            || expected
                .bssid
                .is_some_and(|bssid| addresses.bssid != Some(bssid))
        {
            return Err(BindingError::Identity);
        }
        Self::from_validated(owner, expected, channel, report)
    }

    pub(super) fn from_validated(
        owner: EngineOwner,
        expected: Expectation,
        channel: Channel,
        report: TimingInput,
    ) -> Result<Self, BindingError> {
        let pending = Pending::new(expected).map_err(|_| BindingError::Scope)?;
        Ok(Self {
            owner,
            exchange: expected.id,
            report,
            feedback: Feedback {
                channel,
                state: FeedbackState::Awaiting(pending),
            },
        })
    }

    /// Retain independently captured feedback even before engine retirement.
    ///
    /// A terminal zero-dialog frame can supply feedback without a TMR of
    /// its own, including while the preceding report still owns the PHY.
    /// The correlated report cannot be retrieved before attribution.
    ///
    /// # Errors
    /// Invalid RX or shared feedback correlation failure.
    pub fn accept_feedback(
        &mut self,
        live: ExchangeId,
        capture: Capture,
        now: Stamp,
        rx: &Metadata,
        frame: Ftm<'a>,
    ) -> Result<(), FeedbackError> {
        self.feedback.accept(live, capture, now, rx, frame)
    }

    /// Consume both receipts for the exact original live session.
    ///
    /// The returned feedback owner either holds the existing shared MAC
    /// correlation result or is still awaiting the subsequent frame.
    /// Physical calibration and timestamp-role qualification still belong
    /// to the shared ranging path.
    ///
    /// # Errors
    /// Exact report or exchange identity no longer matches. On failure,
    /// discard the result and independently reestablish retained history.
    pub fn attribute(
        self,
        retired: RetiredReport,
        live: ExchangeId,
    ) -> Result<AttributedReport<'a>, BindingError> {
        if live != self.exchange {
            return Err(BindingError::Identity);
        }
        let (measurement, history) = attribute_retirement(retired, self.owner, self.report)?;
        Ok(AttributedReport {
            measurement,
            history,
            feedback: self.feedback,
        })
    }
}

/// Shared physical receipt validation, independent of how the original
/// peer frame was retained. A raw claim alone cannot produce a result.
pub(super) fn attribute_retirement(
    retired: RetiredReport,
    owner: EngineOwner,
    report: TimingInput,
) -> Result<(ReportMeasurement, EngineHistory), BindingError> {
    let (measurement, history) = retired.into_parts();
    if measurement.owner != owner || measurement.input.report != report {
        return Err(BindingError::Identity);
    }
    Ok((measurement, history))
}

/// Physically retired report attributed to one original logical exchange.
///
/// This is still uncalibrated. The shared feedback owner retains an early
/// correlation or accepts it later; no finite error bounds are inferred.
#[derive(Debug)]
pub struct AttributedReport<'a> {
    measurement: ReportMeasurement,
    history: EngineHistory,
    feedback: Feedback<'a>,
}

impl<'a> AttributedReport<'a> {
    /// Transfer the raw result, residual and original feedback owner.
    #[must_use = "Retain the original measurement, history and feedback owner"]
    pub const fn into_parts(self) -> (ReportMeasurement, EngineHistory, Feedback<'a>) {
        (self.measurement, self.history, self.feedback)
    }
}
