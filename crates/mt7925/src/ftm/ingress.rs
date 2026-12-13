// SPDX-License-Identifier: GPL-2.0-only
//! Original independently delivered FTM frame and timing-report ownership.
//!
//! Both RX producers share one serialized capture table. A completed vector
//! wakes the measurement worker; only the held physical latch admits it.

use core::{
    num::{NonZeroU8, NonZeroU64},
    ops::DerefMut,
};

use wireless_ieee80211::{
    channel::Channel,
    frame::Frame,
    ranging::{FIXED_LEN, FollowUp, Ftm},
    scatter::Span,
    sequence::SequenceControl,
};
use wireless_mac80211::{
    mlme::topology::Address,
    ranging::{ExchangeId, peer::Expectation},
    telemetry::{Clock, Scope, Stamp},
};

use super::{
    TimingInput, TimingReport,
    admission::{BindingError, Candidate, FrameBinding, LatchWindow, valid_receive},
    engine::{EngineHistory, EngineOwner, ReportMeasurement, RetiredReport},
};
use crate::{mac_rx::Metadata, session::Epoch};

/// All nonzero RX vectors and dialog tokens, in separate namespaces.
pub const SLOTS: usize = 255;

/// Original negotiated session and clock, not derived from an RX vector.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Session {
    /// Physical firmware boot.
    pub epoch: Epoch,
    /// Original MAC link and peer incarnations.
    pub scope: Scope,
    /// Original channel-context incarnation.
    pub channel_generation: NonZeroU64,
    /// Unique session incarnation, also the physical route serial.
    pub serial: NonZeroU64,
    /// Selected primary channel.
    pub channel: Channel,
    /// Local link address.
    pub local: Address,
    /// Exact peer link address.
    pub peer: Address,
    /// Required BSSID if specified by the negotiated exchange.
    pub bssid: Option<[u8; 6]>,
    /// Original monotonic nanosecond clock used for ingress and ACK.
    pub clock: Clock,
}

impl Session {
    fn valid(self) -> bool {
        self.scope.interface.is_some()
            && self.scope.link.is_some()
            && self.scope.peer.is_some()
            && self.local != self.peer
            && self.clock.hz.get() == 1_000_000_000
            && self.channel.frequency_khz().is_some()
    }

    fn matches(self, id: ExchangeId) -> bool {
        let serial = self.serial;
        id.session == serial
            && id.scope == self.scope
            && id.channel_generation == self.channel_generation
    }
}

/// Exact original frame identity captured before descriptor reuse.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CapturedFrame {
    /// Exchange identity assigned by the original MAC producer.
    pub id: ExchangeId,
    /// Original host capture timestamp, not an RF timestamp.
    pub stamp: Stamp,
    /// Hardware RX vector.
    pub vector: NonZeroU8,
    /// Original Sequence Control, distinguishing retransmissions.
    pub sequence: SequenceControl,
    /// Original retry indication.
    pub retry: bool,
    /// Complete fixed FTM action body including both dialog tokens.
    pub fixed: [u8; FIXED_LEN],
}

impl CapturedFrame {
    /// Nonzero current dialog, or terminal feedback-only frame.
    #[must_use = "distinguish the current measurement from previous feedback"]
    pub const fn dialog(self) -> Option<NonZeroU8> {
        NonZeroU8::new(self.fixed[2])
    }
}

#[derive(Clone, Copy, Debug)]
struct CapturedReport {
    at: u64,
    selector: u8,
    bytes: [u8; 48],
}

/// Original received peer timestamp claim and the source frame, whose
/// current dialog/exchange identity can differ from the measured frame.
///
/// It does not own a TMR and does not establish remote timestamp validity,
/// clock continuity, or physical retirement.
#[derive(Debug, Eq, PartialEq)]
#[must_use = "join this peer claim to its original retired measurement"]
pub struct CapturedFeedback {
    original: CapturedFrame,
    owner: EngineOwner,
    source: CapturedFrame,
    claim: FollowUp,
}

impl CapturedFeedback {
    /// Original measured frame, not the current dialog of the feedback.
    #[must_use = "retain the exact original attribution"]
    pub const fn original(&self) -> CapturedFrame {
        self.original
    }

    /// Original source frame of the claim, possibly terminal.
    #[must_use = "retain the independent capture provenance"]
    pub const fn source(&self) -> CapturedFrame {
        self.source
    }

    /// Original parsed peer claim, including both wire error words.
    #[must_use = "preserve the unqualified peer timestamp claim"]
    pub const fn claim(&self) -> FollowUp {
        self.claim
    }
}

#[derive(Clone, Copy, Debug)]
struct Following {
    source: CapturedFrame,
    claim: FollowUp,
}

/// Failure to join retained peer feedback to the exact admitted frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FeedbackError {
    /// Foreign or terminal measurement receipt, or no original frame.
    Identity,
    /// Reused dialog or multiple observations for its follow-up.
    Ambiguous,
    /// The original session has suffered an RX discontinuity.
    Discontinued,
    /// Feedback has already been consumed.
    Consumed,
    /// Wrong clock or capture/delivery time ordering.
    Time,
    /// The original exchange lifetime has elapsed.
    Expired,
}

#[derive(Clone, Copy, Debug, Default)]
struct LatchSlot {
    cutoff: Option<u64>,
    frame: Option<CapturedFrame>,
    report: Option<CapturedReport>,
    frames: u8,
    reports: u8,
}

#[derive(Clone, Copy, Debug, Default)]
struct DialogSlot {
    original: Option<CapturedFrame>,
    following: Option<Following>,
    ambiguous: bool,
    consumed: bool,
}

impl DialogSlot {
    const fn vacant(&self) -> bool {
        self.original.is_none() && self.following.is_none() && !self.ambiguous && !self.consumed
    }

    const fn original(&mut self, frame: CapturedFrame) -> bool {
        if self.original.is_some() {
            // No on-air incarnation disambiguates reuse within this
            // session. Retain the first observation, never replace it.
            self.ambiguous = true;
        } else {
            self.original = Some(frame);
        }
        self.following.is_some()
    }

    const fn following(&mut self, feedback: Following) -> bool {
        if self.following.is_some() {
            self.ambiguous = true;
        } else {
            self.following = Some(feedback);
        }
        self.original.is_some()
    }

    fn take(
        &mut self,
        receipt: &Receipt,
        now: Stamp,
        timeout_ns: NonZeroU64,
    ) -> Result<Option<CapturedFeedback>, FeedbackError> {
        let original = receipt.frame;
        if self.original != Some(original) {
            return Err(FeedbackError::Identity);
        }
        if self.ambiguous {
            return Err(FeedbackError::Ambiguous);
        }
        if self.consumed {
            return Err(FeedbackError::Consumed);
        }
        let age = now.elapsed_ns(original.stamp).ok_or(FeedbackError::Time)?;
        if age >= timeout_ns.get() {
            return Err(FeedbackError::Expired);
        }
        let Some(feedback) = self.following else {
            return Ok(None);
        };
        // A follow-up cannot precede its original measurement frame.
        // Match capture time, not callback arrival order.
        feedback
            .source
            .stamp
            .elapsed_ns(original.stamp)
            .ok_or(FeedbackError::Time)?;
        now.elapsed_ns(feedback.source.stamp)
            .ok_or(FeedbackError::Time)?;
        self.consumed = true;
        Ok(Some(CapturedFeedback {
            original,
            owner: receipt.owner,
            source: feedback.source,
            claim: feedback.claim,
        }))
    }
}

/// Caller-provided, preallocated storage.
///
/// The two independent namespaces share the allocation, not their lifetimes: RX-vector entries are scoped
/// to an actual physical latch/ACK cutoff, dialog entries to the complete
/// original ranging session. Never clear dialog evidence on physical ACK.
#[derive(Clone, Copy, Debug, Default)]
pub struct Slot {
    latch: LatchSlot,
    dialog: DialogSlot,
}

/// Callback disposition. Wake only schedules work; it never grants
/// measurement ownership or acknowledges hardware.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Signal {
    /// Unrelated, invalid or pre-fence input.
    Ignored,
    /// One half is retained, no complete candidate yet.
    Recorded,
    /// Complete candidate or peer feedback, ambiguity or discontinuity needs service.
    Wake,
}

/// The sole shared table for one negotiated session. No allocation, sleep
/// or hardware access occurs in its producer methods.
#[derive(Debug)]
pub struct Table<S> {
    storage: S,
    session: Session,
    session_since: Option<u64>,
    cutoff: Option<u64>,
    paired: Option<NonZeroU8>,
    ambiguous: bool,
    lost: bool,
}

impl<S: DerefMut<Target = [Slot]>> Table<S> {
    /// Allocate no memory; take exactly one vacant slot per possible vector.
    #[must_use = "retain the original session and its complete capture storage"]
    pub fn new(session: Session, storage: S) -> Option<Self> {
        if !session.valid()
            || storage.len() != SLOTS
            || storage.iter().any(|slot| {
                slot.latch.frames != 0 || slot.latch.reports != 0 || !slot.dialog.vacant()
            })
        {
            return None;
        }
        Some(Self {
            storage,
            session,
            session_since: None,
            cutoff: None,
            paired: None,
            ambiguous: false,
            lost: false,
        })
    }

    /// Retained negotiated identity.
    #[must_use = "bind the original physical session"]
    pub const fn session(&self) -> Session {
        self.session
    }

    /// Publish the verified route-start or exact ACK cutoff under the same
    /// producer exclusion as the physical transition. Never rearm a lost
    /// window or erase evidence with a repeated/backward cutoff.
    #[must_use = "a failed cutoff transition invalidates this session"]
    pub fn rearm(&mut self, cutoff: u64) -> bool {
        if self.lost || self.cutoff.is_some_and(|prior| cutoff <= prior) {
            self.lost = true;
            return false;
        }
        // A new physical cutoff is a new latch-slot generation. Old
        // vector evidence becomes unreachable; dialog feedback retains
        // its separate session lifetime. Reset only touched latch slots.
        if self.session_since.is_none() {
            self.session_since = Some(cutoff);
        }
        self.paired = None;
        self.ambiguous = false;
        self.cutoff = Some(cutoff);
        true
    }

    /// Invalidate the original window on an RX discontinuity or shutdown.
    /// No later packet or cutoff can recover the same session.
    pub const fn discontinue(&mut self) {
        self.lost = true;
    }

    /// Whether an RX discontinuity has permanently invalidated this session.
    #[must_use = "do not start or continue service after an RX discontinuity"]
    pub const fn discontinued(&self) -> bool {
        self.lost
    }

    /// Whether this window still retains exactly the admitted pair.
    /// Check again before each bounded service pass: a second eligible
    /// pair or a duplicate received after admission invalidates it.
    #[must_use = "do not service a now ambiguous or discontinued pair"]
    pub fn retained(&self, vector: NonZeroU8) -> bool {
        !self.lost && !self.ambiguous && self.paired == Some(vector)
    }

    fn slot(&mut self, vector: NonZeroU8) -> &mut LatchSlot {
        let slot = &mut self.storage[usize::from(vector.get() - 1)].latch;
        if slot.cutoff != self.cutoff {
            *slot = LatchSlot {
                cutoff: self.cutoff,
                ..LatchSlot::default()
            };
        }
        slot
    }

    fn signal(&mut self, vector: NonZeroU8) -> Signal {
        let slot = &self.storage[usize::from(vector.get() - 1)].latch;
        if slot.frames == 0 || slot.reports == 0 {
            return Signal::Recorded;
        }
        if slot.frames != 1 || slot.reports != 1 || self.paired.is_some_and(|prior| prior != vector)
        {
            self.ambiguous = true;
        } else {
            self.paired = Some(vector);
        }
        Signal::Wake
    }

    fn session_eligible(&self, epoch: Epoch, serial: NonZeroU64, stamp: Stamp) -> bool {
        !self.lost
            && self.session.epoch == epoch
            && self.session.serial == serial
            && self.session.clock == stamp.clock
            && self.session_since.is_some_and(|since| stamp.ticks >= since)
    }

    fn latch_eligible(&self, stamp: Stamp) -> bool {
        self.cutoff.is_some_and(|since| stamp.ticks >= since)
    }

    /// Capture the exact normalized management frame from the original
    /// link owner. Unrelated frames do not consume slots. Terminal zero
    /// dialog frames may still own a TMR; feedback attribution is separate.
    #[must_use = "schedule service on completed or ambiguous capture"]
    pub fn frame(
        &mut self,
        epoch: Epoch,
        id: ExchangeId,
        stamp: Stamp,
        rx: &Metadata,
        frame: Frame<'_>,
    ) -> Signal {
        if !self.session_eligible(epoch, id.session, stamp)
            || !self.session.matches(id)
            || !valid_receive(rx, self.session.channel)
        {
            return Signal::Ignored;
        }
        let Ok(ftm) = Ftm::parse(frame) else {
            return Signal::Ignored;
        };
        let addresses = ftm.header().addresses;
        if addresses.transmitter != self.session.peer.bytes()
            || addresses.receiver != self.session.local.bytes()
            || self
                .session
                .bssid
                .is_some_and(|bssid| addresses.bssid != Some(bssid))
        {
            return Signal::Ignored;
        }
        let (Some(vector), Some(sequence)) = (
            NonZeroU8::new(rx.rx_vector_sequence()),
            frame.sequence_control(),
        ) else {
            return Signal::Ignored;
        };
        if frame.control().more_fragments() || sequence.fragment() != 0 {
            return Signal::Ignored;
        }
        let captured = CapturedFrame {
            id,
            stamp,
            vector,
            sequence,
            retry: frame.control().retry(),
            fixed: *ftm.fixed(),
        };
        // Follow-up-only frames can arrive before the preceding report
        // retires, and may never produce a timing report of their own.
        let mut feedback_ready = false;
        if let Some(dialog) = captured.dialog() {
            feedback_ready |= self.storage[usize::from(dialog.get() - 1)]
                .dialog
                .original(captured);
        }
        if let Some(claim) = ftm.feedback() {
            feedback_ready |= self.storage[usize::from(claim.token.get() - 1)]
                .dialog
                .following(Following {
                    source: captured,
                    claim,
                });
        }
        // A delayed callback can retain original-session feedback even
        // after a physical ACK. It cannot participate in the new latch.
        if !self.latch_eligible(stamp) {
            return if feedback_ready {
                Signal::Wake
            } else {
                Signal::Ignored
            };
        }
        let slot = self.slot(vector);
        slot.frames = slot.frames.saturating_add(1);
        if slot.frame.is_none() {
            slot.frame = Some(captured);
        }
        let signal = self.signal(vector);
        if feedback_ready { Signal::Wake } else { signal }
    }

    /// Join one exact admitted measurement frame to its independently
    /// captured following frame, even across physical ACK/vector reuse.
    /// No feedback frame TMR, peer timestamp validity or calibration is
    /// inferred. The caller still owns the original physical retirement.
    ///
    /// A session must fence on-air dialog reuse; conflicting observations
    /// are rejected rather than assigned to whichever report retired last.
    /// Return None while the original dialog has no following frame.
    ///
    /// # Errors
    /// Foreign/terminal receipt, duplicate/reused dialog, discontinuity,
    /// consumed feedback or wrong clock/expired lifetime.
    pub fn take_feedback(
        &mut self,
        receipt: &Receipt,
        now: Stamp,
        timeout_ns: NonZeroU64,
    ) -> Result<Option<CapturedFeedback>, FeedbackError> {
        if self.lost {
            return Err(FeedbackError::Discontinued);
        }
        if self.session != receipt.session {
            return Err(FeedbackError::Identity);
        }
        let original = receipt.frame;
        let dialog = original.dialog().ok_or(FeedbackError::Identity)?;
        self.storage[usize::from(dialog.get() - 1)]
            .dialog
            .take(receipt, now, timeout_ns)
    }

    /// Capture a separately delivered raw TMR. The qualified active-bank
    /// route emits 48 bytes; an unexpected extent from this peer invalidates
    /// the window rather than silently dropping potential competing evidence.
    #[must_use = "schedule service on completed or ambiguous capture"]
    pub fn report(
        &mut self,
        epoch: Epoch,
        serial: NonZeroU64,
        stamp: Stamp,
        report: TimingReport<'_>,
    ) -> Signal {
        let input = report.input();
        if !self.session_eligible(epoch, serial, stamp)
            || !self.latch_eligible(stamp)
            || input.address != self.session.peer.bytes()
        {
            return Signal::Ignored;
        }
        let Some(vector) = input.rx_vector_candidate() else {
            self.discontinue();
            return Signal::Wake;
        };
        let bytes = report.raw();
        let Ok(raw) = bytes.read::<48>(0) else {
            self.discontinue();
            return Signal::Wake;
        };
        if bytes.len() != raw.len() {
            self.discontinue();
            return Signal::Wake;
        }
        let slot = self.slot(vector);
        slot.reports = slot.reports.saturating_add(1);
        if slot.report.is_none() {
            slot.report = Some(CapturedReport {
                at: stamp.ticks,
                selector: input.selector,
                bytes: raw,
            });
        }
        self.signal(vector)
    }

    pub(super) fn select(
        &self,
        epoch: Epoch,
        serial: NonZeroU64,
        since: u64,
        window: LatchWindow,
        now: u64,
    ) -> Option<Pair<'_>> {
        if self.lost
            || self.session.epoch != epoch
            || self.session.serial != serial
            || self.cutoff != Some(since)
        {
            return None;
        }
        let vector = self.paired.filter(|&vector| self.retained(vector))?;
        let slot = &self.storage[usize::from(vector.get() - 1)].latch;
        let candidate = slot.candidate()?;
        if slot.cutoff != self.cutoff
            || window.select(now, core::iter::once(candidate)) != Some(vector)
        {
            return None;
        }
        let report = TimingReport::parse(Span::linear(&slot.report.as_ref()?.bytes)).ok()?;
        Some(Pair {
            session: self.session,
            frame: slot.frame?,
            candidate,
            report,
        })
    }
}

impl LatchSlot {
    fn candidate(&self) -> Option<Candidate> {
        let frame = self.frame?;
        let report = self.report?;
        Some(Candidate {
            vector: frame.vector.get(),
            selector: report.selector,
            frame_ns: frame.stamp.ticks,
            report_ns: report.at,
            frames: self.frames,
            reports: self.reports,
        })
    }
}

pub(super) struct Pair<'a> {
    session: Session,
    frame: CapturedFrame,
    pub(super) candidate: Candidate,
    pub(super) report: TimingReport<'a>,
}

impl Pair<'_> {
    pub(super) const fn receipt(&self, owner: EngineOwner) -> Receipt {
        Receipt {
            session: self.session,
            frame: self.frame,
            owner,
            report: self.report.input(),
        }
    }
}

/// Exact original frame and TMR admitted by the physical route. This is
/// not a completed measurement. It can own independent early feedback
/// until the exact physical retirement receipt becomes available.
#[derive(Debug)]
#[must_use = "retain the admitted capture until physical retirement"]
pub struct Receipt {
    session: Session,
    frame: CapturedFrame,
    owner: EngineOwner,
    report: TimingInput,
}

impl Receipt {
    /// Exact original admitted frame identity.
    #[must_use = "preserve the original dialog and retry identity"]
    pub const fn frame(&self) -> CapturedFrame {
        self.frame
    }

    /// Join the retained peer claim to the exact original physically
    /// retired report. Unlike a dialog or RX-vector alone, both receipts
    /// retain the original boot, physical report and logical frame.
    ///
    /// The peer claim is still unqualified: no remote clock, timestamp
    /// validity, antenna delay or range is inferred.
    ///
    /// # Errors
    /// Foreign or superseded original exchange or physical report.
    pub fn attribute_feedback(
        self,
        retired: RetiredReport,
        feedback: CapturedFeedback,
        live: ExchangeId,
    ) -> Result<RetiredFeedback, BindingError> {
        if live != self.frame.id || feedback.owner != self.owner || feedback.original != self.frame
        {
            return Err(BindingError::Identity);
        }
        let (measurement, history) =
            super::admission::attribute_retirement(retired, self.owner, self.report)?;
        Ok(RetiredFeedback {
            measurement,
            history,
            feedback,
        })
    }

    /// Construct the same shared feedback owner for a nonterminal frame.
    /// Terminal frames have no subsequent dialog, but may be measured.
    /// # Errors
    /// Original session scope or owner mismatch.
    pub fn binding<'a>(
        self,
        timeout_ns: NonZeroU64,
    ) -> Result<Option<FrameBinding<'a>>, BindingError> {
        let Some(dialog) = self.frame.dialog() else {
            return Ok(None);
        };
        let expected = Expectation {
            id: self.frame.id,
            dialog,
            local: self.session.local,
            peer: self.session.peer,
            bssid: self.session.bssid,
            started: self.frame.stamp,
            timeout_ns,
        };
        FrameBinding::from_validated(self.owner, expected, self.session.channel, self.report)
            .map(Some)
    }
}

/// One exact physical retirement joined to its independently retained
/// peer timestamp claim. No calibration or peer clock qualification.
#[derive(Debug)]
#[must_use = "retain both local and remote evidence for shared ranging"]
pub struct RetiredFeedback {
    measurement: ReportMeasurement,
    history: EngineHistory,
    feedback: CapturedFeedback,
}

impl RetiredFeedback {
    /// Transfer the exact local result, retained history and peer claim.
    #[must_use = "preserve the original physical and logical evidence"]
    pub const fn into_parts(self) -> (ReportMeasurement, EngineHistory, CapturedFeedback) {
        (self.measurement, self.history, self.feedback)
    }
}
