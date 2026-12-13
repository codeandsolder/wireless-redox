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
    ranging::{FIXED_LEN, Ftm},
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
    engine::EngineOwner,
};
use crate::{mac_rx::Metadata, session::Epoch};

/// All nonzero RX-vector sequences, with no wrap alias inside one window.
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

/// Caller-provided, preallocated storage. Preserve the first original
/// record and saturating duplicate counts rather than replacing evidence.
#[derive(Clone, Copy, Debug, Default)]
pub struct Slot {
    cutoff: Option<u64>,
    frame: Option<CapturedFrame>,
    report: Option<CapturedReport>,
    frames: u8,
    reports: u8,
}

/// Callback disposition. Wake only schedules work; it never grants
/// measurement ownership or acknowledges hardware.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Signal {
    /// Unrelated, invalid or pre-fence input.
    Ignored,
    /// One half is retained, no complete candidate yet.
    Recorded,
    /// Complete candidate, ambiguity or discontinuity needs service.
    Wake,
}

/// The sole shared table for one negotiated session. No allocation, sleep
/// or hardware access occurs in its producer methods.
#[derive(Debug)]
pub struct Table<S> {
    storage: S,
    session: Session,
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
            || storage
                .iter()
                .any(|slot| slot.frames != 0 || slot.reports != 0)
        {
            return None;
        }
        Some(Self {
            storage,
            session,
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
        // A new physical cutoff is a new slot generation. Old slots
        // become unreachable without clearing tens of KiB under the
        // IRQ-admission fence; reset only the touched vector on ingress.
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

    fn slot(&mut self, vector: NonZeroU8) -> &mut Slot {
        let slot = &mut self.storage[usize::from(vector.get() - 1)];
        if slot.cutoff != self.cutoff {
            *slot = Slot {
                cutoff: self.cutoff,
                ..Slot::default()
            };
        }
        slot
    }

    fn signal(&mut self, vector: NonZeroU8) -> Signal {
        let slot = &self.storage[usize::from(vector.get() - 1)];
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

    fn eligible(&self, epoch: Epoch, serial: NonZeroU64, stamp: Stamp) -> bool {
        !self.lost
            && self.session.epoch == epoch
            && self.session.serial == serial
            && self.session.clock == stamp.clock
            && self.cutoff.is_some_and(|since| stamp.ticks >= since)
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
        if !self.eligible(epoch, id.session, stamp)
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
        let slot = self.slot(vector);
        slot.frames = slot.frames.saturating_add(1);
        if slot.frame.is_none() {
            slot.frame = Some(CapturedFrame {
                id,
                stamp,
                vector,
                sequence,
                retry: frame.control().retry(),
                fixed: *ftm.fixed(),
            });
        }
        self.signal(vector)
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
        if !self.eligible(epoch, serial, stamp) || input.address != self.session.peer.bytes() {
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
        let slot = &self.storage[usize::from(vector.get() - 1)];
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

impl Slot {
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
