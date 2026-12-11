// SPDX-License-Identifier: GPL-2.0-only
//! Transactional agreement and action lifetimes. No transport or queue ownership.

use super::{
    Agreement, Announcement, Error, Features, Flow, Key, Owner, Position, Result, TimeRange,
    Window,
    window::{delta, shifted},
};
use crate::telemetry::{Clock, Stamp};
use core::num::{NonZeroU8, NonZeroU64};

/// Exact agreement incarnation within an independently owned authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Id {
    epoch: NonZeroU64,
    serial: NonZeroU64,
    slot: usize,
}

impl Id {
    /// Original authority incarnation.
    #[must_use = "retain the original authority incarnation"]
    pub const fn epoch(self) -> NonZeroU64 {
        self.epoch
    }

    /// Reserved storage index within this authority. An adapter with one
    /// firmware table per authority may use it as its table index; retain
    /// the complete ID, since the numeric slot is recycled after retirement.
    #[must_use = "do not identify an incarnation by its recyclable slot alone"]
    pub const fn storage_index(self) -> usize {
        self.slot
    }

    /// Non-reused agreement serial within the authority.
    #[must_use = "retain exact agreement identity across slot reuse"]
    pub const fn serial(self) -> NonZeroU64 {
        self.serial
    }
}

/// Exact operation receipt, not a peer's recyclable dialog token.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ticket {
    id: Id,
    serial: NonZeroU64,
}

impl Ticket {
    /// Agreement owning this operation.
    #[must_use = "route completion to its exact agreement"]
    pub const fn id(self) -> Id {
        self.id
    }

    /// Original action sequence, never recycled within the authority.
    #[must_use = "correlate the actual completion with this action"]
    pub const fn serial(self) -> NonZeroU64 {
        self.serial
    }
}

/// Adapter-neutral requested operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    /// Negotiate and install an agreement; proposed parameters are not active.
    Setup(Agreement),
    /// Suspend service without deleting the agreement.
    Pause,
    /// Resume with a proposed target time in the original TSF epoch.
    Resume(Stamp),
    /// Adjust the next target time in the original TSF epoch.
    Nudge(Stamp),
    /// Terminate and retire the agreement.
    Terminate,
}

/// Actual qualified result from the corresponding negotiation/transport.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Applied {
    /// Negotiated and installed agreement, including any accepted counteroffer.
    Setup {
        /// Accepted flow ID (the peer may assign a different one).
        flow: Flow,
        /// Actual installed parameters.
        agreement: Agreement,
    },
    /// Confirmed suspension.
    Paused,
    /// Confirmed resume target time.
    Resumed(Stamp),
    /// Confirmed adjusted target time.
    Nudged(Stamp),
    /// Confirmed agreement termination.
    Terminated,
}

/// Completion evidence. A failed submission is not an implicit rollback.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Completion {
    /// Definitive actual result.
    Applied(Applied),
    /// Qualified evidence that the action made no change to the agreement.
    /// A possibly delivered host setup or observed peer acceptance requires
    /// definitive nonacceptance or explicit closed-flow reconciliation.
    NoEffect,
    /// Timeout/transport failure without proof of its effect. Preserve the
    /// outstanding ticket until definitive completion or actual teardown fence.
    Unknown,
}

/// Published state of an exact agreement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    /// Initial negotiation/install outstanding.
    Negotiating,
    /// Definitively installed agreement.
    Active,
    /// Definitively suspended agreement.
    Paused,
}

/// Host-managed individual action packet lifecycle. The actual native
/// management slot retains physical TX, DMA and status ownership.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketStage {
    /// Logical packet reservation; no native slot currently owns it.
    Reserved,
    /// Original native slot owns this packet, definitely not device-visible.
    Private(NonZeroU64),
    /// Original packet armed; it may be visible to the device.
    Visible(NonZeroU64),
    /// Original visible packet definitively retired. Not evidence of peer
    /// delivery, acceptance, remote removal or firmware-table changes.
    Retired(NonZeroU64),
}

/// Events supplied by the original management packet owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketEvent {
    /// Reserve exactly one host termination packet for the original action.
    Reserve,
    /// Bind the native slot's original packet before physical publication.
    Bind(NonZeroU64),
    /// Join the original definitively unpublished native packet.
    Discard(NonZeroU64),
    /// Arm at the actual publication gate with the original physical
    /// management slot's non-reusable serial.
    Arm(NonZeroU64),
    /// Definitive pre-doorbell rollback of that exact physical packet.
    Rollback(NonZeroU64),
    /// Join that exact visible packet's terminal ownership.
    Retired(NonZeroU64),
}

/// Original firmware command lifecycle under the serialized transport.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommandStage {
    /// Physical publication was armed; the original exchange has not joined.
    Armed,
    /// The original possibly visible exchange returned; independent effect
    /// evidence or a qualified producer fence is still required.
    AwaitingProof,
}

/// Terminal outcome of the original serialized firmware exchange.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommandOutcome {
    /// The actual producer proved no visibility, including descriptor rollback.
    Unpublished,
    /// The command may have reached firmware, regardless of ACK or error.
    PossiblyVisible,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Flight {
    ticket: Ticket,
    action: Action,
    deadline: Stamp,
    uncertain: bool,
    setup_accepted: bool,
    dialog_token: Option<NonZeroU8>,
    peer_flow: Option<Flow>,
    packet: Option<PacketStage>,
    command: Option<CommandStage>,
    setup_rejected: bool,
}

/// Outstanding command and its original deadline, exposed for transport.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Pending {
    /// Exact completion receipt.
    pub ticket: Ticket,
    /// Exact request to send/perform.
    pub action: Action,
    /// Host monotonic deadline for resolving the action.
    pub deadline: Stamp,
    /// Whether the action outcome is unknown or its deadline has elapsed.
    pub uncertain: bool,
    /// A peer acceptance has reserved the effective flow and parameters,
    /// but installation has not been confirmed.
    pub setup_accepted: bool,
    /// Host-managed wire dialogue, if this pending setup has one. The
    /// token is not the lifetime identity of the action or association.
    pub dialog_token: Option<NonZeroU8>,
    /// Actual peer-accepted flow even when its parameters conflict or
    /// cannot yet be represented. Retained until qualified reconciliation.
    pub peer_flow: Option<Flow>,
    /// Original host-managed management packet stage, if reserved.
    pub packet: Option<PacketStage>,
    /// Original guarded firmware command, if publication has been armed.
    pub command: Option<CommandStage>,
    /// A definitive nonacceptance, awaiting original packet retirement.
    pub setup_rejected: bool,
}

impl From<Flight> for Pending {
    fn from(value: Flight) -> Self {
        Self {
            ticket: value.ticket,
            action: value.action,
            deadline: value.deadline,
            uncertain: value.uncertain,
            setup_accepted: value.setup_accepted,
            dialog_token: value.dialog_token,
            peer_flow: value.peer_flow,
            packet: value.packet,
            command: value.command,
            setup_rejected: value.setup_rejected,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Entry {
    id: Id,
    key: Key,
    support: Features,
    agreement: Agreement,
    state: State,
    revision: NonZeroU64,
    flight: Option<Flight>,
    closing: bool,
    clock_lost: bool,
}

/// Caller-owned bounded agreement slot.
#[derive(Clone, Copy, Debug)]
pub struct Slot(Option<Entry>);

impl Slot {
    /// Empty agreement slot.
    pub const EMPTY: Self = Self(None);
}

/// Exact negotiated window identity, including schedule revision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WindowId {
    agreement: Id,
    revision: NonZeroU64,
    start: Stamp,
}

impl WindowId {
    /// Original agreement incarnation.
    #[must_use = "bind service evidence to the exact agreement"]
    pub const fn agreement(self) -> Id {
        self.agreement
    }

    /// Predicted window start in the negotiated clock.
    #[must_use = "bind service evidence to this specific period"]
    pub const fn start(self) -> Stamp {
        self.start
    }
}

/// A schedule prediction; not evidence of actual wake or traffic.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Availability {
    /// No current service prediction is qualified (pending/paused/closing/reset).
    Unavailable,
    /// Time uncertainty prevents a single definite window decision.
    Uncertain,
    /// Outside a predicted period.
    Outside {
        /// Next qualified start, if any.
        next: Option<Stamp>,
    },
    /// Entire clock interval lies in one negotiated period.
    Inside {
        /// Exact agreement and period identity for actual evidence.
        id: WindowId,
        /// Prediction with conservative time remaining.
        window: Window,
        /// Actual control owner; firmware-owned windows are advisory only.
        owner: Owner,
    },
}

/// Actual externally qualified awake/trigger evidence in one exact period.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Evidence {
    /// Exact period from a qualified window prediction.
    pub window: WindowId,
    /// Actual awake/resident evidence (not inferred from schedule).
    pub awake: bool,
    /// Actual announcement received/performed, when required by the role.
    pub announced: bool,
    /// Actual trigger received/performed, when required by the role.
    pub triggered: bool,
}

/// Host service eligibility, still subject to the original RF/TX/AP owners.
/// Does not reserve airtime, publish a packet or acknowledge any operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostService {
    /// Exact agreement and service window.
    pub window: WindowId,
    /// Guaranteed time remaining in that window.
    pub remaining_us: u64,
}

/// Immutable agreement snapshot for diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct View {
    /// Exact agreement incarnation.
    pub id: Id,
    /// Agreement scope and currently reserved flow (peer-assigned after acceptance).
    pub key: Key,
    /// Proposed parameters until peer acceptance, then reserved accepted parameters
    /// or the last confirmed installed parameters.
    pub agreement: Agreement,
    /// Last definitive lifecycle state.
    pub state: State,
    /// Outstanding operation, including uncertainty.
    pub pending: Option<Pending>,
    /// Admission closed for retirement.
    pub closing: bool,
    /// Original TSF epoch no longer qualified.
    pub clock_lost: bool,
}

impl Entry {
    fn holds_key(&self, key: Key) -> bool {
        self.key == key
            || (self.key.scope() == key.scope()
                && self
                    .flight
                    .is_some_and(|flight| flight.peer_flow == Some(key.flow())))
    }

    fn view(self) -> View {
        View {
            id: self.id,
            key: self.key,
            agreement: self.agreement,
            state: self.state,
            pending: self.flight.map(Pending::from),
            closing: self.closing,
            clock_lost: self.clock_lost,
        }
    }

    fn availability(self, time: TimeRange) -> Result<Availability> {
        if self.state != State::Active || self.flight.is_some() || self.closing || self.clock_lost {
            return Ok(Availability::Unavailable);
        }
        Ok(match self.agreement.schedule.position(time)? {
            Position::Uncertain => Availability::Uncertain,
            Position::Outside { next } => Availability::Outside { next },
            Position::Inside(window) => Availability::Inside {
                id: WindowId {
                    agreement: self.id,
                    revision: self.revision,
                    start: window.start,
                },
                window,
                owner: self.agreement.owner,
            },
        })
    }

    fn check_action(self, action: Action) -> Result<()> {
        if self.flight.is_some() {
            return Err(Error::Busy);
        }
        if (self.closing || self.clock_lost) && action != Action::Terminate {
            return Err(Error::Closed);
        }
        let feature = match action {
            Action::Pause if self.state == State::Active => Features::PAUSE,
            Action::Resume(start) if self.state == State::Paused => {
                self.agreement.schedule.retime(start)?;
                Features::RESUME
            }
            Action::Nudge(start) if self.state == State::Active => {
                self.agreement.schedule.retime(start)?;
                Features::NUDGE
            }
            Action::Terminate if self.state != State::Negotiating => Features::TERMINATE,
            _ => return Err(Error::State),
        };
        if !self.support.contains(feature) {
            return Err(Error::Unsupported);
        }
        Ok(())
    }

    // Work on a copy: an invalid or mismatched completion cannot mutate any
    // authoritative state. None means a definitively retired agreement.
    fn apply(mut self, action: Action, result: Applied) -> Result<Option<Self>> {
        match (action, result) {
            (Action::Setup(proposed), Applied::Setup { flow, agreement }) => {
                if agreement.owner != proposed.owner
                    || agreement.schedule.start().clock != proposed.schedule.start().clock
                {
                    return Err(Error::Completion);
                }
                if core::mem::discriminant(&flow) != core::mem::discriminant(&self.key.flow()) {
                    return Err(Error::Completion);
                }
                if self.flight.is_some_and(|flight| {
                    flight.peer_flow.is_some_and(|original| original != flow)
                        || (flight.setup_accepted
                            && (self.key.flow() != flow || self.agreement != agreement))
                }) {
                    return Err(Error::Completion);
                }
                let key = Key::new(self.key.scope(), flow)?;
                self.support.validate(key, agreement)?;
                self.key = key;
                self.agreement = agreement;
                self.state = State::Active;
            }
            (Action::Pause, Applied::Paused) => self.state = State::Paused,
            (Action::Resume(_), Applied::Resumed(start))
            | (Action::Nudge(_), Applied::Nudged(start)) => {
                self.agreement.schedule = self.agreement.schedule.retime(start)?;
                self.state = State::Active;
            }
            (Action::Terminate, Applied::Terminated) => return Ok(None),
            _ => return Err(Error::Completion),
        }
        Ok(Some(self))
    }
}

/// Serialized adapter-neutral agreement authority with caller-owned storage.
///
/// The caller supplies a unique authority epoch (never reused), a monotonic
/// command clock and actual negotiated TSF epochs. It serializes mutations
/// and performs physical actions outside the authority lock.
#[derive(Debug)]
pub struct Authority<S> {
    epoch: NonZeroU64,
    command_clock: Clock,
    last_time: Option<Stamp>,
    slots: S,
    serial: u64,
    closed: bool,
}

impl<S: AsRef<[Slot]> + AsMut<[Slot]>> Authority<S> {
    /// Construct a new authority with empty bounded storage.
    /// # Errors
    /// Empty or occupied allocation; returns the original storage.
    pub fn new(
        epoch: NonZeroU64,
        command_clock: Clock,
        slots: S,
    ) -> core::result::Result<Self, (Error, S)> {
        if slots.as_ref().is_empty() || slots.as_ref().iter().any(|slot| slot.0.is_some()) {
            return Err((Error::Invalid, slots));
        }
        Ok(Self {
            epoch,
            command_clock,
            last_time: None,
            slots,
            serial: 0,
            closed: false,
        })
    }

    /// Original nonreusable authority incarnation.
    #[must_use = "retain the original authority incarnation"]
    pub const fn epoch(&self) -> NonZeroU64 {
        self.epoch
    }

    fn entry(&self, id: Id) -> Result<Entry> {
        self.slots
            .as_ref()
            .get(id.slot)
            .and_then(|s| s.0)
            .filter(|e| e.id == id)
            .ok_or(Error::Stale)
    }

    fn sequence(&self) -> Result<NonZeroU64> {
        self.serial
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Capacity)
    }

    fn check_time(&self, now: Stamp) -> Result<u64> {
        if now.clock != self.command_clock {
            return Err(Error::Clock);
        }
        let elapsed = self.last_time.map_or(Ok(0), |last| delta(now, last))?;
        u64::try_from(elapsed).map_err(|_| Error::OutOfOrder)
    }

    fn make_flight(
        &self,
        id: Id,
        action: Action,
        now: Stamp,
        timeout: NonZeroU64,
    ) -> Result<(Flight, u64)> {
        let elapsed = self.check_time(now)?;
        let deadline = shifted(
            now,
            i64::try_from(timeout.get()).map_err(|_| Error::Ambiguous)?,
        );
        Ok((
            Flight {
                ticket: Ticket {
                    id,
                    serial: self.sequence()?,
                },
                action,
                deadline,
                uncertain: false,
                setup_accepted: false,
                dialog_token: None,
                peer_flow: None,
                packet: None,
                command: None,
                setup_rejected: false,
            },
            elapsed,
        ))
    }

    // Every accepted monotonic clock advance processes existing deadlines.
    // Thus a non-uncertain deadline is always ahead of last_time (within
    // half a period); no old deadline can alias into the distant future.
    fn advance_time(&mut self, now: Stamp, elapsed: u64) -> usize {
        let mut expired = 0;
        if let Some(last) = self.last_time {
            for entry in self.slots.as_mut().iter_mut().filter_map(|s| s.0.as_mut()) {
                if let Some(flight) = &mut entry.flight
                    && !flight.uncertain
                    && flight.deadline.ticks.wrapping_sub(last.ticks) <= elapsed
                {
                    flight.uncertain = true;
                    expired += 1;
                }
            }
        }
        self.last_time = Some(now);
        expired
    }

    fn commit_flight(&mut self, now: Stamp, flight: Flight, elapsed: u64) {
        self.advance_time(now, elapsed);
        self.serial = flight.ticket.serial.get();
    }

    /// Reserve a new agreement and its initial setup operation.
    ///
    /// The caller must qualify the scope against the live inventory under
    /// its existing serialization; a removed peer may not be readmitted.
    /// The proposal is never considered installed until a definitive
    /// matching completion. Timeout is not proof of failure.
    /// # Errors
    /// Closed authority, unsupported feature, duplicate key, exhausted
    /// capacity, clock/timeout mismatch or stale monotonic timestamp.
    pub fn setup(
        &mut self,
        key: Key,
        agreement: Agreement,
        support: Features,
        now: Stamp,
        timeout: NonZeroU64,
    ) -> Result<Pending> {
        if self.closed {
            return Err(Error::Closed);
        }
        if agreement.schedule.start().clock.domain == self.command_clock.domain {
            return Err(Error::Clock);
        }
        support.validate(key, agreement)?;
        if self
            .slots
            .as_ref()
            .iter()
            .any(|s| s.0.is_some_and(|e| e.holds_key(key)))
        {
            return Err(Error::Busy);
        }
        let slot = self
            .slots
            .as_ref()
            .iter()
            .position(|s| s.0.is_none())
            .ok_or(Error::Capacity)?;
        let id = Id {
            epoch: self.epoch,
            serial: self.sequence()?,
            slot,
        };
        let (flight, elapsed) = self.make_flight(id, Action::Setup(agreement), now, timeout)?;
        self.commit_flight(now, flight, elapsed);
        self.slots.as_mut()[slot].0 = Some(Entry {
            id,
            key,
            support,
            agreement,
            state: State::Negotiating,
            revision: flight.ticket.serial,
            flight: Some(flight),
            closing: false,
            clock_lost: false,
        });
        Ok(flight.into())
    }

    /// Reserve an action on an existing agreement.
    /// # Errors
    /// Stale ID, outstanding action, unsupported/invalid transition,
    /// invalid host deadline or stale clock.
    pub fn begin(
        &mut self,
        id: Id,
        action: Action,
        now: Stamp,
        timeout: NonZeroU64,
    ) -> Result<Pending> {
        let mut entry = self.entry(id)?;
        entry.check_action(action)?;
        let (flight, elapsed) = self.make_flight(id, action, now, timeout)?;
        self.commit_flight(now, flight, elapsed);
        entry.flight = Some(flight);
        self.slots.as_mut()[id.slot].0 = Some(entry);
        Ok(flight.into())
    }

    fn checked_application(&self, ticket: Ticket, result: Applied) -> Result<Option<Entry>> {
        let entry = self.entry(ticket.id)?;
        let flight = entry
            .flight
            .filter(|f| f.ticket == ticket)
            .ok_or(Error::Stale)?;
        if matches!(result, Applied::Terminated)
            && flight
                .packet
                .is_some_and(|stage| !matches!(stage, PacketStage::Retired(_)))
        {
            return Err(Error::State);
        }
        let updated = entry.apply(flight.action, result)?;
        if let Some(updated) = updated
            && matches!(flight.action, Action::Setup(_))
            && self.conflicts(updated.id, updated.key)
        {
            return Err(Error::Busy);
        }
        Ok(updated)
    }

    fn conflicts(&self, id: Id, key: Key) -> bool {
        self.slots.as_ref().iter().any(|slot| {
            slot.0
                .is_some_and(|other| other.id != id && other.holds_key(key))
        })
    }

    /// Check whether an exact prospective result is admissible before the
    /// adapter programs it. Does not publish the result, establish actual
    /// installation, consume the ticket, or reserve a different flow.
    /// The caller serializes negotiation/programming with the same authority.
    /// # Errors
    /// Stale ticket, mismatched operation, unqualified parameters or flow conflict.
    pub fn validate_application(&self, ticket: Ticket, result: Applied) -> Result<()> {
        self.checked_application(ticket, result).map(|_| ())
    }

    /// Reserve the original host-managed wire dialogue exactly once.
    ///
    /// Select a nonzero token distinct from every retained setup dialogue
    /// with the same association scope. The token can wrap; deferred
    /// events must also match the original connection/link and ticket.
    /// No TX ownership is created and firmware-managed setups need no
    /// host token. The existing pending slot retains it until completion
    /// or a qualified fence, including after an uncertain timeout.
    ///
    /// # Errors
    /// Foreign/non-setup action, closed or uncertain admission, duplicate
    /// dialogue, or exhausted wire token space.
    pub fn setup_dialog(&mut self, ticket: Ticket) -> Result<NonZeroU8> {
        let mut entry = self.entry(ticket.id)?;
        let flight = entry
            .flight
            .as_mut()
            .filter(|flight| flight.ticket == ticket)
            .ok_or(Error::Stale)?;
        if entry.state != State::Negotiating
            || !matches!(flight.action, Action::Setup(_))
            || flight.peer_flow.is_some()
            || flight.command.is_some()
            || entry.closing
            || entry.clock_lost
            || flight.uncertain
        {
            return Err(Error::State);
        }
        if flight.dialog_token.is_some() {
            return Err(Error::Busy);
        }
        // Start from the original action serial, without adding a second
        // counter or permanently exhausting the finite on-air namespace.
        let start = (ticket.serial.get() - 1) % 255;
        let token = (0..255)
            .find_map(|offset| {
                let number = u8::try_from((start + offset) % 255 + 1).ok()?;
                let token = NonZeroU8::new(number)?;
                (!self.slots.as_ref().iter().any(|slot| {
                    slot.0.is_some_and(|other| {
                        other.key.scope() == entry.key.scope()
                            && other
                                .flight
                                .is_some_and(|pending| pending.dialog_token == Some(token))
                    })
                }))
                .then_some(token)
            })
            .ok_or(Error::Capacity)?;
        flight.dialog_token = Some(token);
        flight.packet = Some(PacketStage::Reserved);
        self.slots.as_mut()[ticket.id.slot].0 = Some(entry);
        Ok(token)
    }

    /// Advance the original host-managed action packet under its existing
    /// physical publication and retirement owner.
    ///
    /// The original shared ticket and native management-slot serial must
    /// both match. A visible
    /// packet is never private unless the physical gate proves rollback.
    /// Setup reservation is made by `setup_dialog`; termination uses
    /// Reserve here. Bind the native slot before Arm; Discard only after
    /// a definitely private terminal join. A rollback does not free the
    /// original native slot. Retirement can join before or after a setup reply.
    /// A definitive nonacceptance retires only when the packet is joined.
    /// Termination retirement closes the flow without claiming peer delivery
    /// or table deletion. Firmware-managed actions need no host packet.
    /// # Errors
    /// Foreign or incompatible action, uncertain new publication or
    /// incompatible original packet transition.
    pub fn management_packet(&mut self, ticket: Ticket, event: PacketEvent) -> Result<()> {
        let mut entry = self.entry(ticket.id)?;
        let flight = entry
            .flight
            .as_mut()
            .filter(|flight| flight.ticket == ticket)
            .ok_or(Error::Stale)?;
        let setup = matches!(flight.action, Action::Setup(_))
            && flight.dialog_token.is_some()
            && entry.state == State::Negotiating;
        let terminate = flight.action == Action::Terminate && entry.state != State::Negotiating;
        if !setup && !terminate {
            return Err(Error::State);
        }
        flight.packet = Some(match (flight.packet, event) {
            (None, PacketEvent::Reserve)
                if terminate && !flight.uncertain && flight.command.is_none() =>
            {
                PacketStage::Reserved
            }
            (Some(PacketStage::Reserved), PacketEvent::Bind(serial))
                if !flight.uncertain && (!setup || !entry.closing && !entry.clock_lost) =>
            {
                PacketStage::Private(serial)
            }
            (Some(PacketStage::Private(original)), PacketEvent::Discard(serial))
                if original == serial =>
            {
                PacketStage::Reserved
            }
            (Some(PacketStage::Private(original)), PacketEvent::Arm(serial))
                if original == serial
                    && !flight.uncertain
                    && (!setup || !entry.closing && !entry.clock_lost) =>
            {
                PacketStage::Visible(serial)
            }
            (Some(PacketStage::Visible(original)), PacketEvent::Rollback(serial))
                if original == serial && !flight.setup_rejected && flight.peer_flow.is_none() =>
            {
                PacketStage::Private(serial)
            }
            (Some(PacketStage::Visible(original)), PacketEvent::Retired(serial))
                if original == serial =>
            {
                PacketStage::Retired(serial)
            }
            _ => return Err(Error::State),
        });
        if setup && flight.setup_rejected && matches!(event, PacketEvent::Retired(_)) {
            self.slots.as_mut()[ticket.id.slot].0 = None;
            return Ok(());
        }
        self.slots.as_mut()[ticket.id.slot].0 = Some(entry);
        if terminate && matches!(event, PacketEvent::Retired(_)) {
            self.close_flow(entry.key);
        }
        Ok(())
    }

    /// Arm the exact original firmware command at its physical producer gate.
    ///
    /// No authority borrow is held during the subsequent transport wait.
    /// The original exchange must join before completion or fencing can
    /// return the agreement slot. An unpublished rollback does not erase
    /// independent timeout or peer/clock closure.
    /// # Errors
    /// Foreign or uncertain action, invalid time, closed nontermination,
    /// retained host packet or already armed/possibly visible command.
    pub fn arm_command(&mut self, ticket: Ticket, now: Stamp) -> Result<()> {
        self.expire(now)?;
        let mut entry = self.entry(ticket.id)?;
        let flight = entry
            .flight
            .as_mut()
            .filter(|flight| flight.ticket == ticket)
            .ok_or(Error::Stale)?;
        if flight.uncertain
            || flight.command.is_some()
            || flight
                .packet
                .is_some_and(|stage| !matches!(stage, PacketStage::Retired(_)))
            || (flight.action != Action::Terminate && (entry.closing || entry.clock_lost))
            || (flight.dialog_token.is_some() && (!flight.setup_accepted || flight.setup_rejected))
        {
            return Err(Error::State);
        }
        flight.command = Some(CommandStage::Armed);
        self.slots.as_mut()[ticket.id.slot].0 = Some(entry);
        Ok(())
    }

    /// Join the actual original guarded exchange's terminal disposition.
    ///
    /// Only a definite unpublished rollback permits another attempt. A
    /// matching ACK is still only a possibly applied command, not actual
    /// agreement installation or deletion.
    /// # Errors
    /// Foreign ticket or no original armed command.
    pub fn join_command(&mut self, ticket: Ticket, outcome: CommandOutcome) -> Result<()> {
        let mut entry = self.entry(ticket.id)?;
        let flight = entry
            .flight
            .as_mut()
            .filter(|flight| flight.ticket == ticket)
            .ok_or(Error::Stale)?;
        if flight.command != Some(CommandStage::Armed) {
            return Err(Error::State);
        }
        match outcome {
            CommandOutcome::Unpublished => flight.command = None,
            CommandOutcome::PossiblyVisible => {
                flight.command = Some(CommandStage::AwaitingProof);
                flight.uncertain = true;
            }
        }
        self.slots.as_mut()[ticket.id.slot].0 = Some(entry);
        Ok(())
    }

    /// Retain the actual admitted nonacceptance of the original host setup.
    /// Do not release the dialogue token or table slot until the original
    /// management packet has definitively retired.
    /// # Errors
    /// Foreign, private, answered or otherwise incompatible setup.
    pub fn reject_setup(&mut self, ticket: Ticket) -> Result<()> {
        let mut entry = self.entry(ticket.id)?;
        let flight = entry
            .flight
            .as_mut()
            .filter(|flight| flight.ticket == ticket)
            .ok_or(Error::Stale)?;
        if !matches!(flight.action, Action::Setup(_))
            || flight.dialog_token.is_none()
            || flight.peer_flow.is_some()
            || flight.setup_rejected
            || !matches!(
                flight.packet,
                Some(PacketStage::Visible(_) | PacketStage::Retired(_))
            )
        {
            return Err(Error::State);
        }
        flight.setup_rejected = true;
        self.slots.as_mut()[ticket.id.slot].0 =
            if matches!(flight.packet, Some(PacketStage::Retired(_))) {
                None
            } else {
                Some(entry)
            };
        Ok(())
    }

    /// Record the actual flow accepted by the peer before decoding or
    /// applying the negotiated parameters. Even an unsupported or
    /// conflicting response is evidence that the peer may own this flow.
    /// Retain it alongside the original proposal until reconciliation.
    /// A conflicting observation also blocks service prediction of the
    /// other agreement; it does not steal or retire that original owner.
    ///
    /// # Errors
    /// Foreign/non-setup ticket, invalid flow kind, or a different
    /// flow after an original acceptance has been observed.
    pub fn observe_setup_flow(&mut self, ticket: Ticket, flow: Flow) -> Result<()> {
        let mut entry = self.entry(ticket.id)?;
        let flight = entry
            .flight
            .as_mut()
            .filter(|flight| flight.ticket == ticket)
            .ok_or(Error::Stale)?;
        if entry.state != State::Negotiating
            || !matches!(flight.action, Action::Setup(_))
            || core::mem::discriminant(&flow) != core::mem::discriminant(&entry.key.flow())
            || flight.peer_flow.is_some_and(|original| original != flow)
            || flight.setup_rejected
            || (flight.dialog_token.is_some()
                && !matches!(
                    flight.packet,
                    Some(PacketStage::Visible(_) | PacketStage::Retired(_))
                ))
        {
            return Err(Error::Completion);
        }
        Key::new(entry.key.scope(), flow)?;
        flight.peer_flow = Some(flow);
        self.slots.as_mut()[ticket.id.slot].0 = Some(entry);
        Ok(())
    }

    /// Reserve actual accepted setup parameters before driver programming.
    ///
    /// The peer may assign a different flow. Atomically move the original
    /// slot's key to that flow so another pending or active agreement cannot
    /// claim it while firmware installation is outstanding. The state stays
    /// Negotiating, and the original proposal remains in the pending action.
    /// This also retains a late valid acceptance after a timeout; it does not
    /// clear uncertainty or authorize a new physical submission.
    ///
    /// # Errors
    /// Foreign/non-setup ticket, conflicting flow, unsupported parameters or
    /// a different acceptance after the original one has been reserved.
    pub fn accept_setup(&mut self, ticket: Ticket, flow: Flow, agreement: Agreement) -> Result<()> {
        let candidate = Applied::Setup { flow, agreement };
        let accepted = self
            .checked_application(ticket, candidate)?
            .ok_or(Error::Completion)?;
        let mut entry = self.entry(ticket.id)?;
        let flight = entry.flight.as_mut().ok_or(Error::Stale)?;
        if flight.setup_rejected
            || (flight.dialog_token.is_some()
                && !matches!(
                    flight.packet,
                    Some(PacketStage::Visible(_) | PacketStage::Retired(_))
                ))
        {
            return Err(Error::State);
        }
        // checked_application already verifies the original setup action,
        // owner/clock, support, and uniqueness of the assigned key.
        flight.setup_accepted = true;
        flight.peer_flow = Some(flow);
        entry.key = accepted.key;
        entry.agreement = accepted.agreement;
        self.slots.as_mut()[ticket.id.slot].0 = Some(entry);
        Ok(())
    }

    /// Consume actual action evidence. A late definitive completion remains
    /// valid for its exact ticket; duplicates or older tickets are stale.
    ///
    /// Unknown outcomes retain the outstanding command and block service.
    /// A definitive rejection restores the last confirmed state. A setup
    /// rejection or confirmed termination returns the slot to the authority.
    /// A possibly delivered host setup retains its flow and dialogue even
    /// after TX retirement. Only an admitted nonacceptance or an explicit
    /// closed-flow fence can release an unanswered or accepted setup.
    /// A failed firmware command alone cannot release an accepted flow.
    /// # Errors
    /// Stale ticket, mismatched action, invalid negotiated parameters.
    pub fn complete(&mut self, ticket: Ticket, outcome: Completion) -> Result<()> {
        let mut entry = self.entry(ticket.id)?;
        let flight = entry
            .flight
            .filter(|f| f.ticket == ticket)
            .ok_or(Error::Stale)?;
        if flight.command == Some(CommandStage::Armed) && outcome != Completion::Unknown {
            return Err(Error::State);
        }
        match outcome {
            Completion::Unknown => {
                entry.flight = Some(Flight {
                    uncertain: true,
                    ..flight
                });
            }
            Completion::NoEffect => {
                if matches!(
                    flight.packet,
                    Some(PacketStage::Private(_) | PacketStage::Visible(_))
                ) || (flight.action == Action::Terminate
                    && matches!(flight.packet, Some(PacketStage::Retired(_))))
                {
                    // The original native slot has not joined, or a
                    // possibly delivered teardown cannot restore service.
                    return Err(Error::State);
                }
                if matches!(flight.action, Action::Setup(_)) {
                    if flight.peer_flow.is_some()
                        || matches!(flight.packet, Some(PacketStage::Retired(_)))
                    {
                        // A retired host packet may still receive a late
                        // acceptance; an observed peer flow remains owned
                        // even if the local installation was never sent.
                        return Err(Error::State);
                    }
                    self.slots.as_mut()[ticket.id.slot].0 = None;
                    return Ok(());
                }
                entry.flight = None;
            }
            Completion::Applied(result) => {
                if matches!(flight.action, Action::Setup(_))
                    && flight.dialog_token.is_some()
                    && (!matches!(flight.packet, Some(PacketStage::Retired(_)))
                        || !flight.setup_accepted
                        || flight.setup_rejected)
                {
                    return Err(Error::State);
                }
                let Some(updated) = self.checked_application(ticket, result)? else {
                    self.slots.as_mut()[ticket.id.slot].0 = None;
                    return Ok(());
                };
                entry = updated;
                entry.flight = None;
                entry.revision = ticket.serial;
            }
        }
        self.slots.as_mut()[ticket.id.slot].0 = Some(entry);
        Ok(())
    }

    /// Mark elapsed host deadlines as unknown outcomes; never fabricate a
    /// no-effect result or release an outstanding agreement slot.
    /// # Errors
    /// Wrong or nonmonotonic command clock, ambiguous clock advance.
    pub fn expire(&mut self, now: Stamp) -> Result<usize> {
        let elapsed = self.check_time(now)?;
        Ok(self.advance_time(now, elapsed))
    }

    /// Snapshot one original agreement.
    #[must_use = "inspect the original agreement lifecycle"]
    pub fn view(&self, id: Id) -> Option<View> {
        self.entry(id).ok().map(Entry::view)
    }

    /// Iterate retained agreements (including unresolved/closing records).
    pub fn views(&self) -> impl Iterator<Item = View> + '_ {
        self.slots
            .as_ref()
            .iter()
            .filter_map(|s| s.0.map(Entry::view))
    }

    /// Return a fresh schedule prediction, even for firmware-owned windows.
    /// # Errors
    /// Stale agreement or invalid clock interval.
    pub fn availability(&self, id: Id, now: TimeRange) -> Result<Availability> {
        let entry = self.entry(id)?;
        if self.conflicts(id, entry.key) {
            return Ok(Availability::Unavailable);
        }
        entry.availability(now)
    }

    /// Qualify a host-owned service opportunity using actual external
    /// awake/announcement/trigger evidence for this exact schedule revision.
    /// Firmware-owned windows never authorize host service. The existing
    /// packet, AP power-save and regulatory owners must still admit TX.
    /// # Errors
    /// Stale agreement or invalid clock interval.
    pub fn host_service(
        &self,
        id: Id,
        now: TimeRange,
        evidence: Evidence,
    ) -> Result<Option<HostService>> {
        let entry = self.entry(id)?;
        let Availability::Inside {
            id,
            window,
            owner: Owner::Host,
        } = self.availability(id, now)?
        else {
            return Ok(None);
        };
        if id != evidence.window
            || !evidence.awake
            || (entry.agreement.announcement == Announcement::Announced && !evidence.announced)
            || (entry.agreement.triggered && !evidence.triggered)
        {
            return Ok(None);
        }
        Ok(Some(HostService {
            window: id,
            remaining_us: window.remaining_us,
        }))
    }

    /// Close every retained owner of an exact flow after peer teardown.
    ///
    /// The caller must qualify the original admitted action under the
    /// association and ingress producer, before recycling any flow. The
    /// wire identifier does not carry an agreement incarnation. Include
    /// unresolved observed acceptances that alias this key, rather than
    /// choosing an arbitrary owner. Closing stops service, not firmware
    /// programming or callback ownership; each original ticket and slot
    /// remains retained until its own definitive termination or fence.
    ///
    /// Returns the number of newly closed owners. Repeated observation is
    /// harmless while the original owners remain retained.
    pub fn close_flow(&mut self, key: Key) -> usize {
        self.close_matching(|entry| entry.holds_key(key))
    }

    /// Close all agreements of an exact peer incarnation across its links.
    /// The caller still owes termination or an actual producer fence.
    pub fn close_peer(&mut self, device: NonZeroU64, peer: NonZeroU64) {
        self.close_matching(|e| e.key.scope().device == device && e.key.scope().peer == Some(peer));
    }

    /// Close the exact interface incarnation, including broadcast schedules.
    pub fn close_interface(&mut self, device: NonZeroU64, interface: NonZeroU64) {
        self.close_matching(|e| {
            e.key.scope().device == device && e.key.scope().interface == Some(interface)
        });
    }

    fn close_matching(&mut self, matches: impl Fn(Entry) -> bool) -> usize {
        let mut closed = 0;
        for entry in self.slots.as_mut().iter_mut().filter_map(|s| s.0.as_mut()) {
            if !entry.closing && matches(*entry) {
                entry.closing = true;
                closed += 1;
            }
        }
        closed
    }

    /// Invalidate a lost/reset TSF incarnation across all agreements using
    /// it. Pending operations remain owned; no new window prediction is valid.
    pub fn lose_clock(&mut self, clock: Clock) {
        for entry in self.slots.as_mut().iter_mut().filter_map(|s| s.0.as_mut()) {
            if entry.agreement.schedule.start().clock == clock {
                entry.clock_lost = true;
                entry.closing = true;
            }
        }
    }

    /// Stop new admission and close every retained agreement.
    pub fn close(&mut self) {
        self.closed = true;
        self.close_matching(|_| true);
    }

    /// Retire a closed agreement after the adapter proves that its actual
    /// producer/firmware and all callbacks are fenced, including peer-side
    /// reconciliation of a possibly delivered setup. The original native
    /// management slot and an armed firmware exchange must already have
    /// joined, even on device reset.
    /// A timeout alone does not justify this operation.
    /// # Errors
    /// Stale ID, admission still open, or original transport still retained.
    pub fn fenced(&mut self, id: Id) -> Result<()> {
        let entry = self.entry(id)?;
        if !entry.closing
            || entry.flight.is_some_and(|flight| {
                matches!(
                    flight.packet,
                    Some(PacketStage::Private(_) | PacketStage::Visible(_))
                ) || flight.command == Some(CommandStage::Armed)
            })
        {
            return Err(Error::State);
        }
        self.slots.as_mut()[id.slot].0 = None;
        Ok(())
    }

    /// Whether every retained agreement has definitively retired.
    #[must_use = "check complete retirement before reusing storage"]
    pub fn drained(&self) -> bool {
        self.slots.as_ref().iter().all(|s| s.0.is_none())
    }

    /// Recover original storage after closing and draining the authority.
    /// Reinitialization requires a fresh authority incarnation.
    /// # Errors
    /// Admission open or retained agreements; returns the original authority.
    pub fn into_empty(self) -> core::result::Result<S, Self> {
        if !self.closed || !self.drained() {
            return Err(self);
        }
        Ok(self.slots)
    }
}
