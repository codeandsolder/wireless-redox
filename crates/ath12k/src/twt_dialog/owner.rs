// SPDX-License-Identifier: GPL-2.0-only
//! Original Wave7 dialog namespace and ordered result ownership.
//!
//! The firmware's result selector contains no action generation. The
//! original shared agreement ID is not a recyclable firmware handle.
//! Each published (handle, operation) remains reserved for its producer
//! lifetime, including after a definitive result or an agreement deletion.
//! Unrelated agreements can continue while another action is uncertain.

use super::{Ack, Binding, Command, Dialog, Error, Event, Operation, Parameters, Prepared, Record};
use crate::{
    peer::Registry,
    platform_lifecycle::DevicesDrained,
    transport::{ControlTicket, Radio},
    wmi::Services,
};
use core::num::NonZeroU64;
use wireless_mac80211::twt::{Authority, Completion, Id, Slot, Ticket};

/// Non-wildcard firmware dialog namespace size.
pub const HANDLES: usize = 255;

impl Operation {
    pub(crate) const fn mask(self) -> u8 {
        match self {
            Self::Add => 1,
            Self::Delete => 2,
            Self::Pause => 4,
            Self::Resume => 8,
            Self::Invite => 16,
            Self::Remove => 32,
            Self::Nudge => 64,
        }
    }
}

/// One original Wave7 result, copied from the original CPU packet before
/// the transport releases its ingress lock.
///
/// The exact deployed firmware
/// emits either the fixed event or one nested add parameter record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResultFields {
    /// Original fixed operation.
    pub operation: Operation,
    /// Original firmware selector.
    pub dialog: Dialog,
    /// Original firmware status, not rollback evidence.
    pub status: u32,
    /// Raw peer address padding.
    pub peer_padding: [u8; 2],
    /// Original TSF result if present.
    pub tsf: Option<u64>,
    /// Original sole returned parameter record, if present.
    pub parameters: Option<Parameters>,
}

impl ResultFields {
    fn from_event(event: Event<'_>) -> Option<Self> {
        let mut records = event.parameters();
        let parameters = records.next();
        if records.next().is_some() {
            return None;
        }
        Some(Self {
            operation: event.operation,
            dialog: event.dialog,
            status: event.status,
            peer_padding: event.peer_padding,
            tsf: event.tsf,
            parameters,
        })
    }

    const fn fixed(self) -> Event<'static> {
        Event {
            operation: self.operation,
            dialog: self.dialog,
            peer_padding: self.peer_padding,
            status: self.status,
            tsf: self.tsf,
            additional: None,
        }
    }
}

/// Original record suitable for the Wave7 dialog owner. ACKs never
/// constitute successful negotiation/installation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Observed {
    /// Command acknowledgment.
    Ack(Ack),
    /// Matching candidate result including the original parameter fields.
    Result(ResultFields),
}

/// Stamped under the original WMI ingress lock, not when deferred
/// protocol work happens to run. The private fields prevent constructing
/// an observation from a guessed selector or a caller timestamp.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Observation {
    radio: Radio,
    stamp: ControlTicket,
    record: Observed,
}

impl Observation {
    pub(crate) fn new(radio: Radio, stamp: ControlTicket, record: Record<'_>) -> Option<Self> {
        let record = match record {
            Record::Ack(ack) => Observed::Ack(ack),
            Record::Dialog(event) => Observed::Result(ResultFields::from_event(event)?),
            Record::Radio(_) | Record::Notification(_) => return None,
        };
        Some(Self {
            radio,
            stamp,
            record,
        })
    }

    /// Inspect the unmodified typed observation.
    #[must_use = "preserve the distinction between ACK and result"]
    pub const fn record(self) -> Observed {
        self.record
    }

    const fn selector(self) -> Dialog {
        match self.record {
            Observed::Ack(ack) => ack.dialog,
            Observed::Result(event) => event.dialog,
        }
    }
}

/// Opaque exact upper reservation. The original authority retains its
/// action until this submission is cancelled or its result reconciled.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Submission(Prepared);

impl Submission {
    /// Original shared authority ticket, not the firmware handle.
    #[must_use = "correlate the original shared action"]
    pub const fn ticket(self) -> Ticket {
        self.0.ticket
    }

    /// Original firmware selector.
    #[must_use = "retain the exact firmware selector"]
    pub const fn dialog(self) -> Dialog {
        self.0.dialog
    }

    /// Command discriminator.
    #[must_use = "match the corresponding original result"]
    pub const fn operation(self) -> Operation {
        self.0.command.operation()
    }

    pub(crate) const fn binding(&self) -> Binding {
        self.0.binding
    }

    pub(crate) fn encode(self, bytes: &mut [u8]) -> Result<usize, Error> {
        self.0.encode(bytes)
    }

    pub(crate) fn validate_peer(self, peers: &Registry<'_>) -> Result<(), Error> {
        self.0.binding.validate(peers)
    }

    pub(crate) fn validate_services(self, services: &Services) -> Result<(), Error> {
        if !self.0.binding.role.advertised(services, self.0.broadcast) {
            return Err(Error::Unsupported);
        }
        Ok(())
    }
}

/// Actual CE doorbell publication boundary, not the preparation time.
/// All observations stamped at or before this point predate publication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Published {
    pub(crate) ticket: ControlTicket,
    pub(crate) through: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Flight {
    submission: Submission,
    published: Option<Published>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Entry {
    id: Id,
    binding: Binding,
    used: u8,
    flight: Option<Flight>,
}

pub(crate) struct Commit<'a> {
    used: &'a mut u8,
    flight: &'a mut Flight,
}

impl Commit<'_> {
    pub(crate) const fn published(self, published: Published) {
        *self.used |= self.flight.submission.operation().mask();
        self.flight.published = Some(published);
    }
}

/// Caller-owned namespace storage. Retired entries are tombstones until
/// the original firmware producer and ordered ingress are fenced.
#[derive(Clone, Copy, Debug)]
pub struct DialogSlot(Option<Entry>);

impl DialogSlot {
    /// Empty, never-published firmware handle.
    pub const EMPTY: Self = Self(None);
}

/// One original per-radio dialog namespace, with caller-owned storage.
///
/// The separate MAC agreement authority remains authoritative for service
/// availability. The transport independently records published selectors.
#[derive(Debug)]
pub struct Dialogs<S> {
    radio: Radio,
    epoch: NonZeroU64,
    slots: S,
    closed: bool,
}

impl<S: AsRef<[DialogSlot]> + AsMut<[DialogSlot]>> Dialogs<S> {
    /// Establish a fresh original namespace for this radio and authority.
    /// Allocate up to all 255 non-wildcard handles outside IRQ context.
    ///
    /// # Errors
    /// Invalid or nonvirgin storage; returns the original allocation.
    pub fn new(radio: Radio, epoch: NonZeroU64, slots: S) -> Result<Self, (Error, S)> {
        if slots.as_ref().is_empty()
            || slots.as_ref().len() > HANDLES
            || slots.as_ref().iter().any(|slot| slot.0.is_some())
        {
            return Err((Error::Parameter, slots));
        }
        Ok(Self {
            radio,
            epoch,
            slots,
            closed: false,
        })
    }

    /// Original namespace and physical radio.
    #[must_use = "validate the original radio incarnation"]
    pub const fn radio(&self) -> Radio {
        self.radio
    }

    /// Original agreement authority incarnation.
    #[must_use = "bind the original authority incarnation"]
    pub const fn epoch(&self) -> NonZeroU64 {
        self.epoch
    }

    fn entry(&self, submission: &Submission) -> Result<Entry, Error> {
        let entry = self
            .slots
            .as_ref()
            .get(usize::from(submission.dialog().id))
            .and_then(|slot| slot.0)
            .ok_or(Error::Stale)?;
        if entry.flight.is_none_or(|f| f.submission != *submission) {
            return Err(Error::Stale);
        }
        Ok(entry)
    }

    /// Reserve the original shared action in its independent firmware
    /// namespace. A different agreement can never inherit a published
    /// handle, even if the shared authority reuses its storage slot.
    ///
    /// # Errors
    /// Stale authority/association, unsupported operation, exhausted
    /// namespace, repeated unsequenced selector or outstanding action.
    pub fn reserve<A: AsRef<[Slot]> + AsMut<[Slot]>>(
        &mut self,
        authority: &Authority<A>,
        peers: &Registry<'_>,
        services: &Services,
        binding: Binding,
        ticket: Ticket,
        command: Command,
    ) -> Result<Submission, Error> {
        if self.closed
            || ticket.id().epoch() != self.epoch
            || binding.route().spec.vif.radio != self.radio
        {
            return Err(Error::Stale);
        }
        let operation = command.operation();
        // Both deployed WBE14 images' nudge handlers only log and return.
        if matches!(
            operation,
            Operation::Nudge | Operation::Invite | Operation::Remove
        ) {
            return Err(Error::Unsupported);
        }
        let id = ticket.id();
        let existing = self
            .slots
            .as_ref()
            .iter()
            .position(|slot| slot.0.is_some_and(|e| e.id == id));
        let index = match (existing, operation) {
            (Some(index), _) => index,
            (None, Operation::Add) => self
                .slots
                .as_ref()
                .iter()
                .position(|slot| slot.0.is_none())
                .ok_or(Error::Capacity)?,
            (None, _) => return Err(Error::Stale),
        };
        let mut entry = self.slots.as_ref()[index].0.unwrap_or(Entry {
            id,
            binding,
            used: 0,
            flight: None,
        });
        if entry.binding != binding {
            return Err(Error::Stale);
        }
        if entry.flight.is_some() || entry.used & operation.mask() != 0 {
            return Err(Error::Busy);
        }
        let wire_id = u8::try_from(index).map_err(|_| Error::Capacity)?;
        let submission = Submission(Prepared::new(
            authority, peers, services, binding, ticket, wire_id, command,
        )?);
        entry.flight = Some(Flight {
            submission,
            published: None,
        });
        self.slots.as_mut()[index].0 = Some(entry);
        Ok(submission)
    }

    pub(crate) fn validate<A: AsRef<[Slot]> + AsMut<[Slot]>>(
        &self,
        authority: &Authority<A>,
        peers: &Registry<'_>,
        submission: &Submission,
    ) -> Result<(), Error> {
        let entry = self.entry(submission)?;
        if entry.flight.is_some_and(|f| f.published.is_some()) {
            return Err(Error::Busy);
        }
        submission.0.validate(authority, peers)
    }

    /// Retain the original exclusively borrowed entry through the real
    /// doorbell; no copied state or fallible lookup is needed at commit.
    pub(crate) fn authorize<A: AsRef<[Slot]> + AsMut<[Slot]>>(
        &mut self,
        authority: &Authority<A>,
        peers: &Registry<'_>,
        submission: &Submission,
    ) -> Result<Commit<'_>, Error> {
        self.validate(authority, peers, submission)?;
        let entry = self
            .slots
            .as_mut()
            .get_mut(usize::from(submission.dialog().id))
            .and_then(|slot| slot.0.as_mut())
            .ok_or(Error::Stale)?;
        let flight = entry.flight.as_mut().ok_or(Error::Stale)?;
        Ok(Commit {
            used: &mut entry.used,
            flight,
        })
    }

    /// Cancel only an original unpublished operation. The transport
    /// reservation must separately be cancelled if one was mapped.
    /// The stale submission can never subsequently authorize CE.
    ///
    /// # Errors
    /// Published, stale or already retired operation.
    pub fn cancel<A: AsRef<[Slot]> + AsMut<[Slot]>>(
        &mut self,
        authority: &mut Authority<A>,
        submission: &Submission,
    ) -> Result<(), Error> {
        let mut entry = self.entry(submission)?;
        if entry
            .flight
            .is_some_and(|flight| flight.published.is_some())
        {
            return Err(Error::Busy);
        }
        authority
            .complete(submission.ticket(), Completion::NoEffect)
            .map_err(Error::Authority)?;
        entry.flight = None;
        self.slots.as_mut()[usize::from(submission.dialog().id)].0 =
            (entry.used != 0).then_some(entry);
        Ok(())
    }

    fn matched(&self, observation: Observation) -> Option<(Entry, Flight)> {
        if observation.radio != self.radio {
            return None;
        }
        let entry = self
            .slots
            .as_ref()
            .get(usize::from(observation.selector().id))?
            .0?;
        let flight = entry.flight?;
        let published = flight.published?;
        if observation.stamp.boot() != published.ticket.boot()
            || observation.stamp.sequence() <= published.through
            || observation.selector() != flight.submission.dialog()
        {
            return None;
        }
        let operation = flight.submission.operation();
        match observation.record {
            Observed::Ack(ack) if ack.command == operation.command().0 => Some((entry, flight)),
            Observed::Result(event) if event.operation == operation => Some((entry, flight)),
            _ => None,
        }
    }

    /// Match an original observed ACK or candidate result to the exact
    /// published shared ticket. Deferred prepublication events, duplicates
    /// after retirement and different namespaces cannot be promoted.
    #[must_use = "reconcile only the original published action"]
    pub fn candidate(&self, observation: Observation) -> Option<Ticket> {
        self.matched(observation)
            .map(|(_, flight)| flight.submission.ticket())
    }

    /// A timeout is uncertainty, not retirement. Other handles remain
    /// usable and a later original result can still reconcile this action.
    ///
    /// # Errors
    /// Stale or unpublished operation.
    pub fn timeout<A: AsRef<[Slot]> + AsMut<[Slot]>>(
        &self,
        authority: &mut Authority<A>,
        submission: &Submission,
    ) -> Result<(), Error> {
        let entry = self.entry(submission)?;
        if entry.flight.is_none_or(|flight| flight.published.is_none()) {
            return Err(Error::Stale);
        }
        authority
            .complete(submission.ticket(), Completion::Unknown)
            .map_err(Error::Authority)
    }

    /// Retire the original namespace after all device owners have drained.
    ///
    /// The shared authority must already have closed the owned agreements.
    /// No unrelated agreement is closed or retired by this operation. The
    /// namespace cannot be reopened for the same boot.
    ///
    /// # Errors
    /// Foreign producer fence or an owned agreement with admission open.
    pub fn retire_fenced<A: AsRef<[Slot]> + AsMut<[Slot]>>(
        &mut self,
        authority: &mut Authority<A>,
        proof: &DevicesDrained<'_>,
    ) -> Result<(), Error> {
        if authority.epoch() != self.epoch || !proof.quiesced().contains(self.radio.boot) {
            return Err(Error::Stale);
        }
        if self
            .slots
            .as_ref()
            .iter()
            .filter_map(|slot| slot.0.as_ref())
            .any(|entry| authority.view(entry.id).is_some_and(|view| !view.closing))
        {
            return Err(Error::Busy);
        }
        for slot in self.slots.as_mut() {
            if let Some(entry) = slot.0.as_ref()
                && authority.view(entry.id).is_some()
            {
                authority.fenced(entry.id).map_err(Error::Authority)?;
            }
            *slot = DialogSlot::EMPTY;
        }
        self.closed = true;
        Ok(())
    }

    // The transport joins the original result with independently qualified
    // actual negotiation evidence and tracks retained agreements for radio
    // disable admission. A matching raw event is not such evidence.
    pub(crate) fn complete<A: AsRef<[Slot]> + AsMut<[Slot]>>(
        &mut self,
        authority: &mut Authority<A>,
        peers: &Registry<'_>,
        observation: Observation,
        outcome: Completion,
    ) -> Result<(u8, bool), Error> {
        let (mut entry, flight) = self.matched(observation).ok_or(Error::Stale)?;
        let Observed::Result(result) = observation.record else {
            return Err(Error::Action);
        };
        let submission = flight.submission;
        submission.0.complete_fields(
            authority,
            peers,
            self.radio.boot,
            result.fixed(),
            result.parameters.into_iter(),
            outcome,
        )?;
        let retained = authority.view(submission.ticket().id()).is_some();
        let handle = submission.dialog().id;
        if outcome != Completion::Unknown {
            entry.flight = None;
            self.slots.as_mut()[usize::from(handle)].0 = Some(entry);
        }
        Ok((handle, retained))
    }
}
