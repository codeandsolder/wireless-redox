// SPDX-License-Identifier: GPL-2.0-only
//! Serialized MCU transaction ownership, event routing and reset admission.

use core::num::NonZeroU64;

use crate::{
    hif,
    mcu::{self, Command, Response, Sequence},
    pci::RingKind,
};

/// Boot identity supplied by the device owner, including device instance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Epoch {
    /// Unique identity of the bound device instance.
    pub device: NonZeroU64,
    /// Strictly increasing boot generation within that device instance.
    pub generation: NonZeroU64,
}

/// Unique host-side transaction identity. Never encoded into the wire frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ticket {
    epoch: Epoch,
    serial: u64,
    sequence: Sequence,
}

impl Ticket {
    /// Wire sequence carried by this host transaction ticket.
    #[must_use = "the sequence identifies the MCU request"]
    pub const fn sequence(self) -> Sequence {
        self.sequence
    }
}

/// The command-specific caller knows whether the firmware sends a reply;
/// this is not equivalent to the unified descriptor ACK bit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reply {
    /// Publication itself retires the host command reservation.
    None,
    /// Wait for a matching solicited response before retiring the reservation.
    Expected,
    /// Match a command-specific firmware event identifier as well as sequence.
    Event(u8),
    /// Retain the command until a qualified sequence-echoing unified
    /// unsolicited result is accepted on the dedicated MCU RX stream.
    UnsolicitedMcuEvent(u8),
    /// Match the unified result event and its command identifier, then decode status.
    UnifiedResult,
    /// Unified command result on the ordered MCU receive stream.
    UnifiedMcuResult,
    /// Address-bound register query on the ordered MCU receive stream.
    Registers,
}

impl Reply {
    pub(crate) const fn event_id(self) -> Option<u8> {
        match self {
            Self::Event(id) => Some(id),
            Self::Registers => Some(mcu::RegisterQuery::EVENT),
            Self::UnifiedResult | Self::UnifiedMcuResult => Some(1),
            _ => None,
        }
    }

    pub(crate) fn decode<'a>(
        self,
        command: Command,
        sequence: mcu::Sequence,
        packet: &'a [u8],
        request: &[u8],
    ) -> Result<Response<'a>, mcu::Error> {
        let response = command.response(sequence, packet)?;
        if self == Self::Registers {
            let Response::Data(payload) = response else {
                return Err(mcu::Error::WrongCommand);
            };
            mcu::RegisterQuery::parse(request)?.decode(payload)?;
            return Ok(response);
        }
        if !matches!(self, Self::UnifiedResult | Self::UnifiedMcuResult) {
            return Ok(response);
        }
        let Command::Unified { id, .. } = command else {
            return Err(mcu::Error::WrongCommand);
        };
        match response {
            Response::Status(_) => Ok(response),
            Response::Data(payload) => mcu::unified_result(id, payload),
            Response::PatchStatus(_) => Err(mcu::Error::WrongCommand),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Pending {
    ticket: Ticket,
    command: Command,
    reply: Reply,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum State {
    Idle,
    Prepared(Pending),
    Waiting(Pending),
    Faulted,
}

/// Failure to reserve, publish, retire or receive a transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// A command reservation or response waiter is already active.
    Busy,
    /// A previous ambiguous transaction requires a fenced restart.
    RecoveryRequired,
    /// Ticket does not identify the active transaction.
    WrongTicket,
    /// Device generation does not match the required epoch.
    WrongEpoch,
    /// A frame arrived from a ring outside its receive contract.
    WrongRing,
    /// Unique host transaction serial has been exhausted.
    Exhausted,
    /// Raw firmware scatter cannot reserve a solicited response.
    ScatterReply,
    /// The command and its completion policy or extent do not match.
    ReplyPolicy,
    /// No native runtime owner exists for this command namespace.
    UnsupportedCommand,
    /// MCU header or response validation failed.
    Wire(mcu::Error),
}

/// Unsolicited event view; unknown identifiers remain available to dispatch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Event<'a> {
    /// Physical receive stream, independent of the wire event identity.
    pub ring: RingKind,
    /// Primary firmware event identifier.
    pub id: u8,
    /// Extended firmware event identifier.
    pub extended_id: u8,
    /// Raw wire sequence carried by the event descriptor.
    pub sequence: u8,
    /// Raw receive option bits, including the unsolicited indication.
    pub options: u8,
    /// Source/destination selector from the receive descriptor.
    pub source_destination: u8,
    /// Borrowed event body following the normal receive header.
    pub payload: &'a [u8],
}

impl Event<'_> {
    /// Whether this event belongs to the unified unsolicited namespace.
    #[must_use = "select the original event namespace"]
    pub const fn unified(self) -> bool {
        self.options & 6 == 6
    }

    /// Whether this event belongs to the legacy unsolicited namespace.
    #[must_use = "select the original event namespace"]
    pub const fn legacy(self) -> bool {
        self.options & 6 == 4
    }
}

/// Ingress disposition. A solicited result can retire its reservation here;
/// a dedicated unsolicited waiter validates and completes its own ticket.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ingress<'a> {
    /// Unsolicited event to dispatch without retiring a command.
    Event(Event<'a>),
    /// Valid packet unrelated to the outstanding request.
    Unmatched,
    /// Solicited response matched and its reservation was retired.
    Completed {
        /// Exact host ticket whose response was accepted.
        ticket: Ticket,
        /// Decoded response borrowing the received packet where applicable.
        response: Response<'a>,
    },
}

/// Device-epoch MCU owner.
///
/// The kernel adapter must serialize operations and
/// DMA publication, fence old RX on reset, and propagate the RX epoch.
/// The firmware wire sequence is only four bits: it cannot authenticate
/// arbitrarily delayed duplicates after a successful sequence wrap.
#[derive(Debug)]
pub struct Session {
    epoch: Epoch,
    serial: u64,
    next: Sequence,
    state: State,
}

impl Session {
    /// The epoch of this serialized device session.
    #[must_use = "match the RX and boot device generation"]
    pub const fn epoch(&self) -> Epoch {
        self.epoch
    }

    /// Whether a new command can be reserved without recovery.
    #[must_use = "do not negotiate firmware ownership while a command is active"]
    pub const fn is_idle(&self) -> bool {
        matches!(self.state, State::Idle)
    }

    /// A transport-wide fault invalidates even an otherwise idle session.
    pub const fn invalidate(&mut self) {
        self.state = State::Faulted;
    }

    /// Initialize an idle session for the supplied device epoch.
    #[must_use = "retain a single owner per live device epoch"]
    pub const fn new(epoch: Epoch) -> Self {
        Self {
            epoch,
            serial: 0,
            next: Sequence::FIRST,
            state: State::Idle,
        }
    }

    pub(crate) fn next_ticket(&self) -> Option<Ticket> {
        if !self.is_idle() {
            return None;
        }
        Some(Ticket {
            epoch: self.epoch,
            serial: self.serial.checked_add(1)?,
            sequence: self.next,
        })
    }

    /// Reserve a command and encode its header before DMA publication.
    ///
    /// # Errors
    /// An owner is already active, recovery is required, the frame is invalid,
    /// or the unique transaction counter has been exhausted.
    pub fn prepare(
        &mut self,
        command: Command,
        reply: Reply,
        payload_len: usize,
        header: &mut [u8],
    ) -> Result<Ticket, Error> {
        match self.state {
            State::Idle => {}
            State::Faulted => return Err(Error::RecoveryRequired),
            _ => return Err(Error::Busy),
        }
        // Generic requests must not configure an unowned RX producer:
        // WoW packet retention or the programmable RX-to-TX interpreter.
        if hif::requires_rx_owner(command) {
            return Err(Error::UnsupportedCommand);
        }
        if command == Command::FirmwareScatter && reply != Reply::None {
            return Err(Error::ScatterReply);
        }
        if matches!(reply, Reply::UnsolicitedMcuEvent(_))
            && !matches!(command, Command::Unified { .. })
        {
            return Err(Error::ReplyPolicy);
        }
        // HIF BASIC retries the entire original command after allocation
        // failure. A multi-TLV command can therefore publish multiple
        // results; reserve CID 7 for the exact typed single-TLV exchange.
        if hif::is_command(command)
            && (command != hif::COMMAND
                || reply != Reply::UnsolicitedMcuEvent(hif::EVENT)
                || payload_len != hif::REQUEST_LEN)
        {
            return Err(Error::ReplyPolicy);
        }
        if matches!(reply, Reply::UnifiedResult | Reply::UnifiedMcuResult)
            && !matches!(command, Command::Unified { id, operation: mcu::Operation::Set } if !matches!(id, 0x0e | 0x32 | 0x46))
        {
            return Err(Error::ReplyPolicy);
        }
        if (reply == Reply::Registers) != (command == mcu::RegisterQuery::COMMAND)
            || reply == Reply::Registers && !mcu::RegisterQuery::valid_len(payload_len)
        {
            return Err(Error::ReplyPolicy);
        }
        let ticket = self.next_ticket().ok_or(Error::Exhausted)?;
        command
            .encode_header(ticket.sequence, payload_len, header)
            .map_err(Error::Wire)?;
        self.serial = ticket.serial;
        self.next = self.next.next();
        self.state = State::Prepared(Pending {
            ticket,
            command,
            reply,
        });
        Ok(ticket)
    }

    /// Commit a successfully published DMA command under the ingress lock.
    ///
    /// # Errors
    /// The ticket does not own the prepared reservation.
    pub fn published(&mut self, ticket: Ticket) -> Result<(), Error> {
        let pending = self.prepared(ticket)?;
        self.state = match pending.reply {
            Reply::None => State::Idle,
            Reply::Expected
            | Reply::Event(_)
            | Reply::UnsolicitedMcuEvent(_)
            | Reply::UnifiedResult
            | Reply::UnifiedMcuResult
            | Reply::Registers => State::Waiting(pending),
        };
        Ok(())
    }

    /// Cancel only when the DMA producer has not been made visible.
    ///
    /// # Errors
    /// The ticket does not own the prepared reservation.
    pub fn cancel_unpublished(&mut self, ticket: Ticket) -> Result<(), Error> {
        self.prepared(ticket)?;
        self.state = State::Idle;
        Ok(())
    }

    fn prepared(&self, ticket: Ticket) -> Result<Pending, Error> {
        match self.state {
            State::Prepared(pending) if pending.ticket == ticket => Ok(pending),
            _ => Err(Error::WrongTicket),
        }
    }

    /// An ambiguous publication or a response timeout requires a reset fence.
    ///
    /// # Errors
    /// The ticket is no longer the current prepared or waiting owner.
    pub fn fail(&mut self, ticket: Ticket) -> Result<(), Error> {
        match self.state {
            State::Prepared(pending) | State::Waiting(pending) if pending.ticket == ticket => {
                self.state = State::Faulted;
                Ok(())
            }
            _ => Err(Error::WrongTicket),
        }
    }

    // Match the exact waiting reservation. The transport separately checks
    // its original publication boundary and validates the event payload.
    pub(crate) fn matches_event(&self, ticket: Ticket, event: Event<'_>) -> bool {
        matches!(self.state, State::Waiting(pending)
            if pending.ticket == ticket
                && pending.reply == Reply::UnsolicitedMcuEvent(event.id))
            && event.ring == RingKind::RxMcu
            && event.unified()
            && event.sequence == ticket.sequence().get()
    }

    // Only the transport that accepted the original event may complete it.
    pub(crate) fn complete_event(&mut self, ticket: Ticket) -> Result<(), Error> {
        if !matches!(self.state, State::Waiting(pending)
            if pending.ticket == ticket
                && matches!(pending.reply, Reply::UnsolicitedMcuEvent(_)))
        {
            return Err(Error::WrongTicket);
        }
        self.state = State::Idle;
        Ok(())
    }

    /// Complete device recovery after old DMA, firmware and queued events
    /// have been fenced. The adapter supplies a strictly newer epoch.
    ///
    /// # Errors
    /// The epoch is unrelated or not newer.
    pub fn restart_after_fence(&mut self, epoch: Epoch) -> Result<(), Error> {
        if epoch.device != self.epoch.device || epoch.generation <= self.epoch.generation {
            return Err(Error::WrongEpoch);
        }
        *self = Self::new(epoch);
        Ok(())
    }

    /// Route an RX packet. Unsolicited events never retire a waiting command.
    /// The short patch result is solicited only, and has no complete RX header.
    ///
    /// # Errors
    /// Wrong device epoch or malformed packet; a faulted owner rejects ingress.
    pub fn receive<'a>(
        &mut self,
        epoch: Epoch,
        ring: RingKind,
        packet: &'a [u8],
    ) -> Result<Ingress<'a>, Error> {
        self.receive_with_admission(epoch, ring, packet, true, &[])
    }

    /// The original receive owner can exclude an already queued solicited
    /// record without discarding unrelated unsolicited observations.
    pub(crate) fn receive_with_admission<'a>(
        &mut self,
        epoch: Epoch,
        ring: RingKind,
        packet: &'a [u8],
        accept_solicited: bool,
        request: &[u8],
    ) -> Result<Ingress<'a>, Error> {
        if epoch != self.epoch {
            return Err(Error::WrongEpoch);
        }
        if self.state == State::Faulted {
            return Err(Error::RecoveryRequired);
        }
        if ring.is_tx() {
            return Err(Error::WrongRing);
        }
        let prefix = packet
            .first_chunk::<40>()
            .ok_or(Error::Wire(mcu::Error::TruncatedResponse))?;
        if prefix[38] & 4 != 0 {
            let header = packet
                .first_chunk::<{ mcu::RX_HEADER_LEN }>()
                .ok_or(Error::Wire(mcu::Error::TruncatedResponse))?;
            return Ok(Ingress::Event(Event {
                ring,
                id: header[36],
                extended_id: header[40],
                sequence: header[37],
                options: header[38],
                source_destination: header[43],
                payload: &packet[mcu::RX_HEADER_LEN..],
            }));
        }
        if !accept_solicited {
            return Ok(Ingress::Unmatched);
        }
        let State::Waiting(pending) = self.state else {
            return Ok(Ingress::Unmatched);
        };
        // A solicited frame, even with the same sequence and numeric ID,
        // cannot release an unsolicited completion reservation.
        if matches!(pending.reply, Reply::UnsolicitedMcuEvent(_)) {
            return Ok(Ingress::Unmatched);
        }
        if let Some(id) = pending.reply.event_id()
            && prefix[36] != id
        {
            return Ok(Ingress::Unmatched);
        }
        match pending
            .reply
            .decode(pending.command, pending.ticket.sequence, packet, request)
        {
            Ok(response) => {
                if matches!(pending.reply, Reply::UnifiedMcuResult | Reply::Registers)
                    && ring != RingKind::RxMcu
                {
                    return Err(Error::WrongRing);
                }
                self.state = State::Idle;
                Ok(Ingress::Completed {
                    ticket: pending.ticket,
                    response,
                })
            }
            Err(mcu::Error::WrongSequence | mcu::Error::WrongCommand) => Ok(Ingress::Unmatched),
            Err(error) => Err(Error::Wire(error)),
        }
    }
}
