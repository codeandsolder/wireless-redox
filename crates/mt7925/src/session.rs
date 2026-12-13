// SPDX-License-Identifier: GPL-2.0-only
//! Serialized MCU transaction ownership, event routing and reset admission.

use core::num::NonZeroU64;

use crate::mcu::{self, Command, Response, Sequence};

/// Boot identity supplied by the device owner, including device instance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Epoch {
    /// Unique identity of the bound device instance.
    pub device: NonZeroU64,
    /// Strictly increasing boot generation within that device instance.
    pub generation: NonZeroU64,
}

/// Host admission ticket for one FTM exchange. Not an MCU command,
/// wire token, DMA fence, or proof of autonomous firmware exclusion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FtmTicket {
    epoch: Epoch,
    serial: NonZeroU64,
}

impl FtmTicket {
    /// Match the exact firmware boot and original FTM exchange serial.
    /// The command owner must independently check that this ticket is current.
    #[must_use = "retain the original host reservation identity"]
    pub fn matches(self, epoch: Epoch, serial: NonZeroU64) -> bool {
        self.epoch == epoch && self.serial == serial
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Admission {
    Ordinary,
    Suspended,
    Ftm(FtmTicket),
    Closed,
}

/// Single host command publication gate, serialized by the existing
/// command owner. FTM reservation and HIF suspension cannot overlap.
/// Closing is terminal for this boot; no retained ticket can reopen it.
///
/// This gate excludes new ordinary host commands only. An idle MCU
/// transaction, including a no-reply command, is not a hardware fence.
/// The caller independently excludes outstanding and autonomous firmware
/// producers and holds the RF/management admission boundary.
#[derive(Debug)]
pub struct CommandAdmission {
    epoch: Epoch,
    state: Admission,
    last_ftm: u64,
}

impl CommandAdmission {
    /// Initialize ordinary admission for the original boot.
    #[must_use = "retain one gate under the original command lock"]
    pub const fn new(epoch: Epoch) -> Self {
        Self {
            epoch,
            state: Admission::Ordinary,
            last_ftm: 0,
        }
    }

    /// Whether ordinary host commands can publish.
    #[must_use = "check admission while retaining command serialization"]
    pub const fn ordinary(&self) -> bool {
        matches!(self.state, Admission::Ordinary)
    }

    /// Whether the original HIF suspension owns admission.
    #[must_use = "only the suspended HIF owner may resume"]
    pub const fn suspended(&self) -> bool {
        matches!(self.state, Admission::Suspended)
    }

    /// Transfer ordinary admission to HIF suspension.
    ///
    /// # Errors
    /// An FTM reservation, previous suspension or permanent close.
    pub const fn suspend(&mut self) -> Result<(), Error> {
        if !self.ordinary() {
            return Err(Error::Busy);
        }
        self.state = Admission::Suspended;
        Ok(())
    }

    /// Reopen only an original HIF suspension after its verified recovery.
    ///
    /// # Errors
    /// No suspended admission owner.
    pub const fn resume(&mut self) -> Result<(), Error> {
        if !self.suspended() {
            return Err(Error::WrongTicket);
        }
        self.state = Admission::Ordinary;
        Ok(())
    }

    /// Retain the host command gate before negotiation. The command service
    /// must also check that the original transaction owner is idle under
    /// the same lock. No command is published by this method.
    ///
    /// # Errors
    /// Foreign boot, stale exchange serial or unavailable admission.
    pub fn reserve_ftm(&mut self, epoch: Epoch, serial: NonZeroU64) -> Result<FtmTicket, Error> {
        if epoch != self.epoch {
            return Err(Error::WrongEpoch);
        }
        if !self.ordinary() {
            return Err(Error::Busy);
        }
        if serial.get() <= self.last_ftm {
            return Err(Error::WrongTicket);
        }
        let ticket = FtmTicket { epoch, serial };
        self.last_ftm = serial.get();
        self.state = Admission::Ftm(ticket);
        Ok(ticket)
    }

    /// Whether the exact original FTM exchange still owns host admission.
    #[must_use = "do not progress a foreign or revoked exchange"]
    pub fn ftm_current(&self, ticket: FtmTicket) -> bool {
        self.state == Admission::Ftm(ticket)
    }

    /// Data/management publication uses the same admission owner as MCU
    /// commands. During FTM only the exact ranging ticket may stage or
    /// publish its management frame; HIF suspension and close admit none.
    #[must_use = "check the original admission before staging and doorbell"]
    pub fn tx_allowed(&self, ftm: Option<FtmTicket>) -> bool {
        match ftm {
            Some(ticket) => self.ftm_current(ticket),
            None => self.ordinary(),
        }
    }

    /// Release only after the caller has retired its PHY route, completed
    /// firmware negotiation teardown and fenced its other producers.
    ///
    /// # Errors
    /// Foreign, retired or revoked reservation.
    pub fn release_ftm(&mut self, ticket: FtmTicket) -> Result<(), Error> {
        if !self.ftm_current(ticket) {
            return Err(Error::WrongTicket);
        }
        self.state = Admission::Ordinary;
        Ok(())
    }

    /// Permanently close host publication for this boot, without claiming
    /// completion or retirement of any device-visible work.
    pub const fn close(&mut self) {
        self.state = Admission::Closed;
    }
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
    /// Match the unified result event and its command identifier, then decode status.
    UnifiedResult,
}

impl Reply {
    pub(crate) const fn event_id(self) -> Option<u8> {
        match self {
            Self::Event(id) => Some(id),
            Self::UnifiedResult => Some(1),
            _ => None,
        }
    }

    pub(crate) fn decode(
        self,
        command: Command,
        sequence: mcu::Sequence,
        packet: &[u8],
    ) -> Result<Response<'_>, mcu::Error> {
        let response = command.response(sequence, packet)?;
        if self != Self::UnifiedResult {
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
    /// Unique host transaction serial has been exhausted.
    Exhausted,
    /// Raw firmware scatter cannot reserve a solicited response.
    ScatterReply,
    /// A result policy was requested for a command without a unified ACK.
    ReplyPolicy,
    /// MCU header or response validation failed.
    Wire(mcu::Error),
}

/// Unsolicited event view; unknown identifiers remain available to dispatch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Event<'a> {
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

/// Ingress disposition. Only a matching solicited result retires the owner.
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
        if command == Command::FirmwareScatter && reply != Reply::None {
            return Err(Error::ScatterReply);
        }
        if reply == Reply::UnifiedResult
            && !matches!(command, Command::Unified { id, operation: mcu::Operation::Set } if !matches!(id, 0x07 | 0x0e | 0x32 | 0x46))
        {
            return Err(Error::ReplyPolicy);
        }
        let serial = self.serial.checked_add(1).ok_or(Error::Exhausted)?;
        command
            .encode_header(self.next, payload_len, header)
            .map_err(Error::Wire)?;
        let ticket = Ticket {
            epoch: self.epoch,
            serial,
            sequence: self.next,
        };
        self.serial = serial;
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
            Reply::Expected | Reply::Event(_) | Reply::UnifiedResult => State::Waiting(pending),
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
    pub fn receive<'a>(&mut self, epoch: Epoch, packet: &'a [u8]) -> Result<Ingress<'a>, Error> {
        if epoch != self.epoch {
            return Err(Error::WrongEpoch);
        }
        if self.state == State::Faulted {
            return Err(Error::RecoveryRequired);
        }
        let prefix = packet
            .first_chunk::<40>()
            .ok_or(Error::Wire(mcu::Error::TruncatedResponse))?;
        if prefix[38] & 4 != 0 {
            let header = packet
                .first_chunk::<{ mcu::RX_HEADER_LEN }>()
                .ok_or(Error::Wire(mcu::Error::TruncatedResponse))?;
            return Ok(Ingress::Event(Event {
                id: header[36],
                extended_id: header[40],
                sequence: header[37],
                options: header[38],
                source_destination: header[43],
                payload: &packet[mcu::RX_HEADER_LEN..],
            }));
        }
        let State::Waiting(pending) = self.state else {
            return Ok(Ingress::Unmatched);
        };
        if let Some(id) = pending.reply.event_id()
            && prefix[36] != id
        {
            return Ok(Ingress::Unmatched);
        }
        match pending
            .reply
            .decode(pending.command, pending.ticket.sequence, packet)
        {
            Ok(response) => {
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
