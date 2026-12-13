// SPDX-License-Identifier: GPL-2.0-only
//! Serialized MCU session binding for the command and firmware DMA rings.
//!
//! The platform link owns actual DMA mappings and wait queues. This adapter
//! supplies command framing, publication classification, response routing,
//! event delivery, deadline handling and firmware ring fencing.

use crate::{
    firmware::Transport,
    hif,
    mcu::{self, Command, Response},
    mcu_rx::{Boundary, Origin},
    pci::RingKind,
    session::{self, Epoch, Event, Ingress, Reply, Session, Ticket},
};

/// Time budget used by the MT7925 `PCIe` MCU message path.
pub const MCU_TIMEOUT_MS: u64 = 3000;

/// Publication failure classified by whether DMA may have seen the request.
#[derive(Debug, Eq, PartialEq)]
pub enum Publication<E> {
    /// The producer definitely did not expose the new descriptors.
    Unpublished(E),
    /// The request may be device-visible and must survive until recovery.
    Ambiguous(E),
}

/// Extent and original mailbox admission of a complete received MCU frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Received {
    /// Original serialized admission, including physical stream and time.
    pub origin: Origin,
    /// Actual byte count copied to the caller-provided receive storage.
    pub len: usize,
}

/// The original raw event paired with its retained ingress receipt.
/// A borrowed receipt avoids enlarging each deferred callback's stack frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Observation<'a> {
    origin: &'a Origin,
    event: Event<'a>,
}

impl<'a> Observation<'a> {
    /// Raw event view in its original physical stream.
    #[must_use = "retain the original firmware event"]
    pub const fn event(self) -> Event<'a> {
        self.event
    }

    /// Original mailbox receipt, not a new sample at callback time.
    #[must_use = "retain the physical receive origin"]
    pub const fn origin(self) -> &'a Origin {
        self.origin
    }
}

/// A matched solicited response before its original RX descriptor is
/// discarded. The transaction and origin are supplied by the serialized
/// session and mailbox, not reconstructed from the wire sequence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Solicited<'a> {
    ticket: Ticket,
    origin: &'a Origin,
    packet: &'a [u8],
}

impl<'a> Solicited<'a> {
    /// Original host transaction, not just its four-bit wire sequence.
    #[must_use = "retain original transaction identity"]
    pub const fn ticket(self) -> Ticket {
        self.ticket
    }

    /// Original admission of this response on its actual physical ring.
    #[must_use = "retain original physical receive admission"]
    pub const fn origin(self) -> &'a Origin {
        self.origin
    }

    /// Entire original frame, including RX descriptor and firmware header.
    #[must_use = "inspect the complete original response frame"]
    pub const fn packet(self) -> &'a [u8] {
        self.packet
    }
}

/// Session routing result carrying original event admission metadata.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Routed<'a> {
    /// Original unsolicited event and host admission.
    Event(Observation<'a>),
    /// Valid frame unrelated to the current transaction.
    Unmatched,
    /// Original solicited response matched the session owner.
    Completed {
        /// Matched original transaction.
        ticket: Ticket,
        /// Decoded response.
        response: Response<'a>,
    },
}

impl Received {
    /// Decode exactly the received extent under the original epoch and
    /// physical stream, pairing an unsolicited event with its admission.
    ///
    /// # Errors
    /// Invalid extent, malformed frame or invalid session routing.
    pub fn route<'a>(
        &'a self,
        session: &mut Session,
        scratch: &'a [u8],
    ) -> Result<Routed<'a>, session::Error> {
        self.route_with_admission(session, scratch, true, &[])
    }

    /// Deliver one already-dequeued record through the original idle
    /// command consumer, without reserving or publishing an MCU request.
    /// A lost or invalid record invalidates the session even when no
    /// synchronous command was outstanding.
    ///
    /// # Errors
    /// Non-idle session, invalid frame/epoch, or failed event delivery.
    pub fn dispatch_idle<E>(
        &self,
        session: &mut Session,
        scratch: &[u8],
        dispatch: impl FnOnce(Observation<'_>) -> Result<(), E>,
    ) -> Result<(), Error<E>> {
        let result = (|| {
            if !session.is_idle() {
                return Err(Error::Session(session::Error::Busy));
            }
            match self.route(session, scratch).map_err(Error::Session)? {
                Routed::Event(observation) => dispatch(observation).map_err(Error::Event),
                Routed::Unmatched => Ok(()),
                Routed::Completed { .. } => Err(Error::UnexpectedTicket),
            }
        })();
        if result.is_err() {
            session.invalidate();
        }
        result
    }

    fn route_with_admission<'a>(
        &'a self,
        session: &mut Session,
        scratch: &'a [u8],
        accept_solicited: bool,
        request: &[u8],
    ) -> Result<Routed<'a>, session::Error> {
        let packet = scratch
            .get(..self.len)
            .ok_or(session::Error::Wire(mcu::Error::TruncatedResponse))?;
        Ok(
            match session.receive_with_admission(
                self.origin.epoch(),
                self.origin.ring(),
                packet,
                accept_solicited,
                request,
            )? {
                Ingress::Event(event) => Routed::Event(Observation {
                    origin: &self.origin,
                    event,
                }),
                Ingress::Unmatched => Routed::Unmatched,
                Ingress::Completed { ticket, response } => Routed::Completed { ticket, response },
            },
        )
    }
}

/// Platform-specific DMA and RX wait-queue adapter.
///
/// Publication must retain or copy all bytes before returning. A successful
/// result means the producer is visible, not that DMA has consumed the data.
/// The caller serializes the session with ingress and the ring producer.
/// Only one command waiter may consume MCU responses; unsolicited events
/// received during a wait are delivered via the event callback.
pub trait Link {
    /// Platform ring, queue, wait, or event operation failure.
    type Error;

    /// Publish on the specified physical TX ring and return the mailbox
    /// boundary sampled under the same lock as the producer update.
    ///
    /// # Errors
    /// Distinguish a known-unpublished request from an uncertain doorbell.
    fn publish(
        &mut self,
        ring: RingKind,
        header: &[u8],
        payload: &[u8],
    ) -> Result<Boundary, Publication<Self::Error>>;

    /// Monotonic milliseconds in the same time domain as receive deadlines.
    fn now_ms(&self) -> u64;

    /// Copy the next queued MCU RX frame into caller-owned storage.
    /// Return None only when the absolute deadline is reached. The reported
    /// length is the actual frame length, never a silently truncated packet.
    ///
    /// # Errors
    /// RX queue, buffer or wait failure.
    fn receive(
        &mut self,
        scratch: &mut [u8],
        deadline_ms: u64,
    ) -> Result<Option<Received>, Self::Error>;

    /// Deliver an unsolicited event to the native event dispatcher.
    ///
    /// # Errors
    /// The event could not be accepted.
    fn event(&mut self, event: Observation<'_>) -> Result<(), Self::Error>;

    /// Wait for all previously published firmware scatter descriptors to be
    /// consumed and reclaim their DMA mappings.
    ///
    /// # Errors
    /// Deadline or ring failure.
    fn flush_firmware(&mut self, deadline_ms: u64) -> Result<(), Self::Error>;
}

/// One-shot invocation of the actual staged hardware publication.
///
/// The
/// admission callback may hold its original shared lock across `commit()`,
/// but receives neither DMA owners nor the subsequent firmware waiter.
pub struct Doorbell<'a> {
    action: Option<&'a mut dyn FnMut()>,
}

impl core::fmt::Debug for Doorbell<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Doorbell")
            .field("pending", &self.action.is_some())
            .finish()
    }
}

impl<'a> Doorbell<'a> {
    pub(crate) fn new(action: &'a mut dyn FnMut()) -> Self {
        Self {
            action: Some(action),
        }
    }

    /// Publish once under the original admission lock. A second invocation
    /// does nothing. The link retains the exact backend result independently
    /// of the caller's admission result.
    pub fn commit(&mut self) {
        if let Some(action) = self.action.take() {
            action();
        }
    }

    /// Compose an independent final precondition with an outer admission
    /// lock. Evaluate the precondition *inside* the caller's commit scope,
    /// not before it waits for that lock. Never publish if it has expired.
    ///
    /// # Errors
    /// The precondition or the outer admission callback rejected entry.
    pub fn with_precondition<E>(
        &mut self,
        check: impl FnOnce() -> Result<(), E>,
        gate: impl FnOnce(&mut Doorbell<'_>) -> Result<(), E>,
    ) -> Result<(), E> {
        let mut check = Some(check);
        let mut checked = Ok(());
        let mut action = || {
            if let Some(check) = check.take() {
                checked = check();
                if checked.is_ok() {
                    self.commit();
                }
            }
        };
        let admitted = gate(&mut Doorbell::new(&mut action));
        checked.and(admitted)
    }
}

/// Physical link with a staged, guarded producer boundary.
///
/// The link stages before taking the shared
/// admission lock. Implementations invoke the gate at the actual producer
/// boundary, after mapping, space waits and descriptor construction.
pub trait GuardedLink: Link {
    /// Publish with the original admission serialized through the doorbell.
    /// No response or ring-space wait may run inside the gate.
    ///
    /// # Errors
    /// Exact prepublication rejection or possible hardware visibility.
    fn publish_guarded(
        &mut self,
        ring: RingKind,
        header: &[u8],
        payload: &[u8],
        gate: impl FnOnce(&mut Doorbell<'_>) -> Result<(), Self::Error>,
    ) -> Result<Boundary, Publication<Self::Error>>;
}

/// Failure of serialized MCU command transport.
#[derive(Debug, Eq, PartialEq)]
pub enum Error<E> {
    /// Session reservation, publication, or ingress validation failed.
    Session(session::Error),
    /// MCU response framing failed.
    Wire(mcu::Error),
    /// DMA publication failed with the recorded visibility classification.
    Publication(Publication<E>),
    /// Receive queue or wait operation failed.
    Receive(E),
    /// Unsolicited event dispatch failed.
    Event(E),
    /// Firmware download ring consumption could not be fenced.
    Flush(E),
    /// Matching response was not received before the absolute deadline.
    Timeout,
    /// Reported receive extent exceeds caller-owned scratch storage.
    FrameExtent,
    /// Completed host ticket differs from the transaction being awaited.
    UnexpectedTicket,
    /// Absolute timeout cannot be represented.
    ClockOverflow,
    /// Requested response policy conflicts with the command.
    InvalidCommand,
    /// A receive boundary belongs to another epoch or clock.
    InvalidBoundary,
}

/// Failure of a command completed by an unsolicited event.
#[derive(Debug, Eq, PartialEq)]
pub enum EventFailure<E, V> {
    /// Publication, receive, timeout or unrelated event delivery failed.
    Transport(Error<E>),
    /// The expected event was received but its contents were rejected.
    Rejected(V),
}

/// Failure of a solicited command with a command-specific raw validator.
#[derive(Debug, Eq, PartialEq)]
pub enum CheckedFailure<E, V> {
    /// Publication, receive, routing or admission failed.
    Transport(Error<E>),
    /// Matching raw response failed the command-specific validator.
    Rejected(V),
}

/// Synchronous adapter implementing the firmware loader's transport contract.
/// The RX scratch buffer belongs to the caller, not to the firmware image.
#[derive(Debug)]
pub struct SessionTransport<'a, L> {
    session: &'a mut Session,
    link: &'a mut L,
    scratch: &'a mut [u8],
}

impl<'a, L: Link> SessionTransport<'a, L> {
    /// Borrow the persistent session, platform link, and receive scratch.
    #[must_use = "retain the existing MCU session across commands"]
    pub const fn new(session: &'a mut Session, link: &'a mut L, scratch: &'a mut [u8]) -> Self {
        Self {
            session,
            link,
            scratch,
        }
    }

    /// Return the device epoch shared with the boot owner.
    #[must_use = "bind boot to the matching device epoch"]
    pub const fn epoch(&self) -> Epoch {
        self.session.epoch()
    }

    /// Whether the persistent session is ready to reserve a command.
    #[must_use = "ensure the session is idle before changing device ownership"]
    pub const fn is_idle(&self) -> bool {
        self.session.is_idle()
    }

    pub(crate) fn next_ticket(&self) -> Option<Ticket> {
        self.session.next_ticket()
    }

    pub(crate) fn now_ms(&self) -> u64 {
        self.link.now_ms()
    }

    pub(crate) const fn invalidate(&mut self) {
        self.session.invalidate();
    }

    fn deadline(&self) -> Result<u64, Error<L::Error>> {
        self.link
            .now_ms()
            .checked_add(MCU_TIMEOUT_MS)
            .ok_or(Error::ClockOverflow)
    }

    fn publish_using(
        &mut self,
        command: Command,
        reply: Reply,
        payload: &[u8],
        publish: impl FnOnce(&mut L, RingKind, &[u8], &[u8]) -> Result<Boundary, Publication<L::Error>>,
    ) -> Result<(Ticket, Boundary), Error<L::Error>> {
        if reply == Reply::Registers {
            mcu::RegisterQuery::parse(payload).map_err(Error::Wire)?;
        }
        let mut header = [0; mcu::LEGACY_HEADER_LEN];
        let ticket = self
            .session
            .prepare(command, reply, payload.len(), &mut header)
            .map_err(Error::Session)?;
        let ring = if command == Command::FirmwareScatter {
            RingKind::TxFirmware
        } else {
            RingKind::TxMcu
        };
        let boundary = match publish(self.link, ring, &header[..command.header_len()], payload) {
            Ok(boundary) => {
                self.session.published(ticket).map_err(Error::Session)?;
                boundary
            }
            Err(error) => {
                match &error {
                    Publication::Unpublished(_) => self.session.cancel_unpublished(ticket),
                    Publication::Ambiguous(_) => self.session.fail(ticket),
                }
                .map_err(Error::Session)?;
                return Err(Error::Publication(error));
            }
        };
        if boundary.epoch() != self.session.epoch() {
            self.session.invalidate();
            return Err(Error::InvalidBoundary);
        }
        Ok((ticket, boundary))
    }

    /// Publish a command that has no solicited response.
    ///
    /// # Errors
    /// The command reservation or publication failed.
    pub fn send(&mut self, command: Command, payload: &[u8]) -> Result<(), Error<L::Error>> {
        self.publish_using(command, Reply::None, payload, L::publish)?;
        Ok(())
    }

    /// Wait for a matching response, retaining the original absolute deadline
    /// across unrelated packets and unsolicited events.
    ///
    /// # Errors
    /// Publication, protocol decoding, timeout, RX or event dispatch failed.
    pub fn transact(
        &mut self,
        command: Command,
        reply: Reply,
        payload: &[u8],
    ) -> Result<Response<'_>, Error<L::Error>> {
        self.transact_using(command, reply, payload, L::publish)
    }

    /// Read a complete register batch through firmware, matching every
    /// address on the MCU receive ring before releasing the reservation.
    ///
    /// # Errors
    /// Publication, timeout, response validation or transport failure.
    pub fn read_registers(
        &mut self,
        query: mcu::RegisterQuery<'_>,
    ) -> Result<mcu::RegisterValues<'_>, Error<L::Error>> {
        let response = self.transact(
            mcu::RegisterQuery::COMMAND,
            Reply::Registers,
            query.request(),
        )?;
        let Response::Data(payload) = response else {
            return Err(Error::Wire(mcu::Error::WrongCommand));
        };
        query.decode(payload).map_err(Error::Wire)
    }

    /// Stage the command, execute its actual producer update under the
    /// original admission lock, then wait for the firmware outside that lock.
    ///
    /// # Errors
    /// Shared admission refused, publication failed, or actual firmware
    /// response/transport failed. A definitely unpublished rejection keeps
    /// the original session usable.
    pub fn transact_guarded(
        &mut self,
        command: Command,
        reply: Reply,
        payload: &[u8],
        gate: impl FnOnce(&mut Doorbell<'_>) -> Result<(), L::Error>,
    ) -> Result<Response<'_>, Error<L::Error>>
    where
        L: GuardedLink,
    {
        self.transact_using(command, reply, payload, |link, ring, header, payload| {
            link.publish_guarded(ring, header, payload, gate)
        })
    }

    fn transact_using(
        &mut self,
        command: Command,
        reply: Reply,
        payload: &[u8],
        publish: impl FnOnce(&mut L, RingKind, &[u8], &[u8]) -> Result<Boundary, Publication<L::Error>>,
    ) -> Result<Response<'_>, Error<L::Error>> {
        let (ticket, frame) = self.exchange_using(command, reply, payload, publish)?;
        reply
            .decode(
                command,
                ticket.sequence(),
                &self.scratch[..frame.len],
                payload,
            )
            .map_err(Error::Wire)
    }

    /// Run a command and validate its complete matched solicited response.
    ///
    /// The link samples the mailbox boundary at actual publication.
    /// Queued solicited responses at or below
    /// the boundary cannot complete this transaction; unsolicited events
    /// still reach their original dispatcher. The caller must separately
    /// exclude old firmware producers across wire-sequence reuse: the
    /// boundary only proves host admission order, not device causality.
    ///
    /// # Errors
    /// Invalid boundary, publication, timeout, RX, dispatch or validation
    /// failure. A rejected matched response invalidates the session.
    pub fn transact_checked<T, V>(
        &mut self,
        command: Command,
        reply: Reply,
        payload: &[u8],
        validate: impl FnOnce(Solicited<'_>) -> Result<T, V>,
    ) -> Result<T, CheckedFailure<L::Error, V>> {
        let (ticket, frame) = self
            .exchange_using(command, reply, payload, L::publish)
            .map_err(CheckedFailure::Transport)?;
        let result = validate(Solicited {
            ticket,
            origin: &frame.origin,
            packet: &self.scratch[..frame.len],
        });
        if result.is_err() {
            self.session.invalidate();
        }
        result.map_err(CheckedFailure::Rejected)
    }

    fn exchange_using(
        &mut self,
        command: Command,
        reply: Reply,
        payload: &[u8],
        publish: impl FnOnce(&mut L, RingKind, &[u8], &[u8]) -> Result<Boundary, Publication<L::Error>>,
    ) -> Result<(Ticket, Received), Error<L::Error>> {
        if command == Command::FirmwareScatter
            || matches!(reply, Reply::None | Reply::UnsolicitedMcuEvent(_))
        {
            return Err(Error::InvalidCommand);
        }
        let deadline = self.deadline()?;
        let (ticket, boundary) = self.publish_using(command, reply, payload, publish)?;
        match self.wait(ticket, deadline, boundary, payload) {
            Ok(frame) => Ok((ticket, frame)),
            Err(error) => {
                self.session.invalidate();
                Err(error)
            }
        }
    }

    /// Publish a unified command and retain its original reservation until
    /// its dedicated sequence-echoing unsolicited event is qualified on the
    /// ordered MCU receive stream. Other events are dispatched normally.
    /// HIF BASIC is reserved for its typed power owner. The caller must
    /// still fence earlier instances before reusing a wire sequence.
    ///
    /// # Errors
    /// Publication, timeout, malformed receive, dispatch or validation failure.
    /// After publication any failure invalidates the session.
    pub fn send_and_wait_unified_mcu_event<T, V>(
        &mut self,
        command: Command,
        payload: &[u8],
        event_id: u8,
        validate: impl FnOnce(Observation<'_>) -> Result<T, V>,
    ) -> Result<T, EventFailure<L::Error, V>> {
        if hif::is_command(command) || !matches!(command, Command::Unified { .. }) {
            return Err(EventFailure::Transport(Error::InvalidCommand));
        }
        self.exchange_event(command, payload, event_id, validate)
            .map(|(_, value)| value)
    }

    // The sole transport entry to CID 7. Build exactly one BASIC TLV;
    // never allow an arbitrary payload or a different result policy.
    pub(crate) fn hif_basic(
        &mut self,
        interface: hif::Interface,
        suspend: bool,
    ) -> Result<(Ticket, Origin), EventFailure<L::Error, hif::Error>> {
        self.exchange_event(
            hif::COMMAND,
            &hif::request(interface, suspend),
            hif::EVENT,
            |event| {
                hif::decode(event.event().payload)?.confirm(interface, suspend)?;
                Ok(*event.origin())
            },
        )
    }

    fn exchange_event<T, V>(
        &mut self,
        command: Command,
        payload: &[u8],
        event_id: u8,
        validate: impl FnOnce(Observation<'_>) -> Result<T, V>,
    ) -> Result<(Ticket, T), EventFailure<L::Error, V>> {
        let deadline = self.deadline().map_err(EventFailure::Transport)?;
        let (ticket, boundary) = self
            .publish_using(
                command,
                Reply::UnsolicitedMcuEvent(event_id),
                payload,
                L::publish,
            )
            .map_err(EventFailure::Transport)?;
        let result = self
            .wait_event(ticket, deadline, boundary, validate)
            .and_then(|value| {
                self.session
                    .complete_event(ticket)
                    .map_err(|error| EventFailure::Transport(Error::Session(error)))?;
                Ok((ticket, value))
            });
        if result.is_err() {
            self.session.invalidate();
        }
        result
    }

    fn wait_event<T, V>(
        &mut self,
        ticket: Ticket,
        deadline: u64,
        boundary: Boundary,
        validate: impl FnOnce(Observation<'_>) -> Result<T, V>,
    ) -> Result<T, EventFailure<L::Error, V>> {
        loop {
            let frame = self
                .receive_frame(deadline)
                .map_err(EventFailure::Transport)?;
            if boundary.clock() != frame.origin.stamp().clock {
                return Err(EventFailure::Transport(Error::InvalidBoundary));
            }
            match frame
                .route(self.session, self.scratch)
                .map_err(|error| EventFailure::Transport(Error::Session(error)))?
            {
                Routed::Event(observation)
                    if boundary.precedes(*observation.origin())
                        && self.session.matches_event(ticket, observation.event()) =>
                {
                    return validate(observation).map_err(EventFailure::Rejected);
                }
                Routed::Event(observation) => self
                    .link
                    .event(observation)
                    .map_err(|error| EventFailure::Transport(Error::Event(error)))?,
                Routed::Unmatched => {}
                Routed::Completed { .. } => {
                    return Err(EventFailure::Transport(Error::UnexpectedTicket));
                }
            }
        }
    }

    fn receive_frame(&mut self, deadline: u64) -> Result<Received, Error<L::Error>> {
        loop {
            if self.link.now_ms() >= deadline {
                return Err(Error::Timeout);
            }
            let frame = self
                .link
                .receive(self.scratch, deadline)
                .map_err(Error::Receive)?
                .ok_or(Error::Timeout)?;
            if self.link.now_ms() >= deadline {
                return Err(Error::Timeout);
            }
            if frame.origin.epoch() != self.session.epoch() {
                continue;
            }
            self.scratch.get(..frame.len).ok_or(Error::FrameExtent)?;
            return Ok(frame);
        }
    }

    fn wait(
        &mut self,
        ticket: Ticket,
        deadline: u64,
        boundary: Boundary,
        request: &[u8],
    ) -> Result<Received, Error<L::Error>> {
        loop {
            let frame = self.receive_frame(deadline)?;
            if boundary.clock() != frame.origin.stamp().clock {
                return Err(Error::InvalidBoundary);
            }
            let accept_solicited = boundary.precedes(frame.origin);
            match frame
                .route_with_admission(self.session, self.scratch, accept_solicited, request)
                .map_err(Error::Session)?
            {
                Routed::Event(observation) => self.link.event(observation).map_err(Error::Event)?,
                Routed::Unmatched => {}
                Routed::Completed {
                    ticket: completed, ..
                } => {
                    if completed != ticket {
                        return Err(Error::UnexpectedTicket);
                    }
                    return Ok(frame);
                }
            }
        }
    }
}

impl<L: Link> Transport for SessionTransport<'_, L> {
    type Error = Error<L::Error>;

    fn request(&mut self, command: Command, payload: &[u8]) -> Result<Response<'_>, Self::Error> {
        self.transact(command, Reply::Expected, payload)
    }

    fn scatter(&mut self, bytes: &[u8]) -> Result<(), Self::Error> {
        self.send(Command::FirmwareScatter, bytes)
    }

    fn flush_scatter(&mut self) -> Result<(), Self::Error> {
        let deadline = match self.deadline() {
            Ok(deadline) => deadline,
            Err(error) => {
                self.session.invalidate();
                return Err(error);
            }
        };
        if let Err(error) = self.link.flush_firmware(deadline) {
            self.session.invalidate();
            return Err(Error::Flush(error));
        }
        Ok(())
    }
}
