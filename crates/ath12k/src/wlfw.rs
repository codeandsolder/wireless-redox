// SPDX-License-Identifier: GPL-2.0-only
//! Serialized WLFW command/indication service for one discovered QRTR epoch.
//!
//! The platform supplies monotonic milliseconds and the actual socket send.
//! A late or uncertain response never refunds firmware-visible ownership.

use crate::{
    firmware_boot::{self, Boot, MemoryToken, Phase, Policy},
    qmi::{Datagram, Header, Kind, MessageId, diagnostic},
    qmi_session::{Identity, Ticket},
    qmi_target::TargetResponse,
    startup_wait::Waiting,
};

/// Reference `ATH12K_QMI_WLANFW_TIMEOUT_MS`, applied to each actual send.
pub const COMMAND_TIMEOUT_MS: u64 = 10_000;

/// Result of receiving at most one datagram on the original socket.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReceiveProgress {
    /// A datagram was consumed, even if it carried no usable event.
    Received,
    /// The nonblocking receive queue was empty.
    Empty,
    /// Admission is closed or the original service is not activated.
    Stopped,
}

/// The one serialized receive and firmware-progress owner.
///
/// Neither source of work may starve the other. The adapter checks its
/// admission and deadlines before receive and rechecks admission before
/// progress. No operation may publish independently of this owner.
pub trait Pass {
    /// Original socket or firmware failure.
    type Error;

    /// Consume at most one datagram, checking current deadlines.
    /// # Errors
    /// An actual receive, validation or deadline failure.
    fn receive(&mut self) -> Result<ReceiveProgress, Self::Error>;

    /// Attempt one firmware or HIF advancement after every receive.
    /// # Errors
    /// The original startup or runtime operation failed.
    fn advance(&mut self) -> Result<bool, Self::Error>;
}

/// Drive both sources of work in bounded alternation.
///
/// Returns true when another pass is needed after exhausting the budget.
/// A stopped owner or an empty socket with no possible advancement needs
/// no immediate rescheduling; the original callbacks/deadline wake it.
/// # Errors
/// Preserve the first actual receive or advancement failure.
pub fn drive_pass<P: Pass>(
    owner: &mut P,
    budget: core::num::NonZeroUsize,
) -> Result<bool, P::Error> {
    for _ in 0..budget.get() {
        let received = owner.receive()?;
        if received == ReceiveProgress::Stopped {
            return Ok(false);
        }
        let advanced = owner.advance()?;
        if received == ReceiveProgress::Empty && !advanced {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Failure of the native serialized service lane.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Datagram belongs to another service or closed epoch.
    Identity,
    /// Another published command still owns the lane.
    Busy,
    /// The encoded datagram does not match the prepared ticket.
    Header,
    /// The selected firmware sent an unexpected request.
    Request,
    /// A correlated transaction used the wrong response message identifier.
    Response,
    /// The original published command expired.
    Timeout(Ticket),
    /// Boot protocol or schema validation failed.
    Boot(firmware_boot::Error),
}

impl From<firmware_boot::Error> for Error {
    fn from(error: firmware_boot::Error) -> Self {
        Self::Boot(error)
    }
}

/// Actual socket submission failure retains the original published ticket.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PublishError<E> {
    /// Failure before the socket send.
    Protocol(Error),
    /// An uncertain published send; do not retry it.
    Socket {
        /// Original published command identity.
        ticket: Ticket,
        /// Actual socket error.
        error: E,
        /// Any unexpected failure while faulting the original lane.
        fault: Option<firmware_boot::Error>,
    },
}

/// Result of dispatching a complete, validated service datagram.
#[derive(Debug)]
pub enum Event<'a> {
    /// Stale transaction or unhandled optional indication.
    Ignore,
    /// Retain the unchanged indication and redeliver after phase advancement.
    Deferred,
    /// Exact current memory request; establish actual ownership before reply.
    Memory(MemoryToken<'a>),
    /// A readiness indication advanced the boot.
    Ready,
    /// A correlated command was acknowledged, optionally with target metadata.
    Response(Option<TargetResponse<'a>>),
}

#[derive(Clone, Copy, Debug)]
struct Flight {
    ticket: Ticket,
    expires: u64,
}

/// Terminal outcome of the original WLAN retirement transaction.
/// Neither outcome is a physical DMA-fence witness.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StopOutcome {
    /// No WLAN start command was published. Earlier firmware memory
    /// activity may still require a physical fence.
    Unstarted,
    /// Firmware acknowledged the exact original WLAN OFF.
    Off(crate::firmware_boot::Off),
}

/// Progress of retirement over the original command lane.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StopProgress {
    /// Awaiting the original start or stop response.
    Waiting,
    /// Exact terminal retirement outcome.
    Complete(StopOutcome),
}

/// Failure of the one-shot retirement of an original firmware pair.
#[derive(Debug, Eq, PartialEq)]
pub enum PairedStopError<E> {
    /// A previous attempt did not produce both original acknowledgements.
    Incomplete,
    /// The original OFF publication failed, possibly after reaching firmware.
    Publish {
        /// Original physical member index.
        member: usize,
        /// Original publication error.
        error: E,
    },
    /// An original OFF reply failed or expired.
    Receive {
        /// Original physical member index.
        member: usize,
        /// Original receive error.
        error: E,
    },
    /// A reply did not belong to the originally selected physical member.
    Identity {
        /// Original physical member index.
        member: usize,
    },
}

/// Retirement of the original paired WLFW lanes. Both commands are sent
/// before awaiting either response. No DMA ownership is released by OFF.
#[derive(Debug)]
pub struct PairedStop {
    members: [(Identity, crate::ce_hw::Chip); 2],
    started: bool,
    off: [Option<firmware_boot::Off>; 2],
}

impl PairedStop {
    /// Bind two distinct, original service incarnations and device boots.
    #[must_use = "retain the exact original pair before publishing OFF"]
    pub fn new(members: [(Identity, crate::ce_hw::Chip); 2]) -> Option<Self> {
        let [left, right] = members.map(|(origin, _)| origin);
        if left.boot.device == right.boot.device || left.endpoint == right.endpoint {
            return None;
        }
        Some(Self {
            members,
            started: false,
            off: [None; 2],
        })
    }

    /// Whether publication has been attempted, even if delivery was uncertain.
    #[must_use = "never repeat an uncertain OFF publication"]
    pub const fn started(&self) -> bool {
        self.started
    }

    /// Both original OFF acknowledgements; partial retirement is not a pair.
    #[must_use = "require both original firmware acknowledgements"]
    pub const fn receipts(&self) -> Option<[firmware_boot::Off; 2]> {
        match self.off {
            [Some(left), Some(right)] => Some([left, right]),
            _ => None,
        }
    }

    /// One member's retained acknowledgement, including after a peer failure.
    #[must_use = "preserve an original partial acknowledgement"]
    pub fn acknowledgement(&self, member: usize) -> Option<firmware_boot::Off> {
        self.off.get(member).copied().flatten()
    }

    /// Publish on both original joined lanes before consuming either reply.
    /// Continue collecting the other already-published reply on receive error;
    /// never publish a second time after a partial or uncertain attempt.
    /// # Errors
    /// A publication, acknowledgement, identity, or incomplete-attempt error.
    pub fn advance<E>(
        &mut self,
        mut publish: impl FnMut(usize, Identity) -> Result<(), E>,
        mut receive: impl FnMut(usize, Identity) -> Result<firmware_boot::Off, E>,
    ) -> Result<[firmware_boot::Off; 2], PairedStopError<E>> {
        if self.started {
            return self.receipts().ok_or(PairedStopError::Incomplete);
        }
        self.started = true;
        for (member, (origin, _)) in self.members.into_iter().enumerate() {
            publish(member, origin).map_err(|error| PairedStopError::Publish { member, error })?;
        }
        let mut failure = None;
        for (member, (origin, chip)) in self.members.into_iter().enumerate() {
            let error = match receive(member, origin) {
                Ok(off) if off.identity() == origin && off.chip() == chip => {
                    self.off[member] = Some(off);
                    continue;
                }
                Ok(_) => PairedStopError::Identity { member },
                Err(error) => PairedStopError::Receive { member, error },
            };
            if failure.is_none() {
                failure = Some(error);
            }
        }
        if let Some(error) = failure {
            return Err(error);
        }
        self.receipts().ok_or(PairedStopError::Incomplete)
    }
}

/// Original native boot and its single deadline-qualified command lane.
#[derive(Debug)]
pub struct Lane<B> {
    boot: Boot<B>,
    flight: Option<Flight>,
    closed: bool,
    retiring: bool,
    diagnostic: Option<Ticket>,
}

impl<B: AsRef<[u8]>> Lane<B> {
    /// Create a new service lane after exact QRTR discovery.
    #[must_use = "retain the original serialized service lane"]
    pub const fn new(origin: Identity, policy: Policy) -> Self {
        Self {
            boot: Boot::new(origin, policy),
            flight: None,
            closed: false,
            retiring: false,
            diagnostic: None,
        }
    }

    /// Borrow the native boot phase and identity.
    #[must_use = "inspect the current boot state before driving platform work"]
    pub const fn boot(&self) -> &Boot<B> {
        &self.boot
    }

    /// Prepare a command or confirm platform ownership under serialization.
    /// Actual publication and responses must go through this lane.
    #[must_use = "prepare commands through the original boot owner"]
    pub const fn boot_mut(&mut self) -> &mut Boot<B> {
        &mut self.boot
    }

    /// Absolute monotonic command deadline, if one is published.
    #[must_use = "schedule the timer for the original outstanding command"]
    pub const fn deadline(&self) -> Option<u64> {
        match self.flight {
            Some(flight) if !self.closed => Some(flight.expires),
            _ => None,
        }
    }

    /// The original lane is waiting for an unsolicited indication or
    /// peer capabilities, rather than a correlated command response.
    #[must_use = "retain the original asynchronous startup wait"]
    pub const fn startup_wait(&self) -> Option<Waiting> {
        if self.closed || self.retiring || self.flight.is_some() {
            return None;
        }
        match self.boot.phase() {
            Phase::Group => Some(Waiting::PeerCapabilities),
            Phase::AwaitMemory => Some(Waiting::MemoryRequest),
            Phase::AwaitMemoryReady => Some(Waiting::MemoryReady),
            Phase::AwaitFirmwareReady => Some(Waiting::FirmwareReady),
            _ => None,
        }
    }

    /// Permanently close the original service without releasing DMA owners.
    /// # Errors
    /// Rejects inconsistent native service identity.
    pub fn close(&mut self) -> Result<(), Error> {
        self.closed = true;
        self.boot.service_lost(self.boot.identity())?;
        Ok(())
    }

    /// Check the exact outstanding command at its absolute deadline.
    /// A stale timer invocation cannot fault a newer unexpired command.
    /// # Errors
    /// An expired published command is permanently faulted.
    pub fn check_deadline(&mut self, now: u64) -> Result<(), Error> {
        if let Some(flight) = self.flight
            && !self.closed
            && now >= flight.expires
        {
            self.closed = true;
            self.boot.fault(flight.ticket)?;
            return Err(Error::Timeout(flight.ticket));
        }
        Ok(())
    }

    /// Validate and mark the original command published before actual send.
    /// # Errors
    /// Rejects invalid command identity, busy lanes or inactive services.
    /// A failed socket send leaves the published command faulted.
    pub fn publish<E>(
        &mut self,
        ticket: Ticket,
        bytes: &[u8],
        now: u64,
        send: impl FnOnce(Identity, &[u8]) -> Result<(), E>,
    ) -> Result<(), PublishError<E>> {
        if self.retiring {
            return Err(PublishError::Protocol(Error::Identity));
        }
        self.publish_command(ticket, bytes, now, send)
    }

    fn publish_command<E>(
        &mut self,
        ticket: Ticket,
        bytes: &[u8],
        now: u64,
        send: impl FnOnce(Identity, &[u8]) -> Result<(), E>,
    ) -> Result<(), PublishError<E>> {
        if self.closed {
            return Err(PublishError::Protocol(Error::Identity));
        }
        if self.flight.is_some() {
            return Err(PublishError::Protocol(Error::Busy));
        }
        if Datagram::parse(bytes).map(|d| d.header) != Ok(ticket.header()) {
            return Err(PublishError::Protocol(Error::Header));
        }
        self.boot
            .publish(ticket)
            .map_err(|error| PublishError::Protocol(error.into()))?;
        self.flight = Some(Flight {
            ticket,
            expires: now.saturating_add(COMMAND_TIMEOUT_MS),
        });
        if let Err(error) = send(self.boot.identity(), bytes) {
            self.closed = true;
            let fault = self.boot.fault(ticket).err();
            return Err(PublishError::Socket {
                ticket,
                error,
                fault,
            });
        }
        Ok(())
    }

    /// Identity of the original running service when its diagnostic lane
    /// is idle. No new service lookup or boot is permitted in retirement.
    /// The caller still owes the external producer-join barrier.
    #[must_use = "bind the diagnostic to the original live service"]
    pub const fn diagnostic_origin(&self) -> Option<Identity> {
        if self.closed || self.flight.is_some() || self.diagnostic.is_some() {
            return None;
        }
        self.boot.running_identity()
    }

    /// Begin one pre-OFF diagnostic operation on the original service.
    /// The caller has already closed host admission and joined ordinary
    /// dispatch. This is not a new socket, a new boot or a DMA fence.
    /// Ordinary dispatch remains permanently closed once a command is
    /// published; only the retirement receive path may consume responses.
    ///
    /// # Errors
    /// Requires an idle running service and no unconsumed diagnostic.
    /// A failed send faults the original lane; never retry an uncertain
    /// command on this or another incarnation.
    pub fn begin_diagnostic<E>(
        &mut self,
        origin: Identity,
        command: diagnostic::Command,
        now: u64,
        out: &mut [u8],
        send: impl FnOnce(Identity, &[u8]) -> Result<(), E>,
    ) -> Result<Ticket, PublishError<E>> {
        if self.closed || origin != self.boot.identity() {
            return Err(PublishError::Protocol(Error::Identity));
        }
        self.check_deadline(now).map_err(PublishError::Protocol)?;
        if self.flight.is_some() || self.diagnostic.is_some() {
            return Err(PublishError::Protocol(Error::Busy));
        }
        let (ticket, length) = self
            .boot
            .prepare_diagnostic(command, out)
            .map_err(|error| PublishError::Protocol(error.into()))?;
        self.retiring = true;
        self.publish_command(ticket, &out[..length], now, send)?;
        self.diagnostic = Some(ticket);
        Ok(ticket)
    }

    /// Consume precisely the requested diagnostic result. Waiting is
    /// represented only while the original ticket is actually in flight.
    /// A stale ticket cannot consume a later result or extend its deadline.
    ///
    /// # Errors
    /// Rejects a foreign/consumed ticket, inactive service or timeout.
    pub fn diagnostic_reply(
        &mut self,
        ticket: Ticket,
        now: u64,
    ) -> Result<Option<diagnostic::Reply>, Error> {
        if self.closed || !self.retiring || self.diagnostic != Some(ticket) {
            return Err(Error::Identity);
        }
        self.check_deadline(now)?;
        if let Some(flight) = self.flight {
            return if flight.ticket == ticket {
                Ok(None)
            } else {
                Err(Error::Identity)
            };
        }
        let reply = self
            .boot
            .take_diagnostic_reply(ticket)
            .ok_or(Error::Response)?;
        self.diagnostic = None;
        Ok(Some(reply))
    }

    /// Permanently end ordinary dispatch and advance WLAN retirement.
    /// Only the original start response, if outstanding, may advance to
    /// mode-on. No startup or memory operation is initiated here.
    ///
    /// # Errors
    /// Rejects lost or uncertain service state, expired commands, and
    /// failures preparing or publishing the exact OFF transaction.
    pub fn stop<E>(
        &mut self,
        now: u64,
        out: &mut [u8],
        send: impl FnOnce(Identity, &[u8]) -> Result<(), E>,
    ) -> Result<StopProgress, PublishError<E>> {
        self.retiring = true;
        if self.closed {
            return Err(PublishError::Protocol(Error::Identity));
        }
        // An issued diagnostic must be consumed by its exact caller
        // before OFF can close the firmware diagnostic transport. Even
        // if that caller abandoned the ticket, do not lose its deadline.
        if self.diagnostic.is_some() {
            self.check_deadline(now).map_err(PublishError::Protocol)?;
            return Err(PublishError::Protocol(Error::Busy));
        }
        match self.boot.phase() {
            Phase::Faulted | Phase::Lost => Err(PublishError::Protocol(Error::Identity)),
            Phase::Stopped => self
                .boot
                .off()
                .map(|off| StopProgress::Complete(StopOutcome::Off(off)))
                .ok_or(PublishError::Protocol(Error::Identity)),
            Phase::Mode if self.flight.is_some() => {
                self.check_deadline(now).map_err(PublishError::Protocol)?;
                Ok(StopProgress::Waiting)
            }
            Phase::AwaitHif | Phase::Running => {
                self.check_deadline(now).map_err(PublishError::Protocol)?;
                if self.flight.is_none() {
                    let (ticket, length) = self
                        .boot
                        .prepare_stop(out)
                        .map_err(|error| PublishError::Protocol(error.into()))?;
                    self.publish_command(ticket, &out[..length], now, send)?;
                }
                Ok(StopProgress::Waiting)
            }
            _ => Ok(StopProgress::Complete(StopOutcome::Unstarted)),
        }
    }

    /// Receive retirement responses without dispatching firmware indications
    /// into startup or upper-layer callbacks.
    ///
    /// # Errors
    /// Rejects a different service, expired transaction or invalid response.
    pub fn receive_stopping(
        &mut self,
        origin: Identity,
        datagram: Datagram<'_>,
        now: u64,
    ) -> Result<(), Error> {
        if self.closed || !self.retiring || origin != self.boot.identity() {
            return Err(Error::Identity);
        }
        if !matches!(
            self.boot.phase(),
            Phase::Mode | Phase::AwaitHif | Phase::Running
        ) {
            // Earlier startup operations cannot become retirement work.
            return Ok(());
        }
        self.check_deadline(now)?;
        match datagram.header.kind {
            Kind::Response => self.response(origin, datagram).map(|_| ()),
            Kind::Indication => Ok(()),
            Kind::Request => Err(Error::Request),
        }
    }

    fn response<'a>(
        &mut self,
        origin: Identity,
        datagram: Datagram<'a>,
    ) -> Result<Event<'a>, Error> {
        let Some(flight) = self.flight else {
            return Ok(Event::Ignore);
        };
        let header = flight.ticket.header();
        if datagram.header.transaction != header.transaction {
            // IDs are never reused in this incarnation. A late reply cannot
            // retire or extend the deadline of another command.
            return Ok(Event::Ignore);
        }
        if datagram.header.message != header.message {
            self.closed = true;
            self.boot.fault(flight.ticket)?;
            return Err(Error::Response);
        }
        let response = match self.boot.response(origin, datagram) {
            Ok(response) => response,
            Err(error) => {
                self.closed = true;
                return Err(error.into());
            }
        };
        self.flight = None;
        Ok(Event::Response(response))
    }

    fn indication<'a>(
        &mut self,
        origin: Identity,
        datagram: Datagram<'a>,
    ) -> Result<Event<'a>, Error> {
        let result = match datagram.header.message {
            MessageId::REQUEST_MEMORY => self
                .boot
                .memory_request(origin, datagram)
                .map(Event::Memory),
            MessageId::MEMORY_READY | MessageId::FIRMWARE_READY => self
                .boot
                .ready_indication(origin, datagram)
                .map(|()| Event::Ready),
            // The normal WLFW boot policy does not subscribe to QDSS
            // capture. Other unsolicited optional notifications are ignored.
            _ => return Ok(Event::Ignore),
        };
        match result {
            Err(firmware_boot::Error::Deferred) => Ok(Event::Deferred),
            other => other.map_err(Error::Boot),
        }
    }

    /// Dispatch one response or indication without blocking later responses
    /// behind an early indication. The owner retains deferred payloads.
    /// # Errors
    /// Rejects stale origins, expired commands and invalid protocol events.
    pub fn receive<'a>(
        &mut self,
        origin: Identity,
        datagram: Datagram<'a>,
        now: u64,
    ) -> Result<Event<'a>, Error> {
        if self.closed || self.retiring || origin != self.boot.identity() {
            return Err(Error::Identity);
        }
        self.check_deadline(now)?;
        match datagram.header.kind {
            Kind::Response => self.response(origin, datagram),
            Kind::Indication => self.indication(origin, datagram),
            Kind::Request => Err(Error::Request),
        }
    }
}

/// Three distinct early boot indications can be pending at once.
/// Only one of each kind is valid in a single native boot phase.
pub const DEFERRED_CAPACITY: usize = 3;

/// Retained original indication, with its exact wire header and payload.
#[derive(Debug)]
pub struct Deferred<B> {
    origin: Identity,
    header: Header,
    bytes: B,
}

impl<B: AsRef<[u8]>> Deferred<B> {
    /// Retain an unchanged early indication using caller-owned storage.
    /// # Errors
    /// Rejects non-indications or modified payload storage.
    pub fn new(origin: Identity, datagram: Datagram<'_>, bytes: B) -> Result<Self, Error> {
        if datagram.header.kind != Kind::Indication || bytes.as_ref() != datagram.payload {
            return Err(Error::Header);
        }
        Ok(Self {
            origin,
            header: datagram.header,
            bytes,
        })
    }

    /// Original boot-qualified indication and borrowed retained bytes.
    #[must_use = "redeliver the unchanged original indication"]
    pub fn datagram(&self) -> (Identity, Datagram<'_>) {
        (
            self.origin,
            Datagram {
                header: self.header,
                payload: self.bytes.as_ref(),
            },
        )
    }
}

/// Ordered bounded backlog of early boot indications. Responses bypass it.
#[derive(Debug)]
pub struct Backlog<B> {
    slots: [Option<Deferred<B>>; DEFERRED_CAPACITY],
}

impl<B> Default for Backlog<B> {
    fn default() -> Self {
        Self::new()
    }
}

impl<B> Backlog<B> {
    /// Create an empty backlog with no allocated payload storage.
    #[must_use = "retain deferred indications until successful dispatch"]
    pub const fn new() -> Self {
        Self {
            slots: [const { None }; DEFERRED_CAPACITY],
        }
    }

    /// First pending indication in wire order.
    #[must_use = "inspect the oldest retained indication first"]
    pub const fn front(&self) -> Option<&Deferred<B>> {
        self.slots[0].as_ref()
    }

    /// Remove the oldest indication after successful dispatch only.
    #[must_use = "retain the indication until processing completes"]
    pub const fn pop(&mut self) -> Option<Deferred<B>> {
        let item = self.slots[0].take();
        self.slots.rotate_left(1);
        item
    }

    /// Retain an early indication without replacing earlier wire data.
    /// # Errors
    /// Duplicate early indication or exhausted bounded backlog. The caller
    /// must fault this epoch, not silently lose a firmware notification.
    pub fn push(&mut self, item: Deferred<B>) -> Result<(), Error> {
        if self
            .slots
            .iter()
            .flatten()
            .any(|old| old.header.message == item.header.message)
        {
            return Err(Error::Busy);
        }
        let slot = self
            .slots
            .iter_mut()
            .find(|slot| slot.is_none())
            .ok_or(Error::Busy)?;
        *slot = Some(item);
        Ok(())
    }
}
