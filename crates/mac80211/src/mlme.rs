// SPDX-License-Identifier: GPL-2.0-only
// Reference: OpenWrt backports 7.2 net/mac80211/mlme.c, sta_info.c,
// net/wireless/sme.c. Driver/security operations are explicit Rust effects.
//! Native managed station authentication, association and connection ownership.
//!
//! The interface owner serializes events, installs each returned effect's
//! original request/frame owner before publication, and executes effects after
//! releasing the state lock. No key material or packet copies are stored here.
//! A teardown completion proves that ALL original peer/link, TXQ, BA, key,
//! timer, and firmware owners have drained. A timeout is not such evidence.

pub mod policy;
mod split;
pub mod topology;
pub mod wire;

use core::num::{NonZeroU32, NonZeroU64};

use crate::pmf::Admitted;
use policy::{Algorithm, Authentication, Exchange};
use topology::{Address, Association, Scratch, Target};

/// Non-reusable interface-local connection attempt identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConnectionId {
    interface: NonZeroU64,
    generation: NonZeroU64,
}

impl ConnectionId {
    /// Allocated interface lifetime.
    #[must_use = "qualify events by interface lifetime"]
    pub const fn interface(self) -> NonZeroU64 {
        self.interface
    }

    /// Monotonic connection generation within that interface.
    #[must_use = "qualify events by connection generation"]
    pub const fn generation(self) -> NonZeroU64 {
        self.generation
    }
}

/// Non-reusable operation ticket. A retry or new driver transition never
/// reuses a previous operation number, even within the same connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ticket {
    connection: ConnectionId,
    serial: NonZeroU64,
}

impl Ticket {
    /// Connection owning this exact operation.
    #[must_use = "route completion to the owning connection"]
    pub const fn connection(self) -> ConnectionId {
        self.connection
    }
}

/// Connection's authentication owner.
///
/// Only a genuinely advertised firmware
/// capability may select firmware SME; both target drivers normally use host
/// management exchange with userspace cryptographic policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthOwner {
    /// Native open-system authentication.
    Open,
    /// Userspace owns cryptographic protocol exchange and verification.
    External(Algorithm),
    /// Firmware owns the complete authentication and association exchange.
    Firmware,
}

/// Userspace request type.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestKind {
    /// Authenticate and then await a separate association request.
    Authenticate,
    /// Authenticate and associate as one connect request.
    Connect,
}

/// Security/controlled-port mode negotiated by the security owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Security {
    /// No controlled-port key handshake, authorize after peer installation.
    Open,
    /// Only control-port traffic until userspace and key owner authorize.
    Controlled,
}

/// Exact binary SSID (not a UTF-8 string).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ssid {
    len: u8,
    bytes: [u8; 32],
}

impl Ssid {
    /// Construct a nonempty SSID of at most 32 bytes.
    #[must_use = "retain the validated binary SSID"]
    pub fn new(bytes: &[u8]) -> Option<Self> {
        if bytes.is_empty() || bytes.len() > 32 {
            return None;
        }
        let mut storage = [0; 32];
        storage.get_mut(..bytes.len())?.copy_from_slice(bytes);
        Some(Self {
            len: u8::try_from(bytes.len()).ok()?,
            bytes: storage,
        })
    }

    /// Original binary SSID.
    #[must_use = "encode or compare the original SSID"]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

/// Validated connection request.
///
/// The caller retains the original BSS
/// references, request IEs, credentials, and regulatory/channel owners
/// indexed by the connection ID. They are never inferred from an address.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Request {
    /// Requested BSS/MLD and exact allocated link incarnations.
    pub target: Target,
    /// Non-reusable station incarnation used by the shared key owner.
    pub peer_lifetime: NonZeroU64,
    /// Selected network.
    pub ssid: Ssid,
    /// Authentication exchange owner.
    pub authentication: AuthOwner,
    /// Split or combined userspace operation.
    pub kind: RequestKind,
    /// Security admission policy.
    pub security: Security,
}

/// Device/platform timing capabilities. All intervals are milliseconds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Timing {
    /// Device provides exact management TX acknowledgment completions.
    pub reports_ack: bool,
    /// Firmware genuinely owns complete station SME operations.
    pub firmware_sme: bool,
    /// Deadline for a preparation, station state or port operation.
    pub driver_ms: NonZeroU32,
    /// Deadline for userspace-controlled authentication exchange.
    pub external_ms: NonZeroU32,
    /// Deadline for a firmware SME connection operation.
    pub firmware_ms: NonZeroU32,
}

/// Current data admission. The control port is independent of ordinary
/// data and still requires the separate security admission checks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Admission {
    /// No associated data producer may publish.
    Closed,
    /// Only negotiated control-port traffic.
    ControlPort,
    /// Authorized association; per-key and per-link checks still apply.
    Data,
}

/// Reason for closing a connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Cause {
    /// Userspace requested local deauthentication with this reason code.
    Local(wire::DisconnectKind, u16),
    /// Policy-admitted peer deauthentication/disassociation.
    Peer(wire::DisconnectKind, u16),
    /// Connection monitor confirmed loss of this association.
    Lost,
    /// Authentication or association was rejected by the AP.
    Rejected(u16),
    /// Auth/association/userspace/firmware deadline expired.
    Timeout,
    /// Driver operation failed or returned contradictory evidence.
    Driver,
    /// Original RF authorization expired or was withdrawn.
    Regulatory,
    /// Local roam/reassociation to another exact target.
    Roam,
    /// Administrative interface shutdown.
    Down,
    /// Permanent interface removal.
    Removed,
}

/// Teardown origin and notification policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Retirement {
    /// Reason for closing the connection.
    pub cause: Cause,
    /// Whether an association had already been reported to userspace.
    pub connected: bool,
    /// Whether host should emit a deauthentication frame before drain.
    /// Firmware SME instead executes its native disconnect operation.
    /// For an already-completed autonomous roam (cause Roam, false here),
    /// retire the old link owners without disconnecting the new firmware link.
    pub transmit: bool,
}

/// Exact management transmission selected by the native MLME.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Transmission {
    /// Open-system authentication transaction one.
    OpenAuthentication,
    /// Original userspace-owned authentication transaction.
    SplitAuthentication {
        /// Original exchange owning this particular transmission.
        exchange: Ticket,
        /// Selected wire authentication algorithm.
        algorithm: Algorithm,
        /// Original local transaction number.
        transaction: u16,
        /// Original local status code.
        status: u16,
    },
    /// Association or reassociation request.
    Association {
        /// Actual previous AP, if this is a reassociation.
        previous: Option<Address>,
    },
}

/// Work to execute outside the station state lock.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Work {
    /// No platform work.
    None,
    /// Allocate/prepare peer, BSS/channel and initial station owners.
    Prepare(Ticket),
    /// Native open-system authentication request (transaction one).
    SendAuthentication(Ticket),
    /// Start userspace authentication, retaining its exact exchange ticket.
    ExternalAuthentication(Ticket, Algorithm),
    /// Split userspace SME is prepared; submit the retained initial auth
    /// request through `split_transmit` using this exact exchange ticket.
    SplitAuthentication(Ticket, Algorithm),
    /// Deliver an admitted auth frame to userspace. The original frame owner
    /// stays with the dispatch that returned this effect.
    ExternalFrame(Ticket),
    /// Transmit a userspace-owned authentication frame under this exchange.
    SendExternalAuthentication(Ticket, Ticket),
    /// Retry the retained original split authentication request. The
    /// previous TX ticket identifies the exact request/frame owner; the
    /// new ticket must be armed before physical publication.
    RetrySplitAuthentication(Ticket, Ticket, Ticket),
    /// Set the prepared peer to authenticated; acknowledge actual success.
    MarkAuthenticated(Ticket),
    /// Prepare the requested partner links and association security policy.
    PrepareAssociation(Ticket),
    /// Send association or reassociation. Original request IEs remain with
    /// the request owner; prior AP is encoded only for reassociation.
    SendAssociation(Ticket, Option<Address>),
    /// Submit firmware SME connect; wait for its exact terminal receipt.
    FirmwareConnect(Ticket),
    /// Configure all negotiated link/peer/PHY/BA and key-policy owners.
    /// The original association response must be retained for this action.
    InstallAssociation(Ticket, Association),
    /// Change the driver's controlled-port state. On close the host gate is
    /// already closed; on open it remains closed until acknowledgment.
    SetPort(Ticket, bool),
    /// Fence all original producers and retire owners. If transmit is set,
    /// send deauthentication via the current management/security owner.
    Drain(Ticket, Retirement),
    /// Drain deadline expired. Perform actual hardware/producer recovery.
    /// Still requires the original exact drain completion afterward.
    Recover(Ticket),
}

impl Work {
    /// Original connection whose work has yet to execute.
    #[must_use = "retain the original connection identity"]
    pub const fn connection(&self) -> Option<ConnectionId> {
        match self {
            Self::None => None,
            Self::Prepare(ticket)
            | Self::SendAuthentication(ticket)
            | Self::ExternalAuthentication(ticket, _)
            | Self::SplitAuthentication(ticket, _)
            | Self::ExternalFrame(ticket)
            | Self::SendExternalAuthentication(ticket, _)
            | Self::RetrySplitAuthentication(ticket, _, _)
            | Self::MarkAuthenticated(ticket)
            | Self::PrepareAssociation(ticket)
            | Self::SendAssociation(ticket, _)
            | Self::FirmwareConnect(ticket)
            | Self::InstallAssociation(ticket, _)
            | Self::SetPort(ticket, _)
            | Self::Drain(ticket, _)
            | Self::Recover(ticket) => Some(ticket.connection()),
        }
    }
}

/// Userspace-facing lifecycle notifications; original received frames and
/// IEs accompany their own dispatch, not a copied buffer in the state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Notice {
    /// Standalone authentication completed.
    Authenticated(ConnectionId),
    /// Temporary association denial with original comeback interval in TUs.
    Comeback(ConnectionId, u32),
    /// Association installed. Port is initially closed to ordinary data.
    Associated(ConnectionId, Association),
    /// Firmware completed a roam; replace the prior association in place.
    Roamed(ConnectionId, ConnectionId, Association),
    /// Controlled-port authorization changed.
    Port(ConnectionId, bool),
    /// Connection attempt or existing association retired.
    Disconnected(ConnectionId, Retirement),
}

/// One serialized transition. Process the notice before the next work
/// (notably disconnect before starting a replacement connection).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Effect {
    /// Optional userspace notification.
    pub notice: Option<Notice>,
    /// Optional platform work.
    pub work: Work,
}

impl Effect {
    /// No mutation or side effect required.
    pub const NONE: Self = Self {
        notice: None,
        work: Work::None,
    };

    const fn work(work: Work) -> Self {
        Self { notice: None, work }
    }

    const fn notice(notice: Notice) -> Self {
        Self {
            notice: Some(notice),
            work: Work::None,
        }
    }
}

/// Invalid request, stale completion or rejected management geometry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Administrative interface is down or removed.
    Down,
    /// Existing attempt or teardown owns the interface.
    Busy,
    /// Incompatible request (for example standalone firmware auth).
    Request,
    /// Stale connection, ticket or link identity.
    Stale,
    /// Operation does not match the current lifecycle phase.
    Phase,
    /// Malformed management response.
    Wire(wire::Error),
    /// Identifier space exhausted; retire this interface lifetime.
    Exhausted,
}

impl From<wire::Error> for Error {
    fn from(error: wire::Error) -> Self {
        Self::Wire(error)
    }
}

/// Actual source link identity captured by the RX producer before admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RxLink {
    /// Original connection lifetime.
    pub connection: ConnectionId,
    /// IEEE link identifier.
    pub id: u8,
    /// Exact allocated link incarnation.
    pub lifetime: NonZeroU64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Port {
    Closed,
    Opening(Ticket, u64),
    Revoking(Ticket, u64),
    Open,
    Closing(Ticket, u64),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Tx {
    ticket: Ticket,
    deadline: u64,
    tries: u8,
    ack_pending: bool,
}

impl Tx {
    const fn new(ticket: Ticket, tries: u8, now: u64, exchange: Exchange, timing: Timing) -> Self {
        Self {
            ticket,
            deadline: now.wrapping_add(exchange.initial_timeout(timing.reports_ack)),
            tries,
            ack_pending: timing.reports_ack,
        }
    }

    fn acknowledged(
        &mut self,
        ticket: Ticket,
        ack: bool,
        now: u64,
        exchange: Exchange,
    ) -> Result<(), Error> {
        if self.ticket != ticket {
            return Err(Error::Stale);
        }
        if !self.ack_pending {
            return Err(Error::Phase);
        }
        self.ack_pending = false;
        self.deadline = if ack {
            now.wrapping_add(exchange.acknowledged_timeout())
        } else {
            now
        };
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Preparing(Ticket, u64),
    Authentication(Tx),
    External(Ticket, u64),
    Split(split::State),
    SplitMarking(Ticket, u64),
    Marking(Ticket, u64),
    Authenticated(Ticket, u64),
    AssociationPreparing(Ticket, u64),
    Association(Tx),
    Comeback(Tx),
    Firmware(Ticket, u64),
    Installing(Ticket, u64, Association),
    Connected(Association, Port),
    Draining(Ticket, Option<u64>, Retirement),
}

impl Phase {
    const fn deadline(self) -> Option<(Ticket, u64)> {
        match self {
            Self::Preparing(ticket, time)
            | Self::External(ticket, time)
            | Self::SplitMarking(ticket, time)
            | Self::Marking(ticket, time)
            | Self::Authenticated(ticket, time)
            | Self::AssociationPreparing(ticket, time)
            | Self::Firmware(ticket, time)
            | Self::Installing(ticket, time, _)
            | Self::Connected(
                _,
                Port::Opening(ticket, time)
                | Port::Revoking(ticket, time)
                | Port::Closing(ticket, time),
            )
            | Self::Draining(ticket, Some(time), _) => Some((ticket, time)),
            Self::Split(state) => Some((state.timer(), state.deadline)),
            Self::Authentication(tx) | Self::Association(tx) | Self::Comeback(tx) => {
                Some((tx.ticket, tx.deadline))
            }
            Self::Connected(_, Port::Closed | Port::Open) | Self::Draining(_, None, _) => None,
        }
    }

    const fn connected(self) -> bool {
        matches!(
            self,
            Self::Connected(..)
                | Self::Draining(
                    _,
                    _,
                    Retirement {
                        connected: true,
                        ..
                    }
                )
        )
    }
}

#[derive(Debug)]
struct Live {
    id: ConnectionId,
    request: Request,
    previous: Option<Address>,
    roamed_from: Option<ConnectionId>,
    phase: Phase,
}

#[derive(Debug)]
struct Replacement {
    id: ConnectionId,
    request: Request,
    previous: Address,
    /// Firmware already completed autonomous roam. Do not reconnect it.
    firmware: Option<Association>,
    cancel: Option<Cause>,
}

/// Native station owner, one per allocated interface lifetime.
#[derive(Debug)]
pub struct Station {
    interface: NonZeroU64,
    generation: u64,
    serial: u64,
    admin: Admin,
    timing: Timing,
    live: Option<Live>,
    next: Option<Replacement>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Admin {
    Down,
    Up,
    Removed,
}

impl Station {
    /// Construct an administratively down interface with a unique lifetime.
    #[must_use = "retain the station owner for its entire lifetime"]
    pub const fn new(interface: NonZeroU64, timing: Timing) -> Self {
        Self {
            interface,
            generation: 0,
            serial: 0,
            admin: Admin::Down,
            timing,
            live: None,
            next: None,
        }
    }

    /// Bring the interface up only after all previous owners are drained.
    ///
    /// # Errors
    /// Removed interface or teardown still in progress.
    pub const fn up(&mut self) -> Result<(), Error> {
        match self.admin {
            Admin::Removed => Err(Error::Down),
            Admin::Down if self.live.is_some() => Err(Error::Busy),
            _ => {
                self.admin = Admin::Up;
                Ok(())
            }
        }
    }

    /// Original interface lifetime owning this state machine.
    #[must_use = "match the exact interface before reservation"]
    pub const fn interface(&self) -> NonZeroU64 {
        self.interface
    }

    /// Current exact connection ID, including an owner being retired.
    #[must_use = "route operations to the current connection"]
    pub fn current(&self) -> Option<ConnectionId> {
        self.live.as_ref().map(|live| live.id)
    }

    /// Whether the original association is installed and not draining.
    /// Authentication, preparation and terminal ownership do not qualify.
    #[must_use = "report the actual native association state"]
    pub fn connected(&self) -> bool {
        self.live
            .as_ref()
            .is_some_and(|live| matches!(live.phase, Phase::Connected(..)))
    }

    /// Borrow the currently installed negotiated association, including
    /// accepted dormant links. Preparation and terminal drain are excluded.
    #[must_use = "Use only the negotiated association for the exact live connection"]
    pub fn association(&self, id: ConnectionId) -> Option<&topology::Association> {
        let live = self.live.as_ref().filter(|live| live.id == id)?;
        match &live.phase {
            Phase::Connected(association, _) => Some(association),
            _ => None,
        }
    }

    /// Original request for this exact connection. A queued roam target may
    /// be inspected but cannot publish until the old owners drain.
    #[must_use = "recover the exact original request"]
    pub fn request(&self, id: ConnectionId) -> Option<&Request> {
        if let Some(live) = &self.live
            && live.id == id
        {
            return Some(&live.request);
        }
        self.next
            .as_ref()
            .filter(|next| next.id == id)
            .map(|next| &next.request)
    }

    /// Current admitted data class for an exact live association/link.
    #[must_use = "enforce data and control-port admission"]
    pub fn admission(&self, source: RxLink) -> Admission {
        let Some(live) = self.live.as_ref() else {
            return Admission::Closed;
        };
        let Phase::Connected(assoc, port) = live.phase else {
            return Admission::Closed;
        };
        if live.id != source.connection
            || live
                .request
                .target
                .link(source.id)
                .is_none_or(|link| link.lifetime != source.lifetime)
            || assoc.links & !assoc.dormant & (1 << source.id) == 0
        {
            return Admission::Closed;
        }
        if port == Port::Open {
            Admission::Data
        } else {
            Admission::ControlPort
        }
    }

    /// Whether an original live notification still belongs to this exact
    /// connection and phase. A delayed notice must not resurrect a peer
    /// after a concurrent timeout, disconnect or replacement.
    #[must_use = "qualify the original notification before publication"]
    pub fn accepts_notice(&self, notice: Notice) -> bool {
        match notice {
            Notice::Authenticated(id) => matches!(self.phase(id), Ok(Phase::Authenticated(..))),
            Notice::Comeback(id, _) => matches!(self.phase(id), Ok(Phase::Comeback(..))),
            Notice::Associated(id, accepted) | Notice::Roamed(_, id, accepted) => {
                matches!(self.phase(id), Ok(Phase::Connected(current, _)) if current == accepted)
            }
            Notice::Port(id, open) => {
                matches!(
                    self.phase(id),
                    Ok(Phase::Connected(_, Port::Open)) if open
                ) || matches!(
                    self.phase(id),
                    Ok(Phase::Connected(_, Port::Closed)) if !open
                )
            }
            // Terminal notices are qualified by the original retired
            // connection receipt, never by the replacement live state.
            Notice::Disconnected(..) => false,
        }
    }

    /// Resolve a live management TX ticket without relying on the timer
    /// alone (a comeback/externally waiting timer is not a TX operation).
    /// The physical native owner supplies independent TX status evidence.
    /// # Errors
    /// Foreign, superseded or non-transmission ticket.
    pub fn transmission(&self, ticket: Ticket) -> Result<Transmission, Error> {
        let live = self.live(ticket.connection())?;
        match live.phase {
            Phase::Authentication(tx) if tx.ticket == ticket && tx.ack_pending => {
                Ok(Transmission::OpenAuthentication)
            }
            Phase::Association(tx) if tx.ticket == ticket && tx.ack_pending => {
                Ok(Transmission::Association {
                    previous: live.previous,
                })
            }
            Phase::Split(state) => {
                let AuthOwner::External(algorithm) = live.request.authentication else {
                    return Err(Error::Request);
                };
                let (transaction, status) = state.transmission(ticket)?;
                Ok(Transmission::SplitAuthentication {
                    exchange: state.exchange,
                    algorithm,
                    transaction,
                    status,
                })
            }
            _ => Err(Error::Stale),
        }
    }

    /// Roll back a split TX arm only after a definite pre-doorbell rollback.
    /// The same physical receipt remains private; an ambiguous write must
    /// instead retain its armed ownership through a physical fence.
    /// # Errors
    /// Wrong exchange, superseded ticket or non-armed transmission.
    pub fn split_tx_rollback(
        &mut self,
        exchange: Ticket,
        transmission: Ticket,
    ) -> Result<(), Error> {
        let id = exchange.connection();
        let Phase::Split(mut state) = self.phase(id)? else {
            return Err(Error::Phase);
        };
        if state.exchange != exchange {
            return Err(Error::Stale);
        }
        state.rollback(transmission)?;
        self.set(id, Phase::Split(state))
    }

    /// Revalidate exact driver work before physical execution. A timer
    /// ticket alone does not distinguish an expired transmission from a
    /// currently pending firmware or host-state transition.
    ///
    /// # Errors
    /// Foreign, superseded or non-driver ticket.
    pub fn driver_work(&self, ticket: Ticket) -> Result<Work, Error> {
        match self.phase(ticket.connection())? {
            Phase::Preparing(expected, _) if expected == ticket => Ok(Work::Prepare(ticket)),
            Phase::Marking(expected, _) | Phase::SplitMarking(expected, _)
                if expected == ticket =>
            {
                Ok(Work::MarkAuthenticated(ticket))
            }
            Phase::AssociationPreparing(expected, _) if expected == ticket => {
                Ok(Work::PrepareAssociation(ticket))
            }
            Phase::Firmware(expected, _) if expected == ticket => Ok(Work::FirmwareConnect(ticket)),
            Phase::Installing(expected, _, association) if expected == ticket => {
                Ok(Work::InstallAssociation(ticket, association))
            }
            Phase::Connected(_, Port::Opening(expected, _) | Port::Revoking(expected, _))
                if expected == ticket =>
            {
                Ok(Work::SetPort(ticket, true))
            }
            Phase::Connected(_, Port::Closing(expected, _)) if expected == ticket => {
                Ok(Work::SetPort(ticket, false))
            }
            Phase::Draining(expected, Some(_), retirement) if expected == ticket => {
                Ok(Work::Drain(ticket, retirement))
            }
            Phase::Draining(expected, None, _) if expected == ticket => Ok(Work::Recover(ticket)),
            _ => Err(Error::Stale),
        }
    }

    /// Inspect the exact retained retirement, including an expired drain
    /// that now requires recovery. Expiry never changes the original
    /// reason, notification policy or physical ownership.
    ///
    /// # Errors
    /// Foreign or superseded ticket, or no current drain.
    pub fn retirement(&self, ticket: Ticket) -> Result<Retirement, Error> {
        match self.phase(ticket.connection())? {
            Phase::Draining(expected, _, retirement) if expected == ticket => Ok(retirement),
            _ => Err(Error::Stale),
        }
    }

    /// Select the next work from the original unexecuted effect slot
    /// and retained administrative drain. An administrative close
    /// supersedes work-only effects for the same connection, but never
    /// a userspace notice or another connection's effect.
    ///
    /// The caller owns the actual in-flight work separately and must
    /// join every producer during retirement. The administrative receipt
    /// remains with the caller until that exact drain has joined.
    ///
    /// # Errors
    /// Malformed, stale or foreign administrative receipt or pending work.
    #[inline(never)]
    pub fn take_effect(
        &self,
        pending: &mut Option<Effect>,
        administrative: Option<&Effect>,
    ) -> Result<Option<Effect>, Error> {
        let Some(admin) = administrative else {
            return Ok(pending.take());
        };
        let ticket = match &admin.work {
            Work::Drain(ticket, _) | Work::Recover(ticket) if admin.notice.is_none() => *ticket,
            _ => return Err(Error::Phase),
        };
        self.retirement(ticket)?;
        if let Some(effect) = pending.as_ref() {
            if effect.notice.is_some() {
                return Ok(pending.take());
            }
            if effect
                .work
                .connection()
                .is_some_and(|id| id != ticket.connection())
            {
                return Err(Error::Stale);
            }
        }
        // Recompute only the phase of the original retained ticket.
        // Expiration can turn Drain into Recover, never a new receipt.
        let work = self.driver_work(ticket)?;
        *pending = None;
        Ok(Some(Effect::work(work)))
    }

    /// Current operation's deadline. A timer must retain this ticket and
    /// recheck the deadline after serializing with RX and TX completion.
    #[must_use = "schedule or cancel the qualified timer"]
    pub fn deadline(&self) -> Option<(Ticket, u64)> {
        self.live.as_ref()?.phase.deadline()
    }

    fn next_id(&mut self) -> Result<ConnectionId, Error> {
        let generation = self
            .generation
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Exhausted)?;
        self.generation = generation.get();
        Ok(ConnectionId {
            interface: self.interface,
            generation,
        })
    }

    fn ticket(&mut self, connection: ConnectionId) -> Result<Ticket, Error> {
        let serial = self
            .serial
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Exhausted)?;
        self.serial = serial.get();
        Ok(Ticket { connection, serial })
    }

    fn live(&self, id: ConnectionId) -> Result<&Live, Error> {
        self.live
            .as_ref()
            .filter(|live| live.id == id)
            .ok_or(Error::Stale)
    }

    fn phase(&self, id: ConnectionId) -> Result<Phase, Error> {
        Ok(self.live(id)?.phase)
    }

    fn set(&mut self, id: ConnectionId, phase: Phase) -> Result<(), Error> {
        self.live
            .as_mut()
            .filter(|live| live.id == id)
            .ok_or(Error::Stale)?
            .phase = phase;
        Ok(())
    }

    const fn driver_deadline(&self, now: u64) -> u64 {
        now.wrapping_add(self.timing.driver_ms.get() as u64)
    }

    fn validate_request(&self, request: &Request) -> Result<(), Error> {
        if (request.authentication == AuthOwner::Firmware
            && (!self.timing.firmware_sme || request.kind != RequestKind::Connect))
            || matches!(request.authentication, AuthOwner::External(algorithm) if !algorithm.supported())
            || (request.kind == RequestKind::Authenticate
                && (request.target.mask() != 1 << request.target.primary()
                    || matches!(request.authentication, AuthOwner::External(algorithm) if !algorithm.split_supported())))
        {
            return Err(Error::Request);
        }
        Ok(())
    }

    /// Start a split authentication or combined connect operation.
    ///
    /// # Errors
    /// Down/removed, existing owner, unsupported request or exhausted identity.
    pub fn start(&mut self, request: Request, now: u64) -> Result<(ConnectionId, Effect), Error> {
        if self.admin != Admin::Up {
            return Err(Error::Down);
        }
        if self.live.is_some() {
            return Err(Error::Busy);
        }
        self.validate_request(&request)?;
        let id = self.next_id()?;
        let ticket = self.ticket(id)?;
        self.live = Some(Live {
            id,
            request,
            previous: None,
            roamed_from: None,
            phase: Phase::Preparing(ticket, self.driver_deadline(now)),
        });
        Ok((id, Effect::work(Work::Prepare(ticket))))
    }

    /// Prepare a break-before-make reassociation to the same SSID.
    ///
    /// New link incarnations must be allocated first. No new producer may
    /// publish before the old association's exact drain completion.
    ///
    /// # Errors
    /// Not connected, wrong previous AP, conflicting identities or request.
    pub fn roam(
        &mut self,
        old: ConnectionId,
        previous: Address,
        request: Request,
        now: u64,
    ) -> Result<(ConnectionId, Effect), Error> {
        self.replace(old, previous, request, None, now)
    }

    /// Accept an autonomous firmware roam with the actual negotiated result.
    ///
    /// # Errors
    /// Stale connection, invalid firmware ownership or negotiated topology.
    pub fn firmware_roam(
        &mut self,
        old: ConnectionId,
        previous: Address,
        request: Request,
        association: Association,
        now: u64,
    ) -> Result<(ConnectionId, Effect), Error> {
        if self.live(old)?.request.authentication != AuthOwner::Firmware
            || request.authentication != AuthOwner::Firmware
            || !association.valid_for(&request.target)
        {
            return Err(Error::Request);
        }
        self.replace(old, previous, request, Some(association), now)
    }

    fn replace(
        &mut self,
        old: ConnectionId,
        previous: Address,
        request: Request,
        firmware: Option<Association>,
        now: u64,
    ) -> Result<(ConnectionId, Effect), Error> {
        let live = self.live(old)?;
        if self.admin != Admin::Up
            || !matches!(live.phase, Phase::Connected(..))
            || self.next.is_some()
        {
            return Err(Error::Busy);
        }
        self.validate_request(&request)?;
        if request.kind != RequestKind::Connect
            || live.request.target.peer() != previous
            || live.request.ssid != request.ssid
            || live.request.peer_lifetime == request.peer_lifetime
            || live.request.target.reuses(&request.target)
            || ((live.request.authentication == AuthOwner::Firmware)
                != (request.authentication == AuthOwner::Firmware))
        {
            return Err(Error::Request);
        }
        let disconnect_firmware =
            live.request.authentication == AuthOwner::Firmware && firmware.is_none();
        let id = self.next_id()?;
        let effect = self.retire(old, Cause::Roam, disconnect_firmware, now)?;
        self.next = Some(Replacement {
            id,
            request,
            previous,
            firmware,
            cancel: None,
        });
        Ok((id, effect))
    }

    /// Acknowledge actual peer/link preparation.
    ///
    /// # Errors
    /// Stale or wrong-phase completion.
    pub fn prepared(&mut self, ticket: Ticket, success: bool, now: u64) -> Result<Effect, Error> {
        let id = ticket.connection();
        let Phase::Preparing(expected, _) = self.phase(id)? else {
            return Err(Error::Phase);
        };
        if expected != ticket {
            return Err(Error::Stale);
        }
        if !success {
            return self.retire(id, Cause::Driver, false, now);
        }
        match self.live(id)?.request.authentication {
            AuthOwner::Open => self.send_auth(id, 1, now),
            AuthOwner::External(algorithm) => {
                let ticket = self.ticket(id)?;
                let deadline = now.wrapping_add(u64::from(self.timing.external_ms.get()));
                if self.live(id)?.request.kind == RequestKind::Authenticate {
                    self.set(id, Phase::Split(split::State::new(ticket, deadline)))?;
                    Ok(Effect::work(Work::SplitAuthentication(ticket, algorithm)))
                } else {
                    self.set(id, Phase::External(ticket, deadline))?;
                    Ok(Effect::work(Work::ExternalAuthentication(
                        ticket, algorithm,
                    )))
                }
            }
            AuthOwner::Firmware => {
                let ticket = self.ticket(id)?;
                self.set(
                    id,
                    Phase::Firmware(
                        ticket,
                        now.wrapping_add(u64::from(self.timing.firmware_ms.get())),
                    ),
                )?;
                Ok(Effect::work(Work::FirmwareConnect(ticket)))
            }
        }
    }

    fn send_auth(&mut self, id: ConnectionId, tries: u8, now: u64) -> Result<Effect, Error> {
        let ticket = self.ticket(id)?;
        let tx = Tx::new(
            ticket,
            tries,
            now,
            Exchange::Authentication(Algorithm::OPEN),
            self.timing,
        );
        self.set(id, Phase::Authentication(tx))?;
        Ok(Effect::work(Work::SendAuthentication(ticket)))
    }

    fn mark(&mut self, id: ConnectionId, now: u64) -> Result<Effect, Error> {
        let ticket = self.ticket(id)?;
        self.set(id, Phase::Marking(ticket, self.driver_deadline(now)))?;
        Ok(Effect::work(Work::MarkAuthenticated(ticket)))
    }

    /// A userspace-owned cryptographic exchange completed. On-air success
    /// alone never authorizes SAE/FT/FILS/etc. The exact userspace exchange
    /// owner must confirm verification.
    ///
    /// # Errors
    /// Stale ticket or wrong phase.
    pub fn external_result(
        &mut self,
        ticket: Ticket,
        result: Result<(), u16>,
        now: u64,
    ) -> Result<Effect, Error> {
        let id = ticket.connection();
        let Phase::External(expected, _) = self.phase(id)? else {
            return Err(Error::Phase);
        };
        if ticket != expected {
            return Err(Error::Stale);
        }
        match result {
            Ok(()) => self.mark(id, now),
            Err(status) => self.retire(id, Cause::Rejected(status), false, now),
        }
    }

    /// Acknowledge actual authenticated station state.
    ///
    /// # Errors
    /// Stale ticket or wrong phase.
    pub fn authenticated(
        &mut self,
        ticket: Ticket,
        success: bool,
        now: u64,
    ) -> Result<Effect, Error> {
        let id = ticket.connection();
        let (expected, split) = match self.phase(id)? {
            Phase::Marking(expected, _) => (expected, false),
            Phase::SplitMarking(expected, _) => (expected, true),
            _ => return Err(Error::Phase),
        };
        if expected != ticket {
            return Err(Error::Stale);
        }
        if !success {
            return self.retire(id, Cause::Driver, false, now);
        }
        if split {
            let ticket = self.ticket(id)?;
            self.set(
                id,
                Phase::AssociationPreparing(ticket, self.driver_deadline(now)),
            )?;
            Ok(Effect::work(Work::PrepareAssociation(ticket)))
        } else if self.live(id)?.request.kind == RequestKind::Connect {
            self.send_assoc(id, 1, now)
        } else {
            let ticket = self.ticket(id)?;
            self.set(
                id,
                Phase::Authenticated(ticket, now.wrapping_add(policy::AUTH_WAIT_ASSOC_MS)),
            )?;
            Ok(Effect::notice(Notice::Authenticated(id)))
        }
    }

    /// Repeat a standalone open authentication with the original peer owner.
    ///
    /// # Errors
    /// Stale connection or an incompatible authentication phase.
    pub fn repeat_open_authentication(
        &mut self,
        id: ConnectionId,
        now: u64,
    ) -> Result<Effect, Error> {
        let request = &self.live(id)?.request;
        if request.kind != RequestKind::Authenticate || request.authentication != AuthOwner::Open {
            return Err(Error::Request);
        }
        if !matches!(
            self.phase(id)?,
            Phase::Authentication(_) | Phase::Authenticated(..)
        ) {
            return Err(Error::Phase);
        }
        self.send_auth(id, 1, now)
    }

    /// Current exact split exchange, independent of the current TX or timer.
    #[must_use = "route the authorized continuation to the original exchange"]
    pub fn split_exchange(&self, id: ConnectionId) -> Option<Ticket> {
        if let Ok(Phase::Split(state)) = self.phase(id) {
            Some(state.exchange)
        } else {
            None
        }
    }

    /// Submit the original userspace split authentication transaction.
    /// The caller retains its original `AUTH_DATA` and IEs through every retry.
    /// A later userspace transaction replaces the prior TX identity.
    /// # Errors
    /// Wrong exchange/algorithm, malformed or invalid continuation.
    pub fn split_transmit(
        &mut self,
        exchange: Ticket,
        auth: wire::Auth<'_>,
        ies: &[u8],
        now: u64,
    ) -> Result<Effect, Error> {
        let id = exchange.connection();
        let Phase::Split(mut state) = self.phase(id)? else {
            return Err(Error::Phase);
        };
        if exchange != state.exchange {
            return Err(Error::Stale);
        }
        let request = &self.live(id)?.request;
        if request.authentication != AuthOwner::External(auth.algorithm)
            || (auth.algorithm == Algorithm::EPPKE
                && request.target.mld()
                && !auth.has_multi_link()
                && !wire::has_multi_link(ies))
        {
            return Err(Error::Request);
        }
        state.validate(auth)?;
        let transmission = self.ticket(id)?;
        state.send(transmission, auth, self.timing, now);
        self.set(id, Phase::Split(state))?;
        Ok(Effect::work(Work::SendExternalAuthentication(
            exchange,
            transmission,
        )))
    }

    /// Arm one prepared split transmission under the producer gate.
    ///
    /// The caller serializes this with the physical producer update.
    /// A superseded or duplicate TX cannot publish. If the producer
    /// definitely rejects before visibility, report a failed TX; ambiguous
    /// publication retains the original physical owner until fenced.
    /// # Errors
    /// Stale exchange/TX or wrong phase.
    pub fn split_tx_arm(&mut self, exchange: Ticket, transmission: Ticket) -> Result<(), Error> {
        let id = exchange.connection();
        let Phase::Split(mut state) = self.phase(id)? else {
            return Err(Error::Phase);
        };
        if state.exchange != exchange {
            return Err(Error::Stale);
        }
        state.arm(transmission)?;
        self.set(id, Phase::Split(state))
    }

    /// Qualified terminal TX evidence for an original split transmission.
    /// With ACK reporting, success means actual ACK; without it, success
    /// requires accepted transmission by the qualified producer. A token
    /// release alone is not ACK evidence. A definite staging rejection or
    /// terminal TX failure retries the retained original request, never
    /// advances authentication. Positive evidence requires prior arming.
    /// # Errors
    /// Stale TX, wrong phase or identity exhaustion.
    pub fn split_tx_status(
        &mut self,
        ticket: Ticket,
        success: bool,
        now: u64,
    ) -> Result<Effect, Error> {
        let id = ticket.connection();
        let Phase::Split(mut state) = self.phase(id)? else {
            return Err(Error::Phase);
        };
        let AuthOwner::External(algorithm) = self.live(id)?.request.authentication else {
            return Err(Error::Request);
        };
        state.transmitted(ticket, algorithm, success, now)?;
        self.set(id, Phase::Split(state))?;
        if success {
            Ok(Effect::NONE)
        } else {
            self.expire(ticket, now)
        }
    }

    /// The exact authorized split SME has cryptographically verified the
    /// exchange and now requests association. Structural progress is required
    /// but is not itself proof of cryptographic success. Preserve the exact
    /// authenticated primary and defer association preparation until the
    /// driver's authenticated-state acknowledgment.
    /// # Errors
    /// Stale exchange, insufficient progress, invalid target or security mode.
    pub fn associate_verified(
        &mut self,
        exchange: Ticket,
        target: &Target,
        security: Security,
        previous: Option<Address>,
        now: u64,
    ) -> Result<Effect, Error> {
        let id = exchange.connection();
        let Phase::Split(state) = self.phase(id)? else {
            return Err(Error::Phase);
        };
        if state.exchange != exchange {
            return Err(Error::Stale);
        }
        if !state.ready() {
            return Err(Error::Phase);
        }
        if !self.live(id)?.request.target.same_primary(target) || security != Security::Controlled {
            return Err(Error::Request);
        }
        let ticket = self.ticket(id)?;
        let deadline = self.driver_deadline(now);
        let live = self.live.as_mut().ok_or(Error::Stale)?;
        live.request.target = *target;
        live.request.security = security;
        live.previous = previous;
        live.phase = Phase::SplitMarking(ticket, deadline);
        Ok(Effect::work(Work::MarkAuthenticated(ticket)))
    }

    /// Separate userspace association after authenticated notification.
    ///
    /// # Errors
    /// Stale connection or not waiting for a separate association.
    pub fn associate(
        &mut self,
        id: ConnectionId,
        target: &Target,
        security: Security,
        previous: Option<Address>,
        now: u64,
    ) -> Result<Effect, Error> {
        if !matches!(self.phase(id)?, Phase::Authenticated(..)) {
            return Err(Error::Phase);
        }
        if !self.live(id)?.request.target.same_primary(target) {
            return Err(Error::Request);
        }
        let ticket = self.ticket(id)?;
        let deadline = self.driver_deadline(now);
        let live = self.live.as_mut().ok_or(Error::Stale)?;
        live.request.target = *target;
        live.request.security = security;
        live.previous = previous;
        live.phase = Phase::AssociationPreparing(ticket, deadline);
        Ok(Effect::work(Work::PrepareAssociation(ticket)))
    }

    /// Acknowledge association-specific preparation after standalone auth.
    ///
    /// # Errors
    /// Stale ticket or wrong phase.
    pub fn association_prepared(
        &mut self,
        ticket: Ticket,
        success: bool,
        now: u64,
    ) -> Result<Effect, Error> {
        let id = ticket.connection();
        let Phase::AssociationPreparing(expected, _) = self.phase(id)? else {
            return Err(Error::Phase);
        };
        if expected != ticket {
            return Err(Error::Stale);
        }
        if success {
            self.send_assoc(id, 1, now)
        } else {
            self.retire(id, Cause::Driver, false, now)
        }
    }

    fn send_assoc(&mut self, id: ConnectionId, tries: u8, now: u64) -> Result<Effect, Error> {
        let ticket = self.ticket(id)?;
        let tx = Tx::new(ticket, tries, now, Exchange::Association, self.timing);
        let previous = self.live(id)?.previous;
        self.set(id, Phase::Association(tx))?;
        Ok(Effect::work(Work::SendAssociation(ticket, previous)))
    }

    /// Management TX completion for the original transmission. Responses
    /// and comeback transitions supersede delayed or duplicate TX status.
    ///
    /// # Errors
    /// Stale ticket or wrong phase.
    pub fn tx_status(&mut self, ticket: Ticket, acked: bool, now: u64) -> Result<Effect, Error> {
        let id = ticket.connection();
        let phase = self.phase(id)?;
        if matches!(phase, Phase::Split(_)) {
            return self.split_tx_status(ticket, acked, now);
        }
        let (mut tx, exchange) = match phase {
            Phase::Authentication(tx) => (tx, Exchange::Authentication(Algorithm::OPEN)),
            Phase::Association(tx) => (tx, Exchange::Association),
            _ => return Err(Error::Phase),
        };
        tx.acknowledged(ticket, acked, now, exchange)?;
        self.set(
            id,
            match exchange {
                Exchange::Authentication(_) => Phase::Authentication(tx),
                Exchange::Association => Phase::Association(tx),
            },
        )?;
        if acked {
            Ok(Effect::NONE)
        } else {
            self.expire(ticket, now)
        }
    }

    /// Receive a management frame already admitted by the shared PMF/key
    /// owner for the exact connection and link. Never accept a raw protected
    /// frame or infer cryptographic success from a frame-control bit.
    ///
    /// # Errors
    /// Wrong link/connection identity or malformed admitted response.
    pub fn receive(
        &mut self,
        source: RxLink,
        frame: &Admitted<'_>,
        scratch: &mut Scratch<'_>,
        now: u64,
    ) -> Result<Effect, Error> {
        let id = source.connection;
        let live = self.live(id)?;
        let addresses = frame.header.addresses;
        let subtype = frame.header.control.subtype();
        let disconnect = matches!(subtype, 10 | 12);
        // Management reception is not restricted to the primary link.
        // Auth/assoc exchanges are; admitted action and beacon frames
        // belong to any actually associated link. Group disconnect and
        // beacon traffic must use the broadcast address.
        let connected_management = matches!(subtype, 8 | 13);
        let group = disconnect || connected_management;
        if disconnect && frame.header.group() && addresses.receiver != [255; 6] {
            return Err(Error::Stale);
        }
        if !live.request.target.matches(
            source.id,
            source.lifetime,
            addresses.receiver,
            addresses.transmitter,
            addresses.bssid.ok_or(Error::Stale)?,
            group,
        ) {
            return Err(Error::Stale);
        }
        if frame.proof.as_ref().is_some_and(|proof| {
            proof.identity().scope
                != crate::rx_security::Scope::for_receiver(
                    live.request.peer_lifetime,
                    source.lifetime,
                    addresses.receiver,
                )
                || proof.traffic() != crate::rx_security::Traffic::Management
        }) {
            return Err(Error::Stale);
        }
        if live.request.authentication == AuthOwner::Firmware {
            return Ok(Effect::NONE);
        }
        if disconnect {
            if let Phase::Connected(assoc, _) = live.phase
                && assoc.links & (1 << source.id) == 0
            {
                return Err(Error::Stale);
            }
            let kind = if subtype == 10 {
                wire::DisconnectKind::Disassociation
            } else {
                wire::DisconnectKind::Deauthentication
            };
            if !(matches!(live.phase, Phase::Connected(..))
                || (kind == wire::DisconnectKind::Deauthentication
                    && source.id == live.request.target.primary()
                    && matches!(
                        live.phase,
                        Phase::Association(..) | Phase::Comeback(..) | Phase::Installing(..)
                    )))
            {
                return Ok(Effect::NONE);
            }
            return self.retire(id, Cause::Peer(kind, wire::reason(frame.body)?), false, now);
        }
        if connected_management && let Phase::Connected(assoc, _) = live.phase {
            if assoc.links & (1 << source.id) == 0 {
                return Err(Error::Stale);
            }
            // The original admitted frame continues to the real action
            // or beacon owner; it is not an authentication transition.
            return Ok(Effect::NONE);
        }
        if source.id != live.request.target.primary() {
            return Err(Error::Stale);
        }
        match (live.phase, subtype) {
            (Phase::Authentication(_), 11) => self.receive_auth(id, frame.body, now),
            (Phase::Split(mut state), 11) => {
                let AuthOwner::External(algorithm) = live.request.authentication else {
                    return Err(Error::Request);
                };
                if state.receive(algorithm, wire::Auth::parse(frame.body)?, now)? {
                    self.set(id, Phase::Split(state))?;
                    Ok(Effect::work(Work::ExternalFrame(state.exchange)))
                } else {
                    Ok(Effect::NONE)
                }
            }
            (Phase::External(ticket, _), 11) => {
                let auth = wire::Auth::parse(frame.body)?;
                if live.request.authentication == AuthOwner::External(auth.algorithm) {
                    // SAE/FT/FILS etc. belong entirely to the external
                    // cryptographic owner. The original body accompanies this.
                    Ok(Effect::work(Work::ExternalFrame(ticket)))
                } else {
                    Ok(Effect::NONE)
                }
            }
            (Phase::Association(tx), 1 | 3) => self.receive_assoc(id, tx, frame.body, scratch, now),
            _ => Ok(Effect::NONE),
        }
    }

    fn receive_auth(&mut self, id: ConnectionId, body: &[u8], now: u64) -> Result<Effect, Error> {
        let auth = wire::Auth::parse(body)?;
        match policy::authentication(
            Algorithm::OPEN,
            2,
            auth.algorithm,
            auth.transaction,
            auth.status,
            auth.encapsulated()?,
        ) {
            Authentication::Accepted => self.mark(id, now),
            Authentication::Rejected(status) => {
                self.retire(id, Cause::Rejected(status), false, now)
            }
            Authentication::Ignore | Authentication::Continue => Ok(Effect::NONE),
        }
    }

    fn receive_assoc(
        &mut self,
        id: ConnectionId,
        mut tx: Tx,
        body: &[u8],
        scratch: &mut Scratch<'_>,
        now: u64,
    ) -> Result<Effect, Error> {
        let response = wire::AssocResponse::parse(body)?;
        if response.status == 30
            && let Some(tu) = response.comeback
        {
            tx.ack_pending = false;
            tx.deadline = now.wrapping_add(policy::comeback_ms(tu));
            self.set(id, Phase::Comeback(tx))?;
            return Ok(Effect::notice(Notice::Comeback(id, tu)));
        }
        if response.status != 0 {
            return self.retire(id, Cause::Rejected(response.status), false, now);
        }
        let association = topology::association(response, &self.live(id)?.request.target, scratch)?;
        self.install(id, association, now)
    }

    /// Data admission that an exact pending port acknowledgment may publish.
    ///
    /// A concurrent revocation keeps the data gate closed even while the
    /// original outstanding open command still has to be joined.
    /// # Errors
    /// Foreign or superseded port ticket.
    pub fn pending_port_admission(&self, ticket: Ticket) -> Result<Admission, Error> {
        match self.phase(ticket.connection())? {
            Phase::Connected(_, Port::Opening(expected, _)) if expected == ticket => {
                Ok(Admission::Data)
            }
            Phase::Connected(_, Port::Revoking(expected, _) | Port::Closing(expected, _))
                if expected == ticket =>
            {
                Ok(Admission::ControlPort)
            }
            _ => Err(Error::Stale),
        }
    }

    fn install(&mut self, id: ConnectionId, assoc: Association, now: u64) -> Result<Effect, Error> {
        if !assoc.valid_for(&self.live(id)?.request.target) {
            return Err(Error::Request);
        }
        let ticket = self.ticket(id)?;
        self.set(
            id,
            Phase::Installing(ticket, self.driver_deadline(now), assoc),
        )?;
        Ok(Effect::work(Work::InstallAssociation(ticket, assoc)))
    }

    /// Terminal result of the exact published firmware SME command.
    ///
    /// # Errors
    /// Stale receipt, wrong phase or invalid negotiated association.
    pub fn firmware_result(
        &mut self,
        ticket: Ticket,
        result: Result<Association, u16>,
        now: u64,
    ) -> Result<Effect, Error> {
        let id = ticket.connection();
        let Phase::Firmware(expected, _) = self.phase(id)? else {
            return Err(Error::Phase);
        };
        if expected != ticket {
            return Err(Error::Stale);
        }
        match result {
            Ok(association) => {
                if association.valid_for(&self.live(id)?.request.target) {
                    self.install(id, association, now)
                } else {
                    self.retire(id, Cause::Driver, false, now)
                }
            }
            Err(status) => self.retire(id, Cause::Rejected(status), false, now),
        }
    }

    /// Acknowledge all negotiated peer/link and key-policy installation.
    /// No ordinary data producer is authorized by this completion alone.
    ///
    /// # Errors
    /// Stale ticket or wrong phase.
    pub fn installed(&mut self, ticket: Ticket, success: bool, now: u64) -> Result<Effect, Error> {
        let id = ticket.connection();
        let Phase::Installing(expected, _, association) = self.phase(id)? else {
            return Err(Error::Phase);
        };
        if expected != ticket {
            return Err(Error::Stale);
        }
        if !success {
            return self.retire(id, Cause::Driver, true, now);
        }
        let prior = self.live.as_mut().ok_or(Error::Stale)?.roamed_from.take();
        self.set(id, Phase::Connected(association, Port::Closed))?;
        let work = if self.live(id)?.request.security == Security::Open {
            self.port(id, true, now)?.work
        } else {
            Work::None
        };
        Ok(Effect {
            notice: Some(prior.map_or(Notice::Associated(id, association), |old| {
                Notice::Roamed(old, id, association)
            })),
            work,
        })
    }

    /// Request controlled-port authorization or revocation. The security
    /// owner must validate the exact association's completed key handshake
    /// before requesting open. This method does not install or inspect keys.
    ///
    /// # Errors
    /// Stale association or incompatible port transition.
    pub fn port(&mut self, id: ConnectionId, open: bool, now: u64) -> Result<Effect, Error> {
        let Phase::Connected(assoc, state) = self.phase(id)? else {
            return Err(Error::Phase);
        };
        match (state, open) {
            (Port::Open | Port::Opening(..), true)
            | (Port::Closed | Port::Closing(..) | Port::Revoking(..), false) => {
                return Ok(Effect::NONE);
            }
            (Port::Opening(ticket, deadline), false) => {
                self.set(
                    id,
                    Phase::Connected(assoc, Port::Revoking(ticket, deadline)),
                )?;
                return Ok(Effect::NONE);
            }
            (Port::Revoking(..) | Port::Closing(..), true) => return Err(Error::Busy),
            _ => {}
        }
        let ticket = self.ticket(id)?;
        let deadline = self.driver_deadline(now);
        self.set(
            id,
            Phase::Connected(
                assoc,
                if open {
                    Port::Opening(ticket, deadline)
                } else {
                    Port::Closing(ticket, deadline)
                },
            ),
        )?;
        Ok(Effect::work(Work::SetPort(ticket, open)))
    }

    /// Acknowledge actual driver controlled-port programming.
    ///
    /// # Errors
    /// Stale ticket or wrong phase.
    pub fn port_result(
        &mut self,
        ticket: Ticket,
        success: bool,
        now: u64,
    ) -> Result<Effect, Error> {
        let id = ticket.connection();
        let Phase::Connected(assoc, state) = self.phase(id)? else {
            return Err(Error::Phase);
        };
        let (expected, open) = match state {
            Port::Opening(expected, _) | Port::Revoking(expected, _) => (expected, true),
            Port::Closing(expected, _) => (expected, false),
            _ => return Err(Error::Phase),
        };
        if expected != ticket {
            return Err(Error::Stale);
        }
        if !success {
            return self.retire(id, Cause::Driver, true, now);
        }
        if matches!(state, Port::Revoking(..)) {
            // Join the original open command before submitting a close.
            // The host never admits data during this interval.
            let close = self.ticket(id)?;
            self.set(
                id,
                Phase::Connected(assoc, Port::Closing(close, self.driver_deadline(now))),
            )?;
            return Ok(Effect::work(Work::SetPort(close, false)));
        }
        self.set(
            id,
            Phase::Connected(assoc, if open { Port::Open } else { Port::Closed }),
        )?;
        Ok(Effect::notice(Notice::Port(id, open)))
    }

    /// Handle the exact armed timer. A stale/early callback is harmless.
    /// Driver failure/timeout closes admission and requires actual drainage.
    ///
    /// # Errors
    /// Identity exhaustion during an otherwise valid transition.
    pub fn expire(&mut self, ticket: Ticket, now: u64) -> Result<Effect, Error> {
        let Ok(phase) = self.phase(ticket.connection()) else {
            return Ok(Effect::NONE);
        };
        let Some((expected, time)) = phase.deadline() else {
            return Ok(Effect::NONE);
        };
        if expected != ticket || !policy::reached(now, time) {
            return Ok(Effect::NONE);
        }
        let id = ticket.connection();
        match phase {
            Phase::Authentication(tx) if tx.tries < policy::MAX_TRIES => {
                self.send_auth(id, tx.tries + 1, now)
            }
            Phase::Association(tx) | Phase::Comeback(tx) if tx.tries < policy::MAX_TRIES => {
                self.send_assoc(id, tx.tries + 1, now)
            }
            Phase::Split(mut state) => {
                if let Some(status) = state.rejected {
                    return self.retire(id, Cause::Rejected(status), false, now);
                }
                let AuthOwner::External(algorithm) = self.live(id)?.request.authentication else {
                    return Err(Error::Request);
                };
                let transmission = self.ticket(id)?;
                if let Some(previous) = state.retry(transmission, algorithm, self.timing, now) {
                    self.set(id, Phase::Split(state))?;
                    Ok(Effect::work(Work::RetrySplitAuthentication(
                        state.exchange,
                        previous,
                        transmission,
                    )))
                } else {
                    self.retire(id, Cause::Timeout, false, now)
                }
            }
            Phase::Draining(_, _, retirement) => {
                self.set(id, Phase::Draining(ticket, None, retirement))?;
                Ok(Effect::work(Work::Recover(ticket)))
            }
            Phase::Connected(..) | Phase::Installing(..) => {
                self.retire(id, Cause::Timeout, true, now)
            }
            _ => self.retire(id, Cause::Timeout, false, now),
        }
    }

    /// Disconnect a current attempt or association. Close admission before
    /// deauthentication, queue/BA/key retirement, or firmware commands.
    ///
    /// # Errors
    /// Stale connection or exhausted identity.
    pub fn disconnect(
        &mut self,
        id: ConnectionId,
        kind: wire::DisconnectKind,
        reason: u16,
        transmit: bool,
        now: u64,
    ) -> Result<Effect, Error> {
        if kind == wire::DisconnectKind::Disassociation
            && !matches!(self.phase(id)?, Phase::Connected(..))
        {
            return Err(Error::Phase);
        }
        if self.next.as_ref().is_some_and(|next| next.id == id) {
            self.cancel_replacement(Cause::Local(kind, reason));
            return Ok(Effect::NONE);
        }
        self.live(id)?;
        self.cancel_replacement(Cause::Local(kind, reason));
        self.retire(id, Cause::Local(kind, reason), transmit, now)
    }

    /// Retire the exact connection when its RF authorization ceases.
    ///
    /// Do not issue a terminal RF packet. An existing drain retains its
    /// original ticket, deadline, cause and notification identity, but
    /// loses permission to publish a terminal packet. Previously exposed
    /// packets still require their original physical retirement.
    /// # Errors
    /// Stale connection or exhausted identity.
    pub fn rf_lost(&mut self, id: ConnectionId, now: u64) -> Result<Effect, Error> {
        let phase = self.phase(id)?;
        self.cancel_replacement(Cause::Regulatory);
        if let Phase::Draining(ticket, deadline, mut retirement) = phase {
            if !retirement.transmit {
                return Ok(Effect::NONE);
            }
            retirement.transmit = false;
            self.set(id, Phase::Draining(ticket, deadline, retirement))?;
            return Ok(Effect::work(self.driver_work(ticket)?));
        }
        self.retire(id, Cause::Regulatory, false, now)
    }

    /// Administrative shutdown; a new up waits for the old drain.
    ///
    /// # Errors
    /// Identity exhaustion.
    pub fn down(&mut self, now: u64) -> Result<Effect, Error> {
        if self.admin != Admin::Removed {
            self.admin = Admin::Down;
        }
        self.cancel_replacement(Cause::Down);
        self.current().map_or(Ok(Effect::NONE), |id| {
            self.retire(id, Cause::Down, false, now)
        })
    }

    /// Terminal interface removal, including in-progress roam replacement.
    ///
    /// # Errors
    /// Identity exhaustion.
    pub fn remove(&mut self, now: u64) -> Result<Effect, Error> {
        self.admin = Admin::Removed;
        self.cancel_replacement(Cause::Removed);
        self.current().map_or(Ok(Effect::NONE), |id| {
            self.retire(id, Cause::Removed, false, now)
        })
    }

    const fn cancel_replacement(&mut self, cause: Cause) {
        if let Some(next) = &mut self.next {
            next.cancel = Some(cause);
        }
    }

    fn retire(
        &mut self,
        id: ConnectionId,
        cause: Cause,
        transmit: bool,
        now: u64,
    ) -> Result<Effect, Error> {
        let phase = self.phase(id)?;
        if matches!(phase, Phase::Draining(..)) {
            return Ok(Effect::NONE);
        }
        let ticket = self.ticket(id)?;
        let retirement = Retirement {
            cause,
            connected: phase.connected() || self.live(id)?.roamed_from.is_some(),
            transmit: transmit && !matches!(phase, Phase::Preparing(..)),
        };
        self.set(
            id,
            Phase::Draining(ticket, Some(self.driver_deadline(now)), retirement),
        )?;
        Ok(Effect::work(Work::Drain(ticket, retirement)))
    }

    /// Confirm actual complete owner retirement. Only this acknowledgment
    /// can release original BSS/link/packet/key/BA and firmware references.
    ///
    /// # Errors
    /// Stale ticket, wrong phase or exhausted replacement identity.
    pub fn drained(&mut self, ticket: Ticket, now: u64) -> Result<Effect, Error> {
        let id = ticket.connection();
        let Phase::Draining(expected, _, retirement) = self.phase(id)? else {
            return Err(Error::Phase);
        };
        if ticket != expected {
            return Err(Error::Stale);
        }
        let next_ticket = self
            .next
            .as_ref()
            .map(|next| next.id)
            .map(|id| self.ticket(id))
            .transpose()?;
        self.live = None;
        let autonomous = self
            .next
            .as_ref()
            .is_some_and(|next| next.firmware.is_some() && next.cancel.is_none());
        let notice = (!autonomous).then_some(Notice::Disconnected(id, retirement));
        let (Some(next), Some(ticket)) = (self.next.take(), next_ticket) else {
            return Ok(Effect {
                notice,
                work: Work::None,
            });
        };
        let deadline = self.driver_deadline(now);
        let (phase, work) = if let Some(cause) = next.cancel {
            // Candidate reservations belong to their exact lifetime even
            // when never published. Autonomous firmware roam may already
            // have created real firmware state. Retire both explicitly.
            let retirement = Retirement {
                cause,
                connected: false,
                transmit: next.firmware.is_some(),
            };
            (
                Phase::Draining(ticket, Some(deadline), retirement),
                Work::Drain(ticket, retirement),
            )
        } else if let Some(association) = next.firmware {
            (
                Phase::Installing(ticket, deadline, association),
                Work::InstallAssociation(ticket, association),
            )
        } else {
            (Phase::Preparing(ticket, deadline), Work::Prepare(ticket))
        };
        self.live = Some(Live {
            id: next.id,
            request: next.request,
            previous: Some(next.previous),
            roamed_from: autonomous.then_some(id),
            phase,
        });
        Ok(Effect { notice, work })
    }

    /// Publish an external authentication transmission. The external owner
    /// keeps the original body and consumes the exact transmission receipt;
    /// the distinct exchange ticket remains valid for terminal verification.
    ///
    /// # Errors
    /// Stale exchange, wrong algorithm, invalid transaction or body.
    pub fn external_transmit(
        &mut self,
        exchange: Ticket,
        auth: wire::Auth<'_>,
    ) -> Result<Effect, Error> {
        let id = exchange.connection();
        let Phase::External(expected, _) = self.phase(id)? else {
            return Err(Error::Phase);
        };
        if expected != exchange {
            return Err(Error::Stale);
        }
        let request = &self.live(id)?.request;
        if request.authentication != AuthOwner::External(auth.algorithm)
            || auth.transaction == 0
            || (auth.algorithm == Algorithm::SAE && auth.transaction > 2)
            || (auth.algorithm == Algorithm::EPPKE
                && request.target.mld()
                && !auth.has_multi_link())
        {
            return Err(Error::Request);
        }
        auth.encapsulated()?;
        let transmission = self.ticket(id)?;
        Ok(Effect::work(Work::SendExternalAuthentication(
            exchange,
            transmission,
        )))
    }

    /// Qualified terminal firmware SME disconnect indication.
    ///
    /// # Errors
    /// Stale connection or host-owned management exchange.
    pub fn firmware_disconnected(
        &mut self,
        id: ConnectionId,
        kind: wire::DisconnectKind,
        reason: u16,
        now: u64,
    ) -> Result<Effect, Error> {
        if self.live(id)?.request.authentication != AuthOwner::Firmware {
            return Err(Error::Request);
        }
        self.retire(id, Cause::Peer(kind, reason), false, now)
    }

    /// Retire the exact connection after a qualified connection-monitor loss.
    ///
    /// # Errors
    /// Stale connection or no installed association.
    pub fn connection_lost(&mut self, id: ConnectionId, now: u64) -> Result<Effect, Error> {
        if !matches!(self.phase(id)?, Phase::Connected(..)) {
            return Err(Error::Phase);
        }
        self.retire(id, Cause::Lost, false, now)
    }
}
