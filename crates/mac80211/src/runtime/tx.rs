// SPDX-License-Identifier: GPL-2.0-only
//! Station data/control-port TX admission and exact physical ownership.
//!
//! A radio shares one airtime scheduler across all admitted peers. A
//! connection owns its pairwise key table; queued packets retain their
//! original Ethernet owner, not a copied frame. A staged packet carries
//! the exact route, key programming epoch and scheduler attempt until
//! definite rollback or actual terminal retirement.

use core::{num::NonZeroU64, ops::DerefMut};
use wireless_ieee80211::msdu::EthernetHeader;

pub mod ba;
pub mod key;
pub mod queues;
pub use crate::tx_scheduler::{SequenceAssignment, SequenceRange, SequenceSource};
use key::KeyAuthority;

use crate::{
    mlme::{self, Admission, ConnectionId, RxLink},
    rx_security::{KeyEpoch, Keys, Scope},
    tx_scheduler::{
        self as tx, Ac, Cancel, Completion, OwnerId, OwnerSlot, PacketSlot, Policy, QueueId,
        QueueKey, QueueSlot, Receipt, Scheduler, Selection, StopReason, Ticket, Traffic,
    },
};

/// Failed composition step.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Foreign or retired connection, link, key, queue or physical attempt.
    Stale,
    /// The actual MLME association/port does not permit the traffic.
    Admission,
    /// The original Ethernet protocol or route is inconsistent.
    Protocol,
    /// No qualified live pairwise protection is available.
    Protection,
    /// Lower MAC scheduler error.
    Queue(tx::Error),
    /// Native MLME state transition error.
    Mlme(mlme::Error),
    /// Native TX Block Ack transition failure.
    Ba(crate::tx_ba::Error),
}

impl From<tx::Error> for Error {
    fn from(error: tx::Error) -> Self {
        Self::Queue(error)
    }
}

impl From<mlme::Error> for Error {
    fn from(error: mlme::Error) -> Self {
        Self::Mlme(error)
    }
}

/// A rejected original packet, not a copied or partially mapped substitute.
#[derive(Debug)]
pub struct Rejected<P> {
    /// Reason admission or cancellation failed.
    pub reason: Error,
    /// Original owner retained intact.
    pub packet: P,
}

/// Negotiated security policy, determined from the accepted connection
/// request and selected cipher, not from an arbitrary Ethernet packet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PortPolicy {
    /// Negotiated control-port protocol.
    pub ethertype: u16,
    /// The original control-port-no-encrypt policy.
    pub clear_control: bool,
    /// Ordinary data requires pairwise protection.
    pub protected_data: bool,
}

impl PortPolicy {
    pub(crate) fn protection<K: KeyAuthority>(
        self,
        keys: &K,
        selected: Option<KeyEpoch>,
        control: bool,
    ) -> Result<Protection, Error> {
        if !keys.available() || keys.receive_only() {
            return Err(Error::Protection);
        }
        if control && self.clear_control {
            return Ok(Protection::Clear);
        }
        if let Some(epoch) = selected
            && keys.epoch(epoch.identity().index) != Some(epoch)
        {
            return Err(Error::Protection);
        }
        match selected {
            Some(epoch) if keys.software_tx() => Ok(Protection::Software(epoch)),
            Some(epoch) => Ok(Protection::Hardware(epoch)),
            None if control || !self.protected_data => Ok(Protection::Clear),
            None => Err(Error::Protection),
        }
    }

    pub(crate) const fn receive(
        self,
        authorized: bool,
    ) -> (crate::rx_data::Port, crate::rx_data::Cleartext) {
        let port = crate::rx_data::Port {
            authorized,
            protocol: self.ethertype,
        };
        let cleartext = if self.protected_data {
            crate::rx_data::Cleartext::ControlPortOnly
        } else {
            crate::rx_data::Cleartext::Allowed
        };
        (port, cleartext)
    }
}

/// Origin-specific packet treatment. Only the dedicated control-port
/// enqueue path may set an explicit per-packet unencrypted request.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum Intent {
    #[default]
    Ethernet,
    Control {
        no_encrypt: bool,
        cookie: Option<NonZeroU64>,
    },
}

/// Original netlink control-port transmission parameters.
#[derive(Clone, Copy, Debug)]
pub struct ControlOptions {
    /// Explicit unencrypted transmission for this frame.
    pub no_encrypt: bool,
    /// Original accepted userspace status cookie, if requested.
    pub cookie: Option<NonZeroU64>,
    /// Scheduler clock in microseconds.
    pub now_us: u64,
}

impl Intent {
    const fn cookie(self) -> Option<NonZeroU64> {
        match self {
            Self::Ethernet => None,
            Self::Control { cookie, .. } => cookie,
        }
    }
}

/// Exact retired packet accounting and optional control-port status owner.
/// Not cloneable: one successful terminal transition yields one status.
#[derive(Debug)]
pub struct Terminal {
    route: Route,
    cookie: Option<NonZeroU64>,
    ethernet: bool,
    published: bool,
}

impl Terminal {
    /// Original host Ethernet receipt and whether a physical completion
    /// was joined. Netlink control frames (even without requested status)
    /// never contribute to the Linux netdev's transmit packet counters.
    #[must_use = "account the original netdev packet once"]
    pub const fn ethernet(&self) -> Option<(Route, bool)> {
        if self.ethernet {
            Some((self.route, self.published))
        } else {
            None
        }
    }

    /// Inspect the retained terminal status identity, if originally requested.
    /// Keep the owner until actual publication or definitive destination loss.
    /// The last flag says whether physical publication occurred; only an
    /// actually qualified hardware ACK may set ACK in a status report.
    #[must_use = "publish the actual original control-port status"]
    pub fn status(&self) -> Option<(Route, NonZeroU64, bool)> {
        self.cookie
            .map(|cookie| (self.route, cookie, self.published))
    }
}

/// Exclusive owner of TX encryption and packet-number space.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyOwner {
    /// Driver/firmware performs encryption and owns transmit PN.
    Hardware,
    /// Native MAC software crypto owns encryption and transmit PN.
    Software,
}

/// Required packet protection as seen by physical staging.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Protection {
    /// No encryption is permitted/required for this packet.
    Clear,
    /// Hardware must use the exact currently programmed key.
    Hardware(KeyEpoch),
    /// The host must use the exact software key and original ciphertext on retry.
    Software(KeyEpoch),
}

/// One original peer and its pairwise security/airtime ownership.
#[derive(Debug)]
pub struct Peer<K> {
    connection: ConnectionId,
    lifetime: NonZeroU64,
    owner: OwnerId,
    policy: PortPolicy,
    keys: K,
    selected_key: Option<KeyEpoch>,
}

impl<K: KeyAuthority> Peer<K> {
    /// Exact MLME connection owning this peer.
    #[must_use = "qualify operations by the original connection"]
    pub const fn connection(&self) -> ConnectionId {
        self.connection
    }

    /// Peer incarnation shared across its links and pairwise keys.
    #[must_use = "retain the original peer lifetime"]
    pub const fn lifetime(&self) -> NonZeroU64 {
        self.lifetime
    }

    /// Shared scheduler owner (one AC deficit for all links).
    #[must_use = "qualify scheduler accounting and drainage"]
    pub const fn owner(&self) -> OwnerId {
        self.owner
    }

    /// Original negotiated security policy, checked by the transport owner.
    #[must_use = "match the accepted association policy"]
    pub const fn policy(&self) -> PortPolicy {
        self.policy
    }

    /// Actual pairwise key owner.
    #[must_use = "validate the original programming epoch"]
    pub const fn keys(&self) -> &K {
        &self.keys
    }

    /// Program or retire keys through their existing native transactions.
    /// The caller serializes those operations with physical TX.
    pub const fn keys_mut(&mut self) -> &mut K {
        &mut self.keys
    }

    /// Select a definitively installed transmit key, or clear selection.
    /// Never select a staged, failed, or receive-only key.
    ///
    /// # Errors
    /// The selected key is not live or not qualified for TX.
    pub fn select_key(&mut self, index: Option<u8>) -> Result<(), Error> {
        if !self.keys.available() || self.keys.receive_only() {
            return Err(Error::Protection);
        }
        self.selected_key = index
            .map(|i| self.keys.epoch(i).ok_or(Error::Protection))
            .transpose()?;
        Ok(())
    }

    fn protection(&self, control: bool) -> Result<Protection, Error> {
        self.policy
            .protection(&self.keys, self.selected_key, control)
    }

    /// Request authorization only through the live MLME and selected key
    /// owner. An open request is not a driver acknowledgment.
    ///
    /// # Errors
    /// Foreign connection, missing required protection or invalid MLME phase.
    pub fn port(
        &self,
        station: &mut mlme::Station,
        open: bool,
        now: u64,
    ) -> Result<mlme::Effect, Error> {
        if station.current() != Some(self.connection) {
            return Err(Error::Stale);
        }
        if open {
            self.protection(false)?;
        }
        station.port(self.connection, open, now).map_err(Into::into)
    }

    fn check_source(&self, station: &mlme::Station, source: RxLink) -> Result<(), Error> {
        if self.connection != source.connection || station.current() != Some(self.connection) {
            return Err(Error::Stale);
        }
        let request = station.request(self.connection).ok_or(Error::Stale)?;
        if request.peer_lifetime != self.lifetime
            || request
                .target
                .link(source.id)
                .is_none_or(|link| link.lifetime != source.lifetime)
        {
            return Err(Error::Stale);
        }
        Ok(())
    }

    fn check(&self, station: &mlme::Station, route: Route) -> Result<(), Error> {
        self.check_source(station, route.source)?;
        let request = station.request(self.connection).ok_or(Error::Stale)?;
        if self.owner != route.owner || request.target.mld() != route.link.is_some() {
            return Err(Error::Stale);
        }
        Ok(())
    }

    /// The actual live receive policy for an exact associated link. Use it
    /// after resolving the original DMA owner, and again before deferred
    /// delivery; capture-time authorization is not delivery permission.
    ///
    /// RX authentication and replay remain owned by the qualified key table;
    /// the selected TX key does not prove that a received MPDU is authenticated.
    ///
    /// # Errors
    /// Foreign or retired link/peer, or no current association.
    pub fn receive_policy(
        &self,
        station: &mlme::Station,
        source: RxLink,
    ) -> Result<(crate::rx_data::Port, crate::rx_data::Cleartext), Error> {
        self.check_source(station, source)?;
        let authorized = match station.admission(source) {
            Admission::Closed => return Err(Error::Admission),
            Admission::ControlPort => false,
            Admission::Data => true,
        };
        Ok(self.policy.receive(authorized))
    }

    fn admit(&self, station: &mlme::Station, route: Route) -> Result<Protection, Error> {
        self.admit_intent(station, route, Intent::Ethernet)
    }

    fn admit_intent(
        &self,
        station: &mlme::Station,
        route: Route,
        intent: Intent,
    ) -> Result<Protection, Error> {
        self.check(station, route)?;
        if !self.keys.available() {
            return Err(Error::Protection);
        }
        let control = route.control();
        match station.admission(route.source) {
            Admission::Data => (),
            Admission::ControlPort if control => (),
            _ => return Err(Error::Admission),
        }
        if matches!(
            intent,
            Intent::Control {
                no_encrypt: true,
                ..
            }
        ) {
            return Ok(Protection::Clear);
        }
        self.protection(control)
    }
}

impl Peer<key::HardwareKeys> {
    /// Close all TX admission before borrowing the actual native key table.
    pub const fn revoke_hardware_keys(&mut self) {
        self.selected_key = None;
        self.keys.revoke();
    }

    /// Rejoin the original hardware key authority after definitive native
    /// programming. This driver's single active pairwise data key is
    /// derived from the table, never another separately installed key.
    ///
    /// # Errors
    /// Unavailable/foreign table or multiple simultaneously live data keys.
    /// On failure the original TX projection stays closed.
    pub fn refresh_hardware_keys<M>(&mut self, keys: &Keys<M>) -> Result<(), Error> {
        self.revoke_hardware_keys();
        self.keys.refresh(keys)?;
        let mut live = (0..4).filter_map(|index| self.keys.epoch(index));
        let epoch = live.next();
        if live.next().is_some() {
            self.revoke_hardware_keys();
            return Err(Error::Protection);
        }
        self.selected_key = epoch;
        Ok(())
    }
}

/// Exact native route, produced only by registering a queue for the actual
/// MLME topology. Legacy and explicit MLD zero never alias.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Route {
    owner: OwnerId,
    queue: QueueId,
    source: RxLink,
    link: Option<u8>,
    traffic: Traffic,
}

impl Route {
    /// Shared scheduler owner of this station.
    #[must_use = "route accounting to the exact original peer"]
    pub const fn owner(self) -> OwnerId {
        self.owner
    }

    /// Original scheduler queue.
    #[must_use = "use the exact registered queue"]
    pub const fn queue(self) -> QueueId {
        self.queue
    }

    /// Original MLME connection and physical link incarnation.
    #[must_use = "qualify against the original link before publication"]
    pub const fn source(self) -> RxLink {
        self.source
    }

    /// IEEE link identifier, or None for a legacy link.
    #[must_use = "distinguish legacy from explicit link zero"]
    pub const fn link(self) -> Option<u8> {
        self.link
    }

    /// Original traffic class.
    #[must_use = "use the original data or control-port classification"]
    pub const fn traffic(self) -> Traffic {
        self.traffic
    }

    /// Whether this route carries the negotiated control protocol.
    #[must_use = "apply separate control-port admission"]
    pub const fn control(self) -> bool {
        matches!(self.traffic, Traffic::ControlPort(_))
    }

    const fn key(self) -> QueueKey {
        QueueKey {
            owner: self.owner,
            link: self.link,
            traffic: self.traffic,
        }
    }
}

/// Original queue owner and immutable classification metadata.
#[derive(Debug)]
pub struct Packet<P> {
    route: Route,
    intent: Intent,
    owner: P,
}

impl<P> Packet<P> {
    /// Exact registered queue and link.
    #[must_use = "retain the original route across staging"]
    pub const fn route(&self) -> Route {
        self.route
    }

    /// Original control-port status cookie, if accepted with this packet.
    #[must_use = "retain the original notification credit"]
    pub const fn status_cookie(&self) -> Option<NonZeroU64> {
        self.intent.cookie()
    }

    /// Borrow the original packet owner.
    #[must_use = "inspect the original owner without copying it"]
    pub const fn packet(&self) -> &P {
        &self.owner
    }

    /// Dispose of a drained original packet outside the serialization lock.
    #[must_use = "retire the original packet owner"]
    pub fn retire(self) -> (P, Terminal) {
        (
            self.owner,
            Terminal {
                route: self.route,
                cookie: self.intent.cookie(),
                ethernet: matches!(self.intent, Intent::Ethernet),
                published: false,
            },
        )
    }
}

/// Private scheduler reservation, retained even on definite staging failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Reservation {
    route: Route,
    intent: Intent,
    ticket: Ticket,
}

impl Reservation {
    /// Exact route retained by the private packet.
    #[must_use = "revalidate the original route"]
    pub const fn route(self) -> Route {
        self.route
    }
    /// Original control-port status cookie carried by this reservation.
    #[must_use = "retain the original notification credit"]
    pub const fn status_cookie(self) -> Option<NonZeroU64> {
        self.intent.cookie()
    }
}

/// Selected packet removed from the software queue, but not published.
#[derive(Debug)]
#[must_use = "stage the original packet or cancel its exact reservation"]
pub struct Reserved<P> {
    reservation: Reservation,
    packet: P,
}

impl<P> Reserved<P> {
    /// Inspect the exact private reservation while retaining the packet.
    #[must_use = "prepare or cancel this exact original reservation"]
    pub const fn reservation(&self) -> Reservation {
        self.reservation
    }

    /// Move the original packet and receipt into the hardware staging owner.
    #[must_use = "retain both owners through DMA staging"]
    pub fn into_parts(self) -> (P, Reservation) {
        (self.packet, self.reservation)
    }
}

/// Exact physical publication attempt and required security programming.
///
/// Copying this metadata into descriptors does not duplicate packet ownership.
/// Only the original terminal owner discharges its receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use = "retain through definite rollback or terminal retirement"]
pub struct Publication {
    reservation: Reservation,
    receipt: Receipt,
    protection: Protection,
    aggregation: crate::tx_ba::TxDisposition,
    sequence: SequenceAssignment,
}

impl Publication {
    /// Original qualified packet route.
    #[must_use = "use the original station/link"]
    pub const fn route(self) -> Route {
        self.reservation.route
    }

    /// Original reservation retained by this physical attempt.
    #[must_use = "cancel the exact reservation when staging never becomes visible"]
    pub const fn reservation(self) -> Reservation {
        self.reservation
    }

    /// Whether the physical status owner must retain the original frame and
    /// obtain an actual terminal ACK result independently of DMA retirement.
    #[must_use = "request qualified physical TX status when required"]
    pub const fn status_requested(self) -> bool {
        self.reservation.intent.cookie().is_some()
    }

    /// Original control-port status cookie carried by this publication.
    #[must_use = "qualify the terminal notification credit before retirement"]
    pub const fn status_cookie(self) -> Option<NonZeroU64> {
        self.reservation.status_cookie()
    }

    /// Current agreement/aggregation owner for the exact sequence domain.
    /// Physical staging must additionally qualify the actual MPDU (e.g.
    /// `QoS`, fragments, receiver and acknowledgement policy) before aggregating.
    #[must_use = "use the actual negotiated aggregation owner"]
    pub const fn aggregation(self) -> crate::tx_ba::TxDisposition {
        self.aggregation
    }

    /// Actual sequence assignment for this original physical MPDU set.
    /// Hardware-translated traffic never consumes host sequence numbers.
    #[must_use = "program the original qualified sequence owner"]
    pub const fn sequence(self) -> SequenceAssignment {
        self.sequence
    }

    /// Exact encryption mode and key programming epoch for this attempt.
    #[must_use = "apply the qualified encryption mode and key"]
    pub const fn protection(self) -> Protection {
        self.protection
    }
}

/// Radio-wide owner of native TX queues. Storage is provided by the caller.
#[derive(Debug)]
pub struct Radio<P, O, Q, S> {
    scheduler: Scheduler<Packet<P>, O, Q, S>,
}

impl<P, O, Q, S> Radio<P, O, Q, S>
where
    O: DerefMut<Target = [OwnerSlot]>,
    Q: DerefMut<Target = [QueueSlot]>,
    S: DerefMut<Target = [PacketSlot<Packet<P>>]>,
{
    /// Construct the common radio scheduler from empty caller-owned arenas.
    ///
    /// # Errors
    /// Returns the original arenas if invalid or occupied.
    pub fn new(
        epoch: NonZeroU64,
        policy: Policy,
        owners: O,
        queues: Q,
        packets: S,
    ) -> Result<Self, tx::InvalidStorage<O, Q, S>> {
        Scheduler::new(epoch, policy, owners, queues, packets).map(|scheduler| Self { scheduler })
    }

    /// Register the actual current MLME peer. The caller retains precisely
    /// one returned owner per connection in its connection record.
    /// Sequence producers are explicitly selected for all sixteen TIDs and
    /// cannot change during this peer incarnation.
    ///
    /// # Errors
    /// Foreign connection, invalid control protocol or exhausted scheduler.
    pub fn register<M>(
        &mut self,
        station: &mlme::Station,
        id: ConnectionId,
        policy: PortPolicy,
        key_owner: KeyOwner,
        sequences: [SequenceSource; 16],
    ) -> Result<Peer<Keys<M>>, Error> {
        let request = station.request(id).ok_or(Error::Stale)?;
        let scope = Scope::Pairwise {
            peer: request.peer_lifetime,
        };
        let keys = match key_owner {
            KeyOwner::Hardware => Keys::new(scope, false),
            KeyOwner::Software => Keys::new_software(scope, false),
        };
        self.register_authority(station, id, policy, keys, sequences)
    }

    /// Register the original peer against its actual key authority.
    /// The hardware projection never allocates a duplicate key table.
    ///
    /// # Errors
    /// Foreign connection or key scope, invalid policy or exhausted storage.
    pub fn register_authority<K: KeyAuthority>(
        &mut self,
        station: &mlme::Station,
        id: ConnectionId,
        policy: PortPolicy,
        keys: K,
        sequences: [SequenceSource; 16],
    ) -> Result<Peer<K>, Error> {
        if station.current() != Some(id) {
            return Err(Error::Stale);
        }
        if policy.ethertype < 1536 {
            return Err(Error::Protocol);
        }
        let request = station.request(id).ok_or(Error::Stale)?;
        let lifetime = request.peer_lifetime;
        if keys.scope() != (Scope::Pairwise { peer: lifetime }) || keys.receive_only() {
            return Err(Error::Protection);
        }
        Ok(Peer {
            connection: id,
            lifetime,
            owner: self.scheduler.add_peer(lifetime, sequences)?,
            policy,
            keys,
            selected_key: None,
        })
    }

    /// Allocate an exact station queue. Management is not data and uses the
    /// separate MLME TX owner; it cannot bypass this admission path.
    ///
    /// # Errors
    /// Foreign link/peer, management class, duplicate queue or capacity.
    pub fn add_queue<K: KeyAuthority>(
        &mut self,
        peer: &Peer<K>,
        station: &mlme::Station,
        link_id: u8,
        traffic: Traffic,
    ) -> Result<Route, Error> {
        if station.current() != Some(peer.connection) || traffic == Traffic::Management {
            return Err(Error::Stale);
        }
        let request = station.request(peer.connection).ok_or(Error::Stale)?;
        let link = request.target.link(link_id).ok_or(Error::Stale)?;
        if request.peer_lifetime != peer.lifetime {
            return Err(Error::Stale);
        }
        let number = request.target.mld().then_some(link_id);
        let source = RxLink {
            connection: peer.connection,
            id: link_id,
            lifetime: link.lifetime,
        };
        let queue = self.scheduler.add_queue(QueueKey {
            owner: peer.owner,
            link: number,
            traffic,
        })?;
        Ok(Route {
            owner: peer.owner,
            queue,
            source,
            link: number,
            traffic,
        })
    }

    fn check_route(&self, route: Route) -> Result<(), Error> {
        if self.scheduler.key(route.queue)? != route.key() {
            return Err(Error::Stale);
        }
        Ok(())
    }

    /// Admit an original Ethernet owner, classifying the actual header
    /// supplied by the packet adapter. Control protocol never enters a data
    /// FIFO; ordinary protocol never enters the control FIFO.
    ///
    /// # Errors
    /// Retains the incoming owner on invalid header, stale route, closed
    /// port, unavailable protection or capacity exhaustion.
    pub fn enqueue<K: KeyAuthority>(
        &mut self,
        peer: &Peer<K>,
        station: &mlme::Station,
        route: Route,
        packet: P,
        header: impl FnOnce(&P) -> Option<EthernetHeader>,
        now: u64,
    ) -> Result<(), Rejected<P>> {
        self.enqueue_intent(
            peer,
            station,
            route,
            packet,
            header,
            (now, Intent::Ethernet),
        )
    }

    /// Enqueue an original netlink control-port packet, with the explicit
    /// per-frame no-encrypt flag retained across reservations and retries.
    /// Preauthentication is ordinary data admission, not a closed-port bypass.
    ///
    /// # Errors
    /// The original packet is returned on wrong `EtherType`, route, security
    /// or capacity. The flag is not an over-the-air no-ACK instruction.
    pub fn enqueue_control<K: KeyAuthority>(
        &mut self,
        peer: &Peer<K>,
        station: &mlme::Station,
        route: Route,
        packet: P,
        header: impl FnOnce(&P) -> Option<EthernetHeader>,
        options: ControlOptions,
    ) -> Result<(), Rejected<P>> {
        self.enqueue_intent(
            peer,
            station,
            route,
            packet,
            header,
            (
                options.now_us,
                Intent::Control {
                    no_encrypt: options.no_encrypt,
                    cookie: options.cookie,
                },
            ),
        )
    }

    fn enqueue_intent<K: KeyAuthority>(
        &mut self,
        peer: &Peer<K>,
        station: &mlme::Station,
        route: Route,
        packet: P,
        header: impl FnOnce(&P) -> Option<EthernetHeader>,
        options: (u64, Intent),
    ) -> Result<(), Rejected<P>> {
        let (now, intent) = options;
        let valid = self.check_route(route).and_then(|()| {
            let header = header(&packet).ok_or(Error::Protocol)?;
            if (header.protocol == peer.policy.ethertype) != route.control() {
                return Err(Error::Protocol);
            }
            if matches!(intent, Intent::Control { .. })
                && header.protocol != peer.policy.ethertype
                && header.protocol != 0x88c7
            {
                return Err(Error::Protocol);
            }
            peer.admit_intent(station, route, intent).map(|_| ())
        });
        if let Err(reason) = valid {
            return Err(Rejected { reason, packet });
        }
        self.scheduler
            .enqueue(
                route.queue,
                Packet {
                    route,
                    intent,
                    owner: packet,
                },
                now,
            )
            .map_err(|rejected| Rejected {
                reason: rejected.reason.into(),
                packet: rejected.packet.owner,
            })
    }

    /// Begin one bounded radio scheduler round.
    #[must_use = "respect AC round admission"]
    pub fn start_round(&mut self, ac: Ac) -> bool {
        self.scheduler.start_round(ac)
    }

    /// Select an original queue through the common airtime scheduler.
    ///
    /// # Errors
    /// Inconsistent scheduler storage.
    pub fn next_queue(&mut self, ac: Ac) -> Result<Selection, Error> {
        self.scheduler.next_queue(ac).map_err(Into::into)
    }

    /// Inspect the exact route of the selected queued owner. No external
    /// station index or numeric link ID is sufficient to reconstruct it.
    ///
    /// # Errors
    /// Stale or empty queue.
    pub fn route(&self, queue: QueueId) -> Result<Route, Error> {
        Ok(self.scheduler.head(queue)?.route)
    }

    /// Release the selected queue after a driver dequeue burst.
    ///
    /// # Errors
    /// Stale queue or no current selection.
    pub fn return_queue(&mut self, queue: QueueId, now: u64) -> Result<(), Error> {
        self.scheduler.return_queue(queue, now).map_err(Into::into)
    }

    /// Reserve one original owner only while its actual MLME and key state
    /// admit it. AQL estimates are obtained from the original packet.
    ///
    /// # Errors
    /// Stale route, closed port, unavailable key or scheduler rejection.
    pub fn reserve<K: KeyAuthority>(
        &mut self,
        peer: &Peer<K>,
        station: &mlme::Station,
        queue: QueueId,
        estimate: impl FnOnce(&P) -> u32,
    ) -> Result<Reserved<P>, Error> {
        let head = self.scheduler.head(queue)?;
        let (route, intent) = (head.route, head.intent);
        peer.admit_intent(station, route, intent)?;
        let (packet, ticket) = self
            .scheduler
            .reserve(queue, |packet| estimate(&packet.owner))?
            .into_parts();
        Ok(Reserved {
            reservation: Reservation {
                route,
                intent,
                ticket,
            },
            packet: packet.owner,
        })
    }

    /// Allocate the actual host sequence geometry of the original reserved
    /// owner, only when its TID is host-owned.
    ///
    /// The physical owner supplies the number of independent sequence
    /// numbers (one per MSDU/aggregate MPDU or fragment group, not descriptor).
    /// It must retain the complete original emission set and validate actual
    /// BA window admission. Repeated preparation with the same count is
    /// idempotent; definite rollback preserves this exact range. Cancellation
    /// returns/restores the unencoded original Ethernet owner, abandoning the
    /// allocation rather than reusing its numbers or ciphertext.
    ///
    /// # Errors
    /// Stale, stopped or non-host reservation, or invalid/changed geometry.
    pub fn assign_sequences<K: KeyAuthority>(
        &mut self,
        peer: &Peer<K>,
        station: &mlme::Station,
        reservation: Reservation,
        count: core::num::NonZeroU16,
    ) -> Result<SequenceRange, Error> {
        if self.scheduler.reserved_queue(reservation.ticket)? != reservation.route.queue {
            return Err(Error::Stale);
        }
        peer.admit_intent(station, reservation.route, reservation.intent)?;
        self.scheduler
            .assign_sequences(reservation.ticket, count)
            .map_err(Into::into)
    }

    /// Bind an immutable physical attempt to the current protection epoch
    /// before DMA descriptor staging. No visibility is permitted yet.
    ///
    /// # Errors
    /// Stale or unauthorized reservation, unavailable key or stopped queue.
    pub fn prepare<K: KeyAuthority>(
        &self,
        peer: &Peer<K>,
        station: &mlme::Station,
        reservation: Reservation,
    ) -> Result<Publication, Error> {
        if self.scheduler.reserved_queue(reservation.ticket)? != reservation.route.queue {
            return Err(Error::Stale);
        }
        let protection = peer.admit_intent(station, reservation.route, reservation.intent)?;
        let receipt = self.scheduler.prepare_publication(reservation.ticket)?;
        let aggregation = self.scheduler.ba_disposition(reservation.route.queue)?;
        if matches!(
            aggregation,
            crate::tx_ba::TxDisposition::Held | crate::tx_ba::TxDisposition::Closed
        ) {
            return Err(Error::Queue(tx::Error::Stopped));
        }
        Ok(Publication {
            reservation,
            receipt,
            protection,
            aggregation,
            sequence: self.scheduler.sequence_assignment(reservation.ticket)?,
        })
    }

    /// Revalidate the exact MLME and key epoch immediately before physical
    /// publication. The RF/inventory owner also validates under the same gate.
    ///
    /// # Errors
    /// Stale or blocked publication; no ownership changes.
    pub fn validate<K: KeyAuthority>(
        &self,
        peer: &Peer<K>,
        station: &mlme::Station,
        publication: Publication,
    ) -> Result<(), Error> {
        if self.prepare(peer, station, publication.reservation)? != publication {
            return Err(Error::Stale);
        }
        Ok(())
    }

    /// Arm an already validated complete physical batch. The closure
    /// resolves each route to its actual live control and key owners,
    /// validating RF/inventory under the same serialization as the doorbell.
    /// Rejection is atomic, including duplicate original reservations.
    ///
    /// # Errors
    /// First invalid admission, stale or duplicate physical attempt.
    pub fn arm_batch<'a, K: KeyAuthority + 'a, R>(
        &mut self,
        items: &[R],
        publication_of: impl Fn(&R) -> Publication,
        mut resolve: impl FnMut(&R) -> Result<(&'a Peer<K>, &'a mlme::Station), Error>,
    ) -> Result<(), Error> {
        for item in items {
            let (peer, station) = resolve(item)?;
            self.validate(peer, station, publication_of(item))?;
        }
        self.scheduler
            .arm_batch_by(items, |item| publication_of(item).receipt)
            .map_err(Into::into)
    }

    /// Undo arming only on definite never-visible publication.
    ///
    /// # Errors
    /// Stale or unarmed receipt. Ownership and credits remain unchanged.
    pub fn rollback_unpublished(&mut self, publication: Publication) -> Result<Reservation, Error> {
        self.scheduler.rollback_unpublished(publication.receipt)?;
        Ok(publication.reservation)
    }

    /// Cancel with the exact returned original owner. Requeue only an
    /// original Ethernet owner restored by staging, never mutated ciphertext.
    ///
    /// # Errors
    /// Stale or still armed reservation; returns original packet intact.
    pub fn cancel(
        &mut self,
        reservation: Reservation,
        packet: P,
        how: Cancel,
        now: u64,
    ) -> Result<Option<Packet<P>>, Rejected<P>> {
        let reason = match self.scheduler.reserved_queue(reservation.ticket) {
            Ok(queue) if queue == reservation.route.queue => None,
            Ok(_) => Some(Error::Stale),
            Err(error) => Some(error.into()),
        };
        if let Some(reason) = reason {
            return Err(Rejected { reason, packet });
        }
        self.scheduler
            .cancel(
                reservation.ticket,
                Packet {
                    route: reservation.route,
                    intent: reservation.intent,
                    owner: packet,
                },
                how,
                now,
            )
            .map_err(|r| Rejected {
                reason: r.reason.into(),
                packet: r.packet.owner,
            })
    }

    /// Cancel a private packet without splitting its linear reservation
    /// into separately retained packet and ticket. On rejection the
    /// complete original owner remains in the caller's slot, including its
    /// exact intent.
    ///
    /// # Errors
    /// Foreign or still armed reservation.
    pub fn cancel_reserved(
        &mut self,
        slot: &mut Option<Reserved<P>>,
        how: Cancel,
        now: u64,
    ) -> Result<Option<Packet<P>>, Error> {
        let (packet, reservation) = slot.take().ok_or(Error::Stale)?.into_parts();
        self.cancel(reservation, packet, how, now)
            .map_err(|rejected| {
                *slot = Some(Reserved {
                    reservation,
                    packet: rejected.packet,
                });
                rejected.reason
            })
    }

    /// Terminal physical ownership retirement, once per original packet.
    /// The adapter retains the original packet until all DMA/firmware owners
    /// retire or a proven device fence. No ACK is inferred from this method.
    ///
    /// # Errors
    /// Stale, duplicate or unarmed receipt.
    pub fn complete(
        &mut self,
        publication: Publication,
        completion: Completion,
        now: u64,
    ) -> Result<Terminal, Error> {
        self.scheduler
            .complete(publication.receipt, completion, now)?;
        Ok(Terminal {
            route: publication.route(),
            cookie: publication.reservation.intent.cookie(),
            ethernet: matches!(publication.reservation.intent, Intent::Ethernet),
            published: true,
        })
    }

    /// Retire the original physical owner after a proven device fence.
    ///
    /// Handles both unarmed private staging and armed/ambiguous publication.
    /// The caller retains the recovered original packet until this transition
    /// succeeds. Fenced cancellation never qualifies a positive ACK, even
    /// if the packet could have reached the hardware before the fence.
    ///
    /// # Errors
    /// Stale or already retired physical attempt.
    pub fn discard_after_fence(&mut self, publication: Publication) -> Result<Terminal, Error> {
        self.scheduler.discard_after_fence(publication.receipt)?;
        Ok(Self::discarded(publication))
    }

    /// Retire a definitely never-visible returned physical owner.
    ///
    /// # Errors
    /// Stale receipt or still armed reservation. The original owner
    /// remains with the caller; no ACK may be inferred.
    pub fn discard_unpublished(&mut self, publication: Publication) -> Result<Terminal, Error> {
        self.scheduler.discard_unpublished(publication.receipt)?;
        Ok(Self::discarded(publication))
    }

    const fn discarded(publication: Publication) -> Terminal {
        Terminal {
            route: publication.route(),
            cookie: publication.reservation.intent.cookie(),
            ethernet: matches!(publication.reservation.intent, Intent::Ethernet),
            published: false,
        }
    }

    /// Synchronize a queue with actual current MLME/key admission without
    /// clearing independent hardware, BA, channel or recovery stops.
    ///
    /// # Errors
    /// Stale/foreign route or scheduler failure.
    pub fn synchronize<K: KeyAuthority>(
        &mut self,
        peer: &Peer<K>,
        station: &mlme::Station,
        route: Route,
        now: u64,
    ) -> Result<(), Error> {
        self.check_route(route)?;
        peer.check(station, route)?;
        self.scheduler.stop_queue(
            route.queue,
            StopReason::Authorization,
            peer.admit(station, route).is_err(),
            now,
        )?;
        Ok(())
    }

    /// Apply an independent physical/aggregation/power-save stop.
    ///
    /// # Errors
    /// Stale route, or unauthorized attempt to override the port stop.
    pub fn stop(
        &mut self,
        route: Route,
        reason: StopReason,
        stopped: bool,
        now: u64,
    ) -> Result<(), Error> {
        if matches!(reason, StopReason::Authorization | StopReason::Aggregation) {
            return Err(Error::Admission);
        }
        self.check_route(route)?;
        self.scheduler
            .stop_queue(route.queue, reason, stopped, now)
            .map_err(Into::into)
    }

    /// Close one link/TID queue before retiring the exact link incarnation.
    ///
    /// # Errors
    /// Stale queue.
    pub fn close_queue(&mut self, route: Route) -> Result<(), Error> {
        self.check_route(route)?;
        self.scheduler.close_queue(route.queue).map_err(Into::into)
    }

    /// Close all queues of one original peer before physical fencing.
    ///
    /// # Errors
    /// Stale scheduler owner.
    pub fn close<K: KeyAuthority>(&mut self, peer: &Peer<K>) -> Result<(), Error> {
        self.scheduler.close_owner(peer.owner).map_err(Into::into)
    }

    /// Enumerate all remaining queues of the original peer during teardown.
    ///
    /// # Errors
    /// Stale peer.
    pub fn queues<K: KeyAuthority>(
        &self,
        peer: &Peer<K>,
    ) -> Result<impl Iterator<Item = QueueId> + '_, Error> {
        self.scheduler.owner_queues(peer.owner).map_err(Into::into)
    }

    /// Drain one stopped/closed software FIFO without disposing under locks.
    ///
    /// # Errors
    /// Foreign queue or still running admission.
    pub fn drain<K: KeyAuthority>(
        &mut self,
        peer: &Peer<K>,
        queue: QueueId,
    ) -> Result<Option<Packet<P>>, Error> {
        if self.scheduler.key(queue)?.owner != peer.owner {
            return Err(Error::Stale);
        }
        self.scheduler.drain(queue).map_err(Into::into)
    }

    /// Retire an exactly closed and drained queue, including its flight credits.
    ///
    /// # Errors
    /// Foreign queue or unresolved packet/selection owners.
    pub fn retire_queue<K: KeyAuthority>(
        &mut self,
        peer: &Peer<K>,
        queue: QueueId,
    ) -> Result<(), Error> {
        if self.scheduler.key(queue)?.owner != peer.owner {
            return Err(Error::Stale);
        }
        self.scheduler.retire_queue(queue).map_err(Into::into)
    }

    /// Retire a peer only after every queue and physical owner has drained.
    /// Returns the original key table for explicit material retirement.
    ///
    /// # Errors
    /// Stale or not fully drained; the original peer remains in its slot.
    pub fn retire<K: KeyAuthority>(&mut self, peer: &mut Option<Peer<K>>) -> Result<K, Error> {
        let owner = peer.as_ref().ok_or(Error::Stale)?.owner;
        self.scheduler.retire_owner(owner)?;
        Ok(peer.take().ok_or(Error::Stale)?.keys)
    }

    /// Device-wide pending estimated airtime (microseconds).
    #[must_use = "inspect pending physical ownership"]
    pub const fn pending_us(&self) -> u64 {
        self.scheduler.total_pending_us()
    }
}
