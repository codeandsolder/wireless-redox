// SPDX-License-Identifier: GPL-2.0-only
//! Live station control-port transport and original frame ownership.
//!
//! The physical receive owner has already authenticated and replay-checked
//! the frame. Revalidate the actual MLME, link and interface incarnation at
//! publication; RX crypto evidence is not inferred from the selected TX key.

use core::{
    fmt,
    num::NonZeroU64,
    ops::{DerefMut, Range},
};
use wireless_ieee80211::{msdu::EthernetHeader, scatter::Span};
use wireless_mac80211::runtime::tx::key::KeyAuthority;
use wireless_mac80211::{
    mlme::{self, ConnectionId, RxLink},
    runtime::tx::{self as mac, Peer, PortPolicy, Radio, Route},
    rx_data::{Cleartext, Port},
    rx_security::Keys,
    tx_scheduler::{OwnerSlot, PacketSlot, QueueSlot},
};

use crate::{
    dispatch::{
        Command, Error, Operation, Result, Socket, Target,
        operations::ControlFrame,
        replies::{ControlRx, ControlStatus},
        station::{ControlPort, PortTransport},
    },
    inventory::{
        Activation, InterfaceView, LinkId, LinkNumber, Namespace, ProfileSource, Registry, Selector,
    },
    runtime::connection::Connection,
};

pub mod ap;
pub mod status;

/// IEEE 802.1X PAE group address.
pub const PAE_GROUP: [u8; 6] = [1, 0x80, 0xc2, 0, 0, 3];
/// RSN preauthentication `EtherType`.
pub const PREAUTH: u16 = 0x88c7;

/// Retained transport authority of one accepted station association.
#[derive(Clone, Copy, Debug)]
pub struct Binding {
    activation: Activation,
    connection: ConnectionId,
    namespace: Namespace,
    socket: Option<Socket>,
    port: ControlPort,
    security: PortPolicy,
}

/// Exact original status destination, shared by both association roles.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StatusTarget {
    activation: Activation,
    namespace: Namespace,
    source: StatusSource,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StatusSource {
    Station(ConnectionId),
    Ap(wireless_mac80211::ap::lifecycle::LinkIdentity),
}

impl From<Binding> for StatusTarget {
    fn from(binding: Binding) -> Self {
        Self {
            activation: binding.activation,
            namespace: binding.namespace,
            source: StatusSource::Station(binding.connection),
        }
    }
}

impl StatusTarget {
    fn matches(self, route: Route<mac::Source>) -> bool {
        match (self.source, route.source()) {
            (StatusSource::Station(connection), mac::Source::Station(source)) => {
                connection == source.connection
            }
            (StatusSource::Ap(link), mac::Source::Ap(source)) => {
                link == source.link
                    && source.association.interface() == self.activation.interface().wire()
            }
            _ => false,
        }
    }

    fn status<'a, P: ProfileSource>(
        self,
        registry: &Registry<'_, P>,
        terminal: &mac::Terminal,
        frame: Span<'a>,
        acked: bool,
    ) -> Result<Option<ControlStatus<'a>>> {
        let Some((route, cookie, published)) = terminal.status() else {
            return Ok(None);
        };
        if !self.matches(route) {
            return Err(Error::STALE);
        }
        if acked && !published {
            return Err(Error::PROTOCOL);
        }
        let interface = registry.terminal_interface(self.namespace, self.activation.interface())?;
        Ok(Some(ControlStatus {
            interface,
            namespace: self.namespace,
            cookie,
            frame,
            acked,
        }))
    }
}

/// Actual native station/key owner and physical receive or transmit link.
#[derive(Debug)]
pub struct Link<'a, K> {
    /// Original station MLME.
    pub station: &'a mlme::Station,
    /// Original associated peer.
    pub peer: &'a Peer<K>,
    /// Actual link identity captured by the producer.
    pub source: RxLink,
}

/// Delivery decision for a fully qualified frame. Netlink is exclusive:
/// failure to deliver to its original socket must not fall back to Ethernet.
#[derive(Clone, Copy, Debug)]
pub enum Delivery {
    /// Transfer the original Ethernet owner, rewriting only the destination
    /// for the negotiated control protocol (avoid forwarding through bridge).
    Ethernet(EthernetHeader),
    /// Deliver only to the exact original socket incarnation.
    Netlink(ControlRx),
}

/// Exact shared identities that a physical RX owner must match before
/// borrowing the negotiated receive policy and selecting a destination.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReceiveIdentity {
    /// Original inventory link, not an IEEE or firmware number alone.
    pub link: LinkId,
    /// Original shared peer/key lifetime.
    pub peer_lifetime: NonZeroU64,
    /// Local link address.
    pub local: [u8; 6],
    /// Remote link address.
    pub remote: [u8; 6],
    source: mac::Source,
    namespace: Namespace,
    transport: PortTransport,
    socket: Option<Socket>,
}

/// Scoped ordered receive policy. Constructed only by the live association.
#[derive(Debug)]
pub struct Receive<'a> {
    interface: InterfaceView,
    role: ReceiveRole<'a>,
    transport: PortTransport,
    socket: Option<Socket>,
    link: Option<u8>,
    identity: ReceiveIdentity,
    port: Port,
    cleartext: Cleartext,
}

#[derive(Debug)]
enum ReceiveRole<'a> {
    Station(&'a mlme::Request),
    Ap,
}

impl Receive<'_> {
    /// Convert an AP receive scope to an owned scope that does not retain
    /// the temporary original-link borrow used to validate its identity.
    /// Station scopes continue to borrow their exact MLME request.
    #[must_use = "retain the validated AP scope for receive admission"]
    pub const fn into_owned_ap(self) -> Option<Receive<'static>> {
        if !matches!(self.role, ReceiveRole::Ap) {
            return None;
        }
        Some(Receive {
            interface: self.interface,
            role: ReceiveRole::Ap,
            transport: self.transport,
            socket: self.socket,
            link: self.link,
            identity: self.identity,
            port: self.port,
            cleartext: self.cleartext,
        })
    }

    /// Whether this scope belongs to an actual AP association.
    #[must_use = "qualify the original physical receive role"]
    pub const fn is_ap(&self) -> bool {
        matches!(self.role, ReceiveRole::Ap)
    }

    const fn local(&self) -> [u8; 6] {
        match self.role {
            ReceiveRole::Station(original) => original.target.local().bytes(),
            ReceiveRole::Ap => self.identity.local,
        }
    }

    /// Physical route identity for matching an authenticated MPDU.
    #[must_use = "match the exact original physical peer and VDEV"]
    pub const fn identity(&self) -> ReceiveIdentity {
        self.identity
    }

    /// Authorization and cleartext requirements for ordered admission.
    #[must_use = "apply before replay commitment and delivery"]
    pub const fn policy(&self) -> (Port, Cleartext) {
        (self.port, self.cleartext)
    }

    /// Select the exclusive negotiated delivery destination of an admitted
    /// frame, preserving its original payload.
    ///
    /// # Errors
    /// Unauthorized frame, invalid control destination or missing socket.
    pub fn deliver(&self, header: EthernetHeader, protected: bool) -> Result<Delivery> {
        let delivery = self
            .cleartext
            .admit(protected, self.port)
            .map_err(|_| Error::PERMISSION)?;
        delivery
            .check(header.protocol)
            .map_err(|_| Error::PERMISSION)?;
        let local = self.local();
        let control = delivery.control(header.protocol);
        if control {
            let destination = header.destination;
            let allowed = destination == PAE_GROUP
                || destination == local
                || match self.role {
                    ReceiveRole::Station(original) => (0..15)
                        .filter_map(|id| original.target.link(id))
                        .any(|l| l.local.bytes() == destination),
                    ReceiveRole::Ap => false,
                };
            if !allowed
                || matches!(self.role, ReceiveRole::Ap) && header.source != self.identity.remote
            {
                return Err(Error::PERMISSION);
            }
        }
        if let PortTransport::Netlink { no_preauth } = self.transport
            && (control || (header.protocol == PREAUTH && !no_preauth))
        {
            return Ok(Delivery::Netlink(ControlRx {
                interface: self.interface,
                socket: self.socket.ok_or(Error::STALE)?,
                link: self.link,
                header,
                unencrypted: !protected,
            }));
        }
        let mut header = header;
        if control {
            header.destination = local;
        }
        Ok(Delivery::Ethernet(header))
    }
}

/// Qualified netlink TX request. Build an original Ethernet skb once from
/// these fields; the frame payload still borrows the accepted request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Transmit<'a, L = RxLink> {
    header: EthernetHeader,
    payload: &'a [u8],
    no_encrypt: bool,
    status: bool,
    route: Route<L>,
    destination: StatusTarget,
}

impl<L: Copy> Transmit<'_, L> {
    /// Exact Ethernet header selected by live MLME and original request.
    #[must_use = "construct the original skb with this header"]
    pub const fn header(&self) -> EthernetHeader {
        self.header
    }

    /// Original netlink payload, excluding the Ethernet header.
    #[must_use = "construct the original skb without extra copies"]
    pub const fn payload(&self) -> &[u8] {
        self.payload
    }

    /// Whether a terminal TX status cookie was requested.
    #[must_use = "retain actual status ownership for this request"]
    pub const fn status_requested(&self) -> bool {
        self.status
    }

    /// Explicit unencrypted request, not the current selected key mode.
    #[must_use = "preserve the accepted control port intent"]
    pub const fn no_encrypt(&self) -> bool {
        self.no_encrypt
    }

    /// Exact original native route for the allocated skb.
    #[must_use = "keep the original link and traffic identity"]
    pub const fn route(&self) -> Route<L> {
        self.route
    }
}

impl<'a, L: Copy + Into<mac::Source>> Transmit<'a, L> {
    /// Retain the original role-qualified request in a shared producer.
    #[must_use = "retain the original role and destination"]
    pub fn erase(self) -> Transmit<'a, mac::Source> {
        Transmit {
            header: self.header,
            payload: self.payload,
            no_encrypt: self.no_encrypt,
            status: self.status,
            route: self.route.erase(),
            destination: self.destination,
        }
    }
}

impl<'a> Transmit<'a, mac::Source> {
    /// Recover the original station request, without changing its identity.
    ///
    /// # Errors
    /// The original request belongs to an AP association.
    pub fn station(self) -> Result<Transmit<'a>> {
        Ok(Transmit {
            header: self.header,
            payload: self.payload,
            no_encrypt: self.no_encrypt,
            status: self.status,
            route: self.route.station().map_err(super::station::mac_error)?,
            destination: self.destination,
        })
    }

    /// Recover the original AP request, without changing its identity.
    ///
    /// # Errors
    /// The original request belongs to a station association.
    pub fn ap(self) -> Result<Transmit<'a, mac::ApSource>> {
        Ok(Transmit {
            header: self.header,
            payload: self.payload,
            no_encrypt: self.no_encrypt,
            status: self.status,
            route: self.route.ap().map_err(super::station::mac_error)?,
            destination: self.destination,
        })
    }
}

/// Retained exact original netlink request and the qualified native TX
/// selection. Work can allocate the skb outside shared serialization
/// without copying the netlink payload or holding a self-borrow.
pub struct Request<B, L = RxLink> {
    buffer: B,
    target: Target,
    header: EthernetHeader,
    payload: Range<usize>,
    no_encrypt: bool,
    status: bool,
    route: Route<L>,
    destination: StatusTarget,
    link: Option<u8>,
}

impl<B, L: fmt::Debug> fmt::Debug for Request<B, L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Request")
            .field("target", &self.target)
            .field("route", &self.route)
            .finish_non_exhaustive()
    }
}

impl<B: AsRef<[u8]>, L: Copy> Request<B, L> {
    /// Retain the original checked request only after native qualification.
    /// The caller supplies the same input slice that the command borrows,
    /// and immutable retained storage with exactly those bytes. On failure
    /// the original allocation remains in its slot.
    ///
    /// # Errors
    /// Wrong command, missing/mismatched bytes or inconsistent qualification.
    pub fn retain(
        buffer: &mut Option<B>,
        original: &[u8],
        command: &Command<'_>,
        qualified: Transmit<'_, L>,
    ) -> Result<Self> {
        let Operation::ControlPort(target, frame) = command.operation else {
            return Err(Error::UNSUPPORTED);
        };
        if qualified.header.destination != frame.destination
            || qualified.header.protocol != frame.protocol
            || qualified.payload != frame.payload
            || qualified.no_encrypt != frame.no_encrypt
            || qualified.status != frame.status
            || frame
                .link
                .is_some_and(|link| qualified.route.link() != Some(link))
        {
            return Err(Error::STALE);
        }
        let start = if frame.payload.is_empty() {
            0
        } else {
            frame
                .payload
                .as_ptr()
                .addr()
                .checked_sub(original.as_ptr().addr())
                .ok_or(Error::INVALID)?
        };
        let end = start
            .checked_add(frame.payload.len())
            .ok_or(Error::INVALID)?;
        if original.get(start..end) != Some(frame.payload)
            || buffer.as_ref().is_none_or(|b| b.as_ref() != original)
        {
            return Err(Error::INVALID);
        }
        Ok(Self {
            buffer: buffer.take().ok_or(Error::INVALID)?,
            target,
            header: qualified.header,
            payload: start..end,
            no_encrypt: qualified.no_encrypt,
            status: qualified.status,
            route: qualified.route,
            destination: qualified.destination,
            link: frame.link,
        })
    }

    /// Borrow the checked request and the original qualified selection from
    /// the retained allocation. The driver must still revalidate against
    /// live MLME, link and RF authority at admission.
    ///
    /// # Errors
    /// The storage no longer exposes the original immutable extent.
    pub fn view(&self) -> Result<(Target, ControlFrame<'_>, Transmit<'_, L>)> {
        let payload = self
            .buffer
            .as_ref()
            .get(self.payload.clone())
            .ok_or(Error::INVALID)?;
        Ok((
            self.target,
            ControlFrame {
                destination: self.header.destination,
                protocol: self.header.protocol,
                payload,
                no_encrypt: self.no_encrypt,
                link: self.link,
                status: self.status,
            },
            Transmit {
                header: self.header,
                payload,
                no_encrypt: self.no_encrypt,
                status: self.status,
                route: self.route,
                destination: self.destination,
            },
        ))
    }

    /// Original immutable request storage, retired outside serialization.
    #[must_use = "retire the original request allocation"]
    pub fn into_buffer(self) -> B {
        self.buffer
    }
}

/// Monotonic cookie allocator. Retain across recovery of the original
/// logical frontend; callers serialize it with acceptance. Never use a
/// hardware PID/token or pointer as the userspace cookie.
#[derive(Debug, Default)]
pub struct Cookies(u64);

impl Cookies {
    /// Allocate a new non-reusable terminal status identity.
    ///
    /// # Errors
    /// The cookie namespace is exhausted.
    pub fn allocate(&mut self) -> Result<NonZeroU64> {
        let value = self
            .0
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::NO_SPACE)?;
        self.0 = value.get();
        Ok(value)
    }
}

impl Binding {
    /// Derive transport from the original accepted association, not the
    /// initial split authentication request or a subsequent userspace socket.
    ///
    /// # Errors
    /// No association accepted or netlink transport without exact owner.
    pub fn new<B: AsRef<[u8]>>(connection: &Connection<B>) -> Result<Self> {
        let request = connection.association().ok_or(Error::NOT_CONNECTED)?;
        let binding = connection.binding();
        let port = request.control_port();
        let namespace = request.namespace();
        let socket = binding.socket_owner();
        if matches!(port.transport, PortTransport::Netlink { .. })
            && socket.is_none_or(|socket| socket.namespace != namespace)
        {
            return Err(Error::STALE);
        }
        Ok(Self {
            activation: binding.activation(),
            connection: binding.id(),
            namespace,
            socket,
            port,
            security: request.port_policy(),
        })
    }

    fn live<'a, P: ProfileSource, K: KeyAuthority>(
        &'a self,
        registry: &Registry<'_, P>,
        station: &'a mlme::Station,
        peer: &Peer<K>,
        source: RxLink,
    ) -> Result<Receive<'a>> {
        if self.connection != source.connection
            || self.security != peer.policy()
            || registry.running(self.activation.interface())? != self.activation
        {
            return Err(Error::STALE);
        }
        let interface = registry.resolve(
            self.namespace,
            Selector {
                wdev: Some(self.activation.interface().wire().get()),
                ..Selector::default()
            },
        )?;
        let original = station.request(self.connection).ok_or(Error::STALE)?;
        let number = if original.target.mld() {
            LinkNumber::Mld(source.id)
        } else {
            LinkNumber::Legacy
        };
        let id = registry.resolve_link(interface.id, number)?;
        if id.lifetime() != source.lifetime {
            return Err(Error::STALE);
        }
        let spec = registry.live_link(id)?;
        let actual = original.target.link(source.id).ok_or(Error::STALE)?;
        if spec.address != actual.local.bytes() {
            return Err(Error::STALE);
        }
        let (port, cleartext) = peer
            .receive_policy(station, source)
            .map_err(super::station::mac_error)?;
        Ok(Receive {
            interface,
            role: ReceiveRole::Station(original),
            transport: self.port.transport,
            socket: self.socket,
            link: original.target.mld().then_some(source.id),
            identity: ReceiveIdentity {
                link: id,
                peer_lifetime: original.peer_lifetime,
                local: actual.local.bytes(),
                remote: actual.peer.bytes(),
                source: source.into(),
                namespace: self.namespace,
                transport: self.port.transport,
                socket: self.socket,
            },
            port,
            cleartext,
        })
    }

    /// Route an already authenticated frame from an external native
    /// receive engine. The same live policy as the ordered software
    /// receive path is used; the scoped policy cannot escape this call.
    ///
    /// # Errors
    /// Stale interface, peer, link, or unqualified frame admission.
    pub fn receive<P: ProfileSource, K: KeyAuthority>(
        &self,
        registry: &Registry<'_, P>,
        link: &Link<'_, K>,
        header: EthernetHeader,
        protected: bool,
    ) -> Result<Delivery> {
        self.live(registry, link.station, link.peer, link.source)?
            .deliver(header, protected)
    }

    /// Revalidate the original station, link, and interface, then borrow
    /// its actual key table for one ordered receive operation. The scope
    /// cannot escape the callback or coexist with mutation of the original
    /// station or inventory. Replay/authentication must finish before
    /// selecting and encoding delivery for any frame.
    ///
    /// # Errors
    /// Stale interface/peer/link or a closed association.
    pub fn with_receive<P: ProfileSource, K, T>(
        &self,
        registry: &Registry<'_, P>,
        station: &mlme::Station,
        peer: &mut Peer<Keys<K>>,
        source: RxLink,
        receive: impl FnOnce(&Receive<'_>, &mut Keys<K>) -> T,
    ) -> Result<T> {
        let scope = self.live(registry, station, peer, source)?;
        Ok(receive(&scope, peer.keys_mut()))
    }

    /// Construct a status report only from an exact terminal owner. A
    /// canceled never-visible packet cannot report a positive hardware ACK.
    ///
    /// The caller retains the original status frame and terminal owner
    /// until actual delivery or definitive loss, including encoding retry.
    ///
    /// # Errors
    /// Foreign association/interface or impossible ACK evidence.
    pub fn status<'a, P: ProfileSource>(
        &self,
        registry: &Registry<'_, P>,
        terminal: &mac::Terminal,
        frame: Span<'a>,
        acked: bool,
    ) -> Result<Option<ControlStatus<'a>>> {
        StatusTarget::from(*self).status(registry, terminal, frame, acked)
    }

    /// Qualify the exact selected TX route for an accepted netlink request.
    /// Link selection is provided by the native scheduler, not invented
    /// from a missing link attribute; explicit link IDs must match it.
    ///
    /// # Errors
    /// Stale interface/route, unsupported protocol, missing link or closed port.
    pub fn transmit<'a, P: ProfileSource, K: KeyAuthority>(
        &self,
        registry: &Registry<'_, P>,
        link: &Link<'_, K>,
        route: Route,
        target: Target,
        request: ControlFrame<'a>,
    ) -> Result<Transmit<'a>> {
        let scope = self.live(registry, link.station, link.peer, link.source)?;
        if target.interface != scope.interface
            || target.activation != Some(self.activation)
            || route.source() != link.source
            || route.owner() != link.peer.owner()
        {
            return Err(Error::STALE);
        }
        if request.link.is_some() && request.link != route.link() {
            return Err(Error::NO_LINK);
        }
        if request.protocol != self.port.ethertype && request.protocol != PREAUTH {
            return Err(Error::INVALID);
        }
        if route.control() != (request.protocol == self.port.ethertype) {
            return Err(Error::PROTOCOL);
        }
        scope
            .port
            .check(request.protocol)
            .map_err(|_| Error::PERMISSION)?;
        Ok(Transmit {
            header: EthernetHeader {
                destination: request.destination,
                source: scope.local(),
                protocol: request.protocol,
            },
            payload: request.payload,
            no_encrypt: request.no_encrypt,
            status: request.status,
            route,
            destination: (*self).into(),
        })
    }
}

/// Transfer the original allocated skb to the shared scheduler; reject a
/// mismatched actual header and keep the original allocation on failure.
///
/// Hold the inventory/MLME gate from qualification through enqueue; the
/// binding and RF grant must also be revalidated at physical staging.
///
/// # Errors
/// Invalid original packet header, closed port, stale route or capacity.
pub fn enqueue<P, O, Q, S, K: KeyAuthority>(
    radio: &mut Radio<P, O, Q, S>,
    link: &Link<'_, K>,
    qualified: &Transmit<'_>,
    packet: P,
    header: impl FnOnce(&P) -> Option<EthernetHeader>,
    cookie: Option<NonZeroU64>,
    now_us: u64,
) -> core::result::Result<(), mac::Rejected<P>>
where
    O: DerefMut<Target = [OwnerSlot]>,
    Q: DerefMut<Target = [QueueSlot]>,
    S: DerefMut<Target = [PacketSlot<mac::Packet<P>>]>,
{
    if qualified.status != cookie.is_some() {
        return Err(mac::Rejected {
            reason: mac::Error::Protocol,
            packet,
        });
    }
    radio.enqueue_control(
        link.peer,
        link.station,
        qualified.route,
        packet,
        |packet| header(packet).filter(|header| *header == qualified.header),
        mac::ControlOptions {
            no_encrypt: qualified.no_encrypt,
            cookie,
            now_us,
        },
    )
}
