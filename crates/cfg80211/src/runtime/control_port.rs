// SPDX-License-Identifier: GPL-2.0-only
//! Live station control-port transport and original frame ownership.
//!
//! The physical receive owner has already authenticated and replay-checked
//! the frame. Revalidate the actual MLME, link and interface incarnation at
//! publication; RX crypto evidence is not inferred from the selected TX key.

use core::{num::NonZeroU64, ops::DerefMut};
use wireless_ieee80211::{
    msdu::{Ethernet, EthernetHeader},
    scatter::Span,
};
use wireless_mac80211::{
    mlme::{self, ConnectionId, RxLink},
    runtime::tx::{self as mac, Peer, PortPolicy, Radio, Route},
    rx_data::{Cleartext, Port},
    rx_security::Keys,
    tx_scheduler::{OwnerSlot, PacketSlot, QueueSlot},
};

use crate::{
    dispatch::{
        Error, Result, Socket, Target,
        operations::ControlFrame,
        replies::{ControlRx, ControlStatus},
        station::{ControlPort, PortTransport},
    },
    inventory::{
        Activation, InterfaceView, LinkId, LinkNumber, Namespace, ProfileSource, Registry, Selector,
    },
    runtime::connection::Connection,
};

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
pub enum Delivery<'a> {
    /// Transfer the original Ethernet owner, rewriting only the destination
    /// for the negotiated control protocol (avoid forwarding through bridge).
    Ethernet(EthernetHeader),
    /// Deliver only to the exact original socket incarnation.
    Netlink(ControlRx<'a>),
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
}

/// Scoped ordered receive policy. Constructed only by the live association.
#[derive(Debug)]
pub struct Receive<'a> {
    binding: &'a Binding,
    interface: InterfaceView,
    original: &'a mlme::Request,
    source: RxLink,
    identity: ReceiveIdentity,
    port: Port,
    cleartext: Cleartext,
}

impl Receive<'_> {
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
    pub fn deliver<'a>(&self, frame: Ethernet<'a>, protected: bool) -> Result<Delivery<'a>> {
        let delivery = self
            .cleartext
            .admit(protected, self.port)
            .map_err(|_| Error::PERMISSION)?;
        delivery
            .check(frame.header.protocol)
            .map_err(|_| Error::PERMISSION)?;
        let original = self.original;
        let destination = frame.header.destination;
        let control = delivery.control(frame.header.protocol);
        if control
            && destination != PAE_GROUP
            && destination != original.target.local().bytes()
            && !(0..15)
                .filter_map(|id| original.target.link(id))
                .any(|l| l.local.bytes() == destination)
        {
            return Err(Error::PERMISSION);
        }
        if let PortTransport::Netlink { no_preauth } = self.binding.port.transport
            && (control || (frame.header.protocol == PREAUTH && !no_preauth))
        {
            return Ok(Delivery::Netlink(ControlRx {
                interface: self.interface,
                socket: self.binding.socket.ok_or(Error::STALE)?,
                link: original.target.mld().then_some(self.source.id),
                frame,
                unencrypted: !protected,
            }));
        }
        let mut header = frame.header;
        if control {
            header.destination = original.target.local().bytes();
        }
        Ok(Delivery::Ethernet(header))
    }
}

/// Qualified netlink TX request. Build an original Ethernet skb once from
/// these fields; the frame payload still borrows the accepted request.
#[derive(Clone, Copy, Debug)]
pub struct Transmit<'a> {
    header: EthernetHeader,
    payload: &'a [u8],
    no_encrypt: bool,
    status: bool,
    route: Route,
}

impl Transmit<'_> {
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

    /// Exact original native route for the allocated skb.
    #[must_use = "keep the original link and traffic identity"]
    pub const fn route(&self) -> Route {
        self.route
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

    fn live<'a, P: ProfileSource, K>(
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
            binding: self,
            interface,
            original,
            source,
            identity: ReceiveIdentity {
                link: id,
                peer_lifetime: original.peer_lifetime,
                local: actual.local.bytes(),
                remote: actual.peer.bytes(),
            },
            port,
            cleartext,
        })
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
        peer: &mut Peer<K>,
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
        let Some((route, cookie, published)) = terminal.status() else {
            return Ok(None);
        };
        if route.source().connection != self.connection {
            return Err(Error::STALE);
        }
        if acked && !published {
            return Err(Error::PROTOCOL);
        }
        let interface = registry.resolve(
            self.namespace,
            Selector {
                wdev: Some(self.activation.interface().wire().get()),
                ..Selector::default()
            },
        )?;
        if interface.id != self.activation.interface() {
            return Err(Error::STALE);
        }
        Ok(Some(ControlStatus {
            interface,
            namespace: self.namespace,
            cookie,
            frame,
            acked,
        }))
    }

    /// Qualify the exact selected TX route for an accepted netlink request.
    /// Link selection is provided by the native scheduler, not invented
    /// from a missing link attribute; explicit link IDs must match it.
    ///
    /// # Errors
    /// Stale interface/route, unsupported protocol, missing link or closed port.
    pub fn transmit<'a, P: ProfileSource, K>(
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
                source: scope.original.target.local().bytes(),
                protocol: request.protocol,
            },
            payload: request.payload,
            no_encrypt: request.no_encrypt,
            status: request.status,
            route,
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
pub fn enqueue<P, O, Q, S, K>(
    radio: &mut Radio<P, O, Q, S>,
    link: &Link<'_, K>,
    qualified: &Transmit<'_>,
    packet: P,
    header: impl FnOnce(&P) -> Option<EthernetHeader>,
    cookies: &mut Cookies,
    now_us: u64,
) -> core::result::Result<Option<NonZeroU64>, mac::Rejected<P>>
where
    O: DerefMut<Target = [OwnerSlot]>,
    Q: DerefMut<Target = [QueueSlot]>,
    S: DerefMut<Target = [PacketSlot<mac::Packet<P>>]>,
{
    let cookie = if qualified.status {
        match cookies.allocate() {
            Ok(cookie) => Some(cookie),
            Err(_) => {
                return Err(mac::Rejected {
                    reason: mac::Error::Queue(wireless_mac80211::tx_scheduler::Error::Exhausted),
                    packet,
                });
            }
        }
    } else {
        None
    };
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
    )?;
    Ok(cookie)
}
