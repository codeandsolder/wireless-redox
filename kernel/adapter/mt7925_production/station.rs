// SPDX-License-Identifier: GPL-2.0-only
//! Concrete shared station datapath. The original MLME connection, RF,
//! scheduler, native link receipts and endpoint activation live here.
//!
//! All methods are serialized by the one Core. Callers prepare physical
//! BSS/key/link configuration outside it and join exact acknowledgements;
//! the sole TX pump may enter from Port, never Core -> Port.

use core::num::{NonZeroU64, NonZeroUsize};
use kernel::{prelude::*, sync::Arc};
use wireless_cfg80211::{
    dispatch::{self, LinkTarget, Socket, Target, keys, operations::ControlFrame, replies},
    endpoint::{Activation, AssociationOwner, ClosedActivation},
    inventory::{
        ChangeTicket, ChannelConfig, InterfaceId, InterfaceView, LinkId, LinkNumber, ProfileSource,
        Registry,
    },
    regulatory as rf,
    runtime::{
        connection::{Connection, DriverCompletion, ManagementProtection, Retired},
        control_port::{self as control, status},
        production::{StationRecord, StationSelection},
        station::{self, LinkBinding, TxLink},
    },
};
use wireless_ieee80211::{msdu::EthernetHeader, scatter::Span};
use wireless_mac80211::{
    mlme::{self, Admission, topology::LINK_COUNT},
    pmf,
    rate_quality::{PointHistory, PointSlot, Rate},
    runtime::tx::{
        Peer, Reserved, Route, SequenceSource,
        key::{HardwareKeys, KeyAuthority},
        queues::{LINK_QUEUES, LinkQueues},
    },
    rx_security::{Algorithm, KeyEpoch},
    telemetry::{Clock as MeasurementClock, Stamp},
    tx_scheduler::{Ac, Cancel, Policy as SchedulerPolicy, PriorityInput, QosMap, Wmm},
};
use wireless_mt7925::{
    mac_tx, management_rx, management_tx, rx_admission, session::Epoch,
    status::Station as PhysicalStation, tx, tx_admission::InterfaceRoute,
    tx_status_telemetry::PacketObservation,
};

use super::{
    genl::{Net, RequestBuffer},
    mt7925_driver::Frontend,
    mt7925_mac::{Packet, PacketStorage},
    mt7925_netdev::scheduled::{
        self as scheduled, Account, ClientReservation, Pending, Policy, Proofs, Retirement,
        TerminalPacket,
        pump::{self, Clock, Doorbell, Link, NativePublication, Pick, Slot},
    },
    mt7925_production::{Wake, scan::ScanState},
    mt7925_runtime_control::{
        ba,
        ingress::{AcceptedManagement, NoticeRoute, Rejection},
        keys::KeyRoute,
        notices::Receipt as MlmeNotice,
    },
    mt7925_rx::Reception,
    netdev::{Transmit, TxStats},
    production_interface::Child,
    streaming::CpuPacket,
    wireless_core::{self, Arena, Radio, Rf},
};

fn management_error(error: management_rx::Error) -> dispatch::Error {
    match error {
        management_rx::Error::Stale | management_rx::Error::Channel => dispatch::Error::STALE,
        management_rx::Error::Header | management_rx::Error::Hardware => dispatch::Error::PROTOCOL,
        management_rx::Error::Protection | management_rx::Error::Pmf(_) => {
            dispatch::Error::PERMISSION
        }
        management_rx::Error::Mlme(error) => dispatch::owners::mlme_error(error),
    }
}

pub(super) fn management_tx_error(error: management_tx::Error) -> dispatch::Error {
    match error {
        management_tx::Error::Stale => dispatch::Error::STALE,
        management_tx::Error::Busy | management_tx::Error::Phase => dispatch::Error::BUSY,
        management_tx::Error::Frame => dispatch::Error::PROTOCOL,
        management_tx::Error::Protection => dispatch::Error::UNSUPPORTED,
        management_tx::Error::Mlme(error) => dispatch::owners::mlme_error(error),
    }
}

/// Progress of the exact host-owned terminal TX, distinct from the
/// physical station-event fence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TerminationProgress {
    Pending,
    Submit,
    Joined,
    Drain,
}

/// Accepted command identity, not a mutable station or a reused MAC address.
#[derive(Clone, Copy)]
pub(crate) struct PortRequest {
    pub(crate) connection: mlme::ConnectionId,
    pub(crate) open: bool,
}

#[path = "originator.rs"]
pub(crate) mod originator;

type TxPeer = Peer<HardwareKeys>;
type Queues = LinkQueues<Arena<Option<Route>>>;

/// Original acknowledged native link configuration. Caller obtains the
/// station/descriptor selectors and waveform grants from the real driver.
pub(crate) struct LinkConfig {
    pub(crate) inventory: LinkId,
    pub(crate) native: rx_admission::Link,
    pub(crate) policy: Policy,
    pub(crate) proofs: Arc<Proofs>,
    pub(crate) qos: bool,
    pub(crate) wmm: Wmm,
}

struct LinkOwner {
    queues: Queues,
    inventory: LinkId,
    native: rx_admission::Link,
    binding: Option<LinkBinding>,
    policy: Policy,
    proofs: Arc<Proofs>,
    wmm: Wmm,
    last_rx: Option<Reception>,
    last_txs: Option<PacketObservation>,
    txs: PointHistory<Arena<PointSlot>>,
}

// Sixteen sampling intervals per original source, shared across every
// possible firmware BSS source. Capacity loss is explicit; not a rate
// control policy or a claim that every sample was transmitted.
const TXS_HISTORY_PER_BSS: usize = 16;
const TXS_HISTORY_CAPACITY: usize =
    TXS_HISTORY_PER_BSS * wireless_mt7925::station::BSS_COUNT as usize;
const LINK_RATE_HORIZON_NS: NonZeroU64 = NonZeroU64::MIN.saturating_add(
    wireless_mt7925::status::SAMPLE_INTERVAL_MS * TXS_HISTORY_PER_BSS as u64 * 1_000_000 - 1,
);

impl LinkOwner {
    #[inline(never)]
    fn record_txs(&mut self, observation: &PacketObservation, clock: Clock) -> bool {
        observation.point().is_some_and(|point| {
            self.txs
                .observe(
                    &point,
                    Stamp {
                        clock: point.at.clock,
                        ticks: clock.ms,
                    },
                )
                .is_ok()
        })
    }

    /// The scalar station report never borrows a rate from a different
    /// association, a stale observation, or an inactive link.
    #[inline(never)]
    fn last_rate(&self, now: Clock) -> Option<Rate> {
        let binding = self.binding?;
        let context = binding.context();
        let epoch = self.native.station.epoch;
        let stamp = Stamp {
            clock: MeasurementClock {
                domain: epoch.device,
                hz: NonZeroU64::MIN.saturating_add(999),
            },
            ticks: now.ms,
        };
        self.txs
            .latest(stamp, |point| {
                (point.key.direction == wireless_mac80211::rate_quality::Direction::Tx
                    && point.unit == wireless_mac80211::telemetry::Unit::Packet
                    && point.key.scope.device == epoch.device
                    && point.key.scope.radio == context.radio()
                    && point.key.channel == context.serial()
                    && point.key.scope.interface == Some(binding.activation().interface().wire())
                    && point.key.scope.link == Some(self.native.lifetime)
                    && point.key.scope.peer == Some(self.native.peer))
                .then_some(point.key.rate)
            })
            .ok()
            .flatten()
    }

    fn number(&self) -> u8 {
        match self.inventory.number() {
            LinkNumber::Legacy => 0,
            LinkNumber::Mld(n) => n,
        }
    }

    fn shared<'a>(
        &self,
        peer: &'a TxPeer,
        native: &'a mlme::Station,
    ) -> dispatch::Result<TxLink<'a, HardwareKeys>> {
        Ok(TxLink {
            binding: self.binding.ok_or(dispatch::Error::STALE)?,
            peer,
            station: native,
        })
    }
}

/// Original selected primary link and retained BSS identity, before
/// the physical peer has been installed. No duplicate connection owner.
#[derive(Clone, Copy)]
pub(crate) struct Preparation {
    pub(crate) inventory: LinkId,
    pub(crate) interface: PhysicalStation,
    pub(crate) peer: NonZeroU64,
    pub(crate) number: u8,
    pub(crate) link: mlme::topology::Link,
    pub(crate) bss: dispatch::bss::Id,
    pub(crate) protocol: u16,
}

/// Acknowledged firmware configuration and original RF evidence retained
/// by the connection, not supplied independently on every frame.
pub(crate) struct ManagementContext {
    pub(crate) channel: wireless_mt7925::control::ChannelContext,
    pub(crate) permit: wireless_mt7925::regulatory::Permit,
    pub(crate) descriptor: mac_tx::Link,
    pub(crate) proofs: Arc<Proofs>,
    pub(crate) phy: wireless_mt7925::control::InitialPhy,
    pub(crate) edca: wireless_mt7925::edca::Negotiated,
}

/// The exact inventory transition remains owned even if the interface or
/// wiphy closes while firmware is acknowledging Prepare.
enum ClientChannel {
    Private,
    Staged(ChangeTicket),
    Armed(ChangeTicket),
    Published,
    Joined,
}

struct ClientRf {
    connection: mlme::ConnectionId,
    link: LinkId,
    config: ChannelConfig,
    reservation: ClientReservation,
    channel: ClientChannel,
    revoked: bool,
}

impl ClientRf {
    fn revoke<R: rf::PolicyProvider>(
        &mut self,
        rf: &mut rf::Owner<'_, R>,
        now: u64,
    ) -> dispatch::Result<()> {
        if !self.revoked {
            self.reservation.revoke(rf, now).map_err(rf_error)?;
            self.revoked = true;
        }
        Ok(())
    }

    /// The caller has either never published a producer, or joined every
    /// producer using the original receipt. Keep partial joins retryable.
    unsafe fn release<R: rf::PolicyProvider, P: ProfileSource>(
        &mut self,
        registry: &mut Registry<'_, P>,
        rf: &mut rf::Owner<'_, R>,
        now: u64,
    ) -> dispatch::Result<()> {
        match self.channel {
            ClientChannel::Private | ClientChannel::Joined => {}
            ClientChannel::Staged(change) | ClientChannel::Armed(change) => {
                registry.rollback_change_restored(change)?
            }
            ClientChannel::Published => registry.release_channel_drained(self.link, self.config, || Ok::<(), dispatch::Error>(()))?,
        }
        self.channel = ClientChannel::Joined;
        // SAFETY: the caller supplies the original physical drain or
        // proves this set was never exposed.
        unsafe { self.reservation.release(rf, now) }.map_err(rf_error)
    }
}

fn rf_error(error: rf::Error) -> dispatch::Error {
    match error {
        rf::Error::Stale => dispatch::Error::STALE,
        rf::Error::Capacity => dispatch::Error::NO_SPACE,
        rf::Error::Busy | rf::Error::Dfs => dispatch::Error::BUSY,
        rf::Error::Evidence | rf::Error::Prohibited => dispatch::Error::PERMISSION,
        _ => dispatch::Error::INVALID,
    }
}

/// The original CPU-only peer reservation. This receipt is created by
/// the accepted initial command, not inferred from missing WCID records.
/// An armed RF transaction cannot use this private retirement path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PrivatePeer {
    pub(crate) connection: mlme::ConnectionId,
    pub(crate) peer: NonZeroU64,
    pub(crate) origin: PhysicalStation,
    pub(crate) returned: bool,
}

fn termination_frame(header: &[u8], body: &[u8]) -> dispatch::Result<KVVec<u8>> {
    let length = header.len().checked_add(body.len()).ok_or(dispatch::Error::INVALID)?;
    let mut bytes = KVVec::with_capacity(length, GFP_KERNEL).map_err(|_| dispatch::Error::NO_MEMORY)?;
    bytes.extend_from_slice(header, GFP_KERNEL).map_err(|_| dispatch::Error::NO_MEMORY)?;
    bytes.extend_from_slice(body, GFP_KERNEL).map_err(|_| dispatch::Error::NO_MEMORY)?;
    Ok(bytes)
}

/// Terminal resources remain with the exact interface until the original
/// cache hold and netlink delivery have joined.
pub(crate) struct TerminalConnection {
    pub(crate) notice: super::mt7925_runtime_control::notices::Terminal,
    pub(crate) frame: Option<(mlme::Ticket, KVVec<u8>)>,
    pub(crate) retired: Option<Retired<RequestBuffer>>,
    pub(crate) released: Option<wireless_cfg80211::runtime::connection::Released<RequestBuffer>>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum DataDrain {
    Open,
    Pending,
    Drained,
}

/// One original Linux interface and its MLME. The association request
/// owns its secure buffer and BSS hold until the real drainage completion.
pub(crate) struct StationOwner {
    id: InterfaceId,
    physical: PhysicalStation,
    net: Net,
    tx_stats: Option<Arc<TxStats>>,
    pub(crate) native: KBox<mlme::Station>,
    pub(crate) connection: Option<Connection<RequestBuffer>>,
    pub(crate) selected_channel: Option<wireless_mt7925::control::ChannelContext>,
    pub(crate) private_bss: Option<dispatch::bss::Hold>,
    pub(crate) private_peer: Option<PrivatePeer>,
    pub(crate) terminal_connection: Option<KBox<TerminalConnection>>,
    pub(crate) prepared: Option<ManagementContext>,
    client_rf: Option<ClientRf>,
    pub(crate) association_offer: Option<wireless_mt7925::control::AssociationOffer>,
    pub(crate) association_ies: Option<KVVec<u8>>,
    mlme_inflight: Option<MlmeNotice>,
    peer: Option<TxPeer>,
    originator: Option<originator::Originator>,
    pub(crate) port_opened_at: Option<u64>,
    station_revision: u64,
    links: Arena<Option<LinkOwner>>,
    management: Arena<Option<management_rx::Binding>>,
    management_tx: management_tx::Slot,
    ba_replies: Arena<Option<ba::ActionTx>>,
    pub(crate) management_effect: Option<mlme::Effect>,
    pmf_notices: pmf::NoticeGate,
    pmf_inflight: Option<NoticeRoute>,
    key_pending: Option<KeyRoute>,
    activation: AssociationOwner<InterfaceRoute>,
    data_drain: DataDrain,
    qos_map: Option<KVVec<u8>>,
    admin_effect: Option<mlme::Effect>,
    termination_ies: Option<(mlme::Ticket, KVVec<u8>)>,
    pub(crate) termination_frame: Option<(mlme::Ticket, KVVec<u8>)>,
    terminal_wait_capacity: bool,
    retirement_wait: bool,
}

/// Borrow original association and installed link state for one station
/// reply under Core. Rate measurements are read only for the requested link.
struct StationLinkReport<'a> {
    owner: &'a StationOwner,
    original: &'a mlme::Request,
    connection: mlme::ConnectionId,
    now: Clock,
    antennas: u8,
}

impl StationLinkReport<'_> {
    #[inline(never)]
    fn observation(&self, id: u8, number: LinkNumber) -> Option<replies::StationLink> {
        let expected = self.original.target.link(id)?;
        let link = self.owner.link(id).ok()?;
        if link.inventory.number() != number
            || link.inventory.interface() != self.owner.id
            || link.inventory.lifetime() != expected.lifetime
            || link.native.lifetime != expected.lifetime
            || link.native.peer != self.original.peer_lifetime
            || link.native.station.epoch != self.owner.physical.epoch
            || link.native.addresses.peer != expected.peer.bytes()
            || link.native.addresses.local != expected.local.bytes()
        {
            return None;
        }
        let source = mlme::RxLink {
            connection: self.connection,
            id,
            lifetime: expected.lifetime,
        };
        let mut info = replies::LinkStationInfo::default();
        if self.owner.native.admission(source) != Admission::Closed && link.binding.is_some() {
            info.tx_rate = link.last_rate(self.now);
            if let Some(rx) = link.last_rx
                && rx.channel == expected.channel
                && self.now.us.wrapping_sub(rx.seen_us) <= LINK_RATE_HORIZON_NS.get() / 1000
            {
                info.signal_dbm = rx
                    .phy
                    .received_power(self.antennas)
                    .and_then(|(mbm, _)| i8::try_from(mbm.div_euclid(100)).ok());
                if u32::from(rx.phy.streams) <= self.antennas.count_ones() {
                    info.rx_rate = rx.phy.quality_rate(rx.channel.band).ok();
                }
            }
        }
        Some(replies::StationLink {
            address: expected.peer,
            info,
        })
    }
}

impl replies::StationLinks for StationLinkReport<'_> {
    fn link(&self, id: u8) -> Option<replies::StationLink> {
        self.observation(id, LinkNumber::Mld(id))
    }
}

impl StationOwner {
    /// Allocate original station and all link slots before publication.
    #[inline(never)]
    pub(crate) fn allocate(
        id: InterfaceId,
        physical: PhysicalStation,
        net: Net,
        timing: mlme::Timing,
    ) -> Result<KBox<Self>> {
        let native = KBox::new_uninit(GFP_KERNEL)?.write(mlme::Station::new(id.wire(), timing));
        KBox::new_uninit(GFP_KERNEL)?.write_init(try_init!(Self {
            id,
            physical,
            net,
            tx_stats: None,
            native,
            connection: None,
            selected_channel: None,
            private_bss: None,
            private_peer: None,
            terminal_connection: None,
            prepared: None,
            client_rf: None,
            association_offer: None,
            association_ies: None,
            mlme_inflight: None,
            peer: None,
            originator: None,
            port_opened_at: None,
            station_revision: 0,
            links: Arena::allocate(LINK_COUNT, || None)?,
            management: Arena::allocate(LINK_COUNT, || None)?,
            management_tx: management_tx::Slot::default(),
            ba_replies: Arena::allocate(16, || None)?,
            management_effect: None,
            pmf_notices: pmf::NoticeGate::new(),
            pmf_inflight: None,
            key_pending: None,
            activation: AssociationOwner::new(id.wire()),
            data_drain: DataDrain::Open,
            qos_map: None,
            admin_effect: None,
            termination_ies: None,
            termination_frame: None,
            terminal_wait_capacity: false,
            retirement_wait: false,
        } ? Error))
    }

    pub(crate) fn termination_ies(&self, ticket: mlme::Ticket) -> dispatch::Result<&[u8]> {
        match &self.termination_ies {
            Some((original, ies)) if *original == ticket => Ok(ies.as_slice()),
            Some(_) => Err(dispatch::Error::STALE),
            None => Ok(&[]),
        }
    }

    pub(crate) const fn has_client_rf(&self) -> bool {
        self.client_rf.is_some()
    }

    pub(crate) const fn physical(&self) -> PhysicalStation {
        self.physical
    }

    fn management_binding(
        &self,
        registry: &Registry<'_, impl ProfileSource>,
        receipt: management_tx::Receipt,
    ) -> dispatch::Result<management_rx::Binding> {
        let connection = self
            .connection
            .as_ref()
            .ok_or(dispatch::Error::NOT_CONNECTED)?;
        if registry.running(self.id)? != connection.binding().activation()
            || connection.binding().id() != receipt.binding().rx().connection
        {
            return Err(dispatch::Error::STALE);
        }
        let rx = receipt.binding().rx();
        let original = self
            .native
            .request(rx.connection)
            .ok_or(dispatch::Error::STALE)?;
        let number = if original.target.mld() {
            LinkNumber::Mld(rx.id)
        } else {
            LinkNumber::Legacy
        };
        if registry.resolve_link(self.id, number)?.lifetime() != rx.lifetime {
            return Err(dispatch::Error::STALE);
        }
        let binding = self
            .management
            .get(usize::from(rx.id))
            .copied()
            .flatten()
            .ok_or(dispatch::Error::STALE)?;
        if binding != receipt.binding() {
            return Err(dispatch::Error::STALE);
        }
        if let management_tx::Purpose::Action { class, key, .. } = receipt.purpose()
            && self.action_key(binding, class)? != key
        {
            return Err(dispatch::Error::STALE);
        }
        Ok(binding)
    }

    /// Use the original native hardware key projection; no key bytes or
    /// PN allocation in the upper management producer.
    fn action_key(
        &self,
        binding: management_rx::Binding,
        class: management_tx::ActionClass,
    ) -> dispatch::Result<Option<KeyEpoch>> {
        let connection = self
            .connection
            .as_ref()
            .ok_or(dispatch::Error::NOT_CONNECTED)?;
        let pmf::Peer::Known {
            associated: true,
            pmf,
            ..
        } = connection.management_peer(&self.native)?
        else {
            return Err(dispatch::Error::NOT_CONNECTED);
        };
        if !class.requires_pairwise(pmf) {
            return Ok(None);
        }
        let peer = self.peer()?;
        if peer.connection() != binding.rx().connection
            || peer.lifetime() != binding.source().link().peer
        {
            return Err(dispatch::Error::STALE);
        }
        let keys = peer.keys();
        if !keys.available() {
            return Err(dispatch::Error::BUSY);
        }
        let mut epochs = (0..4).filter_map(|index| keys.epoch(index));
        let epoch = epochs.next().ok_or(dispatch::Error::PERMISSION)?;
        if epochs.next().is_some() || epoch.algorithm() == Algorithm::Tkip {
            return Err(dispatch::Error::UNSUPPORTED);
        }
        Ok(Some(epoch))
    }

    pub(crate) const fn id(&self) -> InterfaceId {
        self.id
    }

    pub(crate) fn activation(&self) -> dispatch::Result<Activation<InterfaceRoute>> {
        self.activation.active().ok_or(dispatch::Error::STALE)
    }

    pub(crate) fn net(&self) -> &Net {
        &self.net
    }

    /// Reset only on the actual lifecycle transition, not on RX activity
    /// or link reprogramming. A retained in-flight event is still joined.
    pub(crate) fn observe_effect(&mut self, effect: mlme::Effect) {
        if matches!(
            effect.notice,
            Some(
                mlme::Notice::Associated(..)
                    | mlme::Notice::Roamed(..)
                    | mlme::Notice::Disconnected(..)
            )
        ) {
            self.pmf_notices.reset();
        }
    }

    pub(crate) fn peer_mut(&mut self) -> dispatch::Result<&mut TxPeer> {
        self.peer.as_mut().ok_or(dispatch::Error::STALE)
    }

    fn peer(&self) -> dispatch::Result<&TxPeer> {
        self.peer.as_ref().ok_or(dispatch::Error::STALE)
    }

    fn binding(&self) -> dispatch::Result<control::Binding> {
        control::Binding::new(
            self.connection
                .as_ref()
                .ok_or(dispatch::Error::NOT_CONNECTED)?,
        )
    }

    fn original(&self) -> dispatch::Result<&mlme::Request> {
        let peer = self.peer()?;
        if self.native.current() != Some(peer.connection()) {
            return Err(dispatch::Error::STALE);
        }
        self.native
            .request(peer.connection())
            .ok_or(dispatch::Error::STALE)
    }

    fn data_link(
        &self,
        registry: &Registry<'_, impl ProfileSource>,
        ticket: mlme::Ticket,
        link: &LinkOwner,
    ) -> dispatch::Result<management_rx::Binding> {
        let binding = self
            .management
            .get(usize::from(link.number()))
            .and_then(|binding| *binding)
            .ok_or(dispatch::Error::NO_LINK)?;
        if binding.rx().connection != ticket.connection()
            || binding.rx().lifetime != link.inventory.lifetime()
            || registry.live_link(link.inventory)?.address != link.native.addresses.local
            || binding.source().link() != link.native
            || management_rx::Binding::new(binding.source(), self.physical, &self.native)
                .map_err(management_error)?
                != binding
        {
            return Err(dispatch::Error::STALE);
        }
        Ok(binding)
    }

    /// Retain the current association's negotiated QoS map. Validation
    /// precedes replacing original storage; None restores default DSCP.
    pub(crate) fn qos_map(&mut self, map: Option<KVVec<u8>>) -> dispatch::Result<()> {
        if map.as_ref().is_some_and(|m| QosMap::new(m).is_none()) {
            return Err(dispatch::Error::INVALID);
        }
        self.qos_map = map;
        Ok(())
    }

    fn link(&self, number: u8) -> dispatch::Result<&LinkOwner> {
        self.links
            .get(usize::from(number))
            .and_then(Option::as_ref)
            .ok_or(dispatch::Error::NO_LINK)
    }

    fn route(
        &self,
        protocol: u16,
        priority: PriorityInput,
        requested: Option<u8>,
    ) -> dispatch::Result<Route> {
        self.activation
            .active()
            .ok_or(dispatch::Error::NOT_CONNECTED)?;
        let original = self.original()?;
        let peer = self.peer()?;
        if requested.is_some() && !original.target.mld() {
            return Err(dispatch::Error::NO_LINK);
        }
        let control = protocol == peer.policy().ethertype;
        let map = self.qos_map.as_deref().and_then(QosMap::new);
        let select = |number| {
            let link = self.link(number)?;
            if link.binding.is_none() {
                return Err(dispatch::Error::NOT_CONNECTED);
            }
            let route = link
                .queues
                .select(control, priority, link.wmm, map)
                .map_err(station::mac_error)?;
            match self.native.admission(route.source()) {
                Admission::Data => Ok(route),
                Admission::ControlPort if control => Ok(route),
                _ => Err(dispatch::Error::NOT_CONNECTED),
            }
        };
        if let Some(number) = requested {
            return select(number);
        }
        // Prefer the actual association link. A dormant/unavailable primary
        // does not prevent use of another acknowledged, admitted MLD link.
        select(original.target.primary()).or_else(|error| {
            self.links
                .iter()
                .flatten()
                .filter_map(|link| select(link.number()).ok())
                .next()
                .ok_or(error)
        })
    }

    fn resolve(&self, route: Route) -> dispatch::Result<Link<'_, HardwareKeys>> {
        let peer = self.peer()?;
        let link = self.link(route.source().id)?;
        if route.owner() != peer.owner() || !link.queues.contains(route) {
            return Err(dispatch::Error::STALE);
        }
        let native = self
            .activation
            .active()
            .ok_or(dispatch::Error::NOT_CONNECTED)?
            .route();
        Ok(Link {
            shared: link.shared(peer, &self.native)?,
            native,
            policy: link.policy,
            proofs: link.proofs.clone(),
        })
    }

    fn control_link(&self, route: Route) -> dispatch::Result<control::Link<'_, HardwareKeys>> {
        let link = self.resolve(route)?;
        Ok(control::Link {
            station: link.shared.station,
            peer: link.shared.peer,
            source: route.source(),
        })
    }

    /// Receive policy for an actual native association producer. Native RX
    /// has already checked WCID, replay, key epoch and link revision; shared
    /// delivery additionally checks exact MLME/port and socket incarnation.
    pub(crate) fn receive(
        &self,
        registry: &Registry<'_, impl ProfileSource>,
        source: wireless_mt7925::rx_admission::Link,
        header: EthernetHeader,
        protected: bool,
    ) -> dispatch::Result<control::Delivery> {
        let peer = self.peer()?;
        let link = self.link(source.id)?;
        if self.activation.active().is_none()
            || link.binding.is_none()
            || link.native != source
            || source.peer != peer.lifetime()
        {
            return Err(dispatch::Error::STALE);
        }
        self.binding()?.receive(
            registry,
            &control::Link {
                station: &self.native,
                peer,
                source: link.queues.source(),
            },
            header,
            protected,
        )
    }
}

/// Retain actual physical evidence until terminal notification/disposal.
pub(crate) struct Frame {
    pub(crate) packet: CpuPacket,
    pub(crate) evidence: Retirement,
}

type Completed = status::Completed<Frame>;
type Statuses = status::Queue<Frame, Net, Arena<status::Slot<Frame, Net>>>;

/// One retirement may return a no-status original for outside-lock
/// disposal, transfer it to the status credits, or preserve a fault.
pub(crate) enum Joined {
    Release(Completed),
    Management(InterfaceId, Pending),
    Status,
    Fault,
}

pub(crate) enum DrainPass {
    Idle,
    Drained,
    Packet(Joined),
}

#[derive(Default)]
pub(crate) struct DeadlinePass {
    pub(crate) next_ms: Option<u64>,
    pub(crate) effects: bool,
    pub(crate) failure: Option<dispatch::Error>,
}

/// Radio-owned shared data plane. Fixed arenas are allocated at device
/// preparation; packet admission and completion never allocate queue nodes.
pub(crate) struct Datapath<R> {
    epoch: Epoch,
    pub(crate) rf: Rf<R>,
    radio: Radio<CpuPacket>,
    stations: Arena<Option<KBox<StationOwner>>>,
    statuses: Statuses,
    faulted: Option<Completed>,
    deadline_wake: Option<Arc<dyn Wake>>,
    credit_wake: Option<Arc<dyn Wake>>,
}

impl<R: rf::PolicyProvider> Datapath<R> {
    #[inline(never)]
    pub(crate) fn allocate(
        epoch: Epoch,
        rf: &mut Option<Rf<R>>,
        policy: SchedulerPolicy,
        station_count: NonZeroUsize,
        queues: NonZeroUsize,
        packets: NonZeroUsize,
        statuses: NonZeroUsize,
    ) -> Result<KBox<Self>> {
        // This backend does not yet have a qualified per-packet airtime
        // estimate/measurement source. Do not invent one from frame length.
        if policy.aql || policy.tx_airtime || policy.rx_airtime {
            return Err(ENOTSUPP);
        }
        if rf.is_none() {
            return Err(EINVAL);
        }
        KBox::new_uninit(GFP_KERNEL)?.write_init(try_init!(Self {
            epoch,
            radio: wireless_core::radio(
                epoch.device, policy, (station_count.get(), queues.get(), packets.get()),
            )?,
            stations: Arena::allocate(station_count.get(), || None)?,
            statuses: status::Queue::new(
                control::Cookies::default(),
                Arena::allocate(statuses.get(), || status::Slot::EMPTY)?,
            ).map_err(|error| Error::from_errno(error.linux()))?,
            faulted: None,
            deadline_wake: None,
            credit_wake: None,
            // Transfer the original RF authority only after every fallible
            // allocation above has succeeded.
            rf: rf.take().ok_or(EINVAL)?,
        } ? Error))
    }

    pub(crate) const fn epoch(&self) -> Epoch {
        self.epoch
    }

    /// One actual deadline producer bound before PHY publication.
    pub(crate) fn install_deadline_wake(&mut self, wake: Arc<dyn Wake>) -> dispatch::Result<()> {
        if self.deadline_wake.is_some() {
            return Err(dispatch::Error::BUSY);
        }
        self.deadline_wake = Some(wake);
        Ok(())
    }

    /// The physical owner has sealed and joined the original producer.
    /// Drop the returned Arc outside Core.
    pub(crate) fn take_deadline_wake(&mut self) -> Option<Arc<dyn Wake>> {
        self.deadline_wake.take()
    }

    pub(crate) fn wake_deadline(&self) {
        if let Some(wake) = &self.deadline_wake {
            wake.kick();
        }
    }

    /// Bind the original deferred capacity producer while hidden.
    pub(crate) fn install_credit_wake(&mut self, wake: Arc<dyn Wake>) -> dispatch::Result<()> {
        if self.credit_wake.is_some() {
            return Err(dispatch::Error::BUSY);
        }
        self.credit_wake = Some(wake);
        Ok(())
    }

    /// The caller drops this Arc outside Core after terminal producer join.
    pub(crate) fn take_credit_wake(&mut self) -> Option<Arc<dyn Wake>> {
        self.credit_wake.take()
    }

    /// Queue the original terminal worker for returned software credit
    /// or newly closed FIFO ownership. Never enter Core from the wake.
    fn wake_credit(&self) {
        if let Some(wake) = &self.credit_wake {
            wake.kick();
        }
    }

    /// Consume every currently due original MLME deadline. A pending
    /// effect remains owned until its worker takes it; do not overwrite
    /// it with a second transition. Taking the effect kicks this producer.
    /// Future deadlines are recomputed from actual station state.
    #[inline(never)]
    pub(crate) fn deadline_pass(&mut self, now: u64) -> DeadlinePass {
        let mut pass = DeadlinePass::default();
        let mut closed_data = false;
        for owner in self.stations.iter_mut().flatten() {
            // RF authorization is independent of MLME progress and must
            // be examined even while an original effect awaits execution.
            let was_open = owner.data_drain == DataDrain::Open;
            match Self::client_rf_deadline(owner, &mut self.radio, &mut self.rf.owner(), now) {
                Ok(Some(deadline)) => {
                    let delay = deadline.saturating_sub(now);
                    pass.next_ms = Some(pass.next_ms.map_or(delay, |old| old.min(delay)));
                }
                Ok(None) => {}
                Err(error) => {
                    pass.failure.get_or_insert(error);
                }
            }
            closed_data |= was_open && owner.data_drain == DataDrain::Pending;
            if let Err(error) = owner.ba_deadlines(&self.radio, &mut pass, now) {
                pass.failure.get_or_insert(error);
            }
            if owner.management_effect.is_some() {
                pass.effects |= Self::management_effect_ready(owner);
                continue;
            }
            pass.effects |= Self::retained_effect_ready(owner);
            let owner = &mut **owner;
            let Some(connection) = &mut owner.connection else {
                continue;
            };
            let Some((ticket, time)) = owner.native.deadline() else {
                continue;
            };
            if ticket.connection() != connection.binding().id() {
                pass.failure.get_or_insert(dispatch::Error::PROTOCOL);
                continue;
            }
            let delay = mlme::policy::remaining_ms(now, time);
            if delay != 0 {
                pass.next_ms = Some(pass.next_ms.map_or(delay, |old| old.min(delay)));
                continue;
            }
            match connection.expire(&mut owner.native, ticket, now) {
                Ok(effect) if effect != mlme::Effect::NONE => {
                    owner.observe_effect(effect);
                    owner.management_effect = Some(effect);
                    pass.effects |= Self::management_effect_ready(owner);
                }
                Ok(_) => {
                    // A matching due deadline must advance, retire, or
                    // disarm. Do not spin forever on invariant failure.
                    if let Some((_, next)) = owner.native.deadline() {
                        let delay = mlme::policy::remaining_ms(now, next);
                        if delay == 0 {
                            pass.failure.get_or_insert(dispatch::Error::PROTOCOL);
                        } else {
                            pass.next_ms = Some(pass.next_ms.map_or(delay, |old| old.min(delay)));
                        }
                    }
                }
                Err(error) => {
                    pass.failure.get_or_insert(error);
                }
            }
        }
        if closed_data {
            self.wake_credit();
        }
        pass
    }

    /// Drive loss of the complete original RF set through the same
    /// retained MLME drain used by administrative shutdown. No second
    /// connection owner or timer receipt is introduced.
    #[inline(never)]
    fn client_rf_deadline(
        owner: &mut StationOwner,
        radio: &mut Radio<CpuPacket>,
        rf: &mut rf::Owner<'_, R>,
        now: u64,
    ) -> dispatch::Result<Option<u64>> {
        let Some(receipt) = owner.client_rf.as_ref() else {
            return Ok(None);
        };
        if receipt.revoked {
            return Ok(None);
        }
        let id = receipt.connection;
        if owner
            .connection
            .as_ref()
            .is_none_or(|connection| connection.binding().id() != id)
            || owner.native.current() != Some(id)
        {
            return Err(dispatch::Error::STALE);
        }
        if let Some(deadline) = receipt.reservation.deadline(rf, now).map_err(rf_error)? {
            return Ok(Some(deadline));
        }

        Self::retire_client_rf(owner, radio, rf, id, now)?;
        Ok(None)
    }

    #[inline(never)]
    fn retire_client_rf(
        owner: &mut StationOwner,
        radio: &mut Radio<CpuPacket>,
        rf: &mut rf::Owner<'_, R>,
        id: mlme::ConnectionId,
        now: u64,
    ) -> dispatch::Result<()> {
        // Close publication even if the MLME transition or a later
        // physical queue join fails; retain that original failure.
        let closed = Self::close_station(owner, radio, rf, now, true);
        let effect = owner
            .native
            .rf_lost(id, now)
            .map_err(dispatch::owners::mlme_error)?;
        if effect != mlme::Effect::NONE {
            let ticket = match effect.work {
                mlme::Work::Drain(ticket, _) | mlme::Work::Recover(ticket) => ticket,
                _ => return Err(dispatch::Error::PROTOCOL),
            };
            if owner.admin_effect.is_some_and(|old| !matches!(
                old.work, mlme::Work::Drain(current, _) | mlme::Work::Recover(current) if current == ticket
            )) {
                return Err(dispatch::Error::PROTOCOL);
            }
            owner.admin_effect = Some(effect);
            owner.terminal_wait_capacity = false;
        }
        closed
    }

    /// Publish the actual Linux registration and original MLME together.
    /// All checks and storage reservation precede the endpoint admin gate.
    /// On error the caller retains both original unpublished owners.
    pub(crate) fn publish_station<P: Frontend, T: Transmit>(
        &mut self,
        registry: &mut Registry<'_, impl ProfileSource>,
        child: &Child<P, T>,
        station: &mut Option<KBox<StationOwner>>,
    ) -> dispatch::Result<()> {
        let owner = station.as_mut().ok_or(dispatch::Error::STALE)?;
        if owner.physical.epoch != self.epoch
            || Some(owner.physical) != child.firmware().station()
            || owner.id != child.id()
            || owner.net.id() != child.firmware().namespace()
            || self
                .stations
                .iter()
                .flatten()
                .any(|old| old.id == owner.id || old.physical == owner.physical)
        {
            return Err(dispatch::Error::STALE);
        }
        let slot = self
            .stations
            .iter_mut()
            .find(|slot| slot.is_none())
            .ok_or(dispatch::Error::NO_SPACE)?;
        let endpoint = child.endpoint().ok_or(dispatch::Error::STALE)?;
        owner.tx_stats = Some(endpoint.tx_stats());
        child.publish(registry)?;
        // The original owner was checked before publication; no fallible
        // operation follows the opening of the Linux endpoint admin gate.
        *slot = station.take();
        Ok(())
    }

    /// Resolve the original physical peer and link revision, not the reusable
    /// WCID or a guessed primary interface. An ambiguous owner is rejected.
    pub(crate) fn receive(
        &mut self,
        registry: &Registry<'_, impl ProfileSource>,
        source: rx_admission::Link,
        header: EthernetHeader,
        protected: bool,
        reception: Option<Reception>,
    ) -> dispatch::Result<(&StationOwner, control::Delivery)> {
        if source.station.epoch != self.epoch {
            return Err(dispatch::Error::STALE);
        }
        let mut owners = self.stations.iter_mut().flatten().filter(|owner| {
            owner
                .link(source.id)
                .is_ok_and(|link| link.native == source)
        });
        let owner = owners.next().ok_or(dispatch::Error::STALE)?;
        if owners.next().is_some() {
            return Err(dispatch::Error::PROTOCOL);
        }
        let delivery = owner.receive(registry, source, header, protected)?;
        // The BA reorder queue can release an older vector after a newer
        // one. Record only admitted observations on this exact live link.
        if let Some(rx) = reception
            && let Some(link) = owner
                .links
                .get_mut(usize::from(source.id))
                .and_then(Option::as_mut)
            && link.last_rx.is_none_or(|last| rx.seen_us >= last.seen_us)
        {
            link.last_rx = Some(rx);
        }
        Ok((owner, delivery))
    }

    pub(crate) fn station_mut(&mut self, id: InterfaceId) -> dispatch::Result<&mut StationOwner> {
        Self::find_mut(&mut self.stations, id.wire())
    }

    fn find_mut(
        stations: &mut [Option<KBox<StationOwner>>],
        id: NonZeroU64,
    ) -> dispatch::Result<&mut StationOwner> {
        stations
            .iter_mut()
            .flatten()
            .find(|entry| entry.id.wire() == id)
            .map(|entry| &mut **entry)
            .ok_or(dispatch::Error::STALE)
    }

    fn find(
        stations: &[Option<KBox<StationOwner>>],
        id: NonZeroU64,
    ) -> dispatch::Result<&StationOwner> {
        stations
            .iter()
            .flatten()
            .find(|entry| entry.id.wire() == id)
            .map(|entry| &**entry)
            .ok_or(dispatch::Error::STALE)
    }

    /// Resolve the original pending Prepare against a live inventory link,
    /// its held BSS and the original running link lifetime.
    #[inline(never)]
    pub(crate) fn preparation(
        &mut self,
        registry: &Registry<'_, impl ProfileSource>,
        id: InterfaceId,
        ticket: mlme::Ticket,
    ) -> dispatch::Result<Preparation> {
        let owner = Self::find_mut(&mut self.stations, id.wire())?;
        let connection = owner
            .connection
            .as_ref()
            .ok_or(dispatch::Error::NOT_CONNECTED)?;
        if connection.binding().id() != ticket.connection()
            || registry.running(id)? != connection.binding().activation()
            || owner
                .native
                .driver_work(ticket)
                .map_err(dispatch::owners::mlme_error)?
                != mlme::Work::Prepare(ticket)
        {
            return Err(dispatch::Error::STALE);
        }
        let original = owner
            .native
            .request(ticket.connection())
            .ok_or(dispatch::Error::STALE)?;
        let number = original.target.primary();
        let link = original
            .target
            .link(number)
            .ok_or(dispatch::Error::NO_LINK)?;
        if owner
            .management
            .get(usize::from(number))
            .is_none_or(Option::is_some)
        {
            return Err(dispatch::Error::BUSY);
        }
        let inventory = registry.resolve_link(
            id,
            if original.target.mld() {
                LinkNumber::Mld(number)
            } else {
                LinkNumber::Legacy
            },
        )?;
        let spec = registry.live_link(inventory)?;
        if inventory.lifetime() != link.lifetime
            || spec.address != link.local.bytes()
            || spec.radio != owner.physical.epoch.device
        {
            return Err(dispatch::Error::STALE);
        }
        Ok(Preparation {
            inventory,
            interface: owner.physical,
            peer: original.peer_lifetime,
            number,
            link,
            bss: connection.binding().bss(),
            protocol: connection.primary().port_policy().ethertype,
        })
    }

    /// Reserve the original RF authority and stage the corresponding
    /// inventory change before any physical Prepare is attempted.
    #[inline(never)]
    pub(crate) fn reserve_client<B: AsRef<[wireless_mt7925::board_policy::PowerRange]>>(
        &mut self,
        registry: &mut Registry<'_, impl ProfileSource>,
        id: InterfaceId,
        ticket: mlme::Ticket,
        context: &super::mt7925_setup::Context,
        board: &wireless_mt7925::board_policy::Board<B>,
        evidence: rf::NetworkEvidence,
        initial: &wireless_mt7925::control::InitialPeer,
        now: u64,
    ) -> dispatch::Result<(Arc<Proofs>, wireless_mt7925::regulatory::ClientPowerPlan)> {
        let route = self.preparation(registry, id, ticket)?;
        let owner = Self::find_mut(&mut self.stations, id.wire())?;
        let spec = registry.live_link(route.inventory)?;
        if owner.private_peer.is_none_or(|private| {
            private.connection != ticket.connection()
                || private.peer != route.peer
                || private.origin != route.interface
                || private.returned
        }) || owner.client_rf.is_some()
            || owner.prepared.is_some()
            || spec.channel.is_some()
            || spec.beacon_interval.is_some()
            || evidence.bssid != route.link.peer.bytes()
            || initial.address != evidence.bssid
            || initial.channel.control != route.link.channel
        {
            return Err(dispatch::Error::BUSY);
        }
        let mut rf = self.rf.owner();
        let (reservation, proofs, plan) = Proofs::reserve_client(
            &mut rf,
            context,
            board,
            route.interface,
            evidence,
            initial.channel,
            initial.phy.modes(),
            now,
        )
        .map_err(|error| dispatch::Error::platform(error.to_errno()))?;
        // Own the receipt before any later fallible registry operation.
        owner.client_rf = Some(ClientRf {
            connection: ticket.connection(),
            link: route.inventory,
            config: ChannelConfig {
                channel: None,
                beacon_interval: None,
            },
            reservation,
            channel: ClientChannel::Private,
            revoked: false,
        });
        let receipt = owner.client_rf.as_mut().ok_or(dispatch::Error::STALE)?;
        let staged = (|| {
            let grant = receipt
                .reservation
                .primary()
                .map_err(|e| dispatch::Error::platform(e.to_errno()))?;
            receipt.config = ChannelConfig {
                channel: Some(station::channel_use(&grant)),
                beacon_interval: Some(initial.interval),
            };
            let change = registry.begin_change(id.wiphy())?;
            receipt.channel = ClientChannel::Staged(change);
            registry.stage_change(change, receipt.link, receipt.config)?;
            registry.prepare_change(change)?;
            Ok(())
        })();
        if let Err(error) = staged {
            // SAFETY: no physical operation was attempted. On a
            // contradictory cleanup failure the receipt stays retained.
            unsafe { receipt.release(registry, &mut rf, now) }?;
            owner.client_rf = None;
            return Err(error);
        }
        self.wake_deadline();
        Ok((proofs, plan))
    }

    /// Serialize RF validation with the exact staged inventory transition.
    #[inline(never)]
    fn validate_client(
        &mut self,
        registry: &mut Registry<'_, impl ProfileSource>,
        id: InterfaceId,
        ticket: mlme::Ticket,
        proofs: &Proofs,
        permit: wireless_mt7925::regulatory::Permit,
        now: u64,
        armed: bool,
    ) -> dispatch::Result<(Preparation, ChangeTicket)> {
        let route = self.preparation(registry, id, ticket)?;
        let owner = Self::find_mut(&mut self.stations, id.wire())?;
        let receipt = owner.client_rf.as_mut().ok_or(dispatch::Error::STALE)?;
        let change = match receipt.channel {
            ClientChannel::Staged(change) if !armed => change,
            ClientChannel::Armed(change) if armed => change,
            _ => return Err(dispatch::Error::STALE),
        };
        let mut rf = self.rf.owner();
        let grant = receipt
            .reservation
            .primary()
            .map_err(|e| dispatch::Error::platform(e.to_errno()))?;
        if receipt.connection != ticket.connection()
            || receipt.link != route.inventory
            || registry.prepared_change(change, route.inventory)? != receipt.config
            || rf.validate(grant.ticket, true, now).map_err(rf_error)? != &grant
            || !proofs.contains(grant.ticket)
        {
            return Err(dispatch::Error::STALE);
        }
        proofs
            .validate(&mut rf, now)
            .map_err(|_| dispatch::Error::PERMISSION)?;
        scheduled::qualify_client_grant(&grant, route.link.peer.bytes(), permit)
            .map_err(|_| dispatch::Error::PERMISSION)?;
        Ok((route, change))
    }

    /// Arm the original private receipt immediately before the first
    /// firmware operation. Once armed, ordinary cancellation cannot
    /// recycle its owners even when firmware never returns an ACK.
    pub(crate) fn arm_client(
        &mut self,
        registry: &mut Registry<'_, impl ProfileSource>,
        id: InterfaceId,
        ticket: mlme::Ticket,
        proofs: &Proofs,
        permit: wireless_mt7925::regulatory::Permit,
        now: u64,
    ) -> dispatch::Result<()> {
        let (_, change) = self.validate_client(registry, id, ticket, proofs, permit, now, false)?;
        self.station_mut(id)?
            .client_rf
            .as_mut()
            .ok_or(dispatch::Error::STALE)?
            .channel = ClientChannel::Armed(change);
        Ok(())
    }

    /// Revalidate the armed channel and all RF grants after the real
    /// firmware acknowledgement, then publish the inventory transition.
    pub(crate) fn commit_client(
        &mut self,
        registry: &mut Registry<'_, impl ProfileSource>,
        id: InterfaceId,
        ticket: mlme::Ticket,
        proofs: &Proofs,
        permit: wireless_mt7925::regulatory::Permit,
        now: u64,
    ) -> dispatch::Result<Preparation> {
        let (route, change) =
            self.validate_client(registry, id, ticket, proofs, permit, now, true)?;
        let receipt = self
            .station_mut(id)?
            .client_rf
            .as_mut()
            .ok_or(dispatch::Error::STALE)?;
        registry.commit_change(change)?;
        receipt.channel = ClientChannel::Published;
        Ok(route)
    }

    /// A physical Prepare failure may restore the staged receipt only
    /// after the original registry returned the unpublished WCID.
    #[inline(never)]
    pub(crate) fn restore_private_client(
        &mut self,
        id: InterfaceId,
        ticket: mlme::Ticket,
    ) -> dispatch::Result<()> {
        let owner = self.station_mut(id)?;
        let private = owner.private_peer.ok_or(dispatch::Error::STALE)?;
        let receipt = owner.client_rf.as_mut().ok_or(dispatch::Error::STALE)?;
        if private.connection != ticket.connection()
            || private.returned
            || receipt.connection != private.connection
            || owner.prepared.is_some()
        {
            return Err(dispatch::Error::STALE);
        }
        let ClientChannel::Armed(change) = receipt.channel else {
            return Err(dispatch::Error::STALE);
        };
        receipt.channel = ClientChannel::Staged(change);
        Ok(())
    }

    /// Check the exact original peer is still private, including all
    /// shared producers and the RF transaction's exposure boundary.
    fn private_peer(
        &self,
        id: InterfaceId,
        connection: mlme::ConnectionId,
    ) -> dispatch::Result<PrivatePeer> {
        let owner = Self::find(&self.stations, id.wire())?;
        let private = owner.private_peer.ok_or(dispatch::Error::UNSUPPORTED)?;
        if private.connection != connection
            || private.origin != owner.physical
            || owner.native.current() != Some(connection)
            || owner
                .connection
                .as_ref()
                .is_none_or(|owner| owner.binding().id() != connection)
            || owner
                .native
                .request(connection)
                .is_none_or(|request| request.peer_lifetime != private.peer)
        {
            return Err(dispatch::Error::STALE);
        }
        if self.faulted.is_some()
            || self.statuses.owns_interface(id)
            || owner.peer.is_some()
            || owner.activation.active().is_some()
            || owner.activation.pending()
            || owner.links.iter().any(Option::is_some)
            || owner.management.iter().any(Option::is_some)
            || owner.management_tx.occupied()
            || owner.key_pending.is_some()
            || owner.pmf_inflight.is_some()
            || owner.mlme_inflight.is_some()
            || owner.prepared.is_some()
            || owner.terminal_connection.is_some()
            || owner.client_rf.as_ref().is_some_and(|receipt| {
                receipt.connection != connection
                    || !matches!(
                        receipt.channel,
                        ClientChannel::Private | ClientChannel::Staged(_) | ClientChannel::Joined
                    )
            })
        {
            return Err(dispatch::Error::BUSY);
        }
        Ok(private)
    }

    /// Convert a private Prepare failure into the original MLME drain,
    /// or take the exact newer drain already emitted by a concurrent
    /// timeout or administrative close. No firmware operation is retried.
    #[inline(never)]
    pub(crate) fn fail_private_prepare(
        &mut self,
        id: InterfaceId,
        ticket: mlme::Ticket,
        now: u64,
    ) -> dispatch::Result<mlme::Effect> {
        self.private_peer(id, ticket.connection())?;
        let owner = self.station_mut(id)?;
        let effect = if owner.native.driver_work(ticket) == Ok(mlme::Work::Prepare(ticket)) {
            owner
                .connection
                .as_mut()
                .ok_or(dispatch::Error::STALE)?
                .complete_driver(
                    &mut owner.native,
                    ticket,
                    DriverCompletion::Prepared(false),
                    now,
                )?
        } else {
            // The newer effect is retained in the original owner, not
            // reconstructed from a stale deadline or numeric peer ID.
            Self::take_private_retirement(owner, ticket)?
        };
        owner.observe_effect(effect);
        self.wake_deadline();
        Ok(effect)
    }

    #[inline(never)]
    fn take_private_retirement(
        owner: &mut StationOwner,
        ticket: mlme::Ticket,
    ) -> dispatch::Result<mlme::Effect> {
        fn current(owner: &StationOwner, ticket: mlme::Ticket, effect: &mlme::Effect) -> bool {
            match &effect.work {
                mlme::Work::Drain(current, _) | mlme::Work::Recover(current) => {
                    current.connection() == ticket.connection()
                        && owner.native.driver_work(*current) == Ok(effect.work)
                }
                _ => false,
            }
        }
        if owner
            .management_effect
            .as_ref()
            .is_some_and(|effect| current(owner, ticket, effect))
        {
            return owner.management_effect.take().ok_or(dispatch::Error::STALE);
        }
        owner
            .admin_effect
            .as_ref()
            .filter(|effect| current(owner, ticket, effect))
            .copied()
            .ok_or(dispatch::Error::STALE)
    }

    /// Keep a live terminal drain in the original effect owner while its
    /// preceding or terminal management packet joins. A later wake
    /// recomputes the original ticket's current phase.
    #[inline(never)]
    pub(crate) fn begin_termination(
        &mut self,
        id: InterfaceId,
        ticket: mlme::Ticket,
        now: u64,
    ) -> dispatch::Result<bool> {
        let owner = self.station_mut(id)?;
        let work = owner
            .native
            .driver_work(ticket)
            .map_err(dispatch::owners::mlme_error)?;
        if !Self::terminal_work_permitted(work)? {
            return Ok(false);
        }
        let retained = mlme::Effect { notice: None, work };
        if owner.admin_effect.is_some_and(|effect| effect != retained) {
            return Err(dispatch::Error::BUSY);
        }
        let newly_retained = owner.admin_effect.is_none();
        owner.admin_effect = Some(retained);
        let owner = Self::find_mut(&mut self.stations, id.wire())?;
        // Closing the shared scheduler is idempotent and preserves the
        // physical management binding, key owner and RF proof set.
        Self::close_station(owner, &mut self.radio, &mut self.rf.owner(), now, false)?;
        if newly_retained {
            self.wake_credit();
            self.wake_deadline();
        }
        Ok(true)
    }

    /// Arm terminal TX only after the old host producer actually joined.
    /// Revalidate the original work after releasing Core to join it.
    pub(crate) fn termination_progress(
        &mut self,
        id: InterfaceId,
        ticket: mlme::Ticket,
    ) -> dispatch::Result<TerminationProgress> {
        let owner = self.station_mut(id)?;
        let work = owner
            .native
            .driver_work(ticket)
            .map_err(dispatch::owners::mlme_error)?;
        if owner.admin_effect.is_none_or(|effect| {
            !matches!(effect.work, mlme::Work::Drain(current, _) | mlme::Work::Recover(current) if current == ticket)
        }) || owner.activation.active().is_some()
            || owner.activation.pending()
        {
            return Err(dispatch::Error::STALE);
        }
        if !Self::terminal_work_permitted(work)? {
            return Ok(TerminationProgress::Drain);
        }
        Ok(
            if owner.management_tx.occupied() || owner.terminal_wait_capacity {
                TerminationProgress::Pending
            } else if owner.management_tx.terminal_result(ticket).is_some() {
                TerminationProgress::Joined
            } else {
                // Arm the wait before releasing Core for the Port capacity
                // check. A completion during submission clears this flag;
                // it cannot be lost between a BUSY result and parking.
                owner.terminal_wait_capacity = true;
                TerminationProgress::Submit
            },
        )
    }

    /// Recheck the retained retirement after a definite pre-publication
    /// rejection. RF loss or expiry may supersede TX without replacing
    /// the original drain ticket.
    pub(crate) fn terminal_tx_permitted(
        &self,
        id: InterfaceId,
        ticket: mlme::Ticket,
    ) -> dispatch::Result<bool> {
        let owner = Self::find(&self.stations, id.wire())?;
        if owner.admin_effect.is_none_or(|effect| {
            !matches!(effect.work, mlme::Work::Drain(current, _) | mlme::Work::Recover(current) if current == ticket)
        }) {
            return Err(dispatch::Error::STALE);
        }
        Self::terminal_work_permitted(
            owner
                .native
                .driver_work(ticket)
                .map_err(dispatch::owners::mlme_error)?,
        )
    }

    fn terminal_work_permitted(work: mlme::Work) -> dispatch::Result<bool> {
        match work {
            mlme::Work::Drain(_, retirement) => Ok(retirement.transmit),
            mlme::Work::Recover(_) => Ok(false),
            _ => Err(dispatch::Error::STALE),
        }
    }

    /// Return the exact private peer for physical CPU-only retirement.
    /// No missing receipt, armed transaction or active WCID is accepted.
    #[inline(never)]
    pub(crate) fn private_drain(
        &self,
        id: InterfaceId,
        ticket: mlme::Ticket,
    ) -> dispatch::Result<PrivatePeer> {
        let private = self.private_peer(id, ticket.connection())?;
        let owner = Self::find(&self.stations, id.wire())?;
        let retirement = owner
            .native
            .retirement(ticket)
            .map_err(dispatch::owners::mlme_error)?;
        if retirement.connected || retirement.transmit {
            return Err(dispatch::Error::STALE);
        }
        Ok(private)
    }

    /// Complete only the exact private peer return under the original
    /// Core. Deadline/admin effects for this same drain may have arrived
    /// while the association owner was being retired.
    #[inline(never)]
    pub(crate) fn join_private_drain(
        &mut self,
        registry: &mut Registry<'_, impl ProfileSource>,
        id: InterfaceId,
        ticket: mlme::Ticket,
        private: PrivatePeer,
        now: u64,
    ) -> dispatch::Result<Retired<RequestBuffer>> {
        let owner = self.station_mut(id)?;
        if owner.private_peer != Some(private) {
            return Err(dispatch::Error::STALE);
        }
        owner
            .private_peer
            .as_mut()
            .ok_or(dispatch::Error::STALE)?
            .returned = true;
        self.private_drain(id, ticket)?;
        // SAFETY: the caller returned the exact CPU-only peer, and
        // private_drain proves that no physical/shared producer was armed.
        unsafe { self.join_retired_drain(registry, id, ticket, now) }
    }

    /// Complete a retained drain under Core. Only effects for this exact
    /// ticket may have accumulated while the transport was being retired.
    ///
    /// # Safety
    /// The caller has joined all producers that can access the original
    /// connection's memory, transmit grants or management requests.
    #[inline(never)]
    pub(crate) unsafe fn join_retired_drain(
        &mut self,
        registry: &mut Registry<'_, impl ProfileSource>,
        id: InterfaceId,
        ticket: mlme::Ticket,
        now: u64,
    ) -> dispatch::Result<Retired<RequestBuffer>> {
        let owner = self.station_mut(id)?;
        if let Some(effect) = owner.management_effect {
            if !matches!(effect.work, mlme::Work::Drain(current, _) | mlme::Work::Recover(current) if current == ticket)
            {
                return Err(dispatch::Error::BUSY);
            }
            owner.management_effect = None;
        }
        let admin = owner.admin_effect;
        if admin.is_some_and(|effect| !matches!(effect.work, mlme::Work::Drain(current, _) | mlme::Work::Recover(current) if current == ticket)) {
            return Err(dispatch::Error::BUSY);
        }
        // SAFETY: the caller joined all original physical owners.
        let retired = unsafe { self.connection_drained(registry, id, ticket, now) }?;
        let owner = self.station_mut(id)?;
        owner.admin_effect = None;
        Ok(retired)
    }

    /// A finite RX/mailbox prefix exceeded one service budget. Return
    /// this exact effect to the worker without waiting for another TX.
    pub(crate) fn continue_retirement(
        &mut self,
        id: InterfaceId,
        ticket: mlme::Ticket,
    ) -> dispatch::Result<()> {
        let owner = self.station_mut(id)?;
        if owner.admin_effect.is_none_or(|effect| {
            !matches!(effect.work, mlme::Work::Drain(current, _) | mlme::Work::Recover(current) if current == ticket)
        }) {
            return Err(dispatch::Error::STALE);
        }
        owner.retirement_wait = false;
        self.wake_deadline();
        Ok(())
    }

    /// Select the original private vs exposed ownership path, not an
    /// error-based fallback from a failed private drain.
    pub(crate) fn retirement_is_private(
        &self,
        id: InterfaceId,
        ticket: mlme::Ticket,
    ) -> dispatch::Result<bool> {
        let owner = Self::find(&self.stations, id.wire())?;
        owner
            .native
            .retirement(ticket)
            .map_err(dispatch::owners::mlme_error)?;
        if owner
            .connection
            .as_ref()
            .is_none_or(|connection| connection.binding().id() != ticket.connection())
        {
            return Err(dispatch::Error::STALE);
        }
        Ok(owner.private_peer.is_some())
    }

    /// Retain the exact exposed drain and close upper admission. Arm
    /// the wait before checking physical/terminal ownership so a racing
    /// completion cannot be lost. Recover may not send another frame.
    #[inline(never)]
    pub(crate) fn begin_exposed_drain(
        &mut self,
        id: InterfaceId,
        ticket: mlme::Ticket,
        now: u64,
    ) -> dispatch::Result<(PhysicalStation, NonZeroU64, bool)> {
        let owner = self.station_mut(id)?;
        let work = owner
            .native
            .driver_work(ticket)
            .map_err(dispatch::owners::mlme_error)?;
        let recovery = match work {
            mlme::Work::Drain(_, retirement) => {
                if retirement.transmit && owner.management_tx.terminal_result(ticket).is_none() {
                    return Err(dispatch::Error::STALE);
                }
                false
            }
            mlme::Work::Recover(_) => true,
            _ => return Err(dispatch::Error::STALE),
        };
        if owner.private_peer.is_some()
            || owner.prepared.is_none()
            || owner
                .connection
                .as_ref()
                .is_none_or(|connection| connection.binding().id() != ticket.connection())
            || owner
                .client_rf
                .as_ref()
                .is_none_or(|rf| rf.connection != ticket.connection())
            || owner.admin_effect.is_some_and(|effect| {
                !matches!(effect.work,
                mlme::Work::Drain(current, _) | mlme::Work::Recover(current) if current == ticket)
            })
        {
            return Err(dispatch::Error::STALE);
        }
        let peer = owner
            .native
            .request(ticket.connection())
            .ok_or(dispatch::Error::STALE)?
            .peer_lifetime;
        let origin = owner.physical;
        owner.admin_effect = Some(mlme::Effect { notice: None, work });
        owner.retirement_wait = true;
        let owner = Self::find_mut(&mut self.stations, id.wire())?;
        Self::close_station(owner, &mut self.radio, &mut self.rf.owner(), now, true)?;
        self.wake_credit();
        Ok((origin, peer, recovery))
    }

    /// Once every original software queue, selection, published packet,
    /// status and management command has joined, retire the shared TX
    /// peer and its hardware key view. Native key material remains with
    /// the original association, and no MLME Drained is emitted here.
    #[inline(never)]
    pub(crate) fn retire_shared_for_drain(
        &mut self,
        id: InterfaceId,
        ticket: mlme::Ticket,
        peer: NonZeroU64,
    ) -> dispatch::Result<bool> {
        let owner = Self::find(&self.stations, id.wire())?;
        if owner
            .native
            .request(ticket.connection())
            .is_none_or(|request| request.peer_lifetime != peer)
            || owner.admin_effect.is_none_or(|effect| {
                !matches!(effect.work,
                mlme::Work::Drain(current, _) | mlme::Work::Recover(current) if current == ticket)
            })
            || owner.activation.active().is_some()
            || owner.activation.pending()
            || owner.management.iter().any(Option::is_some)
        {
            return Err(dispatch::Error::STALE);
        }
        if self.faulted.is_some() {
            return Err(dispatch::Error::PROTOCOL);
        }
        if owner.management_tx.occupied()
            || owner.key_pending.is_some()
            || owner.pmf_inflight.is_some()
            || owner.mlme_inflight.is_some()
            || self.statuses.owns_interface(id)
        {
            return Ok(false);
        }
        if let Some(tx) = owner.peer.as_ref() {
            if tx.lifetime() != peer {
                return Err(dispatch::Error::STALE);
            }
            match self.retire_peer(id) {
                Ok(()) => {}
                Err(dispatch::Error::BUSY) => return Ok(false),
                Err(error) => return Err(error),
            }
        }
        let owner = Self::find(&self.stations, id.wire())?;
        if owner.links.iter().any(Option::is_some) {
            return Err(dispatch::Error::PROTOCOL);
        }
        Ok(true)
    }

    /// Install the actual native management source before accepting its
    /// frames. Authentication does not require the data-plane peer or
    /// queues to exist yet. The physical caller holds its control gate.
    #[inline(never)]
    pub(crate) fn bind_management(
        &mut self,
        registry: &Registry<'_, impl ProfileSource>,
        id: InterfaceId,
        source: management_rx::Source,
    ) -> dispatch::Result<()> {
        let owner = Self::find_mut(&mut self.stations, id.wire())?;
        let connection = owner
            .connection
            .as_ref()
            .ok_or(dispatch::Error::NOT_CONNECTED)?;
        if registry.running(id)? != connection.binding().activation() {
            return Err(dispatch::Error::STALE);
        }
        let binding = management_rx::Binding::new(source, owner.physical, &owner.native)
            .map_err(management_error)?;
        let rx = binding.rx();
        let original = owner
            .native
            .request(rx.connection)
            .ok_or(dispatch::Error::STALE)?;
        let number = if original.target.mld() {
            LinkNumber::Mld(rx.id)
        } else {
            LinkNumber::Legacy
        };
        let inventory = registry.resolve_link(id, number)?;
        if inventory.lifetime() != rx.lifetime
            || registry.live_link(inventory)?.address != source.link().addresses.local
        {
            return Err(dispatch::Error::STALE);
        }
        let slot = owner
            .management
            .get_mut(usize::from(rx.id))
            .ok_or(dispatch::Error::NO_LINK)?;
        if slot.is_some_and(|old| old != binding) {
            return Err(dispatch::Error::BUSY);
        }
        *slot = Some(binding);
        Ok(())
    }

    /// Resolve an exact pending physical transition to the original
    /// current management link, before leaving Core for firmware I/O.
    pub(crate) fn driver_binding(
        &mut self,
        registry: &Registry<'_, impl ProfileSource>,
        id: InterfaceId,
        ticket: mlme::Ticket,
        number: Option<u8>,
    ) -> dispatch::Result<(mlme::Work, management_rx::Binding)> {
        let owner = self.station_mut(id)?;
        let connection = owner
            .connection
            .as_ref()
            .ok_or(dispatch::Error::NOT_CONNECTED)?;
        if connection.binding().id() != ticket.connection()
            || registry.running(id)? != connection.binding().activation()
        {
            return Err(dispatch::Error::STALE);
        }
        let work = owner
            .native
            .driver_work(ticket)
            .map_err(dispatch::owners::mlme_error)?;
        let original = owner
            .native
            .request(ticket.connection())
            .ok_or(dispatch::Error::STALE)?;
        let number = number.unwrap_or_else(|| original.target.primary());
        let inventory = registry.resolve_link(
            id,
            if original.target.mld() {
                LinkNumber::Mld(number)
            } else if number == 0 {
                LinkNumber::Legacy
            } else {
                return Err(dispatch::Error::NO_LINK);
            },
        )?;
        let binding = owner
            .management
            .get(usize::from(number))
            .copied()
            .flatten()
            .ok_or(dispatch::Error::NO_LINK)?;
        if binding.rx().connection != ticket.connection()
            || binding.rx().lifetime != inventory.lifetime()
            || management_rx::Binding::new(binding.source(), owner.physical, &owner.native)
                .map_err(management_error)?
                != binding
        {
            return Err(dispatch::Error::STALE);
        }
        Ok((work, binding))
    }

    /// Resolve the original draining primary link and negotiated security.
    /// No ordinary data admission is needed for this terminal operation.
    #[inline(never)]
    pub(crate) fn termination_plan(
        &mut self,
        registry: &Registry<'_, impl ProfileSource>,
        id: InterfaceId,
        ticket: mlme::Ticket,
    ) -> dispatch::Result<(management_rx::Binding, bool)> {
        let (work, binding) = self.driver_binding(registry, id, ticket, None)?;
        if !matches!(work, mlme::Work::Drain(_, retirement) if retirement.transmit) {
            return Err(dispatch::Error::STALE);
        }
        let owner = self.station_mut(id)?;
        let connection = owner.connection.as_ref().ok_or(dispatch::Error::STALE)?;
        let pmf::Peer::Known { pmf, .. } = connection.management_peer(&owner.native)? else {
            return Err(dispatch::Error::STALE);
        };
        Ok((binding, pmf))
    }

    /// The physical Port selected protection from the exact native
    /// key table. Recheck the retained policy and reserve the same slot
    /// and RF proof set used by other management transmissions.
    #[inline(never)]
    pub(crate) fn reserve_termination(
        &mut self,
        registry: &Registry<'_, impl ProfileSource>,
        id: InterfaceId,
        ticket: mlme::Ticket,
        selected: bool,
        receipt: management_tx::Receipt,
        frame: &mut Option<CpuPacket>,
        storage: &mut Option<PacketStorage<Account>>,
    ) -> dispatch::Result<Packet<Account>> {
        if self.faulted.is_some() {
            return Err(dispatch::Error::BUSY);
        }
        let (binding, pmf) = self.termination_plan(registry, id, ticket)?;
        if pmf != selected || binding != receipt.binding() {
            return Err(dispatch::Error::STALE);
        }
        let owner = self.station_mut(id)?;
        owner.management_binding(registry, receipt)?;
        let prepared = owner.prepared.as_ref().ok_or(dispatch::Error::STALE)?;
        let descriptor = prepared.descriptor;
        let proofs = prepared.proofs.clone();
        let bytes = frame.as_ref().ok_or(dispatch::Error::INVALID)?.bytes();
        if storage.is_none() {
            return Err(dispatch::Error::INVALID);
        }
        let ies = match &owner.termination_ies {
            Some((original, ies)) if *original == ticket => ies.as_slice(),
            Some(_) => return Err(dispatch::Error::STALE),
            None => &[],
        };
        let notification = termination_frame(bytes, &[])?;
        owner
            .management_tx
            .reserve_termination(receipt, binding, &owner.native, bytes, ies)
            .map_err(management_tx_error)?;
        owner.termination_frame = Some((ticket, notification));
        let (Some(frame), Some(storage)) = (frame.take(), storage.take()) else {
            return Err(dispatch::Error::PROTOCOL);
        };
        Ok(scheduled::management_packet(
            storage, receipt, frame, descriptor, proofs,
        ))
    }

    /// Reserve an original CPU-owned management frame for the native ring.
    /// The caller preallocates its storage outside Core and retains both
    /// owners if admission rejects before physical staging.
    #[inline(never)]
    pub(crate) fn reserve_management(
        &mut self,
        registry: &Registry<'_, impl ProfileSource>,
        id: InterfaceId,
        ticket: mlme::Ticket,
        frame: &mut Option<CpuPacket>,
        storage: &mut Option<PacketStorage<Account>>,
    ) -> dispatch::Result<Packet<Account>> {
        if self.faulted.is_some() {
            return Err(dispatch::Error::BUSY);
        }
        let owner = Self::find_mut(&mut self.stations, id.wire())?;
        if owner.management_effect.is_some() {
            return Err(dispatch::Error::BUSY);
        }
        if matches!(
            owner.native.transmission(ticket),
            Ok(mlme::Transmission::Association { .. })
        ) {
            owner
                .connection
                .as_ref()
                .ok_or(dispatch::Error::STALE)?
                .management_peer(&owner.native)?;
        }
        let original = owner
            .native
            .request(ticket.connection())
            .ok_or(dispatch::Error::STALE)?;
        let binding = owner
            .management
            .get(usize::from(original.target.primary()))
            .copied()
            .flatten()
            .ok_or(dispatch::Error::STALE)?;
        let receipt = management_tx::Receipt::new(binding, &owner.native, ticket)
            .map_err(management_tx_error)?;
        owner.management_binding(registry, receipt)?;
        let prepared = owner.prepared.as_ref().ok_or(dispatch::Error::STALE)?;
        let link = prepared.descriptor;
        let proofs = prepared.proofs.clone();
        let bytes = frame.as_ref().ok_or(dispatch::Error::INVALID)?.bytes();
        if storage.is_none() {
            return Err(dispatch::Error::INVALID);
        }
        owner
            .management_tx
            .reserve(receipt, binding, &owner.native, bytes)
            .map_err(management_tx_error)?;
        // Both slots were checked under the same exclusive borrow.
        let (Some(frame), Some(storage)) = (frame.take(), storage.take()) else {
            return Err(dispatch::Error::PROTOCOL);
        };
        Ok(scheduled::management_packet(
            storage, receipt, frame, link, proofs,
        ))
    }

    /// Reserve the original associated BA response on the same station
    /// management slot and native packet path, using its current link
    /// policy and RF proof set rather than a caller-supplied descriptor.
    #[inline(never)]
    pub(crate) fn reserve_ba(
        &mut self,
        registry: &Registry<'_, impl ProfileSource>,
        reply: &ba::ActionTx,
        frame: &mut Option<CpuPacket>,
        storage: &mut Option<PacketStorage<Account>>,
    ) -> dispatch::Result<Packet<Account>> {
        if management_tx::ActionClass::parse(reply.bytes()).map_err(management_tx_error)?
            != management_tx::ActionClass::BlockAck
        {
            return Err(dispatch::Error::PROTOCOL);
        }
        self.station_mut(reply.route.interface)?
            .check_ba_action(reply.guard())?;
        self.reserve_associated_action(
            registry,
            reply.route,
            reply.protected,
            reply.bytes(),
            frame,
            storage,
        )
    }

    /// Reserve the original associated action in the same station slot,
    /// native packet storage, descriptor and RF proof set. The protocol
    /// owner retains its own exact publication gate and terminal join.
    #[inline(never)]
    pub(crate) fn reserve_associated_action(
        &mut self,
        registry: &Registry<'_, impl ProfileSource>,
        route: NoticeRoute,
        protected: bool,
        body: &[u8],
        frame: &mut Option<CpuPacket>,
        storage: &mut Option<PacketStorage<Account>>,
    ) -> dispatch::Result<Packet<Account>> {
        if self.faulted.is_some() {
            return Err(dispatch::Error::BUSY);
        }
        let (owner, _) = self.pmf_notice_owner(registry, route)?;
        if owner.management_effect.is_some() {
            return Err(dispatch::Error::BUSY);
        }
        let binding = route.binding;
        let class = management_tx::ActionClass::parse(body).map_err(management_tx_error)?;
        let key = owner.action_key(binding, class)?;
        if key.is_some() != protected {
            return Err(dispatch::Error::STALE);
        }
        let link = owner.link(binding.rx().id)?;
        if link.native != binding.source().link()
            || link.policy.station != link.native.station
            || registry.resolve_link(owner.id, link.inventory.number())? != link.inventory
        {
            return Err(dispatch::Error::STALE);
        }
        let policy = link.policy.link;
        let proofs = link.proofs.clone();
        let bytes = frame.as_ref().ok_or(dispatch::Error::INVALID)?.bytes();
        if storage.is_none() {
            return Err(dispatch::Error::INVALID);
        }
        let receipt = owner
            .management_tx
            .reserve_action(binding, &owner.native, key, body, bytes)
            .map_err(management_tx_error)?;
        let (Some(frame), Some(storage)) = (frame.take(), storage.take()) else {
            return Err(dispatch::Error::PROTOCOL);
        };
        Ok(scheduled::management_packet(
            storage, receipt, frame, policy, proofs,
        ))
    }

    /// The same native TX ring is shared with the data pump, but management
    /// publishes one isolated original account under the ordered producer gates. The
    /// physical queue validates DMA, PID and native RF alongside this guard.
    #[inline(never)]
    pub(crate) fn publish_management<P: Frontend<Account = Account>>(
        &mut self,
        registry: &Registry<'_, impl ProfileSource>,
        producer: NativePublication<'_, P>,
        receipt: management_tx::Receipt,
        now: u64,
    ) -> core::result::Result<usize, tx::Error<Error>> {
        if self.faulted.is_some() {
            return Err(tx::Error::Publication(EIO));
        }
        let owner = Self::find_mut(
            &mut self.stations,
            receipt.binding().rx().connection.interface(),
        )
        .map_err(|error| tx::Error::Publication(Error::from_errno(error.linux())))?;
        let binding = owner
            .management_binding(registry, receipt)
            .map_err(|error| tx::Error::Publication(Error::from_errno(error.linux())))?;
        producer.publish(&mut ManagementBatch {
            owner,
            binding,
            receipt,
            rf: &mut self.rf.owner(),
            now,
            seen: false,
        })
    }

    /// Locate the original retained effect without a separate interface list.
    pub(crate) fn next_private_bss(&self) -> Option<InterfaceId> {
        self.stations
            .iter()
            .flatten()
            .find(|owner| owner.private_bss.is_some())
            .map(|owner| owner.id)
    }

    /// New SME commands cannot overwrite outstanding native effects,
    /// prior management transmissions or an administrative drain.
    pub(crate) fn connection_command_ready(
        &mut self,
        id: InterfaceId,
        mode: dispatch::station::Mode,
    ) -> dispatch::Result<()> {
        let owner = self.station_mut(id)?;
        if owner.management_effect.is_some()
            || owner.management_tx.occupied()
            || owner.admin_effect.is_some()
            || owner
                .mlme_inflight
                .is_some_and(|notice| !notice.accepts_response(&owner.native, mode))
            || owner.terminal_connection.is_some()
        {
            return Err(dispatch::Error::BUSY);
        }
        Ok(())
    }

    fn management_effect_ready(owner: &StationOwner) -> bool {
        // A superseding administrative drain may consume the pending
        // work without transmitting. Otherwise retire_management wakes
        // the deadline and effect workers after the old slot is returned.
        owner.management_effect.is_some_and(|effect| {
            owner.admin_effect.is_some() || !owner.management_tx.blocks(effect.work)
        })
    }

    fn retained_effect_ready(owner: &StationOwner) -> bool {
        let Some(effect) = owner.admin_effect else {
            return false;
        };
        if owner.retirement_wait {
            let ticket = match effect.work {
                mlme::Work::Drain(ticket, _) | mlme::Work::Recover(ticket) => ticket,
                _ => return false,
            };
            // A real completion wakes this wait. The original MLME
            // deadline may independently advance it to Recover.
            return owner.native.driver_work(ticket) != Ok(effect.work);
        }
        if let mlme::Work::Drain(ticket, retirement) = effect.work
            && retirement.transmit
            && (owner.management_tx.occupied() || owner.terminal_wait_capacity)
        {
            // A changed retirement may revoke transmit authority without
            // changing the work variant. Revisit the exact original ticket
            // even while its terminal packet or capacity wait is retained.
            return owner.native.driver_work(ticket) != Ok(effect.work);
        }
        true
    }

    pub(crate) fn next_management_effect(&self) -> Option<InterfaceId> {
        self.stations
            .iter()
            .flatten()
            .find(|owner| Self::management_effect_ready(owner) || Self::retained_effect_ready(owner))
            .map(|owner| owner.id)
    }

    /// Transfer the exact result of a management completion to its effect
    /// worker. An unconsumed result prevents a replacement TX reservation.
    pub(crate) fn take_management_effect(
        &mut self,
        id: InterfaceId,
    ) -> dispatch::Result<Option<mlme::Effect>> {
        let owner = self.station_mut(id)?;
        let effect = Self::take_station_effect(owner)?;
        self.wake_deadline();
        Ok(effect)
    }

    #[inline(never)]
    fn take_station_effect(owner: &mut StationOwner) -> dispatch::Result<Option<mlme::Effect>> {
        owner
            .native
            .take_effect(&mut owner.management_effect, owner.admin_effect.as_ref())
            .map_err(dispatch::owners::mlme_error)
    }

    /// Record the actual BSS/association negotiation for the original
    /// connection before any protected association exchange is sent.
    pub(crate) fn qualify_management(
        &mut self,
        registry: &Registry<'_, impl ProfileSource>,
        id: InterfaceId,
        connection: mlme::ConnectionId,
        selected: ManagementProtection,
    ) -> dispatch::Result<()> {
        let owner = self.station_mut(id)?;
        let original = owner
            .connection
            .as_mut()
            .ok_or(dispatch::Error::NOT_CONNECTED)?;
        if registry.running(id)? != original.binding().activation() {
            return Err(dispatch::Error::STALE);
        }
        original.qualify_management(&owner.native, connection, selected)
    }

    /// Revoke the original admission revision before native reprogramming.
    /// A delayed close cannot remove a replacement's source.
    pub(crate) fn close_management(
        &mut self,
        id: InterfaceId,
        source: management_rx::Source,
    ) -> dispatch::Result<()> {
        let owner = Self::find_mut(&mut self.stations, id.wire())?;
        let slot = owner
            .management
            .get_mut(usize::from(source.link().id))
            .ok_or(dispatch::Error::NO_LINK)?;
        if slot.is_none_or(|binding| binding.source() != source) {
            return Err(dispatch::Error::STALE);
        }
        *slot = None;
        Ok(())
    }

    /// Authenticate and transition the original shared station under
    /// the original native delivery gate. Check the exact connection,
    /// inventory and selected policy before the replay owner can commit.
    /// The returned effect is executed only after both gates are released.
    #[inline(never)]
    pub(crate) fn receive_management<'a>(
        &mut self,
        registry: &Registry<'_, impl ProfileSource>,
        capture: management_rx::Capture,
        admit: impl FnOnce(
            wireless_mac80211::pmf::Peer,
            wireless_ieee80211::channel::Channel,
        ) -> core::result::Result<
            wireless_mac80211::pmf::Admitted<'a>,
            management_rx::Error,
        >,
        scratch: &mut mlme::topology::Scratch<'_>,
        seen_ms: u64,
        now: u64,
    ) -> core::result::Result<AcceptedManagement, Rejection> {
        if self.faulted.is_some() {
            return Err(dispatch::Error::BUSY.into());
        }
        let source = capture.source();
        let mut owners = self
            .stations
            .iter_mut()
            .flatten()
            .filter(|owner| owner.physical == source.interface());
        let owner = owners.next().ok_or(dispatch::Error::STALE)?;
        if owners.next().is_some() {
            return Err(dispatch::Error::PROTOCOL.into());
        }
        let connection = owner
            .connection
            .as_ref()
            .ok_or(dispatch::Error::NOT_CONNECTED)?;
        if registry.running(owner.id)? != connection.binding().activation() {
            return Err(dispatch::Error::STALE.into());
        }
        let binding = owner
            .management
            .get(usize::from(source.link().id))
            .copied()
            .flatten()
            .ok_or(dispatch::Error::STALE)?;
        let rx = binding.rx();
        let original = owner
            .native
            .request(rx.connection)
            .ok_or(dispatch::Error::STALE)?;
        let number = if original.target.mld() {
            LinkNumber::Mld(rx.id)
        } else {
            LinkNumber::Legacy
        };
        if registry.resolve_link(owner.id, number)?.lifetime() != rx.lifetime {
            return Err(dispatch::Error::STALE.into());
        }
        if binding.source() != source
            || management_rx::Binding::new(source, owner.physical, &owner.native)
                .map_err(management_error)?
                != binding
        {
            return Err(dispatch::Error::STALE.into());
        }
        let link = original.target.link(rx.id).ok_or(dispatch::Error::STALE)?;
        if capture.channel() != link.channel {
            return Err(dispatch::Error::STALE.into());
        }
        let policy = if capture.authentication() {
            connection.authentication_peer(&owner.native)?
        } else {
            connection.management_peer(&owner.native)?
        };
        let frame = admit(policy, link.channel).map_err(|error| Rejection::Admission {
            route: NoticeRoute {
                interface: owner.id,
                binding,
            },
            error,
        })?;
        // Retain only the authenticated header and admitted body, with
        // no hardware crypto trailer or stale DMA-backed references.
        let termination = matches!(frame.header.control.subtype(), 10 | 12)
            .then(|| termination_frame(frame.wire_header, frame.body))
            .transpose()?;
        let effect = binding
            .receive(capture, &mut owner.native, &frame, scratch, now)
            .map_err(management_error)?;
        if let (Some(bytes), mlme::Work::Drain(ticket, retirement)) = (termination, effect.work)
            && matches!(retirement.cause, mlme::Cause::Peer(..))
        {
            owner.termination_frame = Some((ticket, bytes));
        }
        owner.observe_effect(effect);
        // Only a beacon admitted against the actual installed association
        // may renew its exact original RF set. A changed or expired AP
        // authorization closes all producers without a terminal RF packet.
        let was_open = owner.data_drain == DataDrain::Open;
        let renewed = if frame.header.control.subtype() == 8 && owner.native.connected() {
            Self::renew_client_beacon(
                owner,
                &mut self.radio,
                &mut self.rf.owner(),
                &frame,
                capture.channel(),
                seen_ms,
                now,
            )
        } else {
            Ok(())
        };
        let accepted = AcceptedManagement {
            route: NoticeRoute {
                interface: owner.id,
                binding,
            },
            effect,
            header: frame.header,
            header_len: frame.wire_header.len(),
            body_len: frame.body.len(),
            proof: frame.proof,
        };
        let closed_data = was_open && owner.data_drain == DataDrain::Pending;
        if closed_data {
            self.wake_credit();
        }
        self.wake_deadline();
        renewed?;
        Ok(accepted)
    }

    #[inline(never)]
    fn renew_client_beacon(
        owner: &mut StationOwner,
        radio: &mut Radio<CpuPacket>,
        rf: &mut rf::Owner<'_, R>,
        frame: &wireless_mac80211::pmf::Admitted<'_>,
        primary: wireless_ieee80211::channel::Channel,
        seen_ms: u64,
        now: u64,
    ) -> dispatch::Result<()> {
        let receipt = owner.client_rf.as_mut().ok_or(dispatch::Error::STALE)?;
        if receipt.revoked
            || !matches!(receipt.channel, ClientChannel::Published)
            || owner.native.current() != Some(receipt.connection)
        {
            return Err(dispatch::Error::STALE);
        }
        let id = receipt.connection;
        if receipt
            .reservation
            .renew_beacon(rf, frame, primary, seen_ms, now)
            .is_err()
        {
            Self::retire_client_rf(owner, radio, rf, id, now)?;
        }
        Ok(())
    }

    /// Resolve a checked station key request to its exact original
    /// active physical link, without resolving a WCID later by address.
    fn key_route(
        &mut self,
        registry: &Registry<'_, impl ProfileSource>,
        target: Target,
        scope: keys::Scope,
        index: u8,
    ) -> dispatch::Result<KeyRoute> {
        let owner = self.station_mut(target.id())?;
        let connection = owner
            .connection
            .as_ref()
            .ok_or(dispatch::Error::NOT_CONNECTED)?;
        let activation = connection.binding().activation();
        if target.activation != Some(activation)
            || registry.running(owner.id)? != activation
            || owner.native.current() != Some(connection.binding().id())
            || connection.primary().namespace() != owner.net.id()
        {
            return Err(dispatch::Error::STALE);
        }
        let original = owner
            .native
            .request(connection.binding().id())
            .ok_or(dispatch::Error::STALE)?;
        let (number, inventory) = match scope {
            keys::Scope::Pairwise(peer) if index < 4 && peer == original.target.peer().bytes() => {
                let number = original.target.primary();
                let link = if original.target.mld() {
                    LinkNumber::Mld(number)
                } else {
                    LinkNumber::Legacy
                };
                (number, registry.resolve_link(owner.id, link)?)
            }
            keys::Scope::Group {
                link: LinkTarget::Legacy,
                peer: None,
            } if !original.target.mld() => {
                (0, registry.resolve_link(owner.id, LinkNumber::Legacy)?)
            }
            keys::Scope::Group {
                link: LinkTarget::Mld(id),
                peer: None,
            } if original.target.mld() && id.interface() == owner.id => {
                let LinkNumber::Mld(number) = id.number() else {
                    return Err(dispatch::Error::INVALID);
                };
                if registry.resolve_link(owner.id, LinkNumber::Mld(number))? != id {
                    return Err(dispatch::Error::STALE);
                }
                (number, id)
            }
            _ => return Err(dispatch::Error::INVALID),
        };
        let binding = owner
            .management
            .get(usize::from(number))
            .copied()
            .flatten()
            .ok_or(dispatch::Error::NO_LINK)?;
        if binding.rx().connection != connection.binding().id()
            || binding.rx().lifetime != inventory.lifetime()
            || management_rx::Binding::new(binding.source(), owner.physical, &owner.native)
                .map_err(management_error)?
                != binding
        {
            return Err(dispatch::Error::STALE);
        }
        let pmf::Peer::Known {
            associated: true,
            pmf,
            ..
        } = connection.management_peer(&owner.native)?
        else {
            return Err(dispatch::Error::PERMISSION);
        };
        if index >= 4 && !pmf {
            return Err(dispatch::Error::PERMISSION);
        }
        Ok(KeyRoute {
            interface: owner.id,
            activation,
            scope,
            binding,
            index,
        })
    }

    /// Keep a single ordered key command on the original station until
    /// the transport completion joins, including a failed Port entry.
    pub(crate) fn reserve_key(
        &mut self,
        registry: &Registry<'_, impl ProfileSource>,
        key: keys::Key<'_>,
    ) -> dispatch::Result<KeyRoute> {
        if key.index > 7 || matches!(key.scope, keys::Scope::Group { peer: Some(_), .. }) {
            return Err(dispatch::Error::UNSUPPORTED);
        }
        let route = self.key_route(registry, key.target, key.scope, key.index)?;
        let owner = self.station_mut(route.interface)?;
        if owner.key_pending.is_some() {
            return Err(dispatch::Error::BUSY);
        }
        owner.key_pending = Some(route);
        Ok(route)
    }

    /// Recheck the accepted route while the native association gate and
    /// Core are both held. A closed/replaced connection cannot get a key.
    pub(crate) fn check_key(
        &mut self,
        registry: &Registry<'_, impl ProfileSource>,
        route: KeyRoute,
    ) -> dispatch::Result<()> {
        let owner = self.station_mut(route.interface)?;
        if owner.key_pending != Some(route) {
            return Err(dispatch::Error::STALE);
        }
        let view = registry.terminal_interface(owner.net.id(), owner.id)?;
        let target = Target {
            interface: view,
            activation: Some(route.activation),
        };
        if self.key_route(registry, target, route.scope, route.index)? != route {
            return Err(dispatch::Error::STALE);
        }
        Ok(())
    }

    /// Snapshot the original physical key targets, from the same
    /// admitted link inventory used by the TX producer.
    pub(crate) fn data_key_bindings(
        &mut self,
        registry: &Registry<'_, impl ProfileSource>,
        route: KeyRoute,
        bindings: &mut KVVec<wireless_mt7925::key::Binding>,
    ) -> dispatch::Result<()> {
        self.check_key(registry, route)?;
        let owner = self.station_mut(route.interface)?;
        let peer = owner.peer()?.lifetime();
        let original = route.binding.source().link();
        if peer != original.peer {
            return Err(dispatch::Error::STALE);
        }
        bindings.clear();
        for link in owner.links.iter().flatten() {
            if matches!(route.scope, keys::Scope::Group { .. }) && link.native != original {
                continue;
            }
            if link.native.peer != peer
                || link.native.station != link.policy.station
                || link.inventory.lifetime() != link.native.lifetime
            {
                return Err(dispatch::Error::STALE);
            }
            let binding = owner
                .management
                .get(usize::from(link.native.id))
                .copied()
                .flatten()
                .ok_or(dispatch::Error::STALE)?;
            if binding.source().link() != link.native
                || binding.rx().connection != route.binding.rx().connection
            {
                return Err(dispatch::Error::STALE);
            }
            bindings
                .push(
                    wireless_mt7925::key::Binding {
                        station: link.native.station,
                        address: link.native.addresses.peer,
                        bssid: link.native.addresses.bssid,
                        own_mac: link.policy.link.own_mac,
                    },
                    GFP_KERNEL,
                )
                .map_err(|_| dispatch::Error::NO_MEMORY)?;
        }
        if !bindings
            .iter()
            .any(|binding| binding.station == original.station)
        {
            return Err(dispatch::Error::NO_LINK);
        }
        Ok(())
    }

    pub(crate) fn finish_key(
        &mut self,
        registry: &Registry<'_, impl ProfileSource>,
        route: KeyRoute,
    ) -> dispatch::Result<wireless_cfg80211::inventory::InterfaceView> {
        let owner = self.station_mut(route.interface)?;
        if owner.key_pending != Some(route) {
            return Err(dispatch::Error::STALE);
        }
        owner.key_pending = None;
        let view = registry.terminal_interface(owner.net.id(), owner.id)?;
        self.wake_terminal_capacity();
        self.wake_deadline();
        Ok(view)
    }

    fn pmf_notice_owner(
        &mut self,
        registry: &Registry<'_, impl ProfileSource>,
        route: NoticeRoute,
    ) -> dispatch::Result<(&mut StationOwner, replies::Mlme)> {
        let owner = self.station_mut(route.interface)?;
        let rx = route.binding.rx();
        let connection = owner
            .connection
            .as_ref()
            .ok_or(dispatch::Error::NOT_CONNECTED)?;
        if connection.binding().id() != rx.connection
            || owner.native.current() != Some(rx.connection)
            || registry.running(owner.id)? != connection.binding().activation()
            || owner.management.get(usize::from(rx.id)).copied().flatten() != Some(route.binding)
            || connection.primary().namespace() != owner.net.id()
        {
            return Err(dispatch::Error::STALE);
        }
        let view = registry.terminal_interface(owner.net.id(), owner.id)?;
        let mlme = replies::Mlme {
            wiphy: owner.id.wiphy(),
            ifindex: view.spec.ifindex.ok_or(dispatch::Error::STALE)?,
            namespace: owner.net.id(),
        };
        Ok((owner, mlme))
    }

    /// Reserve live MLME delivery against the original connection,
    /// not a socket number, BSSID lookup or replacement endpoint.
    pub(crate) fn mlme_notice_owner(
        &mut self,
        registry: &Registry<'_, impl ProfileSource>,
        receipt: MlmeNotice,
    ) -> dispatch::Result<(&mut StationOwner, replies::Mlme)> {
        let owner = self.station_mut(receipt.interface)?;
        if let Some(notice) = receipt.terminal() {
            let terminal = owner
                .terminal_connection
                .as_ref()
                .ok_or(dispatch::Error::STALE)?;
            let released = terminal.released.as_ref().ok_or(dispatch::Error::STALE)?;
            if terminal.notice.connection() != receipt.connection()
                || released.effect.notice != Some(notice)
                || released.primary.target().id() != owner.id
                || released.primary.namespace() != owner.net.id()
                || terminal.retired.is_some()
            {
                return Err(dispatch::Error::STALE);
            }
            let view = registry.terminal_interface(owner.net.id(), owner.id)?;
            let mlme = replies::Mlme {
                wiphy: owner.id.wiphy(),
                ifindex: view.spec.ifindex.ok_or(dispatch::Error::STALE)?,
                namespace: owner.net.id(),
            };
            return Ok((owner, mlme));
        }
        let connection = owner
            .connection
            .as_ref()
            .ok_or(dispatch::Error::NOT_CONNECTED)?;
        if connection.binding().id() != receipt.connection()
            || owner.native.current() != Some(receipt.connection())
            || registry.running(owner.id)? != connection.binding().activation()
            || connection.primary().namespace() != owner.net.id()
            || !receipt.current(&owner.native)
        {
            return Err(dispatch::Error::STALE);
        }
        if matches!(
            receipt.kind,
            super::mt7925_runtime_control::notices::Kind::Live(
                mlme::Notice::Associated(..) | mlme::Notice::Roamed(..) | mlme::Notice::Port(..)
            )
        ) && owner.activation.active().is_none()
        {
            return Err(dispatch::Error::NOT_CONNECTED);
        }
        let view = registry.terminal_interface(owner.net.id(), owner.id)?;
        let mlme = replies::Mlme {
            wiphy: owner.id.wiphy(),
            ifindex: view.spec.ifindex.ok_or(dispatch::Error::STALE)?,
            namespace: owner.net.id(),
        };
        Ok((owner, mlme))
    }

    pub(crate) fn reserve_mlme_notice(
        &mut self,
        registry: &Registry<'_, impl ProfileSource>,
        receipt: MlmeNotice,
        net: &Net,
        routed: Option<&super::mt7925_runtime_control::ingress::Routed>,
        output: replies::Encoding<'_>,
    ) -> dispatch::Result<replies::Event> {
        let (owner, mlme) = self.mlme_notice_owner(registry, receipt)?;
        if owner.net.id() != net.id() || owner.mlme_inflight.is_some() {
            return Err(dispatch::Error::BUSY);
        }
        if let Some(notice) = receipt.terminal() {
            if routed.is_some() {
                return Err(dispatch::Error::STALE);
            }
            let terminal = owner
                .terminal_connection
                .as_ref()
                .ok_or(dispatch::Error::STALE)?;
            let frame = terminal.frame.as_ref().map(|(ticket, bytes)| (*ticket, bytes.as_slice()));
            let event = terminal.notice.encode(notice, mlme, frame, output)?;
            owner.mlme_inflight = Some(receipt);
            return Ok(event);
        }
        if let Some(frame) = routed {
            let route = frame.route();
            let rx = route.binding.rx();
            if route.interface != receipt.interface
                || rx.connection != receipt.connection()
                || owner.management.get(usize::from(rx.id)).copied().flatten()
                    != Some(route.binding)
            {
                return Err(dispatch::Error::STALE);
            }
        }
        let event = receipt.encode(
            mlme,
            &owner.native,
            routed,
            owner.association_ies.as_deref(),
            output,
        )?;
        owner.mlme_inflight = Some(receipt);
        Ok(event)
    }

    /// Join the same transport attempt even when the wiphy is closing.
    pub(crate) fn finish_mlme_notice(
        &mut self,
        receipt: MlmeNotice,
    ) -> dispatch::Result<Option<KBox<TerminalConnection>>> {
        let owner = self.station_mut(receipt.interface)?;
        if owner.mlme_inflight != Some(receipt) {
            return Err(dispatch::Error::STALE);
        }
        let retired = if let Some(notice) = receipt.terminal() {
            let terminal = owner
                .terminal_connection
                .as_ref()
                .ok_or(dispatch::Error::STALE)?;
            if terminal
                .released
                .as_ref()
                .is_none_or(|released| released.effect.notice != Some(notice))
                || terminal.retired.is_some()
            {
                return Err(dispatch::Error::STALE);
            }
            owner.terminal_connection.take()
        } else {
            None
        };
        owner.mlme_inflight = None;
        self.wake_terminal_capacity();
        Ok(retired)
    }

    /// Resolve a timer event by the original peer lifetime, selecting a
    /// still-admitted management link, preferring the association link.
    pub(crate) fn ba_route(&self, peer: NonZeroU64) -> dispatch::Result<NoticeRoute> {
        let owner = self
            .stations
            .iter()
            .flatten()
            .find(|owner| {
                owner
                    .peer
                    .as_ref()
                    .is_some_and(|original| original.lifetime() == peer)
            })
            .ok_or(dispatch::Error::STALE)?;
        let request = owner.original()?;
        let valid = |binding: management_rx::Binding| {
            binding.source().link().peer == peer
                && owner.native.admission(binding.rx()) != Admission::Closed
        };
        let binding = owner
            .management
            .get(usize::from(request.target.primary()))
            .copied()
            .flatten()
            .filter(|binding| valid(*binding))
            .or_else(|| {
                owner
                    .management
                    .iter()
                    .flatten()
                    .copied()
                    .find(|binding| valid(*binding))
            })
            .ok_or(dispatch::Error::NOT_CONNECTED)?;
        Ok(NoticeRoute {
            interface: owner.id,
            binding,
        })
    }

    /// Actual associated link inventory for a station BA operation.
    /// The caller holds Port and the native delivery gate. No inferred
    /// MAC selector or duplicate station owner is introduced.
    pub(crate) fn ba_target(
        &mut self,
        registry: &Registry<'_, impl ProfileSource>,
        route: NoticeRoute,
        links: &mut KVVec<wireless_mt7925::control::BaLink>,
    ) -> dispatch::Result<(NonZeroU64, bool, wireless_mac80211::rx_ba::Capabilities)> {
        let (owner, _) = self.pmf_notice_owner(registry, route)?;
        let rx = route.binding.rx();
        if owner.native.admission(rx) == Admission::Closed {
            return Err(dispatch::Error::NOT_CONNECTED);
        }
        let peer = owner.peer()?.lifetime();
        if peer != route.binding.source().link().peer {
            return Err(dispatch::Error::STALE);
        }
        let connection = owner
            .connection
            .as_ref()
            .ok_or(dispatch::Error::NOT_CONNECTED)?;
        let pmf::Peer::Known {
            associated: true,
            pmf,
            ..
        } = connection.management_peer(&owner.native)?
        else {
            return Err(dispatch::Error::NOT_CONNECTED);
        };
        links.clear();
        for link in owner.links.iter().flatten() {
            if link.native.peer != peer
                || link.native.station != link.policy.station
                || link.inventory.lifetime() != link.native.lifetime
            {
                return Err(dispatch::Error::STALE);
            }
            let binding = owner
                .management
                .get(usize::from(link.native.id))
                .copied()
                .flatten()
                .ok_or(dispatch::Error::STALE)?;
            if binding.source().link() != link.native || binding.rx().connection != rx.connection {
                return Err(dispatch::Error::STALE);
            }
            links
                .push(
                    wireless_mt7925::control::BaLink {
                        station: link.native.station,
                        own_mac: link.policy.link.own_mac,
                    },
                    GFP_KERNEL,
                )
                .map_err(|_| dispatch::Error::NO_MEMORY)?;
        }
        if links.is_empty()
            || !links
                .iter()
                .any(|link| link.station == route.binding.source().link().station)
        {
            return Err(dispatch::Error::NO_LINK);
        }
        let caps = owner
            .prepared
            .as_ref()
            .ok_or(dispatch::Error::STALE)?
            .phy
            .receive_ba(true);
        Ok((peer, pmf, caps))
    }

    pub(crate) fn pmf_notice_net(
        &mut self,
        registry: &Registry<'_, impl ProfileSource>,
        route: NoticeRoute,
    ) -> dispatch::Result<Net> {
        Ok(self.pmf_notice_owner(registry, route)?.0.net.clone())
    }

    /// Reserve the original interface's event and apply its rate gate
    /// exactly once, under Core. The endpoint stays owned until finish.
    pub(crate) fn prepare_pmf_notice(
        &mut self,
        registry: &Registry<'_, impl ProfileSource>,
        route: NoticeRoute,
        net: &Net,
        notice: pmf::Notice<'_>,
        now: u64,
        output: replies::Encoding<'_>,
    ) -> dispatch::Result<Option<replies::Event>> {
        let (owner, mlme) = self.pmf_notice_owner(registry, route)?;
        if owner.net.id() != net.id() {
            return Err(dispatch::Error::STALE);
        }
        if owner.pmf_inflight.is_some() {
            return Err(dispatch::Error::BUSY);
        }
        let event = mlme.unprotected(&mut owner.pmf_notices, notice, now, output)?;
        if event.is_some() {
            owner.pmf_inflight = Some(route);
        }
        Ok(event)
    }

    /// Terminal join must work after the interface closes its live
    /// management binding; compare the retained event, not live policy.
    pub(crate) fn finish_pmf_notice(&mut self, route: NoticeRoute) -> dispatch::Result<()> {
        let owner = self.station_mut(route.interface)?;
        if owner.pmf_inflight != Some(route) {
            return Err(dispatch::Error::STALE);
        }
        owner.pmf_inflight = None;
        self.wake_terminal_capacity();
        Ok(())
    }

    /// Join the original connection only after shared packet, status,
    /// key and link owners have drained. The caller must additionally
    /// have joined the native firmware, management and RF owners.
    ///
    /// # Safety
    /// The exact connection's physical producers have fenced. No future
    /// callback may use its BSS or secure request allocations.
    pub(crate) unsafe fn connection_drained(
        &mut self,
        registry: &mut Registry<'_, impl ProfileSource>,
        id: InterfaceId,
        ticket: mlme::Ticket,
        now: u64,
    ) -> dispatch::Result<Retired<RequestBuffer>> {
        let owner = Self::find_mut(&mut self.stations, id.wire())?;
        if self.faulted.is_some()
            || self.statuses.owns_interface(id)
            || owner.peer.is_some()
            || owner.activation.active().is_some()
            || owner.activation.pending()
            || owner.links.iter().any(Option::is_some)
            || owner.management.iter().any(Option::is_some)
            || owner.management_tx.occupied()
            || owner.key_pending.is_some()
            || owner.pmf_inflight.is_some()
            || owner.mlme_inflight.is_some()
            || owner.management_effect.is_some()
        {
            return Err(dispatch::Error::BUSY);
        }
        if owner
            .connection
            .as_ref()
            .is_none_or(|connection| connection.binding().id() != ticket.connection())
            || !matches!(
                owner
                    .native
                    .driver_work(ticket)
                    .map_err(dispatch::owners::mlme_error)?,
                mlme::Work::Drain(..) | mlme::Work::Recover(..)
            )
        {
            return Err(dispatch::Error::STALE);
        }
        if let Some(receipt) = owner.client_rf.as_mut() {
            if receipt.connection != ticket.connection() {
                return Err(dispatch::Error::STALE);
            }
            // SAFETY: this method requires the original physical fence.
            unsafe { receipt.release(registry, &mut self.rf.owner(), now) }?;
            owner.client_rf = None;
        }
        let result = Connection::drained(&mut owner.connection, &mut owner.native, ticket, now);
        if let Ok(retired) = &result {
            owner
                .activation
                .retire()
                .map_err(|_| dispatch::Error::PROTOCOL)?;
            owner.private_peer = None;
            owner.retirement_wait = false;
            owner.selected_channel = None;
            owner.prepared = None;
            owner.association_offer = None;
            owner.association_ies = None;
            owner.termination_ies = None;
            owner.observe_effect(retired.effect);
        }
        self.wake_deadline();
        result
    }

    /// Register the actual peer against the original accepted association.
    /// No second key table or synthesized connection lifetime is allocated.
    pub(crate) fn register_peer(
        &mut self,
        registry: &Registry<'_, impl ProfileSource>,
        id: InterfaceId,
    ) -> dispatch::Result<()> {
        let owner = Self::find_mut(&mut self.stations, id.wire())?;
        if owner.peer.is_some() || owner.data_drain == DataDrain::Pending {
            return Err(dispatch::Error::BUSY);
        }
        let connection = owner
            .connection
            .as_ref()
            .ok_or(dispatch::Error::NOT_CONNECTED)?;
        let binding = connection.binding();
        let request = connection
            .association()
            .ok_or(dispatch::Error::NOT_CONNECTED)?;
        if binding.activation().interface() != id
            || registry.running(id)? != binding.activation()
            || request.namespace() != owner.net.id()
        {
            return Err(dispatch::Error::STALE);
        }
        let original = owner
            .native
            .request(binding.id())
            .ok_or(dispatch::Error::STALE)?;
        owner.peer = Some(
            self.radio
                .register_authority(
                    &owner.native,
                    binding.id(),
                    request.port_policy(),
                    HardwareKeys::new(original.peer_lifetime),
                    [SequenceSource::Device; 16],
                )
                .map_err(station::mac_error)?,
        );
        owner.station_revision = owner.station_revision.saturating_add(1);
        owner.data_drain = DataDrain::Open;
        Ok(())
    }

    /// Join the acknowledged client association to the sole shared peer
    /// and queue owner while the host endpoint is still private. Every
    /// field comes from the original management binding, RF reservation
    /// and negotiated firmware records. Partial allocation retains the
    /// exact peer/link receipts for terminal retirement or retry.
    #[inline(never)]
    pub(crate) fn install_client_queues(
        &mut self,
        registry: &Registry<'_, impl ProfileSource>,
        id: InterfaceId,
        ticket: mlme::Ticket,
        source: management_rx::Source,
        now: u64,
    ) -> dispatch::Result<()> {
        let (config, grant, register, attach) = {
            let (work, binding) =
                self.driver_binding(registry, id, ticket, Some(source.link().id))?;
            let mlme::Work::InstallAssociation(_, association) = work else {
                return Err(dispatch::Error::STALE);
            };
            let owner = self.station_mut(id)?;
            let link = source.link();
            let receipt = owner.client_rf.as_ref().ok_or(dispatch::Error::STALE)?;
            let prepared = owner.prepared.as_ref().ok_or(dispatch::Error::STALE)?;
            if binding.source() != source
                || source.interface() != owner.physical
                || owner.activation.active().is_some()
                || association.links != 1
                || association.dormant != 0
                || link.id != 0
                || receipt.connection != ticket.connection()
                || !matches!(receipt.channel, ClientChannel::Published)
                || receipt.link.number() != LinkNumber::Legacy
                || receipt.link.lifetime() != link.lifetime
                || registry.live_link(receipt.link)?.channel != receipt.config.channel
            {
                return Err(dispatch::Error::STALE);
            }
            let grant = receipt
                .reservation
                .primary()
                .map_err(|error| dispatch::Error::platform(error.to_errno()))?;
            if !prepared.proofs.contains(grant.ticket) {
                return Err(dispatch::Error::STALE);
            }
            let config = LinkConfig {
                inventory: receipt.link,
                native: link,
                policy: Policy {
                    station: link.station,
                    link: prepared.descriptor,
                    flags: mac_tx::Flags::NONE,
                },
                proofs: prepared.proofs.clone(),
                qos: prepared.phy.qos(),
                wmm: prepared.edca.scheduler(),
            };
            if owner.peer.as_ref().is_some_and(|peer| {
                peer.connection() != ticket.connection() || peer.lifetime() != link.peer
            }) {
                return Err(dispatch::Error::STALE);
            }
            let existing = owner.links.first().and_then(Option::as_ref);
            if let Some(existing) = existing {
                if existing.inventory != config.inventory
                    || existing.native != config.native
                    || existing.policy.station != config.policy.station
                    || existing.policy.link != config.policy.link
                    || existing.policy.flags != config.policy.flags
                    || !core::ptr::eq(&*existing.proofs, &*config.proofs)
                    || existing.queues.qos() != config.qos
                    || existing.wmm != config.wmm
                {
                    return Err(dispatch::Error::STALE);
                }
            }
            (
                config,
                grant.ticket,
                owner.peer.is_none(),
                existing.is_none(),
            )
        };
        config
            .proofs
            .validate(&mut self.rf.owner(), now)
            .map_err(|_| dispatch::Error::PERMISSION)?;
        if register {
            self.register_peer(registry, id)?;
        }
        if attach {
            self.attach_link(id, config)?;
        }
        self.qualify_link(registry, id, 0, grant, now)
    }

    fn check_link(owner: &StationOwner, config: &LinkConfig) -> dispatch::Result<u8> {
        let original = owner.original()?;
        let number = match config.inventory.number() {
            LinkNumber::Legacy if !original.target.mld() => 0,
            LinkNumber::Mld(n) if original.target.mld() => n,
            _ => return Err(dispatch::Error::STALE),
        };
        let expected = original
            .target
            .link(number)
            .ok_or(dispatch::Error::NO_LINK)?;
        if config.inventory.interface() != owner.id
            || config.policy.station.epoch != owner.physical.epoch
            || config.native.station != config.policy.station
            || config.native.peer != original.peer_lifetime
            || config.native.id != number
            || config.native.lifetime != config.inventory.lifetime()
            || expected.lifetime != config.inventory.lifetime()
            || config.native.addresses.local != expected.local.bytes()
            || config.native.addresses.peer != expected.peer.bytes()
            || config.native.addresses.bssid != expected.peer.bytes()
            || config.policy.link.mld != original.target.mld()
        {
            return Err(dispatch::Error::STALE);
        }
        Ok(number)
    }

    /// Revalidate the exact shared installation/authorization work and
    /// return the original native links whose data policy must be joined.
    /// No data transition can acknowledge unqualified scheduler queues.
    #[inline(never)]
    pub(crate) fn data_transition(
        &mut self,
        registry: &Registry<'_, impl ProfileSource>,
        id: InterfaceId,
        ticket: mlme::Ticket,
        updates: &mut KVVec<(rx_admission::Link, rx_admission::Policy)>,
        now: u64,
    ) -> dispatch::Result<DriverCompletion> {
        use wireless_mac80211::rx_data::{Cleartext, Role};
        let owner = Self::find_mut(&mut self.stations, id.wire())?;
        let connection = owner
            .connection
            .as_ref()
            .ok_or(dispatch::Error::NOT_CONNECTED)?;
        let activation = connection.binding().activation();
        let peer = owner.peer()?;
        if connection.binding().id() != ticket.connection()
            || peer.connection() != ticket.connection()
            || registry.running(id)? != activation
            || owner.key_pending.is_some()
        {
            return Err(dispatch::Error::STALE);
        }
        let work = owner
            .native
            .driver_work(ticket)
            .map_err(dispatch::owners::mlme_error)?;
        let (completion, admission, required) = match work {
            mlme::Work::InstallAssociation(_, association) => (
                DriverCompletion::Installed(true),
                Admission::ControlPort,
                Some(association),
            ),
            mlme::Work::SetPort(..) => (
                DriverCompletion::Port(true),
                owner
                    .native
                    .pending_port_admission(ticket)
                    .map_err(dispatch::owners::mlme_error)?,
                None,
            ),
            _ => return Err(dispatch::Error::STALE),
        };
        // Association install is private until the exact native RX
        // policy and shared Installed completion join. The endpoint
        // activation transaction (#361) requires that Connected state;
        // requiring it here would create a circular prerequisite.
        // Subsequent controlled-port transitions require the already
        // committed activation. Both TX resolve and RX delivery reject
        // absent activation, including the interval before host commit.
        if owner.activation.active().is_some() != required.is_none() {
            return Err(dispatch::Error::STALE);
        }
        let original = owner.original()?;
        let mut mask = 0u16;
        let port = peer.policy();
        updates.clear();
        for link in owner.links.iter().flatten() {
            let number = link.number();
            let bit = 1u16
                .checked_shl(u32::from(number))
                .ok_or(dispatch::Error::NO_LINK)?;
            let management = owner.data_link(registry, ticket, link)?;
            let source = management.rx();
            if required.is_none() && owner.native.admission(source) == Admission::Closed {
                continue;
            }
            if mask & bit != 0 || link.native != management.source().link() {
                return Err(dispatch::Error::STALE);
            }
            let route = link
                .queues
                .select(true, PriorityInput::Default, link.wmm, None)
                .map_err(station::mac_error)?;
            let binding = link.binding.ok_or(dispatch::Error::STALE)?;
            // Revocation must remain possible when RF has already expired.
            if admission == Admission::Data || required.is_some() {
                link.proofs
                    .validate(&mut self.rf.owner(), now)
                    .map_err(|_| dispatch::Error::PERMISSION)?;
                binding.validate(registry, &mut self.rf.owner(), &owner.native, route, now)?;
            }
            let selected = if required.is_some_and(|association| association.dormant & bit != 0) {
                Admission::Closed
            } else {
                admission
            };
            updates
                .push(
                    (
                        link.native,
                        rx_admission::Policy {
                            role: Role::Station,
                            four_address: false,
                            direct_link_peer: false,
                            admission: selected,
                            protocol: port.ethertype,
                            cleartext: if port.protected_data {
                                Cleartext::ControlPortOnly
                            } else {
                                Cleartext::Allowed
                            },
                            offload: rx_admission::Offload {
                                translation: true,
                                tkip: rx_admission::TkipMic::Unverified,
                            },
                        },
                    ),
                    GFP_KERNEL,
                )
                .map_err(|_| dispatch::Error::NO_MEMORY)?;
            mask |= bit;
        }
        if mask == 0
            || required.is_some_and(|required| mask != required.links)
            || (required.is_some() && mask & (1 << original.target.primary()) == 0)
        {
            return Err(dispatch::Error::NO_LINK);
        }
        Ok(completion)
    }

    /// Reserve the exact association, not just its peer address.
    pub(crate) fn port_request(
        &self,
        registry: &Registry<'_, impl ProfileSource>,
        target: Target,
        peer: dispatch::operations::Peer<'_>,
    ) -> dispatch::Result<PortRequest> {
        if target.interface.spec.role != wireless_cfg80211::inventory::capability::Role::Station {
            return Err(dispatch::Error::UNSUPPORTED);
        }
        let (address, open) = peer.authorization()?;
        let owner = Self::find(&self.stations, target.id().wire())?;
        if target.activation != Some(registry.running(target.id())?)
            || owner.original()?.target.peer().bytes() != address
            || !owner.native.connected()
        {
            return Err(dispatch::Error::STALE);
        }
        Ok(PortRequest {
            connection: owner.peer()?.connection(),
            open,
        })
    }

    /// The actual original peer and its current keys decide whether a
    /// userspace authorization request can enter MLME. Called under the
    /// native producer gate, together with the policy commit.
    pub(crate) fn request_port(
        &mut self,
        registry: &Registry<'_, impl ProfileSource>,
        id: InterfaceId,
        request: PortRequest,
        now: u64,
    ) -> dispatch::Result<mlme::Effect> {
        let owner = Self::find_mut(&mut self.stations, id.wire())?;
        let connection = owner
            .connection
            .as_ref()
            .ok_or(dispatch::Error::NOT_CONNECTED)?;
        if registry.running(id)? != connection.binding().activation()
            || connection.binding().id() != request.connection
            || owner.native.current() != Some(request.connection)
            || !owner.native.connected()
        {
            return Err(dispatch::Error::STALE);
        }
        if owner.management_effect.is_some()
            || owner.admin_effect.is_some()
            || owner.key_pending.is_some()
            || owner.native.deadline().is_some()
        {
            return Err(dispatch::Error::BUSY);
        }
        let peer = owner.peer.as_ref().ok_or(dispatch::Error::STALE)?;
        peer.port(&mut owner.native, request.open, now)
            .map_err(station::mac_error)
    }

    /// The management worker consumes the original notification or drain
    /// effect from the existing retained slot.
    pub(crate) fn retain_management_effect(
        &mut self,
        id: InterfaceId,
        effect: mlme::Effect,
    ) -> dispatch::Result<()> {
        let owner = self.station_mut(id)?;
        if owner.management_effect.is_some() {
            return Err(dispatch::Error::BUSY);
        }
        if effect != mlme::Effect::NONE {
            owner.management_effect = Some(effect);
        }
        self.wake_deadline();
        Ok(())
    }

    /// Retain the original acknowledged native link and private queue index.
    /// Queue allocation is a separate resumable step; no partial receipt
    /// can be lost when registration or RF qualification fails.
    #[inline(never)]
    pub(crate) fn attach_link(
        &mut self,
        id: InterfaceId,
        config: LinkConfig,
    ) -> dispatch::Result<()> {
        let owner = Self::find_mut(&mut self.stations, id.wire())?;
        let number = Self::check_link(owner, &config)?;
        if owner
            .links
            .get(usize::from(number))
            .is_none_or(Option::is_some)
        {
            return Err(dispatch::Error::BUSY);
        }
        let queues = LinkQueues::new(
            owner.peer()?,
            &owner.native,
            number,
            config.qos,
            Arena::allocate(if config.qos { LINK_QUEUES } else { 2 }, || None)
                .map_err(|_| dispatch::Error::NO_MEMORY)?,
        )
        .map_err(station::mac_error)?;
        let txs = PointHistory::new(
            Arena::allocate(TXS_HISTORY_CAPACITY, PointSlot::default)
                .map_err(|_| dispatch::Error::NO_MEMORY)?,
            Stamp {
                clock: MeasurementClock {
                    domain: config.native.station.epoch.device,
                    hz: NonZeroU64::MIN.saturating_add(999),
                },
                ticks: Clock::now().ms,
            },
            LINK_RATE_HORIZON_NS,
        )
        .map_err(|_| dispatch::Error::INVALID)?;
        owner.links[usize::from(number)] = Some(LinkOwner {
            queues,
            inventory: config.inventory,
            native: config.native,
            binding: None,
            policy: config.policy,
            proofs: config.proofs,
            wmm: config.wmm,
            last_rx: None,
            last_txs: None,
            txs,
        });
        Ok(())
    }

    /// Replace acknowledged native revision and RF evidence without
    /// recreating queues or accepting old RX callbacks. The original upper
    /// owner closes admission and joins old hardware work before this call.
    pub(crate) fn refresh_link(
        &mut self,
        id: InterfaceId,
        config: LinkConfig,
    ) -> dispatch::Result<()> {
        let owner = Self::find_mut(&mut self.stations, id.wire())?;
        let number = Self::check_link(owner, &config)?;
        let link = owner
            .links
            .get_mut(usize::from(number))
            .and_then(Option::as_mut)
            .ok_or(dispatch::Error::NO_LINK)?;
        if link.inventory != config.inventory
            || link.native.station != config.native.station
            || link.queues.qos() != config.qos
        {
            return Err(dispatch::Error::STALE);
        }
        link.binding = None;
        link.last_rx = None;
        link.last_txs = None;
        link.txs.clear();
        link.native = config.native;
        link.policy = config.policy;
        link.proofs = config.proofs;
        link.wmm = config.wmm;
        Ok(())
    }

    /// Populate exact queue receipts and bind current original RF authority.
    /// Any failed attempt leaves all original receipts in the link slot.
    #[inline(never)]
    pub(crate) fn qualify_link(
        &mut self,
        registry: &Registry<'_, impl ProfileSource>,
        id: InterfaceId,
        number: u8,
        grant: rf::Ticket,
        now_ms: u64,
    ) -> dispatch::Result<()> {
        let owner = Self::find_mut(&mut self.stations, id.wire())?;
        let connection = owner
            .connection
            .as_ref()
            .ok_or(dispatch::Error::NOT_CONNECTED)?;
        let activation = connection.binding().activation();
        let peer = owner.peer.as_ref().ok_or(dispatch::Error::STALE)?;
        let link = owner
            .links
            .get_mut(usize::from(number))
            .and_then(Option::as_mut)
            .ok_or(dispatch::Error::NO_LINK)?;
        link.binding = None;
        if !link.proofs.contains(grant) {
            return Err(dispatch::Error::STALE);
        }
        link.queues
            .populate(&mut self.radio, peer, &owner.native)
            .map_err(station::mac_error)?;
        let route = link
            .queues
            .select(true, PriorityInput::Default, link.wmm, None)
            .map_err(station::mac_error)?;
        link.proofs
            .validate(&mut self.rf.owner(), now_ms)
            .map_err(|_| dispatch::Error::PERMISSION)?;
        link.binding = Some(LinkBinding::new(
            registry,
            &mut self.rf.owner(),
            &owner.native,
            route,
            (activation, link.inventory),
            grant,
            now_ms,
        )?);
        Ok(())
    }

    /// Resolve the original connected station, never a later connection
    /// on the same host interface or firmware BSS.
    pub(crate) fn activation_primary(
        &self,
        id: InterfaceId,
        expected: mlme::ConnectionId,
    ) -> dispatch::Result<PhysicalStation> {
        let owner = Self::find(&self.stations, id.wire())?;
        if owner.native.current() != Some(expected)
            || !owner.native.connected()
            || owner
                .connection
                .as_ref()
                .is_none_or(|connection| connection.binding().id() != expected)
        {
            return Err(dispatch::Error::STALE);
        }
        Ok(owner.physical)
    }

    /// Check actual native association/link membership and the current
    /// shared RF grants before reserving host admission. Caller holds the
    /// original native operation and association gates through commit.
    #[inline(never)]
    pub(crate) fn qualify_activation(
        &mut self,
        registry: &Registry<'_, impl ProfileSource>,
        id: InterfaceId,
        expected: mlme::ConnectionId,
        native: InterfaceRoute,
        now: u64,
        mut qualified: impl FnMut(rx_admission::Link) -> bool,
    ) -> dispatch::Result<()> {
        if self.activation_primary(id, expected)? != native.primary() {
            return Err(dispatch::Error::STALE);
        }
        let owner = Self::find(&self.stations, id.wire())?;
        let mut rf = self.rf.owner();
        for link in owner.links.iter().flatten() {
            let Some(binding) = link.binding else {
                continue;
            };
            let Ok(route) = link
                .queues
                .select(true, PriorityInput::Default, link.wmm, None)
            else {
                continue;
            };
            if owner.native.admission(route.source()) != Admission::Closed
                && qualified(link.native)
                && link.proofs.validate(&mut rf, now).is_ok()
                && binding
                    .validate(registry, &mut rf, &owner.native, route, now)
                    .is_ok()
            {
                return Ok(());
            }
        }
        Err(dispatch::Error::NOT_CONNECTED)
    }

    /// Join the private host activation after the acknowledged physical
    /// primary and at least one original link are qualified. The caller
    /// holds the same Core lock across qualification and host commit.
    pub(crate) fn activate(
        &mut self,
        registry: &Registry<'_, impl ProfileSource>,
        id: InterfaceId,
        expected: mlme::ConnectionId,
        activation: Activation<InterfaceRoute>,
    ) -> dispatch::Result<()> {
        if self.activation_primary(id, expected)? != activation.route().primary() {
            return Err(dispatch::Error::STALE);
        }
        let owner = Self::find_mut(&mut self.stations, id.wire())?;
        let connection = owner
            .connection
            .as_ref()
            .ok_or(dispatch::Error::NOT_CONNECTED)?;
        if activation.endpoint() != id.wire()
            || registry.running(id)? != connection.binding().activation()
            || owner.activation.active().is_some()
            || owner.activation.pending()
            || owner.data_drain != DataDrain::Open
            || !owner
                .links
                .iter()
                .flatten()
                .any(|link| link.binding.is_some())
        {
            return Err(dispatch::Error::STALE);
        }
        owner
            .activation
            .install(activation)
            .map_err(|_| dispatch::Error::STALE)
    }

    /// Obtain the old host activation only from the original connection,
    /// not from whichever association the endpoint happens to expose.
    pub(crate) fn host_close_target(
        &self,
        id: InterfaceId,
        expected: mlme::ConnectionId,
    ) -> dispatch::Result<Option<Activation<InterfaceRoute>>> {
        let owner = Self::find(&self.stations, id.wire())?;
        if owner.native.current() != Some(expected)
            || owner
                .connection
                .as_ref()
                .is_none_or(|connection| connection.binding().id() != expected)
        {
            return Err(dispatch::Error::STALE);
        }
        owner
            .activation
            .close_target()
            .map_err(|_| dispatch::Error::BUSY)
    }

    /// Join the actual endpoint closure after leaving Core and Port.
    pub(crate) fn join_host_close(
        &mut self,
        id: InterfaceId,
        expected: mlme::ConnectionId,
        receipt: ClosedActivation<InterfaceRoute>,
    ) -> dispatch::Result<()> {
        self.host_close_target(id, expected)?;
        let owner = Self::find_mut(&mut self.stations, id.wire())?;
        owner
            .activation
            .join(receipt)
            .map_err(|_| dispatch::Error::STALE)
    }

    /// Qualify before allocating the skb outside Core; the original request
    /// storage stays owned by the command receipt throughout.
    pub(crate) fn qualify_control<'a>(
        &self,
        registry: &Registry<'_, impl ProfileSource>,
        target: Target,
        request: ControlFrame<'a>,
    ) -> dispatch::Result<control::Transmit<'a>> {
        let owner = Self::find(&self.stations, target.id().wire())?;
        let route = owner.route(request.protocol, PriorityInput::Default, request.link)?;
        owner.binding()?.transmit(
            registry,
            &owner.control_link(route)?,
            route,
            target,
            request,
        )
    }

    /// Rejoin the exact qualified request and original allocated skb. Reserve
    /// status credit before enqueue; no new allocation follows acceptance.
    #[inline(never)]
    pub(crate) fn enqueue_control(
        &mut self,
        registry: &Registry<'_, impl ProfileSource>,
        target: Target,
        request: ControlFrame<'_>,
        prepared: control::Transmit<'_>,
        packet: CpuPacket,
        clock: Clock,
    ) -> core::result::Result<Option<NonZeroU64>, station::Rejected<CpuPacket>> {
        if self.faulted.is_some() {
            return Err(station::Rejected {
                reason: dispatch::Error::BUSY,
                packet,
            });
        }
        let qualified = match self.qualify_control(registry, target, request) {
            Ok(qualified) if qualified == prepared => qualified,
            Ok(_) => {
                return Err(station::Rejected {
                    reason: dispatch::Error::STALE,
                    packet,
                });
            }
            Err(reason) => return Err(station::Rejected { reason, packet }),
        };
        if packet.bytes().get(..14) != Some(qualified.header().to_wire().as_slice())
            || packet.bytes().get(14..) != Some(qualified.payload())
        {
            return Err(station::Rejected {
                reason: dispatch::Error::PROTOCOL,
                packet,
            });
        }
        if qualified.status_requested() && packet.bytes().len() > usize::from(u16::MAX) - 4 {
            return Err(station::Rejected {
                reason: dispatch::Error::MESSAGE_SIZE,
                packet,
            });
        }
        let owner = match Self::find(&self.stations, target.id().wire()) {
            Ok(owner) => owner,
            Err(reason) => return Err(station::Rejected { reason, packet }),
        };
        let link = match owner.resolve(qualified.route()) {
            Ok(link) => link,
            Err(reason) => return Err(station::Rejected { reason, packet }),
        };
        let credit = if qualified.status_requested() {
            match owner.binding().and_then(|binding| {
                self.statuses
                    .reserve(binding, &qualified, owner.net.id(), owner.net.clone())
            }) {
                Ok(credit) => Some(credit),
                Err(reason) => return Err(station::Rejected { reason, packet }),
            }
        } else {
            None
        };
        let cookie = credit.as_ref().map(status::Credit::cookie);
        station::Gate::new(
            registry,
            &mut self.rf.owner(),
            &mut self.radio,
            (clock.ms, clock.us),
        )
        .enqueue_control(
            &link.shared,
            &qualified,
            packet,
            CpuPacket::ethernet_header,
            cookie,
        )?;
        if let Some(credit) = credit {
            credit.commit();
        }
        Ok(cookie)
    }

    fn join_completed(&mut self, completed: Completed) -> Joined {
        match self.statuses.complete(completed) {
            Ok(Some(packet)) => {
                if let Some((route, published)) = packet.terminal.ethernet() {
                    let stats = route.station().ok().and_then(|route| {
                        let owner =
                            Self::find(&self.stations, route.source().connection.interface())
                                .ok()?;
                        let peer = owner.peer.as_ref()?;
                        (peer.owner() == route.owner()
                            && peer.connection() == route.source().connection)
                            .then_some(owner.tx_stats.as_ref())
                            .flatten()
                    });
                    let Some(stats) = stats else {
                        // Never attribute an old terminal to another netdev.
                        self.faulted = Some(packet);
                        return Joined::Fault;
                    };
                    let bytes =
                        u32::try_from(packet.packet.packet.bytes().len()).unwrap_or(u32::MAX);
                    stats.record(bytes, published);
                }
                Joined::Release(packet)
            }
            Ok(None) => Joined::Status,
            Err(packet) => {
                // All ingress prevalidates the original credit. Preserve
                // the impossible mismatch for recovery, never lose a cookie.
                self.faulted = Some(packet);
                Joined::Fault
            }
        }
    }

    /// Retain the newest attributed report on its existing original link.
    /// Old admission/RF revisions and out-of-order deferred reports cannot
    /// overwrite a newer observation. Fresh out-of-order observations still
    /// enter the bounded shared history under their original firmware domain.
    #[inline(never)]
    fn observe_txs(&mut self, observation: PacketObservation, clock: Clock) {
        let Ok(owner) = Self::find_mut(&mut self.stations, observation.interface()) else {
            return;
        };
        let egress = observation.egress();
        let epoch = observation.receipt().ticket().station().epoch;
        let Some(link) = owner.links.iter_mut().flatten().find(|link| {
            link.native.lifetime == egress.link
                && link.native.peer == egress.peer
                && link.native.revision == egress.association_revision
                && link.native.station.epoch == epoch
        }) else {
            return;
        };
        if link.binding.is_none()
            || link
                .proofs
                .egress_context(epoch, egress)
                .map(|context| context.id)
                != Some(observation.context())
        {
            return;
        }
        if !link.record_txs(&observation, clock) {
            return;
        }
        if link
            .last_txs
            .as_ref()
            .is_some_and(|last| !observation.receipt().report_newer_than(last.receipt()))
        {
            return;
        }
        link.last_txs = Some(observation);
    }

    /// Read the original live link's bounded discrete rate observations.
    /// The caller selects an exact source and firmware configuration domain;
    /// no host control authority is minted by reading the history.
    pub(crate) fn txs_history(
        &self,
        id: InterfaceId,
        number: u8,
    ) -> dispatch::Result<&PointHistory<Arena<PointSlot>>> {
        let owner = Self::find(&self.stations, id.wire())?;
        let link = owner.link(number)?;
        if link.binding.is_none() {
            return Err(dispatch::Error::NOT_CONNECTED);
        }
        Ok(&link.txs)
    }

    pub(crate) fn retire_pending(
        &mut self,
        pending: Pending,
        clock: Clock,
    ) -> core::result::Result<Joined, Pending> {
        if let Some(receipt) = pending.management() {
            return self.retire_management(pending, receipt, clock.ms);
        }
        let Some((route, cookie)) = pending.notification() else {
            return Err(pending);
        };
        if pending.epoch() != self.epoch
            || self.faulted.is_some()
            || self.statuses.awaiting(route, cookie).is_err()
        {
            return Err(pending);
        }
        let observation = pending.observation();
        let activity = pending.ba_activity();
        let TerminalPacket {
            packet,
            terminal,
            acked,
            evidence,
        } = pending
            .retire(&mut self.radio, clock.us)
            .map_err(|error| error.pending)?;
        self.wake_terminal_capacity();
        if let Some(disposition) = activity {
            self.tx_ba_activity(route, disposition, clock.ms);
        }
        if let Some(observation) = observation {
            self.observe_txs(observation, clock);
        }
        Ok(self.join_completed(Completed {
            packet: Frame { packet, evidence },
            terminal,
            acked,
        }))
    }

    fn wake_terminal_capacity(&mut self) {
        let mut wake = false;
        for owner in self.stations.iter_mut().flatten() {
            wake |= core::mem::take(&mut owner.terminal_wait_capacity);
            wake |= core::mem::take(&mut owner.retirement_wait);
            wake |= owner.wake_ba_fence();
        }
        if wake {
            self.wake_deadline();
        }
    }

    #[inline(never)]
    fn retire_management(
        &mut self,
        pending: Pending,
        receipt: management_tx::Receipt,
        now: u64,
    ) -> core::result::Result<Joined, Pending> {
        if pending.epoch() != self.epoch {
            return Err(pending);
        }
        let Ok(acked) = pending.management_terminal() else {
            return Err(pending);
        };
        let Ok(owner) = Self::find_mut(
            &mut self.stations,
            receipt.binding().rx().connection.interface(),
        ) else {
            return Err(pending);
        };
        if owner.management_tx.check_finish(receipt, acked).is_err() {
            return Err(pending);
        }
        let rx = receipt.binding().rx();
        if let management_tx::Purpose::Mlme(ticket, kind) = receipt.purpose()
            && owner.management.get(usize::from(rx.id)).copied().flatten()
                == Some(receipt.binding())
            && owner.native.transmission(ticket) == Ok(kind)
        {
            if owner.management_effect.is_some() {
                return Err(pending);
            }
            let Some(connection) = owner.connection.as_mut() else {
                return Err(pending);
            };
            let Ok(effect) = connection.complete_driver(
                &mut owner.native,
                ticket,
                DriverCompletion::Transmitted(acked),
                now,
            ) else {
                return Err(pending);
            };
            if effect != mlme::Effect::NONE {
                owner.observe_effect(effect);
                owner.management_effect = Some(effect);
            }
        }
        // A superseded or closed logical operation still joins its exact
        // physical slot. Positive evidence cannot advance a replacement.
        if owner.management_tx.finish(receipt, acked).is_err() {
            return Err(pending);
        }
        let id = owner.id;
        self.wake_terminal_capacity();
        self.wake_deadline();
        Ok(Joined::Management(id, pending))
    }

    pub(crate) fn ready_status(&self) -> Option<(NonZeroU64, Net, usize)> {
        let (cookie, net) = self.statuses.ready()?;
        let packet = self.statuses.ready_packet(cookie)?;
        Some((cookie, net.clone(), packet.packet.bytes().len() + 128))
    }

    pub(crate) fn faulted(&self) -> bool {
        self.faulted.is_some()
    }

    pub(crate) fn status_empty(&self) -> bool {
        self.statuses.empty()
            && self.faulted.is_none()
            && self.stations.iter().flatten().all(|owner| {
                !owner.management_tx.occupied() && owner.data_drain != DataDrain::Pending
            })
    }

    pub(crate) fn discard_lost_status(
        &mut self,
        registry: &Registry<'_, impl ProfileSource>,
        cookie: NonZeroU64,
    ) -> dispatch::Result<(Completed, Net)> {
        let result = self.statuses.discard_lost(registry, cookie)?;
        self.wake_terminal_capacity();
        Ok(result)
    }

    pub(crate) fn prepare_status(
        &mut self,
        registry: &Registry<'_, impl ProfileSource>,
        cookie: NonZeroU64,
        output: replies::Encoding<'_>,
    ) -> dispatch::Result<replies::Event> {
        self.statuses.prepare(
            registry,
            cookie,
            |frame| Span::linear(frame.packet.bytes()),
            output,
        )
    }

    pub(crate) fn finish_status(
        &mut self,
        cookie: NonZeroU64,
    ) -> dispatch::Result<(Completed, Net)> {
        let result = self.statuses.finish(cookie)?;
        self.wake_terminal_capacity();
        Ok(result)
    }

    /// Revision of the actual peer membership, not of mutable statistics.
    pub(crate) fn station_revision(&self, view: InterfaceView) -> Option<u64> {
        let owner = Self::find(&self.stations, view.id.wire()).ok()?;
        (owner.id == view.id).then_some(owner.station_revision)
    }

    /// Read the existing original peer without acquiring Port, sampling
    /// firmware, or allocating under Core. MLD scalar statistics do not
    /// silently choose an arbitrary link.
    #[inline(never)]
    pub(crate) fn with_station<T>(
        &self,
        view: InterfaceView,
        selection: StationSelection,
        antennas: u8,
        scan: Option<&ScanState>,
        consume: impl FnOnce(Option<StationRecord<'_>>) -> dispatch::Result<T>,
    ) -> dispatch::Result<T> {
        let owner = Self::find(&self.stations, view.id.wire())?;
        if owner.id != view.id {
            return Err(dispatch::Error::STALE);
        }
        let Some(peer) = owner.peer.as_ref() else {
            return consume(None);
        };
        let original = owner.original()?;
        if original.peer_lifetime != peer.lifetime() {
            return Err(dispatch::Error::STALE);
        }
        let address = original.target.peer().bytes();
        if !selection.matches(peer.lifetime(), address) {
            return consume(None);
        }
        let association = owner.native.association(peer.connection());
        let connected = association.is_some();
        let now = Clock::now();
        let links = StationLinkReport {
            owner,
            original,
            connection: peer.connection(),
            now,
            antennas,
        };
        let mlo = association
            .filter(|_| original.target.mld())
            .map(|association| replies::StationMlo {
                association_link: original.target.primary(),
                valid_links: association.links & view.valid_links,
                links: &links,
            });
        let mut observed = replies::LinkStationInfo::default();
        if connected
            && !original.target.mld()
            && let Some(link) = links.observation(0, LinkNumber::Legacy)
        {
            observed = link.info;
            observed.signal_dbm = observed.signal_dbm.or_else(|| {
                let binding = owner.connection.as_ref()?.binding();
                let primary = original.target.link(0)?;
                (binding.id() == peer.connection()).then_some(())?;
                scan?.beacon_signal(
                    binding.bss(),
                    address,
                    primary.channel.frequency_khz()?,
                    now.ms,
                )
            });
        }
        let [a, b, c, d, ..] = owner.station_revision.to_le_bytes();
        let generation = u32::from_le_bytes([a, b, c, d]);
        let associated = 1 << wireless_cfg80211::nl80211::uapi::NL80211_STA_FLAG_ASSOCIATED;
        replies::with_observed_rate(observed.tx_rate, |tx_rate| {
            replies::with_observed_rate(observed.rx_rate, |rx_rate| {
                consume(Some(StationRecord {
                    incarnation: peer.lifetime(),
                    report: replies::Station {
                        interface: view,
                        peer: address,
                        generation,
                        mlo,
                        info: replies::StationInfo {
                            flags: Some((associated, if connected { associated } else { 0 })),
                            signal_dbm: observed.signal_dbm,
                            tx_rate,
                            rx_rate,
                            ..replies::StationInfo::default()
                        },
                    },
                }))
            })
        })
    }

    pub(crate) fn interface_state(&self, id: InterfaceId) -> dispatch::InterfaceState {
        Self::find(&self.stations, id.wire()).map_or_else(
            |_| dispatch::InterfaceState::default(),
            |owner| dispatch::InterfaceState {
                connected: owner.native.connected(),
                // AUTHENTICATE binds its exchange, while ASSOCIATE can
                // establish the durable owner on a separate socket.
                connection_owner: owner
                    .connection
                    .as_ref()
                    .and_then(|connection| connection.binding().socket_owner()),
                ibss_joined: false,
            },
        )
    }

    /// Only the installed connection can identify an associated scan
    /// entry. A cache hold also exists during authentication and teardown.
    pub(crate) fn associated_bss(&self, id: InterfaceId) -> Option<dispatch::bss::Id> {
        let owner = Self::find(&self.stations, id.wire()).ok()?;
        let binding = owner.connection.as_ref()?.binding();
        owner.native.association(binding.id())?;
        let request = owner.native.request(binding.id())?;
        (owner.id == id && !request.target.mld()).then_some(binding.bss())
    }

    pub(crate) fn ssid(&self, id: InterfaceId) -> Option<&[u8]> {
        let owner = Self::find(&self.stations, id.wire()).ok()?;
        if !owner.native.connected() {
            return None;
        }
        let request = owner.native.request(owner.native.current()?)?;
        Some(request.ssid.bytes())
    }

    /// Accept an explicit original netlink disconnect on the same
    /// administrative drain owner used for socket closure. Retain the
    /// caller's terminal IE stream before changing the MLME phase.
    #[inline(never)]
    pub(crate) fn disconnect(
        &mut self,
        registry: &Registry<'_, impl ProfileSource>,
        socket: Socket,
        request: dispatch::station::Disconnect<'_>,
        kind: mlme::wire::DisconnectKind,
        now: u64,
    ) -> dispatch::Result<()> {
        management_tx::Receipt::termination_extent(request.ies).map_err(management_tx_error)?;
        let mut ies = KVVec::with_capacity(request.ies.len(), GFP_KERNEL)
            .map_err(|_| dispatch::Error::NO_MEMORY)?;
        ies.extend_from_slice(request.ies, GFP_KERNEL)
            .map_err(|_| dispatch::Error::NO_MEMORY)?;
        let owner = Self::find_mut(&mut self.stations, request.target.id().wire())?;
        let connection = owner
            .connection
            .as_ref()
            .ok_or(dispatch::Error::NOT_CONNECTED)?;
        let effect = dispatch::owners::disconnect(
            registry,
            socket,
            &mut owner.native,
            connection.binding(),
            request,
            kind,
            now,
        )?;
        let result = if effect == mlme::Effect::NONE {
            Ok(())
        } else {
            let mlme::Work::Drain(ticket, retirement) = effect.work else {
                return Err(dispatch::Error::PROTOCOL);
            };
            if owner.admin_effect.is_some() || owner.termination_ies.is_some() {
                return Err(dispatch::Error::PROTOCOL);
            }
            owner.admin_effect = Some(effect);
            if retirement.transmit && !ies.is_empty() {
                owner.termination_ies = Some((ticket, ies));
            }
            Self::close_station(
                owner,
                &mut self.radio,
                &mut self.rf.owner(),
                now,
                !retirement.transmit,
            )
        };
        self.wake_credit();
        self.wake_deadline();
        result
    }

    /// Retire the exact connection socket even when the interface itself
    /// was not socket-owned. Keep the actual native drain effect and
    /// close the scheduler gates under the same Core serialization.
    pub(crate) fn socket_closed(&mut self, socket: Socket, now: u64) -> dispatch::Result<()> {
        let mut failure = None;
        for owner in self.stations.iter_mut().flatten() {
            let result = (|| {
                let owner = &mut **owner;
                let Some(connection) = owner.connection.as_mut() else {
                    return Ok(());
                };
                let effect = connection.socket_closed(&mut owner.native, socket, now)?;
                if effect != mlme::Effect::NONE {
                    if owner.admin_effect.is_some() {
                        return Err(dispatch::Error::PROTOCOL);
                    }
                    owner.admin_effect = Some(effect);
                    Self::close_station(
                        owner,
                        &mut self.radio,
                        &mut self.rf.owner(),
                        now,
                        !matches!(effect.work, mlme::Work::Drain(_, retirement) if retirement.transmit),
                    )?;
                }
                Ok(())
            })();
            if let Err(error) = result {
                failure.get_or_insert(error);
            }
        }
        self.wake_credit();
        self.wake_deadline();
        failure.map_or(Ok(()), Err)
    }

    /// Administrative up opens only the native MLME admission, never an
    /// association or a physical data route.
    pub(crate) fn admin_up(&mut self, id: InterfaceId) -> dispatch::Result<()> {
        self.station_idle(id)?;
        self.station_mut(id)?
            .native
            .up()
            .map_err(dispatch::owners::mlme_error)
    }

    /// Close the original scheduler/MLME gates, preserving any actual
    /// native drain effect for the asynchronous control owner. Repeated
    /// down/remove callbacks never overwrite an outstanding drain.
    pub(crate) fn admin_down(
        &mut self,
        id: InterfaceId,
        removing: bool,
        now: u64,
    ) -> dispatch::Result<()> {
        self.close(id, now)?;
        let owner = self.station_mut(id)?;
        let effect = if removing {
            owner.native.remove(now)
        } else {
            owner.native.down(now)
        }
        .map_err(dispatch::owners::mlme_error)?;
        if effect != mlme::Effect::NONE {
            if owner.admin_effect.is_some() {
                return Err(dispatch::Error::PROTOCOL);
            }
            owner.admin_effect = Some(effect);
        }
        self.wake_deadline();
        Ok(())
    }

    pub(crate) fn admin_effect(&self, id: InterfaceId) -> dispatch::Result<Option<mlme::Effect>> {
        Ok(Self::find(&self.stations, id.wire())?.admin_effect)
    }

    /// Clear the exact drain effect only after its original connection
    /// owner and native MLME have actually completed retirement.
    pub(crate) fn finish_admin_effect(
        &mut self,
        id: InterfaceId,
        original: mlme::Effect,
    ) -> dispatch::Result<()> {
        let owner = self.station_mut(id)?;
        if owner.admin_effect != Some(original) {
            return Err(dispatch::Error::STALE);
        }
        if owner.connection.is_some() || owner.native.current().is_some() {
            return Err(dispatch::Error::BUSY);
        }
        owner.admin_effect = None;
        Ok(())
    }

    /// Close original queue admission and activation before physical fence.
    pub(crate) fn close(&mut self, id: InterfaceId, now: u64) -> dispatch::Result<()> {
        let owner = Self::find_mut(&mut self.stations, id.wire())?;
        let result = Self::close_station(owner, &mut self.radio, &mut self.rf.owner(), now, true);
        self.wake_credit();
        result
    }

    fn close_station(
        owner: &mut StationOwner,
        radio: &mut Radio<CpuPacket>,
        rf: &mut rf::Owner<'_, R>,
        now: u64,
        management: bool,
    ) -> dispatch::Result<()> {
        owner.activation.close();
        for reply in owner.ba_replies.iter_mut() {
            *reply = None;
        }
        let mut failure = None;
        if management {
            for binding in owner.management.iter_mut() {
                *binding = None;
            }
            if let Some(receipt) = &mut owner.client_rf
                && let Err(error) = receipt.revoke(rf, now)
            {
                failure = Some(error);
            }
        }
        if let Some(peer) = owner.peer.as_ref()
            && let Err(error) = radio.close(peer).map_err(station::mac_error)
        {
            failure.get_or_insert(error);
        }
        for link in owner.links.iter_mut().flatten() {
            link.binding = None;
            if let Err(error) = link.queues.close(radio).map_err(station::mac_error) {
                failure.get_or_insert(error);
            }
        }
        if failure.is_none() && owner.data_drain == DataDrain::Open {
            owner.data_drain = if owner.peer.is_some() {
                DataDrain::Pending
            } else {
                DataDrain::Drained
            };
        }
        failure.map_or(Ok(()), Err)
    }

    /// Drain one original software FIFO owner from a closed association.
    /// The terminal worker calls this under Core, then disposes untracked
    /// packets outside it. A live or not-yet-closed peer is never drained.
    fn drain(&mut self, id: InterfaceId) -> dispatch::Result<Option<Joined>> {
        if self.faulted.is_some() {
            return Err(dispatch::Error::PROTOCOL);
        }
        let owner = Self::find(&self.stations, id.wire())?;
        if owner.activation.active().is_some() {
            return Err(dispatch::Error::BUSY);
        }
        if owner.data_drain != DataDrain::Pending {
            return Ok(None);
        }
        let Some(peer) = owner.peer.as_ref() else {
            return Err(dispatch::Error::PROTOCOL);
        };
        for link in owner.links.iter().flatten() {
            if let Some(packet) = link
                .queues
                .drain(&mut self.radio, peer)
                .map_err(station::mac_error)?
            {
                let (packet, terminal) = packet.retire();
                let joined = self.join_completed(Completed {
                    packet: Frame {
                        packet,
                        evidence: Retirement::NeverVisible,
                    },
                    terminal,
                    acked: false,
                });
                if !matches!(joined, Joined::Fault) {
                    self.wake_credit();
                }
                return Ok(Some(joined));
            }
        }
        Self::find_mut(&mut self.stations, id.wire())?.data_drain = DataDrain::Drained;
        self.wake_terminal_capacity();
        Ok(None)
    }

    /// Drain closed software owners after all host and scheduler producers
    /// have joined whole-wiphy shutdown. No native packet/account is
    /// retired here, and an original tracked cookie goes through status.
    #[inline(never)]
    pub(crate) fn drain_closed_device(&mut self) -> dispatch::Result<Option<Joined>> {
        loop {
            match self.drain_next()? {
                DrainPass::Idle => return Ok(None),
                DrainPass::Packet(joined) => return Ok(Some(joined)),
                DrainPass::Drained => {}
            }
        }
    }

    /// Find a closed original peer and retire one packet. Empty closed
    /// queues clear their software-drain gate; armed hardware receipts
    /// remain with the physical owner and still prevent peer retirement.
    pub(crate) fn drain_next(&mut self) -> dispatch::Result<DrainPass> {
        let Some(id) = self
            .stations
            .iter()
            .flatten()
            .find(|owner| owner.data_drain == DataDrain::Pending)
            .map(|owner| owner.id)
        else {
            return Ok(DrainPass::Idle);
        };
        Ok(match self.drain(id)? {
            Some(joined) => DrainPass::Packet(joined),
            // Clearing the gate is a real lifecycle transition even for
            // an empty FIFO. Wake a peer retirement waiting on it.
            None => DrainPass::Drained,
        })
    }

    /// Retire the shared peer only after its original queues and physical
    /// accounts joined. Native key/MLME/RF owners still require their own
    /// acknowledged retirement; no synthetic device fence is provided here.
    pub(crate) fn retire_peer(&mut self, id: InterfaceId) -> dispatch::Result<()> {
        let owner = Self::find_mut(&mut self.stations, id.wire())?;
        if owner.activation.active().is_some()
            || owner.activation.pending()
            || owner.data_drain != DataDrain::Drained
            || self.faulted.is_some()
            || self.statuses.owns_interface(id)
        {
            return Err(dispatch::Error::BUSY);
        }
        let Some(peer) = owner.peer.as_ref() else {
            return if owner.links.iter().all(Option::is_none) {
                Ok(())
            } else {
                Err(dispatch::Error::PROTOCOL)
            };
        };
        for slot in owner.links.iter_mut() {
            if let Some(link) = slot {
                link.queues
                    .retire(&mut self.radio, peer)
                    .map_err(station::mac_error)?;
                *slot = None;
            }
        }
        let _keys = self
            .radio
            .retire(&mut owner.peer)
            .map_err(station::mac_error)?;
        owner.station_revision = owner.station_revision.saturating_add(1);
        owner.qos_map = None;
        owner.originator = None;
        owner.port_opened_at = None;
        Ok(())
    }

    fn check_idle(&self, owner: &StationOwner) -> dispatch::Result<()> {
        if self.statuses.owns_interface(owner.id)
            || self.faulted.is_some()
            || owner.peer.is_some()
            || owner.connection.is_some()
            || owner.selected_channel.is_some()
            || owner.private_bss.is_some()
            || owner.private_peer.is_some()
            || owner.terminal_connection.is_some()
            || owner.client_rf.is_some()
            || owner.native.current().is_some()
            || owner.activation.active().is_some()
            || owner.activation.pending()
            || owner.links.iter().any(Option::is_some)
            || owner.management.iter().any(Option::is_some)
            || owner.management_tx.occupied()
            || owner.key_pending.is_some()
            || owner.pmf_inflight.is_some()
            || owner.mlme_inflight.is_some()
            || owner.management_effect.is_some()
            || owner.admin_effect.is_some()
            || owner.termination_ies.is_some()
        {
            return Err(dispatch::Error::BUSY);
        }
        Ok(())
    }

    pub(crate) fn station_idle(&self, id: InterfaceId) -> dispatch::Result<()> {
        self.check_idle(Self::find(&self.stations, id.wire())?)
    }

    /// Remove only after actual Connection::drained returned the BSS and
    /// secure request owners and all original interface status joined.
    pub(crate) fn remove(&mut self, id: InterfaceId) -> dispatch::Result<KBox<StationOwner>> {
        self.station_idle(id)?;
        self.take_station(id)
    }

    fn take_station(&mut self, id: InterfaceId) -> dispatch::Result<KBox<StationOwner>> {
        self.stations
            .iter_mut()
            .find(|slot| slot.as_ref().is_some_and(|owner| owner.id == id))
            .and_then(Option::take)
            .ok_or(dispatch::Error::STALE)
    }

    /// Destroy the original station only in terminal device retirement.
    /// The PCI proof has joined every native producer; the original host
    /// registration and terminal callbacks have also been joined. Retained
    /// software/RF state belongs to this dead device graph, never a new
    /// interface. The returned station is destroyed outside Core.
    pub(crate) fn retire_station_after_device(
        &mut self,
        registry: &mut Registry<'_, impl ProfileSource>,
        id: InterfaceId,
    ) -> dispatch::Result<KBox<StationOwner>> {
        if !self.status_empty() {
            return Err(dispatch::Error::BUSY);
        }
        let slot = self
            .stations
            .iter_mut()
            .find(|slot| slot.as_ref().is_some_and(|owner| owner.id == id))
            .ok_or(dispatch::Error::STALE)?;
        let owner = slot.as_ref().ok_or(dispatch::Error::STALE)?;
        if owner.connection.is_some()
            || owner.private_bss.is_some()
            || owner
                .terminal_connection
                .as_ref()
                .is_some_and(|terminal| terminal.retired.is_some())
            || owner.mlme_inflight.is_some()
            || owner.pmf_inflight.is_some()
        {
            return Err(dispatch::Error::BUSY);
        }
        registry.retire_interface_after_wiphy_fence(id)?;
        slot.take().ok_or(dispatch::Error::STALE)
    }
}

impl<P, I, R> pump::Owner<P, I> for Datapath<R>
where
    P: Frontend<Account = Account>,
    I: ProfileSource,
    R: rf::PolicyProvider + Send + 'static,
{
    fn epoch(&self) -> Epoch {
        self.epoch
    }

    #[inline(never)]
    fn enqueue(
        &mut self,
        registry: &mut Registry<'_, I>,
        activation: Activation<InterfaceRoute>,
        packet: CpuPacket,
        clock: Clock,
    ) -> core::result::Result<(), station::Rejected<CpuPacket>> {
        if self.faulted.is_some() {
            return Err(station::Rejected {
                reason: dispatch::Error::BUSY,
                packet,
            });
        }
        let result = Self::find_mut(&mut self.stations, activation.endpoint()).and_then(|owner| {
            if owner.activation.active() != Some(activation) {
                return Err(dispatch::Error::STALE);
            }
            let protocol = packet
                .ethernet_header()
                .ok_or(dispatch::Error::PROTOCOL)?
                .protocol;
            let route = owner.route(protocol, packet.priority(), None)?;
            if owner.originator.is_none()
                && owner.start_tx_ba(&mut self.radio, route, clock.ms)?
                && let Some(wake) = &self.deadline_wake
            {
                wake.kick();
            }
            Ok((route, owner.resolve(route)?))
        });
        let (route, link) = match result {
            Ok(value) => value,
            Err(reason) => return Err(station::Rejected { reason, packet }),
        };
        pump::enqueue(
            registry,
            &mut self.rf.owner(),
            &mut self.radio,
            &link.shared,
            (activation, activation),
            route,
            packet,
            clock,
        )
    }

    fn qualify_control<'a>(
        &self,
        registry: &Registry<'_, I>,
        target: Target,
        frame: ControlFrame<'a>,
    ) -> dispatch::Result<control::Transmit<'a>> {
        Self::qualify_control(self, registry, target, frame)
    }

    fn enqueue_control(
        &mut self,
        registry: &Registry<'_, I>,
        target: Target,
        frame: ControlFrame<'_>,
        prepared: control::Transmit<'_>,
        packet: CpuPacket,
        clock: Clock,
    ) -> core::result::Result<Option<NonZeroU64>, station::Rejected<CpuPacket>> {
        Self::enqueue_control(self, registry, target, frame, prepared, packet, clock)
    }

    fn select(
        &mut self,
        registry: &mut Registry<'_, I>,
        ac: Ac,
        clock: Clock,
        slot: &mut Slot,
    ) -> Pick {
        if self.faulted.is_some() {
            return Pick::Fault;
        }
        let stations = &self.stations;
        pump::select(
            registry,
            &mut self.rf.owner(),
            &mut self.radio,
            ac,
            clock,
            slot,
            |route| Self::find(stations, route.source().connection.interface())?.resolve(route),
            |_| 0,
        )
    }

    fn publish(
        &mut self,
        registry: &mut Registry<'_, I>,
        doorbell: Doorbell<'_, '_, P>,
    ) -> core::result::Result<usize, tx::Error<Error>> {
        if self.faulted.is_some() {
            return Err(tx::Error::Publication(EIO));
        }
        let stations = &self.stations;
        doorbell.publish(registry, &mut self.rf.owner(), &mut self.radio, |route| {
            let link =
                Self::find(stations, route.source().connection.interface())?.resolve(route)?;
            Ok((link.shared.peer, link.shared.station))
        })
    }

    fn cancel(
        &mut self,
        _: &mut Registry<'_, I>,
        reserved: &mut Option<Reserved<CpuPacket>>,
        clock: Clock,
    ) -> Result<Option<CpuPacket>> {
        let reservation = reserved.as_ref().ok_or(EINVAL)?.reservation();
        if self.faulted.is_some()
            || self
                .statuses
                .awaiting(reservation.route(), reservation.status_cookie())
                .is_err()
        {
            return Err(EIO);
        }
        let packet = self
            .radio
            .cancel_reserved(reserved, Cancel::Return, clock.us)
            .map_err(|_| EIO)?
            .ok_or(EIO)?;
        let (packet, terminal) = packet.retire();
        let joined = self.join_completed(Completed {
            packet: Frame {
                packet,
                evidence: Retirement::NeverVisible,
            },
            terminal,
            acked: false,
        });
        if !matches!(joined, Joined::Fault) {
            self.wake_credit();
            self.wake_terminal_capacity();
        }
        match joined {
            Joined::Release(completed) => Ok(Some(completed.packet.packet)),
            Joined::Status => Ok(None),
            Joined::Management(..) | Joined::Fault => Err(EIO),
        }
    }
}

/// One exact isolated management producer batch. Validation is read-only;
/// the split exchange becomes armed only after all native owners validate.
struct ManagementBatch<'a, 'r, R> {
    owner: &'a mut StationOwner,
    binding: management_rx::Binding,
    receipt: management_tx::Receipt,
    rf: &'a mut rf::Owner<'r, R>,
    now: u64,
    seen: bool,
}

impl<R: rf::PolicyProvider> tx::Publication<Account, Error> for ManagementBatch<'_, '_, R> {
    fn validate(&mut self, account: &Account) -> Result {
        if self.seen || account.management() != Some(self.receipt) {
            return Err(EINVAL);
        }
        account.validate_proofs(self.rf, self.now)?;
        self.owner
            .management_tx
            .validate(self.receipt, self.binding, &self.owner.native)
            .map_err(|error| Error::from_errno(management_tx_error(error).linux()))?;
        self.seen = true;
        Ok(())
    }

    fn arm_batch(&mut self) -> Result {
        if !self.seen {
            return Err(EINVAL);
        }
        self.owner
            .management_tx
            .arm(self.receipt, self.binding, &mut self.owner.native)
            .map_err(|error| Error::from_errno(management_tx_error(error).linux()))
    }

    fn arm(&mut self, account: &Account) -> Result {
        if account.management() != Some(self.receipt) {
            return Err(EINVAL);
        }
        Ok(())
    }

    fn rollback(&mut self, account: &Account) -> Result {
        if account.management() != Some(self.receipt) {
            return Err(EINVAL);
        }
        self.owner
            .management_tx
            .rollback(self.receipt, &mut self.owner.native)
            .map_err(|error| Error::from_errno(management_tx_error(error).linux()))
    }
}
