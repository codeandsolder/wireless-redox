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
    dispatch::{self, Socket, Target, operations::ControlFrame, replies},
    endpoint::Activation,
    inventory::{InterfaceId, InterfaceView, LinkId, LinkNumber, ProfileSource, Registry},
    regulatory as rf,
    runtime::{
        connection::{Connection, DriverCompletion, Retired},
        control_port::{self as control, status},
        production::{StationRecord, StationSelection},
        station::{self, LinkBinding, TxLink},
    },
};
use wireless_ieee80211::{msdu::EthernetHeader, scatter::Span};
use wireless_mac80211::{
    mlme::{self, Admission, topology::LINK_COUNT},
    rate_quality::{PointHistory, PointSlot, Rate},
    runtime::tx::{
        Peer, Reserved, Route, SequenceSource,
        key::HardwareKeys,
        queues::{LINK_QUEUES, LinkQueues},
    },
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
    mt7925_driver::{Frontend, Live},
    mt7925_mac::{Packet, PacketStorage},
    mt7925_netdev::scheduled::{
        self as scheduled, Account, Pending, Policy, Proofs, Retirement, TerminalPacket,
        pump::{self, Clock, Doorbell, Link, Pick, Slot},
    },
    mt7925_production::Wake,
    netdev::{Transmit, TxStats},
    production_interface::Child,
    streaming::CpuPacket,
    wireless_core::{self, Arena, Radio, Rf},
};

fn management_error(error: management_rx::Error) -> dispatch::Error {
    match error {
        management_rx::Error::Stale | management_rx::Error::Channel => dispatch::Error::STALE,
        management_rx::Error::Header | management_rx::Error::Hardware => dispatch::Error::PROTOCOL,
        management_rx::Error::Protection => dispatch::Error::PERMISSION,
        management_rx::Error::Mlme(error) => dispatch::owners::mlme_error(error),
    }
}

fn management_tx_error(error: management_tx::Error) -> dispatch::Error {
    match error {
        management_tx::Error::Stale => dispatch::Error::STALE,
        management_tx::Error::Busy | management_tx::Error::Phase => dispatch::Error::BUSY,
        management_tx::Error::Frame => dispatch::Error::PROTOCOL,
        management_tx::Error::Protection => dispatch::Error::UNSUPPORTED,
        management_tx::Error::Mlme(error) => dispatch::owners::mlme_error(error),
    }
}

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
    last_txs: Option<PacketObservation>,
    txs: PointHistory<Arena<PointSlot>>,
}

// Sixteen sampling intervals per original source, shared across every
// possible firmware BSS source. Capacity loss is explicit; not a rate
// control policy or a claim that every sample was transmitted.
const TXS_HISTORY_PER_BSS: usize = 16;
const TXS_HISTORY_CAPACITY: usize =
    TXS_HISTORY_PER_BSS * wireless_mt7925::station::BSS_COUNT as usize;
const TXS_HORIZON_NS: NonZeroU64 = NonZeroU64::MIN.saturating_add(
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
    peer: Option<TxPeer>,
    station_revision: u64,
    links: Arena<Option<LinkOwner>>,
    management: Arena<Option<management_rx::Binding>>,
    management_tx: management_tx::Slot,
    management_effect: Option<mlme::Effect>,
    activation: Option<Activation<InterfaceRoute>>,
    data_drain: DataDrain,
    qos_map: Option<KVVec<u8>>,
    admin_effect: Option<mlme::Effect>,
}

/// Borrow original association and installed link state for one station
/// reply under Core. Rate measurements are read only for the requested link.
struct StationLinkReport<'a> {
    owner: &'a StationOwner,
    original: &'a mlme::Request,
    connection: mlme::ConnectionId,
    now: Clock,
}

impl replies::StationLinks for StationLinkReport<'_> {
    #[inline(never)]
    fn link(&self, id: u8) -> Option<replies::StationLink> {
        let expected = self.original.target.link(id)?;
        let link = self.owner.link(id).ok()?;
        if link.inventory.number() != LinkNumber::Mld(id)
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
        let tx_rate = if self.owner.native.admission(source) != Admission::Closed {
            link.last_rate(self.now)
        } else {
            None
        };
        Some(replies::StationLink {
            address: expected.peer,
            info: replies::LinkStationInfo {
                tx_rate,
                ..replies::LinkStationInfo::default()
            },
        })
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
            peer: None,
            station_revision: 0,
            links: Arena::allocate(LINK_COUNT, || None)?,
            management: Arena::allocate(LINK_COUNT, || None)?,
            management_tx: management_tx::Slot::default(),
            management_effect: None,
            activation: None,
            data_drain: DataDrain::Open,
            qos_map: None,
            admin_effect: None,
        } ? Error))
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
            || connection.binding().id() != receipt.ticket().connection()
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
        Ok(binding)
    }

    pub(crate) const fn id(&self) -> InterfaceId {
        self.id
    }

    pub(crate) fn activation(&self) -> dispatch::Result<Activation<InterfaceRoute>> {
        self.activation.ok_or(dispatch::Error::STALE)
    }

    pub(crate) fn net(&self) -> &Net {
        &self.net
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
        self.activation.ok_or(dispatch::Error::NOT_CONNECTED)?;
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
        if self.activation.is_none()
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
        for owner in self.stations.iter_mut().flatten() {
            if owner.management_effect.is_some() {
                continue;
            }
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
                    owner.management_effect = Some(effect);
                    pass.effects = true;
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
        pass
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
        &self,
        registry: &Registry<'_, impl ProfileSource>,
        source: rx_admission::Link,
        header: EthernetHeader,
        protected: bool,
    ) -> dispatch::Result<(&StationOwner, control::Delivery)> {
        if source.station.epoch != self.epoch {
            return Err(dispatch::Error::STALE);
        }
        let mut owners = self.stations.iter().flatten().filter(|owner| {
            owner
                .link(source.id)
                .is_ok_and(|link| link.native == source)
        });
        let owner = owners.next().ok_or(dispatch::Error::STALE)?;
        if owners.next().is_some() {
            return Err(dispatch::Error::PROTOCOL);
        }
        Ok((owner, owner.receive(registry, source, header, protected)?))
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

    /// Reserve an original CPU-owned management frame for the native ring.
    /// The caller preallocates its storage outside Core and retains both
    /// owners if admission rejects before physical staging.
    #[inline(never)]
    pub(crate) fn reserve_management(
        &mut self,
        registry: &Registry<'_, impl ProfileSource>,
        id: InterfaceId,
        ticket: mlme::Ticket,
        link: mac_tx::Link,
        proofs: Arc<Proofs>,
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

    /// The same native TX ring is shared with the data pump, but management
    /// publishes one isolated original account under Port -> Core. The
    /// physical queue validates DMA, PID and native RF alongside this guard.
    #[inline(never)]
    pub(crate) fn publish_management<P: Frontend<Account = Account>>(
        &mut self,
        registry: &Registry<'_, impl ProfileSource>,
        live: &Live<'_, P>,
        receipt: management_tx::Receipt,
        now: u64,
    ) -> core::result::Result<usize, tx::Error<Error>> {
        if self.faulted.is_some() {
            return Err(tx::Error::Publication(EIO));
        }
        let owner = Self::find_mut(
            &mut self.stations,
            receipt.ticket().connection().interface(),
        )
        .map_err(|error| tx::Error::Publication(Error::from_errno(error.linux())))?;
        let binding = owner
            .management_binding(registry, receipt)
            .map_err(|error| tx::Error::Publication(Error::from_errno(error.linux())))?;
        live.publish_tx(&mut ManagementBatch {
            owner,
            binding,
            receipt,
            rf: &mut self.rf.owner(),
            now,
            seen: false,
        })
    }

    /// Locate the original retained effect without a separate interface list.
    pub(crate) fn next_management_effect(&self) -> Option<InterfaceId> {
        self.stations
            .iter()
            .flatten()
            .find(|owner| owner.management_effect.is_some())
            .map(|owner| owner.id)
    }

    /// Transfer the exact result of a management completion to its effect
    /// worker. An unconsumed result prevents a replacement TX reservation.
    pub(crate) fn take_management_effect(
        &mut self,
        id: InterfaceId,
    ) -> dispatch::Result<Option<mlme::Effect>> {
        let effect = self.station_mut(id)?.management_effect.take();
        self.wake_deadline();
        Ok(effect)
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

    /// Route an admitted frame from the native association's delivery
    /// gate. The original captured header, station/link revisions and
    /// shared inventory must still agree. The returned effect belongs to
    /// the actual frame owner and is executed after leaving Core.
    #[inline(never)]
    pub(crate) fn receive_management(
        &mut self,
        registry: &Registry<'_, impl ProfileSource>,
        capture: management_rx::Capture,
        frame: &wireless_mac80211::pmf::Admitted<'_>,
        scratch: &mut mlme::topology::Scratch<'_>,
        now: u64,
    ) -> dispatch::Result<mlme::Effect> {
        if self.faulted.is_some() {
            return Err(dispatch::Error::BUSY);
        }
        let source = capture.source();
        let mut owners = self
            .stations
            .iter_mut()
            .flatten()
            .filter(|owner| owner.physical == source.interface());
        let owner = owners.next().ok_or(dispatch::Error::STALE)?;
        if owners.next().is_some() {
            return Err(dispatch::Error::PROTOCOL);
        }
        let connection = owner
            .connection
            .as_ref()
            .ok_or(dispatch::Error::NOT_CONNECTED)?;
        if registry.running(owner.id)? != connection.binding().activation() {
            return Err(dispatch::Error::STALE);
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
            return Err(dispatch::Error::STALE);
        }
        let effect = binding
            .receive(capture, &mut owner.native, frame, scratch, now)
            .map_err(management_error);
        self.wake_deadline();
        effect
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
        id: InterfaceId,
        ticket: mlme::Ticket,
        now: u64,
    ) -> dispatch::Result<Retired<RequestBuffer>> {
        let owner = Self::find_mut(&mut self.stations, id.wire())?;
        if self.faulted.is_some()
            || self.statuses.owns_interface(id)
            || owner.peer.is_some()
            || owner.activation.is_some()
            || owner.links.iter().any(Option::is_some)
            || owner.management.iter().any(Option::is_some)
            || owner.management_tx.occupied()
            || owner.management_effect.is_some()
        {
            return Err(dispatch::Error::BUSY);
        }
        let result = Connection::drained(&mut owner.connection, &mut owner.native, ticket, now);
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
        owner.data_drain = DataDrain::Open;
        owner.station_revision = owner.station_revision.saturating_add(1);
        Ok(())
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
            TXS_HORIZON_NS,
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
            || owner.activation.is_some()
            || owner.data_drain != DataDrain::Open
            || !owner
                .links
                .iter()
                .flatten()
                .any(|link| link.binding.is_some())
        {
            return Err(dispatch::Error::STALE);
        }
        owner.activation = Some(activation);
        Ok(())
    }

    /// Revoke exactly the old endpoint activation before a physical primary
    /// revision changes. Administrative close may have revoked it already.
    pub(crate) fn deactivate(
        &mut self,
        id: InterfaceId,
        expected: mlme::ConnectionId,
        activation: Activation<InterfaceRoute>,
    ) -> dispatch::Result<()> {
        let owner = Self::find_mut(&mut self.stations, id.wire())?;
        if owner.native.current() != Some(expected)
            || owner.activation.is_some_and(|active| active != activation)
        {
            return Err(dispatch::Error::STALE);
        }
        Self::close_data(owner, &mut self.radio)?;
        self.wake_credit();
        Ok(())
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
                    let Ok(route) = route.station() else {
                        self.faulted = Some(packet);
                        return Joined::Fault;
                    };
                    let stats = Self::find(&self.stations, route.source().connection.interface())
                        .ok()
                        .filter(|owner| owner.native.current() == Some(route.source().connection))
                        .and_then(|owner| owner.tx_stats.as_ref());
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
        let TerminalPacket {
            packet,
            terminal,
            acked,
            evidence,
        } = pending
            .retire(&mut self.radio, clock.us)
            .map_err(|error| error.pending)?;
        if let Some(observation) = observation {
            self.observe_txs(observation, clock);
        }
        Ok(self.join_completed(Completed {
            packet: Frame { packet, evidence },
            terminal,
            acked,
        }))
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
            receipt.ticket().connection().interface(),
        ) else {
            return Err(pending);
        };
        if owner.management_tx.check_finish(receipt, acked).is_err() {
            return Err(pending);
        }
        let rx = receipt.binding().rx();
        let current = owner.management.get(usize::from(rx.id)).copied().flatten()
            == Some(receipt.binding())
            && owner.native.transmission(receipt.ticket()) == Ok(receipt.kind());
        if current {
            if owner.management_effect.is_some() {
                return Err(pending);
            }
            let Some(connection) = owner.connection.as_mut() else {
                return Err(pending);
            };
            let Ok(effect) = connection.complete_driver(
                &mut owner.native,
                receipt.ticket(),
                DriverCompletion::Transmitted(acked),
                now,
            ) else {
                return Err(pending);
            };
            if effect != mlme::Effect::NONE {
                owner.management_effect = Some(effect);
            }
        }
        // A superseded or closed logical operation still joins its exact
        // physical slot. Positive evidence cannot advance a replacement.
        if owner.management_tx.finish(receipt, acked).is_err() {
            return Err(pending);
        }
        let id = owner.id;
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
        self.statuses.discard_lost(registry, cookie)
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
        self.statuses.finish(cookie)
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
        };
        let mlo = association
            .filter(|_| original.target.mld())
            .map(|association| replies::StationMlo {
                association_link: original.target.primary(),
                valid_links: association.links & view.valid_links,
                links: &links,
            });
        let rate = if connected && !original.target.mld() {
            owner.link(0).ok().and_then(|link| link.last_rate(now))
        } else {
            None
        };
        let [a, b, c, d, ..] = owner.station_revision.to_le_bytes();
        let generation = u32::from_le_bytes([a, b, c, d]);
        let associated = 1 << wireless_cfg80211::nl80211::uapi::NL80211_STA_FLAG_ASSOCIATED;
        replies::with_observed_rate(rate, |tx_rate| {
            consume(Some(StationRecord {
                incarnation: peer.lifetime(),
                report: replies::Station {
                    interface: view,
                    peer: address,
                    generation,
                    mlo,
                    info: replies::StationInfo {
                        flags: Some((associated, if connected { associated } else { 0 })),
                        tx_rate,
                        ..replies::StationInfo::default()
                    },
                },
            }))
        })
    }

    pub(crate) fn interface_state(&self, id: InterfaceId) -> dispatch::InterfaceState {
        Self::find(&self.stations, id.wire()).map_or_else(
            |_| dispatch::InterfaceState::default(),
            |owner| dispatch::InterfaceState {
                connected: owner.native.connected(),
                connection_owner: owner.connection.as_ref().and_then(|connection| {
                    let binding = connection.binding();
                    binding.socket_owner().or(binding.exchange_owner())
                }),
                ibss_joined: false,
            },
        )
    }

    pub(crate) fn ssid(&self, id: InterfaceId) -> Option<&[u8]> {
        let owner = Self::find(&self.stations, id.wire()).ok()?;
        if !owner.native.connected() {
            return None;
        }
        let request = owner.native.request(owner.native.current()?)?;
        Some(request.ssid.bytes())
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
                    Self::close_station(owner, &mut self.radio)?;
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
        self.close(id)?;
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
    pub(crate) fn close(&mut self, id: InterfaceId) -> dispatch::Result<()> {
        let owner = Self::find_mut(&mut self.stations, id.wire())?;
        Self::close_station(owner, &mut self.radio)?;
        self.wake_credit();
        Ok(())
    }

    fn close_station(
        owner: &mut StationOwner,
        radio: &mut Radio<CpuPacket>,
    ) -> dispatch::Result<()> {
        for binding in owner.management.iter_mut() {
            *binding = None;
        }
        Self::close_data(owner, radio)
    }

    /// Data retirement does not discard an original management exchange.
    /// The control owner closes those producers separately.
    fn close_data(owner: &mut StationOwner, radio: &mut Radio<CpuPacket>) -> dispatch::Result<()> {
        owner.activation = None;
        if owner.data_drain != DataDrain::Open {
            return Ok(());
        }
        if let Some(peer) = owner.peer.as_ref() {
            radio.close(peer).map_err(station::mac_error)?;
        }
        for link in owner.links.iter_mut().flatten() {
            link.binding = None;
            link.queues.close(radio).map_err(station::mac_error)?;
        }
        owner.data_drain = if owner.peer.is_some() {
            DataDrain::Pending
        } else {
            DataDrain::Drained
        };
        Ok(())
    }

    /// Drain one original software FIFO owner from a closed association.
    /// The terminal worker calls this under Core, then disposes untracked
    /// packets outside it. A live or not-yet-closed peer is never drained.
    fn drain(&mut self, id: InterfaceId) -> dispatch::Result<Option<Joined>> {
        if self.faulted.is_some() {
            return Err(dispatch::Error::PROTOCOL);
        }
        let owner = Self::find(&self.stations, id.wire())?;
        if owner.activation.is_some() || owner.data_drain != DataDrain::Pending {
            return Err(dispatch::Error::PROTOCOL);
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
                return Ok(Some(self.join_completed(Completed {
                    packet: Frame {
                        packet,
                        evidence: Retirement::NeverVisible,
                    },
                    terminal,
                    acked: false,
                })));
            }
        }
        Self::find_mut(&mut self.stations, id.wire())?.data_drain = DataDrain::Drained;
        Ok(None)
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
    pub(crate) fn retire_peer(
        &mut self,
        id: InterfaceId,
        expected: mlme::ConnectionId,
    ) -> dispatch::Result<()> {
        let owner = Self::find_mut(&mut self.stations, id.wire())?;
        if owner.native.current() != Some(expected) {
            return Err(dispatch::Error::STALE);
        }
        if owner.activation.is_some()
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
        Ok(())
    }

    fn check_idle(&self, owner: &StationOwner) -> dispatch::Result<()> {
        if self.statuses.owns_interface(owner.id)
            || self.faulted.is_some()
            || owner.peer.is_some()
            || owner.connection.is_some()
            || owner.native.current().is_some()
            || owner.activation.is_some()
            || owner.links.iter().any(Option::is_some)
            || owner.management.iter().any(Option::is_some)
            || owner.management_tx.occupied()
            || owner.management_effect.is_some()
            || owner.admin_effect.is_some()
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

    /// Join the shared inventory retirement and the original station in
    /// the same serialization. No fallible owner check follows the
    /// inventory mutation; the returned station drops outside Core.
    pub(crate) fn retire_station(
        &mut self,
        registry: &mut Registry<'_, impl ProfileSource>,
        id: InterfaceId,
    ) -> dispatch::Result<KBox<StationOwner>> {
        self.station_idle(id)?;
        let slot = self
            .stations
            .iter_mut()
            .find(|slot| slot.as_ref().is_some_and(|owner| owner.id == id))
            .ok_or(dispatch::Error::STALE)?;
        registry.retire_interface_drained(id)?;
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
        let result = (|| {
            if self.faulted.is_some() {
                return Err(dispatch::Error::BUSY);
            }
            let owner = Self::find(&self.stations, activation.endpoint())?;
            if owner.activation != Some(activation) {
                return Err(dispatch::Error::STALE);
            }
            let protocol = packet
                .ethernet_header()
                .ok_or(dispatch::Error::PROTOCOL)?
                .protocol;
            let route = owner.route(protocol, packet.priority(), None)?;
            Ok((route, owner.resolve(route)?))
        })();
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
