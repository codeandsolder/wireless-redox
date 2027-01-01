// SPDX-License-Identifier: GPL-2.0-only
//! Native Wave7 data publication and terminal ownership.
//!
//! The physical peer/VDEV lock is nested inside the original shared
//! control/RF/scheduler gate. DMA mapping and unmapping never run under
//! the physical peer/ingress lock. WBM callbacks return the original skb
//! with its exact scheduler receipt, not a lookup by reusable firmware ID.

#[path = "wave7_datapath/ap_owner.rs"]
pub(crate) mod ap_owner;
#[path = "wave7_datapath/core_sink.rs"]
pub(crate) mod core_sink;
#[path = "wave7_datapath/group_owner.rs"]
pub(crate) mod group_owner;
#[path = "wave7_datapath/producer.rs"]
pub(crate) mod producer;
#[path = "wave7_datapath/pump.rs"]
pub(crate) mod pump;
#[path = "wave7_datapath/receive.rs"]
pub(crate) mod receive;
#[path = "wave7_datapath/station_owner.rs"]
pub(crate) mod station_owner;
#[path = "wave7_datapath/status.rs"]
pub(crate) mod status;
#[path = "wave7_datapath/terminal.rs"]
pub(crate) mod terminal;
#[path = "wave7_datapath/unicast.rs"]
mod unicast;

use core::{borrow::Borrow, num::NonZeroU16};
use kernel::{prelude::*, sync::Arc};
use wireless_ath12k::{
    ap_control::native,
    cookie_pool::Identity,
    peer::Single,
    tcl::Checksums,
    tx_bank,
    wmi_vdev::{DataFormat, Kind},
};
use wireless_cfg80211::{
    dispatch,
    inventory::{ProfileSource, Registry, capability::Role},
    regulatory::{self as rf, Grant, PolicyProvider},
    runtime::{ap, station},
};
use wireless_ieee80211::{qos::Tid, sequence::SequenceControl};
use wireless_mac80211::{
    runtime::tx::{self as mac, Protection, SequenceAssignment, key::KeyAuthority},
    rx_security::Scope,
    tx_ba::TxDisposition,
    tx_scheduler::{Cancel, Completion, PriorityInput, QosMap, Traffic, Wmm},
};

use super::{
    data_peer, data_vdev, datapath, host_skb::HostSkb, htc, native_station_tx, tx_skb,
    wireless_core,
};

/// Shared upper-worker binding to one exact paired recovery. A stale
/// completion or another member's permit cannot reopen this worker.
struct RecoveryPause {
    setup: wireless_ath12k::htt::umac_recovery::Setup,
    peer: wireless_ath12k::htt::umac_recovery::Setup,
    serial: core::num::NonZeroU64,
    wake: Arc<dyn super::wlfw_group::Kick>,
}

impl RecoveryPause {
    fn new(
        boot: wireless_ath12k::transport::BootIdentity,
        permit: &wireless_ath12k::htt::umac_recovery::StagePermit,
        last: u64,
        wake: &Arc<dyn super::wlfw_group::Kick>,
    ) -> Result<Self> {
        use wireless_ath12k::htt::umac_recovery::Stage;
        if permit.setup().boot() != boot
            || permit.stage() != Stage::PreReset
            || permit.serial().get() <= last
        {
            return Err(EINVAL);
        }
        Ok(Self {
            setup: permit.setup(),
            peer: permit.peer(),
            serial: permit.serial(),
            wake: wake.clone(),
        })
    }

    fn matches(
        &self,
        permit: &wireless_ath12k::htt::umac_recovery::StagePermit,
        wake: &Arc<dyn super::wlfw_group::Kick>,
    ) -> bool {
        permit.stage() == wireless_ath12k::htt::umac_recovery::Stage::PreReset
            && self.setup == permit.setup()
            && self.peer == permit.peer()
            && self.serial == permit.serial()
            && Arc::ptr_eq(&self.wake, wake)
    }

    fn completed(&self, completed: wireless_ath12k::htt::umac_recovery::Completed) -> bool {
        completed.contains(self.setup, self.peer, self.serial)
    }
}

/// Copyable receipt metadata; the skb itself has a single physical owner.
/// The original role identity survives in the erased receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct DataCharge {
    boot: wireless_ath12k::transport::BootIdentity,
    publication: mac::Publication<mac::Source>,
}

impl DataCharge {
    pub(crate) fn new<L: Copy + Into<mac::Source>>(
        boot: wireless_ath12k::transport::BootIdentity,
        publication: mac::Publication<L>,
    ) -> Self {
        Self {
            boot,
            publication: publication.erase(),
        }
    }

    pub(crate) const fn boot(self) -> wireless_ath12k::transport::BootIdentity {
        self.boot
    }
}

#[derive(Debug)]
pub(crate) enum Failure {
    Kernel(Error),
    Shared(dispatch::Error),
    Mac(mac::Error),
    Ownership,
    /// A physical cookie may retain the skb; trigger the actual group fence.
    RecoveryRequired,
}

impl Failure {
    fn requires_recovery(&self) -> bool {
        matches!(self, Self::Ownership | Self::RecoveryRequired)
            || matches!(self, Self::Kernel(error) if *error == EIO)
    }

    pub(crate) fn dispatch(self) -> dispatch::Error {
        match self {
            Self::Kernel(error) => dispatch::Error::platform(error.to_errno()),
            Self::Shared(error) => error,
            Self::Mac(error) => station::mac_error(error),
            Self::Ownership | Self::RecoveryRequired => dispatch::Error::platform(EIO.to_errno()),
        }
    }
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self::Kernel(error)
    }
}
impl From<dispatch::Error> for Failure {
    fn from(error: dispatch::Error) -> Self {
        Self::Shared(error)
    }
}
impl From<mac::Error> for Failure {
    fn from(error: mac::Error) -> Self {
        Self::Mac(error)
    }
}

/// Exactly one selected original scheduler owner, before DMA preparation.
/// A failed prepare does not consume its reservation or skb.
#[must_use = "retain through physical publication or exact scheduler cancellation"]
pub(crate) struct Pending {
    reservation: mac::Reservation<mac::Source>,
    packet: Option<HostSkb>,
}

impl Pending {
    pub(crate) fn new<L: Copy + Into<mac::Source>>(reserved: mac::Reserved<HostSkb, L>) -> Self {
        let (packet, reservation) = reserved.into_parts();
        Self {
            reservation: reservation.erase(),
            packet: Some(packet),
        }
    }

    /// Cancel or requeue only after any physical mapping has been undone.
    /// The caller must retain this slot on rejection.
    pub(crate) fn cancel(
        &mut self,
        radio: &mut wireless_core::Radio<HostSkb>,
        how: Cancel,
        now: u64,
    ) -> core::result::Result<Option<mac::Packet<HostSkb>>, Failure> {
        let packet = self.packet.take().ok_or(Failure::Ownership)?;
        match radio.cancel(self.reservation, packet, how, now) {
            Ok(returned) => Ok(returned),
            Err(error) => {
                self.packet = Some(error.packet);
                Err(error.reason.into())
            }
        }
    }

    pub(crate) const fn reservation(&self) -> mac::Reservation<mac::Source> {
        self.reservation
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum TxMode {
    Ethernet(tx_bank::Packet),
    ClearControl {
        tid: Option<Tid>,
        sequence: SequenceControl,
    },
}

/// Original sequence authority for a raw firmware-directed control frame.
/// The Ethernet encapsulation path alone does not establish that the same
/// firmware also assigns sequence numbers for a host-built MPDU.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum RawSequence {
    /// The physical producer has established sequence assignment for this
    /// exact raw exception, in the same domain as ordinary traffic.
    Device,
    /// The original interface-wide non-QoS/management sequence owner has
    /// supplied this attempt's sequence; never allocate a parallel counter.
    Interface(SequenceControl),
}

/// Exact physical owner corresponding to the shared station link.
pub(crate) struct StationLink<'a, K> {
    pub(crate) shared: station::TxLink<'a, K>,
    pub(crate) vdev: data_vdev::Binding,
    pub(crate) peer: &'a data_peer::Owner,
    pub(crate) raw_sequence: Option<RawSequence>,
}

impl<K: KeyAuthority> StationLink<'_, K> {
    fn identity(&self, route: mac::Route) -> core::result::Result<Single, Failure> {
        let peer = self.peer.tx_identity(self.vdev)?;
        if self.vdev.role() != Role::Station
            || self.vdev.link() != self.shared.binding.link()
            || peer.station().generation() != self.shared.peer.lifetime()
            || route.link().is_some()
            || route.owner() != self.shared.peer.owner()
        {
            return Err(dispatch::Error::STALE.into());
        }
        Ok(peer)
    }

    #[inline(never)]
    fn prepare<I: ProfileSource, R: PolicyProvider>(
        &self,
        authorities: &mut Authorities<'_, '_, '_, I, R>,
        reservation: mac::Reservation,
    ) -> core::result::Result<Publication, Failure> {
        Ok(Publication::Station(
            authorities.gate().prepare(&self.shared, reservation)?,
        ))
    }
}

/// Actual AP association and physical peer, sharing the same scheduler
/// and physical submission path as station traffic.
pub(crate) struct ApLink<'a, K, C, T> {
    pub(crate) shared: mac::ap::Link<
        'a,
        K,
        C,
        T,
        wireless_core::Arena<Option<core::num::NonZeroU64>>,
        wireless_core::Arena<Option<wireless_mac80211::ap::lifecycle::ApLink<C, T>>>,
    >,
    pub(crate) binding: ap::Binding,
    pub(crate) vdev: data_vdev::Binding,
    pub(crate) peer: &'a data_peer::Owner,
}

impl<K: KeyAuthority, C: Borrow<Grant>, T> ApLink<'_, K, C, T> {
    /// Classify both netdev and netlink packets against the same live port
    /// and queue owner before taking any packet or notification credit.
    pub(crate) fn select(
        &self,
        queues: &unicast::Queues<mac::ApSource>,
        (protocol, no_encrypt): (u16, bool),
        priority: PriorityInput,
        wmm: Wmm,
        qos_map: Option<QosMap<'_>>,
    ) -> dispatch::Result<mac::Route<mac::ApSource>> {
        let peer = self.shared.peer;
        let control = protocol == peer.policy().ethertype;
        let clear = if control {
            protocol == 0x888e
                && self
                    .shared
                    .port
                    .transmit(
                        peer.association(),
                        protocol,
                        no_encrypt,
                        peer.keys(),
                        peer.selected_key(),
                    )
                    .map_err(station::mac_error)?
                    == Protection::Clear
        } else {
            false
        };
        let route = queues
            .select(control, priority, native::tx_wmm(wmm, clear), qos_map)
            .map_err(station::mac_error)?;
        if !native::tx_class(route.traffic(), clear) {
            return Err(dispatch::Error::UNSUPPORTED);
        }
        Ok(route)
    }

    fn identity(&self, route: mac::Route<mac::ApSource>) -> core::result::Result<Single, Failure> {
        let peer = self.peer.tx_identity(self.vdev)?;
        let source = route.source();
        if self.vdev.role() != Role::Ap
            || self.vdev.link() != self.binding.inventory()
            || self.binding.native() != self.shared.identity
            || source.association != self.shared.peer.association()
            || source.link != self.shared.identity
            || self.vdev.activation().interface().wire() != source.link.interface()
            || peer.station().generation() != self.shared.peer.lifetime()
            || route.link().is_some()
            || route.owner() != self.shared.peer.owner()
        {
            return Err(dispatch::Error::STALE.into());
        }
        Ok(peer)
    }

    #[inline(never)]
    fn prepare<I: ProfileSource, R: PolicyProvider>(
        &self,
        authorities: &mut Authorities<'_, '_, '_, I, R>,
        reservation: mac::Reservation<mac::ApSource>,
    ) -> core::result::Result<Publication, Failure> {
        let grant = self.grant(authorities)?;
        let traffic = reservation.route().traffic();
        if native::tx_class(traffic, true) {
            authorities
                .radio
                .assign_ap_sequences(&self.shared, reservation, NonZeroU16::MIN)
                .map_err(station::mac_error)?;
        } else if !native::tx_class(traffic, false) {
            return Err(dispatch::Error::UNSUPPORTED.into());
        }
        let mac = authorities
            .radio
            .prepare_ap(&self.shared, reservation)
            .map_err(station::mac_error)?;
        Ok(Publication::Ap {
            binding: self.binding,
            grant,
            mac,
        })
    }

    fn grant<I: ProfileSource, R: PolicyProvider>(
        &self,
        authorities: &mut Authorities<'_, '_, '_, I, R>,
    ) -> core::result::Result<Grant, Failure> {
        self.vdev.validate(authorities.registry)?;
        let link = self
            .shared
            .ap
            .link(self.shared.identity)
            .map_err(|_| dispatch::Error::STALE)?;
        Ok(*self.binding.validate(
            authorities.registry,
            authorities.rf,
            link,
            authorities.clock.0,
        )?)
    }
}

/// AP interface-owned group traffic uses the actual self peer and
/// original local GTK table, never an associated unicast peer.
pub(crate) struct GroupLink<'a, C, T> {
    pub(crate) shared:
        mac::group::Link<'a, wireless_mac80211::rx_security::Keys<super::crypto::Key>, C, T>,
    pub(crate) binding: ap::Binding,
    pub(crate) vdev: data_vdev::Binding,
    pub(crate) peer: &'a data_peer::Owner,
}

impl<C: Borrow<Grant>, T> GroupLink<'_, C, T> {
    fn identity(
        &self,
        route: mac::Route<mac::GroupSource>,
    ) -> core::result::Result<Single, Failure> {
        let peer = self.peer.group_tx_identity(self.vdev)?;
        let source = self.shared.group.source();
        if self.vdev.role() != Role::Ap
            || self.vdev.link() != self.binding.inventory()
            || self.binding.native() != self.shared.ap.identity()
            || self.shared.group.route() != Some(route)
            || source.link != self.binding.native()
            || source.peer != peer.station().generation()
            || source.key_link != peer.link().generation()
            || route.link().is_some()
        {
            return Err(dispatch::Error::STALE.into());
        }
        Ok(peer)
    }

    #[inline(never)]
    fn prepare<I: ProfileSource, R: PolicyProvider>(
        &self,
        authorities: &mut Authorities<'_, '_, '_, I, R>,
        reservation: mac::Reservation<mac::GroupSource>,
    ) -> core::result::Result<Publication, Failure> {
        let grant = self.grant(authorities)?;
        let mac = authorities
            .radio
            .prepare_group(&self.shared, reservation)
            .map_err(station::mac_error)?;
        Ok(Publication::Group {
            binding: self.binding,
            grant,
            mac,
        })
    }

    fn grant<I: ProfileSource, R: PolicyProvider>(
        &self,
        authorities: &mut Authorities<'_, '_, '_, I, R>,
    ) -> core::result::Result<Grant, Failure> {
        self.vdev.validate(authorities.registry)?;
        Ok(*self.binding.validate(
            authorities.registry,
            authorities.rf,
            self.shared.ap,
            authorities.clock.0,
        )?)
    }

    fn metadata(
        &self,
        publication: mac::Publication<mac::Source>,
    ) -> core::result::Result<TxMode, Failure> {
        let keys = self.shared.keys;
        if keys.software_tx() || !keys.available() || keys.receive_only() {
            return Err(dispatch::Error::PERMISSION.into());
        }
        // Ethernet encapsulation has no per-packet GTK index. The pinned
        // original programs the self peer's multicast key through WMI.
        // Do not guess firmware selection while multiple GTKs are installed.
        let mut live = (0..4).filter_map(|index| keys.epoch(index));
        let first = live.next();
        match publication.protection() {
            Protection::Clear if first.is_none() => (),
            Protection::Hardware(epoch) if first == Some(epoch) && live.next().is_none() => (),
            _ => return Err(dispatch::Error::UNSUPPORTED.into()),
        }
        if publication.route().traffic() != Traffic::NonQos
            || publication.sequence() != SequenceAssignment::Other
            || publication.aggregation() != TxDisposition::Legacy
        {
            return Err(dispatch::Error::UNSUPPORTED.into());
        }
        Ok(TxMode::Ethernet(tx_bank::Packet {
            tid: 0,
            checksums: Checksums::default(),
            raw_encryption: None,
        }))
    }
}

/// A selected original peer may belong to either role. No conversion to
/// a synthetic station connection, second scheduler, or physical FIFO.
pub(crate) enum Link<'a, S, A, C, T> {
    Station(StationLink<'a, S>),
    Ap(ApLink<'a, A, C, T>),
    Group(GroupLink<'a, C, T>),
}

enum Publication {
    Station(station::Publication),
    Ap {
        binding: ap::Binding,
        grant: Grant,
        mac: mac::Publication<mac::ApSource>,
    },
    Group {
        binding: ap::Binding,
        grant: Grant,
        mac: mac::Publication<mac::GroupSource>,
    },
}

impl Publication {
    fn mac(&self) -> mac::Publication<mac::Source> {
        match self {
            Self::Station(publication) => publication.mac().erase(),
            Self::Ap { mac, .. } => mac.erase(),
            Self::Group { mac, .. } => mac.erase(),
        }
    }
}

impl<S: KeyAuthority, A: KeyAuthority, C: Borrow<Grant>, T> Link<'_, S, A, C, T> {
    fn vdev(&self) -> data_vdev::Binding {
        match self {
            Self::Station(link) => link.vdev,
            Self::Ap(link) => link.vdev,
            Self::Group(link) => link.vdev,
        }
    }

    fn kind(&self) -> Kind {
        match self {
            Self::Station(_) => Kind::Station,
            Self::Ap(_) | Self::Group(_) => Kind::Ap,
        }
    }

    fn identity(&self, route: mac::Route<mac::Source>) -> core::result::Result<Single, Failure> {
        match self {
            Self::Station(link) => link.identity(route.station()?),
            Self::Ap(link) => link.identity(route.ap()?),
            Self::Group(link) => link.identity(route.group()?),
        }
    }

    fn metadata(
        &self,
        publication: mac::Publication<mac::Source>,
    ) -> core::result::Result<TxMode, Failure> {
        match self {
            Self::Station(link) => tx_mode(
                link.shared.peer.keys(),
                link.shared.peer.lifetime(),
                link.shared.peer.policy().ethertype,
                link.raw_sequence,
                publication,
            ),
            Self::Ap(link) => {
                let peer = link.shared.peer;
                let protocol = peer.policy().ethertype;
                let clear = clear_eapol(protocol, publication);
                if !native::tx_class(publication.route().traffic(), clear) {
                    return Err(dispatch::Error::UNSUPPORTED.into());
                }
                tx_mode(peer.keys(), peer.lifetime(), protocol, None, publication)
            }
            Self::Group(link) => link.metadata(publication),
        }
    }

    pub(crate) fn reserve<I: ProfileSource, R: PolicyProvider>(
        &self,
        authorities: &mut Authorities<'_, '_, '_, I, R>,
        queue: wireless_mac80211::tx_scheduler::QueueId,
        estimate: fn(&HostSkb) -> u32,
    ) -> core::result::Result<Pending, Failure> {
        match self {
            Self::Station(link) => {
                self.identity(authorities.radio.selected_route(queue)?)?;
                let mut reserved = None;
                let _ = authorities
                    .gate()
                    .reserve(&link.shared, queue, estimate, &mut reserved)?;
                Ok(Pending::new(reserved.ok_or(Failure::Ownership)?))
            }
            Self::Ap(link) => {
                self.identity(authorities.radio.selected_route(queue)?)?;
                link.grant(authorities)?;
                Ok(Pending::new(
                    authorities
                        .radio
                        .reserve_ap(&link.shared, queue, estimate)
                        .map_err(station::mac_error)?,
                ))
            }
            Self::Group(link) => {
                self.identity(authorities.radio.selected_route(queue)?)?;
                link.grant(authorities)?;
                Ok(Pending::new(
                    authorities
                        .radio
                        .reserve_group(&link.shared, queue, estimate)
                        .map_err(station::mac_error)?,
                ))
            }
        }
    }

    #[inline(never)]
    fn prepare<I: ProfileSource, R: PolicyProvider>(
        &self,
        authorities: &mut Authorities<'_, '_, '_, I, R>,
        reservation: mac::Reservation<mac::Source>,
    ) -> core::result::Result<Publication, Failure> {
        match self {
            Self::Station(link) => link.prepare(authorities, reservation.station()?),
            Self::Ap(link) => link.prepare(authorities, reservation.ap()?),
            Self::Group(link) => link.prepare(authorities, reservation.group()?),
        }
    }

    #[inline(never)]
    fn arm<I: ProfileSource, R: PolicyProvider>(
        &self,
        authorities: &mut Authorities<'_, '_, '_, I, R>,
        publication: &Publication,
    ) -> core::result::Result<(), Failure> {
        match (self, publication) {
            (Self::Station(link), Publication::Station(publication)) => {
                authorities.gate().arm_batch(
                    core::slice::from_ref(publication),
                    |item| item,
                    |_| Ok((link.shared.peer, link.shared.station)),
                )?;
            }
            (
                Self::Ap(link),
                Publication::Ap {
                    binding,
                    grant,
                    mac,
                },
            ) => {
                if link.binding != *binding || !link.grant(authorities)?.extends(grant) {
                    return Err(dispatch::Error::STALE.into());
                }
                authorities
                    .radio
                    .arm_ap_batch(core::slice::from_ref(mac), |item| item, |_| Ok(link.shared))
                    .map_err(station::mac_error)?;
            }
            (
                Self::Group(link),
                Publication::Group {
                    binding,
                    grant,
                    mac,
                },
            ) => {
                if link.binding != *binding || !link.grant(authorities)?.extends(grant) {
                    return Err(dispatch::Error::STALE.into());
                }
                authorities
                    .radio
                    .arm_group(&link.shared, mac)
                    .map_err(station::mac_error)?;
            }
            _ => return Err(dispatch::Error::STALE.into()),
        }
        Ok(())
    }
}

fn clear_eapol(protocol: u16, mac: mac::Publication<mac::Source>) -> bool {
    mac.protection() == Protection::Clear && mac.route().control() && protocol == 0x888e
}

/// Ethernet offload uses the original hardware key and sequence owner.
/// Both roles use the same firmware-directed clear-control exception.
fn tx_mode<K: KeyAuthority>(
    keys: &K,
    peer: core::num::NonZeroU64,
    protocol: u16,
    raw_sequence: Option<RawSequence>,
    mac: mac::Publication<mac::Source>,
) -> core::result::Result<TxMode, Failure> {
    if keys.scope() != (Scope::Pairwise { peer })
        || !keys.available()
        || keys.software_tx()
        || keys.receive_only()
    {
        return Err(dispatch::Error::PERMISSION.into());
    }
    if !matches!(
        mac.aggregation(),
        TxDisposition::Legacy | TxDisposition::Firmware
    ) {
        return Err(dispatch::Error::UNSUPPORTED.into());
    }
    let mut live = (0..4).filter_map(|index| keys.epoch(index));
    let first = live.next();
    // Clear PAE must bypass the installed Ethernet encryption policy
    // using the pinned firmware-directed native-WiFi exception. A
    // normal data packet can never select this exception.
    if clear_eapol(protocol, mac) {
        let (tid, sequence) = match (mac.route().traffic(), mac.sequence()) {
            (Traffic::ControlPort(Some(tid)), SequenceAssignment::Device) => {
                if raw_sequence != Some(RawSequence::Device) {
                    return Err(dispatch::Error::UNSUPPORTED.into());
                }
                (Some(tid), SequenceControl::from_wire([0; 2]))
            }
            (Traffic::ControlPort(Some(tid)), SequenceAssignment::Host(range))
                if range.count().get() == 1 =>
            {
                let first = range.at(0).ok_or(Failure::Ownership)?;
                (
                    Some(tid),
                    SequenceControl::new(first, 0).ok_or(Failure::Ownership)?,
                )
            }
            (Traffic::ControlPort(None), SequenceAssignment::Other) => {
                let sequence = match raw_sequence {
                    Some(RawSequence::Interface(sequence)) => sequence,
                    Some(RawSequence::Device) => SequenceControl::from_wire([0; 2]),
                    None => return Err(dispatch::Error::UNSUPPORTED.into()),
                };
                (None, sequence)
            }
            _ => return Err(dispatch::Error::UNSUPPORTED.into()),
        };
        return Ok(TxMode::ClearControl { tid, sequence });
    }
    match mac.protection() {
        Protection::Clear if first.is_none() => (),
        Protection::Hardware(epoch) if first == Some(epoch) && live.next().is_none() => (),
        _ => return Err(dispatch::Error::UNSUPPORTED.into()),
    }
    let tid = match (mac.route().traffic(), mac.sequence()) {
        (Traffic::Data(tid) | Traffic::ControlPort(Some(tid)), SequenceAssignment::Device) => {
            tid.get()
        }
        (Traffic::NonQos | Traffic::ControlPort(None), SequenceAssignment::Other) => 0,
        _ => return Err(dispatch::Error::UNSUPPORTED.into()),
    };
    Ok(TxMode::Ethernet(tx_bank::Packet {
        tid,
        checksums: Checksums::default(),
        raw_encryption: None,
    }))
}

/// Scope the original common gate through the actual TCL doorbell. The
/// containing frontend must keep its control lock held for this borrow.
pub(crate) struct Authorities<'a, 'i, 'r, I, R> {
    pub(crate) registry: &'a Registry<'i, I>,
    pub(crate) rf: &'a mut rf::Owner<'r, R>,
    pub(crate) radio: &'a mut wireless_core::Radio<HostSkb>,
    pub(crate) clock: (u64, u64),
}

impl<'i, 'r, I: ProfileSource, R: PolicyProvider> Authorities<'_, 'i, 'r, I, R> {
    fn gate(&mut self) -> native_station_tx::Gate<'_, 'i, 'r, I, R> {
        station::Gate::new(self.registry, self.rf, self.radio, self.clock)
    }
}

/// Qualification survives DMA staging and revalidation without recomputing
/// identity from a reused firmware peer or descriptor index.
struct Plan {
    reservation: mac::Reservation<mac::Source>,
    vdev: data_vdev::Binding,
    peer: Single,
    route: tx_bank::Route,
    metadata: TxMode,
}

/// Reusable DMA staging storage. Allocate this once with the physical
/// producer, not on the per-packet kernel stack.
#[must_use = "publish or return the original mapped owner and receipt"]
pub(crate) struct Staged<P: htc::Protocol> {
    physical: Arc<datapath::RadioOf<P>>,
    publication: Option<Publication>,
    plan: Option<Plan>,
    packet: Option<tx_skb::Prepared<P::Metadata>>,
    returned: Option<HostSkb>,
    armed: bool,
    visible: bool,
}

impl<P: htc::Protocol> Staged<P>
where
    P::Metadata: From<DataCharge>,
{
    pub(crate) fn new(physical: Arc<datapath::RadioOf<P>>) -> Result<KBox<Self>> {
        KBox::new_uninit(GFP_KERNEL)?.write_init(try_init!(Self {
            physical,
            publication: None,
            plan: None,
            packet: None,
            returned: None,
            armed: false,
            visible: false,
        }))
    }

    pub(crate) fn idle(&self) -> bool {
        self.publication.is_none()
            && self.plan.is_none()
            && self.packet.is_none()
            && self.returned.is_none()
            && !self.armed
            && !self.visible
    }

    /// Plan only under the shared control gate. No DMA ownership changes.
    #[inline(never)]
    pub(crate) fn plan<
        I: ProfileSource,
        R: PolicyProvider,
        S: KeyAuthority,
        A: KeyAuthority,
        C: Borrow<Grant>,
        T,
    >(
        &mut self,
        controller: &htc::Controller<P>,
        authorities: &mut Authorities<'_, '_, '_, I, R>,
        link: &Link<'_, S, A, C, T>,
        pending: &Pending,
    ) -> core::result::Result<(), Failure> {
        if !self.idle() {
            return Err(Failure::Ownership);
        }
        self.publication = Some(link.prepare(authorities, pending.reservation)?);
        if let Err(error) = self.qualify(controller, link, pending.reservation) {
            self.publication = None;
            return Err(error);
        }
        Ok(())
    }

    /// Map outside the shared gate, retaining the original admission lease.
    pub(crate) fn stage(
        &mut self,
        slot: &mut Option<Pending>,
    ) -> core::result::Result<(), Failure> {
        let pending = slot.as_mut().ok_or(Failure::Ownership)?;
        let plan = self.plan.as_ref().ok_or(Failure::Ownership)?;
        if pending.reservation != plan.reservation
            || self.packet.is_some()
            || self.armed
            || self.visible
            || self.returned.is_some()
        {
            return Err(Failure::Ownership);
        }
        match Self::map(
            &self.physical,
            pending,
            self.publication.as_ref().ok_or(Failure::Ownership)?.mac(),
            plan.route,
            plan.metadata,
        ) {
            Ok(packet) => {
                self.packet = Some(packet);
                *slot = None;
                Ok(())
            }
            Err(error) => {
                self.plan = None;
                self.publication = None;
                Err(error.into())
            }
        }
    }

    pub(crate) fn route(&self) -> core::result::Result<mac::Route<mac::Source>, Failure> {
        Ok(self
            .plan
            .as_ref()
            .ok_or(Failure::Ownership)?
            .reservation
            .route())
    }

    pub(crate) fn cancel_plan(&mut self, pending: &Pending) -> core::result::Result<(), Failure> {
        if self.packet.is_some()
            || self.armed
            || self.visible
            || self.returned.is_some()
            || self
                .plan
                .as_ref()
                .is_some_and(|p| p.reservation != pending.reservation)
        {
            return Err(Failure::Ownership);
        }
        self.plan = None;
        self.publication = None;
        Ok(())
    }

    /// Unmap only a private owner, outside Core; retain the CPU owner until
    /// the exact shared armed receipt can be rolled back.
    pub(crate) fn unmap_private(&mut self) -> core::result::Result<(), Failure> {
        if self.visible {
            return Err(Failure::RecoveryRequired);
        }
        if let Some(packet) = self.packet.as_ref() {
            if !packet.is_private() || self.returned.is_some() {
                return Err(Failure::Ownership);
            }
            let (skb, _) = self
                .packet
                .take()
                .ok_or(Failure::Ownership)?
                .cancel()
                .ok_or(Failure::Ownership)?;
            self.returned = Some(skb);
        }
        Ok(())
    }

    #[inline(never)]
    fn qualify<S: KeyAuthority, A: KeyAuthority, C: Borrow<Grant>, T>(
        &mut self,
        controller: &htc::Controller<P>,
        link: &Link<'_, S, A, C, T>,
        reservation: mac::Reservation<mac::Source>,
    ) -> core::result::Result<(), Failure> {
        let publication = self.publication.as_ref().ok_or(Failure::Ownership)?.mac();
        let peer = link.identity(publication.route())?;
        let metadata = link.metadata(publication)?;
        let route = controller.tx_route(link.vdev().target(), peer.link())?;
        let config = route.config();
        if config.kind() != link.kind()
            || config.format() != DataFormat::Ethernet
            || config.address() != link.vdev().address()
            || self.physical.boot() != config.target().radio.boot
        {
            return Err(dispatch::Error::STALE.into());
        }
        self.plan = Some(Plan {
            reservation,
            vdev: link.vdev(),
            peer,
            route,
            metadata,
        });
        Ok(())
    }

    #[inline(never)]
    fn map(
        physical: &datapath::RadioOf<P>,
        pending: &mut Pending,
        publication: mac::Publication<mac::Source>,
        route: tx_bank::Route,
        metadata: TxMode,
    ) -> Result<tx_skb::Prepared<P::Metadata>> {
        let context = DataCharge::new(physical.boot(), publication).into();
        match metadata {
            TxMode::Ethernet(metadata) => {
                physical.prepare(&mut pending.packet, context, route, metadata, None)
            }
            TxMode::ClearControl { tid, sequence } => {
                physical.prepare_clear_control(&mut pending.packet, context, route, tid, sequence)
            }
        }
    }

    /// Atomically revalidate shared and physical authority and publish
    /// one original skb. The nonfallible callback runs before the doorbell
    /// under the cookie lock and records possible visibility only.
    ///
    /// On any error, call return_unpublished. If it rejects, retain this
    /// owner and trigger the actual group recovery path. Never retry a
    /// potentially visible descriptor or roll back its shared credit.
    pub(crate) fn publish<
        I: ProfileSource,
        R: PolicyProvider,
        S: KeyAuthority,
        A: KeyAuthority,
        C: Borrow<Grant>,
        T,
    >(
        &mut self,
        controller: &htc::Controller<P>,
        authorities: &mut Authorities<'_, '_, '_, I, R>,
        link: &Link<'_, S, A, C, T>,
        rings: &[u8],
    ) -> core::result::Result<Identity, Failure> {
        if rings.is_empty() {
            return Err(EINVAL.into());
        }
        if self.armed || self.visible || self.returned.is_some() {
            return Err(Failure::Ownership);
        }
        let packet = self.packet.as_mut().ok_or(Failure::Ownership)?;
        let plan = self.plan.as_ref().ok_or(Failure::Ownership)?;
        let publication = self.publication.as_ref().ok_or(Failure::Ownership)?;
        if link.vdev() != plan.vdev || link.identity(publication.mac().route())? != plan.peer {
            return Err(dispatch::Error::STALE.into());
        }
        // First validate the exact live shared publication. A changed
        // key/aggregation epoch is a fresh-plan request, not a lost route.
        // The metadata comparison remains private; rollback this arm on
        // any failure before attempting the physical producer.
        link.arm(authorities, publication)?;
        self.armed = true;
        if link.metadata(publication.mac())? != plan.metadata {
            return Err(dispatch::Error::STALE.into());
        }
        let result = controller.with_tx_route(packet.route(), |_| {
            for &ring in rings {
                match self
                    .physical
                    .submit(ring, packet, |_, _| self.visible = true)
                {
                    Err(error) if error == EBUSY && packet.is_private() && !self.visible => (),
                    result => return result,
                }
            }
            Err(EBUSY)
        });
        if !packet.is_private() {
            // The original owner moved into the physical pool. This includes
            // an error during rollback: do not free a potentially published
            // owner or leave an empty Activity obstructing the fence.
            self.packet = None;
            self.plan = None;
            self.publication = None;
            self.armed = false;
            let visible = core::mem::take(&mut self.visible);
            return match result {
                Ok(identity) if visible => Ok(identity),
                _ => Err(Failure::RecoveryRequired),
            };
        }
        if self.visible || result.is_ok() {
            return Err(Failure::Ownership);
        }
        Err(result.err().ok_or(Failure::Ownership)?.into())
    }

    /// Unmap only a definitely private skb, then undo the exact armed
    /// attempt (if any) and return the original reservation for retry/drop.
    /// On failure the slot and receipt remain retained; the caller must
    /// fence and drain rather than fabricate terminal status.
    pub(crate) fn return_unpublished(
        &mut self,
        radio: &mut wireless_core::Radio<HostSkb>,
        output: &mut Option<Pending>,
    ) -> core::result::Result<(), Failure> {
        if output.is_some() || self.visible {
            return Err(Failure::Ownership);
        }
        let plan = self.plan.as_ref().ok_or(Failure::Ownership)?;
        let publication = self.publication.as_ref().ok_or(Failure::Ownership)?;
        if self.packet.is_some() || self.returned.is_none() {
            return Err(Failure::Ownership);
        }
        if self.armed {
            radio.rollback_unpublished(publication.mac())?;
            self.armed = false;
        }
        *output = Some(Pending {
            reservation: plan.reservation,
            packet: self.returned.take(),
        });
        self.plan = None;
        self.publication = None;
        Ok(())
    }
}

/// Original physical terminal owner with shared accounting still pending.
/// The caller keeps this object until the receipt joins successfully.
#[must_use = "join the original terminal skb and scheduler receipt"]
pub(crate) struct Terminal<M> {
    packet: Option<tx_skb::Completed<M>>,
    station: DataCharge,
}

impl<M: Copy> Terminal<M> {
    /// Retain the actual original metadata allocation even when projecting
    /// the station variant from a common AP/STA metadata enum.
    pub(crate) fn from_completed(
        completed: tx_skb::Completed<M>,
        station: impl FnOnce(M) -> Option<DataCharge>,
    ) -> core::result::Result<Self, tx_skb::Completed<M>> {
        let Some(station) = station(completed.charge().context) else {
            return Err(completed);
        };
        Ok(Self {
            packet: Some(completed),
            station,
        })
    }

    /// Return the original owner when the shared join has not committed.
    pub(crate) fn into_unjoined(self) -> Option<tx_skb::Completed<M>> {
        self.packet
    }

    /// WBM carries an ACK and rate/timestamp metadata, not measured per-skb
    /// airtime. Discharge AQL without inventing a duration from those fields.
    /// The caller still owns the original skb and any requested TX status.
    pub(crate) fn join(
        &mut self,
        radio: &mut wireless_core::Radio<HostSkb>,
        statuses: &status::Queue,
        now: u64,
    ) -> core::result::Result<status::Joined, Failure> {
        let packet = self.packet.as_ref().ok_or(Failure::Ownership)?;
        let publication = self.station.publication;
        statuses.awaiting(publication.route(), publication.status_cookie())?;
        let terminal = if packet.fenced() {
            radio.discard_after_fence(publication)?
        } else {
            radio.complete(publication, Completion::Unmeasured, now)?
        };
        let packet = self.packet.take().ok_or(Failure::Ownership)?;
        let legacy_bitrate = packet
            .status()
            .and_then(wireless_ath12k::wbm::Completion::legacy_ack_bitrate);
        let (packet, _, acknowledged, _) = packet.into_parts();
        Ok((
            packet,
            terminal,
            status::TxOutcome {
                acked: acknowledged,
                legacy_bitrate,
            },
        ))
    }
}
