// SPDX-License-Identifier: GPL-2.0-only
//! Native Wave7 data publication and terminal ownership.
//!
//! The physical peer/VDEV lock is nested inside the original shared
//! control/RF/scheduler gate. DMA mapping and unmapping never run under
//! the physical peer/ingress lock. WBM callbacks return the original skb
//! with its exact scheduler receipt, not a lookup by reusable firmware ID.

#[path = "wave7_datapath/core_sink.rs"]
pub(crate) mod core_sink;
#[path = "wave7_datapath/producer.rs"]
pub(crate) mod producer;
#[path = "wave7_datapath/pump.rs"]
pub(crate) mod pump;
#[path = "wave7_datapath/receive.rs"]
pub(crate) mod receive;
#[path = "wave7_datapath/status.rs"]
pub(crate) mod status;
#[path = "wave7_datapath/terminal.rs"]
pub(crate) mod terminal;

use kernel::{prelude::*, sync::Arc};
use wireless_ath12k::{
    cookie_pool::Identity,
    peer::Single,
    tcl::Checksums,
    tx_bank,
    wmi_vdev::{DataFormat, Kind},
};
use wireless_cfg80211::{
    dispatch,
    inventory::{ProfileSource, Registry, capability::Role},
    regulatory::{self as rf, PolicyProvider},
    runtime::station,
};
use wireless_ieee80211::{qos::Tid, sequence::SequenceControl};
use wireless_mac80211::{
    runtime::tx::{self as mac, Protection, SequenceAssignment},
    rx_security::{Keys, Scope},
    tx_ba::TxDisposition,
    tx_scheduler::{Cancel, Completion, Traffic},
};

use super::{
    data_peer, data_vdev, datapath, host_skb::HostSkb, htc, native_station_tx, tx_skb,
    wireless_core,
};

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
    reservation: mac::Reservation,
    packet: Option<HostSkb>,
}

impl Pending {
    pub(crate) fn new(reserved: mac::Reserved<HostSkb>) -> Self {
        let (packet, reservation) = reserved.into_parts();
        Self {
            reservation,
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

    pub(crate) const fn reservation(&self) -> mac::Reservation {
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
    pub(crate) shared: station::TxLink<'a, Keys<K>>,
    pub(crate) vdev: data_vdev::Binding,
    pub(crate) peer: &'a data_peer::Owner,
    pub(crate) raw_sequence: Option<RawSequence>,
}

impl<K> StationLink<'_, K> {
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

    /// Ethernet offload chooses the peer's hardware key and sequence
    /// domain, not an arbitrary per-packet software cipher or host SN.
    /// A clear control frame in an already-keyed peer needs the distinct
    /// native-WiFi/firmware encapsulation exception, not an Ethernet bank.
    fn metadata(&self, mac: mac::Publication) -> core::result::Result<TxMode, Failure> {
        let keys = self.shared.peer.keys();
        if keys.scope()
            != (Scope::Pairwise {
                peer: self.shared.peer.lifetime(),
            })
            || !keys.stable()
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
        if mac.protection() == Protection::Clear
            && mac.route().control()
            && self.shared.peer.policy().ethertype == 0x888e
        {
            let (tid, sequence) = match (mac.route().traffic(), mac.sequence()) {
                (Traffic::ControlPort(Some(tid)), SequenceAssignment::Device) => {
                    if self.raw_sequence != Some(RawSequence::Device) {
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
                    let sequence = match self.raw_sequence {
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
    #[inline(never)]
    fn prepare<K>(
        &mut self,
        link: &station::TxLink<'_, Keys<K>>,
        reservation: mac::Reservation,
    ) -> core::result::Result<station::Publication, dispatch::Error> {
        self.gate().prepare(link, reservation)
    }
}

/// Qualification survives DMA staging and revalidation without recomputing
/// identity from a reused firmware peer or descriptor index.
struct Plan {
    reservation: mac::Reservation,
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
    publication: Option<station::Publication>,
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
    pub(crate) fn plan<I: ProfileSource, R: PolicyProvider, K>(
        &mut self,
        controller: &htc::Controller<P>,
        authorities: &mut Authorities<'_, '_, '_, I, R>,
        link: &StationLink<'_, K>,
        pending: &Pending,
    ) -> core::result::Result<(), Failure> {
        if !self.idle() {
            return Err(Failure::Ownership);
        }
        self.prepare_shared(authorities, link, pending.reservation)?;
        if let Err(error) = self.qualify(controller, link, pending.reservation) {
            self.publication = None;
            return Err(error);
        }
        Ok(())
    }

    /// Map outside the shared gate, retaining the original admission lease.
    pub(crate) fn stage(&mut self, slot: &mut Option<Pending>) -> core::result::Result<(), Failure> {
        let pending = slot.as_mut().ok_or(Failure::Ownership)?;
        let plan = self.plan.as_ref().ok_or(Failure::Ownership)?;
        if pending.reservation != plan.reservation || self.packet.is_some()
            || self.armed || self.visible || self.returned.is_some() {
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

    pub(crate) fn route(&self) -> core::result::Result<mac::Route, Failure> {
        Ok(self.plan.as_ref().ok_or(Failure::Ownership)?.reservation.route())
    }

    pub(crate) fn cancel_plan(&mut self, pending: &Pending) -> core::result::Result<(), Failure> {
        if self.packet.is_some() || self.armed || self.visible || self.returned.is_some()
            || self.plan.as_ref().is_some_and(|p| p.reservation != pending.reservation) {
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
            let (skb, _) = self.packet.take().ok_or(Failure::Ownership)?
                .cancel().ok_or(Failure::Ownership)?;
            self.returned = Some(skb);
        }
        Ok(())
    }

    #[inline(never)]
    fn prepare_shared<I: ProfileSource, R: PolicyProvider, K>(
        &mut self,
        authorities: &mut Authorities<'_, '_, '_, I, R>,
        link: &StationLink<'_, K>,
        reservation: mac::Reservation,
    ) -> core::result::Result<(), Failure> {
        self.publication = Some(authorities.prepare(&link.shared, reservation)?);
        Ok(())
    }

    #[inline(never)]
    fn qualify<K>(
        &mut self,
        controller: &htc::Controller<P>,
        link: &StationLink<'_, K>,
        reservation: mac::Reservation,
    ) -> core::result::Result<(), Failure> {
        let publication = self.publication.as_ref().ok_or(Failure::Ownership)?.mac();
        let peer = link.identity(publication.route())?;
        let metadata = link.metadata(publication)?;
        let route = controller.tx_route(link.vdev.target(), peer.link())?;
        let config = route.config();
        if config.kind() != Kind::Station
            || config.format() != DataFormat::Ethernet
            || config.address() != link.vdev.address()
            || self.physical.boot() != config.target().radio.boot
        {
            return Err(dispatch::Error::STALE.into());
        }
        self.plan = Some(Plan {
            reservation,
            vdev: link.vdev,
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
        publication: mac::Publication,
        route: tx_bank::Route,
        metadata: TxMode,
    ) -> Result<tx_skb::Prepared<P::Metadata>> {
        let context = DataCharge::new(physical.boot(), publication).into();
        match metadata {
            TxMode::Ethernet(metadata) => {
                physical.prepare(&mut pending.packet, context, route, metadata)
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
    pub(crate) fn publish<I: ProfileSource, R: PolicyProvider, K>(
        &mut self,
        controller: &htc::Controller<P>,
        authorities: &mut Authorities<'_, '_, '_, I, R>,
        link: &StationLink<'_, K>,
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
        if link.vdev != plan.vdev || link.identity(publication.route())? != plan.peer {
            return Err(dispatch::Error::STALE.into());
        }
        if link.metadata(publication.mac())? != plan.metadata {
            return Err(dispatch::Error::STALE.into());
        }
        authorities.gate().arm_batch(
            core::slice::from_ref(publication),
            |item| item,
            |_| Ok((link.shared.peer, link.shared.station)),
        )?;
        self.armed = true;
        let result = controller.with_tx_route(packet.route(), || {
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
    ) -> core::result::Result<(HostSkb, mac::Terminal, bool), Failure> {
        let packet = self.packet.as_ref().ok_or(Failure::Ownership)?;
        let publication = self.station.publication;
        statuses.awaiting(publication.route(), publication.status_cookie())?;
        let terminal = if packet.fenced() {
            radio.discard_after_fence(publication)?
        } else {
            radio.complete(publication, Completion::Unmeasured, now)?
        };
        let packet = self.packet.take().ok_or(Failure::Ownership)?;
        let (packet, _, acknowledged, _) = packet.into_parts();
        Ok((packet, terminal, acknowledged))
    }
}
