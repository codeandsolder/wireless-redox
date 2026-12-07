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
/// A concrete module may wrap this in its common AP/STA metadata enum.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct StationCharge {
    publication: mac::Publication,
    credit: terminal::Credit,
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

/// Exact physical owner corresponding to the shared station link.
pub(crate) struct StationLink<'a, K> {
    pub(crate) shared: station::TxLink<'a, Keys<K>>,
    pub(crate) vdev: data_vdev::Binding,
    pub(crate) peer: &'a data_peer::Owner,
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
    fn metadata(&self, mac: mac::Publication) -> core::result::Result<tx_bank::Packet, Failure> {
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
        let mut live = (0..4).filter_map(|index| keys.epoch(index));
        let first = live.next();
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
        if !matches!(
            mac.aggregation(),
            TxDisposition::Legacy | TxDisposition::Firmware
        ) {
            return Err(dispatch::Error::UNSUPPORTED.into());
        }
        Ok(tx_bank::Packet {
            tid,
            checksums: Checksums::default(),
            raw_encryption: None,
        })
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
    metadata: tx_bank::Packet,
}

/// Reusable DMA staging storage. Allocate this once with the physical
/// producer, not on the per-packet kernel stack.
#[must_use = "publish or return the original mapped owner and receipt"]
pub(crate) struct Staged<P: htc::Protocol> {
    physical: Arc<datapath::RadioOf<P>>,
    inbox: Arc<terminal::Inbox>,
    credit: Option<terminal::Credit>,
    publication: Option<station::Publication>,
    plan: Option<Plan>,
    packet: Option<tx_skb::Prepared<P::Metadata>>,
    returned: Option<HostSkb>,
    armed: bool,
    visible: bool,
}

impl<P: htc::Protocol> Staged<P>
where
    P::Metadata: From<StationCharge>,
{
    pub(crate) fn new(
        physical: Arc<datapath::RadioOf<P>>,
        inbox: Arc<terminal::Inbox>,
    ) -> Result<KBox<Self>> {
        if physical.boot() != inbox.boot() {
            return Err(EINVAL);
        }
        KBox::new_uninit(GFP_KERNEL)?.write_init(try_init!(Self {
            physical,
            inbox,
            credit: None,
            publication: None,
            plan: None,
            packet: None,
            returned: None,
            armed: false,
            visible: false,
        }))
    }

    pub(crate) fn idle(&self) -> bool {
        self.credit.is_none()
            && self.publication.is_none()
            && self.plan.is_none()
            && self.packet.is_none()
            && self.returned.is_none()
            && !self.armed
            && !self.visible
    }

    /// Prepare immutable shared and physical authority before mapping.
    /// No physical activity or DMA mapping exists yet. The containing
    /// producer retains the original reserved skb outside the Core lock.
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

    /// Map the original normalized Ethernet skb outside Core. Reserve
    /// terminal capacity first and preserve the original private receipt
    /// on every definite preparation failure.
    #[inline(never)]
    pub(crate) fn stage(
        &mut self,
        slot: &mut Option<Pending>,
    ) -> core::result::Result<(), Failure> {
        if self.credit.is_some()
            || self.packet.is_some()
            || self.returned.is_some()
            || self.armed
            || self.visible
        {
            return Err(Failure::Ownership);
        }
        let pending = slot.as_mut().ok_or(Failure::Ownership)?;
        let plan = self.plan.as_ref().ok_or(Failure::Ownership)?;
        let publication = self.publication.as_ref().ok_or(Failure::Ownership)?.mac();
        if plan.reservation != pending.reservation
            || publication.reservation() != pending.reservation
        {
            return Err(Failure::Ownership);
        }
        let credit = match self.inbox.reserve() {
            Ok(credit) => credit,
            Err(error) => {
                self.plan = None;
                self.publication = None;
                return Err(error.into());
            }
        };
        self.credit = Some(credit);
        match Self::map(
            &self.physical,
            pending,
            publication,
            plan.route,
            plan.metadata,
            credit,
        ) {
            Ok(packet) => {
                self.packet = Some(packet);
                *slot = None;
                Ok(())
            }
            Err(error) => {
                self.inbox.cancel(credit)?;
                self.credit = None;
                self.plan = None;
                self.publication = None;
                Err(error.into())
            }
        }
    }

    pub(crate) fn route(&self) -> core::result::Result<mac::Route, Failure> {
        Ok(self
            .publication
            .as_ref()
            .ok_or(Failure::Ownership)?
            .mac()
            .route())
    }

    /// Discard an unexecuted mapping plan, not an actual physical owner.
    /// The caller still owns the original pending scheduler reservation.
    pub(crate) fn cancel_plan(&mut self, pending: &Pending) -> core::result::Result<(), Failure> {
        if self.idle() {
            return Ok(());
        }
        if self.credit.is_some()
            || self.packet.is_some()
            || self.returned.is_some()
            || self.armed
            || self.visible
            || self
                .plan
                .as_ref()
                .is_none_or(|plan| plan.reservation != pending.reservation)
            || self
                .publication
                .as_ref()
                .is_none_or(|publication| publication.mac().reservation() != pending.reservation)
        {
            return Err(Failure::Ownership);
        }
        self.plan = None;
        self.publication = None;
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
        metadata: tx_bank::Packet,
        credit: terminal::Credit,
    ) -> Result<tx_skb::Prepared<P::Metadata>> {
        physical.prepare(
            &mut pending.packet,
            StationCharge {
                publication,
                credit,
            }
            .into(),
            route,
            metadata,
        )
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
            Self::submit_rings(&self.physical, packet, rings, &mut self.visible)
        });
        if !packet.is_private() {
            // The original owner moved into the physical pool. This includes
            // an error during rollback: do not free a potentially published
            // owner or leave an empty Activity obstructing the fence.
            self.packet = None;
            // Physical owner carries the original reserved inbox credit.
            self.credit = None;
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

    // Keep the large physical descriptor transaction out of the peer/VDEV
    // validation frame. The caller still holds both original physical locks.
    #[inline(never)]
    fn submit_rings(
        physical: &datapath::RadioOf<P>,
        packet: &mut tx_skb::Prepared<P::Metadata>,
        rings: &[u8],
        visible: &mut bool,
    ) -> Result<Identity> {
        for &ring in rings {
            match physical.submit(ring, packet, |_, _| *visible = true) {
                Err(error) if error == EBUSY && packet.is_private() && !*visible => (),
                result => return result,
            }
        }
        Err(EBUSY)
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
        if self.returned.is_none() {
            let packet = self.packet.take().ok_or(Failure::Ownership)?;
            let (skb, _) = packet.cancel().ok_or(Failure::Ownership)?;
            self.returned = Some(skb);
        }
        if self.armed {
            radio.rollback_unpublished(publication.mac())?;
            self.armed = false;
        }
        let credit = self.credit.ok_or(Failure::Ownership)?;
        self.inbox.cancel(credit)?;
        self.credit = None;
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
/// Fenced cancellation never asserts an on-air result.
#[must_use = "join the original terminal skb and scheduler receipt"]
pub(crate) struct Terminal {
    charge: StationCharge,
    state: Option<TerminalState>,
}

enum TerminalState {
    Physical {
        packet: HostSkb,
        acked: bool,
        fenced: bool,
    },
    Joined {
        packet: HostSkb,
        terminal: mac::Terminal,
        acked: bool,
    },
}

impl Terminal {
    pub(crate) const fn boot(&self) -> wireless_ath12k::transport::BootIdentity {
        self.charge.credit.boot()
    }

    fn new<M>(completed: tx_skb::Completed<M>, charge: StationCharge, fenced: bool) -> Self {
        Self {
            charge,
            state: Some(TerminalState::Physical {
                packet: completed.packet,
                acked: !fenced && completed.acknowledged,
                fenced,
            }),
        }
    }

    /// Retire the shared receipt once and transfer the original skb to its
    /// status credit. A post-retirement failure retains the joined terminal
    /// so retry never consumes the scheduler receipt a second time.
    pub(crate) fn finish(
        &mut self,
        radio: &mut wireless_core::Radio<HostSkb>,
        statuses: &mut status::Queue,
        now: u64,
    ) -> core::result::Result<Option<HostSkb>, Failure> {
        if let Some(TerminalState::Physical { fenced, .. }) = self.state.as_ref() {
            let publication = self.charge.publication;
            statuses.awaiting(publication.route(), publication.status_cookie())?;
            let terminal = if *fenced {
                radio.discard_after_fence(publication)?
            } else {
                // WBM rate/timestamp is not measured per-packet airtime.
                radio.complete(publication, Completion::Unmeasured, now)?
            };
            let Some(TerminalState::Physical { packet, acked, .. }) = self.state.take() else {
                return Err(Failure::Ownership);
            };
            self.state = Some(TerminalState::Joined {
                packet,
                terminal,
                acked,
            });
        }
        let Some(TerminalState::Joined {
            packet,
            terminal,
            acked,
        }) = self.state.take()
        else {
            return Err(Failure::Ownership);
        };
        match status::complete(statuses, packet, terminal, acked) {
            Ok(released) => Ok(released),
            Err((packet, terminal, acked)) => {
                self.state = Some(TerminalState::Joined {
                    packet,
                    terminal,
                    acked,
                });
                Err(Failure::Ownership)
            }
        }
    }

    pub(crate) fn joined(&self) -> bool {
        self.state.is_none()
    }
}
