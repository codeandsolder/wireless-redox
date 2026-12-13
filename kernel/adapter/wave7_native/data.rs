// SPDX-License-Identifier: GPL-2.0-only
//! Original Wave7 radio-wide shared TX and status ownership.

use super::ap::{Bss, Progress, Remote};
use kernel::{prelude::*, sync::Arc};
use wireless_ath12k::{
    htc_ingress::Event,
    peer::{self, Single},
    platform_lifecycle::DevicesDrained,
    reo,
    transport::{BootIdentity, RadioReady},
};
use wireless_cfg80211::{
    dispatch::{Socket, Target},
    inventory::{InterfaceId, LinkId, Physical, ProfileSource, Registry},
    regulatory::{Grant, PolicyProvider},
};
use wireless_cfg80211::{inventory::WiphyId, runtime::control_port::Cookies};
use wireless_mac80211::{
    runtime::tx::{self as mac, queues::LINK_QUEUES},
    tx_scheduler::{Ac, Policy},
};

use crate::{
    ap_control::{Authority, Failure, TemplateBytes},
    crypto::Key,
    hif_start::Runtime,
    host_skb::HostSkb,
    htc,
    netdev::TxStats,
    regulatory_control::NativePolicy,
    wave7_datapath::{
        self as tx, Authorities, DataCharge, Staged,
        ap_owner::Pairwise,
        core_sink::Projection,
        producer::{Cursor, Step},
        pump::Clock,
        status,
    },
    wave7_services::ActiveRf,
    wireless_core::{self, Arena},
};

/// Wake the original process producer and retained host FIFO, without
/// reentering Core. Its concrete binding is installed before host admission.
pub(crate) trait Credit: Send + Sync + 'static {
    fn kick(&self);
}

struct Accounting {
    bsses: Arena<Option<KBox<Bss>>>,
    peers: Arena<Option<KBox<Remote>>>,
    credit: Option<Arc<dyn Credit>>,
}

type TxLink<'a> = tx::Link<'a, Pairwise<Key>, Pairwise<Key>, KBox<Grant>, TemplateBytes>;
type TxOutcome<T> = core::result::Result<T, tx::Failure>;

/// Distinguish an ordinary unavailable AP binding from broken ownership.
fn projection_failure(error: Failure) -> tx::Failure {
    use wireless_ath12k::ap_control::Error;
    match error {
        Failure::Kernel(error) => error.into(),
        Failure::Dispatch(error) => error.into(),
        Failure::State(Error::Busy) => EBUSY.into(),
        Failure::State(Error::Stale) => wireless_cfg80211::dispatch::Error::STALE.into(),
        _ => tx::Failure::Ownership,
    }
}

impl Accounting {
    /// Resolve only the live attachment owning the exact selected queue.
    /// The current AP and association may have closed while its original
    /// terminal accounting remains retained; they cannot authorize TX.
    #[inline(never)]
    fn resolve(&self, route: mac::Route<mac::Source>) -> TxOutcome<TxLink<'_>> {
        match route.source() {
            mac::Source::Ap(_) => {
                let route = route.ap()?;
                let (peer, owner) = self
                    .peers
                    .iter()
                    .flatten()
                    .filter_map(|peer| Some((peer, peer.data.as_deref()?)))
                    .find(|(_, owner)| owner.retains(route))
                    .ok_or(tx::Failure::Ownership)?;
                if !owner.contains(route) {
                    // A close between selection and mapping is not a lost
                    // owner. Cancel its original private reservation.
                    return Err(wireless_cfg80211::dispatch::Error::STALE.into());
                }
                let bss = self
                    .bsses
                    .iter()
                    .flatten()
                    .find(|bss| bss.target() == peer.control.target())
                    .ok_or(tx::Failure::Ownership)?;
                let ap = bss.ap().map_err(projection_failure)?;
                let ap_data = ap.data().map_err(projection_failure)?;
                let peer = peer.control.data(ap).map_err(projection_failure)?;
                Ok(tx::Link::Ap(owner.link(
                    ap_data.shared,
                    peer.station,
                    peer.port,
                    ap_data.binding,
                    ap_data.vdev,
                    peer.physical,
                    // Raw clear-control requires independent sequence authority.
                    None,
                )?))
            }
            mac::Source::Group(_) => {
                let route = route.group()?;
                let (bss, owner) = self
                    .bsses
                    .iter()
                    .flatten()
                    .filter_map(|bss| Some((bss, bss.group.as_ref()?)))
                    .find(|(_, owner)| owner.contains(route))
                    .ok_or(tx::Failure::Ownership)?;
                let ap = bss.ap().map_err(projection_failure)?;
                let ap_data = ap.data().map_err(projection_failure)?;
                let physical = bss.local().ok_or(tx::Failure::Ownership)?;
                let (keys, selected) = ap.group_data().ok_or(EBUSY)?;
                Ok(tx::Link::Group(owner.link(
                    ap_data.link,
                    ap_data.binding,
                    ap_data.vdev,
                    physical,
                    keys,
                    selected,
                )?))
            }
            mac::Source::Station(_) => Err(tx::Failure::Ownership),
        }
    }
}

impl status::Accounting for Accounting {
    fn stats(&self, route: mac::Route<mac::Source>) -> Option<&TxStats> {
        self.bsses
            .iter()
            .flatten()
            .filter_map(|bss| bss.group.as_ref())
            .find_map(|owner| owner.stats(route))
            .or_else(|| {
                self.peers
                    .iter()
                    .flatten()
                    .filter_map(|peer| peer.data.as_deref())
                    .find_map(|owner| owner.stats(route))
            })
    }
}

/// One physical boot, with the original scheduler and per-association
/// attachments. The AP control owner borrows these key tables; it does not
/// create a parallel MAC peer inventory.
pub(super) struct Data {
    boot: BootIdentity,
    id: WiphyId,
    radio: wireless_core::Radio<HostSkb>,
    statuses: status::Queue,
    accounting: Accounting,
    ps: wireless_core::ApPackets<HostSkb>,
    retirement: status::SoftwareTerminal,
    rf: Option<ActiveRf<NativePolicy>>,
    closed: bool,
}

type Outcome<T> = core::result::Result<T, Failure>;

impl Data {
    #[inline(never)]
    pub(super) fn reserve_bss<P: htc::Protocol, I: ProfileSource>(
        &mut self,
        runtime: &Runtime<'_, P>,
        registry: &Registry<'_, I>,
        socket: Socket,
        target: Target,
        link: LinkId,
        physical: Physical,
        stats: Arc<TxStats>,
        rts_threshold: u32,
    ) -> Outcome<()> {
        if self.closed || runtime.controller.boot() != self.boot || target.id().wiphy() != self.id {
            return Err(Failure::Kernel(EINVAL));
        }
        if self
            .accounting
            .bsses
            .iter()
            .flatten()
            .any(|bss| bss.id() == target.id())
        {
            return Err(Failure::Kernel(EBUSY));
        }
        let slot = self
            .accounting
            .bsses
            .iter_mut()
            .find(|slot| slot.is_none())
            .ok_or(Failure::Kernel(ENOSPC))?;
        *slot = Some(Bss::reserve(
            runtime,
            registry,
            socket,
            target,
            link,
            physical,
            stats,
            rts_threshold,
        )?);
        Ok(())
    }

    pub(super) fn provision_bss<P: htc::Protocol, I: ProfileSource>(
        &mut self,
        runtime: &mut Runtime<'_, P>,
        registry: &Registry<'_, I>,
        id: InterfaceId,
    ) -> Outcome<Progress> {
        let associations = self
            .accounting
            .peers
            .len()
            .min(usize::from(wireless_mac80211::ap::MAX_AID));
        self.bss_mut(id)?.provision(runtime, registry, associations)
    }

    pub(super) fn bss_mut(&mut self, id: InterfaceId) -> Outcome<&mut Bss> {
        self.accounting
            .bsses
            .iter_mut()
            .flatten()
            .find(|bss| bss.id() == id)
            .map(|bss| &mut **bss)
            .ok_or(Failure::Kernel(ENODEV))
    }

    pub(super) fn attach_group(&mut self, id: InterfaceId) -> Outcome<()> {
        self.accounting
            .bsses
            .iter_mut()
            .flatten()
            .find(|bss| bss.id() == id)
            .ok_or(Failure::Kernel(ENODEV))?
            .attach_group(&mut self.radio)
    }

    #[inline(never)]
    pub(super) fn reserve_peer<P: htc::Protocol, I: ProfileSource, R: PolicyProvider>(
        &mut self,
        runtime: &Runtime<'_, P>,
        authority: &mut Authority<'_, '_, '_, I, R>,
        id: InterfaceId,
        address: [u8; 6],
    ) -> Outcome<Single> {
        if self.closed || runtime.controller.boot() != self.boot {
            return Err(Failure::Kernel(ENODEV));
        }
        let bss = self
            .accounting
            .bsses
            .iter()
            .flatten()
            .find(|bss| bss.id() == id)
            .ok_or(Failure::Kernel(ENODEV))?;
        if self
            .accounting
            .peers
            .iter()
            .flatten()
            .any(|peer| peer.control.target() == bss.target() && peer.control.address() == address)
        {
            return Err(Failure::Kernel(EBUSY));
        }
        let slot = self
            .accounting
            .peers
            .iter_mut()
            .find(|slot| slot.is_none())
            .ok_or(Failure::Kernel(ENOSPC))?;
        let remote = Remote::reserve(bss, runtime, authority, address)?;
        let identity = remote.control.identity();
        *slot = Some(remote);
        Ok(identity)
    }

    pub(super) fn remote_mut(&mut self, identity: Single) -> Outcome<&mut Remote> {
        self.accounting
            .peers
            .iter_mut()
            .flatten()
            .find(|peer| peer.control.identity() == identity)
            .map(|peer| &mut **peer)
            .ok_or(Failure::Kernel(ENODEV))
    }

    pub(super) fn attach_peer(&mut self, identity: Single) -> Outcome<()> {
        let peer = self
            .accounting
            .peers
            .iter_mut()
            .flatten()
            .find(|peer| peer.control.identity() == identity)
            .ok_or(Failure::Kernel(ENODEV))?;
        let bss = self
            .accounting
            .bsses
            .iter()
            .flatten()
            .find(|bss| bss.target() == peer.control.target())
            .ok_or(Failure::Kernel(ENODEV))?;
        peer.attach(bss, &mut self.radio)
    }

    /// Locate the retained physical peer by the original allocation serial,
    /// including closed retirement queues which cannot admit new packets.
    pub(super) fn reo_complete(
        &mut self,
        completion: &reo::Completion<reo::Ticket>,
    ) -> Outcome<()> {
        let allocation = completion.owner.allocation();
        if allocation.boot != self.boot {
            return Err(Failure::Kernel(EINVAL));
        }
        let owner = Iterator::chain(
            self.accounting
                .bsses
                .iter_mut()
                .flatten()
                .filter_map(|bss| bss.local_mut()),
            self.accounting
                .peers
                .iter_mut()
                .flatten()
                .map(|peer| peer.control.owners().0),
        )
        .find(|owner| owner.owns_reo(allocation))
        .ok_or(Failure::Kernel(ENODEV))?;
        owner.reo_complete(completion).map_err(Failure::Kernel)
    }

    /// The ordered CE consumer has already validated and consumed the
    /// transport receipt. Route only to the same retained logical owner.
    #[inline(never)]
    pub(super) fn receipt(&mut self, event: Event) -> Outcome<()> {
        match event {
            Event::Vdev { receipt, .. } => self
                .accounting
                .bsses
                .iter_mut()
                .flatten()
                .find(|bss| bss.target() == receipt.ticket.target())
                .ok_or(Failure::Kernel(ENODEV))?
                .vdev_receipt(receipt),
            Event::Key { receipt, .. } => {
                if receipt.ticket().radio().boot != self.boot {
                    return Err(Failure::Kernel(EINVAL));
                }
                let owner = Iterator::chain(
                    self.accounting
                        .bsses
                        .iter_mut()
                        .flatten()
                        .filter_map(|bss| bss.local_mut()),
                    self.accounting
                        .peers
                        .iter_mut()
                        .flatten()
                        .map(|peer| peer.control.owners().0),
                )
                .find(|owner| owner.expects_key(receipt))
                .ok_or(Failure::Kernel(ENODEV))?;
                owner.key_complete(receipt).map_err(Failure::Kernel)
            }
            Event::Peer { receipt, .. } => {
                let link = match receipt {
                    peer::Receipt::Mapped(link) | peer::Receipt::Deleted(link) => link,
                    peer::Receipt::Unmapped(unmap) if !unmap.recovery_required => unmap.link,
                    peer::Receipt::Associated(ticket) => ticket.link(),
                    _ => return Err(Failure::Kernel(EINVAL)),
                };
                if !Iterator::chain(
                    self.accounting
                        .bsses
                        .iter()
                        .flatten()
                        .filter_map(|bss| bss.local()),
                    self.accounting
                        .peers
                        .iter()
                        .flatten()
                        .map(|peer| peer.control.physical()),
                )
                .any(|owner| owner.identity().link() == link)
                {
                    return Err(Failure::Kernel(ENODEV));
                }
                Ok(())
            }
            _ => Err(Failure::Kernel(EINVAL)),
        }
    }

    #[inline(never)]
    pub(super) fn allocate(id: WiphyId, ready: &RadioReady) -> Result<KBox<Self>> {
        let resources = ready.plan().resources();
        // One AP self peer and all admitted remote peers. The firmware plan
        // is the upper bound; the shared owner still checks actual admission.
        let peers =
            usize::try_from(resources.peers().min(ready.total_peers())).map_err(|_| EOVERFLOW)?;
        if peers == 0 || resources.vdevs() == 0 {
            return Err(EINVAL);
        }
        let vdevs = usize::try_from(resources.vdevs())
            .map_err(|_| EOVERFLOW)?
            .min(peers);
        let queues = peers.checked_mul(LINK_QUEUES).ok_or(EOVERFLOW)?;
        // Host queue/status capacity is bounded independently of physical
        // descriptors and firmware capacity. No measured airtime is supplied
        // by the original WBM terminal report.
        const PACKETS: usize = 128;
        KBox::new_uninit(GFP_KERNEL)?.write_init(try_init!(Self {
            boot: ready.radio().boot,
            id,
            radio: wireless_core::radio(
                id.incarnation(), Policy::UNMETERED, (peers, queues, PACKETS),
            )?,
            statuses: status::allocate(PACKETS, Cookies::default())?,
            ps: wireless_core::ap_packets(
                id.incarnation(),
                wireless_mac80211::ap::buffer::Limits { normal: PACKETS, filtered: PACKETS },
                peers,
                PACKETS * 2,
            )?,
            retirement: status::SoftwareTerminal::new(),
            rf: None,
            closed: false,
            accounting: Accounting {
                bsses: Arena::allocate(vdevs, || None)?,
                peers: Arena::allocate(peers - 1, || None)?,
                credit: None,
            },
        } ? Error))
    }

    /// Select from the one radio scheduler under Core. This radio uses
    /// unmetered policy; no measured or invented airtime is supplied.
    #[inline(never)]
    pub(super) fn pick<P: htc::Protocol, I: ProfileSource>(
        &mut self,
        registry: &Registry<'_, I>,
        controller: &htc::Controller<P>,
        cursor: &mut Cursor,
        staged: &mut Staged<P>,
        ac: Ac,
        clock: Clock,
    ) -> TxOutcome<Step>
    where
        P::Metadata: From<DataCharge>,
    {
        if self.closed || controller.boot() != self.boot {
            return Err(wireless_cfg80211::dispatch::Error::STALE.into());
        }
        let Some(active) = self.rf.as_mut() else {
            return Ok(Step::Idle);
        };
        let (_, mut rf) = active.owner()?;
        cursor.pick(
            staged,
            controller,
            &mut Authorities {
                registry,
                rf: &mut rf,
                radio: &mut self.radio,
                clock: (clock.ms, clock.us),
            },
            ac,
            |_| 0,
            |route| self.accounting.resolve(route),
        )
    }

    /// Reborrow the exact live association, selected key and RF grant
    /// after mapping. The caller cancels the private reservation on error.
    #[inline(never)]
    pub(super) fn publish<P: htc::Protocol, I: ProfileSource>(
        &mut self,
        registry: &Registry<'_, I>,
        controller: &htc::Controller<P>,
        cursor: &mut Cursor,
        staged: &mut Staged<P>,
        ac: Ac,
        rings: &[u8],
        clock: Clock,
    ) -> TxOutcome<Step>
    where
        P::Metadata: From<DataCharge>,
    {
        if self.closed || controller.boot() != self.boot {
            return Err(wireless_cfg80211::dispatch::Error::STALE.into());
        }
        let active = self.rf.as_mut().ok_or(ENODEV)?;
        let (_, mut rf) = active.owner()?;
        cursor.publish(
            staged,
            controller,
            &mut Authorities {
                registry,
                rf: &mut rf,
                radio: &mut self.radio,
                clock: (clock.ms, clock.us),
            },
            ac,
            rings,
            |route| self.accounting.resolve(route),
        )
    }

    pub(super) fn project(&mut self) -> Projection<'_> {
        Projection {
            boot: self.boot,
            radio: &mut self.radio,
            statuses: &mut self.statuses,
            accounting: &self.accounting,
        }
    }

    pub(super) fn credit(&self) {
        if let Some(credit) = &self.accounting.credit {
            credit.kick();
        }
    }

    pub(super) fn begin_close(&mut self) {
        self.closed = true;
    }

    /// Close all original logical packet admissions. The group first
    /// closes its publication and joins accepted command work; no new
    /// packet or peer may enter these retained slots.
    pub(super) fn close(&mut self) -> Outcome<()> {
        self.closed = true;
        if let Some(rf) = self.rf.as_mut() {
            rf.owner()
                .map_err(Failure::Kernel)?
                .1
                .close(crate::monitor_control::now_ms())
                .map_err(|_| Failure::Kernel(EIO))?;
        }
        for peer in self.accounting.peers.iter_mut().flatten() {
            peer.close(&mut self.radio, &mut self.ps)?;
        }
        for bss in self.accounting.bsses.iter_mut().flatten() {
            bss.close(&mut self.radio)?;
        }
        Ok(())
    }

    /// Return one original queued skb or status to the shared CPU terminal
    /// path; the caller drops the skb outside Core. A failure retains the
    /// exact packet/terminal in the same software scratch.
    #[inline(never)]
    pub(super) fn drain_software(
        &mut self,
    ) -> core::result::Result<Option<Option<HostSkb>>, crate::wave7_datapath::Failure> {
        if !self.closed {
            return Err(EBUSY.into());
        }
        if self.retirement.empty() {
            let radio = &mut self.radio;
            let has_packet = self.retirement.take(|| {
                for peer in self
                    .accounting
                    .peers
                    .iter()
                    .flatten()
                    .filter_map(|peer| peer.data.as_deref())
                {
                    if let Some(packet) = peer.drain(radio)? {
                        return Ok(Some(packet));
                    }
                }
                for group in self
                    .accounting
                    .bsses
                    .iter()
                    .flatten()
                    .filter_map(|bss| bss.group.as_ref())
                {
                    if let Some(packet) = group.drain(radio)? {
                        return Ok(Some(packet));
                    }
                }
                Ok(None)
            })?;
            if !has_packet {
                return Ok(None);
            }
        }
        self.retirement
            .finish(&mut self.statuses, &self.accounting)
            .map(Some)
    }

    /// Full device fence is stronger than an individual HIF callback
    /// witness; every old physical owner has transferred its receipts.
    #[inline(never)]
    pub(super) fn retire_fenced(&mut self, proof: &DevicesDrained<'_>) -> Outcome<()> {
        if !self.closed
            || !proof.quiesced().contains(self.boot)
            || !self.statuses.empty()
            || !self.retirement.empty()
        {
            return Err(Failure::Kernel(EBUSY));
        }
        for slot in self.accounting.peers.iter_mut() {
            if let Some(peer) = slot.as_deref_mut() {
                let bss = self
                    .accounting
                    .bsses
                    .iter_mut()
                    .flatten()
                    .find(|bss| bss.target() == peer.control.target())
                    .ok_or(Failure::Kernel(ENODEV))?;
                peer.retire_fenced(bss, proof, &mut self.radio, &self.statuses, &mut self.ps)?;
                *slot = None;
            }
        }
        let mut rf = self
            .rf
            .as_mut()
            .map(|active| active.owner().map(|(_, owner)| owner))
            .transpose()
            .map_err(Failure::Kernel)?;
        for slot in self.accounting.bsses.iter_mut() {
            if let Some(bss) = slot.as_deref_mut() {
                bss.retire_fenced(proof, &mut self.radio, rf.as_mut())?;
                *slot = None;
            }
        }
        if !self.radio.drained() || rf.as_ref().is_some_and(|owner| !owner.drained()) {
            return Err(Failure::Kernel(EBUSY));
        }
        self.accounting.credit = None;
        Ok(())
    }

    /// Move the original closed RF owner outside Core only after complete
    /// logical and physical retirement, for durable journal I/O.
    pub(super) fn take_rf(&mut self) -> Option<ActiveRf<NativePolicy>> {
        self.rf.take()
    }

    pub(super) fn drained(&self) -> bool {
        self.closed
            && self.rf.is_none()
            && self.retirement.empty()
            && self.radio.drained()
            && self.statuses.empty()
            && self.accounting.bsses.iter().all(Option::is_none)
            && self.accounting.peers.iter().all(Option::is_none)
            && self.accounting.credit.is_none()
    }
}
