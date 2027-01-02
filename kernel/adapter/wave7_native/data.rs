// SPDX-License-Identifier: GPL-2.0-only
//! Original Wave7 radio-wide shared TX and status ownership.

use super::ap::{Bss, Host, Progress, Remote};
use core::num::NonZeroU64;
use kernel::{prelude::*, sync::Arc};
use wireless_ath12k::{
    htc_ingress::Event,
    peer::{self, Single},
    platform_lifecycle::DevicesDrained,
    reo,
    transport::{BootIdentity, RadioReady},
};
use wireless_cfg80211::{
    dispatch::{self, Socket, Target, operations::ControlFrame, replies},
    endpoint::Activation as EndpointActivation,
    inventory::{
        Activation, InterfaceId, InterfaceView, LinkId, Physical, ProfileSource, Registry,
    },
    regulatory::Grant,
};
use wireless_cfg80211::{
    inventory::WiphyId,
    runtime::{
        control_port::{self, Cookies},
        production::{StationRecord, StationSelection},
        station::Rejected,
    },
};
use wireless_mac80211::{
    runtime::tx::{self as mac, queues::LINK_QUEUES},
    tx_scheduler::{Ac, PeerPause, Policy, PriorityInput, Wmm},
};

use crate::{
    ap_control::{Authority, Failure, TemplateBytes},
    crypto::Key,
    hif_start::Runtime,
    host_skb::HostSkb,
    htc,
    regulatory_control::NativePolicy,
    wave7_datapath::{
        self as tx, Authorities, DataCharge, Staged,
        ap_owner::{self, Pairwise},
        core_sink::Projection,
        group_owner,
        producer::{self, ControlBinding, Cursor, Queues, Step},
        pump::Clock,
        status,
    },
    wave7_services::ActiveRf,
    wireless_core::{self, Arena},
};

#[path = "data/flush.rs"]
mod flush;
#[path = "data/recovery.rs"]
mod recovery;

/// Wake the original process producer and retained host FIFO, without
/// reentering Core. Its concrete binding is installed before host admission.
pub(crate) trait Producer: Send + Sync + 'static {
    fn submit(
        &self,
        activation: EndpointActivation<Activation>,
        packet: HostSkb,
    ) -> crate::netdev::Submission;
    fn kick(&self);
    fn close_join(&self) -> TxOutcome<()>;
    fn pause(
        &self,
        permit: &wireless_ath12k::htt::umac_recovery::StagePermit,
        wake: &Arc<dyn crate::wlfw_group::Kick>,
    ) -> TxOutcome<bool>;
    fn resume(&self, completed: wireless_ath12k::htt::umac_recovery::Completed) -> TxOutcome<()>;
    fn reserve_control(
        &self,
        owner: &super::Device,
        registry: &Registry<'_, crate::wave7_module::Published>,
        request: wireless_cfg80211::runtime::production::Reservation<
            '_,
            '_,
            crate::genl::RequestBuffer,
        >,
    ) -> dispatch::Result<crate::wave7_protocol::TxControl>;
}

/// Erase the recursive producer reference, not the original Linux
/// endpoint. RX and lifecycle use the same typed Endpoint instance.
#[derive(Clone)]
pub(crate) struct HostTx(pub(crate) Arc<dyn Producer>);

// SAFETY: the retained original producer implements the same process
// context TX contract; this wrapper adds no lock or second queue.
unsafe impl crate::netdev::Transmit for HostTx {
    type Route = Activation;

    fn submit(
        &self,
        activation: EndpointActivation<Activation>,
        packet: HostSkb,
    ) -> crate::netdev::Submission {
        self.0.submit(activation, packet)
    }
}

struct Accounting {
    bsses: Arena<Option<KBox<Bss>>>,
    peers: Arena<Option<KBox<Remote>>>,
    credit: Option<Arc<dyn Producer>>,
}

type TxLink<'a> = tx::Link<'a, Pairwise<Key>, Pairwise<Key>, KBox<Grant>, TemplateBytes>;
type TxOutcome<T> = core::result::Result<T, tx::Failure>;

/// Distinguish an ordinary unavailable AP binding from broken ownership.
pub(super) fn projection_failure(error: Failure) -> tx::Failure {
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
    fn bss(&self, id: InterfaceId) -> dispatch::Result<&Bss> {
        self.bsses
            .iter()
            .flatten()
            .find(|bss| bss.id() == id)
            .map(|bss| &**bss)
            .ok_or(dispatch::Error::NO_DEVICE)
    }

    fn destination(
        &self,
        bss: &Bss,
        address: [u8; 6],
    ) -> dispatch::Result<(&Remote, &ap_owner::Owner<Key>)> {
        let remote = self
            .peers
            .iter()
            .flatten()
            .find(|remote| {
                remote.control.target() == bss.target() && remote.control.address() == address
            })
            .ok_or(dispatch::Error::NOT_CONNECTED)?;
        Ok((
            remote,
            remote
                .data
                .as_deref()
                .ok_or(dispatch::Error::NOT_CONNECTED)?,
        ))
    }

    #[inline(never)]
    fn ap_link<'a>(
        bss: &'a Bss,
        peer: &'a Remote,
        owner: &'a ap_owner::Owner<Key>,
    ) -> TxOutcome<(TxLink<'a>, Wmm)> {
        let ap = bss.ap().map_err(projection_failure)?;
        let ap_data = ap.data().map_err(projection_failure)?;
        let peer = peer.control.data(ap).map_err(projection_failure)?;
        let link = owner.link(
            ap_data.shared,
            peer.station,
            peer.port,
            ap_data.binding,
            ap_data.vdev,
            peer.physical,
        )?;
        Ok((tx::Link::Ap(link), ap_data.wmm))
    }

    #[inline(never)]
    fn group_link<'a>(bss: &'a Bss, owner: &'a group_owner::Owner) -> TxOutcome<TxLink<'a>> {
        let ap = bss.ap().map_err(projection_failure)?;
        let ap_data = ap.data().map_err(projection_failure)?;
        let physical = bss.local().ok_or(tx::Failure::Ownership)?;
        let data = ap.group_data().ok_or(EBUSY)?;
        Ok(tx::Link::Group(owner.link(
            ap_data.link,
            ap_data.binding,
            ap_data.vdev,
            physical,
            data,
        )?))
    }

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
                    return Err(dispatch::Error::STALE.into());
                }
                let bss = self
                    .bsses
                    .iter()
                    .flatten()
                    .find(|bss| bss.target() == peer.control.target())
                    .ok_or(tx::Failure::Ownership)?;
                Ok(Self::ap_link(bss, peer, owner)?.0)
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
                Self::group_link(bss, owner)
            }
            mac::Source::Station(_) => Err(tx::Failure::Ownership),
        }
    }

    /// Qualify actual Ethernet destination using the original AP self
    /// peer or original associated remote, never a firmware peer number.
    #[inline(never)]
    fn ethernet<'a>(
        &'a self,
        bss: &'a Bss,
        address: [u8; 6],
    ) -> dispatch::Result<(TxLink<'a>, Queues<'a>, Wmm)> {
        if address[0] & 1 != 0 {
            let group = bss.group.as_ref().ok_or(dispatch::Error::NOT_CONNECTED)?;
            let link = Self::group_link(bss, group).map_err(tx::Failure::dispatch)?;
            return Ok((link, Queues::Group, Wmm::default()));
        }
        let (peer, owner) = self.destination(bss, address)?;
        let (link, wmm) = Self::ap_link(bss, peer, owner).map_err(tx::Failure::dispatch)?;
        Ok((link, Queues::Ap(owner.queues()?), wmm))
    }

    #[inline(never)]
    fn control_route(
        bss: &Bss,
        link: &TxLink<'_>,
        owner: &ap_owner::Owner<Key>,
        wmm: Wmm,
        frame: ControlFrame<'_>,
    ) -> dispatch::Result<(ControlBinding, mac::Route<mac::Source>)> {
        let binding = ControlBinding::Ap(
            bss.ap()
                .map_err(projection_failure)
                .and_then(|ap| ap.control_port().map_err(projection_failure))
                .map_err(tx::Failure::dispatch)?,
        );
        let tx::Link::Ap(link) = link else {
            return Err(dispatch::Error::STALE);
        };
        let route = link
            .select(
                owner.queues()?,
                (frame.protocol, frame.no_encrypt),
                PriorityInput::Default,
                wmm,
                None,
            )?
            .erase();
        Ok((binding, route))
    }

    /// Qualify the exact original controlled port and route before
    /// retaining userspace request storage; no queue is charged yet.
    #[inline(never)]
    fn control<'a>(
        &self,
        registry: &Registry<'_, impl ProfileSource>,
        target: Target,
        frame: ControlFrame<'a>,
    ) -> dispatch::Result<(control_port::Transmit<'a, mac::Source>, ControlBinding)> {
        let bss = self.bss(target.id())?;
        let (peer, owner) = self.destination(bss, frame.destination)?;
        let (link, wmm) = Self::ap_link(bss, peer, owner).map_err(tx::Failure::dispatch)?;
        let (binding, route) = Self::control_route(bss, &link, owner, wmm, frame)?;
        let qualified = binding.transmit(registry, &link, route, target, frame)?;
        Ok((qualified, binding))
    }
}

impl status::Accounting for Accounting {
    fn record_ethernet(
        &self,
        route: mac::Route<mac::Source>,
        bytes: u32,
        published: bool,
        outcome: status::TxOutcome,
    ) -> bool {
        if let Some(stats) = self
            .bsses
            .iter()
            .flatten()
            .filter_map(|bss| bss.group.as_ref())
            .find_map(|owner| owner.stats(route))
        {
            stats.record(bytes, published);
            return true;
        }
        let Some((peer, stats)) = self.peers.iter().flatten().find_map(|peer| {
            let stats = peer.data.as_deref()?.stats(route)?;
            Some((peer, stats))
        }) else {
            return false;
        };
        stats.record(bytes, published);
        if published {
            peer.measurements.transmit(bytes, outcome);
        }
        true
    }
}

/// One physical boot, with the original scheduler and per-association
/// attachments. The AP control owner borrows these key tables; it does not
/// create a parallel MAC peer inventory.
pub(super) struct Data {
    boot: BootIdentity,
    id: WiphyId,
    station_revision: u64,
    rx_guard: Arc<super::rx::Guard>,
    radio: wireless_core::Radio<HostSkb>,
    statuses: status::Queue,
    accounting: Accounting,
    ps: wireless_core::ApPackets<HostSkb>,
    retirement: status::SoftwareTerminal,
    flushes: Arena<Option<KBox<crate::ce::ReoArena>>>,
    reo_restore: Option<recovery::Cursor>,
    rf: Option<KBox<ActiveRf<NativePolicy>>>,
    closed: bool,
}

pub(super) enum DrainOwner {
    Group,
    Paused(Single, PeerPause),
    Closed(Single),
}

pub(super) struct PeerResources<'a> {
    pub(super) bss: &'a mut Bss,
    pub(super) peers: &'a mut [Option<KBox<Remote>>],
    pub(super) radio: &'a mut wireless_core::Radio<HostSkb>,
    pub(super) statuses: &'a status::Queue,
    pub(super) ps: &'a mut wireless_core::ApPackets<HostSkb>,
    pub(super) rf: &'a mut ActiveRf<NativePolicy>,
}

pub(super) fn exact_peer(
    peers: &mut [Option<KBox<Remote>>],
    identity: Single,
) -> Outcome<&mut Remote> {
    peers
        .iter_mut()
        .flatten()
        .find(|peer| peer.control.identity() == identity)
        .map(|peer| &mut **peer)
        .ok_or(Failure::Kernel(ENODEV))
}

type Outcome<T> = core::result::Result<T, Failure>;

impl Data {
    pub(super) const fn station_revision(&self) -> u64 {
        self.station_revision
    }

    pub(super) fn station_membership_changed(&mut self) {
        self.station_revision = self.station_revision.saturating_add(1);
    }

    #[inline(never)]
    pub(super) fn with_station<R>(
        &self,
        view: InterfaceView,
        selection: StationSelection,
        consume: impl FnOnce(Option<StationRecord<'_>>) -> dispatch::Result<R>,
    ) -> dispatch::Result<R> {
        let Ok(bss) = self.bss(view.id) else {
            return consume(None);
        };
        let Some(remote) = self
            .accounting
            .peers
            .iter()
            .flatten()
            .filter(|remote| {
                remote.measurements.published
                    && remote.control.target() == bss.target()
                    && selection.matches(
                        remote.control.identity().station().generation(),
                        remote.control.address(),
                    )
            })
            .min_by_key(|remote| remote.control.identity().station().generation())
        else {
            return consume(None);
        };
        let ap = bss.ap().map_err(super::commands::rejected)?;
        let flags = remote
            .control
            .station_flags(ap)
            .map_err(super::commands::rejected)?;
        let [a, b, c, d, ..] = self.station_revision.to_le_bytes();
        remote.measurements.with_info(flags, |info| {
            consume(Some(StationRecord {
                incarnation: remote.control.identity().station().generation(),
                report: replies::Station {
                    interface: view,
                    peer: remote.control.address(),
                    generation: u32::from_le_bytes([a, b, c, d]),
                    info,
                    mlo: None,
                },
            }))
        })
    }

    /// Retire partial hardware-split MPDUs before any peer/key/vdev owner
    /// transition. Their buffers no longer pin a reusable station identity.
    pub(super) fn clear_rx(&mut self) {
        for peer in self.accounting.peers.iter_mut().flatten() {
            peer.clear_rx();
        }
    }

    /// Reborrow the original control owners through one Core transaction.
    pub(super) fn management_parts(
        &mut self,
    ) -> dispatch::Result<(
        &mut [Option<KBox<Bss>>],
        &mut [Option<KBox<Remote>>],
        &mut ActiveRf<NativePolicy>,
    )> {
        if self.closed {
            return Err(dispatch::Error::DOWN);
        }
        Ok((
            &mut self.accounting.bsses,
            &mut self.accounting.peers,
            self.rf.as_deref_mut().ok_or(dispatch::Error::DOWN)?,
        ))
    }

    #[inline(never)]
    pub(super) fn reserve_bss<P: htc::Protocol, I: ProfileSource>(
        &mut self,
        runtime: &Runtime<'_, P>,
        registry: &Registry<'_, I>,
        socket: Socket,
        target: Target,
        link: LinkId,
        physical: Physical,
        host: Host,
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
            host,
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

    pub(super) fn bss(&self, id: InterfaceId) -> Outcome<&Bss> {
        self.accounting
            .bsses
            .iter()
            .flatten()
            .find(|bss| bss.id() == id && !bss.closed())
            .map(|bss| &**bss)
            .ok_or(Failure::Kernel(ENODEV))
    }

    pub(super) fn remote(&self, identity: Single) -> Outcome<&Remote> {
        self.accounting
            .peers
            .iter()
            .flatten()
            .find(|peer| peer.control.identity() == identity)
            .map(|peer| &**peer)
            .ok_or(Failure::Kernel(ENODEV))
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

    /// Start the exact provisioned BSS using the original installed RF
    /// policy and firmware program. The caller serializes the original
    /// group/HIF/Core owner through this preparation and later advances.
    #[inline(never)]
    pub(super) fn start_ap<P: htc::Protocol, I: ProfileSource>(
        &mut self,
        runtime: &Runtime<'_, P>,
        registry: &mut Registry<'_, I>,
        firmware: &crate::regulatory_control::Owner,
        socket: Socket,
        command: &dispatch::ap::Start<'_>,
        phy: wireless_cfg80211::regulatory::Phy,
    ) -> Outcome<()> {
        if self.closed
            || runtime.controller.boot() != self.boot
            || command.target.id().wiphy() != self.id
        {
            return Err(Failure::Dispatch(dispatch::Error::STALE));
        }
        let bss = self
            .accounting
            .bsses
            .iter_mut()
            .flatten()
            .find(|bss| bss.id() == command.target.id() && !bss.closed())
            .ok_or(Failure::Kernel(ENODEV))?;
        let active = self
            .rf
            .as_mut()
            .ok_or(Failure::Dispatch(dispatch::Error::PERMISSION))?;
        let now = crate::monitor_control::now_ms();
        let channel = command
            .channel
            .ok_or(Failure::Dispatch(dispatch::Error::INVALID))?;
        let policy = NativePolicy::current_policy(
            active.authority().map_err(Failure::Kernel)?,
            runtime.controller,
            bss.target().radio,
            now,
        )
        .map_err(Failure::Dispatch)?
        .ok_or(Failure::Dispatch(dispatch::Error::PERMISSION))?;
        let request = policy
            .ap_request(runtime.controller, channel, phy, now)
            .map_err(Failure::Dispatch)?;
        let (_, mut rf) = active.owner().map_err(Failure::Kernel)?;
        bss.start(
            runtime,
            &mut Authority {
                registry,
                rf: &mut rf,
                firmware,
            },
            socket,
            command,
            request,
            now,
        )
    }

    pub(super) fn attach_group<P: htc::Protocol, I: ProfileSource>(
        &mut self,
        runtime: &Runtime<'_, P>,
        registry: &Registry<'_, I>,
        id: InterfaceId,
    ) -> Outcome<()> {
        self.accounting
            .bsses
            .iter_mut()
            .flatten()
            .find(|bss| bss.id() == id && !bss.closed())
            .ok_or(Failure::Kernel(ENODEV))?
            .attach_group(runtime, registry, &mut self.radio)
    }

    #[inline(never)]
    pub(super) fn reserve_peer<P: htc::Protocol, I: ProfileSource>(
        &mut self,
        runtime: &Runtime<'_, P>,
        registry: &mut Registry<'_, I>,
        firmware: &crate::regulatory_control::Owner,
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
            .find(|bss| bss.id() == id && !bss.closed())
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
        let (_, mut rf) = self
            .rf
            .as_deref_mut()
            .ok_or(Failure::Dispatch(dispatch::Error::PERMISSION))?
            .owner()
            .map_err(Failure::Kernel)?;
        let mut authority = Authority {
            registry,
            rf: &mut rf,
            firmware,
        };
        let remote = Remote::reserve(bss, runtime, &mut authority, address)?;
        let identity = remote.control.identity();
        *slot = Some(remote);
        Ok(identity)
    }

    /// Retire the exact newly reserved station after a failed private
    /// admission. No association work has been advanced for this owner.
    pub(super) fn cancel_reserved_peer<P: htc::Protocol>(
        &mut self,
        runtime: &Runtime<'_, P>,
        id: InterfaceId,
        identity: Single,
    ) -> Outcome<()> {
        let parts = self.peer_resources(id)?;
        let remote = exact_peer(parts.peers, identity)?;
        if remote.data.is_some()
            || remote.control.target() != parts.bss.target()
            || remote.measurements.published
        {
            return Err(Failure::Dispatch(dispatch::Error::STALE));
        }
        remote.close(parts.radio, parts.ps)?;
        let ap = parts.bss.ap_mut()?;
        // SAFETY: Used by the original admission under the same Core
        // borrow as reserve_peer. No WMI, queue or packet producer has been
        // started, and release checks the remaining physical reservation.
        unsafe { remote.control.release(ap, runtime, parts.ps) }?;
        self.forget_peer(identity)
    }

    pub(super) fn peer_identity(
        &self,
        id: InterfaceId,
        address: Option<[u8; 6]>,
    ) -> Option<Single> {
        let bss = self
            .accounting
            .bsses
            .iter()
            .flatten()
            .find(|bss| bss.id() == id && !bss.closed())?;
        self.accounting
            .peers
            .iter()
            .flatten()
            .find(|peer| {
                peer.control.target() == bss.target()
                    && address.is_none_or(|address| peer.control.address() == address)
            })
            .map(|peer| peer.control.identity())
    }

    pub(super) fn forget_peer(&mut self, identity: Single) -> Outcome<()> {
        let slot = self
            .accounting
            .peers
            .iter_mut()
            .find(|slot| {
                slot.as_ref()
                    .is_some_and(|peer| peer.control.identity() == identity)
            })
            .ok_or(Failure::Kernel(ENODEV))?;
        *slot = None;
        Ok(())
    }

    pub(super) fn peer_resources(&mut self, id: InterfaceId) -> Outcome<PeerResources<'_>> {
        let bss = self
            .accounting
            .bsses
            .iter_mut()
            .flatten()
            .find(|bss| bss.id() == id && !bss.closed())
            .ok_or(Failure::Kernel(ENODEV))?;
        Ok(PeerResources {
            bss,
            peers: &mut self.accounting.peers,
            radio: &mut self.radio,
            statuses: &self.statuses,
            ps: &mut self.ps,
            rf: self
                .rf
                .as_deref_mut()
                .ok_or(Failure::Dispatch(dispatch::Error::PERMISSION))?,
        })
    }

    /// Take one packet/status from the exact quiescing peer or group.
    pub(super) fn drain_key_owner(
        &mut self,
        id: InterfaceId,
        target: DrainOwner,
    ) -> TxOutcome<Option<Option<HostSkb>>> {
        if self.retirement.empty() {
            let radio = &mut self.radio;
            let has_packet = self.retirement.take(|| {
                if let DrainOwner::Paused(identity, _) | DrainOwner::Closed(identity) = target {
                    let owner = self
                        .accounting
                        .peers
                        .iter()
                        .flatten()
                        .find(|peer| peer.control.identity() == identity)
                        .and_then(|peer| peer.data.as_deref());
                    if let DrainOwner::Paused(_, pause) = target {
                        return owner
                            .ok_or(dispatch::Error::STALE)?
                            .drain_paused(radio, pause)
                            .map_err(Into::into);
                    }
                    return owner.map_or(Ok(None), |owner| owner.drain(radio).map_err(Into::into));
                }
                let owner = self
                    .accounting
                    .bsses
                    .iter()
                    .flatten()
                    .find(|bss| bss.id() == id)
                    .and_then(|bss| bss.group.as_ref());
                owner.map_or(Ok(None), |owner| owner.drain(radio).map_err(Into::into))
            })?;
            if !has_packet {
                return Ok(None);
            }
        }
        self.retirement
            .finish(&mut self.statuses, &self.accounting)
            .map(Some)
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
            .find(|bss| bss.target() == peer.control.target() && !bss.closed())
            .ok_or(Failure::Kernel(ENODEV))?;
        peer.attach(bss, &mut self.radio)
    }

    /// Route a retirement by allocation serial even after the station ID
    /// has been reused. A detached completion wakes the cache worker.
    pub(super) fn reo_complete(
        &mut self,
        completion: &reo::Completion<reo::Ticket>,
    ) -> Outcome<bool> {
        if matches!(completion.owner.operation(), reo::Operation::Flush { .. })
            && let Some(arena) = self.flush_owner(completion.owner.allocation())
        {
            arena
                .complete(completion, crate::monitor_control::now_ms())
                .map_err(|_| Failure::Kernel(EINVAL))?;
            return Ok(true);
        }
        self.reo_owner(completion.owner.allocation())
            .map_err(Failure::Kernel)?
            .reo_complete(completion)
            .map(|()| false)
            .map_err(Failure::Kernel)
    }

    /// The ordered CE consumer has already validated and consumed the
    /// transport receipt. Route only to the same retained logical owner.
    #[inline(never)]
    pub(super) fn receipt(&mut self, event: Event) -> Outcome<()> {
        let guard = self.rx_guard.clone();
        let _rx_transition = guard.begin().map_err(Failure::Kernel)?;
        self.clear_rx();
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
                let owner = self
                    .accounting
                    .physical_owners_from(0)
                    .flatten()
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
    pub(super) fn allocate(
        id: WiphyId,
        ready: &RadioReady,
        rx_guard: Arc<super::rx::Guard>,
    ) -> Result<KBox<Self>> {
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
            station_revision: 1,
            rx_guard,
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
            flushes: Arena::allocate(peers - 1, || None)?,
            reo_restore: None,
            rf: None,
            closed: false,
            accounting: Accounting {
                bsses: Arena::allocate(vdevs, || None)?,
                peers: Arena::allocate(peers - 1, || None)?,
                credit: None,
            },
        } ? Error))
    }

    /// Admit the exact original normalized host skb. Check the actual
    /// Linux endpoint token as well as the shared inventory activation.
    #[inline(never)]
    pub(super) fn enqueue<I: ProfileSource>(
        &mut self,
        registry: &Registry<'_, I>,
        activation: EndpointActivation<Activation>,
        packet: HostSkb,
        clock: Clock,
    ) -> core::result::Result<(), Rejected<HostSkb>> {
        let result = (|| {
            if self.closed || activation.route().interface().wiphy() != self.id {
                return Err(dispatch::Error::STALE);
            }
            let id = activation.route().interface();
            if registry.running(id)? != activation.route() {
                return Err(dispatch::Error::STALE);
            }
            let bss = self.accounting.bss(id)?;
            let expected = bss
                .host()
                .and_then(|host| host.endpoint.active())
                .ok_or(dispatch::Error::NOT_CONNECTED)?;
            if expected != activation {
                return Err(dispatch::Error::STALE);
            }
            let header = packet.header().ok_or(dispatch::Error::PROTOCOL)?;
            let (link, queues, wmm) = self.accounting.ethernet(bss, header.destination)?;
            Ok((expected, link, queues, wmm, header))
        })();
        let (expected, link, queues, wmm, header) = match result {
            Ok(value) => value,
            Err(reason) => return Err(Rejected { reason, packet }),
        };
        let Some(active) = self.rf.as_mut() else {
            return Err(Rejected {
                reason: dispatch::Error::DOWN,
                packet,
            });
        };
        let (_, mut rf) = match active.owner() {
            Ok(value) => value,
            Err(error) => {
                return Err(Rejected {
                    reason: dispatch::Error::platform(error.to_errno()),
                    packet,
                });
            }
        };
        producer::enqueue(
            &mut Authorities {
                registry,
                rf: &mut rf,
                radio: &mut self.radio,
                clock: (clock.ms, clock.us),
            },
            &link,
            (activation, expected),
            queues,
            wmm,
            None,
            (packet, header),
        )
    }

    pub(super) fn qualify_control<'a, I: ProfileSource>(
        &self,
        registry: &Registry<'_, I>,
        target: Target,
        frame: ControlFrame<'a>,
    ) -> dispatch::Result<control_port::Transmit<'a, mac::Source>> {
        if self.closed || self.rf.is_none() || target.id().wiphy() != self.id {
            return Err(dispatch::Error::DOWN);
        }
        Ok(self.accounting.control(registry, target, frame)?.0)
    }

    #[inline(never)]
    pub(super) fn enqueue_control<I: ProfileSource>(
        &mut self,
        registry: &Registry<'_, I>,
        target: Target,
        frame: ControlFrame<'_>,
        request: control_port::Transmit<'_, mac::Source>,
        packet: HostSkb,
        clock: Clock,
    ) -> core::result::Result<Option<NonZeroU64>, Rejected<HostSkb>> {
        let result = (|| {
            if self.closed || target.id().wiphy() != self.id {
                return Err(dispatch::Error::STALE);
            }
            let (current, binding) = self.accounting.control(registry, target, frame)?;
            if current != request {
                return Err(dispatch::Error::STALE);
            }
            let bss = self.accounting.bss(target.id())?;
            let host = bss.host().ok_or(dispatch::Error::NOT_CONNECTED)?;
            Ok((binding, &host.net))
        })();
        let (binding, net) = match result {
            Ok(value) => value,
            Err(reason) => return Err(Rejected { reason, packet }),
        };
        // Keep only one resolved link on the control-port stack.
        let link = match self.accounting.resolve(request.route()) {
            Ok(link) => link,
            Err(failure) => {
                return Err(Rejected {
                    reason: failure.dispatch(),
                    packet,
                });
            }
        };
        let Some(active) = self.rf.as_mut() else {
            return Err(Rejected {
                reason: dispatch::Error::DOWN,
                packet,
            });
        };
        let (_, mut rf) = match active.owner() {
            Ok(value) => value,
            Err(error) => {
                return Err(Rejected {
                    reason: dispatch::Error::platform(error.to_errno()),
                    packet,
                });
            }
        };
        producer::enqueue_control(
            &mut Authorities {
                registry,
                rf: &mut rf,
                radio: &mut self.radio,
                clock: (clock.ms, clock.us),
            },
            &link,
            target,
            frame,
            &request,
            packet,
            &mut self.statuses,
            binding,
            net,
        )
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

    pub(super) fn bind_producer(&mut self, producer: Arc<dyn Producer>) -> dispatch::Result<()> {
        if self.closed || self.accounting.credit.is_some() {
            return Err(dispatch::Error::BUSY);
        }
        self.accounting.credit = Some(producer);
        Ok(())
    }

    pub(super) fn producer(&self) -> Option<Arc<dyn Producer>> {
        self.accounting.credit.clone()
    }

    pub(super) fn take_producer(&mut self) -> Option<Arc<dyn Producer>> {
        if self.closed {
            self.accounting.credit.take()
        } else {
            None
        }
    }

    pub(super) fn next_host(&self) -> Option<Host> {
        if !self.closed {
            return None;
        }
        self.accounting
            .bsses
            .iter()
            .flatten()
            .find_map(|bss| bss.host().cloned())
    }

    pub(super) fn join_host(&mut self, original: &Host) -> dispatch::Result<Host> {
        if !self.closed {
            return Err(dispatch::Error::BUSY);
        }
        let bss = self
            .accounting
            .bsses
            .iter_mut()
            .flatten()
            .find(|bss| bss.id() == original.id)
            .ok_or(dispatch::Error::STALE)?;
        if !bss
            .host()
            .is_some_and(|host| Arc::ptr_eq(&host.endpoint, &original.endpoint))
        {
            return Err(dispatch::Error::STALE);
        }
        bss.take_host().ok_or(dispatch::Error::STALE)
    }

    pub(super) fn credit(&self) {
        if let Some(credit) = &self.accounting.credit {
            credit.kick();
        }
        for host in self
            .accounting
            .bsses
            .iter()
            .flatten()
            .filter_map(|bss| bss.host())
        {
            crate::netdev::Endpoint::credit(&host.endpoint);
        }
    }

    pub(super) fn interface_capacity(&self) -> usize {
        self.accounting.bsses.len()
    }

    pub(super) fn has_bss(&self, id: InterfaceId) -> bool {
        self.accounting.bss(id).is_ok()
    }

    pub(super) fn close_requested(
        &mut self,
        mut requested: impl FnMut(InterfaceId) -> bool,
    ) -> Outcome<()> {
        for bss in self
            .accounting
            .bsses
            .iter_mut()
            .flatten()
            .filter(|bss| !bss.closed() && requested(bss.id()))
        {
            for peer in self
                .accounting
                .peers
                .iter_mut()
                .flatten()
                .filter(|peer| peer.control.target() == bss.target())
            {
                peer.close(&mut self.radio, &mut self.ps)?;
            }
            bss.close(&mut self.radio)?;
            self.station_revision = self.station_revision.saturating_add(1);
        }
        Ok(())
    }

    pub(super) fn begin_close(&mut self) {
        let guard = self.rx_guard.clone();
        let _rx_transition = guard.begin().ok();
        self.closed = true;
    }

    /// Close all original logical packet admissions. The group first
    /// closes its publication and joins accepted command work; no new
    /// packet or peer may enter these retained slots.
    pub(super) fn close(&mut self) -> Outcome<()> {
        let guard = self.rx_guard.clone();
        let _rx_transition = guard.begin().map_err(Failure::Kernel)?;
        self.closed = true;
        if let Some(rf) = self.rf.as_mut() {
            rf.owner()
                .map_err(Failure::Kernel)?
                .1
                .close(crate::monitor_control::now_ms())
                .map_err(|_| Failure::Kernel(EIO))?;
        }
        self.close_requested(|_| true)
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
        let guard = self.rx_guard.clone();
        let _rx_transition = guard.begin().map_err(Failure::Kernel)?;
        if !self.closed
            || !proof.quiesced().contains(self.boot)
            || !self.statuses.empty()
            || !self.retirement.empty()
            || self.accounting.credit.is_some()
        {
            return Err(Failure::Kernel(EBUSY));
        }
        for slot in self.flushes.iter_mut() {
            if let Some(arena) = slot {
                drop(
                    arena
                        .reclaim_quiesced(proof.quiesced())
                        .map_err(|_| Failure::Kernel(EINVAL))?,
                );
                *slot = None;
            }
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
        Ok(())
    }

    /// Discovery borrows the same retained RF authority used by data and
    /// control, never a separate cached copy of the country or scan list.
    pub(super) fn rf_authority(
        &self,
    ) -> dispatch::Result<Option<&wireless_core::Rf<NativePolicy>>> {
        self.rf
            .as_deref()
            .map(|active| {
                active
                    .authority()
                    .map_err(|error| dispatch::Error::platform(error.to_errno()))
            })
            .transpose()
    }

    pub(super) fn install_rf(
        &mut self,
        active: &mut Option<KBox<ActiveRf<NativePolicy>>>,
    ) -> dispatch::Result<()> {
        if self.closed || self.rf.is_some() {
            return Err(dispatch::Error::BUSY);
        }
        self.rf = Some(active.take().ok_or(dispatch::Error::STALE)?);
        Ok(())
    }

    pub(super) fn invalidate_rf(&mut self) {
        if let Some(active) = self.rf.as_deref_mut() {
            if let Ok((_, mut owner)) = active.owner() {
                owner.invalidate_policy();
            } else {
                self.begin_close();
            }
        }
    }

    /// Move the original closed RF owner outside Core only after complete
    /// logical and physical retirement, for durable journal I/O.
    pub(super) fn take_rf(&mut self) -> Option<KBox<ActiveRf<NativePolicy>>> {
        self.rf.take()
    }

    pub(super) fn drained(&self) -> bool {
        self.closed
            && self.rf.is_none()
            && self.retirement.empty()
            && self.radio.drained()
            && self.statuses.empty()
            && self.flushes.iter().all(Option::is_none)
            && self.accounting.bsses.iter().all(Option::is_none)
            && self.accounting.peers.iter().all(Option::is_none)
            && self.accounting.credit.is_none()
    }
}

pub(super) enum Drain {
    Packet(Option<HostSkb>),
    Pending,
    Ready,
}

impl Data {
    /// The caller has joined the host endpoint and removed all original
    /// clients and their keys. The self peer and VDEV remain provisioned.
    pub(super) fn begin_stop(&mut self, host: &Host) -> Outcome<()> {
        if self.closed || self.peer_identity(host.id, None).is_some() {
            return Err(Failure::Kernel(EBUSY));
        }
        let parts = self.peer_resources(host.id)?;
        if !parts
            .bss
            .host()
            .is_some_and(|present| Arc::ptr_eq(&present.endpoint, &host.endpoint))
            || host.endpoint.active().is_some()
        {
            return Err(Failure::Kernel(ENODEV));
        }
        parts.bss.ap_mut()?.stop()?;
        parts
            .bss
            .group
            .as_mut()
            .ok_or(Failure::Kernel(ENODEV))?
            .close(parts.radio)
            .map_err(Failure::Dispatch)
    }

    /// Retire the shared scheduler only after status/terminal ownership and
    /// packet credits have joined. Recheck the original host under Core.
    #[inline(never)]
    pub(super) fn join_stop<P: htc::Protocol>(
        &mut self,
        runtime: &Runtime<'_, P>,
        host: &Host,
        active: EndpointActivation<Activation>,
        closed: wireless_cfg80211::endpoint::ClosedActivation<Activation>,
    ) -> dispatch::Result<Drain> {
        use super::commands::rejected;
        if self.closed
            || self.boot != runtime.controller.boot()
            || self.peer_identity(host.id, None).is_some()
        {
            return Err(dispatch::Error::STALE);
        }
        if let Some(packet) = self
            .drain_key_owner(host.id, DrainOwner::Group)
            .map_err(tx::Failure::dispatch)?
        {
            return Ok(Drain::Packet(packet));
        }
        if !self.statuses.empty() || !self.retirement.empty() {
            return Ok(Drain::Pending);
        }
        let parts = self.peer_resources(host.id).map_err(rejected)?;
        if !parts
            .bss
            .host()
            .is_some_and(|present| Arc::ptr_eq(&present.endpoint, &host.endpoint))
            || active.route().interface() != host.id
            || !host.endpoint.joined(active, closed)
        {
            return Err(dispatch::Error::STALE);
        }
        if parts.bss.group.is_some() {
            match group_owner::Owner::retire(&mut parts.bss.group, parts.radio) {
                Ok(()) => (),
                Err(dispatch::Error::BUSY) => return Ok(Drain::Pending),
                Err(error) => return Err(error),
            }
        }
        if !parts.radio.drained() {
            return Ok(Drain::Pending);
        }
        let ap = parts.bss.ap_mut().map_err(rejected)?;
        // SAFETY: STOP owns the exclusive AP reservation. Its exact endpoint
        // joined host TX/RX outside Core. All remote peers, key transactions,
        // group queues, TX credits and management flights have retired. This
        // is the firmware beacon path with no host beacon worker. The original
        // VDEV and self peer remain live for DOWN and STOP acknowledgements.
        unsafe { ap.drained(runtime) }.map_err(rejected)?;
        Ok(Drain::Ready)
    }

    /// Derive the visible channel and SSID from the committed shared
    /// configuration. A pending SET_WIPHY is not a running AP.
    pub(super) fn report_ap<'a>(&'a self, report: &mut dispatch::replies::Interface<'a>) {
        if self.closed {
            return;
        }
        let Ok(bss) = self.accounting.bss(report.view.id) else {
            return;
        };
        if !bss.closed()
            && let Ok(ap) = bss.ap()
            && let Ok(data) = ap.data()
            && let Some(config) = data.link.active()
        {
            report.ssid = ap.ssid();
            report.channel = Some(config.channel.request.channel);
        }
    }

    pub(super) fn ap_state(&self, target: Target) -> dispatch::ApState {
        use dispatch::ApState;
        use wireless_mac80211::ap::lifecycle::Phase;
        let Some(bss) = self
            .accounting
            .bsses
            .iter()
            .flatten()
            .find(|bss| bss.id() == target.id())
        else {
            return ApState::Idle;
        };
        if self.closed || bss.closed() {
            return ApState::Busy;
        }
        match bss.ap().and_then(|ap| ap.phase()) {
            Ok(Phase::Running) => ApState::Running,
            Ok(Phase::Stopped) => ApState::Idle,
            _ => ApState::Busy,
        }
    }

    /// Advance the original shared AP ticket through firmware acknowledgement
    /// and inventory publication. STOP must first complete the drain barrier.
    #[inline(never)]
    pub(super) fn advance_ap<P: htc::Protocol, I: ProfileSource>(
        &mut self,
        runtime: &Runtime<'_, P>,
        registry: &mut Registry<'_, I>,
        firmware: &crate::regulatory_control::Owner,
        target: Target,
    ) -> Outcome<crate::ap_control::Progress> {
        if self.closed || runtime.controller.boot() != self.boot || target.id().wiphy() != self.id {
            return Err(Failure::Dispatch(dispatch::Error::STALE));
        }
        let bss = self
            .accounting
            .bsses
            .iter_mut()
            .flatten()
            .find(|bss| bss.id() == target.id() && !bss.closed())
            .ok_or(Failure::Kernel(ENODEV))?;
        let active = self
            .rf
            .as_mut()
            .ok_or(Failure::Dispatch(dispatch::Error::PERMISSION))?;
        let (_, mut rf) = active.owner().map_err(Failure::Kernel)?;
        let mut authority = Authority {
            registry,
            rf: &mut rf,
            firmware,
        };
        let progress = bss.ap_mut()?.advance(runtime, &mut authority)?;
        if progress == crate::ap_control::Progress::Complete {
            bss.complete_ap(runtime, &mut authority)?;
        }
        Ok(progress)
    }
}
