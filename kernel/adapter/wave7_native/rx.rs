// SPDX-License-Identifier: GPL-2.0-only
//! Boot-local raw RX handoff. The NAPI side captures only owned packet bytes,
//! compact metadata, and a lifetime epoch; Core-side code resolves peers.

use core::num::NonZeroUsize;
use core::sync::atomic::{AtomicU64, Ordering};
use kernel::prelude::*;
use kernel::{
    sync::{Arc, lock::Lock},
    workqueue::{DelayedWork, WorkItem},
};
use wireless_ath12k::{
    rx_admission::MichaelStatus, rx_compact::Metadata, rx_msdu::Chain, transport::BootIdentity,
};

use super::super::{
    irq_lock::{IrqSave, flush, reschedule},
    wireless_core::Arena,
};
use super::super::{packets::RxPacket, rx_skb::CpuSlots};
use wireless_ath12k::rx_delivery::{Queue, Rejected};

/// Even values are stable generations; odd values mean an owner transition
/// is in progress. Exhaustion leaves the guard permanently busy.
pub(crate) struct Guard(AtomicU64);

/// Stable boot-local generation captured by an RX callback.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Epoch(u64);

/// RAII transition. Dropping it advances the generation and reopens capture.
pub(crate) struct Transition<'a>(&'a Guard, u64);

impl Guard {
    pub(crate) const fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    /// Return the current stable generation, or `None` during mutation or
    /// after generation exhaustion.
    pub(crate) fn snapshot(&self) -> Option<Epoch> {
        let value = self.0.load(Ordering::Acquire);
        (value & 1 == 0 && value <= u64::MAX - 1).then_some(Epoch(value))
    }

    /// Begin an owner mutation under Core serialization. Overflow fails
    /// closed by permanently leaving the guard busy.
    pub(crate) fn begin(&self) -> Result<Transition<'_>> {
        let current = self.0.load(Ordering::Acquire);
        if current & 1 != 0 {
            return Err(EBUSY);
        }
        if current > u64::MAX - 3 {
            self.0.store(u64::MAX, Ordering::Release);
            return Err(EOVERFLOW);
        }
        self.0
            .compare_exchange(current, current | 1, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| EBUSY)?;
        Ok(Transition(self, current))
    }

    /// Require exact equality with the capture-time stable generation.
    pub(crate) fn matches(&self, epoch: Epoch) -> bool {
        self.0.load(Ordering::Acquire) == epoch.0
    }
}

impl Drop for Transition<'_> {
    fn drop(&mut self) {
        self.0.0.store(self.1 + 2, Ordering::Release);
    }
}

/// Independently owned raw MPDU. It intentionally has no peer binding yet;
/// the Core worker must validate `epoch` before resolving firmware IDs.
pub(crate) struct Raw {
    pub(crate) boot: BootIdentity,
    pub(crate) epoch: Epoch,
    pub(crate) metadata: Metadata,
    pub(crate) packet: Chain<RxPacket, CpuSlots>,
}

impl Raw {
    /// Detach every CPU buffer using atomic allocation for a bounded worker
    /// handoff. On failure packet owners retire through normal Drop.
    pub(crate) fn capture(
        boot: BootIdentity,
        epoch: Epoch,
        packet: wireless_ath12k::rx_msdu::Packet<'_, RxPacket>,
        metadata: Metadata,
    ) -> Result<Self> {
        let packet = CpuSlots::detach(packet)?;
        Ok(Self {
            boot,
            epoch,
            metadata,
            packet,
        })
    }
}

pub(crate) trait Sink: Send + Sync + 'static {
    /// Process one detached packet in process context.
    fn deliver(&self, raw: Raw);
}

impl<T: Sink + ?Sized> Sink for Arc<T> {
    fn deliver(&self, raw: Raw) {
        (**self).deliver(raw);
    }
}

struct State {
    queue: Queue<Raw, Arena<Option<Raw>>>,
    armed: bool,
    closed: bool,
}

/// Bounded NAPI-to-process handoff. Packet destruction and all peer/key
/// lookup happen after releasing the IRQ-save queue lock.
#[pin_data]
pub(crate) struct Worker<S: Sink> {
    boot: BootIdentity,
    sink: S,
    budget: NonZeroUsize,
    #[pin]
    state: Lock<State, IrqSave>,
    #[pin]
    work: DelayedWork<Self>,
}

kernel::impl_has_delayed_work! {
    impl{S: Sink} HasDelayedWork<Worker<S>> for Worker<S> { self.work }
}

pub(crate) enum Rejection {
    Foreign(Raw),
    Queue(Rejected<Raw>),
}

impl<S: Sink> Worker<S> {
    pub(crate) fn allocate(
        boot: BootIdentity,
        count: NonZeroUsize,
        budget: NonZeroUsize,
        sink: S,
    ) -> Result<Arc<Self>> {
        let queue = Queue::new(Arena::allocate(count.get(), || None)?).map_err(|_| EINVAL)?;
        Arc::pin_init(
            pin_init!(Self {
                boot, sink, budget,
                state <- Lock::new(State { queue, armed: false, closed: false }, kernel::c_str!("wave7-raw-rx"), kernel::static_lock_class!()),
                work <- DelayedWork::new(kernel::c_str!("wave7-raw-rx-work"), kernel::static_lock_class!(), kernel::c_str!("wave7-raw-rx-delay"), kernel::static_lock_class!()),
            }),
            GFP_KERNEL,
        )
    }

    pub(crate) fn push(this: &Arc<Self>, raw: Raw) -> core::result::Result<(), Rejection> {
        if raw.boot != this.boot {
            return Err(Rejection::Foreign(raw));
        }
        let mut state = this.state.lock();
        if state.closed {
            return Err(Rejection::Queue(Rejected::Closed(raw)));
        }
        state.queue.push(raw).map_err(Rejection::Queue)?;
        if !state.armed {
            state.armed = true;
            reschedule(this.clone(), 0);
        }
        Ok(())
    }

    pub(crate) fn close_join(this: &Arc<Self>) -> Result {
        {
            let mut state = this.state.lock();
            state.closed = true;
        }
        flush(&this.work);
        loop {
            let next = {
                let mut state = this.state.lock();
                if state.armed {
                    return Err(EBUSY);
                }
                state.queue.discard()
            };
            let Some(raw) = next else {
                return Ok(());
            };
            drop(raw);
        }
    }
}

impl<S: Sink> WorkItem for Worker<S> {
    type Pointer = Arc<Self>;

    fn run(this: Arc<Self>) {
        for _ in 0..this.budget.get() {
            let raw = {
                let mut state = this.state.lock();
                if state.closed {
                    break;
                }
                state.queue.pop()
            };
            let Some(raw) = raw else {
                break;
            };
            this.sink.deliver(raw);
        }
        let mut state = this.state.lock();
        if state.closed || state.queue.is_empty() {
            state.armed = false;
        } else {
            // Reserve the next invocation before close_join can seal the
            // queue. Otherwise a single flush can miss this reschedule.
            reschedule(this.clone(), 0);
        }
    }
}

use crate::{
    crypto::Key,
    data_vdev, genl, peer_group, rx_skb,
    wave7_control::{Ap, ApPeer},
    wave7_datapath::{ap_owner, receive},
};
use wireless_ath12k::{
    rx_admission::{KeyTables, Policy},
    rx_wire::MetadataVersion,
};
use wireless_cfg80211::{dispatch, runtime::control_port::Receive};
use wireless_mac80211::rx_data::{AggregateFormat, Role};

impl super::Device {
    /// Resolve, assemble, authenticate and commit one ordered AP data MPDU.
    /// All original peer/key owners remain under Core until Ethernet enqueue
    /// and counters are committed; the returned publication holds no peer.
    #[inline(never)]
    pub(super) fn receive_raw(
        &mut self,
        runtime: &super::hif_start::Runtime<'_, super::Protocol>,
        registry: &mut wireless_cfg80211::inventory::Registry<'_, super::Published>,
        raw: Raw,
    ) -> wireless_cfg80211::dispatch::Result<
        Option<super::super::wave7_datapath::receive::Publication<super::data::HostTx>>,
    > {
        if raw.boot != self.member.boot() || !self.command_open() {
            return Err(dispatch::Error::STALE);
        }
        let mutation = self.peer_mutation_interface();
        let version = runtime
            .controller
            .radio_ready()
            .map_err(|_| dispatch::Error::PROTOCOL)?
            .ok_or(dispatch::Error::NO_DEVICE)?
            .plan()
            .resources()
            .metadata();
        let lookup = runtime.controller.peers().with_peers(|peers| {
            let peers = peers.ok_or(dispatch::Error::NO_DEVICE)?;
            super::super::rx_skb::Queued::lookup_any(&raw.packet, raw.metadata, version, peers)
                .map_err(|_| dispatch::Error::INVALID)
        })?;
        let resolved = lookup.peer();
        let data = self.data.as_deref_mut().ok_or(dispatch::Error::NO_DEVICE)?;
        let (bsses, peers, rf) = data.management_parts()?;
        let bss = bsses
            .iter_mut()
            .flatten()
            .find(|bss| !bss.closed() && bss.target() == resolved.spec.vif)
            .ok_or(dispatch::Error::STALE)?;
        if mutation == Some(bss.id()) {
            return Err(dispatch::Error::BUSY);
        }
        let target = bss.target();
        let remote = peers
            .iter_mut()
            .flatten()
            .find(|peer| {
                peer.control.target() == target
                    && peer.control.address() == resolved.spec.address
                    && peer.control.identity().station() == resolved.station
            })
            .ok_or(dispatch::Error::NOT_CONNECTED)?;
        let host = bss.host().cloned().ok_or(dispatch::Error::NO_DEVICE)?;
        let ap = bss.ap_mut().map_err(super::commands::rejected)?;
        let super::ap::Remote {
            control,
            data: owner_slot,
            rx: collector,
            measurements,
        } = &mut **remote;
        let owner = owner_slot
            .as_deref_mut()
            .ok_or(dispatch::Error::NOT_CONNECTED)?;
        let (scope, vdev) = receive_scope(control, ap, owner, registry)?;
        let local = vdev.address();
        let (port, cleartext) = scope.policy();
        let destination = super::super::rx_skb::Destination {
            scope: &scope,
            vdev,
            align64: crate::genl::align64(),
        };
        let policy = Policy {
            role: Role::AccessPoint,
            local,
            port,
            cleartext,
            four_address: false,
            direct_link_peer: false,
        };
        let (_, mut rf) = rf
            .owner()
            .map_err(|error| dispatch::Error::platform(error.to_errno()))?;
        let mut authority = super::super::ap_control::Authority {
            registry,
            rf: &mut rf,
            firmware: &*self.firmware,
        };
        let current = control
            .receive_policy(ap, runtime, &mut authority)
            .map_err(super::commands::rejected)?;
        if current != scope.policy() {
            return Err(dispatch::Error::STALE);
        }
        let pairwise = owner.keys_mut()?;
        let group = ap.group_receive_keys().ok_or(dispatch::Error::BUSY)?;
        let mut tables = KeyTables {
            pairwise: Some(pairwise),
            group: Some(group),
        };
        let Some(publication) = deliver(
            raw,
            version,
            collector,
            runtime.controller.peers(),
            &mut tables,
            policy,
            &destination,
            &host,
            self.service
                .as_ref()
                .ok_or(dispatch::Error::NO_DEVICE)?
                .publisher(),
        )?
        else {
            return Ok(None);
        };
        let bytes = u32::try_from(publication.report().ethernet_bytes)
            .map_err(|_| dispatch::Error::PROTOCOL)?;
        if bytes != 0 {
            measurements.receive(bytes);
        }
        Ok(Some(publication))
    }
}

/// Keep the producer projection and the authenticated control-port scope
/// separate from the MPDU collector and replay scratch.
#[inline(never)]
fn receive_scope(
    control: &ApPeer,
    ap: &Ap,
    owner: &ap_owner::Owner<Key>,
    registry: &wireless_cfg80211::inventory::Registry<'_, super::Published>,
) -> dispatch::Result<(Receive<'static>, data_vdev::Binding)> {
    let peer = control.data(ap).map_err(super::commands::rejected)?;
    let (shared, ap_binding, vdev) = ap.receive_parts().map_err(super::commands::rejected)?;
    let link = owner
        .link(shared, peer.station, peer.port, ap_binding, vdev, peer.physical)
        .map_err(|_| dispatch::Error::STALE)?;
    let scope = ap
        .control_port()
        .map_err(super::commands::rejected)?
        .receive(registry, &link.shared)
        .map_err(|_| dispatch::Error::STALE)?
        .into_owned_ap()
        .ok_or(dispatch::Error::STALE)?;
    Ok((scope, vdev))
}

#[inline(never)]
fn collect(
    raw: Raw,
    version: MetadataVersion,
    peers: &peer_group::Group,
    tables: &KeyTables<'_, Key>,
    collector: &mut rx_skb::Collector,
) -> dispatch::Result<Option<rx_skb::Complete>> {
    let queued = rx_skb::Queued::capture_owned(raw.packet, raw.metadata, version, peers, tables)
        .map_err(|_| dispatch::Error::PERMISSION)?;
    let collected = collector
        .push(queued)
        .map_err(|_| dispatch::Error::INVALID)?;
    Ok(collected.complete)
}

/// Keep the large assembly result out of the route and replay frames.
#[inline(never)]
fn deliver(
    raw: Raw,
    version: MetadataVersion,
    collector: &mut rx_skb::Collector,
    peers: &peer_group::Group,
    tables: &mut KeyTables<'_, Key>,
    policy: Policy,
    destination: &rx_skb::Destination<'_>,
    host: &super::ap::Host,
    publisher: genl::Publisher,
) -> dispatch::Result<Option<receive::Publication<super::data::HostTx>>> {
    match collect(raw, version, peers, tables, collector)? {
        None => Ok(None),
        Some(complete) => publish(
            complete,
            peers,
            tables,
            policy,
            destination,
            host,
            publisher,
        )
        .map(Some),
    }
}

#[inline(never)]
fn publish(
    complete: rx_skb::Complete,
    peers: &peer_group::Group,
    tables: &mut KeyTables<'_, Key>,
    policy: Policy,
    destination: &rx_skb::Destination<'_>,
    host: &super::ap::Host,
    publisher: genl::Publisher,
) -> dispatch::Result<receive::Publication<super::data::HostTx>> {
    let activation = host.endpoint.active().ok_or(dispatch::Error::STALE)?;
    let mut batch = rx_skb::prepare_mpdu(
        complete,
        peers,
        tables,
        policy,
        &mut NoStrippedMichael,
        AggregateFormat::Plain,
        destination,
    );
    // Borrow the single large result in place and transfer only its
    // owned frame list after the final identity check.
    receive::prepare_live(
        batch.as_mut().map_err(|_| dispatch::Error::PERMISSION)?,
        activation,
        peers,
        tables,
        policy,
        destination,
        &host.endpoint,
        publisher,
        &host.net,
    )
    .map_err(|_| dispatch::Error::STALE)
}

struct NoStrippedMichael;

impl<K> wireless_ath12k::rx_admission::MichaelVerifier<K> for NoStrippedMichael {
    fn verify_stripped(
        &mut self,
        _: &wireless_ath12k::rx_admission::Part<'_>,
        _: &K,
    ) -> MichaelStatus {
        MichaelStatus::Unavailable
    }
}
