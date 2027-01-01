// SPDX-License-Identifier: GPL-2.0-only
//! Boot-local raw RX handoff. The NAPI side captures only owned packet bytes,
//! compact metadata, and a lifetime epoch; Core-side code resolves peers.

use core::num::NonZeroUsize;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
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
pub(crate) struct Guard {
    generation: AtomicU64,
    pauses: AtomicUsize,
    publications: AtomicUsize,
}

/// Stable boot-local generation captured by an RX callback.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Epoch(u64);

/// RAII transition. Dropping it advances the generation and reopens capture.
pub(crate) struct Transition<'a>(&'a Guard, u64);

/// Owned radio-wide receive pause retained across asynchronous REO BA work.
/// Service mutations may still advance the ordinary generation while this
/// pause is held; raw packets remain blocked by the independent pause count.
pub(crate) struct Pause(Arc<Guard>);

/// A pre-pause RX publication which still owns its out-of-Core tail.
/// Keep it until `Publication::finish` has completed or retired the result.
pub(crate) struct InFlight(Arc<Guard>);

impl Guard {
    pub(crate) const fn new() -> Self {
        Self {
            generation: AtomicU64::new(0),
            pauses: AtomicUsize::new(0),
            publications: AtomicUsize::new(0),
        }
    }

    /// Return the current stable generation, or `None` during mutation or
    /// after generation exhaustion.
    pub(crate) fn snapshot(&self) -> Option<Epoch> {
        if self.pauses.load(Ordering::Acquire) != 0 {
            return None;
        }
        let value = self.generation.load(Ordering::Acquire);
        (value & 1 == 0
            && value <= u64::MAX - 1
            && self.pauses.load(Ordering::Acquire) == 0)
            .then_some(Epoch(value))
    }

    /// Begin an owner mutation under Core serialization. Overflow fails
    /// closed by permanently leaving the guard busy.
    pub(crate) fn begin(&self) -> Result<Transition<'_>> {
        let current = self.generation.load(Ordering::Acquire);
        if current & 1 != 0 {
            return Err(EBUSY);
        }
        if current > u64::MAX - 3 {
            self.generation.store(u64::MAX, Ordering::Release);
            return Err(EOVERFLOW);
        }
        self.generation
            .compare_exchange(current, current | 1, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| EBUSY)?;
        Ok(Transition(self, current))
    }

    /// Pause raw receive admission across an asynchronous hardware operation.
    /// Acquisition invalidates packets captured before the pause. The caller
    /// must hold Core serialization so any publication already inside Core
    /// completes before this barrier is installed.
    pub(crate) fn pause(this: &Arc<Self>) -> Result<Pause> {
        let mut pauses = this.pauses.load(Ordering::Acquire);
        loop {
            let next = pauses.checked_add(1).ok_or(EOVERFLOW)?;
            match this.pauses.compare_exchange_weak(
                pauses,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(current) => pauses = current,
            }
        }

        let result = loop {
            let current = this.generation.load(Ordering::Acquire);
            if current & 1 != 0 {
                break Err(EBUSY);
            }
            let Some(next) = current
                .checked_add(2)
                .filter(|next| *next <= u64::MAX - 1)
            else {
                this.generation.store(u64::MAX, Ordering::Release);
                break Err(EOVERFLOW);
            };
            match this.generation.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break Ok(()),
                Err(_) => continue,
            }
        };
        if let Err(error) = result {
            this.pauses.fetch_sub(1, Ordering::AcqRel);
            return Err(error);
        }
        Ok(Pause(this.clone()))
    }

    /// Retain the publication tail for one exact current RX epoch. Acquire
    /// this under Core before returning a deferred publication to its sink.
    pub(crate) fn retain(this: &Arc<Self>, epoch: Epoch) -> Result<InFlight> {
        if !this.matches(epoch) {
            return Err(EBUSY);
        }
        let mut current = this.publications.load(Ordering::Acquire);
        loop {
            let next = current.checked_add(1).ok_or(EOVERFLOW)?;
            match this.publications.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(value) => current = value,
            }
        }
        if !this.matches(epoch) {
            this.publications.fetch_sub(1, Ordering::AcqRel);
            return Err(EBUSY);
        }
        Ok(InFlight(this.clone()))
    }

    /// Require exact equality with the capture-time stable generation.
    pub(crate) fn matches(&self, epoch: Epoch) -> bool {
        self.pauses.load(Ordering::Acquire) == 0
            && self.generation.load(Ordering::Acquire) == epoch.0
            && self.pauses.load(Ordering::Acquire) == 0
    }

    /// Read the publication tail count after leaving Core. This is the
    /// drain predicate for the radio-wide asynchronous BA pause.
    pub(crate) fn publications_drained(&self) -> bool {
        self.publications.load(Ordering::Acquire) == 0
    }
}

impl Drop for Transition<'_> {
    fn drop(&mut self) {
        self.0.generation.store(self.1 + 2, Ordering::Release);
    }
}

impl Drop for Pause {
    fn drop(&mut self) {
        let guard = &self.0;
        loop {
            let current = guard.generation.load(Ordering::Acquire);
            if current & 1 != 0 || current == u64::MAX {
                break;
            }
            let Some(next) = current.checked_add(2).filter(|next| *next <= u64::MAX - 1) else {
                guard.generation.store(u64::MAX, Ordering::Release);
                break;
            };
            if guard
                .generation
                .compare_exchange_weak(current, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                break;
            }
        }
        let previous = guard.pauses.fetch_sub(1, Ordering::AcqRel);
        if previous == 0 {
            guard.pauses.store(usize::MAX, Ordering::Release);
            guard.generation.store(u64::MAX, Ordering::Release);
        }
    }
}

impl Pause {
    /// Whether every publication admitted before this pause has completed
    /// its out-of-Core transport tail. Call or poll only outside Core.
    pub(crate) fn drained(&self) -> bool {
        self.0.publications.load(Ordering::Acquire) == 0
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        let previous = self.0.publications.fetch_sub(1, Ordering::AcqRel);
        if previous == 0 {
            self.0.publications.store(usize::MAX, Ordering::Release);
            self.0.generation.store(u64::MAX, Ordering::Release);
        }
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
    /// Process the first detached packet, optionally taking more from
    /// this invocation's bounded FIFO budget. Never wait for new work.
    fn deliver(&self, raw: Raw, pending: &mut Pending<'_>);
}

impl<T: Sink + ?Sized> Sink for Arc<T> {
    fn deliver(&self, raw: Raw, pending: &mut Pending<'_>) {
        (**self).deliver(raw, pending);
    }
}

struct State {
    queue: Queue<Raw, Arena<Option<Raw>>>,
    armed: bool,
}

/// Keep control-plane wait bounded even when NAPI refills the FIFO faster
/// than we consume it. One packet is checked out at a time. The IRQ-save
/// lock protects only the pop, never the processing or a packet's Drop.
const MAX_BURST: usize = 4;

pub(crate) struct Pending<'a> {
    state: &'a Lock<State, IrqSave>,
    left: usize,
}

impl Pending<'_> {
    // Keep the IRQ-save guard and the popped packet off the admission
    // frame, which already carries the current packet and its result.
    #[inline(never)]
    pub(super) fn take_next(&mut self) -> Option<Raw> {
        let next = self.left.checked_sub(1)?;
        let mut state = self.state.lock();
        let packet = state.queue.pop()?;
        self.left = next;
        Some(packet)
    }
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
                state <- Lock::new(State { queue, armed: false }, kernel::c_str!("wave7-raw-rx"), kernel::static_lock_class!()),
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
        state.queue.push(raw).map_err(Rejection::Queue)?;
        if !state.armed {
            state.armed = true;
            reschedule(this.clone(), 0);
        }
        Ok(())
    }

    pub(crate) fn close_join(this: &Arc<Self>) -> Result {
        // The FIFO owns admission. Its discard path is available only
        // after close, even when the process consumer is already idle.
        this.state.lock().queue.close();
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
        let mut remaining = this.budget.get();
        while remaining != 0 {
            let limit = remaining.min(MAX_BURST);
            let mut pending = Pending {
                state: &this.state,
                left: limit,
            };
            let Some(raw) = pending.take_next() else {
                break;
            };
            this.sink.deliver(raw, &mut pending);
            remaining -= limit - pending.left;
        }
        let mut state = this.state.lock();
        if state.queue.closed() || state.queue.is_empty() {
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
use wireless_ath12k::{reo, rx_admission::{KeyTables, Policy}};
use wireless_cfg80211::{dispatch, runtime::control_port::Receive};
use wireless_mac80211::rx_data::{AggregateFormat, Port, Role};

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
        let version = runtime
            .controller
            .radio_ready()
            .map_err(|_| dispatch::Error::PROTOCOL)?
            .ok_or(dispatch::Error::NO_DEVICE)?
            .plan()
            .resources()
            .metadata();
        rx_skb::Prepared::with_packet(
            raw.packet,
            &raw.metadata,
            version,
            runtime.controller.peers(),
            raw.epoch.0,
            |prepared| self.receive_checked(runtime, registry, prepared),
        )
        .map_err(|_| dispatch::Error::INVALID)?
    }

    #[inline(never)]
    fn receive_checked(
        &mut self,
        runtime: &super::hif_start::Runtime<'_, super::Protocol>,
        registry: &mut wireless_cfg80211::inventory::Registry<'_, super::Published>,
        prepared: rx_skb::Prepared<'_>,
    ) -> wireless_cfg80211::dispatch::Result<
        Option<super::super::wave7_datapath::receive::Publication<super::data::HostTx>>,
    > {
        let mutation = self.peer_mutation_interface();
        let resolved = prepared.peer();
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
        let physical = control
            .data(ap)
            .map_err(super::commands::rejected)?
            .physical;
        let group = ap.group_receive_keys().ok_or(dispatch::Error::BUSY)?;
        let mut tables = KeyTables {
            pairwise: Some(pairwise),
            group: Some(group),
        };
        // This terminal MSDU can contribute rate metadata only if the
        // collector and the original association admit the whole MPDU.
        let rate = prepared.metadata().msdu.rate_sample();
        let Some(publication) = deliver(
            prepared,
            collector,
            physical,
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
        let report = publication.report();
        if report.ethernet != 0 {
            let packets = u32::try_from(report.ethernet).map_err(|_| dispatch::Error::PROTOCOL)?;
            measurements.receive(packets, report.ethernet_bytes, rate);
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
fn collect<'a>(
    prepared: rx_skb::Prepared<'_>,
    physical: &super::super::data_peer::Owner,
    peers: &peer_group::Group,
    tables: &KeyTables<'_, Key>,
    collector: &'a mut rx_skb::Collector,
    port: Port,
) -> dispatch::Result<Option<rx_skb::Ready<'a>>> {
    let epoch = prepared.epoch();
    let queued = match prepared.capture(peers, tables, collector) {
        Ok(queued) => queued,
        Err(_) => {
            // A rejected part invalidates any earlier pieces of this MPDU.
            collector.clear();
            return Err(dispatch::Error::PERMISSION);
        }
    };
    collect_queued(queued, physical, collector, port, epoch)
}

// Keep the binding and metadata copies used for A-MSDU admission out
// of the frame holding the capture result.
#[inline(never)]
fn collect_queued<'a>(
    queued: rx_skb::Queued,
    physical: &super::super::data_peer::Owner,
    collector: &'a mut rx_skb::Collector,
    port: Port,
    epoch: u64,
) -> dispatch::Result<Option<rx_skb::Ready<'a>>> {
    let metadata = queued.metadata();
    let permitted = match queued
        .binding()
        .native_ap_amsdu(&metadata, port, collector.parts())
    {
        Ok(None) => true,
        Ok(Some(tid)) => reo::Tid::new(tid.get())
            .and_then(|tid| physical.queue(tid))
            .and_then(reo::Queue::agreement)
            .is_some_and(|agreement| agreement.tid() == tid && agreement.amsdu()),
        Err(_) => false,
    };
    if !permitted {
        collector.clear();
        return Err(dispatch::Error::PERMISSION);
    }
    collector
        .push_live(queued, epoch)
        .map_err(|_| dispatch::Error::INVALID)
}

/// Keep the large assembly result out of the route and replay frames.
#[inline(never)]
fn deliver(
    prepared: rx_skb::Prepared<'_>,
    collector: &mut rx_skb::Collector,
    physical: &super::super::data_peer::Owner,
    peers: &peer_group::Group,
    tables: &mut KeyTables<'_, Key>,
    policy: Policy,
    destination: &rx_skb::Destination<'_>,
    host: &super::ap::Host,
    publisher: genl::Publisher,
) -> dispatch::Result<Option<receive::Publication<super::data::HostTx>>> {
    match collect(prepared, physical, peers, tables, collector, policy.port)? {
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
    complete: rx_skb::Ready<'_>,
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
