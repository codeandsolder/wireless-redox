// SPDX-License-Identifier: GPL-2.0-only
//! Deferred RX publication through the original endpoint and namespace.
//!
//! Capture and revalidate the original peer/key proof under physical
//! serialization, then publish in process context after releasing every
//! physical lock. The shared control owner remains serialized.

use super::super::{
    genl, hif_start, htc,
    irq_lock::{IrqSave, flush, reschedule},
    netdev,
    production_core::Core,
    rx_skb,
    wireless_core::Arena,
    wlfw_group::Group,
};
use core::num::NonZeroUsize;
use kernel::{
    prelude::*,
    sync::{Arc, lock::Lock},
    workqueue::{DelayedWork, WorkItem},
};
use wireless_ath12k::{
    htt::umac_recovery::{Completed, StagePermit},
    peer::Registry,
    rx_admission::{KeyTables, Policy},
    rx_delivery::{Queue, Rejected},
    transport::BootIdentity,
};
use wireless_cfg80211::{
    dispatch,
    endpoint::Activation,
    inventory::{self, ProfileSource, WiphyId},
};

/// Owned admitted MPDU, including all page-pool references and replay proof.
/// Its activation must be captured from the actual original endpoint before
/// the deferred work is scheduled, never reconstructed at delivery.
pub(crate) struct Deferred {
    activation: Activation<inventory::Activation>,
    batch: rx_skb::Batch,
}

/// Whole admitted MPDU, qualified under its original live key/peer lock.
/// The caller must retain shared policy serialization through publication.
#[must_use = "publish or retire the original RX owners"]
pub(crate) struct Validated {
    deferred: Deferred,
    port: wireless_mac80211::rx_data::Port,
}

#[derive(Default, Debug)]
pub(crate) struct Report {
    pub ethernet: usize,
    pub ethernet_bytes: u64,
    pub netlink: usize,
    pub rejected: usize,
    pub notification_error: Option<dispatch::Error>,
}

impl Deferred {
    pub(crate) fn new(
        activation: Activation<inventory::Activation>,
        batch: rx_skb::Batch,
    ) -> core::result::Result<Self, rx_skb::DeliveryError> {
        if activation.route() != batch.activation() {
            return Err(dispatch::Error::STALE.into());
        }
        Ok(Self { activation, batch })
    }

    pub(crate) const fn activation(&self) -> Activation<inventory::Activation> {
        self.activation
    }

    pub(crate) fn boot(&self) -> BootIdentity {
        self.batch.binding.peer().spec.vif.radio.boot
    }

    /// Validate the original arrival-time security proof without modifying
    /// replay twice. The short physical registry/key lock must end before
    /// calling Validated::prepare.
    pub(crate) fn validate<K>(
        self,
        registry: &Registry<'_>,
        tables: &KeyTables<'_, K>,
        current: Policy,
        destination: &rx_skb::Destination<'_>,
    ) -> core::result::Result<Validated, (rx_skb::DeliveryError, Self)> {
        match self
            .batch
            .revalidate(registry, tables, current, destination)
        {
            Ok(port) => Ok(Validated {
                deferred: self,
                port,
            }),
            Err(error) => Err((error, self)),
        }
    }
}

/// Retain the already qualified control events, original namespace and
/// endpoint across the out-of-Core transport phase. A closed or replaced
/// activation rejects the whole remaining set. No second payload copy.
pub(crate) struct Publication<C: netdev::Transmit<Route = inventory::Activation>> {
    report: Report,
    control: KVec<rx_skb::ControlFrame>,
    endpoint: Arc<netdev::Endpoint<C>>,
    activation: Activation<inventory::Activation>,
    publisher: genl::Publisher,
    namespace: genl::Net,
}

impl Validated {
    /// Commit the original receive admission under Core and after physical
    /// locks have ended. Ethernet enqueue is asynchronous; retain encoded
    /// control frames for the separate process transport phase.
    pub(crate) fn prepare<C: netdev::Transmit<Route = inventory::Activation>>(
        self,
        endpoint: &Arc<netdev::Endpoint<C>>,
        publisher: genl::Publisher,
        namespace: &genl::Net,
    ) -> core::result::Result<Publication<C>, rx_skb::DeliveryError> {
        let Self { deferred, port } = self;
        prepare_frames(
            deferred.activation,
            deferred.batch.frames,
            port,
            endpoint,
            publisher,
            namespace,
        )
    }
}

/// The synchronous AP worker still holds Core and the original key tables.
/// Check the exact activation and the same peer/key proof as a deferred
/// batch, while retaining the large batch in place across the short lock.
#[inline(never)]
pub(crate) fn prepare_live<C: netdev::Transmit<Route = inventory::Activation>, K>(
    batch: &mut rx_skb::Batch,
    activation: Activation<inventory::Activation>,
    peers: &super::super::peer_group::Group,
    tables: &KeyTables<'_, K>,
    policy: Policy,
    destination: &rx_skb::Destination<'_>,
    endpoint: &Arc<netdev::Endpoint<C>>,
    publisher: genl::Publisher,
    namespace: &genl::Net,
) -> core::result::Result<Publication<C>, rx_skb::DeliveryError> {
    if activation.route() != batch.activation() {
        return Err(dispatch::Error::STALE.into());
    }
    let port = peers.with_peers(|physical| {
        let physical = physical.ok_or(ENODEV)?;
        batch.revalidate(physical, tables, policy, destination)
    })?;
    prepare_frames(
        activation,
        core::mem::replace(&mut batch.frames, rx_skb::Deliveries::new()),
        port,
        endpoint,
        publisher,
        namespace,
    )
}

#[inline(never)]
fn prepare_frames<C: netdev::Transmit<Route = inventory::Activation>>(
    activation: Activation<inventory::Activation>,
    frames: rx_skb::Deliveries,
    port: wireless_mac80211::rx_data::Port,
    endpoint: &Arc<netdev::Endpoint<C>>,
    publisher: genl::Publisher,
    namespace: &genl::Net,
) -> core::result::Result<Publication<C>, rx_skb::DeliveryError> {
    let mut control = KVec::new();
    let report = endpoint.with_receive(activation, |receive| {
        let mut report = Report::default();
        for delivery in frames.into_frames() {
            if !delivery.allowed(port) {
                report.rejected += 1;
                continue;
            }
            match delivery {
                rx_skb::Delivery::Ethernet(frame) => {
                    let bytes = frame.len();
                    // SAFETY: with_receive retains the original device;
                    // netif_rx queues the skb, never calls Core inline.
                    let accepted = unsafe { frame.enqueue(receive.device()) } == 0;
                    receive.account(bytes, accepted);
                    if accepted {
                        report.ethernet += 1;
                        report.ethernet_bytes = report
                            .ethernet_bytes
                            .saturating_add(u64::try_from(bytes).unwrap_or(u64::MAX));
                    } else {
                        report.rejected += 1;
                    }
                }
                rx_skb::Delivery::Netlink(frame) => {
                    if control.push(frame, GFP_KERNEL).is_err() {
                        report.rejected += 1;
                        report.notification_error = Some(dispatch::Error::NO_MEMORY);
                    }
                }
            }
        }
        report
    })?;
    Ok(Publication {
        report,
        control,
        endpoint: endpoint.clone(),
        activation,
        publisher,
        namespace: namespace.clone(),
    })
}

impl<C: netdev::Transmit<Route = inventory::Activation>> Publication<C> {
    pub(crate) const fn report(&self) -> &Report {
        &self.report
    }

    /// Ethernet has already been enqueued and accounted for. Only a
    /// control notification needs to retain an out-of-Core permit.
    pub(crate) fn needs_notification(&self) -> bool {
        !self.control.is_empty()
    }

    /// The original shared control lock has ended. The receive activation
    /// is joined with endpoint close, and the original socket incarnation
    /// is checked by the transport. Every message has one attempt only.
    #[inline(never)]
    pub(crate) fn finish(self) -> Report {
        let Self {
            mut report,
            control,
            endpoint,
            activation,
            publisher,
            namespace,
        } = self;
        if control.is_empty() {
            return report;
        }
        let count = control.len();
        if endpoint
            .with_receive(activation, |_| {
                for frame in control {
                    match publisher.notify(Some(&namespace), frame.event, &frame.output) {
                        Ok(()) => report.netlink += 1,
                        Err(error) => {
                            report.rejected += 1;
                            report.notification_error = Some(error);
                        }
                    }
                }
            })
            .is_err()
        {
            report.rejected += count;
            report.notification_error = Some(dispatch::Error::STALE);
        }
        report
    }
}

/// Original frontend consumes a complete captured batch in process context.
/// It may obtain physical validation briefly, but must release all physical
/// locks before calling Validated::prepare.
pub(crate) trait Owner<I: ProfileSource>: Send + 'static {
    type Endpoint: netdev::Transmit<Route = inventory::Activation>;
    fn boot(&self) -> BootIdentity;
    fn deliver(
        &mut self,
        registry: &mut inventory::Registry<'_, I>,
        batch: Deferred,
    ) -> core::result::Result<Publication<Self::Endpoint>, rx_skb::DeliveryError>;
}

pub(crate) trait Reporter: Send + Sync + 'static {
    fn report(&self, result: core::result::Result<Report, rx_skb::DeliveryError>);
}

/// Concrete shared control routing for a deferred batch, without HIF
/// acquisition or lookup by a reusable firmware peer identifier.
pub(crate) struct CoreSink<I, F, G, H> {
    core: Core<I, F, G>,
    id: WiphyId,
    boot: BootIdentity,
    reporter: H,
}

impl<I: ProfileSource, F: Owner<I>, G, H: Reporter> CoreSink<I, F, G, H> {
    pub(crate) fn new(
        core: Core<I, F, G>,
        id: WiphyId,
        boot: BootIdentity,
        reporter: H,
    ) -> dispatch::Result<Self> {
        if core.preparing(id, |owner| owner.boot())? != boot {
            return Err(dispatch::Error::STALE);
        }
        Ok(Self {
            core,
            id,
            boot,
            reporter,
        })
    }
}

pub(crate) trait Sink: Send + Sync + 'static {
    fn deliver(&self, batch: Deferred);
}

impl<I, F, G, H> Sink for CoreSink<I, F, G, H>
where
    I: ProfileSource + Send + 'static,
    F: Owner<I>,
    G: Send + 'static,
    H: Reporter,
{
    #[inline(never)]
    fn deliver(&self, batch: Deferred) {
        if batch.boot() != self.boot {
            self.reporter.report(Err(dispatch::Error::STALE.into()));
            return;
        }
        // A routing rejection leaves the original batch in this slot.
        // Do not return the entire admitted MPDU through each routing
        // result, which duplicates large peer/security identities on stack.
        let mut batch = Some(batch);
        let result = self.core.live(self.id, |owner, registry| {
            if owner.boot() != self.boot {
                return Err(dispatch::Error::STALE.into());
            }
            let batch = batch.take().ok_or(dispatch::Error::PROTOCOL)?;
            owner.deliver(registry, batch)
        });
        // Release any routing rejection outside Core, including all
        // original page-pool references.
        drop(batch);
        self.reporter.report(match result {
            Ok(outcome) => outcome.map(Publication::finish),
            Err(error) => Err(error.into()),
        });
    }
}

/// Rejected whole receive owner. A boot mismatch is not backpressure.
pub(crate) enum IngressRejected {
    Foreign(Deferred),
    Queue(Rejected<Deferred>),
}

struct State {
    queue: Queue<Deferred, Arena<Option<Deferred>>>,
    armed: bool,
    pause: Option<super::RecoveryPause>,
    last_serial: u64,
}

/// One original radio's bounded whole-MPDU handoff. The physical caller
/// must submit batches in negotiated receive order, after assembly and
/// ordered replay admission. Independent NAPI callbacks cannot acquire
/// Core, allocate FIFO storage, or wait for the process consumer.
#[pin_data]
pub(crate) struct Worker<S: Sink> {
    boot: BootIdentity,
    group: Group,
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

impl<S: Sink> Worker<S> {
    pub(crate) fn allocate<P: htc::Protocol>(
        hif: &hif_start::Owner<P>,
        group: Group,
        count: NonZeroUsize,
        budget: NonZeroUsize,
        sink: S,
    ) -> Result<Arc<Self>> {
        let boot = hif.boot();
        if !group.inventory().contains(boot) || !hif.uses_group(&group) {
            return Err(EINVAL);
        }
        let queue = Queue::new(Arena::allocate(count.get(), || None)?).map_err(|_| EINVAL)?;
        Arc::pin_init(
            pin_init!(Self {
                boot, group, sink, budget,
                state <- Lock::new(State { queue, armed: false, pause: None, last_serial: 0 }, kernel::c_str!("wave7-rx-delivery"), kernel::static_lock_class!()),
                work <- DelayedWork::new(kernel::c_str!("wave7-rx-work"), kernel::static_lock_class!(),
                    kernel::c_str!("wave7-rx-delay"), kernel::static_lock_class!()),
            }),
            GFP_KERNEL,
        )
    }

    /// Transfers a whole batch or returns it unchanged for immediate
    /// retirement outside the physical lock. A foreign boot cannot enter.
    pub(crate) fn push(
        this: &Arc<Self>,
        batch: Deferred,
    ) -> core::result::Result<(), IngressRejected> {
        if batch.boot() != this.boot {
            return Err(IngressRejected::Foreign(batch));
        }
        let mut state = this.state.lock();
        state.queue.push(batch).map_err(IngressRejected::Queue)?;
        if !state.armed {
            state.armed = true;
            reschedule(this.clone(), 0);
        }
        Ok(())
    }

    /// Close same-boot RX admission and asynchronously join every
    /// original checked-out or queued MPDU. Old queued owners are dropped
    /// by the existing process worker, never under the IRQ lock.
    /// The paired runtime lock may be held; no synchronous worker flush.
    pub(crate) fn pause_recovery(
        this: &Arc<Self>,
        permit: &StagePermit,
        wake: &Arc<dyn crate::wlfw_group::Kick>,
    ) -> Result<bool> {
        let mut state = this.state.lock();
        if let Some(old) = &state.pause {
            if !old.matches(permit, wake) {
                return Err(EINVAL);
            }
        } else {
            let pause = super::RecoveryPause::new(this.boot, permit, state.last_serial, wake)?;
            if !state.queue.pause() {
                return Err(EBUSY);
            }
            state.last_serial = pause.serial.get();
            state.pause = Some(pause);
        }
        if !state.armed && !state.queue.is_empty() {
            state.armed = true;
            reschedule(this.clone(), 0);
        }
        Ok(!state.armed && state.queue.is_empty())
    }

    /// Reopen the original FIFO only after both final firmware ACKs and
    /// the actual process-consumer join. No old MPDU survives readmission.
    pub(crate) fn resume_recovery(this: &Arc<Self>, completed: Completed) -> Result {
        let pause = {
            let mut state = this.state.lock();
            let old = state.pause.as_ref().ok_or(EINVAL)?;
            if !old.completed(completed) || state.armed || !state.queue.resume() {
                return Err(EBUSY);
            }
            state.pause.take()
        };
        drop(pause);
        Ok(())
    }

    /// Close admission and join the one process consumer before releasing
    /// endpoint or native owners. Call outside HIF/Core and physical locks.
    pub(crate) fn close_join(this: &Arc<Self>) -> Result {
        let pause = {
            let mut state = this.state.lock();
            state.queue.close();
            state.pause.take()
        };
        drop(pause);
        flush(&this.work);
        loop {
            let item = {
                let mut state = this.state.lock();
                if state.armed {
                    return Err(EBUSY);
                }
                state.queue.discard()
            };
            let Some(batch) = item else { return Ok(()) };
            drop(batch);
        }
    }
}

impl<S: Sink> WorkItem for Worker<S> {
    type Pointer = Arc<Self>;

    fn run(this: Arc<Self>) {
        for _ in 0..this.budget.get() {
            let (next, discard) = {
                let mut state = this.state.lock();
                if state.queue.closed() {
                    (state.queue.discard(), true)
                } else {
                    (state.queue.pop(), false)
                }
            };
            let Some(batch) = next else { break };
            if discard {
                drop(batch);
            } else {
                // Both members share the original runtime gate. A batch
                // checked out before pause cannot cross a partially
                // resumed or invalidated group, even after local resume.
                // The async join never flushes this worker under that gate.
                let _ = this.group.runtime(this.boot, || {
                    this.sink.deliver(batch);
                    Ok::<(), core::convert::Infallible>(())
                });
            }
        }
        let wake = {
            let mut state = this.state.lock();
            if state.queue.is_empty() || (state.queue.closed() && state.pause.is_none()) {
                state.armed = false;
                state.pause.as_ref().map(|pause| pause.wake.clone())
            } else {
                reschedule(this.clone(), 0);
                None
            }
        };
        if let Some(wake) = wake {
            wake.kick();
        }
    }
}
