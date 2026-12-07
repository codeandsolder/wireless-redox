// SPDX-License-Identifier: GPL-2.0-only
//! Deferred RX publication through the original endpoint and namespace.
//!
//! Capture and revalidate the original peer/key proof under physical
//! serialization, then publish in process context after releasing every
//! physical lock. The shared control owner remains serialized.

use super::super::{
    genl,
    irq_lock::{IrqSave, flush, reschedule},
    netdev,
    production_core::Core,
    rx_skb,
    wireless_core::Arena,
};
use core::num::NonZeroUsize;
use kernel::{
    prelude::*,
    sync::{Arc, lock::Lock},
    workqueue::{DelayedWork, WorkItem},
};
use wireless_ath12k::{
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
    /// calling Validated::publish.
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

impl Validated {
    /// Publish only the validated original MPDU and exact endpoint.
    /// Netlink rejection never redirects a control frame into Ethernet.
    pub(crate) fn publish<C: netdev::Transmit<Route = inventory::Activation>>(
        self,
        endpoint: &netdev::Endpoint<C>,
        publisher: genl::Publisher,
        namespace: &genl::Net,
    ) -> core::result::Result<Report, rx_skb::DeliveryError> {
        let Self { deferred, port } = self;
        Ok(endpoint.with_receive(deferred.activation, |receive| {
            let mut report = Report::default();
            for delivery in deferred.batch.frames {
                if !delivery.allowed(port) {
                    report.rejected += 1;
                    continue;
                }
                match delivery {
                    rx_skb::Delivery::Ethernet(frame) => {
                        let bytes = frame.len();
                        // SAFETY: with_receive holds the exact original
                        // registration live across the process-context
                        // enqueue. All native RX borrows have ended.
                        let accepted = unsafe { frame.enqueue(receive.device()) } == 0;
                        receive.account(bytes, accepted);
                        if accepted {
                            report.ethernet += 1;
                        } else {
                            report.rejected += 1;
                        }
                    }
                    rx_skb::Delivery::Netlink(frame) => {
                        match publisher.notify(Some(namespace), frame.event, &frame.output) {
                            Ok(()) => report.netlink += 1,
                            Err(error) => {
                                report.rejected += 1;
                                report.notification_error = Some(error);
                            }
                        }
                    }
                }
            }
            report
        })?)
    }
}

/// Original frontend consumes a complete captured batch in process context.
/// It may obtain physical validation briefly, but must release all physical
/// locks before calling Validated::publish.
pub(crate) trait Owner<I: ProfileSource>: Send + 'static {
    fn boot(&self) -> BootIdentity;
    fn deliver(
        &mut self,
        registry: &mut inventory::Registry<'_, I>,
        batch: Deferred,
    ) -> core::result::Result<Report, rx_skb::DeliveryError>;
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
    fn deliver(&self, batch: Deferred) {
        if batch.boot() != self.boot {
            self.reporter.report(Err(dispatch::Error::STALE.into()));
            return;
        }
        let result = self
            .core
            .live_owned(self.id, batch, |owner, registry, batch| {
                if owner.boot() != self.boot {
                    return Err((dispatch::Error::STALE, batch));
                }
                Ok(owner.deliver(registry, batch))
            });
        // Report and release any routing rejection outside Core.
        match result {
            Ok(Ok(outcome)) => self.reporter.report(outcome),
            Ok(Err((error, batch))) | Err((error, batch)) => {
                drop(batch);
                self.reporter.report(Err(error.into()));
            }
        }
    }
}

struct State {
    queue: Queue<Deferred, Arena<Option<Deferred>>>,
    armed: bool,
}

/// One original radio's bounded whole-MPDU handoff. The physical caller
/// must submit batches in negotiated receive order, after assembly and
/// ordered replay admission. Independent NAPI callbacks cannot acquire
/// Core, allocate FIFO storage, or wait for the process consumer.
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
                state <- Lock::new(State { queue, armed: false }, kernel::c_str!("wave7-rx-delivery"), kernel::static_lock_class!()),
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
    ) -> core::result::Result<(), Rejected<Deferred>> {
        if batch.boot() != this.boot {
            return Err(Rejected::Closed(batch));
        }
        let mut state = this.state.lock();
        state.queue.push(batch)?;
        if !state.armed {
            state.armed = true;
            reschedule(this.clone(), 0);
        }
        Ok(())
    }

    /// Close admission and join the one process consumer before releasing
    /// endpoint or native owners. Call outside HIF/Core and physical locks.
    pub(crate) fn close_join(this: &Arc<Self>) -> Result {
        this.state.lock().queue.close();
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
            let next = this.state.lock().queue.pop();
            let Some(batch) = next else { break };
            this.sink.deliver(batch);
        }
        let mut state = this.state.lock();
        if state.queue.closed() || state.queue.is_empty() {
            state.armed = false;
        } else {
            reschedule(this.clone(), 0);
        }
    }
}
