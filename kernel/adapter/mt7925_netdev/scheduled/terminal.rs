// SPDX-License-Identifier: GPL-2.0-only
//! Deferred native terminal ingress. Native callbacks can run inside Port
//! operations, so never acquire the shared Core from a native callback.
//! The existing packet metadata allocation carries the FIFO node, original
//! scheduler receipt and terminal evidence through every retry.

use kernel::{
    prelude::*,
    sync::{Arc, Mutex},
    workqueue::{DelayedWork, WorkItem},
};
use wireless_cfg80211::inventory::{ProfileSource, Registry, WiphyId};
use wireless_mt7925::{session::Epoch, status, txfree::Record};

use super::{Account, Pending};
use crate::{
    irq_lock::{flush, reschedule},
    mt7925_mac::{Packet, Retained},
    mt7925_status::{Delivery, Evidence, Retired},
    production_core::Core,
};

/// Failed original native ingress. A post-retirement invariant failure
/// retains the CPU packet in the shared owner, not a reconstructed Pending.
pub(crate) enum FinishFailure {
    Retain(Pending),
    Stored,
}

/// Result of one bounded status-only transport step.
pub(crate) enum StatusPass {
    Idle,
    Progress,
    Retry,
    Fault,
}

/// Shared frontend ingress, executed exclusively from the deferred worker.
/// Failure must return the exact original pending owner. On success the
/// frontend owns any remaining control-port notification and packet.
pub(crate) trait Sink: Send + Sync + 'static {
    fn finish(&self, pending: Pending) -> core::result::Result<(), FinishFailure>;

    /// Execute one exact status publication or rejoin outside native locks.
    fn status(&self) -> StatusPass;

    /// Original shared terminal credits and transport flights are joined.
    /// Called only after native producers and worker work have drained.
    fn drained(&self) -> bool;

    /// A bounded batch released actual scheduler/physical credit. Wake
    /// the original radio pump, not an arbitrary endpoint. Only an actual
    /// terminal join also needs the host lifecycle wake. Runs outside
    /// native locks and queue mutex; ignore a closed frontend.
    fn wake(&self, joined_terminal: bool);

    /// These two callbacks run on the native producer's stack. They may
    /// update CPU-only counters or schedule recovery, never enter Core,
    /// Port, RTNL or wait for the worker.
    fn record(&self, epoch: Epoch, record: Record);
    fn fault(&self, error: status::Error);
}

/// Route to the original shared frontend even after admission closure.
/// No owner is moved into the closure before the router has selected it.
/// The epoch check additionally excludes a replaced firmware incarnation.
pub(crate) fn join_core<I: ProfileSource, F, G>(
    core: &Core<I, F, G>,
    id: WiphyId,
    pending: Pending,
    epoch: impl FnOnce(&F) -> Epoch,
    join: impl FnOnce(&mut F, &mut Registry<'_, I>, Pending) -> core::result::Result<(), Pending>,
) -> core::result::Result<(), Pending> {
    core.terminal_owned(id, pending, |frontend, registry, pending| {
        if pending.epoch() != epoch(frontend) {
            return Err(pending);
        }
        join(frontend, registry, pending)
    })
    .unwrap_or_else(|(_, pending)| Err(pending))
}

struct Queue {
    incoming: Retained<Account>,
    ready: Retained<Account>,
    armed: bool,
    sealed: bool,
    failed: bool,
    status_requested: bool,
    wake_requested: bool,
}

impl Queue {
    const fn new() -> Self {
        Self {
            incoming: Retained::new(),
            ready: Retained::new(),
            armed: false,
            sealed: false,
            failed: false,
            status_requested: false,
            wake_requested: false,
        }
    }

    fn is_empty(&self) -> bool {
        self.incoming.is_empty() && self.ready.is_empty()
    }

    fn pop(&mut self) -> Option<Pending> {
        // Each allocation moves between stacks at most once. Preserve
        // order across concurrent appends and retries at the FIFO head.
        if self.ready.is_empty() {
            while let Some(packet) = self.incoming.pop() {
                self.ready.push(packet);
            }
        }
        self.ready.pop().map(Pending)
    }
}

/// One original frontend's allocation-free terminal inbox. Native status
/// and token callbacks retain CPU ownership here without taking Core.
#[pin_data]
pub(crate) struct Deferred<S: Sink> {
    sink: S,
    #[pin]
    queue: Mutex<Queue>,
    #[pin]
    work: DelayedWork<Self>,
}

kernel::impl_has_delayed_work! {
    impl{S: Sink} HasDelayedWork<Deferred<S>> for Deferred<S> { self.work }
}

impl<S: Sink> Deferred<S> {
    pub(crate) fn allocate(sink: S) -> Result<Arc<Self>> {
        Arc::pin_init(
            pin_init!(Self {
                sink,
                queue <- kernel::new_mutex!(Queue::new(), "mt7925-terminal"),
                work <- DelayedWork::new(
                    kernel::c_str!("mt7925-terminal-work"),
                    kernel::static_lock_class!(),
                    kernel::c_str!("mt7925-terminal-timer"),
                    kernel::static_lock_class!(),
                ),
            }),
            GFP_KERNEL,
        )
    }

    fn arm(this: &Arc<Self>, queue: &mut Queue) {
        if !queue.armed
            && !queue.failed
            && (!queue.is_empty() || queue.status_requested || queue.wake_requested)
        {
            queue.armed = true;
            reschedule(this.clone(), 0);
        }
    }

    pub(crate) fn enqueue(this: &Arc<Self>, pending: Pending) {
        let late = {
            let mut queue = this.queue.lock();
            queue.incoming.push(pending.0);
            let late = queue.sealed;
            if late {
                queue.failed = true;
            }
            Self::arm(this, &mut queue);
            late
        };
        if late {
            this.sink.fault(status::Error::Closed);
        }
    }

    /// Schedule status-only work after private reservation cancellation
    /// or software FIFO drainage. Native producers never deliver inline.
    pub(crate) fn request_status(this: &Arc<Self>) {
        let late = {
            let mut queue = this.queue.lock();
            queue.status_requested = true;
            if queue.sealed {
                queue.failed = true;
            }
            Self::arm(this, &mut queue);
            queue.sealed
        };
        if late {
            this.sink.fault(status::Error::Closed);
        }
    }

    /// A real descriptor/token capacity return may precede the matching
    /// status or terminal packet. Coalesce the independent pump wake in
    /// the original deferred worker; no Core/Port acquisition here.
    pub(crate) fn request_wake(this: &Arc<Self>) {
        let mut queue = this.queue.lock();
        if !queue.sealed {
            queue.wake_requested = true;
            Self::arm(this, &mut queue);
        }
    }

    /// Software credit and queue closure both use the same terminal
    /// producer. While sealed, its explicit join already owns all status
    /// and closed-FIFO drainage work.
    pub(crate) fn request_data(this: &Arc<Self>) {
        let mut queue = this.queue.lock();
        if !queue.sealed {
            queue.wake_requested = true;
            queue.status_requested = true;
            Self::arm(this, &mut queue);
        }
    }

    /// Final boundary, after *all* native terminal producers joined. Must
    /// run outside Port, Core and the worker itself. A failed join retains
    /// the queue and can retry the failed head without replaying successes.
    pub(crate) fn seal_join(this: &Arc<Self>) -> Result {
        {
            let mut queue = this.queue.lock();
            queue.sealed = true;
            queue.wake_requested = false;
            queue.failed = false;
            queue.status_requested = true;
            Self::arm(this, &mut queue);
        }
        loop {
            flush(&this.work);
            let queue = this.queue.lock();
            if queue.failed {
                return Err(EIO);
            }
            if !queue.armed {
                let empty = queue.is_empty() && !queue.status_requested && !queue.wake_requested;
                drop(queue);
                return if empty && this.sink.drained() {
                    Ok(())
                } else {
                    Err(EBUSY)
                };
            }
        }
    }
}

impl<S: Sink> WorkItem for Deferred<S> {
    type Pointer = Arc<Self>;

    fn run(this: Arc<Self>) {
        let (requested, wake) = {
            let mut queue = this.queue.lock();
            (
                core::mem::take(&mut queue.status_requested),
                core::mem::take(&mut queue.wake_requested),
            )
        };
        let mut progress = false;
        let mut fault = false;
        for _ in 0..64 {
            let pending = {
                let mut queue = this.queue.lock();
                if queue.failed { None } else { queue.pop() }
            };
            let Some(pending) = pending else { break };
            if let Err(failure) = this.sink.finish(pending) {
                {
                    let mut queue = this.queue.lock();
                    if let FinishFailure::Retain(pending) = failure {
                        queue.ready.push(pending.0);
                    }
                    queue.failed = true;
                }
                fault = true;
                break;
            }
            progress = true;
        }
        // Do not delay actual hardware credit behind status transport.
        if !fault && (progress || wake) {
            this.sink.wake(progress);
        }
        let mut retry = false;
        let mut more = false;
        let mut status_progress = false;
        if !fault && (progress || requested) {
            for _ in 0..64 {
                match this.sink.status() {
                    StatusPass::Idle => {
                        more = false;
                        break;
                    }
                    StatusPass::Progress => {
                        more = true;
                        status_progress = true;
                    }
                    StatusPass::Retry => {
                        retry = true;
                        more = true;
                        break;
                    }
                    StatusPass::Fault => {
                        fault = true;
                        break;
                    }
                }
            }
        }
        // A software-only drain or status join can unblock peer
        // retirement even when there will never be another hardware IRQ.
        if !fault && status_progress {
            this.sink.wake(true);
        }
        if fault {
            this.sink.fault(status::Error::State);
        }
        let mut queue = this.queue.lock();
        queue.armed = false;
        queue.status_requested |= more;
        if fault {
            queue.failed = true;
        }
        if retry && queue.sealed {
            // Join may retry this retained status explicitly. Do not spin
            // inside a non-fallible removal waiting for memory or credits.
            queue.failed = true;
        } else if retry && !queue.failed {
            queue.armed = true;
            reschedule(this.clone(), 1);
        } else {
            Self::arm(&this, &mut queue);
        }
    }
}

impl<S: Sink> Delivery<Account> for Arc<Deferred<S>> {
    fn complete(&self, retired: Retired<Account>, evidence: Evidence) {
        Deferred::enqueue(self, Pending::physical(retired, evidence));
    }

    fn canceled(&self, packet: Packet<Account>) {
        Deferred::enqueue(self, Pending::fenced(packet));
    }

    fn credit(&self) {
        Deferred::request_wake(self);
    }

    fn record(&self, epoch: Epoch, record: Record) {
        self.sink.record(epoch, record);
    }

    fn fault(&self, error: status::Error) {
        self.sink.fault(error);
    }
}
