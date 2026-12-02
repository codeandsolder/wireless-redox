// SPDX-License-Identifier: GPL-2.0-only
//! One preallocated Linux delayed-work refill retry for the device.
//!
//! The debt update is performed while the actual pipe owner is serialized,
//! so a completion cannot race a stale refill-debt snapshot. Allocation
//! failures retain debt and schedule one retry at the reference interval.

use kernel::{
    prelude::*,
    sync::{Arc, lock::Lock},
    workqueue::{self, DelayedWork, WorkItem},
};
use wireless_ath12k::{
    ce_owner::Identity,
    ce_refill::{self, Pass, RETRY_JIFFIES, Retry, Ticket},
    transport::BootIdentity,
};

use super::irq::{IrqSave, flush};

/// The refill implementation may allocate/map packets before acquiring
/// its ring lock. Report the actual remaining debt while still holding
/// that ring lock. Omitting the report retains the old debt for retry.
pub(crate) trait Service: Send + Sync + 'static {
    fn refill(&self, identity: Identity, report: impl FnOnce(u32));
    /// Notify the platform's recovery owner; never synchronously join.
    fn fault(&self, reason: ce_refill::Error);
}

struct State {
    retry: Retry,
    ticket: Option<Ticket>,
    rejected: Option<Pass>,
}

#[pin_data]
struct Worker<S: Service> {
    boot: BootIdentity,
    service: S,
    #[pin]
    state: Lock<State, IrqSave>,
    #[pin]
    work: DelayedWork<Self>,
}

kernel::impl_has_delayed_work! {
    impl{S: Service} HasDelayedWork<Worker<S>> for Worker<S> { self.work }
}

impl<S: Service> Worker<S> {
    fn new(boot: BootIdentity, service: S) -> Result<Arc<Self>> {
        Arc::pin_init(
            pin_init!(Self {
                boot,
                service,
                state <- Lock::new(
                    State { retry: Retry::new(*boot), ticket: None, rejected: None },
                    kernel::c_str!("wireless-redox-refill-gate"),
                    kernel::static_lock_class!(),
                ),
                work <- DelayedWork::new(
                    kernel::c_str!("wireless-redox-refill-work"),
                    kernel::static_lock_class!(),
                    kernel::c_str!("wireless-redox-refill-timer"),
                    kernel::static_lock_class!(),
                ),
            }),
            GFP_KERNEL,
        )
    }

    fn queue(this: &Arc<Self>, state: &mut State, ticket: Ticket) {
        // Retry transitions Idle -> Queued only once per ticket. Queue
        // inside the gate lock so shutdown cannot miss a pending submission.
        state.ticket = Some(ticket);
        let _ = workqueue::system().enqueue_delayed(this.clone(), RETRY_JIFFIES as c_ulong);
    }

    fn update(this: &Arc<Self>, identity: Identity, needed: u32) -> Result<(), ce_refill::Error> {
        let mut state = this.state.lock();
        if let Some(ticket) = state.retry.update(identity, needed)? {
            Self::queue(this, &mut state, ticket);
        }
        Ok(())
    }
}

impl<S: Service> WorkItem for Worker<S> {
    type Pointer = Arc<Self>;

    fn run(this: Arc<Self>) {
        let pass = {
            let mut state = this.state.lock();
            let Some(ticket) = state.ticket.take() else {
                return;
            };
            match state.retry.begin(ticket) {
                Ok(Some(pass)) => pass,
                Ok(None) => return,
                Err(rejected) => {
                    state.ticket = Some(rejected.owner);
                    drop(state);
                    this.service.fault(rejected.reason);
                    return;
                }
            }
        };
        for pipe in pass.pipes() {
            if this.state.lock().retry.is_closed() {
                break;
            }
            let identity = Identity {
                boot: this.boot,
                pipe,
            };
            this.service.refill(identity, |needed| {
                // Invoked under the pipe's serialization by the service.
                // No lock is held while allocating or mapping the packet.
                if let Err(reason) = Self::update(&this, identity, needed)
                    && reason != ce_refill::Error::State
                {
                    this.service.fault(reason);
                }
            });
        }
        let mut state = this.state.lock();
        match state.retry.finish(pass) {
            Ok(Some(ticket)) => Self::queue(&this, &mut state, ticket),
            Ok(None) => {}
            Err(rejected) => {
                state.rejected = Some(rejected.owner);
                drop(state);
                this.service.fault(rejected.reason);
            }
        }
    }
}

/// A reporting reference is not a shutdown owner. It can be held by the
/// IRQ service without closing or joining the retry worker when dropped.
pub(crate) struct Reporter<S: Service>(Arc<Worker<S>>);

impl<S: Service> Reporter<S> {
    pub(crate) fn update(&self, identity: Identity, needed: u32) -> Result<(), ce_refill::Error> {
        Worker::update(&self.0, identity, needed)
    }
}

/// One device's actual refill retry work. Drop and join must occur in
/// process context, outside all pipe locks and outside this worker.
pub(crate) struct Refill<S: Service>(Arc<Worker<S>>);

impl<S: Service> Refill<S> {
    pub(crate) fn new(boot: BootIdentity, service: S) -> Result<Self> {
        Ok(Self(Worker::new(boot, service)?))
    }

    pub(crate) fn reporter(&self) -> Reporter<S> {
        Reporter(self.0.clone())
    }

    /// Report actual debt while holding the pipe owner serialization.
    pub(crate) fn update(&self, identity: Identity, needed: u32) -> Result<(), ce_refill::Error> {
        Worker::update(&self.0, identity, needed)
    }

    /// Close retry admission, separate from joining the actual work.
    pub(crate) fn close(&self) {
        self.0.state.lock().retry.close();
    }

    /// After close, force queued work to run its closed-ticket path and
    /// join the callback. No new work can queue after the gate is closed.
    pub(crate) fn join(&self) -> Result {
        if !self.0.state.lock().retry.is_closed() {
            return Err(EINVAL);
        }
        flush(&self.0.work);
        let state = self.0.state.lock();
        if !state.retry.drained() || state.ticket.is_some() || state.rejected.is_some() {
            return Err(EBUSY);
        }
        Ok(())
    }
}

impl<S: Service> Drop for Refill<S> {
    fn drop(&mut self) {
        self.close();
        let _ = self.join();
    }
}
