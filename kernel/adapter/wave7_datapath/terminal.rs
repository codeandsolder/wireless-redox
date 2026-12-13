// SPDX-License-Identifier: GPL-2.0-only
//! Deferred physical TX retirement for the original shared frontend.
//! Native callbacks never enter Core or wait for process-context work.
//! The CPU metadata node was allocated before physical publication.

use super::super::{
    irq_lock::{IrqSave, flush, reschedule},
    tx_skb,
};
use super::Failure;
use kernel::{
    prelude::*,
    sync::{Arc, lock::Lock},
    workqueue::{DelayedWork, WorkItem},
};
use wireless_ath12k::{
    htt::umac_recovery::{Stage, StagePermit},
    tx_aggregate::Abort,
    tx_owner::Retirement,
};

/// An unsuccessful shared join retains either the original unjoined node
/// or the already-joined skb/status in its original frontend.
pub(crate) enum FinishFailure<M> {
    Unjoined(tx_skb::Completed<M>),
    Stored,
}

pub(crate) enum StatusPass {
    Idle,
    Progress,
    Retry,
    Fault(Failure),
}

/// Process-context operations of the actual original frontend. The
/// implementation must route closed epochs for terminal joins, but never
/// wake a replacement endpoint using a retired owner's identity.
pub(crate) trait Sink<M>: Send + Sync + 'static {
    fn finish(&self, packet: tx_skb::Completed<M>) -> core::result::Result<(), FinishFailure<M>>;

    /// A physical credit or scheduler credit was returned. Also request
    /// status delivery from the original shared status owner.
    fn wake(&self);

    /// Retry a retained CPU owner or deliver one original status.
    fn status(&self) -> StatusPass;

    /// No outstanding joined status/terminal owner remains.
    fn drained(&self) -> bool;

    /// Same-boot accounting join: ordinary queued CPU packets may remain.
    /// No detached terminal skb or selected/published scheduler attempt
    /// may remain. Status-only transport work need not finish.
    fn recovery_joined(&self) -> Result<bool>;

    /// Queue the original recovery; never synchronously join this worker.
    /// Callable from NAPI and from this worker, outside the inbox lock.
    fn fault(&self);
    fn status_fault(&self, reason: Failure);
}

struct Queue<M> {
    incoming: tx_skb::Retained<M>,
    ready: tx_skb::Retained<M>,
    credit: bool,
    armed: bool,
    sealed: bool,
    failed: bool,
    processing: bool,
    recovery_waiting: Option<Arc<dyn crate::wlfw_group::Kick>>,
}

impl<M> Queue<M> {
    const fn new() -> Self {
        Self {
            incoming: tx_skb::Retained::new(),
            ready: tx_skb::Retained::new(),
            credit: false,
            armed: false,
            sealed: false,
            failed: false,
            processing: false,
            recovery_waiting: None,
        }
    }

    fn pending(&self) -> bool {
        self.credit || !self.incoming.is_empty() || !self.ready.is_empty()
    }
}

/// One original frontend's terminal inbox, shared across NAPI producers.
/// FIFO transfer reverses a detached list outside the IRQ-save lock.
#[pin_data]
pub(crate) struct Deferred<M, S> {
    boot: wireless_ath12k::transport::BootIdentity,
    sink: S,
    #[pin]
    queue: Lock<Queue<M>, IrqSave>,
    #[pin]
    work: DelayedWork<Self>,
}

kernel::impl_has_delayed_work! {
    impl{M: Copy + Send + Sync + 'static, S: Sink<M>}
        HasDelayedWork<Deferred<M, S>> for Deferred<M, S> { self.work }
}

impl<M: Copy + Send + Sync + 'static, S: Sink<M>> Deferred<M, S> {
    pub(crate) fn allocate(
        boot: wireless_ath12k::transport::BootIdentity,
        sink: S,
    ) -> Result<Arc<Self>> {
        Arc::pin_init(
            pin_init!(Self {
                boot,
                sink,
                queue <- Lock::new(
                    Queue::new(),
                    kernel::c_str!("wave7-terminal"),
                    kernel::static_lock_class!(),
                ),
                work <- DelayedWork::new(
                    kernel::c_str!("wave7-terminal-work"),
                    kernel::static_lock_class!(),
                    kernel::c_str!("wave7-terminal-timer"),
                    kernel::static_lock_class!(),
                ),
            }),
            GFP_KERNEL,
        )
    }

    pub(crate) fn boot(&self) -> wireless_ath12k::transport::BootIdentity {
        self.boot
    }

    pub(crate) fn producer_fault(&self, failure: Failure) {
        self.sink.status_fault(failure);
    }

    fn arm(this: &Arc<Self>, queue: &mut Queue<M>, delay: kernel::time::Jiffies) {
        if !queue.armed && !queue.failed && queue.pending() {
            queue.armed = true;
            reschedule(this.clone(), delay);
        }
    }

    /// Accept actual physical credit even for a non-final TSO segment.
    /// The original upper receipt is queued only once on final retirement.
    fn retired(this: &Arc<Self>, retired: tx_skb::Retired<M>) {
        let late = {
            let mut queue = this.queue.lock();
            queue.credit = true;
            if let Some(packet) = retired.completed {
                queue.incoming.push(packet);
            }
            let late = queue.sealed;
            if late {
                queue.failed = true;
            }
            Self::arm(this, &mut queue, 0);
            late
        };
        if late {
            this.sink.fault();
        }
    }

    /// The original terminal WBM owner is transferred only after DMA unmap.
    /// Any invariant rejection returns the exact physical owner for retention.
    pub(crate) fn terminal(
        this: &Arc<Self>,
        retirement: Retirement<tx_skb::Owner<M>>,
    ) -> core::result::Result<(), Retirement<tx_skb::Owner<M>>> {
        let retired = tx_skb::complete(retirement)?;
        Self::retired(this, retired);
        Ok(())
    }

    /// Same original handoff for a physical owner recovered after actual
    /// producer exclusion. Recovery does not seal this frontend's inbox.
    pub(crate) fn aborted(
        this: &Arc<Self>,
        owner: tx_skb::Owner<M>,
        scope: Abort<'_>,
    ) -> core::result::Result<(), tx_skb::Owner<M>> {
        let retired = tx_skb::aborted(owner, scope)?;
        Self::retired(this, retired);
        Ok(())
    }

    /// Schedule status work for a privately canceled software packet.
    pub(crate) fn kick(this: &Arc<Self>) {
        let mut queue = this.queue.lock();
        if !queue.sealed {
            queue.credit = true;
            Self::arm(this, &mut queue, 0);
        }
    }

    /// Observe/join the original physical terminal inbox after both
    /// native TX inventories transferred and no old completion can arrive.
    /// Unlike terminal close, preserve the live frontend and queued
    /// CPU packet/status ownership. Never flush a worker while the
    /// paired runtime gate is held.
    ///
    /// Pending installs a wake request under the same queue lock used
    /// to complete the detached worker batch; no polling is necessary.
    pub(crate) fn recovery_joined(
        this: &Arc<Self>,
        permit: &StagePermit,
        wake: &Arc<dyn crate::wlfw_group::Kick>,
    ) -> Result<bool> {
        if permit.setup().boot() != this.boot || permit.stage() != Stage::PostResetStart {
            return Err(EINVAL);
        }
        {
            let mut queue = this.queue.lock();
            if queue.failed || queue.sealed {
                return Err(EIO);
            }
            if queue.processing || !queue.incoming.is_empty() || !queue.ready.is_empty() {
                if queue
                    .recovery_waiting
                    .as_ref()
                    .is_some_and(|old| !Arc::ptr_eq(old, wake))
                {
                    return Err(EINVAL);
                }
                queue.recovery_waiting = Some(wake.clone());
                Self::arm(this, &mut queue, 0);
                return Ok(false);
            }
        }
        // Physical producers already joined. If the original MAC still
        // owns a flight here, no later hardware completion can resolve it.
        if !this.sink.recovery_joined()? {
            return Err(EIO);
        }
        Ok(true)
    }

    /// Close only after all physical callbacks and fenced producers have
    /// joined. Never wait here with the shared control/physical locks held.
    /// A failed join leaves its exact pending owners for explicit recovery.
    pub(crate) fn seal_join(this: &Arc<Self>) -> Result {
        {
            let mut queue = this.queue.lock();
            queue.sealed = true;
            queue.failed = false;
            queue.credit = true;
            Self::arm(this, &mut queue, 0);
        }
        loop {
            flush(&this.work);
            let queue = this.queue.lock();
            if queue.failed {
                return Err(EIO);
            }
            if !queue.armed {
                let empty = !queue.pending();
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

impl<M: Copy + Send + Sync + 'static, S: Sink<M>> WorkItem for Deferred<M, S> {
    type Pointer = Arc<Self>;

    fn run(this: Arc<Self>) {
        let (mut ready, incoming, credit) = {
            let mut queue = this.queue.lock();
            if queue.failed {
                queue.armed = false;
                return;
            }
            let ready = core::mem::replace(&mut queue.ready, tx_skb::Retained::new());
            let incoming = if ready.is_empty() {
                core::mem::replace(&mut queue.incoming, tx_skb::Retained::new())
            } else {
                tx_skb::Retained::new()
            };
            queue.processing = !ready.is_empty() || !incoming.is_empty();
            (ready, incoming, core::mem::take(&mut queue.credit))
        };
        // Linear reversal is off the IRQ path, and the original metadata
        // nodes are retained throughout. New arrivals remain behind this batch.
        if ready.is_empty() {
            ready = incoming.reversed();
        }
        let mut progress = false;
        // First retry a previously joined terminal before another physical
        // receipt can consume the single retained CPU slot.
        let mut status = this.sink.status();
        let mut failed = matches!(status, StatusPass::Fault(_));
        if !failed {
            for _ in 0..64 {
                let Some(packet) = ready.pop() else { break };
                if let Err(failure) = this.sink.finish(packet) {
                    if let FinishFailure::Unjoined(packet) = failure {
                        ready.push(packet);
                    }
                    failed = true;
                    break;
                }
                progress = true;
            }
        }
        if !failed && (credit || progress) {
            this.sink.wake();
        }
        if !failed && !matches!(status, StatusPass::Retry) {
            // Bounded transport work, always outside the IRQ inbox lock.
            for _ in 0..32 {
                status = this.sink.status();
                if !matches!(status, StatusPass::Progress) {
                    break;
                }
            }
        }
        let retry = matches!(status, StatusPass::Retry);
        let more = matches!(status, StatusPass::Progress | StatusPass::Retry);
        failed |= matches!(status, StatusPass::Fault(_));
        let wake_recovery = {
            let mut queue = this.queue.lock();
            queue.ready = ready;
            queue.processing = false;
            queue.armed = false;
            queue.failed |= failed;
            queue.credit |= more || failed;
            // Do not spin indefinitely in the synchronous fenced join on
            // allocation pressure. A retry retains all original receipts.
            if !(queue.sealed && retry) {
                Self::arm(&this, &mut queue, if retry { 1 } else { 0 });
            }
            if queue.failed || (queue.incoming.is_empty() && queue.ready.is_empty()) {
                queue.recovery_waiting.take()
            } else {
                None
            }
        };
        if let Some(wake) = wake_recovery {
            wake.kick();
        }
        match status {
            StatusPass::Fault(reason) => this.sink.status_fault(reason),
            _ if failed => this.sink.fault(),
            _ => (),
        }
    }
}
