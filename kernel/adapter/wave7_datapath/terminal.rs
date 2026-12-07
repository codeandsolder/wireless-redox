// SPDX-License-Identifier: GPL-2.0-only
//! Bounded physical-to-shared TX ownership handoff.
//!
//! Reserve an inbox credit before mapping. A physical callback only moves
//! the original terminal owner into that preallocated slot, never enters
//! the shared control lock or allocates. The process worker joins the
//! original MAC/status receipt outside physical ring and HIF locks.

use super::super::{
    host_skb::HostSkb,
    irq_lock::{IrqSave, flush, reschedule},
    tx_skb,
    wireless_core::Arena,
};
use super::{Failure, StationCharge, Terminal};
use kernel::{
    prelude::*,
    sync::{Arc, lock::Lock},
    workqueue::{DelayedWork, WorkItem},
};
use wireless_ath12k::{
    platform_lifecycle::Quiesced, transport::BootIdentity, tx_owner::Retirement,
};

pub(crate) use wireless_ath12k::tx_terminal::Credit;
use wireless_ath12k::tx_terminal::{self as queue, Pool, Slot, Taken};

type Slots = Pool<Terminal, Arena<Slot<Terminal>>>;

struct State {
    slots: Slots,
    // Preserve an impossible foreign checkout if the shared owner has
    // already retired. Neither recovery nor teardown may discard it.
    fault: Option<Taken<Terminal>>,
    armed: bool,
    failed: bool,
    status_pending: bool,
    sealing: bool,
}

fn error(reason: queue::Error) -> Error {
    match reason {
        queue::Error::Busy => EBUSY,
        queue::Error::Stale => EINVAL,
        queue::Error::Exhausted => EOVERFLOW,
    }
}

/// One original physical boot's terminal slots. The count is explicit
/// backpressure: staging must acquire a credit even if a TCL ring is free.
#[pin_data]
pub(crate) struct Inbox {
    boot: BootIdentity,
    #[pin]
    state: Lock<State, IrqSave>,
}

/// A callback that rejects a foreign owner returns it intact. An invariant
/// failure after unmapping returns the original terminal for fenced recovery.
pub(crate) enum Rejected<T> {
    Physical(T),
    Terminal(Terminal),
}

impl Inbox {
    pub(crate) fn allocate(boot: BootIdentity, count: usize) -> Result<Arc<Self>> {
        if count == 0 {
            return Err(EINVAL);
        }
        let slots = Pool::new(boot, Arena::allocate(count, || Slot::EMPTY)?).map_err(|_| EINVAL)?;
        Arc::pin_init(
            pin_init!(Self {
                boot,
                state <- Lock::new(State { slots, fault: None, armed: false, failed: false, status_pending: false, sealing: false }, kernel::c_str!("wave7-terminal"), kernel::static_lock_class!()),
            }),
            GFP_KERNEL,
        )
    }

    pub(crate) const fn boot(&self) -> BootIdentity {
        self.boot
    }

    pub(super) fn reserve(&self) -> Result<Credit> {
        self.state.lock().slots.reserve().map_err(error)
    }

    pub(super) fn cancel(&self, credit: Credit) -> Result {
        self.state.lock().slots.cancel(credit).map_err(error)
    }

    fn valid(&self, charge: StationCharge) -> bool {
        charge.credit.boot() == self.boot && self.state.lock().slots.reserved(charge.credit)
    }

    /// Eligibility is checked before removing the physical cookie owner.
    /// No shared control lock is acquired from the native callback.
    pub(crate) fn eligible<M: Copy>(
        &self,
        owner: &tx_skb::Owner<M>,
        station: impl FnOnce(M) -> Option<StationCharge>,
    ) -> bool {
        station(tx_skb::owner_charge(owner).context).is_some_and(|charge| self.valid(charge))
    }

    /// Actual WBM terminal ownership; intermediate TSO segments do not
    /// consume the original terminal credit.
    pub(crate) fn retired<M: Copy>(
        &self,
        retirement: Retirement<tx_skb::Owner<M>>,
        station: impl FnOnce(M) -> Option<StationCharge>,
    ) -> core::result::Result<bool, Rejected<Retirement<tx_skb::Owner<M>>>> {
        let Some(charge) = station(tx_skb::owner_charge(&retirement.owner).context) else {
            return Err(Rejected::Physical(retirement));
        };
        if !self.valid(charge) || retirement.identity.boot != charge.credit.boot() {
            return Err(Rejected::Physical(retirement));
        }
        let retired = tx_skb::complete(retirement).map_err(Rejected::Physical)?;
        let Some(completed) = retired.completed else {
            return Ok(false);
        };
        self.state
            .lock()
            .slots
            .ready(charge.credit, Terminal::new(completed, charge, false))
            .map_err(|rejected| Rejected::Terminal(rejected.owner))?;
        Ok(true)
    }

    /// Fenced cancellation requires the actual original boot proof before
    /// unmapping. No ACK or successful on-air publication is inferred.
    pub(crate) fn aborted<M: Copy>(
        &self,
        owner: tx_skb::Owner<M>,
        proof: &Quiesced,
        station: impl FnOnce(M) -> Option<StationCharge>,
    ) -> core::result::Result<bool, Rejected<tx_skb::Owner<M>>> {
        let Some(charge) = station(tx_skb::owner_charge(&owner).context) else {
            return Err(Rejected::Physical(owner));
        };
        if !self.valid(charge) || !proof.contains(charge.credit.boot()) {
            return Err(Rejected::Physical(owner));
        }
        let retired = tx_skb::aborted(owner, proof).map_err(Rejected::Physical)?;
        let Some(completed) = retired.completed else {
            return Ok(false);
        };
        self.state
            .lock()
            .slots
            .ready(charge.credit, Terminal::new(completed, charge, true))
            .map_err(|rejected| Rejected::Terminal(rejected.owner))?;
        Ok(true)
    }

    /// Process one original terminal outside the IRQ lock. The callback
    /// routes to the exact retained shared owner and joins scheduler/status.
    /// The original slot stays occupied across errors and cannot be reused.
    pub(crate) fn step(
        &self,
        join: impl FnOnce(&mut Terminal) -> core::result::Result<Option<HostSkb>, Failure>,
    ) -> core::result::Result<bool, Failure> {
        let Some(mut taken) = ({
            let mut state = self.state.lock();
            if state.fault.is_some() {
                return Err(Failure::Ownership);
            }
            state.slots.take().map_err(error)?
        }) else {
            return Ok(false);
        };
        let result = join(taken.owner_mut());
        let joined = taken.owner_mut().joined();
        let mut state = self.state.lock();
        if joined {
            match state.slots.finish(taken) {
                Ok(terminal) => {
                    drop(state);
                    drop(terminal);
                }
                Err(rejected) => {
                    state.fault = Some(rejected.owner);
                    drop(state);
                    drop(result);
                    return Err(Failure::Ownership);
                }
            }
        } else {
            if let Err(rejected) = state.slots.retry(taken) {
                state.fault = Some(rejected.owner);
                drop(state);
                drop(result);
                return Err(Failure::Ownership);
            }
            drop(state);
        }
        drop(result?);
        if !joined {
            return Err(Failure::Ownership);
        }
        Ok(true)
    }

    /// Close new reservations, but continue accepting old physical owners.
    /// The actual group fence and callback join precede the final check.
    pub(crate) fn seal(&self) {
        let mut state = self.state.lock();
        state.slots.seal();
        state.sealing = true;
    }

    /// Called only after actual producers have joined and private staging
    /// has been returned. Never wait for the worker while holding HIF/Core.
    pub(crate) fn drained(&self, proof: &Quiesced) -> bool {
        if !proof.contains(self.boot) {
            return false;
        }
        let state = self.state.lock();
        state.fault.is_none() && state.slots.drained()
    }
}

/// Result of one status-only transport pass. The original owner is retained
/// by the shared control-port queue through the actual send and join.
pub(crate) enum StatusPass {
    Idle,
    Progress,
    Retry,
    Fault(Failure),
}

/// Actual original frontend, routed through its retained shared Core owner.
/// Native producer callbacks only schedule this worker; they never enter Core.
pub(crate) trait Sink: Send + Sync + 'static {
    fn join(&self, terminal: &mut Terminal) -> core::result::Result<Option<HostSkb>, Failure>;
    fn status(&self) -> StatusPass;
    fn status_empty(&self) -> bool;
    /// The original producer has new terminal capacity. Wake it outside
    /// both the physical locks and the shared control gate.
    fn wake(&self);
    fn fault(&self, failure: Failure);
}

/// One process worker per physical boot. The inbox is also borrowed by
/// the original producer, so every accepted descriptor already owns its
/// allocation-free handoff capacity.
#[pin_data]
pub(crate) struct Deferred<S: Sink> {
    inbox: Arc<Inbox>,
    sink: S,
    #[pin]
    work: DelayedWork<Self>,
}

kernel::impl_has_delayed_work! {
    impl{S: Sink} HasDelayedWork<Deferred<S>> for Deferred<S> { self.work }
}

impl<S: Sink> Deferred<S> {
    pub(crate) fn allocate(boot: BootIdentity, count: usize, sink: S) -> Result<Arc<Self>> {
        let inbox = Inbox::allocate(boot, count)?;
        Arc::pin_init(
            pin_init!(Self {
                inbox, sink,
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

    pub(crate) fn producer_fault(&self, failure: Failure) {
        self.sink.fault(failure);
    }

    pub(crate) fn inbox(&self) -> Arc<Inbox> {
        self.inbox.clone()
    }

    fn arm(this: &Arc<Self>, state: &mut State) {
        if !state.armed && !state.failed && (state.slots.has_ready() || state.status_pending) {
            state.armed = true;
            reschedule(this.clone(), 0);
        }
    }

    /// Called only after enqueueing a terminal, or a software cancellation
    /// that transferred an original status owner to the common queue.
    pub(crate) fn kick(this: &Arc<Self>) {
        let mut state = this.inbox.state.lock();
        state.status_pending = true;
        Self::arm(this, &mut state);
    }

    pub(crate) fn retired<M: Copy>(
        this: &Arc<Self>,
        retirement: Retirement<tx_skb::Owner<M>>,
        station: impl FnOnce(M) -> Option<StationCharge>,
    ) -> core::result::Result<(), Rejected<Retirement<tx_skb::Owner<M>>>> {
        if this.inbox.retired(retirement, station)? {
            Self::kick(this);
        }
        Ok(())
    }

    pub(crate) fn aborted<M: Copy>(
        this: &Arc<Self>,
        owner: tx_skb::Owner<M>,
        proof: &Quiesced,
        station: impl FnOnce(M) -> Option<StationCharge>,
    ) -> core::result::Result<(), Rejected<tx_skb::Owner<M>>> {
        if this.inbox.aborted(owner, proof, station)? {
            Self::kick(this);
        }
        Ok(())
    }

    /// Seal admission before returning private staging; old WBM and
    /// fenced owners may still enter their original slots.
    pub(crate) fn seal(&self) {
        self.inbox.seal();
    }

    /// Join the terminal worker only after the actual physical group fence,
    /// callback join and original private staging cancellation. Never call
    /// while holding HIF or the shared Core lock. A failed head is retained
    /// and can be retried by another explicit recovery pass.
    pub(crate) fn join_fenced(this: &Arc<Self>, proof: &Quiesced) -> Result {
        if !proof.contains(this.inbox.boot()) {
            return Err(EINVAL);
        }
        {
            let mut state = this.inbox.state.lock();
            if !state.sealing {
                return Err(EBUSY);
            }
            if state.fault.is_some() {
                return Err(EIO);
            }
            state.failed = false;
            state.status_pending = true;
            Self::arm(this, &mut state);
        }
        loop {
            flush(&this.work);
            let state = this.inbox.state.lock();
            if state.failed || state.fault.is_some() {
                return Err(EIO);
            }
            if !state.armed {
                let drained = state.slots.drained() && !state.status_pending;
                drop(state);
                return if drained && this.sink.status_empty() {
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
        let status_requested = {
            let mut state = this.inbox.state.lock();
            core::mem::take(&mut state.status_pending)
        };
        let mut progress = false;
        let mut failure = None;
        for _ in 0..64 {
            match this.inbox.step(|terminal| this.sink.join(terminal)) {
                Ok(true) => progress = true,
                Ok(false) => break,
                Err(error) => {
                    failure = Some(error);
                    break;
                }
            }
        }
        if progress {
            this.sink.wake();
        }
        let mut retry = false;
        let mut more = false;
        if failure.is_none() && (progress || status_requested) {
            for _ in 0..64 {
                match this.sink.status() {
                    StatusPass::Idle => {
                        more = false;
                        break;
                    }
                    StatusPass::Progress => more = true,
                    StatusPass::Retry => {
                        retry = true;
                        more = true;
                        break;
                    }
                    StatusPass::Fault(error) => {
                        failure = Some(error);
                        break;
                    }
                }
            }
        }
        let mut state = this.inbox.state.lock();
        state.armed = false;
        state.status_pending |= more;
        if let Some(error) = failure {
            state.failed = true;
            drop(state);
            this.sink.fault(error);
        } else if retry && state.sealing {
            // Do not spin forever during a synchronous fenced join.
            // Retain original status and allow explicit recovery retry.
            state.failed = true;
        } else if retry {
            state.armed = true;
            reschedule(this.clone(), 1);
        } else {
            Self::arm(&this, &mut state);
        }
    }
}
