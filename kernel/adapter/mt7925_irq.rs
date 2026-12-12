// SPDX-License-Identifier: GPL-2.0-only
//! Native MT7925 interrupt plane and preallocated Linux poll workers.
//!
//! Register transactions, IRQ snapshot and enqueue/close share one IRQ-save
//! lock. Worker service and command waits run outside it. TX notification
//! never takes the command ring lock, which may be held by the waiter.

use kernel::{
    device::{Bound, Device},
    irq::{Handler, IrqReturn},
    prelude::*,
    sync::{Arc, lock::Lock},
    workqueue::{self, DelayedWork, WorkItem},
};
use wireless_mt7925::{
    boot, dma,
    ftm::route,
    mmio::Registers,
    pci::RingMemory,
    plane::{self, Disposition, Plane, Schedule},
    session::Epoch,
};

use super::{
    irq_lock::{IrqSave, flush},
    mt7925::Bar,
    mt7925_inbox::Mailbox,
};

type Problem = plane::Error<Error>;

#[derive(Debug)]
pub(crate) enum Cause {
    Plane(Problem),
    Mailbox(Error),
    Regulatory(Error),
    Scan(Error),
    Interface(Error),
    Ftm(Error),
    Service { poll: dma::Poll, error: Error },
}

#[derive(Debug)]
pub(crate) struct Fault {
    pub(crate) cause: Cause,
    pub(crate) masking: Option<Problem>,
}

/// The controller, mailbox, and exclusive register owner share one epoch.
#[pin_data]
pub(crate) struct ControlPlane {
    epoch: Epoch,
    mailbox: Arc<Mailbox>,
    #[pin]
    state: Lock<Plane<Bar>, IrqSave>,
}

impl ControlPlane {
    pub(crate) fn new(bar: Bar, mailbox: Arc<Mailbox>) -> Result<Arc<Self>> {
        let epoch = bar.epoch();
        if mailbox.epoch() != epoch {
            return Err(EINVAL);
        }
        Arc::pin_init(
            pin_init!(Self {
                epoch,
                mailbox,
                state <- Lock::new(
                    Plane::new(*epoch, bar.into_registers()),
                    kernel::c_str!("mt7925-control"),
                    kernel::static_lock_class!(),
                ),
            }),
            GFP_KERNEL,
        )
    }

    pub(crate) const fn epoch(&self) -> Epoch {
        self.epoch
    }

    pub(crate) fn dma_state(&self) -> dma::State {
        self.state.lock().dma_state()
    }

    pub(crate) fn install_ftm(&self, profile: route::Profile) -> Result {
        self.state.lock().install_ftm(profile).map_err(|_| EINVAL)
    }

    pub(crate) fn ftm_active(&self) -> bool {
        self.state.lock().ftm_active()
    }

    /// Keep the route and register owner together under the same IRQ-save
    /// lock. Close admission on uncertain hardware state before unlocking;
    /// the caller notifies recovery without holding this lock.
    pub(crate) fn with_ftm<R>(
        &self,
        operation: impl FnOnce(&mut route::Owner, &mut Registers<Bar>) -> R,
    ) -> (Result<R>, Option<Fault>) {
        let mut state = self.state.lock();
        let result = state.with_ftm(operation).map_err(|_| EBUSY);
        let fault = if state.ftm_faulted() {
            self.fault(&mut state, Cause::Ftm(EIO))
        } else {
            None
        };
        (result, fault)
    }

    pub(crate) fn port(this: &Arc<Self>) -> BootPort {
        BootPort(this.clone())
    }

    pub(crate) fn begin_stop(&self) -> core::result::Result<(), Problem> {
        self.state.lock().begin_stop()
    }

    pub(crate) fn poll_stopped(&self) -> core::result::Result<bool, Problem> {
        self.state.lock().poll_stopped()
    }

    pub(crate) fn configure(
        &self,
        rings: [RingMemory; 5],
        force_reset: bool,
    ) -> core::result::Result<(), Problem> {
        self.state.lock().configure(rings, force_reset)
    }

    pub(crate) fn start(&self) -> core::result::Result<(), Problem> {
        self.state.lock().start()
    }

    pub(crate) fn pause(&self) -> core::result::Result<(), Problem> {
        self.state.lock().pause()
    }

    pub(crate) fn begin_suspend(&self) -> core::result::Result<(), Problem> {
        self.state.lock().begin_suspend()
    }

    pub(crate) fn poll_suspended(&self) -> core::result::Result<bool, Problem> {
        self.state.lock().poll_suspended()
    }

    /// Mask and close first, then synchronize the registered IRQ and join
    /// command owners and workers before stopping DMA. The caller must
    /// establish a real external device fence before releasing mappings.
    pub(crate) fn close(&self) -> core::result::Result<(), Problem> {
        let mut state = self.state.lock();
        let result = state.close();
        self.mailbox.close();
        result
    }

    pub(super) fn signal_fault(&self, cause: Cause) -> Option<Fault> {
        self.fault(&mut self.state.lock(), cause)
    }

    fn fault(&self, state: &mut Plane<Bar>, cause: Cause) -> Option<Fault> {
        if state.is_closed() {
            return None;
        }
        let masking = state.close().err();
        // Lock order: controller -> mailbox. Mailbox operations never take
        // the controller lock. Wakeups are IRQ-safe.
        self.mailbox.close();
        Some(Fault { cause, masking })
    }
}

/// Boot access does not retain the IRQ-save guard across any sleep or
/// command transaction; it takes the lock only for one control operation.
pub(crate) struct BootPort(Arc<ControlPlane>);

impl boot::Control for BootPort {
    type BusError = Error;
    type Bus = Bar;

    fn epoch(&self) -> Epoch {
        self.0.epoch
    }

    fn transaction<R>(
        &mut self,
        operation: impl FnOnce(
            &mut Registers<Bar>,
            &mut dma::Controller,
        ) -> core::result::Result<R, boot::Error<Error>>,
    ) -> core::result::Result<R, boot::Error<Error>> {
        self.0.state.lock().transaction(operation)
    }
}

/// A bounded process-context service pass and asynchronous recovery signal.
/// Fault may run from a hard IRQ: it must neither sleep nor join work.
pub(crate) struct Pass {
    pub(crate) disposition: Disposition,
    /// An RX worker delivered complete MCU messages and must kick the
    /// independent command maintenance worker, including when idle.
    pub(crate) maintenance: bool,
}

pub(crate) trait Service: Send + Sync + 'static {
    fn poll(&self, poll: dma::Poll) -> Result<Pass>;
    fn fault(&self, fault: Fault);
}

#[pin_data]
struct Worker<S: Service> {
    poll: dma::Poll,
    control: Arc<ControlPlane>,
    service: Arc<S>,
    maintenance: Option<Arc<Worker<S>>>,
    #[pin]
    work: DelayedWork<Self>,
}

kernel::impl_has_delayed_work! {
    impl{S: Service} HasDelayedWork<Worker<S>> for Worker<S> { self.work }
}

impl<S: Service> Worker<S> {
    fn new(
        poll: dma::Poll,
        control: Arc<ControlPlane>,
        service: Arc<S>,
        maintenance: Option<Arc<Worker<S>>>,
    ) -> Result<Arc<Self>> {
        Arc::pin_init(
            pin_init!(Self {
                poll,
                control,
                service,
                maintenance,
                work <- DelayedWork::new(
                    kernel::c_str!("mt7925-poll"),
                    kernel::static_lock_class!(),
                    kernel::c_str!("mt7925-poll-delay"),
                    kernel::static_lock_class!(),
                ),
            }),
            GFP_KERNEL,
        )
    }

    // Called only under the plane lock, for a reservation returned by it.
    // False means this same work item is already queued; that callback will
    // take the coalesced ticket. Never cancel an Arc-backed delayed item
    // without letting its Rust trampoline reclaim the queued reference.
    fn queue(this: &Arc<Self>, schedule: Schedule) {
        let delay = if schedule.delayed { 1 } else { 0 };
        let _ = workqueue::system().enqueue_delayed(this.clone(), delay);
    }
}

impl<S: Service> WorkItem for Worker<S> {
    type Pointer = Arc<Self>;

    fn run(this: Arc<Self>) {
        let ticket = {
            let mut state = this.control.state.lock();
            match state.begin(this.poll) {
                Ok(Some(ticket)) => ticket,
                Ok(None) => return,
                Err(error) => {
                    let fault = this.control.fault(&mut state, Cause::Plane(error));
                    drop(state);
                    if let Some(fault) = fault {
                        this.service.fault(fault);
                    }
                    return;
                }
            }
        };
        let disposition = this.service.poll(this.poll);
        let mut state = this.control.state.lock();
        let cause = match disposition {
            Ok(pass) => {
                match state.finish(ticket, pass.disposition) {
                    Ok(Some(schedule)) => Self::queue(&this, schedule),
                    Ok(None) => {}
                    Err(error) => {
                        let fault = this.control.fault(&mut state, Cause::Plane(error));
                        drop(state);
                        if let Some(fault) = fault {
                            this.service.fault(fault);
                        }
                        return;
                    }
                }
                if !pass.maintenance || state.is_closed() || state.is_paused() {
                    return;
                }
                let Some(maintenance) = &this.maintenance else {
                    return;
                };
                match state.request_maintenance() {
                    Ok(Some(schedule)) => {
                        Self::queue(maintenance, schedule);
                        return;
                    }
                    Ok(None) => return,
                    Err(error) => Cause::Plane(error),
                }
            }
            Err(error) => {
                let fault = this.control.fault(
                    &mut state,
                    Cause::Service {
                        poll: this.poll,
                        error,
                    },
                );
                // A failed pass still retires its active callback reservation
                // after closing; it must never reenable hardware interrupts.
                let _ = state.finish(ticket, Disposition::Idle);
                drop(state);
                if let Some(fault) = fault {
                    this.service.fault(fault);
                }
                return;
            }
        };
        let fault = this.control.fault(&mut state, cause);
        drop(state);
        if let Some(fault) = fault {
            this.service.fault(fault);
        }
    }
}

/// The registered PCI handler and three preallocated delayed-work items.
/// Each worker owns the control/service Arcs, never the handler itself.
pub(crate) struct Workers<S: Service> {
    control: Arc<ControlPlane>,
    service: Arc<S>,
    workers: [Arc<Worker<S>>; 3],
}

impl<S: Service> Workers<S> {
    pub(crate) fn new(control: Arc<ControlPlane>, service: Arc<S>) -> Result<Self> {
        let tx = Worker::new(dma::Poll::Tx, control.clone(), service.clone(), None)?;
        let workers = [
            tx.clone(),
            Worker::new(
                dma::Poll::RxMcu,
                control.clone(),
                service.clone(),
                Some(tx.clone()),
            )?,
            Worker::new(
                dma::Poll::RxData,
                control.clone(),
                service.clone(),
                Some(tx),
            )?,
        ];
        Ok(Self {
            control,
            service,
            workers,
        })
    }

    pub(crate) fn control(&self) -> Arc<ControlPlane> {
        self.control.clone()
    }

    pub(crate) fn matches_service(&self, service: &Arc<S>) -> bool {
        Arc::ptr_eq(&self.service, service)
    }

    /// Keep the exact workers alive while the IRQ registration is removed.
    pub(super) fn retain(&self) -> Self {
        Self {
            control: self.control.clone(),
            service: self.service.clone(),
            workers: self.workers.each_ref().map(Arc::clone),
        }
    }

    /// The caller has permanently closed admission and removed the IRQ.
    /// No later callback can enqueue a worker. Flush every original item.
    pub(super) fn join_closed(&self) {
        for worker in &self.workers {
            flush(&worker.work);
        }
    }

    /// After closing or pausing admission and synchronizing the IRQ
    /// registration, join every callback. No new enqueue can race.
    pub(crate) fn join_quiesced(&self) -> Result {
        {
            let state = self.control.state.lock();
            if !state.is_closed() && !state.is_paused() {
                return Err(EBUSY);
            }
        }
        self.join_closed();
        Ok(())
    }

    /// Restore retained DMA and schedule every poll group atomically
    /// with the IRQ admission transition.
    pub(crate) fn resume_retained(&self) -> core::result::Result<(), Problem> {
        let mut state = self.control.state.lock();
        for schedule in state.resume_retained()?.into_iter().flatten() {
            Worker::queue(&self.workers[schedule.poll.index()], schedule);
        }
        Ok(())
    }
}

impl<S: Service> Handler for Workers<S> {
    fn handle(&self, _: &Device<Bound>) -> IrqReturn {
        let mut state = self.control.state.lock();
        let dispatch = match state.interrupt() {
            Ok(Some(dispatch)) => dispatch,
            Ok(None) => return IrqReturn::None,
            Err(error) => {
                let fault = self.control.fault(&mut state, Cause::Plane(error));
                drop(state);
                if let Some(fault) = fault {
                    self.service.fault(fault);
                }
                return IrqReturn::Handled;
            }
        };
        if dispatch.tx_progress {
            // Always notify before waiting for or scheduling TX reclamation.
            // TX sources are already unmasked by the portable control plane.
            if let Err(error) = self.control.mailbox.notify_tx(self.control.epoch) {
                let fault = self.control.fault(&mut state, Cause::Mailbox(error));
                drop(state);
                if let Some(fault) = fault {
                    self.service.fault(fault);
                }
                return IrqReturn::Handled;
            }
        }
        for schedule in dispatch.schedule.into_iter().flatten() {
            Worker::queue(&self.workers[schedule.poll.index()], schedule);
        }
        if dispatch.acknowledged == 0 {
            IrqReturn::None
        } else {
            IrqReturn::Handled
        }
    }
}
