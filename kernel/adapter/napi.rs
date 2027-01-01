// SPDX-License-Identifier: GPL-2.0-only
//! Grouped physical IRQ registration and private Linux NAPI callbacks.
//!
//! The native gate alone owns IRQ disable depth. Poll and process tickets
//! never coexist for a lane. The callback's final gate critical section
//! serializes successful NAPI completion, ticket transfer and shutdown.
//! All sleeping operations occur outside that critical section.

use super::{
    irq::{IrqSave, LinuxIo, flush},
    platform_irq,
};
use core::{ffi::c_void, num::NonZeroU32, ptr::NonNull};
use kernel::{
    bindings,
    prelude::*,
    sync::{Arc, lock::Lock},
    time::Jiffies,
    workqueue::{self, DelayedWork, WorkItem},
};
use wireless_ath12k::{
    dp_irq::{
        self, Batch, Deferred, Disposition, Gate, Inventory, Next, PollPlan, Queued, Running,
    },
    dp_service::{GROUPS, Group, Work},
    transport::BootIdentity,
};

const COUNT: usize = GROUPS as usize;
pub(super) const POLL_WEIGHT: u16 = 64;

unsafe extern "C" {
    fn wireless_redox_napi_create(
        cookie: *mut c_void,
        poll: unsafe extern "C" fn(*mut c_void, c_int) -> c_int,
        weight: c_int,
    ) -> *mut c_void;
    fn wireless_redox_napi_enable(owner: *mut c_void);
    fn wireless_redox_napi_disable(owner: *mut c_void);
    fn wireless_redox_napi_schedule(owner: *mut c_void);
    fn wireless_redox_napi_complete(owner: *mut c_void, done: c_int) -> bool;
    fn wireless_redox_napi_destroy(owner: *mut c_void);
}

/// The service may run in softirq context: no sleeping, no GRO submission
/// through this dummy NAPI, and no direct manipulation of scheduling/IRQs.
/// Process work is exclusive to the corresponding group ticket, and must
/// not synchronously join this registration. Fault notification may run
/// with the IRQ gate locked; it must only enqueue asynchronous recovery,
/// never reenter this gate or take a sleeping lock.
pub(crate) trait Service: Send + Sync + 'static {
    fn identity(&self) -> (BootIdentity, wireless_ath12k::ce_hw::Chip);
    // These two operations must not sleep or acquire the IRQ gate.
    fn close_admission(&self);
    fn admission_drained(&self) -> bool;
    fn poll(&self, group: Group, budget: u32) -> Poll;
    fn process(&self, group: Group) -> Process;
    fn fault(&self, group: u8, reason: Option<dp_irq::Error>);
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Poll {
    pub packets: u32,
    pub disposition: Disposition,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Process {
    Ready,
    Retry,
    Fault,
}

#[derive(Clone, Copy)]
struct Napi(NonNull<c_void>);

// SAFETY: Napi refers to the pinned C registration, whose lifetime is
// controlled by Irqs. Access through Shared requires the IRQ gate lock;
// deletion follows closed admission, napi_disable and callback join.
unsafe impl Send for Napi {}
// SAFETY: the methods perform kernel-synchronized scheduling operations.
// Registration enable/disable/destruction remain process-owner operations.
unsafe impl Sync for Napi {}

impl Napi {
    fn schedule(self) {
        // SAFETY: gate serialization guarantees a live enabled registration.
        unsafe { wireless_redox_napi_schedule(self.0.as_ptr()) };
    }

    fn complete(self, packets: c_int) -> bool {
        // SAFETY: called only by this registration's active NAPI callback.
        // The private dummy NAPI never uses GRO, netpoll or busy polling.
        unsafe { wireless_redox_napi_complete(self.0.as_ptr(), packets) }
    }
}

struct State {
    gate: Gate,
    napi: [Option<Napi>; COUNT],
    queued: Batch,
    deferred: [Option<Deferred>; COUNT],
    rejected: [Option<Running>; COUNT],
    stopped: bool,
}

impl State {
    fn queue(&mut self, ticket: Queued, schedule: bool) -> Result {
        let index = usize::from(ticket.group());
        // Both slots are private to the unique gate ticket.
        // The gate guarantees that this lane has no other pending ticket.
        // Store the owner before accessing the platform registration, so
        // a missing registration can still be cancelled on shutdown.
        if self.queued[index].is_some() || self.deferred[index].is_some() {
            return Err(EIO);
        }
        self.queued[index] = Some(ticket);
        let napi = self.napi[index].ok_or(EINVAL)?;
        if schedule {
            napi.schedule();
        }
        Ok(())
    }

    fn schedule(&mut self, batch: Batch) -> Result {
        let mut result = Ok(());
        for ticket in batch.into_iter().flatten() {
            if let Err(error) = self.queue(ticket, true) {
                result = Err(error);
            }
        }
        result
    }
}

#[pin_data]
struct Shared<S: Service> {
    boot: BootIdentity,
    #[pin]
    state: Lock<State, IrqSave>,
    service: S,
}

impl<S: Service> Shared<S> {
    fn fail(&self, state: &mut State, groups: u16, reason: Option<dp_irq::Error>) {
        // Stop new work on this boot, including other physical vectors.
        // A failure to schedule an already-masked group is not idle.
        self.service.close_admission();
        state.stopped = true;
        state.gate.close(&mut LinuxIo);
        for group in 0u8..GROUPS {
            if groups & (1u16 << group) != 0 {
                self.service.fault(group, reason);
            }
        }
    }

    fn new(boot: BootIdentity, inventory: Inventory, service: S) -> Result<Arc<Self>> {
        Arc::pin_init(
            pin_init!(Self {
                boot,
                state <- Lock::new(State {
                    gate: Gate::new(*boot, inventory),
                    napi: [None; COUNT],
                    queued: core::array::from_fn(|_| None),
                    deferred: core::array::from_fn(|_| None),
                    rejected: core::array::from_fn(|_| None),
                    stopped: false,
                }, kernel::c_str!("wireless-redox-dp-gate"), kernel::static_lock_class!()),
                service,
            }),
            GFP_KERNEL,
        )
    }
}

#[pin_data]
struct Worker<S: Service> {
    index: u8,
    group: Group,
    shared: Arc<Shared<S>>,
    #[pin]
    work: DelayedWork<Self>,
}

kernel::impl_has_delayed_work! {
    impl{S: Service} HasDelayedWork<Worker<S>> for Worker<S> { self.work }
}

impl<S: Service> Worker<S> {
    fn new(index: u8, group: Group, shared: Arc<Shared<S>>) -> Result<Arc<Self>> {
        Arc::pin_init(
            pin_init!(Self {
                index, group, shared,
                work <- DelayedWork::new(
                    kernel::c_str!("wireless-redox-dp-process"),
                    kernel::static_lock_class!(),
                    kernel::c_str!("wireless-redox-dp-retry"),
                    kernel::static_lock_class!(),
                ),
            }),
            GFP_KERNEL,
        )
    }

    fn process_later(this: &Arc<Self>, state: &mut State, owner: Deferred, delay: Jiffies) {
        state.deferred[usize::from(this.index)] = Some(owner);
        let _ = workqueue::system().enqueue_delayed(this.clone(), delay);
    }

    fn poll(this: &Arc<Self>, budget: c_int) -> c_int {
        let Ok(quota) = u32::try_from(budget) else {
            return 0;
        };
        let index = usize::from(this.index);
        let running = {
            let mut state = this.shared.state.lock();
            let Some(napi) = state.napi[index] else {
                return 0;
            };
            let Some(ticket) = state.queued[index].take() else {
                if quota != 0 {
                    let _ = napi.complete(0);
                }
                return 0;
            };
            match state.gate.begin(ticket) {
                Ok(Some(running)) => running,
                Ok(None) => {
                    if quota != 0 {
                        let _ = napi.complete(0);
                    }
                    return 0;
                }
                Err(rejected) => {
                    state.queued[index] = Some(rejected.owner);
                    if quota != 0 {
                        let _ = napi.complete(0);
                    }
                    this.shared.service.fault(this.index, Some(rejected.reason));
                    return 0;
                }
            }
        };

        // No gate lock while consuming DMA, taking packet locks or
        // delivering packets. The running ticket keeps this lane exclusive.
        let result = this.shared.service.poll(this.group, quota);
        let (packets, disposition) = if result.packets <= quota {
            (result.packets, result.disposition)
        } else {
            (0, Disposition::Fault)
        };
        let mut state = this.shared.state.lock();
        let Some(napi) = state.napi[index] else {
            state.rejected[index] = Some(running);
            return 0;
        };
        let plan = PollPlan::new(quota, packets, disposition, state.stopped);
        let completed = match plan {
            PollPlan::Complete { returned, .. } => {
                napi.complete(c_int::try_from(returned).unwrap_or(0))
            }
            PollPlan::Retain { .. } => false,
        };
        let finish = plan.finish(completed);
        match state.gate.finish(running, finish.disposition, &mut LinuxIo) {
            Ok(Next::Idle) => {}
            Ok(Next::Poll(ticket)) => {
                // A failed completion handshake means Linux still owns
                // the scheduled NAPI. Only successful completion followed
                // by a native retrigger needs an explicit new schedule.
                if state.queue(ticket, finish.reschedule).is_err() {
                    this.shared.fail(&mut state, 1u16 << this.index, None);
                }
            }
            Ok(Next::Process(ticket)) => Self::process_later(this, &mut state, ticket, 1),
            Err(rejected) => {
                state.rejected[index] = Some(rejected.owner);
                this.shared.service.fault(this.index, Some(rejected.reason));
            }
        }
        if disposition == Disposition::Fault {
            this.shared.service.fault(this.index, None);
        }
        // No access to callback-owned data after releasing this lock.
        // napi_disable may already have returned following completion.
        c_int::try_from(finish.returned).unwrap_or(0)
    }

    unsafe extern "C" fn callback(cookie: *mut c_void, budget: c_int) -> c_int {
        // SAFETY: the NAPI registration owns this stable boxed Arc until
        // disabled, deleted, and the final critical section is joined.
        let worker = unsafe { &*cookie.cast::<Arc<Self>>() };
        Self::poll(worker, budget)
    }
}

impl<S: Service> WorkItem for Worker<S> {
    type Pointer = Arc<Self>;

    fn run(this: Arc<Self>) {
        let index = usize::from(this.index);
        let ticket = {
            let mut state = this.shared.state.lock();
            let Some(ticket) = state.deferred[index].take() else {
                return;
            };
            if state.stopped {
                if let Err(rejected) = state.gate.cancel_process(ticket) {
                    state.deferred[index] = Some(rejected.owner);
                }
                return;
            }
            ticket
        };
        let result = this.shared.service.process(this.group);
        let mut state = this.shared.state.lock();
        if state.stopped {
            if let Err(rejected) = state.gate.cancel_process(ticket) {
                state.deferred[index] = Some(rejected.owner);
            }
            if result == Process::Fault {
                this.shared.fail(&mut state, 1u16 << this.index, None);
            }
            return;
        }
        match result {
            Process::Ready => match state.gate.resume(ticket) {
                Ok(Some(ticket)) => {
                    if state.queue(ticket, true).is_err() {
                        this.shared.fail(&mut state, 1u16 << this.index, None);
                    }
                }
                Ok(None) => {}
                Err(rejected) => {
                    state.deferred[index] = Some(rejected.owner);
                    this.shared.service.fault(this.index, Some(rejected.reason));
                }
            },
            Process::Retry => Self::process_later(&this, &mut state, ticket, 1),
            Process::Fault => {
                // Preserve the deferred ticket and the disabled vector
                // until recovery closes this boot's gate.
                state.deferred[index] = Some(ticket);
                this.shared.service.fault(this.index, None);
            }
        }
    }
}

struct Registration<S: Service> {
    napi: Napi,
    worker: KBox<Arc<Worker<S>>>,
    enabled: bool,
}

impl<S: Service> Registration<S> {
    fn new(worker: Arc<Worker<S>>, weight: c_int) -> Result<Self> {
        let worker = KBox::new(worker, GFP_KERNEL)?;
        let cookie = core::ptr::from_ref(&*worker).cast_mut().cast();
        // SAFETY: the boxed cookie is stable and owned until NAPI deletion.
        // Creation is in process context and leaves NAPI disabled.
        let raw = unsafe { wireless_redox_napi_create(cookie, Worker::<S>::callback, weight) };
        let napi = Napi(NonNull::new(raw).ok_or(ENOMEM)?);
        Ok(Self {
            napi,
            worker,
            enabled: false,
        })
    }

    fn enable(&mut self) {
        if !self.enabled {
            // SAFETY: process context, no concurrent lifecycle transition.
            unsafe { wireless_redox_napi_enable(self.napi.0.as_ptr()) };
            self.enabled = true;
        }
    }

    fn join(&mut self) {
        if self.enabled {
            // SAFETY: the gate is closed before this synchronous disable.
            unsafe { wireless_redox_napi_disable(self.napi.0.as_ptr()) };
            self.enabled = false;
        }
        flush(&self.worker.work);
    }
}

impl<S: Service> Drop for Registration<S> {
    fn drop(&mut self) {
        self.join();
        // SAFETY: disabled, joined, and no future schedule can occur.
        unsafe { wireless_redox_napi_destroy(self.napi.0.as_ptr()) };
    }
}

struct Line<S: Service> {
    irq: NonZeroU32,
    shared: KBox<Arc<Shared<S>>>,
}

impl<S: Service> Line<S> {
    fn cookie(shared: &Arc<Shared<S>>) -> *mut c_void {
        core::ptr::from_ref(shared).cast_mut().cast()
    }

    fn new(irq: NonZeroU32, shared: Arc<Shared<S>>, inventory: &Inventory) -> Result<Self> {
        let shared = KBox::new(shared, GFP_KERNEL)?;
        // Identify the physical role without embedding a boot-specific IRQ
        // number. Leave affinity to the host's interrupt policy.
        let action = match inventory.dedicated_direct_ring(irq) {
            Some(Work::Tx(0)) => kernel::c_str!("wireless-redox-dp-ipq5332-tx0"),
            Some(Work::Tx(1)) => kernel::c_str!("wireless-redox-dp-ipq5332-tx1"),
            Some(Work::Tx(2)) => kernel::c_str!("wireless-redox-dp-ipq5332-tx2"),
            Some(Work::ReoDestination(0)) => kernel::c_str!("wireless-redox-dp-ipq5332-rx0"),
            Some(Work::ReoDestination(1)) => kernel::c_str!("wireless-redox-dp-ipq5332-rx1"),
            Some(Work::ReoDestination(2)) => kernel::c_str!("wireless-redox-dp-ipq5332-rx2"),
            Some(Work::ReoDestination(3)) => kernel::c_str!("wireless-redox-dp-ipq5332-rx3"),
            _ => kernel::c_str!("wireless-redox-dp"),
        };
        // SAFETY: caller supplies exclusive allocated GIC lines, each
        // registered exactly once. Stable cookie survives free_irq.
        kernel::error::to_result(unsafe {
            bindings::request_threaded_irq(
                irq.get(),
                Some(Self::handler),
                None,
                bindings::IRQF_NO_AUTOEN as c_ulong,
                action.as_char_ptr(),
                Self::cookie(&shared),
            )
        })?;
        Ok(Self { irq, shared })
    }

    unsafe extern "C" fn handler(irq: c_int, cookie: *mut c_void) -> bindings::irqreturn_t {
        // SAFETY: this exact registration's stable cookie.
        let shared = unsafe { &*cookie.cast::<Arc<Shared<S>>>() };
        let Some(irq) = u32::try_from(irq).ok().and_then(NonZeroU32::new) else {
            return bindings::irqreturn::IRQ_NONE;
        };
        let mut state = shared.state.lock();
        let Some(groups) = state.gate.groups(irq) else {
            return bindings::irqreturn::IRQ_NONE;
        };
        match state.gate.interrupt(shared.boot, irq, &mut LinuxIo) {
            Ok(batch) => {
                if state.schedule(batch).is_err() {
                    shared.fail(&mut state, groups, None);
                }
            }
            Err(reason) => shared.fail(&mut state, groups, Some(reason)),
        }
        bindings::irqreturn::IRQ_HANDLED
    }
}

impl<S: Service> Drop for Line<S> {
    fn drop(&mut self) {
        // SAFETY: exact line and cookie; the kernel joins the hard handler.
        unsafe { bindings::free_irq(self.irq.get(), Self::cookie(&self.shared)) };
    }
}

pub(crate) struct Irqs<S: Service> {
    shared: Arc<Shared<S>>,
    lines: KVVec<Line<S>>,
    groups: [Option<Registration<S>>; COUNT],
    started: bool,
    pause_joined: bool,
    inventory: Inventory,
}

impl<S: Service> Irqs<S> {
    /// # Safety
    /// The caller retains the original exclusive DP IRQ domain allocation,
    /// separate from CE IRQs, for this boot. The GIC supports atomic masking.
    /// Registration and lifecycle calls run in process context. Service
    /// obeys its non-sleeping callback contract and does not use dummy GRO.
    pub(crate) unsafe fn register(interrupts: &platform_irq::Armed, service: S) -> Result<Self> {
        let inventory = interrupts.routing().dp();
        let (boot, chip) = service.identity();
        if boot != interrupts.boot() || chip != inventory.chip() {
            return Err(EINVAL);
        }
        let shared = Shared::new(boot, inventory, service)?;
        let mut groups = core::array::from_fn(|_| None);
        for (index, slot) in (0u8..GROUPS).zip(&mut groups) {
            if !inventory.active(index) {
                continue;
            }
            let group = Group::new(inventory.chip(), index).map_err(|_| EINVAL)?;
            let worker = Worker::new(index, group, shared.clone())?;
            *slot = Some(Registration::new(worker, c_int::from(POLL_WEIGHT))?);
        }
        {
            let mut state = shared.state.lock();
            for (slot, registration) in state.napi.iter_mut().zip(&groups) {
                *slot = registration.as_ref().map(|registration| registration.napi);
            }
        }
        let mut lines = KVVec::with_capacity(inventory.lines().count(), GFP_KERNEL)?;
        for irq in inventory.lines() {
            lines.push(Line::new(irq, shared.clone(), &inventory)?, GFP_KERNEL)?;
        }
        Ok(Self {
            shared,
            lines,
            groups,
            started: false,
            pause_joined: false,
            inventory,
        })
    }

    pub(super) fn uses_interrupts(&self, interrupts: &platform_irq::Armed) -> bool {
        self.shared.boot == interrupts.boot() && self.inventory == interrupts.routing().dp()
    }

    pub(super) fn service(&self) -> &S {
        &self.shared.service
    }

    pub(crate) fn start(&mut self) -> Result {
        if self.started || self.shared.state.lock().stopped {
            return Err(EINVAL);
        }
        for group in self.groups.iter_mut().flatten() {
            group.enable();
        }
        let mut state = self.shared.state.lock();
        let batch = state.gate.start_poll(&mut LinuxIo).map_err(|_| EINVAL)?;
        if let Err(error) = state.schedule(batch) {
            let groups = (0u8..GROUPS)
                .filter(|&group| self.inventory.active(group))
                .fold(0u16, |mask, group| mask | (1 << group));
            self.shared.fail(&mut state, groups, None);
            return Err(error);
        }
        self.started = true;
        Ok(())
    }

    pub(crate) fn request(&self, group: u8) -> Result {
        let mut state = self.shared.state.lock();
        if state.stopped || !self.started {
            return Err(ENODEV);
        }
        let batch = state
            .gate
            .request(self.shared.boot, group, &mut LinuxIo)
            .map_err(|_| EINVAL)?;
        if let Err(error) = state.schedule(batch) {
            self.shared.fail(&mut state, 1u16 << group, None);
            return Err(error);
        }
        Ok(())
    }

    /// Reversibly stop the original scheduling owner for a same-boot
    /// datapath reset. The caller separately pauses all packet, REO and
    /// upper-layer producers before invoking this operation.
    pub(crate) fn pause(&mut self) -> Result {
        if !self.started || self.pause_joined {
            return Err(EBUSY);
        }
        let mut state = self.shared.state.lock();
        if state.stopped {
            return Err(EBUSY);
        }
        state.gate.pause(&mut LinuxIo).map_err(|_| EBUSY)?;
        state.stopped = true;
        Ok(())
    }

    /// Join the original IRQ/NAPI and delayed process callbacks while
    /// retaining registrations, DMA owners and the scheduling serial.
    /// This is not a join of external producers or a hardware fence.
    pub(crate) fn join_pause(&mut self) -> Result {
        self.join_stopped()?;
        if !self.shared.state.lock().gate.paused_drained() {
            return Err(EBUSY);
        }
        self.pause_joined = true;
        Ok(())
    }

    /// Reenable the same registrations and repoll all active groups.
    ///
    /// # Safety
    /// The original recovery owner must have completed the physical
    /// reset and restored the retained rings, and reopened the original
    /// packet admission. A terminal fault cannot reopen this gate.
    pub(crate) unsafe fn resume_pause(&mut self) -> Result {
        if !self.pause_joined || !self.shared.state.lock().gate.paused_drained() {
            return Err(EBUSY);
        }
        for group in self.groups.iter_mut().flatten() {
            group.enable();
        }
        let mut state = self.shared.state.lock();
        let batch = state.gate.resume_poll(&mut LinuxIo).map_err(|_| EBUSY)?;
        state.stopped = false;
        self.pause_joined = false;
        if let Err(error) = state.schedule(batch) {
            let groups = (0u8..GROUPS)
                .filter(|&group| self.inventory.active(group))
                .fold(0u16, |mask, group| mask | (1 << group));
            self.shared.fail(&mut state, groups, None);
            return Err(error);
        }
        Ok(())
    }

    pub(crate) fn close(&self) {
        self.shared.service.close_admission();
        let mut state = self.shared.state.lock();
        state.stopped = true;
        state.gate.close(&mut LinuxIo);
    }

    fn join_stopped(&mut self) -> Result {
        if !self.shared.state.lock().stopped {
            return Err(EINVAL);
        }
        for line in self.lines.iter() {
            // SAFETY: stopped gate, still-registered IRQ.
            unsafe { bindings::synchronize_irq(line.irq.get()) };
        }
        for group in self.groups.iter_mut().flatten() {
            group.join();
        }
        // napi_disable waits for NAPI ownership, not necessarily the
        // callback return. The final gate critical section joins remaining
        // gate accesses; terminal deletion also synchronizes the network.
        let mut state = self.shared.state.lock();
        for index in 0..COUNT {
            if let Some(ticket) = state.queued[index].take()
                && let Err(rejected) = state.gate.cancel_poll(ticket)
            {
                state.queued[index] = Some(rejected.owner);
            }
            if let Some(ticket) = state.deferred[index].take()
                && let Err(rejected) = state.gate.cancel_process(ticket)
            {
                state.deferred[index] = Some(rejected.owner);
            }
        }
        if state.rejected.iter().any(Option::is_some)
            || state.queued.iter().any(Option::is_some)
            || state.deferred.iter().any(Option::is_some)
        {
            return Err(EBUSY);
        }
        Ok(())
    }

    pub(crate) fn join(&mut self) -> Result {
        self.join_stopped()?;
        let mut state = self.shared.state.lock();
        if !state.gate.drained() || !self.shared.service.admission_drained() {
            return Err(EBUSY);
        }
        state.napi.fill(None);
        self.pause_joined = false;
        Ok(())
    }
}

impl<S: Service> Drop for Irqs<S> {
    fn drop(&mut self) {
        self.close();
        let _ = self.join();
    }
}
