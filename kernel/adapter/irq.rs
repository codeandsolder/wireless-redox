// SPDX-License-Identifier: GPL-2.0-only
//! Dedicated Wave 7 CE IRQ registration and bounded delayed-work service.
//!
//! The hard handler only claims/masks the line and queues a preallocated
//! work item. The same IRQ-safe lock serializes close, claim, scheduling
//! and finish. The actual service runs outside that lock in process context.
//! Joining IRQ/work callbacks is independent of fencing device DMA.

use core::num::NonZeroU32;
use kernel::{
    bindings,
    prelude::*,
    sync::{Arc, lock::Lock},
    workqueue::{self, DelayedWork, WorkItem},
};
use wireless_ath12k::{
    ce_hw::PIPE_COUNT,
    ce_irq::{self, Closed, Disposition, Gate, Lines, Queued, Running, Schedule},
    ce_owner::Identity,
    platform_lifecycle::Admission,
    transport::BootIdentity,
};

pub(super) use super::irq_lock::{IrqSave, flush};

/// The gate is private to the set of live, exclusively registered lines.
/// No caller may independently change their IRQ disable depth.
pub(super) struct LinuxIo;

impl ce_irq::Io for LinuxIo {
    fn mask_nosync(&mut self, line: NonZeroU32) {
        // SAFETY: the private gate only refers to the set's registered lines.
        unsafe { bindings::disable_irq_nosync(line.get()) };
    }

    fn unmask(&mut self, line: NonZeroU32) {
        // SAFETY: registration guarantees IRQ-safe GIC mask/unmask, and
        // Gate has exactly one outstanding disable on this line.
        unsafe { bindings::enable_irq(line.get()) };
    }
}

/// CE interrupt ownership includes the device-side direct gate as well
/// as the registered GIC line. Hybrid hardware uses its programmed MSI.
struct CeIo {
    lines: Lines,
    direct: Option<super::ce::DirectHostInterrupts>,
    admission: Arc<Admission>,
}

impl CeIo {
    fn new(
        lines: Lines,
        direct: Option<super::ce::DirectHostInterrupts>,
        admission: Arc<Admission>,
    ) -> Result<Self> {
        if admission.crashed() {
            return Err(ENODEV);
        }
        if let Some(host) = &direct {
            let before = host.read();
            let mask = ce_irq::direct::Mask::all();
            host.set(mask, false);
            let after = host.read();
            pr_info!(
                "Wave7 direct CE IRQ initial gates: {:?} -> {:?}\n",
                before,
                after
            );
            if mask.apply(after, false) != after {
                return Err(EIO);
            }
        }
        Ok(Self {
            lines,
            direct,
            admission,
        })
    }

    fn set_direct(&self, line: NonZeroU32, enabled: bool) {
        // Mask Linux delivery after a crash without touching the suspect
        // direct CE registers. This provides no hardware isolation proof.
        if let Some(host) = &self.direct
            && !self.admission.crashed()
        {
            let mask = self
                .lines
                .pipes(line)
                .fold(ce_irq::direct::Mask::EMPTY, |mask, pipe| {
                    mask.union(ce_irq::direct::Mask::pipe(pipe))
                });
            host.set(mask, enabled);
        }
    }
}

impl ce_irq::Io for CeIo {
    fn mask_nosync(&mut self, line: NonZeroU32) {
        ce_irq::Io::mask_nosync(&mut LinuxIo, line);
        self.set_direct(line, false);
    }

    fn unmask(&mut self, line: NonZeroU32) {
        self.set_direct(line, true);
        ce_irq::Io::unmask(&mut LinuxIo, line);
    }
}

/// A bounded CE service pass and asynchronous recovery notification.
/// The latter may be called in hard IRQ context: it must not sleep or
/// synchronously join this work item.
pub(crate) trait Service: Send + Sync + 'static {
    fn service(&self, identity: Identity, request_poll: impl FnMut(u8)) -> Disposition;
    fn fault(&self, identity: Identity, reason: Option<ce_irq::Error>);
}

struct State {
    gate: Gate,
    io: CeIo,
    pending: [Option<Queued>; PIPE_COUNT],
    // Retain a rejected running owner instead of silently abandoning it.
    rejected: [Option<Running>; PIPE_COUNT],
}

#[pin_data]
struct Shared<S: Service> {
    #[pin]
    state: Lock<State, IrqSave>,
    service: S,
}

impl<S: Service> Shared<S> {
    fn new(boot: BootIdentity, lines: Lines, io: CeIo, service: S) -> Result<Arc<Self>> {
        Arc::pin_init(
            pin_init!(Self {
                state <- Lock::new(
                    State {
                        gate: Gate::new(boot, lines),
                        io,
                        pending: core::array::from_fn(|_| None),
                        rejected: core::array::from_fn(|_| None),
                    },
                    kernel::c_str!("wireless-redox-ce-gate"),
                    kernel::static_lock_class!(),
                ),
                service,
            }),
            GFP_KERNEL,
        )
    }
}

#[pin_data]
struct Worker<S: Service> {
    identity: Identity,
    shared: Arc<Shared<S>>,
    pollers: Option<Arc<Pollers<S>>>,
    #[pin]
    work: DelayedWork<Self>,
}

kernel::impl_has_delayed_work! {
    impl{S: Service} HasDelayedWork<Worker<S>> for Worker<S> { self.work }
}

impl<S: Service> Worker<S> {
    fn new(
        identity: Identity,
        shared: Arc<Shared<S>>,
        pollers: Option<Arc<Pollers<S>>>,
    ) -> Result<Arc<Self>> {
        Arc::pin_init(
            pin_init!(Self {
                identity,
                shared,
                pollers,
                work <- DelayedWork::new(
                    kernel::c_str!("wireless-redox-ce-work"),
                    kernel::static_lock_class!(),
                    kernel::c_str!("wireless-redox-ce-retry"),
                    kernel::static_lock_class!(),
                ),
            }),
            GFP_KERNEL,
        )
    }

    // Queue while the gate is locked. Closing cannot race past the handoff
    // and join a work item before its submission. A false kernel enqueue
    // means the same work item is already pending and will take the ticket.
    fn queue(this: &Arc<Self>, state: &mut State, ticket: Queued) {
        let delay = match ticket.schedule() {
            Schedule::Immediate => 0,
            Schedule::Delayed => 1,
        };
        // Gate transitions exclusively from Armed or Running to Queued.
        // Neither state can have a pending ticket in this slot.
        state.pending[usize::from(this.identity.pipe)] = Some(ticket);
        let _ = workqueue::system().enqueue_delayed(this.clone(), delay);
    }

    fn request_poll(
        this: &Arc<Self>,
        schedule: Schedule,
    ) -> core::result::Result<(), ce_irq::Error> {
        let mut state = this.shared.state.lock();
        if state.io.admission.crashed() {
            return Ok(());
        }
        if let Some(ticket) = state.gate.request_poll(this.identity, schedule)? {
            Self::queue(this, &mut state, ticket);
        }
        Ok(())
    }

    fn flush(&self) {
        flush(&self.work);
    }
}

impl<S: Service> WorkItem for Worker<S> {
    type Pointer = Arc<Self>;

    fn run(this: Arc<Self>) {
        let index = usize::from(this.identity.pipe);
        let running = {
            let mut state = this.shared.state.lock();
            let Some(ticket) = state.pending[index].take() else {
                return;
            };
            match state.gate.begin(ticket) {
                Ok(Some(running)) => running,
                Ok(None) => return,
                Err(rejected) => {
                    state.pending[index] = Some(rejected.work);
                    drop(state);
                    this.shared
                        .service
                        .fault(this.identity, Some(rejected.reason));
                    return;
                }
            }
        };
        let disposition = this.shared.service.service(this.identity, |pipe| {
            if let Some(pollers) = &this.pollers {
                let identity = Identity {
                    boot: this.identity.boot,
                    pipe,
                };
                if let Err(reason) = pollers.request(identity, Schedule::Immediate) {
                    this.shared.service.fault(identity, Some(reason));
                }
            }
        });
        let mut state = this.shared.state.lock();
        let State { gate, io, .. } = &mut *state;
        if io.admission.crashed() {
            gate.close(io);
        }
        match gate.finish(running, disposition, io) {
            Ok(Some(ticket)) => Self::queue(&this, &mut state, ticket),
            Ok(None) => {
                if disposition == Disposition::Fault {
                    drop(state);
                    this.shared.service.fault(this.identity, None);
                }
            }
            Err(rejected) => {
                state.rejected[index] = Some(rejected.work);
                drop(state);
                this.shared
                    .service
                    .fault(this.identity, Some(rejected.reason));
            }
        }
    }
}

/// Poll-only workers have no references back to this inventory, so the
/// IRQ workers can retain it without creating a reference cycle.
struct Pollers<S: Service> {
    boot: BootIdentity,
    workers: [Option<Arc<Worker<S>>>; PIPE_COUNT],
}

impl<S: Service> Pollers<S> {
    fn new(boot: BootIdentity, shared: &Arc<Shared<S>>) -> Result<Arc<Self>> {
        use wireless_ath12k::ce_profile::{DISABLE_INTERRUPT, HOST};
        let mut workers = core::array::from_fn(|_| None);
        for (index, (worker, profile)) in workers.iter_mut().zip(HOST).enumerate() {
            if profile.source_entries != 0 && profile.flags & DISABLE_INTERRUPT != 0 {
                let pipe = u8::try_from(index).map_err(|_| EINVAL)?;
                *worker = Some(Worker::new(Identity { boot, pipe }, shared.clone(), None)?);
            }
        }
        Ok(Arc::new(Self { boot, workers }, GFP_KERNEL)?)
    }

    fn request(
        &self,
        identity: Identity,
        schedule: Schedule,
    ) -> core::result::Result<(), ce_irq::Error> {
        if identity.boot != self.boot {
            return Err(ce_irq::Error::WrongBoot);
        }
        if let Some(worker) = self
            .workers
            .get(usize::from(identity.pipe))
            .ok_or(ce_irq::Error::Pipe)?
        {
            Worker::request_poll(worker, schedule)?;
        }
        Ok(())
    }

    fn join(&self) {
        for worker in self.workers.iter().flatten() {
            worker.flush();
        }
    }
}

/// A non-owning shutdown handle for requesting service on a poll-only
/// TX pipe. The shared gate rejects all requests after closure.
pub(crate) struct PollReporter<S: Service>(Arc<Pollers<S>>);

impl<S: Service> PollReporter<S> {
    pub(crate) fn request(
        &self,
        identity: Identity,
        schedule: Schedule,
    ) -> core::result::Result<(), ce_irq::Error> {
        self.0.request(identity, schedule)
    }
}

// Every registered line refers to the same pinned per-pipe workers.
// A shared MSI is registered once; each attached pipe receives its own
// work ticket under the physical gate's lock.
struct InterruptWorkers<S: Service> {
    boot: BootIdentity,
    lines: Lines,
    shared: Arc<Shared<S>>,
    workers: [Option<Arc<Worker<S>>>; PIPE_COUNT],
}

impl<S: Service> InterruptWorkers<S> {
    fn new(
        boot: BootIdentity,
        lines: Lines,
        shared: &Arc<Shared<S>>,
        pollers: &Arc<Pollers<S>>,
    ) -> Result<Arc<Self>> {
        let mut workers = core::array::from_fn(|_| None);
        for (index, slot) in workers.iter_mut().enumerate() {
            let pipe = u8::try_from(index).map_err(|_| EINVAL)?;
            if lines.line(pipe).is_some() {
                *slot = Some(Worker::new(
                    Identity { boot, pipe },
                    shared.clone(),
                    Some(pollers.clone()),
                )?);
            }
        }
        Ok(Arc::new(
            Self {
                boot,
                lines,
                shared: shared.clone(),
                workers,
            },
            GFP_KERNEL,
        )?)
    }

    fn interrupt(&self, line: NonZeroU32) -> bool {
        let mut state = self.shared.state.lock();
        let State { gate, io, .. } = &mut *state;
        if io.admission.crashed() {
            gate.close(io);
            return true;
        }
        match gate.interrupt(self.boot, line, io) {
            Ok(batch) => {
                let mut claimed = false;
                for (worker, ticket) in self.workers.iter().zip(batch) {
                    if let (Some(worker), Some(ticket)) = (worker, ticket) {
                        Worker::queue(worker, &mut state, ticket);
                        claimed = true;
                    }
                }
                claimed
            }
            Err(reason) => {
                drop(state);
                for pipe in self.lines.pipes(line) {
                    self.shared.service.fault(
                        Identity {
                            boot: self.boot,
                            pipe,
                        },
                        Some(reason),
                    );
                }
                true
            }
        }
    }

    fn join(&self) {
        for worker in self.workers.iter().flatten() {
            worker.flush();
        }
    }
}

// One stable callback cookie per physical IRQ. Registration teardown
// synchronizes the handler before dropping its reference to the workers.
struct Registration<S: Service> {
    line: NonZeroU32,
    workers: KBox<Arc<InterruptWorkers<S>>>,
}

impl<S: Service> Registration<S> {
    fn cookie(workers: &Arc<InterruptWorkers<S>>) -> *mut c_void {
        core::ptr::from_ref(workers).cast_mut().cast()
    }

    fn new(line: NonZeroU32, workers: Arc<InterruptWorkers<S>>) -> Result<Self> {
        let workers = KBox::new(workers, GFP_KERNEL)?;
        // SAFETY: the set owns the allocated physical GIC line. NO_AUTOEN
        // keeps it disabled until the entire inventory is initialized.
        kernel::error::to_result(unsafe {
            bindings::request_threaded_irq(
                line.get(),
                Some(Self::handler),
                None,
                bindings::IRQF_NO_AUTOEN as c_ulong,
                kernel::c_str!("wireless-redox-ce").as_char_ptr(),
                Self::cookie(&workers),
            )
        })?;
        Ok(Self { line, workers })
    }

    unsafe extern "C" fn handler(irq: c_int, cookie: *mut c_void) -> bindings::irqreturn_t {
        // SAFETY: free_irq joins this callback before releasing the stable cookie.
        let workers = unsafe { &*cookie.cast::<Arc<InterruptWorkers<S>>>() };
        if let Some(line) = u32::try_from(irq).ok().and_then(NonZeroU32::new)
            && workers.interrupt(line)
        {
            bindings::irqreturn::IRQ_HANDLED
        } else {
            bindings::irqreturn::IRQ_NONE
        }
    }
}

impl<S: Service> Drop for Registration<S> {
    fn drop(&mut self) {
        // SAFETY: exactly the registered line/cookie pair, still live.
        unsafe { bindings::free_irq(self.line.get(), Self::cookie(&self.workers)) };
    }
}

/// Owns the complete physical CE IRQ set and its deferred workers.
/// The platform keeps its direct IRQ or MSI-domain allocation alive until
/// this set is closed, joined and dropped, before freeing DMA resources.
pub(crate) struct Irqs<S: Service> {
    boot: BootIdentity,
    lines: Lines,
    shared: Arc<Shared<S>>,
    registrations: [Option<Registration<S>>; PIPE_COUNT],
    workers: Arc<InterruptWorkers<S>>,
    pollers: Arc<Pollers<S>>,
}

impl<S: Service> Irqs<S> {
    /// Register all validated CE IRQs initially masked.
    ///
    /// # Safety
    /// The caller owns the exact allocated physical GIC lines, supporting
    /// atomic mask/unmask. Multiple CE pipes can share an allocated vector.
    /// No other code changes their enable depth or releases/rebinds the
    /// lines while this set exists. Drop/join occur in process context,
    /// never from one of these handlers or workers.
    pub(crate) unsafe fn register(
        boot: BootIdentity,
        lines: Lines,
        direct: Option<super::ce::DirectHostInterrupts>,
        admission: Arc<Admission>,
        service: S,
    ) -> Result<Self> {
        let shared = Shared::new(boot, lines, CeIo::new(lines, direct, admission)?, service)?;
        let pollers = Pollers::new(boot, &shared)?;
        let workers = InterruptWorkers::new(boot, lines, &shared, &pollers)?;
        let mut registrations = core::array::from_fn(|_| None);
        for (slot, line) in registrations.iter_mut().zip(lines.iter()) {
            *slot = Some(Registration::new(line, workers.clone())?);
        }
        Ok(Self {
            boot,
            lines,
            shared,
            registrations,
            workers,
            pollers,
        })
    }

    pub(super) fn lines(&self) -> Lines {
        self.lines
    }

    /// Enable delivery only after hardware, ring owners and service are ready.
    pub(crate) fn start(&self) -> Result {
        let mut state = self.shared.state.lock();
        let State { gate, io, .. } = &mut *state;
        if io.admission.crashed() {
            return Err(ENODEV);
        }
        gate.start(io).map_err(|_| EINVAL)?;
        if io.admission.crashed() {
            return Err(ENODEV);
        }
        // The same IRQ-save lock prevents a handler from masking its bits
        // until this initial verification has completed.
        if let Some(host) = &io.direct {
            let observed = host.read();
            let mask = ce_irq::direct::Mask::all();
            pr_info!("Wave7 direct CE IRQ armed gates: {:?}\n", observed);
            if mask.apply(observed, true) != observed {
                let _ = gate.close(io);
                return Err(EIO);
            }
        }
        Ok(())
    }

    /// Stop rearming, then return the exact masked inventory for group join.
    pub(crate) fn close(&self) -> Closed {
        let mut state = self.shared.state.lock();
        let State { gate, io, .. } = &mut *state;
        gate.close(io)
    }

    /// Join the hard handlers and every delayed service pass outside the
    /// raw spinlock. The closed gate prevents callbacks from queueing again.
    /// This does not stop device DMA or join unrelated NAPI/timers.
    pub(crate) fn join(&self, closed: &Closed) -> Result {
        if closed.boot() != self.boot
            || closed.lines() != &self.lines
            || !self.shared.state.lock().gate.is_closed()
        {
            return Err(EINVAL);
        }
        for line in closed.lines().iter() {
            // SAFETY: all lines are still registered and have been masked.
            unsafe { bindings::synchronize_irq(line.get()) };
        }
        self.workers.join();
        self.pollers.join();
        let state = self.shared.state.lock();
        if !state.gate.drained()
            || state.pending.iter().any(Option::is_some)
            || state.rejected.iter().any(Option::is_some)
        {
            return Err(EBUSY);
        }
        Ok(())
    }

    /// First HTC Ready wait expired. Request service through the same
    /// physical-line gate and poll-only workers, never a second cursor.
    pub(super) fn poll_all(&self) -> Result {
        for line in self.lines.iter() {
            self.workers.interrupt(line);
        }
        for (index, worker) in self.pollers.workers.iter().enumerate() {
            if worker.is_some() {
                let identity = Identity {
                    boot: self.boot,
                    pipe: u8::try_from(index).map_err(|_| EINVAL)?,
                };
                self.pollers
                    .request(identity, Schedule::Immediate)
                    .map_err(|_| EIO)?;
            }
        }
        Ok(())
    }

    /// Request deferred polling after a successful TX publication, or
    /// retain a reporter for callers that do not own IRQ registration.
    pub(crate) fn poll_reporter(&self) -> PollReporter<S> {
        PollReporter(self.pollers.clone())
    }
}

impl<S: Service> Drop for Irqs<S> {
    fn drop(&mut self) {
        let closed = self.close();
        // Always synchronize actual callbacks before the registration
        // fields are dropped, including on a failed higher-level teardown.
        let _ = self.join(&closed);
    }
}
