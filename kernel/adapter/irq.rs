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
    sync::{
        Arc,
        lock::{Backend, Lock},
    },
    workqueue::{self, DelayedWork, Work, WorkItem},
};
use wireless_ath12k::{
    ce_hw::PIPE_COUNT,
    ce_irq::{self, Closed, Disposition, Gate, Lines, Queued, Running, Schedule},
    ce_owner::Identity,
    transport::BootIdentity,
};

unsafe extern "C" {
    fn wireless_redox_raw_lock_init(
        lock: *mut bindings::raw_spinlock_t,
        name: *const c_char,
        key: *mut bindings::lock_class_key,
    );
    fn wireless_redox_raw_lock_irqsave(lock: *mut bindings::raw_spinlock_t) -> c_ulong;
    fn wireless_redox_raw_trylock_irqsave(
        lock: *mut bindings::raw_spinlock_t,
        flags: *mut c_ulong,
    ) -> bool;
    fn wireless_redox_raw_unlock_irqrestore(lock: *mut bindings::raw_spinlock_t, flags: c_ulong);
    fn wireless_redox_raw_lock_assert_held(lock: *mut bindings::raw_spinlock_t);
}

pub(super) struct IrqSave;

// SAFETY: the raw kernel spinlock provides CPU exclusion, including when
// the same lock is acquired from a hard IRQ. Its irqsave/restore pair
// preserves the caller's local interrupt state, including on trylock failure.
unsafe impl Backend for IrqSave {
    type State = bindings::raw_spinlock_t;
    type GuardState = c_ulong;

    unsafe fn init(ptr: *mut Self::State, name: *const c_char, key: *mut bindings::lock_class_key) {
        // SAFETY: the Lock constructor supplies valid state and static lockdep metadata.
        unsafe { wireless_redox_raw_lock_init(ptr, name, key) };
    }

    unsafe fn lock(ptr: *mut Self::State) -> Self::GuardState {
        // SAFETY: Lock has initialized and pinned the raw spinlock.
        unsafe { wireless_redox_raw_lock_irqsave(ptr) }
    }

    unsafe fn try_lock(ptr: *mut Self::State) -> Option<Self::GuardState> {
        let mut flags = 0;
        // SAFETY: the lock is initialized and flags is writable for the call.
        if unsafe { wireless_redox_raw_trylock_irqsave(ptr, &mut flags) } {
            Some(flags)
        } else {
            None
        }
    }

    unsafe fn unlock(ptr: *mut Self::State, flags: &Self::GuardState) {
        // SAFETY: the guard belongs to this lock and the current CPU.
        unsafe { wireless_redox_raw_unlock_irqrestore(ptr, *flags) };
    }

    unsafe fn assert_is_held(ptr: *mut Self::State) {
        // SAFETY: the state is initialized.
        unsafe { wireless_redox_raw_lock_assert_held(ptr) };
    }
}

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

/// A bounded CE service pass and asynchronous recovery notification.
/// The latter may be called in hard IRQ context: it must not sleep or
/// synchronously join this work item.
pub trait Service: Send + Sync + 'static {
    fn service(&self, identity: Identity, request_poll: impl FnMut(u8)) -> Disposition;
    fn fault(&self, identity: Identity, reason: Option<ce_irq::Error>);
}

struct State {
    gate: Gate,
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
    fn new(boot: BootIdentity, lines: Lines, service: S) -> Result<Arc<Self>> {
        Arc::pin_init(
            pin_init!(Self {
                state <- Lock::new(
                    State {
                        gate: Gate::new(boot, lines),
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

    fn interrupt(this: &Arc<Self>) -> bool {
        let mut state = this.shared.state.lock();
        match state.gate.interrupt(this.identity, &mut LinuxIo) {
            Ok(Some(ticket)) => {
                Self::queue(this, &mut state, ticket);
                true
            }
            Ok(None) => false,
            Err(reason) => {
                drop(state);
                this.shared.service.fault(this.identity, Some(reason));
                true
            }
        }
    }

    fn request_poll(
        this: &Arc<Self>,
        schedule: Schedule,
    ) -> core::result::Result<(), ce_irq::Error> {
        let mut state = this.shared.state.lock();
        if let Some(ticket) = state
            .gate
            .request_poll(this.identity, schedule, &mut LinuxIo)?
        {
            Self::queue(this, &mut state, ticket);
        }
        Ok(())
    }

    fn flush(&self) {
        flush(&self.work);
    }
}

/// Force a pending delayed callback to run and join it. Unlike cancellation,
/// this allows the Rust WorkItem trampoline to reclaim its queued Arc.
pub(super) fn flush<T: WorkItem>(work: &DelayedWork<T>) {
    // SAFETY: the caller holds the pinned worker alive; the work pointer
    // is embedded in this exact DelayedWork for the synchronous flush.
    unsafe {
        let work = DelayedWork::raw_as_work(core::ptr::from_ref(work));
        let work = Work::raw_get(work);
        let delayed = kernel::container_of!(work, bindings::delayed_work, work);
        let _ = bindings::flush_delayed_work(delayed);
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
        match state.gate.finish(running, disposition, &mut LinuxIo) {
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
pub struct PollReporter<S: Service>(Arc<Pollers<S>>);

impl<S: Service> PollReporter<S> {
    pub fn request(
        &self,
        identity: Identity,
        schedule: Schedule,
    ) -> core::result::Result<(), ce_irq::Error> {
        self.0.request(identity, schedule)
    }
}

// One stable callback cookie per IRQ; KBox never moves its pointee.
// Registration teardown synchronizes the handler before dropping it.
struct Registration<S: Service> {
    line: NonZeroU32,
    worker: KBox<Arc<Worker<S>>>,
}

impl<S: Service> Registration<S> {
    fn cookie(worker: &Arc<Worker<S>>) -> *mut c_void {
        core::ptr::from_ref(worker).cast_mut().cast()
    }

    // Only the owning IrqSet constructor may call this, after verifying
    // all lines and constructing the corresponding pinned worker.
    fn new(line: NonZeroU32, worker: Arc<Worker<S>>) -> Result<Self> {
        let worker = KBox::new(worker, GFP_KERNEL)?;
        // SAFETY: the set's registration contract establishes exclusive,
        // allocated GIC lines. The stable cookie remains live until free_irq.
        // NO_AUTOEN keeps every line disabled until the whole set is ready.
        kernel::error::to_result(unsafe {
            bindings::request_threaded_irq(
                line.get(),
                Some(Self::handler),
                None,
                c_ulong::from(bindings::IRQF_NO_AUTOEN),
                kernel::c_str!("wireless-redox-ce").as_char_ptr(),
                Self::cookie(&worker),
            )
        })?;
        Ok(Self { line, worker })
    }

    unsafe extern "C" fn handler(_: c_int, cookie: *mut c_void) -> bindings::irqreturn_t {
        // SAFETY: request_threaded_irq receives this exact stable Arc cookie;
        // free_irq synchronizes the callback before releasing the KBox.
        let worker = unsafe { &*cookie.cast::<Arc<Worker<S>>>() };
        if Worker::interrupt(worker) {
            bindings::irqreturn::IRQ_HANDLED
        } else {
            bindings::irqreturn::IRQ_NONE
        }
    }
}

impl<S: Service> Drop for Registration<S> {
    fn drop(&mut self) {
        // SAFETY: this is exactly the registered line/cookie pair.
        // free_irq joins its hard handler before the cookie is destroyed.
        unsafe { bindings::free_irq(self.line.get(), Self::cookie(&self.worker)) };
    }
}

/// Owns the complete physical CE IRQ set and its deferred workers.
/// The platform keeps its direct IRQ or MSI-domain allocation alive until
/// this set is closed, joined and dropped, before freeing DMA resources.
pub struct Irqs<S: Service> {
    boot: BootIdentity,
    lines: Lines,
    shared: Arc<Shared<S>>,
    registrations: [Option<Registration<S>>; PIPE_COUNT],
    pollers: Arc<Pollers<S>>,
}

impl<S: Service> Irqs<S> {
    /// Register all validated CE IRQs initially masked.
    ///
    /// # Safety
    /// The caller owns the exact allocated IRQ inventory, with one dedicated
    /// GIC line per interrupt-driven pipe, supporting atomic mask/unmask.
    /// No other code changes their enable depth or releases/rebinds the
    /// lines while this set exists. Drop/join occur in process context,
    /// never from one of these handlers or workers.
    pub unsafe fn register(boot: BootIdentity, lines: Lines, service: S) -> Result<Self> {
        let shared = Shared::new(boot, lines, service)?;
        let pollers = Pollers::new(boot, &shared)?;
        let mut registrations = core::array::from_fn(|_| None);
        for (index, registration) in registrations.iter_mut().enumerate() {
            let pipe = u8::try_from(index).map_err(|_| EINVAL)?;
            if let Some(line) = lines.line(pipe) {
                let worker = Worker::new(
                    Identity { boot, pipe },
                    shared.clone(),
                    Some(pollers.clone()),
                )?;
                *registration = Some(Registration::new(line, worker)?);
            }
        }
        Ok(Self {
            boot,
            lines,
            shared,
            registrations,
            pollers,
        })
    }

    /// Enable delivery only after hardware, ring owners and service are ready.
    pub fn start(&self) -> Result {
        self.shared
            .state
            .lock()
            .gate
            .start(&mut LinuxIo)
            .map_err(|_| EINVAL)
    }

    /// Stop rearming, then return the exact masked inventory for group join.
    pub fn close(&self) -> Closed {
        self.shared.state.lock().gate.close(&mut LinuxIo)
    }

    /// Join the hard handlers and every delayed service pass outside the
    /// raw spinlock. The closed gate prevents callbacks from queueing again.
    /// This does not stop device DMA or join unrelated NAPI/timers.
    pub fn join(&self, closed: &Closed) -> Result {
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
        for registration in self.registrations.iter().flatten() {
            registration.worker.flush();
        }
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

    /// Request deferred polling after a successful TX publication, or
    /// retain a reporter for callers that do not own IRQ registration.
    pub fn poll_reporter(&self) -> PollReporter<S> {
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
