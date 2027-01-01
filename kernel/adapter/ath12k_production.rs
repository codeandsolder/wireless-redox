// SPDX-License-Identifier: GPL-2.0-only
//! Native Linux platform entry for the complete WSI physical group.
//! A single member's removal closes the entire shared DMA/firmware epoch.
//! The process worker and original callback leases own distinct lifetimes.

use core::{marker::PhantomData, num::NonZeroU64, pin::Pin};
use kernel::{
    device::{Bound, Core, Device},
    device_id::IdArray,
    driver, of, platform,
    prelude::*,
    sync::{Arc, Mutex, lock::Lock},
    types::Opaque,
    workqueue::{self, DelayedWork, WorkItem},
};
use wireless_ath12k::{
    platform_group::{Binding, BindingPhase, Bindings, BootProgress, ProbeState, Topology},
    platform_lifecycle::{Admission, Inventory, MAX_DEVICES, Phase, StartupFailure},
    transport::BootIdentity,
};

use super::{
    ath12k_platform::{Graph, PendingGroup, PreparedMember, ReadyGroup, probe_stage},
    irq_lock::{IrqSave, flush},
    recovery,
    streaming::DeviceRef,
    wlfw,
};

#[path = "ath12k_production/broadcast_ttlm.rs"]
pub(crate) mod broadcast_ttlm;
#[path = "ath12k_production/dynamic_link.rs"]
pub(crate) mod dynamic_link;
#[path = "ath12k_production/wsi_load.rs"]
pub(crate) mod wsi_load;

#[path = "ath12k_production/mu_edca_feedback.rs"]
pub(crate) mod mu_edca_feedback;
#[path = "ath12k_production/pmlo_telemetry.rs"]
pub(crate) mod pmlo_telemetry;
#[path = "ath12k_production/sawf.rs"]
pub(crate) mod sawf;

unsafe extern "C" {
    fn wireless_redox_platform_module_hold() -> bool;
    fn wireless_redox_platform_module_release();
    fn wireless_redox_platform_bound(device: *mut c_void) -> c_int;
}

pub(super) const OF_IDS: IdArray<of::DeviceId, (), 2> = IdArray::new([
    (of::DeviceId::new(kernel::c_str!("qcom,ipq5332-wifi")), ()),
    (of::DeviceId::new(kernel::c_str!("qcom,qcn6432-wifi")), ()),
]);

pub(super) struct ModulePin;

impl ModulePin {
    pub(super) fn acquire() -> Result<Self> {
        // SAFETY: the C helper pins its own current module, never a caller
        // supplied pointer.
        if unsafe { wireless_redox_platform_module_hold() } {
            Ok(Self)
        } else {
            Err(ENODEV)
        }
    }
}

impl Drop for ModulePin {
    fn drop(&mut self) {
        // SAFETY: acquire obtained exactly one reference.
        unsafe { wireless_redox_platform_module_release() };
    }
}

type Group<F> = recovery::Group<
    <F as Frontend>::Platform,
    <<F as Frontend>::Control as wlfw::Control>::Protocol,
    <F as Frontend>::Upper,
>;

/// IRQ-safe original boot notification. The coordinator queues retirement,
/// never joins the notifying WLFW, HIF or MAC worker inline.
pub(crate) trait FaultSignal: Send + Sync {
    /// This original member reached the real native runtime publication.
    fn ready(&self, boot: BootIdentity);
    fn failed(&self, boot: BootIdentity);
    /// The original epoch has an invariant failure for which automatic
    /// successor preparation cannot establish correctness. Retire it
    /// through the same physical barriers without restarting firmware.
    fn halt(&self, boot: BootIdentity);
}

/// Supplies the concrete upper composition and physical fence backend.
///
/// # Safety
/// Private preparation must never publish a socket, IRQ, DMA descriptor,
/// hardware callback or userspace interface. The returned group owns all
/// such publication and retirement. Every asynchronous fault source must
/// notify the supplied signal using its original boot. Its concrete
/// platform fence must establish real DMA quiescence, not firmware OFF.
/// The persistent owner must retain the original regulatory/DFS history
/// (including deferred journal recovery), and any other non-reusable
/// authority, across all successor preparations and failures. Upper drain
/// must return those authorities to it before the old epoch is discarded.
/// It must not retain boot-local callbacks or DMA ownership.
/// A successor must reuse this authority, never initialize empty history.
pub(crate) unsafe trait Frontend: Send + 'static {
    type Control: wlfw::Control;
    type Platform: recovery::Platform + Send + 'static;
    type Upper: recovery::GroupUpper + Send + 'static;
    type Persistent: Send + 'static;
    type Live: Send + 'static;
    /// Enable the original paired runtime recovery on a qualified image.
    const LIVE_RECOVERY: bool;
    fn prepare_live(
        group: &mut Group<Self>,
        wake: Arc<dyn super::wlfw_group::Kick>,
    ) -> Result<Option<Self::Live>>
    where
        Self: Sized;
    fn activate_live(group: &mut Group<Self>, live: &mut Self::Live) -> Result
    where
        Self: Sized;
    fn advance_live(group: &mut Group<Self>, live: &mut Self::Live) -> Result<Option<u64>>
    where
        Self: Sized;

    /// A separately admitted diagnostic image never retires exposed DMA.
    const COLD_BOOT_ONLY: bool;

    /// Reject a topology outside this frontend's independently qualified
    /// physical retirement domain, before acquiring any original member.
    fn qualify_topology(topology: &Topology) -> Result;

    /// Allocate the physical-group lifetime owner exactly once.
    fn persistent(group: &ReadyGroup) -> Result<Self::Persistent>;

    fn prepare(
        group: ReadyGroup,
        fault: Arc<dyn FaultSignal>,
        persistent: &mut Self::Persistent,
    ) -> Result<Group<Self>>
    where
        Self: Sized;
}

struct Gate {
    queue_open: bool,
    progress: Option<BootProgress>,
    admission: Arc<Admission>,
}

impl Gate {
    fn invalidated(&self) -> bool {
        self.progress
            .as_ref()
            .is_some_and(BootProgress::invalidated)
    }

    fn restart_requested(&self) -> bool {
        self.queue_open
            && self
                .progress
                .as_ref()
                .is_some_and(BootProgress::restart_allowed)
    }

    fn restart_allowed(&self) -> bool {
        self.restart_requested() && self.admission.drained()
    }

    fn halt(&mut self) {
        self.admission.close();
        if let Some(progress) = &mut self.progress {
            progress.halt();
        }
    }
}

struct State<F: Frontend> {
    bindings: Bindings,
    pending: Option<PendingGroup>,
    bound: [Option<DeviceRef>; MAX_DEVICES],
    group: Option<KBox<Group<F>>>,
    persistent: Option<F::Persistent>,
    retirement_attempted: bool,
    live_attempted: bool,
    live: Option<F::Live>,
}

impl<F: Frontend> State<F> {
    #[inline(never)]
    fn prepare(
        &mut self,
        id: u8,
        fault: Arc<dyn FaultSignal>,
        admission: Arc<Admission>,
    ) -> Result {
        let storage = KBox::new_uninit(GFP_KERNEL)?;
        let ready = PendingGroup::seal(&mut self.pending, id, admission)?;
        if self.persistent.is_none() {
            self.persistent = Some(F::persistent(&ready)?);
        }
        let persistent = self.persistent.as_mut().ok_or(EINVAL)?;
        let mut group = storage.write(F::prepare(ready, fault, persistent)?);
        if F::COLD_BOOT_ONLY {
            group.retain_until_power_loss().map_err(|_| EIO)?;
        }
        self.group = Some(group);
        Ok(())
    }

    fn retire(&mut self) -> Result {
        self.retirement_attempted = true;
        self.live = None;
        self.bindings.close();
        if self.bindings.phase() != BindingPhase::Closing {
            return Ok(());
        }
        if F::COLD_BOOT_ONLY {
            return self.park_cold_boot();
        }
        // Private assembly has never published anything.
        self.pending = None;
        // Before firmware ingress opens, join only the original preboot
        // registrations. No powered register access or physical proof is
        // necessary. After activation use the complete physical barriers.
        if let Some(group) = self.group.as_mut() {
            match group.cancel_unbooted() {
                Ok(true) => self.group = None,
                Ok(false) => (),
                Err(failure) => {
                    pr_err!("ath12k preboot rollback failed: {:?}\n", failure);
                    return Err(EIO);
                }
            }
        }
        if let Some(group) = self.group.as_mut() {
            loop {
                match group.advance() {
                    Ok(Some(_)) => (),
                    Ok(None) if group.phase() == Phase::Retired => break,
                    Ok(None) => return Err(EIO),
                    Err(failure) => {
                        pr_err!("ath12k group recovery failed: {:?}\n", failure);
                        return Err(EIO);
                    }
                }
            }
        }
        // Keep the fully retired owner until we either derive its exact
        // successor or decide to retire the Linux binding permanently.
        self.bindings.finish(false).map_err(|_| EIO)
    }

    /// Close and join original software producers, but never attempt
    /// firmware shutdown, DMA drainage, release or a successor in this
    /// diagnostic lifetime. Even incomplete retention stays in the registry.
    fn park_cold_boot(&mut self) -> Result {
        if let Some(group) = self.group.as_mut() {
            if !group.is_private() {
                loop {
                    match group.advance() {
                        Ok(Some(_)) => (),
                        Ok(None) => break,
                        Err(failure) => {
                            pr_err!("ath12k cold-boot software park incomplete: {:?}\n", failure);
                            break;
                        }
                    }
                }
            }
        }
        self.bindings.finish(true).map_err(|_| EIO)?;
        pr_err!("ath12k cold-boot epoch retained until full power removal\n");
        Err(EBUSY)
    }

    /// Reacquire only original still-bound devices, after complete physical
    /// retirement. Peer and persistent upper authorities survive; boot-local
    /// owners are fresh.
    #[inline(never)]
    fn restart(&mut self) -> Result<Inventory> {
        if F::COLD_BOOT_ONLY {
            return Err(ENOTSUPP);
        }
        let (proof, peers) = {
            let (proof, shared) = self
                .group
                .as_mut()
                .ok_or(EINVAL)?
                .restart()
                .map_err(|_| EIO)?;
            (proof, shared.peers().clone())
        };
        // The old resources have been released and callbacks joined before
        // the cursor can issue this proof.
        self.group = None;
        peers.begin_restart(&proof).map_err(|_| EIO)?;
        let mut pending = None;
        let mut replacements = [None; MAX_DEVICES];
        for (index, boot) in proof.next().boots().iter().copied().enumerate() {
            let Some(boot) = boot else {
                continue;
            };
            let device = self.bound[index].as_ref().ok_or(EINVAL)?;
            // SAFETY: the original Linux probe lease is retained, and
            // unbind closes the queue and synchronously joins this worker
            // before Linux removes the bound DMA configuration. Complete
            // retirement above released every previous mapping.
            let bound = unsafe { device.device().as_bound() };
            // SAFETY: the state lock serializes reacquisition of this exact
            // group with all original Linux callbacks.
            let mut input = Some(unsafe { PreparedMember::acquire(bound, boot) }?);
            let member = input.as_ref().ok_or(EINVAL)?;
            if member.topology() != self.bindings.topology()
                || member.topology().slot(member.binding().node) != Some(index)
            {
                return Err(EINVAL);
            }
            replacements[index] = Some(member.binding());
            if let Some(group) = pending.as_mut() {
                PendingGroup::admit(group, &mut input)?;
            } else {
                pending = Some(PendingGroup::new(&mut input, Some(peers.clone()))?);
            }
        }
        // No publication is possible yet. Commit the successor only when
        // the complete private candidate and all original leases match.
        self.bindings
            .restart(&proof, &replacements)
            .map_err(|_| EIO)?;
        self.pending = pending;
        self.retirement_attempted = false;
        self.live_attempted = false;
        Ok(*proof.next())
    }
}

#[pin_data]
struct Worker<F: Frontend> {
    id: u8,
    #[pin]
    gate: Lock<Gate, IrqSave>,
    #[pin]
    state: Mutex<State<F>>,
    #[pin]
    work: DelayedWork<Self>,
    #[pin]
    live_timer: DelayedWork<Self, 1>,
    // Retains executable text even on a failed non-fallible unbind.
    _module: ModulePin,
}

kernel::impl_has_delayed_work! {
    impl{F: Frontend} HasDelayedWork<Worker<F>> for Worker<F> { self.work }
    impl{F: Frontend} HasDelayedWork<Worker<F>, 1> for Worker<F> { self.live_timer }
}

struct Signal<F: Frontend>(Arc<Worker<F>>);

impl<F: Frontend> FaultSignal for Signal<F> {
    fn ready(&self, boot: BootIdentity) {
        let mut gate = self.0.gate.lock();
        if gate.queue_open
            && gate.admission.is_open()
            && let Some(progress) = gate.progress.as_mut()
            && progress.ready(boot).is_ok()
            && (F::LIVE_RECOVERY
                || (F::COLD_BOOT_ONLY && <F::Platform as recovery::Platform>::POWERED_DIAGNOSTIC))
            && progress.complete()
        {
            // The process-context worker selects the deliberate park only
            // after startup handoff. Never join this notifying worker here.
            let _ = workqueue::system().enqueue_delayed::<Arc<Worker<F>>, 0>(self.0.clone(), 0);
        }
    }

    fn failed(&self, boot: BootIdentity) {
        self.invalidate(boot, true);
    }

    fn halt(&self, boot: BootIdentity) {
        self.invalidate(boot, false);
    }
}

impl<F: Frontend> Signal<F> {
    fn invalidate(&self, boot: BootIdentity, recover: bool) {
        let mut gate = self.0.gate.lock();
        if !gate.queue_open {
            return;
        }
        let Some(progress) = gate.progress.as_mut() else {
            return;
        };
        if progress.invalidate(boot, recover && !F::COLD_BOOT_ONLY) == Ok(true) {
            gate.admission.close();
            let _ = workqueue::system().enqueue_delayed::<Arc<Worker<F>>, 0>(self.0.clone(), 0);
        }
    }
}

// IRQ, CE completion and producer-join notifications use the original
// serialized group work. A separate deadline timer cannot replace a
// concurrently queued immediate notification. Old boots cannot wake a
// successor through an old mailbox registration.
struct LiveWake<F: Frontend> {
    worker: Arc<Worker<F>>,
    boot: BootIdentity,
}

impl<F: Frontend> super::wlfw_group::Kick for LiveWake<F> {
    fn kick(&self) {
        let gate = self.worker.gate.lock();
        if gate.queue_open
            && gate.admission.is_open()
            && gate
                .progress
                .as_ref()
                .is_some_and(|p| p.contains(self.boot))
        {
            let _ =
                workqueue::system().enqueue_delayed::<Arc<Worker<F>>, 0>(self.worker.clone(), 0);
        }
    }
}

impl<F: Frontend> Worker<F> {
    fn new(id: u8, topology: Topology) -> Result<Arc<Self>> {
        let module = ModulePin::acquire()?;
        let admission = Arc::new(Admission::new(), GFP_KERNEL)?;
        Arc::pin_init(
            pin_init!(Self {
                id,
                gate <- Lock::new(Gate {
                    queue_open: true,
                    progress: None,
                    admission,
                }, kernel::c_str!("ath12k-platform-gate"), kernel::static_lock_class!()),
                state <- kernel::new_mutex!(State {
                    bindings: Bindings::new(topology),
                    pending: None,
                    bound: core::array::from_fn(|_| None),
                    group: None,
                    persistent: None,
                    retirement_attempted: false,
                    live_attempted: false,
                    live: None,
                }, "ath12k-platform-group"),
                work <- kernel::new_delayed_work!("ath12k-platform-group-work"),
                live_timer <- kernel::new_delayed_work!("ath12k-live-umac-deadline"),
                _module: module,
            }),
            GFP_KERNEL,
        )
        .map_err(Into::into)
    }

    fn admit(
        this: &Arc<Self>,
        acquire: &mut dyn FnMut() -> Result<KBox<PreparedMember>>,
    ) -> Result<Binding> {
        let mut state = this.state.lock();
        let admission = this.gate.lock().admission.clone();
        let _activity = admission.enter().map_err(|_| EBUSY)?;
        if state.bindings.phase() != BindingPhase::Collecting {
            return Err(EBUSY);
        }
        let mut input = Some(acquire()?);
        let member = input.as_ref().ok_or(EINVAL)?;
        let binding = member.binding();
        let slot = member.topology().slot(binding.node).ok_or(EINVAL)?;
        if state.bound[slot].is_some() {
            return Err(EBUSY);
        }
        let device = member.device().clone();
        // Stage callback admission without modifying the live callback
        // inventory. Commit only after the actual physical owner transfers.
        let mut callbacks = state.bindings.clone();
        let inventory = callbacks.admit(binding).map_err(|_| EBUSY)?;
        if let Some(group) = state.pending.as_mut() {
            group.admit(&mut input)?;
        } else {
            state.pending = Some(PendingGroup::new(&mut input, None)?);
        }
        state.bound[slot] = Some(device);
        state.bindings = callbacks;
        pr_info!(
            "Wave7 native binding: boot={:?} group={} slot={} complete={}\n",
            binding.boot,
            this.id,
            slot,
            inventory.is_some()
        );
        if let Some(inventory) = inventory {
            let mut gate = this.gate.lock();
            gate.progress = Some(BootProgress::new(inventory));
            if gate.queue_open && !gate.invalidated() {
                let _ = workqueue::system().enqueue_delayed::<Arc<Self>, 0>(this.clone(), 0);
            }
        }
        Ok(binding)
    }

    fn close_queue(&self) {
        {
            let mut gate = self.gate.lock();
            gate.halt();
            gate.queue_open = false;
        }
        // No new work can queue. Never hold a state or registry mutex
        // across the synchronous join.
        flush(&self.live_timer);
        flush(&self.work);
    }

    fn detach(&self, binding: Binding, abandon: bool) -> bool {
        self.close_queue();
        let mut state = self.state.lock();
        if !state.bindings.contains(binding) {
            pr_err!("ath12k foreign platform detach\n");
            return false;
        }
        state.bindings.close();
        if state.bindings.phase() == BindingPhase::Closing {
            // An unexpected drvdata drop has no bound-device guarantee.
            // A failed remove cannot be retried after Linux tears down
            // this member's DMA configuration.
            if abandon || state.retire().is_err() {
                let _ = state.bindings.finish(true);
                pr_err!("ath12k group permanently quarantined\n");
            }
        }
        if state.bindings.phase() == BindingPhase::Retired {
            state.group = None;
        }
        let slot = state.bindings.topology().slot(binding.node);
        if state.bindings.detach(binding).is_err() {
            pr_err!("ath12k invalid platform detach transition\n");
            return false;
        }
        if let Some(slot) = slot {
            state.bound[slot] = None;
        }
        state.bindings.reapable()
    }

    #[inline(never)]
    fn live_pass(this: &Arc<Self>, state: &mut State<F>) -> Result {
        use kernel::time::{ClockSource, Monotonic, msecs_to_jiffies};
        let ready = {
            let gate = this.gate.lock();
            gate.queue_open
                && gate.admission.is_open()
                && !gate.invalidated()
                && gate.progress.as_ref().is_some_and(BootProgress::complete)
        };
        if !F::LIVE_RECOVERY || !ready || state.bindings.phase() != BindingPhase::Running {
            return Ok(());
        }
        let group = state.group.as_mut().ok_or(EINVAL)?;
        if !state.live_attempted {
            state.live_attempted = true;
            let boot = group
                .with_live(|inventory, _, _| inventory.boots().iter().flatten().next().copied())
                .map_err(|_| EBUSY)?
                .ok_or(EINVAL)?;
            let wake: Arc<dyn super::wlfw_group::Kick> = Arc::new(
                LiveWake {
                    worker: this.clone(),
                    boot,
                },
                GFP_KERNEL,
            )?;
            state.live = F::prepare_live(group, wake)?;
            if let Some(live) = state.live.as_mut() {
                F::activate_live(group, live)?;
            }
        }
        let Some(live) = state.live.as_mut() else {
            return Ok(());
        };
        if let Some(next) = F::advance_live(group, live)? {
            let now = u64::try_from(Monotonic::ktime_get()).map_err(|_| EIO)?;
            let gate = this.gate.lock();
            if gate.queue_open && gate.admission.is_open() && !gate.invalidated() {
                if next <= now {
                    let _ = workqueue::system().enqueue_delayed::<Arc<Self>, 0>(this.clone(), 0);
                } else {
                    let millis = next.saturating_sub(now).div_ceil(1_000_000);
                    super::irq_lock::reschedule::<Self, 1>(
                        this.clone(),
                        msecs_to_jiffies(u32::try_from(millis).unwrap_or(u32::MAX)),
                    );
                }
            }
        }
        Ok(())
    }

    #[inline(never)]
    fn startup(this: &Arc<Self>, state: &mut State<F>) -> Result {
        // A complete callback inventory is visible inside the final
        // probe. Wait for Linux to commit every original device before
        // sealing the group or starting either firmware owner.
        let complete = state
            .bindings
            .probes_complete(|slot| {
                let Some(device) = &state.bound[slot] else {
                    return ProbeState::Detached;
                };
                // SAFETY: this exact device reference remains held throughout
                // the nonblocking check. No drvdata pointer escapes its lock.
                match unsafe { wireless_redox_platform_bound(device.raw().cast()) } {
                    0 => ProbeState::Bound,
                    rc if rc == EAGAIN.to_errno() => ProbeState::Busy,
                    _ => ProbeState::Detached,
                }
            })
            .map_err(|_| ENODEV)?;
        if !complete {
            let gate = this.gate.lock();
            if gate.queue_open && !gate.invalidated() {
                let _ = workqueue::system().enqueue_delayed::<Arc<Self>, 0>(this.clone(), 1);
            }
            return Ok(());
        }
        let admission = this.gate.lock().admission.clone();
        if !admission.is_open() {
            return Err(EBUSY);
        }
        let fault: Arc<dyn FaultSignal> = Arc::new(Signal(this.clone()), GFP_KERNEL)?;
        state.prepare(this.id, fault, admission.clone())?;
        if !admission.is_open() {
            state.group = None;
            return Err(EBUSY);
        }
        match state.group.as_mut().ok_or(EIO)?.start_once(&admission) {
            Ok(()) => (),
            // Closing the original admission can interrupt the final
            // startup handoff after every member has already published
            // its runtime. Only a correlated fully-ready fault can
            // request recovery in this case. A real device/backend
            // startup failure remains terminal.
            Err(StartupFailure::Admission(_)) if this.gate.lock().restart_requested() => (),
            Err(failure) => {
                pr_err!("ath12k group startup failed: {:?}\n", failure);
                return Err(EIO);
            }
        }
        // The asynchronous original group may already have reached
        // runtime and reported a fault before startup returns. Record the
        // successful handoff without overwriting its correlated recovery
        // intent; the same worker will retire it below.
        state.bindings.running().map_err(|_| EIO)
    }

    #[inline(never)]
    fn restart(this: &Arc<Self>, state: &mut State<F>) -> Result {
        let admission = Arc::new(Admission::new(), GFP_KERNEL)?;
        let inventory = state.restart()?;
        let mut gate = this.gate.lock();
        if !gate.restart_allowed() {
            // Unbind or a terminal original fault arrived during private
            // reacquisition. No new firmware owner was published. Drop
            // the candidate without a second physical barrier.
            drop(gate);
            state.bindings.close();
            state.retire()?;
            return Err(EBUSY);
        }
        gate.progress = Some(BootProgress::new(inventory));
        gate.admission = admission;
        let _ = workqueue::system().enqueue_delayed::<Arc<Self>, 0>(this.clone(), 0);
        Ok(())
    }
}

impl<F: Frontend> WorkItem for Worker<F> {
    type Pointer = Arc<Self>;

    fn run(this: Arc<Self>) {
        let mut state = this.state.lock();
        let start = {
            let gate = this.gate.lock();
            gate.queue_open
                && !gate.invalidated()
                && state.bindings.phase() == BindingPhase::Starting
        };
        if start && let Err(error) = Self::startup(&this, &mut state) {
            pr_err!("ath12k native startup failed: {:?}\n", error);
            let mut gate = this.gate.lock();
            gate.halt();
        }
        if let Err(error) = Self::live_pass(&this, &mut state) {
            pr_err!("Wave7 original live recovery failed: {:?}\n", error);
            this.gate.lock().halt();
        }
        let retire = {
            let mut gate = this.gate.lock();
            if F::COLD_BOOT_ONLY
                && <F::Platform as recovery::Platform>::POWERED_DIAGNOSTIC
                && gate.queue_open
                && gate.admission.is_open()
                && state.bindings.phase() == BindingPhase::Running
                && let Some(progress) = gate.progress.as_mut()
                && progress.request_diagnostic()
            {
                gate.admission.close();
                pr_info!("Wave7 powered diagnostic selected after complete runtime readiness\n");
            }
            gate.queue_open && gate.invalidated() && !state.retirement_attempted
        };
        if !retire {
            return;
        }
        #[cfg(wireless_redox_powered_idle_trial)]
        if F::COLD_BOOT_ONLY && <F::Platform as recovery::Platform>::POWERED_DIAGNOSTIC {
            let admission = {
                let gate = this.gate.lock();
                gate.progress
                    .as_ref()
                    .and_then(BootProgress::diagnostic_admission)
            };
            if let Some(admission) = admission
                && let Some(group) = state.group.as_mut()
            {
                if let Err(reason) = group.prepare_live_diagnostic(&admission) {
                    pr_err!(
                        "Wave7 live suspend preparation failed: {:?}; retaining original epoch\n",
                        reason
                    );
                    this.gate.lock().halt();
                } else {
                    pr_info!("Wave7 paired terminal suspend acknowledged before software park\n");
                }
            }
        }
        // Keep any failed physical retirement intact for the original
        // remove callback's final attempt. Never restart on uncertain DMA.
        if state.retire().is_err() {
            if F::COLD_BOOT_ONLY && <F::Platform as recovery::Platform>::POWERED_DIAGNOSTIC {
                // All producers and callbacks must have joined before the
                // original group admits the one-shot operation. Any real
                // fault arriving during the park revokes diagnostic intent.
                let admission = {
                    let gate = this.gate.lock();
                    if gate.queue_open && gate.admission.drained() {
                        gate.progress
                            .as_ref()
                            .and_then(BootProgress::diagnostic_admission)
                    } else {
                        None
                    }
                };
                if state.bindings.phase() == BindingPhase::Quarantined
                    && let Some(admission) = admission
                    && let Some(group) = state.group.as_mut()
                {
                    match group.diagnose_parked(&admission) {
                        Ok(()) => pr_info!(
                            "Wave7 powered diagnostic completed; epoch retained until full power removal\n"
                        ),
                        Err(reason) => pr_err!(
                            "Wave7 powered diagnostic failed: {:?}; epoch retained\n",
                            reason
                        ),
                    }
                }
            }
            return;
        }
        let restart = {
            let gate = this.gate.lock();
            gate.restart_allowed()
        };
        if restart {
            match Self::restart(&this, &mut state) {
                Ok(()) => return,
                Err(error) => pr_err!("ath12k successor preparation failed: {:?}\n", error),
            }
        }
        state.group = None;
    }
}

impl<F: Frontend> WorkItem<1> for Worker<F> {
    type Pointer = Arc<Self>;

    fn run(this: Arc<Self>) {
        let gate = this.gate.lock();
        if gate.queue_open && gate.admission.is_open() && !gate.invalidated() {
            let _ = workqueue::system().enqueue_delayed::<Arc<Self>, 0>(this.clone(), 0);
        }
    }
}

trait Entry: Send + Sync {
    fn id(&self) -> u8;
    fn topology(&self) -> &Topology;
    fn admit(&self, acquire: &mut dyn FnMut() -> Result<KBox<PreparedMember>>) -> Result<Binding>;
    fn detach(&self, binding: Binding, abandon: bool) -> bool;
    fn refuse_remove(&self);
}

struct EntryOwner<F: Frontend> {
    worker: Arc<Worker<F>>,
    // The registry compares OF pointer identities even after hardware
    // resources have been retired. Keep every original node reference.
    graph: Graph,
}

impl<F: Frontend> Entry for EntryOwner<F> {
    fn id(&self) -> u8 {
        self.worker.id
    }
    fn topology(&self) -> &Topology {
        self.graph.topology()
    }
    fn admit(&self, acquire: &mut dyn FnMut() -> Result<KBox<PreparedMember>>) -> Result<Binding> {
        Worker::admit(&self.worker, acquire)
    }
    fn detach(&self, binding: Binding, abandon: bool) -> bool {
        self.worker.detach(binding, abandon)
    }
    fn refuse_remove(&self) {
        let mut gate = self.worker.gate.lock();
        gate.halt();
        if gate.queue_open {
            let _ =
                workqueue::system().enqueue_delayed::<Arc<Worker<F>>, 0>(self.worker.clone(), 0);
        }
    }
}

struct Registry {
    serial: u64,
    entries: KVVec<Arc<dyn Entry>>,
}

kernel::sync::global_lock! {
    // SAFETY: register initializes the registry before the first probe.
    unsafe(uninit) static GROUPS: Mutex<Registry> = Registry {
        serial: 0,
        entries: KVVec::new(),
    };
}

struct Lease {
    entry: Arc<dyn Entry>,
    binding: Binding,
}

impl Lease {
    fn detach(self, abandon: bool) {
        if self.entry.detach(self.binding, abandon) {
            let mut registry = GROUPS.lock();
            if let Some(index) = registry
                .entries
                .iter()
                .position(|entry| Arc::ptr_eq(entry, &self.entry))
            {
                let _ = registry.entries.remove(index);
            }
            if registry.entries.is_empty() {
                registry.entries = KVVec::new();
            }
        }
    }
}

fn next_boot() -> Result<BootIdentity> {
    let mut registry = GROUPS.lock();
    let serial = registry
        .serial
        .checked_add(1)
        .and_then(NonZeroU64::new)
        .ok_or(EOVERFLOW)?;
    registry.serial = serial.get();
    Ok(BootIdentity {
        device: serial,
        generation: NonZeroU64::MIN,
    })
}

fn admit<F: Frontend>(graph: Graph, device: &Device<Bound>, boot: BootIdentity) -> Result<Lease> {
    let topology = *graph.topology();
    let mut acquire = || {
        // SAFETY: original exclusive platform probe and still-open
        // group admission; the group retains each successful lease.
        let member = unsafe { PreparedMember::acquire(device, boot) }?;
        if *member.topology() != topology {
            return Err(EINVAL);
        }
        Ok(member)
    };
    let mut registry = GROUPS.lock();
    for entry in &registry.entries {
        if entry.topology() == graph.topology() {
            let binding = entry.admit(&mut acquire)?;
            return Ok(Lease {
                entry: entry.clone(),
                binding,
            });
        }
        if graph
            .topology()
            .nodes()
            .any(|node| entry.topology().slot(node.id).is_some())
        {
            return Err(EBUSY);
        }
    }
    let id = (0..u8::MAX)
        .find(|id| registry.entries.iter().all(|entry| entry.id() != *id))
        .ok_or(ENOSPC)?;
    let worker = Worker::<F>::new(id, *graph.topology())?;
    let entry: Arc<dyn Entry> = Arc::new(EntryOwner { worker, graph }, GFP_KERNEL)?;
    // Reserve registry space before an admission can queue real startup.
    registry.entries.reserve(1, GFP_KERNEL)?;
    registry.entries.push(entry.clone(), GFP_KERNEL)?;
    let binding = match entry.admit(&mut acquire) {
        Ok(binding) => binding,
        Err(error) => {
            let index = registry.entries.len() - 1;
            let _ = registry.entries.remove(index);
            return Err(error);
        }
    };
    Ok(Lease { entry, binding })
}

/// Platform bus callback, independently bound once per physical DT node.
#[pin_data(PinnedDrop)]
pub(crate) struct Driver<F: Frontend> {
    #[pin]
    lease: Mutex<Option<Lease>>,
    frontend: PhantomData<F>,
}

impl<F: Frontend> platform::Driver for Driver<F> {
    type IdInfo = ();
    const OF_ID_TABLE: Option<of::IdTable<Self::IdInfo>> = Some(&OF_IDS);

    fn probe(pdev: &platform::Device<Core>, id: Option<&()>) -> Result<Pin<KBox<Self>>> {
        id.ok_or(ENODEV)?;
        // Allocate drvdata before the irreversible callback admission.
        let driver = KBox::pin_init(
            pin_init!(Self {
                lease <- kernel::new_mutex!(None, "ath12k-platform-lease"),
                frontend: PhantomData,
            }),
            GFP_KERNEL,
        )?;
        let device: &Device<Core> = pdev.as_ref();
        let bound: &Device<Bound> = device;
        let graph = probe_stage(bound, "physical topology", Graph::discover(bound))?;
        probe_stage(
            bound,
            "topology qualification",
            F::qualify_topology(graph.topology()),
        )?;
        let boot = probe_stage(bound, "boot identity", next_boot())?;
        let lease = probe_stage(bound, "group admission", admit::<F>(graph, bound, boot))?;
        *driver.lease.lock() = Some(lease);
        Ok(driver)
    }

    fn unbind(_pdev: &platform::Device<Core>, this: Pin<&Self>) {
        if F::COLD_BOOT_ONLY {
            // Linux would tear down devres and the DMA configuration after
            // this callback returned. Do not return or consume the lease.
            if let Some(lease) = this.lease.lock().as_ref() {
                lease.entry.refuse_remove();
            }
            park_remove();
        }
        let lease = this.lease.lock().take();
        if let Some(lease) = lease {
            lease.detach(false);
        }
    }
}

#[pinned_drop]
impl<F: Frontend> PinnedDrop for Driver<F> {
    fn drop(self: Pin<&mut Self>) {
        let lease = self.lease.lock().take();
        if let Some(lease) = lease {
            if F::COLD_BOOT_ONLY {
                lease.entry.refuse_remove();
                core::mem::forget(lease);
                park_remove();
            }
            pr_err!("ath12k platform drvdata dropped without unbind\n");
            lease.detach(true);
        }
    }
}

/// An unexpected remove cannot be acknowledged by a diagnostic image.
fn park_remove() -> ! {
    pr_err!("ath12k cold-boot removal prohibited; full power removal required\n");
    loop {
        kernel::time::delay::fsleep(kernel::time::Delta::from_secs(1));
    }
}

/// Preserve Linux's actual platform adapter and callbacks. The diagnostic
/// registration suppresses sysfs bind/unbind before it becomes visible.
pub(crate) struct Adapter<F: Frontend>(PhantomData<F>);

// SAFETY: exactly the same pinned platform_driver is registered/unregistered
// by the kernel platform adapter; only its pre-registration policy differs.
unsafe impl<F: Frontend> driver::RegistrationOps for Adapter<F> {
    type RegType = kernel::bindings::platform_driver;

    unsafe fn register(
        reg: &Opaque<Self::RegType>,
        name: &'static CStr,
        module: &'static ThisModule,
    ) -> Result {
        // SAFETY: registration owns the initialized, private driver object.
        unsafe {
            (*reg.get()).driver.suppress_bind_attrs = F::COLD_BOOT_ONLY;
            <platform::Adapter<Driver<F>> as driver::RegistrationOps>::register(reg, name, module)
        }
    }

    unsafe fn unregister(reg: &Opaque<Self::RegType>) {
        // SAFETY: same object successfully registered by the adapter.
        unsafe { <platform::Adapter<Driver<F>> as driver::RegistrationOps>::unregister(reg) }
    }
}

/// Register the real Linux platform entry. The concrete production module
/// supplies either a qualified physical fence or an explicitly cold-boot
/// lifetime whose exposed owners cannot be retired.
///
/// # Safety
/// Called once per module lifetime before any platform callback.
pub(crate) unsafe fn register<F: Frontend>(
    name: &'static CStr,
    module: &'static ThisModule,
) -> Result<Pin<KBox<driver::Registration<Adapter<F>>>>> {
    // SAFETY: caller ensures unique initialization.
    unsafe { GROUPS.init() };
    Ok(KBox::pin_init(
        driver::Registration::new(name, module),
        GFP_KERNEL,
    )?)
}
