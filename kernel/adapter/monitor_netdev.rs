// SPDX-License-Identifier: GPL-2.0-only
//! Native registered receive-only monitor interface and process worker.
//!
//! RTNL -> endpoint state -> original HIF -> ingress is the process lock
//! order. Neither a CE/NAPI callback nor the HIF/WLFW owner may synchronously
//! enter the endpoint. ndo_stop closes delivery but never joins work. Group
//! recovery closes scheduling, joins outside RTNL, and unregisters only
//! after the original device and shared owners have drained.

use core::{num::NonZeroU64, ptr::NonNull};
use kernel::{
    bindings::net_device,
    prelude::*,
    sync::{Arc, ArcBorrow, Mutex, lock::Lock},
    time::msecs_to_jiffies,
    workqueue::{self, DelayedWork, WorkItem},
};
use wireless_ath12k::{
    monitor_control::{Config, Interface, Tuning},
    platform_lifecycle::GroupDrained,
    transport::{BootIdentity, VifTarget},
};

use super::{
    hif_start, htc,
    irq_lock::{IrqSave, flush, reschedule},
    monitor_control::{self, Failure, Owner, Progress},
    regulatory_control::{self, Candidate, Input},
};

const RETRY_MS: u32 = 10;

unsafe extern "C" {
    fn wireless_redox_monitor_alloc(
        wiphy: *mut c_void,
        name: *const c_char,
        mac: *const u8,
        owner: *const c_void,
        open: unsafe extern "C" fn(*const c_void, *mut net_device) -> c_int,
        stop: unsafe extern "C" fn(*const c_void, *mut net_device),
        output: *mut *mut net_device,
    ) -> c_int;
    fn wireless_redox_netdev_register(dev: *mut net_device) -> c_int;
    fn wireless_redox_netdev_free(dev: *mut net_device);
    fn wireless_redox_netdev_unregister(dev: *mut net_device);
    fn wireless_redox_netdev_carrier(dev: *mut net_device, connected: bool);
    fn wireless_redox_netdev_wdev(dev: *mut net_device) -> *const c_void;
    fn rtnl_lock();
    fn rtnl_unlock();
}

struct Rtnl;

impl Rtnl {
    fn lock() -> Self {
        // SAFETY: process context outside RTNL/wiphy/HIF locks.
        unsafe { rtnl_lock() };
        Self
    }
}

impl Drop for Rtnl {
    fn drop(&mut self) {
        // SAFETY: this guard acquired RTNL on the same thread.
        unsafe { rtnl_unlock() };
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Device(NonNull<net_device>);

// SAFETY: opaque original netdev identity. State/RTNL serialize access,
// and its registration reference outlives every callback and worker.
unsafe impl Send for Device {}

impl Device {
    fn carrier(self, active: bool) {
        // SAFETY: the state lock retains the exact registered device.
        // Linux carrier changes are atomic and do not require RTNL.
        unsafe { wireless_redox_netdev_carrier(self.0.as_ptr(), active) };
    }
}

struct State {
    config: Config,
    tuning: Option<Tuning>,
    desired: Option<Candidate>,
    paused: bool,
    regulatory: regulatory_control::Owner,
    device: Option<Device>,
    phase: Interface,
    session: Option<KBox<Owner>>,
    joined: bool,
    wake: Option<NonZeroU64>,
}

/// Recovery retains the exact registration and original HIF, not a second
/// endpoint that merely has the same numeric firmware VDEV.
pub(crate) trait Callbacks<P: htc::Protocol>: Send + Sync {
    fn boot(&self) -> BootIdentity;
    fn uses(&self, hif: &hif_start::Owner<P>) -> bool;
    fn close(&self);
    fn join(&self) -> Result;
    fn drain(&self, proof: &hif_start::Drained<'_, P>) -> Result;
    fn release(&self, proof: &GroupDrained<'_>) -> Result;
}

/// The C registration owns one explicit Arc reference until unregister.
/// No destructor can accidentally unregister a firmware-visible interface
/// while an original callback or command is still live.
#[pin_data]
pub(crate) struct Registered<P: htc::Protocol> {
    hif: hif_start::Owner<P>,
    #[pin]
    closed: Lock<bool, IrqSave>,
    #[pin]
    state: Mutex<State>,
    #[pin]
    retirement: Mutex<()>,
    #[pin]
    work: DelayedWork<Self>,
}

kernel::impl_has_delayed_work! {
    impl{P: htc::Protocol} HasDelayedWork<Registered<P>> for Registered<P> { self.work }
}

struct Wake<P: htc::Protocol>(Arc<Registered<P>>);

impl<P: htc::Protocol> super::wlfw_group::Kick for Wake<P> {
    fn kick(&self) {
        Registered::schedule(self.0.as_arc_borrow(), 0);
    }
}

impl<P: htc::Protocol> Registered<P> {
    /// Register a radiotap netdev on the original registered wiphy. The
    /// caller transfers the returned owner into the group recovery graph.
    ///
    /// # Safety
    /// The caller serializes registration with group recovery, retains the
    /// original wiphy and module until release, and calls outside RTNL,
    /// wiphy, HIF and group locks. Config is already regulatory-authorized.
    pub(crate) unsafe fn register(
        hif: &hif_start::Owner<P>,
        wiphy: NonNull<c_void>,
        name: &CStr,
        config: Config,
    ) -> Result<Arc<Self>> {
        let regulatory = regulatory_control::Owner::new()?;
        let this = Arc::pin_init(
            pin_init!(Self {
                hif: hif.clone(),
                closed <- Lock::new(false, kernel::c_str!("monitor-registration-gate"),
                    kernel::static_lock_class!()),
                state <- kernel::new_mutex!(State {
                    config,
                    tuning: None,
                    desired: None,
                    paused: false,
                    regulatory,
                    device: None,
                    phase: Interface::Down,
                    session: None,
                    joined: false,
                    wake: None,
                }, "monitor-registration-state"),
                retirement <- kernel::new_mutex!((), "monitor-registration-retirement"),
                work <- DelayedWork::new(kernel::c_str!("monitor-control-worker"),
                    kernel::static_lock_class!(), kernel::c_str!("monitor-control-timer"),
                    kernel::static_lock_class!()),
            }),
            GFP_KERNEL,
        )?;
        // Attach before publishing the Linux interface. The callback
        // does not acquire state/HIF locks; it only queues the worker.
        let wake = Arc::new(Wake(this.clone()), GFP_KERNEL)?;
        let ticket = hif.with_runtime(|runtime| runtime.controller.attach_monitor_wake(wake))?;
        this.state.lock().wake = Some(ticket);
        let context = this.clone().into_raw();
        let mut raw = core::ptr::null_mut();
        // SAFETY: caller retains original wiphy; C copies callback pointers
        // and holds the explicit registration Arc through unregister.
        let result = kernel::error::to_result(unsafe {
            wireless_redox_monitor_alloc(
                wiphy.as_ptr(),
                name.as_char_ptr(),
                config.address.as_ptr(),
                context.cast(),
                Self::ndo_open,
                Self::ndo_stop,
                &mut raw,
            )
        });
        if let Err(error) = result {
            this.close();
            this.join()?;
            // SAFETY: allocation did not publish the callback context.
            drop(unsafe { Arc::from_raw(context) });
            return Err(error);
        }
        let Some(device) = NonNull::new(raw).map(Device) else {
            this.close();
            this.join()?;
            // SAFETY: no device was returned or registered.
            drop(unsafe { Arc::from_raw(context) });
            return Err(EIO);
        };
        this.state.lock().device = Some(device);
        // SAFETY: the unique original allocation and callback Arc are live.
        if let Err(error) = kernel::error::to_result(unsafe { wireless_redox_netdev_register(raw) })
        {
            this.close();
            this.join()?;
            this.state.lock().device = None;
            // SAFETY: failed registration retained the unregistered allocation.
            unsafe { wireless_redox_netdev_free(raw) };
            // SAFETY: no registered callback can still use this context.
            drop(unsafe { Arc::from_raw(context) });
            return Err(error);
        }
        Ok(this)
    }

    fn schedule(this: ArcBorrow<'_, Self>, delay: u32) {
        let closed = this.closed.lock();
        if !*closed {
            reschedule(Arc::from(this), msecs_to_jiffies(delay));
        }
    }

    fn schedule_next(this: &Arc<Self>, delay: u32) {
        let closed = this.closed.lock();
        if !*closed {
            // A raced IRQ kick may already have queued earlier work.
            // Unlike mod_delayed_work, enqueue preserves that wakeup.
            let _ = workqueue::system().enqueue_delayed(this.clone(), msecs_to_jiffies(delay));
        }
    }

    /// Store the value-only requested channel. Apply only a tuning which
    /// satisfies the currently published regulatory inventory.
    pub(crate) fn set_tuning(
        this: &Arc<Self>,
        interface: Option<super::wiphy::Interface>,
        candidate: Candidate,
    ) -> Result {
        let mut state = this.state.lock();
        if *this.closed.lock() {
            return Err(ENODEV);
        }
        let device = state.device.ok_or(ENODEV)?;
        if let Some(interface) = interface {
            // SAFETY: original registered device is retained by state.
            let raw = unsafe { wireless_redox_netdev_wdev(device.0.as_ptr()) };
            if super::wiphy::Interface::from_raw(raw)? != interface {
                return Err(ENODEV);
            }
        }
        if matches!(state.phase, Interface::Failed | Interface::Removed) {
            return Err(ENODEV);
        }
        let (programmed, tuning) = this.hif.with_runtime(|runtime| {
            let programmed = runtime
                .controller
                .regulatory_programmed()
                .map_err(|_| EIO)?;
            Ok((programmed, state.regulatory.tuning(&runtime, candidate)?))
        })?;
        if programmed && tuning.is_none() {
            return Err(EINVAL);
        }
        state.desired = Some(candidate);
        if matches!(
            state.phase,
            Interface::Down | Interface::Opening | Interface::Active
        ) {
            if let Err(reason) = this.apply_tuning(&mut state, device, tuning) {
                this.fail(&mut state, device, reason);
                return Err(EIO);
            }
        }
        Self::schedule(this.as_arc_borrow(), 0);
        Ok(())
    }

    /// The first notifier action closes both the CE RF gate and capture
    /// binding, before allocation or copying of a new Linux snapshot.
    pub(super) fn revoke_regulatory(this: &Arc<Self>) {
        let mut state = this.state.lock();
        if *this.closed.lock() {
            return;
        }
        let Some(device) = state.device else { return };
        state.desired = None;
        let result = this
            .hif
            .with_runtime(|runtime| state.regulatory.revoke(&runtime));
        if let Err(error) = result {
            this.fail(&mut state, device, Failure::Kernel(error));
            return;
        }
        if matches!(
            state.phase,
            Interface::Down | Interface::Opening | Interface::Active
        ) && let Err(reason) = this.apply_tuning(&mut state, device, None)
        {
            this.fail(&mut state, device, reason);
            return;
        }
        Self::schedule(this.as_arc_borrow(), 0);
    }

    /// A failed snapshot leaves the already revoked epoch without input.
    pub(super) fn regulatory(this: &Arc<Self>, input: Result<Input>) {
        let mut state = this.state.lock();
        if *this.closed.lock() {
            return;
        }
        let Some(device) = state.device else { return };
        if let Ok(input) = input
            && let Err(error) = this
                .hif
                .with_runtime(|runtime| state.regulatory.replace(&runtime, input))
        {
            this.fail(&mut state, device, Failure::Kernel(error));
            return;
        }
        Self::schedule(this.as_arc_borrow(), 0);
    }

    fn apply_tuning(
        &self,
        state: &mut State,
        device: Device,
        tuning: Option<Tuning>,
    ) -> core::result::Result<(), Failure> {
        if state.tuning == tuning {
            return Ok(());
        }
        if let Some(session) = &mut state.session {
            self.hif
                .with_runtime(|runtime| Ok(session.retune(&runtime, tuning)))
                .map_err(Failure::Kernel)??;
        }
        state.tuning = tuning;
        state.paused = false;
        if state.phase != Interface::Down {
            state
                .phase
                .binding(false)
                .map_err(|_| Failure::Kernel(EINVAL))?;
            device.carrier(false);
        }
        Ok(())
    }

    fn regulatory_pass(
        &self,
        state: &mut State,
        device: Device,
    ) -> core::result::Result<Option<u32>, Failure> {
        if matches!(state.phase, Interface::Failed | Interface::Removed) {
            return Ok(None);
        }
        // Unsolicited replacement of an idle firmware inventory also
        // revokes the gate. Do not prepare a new START under stale rules.
        if state.tuning.is_some()
            && !self
                .hif
                .with_runtime(|runtime| runtime.controller.regulatory_programmed().map_err(|_| EIO))
                .map_err(Failure::Kernel)?
            && matches!(
                state.phase,
                Interface::Down | Interface::Opening | Interface::Active
            )
        {
            self.apply_tuning(state, device, None)?;
        }
        // A live session must complete STOP/DOWN, drain its capture
        // binding and restore status before country/list commands.
        if state.session.is_some()
            && !state.paused
            && !matches!(
                state.phase,
                Interface::AwaitDrain(_) | Interface::Release(_)
            )
        {
            return self.pass(state, device);
        }
        let progress = self
            .hif
            .with_runtime(|runtime| state.regulatory.advance(&runtime))
            .map_err(Failure::Kernel)?;
        if let regulatory_control::Progress::Retry(delay) = progress {
            return Ok(Some(delay));
        }
        if matches!(
            state.phase,
            Interface::Down | Interface::Opening | Interface::Active
        ) {
            let tuning = if progress == regulatory_control::Progress::Ready {
                self.hif
                    .with_runtime(|runtime| {
                        state.desired.map_or(Ok(None), |candidate| {
                            state.regulatory.tuning(&runtime, candidate)
                        })
                    })
                    .map_err(Failure::Kernel)?
            } else {
                None
            };
            self.apply_tuning(state, device, tuning)?;
        }
        self.pass(state, device)
    }

    /// The exact deleted VDEV whose dependent ingress must be drained.
    /// The platform obtains its own ordered-ingress/dependent-owner proof;
    /// a deletion response alone must not release this identity.
    pub(crate) fn pending_drain(&self) -> Option<VifTarget> {
        match self.state.lock().phase {
            Interface::AwaitDrain(target) => Some(target),
            _ => None,
        }
    }

    /// # Safety
    /// Original ordered WMI ingress and all dependent owners for this exact
    /// incarnation have drained. Called outside HIF/ingress locks.
    pub(crate) unsafe fn complete_drain(this: &Arc<Self>, target: VifTarget) -> Result {
        let mut state = this.state.lock();
        if *this.closed.lock() {
            return Err(ENODEV);
        }
        state.phase.drained(target).map_err(|_| EINVAL)?;
        Self::schedule(this.as_arc_borrow(), 0);
        Ok(())
    }

    unsafe extern "C" fn ndo_open(owner: *const c_void, raw: *mut net_device) -> c_int {
        // SAFETY: registration owns the exact context until unregister.
        let this = unsafe { ArcBorrow::<Self>::from_raw(owner.cast()) };
        let mut state = this.state.lock();
        if *this.closed.lock() || state.device.map(|dev| dev.0.as_ptr()) != Some(raw) {
            return ENODEV.to_errno();
        }
        if state.phase.open().is_err() {
            return EBUSY.to_errno();
        }
        Self::schedule(this, 0);
        0
    }

    unsafe extern "C" fn ndo_stop(owner: *const c_void, raw: *mut net_device) {
        // SAFETY: registration owns the exact context until unregister.
        let this = unsafe { ArcBorrow::<Self>::from_raw(owner.cast()) };
        let mut state = this.state.lock();
        let Some(device) = state.device.filter(|dev| dev.0.as_ptr() == raw) else {
            return;
        };
        device.carrier(false);
        state.phase.stop();
        if *this.closed.lock() {
            return;
        }
        if let Some(session) = &mut state.session {
            session.close();
            // The original radio gate is nonblocking. If HIF already
            // closed, its group admission has been revoked instead.
            if let Err(error) = this
                .hif
                .with_runtime(|runtime| session.close_delivery(&runtime))
            {
                pr_warn!("wireless-redox monitor stop: {:?}\n", error);
            }
        }
        Self::schedule(this, 0);
    }

    fn pass(
        &self,
        state: &mut State,
        device: Device,
    ) -> core::result::Result<Option<u32>, Failure> {
        match state.phase {
            Interface::Down | Interface::AwaitDrain(_) | Interface::Failed | Interface::Removed => {
                return Ok(None);
            }
            Interface::Closing if state.session.is_none() => {
                state
                    .phase
                    .retired(None)
                    .map_err(|_| Failure::Kernel(EINVAL))?;
                return Ok(None);
            }
            Interface::Opening if state.session.is_none() => {
                let Some(tuning) = state.tuning else {
                    return Ok(None);
                };
                let reserved = self
                    .hif
                    .with_runtime(|runtime| Ok(Owner::reserve(&runtime, state.config, tuning)))
                    .map_err(Failure::Kernel)?;
                match reserved {
                    Ok(session) => state.session = Some(session),
                    Err(Failure::Prepare(htc::PrepareError::Ingress(
                        wireless_ath12k::htc_ingress::Error::Transport(
                            wireless_ath12k::transport::Error::Vdev(
                                wireless_ath12k::vdev::Error::Busy,
                            ),
                        ),
                    ))) => return Ok(Some(RETRY_MS)),
                    Err(error) => return Err(error),
                }
                return Ok(Some(0));
            }
            _ => {}
        }
        if state.paused
            && state.tuning.is_none()
            && matches!(state.phase, Interface::Opening | Interface::Active)
        {
            return Ok(None);
        }
        let session = state.session.as_mut().ok_or(Failure::Kernel(EINVAL))?;
        if let Interface::Release(target) = state.phase {
            if target != session.target() {
                return Err(Failure::Kernel(EINVAL));
            }
            // SAFETY: complete_drain authorized this exact incarnation;
            // no new administrative open can intervene.
            self.hif
                .with_runtime(|runtime| Ok(unsafe { session.release_drained(&runtime) }))
                .map_err(Failure::Kernel)??;
            state.session = None;
            state.paused = false;
            state
                .phase
                .retired(Some(target))
                .map_err(|_| Failure::Kernel(EINVAL))?;
            return Ok(None);
        }
        // SAFETY: worker holds RTNL and the live original registration.
        let progress = self
            .hif
            .with_runtime(|runtime| Ok(unsafe { session.advance(&runtime, device.0) }))
            .map_err(Failure::Kernel)?;
        let progress = match progress {
            Ok(progress) => progress,
            Err(Failure::Kernel(ENOMEM)) => return Ok(Some(RETRY_MS)),
            Err(error) => return Err(error),
        };
        if matches!(state.phase, Interface::Opening | Interface::Active) {
            let active = progress == Progress::Active;
            state
                .phase
                .binding(active)
                .map_err(|_| Failure::Kernel(EINVAL))?;
            device.carrier(active);
        }
        Ok(match progress {
            Progress::Again => Some(0),
            Progress::Wait { retry_ms } => Some(delay_until(retry_ms)),
            Progress::Response { deadline_ms } => Some(delay_until(deadline_ms)),
            Progress::Active => None,
            Progress::Paused => {
                state.paused = true;
                Some(0)
            }
            Progress::Retire => {
                let target = session.target();
                state
                    .phase
                    .await_drain(target)
                    .map_err(|_| Failure::Kernel(EINVAL))?;
                self.hif
                    .with_runtime(|runtime| {
                        runtime.controller.monitor_retiring(target);
                        Ok(())
                    })
                    .map_err(Failure::Kernel)?;
                None
            }
            Progress::Retired => return Err(Failure::Kernel(EINVAL)),
        })
    }

    fn fail(&self, state: &mut State, device: Device, reason: Failure) {
        pr_err!("wireless-redox monitor control: {:?}\n", reason);
        device.carrier(false);
        state.phase.fail();
        let _ = self.hif.with_runtime(|runtime| {
            if let Some(session) = &mut state.session {
                session.close();
                let _ = session.close_delivery(&runtime);
            }
            runtime.controller.monitor_failed();
            Ok(())
        });
    }

    /// Unregister a normally retired interface. A live or uncertain session
    /// must first complete normal teardown or fenced group recovery.
    /// Called in process context outside RTNL, wiphy and HIF locks.
    pub(crate) fn unregister_idle(&self) -> Result {
        let _retirement = self.retirement.lock();
        {
            let _rtnl = Rtnl::lock();
            let state = self.state.lock();
            if state.device.is_none() {
                return Ok(());
            }
            if state.phase != Interface::Down
                || state.session.is_some()
                || state.regulatory.outstanding()
            {
                return Err(EBUSY);
            }
            self.close();
        }
        self.join()?;
        self.unregister()
    }

    fn unregister(&self) -> Result {
        let device = {
            let mut state = self.state.lock();
            if !state.joined || state.session.is_some() {
                return Err(EBUSY);
            }
            state.phase.remove();
            state.device.take()
        };
        if let Some(device) = device {
            // SAFETY: no new work can queue, the worker and delivery have
            // drained, and callbacks see no device in state. Linux joins
            // the registered callbacks before returning.
            unsafe { wireless_redox_netdev_unregister(device.0.as_ptr()) };
            // SAFETY: this is the one original registration Arc reference.
            // The caller still retains its independent reference.
            drop(unsafe { Arc::from_raw(core::ptr::from_ref(self)) });
        }
        Ok(())
    }
}

fn delay_until(deadline: u64) -> u32 {
    u32::try_from(deadline.saturating_sub(monitor_control::now_ms()))
        .unwrap_or(u32::MAX)
        .max(1)
}

impl<P: htc::Protocol> WorkItem for Registered<P> {
    type Pointer = Arc<Self>;

    fn run(this: Arc<Self>) {
        if *this.closed.lock() {
            return;
        }
        let _rtnl = Rtnl::lock();
        let mut state = this.state.lock();
        if *this.closed.lock() {
            return;
        }
        let Some(device) = state.device else { return };
        match this.regulatory_pass(&mut state, device) {
            Ok(Some(delay)) => Self::schedule_next(&this, delay),
            Ok(None) => {}
            Err(reason) => this.fail(&mut state, device, reason),
        }
    }
}

impl<P: htc::Protocol> Callbacks<P> for Registered<P> {
    fn boot(&self) -> BootIdentity {
        self.hif.boot()
    }

    fn uses(&self, hif: &hif_start::Owner<P>) -> bool {
        self.hif.same(hif)
    }

    fn close(&self) {
        *self.closed.lock() = true;
    }

    fn join(&self) -> Result {
        if !*self.closed.lock() {
            return Err(EBUSY);
        }
        let wake = self.state.lock().wake.take();
        if let Some(ticket) = wake {
            // Closed HIF has already detached its monitor wake owner.
            let _ = self.hif.with_runtime(|runtime| {
                runtime.controller.detach_monitor_wake(ticket);
                Ok(())
            });
        }
        // Must be outside RTNL, wiphy and HIF locks: a queued worker may
        // already be waiting to acquire RTNL before seeing the close gate.
        flush(&self.work);
        self.state.lock().joined = true;
        Ok(())
    }

    fn drain(&self, proof: &hif_start::Drained<'_, P>) -> Result {
        if !proof.matches(&self.hif) {
            return Err(EINVAL);
        }
        let _retirement = self.retirement.lock();
        let mut state = self.state.lock();
        if !state.joined {
            return Err(EBUSY);
        }
        if let Some(session) = &mut state.session {
            // The witness belongs to the exact original HIF and the
            // worker has joined, so all private pending owners can retire.
            session.retire_fenced(proof)?;
        }
        state.session = None;
        state.regulatory.retire_fenced();
        Ok(())
    }

    fn release(&self, proof: &GroupDrained<'_>) -> Result {
        if !proof.quiesced().contains(self.boot()) {
            return Err(EINVAL);
        }
        let _retirement = self.retirement.lock();
        self.unregister()
    }
}
