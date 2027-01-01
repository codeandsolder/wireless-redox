// SPDX-License-Identifier: GPL-2.0-only
//! Original Wave 7 UserPD child reference, independent of DMA fencing.

use core::{mem::ManuallyDrop, ptr::NonNull};
use kernel::{prelude::*, sync::Arc};
use wireless_ath12k::{
    ce_hw::Chip,
    firmware_files::Profile,
    qrtr::Instance,
    remoteproc_power::{self, Epoch, Io, PairSnapshot, Phase, Power, Snapshot, State},
    transport::BootIdentity,
};

use super::{ath12k_production::FaultSignal, streaming::DeviceRef};

#[repr(C)]
struct RawPair {
    child_references: u32,
    child_state: u32,
    child_crashes: u32,
    root_references: u32,
    root_state: u32,
    root_crashes: u32,
}

impl RawPair {
    fn decode(&self) -> Result<PairSnapshot> {
        Ok(PairSnapshot {
            child: snapshot(self.child_references, self.child_state)?,
            root: snapshot(self.root_references, self.root_state)?,
            child_crashes: self.child_crashes,
            root_crashes: self.root_crashes,
        })
    }
}

fn snapshot(references: u32, state: u32) -> Result<Snapshot> {
    let state = match state {
        0 => State::Offline,
        1 => State::Running,
        2 => State::Crashed,
        3 => State::Other,
        _ => return Err(EIO),
    };
    Ok(Snapshot { references, state })
}

struct PairCall<F, R> {
    callback: Option<F>,
    result: Option<Result<R>>,
}

unsafe extern "C" fn pair_callback<F, R>(owner: *mut c_void, pair: *const RawPair) -> c_int
where
    F: FnOnce(PairSnapshot) -> Result<R>,
{
    // SAFETY: the C helper synchronously invokes this callback while the
    // stack-owned call context and paired snapshot are live.
    let call = unsafe { &mut *owner.cast::<PairCall<F, R>>() };
    let raw = unsafe { &*pair };
    call.result = Some((|| {
        let callback = call.callback.take().ok_or(EIO)?;
        callback(raw.decode()?)
    })());
    0
}

unsafe extern "C" fn group_callback<F, R>(owner: *mut c_void, pairs: *const RawPair) -> c_int
where
    F: FnOnce([PairSnapshot; 2]) -> Result<R>,
{
    // SAFETY: the C group helper synchronously supplies two initialized
    // snapshots and the original stack-owned callback context.
    let call = unsafe { &mut *owner.cast::<PairCall<F, R>>() };
    let raw = unsafe { &*pairs.cast::<[RawPair; 2]>() };
    call.result = Some((|| {
        let callback = call.callback.take().ok_or(EIO)?;
        callback([raw[0].decode()?, raw[1].decode()?])
    })());
    0
}

unsafe extern "C" {
    fn wireless_redox_userpd_get(
        device: *mut c_void,
        handle: *mut *mut c_void,
        pd: *mut u32,
        hybrid: *mut bool,
    ) -> c_int;
    fn wireless_redox_userpd_root_snapshot(
        handle: *mut c_void,
        references: *mut u32,
        state: *mut u32,
    ) -> c_int;
    fn wireless_redox_userpd_with_pair(
        handle: *mut c_void,
        owner: *mut c_void,
        callback: unsafe extern "C" fn(*mut c_void, *const RawPair) -> c_int,
    ) -> c_int;
    fn wireless_redox_userpd_with_group(
        first: *mut c_void,
        second: *mut c_void,
        owner: *mut c_void,
        callback: unsafe extern "C" fn(*mut c_void, *const RawPair) -> c_int,
    ) -> c_int;
    fn wireless_redox_userpd_same_root(first: *mut c_void, second: *mut c_void) -> bool;
    fn wireless_redox_userpd_put(handle: *mut c_void);
    fn wireless_redox_userpd_snapshot(
        handle: *mut c_void,
        references: *mut u32,
        state: *mut u32,
    ) -> c_int;
    fn wireless_redox_userpd_boot(handle: *mut c_void) -> c_int;
    fn wireless_redox_userpd_shutdown(handle: *mut c_void) -> c_int;
    fn wireless_redox_root_watch_register(
        device: *mut c_void,
        child: *mut c_void,
        owner: *const c_void,
        event: unsafe extern "C" fn(*const c_void, u32),
        output: *mut *mut c_void,
    ) -> c_int;
    fn wireless_redox_root_watch_unregister(handle: *mut c_void) -> c_int;
    fn wireless_redox_crash_watch_register(
        child: *mut c_void,
        owner: *const c_void,
        crash: unsafe extern "C" fn(*const c_void),
        output: *mut *mut c_void,
    ) -> c_int;
    fn wireless_redox_crash_watch_unregister(handle: *mut c_void) -> c_int;
}

fn status(result: c_int) -> Result {
    if result == 0 {
        Ok(())
    } else {
        Err(Error::from_errno(result))
    }
}

struct Handle {
    raw: NonNull<c_void>,
    _device: DeviceRef,
}

// SAFETY: the retained remoteproc reference may be moved across process
// threads. Power mutation needs exclusive access to this owner and the
// kernel remoteproc API serializes the processor.
unsafe impl Send for Handle {}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the original child and root references are owned by this handle.
        unsafe { wireless_redox_userpd_put(self.raw.as_ptr()) };
    }
}

impl Handle {
    fn inspect(&self, root: bool) -> Result<Snapshot> {
        let mut references = 0;
        let mut state = 0;
        // SAFETY: the retained child handle and both output locations are live.
        let result = unsafe {
            if root {
                wireless_redox_userpd_root_snapshot(self.raw.as_ptr(), &mut references, &mut state)
            } else {
                wireless_redox_userpd_snapshot(self.raw.as_ptr(), &mut references, &mut state)
            }
        };
        status(result)?;
        snapshot(references, state)
    }

    /// Synchronously hold the original child and root transition locks.
    /// The callback must not re-enter remoteproc or await SSR work.
    #[inline(never)]
    fn with_pair<F, R>(&self, callback: F) -> Result<R>
    where
        F: FnOnce(PairSnapshot) -> Result<R>,
    {
        let mut call = PairCall {
            callback: Some(callback),
            result: None,
        };
        // SAFETY: the helper retains no callback or stack pointer. Both
        // original processor references remain alive for the entire call.
        status(unsafe {
            wireless_redox_userpd_with_pair(
                self.raw.as_ptr(),
                (&raw mut call).cast(),
                pair_callback::<F, R>,
            )
        })?;
        call.result.ok_or(EIO)?
    }

    #[inline(never)]
    fn with_group<F, R>(&self, peer: &Self, callback: F) -> Result<R>
    where
        F: FnOnce([PairSnapshot; 2]) -> Result<R>,
    {
        let mut call = PairCall {
            callback: Some(callback),
            result: None,
        };
        // SAFETY: both original referenced handles and the stack callback
        // live through the synchronous call. The helper validates the root.
        status(unsafe {
            wireless_redox_userpd_with_group(
                self.raw.as_ptr(),
                peer.raw.as_ptr(),
                (&raw mut call).cast(),
                group_callback::<F, R>,
            )
        })?;
        call.result.ok_or(EIO)?
    }
}

impl Io for Handle {
    type Error = Error;

    fn snapshot(&mut self) -> Result<Snapshot> {
        self.inspect(false)
    }

    fn boot(&mut self) -> Result {
        // SAFETY: original child reference; the Power owner prevents repeated boot.
        status(unsafe { wireless_redox_userpd_boot(self.raw.as_ptr()) })
    }

    fn shutdown(&mut self) -> Result {
        // SAFETY: Power holds the unique successful boot reference.
        status(unsafe { wireless_redox_userpd_shutdown(self.raw.as_ptr()) })
    }
}

struct RootCallback {
    gate: remoteproc_power::RootWatch,
    admission: Arc<wireless_ath12k::platform_lifecycle::Admission>,
    fault: Arc<dyn FaultSignal>,
}

unsafe extern "C" fn root_event(owner: *const c_void, event: u32) {
    // SAFETY: the registered notifier retains the heap-owned callback
    // context until SRCU unregister returns successfully.
    let callback = unsafe { &*owner.cast::<RootCallback>() };
    let event = match event {
        0 => remoteproc_power::RootEvent::BeforePowerup,
        1 => remoteproc_power::RootEvent::AfterPowerup,
        2 => remoteproc_power::RootEvent::BeforeShutdown,
        3 => remoteproc_power::RootEvent::AfterShutdown,
        _ => return,
    };
    if let Some(boot) = callback.gate.notify(event, &callback.admission) {
        // The root remoteproc mutex may be held: only enqueue recovery.
        callback.fault.failed(boot);
    }
}

/// # Safety
/// The atomic notifier supplies its original, still-registered callback owner.
unsafe extern "C" fn crash_event(owner: *const c_void) {
    // SAFETY: the atomic registration retains this allocation until unregister
    // has joined every callback, including on partial registration failure.
    let callback = unsafe { &*owner.cast::<RootCallback>() };
    if let Some(boot) = callback.gate.crash(&callback.admission) {
        // This may be a fatal or watchdog IRQ. Halt only queues process work.
        callback.fault.halt(boot);
    }
}

struct RootRegistration {
    callback: ManuallyDrop<KBox<RootCallback>>,
    ssr: Option<NonNull<c_void>>,
    crash: Option<NonNull<c_void>>,
}

// SAFETY: both notifier chains have a stable, thread-safe callback
// context. Registration and joining require exclusive access to this owner.
unsafe impl Send for RootRegistration {}

impl RootRegistration {
    fn new(
        boot: BootIdentity,
        fault: Arc<dyn FaultSignal>,
        admission: Arc<wireless_ath12k::platform_lifecycle::Admission>,
    ) -> Result<Self> {
        Ok(Self {
            callback: ManuallyDrop::new(KBox::new(
                RootCallback {
                    gate: remoteproc_power::RootWatch::new(boot),
                    admission,
                    fault,
                },
                GFP_KERNEL,
            )?),
            ssr: None,
            crash: None,
        })
    }

    fn register(&mut self, child: &Handle) -> Result {
        if !self.callback.gate.arm() {
            return Err(EBUSY);
        }
        let result = self.register_notifiers(child);
        if result.is_err() {
            self.close();
        }
        result
    }

    fn register_notifiers(&mut self, child: &Handle) -> Result {
        let owner = core::ptr::from_ref(&**self.callback).cast();
        let mut raw = core::ptr::null_mut();
        // SAFETY: the original processors are held by child during registration.
        // On success the stable context and exact identities survive until join.
        status(unsafe {
            wireless_redox_crash_watch_register(child.raw.as_ptr(), owner, crash_event, &mut raw)
        })?;
        // A provider without the optional hook succeeds with no registration.
        self.crash = NonNull::new(raw);

        raw = core::ptr::null_mut();
        // SAFETY: child and device are retained. The stable callback context
        // survives successful registration even if a later startup stage fails.
        status(unsafe {
            wireless_redox_root_watch_register(
                child._device.raw().cast(),
                child.raw.as_ptr(),
                owner,
                root_event,
                &mut raw,
            )
        })?;
        self.ssr = Some(NonNull::new(raw).ok_or(EIO)?);
        Ok(())
    }

    fn invalidated(&self) -> bool {
        self.callback.gate.invalidated() || self.callback.admission.crashed()
    }

    fn close(&self) {
        self.callback.gate.close();
    }

    fn join(&mut self) -> Result {
        self.close();
        // Try both joins even if one fails. A failed join retains the exact
        // handle and callback context for a later attempt.
        let ssr = self.ssr.map_or(Ok(()), |raw| {
            // SAFETY: unregister joins the original SRCU registration.
            status(unsafe { wireless_redox_root_watch_unregister(raw.as_ptr()) })
        });
        if ssr.is_ok() {
            self.ssr = None;
        }
        let crash = self.crash.map_or(Ok(()), |raw| {
            // SAFETY: unregister joins the original atomic registration.
            status(unsafe { wireless_redox_crash_watch_unregister(raw.as_ptr()) })
        });
        if crash.is_ok() {
            self.crash = None;
        }
        ssr.and(crash)
    }
}

impl Drop for RootRegistration {
    fn drop(&mut self) {
        self.close();
        if self.ssr.is_none() && self.crash.is_none() {
            // SAFETY: private context or both registrations have been joined.
            unsafe { ManuallyDrop::drop(&mut self.callback) };
        }
    }
}

/// Child processor for one firmware epoch. Do not treat its offline state as
/// proof that autonomous DMA engines have stopped.
pub(crate) struct UserPd {
    handle: ManuallyDrop<Handle>,
    power: Power,
    epoch: Option<Epoch>,
    boot: BootIdentity,
    instance: Instance,
    profile: Profile,
    watch: Option<RootRegistration>,
}

impl UserPd {
    /// # Safety
    /// The platform owns exclusive child power control for this binding.
    /// Root SSR callbacks must schedule process-context recovery rather than
    /// recursively shutting down a child under the root processor lock.
    pub(crate) unsafe fn acquire(
        device: DeviceRef,
        boot: BootIdentity,
        chip: Chip,
    ) -> Result<Self> {
        let mut raw = core::ptr::null_mut();
        let mut pd = 0;
        let mut hybrid = false;
        // SAFETY: original bound device and writable output pointers.
        status(unsafe {
            wireless_redox_userpd_get(device.raw().cast(), &mut raw, &mut pd, &mut hybrid)
        })?;
        let handle = Handle {
            raw: NonNull::new(raw).ok_or(EIO)?,
            _device: device,
        };
        if hybrid != (chip == Chip::Qcn6432) {
            return Err(EINVAL);
        }
        let pd = u8::try_from(pd).map_err(|_| EINVAL)?;
        let instance = Instance::wave7(chip, pd).map_err(|_| EINVAL)?;
        let profile = Profile::new(chip, pd).map_err(|_| EINVAL)?;
        Ok(Self {
            handle: ManuallyDrop::new(handle),
            power: Power::new(),
            epoch: None,
            boot,
            instance,
            profile,
            watch: None,
        })
    }

    pub(crate) const fn boot(&self) -> BootIdentity {
        self.boot
    }

    pub(super) fn device(&self) -> &DeviceRef {
        &self.handle._device
    }

    pub(super) const fn profile(&self) -> Profile {
        self.profile
    }

    pub(crate) const fn instance(&self) -> Instance {
        self.instance
    }

    pub(crate) fn same_root(&self, other: &Self) -> bool {
        // SAFETY: both original referenced children are alive.
        unsafe {
            wireless_redox_userpd_same_root(self.handle.raw.as_ptr(), other.handle.raw.as_ptr())
        }
    }

    pub(super) fn prepare_watch(
        &mut self,
        fault: Arc<dyn FaultSignal>,
        admission: Arc<wireless_ath12k::platform_lifecycle::Admission>,
    ) -> Result {
        if self.watch.is_some() || self.power.phase() != Phase::New {
            return Err(EBUSY);
        }
        self.watch = Some(RootRegistration::new(self.boot, fault, admission)?);
        Ok(())
    }

    pub(super) fn register_watch(&mut self) -> Result {
        self.watch.as_mut().ok_or(EINVAL)?.register(&self.handle)
    }

    pub(super) fn close_watch(&self) {
        if let Some(watch) = &self.watch {
            watch.close();
        }
    }

    pub(super) fn join_watch(&mut self) -> Result {
        if let Some(watch) = &mut self.watch {
            watch.join()?;
        }
        Ok(())
    }

    pub(super) fn verify_preboot(&mut self) -> Result {
        if self.power.phase() != Phase::New {
            return Err(EBUSY);
        }
        let epoch = self
            .handle
            .with_pair(|pair| Epoch::prepare(pair).map_err(|_| EBUSY))?;
        if self.epoch.is_some_and(|previous| previous != epoch) {
            return Err(EBUSY);
        }
        self.epoch = Some(epoch);
        Ok(())
    }

    /// Execute against the original powered epoch. The paired transition
    /// locks exclude Linux stop/recovery during the callback; the callback
    /// must not call remoteproc or wait for firmware/SSR work. An abrupt
    /// physical fault remains possible and is not a DMA fence.
    pub(super) fn with_powered<R>(&self, callback: impl FnOnce() -> Result<R>) -> Result<R> {
        if self.power.phase() != Phase::Held {
            return Err(EBUSY);
        }
        let epoch = self.epoch.ok_or(EBUSY)?;
        self.handle.with_pair(|pair| {
            epoch.powered(pair).map_err(|_| EBUSY)?;
            if self
                .watch
                .as_ref()
                .is_some_and(RootRegistration::invalidated)
            {
                return Err(EBUSY);
            }
            callback()
        })
    }

    /// Execute a group operation with both original child transitions and
    /// the shared root excluded. The callback may use either original
    /// mapping but must not re-enter remoteproc or await firmware work.
    pub(super) fn with_powered_group<R>(
        &self,
        peer: &Self,
        callback: impl FnOnce() -> Result<R>,
    ) -> Result<R> {
        if self.boot.device == peer.boot.device
            || self.power.phase() != Phase::Held
            || peer.power.phase() != Phase::Held
        {
            return Err(EBUSY);
        }
        let epochs = [self.epoch.ok_or(EBUSY)?, peer.epoch.ok_or(EBUSY)?];
        let invalidated = || {
            [self, peer].into_iter().any(|member| {
                member
                    .watch
                    .as_ref()
                    .is_some_and(RootRegistration::invalidated)
            })
        };
        self.handle.with_group(&peer.handle, |pairs| {
            Epoch::powered_group(epochs, pairs).map_err(|_| EBUSY)?;
            if invalidated() {
                return Err(EBUSY);
            }
            let result = callback()?;
            if invalidated() {
                return Err(EBUSY);
            }
            Ok(result)
        })
    }

    /// Sample the original children/root after each intentional retirement.
    /// The original execution owner, not sysfs, consumes the references.
    #[cfg(wireless_redox_powered_pas_trial)]
    pub(super) fn observe_retirement_group(
        &self,
        peer: &Self,
        stopped: [bool; 2],
    ) -> Result<[PairSnapshot; 2]> {
        if self.boot.device == peer.boot.device || !self.same_root(peer) {
            return Err(EINVAL);
        }
        for (member, stopped) in [self, peer].into_iter().zip(stopped) {
            let expected = if stopped { Phase::Offline } else { Phase::Held };
            if member.power.phase() != expected {
                return Err(EBUSY);
            }
        }
        let epochs = [self.epoch.ok_or(EBUSY)?, peer.epoch.ok_or(EBUSY)?];
        self.handle.with_group(&peer.handle, |pairs| {
            Epoch::retirement_group(epochs, pairs, stopped).map_err(|_| EBUSY)?;
            Ok(pairs)
        })
    }

    /// The shared root must be offline after all child boot references
    /// have been released. This still does not fence autonomous DMA.
    pub(crate) fn verify_root_offline(&mut self) -> Result {
        if self.power.phase() != Phase::Offline {
            return Err(EBUSY);
        }
        let snapshot = self.handle.inspect(true)?;
        if snapshot.state != State::Offline || snapshot.references != 0 {
            return Err(EBUSY);
        }
        Ok(())
    }

    pub(crate) fn start(&mut self) -> core::result::Result<(), remoteproc_power::Error<Error>> {
        if self.epoch.is_none()
            || self
                .watch
                .as_ref()
                .is_some_and(RootRegistration::invalidated)
        {
            return Err(remoteproc_power::Error::Observe(EBUSY));
        }
        self.power.start(&mut *self.handle)?;
        self.with_powered(|| Ok(()))
            .map_err(remoteproc_power::Error::Observe)
    }

    pub(crate) fn stop_firmware(
        &mut self,
    ) -> core::result::Result<(), remoteproc_power::Error<Error>> {
        self.power.stop(&mut *self.handle)
    }

    pub(crate) fn phase(&self) -> Phase {
        self.power.phase()
    }
}

impl Drop for UserPd {
    fn drop(&mut self) {
        if matches!(self.power.phase(), Phase::New | Phase::Offline) {
            // SAFETY: no boot reference was acquired or the child was retired.
            unsafe { ManuallyDrop::drop(&mut self.handle) };
        }
    }
}
