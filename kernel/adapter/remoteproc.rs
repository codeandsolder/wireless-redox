// SPDX-License-Identifier: GPL-2.0-only
//! Original Wave 7 UserPD child reference, independent of DMA fencing.

use core::{mem::ManuallyDrop, ptr::NonNull};
use kernel::{prelude::*, sync::Arc};
use wireless_ath12k::{
    ce_hw::Chip,
    firmware_files::Profile,
    qrtr::Instance,
    remoteproc_power::{self, Io, Phase, Power, Snapshot, State},
    transport::BootIdentity,
};

use super::{ath12k_production::FaultSignal, streaming::DeviceRef};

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
        // SAFETY: exactly one reference acquired from rproc_get_by_phandle.
        unsafe { wireless_redox_userpd_put(self.raw.as_ptr()) };
    }
}

impl Handle {
    fn inspect(&mut self, root: bool) -> Result<Snapshot> {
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
        let state = match state {
            0 => State::Offline,
            1 => State::Running,
            2 => State::Crashed,
            3 => State::Other,
            _ => return Err(EIO),
        };
        Ok(Snapshot { references, state })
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

struct RootRegistration {
    callback: ManuallyDrop<KBox<RootCallback>>,
    raw: Option<NonNull<c_void>>,
}

// SAFETY: the SRCU registration has a stable, thread-safe callback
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
            raw: None,
        })
    }

    fn register(&mut self, child: &Handle) -> Result {
        if !self.callback.gate.arm() {
            return Err(EBUSY);
        }
        let mut raw = core::ptr::null_mut();
        // SAFETY: original child and device are retained. The stable
        // callback allocation survives until successful unregister.
        let result = unsafe {
            wireless_redox_root_watch_register(
                child._device.raw().cast(),
                child.raw.as_ptr(),
                (&**self.callback as *const RootCallback).cast(),
                root_event,
                &mut raw,
            )
        };
        if let Err(error) = status(result) {
            self.callback.gate.close();
            return Err(error);
        }
        self.raw = Some(NonNull::new(raw).ok_or(EIO)?);
        Ok(())
    }

    fn close(&self) {
        self.callback.gate.close();
    }

    fn join(&mut self) -> Result {
        self.close();
        if let Some(raw) = self.raw {
            // SAFETY: the original notifier is retained. The SRCU
            // unregister joins all callbacks before freeing its handle.
            status(unsafe { wireless_redox_root_watch_unregister(raw.as_ptr()) })?;
            self.raw = None;
        }
        Ok(())
    }
}

impl Drop for RootRegistration {
    fn drop(&mut self) {
        self.close();
        if self.raw.is_none() {
            // SAFETY: private or successfully joined registration.
            unsafe { ManuallyDrop::drop(&mut self.callback) };
        }
    }
}

/// Child processor for one firmware epoch. Do not treat its offline state as
/// proof that autonomous DMA engines have stopped.
pub(crate) struct UserPd {
    handle: ManuallyDrop<Handle>,
    power: Power,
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
        for root in [false, true] {
            let snapshot = self.handle.inspect(root)?;
            if snapshot.references != 0 || snapshot.state != State::Offline {
                return Err(EBUSY);
            }
        }
        Ok(())
    }

    /// Check the original powered epoch before accessing a powered
    /// peripheral register. The caller serializes the whole observation
    /// against firmware stop/restart; a snapshot alone is not a power lock.
    pub(super) fn verify_powered(&mut self) -> Result {
        if self.power.phase() != Phase::Held {
            return Err(EBUSY);
        }
        let child = self.handle.inspect(false)?;
        let root = self.handle.inspect(true)?;
        if child.references != 1
            || child.state != State::Running
            || root.references == 0
            || root.state != State::Running
        {
            return Err(EBUSY);
        }
        Ok(())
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
        self.power.start(&mut *self.handle)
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
