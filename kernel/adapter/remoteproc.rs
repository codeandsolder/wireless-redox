// SPDX-License-Identifier: GPL-2.0-only
//! Original Wave 7 UserPD child reference, independent of DMA fencing.

use core::{mem::ManuallyDrop, ptr::NonNull};
use kernel::{bindings::device, prelude::*};
use wireless_ath12k::remoteproc_power::{self, Io, Phase, Power, Snapshot, State};

use super::streaming::DeviceRef;

unsafe extern "C" {
    fn wireless_redox_userpd_get(device: *mut device, handle: *mut *mut c_void) -> c_int;
    fn wireless_redox_userpd_put(handle: *mut c_void);
    fn wireless_redox_userpd_snapshot(
        handle: *mut c_void, references: *mut u32, state: *mut u32,
    ) -> c_int;
    fn wireless_redox_userpd_boot(handle: *mut c_void) -> c_int;
    fn wireless_redox_userpd_shutdown(handle: *mut c_void) -> c_int;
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

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: exactly one reference acquired from rproc_get_by_phandle.
        unsafe { wireless_redox_userpd_put(self.raw.as_ptr()) };
    }
}

impl Io for Handle {
    type Error = Error;

    fn snapshot(&mut self) -> Result<Snapshot> {
        let mut references = 0;
        let mut state = 0;
        // SAFETY: the retained child handle and both output locations are live.
        status(unsafe {
            wireless_redox_userpd_snapshot(self.raw.as_ptr(), &mut references, &mut state)
        })?;
        let state = match state {
            0 => State::Offline,
            1 => State::Running,
            2 => State::Crashed,
            3 => State::Other,
            _ => return Err(EIO),
        };
        Ok(Snapshot { references, state })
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

/// Child processor for one firmware epoch. Do not treat its offline state as
/// proof that autonomous DMA engines have stopped.
pub struct UserPd {
    handle: ManuallyDrop<Handle>,
    power: Power,
}

impl UserPd {
    /// # Safety
    /// The platform owns exclusive child power control for this binding.
    /// Root SSR callbacks must schedule process-context recovery rather than
    /// recursively shutting down a child under the root processor lock.
    pub unsafe fn acquire(device: DeviceRef) -> Result<Self> {
        let mut raw = core::ptr::null_mut();
        // SAFETY: original bound device and writable output pointer.
        status(unsafe { wireless_redox_userpd_get(device.raw(), &mut raw) })?;
        Ok(Self {
            handle: ManuallyDrop::new(Handle {
                raw: NonNull::new(raw).ok_or(EIO)?,
                _device: device,
            }),
            power: Power::new(),
        })
    }

    pub fn start(&mut self) -> core::result::Result<(), remoteproc_power::Error<Error>> {
        self.power.start(&mut *self.handle)
    }

    pub fn stop_firmware(&mut self) -> core::result::Result<(), remoteproc_power::Error<Error>> {
        self.power.stop(&mut *self.handle)
    }

    pub fn phase(&self) -> Phase {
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
