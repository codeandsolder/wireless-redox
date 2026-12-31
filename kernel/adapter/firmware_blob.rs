// SPDX-License-Identifier: GPL-2.0-only
//! Shared immutable kernel firmware allocation for all native radios.

use core::ptr::NonNull;
use kernel::{
    device::{Device, DeviceContext},
    prelude::*,
};

unsafe extern "C" {
    fn wireless_redox_request_firmware(
        device: *mut c_void,
        name: *const c_char,
        direct: bool,
        handle: *mut *const c_void,
        data: *mut *const u8,
        size: *mut usize,
    ) -> c_int;
    fn wireless_redox_release_firmware(handle: *const c_void);
}

/// Own the exact kernel firmware allocation. The target kernel has the
/// firmware loader enabled but does not enable its Rust abstraction.
pub(crate) struct Firmware {
    handle: NonNull<c_void>,
    bytes: NonNull<u8>,
    size: usize,
}

impl Firmware {
    pub(crate) fn request(
        device: &Device<impl DeviceContext>,
        name: &core::ffi::CStr,
    ) -> Result<Self> {
        Self::request_raw(core::ptr::from_ref(device).cast_mut().cast(), name, false)
    }

    /// Request an immutable, packaged per-device object without a
    /// userspace fallback. Absence of optional files must return promptly.
    pub(crate) fn request_direct(
        device: &Device<impl DeviceContext>,
        name: &core::ffi::CStr,
    ) -> Result<Self> {
        Self::request_raw(core::ptr::from_ref(device).cast_mut().cast(), name, true)
    }

    /// Request a global immutable firmware object with no usermode helper
    /// fallback. No physical device is registered yet during module init.
    pub(crate) fn request_global(name: &core::ffi::CStr) -> Result<Self> {
        Self::request_raw(core::ptr::null_mut(), name, true)
    }

    fn request_raw(device: *mut c_void, name: &core::ffi::CStr, direct: bool) -> Result<Self> {
        let mut handle = core::ptr::null();
        let mut data = core::ptr::null();
        let mut size = 0;
        // SAFETY: a nonnull device is the original live borrow from request;
        // null is supported by the direct firmware loader. The name and
        // exclusive output locations remain valid through this request.
        kernel::error::to_result(unsafe {
            wireless_redox_request_firmware(
                device,
                name.as_ptr().cast(),
                direct,
                &mut handle,
                &mut data,
                &mut size,
            )
        })?;
        let handle = NonNull::new(handle.cast_mut()).ok_or(EIO)?;
        let Some(bytes) = NonNull::new(data.cast_mut()).filter(|_| size <= isize::MAX as usize)
        else {
            // SAFETY: successful request transferred this exact handle.
            unsafe { wireless_redox_release_firmware(handle.as_ptr()) };
            return Err(EINVAL);
        };
        Ok(Self {
            handle,
            bytes,
            size,
        })
    }

    pub(crate) fn data(&self) -> &[u8] {
        // SAFETY: the firmware loader owns an immutable contiguous byte
        // allocation of this size until our matching release_firmware.
        unsafe { core::slice::from_raw_parts(self.bytes.as_ptr(), self.size) }
    }
}

impl AsRef<[u8]> for Firmware {
    fn as_ref(&self) -> &[u8] {
        self.data()
    }
}

impl Drop for Firmware {
    fn drop(&mut self) {
        // SAFETY: this is the unique owner of the successful request.
        unsafe { wireless_redox_release_firmware(self.handle.as_ptr()) };
    }
}

// SAFETY: the firmware loader exposes immutable data until the unique
// handle is released. Linux allows release_firmware in another thread.
unsafe impl Send for Firmware {}
// SAFETY: all shared accesses are immutable, with lifetime bound to the owner.
unsafe impl Sync for Firmware {}
