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
        let mut handle = core::ptr::null();
        let mut data = core::ptr::null();
        let mut size = 0;
        // SAFETY: device and the NUL-terminated name are valid through this
        // synchronous request; outputs are exclusive stack locations.
        kernel::error::to_result(unsafe {
            wireless_redox_request_firmware(
                core::ptr::from_ref(device).cast_mut().cast(),
                name.as_ptr().cast(),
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
