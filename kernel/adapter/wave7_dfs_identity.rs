// SPDX-License-Identifier: GPL-2.0-only
//! Physical Wave7 journal identity from the original factory ART partition.
//! No WMI, firmware, boot epoch, radio-band or mutable netdevice input.

use core::{ffi::c_char, ptr::NonNull};
use kernel::{bindings, prelude::*};

unsafe extern "C" {
    fn get_mtd_device_nm(name: *const c_char) -> *mut bindings::mtd_info;
    fn put_mtd_device(mtd: *mut bindings::mtd_info);
    fn mtd_read(
        mtd: *mut bindings::mtd_info,
        from: i64,
        len: usize,
        retlen: *mut usize,
        buffer: *mut u8,
    ) -> i32;
}

#[path = "wave7_dfs_identity_key.rs"]
mod key;
pub(crate) use key::FactoryIdentity;

impl FactoryIdentity {
    /// Read the actual factory record in process context, before creating
    /// either journal. An unavailable or uncorrectable record is not a new
    /// installation. Never substitute a runtime or randomly generated MAC.
    pub(crate) fn read() -> Result<Self> {
        // SAFETY: this is the same immutable root query as Linux's
        // of_machine_is_compatible(); the root exists for the boot lifetime.
        let compatible =
            unsafe { bindings::of_device_is_compatible(bindings::of_root, c"acer,wave7".as_ptr()) };
        if compatible <= 0 {
            return Err(ENODEV);
        }
        let art = Art::open()?;
        let mut bytes = [0; 12];
        let mut read = 0;
        // SAFETY: art owns the MTD reference; both output pointers are
        // writable for the requested extent. The call only reads flash.
        let result = unsafe {
            mtd_read(
                art.0.as_ptr(),
                0,
                bytes.len(),
                &mut read,
                bytes.as_mut_ptr(),
            )
        };
        // MTD reports EUCLEAN when the returned bytes were ECC-corrected.
        // EBADMSG and all other failures must not supply identity.
        if result != -(bindings::EUCLEAN as i32) {
            kernel::error::to_result(result)?;
        }
        if read != bytes.len() {
            return Err(EIO);
        }
        Self::from_factory_record(bytes).ok_or(EINVAL)
    }
}

struct Art(NonNull<bindings::mtd_info>);

impl Art {
    fn open() -> Result<Self> {
        // SAFETY: static NUL-terminated partition name; a successful lookup
        // transfers one original reference, which this owner releases.
        let raw = unsafe { get_mtd_device_nm(c"0:art".as_ptr()) };
        let ptr = kernel::error::from_err_ptr(raw)?;
        Ok(Self(NonNull::new(ptr).ok_or(ENODEV)?))
    }
}

impl Drop for Art {
    fn drop(&mut self) {
        // SAFETY: release exactly the successfully acquired MTD reference.
        unsafe { put_mtd_device(self.0.as_ptr()) };
    }
}
