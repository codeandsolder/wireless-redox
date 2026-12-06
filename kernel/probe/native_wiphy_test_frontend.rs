// SPDX-License-Identifier: GPL-2.0-only
//! Test-only actual generic physical parent lifetime.
use core::ptr::NonNull;
use kernel::prelude::*;

unsafe extern "C" {
    fn wireless_redox_test_parent_register(out: *mut *mut c_void) -> c_int;
    fn wireless_redox_test_parent_unregister(parent: *mut c_void);
}
pub(super) struct Parent(NonNull<c_void>);

// SAFETY: actual device-core reference, no nonserialized mutable access.
unsafe impl Send for Parent {}
// SAFETY: only immutable identity is exposed; owner exclusively unregisters.
unsafe impl Sync for Parent {}

impl Parent {
    pub(super) fn register() -> Result<Self> {
        let mut raw = core::ptr::null_mut();
        // SAFETY: output slot lives through synchronous registration.
        kernel::error::to_result(unsafe { wireless_redox_test_parent_register(&mut raw) })?;
        Ok(Self(NonNull::new(raw).ok_or(EIO)?))
    }

    pub(super) const fn raw(&self) -> NonNull<c_void> {
        self.0
    }
}

impl Drop for Parent {
    fn drop(&mut self) {
        // SAFETY: sole owner; all child registrations have joined.
        unsafe { wireless_redox_test_parent_unregister(self.0.as_ptr()) };
    }
}
