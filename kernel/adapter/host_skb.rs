// SPDX-License-Identifier: GPL-2.0-only
//! Original Linux netdev transmit skb reference before native DMA admission.
//! Linux retains ownership only on NETDEV_TX_BUSY; the caller must not
//! modify the skb before it has committed to consuming it.

use core::ptr::NonNull;
use kernel::{bindings::sk_buff, prelude::*};

unsafe extern "C" {
    fn wireless_redox_skb_free(packet: *mut sk_buff);
    fn wireless_redox_skb_length(packet: *const sk_buff) -> u32;
    fn wireless_redox_host_skb_prepare(packet: *mut sk_buff, output: *mut *mut sk_buff) -> c_int;
}

pub(crate) struct HostSkb(NonNull<sk_buff>);

// SAFETY: exactly one skb reference, with exclusive metadata access after
// ndo_start_xmit transfers ownership. The kernel supports cross-CPU free.
unsafe impl Send for HostSkb {}

impl HostSkb {
    /// # Safety
    /// The caller transfers one live skb reference, retaining no access
    /// that can mutate its metadata or payload. Any shared data must
    /// remain immutable for the lifetime of a direct DMA mapping;
    /// prepare() establishes exclusive linear data before mutable use.
    pub(crate) unsafe fn from_raw(raw: *mut sk_buff) -> Result<Self> {
        Ok(Self(NonNull::new(raw).ok_or(EINVAL)?))
    }

    pub(crate) fn len(&self) -> u32 {
        // SAFETY: the skb reference is live and metadata is not mutated.
        unsafe { wireless_redox_skb_length(self.0.as_ptr()) }
    }

    pub(super) fn raw(&self) -> *mut sk_buff {
        self.0.as_ptr()
    }

    pub(crate) fn into_raw(self) -> *mut sk_buff {
        let raw = self.0.as_ptr();
        core::mem::forget(self);
        raw
    }

    /// Process-context shape and checksum qualification. Preserve the
    /// original allocation in the common linear, unshared case.
    /// The helper consumes the skb on every return.
    pub(crate) fn prepare(self) -> Result<Self> {
        let mut output = core::ptr::null_mut();
        // SAFETY: transfer the unique original skb reference and a writable
        // out pointer. The helper owns and frees the input on failure.
        kernel::error::to_result(unsafe {
            wireless_redox_host_skb_prepare(self.into_raw(), &mut output)
        })?;
        Ok(Self(NonNull::new(output).ok_or(EIO)?))
    }
}

impl Drop for HostSkb {
    fn drop(&mut self) {
        // SAFETY: the original reference has not been consumed or DMA mapped.
        unsafe { wireless_redox_skb_free(self.0.as_ptr()) };
    }
}
