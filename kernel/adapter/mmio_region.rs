// SPDX-License-Identifier: GPL-2.0-only
//! Shared exclusive Linux MMIO mapping and reference-counted lifetime.

use core::ptr::NonNull;
use kernel::{
    io::{Io, IoRaw},
    prelude::*,
    sync::Arc,
};

/// Own the external resource claim and release the exact mapping created
/// by that resource's bus API.
pub(crate) trait MappingOwner: Send + Sync {
    /// # Safety
    /// Address is the unique still-live mapping produced by this owner.
    unsafe fn unmap(&self, address: NonNull<c_void>);
}

/// An owned mapping of an exclusive platform resource. Arc references
/// keep the CPU mapping alive until the last register/doorbell user leaves.
pub(crate) struct MmioRegion {
    raw: IoRaw,
    lease: Arc<dyn MappingOwner>,
}

impl MmioRegion {
    /// Take ownership of a bus-specific mapping and its resource lease.
    ///
    /// # Safety
    /// The caller transfers the only mapping owner, for a live aligned
    /// MMIO range of exactly bytes. The lease retains the resource claim
    /// and knows the corresponding bus-specific unmap operation.
    pub(crate) unsafe fn from_mapping(
        address: NonNull<c_void>,
        bytes: usize,
        lease: Arc<dyn MappingOwner>,
    ) -> Result<Arc<Self>> {
        let raw = match IoRaw::new(address.as_ptr().addr(), bytes) {
            Ok(raw) => raw,
            Err(error) => {
                // SAFETY: this is the unique mapping transferred by the caller.
                unsafe { lease.unmap(address) };
                return Err(error);
            }
        };
        Ok(Arc::new(Self { raw, lease }, GFP_KERNEL)?)
    }

    pub(super) fn io(&self) -> &Io {
        // SAFETY: the ioremap result is owned until this region is dropped.
        unsafe { Io::from_raw(&self.raw) }
    }
}

impl Drop for MmioRegion {
    fn drop(&mut self) {
        // SAFETY: this object is the sole mapping owner; all Arc users are gone.
        let address = self.raw.addr() as *mut c_void;
        // SAFETY: from_mapping required a unique non-null mapping
        // and retained its matching bus-specific resource owner.
        unsafe { self.lease.unmap(NonNull::new_unchecked(address)) };
    }
}
