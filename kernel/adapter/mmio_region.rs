// SPDX-License-Identifier: GPL-2.0-only
//! Shared exclusive Linux MMIO mapping and reference-counted lifetime.

use core::ptr::NonNull;
use kernel::{
    bindings,
    io::{Io, IoRaw, PhysAddr},
    prelude::*,
    sync::Arc,
};

/// An owned mapping of an exclusive platform resource. Arc references
/// keep the CPU mapping alive until the last register/doorbell user leaves.
pub(crate) struct MmioRegion {
    raw: IoRaw,
}

impl MmioRegion {
    /// # Safety
    /// The caller owns the physical device resource for this entire range,
    /// has established that it is MMIO, and will not release or remap the
    /// resource until every returned reference has been dropped.
    pub(crate) unsafe fn map(physical: PhysAddr, bytes: usize) -> Result<Arc<Self>> {
        if bytes == 0 || !physical.is_multiple_of(4) || !bytes.is_multiple_of(4) {
            return Err(EINVAL);
        }
        let length = PhysAddr::try_from(bytes).map_err(|_| EOVERFLOW)?;
        physical.checked_add(length - 1).ok_or(EOVERFLOW)?;
        // SAFETY: the caller guarantees that the full resource is valid MMIO.
        let address = NonNull::new(unsafe { bindings::ioremap(physical, bytes) }).ok_or(ENOMEM)?;
        let raw = match IoRaw::new(address.as_ptr().addr(), bytes) {
            Ok(raw) => raw,
            Err(error) => {
                // SAFETY: this is the unique mapping just created above.
                unsafe { bindings::iounmap(address.as_ptr()) };
                return Err(error);
            }
        };
        // Failure drops Self and therefore the just-created mapping.
        Ok(Arc::new(Self { raw }, GFP_KERNEL)?)
    }

    pub(super) fn io(&self) -> &Io {
        // SAFETY: the ioremap result is owned until this region is dropped.
        unsafe { Io::from_raw(&self.raw) }
    }
}

impl Drop for MmioRegion {
    fn drop(&mut self) {
        // SAFETY: this object is the sole mapping owner; all Arc users are gone.
        unsafe { bindings::iounmap(self.raw.addr() as *mut c_void) };
    }
}
