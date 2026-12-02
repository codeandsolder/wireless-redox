// SPDX-License-Identifier: GPL-2.0-only
//! Shared exclusive Linux MMIO mapping and reference-counted lifetime.

use core::ptr::NonNull;
use kernel::{
    bindings,
    io::{Io, IoRaw, PhysAddr},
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

enum Backing {
    Platform,
    Leased(Arc<dyn MappingOwner>),
}

/// An owned mapping of an exclusive platform resource. Arc references
/// keep the CPU mapping alive until the last register/doorbell user leaves.
pub(crate) struct MmioRegion {
    raw: IoRaw,
    backing: Backing,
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
        Ok(Arc::new(
            Self {
                raw,
                backing: Backing::Platform,
            },
            GFP_KERNEL,
        )?)
    }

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
        Ok(Arc::new(
            Self {
                raw,
                backing: Backing::Leased(lease),
            },
            GFP_KERNEL,
        )?)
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
        match &self.backing {
            Backing::Platform => {
                // SAFETY: this mapping came from ioremap.
                unsafe { bindings::iounmap(address) };
            }
            Backing::Leased(lease) => {
                // SAFETY: from_mapping required a unique non-null mapping
                // and retained its matching bus-specific resource owner.
                unsafe { lease.unmap(NonNull::new_unchecked(address)) };
            }
        }
    }
}
