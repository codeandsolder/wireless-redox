// SPDX-License-Identifier: GPL-2.0-only
//! Original boot-derived MT7925 PHY publication on the one shared family.
//!
//! The physical PCI owner holds this transaction until post-fence
//! retirement. The frontend and boot profile remain in Core for the
//! original terminal callbacks after Port closure.

use core::ptr::NonNull;
use kernel::prelude::*;
use wireless_cfg80211::{dispatch, inventory::WiphyId, runtime::production::Frontend};

use super::{
    genl,
    mt7925_wiphy::Published,
    production_core::{Core, DeviceRegistration, native_wiphy::Addresses},
};

pub(crate) struct Wiphy<F, G> {
    original: DeviceRegistration<Published, F, G>,
    profile: Published,
    net: genl::Net,
}

impl<F, G> Wiphy<F, G> {
    /// Transfer the exact original frontend to shared inventory. Keep
    /// a boot-profile reference for the physical parent's lifetime.
    pub(crate) fn reserve(
        core: &Core<Published, F, G>,
        net: genl::Net,
        profile: Published,
        frontend: F,
    ) -> core::result::Result<Self, (dispatch::Error, F)> {
        let original = DeviceRegistration::reserve(core, &net, profile.clone(), frontend)
            .map_err(|(error, _, frontend)| (error, frontend))?;
        Ok(Self {
            original,
            profile,
            net,
        })
    }

    pub(crate) const fn id(&self) -> WiphyId {
        self.original.id()
    }

    pub(crate) fn preparing<T>(&self, prepare: impl FnOnce(&mut F) -> T) -> dispatch::Result<T> {
        self.original.preparing(prepare)
    }

    /// Publish only the boot-identified MAC and original PCI parent. The
    /// name is allocated by the canonical shared inventory. Neither an
    /// independent wiphy identity nor a guessed MAC can escape this API.
    #[inline(never)]
    pub(crate) fn project(&mut self) -> dispatch::Result<()> {
        let parent = self.profile.parent();
        let raw = NonNull::new(parent.raw().cast()).ok_or(dispatch::Error::NO_DEVICE)?;
        // SAFETY: original immutable boot profile retains the actual
        // physical parent throughout this call and subsequent retirement.
        unsafe {
            self.original.attach(
                &self.net,
                raw,
                None,
                Addresses {
                    permanent: self.profile.hardware().mac(),
                    mask: [0; 6],
                    list: &[],
                },
            )
        }
    }

    pub(crate) fn publish(&mut self) -> dispatch::Result<()> {
        self.original.publish()
    }
}

impl<F: Frontend<Published, genl::RequestBuffer>, G> Wiphy<F, G> {
    pub(crate) fn close(&mut self) -> Result {
        self.original
            .close()
            .map_err(|error| Error::from_errno(error.linux()))
    }

    /// # Safety
    /// Called only by the original post-fence PCI frontend join, after
    /// host/physical callbacks and native shared work have actually joined.
    pub(crate) unsafe fn finish(&mut self) -> Result<Option<(Published, F)>> {
        // SAFETY: the original PCI owner supplies the exact drain evidence.
        unsafe { self.original.finish() }.map_err(|error| Error::from_errno(error.linux()))
    }
}
