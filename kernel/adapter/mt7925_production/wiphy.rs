// SPDX-License-Identifier: GPL-2.0-only
//! Original boot-derived MT7925 PHY publication on the one shared family.
//!
//! The physical PCI owner holds this transaction until post-fence
//! retirement. The frontend and boot profile remain in Core for the
//! original terminal callbacks after Port closure.

use core::ptr::NonNull;
use kernel::{prelude::*, sync::Arc};
use wireless_cfg80211::{
    dispatch,
    inventory::{ProfileSource, WiphyId},
    runtime::production::Frontend as SharedFrontend,
};

use super::{
    genl,
    mt7925_driver::{DeviceRetirement, Frontend, Port},
    mt7925_wiphy::Published,
    production_core::{Core, DeviceRegistration, native_wiphy::Addresses},
};

pub(crate) struct Wiphy<P: Frontend, I: ProfileSource, F, G> {
    original: DeviceRegistration<I, F, G>,
    port: Arc<Port<P>>,
    profile: Published,
    net: genl::Net,
}

impl<P: Frontend, I: ProfileSource + From<Published>, F, G> Wiphy<P, I, F, G> {
    /// Transfer the exact original frontend to shared inventory. Keep
    /// a boot-profile reference for the physical parent's lifetime.
    pub(crate) fn reserve(
        core: &Core<I, F, G>,
        port: Arc<Port<P>>,
        net: genl::Net,
        profile: Published,
        frontend: F,
    ) -> core::result::Result<Self, (dispatch::Error, F)> {
        if port.epoch() != profile.epoch() {
            return Err((dispatch::Error::STALE, frontend));
        }
        let original = DeviceRegistration::reserve(core, &net, I::from(profile.clone()), frontend)
            .map_err(|(error, _, frontend)| (error, frontend))?;
        Ok(Self {
            original,
            port,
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

impl<P, I, F, G> Wiphy<P, I, F, G>
where
    P: Frontend,
    I: ProfileSource,
    F: SharedFrontend<I, genl::RequestBuffer>,
{
    pub(crate) fn begin_pause(&mut self) -> Result {
        self.original
            .begin_pause()
            .map_err(|error| Error::from_errno(error.linux()))
    }

    pub(crate) fn finish_pause(&mut self) -> Result {
        self.original
            .finish_pause()
            .map_err(|error| Error::from_errno(error.linux()))
    }

    pub(crate) fn resume_internal(&mut self) -> Result {
        self.original
            .resume_internal()
            .map_err(|error| Error::from_errno(error.linux()))
    }

    pub(crate) fn unpause(&mut self) -> Result {
        self.original
            .unpause()
            .map_err(|error| Error::from_errno(error.linux()))
    }

    pub(crate) fn close(&mut self) -> Result {
        self.original
            .close()
            .map_err(|error| Error::from_errno(error.linux()))
    }

    pub(crate) fn join_commands(&self) -> Result {
        self.original
            .join_commands()
            .map_err(|error| Error::from_errno(error.linux()))
    }

    /// # Safety
    /// Called only by the original post-fence PCI frontend join, after
    /// host/physical callbacks and native shared work have actually joined.
    pub(crate) unsafe fn finish(
        &mut self,
        retired: &DeviceRetirement<'_, P>,
    ) -> Result<Option<(I, F)>> {
        if !retired.matches(&self.port) || retired.epoch() != self.profile.epoch() {
            return Err(EINVAL);
        }
        // SAFETY: the original PCI owner supplies the exact drain evidence.
        unsafe { self.original.finish() }.map_err(|error| Error::from_errno(error.linux()))
    }
}
