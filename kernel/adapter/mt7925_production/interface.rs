// SPDX-License-Identifier: GPL-2.0-only
//! Native Linux endpoint paired with the original MT7925 firmware owner.
//!
//! Shared inventory reservation precedes hardware work. Linux registration
//! and firmware programming are outside the common Core lock; publication
//! joins the actual ifindex and the same original shared reservation.
//! On failure the owner retains the original WCID and any registered netdev
//! for explicit teardown outside Core, not a second or guessed identity.

use core::num::{NonZeroU32, NonZeroUsize};
use kernel::{prelude::*, sync::Arc};
use wireless_cfg80211::{
    dispatch,
    inventory::{InterfaceId, ProfileSource, Registry},
};

use super::{
    genl::Net,
    mt7925_driver::{DeviceRetirement, Frontend, Port},
    mt7925_interface::{NativeInstall, NativeInterface},
    native_netdev::{self, Registered},
    netdev::{Endpoint, Transmit},
    production_core::native_wiphy,
};

/// Configures only host storage. MAC, role, namespace, parent and WDEV
/// come from the original native interface, not from caller duplicates.
pub(crate) struct Host<'a> {
    pub name: &'a CStr,
    pub capacity: NonZeroUsize,
    pub budget: NonZeroUsize,
}

/// Original firmware owner and its eventual Linux Ethernet registration.
/// A Linux registration error leaves this object owned by the caller so
/// the exact physical interface can be removed and fenced. No automatic
/// registration retry allocates a new WCID.
pub(crate) struct Child<P: Frontend, T: Transmit> {
    // Drop explicitly closes host producers before the firmware owner.
    netdev: Option<Registered<T>>,
    firmware: NativeInterface<P>,
}

impl<P: Frontend, T: Transmit> Child<P, T> {
    /// Program the original reserved shared interface, outside Core.
    pub(crate) fn install(port: Arc<Port<P>>, request: NativeInstall) -> Result<Self> {
        Ok(Self {
            netdev: None,
            firmware: NativeInterface::install(port, request)?,
        })
    }

    pub(crate) fn firmware(&self) -> &NativeInterface<P> {
        &self.firmware
    }

    pub(crate) const fn id(&self) -> InterfaceId {
        self.firmware.id()
    }

    /// Register the actual Linux netdev but keep its admin/data gate
    /// closed until shared inventory publication. If this fails, the
    /// original firmware owner remains in self.
    ///
    /// # Safety
    /// The original shared reservation is still held by the work receipt.
    /// Caller runs outside Core, RTNL, Port and endpoint locks and retains
    /// the device/module until the original endpoint is unregistered.
    /// TX must use the shared native scheduler and exact hardware grants.
    #[inline(never)]
    pub(crate) unsafe fn register(
        &mut self,
        notifier: Arc<native_netdev::Notifier>,
        net: &Net,
        phy: Arc<native_wiphy::Registered>,
        host: Host<'_>,
        tx: T,
        control: Arc<dyn native_netdev::Control>,
    ) -> Result {
        if self.netdev.is_some()
            || !self.firmware.capture_open()
            || self.firmware.namespace() != net.id()
        {
            return Err(EBUSY);
        }
        if phy.id() != self.id().wiphy() {
            return Err(Error::from_errno(dispatch::Error::STALE.linux()));
        }
        let config = native_netdev::Config {
            id: self.id(),
            name: host.name,
            registration: self.firmware.registration(),
            capacity: host.capacity,
            budget: host.budget,
        };
        // SAFETY: Core supplies the exact original wiphy projection. Its
        // child guard retains the physical parent and sysfs link through
        // netdev unregister. The original work receipt retains firmware.
        self.netdev =
            Some(unsafe { Registered::register(notifier, net, phy, config, tx, control)? });
        Ok(())
    }

    /// Join the actual index with the original hidden inventory reservation
    /// under the shared lock. Failure leaves all owners in self; perform
    /// host/firmware retirement outside that lock.
    pub(crate) fn publish<I: ProfileSource>(
        &self,
        registry: &mut Registry<'_, I>,
    ) -> dispatch::Result<()> {
        self.netdev
            .as_ref()
            .ok_or(dispatch::Error::STALE)?
            .publish(registry)
    }

    pub(crate) fn ifindex(&self) -> Option<NonZeroU32> {
        self.netdev.as_ref().map(Registered::ifindex)
    }

    pub(crate) fn endpoint(&self) -> Option<Arc<Endpoint<T>>> {
        self.netdev.as_ref().map(Registered::endpoint)
    }

    /// Close original capture and unregister the exact Linux endpoint.
    /// Endpoint drop joins both host directions before returning. This is
    /// not a firmware event fence. Execute outside all owner/RTNL locks.
    pub(crate) fn close_host(&mut self) {
        self.firmware.close_capture();
        drop(self.netdev.take());
    }

    /// # Safety
    /// Shared inventory admission is closed, dependent MLME, scan, peer,
    /// key, BA and scheduler owners have joined their original work.
    /// Caller does not hold Core, RTNL, Port or endpoint locks.
    pub(crate) unsafe fn retire(&mut self) -> Result {
        self.close_host();
        // SAFETY: host endpoint is joined above; caller supplies the
        // dependent shared owner joins, not a fabricated hardware fence.
        unsafe { self.firmware.retire_after_host_join() }
    }

    /// # Safety
    /// Actual original firmware deletion and physical WCID-event fence
    /// completed, after all dependent owners have joined.
    pub(crate) unsafe fn release_after_fence(&mut self) -> Result {
        if self.netdev.is_some() {
            return Err(EBUSY);
        }
        // SAFETY: caller supplies the exact old-event fence.
        unsafe { self.firmware.release_after_fence() }
    }

    /// Whole-device removal is deliberately separate from a live DEL_INTERFACE.
    /// The PCI entry gate is already closed and the native graph no longer
    /// exists. Only the exact original device retirement authorizes dropping
    /// its firmware identity. Never unregister a still-live endpoint here.
    pub(crate) fn release_device(
        &mut self,
        retired: &DeviceRetirement<'_, P>,
    ) -> Result {
        if self.netdev.is_some() {
            return Err(EBUSY);
        }
        self.firmware.release_device(retired)
    }
}

impl<P: Frontend, T: Transmit> Drop for Child<P, T> {
    fn drop(&mut self) {
        self.close_host();
        // The firmware owner retains ambiguous retirement and faults the
        // live Port; on unbind the closed binding owns complete retirement.
    }
}
