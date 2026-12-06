// SPDX-License-Identifier: GPL-2.0-only
//! Legacy C wireless registration, restricted to old diagnostic probes.
//! The production adapter uses the same Endpoint without this bridge.
use super::{
    netdev::{Callbacks, Device, Endpoint, Lifecycle, Transmit},
    wiphy::{Interface, InterfaceStop},
};
use core::{
    num::{NonZeroU64, NonZeroUsize},
    ptr::NonNull,
};
use kernel::{bindings::net_device, prelude::*, sync::Arc};

unsafe extern "C" {
    fn wireless_redox_netdev_alloc(
        wiphy: *mut c_void,
        name: *const c_char,
        mac: *const u8,
        role: u8,
        owner: *const c_void,
        ops: *const Callbacks,
        output: *mut *mut net_device,
    ) -> c_int;
    fn wireless_redox_netdev_register(dev: *mut net_device) -> c_int;
    fn wireless_redox_netdev_wdev(dev: *mut net_device) -> *const c_void;
    fn wireless_redox_netdev_free(dev: *mut net_device);
    fn wireless_redox_netdev_unregister(dev: *mut net_device);
}

/// Data-interface role; actual supported roles are selected by wiphy.
#[repr(u8)]
#[derive(Clone, Copy)]
pub(crate) enum Role {
    Station,
    Ap,
    P2pClient,
    P2pGo,
}

struct LegacyLifecycle(Arc<dyn InterfaceStop>);
impl Lifecycle for LegacyLifecycle {
    fn up(&self, _: NonNull<net_device>) -> Result {
        Ok(())
    }

    fn down(&self, device: NonNull<net_device>) {
        // SAFETY: diagnostic registration retains the original wdev.
        if let Ok(interface) =
            Interface::from_raw(unsafe { wireless_redox_netdev_wdev(device.as_ptr()) })
        {
            self.0.interface_down(interface);
        }
    }
}

/// Sole registered cfg80211 netdev owner. Destruction is sleepable and
/// must take place outside RTNL, wiphy and native entry locks.
pub(crate) struct Registered<C: Transmit> {
    endpoint: Arc<Endpoint<C>>,
    device: Device,
    interface: Interface,
    stop: Arc<dyn InterfaceStop>,
}

// SAFETY: the opaque registered device and Arc move together. All access
// and destruction follow the original registration/transition protocol.
unsafe impl<C: Transmit> Send for Registered<C> {}

impl<C: Transmit> Registered<C> {
    /// Allocate the original endpoint and register its actual wireless
    /// netdev. The frontend supplies a unique nonreused interface identity.
    ///
    /// # Safety
    /// wiphy is the original registered Linux wiphy and remains live
    /// through destruction. The caller must not hold RTNL/wiphy locks.
    /// Destruction also runs in process context outside these locks.
    /// The caller serializes MLME and fulfills Transmit's contract.
    pub(crate) unsafe fn register(
        wiphy: NonNull<c_void>,
        name: &CStr,
        mac: [u8; 6],
        role: Role,
        id: NonZeroU64,
        capacity: NonZeroUsize,
        budget: NonZeroUsize,
        tx: C,
        stop: Arc<dyn InterfaceStop>,
    ) -> Result<Self> {
        let lifecycle: Arc<dyn Lifecycle> = Arc::new(LegacyLifecycle(stop.clone()), GFP_KERNEL)?;
        let endpoint = Endpoint::allocate(id, capacity, budget, tx, lifecycle)?;
        let mut raw = core::ptr::null_mut();
        // SAFETY: the live wiphy, copied callback table and address are
        // valid. The Arc outlives every C callback.
        kernel::error::to_result(unsafe {
            wireless_redox_netdev_alloc(
                wiphy.as_ptr(),
                name.as_char_ptr(),
                mac.as_ptr(),
                role as u8,
                Arc::as_ptr(&endpoint).cast(),
                &Endpoint::<C>::CALLBACKS,
                &mut raw,
            )
        })?;
        let device = Device(NonNull::new(raw).ok_or(EIO)?);
        // SAFETY: private original allocation contains its wdev.
        let interface = match Interface::from_raw(unsafe { wireless_redox_netdev_wdev(raw) }) {
            Ok(interface) => interface,
            Err(error) => {
                // SAFETY: never registered, no callbacks can reach it.
                unsafe { wireless_redox_netdev_free(raw) };
                return Err(error);
            }
        };
        if let Err(error) = endpoint.attach(device) {
            // SAFETY: private unregistered allocation.
            unsafe { wireless_redox_netdev_free(raw) };
            return Err(error);
        }
        // SAFETY: this is the private original allocation. Register may
        // publish callbacks before returning, with the Arc already live.
        if let Err(error) = kernel::error::to_result(unsafe { wireless_redox_netdev_register(raw) })
        {
            endpoint.remove();
            // SAFETY: failed registration retains the original allocation.
            unsafe { wireless_redox_netdev_free(raw) };
            return Err(error);
        }
        endpoint.publish();
        Ok(Self {
            endpoint,
            device,
            interface,
            stop,
        })
    }

    /// Exact wdev identity of this original registered allocation.
    pub(crate) const fn interface(&self) -> Interface {
        self.interface
    }

    pub(crate) fn endpoint(&self) -> Arc<Endpoint<C>> {
        self.endpoint.clone()
    }
}

impl<C: Transmit> Drop for Registered<C> {
    fn drop(&mut self) {
        self.stop.interface_down(self.interface);
        self.endpoint.remove();
        // SAFETY: all queued workers and RX publication are joined. The
        // Arc remains live through Linux deregistration and ndo_stop.
        unsafe { wireless_redox_netdev_unregister(self.device.0.as_ptr()) };
    }
}
