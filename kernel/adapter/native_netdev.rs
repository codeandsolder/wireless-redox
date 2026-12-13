// SPDX-License-Identifier: GPL-2.0-only
//! Actual Linux native Ethernet endpoint registration, without C wireless state.
//! Registration and final retirement run in sleepable context outside Core,
//! RTNL, HIF and endpoint locks. The frontend retains its exact native owner
//! until physical unregister has completed.

use core::{
    num::{NonZeroU32, NonZeroUsize},
    ptr::NonNull,
};
use kernel::{bindings::net_device, prelude::*, sync::Arc};
use wireless_cfg80211::{
    dispatch,
    inventory::{
        InterfaceId, InterfaceRegistration, Namespace, ProfileSource, Registry, WiphyId,
        capability::Role,
    },
};

use super::{
    genl::Net,
    netdev::{Callbacks, Device, Endpoint, Lifecycle, Transmit},
    production_core::{Core, native_wiphy},
};

unsafe extern "C" {
    fn wireless_redox_native_notifier_register() -> c_int;
    fn wireless_redox_native_notifier_unregister();
    fn wireless_redox_native_netdev_alloc(
        net: *mut c_void,
        parent: *mut c_void,
        name: *const c_char,
        mac: *const u8,
        dont_bridge: bool,
        owner: *const c_void,
        ops: *const Callbacks,
        output: *mut *mut net_device,
    ) -> c_int;
    fn wireless_redox_native_netdev_register(dev: *mut net_device) -> c_int;
    fn wireless_redox_native_netdev_free(dev: *mut net_device);
    fn wireless_redox_native_netdev_unregister(dev: *mut net_device);
}

/// One module-owned notifier registration, retained by all actual endpoints.
/// Construct outside RTNL and keep the module's reference until all devices
/// and callbacks have drained.
pub(crate) struct Notifier;

impl Notifier {
    pub(crate) fn register() -> Result<Self> {
        // SAFETY: the C notifier has static storage for the composite module.
        // Called once per module before any native device registration.
        kernel::error::to_result(unsafe { wireless_redox_native_notifier_register() })?;
        Ok(Self)
    }
}

impl Drop for Notifier {
    fn drop(&mut self) {
        // SAFETY: all original endpoint registrations retain this owner.
        // The module retires its last reference outside RTNL.
        unsafe { wireless_redox_native_notifier_unregister() };
    }
}

/// Native control lifetime keyed only by the original inventory identity.
/// No hardware operation may synchronously wait for a worker needing RTNL,
/// Core, or the endpoint transition lock. Up reserves and commits the
/// actual administrative activation, not association. Down fences it and
/// retains any original physical work until acknowledged drain.
/// Rename publishes the current name and discovery generation. It may
/// occur before the netdev registration has joined its native reservation.
pub(crate) trait Control: Send + Sync {
    fn up(&self, id: InterfaceId) -> Result;
    fn down(&self, id: InterfaceId);
    /// The original host FIFO and process RX/TX workers have joined.
    /// This is not a hardware/firmware drain receipt.
    fn host_drained(&self, id: InterfaceId);

    fn renamed(&self, id: InterfaceId, name: [u8; 16]);
}

struct Owner {
    id: InterfaceId,
    control: Arc<dyn Control>,
}

impl Lifecycle for Owner {
    fn up(&self, _: NonNull<net_device>) -> Result {
        self.control.up(self.id)
    }
    fn down(&self, _: NonNull<net_device>) {
        self.control.down(self.id);
    }
    fn host_drained(&self, _: NonNull<net_device>) {
        self.control.host_drained(self.id);
    }
    fn renamed(&self, _: NonNull<net_device>, name: [u8; 16]) {
        self.control.renamed(self.id, name);
    }
}

/// Retain a checked original interface name across unlocked registration.
/// Linux may still resolve a requested format string to an actual name.
pub(crate) fn requested_name(bytes: Option<&[u8]>) -> dispatch::Result<[u8; 16]> {
    let bytes = bytes.ok_or(dispatch::Error::INVALID)?;
    let mut name = [0; 16];
    if bytes.is_empty() || bytes.len() >= name.len() || bytes.contains(&0) {
        return Err(dispatch::Error::INVALID);
    }
    name[..bytes.len()].copy_from_slice(bytes);
    Ok(name)
}

pub(crate) fn name_cstr(name: &[u8; 16]) -> Result<&CStr> {
    let end = name.iter().position(|byte| *byte == 0).ok_or(EINVAL)?;
    CStr::from_bytes_with_nul(name.get(..=end).ok_or(EINVAL)?).map_err(|_| EINVAL)
}

/// Preallocated endpoint configuration; association authority is separate.
pub(crate) struct Config<'a> {
    pub id: InterfaceId,
    pub name: &'a CStr,
    pub registration: InterfaceRegistration,
    pub capacity: NonZeroUsize,
    pub budget: NonZeroUsize,
}

/// Original Linux netdev. Before bind, the Linux-visible device cannot be
/// opened or admit traffic. The frontend must retain the matching native
/// reservation until unregister, including when bind fails.
pub(crate) struct Registered<C: Transmit> {
    endpoint: Arc<Endpoint<C>>,
    device: Device,
    id: InterfaceId,
    namespace: Namespace,
    ifindex: NonZeroU32,
    registration: InterfaceRegistration,
    _notifier: Arc<Notifier>,
    child: native_wiphy::Child,
}

// SAFETY: the endpoint Arc retains callback context, and all device access
// and destruction follow the original registration/transition protocol.
unsafe impl<C: Transmit> Send for Registered<C> {}

impl<C: Transmit> Registered<C> {
    /// Allocate and register the original Linux netdev while native
    /// inventory is reserved but hidden.
    ///
    /// # Safety
    /// Parent, if supplied, is the actual live Linux parent device through
    /// successful registration; the driver retains its module and original
    /// resources until unregister and callback drainage. This and Drop run
    /// outside RTNL, native control/driver locks and endpoint workers.
    pub(crate) unsafe fn register(
        notifier: Arc<Notifier>,
        net: &Net,
        phy: Arc<native_wiphy::Registered>,
        config: Config<'_>,
        tx: C,
        control: Arc<dyn Control>,
    ) -> Result<Self> {
        if !config.registration.role.has_netdev() || config.registration.role == Role::Monitor {
            return Err(Error::from_errno(dispatch::Error::UNSUPPORTED.linux()));
        }
        if phy.id() != config.id.wiphy() {
            return Err(Error::from_errno(-116));
        }
        let mut child = native_wiphy::Registered::child(phy)?;
        let lifecycle: Arc<dyn Lifecycle> = Arc::new(
            Owner {
                id: config.id,
                control,
            },
            GFP_KERNEL,
        )?;
        let endpoint = Endpoint::allocate(
            config.id.wire(),
            config.capacity,
            config.budget,
            tx,
            lifecycle,
        )?;
        let mut raw = core::ptr::null_mut();
        // SAFETY: original namespace, parent, name and callback owner live
        // through allocation. No callback can run before registration.
        kernel::error::to_result(unsafe {
            wireless_redox_native_netdev_alloc(
                net.raw().as_ptr(),
                child.parent().as_ptr(),
                config.name.as_char_ptr(),
                config.registration.address.as_ptr(),
                matches!(
                    config.registration.role,
                    Role::Station | Role::P2pClient | Role::Adhoc
                ),
                Arc::as_ptr(&endpoint).cast(),
                &Endpoint::<C>::CALLBACKS,
                &mut raw,
            )
        })?;
        let device = Device(NonNull::new(raw).ok_or(EIO)?);
        if let Err(error) = endpoint.attach(device) {
            // SAFETY: private unregistered allocation.
            unsafe { wireless_redox_native_netdev_free(raw) };
            return Err(error);
        }
        // SAFETY: original allocated netdev; the Arc remains live even if
        // Linux calls the notifier before registration returns.
        let result = unsafe { wireless_redox_native_netdev_register(raw) };
        if let Err(error) = kernel::error::to_result(result) {
            endpoint.remove();
            // SAFETY: registration failure has joined Linux callbacks.
            unsafe { wireless_redox_native_netdev_free(raw) };
            return Err(error);
        }
        let Some(ifindex) = u32::try_from(result).ok().and_then(NonZeroU32::new) else {
            endpoint.remove();
            // SAFETY: successful registration, invalid returned index.
            unsafe { wireless_redox_native_netdev_unregister(raw) };
            return Err(EIO);
        };
        // SAFETY: this exact netdev remains registered until the child guard is unlinked.
        if let Err(error) = unsafe { child.link(device.0) } {
            endpoint.remove();
            // SAFETY: successful actual registration, still hidden from the inventory.
            unsafe { wireless_redox_native_netdev_unregister(raw) };
            return Err(error);
        }
        Ok(Self {
            endpoint,
            device,
            id: config.id,
            namespace: net.id(),
            ifindex,
            registration: config.registration,
            _notifier: notifier,
            child,
        })
    }

    /// Bind the actual original index and publish the inventory while
    /// holding its serialization. Only then open the endpoint's admin
    /// gate. No RTNL or sleepable endpoint mutex is acquired here.
    /// On failure the caller retains this owner, unregisters outside the
    /// common lock, then cancels the exact hidden reservation.
    pub(crate) fn publish<P: ProfileSource>(
        &self,
        registry: &mut Registry<'_, P>,
    ) -> dispatch::Result<()> {
        if registry.reserved_interface(self.namespace, self.id)? != self.registration {
            return Err(dispatch::Error::STALE);
        }
        registry.bind_ifindex(self.namespace, self.id, self.ifindex)?;
        registry.publish_interface(self.id)?;
        self.endpoint.publish();
        Ok(())
    }

    pub(crate) const fn id(&self) -> InterfaceId {
        self.id
    }

    pub(crate) const fn namespace(&self) -> Namespace {
        self.namespace
    }

    pub(crate) const fn ifindex(&self) -> NonZeroU32 {
        self.ifindex
    }

    pub(crate) fn name(&self) -> [u8; 16] {
        self.endpoint.name()
    }

    pub(crate) fn endpoint(&self) -> Arc<Endpoint<C>> {
        self.endpoint.clone()
    }
}

impl<C: Transmit> Drop for Registered<C> {
    fn drop(&mut self) {
        self.endpoint.remove();
        self.child.unlink();
        // SAFETY: no host RX/TX admission or worker remains. The callback
        // Arc is retained through actual Linux unregister, including ndo_stop.
        unsafe { wireless_redox_native_netdev_unregister(self.device.0.as_ptr()) };
    }
}

/// Actual netdev administrative callbacks projected into the original
/// composite Core. No callback takes the Port or waits for physical work.
/// The device callback schedules its original role-specific work after
/// updating these owners.
pub(crate) struct Admin<I, F, G> {
    pub(crate) core: Core<I, F, G>,
    pub(crate) up: fn(&mut F, &mut Registry<'_, I>, InterfaceId) -> dispatch::Result<()>,
    pub(crate) down: fn(&mut F, &mut Registry<'_, I>, InterfaceId) -> dispatch::Result<()>,
    pub(crate) drained: fn(&mut F, &mut Registry<'_, I>, InterfaceId) -> dispatch::Result<()>,
    pub(crate) renamed:
        fn(&mut F, &mut Registry<'_, I>, InterfaceId, [u8; 16]) -> dispatch::Result<()>,
    pub(crate) wake: fn(&Core<I, F, G>, WiphyId),
}

impl<I, F, G> Control for Admin<I, F, G>
where
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
{
    fn up(&self, id: InterfaceId) -> Result {
        self.core
            .admit(id.wiphy(), |frontend, registry| {
                (self.up)(frontend, registry, id)
            })
            .and_then(core::convert::identity)
            .map_err(|error| Error::from_errno(error.linux()))
    }

    fn down(&self, id: InterfaceId) {
        let result = self
            .core
            .terminal(id.wiphy(), |frontend, registry| {
                (self.down)(frontend, registry, id)
            })
            .and_then(core::convert::identity);
        if result.is_err() {
            pr_err!("wireless-redox native netdev admin close failed\n");
        }
        (self.wake)(&self.core, id.wiphy());
    }

    fn host_drained(&self, id: InterfaceId) {
        let result = self
            .core
            .terminal(id.wiphy(), |frontend, registry| {
                (self.drained)(frontend, registry, id)
            })
            .and_then(core::convert::identity);
        if result.is_err() {
            pr_err!("wireless-redox native netdev host drain join failed\n");
        }
        (self.wake)(&self.core, id.wiphy());
    }

    fn renamed(&self, id: InterfaceId, name: [u8; 16]) {
        let _ = self.core.terminal(id.wiphy(), |frontend, registry| {
            (self.renamed)(frontend, registry, id, name)
        });
    }
}
