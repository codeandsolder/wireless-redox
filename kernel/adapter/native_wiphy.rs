// SPDX-License-Identifier: GPL-2.0-only
//! Native Linux device-class projection of an original Rust wiphy identity.
//! No second wireless registry, no stock cfg80211 object, no C policy.

use core::ptr::NonNull;
use kernel::{bindings::net_device, prelude::*, sync::{Arc, Mutex}};
use wireless_cfg80211::inventory::{Name, Rename, WiphyId};

use super::genl::Net;

unsafe extern "C" {
    fn wireless_redox_native_wiphy_class_register() -> c_int;
    fn wireless_redox_native_wiphy_class_unregister();
    fn wireless_redox_native_wiphy_register(
        net: *mut c_void, parent: *mut c_void, index: u32,
        name: *const u8, address: *const u8, mask: *const u8,
        addresses: *const u8, count: usize, out: *mut *mut c_void,
    ) -> c_int;
    fn wireless_redox_native_wiphy_unregister(dev: *mut c_void);
    fn wireless_redox_native_wiphy_rename(
        dev: *mut c_void, old_name: *const u8, new_name: *const u8,
    ) -> c_int;
    fn wireless_redox_native_wiphy_link(phy: *mut c_void, dev: *mut net_device) -> c_int;
    fn wireless_redox_native_wiphy_unlink(dev: *mut net_device);
}

/// The single actual class owner, retained until the last PHY is detached.
pub(crate) struct Class;

impl Class {
    pub(crate) fn register() -> Result<Arc<Self>> {
        // SAFETY: Linux owns class registration serialization; registration
        // fails on an existing class, including the stock cfg80211 class.
        kernel::error::to_result(unsafe { wireless_redox_native_wiphy_class_register() })?;
        Arc::new(Self, GFP_KERNEL)
    }
}

impl Drop for Class {
    fn drop(&mut self) {
        // SAFETY: all original registered PHYs retain the class Arc until
        // their sysfs attributes and child links have been removed.
        unsafe { wireless_redox_native_wiphy_class_unregister() };
    }
}

/// Board-qualified permanent address, mask and optional original list.
/// The absence of a list projects the permanent address alone.
pub(crate) struct Addresses<'a> {
    pub permanent: [u8; 6],
    pub mask: [u8; 6],
    pub list: &'a [[u8; 6]],
}

impl Addresses<'_> {
    fn valid(&self) -> bool {
        let unicast = |addr: &[u8; 6]| addr[0] & 1 == 0 && *addr != [0; 6];
        unicast(&self.permanent)
            && self.list.first().is_none_or(|a| *a == self.permanent)
            && self.list.iter().enumerate().all(|(i, a)| unicast(a) && !self.list[..i].contains(a))
    }
}

struct State {
    device: Option<NonNull<c_void>>,
    links: usize,
}

// SAFETY: access to the actual registered device is serialized by the
// projection mutex; unregister consumes the pointer and joins sysfs access.
unsafe impl Send for State {}

/// Exact original physical device, not a name-based lookup. External
/// calls are sleepable and must execute outside Core, RTNL and HIF locks.
#[pin_data]
pub(crate) struct Registered {
    id: WiphyId,
    #[pin]
    state: Mutex<State>,
    _class: Arc<Class>,
}

impl Registered {
    /// The caller retains the actual live Linux parent through registration.
    /// The driver core retains its parent reference while the child is added.
    pub(crate) unsafe fn register(
        class: Arc<Class>, net: &Net, parent: NonNull<c_void>, id: WiphyId,
        name: Name, addresses: Addresses<'_>,
    ) -> Result<Arc<Self>> {
        if !addresses.valid() {
            return Err(EINVAL);
        }
        let owner = Arc::pin_init(
            pin_init!(Self {
                id,
                state <- kernel::new_mutex!(State { device: None, links: 0 }, "native-wiphy"),
                _class: class,
            }),
            GFP_KERNEL,
        )?;
        let mut raw = core::ptr::null_mut();
        // SAFETY: qualified parent/net/name and address data live through
        // the synchronous generic device registration. C copies the bytes.
        kernel::error::to_result(unsafe {
            wireless_redox_native_wiphy_register(
                net.raw().as_ptr(), parent.as_ptr(), id.index(), name.c_bytes().as_ptr(),
                addresses.permanent.as_ptr(), addresses.mask.as_ptr(), addresses.list.as_ptr().cast(),
                addresses.list.len(), &mut raw,
            )
        })?;
        owner.state.lock().device = Some(NonNull::new(raw).ok_or(EIO)?);
        Ok(owner)
    }

    pub(crate) const fn id(&self) -> WiphyId {
        self.id
    }

    pub(crate) fn rename(&self, ticket: Rename) -> Result {
        if self.id != ticket.id() { return Err(ESTALE); }
        let state = self.state.lock();
        let dev = state.device.ok_or(ENODEV)?;
        // SAFETY: exact device is retained and its rename/unregister/link
        // calls are serialized. Name bytes remain live through the call.
        kernel::error::to_result(unsafe {
            wireless_redox_native_wiphy_rename(dev.as_ptr(), ticket.original().c_bytes().as_ptr(),
                ticket.target().c_bytes().as_ptr())
        })
    }

    /// The registered netdev must remain live until the returned guard
    /// drops. The guard keeps the actual PHY/class alive until unlink.
    pub(crate) unsafe fn link(
        phy: Arc<Self>, dev: NonNull<net_device>,
    ) -> Result<Link> {
        {
            let mut state = phy.state.lock();
            let raw = state.device.ok_or(ENODEV)?;
            let count = state.links.checked_add(1).ok_or(EOVERFLOW)?;
            // SAFETY: both original devices live through link creation;
            // returned guard is dropped before netdev unregister.
            kernel::error::to_result(unsafe {
                wireless_redox_native_wiphy_link(raw.as_ptr(), dev.as_ptr())
            })?;
            state.links = count;
        }
        Ok(Link { phy, dev })
    }

    /// Retire the actual class device only after all endpoint links drain.
    /// Retained stale handles cannot recreate a device or attach new links.
    pub(crate) fn unregister(&self) -> Result {
        let mut state = self.state.lock();
        if state.links != 0 { return Err(EBUSY); }
        if let Some(dev) = state.device.take() {
            // SAFETY: original registration, no child links; no callback
            // enters Core, sysfs active reads join during device removal.
            unsafe { wireless_redox_native_wiphy_unregister(dev.as_ptr()) };
        }
        Ok(())
    }
}

impl Drop for Registered {
    fn drop(&mut self) {
        // Last Arc cannot be released while any Link owns it.
        if self.unregister().is_err() {
            pr_err!("wireless-redox: wiphy dropped with retained links\n");
        }
    }
}

/// Exact per-netdev phy80211 symlink lifetime.
pub(crate) struct Link {
    phy: Arc<Registered>,
    dev: NonNull<net_device>,
}

// SAFETY: the link is owned by the original netdev owner, which joins all
// callbacks and drops this guard before unregistering the actual netdev.
unsafe impl Send for Link {}

impl Drop for Link {
    fn drop(&mut self) {
        let mut state = self.phy.state.lock();
        // SAFETY: original registered netdev lives until after this guard.
        unsafe { wireless_redox_native_wiphy_unlink(self.dev.as_ptr()) };
        state.links -= 1;
    }
}
