// SPDX-License-Identifier: GPL-2.0-only
//! Isolated production nl80211 and actual native Ethernet netdev lifecycle.
//! No RF, scan, connection, data authorization or physical device is faked.

use core::num::NonZeroU64;
use kernel::prelude::*;

#[allow(
    dead_code,
    reason = "shared family registration used by production module composition"
)]
#[path = "../adapter/family.rs"]
mod family;
#[path = "native_netdev_test_frontend.rs"]
mod frontend;
#[allow(
    dead_code,
    reason = "production transport includes driver-facing entry points"
)]
#[path = "../adapter/genl.rs"]
mod genl;
#[allow(
    dead_code,
    reason = "production skb includes driver-facing entry points"
)]
#[path = "../adapter/host_skb.rs"]
mod host_skb;
#[path = "../adapter/irq_lock.rs"]
mod irq_lock;
#[allow(
    dead_code,
    reason = "production endpoint includes driver-facing registration entry points"
)]
#[path = "../adapter/native_netdev.rs"]
mod native_netdev;
#[allow(
    dead_code,
    reason = "production endpoint includes driver-facing packet entry points"
)]
#[path = "../adapter/netdev.rs"]
mod netdev;
#[path = "native_wiphy_test_frontend.rs"]
mod physical_parent;
#[allow(
    dead_code,
    reason = "production core includes driver-facing entry points"
)]
#[path = "../adapter/production_core.rs"]
mod production_core;
#[allow(
    dead_code,
    reason = "production allocator includes driver-facing entry points"
)]
#[path = "../adapter/wireless_core.rs"]
mod wireless_core;

type Registration = family::Registration<
    frontend::Profile,
    frontend::Device,
    wireless_cfg80211::runtime::production::NoGlobal,
>;

impl production_core::Execute for frontend::Work {
    type Completion = frontend::Completion;

    fn execute(self, publisher: genl::Publisher) -> Self::Completion {
        self.run(publisher)
    }
}

module! {
    type: NativeNetdevTest,
    name: "wireless_native_netdev_test",
    authors: ["wireless-redox contributors"],
    description: "Isolated production nl80211 and actual Ethernet netdev lifecycle test",
    license: "GPL",
}

unsafe extern "C" {
    fn wireless_redox_test_rx_payload() -> c_int;
    fn wireless_redox_test_rx_accounting() -> c_int;
}

struct NativeNetdevTest {
    registration: Registration,
    _parent: physical_parent::Parent,
    id: wireless_cfg80211::inventory::WiphyId,
    sibling: Option<wireless_cfg80211::inventory::WiphyId>,
}

impl kernel::Module for NativeNetdevTest {
    fn init(_: &'static ThisModule) -> Result<Self> {
        // SAFETY: the isolated kernel test creates and releases its own skbs.
        kernel::error::to_result(unsafe { wireless_redox_test_rx_payload() })?;
        // SAFETY: the test owns its unregistered netdev and per-CPU stats.
        kernel::error::to_result(unsafe { wireless_redox_test_rx_accounting() })?;
        let registration = Registration::register(
            wireless_cfg80211::runtime::production::NoGlobal,
            production_core::Capacities {
                inventory: (2, 8, 0),
                devices: 2,
                work: 8,
                reply_bytes: 4096,
            },
        )?;
        let parent = physical_parent::Parent::register()?;
        let handles = registration.handles();
        let core = handles.core;
        let notifier = handles.notifier;
        let radio = NonZeroU64::new(2).ok_or(EINVAL)?;
        let net = genl::Net::initial()?;
        let id = core
            .reserve(
                &net,
                frontend::Profile(radio),
                frontend::Device::new(radio, notifier.clone())?,
            )
            .map_err(|(e, _, _)| Error::from_errno(e.linux()))?;
        if let Err(e) = core.preparing(id, |frontend| frontend.set_core(core.clone())) {
            let _ = core.close(id).and_then(|()| core.cancel(id));
            return Err(Error::from_errno(e.linux()));
        }
        // SAFETY: test parent is retained by the module through child retirement.
        if let Err(e) = unsafe {
            core.attach_wiphy(
                id,
                &net,
                parent.raw(),
                Some(b"redox-native0"),
                production_core::native_wiphy::Addresses {
                    permanent: [2, 0, 0, 0, 0, 1],
                    mask: [0, 0, 0, 0, 0, 15],
                    list: &[[2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2]],
                },
            )
        } {
            let _ = core.close(id).and_then(|()| core.cancel(id));
            return Err(Error::from_errno(e.linux()));
        }
        if let Err(e) = core.publish(id) {
            let _ = core.close(id).and_then(|()| core.cancel(id));
            return Err(Error::from_errno(e.linux()));
        }
        let mut test = Self {
            registration,
            id,
            _parent: parent,
            sibling: None,
        };
        let radio = NonZeroU64::new(3).ok_or(EINVAL)?;
        let sibling = core
            .reserve(
                &net,
                frontend::Profile(radio),
                frontend::Device::new(radio, notifier)?,
            )
            .map_err(|(e, _, _)| Error::from_errno(e.linux()))?;
        let prepared = (|| {
            core.preparing(sibling, |frontend| frontend.set_core(core.clone()))?;
            if core.publish(sibling).is_ok() {
                return Err(wireless_cfg80211::dispatch::Error::INVALID);
            }
            let addresses = || production_core::native_wiphy::Addresses {
                permanent: [2, 0, 0, 0, 1, 1],
                mask: [0; 6],
                list: &[],
            };
            // SAFETY: the module retains the original physical parent.
            if unsafe {
                core.attach_wiphy(
                    sibling,
                    &net,
                    test._parent.raw(),
                    Some(b"redox-native0"),
                    addresses(),
                )
            }
            .is_ok()
            {
                return Err(wireless_cfg80211::dispatch::Error::INVALID);
            }
            // SAFETY: same retained parent; distinct original radio identity.
            unsafe { core.attach_wiphy(sibling, &net, test._parent.raw(), None, addresses()) }?;
            core.publish(sibling)
        })();
        if let Err(e) = prepared {
            let _ = core.close(sibling).and_then(|()| core.cancel(sibling));
            return Err(Error::from_errno(e.linux()));
        }
        test.sibling = Some(sibling);
        pr_info!("wireless-redox native netdev test registered\n");
        Ok(test)
    }
}

impl Drop for NativeNetdevTest {
    fn drop(&mut self) {
        let handles = self.registration.handles();
        let core = handles.core;
        let mut drained = true;
        for id in [self.sibling, Some(self.id)].into_iter().flatten() {
            drained &= frontend::drain(&core, id, handles.publisher).is_ok();
            drained &= core.close(id).and_then(|()| core.retire(id)).is_ok();
        }
        core.close_registration();
        if drained && core.empty() {
            pr_info!("wireless-redox native netdev test drained\n");
        } else {
            pr_err!("wireless-redox native netdev test failed to retire\n");
        }
    }
}
