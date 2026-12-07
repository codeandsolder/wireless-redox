// SPDX-License-Identifier: GPL-2.0-only
//! Isolated test of the actual production registration (no physical radio).
use core::num::{NonZeroU32, NonZeroU64};
use kernel::prelude::*;
use wireless_cfg80211::{
    dispatch::{Policy, replies},
    inventory::WiphyId,
    nl80211::Multicast,
    runtime::production::{EventPhase, Frontend},
};

#[path = "production_core_test_frontend.rs"]
mod frontend;
#[allow(
    dead_code,
    reason = "production transport includes driver-facing entry points"
)]
#[path = "../adapter/genl.rs"]
mod genl;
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

impl production_core::Execute for frontend::Work {
    type Completion = frontend::Completion;
    fn execute(self, _: genl::Publisher) -> Self::Completion {
        self.run()
    }
}
type Registration =
    production_core::Registration<frontend::Profile, frontend::Device, frontend::Device>;
module! {
    type: ProductionTest,
    name: "wireless_production_test",
    authors: ["wireless-redox contributors"],
    description: "Isolated production nl80211 registration and endpoint lifecycle test",
    license: "GPL",
}
unsafe extern "C" {
    fn wireless_redox_test_publication_delay();
}

struct ProductionTest {
    registration: Registration,
    _parent: physical_parent::Parent,
    id: WiphyId,
}
impl kernel::Module for ProductionTest {
    fn init(_: &'static ThisModule) -> Result<Self> {
        let mut global = frontend::Device::new(NonZeroU64::MIN);
        global.set_domain(*b"00", replies::RegScope::Global { cell_hint: false });
        let registration = Registration::register(
            global,
            production_core::Capacities {
                inventory: (4, 16, 0),
                devices: 4,
                work: 8,
                reply_bytes: 4096,
            },
        )?;
        let parent = physical_parent::Parent::register()?;
        let core = registration.core();
        let radio = NonZeroU64::new(2).ok_or(EINVAL)?;
        let net = genl::Net::initial()?;
        let secondary = radio.saturating_add(100);
        let id = core
            .reserve(
                &net,
                frontend::Profile(radio, Some(secondary)),
                frontend::Device::new(radio).with_secondary(secondary),
            )
            .map_err(|(e, _, _)| Error::from_errno(e.linux()))?;
        // SAFETY: test parent is retained by the module through child retirement.
        if let Err(e) = unsafe {
            core.attach_wiphy(
                id,
                &net,
                parent.raw(),
                Some(b"redox-prod0"),
                production_core::native_wiphy::Addresses {
                    permanent: [2, 0, 0, 0, 0, 1],
                    mask: [0; 6],
                    list: &[],
                },
            )
        } {
            let _ = core.cancel(id);
            return Err(Error::from_errno(e.linux()));
        }
        // SAFETY: test-only bounded sleep in process context, no core lock.
        // The guest requests a wider attach/commit scheduling interval.
        unsafe { wireless_redox_test_publication_delay() };
        if let Err(e) = core.publish(id) {
            let _ = core.cancel(id);
            return Err(Error::from_errno(e.linux()));
        }
        let test = Self {
            registration,
            id,
            _parent: parent,
        };
        // A private physical projection that is cancelled must not emit
        // either add or remove hotplug events. It must not be discoverable.
        let cancelled_radio = NonZeroU64::new(3).ok_or(EINVAL)?;
        let cancelled = core
            .reserve(
                &net,
                frontend::Profile(cancelled_radio, None),
                frontend::Device::new(cancelled_radio),
            )
            .map_err(|(e, _, _)| Error::from_errno(e.linux()))?;
        // SAFETY: same retained test parent; this owner never publishes.
        let attached = unsafe {
            core.attach_wiphy(
                cancelled,
                &net,
                test._parent.raw(),
                Some(b"redox-unpublished"),
                production_core::native_wiphy::Addresses {
                    permanent: [2, 0, 0, 0, 0, 1],
                    mask: [0; 6],
                    list: &[],
                },
            )
        };
        if let Err(e) = attached {
            let _ = core.cancel(cancelled);
            return Err(Error::from_errno(e.linux()));
        }
        core.cancel(cancelled)
            .map_err(|e| Error::from_errno(e.linux()))?;
        // Guest loopback is an explicitly simulated interface view, not a
        // physical wireless device or native netdev registration.
        core.live(id, |frontend, reg| {
            frontend.set_domain(
                *b"PL",
                replies::RegScope::Private(replies::RegDevice {
                    wiphy: id,
                    self_managed: true,
                }),
            );
            reg.discovery_changed();
            frontend.install_station(reg, id, net.id(), Some(NonZeroU32::MIN))
        })
        .map_err(|e| Error::from_errno(e.linux()))?
        .map_err(|e| Error::from_errno(e.linux()))?;
        // Exercise the actual production notification path. With no multicast
        // subscribers, Linux still reports successful owner retirement.
        let delivered = core
            .notify(
                id,
                EventPhase::Live,
                test.registration.publisher(),
                Some(&net),
                |frontend, reg, out| {
                    let report = <frontend::Device as Frontend<
                        frontend::Profile,
                        genl::RequestBuffer,
                    >>::wiphy_report(frontend);
                    let [a, b, c, d, _, _, _, _] = reg.discovery_revision().to_le_bytes();
                    let length = replies::Wiphy {
                        id,
                        name: reg.wiphy_name(id)?.bytes(),
                        generation: u32::from_le_bytes([a, b, c, d]),
                        profile: reg.profile(net.id(), id)?,
                        limits: frontend.limits(id),
                        bands: report.bands,
                    }
                    .encode(None, frontend, out)?;
                    Ok((
                        replies::Event {
                            length,
                            destination: replies::Destination::Multicast(
                                net.id(),
                                Multicast::Config,
                            ),
                        },
                        (),
                    ))
                },
                |_, _, (), delivered| delivered,
            )
            .map_err(|e| Error::from_errno(e.error.linux()))?;
        delivered.map_err(|e| Error::from_errno(e.linux()))?;
        pr_info!("wireless-redox production test registered and notified\n");
        Ok(test)
    }
}
impl Drop for ProductionTest {
    fn drop(&mut self) {
        let core = self.registration.core();
        core.close_registration();
        if core
            .close(self.id)
            .and_then(|()| core.retire(self.id))
            .is_err()
            || !core.empty()
        {
            pr_err!("wireless-redox production test failed to drain\n");
        } else {
            pr_info!("wireless-redox production test drained\n");
        }
    }
}
