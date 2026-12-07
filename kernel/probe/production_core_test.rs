// SPDX-License-Identifier: GPL-2.0-only
//! Isolated test of the actual production registration (no physical radio).
use core::num::{NonZeroU32, NonZeroU64};
use kernel::prelude::*;
use wireless_cfg80211::{
    dispatch::{Policy, replies},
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
    device:
        production_core::DeviceRegistration<frontend::Profile, frontend::Device, frontend::Device>,
}
impl kernel::Module for ProductionTest {
    fn init(_: &'static ThisModule) -> Result<Self> {
        let registration = register_family()?;
        let parent = physical_parent::Parent::register()?;
        let core = registration.core();
        let radio = NonZeroU64::new(2).ok_or(EINVAL)?;
        let net = genl::Net::initial()?;
        let device = register_device(&core, &net, &parent, radio)?;
        let id = device.id();
        let test = Self {
            registration,
            device,
            _parent: parent,
        };
        private_transaction(&core, &net, &test._parent)?;
        install_and_notify(&core, id, &net, test.registration.publisher())?;
        pr_info!("wireless-redox production test registered and notified\n");
        Ok(test)
    }
}
impl Drop for ProductionTest {
    fn drop(&mut self) {
        let core = self.registration.core();
        core.close_registration();
        if self.device.close().is_err()
            || self.device.join_commands().is_err()
            // SAFETY: the isolated simulated device has no physical producers.
            || unsafe { self.device.finish() }.is_err()
            || !core.empty()
        {
            pr_err!("wireless-redox production test failed to drain\n");
        } else {
            pr_info!("wireless-redox production test drained\n");
        }
    }
}

#[inline(never)]
fn register_family() -> Result<Registration> {
    let mut global = frontend::Device::new(NonZeroU64::MIN);
    global.set_domain(*b"00", replies::RegScope::Global { cell_hint: false });
    Registration::register(
        global,
        production_core::Capacities {
            inventory: (4, 16, 0),
            devices: 4,
            work: 8,
            reply_bytes: 4096,
        },
    )
}

#[inline(never)]
fn install_and_notify(
    core: &production_core::Core<frontend::Profile, frontend::Device, frontend::Device>,
    id: wireless_cfg80211::inventory::WiphyId,
    net: &genl::Net,
    publisher: genl::Publisher,
) -> Result {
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
        frontend.set_channel(replies::Frequency {
            khz: 2_412_000,
            power: 0,
            flags: replies::FrequencyFlags::DISABLED.union(replies::FrequencyFlags::NO_IR),
            psd_dbm_mhz: None,
            dfs_state: None,
            cac_ms: None,
        });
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
            publisher,
            Some(net),
            0,
            |frontend, reg, out| {
                let length = <frontend::Device as Frontend<
                    frontend::Profile,
                    genl::RequestBuffer,
                >>::with_wiphy_report(frontend, |report| {
                    let [a, b, c, d, _, _, _, _] = reg.discovery_revision().to_le_bytes();
                    replies::Wiphy {
                        id,
                        name: reg.wiphy_name(id)?.bytes(),
                        generation: u32::from_le_bytes([a, b, c, d]),
                        profile: reg.profile(net.id(), id)?,
                        limits: frontend.limits(id),
                        bands: report.bands,
                    }
                    .encode(None, frontend, out)
                })?;
                Ok((
                    replies::Event {
                        length,
                        destination: replies::Destination::Multicast(net.id(), Multicast::Config),
                    },
                    (),
                ))
            },
            |_, _, (), delivered| delivered,
        )
        .map_err(|e| Error::from_errno(e.error.linux()))?;
    delivered.map_err(|e| Error::from_errno(e.linux()))?;
    Ok(())
}

#[inline(never)]
fn register_device(
    core: &production_core::Core<frontend::Profile, frontend::Device, frontend::Device>,
    net: &genl::Net,
    parent: &physical_parent::Parent,
    radio: NonZeroU64,
) -> Result<
    production_core::DeviceRegistration<frontend::Profile, frontend::Device, frontend::Device>,
> {
    let mut device = production_core::DeviceRegistration::reserve(
        core,
        net,
        frontend::Profile(radio, Some(radio.saturating_add(100))),
        frontend::Device::new(radio).with_secondary(radio.saturating_add(100)),
    )
    .map_err(|(e, _, _)| Error::from_errno(e.linux()))?;
    // SAFETY: test parent is retained by the module through child retirement.
    let projected = unsafe {
        device.attach(
            net,
            parent.raw(),
            Some(b"redox-prod0"),
            production_core::native_wiphy::Addresses {
                permanent: [2, 0, 0, 0, 0, 1],
                mask: [0; 6],
                list: &[],
            },
        )
    };
    if let Err(e) = projected.and_then(|()| {
        // SAFETY: bounded test-only process-context delay; no core lock.
        unsafe { wireless_redox_test_publication_delay() };
        device.publish()
    }) {
        device.close().map_err(|e| Error::from_errno(e.linux()))?;
        // SAFETY: private test frontend has no physical producers.
        unsafe { device.finish() }.map_err(|e| Error::from_errno(e.linux()))?;
        return Err(Error::from_errno(e.linux()));
    }
    Ok(device)
}

#[inline(never)]
fn private_transaction(
    core: &production_core::Core<frontend::Profile, frontend::Device, frontend::Device>,
    net: &genl::Net,
    parent: &physical_parent::Parent,
) -> Result {
    use wireless_cfg80211::dispatch::Error as Dispatch;
    for project in [false, true] {
        let radio = NonZeroU64::MIN.saturating_add(2);
        let mut device = production_core::DeviceRegistration::reserve(
            core,
            net,
            frontend::Profile(radio, None),
            frontend::Device::new(radio),
        )
        .map_err(|(e, _, _)| Error::from_errno(e.linux()))?;
        if device.publish() != Err(Dispatch::BUSY) {
            return Err(EIO);
        }
        device
            .preparing(|_| ())
            .map_err(|e| Error::from_errno(e.linux()))?;
        if project {
            // SAFETY: test parent remains held through original removal.
            unsafe {
                device.attach(
                    net,
                    parent.raw(),
                    Some(b"redox-unpublished"),
                    production_core::native_wiphy::Addresses {
                        permanent: [2, 0, 0, 0, 0, 2],
                        mask: [0; 6],
                        list: &[],
                    },
                )
            }
            .map_err(|e| Error::from_errno(e.linux()))?;
            if core.wiphy(device.id()).is_ok() {
                return Err(EIO);
            }
        }
        device.close().map_err(|e| Error::from_errno(e.linux()))?;
        if device.publish() != Err(Dispatch::BUSY) {
            return Err(EIO);
        }
        // SAFETY: this test owner never had any physical producer.
        if unsafe { device.finish() }
            .map_err(|e| Error::from_errno(e.linux()))?
            .is_none()
        {
            return Err(EIO);
        }
        // SAFETY: the same private owner is already retired.
        if unsafe { device.finish() }
            .map_err(|e| Error::from_errno(e.linux()))?
            .is_some()
        {
            return Err(EIO);
        }
    }
    Ok(())
}
