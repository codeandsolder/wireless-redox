// SPDX-License-Identifier: GPL-2.0-only
//! Isolated test of the actual production registration (no physical radio).
use core::num::NonZeroU64;
use kernel::prelude::*;
use wireless_cfg80211::inventory::WiphyId;

#[path = "production_core_test_frontend.rs"]
mod frontend;
#[allow(
    dead_code,
    reason = "production transport includes driver-facing entry points"
)]
#[path = "../adapter/genl.rs"]
mod genl;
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
struct ProductionTest {
    registration: Registration,
    id: WiphyId,
}
impl kernel::Module for ProductionTest {
    fn init(_: &'static ThisModule) -> Result<Self> {
        let registration = Registration::register(
            frontend::Device::new(NonZeroU64::MIN, b"global"),
            production_core::Capacities {
                inventory: (4, 16, 0),
                devices: 4,
                work: 8,
                reply_bytes: 4096,
            },
        )?;
        let core = registration.core();
        let radio = NonZeroU64::new(2).ok_or(EINVAL)?;
        let id = core
            .reserve(
                &genl::Net::initial()?,
                frontend::Profile(radio),
                frontend::Device::new(radio, b"redox-prod0"),
            )
            .map_err(|(e, _, _)| Error::from_errno(e.linux()))?;
        if let Err(e) = core.publish(id) {
            let _ = core.cancel(id);
            return Err(Error::from_errno(e.linux()));
        }
        pr_info!("wireless-redox production test registered\n");
        Ok(Self { registration, id })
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
