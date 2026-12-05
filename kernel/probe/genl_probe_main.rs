// SPDX-License-Identifier: GPL-2.0-only
//! Isolated generic-netlink qualification module. Never load alongside
//! Linux cfg80211 or a production wireless-redox registration.
use kernel::{
    alloc::{KBox, flags::GFP_KERNEL},
    prelude::*,
};

#[path = "genl_probe_fixture.rs"]
mod fixture;
#[path = "../adapter/genl.rs"]
mod genl;
#[allow(
    dead_code,
    reason = "compile-only native runtime allocation qualification"
)]
#[path = "../adapter/wireless_core.rs"]
mod wireless_core;

module! {
    type: GenlProbe,
    name: "wireless_genl_probe",
    authors: ["wireless-redox contributors"],
    description: "Isolated native nl80211 transport qualification fixture",
    license: "GPL",
}

struct GenlProbe {
    _registration: genl::Registered<fixture::Fixture>,
}

impl kernel::Module for GenlProbe {
    fn init(_module: &'static ThisModule) -> Result<Self> {
        let registration =
            genl::Registered::register(KBox::new(fixture::Fixture::new()?, GFP_KERNEL)?)?;
        // Instantiate both composition entry points without publishing any
        // hardware device. The separate fixture owns only diagnostic inventory.
        let _ = registration.handler();
        let _ = registration.publisher();
        pr_info!("wireless-redox isolated nl80211 fixture registered\n");
        Ok(Self {
            _registration: registration,
        })
    }
}
