// SPDX-License-Identifier: GPL-2.0-only
//! Real MTD/OF adapter qualification, never binds or transmits on a radio.

use kernel::prelude::*;

#[path = "../../adapter/wave7_dfs_identity.rs"]
mod identity;

module! {
    type: IdentityProbe,
    name: "wave7_identity_probe",
    authors: ["wireless-redox contributors"],
    description: "Read-only Wave7 factory identity qualification",
    license: "GPL",
}

struct IdentityProbe;

impl kernel::Module for IdentityProbe {
    fn init(_: &'static ThisModule) -> Result<Self> {
        let first = identity::FactoryIdentity::read()?;
        let second = identity::FactoryIdentity::read()?;
        if first != second {
            return Err(EIO);
        }
        // Diagnostic-only local output, used to compare against the original
        // factory backup. Do not copy real device addresses into the repo.
        pr_info!(
            "WAVE7 FACTORY IDENTITY PASS {:02x?} {:02x?}\n",
            first.ipq5332_key(),
            first.qcn6432_key()
        );
        Ok(Self)
    }
}
