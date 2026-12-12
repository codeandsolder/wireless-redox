// SPDX-License-Identifier: GPL-2.0-only
//! Retain the original native graph for an independently witnessed cold boot.
//! No operation in this backend can produce physical retirement evidence.

use kernel::prelude::*;
use wireless_ath12k::{
    platform_lifecycle::{GroupDrained, Inventory, MAX_DEVICES, Quiesced},
    transport::BootIdentity,
};

use super::{
    htc, platform_resources,
    recovery::{PhysicalMember, Platform, PoweredMember},
    wave7_native,
};

unsafe extern "C" {
    fn wireless_redox_coldboot_validate() -> c_int;
}

pub(crate) struct ColdBoot {
    boot: BootIdentity,
    _resources: platform_resources::Owner,
}

// SAFETY: only original device resources are retained. The diagnostic
// coordinator never enters physical recovery; every such operation also
// refuses independently. The kernel/image admission is separate from the
// external physical cold-reset witness.
unsafe impl wave7_native::Backend for ColdBoot {
    const COLD_BOOT_ONLY: bool = true;

    fn validate_module() -> Result {
        // SAFETY: reads only immutable kernel policy and the original DT.
        let result = unsafe { wireless_redox_coldboot_validate() };
        if result == 0 {
            Ok(())
        } else {
            Err(Error::from_errno(result))
        }
    }

    fn acquire(boot: BootIdentity, resources: &platform_resources::Owner) -> Result<Self> {
        if resources.boot() != boot {
            return Err(EINVAL);
        }
        Ok(Self {
            boot,
            _resources: resources.clone(),
        })
    }
}

impl Platform for ColdBoot {
    fn boot(&self) -> BootIdentity {
        self.boot
    }

    // No additional producers beyond the original HIF/WLFW/remoteproc
    // owners, which the common recovery graph closes, masks and joins.
    fn close(&mut self) -> Result {
        Ok(())
    }
    fn mask(&mut self) -> Result {
        Ok(())
    }
    fn join(&mut self) -> Result {
        Ok(())
    }

    fn halt_powered_group<P: htc::Protocol>(
        _: &Inventory,
        _: [Option<PoweredMember<'_, Self, P>>; MAX_DEVICES],
    ) -> Result {
        Err(ENOTSUPP)
    }

    fn fence_group<P: htc::Protocol>(
        _: &Inventory,
        _: [Option<PhysicalMember<'_, Self, P>>; MAX_DEVICES],
    ) -> Result {
        Err(ENOTSUPP)
    }

    fn drain(&mut self, _: &Quiesced) -> Result {
        Err(ENOTSUPP)
    }
    fn release(&mut self, _: &GroupDrained<'_>) -> Result {
        Err(ENOTSUPP)
    }
}
