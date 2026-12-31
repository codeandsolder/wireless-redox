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
    #[cfg(wireless_redox_powered_diagnostic)]
    stops: Option<KBox<super::wave7_pre_off::PoweredStops>>,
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
            #[cfg(wireless_redox_powered_diagnostic)]
            stops: None,
        })
    }
}

impl Platform for ColdBoot {
    const POWERED_DIAGNOSTIC: bool = cfg!(wireless_redox_powered_diagnostic);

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

    #[cfg(not(wireless_redox_powered_diagnostic))]
    fn diagnose_powered_group<P: htc::Protocol>(
        _: &Inventory,
        _: [Option<PoweredMember<'_, Self, P>>; MAX_DEVICES],
    ) -> Result {
        Err(ENOTSUPP)
    }

    #[cfg(wireless_redox_powered_diagnostic)]
    #[inline(never)]
    fn diagnose_powered_group<P: htc::Protocol>(
        inventory: &Inventory,
        members: [Option<PoweredMember<'_, Self, P>>; MAX_DEVICES],
    ) -> Result {
        use super::wave7_pre_off::{Pair, PoweredStops};
        use wireless_ath12k::ce_hw::Chip;

        let mut members = members.into_iter().flatten();
        let (first, left) = members.next().ok_or(EINVAL)?.split()?;
        let (second, right) = members.next().ok_or(EINVAL)?.split()?;
        if members.next().is_some() || first.stops.is_some() || second.stops.is_some() {
            return Err(EINVAL);
        }
        let owner = if left.resources.chip() == Chip::Ipq5332 {
            first
        } else {
            second
        };
        let pair = Pair::new(inventory, [left, right])?;
        // Retain exactly one cursor inside the original physical backend.
        // On any failure, neither the original source plans nor the cache
        // recovery cursor may be replaced or dropped.
        owner.stops = Some(PoweredStops::new(&pair)?);
        let receipts = owner.stops.as_mut().ok_or(EINVAL)?.probe_reo(&pair)?;
        // The kernel ring buffer limits each raw record to 1024 bytes.
        // Preserve the full original receipts in physical member order,
        // never a single oversized Debug array or a synthesized summary.
        for (slot, receipt) in receipts.iter().enumerate() {
            pr_info!(
                "Wave7 powered REO member restored: slot={} receipt={:?}\n",
                slot,
                receipt
            );
        }
        #[cfg(wireless_redox_powered_pas_trial)]
        {
            owner
                .stops
                .as_mut()
                .ok_or(EINVAL)?
                .complete_local_stop(&pair)?;
            pr_info!("Wave7 paired local stop complete before retained PAS trial\n");
        }
        #[cfg(all(
            wireless_redox_powered_idle_trial,
            not(wireless_redox_powered_pas_trial)
        ))]
        {
            use wireless_ath12k::dp_hw::idle_trial::Outcome;
            pr_info!(
                "Wave7 powered ordinary idle diagnostic selected after paired REO restoration\n"
            );
            match owner.stops.as_mut().ok_or(EINVAL)?.probe_idle(&pair)? {
                Outcome::Indicated | Outcome::NotIndicated => (),
                Outcome::Failed => return Err(EIO),
            }
        }
        Ok(())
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
