// SPDX-License-Identifier: GPL-2.0-only
//! Synthetic platform barrier for ownership tests.
use core::convert::Infallible;
use wireless_ath12k::{
    platform_lifecycle::{
        DevicesDrained, GroupDrained, Inventory, Ops, Quiesced, Recovery, Shutdown,
    },
    transport::BootIdentity,
};

#[derive(Debug)]
pub struct Mock;

impl Ops for Mock {
    type Error = Infallible;
    fn shutdown_group(
        &mut self,
        _: &wireless_ath12k::platform_lifecycle::Inventory,
        _: wireless_ath12k::platform_lifecycle::GroupShutdown,
    ) -> Result<(), Self::Error> {
        Ok(())
    }

    fn shutdown(&mut self, _: BootIdentity, _: Shutdown) -> Result<(), Self::Error> {
        Ok(())
    }

    fn drain(&mut self, _: BootIdentity, _: &Quiesced) -> Result<(), Self::Error> {
        Ok(())
    }

    fn join_producers(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }

    fn join_group_callbacks(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }

    fn drain_group(&mut self, _: &DevicesDrained<'_>) -> Result<(), Self::Error> {
        Ok(())
    }

    fn release(&mut self, _: BootIdentity, _: &GroupDrained<'_>) -> Result<(), Self::Error> {
        Ok(())
    }
}

pub fn fenced_inventory(inventory: &Inventory) -> Recovery {
    let mut recovery = Recovery::new(inventory);
    while recovery.quiesced().is_none() {
        match recovery.advance(&mut Mock) {
            Ok(_) => {}
            Err(failure) => match failure.reason {},
        }
    }
    recovery
}
