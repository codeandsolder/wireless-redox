// SPDX-License-Identifier: GPL-2.0-only
//! Synthetic platform barrier for ownership tests.
use core::convert::Infallible;
use wireless_ath12k::{
    platform_lifecycle::{
        DevicesDrained, Error, GroupDrained, Inventory, MAX_DEVICES, Ops, Quiesced, Recovery,
        Shutdown,
    },
    transport::BootIdentity,
};

#[derive(Debug)]
struct Mock;

impl Ops for Mock {
    type Error = Infallible;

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

pub fn fenced(boot: BootIdentity) -> Result<Recovery, Error> {
    fenced_group(&[boot])
}

pub fn inventory(boots: &[BootIdentity]) -> Result<Inventory, Error> {
    if boots.len() > MAX_DEVICES {
        return Err(Error::Inventory);
    }
    let mut slots = [None; MAX_DEVICES];
    for (slot, boot) in slots.iter_mut().zip(boots) {
        *slot = Some(*boot);
    }
    Inventory::new(&slots)
}

pub fn fenced_group(boots: &[BootIdentity]) -> Result<Recovery, Error> {
    let mut recovery = Recovery::new(&inventory(boots)?);
    while recovery.quiesced().is_none() {
        match recovery.advance(&mut Mock) {
            Ok(_) => {}
            Err(failure) => match failure.reason {},
        }
    }
    Ok(recovery)
}
