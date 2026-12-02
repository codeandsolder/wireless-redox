// SPDX-License-Identifier: GPL-2.0-only
//! Physical inventory fixture for native RX routing tests.
use wireless_ath12k::{
    cookie::ConversionPage,
    platform_lifecycle::{Inventory, MAX_DEVICES},
    rx_route::{Device, Error},
};

pub fn inventory<P: AsRef<[ConversionPage]>>(devices: &[Device<P>]) -> Result<Inventory, Error> {
    let mut boots = [None; MAX_DEVICES];
    for device in devices {
        let slot = boots
            .get_mut(usize::from(device.id))
            .ok_or(Error::InvalidDevice)?;
        if slot.is_some() {
            return Err(Error::DuplicateDevice);
        }
        *slot = Some(device.directory.boot());
    }
    Inventory::new(&boots).map_err(|_| Error::InventoryMismatch)
}
