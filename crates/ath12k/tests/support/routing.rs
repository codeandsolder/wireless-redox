// SPDX-License-Identifier: GPL-2.0-only
//! Physical inventory fixture for native RX routing tests.
use wireless_ath12k::{
    cookie::{ConversionPage, Directory},
    platform_lifecycle::{Inventory, MAX_DEVICES},
    rx_route::{Device, Error, Group, LINKS, Link},
};

pub fn inventory<P: AsRef<[ConversionPage]>>(
    devices: &[Device<Directory<P>>],
) -> Result<Inventory, Error> {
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

/// Construct a test route from its device fixture without duplicating inventory setup.
pub fn group<P: AsRef<[ConversionPage]>, const N: usize>(
    devices: [Device<Directory<P>>; N],
    links: [Option<Link>; LINKS],
) -> Result<Group<Directory<P>>, Error> {
    Group::new(&inventory(&devices)?, devices, links)
}
