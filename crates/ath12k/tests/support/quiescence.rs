// SPDX-License-Identifier: GPL-2.0-only
//! Synthetic platform barrier for ownership tests.
use wireless_ath12k::{
    platform_lifecycle::{Error, Inventory, MAX_DEVICES, Recovery},
    transport::BootIdentity,
};
#[path = "quiescence_inventory.rs"]
mod quiescence_inventory;
pub use quiescence_inventory::Mock;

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
    Ok(quiescence_inventory::fenced_inventory(&inventory(boots)?))
}
