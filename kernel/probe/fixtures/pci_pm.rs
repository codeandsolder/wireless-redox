// SPDX-License-Identifier: GPL-2.0-only
//! Compile-only registration probe for the patched PCI PM API.
#![no_std]
use core::pin::Pin;
use kernel::{device::Core, device_id::IdArray, driver, pci, prelude::*};

/// Deliberately rejects all PCI probe attempts.
pub struct Probe;
const IDS: IdArray<pci::DeviceId, (), 1> =
    IdArray::new([(pci::DeviceId::from_id(pci::Vendor::MEDIATEK, 0x7925), ())]);

impl pci::Driver for Probe {
    type IdInfo = ();
    const ID_TABLE: pci::IdTable<Self::IdInfo> = &IDS;
    const SYSTEM_PM: bool = true;

    fn probe(_: &pci::Device<Core>, _: &()) -> Result<Pin<KBox<Self>>> {
        Err(ENODEV)
    }
    fn system_sleep(_: &pci::Device<Core>, _: Pin<&Self>, state: pci::SystemSleep) -> Result {
        match state {
            pci::SystemSleep::Suspend => Ok(()),
            pci::SystemSleep::Freeze => Err(EBUSY),
            pci::SystemSleep::Poweroff => Err(ENODEV),
        }
    }
    fn system_wake(_: &pci::Device<Core>, _: Pin<&Self>, state: pci::SystemWake) -> Result {
        match state {
            pci::SystemWake::Resume => Ok(()),
            pci::SystemWake::Thaw => Err(EBUSY),
            pci::SystemWake::Restore => Err(ENODEV),
        }
    }
}

/// Force generation of the original PCI registration and PM callback table.
#[no_mangle]
pub fn pm_probe_register(
    module: &'static kernel::ThisModule,
) -> Result<Pin<KBox<driver::Registration<pci::Adapter<Probe>>>>> {
    KBox::pin_init(
        driver::Registration::new(kernel::c_str!("pm_probe"), module),
        GFP_KERNEL,
    )
}
