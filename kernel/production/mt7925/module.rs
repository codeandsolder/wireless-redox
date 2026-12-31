// SPDX-License-Identifier: GPL-2.0-only
//! Native MT7925 production PCI module. No diagnostic frontend or legacy
//! cfg80211/mac80211 driver is linked into this module.

// Kernel in-place initialization expands recursively over the original owner fields.
#![recursion_limit = "256"]

use kernel::prelude::*;

module! {
    type: Module,
    name: "wireless_mt7925_native",
    authors: ["wireless-redox contributors"],
    description: "Native Rust MT7925 PCI wireless driver",
    license: "GPL",
}

// The same native implementation is compiled with the target kernel ABI.
// Feature owners not yet reachable from the qualified boot configuration
// remain in the graph for subsequent frontend integration.
#[allow(
    dead_code,
    reason = "native graph also contains independently staged frontend operations"
)]
#[path = "../../adapter/crypto.rs"]
mod crypto;
#[allow(
    dead_code,
    reason = "shared family registration used by production module composition"
)]
#[path = "../../adapter/family.rs"]
mod family;
#[allow(
    dead_code,
    reason = "native graph also contains independently staged frontend operations"
)]
#[path = "../../adapter/firmware_blob.rs"]
mod firmware_blob;
#[allow(
    dead_code,
    reason = "native graph also contains independently staged frontend operations"
)]
#[path = "../../adapter/genl.rs"]
mod genl;
#[allow(
    dead_code,
    reason = "native graph also contains independently staged frontend operations"
)]
#[path = "../../adapter/host_skb.rs"]
mod host_skb;
#[allow(
    dead_code,
    reason = "native graph also contains independently staged frontend operations"
)]
#[path = "../../adapter/irq_lock.rs"]
mod irq_lock;
#[allow(
    dead_code,
    reason = "native graph also contains independently staged frontend operations"
)]
#[path = "../../adapter/mmio_region.rs"]
mod mmio_region;
#[allow(
    dead_code,
    reason = "native graph also contains independently staged frontend operations"
)]
#[path = "../../adapter/mt7925.rs"]
mod mt7925;
#[allow(
    dead_code,
    reason = "native graph also contains independently staged frontend operations"
)]
#[path = "../../adapter/mt7925_association.rs"]
mod mt7925_association;
#[allow(
    dead_code,
    reason = "native graph also contains independently staged frontend operations"
)]
#[path = "../../adapter/mt7925_cqm.rs"]
mod mt7925_cqm;
#[allow(
    dead_code,
    reason = "native graph also contains independently staged frontend operations"
)]
#[path = "../../adapter/mt7925_device.rs"]
mod mt7925_device;
#[allow(
    dead_code,
    reason = "native graph also contains independently staged frontend operations"
)]
#[path = "../../adapter/mt7925_driver.rs"]
mod mt7925_driver;
#[allow(
    dead_code,
    reason = "native graph also contains independently staged frontend operations"
)]
#[path = "../../adapter/mt7925_inbox.rs"]
mod mt7925_inbox;
#[allow(
    dead_code,
    reason = "native graph also contains independently staged frontend operations"
)]
#[path = "../../adapter/mt7925_interface.rs"]
mod mt7925_interface;
#[allow(
    dead_code,
    reason = "native graph also contains independently staged frontend operations"
)]
#[path = "../../adapter/mt7925_irq.rs"]
mod mt7925_irq;
#[allow(
    dead_code,
    reason = "native graph also contains independently staged frontend operations"
)]
#[path = "../../adapter/mt7925_mac.rs"]
mod mt7925_mac;
#[allow(
    dead_code,
    reason = "native graph also contains independently staged frontend operations"
)]
#[path = "../../adapter/mt7925_netdev.rs"]
mod mt7925_netdev;
#[allow(
    dead_code,
    reason = "native graph also contains independently staged frontend operations"
)]
#[path = "../../adapter/mt7925_offchannel.rs"]
mod mt7925_offchannel;
#[allow(
    dead_code,
    reason = "native graph also contains independently staged frontend operations"
)]
#[path = "../../adapter/mt7925_pci.rs"]
mod mt7925_pci;
#[allow(
    dead_code,
    reason = "native graph also contains independently staged frontend operations"
)]
#[allow(
    unused_imports,
    reason = "lifecycle reexports used by independently staged frontend owners"
)]
#[path = "../../adapter/mt7925_production.rs"]
mod mt7925_production;
#[allow(
    dead_code,
    reason = "management service is staged until operational admission is qualified"
)]
#[path = "../../adapter/mt7925_runtime_control.rs"]
mod mt7925_runtime_control;
#[allow(
    dead_code,
    reason = "native graph also contains independently staged frontend operations"
)]
#[path = "../../adapter/mt7925_regulatory.rs"]
mod mt7925_regulatory;
#[allow(
    dead_code,
    reason = "native graph also contains independently staged frontend operations"
)]
#[path = "../../adapter/mt7925_rx.rs"]
mod mt7925_rx;
#[allow(
    dead_code,
    reason = "native graph also contains independently staged frontend operations"
)]
#[path = "../../adapter/mt7925_scan.rs"]
mod mt7925_scan;
#[allow(
    dead_code,
    reason = "native graph also contains independently staged frontend operations"
)]
#[path = "../../adapter/mt7925_scan_worker.rs"]
mod mt7925_scan_worker;
#[allow(
    dead_code,
    reason = "native graph also contains independently staged frontend operations"
)]
#[path = "../../adapter/mt7925_service.rs"]
mod mt7925_service;
#[allow(
    dead_code,
    reason = "native graph also contains independently staged frontend operations"
)]
#[path = "../../adapter/mt7925_setup.rs"]
mod mt7925_setup;
#[allow(
    dead_code,
    reason = "native graph also contains independently staged frontend operations"
)]
#[path = "../../adapter/mt7925_station.rs"]
mod mt7925_station;
#[allow(
    dead_code,
    reason = "native graph also contains independently staged frontend operations"
)]
#[path = "../../adapter/mt7925_status.rs"]
mod mt7925_status;
#[allow(
    dead_code,
    reason = "native graph also contains independently staged frontend operations"
)]
#[path = "../../adapter/mt7925_tx.rs"]
mod mt7925_tx;
#[allow(
    dead_code,
    reason = "native graph also contains independently staged frontend operations"
)]
#[path = "../../adapter/mt7925_wiphy.rs"]
mod mt7925_wiphy;
#[allow(
    dead_code,
    reason = "native graph also contains independently staged frontend operations"
)]
#[path = "../../adapter/native_netdev.rs"]
mod native_netdev;
#[allow(
    dead_code,
    reason = "native graph also contains independently staged frontend operations"
)]
#[path = "../../adapter/native_station_tx.rs"]
mod native_station_tx;
#[allow(
    dead_code,
    reason = "native graph also contains independently staged frontend operations"
)]
#[path = "../../adapter/netdev.rs"]
mod netdev;
#[allow(
    dead_code,
    reason = "native graph also contains independently staged frontend operations"
)]
#[path = "../../adapter/production_core.rs"]
mod production_core;
#[allow(
    dead_code,
    reason = "native graph also contains independently staged frontend operations"
)]
#[path = "../../adapter/mt7925_production/interface.rs"]
mod production_interface;
#[allow(
    dead_code,
    reason = "native graph also contains independently staged frontend operations"
)]
#[path = "../../adapter/mt7925_production/owners.rs"]
mod production_owners;
#[allow(
    dead_code,
    reason = "native graph also contains independently staged frontend operations"
)]
#[path = "../../adapter/mt7925_production/rx.rs"]
mod production_rx;
#[allow(
    dead_code,
    reason = "native graph also contains independently staged frontend operations"
)]
#[path = "../../adapter/mt7925_production/station.rs"]
mod production_station;
#[allow(
    dead_code,
    reason = "native graph also contains independently staged frontend operations"
)]
#[path = "../../adapter/mt7925_production/status.rs"]
mod production_status;
#[allow(
    dead_code,
    reason = "native graph also contains independently staged frontend operations"
)]
#[path = "../../adapter/mt7925_production/wiphy.rs"]
mod production_wiphy;
#[allow(
    dead_code,
    reason = "native graph also contains independently staged frontend operations"
)]
#[path = "../../adapter/streaming.rs"]
mod streaming;
#[allow(
    dead_code,
    reason = "native graph also contains independently staged frontend operations"
)]
#[path = "../../adapter/wireless_core.rs"]
mod wireless_core;

#[path = "../../adapter/mt7925_module.rs"]
mod mt7925_module;
use mt7925_module::Module;

// Export only the captured board's chip ID. The actual probe also verifies
// the subsystem identity before claiming PCI resources.
const MT7925_IDS: kernel::device_id::IdArray<kernel::pci::DeviceId, (), 1> =
    kernel::device_id::IdArray::new([(
        kernel::pci::DeviceId::from_id(kernel::pci::Vendor::MEDIATEK, 0x7925),
        (),
    )]);
kernel::module_device_table!("pci", NATIVE_MT7925, MT7925_IDS);
