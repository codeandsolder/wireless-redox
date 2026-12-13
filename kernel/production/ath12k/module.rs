// SPDX-License-Identifier: GPL-2.0-only
//! Native Wave7 adapter graph. Concrete module entry follows physical-fence integration.

#[cfg(not(wireless_redox_cold_boot))]
const __LOG_PREFIX: &[u8] = b"wireless_ath12k_native\0";

#[allow(dead_code, reason = "production integration in progress")]
#[path = "../../adapter/ap_control.rs"]
mod ap_control;
#[allow(dead_code, reason = "production integration in progress")]
#[path = "../../adapter/ath12k_platform.rs"]
mod ath12k_platform;
#[allow(dead_code, reason = "production integration in progress")]
#[path = "../../adapter/ath12k_production.rs"]
mod ath12k_production;

// Export the same OF IDs consumed by the actual production probe.
// Neither the cold-boot diagnostic nor adapter-check modules autoload.
#[cfg(not(wireless_redox_cold_boot))]
use ath12k_production::OF_IDS;
#[cfg(not(wireless_redox_cold_boot))]
kernel::module_device_table!("of", NATIVE_WAVE7, OF_IDS);
#[allow(dead_code, reason = "production integration in progress")]
#[path = "../../adapter/ce.rs"]
mod ce;
#[allow(dead_code, reason = "production integration in progress")]
#[path = "../../adapter/ce_streaming.rs"]
mod ce_streaming;
#[allow(dead_code, reason = "production integration in progress")]
#[path = "../../adapter/completions.rs"]
mod completions;
#[allow(dead_code, reason = "production integration in progress")]
#[path = "../../adapter/crypto.rs"]
mod crypto;
#[allow(dead_code, reason = "production integration in progress")]
#[path = "../../adapter/data_key.rs"]
mod data_key;
#[allow(dead_code, reason = "production integration in progress")]
#[path = "../../adapter/data_peer.rs"]
mod data_peer;
#[allow(dead_code, reason = "production integration in progress")]
#[path = "../../adapter/data_vdev.rs"]
mod data_vdev;
#[allow(dead_code, reason = "production integration in progress")]
#[path = "../../adapter/datapath.rs"]
mod datapath;
#[allow(dead_code, reason = "production integration in progress")]
#[path = "../../adapter/datapath_group.rs"]
mod datapath_group;
#[allow(
    dead_code,
    reason = "production DFS transport and retained radio owners"
)]
#[path = "../../adapter/dfs_store.rs"]
mod dfs_store;
#[allow(dead_code, reason = "production integration in progress")]
#[path = "../../adapter/exception.rs"]
mod exception;
#[allow(
    dead_code,
    reason = "shared family registration used by production module composition"
)]
#[path = "../../adapter/family.rs"]
mod family;
#[allow(dead_code, reason = "production integration in progress")]
#[path = "../../adapter/firmware_blob.rs"]
mod firmware_blob;
#[allow(dead_code, reason = "production integration in progress")]
#[path = "../../adapter/firmware_memory.rs"]
mod firmware_memory;
#[allow(dead_code, reason = "production integration in progress")]
#[path = "../../adapter/genl.rs"]
mod genl;
#[allow(dead_code, reason = "production integration in progress")]
#[path = "../../adapter/hif_start.rs"]
mod hif_start;
#[allow(dead_code, reason = "production integration in progress")]
#[path = "../../adapter/host_skb.rs"]
mod host_skb;
#[allow(dead_code, reason = "production integration in progress")]
#[path = "../../adapter/htc.rs"]
mod htc;
#[allow(dead_code, reason = "production integration in progress")]
#[path = "../../adapter/irq.rs"]
mod irq;
#[allow(dead_code, reason = "production integration in progress")]
#[path = "../../adapter/irq_lock.rs"]
mod irq_lock;
#[allow(dead_code, reason = "production integration in progress")]
#[path = "../../adapter/mmio_region.rs"]
mod mmio_region;
#[allow(dead_code, reason = "production integration in progress")]
#[path = "../../adapter/monitor_control.rs"]
mod monitor_control;
#[allow(dead_code, reason = "production integration in progress")]
#[path = "../../adapter/monitor_dma.rs"]
mod monitor_dma;
#[allow(dead_code, reason = "production integration in progress")]
#[path = "../../adapter/monitor_netdev.rs"]
mod monitor_netdev;
#[allow(dead_code, reason = "production integration in progress")]
#[path = "../../adapter/monitor_skb.rs"]
mod monitor_skb;
#[allow(dead_code, reason = "production integration in progress")]
#[path = "../../adapter/monitor_wiphy.rs"]
mod monitor_wiphy;
#[allow(dead_code, reason = "production integration in progress")]
#[path = "../../adapter/napi.rs"]
mod napi;
#[allow(dead_code, reason = "production integration in progress")]
#[path = "../../adapter/native_netdev.rs"]
mod native_netdev;
#[allow(dead_code, reason = "production integration in progress")]
#[path = "../../adapter/native_station_tx.rs"]
mod native_station_tx;
#[allow(dead_code, reason = "production integration in progress")]
#[path = "../../adapter/netdev.rs"]
mod netdev;
#[allow(dead_code, reason = "production integration in progress")]
#[path = "../../adapter/packets.rs"]
mod packets;
#[allow(dead_code, reason = "production integration in progress")]
#[path = "../../adapter/page_pool.rs"]
mod page_pool;
#[allow(dead_code, reason = "production integration in progress")]
#[path = "../../adapter/peer_group.rs"]
mod peer_group;
#[allow(dead_code, reason = "production integration in progress")]
#[path = "../../adapter/platform_irq.rs"]
mod platform_irq;
#[allow(dead_code, reason = "production integration in progress")]
#[path = "../../adapter/platform_resources.rs"]
mod platform_resources;
#[allow(dead_code, reason = "production integration in progress")]
#[path = "../../adapter/production_core.rs"]
mod production_core;
#[allow(dead_code, reason = "production integration in progress")]
#[path = "../../adapter/qrtr.rs"]
mod qrtr;
#[allow(dead_code, reason = "production integration in progress")]
#[path = "../../adapter/recovery.rs"]
mod recovery;
#[allow(dead_code, reason = "production integration in progress")]
#[path = "../../adapter/refill.rs"]
mod refill;
#[allow(dead_code, reason = "production integration in progress")]
#[path = "../../adapter/regdb.rs"]
mod regdb;
#[allow(dead_code, reason = "production integration in progress")]
#[path = "../../adapter/regulatory_control.rs"]
mod regulatory_control;
#[allow(dead_code, reason = "production integration in progress")]
#[path = "../../adapter/remoteproc.rs"]
mod remoteproc;
#[allow(dead_code, reason = "production integration in progress")]
#[path = "../../adapter/rx_skb.rs"]
mod rx_skb;
#[allow(dead_code, reason = "production integration in progress")]
#[path = "../../adapter/service.rs"]
mod service;
#[allow(dead_code, reason = "production integration in progress")]
#[path = "../../adapter/spt.rs"]
mod spt;
#[allow(dead_code, reason = "production integration in progress")]
#[path = "../../adapter/streaming.rs"]
mod streaming;
#[allow(dead_code, reason = "production integration in progress")]
#[path = "../../adapter/tx_skb.rs"]
mod tx_skb;
#[allow(dead_code, reason = "production factory journal identity")]
#[path = "../../adapter/wave7_dfs_identity.rs"]
mod wave7_dfs_identity;
#[allow(
    dead_code,
    unused_imports,
    reason = "qualified physical fence stages awaiting final isolation proof"
)]
#[path = "../../adapter/wave7_dma_fence.rs"]
mod wave7_dma_fence;
#[allow(dead_code, reason = "production integration in progress")]
#[path = "../../adapter/wave7_module.rs"]
mod wave7_module;
#[allow(
    dead_code,
    reason = "concrete native discovery awaits physical fence registration"
)]
#[path = "../../adapter/wave7_native.rs"]
mod wave7_native;
#[allow(
    dead_code,
    reason = "original pre-OFF admission awaits complete physical backend"
)]
#[path = "../../adapter/wave7_pre_off.rs"]
mod wave7_pre_off;
#[allow(dead_code, reason = "concrete boot callback routes")]
#[path = "../../adapter/wave7_protocol.rs"]
mod wave7_protocol;
#[allow(dead_code, reason = "production physical journal services")]
#[path = "../../adapter/wave7_services.rs"]
mod wave7_services;
#[allow(
    dead_code,
    reason = "original recovery mailbox pending physical notification qualification"
)]
#[path = "../../adapter/wave7_umac_mailbox.rs"]
mod wave7_umac_mailbox;
#[allow(dead_code, reason = "production integration in progress")]
#[path = "../../adapter/wiphy.rs"]
mod wiphy;
#[allow(dead_code, reason = "production integration in progress")]
#[path = "../../adapter/wireless_core.rs"]
mod wireless_core;
#[allow(dead_code, reason = "production integration in progress")]
#[path = "../../adapter/wlfw.rs"]
mod wlfw;
#[allow(dead_code, reason = "production integration in progress")]
#[path = "../../adapter/wlfw_files.rs"]
mod wlfw_files;
#[allow(dead_code, reason = "production integration in progress")]
#[path = "../../adapter/wlfw_group.rs"]
mod wlfw_group;

#[cfg(wireless_redox_composition_check)]
mod composition_check;

#[cfg(wireless_redox_cold_boot)]
#[path = "../../adapter/wave7_coldboot.rs"]
mod wave7_coldboot;

#[cfg(wireless_redox_cold_boot)]
type ColdBootModule = wave7_native::Module<wave7_coldboot::ColdBoot>;

#[cfg(wireless_redox_cold_boot)]
use kernel::prelude::*;

#[cfg(all(wireless_redox_cold_boot, not(wireless_redox_powered_diagnostic)))]
module! {
    type: ColdBootModule,
    name: "wireless_ath12k_coldboot_native",
    authors: ["wireless-redox contributors"],
    description: "Wave7 native cold-boot diagnostic; no live removal or recovery",
    license: "GPL",
}

#[cfg(all(wireless_redox_cold_boot, wireless_redox_powered_diagnostic))]
module! {
    type: ColdBootModule,
    name: "wireless_ath12k_powered_diagnostic",
    authors: ["wireless-redox contributors"],
    description: "Wave7 paired powered REO diagnostic; retained cold-only lifetime",
    license: "GPL",
}

#[allow(dead_code, reason = "compile the original shared frontend graph")]
#[path = "../../adapter/wave7_control.rs"]
mod wave7_control;

#[allow(dead_code, reason = "compile the original shared frontend graph")]
#[path = "../../adapter/wave7_datapath.rs"]
mod wave7_datapath;
