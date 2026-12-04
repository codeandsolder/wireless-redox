// SPDX-License-Identifier: GPL-2.0-only
//! Compile the native Linux adapter as its own target-kernel object.
//! The diagnostic deliberately performs no device access.

const __LOG_PREFIX: &[u8] = b"wireless_mt7925_probe\0";

#[allow(
    dead_code,
    reason = "compile-only shared kernel streaming qualification"
)]
#[path = "../adapter/streaming.rs"]
mod streaming;

#[allow(dead_code, reason = "compile-only shared IRQ-lock qualification")]
#[path = "../adapter/irq_lock.rs"]
mod irq_lock;

#[allow(dead_code, reason = "compile-only shared MMIO qualification")]
#[path = "../adapter/mmio_region.rs"]
mod mmio_region;

#[allow(dead_code, reason = "compile-only MT7925 Linux DMA qualification")]
#[path = "../adapter/mt7925.rs"]
mod mt7925;

#[allow(dead_code, reason = "compile-only MT7925 MCU mailbox qualification")]
#[path = "../adapter/mt7925_inbox.rs"]
mod mt7925_inbox;

#[allow(dead_code, reason = "compile-only MT7925 IRQ worker qualification")]
#[path = "../adapter/mt7925_irq.rs"]
mod mt7925_irq;

#[allow(
    dead_code,
    reason = "compile-only MT7925 WFDMA worker service qualification"
)]
#[path = "../adapter/mt7925_service.rs"]
mod mt7925_service;

#[allow(dead_code, reason = "compile-only MT7925 CQM ownership qualification")]
#[path = "../adapter/mt7925_cqm.rs"]
mod mt7925_cqm;
#[allow(
    dead_code,
    reason = "compile-only MT7925 off-channel ownership qualification"
)]
#[path = "../adapter/mt7925_offchannel.rs"]
mod mt7925_offchannel;

#[allow(dead_code, reason = "compile-only MT7925 PCI resource qualification")]
#[path = "../adapter/mt7925_pci.rs"]
mod mt7925_pci;

#[allow(
    dead_code,
    reason = "compile-only MT7925 startup composition qualification"
)]
#[path = "../adapter/mt7925_setup.rs"]
mod mt7925_setup;

#[allow(dead_code, reason = "compile-only MT7925 TX token qualification")]
#[path = "../adapter/mt7925_tx.rs"]
mod mt7925_tx;

#[allow(dead_code, reason = "compile-only MT7925 MAC descriptor qualification")]
#[path = "../adapter/mt7925_mac.rs"]
mod mt7925_mac;

#[allow(
    dead_code,
    reason = "compile-only MT7925 station TX status qualification"
)]
#[path = "../adapter/mt7925_status.rs"]
mod mt7925_status;

#[allow(
    dead_code,
    reason = "compile-only MT7925 RX MAC ownership qualification"
)]
#[path = "../adapter/mt7925_rx.rs"]
mod mt7925_rx;

#[allow(
    dead_code,
    reason = "compile-only MT7925 station lifecycle qualification"
)]
#[path = "../adapter/mt7925_station.rs"]
mod mt7925_station;

#[allow(
    dead_code,
    reason = "compile-only shared firmware ownership qualification"
)]
#[path = "../adapter/firmware_blob.rs"]
mod firmware_blob;
