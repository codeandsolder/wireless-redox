// SPDX-License-Identifier: GPL-2.0-only
//! Compile the native Linux adapter as its own target-kernel object.
//! The diagnostic deliberately performs no device access.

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
