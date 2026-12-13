// SPDX-License-Identifier: GPL-2.0-only
//! IPQ5332 CE device-side interrupt gates, independent of the GIC.
//!
//! The reference CE host interrupt-enable registers are at 0x75804c
//! (source and destination status) and 0x758050 (destination buffer),
//! relative to the 0x740000 CE resource. Status bits start at bit 12.
//! See `ath12k/ce.h`, `wifi7/hw.c` (IPQ5332 CE table), and `ahb.c`.

use crate::{
    ce_profile::{DISABLE_INTERRUPT, HOST},
    srng_hw::{Register, Space},
};

/// Source completion and destination status interrupt enable.
pub const SOURCE_STATUS: Register = Register {
    space: Space::CopyEngine,
    offset: 0x1_804c,
};

/// Destination-buffer interrupt enable.
pub const DESTINATION: Register = Register {
    space: Space::CopyEngine,
    offset: 0x1_8050,
};

/// Only the device-side gates actually owned by the host CE profile.
/// All unrelated bits must survive a read/modify/write.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Mask {
    /// Source and destination-status bits, in their shared register.
    pub source_status: u32,
    /// Destination-buffer bits.
    pub destination: u32,
}

impl Mask {
    /// No device interrupt source.
    pub const EMPTY: Self = Self {
        source_status: 0,
        destination: 0,
    };

    /// Derive the owned mask from the actual interrupt-driven pipe.
    /// Poll-only, absent and out-of-range pipes have no host IRQ gate.
    #[must_use = "the pipe owns the returned device interrupt bits"]
    pub const fn pipe(pipe: u8) -> Self {
        let index = pipe as usize;
        if index >= HOST.len() {
            return Self::EMPTY;
        }
        let profile = HOST[index];
        if profile.flags & DISABLE_INTERRUPT != 0 {
            return Self::EMPTY;
        }
        let source = if profile.source_entries != 0 {
            1 << pipe
        } else {
            0
        };
        let destination = if profile.destination_entries != 0 {
            1 << pipe
        } else {
            0
        };
        Self {
            source_status: source | (destination << 12),
            destination,
        }
    }

    /// Union of two sets of device-owned interrupt bits.
    #[must_use = "retain both sets of device-owned interrupt bits"]
    pub const fn union(self, other: Self) -> Self {
        Self {
            source_status: self.source_status | other.source_status,
            destination: self.destination | other.destination,
        }
    }

    /// Every active host-managed CE source for the direct profile.
    #[must_use = "the returned mask identifies all host-owned gates"]
    pub const fn all() -> Self {
        let mut pipe = 0u8;
        let mut mask = Self::EMPTY;
        while (pipe as usize) < HOST.len() {
            mask = mask.union(Self::pipe(pipe));
            pipe += 1;
        }
        mask
    }

    /// Preserve all unrelated register bits when changing a subset of
    /// gates. The caller serializes the original MMIO read/modify/write.
    #[must_use = "use the new register values to preserve unrelated bits"]
    pub const fn apply(self, previous: Self, enabled: bool) -> Self {
        if enabled {
            previous.union(self)
        } else {
            Self {
                source_status: previous.source_status & !self.source_status,
                destination: previous.destination & !self.destination,
            }
        }
    }
}
