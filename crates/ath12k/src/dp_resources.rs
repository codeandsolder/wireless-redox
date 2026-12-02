// SPDX-License-Identifier: GPL-2.0-only
//! Allocation inventory for the supported Wave 7 datapath.

use crate::{dp_hw, dp_idle, dp_lmac, reo_lookup, rx_link, wmi_init::MemoryProfile};

/// The reference HAL's 23 DMAC and three eight-ring PMAC pointer groups.
pub const WRITE_POINTER_BYTES: u32 = (23 + 3 * 8) * 4;
/// Device-wide HAL RDP count, including the CE and all PMAC slots.
pub const READ_POINTER_BYTES: u32 = (183 + 3 * 8) * 4;
pub const IDLE_BANK_COUNT: usize = 2;
pub const IDLE_ALLOCATIONS: usize = IDLE_BANK_COUNT + 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Layout {
    pub umac: [u32; dp_hw::RING_COUNT],
    pub lmac: [u32; dp_lmac::RING_COUNT],
    pub write_pointers: u32,
    /// Idle ring, followed by its descriptor banks.
    pub idle: [u32; IDLE_ALLOCATIONS],
    pub lookup: [u32; reo_lookup::TABLES],
    pub link_counts: [u16; IDLE_BANK_COUNT],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Extent,
}

impl Layout {
    /// Derive every coherent allocation from the same reference geometry
    /// used by the initialization and firmware-publication paths.
    ///
    /// # Errors
    /// A descriptor stride or total byte count cannot be represented.
    pub fn new(profile: MemoryProfile) -> Result<Self, Error> {
        let mut umac = [0; dp_hw::RING_COUNT];
        for (extent, spec) in umac.iter_mut().zip(dp_hw::RINGS) {
            let stride = u32::try_from(spec.descriptor_bytes).map_err(|_| Error::Extent)?;
            *extent = spec
                .entries(profile)
                .checked_mul(stride)
                .ok_or(Error::Extent)?;
        }
        let lmac = [
            dp_lmac::Kind::Refill,
            dp_lmac::Kind::MonitorBuffer,
            dp_lmac::Kind::MonitorDestination,
        ]
        .map(|kind| kind.entries(profile) * kind.entry_bytes());
        let published = dp_idle::DEFAULT_ENTRIES - 1;
        let first = rx_link::BANK_CAPACITY;
        let second = u16::try_from(published - u32::from(first)).map_err(|_| Error::Extent)?;
        let link_bytes = u32::try_from(rx_link::BYTES).map_err(|_| Error::Extent)?;
        Ok(Self {
            umac,
            lmac,
            write_pointers: WRITE_POINTER_BYTES,
            idle: [
                dp_idle::DEFAULT_ENTRIES * 8,
                u32::from(first) * link_bytes,
                u32::from(second) * link_bytes,
            ],
            lookup: [reo_lookup::TABLE_BYTES; reo_lookup::TABLES],
            link_counts: [first, second],
        })
    }

    /// Does not include the existing device-wide RDP table, packet buffers,
    /// SPTs or host-only ownership state.
    #[must_use = "budget the actual coherent ring and link-bank storage"]
    pub fn coherent_bytes(&self) -> u64 {
        self.umac
            .iter()
            .chain(&self.lmac)
            .chain(&self.idle)
            .chain(&self.lookup)
            .copied()
            .map(u64::from)
            .sum::<u64>()
            + u64::from(self.write_pointers)
    }
}
