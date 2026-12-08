// SPDX-License-Identifier: GPL-2.0-only
//! Common powered UMAC inventory readback for the original physical boot.
//!
//! The native host ring inventory and the idle link list are not the
//! entire firmware datapath. A readback is not a group DMA fence.

use super::{REO_BASE, RING_COUNT, RINGS, WBM_BASE, device};
use crate::{
    dp_idle,
    srng_hw::{self, Readback, Register},
    transport::BootIdentity,
};

/// An incomplete powered datapath observation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error<E> {
    /// The common register geometry could not be represented.
    Geometry(srng_hw::Error),
    /// The original MMIO read failed.
    Read(srng_hw::ReadError<E>),
}

/// The original device's common host rings and WBM idle link list.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Observation {
    boot: BootIdentity,
    /// Common host SRNG readbacks in the native initialization order.
    pub rings: [Readback; RING_COUNT],
    /// WBM idle link-list SRNG, distinct from packet-ring cursors.
    pub idle: Readback,
    /// REO general-enable register, including aging enables.
    pub reo_enable: u32,
    /// WBM idle-list control, including its storage mode.
    pub idle_control: u32,
    /// WBM idle-list size register.
    pub idle_size: u32,
}

impl Observation {
    /// Read the native common ring inventory and the WBM idle link list
    /// while the original device remains powered.
    ///
    /// # Errors
    /// Rejects missing or inaccessible register words. The caller must
    /// serialize against reset and retain the original fixed UMAC mapping.
    #[inline(never)]
    pub fn read<E>(
        boot: BootIdentity,
        mut read: impl FnMut(Register) -> Result<u32, E>,
    ) -> Result<Self, Error<E>> {
        let mut rings = [Readback::default(); RING_COUNT];
        for (spec, ring) in RINGS.iter().zip(&mut rings) {
            *ring = spec
                .registers()
                .map_err(Error::Geometry)?
                .readback(&mut read)
                .map_err(Error::Read)?;
        }
        let idle = dp_idle::registers()
            .map_err(Error::Geometry)?
            .readback(&mut read)
            .map_err(Error::Read)?;
        let mut word = |register| {
            let value =
                read(register).map_err(|error| Error::Read(srng_hw::ReadError::Access(error)))?;
            if value == u32::MAX {
                return Err(Error::Read(srng_hw::ReadError::Unavailable(register)));
            }
            Ok(value)
        };
        Ok(Self {
            boot,
            rings,
            idle,
            reo_enable: word(device(REO_BASE))?,
            idle_control: word(device(WBM_BASE + 0x240))?,
            idle_size: word(device(WBM_BASE + 0x244))?,
        })
    }

    /// Original boot of this observation.
    #[must_use]
    pub const fn boot(&self) -> BootIdentity {
        self.boot
    }

    /// Bit mask of enabled common rings in the native inventory order.
    /// The separately represented idle ring is not part of this mask.
    #[must_use]
    pub fn enabled(&self) -> u32 {
        self.rings
            .iter()
            .enumerate()
            .fold(0, |mask, (index, ring)| {
                mask | (u32::from(ring.enabled()) << index)
            })
    }
}
