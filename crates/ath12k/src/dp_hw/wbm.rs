// SPDX-License-Identifier: GPL-2.0-only
//! Powered WBM observation, including firmware-owned inter-radio rings.
//!
//! The WBM layout is corroborated by the Wave7 firmware and stock readbacks.
//! These are observations, not proof of DMA isolation or safe reclamation.

use super::{WBM_BASE, device, observation::Error};
use crate::{
    srng_hw::{DmaRegion, ReadError, Readback, Register, Registers, Space},
    transport::BootIdentity,
};

/// WBM scalar registers in the stock qualification capture order.
const WORDS: [u32; 22] = [
    0, 0xc, 0x14, 0x18, 0x1c, 0x20, 0x24, 0x28, 0x2c, 0x30, 0x34, 0x38, 0x4c, 0x50, 0x54, 0x58,
    0x5c, 0x70, 0x78, 0x2010, 0x2014, 0x2018,
];

/// Ring base, cursor pair and DMA pointer writeback register offsets.
const RINGS: [(u32, u32, u32); 4] = [
    (0x11c8, 0x3108, 0x11e4),
    (0x1258, 0x3110, 0x1274),
    (0x12e8, 0x3118, 0x12fc),
    (0x1378, 0x3120, 0x138c),
];

/// One inter-radio WBM ring, including its firmware-owned DMA addresses.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Ring {
    /// Raw descriptor base low word.
    pub base_lsb: u32,
    /// Common SRNG geometry and cursors.
    pub state: Readback,
    /// Raw DMA pointer writeback address.
    pub writeback: u64,
}

impl Ring {
    /// Decode the 40-bit descriptor address.
    #[must_use]
    pub const fn address(self) -> u64 {
        (self.base_lsb as u64) | (((self.state.base_msb & 0xff) as u64) << 32)
    }

    /// The programmed ring size in 32-bit words.
    #[must_use]
    pub const fn words(self) -> u32 {
        (self.state.base_msb >> 8) & 0xffff
    }

    /// A disabled ring can still name an allocation.
    #[must_use]
    pub const fn configured(self) -> bool {
        self.address() != 0 || self.words() != 0 || self.writeback != 0 || self.state.enabled()
    }

    /// Decode a programmed extent, including disabled rings.
    ///
    /// # Errors
    /// Invalid or incomplete geometry is not treated as an absent ring.
    pub const fn extent(self) -> Result<Option<DmaRegion>, TopologyError> {
        if !self.configured() {
            return Ok(None);
        }
        if self.address() == 0
            || !self.address().is_multiple_of(4)
            || self.writeback == 0
            || !self.writeback.is_multiple_of(4)
            || self.writeback >= (1 << 40)
        {
            return Err(TopologyError::Geometry);
        }
        match DmaRegion::new(self.address(), self.words() * 4) {
            Ok(region) => Ok(Some(region)),
            Err(_) => Err(TopologyError::Geometry),
        }
    }
}

/// A complete sequential sample in the original powered boot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Observation {
    boot: BootIdentity,
    words: [u32; WORDS.len()],
    /// IN1, IN2, OUT1, OUT2.
    pub rings: [Ring; RINGS.len()],
}

impl Observation {
    /// Read all WBM state and MLO ring addresses without changing hardware.
    ///
    /// # Errors
    /// An unavailable word or invalid register layout rejects the sample.
    #[inline(never)]
    pub fn read<E>(
        boot: BootIdentity,
        mut read: impl FnMut(Register) -> Result<u32, E>,
    ) -> Result<Self, Error<E>> {
        fn word<E>(
            read: &mut impl FnMut(Register) -> Result<u32, E>,
            offset: u32,
        ) -> Result<u32, Error<E>> {
            let register = device(WBM_BASE + offset);
            let value = read(register).map_err(|e| Error::Read(ReadError::Access(e)))?;
            if value == u32::MAX {
                return Err(Error::Read(ReadError::Unavailable(register)));
            }
            Ok(value)
        }
        let mut words = [0; WORDS.len()];
        for (offset, value) in WORDS.into_iter().zip(&mut words) {
            *value = word(&mut read, offset)?;
        }
        let mut rings = [Ring::default(); RINGS.len()];
        for ((base, head, writeback), ring) in RINGS.into_iter().zip(&mut rings) {
            let state = Registers::new(Space::Device, WBM_BASE + base, WBM_BASE + head)
                .map_err(Error::Geometry)?
                .readback(&mut read)
                .map_err(Error::Read)?;
            *ring = Ring {
                base_lsb: word(&mut read, base)?,
                state,
                writeback: u64::from(word(&mut read, writeback)?)
                    | (u64::from(word(&mut read, writeback + 4)?) << 32),
            };
        }
        Ok(Self { boot, words, rings })
    }

    /// The original device incarnation.
    #[must_use]
    pub const fn boot(&self) -> BootIdentity {
        self.boot
    }

    /// All original scalar readbacks, in qualification capture order.
    #[must_use]
    pub const fn raw_words(&self) -> &[u32; WORDS.len()] {
        &self.words
    }

    /// Raw WBM aggregate idle status.
    #[must_use]
    pub const fn idle_status(&self) -> u32 {
        self.words[16]
    }

    /// Raw WBM idle sequence state.
    #[must_use]
    pub const fn idle_sequence(&self) -> u32 {
        self.words[17]
    }

    /// QCN9224-v2 aggregate idle indications (candidate Wave7 semantics).
    /// A positive sample is not a drain acknowledgement.
    #[must_use]
    pub const fn idle_indicated(&self) -> bool {
        self.idle_status() & (1 << 15) != 0 && self.idle_sequence() & (1 << 4) != 0
    }

    /// Raw secondary release-ring status.
    #[must_use]
    pub const fn secondary_release_status(&self) -> u32 {
        self.words[11]
    }
}

/// Numeric DMA geometry correlation failure; never permission to free memory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TopologyError {
    /// The samples do not belong to two distinct original device boots.
    Foreign,
    /// A programmed ring has incomplete or invalid geometry.
    Geometry,
    /// More than one ring on a single member names overlapping storage.
    Overlap,
    /// A configured ring has no unique opposite-direction peer extent.
    Unpaired,
}

/// One output ring and its peer input ring with matching numeric extents.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Link {
    /// Output index (0 or 1).
    pub output: usize,
    /// Peer input index (0 or 1).
    pub input: usize,
    /// Matching device-visible descriptor extent.
    pub extent: DmaRegion,
}

/// Correlated links in both directions. The caller must independently
/// establish the common address domain and retain both allocations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Topology {
    /// Original device boot identities in caller order.
    pub boots: [BootIdentity; 2],
    /// Links from the first to second member and second to first.
    pub links: [[Option<Link>; 2]; 2],
}

impl Topology {
    /// Correlate every configured MLO ring, regardless of its enable bit.
    ///
    /// # Errors
    /// Rejects foreign boots, incomplete geometry, overlapping local rings,
    /// and missing or ambiguous peer extents. Numeric address equality is
    /// not physical translation verification or a quiescence proof.
    pub fn correlate(
        boots: [BootIdentity; 2],
        first: &Observation,
        second: &Observation,
    ) -> Result<Self, TopologyError> {
        if boots != [first.boot(), second.boot()] || boots[0].device == boots[1].device {
            return Err(TopologyError::Foreign);
        }
        let mut extents = [[None; 4]; 2];
        for (member, observed) in extents.iter_mut().zip([first, second]) {
            for (extent, ring) in member.iter_mut().zip(observed.rings) {
                *extent = ring.extent()?;
            }
            for (i, a) in member.iter().enumerate() {
                if let Some(a) = a {
                    for b in member[i + 1..].iter().flatten() {
                        if a.address() < b.address() + u64::from(b.bytes())
                            && b.address() < a.address() + u64::from(a.bytes())
                        {
                            return Err(TopologyError::Overlap);
                        }
                    }
                }
            }
        }
        let mut links = [[None; 2]; 2];
        for (direction, links) in links.iter_mut().enumerate() {
            let mut matched = [false; 2];
            for (output, link) in links.iter_mut().enumerate() {
                if let Some(extent) = extents[direction][output + 2] {
                    let input = extents[1 - direction][..2]
                        .iter()
                        .position(|candidate| *candidate == Some(extent))
                        .ok_or(TopologyError::Unpaired)?;
                    if matched[input] {
                        return Err(TopologyError::Unpaired);
                    }
                    matched[input] = true;
                    *link = Some(Link {
                        output,
                        input,
                        extent,
                    });
                }
            }
            for (input, matched) in matched.into_iter().enumerate() {
                if extents[1 - direction][input].is_some() != matched {
                    return Err(TopologyError::Unpaired);
                }
            }
        }
        Ok(Self { boots, links })
    }
}
