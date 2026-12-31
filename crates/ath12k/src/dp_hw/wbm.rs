// SPDX-License-Identifier: GPL-2.0-only
//! Powered WBM observation, including firmware-owned inter-radio rings.
//!
//! The WBM layout is corroborated by the Wave7 firmware and stock readbacks.
//! These are observations, not proof of DMA isolation or safe reclamation.

use super::{
    WBM_BASE, device,
    observation::{Error, WbmIdleStatus},
    peer::{self, EndpointProgress, Ring, Topology, TopologyError},
};
use crate::{srng_hw::Register, transport::BootIdentity};

pub mod admission;
pub mod parser;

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

fn word<E>(
    read: &mut impl FnMut(Register) -> Result<u32, E>,
    offset: u32,
) -> Result<u32, Error<E>> {
    peer::word(read, WBM_BASE + offset)
}

fn read_ring<E>(
    read: &mut impl FnMut(Register) -> Result<u32, E>,
    base: u32,
    head: u32,
    writeback: u32,
) -> Result<Ring, Error<E>> {
    peer::read_ring(read, WBM_BASE + base, WBM_BASE + head, WBM_BASE + writeback)
}

/// A sample of the original WBM MSDU parser-cache controls.
///
/// The cache-1 flush transition was physically observed on both Wave7
/// members. Its completion does not imply WBM aggregate idle or a DMA fence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ParserCache {
    boot: BootIdentity,
    /// Raw parser control.
    pub control: u32,
    /// Raw parser status.
    pub status: u32,
}

impl ParserCache {
    /// Read the parser control and status without changing hardware.
    ///
    /// # Errors
    /// An unavailable register or failed MMIO read rejects the sample.
    pub fn read<E>(
        boot: BootIdentity,
        mut read: impl FnMut(Register) -> Result<u32, E>,
    ) -> Result<Self, Error<E>> {
        Ok(Self {
            boot,
            control: word(&mut read, 0x74)?,
            status: word(&mut read, 0x78)?,
        })
    }

    /// The original device incarnation.
    #[must_use = "correlate observations and operations with the original physical boot"]
    pub const fn boot(&self) -> BootIdentity {
        self.boot
    }

    /// Cache 2 disabled, cache-1 request clear, parser in the physically
    /// observed initial or restored state.
    #[must_use = "require the original qualified parser state before changing it"]
    pub const fn baseline(&self) -> bool {
        self.control == 4 && self.status == 0x420
    }

    /// Cache-1 request held and completion observed, with cache 2 disabled.
    /// This is only the qualified parser-cache state.
    #[must_use = "require the qualified parser-cache completion with its request held"]
    pub const fn flush_complete(&self) -> bool {
        self.control == 5 && self.status == 0xc20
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
        let mut words = [0; WORDS.len()];
        for (offset, value) in WORDS.into_iter().zip(&mut words) {
            *value = word(&mut read, offset)?;
        }
        let mut rings = [Ring::default(); RINGS.len()];
        for ((base, head, writeback), ring) in RINGS.into_iter().zip(&mut rings) {
            *ring = read_ring(&mut read, base, head, writeback)?;
        }
        Ok(Self { boot, words, rings })
    }

    /// The original device incarnation.
    #[must_use = "correlate observations and operations with the original physical boot"]
    pub const fn boot(&self) -> BootIdentity {
        self.boot
    }

    /// Correlate the original numeric ring extents without route sampling.
    ///
    /// # Errors
    /// Invalid, foreign or unpaired geometry.
    pub fn correlate(
        boots: [BootIdentity; 2],
        samples: [&Self; 2],
    ) -> Result<Topology, TopologyError> {
        Topology::correlate_rings(
            boots,
            [samples[0].boot, samples[1].boot],
            [&samples[0].rings, &samples[1].rings],
        )
    }

    /// All original scalar readbacks, in qualification capture order.
    #[must_use = "retain the original captured WBM scalar registers"]
    pub const fn raw_words(&self) -> &[u32; WORDS.len()] {
        &self.words
    }

    /// Raw WBM aggregate idle status.
    #[must_use = "inspect the actual WBM aggregate indications"]
    pub const fn idle_status(&self) -> u32 {
        self.words[16]
    }

    /// Raw WBM idle sequence state.
    #[must_use = "inspect the actual WBM sequence and release-ring indications"]
    pub const fn idle_sequence(&self) -> u32 {
        self.words[17]
    }

    /// QSDK13 QCA5332 and QCN6432 aggregate idle indications.
    /// A positive sample is not a drain acknowledgement.
    #[must_use = "check all independent WBM idle conditions without granting retirement"]
    pub const fn idle_indicated(&self) -> bool {
        match WbmIdleStatus::decode(self.idle_status(), self.idle_sequence()) {
            Some(status) => status.complete(),
            None => false,
        }
    }

    /// Raw secondary release-ring status.
    #[must_use = "retain the original secondary release ring status"]
    pub const fn secondary_release_status(&self) -> u32 {
        self.words[11]
    }
}

/// A sequential MLO progress sample, not a drain acknowledgement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Progress {
    boot: BootIdentity,
    /// IN1, IN2, OUT1, OUT2 DMA geometry and cursor state.
    pub rings: [Ring; 4],
    /// Local endpoint progress in the same order.
    pub endpoints: [EndpointProgress; 4],
    /// Original block-specific MLO engine state/configuration words.
    pub engines: [u32; 4],
    /// Raw input gate register (bits 1 and 2).
    pub input_enable: u32,
    /// Raw input activity register (bits 1 and 2).
    pub input_active: u32,
    /// Raw output gate register (bits 9 and 10).
    pub output_enable: u32,
    /// Raw output FIFO detail words, OUT1 then OUT2.
    pub output_fifo: [u32; 2],
    /// Raw aggregate WBM idle status.
    pub idle_status: u32,
    /// Raw WBM idle sequence.
    pub idle_sequence: u32,
    /// Raw posted-write configuration, not an outstanding write count.
    pub posted_write: u32,
}

impl Progress {
    /// Sample both input and output endpoints through the original mapping.
    ///
    /// # Errors
    /// Missing or inaccessible registers invalidate the entire sample.
    #[inline(never)]
    pub fn read<E>(
        boot: BootIdentity,
        mut read: impl FnMut(Register) -> Result<u32, E>,
    ) -> Result<Self, Error<E>> {
        let mut rings = [Ring::default(); 4];
        let mut endpoints = [EndpointProgress::default(); 4];
        let mut engines = [0; 4];
        for ((((base, head, writeback), ring), endpoint), engine) in RINGS
            .into_iter()
            .zip(&mut rings)
            .zip(&mut endpoints)
            .zip(&mut engines)
        {
            *ring = read_ring(&mut read, base, head, writeback)?;
            *endpoint = peer::read_endpoint(&mut read, WBM_BASE + base)?;
            *engine = word(&mut read, base + 0x74)?;
        }
        Ok(Self {
            boot,
            rings,
            endpoints,
            engines,
            input_enable: word(&mut read, 0x18)?,
            input_active: word(&mut read, 0x38)?,
            output_enable: word(&mut read, 0x30)?,
            output_fifo: [word(&mut read, 0x1f0)?, word(&mut read, 0x200)?],
            idle_status: word(&mut read, 0x5c)?,
            idle_sequence: word(&mut read, 0x70)?,
            posted_write: word(&mut read, 0xc)?,
        })
    }

    /// Local idle indication, distinct from ring occupancy.
    #[must_use = "distinguish local endpoint engine idle from ring occupancy"]
    pub fn local_idle(&self, index: usize) -> Option<bool> {
        self.rings
            .get(index)
            .map(|ring| ring.state.misc & 0x80 != 0)
    }
}

/// Both original powered members, with correlated numeric DMA extents.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GroupProgress {
    topology: Topology,
    samples: [Progress; 2],
}

impl GroupProgress {
    /// Validate peer geometry, strides, cursors and unconfigured endpoints.
    ///
    /// # Errors
    /// Malformed, mismatched or foreign endpoint geometry is rejected.
    pub fn correlate(
        boots: [BootIdentity; 2],
        samples: [&Progress; 2],
    ) -> Result<Self, TopologyError> {
        let topology = Self::validate_pair(boots, samples)?;
        Ok(Self {
            topology,
            samples: [*samples[0], *samples[1]],
        })
    }

    fn validate_pair(
        boots: [BootIdentity; 2],
        samples: [&Progress; 2],
    ) -> Result<Topology, TopologyError> {
        let topology = Topology::correlate(
            boots,
            [samples[0].boot, samples[1].boot],
            [&samples[0].rings, &samples[1].rings],
            [&samples[0].endpoints, &samples[1].endpoints],
        )?;
        for sample in samples {
            for (index, ring) in sample.rings.iter().enumerate() {
                let active = if index < 2 {
                    (sample.input_enable | sample.input_active) & (2 << index)
                } else {
                    sample.output_enable & (0x200 << (index - 2))
                };
                if !ring.configured() && (active != 0 || sample.engines[index] != 0) {
                    return Err(TopologyError::Geometry);
                }
            }
        }
        Ok(topology)
    }

    /// Numeric extent correspondence, not physical translation verification.
    #[must_use = "correlate paired endpoint extents without assuming physical translation"]
    pub const fn topology(&self) -> &Topology {
        &self.topology
    }

    /// Raw sequential samples of both original devices.
    #[must_use = "retain the original sequential paired register observations"]
    pub const fn samples(&self) -> &[Progress; 2] {
        &self.samples
    }

    /// Both MLO admission gates have been closed, regardless of occupancy
    /// or whether local endpoint engines still report activity.
    #[must_use = "require both original MLO admission gates closed"]
    pub fn admission_closed(&self) -> bool {
        self.samples
            .iter()
            .all(|sample| sample.input_enable & 6 == 0 && sample.output_enable & 0x600 == 0)
    }

    /// All original endpoints report local disable and idle, and the MLO
    /// input engines report idle. This still does not establish a fabric fence.
    #[must_use = "check local disable and idle independently of the fabric fence"]
    pub fn local_stop_indicated(&self) -> bool {
        self.admission_closed()
            && self.empty_indicated()
            && self.samples.iter().all(|sample| {
                sample.input_active & 6 == 0
                    && sample
                        .rings
                        .iter()
                        .all(|ring| ring.state.misc & 0xc0 == 0x80)
            })
    }

    /// All observed descriptor queues and producer FIFOs are empty and both
    /// endpoint cursor pairs agree. This is only an occupancy observation:
    /// enabled rings, busy engines and in-flight writes can still exist.
    #[must_use = "check paired WBM endpoint occupancy and cursor equality without inferring isolation"]
    pub fn empty_indicated(&self) -> bool {
        Self::empty_pair(&self.topology, [&self.samples[0], &self.samples[1]])
    }

    fn empty_pair(topology: &Topology, samples: [&Progress; 2]) -> bool {
        samples.iter().all(|sample| {
            sample
                .output_fifo
                .iter()
                .all(|fifo| fifo.trailing_zeros() >= 7)
        }) && topology.empty_indicated(
            [&samples[0].rings, &samples[1].rings],
            [&samples[0].endpoints, &samples[1].endpoints],
        )
    }
}
