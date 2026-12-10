// SPDX-License-Identifier: GPL-2.0-only
//! Powered WBM observation, including firmware-owned inter-radio rings.
//!
//! The WBM layout is corroborated by the Wave7 firmware and stock readbacks.
//! These are observations, not proof of DMA isolation or safe reclamation.

use super::{WBM_BASE, device, observation::Error};
use crate::{
    srng_hw::{DmaRegion, ReadError, Readback, Register},
    transport::BootIdentity,
};

pub mod admission;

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

fn word<E>(
    read: &mut impl FnMut(Register) -> Result<u32, E>,
    offset: u32,
) -> Result<u32, Error<E>> {
    let register = device(WBM_BASE + offset);
    let value = read(register).map_err(|e| Error::Read(ReadError::Access(e)))?;
    if value == u32::MAX || value == 0xdead_c0de {
        return Err(Error::Read(ReadError::Unavailable(register)));
    }
    Ok(value)
}

fn read_ring<E>(
    read: &mut impl FnMut(Register) -> Result<u32, E>,
    base: u32,
    head: u32,
    writeback: u32,
) -> Result<Ring, Error<E>> {
    let state = Readback {
        base_msb: word(read, base + 4)?,
        misc: word(read, base + 0x10)?,
        head: word(read, head)?,
        tail: word(read, head + 4)?,
    };
    Ok(Ring {
        base_lsb: word(read, base)?,
        state,
        writeback: u64::from(word(read, writeback)?)
            | (u64::from(word(read, writeback + 4)?) << 32),
    })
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
        Self::correlate_rings(
            boots,
            [first.boot(), second.boot()],
            [&first.rings, &second.rings],
        )
    }

    fn correlate_rings(
        boots: [BootIdentity; 2],
        sampled: [BootIdentity; 2],
        rings: [&[Ring; 4]; 2],
    ) -> Result<Self, TopologyError> {
        if boots != sampled || boots[0].device == boots[1].device {
            return Err(TopologyError::Foreign);
        }
        let mut extents = [[None; 4]; 2];
        for (member, observed) in extents.iter_mut().zip(rings) {
            for (extent, ring) in member.iter_mut().zip(observed) {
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

/// Peer doorbell and pointer-fetch targets in the device-visible address domain.
/// A nonzero route is retained even when its descriptor ring is unconfigured.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PeerRoute {
    /// Address to which the local engine can send a peer doorbell.
    pub doorbell: u64,
    /// Address from which the local engine can fetch the peer's cursor.
    pub pointer_read: u64,
}

impl PeerRoute {
    const fn valid(self) -> bool {
        self.doorbell < (1 << 40)
            && self.doorbell.is_multiple_of(4)
            && self.pointer_read < (1 << 40)
            && self.pointer_read.is_multiple_of(4)
    }
}

fn address<E>(
    read: &mut impl FnMut(Register) -> Result<u32, E>,
    low: u32,
) -> Result<u64, Error<E>> {
    Ok(u64::from(word(read, low)?) | (u64::from(word(read, low + 4)?) << 32))
}

/// Local endpoint progress, sampled independently of WBM global activity.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EndpointProgress {
    /// Ring ID register (low byte is entry stride in words).
    pub id: u32,
    /// Available words (high half) and valid words (low half).
    pub status: u32,
    /// MLO engine state/configuration register, preserved raw.
    pub engine: u32,
    /// Independently programmed peer MMIO/writeback targets.
    pub route: PeerRoute,
}

impl EndpointProgress {
    /// Entry stride, in 32-bit words.
    #[must_use]
    pub const fn stride(self) -> u32 {
        self.id & 0xff
    }

    /// Valid descriptor words.
    #[must_use]
    pub const fn valid_words(self) -> u32 {
        self.status & 0xffff
    }

    /// Available descriptor words (excluding the reserved slot).
    #[must_use]
    pub const fn available_words(self) -> u32 {
        self.status >> 16
    }

    fn geometry_valid(self, ring: Ring) -> bool {
        if !self.route.valid() {
            return false;
        }
        if !ring.configured() {
            return self.id == 0
                && self.status == 0
                && self.engine == 0
                && ring.state.head == 0
                && ring.state.tail == 0;
        }
        let stride = self.stride();
        let size = ring.words();
        self.route.doorbell != 0
            && self.route.pointer_read != 0
            && stride != 0
            && size > stride
            && size.is_multiple_of(stride)
            && self.valid_words().is_multiple_of(stride)
            && self.available_words().is_multiple_of(stride)
            && self.valid_words() + self.available_words() <= size - stride
            && [ring.state.head, ring.state.tail]
                .into_iter()
                .all(|cursor| cursor < size && cursor.is_multiple_of(stride))
    }

    const fn empty(self, ring: Ring) -> bool {
        self.valid_words() == 0
            && ring.state.cursors_equal()
            && (!ring.configured() || self.available_words() == ring.words() - self.stride())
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
        for (((base, head, writeback), ring), endpoint) in
            RINGS.into_iter().zip(&mut rings).zip(&mut endpoints)
        {
            *ring = read_ring(&mut read, base, head, writeback)?;
            *endpoint = EndpointProgress {
                id: word(&mut read, base + 8)?,
                status: word(&mut read, base + 0xc)?,
                engine: word(&mut read, base + 0x74)?,
                route: PeerRoute {
                    doorbell: address(&mut read, base + 0x7c)?,
                    pointer_read: address(&mut read, base + 0x84)?,
                },
            };
        }
        Ok(Self {
            boot,
            rings,
            endpoints,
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
    #[must_use]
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
        samples: [Progress; 2],
    ) -> Result<Self, TopologyError> {
        let topology = Self::validate_pair(boots, [&samples[0], &samples[1]])?;
        Ok(Self { topology, samples })
    }

    fn validate_pair(
        boots: [BootIdentity; 2],
        samples: [&Progress; 2],
    ) -> Result<Topology, TopologyError> {
        let topology = Topology::correlate_rings(
            boots,
            [samples[0].boot, samples[1].boot],
            [&samples[0].rings, &samples[1].rings],
        )?;
        for sample in samples {
            for (index, (endpoint, ring)) in sample.endpoints.iter().zip(sample.rings).enumerate() {
                let active = if index < 2 {
                    (sample.input_enable | sample.input_active) & (2 << index)
                } else {
                    sample.output_enable & (0x200 << (index - 2))
                };
                if !endpoint.geometry_valid(ring)
                    || (!ring.configured() && (active != 0 || endpoint.route.pointer_read != 0))
                {
                    return Err(TopologyError::Geometry);
                }
            }
        }
        for (direction, links) in topology.links.iter().enumerate() {
            for link in links.iter().flatten() {
                let output = &samples[direction].endpoints[link.output + 2];
                let input = &samples[1 - direction].endpoints[link.input];
                if output.stride() != input.stride()
                    || output.route.pointer_read
                        != samples[1 - direction].rings[link.input].writeback
                    || input.route.pointer_read
                        != samples[direction].rings[link.output + 2].writeback
                {
                    return Err(TopologyError::Geometry);
                }
            }
        }
        Ok(topology)
    }

    /// Numeric extent correspondence, not physical translation verification.
    #[must_use]
    pub const fn topology(&self) -> &Topology {
        &self.topology
    }

    /// Raw sequential samples of both original devices.
    #[must_use]
    pub const fn samples(&self) -> &[Progress; 2] {
        &self.samples
    }

    /// Both MLO admission gates have been closed, regardless of occupancy
    /// or whether local endpoint engines still report activity.
    #[must_use]
    pub fn admission_closed(&self) -> bool {
        self.samples
            .iter()
            .all(|sample| sample.input_enable & 6 == 0 && sample.output_enable & 0x600 == 0)
    }

    /// All original endpoints report local disable and idle, and the MLO
    /// input engines report idle. This still does not establish a fabric fence.
    #[must_use]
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
    #[must_use]
    pub fn empty_indicated(&self) -> bool {
        Self::empty_pair(&self.topology, [&self.samples[0], &self.samples[1]])
    }

    fn empty_pair(topology: &Topology, samples: [&Progress; 2]) -> bool {
        samples.iter().all(|sample| {
            sample
                .output_fifo
                .iter()
                .all(|fifo| fifo.trailing_zeros() >= 7)
                && sample
                    .endpoints
                    .iter()
                    .zip(sample.rings)
                    .all(|(endpoint, ring)| endpoint.empty(ring))
        }) && topology.links.iter().enumerate().all(|(direction, links)| {
            links.iter().flatten().all(|link| {
                samples[direction].rings[link.output + 2].state.head
                    == samples[1 - direction].rings[link.input].state.head
            })
        })
    }
}
