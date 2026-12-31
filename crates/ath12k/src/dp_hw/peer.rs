// SPDX-License-Identifier: GPL-2.0-only
//! Common firmware-owned MLO peer geometry and numeric address correlation.
//!
//! Neither endpoint occupancy nor numeric address equality proves physical
//! address translation, engine idle, or interconnect isolation.

use super::{device, observation::Error};

pub mod admission;
pub mod rxdma;
use crate::{
    srng_hw::{DmaRegion, ReadError, Readback, Register},
    transport::BootIdentity,
};

/// One firmware-owned inter-radio SRNG, including its firmware-owned DMA addresses.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Ring {
    /// Raw descriptor base low word.
    pub base_lsb: u32,
    /// Common SRNG geometry and cursors.
    pub state: Readback,
    /// Raw DMA pointer writeback address.
    pub writeback: u64,
}

/// Descriptor geometry independent of whether the local cursor registers
/// have been identified. No cursor values are invented for such endpoints.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DescriptorGeometry {
    /// Raw descriptor base low word.
    pub base_lsb: u32,
    /// Raw base high and ring size word.
    pub base_msb: u32,
    /// Raw local ring control word.
    pub misc: u32,
    /// Local DMA pointer writeback address.
    pub writeback: u64,
}

impl DescriptorGeometry {
    /// Decode the 40-bit descriptor address.
    #[must_use = "use the complete descriptor address when comparing the original allocation"]
    pub const fn address(self) -> u64 {
        (self.base_lsb as u64) | (((self.base_msb & 0xff) as u64) << 32)
    }

    /// The programmed ring size in 32-bit words.
    #[must_use = "use the programmed descriptor extent when validating ring geometry"]
    pub const fn words(self) -> u32 {
        (self.base_msb >> 8) & 0xffff
    }

    /// A disabled ring can still name an allocation.
    #[must_use = "retain rings that still name storage even when disabled"]
    pub const fn configured(self) -> bool {
        self.address() != 0 || self.words() != 0 || self.writeback != 0 || self.misc & 0x40 != 0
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

impl Ring {
    /// Retain the complete descriptor geometry without interpreting cursors.
    #[must_use = "retain the exact programmed descriptor geometry before comparing endpoints"]
    pub const fn geometry(self) -> DescriptorGeometry {
        DescriptorGeometry {
            base_lsb: self.base_lsb,
            base_msb: self.state.base_msb,
            misc: self.state.misc,
            writeback: self.writeback,
        }
    }

    /// Decode the 40-bit descriptor address.
    #[must_use = "use the complete descriptor address when comparing the original allocation"]
    pub const fn address(self) -> u64 {
        self.geometry().address()
    }

    /// Programmed descriptor words.
    #[must_use = "use the programmed descriptor extent when validating ring geometry"]
    pub const fn words(self) -> u32 {
        self.geometry().words()
    }

    /// Whether this ring still names storage.
    #[must_use = "retain rings that still name storage even when disabled"]
    pub const fn configured(self) -> bool {
        self.geometry().configured()
    }

    /// Decode the programmed extent, even if disabled.
    /// # Errors
    /// Invalid or incomplete geometry.
    pub const fn extent(self) -> Result<Option<DmaRegion>, TopologyError> {
        self.geometry().extent()
    }
}

pub(super) fn word<E>(
    read: &mut impl FnMut(Register) -> Result<u32, E>,
    offset: u32,
) -> Result<u32, Error<E>> {
    let register = device(offset);
    let value = read(register).map_err(|e| Error::Read(ReadError::Access(e)))?;
    if value == u32::MAX || value == 0xdead_c0de {
        return Err(Error::Read(ReadError::Unavailable(register)));
    }
    Ok(value)
}

fn read_geometry<E>(
    read: &mut impl FnMut(u32) -> Result<u32, E>,
    base: u32,
    writeback: u32,
) -> Result<DescriptorGeometry, E> {
    Ok(DescriptorGeometry {
        base_lsb: read(base)?,
        base_msb: read(base + 4)?,
        misc: read(base + 0x10)?,
        writeback: address(read, writeback)?,
    })
}

pub(super) fn read_ring<E>(
    read: &mut impl FnMut(Register) -> Result<u32, E>,
    base: u32,
    head: u32,
    writeback: u32,
) -> Result<Ring, Error<E>> {
    let mut read = |offset| word(read, offset);
    let geometry = read_geometry(&mut read, base, writeback)?;
    Ok(Ring {
        base_lsb: geometry.base_lsb,
        state: Readback {
            base_msb: geometry.base_msb,
            misc: geometry.misc,
            head: read(head)?,
            tail: read(head + 4)?,
        },
        writeback: geometry.writeback,
    })
}

fn local_extents<const N: usize>(
    rings: &[DescriptorGeometry; N],
) -> Result<[Option<DmaRegion>; N], TopologyError> {
    let mut extents = [None; N];
    for (extent, ring) in extents.iter_mut().zip(rings) {
        *extent = ring.extent()?;
    }
    for (i, first) in extents.iter().enumerate() {
        if let Some(first) = first {
            for second in extents[i + 1..].iter().flatten() {
                if first.address() < second.address() + u64::from(second.bytes())
                    && second.address() < first.address() + u64::from(first.bytes())
                {
                    return Err(TopologyError::Overlap);
                }
            }
        }
    }
    Ok(extents)
}

fn validate_endpoint(ring: Ring, endpoint: EndpointProgress) -> Result<(), TopologyError> {
    if !endpoint.geometry_valid(ring) || (!ring.configured() && endpoint.route.pointer_read != 0) {
        return Err(TopologyError::Geometry);
    }
    Ok(())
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
    pub(super) fn correlate_rings(
        boots: [BootIdentity; 2],
        sampled: [BootIdentity; 2],
        rings: [&[Ring; 4]; 2],
    ) -> Result<Self, TopologyError> {
        let geometry = rings.map(|rings| rings.map(Ring::geometry));
        Self::correlate_geometry(boots, sampled, [&geometry[0], &geometry[1]])
    }

    fn correlate_geometry(
        boots: [BootIdentity; 2],
        sampled: [BootIdentity; 2],
        rings: [&[DescriptorGeometry; 4]; 2],
    ) -> Result<Self, TopologyError> {
        if boots != sampled || boots[0].device == boots[1].device {
            return Err(TopologyError::Foreign);
        }
        let extents = [local_extents(rings[0])?, local_extents(rings[1])?];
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

fn address<E>(read: &mut impl FnMut(u32) -> Result<u32, E>, low: u32) -> Result<u64, E> {
    Ok(u64::from(read(low)?) | (u64::from(read(low + 4)?) << 32))
}

/// Local endpoint progress, sampled independently of WBM global activity.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EndpointProgress {
    /// Ring ID register (low byte is entry stride in words).
    pub id: u32,
    /// Available words (high half) and valid words (low half).
    pub status: u32,
    /// Independently programmed peer MMIO/writeback targets.
    pub route: PeerRoute,
}

impl EndpointProgress {
    /// Entry stride, in 32-bit words.
    #[must_use = "validate occupancy and cursor progress in the original descriptor units"]
    pub const fn stride(self) -> u32 {
        self.id & 0xff
    }

    /// Valid descriptor words.
    #[must_use = "check original valid descriptor words when proving empty occupancy"]
    pub const fn valid_words(self) -> u32 {
        self.status & 0xffff
    }

    /// Available descriptor words (excluding the reserved slot).
    #[must_use = "check available words against the original geometry and reserved slot"]
    pub const fn available_words(self) -> u32 {
        self.status >> 16
    }

    const fn descriptor_valid(self, geometry: DescriptorGeometry) -> bool {
        if !self.route.valid() {
            return false;
        }
        if !geometry.configured() {
            return self.id == 0 && self.status == 0 && self.route.pointer_read == 0;
        }
        let stride = self.stride();
        let size = geometry.words();
        self.route.doorbell != 0
            && self.route.pointer_read != 0
            && stride != 0
            && size > stride
            && size.is_multiple_of(stride)
            && self.valid_words().is_multiple_of(stride)
            && self.available_words().is_multiple_of(stride)
            && self.valid_words() + self.available_words() <= size - stride
    }

    pub(super) fn geometry_valid(self, ring: Ring) -> bool {
        if !self.descriptor_valid(ring.geometry()) {
            return false;
        }
        if !ring.configured() {
            return ring.state.head == 0 && ring.state.tail == 0;
        }
        [ring.state.head, ring.state.tail]
            .into_iter()
            .all(|cursor| cursor < ring.words() && cursor.is_multiple_of(self.stride()))
    }

    pub(super) const fn empty(self, ring: Ring) -> bool {
        self.valid_words() == 0
            && ring.state.cursors_equal()
            && (!ring.configured() || self.available_words() == ring.words() - self.stride())
    }
}

impl Topology {
    /// Correlate the full observed peer routes and ring geometry.
    ///
    /// # Errors
    /// Invalid geometry, mismatched routes, foreign boots or unpaired extents.
    pub fn correlate(
        boots: [BootIdentity; 2],
        sampled: [BootIdentity; 2],
        rings: [&[Ring; 4]; 2],
        endpoints: [&[EndpointProgress; 4]; 2],
    ) -> Result<Self, TopologyError> {
        let topology = Self::correlate_rings(boots, sampled, rings)?;
        for (rings, endpoints) in rings.into_iter().zip(endpoints) {
            for (endpoint, ring) in endpoints.iter().zip(rings) {
                validate_endpoint(*ring, *endpoint)?;
            }
        }
        let geometry = rings.map(|rings| rings.map(Ring::geometry));
        topology.validate_routes([&geometry[0], &geometry[1]], endpoints)?;
        Ok(topology)
    }

    fn validate_routes(
        &self,
        rings: [&[DescriptorGeometry; 4]; 2],
        endpoints: [&[EndpointProgress; 4]; 2],
    ) -> Result<(), TopologyError> {
        for (rings, endpoints) in rings.into_iter().zip(endpoints) {
            for (geometry, endpoint) in rings.iter().zip(endpoints) {
                if !endpoint.descriptor_valid(*geometry) {
                    return Err(TopologyError::Geometry);
                }
            }
        }
        for (direction, links) in self.links.iter().enumerate() {
            for link in links.iter().flatten() {
                let output = &endpoints[direction][link.output + 2];
                let input = &endpoints[1 - direction][link.input];
                if output.stride() != input.stride()
                    || output.route.pointer_read != rings[1 - direction][link.input].writeback
                    || input.route.pointer_read != rings[direction][link.output + 2].writeback
                {
                    return Err(TopologyError::Geometry);
                }
            }
        }
        Ok(())
    }

    /// Check queue occupancy and paired cursor equality, not engine idle.
    #[must_use = "check paired cursor and occupancy evidence without inferring engine idle"]
    pub(super) fn empty_indicated(
        &self,
        rings: [&[Ring; 4]; 2],
        endpoints: [&[EndpointProgress; 4]; 2],
    ) -> bool {
        rings.into_iter().zip(endpoints).all(|(rings, endpoints)| {
            endpoints
                .iter()
                .zip(rings)
                .all(|(endpoint, ring)| endpoint.empty(*ring))
        }) && self.links.iter().enumerate().all(|(direction, links)| {
            links.iter().flatten().all(|link| {
                rings[direction][link.output + 2].state.head
                    == rings[1 - direction][link.input].state.head
            })
        })
    }
}

fn read_endpoint_words<E>(
    read: &mut impl FnMut(u32) -> Result<u32, E>,
    base: u32,
) -> Result<EndpointProgress, E> {
    Ok(EndpointProgress {
        id: read(base + 8)?,
        status: read(base + 0xc)?,
        route: PeerRoute {
            doorbell: address(read, base + 0x7c)?,
            pointer_read: address(read, base + 0x84)?,
        },
    })
}

pub(super) fn read_endpoint<E>(
    read: &mut impl FnMut(Register) -> Result<u32, E>,
    base: u32,
) -> Result<EndpointProgress, Error<E>> {
    read_endpoint_words(&mut |offset| word(read, offset), base)
}

/// Original firmware-owned peer SRNGs of one powered radio.
/// The inventory preserves nonzero dormant doorbells and is not an idle token.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Inventory<const N: usize> {
    /// Original powered physical incarnation.
    pub boot: BootIdentity,
    /// Original descriptor extents and writebacks.
    pub rings: [Ring; N],
    /// Local occupancy, stride and peer address routes.
    pub endpoints: [EndpointProgress; N],
}

impl<const N: usize> Inventory<N> {
    fn read_layout<E>(
        boot: BootIdentity,
        layouts: [(u32, u32, u32); N],
        mut read: impl FnMut(Register) -> Result<u32, E>,
    ) -> Result<Self, Error<E>> {
        let mut rings = [Ring::default(); N];
        let mut endpoints = [EndpointProgress::default(); N];
        for (((base, head, writeback), ring), endpoint) in
            layouts.into_iter().zip(&mut rings).zip(&mut endpoints)
        {
            *ring = read_ring(&mut read, base, head, writeback)?;
            *endpoint = read_endpoint(&mut read, base)?;
        }
        Ok(Self {
            boot,
            rings,
            endpoints,
        })
    }

    /// Check only the local original geometry, including dormant routes.
    /// This does not claim that a remote producer has been identified.
    ///
    /// # Errors
    /// Malformed or overlapping local extents and invalid pointer routes.
    pub fn validate_local(&self) -> Result<(), TopologyError> {
        local_extents(&self.rings.map(Ring::geometry))?;
        for (ring, endpoint) in self.rings.iter().zip(&self.endpoints) {
            validate_endpoint(*ring, *endpoint)?;
        }
        Ok(())
    }
}

impl Inventory<4> {
    /// TQM IN1/IN2/OUT1/OUT2 layout, as used by the exact WBE1.4 PD1 and
    /// PD2 firmware and corroborated by the corrected physical inventory.
    ///
    /// # Errors
    /// Unavailable register, original mapping or malformed register layout.
    #[inline(never)]
    pub fn read_tqm<E>(
        boot: BootIdentity,
        chip: crate::ce_hw::Chip,
        read: impl FnMut(Register) -> Result<u32, E>,
    ) -> Result<Self, Error<E>> {
        let delta = match chip {
            crate::ce_hw::Chip::Ipq5332 => 0,
            crate::ce_hw::Chip::Qcn6432 => 4,
        };
        let layouts = [
            (0xa3_c504, 0xa3_f040, 0x1c),
            (0xa3_c594, 0xa3_f048, 0x1c),
            (0xa3_c624, 0xa3_f050, 0x14),
            (0xa3_c6b4, 0xa3_f058, 0x14),
        ]
        .map(|(base, head, offset)| (base + delta, head, base + delta + offset));
        Self::read_layout(boot, layouts, read)
    }

    /// Correlate both original TQM inventories and pointer routes.
    ///
    /// # Errors
    /// Invalid or unpaired numeric geometry, route or boot identity.
    pub fn correlate(
        boots: [BootIdentity; 2],
        samples: [&Self; 2],
    ) -> Result<Topology, TopologyError> {
        Topology::correlate(
            boots,
            [samples[0].boot, samples[1].boot],
            [&samples[0].rings, &samples[1].rings],
            [&samples[0].endpoints, &samples[1].endpoints],
        )
    }
    /// Validate the two inventories and check their queue occupancy.
    /// An empty pair is not an engine-idle indication.
    ///
    /// # Errors
    /// Invalid or unpaired numeric geometry, route or boot identity.
    pub fn empty_indicated(
        boots: [BootIdentity; 2],
        samples: [&Self; 2],
    ) -> Result<bool, TopologyError> {
        Ok(Self::correlate(boots, samples)?.empty_indicated(
            [&samples[0].rings, &samples[1].rings],
            [&samples[0].endpoints, &samples[1].endpoints],
        ))
    }
}

impl Inventory<2> {
    /// REO MLO ingress rings. RXDMA peer producer geometry is not included.
    ///
    /// # Errors
    /// Unavailable register, original mapping or malformed register layout.
    #[inline(never)]
    pub fn read_reo<E>(
        boot: BootIdentity,
        read: impl FnMut(Register) -> Result<u32, E>,
    ) -> Result<Self, Error<E>> {
        Self::read_layout(
            boot,
            [
                (0xa3_8110, 0xa3_b008, 0xa3_812c),
                (0xa3_81a0, 0xa3_b010, 0xa3_81bc),
            ],
            read,
        )
    }
}
