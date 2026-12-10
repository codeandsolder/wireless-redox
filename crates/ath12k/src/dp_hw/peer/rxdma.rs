// SPDX-License-Identifier: GPL-2.0-only
//! Firmware-owned RXDMA MLO producer geometry, read through WLFW diagnostic
//! requests.
//!
//! These register addresses are not host-accessible MMIO routes.
//! The live peer cursor register identities are not established; neither
//! invented cursor values nor an idle/retirement witness are returned.

use super::{
    DescriptorGeometry, EndpointProgress, Inventory, Ring, Topology, TopologyError, local_extents,
    read_endpoint_words, read_geometry,
};
use crate::{
    qmi::diagnostic::{MloRing, RegisterWord},
    transport::BootIdentity,
};

/// RXDMA MLO producer ring bases, corroborated by WBE1.4 PD1 and PD2
/// firmware and standard WLFW diagnostic readback on both physical radios.
const OUTPUTS: [MloRing; 2] = [MloRing::RxDmaOut1, MloRing::RxDmaOut2];
pub mod admission;

/// Failure to read one firmware-owned register.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadError<E> {
    /// The original firmware diagnostic transaction failed.
    Access(E),
    /// Firmware returned an inaccessible MMIO sentinel.
    Unavailable(RegisterWord),
    /// Invalid offset for the common diagnostic address domain.
    Address(u32),
}

fn word<E>(
    read: &mut impl FnMut(RegisterWord) -> Result<u32, E>,
    offset: u32,
) -> Result<u32, ReadError<E>> {
    let register = RegisterWord::new(offset).ok_or(ReadError::Address(offset))?;
    let value = read(register).map_err(ReadError::Access)?;
    if matches!(value, u32::MAX | 0xdead_c0de) {
        return Err(ReadError::Unavailable(register));
    }
    Ok(value)
}

/// Original firmware-owned RXDMA MLO outputs, in OUT1/OUT2 order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Producers {
    /// Original powered physical incarnation.
    pub boot: BootIdentity,
    /// Descriptor address/size, local control and DMA writeback.
    pub geometry: [DescriptorGeometry; 2],
    /// Local occupancy, stride and independently programmed peer routes.
    pub endpoints: [EndpointProgress; 2],
    /// Original MLO engine configuration words.
    pub engines: [u32; 2],
}

impl Producers {
    /// Read both producer geometries using the original firmware command
    /// lane, never the host MMIO mapping. The caller must correlate every
    /// diagnostic response with that lane and retain the powered boot.
    ///
    /// # Errors
    /// Unavailable register, invalid address or failed diagnostic request.
    #[inline(never)]
    pub fn read<E>(
        boot: BootIdentity,
        mut read: impl FnMut(RegisterWord) -> Result<u32, E>,
    ) -> Result<Self, ReadError<E>> {
        let mut geometry = [DescriptorGeometry::default(); 2];
        let mut endpoints = [EndpointProgress::default(); 2];
        let mut engines = [0; 2];
        let mut read = |offset| word(&mut read, offset);
        for (index, ring) in OUTPUTS.into_iter().enumerate() {
            let base = ring.base();
            geometry[index] = read_geometry(&mut read, base, ring.writeback())?;
            endpoints[index] = read_endpoint_words(&mut read, base)?;
            engines[index] = read(base + 0x74)?;
        }
        Ok(Self {
            boot,
            geometry,
            endpoints,
            engines,
        })
    }

    /// Check the local descriptor and route geometry without interpreting
    /// the unqualified RXDMA cursor registers.
    ///
    /// # Errors
    /// Invalid or overlapping storage or invalid endpoint route.
    pub fn validate_local(&self) -> Result<(), TopologyError> {
        local_extents(&self.geometry)?;
        for (geometry, endpoint) in self.geometry.iter().zip(self.endpoints) {
            if !endpoint.descriptor_valid(*geometry) {
                return Err(TopologyError::Geometry);
            }
        }
        Ok(())
    }

    /// Correlate RXDMA outputs with the opposite radio's REO inputs.
    /// Matching numeric extents and reciprocal writebacks do not establish
    /// address translation, producer stop, cache flush or interconnect idle.
    ///
    /// # Errors
    /// Foreign boot, invalid geometry, unpaired extent or mismatched route.
    pub fn correlate(
        boots: [BootIdentity; 2],
        producers: [&Self; 2],
        inputs: [&Inventory<2>; 2],
    ) -> Result<Topology, TopologyError> {
        if producers.map(|sample| sample.boot) != boots || inputs.map(|sample| sample.boot) != boots
        {
            return Err(TopologyError::Foreign);
        }
        for input in inputs {
            input.validate_local()?;
        }
        let geometry = core::array::from_fn::<_, 2, _>(|index| {
            let [a, b] = inputs[index].rings.map(Ring::geometry);
            let [c, d] = producers[index].geometry;
            [a, b, c, d]
        });
        let endpoints = core::array::from_fn::<_, 2, _>(|index| {
            let [a, b] = inputs[index].endpoints;
            let [c, d] = producers[index].endpoints;
            [a, b, c, d]
        });
        let geometry = [&geometry[0], &geometry[1]];
        let topology = Topology::correlate_geometry(boots, boots, geometry)?;
        topology.validate_routes(geometry, [&endpoints[0], &endpoints[1]])?;
        Ok(topology)
    }
}
