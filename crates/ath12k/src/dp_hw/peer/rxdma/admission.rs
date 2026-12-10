// SPDX-License-Identifier: GPL-2.0-only
//! Source-first local MLO admission control across the original Wave7 pair.
//!
//! Every pre-OFF operation uses the original WLFW lane. After OFF only the
//! REO side can be independently reobserved through host UMAC. This is not
//! a proof of RXDMA post-OFF persistence, engine idle, or fabric isolation.

use super::{ReadError, word};
use crate::{
    ce_hw::Chip,
    dp_hw::{observation, peer},
    firmware_boot::Off,
    qmi::diagnostic::{MloEnable, MloRing, RegisterWord},
    qmi_session::Identity,
    srng_hw::Register,
    transport::BootIdentity,
};

/// One local endpoint without fabricated cursor registers.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Endpoint {
    /// Descriptor storage and local control.
    pub geometry: peer::DescriptorGeometry,
    /// Occupancy and original peer routes.
    pub progress: peer::EndpointProgress,
    /// MLO engine register, including state machine 3.
    pub engine: u32,
}

impl Endpoint {
    fn read<E>(ring: MloRing, read: &mut impl FnMut(u32) -> Result<u32, E>) -> Result<Self, E> {
        let base = ring.base();
        Ok(Self {
            geometry: peer::read_geometry(read, base, ring.writeback())?,
            progress: peer::read_endpoint_words(read, base)?,
            engine: read(base + 0x74)?,
        })
    }

    const fn eligible(self, ring: MloRing) -> bool {
        if self.geometry.misc & 0x3f00 != 0
            || self.engine & 0x180 != 0
            || !self.progress.descriptor_valid(self.geometry)
        {
            return false;
        }
        if self.geometry.configured() {
            MloEnable::new(ring, self.geometry.misc, false).is_some()
                && self.progress.valid_words() == 0
                && self.progress.available_words() == self.geometry.words() - self.progress.stride()
        } else {
            self.geometry.misc & 0x40 == 0
        }
    }

    const fn enabled(self) -> bool {
        self.geometry.misc & 0x40 != 0
    }

    fn same_original(self, original: Self) -> bool {
        let mut current = self;
        current.geometry.misc &= !0xc0;
        let mut baseline = original;
        baseline.geometry.misc &= !0xc0;
        current == baseline
    }
}

/// All four local endpoints through the original firmware diagnostic lane.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Sample {
    /// Original physical incarnation.
    pub boot: BootIdentity,
    /// RXDMA OUT1/OUT2 then REO IN1/IN2.
    pub endpoints: [Endpoint; 4],
}

impl Sample {
    /// Sample only through the live firmware diagnostic command lane.
    ///
    /// # Errors
    /// Invalid or inaccessible diagnostic address or failed read transaction.
    pub fn read<E>(
        boot: BootIdentity,
        mut read: impl FnMut(RegisterWord) -> Result<u32, E>,
    ) -> Result<Self, ReadError<E>> {
        let mut endpoints = [Endpoint::default(); 4];
        for (ring, endpoint) in MloRing::ALL.into_iter().zip(&mut endpoints) {
            *endpoint = Endpoint::read(ring, &mut |offset| word(&mut read, offset))?;
        }
        Ok(Self { boot, endpoints })
    }
}

/// The independently host-accessible REO half of the same original inventory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReoSample {
    /// Original powered physical incarnation.
    pub boot: BootIdentity,
    /// REO IN1/IN2 only; no RXDMA post-OFF read is implied.
    pub endpoints: [Endpoint; 2],
}

impl ReoSample {
    /// Read REO through the original qualified UMAC mapping.
    ///
    /// # Errors
    /// Missing or unavailable original powered MMIO.
    pub fn read<E>(
        boot: BootIdentity,
        mut read: impl FnMut(Register) -> Result<u32, E>,
    ) -> Result<Self, observation::Error<E>> {
        let mut endpoints = [Endpoint::default(); 2];
        for (ring, endpoint) in [MloRing::ReoIn1, MloRing::ReoIn2]
            .into_iter()
            .zip(&mut endpoints)
        {
            *endpoint = Endpoint::read(ring, &mut |offset| peer::word(&mut read, offset))?;
        }
        Ok(Self { boot, endpoints })
    }
}

/// An operation for exactly one original firmware service.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Operation {
    /// Original radio index in group order.
    pub member: usize,
    /// Original WLFW service incarnation.
    pub origin: Identity,
    /// The one qualified enable change.
    pub control: MloEnable,
}

/// Admission validation or held-gate failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Invalid or foreign topology.
    Topology(peer::TopologyError),
    /// Original descriptor geometry, route or sampled engine state changed.
    Changed,
    /// Queue occupancy or state machines do not permit the next operation.
    Busy,
    /// Unexpected enable state or missing previous readback.
    NotHeld,
    /// Foreign or missing original OFF acknowledgment.
    Off,
}

/// Retained original pre-OFF ring admission owner.
///
/// The caller closes host/MAC admission and holds the paired TQM gate and
/// original group serialization before driving this session. A returned
/// operation remains pending until actual readback; never discard the owner
/// on an uncertain firmware command or replace its underlying allocations.
#[derive(Debug)]
pub struct Session {
    origins: [Identity; 2],
    original: [Sample; 2],
    closed: [u8; 2],
    pending: Option<Operation>,
}

// Validate borrowed geometry in a separate frame, without copying the
// complete original endpoint inventory into a reordered temporary.
#[inline(never)]
fn validate_original(origins: [Identity; 2], original: &[Sample; 2]) -> Result<(), Error> {
    let boots = origins.map(|origin| origin.boot);
    let sampled = [original[0].boot, original[1].boot];
    // Topology expects inputs followed by outputs.
    let order = [2, 3, 0, 1];
    let geometry = original
        .each_ref()
        .map(|sample| order.map(|index| sample.endpoints[index].geometry));
    let progress = original
        .each_ref()
        .map(|sample| order.map(|index| sample.endpoints[index].progress));
    let topology = peer::Topology::correlate_geometry(boots, sampled, [&geometry[0], &geometry[1]])
        .map_err(Error::Topology)?;
    topology
        .validate_routes([&geometry[0], &geometry[1]], [&progress[0], &progress[1]])
        .map_err(Error::Topology)?;
    for sample in original {
        for (ring, endpoint) in MloRing::ALL.into_iter().zip(sample.endpoints) {
            if !endpoint.eligible(ring) {
                return Err(Error::Busy);
            }
            if endpoint.enabled() != endpoint.geometry.configured() {
                return Err(Error::NotHeld);
            }
        }
    }
    Ok(())
}

impl Session {
    /// Establish the complete original geometry before the first write.
    ///
    /// # Errors
    /// Invalid peer correspondence, foreign boot, busy or disabled ring.
    pub fn new(origins: [Identity; 2], original: [Sample; 2]) -> Result<Self, Error> {
        validate_original(origins, &original)?;
        Ok(Self {
            origins,
            original,
            closed: [0; 2],
            pending: None,
        })
    }

    /// The pre-OFF operation still awaiting independent readback.
    #[must_use]
    pub const fn pending(&self) -> Option<Operation> {
        self.pending
    }

    fn configured(&self, member: usize) -> u8 {
        self.original[member]
            .endpoints
            .iter()
            .enumerate()
            .fold(0, |mask, (index, endpoint)| {
                mask | (u8::from(endpoint.geometry.configured()) << index)
            })
    }

    /// All original local gates have been sampled closed, before OFF.
    #[must_use]
    pub fn complete(&self) -> bool {
        self.pending.is_none() && self.closed == [self.configured(0), self.configured(1)]
    }

    /// Recheck both original inventories and obtain the next single write.
    ///
    /// The current sample must follow any previous write. No second write
    /// is returned while its readback is missing, and prior closure must
    /// remain held. Source endpoints are disabled before any consumer.
    ///
    /// # Errors
    /// Changed geometry, busy engine, foreign boot or missing held readback.
    pub fn next(&mut self, current: &[Sample; 2]) -> Result<Option<Operation>, Error> {
        let mut closed = self.closed;
        if let Some(operation) = self.pending {
            let index = MloRing::ALL
                .iter()
                .position(|&ring| ring == operation.control.ring())
                .ok_or(Error::Changed)?;
            closed[operation.member] |= 1 << index;
        }
        for (member, sample) in current.iter().enumerate() {
            if sample.boot != self.origins[member].boot {
                return Err(Error::Topology(peer::TopologyError::Foreign));
            }
            for (index, (ring, endpoint)) in
                MloRing::ALL.into_iter().zip(sample.endpoints).enumerate()
            {
                if !endpoint.eligible(ring) {
                    return Err(Error::Busy);
                }
                if !endpoint.same_original(self.original[member].endpoints[index]) {
                    return Err(Error::Changed);
                }
                let enabled = endpoint.geometry.configured() && closed[member] & (1 << index) == 0;
                if endpoint.enabled() != enabled {
                    return Err(Error::NotHeld);
                }
            }
        }
        self.closed = closed;
        self.pending = None;
        for (index, ring) in MloRing::ALL.into_iter().enumerate() {
            for (member, sample) in current.iter().enumerate() {
                let endpoint = sample.endpoints[index];
                if endpoint.enabled() {
                    let control = MloEnable::new(ring, endpoint.geometry.misc, false)
                        .ok_or(Error::Changed)?;
                    let operation = Operation {
                        member,
                        origin: self.origins[member],
                        control,
                    };
                    self.pending = Some(operation);
                    return Ok(Some(operation));
                }
            }
        }
        Ok(None)
    }

    /// Recheck the independent REO half after both original OFF replies.
    ///
    /// Success proves only the REO local enable and sampled drain predicate;
    /// RXDMA is no longer observable through WLFW.
    ///
    /// # Errors
    /// Incomplete pre-OFF admission, foreign OFF or changed REO geometry.
    pub fn verify_reo_after_off(
        &self,
        off: [Off; 2],
        current: &[ReoSample; 2],
    ) -> Result<(), Error> {
        if !self.complete() {
            return Err(Error::NotHeld);
        }
        for (member, (ack, chip)) in off
            .into_iter()
            .zip([Chip::Ipq5332, Chip::Qcn6432])
            .enumerate()
        {
            if ack.identity() != self.origins[member] || ack.chip() != chip {
                return Err(Error::Off);
            }
        }
        self.verify_reo(current)
    }

    /// Recheck just REO using the original geometry after pre-OFF closure.
    ///
    /// # Errors
    /// Missing pre-OFF closure or foreign/changed/reopened REO endpoints.
    pub fn verify_reo(&self, current: &[ReoSample; 2]) -> Result<(), Error> {
        if !self.complete() {
            return Err(Error::NotHeld);
        }
        for (member, sample) in current.iter().enumerate() {
            if sample.boot != self.origins[member].boot {
                return Err(Error::Topology(peer::TopologyError::Foreign));
            }
            for (index, (ring, endpoint)) in [MloRing::ReoIn1, MloRing::ReoIn2]
                .into_iter()
                .zip(sample.endpoints)
                .enumerate()
            {
                if !endpoint.eligible(ring) {
                    return Err(Error::Busy);
                }
                if !endpoint.same_original(self.original[member].endpoints[index + 2]) {
                    return Err(Error::Changed);
                }
                if endpoint.enabled() {
                    return Err(Error::NotHeld);
                }
            }
        }
        Ok(())
    }
}
