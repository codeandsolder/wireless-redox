// SPDX-License-Identifier: GPL-2.0-only
//! Source-first local peer MLO admission control across the original Wave7 pair.
//!
//! Every pre-OFF operation uses the original WLFW lane. After OFF only the
//! REO side of RXDMA/REO and both TQM endpoints can be reobserved through host UMAC. This is not
//! a proof of RXDMA post-OFF persistence, engine idle, or fabric isolation.

use super::rxdma::{ReadError, word};

pub mod fetch;
use crate::{
    ce_hw::Chip,
    dp_hw::{observation, peer},
    firmware_boot::Off,
    qmi::diagnostic::{MloEnable, MloRing, PeerMlo, RegisterWord},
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
            engine: read(ring.engine().offset())?,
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

    // Firmware can initialize a doorbell destination independently of
    // descriptor allocation. A wholly dormant endpoint has no enabled
    // ring, descriptor storage, cursor-fetch target or configured engine.
    // Keep the raw route in the inventory, but do not mistake it for a
    // change to an admitted allocation or live peer link.
    const fn dormant_doorbell(&self) -> bool {
        !self.geometry.configured()
            && self.geometry.misc & 0x3f00 == 0
            && self.progress.descriptor_valid(self.geometry)
            && self.engine == 0
    }

    // Compare the retained original configuration independently of the
    // enable/idle bits, which have their own admission checks.
    #[inline(never)]
    fn difference(&self, original: &Self) -> Option<EndpointDifference> {
        let fields = [
            (
                EndpointField::BaseLow,
                u64::from(original.geometry.base_lsb),
                u64::from(self.geometry.base_lsb),
            ),
            (
                EndpointField::BaseSize,
                u64::from(original.geometry.base_msb),
                u64::from(self.geometry.base_msb),
            ),
            (
                EndpointField::Misc,
                u64::from(original.geometry.misc & !0xc0),
                u64::from(self.geometry.misc & !0xc0),
            ),
            (
                EndpointField::Writeback,
                original.geometry.writeback,
                self.geometry.writeback,
            ),
            (
                EndpointField::RingId,
                u64::from(original.progress.id),
                u64::from(self.progress.id),
            ),
            (
                EndpointField::Occupancy,
                u64::from(original.progress.status),
                u64::from(self.progress.status),
            ),
            (
                EndpointField::Doorbell,
                original.progress.route.doorbell,
                self.progress.route.doorbell,
            ),
            (
                EndpointField::PointerRead,
                original.progress.route.pointer_read,
                self.progress.route.pointer_read,
            ),
            (
                EndpointField::Engine,
                u64::from(original.engine),
                u64::from(self.engine),
            ),
        ];
        let dormant = original.dormant_doorbell() && self.dormant_doorbell();
        fields.into_iter().find_map(|(field, original, observed)| {
            (original != observed && !(dormant && field == EndpointField::Doorbell)).then_some(
                EndpointDifference {
                    field,
                    original,
                    observed,
                },
            )
        })
    }

    #[inline(never)]
    fn verify(
        &self,
        original: &Self,
        member: usize,
        ring: MloRing,
        enabled: bool,
    ) -> Result<(), Error> {
        if !self.eligible(ring) {
            return Err(Error::Busy);
        }
        if let Some(difference) = self.difference(original) {
            return Err(Error::Changed {
                member,
                ring,
                difference,
            });
        }
        if self.enabled() != enabled {
            return Err(Error::NotHeld);
        }
        Ok(())
    }
}

/// All four local endpoints through the original firmware diagnostic lane.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Sample {
    /// Original physical incarnation.
    pub boot: BootIdentity,
    /// Original chip layout.
    pub chip: Chip,
    /// The peer link family.
    pub family: PeerMlo,
    /// Producers OUT1/OUT2 then consumers IN1/IN2.
    pub endpoints: [Endpoint; 4],
}

impl Sample {
    /// Sample only through the live firmware diagnostic command lane.
    ///
    /// # Errors
    /// Invalid or inaccessible diagnostic address or failed read transaction.
    pub fn read<E>(
        boot: BootIdentity,
        chip: Chip,
        family: PeerMlo,
        mut read: impl FnMut(RegisterWord) -> Result<u32, E>,
    ) -> Result<Self, ReadError<E>> {
        let mut endpoints = [Endpoint::default(); 4];
        for (ring, endpoint) in family.rings(chip).into_iter().zip(&mut endpoints) {
            *endpoint = Endpoint::read(ring, &mut |offset| word(&mut read, offset))?;
        }
        Ok(Self {
            boot,
            chip,
            family,
            endpoints,
        })
    }
}

/// The original endpoints that are accessible through host UMAC.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostEndpoints {
    /// REO IN1/IN2 only; no RXDMA post-OFF access is implied.
    Reo([Endpoint; 2]),
    /// Both TQM outputs and both inputs, in source-first order.
    Tqm([Endpoint; 4]),
}

/// Independent post-OFF readback on the original powered member.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostSample {
    /// Original powered physical incarnation.
    pub boot: BootIdentity,
    /// Original chip layout.
    pub chip: Chip,
    /// The independently accessible endpoints.
    pub endpoints: HostEndpoints,
}

impl HostSample {
    /// Read the host-accessible endpoints through original qualified UMAC.
    ///
    /// # Errors
    /// Missing or unavailable original powered MMIO.
    pub fn read<E>(
        boot: BootIdentity,
        chip: Chip,
        family: PeerMlo,
        mut read: impl FnMut(Register) -> Result<u32, E>,
    ) -> Result<Self, observation::Error<E>> {
        let rings = family.rings(chip);
        let mut read = |offset| peer::word(&mut read, offset);
        let endpoints = match family {
            PeerMlo::RxDmaReo => HostEndpoints::Reo([
                Endpoint::read(rings[2], &mut read)?,
                Endpoint::read(rings[3], &mut read)?,
            ]),
            PeerMlo::Tqm => HostEndpoints::Tqm([
                Endpoint::read(rings[0], &mut read)?,
                Endpoint::read(rings[1], &mut read)?,
                Endpoint::read(rings[2], &mut read)?,
                Endpoint::read(rings[3], &mut read)?,
            ]),
        };
        Ok(Self {
            boot,
            chip,
            endpoints,
        })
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

/// Original endpoint field that differs from its admitted value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EndpointField {
    /// Descriptor address low word.
    BaseLow,
    /// Descriptor high address and size word.
    BaseSize,
    /// MISC excluding separately checked enable and idle.
    Misc,
    /// Local DMA writeback address.
    Writeback,
    /// Ring ID and descriptor stride.
    RingId,
    /// Available and valid word counts.
    Occupancy,
    /// Peer doorbell route.
    Doorbell,
    /// Peer pointer-fetch route.
    PointerRead,
    /// MLO engine register.
    Engine,
}

/// Exact original and observed values for a changed endpoint field.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EndpointDifference {
    /// Changed field.
    pub field: EndpointField,
    /// Original admitted value.
    pub original: u64,
    /// Observed value.
    pub observed: u64,
}

/// Admission validation or held-gate failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Invalid or foreign topology.
    Topology(peer::TopologyError),
    /// Original descriptor geometry, route or sampled engine state changed.
    Changed {
        /// Original member in group order.
        member: usize,
        /// Original local ring.
        ring: MloRing,
        /// Exact first changed field.
        difference: EndpointDifference,
    },
    /// A retained operation no longer names an original local ring.
    PendingRing,
    /// A sampled enabled endpoint has an unsupported control word.
    Control,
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
    expected_engine: [[u32; 4]; 2],
    pending: Option<Operation>,
}

// Validate borrowed geometry in a separate frame, without copying the
// complete original endpoint inventory into a reordered temporary.
#[inline(never)]
fn validate_original(origins: [Identity; 2], original: &[Sample; 2]) -> Result<(), Error> {
    let family = original[0].family;
    if original[1].family != family
        || original.each_ref().map(|sample| sample.chip) != [Chip::Ipq5332, Chip::Qcn6432]
    {
        return Err(Error::Topology(peer::TopologyError::Foreign));
    }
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
        for (ring, endpoint) in family.rings(sample.chip).into_iter().zip(sample.endpoints) {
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
    pub fn new(origins: [Identity; 2], original: &[Sample; 2]) -> Result<Self, Error> {
        validate_original(origins, original)?;
        Ok(Self {
            origins,
            original: *original,
            closed: [0; 2],
            expected_engine: original
                .each_ref()
                .map(|sample| sample.endpoints.map(|endpoint| endpoint.engine)),
            pending: None,
        })
    }

    /// Original retained endpoint inventory, for diagnosis without re-reading
    /// or replacing any hardware owner.
    #[must_use = "diagnose against the original retained endpoints"]
    pub const fn original(&self) -> &[Sample; 2] {
        &self.original
    }

    /// The pre-OFF operation still awaiting independent readback.
    #[must_use = "retain the original operation until independent readback"]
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
    #[must_use = "require every original configured local gate sampled closed before OFF"]
    pub fn complete(&self) -> bool {
        self.pending.is_none() && self.closed == [self.configured(0), self.configured(1)]
    }

    fn verify_endpoint(
        &self,
        endpoint: &Endpoint,
        member: usize,
        index: usize,
        ring: MloRing,
        enabled: bool,
        expected_engine: &[u32; 4],
    ) -> Result<(), Error> {
        let mut expected = self.original[member].endpoints[index];
        expected.engine = expected_engine[index];
        endpoint.verify(&expected, member, ring, enabled)
    }

    fn verify_current(
        &self,
        current: &[Sample; 2],
        closed: [u8; 2],
        expected_engine: &[[u32; 4]; 2],
    ) -> Result<(), Error> {
        for (member, sample) in current.iter().enumerate() {
            self.verify_current_member(member, sample, closed[member], &expected_engine[member])?;
        }
        Ok(())
    }

    fn verify_current_member(
        &self,
        member: usize,
        sample: &Sample,
        closed: u8,
        expected_engine: &[u32; 4],
    ) -> Result<(), Error> {
        let original = self
            .original
            .get(member)
            .ok_or(Error::Topology(peer::TopologyError::Foreign))?;
        if sample.boot != self.origins[member].boot
            || sample.chip != original.chip
            || sample.family != original.family
        {
            return Err(Error::Topology(peer::TopologyError::Foreign));
        }
        for (index, (ring, endpoint)) in sample
            .family
            .rings(sample.chip)
            .into_iter()
            .zip(&sample.endpoints)
            .enumerate()
        {
            let enabled = endpoint.geometry.configured() && closed & (1 << index) == 0;
            self.verify_endpoint(endpoint, member, index, ring, enabled, expected_engine)?;
        }
        Ok(())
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
            let original = &self.original[operation.member];
            let index = original
                .family
                .rings(original.chip)
                .iter()
                .position(|&ring| ring == operation.control.ring())
                .ok_or(Error::PendingRing)?;
            closed[operation.member] |= 1 << index;
        }
        self.verify_current(current, closed, &self.expected_engine)?;
        self.closed = closed;
        self.pending = None;
        for index in 0..4 {
            for (member, sample) in current.iter().enumerate() {
                let ring = sample.family.rings(sample.chip)[index];
                let endpoint = sample.endpoints[index];
                if endpoint.enabled() {
                    let control = MloEnable::new(ring, endpoint.geometry.misc, false)
                        .ok_or(Error::Control)?;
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

    /// Recheck the independently accessible endpoints after original OFF replies.
    ///
    /// Success proves only the local enable and sampled drain predicate;
    /// RXDMA is no longer observable through WLFW.
    ///
    /// # Errors
    /// Incomplete pre-OFF admission, foreign OFF or changed REO geometry.
    pub fn verify_host_after_off(
        &self,
        off: [Off; 2],
        current: &[HostSample; 2],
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
        self.verify_host(current)
    }

    /// Recheck host-accessible endpoints against the original geometry.
    ///
    /// # Errors
    /// Missing pre-OFF closure or foreign/changed/reopened REO endpoints.
    pub fn verify_host(&self, current: &[HostSample; 2]) -> Result<(), Error> {
        if !self.complete() {
            return Err(Error::NotHeld);
        }
        for (member, sample) in current.iter().enumerate() {
            let original = &self.original[member];
            if sample.boot != self.origins[member].boot || sample.chip != original.chip {
                return Err(Error::Topology(peer::TopologyError::Foreign));
            }
            let (start, endpoints): (usize, &[Endpoint]) =
                match (&sample.endpoints, original.family) {
                    (HostEndpoints::Reo(rings), PeerMlo::RxDmaReo) => (2, rings),
                    (HostEndpoints::Tqm(rings), PeerMlo::Tqm) => (0, rings),
                    _ => return Err(Error::Topology(peer::TopologyError::Foreign)),
                };
            let rings = original.family.rings(original.chip);
            for (index, endpoint) in endpoints.iter().copied().enumerate() {
                let index = index + start;
                self.verify_endpoint(
                    &endpoint,
                    member,
                    index,
                    rings[index],
                    false,
                    &self.expected_engine[member],
                )?;
            }
        }
        Ok(())
    }
}
