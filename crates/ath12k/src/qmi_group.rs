// SPDX-License-Identifier: GPL-2.0-only
//! Group-wide boot discovery and MLO capability intersection.
//!
//! The inventory is fixed for one group incarnation. All registered PHY
//! observations must belong to that inventory. A lost service invalidates
//! the whole barrier before any further host capability publication.

use core::num::NonZeroU8;

use crate::{
    platform_lifecycle::{Inventory, MAX_DEVICES, Recovery},
    qmi::FirmwareResult,
    qmi_boot::{PhyResponse, RegistrationResponse},
    qmi_host::{self, Chip, MAX_CHIPS, MloMember, Topology},
    qmi_session::Identity,
};

/// Platform inventory for a single currently connected WLFW service.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Member {
    /// Exact current QRTR service identity.
    pub origin: Identity,
    /// Stable physical descriptor-device index, independent of chip ID and WSI order.
    pub device_index: u8,
    /// Firmware chip identifier.
    pub chip_id: u8,
    /// Position in the WSI hardware-link ordering.
    pub wsi_index: u8,
    /// Radio count from the platform profile if PHY discovery is unavailable.
    pub default_radios: NonZeroU8,
    /// Firmware-image feature IE; absent on firmware using QMI capability.
    pub firmware_mlo: Option<bool>,
    /// Maximum peers advertised in this member's host MLO capabilities.
    pub max_peers: u16,
}

/// Source of the radio count used by the group capability barrier.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RadioSource {
    /// Accepted PHY response supplied an explicit radio count.
    Firmware,
    /// Firmware omitted the count; use the hardware profile.
    ProfileMissing,
    /// Firmware rejected PHY discovery; use the hardware profile.
    ProfileRejected(FirmwareResult),
}

/// Validated discovery result for one current service.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Observation {
    /// Effective physical radio count.
    pub radios: NonZeroU8,
    /// Source of the effective radio count.
    pub source: RadioSource,
    /// Single-chip MLO capability from the PHY response.
    pub single_chip_mlo: bool,
    /// Board identifier reported by successful PHY discovery.
    pub board_id: Option<u32>,
}

/// Group capability-admission state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    /// Waiting for all expected service observations.
    Collecting,
    /// Complete capability intersection is sealed.
    Ready,
    /// A current service disappeared; the whole group must recover.
    Invalidated,
}

/// Rejected group inventory, discovery result or capability transition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Firmware chip or hardware-link topology is invalid.
    Topology(qmi_host::Error),
    /// Services do not exactly cover the current physical boot inventory.
    InventoryMismatch,
    /// A descriptor-device index is out of range or assigned twice.
    InvalidDeviceIndex,
    /// QRTR service identity is not part of the current group.
    UnknownService,
    /// The capability barrier is no longer collecting or ready as required.
    Inactive(Status),
    /// Firmware declined the required indication registration.
    RegistrationRejected(FirmwareResult),
    /// A successful PHY response reports zero radios.
    ZeroRadios,
    /// A second observation contradicts the accepted result.
    ConflictingObservation,
    /// Not all physical members have completed discovery.
    Incomplete,
}

#[derive(Clone, Copy, Debug)]
enum State {
    Collecting,
    Ready(Option<Topology>),
    Invalidated,
}

/// Fixed-capacity group barrier; service loss cannot be repaired in place.
#[derive(Debug)]
pub struct Group {
    id: u8,
    physical: Inventory,
    count: usize,
    members: [Option<Member>; MAX_CHIPS],
    observations: [Option<Observation>; MAX_CHIPS],
    test_mode: bool,
    state: State,
}

impl Group {
    /// Bind the complete physical inventory to current service incarnations.
    ///
    /// # Errors
    /// Requires exact membership of the pre-existing platform inventory, unique
    /// device indices and chip IDs, and valid WSI ordering.
    pub fn new(
        id: u8,
        physical: &Inventory,
        members: &[Member],
        test_mode: bool,
    ) -> Result<Self, Error> {
        if members.len() != physical.boots().iter().flatten().count() {
            return Err(Error::InventoryMismatch);
        }
        let count =
            u8::try_from(members.len()).map_err(|_| Error::Topology(qmi_host::Error::ChipCount))?;
        let mut inventory = [None; MAX_CHIPS];
        let mut boots = [None; MAX_DEVICES];
        for (index, member) in members.iter().enumerate() {
            if member.chip_id == u8::MAX {
                return Err(Error::Topology(qmi_host::Error::InvalidChip(
                    member.chip_id,
                )));
            }
            if member.wsi_index >= count {
                return Err(Error::Topology(qmi_host::Error::InvalidWsi(
                    member.wsi_index,
                )));
            }
            for previous in &members[..index] {
                if previous.chip_id == member.chip_id {
                    return Err(Error::Topology(qmi_host::Error::DuplicateChip(
                        member.chip_id,
                    )));
                }
                if previous.wsi_index == member.wsi_index {
                    return Err(Error::Topology(qmi_host::Error::DuplicateWsi(
                        member.wsi_index,
                    )));
                }
            }
            let slot = boots
                .get_mut(usize::from(member.device_index))
                .ok_or(Error::InvalidDeviceIndex)?;
            if slot.is_some() {
                return Err(Error::InvalidDeviceIndex);
            }
            *slot = Some(member.origin.boot);
            inventory[index] = Some(*member);
        }
        if &boots != physical.boots() {
            return Err(Error::InventoryMismatch);
        }
        Ok(Self {
            id,
            physical: *physical,
            count: members.len(),
            members: inventory,
            observations: [None; MAX_CHIPS],
            test_mode,
            state: State::Collecting,
        })
    }

    /// Current capability barrier state.
    #[must_use = "gate host capability publication on the group state"]
    pub const fn status(&self) -> Status {
        match self.state {
            State::Collecting => Status::Collecting,
            State::Ready(_) => Status::Ready,
            State::Invalidated => Status::Invalidated,
        }
    }

    fn index(&self, origin: Identity) -> Result<usize, Error> {
        self.members[..self.count]
            .iter()
            .position(|member| member.is_some_and(|member| member.origin == origin))
            .ok_or(Error::UnknownService)
    }

    /// Record PHY discovery after successful indication registration.
    ///
    /// A valid but unsupported or missing PHY response uses the explicit
    /// hardware-profile radio count, as in ath12k. Transport failures are
    /// handled by the service owner, not represented as a successful probe.
    ///
    /// # Errors
    /// Rejects stale origins, failed registration and inconsistent observations.
    pub fn observe(
        &mut self,
        origin: Identity,
        phy: PhyResponse,
        registration: RegistrationResponse,
    ) -> Result<Observation, Error> {
        if self.status() != Status::Collecting {
            return Err(Error::Inactive(self.status()));
        }
        let index = self.index(origin)?;
        let member = self.members[index].ok_or(Error::UnknownService)?;
        if registration.result.result != 0 {
            return Err(Error::RegistrationRejected(registration.result));
        }
        let (radios, source) = if phy.result.result == 0 {
            phy.radios.map_or(
                Ok((member.default_radios, RadioSource::ProfileMissing)),
                |radios| {
                    Ok((
                        NonZeroU8::new(radios).ok_or(Error::ZeroRadios)?,
                        RadioSource::Firmware,
                    ))
                },
            )?
        } else {
            (
                member.default_radios,
                RadioSource::ProfileRejected(phy.result),
            )
        };
        let success = phy.result.result == 0;
        let observation = Observation {
            radios,
            source,
            single_chip_mlo: success && phy.single_chip_mlo.is_some_and(|flag| flag != 0),
            board_id: success.then_some(phy.board_id).flatten(),
        };
        if self.observations[index].is_some_and(|old| old != observation) {
            return Err(Error::ConflictingObservation);
        }
        self.observations[index] = Some(observation);
        Ok(observation)
    }

    /// Finish the group capability barrier and freeze its WSI topology.
    ///
    /// Single-chip firmware uses its image feature IE when present, otherwise
    /// the QMI bit. Multi-chip groups require the MLO image feature on every
    /// member. Factory test mode never advertises MLO.
    ///
    /// # Errors
    /// Requires every member's successful registration and valid MLO geometry.
    pub fn seal(&mut self) -> Result<(), Error> {
        if self.status() != Status::Collecting {
            return Err(Error::Inactive(self.status()));
        }
        let mut chips = [Chip {
            id: 0,
            wsi_index: 0,
            radios: 0,
        }; MAX_CHIPS];
        let mut mlo = !self.test_mode;
        for (index, chip) in chips[..self.count].iter_mut().enumerate() {
            let member = self.members[index].ok_or(Error::Incomplete)?;
            let observation = self.observations[index].ok_or(Error::Incomplete)?;
            let supported = if self.count == 1 {
                member.firmware_mlo.unwrap_or(observation.single_chip_mlo)
            } else {
                member.firmware_mlo == Some(true)
            };
            mlo &= supported;
            *chip = Chip {
                id: member.chip_id,
                wsi_index: member.wsi_index,
                radios: observation.radios.get(),
            };
        }
        let topology = if mlo {
            Some(Topology::new(&chips[..self.count]).map_err(Error::Topology)?)
        } else {
            None
        };
        self.state = State::Ready(topology);
        Ok(())
    }

    /// Obtain the local advertisement only after the group barrier is sealed.
    ///
    /// A disabled MLO group still requires every expected device to register.
    ///
    /// # Errors
    /// Rejects stale origins and an incomplete or invalidated group.
    pub fn mlo_member(&self, origin: Identity) -> Result<Option<MloMember<'_>>, Error> {
        let index = self.index(origin)?;
        let member = self.members[index].ok_or(Error::UnknownService)?;
        let State::Ready(topology) = &self.state else {
            return Err(Error::Inactive(self.status()));
        };
        topology
            .as_ref()
            .map(|topology| {
                topology
                    .member(member.chip_id, self.id, member.max_peers)
                    .map_err(Error::Topology)
            })
            .transpose()
    }

    /// One authoritative physical inventory shared by startup, peer ownership,
    /// packet routing and recovery. WSI ordering does not renumber it.
    #[must_use = "use the same boot inventory for all group owners"]
    pub const fn inventory(&self) -> &Inventory {
        &self.physical
    }

    /// Consume the capability barrier and recover every physical producer,
    /// including devices whose QRTR service already disappeared.
    /// The caller serializes the remaining runtime admission gates.
    #[must_use = "complete all recovery barriers before restarting the group"]
    pub const fn begin_recovery(self) -> Recovery {
        Recovery::new(&self.physical)
    }

    /// Invalidate the complete group when one of its services is lost.
    ///
    /// # Errors
    /// A stale service removal cannot invalidate the current group.
    pub fn service_lost(&mut self, origin: Identity) -> Result<(), Error> {
        self.index(origin)?;
        self.state = State::Invalidated;
        Ok(())
    }
}
