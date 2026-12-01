// SPDX-License-Identifier: GPL-2.0-only
//! Host-owned station and link incarnations, indexed by firmware peer ID.
//!
//! Firmware map events acknowledge a previously registered create operation.
//! They cannot create a station, publish its data path, or replace a live ID.
//! Control events are serialized with RX admission. Before retiring a slot,
//! the adapter must drain ordered firmware events, DMA and deferred readers.
//! The wire unmap event has no generation: ordering and quiescence are required
//! before reuse, not inferred from a numeric ID.

use core::num::{NonZeroU16, NonZeroU64};

use crate::{
    htt::{MloPeerMap, PeerMap},
    rx_route::Origin,
    rx_wire::{LinkMetadata, PeerMetadata},
    transport::BootIdentity,
};

pub const MLD_BIT: u16 = 1 << 13;
pub const MLD_COUNT: usize = 256;
pub const MAX_DEVICES: usize = 8;
const HARDWARE_LINKS: usize = 16;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidLayout,
    InvalidAddress,
    InvalidDevice,
    InvalidLink,
    InvalidPeer,
    Duplicate,
    Full,
    Exhausted,
    UnknownStation,
    UnknownLink,
    WrongPhase,
    WrongBoot,
    ConflictingMap,
    MissingMap,
    Busy,
    MetadataMismatch,
}

/// Persist this source across registry reconstruction and firmware recovery.
/// Never recreate an incarnation while any dependent key or packet survives.
#[derive(Debug, Default)]
pub struct Generations(u64);

impl Generations {
    fn next(&mut self) -> Result<NonZeroU64, Error> {
        let next = self
            .0
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Exhausted)?;
        self.0 = next.get();
        Ok(next)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StationId {
    slot: NonZeroU16,
    generation: NonZeroU64,
}

impl StationId {
    #[must_use = "retain the station incarnation in shared MAC state"]
    pub const fn generation(self) -> NonZeroU64 {
        self.generation
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinkId {
    slot: NonZeroU16,
    generation: NonZeroU64,
}

impl LinkId {
    #[must_use = "retain the link incarnation in per-link state"]
    pub const fn generation(self) -> NonZeroU64 {
        self.generation
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    Single,
    HostMld(u16),
    FirmwareMld,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    Creating,
    Mapped,
    Live,
    Deleting,
    Unmapped,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinkSpec {
    pub device: u8,
    pub pdev: u8,
    pub hardware_link: u8,
    pub logical_link: u8,
    pub vdev: u8,
    pub address: [u8; 6],
}

#[derive(Clone, Copy, Debug)]
struct Station {
    id: StationId,
    address: [u8; 6],
    mode: Mode,
    mld: Option<u16>,
    links: [Option<NonZeroU16>; HARDWARE_LINKS],
    deleting: bool,
}

#[derive(Clone, Copy, Debug)]
struct Link {
    id: LinkId,
    station: StationId,
    spec: LinkSpec,
    boot: BootIdentity,
    map: Option<PeerMap>,
    phase: Phase,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct StationSlot(Option<Station>);

#[derive(Clone, Copy, Debug, Default)]
pub struct LinkSlot(Option<Link>);

/// The resolved identity is independent of the firmware number's lifetime.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Resolved {
    pub station: StationId,
    pub link: LinkId,
    pub spec: LinkSpec,
    pub boot: BootIdentity,
    pub peer: PeerMap,
    pub mld: Option<u16>,
}

/// Caller-provided fixed storage; direct lookup in both peer namespaces.
#[derive(Debug)]
pub struct Registry<'a> {
    generations: &'a mut Generations,
    boots: [Option<BootIdentity>; MAX_DEVICES],
    stride: usize,
    offsets: [usize; MAX_DEVICES],
    stations: &'a mut [StationSlot],
    links: &'a mut [LinkSlot],
    by_link: &'a mut [Option<NonZeroU16>],
    by_mld: &'a mut [Option<NonZeroU16>],
}

fn valid_address(address: [u8; 6]) -> bool {
    address[0] & 1 == 0 && address != [0; 6]
}

const fn index(slot: NonZeroU16) -> usize {
    (slot.get() - 1) as usize
}

fn slot_number(index: usize) -> Result<NonZeroU16, Error> {
    u16::try_from(index + 1)
        .ok()
        .and_then(NonZeroU16::new)
        .ok_or(Error::Full)
}

impl<'a> Registry<'a> {
    /// Build an empty group registry with one link-ID range per device.
    ///
    /// The stride is chosen from the negotiated firmware capability, not
    /// assumed from a particular chipset's device-index packing.
    ///
    /// # Errors
    /// Rejects inconsistent, nonempty or oversized storage.
    pub fn new(
        generations: &'a mut Generations,
        boots: [Option<BootIdentity>; MAX_DEVICES],
        stride: usize,
        stations: &'a mut [StationSlot],
        links: &'a mut [LinkSlot],
        by_link: &'a mut [Option<NonZeroU16>],
        by_mld: &'a mut [Option<NonZeroU16>],
    ) -> Result<Self, Error> {
        if stride == 0
            || stride > usize::from(MLD_BIT)
            || by_link.len() != stride * boots.iter().flatten().count()
            || by_mld.len() != MLD_COUNT
            || stations.len() > usize::from(u16::MAX)
            || links.len() > usize::from(u16::MAX)
            || stations.iter().any(|slot| slot.0.is_some())
            || links.iter().any(|slot| slot.0.is_some())
            || by_link.iter().chain(by_mld.iter()).any(Option::is_some)
        {
            return Err(Error::InvalidLayout);
        }
        let mut offsets = [0; MAX_DEVICES];
        let mut next = 0;
        for (offset, boot) in offsets.iter_mut().zip(boots) {
            if boot.is_some() {
                *offset = next;
                next += stride;
            }
        }
        Ok(Self {
            generations,
            boots,
            stride,
            offsets,
            stations,
            links,
            by_link,
            by_mld,
        })
    }

    fn station(&self, id: StationId) -> Result<&Station, Error> {
        self.stations
            .get(index(id.slot))
            .and_then(|slot| slot.0.as_ref())
            .filter(|station| station.id == id)
            .ok_or(Error::UnknownStation)
    }

    fn link(&self, id: LinkId) -> Result<&Link, Error> {
        self.links
            .get(index(id.slot))
            .and_then(|slot| slot.0.as_ref())
            .filter(|link| link.id == id)
            .ok_or(Error::UnknownLink)
    }

    fn boot(&self, device: u8) -> Result<BootIdentity, Error> {
        self.boots
            .get(usize::from(device))
            .copied()
            .flatten()
            .ok_or(Error::InvalidDevice)
    }

    fn check_boot(&self, device: u8, boot: BootIdentity) -> Result<(), Error> {
        if self.boot(device)? == boot {
            Ok(())
        } else {
            Err(Error::WrongBoot)
        }
    }

    fn link_index(&self, device: u8, peer: u16) -> Result<usize, Error> {
        self.boot(device)?;
        if usize::from(peer) >= self.stride {
            return Err(Error::InvalidPeer);
        }
        Ok(self.offsets[usize::from(device)] + usize::from(peer))
    }

    /// Register the MAC station before sending any firmware create command.
    ///
    /// # Errors
    /// Rejects ambiguous MLD addresses, reserved MLD IDs and full storage.
    pub fn create_station(&mut self, address: [u8; 6], mode: Mode) -> Result<StationId, Error> {
        if !valid_address(address) {
            return Err(Error::InvalidAddress);
        }
        if !matches!(mode, Mode::Single)
            && self
                .stations
                .iter()
                .filter_map(|slot| slot.0)
                .any(|s| !matches!(s.mode, Mode::Single) && s.address == address)
        {
            return Err(Error::Duplicate);
        }
        let mld = if let Mode::HostMld(raw) = mode {
            let entry = self
                .by_mld
                .get(usize::from(raw))
                .ok_or(Error::InvalidPeer)?;
            if entry.is_some() {
                return Err(Error::Duplicate);
            }
            Some(raw)
        } else {
            None
        };
        let slot = slot_number(
            self.stations
                .iter()
                .position(|slot| slot.0.is_none())
                .ok_or(Error::Full)?,
        )?;
        let id = StationId {
            slot,
            generation: self.generations.next()?,
        };
        self.stations[index(slot)].0 = Some(Station {
            id,
            address,
            mode,
            mld,
            links: [None; HARDWARE_LINKS],
            deleting: false,
        });
        if let Some(raw) = mld {
            self.by_mld[usize::from(raw)] = Some(slot);
        }
        Ok(id)
    }

    /// Register the link and its exact expected map event.
    ///
    /// # Errors
    /// Rejects invalid topology, aliases, a deleting station or full storage.
    pub fn create_link(&mut self, station: StationId, spec: LinkSpec) -> Result<LinkId, Error> {
        let boot = self.boot(spec.device)?;
        if !valid_address(spec.address) {
            return Err(Error::InvalidAddress);
        }
        if usize::from(spec.hardware_link) >= HARDWARE_LINKS
            || usize::from(spec.logical_link) >= HARDWARE_LINKS
        {
            return Err(Error::InvalidLink);
        }
        let parent = self.station(station)?;
        if parent.deleting {
            return Err(Error::WrongPhase);
        }
        if parent.links[usize::from(spec.hardware_link)].is_some()
            || matches!(parent.mode, Mode::Single) && parent.links.iter().any(Option::is_some)
            || self.links.iter().filter_map(|slot| slot.0).any(|link| {
                (link.station == station && link.spec.logical_link == spec.logical_link)
                    || (link.spec.device == spec.device
                        && link.spec.vdev == spec.vdev
                        && link.spec.address == spec.address)
            })
        {
            return Err(Error::Duplicate);
        }
        let slot = slot_number(
            self.links
                .iter()
                .position(|slot| slot.0.is_none())
                .ok_or(Error::Full)?,
        )?;
        let id = LinkId {
            slot,
            generation: self.generations.next()?,
        };
        self.links[index(slot)].0 = Some(Link {
            id,
            station,
            spec,
            boot,
            map: None,
            phase: Phase::Creating,
        });
        if let Some(parent) = self.stations[index(station.slot)].0.as_mut() {
            parent.links[usize::from(spec.hardware_link)] = Some(slot);
        }
        Ok(id)
    }

    /// Handle an ordered HTT link-map event. Duplicate identical events
    /// are idempotent; a conflicting ID never overwrites a reservation.
    ///
    /// # Errors
    /// Requires a matching pending create and current firmware boot.
    pub fn map_link(
        &mut self,
        device: u8,
        boot: BootIdentity,
        map: PeerMap,
    ) -> Result<LinkId, Error> {
        self.check_boot(device, boot)?;
        let key = self.link_index(device, map.peer)?;
        let link = self
            .links
            .iter_mut()
            .filter_map(|slot| slot.0.as_mut())
            .find(|link| {
                link.spec.device == device
                    && link.spec.vdev == map.vdev
                    && link.spec.address == map.address
            })
            .ok_or(Error::UnknownLink)?;
        if matches!(link.phase, Phase::Mapped | Phase::Live) && link.map == Some(map) {
            return Ok(link.id);
        }
        if link.phase != Phase::Creating {
            return Err(Error::WrongPhase);
        }
        if self.by_link[key].is_some() {
            return Err(Error::ConflictingMap);
        }
        link.map = Some(map);
        link.phase = Phase::Mapped;
        self.by_link[key] = Some(link.id.slot);
        Ok(link.id)
    }

    /// Handle the MLD mapping acknowledgement for host- or firmware-assigned IDs.
    ///
    /// # Errors
    /// Rejects a stale boot, unexpected station or alias in the group namespace.
    pub fn map_mld(
        &mut self,
        device: u8,
        boot: BootIdentity,
        map: MloPeerMap,
    ) -> Result<StationId, Error> {
        self.check_boot(device, boot)?;
        let entry = self
            .by_mld
            .get_mut(usize::from(map.firmware_id))
            .ok_or(Error::InvalidPeer)?;
        let station = self
            .stations
            .iter_mut()
            .filter_map(|slot| slot.0.as_mut())
            .find(|s| !matches!(s.mode, Mode::Single) && s.address == map.address)
            .ok_or(Error::UnknownStation)?;
        if !station.links.iter().flatten().any(|slot| {
            self.links[index(*slot)]
                .0
                .is_some_and(|link| link.spec.device == device)
        }) {
            return Err(Error::InvalidDevice);
        }
        if let Some(raw) = station.mld {
            return if raw == map.firmware_id && *entry == Some(station.id.slot) {
                Ok(station.id)
            } else {
                Err(Error::ConflictingMap)
            };
        }
        if entry.is_some() {
            return Err(Error::ConflictingMap);
        }
        station.mld = Some(map.firmware_id);
        *entry = Some(station.id.slot);
        Ok(station.id)
    }

    /// Publish RX lookup only after queues and the MAC context are ready.
    ///
    /// # Errors
    /// Requires both the link and any required MLD mapping.
    pub fn activate(&mut self, id: LinkId) -> Result<(), Error> {
        let link = *self.link(id)?;
        let station = self.station(link.station)?;
        if station.deleting || link.phase != Phase::Mapped {
            return Err(Error::WrongPhase);
        }
        if !matches!(station.mode, Mode::Single) && station.mld.is_none() {
            return Err(Error::MissingMap);
        }
        if let Some(link) = self.links[index(id.slot)].0.as_mut() {
            link.phase = Phase::Live;
        }
        Ok(())
    }

    /// Resolve an exact link incarnation selected by a live VIF association.
    ///
    /// # Errors
    /// Rejects deleted, replaced, unmapped or inactive links.
    pub fn live_link(&self, id: LinkId) -> Result<Resolved, Error> {
        let link = self.link(id)?;
        let origin = Origin {
            device: link.spec.device,
            boot: link.boot,
            link: Some(link.spec.hardware_link),
            pdev: Some(link.spec.pdev),
        };
        let resolved = self.resolve(origin, link.map.ok_or(Error::MissingMap)?.peer)?;
        if resolved.link != id {
            return Err(Error::MetadataMismatch);
        }
        Ok(resolved)
    }

    /// Resolve a live link by device-local peer ID or MLD ID and source link.
    ///
    /// # Errors
    /// Rejects stale firmware epochs, incomplete topology and inactive links.
    pub fn resolve(&self, origin: Origin, peer: u16) -> Result<Resolved, Error> {
        self.check_boot(origin.device, origin.boot)?;
        let slot = if peer & MLD_BIT == 0 {
            self.by_link[self.link_index(origin.device, peer)?].ok_or(Error::UnknownLink)?
        } else {
            let raw = peer ^ MLD_BIT;
            let station_slot = self
                .by_mld
                .get(usize::from(raw))
                .copied()
                .flatten()
                .ok_or(Error::UnknownStation)?;
            let station = self.stations[index(station_slot)]
                .0
                .ok_or(Error::UnknownStation)?;
            let hw = usize::from(origin.link.ok_or(Error::InvalidLink)?);
            station
                .links
                .get(hw)
                .copied()
                .flatten()
                .ok_or(Error::UnknownLink)?
        };
        let link = self.links[index(slot)].0.ok_or(Error::UnknownLink)?;
        let station = self.station(link.station)?;
        if station.deleting || link.phase != Phase::Live {
            return Err(Error::WrongPhase);
        }
        if link.spec.device != origin.device
            || link.boot != origin.boot
            || origin.link.is_some_and(|hw| hw != link.spec.hardware_link)
            || origin.pdev.is_some_and(|pdev| pdev != link.spec.pdev)
        {
            return Err(Error::MetadataMismatch);
        }
        Ok(Resolved {
            station: station.id,
            link: link.id,
            spec: link.spec,
            boot: link.boot,
            peer: link.map.ok_or(Error::MissingMap)?,
            mld: station.mld,
        })
    }

    /// Cross-check the decoded firmware metadata against the actual source.
    ///
    /// # Errors
    /// Rejects inconsistent vdev, device and logical/hardware link fields.
    pub fn resolve_metadata(&self, origin: Origin, meta: PeerMetadata) -> Result<Resolved, Error> {
        let resolved = self.resolve(origin, meta.peer)?;
        if meta.vdev != resolved.spec.vdev
            || meta
                .device
                .is_some_and(|device| device != resolved.spec.device)
            || meta.link.is_some_and(|link| match link {
                LinkMetadata::Logical(id) => id != resolved.spec.logical_link,
                LinkMetadata::Hardware(id) => id != resolved.spec.hardware_link,
            })
        {
            return Err(Error::MetadataMismatch);
        }
        Ok(resolved)
    }

    /// Enumerate a stable station's complete live link set in hardware-link order.
    ///
    /// # Errors
    /// Rejects a station with a partially created/deleted link.
    pub fn visit_live_links(
        &self,
        id: StationId,
        mut visit: impl FnMut(Resolved),
    ) -> Result<(), Error> {
        let station = self.station(id)?;
        if station.deleting {
            return Err(Error::WrongPhase);
        }
        for slot in station.links.iter().flatten() {
            let link = self.links[index(*slot)].0.ok_or(Error::UnknownLink)?;
            let map = link.map.ok_or(Error::MissingMap)?;
            visit(self.resolve(
                Origin {
                    device: link.spec.device,
                    boot: link.boot,
                    link: Some(link.spec.hardware_link),
                    pdev: Some(link.spec.pdev),
                },
                map.peer,
            )?);
        }
        Ok(())
    }

    /// Stop new admission before issuing the firmware delete command.
    ///
    /// # Errors
    /// Requires a live or mapped link.
    pub fn begin_delete(&mut self, id: LinkId) -> Result<(), Error> {
        let link = self.link(id)?;
        if !matches!(link.phase, Phase::Live | Phase::Mapped) {
            return Err(Error::WrongPhase);
        }
        if let Some(link) = self.links[index(id.slot)].0.as_mut() {
            link.phase = Phase::Deleting;
        }
        Ok(())
    }

    /// Handle a firmware unmap without releasing the ID reservation.
    ///
    /// # Errors
    /// Rejects stale boots and unknown peer IDs.
    pub fn unmap_link(
        &mut self,
        device: u8,
        boot: BootIdentity,
        peer: u16,
    ) -> Result<LinkId, Error> {
        self.check_boot(device, boot)?;
        let key = self.link_index(device, peer)?;
        let slot = self.by_link[key].ok_or(Error::UnknownLink)?;
        let link = self.links[index(slot)]
            .0
            .as_mut()
            .ok_or(Error::UnknownLink)?;
        link.phase = Phase::Unmapped;
        Ok(link.id)
    }

    /// Release a link after unmap and complete data-path quiescence.
    ///
    /// A creating link can be aborted here only after the adapter proves
    /// that no map event or DMA completion for that create can still arrive.
    ///
    /// # Errors
    /// Rejects a stale identity or a link that still has a firmware mapping.
    pub fn retire_link_quiesced(&mut self, id: LinkId) -> Result<(), Error> {
        let link = *self.link(id)?;
        if !matches!(link.phase, Phase::Unmapped | Phase::Creating) {
            return Err(Error::WrongPhase);
        }
        if let Some(map) = link.map {
            let key = self.link_index(link.spec.device, map.peer)?;
            self.by_link[key] = None;
        }
        self.links[index(id.slot)].0 = None;
        if let Some(station) = self.stations[index(link.station.slot)].0.as_mut() {
            station.links[usize::from(link.spec.hardware_link)] = None;
        }
        Ok(())
    }

    /// Stop admission through every link of this station.
    ///
    /// # Errors
    /// Rejects a stale station identity.
    pub fn begin_station_delete(&mut self, id: StationId) -> Result<(), Error> {
        self.station(id)?;
        if let Some(station) = self.stations[index(id.slot)].0.as_mut() {
            station.deleting = true;
        }
        Ok(())
    }

    /// Release the MLD reservation after all links and firmware are quiesced.
    ///
    /// # Errors
    /// Requires deletion to have begun and all link incarnations retired.
    pub fn retire_station_quiesced(&mut self, id: StationId) -> Result<(), Error> {
        let station = *self.station(id)?;
        if !station.deleting {
            return Err(Error::WrongPhase);
        }
        if station.links.iter().any(Option::is_some) {
            return Err(Error::Busy);
        }
        if let Some(raw) = station.mld {
            self.by_mld[usize::from(raw)] = None;
        }
        self.stations[index(id.slot)].0 = None;
        Ok(())
    }
}
