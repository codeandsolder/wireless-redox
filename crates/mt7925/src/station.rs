// SPDX-License-Identifier: GPL-2.0-only
//! Device-wide firmware station and BSS identity ownership.
//!
//! The physical WCID is reusable, but its host incarnation never is. A
//! firmware result is not a fence for old DMA, RX or TX-status events.

use core::num::NonZeroU64;

use crate::{
    session::Epoch,
    status::{STATION_COUNT, Station},
};

/// Number of firmware BSS slots (one per interface link).
pub const BSS_COUNT: u8 = 4;
/// Exclusive peer allocation bound in the mt792x reference.
pub const PEER_END: u16 = 14;
/// Global management station WCID.
pub const GLOBAL: u16 = 0;

/// One firmware station's role and owning host identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    /// Device-wide management station.
    Global,
    /// Per-interface/link reserved station.
    Interface {
        /// Firmware BSS index.
        bss: u8,
    },
    /// A peer link belongs to an interface and a station-wide MAC owner.
    Peer {
        /// Exact interface station incarnation.
        interface: Station,
        /// Station-wide MAC identity (including all of its MLO links).
        peer: NonZeroU64,
        /// Negotiated IEEE link ID.
        link: u8,
    },
}

/// Host/firmware station lifetime.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    /// Allocated exclusively, no firmware request issued.
    Reserved,
    /// Initial programming is in progress.
    Programming,
    /// Firmware accepted programming, host owners not yet installed.
    Prepared,
    /// Firmware reconfiguration accepted; reopen existing host owners.
    Reconfigured,
    /// Firmware and host packet ownership agree.
    Active,
    /// Reconfiguration is in progress, new admission closed.
    Updating,
    /// New admission closed, existing original owners draining.
    Closing,
    /// Firmware removal is in progress.
    Removing,
    /// Firmware accepted removal, old wire events may still exist.
    Retired,
    /// Published operation failed or firmware state is ambiguous.
    Faulted,
}

/// Firmware transaction kind.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation {
    /// Initial programming of the allocated record.
    Install,
    /// Change an existing record under closed admission.
    Update,
    /// Remove a closed record.
    Remove,
}

/// Classification of a complete firmware transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// All required firmware operations succeeded.
    Accepted,
    /// Definitely no hardware-visible change took place.
    Unpublished,
    /// Firmware may have applied some or all of the requested changes.
    Failed,
}

/// Exact operation reservation, including serial across repeated updates.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ticket {
    station: Station,
    serial: NonZeroU64,
    operation: Operation,
}

impl Ticket {
    /// Original station identity.
    #[must_use = "retain the original incarnation through firmware completion"]
    pub const fn station(self) -> Station {
        self.station
    }

    /// The reserved operation.
    #[must_use = "execute only the reserved firmware operation"]
    pub const fn operation(self) -> Operation {
        self.operation
    }
}

/// A live command reservation resolved to its exact firmware BSS.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Target {
    ticket: Ticket,
    kind: Kind,
    interface: Station,
    bss: u8,
}

impl Target {
    /// Original firmware operation reservation.
    #[must_use = "do not rebind encoded commands to other operations"]
    pub const fn ticket(self) -> Ticket {
        self.ticket
    }

    /// Station being programmed.
    #[must_use = "encode only this WCID"]
    pub const fn station(self) -> Station {
        self.ticket.station
    }

    /// Role of the target station.
    #[must_use = "select the command dialect for the station role"]
    pub const fn kind(self) -> Kind {
        self.kind
    }

    /// Original owning interface incarnation.
    #[must_use = "bind the request to the original BSS owner"]
    pub const fn interface(self) -> Station {
        self.interface
    }

    /// Firmware BSS index.
    #[must_use = "use the resolved firmware BSS index"]
    pub const fn bss(self) -> u8 {
        self.bss
    }
}

/// Current station record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Record {
    /// Exact host station identity.
    pub station: Station,
    /// Allocated firmware role.
    pub kind: Kind,
    /// Current admission phase.
    pub phase: Phase,
    transaction: Option<Ticket>,
}

/// Registry admission or transition failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// No slot for the requested station role.
    Full,
    /// Identity does not match the retained record.
    Stale,
    /// Requested transition is not valid in the current phase.
    Phase,
    /// Interface still owns dependent peer records.
    Dependents,
    /// Peer already owns this negotiated link ID.
    Duplicate,
    /// Invalid link ID or interface role.
    Geometry,
    /// Host incarnation or operation serial cannot advance.
    Exhausted,
}

/// Fixed-capacity registry for exactly one device epoch.
#[derive(Debug)]
pub struct Registry {
    epoch: Epoch,
    serial: u64,
    records: [Option<Record>; STATION_COUNT],
}

impl Registry {
    /// Begin an empty registry after a device-wide fence and fresh boot.
    #[must_use = "retain one registry per firmware epoch"]
    pub const fn new(epoch: Epoch) -> Self {
        Self {
            epoch,
            serial: 0,
            records: [None; STATION_COUNT],
        }
    }

    /// Firmware generation of this registry.
    #[must_use = "bind packet and command owners to the same epoch"]
    pub const fn epoch(&self) -> Epoch {
        self.epoch
    }

    fn serial(&mut self) -> Result<NonZeroU64, Error> {
        let serial = self
            .serial
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Exhausted)?;
        self.serial = serial.get();
        Ok(serial)
    }

    fn reserve(&mut self, wlan: u16, kind: Kind) -> Result<Station, Error> {
        if self.records[usize::from(wlan)].is_some() {
            return Err(Error::Full);
        }
        let station = Station {
            epoch: self.epoch,
            wlan,
            incarnation: self.serial()?,
        };
        self.records[usize::from(wlan)] = Some(Record {
            station,
            kind,
            phase: Phase::Reserved,
            transaction: None,
        });
        Ok(station)
    }

    /// Reserve the fixed device-wide management station.
    ///
    /// # Errors
    /// Global station already retained or serial exhausted.
    pub fn reserve_global(&mut self) -> Result<Station, Error> {
        self.reserve(GLOBAL, Kind::Global)
    }

    /// Reserve one BSS and its corresponding interface WCID as one unit.
    ///
    /// # Errors
    /// All four interface slots occupied or serial exhausted.
    pub fn reserve_interface(&mut self) -> Result<Station, Error> {
        for bss in 0..BSS_COUNT {
            let wlan =
                u16::try_from(STATION_COUNT - 1).map_err(|_| Error::Geometry)? - u16::from(bss);
            if self.records[usize::from(wlan)].is_none() {
                return self.reserve(wlan, Kind::Interface { bss });
            }
        }
        Err(Error::Full)
    }

    /// Reserve one peer link against an active interface incarnation.
    ///
    /// # Errors
    /// Stale/inactive interface, duplicate link, invalid link ID or no WCID.
    pub fn reserve_peer(
        &mut self,
        interface: Station,
        peer: NonZeroU64,
        link: u8,
    ) -> Result<Station, Error> {
        if link >= 16 {
            return Err(Error::Geometry);
        }
        let owner = self.record(interface)?;
        if !matches!(owner.kind, Kind::Interface { .. }) {
            return Err(Error::Geometry);
        }
        if owner.phase != Phase::Active {
            return Err(Error::Phase);
        }
        if self.records.iter().flatten().any(
            |r| matches!(r.kind, Kind::Peer { peer: p, link: l, .. } if p == peer && l == link),
        ) {
            return Err(Error::Duplicate);
        }
        let wlan = (GLOBAL + 1..PEER_END)
            .find(|&index| self.records[usize::from(index)].is_none())
            .ok_or(Error::Full)?;
        self.reserve(
            wlan,
            Kind::Peer {
                interface,
                peer,
                link,
            },
        )
    }

    /// Look up the exact original station even if admission is closed.
    ///
    /// # Errors
    /// Unknown or stale identity.
    pub fn record(&self, station: Station) -> Result<Record, Error> {
        self.records
            .get(usize::from(station.wlan))
            .copied()
            .flatten()
            .filter(|r| r.station == station)
            .ok_or(Error::Stale)
    }

    /// Resolve the owning BSS of an interface or peer record.
    ///
    /// # Errors
    /// Stale identity or global station (which has no BSS).
    pub fn interface(&self, station: Station) -> Result<(Station, u8), Error> {
        let record = self.record(station)?;
        let interface = match record.kind {
            Kind::Interface { .. } => station,
            Kind::Peer { interface, .. } => interface,
            Kind::Global => return Err(Error::Geometry),
        };
        let Kind::Interface { bss } = self.record(interface)?.kind else {
            return Err(Error::Geometry);
        };
        Ok((interface, bss))
    }

    /// Resolve the exact outstanding reservation for command encoding.
    ///
    /// # Errors
    /// Stale operation or target without a BSS.
    pub fn target(&self, ticket: Ticket) -> Result<Target, Error> {
        let record = self.record(ticket.station)?;
        if record.transaction != Some(ticket) {
            return Err(Error::Stale);
        }
        let (interface, bss) = self.interface(ticket.station)?;
        Ok(Target {
            ticket,
            kind: record.kind,
            interface,
            bss,
        })
    }

    /// Resolve an incoming wire WCID only while admission is active,
    /// including the owning BSS of a peer link.
    #[must_use = "never admit RX from reserved, retired or faulted stations"]
    pub fn active(&self, epoch: Epoch, wlan: u16) -> Option<Record> {
        let record = self.records.get(usize::from(wlan)).copied().flatten()?;
        if record.station.epoch != epoch || record.phase != Phase::Active {
            return None;
        }
        if let Kind::Peer { interface, .. } = record.kind
            && self.record(interface).ok()?.phase != Phase::Active
        {
            return None;
        }
        Some(record)
    }

    fn exact_mut(&mut self, station: Station) -> Result<&mut Record, Error> {
        self.records
            .get_mut(usize::from(station.wlan))
            .and_then(Option::as_mut)
            .filter(|r| r.station == station)
            .ok_or(Error::Stale)
    }

    fn dependents(&self, station: Station) -> bool {
        self.records
            .iter()
            .flatten()
            .any(|r| matches!(r.kind, Kind::Peer { interface, .. } if interface == station))
    }

    /// Cancel an allocation that has never been exposed to firmware or DMA.
    ///
    /// # Errors
    /// Unknown identity or programming already started.
    pub fn cancel(&mut self, station: Station) -> Result<(), Error> {
        if self.record(station)?.phase != Phase::Reserved {
            return Err(Error::Phase);
        }
        self.records[usize::from(station.wlan)] = None;
        Ok(())
    }

    /// Close packet admission before reconfiguration or removal.
    ///
    /// # Errors
    /// Station not active, or a dependent peer is not closed for an interface update.
    pub fn close(&mut self, station: Station) -> Result<(), Error> {
        let record = self.record(station)?;
        if record.phase != Phase::Active {
            return Err(Error::Phase);
        }
        if self.records.iter().flatten().any(|r| {
            matches!(r.kind, Kind::Peer { interface, .. } if interface == station)
                && !matches!(r.phase, Phase::Closing | Phase::Retired)
        }) {
            return Err(Error::Dependents);
        }
        self.exact_mut(station)?.phase = Phase::Closing;
        Ok(())
    }

    /// Reserve a firmware operation. The caller must serialize its command
    /// sequence and quiesce original packet owners for update/removal.
    ///
    /// # Errors
    /// Invalid phase, stale record, dependent peers or exhausted serial.
    pub fn begin(&mut self, station: Station, operation: Operation) -> Result<Ticket, Error> {
        let record = self.record(station)?;
        let phase = match (record.phase, operation) {
            (Phase::Reserved, Operation::Install) => Phase::Programming,
            (Phase::Closing, Operation::Update) => Phase::Updating,
            (Phase::Closing, Operation::Remove) => Phase::Removing,
            _ => return Err(Error::Phase),
        };
        if operation == Operation::Remove && self.dependents(station) {
            return Err(Error::Dependents);
        }
        if operation != Operation::Remove
            && let Kind::Peer { interface, .. } = record.kind
            && self.record(interface)?.phase != Phase::Active
        {
            return Err(Error::Phase);
        }
        let ticket = Ticket {
            station,
            serial: self.serial()?,
            operation,
        };
        let record = self.exact_mut(station)?;
        record.phase = phase;
        record.transaction = Some(ticket);
        Ok(ticket)
    }

    /// Complete precisely the currently reserved operation. A failed
    /// published sequence retains the index until device-wide recovery.
    ///
    /// # Errors
    /// Stale or already consumed operation.
    pub fn complete(&mut self, ticket: Ticket, outcome: Outcome) -> Result<(), Error> {
        let record = self.exact_mut(ticket.station)?;
        if record.transaction != Some(ticket) {
            return Err(Error::Stale);
        }
        record.phase = match (ticket.operation, outcome) {
            (_, Outcome::Failed) => Phase::Faulted,
            (Operation::Install, Outcome::Unpublished) => Phase::Reserved,
            (_, Outcome::Unpublished) => Phase::Closing,
            (Operation::Remove, Outcome::Accepted) => Phase::Retired,
            (Operation::Install, Outcome::Accepted) => Phase::Prepared,
            (Operation::Update, Outcome::Accepted) => Phase::Reconfigured,
        };
        record.transaction = None;
        Ok(())
    }

    /// Activate only after firmware programming and matching host owners
    /// (keys, queues, status pool and link context) have been installed.
    ///
    /// # Errors
    /// Stale or not prepared.
    pub fn check_activation(&self, station: Station) -> Result<(), Error> {
        let current = self.record(station)?;
        if !matches!(current.phase, Phase::Prepared | Phase::Reconfigured) {
            return Err(Error::Phase);
        }
        if let Kind::Peer { interface, .. } = current.kind
            && self.record(interface)?.phase != Phase::Active
        {
            return Err(Error::Phase);
        }
        Ok(())
    }

    /// Open host admission after checking the exact prepared incarnation.
    ///
    /// # Errors
    /// Stale record, invalid phase, or inactive parent.
    pub fn activate(&mut self, station: Station) -> Result<(), Error> {
        self.check_activation(station)?;
        let record = self.exact_mut(station)?;
        record.phase = Phase::Active;
        Ok(())
    }

    /// Reopen a closed station without making any firmware changes.
    /// The caller still has to re-enable its quiesced host owners.
    ///
    /// # Errors
    /// Station is not closed or is stale.
    pub fn cancel_close(&mut self, station: Station) -> Result<(), Error> {
        let record = self.exact_mut(station)?;
        if record.phase != Phase::Closing {
            return Err(Error::Phase);
        }
        record.phase = Phase::Reconfigured;
        Ok(())
    }

    /// Retain the index when host setup fails after successful programming.
    ///
    /// # Errors
    /// Unknown or non-prepared record.
    pub fn fail_prepared(&mut self, station: Station) -> Result<(), Error> {
        let record = self.exact_mut(station)?;
        if !matches!(record.phase, Phase::Prepared | Phase::Reconfigured) {
            return Err(Error::Phase);
        }
        record.phase = Phase::Faulted;
        Ok(())
    }

    /// Remove the retired record only after the external station fence:
    /// synchronized host submissions, all token and status owners retired,
    /// firmware removal and all earlier RX/TXS events drained.
    ///
    /// # Errors
    /// Stale or non-retired station, or remaining dependent records.
    pub fn release_after_fence(&mut self, station: Station) -> Result<(), Error> {
        if self.record(station)?.phase != Phase::Retired {
            return Err(Error::Phase);
        }
        if self.dependents(station) {
            return Err(Error::Dependents);
        }
        self.records[usize::from(station.wlan)] = None;
        Ok(())
    }
}
