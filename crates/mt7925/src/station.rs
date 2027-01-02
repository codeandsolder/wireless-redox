// SPDX-License-Identifier: GPL-2.0-only
//! Device-wide firmware station and BSS identity ownership.
//!
//! The physical WCID is reusable, but its host incarnation never is. A
//! firmware result is not a fence for old DMA, RX or TX-status events.

pub mod retirement;

use core::num::NonZeroU64;
use wireless_mac80211::rx_security::{Identity, Scope};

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
    /// Separate broadcast/multicast WCID allocated from the dynamic pool.
    Broadcast {
        /// Exact interface station incarnation.
        interface: Station,
    },
    /// A peer link belongs to an interface and a station-wide MAC owner.
    Peer {
        /// Exact interface station incarnation.
        interface: Station,
        /// Station-wide MAC identity (including all of its MLO links).
        peer: NonZeroU64,
        /// Negotiated IEEE link ID.
        link: u8,
        /// Original shared inventory link lifetime (not the hardware WCID lifetime).
        lifetime: NonZeroU64,
    },
}

impl Kind {
    /// Parent interface, if this record depends on a separate BSS owner.
    #[must_use = "retain dependent station identities with their BSS"]
    pub const fn parent(self) -> Option<Station> {
        match self {
            Self::Peer { interface, .. } | Self::Broadcast { interface } => Some(interface),
            Self::Global | Self::Interface { .. } => None,
        }
    }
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
    advance: Option<crate::control::StationState>,
    restore_client: bool,
}

impl Ticket {
    /// Original station identity.
    #[must_use = "retain the original incarnation through firmware completion"]
    pub const fn station(self) -> Station {
        self.station
    }

    /// Nonreusable registry transaction serial.
    #[must_use = "compare acknowledged configuration revisions exactly"]
    pub const fn serial(self) -> NonZeroU64 {
        self.serial
    }

    /// An in-place pre-key association transition, not a closed-WCID update.
    #[must_use = "the requested station transition must be applied"]
    pub const fn advance(self) -> Option<crate::control::StationState> {
        self.advance
    }

    /// Whether this reservation restores the original disconnected client BASIC.
    #[must_use = "do not substitute an ordinary BSS update for client restoration"]
    pub const fn restores_client(self) -> bool {
        self.restore_client
    }

    /// The reserved operation.
    #[must_use = "execute only the reserved firmware operation"]
    pub const fn operation(self) -> Operation {
        self.operation
    }
}

/// Acknowledged firmware removal transaction, not a physical event fence.
///
/// The firmware can retire several WCIDs through one MLD or interface
/// transaction. Retain the original serial after the group membership is
/// cleared; old host events must still join before any member is reused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Removed {
    epoch: Epoch,
    serial: NonZeroU64,
}

impl Removed {
    /// Original nonreusable removal transaction serial.
    #[must_use = "retain the same removal through physical fencing"]
    pub const fn serial(self) -> NonZeroU64 {
        self.serial
    }

    /// Original device boot epoch.
    #[must_use = "correlate the original device epoch"]
    pub const fn epoch(self) -> Epoch {
        self.epoch
    }
}

/// The complete acknowledged removal of one original station-wide peer.
///
/// Its latest removal serial and member count identify the exact retained
/// set: no new member can receive an older removal serial. This is not a
/// physical event fence, and does not authorize recycling any WCID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RemovedPeer {
    origin: Station,
    peer: NonZeroU64,
    latest: NonZeroU64,
    members: u16,
}

impl RemovedPeer {
    /// Original device boot epoch.
    #[must_use = "do not join another device boot's receive streams"]
    pub const fn epoch(self) -> Epoch {
        self.origin.epoch
    }

    /// Original association's anchor interface.
    #[must_use = "retain the original BSS owner"]
    pub const fn origin(self) -> Station {
        self.origin
    }

    /// Original nonreusable station-wide peer lifetime.
    #[must_use = "retain the original association owner"]
    pub const fn peer(self) -> NonZeroU64 {
        self.peer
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
    removed_by: Option<NonZeroU64>,
    activation: Option<NonZeroU64>,
    data_key: Option<Identity>,
    bss_profile: Option<crate::control::BssProfile>,
    beacon_timing: Option<crate::control::BeaconTiming>,
    peer_program: Option<crate::control::PeerProgram>,
    // Firmware MLD table is keyed by primary WCID, not by the host link.
    // Store the exact primary incarnation, not a reusable wire index.
    mld_primary: Option<NonZeroU64>,
}

impl Record {
    /// Last acknowledged BSS BASIC role/state, only on the owning interface.
    #[must_use = "qualify per-BSS commands against the confirmed firmware role"]
    pub const fn bss_profile(self) -> Option<crate::control::BssProfile> {
        self.bss_profile
    }

    pub(crate) const fn bss_profile_ref(&self) -> Option<&crate::control::BssProfile> {
        self.bss_profile.as_ref()
    }

    /// Last acknowledged beacon timing for the current BSS BASIC revision.
    #[must_use = "qualify autonomous beacon filtering against acknowledged timing"]
    pub const fn beacon_timing(self) -> Option<crate::control::BeaconTiming> {
        self.beacon_timing
    }

    /// Nonreusable packet-admission revision of the last activation.
    #[must_use = "do not carry prepared traffic across a close and reopen"]
    pub const fn activation(self) -> Option<NonZeroU64> {
        self.activation
    }

    /// Last acknowledged peer address, role and authentication/association state.
    #[must_use = "the acknowledged peer state determines the next transition"]
    pub const fn peer_program(self) -> Option<crate::control::PeerProgram> {
        self.peer_program
    }

    /// Primary incarnation of the acknowledged (or uncertain) firmware MLD.
    #[must_use = "MLD_OFF retires every member, not only its command target"]
    pub const fn mld_primary(self) -> Option<NonZeroU64> {
        self.mld_primary
    }

    /// A live command reservation may not overlap a key or close operation.
    #[must_use = "an outstanding reservation prevents overlapping commands"]
    pub const fn programming(self) -> bool {
        self.transaction.is_some()
    }

    /// Last confirmed hardware data-key assignment to this WCID.
    #[must_use = "bind packet admission to the actually programmed key"]
    pub const fn data_key(self) -> Option<Identity> {
        self.data_key
    }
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
    // Peer WCIDs whose old wire reports may still arrive. The status
    // service keeps their pools until a full station fence or epoch teardown.
    retired_wcids: u16,
    // Closed status pools stay with their WCIDs. Only a later association
    // on the same single-link interface may inherit a drained client's pool.
    drained_clients: [Option<NonZeroU64>; PEER_END as usize],
    next_client: u16,
    records: [Option<Record>; STATION_COUNT],
    tx_bss: [Option<crate::control::TxBss>; BSS_COUNT as usize],
    initial_client: [Option<crate::control::InitialClient>; BSS_COUNT as usize],
}

impl Registry {
    /// Begin an empty registry after a device-wide fence and fresh boot.
    #[must_use = "retain one registry per firmware epoch"]
    pub const fn new(epoch: Epoch) -> Self {
        Self {
            epoch,
            serial: 0,
            retired_wcids: 0,
            drained_clients: [None; PEER_END as usize],
            next_client: GLOBAL + 1,
            records: [None; STATION_COUNT],
            tx_bss: [None; BSS_COUNT as usize],
            initial_client: [None; BSS_COUNT as usize],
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
            removed_by: None,
            activation: None,
            data_key: None,
            bss_profile: None,
            beacon_timing: None,
            peer_program: None,
            mld_primary: None,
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

    fn reserve_dynamic(&mut self, kind: Kind) -> Result<Station, Error> {
        let wlan = (GLOBAL + 1..PEER_END)
            .find(|&index| {
                self.retired_wcids & (1 << index) == 0 && self.records[usize::from(index)].is_none()
            })
            .ok_or(Error::Full)?;
        self.reserve(wlan, kind)
    }

    /// Reserve an additional BMC alias for a reserved or live BSS. Firmware creates
    /// the alias through BSS BASIC, not a peer station record.
    ///
    /// # Errors
    /// Missing or ineligible BSS, duplicate alias, or exhausted dynamic pool.
    pub fn reserve_broadcast(&mut self, interface: Station) -> Result<Station, Error> {
        let owner = self.record(interface)?;
        if !matches!(owner.kind, Kind::Interface { .. }) {
            return Err(Error::Geometry);
        }
        if !matches!(owner.phase, Phase::Reserved | Phase::Active) || owner.data_key.is_some() {
            return Err(Error::Phase);
        }
        if self
            .records
            .iter()
            .flatten()
            .any(|r| r.kind == Kind::Broadcast { interface })
        {
            return Err(Error::Duplicate);
        }
        self.reserve_dynamic(Kind::Broadcast { interface })
    }

    /// Visit the complete retained station inventory, including closed,
    /// programming and faulted records. Do not ignore a pending link.
    pub fn records(&self) -> impl Iterator<Item = Record> + '_ {
        self.records_ref().copied()
    }

    pub(crate) fn records_ref(&self) -> impl Iterator<Item = &Record> {
        self.records.iter().flatten()
    }

    /// Confirm the physical station inventory is idle for replacement
    /// of an additional client SKU constraint. The caller still joins
    /// every TX and offchannel producer under its exclusive Port gate.
    ///
    /// An acknowledged disconnected infrastructure BSS and its original
    /// global/optional broadcast owner may remain, but no other physical
    /// station receipt (including a removed WCID) may survive.
    /// # Errors
    /// Foreign identity, wrong role, or any retained producer.
    pub fn check_client_power_idle(
        &self,
        global: Station,
        interface: Station,
    ) -> Result<(), Error> {
        use crate::control::{BssState, Connection};
        let owner = self.record(interface)?;
        let management = self.record(global)?;
        if !matches!(owner.kind, Kind::Interface { .. })
            || management.kind != Kind::Global
            || owner.bss_profile().is_none_or(|profile| {
                profile.state != BssState::Disconnected
                    || profile.connection != Connection::InfrastructureStation
            })
        {
            return Err(Error::Geometry);
        }
        if self.records_ref().any(|record| {
            record.phase != Phase::Active
                || match record.kind {
                    Kind::Global => record.station != global,
                    Kind::Interface { .. } => record.station != interface,
                    Kind::Broadcast { interface: parent } => parent != interface,
                    Kind::Peer { .. } => true,
                }
        }) {
            return Err(Error::Dependents);
        }
        Ok(())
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
        lifetime: NonZeroU64,
    ) -> Result<Station, Error> {
        if usize::from(link) >= wireless_mac80211::mlme::topology::LINK_COUNT {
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
            |r| matches!(r.kind, Kind::Peer { peer: p, link: l, lifetime: original, .. } if (p == peer && l == link) || original == lifetime),
        ) {
            return Err(Error::Duplicate);
        }
        let kind = Kind::Peer {
            interface,
            peer,
            link,
            lifetime,
        };
        match self.reserve_dynamic(kind) {
            Err(Error::Full) => self.reserve_drained_client(interface, kind),
            result => result,
        }
    }

    fn reserve_drained_client(&mut self, interface: Station, kind: Kind) -> Result<Station, Error> {
        use crate::control::{BssState, Connection};
        if !self
            .record_ref(interface)?
            .bss_profile_ref()
            .is_some_and(|profile| {
                profile.connection == Connection::InfrastructureStation
                    && profile.state == BssState::Disconnected
            })
            || self
                .records_ref()
                .any(|r| matches!(r.kind, Kind::Peer { .. }))
        {
            return Err(Error::Full);
        }
        // Prefer unused wire slots, then cycle across every drained slot.
        // Quarantined PIDs remain excluded even after a complete rotation.
        let wlan = (self.next_client..PEER_END)
            .chain(GLOBAL + 1..self.next_client)
            .find(|&index| {
                self.drained_clients[usize::from(index)] == Some(interface.incarnation)
                    && self.records[usize::from(index)].is_none()
            })
            .ok_or(Error::Full)?;
        let station = self.reserve(wlan, kind)?;
        self.next_client = if wlan + 1 == PEER_END {
            GLOBAL + 1
        } else {
            wlan + 1
        };
        Ok(station)
    }

    /// Does activation have to inherit the existing closed TX status pool?
    #[must_use = "preserve outstanding wire reports on a recycled client WCID"]
    pub fn inherits_client_pool(&self, station: Station) -> bool {
        let Ok(Record {
            kind: Kind::Peer { interface, .. },
            ..
        }) = self.record_ref(station)
        else {
            return false;
        };
        self.drained_clients[usize::from(station.wlan)] == Some(interface.incarnation)
    }

    /// Look up the exact original station even if admission is closed.
    ///
    /// # Errors
    /// Unknown or stale identity.
    pub fn record(&self, station: Station) -> Result<Record, Error> {
        self.record_ref(station).copied()
    }

    pub(crate) fn record_ref(&self, station: Station) -> Result<&Record, Error> {
        self.records
            .get(usize::from(station.wlan))
            .and_then(Option::as_ref)
            .filter(|r| r.station == station)
            .ok_or(Error::Stale)
    }

    pub(crate) fn set_bss_state(
        &mut self,
        interface: Station,
        profile: Option<crate::control::BssProfile>,
        beacon: Option<crate::control::BeaconTiming>,
        tx: Option<crate::control::TxBss>,
    ) -> Result<(), Error> {
        let record = self.exact_mut(interface)?;
        let Kind::Interface { bss } = record.kind else {
            return Err(Error::Geometry);
        };
        record.bss_profile = profile;
        record.beacon_timing = beacon;
        self.tx_bss[usize::from(bss)] = tx;
        Ok(())
    }

    pub(crate) fn retain_initial_client(
        &mut self,
        interface: Station,
        initial: crate::control::InitialClient,
    ) -> Result<(), Error> {
        let Kind::Interface { bss } = self.record_ref(interface)?.kind else {
            return Err(Error::Geometry);
        };
        self.initial_client[usize::from(bss)] = Some(initial);
        Ok(())
    }

    /// Retained TX configuration for this exact owning interface.
    /// # Errors
    /// Stale station or non-interface identity.
    pub fn tx_bss(&self, interface: Station) -> Result<Option<crate::control::TxBss>, Error> {
        Ok(self.tx_bss_ref(interface)?.copied())
    }

    /// Borrow the acknowledged TX configuration without copying its entire record.
    /// # Errors
    /// Stale station or non-interface identity.
    pub fn tx_bss_ref(&self, interface: Station) -> Result<Option<&crate::control::TxBss>, Error> {
        let Kind::Interface { bss } = self.record_ref(interface)?.kind else {
            return Err(Error::Geometry);
        };
        Ok(self.tx_bss[usize::from(bss)].as_ref())
    }

    /// Resolve the owning BSS of an interface or peer record.
    ///
    /// # Errors
    /// Stale identity or global station (which has no BSS).
    pub fn interface(&self, station: Station) -> Result<(Station, u8), Error> {
        let record = self.record_ref(station)?;
        let interface = match record.kind {
            Kind::Interface { .. } => station,
            Kind::Peer { interface, .. } | Kind::Broadcast { interface } => interface,
            Kind::Global => return Err(Error::Geometry),
        };
        let Kind::Interface { bss } = self.record_ref(interface)?.kind else {
            return Err(Error::Geometry);
        };
        Ok((interface, bss))
    }

    /// Resolve the exact outstanding reservation for command encoding.
    ///
    /// # Errors
    /// Stale operation or target without a BSS.
    pub fn target(&self, ticket: Ticket) -> Result<Target, Error> {
        let record = self.record_ref(ticket.station)?;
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
        self.active_ref(epoch, wlan).copied()
    }

    pub(crate) fn active_ref(&self, epoch: Epoch, wlan: u16) -> Option<&Record> {
        let record = self
            .records
            .get(usize::from(wlan))
            .and_then(Option::as_ref)?;
        if record.station.epoch != epoch || record.phase != Phase::Active {
            return None;
        }
        if let Some(interface) = record.kind.parent()
            && self.record_ref(interface).ok()?.phase != Phase::Active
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
            .any(|r| r.kind.parent() == Some(station))
    }

    /// Cancel an allocation that has never been exposed to firmware or DMA.
    ///
    /// # Errors
    /// Unknown identity or programming already started.
    pub fn cancel(&mut self, station: Station) -> Result<(), Error> {
        if self.record(station)?.phase != Phase::Reserved {
            return Err(Error::Phase);
        }
        if self.dependents(station) {
            return Err(Error::Dependents);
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
        if record.phase != Phase::Active || record.programming() {
            return Err(Error::Phase);
        }
        if self.records.iter().flatten().any(|r| {
            r.kind.parent() == Some(station)
                && !(matches!(r.phase, Phase::Closing | Phase::Retired)
                    || matches!(r.kind, Kind::Broadcast { .. }) && r.phase == Phase::Reserved)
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
        self.begin_group(station, operation, None)
    }

    fn closed_client_members(&self, interface: Station) -> Result<Option<Station>, Error> {
        let owner = self.record_ref(interface)?;
        let bss = self.tx_bss_ref(interface)?.ok_or(Error::Phase)?;
        if owner.data_key.is_some() || owner.mld_primary.is_some() {
            return Err(Error::Phase);
        }
        let alias = (bss.broadcast != interface).then_some(bss.broadcast);
        if self.records_ref().any(|record| {
            record.kind.parent() == Some(interface)
                && (Some(record.station) != alias
                    || record.kind != (Kind::Broadcast { interface })
                    || record.phase != Phase::Closing
                    || record.programming()
                    || record.data_key.is_some()
                    || record.mld_primary.is_some())
        }) {
            return Err(Error::Dependents);
        }
        if let Some(alias) = alias
            && self.record_ref(alias)?.kind != (Kind::Broadcast { interface })
        {
            return Err(Error::Geometry);
        }
        Ok(alias)
    }

    fn client_restore_input(
        &self,
        interface: Station,
        phase: Phase,
    ) -> Result<
        (
            crate::control::InitialClient,
            crate::control::BssProfile,
            Station,
        ),
        Error,
    > {
        use crate::control::BssState;
        let owner = self.record_ref(interface)?;
        let Kind::Interface { bss } = owner.kind else {
            return Err(Error::Geometry);
        };
        let initial = self.initial_client[usize::from(bss)].ok_or(Error::Phase)?;
        let profile = owner.bss_profile.ok_or(Error::Phase)?;
        let tx = self.tx_bss_ref(interface)?.ok_or(Error::Phase)?;
        if owner.phase != phase
            || profile.state != BssState::Inactive
            || profile.connection != initial.connection
            || tx.revision() != profile.revision()
            || tx.basic_station() == interface
            || self.record_ref(tx.basic_station()).is_ok()
        {
            return Err(Error::Phase);
        }
        self.closed_client_members(interface)?;
        Ok((initial, profile, tx.broadcast))
    }

    /// Reserve restoration of the original disconnected client BASIC.
    /// Each peer must have been fenced and released or retired with its
    /// original status pool still closed. The caller must join the retained
    /// BSS/link producers while the interface and its BMC remain closed.
    ///
    /// # Errors
    /// Missing original client BASIC, non-inactive BSS, retained dependents,
    /// or exhausted operation serial.
    pub fn begin_restore_client(&mut self, interface: Station) -> Result<Ticket, Error> {
        self.client_restore_input(interface, Phase::Reconfigured)?;
        let ticket = Ticket {
            station: interface,
            serial: self.serial()?,
            operation: Operation::Update,
            advance: None,
            restore_client: true,
        };
        let owner = self.exact_mut(interface)?;
        owner.phase = Phase::Updating;
        owner.transaction = Some(ticket);
        Ok(ticket)
    }

    pub(crate) fn client_restore(
        &self,
        ticket: Ticket,
    ) -> Result<
        (
            crate::control::InitialClient,
            crate::control::BssProfile,
            Station,
        ),
        Error,
    > {
        if !ticket.restores_client() || self.target(ticket)?.station() != ticket.station() {
            return Err(Error::Stale);
        }
        self.client_restore_input(ticket.station(), Phase::Updating)
    }

    /// Validate the exact acknowledged restoration before reopening the
    /// original interface and optional separate BMC status owners.
    ///
    /// # Errors
    /// Stale receipt, inconsistent BASIC, retained dependents, or exhausted
    /// activation serials.
    pub fn restored_client_members(&self, ticket: Ticket) -> Result<Option<Station>, Error> {
        use crate::control::BssState;
        if !ticket.restores_client() {
            return Err(Error::Stale);
        }
        let interface = ticket.station();
        let owner = self.record_ref(interface)?;
        let profile = owner.bss_profile.ok_or(Error::Phase)?;
        let tx = self.tx_bss_ref(interface)?.ok_or(Error::Phase)?;
        if owner.phase != Phase::Reconfigured
            || owner.programming()
            || owner
                .activation
                .is_some_and(|serial| serial >= ticket.serial())
            || profile.state != BssState::Disconnected
            || profile.revision() != ticket
            || tx.revision() != ticket
            || tx.basic_station() != interface
        {
            return Err(Error::Stale);
        }
        let alias = self.closed_client_members(interface)?;
        self.serial
            .checked_add(1 + u64::from(alias.is_some()))
            .ok_or(Error::Exhausted)?;
        Ok(alias)
    }

    /// Atomically reopen the original restored interface/BMC pair.
    /// The platform has already restored both original status and host
    /// admission owners under its serialized operation gate.
    ///
    /// # Errors
    /// Stale restoration, retained dependencies, or exhausted serials.
    pub fn activate_restored_client(&mut self, ticket: Ticket) -> Result<(), Error> {
        let alias = self.restored_client_members(ticket)?;
        for station in core::iter::once(ticket.station()).chain(alias) {
            let activation = self.serial()?;
            let record = self.exact_mut(station)?;
            record.activation = Some(activation);
            record.phase = Phase::Active;
        }
        Ok(())
    }

    /// Reserve a monotonic first-association update on an active, unkeyed
    /// peer WCID. No activation serial is renewed and no PID is recycled.
    /// The original MLME/Port must prevent data publication until the
    /// association completion and serialize hardware programming.
    ///
    /// # Errors
    /// Stale, already associated, keyed or overlapping BSS/peer operation.
    pub fn begin_advance(
        &mut self,
        station: Station,
        next: crate::control::StationState,
    ) -> Result<Ticket, Error> {
        use crate::control::{BssState, Connection, StationState};
        let record = self.record(station)?;
        let Kind::Peer {
            interface, peer, ..
        } = record.kind
        else {
            return Err(Error::Geometry);
        };
        let original = record.peer_program.ok_or(Error::Phase)?;
        let owner = self.record(interface)?;
        if record.phase != Phase::Active
            || owner.phase != Phase::Active
            || original.connection != Connection::InfrastructureAp as u32
            || !matches!(
                (original.state, next),
                (
                    StationState::None,
                    StationState::Authenticated | StationState::Associated
                ) | (StationState::Authenticated, StationState::Associated)
            )
            || owner.bss_profile.is_none_or(|profile| {
                profile.connection != Connection::InfrastructureStation
                    || profile.state != BssState::Disconnected
            })
            || self.records_ref().any(|other| {
                (other.station == interface
                    || other.kind.parent() == Some(interface)
                    || matches!(other.kind, Kind::Peer { peer: p, .. } if p == peer))
                    && (other.data_key.is_some()
                        || other.programming()
                        || !matches!(
                            other.phase,
                            Phase::Active | Phase::Reserved | Phase::Prepared
                        ))
            })
        {
            return Err(Error::Phase);
        }
        let ticket = Ticket {
            station,
            serial: self.serial()?,
            operation: Operation::Update,
            advance: Some(next),
            restore_client: false,
        };
        self.exact_mut(station)?.transaction = Some(ticket);
        Ok(ticket)
    }

    pub(crate) fn set_peer_program(
        &mut self,
        station: Station,
        program: crate::control::PeerProgram,
    ) -> Result<(), Error> {
        let record = self.exact_mut(station)?;
        if !matches!(record.kind, Kind::Peer { .. }) {
            return Err(Error::Geometry);
        }
        record.peer_program = Some(program);
        Ok(())
    }

    pub(crate) fn set_mld_primary(
        &mut self,
        station: Station,
        primary: NonZeroU64,
    ) -> Result<(), Error> {
        let record = self.exact_mut(station)?;
        if !matches!(record.kind, Kind::Peer { .. })
            || record.mld_primary.is_some_and(|old| old != primary)
        {
            return Err(Error::Phase);
        }
        record.mld_primary = Some(primary);
        Ok(())
    }

    /// Shared firmware MLD routing was possibly changed. The caller
    /// serialized and drained all affected transmit owners before the
    /// command. Retain every original index and invalidate admission.
    pub(crate) fn fault_mld_members(&mut self, affected: impl Fn(&Record) -> bool) {
        for record in self.records.iter_mut().flatten().filter(|r| affected(r)) {
            record.phase = Phase::Faulted;
            record.peer_program = None;
        }
    }

    fn removal_member(target: &Record, candidate: &Record) -> bool {
        target.station == candidate.station
            || target.mld_primary.is_some() && target.mld_primary == candidate.mld_primary
    }

    fn removal_dependency(&self, target: &Record, candidate: &Record) -> bool {
        if Self::removal_member(target, candidate) {
            return true;
        }
        let (Kind::Peer { peer, .. }, Some(key)) = (candidate.kind, candidate.data_key) else {
            return false;
        };
        self.records_ref().any(|member| {
            Self::removal_member(target, member)
                && matches!(member.kind, Kind::Peer { peer: p, .. } if p == peer)
                && member.data_key == Some(key)
        })
    }

    /// Members affected by a station removal. Only actual acknowledged
    /// firmware MLD membership joins records; a host peer can also have
    /// independently programmed links.
    /// # Errors
    /// Unknown or stale station.
    pub fn removal_members(
        &self,
        station: Station,
    ) -> Result<impl Iterator<Item = Station> + '_, Error> {
        let target = self.record_ref(station)?;
        Ok(self.records_ref().filter_map(move |record| {
            Self::removal_member(target, record).then_some(record.station)
        }))
    }

    /// All owners that must quiesce for removal, including surviving
    /// stations which share the exact same hardware key scope.
    /// # Errors
    /// Unknown or stale station.
    pub fn removal_dependencies(
        &self,
        station: Station,
    ) -> Result<impl Iterator<Item = Station> + '_, Error> {
        let target = self.record_ref(station)?;
        Ok(self.records_ref().filter_map(move |record| {
            self.removal_dependency(target, record)
                .then_some(record.station)
        }))
    }

    /// Reserve a single interface lifecycle operation including its optional
    /// independently allocated broadcast WCID. Both owners share its outcome.
    ///
    /// # Errors
    /// Wrong phase, foreign alias, other dependent owners or exhausted serial.
    pub fn begin_interface(
        &mut self,
        station: Station,
        operation: Operation,
        alias: Option<Station>,
    ) -> Result<Ticket, Error> {
        if !matches!(self.record(station)?.kind, Kind::Interface { .. })
            || operation == Operation::Update
        {
            return Err(Error::Geometry);
        }
        if self
            .records()
            .any(|r| r.kind.parent() == Some(station) && Some(r.station) != alias)
        {
            return Err(Error::Dependents);
        }
        if let Some(alias) = alias {
            let record = self.record(alias)?;
            if record.kind != (Kind::Broadcast { interface: station })
                || record.data_key.is_some()
                || !matches!(
                    (record.phase, operation),
                    (Phase::Reserved, Operation::Install) | (Phase::Closing, Operation::Remove)
                )
            {
                return Err(Error::Phase);
            }
        }
        if operation == Operation::Remove
            && self
                .tx_bss(station)?
                .is_none_or(|bss| bss.broadcast != alias.unwrap_or(station))
        {
            return Err(Error::Phase);
        }
        self.begin_group(station, operation, alias)
    }

    /// Check whether this exact closed peer can be removed now. A
    /// firmware MLD anchor must wait for members which are not covered
    /// by its own removal transaction.
    ///
    /// # Errors
    /// Wrong phase, outstanding keys or dependent firmware members.
    pub fn check_peer_removal(&self, station: Station) -> Result<(), Error> {
        let record = self.record_ref(station)?;
        if record.phase != Phase::Closing
            || record.programming()
            || !matches!(record.kind, Kind::Peer { .. })
        {
            return Err(Error::Phase);
        }
        self.validate_removal(record)
    }

    fn validate_removal(&self, record: &Record) -> Result<(), Error> {
        let affected = |r: &Record| Self::removal_member(record, r);
        // MLD_OFF executes before STA_REC_REMOVE and tears down the
        // entire firmware group. Its primary may be a different host
        // link. Do not remove that anchor independently while other
        // members still reference it.
        if self
            .records_ref()
            .any(|r| r.mld_primary == Some(record.station.incarnation) && !affected(r))
        {
            return Err(Error::Dependents);
        }
        for member in self.records_ref().filter(|r| affected(r)) {
            if member.phase != Phase::Closing || member.programming() {
                return Err(Error::Phase);
            }
            if let Some(key) = member.data_key {
                let Kind::Peer { peer, .. } = member.kind else {
                    return Err(Error::Phase);
                };
                let mut surviving = false;
                for sibling in self.records_ref().filter(|r| {
                    !affected(r)
                        && matches!(r.kind, Kind::Peer { peer:p,.. } if p==peer)
                        && r.data_key == Some(key)
                }) {
                    if sibling.phase != Phase::Closing {
                        return Err(Error::Phase);
                    }
                    surviving = true;
                }
                if !surviving {
                    return Err(Error::Phase);
                }
            }
            if let Kind::Peer {
                interface,
                peer,
                lifetime,
                ..
            } = member.kind
                && self.record(interface)?.data_key.is_some_and(|key| {
                    key.scope
                        == Scope::Group {
                            peer,
                            link: lifetime,
                        }
                })
            {
                return Err(Error::Phase);
            }
        }
        Ok(())
    }

    fn begin_group(
        &mut self,
        station: Station,
        operation: Operation,
        alias: Option<Station>,
    ) -> Result<Ticket, Error> {
        let record = self.record(station)?;
        let phase = match (record.phase, operation) {
            (Phase::Reserved, Operation::Install) => Phase::Programming,
            (Phase::Closing, Operation::Update) => Phase::Updating,
            (Phase::Closing, Operation::Remove) => Phase::Removing,
            _ => return Err(Error::Phase),
        };
        let group = record.mld_primary;
        if operation == Operation::Remove {
            self.validate_removal(&record)?;
        }
        if matches!(operation, Operation::Install | Operation::Remove)
            && self
                .records()
                .any(|r| r.kind.parent() == Some(station) && Some(r.station) != alias)
        {
            return Err(Error::Dependents);
        }
        match record.kind {
            Kind::Broadcast { interface } => {
                if operation == Operation::Update || self.record(interface)?.phase != Phase::Closing
                {
                    return Err(Error::Phase);
                }
            }
            Kind::Peer { interface, .. }
                if operation != Operation::Remove
                    && self.record(interface)?.phase != Phase::Active =>
            {
                return Err(Error::Phase);
            }
            _ => {}
        }
        let ticket = Ticket {
            station,
            serial: self.serial()?,
            operation,
            advance: None,
            restore_client: false,
        };
        let record = self.exact_mut(station)?;
        record.phase = phase;
        record.transaction = Some(ticket);
        if let Some(alias) = alias {
            let record = self.exact_mut(alias)?;
            record.phase = phase;
            record.transaction = Some(ticket);
        }
        if operation == Operation::Remove && group.is_some() {
            for member in self
                .records
                .iter_mut()
                .flatten()
                .filter(|r| r.station != station && r.mld_primary == group)
            {
                member.phase = phase;
                member.transaction = Some(ticket);
            }
        }
        Ok(ticket)
    }

    /// Identify the broadcast WCID included in the original interface ticket.
    ///
    /// # Errors
    /// Stale ticket.
    pub fn grouped_broadcast(&self, ticket: Ticket) -> Result<Option<Station>, Error> {
        self.target(ticket)?;
        Ok(self
            .records_ref()
            .find(|r| {
                r.kind
                    == (Kind::Broadcast {
                        interface: ticket.station,
                    })
                    && r.transaction == Some(ticket)
            })
            .map(|r| r.station))
    }

    /// Complete precisely the currently reserved operation. A failed
    /// published sequence retains the index until device-wide recovery.
    ///
    /// # Errors
    /// Stale or already consumed operation.
    pub fn complete(&mut self, ticket: Ticket, outcome: Outcome) -> Result<(), Error> {
        let alias = if matches!(self.record(ticket.station)?.kind, Kind::Interface { .. }) {
            self.grouped_broadcast(ticket)?
        } else {
            None
        };
        let target = self.record(ticket.station)?;
        if target.transaction != Some(ticket)
            || ticket.operation == Operation::Remove
                && self.records_ref().any(|record| {
                    Self::removal_member(&target, record) && record.transaction != Some(ticket)
                })
        {
            return Err(Error::Stale);
        }
        if ticket.operation == Operation::Remove && outcome == Outcome::Failed {
            // A partial/uncertain group removal may also affect a key
            // retained by independently programmed, quiesced peer links.
            for index in 0..self.records.len() {
                if self.records[index].as_ref().is_some_and(|candidate| {
                    candidate.phase == Phase::Closing && self.removal_dependency(&target, candidate)
                }) && let Some(candidate) = self.records[index].as_mut()
                {
                    candidate.phase = Phase::Faulted;
                }
            }
        }
        let record = self.exact_mut(ticket.station)?;
        record.phase = match (ticket.operation, outcome) {
            (Operation::Update, Outcome::Accepted | Outcome::Unpublished)
                if ticket.advance.is_some() =>
            {
                Phase::Active
            }
            (_, Outcome::Failed) => Phase::Faulted,
            (Operation::Install, Outcome::Unpublished) => Phase::Reserved,
            (Operation::Update, Outcome::Unpublished) if ticket.restores_client() => {
                Phase::Reconfigured
            }
            (_, Outcome::Unpublished) => Phase::Closing,
            (Operation::Remove, Outcome::Accepted) => Phase::Retired,
            (Operation::Install, Outcome::Accepted) => Phase::Prepared,
            (Operation::Update, Outcome::Accepted) => Phase::Reconfigured,
        };
        record.transaction = None;
        let removed_by = (ticket.operation == Operation::Remove && outcome == Outcome::Accepted)
            .then_some(ticket.serial);
        record.removed_by = removed_by;
        let phase = record.phase;
        if outcome == Outcome::Failed
            || (outcome == Outcome::Accepted && ticket.operation == Operation::Remove)
        {
            record.bss_profile = None;
            record.beacon_timing = None;
            record.peer_program = None;
        }
        let group = record.mld_primary;
        if ticket.operation == Operation::Remove && outcome == Outcome::Accepted {
            record.data_key = None;
            record.mld_primary = None;
        }
        let kind = record.kind;
        if let Kind::Interface { bss } = kind
            && (outcome == Outcome::Failed
                || (outcome == Outcome::Accepted && ticket.operation == Operation::Remove))
        {
            self.tx_bss[usize::from(bss)] = None;
            self.initial_client[usize::from(bss)] = None;
        }
        if let Some(alias) = alias {
            let record = self.exact_mut(alias)?;
            record.phase = phase;
            record.transaction = None;
            record.removed_by = removed_by;
        }
        if ticket.operation == Operation::Remove && group.is_some() {
            for member in self
                .records
                .iter_mut()
                .flatten()
                .filter(|r| r.station != ticket.station && r.mld_primary == group)
            {
                member.transaction = None;
                member.removed_by = removed_by;
                member.phase = phase;
                if outcome != Outcome::Unpublished {
                    member.peer_program = None;
                }
                if outcome == Outcome::Accepted {
                    member.data_key = None;
                    member.mld_primary = None;
                }
            }
        }
        // A BMC command changes the parent's firmware BSS routing.
        // On uncertainty the entire closed BSS must stay unavailable.
        if outcome == Outcome::Failed
            && let Kind::Broadcast { interface } = kind
        {
            self.fail_closed(interface)?;
        }
        Ok(())
    }

    /// Activate only after firmware programming and matching host owners
    /// (keys, queues, status pool and link context) have been installed.
    ///
    /// # Errors
    /// Stale or not prepared.
    pub fn check_activation(&self, station: Station) -> Result<(), Error> {
        if self.serial == u64::MAX {
            return Err(Error::Exhausted);
        }
        let current = self.record(station)?;
        if !matches!(current.phase, Phase::Prepared | Phase::Reconfigured)
            || current
                .bss_profile
                .is_some_and(|profile| profile.state == crate::control::BssState::Inactive)
        {
            return Err(Error::Phase);
        }
        if current.bss_profile.is_some_and(|profile| {
            let revision = profile.revision();
            revision.restores_client()
                && current
                    .activation
                    .is_none_or(|serial| serial < revision.serial())
        }) {
            return Err(Error::Phase);
        }
        if let Some(interface) = current.kind.parent()
            && self.record(interface)?.phase != Phase::Active
        {
            return Err(Error::Phase);
        }
        if let Kind::Peer { peer, .. } = current.kind
            && self.records().any(|r| {
                matches!(r.kind, Kind::Peer { peer:p,.. } if p==peer)
                    && r.station != station
                    && (r.phase == Phase::Faulted
                        || r.data_key.is_some() && r.data_key != current.data_key)
            })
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
        let activation = self.serial()?;
        let record = self.exact_mut(station)?;
        record.activation = Some(activation);
        record.phase = Phase::Active;
        Ok(())
    }

    /// Reopen a closed station without making any firmware changes.
    /// The caller still has to re-enable its quiesced host owners.
    ///
    /// # Errors
    /// Station is not closed or is stale.
    pub fn cancel_close(&mut self, station: Station) -> Result<(), Error> {
        if self.records().any(|r| {
            r.kind == Kind::Broadcast { interface: station }
                && matches!(
                    r.phase,
                    Phase::Programming | Phase::Removing | Phase::Faulted
                )
        }) {
            return Err(Error::Dependents);
        }
        let record = self.exact_mut(station)?;
        if record.phase != Phase::Closing {
            return Err(Error::Phase);
        }
        record.phase = Phase::Reconfigured;
        Ok(())
    }

    pub(crate) fn update_key(
        &mut self,
        station: Station,
        expected: Option<Identity>,
        next: Option<Identity>,
        active: bool,
    ) -> Result<(), Error> {
        let record = self.exact_mut(station)?;
        if record.programming()
            || record.data_key != expected
            || if active {
                record.phase != Phase::Active
                    || match (expected, next) {
                        (None, Some(_)) => false,
                        (Some(old), Some(new)) => {
                            !matches!(record.kind, Kind::Interface { .. } | Kind::Broadcast { .. })
                                || !matches!(old.scope, Scope::Group { .. })
                                || old.scope != new.scope
                                || old.index == new.index
                                || old.generation >= new.generation
                        }
                        _ => true,
                    }
            } else {
                !matches!(record.phase, Phase::Closing | Phase::Prepared)
            }
        {
            return Err(Error::Phase);
        }
        record.data_key = next;
        Ok(())
    }

    /// Keep a closed station unavailable after an ambiguous key or BSS
    /// operation. Recovery must establish a new device epoch.
    ///
    /// # Errors
    /// Station is stale or no longer closed.
    pub fn fail_closed(&mut self, station: Station) -> Result<(), Error> {
        let record = self.exact_mut(station)?;
        if record.phase != Phase::Closing {
            return Err(Error::Phase);
        }
        record.phase = Phase::Faulted;
        Ok(())
    }

    /// Keep a live WCID unavailable following an ambiguous initial key
    /// transaction. The platform must stop status admission and recover.
    ///
    /// # Errors
    /// Unknown or non-active record.
    pub fn fail_active_key(&mut self, station: Station) -> Result<(), Error> {
        let record = self.exact_mut(station)?;
        if record.phase != Phase::Active {
            return Err(Error::Phase);
        }
        record.phase = Phase::Faulted;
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

    /// Join the exact acknowledged removal ticket to its retained record.
    /// No unpublished, failed or superseded command can create this receipt.
    ///
    /// # Errors
    /// The original target has not acknowledged removal or was released.
    pub fn removed(&self, ticket: Ticket) -> Result<Removed, Error> {
        let record = self.record(ticket.station)?;
        if ticket.operation != Operation::Remove
            || record.phase != Phase::Retired
            || record.removed_by != Some(ticket.serial)
        {
            return Err(Error::Phase);
        }
        self.removed_for(ticket.station)
    }

    /// Recover the same acknowledged removal from any retained member,
    /// including when its command target is no longer present.
    ///
    /// # Errors
    /// The exact station has not acknowledged removal or was released.
    pub fn removed_for(&self, station: Station) -> Result<Removed, Error> {
        let record = self.record_ref(station)?;
        if record.phase != Phase::Retired {
            return Err(Error::Phase);
        }
        Ok(Removed {
            epoch: self.epoch,
            serial: record.removed_by.ok_or(Error::Phase)?,
        })
    }

    /// Remaining original members of this exact acknowledged removal,
    /// even after firmware MLD membership is cleared or the command
    /// target has already been released. No newly allocated WCID joins it.
    ///
    /// # Errors
    /// Wrong device epoch or no remaining members of the original removal.
    pub fn removed_members(
        &self,
        receipt: Removed,
    ) -> Result<impl Iterator<Item = Station> + '_, Error> {
        let matches = move |record: &&Record| {
            record.phase == Phase::Retired && record.removed_by == Some(receipt.serial())
        };
        if receipt.epoch() != self.epoch || !self.records_ref().any(|record| matches(&record)) {
            return Err(Error::Stale);
        }
        Ok(self
            .records_ref()
            .filter(matches)
            .map(|record| record.station))
    }

    /// Recover one retirement scope covering every original peer WCID,
    /// even when the firmware retired several independent MLD groups.
    ///
    /// # Errors
    /// Missing origin, unacknowledged member, or a foreign removal group.
    pub fn removed_peer(&self, origin: Station, peer: NonZeroU64) -> Result<RemovedPeer, Error> {
        if !matches!(self.record_ref(origin)?.kind, Kind::Interface { .. }) {
            return Err(Error::Geometry);
        }
        let mut latest = None;
        let mut members = 0_u16;
        let mut anchored = false;
        for record in self.records_ref() {
            let Kind::Peer {
                interface,
                peer: member,
                ..
            } = record.kind
            else {
                continue;
            };
            if member != peer {
                continue;
            }
            if record.phase != Phase::Retired
                || record.data_key.is_some()
                || record.mld_primary.is_some()
            {
                return Err(Error::Phase);
            }
            let serial = record.removed_by.ok_or(Error::Phase)?;
            if self.records_ref().any(|other| {
                other.removed_by == Some(serial)
                    && !matches!(other.kind, Kind::Peer { peer: p, .. } if p == peer)
            }) {
                return Err(Error::Dependents);
            }
            self.record_ref(interface)?;
            anchored |= interface == origin;
            members += 1;
            latest = Some(latest.map_or(serial, |old: NonZeroU64| old.max(serial)));
        }
        if !anchored {
            return Err(Error::Stale);
        }
        Ok(RemovedPeer {
            origin,
            peer,
            latest: latest.ok_or(Error::Stale)?,
            members,
        })
    }

    /// Check a member of the original complete peer scope during release.
    /// The caller validates the whole receipt before releasing any member.
    ///
    /// # Errors
    /// Foreign or replacement incarnation, or newer removal transaction.
    pub fn check_removed_peer_member(
        &self,
        receipt: RemovedPeer,
        station: Station,
    ) -> Result<Removed, Error> {
        let record = self.record_ref(station)?;
        if receipt.epoch() != self.epoch
            || !matches!(record.kind, Kind::Peer { peer, .. } if peer == receipt.peer)
        {
            return Err(Error::Stale);
        }
        let removed = self.removed_for(station)?;
        if removed.serial() > receipt.latest {
            return Err(Error::Stale);
        }
        Ok(removed)
    }

    /// Check membership without resolving the numeric WCID again.
    ///
    /// # Errors
    /// A foreign or already released member, or wrong removal receipt.
    pub fn check_removed(&self, receipt: Removed, station: Station) -> Result<(), Error> {
        let record = self.record_ref(station)?;
        if receipt.epoch() != self.epoch
            || record.phase != Phase::Retired
            || record.removed_by != Some(receipt.serial())
        {
            return Err(Error::Stale);
        }
        Ok(())
    }

    /// Detach one removed single-link peer without ever reassigning its
    /// numeric WCID in this device epoch. RX can no longer resolve the old
    /// peer and late TX status cannot be matched to a replacement. The
    /// caller keeps the original closed status pool until device teardown.
    ///
    /// # Errors
    /// Foreign or partial removal, dependent records, or a stale station.
    pub fn retire_peer_wcid(
        &mut self,
        receipt: RemovedPeer,
        station: Station,
    ) -> Result<(), Error> {
        if receipt.members != 1 || self.removed_peer(receipt.origin, receipt.peer)? != receipt {
            return Err(Error::Stale);
        }
        self.check_removed_peer_member(receipt, station)?;
        self.check_release(station)?;
        self.retired_wcids |= 1 << station.wlan;
        self.drained_clients[usize::from(station.wlan)] = None;
        self.records[usize::from(station.wlan)] = None;
        Ok(())
    }

    /// Retire an inactive single-link client's WCID into its interface's
    /// rotation. The caller must observe firmware, WTBL and PLE removal,
    /// join the host RX prefixes and mailbox, and preserve the closed
    /// status pool until the next activation or device teardown.
    ///
    /// # Errors
    /// Wrong BSS mode, owner or peer, incomplete removal, or stale identity.
    pub fn retire_drained_client(
        &mut self,
        receipt: RemovedPeer,
        station: Station,
    ) -> Result<(), Error> {
        use crate::control::{BssMode, BssState, Connection};
        let owner = self.record_ref(receipt.origin)?;
        let profile = owner.bss_profile_ref().ok_or(Error::Phase)?;
        let bss = self.tx_bss_ref(receipt.origin)?.ok_or(Error::Phase)?;
        if owner.phase != Phase::Reconfigured
            || profile.state != BssState::Inactive
            || profile.connection != Connection::InfrastructureStation
            || bss.basic_station() != station
            || !bss
                .membership
                .is_some_and(|membership| membership.mode == BssMode::Single)
        {
            return Err(Error::Phase);
        }
        self.retire_peer_wcid(receipt, station)?;
        self.drained_clients[usize::from(station.wlan)] = Some(receipt.origin.incarnation);
        Ok(())
    }

    /// Release only the member belonging to the exact acknowledged
    /// removal after the independent physical fence. Other groups and
    /// newly allocated WCIDs cannot be released by a stale receipt.
    ///
    /// # Errors
    /// Foreign or stale removal, or remaining dependent records.
    pub fn release_removed_after_fence(
        &mut self,
        receipt: Removed,
        station: Station,
    ) -> Result<(), Error> {
        self.check_removed(receipt, station)?;
        self.release_after_fence(station)
    }

    /// Remove the retired record only after the external station fence:
    /// synchronized host submissions, all token and status owners retired,
    /// firmware removal and all earlier RX/TXS events drained.
    ///
    /// # Errors
    /// Stale or non-retired station, or remaining dependent records.
    pub fn release_after_fence(&mut self, station: Station) -> Result<(), Error> {
        self.check_release(station)?;
        if station.wlan < PEER_END {
            // A full fence also removes the status pool. A subsequent owner
            // must register a fresh one, even for the same client interface.
            self.retired_wcids &= !(1 << station.wlan);
            self.drained_clients[usize::from(station.wlan)] = None;
        }
        self.records[usize::from(station.wlan)] = None;
        Ok(())
    }

    /// Check release dependencies before destroying an external status
    /// or association owner. The platform serializes release with registry
    /// changes under its original operation gate.
    ///
    /// # Errors
    /// Stale/non-retired station or remaining dependent records.
    pub fn check_release(&self, station: Station) -> Result<(), Error> {
        if self.record(station)?.phase != Phase::Retired {
            return Err(Error::Phase);
        }
        if self.dependents(station)
            || self
                .records_ref()
                .any(|r| r.mld_primary == Some(station.incarnation))
        {
            return Err(Error::Dependents);
        }
        Ok(())
    }
}
