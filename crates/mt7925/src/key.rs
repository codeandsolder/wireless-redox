// SPDX-License-Identifier: GPL-2.0-only
//! Connac3 `KEY_V3` data-key programming across exact station incarnations.
//!
//! The firmware removes keys by WCID and key type. Keep a single transmit
//! key per scope. Station GTK rotation installs the next receive index
//! alongside the old one and clears the entire scope on disconnect.
//! Management integrity keys remain host-owned.

use wireless_mac80211::rx_security::{
    self, Algorithm, Identity, Keys, Operation, Outcome, Phase, Scope,
};

use crate::{
    control::STATION,
    mcu::Response,
    session::{Epoch, Reply},
    station::{self, Kind, Registry},
    status::{STATION_COUNT, Station},
    transport::{self, Link, Publication, SessionTransport},
};

/// Original interface transmit group-key owner.
pub mod local;

/// Eight-byte station request header and packed 68-byte `KEY_V3` TLV.
pub const PAYLOAD_LEN: usize = 76;

/// Negotiated addresses and selector for an exact peer or local BSS link.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Binding {
    /// Original peer WCID, or interface WCID for a local group TX key.
    pub station: Station,
    /// Peer link address, or local BSSID for a group TX key.
    pub address: [u8; 6],
    /// BSS address used for group-key commands.
    pub bssid: [u8; 6],
    /// Own MAC index in the station request.
    pub own_mac: u8,
}

impl Binding {
    fn validate(self) -> Result<(), Error> {
        if self.own_mac >= 64 || !unicast(self.address) || !unicast(self.bssid) {
            return Err(Error::Geometry);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Target {
    station: Station,
    bss: u8,
    muar: u8,
    address: [u8; 6],
    pairwise: bool,
}

impl Target {
    fn encode(
        self,
        phase: Phase,
        algorithm: Algorithm,
        index: u8,
        material: &[u8],
        output: &mut [u8; PAYLOAD_LEN],
    ) {
        output.fill(0);
        let [lo, hi] = self.station.wlan.to_le_bytes();
        output[..8].copy_from_slice(&[self.bss, lo, 1, 0, 1, self.muar, hi, 0]);
        output[8..12].copy_from_slice(&[0x27, 0, 68, 0]);
        output[13] = u8::from(self.pairwise);
        output[14] = u8::from(self.pairwise);
        output[16..22].copy_from_slice(&self.address);
        output[22] = self.bss;
        output[26] = lo;
        output[27] = 1;
        if matches!(phase, Phase::Installing | Phase::Extending) {
            output[12] = 1;
            output[23] = match algorithm {
                Algorithm::Tkip => 2,
                Algorithm::Ccmp128 => 4,
                Algorithm::Ccmp256 => 10,
                Algorithm::Gcmp128 => 11,
                Algorithm::Gcmp256 => 12,
            };
            output[24] = index;
            output[25] = match algorithm {
                Algorithm::Ccmp128 | Algorithm::Gcmp128 => 16,
                _ => 32,
            };
            output[28..28 + material.len()].copy_from_slice(material);
            if algorithm == Algorithm::Tkip {
                output[44..52].copy_from_slice(&material[24..32]);
                output[52..60].copy_from_slice(&material[16..24]);
            }
        }
        // The reference leaves RSC zero. RX replay is host-owned, and a
        // previously installed key is never reprogrammed by this backend.
    }
}

/// Invalid key operation or topology.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Shared MAC key state rejected the operation.
    Key(rx_security::Error),
    /// Original station identity is no longer present.
    Registry(station::Error),
    /// Incomplete, duplicate, stale or non-quiesced link inventory.
    Inventory,
    /// Invalid address or own-MAC selector.
    Geometry,
    /// More than one data key would be live in the hardware scope.
    MultipleKeys,
    /// Firmware TX PN restoration has not been qualified.
    Reinstall,
    /// A target already holds a different hardware key or has lost coverage.
    Coverage,
}

impl From<rx_security::Error> for Error {
    fn from(error: rx_security::Error) -> Self {
        Self::Key(error)
    }
}
impl From<station::Error> for Error {
    fn from(error: station::Error) -> Self {
        Self::Registry(error)
    }
}

fn unicast(address: [u8; 6]) -> bool {
    address[0] & 1 == 0 && address != [0; 6]
}

/// Caller-owned key programming workspace. Allocate once outside the
/// kernel stack; preparation clears all previous target and affected slots.
#[derive(Debug, Eq, PartialEq)]
pub struct Inventory {
    targets: [Option<Target>; STATION_COUNT],
    affected: [Option<Station>; STATION_COUNT],
}

impl Inventory {
    /// Empty workspace for a key transaction.
    #[must_use = "retain the workspace for key transaction preparation"]
    pub const fn new() -> Self {
        Self {
            targets: [None; STATION_COUNT],
            affected: [None; STATION_COUNT],
        }
    }
}

impl Default for Inventory {
    fn default() -> Self {
        Self::new()
    }
}

/// Which WCID admission state is required for a key transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Admission {
    /// Full station and queue quiescence.
    Closed,
    /// First key on an active station, with no prior key state.
    Initial,
    /// A fresh receive-only GTK at a new index on the same station.
    Rotate(Identity),
}

impl Admission {
    /// Whether link admission stays open under an exclusive table lease.
    #[must_use = "closed keys require station and status quiescence"]
    pub const fn active(self) -> bool {
        !matches!(self, Self::Closed)
    }

    const fn previous(self) -> Option<Identity> {
        match self {
            Self::Rotate(previous) => Some(previous),
            Self::Closed | Self::Initial => None,
        }
    }
}

/// One complete key transaction. It contains identities and addresses,
/// never key material. The association owner serializes topology and
/// ensures TX, RX, reorder and deferred completion quiescence.
#[derive(Debug)]
pub struct Batch<'a> {
    epoch: Epoch,
    operation: Operation,
    phase: Phase,
    admission: Admission,
    inventory: &'a mut Inventory,
}

impl<'a> Batch<'a> {
    /// Resolve all pairwise links, or the interface and its optional BMC
    /// alias for a group key. Receive-only group scopes are tied to the
    /// associated remote peer; local transmit groups use the interface's
    /// incarnation for both scope identifiers.
    ///
    /// # Errors
    /// Any retained relevant record is not closed, the bindings do not
    /// cover the exact inventory, or the operation cannot be offloaded.
    pub fn new<K>(
        registry: &Registry,
        keys: &Keys<K>,
        operation: Operation,
        bindings: &[Binding],
        inventory: &'a mut Inventory,
    ) -> Result<Self, Error> {
        Self::build(
            registry,
            keys,
            operation,
            bindings,
            inventory,
            Admission::Closed,
        )
    }

    /// Prepare a first-ever association key while retaining active WCIDs.
    /// The caller exclusively owns the virgin key table and serializes
    /// firmware programming with TX publication. No prior key epoch exists
    /// to fence, and existing WCID/packet identities remain unchanged.
    ///
    /// # Errors
    /// An earlier key was programmed or the active inventory is incomplete.
    pub fn initial<K>(
        registry: &Registry,
        keys: &Keys<K>,
        operation: Operation,
        bindings: &[Binding],
        inventory: &'a mut Inventory,
    ) -> Result<Self, Error> {
        Self::build(
            registry,
            keys,
            operation,
            bindings,
            inventory,
            Admission::Initial,
        )
    }

    /// Prepare a key operation against the original association lease.
    /// A receive rotation must retain the previous GTK on every target
    /// and leave the pairwise TX key and all station incarnations untouched.
    ///
    /// # Errors
    /// The operation or exact firmware inventory does not fit the lease.
    pub fn build<K>(
        registry: &Registry,
        keys: &Keys<K>,
        operation: Operation,
        bindings: &[Binding],
        inventory: &'a mut Inventory,
        admission: Admission,
    ) -> Result<Self, Error> {
        let (phase, _) = keys.programming(operation)?;
        if admission == Admission::Initial && (phase != Phase::Installing || keys.has_programmed())
        {
            return Err(Error::Reinstall);
        }
        let live = keys.live_count_after(operation)?;
        if let Admission::Rotate(previous) = admission {
            let next = operation.identity();
            if phase != Phase::Installing
                || !matches!(next.scope, Scope::Group { .. })
                || !keys.receive_only()
                || next.scope != previous.scope
                || next.index == previous.index
                || next.generation <= previous.generation
                || live != 2
                || keys.phase(previous)? != Phase::Live
            {
                return Err(Error::Coverage);
            }
        } else if live > 1 {
            return Err(Error::MultipleKeys);
        }
        if phase == Phase::Installing && !keys.fresh_install(operation)? {
            return Err(Error::Reinstall);
        }
        inventory.targets.fill(None);
        inventory.affected.fill(None);
        let mut batch = Self {
            epoch: registry.epoch(),
            operation,
            phase,
            admission,
            inventory,
        };
        match (operation.identity().scope, keys.receive_only()) {
            (Scope::Pairwise { peer }, false) => batch.pairwise(registry, peer, bindings)?,
            (Scope::Group { peer, link }, receive_only) => {
                let [binding] = bindings else {
                    return Err(Error::Inventory);
                };
                batch.group(registry, peer, link, receive_only, *binding)?;
            }
            _ => return Err(Error::Inventory),
        }
        batch.select_coverage(registry)?;
        Ok(batch)
    }

    fn admissible(&self, phase: station::Phase) -> bool {
        if self.admission.active() {
            phase == station::Phase::Active
        } else {
            matches!(phase, station::Phase::Closing | station::Phase::Prepared)
        }
    }

    fn select_coverage(&mut self, registry: &Registry) -> Result<(), Error> {
        let identity = self.operation.identity();
        let mut existing = 0;
        let mut pending = 0;
        for slot in &mut self.inventory.targets {
            let Some(target) = *slot else {
                continue;
            };
            let record = registry.record(target.station)?;
            if let Admission::Rotate(previous) = self.admission {
                if record.data_key() != Some(previous) {
                    return Err(Error::Coverage);
                }
                pending += 1;
                continue;
            }
            match (self.phase, record.data_key()) {
                (Phase::Installing | Phase::Extending, None) => pending += 1,
                (Phase::Extending, Some(key))
                    if key == identity && record.phase == station::Phase::Closing =>
                {
                    // Preserve existing firmware PN state; no command to this WCID.
                    existing += 1;
                    *slot = None;
                }
                (Phase::Removing, Some(key)) if key == identity => pending += 1,
                // A new prepared peer which never had this key need not be
                // programmed merely to remove the old station-wide key.
                (Phase::Removing, None) if record.phase == station::Phase::Prepared => *slot = None,
                _ => return Err(Error::Coverage),
            }
        }
        if pending == 0 || self.phase == Phase::Extending && existing == 0 {
            return Err(Error::Coverage);
        }
        Ok(())
    }

    fn pairwise(
        &mut self,
        registry: &Registry,
        peer: core::num::NonZeroU64,
        bindings: &[Binding],
    ) -> Result<(), Error> {
        let mut count = 0;
        for record in registry
            .records()
            .filter(|r| matches!(r.kind, Kind::Peer { peer:p,.. } if p==peer))
        {
            let station = record.station;
            if record.programming() || !self.admissible(record.phase) {
                return Err(Error::Inventory);
            }
            let mut candidates = bindings.iter().filter(|binding| binding.station == station);
            let binding = *candidates.next().ok_or(Error::Inventory)?;
            if candidates.next().is_some() {
                return Err(Error::Inventory);
            }
            binding.validate()?;
            let (interface, bss) = registry.interface(station)?;
            // A full client teardown closes both the peer and its BSS
            // before removing the PTK. A closing BSS must never acquire
            // fresh key coverage.
            let parent = registry.record(interface)?;
            if parent.phase != station::Phase::Active
                && !(self.phase == Phase::Removing
                    && parent.phase == station::Phase::Closing
                    && !parent.programming())
            {
                return Err(Error::Inventory);
            }
            self.affect(station);
            self.target(Target {
                station,
                bss,
                muar: binding.own_mac,
                address: binding.address,
                pairwise: true,
            });
            count += 1;
        }
        if count == 0 || count != bindings.len() {
            return Err(Error::Inventory);
        }
        Ok(())
    }

    fn group(
        &mut self,
        registry: &Registry,
        peer: core::num::NonZeroU64,
        link: core::num::NonZeroU64,
        receive_only: bool,
        binding: Binding,
    ) -> Result<(), Error> {
        binding.validate()?;
        let owner = registry.record(binding.station)?;
        if owner.programming() || !self.admissible(owner.phase) || binding.address != binding.bssid
        {
            return Err(Error::Inventory);
        }
        let (interface, bss) = registry.interface(binding.station)?;
        match (owner.kind, receive_only) {
            (
                Kind::Peer {
                    peer: p, lifetime, ..
                },
                true,
            ) if p == peer && lifetime == link => {
                // A hardware BSS cannot represent independent per-STA
                // GTKs. Only the associated remote transmitter owns it.
                if registry.records().any(|r| {
                    r.kind.parent() == Some(interface)
                        && matches!(r.kind, Kind::Peer { .. })
                        && r.station != binding.station
                }) {
                    return Err(Error::Inventory);
                }
            }
            (Kind::Interface { .. }, false)
                if peer == interface.incarnation && link == interface.incarnation => {}
            _ => return Err(Error::Inventory),
        }
        if registry.record(interface)?.programming()
            || !self.admissible(registry.record(interface)?.phase)
        {
            return Err(Error::Inventory);
        }
        self.affect(interface);
        self.target(Target {
            station: interface,
            bss,
            muar: 0xe,
            address: binding.bssid,
            pairwise: false,
        });
        for dependent in registry
            .records()
            .filter(|r| r.kind.parent() == Some(interface))
        {
            if dependent.programming() || !self.admissible(dependent.phase) {
                return Err(Error::Inventory);
            }
            self.affect(dependent.station);
            if matches!(dependent.kind, Kind::Broadcast { .. }) {
                self.target(Target {
                    station: dependent.station,
                    bss,
                    muar: 0xe,
                    address: binding.bssid,
                    pairwise: false,
                });
            }
        }
        Ok(())
    }

    fn affect(&mut self, station: Station) {
        self.inventory.affected[usize::from(station.wlan)] = Some(station);
    }

    fn target(&mut self, target: Target) {
        self.inventory.targets[usize::from(target.station.wlan)] = Some(target);
    }

    /// All original stations whose admission must remain closed across
    /// this operation, including the RX peer for group-key programming.
    pub fn affected(&self) -> impl Iterator<Item = Station> + '_ {
        self.inventory.affected.iter().flatten().copied()
    }

    /// Verify current topology and operation immediately before execution.
    ///
    /// # Errors
    /// Any relevant target or binding changed since the batch was built.
    pub fn validate<K>(
        &self,
        registry: &Registry,
        keys: &Keys<K>,
        bindings: &[Binding],
        scratch: &mut Inventory,
    ) -> Result<(), Error> {
        let current = Batch::build(
            registry,
            keys,
            self.operation,
            bindings,
            scratch,
            self.admission,
        )?;
        if current.epoch != self.epoch
            || current.phase != self.phase
            || current.inventory != self.inventory
        {
            return Err(Error::Inventory);
        }
        Ok(())
    }

    /// Execute the exact command sequence and finalize the shared MAC
    /// programming claim only after every target accepted. Commit the returned
    /// hardware coverage before reopening stations. The owner
    /// must keep topology stable and securely erase the scratch buffer.
    ///
    /// # Errors
    /// Key state, wrong epoch, failed command or ambiguous publication.
    pub fn execute<K: AsRef<[u8]>, L: Link>(
        &self,
        keys: &mut Keys<K>,
        transport: &mut SessionTransport<'_, L>,
        scratch: &mut [u8; PAYLOAD_LEN],
    ) -> Result<Receipt<'_>, Failure<L::Error>> {
        scratch.fill(0);
        if self.epoch != transport.epoch() || !transport.is_idle() {
            return Err(Failure::State(Error::Inventory));
        }
        let (phase, algorithm) = keys
            .programming(self.operation)
            .map_err(Error::from)
            .map_err(Failure::State)?;
        if phase != self.phase {
            return Err(Failure::State(Error::Inventory));
        }
        let claim = keys
            .claim_programming(self.operation)
            .map_err(Error::from)
            .map_err(Failure::State)?;
        let result = self.send(keys, phase, algorithm, transport, scratch);
        scratch.fill(0);
        let outcome = match &result {
            Ok(()) => Outcome::Accepted,
            Err(Failure::Command { outcome, .. }) => *outcome,
            Err(Failure::State(_)) => Outcome::Rejected,
        };
        keys.finish_claim(&claim, outcome)
            .map_err(Error::from)
            .map_err(Failure::State)?;
        result?;
        Ok(Receipt {
            epoch: self.epoch,
            identity: self.operation.identity(),
            phase: self.phase,
            admission: self.admission,
            targets: &self.inventory.targets,
        })
    }

    fn send<K: AsRef<[u8]>, L: Link>(
        &self,
        keys: &Keys<K>,
        phase: Phase,
        algorithm: Algorithm,
        transport: &mut SessionTransport<'_, L>,
        scratch: &mut [u8; PAYLOAD_LEN],
    ) -> Result<(), Failure<L::Error>> {
        let identity = self.operation.identity();
        let material = keys
            .material(identity)
            .map_err(Error::from)
            .map_err(Failure::State)?
            .as_ref();
        if material.len() != algorithm.key_bytes() {
            return Err(Failure::State(Error::Geometry));
        }
        for (index, target) in self.inventory.targets.iter().flatten().enumerate() {
            target.encode(phase, algorithm, identity.index, material, scratch);
            let result = transport.transact(STATION, Reply::UnifiedResult, scratch);
            let (outcome, reason) = match result {
                Ok(Response::Status(0)) => continue,
                Ok(Response::Status(status)) => (Outcome::Unknown, Reason::Status(status)),
                Ok(_) => (Outcome::Unknown, Reason::Response),
                Err(error) => {
                    let outcome = if index == 0
                        && matches!(
                            error,
                            transport::Error::Publication(Publication::Unpublished(_))
                                | transport::Error::ClockOverflow
                        ) {
                        Outcome::Rejected
                    } else {
                        Outcome::Unknown
                    };
                    (outcome, Reason::Transport(error))
                }
            };
            return Err(Failure::Command {
                station: target.station,
                outcome,
                reason,
            });
        }
        Ok(())
    }
}

/// Confirmed hardware key assignments. The caller must commit before
/// releasing the device control-operation lock or reopening packet admission.
#[derive(Debug)]
#[must_use = "commit exact hardware coverage before reopening stations"]
pub struct Receipt<'a> {
    epoch: Epoch,
    identity: Identity,
    phase: Phase,
    admission: Admission,
    targets: &'a [Option<Target>; STATION_COUNT],
}

impl Receipt<'_> {
    /// Commit all confirmed assignments atomically under the registry lock.
    ///
    /// # Errors
    /// Device epoch or target identity/coverage changed despite serialization.
    pub fn commit(self, registry: &mut Registry) -> Result<(), Error> {
        if registry.epoch() != self.epoch {
            return Err(Error::Inventory);
        }
        let (expected, next) = if self.phase == Phase::Removing {
            (Some(self.identity), None)
        } else {
            (self.admission.previous(), Some(self.identity))
        };
        for station in self.targets.iter().flatten().map(|target| target.station) {
            let record = registry.record(station)?;
            if record.programming()
                || record.data_key() != expected
                || if self.admission.active() {
                    record.phase != station::Phase::Active
                } else {
                    !matches!(
                        record.phase,
                        station::Phase::Closing | station::Phase::Prepared
                    )
                }
            {
                return Err(Error::Coverage);
            }
        }
        for station in self.targets.iter().flatten().map(|target| target.station) {
            registry.update_key(station, expected, next, self.admission.active())?;
        }
        Ok(())
    }
}

/// Failure of a key transaction, without any secret payload data.
#[derive(Debug, Eq, PartialEq)]
pub enum Failure<E> {
    /// Local validation or key claim failed before command publication.
    State(Error),
    /// A target command failed.
    Command {
        /// Exact station whose command failed.
        station: Station,
        /// Shared MAC key completion classification.
        outcome: Outcome,
        /// Firmware or transport error.
        reason: Reason<E>,
    },
}

/// Failed command reason.
#[derive(Debug, Eq, PartialEq)]
pub enum Reason<E> {
    /// Transport failure.
    Transport(transport::Error<E>),
    /// Nonzero unified response status.
    Status(u32),
    /// Unexpected response dialect.
    Response,
}
