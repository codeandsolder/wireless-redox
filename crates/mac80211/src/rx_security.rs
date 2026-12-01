// SPDX-License-Identifier: GPL-2.0-only
// Derived from the receive-key lifecycle and replay rules in
// Linux net/mac80211/key.c, rx.c, wpa.c and tkip.c.
// Copyright 2002-2005, Instant802 Networks, Inc.
// Copyright 2005-2006, Devicescape Software, Inc.
// Copyright 2007-2010 Johannes Berg
// Copyright 2013-2014 Intel Mobile Communications GmbH
// Copyright 2015-2017 Intel Deutschland GmbH
// Copyright 2018-2026 Intel Corporation
//! Native receive key incarnation and replay ownership.
//!
//! One table belongs to a live security scope. Pairwise keys and their
//! replay counters are shared by all links of a peer (including MLDs).
//! Group receive keys belong to a transmitter on one link incarnation.
//! The adapter serializes key transitions and queue admission, synchronizes
//! firmware events, and authenticates plaintext before replay commit.
//! Do not commit individual hardware-deaggregated MSDUs: a complete MPDU
//! is one replay unit, after reorder. Fragment sequences can be checked
//! transactionally before whole-MSDU authentication and commit.

use crate::rx_fragments::{PacketNumber, raw::Cipher};
use core::num::NonZeroU64;
use wireless_ieee80211::{
    frame::{Frame, FrameType},
    qos::Tid,
};

const DOMAINS: usize = 17;
const KEY_SLOTS: usize = 4;
const UNSEEN: u64 = 1 << 48;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Scope {
    Pairwise { peer: NonZeroU64 },
    Group { peer: NonZeroU64, link: NonZeroU64 },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Algorithm {
    Tkip,
    Ccmp128,
    Ccmp256,
    Gcmp128,
    Gcmp256,
}

impl Algorithm {
    #[must_use = "use the negotiated key algorithm, not a raw layout alias"]
    pub const fn from_wire_layout(cipher: Cipher) -> Option<Self> {
        match cipher {
            Cipher::Open => None,
            Cipher::Tkip | Cipher::TkipMichael => Some(Self::Tkip),
            Cipher::Ccmp128 => Some(Self::Ccmp128),
            Cipher::Ccmp256 => Some(Self::Ccmp256),
            Cipher::Gcmp128 => Some(Self::Gcmp128),
            Cipher::Gcmp256 => Some(Self::Gcmp256),
        }
    }

    #[must_use = "validate key material before staging firmware programming"]
    pub const fn key_bytes(self) -> usize {
        match self {
            Self::Ccmp128 | Self::Gcmp128 => 16,
            Self::Tkip | Self::Ccmp256 | Self::Gcmp256 => 32,
        }
    }

    const fn temporal_bytes(self) -> usize {
        if matches!(self, Self::Tkip) {
            16
        } else {
            self.key_bytes()
        }
    }

    /// Extract the authenticated packet number and validate the on-wire
    /// key ID. TKIP uses TSC1,TSC0 in octets 0 and 2, not CCMP order.
    ///
    /// # Errors
    /// Requires a complete extended IV and its current receive key index.
    pub fn packet_number(self, iv: &[u8], index: u8) -> Result<PacketNumber, Error> {
        let [first, second, third, flags, b2, b3, b4, b5] =
            *iv.first_chunk::<8>().ok_or(Error::InvalidIv)?;
        if index >= 4 || flags >> 6 != index || flags & 0x20 == 0 {
            return Err(Error::InvalidIv);
        }
        let low = if matches!(self, Self::Tkip) {
            [third, first]
        } else {
            [first, second]
        };
        PacketNumber::new(u64::from_le_bytes([low[0], low[1], b2, b3, b4, b5, 0, 0]))
            .ok_or(Error::InvalidIv)
    }
}

/// Non-QoS data shares replay domain zero with TID zero. Management
/// uses a distinct domain, not the non-QoS sequence-number counter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Traffic {
    Qos(Tid),
    NonQos,
    Management,
}

impl Traffic {
    #[must_use = "classify the authenticated frame's replay domain"]
    pub fn from_frame(frame: Frame<'_>) -> Option<Self> {
        match frame.control().frame_type() {
            FrameType::Data => Some(frame.tid().map_or(Self::NonQos, Self::Qos)),
            FrameType::Management => Some(Self::Management),
            _ => None,
        }
    }

    #[must_use = "select the exact replay-counter index"]
    pub const fn index(self) -> usize {
        match self {
            Self::Qos(tid) => tid.get() as usize,
            Self::NonQos => 0,
            Self::Management => 16,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Identity {
    pub scope: Scope,
    pub index: u8,
    pub generation: NonZeroU64,
}

/// Snapshot taken before a packet enters deferred receive queues.
/// A retry or reset invalidates it even if the key material is unchanged.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KeyEpoch {
    identity: Identity,
    epoch: NonZeroU64,
    algorithm: Algorithm,
}

impl KeyEpoch {
    #[must_use = "retain the key incarnation with the deferred packet"]
    pub const fn identity(self) -> Identity {
        self.identity
    }

    #[must_use = "match the installed algorithm against hardware evidence"]
    pub const fn algorithm(self) -> Algorithm {
        self.algorithm
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    Installing,
    Retryable,
    Live,
    Removing,
    Retired,
    Faulted,
}

/// Firmware results distinguish a definitive rejection (the previous
/// state is known) from an ambiguous timeout or transport failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Accepted,
    Rejected,
    Unknown,
}

/// Exact outstanding firmware operation, distinct from key incarnation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Operation {
    identity: Identity,
    serial: NonZeroU64,
}

impl Operation {
    #[must_use = "correlate programming completion with the exact key incarnation"]
    pub const fn identity(self) -> Identity {
        self.identity
    }
}

/// Exclusive claim on one outstanding programming operation.
#[derive(Debug)]
pub struct ProgrammingClaim {
    operation: Operation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Install {
    Program(Operation),
    Existing(Identity),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidIndex,
    InvalidMaterial,
    MissingMaterial,
    OccupiedOutput,
    KeyReuse,
    RetireRequired,
    Busy,
    WrongIdentity,
    WrongPhase,
    GenerationExhausted,
    InvalidIv,
    InvalidTraffic,
    InvalidSequence,
    Replay,
}

/// A checked replay range, not yet committed. Keep it with the
/// authenticated MPDU or the complete fragment sequence. Recheck the
/// key incarnation and floor on commit, including after a MIC check.
#[derive(Debug)]
#[must_use = "commit only after authentication succeeds"]
pub struct Ticket {
    identity: Identity,
    epoch: NonZeroU64,
    traffic: Traffic,
    first: PacketNumber,
    last: PacketNumber,
}

/// Evidence that replay state has been committed for one MPDU or
/// complete fragment sequence. The adapter retains the exact associated
/// packet ownership; a hardware-split MPDU receives one proof.
#[derive(Debug)]
#[must_use = "retain the admitted key incarnation with the packet owner"]
pub struct Proof {
    identity: Identity,
    epoch: NonZeroU64,
    traffic: Traffic,
    first: PacketNumber,
    last: PacketNumber,
}

impl Proof {
    #[must_use = "associate the admitted packet with its key incarnation"]
    pub const fn identity(&self) -> Identity {
        self.identity
    }
    #[must_use = "retain the authenticated receive traffic domain"]
    pub const fn traffic(&self) -> Traffic {
        self.traffic
    }
    #[must_use = "retain the authenticated packet-number range"]
    pub const fn range(&self) -> (PacketNumber, PacketNumber) {
        (self.first, self.last)
    }
}

struct Record<K> {
    identity: Identity,
    epoch: NonZeroU64,
    algorithm: Algorithm,
    material: K,
    phase: Phase,
    claimed: bool,
    last: [u64; DOMAINS],
}

/// The table owns key material through firmware programming, removal
/// and retirement.
///
/// Retain the last retired key until replacement or
/// quiesced scope teardown, so an accidental reinstall cannot reset
/// replay state. The key owner provides secure storage/zeroization.
pub struct Keys<K> {
    scope: Scope,
    receive_only: bool,
    slots: [Option<Record<K>>; KEY_SLOTS],
    serial: u64,
    blocked: bool,
}

impl<K> core::fmt::Debug for Keys<K> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let phases = self
            .slots
            .each_ref()
            .map(|slot| slot.as_ref().map(|record| record.phase));
        formatter
            .debug_struct("Keys")
            .field("scope", &self.scope)
            .field("phases", &phases)
            .finish_non_exhaustive()
    }
}

// Compare every byte, including when a key differs in its first octet.
// Key owners may reside in kernel secure storage; never copy them into
// a debug representation. Do not rely on a probabilistic fingerprint.
fn equal(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right)
            .fold(0u8, |difference, (a, b)| difference | (a ^ b))
            == 0
}

impl<K> Keys<K> {
    /// Receive-only group scopes ignore the unused TKIP transmit MIC key
    /// on duplicate installs. Other scopes require full material identity.
    #[must_use = "allocate replay state once for the live security scope"]
    pub const fn new(scope: Scope, receive_only: bool) -> Self {
        Self {
            scope,
            receive_only,
            slots: [const { None }; KEY_SLOTS],
            serial: 0,
            blocked: false,
        }
    }

    fn index(&self, index: u8) -> Result<usize, Error> {
        if index >= 4 || (matches!(self.scope, Scope::Pairwise { .. }) && index >= 2) {
            Err(Error::InvalidIndex)
        } else {
            Ok(usize::from(index))
        }
    }

    fn record(&self, identity: Identity) -> Result<&Record<K>, Error> {
        let record = self.slots[self.index(identity.index)?]
            .as_ref()
            .ok_or(Error::WrongIdentity)?;
        if record.identity != identity {
            return Err(Error::WrongIdentity);
        }
        Ok(record)
    }

    fn record_mut(&mut self, identity: Identity) -> Result<&mut Record<K>, Error> {
        let index = self.index(identity.index)?;
        let record = self.slots[index].as_mut().ok_or(Error::WrongIdentity)?;
        if record.identity != identity {
            return Err(Error::WrongIdentity);
        }
        Ok(record)
    }

    fn serial(&self) -> Result<NonZeroU64, Error> {
        self.serial
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::GenerationExhausted)
    }

    fn check_other_programming(&self, index: u8) -> Result<(), Error> {
        if self.slots.iter().flatten().any(|record| {
            record.identity.index != index
                && matches!(
                    record.phase,
                    Phase::Installing | Phase::Removing | Phase::Faulted
                )
        }) {
            return Err(Error::Busy);
        }
        Ok(())
    }

    /// The hardware has one replay counter domain per queue, not per key.
    /// Enable it only when exactly one pairwise key will be live.
    ///
    /// # Errors
    /// Requires an exact pending operation and a stable sibling key set.
    pub fn single_pairwise_after(&self, operation: Operation) -> Result<bool, Error> {
        let (phase, _) = self.programming(operation)?;
        self.check_other_programming(operation.identity.index)?;
        let live = self
            .slots
            .iter()
            .flatten()
            .filter(|record| record.phase == Phase::Live)
            .count();
        Ok(matches!(self.scope, Scope::Pairwise { .. })
            && live + usize::from(phase == Phase::Installing) == 1)
    }

    fn block_scope(&mut self, serial: NonZeroU64) {
        self.blocked = true;
        self.serial = serial.get();
        for record in self.slots.iter_mut().flatten() {
            if record.phase == Phase::Live {
                record.epoch = serial;
            }
        }
    }

    fn transition(&mut self, identity: Identity, phase: Phase) -> Result<Operation, Error> {
        self.check_other_programming(identity.index)?;
        let serial = self.serial()?;
        let record = self.record_mut(identity)?;
        record.phase = phase;
        record.claimed = false;
        record.epoch = serial;
        self.block_scope(serial);
        Ok(Operation { identity, serial })
    }

    fn pending(&mut self, operation: Operation, phase: Phase) -> Result<&mut Record<K>, Error> {
        let record = self.record_mut(operation.identity)?;
        if record.epoch != operation.serial {
            return Err(Error::WrongIdentity);
        }
        if record.phase != phase {
            return Err(Error::WrongPhase);
        }
        Ok(record)
    }

    /// Inspect an exact outstanding programming operation, not merely its key index.
    ///
    /// # Errors
    /// Rejects superseded operations and non-programming phases.
    pub fn programming(&self, operation: Operation) -> Result<(Phase, Algorithm), Error> {
        let record = self.record(operation.identity)?;
        if record.epoch != operation.serial {
            return Err(Error::WrongIdentity);
        }
        if !matches!(record.phase, Phase::Installing | Phase::Removing) {
            return Err(Error::WrongPhase);
        }
        Ok((record.phase, record.algorithm))
    }

    /// Exclusively claim the current operation for an asynchronous backend.
    ///
    /// # Errors
    /// Rejects stale operations and a second coordinator for the same epoch.
    pub fn claim_programming(&mut self, operation: Operation) -> Result<ProgrammingClaim, Error> {
        self.programming(operation)?;
        self.check_other_programming(operation.identity.index)?;
        let record = self.record_mut(operation.identity)?;
        if record.claimed {
            return Err(Error::Busy);
        }
        record.claimed = true;
        Ok(ProgrammingClaim { operation })
    }

    /// Finalize a claimed operation. An unclaimed completion cannot bypass it.
    ///
    /// # Errors
    /// Requires the still-outstanding claimed programming epoch.
    pub fn finish_claim(
        &mut self,
        claim: &ProgrammingClaim,
        outcome: Outcome,
    ) -> Result<(), Error> {
        let operation = claim.operation;
        let (phase, _) = self.programming(operation)?;
        let record = self.record_mut(operation.identity)?;
        if !record.claimed {
            return Err(Error::WrongPhase);
        }
        record.claimed = false;
        if phase == Phase::Installing {
            self.finish_install(operation, outcome)
        } else {
            self.finish_remove(operation, outcome)
        }
    }

    /// Current usable receive identity at this key index.
    #[must_use = "only fully programmed live keys admit receive packets"]
    pub fn live(&self, index: u8) -> Option<Identity> {
        if self.blocked {
            return None;
        }
        let record = self.slots.get(self.index(index).ok()?)?.as_ref()?;
        (record.phase == Phase::Live).then_some(record.identity)
    }

    #[must_use = "bind queued packets to the live programming epoch"]
    pub fn epoch(&self, index: u8) -> Option<KeyEpoch> {
        if self.blocked {
            return None;
        }
        let record = self.slots.get(self.index(index).ok()?)?.as_ref()?;
        (record.phase == Phase::Live).then_some(KeyEpoch {
            identity: record.identity,
            epoch: record.epoch,
            algorithm: record.algorithm,
        })
    }

    /// # Errors
    /// Rejects a stale packet from before a key transition.
    pub fn check_epoch(&self, epoch: KeyEpoch) -> Result<(), Error> {
        if self.epoch(epoch.identity.index) != Some(epoch) {
            return Err(Error::WrongIdentity);
        }
        Ok(())
    }

    #[must_use = "select the exact station or link security domain"]
    pub const fn scope(&self) -> Scope {
        self.scope
    }

    /// # Errors
    /// Rejects stale identities, including the previous incarnation of an index.
    pub fn phase(&self, identity: Identity) -> Result<Phase, Error> {
        Ok(self.record(identity)?.phase)
    }

    /// # Errors
    /// Rejects stale identities. This exposes the owned key only to the
    /// trusted programming or crypto adapter, not to Debug.
    pub fn material(&self, identity: Identity) -> Result<&K, Error> {
        Ok(&self.record(identity)?.material)
    }

    /// # Errors
    /// Rejects stale identity or unsupported traffic.
    pub fn floor(
        &self,
        identity: Identity,
        traffic: Traffic,
    ) -> Result<Option<PacketNumber>, Error> {
        let record = self.record(identity)?;
        check_traffic(record.algorithm, traffic)?;
        Ok(PacketNumber::new(record.last[traffic.index()]))
    }

    /// Begin removal only after blocking new receive/transmit admission
    /// and arranging queue/callback quiescence. The key owner and counters
    /// remain until firmware confirms removal.
    ///
    /// # Errors
    /// Requires the exact live incarnation.
    pub fn begin_remove(&mut self, identity: Identity) -> Result<Operation, Error> {
        if self.record(identity)?.phase != Phase::Live {
            return Err(Error::WrongPhase);
        }
        self.transition(identity, Phase::Removing)
    }

    /// # Errors
    /// Requires the exact outstanding removal; a failed/ambiguous command
    /// never silently makes a key slot available for reuse.
    pub fn finish_remove(&mut self, operation: Operation, outcome: Outcome) -> Result<(), Error> {
        let record = self.pending(operation, Phase::Removing)?;
        if record.claimed {
            return Err(Error::Busy);
        }
        record.phase = match outcome {
            Outcome::Accepted => Phase::Retired,
            Outcome::Rejected => Phase::Live,
            Outcome::Unknown => Phase::Faulted,
        };
        self.blocked = outcome == Outcome::Unknown;
        Ok(())
    }

    /// # Errors
    /// Requires the exact outstanding installation.
    pub fn finish_install(&mut self, operation: Operation, outcome: Outcome) -> Result<(), Error> {
        let record = self.pending(operation, Phase::Installing)?;
        if record.claimed {
            return Err(Error::Busy);
        }
        record.phase = match outcome {
            Outcome::Accepted => Phase::Live,
            Outcome::Rejected => Phase::Retryable,
            Outcome::Unknown => Phase::Faulted,
        };
        self.blocked = outcome == Outcome::Unknown;
        Ok(())
    }

    /// Retry a definitively rejected install, or reprogram after confirmed
    /// hardware reset and queue quiescence. Preserve every replay floor
    /// and the incarnation; program the retained floors into hardware.
    ///
    /// # Errors
    /// Requires the same identity and a live, retryable or faulted state.
    pub fn reprogram_quiesced(&mut self, identity: Identity) -> Result<Operation, Error> {
        if !matches!(
            self.record(identity)?.phase,
            Phase::Live | Phase::Retryable | Phase::Faulted
        ) {
            return Err(Error::WrongPhase);
        }
        self.transition(identity, Phase::Installing)
    }

    /// # Errors
    /// A proof must belong to the still-live key programming epoch.
    /// No pre-reset proof may be used for a post-reset packet.
    pub fn check_proof(&self, proof: &Proof) -> Result<(), Error> {
        let record = self.record(proof.identity)?;
        if self.blocked || record.phase != Phase::Live || record.epoch != proof.epoch {
            return Err(Error::WrongPhase);
        }
        Ok(())
    }

    /// Check replay against the current floor after software/hardware
    /// reorder. A complete fragment sequence has at most sixteen ordered
    /// PNs; CCMP/GCMP require consecutive values. TKIP commits only after
    /// the deferred whole-MSDU MIC, and may skip numbers.
    ///
    /// # Errors
    /// Requires the live incarnation, nonempty valid ordered sequence
    /// and a first PN strictly greater than the committed floor.
    pub fn preflight(
        &self,
        identity: Identity,
        traffic: Traffic,
        numbers: &[PacketNumber],
    ) -> Result<Ticket, Error> {
        let record = self.record(identity)?;
        if self.blocked || record.phase != Phase::Live {
            return Err(Error::WrongPhase);
        }
        check_traffic(record.algorithm, traffic)?;
        let first = *numbers.first().ok_or(Error::InvalidSequence)?;
        let last = *numbers.last().ok_or(Error::InvalidSequence)?;
        if numbers.len() > 16
            || numbers.windows(2).any(|pair| {
                let previous = pair[0].get();
                let next = pair[1].get();
                next <= previous
                    || (!matches!(record.algorithm, Algorithm::Tkip) && next != previous + 1)
            })
        {
            return Err(Error::InvalidSequence);
        }
        check_floor(record.last[traffic.index()], first)?;
        Ok(Ticket {
            identity,
            epoch: record.epoch,
            traffic,
            first,
            last,
        })
    }

    /// Revalidate an outstanding replay ticket without committing it.
    ///
    /// # Errors
    /// The programming epoch must still be live and no intervening packet
    /// may have advanced the floor through the first number.
    pub fn check_ticket(&self, ticket: &Ticket) -> Result<(), Error> {
        let record = self.record(ticket.identity)?;
        if self.blocked || record.phase != Phase::Live || record.epoch != ticket.epoch {
            return Err(Error::WrongPhase);
        }
        check_floor(record.last[ticket.traffic.index()], ticket.first)
    }

    /// Commit only after authentication (and a deferred whole-MSDU MIC
    /// when required). Do not commit at raw DMA arrival before reorder.
    ///
    /// # Errors
    /// A concurrent replay commit or key replacement invalidates the ticket.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "Consume the preflight capability exactly once"
    )]
    pub fn commit_authenticated(&mut self, ticket: Ticket) -> Result<Proof, Error> {
        let blocked = self.blocked;
        let record = self.record_mut(ticket.identity)?;
        if blocked || record.phase != Phase::Live || record.epoch != ticket.epoch {
            return Err(Error::WrongPhase);
        }
        let floor = &mut record.last[ticket.traffic.index()];
        check_floor(*floor, ticket.first)?;
        *floor = ticket.last.get();
        Ok(Proof {
            identity: ticket.identity,
            epoch: ticket.epoch,
            traffic: ticket.traffic,
            first: ticket.first,
            last: ticket.last,
        })
    }

    /// Consume the table only after the entire security scope and its
    /// firmware queues are quiesced. Return each key storage owner for
    /// explicit secure destruction, even if its firmware state was unknown.
    #[must_use = "securely retire all material after scope quiescence"]
    pub fn into_quiesced_material(self) -> [Option<K>; KEY_SLOTS] {
        self.slots.map(|slot| slot.map(|record| record.material))
    }
}

const fn check_traffic(algorithm: Algorithm, traffic: Traffic) -> Result<(), Error> {
    if matches!((algorithm, traffic), (Algorithm::Tkip, Traffic::Management)) {
        Err(Error::InvalidTraffic)
    } else {
        Ok(())
    }
}

const fn check_floor(floor: u64, first: PacketNumber) -> Result<(), Error> {
    if floor != UNSEEN && first.get() <= floor {
        Err(Error::Replay)
    } else {
        Ok(())
    }
}

impl<K: AsRef<[u8]>> Keys<K> {
    /// Stage new material without losing either the proposed owner or a
    /// previously retired key on error. An identical live reinstall is
    /// a no-op (including the original counters and identity).
    ///
    /// # Errors
    /// Rejects wrong size, index reuse of the same temporal key, conflicting
    /// key transitions, and replacement before confirmed retirement. The
    /// retired output slot must be empty if replacing retained material.
    pub fn stage(
        &mut self,
        index: u8,
        algorithm: Algorithm,
        initial: Option<PacketNumber>,
        proposed: &mut Option<K>,
        retired: &mut Option<K>,
    ) -> Result<Install, Error> {
        let slot = self.index(index)?;
        self.check_other_programming(index)?;
        let material = proposed.as_ref().ok_or(Error::MissingMaterial)?.as_ref();
        if material.len() != algorithm.key_bytes() {
            return Err(Error::InvalidMaterial);
        }
        let temporal = &material[..algorithm.temporal_bytes()];
        for (other, record) in self
            .slots
            .iter()
            .enumerate()
            .filter_map(|(i, slot)| slot.as_ref().map(|record| (i, record)))
        {
            let previous = record.material.as_ref();
            if equal(temporal, &previous[..record.algorithm.temporal_bytes()]) {
                if other == slot
                    && record.algorithm == algorithm
                    && (equal(material, previous)
                        || (self.receive_only
                            && matches!(self.scope, Scope::Group { .. })
                            && algorithm == Algorithm::Tkip
                            && equal(&material[24..], &previous[24..])))
                {
                    if record.phase == Phase::Live {
                        return Ok(Install::Existing(record.identity));
                    }
                    if record.phase == Phase::Retryable {
                        let identity = record.identity;
                        return Ok(Install::Program(self.reprogram_quiesced(identity)?));
                    }
                }
                return Err(Error::KeyReuse);
            }
        }
        if let Some(record) = self.slots[slot].as_ref() {
            if record.phase == Phase::Live {
                return Err(Error::RetireRequired);
            }
            if record.phase != Phase::Retired {
                return Err(Error::Busy);
            }
            if retired.is_some() {
                return Err(Error::OccupiedOutput);
            }
        }
        let generation = self.serial()?;
        let material = proposed.take().ok_or(Error::MissingMaterial)?;
        let floor = initial.map_or(
            if algorithm == Algorithm::Tkip {
                UNSEEN
            } else {
                0
            },
            PacketNumber::get,
        );
        let identity = Identity {
            scope: self.scope,
            index,
            generation,
        };
        let record = Record {
            identity,
            epoch: generation,
            algorithm,
            material,
            phase: Phase::Installing,
            claimed: false,
            last: [floor; DOMAINS],
        };
        if let Some(previous) = self.slots[slot].replace(record) {
            *retired = Some(previous.material);
        }
        self.block_scope(generation);
        Ok(Install::Program(Operation {
            identity,
            serial: generation,
        }))
    }
}
