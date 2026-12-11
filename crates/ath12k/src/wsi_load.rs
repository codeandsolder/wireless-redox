// SPDX-License-Identifier: GPL-2.0-only
//! Wave 7 WSI topology-load projection and ordered WMI publication.
//!
//! These counts describe the committed MLD topology, not traffic or airtime.
//! The existing peer/migration and platform owners supply the complete
//! topology under their serialization. No duplicate peer registry or
//! scheduling policy is owned here.

use crate::{
    peer::{self, Registry, Resolved},
    platform_lifecycle::{Inventory, MAX_DEVICES, Quiesced},
    qmi_host::MAX_LINKS_PER_CHIP,
    transport::{BootIdentity, Radio},
    wmi::Services,
};
use core::num::NonZeroU64;

/// Stock WMI command identifier.
pub const COMMAND: u32 = 0x4051;
/// Raw firmware service bitmap index, not the stock host enum.
pub const SERVICE: u16 = 388;
/// Complete WMI message including its four-byte message header.
pub const BYTES: usize = 20;
const MAX_RADIOS: usize = MAX_DEVICES * MAX_LINKS_PER_CHIP as usize;

/// Rejected topology, provenance or publication transition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Invalid or incomplete physical group/radio inventory.
    Topology,
    /// Firmware ABI or common group service not qualified.
    Unsupported,
    /// Stale, foreign or mismatched peer, radio or publication.
    Identity,
    /// Duplicate MLD contribution in the same complete snapshot.
    Duplicate,
    /// Incomplete original associated peer or invalid participating link set.
    Association,
    /// Counter or serial exhaustion.
    Exhausted,
    /// Outstanding operation, blocked or fenced publication authority.
    Busy,
    /// Output storage or negotiated message extent is too small.
    Length,
    /// Existing peer registry rejected the original lookup.
    Peer(peer::Error),
}

impl From<peer::Error> for Error {
    fn from(error: peer::Error) -> Self {
        Self::Peer(error)
    }
}

/// Explicitly qualified firmware command and topology-count interpretation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Profile {
    /// Acer stock 067 PD1/PD2 host and firmware ABI.
    Stock067,
    /// WBE 1.4 PD1/PD2 with the distinct MPDU-profile selector.
    Wbe14,
}

impl Profile {
    /// Predict the host-driven selector word when the firmware's internal
    /// feature gate and the radio's selector path admit the command.
    /// This is not a firmware application receipt.
    #[must_use = "distinguish a predicted selector from observed hardware state"]
    pub const fn requested_word(self, load: Load) -> u16 {
        if load.ingress == 0 || load.egress == 0 {
            return 0;
        }
        match self {
            Self::Stock067 => 1,
            Self::Wbe14 => 2,
        }
    }
}

/// Absolute topology-load words for one physical chip.
///
/// The same snapshot is sent to every qualified radio on that chip.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Load {
    /// Count of eligible MLDs whose WSI path traverses this intermediate chip.
    pub ingress: u32,
    /// Count of eligible MLDs with primary UMAC on this chip.
    pub egress: u32,
}

impl Load {
    /// Encode the qualified WMI fixed command, including the message header.
    /// The caller supplies the converted firmware PDEV, not the WSI index.
    ///
    /// # Errors
    /// Invalid stock PDEV or insufficient destination/negotiated extent.
    pub fn encode(self, pdev: u32, max_message: usize, out: &mut [u8]) -> Result<usize, Error> {
        if pdev > 1 {
            return Err(Error::Topology);
        }
        if max_message < BYTES || out.len() < BYTES {
            return Err(Error::Length);
        }
        for (word, value) in out[..BYTES].as_chunks_mut::<4>().0.iter_mut().zip([
            COMMAND,
            0x04b1_000c,
            pdev,
            self.ingress,
            self.egress,
        ]) {
            *word = value.to_le_bytes();
        }
        Ok(BYTES)
    }
}

/// Full acknowledged radio inventory of one original physical chip.
///
/// Use the complete live discovery/INIT inventory and capability map from
/// this boot, not a feature-selected subset of its radios.
#[derive(Clone, Copy, Debug)]
pub struct Member<'a> {
    /// Exact physical boot.
    pub boot: BootIdentity,
    /// Every acknowledged radio on this chip.
    pub radios: &'a [Radio],
    /// Original boot-scoped service bitmap.
    pub services: &'a Services,
    /// Explicit qualification of the firmware ABI.
    pub profile: Profile,
}

/// One original committed MLD, resolved by the primary-migration owner.
///
/// The bitset identifies its qualified participating links in firmware
/// hardware-link space (not IEEE link IDs or radio indices). It is supplied
/// by the actual committed peer topology; temporary radio residency and
/// TID eligibility must not change this count. An empty set contributes
/// nothing. No guessed primary or uncommitted migration is accepted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Peer {
    /// Current primary link incarnation from the existing committed owner.
    pub primary: Resolved,
    /// Qualified non-primary participating hardware-link bitset.
    pub participating: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Snapshot {
    revision: NonZeroU64,
    loads: [Load; MAX_DEVICES],
}

#[derive(Clone, Copy, Debug)]
struct Topology {
    inventory: Inventory,
    radios: [Option<Radio>; MAX_RADIOS],
    profiles: [Option<Profile>; MAX_DEVICES],
}

impl Topology {
    fn new(inventory: Inventory, members: &[Member<'_>]) -> Result<Self, Error> {
        if members.len() != inventory.boots().iter().flatten().count() {
            return Err(Error::Topology);
        }
        let mut radios = [None; MAX_RADIOS];
        let mut profiles = [None; MAX_DEVICES];
        let mut seen = 0u8;
        for member in members {
            let device = inventory.device_index(member.boot).ok_or(Error::Topology)?;
            let bit = 1u8 << device;
            if seen & bit != 0
                || member.radios.is_empty()
                || member.radios.len() > usize::from(MAX_LINKS_PER_CHIP)
            {
                return Err(Error::Topology);
            }
            if !member.services.contains(SERVICE) {
                return Err(Error::Unsupported);
            }
            seen |= bit;
            profiles[usize::from(device)] = Some(member.profile);
            for (index, radio) in member.radios.iter().enumerate() {
                if radio.boot != member.boot
                    || radio.firmware_pdev > 1
                    || member.radios[..index].contains(radio)
                {
                    return Err(Error::Topology);
                }
                radios[usize::from(device) * usize::from(MAX_LINKS_PER_CHIP) + index] =
                    Some(*radio);
            }
        }
        Ok(Self {
            inventory,
            radios,
            profiles,
        })
    }

    fn radio_index(&self, radio: Radio) -> Result<usize, Error> {
        self.radios
            .iter()
            .position(|slot| *slot == Some(radio))
            .ok_or(Error::Identity)
    }

    fn device(&self, route: Resolved) -> Result<usize, Error> {
        let index = usize::from(
            self.inventory
                .device_index(route.boot)
                .ok_or(Error::Identity)?,
        );
        if index != usize::from(route.spec.device)
            || route.boot != route.spec.vif.radio.boot
            || u32::from(route.spec.pdev) != route.spec.vif.radio.firmware_pdev
        {
            return Err(Error::Identity);
        }
        self.radio_index(route.spec.vif.radio)?;
        Ok(index)
    }

    // The WSI ring follows the original ordered physical inventory. Sparse
    // descriptor slots are skipped; a numeric chip or PDEV is not a ring index.
    fn next_device(&self, index: usize) -> usize {
        for distance in 1..=MAX_DEVICES {
            let next = (index + distance) % MAX_DEVICES;
            if self.inventory.boots()[next].is_some() {
                return next;
            }
        }
        index
    }

    fn contribution(
        &self,
        registry: &Registry<'_>,
        peer: Peer,
        loads: &mut [Load; MAX_DEVICES],
    ) -> Result<u16, Error> {
        let primary = registry.primary_route(peer.primary.station)?;
        if primary != peer.primary || !registry.associated(primary.link)? {
            return Err(Error::Association);
        }
        let mld = primary.mld.ok_or(Error::Association)?;
        let device = self.device(primary)?;
        let mut mask = 0u16;
        let mut destinations = 0u8;
        let mut error = None;
        registry.visit_live_links(primary.station, |route| {
            let checked = (|| {
                registry.tx_revision(route.link)?;
                let route_device = self.device(route)?;
                let bit = 1u16
                    .checked_shl(u32::from(route.spec.hardware_link))
                    .ok_or(Error::Identity)?;
                if mask & bit != 0 || route.mld != Some(mld) {
                    return Err(Error::Identity);
                }
                mask |= bit;
                if peer.participating & bit != 0 {
                    // The recovered stock primary-marked link is never
                    // a WSI contribution, including on the primary chip.
                    if route.link == primary.link || !registry.associated(route.link)? {
                        return Err(Error::Association);
                    }
                    destinations |= 1 << route_device;
                }
                Ok(())
            })();
            if let Err(failure) = checked {
                error = Some(failure);
            }
        })?;
        if let Some(error) = error {
            return Err(error);
        }
        if peer.participating & !mask != 0 {
            return Err(Error::Association);
        }
        if destinations != 0 {
            loads[device].egress = loads[device]
                .egress
                .checked_add(1)
                .ok_or(Error::Exhausted)?;
        }
        // Within the qualified <=3-chip WSI geometry, the stock helper
        // increments each strict intermediate hop once per MLD. Extend the
        // furthest forward path, rather than counting individual RF links.
        let mut next = self.next_device(device);
        let mut traversed = 0u8;
        let mut intermediates = 0u8;
        while next != device {
            if destinations & (1 << next) != 0 {
                intermediates = traversed;
            }
            traversed |= 1 << next;
            next = self.next_device(next);
        }
        for (index, load) in loads.iter_mut().enumerate() {
            if intermediates & (1 << index) != 0 {
                load.ingress = load.ingress.checked_add(1).ok_or(Error::Exhausted)?;
            }
        }
        Ok(mld)
    }

    fn project(
        &self,
        registry: &Registry<'_>,
        peers: &[Peer],
    ) -> Result<[Load; MAX_DEVICES], Error> {
        if !registry.matches_inventory(&self.inventory) {
            return Err(Error::Identity);
        }
        let mut loads = [Load::default(); MAX_DEVICES];
        // MLD IDs are unique in the existing registry's negotiated namespace.
        let mut seen = [0u64; peer::MLD_COUNT / 64];
        for &peer in peers {
            let mld = usize::from(self.contribution(registry, peer, &mut loads)?);
            let word = seen.get_mut(mld / 64).ok_or(Error::Identity)?;
            let bit = 1u64 << (mld % 64);
            if *word & bit != 0 {
                return Err(Error::Duplicate);
            }
            *word |= bit;
        }
        let mut complete = true;
        registry.visit_primary_routes(|primary| {
            complete &= primary.mld.is_some_and(|mld| {
                let mld = usize::from(mld);
                seen.get(mld / 64)
                    .is_some_and(|word| word & (1u64 << (mld % 64)) != 0)
            });
        })?;
        if !complete {
            return Err(Error::Association);
        }
        Ok(loads)
    }
}

/// Exact original command reservation for one target and committed snapshot.
/// The receipt is bound to the owner incarnation and never-reused serial.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ticket {
    owner: NonZeroU64,
    serial: NonZeroU64,
    /// Exact firmware radio and boot receiving this command.
    pub radio: Radio,
    /// Original committed topology revision.
    pub revision: NonZeroU64,
    /// Absolute command words, not an increment/decrement.
    pub load: Load,
}

/// Original transport publication outcome, not a firmware application ACK.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// Original command definitely published in the ordered firmware lane.
    Submitted,
    /// Original command definitely never published.
    NotSubmitted,
    /// Publication cannot be established; require a real producer fence.
    Unknown,
}

#[derive(Clone, Copy, Debug, Default)]
struct RadioState {
    submitted: Option<Load>,
    pending: Option<Ticket>,
}

/// Exclusively validated original radio reservation. Only the CE
/// transaction commits it; dropping it preserves the pending operation.
pub(crate) struct Publication<'a> {
    state: &'a mut RadioState,
    ticket: Ticket,
}

impl Publication<'_> {
    pub(crate) const fn commit(self) {
        self.state.pending = None;
        self.state.submitted = Some(self.ticket.load);
    }

    pub(crate) const fn cancel(self) {
        self.state.pending = None;
    }
}

/// One group-wide owner for topology projections and per-radio commands.
///
/// The caller serializes with the existing topology/primary ownership and
/// all WMI transport lanes. It must not publish independent WSI commands
/// while this owner exists. No speculative state or legacy delta counts.
#[derive(Debug)]
pub struct Owner {
    identity: NonZeroU64,
    topology: Topology,
    desired: Option<Snapshot>,
    states: [RadioState; MAX_RADIOS],
    serial: u64,
    last_revision: Option<NonZeroU64>,
    block_depth: u32,
    closed: bool,
}

impl Owner {
    /// Construct from the complete qualified physical discovery group.
    ///
    /// # Errors
    /// Invalid topology or any member lacks the raw common capability.
    pub fn new(
        identity: NonZeroU64,
        inventory: Inventory,
        members: &[Member<'_>],
    ) -> Result<Self, Error> {
        Ok(Self {
            identity,
            topology: Topology::new(inventory, members)?,
            desired: None,
            states: [RadioState::default(); MAX_RADIOS],
            serial: 0,
            last_revision: None,
            block_depth: 0,
            closed: false,
        })
    }

    /// Stage a complete committed association snapshot. The caller supplies
    /// every committed MLD once (explicit zero for no eligible links), including all actual primary migrations,
    /// creates/deletes and reconfigurations in this revision. An empty
    /// list explicitly clears the counts. Existing published or pending
    /// commands retain their original revision; the new desired snapshot
    /// supersedes only unsent work. This operation never sends a command.
    ///
    /// # Errors
    /// Non-increasing topology revision, closed owner or invalid snapshot.
    pub fn observe(
        &mut self,
        revision: NonZeroU64,
        registry: &Registry<'_>,
        peers: &[Peer],
    ) -> Result<(), Error> {
        if self.closed {
            return Err(Error::Busy);
        }
        if self.last_revision.is_some_and(|old| old >= revision) {
            return Err(Error::Identity);
        }
        let loads = self.topology.project(registry, peers)?;
        self.desired = Some(Snapshot { revision, loads });
        self.last_revision = Some(revision);
        Ok(())
    }

    /// Stop new publications while the actual topology owner reconfigures.
    /// Previously reserved operations must still be settled by their owners.
    ///
    /// # Errors
    /// Closed authority or exhausted nesting count.
    pub fn block(&mut self) -> Result<(), Error> {
        if self.closed {
            return Err(Error::Busy);
        }
        self.block_depth = self.block_depth.checked_add(1).ok_or(Error::Exhausted)?;
        // A pre-reconfiguration snapshot must not be sent after resume.
        self.desired = None;
        Ok(())
    }

    /// Resume only with a newly captured committed topology. The caller must
    /// join the original topology reconfiguration before resuming.
    ///
    /// # Errors
    /// Closed authority or missing newly observed snapshot.
    pub const fn allow(&mut self) -> Result<(), Error> {
        if self.closed || self.block_depth == 0 || (self.block_depth == 1 && self.desired.is_none())
        {
            return Err(Error::Busy);
        }
        self.block_depth -= 1;
        Ok(())
    }

    /// Current desired absolute count for the exact physical boot.
    #[must_use = "distinguish desired topology from transport publication"]
    pub fn desired(&self, boot: BootIdentity) -> Option<Load> {
        let device = usize::from(self.topology.inventory.device_index(boot)?);
        self.desired.map(|snapshot| snapshot.loads[device])
    }

    /// Conditional predicted selector for the original chip's firmware
    /// profile. It is not necessarily the actual selector in hardware.
    #[must_use = "treat the predicted word as diagnostic only"]
    pub fn desired_profile_word(&self, boot: BootIdentity) -> Option<u16> {
        let device = usize::from(self.topology.inventory.device_index(boot)?);
        Some(self.topology.profiles[device]?.requested_word(self.desired?.loads[device]))
    }

    /// Most recent definitely submitted words for this original radio.
    /// These are not proof that firmware actually applied the profile.
    #[must_use = "do not report transport submission as hardware state"]
    pub fn submitted(&self, radio: Radio) -> Option<Load> {
        self.topology
            .radio_index(radio)
            .ok()
            .and_then(|index| self.states[index].submitted)
    }

    /// Return the current desired revision only when all its absolute
    /// values are definitely submitted and no older command is outstanding.
    /// Never implies firmware application or physical RF qualification.
    #[must_use = "use only a complete group-wide transport publication"]
    pub fn submitted_revision(&self) -> Option<NonZeroU64> {
        if self.closed || self.block_depth != 0 {
            return None;
        }
        let snapshot = self.desired?;
        for (&radio, state) in self.topology.radios.iter().zip(&self.states) {
            let Some(radio) = radio else { continue };
            let device = usize::from(self.topology.inventory.device_index(radio.boot)?);
            if state.pending.is_some() || state.submitted != Some(snapshot.loads[device]) {
                return None;
            }
        }
        Some(snapshot.revision)
    }

    /// Reserve a single dirty radio command from the current complete
    /// snapshot and encode it atomically. No-op returns None without
    /// modifying output or reserving a new serial.
    ///
    /// # Errors
    /// Unqualified radio, blocked/closed state, outstanding same-radio
    /// command, exhausted serial or insufficient destination extent.
    pub fn prepare(
        &mut self,
        radio: Radio,
        max_message: usize,
        out: &mut [u8],
    ) -> Result<Option<Ticket>, Error> {
        if self.closed || self.block_depth != 0 {
            return Err(Error::Busy);
        }
        let snapshot = self.desired.ok_or(Error::Busy)?;
        let index = self.topology.radio_index(radio)?;
        let state = &mut self.states[index];
        if state.pending.is_some() {
            return Err(Error::Busy);
        }
        let device = usize::from(
            self.topology
                .inventory
                .device_index(radio.boot)
                .ok_or(Error::Identity)?,
        );
        let load = snapshot.loads[device];
        if state.submitted == Some(load) {
            return Ok(None);
        }
        let serial = self
            .serial
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Exhausted)?;
        load.encode(radio.firmware_pdev, max_message, out)?;
        let ticket = Ticket {
            owner: self.identity,
            serial,
            radio,
            revision: snapshot.revision,
            load,
        };
        self.serial = serial.get();
        state.pending = Some(ticket);
        Ok(Some(ticket))
    }

    /// Check the exact reservation before the original ordered transport
    /// makes it visible. A stale snapshot may be cancelled as `NotSubmitted`.
    ///
    /// # Errors
    /// Closed/blocked authority, superseded revision or invalid ticket.
    pub fn validate(&self, ticket: Ticket) -> Result<(), Error> {
        self.validate_pending(ticket)?;
        if self.closed
            || self.block_depth != 0
            || self
                .desired
                .is_none_or(|snapshot| snapshot.revision != ticket.revision)
        {
            return Err(Error::Busy);
        }
        Ok(())
    }

    /// Check the exact outstanding reservation, even when its revision
    /// was superseded or admission closed.
    ///
    /// # Errors
    /// Foreign or already settled ticket.
    pub fn validate_pending(&self, ticket: Ticket) -> Result<(), Error> {
        let state = &self.states[self.topology.radio_index(ticket.radio)?];
        if state.pending != Some(ticket) {
            return Err(Error::Identity);
        }
        Ok(())
    }

    /// Revalidate the retained committed input against the original live
    /// registry while the transport transaction holds peer serialization.
    /// The upper owner must serialize changes to participation eligibility.
    ///
    /// # Errors
    /// Stale ticket, invalid topology or a changed absolute projection.
    pub fn validate_snapshot(
        &self,
        ticket: Ticket,
        registry: &Registry<'_>,
        peers: &[Peer],
    ) -> Result<(), Error> {
        self.validate(ticket)?;
        let snapshot = self.desired.ok_or(Error::Busy)?;
        if self.topology.project(registry, peers)? != snapshot.loads {
            return Err(Error::Identity);
        }
        Ok(())
    }

    pub(crate) fn publication(
        &mut self,
        ticket: Ticket,
        registry: &Registry<'_>,
        peers: &[Peer],
    ) -> Result<Publication<'_>, Error> {
        self.validate_snapshot(ticket, registry, peers)?;
        self.cancellation(ticket)
    }

    pub(crate) fn cancellation(&mut self, ticket: Ticket) -> Result<Publication<'_>, Error> {
        let index = self.topology.radio_index(ticket.radio)?;
        let state = &mut self.states[index];
        if state.pending != Some(ticket) {
            return Err(Error::Identity);
        }
        Ok(Publication { state, ticket })
    }

    /// Settle the original reservation after actual transport publication.
    /// Known rejection leaves the previous submitted count unchanged; a
    /// newer desired revision can be retried without double counting.
    /// Unknown publication invalidates the entire group and never silently
    /// permits a later command to overtake the unresolved producer.
    ///
    /// # Errors
    /// Foreign, replaced or repeated receipt.
    pub fn finish(&mut self, ticket: Ticket, outcome: Outcome) -> Result<(), Error> {
        let state = &mut self.states[self.topology.radio_index(ticket.radio)?];
        if state.pending != Some(ticket) {
            return Err(Error::Identity);
        }
        state.pending = None;
        match outcome {
            Outcome::Submitted => state.submitted = Some(ticket.load),
            Outcome::NotSubmitted => (),
            Outcome::Unknown => {
                self.closed = true;
                state.submitted = None;
            }
        }
        Ok(())
    }

    /// Close admission while the original group producers are joined.
    pub const fn close(&mut self) {
        self.closed = true;
    }

    /// Discard outstanding commands only after the actual group-wide fence.
    /// The retired owner remains closed; construct a fresh incarnation after
    /// recovery with the new complete physical inventory and capability map.
    ///
    /// # Errors
    /// Wrong original physical producer inventory.
    pub fn fenced(&mut self, proof: &Quiesced) -> Result<(), Error> {
        if proof.inventory() != &self.topology.inventory {
            return Err(Error::Identity);
        }
        self.closed = true;
        self.states = [RadioState::default(); MAX_RADIOS];
        self.desired = None;
        Ok(())
    }
}
