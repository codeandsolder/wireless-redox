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

pub mod update;

use crate::rx_fragments::{PacketNumber, raw::Cipher};
use core::num::NonZeroU64;
use wireless_ieee80211::{
    frame::{Frame, FrameType},
    qos::Tid,
};

const DOMAINS: usize = 17;
const KEY_SLOTS: usize = 4;
const UNSEEN: u64 = 1 << 48;

/// Security domain tied to a station or station-link incarnation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Scope {
    /// Pairwise security domain shared by links of the station.
    Pairwise {
        /// Non-reusable station incarnation.
        peer: NonZeroU64,
    },
    /// Group security domain restricted to one station link.
    Group {
        /// Non-reusable station incarnation.
        peer: NonZeroU64,
        /// Non-reusable link incarnation.
        link: NonZeroU64,
    },
}

impl Scope {
    /// Select station-wide pairwise or per-link group replay ownership.
    #[must_use = "use the wireless receiver, not the decapsulated destination"]
    pub const fn for_receiver(peer: NonZeroU64, link: NonZeroU64, receiver: [u8; 6]) -> Self {
        if receiver[0] & 1 == 0 {
            Self::Pairwise { peer }
        } else {
            Self::Group { peer, link }
        }
    }
}

/// Supported temporal data-key algorithms.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Algorithm {
    /// TKIP temporal key plus transmit and receive Michael keys.
    Tkip,
    /// CCMP with a 128-bit AES key.
    Ccmp128,
    /// CCMP with a 256-bit AES key.
    Ccmp256,
    /// GCMP with a 128-bit AES key.
    Gcmp128,
    /// GCMP with a 256-bit AES key.
    Gcmp256,
}

impl Algorithm {
    /// Map the raw crypto layout to its negotiated key algorithm, if protected.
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

    /// Complete key material size in bytes, including TKIP Michael keys.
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
        if self != Self::Tkip {
            let extended = wireless_ieee80211::security::ExtendedIv::decode(iv)
                .map_err(|_| Error::InvalidIv)?;
            if extended.key() != index {
                return Err(Error::InvalidIv);
            }
            return PacketNumber::new(extended.packet_number()).ok_or(Error::InvalidIv);
        }
        let [first, _, third, flags, b2, b3, b4, b5] =
            *iv.first_chunk::<8>().ok_or(Error::InvalidIv)?;
        if index >= 4 || flags >> 6 != index || flags & 0x20 == 0 {
            return Err(Error::InvalidIv);
        }
        PacketNumber::new(u64::from_le_bytes([third, first, b2, b3, b4, b5, 0, 0]))
            .ok_or(Error::InvalidIv)
    }
}

/// Non-QoS data shares replay domain zero with TID zero. Management
/// uses a distinct domain, not the non-QoS sequence-number counter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Traffic {
    /// Data traffic with a `QoS` traffic identifier.
    Qos(Tid),
    /// Data traffic sharing the TID-zero replay counter.
    NonQos,
    /// Management traffic using its own replay counter.
    Management,
}

impl Traffic {
    /// Classify a parsed data or management frame into its replay domain.
    #[must_use = "classify the authenticated frame's replay domain"]
    pub fn from_frame(frame: Frame<'_>) -> Option<Self> {
        match frame.control().frame_type() {
            FrameType::Data => Some(frame.tid().map_or(Self::NonQos, Self::Qos)),
            FrameType::Management => Some(Self::Management),
            _ => None,
        }
    }

    /// Index into the key's fixed replay-counter storage.
    #[must_use = "select the exact replay-counter index"]
    pub const fn index(self) -> usize {
        match self {
            Self::Qos(tid) => tid.get() as usize,
            Self::NonQos => 0,
            Self::Management => 16,
        }
    }
}

/// Exact key incarnation within its station or link scope.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Identity {
    /// Station or station-link security domain.
    pub scope: Scope,
    /// Protocol key ID, not an incarnation identifier.
    pub index: u8,
    /// Monotonic generation assigned when this key material is staged.
    pub generation: NonZeroU64,
}

/// Snapshot taken before a packet enters deferred receive queues.
/// A retry or reset invalidates it even if the key material is unchanged.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KeyEpoch<A = Algorithm> {
    identity: Identity,
    epoch: NonZeroU64,
    algorithm: A,
}

impl<A: Copy> KeyEpoch<A> {
    /// Key incarnation captured before deferring a packet.
    #[must_use = "retain the key incarnation with the deferred packet"]
    pub const fn identity(self) -> Identity {
        self.identity
    }

    /// Exact programming revision within the original security scope.
    #[must_use = "retain across deferred receive"]
    pub const fn revision(self) -> NonZeroU64 {
        self.epoch
    }

    /// Negotiated algorithm in the captured programming epoch.
    #[must_use = "match the installed algorithm against hardware evidence"]
    pub const fn algorithm(self) -> A {
        self.algorithm
    }
}

/// Live receive key tables supplied by the station/link owner.
#[derive(Debug)]
pub struct KeyTables<'a, K> {
    /// Pairwise key table shared by the station's links.
    pub pairwise: Option<&'a mut Keys<K>>,
    /// Group receive keys scoped to this transmitter and link.
    pub group: Option<&'a mut Keys<K>>,
}

/// Failure to select the exact current replay domain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TableError {
    /// The required table is not present.
    Missing,
    /// The supplied table belongs to a different incarnation.
    Scope,
}

impl<K> KeyTables<'_, K> {
    /// Borrow the table matching the full requested scope.
    ///
    /// # Errors
    /// The selected table is absent or belongs to another scope.
    pub fn get(&self, scope: Scope) -> Result<&Keys<K>, TableError> {
        let table = match scope {
            Scope::Pairwise { .. } => self.pairwise.as_deref(),
            Scope::Group { .. } => self.group.as_deref(),
        }
        .ok_or(TableError::Missing)?;
        if table.scope() != scope {
            return Err(TableError::Scope);
        }
        Ok(table)
    }

    /// Borrow the exact replay table exclusively for ordered admission.
    ///
    /// # Errors
    /// The selected table is absent or belongs to another scope.
    pub fn get_mut(&mut self, scope: Scope) -> Result<&mut Keys<K>, TableError> {
        let table = match scope {
            Scope::Pairwise { .. } => self.pairwise.as_deref_mut(),
            Scope::Group { .. } => self.group.as_deref_mut(),
        }
        .ok_or(TableError::Missing)?;
        if table.scope() != scope {
            return Err(TableError::Scope);
        }
        Ok(table)
    }
}

/// Arrival-time key and packet number evidence retained with an RX owner.
///
/// Capturing this value does not authenticate bytes or advance replay state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CapturedKey {
    key: KeyEpoch,
    number: PacketNumber,
}

impl CapturedKey {
    /// Capture the negotiated cipher's current programming incarnation.
    ///
    /// # Errors
    /// No live key at the supplied index, or the cipher differs.
    pub fn capture<K>(
        table: &Keys<K>,
        index: u8,
        algorithm: Algorithm,
        number: PacketNumber,
    ) -> Result<Self, Error> {
        let key = table.epoch(index).ok_or(Error::WrongPhase)?;
        if key.algorithm() != algorithm {
            return Err(Error::InvalidMaterial);
        }
        Ok(Self { key, number })
    }

    /// Captured key programming epoch.
    #[must_use = "retain the original key incarnation through deferred receive"]
    pub const fn epoch(self) -> KeyEpoch {
        self.key
    }

    /// Captured hardware packet number.
    #[must_use = "check replay after reorder and complete MPDU assembly"]
    pub const fn number(self) -> PacketNumber {
        self.number
    }
}

/// Host-owned key programming and retirement phase.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    /// Install operation is staged and awaiting definitive firmware completion.
    Installing,
    /// Add new hardware link coverage without reprogramming existing links.
    Extending,
    /// Firmware definitively rejected install; the same material may be retried.
    Retryable,
    /// Key is fully programmed and may admit packets.
    Live,
    /// Removal is pending; new packet admission is closed.
    Removing,
    /// Removal is acknowledged and material awaits safe retirement.
    Retired,
    /// Programming outcome is uncertain; recover before admission or reuse.
    Faulted,
}

/// Firmware results distinguish a definitive rejection (the previous
/// state is known) from an ambiguous timeout or transport failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// Firmware definitively completed the requested operation.
    Accepted,
    /// Firmware definitively rejected it without an ambiguous outcome.
    Rejected,
    /// Timeout or transport failure leaves firmware state uncertain.
    Unknown,
}

/// Exact outstanding firmware operation, distinct from key incarnation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Operation {
    identity: Identity,
    serial: NonZeroU64,
}

impl Operation {
    /// Key incarnation affected by this exact outstanding operation.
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

/// Result of staging key material for firmware programming.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Install {
    /// New programming operation must be completed or explicitly retired.
    Program(Operation),
    /// Identical live key already installed; preserve its replay state.
    Existing(Identity),
}

/// Key staging, incarnation, programming or replay admission failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Key ID is invalid for this cipher suite and scope.
    InvalidIndex,
    /// Key material has an invalid size or configuration.
    InvalidMaterial,
    /// Staging requires a key material owner that was not supplied.
    MissingMaterial,
    /// Retirement output already contains a material owner.
    OccupiedOutput,
    /// Temporal key material was previously used in an incompatible context.
    KeyReuse,
    /// Current or retired key ownership must be resolved before replacement.
    RetireRequired,
    /// Another key transition or exclusive claim is still outstanding.
    Busy,
    /// Key incarnation or operation serial is stale or does not match.
    WrongIdentity,
    /// Requested transition is incompatible with the key's current phase.
    WrongPhase,
    /// Monotonic generation or operation serial is exhausted.
    GenerationExhausted,
    /// Extended IV or packet number does not match the current key.
    InvalidIv,
    /// Traffic class is invalid for this key's replay layout.
    InvalidTraffic,
    /// Packet-number sequence is empty, nonconsecutive or otherwise invalid.
    InvalidSequence,
    /// Packet number is at or below the committed replay floor.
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

/// A confirmed Michael mismatch for a live TKIP key and a replay-checked
/// MSDU. Deliver once with the consumed RX owner; this does not authenticate
/// the packet or advance its replay floor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MichaelFailure {
    identity: Identity,
    transmitter: [u8; 6],
    first: PacketNumber,
}

impl MichaelFailure {
    /// Key incarnation associated with the verified MIC failure.
    #[must_use = "identify the affected key and scope"]
    pub const fn identity(self) -> Identity {
        self.identity
    }

    /// Transmitter of the affected MSDU.
    #[must_use = "report the source of the failed MIC"]
    pub const fn transmitter(self) -> [u8; 6] {
        self.transmitter
    }

    /// First replay-checked TKIP sequence counter of the failed MSDU.
    #[must_use = "report the checked TSC of the first MPDU"]
    pub const fn first(self) -> PacketNumber {
        self.first
    }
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
    /// Key incarnation whose replay state was committed.
    #[must_use = "associate the admitted packet with its key incarnation"]
    pub const fn identity(&self) -> Identity {
        self.identity
    }
    /// Original programming revision associated with this committed proof.
    #[must_use = "compare against the arrival-time programming revision"]
    pub const fn revision(&self) -> NonZeroU64 {
        self.epoch
    }

    /// Compare a previously authenticated proof to a current programming
    /// epoch. No replay state is advanced or copied by this comparison.
    #[must_use = "reject deferred proofs from superseded key programming"]
    pub fn matches_epoch<A: Copy>(&self, epoch: KeyEpoch<A>) -> bool {
        self.identity == epoch.identity && self.epoch == epoch.epoch
    }
    /// Authenticated replay domain for this packet or sequence.
    #[must_use = "retain the authenticated receive traffic domain"]
    pub const fn traffic(&self) -> Traffic {
        self.traffic
    }
    /// Inclusive authenticated packet-number range.
    #[must_use = "retain the authenticated packet-number range"]
    pub const fn range(&self) -> (PacketNumber, PacketNumber) {
        (self.first, self.last)
    }
}

struct Record<K, A, const D: usize> {
    identity: Identity,
    epoch: NonZeroU64,
    algorithm: A,
    material: K,
    phase: Phase,
    claimed: bool,
    possibly_installed: bool,
    last: [u64; D],
    tx_pn: u64,
}

#[derive(Clone, Copy)]
enum ProgrammingHistory {
    Never,
    InstalledOrUncertain,
}

/// The table owns key material through firmware programming, removal
/// and retirement.
///
/// Retain the last retired key until replacement or
/// quiesced scope teardown, so an accidental reinstall cannot reset
/// replay state. The key owner provides secure storage/zeroization.
pub struct KeyTable<K, A, const D: usize> {
    scope: Scope,
    receive_only: bool,
    software_tx: bool,
    slots: [Option<Record<K, A, D>>; KEY_SLOTS],
    serial: u64,
    blocked: bool,
    history: ProgrammingHistory,
}

impl<K, A, const D: usize> core::fmt::Debug for KeyTable<K, A, D> {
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

/// Data-key table: one replay counter per traffic domain.
pub type Keys<K> = KeyTable<K, Algorithm, DOMAINS>;
/// BIP table: one receive IPN and one host transmit IPN per key.
pub type BipKeys<K> = KeyTable<K, BipAlgorithm, 2>;

/// Broadcast integrity cipher suites used by IGTK and BIGTK.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BipAlgorithm {
    /// BIP-CMAC-128 with an eight-byte MIC.
    Cmac128,
    /// BIP-CMAC-256 with a sixteen-byte MIC.
    Cmac256,
    /// BIP-GMAC-128 with a sixteen-byte MIC.
    Gmac128,
    /// BIP-GMAC-256 with a sixteen-byte MIC.
    Gmac256,
}

impl BipAlgorithm {
    /// Transmitted management MIC length in bytes.
    #[must_use = "select the exact MMIE and authentication tag length"]
    pub const fn mic_bytes(self) -> usize {
        if matches!(self, Self::Cmac128) { 8 } else { 16 }
    }

    /// Required AES key material size in bytes.
    #[must_use = "validate the negotiated AES key width"]
    pub const fn key_bytes(self) -> usize {
        if matches!(self, Self::Cmac128 | Self::Gmac128) {
            16
        } else {
            32
        }
    }

    /// Whether authentication uses GMAC and its transmitter/IPN nonce.
    #[must_use = "GMAC requires the transmitter/IPN nonce"]
    pub const fn gmac(self) -> bool {
        matches!(self, Self::Gmac128 | Self::Gmac256)
    }
}

mod sealed {
    pub trait Suite {}
    impl Suite for super::Algorithm {}
    impl Suite for super::BipAlgorithm {}
}

/// Cipher-specific policy shared by data and management key ownership.
/// The supported suites are closed; key table layouts are not extensible.
#[doc(hidden)]
pub trait Suite: sealed::Suite + Copy + Eq {
    fn slot(scope: Scope, index: u8) -> Option<usize>;
    fn material_bytes(self) -> usize;
    fn temporal_bytes(self) -> usize;
    fn initial_floor(self) -> u64;
    fn equivalent(self, scope: Scope, receive_only: bool, a: &[u8], b: &[u8]) -> bool;
    /// # Errors
    /// Rejects traffic outside the cipher's replay domain.
    fn domain(self, traffic: Traffic) -> Result<usize, Error>;
    fn valid_range(self, numbers: &[PacketNumber]) -> bool;
}

impl Suite for Algorithm {
    fn slot(scope: Scope, index: u8) -> Option<usize> {
        (index < 4 && (!matches!(scope, Scope::Pairwise { .. }) || index < 2))
            .then_some(usize::from(index))
    }
    fn material_bytes(self) -> usize {
        self.key_bytes()
    }
    fn temporal_bytes(self) -> usize {
        self.temporal_bytes()
    }
    fn initial_floor(self) -> u64 {
        if self == Self::Tkip { UNSEEN } else { 0 }
    }
    fn equivalent(self, scope: Scope, receive_only: bool, a: &[u8], b: &[u8]) -> bool {
        if receive_only && matches!(scope, Scope::Group { .. }) && self == Self::Tkip {
            a.len() == 32 && b.len() == 32 && crate::crypto::equal(&a[24..], &b[24..])
        } else {
            crate::crypto::equal(a, b)
        }
    }
    fn domain(self, traffic: Traffic) -> Result<usize, Error> {
        if matches!((self, traffic), (Self::Tkip, Traffic::Management)) {
            Err(Error::InvalidTraffic)
        } else {
            Ok(traffic.index())
        }
    }
    fn valid_range(self, numbers: &[PacketNumber]) -> bool {
        numbers.len() <= 16
            && numbers.windows(2).all(|pair| {
                let previous = pair[0].get();
                let next = pair[1].get();
                next > previous && (self == Self::Tkip || next == previous + 1)
            })
    }
}

impl Suite for BipAlgorithm {
    fn slot(scope: Scope, index: u8) -> Option<usize> {
        if matches!(scope, Scope::Group { .. }) && (4..8).contains(&index) {
            Some(usize::from(index - 4))
        } else {
            None
        }
    }
    fn material_bytes(self) -> usize {
        self.key_bytes()
    }
    fn temporal_bytes(self) -> usize {
        self.key_bytes()
    }
    fn initial_floor(self) -> u64 {
        0
    }
    fn equivalent(self, _: Scope, _: bool, a: &[u8], b: &[u8]) -> bool {
        crate::crypto::equal(a, b)
    }
    fn domain(self, traffic: Traffic) -> Result<usize, Error> {
        if traffic == Traffic::Management {
            Ok(0)
        } else {
            Err(Error::InvalidTraffic)
        }
    }
    fn valid_range(self, numbers: &[PacketNumber]) -> bool {
        numbers.len() == 1
    }
}

impl<K> Keys<K> {
    /// Create a scope whose transmit packet numbers are exclusively host-owned.
    /// Never install these temporal keys into a firmware TX generator.
    #[must_use = "retain the exclusive host-owned packet-number space"]
    pub const fn new_software(scope: Scope, receive_only: bool) -> Self {
        let mut table = Self::new_inner(scope, receive_only);
        table.software_tx = true;
        table
    }

    /// Whether this scope owns the software TX packet number space.
    #[must_use = "never share a temporal key with a firmware TX generator"]
    pub const fn software_tx(&self) -> bool {
        self.software_tx && !self.receive_only
    }

    /// Reserve the host-generated extended IV for a hardware-encrypted
    /// management MPDU. The driver must qualify its firmware's mixed
    /// host-management/device-data PN contract before using this path.
    ///
    /// # Errors
    /// Stale key, receive-only or software-owned TX, non-AEAD cipher, or exhaustion.
    pub fn hardware_management_iv(&mut self, epoch: KeyEpoch) -> Result<[u8; 8], Error> {
        use wireless_ieee80211::security::ExtendedIv;
        if self.software_tx || self.receive_only || epoch.algorithm() == Algorithm::Tkip {
            return Err(Error::WrongPhase);
        }
        self.check_epoch(epoch)?;
        let record = self.record_mut(epoch.identity())?;
        let number = PacketNumber::new(record.tx_pn + 1).ok_or(Error::GenerationExhausted)?;
        let bytes = number.get().to_le_bytes();
        let iv = ExtendedIv::new(
            [bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]],
            epoch.identity().index,
        )
        .map_err(|_| Error::InvalidIndex)?;
        record.tx_pn = number.get();
        Ok(iv.to_wire())
    }

    pub(crate) fn reserve_tx_numbers(
        &mut self,
        epoch: KeyEpoch,
        count: u8,
    ) -> Result<PacketNumber, Error> {
        if !(1..=16).contains(&count) {
            return Err(Error::InvalidSequence);
        }
        if !self.software_tx() {
            return Err(Error::WrongPhase);
        }
        self.check_epoch(epoch)?;
        let record = self.record_mut(epoch.identity())?;
        let number = PacketNumber::new(record.tx_pn + 1).ok_or(Error::GenerationExhausted)?;
        let last =
            PacketNumber::new(record.tx_pn + u64::from(count)).ok_or(Error::GenerationExhausted)?;
        record.tx_pn = last.get();
        Ok(number)
    }

    /// Consume replay evidence after a confirmed whole-MSDU Michael mismatch.
    /// Missing crypto evidence is not a mismatch. Only the trusted RX
    /// verifier may call this, and the original owner must be discarded.
    /// # Errors
    /// Rejects stale tickets, non-TKIP keys, and invalid transmitters.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "Consume the replay ticket on failure"
    )]
    pub fn michael_failure(
        &self,
        ticket: Ticket,
        transmitter: [u8; 6],
    ) -> Result<MichaelFailure, Error> {
        self.check_ticket(&ticket)?;
        if self.record(ticket.identity)?.algorithm != Algorithm::Tkip
            || ticket.traffic == Traffic::Management
            || transmitter[0] & 1 != 0
            || transmitter == [0; 6]
        {
            return Err(Error::InvalidTraffic);
        }
        Ok(MichaelFailure {
            identity: ticket.identity,
            transmitter,
            first: ticket.first,
        })
    }

    /// Receive-only group scopes ignore the unused TKIP transmit MIC key.
    #[must_use = "allocate replay state once for the live security scope"]
    pub const fn new(scope: Scope, receive_only: bool) -> Self {
        Self::new_inner(scope, receive_only)
    }

    /// Most recently installed live GTK for this remote transmitter. A
    /// staged or uncertain operation cannot designate an active key.
    #[must_use = "rotate only the current receive-only GTK"]
    pub fn current_receive_group(&self) -> Option<Identity> {
        if !self.receive_only || !matches!(self.scope, Scope::Group { .. }) || !self.stable() {
            return None;
        }
        self.slots
            .iter()
            .flatten()
            .filter(|record| record.phase == Phase::Live)
            .map(|record| record.identity)
            .max_by_key(|identity| identity.generation)
    }

    /// Stop accepting older GTKs once this transmitter has switched to the
    /// new key, another rotation starts, or its receive admission closes.
    /// This changes only host admission. Keep the old material and replay
    /// floors until index replacement or removal of the entire group scope.
    ///
    /// # Errors
    /// The caller did not identify the newest live receive-only group key.
    pub fn end_receive_group_overlap(&mut self, current: Identity) -> Result<(), Error> {
        if self.current_receive_group() != Some(current) {
            return Err(Error::WrongIdentity);
        }
        for record in self.slots.iter_mut().flatten() {
            if record.phase == Phase::Live && record.identity != current {
                record.phase = Phase::Retired;
            }
        }
        Ok(())
    }
}

impl<K> BipKeys<K> {
    /// Group integrity and beacon keys belong to a single link.
    ///
    /// Receive-only tables belong to a remote transmitter. Transmit tables
    /// are exclusively host-owned; initial IPN is the last used transmit
    /// value. Firmware must not generate IPNs for a host-owned key.
    /// # Errors
    /// Rejects a pairwise scope.
    pub const fn new_management(scope: Scope, receive_only: bool) -> Result<Self, Error> {
        if !matches!(scope, Scope::Group { .. }) {
            return Err(Error::InvalidIndex);
        }
        Ok(Self::new_inner(scope, receive_only))
    }

    /// Once a beacon key has been staged in this association, absence or
    /// retirement of a currently live key cannot reopen clear beacons.
    #[must_use = "retain beacon protection through rekey and recovery"]
    pub fn beacon_protection_required(&self) -> bool {
        self.slots[2..].iter().any(Option::is_some)
    }

    /// Actual last used host transmit IPN, not the receive replay floor.
    ///
    /// # Errors
    /// Stale, blocked, or receive-only key.
    pub fn transmit_ipn(&self, identity: Identity) -> Result<PacketNumber, Error> {
        if self.receive_only || self.blocked {
            return Err(Error::WrongPhase);
        }
        let record = self.record(identity)?;
        if record.phase != Phase::Live {
            return Err(Error::WrongPhase);
        }
        PacketNumber::new(record.last[1]).ok_or(Error::InvalidSequence)
    }

    /// Burn a transmit IPN before authentication or publication. It cannot
    /// be reused after crypto failure or a dropped packet.
    /// # Errors
    /// Requires a live transmit key and a non-exhausted 48-bit counter.
    pub(crate) fn reserve_ipn(&mut self, identity: Identity) -> Result<PacketNumber, Error> {
        if self.receive_only || self.blocked {
            return Err(Error::WrongPhase);
        }
        let record = self.record_mut(identity)?;
        if record.phase != Phase::Live {
            return Err(Error::WrongPhase);
        }
        let number = PacketNumber::new(record.last[1] + 1).ok_or(Error::GenerationExhausted)?;
        record.last[1] = number.get();
        Ok(number)
    }
}

impl<K, A: Suite, const D: usize> KeyTable<K, A, D> {
    const fn new_inner(scope: Scope, receive_only: bool) -> Self {
        Self {
            scope,
            receive_only,
            software_tx: false,
            slots: [const { None }; KEY_SLOTS],
            serial: 0,
            blocked: false,
            history: ProgrammingHistory::Never,
        }
    }

    fn index(&self, index: u8) -> Result<usize, Error> {
        A::slot(self.scope, index).ok_or(Error::InvalidIndex)
    }

    fn record(&self, identity: Identity) -> Result<&Record<K, A, D>, Error> {
        let record = self.slots[self.index(identity.index)?]
            .as_ref()
            .ok_or(Error::WrongIdentity)?;
        if record.identity != identity {
            return Err(Error::WrongIdentity);
        }
        Ok(record)
    }

    fn record_mut(&mut self, identity: Identity) -> Result<&mut Record<K, A, D>, Error> {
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
                    Phase::Installing | Phase::Extending | Phase::Removing | Phase::Faulted
                )
        }) {
            return Err(Error::Busy);
        }
        Ok(())
    }

    /// Count live key indices after the pending operation succeeds.
    ///
    /// # Errors
    /// Requires an exact pending operation and a stable sibling key set.
    pub fn live_count_after(&self, operation: Operation) -> Result<usize, Error> {
        let (phase, _) = self.programming(operation)?;
        self.check_other_programming(operation.identity.index)?;
        Ok(self
            .slots
            .iter()
            .flatten()
            .filter(|record| record.phase == Phase::Live)
            .count()
            + usize::from(matches!(phase, Phase::Installing | Phase::Extending)))
    }

    /// Whether a pending install has never been accepted or ambiguously
    /// published. Hardware without transmit-PN restoration can only
    /// program fresh material, or retry a definitely unpublished install.
    ///
    /// # Errors
    /// Requires the exact pending installation.
    pub fn fresh_install(&self, operation: Operation) -> Result<bool, Error> {
        let (phase, _) = self.programming(operation)?;
        if phase != Phase::Installing {
            return Err(Error::WrongPhase);
        }
        Ok(!self.record(operation.identity)?.possibly_installed)
    }

    /// The hardware has one replay counter domain per queue, not per key.
    /// Enable it only when exactly one pairwise key will be live.
    ///
    /// # Errors
    /// Requires an exact pending operation and a stable sibling key set.
    pub fn single_pairwise_after(&self, operation: Operation) -> Result<bool, Error> {
        let count = self.live_count_after(operation)?;
        Ok(matches!(self.scope, Scope::Pairwise { .. }) && count == 1)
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

    fn pending(
        &mut self,
        operation: Operation,
        phase: Phase,
    ) -> Result<&mut Record<K, A, D>, Error> {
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
    pub fn programming(&self, operation: Operation) -> Result<(Phase, A), Error> {
        let record = self.record(operation.identity)?;
        if record.epoch != operation.serial {
            return Err(Error::WrongIdentity);
        }
        if !matches!(
            record.phase,
            Phase::Installing | Phase::Extending | Phase::Removing
        ) {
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
        match phase {
            Phase::Installing => self.finish_install(operation, outcome),
            Phase::Extending => self.finish_extension(operation, outcome),
            Phase::Removing => self.finish_remove(operation, outcome),
            _ => Err(Error::WrongPhase),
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

    /// Whether this original security scope has ever installed (or
    /// ambiguously installed) a key. Removing or replacing its last
    /// key cannot reopen a management protection requirement.
    #[must_use = "retain protection through key retirement and replacement"]
    pub const fn has_programmed(&self) -> bool {
        matches!(self.history, ProgrammingHistory::InstalledOrUncertain)
    }

    /// Whether every programming transaction has definitively joined.
    /// Retryable or retired material does not itself block the table.
    #[must_use = "do not reopen traffic while programming is unresolved"]
    pub fn stable(&self) -> bool {
        !self.blocked
            && self.slots.iter().flatten().all(|record| {
                matches!(
                    record.phase,
                    Phase::Live | Phase::Retired | Phase::Retryable
                )
            })
    }

    /// Current usable key and exact programming epoch, if live and unblocked.
    #[must_use = "bind queued packets to the live programming epoch"]
    pub fn epoch(&self, index: u8) -> Option<KeyEpoch<A>> {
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
    pub fn check_epoch(&self, epoch: KeyEpoch<A>) -> Result<(), Error> {
        if self.epoch(epoch.identity.index) != Some(epoch) {
            return Err(Error::WrongIdentity);
        }
        Ok(())
    }

    /// True for a remote-transmitter receive-only key owner, false for
    /// a key owner that can transmit using the material.
    #[must_use = "distinguish remote group keys from local transmit keys"]
    pub const fn receive_only(&self) -> bool {
        self.receive_only
    }

    /// Station or station-link scope owned by this table.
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
        let domain = record.algorithm.domain(traffic)?;
        Ok(PacketNumber::new(record.last[domain]))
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
        record.possibly_installed |= outcome != Outcome::Rejected;
        record.phase = match outcome {
            Outcome::Accepted => Phase::Live,
            Outcome::Rejected => Phase::Retryable,
            Outcome::Unknown => Phase::Faulted,
        };
        if outcome != Outcome::Rejected {
            self.history = ProgrammingHistory::InstalledOrUncertain;
        }
        self.blocked = outcome == Outcome::Unknown;
        Ok(())
    }

    /// Extend a live pairwise key to previously unprogrammed hardware
    /// links after quiescing its complete security scope. Existing link
    /// keys and their transmit counters must not be rewritten.
    ///
    /// # Errors
    /// Requires the exact live pairwise key and stable sibling key set.
    pub fn begin_extension(&mut self, identity: Identity) -> Result<Operation, Error> {
        if self.blocked
            || !matches!(self.scope, Scope::Pairwise { .. })
            || self.record(identity)?.phase != Phase::Live
        {
            return Err(Error::WrongPhase);
        }
        self.transition(identity, Phase::Extending)
    }

    /// Finalize new hardware-link coverage. A definitely unpublished
    /// operation leaves the existing live key intact, with its floors
    /// preserved. Unknown coverage requires recovery.
    ///
    /// # Errors
    /// Requires the original, unclaimed extension operation.
    pub fn finish_extension(
        &mut self,
        operation: Operation,
        outcome: Outcome,
    ) -> Result<(), Error> {
        let record = self.pending(operation, Phase::Extending)?;
        if record.claimed {
            return Err(Error::Busy);
        }
        record.phase = if outcome == Outcome::Unknown {
            Phase::Faulted
        } else {
            Phase::Live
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
        let domain = record.algorithm.domain(traffic)?;
        let first = *numbers.first().ok_or(Error::InvalidSequence)?;
        let last = *numbers.last().ok_or(Error::InvalidSequence)?;
        if !record.algorithm.valid_range(numbers) {
            return Err(Error::InvalidSequence);
        }
        check_floor(record.last[domain], first)?;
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
        check_floor(
            record.last[record.algorithm.domain(ticket.traffic)?],
            ticket.first,
        )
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
        let floor = &mut record.last[record.algorithm.domain(ticket.traffic)?];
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

const fn check_floor(floor: u64, first: PacketNumber) -> Result<(), Error> {
    if floor != UNSEEN && first.get() <= floor {
        Err(Error::Replay)
    } else {
        Ok(())
    }
}

impl<K: AsRef<[u8]>> BipKeys<K> {
    /// Atomically install or replace a software receive-only integrity key.
    /// No firmware transaction exists for these keys. Validation, including
    /// duplicate temporal material in other slots, precedes any mutation.
    /// An identical reinstall retains the original replay floor and epoch.
    ///
    /// # Errors
    /// Invalid material, a non-RX table, unresolved programming, stale
    /// material or exhausted generations. Existing keys stay intact.
    pub fn install_receive_integrity(
        &mut self,
        index: u8,
        algorithm: BipAlgorithm,
        initial: Option<PacketNumber>,
        proposed: &mut Option<K>,
        retired: &mut Option<K>,
    ) -> Result<Identity, Error> {
        if !self.receive_only || !self.stable() {
            return Err(Error::WrongPhase);
        }
        match self.stage_inner(index, algorithm, initial, proposed, retired, true)? {
            Install::Existing(identity) => Ok(identity),
            Install::Program(operation) => {
                self.finish_install(operation, Outcome::Accepted)?;
                Ok(operation.identity())
            }
        }
    }
}

impl<K: AsRef<[u8]>, A: Suite, const D: usize> KeyTable<K, A, D> {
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
        algorithm: A,
        initial: Option<PacketNumber>,
        proposed: &mut Option<K>,
        retired: &mut Option<K>,
    ) -> Result<Install, Error> {
        self.stage_inner(index, algorithm, initial, proposed, retired, false)
    }

    fn stage_inner(
        &mut self,
        index: u8,
        algorithm: A,
        initial: Option<PacketNumber>,
        proposed: &mut Option<K>,
        retired: &mut Option<K>,
        replace_live: bool,
    ) -> Result<Install, Error> {
        let slot = self.index(index)?;
        self.check_other_programming(index)?;
        let material = proposed.as_ref().ok_or(Error::MissingMaterial)?.as_ref();
        if material.len() != algorithm.material_bytes() {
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
            if crate::crypto::equal(temporal, &previous[..record.algorithm.temporal_bytes()]) {
                if other == slot
                    && record.algorithm == algorithm
                    && algorithm.equivalent(self.scope, self.receive_only, material, previous)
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
            if record.phase == Phase::Live && !replace_live {
                return Err(Error::RetireRequired);
            }
            // A definitively rejected fresh install has never reached the
            // hardware; replacing that material needs no removal command.
            // A rejected recovery of a previously used key is different.
            if record.phase != Phase::Retired
                && !(replace_live && record.phase == Phase::Live)
                && (record.phase != Phase::Retryable || record.possibly_installed)
            {
                return Err(Error::Busy);
            }
            if retired.is_some() {
                return Err(Error::OccupiedOutput);
            }
        }
        let generation = self.serial()?;
        let material = proposed.take().ok_or(Error::MissingMaterial)?;
        let floor = initial.map_or_else(|| algorithm.initial_floor(), PacketNumber::get);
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
            possibly_installed: false,
            last: [floor; D],
            tx_pn: 0,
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

#[cfg(test)]
mod tx_number_tests {
    use super::*;

    #[test]
    fn exhaustion_is_atomic_and_survives_reprogramming() -> Result<(), Error> {
        let mut keys = Keys::new_software(
            Scope::Pairwise {
                peer: NonZeroU64::MIN,
            },
            false,
        );
        let mut key = Some([0x31; 16]);
        let mut retired = None;
        let Install::Program(operation) =
            keys.stage(0, Algorithm::Ccmp128, None, &mut key, &mut retired)?
        else {
            return Err(Error::WrongPhase);
        };
        keys.finish_install(operation, Outcome::Accepted)?;
        let epoch = keys.epoch(0).ok_or(Error::WrongPhase)?;
        keys.record_mut(epoch.identity())?.tx_pn = (1 << 48) - 2;
        assert_eq!(
            keys.reserve_tx_numbers(epoch, 2),
            Err(Error::GenerationExhausted)
        );
        assert_eq!(keys.reserve_tx_numbers(epoch, 1)?.get(), (1 << 48) - 1);
        assert_eq!(
            keys.reserve_tx_numbers(epoch, 1),
            Err(Error::GenerationExhausted)
        );
        let operation = keys.reprogram_quiesced(epoch.identity())?;
        keys.finish_install(operation, Outcome::Accepted)?;
        let epoch = keys.epoch(0).ok_or(Error::WrongPhase)?;
        assert_eq!(
            keys.reserve_tx_numbers(epoch, 1),
            Err(Error::GenerationExhausted)
        );
        Ok(())
    }
}
