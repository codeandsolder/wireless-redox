// SPDX-License-Identifier: GPL-2.0-only
//! Native, allocation-free receive fragment ownership and replay admission.
//!
//! The caller owns peer/link/key lifetime and authenticated packet buffers.
//! This collector deliberately does not perform decryption, strip crypto
//! bytes, or verify a deferred whole-MSDU MIC. Those stages are explicit.
//! No fragment owner is discarded implicitly on timeout or replacement.

use core::num::NonZeroU64;
use wireless_ieee80211::{
    frame::{Addresses, Frame, FrameType},
    qos::Tid,
    sequence::Sequence,
};

mod michael;
pub mod raw;

/// Maximum number of fragments in the four-bit fragment-number domain.
pub const FRAGMENTS: usize = 16;

/// Validated 48-bit cipher packet number without wraparound.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PacketNumber(u64);

impl PacketNumber {
    /// Construct a packet number only within the 48-bit wire domain.
    #[must_use = "reject packet numbers outside the 48-bit cipher domain"]
    pub const fn new(value: u64) -> Option<Self> {
        if value < 1u64 << 48 {
            Some(Self(value))
        } else {
            None
        }
    }

    /// Decode six packet-number octets in ascending significance.
    #[must_use = "retain the complete 48-bit packet number"]
    pub const fn from_le_octets([pn0, pn1, pn2, pn3, pn4, pn5]: [u8; 6]) -> Self {
        Self(u64::from_le_bytes([pn0, pn1, pn2, pn3, pn4, pn5, 0, 0]))
    }

    /// Decode six packet-number octets in descending significance.
    #[must_use = "retain the complete 48-bit packet number"]
    pub const fn from_be_octets([pn0, pn1, pn2, pn3, pn4, pn5]: [u8; 6]) -> Self {
        Self(u64::from_be_bytes([0, 0, pn0, pn1, pn2, pn3, pn4, pn5]))
    }

    /// The common CCMP/GCMP eight-byte extended-IV layout.
    ///
    /// # Errors
    /// Requires a complete IV and a set extended-IV bit.
    pub fn from_ext_iv(bytes: &[u8]) -> Result<Self, Error> {
        use wireless_ieee80211::security::{Error as IvError, ExtendedIv};
        let iv = ExtendedIv::decode(bytes).map_err(|error| match error {
            IvError::Truncated => Error::Truncated,
            IvError::MissingExtendedIv | IvError::KeyIndex => Error::InvalidPacketNumber,
        })?;
        Ok(Self(iv.packet_number()))
    }

    /// Packet number as an unsigned host integer.
    #[must_use = "retain authenticated packet-number metadata"]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// A key generation is scoped to the current peer/link and changes
/// whenever the key is replaced. Consecutive PN is required for
/// CCMP/GCMP; TKIP also requires a deferred whole-MSDU Michael MIC.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Protection {
    /// Frame was admitted without cryptographic protection.
    Open,
    /// Fragment authenticated using the current key; no consecutive-PN requirement.
    Authenticated {
        /// Key incarnation proven by individual fragment authentication.
        key: NonZeroU64,
    },
    /// Authenticated CCMP or GCMP fragment requiring consecutive packet numbers.
    Consecutive {
        /// Key incarnation shared by the entire sequence.
        key: NonZeroU64,
        /// Authenticated 48-bit packet number for this fragment.
        pn: PacketNumber,
    },
    /// Individually admitted TKIP fragment awaiting the whole-MSDU MIC.
    DeferredMic {
        /// Key incarnation supplying the eventual Michael verification key.
        key: NonZeroU64,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Security {
    Open,
    Authenticated(NonZeroU64),
    Consecutive { key: NonZeroU64, base: u64 },
    DeferredMic(NonZeroU64),
}

/// Remaining integrity requirement after collecting the entire sequence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Integrity {
    /// No cryptographic authentication was required by the accepted policy.
    Open,
    /// Each constituent fragment was already individually authenticated.
    PerFragment,
    /// A deferred Michael MIC must verify over the complete MSDU.
    WholeMsduMicRequired,
}

impl Security {
    const fn integrity(self) -> Integrity {
        match self {
            Self::Open => Integrity::Open,
            Self::Authenticated(_) | Self::Consecutive { .. } => Integrity::PerFragment,
            Self::DeferredMic(_) => Integrity::WholeMsduMicRequired,
        }
    }

    const fn key_matches(self, other: Self) -> bool {
        match (self, other) {
            (Self::Open, Self::Open) => true,
            (Self::Authenticated(a), Self::Authenticated(b))
            | (Self::DeferredMic(a), Self::DeferredMic(b)) => a.get() == b.get(),
            (Self::Consecutive { key: a, .. }, Self::Consecutive { key: b, .. }) => {
                a.get() == b.get()
            }
            _ => false,
        }
    }
}

/// Identifies a peer incarnation, not a reusable hardware peer ID.
/// A separate link is required for fragmented traffic even in an MLD.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Domain {
    /// Non-reusable station incarnation in the MAC security domain.
    pub peer: NonZeroU64,
    /// Link identity within that station's fragment domain.
    pub link: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Signature {
    domain: Domain,
    sequence: Sequence,
    addresses: Addresses,
    tid: Option<Tid>,
    // Only immutable header shape/class fields participate in matching.
    // Retry, power management, More Data and More Fragments may vary.
    shape: u16,
    security: Security,
    raw_layout: Option<raw::Layout>,
}

impl Signature {
    fn check(self, incoming: Self) -> Result<(), Error> {
        if self.domain != incoming.domain || self.tid != incoming.tid {
            return Err(Error::WrongDomain);
        }
        if self.sequence != incoming.sequence {
            return Err(Error::DifferentSequence);
        }
        if self.addresses != incoming.addresses || self.shape != incoming.shape {
            return Err(Error::HeaderMismatch);
        }
        if self.raw_layout != incoming.raw_layout || !self.security.key_matches(incoming.security) {
            return Err(Error::KeyMismatch);
        }
        if self.security != incoming.security {
            return Err(Error::ReplayMismatch);
        }
        Ok(())
    }
}

/// Fragment admission, reassembly or owner-storage failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Required MAC header or crypto metadata is truncated.
    Truncated,
    /// Frame is not a legal member of a fragmented sequence.
    NotFragment,
    /// Frame class cannot carry fragmented data or management payload.
    InvalidFrame,
    /// Fragment receiver is multicast.
    Multicast,
    /// An A-MSDU cannot be admitted as a fragment.
    Aggregate,
    /// Frame protection flag conflicts with authenticated security metadata.
    ProtectionMismatch,
    /// Packet number is outside the valid sequence range.
    InvalidPacketNumber,
    /// Fragment belongs to a different peer, link or traffic domain.
    WrongDomain,
    /// Fragment has a different MPDU sequence number.
    DifferentSequence,
    /// Immutable MAC header shape or address roles disagree.
    HeaderMismatch,
    /// Fragment uses a different key incarnation, protection class or raw cipher layout.
    KeyMismatch,
    /// Packet numbers do not have the same consecutive-sequence base.
    ReplayMismatch,
    /// This fragment number already has an owner.
    Duplicate,
    /// The terminal fragment marker conflicts with previously retained fragments.
    ConflictingLast,
    /// Combined normalized payload exceeds the configured bound.
    PayloadLimit,
    /// Fragment set has expired and must be drained before reuse.
    Expired,
    /// Fragment sequence is already complete.
    Complete,
    /// Caller storage does not have the required fragment-slot geometry.
    InvalidStorage,
    /// Caller storage or output already retains packet owners.
    OccupiedStorage,
    /// Output cannot hold all retained fragment owners.
    OutputTooSmall,
}

/// Metadata derived from a checked, normalized frame. The body length
/// excludes per-fragment IV/ICV/MIC and FCS bytes. A deferred whole-MSDU
/// MIC is retained until the final integrity check.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Fragment {
    signature: Signature,
    number: u8,
    more: bool,
    header_bytes: usize,
    payload_bytes: usize,
}

impl Fragment {
    /// # Errors
    /// Requires an individually admitted fragment of a data/management
    /// frame, valid address/sequence fields, no A-MSDU and consistent
    /// protection metadata. A terminal fragment zero is not fragmented.
    pub fn parse(domain: Domain, frame: Frame<'_>, protection: Protection) -> Result<Self, Error> {
        Self::parse_plaintext(domain, frame, protection, frame.body().len())
    }

    /// Validate a normalized header and an independently checked plaintext extent.
    ///
    /// # Errors
    /// Invalid fragment shape, domain or protection.
    pub fn parse_plaintext(
        domain: Domain,
        frame: Frame<'_>,
        protection: Protection,
        payload_bytes: usize,
    ) -> Result<Self, Error> {
        let control = frame.control();
        if !matches!(
            control.frame_type(),
            FrameType::Data | FrameType::Management
        ) || (control.frame_type() == FrameType::Data && control.subtype() & 4 != 0)
        {
            return Err(Error::InvalidFrame);
        }
        let addresses = frame.addresses().ok_or(Error::Truncated)?;
        if addresses.receiver[0] & 1 != 0 {
            return Err(Error::Multicast);
        }
        if frame
            .qos_control()
            .is_some_and(wireless_ieee80211::qos::QosControl::amsdu_present)
        {
            return Err(Error::Aggregate);
        }
        let sequence = frame.sequence_control().ok_or(Error::Truncated)?;
        let number = sequence.fragment();
        let more = control.more_fragments();
        if (number == 0 && !more) || (number == 15 && more) {
            return Err(Error::NotFragment);
        }
        if control.protected() == matches!(protection, Protection::Open) {
            return Err(Error::ProtectionMismatch);
        }
        let security = match protection {
            Protection::Open => Security::Open,
            Protection::Authenticated { key } => Security::Authenticated(key),
            Protection::DeferredMic { key } => Security::DeferredMic(key),
            Protection::Consecutive { key, pn } => Security::Consecutive {
                key,
                base: pn
                    .get()
                    .checked_sub(u64::from(number))
                    .ok_or(Error::InvalidPacketNumber)?,
            },
        };
        Ok(Self {
            signature: Signature {
                domain,
                sequence: sequence.sequence(),
                addresses,
                tid: frame.tid(),
                shape: u16::from_le_bytes(control.to_wire()) & 0xc3ff,
                security,
                raw_layout: None,
            },
            number,
            more,
            header_bytes: frame.header().len(),
            payload_bytes,
        })
    }

    /// MPDU sequence shared by all fragments of this MSDU.
    #[must_use = "retain the original sequence for reassembly"]
    pub const fn sequence(self) -> Sequence {
        self.signature.sequence
    }

    /// Four-bit fragment ordinal within the sequence.
    #[must_use = "retain the fragment number and ordering"]
    pub const fn number(self) -> u8 {
        self.number
    }

    /// Whether a subsequent fragment is required.
    #[must_use = "validate the terminal marker before reassembly"]
    pub const fn more(self) -> bool {
        self.more
    }

    /// Check the immutable sequence, peer, header and protection identity.
    ///
    /// # Errors
    /// A fragment from another sequence, key or receive domain cannot join.
    pub fn check_sequence(self, other: Self) -> Result<(), Error> {
        self.signature.check(other.signature)
    }

    /// Validated original MAC header length in bytes.
    #[must_use = "retain the checked normalized header length"]
    pub const fn header_bytes(self) -> usize {
        self.header_bytes
    }

    /// Normalized payload length excluding per-fragment crypto overhead.
    #[must_use = "retain the exact normalized payload length"]
    pub const fn payload_bytes(self) -> usize {
        self.payload_bytes
    }
}

/// Fragment metadata paired with its exclusive backing packet owner.
#[derive(Debug)]
pub struct Stored<T> {
    /// Checked metadata retained at original admission.
    pub fragment: Fragment,
    /// Packet owner consumed by this fragment slot.
    pub owner: T,
}

/// Failed fragment insertion returning the original owner untouched.
#[derive(Debug)]
pub struct Rejected<T> {
    /// Reason the proposed fragment was not accepted.
    pub reason: Error,
    /// Original fragment and packet owner returned for reclamation.
    pub fragment: Stored<T>,
}

/// State of the sequence after successful fragment admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Progress {
    /// At least one fragment or the terminal marker is missing.
    Pending,
    /// Every fragment through the terminal marker is present.
    Complete,
}

/// Metadata for an explicitly drained sequence and its returned owners.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Drained {
    /// True only when the complete fragment sequence was retained.
    pub complete: bool,
    /// Number of returned fragment owners.
    pub count: usize,
    /// Total normalized payload bytes before final integrity processing.
    pub payload_bytes: usize,
    /// Remaining integrity requirement for the drained sequence.
    pub integrity: Integrity,
}

/// One active fragment sequence. Allocate the sixteen owner slots only
/// for active fragmentation; do not embed them in every idle station TID.
#[derive(Debug)]
pub struct OwnedSet<T, S> {
    slots: S,
    owner: core::marker::PhantomData<T>,
    signature: Option<Signature>,
    bitmap: u16,
    last: Option<u8>,
    payload_bytes: usize,
    max_payload: usize,
    timeout: NonZeroU64,
    deadline: u64,
}

/// Borrowed specialization of the shared fragment collector.
pub type Set<'a, T> = OwnedSet<T, &'a mut [Option<Stored<T>>]>;

impl<T, S: AsRef<[Option<Stored<T>>]> + AsMut<[Option<Stored<T>>]>> OwnedSet<T, S> {
    /// # Errors
    /// Requires exactly sixteen vacant slots and a positive payload bound.
    pub fn new(slots: S, max_payload: usize, timeout: NonZeroU64) -> Result<Self, Error> {
        if slots.as_ref().len() != FRAGMENTS || max_payload == 0 {
            return Err(Error::InvalidStorage);
        }
        if slots.as_ref().iter().any(Option::is_some) {
            return Err(Error::OccupiedStorage);
        }
        Ok(Self {
            slots,
            owner: core::marker::PhantomData,
            signature: None,
            bitmap: 0,
            last: None,
            payload_bytes: 0,
            max_payload,
            timeout,
            deadline: 0,
        })
    }

    /// Iterate retained fragments in their original sequence order.
    pub fn fragments(&self) -> impl Iterator<Item = &Stored<T>> {
        self.slots.as_ref().iter().flatten()
    }

    /// Borrow the fragment-zero owner, when present.
    #[must_use = "access the original first fragment after admission"]
    pub fn first(&self) -> Option<&Stored<T>> {
        self.slots.as_ref().first().and_then(Option::as_ref)
    }

    /// Count of retained packet owners, including incomplete sequences.
    #[must_use = "reserve explicit output slots for all retained packet owners"]
    pub const fn count(&self) -> usize {
        self.bitmap.count_ones() as usize
    }

    /// Expiration time in the caller's monotonic clock domain, or none when empty.
    #[must_use = "schedule expiration only for a live fragment sequence"]
    pub const fn deadline(&self) -> Option<u64> {
        if self.bitmap == 0 {
            None
        } else {
            Some(self.deadline)
        }
    }

    /// Whether a nonempty sequence has reached its expiration time.
    #[must_use = "do not splice a new packet into an expired fragment sequence"]
    pub const fn expired(&self, now: u64) -> bool {
        self.bitmap != 0 && now >= self.deadline
    }

    /// Whether all fragments from zero through the terminal ordinal are present.
    #[must_use = "release payload only after every fragment is present"]
    pub const fn complete(&self) -> bool {
        if let Some(last) = self.last {
            self.bitmap == u16::MAX >> (15 - last)
        } else {
            false
        }
    }

    fn preflight(&self, now: u64, fragment: Fragment) -> Result<usize, Error> {
        if self.complete() {
            return Err(Error::Complete);
        }
        if self.expired(now) {
            return Err(Error::Expired);
        }
        if let Some(signature) = self.signature {
            signature.check(fragment.signature)?;
        }
        let bit = 1u16 << fragment.number;
        if self.bitmap & bit != 0 {
            return Err(Error::Duplicate);
        }
        if let Some(last) = self.last
            && (fragment.number > last
                || (!fragment.more && fragment.number != last)
                || (fragment.more && fragment.number == last))
        {
            return Err(Error::ConflictingLast);
        }
        if !fragment.more && self.bitmap & !(u16::MAX >> (15 - fragment.number)) != 0 {
            return Err(Error::ConflictingLast);
        }
        self.payload_bytes
            .checked_add(fragment.payload_bytes)
            .filter(|length| *length <= self.max_payload)
            .ok_or(Error::PayloadLimit)
    }

    /// Insert an authenticated fragment in any order. A valid new fragment
    /// refreshes the deadline; duplicate/invalid input does not. Reject a
    /// competing sequence without dropping the previous owners; the caller
    /// explicitly drains it according to the peer's receive policy.
    ///
    /// # Errors
    /// Returns the original input owner on every rejection.
    pub fn push(&mut self, now: u64, input: Stored<T>) -> Result<Progress, Rejected<T>> {
        let fragment = input.fragment;
        let length = match self.preflight(now, fragment) {
            Ok(length) => length,
            Err(reason) => {
                return Err(Rejected {
                    reason,
                    fragment: input,
                });
            }
        };
        if self.signature.is_none() {
            self.signature = Some(fragment.signature);
        }
        self.payload_bytes = length;
        self.bitmap |= 1u16 << fragment.number;
        if !fragment.more {
            self.last = Some(fragment.number);
        }
        self.slots.as_mut()[usize::from(fragment.number)] = Some(input);
        self.deadline = now.saturating_add(self.timeout.get());
        Ok(if self.complete() {
            Progress::Complete
        } else {
            Progress::Pending
        })
    }

    /// Consume the collector and return all retained storage. The caller
    /// must release incomplete owners, never deliver them as a complete MSDU.
    #[must_use = "return the original fragment storage to its owner"]
    pub fn into_storage(self) -> S {
        self.slots
    }

    /// Transfer all retained owners in ascending fragment order. This is
    /// also the explicit timeout, peer teardown and replacement path:
    /// incomplete outputs must be recycled, never delivered. Complete
    /// outputs with a deferred MIC must pass whole-MSDU authentication.
    ///
    /// # Errors
    /// Requires sufficiently large vacant output. Failure leaves state
    /// and ownership unchanged.
    pub fn drain(&mut self, output: &mut [Option<Stored<T>>]) -> Result<Drained, Error> {
        let count = self.count();
        let output = output.get_mut(..count).ok_or(Error::OutputTooSmall)?;
        if output.iter().any(Option::is_some) {
            return Err(Error::OccupiedStorage);
        }
        let result = Drained {
            complete: self.complete(),
            count,
            payload_bytes: self.payload_bytes,
            integrity: self
                .signature
                .map_or(Integrity::Open, |signature| signature.security.integrity()),
        };
        for (dst, src) in output
            .iter_mut()
            .zip(self.slots.as_mut().iter_mut().filter(|slot| slot.is_some()))
        {
            *dst = src.take();
        }
        self.signature = None;
        self.bitmap = 0;
        self.last = None;
        self.payload_bytes = 0;
        self.deadline = 0;
        Ok(result)
    }
}
