// SPDX-License-Identifier: GPL-2.0-only
//! Bind deferred data MPDUs to live station, link and key incarnations.
//!
//! Capture before reorder, then admit exactly one complete MPDU after
//! reorder. DMA and firmware event ordering remain the adapter's contract.
//! Hardware-split MSDUs share one replay commit. The scratch output is
//! unpublished until every part has been checked and the key floor committed.

use crate::{
    peer::{self, Registry, Resolved, StationId},
    rx_compact::{self, Metadata, Mpdu},
    rx_decap::{self, Admission, Received},
    rx_route::{Event, Origin},
    rx_wire::{Exception, MetadataVersion, PeerMetadata, PushReason},
};
use wireless_ieee80211::{
    frame::{Frame, FrameType},
    qos::Tid,
    scatter::Span,
    sequence::Sequence,
};
use wireless_mac80211::{
    rx_data::Role,
    rx_fragments::{PacketNumber, raw::Cipher},
    rx_security::{self, Algorithm, KeyEpoch, Keys, MichaelFailure, Proof, Scope, Traffic},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Peer(peer::Error),
    Key(rx_security::Error),
    Normalize(rx_decap::Error),
    InvalidHeader,
    InvalidProtection,
    WrongScope,
    MissingKey,
    ChangedBinding,
    InvalidBoundary,
    InvalidRoute,
    ExceptionPolicy,
    InvalidStorage,
    MissingMic,
    MichaelMismatch,
    MichaelFailure(MichaelFailure),
    Unencrypted,
}

impl From<peer::Error> for Error {
    fn from(error: peer::Error) -> Self {
        Self::Peer(error)
    }
}
impl From<rx_security::Error> for Error {
    fn from(error: rx_security::Error) -> Self {
        Self::Key(error)
    }
}
impl From<rx_decap::Error> for Error {
    fn from(error: rx_decap::Error) -> Self {
        Self::Normalize(error)
    }
}

/// Clear data policy belongs to the negotiated association, not the RX
/// descriptor. An encrypted association may still admit clear EAPOL.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Cleartext {
    Allowed,
    ControlPortOnly,
    Rejected,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub role: Role,
    pub local: [u8; 6],
    pub four_address: bool,
    pub direct_link_peer: bool,
    pub authorized: bool,
    pub cleartext: Cleartext,
}

/// The caller supplies the live shared pairwise and per-link group tables.
#[derive(Debug)]
pub struct KeyTables<'a, K> {
    pub pairwise: Option<&'a mut Keys<K>>,
    pub group: Option<&'a mut Keys<K>>,
}

impl<K> KeyTables<'_, K> {
    fn get(&self, scope: Scope) -> Result<&Keys<K>, Error> {
        let table = match scope {
            Scope::Pairwise { .. } => self.pairwise.as_deref(),
            Scope::Group { .. } => self.group.as_deref(),
        }
        .ok_or(Error::MissingKey)?;
        if table.scope() != scope {
            return Err(Error::WrongScope);
        }
        Ok(table)
    }

    fn get_mut(&mut self, scope: Scope) -> Result<&mut Keys<K>, Error> {
        let table = match scope {
            Scope::Pairwise { .. } => self.pairwise.as_deref_mut(),
            Scope::Group { .. } => self.group.as_deref_mut(),
        }
        .ok_or(Error::MissingKey)?;
        if table.scope() != scope {
            return Err(Error::WrongScope);
        }
        Ok(table)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Security {
    Open,
    Protected { key: KeyEpoch, number: PacketNumber },
}

/// Routing evidence from the synchronized assembler's ring completions.
/// Compact metadata alone does not provide the normal REO routing identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Route {
    origin: Origin,
    exception: Option<Exception>,
    peer: PeerMetadata,
    tid: Option<u8>,
    boundaries: Option<(bool, bool)>,
}

impl Route {
    /// Read first MPDU and terminal MSDU ring metadata from a complete packet.
    ///
    /// # Errors
    /// Requires a resolved origin and normal REO routing or a supported
    /// WBM exception. Exception buffers must not span RXDMA continuations.
    pub fn from_packet<T, S: crate::rx_msdu::Storage<T>>(
        packet: &crate::rx_msdu::Chain<T, S>,
        version: MetadataVersion,
    ) -> Result<Self, Error> {
        if packet.reinjected() {
            return Err(Error::InvalidRoute);
        }
        Self::from_events(
            packet.origin(),
            packet.first_event(),
            packet.last_event(),
            version,
        )
    }

    /// # Errors
    /// Rejects inconsistent origins, ring types, continuation and error routing.
    pub fn from_events(
        origin: Origin,
        first: Event,
        last: Event,
        version: MetadataVersion,
    ) -> Result<Self, Error> {
        let hardware = origin.link.ok_or(Error::InvalidRoute)?;
        let exception = match (first, last) {
            (Event::Reo(a), Event::Reo(b))
                if a.source_link() == hardware
                    && b.source_link() == hardware
                    && a.reason() == PushReason::Routing
                    && b.reason() == PushReason::Routing =>
            {
                None
            }
            (Event::Wbm(a), Event::Wbm(b)) if a == b && !first.msdu().continuation() => {
                Some(a.exception().ok_or(Error::InvalidRoute)?)
            }
            _ => return Err(Error::InvalidRoute),
        };
        if first.msdu().drop_requested()
            || last.msdu().drop_requested()
            || last.msdu().continuation()
        {
            return Err(Error::InvalidRoute);
        }
        Ok(Self {
            origin,
            exception,
            peer: version.decode(first.mpdu().metadata()),
            tid: first.mpdu().tid(),
            boundaries: (!first.msdu().continuation())
                .then_some((first.msdu().first(), last.msdu().last())),
        })
    }

    /// Missing-queue traffic needs native MAC reorder; MIC exceptions
    /// have a notification-only path, not a deliverable data MPDU.
    #[must_use = "dispatch the exact receive exception before delivery"]
    pub const fn exception(self) -> Option<Exception> {
        self.exception
    }
}

/// A station-wide unicast `QoS` sequence domain.
///
/// MLO links share the negotiated TID agreement; group-addressed and non-`QoS` frames do not.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlockAckDomain {
    pub station: StationId,
    pub tid: Tid,
}

fn block_ack_domain(
    peer: Resolved,
    receiver: [u8; 6],
    traffic: Traffic,
    exception: Option<Exception>,
) -> Option<BlockAckDomain> {
    let Traffic::Qos(tid) = traffic else {
        return None;
    };
    (receiver[0] & 1 == 0
        && !matches!(
            exception,
            Some(Exception::Michael | Exception::UnauthorizedWds)
        ))
    .then_some(BlockAckDomain {
        station: peer.station,
        tid,
    })
}

/// Validated lookup information for the adapter's station/key inventory.
///
/// This is not a replay ticket or admission. Capture revalidates the
/// route and the selected current key epoch before buffering the owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Lookup {
    peer: Resolved,
    receiver: [u8; 6],
    cipher: Cipher,
    traffic: Traffic,
    exception: Option<Exception>,
}

impl Lookup {
    #[must_use = "select the exact live station and link owner"]
    pub const fn peer(self) -> Resolved {
        self.peer
    }

    #[must_use = "select the original pairwise or per-link group table"]
    pub fn key_scope(self) -> Option<Scope> {
        (self.cipher != Cipher::Open).then_some(scope(self.peer, self.receiver))
    }

    #[must_use = "select the negotiated unicast `QoS` reorder agreement"]
    pub fn block_ack_domain(self) -> Option<BlockAckDomain> {
        block_ack_domain(self.peer, self.receiver, self.traffic, self.exception)
    }
}

/// Metadata and live identities captured while the packet is received.
/// The adapter retains this with the exact synchronized buffer owners.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Binding {
    peer: Resolved,
    security: Security,
    cipher: Cipher,
    traffic: Traffic,
    route: Route,
    mpdu: Mpdu,
}

impl Binding {
    #[must_use = "route deferred data to the resolved station and link"]
    pub const fn peer(&self) -> Resolved {
        self.peer
    }

    #[must_use = "select the negotiated station-wide reorder owner"]
    pub fn block_ack_domain(&self) -> Option<BlockAckDomain> {
        block_ack_domain(
            self.peer,
            self.mpdu.addresses[0],
            self.traffic,
            self.route.exception(),
        )
    }

    #[must_use = "enforce the negotiated A-MSDU receive capability"]
    pub const fn aggregate(&self) -> bool {
        let control = wireless_ieee80211::frame::FrameControl::from_wire(
            self.mpdu.frame_control.to_le_bytes(),
        );
        control.qos_data()
            && wireless_ieee80211::qos::QosControl::from_wire(self.mpdu.qos_control.to_le_bytes())
                .amsdu_present()
    }

    #[must_use = "retain the original authenticated sequence number"]
    pub const fn sequence(&self) -> Sequence {
        Sequence::new(self.mpdu.sequence())
    }

    #[must_use = "retain the captured key incarnation across queueing"]
    pub const fn key_epoch(&self) -> Option<KeyEpoch> {
        match self.security {
            Security::Open => None,
            Security::Protected { key, .. } => Some(key),
        }
    }

    /// Check that a deferred owner still belongs to the same live peer
    /// and key before it can modify a software reorder window.
    ///
    /// # Errors
    /// Rejects retired/recreated links, changed firmware mappings and
    /// stale key incarnations. Final replay is still checked at delivery.
    pub fn check_current<K>(
        &self,
        registry: &Registry<'_>,
        tables: &KeyTables<'_, K>,
    ) -> Result<(), Error> {
        if registry.live_link(self.peer.link)? != self.peer {
            return Err(Error::ChangedBinding);
        }
        if let Some(key) = self.key_epoch() {
            tables.get(key.identity().scope)?.check_epoch(key)?;
        }
        Ok(())
    }

    #[must_use = "retain the exception semantics with deferred packets"]
    pub const fn exception(&self) -> Option<Exception> {
        self.route.exception()
    }
}

const fn scope(peer: Resolved, receiver: [u8; 6]) -> Scope {
    if receiver[0] & 1 == 0 {
        Scope::Pairwise {
            peer: peer.station.generation(),
        }
    } else {
        Scope::Group {
            peer: peer.station.generation(),
            link: peer.link.generation(),
        }
    }
}

fn protected<K>(
    metadata: Metadata,
    peer: Resolved,
    receiver: [u8; 6],
    cipher: Cipher,
    exception: Option<Exception>,
    tables: &KeyTables<'_, K>,
) -> Result<Security, Error> {
    let algorithm = Algorithm::from_wire_layout(cipher).ok_or(Error::InvalidProtection)?;
    if metadata.mpdu.validity() & (1 << 9) == 0
        || (!metadata.msdu.decrypted() && exception != Some(Exception::Michael))
    {
        return Err(Error::InvalidProtection);
    }
    let table = tables.get(scope(peer, receiver))?;
    let index = metadata.mpdu.info5().to_le_bytes()[0];
    let key = table.epoch(index).ok_or(Error::MissingKey)?;
    if algorithm != key.algorithm() {
        return Err(Error::InvalidProtection);
    }
    let [pn0, pn1, pn2, pn3, pn4, pn5, ..] = metadata.mpdu.packet_number;
    let number = PacketNumber::new(u64::from_le_bytes([pn0, pn1, pn2, pn3, pn4, pn5, 0, 0]))
        .ok_or(Error::InvalidProtection)?;
    Ok(Security::Protected { key, number })
}

/// Resolve the exact station, link, key scope and reorder domain before
/// the adapter selects its live key tables.
///
/// Validate actual captured header roles instead of assuming multicast from an Ethernet DA flag.
///
/// # Errors
/// Rejects invalid peer/header metadata, route, or unsupported protection.
pub fn lookup(registry: &Registry<'_>, route: Route, metadata: Metadata) -> Result<Lookup, Error> {
    // The original Wi-Fi 7 receive path uses the compact software peer
    // ID for MCBC destinations. Normal unicast uses negotiated ring metadata.
    let peer = if metadata.msdu.multicast() || route.exception.is_some() {
        registry.resolve(route.origin, metadata.mpdu.peer_id)?
    } else {
        registry.resolve_metadata(route.origin, route.peer)?
    };
    let (bytes, length) = rx_decap::captured_header(metadata)?;
    let frame = Frame::parse(&bytes[..length]).map_err(|_| Error::InvalidHeader)?;
    let addresses = frame.addresses().ok_or(Error::InvalidHeader)?;
    if frame.control().frame_type() != FrameType::Data
        || frame.control().subtype() & 4 != 0
        || addresses.transmitter != peer.spec.address
    {
        return Err(Error::InvalidHeader);
    }
    let sequence = frame.sequence_control().ok_or(Error::InvalidHeader)?;
    if sequence.sequence().get() != metadata.mpdu.sequence()
        || sequence.fragment() != 0
        || frame.control().more_fragments()
    {
        return Err(Error::InvalidHeader);
    }
    let traffic = Traffic::from_frame(frame).ok_or(Error::InvalidHeader)?;
    if route
        .tid
        .is_some_and(|tid| frame.tid().is_none_or(|value| value.get() != tid))
        || route
            .boundaries
            .is_some_and(|bounds| bounds != (metadata.msdu.first(), metadata.msdu.last()))
    {
        return Err(Error::InvalidRoute);
    }
    let cipher = rx_compact::cipher(metadata.mpdu.encryption()).ok_or(Error::InvalidProtection)?;
    if frame.control().protected() != (cipher != Cipher::Open) {
        return Err(Error::InvalidProtection);
    }
    if route.exception == Some(Exception::Michael)
        && (!matches!(cipher, Cipher::Tkip | Cipher::TkipMichael)
            || metadata.msdu.error_bitmap() & 4 == 0
            || metadata.msdu.error_bitmap() & !6 != 0
            || metadata.msdu.status() & ((1 << 30) | (1 << 23) | (1 << 15)) != 0
            || !metadata.msdu.first()
            || !metadata.msdu.last()
            || frame.control().subtype() & 4 != 0
            || frame
                .qos_control()
                .is_some_and(wireless_ieee80211::qos::QosControl::amsdu_present))
    {
        return Err(Error::ExceptionPolicy);
    }
    Ok(Lookup {
        peer,
        receiver: addresses.receiver,
        cipher,
        traffic,
        exception: route.exception,
    })
}

/// Capture live identities before buffering or reordering the packet.
///
/// # Errors
/// Rejects invalid peer/header metadata, wrong key scope, and invalid
/// hardware crypto evidence.
pub fn capture<K>(
    registry: &Registry<'_>,
    route: Route,
    metadata: Metadata,
    tables: &KeyTables<'_, K>,
) -> Result<Binding, Error> {
    let lookup = lookup(registry, route, metadata)?;
    let Lookup {
        peer,
        receiver,
        cipher,
        traffic,
        exception,
    } = lookup;
    let security = if cipher == Cipher::Open {
        Security::Open
    } else {
        protected(metadata, peer, receiver, cipher, exception, tables)?
    };
    Ok(Binding {
        peer,
        security,
        cipher,
        traffic,
        route,
        mpdu: metadata.mpdu,
    })
}

#[derive(Clone, Copy, Debug)]
pub struct Part<'a> {
    pub binding: Binding,
    pub metadata: Metadata,
    pub bytes: Span<'a>,
}

/// The hardware MIC result is meaningful only if the negotiated firmware
/// profile actually verified the entire TKIP MSDU. Otherwise the adapter
/// verifies the retained MIC using the current key material.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MichaelStatus {
    Verified,
    Mismatch,
    Unavailable,
}

pub trait MichaelVerifier<K> {
    /// For an RXDMA Michael exception, only return Mismatch when the
    /// negotiated hardware profile proves a complete TKIP MIC failure,
    /// not merely decryption failure or an unqualified descriptor flag.
    fn verify_stripped(&mut self, part: &Part<'_>, key: &K) -> MichaelStatus;
}

/// Verify a retained raw TKIP Michael MIC across arbitrary DMA fragments.
/// Hardware-stripped MICs require separately qualified firmware evidence.
///
/// # Errors
/// Requires a TKIP layout with retained MIC, valid extent and matching MIC.
pub fn verify_retained_michael(part: &Part<'_>, key: &[u8]) -> Result<(), Error> {
    if part.binding.cipher != Cipher::TkipMichael
        || part.metadata.msdu.decap() != 0
        || key.len() != 32
    {
        return Err(Error::MissingMic);
    }
    let (header, length) = rx_decap::raw_header(part.bytes)?;
    let frame = Frame::parse(&header[..length]).map_err(|_| Error::InvalidHeader)?;
    let start = length + Cipher::TkipMichael.iv();
    let mic_offset = part
        .bytes
        .len()
        .checked_sub(Cipher::TkipMichael.trailer() + 8)
        .ok_or(Error::MissingMic)?;
    let payload_length = mic_offset.checked_sub(start).ok_or(Error::MissingMic)?;
    let payload = part
        .bytes
        .range(start, payload_length)
        .map_err(|_| Error::MissingMic)?;
    let mic = part
        .bytes
        .read::<8>(mic_offset)
        .map_err(|_| Error::MissingMic)?;
    let expected = wireless_mac80211::rx_fragments::raw::michael_mic(
        key[24..32].try_into().map_err(|_| Error::MissingMic)?,
        frame,
        payload,
    )
    .map_err(|_| Error::MissingMic)?;
    if expected
        .iter()
        .zip(mic)
        .fold(0, |difference, (a, b)| difference | (a ^ b))
        != 0
    {
        return Err(Error::MichaelMismatch);
    }
    Ok(())
}

fn same_mpdu(first: &Binding, other: &Binding) -> bool {
    let control =
        wireless_ieee80211::frame::FrameControl::from_wire(first.mpdu.frame_control.to_le_bytes());
    first.peer == other.peer
        && first.route.origin == other.route.origin
        && first.route.exception == other.route.exception
        && first.security == other.security
        && first.cipher == other.cipher
        && first.traffic == other.traffic
        && first.mpdu.ppdu_id == other.mpdu.ppdu_id
        && first.mpdu.frame_control == other.mpdu.frame_control
        && first.mpdu.sequence_control == other.mpdu.sequence_control
        && (!control.qos_data() || first.mpdu.qos_control == other.mpdu.qos_control)
        && first.mpdu.addresses[..3] == other.mpdu.addresses[..3]
        && (!control.four_address() || first.mpdu.addresses[3] == other.mpdu.addresses[3])
}

/// Explicit per-receive-domain storage limits for hardware-split MPDUs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AssemblyLimits {
    pub parts: core::num::NonZeroU16,
    pub bytes: core::num::NonZeroU32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AssemblyError {
    Boundary,
    Binding,
    Length,
    Limit,
    Complete,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AssemblyProgress {
    Pending,
    Ready,
}

/// Validate each hardware-split MSDU before retaining its owner.
/// Replay is committed only later, by admission of the complete MPDU.
#[derive(Debug)]
pub struct Assembly {
    limits: AssemblyLimits,
    first: Option<Binding>,
    parts: u16,
    bytes: u32,
    ready: bool,
}

impl Assembly {
    #[must_use = "retain assembly state in the original receive domain"]
    pub const fn new(limits: AssemblyLimits) -> Self {
        Self {
            limits,
            first: None,
            parts: 0,
            bytes: 0,
            ready: false,
        }
    }

    #[must_use = "account retained owners when discarding an incomplete MPDU"]
    pub const fn parts(&self) -> u16 {
        self.parts
    }

    /// Clear only when the adapter has released or transferred its owners.
    pub const fn clear(&mut self) {
        self.first = None;
        self.parts = 0;
        self.bytes = 0;
        self.ready = false;
    }

    /// Validate boundary, identity and storage bounds transactionally.
    ///
    /// # Errors
    /// A rejected part leaves the original assembly unchanged; callers
    /// may discard the entire incomplete MPDU before resynchronizing.
    pub fn push(
        &mut self,
        binding: &Binding,
        metadata: Metadata,
        length: u16,
    ) -> Result<AssemblyProgress, AssemblyError> {
        if self.ready {
            return Err(AssemblyError::Complete);
        }
        if length == 0 || length != metadata.msdu.end(false).length {
            return Err(AssemblyError::Length);
        }
        let first = metadata.msdu.first();
        let last = metadata.msdu.last();
        if first != self.first.is_none() || ((!first || !last) && metadata.msdu.decap() == 0) {
            return Err(AssemblyError::Boundary);
        }
        if binding.mpdu != metadata.mpdu
            || binding
                .route
                .boundaries
                .is_some_and(|bounds| bounds != (first, last))
            || self
                .first
                .as_ref()
                .is_some_and(|head| !same_mpdu(head, binding))
        {
            return Err(AssemblyError::Binding);
        }
        let parts = self
            .parts
            .checked_add(1)
            .filter(|parts| *parts <= self.limits.parts.get())
            .ok_or(AssemblyError::Limit)?;
        let bytes = self
            .bytes
            .checked_add(u32::from(length))
            .filter(|bytes| *bytes <= self.limits.bytes.get())
            .ok_or(AssemblyError::Limit)?;
        if self.first.is_none() {
            self.first = Some(*binding);
        }
        self.parts = parts;
        self.bytes = bytes;
        self.ready = last;
        Ok(if last {
            AssemblyProgress::Ready
        } else {
            AssemblyProgress::Pending
        })
    }
}

fn verify_raw(part: &Part<'_>) -> Result<(), Error> {
    if part.metadata.msdu.decap() != 0 {
        return Ok(());
    }
    let (bytes, length) = rx_decap::raw_header(part.bytes)?;
    let frame = Frame::parse(&bytes[..length]).map_err(|_| Error::InvalidHeader)?;
    let (captured, captured_len) = rx_decap::captured_header(part.metadata)?;
    let expected = Frame::parse(&captured[..captured_len]).map_err(|_| Error::InvalidHeader)?;
    if frame.control() != expected.control()
        || frame.addresses() != expected.addresses()
        || frame.sequence_control() != expected.sequence_control()
        || frame.qos_control() != expected.qos_control()
    {
        return Err(Error::InvalidHeader);
    }
    if let Security::Protected { key, number } = part.binding.security {
        let iv = part
            .bytes
            .read::<8>(length)
            .map_err(|_| Error::InvalidProtection)?;
        if key.algorithm().packet_number(&iv, key.identity().index)? != number {
            return Err(Error::InvalidProtection);
        }
    }
    Ok(())
}

fn normalize_part<'a>(part: &Part<'a>, policy: Policy) -> Result<Received<'a>, Error> {
    let binding = &part.binding;
    verify_raw(part)?;
    let authorized = if binding.cipher == Cipher::Open {
        match policy.cleartext {
            Cleartext::Allowed => policy.authorized,
            Cleartext::ControlPortOnly => false,
            Cleartext::Rejected => return Err(Error::Unencrypted),
        }
    } else {
        policy.authorized
    };
    let received = rx_decap::normalize_verified(
        part.metadata,
        part.bytes,
        Admission {
            peer_id: part.metadata.mpdu.peer_id,
            transmitter: binding.peer.spec.address,
            role: policy.role,
            local: policy.local,
            four_address: policy.four_address,
            direct_link_peer: policy.direct_link_peer,
            authorized,
            verified_cipher: binding.cipher,
        },
    )?;
    if binding.exception() == Some(Exception::UnauthorizedWds) && !received.single_eapol()? {
        return Err(Error::ExceptionPolicy);
    }
    Ok(received)
}

/// Successful replay evidence for the entire input MPDU.
#[derive(Debug)]
pub enum Admitted {
    Open,
    Protected(Proof),
}

/// Admission of a complete MPDU after software or hardware reorder.
///
/// # Errors
/// Rejects missing or inconsistent MSDU boundaries, stale queued bindings,
/// bad raw IVs, wrong keys and replay. No scratch entries survive failure.
/// Address-policy-rejected hardware aggregate subframes leave their output
/// slot vacant, just like rejected subframes in the software aggregate iterator.
pub fn admit<'a, K: AsRef<[u8]>>(
    registry: &Registry<'_>,
    parts: &[Part<'a>],
    tables: &mut KeyTables<'_, K>,
    policy: Policy,
    michael: &mut impl MichaelVerifier<K>,
    output: &mut [Option<Received<'a>>],
) -> Result<Admitted, Error> {
    if parts.is_empty() || output.len() != parts.len() || output.iter().any(Option::is_some) {
        return Err(Error::InvalidStorage);
    }
    let result = admit_inner(registry, parts, tables, policy, michael, output);
    if result.is_err() {
        output.fill(None);
    }
    result
}

fn admit_inner<'a, K: AsRef<[u8]>>(
    registry: &Registry<'_>,
    parts: &[Part<'a>],
    tables: &mut KeyTables<'_, K>,
    policy: Policy,
    michael: &mut impl MichaelVerifier<K>,
    output: &mut [Option<Received<'a>>],
) -> Result<Admitted, Error> {
    let first = &parts[0].binding;
    if first.exception() == Some(Exception::Michael)
        || (first.exception() == Some(Exception::UnauthorizedWds) && parts.len() != 1)
    {
        return Err(Error::ExceptionPolicy);
    }
    for (index, (part, destination)) in parts.iter().zip(output).enumerate() {
        if part.metadata.msdu.first() != (index == 0)
            || part.metadata.msdu.last() != (index + 1 == parts.len())
            || (parts.len() > 1 && part.metadata.msdu.decap() == 0)
        {
            return Err(Error::InvalidBoundary);
        }
        let current = capture(registry, part.binding.route, part.metadata, tables)?;
        if current != part.binding || !same_mpdu(first, &current) {
            return Err(Error::ChangedBinding);
        }
        let received = match normalize_part(part, policy) {
            Ok(received) => received,
            Err(Error::Normalize(rx_decap::Error::InvalidSubframeAddress)) => continue,
            Err(error) => return Err(error),
        };
        if parts.len() > 1 && !received.header.aggregate {
            return Err(Error::InvalidBoundary);
        }
        *destination = Some(received);
    }
    let Security::Protected { key, number } = first.security else {
        return Ok(Admitted::Open);
    };
    let table = tables.get_mut(key.identity().scope)?;
    table.check_epoch(key)?;
    let ticket = table.preflight(key.identity(), first.traffic, &[number])?;
    if key.algorithm() == Algorithm::Tkip {
        if parts.len() != 1 {
            return Err(Error::MissingMic);
        }
        let part = &parts[0];
        let material = table.material(key.identity())?;
        let status = if first.cipher == Cipher::TkipMichael && part.metadata.msdu.decap() == 0 {
            match verify_retained_michael(part, material.as_ref()) {
                Ok(()) => MichaelStatus::Verified,
                Err(Error::MichaelMismatch) => MichaelStatus::Mismatch,
                Err(error) => return Err(error),
            }
        } else {
            michael.verify_stripped(part, material)
        };
        match status {
            MichaelStatus::Verified => {}
            MichaelStatus::Unavailable => return Err(Error::MissingMic),
            MichaelStatus::Mismatch => {
                if matches!(policy.role, Role::AccessPoint | Role::ApVlan | Role::P2pGo)
                    && matches!(key.identity().scope, Scope::Group { .. })
                {
                    return Err(Error::InvalidProtection);
                }
                return Err(Error::MichaelFailure(
                    table.michael_failure(ticket, first.peer.spec.address)?,
                ));
            }
        }
    }
    Ok(Admitted::Protected(table.commit_authenticated(ticket)?))
}

/// Report a hardware-confirmed whole-MSDU TKIP MIC failure without
/// yielding a packet or advancing replay state. The original owner must
/// be consumed by the caller, including on rejection.
///
/// # Errors
/// Requires a live RXDMA exception, valid peer/key/header/extent, fresh
/// TSC and qualified firmware evidence of a true Michael mismatch.
pub fn report_hardware_michael<K>(
    registry: &Registry<'_>,
    part: &Part<'_>,
    tables: &KeyTables<'_, K>,
    policy: Policy,
    verifier: &mut impl MichaelVerifier<K>,
) -> Result<MichaelFailure, Error> {
    if part.binding.exception() != Some(Exception::Michael)
        || part.bytes.len() != usize::from(part.metadata.msdu.end(false).length)
    {
        return Err(Error::ExceptionPolicy);
    }
    let binding = capture(registry, part.binding.route, part.metadata, tables)?;
    if binding != part.binding {
        return Err(Error::ChangedBinding);
    }
    let Security::Protected { key, number } = binding.security else {
        return Err(Error::InvalidProtection);
    };
    let (header, length) = rx_decap::captured_header(part.metadata)?;
    let frame = Frame::parse(&header[..length]).map_err(|_| Error::InvalidHeader)?;
    let addresses = wireless_mac80211::rx_data::check_header(frame, policy.role, policy.local)
        .map_err(rx_decap::Error::from)?;
    if (frame.control().four_address() && !policy.four_address && policy.role != Role::Mesh)
        || (addresses.receiver[0] & 1 == 0 && addresses.receiver != policy.local)
        || (matches!(policy.role, Role::AccessPoint | Role::ApVlan | Role::P2pGo)
            && matches!(key.identity().scope, Scope::Group { .. }))
    {
        return Err(Error::InvalidProtection);
    }
    if frame.control().is_to_ds() != part.metadata.msdu.is_to_ds()
        || frame.control().is_from_ds() != part.metadata.msdu.is_from_ds()
    {
        return Err(Error::InvalidHeader);
    }
    verify_raw(part)?;
    let table = tables.get(key.identity().scope)?;
    table.check_epoch(key)?;
    let ticket = table.preflight(key.identity(), binding.traffic, &[number])?;
    if verifier.verify_stripped(part, table.material(key.identity())?) != MichaelStatus::Mismatch {
        return Err(Error::MissingMic);
    }
    Ok(table.michael_failure(ticket, binding.peer.spec.address)?)
}

/// Successful reinjected receive, including the original peer/key/queue
/// identity independently revalidated at terminal REO completion.
#[derive(Debug)]
pub struct Reinjected<'a> {
    pub route: crate::rx_fragment::ReinjectionRoute,
    pub received: Received<'a>,
    pub admitted: Admitted,
    backing: &'a [u8],
}

impl<'a> Reinjected<'a> {
    /// Original synchronized extent, including the discarded RX prefix.
    #[must_use = "locate in-place delivery within the original skb"]
    pub const fn backing(&self) -> &'a [u8] {
        self.backing
    }
}

/// Consume the authenticated fragment-range evidence on its exact returned
/// streaming DMA owner, then commit the full PN range after ordered REO.
///
/// # Errors
/// Rejects unrelated owners, stale key/queue epochs, invalid reconstructed
/// metadata and replay. A rejected packet cannot be re-admitted.
pub fn admit_reinjected<'a, K, T: crate::rx_fragment::ReplayOwner, Q>(
    registry: &Registry<'_>,
    keys: Option<&mut Keys<K>>,
    queue: &crate::reo::Queue<Q>,
    fragment: &'a mut crate::rx_msdu::Fragment<T>,
    policy: Policy,
    bytes: impl for<'b> Fn(&'b T) -> &'b [u8],
) -> Result<Reinjected<'a>, crate::rx_fragment::Error> {
    use crate::{rx_fragment::Error, rx_owner::Mapping};
    let Mapping::Reinjected(window) = fragment.buffer.mapping() else {
        return Err(Error::WrongOwner);
    };
    let Event::Reo(event) = fragment.buffer.event() else {
        return Err(Error::WrongOwner);
    };
    if event.reason() != PushReason::Routing
        || !event.msdu().first()
        || !event.msdu().last()
        || fragment.offset != rx_compact::DESCRIPTOR_BYTES_U16
        || fragment.length != window.frame_bytes()
    {
        return Err(Error::WrongOwner);
    }
    let evidence = fragment
        .buffer
        .owner_mut()
        .replay_slot()
        .and_then(crate::rx_fragment::ReplaySlot::take)
        .ok_or(Error::WrongOwner)?;
    let route = evidence.route();
    let data = bytes(fragment.buffer.owner());
    let metadata = Metadata::decode(data, data).map_err(Error::Compact)?;
    let start = usize::from(fragment.offset);
    let raw = data
        .get(start..start + usize::from(fragment.length))
        .ok_or(Error::InvalidExtent)?;
    let (received, admitted) = evidence.admit(
        registry,
        keys,
        queue,
        (fragment.buffer.origin(), metadata, event),
        raw,
        policy,
    )?;
    Ok(Reinjected {
        route,
        received,
        admitted,
        backing: data,
    })
}
