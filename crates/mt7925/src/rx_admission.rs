// SPDX-License-Identifier: GPL-2.0-only
//! Bind normalized MT7925 RX packets to live station, link and key owners.
//!
//! The descriptor's reusable WCID is not a peer identity. Capture the
//! original host incarnation and key epoch before buffering, assemble
//! complete MPDUs, then commit replay only after ordered admission.

use core::num::NonZeroU64;
use wireless_ieee80211::{
    frame::{Addresses, Frame, FrameControl, MAX_DATA_HEADER_BYTES},
    msdu::{Ethernet, RFC1042},
    qos::QosControl,
    scatter::{self, Span},
    sequence::{Sequence, SequenceControl},
};
use wireless_mac80211::{
    mlme::Admission as DataAdmission,
    rx_assembly::{self, Boundary},
    rx_data::{self, Admission, AggregateFormat, CipherClass, Cleartext, Delivery, Port, Role},
    rx_fragments::{self, PacketNumber, Protection},
    rx_security::{self, Algorithm, CapturedKey, KeyEpoch, KeyTables, Proof, Scope, Traffic},
};

use crate::{
    mac_rx::{Aggregate, Metadata, Payload},
    rx_normalize::{Context, Format},
    session::Epoch,
    station::{Kind, Phase, Registry},
    status::Station,
};

/// Live association link. The station-wide incarnation may be shared by
/// multiple WCIDs of one MLD, while each WCID has its own incarnation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Link {
    /// Exact firmware WCID lifetime.
    pub station: Station,
    /// Parent BSS WCID, used by firmware for protected group downlink.
    pub interface_wlan: u16,
    /// Host MAC station incarnation shared by its links.
    pub peer: NonZeroU64,
    /// Negotiated link identifier within the station.
    pub id: u8,
    /// Original shared inventory link lifetime for group replay and MLME.
    pub lifetime: NonZeroU64,
    /// Admission revision, renewed whenever a closed link is reopened.
    pub revision: NonZeroU64,
    /// Current link addresses.
    pub addresses: Context,
}

const fn group_downlink(metadata: &Metadata) -> bool {
    matches!(metadata.address_type, 2 | 3)
        && metadata.security.decrypted
        && metadata.security.pn.is_some()
}

/// Resolve an RX descriptor under the live station registry lock.
///
/// Firmware reports decrypted broadcast/multicast frames on the interface
/// WCID. Its installed group key names the remote peer and the exact link lifetime.
/// The caller still checks the link and captures the indexed GTK below.
#[must_use = "discard descriptors without an active peer and matching BSS"]
pub fn data_peer(
    registry: &Registry,
    epoch: Epoch,
    metadata: &Metadata,
) -> Option<(Station, NonZeroU64)> {
    let record = registry.active_ref(epoch, metadata.wlan)?;
    match record.kind {
        Kind::Peer { peer, .. } => Some((record.station, peer)),
        Kind::Interface { .. } if group_downlink(metadata) => {
            let Scope::Group { peer, link } = record.data_key()?.scope else {
                return None;
            };
            let mut owners = registry.records_ref().filter(|candidate| {
                candidate.phase == Phase::Active
                    && matches!(
                        candidate.kind,
                        Kind::Peer { interface, peer: id, lifetime, .. }
                            if interface == record.station && id == peer && lifetime == link
                    )
            });
            let owner = owners.next()?;
            owners.next().is_none().then_some((owner.station, peer))
        }
        _ => None,
    }
}

/// The receive framing and integrity guarantees of the programmed firmware.
///
/// These flags are negotiated by the control-plane owner, not inferred
/// from the mere presence of a hardware-translated packet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Offload {
    /// Firmware header translation is enabled for this link.
    pub translation: bool,
    /// Programmed TKIP Michael MIC representation and verification guarantee.
    pub tkip: TkipMic,
}

/// Qualification of the whole-MSDU TKIP Michael integrity stage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TkipMic {
    /// Firmware strips the MIC without a verified whole-MSDU guarantee.
    Unverified,
    /// Firmware verified the complete MSDU, including fragmented traffic.
    HardwareVerified,
    /// The native plaintext body retains the trailing eight-byte MIC.
    Retained,
}

/// Current MAC admission and controlled-port policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Receiving interface role.
    pub role: Role,
    /// Four-address operation has been enabled for this peer.
    pub four_address: bool,
    /// Direct-link peer uses the direct data path.
    pub direct_link_peer: bool,
    /// Live associated data admission, distinct from management RX.
    pub admission: DataAdmission,
    /// Exact negotiated control-port `EtherType`, retained while disabled.
    pub protocol: u16,
    /// Current association's cleartext policy.
    pub cleartext: Cleartext,
    /// Qualified firmware receive guarantees.
    pub offload: Offload,
}

impl Policy {
    /// Resolve the shared delivery policy only for an associated data link.
    /// # Errors
    /// Data admission is completely closed (including the control port).
    pub const fn port(self) -> Result<Port, rx_data::Error> {
        match self.admission {
            DataAdmission::Closed => Err(rx_data::Error::ClosedPort),
            DataAdmission::ControlPort | DataAdmission::Data => Ok(Port {
                authorized: matches!(self.admission, DataAdmission::Data),
                protocol: self.protocol,
            }),
        }
    }
}

/// Live data-plane policy incarnation.
///
/// Management RX uses the separate
/// link revision: opening/closing the controlled port must not replace a
/// WCID, reset replay, or invalidate the ongoing management exchange.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DataPolicy {
    configuration: Policy,
    revision: NonZeroU64,
}

impl DataPolicy {
    /// Bind the configuration to an original non-reusable policy revision.
    /// The association owner allocates a new revision for each change.
    #[must_use = "retain the original data admission incarnation"]
    pub const fn new(configuration: Policy, revision: NonZeroU64) -> Self {
        Self {
            configuration,
            revision,
        }
    }

    /// Original configuration.
    #[must_use = "apply the actual current data policy"]
    pub const fn configuration(self) -> Policy {
        self.configuration
    }
}

/// Original receive metadata and its normalized borrowed bytes.
#[derive(Clone, Copy, Debug)]
pub struct Input<'a> {
    /// Original DMA descriptor evidence.
    pub metadata: &'a Metadata,
    /// Exact normalized framing, including restored-IV evidence.
    pub format: Format,
    /// Normalized packet bytes, excluding RXD and hardware padding.
    pub bytes: Span<'a>,
    /// First DMA completion information word.
    pub first_info: u32,
}

/// Receive admission failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Device generation, station index or captured link is stale.
    Link,
    /// Invalid/mismatched frame control, sequence or address evidence.
    Header,
    /// Corrupt receive evidence; may still belong to monitor handling.
    Hardware,
    /// Firmware translation is not enabled for this receive context.
    Translation,
    /// Security mode, PN, IV or decryption evidence is inconsistent.
    Protection,
    /// TKIP requires an independently qualified whole-MSDU MIC result.
    Michael,
    /// Replay-checked whole-MSDU MIC mismatch, not a generic decryption error.
    MichaelFailure(rx_security::MichaelFailure),
    /// The deferred frame no longer matches its arrival-time identity.
    Changed,
    /// Incomplete or inconsistent MPDU or fragment boundary.
    Boundary,
    /// Scratch output or original owner geometry is invalid.
    Storage,
    /// Shared MAC admission failure.
    Mac(rx_data::Error),
    /// Shared key selection failure.
    Table(rx_security::TableError),
    /// Shared key or replay failure.
    Key(rx_security::Error),
    /// Shared fragment admission failure.
    Fragment(rx_fragments::Error),
    /// Shared packet span failure.
    Extent(scatter::Error),
}

impl From<rx_data::Error> for Error {
    fn from(error: rx_data::Error) -> Self {
        Self::Mac(error)
    }
}
impl From<rx_security::Error> for Error {
    fn from(error: rx_security::Error) -> Self {
        Self::Key(error)
    }
}
impl From<rx_security::TableError> for Error {
    fn from(error: rx_security::TableError) -> Self {
        Self::Table(error)
    }
}
impl From<rx_fragments::Error> for Error {
    fn from(error: rx_fragments::Error) -> Self {
        Self::Fragment(error)
    }
}
impl From<scatter::Error> for Error {
    fn from(error: scatter::Error) -> Self {
        Self::Extent(error)
    }
}

/// Receive data cipher as defined by mt76's `mt76_cipher_type`.
pub(crate) const fn algorithm(cipher: u8) -> Result<Option<Algorithm>, Error> {
    Ok(Some(match cipher {
        0 => return Ok(None),
        2 | 3 => Algorithm::Tkip,
        4 | 9 => Algorithm::Ccmp128,
        10 => Algorithm::Ccmp256,
        11 => Algorithm::Gcmp128,
        12 => Algorithm::Gcmp256,
        _ => return Err(Error::Protection),
    }))
}

const fn boundary(aggregate: Aggregate) -> Boundary {
    match aggregate {
        Aggregate::None => Boundary::Single,
        Aggregate::First => Boundary::First,
        Aggregate::Middle => Boundary::Middle,
        Aggregate::Last => Boundary::Last,
    }
}

fn native_header(bytes: Span<'_>) -> Result<([u8; MAX_DATA_HEADER_BYTES], usize), Error> {
    let control = FrameControl::from_wire(bytes.read(0)?);
    let len = control.fixed_header_len();
    let mut storage = [0; MAX_DATA_HEADER_BYTES];
    let mut output = &mut storage[..len];
    for chunk in bytes.range(0, len)?.chunks() {
        let (head, rest) = output.split_at_mut(chunk.len());
        head.copy_from_slice(chunk);
        output = rest;
    }
    Ok((storage, len))
}

/// Arrival-time receive identity, independent of the lifetime of the ring.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Binding {
    link: Link,
    data_revision: NonZeroU64,
    control: FrameControl,
    sequence: SequenceControl,
    qos: Option<QosControl>,
    receiver: [u8; 6],
    native_addresses: Option<Addresses>,
    key: Option<CapturedKey>,
    tkip: Option<TkipMic>,
    traffic: Traffic,
    boundary: Boundary,
    format: Format,
    length: usize,
}

impl Binding {
    /// Original WCID and MAC station/link incarnations.
    #[must_use = "retain the original station identity through deferral"]
    pub const fn link(self) -> Link {
        self.link
    }

    /// Replay/fragment traffic domain.
    #[must_use = "keep independent fragment sequences separate"]
    pub const fn traffic(self) -> Traffic {
        self.traffic
    }

    /// Original MPDU sequence.
    #[must_use = "route the complete MPDU to the shared reorder window"]
    pub const fn sequence(self) -> Sequence {
        self.sequence.sequence()
    }

    /// Original hardware MSDU boundary.
    #[must_use = "assemble all hardware parts before reorder or replay"]
    pub const fn boundary(self) -> Boundary {
        self.boundary
    }

    /// Exact normalized packet extent.
    #[must_use = "bound assembly and scratch storage"]
    pub const fn len(self) -> usize {
        self.length
    }

    /// Whether this capture has an empty normalized extent.
    #[must_use = "reject empty packets before assembly"]
    pub const fn is_empty(self) -> bool {
        self.length == 0
    }

    /// Exact key epoch captured at arrival.
    #[must_use = "invalidate queued data when its key changes"]
    pub fn key_epoch(self) -> Option<KeyEpoch> {
        self.key.map(CapturedKey::epoch)
    }

    /// Hardware or software aggregate indication.
    #[must_use = "enforce the negotiated aggregate capability"]
    pub const fn aggregate(self) -> bool {
        matches!(self.qos, Some(qos) if qos.amsdu_present())
    }

    /// Whether this belongs to an 802.11 fragmented sequence, not a split A-MSDU.
    #[must_use = "defragment before final delivery"]
    pub const fn fragmented(self) -> bool {
        self.control.more_fragments() || self.sequence.fragment() != 0
    }

    /// Station-wide Block Ack lane, independent of the firmware WCID.
    #[must_use = "use one reorder window across all links of a peer"]
    pub const fn block_ack_domain(self) -> Option<Domain> {
        if self.receiver[0] & 1 != 0 || self.fragmented() {
            return None;
        }
        match self.traffic {
            Traffic::Qos(tid) => Some(Domain {
                peer: self.link.peer,
                tid,
            }),
            _ => None,
        }
    }

    /// Revalidate the live station and key programming epoch before reorder.
    ///
    /// # Errors
    /// Retired/recreated WCID, association or key.
    pub fn check_current<K>(
        self,
        link: Link,
        policy: DataPolicy,
        tables: &KeyTables<'_, K>,
    ) -> Result<(), Error> {
        if self.link != link {
            return Err(Error::Link);
        }
        if self.data_revision != policy.revision {
            return Err(Error::Changed);
        }
        if let Some(key) = self.key_epoch() {
            tables.get(key.identity().scope)?.check_epoch(key)?;
        }
        Ok(())
    }

    fn same_mpdu(&self, other: &Self) -> bool {
        self.link == other.link
            && self.data_revision == other.data_revision
            && self.control == other.control
            && self.sequence == other.sequence
            && self.qos == other.qos
            && self.receiver == other.receiver
            && self.native_addresses == other.native_addresses
            && self.key == other.key
            && self.tkip == other.tkip
            && self.traffic == other.traffic
            && self.format == other.format
    }
}

/// A station-wide receive reorder domain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Domain {
    /// Nonreusable MAC station incarnation.
    pub peer: NonZeroU64,
    /// Negotiated TID.
    pub tid: wireless_ieee80211::qos::Tid,
}

#[derive(Clone, Copy)]
struct Header {
    control: FrameControl,
    sequence: SequenceControl,
    qos: Option<QosControl>,
    receiver: [u8; 6],
    native_addresses: Option<Addresses>,
}

impl Header {
    const fn traffic(self) -> Traffic {
        match self.qos {
            Some(qos) => Traffic::Qos(qos.tid()),
            None => Traffic::NonQos,
        }
    }

    fn check(self, input: Input<'_>, link: Link, policy: Policy) -> Result<(), Error> {
        if self.control.version() != 0 {
            return Err(Error::Header);
        }
        rx_data::check_distribution(self.control, policy.role)?;
        let unicast = self.receiver[0] & 1 == 0;
        if unicast != input.metadata.unicast()
            || unicast && self.receiver != link.addresses.local
            || self.control.four_address() && !policy.four_address && policy.role != Role::Mesh
            || self.control.is_to_ds() && !self.control.is_from_ds() && !unicast
        {
            return Err(Error::Header);
        }
        if let Some(addresses) = self.native_addresses
            && (addresses.transmitter != link.addresses.peer
                || addresses
                    .bssid
                    .is_some_and(|bssid| bssid != link.addresses.bssid))
        {
            return Err(Error::Header);
        }
        Ok(())
    }
}

fn header(input: Input<'_>, link: Link, policy: Policy) -> Result<Header, Error> {
    let result = match input.format {
        Format::Native { .. } => {
            let (storage, len) = native_header(input.bytes)?;
            let frame = Frame::parse(&storage[..len]).map_err(|_| Error::Header)?;
            if let Some(captured) = input.metadata.header
                && (captured.control != frame.control()
                    || Some(SequenceControl::from_wire(captured.sequence.to_le_bytes()))
                        != frame.sequence_control()
                    || frame.qos_control().is_some_and(|qos| {
                        qos != QosControl::from_wire(captured.qos.to_le_bytes())
                    }))
            {
                return Err(Error::Header);
            }
            let addresses = rx_data::check_header(frame, policy.role, link.addresses.local)?;
            Header {
                control: frame.control(),
                sequence: frame.sequence_control().ok_or(Error::Header)?,
                qos: frame.qos_control(),
                receiver: addresses.receiver,
                native_addresses: Some(addresses),
            }
        }
        Format::Ethernet => {
            if !policy.offload.translation || policy.role == Role::Mesh {
                return Err(Error::Translation);
            }
            let captured = input.metadata.header.ok_or(Error::Header)?;
            let destination = input.bytes.read::<6>(0)?;
            Header {
                control: captured.control,
                sequence: SequenceControl::from_wire(captured.sequence.to_le_bytes()),
                qos: captured
                    .control
                    .qos_data()
                    .then_some(QosControl::from_wire(captured.qos.to_le_bytes())),
                receiver: if input.metadata.unicast() {
                    link.addresses.local
                } else {
                    destination
                },
                native_addresses: None,
            }
        }
    };
    result.check(input, link, policy)?;
    Ok(result)
}

fn capture_key<K>(
    input: Input<'_>,
    link: Link,
    header: Header,
    tables: &KeyTables<'_, K>,
) -> Result<Option<CapturedKey>, Error> {
    let security = input.metadata.security;
    let algorithm = algorithm(security.cipher)?;
    if header.control.protected() != algorithm.is_some() {
        return Err(Error::Protection);
    }
    let Some(algorithm) = algorithm else {
        return Ok(None);
    };
    if !security.decrypted {
        return Err(Error::Protection);
    }
    let number = PacketNumber::from_be_octets(security.pn.ok_or(Error::Protection)?);
    let scope = Scope::for_receiver(link.peer, link.lifetime, header.receiver);
    let captured = CapturedKey::capture(tables.get(scope)?, security.key, algorithm, number)?;
    if matches!(input.format, Format::Native { restored_iv: true }) {
        let iv = input.bytes.read::<8>(header.control.fixed_header_len())?;
        if algorithm.packet_number(&iv, security.key)? != number {
            return Err(Error::Protection);
        }
    }
    Ok(Some(captured))
}

fn mac_policy(key: Option<CapturedKey>, policy: Policy) -> Admission {
    Admission {
        known_peer: true,
        four_address: policy.four_address,
        direct_link_peer: policy.direct_link_peer,
        cipher: match key.map(|key| key.epoch().algorithm()) {
            None => CipherClass::Unprotected,
            Some(Algorithm::Tkip) => CipherClass::Legacy,
            Some(_) => CipherClass::Modern,
        },
    }
}

/// Capture the exact station and key identities without advancing replay.
///
/// # Errors
/// Invalid hardware/normalized metadata, wrong association, cipher or key.
pub fn capture<K>(
    epoch: Epoch,
    link: Link,
    input: Input<'_>,
    policy: DataPolicy,
    tables: &KeyTables<'_, K>,
) -> Result<Binding, Error> {
    let via_interface = link.interface_wlan == input.metadata.wlan
        && policy.configuration().role == Role::Station
        && group_downlink(input.metadata);
    if link.station.epoch != epoch || link.station.wlan != input.metadata.wlan && !via_interface {
        return Err(Error::Link);
    }
    policy.configuration().port()?;
    inspect(link, input, policy, tables)
}

fn inspect<K>(
    link: Link,
    input: Input<'_>,
    policy: DataPolicy,
    tables: &KeyTables<'_, K>,
) -> Result<Binding, Error> {
    let data_revision = policy.revision;
    let policy = policy.configuration();
    if input.metadata.fcs_error()
        || input.metadata.security.icv_error
        || input.metadata.security.tkip_mic_error
    {
        return Err(Error::Hardware);
    }
    if !matches!(input.metadata.payload, Payload::Native { .. }) && !policy.offload.translation {
        return Err(Error::Translation);
    }
    let format_valid = matches!(
        (input.metadata.payload, input.format),
        (
            Payload::Native { ccmp_iv: false, .. } | Payload::ReverseTranslation { ccmp_iv: false },
            Format::Native { restored_iv: false }
        ) | (
            Payload::Native { ccmp_iv: true, .. } | Payload::ReverseTranslation { ccmp_iv: true },
            Format::Native { restored_iv: true }
        ) | (Payload::Ethernet { .. }, Format::Ethernet)
    );
    if !format_valid || input.bytes.is_empty() {
        return Err(Error::Storage);
    }
    let header = header(input, link, policy)?;
    let key = capture_key(input, link, header, tables)?;
    let binding = Binding {
        link,
        data_revision,
        control: header.control,
        sequence: header.sequence,
        qos: header.qos,
        receiver: header.receiver,
        native_addresses: header.native_addresses,
        key,
        tkip: key
            .filter(|key| key.epoch().algorithm() == Algorithm::Tkip)
            .map(|_| policy.offload.tkip),
        traffic: header.traffic(),
        boundary: boundary(input.metadata.aggregate),
        format: input.format,
        length: input.bytes.len(),
    };
    if binding.boundary != Boundary::Single && !binding.aggregate() {
        return Err(Error::Boundary);
    }
    if binding.aggregate() {
        rx_data::check_aggregate(
            policy.role,
            binding.control.four_address(),
            binding.receiver,
            mac_policy(key, policy),
        )?;
    }
    if binding.fragmented() && (binding.aggregate() || binding.format == Format::Ethernet)
        || matches!(binding.format, Format::Native { restored_iv: true }) && !binding.fragmented()
    {
        return Err(Error::Boundary);
    }
    Ok(binding)
}

/// An AP may start the four-way handshake while its association response
/// is still programming the station. Keep the original RX identity private
/// until that particular link first opens its control port.
#[derive(Debug)]
pub struct PendingControl(Binding);

fn check_control(binding: Binding, input: Input<'_>) -> Result<(), Error> {
    if binding.key.is_some()
        || input.metadata.security.decrypted
        || input.metadata.security.pn.is_some()
        || !input.metadata.unicast()
        || !binding.control.is_from_ds()
        || binding.control.is_to_ds()
        || binding.aggregate()
        || binding.fragmented()
    {
        return Err(Error::Protection);
    }
    let frame = if let Some(addresses) = binding.native_addresses {
        Ethernet::from_msdu(
            addresses.destination,
            addresses.source,
            input.bytes.suffix(binding.control.fixed_header_len())?,
        )
    } else {
        Ethernet::from_wire(input.bytes)
    }
    .map_err(rx_data::Error::from)?;
    if frame.header.protocol != 0x888e
        || frame.header.source != binding.link.addresses.peer
        || frame.header.destination != binding.link.addresses.local
    {
        return Err(Error::Header);
    }
    Ok(())
}

impl PendingControl {
    /// Classify a single cleartext EAPOL packet for the association FIFO.
    /// This does not grant data admission or advance replay.
    ///
    /// # Errors
    /// Anything except AP-to-station EAPOL on the initial closed link.
    pub fn new<K>(
        epoch: Epoch,
        link: Link,
        input: Input<'_>,
        policy: DataPolicy,
        tables: &KeyTables<'_, K>,
    ) -> Result<Self, Error> {
        let config = policy.configuration();
        if link.station.epoch != epoch || link.station.wlan != input.metadata.wlan {
            return Err(Error::Link);
        }
        if policy.revision != link.revision
            || config.role != Role::Station
            || config.four_address
            || config.direct_link_peer
            || config.admission != DataAdmission::Closed
            || config.cleartext != Cleartext::Rejected
            || config.protocol != 0x888e
        {
            return Err(Error::Mac(rx_data::Error::ClosedPort));
        }
        let binding = inspect(link, input, policy, tables)?;
        check_control(binding, input)?;
        Ok(Self(binding))
    }

    /// Device lifetime that owns the pending packet.
    #[must_use = "the captured lifetime is needed to resume this packet's admission"]
    pub const fn epoch(&self) -> Epoch {
        self.0.link.station.epoch
    }

    /// Recapture the original packet for normal ordered admission. The
    /// first policy update on the single-link station must open EAPOL.
    ///
    /// # Errors
    /// Stale link, skipped transition, changed packet or invalid admission.
    pub fn resume<K>(
        self,
        link: Link,
        input: Input<'_>,
        policy: DataPolicy,
        tables: &KeyTables<'_, K>,
    ) -> Result<Binding, Error> {
        let config = policy.configuration();
        if self.0.link != link
            || self.0.data_revision.checked_add(1) != Some(policy.revision)
            || config.admission != DataAdmission::ControlPort
            || config.cleartext != Cleartext::ControlPortOnly
            || config.protocol != 0x888e
        {
            return Err(Error::Changed);
        }
        let binding = capture(self.epoch(), link, input, policy, tables)?;
        if binding
            != (Binding {
                data_revision: policy.revision,
                ..self.0
            })
        {
            return Err(Error::Changed);
        }
        check_control(binding, input)?;
        Ok(binding)
    }
}

/// Assembly limits and results shared with the other native hardware driver.
pub use wireless_mac80211::rx_assembly::{Error as AssemblyError, Limits, Progress};

/// One hardware receive queue's MPDU identity and extent tracker.
#[derive(Debug)]
pub struct Assembly(rx_assembly::Assembly<Binding>);

impl Assembly {
    /// Begin an empty bounded hardware MPDU collection.
    #[must_use = "retain state until the original packet owners are released"]
    pub const fn new(limits: Limits) -> Self {
        Self(rx_assembly::Assembly::new(limits))
    }

    /// Number of original hardware parts held by the platform.
    #[must_use = "account retained packet owners"]
    pub const fn parts(&self) -> u16 {
        self.0.parts()
    }

    /// Reset only after retained owners are transferred or released.
    pub fn clear(&mut self) {
        self.0.clear();
    }

    /// Append the captured identity of an entire normalized hardware MSDU.
    ///
    /// # Errors
    /// Invalid boundary, incompatible captured identity or exceeded limit.
    pub fn push(&mut self, binding: Binding) -> Result<Progress, AssemblyError> {
        let length = u32::try_from(binding.length).map_err(|_| AssemblyError::Length)?;
        self.0
            .push(binding, binding.boundary, length, Binding::same_mpdu)
    }
}

/// A normalized borrowed packet associated with its original captured owner.
#[derive(Clone, Copy, Debug)]
pub struct Part<'a> {
    /// Capture performed before buffering.
    pub binding: Binding,
    /// Original packet data and hardware evidence.
    pub input: Input<'a>,
}

impl Part<'_> {
    /// Checksum offload is meaningful for already-translated IP packets.
    #[must_use = "never report verified checksum for reconstructed native data"]
    pub fn checksum_verified(self, protocol: u16) -> bool {
        self.input.format == Format::Ethernet
            && matches!(protocol, 0x0800 | 0x86dd)
            && self.input.metadata.checksum_valid(self.input.first_info)
    }
}

/// Replay evidence for the entire admitted MPDU or fragment sequence.
#[derive(Debug)]
pub enum Admitted {
    /// No data key was used.
    Open,
    /// Exactly one ordered replay commit was performed.
    Protected(Proof),
}

fn recheck<K>(
    part: &Part<'_>,
    link: Link,
    policy: DataPolicy,
    tables: &KeyTables<'_, K>,
) -> Result<(), Error> {
    part.binding.check_current(link, policy, tables)?;
    if capture(link.station.epoch, link, part.input, policy, tables)? != part.binding {
        return Err(Error::Changed);
    }
    Ok(())
}

fn translated<'a>(
    part: &Part<'a>,
    policy: Policy,
    delivery_port: Port,
) -> Result<Delivery<'a>, Error> {
    let binding = part.binding;
    let ethernet = Ethernet::from_wire(part.input.bytes).map_err(rx_data::Error::from)?;
    let destination = ethernet.header.destination;
    let source = ethernet.header.source;
    let local = binding.link.addresses.local;
    let peer = binding.link.addresses.peer;
    let control = binding.control;
    rx_data::check_reflection(control, local, destination, source)?;
    // No original address 3/4 is available in group 4. Validate the
    // address roles that are known from the DS bits and station context.
    let (expected_destination, expected_source) = match (control.is_to_ds(), control.is_from_ds()) {
        (true, false) => (None, Some(peer)),
        (false, true) => (Some(binding.receiver), None),
        (false, false) => (Some(binding.receiver), Some(peer)),
        (true, true) => (None, None),
    };
    if binding.aggregate() && part.input.bytes.read::<6>(0)? == RFC1042 {
        return Err(Error::Hardware);
    }
    let expected = if binding.aggregate() && policy.direct_link_peer {
        (expected_destination, expected_source.or(Some(peer)))
    } else {
        (expected_destination, expected_source)
    };
    if !rx_data::subframe_allowed(expected, destination, source)
        || !binding.aggregate() && expected.0.is_some_and(|address| address != destination)
    {
        return Err(Error::Header);
    }
    Ok(Delivery::ethernet(ethernet, delivery_port)?)
}

fn native_body<'a>(
    part: &Part<'a>,
) -> Result<([u8; MAX_DATA_HEADER_BYTES], usize, Span<'a>), Error> {
    let (storage, len) = native_header(part.input.bytes)?;
    let iv = if matches!(part.input.format, Format::Native { restored_iv: true }) {
        8
    } else {
        0
    };
    Ok((storage, len, part.input.bytes.suffix(len + iv)?))
}

fn native_delivery<'a>(
    binding: Binding,
    frame: Frame<'_>,
    body: Span<'a>,
    policy: Policy,
    aggregate: AggregateFormat,
    port: Port,
) -> Result<Delivery<'a>, Error> {
    let header = rx_data::Header::parse(frame, policy.role, binding.link.addresses.local)?;
    Ok(header
        .body(body)
        .delivery(mac_policy(binding.key, policy), aggregate, port)?)
}

fn checked_delivery(result: Result<Delivery<'_>, Error>) -> Result<Option<Delivery<'_>>, Error> {
    match result {
        Ok(delivery) => {
            // Validate every output before committing replay, not only
            // the first result of the lazy delivery iterator.
            for frame in delivery.clone() {
                frame?;
            }
            Ok(Some(delivery))
        }
        Err(Error::Mac(rx_data::Error::ClosedPort)) => Ok(None),
        Err(error) => Err(error),
    }
}

fn michael<'a, K: AsRef<[u8]>>(
    binding: Binding,
    frame: Frame<'_>,
    body: Span<'a>,
    policy: Policy,
    tables: &KeyTables<'_, K>,
    numbers: &[PacketNumber],
) -> Result<Span<'a>, Error> {
    let Some(key) = binding
        .key_epoch()
        .filter(|key| key.algorithm() == Algorithm::Tkip)
    else {
        return Ok(body);
    };
    match policy.offload.tkip {
        TkipMic::HardwareVerified => Ok(body),
        TkipMic::Unverified => Err(Error::Michael),
        TkipMic::Retained => {
            let table = tables.get(key.identity().scope)?;
            table.check_epoch(key)?;
            let ticket = table.preflight(key.identity(), binding.traffic, numbers)?;
            let material = table.material(key.identity())?.as_ref();
            let mic_key = material
                .get(24..32)
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or(Error::Michael)?;
            let mic_offset = body.len().checked_sub(8).ok_or(Error::Michael)?;
            let payload = body.range(0, mic_offset)?;
            let received = body.read::<8>(mic_offset)?;
            let expected = rx_fragments::raw::michael_mic(mic_key, frame, payload)
                .map_err(|_| Error::Michael)?;
            if expected
                .iter()
                .zip(received)
                .fold(0, |difference, (a, b)| difference | (a ^ b))
                != 0
            {
                if matches!(policy.role, Role::AccessPoint | Role::ApVlan | Role::P2pGo)
                    && matches!(key.identity().scope, Scope::Group { .. })
                {
                    return Err(Error::Protection);
                }
                return Err(Error::MichaelFailure(
                    table.michael_failure(ticket, binding.link.addresses.peer)?,
                ));
            }
            Ok(payload)
        }
    }
}

fn delivery<'a, K: AsRef<[u8]>>(
    part: &Part<'a>,
    policy: Policy,
    aggregate: AggregateFormat,
    tables: &KeyTables<'_, K>,
) -> Result<Option<Delivery<'a>>, Error> {
    let binding = part.binding;
    let delivery_port = policy
        .cleartext
        .admit(binding.key.is_some(), policy.port()?)?;
    let result = match part.input.format {
        Format::Ethernet => {
            if binding
                .key_epoch()
                .is_some_and(|key| key.algorithm() == Algorithm::Tkip)
                && policy.offload.tkip != TkipMic::HardwareVerified
            {
                return Err(Error::Michael);
            }
            translated(part, policy, delivery_port)
        }
        Format::Native { .. } => {
            let (storage, len, body) = native_body(part)?;
            let frame = Frame::parse(&storage[..len]).map_err(|_| Error::Header)?;
            let number = binding.key.map(CapturedKey::number);
            let body = michael(binding, frame, body, policy, tables, number.as_slice())?;
            native_delivery(binding, frame, body, policy, aggregate, delivery_port)
        }
    };
    checked_delivery(result)
}

fn commit<K>(
    binding: Binding,
    tables: &mut KeyTables<'_, K>,
    numbers: &[PacketNumber],
) -> Result<Admitted, Error> {
    let Some(key) = binding.key_epoch() else {
        return Ok(Admitted::Open);
    };
    let table = tables.get_mut(key.identity().scope)?;
    table.check_epoch(key)?;
    let ticket = table.preflight(key.identity(), binding.traffic, numbers)?;
    let proof = table.commit_authenticated(ticket)?;
    // A replayed frame cannot signal a GTK cutover. Until the first
    // authenticated frame with the new key, accept the prior GTK too.
    if matches!(key.identity().scope, Scope::Group { .. })
        && table.current_receive_group() == Some(key.identity())
    {
        table.end_receive_group_overlap(key.identity())?;
    }
    Ok(Admitted::Protected(proof))
}

/// Admit a complete MPDU after any necessary software reorder.
///
/// The complete output remains private until structural admission and the
/// single replay commit succeed. Closed-port traffic produces no delivery;
/// authenticated protected packets still advance the replay floor.
///
/// # Errors
/// Incomplete/mixed MPDU, stale station/key, malformed payload or replay.
/// On failure all scratch output is cleared.
pub fn admit<'a, K: AsRef<[u8]>>(
    parts: &[Part<'a>],
    link: Link,
    policy: DataPolicy,
    aggregate: AggregateFormat,
    tables: &mut KeyTables<'_, K>,
    output: &mut [Option<Delivery<'a>>],
) -> Result<Admitted, Error> {
    if parts.is_empty() || parts.len() != output.len() || output.iter().any(Option::is_some) {
        return Err(Error::Storage);
    }
    let result = admit_inner(parts, link, policy, aggregate, tables, output);
    if result.is_err() {
        output.fill(None);
    }
    result
}

fn admit_inner<'a, K: AsRef<[u8]>>(
    parts: &[Part<'a>],
    link: Link,
    policy: DataPolicy,
    aggregate: AggregateFormat,
    tables: &mut KeyTables<'_, K>,
    output: &mut [Option<Delivery<'a>>],
) -> Result<Admitted, Error> {
    let first = parts.first().ok_or(Error::Storage)?.binding;
    if first.fragmented() {
        return Err(Error::Boundary);
    }
    for (index, (part, slot)) in parts.iter().zip(output).enumerate() {
        let expected = Boundary::from_bits(index == 0, index + 1 == parts.len());
        if part.binding.boundary != expected || !first.same_mpdu(&part.binding) {
            return Err(Error::Boundary);
        }
        recheck(part, link, policy, tables)?;
        *slot = delivery(part, policy.configuration(), aggregate, tables)?;
    }
    let number = first.key.map(CapturedKey::number);
    commit(first, tables, number.as_slice())
}

impl Binding {
    /// Translate an authenticated fragmented packet to the shared collector.
    ///
    /// This does not commit replay or admit an incomplete fragment for delivery.
    ///
    /// # Errors
    /// Wrong normalized owner, illegal fragment or unsupported protection.
    pub fn fragment(self, input: Input<'_>) -> Result<rx_fragments::Fragment, Error> {
        if self.format != input.format
            || self.length != input.bytes.len()
            || self.boundary != Boundary::Single
            || !self.fragmented()
        {
            return Err(Error::Boundary);
        }
        let (storage, len, body) = native_body(&Part {
            binding: self,
            input,
        })?;
        let frame = Frame::parse(&storage[..len]).map_err(|_| Error::Header)?;
        if frame.control() != self.control
            || frame.sequence_control() != Some(self.sequence)
            || frame.addresses() != self.native_addresses
            || frame.qos_control() != self.qos
        {
            return Err(Error::Changed);
        }
        let protection = match self.key {
            None => Protection::Open,
            Some(key) if key.epoch().algorithm() == Algorithm::Tkip => Protection::DeferredMic {
                key: key.epoch().identity().generation,
            },
            Some(key) => Protection::Consecutive {
                key: key.epoch().identity().generation,
                pn: key.number(),
            },
        };
        Ok(rx_fragments::Fragment::parse_plaintext(
            rx_fragments::Domain {
                peer: self.link.peer,
                link: self.link.id,
            },
            frame,
            protection,
            body.len(),
        )?)
    }
}

/// One reassembled MSDU with a single ordered replay commit.
#[derive(Debug)]
pub struct Reassembled<'a> {
    /// Replay admission evidence for the complete fragment sequence.
    pub admitted: Admitted,
    /// Final MAC delivery, absent when the controlled port rejects it.
    pub delivery: Option<Delivery<'a>>,
}

/// Admit a complete ordered 802.11 fragment sequence, borrowing original bodies.
///
/// The shared fragment collector is responsible for arrival-time lifetime and
/// timeout. Revalidate every fragment and its original key epoch here, then
/// concatenate only the plaintext ranges using caller-owned slice metadata.
///
/// # Errors
/// Missing/mismatched fragment, changed key, incomplete payload, invalid
/// whole-MSDU MIC, replay, or insufficient scratch metadata.
pub fn admit_fragments<'data: 'a, 'a, K: AsRef<[u8]>>(
    parts: &[Part<'data>],
    link: Link,
    policy: DataPolicy,
    tables: &mut KeyTables<'_, K>,
    payload_limit: usize,
    scratch: &'a mut [&'data [u8]],
) -> Result<Reassembled<'a>, Error> {
    if !(2..=rx_fragments::FRAGMENTS).contains(&parts.len()) || payload_limit == 0 {
        return Err(Error::Boundary);
    }
    let first = parts.first().ok_or(Error::Boundary)?;
    let binding = first.binding;
    let signature = binding.fragment(first.input)?;
    let (storage, header_len, _) = native_body(first)?;
    let frame = Frame::parse(&storage[..header_len]).map_err(|_| Error::Header)?;
    let mut numbers = [PacketNumber::from_le_octets([0; 6]); rx_fragments::FRAGMENTS];
    let mut count = 0;
    let mut payload_length = 0usize;
    let mut number_count = 0;
    for (index, part) in parts.iter().enumerate() {
        recheck(part, link, policy, tables)?;
        let fragment = part.binding.fragment(part.input)?;
        signature.check_sequence(fragment)?;
        if usize::from(fragment.number()) != index
            || fragment.more() != (index + 1 < parts.len())
            || part.binding.key_epoch() != binding.key_epoch()
        {
            return Err(Error::Boundary);
        }
        let (_, _, body) = native_body(part)?;
        payload_length = payload_length
            .checked_add(body.len())
            .filter(|length| *length <= payload_limit)
            .ok_or(Error::Boundary)?;
        for chunk in body.chunks() {
            *scratch.get_mut(count).ok_or(Error::Storage)? = chunk;
            count += 1;
        }
        if let Some(key) = part.binding.key {
            numbers[index] = key.number();
            number_count += 1;
        }
    }
    let numbers = &numbers[..number_count];
    let payload = Span::new(&scratch[..count])?;
    if payload.len() != payload_length {
        return Err(Error::Storage);
    }
    let policy = policy.configuration();
    let payload = michael(binding, frame, payload, policy, tables, numbers)?;
    let port = policy
        .cleartext
        .admit(binding.key.is_some(), policy.port()?)?;
    let delivery = checked_delivery(native_delivery(
        binding,
        frame,
        payload,
        policy,
        AggregateFormat::Plain,
        port,
    ))?;
    let admitted = commit(binding, tables, numbers)?;
    Ok(Reassembled { admitted, delivery })
}
