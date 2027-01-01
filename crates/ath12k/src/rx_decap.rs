// SPDX-License-Identifier: GPL-2.0-only
//! Normalize Wi-Fi 7 hardware receive formats without copying packet data.
//!
//! The native MAC receives a checked wireless header and plaintext body,
//! or a decoded Ethernet header and borrowed payload. There is no need to
//! synthesize a SNAP/802.11 header merely to strip it again. The caller
//! must resolve the live peer and authenticate/replay-check protected
//! MPDUs before this stage. Monitor/error delivery is a separate path.

use wireless_ieee80211::{
    frame::{Addresses, Frame, FrameControl},
    msdu::{Ethernet, EthernetHeader},
    scatter::{self, Span},
};
use wireless_mac80211::{
    rx_data::{self, Port, Role},
    rx_fragments::raw::Cipher,
};

use crate::rx_compact::{self, Metadata};

/// Receive-format normalization or wireless admission failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Borrowed data extent could not satisfy the requested range.
    Extent(scatter::Error),
    /// Shared MAC data normalization or address policy failed.
    Mac(rx_data::Error),
    /// Captured hardware metadata is invalid or incomplete.
    InvalidMetadata,
    /// Wireless header is malformed or inconsistent with captured metadata.
    InvalidHeader,
    /// Hardware Ethernet data is malformed.
    InvalidEthernet,
    /// A-MSDU subframe addresses violate the current receive-role policy.
    InvalidSubframeAddress,
    /// Captured peer or transmitter does not match the current live peer.
    WrongPeer,
    /// Captured encryption format differs from the verified cipher.
    WrongCipher,
    /// Protected data lacks successful authentication or replay admission.
    Unauthenticated,
    /// Four-address traffic is not permitted by the receive policy.
    FourAddress,
    /// Receive-role policy rejects duplicate multicast traffic.
    DuplicateMulticast,
    /// Fragmented data cannot be admitted through the ordinary normalization path.
    InvalidFragment,
    /// Mesh format or forwarding policy is invalid for this receive path.
    MeshPolicy,
}
impl From<scatter::Error> for Error {
    fn from(error: scatter::Error) -> Self {
        Self::Extent(error)
    }
}
impl From<rx_data::Error> for Error {
    fn from(error: rx_data::Error) -> Self {
        Self::Mac(error)
    }
}

/// Current authenticated peer and port policy, not hardware peer ID alone.
///
/// The owner of this context must hold the live peer/key lifetime.
/// A verified protected context means authentication, replay admission,
/// and (for TKIP) whole-MSDU MIC verification have already succeeded.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Admission {
    /// Firmware peer identifier of the authenticated link.
    pub peer_id: u16,
    /// Expected transmitter address of the authenticated link.
    pub transmitter: [u8; 6],
    /// Interface receive role controlling wireless address interpretation.
    pub role: Role,
    /// Local interface address.
    pub local: [u8; 6],
    /// Whether four-address traffic is authorized.
    pub four_address: bool,
    /// Whether this peer uses direct-link addressing.
    pub direct_link_peer: bool,
    /// Whether the controlled port permits normal data delivery.
    pub port: Port,
    /// Cipher whose authentication and replay evidence has been established.
    pub verified_cipher: Cipher,
}

/// Hardware decapsulation format of the received buffer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Format {
    /// Raw wireless frame including hardware-retained crypto and FCS overhead.
    Raw,
    /// Native Wi-Fi hardware decapsulation.
    NativeWifi,
    /// Hardware Ethernet II decapsulation.
    EthernetII,
    /// Hardware IEEE 802.3 decapsulation.
    Ethernet8023,
}

impl Format {
    const fn from_metadata(metadata: Metadata) -> Self {
        Self::from_code(metadata.msdu.decap())
    }

    /// Decode the two-bit hardware receive format.
    #[must_use = "retain the original hardware format"]
    pub(crate) const fn from_code(code: u8) -> Self {
        match code {
            0 => Self::Raw,
            1 => Self::NativeWifi,
            2 => Self::EthernetII,
            _ => Self::Ethernet8023,
        }
    }
}

/// Captured header semantics preserved separately from storage format.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WirelessHeader {
    /// Validated captured wireless frame control.
    pub control: FrameControl,
    /// Validated wireless address-role interpretation.
    pub addresses: Addresses,
    /// Captured wireless sequence number.
    pub sequence: u16,
    /// `QoS` traffic identifier when present.
    pub tid: Option<u8>,
    /// Whether the wireless header indicates an A-MSDU.
    pub aggregate: bool,
}

/// Hardware Ethernet data is already decapsulated; wireless data still
/// needs generic MSDU/A-MSDU/mesh admission. Payload excludes the
/// hardware Ethernet/802.11 header and raw crypto/FCS overhead.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Payload<'a> {
    Ethernet {
        header: EthernetHeader,
        body: Span<'a>,
    },
    Wireless(rx_data::Data<'a>),
}

/// Normalized borrowed receive data and authenticated header semantics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Received<'a> {
    /// Original hardware storage format.
    pub format: Format,
    /// Captured wireless header retained independently of storage format.
    pub header: WirelessHeader,
    payload: Payload<'a>,
    /// Whether the receive checksum evidence permits verified checksum delivery.
    pub checksum_verified: bool,
    admission: rx_data::Admission,
    port: Port,
}

pub(crate) fn captured_header(metadata: Metadata) -> Result<([u8; 36], usize), Error> {
    let mpdu = metadata.mpdu;
    let control = FrameControl::from_wire(mpdu.frame_control.to_le_bytes());
    let length = control.fixed_header_len();
    let required = 0b0101_1101 | if control.four_address() { 1 << 5 } else { 0 };
    if mpdu.validity() & required != required || length < 24 {
        return Err(Error::InvalidMetadata);
    }
    let mut bytes = [0; 36];
    bytes[..2].copy_from_slice(&mpdu.frame_control.to_le_bytes());
    bytes[2..4].copy_from_slice(&mpdu.duration.to_le_bytes());
    for (index, address) in mpdu.addresses[..3].iter().enumerate() {
        let offset = 4 + 6 * index;
        bytes[offset..offset + 6].copy_from_slice(address);
    }
    bytes[22..24].copy_from_slice(&mpdu.sequence_control.to_le_bytes());
    if control.four_address() {
        bytes[24..30].copy_from_slice(&mpdu.addresses[3]);
    }
    if control.qos_data() {
        let offset = if control.four_address() { 30 } else { 24 };
        if mpdu.validity() & (1 << 7) == 0 {
            return Err(Error::InvalidMetadata);
        }
        let qos = mpdu.qos_control;
        bytes[offset..offset + 2].copy_from_slice(&qos.to_le_bytes());
    }
    Ok((bytes, length))
}

fn checked_header(
    frame: Frame<'_>,
    metadata: Metadata,
    admission: Admission,
) -> Result<(WirelessHeader, rx_data::Header), Error> {
    let mac = rx_data::Header::parse(frame, admission.role, admission.local)?;
    let addresses = mac.addresses();
    let control = frame.control();
    if metadata.mpdu.peer_id != admission.peer_id || addresses.transmitter != admission.transmitter
    {
        return Err(Error::WrongPeer);
    }
    if control.four_address() && !admission.four_address && admission.role != Role::Mesh {
        return Err(Error::FourAddress);
    }
    if control.is_from_ds() != metadata.msdu.is_from_ds()
        || control.is_to_ds() != metadata.msdu.is_to_ds()
    {
        return Err(Error::InvalidMetadata);
    }
    let sequence = frame.sequence_control().ok_or(Error::InvalidHeader)?;
    if sequence.fragment() != 0 || control.more_fragments() {
        return Err(Error::InvalidFragment);
    }
    let tid = frame.tid().map(wireless_ieee80211::qos::Tid::get);
    if tid.is_some_and(|tid| tid != metadata.msdu.tid()) {
        return Err(Error::InvalidMetadata);
    }
    let aggregate = frame
        .qos_control()
        .is_some_and(wireless_ieee80211::qos::QosControl::amsdu_present);
    Ok((
        WirelessHeader {
            control,
            addresses,
            sequence: sequence.sequence().get(),
            tid,
            aggregate,
        },
        mac,
    ))
}

const fn mac_admission(admission: Admission) -> rx_data::Admission {
    rx_data::Admission {
        known_peer: true,
        four_address: admission.four_address,
        direct_link_peer: admission.direct_link_peer,
        cipher: match admission.verified_cipher {
            Cipher::Open => rx_data::CipherClass::Unprotected,
            Cipher::Tkip | Cipher::TkipMichael => rx_data::CipherClass::Legacy,
            _ => rx_data::CipherClass::Modern,
        },
    }
}

fn authenticate(
    metadata: Metadata,
    admission: Admission,
    header: WirelessHeader,
) -> Result<(), Error> {
    let cipher = rx_compact::cipher(metadata.mpdu.encryption()).ok_or(Error::WrongCipher)?;
    if cipher != admission.verified_cipher || header.control.protected() != (cipher != Cipher::Open)
    {
        return Err(Error::WrongCipher);
    }
    if cipher != Cipher::Open && !metadata.msdu.decrypted() {
        return Err(Error::Unauthenticated);
    }
    Ok(())
}

pub(crate) fn raw_header(span: Span<'_>) -> Result<([u8; 36], usize), Error> {
    let control = FrameControl::from_wire(span.read(0)?);
    let len = control.fixed_header_len();
    let mut bytes = [0; 36];
    let mut offset = 0;
    for chunk in span.range(0, len)?.chunks() {
        bytes[offset..offset + chunk.len()].copy_from_slice(chunk);
        offset += chunk.len();
    }
    Ok((bytes, len))
}

fn ethernet(span: Span<'_>, format: Format) -> Result<(EthernetHeader, Span<'_>), Error> {
    let field = u16::from_be_bytes(span.read(12)?);
    if (format == Format::Ethernet8023 && field > 1500)
        || (format == Format::EthernetII && field < 1536)
    {
        return Err(Error::InvalidEthernet);
    }
    let frame = Ethernet::from_wire(span).map_err(|_| Error::InvalidEthernet)?;
    Ok((frame.header, frame.payload))
}

fn validate_subframe(
    header: WirelessHeader,
    admission: Admission,
    destination: [u8; 6],
    source: [u8; 6],
) -> Result<(), Error> {
    if header.aggregate {
        let expected = rx_data::subframe_addresses(
            admission.role,
            header.addresses,
            header.control.four_address(),
            admission.direct_link_peer,
        );
        if !rx_data::subframe_allowed(expected, destination, source) {
            return Err(Error::InvalidSubframeAddress);
        }
    } else if destination != header.addresses.destination || source != header.addresses.source {
        return Err(Error::InvalidEthernet);
    }
    Ok(())
}

fn ethernet_payload(
    span: Span<'_>,
    format: Format,
    metadata: Metadata,
    admission: Admission,
    header: WirelessHeader,
) -> Result<Payload<'_>, Error> {
    if metadata.msdu.mesh() {
        return Err(Error::MeshPolicy);
    }
    if format == Format::EthernetII
        && admission.four_address
        && metadata.msdu.multicast()
        && !header.control.four_address()
    {
        return Err(Error::DuplicateMulticast);
    }
    let (ethernet, body) = ethernet(span, format)?;
    validate_subframe(header, admission, ethernet.destination, ethernet.source)?;
    Ok(Payload::Ethernet {
        header: ethernet,
        body,
    })
}

fn raw_payload(
    span: Span<'_>,
    metadata: Metadata,
    cipher: Cipher,
    header: WirelessHeader,
    header_len: usize,
    mac: rx_data::Header,
) -> Result<Payload<'_>, Error> {
    if !metadata.msdu.first() || !metadata.msdu.last() {
        return Err(Error::InvalidMetadata);
    }
    // The compact MPDU header can retain More Fragments from fragment zero
    // after native reinjection. All actual body geometry comes from the
    // reconstructed header; never deliver an incomplete fragment.
    if metadata.mpdu.frame_control_valid()
        && (metadata.mpdu.frame_control ^ u16::from_le_bytes(header.control.to_wire())) & !(1 << 10)
            != 0
    {
        return Err(Error::InvalidMetadata);
    }
    if metadata.mpdu.sequence_valid() && metadata.mpdu.sequence() != header.sequence {
        return Err(Error::InvalidMetadata);
    }
    let offset = header_len + cipher.iv();
    let tail = cipher.trailer() + if cipher == Cipher::TkipMichael { 8 } else { 0 };
    let length = span
        .len()
        .checked_sub(offset)
        .and_then(|len| len.checked_sub(tail))
        .ok_or(Error::InvalidHeader)?;
    Ok(Payload::Wireless(mac.body(span.range(offset, length)?)))
}

fn native_payload(
    span: Span<'_>,
    metadata: Metadata,
    admission: Admission,
    header: WirelessHeader,
) -> Result<Payload<'_>, Error> {
    let (native, native_len) = raw_header(span)?;
    let native = Frame::parse(&native[..native_len]).map_err(|_| Error::InvalidHeader)?;
    let mac = rx_data::Header::parse(native, admission.role, admission.local)?;
    let addresses = mac.addresses();
    if addresses.transmitter != header.addresses.transmitter
        || native.control().is_to_ds() != header.control.is_to_ds()
        || native.control().is_from_ds() != header.control.is_from_ds()
    {
        return Err(Error::InvalidHeader);
    }
    let native_ap_amsdu =
        header.aggregate && metadata.mpdu.amsdu_present() && admission.role == Role::AccessPoint;
    if native_ap_amsdu
        && metadata.msdu.first()
        && addresses.destination == wireless_ieee80211::msdu::RFC1042
    {
        // Match the software A-MSDU parser's first-subframe check even
        // though hardware already removed the subframe header.
        return Err(Error::InvalidEthernet);
    }
    validate_subframe(header, admission, addresses.destination, addresses.source).map_err(
        |error| {
            if native_ap_amsdu {
                Error::InvalidEthernet
            } else {
                error
            }
        },
    )?;
    let body = span.range(native_len, span.len() - native_len)?;
    if metadata.msdu.mesh() {
        return Ok(Payload::Wireless(mac.individual().body(body)));
    }
    let decoded = Ethernet::from_msdu(addresses.destination, addresses.source, body)
        .map_err(rx_data::Error::from)?;
    if native_ap_amsdu && admission.port.control(decoded.header.protocol) {
        return Err(Error::InvalidEthernet);
    }
    Ok(Payload::Ethernet {
        header: decoded.header,
        body: decoded.payload,
    })
}

fn checksum(metadata: Metadata, format: Format, payload: Payload<'_>) -> bool {
    let Payload::Ethernet { header, body } = payload else {
        return false;
    };
    if format == Format::Raw {
        return false;
    }
    let protocol = metadata.msdu.protocol();
    let version = (protocol >> 10) & 3;
    let transport = (protocol >> 12) & 3;
    matches!((header.protocol, version), (0x0800, 1) | (0x86dd, 2))
        && matches!(transport, 1 | 2)
        && protocol & (1 << 14) == 0
        && protocol & (1 << 19) != 0
        && protocol & (1 << 21) != 0
        && !metadata.msdu.ip_checksum_failed()
        && !metadata.msdu.l4_checksum_failed()
        && (format != Format::NativeWifi
            || native_checksum_geometry(body, version, transport, (protocol >> 24) as u8))
}

/// Native Wi-Fi decapsulation changes only L2. Confirm that the reported
/// hardware checks correspond to the same outer IP packet that Linux sees.
fn native_checksum_geometry(body: Span<'_>, version: u32, transport: u32, next: u8) -> bool {
    let (ip_bytes, valid_ip) = match version {
        1 => (
            20,
            body.read::<10>(0).is_ok_and(|ip| {
                // Require ordinary IPv4 with no options or fragments.
                ip[0] == 0x45
                    && u16::from_be_bytes([ip[6], ip[7]]) & !0x4000 == 0
                    && ip[9] == next
                    && body.len() == usize::from(u16::from_be_bytes([ip[2], ip[3]]))
            }),
        ),
        2 => (
            40,
            body.read::<7>(0).is_ok_and(|ip| {
                // An IPv6 extension or nested packet needs software checking.
                ip[0] >> 4 == 6
                    && ip[6] == next
                    && body.len() == 40 + usize::from(u16::from_be_bytes([ip[4], ip[5]]))
            }),
        ),
        _ => return false,
    };
    if !valid_ip {
        return false;
    }
    let Some(transport_bytes) = body.len().checked_sub(ip_bytes) else {
        return false;
    };
    match (transport, next) {
        (1, 6) => body.read::<1>(ip_bytes + 12).is_ok_and(|[offset]| {
            let header_bytes = usize::from(offset >> 4) * 4;
            (20..=transport_bytes).contains(&header_bytes)
        }),
        (2, 17) => body.read::<8>(ip_bytes).is_ok_and(|udp| {
            usize::from(u16::from_be_bytes([udp[4], udp[5]])) == transport_bytes
                && [udp[6], udp[7]] != [0, 0]
        }),
        _ => false,
    }
}

/// Normalize the exact packet span returned by the RX assembler.
///
/// This is a wire-level operation for an already admitted MPDU. Production
/// receive code uses the complete-MPDU admission in `crate::rx_admission`.
///
/// # Errors
/// Rejects invalid geometry, hardware errors, unadmitted protected data,
/// wrong peer/address routing or malformed encapsulation. Unauthenticated
/// management/control/monitor frames belong to a separate receive path.
pub fn normalize_verified(
    metadata: Metadata,
    span: Span<'_>,
    admission: Admission,
) -> Result<Received<'_>, Error> {
    if span.len() != usize::from(metadata.msdu.end(false).length)
        || metadata.msdu.error_bitmap() != 0
        || metadata.msdu.status() & ((1 << 30) | (1 << 23) | (1 << 15)) != 0
    {
        return Err(Error::InvalidMetadata);
    }
    let format = Format::from_metadata(metadata);
    let (storage, length) = if format == Format::Raw {
        raw_header(span)?
    } else {
        captured_header(metadata)?
    };
    let frame = Frame::parse(&storage[..length]).map_err(|_| Error::InvalidHeader)?;
    let (header, mac) = checked_header(frame, metadata, admission)?;
    let policy = mac_admission(admission);
    if header.aggregate {
        mac.check_aggregate(policy)?;
    }
    if metadata.msdu.mesh() != (admission.role == Role::Mesh) {
        return Err(Error::MeshPolicy);
    }
    authenticate(metadata, admission, header)?;
    let payload = match format {
        Format::EthernetII | Format::Ethernet8023 => {
            ethernet_payload(span, format, metadata, admission, header)?
        }
        Format::Raw => raw_payload(
            span,
            metadata,
            admission.verified_cipher,
            header,
            length,
            mac,
        )?,
        Format::NativeWifi => native_payload(span, metadata, admission, header)?,
    };
    Ok(Received {
        format,
        header,
        payload,
        checksum_verified: checksum(metadata, format, payload),
        admission: policy,
        port: admission.port,
    })
}

impl<'a> Received<'a> {
    /// Unauthorized-WDS recovery can deliver only one actual EAPOL MSDU.
    /// Do not rely on an `EtherType` in a descriptor or allow an aggregate.
    pub(crate) fn single_eapol(self) -> Result<bool, Error> {
        if self.header.aggregate {
            return Ok(false);
        }
        let mut frames = self.deliveries(rx_data::AggregateFormat::Plain)?;
        let first = frames.next().transpose().map_err(Error::from)?;
        Ok(
            matches!(first, Some(rx_data::DeliveryFrame::Ethernet(frame)) if frame.header.protocol == 0x888e)
                && frames.next().is_none(),
        )
    }

    /// Fully validate the aggregate and apply the native MAC delivery policy.
    /// Mesh output remains in the forwarding domain rather than becoming
    /// ordinary Ethernet. The selected mesh length convention is retained
    /// by the returned delivery stream.
    ///
    /// # Errors
    /// Rejects invalid aggregate geometry and blocked single MSDUs.
    pub fn deliveries(
        self,
        format: rx_data::AggregateFormat,
    ) -> Result<rx_data::Delivery<'a>, Error> {
        Ok(match self.payload {
            Payload::Ethernet { header, body } => rx_data::Delivery::ethernet(
                Ethernet {
                    header,
                    payload: body,
                },
                self.port,
            )?,
            Payload::Wireless(data) => data.delivery(self.admission, format, self.port)?,
        })
    }
}
