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
    msdu::{EthernetHeader, tunnel_header},
    scatter::{self, Span},
};
use wireless_mac80211::{
    rx_data::{self, Role},
    rx_fragments::raw::Cipher,
};

use crate::rx_compact::{self, Metadata};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Extent(scatter::Error),
    Mac(rx_data::Error),
    InvalidMetadata,
    InvalidHeader,
    InvalidEthernet,
    WrongPeer,
    WrongCipher,
    Unauthenticated,
    FourAddress,
    DuplicateMulticast,
    InvalidFragment,
    LegacyAggregate,
    ClosedPort,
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
    pub peer_id: u16,
    pub transmitter: [u8; 6],
    pub role: Role,
    pub local: [u8; 6],
    pub four_address: bool,
    pub direct_link_peer: bool,
    pub authorized: bool,
    pub verified_cipher: Cipher,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Format {
    Raw,
    NativeWifi,
    EthernetII,
    Ethernet8023,
}

impl Format {
    const fn from_metadata(metadata: Metadata) -> Self {
        match metadata.msdu.decap() {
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
    pub control: FrameControl,
    pub addresses: Addresses,
    pub sequence: u16,
    pub tid: Option<u8>,
    pub aggregate: bool,
}

/// Hardware Ethernet data is already decapsulated; wireless data still
/// needs generic MSDU/A-MSDU/mesh admission. Payload excludes the
/// hardware Ethernet/802.11 header and raw crypto/FCS overhead.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Payload<'a> {
    Ethernet {
        header: EthernetHeader,
        body: Span<'a>,
    },
    Wireless {
        header: WirelessHeader,
        body: Span<'a>,
        mesh: bool,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Received<'a> {
    pub format: Format,
    pub header: WirelessHeader,
    payload: Payload<'a>,
    pub checksum_verified: bool,
    authorized: bool,
}

fn captured_header(metadata: Metadata) -> Result<([u8; 36], usize), Error> {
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
) -> Result<WirelessHeader, Error> {
    let addresses = rx_data::check_header(frame, admission.role, admission.local)?;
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
    Ok(WirelessHeader {
        control,
        addresses,
        sequence: sequence.sequence().get(),
        tid,
        aggregate,
    })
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
    if header.aggregate {
        if matches!(cipher, Cipher::Tkip | Cipher::TkipMichael) {
            return Err(Error::LegacyAggregate);
        }
        if header.addresses.receiver[0] & 1 != 0 {
            return Err(Error::InvalidHeader);
        }
    }
    Ok(())
}

fn raw_header(span: Span<'_>) -> Result<([u8; 36], usize), Error> {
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
    let wire = span.read::<14>(0)?;
    let destination = wire[..6].try_into().map_err(|_| Error::InvalidEthernet)?;
    let source = wire[6..12].try_into().map_err(|_| Error::InvalidEthernet)?;
    let field = u16::from_be_bytes([wire[12], wire[13]]);
    let body = span.range(14, span.len() - 14)?;
    let (protocol, body) = if format == Format::Ethernet8023 {
        if field > 1500 || usize::from(field) > body.len() {
            return Err(Error::InvalidEthernet);
        }
        llc(body.range(0, usize::from(field))?)?
    } else {
        if field < 1536 {
            return Err(Error::InvalidEthernet);
        }
        (field, body)
    };
    Ok((
        EthernetHeader {
            destination,
            source,
            protocol,
        },
        body,
    ))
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
            return Err(Error::InvalidEthernet);
        }
    } else if destination != header.addresses.destination || source != header.addresses.source {
        return Err(Error::InvalidEthernet);
    }
    Ok(())
}

fn llc(span: Span<'_>) -> Result<(u16, Span<'_>), Error> {
    if let Ok(prefix) = span.read::<8>(0)
        && let Some(protocol) = tunnel_header(prefix)
    {
        Ok((protocol, span.range(8, span.len() - 8)?))
    } else {
        let length = u16::try_from(span.len()).map_err(|_| Error::InvalidEthernet)?;
        Ok((length, span))
    }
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
    check_port(admission.authorized, ethernet.protocol)?;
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
    Ok(Payload::Wireless {
        header,
        body: span.range(offset, length)?,
        mesh: metadata.msdu.mesh(),
    })
}

fn native_payload(
    span: Span<'_>,
    metadata: Metadata,
    admission: Admission,
    header: WirelessHeader,
) -> Result<Payload<'_>, Error> {
    let (native, native_len) = raw_header(span)?;
    let native = Frame::parse(&native[..native_len]).map_err(|_| Error::InvalidHeader)?;
    let addresses = rx_data::check_header(native, admission.role, admission.local)?;
    if addresses.transmitter != header.addresses.transmitter
        || native.control().is_to_ds() != header.control.is_to_ds()
        || native.control().is_from_ds() != header.control.is_from_ds()
    {
        return Err(Error::InvalidHeader);
    }
    validate_subframe(header, admission, addresses.destination, addresses.source)?;
    let body = span.range(native_len, span.len() - native_len)?;
    if metadata.msdu.mesh() {
        return Ok(Payload::Wireless {
            header: WirelessHeader {
                addresses,
                aggregate: false,
                ..header
            },
            body,
            mesh: true,
        });
    }
    let (protocol, body) = llc(body)?;
    check_port(admission.authorized, protocol)?;
    Ok(Payload::Ethernet {
        header: EthernetHeader {
            destination: addresses.destination,
            source: addresses.source,
            protocol,
        },
        body,
    })
}

const fn check_port(authorized: bool, protocol: u16) -> Result<(), Error> {
    if !authorized && protocol != 0x888e {
        Err(Error::ClosedPort)
    } else {
        Ok(())
    }
}

const fn checksum(metadata: Metadata, format: Format, payload: Payload<'_>) -> bool {
    let Payload::Ethernet { header, .. } = payload else {
        return false;
    };
    if !matches!(format, Format::EthernetII | Format::Ethernet8023) {
        return false;
    }
    let protocol = metadata.msdu.protocol();
    let version = (protocol >> 10) & 3;
    matches!((header.protocol, version), (0x0800, 1) | (0x86dd, 2))
        && matches!((protocol >> 12) & 3, 1 | 2)
        && protocol & (1 << 14) == 0
        && protocol & (1 << 19) != 0
        && protocol & (1 << 21) != 0
        && !metadata.msdu.ip_checksum_failed()
        && !metadata.msdu.l4_checksum_failed()
}

/// Normalize the exact packet span returned by the RX assembler.
///
/// # Errors
/// Rejects invalid geometry, hardware errors, unadmitted protected data,
/// wrong peer/address routing or malformed encapsulation. Unauthenticated
/// management/control/monitor frames belong to a separate receive path.
pub fn normalize(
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
    let header = checked_header(frame, metadata, admission)?;
    authenticate(metadata, admission, header)?;
    let payload = match format {
        Format::EthernetII | Format::Ethernet8023 => {
            ethernet_payload(span, format, metadata, admission, header)?
        }
        Format::Raw => raw_payload(span, metadata, admission.verified_cipher, header, length)?,
        Format::NativeWifi => native_payload(span, metadata, admission, header)?,
    };
    Ok(Received {
        format,
        header,
        payload,
        checksum_verified: checksum(metadata, format, payload),
        authorized: admission.authorized,
    })
}

impl<'a> Received<'a> {
    #[must_use = "send wireless aggregate and mesh bodies through native MAC admission"]
    pub const fn wireless(self) -> Option<(WirelessHeader, Span<'a>, bool)> {
        match self.payload {
            Payload::Wireless { header, body, mesh } => Some((header, body, mesh)),
            Payload::Ethernet { .. } => None,
        }
    }

    /// Decapsulate a single non-mesh MSDU, applying the controlled port
    /// after LLC/SNAP classification. Aggregates retain wireless semantics
    /// for the native MAC's subframe policy, not a direct Ethernet path.
    ///
    /// # Errors
    /// Rejects mesh/aggregate data and frames blocked by the current port.
    pub fn single_ethernet(self) -> Result<(EthernetHeader, Span<'a>), Error> {
        let (header, body) = match self.payload {
            Payload::Ethernet { header, body } => (header, body),
            Payload::Wireless { header, body, mesh } => {
                if mesh || header.aggregate {
                    return Err(Error::MeshPolicy);
                }
                let (protocol, body) = llc(body)?;
                (
                    EthernetHeader {
                        destination: header.addresses.destination,
                        source: header.addresses.source,
                        protocol,
                    },
                    body,
                )
            }
        };
        check_port(self.authorized, header.protocol)?;
        Ok((header, body))
    }
}
