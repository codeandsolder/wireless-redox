// SPDX-License-Identifier: GPL-2.0-only
// Derived from Linux net/wireless/util.c; see docs/reference.md.
// Copyright 2007-2009 Johannes Berg
// Copyright 2013-2014 Intel Mobile Communications GmbH
// Copyright 2017 Intel Deutschland GmbH
// Copyright (C) 2018-2023, 2025-2026 Intel Corporation
//! Borrowed MSDU, A-MSDU and mesh control decoding.
//!
//! Validate a complete aggregate before exposing any of its subframes.
//! All payloads remain borrowed from the original MPDU: the kernel packet
//! owner can subsequently split or share backing storage without copying.

use crate::scatter::Span;

/// Six-byte RFC 1042 LLC/SNAP encapsulation prefix.
pub const RFC1042: [u8; 6] = [0xaa, 0xaa, 3, 0, 0, 0];
/// Six-byte bridge-tunnel LLC/SNAP encapsulation prefix.
pub const BRIDGE_TUNNEL: [u8; 6] = [0xaa, 0xaa, 3, 0, 0, 0xf8];

/// Ethernet header with decoded addresses and host-endian type/length.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EthernetHeader {
    /// Final Ethernet destination address.
    pub destination: [u8; 6],
    /// Original Ethernet source address.
    pub source: [u8; 6],
    /// The Ethernet type/length field in host byte order.
    pub protocol: u16,
}

impl EthernetHeader {
    /// Encode the 14-byte Ethernet header in network byte order.
    #[must_use = "prepend this header to the borrowed Ethernet payload"]
    pub const fn to_wire(self) -> [u8; 14] {
        let [d0, d1, d2, d3, d4, d5] = self.destination;
        let [s0, s1, s2, s3, s4, s5] = self.source;
        let [p0, p1] = self.protocol.to_be_bytes();
        [d0, d1, d2, d3, d4, d5, s0, s1, s2, s3, s4, s5, p0, p1]
    }
}

/// A decapsulated Ethernet frame represented by a header and original payload.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ethernet<'a> {
    /// Decoded Ethernet header to prepend to the retained payload.
    pub header: EthernetHeader,
    /// Borrowed Ethernet payload, possibly spread across input segments.
    pub payload: Span<'a>,
}

impl<'a> Ethernet<'a> {
    /// Decode an already-translated Ethernet frame without copying data.
    ///
    /// Ethernet-II keeps its `EtherType`. IEEE 802.3 length framing bounds
    /// the LLC body (excluding padding) and uses the ordinary SNAP decoder.
    ///
    /// # Errors
    /// Truncated header/body or reserved type/length field.
    pub fn from_wire(bytes: Span<'a>) -> Result<Self, Error> {
        let [d0, d1, d2, d3, d4, d5, s0, s1, s2, s3, s4, s5, hi, lo] =
            bytes.read(0).map_err(|_| Error::TruncatedSubframeHeader)?;
        let destination = [d0, d1, d2, d3, d4, d5];
        let source = [s0, s1, s2, s3, s4, s5];
        let protocol = u16::from_be_bytes([hi, lo]);
        let payload = bytes.suffix(14).map_err(|_| Error::TruncatedSubframe)?;
        match protocol {
            0..=1500 => Self::from_msdu(
                destination,
                source,
                payload
                    .range(0, usize::from(protocol))
                    .map_err(|_| Error::TruncatedSubframe)?,
            ),
            1536..=u16::MAX => Ok(Self {
                header: EthernetHeader {
                    destination,
                    source,
                    protocol,
                },
                payload,
            }),
            _ => Err(Error::EthernetTypeLength),
        }
    }

    /// Strip RFC1042/Bridge-Tunnel encapsulation when appropriate. AARP and
    /// IPX in RFC1042 keep their LLC headers; Bridge-Tunnel permits both.
    /// Non-tunnel data keeps its complete LLC payload and a length field.
    ///
    /// # Errors
    /// The unencapsulated payload must fit the 16-bit Ethernet length field.
    pub fn from_msdu(
        destination: [u8; 6],
        source: [u8; 6],
        payload: Span<'a>,
    ) -> Result<Self, Error> {
        let (protocol, payload) = if let Some((protocol, remainder)) = tunnel(payload) {
            (protocol, remainder)
        } else {
            (
                u16::try_from(payload.len()).map_err(|_| Error::LengthOverflow)?,
                payload,
            )
        };
        Ok(Self {
            header: EthernetHeader {
                destination,
                source,
                protocol,
            },
            payload,
        })
    }
}

/// A checked in-place Ethernet header rewrite for an exclusive linear
/// receive allocation. The payload does not move.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinearEthernet {
    header: EthernetHeader,
    start: usize,
    end: usize,
}

/// Failure to locate or rewrite an Ethernet frame in linear storage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinearError {
    /// A scattered payload cannot be exposed as one linear range.
    Scattered,
    /// The decoded payload is outside the original backing allocation.
    UnrelatedPayload,
    /// The backing has no space for an Ethernet header before the payload.
    Headroom,
    /// The supplied mutable backing is too short for the checked range.
    Extent,
}

impl LinearEthernet {
    /// Locate the decoded frame in its original initialized backing.
    ///
    /// # Errors
    /// Requires a contiguous payload within the backing allocation and
    /// room for an Ethernet header immediately before it. Empty payloads
    /// have no backing identity and use the end of the given allocation.
    pub fn new(frame: Ethernet<'_>, backing: &[u8]) -> Result<Self, LinearError> {
        let payload = frame.payload.contiguous().ok_or(LinearError::Scattered)?;
        let offset = if payload.is_empty() {
            backing.len()
        } else {
            payload
                .as_ptr()
                .addr()
                .checked_sub(backing.as_ptr().addr())
                .ok_or(LinearError::UnrelatedPayload)?
        };
        let end = offset
            .checked_add(payload.len())
            .filter(|end| *end <= backing.len())
            .ok_or(LinearError::UnrelatedPayload)?;
        let start = offset.checked_sub(14).ok_or(LinearError::Headroom)?;
        Ok(Self {
            header: frame.header,
            start,
            end,
        })
    }

    /// The decoded replacement Ethernet header.
    #[must_use = "write the checked header at the planned range start"]
    pub const fn header(self) -> EthernetHeader {
        self.header
    }

    /// The range includes only the Ethernet header and decoded payload.
    #[must_use = "publish only the original decoded Ethernet extent"]
    pub const fn range(self) -> core::ops::Range<usize> {
        self.start..self.end
    }

    /// Rewrite the discarded prefix after every immutable payload borrow
    /// has ended. The caller retains the original exclusive allocation.
    ///
    /// # Errors
    /// Rejects a backing extent too short for the original plan without
    /// modifying any bytes.
    pub fn apply(self, backing: &mut [u8]) -> Result<(), LinearError> {
        let frame = backing.get_mut(self.range()).ok_or(LinearError::Extent)?;
        frame[..14].copy_from_slice(&self.header.to_wire());
        Ok(())
    }
}

/// Decode the six-byte SNAP encapsulation and `EtherType` if Linux would
/// translate it to Ethernet-II.
#[must_use = "the tunnel determines which octets to remove from the MSDU"]
pub fn tunnel(payload: Span<'_>) -> Option<(u16, Span<'_>)> {
    Some((
        tunnel_header(payload.read(0).ok()?)?,
        payload.suffix(8).ok()?,
    ))
}

/// Classify a complete LLC/SNAP prefix independently of packet storage.
#[must_use = "preserve non-tunnel LLC payloads"]
pub const fn tunnel_header(header: [u8; 8]) -> Option<u16> {
    let [p0, p1, p2, p3, p4, p5, hi, lo] = header;
    let protocol = u16::from_be_bytes([hi, lo]);
    if p0 == 0xaa
        && p1 == 0xaa
        && p2 == 3
        && p3 == 0
        && p4 == 0
        && (p5 == 0xf8 || (p5 == 0 && !matches!(protocol, 0x80f3 | 0x8137)))
    {
        Some(protocol)
    } else {
        None
    }
}

/// Address extensions carried by a decoded mesh control field.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MeshAddresses {
    /// No address extension octets.
    None,
    /// One extended source address.
    Source([u8; 6]),
    /// Extended destination and source addresses.
    DestinationAndSource {
        /// Final destination supplied by mesh address extension.
        destination: [u8; 6],
        /// Original source supplied by mesh address extension.
        source: [u8; 6],
    },
}

/// The mesh control field, before final Ethernet delivery. Forwarding logic
/// can still inspect TTL, sequence number and address extensions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MeshControl {
    /// Raw mesh control flags.
    pub flags: u8,
    /// Remaining mesh time to live.
    pub ttl: u8,
    /// Mesh sequence number.
    pub sequence: u32,
    /// Address extension fields decoded from the mesh flags.
    pub addresses: MeshAddresses,
}

impl MeshControl {
    /// Decode the 6, 12 or 18 byte mesh control field.
    ///
    /// # Errors
    /// Rejects truncated control fields and reserved address-extension mode 3.
    pub fn parse(bytes: Span<'_>) -> Result<(Self, Span<'_>), Error> {
        let [flags, ttl, s0, s1, s2, s3] =
            bytes.read(0).map_err(|_| Error::TruncatedMeshControl)?;
        let addresses = match flags & 3 {
            0 => MeshAddresses::None,
            1 => MeshAddresses::Source(bytes.read(6).map_err(|_| Error::TruncatedMeshControl)?),
            2 => MeshAddresses::DestinationAndSource {
                destination: bytes.read(6).map_err(|_| Error::TruncatedMeshControl)?,
                source: bytes.read(12).map_err(|_| Error::TruncatedMeshControl)?,
            },
            _ => return Err(Error::ReservedMeshAddressMode),
        };
        let header = Self {
            flags,
            ttl,
            sequence: u32::from_le_bytes([s0, s1, s2, s3]),
            addresses,
        };
        let payload = bytes
            .suffix(header.header_len())
            .map_err(|_| Error::TruncatedMeshControl)?;
        Ok((header, payload))
    }

    /// Length in bytes of the complete mesh control field.
    #[must_use = "the mesh header length determines the payload position"]
    pub const fn header_len(self) -> usize {
        match self.addresses {
            MeshAddresses::None => 6,
            MeshAddresses::Source(_) => 12,
            MeshAddresses::DestinationAndSource { .. } => 18,
        }
    }

    /// Final Ethernet address roles after mesh forwarding is complete.
    #[must_use = "apply mesh address extensions at final delivery"]
    pub const fn ethernet_addresses(
        self,
        destination: [u8; 6],
        source: [u8; 6],
    ) -> ([u8; 6], [u8; 6]) {
        match self.addresses {
            MeshAddresses::None => (destination, source),
            MeshAddresses::Source(source) => (destination, source),
            MeshAddresses::DestinationAndSource {
                destination,
                source,
            } => (destination, source),
        }
    }
}

/// Length-field conventions encountered in mesh aggregation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MeshLength {
    /// Big endian, with the mesh control field included in the length.
    Included,
    /// Big endian, with the mesh control field excluded.
    ExcludedBigEndian,
    /// Little endian, with the mesh control field excluded.
    ExcludedLittleEndian,
}

/// Aggregate interpretation selected after validating the complete payload.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Layout {
    /// Ordinary non-mesh A-MSDU layout.
    Plain,
    /// Mesh layout with the specified length convention.
    Mesh(MeshLength),
}

/// Failure to decode or safely decapsulate an MSDU aggregate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Aggregate contains no subframes.
    EmptyAggregate,
    /// Remaining bytes cannot hold a complete subframe header.
    TruncatedSubframeHeader,
    /// Subframe payload or required padding exceeds the aggregate.
    TruncatedSubframe,
    /// Mesh control fields are truncated.
    TruncatedMeshControl,
    /// Mesh address-extension mode is reserved.
    ReservedMeshAddressMode,
    /// Length arithmetic or Ethernet length conversion overflowed.
    LengthOverflow,
    /// Ethernet type/length lies in the reserved interval.
    EthernetTypeLength,
    /// Single MSDU encapsulation would be misinterpreted as an aggregate.
    AggregationInjection,
    /// No supported mesh length convention validates the complete aggregate.
    InvalidMeshLayout,
    /// Multiple mesh conventions validate with different interpretations.
    AmbiguousMeshLayout,
}

/// Decoded aggregate subframe with borrowed MSDU data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Subframe<'a> {
    /// Destination address in the subframe header.
    pub destination: [u8; 6],
    /// Source address in the subframe header.
    pub source: [u8; 6],
    /// Optional mesh control decoded before final delivery.
    pub mesh: Option<MeshControl>,
    /// Original MSDU payload, with per-subframe header, mesh control and
    /// padding removed; LLC/SNAP remains until final Ethernet delivery.
    pub payload: Span<'a>,
}

impl<'a> Subframe<'a> {
    /// Convert this subframe to Ethernet after any mesh forwarding.
    ///
    /// # Errors
    /// The unencapsulated payload must fit the Ethernet length field.
    pub fn ethernet(self) -> Result<Ethernet<'a>, Error> {
        let (destination, source) = self.mesh.map_or((self.destination, self.source), |mesh| {
            mesh.ethernet_addresses(self.destination, self.source)
        });
        Ethernet::from_msdu(destination, source, self.payload)
    }
}

/// A completely length-validated, injection-checked aggregate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Aggregate<'a> {
    bytes: Span<'a>,
    layout: Layout,
    count: usize,
}

const fn mesh_control_len(flags: u8) -> Result<usize, Error> {
    match flags & 3 {
        0 => Ok(6),
        1 => Ok(12),
        2 => Ok(18),
        _ => Err(Error::ReservedMeshAddressMode),
    }
}

// Detect the single-MSDU reinterpretation before parsing the first aggregate
// header. Mesh frames place the SNAP marker after their variable control field.
fn reject_injection(bytes: Span<'_>, layout: Layout) -> Result<(), Error> {
    let offset = match layout {
        Layout::Plain => 0,
        Layout::Mesh(_) => {
            let [flags] = bytes.read(0).map_err(|_| Error::EmptyAggregate)?;
            // Linux's injection test treats the reserved AE value like AE=0.
            // Actual mesh control decoding below rejects that reserved mode.
            mesh_control_len(flags).unwrap_or(6)
        }
    };
    if bytes.read::<6>(offset) == Ok(RFC1042) {
        Err(Error::AggregationInjection)
    } else {
        Ok(())
    }
}

fn parse_one(bytes: Span<'_>, layout: Layout) -> Result<(Subframe<'_>, Span<'_>), Error> {
    let [d0, d1, d2, d3, d4, d5, s0, s1, s2, s3, s4, s5, hi, lo] =
        bytes.read(0).map_err(|_| Error::TruncatedSubframeHeader)?;
    let remainder = bytes
        .suffix(14)
        .map_err(|_| Error::TruncatedSubframeHeader)?;
    let raw = match layout {
        Layout::Mesh(MeshLength::ExcludedLittleEndian) => u16::from_le_bytes([hi, lo]),
        _ => u16::from_be_bytes([hi, lo]),
    };
    let mut length = usize::from(raw);
    if matches!(
        layout,
        Layout::Mesh(MeshLength::ExcludedBigEndian | MeshLength::ExcludedLittleEndian)
    ) {
        let [flags] = remainder.read(0).map_err(|_| Error::TruncatedMeshControl)?;
        length += mesh_control_len(flags)?;
    }
    let msdu = remainder
        .range(0, length)
        .map_err(|_| Error::TruncatedSubframe)?;
    let tail = remainder
        .suffix(length)
        .map_err(|_| Error::TruncatedSubframe)?;
    let (mesh, payload) = if matches!(layout, Layout::Mesh(_)) {
        let (mesh, payload) = MeshControl::parse(msdu)?;
        (Some(mesh), payload)
    } else {
        (None, msdu)
    };
    let padding = (4 - ((14 + length) & 3)) & 3;
    // The final subframe needs no padding. Accept up to its alignment padding
    // as Linux does, but never interpret those trailing octets as payload.
    let next = if tail.len() <= padding {
        Span::linear(&[])
    } else {
        tail.suffix(padding).map_err(|_| Error::TruncatedSubframe)?
    };
    Ok((
        Subframe {
            destination: [d0, d1, d2, d3, d4, d5],
            source: [s0, s1, s2, s3, s4, s5],
            mesh,
            payload,
        },
        next,
    ))
}

impl<'a> Aggregate<'a> {
    /// Check the entire aggregate before permitting iteration.
    ///
    /// # Errors
    /// Rejects empty aggregates, aggregation injection, malformed lengths and
    /// mesh control fields, including faults in the final subframe.
    pub fn parse(bytes: Span<'a>, layout: Layout) -> Result<Self, Error> {
        if bytes.is_empty() {
            return Err(Error::EmptyAggregate);
        }
        reject_injection(bytes, layout)?;
        let mut count = 0;
        let mut remaining = bytes;
        while !remaining.is_empty() {
            let (_, next) = parse_one(remaining, layout)?;
            count += 1;
            remaining = next;
        }
        Ok(Self {
            bytes,
            layout,
            count,
        })
    }

    /// Determine a previously unknown peer's mesh length convention.
    ///
    /// # Errors
    /// Rejects injection and aggregates for which no unique layout validates.
    /// Do not guess on ambiguous data; use the established peer convention.
    pub fn detect_mesh(bytes: Span<'a>) -> Result<Self, Error> {
        if bytes.is_empty() {
            return Err(Error::EmptyAggregate);
        }
        reject_injection(bytes, Layout::Mesh(MeshLength::Included))?;
        let mut found = None;
        for layout in [
            MeshLength::Included,
            MeshLength::ExcludedBigEndian,
            MeshLength::ExcludedLittleEndian,
        ] {
            if let Ok(aggregate) = Self::parse(bytes, Layout::Mesh(layout)) {
                if found.is_some() {
                    return Err(Error::AmbiguousMeshLayout);
                }
                found = Some(aggregate);
            }
        }
        found.ok_or(Error::InvalidMeshLayout)
    }

    /// Return the validated aggregate layout.
    #[must_use = "retain the selected layout for subsequent aggregates from this peer"]
    pub const fn layout(self) -> Layout {
        self.layout
    }

    /// Number of subframes in the completely validated aggregate.
    #[must_use = "the validated count bounds the required output storage"]
    pub const fn len(self) -> usize {
        self.count
    }

    /// Whether the aggregate contains no subframes.
    #[must_use = "a validated aggregate contains at least one subframe"]
    pub const fn is_empty(self) -> bool {
        self.count == 0
    }

    /// Iterate over validated subframes without allocating or copying payloads.
    #[must_use = "iterate only after validating the complete aggregate"]
    pub const fn subframes(self) -> Subframes<'a> {
        Subframes {
            remaining: self.bytes,
            layout: self.layout,
            count: self.count,
        }
    }
}

/// Iteration over an immutable, previously validated aggregate.
#[derive(Clone, Debug)]
pub struct Subframes<'a> {
    remaining: Span<'a>,
    layout: Layout,
    count: usize,
}

impl<'a> Iterator for Subframes<'a> {
    type Item = Subframe<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.count == 0 {
            return None;
        }
        // The only constructor validates the same immutable slice and layout.
        // No malformed input can cause a partial delivery after validation.
        let (subframe, next) = parse_one(self.remaining, self.layout).ok()?;
        self.remaining = next;
        self.count -= 1;
        Some(subframe)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.count, Some(self.count))
    }
}

impl ExactSizeIterator for Subframes<'_> {}
impl core::iter::FusedIterator for Subframes<'_> {}

/// LLC/SNAP prefix required when recovering a translated Ethernet payload.
///
/// AARP and IPX use bridge-tunnel encapsulation; IEEE 802.3 length fields
/// already precede LLC data and must not be encoded as an `EtherType`.
#[must_use = "prepend the matching LLC/SNAP prefix only for Ethernet-II"]
pub const fn encapsulation_prefix(protocol: u16) -> Option<[u8; 6]> {
    match protocol {
        0x80f3 | 0x8137 => Some(BRIDGE_TUNNEL),
        0x0600..=u16::MAX => Some(RFC1042),
        _ => None,
    }
}
