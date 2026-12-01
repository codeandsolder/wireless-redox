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

pub const RFC1042: [u8; 6] = [0xaa, 0xaa, 3, 0, 0, 0];
pub const BRIDGE_TUNNEL: [u8; 6] = [0xaa, 0xaa, 3, 0, 0, 0xf8];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EthernetHeader {
    pub destination: [u8; 6],
    pub source: [u8; 6],
    /// The Ethernet type/length field in host byte order.
    pub protocol: u16,
}

impl EthernetHeader {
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
    pub header: EthernetHeader,
    pub payload: &'a [u8],
}

impl<'a> Ethernet<'a> {
    /// Strip RFC1042/Bridge-Tunnel encapsulation when appropriate. AARP and
    /// IPX in RFC1042 keep their LLC headers; Bridge-Tunnel permits both.
    /// Non-tunnel data keeps its complete LLC payload and a length field.
    ///
    /// # Errors
    /// The unencapsulated payload must fit the 16-bit Ethernet length field.
    pub fn from_msdu(
        destination: [u8; 6],
        source: [u8; 6],
        payload: &'a [u8],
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

/// Decode the six-byte SNAP encapsulation and `EtherType` if Linux would
/// translate it to Ethernet-II.
#[must_use = "the tunnel determines which octets to remove from the MSDU"]
pub fn tunnel(payload: &[u8]) -> Option<(u16, &[u8])> {
    let (header, remainder) = payload.split_first_chunk::<8>()?;
    Some((tunnel_header(*header)?, remainder))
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MeshAddresses {
    None,
    Source([u8; 6]),
    DestinationAndSource {
        destination: [u8; 6],
        source: [u8; 6],
    },
}

/// The mesh control field, before final Ethernet delivery. Forwarding logic
/// can still inspect TTL, sequence number and address extensions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MeshControl {
    pub flags: u8,
    pub ttl: u8,
    pub sequence: u32,
    pub addresses: MeshAddresses,
}

impl MeshControl {
    /// Decode the 6, 12 or 18 byte mesh control field.
    ///
    /// # Errors
    /// Rejects truncated control fields and reserved address-extension mode 3.
    pub fn parse(bytes: &[u8]) -> Result<(Self, &[u8]), Error> {
        let ([flags, ttl, s0, s1, s2, s3], remainder) = bytes
            .split_first_chunk::<6>()
            .ok_or(Error::TruncatedMeshControl)?;
        let (addresses, payload) = match flags & 3 {
            0 => (MeshAddresses::None, remainder),
            1 => {
                let (source, payload) = remainder
                    .split_first_chunk::<6>()
                    .ok_or(Error::TruncatedMeshControl)?;
                (MeshAddresses::Source(*source), payload)
            }
            2 => {
                let (destination, remainder) = remainder
                    .split_first_chunk::<6>()
                    .ok_or(Error::TruncatedMeshControl)?;
                let (source, payload) = remainder
                    .split_first_chunk::<6>()
                    .ok_or(Error::TruncatedMeshControl)?;
                (
                    MeshAddresses::DestinationAndSource {
                        destination: *destination,
                        source: *source,
                    },
                    payload,
                )
            }
            _ => return Err(Error::ReservedMeshAddressMode),
        };
        Ok((
            Self {
                flags: *flags,
                ttl: *ttl,
                sequence: u32::from_le_bytes([*s0, *s1, *s2, *s3]),
                addresses,
            },
            payload,
        ))
    }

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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Layout {
    Plain,
    Mesh(MeshLength),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    EmptyAggregate,
    TruncatedSubframeHeader,
    TruncatedSubframe,
    TruncatedMeshControl,
    ReservedMeshAddressMode,
    LengthOverflow,
    AggregationInjection,
    InvalidMeshLayout,
    AmbiguousMeshLayout,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Subframe<'a> {
    pub destination: [u8; 6],
    pub source: [u8; 6],
    pub mesh: Option<MeshControl>,
    /// Original MSDU payload, with per-subframe header, mesh control and
    /// padding removed; LLC/SNAP remains until final Ethernet delivery.
    pub payload: &'a [u8],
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
    bytes: &'a [u8],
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
fn reject_injection(bytes: &[u8], layout: Layout) -> Result<(), Error> {
    let offset = match layout {
        Layout::Plain => 0,
        Layout::Mesh(_) => {
            let flags = *bytes.first().ok_or(Error::EmptyAggregate)?;
            // Linux's injection test treats the reserved AE value like AE=0.
            // Actual mesh control decoding below rejects that reserved mode.
            mesh_control_len(flags).unwrap_or(6)
        }
    };
    if bytes.get(offset..offset + 6) == Some(RFC1042.as_slice()) {
        Err(Error::AggregationInjection)
    } else {
        Ok(())
    }
}

fn parse_one(bytes: &[u8], layout: Layout) -> Result<(Subframe<'_>, &[u8]), Error> {
    let (header, remainder) = bytes
        .split_first_chunk::<14>()
        .ok_or(Error::TruncatedSubframeHeader)?;
    let [d0, d1, d2, d3, d4, d5, s0, s1, s2, s3, s4, s5, hi, lo] = *header;
    let raw = match layout {
        Layout::Mesh(MeshLength::ExcludedLittleEndian) => u16::from_le_bytes([hi, lo]),
        _ => u16::from_be_bytes([hi, lo]),
    };
    let mut length = usize::from(raw);
    if matches!(
        layout,
        Layout::Mesh(MeshLength::ExcludedBigEndian | MeshLength::ExcludedLittleEndian)
    ) {
        length += mesh_control_len(*remainder.first().ok_or(Error::TruncatedMeshControl)?)?;
    }
    let (msdu, tail) = remainder
        .split_at_checked(length)
        .ok_or(Error::TruncatedSubframe)?;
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
        &[][..]
    } else {
        &tail[padding..]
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
    pub fn parse(bytes: &'a [u8], layout: Layout) -> Result<Self, Error> {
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
    pub fn detect_mesh(bytes: &'a [u8]) -> Result<Self, Error> {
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

    #[must_use = "retain the selected layout for subsequent aggregates from this peer"]
    pub const fn layout(self) -> Layout {
        self.layout
    }

    #[must_use = "the validated count bounds the required output storage"]
    pub const fn len(self) -> usize {
        self.count
    }

    #[must_use = "a validated aggregate contains at least one subframe"]
    pub const fn is_empty(self) -> bool {
        self.count == 0
    }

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
    remaining: &'a [u8],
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
