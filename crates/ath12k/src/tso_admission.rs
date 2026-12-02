// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (c) 2018-2021 The Linux Foundation. All rights reserved.
// Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
//! Pre-DMA admission of Ethernet TCP segmentation offload.
//!
//! The native packet boundary checks actual bytes and fragment geometry
//! before charging airtime or acquiring DMA resources. The policy follows
//! Wave 7 patch 779; kernel-specific GSO flags are translated into this
//! typed interface by the packet adapter.

use core::num::NonZeroU16;

use crate::tcl::{self, Buffer, Headers, Ip, Mapping, TsoPlan};

/// TCP segmentation mode selected by the packet adapter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    /// Segment `IPv4` TCP traffic.
    Tcp4 {
        /// Keep the IPv4 identification unchanged.
        fixed_id: bool,
        /// Enable accurate ECN handling.
        accecn: bool,
    },
    /// Segment `IPv6` TCP traffic.
    Tcp6 {
        /// Enable accurate ECN handling.
        accecn: bool,
    },
}

/// The adapter reports unsupported packet shape explicitly; none of these
/// shapes can be submitted through this hardware TSO path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Shape {
    /// Ordinary Ethernet packet.
    Ethernet,
    /// Encapsulated packet.
    Encapsulated,
    /// Packet represented using a fragment list.
    FragmentList,
    /// Packet with accelerated VLAN metadata.
    AcceleratedVlan,
}

/// Validated partial checksum geometry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PartialChecksum {
    /// Offset of the checksummed transport header.
    pub start: u16,
    /// Checksum field offset relative to its start.
    pub offset: u16,
}

/// Narrowed metadata for TCP segmentation admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Metadata {
    /// Selected TCP segmentation mode.
    pub mode: Mode,
    /// Original packet shape.
    pub shape: Shape,
    /// Partial checksum geometry if supplied.
    pub checksum: Option<PartialChecksum>,
    /// Network header offset from packet base.
    pub network: u16,
    /// Transport header offset from packet base.
    pub transport: u16,
    /// Nonzero maximum segment payload size.
    pub mss: NonZeroU16,
    /// Nonzero number of segments reported by the adapter.
    pub segments: NonZeroU16,
}

/// Linux 6.18 skb GSO metadata, before narrowing offsets or interpreting
/// the kernel's TCP segmentation flags. Unknown flags are never ignored.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinuxGso {
    /// Original Linux GSO flags.
    pub flags: u32,
    /// Original packet shape.
    pub shape: Shape,
    /// Whether checksum state is partial.
    pub partial: bool,
    /// Signed network header offset.
    pub network: i32,
    /// Signed transport header offset.
    pub transport: i32,
    /// Signed checksum start offset.
    pub checksum_start: i32,
    /// Checksum field offset relative to start.
    pub checksum_offset: u16,
    /// Maximum segment payload size.
    pub mss: u16,
    /// Number of segments reported by Linux.
    pub segments: u16,
}

impl TryFrom<LinuxGso> for Metadata {
    type Error = Error;

    fn try_from(value: LinuxGso) -> Result<Self, Error> {
        // include/linux/skbuff.h, Linux 6.18.64; downstream patch 779.
        const TCP4: u32 = 1;
        const ECN: u32 = 1 << 2;
        const FIXED_ID_LEGACY: u32 = 1 << 3;
        const TCP6: u32 = 1 << 4;
        const ACCECN: u32 = 1 << 19;
        const FIXED_ID: u32 = 1 << 30;
        const ALLOWED: u32 = TCP4 | TCP6 | ECN | FIXED_ID_LEGACY | FIXED_ID | ACCECN;
        if value.flags & !ALLOWED != 0 || value.shape != Shape::Ethernet {
            return Err(Error::UnsupportedShape);
        }
        let accecn = value.flags & ACCECN != 0;
        let mode = match value.flags & (TCP4 | TCP6) {
            TCP4 => Mode::Tcp4 {
                fixed_id: value.flags & (FIXED_ID | FIXED_ID_LEGACY) != 0,
                accecn,
            },
            TCP6 => Mode::Tcp6 { accecn },
            _ => return Err(Error::UnsupportedShape),
        };
        if !value.partial {
            return Err(Error::InvalidChecksum);
        }
        Ok(Self {
            mode,
            shape: value.shape,
            checksum: Some(PartialChecksum {
                start: u16::try_from(value.checksum_start).map_err(|_| Error::InvalidChecksum)?,
                offset: value.checksum_offset,
            }),
            network: u16::try_from(value.network).map_err(|_| Error::InvalidNetwork)?,
            transport: u16::try_from(value.transport).map_err(|_| Error::InvalidTcp)?,
            mss: NonZeroU16::new(value.mss).ok_or(tcl::Error::InvalidSegmentCount)?,
            segments: NonZeroU16::new(value.segments).ok_or(tcl::Error::InvalidSegmentCount)?,
        })
    }
}

/// Actual hardware ring geometry and shared header allocation capacity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    /// Actual TCL ring entry count.
    pub ring_entries: u32,
    /// Capacity in bytes of the shared header allocation.
    pub header_capacity: u32,
}

/// TCP segmentation admission or mapping failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Unsupported packet shape or segmentation flags.
    UnsupportedShape,
    /// Missing or invalid partial checksum geometry.
    InvalidChecksum,
    /// Invalid Ethernet header.
    InvalidEthernet,
    /// Invalid network header or offsets.
    InvalidNetwork,
    /// Invalid TCP header or offsets.
    InvalidTcp,
    /// Shared header exceeds available capacity.
    HeaderCapacity,
    /// Segments exceed ring capacity.
    RingCapacity,
    /// Actual mappings differ from the admitted scatter geometry.
    MappingMismatch,
    /// Invalid hardware segmentation geometry.
    Geometry(tcl::Error),
}

impl From<tcl::Error> for Error {
    fn from(error: tcl::Error) -> Self {
        Self::Geometry(error)
    }
}

fn ethernet(head: &[u8], network: usize) -> Result<u16, Error> {
    let header = head.first_chunk::<14>().ok_or(Error::InvalidEthernet)?;
    if header[0] & 1 != 0 {
        return Err(Error::InvalidEthernet);
    }
    let mut protocol = u16::from_be_bytes([header[12], header[13]]);
    let mut offset = 14;
    while matches!(protocol, 0x8100 | 0x88a8) {
        let end = offset + 4;
        if end > network {
            return Err(Error::InvalidEthernet);
        }
        let vlan = head
            .get(offset..end)
            .and_then(|bytes| bytes.first_chunk::<4>())
            .ok_or(Error::InvalidEthernet)?;
        protocol = u16::from_be_bytes([vlan[2], vlan[3]]);
        offset = end;
    }
    if offset != network {
        return Err(Error::InvalidEthernet);
    }
    Ok(protocol)
}

fn network_header(bytes: &[u8], protocol: u16, mode: Mode) -> Result<(Ip, bool), Error> {
    match mode {
        Mode::Tcp4 { fixed_id, accecn } => {
            let ip = bytes.first_chunk::<20>().ok_or(Error::InvalidNetwork)?;
            let ihl = usize::from(ip[0] & 15) * 4;
            if protocol != 0x0800
                || ip[0] >> 4 != 4
                || ihl < 20
                || ihl != bytes.len()
                || ip[9] != 6
                || u16::from_be_bytes([ip[6], ip[7]]) & 0x3fff != 0
            {
                return Err(Error::InvalidNetwork);
            }
            Ok((
                Ip::V4 {
                    identification: u16::from_be_bytes([ip[4], ip[5]]),
                    fixed_id,
                },
                accecn,
            ))
        }
        Mode::Tcp6 { accecn } => {
            let ip = bytes.first_chunk::<40>().ok_or(Error::InvalidNetwork)?;
            if protocol != 0x86dd || ip[0] >> 4 != 6 || bytes.len() != 40 || ip[6] != 6 {
                return Err(Error::InvalidNetwork);
            }
            Ok((Ip::V6, accecn))
        }
    }
}

fn parse_headers(head: &[u8], metadata: Metadata) -> Result<Headers, Error> {
    if metadata.shape != Shape::Ethernet {
        return Err(Error::UnsupportedShape);
    }
    if metadata.checksum
        != Some(PartialChecksum {
            start: metadata.transport,
            offset: 16,
        })
    {
        return Err(Error::InvalidChecksum);
    }
    let network = usize::from(metadata.network);
    let transport = usize::from(metadata.transport);
    let protocol = ethernet(head, network)?;
    let network_bytes = head.get(network..transport).ok_or(Error::InvalidNetwork)?;
    let (ip, accecn) = network_header(network_bytes, protocol, metadata.mode)?;
    let tcp = head
        .get(transport..)
        .and_then(|bytes| bytes.first_chunk::<20>())
        .ok_or(Error::InvalidTcp)?;
    let tcp_bytes = u16::from(tcp[12] >> 4) * 4;
    let end = metadata
        .transport
        .checked_add(tcp_bytes)
        .ok_or(Error::InvalidTcp)?;
    if tcp_bytes < 20 || usize::from(end) > head.len() {
        return Err(Error::InvalidTcp);
    }
    Ok(Headers {
        network: metadata.network,
        transport: metadata.transport,
        end,
        sequence: u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
        tcp_flags: (u16::from(tcp[12] & 1) << 8) | u16::from(tcp[13]),
        accecn,
        ip,
    })
}

/// The checked packet geometry prior to acquiring DMA ownership.
///
/// Bind actual DMA mappings against exactly these linear and fragment
/// lengths; this prevents the admission and mapped encoder from silently
/// disagreeing about segment boundaries.
#[derive(Debug)]
pub struct Admission<'a> {
    head: u32,
    fragments: &'a [u32],
    headers: Headers,
    mss: NonZeroU16,
    segments: NonZeroU16,
}

impl<'a> Admission<'a> {
    /// Validate packet bytes and all pre-mapping scatter ranges.
    ///
    /// # Errors
    /// Rejects unsupported shape, invalid Ethernet/IP/TCP or checksum
    /// metadata, header and ring capacity, zero-length fragments, incorrect
    /// segment count and any segment using more than five payload ranges.
    pub fn new(
        head: &[u8],
        fragments: &'a [u32],
        metadata: Metadata,
        limits: Limits,
    ) -> Result<Self, Error> {
        let headers = parse_headers(head, metadata)?;
        if u32::from(headers.end).next_multiple_of(8) > limits.header_capacity {
            return Err(Error::HeaderCapacity);
        }
        if u32::from(metadata.segments.get()) >= limits.ring_entries {
            return Err(Error::RingCapacity);
        }
        let head_len = u32::try_from(head.len()).map_err(|_| tcl::Error::InvalidScatterGeometry)?;
        let total = fragments
            .iter()
            .try_fold(head_len, |sum, &length| {
                if length == 0 {
                    None
                } else {
                    sum.checked_add(length)
                }
            })
            .ok_or(tcl::Error::InvalidScatterGeometry)?;
        tcl::validate_geometry(headers, total, metadata.mss, metadata.segments, |piece| {
            if piece == 0 {
                Some(head_len)
            } else {
                fragments.get(piece - 1).copied()
            }
        })?;
        Ok(Self {
            head: head_len,
            fragments,
            headers,
            mss: metadata.mss,
            segments: metadata.segments,
        })
    }

    /// Validated shared header geometry.
    #[must_use = "copy or map exactly the admitted shared header"]
    pub const fn headers(&self) -> Headers {
        self.headers
    }

    /// Number of admitted segments.
    #[must_use = "reserve the admitted number of TCL entries"]
    pub const fn segments(&self) -> u16 {
        self.segments.get()
    }

    /// Bind the actual mappings to the previously admitted scatter layout.
    ///
    /// # Errors
    /// Rejects changed linear/fragment lengths or invalid header mapping.
    pub fn mapped_plan<'m>(
        &self,
        mappings: &'m [Mapping],
        header: Buffer,
    ) -> Result<TsoPlan<'m>, Error> {
        let (head, fragments) = mappings.split_first().ok_or(Error::MappingMismatch)?;
        if head.length() != self.head
            || fragments.len() != self.fragments.len()
            || fragments
                .iter()
                .zip(self.fragments)
                .any(|(mapping, &length)| mapping.length() != length)
        {
            return Err(Error::MappingMismatch);
        }
        Ok(TsoPlan::new(
            mappings,
            self.headers,
            header,
            self.mss,
            self.segments,
        )?)
    }
}
