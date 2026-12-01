// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (c) 2018-2021 The Linux Foundation. All rights reserved.
// Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
// Wire schema: ath12k/qmi.{c,h}, backports-7.2; QMI header: linux/soc/qcom/qmi.h.
//! WLFW QMI datagrams and firmware memory negotiation.
//!
//! QRTR endpoints and transaction lifetime belong to the transport. This module
//! validates wire data without allocating or interpreting DMA addresses.

pub const WLFW_SERVICE: u32 = 0x45;
pub const WLFW_VERSION: u32 = 1;
pub const MAX_MEMORY_SEGMENTS: usize = 52;
pub const MAX_MEMORY_SUBREGIONS: usize = 2;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Kind {
    Request = 0,
    Response = 2,
    Indication = 4,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct MessageId(pub u16);

impl MessageId {
    pub const WLAN_MODE: Self = Self(0x22);
    pub const WLAN_CONFIG: Self = Self(0x23);
    pub const WLAN_INI: Self = Self(0x2f);
    pub const DEVICE_INFO: Self = Self(0x4c);
    pub const TARGET_CAPABILITY: Self = Self(0x24);
    pub const M3_INFO: Self = Self(0x3c);
    pub const AUX_INFO: Self = Self(0x5a);
    pub const BOARD_DOWNLOAD: Self = Self(0x25);
    pub const INI_DOWNLOAD: Self = Self(0x56);
    pub const INDICATION_REGISTER: Self = Self(0x20);
    pub const PHY_CAPABILITY: Self = Self(0x57);
    pub const HOST_CAPABILITY: Self = Self(0x34);
    pub const REQUEST_MEMORY: Self = Self(0x35);
    pub const RESPOND_MEMORY: Self = Self(0x36);
    pub const MEMORY_READY: Self = Self(0x37);
    pub const FIRMWARE_READY: Self = Self(0x38);
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Truncated,
    InvalidKind(u8),
    LengthMismatch,
    WrongMessage,
    UnknownMandatory(u8),
    DuplicateField(u8),
    MissingField(u8),
    CountOutOfRange,
    BufferTooShort,
    PayloadTooLong,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Header {
    pub kind: Kind,
    pub transaction: u16,
    pub message: MessageId,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Datagram<'a> {
    pub header: Header,
    pub payload: &'a [u8],
}

impl Header {
    /// Encode the seven-byte QRTR QMI header.
    ///
    /// # Errors
    /// The payload length must fit the wire field.
    pub fn encode(self, payload_len: usize) -> Result<[u8; 7], Error> {
        let [l0, l1] = u16::try_from(payload_len)
            .map_err(|_| Error::PayloadTooLong)?
            .to_le_bytes();
        let [t0, t1] = self.transaction.to_le_bytes();
        let [m0, m1] = self.message.0.to_le_bytes();
        Ok([self.kind as u8, t0, t1, m0, m1, l0, l1])
    }
}

impl<'a> Datagram<'a> {
    /// Parse exactly one QMI datagram.
    ///
    /// # Errors
    /// Rejects invalid message kinds and inconsistent payload lengths.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        let ([kind, t0, t1, m0, m1, l0, l1], payload) =
            bytes.split_first_chunk().ok_or(Error::Truncated)?;
        let kind = match kind {
            0 => Kind::Request,
            2 => Kind::Response,
            4 => Kind::Indication,
            other => return Err(Error::InvalidKind(*other)),
        };
        if payload.len() != usize::from(u16::from_le_bytes([*l0, *l1])) {
            return Err(Error::LengthMismatch);
        }
        Ok(Self {
            header: Header {
                kind,
                transaction: u16::from_le_bytes([*t0, *t1]),
                message: MessageId(u16::from_le_bytes([*m0, *m1])),
            },
            payload,
        })
    }

    pub(crate) fn expect(self, kind: Kind, message: MessageId) -> Result<(), Error> {
        if self.header.kind != kind || self.header.message != message {
            return Err(Error::WrongMessage);
        }
        Ok(())
    }

    /// Validate every TLV against the known fields of a schema.
    ///
    /// Unknown optional fields are skipped; unknown mandatory and duplicate
    /// known fields are rejected, even when they occur after a valid field.
    ///
    /// # Errors
    /// Rejects malformed framing and unsupported mandatory fields.
    pub(crate) fn fields<const N: usize>(
        self,
        tags: [u8; N],
    ) -> Result<[Option<&'a [u8]>; N], Error> {
        let mut bytes = self.payload;
        let mut fields = [None; N];
        while !bytes.is_empty() {
            let ([ty, l0, l1], rest) = bytes.split_first_chunk().ok_or(Error::Truncated)?;
            let len = usize::from(u16::from_le_bytes([*l0, *l1]));
            let (value, tail) = rest.split_at_checked(len).ok_or(Error::Truncated)?;
            bytes = tail;
            if let Some(index) = tags.iter().position(|tag| tag == ty) {
                if fields[index].replace(value).is_some() {
                    return Err(Error::DuplicateField(*ty));
                }
            } else if *ty < 0x10 {
                return Err(Error::UnknownMandatory(*ty));
            }
        }
        Ok(fields)
    }
}

/// Preserve the complete signed firmware memory type namespace.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct MemoryType(pub i32);

impl MemoryType {
    pub const MSA: Self = Self(0);
    pub const DDR: Self = Self(1);
    pub const BDF: Self = Self(2);
    pub const M3: Self = Self(3);
    pub const CAL: Self = Self(4);
    pub const DPD: Self = Self(5);
    pub const MLO_GLOBAL: Self = Self(8);
    pub const PAGEABLE: Self = Self(9);
    pub const AFC: Self = Self(10);
    pub const LPASS_SHARED: Self = Self(11);
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Subregion {
    pub offset: u64,
    pub size: u32,
    pub secure_flag: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MemorySegment<'a> {
    pub size: u32,
    pub kind: MemoryType,
    subregions: &'a [[u8; 13]],
}

impl<'a> MemorySegment<'a> {
    #[must_use = "use the requested subregions when selecting an allocation"]
    pub fn subregions(self) -> impl ExactSizeIterator<Item = Subregion> + 'a {
        self.subregions.iter().map(|bytes| {
            let &[o0, o1, o2, o3, o4, o5, o6, o7, s0, s1, s2, s3, secure_flag] = bytes;
            Subregion {
                offset: u64::from_le_bytes([o0, o1, o2, o3, o4, o5, o6, o7]),
                size: u32::from_le_bytes([s0, s1, s2, s3]),
                secure_flag,
            }
        })
    }
}

fn segment(bytes: &[u8]) -> Result<(MemorySegment<'_>, &[u8]), Error> {
    let (size, rest) = bytes.split_first_chunk().ok_or(Error::Truncated)?;
    let (kind, rest) = rest.split_first_chunk().ok_or(Error::Truncated)?;
    let (&count, rest) = rest.split_first().ok_or(Error::Truncated)?;
    let count = usize::from(count);
    if count > MAX_MEMORY_SUBREGIONS {
        return Err(Error::CountOutOfRange);
    }
    let (regions, tail) = rest.split_at_checked(count * 13).ok_or(Error::Truncated)?;
    let (subregions, _) = regions.as_chunks();
    Ok((
        MemorySegment {
            size: u32::from_le_bytes(*size),
            kind: MemoryType(i32::from_le_bytes(*kind)),
            subregions,
        },
        tail,
    ))
}

/// Validated, borrowed firmware memory request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MemoryRequest<'a> {
    count: u8,
    segments: &'a [u8],
}

impl<'a> MemoryRequest<'a> {
    /// Validate every segment before exposing any allocation request.
    ///
    /// # Errors
    /// Rejects malformed fields, zero or excessive segment counts, excessive
    /// subregion counts, and trailing bytes in the required TLV.
    pub fn parse(datagram: Datagram<'a>) -> Result<Self, Error> {
        datagram.expect(Kind::Indication, MessageId::REQUEST_MEMORY)?;
        let [value] = datagram.fields([1])?;
        let (&count, segments) = value
            .ok_or(Error::MissingField(1))?
            .split_first()
            .ok_or(Error::Truncated)?;
        if count == 0 || usize::from(count) > MAX_MEMORY_SEGMENTS {
            return Err(Error::CountOutOfRange);
        }
        let mut bytes = segments;
        for _ in 0..count {
            (_, bytes) = segment(bytes)?;
        }
        if !bytes.is_empty() {
            return Err(Error::LengthMismatch);
        }
        Ok(Self { count, segments })
    }

    #[must_use = "use the number of segments to size the allocation plan"]
    pub const fn count(self) -> u8 {
        self.count
    }

    #[must_use = "consume the requested segments in firmware order"]
    pub fn segments(self) -> impl Iterator<Item = MemorySegment<'a>> {
        let mut bytes = self.segments;
        core::iter::from_fn(move || {
            let (value, tail) = segment(bytes).ok()?;
            bytes = tail;
            Some(value)
        })
    }
}

/// A firmware-visible extent selected by the platform allocator.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MemoryGrant {
    pub address: u64,
    pub size: u32,
    pub kind: MemoryType,
    pub restore: u8,
}

/// Encode the respond-memory request into a complete QMI datagram.
///
/// An empty grant list is the firmware's explicit retry/split-memory path.
/// Allocation and address-policy validation precede this wire-only operation.
///
/// # Errors
/// Rejects more than 52 grants or an undersized output buffer. On failure
/// no bytes are written.
pub fn encode_memory_grants(
    transaction: u16,
    grants: &[MemoryGrant],
    out: &mut [u8],
) -> Result<usize, Error> {
    if grants.len() > MAX_MEMORY_SEGMENTS {
        return Err(Error::CountOutOfRange);
    }
    let count = u8::try_from(grants.len()).map_err(|_| Error::CountOutOfRange)?;
    let value_len = 1 + 17 * grants.len();
    let [l0, l1] = u16::try_from(value_len)
        .map_err(|_| Error::PayloadTooLong)?
        .to_le_bytes();
    let header = Header {
        kind: Kind::Request,
        transaction,
        message: MessageId::RESPOND_MEMORY,
    }
    .encode(3 + value_len)?;
    let total = 10 + value_len;
    let bytes = out.get_mut(..total).ok_or(Error::BufferTooShort)?;
    let (prefix, body) = bytes.split_at_mut(11);
    prefix[..7].copy_from_slice(&header);
    prefix[7..].copy_from_slice(&[1, l0, l1, count]);
    let (records, _) = body.as_chunks_mut::<17>();
    for (record, grant) in records.iter_mut().zip(grants) {
        record[..8].copy_from_slice(&grant.address.to_le_bytes());
        record[8..12].copy_from_slice(&grant.size.to_le_bytes());
        record[12..16].copy_from_slice(&grant.kind.0.to_le_bytes());
        record[16] = grant.restore;
    }
    Ok(total)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FirmwareResult {
    pub result: u16,
    pub error: u16,
}

impl FirmwareResult {
    /// Decode the common result of a command with no other required fields.
    ///
    /// # Errors
    /// Rejects the wrong response or malformed TLVs.
    pub fn response(datagram: Datagram<'_>, message: MessageId) -> Result<Self, Error> {
        datagram.expect(Kind::Response, message)?;
        let [result] = datagram.fields([2])?;
        Self::decode(result)
    }

    pub(crate) fn decode(value: Option<&[u8]>) -> Result<Self, Error> {
        let &[r0, r1, e0, e1] = <&[u8; 4]>::try_from(value.ok_or(Error::MissingField(2))?)
            .map_err(|_| Error::LengthMismatch)?;
        Ok(Self {
            result: u16::from_le_bytes([r0, r1]),
            error: u16::from_le_bytes([e0, e1]),
        })
    }
}

/// Encode preselected TLV fields with complete length preflight.
pub(crate) fn encode_fields(
    header: Header,
    fields: &[(u8, Option<&[u8]>)],
    output: &mut [u8],
) -> Result<usize, Error> {
    let present = || {
        fields
            .iter()
            .filter_map(|(tag, value)| value.map(|bytes| (*tag, bytes)))
    };
    let payload_len = present()
        .try_fold(0usize, |len, (_, bytes)| {
            len.checked_add(3)?.checked_add(bytes.len())
        })
        .ok_or(Error::PayloadTooLong)?;
    let wire_header = header.encode(payload_len)?;
    let total = 7 + payload_len;
    let bytes = output.get_mut(..total).ok_or(Error::BufferTooShort)?;
    let (prefix, mut body) = bytes.split_at_mut(7);
    prefix.copy_from_slice(&wire_header);
    for (tag, value) in present() {
        let (tlv, rest) = body.split_at_mut(3 + value.len());
        let [lo, hi] = u16::try_from(value.len())
            .map_err(|_| Error::PayloadTooLong)?
            .to_le_bytes();
        tlv[..3].copy_from_slice(&[tag, lo, hi]);
        tlv[3..].copy_from_slice(value);
        body = rest;
    }
    Ok(total)
}
