// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (c) 2018-2021 The Linux Foundation. All rights reserved.
// Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
//! Wi-Fi 7 refill, REO destination and WBM RX release descriptors.
//!
//! The normal REO and error WBM rings share MPDU/MSDU words, but their
//! address/converted-cookie overlays differ. No device pointer is
//! dereferenced by these codecs.

use crate::{cookie::Cookie, release_layout::RxManagers};

/// Byte length of one RXDMA refill address entry.
pub const REFILL_BYTES: usize = 8;
/// Byte length of a REO destination or WBM RX release entry.
pub const RECEIVE_BYTES: usize = 32;
/// Device-accessible mapped data extent of one ordinary RX buffer.
pub const RX_DMA_BYTES: u16 = 2048;
/// RXDMA address alignment in bytes.
pub const RX_DMA_ALIGNMENT: u64 = 128;

/// RX descriptor or DMA window validation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Input does not contain a complete descriptor.
    Truncated,
    /// DMA address or full window violates the hardware address domain.
    InvalidDmaWindow,
    /// Return manager is invalid for this descriptor or configured RX ring.
    InvalidReturnManager,
    /// WBM release is not an MSDU buffer descriptor.
    UnexpectedReleaseType,
    /// WBM release does not originate from RXDMA or REO.
    UnexpectedReleaseSource,
}

/// A 2048-byte device-accessible data window, excluding skb bookkeeping.
/// The adapter owns the mapped page and must reserve the required headroom.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Window(u64);

impl Window {
    /// # Errors
    /// Requires the full window to fit in the 40-bit address domain,
    /// aligned as required by RXDMA.
    pub const fn new(address: u64) -> Result<Self, Error> {
        if !address.is_multiple_of(RX_DMA_ALIGNMENT) || address > (1u64 << 40) - RX_DMA_BYTES as u64
        {
            return Err(Error::InvalidDmaWindow);
        }
        Ok(Self(address))
    }

    /// Validated start address of the mapped RXDMA data window.
    #[must_use = "use the checked mapped data address"]
    pub const fn address(self) -> u64 {
        self.0
    }

    /// # Errors
    /// Rejects return-manager values outside the descriptor field.
    pub const fn refill(self, cookie: Cookie, manager: u8) -> Result<[u8; REFILL_BYTES], Error> {
        BufferAddress {
            address: self.0,
            cookie,
            manager,
        }
        .encode()
    }
}

/// A returned DMA address may contain only its low word when hardware
/// conversion has replaced the address pair with a descriptor VA.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PhysicalAddress {
    /// Full 40-bit address from an unconverted descriptor.
    Full(u64),
    /// Low 32 address bits retained in the converted WBM overlay.
    Low(u32),
}

impl PhysicalAddress {
    /// Compare all available address bits against the original DMA mapping.
    #[must_use = "validate returned DMA identity against the published window"]
    pub const fn matches(self, mapped_address: u64) -> bool {
        match self {
            Self::Full(address) => address == mapped_address,
            Self::Low(low) => {
                let [a, b, c, d, ..] = mapped_address.to_le_bytes();
                low == u32::from_le_bytes([a, b, c, d])
            }
        }
    }
}

/// Hardware address entry including ownership cookie and return manager.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BufferAddress {
    /// Full device-visible DMA address.
    pub address: u64,
    /// Numeric packet or coherent-link ownership cookie.
    pub cookie: Cookie,
    /// Four-bit WBM return-manager selector.
    pub manager: u8,
}

impl BufferAddress {
    /// # Errors
    /// Requires the full 40-bit address and four-bit return-manager field.
    pub const fn encode(self) -> Result<[u8; REFILL_BYTES], Error> {
        if self.address >= 1u64 << 40 {
            return Err(Error::InvalidDmaWindow);
        }
        if self.manager > 15 {
            return Err(Error::InvalidReturnManager);
        }
        Ok(
            (self.address | ((self.manager as u64) << 40) | ((self.cookie.raw() as u64) << 44))
                .to_le_bytes(),
        )
    }

    pub(crate) const fn decode(low: u32, high: u32) -> Self {
        Self {
            address: (low as u64) | (((high & 255) as u64) << 32),
            cookie: Cookie::from_field(high >> 12),
            manager: ((high >> 8) & 15) as u8,
        }
    }
}

/// Firmware-negotiated peer metadata layouts; do not silently substitute
/// another version for an unknown negotiation result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MetadataVersion {
    /// Legacy 16-bit peer and 8-bit VDEV metadata.
    V0,
    /// Fourteen-bit peer with two-bit logical link and LMAC fields.
    V1,
    /// Fourteen-bit peer with four-bit logical link field.
    V1A,
    /// Fourteen-bit peer with four-bit hardware link field.
    V1B,
}

/// Interpretation of the negotiated peer metadata link selector.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinkMetadata {
    /// Logical multi-link index.
    Logical(u8),
    /// Physical hardware link index.
    Hardware(u8),
}

/// Peer and routing identity decoded according to the negotiated version.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerMetadata {
    /// Firmware peer identifier in the negotiated layout.
    pub peer: u16,
    /// Firmware virtual-device identifier.
    pub vdev: u8,
    /// Link selector, if present in the negotiated version.
    pub link: Option<LinkMetadata>,
    /// Local MAC index, if present in the negotiated version.
    pub lmac: Option<u8>,
    /// Device index, if present in the negotiated version.
    pub device: Option<u8>,
}

impl MetadataVersion {
    /// Decode the exact negotiated metadata version from its raw word.
    #[must_use = "decode the firmware-negotiated layout"]
    pub const fn decode(self, raw: u32) -> PeerMetadata {
        if matches!(self, Self::V0) {
            return PeerMetadata {
                peer: (raw & 0xffff) as u16,
                vdev: ((raw >> 16) & 255) as u8,
                link: None,
                lmac: None,
                device: None,
            };
        }
        let (vdev, link, lmac) = match self {
            Self::V1 => (
                ((raw >> 16) & 255) as u8,
                LinkMetadata::Logical(((raw >> 14) & 3) as u8),
                Some(((raw >> 24) & 3) as u8),
            ),
            Self::V1B => (
                ((raw >> 14) & 255) as u8,
                LinkMetadata::Hardware(((raw >> 22) & 15) as u8),
                None,
            ),
            Self::V0 | Self::V1A => (
                ((raw >> 14) & 255) as u8,
                LinkMetadata::Logical(((raw >> 22) & 15) as u8),
                None,
            ),
        };
        PeerMetadata {
            peer: (raw & 0x3fff) as u16,
            vdev,
            link: Some(link),
            lmac,
            device: Some(((raw >> 26) & 7) as u8),
        }
    }
}

/// MPDU flags and version-dependent peer metadata from an RX ring entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Mpdu {
    flags: u32,
    metadata: u32,
}

impl Mpdu {
    /// Original MPDU descriptor flags.
    #[must_use = "retain the raw hardware flags"]
    pub const fn flags(self) -> u32 {
        self.flags
    }

    /// Raw negotiated peer metadata word.
    #[must_use = "retain the negotiated peer metadata"]
    pub const fn metadata(self) -> u32 {
        self.metadata
    }

    /// `QoS` TID when the descriptor marks `QoS` control valid.
    #[must_use = "interpret TID only when QoS control is valid"]
    pub const fn tid(self) -> Option<u8> {
        if self.flags & (1 << 27) == 0 {
            None
        } else {
            Some((self.flags >> 28) as u8)
        }
    }

    /// Hardware-reported number of MSDUs in the MPDU.
    #[must_use = "read the MPDU MSDU-count field"]
    pub const fn msdu_count(self) -> u8 {
        (self.flags & 255) as u8
    }
}

/// Packed MSDU status and continuation word.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Msdu(u32);

impl Msdu {
    pub(crate) const fn from_word(word: u32) -> Self {
        Self(word)
    }

    /// Original packed MSDU word.
    #[must_use = "retain raw RX descriptor status"]
    pub const fn raw(self) -> u32 {
        self.0
    }

    /// Whether this is the first MSDU in the MPDU.
    #[must_use = "identify first MSDU in the MPDU"]
    pub const fn first(self) -> bool {
        self.0 & 1 != 0
    }

    /// Whether this is the last MSDU in the MPDU.
    #[must_use = "identify last MSDU in the MPDU"]
    pub const fn last(self) -> bool {
        self.0 & 2 != 0
    }

    /// Whether the logical MSDU continues into another buffer.
    #[must_use = "assemble all buffers before delivering a logical MSDU"]
    pub const fn continuation(self) -> bool {
        self.0 & 4 != 0
    }

    /// Raw 14-bit MSDU length field, subject to descriptor context.
    #[must_use = "interpret length only in the applicable hardware context"]
    pub const fn length_field(self) -> u16 {
        ((self.0 >> 3) & 0x3fff) as u16
    }

    /// Whether the descriptor requests that this MSDU be dropped.
    #[must_use = "discard an MSDU marked for drop"]
    pub const fn drop_requested(self) -> bool {
        self.0 & (1 << 17) != 0
    }

    /// Raw two-bit decapsulation format selector.
    #[must_use = "interpret decapsulation with the chip-specific RX TLVs"]
    pub const fn decap_field(self) -> u8 {
        ((self.0 >> 29) & 3) as u8
    }
}

/// Hardware push classification from the originating error domain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PushReason {
    /// Error push with source-specific error code.
    Error(u8),
    /// Normal routing push.
    Routing,
    /// RXDMA flush push.
    Flush,
    /// Unrecognized raw push-reason code.
    Unknown(u8),
}

const fn reo_reason(reason: u8, error: u8) -> PushReason {
    match reason {
        0 => PushReason::Error(error),
        1 => PushReason::Routing,
        other => PushReason::Unknown(other),
    }
}

/// Kind of buffer referenced by a REO destination entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BufferType {
    /// Ordinary packet data buffer.
    Msdu,
    /// Coherent MSDU link descriptor.
    LinkDescriptor,
}

fn words(bytes: &[u8]) -> Result<[u32; 8], Error> {
    let bytes = bytes
        .first_chunk::<RECEIVE_BYTES>()
        .ok_or(Error::Truncated)?;
    let mut result = [0; 8];
    for (word, chunk) in result.iter_mut().zip(bytes.as_chunks::<4>().0) {
        *word = u32::from_le_bytes(*chunk);
    }
    Ok(result)
}

/// Complete copied REO destination descriptor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReoDestination {
    words: [u32; 8],
}

impl ReoDestination {
    /// # Errors
    /// Requires one complete 32-byte destination entry.
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        Ok(Self {
            words: words(bytes)?,
        })
    }

    /// Classify the address entry as packet or coherent link ownership.
    #[must_use = "distinguish link descriptors from packet buffers"]
    pub const fn buffer_type(self) -> BufferType {
        if self.words[7] & 1 == 0 {
            BufferType::Msdu
        } else {
            BufferType::LinkDescriptor
        }
    }

    /// Original address, cookie and return-manager entry.
    #[must_use = "route packet or link-descriptor ownership"]
    pub const fn buffer(self) -> BufferAddress {
        BufferAddress::decode(self.words[0], self.words[1])
    }

    /// Converted numeric descriptor identity when present.
    #[must_use = "validate converted numeric identity against the raw cookie"]
    pub const fn converted(self) -> Option<u64> {
        let address = (self.words[5] as u64) | ((self.words[6] as u64) << 32);
        if address == 0 { None } else { Some(address) }
    }

    /// Hardware source-link selector for origin routing.
    #[must_use = "route to the originating radio, not the polling device"]
    pub const fn source_link(self) -> u8 {
        ((self.words[7] >> 13) & 7) as u8
    }

    /// Number of inline captured entries following this descriptor.
    #[must_use = "never parse captured inline data as further ring entries"]
    pub const fn captured_entries(self) -> u8 {
        ((self.words[7] >> 8) & 15) as u8
    }

    /// Decoded REO push reason and error classification.
    #[must_use = "retain the route or error classification"]
    pub const fn reason(self) -> PushReason {
        reo_reason(
            ((self.words[7] >> 1) & 3) as u8,
            ((self.words[7] >> 3) & 31) as u8,
        )
    }

    /// MPDU flags and negotiated peer metadata.
    #[must_use = "decode MPDU metadata"]
    pub const fn mpdu(self) -> Mpdu {
        Mpdu {
            flags: self.words[2],
            metadata: self.words[3],
        }
    }

    /// Packed MSDU flags, length and continuation metadata.
    #[must_use = "decode MSDU metadata"]
    pub const fn msdu(self) -> Msdu {
        Msdu(self.words[4])
    }

    /// Hardware ring identifier retained for diagnostics.
    #[must_use = "retain hardware ring diagnostics"]
    pub const fn ring_id(self) -> u8 {
        ((self.words[7] >> 20) & 255) as u8
    }

    /// Four-bit producer looping counter.
    #[must_use = "retain the producer looping counter"]
    pub const fn looping_count(self) -> u8 {
        (self.words[7] >> 28) as u8
    }
}

/// Hardware block that generated an RX release.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ErrorSource {
    /// RXDMA receive-engine release source.
    Rxdma,
    /// Receive reorder engine release source.
    Reo,
}

impl ErrorSource {
    /// The reserved error code remains available for diagnostics, but
    /// must never index the original smaller hardware error arrays.
    #[must_use = "bound the source-specific error code"]
    pub const fn known_code(self, code: u8) -> bool {
        code < match self {
            Self::Rxdma => 19,
            Self::Reo => 15,
        }
    }
}

/// RX exceptions with an actual continuation into the native MAC.
/// All other codes still retire their DMA owner, but cannot deliver data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Exception {
    /// REO reported a missing receive queue.
    MissingQueue,
    /// RXDMA reported an unauthorized WDS frame.
    UnauthorizedWds,
    /// RXDMA reported a Michael integrity-related exception.
    Michael,
}

/// The two WBM RX overlays are distinct from the WBM TX completion format.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WbmRelease {
    words: [u32; 8],
    source: ErrorSource,
}

impl WbmRelease {
    /// # Errors
    /// Rejects non-MSDU descriptors, unexpected release sources or return
    /// manager. The latter is the configured RX return manager for the
    /// device, not a TX ring or firmware-status field.
    pub fn parse(bytes: &[u8], managers: RxManagers) -> Result<Self, Error> {
        let words = words(bytes)?;
        if (words[2] >> 6) & 7 != 0 {
            return Err(Error::UnexpectedReleaseType);
        }
        let source = match words[2] & 7 {
            1 => ErrorSource::Rxdma,
            2 => ErrorSource::Reo,
            _ => return Err(Error::UnexpectedReleaseSource),
        };
        let release = Self { words, source };
        if release.manager() != managers.release() {
            return Err(Error::InvalidReturnManager);
        }
        Ok(release)
    }

    /// Original RXDMA or REO release source.
    #[must_use = "select the error domain"]
    pub const fn source(self) -> ErrorSource {
        self.source
    }

    /// Supported MAC exception classification, excluding internal errors.
    #[must_use = "select the exception-specific MAC admission path"]
    pub const fn exception(self) -> Option<Exception> {
        if self.internal_error() {
            return None;
        }
        match (self.source(), self.reason()) {
            (ErrorSource::Reo, PushReason::Error(0)) => Some(Exception::MissingQueue),
            (ErrorSource::Rxdma, PushReason::Error(17)) => Some(Exception::UnauthorizedWds),
            (ErrorSource::Rxdma, PushReason::Error(3 | 4)) => Some(Exception::Michael),
            _ => None,
        }
    }

    /// RX return manager decoded from the active descriptor overlay.
    #[must_use = "decode the actual WBM RX overlay"]
    pub const fn manager(self) -> u8 {
        if self.converted().is_some() {
            ((self.words[2] >> 9) & 15) as u8
        } else {
            ((self.words[1] >> 8) & 15) as u8
        }
    }

    /// Converted numeric descriptor identity when hardware conversion succeeded.
    #[must_use = "validate both identities if conversion succeeded"]
    pub const fn converted(self) -> Option<u64> {
        if self.words[2] & (1 << 16) == 0 {
            None
        } else {
            Some((self.words[0] as u64) | ((self.words[1] as u64) << 32))
        }
    }

    /// Original ownership cookie from the applicable WBM overlay.
    #[must_use = "resolve the original RX cookie"]
    pub const fn cookie(self) -> Cookie {
        if self.converted().is_some() {
            Cookie::from_field(self.words[7] >> 8)
        } else {
            Cookie::from_field(self.words[1] >> 12)
        }
    }

    /// Physical address evidence retained by the applicable WBM overlay.
    #[must_use = "match the available physical address bits"]
    pub const fn physical(self) -> PhysicalAddress {
        if self.converted().is_some() {
            PhysicalAddress::Low(self.words[6])
        } else {
            PhysicalAddress::Full(BufferAddress::decode(self.words[0], self.words[1]).address)
        }
    }

    /// Source-specific push reason and error code.
    #[must_use = "classify the source-specific push reason"]
    pub const fn reason(self) -> PushReason {
        match self.source {
            ErrorSource::Reo => reo_reason(
                ((self.words[2] >> 24) & 3) as u8,
                ((self.words[2] >> 26) & 31) as u8,
            ),
            ErrorSource::Rxdma => match (self.words[2] >> 17) & 3 {
                0 => PushReason::Error(((self.words[2] >> 19) & 31) as u8),
                1 => PushReason::Routing,
                2 => PushReason::Flush,
                _ => PushReason::Unknown(3),
            },
        }
    }

    /// Whether WBM reports an internal hardware error.
    #[must_use = "record hardware internal error independently of source"]
    pub const fn internal_error(self) -> bool {
        self.words[2] >> 31 != 0
    }

    /// MPDU flags and negotiated peer metadata from the release entry.
    #[must_use = "decode MPDU metadata"]
    pub const fn mpdu(self) -> Mpdu {
        Mpdu {
            flags: self.words[3],
            metadata: self.words[4],
        }
    }

    /// Packed MSDU flags, length and continuation metadata.
    #[must_use = "decode MSDU continuation and status"]
    pub const fn msdu(self) -> Msdu {
        Msdu(self.words[5])
    }
}
