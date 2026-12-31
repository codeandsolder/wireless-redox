// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (c) 2018-2021 The Linux Foundation. All rights reserved.
// Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
//! Wi-Fi 7 TCL commands and six-buffer MSDU extension descriptors.
//!
//! The descriptor fields follow `wifi7/hal_tx.c`, `wifi7/hal_desc.h`
//! and Wave 7 patches 758/779. This module describes mapped DMA extents;
//! mapping ownership and kernel-side publication are separate concerns.

use core::num::{NonZeroU16, NonZeroU32};

use crate::cookie::Cookie;

/// Number of words in a TCL command.
pub const COMMAND_WORDS: u32 = 8;
/// Byte extent of a TCL command.
pub const COMMAND_BYTES: usize = COMMAND_WORDS as usize * 4;
/// Byte extent of an extension descriptor in the wire length type.
pub const EXTENSION_BYTES_U16: u16 = 72;
/// Byte extent of an extension descriptor.
pub const EXTENSION_BYTES: usize = EXTENSION_BYTES_U16 as usize;
/// The firmware exception descriptor appends a 28-byte HTT metadata
/// structure, rounded to the firmware's eight-byte alignment.
pub const FIRMWARE_EXTENSION_BYTES_U16: u16 = EXTENSION_BYTES_U16 + 32;
/// Total extent of the mapped firmware exception descriptor.
pub const FIRMWARE_EXTENSION_BYTES: usize = FIRMWARE_EXTENSION_BYTES_U16 as usize;
/// Maximum scatter buffers in one extension descriptor.
pub const EXTENSION_BUFFERS: usize = 6;
const DMA_LIMIT: u64 = 1 << 40;

/// Descriptor encoding or DMA geometry failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// DMA extent exceeds the descriptor address range.
    DmaRange,
    /// Invalid descriptor-addressable buffer length or subrange.
    BufferLength,
    /// Scatter list exceeds extension buffer capacity.
    TooManyBuffers,
    /// Hardware field value cannot be represented.
    InvalidField,
    /// Invalid network or transport header geometry.
    InvalidHeader,
    /// Invalid segmentation count.
    InvalidSegmentCount,
    /// Inconsistent scatter mapping geometry.
    InvalidScatterGeometry,
}

/// Checked extent of a single DMA mapping, which may be longer than one
/// descriptor length field.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Mapping {
    address: u64,
    length: NonZeroU32,
}

impl Mapping {
    /// # Errors
    /// The entire nonempty mapping must fit the 40-bit address space.
    pub const fn new(address: u64, length: NonZeroU32) -> Result<Self, Error> {
        if address >= DMA_LIMIT || length.get() as u64 > DMA_LIMIT - address {
            return Err(Error::DmaRange);
        }
        Ok(Self { address, length })
    }

    /// Complete mapped byte extent.
    #[must_use = "bound subranges by the mapped extent"]
    pub const fn length(self) -> u32 {
        self.length.get()
    }

    /// # Errors
    /// Rejects a buffer outside the original mapping.
    pub const fn buffer(self, offset: u32, length: NonZeroU16) -> Result<Buffer, Error> {
        if offset > self.length() || length.get() as u32 > self.length() - offset {
            return Err(Error::BufferLength);
        }
        Ok(Buffer {
            address: self.address + offset as u64,
            length,
        })
    }
}

/// One descriptor-addressable mapped subrange.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Buffer {
    address: u64,
    length: NonZeroU16,
}

impl Buffer {
    /// Checked DMA address of this subrange.
    #[must_use = "program the checked DMA address"]
    pub const fn address(self) -> u64 {
        self.address
    }
    /// Checked byte length of this subrange.
    #[must_use = "program the checked buffer length"]
    pub const fn length(self) -> u16 {
        self.length.get()
    }

    const fn words(self) -> [u32; 2] {
        let [lo0, lo1, lo2, lo3, hi0, ..] = self.address.to_le_bytes();
        [u32::from_le_bytes([lo0, lo1, lo2, lo3]), hi0 as u32]
    }
}

/// Direct buffers may include metadata preceding the actual packet.
/// Extended buffers contain the descriptor (and optional HTT metadata).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommandBuffer {
    /// Packet directly addressed by its TCL command.
    Direct {
        /// Original streaming mapping.
        mapping: Mapping,
        /// Offset from mapped base to packet data.
        packet_offset: u16,
        /// Nonzero packet data length.
        data_length: NonZeroU16,
    },
    /// Mapped extension descriptor and optional metadata.
    Extension(Buffer),
}

impl CommandBuffer {
    fn fields(self) -> Result<(Buffer, u16, bool), Error> {
        match self {
            Self::Direct {
                mapping,
                packet_offset,
                data_length,
            } => {
                if packet_offset > 511
                    || u32::from(packet_offset) + u32::from(data_length.get()) > mapping.length()
                {
                    return Err(Error::BufferLength);
                }
                Ok((mapping.buffer(0, data_length)?, packet_offset, false))
            }
            Self::Extension(buffer) => {
                if usize::from(buffer.length()) < EXTENSION_BYTES {
                    return Err(Error::BufferLength);
                }
                Ok((buffer, 0, true))
            }
        }
    }
}

/// Independent checksum enables in the TCL command.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Checksums(u32);

impl Checksums {
    /// Enable `IPv4` header checksum generation.
    pub const IPV4: Self = Self(1 << 16);
    /// Enable UDP checksum generation over `IPv4`.
    pub const UDP4: Self = Self(1 << 17);
    /// Enable UDP checksum generation over `IPv6`.
    pub const UDP6: Self = Self(1 << 18);
    /// Enable TCP checksum generation over `IPv4`.
    pub const TCP4: Self = Self(1 << 19);
    /// Enable TCP checksum generation over `IPv6`.
    pub const TCP6: Self = Self(1 << 20);
    /// Enable all supported checksum operations.
    pub const ALL: Self = Self(0x1f << 16);

    /// Combine independent checksum enable bits.
    #[must_use = "combine the required independent checksum enables"]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    const fn bits(self) -> u32 {
        self.0
    }
}

/// Packet classification and routing fields.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Classification {
    /// Traffic identifier supplied to classification.
    pub tid: u8,
    /// Whether to override the classified traffic identifier.
    pub overwrite_tid: bool,
    /// Optional explicit flow classification.
    pub flow: Option<FlowOverride>,
    /// Physical MAC selector.
    pub pmac: u8,
    /// Packet classification color.
    pub color: u8,
    /// Firmware virtual-device identifier.
    pub vdev: u8,
}

/// Explicit flow-classification override.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FlowOverride {
    /// Hardware flow pair selector (also SAWF host queue bits 4..5).
    pub pair: u8,
    /// Flow UDP flag (also SAWF host queue bit 3).
    pub udp: bool,
}

/// Address-search table lookup fields.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Search {
    /// Search table index.
    pub index: u32,
    /// Search hash field.
    pub hash: u8,
    /// Whether the supplied lookup fields override hardware selection.
    pub override_lookup: bool,
}

/// Fields used by the Wi-Fi 7 driver for one TCL command.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Command {
    /// Original packet mapping or mapped extension descriptor.
    pub buffer: CommandBuffer,
    /// Buffer return manager selected for this ring.
    pub return_manager: u8,
    /// Hardware bank identifier.
    pub bank: u8,
    /// Firmware transmit metadata field.
    pub metadata: u16,
    /// Independent checksum offload enables.
    pub checksums: Checksums,
    /// Route the packet to firmware.
    pub to_firmware: bool,
    /// Classification and routing fields.
    pub classification: Classification,
    /// Address-search fields.
    pub search: Search,
}

impl Command {
    /// Encode the 32-byte command, with the cookie belonging to its owner.
    ///
    /// # Errors
    /// Rejects out-of-range fields and invalid extension geometry instead
    /// of silently truncating them to a hardware bitfield.
    pub fn encode(self, cookie: Cookie) -> Result<[u8; COMMAND_BYTES], Error> {
        let class = self.classification;
        if self.return_manager > 15
            || self.bank > 63
            || class.tid > 15
            || class.pmac > 3
            || class.color > 3
            || self.search.index >= 1 << 20
            || self.search.hash > 15
            || class.flow.is_some_and(|flow| flow.pair > 3)
        {
            return Err(Error::InvalidField);
        }
        let (buffer, packet_offset, extended) = self.buffer.fields()?;
        let [address_low, address_high] = buffer.words();
        let flow = class.flow.map_or(0, |flow| {
            1 << 1 | (u32::from(flow.pair) << 2) | (u32::from(flow.udp) << 8)
        });
        let words = [
            address_low,
            address_high | (u32::from(self.return_manager) << 8) | (cookie.raw() << 12),
            (u32::from(extended) << 1) | (u32::from(self.bank) << 2),
            u32::from(self.metadata) << 16,
            u32::from(buffer.length())
                | self.checksums.bits()
                | (u32::from(self.to_firmware) << 21)
                | (u32::from(packet_offset) << 23),
            u32::from(class.overwrite_tid)
                | flow
                | (u32::from(class.tid) << 4)
                | (u32::from(class.pmac) << 9)
                | (u32::from(class.color) << 11)
                | (u32::from(class.vdev) << 24),
            self.search.index
                | (u32::from(self.search.hash) << 20)
                | (u32::from(self.search.override_lookup) << 24),
            0,
        ];
        Ok(encode_words(words))
    }
}

fn encode_words<const WORDS: usize, const BYTES: usize>(words: [u32; WORDS]) -> [u8; BYTES] {
    let mut bytes = [0; BYTES];
    for (out, word) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(words) {
        *out = word.to_le_bytes();
    }
    bytes
}

/// Hardware packet encapsulation selector.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Encapsulation {
    /// Raw wireless frame.
    Raw,
    /// Native Wi-Fi packet.
    NativeWifi,
    /// Ethernet frame.
    Ethernet,
    /// IEEE 802.3 frame.
    Ieee8023,
}

/// Hardware encryption selector.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Encryption {
    /// 40-bit WEP.
    Wep40,
    /// 104-bit WEP.
    Wep104,
    /// TKIP without MIC.
    TkipNoMic,
    /// 128-bit WEP.
    Wep128,
    /// TKIP with MIC.
    TkipMic,
    /// WAPI cipher.
    Wapi,
    /// 128-bit CCMP.
    Ccmp128,
    /// No encryption.
    Open,
    /// 256-bit CCMP.
    Ccmp256,
    /// 128-bit GCMP.
    Gcmp128,
    /// 256-bit GCMP.
    Gcmp256,
    /// WAPI GCM using SM4.
    WapiGcmSm4,
}

/// How extension descriptors select encapsulation and encryption.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExtensionMode {
    /// Use the configured TCL bank policy.
    InheritBank,
    /// Override the bank encapsulation and encryption fields.
    Override {
        /// Explicit packet encapsulation.
        encapsulation: Encapsulation,
        /// Explicit encryption selector.
        encryption: Encryption,
    },
}

fn set_buffer(words: &mut [u32], index: usize, buffer: Buffer) {
    let [address_low, address_high] = buffer.words();
    words[6 + index * 2] = address_low;
    words[7 + index * 2] = address_high | (u32::from(buffer.length()) << 16);
}

/// Encode the six-buffer extension from already mapped DMA ranges.
///
/// # Errors
/// Requires one to six buffers. Unused records are always zero. The first
/// record alone carries optional encapsulation/encryption override bits.
pub fn extension(buffers: &[Buffer], mode: ExtensionMode) -> Result<[u8; EXTENSION_BYTES], Error> {
    if buffers.is_empty() || buffers.len() > EXTENSION_BUFFERS {
        return Err(Error::TooManyBuffers);
    }
    let mut words = [0; 18];
    for (index, buffer) in buffers.iter().enumerate() {
        set_buffer(&mut words, index, *buffer);
    }
    if let ExtensionMode::Override {
        encapsulation,
        encryption,
    } = mode
    {
        words[7] |=
            1 << 8 | (u32::from(encapsulation as u8) << 9) | (u32::from(encryption as u8) << 11);
    }
    Ok(encode_words(words))
}

/// Encode the original one-buffer native-Wi-Fi clear-control exception
/// for an Ethernet-encapsulated VDEV.
///
/// The firmware expects a RAW/OPEN
/// extension followed by valid no-encryption and host descriptor-pool
/// metadata, not an Ethernet descriptor with an encryption override.
///
/// # Errors
/// Invalid original DMA buffer geometry.
pub fn clear_control_extension(buffer: Buffer) -> Result<[u8; FIRMWARE_EXTENSION_BYTES], Error> {
    let descriptor = extension(
        &[buffer],
        ExtensionMode::Override {
            encapsulation: Encapsulation::Raw,
            encryption: Encryption::Open,
        },
    )?;
    let mut bytes = [0; FIRMWARE_EXTENSION_BYTES];
    bytes[..EXTENSION_BYTES].copy_from_slice(&descriptor);
    // HAL_TX_MSDU_METADATA_INFO0_ENCRYPT_FLAG | HOST_TX_DESC_POOL,
    // with ENCRYPT_TYPE = NO_ENCRYPT. Remaining words and pad are zero.
    bytes[EXTENSION_BYTES..EXTENSION_BYTES + 4].copy_from_slice(&0x8000_0100_u32.to_le_bytes());
    Ok(bytes)
}

/// IP-specific header update policy for segmentation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ip {
    /// `IPv4` identification handling.
    V4 {
        /// Original IPv4 identification field.
        identification: u16,
        /// Keep the identification unchanged across segments.
        fixed_id: bool,
    },
    /// `IPv6`, without an `IPv4` identification field.
    V6,
}

/// Header geometry validated independently of the scatter-list slicing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Headers {
    /// Network header offset from the packet base.
    pub network: u16,
    /// TCP header offset from the packet base.
    pub transport: u16,
    /// Offset immediately after the complete TCP header.
    pub end: u16,
    /// Original TCP sequence number.
    pub sequence: u32,
    /// TCP flags used when encoding segment headers.
    pub tcp_flags: u16,
    /// Whether accurate ECN handling is requested.
    pub accecn: bool,
    /// IP-specific header update policy.
    pub ip: Ip,
}

impl Headers {
    fn ip_offset(self) -> Result<u16, Error> {
        let ip_bytes = self
            .transport
            .checked_sub(self.network)
            .ok_or(Error::InvalidHeader)?;
        let tcp_bytes = self
            .end
            .checked_sub(self.transport)
            .ok_or(Error::InvalidHeader)?;
        if self.network < 14
            || !(20..=60).contains(&tcp_bytes)
            || !tcp_bytes.is_multiple_of(4)
            || self.tcp_flags > 0x1ff
        {
            return Err(Error::InvalidHeader);
        }
        match self.ip {
            Ip::V4 { .. } if (20..=60).contains(&ip_bytes) && ip_bytes.is_multiple_of(4) => {
                Ok(self.network)
            }
            Ip::V6 if ip_bytes == 40 => Ok(self.transport),
            _ => Err(Error::InvalidHeader),
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Cursor {
    piece: usize,
    offset: u32,
}

impl Cursor {
    const fn new(header_length: u16) -> Self {
        Self {
            piece: 0,
            offset: header_length as u32,
        }
    }

    /// The same scatter geometry is used before DMA mapping and while
    /// writing the final descriptor. The callback never receives more than
    /// five nonempty ranges for one segment.
    fn slice(
        &mut self,
        length: u16,
        mut piece_length: impl FnMut(usize) -> Option<u32>,
        mut emit: impl FnMut(usize, usize, u32, NonZeroU16) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let mut left = u32::from(length);
        let mut used = 0;
        while left != 0 {
            let size = piece_length(self.piece).ok_or(Error::InvalidScatterGeometry)?;
            if self.offset > size || size == 0 {
                return Err(Error::InvalidScatterGeometry);
            }
            if self.offset == size {
                self.piece += 1;
                self.offset = 0;
                continue;
            }
            let take = left.min(size - self.offset);
            let take16 = u16::try_from(take)
                .ok()
                .and_then(NonZeroU16::new)
                .ok_or(Error::BufferLength)?;
            if used == EXTENSION_BUFFERS - 1 {
                return Err(Error::TooManyBuffers);
            }
            emit(used, self.piece, self.offset, take16)?;
            used += 1;
            self.offset += take;
            left -= take;
        }
        Ok(())
    }
}

pub(crate) fn validate_geometry(
    headers: Headers,
    total: u32,
    mss: NonZeroU16,
    count: NonZeroU16,
    mut piece_length: impl FnMut(usize) -> Option<u32>,
) -> Result<u32, Error> {
    let ip_offset = headers.ip_offset()?;
    if (headers.end - ip_offset).checked_add(mss.get()).is_none() {
        return Err(Error::InvalidHeader);
    }
    let payload = total
        .checked_sub(u32::from(headers.end))
        .filter(|length| *length != 0)
        .ok_or(Error::InvalidScatterGeometry)?;
    if payload.div_ceil(u32::from(mss.get())) != u32::from(count.get()) {
        return Err(Error::InvalidSegmentCount);
    }
    let mut cursor = Cursor::new(headers.end);
    let mut left = payload;
    while left != 0 {
        let length = left.min(u32::from(mss.get()));
        cursor.slice(
            u16::try_from(length).map_err(|_| Error::BufferLength)?,
            &mut piece_length,
            |_, _, _, _| Ok(()),
        )?;
        left -= length;
    }
    Ok(payload)
}

/// Preflight an entire TCP aggregate before any TCL command is staged.
/// Every segment has the shared header and at most five payload ranges.
#[derive(Debug)]
pub struct TsoPlan<'a> {
    mappings: &'a [Mapping],
    headers: Headers,
    header: Buffer,
    ip_offset: u16,
    mss: NonZeroU16,
    payload: u32,
    count: NonZeroU16,
}

impl<'a> TsoPlan<'a> {
    /// # Errors
    /// Rejects inconsistent header/DMA extents, segment counts and any
    /// segment that exceeds the six-buffer hardware layout. The shared
    /// header mapping must end on an eight-byte boundary (the adapter may
    /// use a separately allocated header to meet this hardware contract).
    pub fn new(
        mappings: &'a [Mapping],
        headers: Headers,
        header: Buffer,
        mss: NonZeroU16,
        count: NonZeroU16,
    ) -> Result<Self, Error> {
        let ip_offset = headers.ip_offset()?;
        let head = mappings.first().ok_or(Error::InvalidScatterGeometry)?;
        if u32::from(headers.end) > head.length()
            || header.length() != headers.end
            || !(header.address() + u64::from(header.length())).is_multiple_of(8)
        {
            return Err(Error::InvalidHeader);
        }
        let total = mappings
            .iter()
            .try_fold(0u32, |sum, mapping| sum.checked_add(mapping.length()))
            .ok_or(Error::InvalidScatterGeometry)?;
        let payload = validate_geometry(headers, total, mss, count, |piece| {
            mappings.get(piece).map(|mapping| mapping.length())
        })?;
        Ok(Self {
            mappings,
            headers,
            header,
            ip_offset,
            mss,
            payload,
            count,
        })
    }

    /// Number of segments validated by admission.
    #[must_use = "reserve all segment owners and ring slots before publication"]
    pub const fn count(&self) -> u16 {
        self.count.get()
    }

    /// Iterate segment descriptors using the admitted geometry.
    #[must_use = "encode every segment using the preflighted geometry"]
    pub const fn segments(&self) -> Segments<'_> {
        Segments {
            mappings: self.mappings,
            cursor: Cursor::new(self.headers.end),
            headers: self.headers,
            header: self.header,
            ip_offset: self.ip_offset,
            mss: self.mss,
            left: self.payload,
            count: self.count.get(),
            index: 0,
            offset: 0,
        }
    }
}

/// Encoded extension descriptor for one TCP segment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Segment {
    /// Zero-based segment index.
    pub index: u16,
    /// Offset within the original TCP payload.
    pub payload_offset: u32,
    /// TCP payload bytes in this segment.
    pub payload_length: u16,
    /// Encoded extension descriptor.
    pub descriptor: [u8; EXTENSION_BYTES],
}

/// Iterator over the validated segmentation plan.
#[derive(Debug)]
pub struct Segments<'a> {
    mappings: &'a [Mapping],
    cursor: Cursor,
    headers: Headers,
    header: Buffer,
    ip_offset: u16,
    mss: NonZeroU16,
    left: u32,
    count: u16,
    index: u16,
    offset: u32,
}

impl Iterator for Segments<'_> {
    type Item = Result<Segment, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.left == 0 {
            return None;
        }
        let length = self.left.min(u32::from(self.mss.get()));
        let Ok(payload_length) = u16::try_from(length) else {
            self.left = 0;
            return Some(Err(Error::BufferLength));
        };
        let mut flags = self.headers.tcp_flags;
        if self.index != 0 && !self.headers.accecn {
            flags &= !(1 << 7);
        }
        if self.index + 1 != self.count {
            flags &= !((1 << 0) | (1 << 3));
        }
        let identification = match self.headers.ip {
            Ip::V4 {
                identification,
                fixed_id,
            } => {
                if fixed_id {
                    identification
                } else {
                    identification.wrapping_add(self.index)
                }
            }
            Ip::V6 => 0,
        };
        let mut words = [0; 18];
        words[0] = 1 | (u32::from(flags) << 7) | (0x1ff << 16);
        words[1] = u32::from(self.headers.network)
            | (u32::from(self.headers.end - self.ip_offset + payload_length) << 16);
        words[2] = self.headers.sequence.wrapping_add(self.offset);
        words[3] = u32::from(identification);
        set_buffer(&mut words, 0, self.header);
        let mappings = self.mappings;
        if let Err(error) = self.cursor.slice(
            payload_length,
            |piece| mappings.get(piece).map(|mapping| mapping.length()),
            |index, piece, offset, length| {
                let mapping = mappings.get(piece).ok_or(Error::InvalidScatterGeometry)?;
                set_buffer(&mut words, index + 1, mapping.buffer(offset, length)?);
                Ok(())
            },
        ) {
            self.left = 0;
            return Some(Err(error));
        }
        let result = Segment {
            index: self.index,
            payload_offset: self.offset,
            payload_length,
            descriptor: encode_words(words),
        };
        self.left -= length;
        self.offset += length;
        self.index += 1;
        Some(Ok(result))
    }
}
