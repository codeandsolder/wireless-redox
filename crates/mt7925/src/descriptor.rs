// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (C) 2016 Felix Fietkau <nbd@nbd.name>
// Copyright (C) 2020, 2023 MediaTek Inc.
// Layouts: dma.h, dma.c, mt76_connac.h, mt76_connac_mac.c.
//! Host WFDMA descriptors and Connac3 hardware TX pointer lists.

use core::num::NonZeroU16;

/// Size in bytes of one coherent four-word WFDMA descriptor.
pub const DESCRIPTOR_BYTES: usize = 16;
/// Size in bytes of the firmware-owned TX pointer record.
pub const TX_POINTER_BYTES: usize = 32;
/// Maximum number of payload pointers in one TX pointer record.
pub const TX_POINTER_SEGMENTS: usize = 4;
/// Maximum length representable in a 14-bit WFDMA segment.
pub const DMA_LEN_MAX: u16 = 0x3fff;
/// Maximum payload extent in one Connac3 TX pointer.
pub const TX_POINTER_LEN_MAX: u16 = 0x0fff;
/// Ownership bit set by hardware when a descriptor has completed.
pub const DMA_DONE: u32 = 1 << 31;
const LAST0: u32 = 1 << 30;
const LAST1: u32 = 1 << 14;

/// A nonempty streaming DMA segment whose entire range fits MT7925's mask.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Buffer {
    address: u32,
    length: NonZeroU16,
}

/// Invalid DMA geometry or malformed descriptor metadata.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Segment length is zero or exceeds its wire field.
    InvalidLength,
    /// The complete mapping crosses the 32-bit DMA aperture.
    AddressWidth,
    /// TX pointer list is empty or exceeds the available pointer slots.
    TooManySegments,
    /// TX token index exceeds the firmware token inventory.
    InvalidToken,
    /// Device-reported receive length exceeds the posted mapping.
    RxLengthExceedsBuffer,
}

impl Buffer {
    /// Validate a streaming mapping for the complete DMA extent.
    ///
    /// # Errors
    /// The length is zero, exceeds the WFDMA field or crosses the DMA aperture.
    pub fn new(address: u64, length: usize) -> Result<Self, Error> {
        let length = NonZeroU16::new(u16::try_from(length).map_err(|_| Error::InvalidLength)?)
            .filter(|length| length.get() <= DMA_LEN_MAX)
            .ok_or(Error::InvalidLength)?;
        let end = address
            .checked_add(u64::from(length.get() - 1))
            .ok_or(Error::AddressWidth)?;
        u32::try_from(end).map_err(|_| Error::AddressWidth)?;
        Ok(Self {
            address: u32::try_from(address).map_err(|_| Error::AddressWidth)?,
            length,
        })
    }

    /// Starting DMA address of the validated segment.
    #[must_use = "use the validated DMA mapping address"]
    pub const fn address(self) -> u32 {
        self.address
    }

    /// Nonzero length of the validated mapping in bytes.
    #[must_use = "bound DMA to the mapped extent"]
    pub const fn length(self) -> u16 {
        self.length.get()
    }
}

/// Descriptor words in CPU endian order. The backend performs coherent
/// little-endian loads and stores, including the DMA ownership barriers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RawDescriptor(pub [u32; 4]);

impl RawDescriptor {
    /// Convert to the exact 16-byte hardware layout.
    #[must_use = "publish the descriptor in little-endian hardware order"]
    pub fn bytes(self) -> [u8; DESCRIPTOR_BYTES] {
        let mut output = [0; DESCRIPTOR_BYTES];
        for (dst, word) in output.as_chunks_mut::<4>().0.iter_mut().zip(self.0) {
            dst.copy_from_slice(&word.to_le_bytes());
        }
        output
    }

    /// Initial state of a free, CPU-owned descriptor.
    pub const FREE: Self = Self([0, DMA_DONE, 0, 0]);

    /// Decode an RX completion, after the backend's DMA acquire barrier.
    ///
    /// # Errors
    /// The reported extent exceeds the retained streaming mapping.
    pub fn rx_completion(self, buffer: Buffer) -> Result<Option<RxCompletion>, Error> {
        let [_, ctrl, buf1, info] = self.0;
        if ctrl & DMA_DONE == 0 {
            return Ok(None);
        }
        let len = u16::try_from((ctrl >> 16) & u32::from(DMA_LEN_MAX))
            .map_err(|_| Error::InvalidLength)?;
        if len > buffer.length() {
            return Err(Error::RxLengthExceedsBuffer);
        }
        // mt76_dma_should_drop_buf handles the version bit before interpreting
        // the newer reason and PN-failure fields.
        let drop = if ctrl & (1 << 7) == 0 {
            ctrl & ((1 << 12) | (1 << 14)) != 0
        } else {
            match (buf1 >> 12) & 0xf {
                1 => true,
                2 => info & (1 << 9) == 0,
                _ => ctrl & (1 << 13) != 0,
            }
        };
        Ok(Some(RxCompletion {
            len,
            last: ctrl & LAST0 != 0,
            drop,
            info,
        }))
    }
}

/// RX metadata only. The caller must sync the retained streaming mapping
/// before interpreting the packet bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RxCompletion {
    /// Number of bytes written into the posted RX segment.
    pub len: u16,
    /// This segment terminates the received DMA chain.
    pub last: bool,
    /// Hardware indicated that the received buffer should be discarded.
    pub drop: bool,
    /// Raw information word retained for downstream receive processing.
    pub info: u32,
}

/// Construct a posted RX buffer descriptor. No completion or last bit is set.
#[must_use = "post only the validated streaming buffer extent"]
pub fn rx(buffer: Buffer) -> RawDescriptor {
    RawDescriptor([buffer.address(), u32::from(buffer.length()) << 16, 0, 0])
}

/// One WFDMA TX descriptor. Data packet payload pointers live in the
/// separate TXP record; its firmware completion is not WFDMA completion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TxDescriptor(RawDescriptor);

impl TxDescriptor {
    /// Encode a terminal single segment.
    #[must_use = "publish the terminal DMA segment"]
    pub fn single(buffer: Buffer) -> Self {
        Self(RawDescriptor([
            buffer.address(),
            (u32::from(buffer.length()) << 16) | LAST0,
            0,
            0,
        ]))
    }

    /// Encode two segments, optionally ending the DMA chain.
    #[must_use = "retain both DMA segment mappings until descriptor completion"]
    pub fn pair(first: Buffer, second: Buffer, terminal: bool) -> Self {
        let ctrl = (u32::from(first.length()) << 16)
            | u32::from(second.length())
            | if terminal { LAST1 } else { 0 };
        Self(RawDescriptor([first.address(), ctrl, second.address(), 0]))
    }

    /// Whether the descriptor terminates its TX chain.
    #[must_use = "do not publish incomplete DMA descriptor chains"]
    pub const fn terminal(self) -> bool {
        self.0.0[1] & (LAST0 | LAST1) != 0
    }

    /// Return the CPU-endian descriptor for the coherent backend.
    #[must_use = "write the validated WFDMA descriptor"]
    pub const fn raw(self) -> RawDescriptor {
        self.0
    }
}

/// Encode the Connac3 TXP pointer record for one firmware-owned token.
/// The final pointer's length contains bit 15; no other slot is published.
///
/// # Errors
/// Invalid token, empty/oversized pointer list, or length beyond its 12-bit field.
pub fn tx_pointer(token: u16, segments: &[Buffer]) -> Result<[u8; TX_POINTER_BYTES], Error> {
    if token >= crate::pci::TX_TOKEN_COUNT {
        return Err(Error::InvalidToken);
    }
    if segments.is_empty() || segments.len() > TX_POINTER_SEGMENTS {
        return Err(Error::TooManySegments);
    }
    if segments
        .iter()
        .any(|buffer| buffer.length() > TX_POINTER_LEN_MAX)
    {
        return Err(Error::InvalidLength);
    }
    let mut out = [0; TX_POINTER_BYTES];
    out[..2].copy_from_slice(&(token | (1 << 15)).to_le_bytes());
    for (index, buffer) in segments.iter().enumerate() {
        let base = 8 + (index / 2) * 12;
        let addr_offset = base + if index.is_multiple_of(2) { 0 } else { 8 };
        let len_offset = base + 4 + (index % 2) * 2;
        let len = buffer.length()
            | if index + 1 == segments.len() {
                1 << 15
            } else {
                0
            };
        out[addr_offset..addr_offset + 4].copy_from_slice(&buffer.address().to_le_bytes());
        out[len_offset..len_offset + 2].copy_from_slice(&len.to_le_bytes());
    }
    Ok(out)
}
