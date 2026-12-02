// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (c) 2018-2021 The Linux Foundation. All rights reserved.
// Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
// Wire layout: backports-7.2 ath12k/wifi7/hal_desc.h and hal.c.
//! Wi-Fi 7 copy-engine descriptors and mapped extent validation.

use core::num::NonZeroU16;

/// Transmit descriptor stride in bytes.
pub const SOURCE_BYTES: u32 = 16;
/// Bytes written by the transmit descriptor setter, excluding ring metadata.
pub const SOURCE_PREFIX_BYTES: usize = 12;
/// Receive-buffer descriptor stride in bytes.
pub const DESTINATION_BYTES: u32 = 8;
/// Receive completion status descriptor stride in bytes.
pub const STATUS_BYTES: u32 = 16;
const ADDRESS_LIMIT: u64 = 1 << 40;

/// Invalid mapped extent for a CE descriptor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Mapping extends beyond the 40-bit address domain.
    InvalidExtent,
}

/// One contiguous streaming DMA mapping. The complete mapped extent must
/// fit in the CE's 40-bit address domain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Window {
    address: u64,
    bytes: NonZeroU16,
}

impl Window {
    /// # Errors
    /// The full DMA extent must fit in the hardware address domain.
    pub const fn new(address: u64, bytes: NonZeroU16) -> Result<Self, Error> {
        if address > ADDRESS_LIMIT - bytes.get() as u64 {
            return Err(Error::InvalidExtent);
        }
        Ok(Self { address, bytes })
    }

    /// Original DMA mapping address.
    #[must_use = "retain the original mapping for completion and unmapping"]
    pub const fn address(self) -> u64 {
        self.address
    }

    /// Original mapped extent in bytes.
    #[must_use = "validate the transferred length against the actual extent"]
    pub const fn bytes(self) -> u16 {
        self.bytes.get()
    }

    /// The original source setter writes only the first three words.
    /// The adapter must preserve the fourth ring/loop metadata word.
    #[must_use = "write the prefix without overwriting ring metadata"]
    pub const fn source(self, transfer_id: u16, byte_swap: bool) -> [u8; SOURCE_PREFIX_BYTES] {
        let address = self.address.to_le_bytes();
        let [len_lo, len_hi] = self.bytes.get().to_le_bytes();
        let [id_lo, id_hi] = transfer_id.to_le_bytes();
        [
            address[0],
            address[1],
            address[2],
            address[3],
            address[4],
            if byte_swap { 2 } else { 0 },
            len_lo,
            len_hi,
            id_lo,
            id_hi,
            0,
            0,
        ]
    }

    /// Destination descriptors contain the physical address only.
    #[must_use = "post this mapped receive buffer to the destination ring"]
    pub const fn destination(self) -> [u8; 8] {
        self.address.to_le_bytes()
    }
}

/// One status-ring entry. Length is read from the flags word; metadata and
/// hashes are preserved independently rather than interpreted as a cookie.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Status {
    /// Original status flags and completed transfer length word.
    pub flags: u32,
    /// Two hardware hash words retained without interpretation.
    pub hash: [u32; 2],
    /// Original ring and status metadata word.
    pub metadata: u32,
}

impl Status {
    /// Decode all four little-endian status descriptor words.
    #[must_use = "decode the acquired status descriptor before returning its slot"]
    pub const fn decode(bytes: [u8; 16]) -> Self {
        let (words, _) = bytes.as_chunks::<4>();
        Self {
            flags: u32::from_le_bytes(words[0]),
            hash: [u32::from_le_bytes(words[1]), u32::from_le_bytes(words[2])],
            metadata: u32::from_le_bytes(words[3]),
        }
    }

    /// Completed transfer length in bytes, extracted from the flags word.
    #[must_use = "bound packet access to the completed length"]
    pub const fn length(self) -> u16 {
        let [_, _, low, high] = self.flags.to_le_bytes();
        u16::from_le_bytes([low, high])
    }

    /// The reference HAL clears only the length bits on consumption.
    #[must_use = "preserve all nonlength flags while retiring the descriptor"]
    pub const fn cleared_flags(self) -> [u8; 4] {
        (self.flags & 0xffff).to_le_bytes()
    }
}
