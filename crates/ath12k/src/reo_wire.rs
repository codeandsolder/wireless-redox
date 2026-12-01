// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (c) 2018-2021 The Linux Foundation. All rights reserved.
// Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
// Wire layouts from ath12k/hal.h, wifi7/hal_desc.h and wifi7/hal_rx.c.
//! QCN9274-family REO command and status descriptors.
//!
//! IPQ5332 and QCN6432 on Wave 7 both use the 64-bit TLV header.
//! A 32-bit-header chip must have its own explicit layout, not a fallback.

use crate::reo::{self, CommandHeader, Kind, Operation, Status};

/// Command ring stride: eight-byte TLV header plus 40-byte largest body.
pub const COMMAND_BYTES: usize = 48;
/// Status ring stride: eight-byte TLV header plus 104-byte largest body.
pub const STATUS_BYTES: usize = 112;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidAddress,
    StatusRequired,
    TruncatedTlv,
    Status(reo::Error),
}

impl From<reo::Error> for Error {
    fn from(error: reo::Error) -> Self {
        Self::Status(error)
    }
}

/// The operations needed by the native retirement path and queue stats.
/// Full queue configuration will be represented by its own typed fields,
/// rather than exposing the original C command flag union.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Command {
    QueueStats { address: u64, clear: bool },
    Retire(Operation),
}

impl Command {
    #[must_use = "correlate the resulting status with this command kind"]
    pub const fn kind(self) -> Kind {
        match self {
            Self::QueueStats { .. } => Kind::QueueStats,
            Self::Retire(operation) => operation.kind(),
        }
    }

    /// Encode a complete fixed-stride command ring entry.
    ///
    /// # Errors
    /// Requires a valid 40-bit, 128-byte-aligned queue address. Retirement
    /// commands must request a status. Unused descriptor bytes are zeroed.
    pub fn encode(self, header: CommandHeader) -> Result<[u8; COMMAND_BYTES], Error> {
        let (tag, body_bytes, address, flags, info1, info2) = match self {
            Self::QueueStats { address, clear } => (
                281_u32,
                40_u32,
                address,
                u32::from(clear) << 8,
                0_u32,
                0_u32,
            ),
            Self::Retire(operation) => {
                if !header.status_required {
                    return Err(Error::StatusRequired);
                }
                match operation {
                    // Preserve the driver's valid-bit update workaround
                    // and the encoder's minimum BA window field (2-1).
                    Operation::Delete { address } => (339, 36, address, 1 << 9, 1 << 16, 1),
                    Operation::Flush {
                        address,
                        forward_all,
                        bitmap_1k,
                        ..
                    } => (
                        283,
                        36,
                        address,
                        (u32::from(forward_all) << 8) | (u32::from(bitmap_1k) << 15),
                        0,
                        0,
                    ),
                }
            }
        };
        if address == 0
            || address >= (1 << 40)
            || !address.is_multiple_of(u64::from(reo::CACHE_LINE_BYTES))
        {
            return Err(Error::InvalidAddress);
        }
        let address_bytes = address.to_le_bytes();
        let mut entry = [0; COMMAND_BYTES];
        // HAL encodes tag at bits 1..9, length at 10..25, zero user/reserved.
        // Our command sizes also fit the documented 12-bit TLV64 length.
        entry[..8].copy_from_slice(&u64::from((tag << 1) | (body_bytes << 10)).to_le_bytes());
        entry[8..12].copy_from_slice(&header.encode());
        entry[12..16].copy_from_slice(&address_bytes[..4]);
        entry[16..20].copy_from_slice(&(u32::from(address_bytes[4]) | flags).to_le_bytes());
        entry[20..24].copy_from_slice(&info1.to_le_bytes());
        entry[24..28].copy_from_slice(&info2.to_le_bytes());
        Ok(entry)
    }
}

/// Decode the status TLV's header and bounded body before correlation.
///
/// # Errors
/// Rejects an incomplete TLV header or declared payload, an unknown REO
/// status tag, or a truncated status body.
pub fn decode_status(entry: &[u8]) -> Result<Status, Error> {
    let (header, tail) = entry.split_first_chunk::<8>().ok_or(Error::TruncatedTlv)?;
    let [h0, h1, h2, h3, ..] = *header;
    let word = u32::from_le_bytes([h0, h1, h2, h3]);
    let tag = (u16::from_le_bytes([h0, h1]) >> 1) & 0x01ff;
    let [l0, l1, ..] = (word >> 10).to_le_bytes();
    let len = usize::from(u16::from_le_bytes([l0, l1]) & 0x0fff);
    let payload = tail.get(..len).ok_or(Error::TruncatedTlv)?;
    // Validate the complete known layout, even though retirement only
    // consumes the uniform header and flush error bits.
    let minimum = match tag {
        285 => 104,
        287 => 100,
        172 => 8,
        _ => return Err(Error::Status(reo::Error::InvalidStatusTag(tag))),
    };
    if payload.len() < minimum {
        return Err(Error::Status(reo::Error::TruncatedStatus));
    }
    Ok(Status::parse(tag, payload)?)
}
