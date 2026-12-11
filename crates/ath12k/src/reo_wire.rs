// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (c) 2018-2021 The Linux Foundation. All rights reserved.
// Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
// Wire layouts from ath12k/hal.h, wifi7/hal_desc.h and wifi7/hal_rx.c.
//! Wave 7 REO command and status descriptors (QSDK13 QCA5332/QCN6432).
//!
//! IPQ5332 and QCN6432 on Wave 7 both use the 64-bit TLV header.
//! A 32-bit-header chip must have its own explicit layout, not a fallback.

use crate::reo::{self, CommandHeader, Kind, Operation, Replay, Status};

/// Command ring stride: eight-byte TLV header plus 40-byte largest body.
pub const COMMAND_BYTES: usize = 48;
/// Status ring stride: eight-byte TLV header plus 104-byte largest body.
pub const STATUS_BYTES: usize = 112;

/// Invalid REO wire representation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Invalid queue or cache-line DMA address.
    InvalidAddress,
    /// Command requires a completion status.
    StatusRequired,
    /// Status TLV does not contain its declared payload.
    TruncatedTlv,
    /// Invalid decoded command status.
    Status(reo::Error),
}

impl From<reo::Error> for Error {
    fn from(error: reo::Error) -> Self {
        Self::Status(error)
    }
}

/// Typed REO commands, without the original flag union.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Command {
    /// Request the statistics of a queue.
    QueueStats {
        /// DMA address of the queue.
        address: u64,
        /// Whether to clear statistics after reading.
        clear: bool,
    },
    /// Submit an allocation-bound queue operation.
    Queue(Operation),
    /// Flush the entire REO cache, not an allocation-bound line.
    ///
    /// The group recovery owner must stop admission and retain all original
    /// DMA owners. A successful status is not a cache-block, idle, or
    /// interconnect isolation witness.
    FlushEntireCache {
        /// Optional valid queue descriptor address. QSDK MLO migration
        /// supplies one despite the generated layout declaring it ignored.
        address: Option<u64>,
    },
    /// Explicitly unblock the whole cache after a whole-cache flush.
    /// The original cache owner must be retained until matching success
    /// and physical block-bit readback; per-resource unblocks are different.
    UnblockEntireCache,
}

impl Command {
    /// Command family for the encoded descriptor.
    #[must_use = "correlate the resulting status with this command kind"]
    pub const fn kind(self) -> Kind {
        match self {
            Self::QueueStats { .. } => Kind::QueueStats,
            Self::Queue(operation) => operation.kind(),
            Self::FlushEntireCache { .. } => Kind::FlushCache,
            Self::UnblockEntireCache => Kind::UnblockEntireCache,
        }
    }

    /// Encode a complete fixed-stride command ring entry.
    ///
    /// # Errors
    /// Queue-addressed commands require a valid 40-bit, 128-byte-aligned
    /// address. Queue operations and entire-cache flush must request a
    /// status. Unused descriptor bytes are zeroed.
    pub fn encode(self, header: CommandHeader) -> Result<[u8; COMMAND_BYTES], Error> {
        let (tag, address, flags, info1, info2) = match self {
            Self::QueueStats { address, clear } => {
                (281_u32, Some(address), u32::from(clear) << 8, 0_u32, 0_u32)
            }
            Self::FlushEntireCache { address } => {
                if !header.status_required {
                    return Err(Error::StatusRequired);
                }
                (283, address, 1 << 14, 0, 0)
            }
            Self::UnblockEntireCache => {
                if !header.status_required {
                    return Err(Error::StatusRequired);
                }
                (284, None, 0, 0, 0)
            }
            Self::Queue(operation) => {
                if !header.status_required {
                    return Err(Error::StatusRequired);
                }
                match operation {
                    Operation::ObserveBlockAck { address } => {
                        return Self::QueueStats {
                            address,
                            clear: false,
                        }
                        .encode(header);
                    }
                    Operation::ConfigureReplay { address, replay } => {
                        let enable = u32::from(replay == Replay::Enable48);
                        // PN check, PN size, sequence valid, PN valid and PN.
                        // Reset PN and sequence validity; 48-bit PN size is 1.
                        (
                            339,
                            Some(address),
                            (1 << 19) | (1 << 23) | (1 << 25) | (1 << 29) | (1 << 30),
                            enable << 27,
                            1 | (enable << 10),
                        )
                    }
                    Operation::ConfigureBlockAck { address, agreement } => {
                        // ath12k_hal_reo_cmd_update_rx_queue: set BA window;
                        // on ADDBA also update SSN. DELBA leaves SSN alone.
                        // Minimum hardware BA field is 2-1.
                        let window = agreement.map_or(1, |a| a.window().get()).max(2);
                        let ssn = agreement.map_or(0, |a| u32::from(a.start().get()));
                        (
                            339,
                            Some(address),
                            (1 << 18) | (u32::from(agreement.is_some()) << 26),
                            0,
                            u32::from(window - 1) | (ssn << 11),
                        )
                    }
                    // Preserve the driver's valid-bit update workaround
                    // and the encoder's minimum BA window field (2-1).
                    Operation::Delete { address } => (339, Some(address), 1 << 9, 1 << 16, 1),
                    Operation::Flush {
                        address,
                        forward_all,
                        bitmap_1k,
                        ..
                    } => (
                        283,
                        Some(address),
                        (u32::from(forward_all) << 8) | (u32::from(bitmap_1k) << 15),
                        0,
                        0,
                    ),
                }
            }
        };
        if address.is_some_and(|address| {
            address == 0
                || address >= (1 << 40)
                || !address.is_multiple_of(u64::from(reo::CACHE_LINE_BYTES))
        }) {
            return Err(Error::InvalidAddress);
        }
        let address_bytes = address.unwrap_or(0).to_le_bytes();
        let mut entry = [0; COMMAND_BYTES];
        // Both chip-specific generated structs contain ten dwords, including
        // the final TLV64 padding word. QSDK HAL declares sizeof(struct).
        entry[..8].copy_from_slice(&u64::from((tag << 1) | (40 << 10)).to_le_bytes());
        entry[8..12].copy_from_slice(&header.encode());
        entry[12..16].copy_from_slice(&address_bytes[..4]);
        if self == Self::UnblockEntireCache {
            entry[12] = 1; // unblock_type = entire cache
        }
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
    match tag {
        285 | 287 | 172 | 288 => {}
        _ => return Err(Error::Status(reo::Error::InvalidStatusTag(tag))),
    }
    if payload.len() != STATUS_BYTES - 8 {
        return Err(Error::Status(reo::Error::TruncatedStatus));
    }
    Ok(Status::parse(tag, payload)?)
}
