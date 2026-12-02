// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (C) 2023 MediaTek Inc.
// Wire fields: mt76_connac3_mac.h; mt7925_mac_add_txs in mt7925/mac.c.
//! Firmware TX-status reports, independent of DMA/token retirement.

use crate::{
    mac_rx::{Error, Mode, Width},
    rx::{self, PacketKind},
};
use wireless_ieee80211::scatter::Cursor;

/// Fixed TX-status record size in bytes.
pub const RECORD_BYTES: usize = 48;
const HEADER_BYTES: usize = 16;

/// Rate reported by a matched transmit-status record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Rate {
    /// PHY mode.
    pub mode: Mode,
    /// Legacy rate code or MCS.
    pub index: u8,
    /// Spatial streams after STBC adjustment.
    pub streams: u8,
    /// Reported bandwidth.
    pub width: Width,
    /// STBC indication.
    pub stbc: bool,
    /// HE DCM indication.
    pub dcm: bool,
}

/// Raw record and the matching firmware station/PID identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Status {
    /// Exact twelve-word record.
    pub raw: [u32; 12],
    /// Station index.
    pub wlan: u16,
    /// Firmware packet ID.
    pub pid: u8,
    /// Hardware band index.
    pub band: u8,
    /// Record format.
    pub format: u8,
}

impl Status {
    /// Decode a full status record without conflating it with TX-free.
    #[must_use = "match the report to a live station and packet ID"]
    pub const fn decode(raw: [u32; 12]) -> Self {
        Self {
            wlan: ((raw[2] >> 16) & 0x0fff) as u16,
            pid: raw[3].to_le_bytes()[3],
            band: ((raw[2] >> 28) & 3) as u8,
            format: ((raw[0] >> 23) & 3) as u8,
            raw,
        }
    }

    /// The reference accepts formats zero and one and host PIDs >= 3.
    #[must_use = "do not match firmware-only or unsupported status records"]
    pub const fn host_report(&self) -> bool {
        self.format <= 1 && self.pid >= 3
    }

    /// ACK evidence for a matched host report, not a token-free notification.
    #[must_use = "report ACK only after matching the station/PID owner"]
    pub const fn acknowledged(&self) -> Option<bool> {
        if self.host_report() {
            Some(self.raw[0] & (7 << 16) == 0)
        } else {
            None
        }
    }

    /// Decode the reported rate. A malformed rate does not erase ACK evidence.
    ///
    /// # Errors
    /// Unsupported mode, MCS or bandwidth.
    pub fn rate(&self) -> Result<Rate, Error> {
        let word = self.raw[0];
        let mode = Mode::decode(((word >> 6) & 0xf) as u8)?;
        let index = (word & 0x3f) as u8;
        let limit = match mode {
            Mode::Ht | Mode::HtGreenfield => 31,
            Mode::Vht => 9,
            Mode::HeSu | Mode::HeExtended | Mode::HeTrigger | Mode::HeMu => 11,
            Mode::EhtSu | Mode::EhtTrigger | Mode::EhtMu => 13,
            _ => 63,
        };
        // Preserve the full legacy/HT index; HE/EHT carry DCM separately.
        let index = if matches!(
            mode,
            Mode::HeSu
                | Mode::HeExtended
                | Mode::HeTrigger
                | Mode::HeMu
                | Mode::EhtSu
                | Mode::EhtTrigger
                | Mode::EhtMu
        ) {
            index & 0xf
        } else {
            index
        };
        if index > limit {
            return Err(Error::Rate);
        }
        let stbc = self.raw[3] & (1 << 7) != 0;
        let mut streams = ((word >> 10) & 0xf) as u8 + 1;
        if stbc && streams > 1 {
            streams >>= 1;
        }
        let width = match (word >> 29) & 7 {
            0 => Width::Mhz20,
            1 => Width::Mhz40,
            2 => Width::Mhz80,
            3 => Width::Mhz160,
            4 => Width::Mhz320,
            _ => return Err(Error::Rate),
        };
        Ok(Rate {
            mode,
            index,
            streams,
            width,
            stbc,
            dcm: word & (1 << 4) != 0,
        })
    }
}

/// A checked stream of complete status reports. Trailing incomplete record
/// bytes are rejected before exposing any report.
#[derive(Debug)]
pub struct Reports<'a, I> {
    cursor: Cursor<'a, I>,
    count: usize,
}

impl<'a, I: Iterator<Item = &'a [u8]> + Clone> Reports<'a, I> {
    /// Validate the complete status extent.
    ///
    /// # Errors
    /// Invalid packet type, truncated header or incomplete record.
    pub fn parse(fragments: I) -> Result<Self, Error> {
        let mut cursor = Cursor::new(fragments);
        if rx::classify(cursor.word()?) != PacketKind::TxStatus {
            return Err(Error::PacketType);
        }
        cursor.skip(HEADER_BYTES - 4)?;
        let bytes = cursor.clone().remaining()?;
        if !bytes.is_multiple_of(RECORD_BYTES) {
            return Err(Error::Truncated);
        }
        Ok(Self {
            cursor,
            count: bytes / RECORD_BYTES,
        })
    }
}

impl<'a, I: Iterator<Item = &'a [u8]>> Iterator for Reports<'a, I> {
    type Item = Status;

    fn next(&mut self) -> Option<Self::Item> {
        if self.count == 0 {
            return None;
        }
        let raw = self.cursor.words().ok()?;
        self.count -= 1;
        Some(Status::decode(raw))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.count, Some(self.count))
    }
}
