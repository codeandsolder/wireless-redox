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

/// Decoded Connac3 rate fields shared by TX status and the RX vector.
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

/// The first five words of one TX-status record. The original lab trace
/// records exactly this prefix. It is not a complete report and cannot
/// be passed to the PID completion owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Prefix([u32; 5]);

impl Prefix {
    /// Decode the captured prefix without inventing the missing suffix.
    #[must_use = "preserve the original partial evidence"]
    pub const fn decode(raw: [u32; 5]) -> Self {
        Self(raw)
    }

    /// Original captured words.
    #[must_use = "retain the raw field provenance"]
    pub const fn raw(self) -> [u32; 5] {
        self.0
    }

    /// Twelve-bit station index.
    #[must_use = "do not substitute an interface or link index"]
    pub const fn wlan(self) -> u16 {
        ((self.0[2] >> 16) & 0x0fff) as u16
    }

    /// Firmware packet identifier.
    #[must_use = "retain the wire PID without assigning ownership"]
    pub const fn pid(self) -> u8 {
        self.0[3].to_le_bytes()[3]
    }

    /// Physical hardware band index, not an IEEE frequency band.
    #[must_use = "retain the original hardware band observation"]
    pub const fn band(self) -> u8 {
        ((self.0[2] >> 28) & 3) as u8
    }

    /// Wire format identifier; only 0 and 1 are accepted on MT7925.
    #[must_use = "retain the original format identifier"]
    pub const fn format(self) -> u8 {
        ((self.0[0] >> 23) & 3) as u8
    }
}

/// Host-requestable TX status format code. Formats 2 and 3 have no
/// qualified MT7925 request/ownership contract.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ReportFormat {
    /// Per-packet terminal report.
    Packet = 0,
    /// Alternate format tag; body semantics are not qualified on MT7925.
    FormatOne = 1,
}

impl ReportFormat {
    /// Decode the two supported wire format codes.
    #[must_use = "Reject unknown wire formats rather than interpreting their fields"]
    pub const fn decode(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::Packet),
            1 => Some(Self::FormatOne),
            _ => None,
        }
    }

    /// The original Connac3 TXD5 format-selector bit.
    #[must_use = "Encode the original requested TX status format in TXD5"]
    pub const fn descriptor_bit(self) -> u32 {
        (self as u32) << 8
    }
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
        let [zero, one, two, three, four, ..] = raw;
        let prefix = Prefix::decode([zero, one, two, three, four]);
        Self {
            wlan: prefix.wlan(),
            pid: prefix.pid(),
            band: prefix.band(),
            format: prefix.format(),
            raw,
        }
    }

    /// View the actual five-word common prefix of this full report.
    #[must_use = "retain the original common metadata"]
    pub const fn prefix(&self) -> Prefix {
        let [zero, one, two, three, four, ..] = self.raw;
        Prefix::decode([zero, one, two, three, four])
    }

    /// The cached identity must describe the original wire record.
    pub(crate) const fn coherent(&self) -> bool {
        let prefix = self.prefix();
        self.wlan == prefix.wlan()
            && self.pid == prefix.pid()
            && self.band == prefix.band()
            && self.format == prefix.format()
    }

    /// Formats zero and one with a host PID and explicit host-report routing.
    #[must_use = "do not match firmware-only or unsupported status records"]
    pub const fn host_report(&self) -> bool {
        self.coherent() && self.format <= 1 && self.pid >= 3 && self.raw[0] & (1 << 15) != 0
    }

    /// Packet ACK evidence for a matched, ACK-eligible host report.
    ///
    /// Format one has an unqualified body, not terminal packet ACK evidence.
    /// The ACK/RTS/queue timeout bits identify a failed packet; BIP,
    /// TXOP or Block Ack error alone cannot establish a positive ACK.
    /// Power-save and aggregation indicators are not errors.
    #[must_use = "report ACK only after matching the original ACK-eligible station/PID owner"]
    pub const fn acknowledged(&self) -> Option<bool> {
        if self.format != 0 || !self.host_report() {
            None
        } else if self.raw[0] & (7 << 16) != 0 {
            Some(false)
        } else if self.raw[0] & ((1 << 19) | (1 << 20) | (1 << 22)) != 0 {
            None
        } else {
            Some(true)
        }
    }

    /// Decode the reported rate. A malformed rate does not erase ACK evidence.
    ///
    /// # Errors
    /// Unsupported mode, MCS or bandwidth.
    pub fn rate(&self) -> Result<Rate, Error> {
        self.prefix().rate()
    }
}

impl Prefix {
    /// Decode the rate from the captured common fields, independently of ACK
    /// and ownership. No missing format-specific fields are synthesized.
    ///
    /// # Errors
    /// Unsupported mode, MCS or bandwidth.
    pub fn rate(self) -> Result<Rate, Error> {
        let word = self.0[0];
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
        let stbc = self.0[3] & (1 << 7) != 0;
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
    /// Validate the complete raw `PCIe` RX DMA status extent.
    ///
    /// The stock raw RX path uses four header words and twelve-word
    /// records. The eight-word skb framing is not this DMA contract.
    /// # Errors
    /// Invalid packet type, truncated header or inconsistent declared
    /// byte count/record extent.
    pub fn parse(fragments: I) -> Result<Self, Error> {
        let mut cursor = Cursor::new(fragments);
        let header = cursor.word()?;
        if rx::classify(header) != PacketKind::TxStatus {
            return Err(Error::PacketType);
        }
        let [lo, hi, ..] = header.to_le_bytes();
        let declared = usize::from(u16::from_le_bytes([lo, hi]));
        cursor.skip(HEADER_BYTES - 4)?;
        let bytes = cursor.clone().remaining()?;
        if declared.checked_sub(HEADER_BYTES) != Some(bytes) || !bytes.is_multiple_of(RECORD_BYTES)
        {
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
