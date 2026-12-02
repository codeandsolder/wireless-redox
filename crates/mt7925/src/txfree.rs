// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (C) 2023 MediaTek Inc.
// Wire definitions: mt76_connac3_mac.h; mt7925_mac_tx_free in mt7925/mac.c.
//! Connac3 firmware token-free notifications over complete RX chains.
//!
//! Validate the complete counted prefix before exposing any records. The
//! wire count counts non-sentinel MSDU IDs, not pair/header words. Unknown
//! raw IDs remain observable; only the token owner may resolve them.

use crate::rx::{self, PacketKind};

const SENTINEL: u16 = 0x7fff;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Invalid notification geometry or unsupported version.
pub enum Error {
    /// At least the two fixed words must be present.
    Header,
    /// This frame is not a TX-free notification.
    PacketType,
    /// The reference requires protocol version four or later.
    Version(u8),
    /// The counted record prefix is incomplete.
    Truncated,
    /// The final two-ID word would exceed the declared MSDU count.
    Count,
}

/// Header metadata from the notification, independent of host ownership.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Header {
    /// Number of non-sentinel MSDU IDs in the counted prefix.
    pub count: u16,
    /// Firmware's byte-length field; the actual synchronized RX extent
    /// bounds parsing, as in the reference.
    pub rx_bytes: u16,
    /// Wire version (four through fifteen).
    pub version: u8,
}

/// One raw token-free indication and its current station-pair context.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Release {
    /// Fifteen-bit wire MSDU ID, excluding the sentinel.
    pub id: u16,
    /// Most recent station identifier, if a pair word was received.
    pub wlan: Option<u16>,
}

/// Decoded records in their original order. A header contributes aggregate
/// station retry/failure statistics, not a per-token acknowledgement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Record {
    /// New station pair context; bit 31 takes priority over bit 30.
    Pair {
        /// Twelve-bit station index.
        wlan: u16,
    },
    /// Aggregate transmission statistics for the current pair.
    Header {
        /// Current station index, absent before the first pair.
        wlan: Option<u16>,
        /// Number of transmission attempts, zero if unspecified.
        attempts: u8,
        /// Raw two-bit transmission status.
        status: u8,
    },
    /// Two packed IDs, individually absent for the 0x7fff sentinel.
    Tokens {
        /// Current station index, absent before the first pair.
        wlan: Option<u16>,
        /// IDs in low-word then high-word order.
        ids: [Option<u16>; 2],
    },
}

impl Record {
    /// Count of real IDs carried by this record.
    #[must_use = "only real MSDU IDs count toward the wire total"]
    pub fn count(self) -> u16 {
        match self {
            Self::Tokens { ids, .. } => ids.into_iter().map(|id| u16::from(id.is_some())).sum(),
            _ => 0,
        }
    }

    /// The token release indications carried by this record, in wire order.
    pub fn releases(self) -> impl Iterator<Item = Release> {
        let (wlan, ids) = match self {
            Self::Tokens { wlan, ids } => (wlan, ids),
            _ => (None, [None; 2]),
        };
        ids.into_iter()
            .flatten()
            .map(move |id| Release { id, wlan })
    }
}

fn decode(word: u32, wlan: &mut Option<u16>) -> Record {
    if word & (1 << 31) != 0 {
        let id = ((word >> 12) & 0x0fff) as u16;
        *wlan = Some(id);
        Record::Pair { wlan: id }
    } else if word & (1 << 30) != 0 {
        Record::Header {
            wlan: *wlan,
            attempts: ((word >> 24) & 0xf) as u8,
            status: ((word >> 28) & 3) as u8,
        }
    } else {
        let low = (word & 0x7fff) as u16;
        let high = ((word >> 15) & 0x7fff) as u16;
        Record::Tokens {
            wlan: *wlan,
            ids: [
                (low != SENTINEL).then_some(low),
                (high != SENTINEL).then_some(high),
            ],
        }
    }
}

#[derive(Clone, Debug)]
struct Words<'a, I> {
    fragments: I,
    current: &'a [u8],
}

impl<'a, I: Iterator<Item = &'a [u8]>> Words<'a, I> {
    const fn new(fragments: I) -> Self {
        Self {
            fragments,
            current: &[],
        }
    }
}

impl<'a, I: Iterator<Item = &'a [u8]>> Iterator for Words<'a, I> {
    type Item = u32;

    fn next(&mut self) -> Option<u32> {
        // Most words reside within a single DMA fragment.
        if let Some((word, rest)) = self.current.split_first_chunk::<4>() {
            self.current = rest;
            return Some(u32::from_le_bytes(*word));
        }
        let mut word = [0; 4];
        let mut tail = word.as_mut_slice();
        while !tail.is_empty() {
            if self.current.is_empty() {
                self.current = self.fragments.next()?;
                continue;
            }
            let count = self.current.len().min(tail.len());
            let (source, rest) = self.current.split_at(count);
            self.current = rest;
            let (target, remaining) = tail.split_at_mut(count);
            target.copy_from_slice(source);
            tail = remaining;
        }
        Some(u32::from_le_bytes(word))
    }
}

/// A fully validated notification. The borrowed fragment cursor is replayed
/// without copying packet payloads or allocating a list of records.
#[derive(Clone, Debug)]
pub struct Notification<'a, I> {
    header: Header,
    words: Words<'a, I>,
}

impl<'a, I: Iterator<Item = &'a [u8]> + Clone> Notification<'a, I> {
    /// Validate the counted prefix of the complete synchronized RX frame.
    /// Following bytes are ignored, as in the reference implementation.
    ///
    /// # Errors
    /// Invalid fixed header, packet type, unsupported version, or a
    /// truncated/over-counted token prefix.
    pub fn parse(fragments: I) -> Result<Self, Error> {
        let mut words = Words::new(fragments);
        let first = words.next().ok_or(Error::Header)?;
        let second = words.next().ok_or(Error::Header)?;
        if rx::classify(first) != PacketKind::TxFree {
            return Err(Error::PacketType);
        }
        let version = ((second >> 16) & 0xf) as u8;
        if version < 4 {
            return Err(Error::Version(version));
        }
        let header = Header {
            count: ((first >> 16) & 0x3ff) as u16,
            rx_bytes: (first & 0xffff) as u16,
            version,
        };
        let mut remaining = header.count;
        let mut wlan = None;
        let mut validation = words.clone();
        while remaining != 0 {
            let word = validation.next().ok_or(Error::Truncated)?;
            remaining = remaining
                .checked_sub(decode(word, &mut wlan).count())
                .ok_or(Error::Count)?;
        }
        Ok(Self { header, words })
    }

    /// Fixed notification metadata.
    #[must_use = "inspect the validated wire header"]
    pub const fn header(&self) -> Header {
        self.header
    }

    /// Replay every validated record in wire order, stopping at the declared
    /// count, including any preceding station pair and statistics words.
    pub fn records(&self) -> impl Iterator<Item = Record> + '_ {
        let mut words = self.words.clone();
        let mut remaining = self.header.count;
        let mut wlan = None;
        core::iter::from_fn(move || {
            if remaining == 0 {
                return None;
            }
            let record = decode(words.next()?, &mut wlan);
            remaining = remaining.checked_sub(record.count())?;
            Some(record)
        })
    }

    /// Replay only the token-free indications, preserving pair context.
    pub fn releases(&self) -> impl Iterator<Item = Release> + '_ {
        self.records().flat_map(Record::releases)
    }
}
