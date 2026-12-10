// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (C) 2023 MediaTek Inc.
// Wire definitions: mt76_connac3_mac.h; mt7925_mac_tx_free in mt7925/mac.c.
//! Connac3 firmware token-free notifications over complete RX chains.
//!
//! Validate the complete counted prefix before exposing any records. The
//! wire count counts non-sentinel MSDU IDs, not pair/header words. Unknown
//! raw IDs remain observable; only the token owner may resolve them.

use crate::{
    rx::{self, PacketKind},
    status::Station,
};
use wireless_ieee80211::scatter::Cursor;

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
    /// The declared DMA extent is smaller than the header, unaligned,
    /// or differs from the synchronized receive extent.
    Extent,
    /// The final two-ID word would exceed the declared MSDU count.
    Count,
}

/// Header metadata from the notification, independent of host ownership.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Header {
    /// Number of non-sentinel MSDU IDs in the counted prefix.
    pub count: u16,
    /// Firmware's byte-length field, checked against the original
    /// synchronized raw `PCIe` receive extent.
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
        /// Raw four-bit transmission count code; units are not calibrated.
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

/// Raw aggregate header-code histograms, independent of packet status.
///
/// Each header contributes once, regardless of the following token count.
/// Neither histogram is an over-the-air attempt or delivered-packet denominator.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Counters {
    /// Frequency of each four-bit count code (zero and fifteen retained).
    pub count_codes: [u64; 16],
    /// Frequency of each two-bit status code.
    pub status_codes: [u64; 4],
    /// Observed nonempty pair sections, including sections without headers.
    pub groups: u64,
    /// Token indications in those sections, not an MPDU count.
    pub tokens: u64,
    /// A counter overflowed and saturated; totals are then lower bounds.
    pub saturated: bool,
}

impl Counters {
    const fn add(value: &mut u64, increment: u64, saturated: &mut bool) {
        if let Some(sum) = value.checked_add(increment) {
            *value = sum;
        } else {
            *value = u64::MAX;
            *saturated = true;
        }
    }

    /// Accumulate disjoint observations without wrapping lifetime counters.
    pub fn merge(&mut self, other: &Self) {
        self.saturated |= other.saturated;
        for (total, count) in self.count_codes.iter_mut().zip(other.count_codes) {
            Self::add(total, count, &mut self.saturated);
        }
        for (total, count) in self.status_codes.iter_mut().zip(other.status_codes) {
            Self::add(total, count, &mut self.saturated);
        }
        Self::add(&mut self.groups, other.groups, &mut self.saturated);
        Self::add(&mut self.tokens, other.tokens, &mut self.saturated);
    }

    /// The reference driver's retry-code sum, not a calibrated retry count.
    /// Returns None on overflow rather than inventing a usable total.
    #[must_use = "Preserve unknown overflow rather than treating it as a valid retry sum"]
    pub fn reference_retry_sum(&self) -> Option<u64> {
        if self.saturated {
            return None;
        }
        self.count_codes
            .iter()
            .enumerate()
            .try_fold(0_u64, |sum, (code, count)| {
                sum.checked_add(count.checked_mul(code.saturating_sub(1) as u64)?)
            })
    }

    /// The reference driver's count of nonzero aggregate status headers.
    /// Not a count of individual failed packets.
    #[must_use = "Preserve unknown overflow rather than treating it as a valid failure sum"]
    pub fn reference_failure_sum(&self) -> Option<u64> {
        if self.saturated {
            return None;
        }
        self.status_codes[1..]
            .iter()
            .try_fold(0_u64, |sum, count| sum.checked_add(*count))
    }
}

/// One contiguous pair section of a validated notification.
///
/// Attribution
/// requires at least one original accepted token, and every token in the
/// section must independently resolve the same exact WCID incarnation.
/// A header alone (or an unknown, duplicate or mixed token) cannot qualify
/// an association lifetime. No header is assigned to an individual token.
#[derive(Debug)]
pub struct PairGroup {
    wlan: Option<u16>,
    station: Option<Station>,
    ambiguous: bool,
    counts: Counters,
}

impl PairGroup {
    /// Start a new wire pair section (None for the unpaired prefix).
    #[must_use = "Retain the original pair section while observing token releases"]
    pub fn new(wlan: Option<u16>) -> Self {
        Self {
            wlan,
            station: None,
            ambiguous: false,
            counts: Counters::default(),
        }
    }

    /// Observe one decoded aggregate header in this section.
    pub fn header(&mut self, attempts: u8, status: u8) {
        let (Some(count), Some(state)) = (
            self.counts.count_codes.get_mut(usize::from(attempts)),
            self.counts.status_codes.get_mut(usize::from(status)),
        ) else {
            self.ambiguous = true;
            return;
        };
        Counters::add(count, 1, &mut self.counts.saturated);
        Counters::add(state, 1, &mut self.counts.saturated);
        self.counts.groups = 1;
    }

    /// Observe a token indication and its original accepted owner, if any.
    /// The owner must be projected before the terminal token is released.
    pub fn token(&mut self, station: Option<Station>) {
        Counters::add(&mut self.counts.tokens, 1, &mut self.counts.saturated);
        self.counts.groups = 1;
        match station {
            Some(station) if Some(station.wlan) == self.wlan => {
                if self.station.is_some_and(|original| original != station) {
                    self.ambiguous = true;
                } else {
                    self.station = Some(station);
                }
            }
            _ => self.ambiguous = true,
        }
    }

    /// Original station identity, only for an unambiguous complete section.
    #[must_use = "Only attribute complete unambiguous sections to their original station"]
    pub const fn station(&self) -> Option<Station> {
        if self.ambiguous || self.counts.tokens == 0 || self.counts.saturated {
            None
        } else {
            self.station
        }
    }

    /// Raw statistics even if attribution was not possible.
    #[must_use = "Retain raw aggregate evidence independently of attribution"]
    pub const fn counters(&self) -> &Counters {
        &self.counts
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

/// A fully validated notification. The borrowed fragment cursor is replayed
/// without copying packet payloads or allocating a list of records.
#[derive(Clone, Debug)]
pub struct Notification<'a, I> {
    header: Header,
    words: Cursor<'a, I>,
}

impl<'a, I: Iterator<Item = &'a [u8]> + Clone> Notification<'a, I> {
    /// Validate the counted prefix of the complete synchronized RX frame.
    /// Trailing complete words inside the declared extent are ignored
    /// after the counted token prefix, as in the reference implementation.
    ///
    /// # Errors
    /// Invalid fixed header, packet type, unsupported version, or a
    /// inconsistent declared DMA extent or truncated/over-counted token prefix.
    pub fn parse(fragments: I) -> Result<Self, Error> {
        let mut words = Cursor::new(fragments);
        let first = words.word().map_err(|_| Error::Header)?;
        let second = words.word().map_err(|_| Error::Header)?;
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
        let declared = usize::from(header.rx_bytes);
        let actual = words.clone().remaining().map_err(|_| Error::Extent)?;
        if declared.checked_sub(8) != Some(actual) || !declared.is_multiple_of(4) {
            return Err(Error::Extent);
        }
        let mut remaining = header.count;
        let mut wlan = None;
        let mut validation = words.clone();
        while remaining != 0 {
            let word = validation.word().map_err(|_| Error::Truncated)?;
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
            let record = decode(words.word().ok()?, &mut wlan);
            remaining = remaining.checked_sub(record.count())?;
            Some(record)
        })
    }

    /// Observe the counted prefix in original pair sections. The release
    /// callback applies each token transition and returns its original
    /// station identity only on the first accepted indication.
    ///
    /// The group callback sees complete nonempty sections, including
    /// unpaired or ambiguous ones. A failing token transition does not
    /// publish the unfinished section or replay completed ones.
    ///
    /// # Errors
    /// The original error from the release callback.
    pub fn observe_pairs<E>(
        &self,
        mut release: impl FnMut(Release) -> Result<Option<Station>, E>,
        mut record: impl FnMut(&PairGroup),
    ) -> Result<(), E> {
        let mut group = PairGroup::new(None);
        for word in self.records() {
            match word {
                Record::Pair { wlan } => {
                    if group.counters().groups != 0 {
                        record(&group);
                    }
                    group = PairGroup::new(Some(wlan));
                }
                Record::Header {
                    attempts, status, ..
                } => group.header(attempts, status),
                Record::Tokens { .. } => {
                    for indication in word.releases() {
                        group.token(release(indication)?);
                    }
                }
            }
        }
        if group.counters().groups != 0 {
            record(&group);
        }
        Ok(())
    }

    /// Replay only the token-free indications, preserving pair context.
    pub fn releases(&self) -> impl Iterator<Item = Release> + '_ {
        self.records().flat_map(Record::releases)
    }
}
