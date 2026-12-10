// SPDX-License-Identifier: GPL-2.0-only
//! Checked original HTT report captures from the bounded Wave7 observer.
//! Capture boundaries are not PPDU lifetime or completion boundaries.

use super::{MESSAGE, Profile, Report};
use crate::ce_hw::Chip;

/// Maximum complete capture size, including metadata and record headers.
pub const MAX_BYTES: usize = 4 * 1024 * 1024;
const MAX_MESSAGE_BYTES: usize = 16 + 65535;
const MAGIC: &[u8; 8] = b"WRPPDU1\0";

/// Capture envelope errors, distinct from firmware report decoding errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Unknown version or invalid magic.
    Format,
    /// Capture exceeds the observer's bounded storage.
    Capacity,
    /// Incomplete record, invalid length or mismatched count.
    Extent,
    /// Unknown original physical member.
    Member,
    /// Captured packet is not an HTT PPDU indication.
    Message,
    /// Observer timestamps went backwards.
    Clock,
}

/// Loss accounting from the original frozen observer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Stats {
    /// Number of complete captured messages.
    pub records: u64,
    /// Messages that could not be tied to the original physical bindings.
    pub unknown_source: u64,
    /// Invalid or inaccessible original messages.
    pub rejected: u64,
    /// Complete messages omitted when the bounded capture was full.
    pub capacity_dropped: u64,
    /// Original physical bindings that changed before the capture froze.
    pub binding_changed: u64,
}

impl Stats {
    /// No observer-reported losses or physical binding changes. This does
    /// not prove that the firmware emitted all expected reports.
    #[must_use]
    pub const fn lossless(self) -> bool {
        self.unknown_source == 0
            && self.rejected == 0
            && self.capacity_dropped == 0
            && self.binding_changed == 0
    }
}

/// One original HTT message with independent physical ingress metadata.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Record<'a> {
    /// Host boottime at the serialized copy boundary.
    pub boottime_ns: u64,
    /// Original physical device binding (not a firmware pdev selector).
    pub chip: Chip,
    /// Complete borrowed skb bytes, including any transport suffix.
    pub bytes: &'a [u8],
}

impl<'a> Record<'a> {
    /// Decode this message with an explicitly chosen firmware profile.
    /// No heuristic profile selection or normalization is performed.
    ///
    /// # Errors
    /// Invalid firmware report framing or record layout.
    pub fn report(self, profile: Profile) -> Result<Report<'a>, super::Error> {
        Report::parse(profile, self.bytes)
    }
}

/// A fully checked capture envelope. No records are exposed on a
/// malformed or truncated envelope, regardless of preceding valid records.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Capture<'a> {
    stats: Stats,
    bytes: &'a [u8],
}

fn take<const N: usize>(bytes: &mut &[u8]) -> Result<[u8; N], Error> {
    let (value, remaining) = bytes.split_first_chunk().ok_or(Error::Extent)?;
    *bytes = remaining;
    Ok(*value)
}

fn u64le(bytes: &mut &[u8]) -> Result<u64, Error> {
    Ok(u64::from_le_bytes(take(bytes)?))
}

fn u32le(bytes: &mut &[u8]) -> Result<u32, Error> {
    Ok(u32::from_le_bytes(take(bytes)?))
}

fn split<'a>(remaining: &mut &'a [u8]) -> Result<Record<'a>, Error> {
    let boottime_ns = u64le(remaining)?;
    let chip = match u32le(remaining)? {
        0 => Chip::Ipq5332,
        1 => Chip::Qcn6432,
        _ => return Err(Error::Member),
    };
    let len = usize::try_from(u32le(remaining)?).map_err(|_| Error::Extent)?;
    if !(16..=MAX_MESSAGE_BYTES).contains(&len) {
        return Err(Error::Extent);
    }
    let (bytes, tail) = remaining.split_at_checked(len).ok_or(Error::Extent)?;
    if bytes.first() != Some(&MESSAGE) {
        return Err(Error::Message);
    }
    *remaining = tail;
    Ok(Record {
        boottime_ns,
        chip,
        bytes,
    })
}

impl<'a> Capture<'a> {
    /// Validate the complete original capture, including each physical
    /// source, record extent, timestamp ordering and exact record count.
    /// Losses remain explicit in the metadata; they are not silently
    /// interpreted as absent firmware reports.
    ///
    /// # Errors
    /// Invalid envelope, size, physical member, message or clock ordering.
    pub fn parse(mut bytes: &'a [u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_BYTES {
            return Err(Error::Capacity);
        }
        if &take::<8>(&mut bytes)? != MAGIC {
            return Err(Error::Format);
        }
        let stats = Stats {
            records: u64le(&mut bytes)?,
            unknown_source: u64le(&mut bytes)?,
            rejected: u64le(&mut bytes)?,
            capacity_dropped: u64le(&mut bytes)?,
            binding_changed: u64le(&mut bytes)?,
        };
        let mut tail = bytes;
        let mut last = 0;
        let mut count = 0;
        while !tail.is_empty() {
            let record = split(&mut tail)?;
            if record.boottime_ns < last {
                return Err(Error::Clock);
            }
            last = record.boottime_ns;
            count += 1;
        }
        if count != stats.records {
            return Err(Error::Extent);
        }
        Ok(Self { stats, bytes })
    }

    /// Original frozen observer accounting.
    #[must_use]
    pub const fn stats(self) -> Stats {
        self.stats
    }

    /// Iterate complete original messages without allocating or copying.
    pub fn iter(self) -> impl Iterator<Item = Record<'a>> {
        let mut remaining = self.bytes;
        core::iter::from_fn(move || split(&mut remaining).ok())
    }
}
