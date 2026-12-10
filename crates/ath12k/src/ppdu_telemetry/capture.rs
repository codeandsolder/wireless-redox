// SPDX-License-Identifier: GPL-2.0-only
//! Checked original HTT report captures from the bounded Wave7 observer.
//! Capture boundaries are not PPDU lifetime or completion boundaries.

use super::{MESSAGE, Profile, Report};
use crate::{ce_hw::Chip, clock_telemetry::MLO_OFFSET_ID, wbm};

/// Maximum complete capture size, including metadata and record headers.
pub const MAX_BYTES: usize = 4 * 1024 * 1024;
const MAX_MESSAGE_BYTES: usize = 16 + 65535;
const MAGIC: &[u8; 8] = b"WRPPDU1\0";
const MIXED_MAGIC: &[u8; 8] = b"WRPPDU2\0";
const TIMING_MAGIC: &[u8; 8] = b"WRPPDU3\0";
const WBM_MEMBER_BIT: u32 = 1 << 31;
const REGISTER_MEMBER_BIT: u32 = 1 << 30;
const OFFSET_PAYLOAD: usize = 32;
const REGISTER_PAYLOAD: usize = 72;
const WBM_PAYLOAD: usize = 28;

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
    /// Unknown original observation or invalid typed record metadata.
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
    #[must_use = "capture loss must be accounted for before accepting diagnostic evidence"]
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

/// Original status-only WBM entry. The observer omits the first two
/// address words; no cookie lookup or terminal ownership is possible.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WbmRecord<'a> {
    /// Host boottime at the serialized copy boundary.
    pub boottime_ns: u64,
    /// Original physical member.
    pub chip: Chip,
    /// Original WBM2SW ring identifier.
    pub ring: u8,
    /// Original descriptor words 2..7, little endian.
    pub status: &'a [u8; 24],
}

impl WbmRecord<'_> {
    /// Decode diagnostic status without exposing a synthetic completion
    /// cookie or granting any ownership/credit.
    #[must_use = "the decoded status is the only result of this query"]
    pub fn tqm(self) -> Option<wbm::TqmStatus> {
        self.decode()?.tqm()
    }

    /// Original releasing block and raw reason, not a terminal receipt.
    #[must_use = "the original source and reason must be retained for diagnostic attribution"]
    pub fn source(self) -> Option<(wbm::Source, u8)> {
        let entry = self.decode()?;
        Some((entry.source(), entry.reason()))
    }

    /// Copy original timing evidence without exposing the omitted address
    /// words as a completion identity. The caller must supply the actual
    /// boot of this record's independently identified physical member.
    ///
    /// # Errors
    /// The original ring is not a TX completion ring.
    pub fn timing_evidence(
        self,
        boot: crate::transport::BootIdentity,
        field: crate::clock_telemetry::PacketField,
    ) -> Result<Option<crate::clock_telemetry::PacketEvidence>, crate::clock_telemetry::Error> {
        use crate::clock_telemetry::{CompletionRing, PacketEvidence};
        let ring = CompletionRing::new(boot, self.ring)?;
        Ok(self
            .decode()
            .and_then(|entry| PacketEvidence::tqm(ring, entry, field)))
    }

    fn decode(self) -> Option<wbm::Completion> {
        let mut bytes = [0; wbm::COMPLETION_BYTES];
        bytes[8..].copy_from_slice(self.status);
        wbm::Completion::parse(&bytes).ok()
    }
}

/// Original HTT MLO timing indication, not a PPDU observation.
/// The complete original payload is retained for the clock decoder.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OffsetRecord<'a> {
    /// Host boottime at the serialized copy boundary.
    pub boottime_ns: u64,
    /// Original physical member, independent of the wire selectors.
    pub chip: Chip,
    /// Exact original timing indication extent.
    pub bytes: &'a [u8; OFFSET_PAYLOAD],
}

/// Original host bracket around one group of MMIO reads.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReadBracket {
    /// Host timestamp before the original register access.
    pub before_ns: u64,
    /// Host timestamp after the original register access.
    pub after_ns: u64,
}

/// Original stock register observation.
///
/// Even invalid aperture observations retain raw words; a numeric zero is not an absence or validity marker.
/// No clock identity, frequency, counter order or cross-time qualification
/// is implied by envelope decoding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RegisterRecord {
    /// Host boottime at the end of the observation.
    pub boottime_ns: u64,
    /// Original physical member.
    pub chip: Chip,
    /// Host boottime before aperture admission.
    pub observation_before_ns: u64,
    /// Original aperture selector before the read batch.
    pub selector_before: u32,
    /// Original resolution register.
    pub resolution: u32,
    /// Original aperture selector after the read batch.
    pub selector_after: u32,
    /// Observer's own aperture-validity result, not calibrated timing.
    pub valid: bool,
    /// Host bracket around the TQM reference read.
    pub tqm_bracket: ReadBracket,
    /// Host bracket around the three MXI reads.
    pub mxi_bracket: ReadBracket,
    /// Original 32-bit TQM reference word.
    pub tqm: u32,
    /// Original MXI word0, word1-before and word1-after.
    pub mxi_words: [u32; 3],
}

impl RegisterRecord {
    fn parse(boottime_ns: u64, chip: Chip, mut bytes: &[u8]) -> Result<Self, Error> {
        let observation_before_ns = u64le(&mut bytes)?;
        let selector_before = u32le(&mut bytes)?;
        let resolution = u32le(&mut bytes)?;
        let selector_after = u32le(&mut bytes)?;
        let valid = match u32le(&mut bytes)? {
            0 => false,
            1 => true,
            _ => return Err(Error::Message),
        };
        let tqm_bracket = ReadBracket {
            before_ns: u64le(&mut bytes)?,
            after_ns: u64le(&mut bytes)?,
        };
        let mxi_bracket = ReadBracket {
            before_ns: u64le(&mut bytes)?,
            after_ns: u64le(&mut bytes)?,
        };
        let tqm = u32le(&mut bytes)?;
        let mxi_words = [u32le(&mut bytes)?, u32le(&mut bytes)?, u32le(&mut bytes)?];
        if observation_before_ns > boottime_ns {
            return Err(Error::Clock);
        }
        // A failed aperture admission may have left all read fields zero;
        // it must not be interpreted as a successful bracket.
        if valid
            && !(observation_before_ns <= tqm_bracket.before_ns
                && tqm_bracket.before_ns <= tqm_bracket.after_ns
                && tqm_bracket.after_ns <= mxi_bracket.before_ns
                && mxi_bracket.before_ns <= mxi_bracket.after_ns
                && mxi_bracket.after_ns <= boottime_ns)
        {
            return Err(Error::Clock);
        }
        Ok(Self {
            boottime_ns,
            chip,
            observation_before_ns,
            selector_before,
            resolution,
            selector_after,
            valid,
            tqm_bracket,
            mxi_bracket,
            tqm,
            mxi_words,
        })
    }
}

/// Original observer envelope generation. These are immutable archived
/// data formats, not alternative firmware protocol profiles.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Version {
    Htt,
    Mixed,
    Timing,
}

/// A mixed capture entry in original serialized observation order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Entry<'a> {
    /// Original firmware PPDU indication.
    Ppdu(Record<'a>),
    /// Original ring status observation (address words omitted).
    Wbm(WbmRecord<'a>),
    /// Original MLO timing indication from the physical ingress.
    Offset(OffsetRecord<'a>),
    /// Original read-only register observation with host brackets.
    Register(RegisterRecord),
}

impl Entry<'_> {
    const fn time(self) -> u64 {
        match self {
            Self::Ppdu(record) => record.boottime_ns,
            Self::Wbm(record) => record.boottime_ns,
            Self::Offset(record) => record.boottime_ns,
            Self::Register(record) => record.boottime_ns,
        }
    }
}

/// A fully checked capture envelope. No records are exposed on a
/// malformed or truncated envelope, regardless of preceding valid records.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Capture<'a> {
    stats: Stats,
    bytes: &'a [u8],
    version: Version,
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

fn split<'a>(remaining: &mut &'a [u8], version: Version) -> Result<Entry<'a>, Error> {
    let boottime_ns = u64le(remaining)?;
    let source = u32le(remaining)?;
    let kind = source & (WBM_MEMBER_BIT | REGISTER_MEMBER_BIT);
    let chip = match source & !(WBM_MEMBER_BIT | REGISTER_MEMBER_BIT) {
        0 => Chip::Ipq5332,
        1 => Chip::Qcn6432,
        _ => return Err(Error::Member),
    };
    let len = usize::try_from(u32le(remaining)?).map_err(|_| Error::Extent)?;
    let (mut bytes, tail) = remaining.split_at_checked(len).ok_or(Error::Extent)?;
    let entry = match kind {
        WBM_MEMBER_BIT if version != Version::Htt => {
            if len != WBM_PAYLOAD {
                return Err(Error::Extent);
            }
            let ring = u8::try_from(u32le(&mut bytes)?).map_err(|_| Error::Message)?;
            if !(128..=135).contains(&ring) {
                return Err(Error::Message);
            }
            Entry::Wbm(WbmRecord {
                boottime_ns,
                chip,
                ring,
                status: bytes.first_chunk().ok_or(Error::Extent)?,
            })
        }
        REGISTER_MEMBER_BIT if version == Version::Timing => {
            if len != REGISTER_PAYLOAD {
                return Err(Error::Extent);
            }
            Entry::Register(RegisterRecord::parse(boottime_ns, chip, bytes)?)
        }
        0 => match bytes.first() {
            Some(&MESSAGE) => {
                if !(16..=MAX_MESSAGE_BYTES).contains(&len) {
                    return Err(Error::Extent);
                }
                Entry::Ppdu(Record {
                    boottime_ns,
                    chip,
                    bytes,
                })
            }
            Some(&MLO_OFFSET_ID) => {
                if len != OFFSET_PAYLOAD {
                    return Err(Error::Extent);
                }
                Entry::Offset(OffsetRecord {
                    boottime_ns,
                    chip,
                    bytes: bytes.first_chunk().ok_or(Error::Extent)?,
                })
            }
            _ => return Err(Error::Message),
        },
        _ => return Err(Error::Member),
    };
    *remaining = tail;
    Ok(entry)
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
        let version = match &take::<8>(&mut bytes)? {
            MAGIC => Version::Htt,
            MIXED_MAGIC => Version::Mixed,
            TIMING_MAGIC => Version::Timing,
            _ => return Err(Error::Format),
        };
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
            let record = split(&mut tail, version)?;
            if record.time() < last {
                return Err(Error::Clock);
            }
            last = record.time();
            count += 1;
        }
        if count != stats.records {
            return Err(Error::Extent);
        }
        Ok(Self {
            stats,
            bytes,
            version,
        })
    }

    /// Original frozen observer accounting.
    #[must_use = "observer accounting must be consumed to assess capture quality"]
    pub const fn stats(self) -> Stats {
        self.stats
    }

    /// Iterate all original entries without allocating or copying.
    pub fn entries(self) -> impl Iterator<Item = Entry<'a>> {
        let mut remaining = self.bytes;
        core::iter::from_fn(move || split(&mut remaining, self.version).ok())
    }

    /// Iterate only original HTT PPDU messages.
    pub fn iter(self) -> impl Iterator<Item = Record<'a>> {
        self.entries().filter_map(|entry| match entry {
            Entry::Ppdu(record) => Some(record),
            Entry::Wbm(_) | Entry::Offset(_) | Entry::Register(_) => None,
        })
    }
}
