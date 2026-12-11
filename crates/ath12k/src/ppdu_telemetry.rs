// SPDX-License-Identifier: GPL-2.0-only
//! Checked HTT PPDU report framing, typed statistics and bounded correlation.
//!
//! Profiles are selected by the qualified firmware owner. An original report
//! is not a packet completion, and no TLV authorizes retirement or TX credits.

pub mod capture;
pub mod local;
pub mod wbe;

use crate::transport::Radio;
use core::num::NonZeroU64;
use wireless_mac80211::{
    rate_quality::{Counts, Fraction},
    telemetry::Scope,
};

/// Target-to-host PPDU statistics indication.
pub const MESSAGE: u8 = 0x1d;

/// Explicit HTT producer/consumer wire profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Profile {
    /// Packed backports-7.2 declarations.
    Backports,
    /// Acer stock 006/055/067 host consumer layout; producer capture pending.
    AcerStock,
    /// Wave7 WLAN.WBE.1.4 extended producer records observed on both radios.
    /// The stock WBE host consumes the short prefixes; actual wire records
    /// contain extensions and a channel frequency, not bandwidth.
    Wave7Wbe,
}

impl Profile {
    /// Normalize a report header identifier according to the selected profile.
    #[must_use = "correlate only within the selected PPDU number space"]
    pub const fn ppdu(self, raw: u32) -> u32 {
        match self {
            Self::Backports | Self::Wave7Wbe => raw,
            Self::AcerStock => raw & 0x00ff_ffff,
        }
    }
}

/// Invalid wire data or correlation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Wrong message identifier.
    Message,
    /// Incomplete message, TLV header or declared value.
    Truncated,
    /// Known record is shorter than its qualified layout.
    RecordLength(u16),
    /// Wire report or peer does not belong to the supplied incarnation.
    Identity,
    /// A delayed ACK/BA references a different original PPDU.
    ForeignAck,
    /// A repeated typed record differs from the original record.
    Conflict,
    /// Caller-provided correlation storage is insufficient.
    Capacity,
    /// Report has already been sealed.
    Sealed,
    /// Attempt and success counts cannot form qualified evidence.
    InvalidCounts,
}

/// Wire header of a single fragment. Timestamp is a raw 32-bit observation,
/// not an extended clock or a host timestamp.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Header {
    /// Complete original first word, including reserved bits.
    pub info: u32,
    /// Original firmware PPDU word, including profile-specific upper bits.
    pub ppdu: u32,
    /// Report timestamp in documented microsecond units.
    pub timestamp_us: u32,
    /// Original reserved word.
    pub reserved: u32,
}

impl Header {
    /// Local MAC selector from the original report.
    #[must_use = "retain physical report routing"]
    pub const fn mac(self) -> u8 {
        ((self.info >> 8) & 3) as u8
    }

    /// Firmware pdev selector, including the SOC-level value zero.
    #[must_use = "retain physical report routing"]
    pub const fn pdev(self) -> u8 {
        ((self.info >> 10) & 3) as u8
    }

    /// Declared TLV stream size in bytes.
    #[must_use = "bound the report to its declared payload"]
    pub const fn payload_bytes(self) -> u16 {
        (self.info >> 16) as u16
    }
}

/// A checked borrowed TLV with all original header bits and value bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Tlv<'a> {
    /// Original header.
    pub header: u32,
    /// Declared value, not including the TLV header.
    pub value: &'a [u8],
}

impl Tlv<'_> {
    /// Twelve-bit HTT tag.
    #[must_use = "dispatch the original tag"]
    pub const fn tag(self) -> u16 {
        (self.header & 0x0fff) as u16
    }

    /// Split one original TLV from a declared payload without selecting
    /// any typed layout or interpreting zero-length records as markers.
    ///
    /// # Errors
    /// Truncated header or declared TLV value.
    pub fn parse_prefix(bytes: &[u8]) -> Result<(Tlv<'_>, &[u8]), Error> {
        split(bytes)
    }
}

/// Original report envelope independent of a firmware TLV profile.
///
/// This is a framing observation, not proof that the TLVs are valid.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Framing<'a> {
    /// Complete original firmware report header.
    pub header: Header,
    /// Entire declared payload, even when typed decoding would fail.
    pub payload: &'a [u8],
    /// Original bytes outside the declared payload.
    pub trailing: &'a [u8],
}

impl<'a> Framing<'a> {
    /// Check only the original HTT header and declared payload extent.
    ///
    /// # Errors
    /// Wrong message identifier or truncated header/payload.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        let (prefix, tail) = bytes.split_first_chunk::<16>().ok_or(Error::Truncated)?;
        if prefix[0] != MESSAGE {
            return Err(Error::Message);
        }
        let header = Header {
            info: word(prefix, 0)?,
            ppdu: word(prefix, 4)?,
            timestamp_us: word(prefix, 8)?,
            reserved: word(prefix, 12)?,
        };
        let (payload, trailing) = tail
            .split_at_checked(usize::from(header.payload_bytes()))
            .ok_or(Error::Truncated)?;
        Ok(Self {
            header,
            payload,
            trailing,
        })
    }
}

/// A structurally checked original report, including unparsed trailing bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Report<'a> {
    profile: Profile,
    header: Header,
    marker_tail: &'a [u8],
    payload: &'a [u8],
    trailing: &'a [u8],
}

fn word(bytes: &[u8], offset: usize) -> Result<u32, Error> {
    Ok(u32::from_le_bytes(
        bytes
            .get(offset..offset + 4)
            .and_then(|value| value.try_into().ok())
            .ok_or(Error::Truncated)?,
    ))
}

fn split(bytes: &[u8]) -> Result<(Tlv<'_>, &[u8]), Error> {
    let (header, tail) = bytes.split_first_chunk::<4>().ok_or(Error::Truncated)?;
    let header = u32::from_le_bytes(*header);
    let len = ((header >> 12) & 0x0fff) as usize;
    let (value, remaining) = tail.split_at_checked(len).ok_or(Error::Truncated)?;
    Ok((Tlv { header, value }, remaining))
}

impl<'a> Report<'a> {
    /// Validate the complete declared stream before exposing any records.
    /// No implicit alignment or scanning beyond the declared payload.
    ///
    /// # Errors
    /// Wrong message ID, truncated framing or undersized known records.
    pub fn parse(profile: Profile, bytes: &'a [u8]) -> Result<Self, Error> {
        let Framing {
            header,
            payload,
            trailing,
        } = Framing::parse(bytes)?;
        let mut rest = payload;
        while !rest.is_empty() {
            let (tlv, next) = split(rest)?;
            if profile == Profile::AcerStock && tlv.value.is_empty() {
                break;
            }
            decode(profile, tlv)?;
            rest = next;
        }
        let (payload, marker_tail) = payload.split_at(payload.len() - rest.len());
        Ok(Self {
            profile,
            header,
            marker_tail,
            payload,
            trailing,
        })
    }

    /// Selected producer/consumer profile.
    #[must_use = "retain the explicit wire profile"]
    pub const fn profile(self) -> Profile {
        self.profile
    }

    /// Stock zero-length TLV marker and remaining declared bytes.
    /// This stops the fragment iterator, not the PPDU lifetime.
    #[must_use = "retain unparsed marker bytes"]
    pub const fn marker_tail(self) -> &'a [u8] {
        self.marker_tail
    }

    /// Original firmware report header.
    #[must_use = "retain the original report identity"]
    pub const fn header(self) -> Header {
        self.header
    }

    /// Original bytes outside the declared TLV stream, never interpreted.
    #[must_use = "preserve trailing bytes for capture qualification"]
    pub const fn trailing(self) -> &'a [u8] {
        self.trailing
    }

    /// Iterate validated records with their full original TLV bytes.
    #[must_use = "consume the validated original report"]
    pub const fn iter(self) -> Iter<'a> {
        Iter(self.profile, self.payload)
    }
}

/// Iterator over the validated original HTT TLV sequence.
#[derive(Clone, Debug)]
pub struct Iter<'a>(Profile, &'a [u8]);

impl<'a> Iterator for Iter<'a> {
    type Item = Record<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let (tlv, rest) = split(self.1).ok()?;
        self.1 = rest;
        Some(Record {
            tlv,
            value: decode(self.0, tlv).ok()?,
        })
    }
}

/// Meaning of the upper half of the profile-specific PHY word.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PhyChannel {
    /// Documented Backports channel width.
    BandwidthMhz(u16),
    /// WBE reported RF frequency; corroborated against both lab AP channels.
    FrequencyMhz(u16),
}

/// Complete PPDU common record, not per-user airtime.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Common {
    /// Original PPDU ID.
    pub ppdu: u32,
    /// Scheduler command ID.
    pub schedule: u16,
    /// TX ring ID.
    pub ring: u8,
    /// Reported number of users.
    pub users: u8,
    /// Original frame, queue, bandwidth and reserved flags.
    pub flags: u32,
    /// Reported chain mask.
    pub chains: u32,
    /// Frame exchange sequence duration in microseconds.
    pub fes_us: u32,
    /// Scheduler evaluation start timestamp, raw microseconds.
    pub evaluation_us: u32,
    /// Scheduler end timestamp, raw microseconds.
    pub schedule_end_us: u32,
    /// PPDU start timestamp, raw microseconds.
    pub start_us: u32,
    /// Firmware PHY mode code.
    pub phy_mode: u16,
    /// Profile-specific PHY channel observation.
    pub channel: PhyChannel,
    /// Extended WBE timing fields, absent from the short profile.
    pub timing: Option<wbe::Timing>,
}

impl Common {
    /// Raw frame type code.
    #[must_use = "retain the original frame classification"]
    pub const fn frame_type(self) -> u8 {
        (self.flags & 255) as u8
    }

    /// Raw queue type code.
    #[must_use = "retain the original queue classification"]
    pub const fn queue_type(self) -> u8 {
        ((self.flags >> 8) & 255) as u8
    }

    /// Raw bandwidth selector, independent of the explicit MHz field.
    #[must_use = "retain the original bandwidth code"]
    pub const fn bandwidth_code(self) -> u8 {
        ((self.flags >> 16) & 15) as u8
    }
}

/// Stock common record fields directly observed in the host consumer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StockCommon {
    /// First payload word; not used as an identity by the observed consumer.
    pub first_word: u32,
    /// Scheduler command ID.
    pub schedule: u16,
    /// Reported user count.
    pub users: u8,
    /// Original frame classification and other flags.
    pub flags: u32,
    /// Frame exchange sequence duration.
    pub fes_us: u32,
    /// Low half of the start timestamp.
    pub start_low: u32,
    /// High half if physically present in the report.
    pub start_high: Option<u32>,
    /// Original PHY mode.
    pub phy_mode: u16,
    /// Reported bandwidth in MHz.
    pub bandwidth_mhz: u16,
}

impl StockCommon {
    /// Full reported start timestamp, without inventing a missing high half.
    #[must_use = "retain missing timestamp evidence"]
    pub const fn start(self) -> Option<u64> {
        match self.start_high {
            Some(high) => Some((high as u64) << 32 | self.start_low as u64),
            None => None,
        }
    }
}

/// Stock user-common metadata is peer-specific, not assigned a synthetic TID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StockUserCommon {
    /// Firmware peer number.
    pub peer: u16,
    /// Firmware vdev selector.
    pub vdev: u8,
    /// Original flags word.
    pub flags: u32,
    /// Reported frame control.
    pub frame_control: u16,
    /// Original upper half of the frame control word.
    pub header_high: u16,
}

impl StockUserCommon {
    /// The bit that activates deferred/BAR handling in the stock consumer.
    #[must_use = "do not qualify deferred responses as direct accounting"]
    pub const fn deferred_response(self) -> bool {
        self.flags & (1 << 14) != 0
    }
}

/// Stock ACK/BA evidence. No TID or referenced PPDU semantics are assumed
/// for the fields not consumed by the observed stock handler.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StockAck {
    /// Original first word.
    pub first_word: u32,
    /// Firmware peer number.
    pub peer: u16,
    /// Original MPDU/MSDU and other flags.
    pub info: u32,
    /// Reported MPDU count.
    pub mpdus: u16,
    /// Reported MSDU count.
    pub msdus: u16,
    /// Original sequence field at payload offset 14.
    pub sequence: u16,
    /// Reported successful bytes.
    pub success_bytes: u32,
}

/// Original peer and TID selector. Raw traffic codes are retained.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerTid {
    /// Firmware-local peer number.
    pub peer: u16,
    /// Firmware TID field (16 denotes non-QoS in the documented profile).
    pub tid: u8,
}

/// Original rate flags, including unknown encodings and reserved bits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RateFlags(pub u32);

impl RateFlags {
    /// Raw LTF size code.
    #[must_use = "retain the reported PHY fields"]
    pub const fn ltf(self) -> u8 {
        (self.0 & 3) as u8
    }

    /// STBC indication.
    #[must_use = "retain the reported PHY fields"]
    pub const fn stbc(self) -> bool {
        self.0 & 4 != 0
    }

    /// HE extended range indication.
    #[must_use = "retain the reported PHY fields"]
    pub const fn extended_range(self) -> bool {
        self.0 & 8 != 0
    }

    /// Raw transmit beamforming mode.
    #[must_use = "retain the reported PHY fields"]
    pub const fn txbf(self) -> u8 {
        ((self.0 >> 4) & 15) as u8
    }

    /// Raw bandwidth code.
    #[must_use = "retain the reported PHY fields"]
    pub const fn bandwidth(self) -> u8 {
        ((self.0 >> 8) & 15) as u8
    }

    /// Spatial stream count (zero-based wire field).
    #[must_use = "retain the reported PHY fields"]
    pub const fn nss(self) -> u8 {
        (((self.0 >> 12) & 15) as u8) + 1
    }

    /// Raw MCS or legacy rate-code index.
    #[must_use = "retain the reported PHY fields"]
    pub const fn mcs(self) -> u8 {
        ((self.0 >> 16) & 15) as u8
    }

    /// Raw preamble family selector.
    #[must_use = "retain the reported PHY fields"]
    pub const fn preamble(self) -> u8 {
        ((self.0 >> 20) & 15) as u8
    }

    /// Raw guard interval code, not a duration without profile qualification.
    #[must_use = "retain the reported PHY fields"]
    pub const fn gi(self) -> u8 {
        ((self.0 >> 24) & 15) as u8
    }

    /// DCM indication.
    #[must_use = "retain the reported PHY fields"]
    pub const fn dcm(self) -> bool {
        self.0 & (1 << 28) != 0
    }

    /// LDPC indication.
    #[must_use = "retain the reported PHY fields"]
    pub const fn ldpc(self) -> bool {
        self.0 & (1 << 29) != 0
    }
}

/// Raw inclusive RU index range, not a qualified physical allocation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ru {
    /// Original first index.
    pub start: u16,
    /// Original last index.
    pub end: u16,
}

impl Ru {
    /// Inclusive span, without claiming that the indices are physically
    /// contiguous tones or establish a legal RU allocation.
    #[must_use = "reject reversed ranges before geometry qualification"]
    pub const fn span(self) -> Option<u32> {
        if self.end < self.start {
            None
        } else {
            Some(self.end as u32 - self.start as u32 + 1)
        }
    }
}

/// One user-rate TLV, with response fields kept independently raw.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UserRate {
    /// Explicit profile of the original rate record.
    pub profile: Profile,
    /// Original firmware peer/TID.
    pub user: PeerTid,
    /// Original user-position and MU-group word.
    pub info0: u32,
    /// Raw transmit RU field halves; stock indexed encoding is not a range.
    pub ru: Ru,
    /// Raw response RU halves; interpretation qualified only for backports.
    pub response_ru: Ru,
    /// Original PPDU type and response validity word.
    pub info1: u32,
    /// Transmit rate flags.
    pub rate: RateFlags,
    /// Raw response flags; stock interpretation is unqualified.
    pub response_rate: RateFlags,
    /// Original WBE puncturing, extra-LTF and minimum-rate flags word.
    pub extended_flags: Option<u32>,
}

impl UserRate {
    /// Reported user position.
    #[must_use = "retain the reported MU context"]
    pub const fn position(self) -> u8 {
        (self.info0 & 15) as u8
    }

    /// Reported MU group ID.
    #[must_use = "retain the reported MU context"]
    pub const fn group(self) -> u8 {
        ((self.info0 >> 4) & 255) as u8
    }

    /// Raw PPDU type.
    #[must_use = "retain the reported MU context"]
    pub const fn ppdu_type(self) -> u8 {
        ((self.info1 >> 1) & 31) as u8
    }

    /// Firmware response-type validity bit; not itself an ACK or rate.
    #[must_use = "do not infer a response from unqualified fields"]
    pub const fn response_type_valid(self) -> Option<bool> {
        match self.profile {
            Profile::Backports | Profile::Wave7Wbe => Some(self.info1 & 1 != 0),
            Profile::AcerStock => None,
        }
    }

    /// Vendor RU encoding selector (zero means inclusive range).
    #[must_use = "do not interpret indexed allocations as ranges"]
    pub const fn ru_encoding(self) -> Option<u8> {
        match self.profile {
            Profile::AcerStock | Profile::Wave7Wbe => Some(((self.info0 >> 12) & 15) as u8),
            Profile::Backports => None,
        }
    }

    /// Reported RU range only when the wire encoding is a range.
    #[must_use = "reject unknown or indexed RU encodings"]
    pub const fn ru_range(self) -> Option<Ru> {
        match self.ru_encoding() {
            None | Some(0) => Some(self.ru),
            Some(_) => None,
        }
    }
}

/// Original firmware completion status.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    /// Successful completion status.
    Ok,
    /// Filtered before transmission.
    Filtered,
    /// Response timeout.
    Timeout,
    /// Response mismatch.
    Mismatch,
    /// Aborted operation.
    Abort,
    /// Unqualified status code.
    Unknown(u8),
}

/// Aggregate per-user completion. No original packet identities are present.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Completion {
    /// Original firmware peer/TID.
    pub user: PeerTid,
    /// Completion status.
    pub status: Status,
    /// Raw ACK RSSI; documented above noise in backports, stock calibration pending.
    pub ack_rssi_raw: u32,
    /// Reported MPDUs tried.
    pub tried: u16,
    /// Reported MPDUs successful.
    pub succeeded: u16,
    /// Original retry/aggregate/response flags.
    pub flags: u32,
}

impl Completion {
    /// Raw long retry count, not the number of unique retried MPDUs.
    #[must_use = "retain retry count without inventing a denominator"]
    pub const fn long_retry(self) -> u8 {
        (self.flags & 15) as u8
    }

    /// Raw short retry count.
    #[must_use = "retain retry count without inventing a denominator"]
    pub const fn short_retry(self) -> u8 {
        ((self.flags >> 4) & 15) as u8
    }

    /// Aggregate transmission indication.
    #[must_use = "retain aggregate status"]
    pub const fn ampdu(self) -> bool {
        self.flags & (1 << 8) != 0
    }

    /// Raw response type code.
    #[must_use = "retain response type without guessing delayed BA"]
    pub const fn response(self) -> u8 {
        ((self.flags >> 9) & 15) as u8
    }
}

/// Original aggregate ACK/BA report.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AckBa {
    /// PPDU ID explicitly referenced by this record.
    pub ppdu: u32,
    /// Original firmware peer/TID.
    pub user: PeerTid,
    /// Original MPDU/MSDU and TID word.
    pub info: u32,
    /// Reported MPDU count.
    pub mpdus: u16,
    /// Reported MSDU count.
    pub msdus: u16,
    /// Current sequence field.
    pub current_seq: u16,
    /// Starting sequence field.
    pub start_seq: u16,
    /// Reported successful bytes; payload semantics require qualification.
    pub success_bytes: u32,
}

/// Typed interpretation of a known exact layout or an opaque record.
/// Unknown tags and known extended variants retain all original bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Value {
    /// Common timing and scheduler context.
    Common(Common),
    /// Stock common fields.
    StockCommon(StockCommon),
    /// Stock peer metadata, independent of traffic class.
    StockUserCommon(StockUserCommon),
    /// WBE user metadata with explicit traffic and deferred-BA fields.
    WbeUserCommon(wbe::UserCommon),
    /// Original WBE MLO transmit response.
    MloResponse(wbe::MloResponse),
    /// Original WBE MLO transmit notification.
    MloNotification(wbe::MloNotification),
    /// Stock aggregate ACK/BA fields without an inferred association.
    StockAck(StockAck),
    /// Stock scheduler-status record observed; payload semantics unknown.
    SchedulerStatus,
    /// Per-user rate.
    Rate(UserRate),
    /// Per-user completion.
    Completion(Completion),
    /// Per-user ACK/BA summary.
    AckBa(AckBa),
    /// No qualified typed layout for the selected profile.
    Opaque,
}

/// Original TLV and its typed interpretation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Record<'a> {
    /// Original header and complete borrowed value.
    pub tlv: Tlv<'a>,
    /// Interpretation of this exact wire layout.
    pub value: Value,
}

fn decode(profile: Profile, tlv: Tlv<'_>) -> Result<Value, Error> {
    match profile {
        Profile::AcerStock => decode_stock(tlv),
        Profile::Backports => decode_backports(tlv),
        Profile::Wave7Wbe => decode_wbe(tlv),
    }
}

fn decode_stock(tlv: Tlv<'_>) -> Result<Value, Error> {
    let bytes = tlv.value;
    let len = bytes.len();
    let value = match tlv.tag() {
        0 if (36..=76).contains(&len) => {
            let second = word(bytes, 4)?;
            let phy = word(bytes, 32)?;
            Value::StockCommon(StockCommon {
                first_word: word(bytes, 0)?,
                schedule: (second & 0xffff) as u16,
                users: (second >> 24) as u8,
                flags: word(bytes, 8)?,
                fes_us: word(bytes, 16)?,
                start_low: word(bytes, 28)?,
                start_high: word(bytes, 52).ok(),
                phy_mode: (phy & 0xffff) as u16,
                bandwidth_mhz: (phy >> 16) as u16,
            })
        }
        1 if (12..=64).contains(&len) => {
            let first = word(bytes, 0)?;
            let header = word(bytes, 8)?;
            Value::StockUserCommon(StockUserCommon {
                peer: (first >> 16) as u16,
                vdev: ((first >> 8) & 255) as u8,
                flags: word(bytes, 4)?,
                frame_control: (header & 0xffff) as u16,
                header_high: (header >> 16) as u16,
            })
        }
        // The observed prefix accesses agree with these layouts. Preserve
        // the complete original value, including any extension, in Record.
        2 if (28..=32).contains(&len) => {
            let Value::Rate(mut rate) = decode_backports(Tlv {
                value: &bytes[..28],
                ..tlv
            })?
            else {
                return Err(Error::RecordLength(2));
            };
            rate.profile = Profile::AcerStock;
            Value::Rate(rate)
        }
        6 if (16..=88).contains(&len) => decode_backports(Tlv {
            value: &bytes[..16],
            ..tlv
        })?,
        9 if len == 20 => {
            let info = word(bytes, 8)?;
            Value::StockAck(StockAck {
                first_word: word(bytes, 0)?,
                peer: (word(bytes, 4)? & 0xffff) as u16,
                info,
                mpdus: (info & 511) as u16,
                msdus: ((info >> 9) & 0xffff) as u16,
                sequence: (word(bytes, 12)? >> 16) as u16,
                success_bytes: word(bytes, 16)?,
            })
        }
        5 => Value::SchedulerStatus,
        _ => Value::Opaque,
    };
    Ok(value)
}

fn decode_backports(tlv: Tlv<'_>) -> Result<Value, Error> {
    let bytes = tlv.value;
    let expected = match tlv.tag() {
        0 => 36,
        2 => 28,
        6 => 16,
        9 => 20,
        _ => return Ok(Value::Opaque),
    };
    if bytes.len() < expected {
        return Err(Error::RecordLength(tlv.tag()));
    }
    if bytes.len() != expected {
        return Ok(Value::Opaque);
    }
    decode_prefix(Profile::Backports, tlv)
}

fn decode_wbe(tlv: Tlv<'_>) -> Result<Value, Error> {
    // Exact original producer sizes, not a length-based profile guess.
    // Unknown extensions remain raw, even if a legacy C consumer copies
    // the same prefix; only the observed producer forms are interpreted.
    let (minimum, observed) = match tlv.tag() {
        0 => (36, 76),
        1 => (12, 64),
        2 => (28, 32),
        6 => (16, 88),
        9 => (20, 20),
        19 | 20 => (24, 24),
        _ => return Ok(Value::Opaque),
    };
    if tlv.value.len() < minimum {
        return Err(Error::RecordLength(tlv.tag()));
    }
    if tlv.value.len() != observed {
        return Ok(Value::Opaque);
    }
    match tlv.tag() {
        1 => Ok(Value::WbeUserCommon(wbe::UserCommon::decode(tlv.value)?)),
        19 => Ok(Value::MloResponse(wbe::MloResponse::decode(tlv.value)?)),
        20 => Ok(Value::MloNotification(wbe::MloNotification::decode(
            tlv.value,
        )?)),
        _ => decode_prefix(Profile::Wave7Wbe, tlv),
    }
}

fn decode_prefix(profile: Profile, tlv: Tlv<'_>) -> Result<Value, Error> {
    let bytes = tlv.value;
    let first = word(bytes, 0)?;
    let second = word(bytes, 4)?;
    let third = word(bytes, 8)?;
    let fourth = word(bytes, 12)?;
    Ok(match tlv.tag() {
        0 => {
            let phy = word(bytes, 32)?;
            Value::Common(Common {
                ppdu: first,
                schedule: (second & 0xffff) as u16,
                ring: ((second >> 16) & 255) as u8,
                users: (second >> 24) as u8,
                flags: third,
                chains: fourth,
                fes_us: word(bytes, 16)?,
                evaluation_us: word(bytes, 20)?,
                schedule_end_us: word(bytes, 24)?,
                start_us: word(bytes, 28)?,
                phy_mode: (phy & 0xffff) as u16,
                channel: match profile {
                    Profile::Wave7Wbe => PhyChannel::FrequencyMhz((phy >> 16) as u16),
                    _ => PhyChannel::BandwidthMhz((phy >> 16) as u16),
                },
                timing: if profile == Profile::Wave7Wbe {
                    Some(wbe::Timing::decode(bytes)?)
                } else {
                    None
                },
            })
        }
        2 => Value::Rate(UserRate {
            profile,
            user: PeerTid {
                peer: (first >> 16) as u16,
                tid: (first & 255) as u8,
            },
            info0: second,
            ru: Ru {
                start: (third >> 16) as u16,
                end: (third & 0xffff) as u16,
            },
            response_ru: Ru {
                start: (fourth >> 16) as u16,
                end: (fourth & 0xffff) as u16,
            },
            info1: word(bytes, 16)?,
            rate: RateFlags(word(bytes, 20)?),
            response_rate: RateFlags(word(bytes, 24)?),
            extended_flags: if profile == Profile::Wave7Wbe {
                Some(word(bytes, 28)?)
            } else {
                None
            },
        }),
        6 => Value::Completion(Completion {
            user: PeerTid {
                peer: (first >> 16) as u16,
                tid: ((first >> 8) & 255) as u8,
            },
            status: match (first & 255) as u8 {
                0 => Status::Ok,
                1 => Status::Filtered,
                2 => Status::Timeout,
                3 => Status::Mismatch,
                4 => Status::Abort,
                other => Status::Unknown(other),
            },
            ack_rssi_raw: second,
            tried: (third & 0xffff) as u16,
            succeeded: (third >> 16) as u16,
            flags: fourth,
        }),
        9 => Value::AckBa(AckBa {
            ppdu: first,
            user: PeerTid {
                peer: (second & 0xffff) as u16,
                tid: (third >> 25) as u8,
            },
            info: third,
            mpdus: (third & 511) as u16,
            msdus: ((third >> 9) & 0xffff) as u16,
            current_seq: (fourth & 0xffff) as u16,
            start_seq: (fourth >> 16) as u16,
            success_bytes: word(bytes, 16)?,
        }),
        _ => Value::Opaque,
    })
}

/// Original PPDU identity qualified by its serialized transport owner.
///
/// Firmware PPDU numbers are recyclable, so the owner must establish a
/// non-repeating occurrence for each original PPDU before correlating any
/// fragments. Neither an unextended timestamp nor a peer number is sufficient.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Key {
    /// Exact selected wire profile.
    pub profile: Profile,
    /// Actual ingress boot and physical radio.
    pub ingress: Radio,
    /// HTT-local PDEV selector, independently qualified from WMI identity.
    pub wire_pdev: u8,
    /// Firmware local MAC selector.
    pub mac: u8,
    /// Profile-normalized firmware PPDU number.
    pub ppdu: u32,
    /// Host-owned unique PPDU occurrence within this producer.
    pub occurrence: NonZeroU64,
}

impl Key {
    fn matches(self, report: Report<'_>) -> bool {
        let header = report.header();
        self.profile == report.profile()
            && self.mac == header.mac()
            && self.wire_pdev == header.pdev()
            && self.ppdu == self.profile.ppdu(header.ppdu)
    }
}

/// Original peer and optional traffic identity. Peer-only observations are
/// stored separately, never attributed to a guessed TID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UserKey {
    /// Firmware peer selector.
    pub peer: u16,
    /// Traffic selector only when established by the wire record.
    pub tid: Option<u8>,
}

impl From<PeerTid> for UserKey {
    fn from(value: PeerTid) -> Self {
        Self {
            peer: value.peer,
            tid: Some(value.tid),
        }
    }
}

/// Correlated records for one original peer/TID incarnation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct User {
    /// Firmware peer and traffic selector.
    pub wire: UserKey,
    /// Exact resolved association/link incarnation.
    pub scope: Scope,
    /// Original stock peer metadata, if present.
    pub stock_common: Option<StockUserCommon>,
    /// Original WBE user common observation.
    pub wbe_common: Option<wbe::UserCommon>,
    /// Original stock ACK/BA data, with unqualified TID/PPDU association.
    pub stock_ack: Option<StockAck>,
    /// Original user rate report, if present.
    pub rate: Option<UserRate>,
    /// Original completion record, if present.
    pub completion: Option<Completion>,
    /// Original directly associated ACK/BA report, if present.
    pub ack_ba: Option<AckBa>,
}

/// Caller-provided per-user correlation storage.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Slot(Option<User>);

/// End condition supplied by the actual report owner, not inferred from a
/// count of records or an unknown scheduler-status tag.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum End {
    /// A target-qualified terminal report boundary.
    Complete,
    /// Owner's bounded report window expired, possibly missing records.
    Expired,
}

/// Explicit accounting semantics established for this firmware, report type
/// and exclusive measurement source.
///
/// A direct report must not refer to delayed BA on a different PPDU, contain
/// overlapping aggregate/member accounting, or represent a second source
/// for already counted transmissions. These settings are never inferred from
/// the presence of a TLV or a reported success status.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DirectAccounting {
    /// The completion's tried/succeeded counts are actual MPDU attempts
    /// and acknowledged attempts from this original PPDU.
    pub attempts: bool,
    /// The ACK/BA byte field counts delivered original payload bytes.
    pub delivered_bytes: bool,
}

/// A once-sealed original PPDU, possibly with incomplete observations.
#[derive(Debug)]
pub struct Snapshot<'a> {
    /// Original occurrence and transport identity.
    pub key: Key,
    /// Independently supplied terminal or expiry condition.
    pub end: End,
    /// Original common report, if observed.
    pub common: Option<Common>,
    /// Stock common record, if observed.
    pub stock_common: Option<StockCommon>,
    /// Stock scheduler marker observed, not a seal condition.
    pub scheduler_seen: bool,
    /// At least one record has no qualified typed layout.
    pub opaque: bool,
    users: &'a [Slot],
}

impl Snapshot<'_> {
    /// Iterate only observed users, without filling missing fields.
    #[must_use = "retain each distinct observed peer/TID"]
    pub fn users(&self) -> impl Iterator<Item = &User> {
        self.users.iter().filter_map(|slot| slot.0.as_ref())
    }

    /// Obtain aggregate rate evidence for an independently qualified direct
    /// report. It never grants packet ownership, synthesizes individual ACKs,
    /// interprets retry nibbles as unique MPDUs, or apportions common FES
    /// duration across users. Missing metrics remain absent.
    ///
    /// Acer and Wave7 WBE evidence remains diagnostic until accounting
    /// semantics and delayed association are qualified. The WBE capture
    /// includes ACK/BA counts that contradict the completion status.
    ///
    /// The caller must ingest the resulting aggregate window at most once
    /// through the shared estimator under its original source identity.
    ///
    /// # Errors
    /// Unknown user or inconsistent qualified counts.
    pub fn counts(&self, user: PeerTid, policy: DirectAccounting) -> Result<Counts, Error> {
        let user = self
            .users()
            .find(|candidate| candidate.wire == user.into())
            .ok_or(Error::Identity)?;
        if self.end != End::Complete || self.key.profile != Profile::Backports {
            // Stock accounting and delayed response correlation require
            // actual producer qualification, not only consumer offsets.
            return Ok(Counts::default());
        }
        let mut counts = Counts::default();
        if policy.attempts
            && let Some(completion) = user.completion
        {
            if completion.succeeded > completion.tried {
                return Err(Error::InvalidCounts);
            }
            if matches!(
                completion.status,
                Status::Ok | Status::Timeout | Status::Mismatch
            ) {
                counts.success =
                    NonZeroU64::new(u64::from(completion.tried)).map(|total| Fraction {
                        count: u64::from(completion.succeeded),
                        total,
                    });
            }
        }
        if policy.delivered_bytes
            && let Some(ack) = user.ack_ba
        {
            counts.delivered_bytes = Some(u64::from(ack.success_bytes));
        }
        Ok(counts)
    }
}

/// One bounded, serialized PPDU assembler. Multiple in-flight PPDUs use
/// separate caller-owned slots, with an explicit lifetime/expiry policy.
///
/// No dynamic allocation, hidden clock or peer registry is used. Scratch
/// space of equal capacity permits atomic rejection of malformed fragments.
#[derive(Debug)]
pub struct Assembly<'a> {
    key: Key,
    scope: Scope,
    common: Option<Common>,
    stock_common: Option<StockCommon>,
    scheduler_seen: bool,
    opaque: bool,
    sealed: bool,
    users: &'a mut [Slot],
    scratch: &'a mut [Slot],
}

fn merge<T: Copy + Eq>(slot: &mut Option<T>, value: T) -> Result<(), Error> {
    if slot.is_some_and(|old| old != value) {
        return Err(Error::Conflict);
    }
    *slot = Some(value);
    Ok(())
}

fn find_user(slots: &mut [Slot], wire: UserKey, scope: Scope) -> Result<&mut User, Error> {
    // All TIDs of one original firmware peer must resolve to one exact
    // link incarnation, and aliases must not duplicate the same evidence.
    for slot in slots.iter() {
        if let Some(user) = slot.0
            && ((user.wire.peer == wire.peer) != (user.scope == scope))
        {
            return Err(Error::Identity);
        }
    }
    let slot = if let Some(index) = slots
        .iter()
        .position(|slot| slot.0.is_some_and(|u| u.wire == wire))
    {
        &mut slots[index]
    } else {
        let empty = slots
            .iter_mut()
            .find(|slot| slot.0.is_none())
            .ok_or(Error::Capacity)?;
        empty.0 = Some(User {
            wire,
            scope,
            stock_common: None,
            wbe_common: None,
            stock_ack: None,
            rate: None,
            completion: None,
            ack_ba: None,
        });
        empty
    };
    slot.0.as_mut().ok_or(Error::Capacity)
}

impl<'a> Assembly<'a> {
    /// Bind one original occurrence to its actual radio and caller arenas.
    /// The supplied scope must describe a physical radio, with no peer.
    ///
    /// # Errors
    /// Invalid wire routing, non-radio scope or mismatched/empty arenas.
    pub fn new(
        key: Key,
        scope: Scope,
        users: &'a mut [Slot],
        scratch: &'a mut [Slot],
    ) -> Result<Self, Error> {
        if key.ppdu != key.profile.ppdu(key.ppdu)
            || key.mac > 3
            || key.wire_pdev > 3
            || scope.interface.is_some()
            || scope.link.is_some()
            || scope.peer.is_some()
        {
            return Err(Error::Identity);
        }
        if users.is_empty() || users.len() != scratch.len() {
            return Err(Error::Capacity);
        }
        users.fill(Slot::default());
        scratch.fill(Slot::default());
        Ok(Self {
            key,
            scope,
            common: None,
            stock_common: None,
            scheduler_seen: false,
            opaque: false,
            sealed: false,
            users,
            scratch,
        })
    }

    /// Correlate one checked report using an exact host-owned occurrence and
    /// the current resolved peer/link identities. The resolver is supplied by
    /// the existing peer registry; it must not allocate or infer an identity
    /// from a recycled wire number.
    ///
    /// Identical duplicate records are idempotent; conflicting records,
    /// foreign ACK/BA references and capacity failures leave the original
    /// assembled evidence unchanged. Unqualified TLV bytes remain accessible
    /// in the borrowed report, not copied into correlation storage.
    ///
    /// # Errors
    /// Stale/foreign report or peer, conflicting records or insufficient storage.
    pub fn ingest(
        &mut self,
        key: Key,
        report: Report<'_>,
        mut resolve: impl FnMut(UserKey) -> Option<Scope>,
    ) -> Result<(), Error> {
        if self.sealed {
            return Err(Error::Sealed);
        }
        if self.key != key || !key.matches(report) {
            return Err(Error::Identity);
        }
        self.scratch.copy_from_slice(self.users);
        let mut common = self.common;
        let mut stock_common = self.stock_common;
        let mut scheduler_seen = self.scheduler_seen;
        let mut opaque = self.opaque;
        for record in report.iter() {
            let wire = match record.value {
                Value::Common(value) => {
                    if value.ppdu != key.ppdu {
                        return Err(Error::Identity);
                    }
                    merge(&mut common, value)?;
                    continue;
                }
                Value::Opaque => {
                    opaque = true;
                    continue;
                }
                Value::StockCommon(value) => {
                    merge(&mut stock_common, value)?;
                    continue;
                }
                Value::SchedulerStatus => {
                    scheduler_seen = true;
                    continue;
                }
                Value::StockUserCommon(value) => UserKey {
                    peer: value.peer,
                    tid: None,
                },
                Value::StockAck(value) => UserKey {
                    peer: value.peer,
                    tid: None,
                },
                Value::WbeUserCommon(value) => value.user.into(),
                // MLO scheduling observations can occur multiple times with
                // one outer ID. Keep them at the original record boundary,
                // rather than folding them into the per-user assembly.
                Value::MloResponse(_) | Value::MloNotification(_) => continue,
                Value::Rate(value) => value.user.into(),
                Value::Completion(value) => value.user.into(),
                Value::AckBa(value) => {
                    if value.ppdu != key.ppdu {
                        return Err(Error::ForeignAck);
                    }
                    value.user.into()
                }
            };
            let scope = resolve(wire).ok_or(Error::Identity)?;
            if scope.device != self.scope.device
                || scope.radio != self.scope.radio
                || scope.interface.is_none()
                || scope.link.is_none()
                || scope.peer.is_none()
            {
                return Err(Error::Identity);
            }
            let user = find_user(self.scratch, wire, scope)?;
            match record.value {
                Value::Rate(value) => merge(&mut user.rate, value)?,
                Value::Completion(value) => merge(&mut user.completion, value)?,
                Value::AckBa(value) => merge(&mut user.ack_ba, value)?,
                Value::StockUserCommon(value) => merge(&mut user.stock_common, value)?,
                Value::StockAck(value) => merge(&mut user.stock_ack, value)?,
                Value::WbeUserCommon(value) => merge(&mut user.wbe_common, value)?,
                Value::Common(_)
                | Value::StockCommon(_)
                | Value::SchedulerStatus
                | Value::MloResponse(_)
                | Value::MloNotification(_)
                | Value::Opaque => {
                    return Err(Error::Identity);
                }
            }
        }
        self.users.copy_from_slice(self.scratch);
        self.common = common;
        self.stock_common = stock_common;
        self.scheduler_seen = scheduler_seen;
        self.opaque = opaque;
        Ok(())
    }

    /// Seal the occurrence once. An expiry returns partial raw observations
    /// without presenting them as qualified completed aggregate evidence.
    ///
    /// # Errors
    /// The original occurrence was already sealed.
    pub const fn seal(&mut self, end: End) -> Result<Snapshot<'_>, Error> {
        if self.sealed {
            return Err(Error::Sealed);
        }
        self.sealed = true;
        Ok(Snapshot {
            key: self.key,
            end,
            common: self.common,
            stock_common: self.stock_common,
            scheduler_seen: self.scheduler_seen,
            opaque: self.opaque,
            users: self.users,
        })
    }
}
