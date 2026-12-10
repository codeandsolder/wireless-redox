// SPDX-License-Identifier: GPL-2.0-only
//! Wave 7 recovered 802.11az report and PASN WMI layouts.
//!
//! The LMR prefix is relative to the firmware's parsed object, not an
//! entire management frame or a qualified OEM report serialization.
//! The existing ranging and security owners supply capture provenance.

use crate::{
    transport::VifTarget,
    wmi::{self, Message, Tag, Tlv, Tlvs},
};
/// Recovered inclusive-length OEM measurement request dialect.
pub mod oem;
/// Recovered OEM response and bounded fragment handling.
pub mod response;

use core::num::{NonZeroU8, NonZeroU64};
use wireless_mac80211::{
    mlme::topology::Address,
    ranging::{ExchangeId, FineEvidence, qualcomm_fine_reported_ps},
    telemetry::Stamp,
};

/// Malformed or unqualified ranging data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Input lacks its required extent or exact record layout.
    Geometry,
    /// Wrong directional message identifier.
    Message,
    /// Missing or repeated required record.
    Record,
    /// Underlying WMI TLV framing error.
    Wire(wmi::Error),
    /// Address, live owner, token or capture identity mismatch.
    Identity,
    /// Invalid or unauthenticated feedback.
    Invalid,
    /// Wrong receipt clock or backwards time.
    Time,
    /// Original expectation expired or canceled.
    Expired,
    /// Feedback already consumed.
    Duplicate,
    /// Unsupported chain selection.
    Chain,
    /// Output storage too short.
    Output,
}
impl From<wmi::Error> for Error {
    fn from(error: wmi::Error) -> Self {
        Self::Wire(error)
    }
}

/// Original parsed location-measurement-report prefix.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Lmr<'a> {
    /// Leading opaque object octets.
    pub prefix: [u8; 2],
    /// Original report dialog token.
    pub dialog: u8,
    /// Peer-declared departure timestamp, complete 48 bits.
    pub tod: u64,
    /// Peer-declared arrival timestamp, complete 48 bits.
    pub toa: u64,
    /// Raw timestamp error and flags; not classic FTM error words.
    pub errors: [u8; 2],
    /// Raw carrier-offset field; not a timestamp-clock rate estimate.
    pub cfo: u16,
    /// Raw transmit-power byte.
    pub tx_power: u8,
    /// Raw target RSSI byte.
    pub target_rssi: u8,
    /// Uninterpreted suffix, not validated as a complete external frame.
    pub tail: &'a [u8],
}

const fn timestamp(bytes: [u8; 6]) -> u64 {
    u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], 0, 0,
    ])
}

impl<'a> Lmr<'a> {
    /// Decode the recovered 21-byte prefix.
    ///
    /// # Errors
    /// Prefix is truncated.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        let (p, tail) = bytes.split_first_chunk::<21>().ok_or(Error::Geometry)?;
        Ok(Self {
            prefix: [p[0], p[1]],
            dialog: p[2],
            tod: timestamp(p[3..9].try_into().map_err(|_| Error::Geometry)?),
            toa: timestamp(p[9..15].try_into().map_err(|_| Error::Geometry)?),
            errors: [p[15], p[16]],
            cfo: u16::from_le_bytes([p[17], p[18]]),
            tx_power: p[19],
            target_rssi: p[20],
            tail,
        })
    }

    /// The firmware report explicitly declares invalid feedback.
    #[must_use = "do not publish invalid feedback as a measurement"]
    pub const fn invalid(self) -> bool {
        self.errors[1] & 0x40 != 0
    }
}

/// Feedback policy selected by the original measurement owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Feedback {
    /// Feedback belongs to this immediate exchange.
    Immediate,
    /// Feedback belongs to a separately retained previous exchange.
    Delayed,
}

/// Exact measurement and virtual-interface expectation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Expectation {
    /// Existing shared logical measurement identity.
    pub id: ExchangeId,
    /// Existing boot-qualified virtual interface.
    pub vif: VifTarget,
    /// Exact peer link address.
    pub peer: Address,
    /// Exact local link address.
    pub local: Address,
    /// Nonzero exchange dialog token.
    pub dialog: NonZeroU8,
    /// Immediate versus delayed feedback ownership.
    pub feedback: Feedback,
    /// Whether this exchange requires verified secure feedback.
    pub secure: bool,
    /// Original measurement start, on the host monotonic clock.
    pub started: Stamp,
    /// Exclusive maximum age in nanoseconds.
    pub timeout_ns: NonZeroU64,
}

/// Original capture information, before deferred report dispatch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Capture {
    /// Exact expectation identified at ingress, not reconstructed later.
    pub owner: Expectation,
    /// Actual receipt timestamp.
    pub received: Stamp,
    /// Security owner verified required protection and replay state.
    pub authenticated: bool,
}

/// Once-consumable feedback receipt for an existing ranging owner.
#[derive(Debug)]
pub struct Pending {
    expected: Expectation,
    state: State,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum State {
    Waiting,
    Consumed,
    Canceled,
}

/// Correlated peer declaration, not a fully calibrated measurement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Receipt<'a> {
    /// Exact original capture and owner.
    pub capture: Capture,
    /// Original decoded report.
    pub report: Lmr<'a>,
}

impl Pending {
    /// Register an already allocated exchange. Token reuse requires a real
    /// firmware/RX fence; this object cannot authenticate wire incarnations.
    ///
    /// # Errors
    /// Missing scope or identical local and peer addresses.
    pub fn new(expected: Expectation) -> Result<Self, Error> {
        let scope = expected.id.scope;
        if scope.interface.is_none()
            || scope.link.is_none()
            || scope.peer.is_none()
            || expected.local == expected.peer
        {
            return Err(Error::Identity);
        }
        Ok(Self {
            expected,
            state: State::Waiting,
        })
    }

    /// Cancel without making any firmware or security-state change.
    pub const fn cancel(&mut self) {
        self.state = State::Canceled;
    }

    /// Consume only valid feedback for the original still-live exchange.
    ///
    /// # Errors
    /// Wrong identity/token, invalid or unauthenticated feedback, expired,
    /// canceled, duplicated or temporally unqualified receipt.
    pub fn accept<'a>(
        &mut self,
        live: Expectation,
        capture: Capture,
        now: Stamp,
        report: Lmr<'a>,
    ) -> Result<Receipt<'a>, Error> {
        match self.state {
            State::Consumed => return Err(Error::Duplicate),
            State::Canceled => return Err(Error::Expired),
            State::Waiting => {}
        }
        if self.expected != live
            || capture.owner != self.expected
            || report.dialog != self.expected.dialog.get()
        {
            return Err(Error::Identity);
        }
        if report.invalid() || self.expected.secure && !capture.authenticated {
            return Err(Error::Invalid);
        }
        let age = now.elapsed_ns(self.expected.started).ok_or(Error::Time)?;
        capture
            .received
            .elapsed_ns(self.expected.started)
            .ok_or(Error::Time)?;
        now.elapsed_ns(capture.received).ok_or(Error::Time)?;
        if age >= self.expected.timeout_ns.get() {
            return Err(Error::Expired);
        }
        self.state = State::Consumed;
        Ok(Receipt { capture, report })
    }
}

/// Recovered descriptor header location selector.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HeaderLocation {
    /// Header at message offset 4.
    First,
    /// Header at message offset 8.
    Second,
}

/// Fine timestamp adjustment, retaining selection provenance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Fac {
    /// Original eight-bit chain mask.
    pub mask: u8,
    /// Selected ordinal in the packed descriptor, not a physical chain ID.
    pub ordinal: u8,
    /// Original format selector byte at header+0x12.
    pub format: u8,
    /// Original signed coefficient; 0x8000 means invalid.
    pub raw: i16,
}

impl Fac {
    /// Nominal firmware correction; no physical accuracy assertion.
    #[must_use = "retain invalid sentinel"]
    pub const fn nominal_ps(self) -> Option<i64> {
        qualcomm_fine_reported_ps(self.raw)
    }

    /// Supply separately qualified additional uncertainty to shared ranging.
    #[must_use = "retain the original signed coefficient and uncertainty"]
    pub const fn evidence(self, uncertainty_ps: u64) -> FineEvidence {
        FineEvidence::Qualcomm {
            raw: self.raw,
            uncertainty_ps,
        }
    }
}

/// Recover the selected FAC from the observed descriptor format.
///
/// # Errors
/// Truncated selected fields or unsupported chain count/ordinal.
pub fn fac(bytes: &[u8], location: HeaderLocation, ordinal: u8) -> Result<Option<Fac>, Error> {
    let base = match location {
        HeaderLocation::First => 4,
        HeaderLocation::Second => 8,
    };
    let header = bytes.get(base..).ok_or(Error::Geometry)?;
    let fields = header.first_chunk::<4>().ok_or(Error::Geometry)?;
    if fields[0] & 1 == 0 {
        return Ok(None);
    }
    let mask = fields[2];
    let count = mask.count_ones();
    if !(1..=4).contains(&count) || u32::from(ordinal) >= count {
        return Err(Error::Chain);
    }
    let format = *header.get(0x12).ok_or(Error::Geometry)?;
    let offset = match (count, format == 0, ordinal / 2) {
        (1 | 2, true, _) | (3 | 4, true, 0) => 0x2c,
        (1 | 2, false, _) | (3 | 4, true, 1) => 0x30,
        (_, false, 0) => 0x34,
        (_, false, _) => 0x38,
        _ => return Err(Error::Chain),
    } + usize::from(ordinal % 2) * 2;
    let raw = i16::from_le_bytes(
        *header
            .get(offset..)
            .and_then(|b| b.first_chunk::<2>())
            .ok_or(Error::Geometry)?,
    );
    Ok(Some(Fac {
        mask,
        ordinal,
        format,
        raw,
    }))
}

/// Direction-specific PASN request kind, not an authorization to act.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestKind {
    /// Firmware requests peer creation/security.
    Create,
    /// Firmware requests peer deletion.
    Delete,
}

/// Decoded firmware request entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PasnPeer {
    /// Remote link address.
    pub peer: Address,
    /// Local link address, absent in delete requests.
    pub local: Option<Address>,
    /// Original raw control bits.
    pub control: u32,
    /// Opaque upper half of the padded remote MAC word.
    pub peer_padding: [u8; 2],
    /// Opaque upper half of the padded local MAC word.
    pub local_padding: Option<[u8; 2]>,
}

fn address(bytes: &[u8]) -> Result<Address, Error> {
    Address::new(bytes.first_chunk::<6>().copied().ok_or(Error::Geometry)?).ok_or(Error::Identity)
}

fn word(bytes: &[u8]) -> Result<u32, Error> {
    Ok(u32::from_le_bytes(
        *bytes.first_chunk::<4>().ok_or(Error::Geometry)?,
    ))
}

fn entry(kind: RequestKind, tlv: Tlv<'_>) -> Result<PasnPeer, Error> {
    let (tag, len) = match kind {
        RequestKind::Create => (0x41d, 20),
        RequestKind::Delete => (0x421, 12),
    };
    if tlv.tag != Tag(tag) || tlv.value.len() != len {
        return Err(Error::Geometry);
    }
    let b = tlv.value;
    let (local, local_padding, control) = match kind {
        RequestKind::Create => (
            Some(address(&b[8..])?),
            Some([b[14], b[15]]),
            word(&b[16..])?,
        ),
        RequestKind::Delete => (None, None, word(&b[8..])?),
    };
    Ok(PasnPeer {
        peer: address(b)?,
        local,
        control,
        peer_padding: [b[6], b[7]],
        local_padding,
    })
}

/// Borrowed, completely validated firmware PASN request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PasnRequest<'a> {
    /// Original direction-specific operation.
    pub kind: RequestKind,
    /// Raw firmware VDEV; caller resolves its exact live incarnation.
    pub vdev: u32,
    /// Complete original WMI message, retaining unknown outer TLVs.
    pub original: Message<'a>,
    peers: Tlvs<'a>,
}

impl<'a> PasnRequest<'a> {
    /// Validate fixed header and every entry before exposing a request.
    ///
    /// # Errors
    /// Wrong event ID, malformed/duplicate fixed or array TLVs, invalid entry.
    pub fn parse(message: Message<'a>) -> Result<Self, Error> {
        let (kind, tag) = match message.header.id.get() {
            0x14004 => (RequestKind::Create, Tag(0x41c)),
            0x14005 => (RequestKind::Delete, Tag(0x420)),
            _ => return Err(Error::Message),
        };
        let mut vdev = None;
        let mut peers = None;
        for tlv in message.tlvs.iter() {
            if tlv.tag == tag {
                if tlv.value.len() != 4 || vdev.replace(word(tlv.value)?).is_some() {
                    return Err(Error::Record);
                }
            } else if tlv.tag == Tag::ARRAY_STRUCT && peers.replace(tlv.nested()?).is_some() {
                return Err(Error::Record);
            }
        }
        let vdev = vdev.ok_or(Error::Record)?;
        let peers = peers.ok_or(Error::Record)?;
        if peers.iter().next().is_none() {
            return Err(Error::Record);
        }
        for tlv in peers.iter() {
            entry(kind, tlv)?;
        }
        Ok(Self {
            kind,
            vdev,
            original: message,
            peers,
        })
    }

    /// All original validated entries, including raw control and MAC padding.
    pub fn peers(self) -> impl Iterator<Item = PasnPeer> + 'a {
        self.peers
            .iter()
            .filter_map(move |tlv| entry(self.kind, tlv).ok())
    }
}

/// Host security owner's status response, not a key-install receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuthStatus {
    /// Exact peer link address.
    pub peer: Address,
    /// Original protocol status from the security owner.
    pub status: u32,
    /// Exact local link address.
    pub local: Address,
}

fn tlv_header(out: &mut [u8], tag: u16, length: u16) {
    out[..4].copy_from_slice(&(u32::from(tag) << 16 | u32::from(length)).to_le_bytes());
}

/// Encode recovered host-to-firmware PASN auth status WMI message.
///
/// # Errors
/// Empty or unrepresentable array, invalid pair or insufficient destination.
pub fn auth_status<'a>(
    records: &[AuthStatus],
    output: &'a mut [u8],
) -> Result<&'a mut [u8], Error> {
    let length = records
        .len()
        .checked_mul(24)
        .and_then(|n| u16::try_from(n).ok())
        .filter(|n| *n != 0)
        .ok_or(Error::Geometry)?;
    if records.iter().any(|r| r.peer == r.local) {
        return Err(Error::Identity);
    }
    let out = output
        .get_mut(..12 + usize::from(length))
        .ok_or(Error::Output)?;
    out.fill(0);
    out[..4].copy_from_slice(&0x14003_u32.to_le_bytes());
    tlv_header(&mut out[4..], 0x41e, 0);
    tlv_header(&mut out[8..], 18, length);
    for (record, bytes) in records.iter().zip(out[12..].as_chunks_mut::<24>().0) {
        tlv_header(bytes, 0x41f, 20);
        bytes[4..10].copy_from_slice(&record.peer.bytes());
        bytes[12..16].copy_from_slice(&record.status.to_le_bytes());
        bytes[16..22].copy_from_slice(&record.local.bytes());
    }
    Ok(out)
}

/// Encode host-to-firmware PASN deauthentication for the exact peer.
/// Caller must serialize and qualify peer/security ownership; this command
/// has no VDEV field or host generation on the wire.
#[must_use = "publish only through the original PASN owner"]
pub fn deauth(peer: Address) -> [u8; 16] {
    let mut out = [0; 16];
    out[..4].copy_from_slice(&0x14004_u32.to_le_bytes());
    tlv_header(&mut out[4..], 0x422, 8);
    out[8..14].copy_from_slice(&peer.bytes());
    out
}
