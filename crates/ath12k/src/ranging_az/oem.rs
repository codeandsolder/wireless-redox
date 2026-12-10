// SPDX-License-Identifier: GPL-2.0-only
//! Stock/WBE OEM measurement-request framing, independently of WMI TLVs.
//!
//! The inner format counts the four-byte TLV header in each length and uses
//! explicit opening/closing array markers. The outer WMI byte-array does not.
//! Raw channel/peer control words are not RF permission or a capability claim.

use super::{Error, word};
use crate::wmi::{Tag, Tlv};

/// Observed firmware request dialect. Select from the qualified boot profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Dialect {
    /// Stock firmware, 60-byte peer record including inner header.
    Stock,
    /// WBE 1.4 firmware, 64-byte peer record including inner header.
    Wbe14,
}

impl Dialect {
    const fn peer_length(self) -> usize {
        match self {
            Self::Stock => 60,
            Self::Wbe14 => 64,
        }
    }
}

/// A checked inner record, with its original complete bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Record<'a> {
    tag: u16,
    bytes: &'a [u8],
}

fn next<'a>(input: &mut &'a [u8]) -> Result<Record<'a>, Error> {
    let header = input.first_chunk::<4>().ok_or(Error::Geometry)?;
    let len = usize::from(u16::from_le_bytes([header[0], header[1]]));
    if len < 4 || !len.is_multiple_of(4) {
        return Err(Error::Geometry);
    }
    let (bytes, rest) = input.split_at_checked(len).ok_or(Error::Geometry)?;
    *input = rest;
    Ok(Record {
        tag: u16::from_le_bytes([header[2], header[3]]),
        bytes,
    })
}

fn required<'a>(input: &mut &'a [u8], tag: u16, len: usize) -> Result<&'a [u8], Error> {
    let record = next(input)?;
    if record.tag != tag || record.bytes.len() != len {
        return Err(Error::Record);
    }
    Ok(record.bytes)
}

/// Original OEM request header and measurement head.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Header {
    /// Original request ID (low 16 bits of the packed request word).
    pub request_id: u16,
    /// Full original packed request word, including SPS bit 16.
    pub request_word: u32,
    /// Opaque final OEM header word; PDEV attribution remains external.
    pub opaque: u32,
    /// Original measurement head word, low octet channel count.
    pub measurement_head: u32,
}

impl Header {
    /// Channel count in the observed firmware request dialect.
    #[must_use = "preserve the actual requested channel count"]
    pub const fn channels(self) -> u8 {
        self.measurement_head.to_le_bytes()[0]
    }

    /// SPS selection from the original packed request word.
    #[must_use = "retain the original request flag"]
    pub const fn sps(self) -> bool {
        self.request_word & 0x1_0000 != 0
    }
}

/// One original peer measurement entry, with all opaque words preserved.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Peer<'a> {
    bytes: &'a [u8],
}

impl<'a> Peer<'a> {
    /// Full inclusive-length inner record.
    #[must_use = "retain the original record including WBE extension"]
    pub const fn bytes(self) -> &'a [u8] {
        self.bytes
    }

    /// Original 32-bit measurement control flags at record offset 4.
    #[must_use = "do not infer unsupported control semantics"]
    pub const fn control(self) -> u32 {
        u32::from_le_bytes([self.bytes[4], self.bytes[5], self.bytes[6], self.bytes[7]])
    }

    /// Destination MAC's original eight-byte padded representation.
    #[must_use = "preserve the actual peer address and opaque padding"]
    pub fn destination(self) -> &'a [u8] {
        &self.bytes[12..20]
    }

    /// Original spoof-BSSID field and padding.
    #[must_use = "preserve the original field rather than infer an association"]
    pub fn bssid(self) -> &'a [u8] {
        &self.bytes[20..28]
    }
}

/// Validated channel group and original peer array.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Channel<'a> {
    record: &'a [u8],
    head: &'a [u8],
    peers: &'a [u8],
    dialect: Dialect,
}

impl<'a> Channel<'a> {
    /// Raw channel record, including the header and all six words.
    #[must_use = "retain original channel flags and power fields"]
    pub const fn bytes(self) -> &'a [u8] {
        self.record
    }

    /// Raw peer-count head including all opaque bits.
    #[must_use = "retain original peer head"]
    pub const fn peer_head(self) -> &'a [u8] {
        self.head
    }

    /// Primary channel frequency as logged by the recovered firmware.
    #[must_use = "channel geometry is not a regulatory permit"]
    pub const fn primary_mhz(self) -> u32 {
        u32::from_le_bytes([
            self.record[4],
            self.record[5],
            self.record[6],
            self.record[7],
        ])
    }

    /// Center frequency 1, at record offset 12 in the stock log path.
    #[must_use = "retain original center frequency"]
    pub const fn center1_mhz(self) -> u32 {
        u32::from_le_bytes([
            self.record[12],
            self.record[13],
            self.record[14],
            self.record[15],
        ])
    }

    /// Original records with the boot-qualified dialect's fixed stride.
    pub fn peers(self) -> impl ExactSizeIterator<Item = Peer<'a>> + 'a {
        self.peers
            .chunks_exact(self.dialect.peer_length())
            .map(|bytes| Peer { bytes })
    }
}

/// Validated subtype-three request, retaining the complete original bytes.
///
/// A no-channel request is representable for diagnostics, but its special
/// firmware path has not been qualified for publication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Measurement<'a> {
    bytes: &'a [u8],
    header: Header,
    channel: Option<Channel<'a>>,
}

impl<'a> Measurement<'a> {
    /// Parse the recovered subtype-three table, including balanced array
    /// boundaries, exact declared peer count and firmware-specific stride.
    ///
    /// # Errors
    /// Wrong subtype, unsupported channel count, malformed records/markers,
    /// mismatched peer count, or unqualified record extent.
    pub fn parse(dialect: Dialect, bytes: &'a [u8]) -> Result<Self, Error> {
        let mut input = bytes;
        let h = required(&mut input, 0x20, 16)?;
        if word(&h[4..])? != 3 {
            return Err(Error::Message);
        }
        let request_word = word(&h[8..])?;
        let head = required(&mut input, 0x25, 8)?;
        let header = Header {
            request_id: u16::from_le_bytes([h[8], h[9]]),
            request_word,
            opaque: word(&h[12..])?,
            measurement_head: word(&head[4..])?,
        };
        let channel = match header.channels() {
            0 => {
                if !input.is_empty() {
                    required(&mut input, 16, 4)?;
                    required(&mut input, 17, 4)?;
                }
                None
            }
            1 => Some(channel(dialect, &mut input)?),
            _ => return Err(Error::Geometry),
        };
        if !input.is_empty() {
            return Err(Error::Geometry);
        }
        Ok(Self {
            bytes,
            header,
            channel,
        })
    }

    /// Original request identity and raw flags.
    #[must_use = "retain exact original request identity"]
    pub const fn header(self) -> Header {
        self.header
    }

    /// Original channel group, if present.
    #[must_use = "do not synthesize a channel for a no-channel request"]
    pub const fn channel(self) -> Option<Channel<'a>> {
        self.channel
    }

    /// Complete original inner OEM request.
    #[must_use = "preserve every original byte"]
    pub const fn bytes(self) -> &'a [u8] {
        self.bytes
    }

    /// Encode the verified outer WMI command 0x27001 / `ARRAY_BYTE`.
    ///
    /// This is a codec, not permission to publish or use a channel. Actual
    /// service advertisement, session, security and regulatory checks remain
    /// with the device's existing owners.
    ///
    /// # Errors
    /// No qualified nonempty channel group or insufficient output.
    pub fn encode(self, output: &mut [u8]) -> Result<&mut [u8], Error> {
        if self
            .channel
            .is_none_or(|channel| channel.peers().len() == 0)
        {
            return Err(Error::Geometry);
        }
        encode_command(self.bytes, output)
    }
}

fn channel<'a>(dialect: Dialect, input: &mut &'a [u8]) -> Result<Channel<'a>, Error> {
    required(input, 16, 4)?;
    let channel = required(input, 0x26, 28)?;
    let head = required(input, 0x27, 8)?;
    let count = usize::from(head[4]);
    if count > 10 {
        return Err(Error::Geometry);
    }
    required(input, 16, 4)?;
    let peers = *input;
    for _ in 0..count {
        required(input, 0x28, dialect.peer_length())?;
    }
    let peers = &peers[..count * dialect.peer_length()];
    required(input, 17, 4)?;
    required(input, 17, 4)?;
    Ok(Channel {
        record: channel,
        head,
        peers,
        dialect,
    })
}

fn encode_command<'a>(bytes: &[u8], output: &'a mut [u8]) -> Result<&'a mut [u8], Error> {
    let length = u16::try_from(bytes.len()).map_err(|_| Error::Geometry)?;
    let out = output
        .get_mut(..8 + usize::from(length))
        .ok_or(Error::Output)?;
    Tlv {
        tag: Tag::ARRAY_BYTE,
        value: bytes,
    }
    .write(&mut out[4..])?;
    out[..4].copy_from_slice(&0x27001_u32.to_le_bytes());
    Ok(out)
}

/// Recovered subtype-one capability or subtype-twenty cancellation request.
///
/// Neither a capability query nor a cancel command is an authorization to
/// range, recycle a wire request ID, or release a firmware-owned resource.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Control {
    /// Two original tag 0x22 words. Preserve without assigning unsupported
    /// role or version semantics.
    Capability([u32; 2]),
    /// Original tag 0x34 word, whose low 16 bits select the target request.
    Cancel(u32),
}

impl Control {
    /// Canceled request ID, independent of the cancel transaction's own ID.
    #[must_use = "retain both original request identities"]
    pub const fn canceled_request(self) -> Option<u16> {
        match self {
            Self::Cancel(raw) => {
                let [a, b, _, _] = raw.to_le_bytes();
                Some(u16::from_le_bytes([a, b]))
            }
            Self::Capability(_) => None,
        }
    }
}

/// Fixed original control request and header metadata.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ControlRequest {
    /// Complete original request word (request ID in low 16 bits).
    pub request_word: u32,
    /// Opaque final request-header word.
    pub opaque: u32,
    /// Exact operation and original control words.
    pub control: Control,
}

impl ControlRequest {
    /// Original request ID, not the canceled target's ID.
    #[must_use = "preserve the cancel transaction or capability query identity"]
    pub const fn request_id(self) -> u16 {
        let [a, b, _, _] = self.request_word.to_le_bytes();
        u16::from_le_bytes([a, b])
    }

    /// Parse the recovered fixed inner request grammars. Both are identical
    /// in all four original images.
    ///
    /// # Errors
    /// Wrong subtype, malformed or trailing records.
    pub fn parse(mut input: &[u8]) -> Result<Self, Error> {
        let h = required(&mut input, 0x20, 16)?;
        let control = match word(&h[4..])? {
            1 => {
                let r = required(&mut input, 0x22, 12)?;
                Control::Capability([word(&r[4..])?, word(&r[8..])?])
            }
            20 => {
                let r = required(&mut input, 0x34, 8)?;
                Control::Cancel(word(&r[4..])?)
            }
            _ => return Err(Error::Message),
        };
        if !input.is_empty() {
            return Err(Error::Geometry);
        }
        Ok(Self {
            request_word: word(&h[8..])?,
            opaque: word(&h[12..])?,
            control,
        })
    }

    /// Encode exact WMI 0x27001 and the inner inclusive-length records.
    /// No arbitrary OEM subtype, command or RF role is exposed here.
    ///
    /// # Errors
    /// Insufficient output storage.
    pub fn encode(self, output: &mut [u8]) -> Result<&mut [u8], Error> {
        let (subtype, body, len) = match self.control {
            Control::Capability([a, b]) => (1, [0x0022_000c, a, b], 28),
            Control::Cancel(target) => (20, [0x0034_0008, target, 0], 24),
        };
        let words = [
            0x0020_0010,
            subtype,
            self.request_word,
            self.opaque,
            body[0],
            body[1],
            body[2],
        ];
        let mut bytes = [0; 28];
        for (dst, word) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(words) {
            *dst = word.to_le_bytes();
        }
        encode_command(&bytes[..len], output)
    }
}
