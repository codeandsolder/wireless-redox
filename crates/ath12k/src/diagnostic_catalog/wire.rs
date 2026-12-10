// SPDX-License-Identifier: GPL-2.0-only
//! Stock 067 diagnostic framing, independently of any message dictionary.
//!
//! The transport owner must supply the original boot and physical radio.
//! Firmware timestamps are opaque here: neither clock frequency nor epoch
//! correlation follows from the width of the field.

use super::{Profile, Release};
use crate::{
    htc::Service,
    htc_ingress::Event,
    transport::{BootIdentity, Radio},
    wmi::{Header, Message, Tag},
};
use core::num::NonZeroU16;
use wireless_mac80211::telemetry::Event as FlightEvent;

/// Original stock WMI diagnostic event identifier.
pub const EVENT_ID: u32 = 0x1d011;
/// Version in both original 067 dictionaries and the firmware configuration record.
pub const STOCK_VERSION: u32 = 319_294_671;

/// Invalid event framing or unqualified dictionary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Not the diagnostic event or not its byte-array body.
    Event,
    /// Incomplete header or payload.
    Truncated,
    /// A record starts at an unsupported alignment.
    Alignment,
    /// Unknown record type has no qualified length semantics.
    RecordType,
    /// The version configuration record is malformed.
    VersionRecord,
    /// The boot, radio or release is not this stream's identity.
    Identity,
    /// No matching dictionary version has been observed before messages.
    Version,
}

/// Original firmware timestamp fields, without a clock-unit assertion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Timestamp {
    /// Low 24-bit field in the short header.
    Short(u32),
    /// 24 high bits followed by a 32-bit low word in the extended header.
    Extended(u64),
}

/// Record type and original message-specific header bits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    /// Firmware diagnostic configuration.
    Config,
    /// Firmware event.
    Event,
    /// Firmware log.
    Log,
    /// Dictionary message.
    Message {
        /// Three-bit original log-level field.
        level: u8,
        /// Five-bit firmware VDEV index, not a physical radio identity.
        vdev: u8,
    },
}

/// A borrowed complete diagnostic record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Record<'a> {
    /// Original firmware timestamp, not a host collection timestamp.
    pub timestamp: Timestamp,
    /// Original identifier in the record's own namespace.
    pub id: u16,
    /// Record type and header metadata.
    pub kind: Kind,
    /// Exact declared payload, without any implicit argument conversion.
    pub payload: &'a [u8],
}

fn word(bytes: &[u8]) -> Result<(u32, &[u8]), Error> {
    let (head, tail) = bytes.split_first_chunk::<4>().ok_or(Error::Truncated)?;
    Ok((u32::from_le_bytes(*head), tail))
}

fn split(bytes: &[u8]) -> Result<(Record<'_>, &[u8]), Error> {
    let (first, rest) = word(bytes)?;
    let raw = first.to_le_bytes()[3];
    let (kind, timestamp, rest) = match raw {
        0..=3 => (raw, Timestamp::Short(first & 0x00ff_ffff), rest),
        5..=7 => {
            let (low, tail) = word(rest)?;
            (
                raw - 4,
                Timestamp::Extended((u64::from(first & 0x00ff_ffff) << 32) | u64::from(low)),
                tail,
            )
        }
        _ => return Err(Error::RecordType),
    };
    let (header, rest) = word(rest)?;
    let [len_lo, len_hi, id_lo, id_hi] = header.to_le_bytes();
    let (kind, len) = match kind {
        0 => (Kind::Config, u16::from_le_bytes([len_lo, len_hi])),
        1 => (Kind::Event, u16::from_le_bytes([len_lo, len_hi])),
        2 => (Kind::Log, u16::from_le_bytes([len_lo, len_hi])),
        3 => (
            Kind::Message {
                level: len_hi & 7,
                vdev: len_hi >> 3,
            },
            u16::from(len_lo),
        ),
        _ => return Err(Error::RecordType),
    };
    let (payload, tail) = rest
        .split_at_checked(usize::from(len))
        .ok_or(Error::Truncated)?;
    // The stock parser indexes the next record by a word offset; it
    // provides no separate padding length. Never guess a boundary.
    if !tail.is_empty() && len % 4 != 0 {
        return Err(Error::Alignment);
    }
    Ok((
        Record {
            timestamp,
            id: u16::from_le_bytes([id_lo, id_hi]),
            kind,
            payload,
        },
        tail,
    ))
}

/// Structurally checked byte array, including the original dropped-count word.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Batch<'a> {
    dropped: u32,
    records: &'a [u8],
}

impl<'a> Batch<'a> {
    /// Parse the original array completely before making any record available.
    ///
    /// # Errors
    /// Malformed framing, unsupported type or ambiguous record boundary.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        let (dropped, records) = word(bytes)?;
        let mut tail = records;
        while !tail.is_empty() {
            let (_, next) = split(tail)?;
            tail = next;
        }
        Ok(Self { dropped, records })
    }

    /// Parse the byte array from an already validated WMI diagnostic message.
    ///
    /// # Errors
    /// Wrong event, duplicate/absent array, other TLVs or malformed framing.
    pub fn from_wmi(message: Message<'a>) -> Result<Self, Error> {
        if message.header.id.get() != EVENT_ID {
            return Err(Error::Event);
        }
        let mut tlvs = message.tlvs.iter();
        let tlv = tlvs.next().ok_or(Error::Event)?;
        if tlv.tag != Tag::ARRAY_BYTE || tlvs.next().is_some() {
            return Err(Error::Event);
        }
        Self::parse(tlv.value)
    }

    /// Original firmware-reported drop count; no host-loss inference.
    #[must_use = "preserve firmware loss evidence with the observation"]
    pub const fn dropped(self) -> u32 {
        self.dropped
    }

    /// Iterate only structurally checked records.
    #[must_use = "consume the original records"]
    pub fn records(self) -> impl Iterator<Item = Record<'a>> {
        let mut remaining = self.records;
        core::iter::from_fn(move || {
            let (record, tail) = split(remaining).ok()?;
            remaining = tail;
            Some(record)
        })
    }
}

/// Dictionary qualification owned by one original boot/radio stream.
/// A version match is necessary, but does not replace the exact image digest.
#[derive(Debug)]
pub struct StockStream {
    profile: Profile,
    radio: Radio,
    service: Service,
    version: bool,
}

impl StockStream {
    /// Start a stream with no inherited version evidence.
    ///
    /// # Errors
    /// Embedded descriptor ordinals are not a stock wire dictionary.
    pub fn new(profile: Profile, radio: Radio, service: Service) -> Result<Self, Error> {
        if profile.release() != Release::Stock || !service.credit_flow() {
            return Err(Error::Identity);
        }
        Ok(Self {
            profile,
            radio,
            service,
            version: false,
        })
    }

    /// Receive the original service event and its returned CPU packet.
    ///
    /// The caller constructs this owner using the independently established
    /// PDEV and its negotiated WMI service, not a diagnostic VDEV index.
    /// Other traffic is ignored without parsing its payload as diagnostics.
    ///
    /// # Errors
    /// Wrong boot, invalid diagnostic extent/framing or missing version.
    pub fn receive<'a>(
        &mut self,
        boot: BootIdentity,
        event: Event,
        packet: &'a [u8],
    ) -> Result<Option<QualifiedBatch<'a>>, Error> {
        if boot != self.radio.boot {
            return Err(Error::Identity);
        }
        let Event::Service {
            service, payload, ..
        } = event
        else {
            return Ok(None);
        };
        if service != self.service {
            return Ok(None);
        }
        let bytes = payload.bytes(packet).ok_or(Error::Event)?;
        self.receive_payload(boot, service, bytes)
    }

    /// Process a payload already qualified by the original HTC transport.
    ///
    /// # Errors
    /// Wrong boot, invalid diagnostic framing or missing version.
    pub fn receive_payload<'a>(
        &mut self,
        boot: BootIdentity,
        service: Service,
        bytes: &'a [u8],
    ) -> Result<Option<QualifiedBatch<'a>>, Error> {
        if boot != self.radio.boot {
            return Err(Error::Identity);
        }
        if service != self.service {
            return Ok(None);
        }
        let header = bytes.first_chunk::<4>().ok_or(Error::Truncated)?;
        if Header::from_wire(*header).id.get() != EVENT_ID {
            return Ok(None);
        }
        let message = Message::parse(bytes).map_err(|_| Error::Event)?;
        self.accept(self.radio, Batch::from_wmi(message)?).map(Some)
    }

    /// Admit a complete batch only when its messages follow matching version
    /// evidence on this same boot/radio stream.
    ///
    /// # Errors
    /// Incorrect stream identity, malformed version or absent/mismatched
    /// version evidence. A contradictory version invalidates the stream.
    pub fn accept<'a>(
        &mut self,
        radio: Radio,
        batch: Batch<'a>,
    ) -> Result<QualifiedBatch<'a>, Error> {
        if radio != self.radio {
            return Err(Error::Identity);
        }
        let mut version = self.version;
        let mut unqualified = false;
        for record in batch.records() {
            match record.kind {
                Kind::Config if record.id == 0 => {
                    let Ok(bytes) = <[u8; 4]>::try_from(record.payload) else {
                        self.version = false;
                        return Err(Error::VersionRecord);
                    };
                    if u32::from_le_bytes(bytes) != STOCK_VERSION {
                        self.version = false;
                        return Err(Error::Version);
                    }
                    version = true;
                }
                Kind::Message { .. } if !version => unqualified = true,
                _ => {}
            }
        }
        self.version = version;
        if unqualified || !version {
            return Err(Error::Version);
        }
        Ok(QualifiedBatch {
            batch,
            profile: self.profile,
            radio,
        })
    }
}

// The shared flight format reserves these exact stock catalog identities.
pub(crate) const fn flight_catalog(profile: Profile) -> NonZeroU16 {
    match profile.chip() {
        crate::ce_hw::Chip::Ipq5332 => NonZeroU16::MIN.saturating_add(0x1000),
        crate::ce_hw::Chip::Qcn6432 => NonZeroU16::MIN.saturating_add(0x1001),
    }
}

/// A batch bound to the exact original stock image and boot/radio identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QualifiedBatch<'a> {
    batch: Batch<'a>,
    profile: Profile,
    radio: Radio,
}

impl<'a> QualifiedBatch<'a> {
    /// Original batch source, used to qualify the collection context.
    #[must_use = "match the batch's physical origin"]
    pub const fn radio(self) -> Radio {
        self.radio
    }

    /// Record firmware loss separately from host recorder loss.
    #[must_use = "record every qualified batch including empty ones"]
    pub const fn flight_event(self) -> FlightEvent {
        FlightEvent::FirmwareDiagnosticBatch {
            catalog: flight_catalog(self.profile),
            dropped: self.batch.dropped(),
        }
    }

    /// Original firmware drop count, including batches with no messages.
    #[must_use = "observe batch loss even when no dictionary messages occur"]
    pub const fn dropped(self) -> u32 {
        self.batch.dropped()
    }

    /// Iterate dictionary messages without interpreting their argument schema.
    #[must_use = "consume qualified dictionary messages"]
    pub fn messages(self) -> impl Iterator<Item = QualifiedMessage<'a>> {
        self.batch.records().filter_map(move |record| {
            matches!(record.kind, Kind::Message { .. }).then_some(QualifiedMessage {
                profile: self.profile,
                radio: self.radio,
                record,
                dropped: self.batch.dropped(),
            })
        })
    }
}

/// Original message carrying dictionary, boot and firmware-loss provenance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QualifiedMessage<'a> {
    profile: Profile,
    radio: Radio,
    record: Record<'a>,
    dropped: u32,
}

impl<'a> QualifiedMessage<'a> {
    /// Exact stock catalog number for shared flight export.
    #[must_use = "retain the exact firmware dictionary identity"]
    pub const fn flight_catalog(self) -> NonZeroU16 {
        flight_catalog(self.profile)
    }

    /// Exact image catalog.
    #[must_use = "select the argument schema using the original catalog"]
    pub const fn profile(self) -> Profile {
        self.profile
    }

    /// Original boot-qualified physical radio.
    #[must_use = "retain physical source identity"]
    pub const fn radio(self) -> Radio {
        self.radio
    }

    /// Original message and argument bytes.
    #[must_use = "retain raw timestamp and original message fields"]
    pub const fn record(self) -> Record<'a> {
        self.record
    }

    /// Original dropped-count word of the enclosing batch.
    #[must_use = "retain loss evidence for correlation"]
    pub const fn dropped(self) -> u32 {
        self.dropped
    }
}
