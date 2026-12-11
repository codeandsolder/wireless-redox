// SPDX-License-Identifier: GPL-2.0-only
//! Connac3 BSS absence observations (CNM event 0x29).
//!
//! A firmware absence flag is not an RF grant, delivery receipt, or a
//! measured residence interval. The event has no lifetime or unique serial:
//! the ingress owner must stamp it before deferred work, and fence firmware
//! and queued RX before reusing a BSS or reopening its binding.

use core::num::NonZeroU64;
use wireless_mac80211::{
    mlme::topology::LINK_COUNT,
    telemetry::{self, Clock, Stamp},
};

use crate::{
    session::{Epoch, Event},
    station::{BSS_COUNT, Kind, Phase, Registry},
    status::Station,
    tlv,
};

/// Unified unsolicited BSS absence event.
pub const EVENT: u8 = 0x29;

/// Wire geometry or original ingress identity failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Missing prefix, wrong record size, or duplicate known record.
    Geometry,
    /// Invalid TLV stream.
    Wire(tlv::Error),
    /// Wrong device epoch or stale/non-interface BSS binding.
    Target,
    /// Invalid negotiated logical link identifier or aliased link incarnation.
    Link,
    /// Receipt clock differs from the original host producer clock.
    Clock,
    /// Older receipt, backward timestamp, or conflicting reuse of a receipt serial.
    Order,
}

impl From<tlv::Error> for Error {
    fn from(error: tlv::Error) -> Self {
        Self::Wire(error)
    }
}

/// Meaning of the qualified flag values, not actual radio availability.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Absence {
    /// Firmware reports its BSS absent flag cleared.
    Present,
    /// Firmware reports its BSS absent flag set.
    Absent,
    /// Unqualified raw flag; must not be interpreted as either state.
    Unknown(u8),
}

/// Original known record including all opaque bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Report {
    /// Firmware BSS index; not an IEEE link ID.
    pub bss: u8,
    /// Opaque bytes from the BSS prefix.
    pub prefix: [u8; 3],
    /// Original absence flag.
    pub flag: u8,
    /// Raw firmware quota; units and duration are not qualified.
    pub quota: u8,
    /// Opaque trailing bytes in the known record.
    pub reserved: [u8; 2],
}

impl Report {
    /// Interpret only the observed boolean domain.
    #[must_use = "preserve unknown absence flag values"]
    pub const fn absence(self) -> Absence {
        match self.flag {
            0 => Absence::Present,
            1 => Absence::Absent,
            value => Absence::Unknown(value),
        }
    }
}

/// Decoded observation and the entire original event, including unknown TLVs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Decoded<'a> {
    /// Known absence information.
    pub report: Report,
    /// Unchanged input event and payload.
    pub event: Event<'a>,
}

/// Decode only a unified unsolicited CNM event.
///
/// Validate the entire TLV
/// stream even after the known record; no state is mutated on failure.
/// Unknown TLVs remain available in the original event. A well-formed stream
/// without the known tag conveys no observation.
///
/// # Errors
/// Truncated prefix, malformed TLV or invalid/duplicate tag zero.
pub fn decode(event: Event<'_>) -> Result<Option<Decoded<'_>>, Error> {
    if event.id != EVENT || event.options & 6 != 6 {
        return Ok(None);
    }
    Ok(decode_payload(event.payload)?.map(|report| Decoded { report, event }))
}

/// Decode CNM payload geometry without creating an ingress identity.
/// Caller must independently establish the event type.
/// # Errors
/// Truncated prefix, malformed TLV or invalid/duplicate tag zero.
pub fn decode_payload(payload: &[u8]) -> Result<Option<Report>, Error> {
    let (prefix, mut input) = payload.split_first_chunk::<4>().ok_or(Error::Geometry)?;
    let mut report = None;
    while !input.is_empty() {
        let (record, rest) = tlv::split(input)?;
        input = rest;
        if record.tag != 0 {
            continue;
        }
        let &[flag, quota, a, b] =
            <&[u8; 4]>::try_from(record.body).map_err(|_| Error::Geometry)?;
        if report
            .replace(Report {
                bss: prefix[0],
                prefix: [prefix[1], prefix[2], prefix[3]],
                flag,
                quota,
                reserved: [a, b],
            })
            .is_some()
        {
            return Err(Error::Geometry);
        }
    }
    Ok(report)
}

/// Negotiated link identity supplied by its actual host owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Link {
    /// IEEE link identifier, or None for a legacy single-link interface.
    pub id: Option<u8>,
    /// Nonreused host link lifetime, independent of BSS and link numbers.
    pub incarnation: NonZeroU64,
}

/// Exact original active BSS and link binding, including activation revision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Binding {
    /// Existing firmware interface station identity (including device epoch).
    pub station: Station,
    /// Firmware BSS selector.
    pub bss: u8,
    /// Current host-admission revision.
    pub activation: NonZeroU64,
    /// Negotiated host link identity.
    pub link: Link,
}

impl Binding {
    fn current(self, registry: &Registry) -> bool {
        registry.record(self.station).is_ok_and(|record| {
            record.kind == Kind::Interface { bss: self.bss }
                && record.phase == Phase::Active
                && record.activation() == Some(self.activation)
        })
    }
}

/// Original host receipt order and monotonic sample, taken at ingress.
/// The serial is supplied by the serialized receive owner, not the MCU
/// transaction sequence or a guessed firmware timestamp.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Received {
    /// Nonreused receipt serial, increasing in the producer's epoch.
    pub serial: NonZeroU64,
    /// Original host receipt time and clock identity.
    pub stamp: Stamp,
}

/// Qualified CNM observation, suitable for deferred delivery and telemetry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Receipt {
    binding: Binding,
    received: Received,
    report: Report,
    header: [u8; 4],
}

impl Receipt {
    /// Original BSS and link lifetime captured before deferral.
    #[must_use = "never rebind an old event to a recycled BSS"]
    pub const fn binding(self) -> Binding {
        self.binding
    }

    /// Original host receipt time and ordering identity.
    #[must_use = "retain ingress time rather than callback time"]
    pub const fn received(self) -> Received {
        self.received
    }

    /// Original absence information.
    #[must_use = "retain raw quota and flag"]
    pub const fn report(self) -> Report {
        self.report
    }

    /// Optional shared flight-recorder event for this observed boolean flag.
    ///
    /// The caller supplies its actual device/radio/interface/link scope and
    /// the original receipt stamp, and emits only newly accepted receipts.
    /// Unknown flags remain in the raw report, never a false residency state.
    #[must_use = "record only qualified residency observations"]
    pub const fn telemetry_event(self) -> Option<telemetry::Event> {
        let state = match self.report.absence() {
            Absence::Present => 1,
            Absence::Absent => 0,
            Absence::Unknown(_) => return None,
        };
        Some(telemetry::Event::State {
            activity: telemetry::Activity::Residency,
            id: self.report.bss as u64,
            state,
            detail: self.report.quota as u32,
        })
    }

    /// Raw extended ID, sequence, options, and source/destination selector.
    #[must_use = "retain opaque event header provenance"]
    pub const fn header(self) -> [u8; 4] {
        self.header
    }
}

/// Result of ingesting an already qualified observation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Update {
    /// First observation or new receipt, including repeated identical flags.
    Observed,
    /// Exact host receipt already consumed; no new observation.
    Duplicate,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Slot {
    binding: Binding,
    latest: Option<Receipt>,
}

/// Bounded device-epoch observation owner, one slot per firmware BSS.
///
/// All operations use the existing registry serialization. There is no
/// time-based grant, automatic radio inference, or firmware programming.
#[derive(Debug)]
pub struct Owner {
    epoch: Epoch,
    clock: Clock,
    slots: [Option<Slot>; BSS_COUNT as usize],
}

impl Owner {
    /// Start empty with the actual ingress producer clock and device epoch.
    #[must_use = "retain a single CNM owner per device epoch"]
    pub const fn new(epoch: Epoch, clock: Clock) -> Self {
        Self {
            epoch,
            clock,
            slots: [None; BSS_COUNT as usize],
        }
    }

    /// Bind an active BSS to its negotiated logical link after the external
    /// firmware/RX fence. A repeated identical bind preserves observations;
    /// a new activation or link lifetime begins with no observation.
    ///
    /// # Errors
    /// Wrong epoch, stale/non-interface station or invalid/aliased link.
    pub fn bind_after_fence(
        &mut self,
        registry: &Registry,
        station: Station,
        link: Link,
    ) -> Result<Binding, Error> {
        if registry.epoch() != self.epoch || station.epoch != self.epoch {
            return Err(Error::Target);
        }
        if link.id.is_some_and(|id| usize::from(id) >= LINK_COUNT) {
            return Err(Error::Link);
        }
        let record = registry.record(station).map_err(|_| Error::Target)?;
        let Kind::Interface { bss } = record.kind else {
            return Err(Error::Target);
        };
        if record.phase != Phase::Active {
            return Err(Error::Target);
        }
        let binding = Binding {
            station,
            bss,
            activation: record.activation().ok_or(Error::Target)?,
            link,
        };
        if self.slots.iter().flatten().any(|slot| {
            slot.binding.bss != bss
                && slot.binding.link.incarnation == link.incarnation
                && slot.binding.current(registry)
        }) {
            return Err(Error::Link);
        }
        let slot = &mut self.slots[usize::from(bss)];
        if slot.is_none_or(|slot| slot.binding != binding) {
            *slot = Some(Slot {
                binding,
                latest: None,
            });
        }
        Ok(binding)
    }

    /// Capture the exact active binding at RX ingress before deferred work.
    /// Unbound or unknown BSS indices are not attributed. The original
    /// decoded event is still available to the caller for raw diagnostics.
    ///
    /// # Errors
    /// Invalid wire event, wrong epoch or clock.
    pub fn capture(
        &self,
        registry: &Registry,
        epoch: Epoch,
        event: Event<'_>,
        received: Received,
    ) -> Result<Option<Receipt>, Error> {
        if epoch != self.epoch || registry.epoch() != self.epoch {
            return Err(Error::Target);
        }
        if received.stamp.clock != self.clock {
            return Err(Error::Clock);
        }
        let Some(decoded) = decode(event)? else {
            return Ok(None);
        };
        let Some(slot) = self
            .slots
            .get(usize::from(decoded.report.bss))
            .and_then(Option::as_ref)
        else {
            return Ok(None);
        };
        if !slot.binding.current(registry) {
            return Ok(None);
        }
        Ok(Some(Receipt {
            binding: slot.binding,
            received,
            report: decoded.report,
            header: [
                event.extended_id,
                event.sequence,
                event.options,
                event.source_destination,
            ],
        }))
    }

    /// Publish an original captured receipt, rejecting stale activations
    /// and out-of-order work without modifying the latest observation.
    /// An equal serial is a duplicate only if the entire receipt agrees.
    ///
    /// # Errors
    /// Stale binding, wrong clock or out-of-order/conflicting receipt.
    pub fn observe(&mut self, registry: &Registry, receipt: Receipt) -> Result<Update, Error> {
        if registry.epoch() != self.epoch || !receipt.binding.current(registry) {
            return Err(Error::Target);
        }
        if receipt.received.stamp.clock != self.clock {
            return Err(Error::Clock);
        }
        let slot = self
            .slots
            .get_mut(usize::from(receipt.binding.bss))
            .and_then(Option::as_mut)
            .filter(|slot| slot.binding == receipt.binding)
            .ok_or(Error::Target)?;
        if let Some(previous) = slot.latest {
            if receipt.received.serial == previous.received.serial {
                return if receipt == previous {
                    Ok(Update::Duplicate)
                } else {
                    Err(Error::Order)
                };
            }
            if receipt.received.serial < previous.received.serial
                || receipt
                    .received
                    .stamp
                    .ticks
                    .wrapping_sub(previous.received.stamp.ticks)
                    >= 1_u64 << 63
            {
                return Err(Error::Order);
            }
        }
        slot.latest = Some(receipt);
        Ok(Update::Observed)
    }

    /// Last observation for an exact still-active binding. This is historical
    /// evidence at its receipt time, not a current RF authorization.
    #[must_use = "do not infer present availability from a historic receipt"]
    pub fn latest(&self, registry: &Registry, binding: Binding) -> Option<Receipt> {
        if registry.epoch() != self.epoch || !binding.current(registry) {
            return None;
        }
        self.slots
            .get(usize::from(binding.bss))
            .and_then(Option::as_ref)
            .filter(|slot| slot.binding == binding)?
            .latest
    }
}
