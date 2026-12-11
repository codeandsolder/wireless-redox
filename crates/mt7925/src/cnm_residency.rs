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
    telemetry::{self, Clock},
};

use crate::{
    mcu_rx::{Boundary, Origin},
    session::{Epoch, Event},
    station::{BSS_COUNT, Kind, Phase, Registry},
    status::Station,
    tlv,
    transport::Observation,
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
    if event.id != EVENT || !event.unified() {
        return Ok(None);
    }
    let (prefix, mut input) = event
        .payload
        .split_first_chunk::<4>()
        .ok_or(Error::Geometry)?;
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
    Ok(report.map(|report| Decoded { report, event }))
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

/// Raw decoded CNM observation. No BSS or link lifetime is inferred.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Raw {
    received: Origin,
    report: Report,
    header: [u8; 4],
}

impl Raw {
    /// Original mailbox receipt.
    #[must_use = "retain the original event ingress provenance"]
    pub const fn received(self) -> Origin {
        self.received
    }

    /// Original flag, quota and opaque known-record fields.
    #[must_use = "interpret the admitted residency report"]
    pub const fn report(self) -> Report {
        self.report
    }

    /// Original extended ID, sequence, options and source/destination.
    #[must_use = "retain the original report header for replay"]
    pub const fn header(self) -> [u8; 4] {
        self.header
    }
}

/// Disposition of a record routed through the real serialized MCU consumer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ingest {
    /// Not a known CNM observation.
    Unrelated,
    /// Raw observation only, without qualified BSS/link attribution.
    Unbound,
    /// New qualified observation for the original active binding.
    Observed,
    /// Exact already-consumed receipt.
    Duplicate,
}

/// Qualified CNM observation, suitable for deferred delivery and telemetry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Receipt {
    binding: Binding,
    received: Origin,
    report: Report,
    header: [u8; 4],
}

impl Receipt {
    /// BSS and link lifetime valid at original ingress.
    #[must_use = "never rebind an old event to a recycled BSS"]
    pub const fn binding(self) -> Binding {
        self.binding
    }

    /// Original host receipt time and ordering identity.
    #[must_use = "retain ingress time rather than callback time"]
    pub const fn received(self) -> Origin {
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
    boundary_serial: u64,
    active: bool,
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
    raw: [Option<Raw>; BSS_COUNT as usize],
    outside: Option<Raw>,
    last_ingress: Option<Raw>,
}

impl Owner {
    /// Start empty with the actual ingress producer clock and device epoch.
    #[must_use = "retain a single CNM owner per device epoch"]
    pub const fn new(epoch: Epoch, clock: Clock) -> Self {
        Self {
            epoch,
            clock,
            slots: [None; BSS_COUNT as usize],
            raw: [None; BSS_COUNT as usize],
            outside: None,
            last_ingress: None,
        }
    }

    /// Bind an active BSS to its negotiated logical link after the external
    /// firmware/RX fence. Sample the boundary after that fence and activation,
    /// while holding registry serialization, before publishing the new binding.
    /// A repeated identical bind preserves observations;
    /// a new activation or link lifetime begins with no observation.
    ///
    /// # Errors
    /// Wrong epoch/clock, stale/non-interface station, invalid/aliased link,
    /// or a boundary older than the previous binding or its latest receipt.
    pub fn bind_after_fence(
        &mut self,
        registry: &Registry,
        station: Station,
        link: Link,
        boundary: Boundary,
    ) -> Result<Binding, Error> {
        if registry.epoch() != self.epoch
            || station.epoch != self.epoch
            || boundary.epoch() != self.epoch
        {
            return Err(Error::Target);
        }
        if boundary.clock() != self.clock {
            return Err(Error::Clock);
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
                && (!slot.active || slot.binding.current(registry))
        }) {
            return Err(Error::Link);
        }
        let slot = &mut self.slots[usize::from(bss)];
        if slot
            .is_some_and(|slot| slot.binding.link.incarnation == link.incarnation && !slot.active)
        {
            return Err(Error::Target);
        }
        if slot.is_none_or(|slot| slot.binding != binding) {
            if self
                .last_ingress
                .is_some_and(|last| boundary.serial() < last.received.serial().get())
                || slot.is_some_and(|old| {
                    boundary.serial() < old.boundary_serial
                        || old.latest.is_some_and(|receipt| {
                            boundary.serial() < receipt.received.serial().get()
                        })
                })
            {
                return Err(Error::Order);
            }
            *slot = Some(Slot {
                binding,
                latest: None,
                boundary_serial: boundary.serial(),
                active: true,
            });
        }
        Ok(binding)
    }

    /// Close attribution for the exact original logical link.
    ///
    /// An MLD link can retire while its BSS station remains active.
    /// Retain the old boundary and receipt for reuse ordering, but
    /// never expose them as active.
    ///
    /// # Errors
    /// The binding is not the retained original BSS/link lifetime.
    pub fn close(&mut self, binding: Binding) -> Result<(), Error> {
        let slot = self
            .slots
            .get_mut(usize::from(binding.bss))
            .and_then(Option::as_mut)
            .filter(|slot| slot.binding == binding)
            .ok_or(Error::Target)?;
        slot.active = false;
        Ok(())
    }

    /// Resolve a deferred record using its original mailbox admission stamp.
    /// A record admitted before the binding boundary cannot be attributed
    /// to that activation, even if its BSS index has since been reused.
    /// Unbound or unknown BSS indices are not attributed. The original
    /// decoded event is still available to the caller for raw diagnostics.
    ///
    /// # Errors
    /// Invalid wire event, wrong epoch or clock.
    pub fn capture(
        &self,
        registry: &Registry,
        observation: Observation<'_>,
    ) -> Result<Option<Receipt>, Error> {
        let Some(raw) = self.decode_raw(registry, observation)? else {
            return Ok(None);
        };
        Ok(self.attribute(registry, raw))
    }

    fn decode_raw(
        &self,
        registry: &Registry,
        observation: Observation<'_>,
    ) -> Result<Option<Raw>, Error> {
        let event = observation.event();
        let received = *observation.origin();
        if received.epoch() != self.epoch || registry.epoch() != self.epoch {
            return Err(Error::Target);
        }
        if received.stamp().clock != self.clock {
            return Err(Error::Clock);
        }
        Ok(decode(event)?.map(|decoded| Raw {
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

    fn attribute(&self, registry: &Registry, raw: Raw) -> Option<Receipt> {
        let slot = self.slots.get(usize::from(raw.report.bss))?.as_ref()?;
        if !slot.active
            || raw.received.serial().get() <= slot.boundary_serial
            || !slot.binding.current(registry)
        {
            return None;
        }
        Some(Receipt {
            binding: slot.binding,
            received: raw.received,
            report: raw.report,
            header: raw.header,
        })
    }

    /// Record the original wire observation independently of attribution.
    ///
    /// The caller serializes the original mailbox consumer and registry.
    /// No bound slot is created implicitly. An unknown BSS selector is
    /// retained separately, and cannot index a real host BSS.
    ///
    /// # Errors
    /// Invalid wire event, wrong epoch/clock, or backward/conflicting receipt.
    pub fn ingest(
        &mut self,
        registry: &Registry,
        observation: Observation<'_>,
    ) -> Result<Ingest, Error> {
        let Some(raw) = self.decode_raw(registry, observation)? else {
            return Ok(Ingest::Unrelated);
        };
        if let Some(previous) = self.last_ingress {
            if raw.received.serial() == previous.received.serial() {
                return if raw == previous {
                    Ok(Ingest::Duplicate)
                } else {
                    Err(Error::Order)
                };
            }
            if raw.received.serial() < previous.received.serial()
                || raw
                    .received
                    .stamp()
                    .ticks
                    .wrapping_sub(previous.received.stamp().ticks)
                    >= 1_u64 << 63
            {
                return Err(Error::Order);
            }
        }
        let disposition = match self.attribute(registry, raw) {
            None => Ingest::Unbound,
            Some(receipt) => match self.observe(registry, receipt)? {
                Update::Observed => Ingest::Observed,
                Update::Duplicate => Ingest::Duplicate,
            },
        };
        // Commit raw state only after validation and any qualified update.
        // Neither the bounded raw store nor the global ingress cursor can
        // change on an invalid/reordered receipt.
        *self
            .raw
            .get_mut(usize::from(raw.report.bss))
            .unwrap_or(&mut self.outside) = Some(raw);
        self.last_ingress = Some(raw);
        Ok(disposition)
    }

    /// Last raw observation for the given physical BSS selector.
    /// Unknown selectors are retained only in one bounded diagnostic slot.
    #[must_use = "inspect the exact BSS event without inventing residency"]
    pub fn latest_raw(&self, bss: u8) -> Option<Raw> {
        self.raw
            .get(usize::from(bss))
            .copied()
            .unwrap_or_else(|| self.outside.filter(|raw| raw.report.bss == bss))
    }

    /// Publish an original captured receipt, rejecting stale activations
    /// and out-of-order work without modifying the latest observation.
    /// An equal serial is a duplicate only if the entire receipt agrees.
    ///
    /// # Errors
    /// Stale binding, wrong clock or out-of-order/conflicting receipt.
    pub fn observe(&mut self, registry: &Registry, receipt: Receipt) -> Result<Update, Error> {
        if receipt.received.epoch() != self.epoch
            || registry.epoch() != self.epoch
            || !receipt.binding.current(registry)
        {
            return Err(Error::Target);
        }
        if receipt.received.stamp().clock != self.clock {
            return Err(Error::Clock);
        }
        let slot = self
            .slots
            .get_mut(usize::from(receipt.binding.bss))
            .and_then(Option::as_mut)
            .filter(|slot| slot.active && slot.binding == receipt.binding)
            .ok_or(Error::Target)?;
        if receipt.received.serial().get() <= slot.boundary_serial {
            return Err(Error::Target);
        }
        if let Some(previous) = slot.latest {
            if receipt.received.serial() == previous.received.serial() {
                return if receipt == previous {
                    Ok(Update::Duplicate)
                } else {
                    Err(Error::Order)
                };
            }
            if receipt.received.serial() < previous.received.serial()
                || receipt
                    .received
                    .stamp()
                    .ticks
                    .wrapping_sub(previous.received.stamp().ticks)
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
            .filter(|slot| slot.active && slot.binding == binding)?
            .latest
    }
}
