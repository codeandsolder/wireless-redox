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
    control::{BssMembership, BssMode, BssState, Connection, StationState},
    hminfo::{self, Exchange, Probe, ProbeBand, StationLabel},
    mcu_rx::{Boundary, Origin},
    session::{Epoch, Event},
    station::{BSS_COUNT, Kind, Phase, Registry},
    status::Station,
    tlv,
    transport::{CheckedFailure, Link as TransportLink, Observation, SessionTransport},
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
    /// Wrong device epoch or stale/unassociated client BSS binding.
    Target,
    /// Invalid negotiated logical link identifier or aliased link incarnation.
    Link,
    /// Receipt clock differs from the original host producer clock.
    Clock,
    /// Older receipt, backward timestamp, or conflicting reuse of a receipt serial.
    Order,
    /// No acknowledged supported operating channel for this binding.
    Channel,
    /// Response did not belong to the requested station diagnostic.
    Diagnostic(hminfo::Error),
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

/// Exact original associated client BSS and peer/link binding. The wire
/// selector alone cannot authorize either a peer or a negotiated link.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Binding {
    // Both records necessarily belong to the same registry epoch.
    // Store it once and reconstruct the exact Station identities on access.
    epoch: Epoch,
    station_incarnation: NonZeroU64,
    peer_incarnation: NonZeroU64,
    /// Current interface-admission revision.
    pub activation: NonZeroU64,
    peer_activation: NonZeroU64,
    profile_revision: NonZeroU64,
    membership_revision: NonZeroU64,
    primary_revision: Option<Revisions>,
    /// Negotiated host link identity.
    pub link: Link,
    station_wlan: u16,
    peer_wlan: u16,
    /// Firmware BSS selector.
    pub bss: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Revisions {
    interface: NonZeroU64,
    peer: NonZeroU64,
    profile: NonZeroU64,
    membership: NonZeroU64,
}

struct Client {
    interface: Station,
    bss: u8,
    group: NonZeroU64,
    number: u8,
    lifetime: NonZeroU64,
    mld_primary: Option<NonZeroU64>,
    connection: Connection,
    membership: Option<BssMembership>,
    revisions: Revisions,
}

impl Client {
    #[inline(never)]
    fn resolve(registry: &Registry, peer: Station) -> Result<Self, Error> {
        let record = registry.record_ref(peer).map_err(|_| Error::Target)?;
        let Kind::Peer {
            interface,
            peer: group,
            link: number,
            lifetime,
        } = record.kind
        else {
            return Err(Error::Target);
        };
        let program = record.peer_program().ok_or(Error::Target)?;
        if record.phase != Phase::Active
            || record.programming()
            || program.state != StationState::Associated
        {
            return Err(Error::Target);
        }
        let owner = registry.record_ref(interface).map_err(|_| Error::Target)?;
        let Kind::Interface { bss } = owner.kind else {
            return Err(Error::Target);
        };
        let profile = owner.bss_profile_ref().ok_or(Error::Target)?;
        let tx = registry
            .tx_bss_ref(interface)
            .map_err(|_| Error::Target)?
            .ok_or(Error::Target)?;
        let remote = match profile.connection {
            Connection::InfrastructureStation => Connection::InfrastructureAp,
            Connection::P2pClient => Connection::P2pGo,
            _ => return Err(Error::Target),
        };
        if owner.phase != Phase::Active
            || owner.programming()
            || profile.state != BssState::Connected
            || program.connection != remote as u32
            || tx.basic_station() != peer
        {
            return Err(Error::Target);
        }
        Ok(Self {
            interface,
            bss,
            group,
            number,
            lifetime,
            mld_primary: record.mld_primary(),
            connection: profile.connection,
            membership: tx.membership,
            revisions: Revisions {
                interface: owner.activation().ok_or(Error::Target)?,
                peer: record.activation().ok_or(Error::Target)?,
                profile: profile.revision().serial(),
                membership: tx.revision().serial(),
            },
        })
    }

    fn primary(
        &self,
        registry: &Registry,
        primary: Station,
        mac: [u8; 6],
    ) -> Result<Revisions, Error> {
        let tx = registry
            .tx_bss_ref(primary)
            .map_err(|_| Error::Link)?
            .ok_or(Error::Link)?;
        let primary_peer = tx.basic_station();
        let other = Self::resolve(registry, primary_peer).map_err(|_| Error::Link)?;
        if other.interface != primary
            || other.group != self.group
            || other.connection != self.connection
            || self.mld_primary != Some(primary_peer.incarnation)
            || other.mld_primary != self.mld_primary
            || !matches!(other.membership, Some(BssMembership {
                mode: BssMode::Multi { primary: group, link, .. }, mac: address
            }) if group == primary && link == other.number && address == mac)
        {
            return Err(Error::Link);
        }
        Ok(other.revisions)
    }
}

impl Binding {
    /// Original interface station identity, including its registry epoch.
    #[must_use = "retain exact interface station identity"]
    pub const fn station(self) -> Station {
        Station {
            epoch: self.epoch,
            wlan: self.station_wlan,
            incarnation: self.station_incarnation,
        }
    }

    /// Original associated peer WCID and host allocation incarnation.
    #[must_use = "retain exact peer station identity"]
    pub const fn peer(self) -> Station {
        Station {
            epoch: self.epoch,
            wlan: self.peer_wlan,
            incarnation: self.peer_incarnation,
        }
    }

    #[inline(never)]
    fn resolve(registry: &Registry, peer: Station, link: Link) -> Result<Self, Error> {
        Self::from_client(registry, peer, link, &Client::resolve(registry, peer)?)
    }

    fn from_client(
        registry: &Registry,
        peer: Station,
        link: Link,
        client: &Client,
    ) -> Result<Self, Error> {
        if client.lifetime != link.incarnation {
            return Err(Error::Link);
        }
        let primary_revision = match (link.id, client.membership) {
            (
                None,
                None
                | Some(BssMembership {
                    mode: BssMode::Single,
                    ..
                }),
            ) if client.number == 0 && client.mld_primary.is_none() => None,
            (
                Some(id),
                Some(BssMembership {
                    mode:
                        BssMode::Multi {
                            primary,
                            link: acknowledged,
                            ..
                        },
                    mac,
                }),
            ) if id == client.number && id == acknowledged => {
                Some(client.primary(registry, primary, mac)?)
            }
            _ => return Err(Error::Link),
        };
        Ok(Self {
            epoch: peer.epoch,
            station_wlan: client.interface.wlan,
            station_incarnation: client.interface.incarnation,
            peer_wlan: peer.wlan,
            peer_incarnation: peer.incarnation,
            bss: client.bss,
            activation: client.revisions.interface,
            peer_activation: client.revisions.peer,
            profile_revision: client.revisions.profile,
            membership_revision: client.revisions.membership,
            primary_revision,
            link,
        })
    }

    fn current(self, registry: &Registry) -> bool {
        Self::resolve(registry, self.peer(), self.link) == Ok(self)
    }

    // Derive the logical link from the acknowledged registry and the
    // actual native receive admission, not from an already-bound CNM slot.
    fn from_rx(registry: &Registry, rx: crate::rx_admission::Link) -> Result<Self, Error> {
        let client = Client::resolve(registry, rx.station)?;
        if client.group != rx.peer || client.number != rx.id || client.lifetime != rx.lifetime {
            return Err(Error::Link);
        }
        let id = match client.membership {
            Some(BssMembership {
                mode: BssMode::Multi { .. },
                ..
            }) => Some(rx.id),
            _ => None,
        };
        Self::from_client(
            registry,
            rx.station,
            Link {
                id,
                incarnation: rx.lifetime,
            },
            &client,
        )
    }
}

/// Original association context for a single explicitly requested station
/// diagnostic. It does not create an unsolicited-event binding or a
/// station/metric producer receipt.
#[derive(Debug)]
pub struct StationRequest {
    context: Binding,
    admission: crate::rx_admission::Link,
    probe: Probe,
    before: Boundary,
}

impl StationRequest {
    /// The fixed probe selected from the current acknowledged BSS channel.
    #[must_use = "submit the original association's diagnostic probe"]
    pub const fn probe(&self) -> Probe {
        self.probe
    }

    /// Consume the original request in the actual command session.
    ///
    /// # Errors
    /// Publication, receipt matching or diagnostic format validation failed.
    pub fn exchange<'a, L: TransportLink>(
        self,
        transport: &mut SessionTransport<'_, L>,
        capture: &'a mut hminfo::Capture<'_>,
    ) -> Result<StationReply<'a>, CheckedFailure<L::Error, hminfo::Error>> {
        let exchange = self.probe.exchange(transport, capture)?;
        Ok(StationReply {
            request: self,
            exchange,
        })
    }
}
/// The original station request consumed by its actual serialized exchange.
/// Only successful execution of that exact request creates this value.
#[derive(Debug)]
pub struct StationReply<'a> {
    request: StationRequest,
    exchange: Exchange<'a>,
}

/// A selector-one response may name another station on the same band,
/// or contain no label. Both are legitimate diagnostic responses.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StationSelection {
    /// Firmware returned no candidate.
    Empty,
    /// The raw WLAN label equals the original associated peer WCID.
    ExpectedLabel(StationLabel),
    /// The formatter selected a different raw WLAN index.
    OtherLabel(StationLabel),
}

/// Historical diagnostic exchange under one checked association context.
///
/// Even `ExpectedLabel` does not attribute the shared metrics to this peer:
/// actual stock MLO acquisitions persist after association loss.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StationDiagnostic<'a> {
    interface: Station,
    admission: crate::rx_admission::Link,
    exchange: Exchange<'a>,
    selection: StationSelection,
}

impl<'a> StationDiagnostic<'a> {
    /// Original admitted native link at both request and response.
    #[must_use = "retain the original association lifetime"]
    pub const fn admission(self) -> crate::rx_admission::Link {
        self.admission
    }

    /// Original acknowledged BSS station; this is not a CNM binding.
    #[must_use = "retain the original station interface identity"]
    pub const fn interface(self) -> Station {
        self.interface
    }

    /// The exact response, including original request and ingress identity.
    #[must_use = "retain raw diagnostic evidence rather than inferred metrics"]
    pub const fn exchange(self) -> Exchange<'a> {
        self.exchange
    }

    /// Compare only the formatter label, not measurement ownership.
    #[must_use = "distinguish absent or other station labels"]
    pub const fn selection(self) -> StationSelection {
        self.selection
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
    #[must_use = "preserve original mailbox receipt"]
    pub const fn received(self) -> Origin {
        self.received
    }

    /// Original flag, quota and opaque known-record fields.
    #[must_use = "retain raw CNM fields"]
    pub const fn report(self) -> Report {
        self.report
    }

    /// Original extended ID, sequence, options and source/destination.
    #[must_use = "retain original wire provenance"]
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
    /// The original receipt is returned directly to the serialized consumer.
    Observed(Receipt),
    /// Exact already-consumed receipt.
    Duplicate,
}

impl Ingest {
    /// Return a newly admitted observation to the optional serialized
    /// telemetry consumer. Unbound and duplicate events are not delivered.
    #[must_use = "distinguish an original observation from an unobserved result"]
    pub const fn observed(self) -> Option<Receipt> {
        match self {
            Self::Observed(receipt) => Some(receipt),
            _ => None,
        }
    }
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

    /// Optional shared flight-recorder sample from the original receipt.
    ///
    /// The caller resolves the actual radio and logical interface
    /// incarnations for this receipt; a firmware BSS index is not either
    /// identity. Emit only newly admitted receipts (from `Ingest::observed`).
    /// Unknown flags remain raw, and no new clock read is required.
    ///
    /// # Errors
    /// The scope names a different device, lacks the original logical link
    /// or interface, or is peer-specific.
    pub fn telemetry(self, scope: telemetry::Scope) -> Result<Option<telemetry::Sample>, Error> {
        if scope.device != self.received.epoch().device {
            return Err(Error::Target);
        }
        if scope.interface.is_none()
            || scope.link != Some(self.binding.link.incarnation)
            || scope.peer.is_some()
        {
            return Err(Error::Link);
        }
        let state = match self.report.absence() {
            Absence::Present => 1,
            Absence::Absent => 0,
            Absence::Unknown(_) => return Ok(None),
        };
        Ok(Some(telemetry::Sample {
            at: self.received.stamp(),
            scope,
            event: telemetry::Event::State {
                activity: telemetry::Activity::Residency,
                id: u64::from(self.report.bss),
                state,
                detail: u32::from(self.report.quota),
            },
        }))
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

    /// Bind an acknowledged associated client peer/BSS to its original logical link after the external
    /// firmware/RX fence. Raw diagnostics remain available before association.
    /// Sample the boundary after that fence and activation,
    /// while holding registry serialization, before publishing the new binding.
    /// A repeated identical bind preserves observations;
    /// a new activation or link lifetime begins with no observation.
    ///
    /// # Errors
    /// Wrong epoch/clock, stale/unassociated peer, invalid/aliased link,
    /// or a boundary older than the previous binding or its latest receipt.
    pub fn bind_after_fence(
        &mut self,
        registry: &Registry,
        peer: Station,
        link: Link,
        boundary: Boundary,
    ) -> Result<Binding, Error> {
        if registry.epoch() != self.epoch
            || peer.epoch != self.epoch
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
        let binding = Binding::resolve(registry, peer, link)?;
        let bss = binding.bss;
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

    /// Permanently close attribution for an exact retiring peer incarnation.
    ///
    /// An unbound peer is normal; a repeated retirement is idempotent.
    /// This does not release the retained slot or qualify a physical fence.
    /// The association owner must retire every member of a closing MLD.
    pub fn retire_peer(&mut self, peer: Station) {
        for slot in self.slots.iter_mut().flatten() {
            if slot.binding.peer() == peer {
                slot.active = false;
            }
        }
    }

    fn active_slot(&self, registry: &Registry, binding: Binding) -> Option<&Slot> {
        if registry.epoch() != self.epoch || !binding.current(registry) {
            return None;
        }
        self.slots
            .get(usize::from(binding.bss))
            .and_then(Option::as_ref)
            .filter(|slot| slot.active && slot.binding == binding)
    }

    // A prior explicit permanent close excludes that exact logical link
    // even while its firmware/registry teardown is still pending. No slot
    // is required for a native association's solicited diagnostic.
    fn diagnostic_context(
        &self,
        registry: &Registry,
        admission: crate::rx_admission::Link,
    ) -> Result<Binding, Error> {
        if registry.epoch() != self.epoch || admission.station.epoch != self.epoch {
            return Err(Error::Target);
        }
        let context = Binding::from_rx(registry, admission)?;
        if self
            .slots
            .iter()
            .flatten()
            .any(|slot| !slot.active && slot.binding.link.incarnation == context.link.incarnation)
        {
            return Err(Error::Target);
        }
        Ok(context)
    }

    /// Begin a solicited diagnostic on the original admitted native link.
    /// The caller obtains admission from the live association owner, holds
    /// the station/Port operation across the command, and drops its registry
    /// and association locks before waiting. A CNM event fence is not needed
    /// and this operation never creates an unsolicited-event binding.
    ///
    /// # Errors
    /// Stale association, wrong mailbox, old boundary or missing operating channel.
    pub fn begin_station_probe(
        &self,
        registry: &Registry,
        admission: crate::rx_admission::Link,
        before: Boundary,
    ) -> Result<StationRequest, Error> {
        let context = self.diagnostic_context(registry, admission)?;
        if before.epoch() != self.epoch {
            return Err(Error::Target);
        }
        if before.clock() != self.clock {
            return Err(Error::Clock);
        }
        if self
            .last_ingress
            .is_some_and(|last| before.serial() < last.received.serial().get())
            || self.slots[usize::from(context.bss)].is_some_and(|slot| {
                before.serial() < slot.boundary_serial
                    || slot
                        .latest
                        .is_some_and(|last| before.serial() < last.received.serial().get())
            })
        {
            return Err(Error::Order);
        }
        let channel = registry
            .tx_bss_ref(context.station())
            .map_err(|_| Error::Target)?
            .and_then(|bss| bss.channel)
            .ok_or(Error::Channel)?;
        let band = ProbeBand::from_channel_band(channel.control.band).ok_or(Error::Channel)?;
        Ok(StationRequest {
            context,
            admission,
            probe: Probe::Station(band),
            before,
        })
    }

    /// Complete the exact request with its original checked exchange and
    /// the newly observed live admission. This is a historical label
    /// comparison, never a current measurement or CNM-event receipt.
    ///
    /// # Errors
    /// Association retired or changed, malformed response or receipt
    /// predating the original preflight boundary.
    pub fn finish_station_probe<'a>(
        &self,
        registry: &Registry,
        admission: Option<crate::rx_admission::Link>,
        reply: StationReply<'a>,
    ) -> Result<StationDiagnostic<'a>, Error> {
        let StationReply { request, exchange } = reply;
        if admission != Some(request.admission)
            || self.diagnostic_context(registry, request.admission)? != request.context
        {
            return Err(Error::Target);
        }
        let origin = exchange.matched().origin();
        if origin.epoch() != self.epoch {
            return Err(Error::Target);
        }
        if origin.stamp().clock != self.clock {
            return Err(Error::Clock);
        }
        if !request.before.precedes(origin) {
            return Err(Error::Order);
        }
        let label = exchange
            .record()
            .and_then(|record| record.station_label())
            .map_err(Error::Diagnostic)?;
        let selection = match label {
            None => StationSelection::Empty,
            Some(label) if label.wlan == i32::from(request.admission.station.wlan) => {
                StationSelection::ExpectedLabel(label)
            }
            Some(label) => StationSelection::OtherLabel(label),
        };
        Ok(StationDiagnostic {
            interface: request.context.station(),
            admission: request.admission,
            exchange,
            selection,
        })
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
                Update::Observed => Ingest::Observed(receipt),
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
    #[must_use = "inspect raw observations without granting RF authority"]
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
        self.active_slot(registry, binding)?.latest
    }
}
