// SPDX-License-Identifier: GPL-2.0-only
//! Wave 7 AP broadcast TTLM command and timer observations.
//!
//! The fixed topology and firmware route are resolved by the existing owners.
//! The shared TTLM authority validates and resolves every advertised map and
//! clock transition. This module does not own TX, BA, beacon or RF admission.

use crate::{
    transport::VifTarget,
    wmi::{Message, Tag},
};
use wireless_mac80211::tid_link::{
    self, Advertisement, Authority, BssTime, Direction, Element, Link, Links, Mapping, Revision,
    TIDS, TimeWindow, Width,
};

/// AP VDEV mapping command, distinct from the peer mapping command.
pub const COMMAND: u32 = 0x48007;
/// AP VDEV timer event, distinct from the peer mapping command with this ID.
pub const EVENT: u32 = 0x48005;
/// Maximum complete stock WMI message (two mapping records).
pub const MAX_BYTES: usize = 128;
/// Maximum qualified stock MLD topology, matching the IPC inventory.
pub const MAX_LINKS: usize = 4;
const RECORD: usize = 52;
const FIXED: usize = 24;

/// Encoding, identity, timing or transaction failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Unrepresentable stock topology, map or output geometry.
    Geometry,
    /// Malformed or unexpected event.
    Wire,
    /// Foreign or changed route, association, link or mapping revision.
    Identity,
    /// Busy slot or required ingress fence.
    Busy,
    /// Event or publication in the wrong phase.
    State,
    /// The required observations are not complete.
    Evidence,
    /// Shared TTLM authority rejected the advertisement or transition.
    Mapping(tid_link::Error),
}

impl From<tid_link::Error> for Error {
    fn from(error: tid_link::Error) -> Self {
        Self::Mapping(error)
    }
}

/// One original resolved route in the fixed AP topology.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Binding {
    /// Exact boot, radio and VIF lifetime, not a bare VDEV number.
    pub vif: VifTarget,
    /// On-air IEEE link number.
    pub ieee: u8,
    /// Original BSS TSF clock and link incarnation.
    pub link: Link,
    /// Firmware hardware link selector for map words.
    pub hardware: u8,
    /// Independently qualified firmware disabled-bitmap selector.
    ///
    /// Do not infer this internal radio-index bit from the IEEE or hardware
    /// link number. The platform owner must qualify the complete bitmap
    /// namespace, including the firmware's cross-radio forwarding.
    pub disable_bit: u8,
    /// Independently correlated raw firmware switch-TSF token for this
    /// transaction and route. Absent for untimed updates.
    pub switch_token: Option<u32>,
}

/// Exact qualified firmware schema. Both use 52-byte records, but the
/// disabled-link bitmap changes location and scope.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Schema {
    /// Stock 067: one fixed bitmap is copied into every map record.
    Stock067,
    /// WBE 1.4: bitmap at record offset 48, fixed word deprecated.
    Wbe14,
}

/// Desired advertised link disables, in IEEE space rather than residency.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Disables {
    /// Disabled links for the current advertisement.
    pub current: u16,
    /// Disabled links for the planned advertisement, if present.
    pub planned: Option<u16>,
}

/// Inputs to one AP advertisement transaction.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// Firmware ABI explicitly qualified by the platform owner.
    pub schema: Schema,
    /// Original complete live MLD topology, resolved by the AP owner.
    pub bindings: &'a [Binding],
    /// Exact source of the WMI command; firmware forwards within the MLD.
    pub target: VifTarget,
    /// Original qualified BSS TSF used by the shared authority.
    pub beacon: BssTime,
    /// Complete intended advertisement, zero to two elements.
    /// An empty snapshot is encoded as an explicit default reset.
    pub elements: &'a [Element],
    /// Requested advertised disables, distinct from independent RF residency.
    pub disables: Disables,
}

#[derive(Clone, Copy, Debug)]
struct Plan<'a> {
    request: Request<'a>,
    before: Revision,
    after: Advertisement,
    mask: u16,
    disables: Disables,
}

fn bit(number: u8) -> Result<u16, Error> {
    1u16.checked_shl(u32::from(number)).ok_or(Error::Geometry)
}

fn topology(request: Request<'_>, snapshot: &Advertisement) -> Result<(u16, Disables), Error> {
    if request.bindings.is_empty() || request.bindings.len() > MAX_LINKS {
        return Err(Error::Geometry);
    }
    let mut ieee = 0;
    let mut hardware = 0;
    let mut current_disabled = 0;
    let mut planned_disabled = 0;
    let mut disable_bits = 0;
    let mut source = false;
    for (index, route) in request.bindings.iter().enumerate() {
        // Both stock PD parsers narrow every IEEE/hardware map to a byte.
        if route.ieee >= 8
            || route.hardware >= 8
            || route.disable_bit >= 16
            || route.vif.vdev > u32::from(u8::MAX)
        {
            return Err(Error::Geometry);
        }
        let i = bit(route.ieee)?;
        let h = bit(route.hardware)?;
        let d = bit(route.disable_bit)?;
        if ieee & i != 0
            || hardware & h != 0
            || disable_bits & d != 0
            || request.bindings[..index].iter().any(|other| {
                other.vif.radio.boot == route.vif.radio.boot && other.vif.vdev == route.vif.vdev
            })
            || snapshot.setup[usize::from(route.ieee)] != Some(route.link)
        {
            return Err(Error::Identity);
        }
        if route.switch_token.is_some() != snapshot.planned.is_some() {
            return Err(Error::Evidence);
        }
        ieee |= i;
        hardware |= h;
        disable_bits |= d;
        if request.disables.current & i != 0 {
            current_disabled |= d;
        }
        if request.disables.planned.is_some_and(|mask| mask & i != 0) {
            planned_disabled |= d;
        }
        source |= route.vif == request.target;
    }
    let setup = snapshot
        .setup
        .iter()
        .enumerate()
        .fold(0u16, |mask, (id, link)| {
            mask | if link.is_some() { 1 << id } else { 0 }
        });
    if !source
        || ieee != setup
        || ieee != snapshot.live
        || request.disables.current & !ieee != 0
        || request
            .disables
            .planned
            .is_some_and(|mask| mask & !ieee != 0)
    {
        return Err(Error::Identity);
    }
    check_coverage(snapshot.current, request.disables.current)?;
    match (snapshot.planned, request.disables.planned) {
        (Some(plan), Some(mask)) => check_coverage(plan.links, mask)?,
        (None, None) => {}
        _ => return Err(Error::Geometry),
    }
    Ok((
        ieee,
        Disables {
            current: current_disabled,
            planned: request.disables.planned.map(|_| planned_disabled),
        },
    ))
}

fn check_coverage(links: Links, disabled: u16) -> Result<(), Error> {
    for direction in [Direction::Downlink, Direction::Uplink] {
        for tid in 0..8 {
            if links.mask(direction, tid).ok_or(Error::Geometry)? & !disabled == 0 {
                return Err(Error::Geometry);
            }
        }
    }
    Ok(())
}

impl<'a> Plan<'a> {
    fn new(authority: &Authority, request: Request<'a>) -> Result<Self, Error> {
        if request.elements.len() > 2 {
            return Err(Error::Geometry);
        }
        let after = authority.preview_advertisement(request.beacon, request.elements)?;
        let (mask, disables) = topology(request, &after)?;
        for element in request.elements {
            if let Mapping::Explicit(maps) = element.mapping()
                && maps.into_iter().flatten().any(|map| map.get() & !mask != 0)
            {
                return Err(Error::Geometry);
            }
        }
        Ok(Self {
            request,
            before: authority.revision(),
            after,
            mask,
            disables,
        })
    }

    fn hardware(&self, ieee: u16) -> Result<u16, Error> {
        if ieee == 0 || ieee & !self.mask != 0 {
            return Err(Error::Geometry);
        }
        self.request.bindings.iter().try_fold(0, |mask, route| {
            Ok(mask
                | if ieee & bit(route.ieee)? != 0 {
                    bit(route.hardware)?
                } else {
                    0
                })
        })
    }

    fn normalized_records(&self) -> Result<[Option<Element>; 2], Error> {
        let mut records = [None; 2];
        if self.request.elements.is_empty() {
            push_record(
                &mut records,
                element(Direction::Both, Mapping::Default, None)?,
            )?;
            return Ok(records);
        }

        // A future-only shared update inherits the current map. The target
        // replaces its whole two-record inventory, so retain that map in a
        // synthetic current record if it is not the timeless setup default.
        let current = self.after.current;
        let has_current = self.request.elements.iter().any(|e| e.switch().is_none());
        if !has_current
            && (self.after.expiry.is_some()
                || !self.is_default(current)
                || self.disables.current != 0)
        {
            let duration = self
                .after
                .expiry
                .map(|expiry| remaining_duration(self.request.beacon, expiry))
                .transpose()?;
            let mapping = if self.is_default(current) {
                Mapping::Default
            } else {
                Mapping::Explicit([None; TIDS])
            };
            let current = element(Direction::Both, mapping, duration)?;
            self.append(&mut records, current)?;
        }
        for element in self
            .request
            .elements
            .iter()
            .filter(|e| e.switch().is_none())
            .chain(
                self.request
                    .elements
                    .iter()
                    .filter(|e| e.switch().is_some()),
            )
        {
            self.append(&mut records, *element)?;
        }
        Ok(records)
    }

    fn is_default(&self, links: Links) -> bool {
        (0..8).all(|tid| links.mask(Direction::Both, tid) == Some(self.mask))
    }

    fn links(&self, element: Element) -> Result<Links, Error> {
        if element.switch().is_some() {
            Ok(self.after.planned.ok_or(Error::State)?.links)
        } else {
            Ok(self.after.current)
        }
    }

    fn append(&self, records: &mut [Option<Element>; 2], element: Element) -> Result<(), Error> {
        let links = self.links(element)?;
        // A sparse bidirectional future element may inherit different
        // directions. Expand to two records only if the stock inventory fits.
        if element.direction() == Direction::Both
            && element.mapping() != Mapping::Default
            && (0..8).any(|tid| {
                links.mask(Direction::Downlink, tid) != links.mask(Direction::Uplink, tid)
            })
        {
            for direction in [Direction::Downlink, Direction::Uplink] {
                let split = Element::new(
                    direction,
                    element.mapping(),
                    element.width(),
                    element.switch(),
                    element.duration(),
                )
                .map_err(|_| Error::Geometry)?;
                push_record(records, split)?;
            }
        } else {
            push_record(records, element)?;
        }
        Ok(())
    }

    fn encode(&self, out: &mut [u8]) -> Result<usize, Error> {
        let records = self.normalized_records()?;
        let mut storage = [0; MAX_BYTES];
        let count = records.iter().flatten().count();
        let size = FIXED + RECORD * count;
        let target = self.request.target;
        put(&mut storage, 0, COMMAND);
        put(&mut storage, 4, 0x0472_000c);
        put(&mut storage, 8, target.radio.firmware_pdev);
        put(&mut storage, 12, target.vdev);
        if self.request.schema == Schema::Stock067 {
            // A fixed bitmap applies equally to every emitted record.
            let mut selected = None;
            for record in records.iter().flatten() {
                let disabled = self.disabled(*record)?;
                if selected.is_some_and(|previous| previous != disabled) {
                    return Err(Error::Geometry);
                }
                selected = Some(disabled);
            }
            put(
                &mut storage,
                16,
                u32::from(selected.ok_or(Error::Geometry)?),
            );
        }
        put(
            &mut storage,
            20,
            0x0012_0000 | u32::try_from(RECORD * count).map_err(|_| Error::Geometry)?,
        );
        for (index, element) in records.into_iter().flatten().enumerate() {
            self.record(
                element,
                self.links(element)?,
                &mut storage[FIXED + index * RECORD..][..RECORD],
            )?;
        }
        out.get_mut(..size)
            .ok_or(Error::Geometry)?
            .copy_from_slice(&storage[..size]);
        Ok(size)
    }

    fn disabled(&self, record: Element) -> Result<u16, Error> {
        if record.switch().is_some() {
            self.disables.planned.ok_or(Error::Geometry)
        } else {
            Ok(self.disables.current)
        }
    }

    fn record(&self, element: Element, links: Links, out: &mut [u8]) -> Result<(), Error> {
        let default = element.mapping() == Mapping::Default;
        let direction = element.direction();
        let mut control = match direction {
            Direction::Downlink => 0,
            Direction::Uplink => 1,
            Direction::Both => 2,
        };
        control |= u32::from(default) << 2;
        control |= u32::from(element.switch().is_some()) << 3;
        control |= u32::from(element.duration().is_some()) << 4;
        control |= u32::from(element.width() == Width::One) << 5;
        if !default {
            // The recovered host always emits all eight maps. Resolve sparse
            // input through the shared authority rather than treating holes as zero.
            control |= 0xff00;
            for tid in 0..8u8 {
                let ieee = links.mask(direction, tid).ok_or(Error::Geometry)?;
                let hardware = self.hardware(ieee)?;
                let at = usize::from(tid) * 2;
                out[16 + at..18 + at].copy_from_slice(&ieee.to_le_bytes());
                out[32 + at..34 + at].copy_from_slice(&hardware.to_le_bytes());
            }
        }
        put(out, 0, 0x0474_0030);
        put(out, 4, control);
        put(out, 8, u32::from(element.switch().unwrap_or(0)));
        put(out, 12, element.duration().unwrap_or(0));
        if self.request.schema == Schema::Wbe14 {
            put(out, 48, u32::from(self.disabled(element)?));
        }
        Ok(())
    }
}

fn element(
    direction: Direction,
    mapping: Mapping,
    duration: Option<u32>,
) -> Result<Element, Error> {
    Element::new(direction, mapping, Width::Two, None, duration).map_err(|_| Error::Geometry)
}

fn push_record(records: &mut [Option<Element>; 2], record: Element) -> Result<(), Error> {
    *records
        .iter_mut()
        .find(|slot| slot.is_none())
        .ok_or(Error::Geometry)? = Some(record);
    Ok(())
}

fn remaining_duration(beacon: BssTime, expiry: BssTime) -> Result<u32, Error> {
    if beacon.id != expiry.id
        || beacon.incarnation != expiry.incarnation
        || beacon.stamp.clock != expiry.stamp.clock
    {
        return Err(Error::Evidence);
    }
    let ticks = expiry.stamp.ticks.wrapping_sub(beacon.stamp.ticks);
    if ticks % 1024 != 0 || ticks / 1024 > 0xff_ffff {
        return Err(Error::Geometry);
    }
    u32::try_from(ticks / 1024).map_err(|_| Error::Geometry)
}

fn put(out: &mut [u8], offset: usize, value: u32) {
    out[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn word(bytes: &[u8], offset: usize) -> Result<u32, Error> {
    Ok(u32::from_le_bytes(
        *bytes
            .get(offset..)
            .and_then(<[u8]>::first_chunk::<4>)
            .ok_or(Error::Wire)?,
    ))
}

/// Encode the exact qualified 0x48007 command without changing logical state.
///
/// The caller qualifies the exact firmware schema, AP role, route inventory,
/// disabled-link policy and clock correlation. There is no schema fallback.
/// # Errors
/// Invalid shared advertisement, unrepresentable firmware projection or short
/// output. Both output and shared authority are unchanged on failure.
pub fn encode(authority: &Authority, request: Request<'_>, out: &mut [u8]) -> Result<usize, Error> {
    Plan::new(authority, request)?.encode(out)
}

/// Original firmware timer milestone, not a generic command acknowledgement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    /// Firmware reports its mapping-switch timer TSF.
    SwitchTime,
    /// Mapping-switch timer expired.
    Switched,
    /// Expected-duration timer expired.
    Expired,
}

/// Checked stock/WBE timer observation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Report {
    /// Firmware-local VDEV number.
    pub vdev: u8,
    /// Timer milestone.
    pub status: Status,
    /// Original raw firmware TSF token; zero on expected-duration expiry.
    pub switch_tsf: u32,
}

impl Report {
    /// Decode exactly the fixed 0x473/12 payload.
    /// # Errors
    /// Wrong event, malformed TLV, unrecognized status or invalid fields.
    pub fn parse(message: Message<'_>) -> Result<Self, Error> {
        if message.header.id.get() != EVENT {
            return Err(Error::Wire);
        }
        let mut records = message.tlvs.iter();
        let fixed = records.next().ok_or(Error::Wire)?;
        if fixed.tag != Tag(0x473) || fixed.value.len() != 12 || records.next().is_some() {
            return Err(Error::Wire);
        }
        let vdev = u8::try_from(word(fixed.value, 0)?).map_err(|_| Error::Wire)?;
        let status = match word(fixed.value, 4)? {
            0 => Status::SwitchTime,
            1 => Status::Switched,
            2 => Status::Expired,
            _ => return Err(Error::Wire),
        };
        let switch_tsf = word(fixed.value, 8)?;
        if status == Status::Expired && switch_tsf != 0 {
            return Err(Error::Wire);
        }
        Ok(Self {
            vdev,
            status,
            switch_tsf,
        })
    }
}

/// Observed progress on one original route. Bit flags are internal to the owner.
#[derive(Clone, Copy, Debug, Default)]
struct Evidence {
    announced: bool,
    switched: bool,
    current_expired: bool,
    future_expired: bool,
}

#[derive(Debug)]
struct Pending<'a> {
    plan: Plan<'a>,
    published: bool,
    current: Advertisement,
    evidence: [Evidence; MAX_LINKS],
}

fn earlier(a: BssTime, b: BssTime) -> Result<bool, Error> {
    if a.id != b.id || a.incarnation != b.incarnation || a.stamp.clock != b.stamp.clock {
        return Err(Error::Evidence);
    }
    let delta = b.stamp.ticks.wrapping_sub(a.stamp.ticks);
    if delta == 1 << 63 {
        return Err(Error::Evidence);
    }
    Ok(delta != 0 && delta < 1 << 63)
}

impl Pending<'_> {
    fn current_expiry_expected(&self) -> Result<bool, Error> {
        match (self.plan.after.expiry, self.plan.after.planned) {
            (Some(expiry), Some(future)) => earlier(expiry, future.switch),
            (Some(_), None) => Ok(true),
            _ => Ok(false),
        }
    }

    fn check(&self, authority: &Authority) -> Result<(), Error> {
        if !self.published {
            return Err(Error::State);
        }
        if authority.advertisement() != self.current {
            return Err(Error::Identity);
        }
        Ok(())
    }

    fn all(&self, test: impl Fn(&Evidence) -> bool) -> bool {
        self.evidence[..self.plan.request.bindings.len()]
            .iter()
            .all(test)
    }
}

/// One serialized AP broadcast mapping transaction.
///
/// The AP owner holds publication gates and the fixed route inventory until
/// independent hardware/beacon/TX qualification. There is no wire serial.
/// Per-route timer events must come from the original ordered, fenced ingress
/// stream; no new transaction may reuse an unretired stream. The timer event
/// does not confirm immediate map programming or disabled-link side effects.
#[derive(Debug, Default)]
pub struct Slot<'a> {
    pending: Option<Pending<'a>>,
    draining: bool,
}

impl<'a> Slot<'a> {
    /// Reserve and encode before command publication, without changing TTLM.
    /// # Errors
    /// Busy slot, invalid advertisement, ambiguous timer order or short output.
    pub fn begin(
        &mut self,
        authority: &Authority,
        request: Request<'a>,
        out: &mut [u8],
    ) -> Result<usize, Error> {
        if self.pending.is_some() || self.draining {
            return Err(Error::Busy);
        }
        let plan = Plan::new(authority, request)?;
        let pending = Pending {
            plan,
            published: false,
            current: plan.after,
            evidence: [Evidence::default(); MAX_LINKS],
        };
        pending.current_expiry_expected()?;
        let size = plan.encode(out)?;
        self.pending = Some(pending);
        Ok(size)
    }

    /// Record actual command publication under the same AP serialization,
    /// and install the exact intended advertisement in the shared authority.
    ///
    /// An error after possible publication requires abort/fence and external
    /// reconciliation; never reopen traffic based on a publication receipt.
    /// # Errors
    /// Missing reservation, duplicate publication or stale shared intent.
    pub fn published(&mut self, authority: &mut Authority) -> Result<Revision, Error> {
        let pending = self.pending.as_mut().ok_or(Error::State)?;
        if pending.published {
            return Err(Error::State);
        }
        let result = (|| {
            let request = pending.plan.request;
            if authority.revision() != pending.plan.before
                || authority.preview_advertisement(request.beacon, request.elements)?
                    != pending.plan.after
            {
                return Err(Error::Identity);
            }
            authority
                .advertise(request.beacon, request.elements)
                .map_err(Error::from)
        })();
        if result.is_ok() {
            pending.published = true;
        } else {
            self.abandon();
        }
        result
    }

    /// Consume an original-route timer event. Events do not advance shared time.
    /// # Errors
    /// Stale route/revision, wrong token, unexpected phase or duplicate event.
    pub fn observe(
        &mut self,
        authority: &Authority,
        ingress: Binding,
        report: Report,
    ) -> Result<(), Error> {
        let pending = self.pending.as_mut().ok_or(Error::State)?;
        pending.check(authority)?;
        let index = pending
            .plan
            .request
            .bindings
            .iter()
            .position(|route| *route == ingress)
            .ok_or(Error::Identity)?;
        if u32::from(report.vdev) != ingress.vif.vdev {
            return Err(Error::Identity);
        }
        let old_expected = pending.current_expiry_expected()?;
        let future = pending.plan.after.planned;
        let e = &mut pending.evidence[index];
        match report.status {
            Status::SwitchTime | Status::Switched => {
                if future.is_none() || ingress.switch_token != Some(report.switch_tsf) {
                    return Err(Error::Evidence);
                }
                if report.status == Status::SwitchTime && !e.announced && !e.switched {
                    e.announced = true;
                } else if report.status == Status::Switched
                    && e.announced
                    && !e.switched
                    && (!old_expected || e.current_expired)
                {
                    e.switched = true;
                } else {
                    return Err(Error::State);
                }
            }
            Status::Expired => {
                if report.switch_tsf != 0 {
                    return Err(Error::Wire);
                }
                if !e.switched && old_expected && !e.current_expired {
                    e.current_expired = true;
                } else if e.switched
                    && future.is_some_and(|f| f.expiry.is_some())
                    && !e.future_expired
                {
                    e.future_expired = true;
                } else {
                    return Err(Error::State);
                }
            }
        }
        Ok(())
    }

    /// Commit only transitions which the shared authority's clock preview
    /// permits and every original route has independently reported. A delayed
    /// clock sample may cross both switch and expiry; both require evidence.
    /// This does not certify data admission or untimed hardware programming.
    /// # Errors
    /// Stale transaction, invalid clock sample or missing route evidence.
    pub fn advance(
        &mut self,
        authority: &mut Authority,
        times: &[TimeWindow],
    ) -> Result<Revision, Error> {
        let pending = self.pending.as_mut().ok_or(Error::State)?;
        pending.check(authority)?;
        let before = pending.current;
        let after = authority.preview_advance(before.revision, times)?;
        if let Some(future) = before.planned {
            if after.planned.is_none() {
                if !pending.all(|e| e.announced && e.switched)
                    || (future.expiry.is_some()
                        && after.expiry.is_none()
                        && !pending.all(|e| e.future_expired))
                {
                    return Err(Error::Evidence);
                }
            } else if before.expiry.is_some()
                && after.expiry.is_none()
                && !pending.all(|e| e.current_expired)
            {
                return Err(Error::Evidence);
            }
        } else if before.expiry.is_some() && after.expiry.is_none() {
            let old = pending.plan.after.planned.is_none();
            if !pending.all(|e| {
                if old {
                    e.current_expired
                } else {
                    e.future_expired
                }
            }) {
                return Err(Error::Evidence);
            }
        }
        let revision = authority.advance(before.revision, times)?;
        pending.current = after;
        Ok(revision)
    }

    /// Whether all shared timer work has completed. For an untimed command
    /// this is true immediately after publication; it is NOT firmware
    /// acceptance or an indication that packet publication may resume.
    #[must_use = "timer completion is not hardware acknowledgement"]
    pub fn timers_complete(&self, authority: &Authority) -> bool {
        self.pending.as_ref().is_some_and(|p| {
            p.check(authority).is_ok() && p.current.expiry.is_none() && p.current.planned.is_none()
        })
    }

    /// Abandon a possibly published command, retaining the ingress fence
    /// requirement. The caller must reconcile actual hardware/logical state.
    pub const fn abandon(&mut self) {
        if self.pending.take().is_some() {
            self.draining = true;
        }
    }

    /// Allow another transaction only after the actual command/event route
    /// is fenced, or the owner proves the command was never published.
    /// This is not a hardware fence or a logical rollback.
    pub const fn ingress_fenced(&mut self) {
        self.pending = None;
        self.draining = false;
    }
}
