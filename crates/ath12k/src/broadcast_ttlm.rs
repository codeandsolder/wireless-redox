// SPDX-License-Identifier: GPL-2.0-only
//! Wave 7 AP broadcast TTLM command and timer observations.
//!
//! The fixed topology and firmware route are resolved by the existing owners.
//! The shared TTLM authority validates and resolves every advertised map and
//! clock transition. This module does not own TX, BA, beacon or RF admission.

pub mod beacon;

use core::num::{NonZeroU16, NonZeroU64};

use crate::{
    platform_lifecycle::DevicesDrained,
    transport::{ControlTicket, VifTarget},
    wmi::{Message, Tag},
};
use wireless_mac80211::tid_link::{
    self, Advertisement, Authority, BssTime, Direction, Element, Link, Links, Mapping, Revision,
    TimeWindow, Width,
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
    /// The owner has exhausted its non-repeating reservation identities.
    Exhausted,
    /// Shared TTLM authority rejected the advertisement or transition.
    Mapping(tid_link::Error),
}

impl From<tid_link::Error> for Error {
    fn from(error: tid_link::Error) -> Self {
        Self::Mapping(error)
    }
}

/// Exact committed AP identity on the acknowledged radio. Only the WMI
/// transport can establish this identity, including the hardware selector.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RouteIdentity {
    pub(crate) vif: VifTarget,
    pub(crate) vdev_revision: u64,
    pub(crate) mld: [u8; 6],
    pub(crate) bssid: [u8; 6],
    pub(crate) hardware: u8,
}

impl RouteIdentity {
    /// Original acknowledged VIF incarnation.
    #[must_use = "retain the original route lifetime"]
    pub const fn target(self) -> VifTarget {
        self.vif
    }

    /// Committed local MLD address.
    #[must_use = "retain the committed local MLD identity"]
    pub const fn mld(self) -> [u8; 6] {
        self.mld
    }

    /// Committed original BSSID, not a radio MAC.
    #[must_use = "retain the acknowledged BSSID"]
    pub const fn bssid(self) -> [u8; 6] {
        self.bssid
    }

    /// Hardware selector from the acknowledged radio resource plan.
    #[must_use = "use the acknowledged physical link selector"]
    pub const fn hardware(self) -> u8 {
        self.hardware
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
    /// Firmware hardware link selector for map words and disable bits.
    pub hardware: u8,
    /// Independently qualified timer origins for this firmware route.
    pub timing: Timing,
    /// Independently correlated raw firmware switch-TSF token for this
    /// transaction and route. Absent for untimed updates.
    pub switch_token: Option<u32>,
}

/// Qualified origin and cadence of the firmware expected-duration counter.
///
/// The origin is one interval before the first decrement, expressed in the
/// shared deadline's BSS TSF domain. Firmware subtracts an entire beacon
/// interval and expires only at zero, not on underflow.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DurationClock {
    /// Effective countdown origin in the shared deadline clock.
    pub origin: BssTime,
    /// Firmware decrement per beacon in TU, from the actual VDEV.
    pub interval: NonZeroU16,
}

/// Original firmware timer initialization and countdown correlation.
///
/// These are qualified projections for the original route, not guesses from
/// command submission or a beacon reception timestamp. The platform owner
/// must verify the assumptions against actual firmware observations.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Timing {
    /// Actual switch timer initialization TSF, in the shared deadline clock.
    pub switch_origin: Option<BssTime>,
    /// Current mapping duration countdown.
    pub current_duration: Option<DurationClock>,
    /// Planned mapping duration countdown after promotion.
    pub planned_duration: Option<DurationClock>,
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
struct Plan<'a, 'snapshot> {
    request: Request<'a>,
    after: &'snapshot Advertisement,
    mask: u16,
    disables: Disables,
    timers: Timers,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Timers {
    switch: Option<u32>,
    current: Option<u32>,
    planned: Option<u32>,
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
    let mut source = false;
    for (index, route) in request.bindings.iter().enumerate() {
        // Both stock PD parsers narrow every IEEE/hardware map to a byte.
        if route.ieee >= 8 || route.hardware >= 8 || route.vif.vdev > u32::from(u8::MAX) {
            return Err(Error::Geometry);
        }
        let i = bit(route.ieee)?;
        let h = bit(route.hardware)?;
        if ieee & i != 0
            || hardware & h != 0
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
        if request.disables.current & i != 0 {
            current_disabled |= h;
        }
        if request.disables.planned.is_some_and(|mask| mask & i != 0) {
            planned_disabled |= h;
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

impl<'a, 'snapshot> Plan<'a, 'snapshot> {
    fn new(request: Request<'a>, after: &'snapshot Advertisement) -> Result<Self, Error> {
        if request.elements.len() > 2 {
            return Err(Error::Geometry);
        }
        let (mask, disables) = topology(request, after)?;
        for element in request.elements {
            if let Mapping::Explicit(maps) = element.mapping()
                && maps.into_iter().flatten().any(|map| map.get() & !mask != 0)
            {
                return Err(Error::Geometry);
            }
        }
        let timers = qualified_timers(request.bindings, after)?;
        Ok(Self {
            request,
            after,
            mask,
            disables,
            timers,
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

    fn normalized_records(&self) -> Result<[Option<Record>; 2], Error> {
        let current = self.after.current;
        let mut records = [None; 2];
        if let Some(planned) = self.after.planned {
            let has_current = self.after.expiry.is_some()
                || !self.is_default(current)
                || self.disables.current != 0;
            let next = self.phase_record(
                planned.links,
                self.timers.switch,
                self.timers.planned,
                self.disables.planned.ok_or(Error::Geometry)?,
            )?;
            if has_current {
                // Both firmware revisions consume the first record's timers,
                // promoting the second on duration expiry. A timeless current
                // map or one expiring after the switch would strand the latter.
                let expiry = self.after.expiry.ok_or(Error::Geometry)?;
                if earlier(planned.switch, expiry)? {
                    return Err(Error::Geometry);
                }
                records[0] = Some(self.phase_record(
                    current,
                    None,
                    self.timers.current,
                    self.disables.current,
                )?);
                records[1] = Some(next);
            } else {
                records[0] = Some(next);
            }
        } else {
            records[0] = Some(self.phase_record(
                current,
                None,
                self.timers.current,
                self.disables.current,
            )?);
        }
        Ok(records)
    }

    fn direction_default(&self, links: Links, direction: Direction) -> bool {
        (0..8).all(|tid| links.mask(direction, tid) == Some(self.mask))
    }

    fn is_default(&self, links: Links) -> bool {
        self.direction_default(links, Direction::Both)
    }

    fn phase_record(
        &self,
        links: Links,
        switch: Option<u32>,
        duration: Option<u32>,
        disabled: u16,
    ) -> Result<Record, Error> {
        let down_default = self.direction_default(links, Direction::Downlink);
        let up_default = self.direction_default(links, Direction::Uplink);
        let default = down_default && up_default;
        let same = (0..8)
            .all(|tid| links.mask(Direction::Downlink, tid) == links.mask(Direction::Uplink, tid));
        // The two records are phases, not two independent simultaneous
        // directional maps. Preserve the full logical projection in one.
        let direction = if same {
            Direction::Both
        } else if up_default {
            Direction::Downlink
        } else if down_default {
            Direction::Uplink
        } else {
            return Err(Error::Geometry);
        };
        let mut elements = self
            .request
            .elements
            .iter()
            .filter(|e| e.switch().is_some() == switch.is_some())
            .peekable();
        let width = if elements.peek().is_some() && elements.all(|e| e.width() == Width::One) {
            Width::One
        } else {
            Width::Two
        };
        Ok(Record {
            direction,
            default,
            width,
            links,
            switch,
            duration,
            disabled,
        })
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
                let disabled = record.disabled;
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
        for (index, record) in records.into_iter().flatten().enumerate() {
            self.record(record, &mut storage[FIXED + index * RECORD..][..RECORD])?;
        }
        out.get_mut(..size)
            .ok_or(Error::Geometry)?
            .copy_from_slice(&storage[..size]);
        Ok(size)
    }

    fn record(&self, record: Record, out: &mut [u8]) -> Result<(), Error> {
        let mut control = match record.direction {
            Direction::Downlink => 0,
            Direction::Uplink => 1,
            Direction::Both => 2,
        };
        control |= u32::from(record.default) << 2;
        control |= u32::from(record.switch.is_some()) << 3;
        control |= u32::from(record.duration.is_some()) << 4;
        control |= u32::from(record.width == Width::One) << 5;
        if !record.default {
            // Materialize sparse/inherited maps through the shared authority.
            control |= 0xff00;
            for tid in 0..8u8 {
                let ieee = record
                    .links
                    .mask(record.direction, tid)
                    .ok_or(Error::Geometry)?;
                let hardware = self.hardware(ieee)?;
                let at = usize::from(tid) * 2;
                out[16 + at..18 + at].copy_from_slice(&ieee.to_le_bytes());
                out[32 + at..34 + at].copy_from_slice(&hardware.to_le_bytes());
            }
        }
        put(out, 0, 0x0474_0030);
        put(out, 4, control);
        put(out, 8, record.switch.unwrap_or(0));
        put(out, 12, record.duration.unwrap_or(0));
        if self.request.schema == Schema::Wbe14 {
            put(out, 48, u32::from(record.disabled));
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct Record {
    direction: Direction,
    default: bool,
    width: Width,
    links: Links,
    switch: Option<u32>,
    duration: Option<u32>,
    disabled: u16,
}

fn qualified_timers(bindings: &[Binding], snapshot: &Advertisement) -> Result<Timers, Error> {
    let mut selected = None;
    for route in bindings {
        let switch = snapshot
            .planned
            .map(|planned| {
                // The on-air field is a partial absolute TSF. Both firmware
                // implementations instead add this WMI word * 1024 to local TSF.
                let origin = route.timing.switch_origin.ok_or(Error::Evidence)?;
                let delay = remaining_duration(origin, planned.switch)?;
                if delay > u32::from(u16::MAX) {
                    return Err(Error::Geometry);
                }
                Ok(delay)
            })
            .transpose()?;
        let current = duration_counter(snapshot.expiry, route.timing.current_duration)?;
        let planned = duration_counter(
            snapshot.planned.and_then(|plan| plan.expiry),
            route.timing.planned_duration,
        )?;
        let timers = Timers {
            switch,
            current,
            planned,
        };
        // One command is forwarded to all radios; it cannot encode distinct
        // delays for each local timer. Do not silently skew a shared deadline.
        if selected.is_some_and(|previous| previous != timers) {
            return Err(Error::Evidence);
        }
        selected = Some(timers);
    }
    selected.ok_or(Error::Geometry)
}

fn duration_counter(
    deadline: Option<BssTime>,
    clock: Option<DurationClock>,
) -> Result<Option<u32>, Error> {
    deadline
        .map(|deadline| {
            let clock = clock.ok_or(Error::Evidence)?;
            let duration = remaining_duration(clock.origin, deadline)?;
            // The observed firmware subtracts the beacon interval and tests
            // equality to zero. A fractional/zero countdown could underflow.
            if duration == 0 || !duration.is_multiple_of(u32::from(clock.interval.get())) {
                return Err(Error::Geometry);
            }
            Ok(duration)
        })
        .transpose()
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
    let after = authority.preview_advertisement(request.beacon, request.elements)?;
    encode_snapshot(request, &after, out)
}

// Keep temporary wire records and topology validation out of the caller's
// stack frame, which already retains the full shared advertisement preview.
#[inline(never)]
fn encode_snapshot(
    request: Request<'_>,
    after: &Advertisement,
    out: &mut [u8],
) -> Result<usize, Error> {
    Plan::new(request, after)?.encode(out)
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

/// Original AP timer report resolved by the WMI transport while the
/// original VDEV incarnation is still known.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RoutedReport {
    target: VifTarget,
    report: Report,
    stamp: ControlTicket,
    vdev_revision: u64,
}

impl RoutedReport {
    pub(crate) const fn new(
        target: VifTarget,
        report: Report,
        stamp: ControlTicket,
        vdev_revision: u64,
    ) -> Self {
        Self {
            target,
            report,
            stamp,
            vdev_revision,
        }
    }

    /// Exact AP incarnation at original ingress.
    #[must_use = "route the original event incarnation"]
    pub const fn target(self) -> VifTarget {
        self.target
    }

    /// Validated firmware timer status and raw TSF.
    #[must_use = "consume only the checked timer report"]
    pub const fn report(self) -> Report {
        self.report
    }
}

/// Qualified timer observation.
///
/// Expected-duration expiry has no firmware TSF or transaction serial;
/// the original ingress/timing owner must
/// independently associate it with the exact logical expiry phase.
/// Ordered non-repeating ingress can establish this when phase is unique.
/// Ambiguous or replayed events cannot be assigned a fresh deadline.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Observation {
    /// Switch-time report or switch timer expiry, with original raw token.
    Switch(Report),
    /// Duration-expiry report with externally qualified original deadline.
    Expiry {
        /// Original firmware report, with its zero TSF field.
        report: Report,
        /// Original logical expiry phase, not the arrival time of the event.
        deadline: BssTime,
    },
}

impl Observation {
    /// Decode the original WMI timer event, attaching independently qualified
    /// expiry evidence only to the status that lacks a firmware TSF.
    ///
    /// # Errors
    /// Malformed event, absent expiry attribution, or an attribution on a
    /// switch report. This does not infer a deadline from arrival time.
    pub fn decode(message: Message<'_>, expiry: Option<BssTime>) -> Result<Self, Error> {
        Self::from_report(Report::parse(message)?, expiry)
    }

    const fn from_report(report: Report, expiry: Option<BssTime>) -> Result<Self, Error> {
        match (report.status, expiry) {
            (Status::Expired, Some(deadline)) => Ok(Self::Expiry { report, deadline }),
            (Status::SwitchTime | Status::Switched, None) => Ok(Self::Switch(report)),
            _ => Err(Error::Evidence),
        }
    }
}

// The wire event can identify only an original VIF and raw switch token.
// The full topology/clock proof is validated at reservation; keep its
// authoritative shared revision and the compact immutable ingress keys.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct EventRoute {
    vif: VifTarget,
    ieee: u8,
    hardware: u8,
    switch_token: Option<u32>,
    // Original transport sequence floor and acknowledged VDEV revision.
    // The host stamp never substitutes for the external producer fence.
    ingress: Option<IngressArm>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct IngressArm {
    stamp: ControlTicket,
    vdev_revision: u64,
    bssid: [u8; 6],
    last: u64,
}

// Observed progress on one original route.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum SwitchProgress {
    #[default]
    Waiting,
    Announced,
    Switched,
}

#[derive(Clone, Copy, Debug, Default)]
struct Evidence {
    switch: SwitchProgress,
    current_expired: bool,
    future_expired: bool,
}

// The request is a short-lived view of the AP owner's topology and beacon.
// Keep only the inputs needed to revalidate and publish shared intent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Elements {
    Empty,
    One([Element; 1]),
    Two([Element; 2]),
}

impl Elements {
    const fn new(elements: &[Element]) -> Result<Self, Error> {
        match elements {
            [] => Ok(Self::Empty),
            [one] => Ok(Self::One([*one])),
            [one, two] => Ok(Self::Two([*one, *two])),
            _ => Err(Error::Geometry),
        }
    }

    const fn as_slice(&self) -> &[Element] {
        match self {
            Self::Empty => &[],
            Self::One(one) => one,
            Self::Two(two) => two,
        }
    }
}

#[derive(Debug)]
struct Pending {
    beacon: BssTime,
    elements: Elements,
    disabled: u16,
    route_count: usize,
    before: Revision,
    published: bool,
    // Preserve the original timer schedule, not a second copy of the
    // complete topology and advertised mapping. The current snapshot is
    // replaced on each independently confirmed shared-clock transition.
    original_expiry: Option<BssTime>,
    original_switch: Option<BssTime>,
    original_future_expiry: Option<BssTime>,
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

fn current_expiry_expected(
    expiry: Option<BssTime>,
    switch: Option<BssTime>,
) -> Result<bool, Error> {
    match (expiry, switch) {
        (Some(expiry), Some(switch)) => earlier(switch, expiry).map(|later| !later),
        (Some(_), None) => Ok(true),
        _ => Ok(false),
    }
}

impl Pending {
    fn current_expiry_expected(&self) -> Result<bool, Error> {
        current_expiry_expected(self.original_expiry, self.original_switch)
    }

    fn check(&self, authority: &Authority, current: &Advertisement) -> Result<(), Error> {
        if !self.published {
            return Err(Error::State);
        }
        if authority.advertisement() != *current {
            return Err(Error::Identity);
        }
        Ok(())
    }

    fn all(&self, test: impl Fn(&Evidence) -> bool) -> bool {
        self.evidence[..self.route_count].iter().all(test)
    }
}

/// Exact host-side reservation of a command and its original ingress lifetime.
///
/// The firmware event does not contain this ticket. The original owner must
/// capture it at serialized ingress, before any deferred dispatch. A slot
/// must live for the complete AP incarnation, not be reconstructed while
/// a callback or fence from that incarnation can still arrive.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ticket {
    target: VifTarget,
    before: Revision,
    sequence: NonZeroU64,
}

impl Ticket {
    /// Original command route, including the boot and VIF incarnation.
    #[must_use = "retain the original command route"]
    pub const fn target(self) -> VifTarget {
        self.target
    }
}

/// Encoded reservation; the exact ticket travels with the publication owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Prepared {
    /// Original reservation.
    pub ticket: Ticket,
    /// Number of initialized command bytes.
    pub bytes: usize,
}

#[derive(Debug)]
struct CommandBytes {
    bytes: [u8; MAX_BYTES],
    len: usize,
}

impl Default for CommandBytes {
    fn default() -> Self {
        Self {
            bytes: [0; MAX_BYTES],
            len: 0,
        }
    }
}

/// Exact command/authority validation held across original CE publication.
///
/// The caller must use the actual mapped payload and original route, retain
/// the AP serialization, and call `published` only after the actual command
/// publication. Dropping this guard is not a publication receipt or a fence.
#[derive(Debug)]
#[must_use = "retain through original CE publication or reconcile the reservation"]
pub struct Publication<'a> {
    slot: &'a mut Slot,
    authority: &'a mut Authority,
}

impl Publication<'_> {
    /// Record the actual doorbell publication and install the original intent.
    ///
    /// # Errors
    /// An unexpected shared-authority failure requires abort/fence and
    /// reconciliation; no packet admission follows from this receipt.
    pub fn published(self) -> Result<Revision, Error> {
        let pending = self.slot.pending.as_mut().ok_or(Error::State)?;
        self.slot.transport_reserved = None;
        let result = self
            .authority
            .advertise(pending.beacon, pending.elements.as_slice())
            .map_err(Error::from);
        if result.is_ok() {
            pending.published = true;
        } else {
            self.slot.invalidate();
        }
        result
    }
}

/// Exact staged immutable template for an original armed VIF.
#[derive(Clone, Copy, Debug)]
pub struct BeaconView<'a> {
    /// Original VIF incarnation.
    pub target: VifTarget,
    /// Explicit IEEE link of the original AP lifecycle owner.
    pub ieee: u8,
    /// Template retained by the AP lifecycle owner.
    pub template: wireless_mac80211::ap::BeaconTemplate<'a>,
}

/// A short-lived proof borrowing the entire original immutable staged cohort.
///
/// No qualification is cached in the slot; each publication must retain
/// the actual template borrow and exact armed-route identity.
#[derive(Debug)]
#[must_use = "retain the qualified cohort borrow through actual CE publication"]
pub struct QualifiedBeacons<'a> {
    ticket: Ticket,
    elements: Elements,
    disabled: u16,
    mld: [u8; 6],
    routes: [Option<(u8, ControlTicket)>; MAX_LINKS],
    _views: &'a [BeaconView<'a>],
}

/// A live original transport's ingress floor and committed VDEV identity.
/// Only the acknowledged transport can construct this snapshot.
#[derive(Clone, Copy, Debug)]
pub struct RouteFloor {
    pub(crate) identity: RouteIdentity,
    pub(crate) stamp: ControlTicket,
}

impl QualifiedBeacons<'_> {
    /// Original command route.
    #[must_use = "sample the exact original source transport"]
    pub const fn target(&self) -> VifTarget {
        self.ticket.target
    }
}

/// Evidence held at the real doorbell under one group ingress lock.
///
/// The source is sampled by its CE owner; every other original route must
/// be sampled under that same group serialization, without nested radio
/// locks. This excludes pre-doorbell host ingress, not delayed firmware work.
#[derive(Clone, Copy, Debug)]
pub struct PublicationEvidence<'a, 'b> {
    /// Borrowed qualified staged cohort.
    pub beacons: &'a QualifiedBeacons<'b>,
    /// Complete original partner route floors (no source or duplicates).
    pub partners: &'a [Option<RouteFloor>],
}

/// One serialized AP broadcast mapping transaction.
///
/// The AP owner holds publication gates and the fixed route inventory until
/// independent hardware/beacon/TX qualification. There is no wire serial.
/// Per-route timer events must come from the original ordered, fenced ingress
/// stream; no new transaction may reuse an unretired stream. The timer event
/// does not confirm immediate map programming or disabled-link side effects.
#[derive(Debug, Default)]
pub struct Slot {
    // Fixed-capacity storage avoids borrowing caller-owned topology across
    // asynchronous transport publication and timer ingress.
    routes: [Option<EventRoute>; MAX_LINKS],
    pending: Option<Pending>,
    current: Option<Advertisement>,
    active: Option<Ticket>,
    sequence: u64,
    command: CommandBytes,
    transport_reserved: Option<ControlTicket>,
    mld: Option<[u8; 6]>,
}

impl Slot {
    /// Reserve and encode before command publication, without changing TTLM.
    /// # Errors
    /// Busy slot, exhausted identity space, invalid advertisement, ambiguous
    /// timer order or short output.
    pub fn begin(
        &mut self,
        authority: &Authority,
        request: Request<'_>,
        out: &mut [u8],
    ) -> Result<Prepared, Error> {
        if self.active.is_some() {
            return Err(Error::Busy);
        }
        let sequence = self
            .sequence
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Exhausted)?;
        let ticket = Ticket {
            target: request.target,
            before: authority.revision(),
            sequence,
        };
        let after = authority.preview_advertisement(request.beacon, request.elements)?;
        self.install_reservation(ticket, request, &after, out)
    }

    // Keep owned pending-state construction out of the preview frame on ARM64.
    #[inline(never)]
    fn install_reservation(
        &mut self,
        ticket: Ticket,
        request: Request<'_>,
        after: &Advertisement,
        out: &mut [u8],
    ) -> Result<Prepared, Error> {
        current_expiry_expected(after.expiry, after.planned.map(|planned| planned.switch))?;
        let elements = Elements::new(request.elements)?;
        let size = encode_snapshot(request, after, out)?;
        self.command.bytes[..size].copy_from_slice(&out[..size]);
        self.command.len = size;
        self.routes.fill(None);
        for (destination, source) in self.routes.iter_mut().zip(request.bindings) {
            *destination = Some(EventRoute {
                vif: source.vif,
                ieee: source.ieee,
                hardware: source.hardware,
                switch_token: source.switch_token,
                ingress: None,
            });
        }
        let pending = Pending {
            beacon: request.beacon,
            elements,
            disabled: request.disables.current,
            route_count: request.bindings.len(),
            before: ticket.before,
            published: false,
            original_expiry: after.expiry,
            original_switch: after.planned.map(|planned| planned.switch),
            original_future_expiry: after.planned.and_then(|planned| planned.expiry),
            evidence: [Evidence::default(); MAX_LINKS],
        };
        self.current = Some(*after);
        self.pending = Some(pending);
        self.active = Some(ticket);
        self.sequence = ticket.sequence.get();
        Ok(Prepared {
            ticket,
            bytes: size,
        })
    }

    fn require(&self, ticket: Ticket) -> Result<(), Error> {
        if self.active != Some(ticket) {
            return Err(Error::Identity);
        }
        Ok(())
    }

    pub(crate) fn arm_route(
        &mut self,
        ticket: Ticket,
        identity: RouteIdentity,
        stamp: ControlTicket,
    ) -> Result<(), Error> {
        self.require(ticket)?;
        if self.transport_reserved.is_some()
            || self
                .pending
                .as_ref()
                .is_none_or(|pending| pending.published)
        {
            return Err(Error::Busy);
        }
        if stamp.boot() != identity.vif.radio.boot
            || self.mld.is_some_and(|mld| mld != identity.mld)
            || self
                .routes
                .iter()
                .flatten()
                .any(|route| route.ingress.is_some_and(|arm| arm.bssid == identity.bssid))
        {
            return Err(Error::Identity);
        }
        let route = self
            .routes
            .iter_mut()
            .flatten()
            .find(|route| route.vif == identity.vif)
            .ok_or(Error::Identity)?;
        if route.hardware != identity.hardware || route.ingress.is_some() {
            return Err(Error::Identity);
        }
        route.ingress = Some(IngressArm {
            stamp,
            vdev_revision: identity.vdev_revision,
            bssid: identity.bssid,
            last: stamp.sequence(),
        });
        self.mld = Some(identity.mld);
        Ok(())
    }

    /// Qualify the entire original cohort's staged immutable beacon templates.
    /// The caller must retain the actual AP template owners and serialize
    /// changes through publication. This does not acknowledge firmware or RF.
    /// The returned proof borrows the cohort, so the actual immutable
    /// template owners cannot be replaced while it is in use.
    ///
    /// # Errors
    /// Wrong ticket, unarmed/missing/duplicate member or inconsistent template.
    pub fn qualify_beacons<'a>(
        &self,
        ticket: Ticket,
        views: &'a [BeaconView<'a>],
    ) -> Result<QualifiedBeacons<'a>, Error> {
        self.require(ticket)?;
        let pending = self.pending.as_ref().ok_or(Error::State)?;
        if pending.published || views.len() != pending.route_count {
            return Err(Error::State);
        }
        let mut members = [None; MAX_LINKS];
        for view in views {
            let (index, route) = self
                .routes
                .iter()
                .enumerate()
                .find_map(|(index, route)| {
                    route
                        .as_ref()
                        .filter(|route| route.vif == view.target)
                        .map(|route| (index, route))
                })
                .ok_or(Error::Identity)?;
            let arm = route.ingress.ok_or(Error::Identity)?;
            if members[index].is_some() || route.ieee != view.ieee {
                return Err(Error::Identity);
            }
            members[index] = Some(beacon::Member {
                ieee: route.ieee,
                bssid: arm.bssid,
                template: view.template,
            });
        }
        beacon::verify(
            &members.iter().flatten().copied(),
            pending.elements.as_slice(),
            pending.disabled,
        )?;
        Ok(QualifiedBeacons {
            ticket,
            elements: pending.elements,
            disabled: pending.disabled,
            mld: self.mld.ok_or(Error::Identity)?,
            routes: self.beacon_routes(),
            _views: views,
        })
    }

    fn beacon_routes(&self) -> [Option<(u8, ControlTicket)>; MAX_LINKS] {
        self.routes
            .map(|route| route.and_then(|route| route.ingress.map(|arm| (route.ieee, arm.stamp))))
    }

    fn validate_beacon_proof(&self, proof: &QualifiedBeacons<'_>) -> Result<(), Error> {
        let pending = self.pending.as_ref().ok_or(Error::State)?;
        if self.active != Some(proof.ticket)
            || self.mld != Some(proof.mld)
            || self.beacon_routes() != proof.routes
            || pending.elements != proof.elements
            || pending.disabled != proof.disabled
        {
            return Err(Error::Evidence);
        }
        Ok(())
    }

    pub(crate) fn validate_transport_reservation(
        &self,
        ticket: Ticket,
        payload: &[u8],
        source: RouteIdentity,
        proof: &QualifiedBeacons<'_>,
    ) -> Result<(), Error> {
        self.require(ticket)?;
        if self.transport_reserved.is_some() {
            return Err(Error::Busy);
        }
        let pending = self.pending.as_ref().ok_or(Error::State)?;
        if pending.published {
            return Err(Error::State);
        }
        if self.routes.iter().flatten().any(|route| {
            route.ingress.is_none_or(|arm| {
                route.vif == ticket.target
                    && (arm.vdev_revision != source.vdev_revision
                        || arm.bssid != source.bssid
                        || route.hardware != source.hardware
                        || self.mld != Some(source.mld)
                        || source.vif != ticket.target)
            })
        }) {
            return Err(Error::Identity);
        }
        if payload != &self.command.bytes[..self.command.len] {
            return Err(Error::Wire);
        }
        self.validate_beacon_proof(proof)
    }

    pub(crate) fn transport_payload(&self, ticket: ControlTicket) -> Result<&[u8], Error> {
        if !self.owns_transport(ticket) {
            return Err(Error::Identity);
        }
        let pending = self.pending.as_ref().ok_or(Error::State)?;
        if pending.published {
            return Err(Error::State);
        }
        Ok(&self.command.bytes[..self.command.len])
    }

    pub(crate) const fn reserve_transport(&mut self, ticket: ControlTicket) {
        self.transport_reserved = Some(ticket);
    }

    pub(crate) fn owns_transport(&self, ticket: ControlTicket) -> bool {
        self.transport_reserved == Some(ticket) && self.active.is_some()
    }

    pub(crate) const fn cancel_transport(&mut self) {
        self.transport_reserved = None;
    }

    /// Validate the exact mapped command and original route before CE
    /// publication. The exclusive guard holds the same AP authority and
    /// transaction until the actual publication transition.
    ///
    /// # Errors
    /// Foreign reservation or route, changed/truncated payload, already
    /// published state or stale shared intent. A stale shared intent
    /// invalidates the reservation and retains its ingress fence requirement.
    pub fn publication<'a>(
        &'a mut self,
        ticket: Ticket,
        authority: &'a mut Authority,
        target: VifTarget,
        payload: &[u8],
    ) -> Result<Publication<'a>, Error> {
        self.require(ticket)?;
        if target != ticket.target {
            return Err(Error::Identity);
        }
        if self.transport_reserved.is_some()
            || self
                .routes
                .iter()
                .flatten()
                .any(|route| route.ingress.is_some())
        {
            return Err(Error::Busy);
        }
        if payload != &self.command.bytes[..self.command.len] {
            return Err(Error::Wire);
        }
        self.publication_inner(authority)
    }

    pub(crate) fn publication_transport<'a>(
        &'a mut self,
        ticket: ControlTicket,
        authority: &'a mut Authority,
        source: RouteFloor,
        evidence: PublicationEvidence<'_, '_>,
    ) -> Result<Publication<'a>, Error> {
        self.transport_payload(ticket)?;
        self.validate_beacon_proof(evidence.beacons)?;
        self.apply_floors(source, evidence.partners)?;
        self.publication_inner(authority)
    }

    fn floor_index(&self, floor: RouteFloor) -> Result<usize, Error> {
        let identity = floor.identity;
        let (index, route) = self
            .routes
            .iter()
            .enumerate()
            .find_map(|(index, route)| {
                route
                    .as_ref()
                    .filter(|route| route.vif == identity.vif)
                    .map(|route| (index, route))
            })
            .ok_or(Error::Identity)?;
        let arm = route.ingress.ok_or(Error::Identity)?;
        if self.mld != Some(identity.mld)
            || route.hardware != identity.hardware
            || arm.bssid != identity.bssid
            || arm.vdev_revision != identity.vdev_revision
            || floor.stamp.boot() != arm.stamp.boot()
            || floor.stamp.sequence() < arm.last
        {
            return Err(Error::Identity);
        }
        Ok(index)
    }

    fn apply_floors(
        &mut self,
        source: RouteFloor,
        partners: &[Option<RouteFloor>],
    ) -> Result<(), Error> {
        let ticket = self.active.ok_or(Error::Identity)?;
        let count = self.pending.as_ref().ok_or(Error::State)?.route_count;
        if source.identity.vif != ticket.target || partners.len() != count.saturating_sub(1) {
            return Err(Error::Identity);
        }
        let mut floors = [None; MAX_LINKS];
        for floor in core::iter::once(Some(source)).chain(partners.iter().copied()) {
            let floor = floor.ok_or(Error::Identity)?;
            let index = self.floor_index(floor)?;
            if floors[index].replace(floor.stamp.sequence()).is_some() {
                return Err(Error::Identity);
            }
        }
        // Validate the entire cohort before advancing any floor. The native
        // group lock excludes new original ingress until the source doorbell.
        for (route, floor) in self.routes.iter_mut().zip(floors) {
            if let Some(arm) = route.as_mut().and_then(|route| route.ingress.as_mut()) {
                arm.last = floor.ok_or(Error::Identity)?;
            }
        }
        Ok(())
    }

    fn publication_inner<'a>(
        &'a mut self,
        authority: &'a mut Authority,
    ) -> Result<Publication<'a>, Error> {
        let pending = self.pending.as_ref().ok_or(Error::State)?;
        let current = self.current.as_ref().ok_or(Error::State)?;
        if pending.published {
            return Err(Error::State);
        }
        let result = (|| {
            if authority.revision() != pending.before
                || authority.preview_advertisement(pending.beacon, pending.elements.as_slice())?
                    != *current
            {
                return Err(Error::Identity);
            }
            Ok(())
        })();
        if let Err(error) = result {
            self.invalidate();
            return Err(error);
        }
        Ok(Publication {
            slot: self,
            authority,
        })
    }

    /// Consume a WMI-transport-qualified report at original ordered ingress.
    /// The AP owner must capture the active ticket before any deferred work,
    /// and independently attribute zero-TSF expiry to its original deadline.
    /// Each original transport is armed before command publication, and
    /// each stamped ingress observation can be consumed only once.
    ///
    /// # Errors
    /// Stale ticket, wrong VIF, absent or invalid timing evidence.
    pub fn observe_routed(
        &mut self,
        ticket: Ticket,
        authority: &Authority,
        report: RoutedReport,
        expiry: Option<BssTime>,
    ) -> Result<(), Error> {
        self.require(ticket)?;
        let route = self
            .routes
            .iter_mut()
            .flatten()
            .find(|route| route.vif == report.target)
            .ok_or(Error::Identity)?;
        let arm = route.ingress.as_mut().ok_or(Error::Identity)?;
        if report.stamp.boot() != arm.stamp.boot()
            || report.vdev_revision != arm.vdev_revision
            || report.stamp.sequence() <= arm.last
        {
            return Err(Error::Identity);
        }
        // Consume original ingress order even if phase/deadline validation
        // rejects the report. Deferred work cannot retag a rejected event.
        arm.last = report.stamp.sequence();
        self.observe_inner(
            ticket,
            authority,
            report.target,
            Observation::from_report(report.report, expiry)?,
        )
    }

    /// Consume an original-route timer event. Events do not advance shared time.
    ///
    /// Pass the exact VIF incarnation resolved at original serialized ingress,
    /// not a reconstructed topology binding or a deferred numeric VDEV lookup.
    /// The switch token comes from the immutable reservation, never the caller's
    /// current view of the topology.
    /// # Errors
    /// Stale route/revision, wrong token, unexpected phase or duplicate event.
    pub fn observe(
        &mut self,
        ticket: Ticket,
        authority: &Authority,
        ingress: VifTarget,
        observation: Observation,
    ) -> Result<(), Error> {
        if self
            .routes
            .iter()
            .flatten()
            .any(|route| route.ingress.is_some())
        {
            return Err(Error::State);
        }
        self.observe_inner(ticket, authority, ingress, observation)
    }

    fn observe_inner(
        &mut self,
        ticket: Ticket,
        authority: &Authority,
        ingress: VifTarget,
        observation: Observation,
    ) -> Result<(), Error> {
        self.require(ticket)?;
        let (report, deadline) = match observation {
            Observation::Switch(report) if report.status != Status::Expired => (report, None),
            Observation::Expiry { report, deadline } if report.status == Status::Expired => {
                (report, Some(deadline))
            }
            _ => return Err(Error::Evidence),
        };
        let pending = self.pending.as_mut().ok_or(Error::State)?;
        pending.check(authority, self.current.as_ref().ok_or(Error::State)?)?;
        let (index, route) = self
            .routes
            .iter()
            .enumerate()
            .find_map(|(index, route)| {
                route
                    .filter(|route| route.vif == ingress)
                    .map(|route| (index, route))
            })
            .ok_or(Error::Identity)?;
        if u32::from(report.vdev) != ingress.vdev {
            return Err(Error::Identity);
        }
        let old_expected = pending.current_expiry_expected()?;
        let future = pending.original_switch;
        let e = &mut pending.evidence[index];
        match report.status {
            Status::SwitchTime | Status::Switched => {
                if future.is_none() || route.switch_token != Some(report.switch_tsf) {
                    return Err(Error::Evidence);
                }
                if report.status == Status::SwitchTime && e.switch == SwitchProgress::Waiting {
                    e.switch = SwitchProgress::Announced;
                } else if report.status == Status::Switched
                    && e.switch == SwitchProgress::Announced
                    && (!old_expected || e.current_expired)
                {
                    e.switch = SwitchProgress::Switched;
                } else {
                    return Err(Error::State);
                }
            }
            Status::Expired => {
                if report.switch_tsf != 0 {
                    return Err(Error::Wire);
                }
                if e.switch != SwitchProgress::Switched
                    && old_expected
                    && !e.current_expired
                    && pending.original_expiry == deadline
                {
                    e.current_expired = true;
                } else if e.switch == SwitchProgress::Switched
                    && future.is_some()
                    && pending.original_future_expiry == deadline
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
        ticket: Ticket,
        authority: &mut Authority,
        times: &[TimeWindow],
    ) -> Result<Revision, Error> {
        self.require(ticket)?;
        let pending = self.pending.as_mut().ok_or(Error::State)?;
        let current = self.current.as_mut().ok_or(Error::State)?;
        pending.check(authority, current)?;
        let before = *current;
        let after = authority.preview_advance(before.revision, times)?;
        if let Some(future) = before.planned {
            if after.planned.is_none() {
                if !pending.all(|e| e.switch == SwitchProgress::Switched)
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
            let old = pending.original_switch.is_none();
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
        *current = after;
        Ok(revision)
    }

    /// Whether all shared timer work has completed. For an untimed command
    /// this is true immediately after publication; it is NOT firmware
    /// acceptance or an indication that packet publication may resume.
    #[must_use = "timer completion is not hardware acknowledgement"]
    pub fn timers_complete(&self, ticket: Ticket, authority: &Authority) -> bool {
        if self.require(ticket).is_err() {
            return false;
        }
        self.pending
            .as_ref()
            .zip(self.current.as_ref())
            .is_some_and(|(p, current)| {
                p.check(authority, current).is_ok()
                    && current.expiry.is_none()
                    && current.planned.is_none()
            })
    }

    /// Abandon a possibly published command, retaining the ingress fence
    /// requirement. The caller must reconcile actual hardware/logical state.
    ///
    /// # Errors
    /// The ticket does not identify the active reservation.
    pub fn abandon(&mut self, ticket: Ticket) -> Result<(), Error> {
        self.require(ticket)?;
        self.invalidate();
        Ok(())
    }

    const fn invalidate(&mut self) {
        self.current = None;
        self.pending = None;
        self.command.len = 0;
        // The exact active ticket survives until retirement.
    }

    /// Retire the original transaction after every participating physical boot
    /// is fenced and its packet, descriptor and command owners have drained.
    /// This is terminal for the old AP incarnation, not a logical rollback;
    /// the upper owner must discard its old authority before restarting it.
    ///
    /// # Errors
    /// Wrong ticket or a proof missing any original participating boot.
    pub fn retire_after_reset(
        &mut self,
        ticket: Ticket,
        proof: &DevicesDrained<'_>,
    ) -> Result<(), Error> {
        self.require(ticket)?;
        if self
            .routes
            .iter()
            .flatten()
            .any(|route| !proof.quiesced().contains(route.vif.radio.boot))
        {
            return Err(Error::Identity);
        }
        self.transport_reserved = None;
        self.ingress_fenced(ticket)
    }

    /// Allow another transaction only after the actual command/event route
    /// is fenced, or the owner proves the command was never published.
    /// This is not a hardware fence or a logical rollback. A delayed
    /// receipt for a previous reservation cannot retire the new one.
    ///
    /// # Errors
    /// The ticket does not identify the active reservation.
    pub fn ingress_fenced(&mut self, ticket: Ticket) -> Result<(), Error> {
        self.require(ticket)?;
        if self.transport_reserved.is_some() {
            return Err(Error::Busy);
        }
        self.routes.fill(None);
        self.mld = None;
        self.invalidate();
        self.active = None;
        Ok(())
    }
}
