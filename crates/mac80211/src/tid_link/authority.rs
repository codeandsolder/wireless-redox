// SPDX-License-Identifier: GPL-2.0-only
//! Association-scoped logical permission. Drivers still own residency,
//! programming acknowledgments, DMA fences, BA and packet numbers.

mod rules;

use super::{Direction, Element, LINK_MASK, TIDS};
use crate::{
    clock_correlation::CrossTime,
    link_reconfiguration,
    telemetry::{Clock, Stamp},
};
use core::num::NonZeroU64;
use rules::Rules;

/// One setup link incarnation with its own BSS TSF clock.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Link {
    /// Non-reused link incarnation.
    pub incarnation: NonZeroU64,
    /// BSS TSF clock, in microseconds.
    pub clock: Clock,
}

/// A qualified time in the original BSS clock domain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BssTime {
    /// Setup link identifier.
    pub id: u8,
    /// Exact link incarnation.
    pub incarnation: NonZeroU64,
    /// Observed BSS TSF, not host time.
    pub stamp: Stamp,
}

/// A qualified correlation interval in one BSS TSF domain.
///
/// The earliest possible TSF must be used for activation, and the latest
/// possible TSF for checking whether old permissions may still be used.
/// Construct from a fresh clock correlation at the publication boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TimeWindow {
    earliest: BssTime,
    latest: u64,
}

impl TimeWindow {
    /// An exact observed time, without correlation uncertainty.
    #[must_use = "use the qualified time interval"]
    pub const fn exact(time: BssTime) -> Self {
        Self {
            earliest: time,
            latest: time.stamp.ticks,
        }
    }

    /// Convert a fresh interval from the shared clock-correlation owner.
    /// The caller qualifies the correlation's original BSS TSF source
    /// (including radio/link lifetime). Both rounded bounds are retained.
    ///
    /// # Errors
    /// Foreign clock or ambiguous interval.
    pub fn correlated(id: u8, link: Link, time: CrossTime) -> Result<Self, Error> {
        if time.anchor().clock != link.clock || link.clock.hz.get() != 1_000_000 {
            return Err(Error::Time);
        }
        let [earliest, latest] = time.tick_bounds().map_err(|_| Error::Time)?;
        Self::new(
            BssTime {
                id,
                incarnation: link.incarnation,
                stamp: earliest,
            },
            BssTime {
                id,
                incarnation: link.incarnation,
                stamp: latest,
            },
        )
    }

    /// A closed forward interval with an unambiguous wrap-safe extent.
    ///
    /// # Errors
    /// Different clocks/link incarnations, or an ambiguous interval.
    pub fn new(earliest: BssTime, latest: BssTime) -> Result<Self, Error> {
        if earliest.id != latest.id
            || earliest.incarnation != latest.incarnation
            || earliest.stamp.clock != latest.stamp.clock
            || latest.stamp.ticks.wrapping_sub(earliest.stamp.ticks) >= 1 << 63
        {
            return Err(Error::Time);
        }
        Ok(Self {
            earliest,
            latest: latest.stamp.ticks,
        })
    }
}

/// A complete directional map.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Links {
    down: [u16; TIDS],
    up: [u16; TIDS],
}

impl Links {
    /// The links for this TID and direction. Both means intersection.
    #[must_use = "use the qualified mapping result"]
    pub fn mask(self, direction: Direction, tid: u8) -> Option<u16> {
        let tid = usize::from(tid);
        let down = *self.down.get(tid)?;
        let up = *self.up.get(tid)?;
        Some(match direction {
            Direction::Downlink => down,
            Direction::Uplink => up,
            Direction::Both => down & up,
        })
    }

    fn intersect(self, other: Self) -> Self {
        Self {
            down: core::array::from_fn(|tid| self.down[tid] & other.down[tid]),
            up: core::array::from_fn(|tid| self.up[tid] & other.up[tid]),
        }
    }

    fn covers(self) -> bool {
        self.down.into_iter().chain(self.up).all(|map| map != 0)
    }
}

/// Logical mapping failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Invalid setup or unrecognized incarnation.
    Identity,
    /// Unqualified, ambiguous, or stale TSF sample.
    Time,
    /// A TID has no mapped setup link, or an explicit link is invalid.
    Coverage,
    /// Overlapping directions, incompatible timing, or malformed group.
    Elements,
    /// Mapping must be advanced before publication.
    Due,
    /// A transaction already owns negotiation.
    Busy,
    /// Superseded transaction or publication permit.
    Stale,
    /// Revision space exhausted; replace association after fencing.
    Exhausted,
    /// Requested traffic is not permitted.
    Denied,
}

/// Exact mapping revision; never identifies a packet or its completion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Revision {
    association: NonZeroU64,
    serial: u64,
}

impl Revision {
    /// Exact peer association incarnation of this mapping.
    #[must_use = "verify the original association before consuming mapping advice"]
    pub const fn association(self) -> NonZeroU64 {
        self.association
    }
}

/// Directional eligibility at one qualified mapping revision, independent of
/// actual RF, key, BA, ordering and publication authorization.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Eligibility {
    revision: Revision,
    direction: Direction,
    tid: u8,
    live: u16,
    resident: u16,
    incarnations: [Option<NonZeroU64>; 15],
}

impl Eligibility {
    /// Original mapping revision.
    #[must_use = "retain exact mapping identity in selection advice"]
    pub const fn revision(&self) -> Revision {
        self.revision
    }

    /// Original direction relative to AP MLD.
    #[must_use = "do not substitute the opposite direction"]
    pub const fn direction(&self) -> Direction {
        self.direction
    }

    /// Original TID.
    #[must_use = "verify the actual classified traffic domain"]
    pub const fn tid(&self) -> u8 {
        self.tid
    }

    /// Logical permission including qualified dormant live links. This is
    /// only a prospective activation candidate, not present TX permission.
    #[must_use = "intersect with independently qualified activation admission"]
    pub const fn live(&self) -> u16 {
        self.live
    }

    /// Logical permission with the current disabled/residency mask applied.
    #[must_use = "intersect with actual local publication gates"]
    pub const fn resident(&self) -> u16 {
        self.resident
    }

    /// Exact retained incarnation at the given on-air link number.
    #[must_use = "reject reuse of an old link identity"]
    pub fn incarnation(&self, number: u8) -> Option<NonZeroU64> {
        self.incarnations
            .get(usize::from(number))
            .copied()
            .flatten()
    }
}

/// Original negotiation identity including its on-air dialog token.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Negotiation {
    revision: Revision,
    dialog: u8,
}

/// Peer outcome; unknown retains restrictive intersection until resolved.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// Peer accepted the proposed map.
    Accepted,
    /// Definitive rejection or confirmed cancellation.
    Rejected,
    /// Timeout or otherwise uncertain result.
    Unknown,
}

/// A checked permission for one direction/TID/link at a mapping revision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Permit {
    revision: Revision,
    link: u8,
    incarnation: NonZeroU64,
    direction: Direction,
    tid: u8,
}

/// Scheduled work, in the original BSS TSF domain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Deadline {
    /// Qualified time of logical activation or expiry.
    pub at: BssTime,
    /// Revision to pass to advance; stale callbacks cannot change state.
    pub revision: Revision,
}

/// A complete scheduled advertisement in its original clock domain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PlannedAdvertisement {
    /// Resolved advertised permissions, without peer negotiation or residency.
    pub links: Links,
    /// Original absolute switch deadline.
    pub switch: BssTime,
    /// Original absolute expiry, if specified.
    pub expiry: Option<BssTime>,
}

/// Read-only snapshot for firmware projection and transaction validation.
///
/// This is protocol intent, not a TX permit or hardware acknowledgement.
/// Peer-specific negotiation restrictions are deliberately not included.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Advertisement {
    /// Exact mapping and topology revision.
    pub revision: Revision,
    /// Retained setup link incarnations and clock identities.
    pub setup: [Option<Link>; 15],
    /// Links not closed by the topology owner.
    pub live: u16,
    /// Resolved current advertised mapping.
    pub current: Links,
    /// Expiry of the current mapping.
    pub expiry: Option<BssTime>,
    /// Scheduled replacement, if any.
    pub planned: Option<PlannedAdvertisement>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Future {
    map: Rules,
    switch: BssTime,
    expiry: Option<BssTime>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Pending {
    id: Negotiation,
    map: Rules,
}

#[derive(Clone, Copy, Debug, Default)]
struct Group {
    directions: u8,
    map: Option<Rules>,
    duration: Option<u32>,
    switch: Option<u16>,
}

impl Group {
    fn push(
        &mut self,
        element: Element,
        setup: u16,
        base: Rules,
        advertised: bool,
    ) -> Result<(), Error> {
        let directions = u8::from(element.direction().downlink())
            | (u8::from(element.direction().uplink()) << 1);
        if self.directions & directions != 0
            || (self.directions != 0
                && (self.duration != element.duration() || self.switch != element.switch()))
        {
            return Err(Error::Elements);
        }
        self.directions |= directions;
        self.duration = element.duration();
        self.switch = element.switch();
        let map = self.map.get_or_insert(base);
        map.apply(element, setup, advertised)
    }

    fn complete(self, setup: u16) -> Result<Option<Rules>, Error> {
        if self.map.is_some_and(|map| !map.resolve(setup).covers()) {
            return Err(Error::Coverage);
        }
        Ok(self.map)
    }
}

/// Exact absolute switch time in the beacon's BSS TSF domain.
///
/// The partial TSF field wraps every 65536 TU. Delays in the last 255 TU
/// of that cycle are treated as stale, matching Linux's ambiguity guard.
/// A zero field is a real time, not an absence sentinel.
///
/// # Errors
/// A stale or ambiguous partial time, or a non-TSF clock.
pub fn switch_time(beacon: BssTime, partial: u16) -> Result<BssTime, Error> {
    if beacon.stamp.clock.hz.get() != 1_000_000 {
        return Err(Error::Time);
    }
    let base = beacon.stamp.ticks & !1023;
    let low = (base >> 10).to_le_bytes();
    let delta = partial.wrapping_sub(u16::from_le_bytes([low[0], low[1]]));
    if delta > 0xff00 {
        return Err(Error::Time);
    }
    Ok(offset(beacon, base.wrapping_add(u64::from(delta) * 1024)))
}

const fn offset(mut source: BssTime, ticks: u64) -> BssTime {
    source.stamp.ticks = ticks;
    source
}

const fn expiry(source: BssTime, duration: u32) -> BssTime {
    offset(
        source,
        source.stamp.ticks.wrapping_add(duration as u64 * 1024),
    )
}

fn reached(now: BssTime, deadline: BssTime) -> Result<bool, Error> {
    if now.id != deadline.id
        || now.incarnation != deadline.incarnation
        || now.stamp.clock != deadline.stamp.clock
    {
        return Err(Error::Time);
    }
    let delta = now.stamp.ticks.wrapping_sub(deadline.stamp.ticks);
    if delta == 1 << 63 {
        return Err(Error::Time);
    }
    Ok(delta < 1 << 63)
}

// A retired clock is retained only while an original timed mapping
// references it. No hardware/link resources are kept alive by this value.
const RETIRED_CLOCKS: usize = 2;

#[derive(Clone, Copy)]
enum TimeSlot {
    Live(usize),
    Retired(usize),
}

impl TimeSlot {
    const fn bit(self) -> u32 {
        match self {
            Self::Live(id) => 1 << id,
            Self::Retired(id) => 1 << (15 + id),
        }
    }
}

fn same_clock(a: BssTime, b: BssTime) -> bool {
    a.id == b.id && a.incarnation == b.incarnation && a.stamp.clock == b.stamp.clock
}

/// Association-scoped mapping authority, serialized by the MAC owner.
///
/// Setup membership changes only through an exact serialized transition.
/// Explicit maps retain permission only for surviving link incarnations.
/// This state does not establish hardware residency or retire packet owners.
#[derive(Debug)]
pub struct Authority {
    association: NonZeroU64,
    serial: u64,
    links: [Option<Link>; 15],
    setup: u16,
    disabled: u16,
    closed: u16,
    observed: [Option<u64>; 15],
    retired: [Option<BssTime>; RETIRED_CLOCKS],
    advertised: Rules,
    expires: Option<BssTime>,
    future: Option<Future>,
    negotiated: Option<Rules>,
    pending: Option<Pending>,
}

impl Authority {
    /// Start with default mapping for an exact, nonempty setup.
    ///
    /// # Errors
    /// Empty setup, reused link identity or non-TSF clock.
    pub fn new(association: NonZeroU64, links: &[Option<Link>; 15]) -> Result<Self, Error> {
        let setup = Self::setup_mask(links)?;
        if setup == 0 {
            return Err(Error::Identity);
        }
        Ok(Self {
            association,
            serial: 0,
            links: *links,
            setup,
            disabled: 0,
            closed: 0,
            observed: [None; 15],
            retired: [None; RETIRED_CLOCKS],
            advertised: Rules::DEFAULT,
            expires: None,
            future: None,
            negotiated: None,
            pending: None,
        })
    }

    fn setup_mask(links: &[Option<Link>; 15]) -> Result<u16, Error> {
        let mut setup = 0;
        for (id, link) in links.iter().enumerate() {
            if let Some(link) = link {
                if link.clock.hz.get() != 1_000_000
                    || links[..id]
                        .iter()
                        .flatten()
                        .any(|old| old.incarnation == link.incarnation)
                {
                    return Err(Error::Identity);
                }
                setup |= 1 << id;
            }
        }
        Ok(setup)
    }

    /// Reconcile the actual link-reconfiguration authority, using its peer
    /// setup membership rather than inferring membership from residency.
    ///
    /// The TTLM association identity must be the same non-reused peer
    /// incarnation as the reconfiguration authority. Supply the original
    /// BSS TSF clock identities for exactly the negotiated setup links;
    /// a clock identity does not assert that a current sample is available.
    /// Call under the same serialization after each lifecycle transition,
    /// before admitting any new packet. Newly accepted links remain
    /// disabled until independent residency and RF/key gates qualify them.
    ///
    /// # Errors
    /// Foreign association, incorrect setup clocks, stale revision, or
    /// inconsistent topology. No state change on rejection.
    pub fn reconfigure(
        &mut self,
        revision: Revision,
        reconfiguration: &link_reconfiguration::Authority,
        clocks: &[Option<Clock>; 15],
    ) -> Result<Revision, Error> {
        if reconfiguration.mld().peer != self.association {
            return Err(Error::Identity);
        }
        let setup = reconfiguration.setup_mask();
        let mut links = [None; 15];
        for (index, clock) in clocks.iter().enumerate() {
            if (setup & (1 << index) != 0) != clock.is_some() {
                return Err(Error::Identity);
            }
            if let Some(clock) = clock {
                let number = u8::try_from(index).map_err(|_| Error::Identity)?;
                let id = reconfiguration.id(number).ok_or(Error::Identity)?;
                links[index] = Some(Link {
                    incarnation: id.lifetime,
                    clock: *clock,
                });
            }
        }
        self.topology(revision, &links, reconfiguration.live_mask())
    }

    /// Reconcile definitive peer/setup membership and the independent live
    /// gate from the reconfiguration owner under the original MAC lock.
    ///
    /// Closing a link before peer confirmation changes only `live`, not
    /// setup membership. Reserved additions are not setup; accepted links
    /// are setup but remain locally disabled until independently qualified.
    /// Removed or replaced incarnations lose all explicit mapping permissions;
    /// defaults follow the actual new setup. No BA, key or packet ownership
    /// is changed. Old publication and timer revisions become stale.
    ///
    /// # Errors
    /// Stale revision, invalid identities, live mask outside setup, or
    /// exhausted revision. Leaves all state unchanged on rejection.
    pub fn topology(
        &mut self,
        revision: Revision,
        links: &[Option<Link>; 15],
        live: u16,
    ) -> Result<Revision, Error> {
        if revision != self.revision() {
            return Err(Error::Stale);
        }
        let setup = Self::setup_mask(links)?;
        if live & !setup != 0 || (self.setup == 0 && setup != 0) {
            return Err(Error::Identity);
        }
        let mut retained = 0u16;
        for (id, (old, new)) in self.links.iter().zip(links).enumerate() {
            if let Some(new) = new {
                if self.links.iter().enumerate().any(|(other, link)| {
                    other != id && link.is_some_and(|link| link.incarnation == new.incarnation)
                }) {
                    return Err(Error::Identity);
                }
                if old.as_ref() == Some(new) {
                    retained |= 1 << id;
                }
            }
        }
        let closed = setup & !live;
        if self.links == *links && self.closed == closed {
            return Ok(self.revision());
        }
        let retired = self.retired_clocks(retained)?;
        self.bump()?;
        self.retired = retired;
        self.advertised.retain(retained);
        if let Some(future) = &mut self.future {
            future.map.retain(retained);
        }
        if let Some(negotiated) = &mut self.negotiated {
            negotiated.retain(retained);
        }
        if let Some(pending) = &mut self.pending {
            pending.map.retain(retained);
        }
        self.disabled = (self.disabled & retained) | (setup & !retained);
        self.closed = closed;
        for (id, observed) in self.observed.iter_mut().enumerate() {
            if retained & (1 << id) == 0 {
                *observed = None;
            }
        }
        self.links = *links;
        self.setup = setup;
        Ok(self.revision())
    }

    /// Current exact revision.
    #[must_use = "use the qualified mapping result"]
    pub const fn revision(&self) -> Revision {
        Revision {
            association: self.association,
            serial: self.serial,
        }
    }

    /// Inspect protocol intent without applying peer negotiation or residency.
    #[must_use = "use the qualified advertisement snapshot"]
    pub fn advertisement(&self) -> Advertisement {
        Advertisement {
            revision: self.revision(),
            setup: self.links,
            live: self.setup & !self.closed,
            current: self.advertised.resolve(self.setup),
            expiry: self.expires,
            planned: self.future.map(|future| PlannedAdvertisement {
                links: future.map.resolve(self.setup),
                switch: future.switch,
                expiry: future.expiry,
            }),
        }
    }

    /// Validate and resolve a prospective advertisement without changing the owner.
    /// This uses the same sparse-map, time and topology rules as publication.
    /// # Errors
    /// The same errors as [`Self::advertise`].
    pub fn preview_advertisement(
        &self,
        beacon: BssTime,
        elements: &[Element],
    ) -> Result<Advertisement, Error> {
        let mut next = self.candidate();
        next.advertise(beacon, elements)?;
        Ok(next.advertisement())
    }

    /// Preview the actual shared transition using qualified clock intervals.
    /// Drivers can require hardware evidence for every transition before committing.
    /// # Errors
    /// The same errors as [`Self::advance`].
    pub fn preview_advance(
        &self,
        revision: Revision,
        times: &[TimeWindow],
    ) -> Result<Advertisement, Error> {
        let mut next = self.candidate();
        next.advance(revision, times)?;
        Ok(next.advertisement())
    }

    const fn candidate(&self) -> Self {
        Self {
            association: self.association,
            serial: self.serial,
            links: self.links,
            setup: self.setup,
            disabled: self.disabled,
            closed: self.closed,
            observed: self.observed,
            retired: self.retired,
            advertised: self.advertised,
            expires: self.expires,
            future: self.future,
            negotiated: self.negotiated,
            pending: self.pending,
        }
    }

    fn time_slot(&self, time: BssTime) -> Result<TimeSlot, Error> {
        if self
            .link(time.id, time.incarnation)
            .is_ok_and(|link| link.clock == time.stamp.clock)
        {
            return Ok(TimeSlot::Live(usize::from(time.id)));
        }
        self.retired
            .iter()
            .position(|old| old.is_some_and(|old| same_clock(old, time)))
            .map(TimeSlot::Retired)
            .ok_or(Error::Time)
    }

    fn watermark(&self, slot: TimeSlot) -> Option<u64> {
        match slot {
            TimeSlot::Live(id) => self.observed[id],
            TimeSlot::Retired(id) => self.retired[id].map(|old| old.stamp.ticks),
        }
    }

    fn check_sample(&self, time: BssTime) -> Result<TimeSlot, Error> {
        let slot = self.time_slot(time)?;
        if self
            .watermark(slot)
            .is_some_and(|last| time.stamp.ticks.wrapping_sub(last) >= 1 << 63)
        {
            return Err(Error::Time);
        }
        Ok(slot)
    }

    fn observe_times(&mut self, times: &[TimeWindow]) -> Result<(), Error> {
        let mut seen = 0u32;
        for window in times {
            let slot = self.check_sample(window.earliest)?;
            if seen & slot.bit() != 0 {
                return Err(Error::Time);
            }
            seen |= slot.bit();
        }
        for window in times {
            let time = window.earliest;
            match self.time_slot(time)? {
                TimeSlot::Live(id) => self.observed[id] = Some(time.stamp.ticks),
                TimeSlot::Retired(id) => self.retired[id] = Some(time),
            }
        }
        Ok(())
    }

    // Only the current expiry and planned switch (with its optional expiry
    // in the same clock) can retain a retired domain, so at most two.
    fn retired_clocks(&self, retained: u16) -> Result<[Option<BssTime>; RETIRED_CLOCKS], Error> {
        let mut retired = [None; RETIRED_CLOCKS];
        for deadline in self.deadlines().into_iter().flatten() {
            let at = deadline.at;
            let slot = self.time_slot(at)?;
            if matches!(slot, TimeSlot::Live(id) if retained & (1 << id) != 0) {
                continue;
            }
            if retired.iter().flatten().any(|old| same_clock(*old, at)) {
                continue;
            }
            // Every deadline was created from an authenticated observation.
            let last = self.watermark(slot).ok_or(Error::Time)?;
            let empty = retired
                .iter_mut()
                .find(|old| old.is_none())
                .ok_or(Error::Time)?;
            *empty = Some(offset(at, last));
        }
        Ok(retired)
    }

    fn prune_retired(&mut self) -> Result<(), Error> {
        self.retired = self.retired_clocks(self.setup)?;
        Ok(())
    }

    fn bump(&mut self) -> Result<(), Error> {
        self.serial = self.serial.checked_add(1).ok_or(Error::Exhausted)?;
        Ok(())
    }

    fn link(&self, id: u8, incarnation: NonZeroU64) -> Result<Link, Error> {
        let link = self
            .links
            .get(usize::from(id))
            .copied()
            .flatten()
            .ok_or(Error::Identity)?;
        if link.incarnation != incarnation {
            return Err(Error::Identity);
        }
        Ok(link)
    }

    fn check_time(&self, time: BssTime) -> Result<(), Error> {
        let link = self.link(time.id, time.incarnation)?;
        if time.stamp.clock != link.clock
            || self.observed[usize::from(time.id)]
                .is_some_and(|last| time.stamp.ticks.wrapping_sub(last) >= 1 << 63)
        {
            return Err(Error::Time);
        }
        Ok(())
    }

    fn sample(
        &self,
        deadline: BssTime,
        times: &[TimeWindow],
        latest: bool,
    ) -> Result<Option<bool>, Error> {
        let slot = self.time_slot(deadline)?;
        let Some(window) = times
            .iter()
            .find(|window| same_clock(window.earliest, deadline))
        else {
            return match slot {
                TimeSlot::Live(id) if (self.closed | self.disabled) & (1 << id) == 0 => {
                    Err(Error::Time)
                }
                TimeSlot::Live(_) | TimeSlot::Retired(_) => Ok(None),
            };
        };
        self.check_sample(window.earliest)?;
        let time = if latest {
            offset(window.earliest, window.latest)
        } else {
            window.earliest
        };
        reached(time, deadline).map(Some)
    }

    fn replace_advertised(&mut self, map: Rules, expires: Option<BssTime>) {
        if self.advertised != map {
            self.negotiated = None;
            self.pending = None;
        }
        self.advertised = map;
        self.expires = expires;
    }

    /// Replace the authenticated advertisement snapshot. An empty set
    /// restores default and cancels future work. A future-only snapshot
    /// retains the current map; a current-only snapshot cancels future work.
    /// Omitted TIDs/directions in a current snapshot use the setup default;
    /// in a future snapshot they inherit the current advertised map.
    ///
    /// # Errors
    /// Wrong BSS identity/time, incompatible elements or uncovered TID.
    pub fn advertise(&mut self, beacon: BssTime, elements: &[Element]) -> Result<Revision, Error> {
        self.check_time(beacon)?;
        if elements.len() > 2 {
            return Err(Error::Elements);
        }
        let mut next = self.candidate();
        let mut current = Group::default();
        for element in elements
            .iter()
            .copied()
            .filter(|element| element.switch().is_none())
        {
            current.push(element, self.setup, Rules::DEFAULT, true)?;
        }
        if let Some(map) = current.complete(self.setup)? {
            next.replace_advertised(
                map,
                current.duration.map(|duration| expiry(beacon, duration)),
            );
        } else if elements.is_empty() {
            next.replace_advertised(Rules::DEFAULT, None);
        }
        let mut future = Group::default();
        for element in elements
            .iter()
            .copied()
            .filter(|element| element.switch().is_some())
        {
            future.push(element, self.setup, next.advertised, true)?;
        }
        next.future = match (future.complete(self.setup)?, future.switch) {
            (Some(map), Some(partial)) => {
                let switch = switch_time(beacon, partial)?;
                Some(Future {
                    map,
                    switch,
                    expiry: future.duration.map(|duration| expiry(switch, duration)),
                })
            }
            _ => None,
        };
        next.observed[usize::from(beacon.id)] = Some(beacon.stamp.ticks);
        next.prune_retired()?;
        if next.advertised != self.advertised
            || next.expires != self.expires
            || next.future != self.future
        {
            next.bump()?;
        }
        let revision = next.revision();
        *self = next;
        Ok(revision)
    }

    /// Current future-switch and expiry deadlines, respectively.
    /// Refresh timer tickets after any revision change.
    #[must_use = "use the qualified mapping result"]
    pub fn deadlines(&self) -> [Option<Deadline>; 2] {
        let deadline = |at| Deadline {
            at,
            revision: self.revision(),
        };
        [
            self.future.map(|future| deadline(future.switch)),
            self.expires.map(deadline),
        ]
    }

    /// Inspect the planned map for hardware preparation, not publication.
    /// The map is usable only after its deadline and the independent driver,
    /// residency and regulatory checks succeed.
    ///
    /// # Errors
    /// The deadline no longer belongs to the current future mapping.
    pub fn planned(&self, deadline: Deadline) -> Result<Links, Error> {
        self.future
            .filter(|future| deadline.revision == self.revision() && deadline.at == future.switch)
            .map(|future| future.map.resolve(self.setup))
            .ok_or(Error::Stale)
    }

    /// Advance work only when the earliest possible TSF has reached its
    /// deadline. Expiry restores default; a due future switch supersedes
    /// the old map. An interval crossing a deadline cannot activate it.
    /// Missing closed, dormant or retired-clock evidence leaves its original deadline pending.
    ///
    /// # Errors
    /// Stale callback, missing/invalid clock evidence or revision exhaustion.
    pub fn advance(&mut self, revision: Revision, times: &[TimeWindow]) -> Result<Revision, Error> {
        if revision != self.revision() {
            return Err(Error::Stale);
        }
        let mut next = self.candidate();
        next.observe_times(times)?;
        // An unresolved future switch may already have superseded the old
        // expiry. Never expire that old map (and clear negotiations) until
        // the ordering is established by actual clock evidence.
        let expire_current = if let Some(future) = self.future {
            match next.sample(future.switch, times, false)? {
                Some(true) => {
                    next.future = None;
                    next.replace_advertised(future.map, future.expiry);
                    true
                }
                Some(false) => next.sample(future.switch, times, true)? == Some(false),
                None => false,
            }
        } else {
            true
        };
        if expire_current
            && let Some(expires) = next.expires
            && next.sample(expires, times, false)? == Some(true)
        {
            next.replace_advertised(Rules::DEFAULT, None);
        }
        next.prune_retired()?;
        if next.advertised != self.advertised
            || next.expires != self.expires
            || next.future != self.future
        {
            next.bump()?;
        }
        let revision = next.revision();
        *self = next;
        Ok(revision)
    }

    /// Disable or re-enable a setup link, without changing protocol mapping.
    /// If this removes the last permitted link for a TID, that TID is held.
    ///
    /// # Errors
    /// Wrong incarnation or revision exhaustion.
    pub fn set_disabled(
        &mut self,
        id: u8,
        incarnation: NonZeroU64,
        disabled: bool,
    ) -> Result<(), Error> {
        self.link(id, incarnation)?;
        let mask = 1 << id;
        let new = if disabled {
            self.disabled | mask
        } else {
            self.disabled & !mask
        };
        if new != self.disabled {
            self.bump()?;
            self.disabled = new;
        }
        Ok(())
    }

    /// Begin a negotiation from authenticated, untimed elements. Absent TIDs
    /// retain the established map; a default element restores the indicated
    /// directions to the advertised map. Until a definitive outcome, only
    /// the intersection of old and proposed permissions is available.
    ///
    /// # Errors
    /// Busy, invalid elements or insufficient coverage.
    pub fn negotiate(&mut self, dialog: u8, elements: &[Element]) -> Result<Negotiation, Error> {
        if self.pending.is_some() {
            return Err(Error::Busy);
        }
        if elements.is_empty() || elements.len() > 2 {
            return Err(Error::Elements);
        }
        let mut group = Group::default();
        let base = self.negotiated.unwrap_or(self.advertised);
        for element in elements.iter().copied() {
            if element.switch().is_some() || element.duration().is_some() {
                return Err(Error::Elements);
            }
            group.push(element, self.setup, base, false)?;
        }
        let map = group.complete(self.setup)?.ok_or(Error::Elements)?;
        if !map
            .resolve(self.setup)
            .intersect(self.advertised.resolve(self.setup))
            .covers()
        {
            return Err(Error::Coverage);
        }
        self.bump()?;
        let id = Negotiation {
            revision: self.revision(),
            dialog,
        };
        self.pending = Some(Pending { id, map });
        Ok(id)
    }

    /// Exact outstanding negotiation, including an uncertain peer outcome.
    #[must_use = "do not replace an unresolved negotiation with a static map"]
    pub fn pending(&self) -> Option<Negotiation> {
        self.pending.map(|pending| pending.id)
    }

    /// Complete proposed mapping for the exact pending peer negotiation.
    /// This is not a publication permit or firmware acknowledgment.
    ///
    /// # Errors
    /// Superseded or completed negotiation.
    pub fn proposed(&self, id: Negotiation) -> Result<Links, Error> {
        self.pending
            .filter(|pending| pending.id == id)
            .map(|pending| pending.map.resolve(self.setup))
            .ok_or(Error::Stale)
    }

    /// Resolve the exact negotiation. An uncertain peer outcome cannot
    /// silently restore permissions; retain pending restriction.
    ///
    /// # Errors
    /// Stale transaction or exhausted revision.
    pub fn finish(&mut self, id: Negotiation, outcome: Outcome) -> Result<(), Error> {
        let pending = self
            .pending
            .filter(|pending| pending.id == id)
            .ok_or(Error::Stale)?;
        if outcome != Outcome::Unknown {
            self.bump()?;
            if outcome == Outcome::Accepted {
                self.negotiated = Some(pending.map);
            }
            self.pending = None;
        }
        Ok(())
    }

    /// Restore advertised-only permissions after confirmed peer teardown.
    ///
    /// # Errors
    /// Stale revision or revision exhaustion.
    pub fn teardown(&mut self, revision: Revision) -> Result<(), Error> {
        if revision != self.revision() {
            return Err(Error::Stale);
        }
        if self.negotiated.is_some() || self.pending.is_some() {
            self.bump()?;
            self.negotiated = None;
            self.pending = None;
        }
        Ok(())
    }

    /// Current protocol and residency eligibility. The latest possible TSF crossing a
    /// deadline blocks use of stale state, even if its timer has not run.
    /// Missing available BSS clock evidence cannot authorize timed traffic. If
    /// a closed, dormant or retired clock is unqualified, retain the intersection of
    /// current and possible future permission; never invent expiry. Supply
    /// fresh correlation at each call. Disabled links remain prospective only; closed links are excluded.
    ///
    /// # Errors
    /// Missing time evidence, due mapping transition or invalid TID.
    pub fn eligibility(
        &mut self,
        direction: Direction,
        tid: u8,
        times: &[TimeWindow],
    ) -> Result<Eligibility, Error> {
        let live = self.protocol_live(direction, tid, times)?;
        Ok(Eligibility {
            revision: self.revision(),
            direction,
            tid,
            live,
            resident: live & !self.disabled,
            incarnations: self.links.map(|link| link.map(|link| link.incarnation)),
        })
    }

    fn protocol_live(
        &mut self,
        direction: Direction,
        tid: u8,
        times: &[TimeWindow],
    ) -> Result<u16, Error> {
        self.observe_times(times)?;
        let mut mask = self
            .advertised
            .mask(direction, tid, self.setup)
            .ok_or(Error::Denied)?;
        if let Some(map) = self.negotiated {
            mask &= map.mask(direction, tid, self.setup).ok_or(Error::Denied)?;
        }
        if let Some(pending) = self.pending {
            mask &= pending
                .map
                .mask(direction, tid, self.setup)
                .ok_or(Error::Denied)?;
        }
        let future_unknown = if let Some(future) = self.future {
            match self.sample(future.switch, times, true)? {
                Some(true) => return Err(Error::Due),
                Some(false) => false,
                // Without its original clock the switch may already have
                // occurred. Use only permissions common to both states.
                None => {
                    mask &= future
                        .map
                        .mask(direction, tid, self.setup)
                        .ok_or(Error::Denied)?;
                    true
                }
            }
        } else {
            false
        };
        if !future_unknown
            && let Some(expires) = self.expires
            && self.sample(expires, times, true)? == Some(true)
        {
            return Err(Error::Due);
        }
        // Uncertain expiry can only restore default, a superset of every
        // current restriction, so the current mask remains sufficient.
        Ok(mask & !self.closed & LINK_MASK)
    }

    /// Current directional permission after independent disabled/residency
    /// state is applied. Retains the exact existing mapping/time semantics.
    /// # Errors
    /// Missing time evidence, due mapping transition or invalid TID.
    pub fn allowed(
        &mut self,
        direction: Direction,
        tid: u8,
        times: &[TimeWindow],
    ) -> Result<u16, Error> {
        Ok(self.protocol_live(direction, tid, times)? & !self.disabled)
    }

    /// Check a particular link before staging a publication.
    ///
    /// # Errors
    /// Invalid identity or unavailable permission.
    pub fn permit(
        &mut self,
        id: u8,
        incarnation: NonZeroU64,
        direction: Direction,
        tid: u8,
        times: &[TimeWindow],
    ) -> Result<Permit, Error> {
        self.link(id, incarnation)?;
        if self.allowed(direction, tid, times)? & (1 << id) == 0 {
            return Err(Error::Denied);
        }
        Ok(Permit {
            revision: self.revision(),
            link: id,
            incarnation,
            direction,
            tid,
        })
    }

    /// Revalidate immediately before physical publication under serialization.
    /// Does not authorize DMA without the driver/RF/BA owners' own checks.
    ///
    /// # Errors
    /// Stale permit, missing time or unavailable link.
    pub fn validate(&mut self, permit: Permit, times: &[TimeWindow]) -> Result<(), Error> {
        if permit.revision != self.revision() {
            return Err(Error::Stale);
        }
        self.permit(
            permit.link,
            permit.incarnation,
            permit.direction,
            permit.tid,
            times,
        )
        .map(|_| ())
    }
}
