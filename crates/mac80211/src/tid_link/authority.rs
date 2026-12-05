// SPDX-License-Identifier: GPL-2.0-only
//! Association-scoped logical permission. Drivers still own residency,
//! programming acknowledgments, DMA fences, BA and packet numbers.

use super::{Direction, Element, LINK_MASK, Mapping, TIDS};
use crate::telemetry::{Clock, Stamp};
use core::num::NonZeroU64;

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
    const fn default_map(setup: u16) -> Self {
        Self {
            down: [setup; TIDS],
            up: [setup; TIDS],
        }
    }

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

    fn apply(&mut self, element: Element, setup: u16, advertised: bool) -> Result<(), Error> {
        let direction = element.direction();
        let maps = match element.mapping() {
            Mapping::Default => [Some(setup); TIDS],
            Mapping::Explicit(maps) => maps.map(|map| map.map(core::num::NonZeroU16::get)),
        };
        for (tid, map) in maps.into_iter().enumerate() {
            let Some(map) = map else { continue };
            if !advertised && map & !setup != 0 {
                return Err(Error::Coverage);
            }
            if direction.downlink() {
                self.down[tid] = map & setup;
            }
            if direction.uplink() {
                self.up[tid] = map & setup;
            }
        }
        Ok(())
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Future {
    map: Links,
    switch: BssTime,
    expiry: Option<BssTime>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Pending {
    id: Negotiation,
    map: Links,
}

#[derive(Clone, Copy, Debug, Default)]
struct Group {
    directions: u8,
    map: Option<Links>,
    duration: Option<u32>,
    switch: Option<u16>,
}

impl Group {
    fn push(
        &mut self,
        element: Element,
        setup: u16,
        base: Links,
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

    fn complete(self) -> Result<Option<Links>, Error> {
        if self.map.is_some_and(|map| !map.covers()) {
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

/// Association-scoped mapping authority, serialized by the MAC owner.
///
/// Setup identities are immutable. Replacing/reusing a link incarnation
/// requires a fresh association authority after fencing old publications.
/// This state does not establish hardware residency or retire packet owners.
#[derive(Debug)]
pub struct Authority {
    association: NonZeroU64,
    serial: u64,
    links: [Option<Link>; 15],
    setup: u16,
    disabled: u16,
    observed: [Option<u64>; 15],
    advertised: Links,
    expires: Option<BssTime>,
    future: Option<Future>,
    negotiated: Option<Links>,
    pending: Option<Pending>,
}

impl Authority {
    /// Start with default mapping for an exact, nonempty setup.
    ///
    /// # Errors
    /// Empty setup, reused link identity or non-TSF clock.
    pub fn new(association: NonZeroU64, links: &[Option<Link>; 15]) -> Result<Self, Error> {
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
        if setup == 0 {
            return Err(Error::Identity);
        }
        Ok(Self {
            association,
            serial: 0,
            links: *links,
            setup,
            disabled: 0,
            observed: [None; 15],
            advertised: Links::default_map(setup),
            expires: None,
            future: None,
            negotiated: None,
            pending: None,
        })
    }

    /// Current exact revision.
    #[must_use = "use the qualified mapping result"]
    pub const fn revision(&self) -> Revision {
        Revision {
            association: self.association,
            serial: self.serial,
        }
    }

    const fn candidate(&self) -> Self {
        Self {
            association: self.association,
            serial: self.serial,
            links: self.links,
            setup: self.setup,
            disabled: self.disabled,
            observed: self.observed,
            advertised: self.advertised,
            expires: self.expires,
            future: self.future,
            negotiated: self.negotiated,
            pending: self.pending,
        }
    }

    fn observe_times(&mut self, times: &[TimeWindow]) -> Result<(), Error> {
        let mut seen = 0u16;
        for window in times {
            let time = window.earliest;
            self.check_time(time)?;
            let bit = 1 << time.id;
            if seen & bit != 0 {
                return Err(Error::Time);
            }
            seen |= bit;
        }
        for window in times {
            let time = window.earliest;
            self.observed[usize::from(time.id)] = Some(time.stamp.ticks);
        }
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

    fn sample(&self, deadline: BssTime, times: &[TimeWindow], latest: bool) -> Result<bool, Error> {
        let window = times
            .iter()
            .find(|window| window.earliest.id == deadline.id)
            .ok_or(Error::Time)?;
        self.check_time(window.earliest)?;
        let time = if latest {
            offset(window.earliest, window.latest)
        } else {
            window.earliest
        };
        reached(time, deadline)
    }

    fn replace_advertised(&mut self, map: Links, expires: Option<BssTime>) {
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
            current.push(element, self.setup, Links::default_map(self.setup), true)?;
        }
        if let Some(map) = current.complete()? {
            next.replace_advertised(
                map,
                current.duration.map(|duration| expiry(beacon, duration)),
            );
        } else if elements.is_empty() {
            next.replace_advertised(Links::default_map(self.setup), None);
        }
        let mut future = Group::default();
        for element in elements
            .iter()
            .copied()
            .filter(|element| element.switch().is_some())
        {
            future.push(element, self.setup, next.advertised, true)?;
        }
        next.future = match (future.complete()?, future.switch) {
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
            .map(|future| future.map)
            .ok_or(Error::Stale)
    }

    /// Advance work only when the earliest possible TSF has reached its
    /// deadline. Expiry restores default; a due future switch supersedes
    /// the old map. An interval crossing a deadline cannot activate it.
    ///
    /// # Errors
    /// Stale callback, missing/invalid clock evidence or revision exhaustion.
    pub fn advance(&mut self, revision: Revision, times: &[TimeWindow]) -> Result<Revision, Error> {
        if revision != self.revision() {
            return Err(Error::Stale);
        }
        let mut next = self.candidate();
        if let Some(future) = self.future
            && self.sample(future.switch, times, false)?
        {
            next.future = None;
            next.replace_advertised(future.map, future.expiry);
        }
        if let Some(expires) = next.expires
            && self.sample(expires, times, false)?
        {
            next.replace_advertised(Links::default_map(self.setup), None);
        }
        next.observe_times(times)?;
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
        let map = group.complete()?.ok_or(Error::Elements)?;
        if !map.intersect(self.advertised).covers() {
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

    /// Complete proposed mapping for the exact pending peer negotiation.
    /// This is not a publication permit or firmware acknowledgment.
    ///
    /// # Errors
    /// Superseded or completed negotiation.
    pub fn proposed(&self, id: Negotiation) -> Result<Links, Error> {
        self.pending
            .filter(|pending| pending.id == id)
            .map(|pending| pending.map)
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

    /// Current protocol/residency mask. The latest possible TSF crossing a
    /// deadline blocks use of stale state, even if its timer has not run.
    /// Missing BSS clock evidence cannot authorize timed traffic. Disabled
    /// links are never substituted. Supply fresh correlation at each call.
    ///
    /// # Errors
    /// Missing time evidence, due mapping transition or invalid TID.
    pub fn allowed(
        &mut self,
        direction: Direction,
        tid: u8,
        times: &[TimeWindow],
    ) -> Result<u16, Error> {
        self.observe_times(times)?;
        for deadline in self.deadlines().into_iter().flatten() {
            if self.sample(deadline.at, times, true)? {
                return Err(Error::Due);
            }
        }
        let mut mask = self.advertised.mask(direction, tid).ok_or(Error::Denied)?;
        if let Some(map) = self.negotiated {
            mask &= map.mask(direction, tid).ok_or(Error::Denied)?;
        }
        if let Some(pending) = self.pending {
            mask &= pending.map.mask(direction, tid).ok_or(Error::Denied)?;
        }
        Ok(mask & !self.disabled & LINK_MASK)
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
