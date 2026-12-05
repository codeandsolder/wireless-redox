// SPDX-License-Identifier: GPL-2.0-only
//! Serialized lifecycle coordinator. No inventory or packet owners are moved.

use super::{Error, LINK_COUNT, LINK_MASK, Mld, Result, Support, wire};
use crate::{
    clock_correlation::{Class, CrossTime, Interval, Mapping},
    mlme::topology::{Link, validate_link},
    telemetry::{Clock, Stamp},
};
use core::num::{NonZeroU16, NonZeroU64};

/// Exact link incarnation, independent of the reusable IEEE number.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Id {
    /// Associated MLD.
    pub mld: Mld,
    /// IEEE link number.
    pub number: u8,
    /// Original inventory link lifetime.
    pub lifetime: NonZeroU64,
}

impl Id {
    const fn bit(self) -> u16 {
        1 << self.number
    }
}

/// Earliest possible retirement deadline in the authority's qualified clock.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Deadline(Stamp);

impl Deadline {
    /// Use the earliest possible instant, never a nominal midpoint.
    /// # Errors
    /// Invalid or ambiguous uncertainty interval.
    pub fn new(time: CrossTime) -> Result<Self> {
        Ok(Self(time.tick_bounds().map_err(|_| Error::Clock)?[0]))
    }

    /// Convert the pinned Linux TBTT countdown convention into a qualified
    /// deadline: (count - 1).saturating at zero times the beacon interval.
    /// The caller supplies the original qualified reference instant in the
    /// link's TSF clock, and a mapping valid through the deadline.
    /// # Errors
    /// Wrong TSF rate, clock mapping not valid, or ambiguous time.
    fn from_tbtt(
        reference: CrossTime,
        count: u16,
        interval_tu: NonZeroU16,
        mapping: &Mapping,
    ) -> Result<Self> {
        if reference.anchor().clock.hz.get() != 1_000_000 {
            return Err(Error::Clock);
        }
        let delay = i128::from(count.saturating_sub(1)) * i128::from(interval_tu.get()) * 1_024_000;
        let ns = reference.ns();
        let lower = ns.lower().checked_add(delay).ok_or(Error::Clock)?;
        let upper = ns.upper().checked_add(delay).ok_or(Error::Clock)?;
        let future = CrossTime::new(
            reference.anchor(),
            Interval::new(lower, upper).map_err(|_| Error::Clock)?,
        );
        Self::new(mapping.project(future).map_err(|_| Error::Clock)?)
    }

    /// Earliest qualified retirement timestamp.
    #[must_use = "do not defer retirement beyond this qualified instant"]
    pub const fn stamp(self) -> Stamp {
        self.0
    }
}

/// Planned removal for one exact link incarnation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Removal {
    /// Link to remove.
    pub id: Id,
    /// Earliest possible retirement time.
    pub deadline: Deadline,
}

impl Removal {
    /// Bind the actual link TSF countdown to its exact link incarnation.
    /// The caller qualifies radio identity and the reference instant; a
    /// link-local TSF mapping must name this exact lifetime.
    /// # Errors
    /// Foreign association/clock, invalid countdown projection or stale mapping.
    pub fn from_tbtt(
        id: Id,
        reference: CrossTime,
        count: u16,
        interval_tu: NonZeroU16,
        mapping: &Mapping,
    ) -> Result<Self> {
        let Class::Tsf { radio, link } = mapping.pair().source().class else {
            return Err(Error::Clock);
        };
        if radio.device != id.mld.device || link.is_some_and(|link| link != id.lifetime) {
            return Err(Error::Clock);
        }
        Ok(Self {
            id,
            deadline: Deadline::from_tbtt(reference, count, interval_tu, mapping)?,
        })
    }
}

/// Parsed AP removal notice bound to the current exact link incarnation.
/// The caller correlates its TBTT reference into an absolute deadline.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Notice {
    /// Original retained link.
    pub id: Id,
    /// Advertised countdown; absent timer is normalized to zero.
    pub count: u16,
}

/// Published lifecycle, not physical hardware state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinkState {
    /// Previously negotiated live link, possibly with an AP removal plan.
    Live,
    /// Reserved addition awaiting actual peer response.
    Reserved,
    /// Peer accepted addition; local resources and keys not yet published.
    Installing,
    /// No new submissions; exact resources remain owned until retirement.
    Retiring {
        /// Every local producer and callback is actually fenced.
        fenced: bool,
        /// Actual adapter confirmation that the original hardware link is absent.
        absent: bool,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Record {
    link: Link,
    state: LinkState,
    deadline: Option<Deadline>,
}

impl Record {
    const fn live(self) -> bool {
        matches!(self.state, LinkState::Live)
    }

    const fn close(&mut self) {
        self.deadline = None;
        if !matches!(self.state, LinkState::Retiring { .. }) {
            self.state = LinkState::Retiring {
                fenced: false,
                absent: false,
            };
        }
    }
}

/// Proposed additions and removals for one exact association.
#[derive(Clone, Copy, Debug)]
pub struct Change {
    /// Newly reserved inventory links, indexed by IEEE link number.
    pub add: [Option<Link>; LINK_COUNT],
    /// Exact old incarnations to retire, indexed by IEEE link number.
    pub remove: [Option<Id>; LINK_COUNT],
    /// Original surviving transport link carrying the action exchange.
    pub transport: Id,
    /// Original on-air dialog token.
    pub dialog: u8,
}

/// Exact command incarnation (independent of the recyclable dialog token).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ticket {
    mld: Mld,
    serial: NonZeroU64,
}

impl Ticket {
    /// Original transaction serial.
    #[must_use = "correlate the actual response with the exact request"]
    pub const fn serial(self) -> NonZeroU64 {
        self.serial
    }
}

/// Outstanding negotiation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Pending {
    /// Exact transaction identity.
    pub ticket: Ticket,
    /// Original requested additions.
    pub add: u16,
    /// Original requested deletions.
    pub remove: u16,
    /// Original exact surviving transport link.
    pub transport: Id,
    /// Original on-air dialog token.
    pub dialog: u8,
    /// Actual action exchange started.
    pub submitted: bool,
}

/// One reconfiguration authority per actual association.
///
/// The caller supplies
/// exact inventory lifetimes (never reused), capability qualification and
/// a common monotonic clock for all projected removal deadlines. The
/// owner must serialize changes with inventory and existing TX/BA/key
/// owners; no hardware readiness is inferred from this state. Before
/// admitting new work, the caller advances scheduled deadlines with the
/// current qualified clock bounds. A reset/loss of that clock requires
/// disconnect and a fresh authority incarnation.
#[derive(Debug)]
pub struct Authority {
    mld: Mld,
    support: Support,
    clock: Clock,
    links: [Option<Record>; LINK_COUNT],
    pending: Option<Pending>,
    serial: u64,
    announcement: u64,
    last_time: Option<Stamp>,
    closed: bool,
}

impl Authority {
    /// Initialize from the actual negotiated live association topology.
    /// # Errors
    /// Empty topology, invalid or duplicate link identities, wrong MLD.
    pub fn new(
        mld: Mld,
        support: Support,
        clock: Clock,
        links: &[Option<Link>; LINK_COUNT],
    ) -> Result<Self> {
        if mld.local == mld.remote || links.iter().all(Option::is_none) {
            return Err(Error::Invalid);
        }
        for (index, link) in links.iter().enumerate() {
            if let Some(link) = link {
                validate_link(*link, links[..index].iter().flatten().copied())
                    .map_err(|_| Error::Invalid)?;
            }
        }
        Ok(Self {
            mld,
            support,
            clock,
            links: links.map(|link| {
                link.map(|link| Record {
                    link,
                    state: LinkState::Live,
                    deadline: None,
                })
            }),
            pending: None,
            serial: 0,
            announcement: 0,
            last_time: None,
            closed: false,
        })
    }

    /// Exact associated MLD.
    #[must_use = "retain association incarnation"]
    pub const fn mld(&self) -> Mld {
        self.mld
    }

    /// Exact link identity for the retained slot, including retiring links.
    #[must_use = "use the original lifetime rather than just the link number"]
    pub fn id(&self, number: u8) -> Option<Id> {
        let record = self.links.get(usize::from(number))?.as_ref()?;
        Some(Id {
            mld: self.mld,
            number,
            lifetime: record.link.lifetime,
        })
    }

    fn record(&self, id: Id) -> Result<Record> {
        if self.id(id.number) != Some(id) {
            return Err(Error::Stale);
        }
        self.links[usize::from(id.number)].ok_or(Error::Stale)
    }

    fn record_mut(&mut self, id: Id) -> Result<&mut Record> {
        self.record(id)?;
        self.links[usize::from(id.number)]
            .as_mut()
            .ok_or(Error::Stale)
    }

    /// Original link details and current lifecycle.
    #[must_use = "retain exact link identity during integration"]
    pub fn view(&self, id: Id) -> Option<(Link, LinkState, Option<Deadline>)> {
        let record = self.record(id).ok()?;
        Some((record.link, record.state, record.deadline))
    }

    /// Definitive peer setup membership, distinct from local admission.
    ///
    /// Closing a deletion target before the exchange does not yet remove
    /// its negotiated membership. Reserved additions are not setup;
    /// accepted additions are setup even before their installation.
    /// On association closure no setup remains admissible.
    #[must_use = "preserve mapping provenance until definitive topology change"]
    pub fn setup_mask(&self) -> u16 {
        if self.closed {
            return 0;
        }
        let pending_remove = self.pending.map_or(0, |pending| pending.remove);
        self.links
            .iter()
            .enumerate()
            .fold(pending_remove, |mask, (n, record)| {
                if record.is_some_and(|record| {
                    matches!(record.state, LinkState::Live | LinkState::Installing)
                }) {
                    mask | (1 << n)
                } else {
                    mask
                }
            })
    }

    /// Links not locally closed to new submissions. Actual TTLM, RF,
    /// key and residency eligibility still belongs to the existing owners.
    #[must_use = "intersect with existing admission and TTLM policy"]
    pub fn live_mask(&self) -> u16 {
        self.links.iter().enumerate().fold(0, |mask, (n, record)| {
            if record.is_some_and(Record::live) {
                mask | (1 << n)
            } else {
                mask
            }
        })
    }

    /// Whether disconnect/reset has closed the whole association.
    #[must_use = "propagate disconnect to the existing MLME owner"]
    pub const fn closed(&self) -> bool {
        self.closed
    }

    /// Exact outstanding negotiation, if any.
    #[must_use = "preserve negotiation completion identity"]
    pub const fn pending(&self) -> Option<Pending> {
        self.pending
    }

    /// Reserve an atomic negotiated add/delete transaction and close local
    /// admission to the requested old links before any request is sent.
    /// Added links are not live yet. The caller must pass the current
    /// non-dormant survivor mask from its existing TTLM/MLME owner.
    /// # Errors
    /// Closed/unsupported change, bad incarnations, duplicate additions,
    /// outstanding installation/negotiation, or no eligible transport link.
    pub fn begin(&mut self, change: &Change, eligible: u16) -> Result<Pending> {
        if self.closed {
            return Err(Error::State);
        }
        if self.pending.is_some()
            || self
                .links
                .iter()
                .flatten()
                .any(|r| matches!(r.state, LinkState::Reserved | LinkState::Installing))
        {
            return Err(Error::Busy);
        }
        let (add, remove) = self.validate_change(change)?;
        let survivors = self.live_mask() & !remove & eligible;
        if !self.record(change.transport)?.live() || survivors & change.transport.bit() == 0 {
            return Err(Error::NoSurvivor);
        }
        let serial = self
            .serial
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Capacity)?;
        let pending = Pending {
            ticket: Ticket {
                mld: self.mld,
                serial,
            },
            add,
            remove,
            transport: change.transport,
            dialog: change.dialog,
            submitted: false,
        };
        for (index, slot) in self.links.iter_mut().enumerate() {
            if let Some(link) = change.add[index] {
                *slot = Some(Record {
                    link,
                    state: LinkState::Reserved,
                    deadline: None,
                });
            }
            if remove & (1 << index) != 0
                && let Some(record) = slot
            {
                record.close();
            }
        }
        self.serial = serial.get();
        self.pending = Some(pending);
        Ok(pending)
    }

    fn validate_change(&self, change: &Change) -> Result<(u16, u16)> {
        let add = change
            .add
            .iter()
            .enumerate()
            .fold(0, |mask, (n, link)| mask | (u16::from(link.is_some()) << n));
        let remove = change
            .remove
            .iter()
            .enumerate()
            .fold(0, |mask, (n, link)| mask | (u16::from(link.is_some()) << n));
        if !wire::change_masks_ok(self.live_mask(), add, remove) {
            return Err(Error::Invalid);
        }
        for index in 0..LINK_COUNT {
            if let Some(link) = change.add[index] {
                if !self.support.add {
                    return Err(Error::Unsupported);
                }
                if self.links[index].is_some() || change.remove[index].is_some() {
                    return Err(Error::Busy);
                }
                validate_link(
                    link,
                    self.links
                        .iter()
                        .flatten()
                        .map(|record| record.link)
                        .chain(change.add[..index].iter().flatten().copied()),
                )
                .map_err(|_| Error::Invalid)?;
            }
            if let Some(id) = change.remove[index] {
                if !self.support.delete {
                    return Err(Error::Unsupported);
                }
                if usize::from(id.number) != index || !self.record(id)?.live() {
                    return Err(Error::Stale);
                }
            }
        }
        Ok((add, remove))
    }

    fn transaction(&self, ticket: Ticket) -> Result<Pending> {
        self.pending
            .filter(|pending| pending.ticket == ticket)
            .ok_or(Error::Stale)
    }

    /// Verify the actual host-built request against its reserved transaction,
    /// including the original local MLD and per-link addresses. The caller
    /// uses the existing MLME/PMF owner for frame protection and TX.
    /// # Errors
    /// Stale transaction, malformed profile, unexpected operation or address.
    pub fn verify_request(
        &self,
        ticket: Ticket,
        request: wire::Request<'_>,
        scratch: &mut [u8],
    ) -> Result<()> {
        let pending = self.transaction(ticket)?;
        if pending.dialog != request.dialog || request.element.common.mld != Some(self.mld.local) {
            return Err(Error::Wire);
        }
        let mut missing = pending.add | pending.remove;
        let mut profiles = request.element.profiles();
        while let Some(profile) = profiles.read(scratch)? {
            let bit = 1 << profile.link;
            if missing & bit == 0 {
                return Err(Error::Wire);
            }
            let record = self.links[usize::from(profile.link)].ok_or(Error::Stale)?;
            let add = pending.add & bit != 0;
            if profile.address != Some(record.link.local)
                || profile.timer.is_some()
                || profile.parameters.is_some()
                || profile.control & !0x07bf != 0
                || !profile.extra.is_empty()
                || if add {
                    profile.operation != wire::Operation::Add
                        || !profile.complete()
                        || profile.body.len() < 2
                } else {
                    profile.operation != wire::Operation::Delete
                        || profile.complete()
                        || !profile.body.is_empty()
                }
            {
                return Err(Error::Wire);
            }
            missing &= !bit;
        }
        if missing != 0 {
            return Err(Error::Wire);
        }
        Ok(())
    }

    /// Parse AP-removal profiles from a qualified reconfiguration element.
    /// Other operations never become removals. Unknown local link numbers
    /// are ignored like the reference valid-link mask. Optional addresses
    /// must match the actual associated peer/link.
    /// # Errors
    /// Wrong MLD, malformed or duplicate profile, inconsistent peer address.
    pub fn notices(
        &self,
        element: wire::Element<'_>,
        scratch: &mut [u8],
    ) -> Result<[Option<Notice>; LINK_COUNT]> {
        if element.common.mld.is_some_and(|mld| mld != self.mld.remote) {
            return Err(Error::Wire);
        }
        let mut notices = [None; LINK_COUNT];
        let mut profiles = element.profiles();
        while let Some(profile) = profiles.read(scratch)? {
            if profile.operation != wire::Operation::ApRemoval {
                continue;
            }
            if profile.control & !0x006f != 0
                || !profile.extra.is_empty()
                || !profile.body.is_empty()
            {
                return Err(Error::Unsupported);
            }
            let Some(id) = self.id(profile.link) else {
                continue;
            };
            let record = self.record(id)?;
            if profile
                .address
                .is_some_and(|address| address != record.link.peer)
            {
                return Err(Error::Wire);
            }
            notices[usize::from(profile.link)] = Some(Notice {
                id,
                count: profile.timer.unwrap_or(0),
            });
        }
        Ok(notices)
    }

    /// Confirm the actual local retirement fences before initiating the
    /// protected exchange on the exact surviving transport. Calling this
    /// commits the negotiation; failed transport with unknown effect then
    /// requires disconnect, not automatic restoration of removed links.
    /// # Errors
    /// Stale transaction, closed association, or missing producer fence.
    pub fn submit(&mut self, ticket: Ticket) -> Result<()> {
        let pending = self.transaction(ticket)?;
        if self.closed || pending.submitted || !self.record(pending.transport)?.live() {
            return Err(Error::State);
        }
        if self.links.iter().enumerate().any(|(index, record)| {
            pending.remove & (1 << index) != 0
                && !record
                    .is_some_and(|r| matches!(r.state, LinkState::Retiring { fenced: true, .. }))
        }) {
            return Err(Error::State);
        }
        self.pending = Some(Pending {
            submitted: true,
            ..pending
        });
        Ok(())
    }

    /// Cancel an exchange that provably never started. If removal has
    /// begun, keep the association closed rather than implicitly reopening
    /// admission or resurrecting fenced resources. Add-only cancellation
    /// retains reserved resources for explicit fenced unwind.
    /// # Errors
    /// Stale or already submitted transaction.
    pub fn cancel(&mut self, ticket: Ticket) -> Result<()> {
        let pending = self.transaction(ticket)?;
        if pending.submitted {
            return Err(Error::State);
        }
        self.pending = None;
        if pending.remove != 0 {
            self.disconnect();
        } else {
            self.close_mask(pending.add);
        }
        Ok(())
    }

    /// Consume the exact protected response after the caller validates
    /// peer identity, PMF, transport incarnation, and dialog exchange.
    /// A failed deletion requires disconnect; failed additions only unwind
    /// their reservations. Accepted additions remain Installing until
    /// actual local installation (including keys) succeeds.
    /// # Errors
    /// Wrong transaction, transport or response status coverage.
    pub fn response(
        &mut self,
        ticket: Ticket,
        transport: Id,
        response: &wire::Response<'_>,
    ) -> Result<()> {
        let pending = self.transaction(ticket)?;
        if self.closed
            || !pending.submitted
            || pending.transport != transport
            || !self.record(transport)?.live()
            || response.dialog != pending.dialog
        {
            return Err(Error::Stale);
        }
        let mut reject_add = 0;
        let mut accept_add = 0;
        let mut rejected_remove = false;
        for (index, status) in response.status.iter().enumerate() {
            let bit = 1 << index;
            if status.is_some() != ((pending.add | pending.remove) & bit != 0) {
                return Err(Error::Wire);
            }
            if let Some(status) = status {
                if pending.add & bit != 0 {
                    if *status == 0 {
                        accept_add |= bit;
                    } else {
                        reject_add |= bit;
                    }
                } else if *status != 0 {
                    rejected_remove = true;
                }
            }
        }
        if accept_add != 0 && response.group_keys.is_none() {
            return Err(Error::Wire);
        }
        self.pending = None;
        if rejected_remove {
            self.disconnect();
            return Ok(());
        }
        self.close_mask(reject_add);
        for (index, slot) in self.links.iter_mut().enumerate() {
            if accept_add & (1 << index) != 0
                && let Some(record) = slot
            {
                record.state = LinkState::Installing;
            }
        }
        Ok(())
    }

    /// Unknown or failed submitted exchange: disconnect, retain all resource
    /// identities until actual retirement. No fake peer acceptance.
    /// # Errors
    /// Stale transaction or exchange not submitted.
    pub fn timeout(&mut self, ticket: Ticket) -> Result<()> {
        if !self.transaction(ticket)?.submitted {
            return Err(Error::State);
        }
        self.disconnect();
        Ok(())
    }

    /// Confirm actual successful resource/key installation of a peer-accepted
    /// addition, or close the association after inconsistent installation.
    /// # Errors
    /// Stale link or not currently installing.
    pub fn installed(&mut self, id: Id, success: bool) -> Result<()> {
        if self.closed || self.record(id)?.state != LinkState::Installing {
            return Err(Error::State);
        }
        if success {
            self.record_mut(id)?.state = LinkState::Live;
        } else {
            self.disconnect();
        }
        Ok(())
    }

    fn close_mask(&mut self, mask: u16) {
        for (index, slot) in self.links.iter_mut().enumerate() {
            if mask & (1 << index) != 0
                && let Some(record) = slot
            {
                record.close();
            }
        }
    }

    /// Disconnect or reset invalidates all admissions and outstanding wire
    /// exchanges, but does not assert resource drain or firmware absence.
    pub fn disconnect(&mut self) {
        self.closed = true;
        self.pending = None;
        self.close_mask(LINK_MASK);
    }

    /// Confirm actual producer drain for this exact retiring link.
    /// # Errors
    /// Stale link or not retiring.
    pub fn fenced(&mut self, id: Id) -> Result<()> {
        let record = self.record_mut(id)?;
        let LinkState::Retiring { fenced, .. } = &mut record.state else {
            return Err(Error::State);
        };
        *fenced = true;
        Ok(())
    }

    /// Confirm actual hardware absence, independently from local fence and
    /// peer response. A peer ACK alone is not this evidence.
    /// # Errors
    /// Stale link or not retiring.
    pub fn hardware_absent(&mut self, id: Id) -> Result<()> {
        let record = self.record_mut(id)?;
        let LinkState::Retiring { absent, .. } = &mut record.state else {
            return Err(Error::State);
        };
        *absent = true;
        Ok(())
    }

    /// Return the exact drained resource identity for inventory retirement.
    /// The caller must retire all original TX/BA/key/inventory owners under
    /// its existing serialization before reallocating the link number.
    /// # Errors
    /// Stale link, retained negotiation reference or missing fence/absence.
    pub fn retire(&mut self, id: Id) -> Result<Link> {
        let record = self.record(id)?;
        if self
            .pending
            .is_some_and(|p| (p.add | p.remove) & id.bit() != 0)
            || record.state
                != (LinkState::Retiring {
                    fenced: true,
                    absent: true,
                })
        {
            return Err(Error::State);
        }
        self.links[usize::from(id.number)] = None;
        Ok(record.link)
    }

    /// Whether every original resource has retired.
    #[must_use = "check actual retirement before releasing association storage"]
    pub fn drained(&self) -> bool {
        self.links.iter().all(Option::is_none)
    }

    fn time(&self, now: CrossTime) -> Result<Stamp> {
        let latest = now.tick_bounds().map_err(|_| Error::Clock)?[1];
        if latest.clock != self.clock
            || self
                .last_time
                .is_some_and(|last| latest.ticks.wrapping_sub(last.ticks) >= 1 << 63)
        {
            return Err(Error::Clock);
        }
        Ok(latest)
    }

    fn reached(now: Stamp, deadline: Deadline) -> Result<bool> {
        let delta = now.ticks.wrapping_sub(deadline.0.ticks);
        if now.clock != deadline.0.clock || delta == 1 << 63 {
            return Err(Error::Clock);
        }
        Ok(delta < 1 << 63)
    }

    /// Earliest retained deadline in the common clock, for arming the
    /// existing runtime timer. Advance using actual clock bounds before
    /// admitting new submissions; the returned stamp is not a wake event.
    #[must_use = "arm the existing timer at the earliest pending removal"]
    pub fn next_deadline(&self) -> Option<Deadline> {
        let now = self.last_time?;
        self.links
            .iter()
            .flatten()
            .filter_map(|record| record.deadline)
            .min_by_key(|deadline| deadline.0.ticks.wrapping_sub(now.ticks))
    }

    /// Advance planned removals using the latest possible current instant.
    /// If no non-dormant survivor remains, or a timed removal intersects
    /// the transport or changed links of an outstanding exchange, close
    /// the association for recovery. Independent removals preserve it.
    /// # Errors
    /// Foreign/nonmonotonic/ambiguous clock coordinates.
    pub fn advance(&mut self, now: CrossTime, eligible: u16) -> Result<u16> {
        let latest = self.time(now)?;
        let mut due = 0;
        for (index, record) in self.links.iter().enumerate() {
            if let Some(deadline) = record.and_then(|r| r.deadline)
                && Self::reached(latest, deadline)?
            {
                due |= 1 << index;
            }
        }
        self.last_time = Some(latest);
        if due != 0 {
            if self.live_mask() & !due & eligible == 0
                || self.pending.is_some_and(|pending| {
                    (pending.transport.bit() | pending.add | pending.remove) & due != 0
                })
            {
                let live = self.live_mask();
                self.disconnect();
                return Ok(live);
            }
            self.close_mask(due);
        }
        Ok(due)
    }

    /// Apply a complete, authenticated and ordered AP removal announcement
    /// snapshot. The caller qualifies replay protection, current topology,
    /// and whether an omitted link really cancels a previous announcement.
    /// A per-link deadline is retained independently, never extended by
    /// a repeated countdown; an explicit omission can cancel only a still
    /// live, not-yet-due plan. Retiring links cannot be reopened.
    /// # Errors
    /// Unqualified feature, stale association/sequence, malformed snapshot,
    /// clock ambiguity or closed association.
    pub fn announce(
        &mut self,
        mld: Mld,
        sequence: NonZeroU64,
        removals: &[Option<Removal>; LINK_COUNT],
        now: CrossTime,
        eligible: u16,
    ) -> Result<u16> {
        if !self.support.timed {
            return Err(Error::Unsupported);
        }
        if self.closed {
            return Err(Error::State);
        }
        if mld != self.mld || sequence.get() <= self.announcement {
            return Err(Error::Stale);
        }
        let latest = self.time(now)?;
        for (index, removal) in removals.iter().enumerate() {
            if let Some(removal) = removal {
                if usize::from(removal.id.number) != index {
                    return Err(Error::Invalid);
                }
                self.record(removal.id)?;
                Self::reached(latest, removal.deadline)?;
            }
        }
        // Validate existing deadlines before making any mutation.
        let mut due = self.advance(now, eligible)?;
        self.announcement = sequence.get();
        if self.closed {
            return Ok(due);
        }
        for (index, slot) in self.links.iter_mut().enumerate() {
            let Some(record) = slot else { continue };
            if !record.live() {
                continue;
            }
            record.deadline = match (record.deadline, removals[index]) {
                (Some(old), Some(new)) => {
                    let old_distance = old.0.ticks.wrapping_sub(latest.ticks);
                    let new_distance = new.deadline.0.ticks.wrapping_sub(latest.ticks);
                    if new_distance >= 1 << 63 || new_distance < old_distance {
                        Some(new.deadline)
                    } else {
                        Some(old)
                    }
                }
                (_, new) => new.map(|removal| removal.deadline),
            };
        }
        due |= self.advance(now, eligible)?;
        Ok(due)
    }
}
